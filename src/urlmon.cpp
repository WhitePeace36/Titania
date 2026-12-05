/*
 * urlmon: FindMimeFromData, the MIME sniffer (seen missing in a real game, topic 231).
 *
 * As Windows documents it ("MIME Type Detection in Internet Explorer"), in this order:
 *  - no buffer (or 0 bytes): the proposed type if there is one, else the URL's extension's
 *    HKCR\.ext "Content Type"; E_FAIL when neither gives a type.
 *  - a proposed type the sniffer does not know (image/jpeg, application/json, ...) is returned as is.
 *    text/plain and application/octet-stream count as no proposal (FMFD_RESPECTTEXTPLAIN keeps
 *    text/plain).
 *  - a known proposal whose signature the data has wins; otherwise the data's own signature. HTML and
 *    XML (anywhere in the scanned bytes) are only looked for when nothing or one of them was proposed,
 *    as native does.
 *  - no signature: text/plain for text, application/octet-stream for binary data; an extension with a
 *    registered "Content Type" replaces either.
 * Only the first 256 bytes are scanned (as Windows) and no check reads past cbSize. The result is
 * CoTaskMemAlloc'd; *ppwzMimeOut is NULL on every failure.
 */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <string>
#include <vector>

/* COM interfaces outside anonymous namespace (CLAUDE.md) */
struct IEnumString_um : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString_um **ppenum) = 0;
};

struct IInternetSecurityManager_ : tt::IUnknown {
    virtual HRESULT WINAPI SetSecuritySite(tt::IUnknown *pSite) = 0;
    virtual HRESULT WINAPI GetSecuritySite(tt::IUnknown **ppSite) = 0;
    virtual HRESULT WINAPI MapUrlToZone(const WCHAR *pwszUrl, DWORD *pdwZone, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetSecurityId(const WCHAR *pwszUrl, BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI ProcessUrlAction(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                            BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI QueryCustomPolicy(const WCHAR *pwszUrl, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                             BYTE *pContext, DWORD cbContext, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SetZoneMapping(DWORD dwZone, const WCHAR *lpszPattern, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetZoneMappings(DWORD dwZone, IEnumString_um **ppenumString, DWORD dwFlags) = 0;
};

struct IInternetSecurityManagerEx_ : IInternetSecurityManager_ {
    virtual HRESULT WINAPI ProcessUrlActionEx(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                              BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved, DWORD *pdwOutFlags) = 0;
};

struct IInternetSession_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterNameSpace(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzProtocol,
                                             ULONG cPatterns, const WCHAR *const *ppwzPatterns, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI UnregisterNameSpace(tt::IUnknown *pCF, const WCHAR *pszProtocol) = 0;
    virtual HRESULT WINAPI RegisterMimeFilter(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzType) = 0;
    virtual HRESULT WINAPI UnregisterMimeFilter(tt::IUnknown *pCF, const WCHAR *pwzType) = 0;
    virtual HRESULT WINAPI CreateBinding(tt::IUnknown *pBC, const WCHAR *szUrl, tt::IUnknown *pUnkOuter,
                                         tt::IUnknown **ppUnk, tt::IUnknown **ppOInetProt, DWORD dwOption) = 0;
    virtual HRESULT WINAPI SetSessionOption(DWORD dwOption, void *pBuffer, DWORD dwBufferLength, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetSessionOption(DWORD dwOption, void *pBuffer, DWORD *pdwBufferLength, DWORD dwReserved) = 0;
};

namespace {

constexpr HRESULT E_FAIL_ = (HRESULT)0x80004005, E_INVALIDARG_ = (HRESULT)0x80070057, E_OUTOFMEMORY_ = (HRESULT)0x8007000E;
constexpr DWORD FMFD_RESPECTTEXTPLAIN = 0x10, FMFD_RETURNUPDATEDIMGMIMES = 0x20;
constexpr DWORD SCAN_MAX = 256;

typedef bool (*filter_fn)(const BYTE *, DWORD);

bool starts(const BYTE *b, DWORD n, const char *sig, DWORD len) { return n >= len && !memcmp(b, sig, len); }
bool at(const BYTE *b, DWORD n, DWORD off, const char *sig, DWORD len) { return n >= off + len && !memcmp(b + off, sig, len); }

/* case-insensitive "<tag" at b followed by a delimiter (or the end of the bytes) */
bool tag_at(const BYTE *b, DWORD n, const char *tag)
{
    DWORD len = (DWORD)strlen(tag);
    if (n < len) return false;
    for (DWORD i = 0; i < len; i++) {
        BYTE c = b[i];
        if (c >= 'A' && c <= 'Z') c = (BYTE)(c - 'A' + 'a');
        if (c != (BYTE)tag[i]) return false;
    }
    if (n == len) return true;
    BYTE d = b[len];
    return d == ' ' || d == '\t' || d == '\r' || d == '\n' || d == '>' || d == '=';   /* "<a href=" */
}
bool html_at(const BYTE *b, DWORD n)
{
    static const char *const tags[] = { "<html", "<head", "<title", "<body", "<script", "<table", "<a href", "<img", "<plaintext",
                                        "<pre", "<!doctype html" };
    if (!n || b[0] != '<') return false;
    for (const char *t : tags) if (tag_at(b, n, t)) return true;
    return false;
}
bool xml_at(const BYTE *b, DWORD n) { return starts(b, n, "<?xml", 5); }

bool is_rtf(const BYTE *b, DWORD n) { return starts(b, n, "{\\rtf", 5); }
bool is_aiff(const BYTE *b, DWORD n) { return starts(b, n, "FORM", 4) && (at(b, n, 8, "AIFF", 4) || at(b, n, 8, "AIFC", 4)); }
bool is_au(const BYTE *b, DWORD n) { return starts(b, n, ".snd", 4); }
bool is_wav(const BYTE *b, DWORD n) { return starts(b, n, "RIFF", 4) && at(b, n, 8, "WAVE", 4); }
bool is_mid(const BYTE *b, DWORD n) { return starts(b, n, "MThd", 4); }
bool is_gif(const BYTE *b, DWORD n) { return starts(b, n, "GIF87a", 6) || starts(b, n, "GIF89a", 6); }
bool is_jpeg(const BYTE *b, DWORD n) { return starts(b, n, "\xFF\xD8\xFF", 3); }
bool is_tiff(const BYTE *b, DWORD n) { return starts(b, n, "II\x2A\0", 4) || starts(b, n, "MM\0\x2A", 4); }
bool is_png(const BYTE *b, DWORD n) { return starts(b, n, "\x89PNG\r\n\x1A\n", 8); }
bool is_bmp(const BYTE *b, DWORD n) { return starts(b, n, "BM", 2) && at(b, n, 6, "\0\0\0\0", 4); }   /* the reserved words are 0 */
bool is_emf(const BYTE *b, DWORD n) { return starts(b, n, "\x01\0\0\0", 4) && at(b, n, 40, " EMF", 4); }
bool is_wmf(const BYTE *b, DWORD n) { return starts(b, n, "\xD7\xCD\xC6\x9A", 4) || starts(b, n, "\x01\0\x09\0\0\x03", 6); }
bool is_avi(const BYTE *b, DWORD n) { return starts(b, n, "RIFF", 4) && at(b, n, 8, "AVI ", 4); }
bool is_mpeg(const BYTE *b, DWORD n) { return starts(b, n, "\0\0\x01\xBA", 4) || starts(b, n, "\0\0\x01\xB3", 4); }
bool is_ps(const BYTE *b, DWORD n) { return starts(b, n, "%!", 2); }
bool is_pdf(const BYTE *b, DWORD n) { return starts(b, n, "%PDF", 4); }
bool is_zip(const BYTE *b, DWORD n) { return starts(b, n, "PK\x03\x04", 4); }
bool is_gzip(const BYTE *b, DWORD n) { return starts(b, n, "\x1F\x8B", 2); }
bool is_compress(const BYTE *b, DWORD n) { return starts(b, n, "\x1F\x9D", 2); }
bool is_java(const BYTE *b, DWORD n) { return starts(b, n, "\xCA\xFE\xBA\xBE", 4); }
bool is_exe(const BYTE *b, DWORD n) { return starts(b, n, "MZ", 2); }

struct mime_filter { const char16_t *mime; filter_fn match; };
/* position 0 signatures, in the order they are tried */
const mime_filter filters[] = {
    { u"image/gif", is_gif }, { u"image/pjpeg", is_jpeg }, { u"image/tiff", is_tiff }, { u"image/x-png", is_png },
    { u"image/bmp", is_bmp }, { u"image/x-emf", is_emf }, { u"image/x-wmf", is_wmf }, { u"audio/x-aiff", is_aiff },
    { u"audio/basic", is_au }, { u"audio/wav", is_wav }, { u"audio/mid", is_mid }, { u"video/avi", is_avi },
    { u"video/mpeg", is_mpeg }, { u"application/postscript", is_ps }, { u"application/pdf", is_pdf },
    { u"application/x-zip-compressed", is_zip }, { u"application/x-gzip-compressed", is_gzip },
    { u"application/x-compressed", is_compress }, { u"application/java", is_java }, { u"application/x-msdownload", is_exe },
    { u"text/richtext", is_rtf },
};
/* signatures found anywhere in the scanned bytes */
const mime_filter any_pos[] = { { u"text/html", html_at }, { u"text/xml", xml_at } };

const char16_t TEXT_PLAIN[] = u"text/plain", OCTET[] = u"application/octet-stream";

size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
/* MIME types compare case-insensitively (RFC 2045): a server's "Text/HTML" is text/html (review 231 L2, bug: an
 * unknown proposal, returned unsniffed) */
WCHAR fold(WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; }
bool weq(const WCHAR *a, const char16_t *b) { for (; *a && fold(*a) == fold((WCHAR)*b); a++, b++) {} return fold(*a) == fold((WCHAR)*b); }

bool is_text(const BYTE *b, DWORD n)
{
    for (DWORD i = 0; i < n; i++)
        if (b[i] < 0x20 && b[i] != '\t' && b[i] != '\n' && b[i] != '\r' && b[i] != '\f' && b[i] != 0x1B) return false;
    return true;
}

HRESULT dup(const WCHAR *s, WCHAR **out)
{
    size_t len = wlen(s);
    if (len >= SIZE_MAX / sizeof(WCHAR)) return E_OUTOFMEMORY_;
    size_t n = (len + 1) * sizeof(WCHAR);
    auto alloc = (void *(WINAPI *)(size_t))tt_builtin_lookup("ole32", "CoTaskMemAlloc");
    WCHAR *p = alloc ? (WCHAR *)alloc(n) : nullptr;
    if (!p) return E_OUTOFMEMORY_;
    memcpy(p, s, n);
    *out = p;
    return S_OK;
}

/* HKCR\<the URL's extension> "Content Type"; false when the URL has no extension or none is registered */
bool type_of_extension(const WCHAR *url, WCHAR *type, DWORD cch)
{
    if (!url) return false;
    size_t end = 0;
    while (url[end] && url[end] != '?' && url[end] != '#') end++;
    size_t dot = end;
    while (dot > 0 && url[dot - 1] != '.' && url[dot - 1] != '/' && url[dot - 1] != '\\' && url[dot - 1] != ':') dot--;
    if (!dot || url[dot - 1] != '.' || dot == end || end - dot + 1 >= 64) return false;
    WCHAR ext[64];
    memcpy(ext, url + dot - 1, (end - dot + 1) * sizeof(WCHAR));
    ext[end - dot + 1] = 0;
    auto get = (LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *))tt_builtin_lookup("advapi32", "RegGetValueW");
    DWORD bytes = cch * sizeof(WCHAR);
    return get && !get((HANDLE)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */, ext, (const WCHAR *)u"Content Type",
                       2 /* RRF_RT_REG_SZ */, nullptr, type, &bytes) && type[0];
}

const char16_t *sniff(const BYTE *b, DWORD n, const WCHAR *proposed, DWORD flags)
{
    const char16_t *ret = nullptr;
    int any_idx = -1;
    bool known = false;
    if (proposed) {
        for (int i = 0; i < (int)(sizeof any_pos / sizeof *any_pos) && !known; i++)
            if (weq(proposed, any_pos[i].mime)) {
                known = true; any_idx = i;
                for (DWORD off = 0; off < n && !ret; off++) if (any_pos[i].match(b + off, n - off)) ret = any_pos[i].mime;
            }
        for (const mime_filter &f : filters)
            if (!known && weq(proposed, f.mime)) { known = true; if (f.match(b, n)) ret = f.mime; }
        if (!known) return nullptr;   /* the caller returns an unknown proposal unchanged */
    }
    if (!ret && (!proposed || any_idx >= 0))
        for (DWORD off = 0; off < n && !ret; off++)
            for (const mime_filter &f : any_pos) if (f.match(b + off, n - off)) { ret = f.mime; break; }
    for (const mime_filter &f : filters) if (!ret && f.match(b, n)) ret = f.mime;
    if (!ret) ret = is_text(b, n) ? TEXT_PLAIN : OCTET;
    if (flags & FMFD_RETURNUPDATEDIMGMIMES) {
        if (ret == filters[1].mime) ret = u"image/jpeg";
        else if (ret == filters[3].mime) ret = u"image/png";
    }
    return ret;
}

}   // namespace

static WINAPI HRESULT tt_FindMimeFromData(void *bc, const WCHAR *url, const void *buf, DWORD size, const WCHAR *proposed, DWORD flags,
                                          WCHAR **out, DWORD reserved)
{
    (void)bc; (void)reserved;
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    if (!url && !buf) return E_INVALIDARG_;
    if (proposed && !proposed[0]) proposed = nullptr;
    WCHAR reg[128];
    /* no buffer: the proposal, else the URL's extension; a buffer of 0 bytes: the proposal, else E_FAIL, the URL is
     * not looked at (Wine's urlmon: the buffer path whenever there is one; review 231 L1, bug: the URL's type) */
    if (!buf) {
        if (proposed) return dup(proposed, out);
        return type_of_extension(url, reg, sizeof reg / sizeof *reg) ? dup(reg, out) : E_FAIL_;
    }
    if (!size) return proposed ? dup(proposed, out) : E_FAIL_;
    if (proposed && weq(proposed, TEXT_PLAIN) && (flags & FMFD_RESPECTTEXTPLAIN)) return dup(proposed, out);
    if (proposed && (weq(proposed, TEXT_PLAIN) || weq(proposed, OCTET))) proposed = nullptr;   /* ambiguous: sniff */
    const char16_t *t = sniff((const BYTE *)buf, size < SCAN_MAX ? size : SCAN_MAX, proposed, flags);
    if (!t) return dup(proposed, out);
    if ((t == TEXT_PLAIN || t == OCTET) && type_of_extension(url, reg, sizeof reg / sizeof *reg)) return dup(reg, out);
    return dup((const WCHAR *)t, out);
}

/* ================================================================== security manager & internet session */

namespace {

TT_GUID(IID_IEnumString_um, 0x00000101, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IInternetSecurityManager_, 0x79EAC9EE, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);
TT_GUID(IID_IInternetSecurityManagerEx_, 0xF164EDF1, 0xCC7C, 0x4F0D, 0x9A, 0x94, 0x34, 0x22, 0x26, 0x25, 0xC3, 0x93);
TT_GUID(IID_IInternetSession_, 0x79EAC9E7, 0xBAF9, 0x11CE, 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B);

constexpr DWORD URLZONE_LOCAL_MACHINE_ = 0, URLZONE_INTRANET_ = 1, URLZONE_TRUSTED_ = 2,
                URLZONE_INTERNET_ = 3, URLZONE_UNTRUSTED_ = 4, URLZONE_INVALID_ = 0xFFFFFFFFu;
constexpr DWORD URLPOLICY_ALLOW_ = 0, URLPOLICY_DISALLOW_ = 3;
constexpr HRESULT INET_E_UNKNOWN_PROTOCOL_ = (HRESULT)0x800C000D;
constexpr HRESULT HRESULT_INSUF_BUF_ = (HRESULT)0x8007007A;

std::string ascii_lower(const WCHAR *s, size_t n)
{
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        out.push_back(c < 128 ? (char)c : '?');
    }
    return out;
}

bool parse_url_parts(const WCHAR *url, std::string *scheme, std::string *host, DWORD *zone)
{
    while (*url == ' ' || *url == '\t') url++;
    if (!*url) return false;
    /* Local DOS drive path (C:\ or C:/) or rooted path (\foo) */
    if (((url[0] >= 'A' && url[0] <= 'Z') || (url[0] >= 'a' && url[0] <= 'z')) && url[1] == ':' &&
        (url[2] == '\\' || url[2] == '/')) {
        *scheme = "file"; *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
        return true;
    }
    if (url[0] == '\\' && url[1] == '\\') {
        const WCHAR *p = url + 2, *e = p;
        while (*e && *e != '\\' && *e != '/') e++;
        if (e == p) return false;
        *scheme = "file";
        *host = ascii_lower(p, (size_t)(e - p));
        if (*host == "localhost" || *host == "127.0.0.1") *zone = URLZONE_LOCAL_MACHINE_;
        else *zone = host->find('.') == std::string::npos ? URLZONE_INTRANET_ : URLZONE_INTERNET_;
        return true;
    }
    const WCHAR *colon = nullptr;
    for (const WCHAR *p = url; *p; p++) {
        if (*p == ':') { colon = p; break; }
        if (*p == '/' || *p == '\\' || *p == '?' || *p == '#') break;
    }
    if (!colon || colon == url) return false;
    *scheme = ascii_lower(url, (size_t)(colon - url));
    const WCHAR *rest = colon + 1;
    if (*scheme == "file") {
        if (rest[0] == '/' && rest[1] == '/') {
            rest += 2;
            if (rest[0] == '/') { *host = ""; *zone = URLZONE_LOCAL_MACHINE_; return true; }
            const WCHAR *e = rest;
            while (*e && *e != '/' && *e != '\\') e++;
            *host = ascii_lower(rest, (size_t)(e - rest));
            if (host->empty() || *host == "localhost" || *host == "127.0.0.1") {
                *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
            } else {
                *zone = host->find('.') == std::string::npos ? URLZONE_INTRANET_ : URLZONE_INTERNET_;
            }
            return true;
        }
        *host = ""; *zone = URLZONE_LOCAL_MACHINE_;
        return true;
    }
    if (rest[0] == '/' && rest[1] == '/') {
        rest += 2;
        const WCHAR *auth_end = rest;
        while (*auth_end && *auth_end != '/' && *auth_end != '\\' && *auth_end != '?' && *auth_end != '#') auth_end++;
        const WCHAR *h = rest;
        for (const WCHAR *p = rest; p < auth_end; p++) if (*p == '@') h = p + 1;
        const WCHAR *he = auth_end;
        if (h < auth_end && *h == '[') {
            const WCHAR *rb = h;
            while (rb < auth_end && *rb != ']') rb++;
            he = rb < auth_end ? rb + 1 : auth_end;
        } else {
            for (const WCHAR *p = h; p < auth_end; p++) if (*p == ':') { he = p; break; }
        }
        if (he == h) return false;
        *host = ascii_lower(h, (size_t)(he - h));
        if (*host == "localhost" || *host == "127.0.0.1" || *host == "[::1]" || host->find('.') == std::string::npos)
            *zone = URLZONE_INTRANET_;
        else
            *zone = URLZONE_INTERNET_;
        return true;
    }
    /* Non-hierarchical schemes (about:blank, javascript:, data:, res:, etc.) */
    *host = "";
    *zone = (*scheme == "res" || *scheme == "mk") ? URLZONE_LOCAL_MACHINE_ : URLZONE_INTERNET_;
    return true;
}

class StringEnum final : public tt::Com<StringEnum, IEnumString_um> {
    std::vector<std::u16string> items_;
    size_t pos_ = 0;
public:
    explicit StringEnum(std::vector<std::u16string> items) : items_(std::move(items)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumString_um }); }
    HRESULT WINAPI Next(ULONG celt, WCHAR **rgelt, ULONG *fetched) override
    {
        if (fetched) *fetched = 0;
        if (!rgelt && celt) return E_POINTER;
        if (celt > 1 && !fetched) return E_INVALIDARG_;
        ULONG n = 0;
        size_t start_pos = pos_;
        while (n < celt && pos_ < items_.size()) {
            const auto &s = items_[pos_];
            WCHAR *p = tt_co_wcsdup((const WCHAR *)s.c_str());
            if (!p) {
                for (ULONG j = 0; j < n; j++) { tt_heap_free(rgelt[j]); rgelt[j] = nullptr; }
                pos_ = start_pos;
                return E_OUTOFMEMORY_;
            }
            rgelt[n++] = p;
            pos_++;
        }
        if (fetched) *fetched = n;
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - pos_;
        if (celt > rem) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumString_um **ppenum) override
    {
        if (!ppenum) return E_POINTER;
        StringEnum *c = new StringEnum(items_);
        c->pos_ = pos_;
        *ppenum = c;
        return S_OK;
    }
};

class SecurityManager final : public tt::Com<SecurityManager, IInternetSecurityManagerEx_> {
    struct Mapping { DWORD zone; std::u16string pat; std::string pat_low; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    tt::IUnknown *site_ = nullptr;
    std::vector<Mapping> mappings_;

    bool match_mapping_locked(const std::string &scheme, const std::string &host, DWORD *out_zone)
    {
        std::string full = scheme + "://" + host;
        for (const auto &m : mappings_) {
            if (m.pat_low == host || m.pat_low == full) { *out_zone = m.zone; return true; }
            if (m.pat_low.size() > 2 && m.pat_low[0] == '*' && m.pat_low[1] == '.') {
                std::string suf = m.pat_low.substr(1);   /* ".example.com" */
                if (host.size() >= suf.size() && host.compare(host.size() - suf.size(), suf.size(), suf) == 0) {
                    *out_zone = m.zone; return true;
                }
            }
        }
        return false;
    }

public:
    ~SecurityManager()
    {
        if (site_) site_->Release();
        pthread_mutex_destroy(&lock_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInternetSecurityManager_, &IID_IInternetSecurityManagerEx_ });
    }
    HRESULT WINAPI SetSecuritySite(tt::IUnknown *pSite) override
    {
        if (pSite) pSite->AddRef();
        pthread_mutex_lock(&lock_);
        tt::IUnknown *old = site_;
        site_ = pSite;
        pthread_mutex_unlock(&lock_);
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI GetSecuritySite(tt::IUnknown **ppSite) override
    {
        if (!ppSite) return E_POINTER;
        pthread_mutex_lock(&lock_);
        *ppSite = site_;
        if (site_) site_->AddRef();
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI MapUrlToZone(const WCHAR *pwszUrl, DWORD *pdwZone, DWORD dwFlags) override
    {
        (void)dwFlags;
        if (!pdwZone) return E_POINTER;
        DWORD z = URLZONE_INVALID_;
        if (!pwszUrl) { memcpy(pdwZone, &z, sizeof z); return E_INVALIDARG_; }
        std::string scheme, host;
        if (!parse_url_parts(pwszUrl, &scheme, &host, &z)) {
            memcpy(pdwZone, &z, sizeof z);
            return E_INVALIDARG_;
        }
        pthread_mutex_lock(&lock_);
        match_mapping_locked(scheme, host, &z);
        pthread_mutex_unlock(&lock_);
        memcpy(pdwZone, &z, sizeof z);
        return S_OK;
    }
    HRESULT WINAPI GetSecurityId(const WCHAR *pwszUrl, BYTE *pbSecurityId, DWORD *pcbSecurityId, ULONG_PTR dwReserved) override
    {
        (void)dwReserved;
        if (!pwszUrl || !pbSecurityId || !pcbSecurityId) return E_INVALIDARG_;
        std::string scheme, host;
        DWORD z = URLZONE_INVALID_;
        if (!parse_url_parts(pwszUrl, &scheme, &host, &z)) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        match_mapping_locked(scheme, host, &z);
        pthread_mutex_unlock(&lock_);
        std::string id = scheme + ":" + host;
        DWORD need = (DWORD)id.size() + 4;
        DWORD cap = 0;
        memcpy(&cap, pcbSecurityId, sizeof cap);
        memcpy(pcbSecurityId, &need, sizeof need);
        if (cap < need) return HRESULT_INSUF_BUF_;
        memcpy(pbSecurityId, id.data(), id.size());
        memcpy(pbSecurityId + id.size(), &z, 4);
        return S_OK;
    }
    HRESULT WINAPI ProcessUrlAction(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                    BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved) override
    {
        (void)pContext; (void)cbContext; (void)dwFlags; (void)dwReserved;
        if (!pwszUrl || !pPolicy || cbPolicy < sizeof(DWORD)) return E_INVALIDARG_;
        DWORD z = URLZONE_INTERNET_;
        HRESULT hr = MapUrlToZone(pwszUrl, &z, 0);
        if (hr < 0) return hr;
        DWORD policy = URLPOLICY_ALLOW_;
        if (z == URLZONE_UNTRUSTED_) {
            policy = URLPOLICY_DISALLOW_;
        } else if (z == URLZONE_INTERNET_) {
            if (dwAction == 0x1004 /* DOWNLOAD_UNSIGNED_ACTIVEX */ ||
                dwAction == 0x1201 /* ACTIVEX_OVERRIDE_SCRIPT_SAFETY */ ||
                dwAction == 0x180B /* SHELL_ENHANCED_DRAGDROP_SECURITY */)
                policy = URLPOLICY_DISALLOW_;
        }
        memcpy(pPolicy, &policy, sizeof policy);
        return policy == URLPOLICY_ALLOW_ ? S_OK : S_FALSE;
    }
    HRESULT WINAPI QueryCustomPolicy(const WCHAR *pwszUrl, const GUID *guidKey, BYTE **ppPolicy, DWORD *pcbPolicy,
                                     BYTE *pContext, DWORD cbContext, DWORD dwReserved) override
    {
        (void)pwszUrl; (void)guidKey; (void)pContext; (void)cbContext; (void)dwReserved;
        if (ppPolicy) *ppPolicy = nullptr;
        if (pcbPolicy) *pcbPolicy = 0;
        return E_NOTFOUND;
    }
    HRESULT WINAPI SetZoneMapping(DWORD dwZone, const WCHAR *lpszPattern, DWORD dwFlags) override
    {
        if (dwZone > URLZONE_UNTRUSTED_ || !lpszPattern || !*lpszPattern || dwFlags > 1) return E_INVALIDARG_;
        std::u16string pat((const char16_t *)lpszPattern, tt_wcslen(lpszPattern));
        std::string low = ascii_lower(lpszPattern, pat.size());
        pthread_mutex_lock(&lock_);
        if (dwFlags == 0 /* SZM_CREATE */) {
            bool found = false;
            for (auto &m : mappings_) if (m.pat_low == low) { m.zone = dwZone; m.pat = pat; found = true; break; }
            if (!found) mappings_.push_back({ dwZone, std::move(pat), std::move(low) });
        } else {
            for (size_t i = 0; i < mappings_.size(); i++)
                if (mappings_[i].zone == dwZone && mappings_[i].pat_low == low) {
                    mappings_.erase(mappings_.begin() + (ptrdiff_t)i);
                    break;
                }
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetZoneMappings(DWORD dwZone, IEnumString_um **ppenumString, DWORD dwFlags) override
    {
        if (!ppenumString) return E_POINTER;
        *ppenumString = nullptr;
        if (dwZone > URLZONE_UNTRUSTED_ || dwFlags != 0) return E_INVALIDARG_;
        std::vector<std::u16string> list;
        pthread_mutex_lock(&lock_);
        for (const auto &m : mappings_) if (m.zone == dwZone) list.push_back(m.pat);
        pthread_mutex_unlock(&lock_);
        *ppenumString = new StringEnum(std::move(list));
        return S_OK;
    }
    HRESULT WINAPI ProcessUrlActionEx(const WCHAR *pwszUrl, DWORD dwAction, BYTE *pPolicy, DWORD cbPolicy,
                                      BYTE *pContext, DWORD cbContext, DWORD dwFlags, DWORD dwReserved, DWORD *pdwOutFlags) override
    {
        if (pdwOutFlags) { DWORD zero = 0; memcpy(pdwOutFlags, &zero, sizeof zero); }
        return ProcessUrlAction(pwszUrl, dwAction, pPolicy, cbPolicy, pContext, cbContext, dwFlags, dwReserved);
    }
};

class InternetSession final : public IInternetSession_ {
    struct Entry { tt::IUnknown *cf; GUID clsid; std::string key; };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Entry> ns_, mime_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IInternetSession_) { *out = static_cast<IInternetSession_ *>(this); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI RegisterNameSpace(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzProtocol,
                                     ULONG cPatterns, const WCHAR *const *ppwzPatterns, DWORD dwReserved) override
    {
        (void)cPatterns; (void)ppwzPatterns; (void)dwReserved;
        if (!pCF || !rclsid || !pwzProtocol || !*pwzProtocol) return E_INVALIDARG_;
        std::string key = ascii_lower(pwzProtocol, tt_wcslen(pwzProtocol));
        GUID g = {};
        memcpy(&g, rclsid, sizeof g);
        pCF->AddRef();
        pthread_mutex_lock(&lock_);
        ns_.push_back({ pCF, g, std::move(key) });
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI UnregisterNameSpace(tt::IUnknown *pCF, const WCHAR *pszProtocol) override
    {
        if (!pCF || !pszProtocol) return E_INVALIDARG_;
        std::string key = ascii_lower(pszProtocol, tt_wcslen(pszProtocol));
        tt::IUnknown *drop = nullptr;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < ns_.size(); i++) {
            if (ns_[i].cf == pCF && ns_[i].key == key) {
                drop = ns_[i].cf;
                ns_.erase(ns_.begin() + (ptrdiff_t)i);
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (drop) drop->Release();
        return S_OK;
    }
    HRESULT WINAPI RegisterMimeFilter(tt::IUnknown *pCF, const GUID *rclsid, const WCHAR *pwzType) override
    {
        if (!pCF || !rclsid || !pwzType || !*pwzType) return E_INVALIDARG_;
        std::string key = ascii_lower(pwzType, tt_wcslen(pwzType));
        GUID g = {};
        memcpy(&g, rclsid, sizeof g);
        pCF->AddRef();
        pthread_mutex_lock(&lock_);
        mime_.push_back({ pCF, g, std::move(key) });
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI UnregisterMimeFilter(tt::IUnknown *pCF, const WCHAR *pwzType) override
    {
        if (!pCF || !pwzType) return E_INVALIDARG_;
        std::string key = ascii_lower(pwzType, tt_wcslen(pwzType));
        tt::IUnknown *drop = nullptr;
        pthread_mutex_lock(&lock_);
        for (size_t i = 0; i < mime_.size(); i++) {
            if (mime_[i].cf == pCF && mime_[i].key == key) {
                drop = mime_[i].cf;
                mime_.erase(mime_.begin() + (ptrdiff_t)i);
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (drop) drop->Release();
        return S_OK;
    }
    HRESULT WINAPI CreateBinding(tt::IUnknown *pBC, const WCHAR *szUrl, tt::IUnknown *pUnkOuter,
                                 tt::IUnknown **ppUnk, tt::IUnknown **ppOInetProt, DWORD dwOption) override
    {
        (void)pBC; (void)szUrl; (void)pUnkOuter; (void)dwOption;
        if (ppUnk) *ppUnk = nullptr;
        if (ppOInetProt) *ppOInetProt = nullptr;
        if (!szUrl || !ppOInetProt) return E_INVALIDARG_;
        return INET_E_UNKNOWN_PROTOCOL_;
    }
    HRESULT WINAPI SetSessionOption(DWORD, void *, DWORD, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI GetSessionOption(DWORD, void *, DWORD *, DWORD) override { return E_NOTIMPL; }
};

InternetSession g_session;

}   /* namespace */

static WINAPI HRESULT tt_CoInternetCreateSecurityManager(tt::IUnknown *pSP, IInternetSecurityManager_ **ppSM, DWORD dwReserved)
{
    (void)pSP;
    if (!ppSM) return E_INVALIDARG_;
    *ppSM = nullptr;
    if (dwReserved != 0) return E_INVALIDARG_;
    *ppSM = new SecurityManager();
    return S_OK;
}

static WINAPI HRESULT tt_CoInternetGetSession(DWORD dwSessionMode, IInternetSession_ **ppIInternetSession, DWORD dwReserved)
{
    if (!ppIInternetSession) return E_INVALIDARG_;
    *ppIInternetSession = nullptr;
    if (dwSessionMode != 0 || dwReserved != 0) return E_INVALIDARG_;
    *ppIInternetSession = &g_session;
    return S_OK;
}

TT_EXPORTS("urlmon", urlmon_mime,
    TT_X(FindMimeFromData),
    TT_X(CoInternetCreateSecurityManager),
    TT_X(CoInternetGetSession))
