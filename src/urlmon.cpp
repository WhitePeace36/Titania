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
    size_t n = (wlen(s) + 1) * sizeof(WCHAR);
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

TT_EXPORTS("urlmon", urlmon_mime, TT_X(FindMimeFromData))
