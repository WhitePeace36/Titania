/*
 * shlwapi URL helpers, ANSI and Unicode: ParseURL, PathIsURL, UrlIs (UrlIsOpaque, UrlIsNoHistory),
 * UrlGetPart, UrlApplyScheme, UrlGetLocation, UrlCompare, UrlCreateFromPath, PathCreateFromUrl
 * (and PathCreateFromUrlAlloc), UrlEscape, UrlUnescape, UrlCanonicalize, UrlCombine, UrlHash, HashData,
 * UrlFixupW. The rules follow
 * Windows as observed by Wine's conformance tests (url.c, path.c).
 */
#include "shlwapi_int.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/url_pct.h"
#include <vector>

using namespace shl;

namespace {
constexpr HRESULT URL_E_INVALID_SYNTAX_ = (HRESULT)0x80041001;

/* URL_SCHEME values, in Windows' order */
const char *const schemes[] = { nullptr, "ftp", "http", "gopher", "mailto", "news", "nntp", "telnet", "wais", "file", "mk", "https",
                                "shell", "snews", "local", "javascript", "vbscript", "about", "res", "ms-shell-rooted",
                                "ms-shell-idlist", "hcp", "ms-shell-device", "*", "search-ms", "search", "knownfolder" };
enum { S_UNKNOWN = 0, S_FTP = 1, S_HTTP, S_GOPHER, S_MAILTO, S_NEWS, S_NNTP, S_TELNET, S_WAIS, S_FILE, S_MK, S_HTTPS, S_SHELL, S_SNEWS,
       S_LOCAL, S_JAVASCRIPT, S_VBSCRIPT, S_ABOUT, S_RES };

template <class C> bool scheme_char(C c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'; }
/* the scheme's length: two or more scheme characters before a ':'; 0 when there is none */
template <class C> size_t scheme_len(const C *u)
{
    if (!u) return 0;
    size_t n = 0;
    while (scheme_char(u[n])) n++;
    return n >= 2 && u[n] == ':' ? n : 0;
}
template <class C> int scheme_id(const C *u, size_t n)
{
    for (int i = 1; i < (int)(sizeof schemes / sizeof *schemes); i++) {
        const char *s = schemes[i];
        if (slen(s) != n) continue;
        size_t k = 0;
        while (k < n && lwc(u[k]) == (C)s[k]) k++;
        if (k == n) return i;
    }
    return S_UNKNOWN;
}
template <class C> int url_scheme(const C *u) { size_t n = scheme_len(u); return n ? scheme_id(u, n) : -1; }
bool opaque(int s) { return s == S_MAILTO || s == S_SHELL || s == S_JAVASCRIPT || s == S_VBSCRIPT || s == S_ABOUT; }
/* schemes UrlGetPart finds a host in */
bool has_host(int s) { return s == S_FILE || s == S_FTP || s == S_GOPHER || s == S_HTTP || s == S_HTTPS || s == S_NEWS || s == S_NNTP || s == S_SNEWS || s == S_TELNET; }
template <class C> bool is_slash(C c) { return c == '/' || c == '\\'; }

template <class C> struct PARSEDURL_ { DWORD cbSize; const C *pszProtocol; UINT cchProtocol; const C *pszSuffix; UINT cchSuffix; UINT nScheme; };
template <class C> HRESULT parse_url(const C *u, PARSEDURL_<C> *p)
{
    if (!u || !p || p->cbSize != sizeof *p) return E_INVALIDARG;
    size_t n = scheme_len(u);
    if (!n) { p->pszProtocol = nullptr; return URL_E_INVALID_SYNTAX_; }
    p->pszProtocol = u;
    p->cchProtocol = (UINT)n;
    p->pszSuffix = u + n + 1;
    p->cchSuffix = (UINT)slen(u + n + 1);
    p->nScheme = (UINT)scheme_id(u, n);
    return S_OK;
}

/* copy a result out: E_POINTER and the size with the NUL when it does not fit, else the length */
template <class C> HRESULT out_str(const std::basic_string<C> &s, C *out, DWORD *len, HRESULT ok)
{
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (s.size() + 1 > cap) {
        DWORD need = (DWORD)(s.size() + 1);
        (void)tt_probe_poke_copy(len, &need, sizeof need);
        return E_POINTER;
    }
    if (!tt_probe_poke_copy(out, s.c_str(), (s.size() + 1) * sizeof(C))) return E_POINTER;
    DWORD written = (DWORD)s.size();
    if (!tt_probe_poke_copy(len, &written, sizeof written)) return E_POINTER;
    return ok;
}

enum { PART_SCHEME = 1, PART_HOSTNAME, PART_USERNAME, PART_PASSWORD, PART_PORT, PART_QUERY, PARTFLAG_KEEPSCHEME = 1 };
/* UrlGetPart: E_FAIL when the URL has no such part at all, E_INVALIDARG when the authority lacks it,
 * S_FALSE (A; S_OK for W) and an empty string when it is there but empty */
template <class C> HRESULT get_part(const C *url, C *out, DWORD *len, DWORD part, DWORD flags, bool wide)
{
    typedef std::basic_string<C> S;
    if (!url || !out || !len || !*len || part == 0) return E_INVALIDARG;
    if (part > PART_QUERY) return (HRESULT)0x8000FFFF;   /* E_UNEXPECTED (Win11 26100) */
    size_t sn = scheme_len(url);
    S scheme;
    for (size_t i = 0; i < sn; i++) scheme += lwc(url[i]);
    S r;
    bool have = true;   /* the part exists (possibly empty) */
    const C *rest = url + (sn ? sn + 1 : 0);
    if (part == PART_SCHEME) r = scheme;
    else if (part == PART_QUERY) {
        const C *q = rest;
        while (*q && *q != '?' && *q != '#') q++;
        if (*q == '?') { const C *e = q + 1; while (*e && *e != '#') e++; r.assign(q + 1, (size_t)(e - q - 1)); }
    } else {
        if (!sn) return E_FAIL;
        int id = scheme_id(url, sn);
        if (!has_host(id)) return E_FAIL;
        bool file = id == S_FILE;
        if (file && part != PART_HOSTNAME) return E_FAIL;
        if (!is_slash(rest[0]) || !is_slash(rest[1])) {
            if (!file) return E_FAIL;
            have = false;                            /* "file:x": an empty host */
        } else {
            const C *a = rest + 2, *e = a;
            while (*e && !is_slash(*e) && *e != '?' && *e != '#') e++;
            S auth(a, (size_t)(e - a));
            if (file) {
                if (auth.size() >= 2 && auth[1] == ':') auth.clear();   /* "file://c:\..." */
                r = auth;
            } else {
                size_t at = auth.find('@');
                S user = at == S::npos ? S() : auth.substr(0, at), host = at == S::npos ? auth : auth.substr(at + 1);
                /* an IPv6 literal's colons are not the port's: "[::1]:80" (Win11 26100) */
                size_t uc = user.find(':'), hc = host.find(':', !host.empty() && host[0] == '[' ? host.find(']') : 0);
                switch (part) {
                case PART_USERNAME: if (at == S::npos) return E_INVALIDARG; r = user.substr(0, uc); break;
                case PART_PASSWORD: if (at == S::npos || uc == S::npos) return E_INVALIDARG; r = user.substr(uc + 1); break;
                case PART_HOSTNAME: r = host.substr(0, hc); break;
                case PART_PORT: if (hc == S::npos) return E_INVALIDARG; r = host.substr(hc + 1); break;
                }
            }
            if (flags & PARTFLAG_KEEPSCHEME && !file) { S k = scheme; k += (C)':'; r = k + r; }
        }
    }
    (void)have;
    if (r.empty()) {
        *out = 0; *len = 0;
        return wide ? S_OK : S_FALSE;
    }
    return out_str(r, out, len, S_OK);
}

/* UrlApplyScheme */
enum { APPLY_DEFAULT = 1, APPLY_GUESSSCHEME = 2, APPLY_GUESSFILE = 4, APPLY_FORCEAPPLY = 8 };
template <class C> std::basic_string<C> L(const char *s) { std::basic_string<C> r; for (; *s; s++) r += (C)*s; return r; }
wstr reg_get_wstr(HANDLE root, const WCHAR *sub, const WCHAR *val)
{
    auto rgv = SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    if (!rgv) return wstr();
    WCHAR buf[128];
    DWORD bytes = sizeof buf;
    LONG st = rgv(root, sub, val, 2, nullptr, buf, &bytes);
    if (!st) return wstr(buf);
    if (st != 234 /* ERROR_MORE_DATA */ || !bytes) return wstr();
    std::vector<WCHAR> big;
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t need = (size_t)bytes / sizeof(WCHAR) + 2;
        if (need > UINT32_MAX / sizeof(WCHAR) || !tt::try_vec_grow(big, need)) return wstr();
        big.assign(need, 0);
        DWORD cap = (DWORD)(need * sizeof(WCHAR));
        st = rgv(root, sub, val, 2, nullptr, big.data(), &cap);
        if (!st) return wstr(big.data());
        if (st != 234 || !cap) return wstr();
        bytes = cap;
    }
    return wstr();
}
/* the prefix for "www.x" style names: HKLM ...\CurrentVersion\URL\Prefixes, else Windows' defaults */
wstr guess_prefix(const wstr &u)
{
    size_t dot = u.find('.');
    if (dot == wstr::npos || !dot) return wstr();
    wstr name = u.substr(0, dot);
    wstr reg = reg_get_wstr((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\URL\\Prefixes", name.c_str());
    if (!reg.empty()) return reg;
    static const char *const def[][2] = { { "www", "http://" }, { "ftp", "ftp://" }, { "gopher", "gopher://" }, { "home", "http://" }, { "mosaic", "http://" } };
    for (auto &d : def) if (!sicmp(name.c_str(), L<WCHAR>(d[0]).c_str())) return L<WCHAR>(d[1]);
    return wstr();
}
wstr default_prefix()
{
    wstr reg = reg_get_wstr((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\URL\\DefaultPrefix", nullptr);
    if (!reg.empty()) return reg;
    return L<WCHAR>("http://");
}
HRESULT apply_scheme(const WCHAR *url, wstr &res, DWORD flags)
{
    wstr u = url;
    if (scheme_len(url) && !(flags & APPLY_FORCEAPPLY)) return S_FALSE;
    if (!(flags & (APPLY_DEFAULT | APPLY_GUESSSCHEME | APPLY_GUESSFILE))) flags |= APPLY_DEFAULT;
    if (flags & APPLY_GUESSFILE && !scheme_len(url)) {
        if (u.size() >= 2 && ((u[0] >= 'a' && u[0] <= 'z') || (u[0] >= 'A' && u[0] <= 'Z')) && u[1] == ':') {
            res = L<WCHAR>("file:///");
            for (WCHAR c : u) res += c == '\\' ? (WCHAR)'/' : c;
            return S_OK;
        }
        if (u.size() >= 2 && u[0] == '\\' && u[1] == '\\') {
            res = L<WCHAR>("file:");
            for (WCHAR c : u) res += c == '\\' ? (WCHAR)'/' : c;
            return S_OK;
        }
    }
    if (flags & APPLY_GUESSSCHEME) {
        wstr p = guess_prefix(u);
        if (!p.empty()) { res = p + u; return S_OK; }
    }
    if (flags & APPLY_DEFAULT) { res = default_prefix() + u; return S_OK; }
    return S_FALSE;
}

/* UrlCreateFromPath: "file:" URLs; spaces, '%', '#' and '?' escaped (Win11: \\?\C:\x is file://%3F/C:/x) */
template <class C> HRESULT create_from_path(const C *path, std::basic_string<C> &res)
{
    if (scheme_len(path)) { res = path; return S_FALSE; }
    const C *p = path;
    if (p[0] == '\\' && p[1] == '\\') { res = L<C>("file://"); p += 2; }
    else if ((p[0] && p[1] == ':') || p[0] == '\\') res = L<C>("file:///");
    else res = L<C>("file:");
    if (*p == '\\' && res.size() == 8) p++;
    for (; *p; p++) {
        C c = *p;
        if (c == '\\') res += (C)'/';
        else if (c == ' ' || c == '%' || c == '#' || c == '?') tt_pct_append_byte(res, (uint8_t)c);
        else res += c;
    }
    return S_OK;
}

/* PathCreateFromUrl: "file:" URLs to paths. How many slashes follow "file:" decides between a
 * drive, a host and a root; escapes are decoded except after exactly two or four slashes before
 * a drive (and four before anything), as Windows does. */
template <class C> bool drive_at(const C *s) { return ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && (s[1] == ':' || s[1] == '|'); }
template <class C> HRESULT path_from_url(const C *url, std::basic_string<C> &res)
{
    typedef std::basic_string<C> S;
    static const char file[] = "file:";
    for (int i = 0; i < 5; i++) if (lwc(url[i]) != (C)file[i]) return E_INVALIDARG;
    const C *r = url + 5;
    size_t n = 0;
    while (is_slash(r[n])) n++;
    S prefix, body;
    bool unescape = true, pipe = false;
    const C *s = r + n;
    if (n == 0) { body = s; pipe = drive_at(s); }
    else if (n == 1) { body = s; if (drive_at(s)) pipe = true; else prefix = L<C>("\\"); }
    else if (n == 2) {
        if (drive_at(s)) { body = s; pipe = true; unescape = false; }
        else {
            const C *e = s; while (*e && !is_slash(*e)) e++;
            S host(s, (size_t)(e - s));
            if (!sicmp(host.c_str(), L<C>("localhost").c_str())) {
                if (*e) e++;
                body = e;
                if (drive_at(e)) pipe = true; else prefix = L<C>("\\");
            } else {
                prefix = L<C>("\\\\");
                body = host;
                if (*e && drive_at(e + 1)) e++;      /* "//host/c:" -> "\\hostc:" */
                body += e;
            }
        }
    } else if (n == 3) { body = s; if (drive_at(s)) pipe = true; else prefix = L<C>("\\"); }
    else if (n == 4) { body = s; unescape = false; if (drive_at(s)) pipe = true; else prefix = L<C>("\\\\"); }
    else { body = s; prefix = L<C>("\\\\"); }
    if (pipe && body.size() > 1 && body[1] == '|') body[1] = ':';
    for (auto &c : body) if (c == '/') c = '\\';
    if (unescape) body = tt_pct_decode_units(body);
    res = prefix + body;
    return S_OK;
}

/* ------------------------------------------------------------------ escaping, canonicalisation, combining
 * The engine works on UTF-16. The A exports widen each byte to one code unit and narrow the result
 * back (bytes_to_w/w_to_bytes), so they are byte-exact: an ANSI escape is one "%XX" per byte, which
 * with Titania's UTF-8 ANSI code page is the UTF-8 percent-encoding, and a byte that is not valid
 * UTF-8 survives unchanged (a round trip through the code page would replace it). UrlEscapeA alone goes
 * through the code page, as on Windows. */
enum : DWORD {
    F_ESCAPE_PERCENT = 0x1000, F_ESCAPE_SEGMENT_ONLY = 0x2000, F_FILE_USE_PATHURL = 0x10000, F_AS_UTF8 = 0x40000,
    F_ESCAPE_ASCII_URI_COMPONENT = 0x80000, F_UNESCAPE_INPLACE = 0x100000, F_DONT_ESCAPE_EXTRA_INFO = 0x2000000,
    F_ESCAPE_SPACES_ONLY = 0x4000000, F_DONT_SIMPLIFY = 0x8000000, F_UNESCAPE = 0x10000000, F_ESCAPE_UNSAFE = 0x20000000,
    F_PLUGGABLE_PROTOCOL = 0x40000000, F_WININET_COMPATIBILITY = 0x80000000,
};
constexpr int S_INVALID = -1;
inline wstr bytes_to_w(const char *s) { wstr r; for (; *s; s++) r += (WCHAR)(unsigned char)*s; return r; }
inline std::string w_to_bytes(const wstr &w) { std::string r; r.reserve(w.size()); for (WCHAR c : w) r += (char)c; return r; }
inline bool ascii_alpha(WCHAR c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
inline bool ascii_alnum(WCHAR c) { return ascii_alpha(c) || (c >= '0' && c <= '9'); }
inline WCHAR ascii_lower(WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; }
/* "c:" or "c|" */
inline bool drive_spec(const WCHAR *s) { return ascii_alpha(s[0]) && (s[1] == ':' || s[1] == '|'); }
inline bool starts_ci(const WCHAR *s, const char *p) { for (; *p; s++, p++) if (ascii_lower(*s) != (WCHAR)*p) return false; return true; }
inline int scheme_of(const WCHAR *u) { size_t n = scheme_len(u); return n ? scheme_id(u, n) : S_INVALID; }

/* UrlEscapeW's work. Which of '/', '?', '#' are escaped and where escaping stops depend on the
 * scheme; file: also turns '\' into '/' and normalises the slashes after "file:". */
enum { E_BACKSLASH_AS_SLASH = 1, E_COLLAPSE_SLASHES = 2, E_SLASH = 4, E_HASH = 8, E_QUESTION = 16, E_STOP_HASH = 32, E_STOP_QUESTION = 64 };
bool needs_escape(WCHAR c, DWORD flags, int how)
{
    if (flags & F_ESCAPE_SPACES_ONLY) return c == ' ';
    if (flags & F_ESCAPE_ASCII_URI_COMPONENT && c < 0x80)   /* everything outside RFC 3986's unreserved set */
        return !tt_pct_is_unreserved(c);
    if (flags & F_ESCAPE_PERCENT && c == '%') return true;
    if (flags & F_AS_UTF8 && c >= 0x80) return true;
    if (c < 0x20 || (c >= 0x7f && c <= 0xff)) return true;
    switch (c) {
    case ' ': case '<': case '>': case '"': case '{': case '}': case '|': case '\\': case '^': case ']': case '[': case '`': case '&':
        return true;
    case '/': return how & E_SLASH;
    case '?': return how & E_QUESTION;
    case '#': return how & E_HASH;
    }
    return false;
}
void escape_into(const WCHAR *url, DWORD flags, wstr &out)
{
    if (flags & F_ESCAPE_SPACES_ONLY) flags &= ~(F_ESCAPE_PERCENT | F_ESCAPE_SEGMENT_ONLY);
    else flags |= F_DONT_ESCAPE_EXTRA_INFO;
    int how = 0;
    size_t proto = 0;
    int s = S_INVALID;
    if (flags & (F_ESCAPE_SEGMENT_ONLY | F_ESCAPE_ASCII_URI_COMPONENT)) how = E_QUESTION | E_HASH | E_SLASH;
    else {
        proto = scheme_len(url);
        s = proto ? scheme_id(url, proto) : S_INVALID;
        const WCHAR *suffix = url + proto + 1;
        if (flags & F_DONT_ESCAPE_EXTRA_INFO) how = E_STOP_HASH | E_STOP_QUESTION;
        if (s == S_FILE) { how |= E_BACKSLASH_AS_SLASH | E_COLLAPSE_SLASHES | E_HASH; how &= ~E_STOP_HASH; }
        else if (s == S_HTTP || s == S_HTTPS) { how |= E_BACKSLASH_AS_SLASH; if (!is_slash(suffix[0])) how |= E_SLASH; }
        else if (s == S_MAILTO) { how |= E_SLASH | E_QUESTION | E_HASH; how &= ~(E_STOP_HASH | E_STOP_QUESTION); }
        else if (s != S_INVALID && suffix[0] != '/') how |= E_SLASH;
    }
    const WCHAR *p = url;
    if (!(flags & (F_ESCAPE_SEGMENT_ONLY | F_ESCAPE_ASCII_URI_COMPONENT | F_ESCAPE_SPACES_ONLY)) &&
        proto && (s == S_HTTP || s == S_HTTPS) && is_slash(url[proto + 1]) && is_slash(url[proto + 2])) {
        /* Win11 26100: http/https authority is not percent-escaped; bare authority gets a trailing '/' */
        out.append(url, proto + 1);
        out += (WCHAR)'/';
        out += (WCHAR)'/';
        p = url + proto + 3;
        while (*p && *p != '/' && *p != '\\' && *p != '?' && *p != '#') out += *p++;
        if (!*p) { out += (WCHAR)'/'; return; }
    }
    bool stop = false;
    for (; *p; ) {
        if (how & E_COLLAPSE_SLASHES && p == url + proto + 1) {
            /* the slashes after "file:": one or three -> "///", two or more -> "//", "//localhost/" -> "///" */
            int n = 0;
            while (is_slash(*p)) { n++; p++; }
            if (n == 2 && starts_ci(p, "localhost") && (is_slash(p[9]) || !p[9])) { if (is_slash(p[9])) p += 10; n = 3; }
            if (n == 1 || n == 3) out.append(3, (WCHAR)'/');
            else if (n) out.append(2, (WCHAR)'/');
            if (n) continue;
        }
        WCHAR c = *p;
        if ((c == '#' && how & E_STOP_HASH) || (c == '?' && how & E_STOP_QUESTION)) stop = true;
        if (c == '\\' && how & E_BACKSLASH_AS_SLASH && !stop) c = '/';
        if (stop || !needs_escape(c, flags, how)) { out += c; p++; continue; }
        if (flags & F_AS_UTF8) {
            uint32_t cp = c;
            if (c >= 0xd800 && c <= 0xdbff && p[1] >= 0xdc00 && p[1] <= 0xdfff) { cp = 0x10000 + ((uint32_t)(c - 0xd800) << 10) + (p[1] - 0xdc00); p++; }
            tt_pct_append_utf8_cp(out, cp);
        } else {
            tt_pct_append_byte(out, (uint8_t)c);
        }
        p++;
    }
}
/* the result into a caller buffer of *len units: S_OK and the length, or E_POINTER and the size
 * needed with the NUL (the buffer is left alone) */
template <class C> HRESULT copy_out(const std::basic_string<C> &s, C *out, DWORD *len)
{
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (s.size() >= cap) {
        DWORD need = (DWORD)(s.size() + 1);
        (void)tt_probe_poke_copy(len, &need, sizeof need);
        return E_POINTER;
    }
    if (!tt_probe_poke_copy(out, s.c_str(), (s.size() + 1) * sizeof(C))) return E_POINTER;
    DWORD written = (DWORD)s.size();
    if (!tt_probe_poke_copy(len, &written, sizeof written)) return E_POINTER;
    return S_OK;
}

/* UrlUnescape: %XX -> that code unit (one byte for A, one WCHAR for W); URL_UNESCAPE_AS_UTF8 (W)
 * decodes runs of escapes as UTF-8, a broken sequence giving U+FFFD per escape.
 * URL_DONT_UNESCAPE_EXTRA_INFO stops at the first '?' or '#'. */
template <class C> void unescape_into(const C *url, DWORD flags, bool utf8, std::basic_string<C> &r)
{
    auto esc = [](const C *p) -> int { uint8_t b = 0; return tt_pct_decode_byte_z(p, &b) ? (int)b : -1; };
    bool stop = false;
    for (const C *p = url; *p; ) {
        if (flags & F_DONT_ESCAPE_EXTRA_INFO && (*p == '?' || *p == '#')) stop = true;
        int b = stop ? -1 : esc(p);
        if (b < 0) { r += *p++; continue; }
        if (utf8 && b >= 0xc2 && b <= 0xf4) {
            int n = b >= 0xf0 ? 3 : b >= 0xe0 ? 2 : 1, k = 0;
            uint32_t cp = (uint32_t)b & (0x3f >> n);
            for (; k < n; k++) { int c = esc(p + 3 * (k + 1)); if (c < 0x80 || c > 0xbf) break; cp = cp << 6 | (uint32_t)(c & 0x3f); }
            if (k == n && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) && cp >= (n == 1 ? 0x80u : n == 2 ? 0x800u : 0x10000u)) {
                if (cp >= 0x10000) { r += (C)(0xd800 + ((cp - 0x10000) >> 10)); r += (C)(0xdc00 + ((cp - 0x10000) & 0x3ff)); }
                else r += (C)cp;
                p += 3 * (n + 1);
                continue;
            }
            if (k) { r += (C)0xfffd; p += 3 * (k + 1); continue; }   /* a truncated sequence: one U+FFFD */
        }
        r += (utf8 && b >= 0x80) ? (C)0xfffd : (C)b;
        p += 3;
    }
}

/* UrlCanonicalize. The scheme decides how slashes, backslashes, dots, the host, '?' and '#' are
 * treated; the rules below reproduce Windows' results as recorded by Wine's url.c tables. */
struct Canon {
    int scheme = S_INVALID;
    DWORD flags;
    bool pathurl;   /* URL_FILE_USE_PATHURL or URL_WININET_COMPATIBILITY */
    wstr out;

    bool unknown() const { return scheme == S_INVALID || scheme == S_UNKNOWN; }
    bool keeps_backslash() const { return unknown() || scheme == S_FTP || scheme == S_LOCAL || scheme == S_MK || scheme == S_RES || scheme == S_WAIS; }
    bool uses_host() const { return !(opaque(scheme) || scheme == S_MK); }
    bool sep(WCHAR c) const { return c == '/' || (c == '\\' && !unknown()); }
    bool host_end(WCHAR c) const
    {
        switch (c) {
        case 0: case '/': return true;
        case '\\': return !keeps_backslash();
        case '?': return scheme != S_FILE || pathurl;
        case '#': return scheme != S_FILE;
        }
        return false;
    }
    bool dot_end(WCHAR c) const
    {
        switch (c) {
        case 0: case '/': case '?': return true;
        case '#': return scheme != S_FILE || !pathurl;
        case '\\': return !unknown() && scheme != S_MK;
        }
        return false;
    }
    bool dot_seg(const WCHAR *s) const { return s[0] == '.' && dot_end(s[1]); }
    bool dotdot_seg(const WCHAR *s) const { return s[0] == '.' && s[1] == '.' && dot_end(s[2]); }
    /* unknown schemes and path-style file URLs never rewind past the root: ".." there is kept */
    bool always_relative() const { return unknown() || (scheme == S_FILE && pathurl); }
    WCHAR slash(WCHAR src) const
    {
        if (src && keeps_backslash()) return src;
        if (scheme == S_FILE && pathurl && !out_has_hash()) return '\\';
        return '/';
    }
    /* whether out holds a '#': only the part appended since the last call is searched (out only grows
     * or shrinks at its end), so long path-style file URLs stay linear (review L1; bug: a full search
     * per separator) */
    mutable size_t hash_scanned = 0, hash_at = wstr::npos;
    /* after out lost its tail: what was scanned or found there is gone */
    void out_shrunk()
    {
        if (hash_at != wstr::npos && hash_at >= out.size()) hash_at = wstr::npos;
        if (hash_scanned > out.size()) hash_scanned = out.size();
    }
    bool out_has_hash() const
    {
        if (hash_at == wstr::npos) hash_at = out.find('#', hash_scanned);
        hash_scanned = out.size();
        return hash_at != wstr::npos;
    }
    void run(const WCHAR *url);
};

void Canon::run(const WCHAR *url)
{
    const WCHAR *src = url, *host = nullptr;
    size_t hostlen = 0;
    bool relative = false, has_host = false, initial_slash = false;
    DWORD fl = flags;

    if (size_t n = scheme_len(url)) {
        scheme = scheme_id(url, n);
        for (size_t i = 0; i <= n; i++) out += ascii_lower(*src++);
    } else if (url[0] == '\\' && url[1] == '\\') {   /* a UNC path */
        out = L<WCHAR>("file:");
        if (!pathurl && !(flags & F_UNESCAPE)) flags |= F_ESCAPE_UNSAFE | F_ESCAPE_PERCENT;
        scheme = S_FILE;
        has_host = true;
    }

    if (drive_spec(url)) {   /* a DOS path */
        out = L<WCHAR>("file://");
        if (!pathurl && !(flags & F_UNESCAPE)) flags |= F_ESCAPE_UNSAFE | F_ESCAPE_PERCENT;
        scheme = S_FILE;
        has_host = true;
    } else if (scheme == S_MK) {
        if (src[0] == '@') {   /* "mk:@progid/": the part up to the first '/' is the root */
            while (*src && *src != '/') out += *src++;
            out += (WCHAR)'/';
            if (*src == '/') src++;
            if (dot_seg(src) || dotdot_seg(src)) relative = true;
        }
    } else if (uses_host() && sep(src[0]) && sep(src[1])) {
        out += keeps_backslash() ? src[0] : (WCHAR)'/';
        out += keeps_backslash() ? src[1] : (WCHAR)'/';
        src += 2;
        if (scheme == S_FILE && is_slash(src[0]) && is_slash(src[1])) while (is_slash(*src)) src++;
        host = src;
        while (!host_end(*src)) src++;
        hostlen = (size_t)(src - host);
        has_host = initial_slash = true;
    } else if (sep(src[0])) {
        initial_slash = true;
        if (unknown()) {   /* an unknown scheme's single leading slash is its root */
            out += *src++;
            if (*src == '\\') src++;
        } else if (scheme == S_FILE) {
            src++;
            out += L<WCHAR>("//");
            has_host = true;
        }
    } else if (scheme == S_FILE) {
        if (drive_spec(src)) { out += L<WCHAR>("//"); has_host = true; }
        else if (flags & F_FILE_USE_PATHURL) out += L<WCHAR>("//");
    }
    if (scheme == S_FILE && flags & F_FILE_USE_PATHURL) flags |= F_UNESCAPE;
    fl = flags;

    if (has_host) {
        if (scheme == S_FILE) {
            bool drive = false;
            if (is_slash(*src)) src++;
            if (hostlen >= 2 && drive_spec(host)) { hostlen = 0; src = host; drive = true; }
            else if (drive_spec(src)) drive = true;
            if (pathurl) {
                if (hostlen == 9 && starts_ci(host, "localhost")) {
                    hostlen = 0;
                    if (is_slash(*src)) src++;
                    if (drive_spec(src)) drive = true;
                }
                if (!drive) {
                    if (hostlen) { out += L<WCHAR>("\\\\"); out.append(host, hostlen); }
                    if ((*src && *src != '?') || flags & F_WININET_COMPATIBILITY) out += slash(0);
                }
            } else {
                if (hostlen) out.append(host, hostlen);
                out += (WCHAR)'/';
            }
            if (drive) {
                /* with the path flags the root ends after the first slash, else right after "c:" */
                if (pathurl) {
                    while (!host_end(*src)) out += *src++;
                    if (is_slash(*src)) { out += (WCHAR)'\\'; src++; }
                } else {
                    out += *src++; out += *src++;
                    if (is_slash(*src)) { out += (WCHAR)'/'; src++; }
                }
            }
        } else {
            /* the scheme's default port goes ("http://a:80/" -> "http://a/", Windows 10.0.26100) */
            const char *dport = scheme == S_HTTP ? ":80" : scheme == S_HTTPS ? ":443" : nullptr;
            if (dport) { size_t dl = strlen(dport); if (hostlen > dl && starts_ci(host + hostlen - dl, dport)) hostlen -= dl; }
            for (size_t i = 0; i < hostlen; i++) out += unknown() ? host[i] : ascii_lower(host[i]);
            if (is_slash(*src)) { out += keeps_backslash() ? *src : (WCHAR)'/'; src++; }
            else out += (WCHAR)'/';
        }
        if ((dot_seg(src) || dotdot_seg(src)) && !always_relative()) relative = true;
    }

    size_t root = out.size();
    const WCHAR *end = src + slen(src);
    if (opaque(scheme)) { out.append(src, end); return; }

    /* split off the query and the fragment */
    const WCHAR *query = nullptr, *hash = nullptr;
    if (scheme == S_FILE) {
        if (!pathurl) {
            if (src[0] == '#') hash = src; else if (is_slash(src[0]) && src[1] == '#') hash = src + 1;
            if (src[0] == '?') query = src; else if (is_slash(src[0]) && src[1] == '?') query = src + 1;
        } else query = schr(src, '?');
        if (!hash)   /* in a file URL, '#' starts a fragment only after ".htm" or ".html" */
            for (const WCHAR *p = src; p < end; p++) {
                if (starts_ci(p, ".htm#")) hash = p + 4;
                else if (starts_ci(p, ".html#")) hash = p + 5;
            }
    } else { query = schr(src, '?'); hash = schr(src, '#'); }
    size_t qlen = query ? (size_t)(((hash && hash > query) ? hash : end) - query) : 0;
    size_t hlen = hash ? (size_t)(((query && query > hash) ? query : end) - hash) : 0;
    if (query) end = query;
    if (hash && hash < end) end = hash;

    if (scheme == S_UNKNOWN && !initial_slash) {
        if (!(fl & F_DONT_SIMPLIFY) && src[0] == '.' && end == src + 1) src++;
        fl |= F_DONT_SIMPLIFY;
    }

    while (src < end) {
        bool dots = false;
        size_t len = 0;
        while (src + len < end && !sep(src[len])) len++;
        if (dot_seg(src)) {
            if (!relative) {
                if (fl & F_DONT_SIMPLIFY) dots = true;
                else { src++; if (is_slash(*src)) src++; continue; }
            }
        } else if (dotdot_seg(src)) {
            if (!relative) {
                if (fl & F_DONT_SIMPLIFY) dots = true;
                else if (out.size() == root && always_relative()) {
                    /* ".." at the root stays and becomes part of it */
                    out += *src++; out += *src++;
                    out += slash(is_slash(*src) ? *src++ : (WCHAR)0);
                    root = out.size();
                    continue;
                } else {
                    if (out.size() > root) out.pop_back();
                    while (out.size() > root && !sep(out.back())) out.pop_back();
                    out_shrunk();
                    src += 2;
                    if (is_slash(*src)) src++;
                    continue;
                }
            }
        }
        out.append(src, len);
        src += len;
        if (*src == '?' || *src == '#' || !*src || src >= end) {
            if (dots && always_relative() && !(scheme == S_UNKNOWN && !initial_slash)) out += slash(0);
        } else out += slash(*src++);
    }
    if (out.empty() && end != url) out += (WCHAR)'/';

    /* unknown and file schemes put the query before the fragment; the others keep their order */
    if (query && hash && scheme != S_FILE && !unknown()) {
        if (query < hash) { out.append(query, qlen); out.append(hash, hlen); }
        else { out.append(hash, hlen); out.append(query, qlen); }
    } else if (!(scheme == S_FILE && fl & F_FILE_USE_PATHURL)) {
        if (query) out.append(query, qlen);
        if (hash) out.append(hash, hlen);
    }
}

/* UrlCanonicalizeW without the output buffer; false only for an empty input (result "") */
void canonicalize(const WCHAR *url, DWORD flags, wstr &res)
{
    if (flags & F_FILE_USE_PATHURL) flags &= ~F_WININET_COMPATIBILITY;   /* PATHURL wins */
    if (!(flags & F_ESCAPE_UNSAFE)) flags &= ~F_ESCAPE_PERCENT;           /* alone it changes nothing (Windows 10.0.26100) */
    /* leading and trailing C0 controls and spaces go, and tabs and line breaks anywhere */
    while (*url > 0 && *url <= 0x20) url++;
    size_t n = slen(url);
    while (n && url[n - 1] > 0 && url[n - 1] <= 0x20) n--;
    wstr clean;
    clean.reserve(n);
    for (size_t i = 0; i < n; i++) if (url[i] != '\t' && url[i] != '\n' && url[i] != '\r') clean += url[i];
    Canon c;
    c.flags = flags;
    c.pathurl = flags & (F_FILE_USE_PATHURL | F_WININET_COMPATIBILITY);
    c.run(clean.c_str());
    flags = c.flags;
    if (flags & F_UNESCAPE) {   /* unescaped trailing blanks are trimmed like the input's ("%41%20" -> "A") */
        wstr u; unescape_into(c.out.c_str(), 0, false, u);
        while (!u.empty() && u.back() > 0 && u.back() <= 0x20) u.pop_back();
        c.out.swap(u);
    }
    /* URL_ESCAPE_SEGMENT_ONLY is ignored here; URL_DONT_ESCAPE_EXTRA_INFO still stops at ?/# with URL_ESCAPE_SPACES_ONLY (Win11 26100) */
    DWORD esc = flags & (F_ESCAPE_UNSAFE | F_ESCAPE_SPACES_ONLY | F_ESCAPE_PERCENT | F_DONT_ESCAPE_EXTRA_INFO);
    if (esc) { escape_into(c.out.c_str(), esc & ~F_ESCAPE_UNSAFE, res); return; }
    res.swap(c.out);
}

/* UrlCombine: join a relative URL to a base the way Windows does (the five cases below),
 * then canonicalise the result */
void combine(const WCHAR *base_in, const WCHAR *rel, DWORD flags, wstr &pre)
{
    wstr base;
    canonicalize(base_in, flags & (F_DONT_SIMPLIFY | F_UNESCAPE), base);
    size_t bn = scheme_len(base.c_str());
    if (!bn) {   /* no scheme in the base: combine root-relative or protocol-relative base with relative URL */
        if (base[0] == '/' && *rel && !scheme_len(rel) && *rel != ':' && !(ascii_alpha(rel[0]) && rel[1] == ':')) {
            const WCHAR *b = base.c_str();
            bool has_auth = b[1] == '/';
            const WCHAR *auth_end = b;
            if (has_auth) {
                auth_end = b + 2;
                while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') auth_end++;
            }
            if (is_slash(rel[0])) {
                if (has_auth && rel[0] == '/' && !is_slash(rel[1])) {
                    pre.assign(b, auth_end);
                    pre += rel;
                    return;
                }
                pre = rel;
                return;
            }
            if (*rel == '?') {
                const WCHAR *q = auth_end;
                while (*q && *q != '?' && *q != '#') q++;
                pre.assign(b, q);
                pre += rel;
                return;
            }
            if (*rel == '#') {
                const WCHAR *h = auth_end;
                while (*h && *h != '#') h++;
                pre.assign(b, h);
                pre += rel;
                return;
            }
            const WCHAR *w = auth_end;
            while (*w && *w != '?' && *w != '#') w++;
            while (w > auth_end && *w != '/') w--;
            if (*w == '/') pre.assign(b, (size_t)(w - b) + 1);
            else { pre.assign(b, auth_end); pre += (WCHAR)'/'; }
            pre += rel;
            return;
        }
        pre = rel;
        return;
    }
    for (size_t i = 0; i < bn; i++) base[i] = ascii_lower(base[i]);
    int bs = scheme_id(base.c_str(), bn);
    size_t proto = bn;                          /* the scheme, extended over "@...::" for mk: */
    const WCHAR *suffix = base.c_str() + bn + 1;
    size_t sizeloc = 0;                         /* "//host" at the start of the suffix */
    if (bs == S_MK) {
        const WCHAR *p = suffix;
        while (*p && !(p[0] == ':' && p[1] == ':')) p++;
        if (*p) { size_t d = (size_t)(p + 2 - suffix); proto += d; suffix += d; }
    } else if (suffix[0] == '/' && suffix[1] == '/') {
        const WCHAR *w = suffix + 2;
        while (*w && *w != '/') w++;
        if (bs == S_FILE && w == suffix + 2 && w[0] == '/' && drive_spec(w + 1))
            w += 3;   /* file:///C:/... — root includes the drive spec */
        sizeloc = (size_t)(w - suffix);
    }
    /* the directory part of the base: up to the last '/' before the query (or before a '#'
     * that follows ".htm"/".html", or any '#' for http), else before the end */
    size_t dirlen;
    const WCHAR *w = suffix + sizeloc;
    while (*w && *w != '#' && *w != '?') w++;
    bool manual = false;
    if (*w) {
        if (*w == '?' || bs == S_HTTP || bs == S_HTTPS) manual = true;
        else if (w - suffix > 4 && starts_ci(w - 4, ".htm")) manual = true;
        if (!manual && w - suffix > 5 && starts_ci(w - 5, ".html")) manual = true;
    }
    if (manual) {
        while (*w != '/' && w > suffix + sizeloc) w--;
        dirlen = (size_t)(w - suffix) + 1;
    } else {
        const WCHAR *last = srchr(suffix + sizeloc, '/');
        dirlen = last ? (size_t)(last - suffix) + 1 : sizeloc;
    }
    const WCHAR *bproto = base.c_str();
    enum { C_APPEND = 1, C_REPLACE, C_SCHEME, C_ROOT, C_DIR } how;
    const WCHAR *rsuffix = rel;
    pre.clear();
    size_t rn = scheme_len(rel);
    wstr rlow;
    if (!rn) {
        if (*rel == ':') how = flags & F_PLUGGABLE_PROTOCOL ? C_DIR : C_APPEND;
        else if (ascii_alpha(rel[0]) && rel[1] == ':') { pre = L<WCHAR>("file:///"); how = C_APPEND; }
        else if (is_slash(rel[0]) && is_slash(rel[1])) how = C_SCHEME;
        else if (is_slash(rel[0])) how = C_ROOT;
        else if (*rel == '?') {   /* RFC 3986 5.2.2: the base's path with the new query (its fragment goes too) */
            const WCHAR *q = suffix + sizeloc;
            while (*q && *q != '?' && *q != '#') q++;
            pre.assign(bproto, q);
            how = C_APPEND;
        } else if (*rel == '#') {
            const WCHAR *h = schr(suffix + dirlen, '#');
            if (!h) h = suffix + slen(suffix);
            pre.assign(bproto, h);
            how = C_APPEND;
        } else if (opaque(bs)) {
            pre = base;
            how = C_APPEND;
        } else how = (*suffix == '/' || bs == S_MK) ? C_DIR : C_SCHEME;
    } else {
        rlow = rel;
        for (size_t i = 0; i < rn; i++) rlow[i] = ascii_lower(rlow[i]);
        rel = rlow.c_str();
        rsuffix = rel + rn + 1;
        size_t rproto = rn;
        if (bs == S_MK && scheme_id(rel, rn) == S_MK) {   /* "mk:@store::/path": the same store makes the path relative */
            const WCHAR *p = rsuffix;
            while (*p && !(p[0] == ':' && p[1] == ':')) p++;
            if (*p) { rproto += (size_t)(p + 2 - rsuffix); rsuffix = p + 2; }
        }
        if (rproto == proto && !base.compare(0, proto + 1, rel, proto + 1)) {   /* the same scheme */
            if (rsuffix[0] == '/' && rsuffix[1] == '/') how = C_SCHEME;
            else if (rsuffix[0] == '/') how = C_ROOT;
            else how = *suffix == '/' ? C_DIR : C_APPEND;
        } else how = C_REPLACE;
        if (how == C_APPEND || how == C_REPLACE) pre.clear();
    }
    switch (how) {
    case C_APPEND: pre += rel; break;                                   /* the relative URL (after "file:///" or a fragment-less base) */
    case C_REPLACE: pre = rel; break;                                    /* another scheme: the relative URL */
    case C_SCHEME: pre.assign(bproto, proto + 1); pre += rsuffix; break;  /* the base's scheme, the rest relative */
    case C_ROOT:                                                         /* the base's scheme and host, the path relative */
        pre.assign(bproto, proto + 1 + sizeloc);
        if (flags & F_PLUGGABLE_PROTOCOL) pre += (WCHAR)'/';
        pre += rsuffix;
        break;
    case C_DIR:                                                          /* the base's directory plus the relative URL */
        pre.assign(bproto, proto + 1 + dirlen);
        if (pre.empty() || pre.back() != '/') pre += (WCHAR)'/';
        if (!(flags & F_DONT_SIMPLIFY) && dirlen <= sizeloc + 1 &&
            (bs == S_HTTP || bs == S_HTTPS || bs == S_FTP || bs == S_GOPHER)) {
            while (rsuffix[0] == '.') {
                if (rsuffix[1] == '.' && (!rsuffix[2] || is_slash(rsuffix[2]) || rsuffix[2] == '?' || rsuffix[2] == '#'))
                    rsuffix += is_slash(rsuffix[2]) ? 3 : 2;
                else if (!rsuffix[1] || is_slash(rsuffix[1]) || rsuffix[1] == '?' || rsuffix[1] == '#')
                    rsuffix += is_slash(rsuffix[1]) ? 2 : 1;
                else break;
            }
        }
        pre += rsuffix;
        break;
    }
}

/* the table Windows' HashData uses (a Pearson hash) */
const unsigned char hash_table[256] = {
    0x01, 0x0e, 0x6e, 0x19, 0x61, 0xae, 0x84, 0x77, 0x8a, 0xaa, 0x7d, 0x76, 0x1b, 0xe9, 0x8c, 0x33,
    0x57, 0xc5, 0xb1, 0x6b, 0xea, 0xa9, 0x38, 0x44, 0x1e, 0x07, 0xad, 0x49, 0xbc, 0x28, 0x24, 0x41,
    0x31, 0xd5, 0x68, 0xbe, 0x39, 0xd3, 0x94, 0xdf, 0x30, 0x73, 0x0f, 0x02, 0x43, 0xba, 0xd2, 0x1c,
    0x0c, 0xb5, 0x67, 0x46, 0x16, 0x3a, 0x4b, 0x4e, 0xb7, 0xa7, 0xee, 0x9d, 0x7c, 0x93, 0xac, 0x90,
    0xb0, 0xa1, 0x8d, 0x56, 0x3c, 0x42, 0x80, 0x53, 0x9c, 0xf1, 0x4f, 0x2e, 0xa8, 0xc6, 0x29, 0xfe,
    0xb2, 0x55, 0xfd, 0xed, 0xfa, 0x9a, 0x85, 0x58, 0x23, 0xce, 0x5f, 0x74, 0xfc, 0xc0, 0x36, 0xdd,
    0x66, 0xda, 0xff, 0xf0, 0x52, 0x6a, 0x9e, 0xc9, 0x3d, 0x03, 0x59, 0x09, 0x2a, 0x9b, 0x9f, 0x5d,
    0xa6, 0x50, 0x32, 0x22, 0xaf, 0xc3, 0x64, 0x63, 0x1a, 0x96, 0x10, 0x91, 0x04, 0x21, 0x08, 0xbd,
    0x79, 0x40, 0x4d, 0x48, 0xd0, 0xf5, 0x82, 0x7a, 0x8f, 0x37, 0x69, 0x86, 0x1d, 0xa4, 0xb9, 0xc2,
    0xc1, 0xef, 0x65, 0xf2, 0x05, 0xab, 0x7e, 0x0b, 0x4a, 0x3b, 0x89, 0xe4, 0x6c, 0xbf, 0xe8, 0x8b,
    0x06, 0x18, 0x51, 0x14, 0x7f, 0x11, 0x5b, 0x5c, 0xfb, 0x97, 0xe1, 0xcf, 0x15, 0x62, 0x71, 0x70,
    0x54, 0xe2, 0x12, 0xd6, 0xc7, 0xbb, 0x0d, 0x20, 0x5e, 0xdc, 0xe0, 0xd4, 0xf7, 0xcc, 0xc4, 0x2b,
    0xf9, 0xec, 0x2d, 0xf4, 0x6f, 0xb6, 0x99, 0x88, 0x81, 0x5a, 0xd9, 0xca, 0x13, 0xa5, 0xe7, 0x47,
    0xe6, 0x8e, 0x60, 0xe3, 0x3e, 0xb3, 0xf6, 0x72, 0xa2, 0x35, 0xa0, 0xd7, 0xcd, 0xb4, 0x2f, 0x6d,
    0x2c, 0x26, 0x1f, 0x95, 0x87, 0x00, 0xd8, 0x34, 0x3f, 0x17, 0x25, 0x45, 0x27, 0x75, 0x92, 0xb8,
    0xa3, 0xc8, 0xde, 0xeb, 0xf8, 0xf3, 0xdb, 0x0a, 0x98, 0x83, 0x7b, 0xe5, 0xcb, 0x4c, 0x78, 0xd1,
};
/* every output byte starts as its index and is run through the table once per input byte, last input byte first */
void hash_data(const unsigned char *src, DWORD n, unsigned char *dst, DWORD m)
{
    for (DWORD i = 0; i < m; i++) {
        unsigned char h = (unsigned char)i;
        for (DWORD k = n; k--; ) h = hash_table[src[k] ^ h];
        dst[i] = h;
    }
}
} // namespace

/* ------------------------------------------------------------------ exports */

static WINAPI HRESULT tt_ParseURLA(const char *u, PARSEDURL_<char> *p) { return parse_url(u, p); }
static WINAPI HRESULT tt_ParseURLW(const WCHAR *u, PARSEDURL_<WCHAR> *p) { return parse_url(u, p); }
static WINAPI BOOL tt_PathIsURLA(const char *p) { return scheme_len(p) != 0; }
static WINAPI BOOL tt_PathIsURLW(const WCHAR *p) { return scheme_len(p) != 0; }
enum { URLIS_URL_, URLIS_OPAQUE_, URLIS_NOHISTORY_, URLIS_FILEURL_, URLIS_APPLIABLE_, URLIS_DIRECTORY_, URLIS_HASQUERY_ };
template <class C> static BOOL url_is(const C *u, int what)
{
    if (!u) return FALSE;
    int s = url_scheme(u);
    switch (what) {
    case URLIS_URL_: return s >= 0;
    case URLIS_OPAQUE_: return s >= 0 && opaque(s);
    case URLIS_NOHISTORY_: return s >= 0 && ((opaque(s) && s != S_MAILTO) || s == S_RES);
    case URLIS_FILEURL_: return s == S_FILE;
    case URLIS_APPLIABLE_: return FALSE;   /* Win11 26100 kernelbase!UrlIs returns FALSE for URLIS_APPLIABLE */
    case URLIS_DIRECTORY_: {
        size_t n = 0;
        while (u[n] && u[n] != '?' && u[n] != '#') n++;
        if (n && is_slash(u[n - 1])) return TRUE;
        if (!has_host(s) || s == S_FILE) return FALSE;
        const C *h = schr(u, ':') + 1;   /* a host alone is the site's root folder */
        if (!is_slash(h[0]) || !is_slash(h[1])) return FALSE;
        for (h += 2; *h; h++) if (is_slash(*h) || *h == '?' || *h == '#') return FALSE;
        return TRUE;
    }
    case URLIS_HASQUERY_: return schr(u, '?') != nullptr;
    }
    return FALSE;
}
static WINAPI BOOL tt_UrlIsA(const char *u, int what) { return url_is(u, what); }
static WINAPI BOOL tt_UrlIsW(const WCHAR *u, int what) { return url_is(u, what); }
static WINAPI BOOL tt_UrlIsOpaqueA(const char *u) { return url_is(u, URLIS_OPAQUE_); }
static WINAPI BOOL tt_UrlIsOpaqueW(const WCHAR *u) { return url_is(u, URLIS_OPAQUE_); }
static WINAPI BOOL tt_UrlIsNoHistoryA(const char *u) { return url_is(u, URLIS_NOHISTORY_); }
static WINAPI BOOL tt_UrlIsNoHistoryW(const WCHAR *u) { return url_is(u, URLIS_NOHISTORY_); }
static WINAPI HRESULT tt_UrlGetPartA(const char *u, char *o, DWORD *n, DWORD part, DWORD f) { return get_part(u, o, n, part, f, false); }
static WINAPI HRESULT tt_UrlGetPartW(const WCHAR *u, WCHAR *o, DWORD *n, DWORD part, DWORD f) { return get_part(u, o, n, part, f, true); }
static WINAPI HRESULT tt_UrlApplySchemeW(const WCHAR *u, WCHAR *o, DWORD *n, DWORD f)
{
    if (!u || !o || !n || !*n || (f & ~0x1Fu)) return E_INVALIDARG;
    wstr r;
    HRESULT hr = apply_scheme(u, r, f);
    return hr == S_OK ? out_str(r, o, n, S_OK) : hr;
}
static WINAPI HRESULT tt_UrlApplySchemeA(const char *u, char *o, DWORD *n, DWORD f)
{
    if (!u || !o || !n || !*n || (f & ~0x1Fu)) return E_INVALIDARG;
    if (*n > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    wstr w = to_w(u), r;
    HRESULT hr = apply_scheme(w.c_str(), r, f);
    return hr == S_OK ? out_str(to_a(r.c_str()), o, n, S_OK) : hr;
}
/* UrlGetLocation: the "#fragment" of a URL that has a scheme, never for file: */
template <class C> static C *get_location(const C *u)
{
    int s = url_scheme(u);
    if (s < 0 || s == S_FILE) return nullptr;
    return schr(u + scheme_len(u) + 1, '#');
}
static WINAPI const char *tt_UrlGetLocationA(const char *u) { return get_location(u); }
static WINAPI const WCHAR *tt_UrlGetLocationW(const WCHAR *u) { return get_location(u); }
/* UrlCompare: case-sensitive; fIgnoreSlash lets one trailing '/' differ */
template <class C> static int url_compare(const C *a, const C *b, BOOL ignore_slash)
{
    if (!a || !b) return a ? 1 : b ? -1 : 0;
    size_t la = slen(a), lb = slen(b);
    if (ignore_slash) { if (la && a[la - 1] == '/') la--; if (lb && b[lb - 1] == '/') lb--; }
    for (size_t i = 0; i < la && i < lb; i++)
        if (a[i] != b[i]) return (std::make_unsigned_t<C>)a[i] < (std::make_unsigned_t<C>)b[i] ? -1 : 1;
    return la < lb ? -1 : la > lb ? 1 : 0;
}
static WINAPI int tt_UrlCompareA(const char *a, const char *b, BOOL i)
{
    std::string sa, sb;
    bool oom = false;
    if (!a || !b || !tt_peek_guest_astr(a, sa, false, &oom) || !tt_peek_guest_astr(b, sb, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return 0;
    }
    return url_compare(sa.c_str(), sb.c_str(), i);
}
static WINAPI TT_NOSP int tt_UrlCompareW(const WCHAR *a, const WCHAR *b, BOOL i)
{
    if (!a || !b) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -2; }
    size_t la = 0, lb = 0;
    uint16_t ca = 0, cb = 0;
    for (;;) {
        if (!tt_peek_u16(a + la, &ca)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -2; }
        if (!ca) break;
        la++;
    }
    for (;;) {
        if (!tt_peek_u16(b + lb, &cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -2; }
        if (!cb) break;
        lb++;
    }
    if (i) {
        if (la && tt_peek_u16(a + la - 1, &ca) && ca == '/') la--;
        if (lb && tt_peek_u16(b + lb - 1, &cb) && cb == '/') lb--;
    }
    for (size_t k = 0; k < la && k < lb; k++) {
        if (!tt_peek_u16(a + k, &ca) || !tt_peek_u16(b + k, &cb)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return -2;
        }
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return la < lb ? -1 : la > lb ? 1 : 0;
}
static WINAPI HRESULT tt_UrlCreateFromPathW(const WCHAR *p, WCHAR *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!p || !o || !n) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    std::u16string in;
    bool oom = false;
    if (!tt_peek_guest_wstr(p, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr s;
    HRESULT hr = create_from_path((const WCHAR *)in.c_str(), s);
    return out_str(s, o, n, hr);
}
static WINAPI HRESULT tt_UrlCreateFromPathA(const char *p, char *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!p || !o || !n) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    if (cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    std::string in;
    bool oom = false;
    if (!tt_peek_guest_astr(p, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr s;
    HRESULT hr = create_from_path(to_w(in.c_str()).c_str(), s);   /* '\\' can be the second byte of a character */
    return out_str(to_a(s.c_str()), o, n, hr);
}
static WINAPI HRESULT tt_PathCreateFromUrlW(const WCHAR *u, WCHAR *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!u || !o || !n) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    std::u16string in;
    bool oom = false;
    if (!tt_peek_guest_wstr(u, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr s;
    HRESULT hr = path_from_url((const WCHAR *)in.c_str(), s);
    return hr == S_OK ? out_str(s, o, n, S_OK) : hr;
}
static WINAPI HRESULT tt_PathCreateFromUrlA(const char *u, char *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!u || !o || !n) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    std::string in;
    bool oom = false;
    if (!tt_peek_guest_astr(u, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    std::string s;
    HRESULT hr = path_from_url(in.c_str(), s);
    return hr == S_OK ? out_str(s, o, n, S_OK) : hr;
}
/* PathCreateFromUrlAlloc: the path in LocalAlloc'd memory */
static WINAPI HRESULT tt_PathCreateFromUrlAlloc(const WCHAR *u, WCHAR **out, DWORD r)
{
    (void)r;
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (WCHAR *)nullptr)) return E_POINTER;
    if (!u) return E_INVALIDARG;
    std::u16string in;
    bool oom = false;
    if (!tt_peek_guest_wstr(u, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr s;
    HRESULT hr = path_from_url((const WCHAR *)in.c_str(), s);
    if (hr != S_OK) return hr;
    WCHAR *p = (WCHAR *)tt_local_alloc((s.size() + 1) * sizeof(WCHAR), false);
    if (!p) return E_OUTOFMEMORY;
    put(p, s.c_str(), s.size(), s.size() + 1);
    if (!tt_poke(out, p)) {
        SHL_API("kernel32", LocalFree, void *, void *)(p);
        return E_POINTER;
    }
    return S_OK;
}

/* UrlEscape */
static WINAPI HRESULT tt_UrlEscapeW(const WCHAR *url, WCHAR *out, DWORD *len, DWORD flags)
{
    if (!url || !out || !len) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    std::u16string in;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr r;
    escape_into((const WCHAR *)in.c_str(), flags, r);
    return copy_out(r, out, len);
}
static WINAPI HRESULT tt_UrlEscapeA(const char *url, char *out, DWORD *len, DWORD flags)
{
    if (!url || !out || !len) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    if (cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (flags & F_AS_UTF8) return E_NOTIMPL;   /* W only */
    std::string in;
    bool oom = false;
    if (!tt_peek_guest_astr(url, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr r;
    escape_into(to_w(in.c_str()).c_str(), flags, r);   /* through the code page: 0x80 is U+20AC and stays (not "%80") */
    return copy_out(to_a(r.c_str()), out, len);
}
/* UrlUnescape: URL_UNESCAPE_INPLACE writes over the input and ignores out and len */
template <class C> static HRESULT url_unescape(C *url, C *out, DWORD *len, DWORD flags, bool utf8)
{
    if (!url) return E_INVALIDARG;
    bool inplace = (flags & F_UNESCAPE_INPLACE) != 0;
    if (!inplace) {
        if (!out || !len) return E_INVALIDARG;
        DWORD cap = 0;
        if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
        if (!cap) return E_INVALIDARG;
        if (sizeof(C) == 1 && cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    }
    bool oom = false;
    std::basic_string<C> r;
    if constexpr (sizeof(C) == 2) {
        std::u16string in;
        if (!tt_peek_guest_wstr((const WCHAR *)url, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        unescape_into((const C *)in.c_str(), flags, utf8, r);
    } else {
        std::string in;
        if (!tt_peek_guest_astr((const char *)url, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        unescape_into((const C *)in.c_str(), flags, utf8, r);
    }
    if (inplace) return tt_probe_poke_copy(url, r.c_str(), (r.size() + 1) * sizeof(C)) ? S_OK : E_POINTER;
    return copy_out(r, out, len);
}
static WINAPI HRESULT tt_UrlUnescapeW(WCHAR *url, WCHAR *out, DWORD *len, DWORD flags) { return url_unescape(url, out, len, flags, flags & F_AS_UTF8); }
static WINAPI HRESULT tt_UrlUnescapeA(char *url, char *out, DWORD *len, DWORD flags) { return url_unescape(url, out, len, flags, false); }

/* UrlCanonicalize */
static WINAPI HRESULT tt_UrlCanonicalizeW(const WCHAR *url, WCHAR *out, DWORD *len, DWORD flags)
{
    if (!url || !out || !len) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    std::u16string in;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    if (in.empty()) {
        WCHAR z = 0; DWORD zlen = 0;
        if (!tt_probe_poke_copy(out, &z, sizeof z) || !tt_probe_poke_copy(len, &zlen, sizeof zlen)) return E_POINTER;
        return S_OK;
    }
    wstr r;
    canonicalize((const WCHAR *)in.c_str(), flags, r);
    return copy_out(r, out, len);
}
static WINAPI HRESULT tt_UrlCanonicalizeA(const char *url, char *out, DWORD *len, DWORD flags)
{
    if (!url || !out || !len) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (!cap) return E_INVALIDARG;
    if (cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    std::string in;
    bool oom = false;
    if (!tt_peek_guest_astr(url, in, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
    if (in.empty()) {
        char z = 0; DWORD zlen = 0;
        if (!tt_probe_poke_copy(out, &z, sizeof z) || !tt_probe_poke_copy(len, &zlen, sizeof zlen)) return E_POINTER;
        return S_OK;
    }
    wstr r;
    const bool dbcs = tt_acp_dbcs();
    canonicalize((dbcs ? to_w(in.c_str()) : bytes_to_w(in.c_str())).c_str(), flags, r);
    return copy_out(dbcs ? to_a(r.c_str()) : w_to_bytes(r), out, len);
}

/* UrlCombine: out may be NULL to ask for the size (E_POINTER) */
/* no buffer counts as zero units: E_POINTER and the size (bug: a zero-length buffer was bumped to
 * one unit and got a NUL; a NULL buffer with a count "succeeded" with nothing written) */
static WINAPI HRESULT tt_UrlCombineW(const WCHAR *base, const WCHAR *rel, WCHAR *out, DWORD *len, DWORD flags)
{
    if (!base || !rel || !len) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    std::u16string b_in, r_in;
    bool oom = false;
    if (!tt_peek_guest_wstr(base, b_in, false, &oom) || !tt_peek_guest_wstr(rel, r_in, false, &oom))
        return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr pre, r;
    combine((const WCHAR *)b_in.c_str(), (const WCHAR *)r_in.c_str(), flags, pre);
    canonicalize(pre.c_str(), flags & ~F_FILE_USE_PATHURL, r);
    if (!out || r.size() >= cap) {
        DWORD need = (DWORD)r.size() + 1;
        (void)tt_probe_poke_copy(len, &need, sizeof need);
        return E_POINTER;
    }
    if (!tt_probe_poke_copy(out, r.c_str(), (r.size() + 1) * sizeof(WCHAR))) return E_POINTER;
    DWORD written = (DWORD)r.size();
    return tt_probe_poke_copy(len, &written, sizeof written) ? S_OK : E_POINTER;
}
static WINAPI HRESULT tt_UrlCombineA(const char *base, const char *rel, char *out, DWORD *len, DWORD flags)
{
    if (!base || !rel || !len) return E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return E_POINTER;
    if (out && cap > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    std::string b_in, r_in;
    bool oom = false;
    if (!tt_peek_guest_astr(base, b_in, false, &oom) || !tt_peek_guest_astr(rel, r_in, false, &oom))
        return oom ? E_OUTOFMEMORY : E_POINTER;
    wstr pre, r;
    const bool dbcs = tt_acp_dbcs();
    combine((dbcs ? to_w(b_in.c_str()) : bytes_to_w(b_in.c_str())).c_str(),
            (dbcs ? to_w(r_in.c_str()) : bytes_to_w(r_in.c_str())).c_str(), flags, pre);
    canonicalize(pre.c_str(), flags & ~F_FILE_USE_PATHURL, r);
    std::string a = dbcs ? to_a(r.c_str()) : w_to_bytes(r);
    if (!out || a.size() >= cap) {
        DWORD need = (DWORD)a.size() + 1;
        (void)tt_probe_poke_copy(len, &need, sizeof need);
        return E_POINTER;
    }
    if (!tt_probe_poke_copy(out, a.c_str(), a.size() + 1)) return E_POINTER;
    DWORD written = (DWORD)a.size();
    return tt_probe_poke_copy(len, &written, sizeof written) ? S_OK : E_POINTER;
}

/* HashData / UrlHash: the buffers are not checked beyond NULL */
static WINAPI HRESULT tt_HashData(const unsigned char *src, DWORD n, unsigned char *dst, DWORD m)
{
    if (!src || !dst) return E_INVALIDARG;
    hash_data(src, n, dst, m);
    return S_OK;
}
static WINAPI HRESULT tt_UrlHashA(const char *url, unsigned char *dst, DWORD m)
{
    if (!url || (!dst && m)) return E_INVALIDARG;
    hash_data((const unsigned char *)url, (DWORD)slen(url), dst, m);
    return S_OK;
}
/* the W version hashes the ANSI form, so both give the same value for the same URL */
static WINAPI HRESULT tt_UrlHashW(const WCHAR *url, unsigned char *dst, DWORD m)
{
    if (!url || (!dst && m)) return E_INVALIDARG;
    std::string a = to_a(url);
    hash_data((const unsigned char *)a.c_str(), (DWORD)a.size(), dst, m);
    return S_OK;
}

/* UrlFixupW: a URL whose scheme is a misspelt "http", "https", "ftp" or "file" (one letter
 * wrong, missing, doubled or swapped) gets the right one: S_OK. A URL with a known scheme is
 * copied as is (S_OK); anything else is copied and gives S_FALSE. */
static bool one_edit(const wstr &a, const char *b)
{
    size_t la = a.size(), lb = slen(b), i = 0;
    while (i < la && i < lb && a[i] == (WCHAR)b[i]) i++;
    if (i == la && i == lb) return false;   /* equal: not a misspelling */
    auto tail = [&](size_t ia, size_t ib) { while (ia < la && ib < lb && a[ia] == (WCHAR)b[ib]) { ia++; ib++; } return ia == la && ib == lb; };
    if (la == lb && (tail(i + 1, i + 1) || (i + 1 < la && a[i] == (WCHAR)b[i + 1] && a[i + 1] == (WCHAR)b[i] && tail(i + 2, i + 2)))) return true;
    if (la == lb + 1 && tail(i + 1, i)) return true;
    if (la + 1 == lb && tail(i, i + 1)) return true;
    return false;
}
static WINAPI HRESULT tt_UrlFixupW(const WCHAR *url, WCHAR *out, DWORD max)
{
    if (!url || !out) return E_INVALIDARG;
    bool oom = false;
    std::u16string u16;
    if (!tt_peek_guest_wstr(url, u16, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    wstr r;
    if (!tt::try_str_reserve(r, u16.size())) return E_OUTOFMEMORY;
    r.assign((const WCHAR *)u16.data(), u16.size());
    HRESULT hr = S_FALSE;
    const WCHAR *u = r.c_str();
    const WCHAR *colon = schr(u, ':');
    if (colon && colon > u) {
        size_t sl = scheme_len(u);
        if (sl && scheme_id(u, sl) != S_UNKNOWN) hr = S_OK;
        else if ((size_t)(colon - u) <= 6u) {
            wstr s;
            for (const WCHAR *p = u; p < colon; p++) s += ascii_lower(*p);
            static const char *const known[] = { "http", "https", "ftp", "file" };
            for (const char *k : known) {
                if (one_edit(s, k)) {
                    size_t klen = slen(k);
                    wstr fixed;
                    if (!tt::try_str_reserve(fixed, klen + (r.size() - (size_t)(colon - u))))
                        return E_OUTOFMEMORY;
                    fixed = L<WCHAR>(k);
                    fixed.append(colon);
                    r.swap(fixed);
                    hr = S_OK;
                    break;
                }
            }
        }
    }
    if (!max || r.size() >= max) return hr == S_OK ? E_POINTER : S_FALSE;
    if (!tt_probe_poke_copy(out, r.c_str(), (r.size() + 1) * sizeof(WCHAR))) return E_POINTER;
    return hr;
}

TT_EXPORTS("shlwapi", shlwapi_url,
    TT_X(ParseURLA), TT_X(ParseURLW), TT_X(PathIsURLA), TT_X(PathIsURLW),
    TT_X(UrlIsA), TT_X(UrlIsW), TT_X(UrlIsOpaqueA), TT_X(UrlIsOpaqueW),
    TT_X(UrlIsNoHistoryA), TT_X(UrlIsNoHistoryW), TT_X(UrlGetPartA), TT_X(UrlGetPartW),
    TT_X(UrlApplySchemeA), TT_X(UrlApplySchemeW), TT_X(UrlGetLocationA), TT_X(UrlGetLocationW),
    TT_X(UrlCompareA), TT_X(UrlCompareW), TT_X(UrlCreateFromPathA), TT_X(UrlCreateFromPathW),
    TT_X(PathCreateFromUrlA), TT_X(PathCreateFromUrlW), TT_X(PathCreateFromUrlAlloc),
    TT_X(UrlEscapeA), TT_X(UrlEscapeW), TT_X(UrlUnescapeA), TT_X(UrlUnescapeW),
    TT_X(UrlCanonicalizeA), TT_X(UrlCanonicalizeW), TT_X(UrlCombineA), TT_X(UrlCombineW),
    TT_X(UrlHashA), TT_X(UrlHashW), TT_X(HashData), TT_X(UrlFixupW))
