/*
 * shlwapi URL helpers, ANSI and Unicode: ParseURL, PathIsURL, UrlIs (UrlIsOpaque, UrlIsNoHistory),
 * UrlGetPart, UrlApplyScheme, UrlGetLocation, UrlCompare, UrlCreateFromPath, PathCreateFromUrl
 * (and PathCreateFromUrlAlloc). UrlEscape/UrlUnescape live in src/shlwapi.cpp. The rules follow
 * Windows as observed by Wine's conformance tests (url.c, path.c).
 */
#include "shlwapi_int.h"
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
    if (s.size() + 1 > *len) { *len = (DWORD)s.size() + 1; return E_POINTER; }
    put(out, s.c_str(), s.size(), *len);
    *len = (DWORD)s.size();
    return ok;
}

enum { PART_SCHEME = 1, PART_HOSTNAME, PART_USERNAME, PART_PASSWORD, PART_PORT, PART_QUERY, PARTFLAG_KEEPSCHEME = 1 };
/* UrlGetPart: E_FAIL when the URL has no such part at all, E_INVALIDARG when the authority lacks it,
 * S_FALSE (A; S_OK for W) and an empty string when it is there but empty */
template <class C> HRESULT get_part(const C *url, C *out, DWORD *len, DWORD part, DWORD flags, bool wide)
{
    typedef std::basic_string<C> S;
    if (!url || !out || !len || !*len) return E_INVALIDARG;
    if (part < PART_SCHEME || part > PART_QUERY) return E_INVALIDARG;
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
                size_t uc = user.find(':'), hc = host.find(':');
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
/* the prefix for "www.x" style names: HKLM ...\CurrentVersion\URL\Prefixes, else Windows' defaults */
wstr guess_prefix(const wstr &u)
{
    size_t dot = u.find('.');
    if (dot == wstr::npos || !dot) return wstr();
    wstr name = u.substr(0, dot);
    WCHAR v[64]; DWORD n = sizeof v - 2;
    if (!SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)(
            (HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\URL\\Prefixes", name.c_str(), 2, nullptr, v, &n))
        return wstr(v);
    static const char *const def[][2] = { { "www", "http://" }, { "ftp", "ftp://" }, { "gopher", "gopher://" }, { "home", "http://" }, { "mosaic", "http://" } };
    for (auto &d : def) if (!sicmp(name.c_str(), L<WCHAR>(d[0]).c_str())) return L<WCHAR>(d[1]);
    return wstr();
}
wstr default_prefix()
{
    WCHAR v[64]; DWORD n = sizeof v - 2;
    if (!SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)(
            (HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\URL\\DefaultPrefix", nullptr, 2, nullptr, v, &n))
        return wstr(v);
    return L<WCHAR>("http://");
}
HRESULT apply_scheme(const WCHAR *url, wstr &res, DWORD flags)
{
    wstr u = url;
    if (scheme_len(url) && !(flags & APPLY_FORCEAPPLY)) return S_FALSE;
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

/* UrlCreateFromPath: "file:" URLs; spaces, '%' and '#' escaped */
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
        else if (c == ' ' || c == '%' || c == '#') {
            static const char hex[] = "0123456789ABCDEF";
            res += (C)'%'; res += (C)hex[(unsigned)c >> 4]; res += (C)hex[c & 15];
        } else res += c;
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
    if (unescape) {
        auto hex = [](C c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
        S u;
        for (size_t i = 0; i < body.size(); i++) {
            if (body[i] == '%' && i + 2 < body.size() && hex(body[i + 1]) >= 0 && hex(body[i + 2]) >= 0) {
                u += (C)(hex(body[i + 1]) * 16 + hex(body[i + 2])); i += 2;
            } else u += body[i];
        }
        body.swap(u);
    }
    res = prefix + body;
    return S_OK;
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
    case URLIS_NOHISTORY_: return s >= 0 && (opaque(s) || s == S_RES);
    case URLIS_FILEURL_: return s == S_FILE;
    case URLIS_APPLIABLE_: { wstr r; wstr w; for (const C *c = u; *c; c++) w += (WCHAR)(std::make_unsigned_t<C>)*c; return apply_scheme(w.c_str(), r, APPLY_GUESSSCHEME | APPLY_GUESSFILE) == S_OK; }
    case URLIS_DIRECTORY_: { size_t n = slen(u); return n && is_slash(u[n - 1]); }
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
    if (!u || !o || !n) return E_INVALIDARG;
    wstr r;
    HRESULT hr = apply_scheme(u, r, f);
    return hr == S_OK ? out_str(r, o, n, S_OK) : hr;
}
static WINAPI HRESULT tt_UrlApplySchemeA(const char *u, char *o, DWORD *n, DWORD f)
{
    if (!u || !o || !n) return E_INVALIDARG;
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
static WINAPI int tt_UrlCompareA(const char *a, const char *b, BOOL i) { return url_compare(a, b, i); }
static WINAPI int tt_UrlCompareW(const WCHAR *a, const WCHAR *b, BOOL i) { return url_compare(a, b, i); }
static WINAPI HRESULT tt_UrlCreateFromPathW(const WCHAR *p, WCHAR *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!p || !o || !n) return E_INVALIDARG;
    wstr s;
    HRESULT hr = create_from_path(p, s);
    return out_str(s, o, n, hr);
}
static WINAPI HRESULT tt_UrlCreateFromPathA(const char *p, char *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!p || !o || !n) return E_INVALIDARG;
    std::string s;
    HRESULT hr = create_from_path(p, s);
    return out_str(s, o, n, hr);
}
static WINAPI HRESULT tt_PathCreateFromUrlW(const WCHAR *u, WCHAR *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!u || !o || !n) return E_INVALIDARG;
    wstr s;
    HRESULT hr = path_from_url(u, s);
    return hr == S_OK ? out_str(s, o, n, S_OK) : hr;
}
static WINAPI HRESULT tt_PathCreateFromUrlA(const char *u, char *o, DWORD *n, DWORD r)
{
    (void)r;
    if (!u || !o || !n) return E_INVALIDARG;
    std::string s;
    HRESULT hr = path_from_url(u, s);
    return hr == S_OK ? out_str(s, o, n, S_OK) : hr;
}
/* PathCreateFromUrlAlloc: the path in LocalAlloc'd memory */
static WINAPI HRESULT tt_PathCreateFromUrlAlloc(const WCHAR *u, WCHAR **out, DWORD r)
{
    (void)r;
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!u) return E_INVALIDARG;
    wstr s;
    HRESULT hr = path_from_url(u, s);
    if (hr != S_OK) return hr;
    WCHAR *p = (WCHAR *)tt_local_alloc((s.size() + 1) * sizeof(WCHAR), false);
    if (!p) return E_OUTOFMEMORY;
    put(p, s.c_str(), s.size(), s.size() + 1);
    *out = p;
    return S_OK;
}

#define AW(n) TT_X(n##A), TT_X(n##W)
TT_EXPORTS("shlwapi", shlwapi_url,
    AW(ParseURL), AW(PathIsURL), AW(UrlIs), AW(UrlIsOpaque), AW(UrlIsNoHistory), AW(UrlGetPart), AW(UrlApplyScheme), AW(UrlGetLocation),
    AW(UrlCompare), AW(UrlCreateFromPath), AW(PathCreateFromUrl), TT_X(PathCreateFromUrlAlloc))
