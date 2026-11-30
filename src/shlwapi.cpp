/*
 * shlwapi: Path*, Str*, SH* registry helpers, color conversion, IsOS, SHStrDup, QISearch,
 * file and memory IStreams; plus user32's wsprintf family (same formatting engine).
 * Path functions keep the classic MAX_PATH contracts (buffers of 260 characters).
 */
#include "titania.h"
#include "com.h"
#include "istream.h"
#include <wctype.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <dirent.h>
#include <stdarg.h>
#include <string>
#include <vector>

namespace {
constexpr size_t MAXP = 260;
typedef std::u16string ws;
ws W(const WCHAR *s) { return s ? ws((const char16_t *)s) : ws(); }
void put(WCHAR *dst, const ws &s, size_t cap = MAXP) { size_t n = s.size() < cap ? s.size() : cap - 1; memcpy(dst, s.data(), n * 2); dst[n] = 0; }
bool is_sep(char16_t c) { return c == u'\\' || c == u'/'; }
char16_t lo(char16_t c) { return (char16_t)towlower(c); }
bool ieq(const ws &a, const ws &b) { if (a.size() != b.size()) return false; for (size_t i = 0; i < a.size(); i++) if (lo(a[i]) != lo(b[i])) return false; return true; }
size_t root_len(const ws &p)
{
    if (p.size() >= 2 && p[1] == u':') return p.size() >= 3 && is_sep(p[2]) ? 3 : 2;
    if (p.size() >= 2 && is_sep(p[0]) && is_sep(p[1])) {   /* \\server\share\ */
        size_t a = p.find_first_of(u"\\/", 2); if (a == ws::npos) return p.size();
        size_t b = p.find_first_of(u"\\/", a + 1); return b == ws::npos ? p.size() : b + 1;
    }
    if (!p.empty() && is_sep(p[0])) return 1;
    return 0;
}
size_t file_part(const ws &p) { size_t r = root_len(p), i = p.size(); while (i > r && !is_sep(p[i - 1])) i--; return i; }
size_t ext_pos(const ws &p) { size_t f = file_part(p); size_t d = p.rfind(u'.'); return d == ws::npos || d < f || p.find(u' ', d) != ws::npos ? p.size() : d; }
ws canon(const ws &in)
{
    size_t r = root_len(in);
    ws root = in.substr(0, r), rest = in.substr(r);
    std::vector<ws> segs; size_t i = 0;
    bool trailing = !rest.empty() && is_sep(rest.back());
    while (i <= rest.size()) {
        size_t e = rest.find_first_of(u"\\/", i); if (e == ws::npos) e = rest.size();
        ws s = rest.substr(i, e - i);
        if (s == u"..") { if (!segs.empty()) segs.pop_back(); }
        else if (!s.empty() && s != u".") segs.push_back(s);
        i = e + 1;
    }
    ws out = root;
    for (size_t k = 0; k < segs.size(); k++) { if (k) out += u'\\'; out += segs[k]; }
    if (trailing && !segs.empty()) out += u'\\';
    if (out.empty()) out = u"\\";
    for (auto &c : out) if (c == u'/') c = u'\\';
    return out;
}
char *unix_of(const WCHAR *p) { char *u = tt_w2u(p, -1); char *x = tt_win_to_unix(u); free(u); return x; }
/* A wrappers: convert in, call W, convert back (buffers of MAX_PATH) */
template <class F> BOOL a_inplace(char *p, F f)
{
    if (!p) return FALSE;
    WCHAR *w = tt_u2w(p, -1), buf[MAXP + 2]; put(buf, W(w)); free(w);
    BOOL r = f(buf);
    char *u = tt_w2u(buf, -1); snprintf(p, MAXP, "%s", u); free(u);
    return r;
}
} // namespace

/* ------------------------------------------------------------------ Path* */

static WINAPI BOOL tt_PathFileExistsW(const WCHAR *p)
{
    if (!p) return FALSE;
    char *u = unix_of(p); bool ok = u && access(u, F_OK) == 0; free(u);
    return ok;
}
static WINAPI BOOL tt_PathFileExistsA(const char *p) { if (!p) return FALSE; WCHAR *w = tt_u2w(p, -1); BOOL r = tt_PathFileExistsW(w); free(w); return r; }
static WINAPI BOOL tt_PathIsDirectoryW(const WCHAR *p)
{
    if (!p) return FALSE;
    char *u = unix_of(p); struct stat st; bool d = u && !stat(u, &st) && S_ISDIR(st.st_mode); free(u);
    return d ? 0x10 : FALSE;   /* FILE_ATTRIBUTE_DIRECTORY */
}
static WINAPI BOOL tt_PathIsDirectoryA(const char *p) { if (!p) return FALSE; WCHAR *w = tt_u2w(p, -1); BOOL r = tt_PathIsDirectoryW(w); free(w); return r; }
static WINAPI BOOL tt_PathIsDirectoryEmptyW(const WCHAR *p)
{
    char *u = p ? unix_of(p) : NULL; if (!u) return FALSE;
    std::string cmd = u; free(u);
    DIR *d = opendir(cmd.c_str()); if (!d) return FALSE;
    bool empty = true; for (struct dirent *e; (e = readdir(d));) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) { empty = false; break; }
    closedir(d);
    return empty;
}
static WINAPI WCHAR *tt_PathFindFileNameW(const WCHAR *p) { if (!p) return NULL; ws s = W(p); size_t f = file_part(s); if (f == s.size() && f > 0 && is_sep(s[f - 1])) { size_t e = f - 1; while (e > 0 && !is_sep(s[e - 1])) e--; return (WCHAR *)p + e; } return (WCHAR *)p + f; }
static WINAPI char *tt_PathFindFileNameA(const char *p) { if (!p) return NULL; const char *r = p; for (const char *s = p; *s; s++) if ((*s == '\\' || *s == '/' || *s == ':') && s[1]) r = s + 1; return (char *)r; }
static WINAPI WCHAR *tt_PathFindExtensionW(const WCHAR *p) { if (!p) return NULL; ws s = W(p); return (WCHAR *)p + ext_pos(s); }
static WINAPI char *tt_PathFindExtensionA(const char *p) { if (!p) return NULL; const char *d = NULL; for (const char *s = p; *s; s++) { if (*s == '\\' || *s == ' ') d = NULL; else if (*s == '.') d = s; } return (char *)(d ? d : p + strlen(p)); }
static WINAPI WCHAR *tt_PathFindNextComponentW(const WCHAR *p)
{
    if (!p || !*p) return NULL;
    const WCHAR *s = p; while (*s && *s != '\\') s++;
    return (WCHAR *)(*s ? s + 1 : s);
}
static WINAPI BOOL tt_PathRemoveFileSpecW(WCHAR *p)
{
    if (!p) return FALSE;
    ws s = W(p); size_t r = root_len(s), f = file_part(s);
    if (f == s.size() && f > r) { s.pop_back(); f = file_part(s); }   /* trailing separator */
    if (f <= r) { if (s.size() == r) return FALSE; put(p, s.substr(0, r)); return TRUE; }
    put(p, s.substr(0, f - 1 >= r ? f - 1 : r));
    return TRUE;
}
static WINAPI BOOL tt_PathRemoveFileSpecA(char *p) { return a_inplace(p, tt_PathRemoveFileSpecW); }
static WINAPI void tt_PathStripPathW(WCHAR *p) { if (!p) return; WCHAR *f = tt_PathFindFileNameW(p); if (f != p) memmove(p, f, (tt_wcslen(f) + 1) * 2); }
static WINAPI void tt_PathStripPathA(char *p) { if (!p) return; char *f = tt_PathFindFileNameA(p); if (f != p) memmove(p, f, strlen(f) + 1); }
static WINAPI void tt_PathRemoveExtensionW(WCHAR *p) { if (p) *tt_PathFindExtensionW(p) = 0; }
static WINAPI void tt_PathRemoveExtensionA(char *p) { if (p) *tt_PathFindExtensionA(p) = 0; }
static WINAPI BOOL tt_PathRenameExtensionW(WCHAR *p, const WCHAR *ext)
{
    if (!p || !ext) return FALSE;
    ws s = W(p); s = s.substr(0, ext_pos(s)) + W(ext);
    if (s.size() >= MAXP) return FALSE;
    put(p, s); return TRUE;
}
static WINAPI BOOL tt_PathAddExtensionW(WCHAR *p, const WCHAR *ext)
{
    if (!p) return FALSE;
    ws s = W(p); if (ext_pos(s) != s.size()) return FALSE;
    s += ext ? W(ext) : ws(u".exe");
    if (s.size() >= MAXP) return FALSE;
    put(p, s); return TRUE;
}
static WINAPI WCHAR *tt_PathAddBackslashW(WCHAR *p)
{
    if (!p) return NULL;
    size_t n = tt_wcslen(p);
    if (n && p[n - 1] != '\\') { if (n + 1 >= MAXP) return NULL; p[n++] = '\\'; p[n] = 0; }
    return p + n;
}
static WINAPI char *tt_PathAddBackslashA(char *p) { if (!p) return NULL; size_t n = strlen(p); if (n && p[n - 1] != '\\') { if (n + 1 >= MAXP) return NULL; p[n++] = '\\'; p[n] = 0; } return p + n; }
static WINAPI WCHAR *tt_PathRemoveBackslashW(WCHAR *p)
{
    if (!p) return NULL;
    size_t n = tt_wcslen(p);
    if (n && p[n - 1] == '\\' && n > root_len(W(p))) p[--n] = 0;
    return p + (n ? n - 1 : 0);
}
static WINAPI BOOL tt_PathIsRelativeW(const WCHAR *p) { if (!p || !*p) return TRUE; return !(p[0] == '\\' || (p[0] && p[1] == ':')); }
static WINAPI BOOL tt_PathIsRelativeA(const char *p) { if (!p || !*p) return TRUE; return !(p[0] == '\\' || (p[0] && p[1] == ':')); }
static WINAPI BOOL tt_PathIsRootW(const WCHAR *p)
{
    if (!p || !*p) return FALSE;
    ws s = W(p); size_t r = root_len(s);
    if (s.size() >= 2 && is_sep(s[0]) && is_sep(s[1])) return r == s.size() && s.find_first_of(u"\\/", s.find_first_of(u"\\/", 2) + 1) == ws::npos;
    return r == s.size() && (r == 1 || r == 3);
}
static WINAPI BOOL tt_PathIsUNCW(const WCHAR *p) { return p && p[0] == '\\' && p[1] == '\\' && p[2] != '?'; }
static WINAPI BOOL tt_PathIsUNCA(const char *p) { return p && p[0] == '\\' && p[1] == '\\' && p[2] != '?'; }
static WINAPI BOOL tt_PathIsNetworkPathW(const WCHAR *p) { return tt_PathIsUNCW(p); }
static WINAPI BOOL tt_PathIsNetworkPathA(const char *p) { return tt_PathIsUNCA(p); }
static WINAPI BOOL tt_PathIsURLW(const WCHAR *p) { if (!p) return FALSE; const WCHAR *c = p; while (*c && (iswalnum(*c) || *c == '+' || *c == '-' || *c == '.')) c++; return c - p > 1 && *c == ':' && c[1] != 0; }
static WINAPI BOOL tt_PathIsFileSpecW(const WCHAR *p) { if (!p) return FALSE; for (; *p; p++) if (*p == '\\' || *p == ':') return FALSE; return TRUE; }
static WINAPI WCHAR *tt_PathSkipRootW(const WCHAR *p) { if (!p) return NULL; size_t r = root_len(W(p)); return r ? (WCHAR *)p + r : NULL; }
static WINAPI BOOL tt_PathStripToRootW(WCHAR *p) { if (!p) return FALSE; ws s = W(p); size_t r = root_len(s); if (!r) return FALSE; p[r] = 0; return TRUE; }
static WINAPI BOOL tt_PathStripToRootA(char *p)
{
    if (!p) return FALSE;
    WCHAR *w = tt_u2w(p, -1);
    BOOL r = tt_PathStripToRootW(w);
    if (r) { char *u = tt_w2u(w, -1); strcpy(p, u); free(u); }
    free(w);
    return r;
}
/* UrlEscape: percent-encode unsafe characters; the query/fragment stays as is unless
 * URL_ESCAPE_SEGMENT_ONLY (0x2000); URL_ESCAPE_PERCENT (0x1000) also encodes '%',
 * URL_ESCAPE_SPACES_ONLY (0x4000000) encodes only spaces */
static WINAPI LONG tt_UrlEscapeW(const WCHAR *url, WCHAR *out, DWORD *len, DWORD flags)
{
    if (!url || !out || !len) return (LONG)0x80070057;
    bool seg = flags & 0x2000, pct = flags & 0x1000, spaces = flags & 0x4000000;
    ws r; bool in_query = false;
    for (const WCHAR *p = url; *p; p++) {
        WCHAR c = *p;
        if (!seg && (c == '?' || c == '#')) in_query = true;
        bool unsafe = spaces ? c == ' ' : (c <= 0x20 || c >= 0x7F || c == '"' || c == '<' || c == '>' || c == '\\' || c == '^' || c == '`' ||
                                           c == '{' || c == '|' || c == '}' || (pct && c == '%') || (seg && (c == '/' || c == '?' || c == '#')));
        if (in_query && !seg && c != ' ') unsafe = false;
        if (!unsafe) { r += (char16_t)c; continue; }
        char buf[16]; int n;
        if (c < 0x80) n = snprintf(buf, sizeof buf, "%%%02X", c);
        else {   /* UTF-8 bytes */
            char u8[8]; WCHAR one[2] = { c, 0 }; char *t = tt_w2u(one, 1); snprintf(u8, sizeof u8, "%s", t); free(t);
            n = 0; for (char *q = u8; *q; q++) n += snprintf(buf + n, sizeof buf - n, "%%%02X", (unsigned char)*q);
        }
        for (int k = 0; k < n; k++) r += (char16_t)buf[k];
    }
    if (r.size() + 1 > *len) { *len = (DWORD)r.size() + 1; return (LONG)0x80004003; }   /* E_POINTER */
    memcpy(out, r.c_str(), (r.size() + 1) * 2);
    *len = (DWORD)r.size();
    return 0;
}
static WINAPI LONG tt_UrlEscapeA(const char *url, char *out, DWORD *len, DWORD flags)
{
    if (!url || !out || !len) return (LONG)0x80070057;
    WCHAR *w = tt_u2w(url, -1);
    WCHAR tmp[4096]; DWORD n = 4096;
    LONG hr = tt_UrlEscapeW(w, tmp, &n, flags);
    free(w);
    if (hr) return hr;
    char *u = tt_w2u(tmp, -1);
    size_t l = strlen(u);
    if (l + 1 > *len) { *len = (DWORD)l + 1; free(u); return (LONG)0x80004003; }
    memcpy(out, u, l + 1); *len = (DWORD)l; free(u);
    return 0;
}
/* UrlUnescape: %XX -> the character with that code (each escape one byte in the A version, one WCHAR
 * in the W version; URL_UNESCAPE_AS_UTF8 (0x40000, W only) decodes runs of escapes as UTF-8).
 * URL_DONT_UNESCAPE_EXTRA_INFO (0x2000000) stops at '?' or '#'; URL_UNESCAPE_INPLACE (0x100000)
 * writes over the input and ignores out/len. A too small buffer gives E_POINTER with the size
 * needed (with the NUL) in *len; on success *len is the length without it. */
template <typename C> static LONG url_unescape(C *url, C *out, DWORD *len, DWORD flags, bool utf8)
{
    if (!url) return (LONG)0x80070057;
    bool inplace = flags & 0x100000, extra = flags & 0x2000000;
    if (!inplace && (!out || !len)) return (LONG)0x80070057;
    auto hex = [](C c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    auto esc = [&](const C *p) { return p[0] == '%' && hex(p[1]) >= 0 && hex(p[2]) >= 0 ? hex(p[1]) * 16 + hex(p[2]) : -1; };
    std::basic_string<C> r;
    bool stop = false;
    for (const C *p = url; *p; ) {
        if (extra && (*p == '?' || *p == '#')) stop = true;
        int b = stop ? -1 : esc(p);
        if (b < 0) { r += *p++; continue; }
        if (utf8 && b >= 0xC2 && b <= 0xF4) {   /* a UTF-8 sequence of escapes */
            int n = b >= 0xF0 ? 3 : b >= 0xE0 ? 2 : 1, k = 0;
            uint32_t cp = (uint32_t)b & (0x3F >> n);
            for (; k < n; k++) { int c = esc(p + 3 * (k + 1)); if (c < 0x80 || c > 0xBF) break; cp = cp << 6 | (uint32_t)(c & 0x3F); }
            if (k == n && cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF) && cp >= (n == 1 ? 0x80u : n == 2 ? 0x800u : 0x10000u)) {
                if (cp >= 0x10000) { r += (C)(0xD800 + ((cp - 0x10000) >> 10)); r += (C)(0xDC00 + ((cp - 0x10000) & 0x3FF)); }
                else r += (C)cp;
                p += 3 * (n + 1);
                continue;
            }
        }
        r += (utf8 && b >= 0x80) ? (C)0xFFFD : (C)b;
        p += 3;
    }
    if (inplace) { memcpy(url, r.c_str(), (r.size() + 1) * sizeof(C)); return 0; }
    if (r.size() + 1 > *len) { *len = (DWORD)r.size() + 1; return (LONG)0x80004003; }   /* E_POINTER */
    memcpy(out, r.c_str(), (r.size() + 1) * sizeof(C));
    *len = (DWORD)r.size();
    return 0;
}
static WINAPI LONG tt_UrlUnescapeW(WCHAR *url, WCHAR *out, DWORD *len, DWORD flags)
{ return url_unescape<char16_t>((char16_t *)url, (char16_t *)out, len, flags, flags & 0x40000); }
static WINAPI LONG tt_UrlUnescapeA(char *url, char *out, DWORD *len, DWORD flags) { return url_unescape<char>(url, out, len, flags, false); }
static WINAPI int tt_PathGetDriveNumberW(const WCHAR *p) { if (p && iswalpha(p[0]) && p[1] == ':') return towupper(p[0]) - 'A'; return -1; }
static WINAPI WCHAR *tt_PathBuildRootW(WCHAR *p, int d) { if (!p || d < 0 || d > 25) return p; p[0] = (WCHAR)('A' + d); p[1] = ':'; p[2] = '\\'; p[3] = 0; return p; }
static WINAPI BOOL tt_PathIsSameRootW(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return FALSE;
    ws x = W(a), y = W(b); size_t r = root_len(x);
    return r && root_len(y) == r && ieq(x.substr(0, r), y.substr(0, r));
}
static WINAPI BOOL tt_PathCanonicalizeW(WCHAR *out, const WCHAR *in) { if (!out || !in) return FALSE; ws c = canon(W(in)); if (c.size() >= MAXP) return FALSE; put(out, c); return TRUE; }
static WINAPI BOOL tt_PathCanonicalizeA(char *out, const char *in)
{
    if (!out || !in) return FALSE;
    WCHAR *w = tt_u2w(in, -1), buf[MAXP]; BOOL r = tt_PathCanonicalizeW(buf, w); free(w);
    if (r) { char *u = tt_w2u(buf, -1); snprintf(out, MAXP, "%s", u); free(u); }
    return r;
}
static WINAPI WCHAR *tt_PathCombineW(WCHAR *out, const WCHAR *dir, const WCHAR *file)
{
    if (!out || (!dir && !file)) return NULL;
    ws d = W(dir), f = W(file), r;
    if (!f.empty() && (root_len(f) == 3 || (f.size() > 1 && is_sep(f[0]) && is_sep(f[1])))) r = f;   /* absolute */
    else if (!f.empty() && is_sep(f[0])) r = d.substr(0, root_len(d) >= 2 ? 2 : 0) + f;            /* root-relative */
    else { r = d; if (!r.empty() && !is_sep(r.back()) && !f.empty()) r += u'\\'; r += f; }
    ws c = canon(r);
    if (c.size() >= MAXP) { out[0] = 0; return NULL; }
    put(out, c);
    return out;
}
static WINAPI char *tt_PathCombineA(char *out, const char *dir, const char *file)
{
    if (!out) return NULL;
    WCHAR *d = dir ? tt_u2w(dir, -1) : NULL, *f = file ? tt_u2w(file, -1) : NULL, buf[MAXP];
    WCHAR *r = tt_PathCombineW(buf, d, f); free(d); free(f);
    if (!r) { out[0] = 0; return NULL; }
    char *u = tt_w2u(buf, -1); snprintf(out, MAXP, "%s", u); free(u);
    return out;
}
static WINAPI BOOL tt_PathAppendW(WCHAR *p, const WCHAR *more)
{
    if (!p || !more) return FALSE;
    while (*more == '\\') more++;
    WCHAR buf[MAXP]; ws base = W(p);
    if (!tt_PathCombineW(buf, base.empty() ? NULL : p, more)) return FALSE;
    put(p, W(buf)); return TRUE;
}
static WINAPI BOOL tt_PathAppendA(char *p, const char *more)
{
    if (!p || !more) return FALSE;
    WCHAR *m = tt_u2w(more, -1);
    BOOL r = a_inplace(p, [&](WCHAR *b) { return tt_PathAppendW(b, m); });
    free(m);
    return r;
}
static WINAPI BOOL tt_PathQuoteSpaces2(WCHAR *p)
{
    if (!p) return FALSE;
    ws s = W(p); if (s.find(u' ') == ws::npos || (s.size() > 1 && s[0] == u'"')) return FALSE;
    if (s.size() + 2 >= MAXP) return FALSE;
    put(p, u"\"" + s + u"\""); return TRUE;
}
static WINAPI void tt_PathUnquoteSpacesW(WCHAR *p)
{
    if (!p) return;
    size_t n = tt_wcslen(p);
    if (n >= 2 && p[0] == '"' && p[n - 1] == '"') { memmove(p, p + 1, (n - 2) * 2); p[n - 2] = 0; }
}
static WINAPI WCHAR *tt_PathGetArgsW(const WCHAR *p)
{
    if (!p) return NULL;
    bool q = false;
    for (; *p; p++) { if (*p == '"') q = !q; else if (*p == ' ' && !q) return (WCHAR *)p + 1; }
    return (WCHAR *)p;
}
static WINAPI void tt_PathRemoveArgsW(WCHAR *p)
{
    if (!p) return;
    WCHAR *a = tt_PathGetArgsW(p);
    if (*a) { a[-1] = 0; } else { size_t n = tt_wcslen(p); while (n && p[n - 1] == ' ') p[--n] = 0; }
}
static WINAPI void tt_PathRemoveBlanksW(WCHAR *p)
{
    if (!p) return;
    WCHAR *s = p; while (*s == ' ') s++;
    size_t n = tt_wcslen(s); while (n && s[n - 1] == ' ') n--;
    memmove(p, s, n * 2); p[n] = 0;
}
static WINAPI BOOL tt_PathMatchSpecW(const WCHAR *file, const WCHAR *spec)
{
    if (!file || !spec) return FALSE;
    char *f = tt_w2u(file, -1), *s = tt_w2u(spec, -1);
    std::string fn = f; for (auto &c : fn) c = (char)tolower((unsigned char)c);
    bool m = false;
    for (char *tok = strtok(s, ";"); tok && !m; tok = strtok(NULL, ";")) {
        while (*tok == ' ') tok++;
        std::string pat = tok; for (auto &c : pat) c = (char)tolower((unsigned char)c);
        if (pat == "*.*") pat = "*";
        m = fnmatch(pat.c_str(), fn.c_str(), FNM_NOESCAPE) == 0;
    }
    free(f); free(s);
    return m;
}
static WINAPI BOOL tt_PathMatchSpecA(const char *file, const char *spec)
{
    WCHAR *f = file ? tt_u2w(file, -1) : NULL, *s = spec ? tt_u2w(spec, -1) : NULL;
    BOOL r = tt_PathMatchSpecW(f, s); free(f); free(s); return r;
}
static WINAPI LONG tt_PathMatchSpecExW(const WCHAR *file, const WCHAR *spec, DWORD flags) { (void)flags; return tt_PathMatchSpecW(file, spec) ? S_OK : S_FALSE; }
static WINAPI int tt_PathCommonPrefixW(const WCHAR *a, const WCHAR *b, WCHAR *out)
{
    if (out) out[0] = 0;
    if (!a || !b) return 0;
    ws x = W(a), y = W(b); size_t last = 0, i = 0;
    for (; i < x.size() && i < y.size() && lo(x[i]) == lo(y[i]); i++) if (x[i] == u'\\') last = i;
    if (i == x.size() && (i == y.size() || y[i] == u'\\')) last = i;
    else if (i == y.size() && x[i] == u'\\') last = i;
    if (last == 2 && x.size() > 1 && x[1] == u':') last = 3;
    if (out && last) put(out, x.substr(0, last));
    return (int)last;
}
static WINAPI BOOL tt_PathIsPrefixW(const WCHAR *prefix, const WCHAR *path) { return prefix && path && tt_PathCommonPrefixW(prefix, path, NULL) == (int)tt_wcslen(prefix); }
static WINAPI BOOL tt_PathRelativePathToW(WCHAR *out, const WCHAR *from, DWORD fattr, const WCHAR *to, DWORD tattr)
{
    if (!out || !from || !to) return FALSE;
    out[0] = 0;
    ws f = W(from), t = W(to);
    if (!(fattr & 0x10)) f = f.substr(0, file_part(f));
    if (!f.empty() && !is_sep(f.back())) f += u'\\';
    (void)tattr;
    size_t r = root_len(f);
    if (!r || root_len(t) != r || !ieq(f.substr(0, r), t.substr(0, r))) return FALSE;
    WCHAR pre[MAXP]; int common = tt_PathCommonPrefixW((const WCHAR *)f.c_str(), (const WCHAR *)t.c_str(), pre);
    ws rest_f = f.substr((size_t)common), res;
    for (char16_t c : rest_f) if (c == u'\\') res += u"..\\";
    if (res.size() >= 3 && rest_f.size() && rest_f[0] == u'\\') res = res.substr(3);
    ws rest_t = t.substr((size_t)common); if (!rest_t.empty() && rest_t[0] == u'\\') rest_t = rest_t.substr(1);
    res = (res.empty() ? ws(u".\\") : res) + rest_t;
    put(out, res);
    return TRUE;
}
static WINAPI BOOL tt_PathCompactPathExW(WCHAR *out, const WCHAR *src, UINT max, DWORD flags)
{
    (void)flags;
    if (!out || !src || !max) return FALSE;
    ws s = W(src);
    if (s.size() < max) { put(out, s, max); return TRUE; }
    ws f = W(tt_PathFindFileNameW(src)), r;
    if (f.size() + 3 < max) r = s.substr(0, max - 1 - 3 - f.size() - 1) + u"...\\" + f;
    else r = u"..." + f.substr(f.size() - (max - 4));
    put(out, r, max);
    return TRUE;
}
static WINAPI BOOL tt_PathMakePrettyW(WCHAR *p) { if (!p) return FALSE; for (WCHAR *c = p; *c; c++) if (iswlower(*c)) return FALSE; for (WCHAR *c = p + 1; *c; c++) *c = (WCHAR)towlower(*c); return TRUE; }
static WINAPI LONG tt_PathCreateFromUrlW(const WCHAR *url, WCHAR *out, DWORD *len, DWORD r)
{
    (void)r;
    if (!url || !out || !len) return E_INVALIDARG;
    ws u = W(url);
    if (u.compare(0, 7, u"file://") && u.compare(0, 7, u"FILE://")) return E_INVALIDARG;
    u = u.substr(u.compare(0, 8, u"file:///") == 0 ? 8 : 7);
    ws res;
    for (size_t i = 0; i < u.size(); i++) {
        if (u[i] == u'%' && i + 2 < u.size() && iswxdigit(u[i + 1]) && iswxdigit(u[i + 2])) { char h[3] = { (char)u[i + 1], (char)u[i + 2], 0 }; res += (char16_t)strtol(h, NULL, 16); i += 2; }
        else res += u[i] == u'/' ? u'\\' : u[i];
    }
    if (*len < res.size() + 1) { *len = (DWORD)res.size() + 1; return E_POINTER; }
    put(out, res, *len); *len = (DWORD)res.size();
    return S_OK;
}
static WINAPI LONG tt_UrlCreateFromPathW(const WCHAR *path, WCHAR *out, DWORD *len, DWORD r)
{
    (void)r;
    if (!path || !out || !len) return E_INVALIDARG;
    if (tt_PathIsURLW(path)) { size_t n = tt_wcslen(path); if (*len < n + 1) { *len = (DWORD)n + 1; return E_POINTER; } memcpy(out, path, (n + 1) * 2); *len = (DWORD)n; return S_FALSE; }
    ws res = u"file:///";
    for (const WCHAR *p = path; *p; p++) {
        if (*p == '\\') res += u'/';
        else if (*p == ' ' || *p == '%' || *p == '#') { char b[4]; snprintf(b, sizeof b, "%%%02X", (unsigned)*p); for (char *c = b; *c; c++) res += (char16_t)*c; }
        else res += (char16_t)*p;
    }
    if (*len < res.size() + 1) { *len = (DWORD)res.size() + 1; return E_POINTER; }
    put(out, res, *len); *len = (DWORD)res.size();
    return S_OK;
}

/* ------------------------------------------------------------------ Str* */

static int cmp(const WCHAR *a, const WCHAR *b, size_t n, bool ci)
{
    for (size_t i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (ci) { x = (WCHAR)towlower(x); y = (WCHAR)towlower(y); }
        if (x != y) return x < y ? -1 : 1;
        if (!x) return 0;
    }
    return 0;
}
static WINAPI int tt_StrCmpW(const WCHAR *a, const WCHAR *b) { return cmp(a, b, (size_t)-1, false); }
static WINAPI int tt_StrCmpIW(const WCHAR *a, const WCHAR *b) { return cmp(a, b, (size_t)-1, true); }
static WINAPI int tt_StrCmpNW(const WCHAR *a, const WCHAR *b, int n) { return n <= 0 ? 0 : cmp(a, b, (size_t)n, false); }
static WINAPI int tt_StrCmpNIW(const WCHAR *a, const WCHAR *b, int n) { return n <= 0 ? 0 : cmp(a, b, (size_t)n, true); }
static WINAPI int tt_StrCmpIA(const char *a, const char *b) { return strcasecmp(a, b); }
static WINAPI int tt_StrCmpNIA(const char *a, const char *b, int n) { return n <= 0 ? 0 : strncasecmp(a, b, (size_t)n); }
static WINAPI int tt_StrCmpNA(const char *a, const char *b, int n) { return n <= 0 ? 0 : strncmp(a, b, (size_t)n); }
static WINAPI BOOL tt_ChrCmpIW(WCHAR a, WCHAR b) { return towlower(a) != towlower(b); }
static WCHAR *find_sub(const WCHAR *hay, const WCHAR *needle, bool ci, bool last)
{
    if (!hay || !needle) return NULL;
    size_t hn = tt_wcslen(hay), nn = tt_wcslen(needle);
    if (!nn) return last ? NULL : (WCHAR *)hay;
    WCHAR *found = NULL;
    for (size_t i = 0; i + nn <= hn; i++) if (!cmp(hay + i, needle, nn, ci)) { found = (WCHAR *)hay + i; if (!last) break; }
    return found;
}
static WINAPI WCHAR *tt_StrStrW(const WCHAR *h, const WCHAR *n) { return find_sub(h, n, false, false); }
static WINAPI WCHAR *tt_StrStrIW(const WCHAR *h, const WCHAR *n) { return find_sub(h, n, true, false); }
static WINAPI WCHAR *tt_StrRStrIW(const WCHAR *h, const WCHAR *end, const WCHAR *n)
{
    if (!h || !n) return NULL;
    WCHAR *last = NULL; size_t nn = tt_wcslen(n), hn = end ? (size_t)(end - h) : tt_wcslen(h);
    for (size_t i = 0; i + nn <= hn; i++) if (!cmp(h + i, n, nn, true)) last = (WCHAR *)h + i;
    return last;
}
static WINAPI char *tt_StrStrIA(const char *h, const char *n) { if (!h || !n) return NULL; size_t nn = strlen(n); for (const char *p = h; *p; p++) if (!strncasecmp(p, n, nn)) return (char *)p; return NULL; }
static WINAPI char *tt_StrStrA(const char *h, const char *n) { return h && n ? (char *)strstr(h, n) : NULL; }
static WINAPI WCHAR *tt_StrChrW(const WCHAR *s, WCHAR c) { if (!s) return NULL; for (; *s; s++) if (*s == c) return (WCHAR *)s; return NULL; }
static WINAPI WCHAR *tt_StrChrIW(const WCHAR *s, WCHAR c) { if (!s) return NULL; for (; *s; s++) if (towlower(*s) == towlower(c)) return (WCHAR *)s; return NULL; }
static WINAPI WCHAR *tt_StrRChrW(const WCHAR *s, const WCHAR *end, WCHAR c) { if (!s) return NULL; WCHAR *r = NULL; for (; *s && (!end || s < end); s++) if (*s == c) r = (WCHAR *)s; return r; }
static WINAPI WCHAR *tt_StrRChrIW(const WCHAR *s, const WCHAR *end, WCHAR c) { if (!s) return NULL; WCHAR *r = NULL; for (; *s && (!end || s < end); s++) if (towlower(*s) == towlower(c)) r = (WCHAR *)s; return r; }
static WINAPI char *tt_StrChrA(const char *s, WORD c) { return s ? (char *)strchr(s, (char)c) : NULL; }
static WINAPI char *tt_StrRChrA(const char *s, const char *end, WORD c) { if (!s) return NULL; char *r = NULL; for (; *s && (!end || s < end); s++) if (*s == (char)c) r = (char *)s; return r; }
static WINAPI WCHAR *tt_StrPBrkW(const WCHAR *s, const WCHAR *set) { if (!s || !set) return NULL; for (; *s; s++) for (const WCHAR *c = set; *c; c++) if (*s == *c) return (WCHAR *)s; return NULL; }
static WINAPI int tt_StrSpnW(const WCHAR *s, const WCHAR *set) { int n = 0; for (; s && s[n]; n++) { bool in = false; for (const WCHAR *c = set; *c; c++) if (s[n] == *c) in = true; if (!in) break; } return n; }
static WINAPI int tt_StrCSpnW(const WCHAR *s, const WCHAR *set) { int n = 0; for (; s && s[n]; n++) for (const WCHAR *c = set; *c; c++) if (s[n] == *c) return n; return n; }
static WINAPI WCHAR *tt_StrDupW(const WCHAR *s)
{
    size_t n = s ? tt_wcslen(s) : 0;
    WCHAR *d = (WCHAR *)tt_local_alloc((n + 1) * 2, false);   /* freed with LocalFree */
    if (d) { if (s) memcpy(d, s, n * 2); d[n] = 0; }
    return d;
}
static WINAPI char *tt_StrDupA(const char *s) { size_t n = s ? strlen(s) : 0; char *d = (char *)tt_local_alloc(n + 1, false); if (d) { if (s) memcpy(d, s, n); d[n] = 0; } return d; }
static WINAPI WCHAR *tt_StrCpyW(WCHAR *d, const WCHAR *s) { if (d && s) memcpy(d, s, (tt_wcslen(s) + 1) * 2); return d; }
static WINAPI WCHAR *tt_StrCpyNW(WCHAR *d, const WCHAR *s, int n) { if (d && s && n > 0) { int i = 0; for (; i < n - 1 && s[i]; i++) d[i] = s[i]; d[i] = 0; } return d; }
static WINAPI WCHAR *tt_StrCatW(WCHAR *d, const WCHAR *s) { if (d && s) tt_StrCpyW(d + tt_wcslen(d), s); return d; }
static WINAPI WCHAR *tt_StrCatBuffW(WCHAR *d, const WCHAR *s, int cap) { if (d && s && cap > 0) { size_t n = tt_wcslen(d); if ((int)n < cap) tt_StrCpyNW(d + n, s, cap - (int)n); } return d; }
static WINAPI WCHAR *tt_StrNCatW(WCHAR *d, const WCHAR *s, int n) { if (d && s && n > 0) { size_t l = tt_wcslen(d); int i = 0; for (; i < n && s[i]; i++) d[l + i] = s[i]; d[l + i] = 0; } return d; }
static WINAPI BOOL tt_StrToIntExW(const WCHAR *s, DWORD flags, int *out)
{
    if (!s || !out) return FALSE;
    while (*s == ' ' || *s == '\t') s++;
    bool neg = false; if (*s == '-' || *s == '+') neg = *s++ == '-';
    int base = 10;
    if ((flags & 1 /* STIF_SUPPORT_HEX */) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    if (!(base == 16 ? iswxdigit(*s) : iswdigit(*s))) return FALSE;
    long long v = 0;
    for (; base == 16 ? iswxdigit(*s) : iswdigit(*s); s++) v = v * base + (iswdigit(*s) ? *s - '0' : towlower(*s) - 'a' + 10);
    *out = (int)(neg ? -v : v);
    return TRUE;
}
static WINAPI int tt_StrToIntW(const WCHAR *s) { int v = 0; tt_StrToIntExW(s, 0, &v); return v; }
static WINAPI int tt_StrToIntA(const char *s) { return s ? atoi(s) : 0; }
static WINAPI BOOL tt_StrToIntExA(const char *s, DWORD flags, int *out) { if (!s) return FALSE; WCHAR *w = tt_u2w(s, -1); BOOL r = tt_StrToIntExW(w, flags, out); free(w); return r; }
static WINAPI BOOL tt_StrTrimW(WCHAR *s, const WCHAR *set)
{
    if (!s || !set) return FALSE;
    auto in = [&](WCHAR c) { for (const WCHAR *p = set; *p; p++) if (*p == c) return true; return false; };
    size_t n = tt_wcslen(s), a = 0; while (a < n && in(s[a])) a++;
    size_t b = n; while (b > a && in(s[b - 1])) b--;
    if (a == 0 && b == n) return FALSE;
    memmove(s, s + a, (b - a) * 2); s[b - a] = 0;
    return TRUE;
}
/* "Explorer" order: digit runs compare by value */
static WINAPI int tt_StrCmpLogicalW(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return a ? 1 : b ? -1 : 0;
    while (*a && *b) {
        if (iswdigit(*a) && iswdigit(*b)) {
            const WCHAR *sa = a, *sb = b;
            while (*sa == '0') sa++; while (*sb == '0') sb++;
            const WCHAR *ea = sa, *eb = sb; while (iswdigit(*ea)) ea++; while (iswdigit(*eb)) eb++;
            if (ea - sa != eb - sb) return ea - sa < eb - sb ? -1 : 1;
            for (; sa < ea; sa++, sb++) if (*sa != *sb) return *sa < *sb ? -1 : 1;
            a = ea; b = eb; continue;
        }
        WCHAR x = (WCHAR)towlower(*a), y = (WCHAR)towlower(*b);
        if (x != y) return x < y ? -1 : 1;
        a++; b++;
    }
    return *a ? 1 : *b ? -1 : 0;
}
/* StrFormatByteSize / StrFormatKBSize as Explorer shows sizes: below 1024 "N bytes"; otherwise three
 * significant digits of KB/MB/GB/TB/PB/EB ("1.50 KB", "12.3 MB", "976 KB"), cut off (or rounded with
 * SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT), with the user locale's decimal separator; KB sizes are
 * rounded up whole kilobytes with the thousands separator ("1,234 KB"). Exact integer arithmetic: the
 * old double version printed 1.14 KB for 1178 bytes (1.150390625). */
static std::u16string u8to16(const char *s) { std::u16string r; for (; *s; s++) r += (char16_t)(unsigned char)*s; return r; }
static WCHAR locale_sep(DWORD type, WCHAR dflt)
{
    typedef int (WINAPI *gli_t)(DWORD, DWORD, WCHAR *, int);
    static gli_t gli = (gli_t)tt_builtin_lookup("kernel32", "GetLocaleInfoW");
    WCHAR b[8] = {};
    return gli && gli(0x400 /* LOCALE_USER_DEFAULT */, type, b, 8) > 1 ? b[0] : dflt;
}
static std::u16string byte_size_text(ULONGLONG n, bool round)
{
    char tmp[64];
    if (n < 1024) { snprintf(tmp, sizeof tmp, "%llu bytes", (unsigned long long)n); return u8to16(tmp); }
    static const char *const units[] = { "KB", "MB", "GB", "TB", "PB", "EB" };
    int i = 0, shift = 10;
    while (i < 5 && (n >> shift) >= 1024) { i++; shift += 10; }
    ULONGLONG whole = n >> shift, rem = n & ((1ULL << shift) - 1);
    int decimals = whole >= 100 ? 0 : whole >= 10 ? 1 : 2;
    ULONGLONG scale = decimals == 2 ? 100 : decimals == 1 ? 10 : 1;
    /* fraction * scale, exactly: rem < 2^shift; drop low bits first where the product could overflow */
    int pre = shift > 56 ? shift - 56 : 0;
    ULONGLONG frac_num = (rem >> pre) * scale, frac = frac_num >> (shift - pre);
    ULONGLONG value = whole * scale + frac;
    if (round && ((frac_num >> (shift - pre - 1)) & 1)) value++;     /* the first dropped bit: >= one half */
    if (value >= 1000 && decimals) { decimals--; scale /= 10; value /= 10; }   /* rounded up to a new digit: 9.995 -> 10.0 */
    std::u16string s = u8to16(std::to_string(value / scale).c_str());
    if (decimals) {
        char d[8]; snprintf(d, sizeof d, "%0*llu", decimals, (unsigned long long)(value % scale));
        s += (char16_t)locale_sep(0x0E /* LOCALE_SDECIMAL */, '.');
        s += u8to16(d);
    }
    s += u' '; s += u8to16(units[i]);
    return s;
}
static WCHAR *put_text(const std::u16string &s, WCHAR *buf, UINT cap, bool all_or_nothing)
{
    if (!buf || !cap) return nullptr;
    if (all_or_nothing && s.size() + 1 > cap) return nullptr;
    size_t k = s.size() < cap - 1 ? s.size() : cap - 1;
    memcpy(buf, s.data(), k * sizeof(WCHAR)); buf[k] = 0;
    return buf;
}
static WINAPI WCHAR *tt_StrFormatByteSizeW(LONGLONG n, WCHAR *buf, UINT cap) { return put_text(byte_size_text((ULONGLONG)n, false), buf, cap, false); }
/* SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT 1, SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS 2 */
static WINAPI LONG tt_StrFormatByteSizeEx(ULONGLONG n, int flags, WCHAR *buf, UINT cap)
{
    if ((flags != 1 && flags != 2) || !buf || !cap) return E_INVALIDARG;
    std::u16string s = byte_size_text(n, flags == 1);
    if (s.size() + 1 > cap) { buf[0] = 0; return (LONG)0x8007007A; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */ }
    put_text(s, buf, cap, true);
    return S_OK;
}
static char *to_ansi_size(const std::u16string &s, char *buf, UINT cap)
{
    if (!buf || !cap) return nullptr;
    std::string a(s.size() * 3 + 1, 0);
    int n = tt_utf16_to_utf8((const WCHAR *)s.c_str(), -1, a.data(), (int)a.size());
    size_t k = n > 0 ? (size_t)n - 1 : 0;
    if (k > cap - 1) k = cap - 1;
    memcpy(buf, a.data(), k); buf[k] = 0;
    return buf;
}
static WINAPI char *tt_StrFormatByteSize64A(LONGLONG n, char *buf, UINT cap) { return to_ansi_size(byte_size_text((ULONGLONG)n, false), buf, cap); }
/* StrFormatByteSizeA takes a DWORD (bug: it was the 64-bit function, which read the buffer pointer
 * as the size's high half on x86) */
static WINAPI char *tt_StrFormatByteSizeA(DWORD n, char *buf, UINT cap) { return to_ansi_size(byte_size_text(n, false), buf, cap); }
static WINAPI WCHAR *tt_StrFormatKBSizeW(LONGLONG n, WCHAR *buf, UINT cap)
{
    unsigned long long k = ((unsigned long long)n + 1023) / 1024;
    std::string digits = std::to_string(k);
    WCHAR sep = locale_sep(0x0F /* LOCALE_STHOUSAND */, ',');
    std::u16string s;
    for (size_t i = 0; i < digits.size(); i++) { s += (char16_t)digits[i]; if ((digits.size() - i - 1) % 3 == 0 && i + 1 < digits.size()) s += (char16_t)sep; }
    s += u" KB";
    return put_text(s, buf, cap, true);
}

/* wnsprintf / wsprintf: the CRT formatter with a size limit (wsprintf: 1024 characters) */
typedef int (WINAPI *vsnw_t)(WCHAR *, size_t, const WCHAR *, uint64_t *);   /* a Windows va_list points at the arguments */
typedef int (WINAPI *vsna_t)(char *, size_t, const char *, uint64_t *);
static WINAPI int tt_wvnsprintfW(WCHAR *buf, int cap, const WCHAR *fmt, uint64_t *ap)
{
    static vsnw_t f = (vsnw_t)tt_builtin_lookup("msvcrt", "_vsnwprintf");
    if (!buf || cap <= 0) return -1;
    int r = f(buf, (size_t)cap, fmt, ap);
    if (r < 0 || r >= cap) { buf[cap - 1] = 0; return -1; }
    return r;
}
static WINAPI int tt_wvnsprintfA(char *buf, int cap, const char *fmt, uint64_t *ap)
{
    static vsna_t f = (vsna_t)tt_builtin_lookup("msvcrt", "_vsnprintf");
    if (!buf || cap <= 0) return -1;
    int r = f(buf, (size_t)cap, fmt, ap);
    if (r < 0 || r >= cap) { buf[cap - 1] = 0; return -1; }
    return r;
}
static CDECL int tt_wnsprintfW(WCHAR *buf, int cap, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvnsprintfW(buf, cap, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }
static CDECL int tt_wnsprintfA(char *buf, int cap, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvnsprintfA(buf, cap, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }
static WINAPI int tt_wvsprintfW(WCHAR *buf, const WCHAR *fmt, uint64_t *ap) { int r = tt_wvnsprintfW(buf, 1024, fmt, ap); return r < 0 ? (int)tt_wcslen(buf) : r; }
static WINAPI int tt_wvsprintfA(char *buf, const char *fmt, uint64_t *ap) { int r = tt_wvnsprintfA(buf, 1024, fmt, ap); return r < 0 ? (int)strlen(buf) : r; }
static CDECL int tt_wsprintfW(WCHAR *buf, const WCHAR *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvsprintfW(buf, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }
static CDECL int tt_wsprintfA(char *buf, const char *fmt, ...) { tt_va_list ap; tt_va_start(ap, fmt); int r = tt_wvsprintfA(buf, fmt, (uint64_t *)ap); tt_va_end(ap); return r; }

/* ------------------------------------------------------------------ SH* registry helpers */

typedef LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegSetKeyValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD);
typedef LONG (WINAPI *RegDeleteTreeW_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *RegDeleteKeyValueW_t)(HANDLE, const WCHAR *, const WCHAR *);
static WINAPI LONG tt_SHGetValueW(HANDLE k, const WCHAR *sub, const WCHAR *val, DWORD *type, void *data, DWORD *len)
{
    static RegGetValueW_t f = (RegGetValueW_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    return f(k, sub, val, 0xFFFF /* RRF_RT_ANY */ | 0x10000000 /* RRF_NOEXPAND */, type, data, len);
}
static WINAPI LONG tt_SHGetValueA(HANDLE k, const char *sub, const char *val, DWORD *type, void *data, DWORD *len)
{
    WCHAR *s = sub ? tt_u2w(sub, -1) : NULL, *v = val ? tt_u2w(val, -1) : NULL;
    DWORD t = 0, wl = 0;
    LONG r = tt_SHGetValueW(k, s, v, &t, NULL, &wl);
    if (!r) {
        std::vector<BYTE> w(wl + 2);
        r = tt_SHGetValueW(k, s, v, &t, w.data(), &wl);
        if (!r && (t == 1 || t == 2)) {   /* strings come back narrow */
            char *u = tt_w2u((WCHAR *)w.data(), (int)(wl / 2)); DWORD n = (DWORD)strlen(u) + 1;
            if (data && len && *len >= n) memcpy(data, u, n); else if (data) r = 234;
            if (len) *len = n; free(u);
        } else if (!r) { if (data && len && *len >= wl) memcpy(data, w.data(), wl); else if (data) r = 234; if (len) *len = wl; }
    }
    if (type) *type = t;
    free(s); free(v);
    return r;
}
static WINAPI LONG tt_SHSetValueW(HANDLE k, const WCHAR *sub, const WCHAR *val, DWORD type, const void *data, DWORD len)
{
    static RegSetKeyValueW_t f = (RegSetKeyValueW_t)tt_builtin_lookup("advapi32", "RegSetKeyValueW");
    return f(k, sub, val, type, data, len);
}
static WINAPI LONG tt_SHDeleteKeyW(HANDLE k, const WCHAR *sub) { static RegDeleteTreeW_t f = (RegDeleteTreeW_t)tt_builtin_lookup("advapi32", "RegDeleteTreeW"); return f(k, sub); }
static WINAPI LONG tt_SHDeleteValueW(HANDLE k, const WCHAR *sub, const WCHAR *val) { static RegDeleteKeyValueW_t f = (RegDeleteKeyValueW_t)tt_builtin_lookup("advapi32", "RegDeleteKeyValueW"); return f(k, sub, val); }
static WINAPI LONG tt_SHRegGetValueW(HANDLE k, const WCHAR *sub, const WCHAR *val, int flags, DWORD *type, void *data, DWORD *len)
{
    static RegGetValueW_t f = (RegGetValueW_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    return f(k, sub, val, (DWORD)flags, type, data, len);
}

/* SHQueryValueEx: RegQueryValueEx, but REG_EXPAND_SZ comes back expanded as REG_SZ (sizes are those
 * of the expanded string); MicrosoftEdgeUpdate.exe delay-loads the W version */
static WINAPI LONG tt_SHQueryValueExW(HANDLE k, const WCHAR *name, DWORD *reserved, DWORD *type, void *data, DWORD *len)
{
    typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    static rqv_t rqv = (rqv_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    (void)reserved;
    DWORD t = 0, n = 0;
    LONG r = rqv(k, name, nullptr, &t, nullptr, &n);
    if (r) return r;
    std::vector<BYTE> raw(n + 2);
    r = rqv(k, name, nullptr, &t, raw.data(), &n);
    if (r) return r;
    if (t == 2 /* REG_EXPAND_SZ */) {
        typedef DWORD (WINAPI *ees_t)(const WCHAR *, WCHAR *, DWORD);
        static ees_t ees = (ees_t)tt_builtin_lookup("kernel32", "ExpandEnvironmentStringsW");
        raw[n] = raw[n + 1] = 0;
        DWORD need = ees((const WCHAR *)raw.data(), nullptr, 0);
        std::vector<BYTE> exp((size_t)need * 2 + 2);
        ees((const WCHAR *)raw.data(), (WCHAR *)exp.data(), need);
        raw = exp; n = need * 2; t = 1 /* REG_SZ */;
    }
    if (type) *type = t;
    if (!len) return data ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    if (data && *len < n) { *len = n; return 234 /* ERROR_MORE_DATA */; }
    if (data) memcpy(data, raw.data(), n);
    *len = n;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_SHQueryValueExA(HANDLE k, const char *name, DWORD *reserved, DWORD *type, void *data, DWORD *len)
{
    WCHAR *w = name ? tt_u2w(name, -1) : nullptr;
    DWORD t = 0, n = 0;
    LONG r = tt_SHQueryValueExW(k, w, reserved, &t, nullptr, &n);
    std::vector<BYTE> buf(n + 2);
    if (!r) r = tt_SHQueryValueExW(k, w, reserved, &t, buf.data(), &n);
    free(w);
    if (r) return r;
    if (t == 1 || t == 7) {   /* strings come back narrow (ANSI code page: UTF-8), same layout */
        int need = tt_utf16_to_utf8((const WCHAR *)buf.data(), (int)(n / 2), nullptr, 0);
        std::vector<BYTE> nb((size_t)need + 1, 0);
        tt_utf16_to_utf8((const WCHAR *)buf.data(), (int)(n / 2), (char *)nb.data(), need);
        buf = nb; n = (DWORD)need;
    }
    if (type) *type = t;
    if (!len) return data ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    if (data && *len < n) { *len = n; return 234; }
    if (data) memcpy(data, buf.data(), n);
    *len = n;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ colors, misc */

static WORD hue_to_rgb(WORD m1, WORD m2, int h)
{
    if (h > 240) h -= 240; if (h < 0) h += 240;
    if (h < 40) return (WORD)(m1 + ((m2 - m1) * h + 20) / 40);
    if (h < 120) return m2;
    if (h < 160) return (WORD)(m1 + ((m2 - m1) * (160 - h) + 20) / 40);
    return m1;
}
static WINAPI DWORD tt_ColorHLSToRGB(WORD h, WORD l, WORD s)
{
    WORD r, g, b;
    if (!s) r = g = b = (WORD)(l * 255 / 240);
    else {
        WORD m2 = l <= 120 ? (WORD)((l * (240 + s) + 120) / 240) : (WORD)(l + s - (l * s + 120) / 240);
        WORD m1 = (WORD)(2 * l - m2);
        r = (WORD)((hue_to_rgb(m1, m2, h + 80) * 255 + 120) / 240);
        g = (WORD)((hue_to_rgb(m1, m2, h) * 255 + 120) / 240);
        b = (WORD)((hue_to_rgb(m1, m2, h - 80) * 255 + 120) / 240);
    }
    return (DWORD)r | ((DWORD)g << 8) | ((DWORD)b << 16);
}
static WINAPI void tt_ColorRGBToHLS(DWORD rgb, WORD *h, WORD *l, WORD *s)
{
    int r = rgb & 0xff, g = (rgb >> 8) & 0xff, b = (rgb >> 16) & 0xff;
    int mx = r > g ? (r > b ? r : b) : (g > b ? g : b), mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    int L = ((mx + mn) * 240 + 255) / 510, H = 160, S = 0;
    if (mx != mn) {
        S = L <= 120 ? ((mx - mn) * 240 + (mx + mn) / 2) / (mx + mn) : ((mx - mn) * 240 + (510 - mx - mn) / 2) / (510 - mx - mn);
        int rd = ((mx - r) * 40 + (mx - mn) / 2) / (mx - mn), gd = ((mx - g) * 40 + (mx - mn) / 2) / (mx - mn), bd = ((mx - b) * 40 + (mx - mn) / 2) / (mx - mn);
        H = r == mx ? bd - gd : g == mx ? 80 + rd - bd : 160 + gd - rd;
        if (H < 0) H += 240; if (H > 240) H -= 240;
    }
    if (h) *h = (WORD)H; if (l) *l = (WORD)L; if (s) *s = (WORD)S;
}
static WINAPI DWORD tt_ColorAdjustLuma(DWORD rgb, int n, BOOL scale)
{
    WORD h, l, s; tt_ColorRGBToHLS(rgb, &h, &l, &s);
    int nl = scale ? l + (n > 0 ? (240 - l) * n / 1000 : l * n / 1000) : l + n;
    if (nl < 0) nl = 0; if (nl > 240) nl = 240;
    return tt_ColorHLSToRGB(h, (WORD)nl, s);
}
/* IsOS: a Windows 10 desktop, not a server, not a domain member */
static WINAPI BOOL tt_IsOS(DWORD os)
{
    switch (os) {
    case 0: case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 8: case 10: case 11: case 13: case 14: case 17: case 22: case 26: case 30: case 33: case 37: return os != 0 && os != 1 && os != 6;   /* NT-family values */
    default: return FALSE;
    }
}
static WINAPI LONG tt_SHStrDupW(const WCHAR *s, WCHAR **out)
{
    if (!s || !out) return E_INVALIDARG;
    size_t n = tt_wcslen(s);
    *out = (WCHAR *)tt_heap_alloc((n + 1) * 2, false);   /* CoTaskMemFree */
    if (!*out) return E_OUTOFMEMORY;
    memcpy(*out, s, (n + 1) * 2);
    return S_OK;
}
static WINAPI LONG tt_SHStrDupA(const char *s, WCHAR **out) { if (!s || !out) return E_INVALIDARG; WCHAR *w = tt_u2w(s, -1); LONG r = tt_SHStrDupW(w, out); free(w); return r; }
struct QITAB_ { const GUID *piid; DWORD dwOffset; };
static WINAPI LONG tt_QISearch(void *self, const QITAB_ *tab, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    static const GUID iunk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    for (const QITAB_ *t = tab; t && t->piid; t++)
        if (*t->piid == iid) { tt::IUnknown *u = (tt::IUnknown *)((BYTE *)self + t->dwOffset); u->AddRef(); *out = u; return S_OK; }
    if (iid == iunk && tab && tab->piid) { tt::IUnknown *u = (tt::IUnknown *)((BYTE *)self + tab->dwOffset); u->AddRef(); *out = u; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
/* "@dll,-id" resource strings are not loaded; plain strings are copied */
static WINAPI LONG tt_SHLoadIndirectString(const WCHAR *src, WCHAR *out, UINT cap, void **reserved)
{
    (void)reserved;
    if (!src || !out || !cap) return E_INVALIDARG;
    if (src[0] == '@') { out[0] = 0; return E_FAIL; }
    tt_StrCpyNW(out, src, (int)cap);
    return S_OK;
}
static WINAPI LONG tt_SHAutoComplete(HWND h, DWORD f) { (void)h; (void)f; return S_OK; }
static WINAPI LONG tt_AssocQueryStringW(DWORD f, int str, const WCHAR *assoc, const WCHAR *extra, WCHAR *out, DWORD *len)
{ (void)f; (void)str; (void)assoc; (void)extra; (void)out; if (len) *len = 0; return (LONG)0x80070483; /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */ }
static WINAPI LONG tt_AssocQueryStringA(DWORD f, int str, const char *assoc, const char *extra, char *out, DWORD *len)
{ (void)f; (void)str; (void)assoc; (void)extra; (void)out; if (len) *len = 0; return (LONG)0x80070483; }

/* ------------------------------------------------------------------ IStream on files and memory */

namespace {
const GUID IID_IUnknown_ = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
const GUID IID_ISequentialStream_ = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
/* one class for both: a file descriptor or a growable memory buffer */
struct Stream final : IStream_ {
    /* the memory (and the HGLOBAL of CreateStreamOnHGlobal, which GetHGlobalFromStream returns) is shared
     * by the stream and its clones, as on Windows: what a clone writes, the original reads */
    struct membuf { LONG refs = 1; std::vector<BYTE> data; void *hg = NULL; bool hg_delete = false; };
    LONG refs = 1; int fd = -1; membuf *mb = new membuf(); uint64_t pos = 0; std::u16string name;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_IUnknown_ || iid == IID_ISequentialStream_ || iid == IID_IStream_) { AddRef(); *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            if (fd >= 0) close(fd);
            if (!__atomic_sub_fetch(&mb->refs, 1, __ATOMIC_ACQ_REL)) { if (mb->hg && mb->hg_delete) tt_heap_free(mb->hg); delete mb; }
            delete this;
        }
        return (ULONG)r;
    }
    HRESULT WINAPI Read(void *b, ULONG n, ULONG *got) override
    {
        ULONG r = 0;
        if (fd >= 0) { ssize_t x = pread(fd, b, n, (off_t)pos); r = x > 0 ? (ULONG)x : 0; }
        else if (pos < mb->data.size()) { r = (ULONG)(mb->data.size() - pos < n ? mb->data.size() - pos : n); memcpy(b, mb->data.data() + pos, r); }
        pos += r; if (got) *got = r;
        return r < n ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Write(const void *b, ULONG n, ULONG *put_) override
    {
        if (fd >= 0) { ssize_t x = pwrite(fd, b, n, (off_t)pos); if (x < 0) return (HRESULT)0x80030070; /* STG_E_MEDIUMFULL */ pos += (uint64_t)x; if (put_) *put_ = (ULONG)x; return S_OK; }
        if (pos + n > mb->data.size()) mb->data.resize(pos + n);
        memcpy(mb->data.data() + pos, b, n); pos += n; if (put_) *put_ = n;
        return S_OK;
    }
    uint64_t size() { if (fd >= 0) { struct stat st; return fstat(fd, &st) ? 0 : (uint64_t)st.st_size; } return mb->data.size(); }
    HRESULT WINAPI Seek(int64_t off, DWORD origin, uint64_t *newpos) override
    {
        int64_t base = origin == 0 ? 0 : origin == 1 ? (int64_t)pos : origin == 2 ? (int64_t)size() : -1;
        if (base < 0 || base + off < 0) return (HRESULT)0x80030019;   /* STG_E_INVALIDFUNCTION */
        pos = (uint64_t)(base + off); if (newpos) *newpos = pos;
        return S_OK;
    }
    HRESULT WINAPI SetSize(uint64_t n) override { if (fd >= 0) return ftruncate(fd, (off_t)n) ? (HRESULT)0x80030070 : S_OK; mb->data.resize(n); return S_OK; }
    HRESULT WINAPI CopyTo(IStream_ *dst, uint64_t n, uint64_t *rd, uint64_t *wr) override
    {
        uint64_t total = 0; BYTE buf[65536];
        while (total < n) { ULONG want = (ULONG)(n - total < sizeof buf ? n - total : sizeof buf), got = 0, put_ = 0; Read(buf, want, &got); if (!got) break; dst->Write(buf, got, &put_); total += got; if (put_ < got) break; }
        if (rd) *rd = total; if (wr) *wr = total;
        return S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override { if (fd >= 0) fsync(fd); return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return (HRESULT)0x80030001; /* STG_E_INVALIDFUNCTION-ish */ }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI Stat(STATSTG_ *st, DWORD flags) override
    {
        if (!st) return E_INVALIDARG;
        memset(st, 0, sizeof *st);
        st->type = 2 /* STGTY_STREAM */; st->cbSize = size();
        if (!(flags & 1 /* STATFLAG_NONAME */) && !name.empty()) { WCHAR *n = (WCHAR *)tt_heap_alloc((name.size() + 1) * 2, false); memcpy(n, name.c_str(), (name.size() + 1) * 2); st->pwcsName = n; }
        return S_OK;
    }
    HRESULT WINAPI Clone(IStream_ **out) override
    {
        if (!out) return E_INVALIDARG;
        Stream *c = new Stream(); c->pos = pos; c->name = name;
        if (fd >= 0) c->fd = dup(fd);
        else { delete c->mb; c->mb = mb; __atomic_add_fetch(&mb->refs, 1, __ATOMIC_ACQ_REL); }
        *out = c;
        return S_OK;
    }
};
}
/* grfMode: STGM_READ 0, STGM_WRITE 1, STGM_READWRITE 2, STGM_CREATE 0x1000 */
IStream_ *tt_create_memory_stream(void) { return new Stream(); }

static WINAPI LONG tt_SHCreateStreamOnFileEx(const WCHAR *file, DWORD mode, DWORD attrs, BOOL create, IStream_ *tmpl, IStream_ **out)
{
    (void)attrs; (void)tmpl;
    if (!file || !out) return E_INVALIDARG;
    *out = NULL;
    char *u = unix_of(file);
    if (!u) return (LONG)0x80070003;
    int acc = (mode & 3) == 0 ? O_RDONLY : (mode & 3) == 1 ? O_WRONLY : O_RDWR;
    int flags = acc | O_CLOEXEC | ((mode & 0x1000) || create ? O_CREAT : 0) | ((mode & 0x1000) ? O_TRUNC : 0);
    int fd = open(u, flags, 0644);
    int e = errno; free(u);
    if (fd < 0) return e == ENOENT ? (LONG)0x80070002 : e == EACCES ? (LONG)0x80070005 : (LONG)0x80004005;
    Stream *s = new Stream(); s->fd = fd; s->name = W(tt_PathFindFileNameW(file));
    *out = s;
    return S_OK;
}
static WINAPI LONG tt_SHCreateStreamOnFileW(const WCHAR *file, DWORD mode, IStream_ **out) { return tt_SHCreateStreamOnFileEx(file, mode, 0x80, FALSE, NULL, out); }
static WINAPI LONG tt_SHCreateStreamOnFileA(const char *file, DWORD mode, IStream_ **out) { if (!file) return E_INVALIDARG; WCHAR *w = tt_u2w(file, -1); LONG r = tt_SHCreateStreamOnFileW(w, mode, out); free(w); return r; }
static WINAPI IStream_ *tt_SHCreateMemStream(const BYTE *init, UINT n)
{
    Stream *s = new Stream();
    if (init && n) s->mb->data.assign(init, init + n);
    return s;
}

/* ole32: streams on HGLOBALs. Titania's GlobalAlloc memory is not moveable (the handle is the
 * pointer), so the stream keeps its data in a buffer and GetHGlobalFromStream writes it back. */
static WINAPI LONG tt_CreateStreamOnHGlobal(void *hg, BOOL del, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    Stream *s = new Stream();
    if (hg) { size_t n = tt_heap_size(hg); s->mb->data.assign((BYTE *)hg, (BYTE *)hg + n); }
    s->mb->hg = hg; s->mb->hg_delete = del;
    *out = s;
    return S_OK;
}
static WINAPI LONG tt_GetHGlobalFromStream(IStream_ *st, void **out)
{
    if (!st || !out) return E_INVALIDARG;
    Stream *s = static_cast<Stream *>(st);
    if (s->fd >= 0) return E_INVALIDARG;
    size_t n = s->mb->data.size();
    if (!s->mb->hg || tt_heap_size(s->mb->hg) < n) {
        void *nh = tt_heap_alloc(n ? n : 1, true);
        if (s->mb->hg && s->mb->hg_delete) tt_heap_free(s->mb->hg);
        s->mb->hg = nh; s->mb->hg_delete = true;
    }
    if (n) memcpy(s->mb->hg, s->mb->data.data(), n);
    *out = s->mb->hg;
    return S_OK;
}
TT_EXPORTS("ole32", ole32_streams, TT_X(CreateStreamOnHGlobal), TT_X(GetHGlobalFromStream))

TT_EXPORTS("shlwapi", shlwapi,
    TT_X(PathFileExistsW), TT_X(PathFileExistsA), TT_X(PathIsDirectoryW), TT_X(PathIsDirectoryA), TT_X(PathIsDirectoryEmptyW),
    TT_X(PathFindFileNameW), TT_X(PathFindFileNameA), TT_X(PathFindExtensionW), TT_X(PathFindExtensionA), TT_X(PathFindNextComponentW),
    TT_X(PathRemoveFileSpecW), TT_X(PathRemoveFileSpecA), TT_X(PathStripPathW), TT_X(PathStripPathA), TT_X(PathRemoveExtensionW),
    TT_X(PathRemoveExtensionA), TT_X(PathRenameExtensionW), TT_X(PathAddExtensionW), TT_X(PathAddBackslashW), TT_X(PathAddBackslashA),
    TT_X(PathRemoveBackslashW), TT_X(PathIsRelativeW), TT_X(PathIsRelativeA), TT_X(PathIsRootW), TT_X(PathIsUNCW), TT_X(PathIsUNCA),
    TT_X(PathIsNetworkPathW), TT_X(PathIsNetworkPathA), TT_X(PathIsURLW), TT_X(PathIsFileSpecW), TT_X(PathSkipRootW),
    TT_X(PathStripToRootW), TT_X(PathStripToRootA), TT_X(UrlEscapeW), TT_X(UrlEscapeA), TT_X(UrlUnescapeW), TT_X(UrlUnescapeA), TT_X(PathGetDriveNumberW), TT_X(PathBuildRootW), TT_X(PathIsSameRootW), TT_X(PathCanonicalizeW),
    TT_X(PathCanonicalizeA), TT_X(PathCombineW), TT_X(PathCombineA), TT_X(PathAppendW), TT_X(PathAppendA),
    { "PathQuoteSpacesW", (void *)tt_PathQuoteSpaces2 }, TT_X(PathUnquoteSpacesW), TT_X(PathGetArgsW), TT_X(PathRemoveArgsW),
    TT_X(PathRemoveBlanksW), TT_X(PathMatchSpecW), TT_X(PathMatchSpecA), TT_X(PathMatchSpecExW), TT_X(PathCommonPrefixW),
    TT_X(PathIsPrefixW), TT_X(PathRelativePathToW), TT_X(PathCompactPathExW), TT_X(PathMakePrettyW), TT_X(PathCreateFromUrlW),
    TT_X(UrlCreateFromPathW),
    TT_X(StrCmpW), TT_X(StrCmpIW), TT_X(StrCmpNW), TT_X(StrCmpNIW), TT_X(StrCmpIA), TT_X(StrCmpNIA), TT_X(StrCmpNA), TT_X(ChrCmpIW),
    TT_X(StrStrW), TT_X(StrStrIW), TT_X(StrRStrIW), TT_X(StrStrIA), TT_X(StrStrA), TT_X(StrChrW), TT_X(StrChrIW), TT_X(StrRChrW),
    TT_X(StrRChrIW), TT_X(StrChrA), TT_X(StrRChrA), TT_X(StrPBrkW), TT_X(StrSpnW), TT_X(StrCSpnW), TT_X(StrDupW), TT_X(StrDupA),
    TT_X(StrCpyW), TT_X(StrCpyNW), { "StrNCpyW", (void *)tt_StrCpyNW }, TT_X(StrCatW), TT_X(StrCatBuffW), TT_X(StrNCatW),
    TT_X(StrToIntExW), TT_X(StrToIntW), TT_X(StrToIntA), TT_X(StrToIntExA), TT_X(StrTrimW), TT_X(StrCmpLogicalW),
    TT_X(StrFormatByteSizeW), TT_X(StrFormatByteSizeEx), TT_X(StrFormatByteSize64A), TT_X(StrFormatByteSizeA),
    TT_X(StrFormatKBSizeW), TT_X(wvnsprintfW), TT_X(wvnsprintfA), TT_X(wnsprintfW), TT_X(wnsprintfA),
    TT_X(SHGetValueW), TT_X(SHGetValueA), TT_X(SHQueryValueExW), TT_X(SHQueryValueExA), TT_X(SHSetValueW), TT_X(SHDeleteKeyW), TT_X(SHDeleteValueW), TT_X(SHRegGetValueW),
    TT_X(ColorHLSToRGB), TT_X(ColorRGBToHLS), TT_X(ColorAdjustLuma), TT_X(IsOS), TT_X(SHStrDupW), TT_X(SHStrDupA), TT_X(QISearch),
    TT_X(SHLoadIndirectString), TT_X(SHAutoComplete), TT_X(AssocQueryStringW), TT_X(AssocQueryStringA),
    TT_X(SHCreateStreamOnFileEx), TT_X(SHCreateStreamOnFileW), TT_X(SHCreateStreamOnFileA), TT_X(SHCreateMemStream))
/* shell32 also exports StrRStrIW; user32 the wsprintf family */
TT_EXPORTS("shell32", shell32_str, TT_X(StrRStrIW), { "StrStrIW", (void *)tt_StrStrIW }, { "StrChrW", (void *)tt_StrChrW })
TT_EXPORTS("user32", user32_wsprintf, TT_X(wsprintfW), TT_X(wsprintfA), TT_X(wvsprintfW), TT_X(wvsprintfA))
