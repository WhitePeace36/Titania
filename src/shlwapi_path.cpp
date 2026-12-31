/*
 * shlwapi Path* functions, ANSI and Unicode (kernelbase exports the same names on Windows 8+; the
 * loader's kernelbase -> shlwapi fallback serves them from here). They keep the classic contracts:
 * buffers hold MAX_PATH characters, only '\' separates components (a '/' is an ordinary character
 * for PathCanonicalize/PathCombine), and nothing touches the last error unless the file system is
 * asked. Expected values come from Microsoft's documentation and Wine's shlwapi conformance tests.
 */
#include "shlwapi_int.h"
#include "user.h"
#include "util/win_path.h"
#include <vector>
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"

using namespace shl;

namespace {
constexpr DWORD INVALID_ATTR = 0xFFFFFFFF, ATTR_READONLY = 1, ATTR_SYSTEM = 4, ATTR_DIRECTORY = 0x10;
constexpr DWORD ERROR_INVALID_PARAMETER_ = 87;

DWORD file_attr(const WCHAR *p) { return SHL_API("kernel32", GetFileAttributesW, DWORD, const WCHAR *)(p); }
BOOL set_file_attr(const WCHAR *p, DWORD a) { return SHL_API("kernel32", SetFileAttributesW, BOOL, const WCHAR *, DWORD)(p, a); }

template <class C> bool is_unc(const C *p) { return p && p[0] == '\\' && p[1] == '\\' && p[2] != '?'; }
/* p is where a character of s starts, not the trail byte of one */
template <class C> bool at_char(const C *s, const C *p) { while (s < p) s = nx(s); return s == p; }
/* the helpers of util/win_path.h go byte by byte: for them trail bytes become 'x' (same length; W and other code pages: as it is) */
const WCHAR *no_trails(const WCHAR *p, std::string &) { return p; }
const char *no_trails(const char *p, std::string &tmp)
{
    if (!p || !tt_acp_dbcs()) return p;
    tmp = p;
    for (char *c = tmp.data(); *c; ) { char *n = nx(c); if (n - c == 2) c[1] = 'x'; c = n; }
    return tmp.c_str();
}
template <class C> std::basic_string<C> L(const char *s) { std::basic_string<C> r; for (; *s; s++) r += (C)*s; return r; }
} // namespace

/* ------------------------------------------------------------------ pure string functions */

template <class C> static C *WINAPI find_file_name(const C *p)
{
    if (!p) return nullptr;
    const C *last = p;
    for (; *p; p = nx(p))
        if ((*p == '\\' || *p == '/' || *p == ':') && p[1] && p[1] != '\\' && p[1] != '/') last = p + 1;
    return (C *)last;
}
template <class C> static C *WINAPI find_extension(const C *p)
{
    if (!p) return nullptr;
    const C *dot = nullptr;
    for (; *p; p = nx(p)) {
        if (*p == '\\' || *p == ' ') dot = nullptr;
        else if (*p == '.') dot = p;
    }
    return (C *)(dot ? dot : p);
}
template <class C> static C *WINAPI find_next_component(const C *p)
{
    if (!p || !*p) return nullptr;
    const C *s = schr(p, '\\');
    if (!s) return (C *)p + slen(p);
    if (s[1] == '\\') s++;
    return (C *)s + 1;
}
template <class C> static C *WINAPI get_args(const C *p)
{
    if (!p) return nullptr;
    bool quoted = false;
    for (; *p; p = nx(p)) {
        if (*p == ' ' && !quoted) return (C *)p + 1;
        if (*p == '"') quoted = !quoted;
    }
    return (C *)p;
}
template <class C> static void WINAPI remove_args(C *p)
{
    if (!p) return;
    C *a = get_args(p);
    if (*a) a[-1] = 0;                               /* the space before the arguments */
    else if (a > p && a[-1] == ' ') a[-1] = 0;       /* a trailing space and nothing after it */
}
template <class C> static BOOL WINAPI TT_NOSP is_root(const C *p)
{
    if constexpr (sizeof(C) == 1) {
        std::string tmp;
        return tt_win_path_is_root<C, false>(no_trails(p, tmp)) ? TRUE : FALSE;
    } else {
        return tt_win_path_is_root<C, true>(p) ? TRUE : FALSE;
    }
}
template <class C> static BOOL WINAPI is_relative(const C *p)
{
    if (!p || !*p) return TRUE;
    return !(p[0] == '\\' || p[1] == ':');
}
template <class C> static BOOL WINAPI is_unc_server(const C *p)
{
    if (!is_unc(p)) return FALSE;
    return !schr(p + 2, '\\');
}
template <class C> static BOOL WINAPI is_unc_server_share(const C *p)
{
    if (!is_unc(p)) return FALSE;
    int seps = 0;
    for (const C *s = p + 2; *s; s = nx(s)) if (*s == '\\' && ++seps > 1) return FALSE;
    return seps == 1;
}
/* PathRemoveFileSpec: cut at the last '\' (keeping the root's own '\' and collapsing one
 * duplicate preceding '\' unless followed by '?'), or empty a bare name. Wide recognizes
 * "\\?\Volume{GUID}[\]" and "\\?\X:[\]" roots; ANSI does not (Win11 26100). */
template <class C> static BOOL WINAPI remove_file_spec(C *p)
{
    if (!p || !*p) return FALSE;
    C *base = p;
    if constexpr (sizeof(C) > 1) {
        if (tt_win_path_is_prefixed_volume(p)) base = p + (p[48] == '\\' ? 49 : 48);
        else if (tt_win_path_is_prefixed_disk(p)) base = p + (p[6] == '\\' ? 7 : 6);
    }
    C *s = base;
    if (base == p) {
        if (p[0] == '\\') {
            if (p[1] == '\\' && p[2] != '?') {
                s = p + 2;
                if (tt_win_path_is_drive(s)) s += 2;
            } else {
                s = p + 1;
            }
        } else if (tt_win_path_is_drive(p)) {
            s = p + (p[2] == '\\' ? 3 : 2);
        }
    }
    if (!*s) return FALSE;
    C *last = nullptr;
    bool prev_slash = false, last_prev_slash = false;
    for (C *q = s; *q; q = nx(q)) {
        if (*q == '\\') {
            last = q;
            last_prev_slash = prev_slash;
            prev_slash = true;
        } else {
            prev_slash = false;
        }
    }
    C *cut;
    if (!last) {
        cut = s;
    } else if (last == s && base == p && s == p + 2 && p[0] == '\\' && p[1] == '\\' && last[1]) {
        cut = last + 1;
    } else {
        cut = last;
        if (cut > s && last_prev_slash && last[1] != '?') cut--;
    }
    if (!*cut) return FALSE;
    *cut = 0;
    return TRUE;
}
template <class C> static BOOL WINAPI strip_to_root(C *p)
{
    if (!p) return FALSE;
    std::string tmp;
    ptrdiff_t r = tt_win_path_strip_root_len<C, (sizeof(C) > 1)>(no_trails(p, tmp));
    if (r < 0) { p[0] = 0; return FALSE; }
    p[r] = 0;
    return TRUE;
}
template <class C> static C *WINAPI skip_root(const C *p)
{
    if (!p || !*p) return nullptr;
    if (p[0] == '\\' && p[1] == '\\') {              /* skip "\\server\share\" */
        const C *a = schr(p + 2, '\\');
        if (!a) return nullptr;
        if (const C *b = schr(a + 1, '\\')) return (C *)b + 1;
        return a[1] ? (C *)a + slen(a) : nullptr;   /* the share alone: its end */
    }
    if (p[0] == '\\') return (C *)p + 1;
    if (p[0] && p[1] == ':' && p[2] == '\\') return (C *)p + 3;
    return nullptr;
}
template <class C> static C *WINAPI add_backslash(C *p)
{
    if (!p) return nullptr;
    size_t n = slen(p);
    if (n >= MAXP) return nullptr;
    if (n && *lastc(p, n) != '\\') {
        if (n + 1 >= MAXP) return nullptr;
        p[n++] = '\\'; p[n] = 0;
    }
    return p + n;
}
template <class C> static C *WINAPI TT_NOSP remove_backslash(C *p)
{
    if (!p) return nullptr;
    size_t n = slen(p);
    if (!n) return p;
    C *last = lastc(p, n);
    if (*last == '\\' && !is_root(p)) *last = 0;
    return last;
}
/* PathAddExtension: only NULL adds ".exe"; empty "" appends nothing and returns TRUE (Win11 26100). */
template <class C> static BOOL WINAPI add_extension(C *p, const C *ext)
{
    if (!p || *find_extension(p)) return FALSE;
    std::basic_string<C> e = ext ? std::basic_string<C>(ext) : L<C>(".exe");
    size_t n = slen(p);
    if (n + e.size() >= MAXP) return FALSE;
    put(p + n, e.c_str(), e.size(), e.size() + 1);
    return TRUE;
}
template <class C> static BOOL WINAPI rename_extension(C *p, const C *ext)
{
    if (!p || !ext) return FALSE;
    C *e = find_extension(p);
    size_t n = slen(ext);
    if ((size_t)(e - p) + n >= MAXP) return FALSE;
    put(e, ext, n, n + 1);
    return TRUE;
}
template <class C> static void WINAPI remove_extension(C *p) { if (p) *find_extension(p) = 0; }
template <class C> static void WINAPI strip_path(C *p)
{
    if (!p) return;
    C *f = find_file_name(p);
    if (f != p) { size_t n = slen(f); for (size_t i = 0; i <= n; i++) p[i] = f[i]; }
}
/* TRUE when the quotes were removed (Win10+: BOOL, before: void) */
template <class C> static BOOL WINAPI unquote_spaces(C *p)
{
    if (!p || *p != '"') return FALSE;
    size_t n = slen(p) - 1;                          /* index of the last character */
    if (p[n] != '"') return FALSE;
    p[n] = 0;
    for (size_t i = 0; i < n; i++) p[i] = p[i + 1];
    return TRUE;
}
template <class C> static BOOL WINAPI quote_spaces(C *p)
{
    if (!p || !schr(p, ' ')) return FALSE;
    size_t n = slen(p);
    if (n + 3 >= MAXP) return FALSE;
    for (size_t i = n; i > 0; i--) p[i] = p[i - 1];
    p[0] = '"'; p[n + 1] = '"'; p[n + 2] = 0;
    return TRUE;
}
template <class C> static void WINAPI remove_blanks(C *p)
{
    if (!p) return;
    C *s = p;
    while (*s == ' ') s++;
    size_t n = slen(s);
    while (n && s[n - 1] == ' ') n--;
    for (size_t i = 0; i < n; i++) p[i] = s[i];
    p[n] = 0;
}
template <class C> static BOOL WINAPI is_file_spec(const C *p)
{
    if (!p) return FALSE;
    for (; *p; p = nx(p)) if (*p == '\\' || *p == ':') return FALSE;
    return TRUE;
}
/* a name that does not fit 8.3: longer than 8.3, a space, or a second dot */
template <class C> static BOOL WINAPI is_lfn_file_spec(const C *p)
{
    if (!p) return FALSE;
    unsigned name = 0, ext = 0;
    for (; *p; p = nx(p)) {
        if (*p == ' ') return TRUE;
        if (*p == '.') { if (ext) return TRUE; ext = 1; }
        else if (ext) { if (++ext > 4) return TRUE; }
        else if (++name > 8) return TRUE;
    }
    return FALSE;
}
template <class C> static int WINAPI get_drive_number(const C *p)
{
    if (!p) return -1;
    if (sizeof(C) == 2 && p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\') p += 4;   /* W only */
    if (p[0] && p[1] == ':') {
        C c = lwc(p[0]);
        if (c >= 'a' && c <= 'z') return c - 'a';
    }
    return -1;
}
template <class C> static C *WINAPI build_root(C *p, int drive)
{
    if (p && drive >= 0 && drive < 26) { p[0] = (C)('A' + drive); p[1] = ':'; p[2] = '\\'; p[3] = 0; }
    else if (p) p[0] = 0;
    return p;
}
/* PathCommonPrefix: the length of the leading components both paths share; a length of 2 is
 * reported as 3, so "C:" counts with its '\' (and "ab\x"/"ab\y" give "ab\") */
template <class C> static int WINAPI common_prefix(const C *a, const C *b, C *out)
{
    if (!a || !b) return 0;
    if (out) *out = 0;
    const C *x = a, *y = b;
    if (is_unc(a)) { if (!is_unc(b)) return 0; x += 2; y += 2; }
    else if (is_unc(b)) return 0;
    int len = 0;
    for (int i, j;; x += i, y += j) {
        unsigned c = ch_at(x, &i), d = ch_at(y, &j);
        if ((!c || c == '\\') && (!d || d == '\\')) len = (int)(x - a);   /* a component boundary in both */
        if (!c || fold<C>(c, true) != fold<C>(d, true)) break;
    }
    if (len == 2) len = 3;   /* any two-character prefix counts with the next character, "C:" with its '\' (Windows; Wine) */
    if (len && out) put(out, a, (size_t)len, (size_t)len + 1);
    return len;
}
template <class C> static BOOL WINAPI is_prefix(const C *prefix, const C *path)
{
    return prefix && path && common_prefix(path, prefix, (C *)nullptr) == (int)slen(prefix);
}
template <class C> static BOOL WINAPI is_same_root(const C *a, const C *b)
{
    if (!a || !b) return FALSE;
    const C *start = skip_root(a);
    if (!start) return FALSE;
    if (start == a + 1) return b[0] == '\\' && b[1] != '\\';
    return (int)(start - a) <= common_prefix(a, b, (C *)nullptr) + 1;
}
/* PathCanonicalize: drop "." components and let ".." remove the previous one, never the root or a
 * UNC server name. Only '\' separates components; empty components ("a\\b") stay. A ".." that
 * removes the first component of a relative path leaves it rooted ("b\..\c" -> "\c"), while a
 * leading ".." with nothing before it does not ("..\a" -> "a", Win11 26100). As PathCchCanonicalize
 * (Windows 10+): a "\\?\" prefix goes, and so does one trailing dot of the last component. */
template <class C> static BOOL WINAPI canonicalize(C *out, const C *in)
{
    if (!out || !in) { if (out) *out = 0; tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    size_t n = slen(in);
    if (n >= MAXP) { *out = 0; return FALSE; }
    std::basic_string<C> root;
    const C *s = in;
    bool unc = false;
    if (s[0] == '\\' && s[1] == '\\' && s[2] == '?' && s[3] == '\\') {
        if (s[4] && s[5] == ':') s += 4;                                      /* \\?\C:\... */
        else if ((s[4] | 0x20) == 'u' && (s[5] | 0x20) == 'n' && (s[6] | 0x20) == 'c' && s[7] == '\\') { root = L<C>("\\\\"); s += 8; unc = true; }
    }
    if (!unc) {
        if (s[0] == '\\' && s[1] == '\\') { root = L<C>("\\\\"); s += 2; unc = true; }
        else if (s[0] == '\\') { root = L<C>("\\"); s++; }
        else if (s[0] && s[1] == ':') { root.assign(s, 2); s += 2; if (*s == '\\') { root += (C)'\\'; s++; } }
    }
    std::vector<std::basic_string<C>> segs;
    if (*s || !root.empty()) {
        for (const C *b = s;;) {
            const C *e = b; while (*e && *e != '\\') e = nx(e);
            std::basic_string<C> seg(b, (size_t)(e - b));
            bool dot = seg.size() == 1 && seg[0] == '.', dotdot = seg.size() == 2 && seg[0] == '.' && seg[1] == '.';
            if (dotdot) {
                if (!segs.empty()) {
                    segs.pop_back();
                    if (segs.empty() && root.empty()) root = L<C>("\\");
                }
            } else if (!dot) {
                segs.push_back(seg);
            }
            if (!*e) break;
            b = e + 1;
            if (!*b) { segs.push_back(std::basic_string<C>()); break; }   /* trailing '\' */
        }
    }
    if (!segs.empty()) {
        std::basic_string<C> &last = segs.back();
        if (last.size() > 1 && last.back() == '.' && !(last.size() == 2 && last[0] == '.')) last.pop_back();
    }
    std::basic_string<C> r = root;
    for (size_t i = 0; i < segs.size(); i++) { if (i) r += (C)'\\'; r += segs[i]; }
    if (r.empty() || (r.size() == 2 && r[1] == ':')) r += (C)'\\';     /* "" -> "\", "X:" -> "X:\" */
    if (r.size() >= MAXP) { *out = 0; return FALSE; }
    put(out, r.c_str(), r.size(), r.size() + 1);
    return TRUE;
}
template <class C> static C *WINAPI combine(C *dest, const C *dir, const C *file)
{
    if (!dest) return nullptr;
    if (!dir && !file) { *dest = 0; return nullptr; }
    std::basic_string<C> tmp;
    bool append = false;
    if ((!file || !*file) && dir) tmp = dir;
    else if (!dir || !*dir || !is_relative(file)) {
        if (!dir || !*dir || *file != '\\' || is_unc(file)) tmp = file;
        else {                                       /* "\x" below the root of dir */
            if (slen(dir) >= MAXP) { *dest = 0; return nullptr; }
            C root[MAXP]; put(root, dir, slen(dir), MAXP);
            if (!strip_to_root(root)) { *dest = 0; return nullptr; }
            tmp = root; append = true;
        }
    } else { tmp = dir; append = true; }
    if (append) {
        if (!tmp.empty() && *lastc(tmp.data(), tmp.size()) != '\\') tmp += (C)'\\';
        const C *f = file;
        if (*f == '\\' && !tmp.empty()) f++;
        tmp += f;
    }
    if (tmp.size() >= MAXP) { *dest = 0; return nullptr; }
    C res[MAXP];
    if (!canonicalize(res, tmp.c_str())) { *dest = 0; return nullptr; }
    put(dest, res, slen(res), MAXP);
    return dest;
}
template <class C> static BOOL WINAPI append(C *p, const C *more)
{
    if (!p || !more) return FALSE;
    if (!is_unc(more)) while (*more == '\\') more++;
    C tmp[MAXP];
    if (slen(p) >= MAXP) { *p = 0; return FALSE; }
    put(tmp, p, slen(p), MAXP);
    return combine(p, tmp, more) ? TRUE : FALSE;
}
template <class C> static BOOL WINAPI make_pretty(C *p)
{
    if (!p) return FALSE;
    for (C *c = p; *c; c = nx(c)) if (lwc(*c) == *c && upc(*c) != *c) return FALSE;   /* has a lower-case letter */
    if (*p) for (C *c = nx(p); *c; c = nx(c)) { if constexpr (sizeof(C) == 1) *c = (C)tt_acp_lower((unsigned char)*c); else *c = lwc(*c); }
    return TRUE;
}
/* PathRelativePathTo: "..\" per component of 'from' below the common prefix, then the rest of 'to' */
template <class C> static BOOL WINAPI relative_path_to(C *out, const C *from, DWORD fattr, const C *to, DWORD tattr)
{
    if (!out || !from || !to) return FALSE;
    *out = 0;
    C f[MAXP], t[MAXP];
    put(f, from, slen(from), MAXP);
    put(t, to, slen(to), MAXP);
    if (!(fattr & ATTR_DIRECTORY)) remove_file_spec(f);
    if (!(tattr & ATTR_DIRECTORY)) remove_file_spec(t);
    int common = common_prefix(f, t, (C *)nullptr);
    if (!common) return FALSE;
    std::basic_string<C> r;
    const C *rest = f + ((size_t)common <= slen(f) ? (size_t)common : slen(f));   /* a common "ab" counts 3 */
    if (*rest == '\\') rest++;
    while (rest && *rest) {
        if (!r.empty()) r += (C)'\\';
        r += L<C>("..");
        rest = find_next_component(rest);
    }
    if (r.empty()) r = L<C>(".");
    const C *tail = to + ((size_t)common <= slen(to) ? (size_t)common : slen(to));   /* "C:" counts 3 */
    if (*tail == '\\') tail++;
    if (*tail) { r += (C)'\\'; r += tail; }
    if (r.size() >= MAXP) return FALSE;
    put(out, r.c_str(), r.size(), MAXP);
    return TRUE;
}
/* PathMatchSpec: '*' and '?' wildcards against the whole path, case-insensitive. One space in a
 * mask that does not match may be left out: Windows matches "* .ext" and "*. ext" against
 * "x.ext", but neither "* . ext" nor "*.ext " (Wine's path.c records these results). Spaces count
 * as written with PMSF_DONT_STRIP_SPACES. */
template <class C> static bool WINAPI match_one(const C *name, const C *mask, const C *mend, bool skip_space = true)
{
    const C *star1 = nullptr, *back1 = nullptr;   /* last '*' reached with skip_space == true */
    const C *star0 = nullptr, *back0 = nullptr;   /* last '*' reached with skip_space == false */
    for (;;) {
        if (*name) {
            if (mask < mend && *mask == '*') {
                mask++;
                if (skip_space) { star1 = mask; back1 = name; star0 = nullptr; }
                else { star0 = mask; back0 = name; }
                continue;
            }
            if (mask < mend && (*mask == '?' || upc(*mask) == upc(*name))) {
                name++; mask++;
                continue;
            }
            if (mask < mend && *mask == ' ' && skip_space) {
                skip_space = false;
                mask++;
                continue;
            }
        } else {
            const C *m = mask;
            while (m < mend && *m == '*') m++;
            if (m == mend) return true;
            m = mask;
            while (m < mend && *m == '?') m++;
            if (m == mend) return true;
        }
        if (star0) {
            if (*back0) { mask = star0; name = ++back0; skip_space = false; continue; }
            star0 = nullptr;
        }
        if (star1) {
            if (*back1) { mask = star1; name = ++back1; skip_space = true; continue; }
            star1 = nullptr;
        }
        return false;
    }
}
template <class C> static bool WINAPI match_mask(const C *name, const C *mask, const C *mend, bool spaces)
{
    static const char all[] = "*.*";
    if (mend - mask == 3 && mask[0] == all[0] && mask[1] == all[1] && mask[2] == all[2]) return true;
    return match_one(name, mask, mend, spaces);
}
enum { PMSF_MULTIPLE = 1, PMSF_DONT_STRIP_SPACES = 0x10000 };
template <class C> static HRESULT WINAPI match_spec_ex(const C *name, const C *spec, DWORD flags)
{
    if (!name && !spec) return S_FALSE;
    if (!name || !spec) return E_INVALIDARG;
    if (!*spec) return S_FALSE;   /* Win11 26100: empty spec does not match in PathMatchSpecEx */
    if (!(flags & PMSF_MULTIPLE)) {
        if (!(flags & PMSF_DONT_STRIP_SPACES)) while (*spec == ' ') spec++;
        return match_mask(name, spec, spec + slen(spec), !(flags & PMSF_DONT_STRIP_SPACES)) ? S_OK : S_FALSE;
    }
    for (const C *m = spec; *m;) {
        if (!(flags & PMSF_DONT_STRIP_SPACES)) while (*m == ' ') m++;
        const C *e = m; while (*e && *e != ';') e++;
        if (match_mask(name, m, e, !(flags & PMSF_DONT_STRIP_SPACES))) return S_OK;
        m = *e ? e + 1 : e;
    }
    return S_FALSE;
}
template <class C> static BOOL WINAPI match_spec(const C *name, const C *spec)
{
    return name && spec && (!*spec || match_spec_ex(name, spec, PMSF_MULTIPLE) == S_OK);
}
/* PathUndecorate: "name[n].ext" -> "name.ext" (ASCII digits only, at least nothing else in the brackets) */
template <class C> static void WINAPI undecorate(C *p)
{
    if (!p) return;
    C *ext = find_extension(p), *name = find_file_name(p);
    if (ext - name < 3 || ext[-1] != ']') return;
    C *b = ext - 2;
    while (b > name && *b >= '0' && *b <= '9') b--;
    if (*b != '[' || b == name || !at_char(name, b)) return;
    size_t n = slen(ext);
    for (size_t i = 0; i <= n; i++) b[i] = ext[i];
}
/* PathFindSuffixArray: case counts (Win11 26100) */
template <class C> static C *WINAPI find_suffix_array(const C *path, const C **suffixes, int count)
{
    if (!path || !suffixes || count <= 0) return nullptr;
    size_t n = slen(path);
    for (int i = 0; i < count; i++) {
        if (!suffixes[i]) continue;
        size_t k = slen(suffixes[i]);
        if (k <= n && at_char(path, path + n - k) && !memcmp(path + n - k, suffixes[i], k * sizeof(C))) return (C *)suffixes[i];
    }
    return nullptr;
}
template <class C> static int WINAPI parse_icon_location(C *p)
{
    if (!p) return 0;
    int idx = 0;
    C *comma = srchr(p, ',');
    if (comma) {
        /* the last comma always ends the path; the index is StrToInt's: no leading blanks ("x.dll, 42" is 0, Win11 26100) */
        *comma = 0;
        const C *d = comma + 1;
        bool neg = *d == '-'; if (neg) d++;
        unsigned u = 0;   /* wraps like StrToInt, no signed overflow */
        for (; *d >= '0' && *d <= '9'; d++) u = u * 10 + (unsigned)(*d - '0');
        idx = (int)(neg ? 0u - u : u);
    }
    unquote_spaces(p);
    remove_blanks(p);
    return idx;
}

/* the 8.3/long-name character classes: PATH_CHAR_CLASS_* per ASCII character (values from Windows) */
static const DWORD char_class[127] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x80, 0x100, 0x200, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x02, 0x100, 0x40, 0x100, 0x04, 0,
    0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x10, 0x20, 0, 0x100, 0, 0x01,
    0x100, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
    ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, 0x100, 0x08, 0x100, 0x100, 0x100,
    0x100, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
    ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, 0x100, 0, 0x100, 0x100,
};
enum { CLASS_OTHER_VALID = 0x100 };
static BOOL is_valid_char(unsigned c, DWORD cls) { return c < 127 ? (char_class[c] & cls) != 0 : (cls & CLASS_OTHER_VALID) != 0; }
/* GCT_INVALID 0, GCT_LFNCHAR 1, GCT_SHORTCHAR 2, GCT_WILD 4, GCT_SEPARATOR 8. Short (8.3) names
 * exclude the FAT-reserved " +,;=[]" besides what long names exclude. */
static UINT get_char_type(unsigned c)
{
    if (c < 0x20 || c == '"' || c == '<' || c == '>' || c == '|' || c == '/') return 0;
    if (c == '*' || c == '?') return 4;
    if (c == '\\' || c == ':') return 8;
    if (c == ' ' || c == '+' || c == ',' || c == ';' || c == '=' || c == '[' || c == ']') return 1;
    return 1 | 2;
}

/* ------------------------------------------------------------------ file-system functions (UTF-16) */

static BOOL file_exists(const WCHAR *p) { return p && file_attr(p) != INVALID_ATTR; }
static BOOL is_directory(const WCHAR *p)
{
    if (!p || is_unc_server(p)) return FALSE;
    DWORD a = file_attr(p);
    return a == INVALID_ATTR ? FALSE : (BOOL)(a & ATTR_DIRECTORY);
}
struct FIND_DATAW_ { DWORD attr; DWORD times[6]; DWORD hi, lo, r0, r1; WCHAR name[260]; WCHAR alt[14]; DWORD pad[3]; };
static BOOL is_directory_empty(const WCHAR *p)
{
    if (!p || is_unc_server(p)) return FALSE;
    wstr pat = p;
    if (pat.empty() || pat.back() != '\\') pat += '\\';
    pat += (WCHAR)'*';
    FIND_DATAW_ fd;
    HANDLE h = SHL_API("kernel32", FindFirstFileW, HANDLE, const WCHAR *, FIND_DATAW_ *)(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    bool empty = true;
    do {
        bool dots = fd.name[0] == '.' && (!fd.name[1] || (fd.name[1] == '.' && !fd.name[2]));
        if (!dots) { empty = false; break; }
    } while (SHL_API("kernel32", FindNextFileW, BOOL, HANDLE, FIND_DATAW_ *)(h, &fd));
    SHL_API("kernel32", FindClose, BOOL, HANDLE)(h);
    return empty;
}
/* PathFileExistsDefExt: dwWhich 1 .pif, 2 .com, 4 .exe, 8 .bat, 0x10 .lnk, 0x20 .cmd; 0x40 tries
 * them even when the name has an extension. A match is appended to the path. */
static BOOL file_exists_def_ext(WCHAR *p, DWORD which)
{
    static const char16_t *const exts[] = { u".pif", u".com", u".exe", u".bat", u".lnk", u".cmd" };
    if (!p || is_unc_server(p) || is_unc_server_share(p)) return FALSE;
    bool has_ext = *find_extension(p);
    if (which & 0x3F && (!has_ext || which & 0x40)) {
        size_t n = slen(p);
        for (int i = 0; i < 6; i++) {
            if (!(which & (1u << i)) || n + 4 >= MAXP) continue;
            wstr t = wstr(p) + (const WCHAR *)exts[i];
            if (file_exists(t.c_str())) { put(p, t.c_str(), t.size(), MAXP); return TRUE; }
        }
        if (!has_ext) return FALSE;
    }
    return file_exists(p);
}
static BOOL find_on_path_ex(WCHAR *file, const WCHAR **dirs, DWORD which)
{
    if (!file || !is_file_spec(file)) return FALSE;
    WCHAR buf[MAXP];
    auto try_dir = [&](const WCHAR *dir) {
        if (!dir || !*dir || !combine(buf, dir, (const WCHAR *)file) || !file_exists_def_ext(buf, which)) return false;
        put(file, buf, slen(buf), MAXP);
        return true;
    };
    if (dirs) for (; *dirs; dirs++) if (try_dir(*dirs)) return TRUE;
    WCHAR d[MAXP];
    if (SHL_API("kernel32", GetSystemDirectoryW, UINT, WCHAR *, UINT)(d, MAXP) && try_dir(d)) return TRUE;
    UINT n = SHL_API("kernel32", GetWindowsDirectoryW, UINT, WCHAR *, UINT)(d, MAXP);
    if (n && try_dir(d)) return TRUE;
    if (n && n + 7 < MAXP) { wstr s = wstr(d) + (const WCHAR *)u"\\system"; if (try_dir(s.c_str())) return TRUE; }
    DWORD pl = SHL_API("kernel32", GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD)((const WCHAR *)u"PATH", nullptr, 0);
    if (!pl) return FALSE;
    wstr path(pl, 0);
    SHL_API("kernel32", GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD)((const WCHAR *)u"PATH", &path[0], pl);
    path.resize(slen(path.c_str()));
    for (size_t i = 0; i <= path.size();) {
        size_t e = path.find(';', i); if (e == wstr::npos) e = path.size();
        wstr dir = path.substr(i, e - i);
        if (try_dir(dir.c_str())) return TRUE;
        i = e + 1;
    }
    return FALSE;
}
static BOOL search_and_qualify(const WCHAR *p, WCHAR *buf, UINT len)
{
    if (!p || !buf || !len) return FALSE;
    DWORD r = SHL_API("kernel32", SearchPathW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **)(nullptr, p, nullptr, len, buf, nullptr);
    if (r) return r < len;
    r = SHL_API("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **)(p, len, buf, nullptr);
    return r != 0 && r < len;
}
static BOOL is_system_folder(const WCHAR *p, DWORD attr)
{
    if (p && *p) attr = file_attr(p);
    return attr != INVALID_ATTR && (attr & ATTR_DIRECTORY) && (attr & (ATTR_SYSTEM | ATTR_READONLY));
}
static BOOL make_system_folder(const WCHAR *p)
{
    if (!p || !*p) return FALSE;
    DWORD a = file_attr(p);
    if (a == INVALID_ATTR || !(a & ATTR_DIRECTORY)) return FALSE;
    return set_file_attr(p, (a & ~(DWORD)ATTR_DIRECTORY) | ATTR_SYSTEM);
}
static BOOL unmake_system_folder(const WCHAR *p)
{
    if (!p || !*p) return FALSE;
    DWORD a = file_attr(p);
    if (a == INVALID_ATTR || !(a & ATTR_DIRECTORY)) return FALSE;
    a &= ~(DWORD)(ATTR_DIRECTORY | ATTR_SYSTEM | ATTR_READONLY);
    return set_file_attr(p, a ? a : 0x80 /* FILE_ATTRIBUTE_NORMAL */);
}
static BOOL is_network_path(const WCHAR *p)
{
    if (!p) return FALSE;
    if (p[0] == '\\' && p[1] == '\\') return TRUE;
    int d = get_drive_number(p);
    if (d < 0) return FALSE;
    WCHAR root[4]; build_root(root, d);
    return SHL_API("kernel32", GetDriveTypeW, UINT, const WCHAR *)(root) == 4;   /* DRIVE_REMOTE */
}
/* PathIsContentType: the extension's "Content Type" under HKEY_CLASSES_ROOT */
static BOOL is_content_type(const WCHAR *p, const WCHAR *type)
{
    if (!p || !type) return FALSE;
    const WCHAR *ext = find_extension(p);
    if (!*ext) return FALSE;
    auto rgv = SHL_API("advapi32", RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    std::vector<WCHAR> v;
    size_t cap = 256;
    for (;;) {
        if (!tt::try_vec_grow(v, cap)) return FALSE;
        v.assign(cap, 0);
        DWORD n = (DWORD)((cap - 1) * sizeof(WCHAR));
        LONG rc = rgv((HANDLE)(ULONG_PTR)0x80000000, ext, (const WCHAR *)u"Content Type", 2 /* RRF_RT_REG_SZ */, nullptr, v.data(), &n);
        if (rc == 0) return !sicmp(v.data(), type);
        if (rc != 234 /* ERROR_MORE_DATA */) return FALSE;
        size_t need = (size_t)(n / sizeof(WCHAR)) + 2u;
        if (need <= cap) need = cap * 2u;
        cap = need;
    }
}
/* PathUnExpandEnvStrings: the longest of these variables' values that prefixes the path (whole
 * components) becomes %NAME% */
static BOOL unexpand_env(const WCHAR *p, WCHAR *buf, UINT len)
{
    static const char16_t *const vars[] = { u"ALLUSERSPROFILE", u"APPDATA", u"USERPROFILE", u"ProgramFiles", u"SystemRoot", u"SystemDrive" };
    if (!p || !buf) return FALSE;
    auto gev = SHL_API("kernel32", GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD);
    size_t best = 0; const char16_t *bv = nullptr;
    std::vector<WCHAR> val;
    for (const char16_t *v : vars) {
        size_t cap = MAXP;
        DWORD n = 0;
        for (;;) {
            if (!tt::try_vec_grow(val, cap)) { n = 0; break; }
            val.resize(cap);
            n = gev((const WCHAR *)v, val.data(), (DWORD)cap);
            if (!n || n < cap) break;
            cap = (size_t)n + 1u;
        }
        if (!n) continue;
        if (val[n - 1] == '\\') val[--n] = 0;
        if (n > best && !snicmp(p, val.data(), n) && (val[n - 1] == ':' || p[n] == 0 || p[n] == '\\')) { best = n; bv = v; }
    }
    if (!bv) return FALSE;
    wstr r = (const WCHAR *)u"%"; r += (const WCHAR *)bv; r += '%'; r += p + best;
    if (r.size() >= len) return FALSE;
    put(buf, r.c_str(), r.size(), len);
    return TRUE;
}
/* ------------------------------------------------------------------ drawing */

typedef struct { LONG cx, cy; } SIZE_;
static LONG text_width(HDC dc, const WCHAR *s, size_t n, bool *ok = nullptr)
{
    SIZE_ sz = { 0, 0 };
    BOOL r = SHL_API("gdi32", GetTextExtentPoint32W, BOOL, HDC, const WCHAR *, int, SIZE_ *)(dc, s, (int)n, &sz);
    if (ok) *ok = r != 0;
    return sz.cx;
}
/* PathCompactPath: fit the path into dx pixels as "start...\file" (or "fil..." when even the file
 * name does not fit) */
static BOOL compact_path(HDC dc, WCHAR *p, UINT dx)
{
    if (!dc && !p) return TRUE;
    if (!p) return FALSE;
    size_t n = 0;
    if (!tt_safe_cwcsnlen(p, MAXP * 4, &n) || !tt_mem_writable(p, (n + 1) * sizeof(WCHAR))) return TRUE;
    if (!n) return TRUE;
    DWORD saved_gle = tt_get_last_error();
    HDC own = nullptr;
    if (!dc) dc = own = SHL_API("user32", GetDC, HDC, HWND)(nullptr);
    bool gdi_ok = true;
    LONG w = text_width(dc, p, n, &gdi_ok);
    if (!gdi_ok) {
        if (own) SHL_API("user32", ReleaseDC, int, HWND, HDC)(nullptr, own);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (w > (LONG)dx) {
        WCHAR *file = find_file_name(p);
        wstr tail = file > p && file[-1] == '\\' ? wstr(file - 1) : wstr(file);
        wstr dots = (const WCHAR *)u"...", r;
        if (text_width(dc, (dots + tail).c_str(), dots.size() + tail.size()) <= (LONG)dx) {
            size_t k = (size_t)(file - p) - (tail.size() > slen(file) ? 1 : 0);
            while (k > 0) {
                wstr c = wstr(p, k) + dots + tail;
                if (text_width(dc, c.c_str(), c.size()) <= (LONG)dx) break;
                k--;
            }
            r = wstr(p, k) + dots + tail;
        } else {
            wstr f = file;
            size_t k = f.size();
            while (k > 0) {
                wstr c = f.substr(0, k) + dots;
                if (text_width(dc, c.c_str(), c.size()) <= (LONG)dx) break;
                k--;
            }
            r = f.substr(0, k) + dots;
            while (!r.empty() && text_width(dc, r.c_str(), r.size()) > (LONG)dx) r.pop_back();
        }
        size_t cap = MAXP;
        size_t need = r.size() + 1 < cap ? r.size() + 1 : cap;
        if (need > n + 1 && !tt_mem_writable(p, need * sizeof(WCHAR))) cap = n + 1;
        put(p, r.c_str(), r.size(), cap);
    }
    if (own) SHL_API("user32", ReleaseDC, int, HWND, HDC)(nullptr, own);
    tt_set_last_error(saved_gle);
    return TRUE;
}
/* PathCompactPathEx: at most max-1 characters, "start...\file" or "file..." */
template <class C> static BOOL compact_path_ex(C *out, const C *src, UINT max, DWORD flags)
{
    (void)flags;
    if (!out || !src) return FALSE;
    if (!max) return FALSE;
    size_t n = slen(src);
    if (n < max) { put(out, src, n, max); return TRUE; }
    const C *file = find_file_name(src);
    size_t fl = slen(file);
    std::basic_string<C> r;
    if (file > src) {
        if (fl + 4 < max) {                          /* start + "...\" + file */
            size_t k = max - 1 - 4 - fl;
            r.assign(src, k); r += L<C>("...\\"); r += file;
        } else if (max >= 8) {                       /* "...\" + file start + "..." (Win11 26100) */
            r = L<C>("...\\"); r.append(file, max - 8); r += L<C>("...");
        } else r.assign(L<C>("...\\...").c_str(), max - 1);
    } else if (max > 3) {                            /* file name start + "..." */
        r.assign(file, max - 4 < fl ? max - 4 : fl); r += L<C>("...");
    } else r.assign(L<C>("...").c_str(), max - 1);
    put(out, r.c_str(), r.size(), max);
    return TRUE;
}
static void set_dlg_item_path(HWND dlg, int id, const WCHAR *p)
{
    HWND h = SHL_API("user32", GetDlgItem, HWND, HWND, int)(dlg, id);
    if (!h) return;
    WCHAR buf[MAXP];
    put(buf, p ? p : (const WCHAR *)u"", p ? slen(p) : 0, MAXP);
    RECT rc;
    SHL_API("user32", GetClientRect, BOOL, HWND, RECT *)(h, &rc);
    /* Query font before GetDC so SEH unwind from WM_GETFONT cannot leak an HDC. */
    HANDLE font = (HANDLE)SHL_API("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM)(h, 0x31 /* WM_GETFONT */, 0, 0);
    HDC dc = SHL_API("user32", GetDC, HDC, HWND)(h);
    if (dc) {
        HANDLE old = font ? SHL_API("gdi32", SelectObject, HANDLE, HDC, HANDLE)(dc, font) : nullptr;
        compact_path(dc, buf, (UINT)(rc.right - rc.left));
        if (old) SHL_API("gdi32", SelectObject, HANDLE, HDC, HANDLE)(dc, old);
        SHL_API("user32", ReleaseDC, int, HWND, HDC)(h, dc);
    }
    SHL_API("user32", SetWindowTextW, BOOL, HWND, const WCHAR *)(h, buf);
}

/* ------------------------------------------------------------------ exports */

static WINAPI char *tt_PathFindFileNameA(const char *p) { return find_file_name(p); }
static WINAPI WCHAR *tt_PathFindFileNameW(const WCHAR *p) { return find_file_name(p); }
static WINAPI char *tt_PathFindExtensionA(const char *p) { return find_extension(p); }
static WINAPI WCHAR *tt_PathFindExtensionW(const WCHAR *p) { return find_extension(p); }
static WINAPI char *tt_PathFindNextComponentA(const char *p) { return find_next_component(p); }
static WINAPI WCHAR *tt_PathFindNextComponentW(const WCHAR *p) { return find_next_component(p); }
static WINAPI char *tt_PathGetArgsA(const char *p) { return get_args(p); }
static WINAPI WCHAR *tt_PathGetArgsW(const WCHAR *p) { return get_args(p); }
static WINAPI void tt_PathRemoveArgsA(char *p) { remove_args(p); }
static WINAPI void tt_PathRemoveArgsW(WCHAR *p) { remove_args(p); }
static WINAPI BOOL tt_PathIsRootA(const char *p) { return is_root(p); }
static WINAPI TT_NOSP BOOL tt_PathIsRootW(const WCHAR *p) { return is_root(p); }
static WINAPI BOOL tt_PathIsRelativeA(const char *p) { return is_relative(p); }
static WINAPI BOOL tt_PathIsRelativeW(const WCHAR *p) { return is_relative(p); }
static WINAPI BOOL tt_PathIsUNCA(const char *p) { return is_unc(p); }
static WINAPI BOOL tt_PathIsUNCW(const WCHAR *p) { return is_unc(p); }
static WINAPI BOOL tt_PathIsUNCServerA(const char *p) { return is_unc_server(p); }
static WINAPI BOOL tt_PathIsUNCServerW(const WCHAR *p) { return is_unc_server(p); }
static WINAPI BOOL tt_PathIsUNCServerShareA(const char *p) { return is_unc_server_share(p); }
static WINAPI BOOL tt_PathIsUNCServerShareW(const WCHAR *p) { return is_unc_server_share(p); }
static WINAPI BOOL tt_PathRemoveFileSpecA(char *p) { return remove_file_spec(p); }
static WINAPI BOOL tt_PathRemoveFileSpecW(WCHAR *p) { return remove_file_spec(p); }
static WINAPI BOOL tt_PathStripToRootA(char *p) { return strip_to_root(p); }
static WINAPI BOOL tt_PathStripToRootW(WCHAR *p) { return strip_to_root(p); }
static WINAPI char *tt_PathSkipRootA(const char *p) { return skip_root(p); }
static WINAPI WCHAR *tt_PathSkipRootW(const WCHAR *p) { return skip_root(p); }
static WINAPI char *tt_PathAddBackslashA(char *p) { return add_backslash(p); }
static WINAPI WCHAR *tt_PathAddBackslashW(WCHAR *p) { return add_backslash(p); }
static WINAPI char *tt_PathRemoveBackslashA(char *p) { return remove_backslash(p); }
static WINAPI TT_NOSP WCHAR *tt_PathRemoveBackslashW(WCHAR *p) { return remove_backslash(p); }
static WINAPI BOOL tt_PathAddExtensionA(char *p, const char *e) { return add_extension(p, e); }
static WINAPI BOOL tt_PathAddExtensionW(WCHAR *p, const WCHAR *e) { return add_extension(p, e); }
static WINAPI BOOL tt_PathRenameExtensionA(char *p, const char *e) { return rename_extension(p, e); }
static WINAPI BOOL tt_PathRenameExtensionW(WCHAR *p, const WCHAR *e) { return rename_extension(p, e); }
static WINAPI void tt_PathRemoveExtensionA(char *p) { remove_extension(p); }
static WINAPI void tt_PathRemoveExtensionW(WCHAR *p) { remove_extension(p); }
static WINAPI void tt_PathStripPathA(char *p) { strip_path(p); }
static WINAPI void tt_PathStripPathW(WCHAR *p) { strip_path(p); }
static WINAPI BOOL tt_PathUnquoteSpacesA(char *p) { return unquote_spaces(p); }
static WINAPI BOOL tt_PathUnquoteSpacesW(WCHAR *p) { return unquote_spaces(p); }
static WINAPI BOOL tt_PathQuoteSpacesA(char *p) { return quote_spaces(p); }
static WINAPI BOOL tt_PathQuoteSpacesW(WCHAR *p) { return quote_spaces(p); }
static WINAPI void tt_PathRemoveBlanksA(char *p) { remove_blanks(p); }
static WINAPI void tt_PathRemoveBlanksW(WCHAR *p) { remove_blanks(p); }
static WINAPI BOOL tt_PathIsFileSpecA(const char *p) { return is_file_spec(p); }
static WINAPI BOOL tt_PathIsFileSpecW(const WCHAR *p) { return is_file_spec(p); }
static WINAPI BOOL tt_PathIsLFNFileSpecA(const char *p) { return is_lfn_file_spec(p); }
static WINAPI BOOL tt_PathIsLFNFileSpecW(const WCHAR *p) { return is_lfn_file_spec(p); }
static WINAPI int tt_PathGetDriveNumberA(const char *p) { return get_drive_number(p); }
static WINAPI int tt_PathGetDriveNumberW(const WCHAR *p) { return get_drive_number(p); }
static WINAPI char *tt_PathBuildRootA(char *p, int d) { return build_root(p, d); }
static WINAPI WCHAR *tt_PathBuildRootW(WCHAR *p, int d) { return build_root(p, d); }
static WINAPI int tt_PathCommonPrefixA(const char *a, const char *b, char *o) { return common_prefix(a, b, o); }
static WINAPI int tt_PathCommonPrefixW(const WCHAR *a, const WCHAR *b, WCHAR *o) { return common_prefix(a, b, o); }
static WINAPI BOOL tt_PathIsPrefixA(const char *a, const char *b) { return is_prefix(a, b); }
static WINAPI BOOL tt_PathIsPrefixW(const WCHAR *a, const WCHAR *b) { return is_prefix(a, b); }
static WINAPI BOOL tt_PathIsSameRootA(const char *a, const char *b) { return is_same_root(a, b); }
static WINAPI BOOL tt_PathIsSameRootW(const WCHAR *a, const WCHAR *b) { return is_same_root(a, b); }
static WINAPI BOOL tt_PathCanonicalizeA(char *o, const char *p) { return canonicalize(o, p); }
static WINAPI BOOL tt_PathCanonicalizeW(WCHAR *o, const WCHAR *p) { return canonicalize(o, p); }
static WINAPI char *tt_PathCombineA(char *o, const char *d, const char *f) { return combine(o, d, f); }
static WINAPI WCHAR *tt_PathCombineW(WCHAR *o, const WCHAR *d, const WCHAR *f) { return combine(o, d, f); }
static WINAPI BOOL tt_PathAppendA(char *p, const char *m) { return append(p, m); }
static WINAPI BOOL tt_PathAppendW(WCHAR *p, const WCHAR *m) { return append(p, m); }
static WINAPI BOOL tt_PathMakePrettyA(char *p) { return make_pretty(p); }
static WINAPI BOOL tt_PathMakePrettyW(WCHAR *p) { return make_pretty(p); }
static WINAPI BOOL tt_PathRelativePathToA(char *o, const char *f, DWORD fa, const char *t, DWORD ta) { return relative_path_to(o, f, fa, t, ta); }
static WINAPI BOOL tt_PathRelativePathToW(WCHAR *o, const WCHAR *f, DWORD fa, const WCHAR *t, DWORD ta) { return relative_path_to(o, f, fa, t, ta); }
static HRESULT match_spec_a(const char *n, const char *s, DWORD f)   /* '?' is one character: ASCII as it is, all other text as UTF-16 */
{
    return !n || !s || (tt_str_ascii(n) && tt_str_ascii(s)) ? match_spec_ex(n, s, f) : match_spec_ex(to_w(n).c_str(), to_w(s).c_str(), f);
}
static WINAPI BOOL tt_PathMatchSpecA(const char *n, const char *s) { return n && s && (!*s || match_spec_a(n, s, PMSF_MULTIPLE) == S_OK); }
static WINAPI BOOL tt_PathMatchSpecW(const WCHAR *n, const WCHAR *s) { return match_spec(n, s); }
static WINAPI HRESULT tt_PathMatchSpecExA(const char *n, const char *s, DWORD f) { return match_spec_a(n, s, f); }
static WINAPI HRESULT tt_PathMatchSpecExW(const WCHAR *n, const WCHAR *s, DWORD f) { return match_spec_ex(n, s, f); }
static WINAPI void tt_PathUndecorateA(char *p) { undecorate(p); }
static WINAPI void tt_PathUndecorateW(WCHAR *p) { undecorate(p); }
static WINAPI const char *tt_PathFindSuffixArrayA(const char *p, const char **s, int n) { return find_suffix_array(p, s, n); }
static WINAPI const WCHAR *tt_PathFindSuffixArrayW(const WCHAR *p, const WCHAR **s, int n) { return find_suffix_array(p, s, n); }
static WINAPI int tt_PathParseIconLocationA(char *p) { return parse_icon_location(p); }
static WINAPI int tt_PathParseIconLocationW(WCHAR *p) { return parse_icon_location(p); }
static WINAPI BOOL tt_PathIsValidCharA(char c, DWORD cls) { return is_valid_char((unsigned char)c, cls); }
static WINAPI BOOL tt_PathIsValidCharW(WCHAR c, DWORD cls) { return is_valid_char(c, cls); }
static WINAPI UINT tt_PathGetCharTypeA(unsigned char c) { return get_char_type(c); }
static WINAPI UINT tt_PathGetCharTypeW(WCHAR c) { return get_char_type(c); }
static WINAPI BOOL tt_PathCompactPathExA(char *o, const char *s, UINT m, DWORD f) { return compact_path_ex(o, s, m, f); }
static WINAPI BOOL tt_PathCompactPathExW(WCHAR *o, const WCHAR *s, UINT m, DWORD f) { return compact_path_ex(o, s, m, f); }
/* shlwapi #?: skip the "//" in front of a URL's host */
static WINAPI char *tt_PathSkipLeadingSlashesA(const char *p)
{
    if (p && p[0] == '/' && p[1] == '/') p += 2;
    return (char *)p;
}

/* file-system functions: the A versions run the W ones on a converted copy */
static WINAPI BOOL tt_PathFileExistsW(const WCHAR *p) { return file_exists(p); }
static WINAPI BOOL tt_PathFileExistsA(const char *p) { if (!p) return FALSE; wstr w = to_w(p); return file_exists(w.c_str()); }
static WINAPI BOOL tt_PathIsDirectoryW(const WCHAR *p) { return is_directory(p); }
static WINAPI BOOL tt_PathIsDirectoryA(const char *p) { if (!p) return FALSE; wstr w = to_w(p); return is_directory(w.c_str()); }
static WINAPI BOOL tt_PathIsDirectoryEmptyW(const WCHAR *p) { return is_directory_empty(p); }
static WINAPI BOOL tt_PathIsDirectoryEmptyA(const char *p) { if (!p) return FALSE; wstr w = to_w(p); return is_directory_empty(w.c_str()); }
static WINAPI BOOL tt_PathIsNetworkPathW(const WCHAR *p) { return is_network_path(p); }
static WINAPI BOOL tt_PathIsNetworkPathA(const char *p) { if (!p) return FALSE; wstr w = to_w(p); return is_network_path(w.c_str()); }
static WINAPI BOOL tt_PathFileExistsAndAttributesW(const WCHAR *p, DWORD *attr)
{
    DWORD inv = INVALID_ATTR;
    if (attr && !tt_poke_copy(attr, &inv, sizeof inv)) return FALSE;
    if (!p) return FALSE;
    std::u16string wp;
    if (!tt_peek_guest_wstr(p, wp)) return FALSE;
    DWORD a = file_attr((const WCHAR *)wp.c_str());
    if (attr && !tt_poke_copy(attr, &a, sizeof a)) return FALSE;
    return a != INVALID_ATTR;
}
static WINAPI BOOL tt_PathFileExistsAndAttributesA(const char *p, DWORD *attr)
{
    DWORD inv = INVALID_ATTR;
    if (attr && !tt_poke_copy(attr, &inv, sizeof inv)) return FALSE;
    if (!p) return FALSE;
    std::string sp;
    if (!tt_peek_guest_astr(p, sp)) return FALSE;
    wstr w = to_w(sp.c_str());
    return tt_PathFileExistsAndAttributesW(w.c_str(), attr);
}
static WINAPI BOOL tt_PathFileExistsDefExtW(WCHAR *p, DWORD which) { return file_exists_def_ext(p, which); }
static WINAPI BOOL tt_PathFileExistsDefExtA(char *p, DWORD which)
{
    if (!p) return FALSE;
    WCHAR w[MAXP]; wstr s = to_w(p); put(w, s.c_str(), s.size(), MAXP);
    if (!file_exists_def_ext(w, which)) return FALSE;
    put_a(p, w, MAXP);
    return TRUE;
}
static WINAPI BOOL tt_PathFindOnPathExW(WCHAR *f, const WCHAR **dirs, DWORD which) { return find_on_path_ex(f, dirs, which); }
static WINAPI BOOL tt_PathFindOnPathW(WCHAR *f, const WCHAR **dirs) { return find_on_path_ex(f, dirs, 0); }
static WINAPI BOOL tt_PathFindOnPathExA(char *f, const char **dirs, DWORD which)
{
    if (!f) return FALSE;
    std::vector<wstr> wd; std::vector<const WCHAR *> wp;
    if (dirs) { for (const char **d = dirs; *d; d++) wd.push_back(to_w(*d)); for (auto &s : wd) wp.push_back(s.c_str()); wp.push_back(nullptr); }
    WCHAR w[MAXP]; wstr s = to_w(f); put(w, s.c_str(), s.size(), MAXP);
    if (!find_on_path_ex(w, dirs ? wp.data() : nullptr, which)) return FALSE;
    put_a(f, w, MAXP);
    return TRUE;
}
static WINAPI BOOL tt_PathFindOnPathA(char *f, const char **dirs) { return tt_PathFindOnPathExA(f, dirs, 0); }
static WINAPI BOOL tt_PathSearchAndQualifyW(const WCHAR *p, WCHAR *buf, UINT len)
{
    DWORD saved = tt_get_last_error();
    BOOL r = search_and_qualify(p, buf, len);
    tt_set_last_error(saved);
    return r;
}
static WINAPI BOOL tt_PathSearchAndQualifyA(const char *p, char *buf, UINT len)
{
    if (!p || !buf || !len) return FALSE;
    wstr w = to_w(p); WCHAR o[MAXP * 2];
    if (!search_and_qualify(w.c_str(), o, MAXP * 2)) return FALSE;
    std::string a = to_a(o);
    if (a.size() >= len) return FALSE;
    put(buf, a.c_str(), a.size(), len);
    return TRUE;
}
static WINAPI BOOL tt_PathIsSystemFolderW(const WCHAR *p, DWORD attr) { return is_system_folder(p, attr); }
static WINAPI BOOL tt_PathIsSystemFolderA(const char *p, DWORD attr) { wstr w = to_w(p); return is_system_folder(p ? w.c_str() : nullptr, attr); }
static WINAPI BOOL tt_PathMakeSystemFolderW(const WCHAR *p) { return make_system_folder(p); }
static WINAPI BOOL tt_PathMakeSystemFolderA(const char *p) { if (!p) return FALSE; wstr w = to_w(p); return make_system_folder(w.c_str()); }
static WINAPI BOOL tt_PathUnmakeSystemFolderW(const WCHAR *p) { return unmake_system_folder(p); }
static WINAPI BOOL tt_PathUnmakeSystemFolderA(const char *p) { if (!p) return FALSE; wstr w = to_w(p); return unmake_system_folder(w.c_str()); }
static WINAPI BOOL tt_PathIsContentTypeW(const WCHAR *p, const WCHAR *t) { return is_content_type(p, t); }
static WINAPI BOOL tt_PathIsContentTypeA(const char *p, const char *t)
{
    if (!p || !t) return FALSE;
    wstr a = to_w(p), b = to_w(t);
    return is_content_type(a.c_str(), b.c_str());
}
static WINAPI BOOL tt_PathUnExpandEnvStringsW(const WCHAR *p, WCHAR *buf, UINT len) { return unexpand_env(p, buf, len); }
static WINAPI BOOL tt_PathUnExpandEnvStringsA(const char *p, char *buf, UINT len)
{
    if (!p || !buf) return FALSE;
    wstr w = to_w(p); WCHAR o[MAXP * 2];
    if (!unexpand_env(w.c_str(), o, MAXP * 2)) return FALSE;
    std::string a = to_a(o);
    if (a.size() >= len) return FALSE;
    put(buf, a.c_str(), a.size(), len);
    return TRUE;
}
static WINAPI BOOL tt_PathCompactPathW(HDC dc, WCHAR *p, UINT dx) { return compact_path(dc, p, dx); }
static WINAPI BOOL tt_PathCompactPathA(HDC dc, char *p, UINT dx)
{
    if (!dc && !p) return TRUE;
    if (!p) return FALSE;
    size_t alen = 0;
    if (!tt_safe_cstrnlen(p, MAXP * 4, &alen) || !tt_mem_writable(p, alen + 1)) return TRUE;
    if (!alen) return TRUE;
    WCHAR w[MAXP]; wstr s = to_w(p); put(w, s.c_str(), s.size(), MAXP);
    wstr before(w);
    BOOL r = compact_path(dc, w, dx);
    if (r && before != w) {
        std::string a = to_a(w);
        size_t cap = MAXP;
        size_t need = a.size() + 1 < cap ? a.size() + 1 : cap;
        if (need > alen + 1 && !tt_mem_writable(p, need)) cap = alen + 1;
        put(p, a.c_str(), a.size(), cap);
    }
    return r;
}
static WINAPI void tt_PathSetDlgItemPathW(HWND d, int id, const WCHAR *p) { set_dlg_item_path(d, id, p); }
static WINAPI void tt_PathSetDlgItemPathA(HWND d, int id, const char *p)
{
    if (!SHL_API("user32", GetDlgItem, HWND, HWND, int)(d, id)) return;
    size_t n = 0;
    if (p && !tt_safe_cstrnlen(p, MAXP * 4, &n)) return;
    wstr w = to_w(p);
    set_dlg_item_path(d, id, p ? w.c_str() : nullptr);
}

TT_EXPORTS("shlwapi", shlwapi_path,
    TT_X(PathFindFileNameA), TT_X(PathFindFileNameW), TT_X(PathFindExtensionA), TT_X(PathFindExtensionW),
    TT_X(PathFindNextComponentA), TT_X(PathFindNextComponentW), TT_X(PathGetArgsA), TT_X(PathGetArgsW),
    TT_X(PathRemoveArgsA), TT_X(PathRemoveArgsW), TT_X(PathIsRootA), TT_X(PathIsRootW),
    TT_X(PathIsRelativeA), TT_X(PathIsRelativeW), TT_X(PathIsUNCA), TT_X(PathIsUNCW),
    TT_X(PathIsUNCServerA), TT_X(PathIsUNCServerW), TT_X(PathIsUNCServerShareA), TT_X(PathIsUNCServerShareW),
    TT_X(PathRemoveFileSpecA), TT_X(PathRemoveFileSpecW), TT_X(PathStripToRootA), TT_X(PathStripToRootW),
    TT_X(PathSkipRootA), TT_X(PathSkipRootW), TT_X(PathAddBackslashA), TT_X(PathAddBackslashW),
    TT_X(PathRemoveBackslashA), TT_X(PathRemoveBackslashW), TT_X(PathAddExtensionA), TT_X(PathAddExtensionW),
    TT_X(PathRenameExtensionA), TT_X(PathRenameExtensionW), TT_X(PathRemoveExtensionA), TT_X(PathRemoveExtensionW),
    TT_X(PathStripPathA), TT_X(PathStripPathW), TT_X(PathUnquoteSpacesA), TT_X(PathUnquoteSpacesW),
    TT_X(PathQuoteSpacesA), TT_X(PathQuoteSpacesW), TT_X(PathRemoveBlanksA), TT_X(PathRemoveBlanksW),
    TT_X(PathIsFileSpecA), TT_X(PathIsFileSpecW), TT_X(PathIsLFNFileSpecA), TT_X(PathIsLFNFileSpecW),
    TT_X(PathGetDriveNumberA), TT_X(PathGetDriveNumberW), TT_X(PathBuildRootA), TT_X(PathBuildRootW),
    TT_X(PathCommonPrefixA), TT_X(PathCommonPrefixW), TT_X(PathIsPrefixA), TT_X(PathIsPrefixW),
    TT_X(PathIsSameRootA), TT_X(PathIsSameRootW), TT_X(PathCanonicalizeA), TT_X(PathCanonicalizeW),
    TT_X(PathCombineA), TT_X(PathCombineW), TT_X(PathAppendA), TT_X(PathAppendW),
    TT_X(PathMakePrettyA), TT_X(PathMakePrettyW), TT_X(PathRelativePathToA), TT_X(PathRelativePathToW),
    TT_X(PathMatchSpecA), TT_X(PathMatchSpecW), TT_X(PathMatchSpecExA), TT_X(PathMatchSpecExW),
    TT_X(PathUndecorateA), TT_X(PathUndecorateW), TT_X(PathFindSuffixArrayA), TT_X(PathFindSuffixArrayW),
    TT_X(PathParseIconLocationA), TT_X(PathParseIconLocationW), TT_X(PathIsValidCharA), TT_X(PathIsValidCharW),
    TT_X(PathGetCharTypeA), TT_X(PathGetCharTypeW), TT_X(PathCompactPathExA), TT_X(PathCompactPathExW),
    TT_X(PathSkipLeadingSlashesA),
    TT_X(PathFileExistsA), TT_X(PathFileExistsW), TT_X(PathIsDirectoryA), TT_X(PathIsDirectoryW),
    TT_X(PathIsDirectoryEmptyA), TT_X(PathIsDirectoryEmptyW), TT_X(PathIsNetworkPathA), TT_X(PathIsNetworkPathW),
    TT_X(PathFileExistsAndAttributesA), TT_X(PathFileExistsAndAttributesW),
    TT_X(PathFileExistsDefExtA), TT_X(PathFileExistsDefExtW), TT_X(PathFindOnPathExA), TT_X(PathFindOnPathExW),
    TT_X(PathFindOnPathA), TT_X(PathFindOnPathW), TT_X(PathSearchAndQualifyA), TT_X(PathSearchAndQualifyW),
    TT_X(PathIsSystemFolderA), TT_X(PathIsSystemFolderW), TT_X(PathMakeSystemFolderA), TT_X(PathMakeSystemFolderW),
    TT_X(PathUnmakeSystemFolderA), TT_X(PathUnmakeSystemFolderW), TT_X(PathIsContentTypeA), TT_X(PathIsContentTypeW),
    TT_X(PathUnExpandEnvStringsA), TT_X(PathUnExpandEnvStringsW), TT_X(PathCompactPathA), TT_X(PathCompactPathW),
    TT_X(PathSetDlgItemPathA), TT_X(PathSetDlgItemPathW))
