/*
 * PathCch* / PathAlloc* (api-ms-win-core-path-l1-1-0, kernelbase): Windows path manipulation
 * on WCHAR strings. VKD3D-Proton's d3d12.dll uses it to find d3d12core.dll next to itself.
 *
 * Windows semantics, not Unix ones: only '\' separates (unless PATHCCH_CANONICALIZE_SLASHES),
 * roots are "X:", "X:\", "\", "\\server\share", "\\?\X:\", "\\?\UNC\server\share" and
 * "\\?\Volume{GUID}\", and the functions report S_FALSE when there was nothing to change.
 */
#include "titania.h"
#include "com.h"
#include <vector>

namespace {

constexpr size_t MAX_CCH = 0x8000, MAX_PATH_ = 260;
constexpr size_t STRSAFE_MAX_CCH = 0x7FFFFFFF;            /* the Ex backslash functions take any strsafe size (Win11) */
constexpr HRESULT E_INSUFFICIENT = (HRESULT)0x8007007A;   /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
constexpr HRESULT E_RANGE = (HRESULT)0x800700CE;          /* HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE) */
enum : ULONG {
    ALLOW_LONG_PATHS = 0x01, FORCE_ENABLE_LONG = 0x02, FORCE_DISABLE_LONG = 0x04, DO_NOT_NORMALIZE_SEGMENTS = 0x08,
    ENSURE_IS_EXTENDED_LENGTH_PATH = 0x10, ENSURE_TRAILING_SLASH = 0x20, CANONICALIZE_SLASHES = 0x40,
};
using WStr = std::vector<WCHAR>;   /* without terminator */
bool failed(HRESULT hr) { return hr < 0; }

bool is_alpha(WCHAR c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool prefix_ci(const WCHAR *p, const char *s)
{
    for (; *s; p++, s++) {
        WCHAR c = *p; if (c >= 'a' && c <= 'z') c -= 32;
        char d = *s; if (d >= 'a' && d <= 'z') d -= 32;
        if (c != (WCHAR)d) return false;
    }
    return true;
}
bool is_drive(const WCHAR *p) { return is_alpha(p[0]) && p[1] == ':'; }
bool is_prefixed(const WCHAR *p) { return p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\'; }
bool is_prefixed_disk(const WCHAR *p) { return is_prefixed(p) && is_drive(p + 4); }
bool is_prefixed_unc(const WCHAR *p) { return is_prefixed(p) && prefix_ci(p + 4, "UNC\\"); }
bool is_prefixed_volume(const WCHAR *p)
{
    if (!is_prefixed(p) || !prefix_ci(p + 4, "Volume{")) return false;
    for (int i = 11; i < 47; i++) if (!p[i]) return false;
    return p[47] == '}';                                   /* \\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} */
}
bool is_unc(const WCHAR *p) { return p[0] == '\\' && p[1] == '\\' && p[2] != '?'; }
const WCHAR *seg_end(const WCHAR *p) { while (*p && *p != '\\') p++; return p; }
size_t wlen(const WCHAR *p) { size_t n = 0; while (p[n]) n++; return n; }
/* length of a string that must be terminated within cch characters, or cch if it is not */
size_t wnlen(const WCHAR *p, size_t cch) { size_t n = 0; while (n < cch && p[n]) n++; return n; }

/* Length of the root, including its backslash when there is one; -1 for a relative path,
 * -2 for a "\\?\" path whose root is not understood. */
long root_len(const WCHAR *p)
{
    if (is_prefixed_volume(p)) return p[48] == '\\' ? 49 : 48;
    if (is_prefixed_disk(p)) return p[6] == '\\' ? 7 : 6;
    if (is_prefixed_unc(p) || is_unc(p)) {                /* \\server\share\ */
        size_t off = is_unc(p) ? 2 : 8;
        if (p[off] == '\\') return (long)off;             /* empty server ("\\\\...") */
        const WCHAR *e = seg_end(p + off);
        if (*e) {
            if (!e[1]) return (long)(e + 1 - p);          /* "\\server\" */
            e = seg_end(e + 1);
            if (*e) e++;
        }
        return (long)(e - p);
    }
    if (is_prefixed(p) || (p[0] == '\\' && p[1] == '\\')) return -2;
    if (p[0] == '\\') return 1;
    if (is_drive(p)) return p[2] == '\\' ? 3 : 2;
    return -1;
}
/* "X:\", "\", "\\?\X:\" and "\\?\Volume{...}\" roots end with a backslash that is part of the root */
bool backslash_root(const WCHAR *p, size_t len)
{
    long r = root_len(p);
    return r > 0 && (size_t)r == len && p[len - 1] == '\\' && !is_unc(p) && !is_prefixed_unc(p);
}

HRESULT copy_out(const WStr &s, WCHAR *out, size_t cch)
{
    if (s.size() + 1 > cch) { out[0] = 0; return E_INSUFFICIENT; }
    for (size_t i = 0; i < s.size(); i++) out[i] = s[i];
    out[s.size()] = 0;
    return S_OK;
}

bool bad_flags(ULONG f)
{
    if ((f & FORCE_ENABLE_LONG) && (f & FORCE_DISABLE_LONG)) return true;
    if ((f & (FORCE_ENABLE_LONG | FORCE_DISABLE_LONG)) && !(f & ALLOW_LONG_PATHS)) return true;
    if ((f & ENSURE_IS_EXTENDED_LENGTH_PATH) && (f & ALLOW_LONG_PATHS)) return true;
    return false;
}

/* Remove "." and ".." segments (never above the root), strip trailing dots, normalise the root
 * ("\\?\X:" and "\\?\UNC\" prefixes are dropped unless an extended path is requested).
 * *peak: the longest the output gets on the way (Windows builds it in the caller's buffer: a segment
 * and its backslash are there before a ".." removes them). */
HRESULT canonicalize(const WCHAR *in, ULONG flags, WStr &res, size_t *peak = nullptr)
{
    if (!in || bad_flags(flags)) return E_INVALIDARG;
    size_t n = wlen(in);
    if ((n + 1 > MAX_PATH_ && !(flags & (ALLOW_LONG_PATHS | ENSURE_IS_EXTENDED_LENGTH_PATH))) || n + 1 > MAX_CCH) return E_RANGE;
    const ULONG in_flags = flags;
    if (flags & ENSURE_IS_EXTENDED_LENGTH_PATH) flags |= DO_NOT_NORMALIZE_SEGMENTS;

    WStr src(in, in + n);
    if (flags & CANONICALIZE_SLASHES) {                   /* '/' -> '\', collapse runs after any UNC "\\" */
        WStr t;
        for (size_t i = 0; i < src.size(); i++) {
            WCHAR c = src[i] == '/' ? '\\' : src[i];
            if (c == '\\' && i >= 2 && !t.empty() && t.back() == '\\') continue;
            t.push_back(c);
        }
        src = t;
    }
    src.push_back(0);
    const WCHAR *p = src.data();
    size_t total = src.size() - 1;

    res.clear();
    size_t pos = 0;
    bool is_unc_root = false, drive_rel = false;
    if (is_prefixed_volume(p)) {
        pos = p[48] == '\\' ? 49 : 48;
        res.assign(p, p + pos);
    } else if (is_prefixed_disk(p)) {
        if (flags & ENSURE_IS_EXTENDED_LENGTH_PATH) { res.assign(p, p + 6); }
        else { res.assign(p + 4, p + 6); }
        pos = 6;
        if (p[pos] == '\\') { res.push_back('\\'); pos++; }
        else if (!p[pos] || (p[pos] == '.' && (!p[pos + 1] || (p[pos + 1] == '.' && !p[pos + 2])))) {
            res.push_back('\\');
            pos = total;
        }
    } else if (is_prefixed_unc(p)) {
        is_unc_root = true;
        res = { '\\', '\\' };
        pos = 8;
    } else if (p[0] == '\\' && p[1] == '\\' && p[2] == '.' && p[3] == '\\') {
        is_unc_root = true;
        res = { '\\', '\\' };
        pos = 4;
    } else if (p[0] == '\\' && p[1] == '\\' && p[2] != '?') {
        is_unc_root = true;
        res = { '\\', '\\' };
        pos = 2;
    } else if (p[0] == '\\') {
        res.push_back('\\');
        pos = 1;
    } else if (is_drive(p)) {
        if (p[2] == '\\') { res.assign(p, p + 3); pos = 3; }
        else { res.assign(p, p + 2); pos = 2; drive_rel = true; }
    }
    size_t root = res.size();

    /* Drive-relative paths: "C:", trailing-slash dot forms ("C:.\", "C:..\"), or DO_NOT_NORMALIZE_SEGMENTS stay untouched;
     * bare dot forms ("C:.", "C:..", "C:...", "C:.\.") normalize to "C:\" when segment normalization is enabled. */
    bool skip_norm = false;
    if (drive_rel && (pos == total || p[pos] == '.')) {
        /* Win11 26100: an explicit DO_NOT_NORMALIZE_SEGMENTS turns "C:" into "C:\"; the extended-path flag keeps "C:" */
        if (pos == total && (in_flags & (DO_NOT_NORMALIZE_SEGMENTS | ENSURE_IS_EXTENDED_LENGTH_PATH)) == DO_NOT_NORMALIZE_SEGMENTS) {
            res.push_back('\\');
            skip_norm = true;
        } else if (pos == total || (flags & DO_NOT_NORMALIZE_SEGMENTS) || p[total - 1] == '\\') {
            res.insert(res.end(), p + pos, p + total);
            skip_norm = true;
        } else {
            bool dots_only = true;
            for (size_t i = pos; i < total; i++) if (p[i] != '.' && p[i] != '\\') { dots_only = false; break; }
            if (dots_only) { res.push_back('\\'); skip_norm = true; }
        }
    }

    if (!skip_norm) {
        std::vector<WStr> segs;
        bool trailing = total > pos && p[total - 1] == '\\';
        bool popped_to_empty = false;
        size_t run = root;   /* the length of the output so far */
        for (const WCHAR *s = p + pos; *s; ) {
            const WCHAR *e = seg_end(s);
            WStr seg(s, e);
            if (seg.size() == 1 && seg[0] == '.') {
                /* drop */
            } else if (seg.size() == 2 && seg[0] == '.' && seg[1] == '.') {
                if (!segs.empty()) {
                    run -= segs.back().size() + (segs.size() > 1);
                    segs.pop_back();
                    if (segs.empty() && root == 0) popped_to_empty = true;
                    else if (segs.empty() && is_unc_root && !*e) { res = { '\\' }; root = 1; }
                } else if (is_unc_root && res.size() == 2 && !*e && total > pos + 2 && p[pos] == '\\') {
                    res = { '\\' }; root = 1;
                }
            } else {
                run += seg.size() + !segs.empty();
                if (peak && run + (*e ? 1 : 0) > *peak) *peak = run + (*e ? 1 : 0);
                segs.push_back(seg);
            }
            if (!*e) break;
            s = e + 1;
        }
        if (popped_to_empty && root == 0 && !segs.empty()) { res.push_back('\\'); root = 1; }
        for (size_t i = 0; i < segs.size(); i++) {
            if (i) res.push_back('\\');
            res.insert(res.end(), segs[i].begin(), segs[i].end());
        }
        if (trailing && !segs.empty()) res.push_back('\\');
        else if (trailing && segs.empty() && is_unc_root && total >= pos + 2 && p[total - 2] == '\\' && (p[pos] == '.' || p[pos] == '\\')) res.push_back('\\');

        if (!(flags & DO_NOT_NORMALIZE_SEGMENTS)) {        /* "a." -> "a", but keep "*." */
            while (res.size() > root && res.back() == '.' && !(res.size() >= 2 && res[res.size() - 2] == '*')) res.pop_back();
            if (res.size() == 2 && res[0] == ':' && res[1] == ':' && total > 2 && p[2] == '.') res.push_back('\\');
        }
    }
    if (res.empty()) res.push_back('\\');
    bool want_long = (flags & ENSURE_IS_EXTENDED_LENGTH_PATH) != 0;
    if ((flags & ALLOW_LONG_PATHS) && !(flags & FORCE_DISABLE_LONG) &&
        ((flags & FORCE_ENABLE_LONG) || res.size() >= MAX_PATH_)) want_long = true;
    if (want_long) {
        if (res.size() >= 2 && is_alpha(res[0]) && res[1] == ':')
            res.insert(res.begin(), { '\\', '\\', '?', '\\' });
        else if (res.size() >= 2 && res[0] == '\\' && res[1] == '\\' && !(res.size() >= 4 && res[2] == '?' && res[3] == '\\')) {
            res.erase(res.begin(), res.begin() + 2);
            res.insert(res.begin(), { '\\', '\\', '?', '\\', 'U', 'N', 'C', '\\' });
        }
    }
    if ((flags & ENSURE_TRAILING_SLASH) && res.back() != '\\') res.push_back('\\');
    return S_OK;
}

HRESULT combine(const WCHAR *p1, const WCHAR *p2, ULONG flags, WStr &res)
{
    if (!p1 && !p2) return E_INVALIDARG;
    WStr s;
    if (!p1) s.assign(p2, p2 + wlen(p2));
    else if (!p2 || !*p2) s.assign(p1, p1 + wlen(p1));
    else if (is_drive(p2) || (p2[0] == '\\' && p2[1] == '\\')) s.assign(p2, p2 + wlen(p2));   /* p2 is absolute */
    else {
        s.assign(p1, p1 + wlen(p1));
        if (p2[0] == '\\') {                               /* root-relative: keep only p1's root */
            s.push_back(0);
            long r = root_len(s.data());
            s.pop_back();
            if (r > 0) { s.resize((size_t)r); if (s.back() == '\\') s.pop_back(); }
            else p2++;
        }
        if (!s.empty() && s.back() != '\\' && p2[0] && p2[0] != '\\') s.push_back('\\');
        s.insert(s.end(), p2, p2 + wlen(p2));
    }
    s.push_back(0);
    return canonicalize(s.data(), flags, res);
}

WCHAR *local_dup(const WStr &s)
{
    WCHAR *p = (WCHAR *)tt_local_alloc((s.size() + 1) * sizeof(WCHAR), false);
    if (!p) return NULL;
    for (size_t i = 0; i < s.size(); i++) p[i] = s[i];
    p[s.size()] = 0;
    return p;
}

} // namespace

static WINAPI HRESULT tt_PathCchCanonicalizeEx(WCHAR *out, size_t cch, const WCHAR *in, ULONG flags)
{
    if (!out || !cch || cch > MAX_CCH) return E_INVALIDARG;
    WStr r;
    size_t peak = 0;
    HRESULT hr = canonicalize(in, flags, r, &peak);
    if (hr == E_RANGE && cch < MAX_PATH_) hr = E_INSUFFICIENT;   /* a buffer smaller than MAX_PATH overflows first (Win11) */
    if (failed(hr)) { out[0] = 0; return hr; }
    /* Win11 26100 PathCchCanonicalize(Ex): bare "X:" gets a trailing '\' when the buffer has room (cch >= 4),
     * unlike PathAllocCanonicalize which keeps "X:". */
    if (r.size() == 2 && is_drive(r.data()) && !(flags & ENSURE_IS_EXTENDED_LENGTH_PATH) && cch >= 4)
        r.push_back('\\');
    if (peak + 1 > cch) { out[0] = 0; return E_INSUFFICIENT; }
    return copy_out(r, out, cch);
}
static WINAPI HRESULT tt_PathCchCanonicalize(WCHAR *out, size_t cch, const WCHAR *in) { return tt_PathCchCanonicalizeEx(out, cch, in, 0); }
static WINAPI HRESULT tt_PathAllocCanonicalize(const WCHAR *in, ULONG flags, WCHAR **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    WStr r;
    HRESULT hr = canonicalize(in, flags, r);
    if (failed(hr)) return hr;
    return (*out = local_dup(r)) ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_PathCchCombineEx(WCHAR *out, size_t cch, const WCHAR *p1, const WCHAR *p2, ULONG flags)
{
    if (!out || !cch || cch > MAX_CCH) return E_INVALIDARG;
    WStr r;
    HRESULT hr = combine(p1, p2, flags, r);
    if (hr == E_RANGE && cch <= MAX_PATH_) hr = E_INSUFFICIENT;
    if (failed(hr)) { out[0] = 0; return hr; }
    return copy_out(r, out, cch);
}
static WINAPI HRESULT tt_PathCchCombine(WCHAR *out, size_t cch, const WCHAR *p1, const WCHAR *p2) { return tt_PathCchCombineEx(out, cch, p1, p2, 0); }
static WINAPI HRESULT tt_PathAllocCombine(const WCHAR *p1, const WCHAR *p2, ULONG flags, WCHAR **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    WStr r;
    HRESULT hr = combine(p1, p2, flags, r);
    if (failed(hr)) return hr;
    return (*out = local_dup(r)) ? S_OK : E_OUTOFMEMORY;
}

/* a leading single '\' of p2 is appended, not root-relative; like CombineEx, a failure past the argument
 * check empties path1 (Win11) */
static WINAPI HRESULT tt_PathCchAppendEx(WCHAR *path, size_t cch, const WCHAR *more, ULONG flags)
{
    if (!path || !cch || cch > MAX_CCH) return E_INVALIDARG;
    if (more && more[0] == '\\' && more[1] != '\\') more++;
    WStr r;
    HRESULT hr = combine(path, more, flags, r);
    if (hr == E_RANGE && cch <= MAX_PATH_) hr = E_INSUFFICIENT;
    if (failed(hr)) { path[0] = 0; return hr; }
    return copy_out(r, path, cch);
}
static WINAPI HRESULT tt_PathCchAppend(WCHAR *path, size_t cch, const WCHAR *more) { return tt_PathCchAppendEx(path, cch, more, 0); }

static WINAPI HRESULT tt_PathCchAddBackslashEx(WCHAR *path, size_t cch, WCHAR **end, size_t *remaining)
{
    if (end) *end = NULL;
    if (remaining) *remaining = 0;
    if (!path || cch > STRSAFE_MAX_CCH) return E_INVALIDARG;
    if (!cch) return E_INSUFFICIENT;
    size_t n = wnlen(path, cch);
    if (n == cch) return E_INSUFFICIENT;
    bool need = n && path[n - 1] != '\\';
    if (need && n + 2 > cch) return E_INSUFFICIENT;
    if (need) { path[n++] = '\\'; path[n] = 0; }
    if (end) *end = path + n;
    if (remaining) *remaining = cch - n;
    return need ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_PathCchAddBackslash(WCHAR *path, size_t cch) { return tt_PathCchAddBackslashEx(path, cch, NULL, NULL); }

static WINAPI HRESULT tt_PathCchRemoveBackslashEx(WCHAR *path, size_t cch, WCHAR **end, size_t *remaining)
{
    if (end) *end = NULL;
    if (remaining) *remaining = 0;
    if (!path || !cch || cch > STRSAFE_MAX_CCH) return E_INVALIDARG;
    size_t n = wnlen(path, cch);
    if (n == cch) return E_INVALIDARG;
    HRESULT hr = S_FALSE;
    if (n && path[n - 1] == '\\') {
        if (!backslash_root(path, n)) { path[--n] = 0; hr = S_OK; }
        else n--;                                          /* a root keeps its '\'; *end points at it (Win11) */
    }
    if (end) *end = path + n;
    if (remaining) *remaining = cch - n;
    return hr;
}
static WINAPI HRESULT tt_PathCchRemoveBackslash(WCHAR *path, size_t cch) { return tt_PathCchRemoveBackslashEx(path, cch, NULL, NULL); }

/* the extension starts at the last '.' of the last segment (a space also ends it); *ext points
 * at the terminator when there is none */
static WINAPI HRESULT tt_PathCchFindExtension(const WCHAR *path, size_t cch, const WCHAR **ext)
{
    if (ext) *ext = NULL;
    if (!path || !ext || !cch || cch > MAX_CCH) return E_INVALIDARG;
    const WCHAR *dot = NULL, *p = path;
    for (; (size_t)(p - path) < cch && *p; p++) {
        if (*p == '\\' || *p == ' ') dot = NULL;
        else if (*p == '.') dot = p;
    }
    if ((size_t)(p - path) >= cch) return E_INVALIDARG;
    *ext = dot ? dot : p;
    return S_OK;
}
static WINAPI HRESULT tt_PathCchRemoveExtension(WCHAR *path, size_t cch)
{
    const WCHAR *ext;
    HRESULT hr = tt_PathCchFindExtension(path, cch, &ext);
    if (failed(hr)) return hr;
    if (!*ext) return S_FALSE;
    *(WCHAR *)ext = 0;
    return S_OK;
}
/* rename: the old extension is already gone, so an earlier dot ("a.tar" of "a.tar.gz") does not count as one */
static HRESULT add_extension(WCHAR *path, size_t cch, const WCHAR *ext, bool rename)
{
    if (!path || !cch || cch > MAX_CCH || !ext) return E_INVALIDARG;
    for (const WCHAR *q = ext; *q; q++)
        if ((*q == '.' && q > ext) || *q == ' ' || *q == '\\') return E_INVALIDARG;
    const WCHAR *cur;
    HRESULT hr = tt_PathCchFindExtension(path, cch, &cur);
    if (failed(hr)) return hr;
    if (*cur && !rename) return S_FALSE;                   /* already has one */
    size_t n = wnlen(path, cch), dot = ext[0] == '.' ? 0 : 1, el = wlen(ext);
    if (n + dot + el + 1 > cch) return E_INSUFFICIENT;
    if (!ext[0] || (ext[0] == '.' && !ext[1])) return S_OK;
    if (dot) path[n++] = '.';
    for (size_t i = 0; i <= el; i++) path[n + i] = ext[i];
    return S_OK;
}
static WINAPI HRESULT tt_PathCchAddExtension(WCHAR *path, size_t cch, const WCHAR *ext) { return add_extension(path, cch, ext, false); }
static WINAPI HRESULT tt_PathCchRenameExtension(WCHAR *path, size_t cch, const WCHAR *ext)
{
    HRESULT hr = tt_PathCchRemoveExtension(path, cch);
    if (failed(hr)) return hr;
    hr = add_extension(path, cch, ext, true);
    return failed(hr) ? hr : S_OK;
}

static WINAPI BOOL tt_PathCchIsRoot(const WCHAR *path)
{
    if (!path || !*path) return FALSE;
    if (is_unc(path) || is_prefixed_unc(path)) {           /* "\\server" or "\\server\share", no trailing '\' */
        const WCHAR *e = seg_end(path + (is_unc(path) ? 2 : 8));
        if (!*e) return TRUE;
        e = seg_end(e + 1);
        return !*e && e[-1] != '\\';
    }
    size_t n = wlen(path);
    return backslash_root(path, n);
}
static WINAPI HRESULT tt_PathCchSkipRoot(const WCHAR *path, const WCHAR **end)
{
    if (!path || !*path || !end) return E_INVALIDARG;
    long r = root_len(path);
    if (r < 0) return E_INVALIDARG;
    *end = path + r;
    return S_OK;
}
static WINAPI HRESULT tt_PathCchStripToRoot(WCHAR *path, size_t cch)
{
    if (!path || !cch || cch > MAX_CCH) return E_INVALIDARG;
    size_t n = wnlen(path, cch);
    if (n == cch || !n) { path[0] = 0; return E_INVALIDARG; }   /* any failure empties the buffer (Win11) */
    if (is_unc(path) || is_prefixed_unc(path)) {           /* "\\a\b\c" -> "\\a\b", "\\a\" -> "\\a", "\\\\." -> "\\" */
        size_t off = is_unc(path) ? 2 : 8;
        if (path[off] == '\\') {
            path[off] = 0;
            return S_OK;
        }
        WCHAR *e = (WCHAR *)seg_end(path + off);
        if (!*e) return S_FALSE;
        if (!e[1]) { *e = 0; return S_OK; }                /* "\\server\" -> "\\server" */
        e = (WCHAR *)seg_end(e + 1);
        if (!*e) return S_FALSE;
        *e = 0;
        return S_OK;
    }
    long r = root_len(path);
    if (r < 0 || (size_t)r >= cch) { path[0] = 0; return E_INVALIDARG; }
    if (!path[r]) return S_FALSE;
    path[r] = 0;
    return S_OK;
}
static WINAPI HRESULT tt_PathCchStripPrefix(WCHAR *path, size_t cch)
{
    if (!path || !cch || cch > MAX_CCH) return E_INVALIDARG;
    if (!is_prefixed_unc(path) && !is_prefixed_disk(path)) return S_FALSE;   /* no length check then (Win11) */
    size_t n = wnlen(path, cch);
    if (n == cch) return E_INVALIDARG;
    if (is_prefixed_unc(path)) {                           /* \\?\UNC\server -> \\server */
        for (size_t i = 8; i <= n; i++) path[i - 6] = path[i];
        return S_OK;
    }
    if (is_prefixed_disk(path)) {                          /* \\?\C:\x -> C:\x */
        for (size_t i = 4; i <= n; i++) path[i - 4] = path[i];
        return S_OK;
    }
    return S_FALSE;
}
static WINAPI HRESULT tt_PathCchRemoveFileSpec(WCHAR *path, size_t cch)
{
    if (!path || !cch || cch > MAX_CCH) return E_INVALIDARG;
    size_t n = wnlen(path, cch + 1);
    if (n > cch) return E_INVALIDARG;                      /* exactly cch characters without a terminator pass (Win11) */
    long r = root_len(path);
    if (r < 0) r = 0;
    /* the backslash after a UNC share is not part of the root here: "\\a\b\" -> "\\a\b" (keep "\\" and "\\?\UNC\") */
    if (r > (is_unc(path) ? 2 : 8) && path[r - 1] == '\\' && (is_unc(path) || is_prefixed_unc(path))) r--;
    if ((long)n <= r) return S_FALSE;
    long i = (long)n - 1;
    while (i >= r && path[i] != '\\') i--;
    if (i >= r) {
        if (i > r && path[i - 1] == '\\' && path[i + 1] != '?') i--;
        path[i] = 0;
        return S_OK;
    }
    path[r] = 0;
    return S_OK;
}
static WINAPI BOOL tt_PathIsUNCEx(const WCHAR *path, const WCHAR **server)
{
    const WCHAR *s = NULL;
    if (path && is_prefixed_unc(path)) s = path + 8;
    else if (path && is_unc(path)) s = path + 2;
    if (server) *server = s;
    return s != NULL;
}

TT_EXPORTS("kernel32", pathcch,
    TT_X(PathCchCanonicalize), TT_X(PathCchCanonicalizeEx), TT_X(PathAllocCanonicalize),
    TT_X(PathCchCombine), TT_X(PathCchCombineEx), TT_X(PathAllocCombine), TT_X(PathCchAppend), TT_X(PathCchAppendEx),
    TT_X(PathCchAddBackslash), TT_X(PathCchAddBackslashEx), TT_X(PathCchRemoveBackslash), TT_X(PathCchRemoveBackslashEx),
    TT_X(PathCchFindExtension), TT_X(PathCchAddExtension), TT_X(PathCchRemoveExtension), TT_X(PathCchRenameExtension),
    TT_X(PathCchIsRoot), TT_X(PathCchSkipRoot), TT_X(PathCchStripToRoot), TT_X(PathCchStripPrefix),
    TT_X(PathCchRemoveFileSpec), TT_X(PathIsUNCEx))
