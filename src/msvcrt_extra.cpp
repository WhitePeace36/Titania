/*
 * C runtime functions real programs import that Titania's msvcrt group lacked (gen/import_census.py):
 * the _l locale variants (Titania's CRT locale is "C"),
 * _stat/_wstat/_stati64/_fstat32 in MSVC's exact layouts per architecture, _ftime*, difftime,
 * localtime_s, _ctime32, _strdate/_strtime, _tempnam/tmpnam, _wsplitpath/_wmakepath_s, wide integer
 * formatting, wcrtomb_s/mbstowcs_s, _mbstrlen and the MBCS queries (the ANSI code page is UTF-8, which
 * is not a DBCS page), _kbhit/_getch on the terminal,
 * _lfind/_lsearch, _swab, _wutime64/_utime64, _XcptFilter (the CRT's signal() table for exceptions),
 * type_info's destructor and _adjust_fdiv.
 */
#include "titania.h"
#include "crt_refuse.h"
#include "util/file_times.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "crt_locale.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <string>
#include <vector>
#include "util/measured_copy.h"
#include "util/try_alloc.h"

namespace tt_crt { WINAPI const char *crt_strerror(int e, bool ucrt = false); WCHAR *env_dup_for(const WCHAR *name, bool wide); int crt_seh_filter(unsigned code, void *ep, bool fallback_unhandled); }   /* msvcrt.cpp, msvcrt_str.cpp */
using tt_crt::crt_strerror;
namespace {
#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#define K32_FN(name, ...) API_FN("kernel32", name, __VA_ARGS__)
#define CRT(name, T) using name##_t = T; static void *name##_slot_; name##_t const name##_ = ::tt::builtin_fn<name##_t>(name##_slot_, "msvcrt", #name)
WINAPI int *crt_errno() { auto f = TT_BUILTIN_CDECL("msvcrt", _errno, int *, void); return f(); }
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
WINAPI int fail(int e) { *crt_errno() = e; return e; }
/* a parameter the CRT validates: the handler, then errno */
WINAPI int invalid(int e) { tt_crt_invalid_parameter(); return fail(e); }
constexpr int EINVAL_ = 22, ERANGE_ = 34, EILSEQ_ = 42, EACCES_ = 13, EDEADLOCK_ = 36, STRUNCATE_ = 80, EBADF_ = 9;
std::string u8(const WCHAR *w) { std::string s; if (!w) return s; int n = tt_utf16_to_utf8(w, -1, nullptr, 0); if (n > 0) { s.resize((size_t)n); tt_utf16_to_utf8(w, -1, s.data(), n); s.resize((size_t)n - 1); } return s; }
}

/* ================================================================== locale (_l) variants of the classification functions (Unicode, locale-independent) */
#define L1(ret, name, base, T, A) static CDECL ret tt_##name(A a, void *loc) { (void)loc; CRT(base, T); return base##_(a); }
L1(int, _iswalpha_l, iswalpha, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswcntrl_l, iswcntrl, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswdigit_l, iswdigit, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswlower_l, iswlower, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswprint_l, iswprint, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswpunct_l, iswpunct, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswspace_l, iswspace, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswupper_l, iswupper, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswxdigit_l, iswxdigit, int (CDECL *)(WCHAR), WCHAR)
namespace tt_crt { int crt_case_compat(void *loc, const unsigned char *map, int c, bool upper, bool ucrt); }
template <bool U> static CDECL __attribute__((noinline, cold)) int crt_case_l_slow_ms(int c, void *loc, bool upper)
{
    return tt_crt::crt_case_compat(loc, crt_case_of(loc, upper, U), c, upper, U);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) int tolower_l_(int c, void *loc)
{
    const unsigned char *map = loc ? crt_lower_loc_fast(loc)
                                   : __atomic_load_n(&crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(map != nullptr && (unsigned)c < 256u, 1)) return map[c];
    return crt_case_l_slow_ms<U>(c, loc, false);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) int toupper_l_(int c, void *loc)
{
    const unsigned char *map = loc ? crt_upper_loc_fast(loc)
                                   : __atomic_load_n(&crt_upper_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(map != nullptr && (unsigned)c < 256u, 1)) return map[c];
    return crt_case_l_slow_ms<U>(c, loc, true);
}
static CDECL int tt_isctype(int c, int mask) { CRT(_isctype, int (CDECL *)(int, int)); return _isctype_(c, mask); }

/* ================================================================== files */

/* MSVC's stat layouts (64-bit fields 8-aligned on both architectures) */
#define I64 int64_t __attribute__((aligned(8)))
struct ms_stat64 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; I64 size; I64 atime_; I64 mtime_; I64 ctime_; };
struct ms_stat32 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int32_t size; int32_t atime_, mtime_, ctime_; };
struct ms_stat32i64 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; I64 size; int32_t atime_, mtime_, ctime_; };
struct ms_stat64i32 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int32_t size; I64 atime_; I64 mtime_; I64 ctime_; };
static_assert(sizeof(ms_stat64) == 56 && sizeof(ms_stat32) == 36 && sizeof(ms_stat32i64) == 48 && sizeof(ms_stat64i32) == 48, "stat layouts");
template <class T> static void hdr(T *d, const ms_stat64 &s) { d->dev = s.dev; d->ino = s.ino; d->mode = s.mode; d->nlink = s.nlink; d->uid = s.uid; d->gid = s.gid; d->rdev = s.rdev; }
extern "C" int tt_crt_stat_path(const WCHAR *path, ms_stat64 *m, bool ucrt);   /* msvcrt_file.cpp */
extern "C" int tt_crt_stat_fd(int fd, ms_stat64 *m);
extern time_t tt_time_sat(int64_t s);   /* file.cpp: i386 saturates to 1901..2038 */
/* one stat in every layout and for every name. msvcrt.dll refuses "dir\" (a trailing slash on anything
 * but a root), the UCRT accepts it. */
template <crt_dll D, class T, bool big_size, bool big_time> static int stat_to(const char *p, const WCHAR *w, int fd, T *out, bool ucrt, bool by_fd = false)
{
    if (!out) return crt_refuse<D>(EINVAL_), -1;
    memset(out, 0, sizeof *out);
    if (!by_fd && !p && !w) return crt_refuse<D>(EINVAL_), -1;
    ms_stat64 s;
    int r;
    if (by_fd) r = tt_crt_stat_fd(fd, &s);
    else if (w) r = tt_crt_stat_path(w, &s, ucrt);
    else { WCHAR *t = crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_u2w(p, -1) : tt_acp2w(p, -1); if (!t) return fail(12 /* ENOMEM */), -1; r = tt_crt_stat_path(t, &s, ucrt); free(t); }
    if (r) return -1;
    if (!big_time) { s.atime_ = tt_time_sat(s.atime_); s.mtime_ = tt_time_sat(s.mtime_); s.ctime_ = tt_time_sat(s.ctime_); }   /* (i386) */
    if ((!big_size && s.size > 0x7FFFFFFF) || (!big_time && (s.mtime_ > 0x7FFFFFFF || s.atime_ > 0x7FFFFFFF || s.ctime_ > 0x7FFFFFFF)))
        return fail(132 /* EOVERFLOW */), -1;
    hdr(out, s);
    out->size = (decltype(out->size))s.size;
    out->atime_ = (decltype(out->atime_))s.atime_; out->mtime_ = (decltype(out->mtime_))s.mtime_; out->ctime_ = (decltype(out->ctime_))s.ctime_;
    return 0;
}
#define STAT_FAMILY(pre, ucrt)                                                                                                       \
    static CDECL int pre##_stat32(const char *p, ms_stat32 *o) { return stat_to<CRT_SHARED, ms_stat32, false, false>(p, nullptr, -1, o, ucrt); }       \
    static CDECL int pre##_wstat32(const WCHAR *p, ms_stat32 *o) { return stat_to<CRT_SHARED, ms_stat32, false, false>(nullptr, p, -1, o, ucrt); }    \
    static CDECL int pre##_stat32i64(const char *p, ms_stat32i64 *o) { return stat_to<CRT_SHARED, ms_stat32i64, true, false>(p, nullptr, -1, o, ucrt); } \
    static CDECL int pre##_wstat32i64(const WCHAR *p, ms_stat32i64 *o) { return stat_to<CRT_SHARED, ms_stat32i64, true, false>(nullptr, p, -1, o, ucrt); } \
    static CDECL int pre##_stat64i32(const char *p, ms_stat64i32 *o) { return stat_to<CRT_SHARED, ms_stat64i32, false, true>(p, nullptr, -1, o, ucrt); } \
    static CDECL int pre##_wstat64i32(const WCHAR *p, ms_stat64i32 *o) { return stat_to<CRT_SHARED, ms_stat64i32, false, true>(nullptr, p, -1, o, ucrt); } \
    static CDECL int pre##_stat64(const char *p, ms_stat64 *o) { return stat_to<ucrt ? CRT_UCRT : CRT_MSVCRT, ms_stat64, true, true>(p, nullptr, -1, o, ucrt); }         \
    static CDECL int pre##_wstat64(const WCHAR *p, ms_stat64 *o) { return stat_to<ucrt ? CRT_UCRT : CRT_MSVCRT, ms_stat64, true, true>(nullptr, p, -1, o, ucrt); }
STAT_FAMILY(tt_, false)
STAT_FAMILY(ucrt_, true)
static CDECL int tt__fstat32(int fd, ms_stat32 *o) { return stat_to<CRT_SHARED, ms_stat32, false, false>(nullptr, nullptr, fd, o, false, true); }
/* msvcrt.dll's _fstat: struct _stat64i32 on x64, struct _stat32 on x86 (bug: x86 got the x64 layout) */
static CDECL int tt__fstat(int fd, void *o)
{
    if (TT_64) return stat_to<CRT_SHARED, ms_stat64i32, false, true>(nullptr, nullptr, fd, (ms_stat64i32 *)o, false, true);
    return stat_to<CRT_SHARED, ms_stat32, false, false>(nullptr, nullptr, fd, (ms_stat32 *)o, false, true);
}

struct utimbuf64_ { I64 actime; I64 modtime; };
struct utimbuf32_ { int32_t actime, modtime; };
static int utime64_w(const WCHAR *p, const utimbuf64_ *t)
{
    if (!p) return invalid(EINVAL_), -1;
    if (t && (t->actime < 0 || t->modtime < 0)) return fail(EINVAL_), -1;
    std::string p8 = u8(p);
    char *u = tt_win_to_unix(p8.c_str());
    tt_ftime ts[2];
    if (t) { ts[0] = { t->actime, 0 }; ts[1] = { t->modtime, 0 }; }
    int r = u ? tt_set_ftimes(AT_FDCWD, u, t ? ts : nullptr) : -1;
    int e = u ? errno : ENOENT;
    free(u);
    if (r) return fail(e == ENOENT ? 2 : e == EACCES || e == EPERM ? EACCES_ : EINVAL_), -1;
    return 0;
}
template <bool ucrt = false> static CDECL int utime64_(const char *p, const utimbuf64_ *t)
{
    if (!p) return invalid(EINVAL_), -1;
    if (t && (t->actime < 0 || t->modtime < 0)) return fail(EINVAL_), -1;
    WCHAR *w = crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_u2w(p, -1) : tt_acp2w(p, -1);
    if (!w) return fail(12 /* ENOMEM */), -1;
    int r = utime64_w(w, t);
    free(w);
    return r;
}
static CDECL int tt__wutime64(const WCHAR *p, const utimbuf64_ *t) { return utime64_w(p, t); }
template <bool ucrt = false> static CDECL int utime32_(const char *p, const utimbuf32_ *t) { utimbuf64_ b; if (t) { b.actime = t->actime; b.modtime = t->modtime; } return utime64_<ucrt>(p, t ? &b : nullptr); }
static CDECL int tt__wutime32(const WCHAR *p, const utimbuf32_ *t) { utimbuf64_ b; if (t) { b.actime = t->actime; b.modtime = t->modtime; } return utime64_w(p, t ? &b : nullptr); }
extern "C" int tt_crt_futime(int fd, int64_t atime, int64_t mtime, bool now);   /* msvcrt_io.cpp */
static CDECL int tt__futime64(int fd, const utimbuf64_ *t) { return tt_crt_futime(fd, t ? t->actime : 0, t ? t->modtime : 0, !t); }
static CDECL int tt__futime32(int fd, const utimbuf32_ *t) { utimbuf64_ b; if (t) { b.actime = t->actime; b.modtime = t->modtime; } return tt__futime64(fd, t ? &b : nullptr); }

/* ================================================================== paths */
extern "C" bool tt_crt_mb_lead(unsigned char c);   /* msvcrt_mbcs.cpp */
/* UCRT's _splitpath_s: a buffer and its size are both set or both NULL/0 (else EINVAL), a part that does not fit
 * is ERANGE, and on any failure every output buffer is emptied */
template <class C> static int split_path(const C *path, C *drive, size_t dn, C *dir, size_t dirn, C *fname, size_t fn, C *ext, size_t en)
{
    auto clear = [&] { if (drive && dn) *drive = 0; if (dir && dirn) *dir = 0; if (fname && fn) *fname = 0; if (ext && en) *ext = 0; };
    if (!path || !drive != !dn || !dir != !dirn || !fname != !fn || !ext != !en) return clear(), EINVAL_;
    const C *p = path, *end = path;
    while (*end) end++;
    auto put = [](C *dst, size_t n, const C *a, const C *b) { if (!dst) return true; if ((size_t)(b - a) + 1 > n) { return false; } size_t i = 0; for (; a < b; a++) dst[i++] = *a; dst[i] = 0; return true; };
    const C *d0 = p;
    if (end - p >= 2 && p[1] == ':') p += 2;
    const C *last_sep = nullptr, *dot = nullptr;
    for (const C *q = p; q < end; q++) {
        if constexpr (std::is_same_v<C, char>)
            if (q + 1 < end && tt_crt_mb_lead((unsigned char)*q)) { q++; continue; }   /* a DBCS trail byte may be '\\' */
        if (*q == '\\' || *q == '/') { last_sep = q; dot = nullptr; }
        else if (*q == '.') dot = q;
    }
    const C *name = last_sep ? last_sep + 1 : p;
    bool ok = put(drive, dn, d0, p) && put(dir, dirn, p, name) && put(fname, fn, name, dot ? dot : end) && put(ext, en, dot ? dot : end, end);
    if (!ok) return clear(), ERANGE_;
    return 0;
}
/* _splitpath: UCRT's, the _s form with the _MAX_DRIVE/_MAX_DIR/_MAX_FNAME/_MAX_EXT sizes */
template <crt_dll D = CRT_SHARED, class C> static void split_path_max(const C *p, C *d, C *dir, C *f, C *e)
{
    if (int r = split_path(p, d, d ? 3 : 0, dir, dir ? 256 : 0, f, f ? 256 : 0, e, e ? 256 : 0)) crt_refuse<D>(r);
}
template <crt_dll D, class C> static int split_path_s(const C *p, C *d, size_t dn, C *dir, size_t dirn, C *f, size_t fn, C *e, size_t en)
{
    int r = split_path(p, d, dn, dir, dirn, f, fn, e, en);
    if (D == CRT_UCRT && r == EINVAL_ && d && !dn) *d = 0;   /* (sweep324 p3._splitpath_s ptr,0) */
    if (r == EINVAL_) return crt_refuse<D>(r);
    return r ? fail(r) : 0;   /* no room: no handler (sweep341 none.*._splitpath_s(short), sweep420 o.*_splitpath_s.*) */
}
static CDECL void tt__wsplitpath(const WCHAR *p, WCHAR *d, WCHAR *dir, WCHAR *f, WCHAR *e) { split_path_max(p, d, dir, f, e); }
template <crt_dll D> static CDECL int tt__wsplitpath_s(const WCHAR *p, WCHAR *d, size_t dn, WCHAR *dir, size_t dirn, WCHAR *f, size_t fn, WCHAR *e, size_t en)
{ return split_path_s<D>(p, d, dn, dir, dirn, f, fn, e, en); }
template <crt_dll D> static CDECL void tt__splitpath(const char *p, char *d, char *dir, char *f, char *e) { split_path_max<D>(p, d, dir, f, e); }
template <crt_dll D> static CDECL int tt__splitpath_s(const char *p, char *d, size_t dn, char *dir, size_t dirn, char *f, size_t fn, char *e, size_t en)
{ return split_path_s<D>(p, d, dn, dir, dirn, f, fn, e, en); }
template <class C> static int make_path(C *buf, size_t n, const C *drive, const C *dir, const C *fname, const C *ext)
{
    if (!buf || !n) return EINVAL_;
    std::basic_string<C> s;
    auto add = [&](const C *x) { if (x) while (*x) s += *x++; };
    if (drive && *drive) { s += drive[0]; s += (C)':'; }
    if (dir && *dir) { add(dir); if (s.back() != '\\' && s.back() != '/') s += (C)'\\'; }
    add(fname);
    if (ext && *ext) { if (*ext != '.') s += (C)'.'; add(ext); }
    if (s.size() + 1 > n) { buf[0] = 0; return ERANGE_; }
    memcpy(buf, s.c_str(), (s.size() + 1) * sizeof(C));
    return 0;
}
/* _makepath_s writes the parts in place, as far as they fit, then empties the buffer when one does not:
 * a part may be the buffer itself (the parts move, nothing is staged), and what a too-small buffer
 * holds afterwards is what Windows leaves there */
template <class C> static size_t slen(const C *s) { size_t n = 0; while (s[n]) n++; return n; }
/* fills: ucrtbase.dll writes the last place too (00 3A 78 of "C:x" in 3, msvcrt.dll 00 3A 00: sweep368 *._makepath_s(b,3,C,x,y,z)) */
template <bool fills, class C> static int make_path_s(C *buf, size_t n, const C *drive, const C *dir, const C *fname, const C *ext)
{
    if (!buf || !n) return EINVAL_;
    C *p = buf;
    size_t left = n;
    auto part = [&](const C *s) {   /* false: it did not fit (char-by-char so in-place overlap hits ERANGE) */
        if (left < 2) { if (fills && left) p[0] = s[0]; return false; }
        while (*s && left > 1) { *p++ = *s++; left--; }
        return !*s;
    };
    bool ok = true;
    if (drive && drive[0]) {
        if (left <= 2) ok = false;
        else { p[0] = drive[0]; p[1] = ':'; p += 2; left -= 2; }
    }
    if (ok && dir && dir[0]) {
        ok = part(dir);
        if (ok && p[-1] != '/' && p[-1] != '\\') { if (left < 2) ok = false; else { *p++ = '\\'; left--; } }
    }
    if (ok && fname && fname[0]) ok = part(fname);
    if (ok && ext && ext[0]) {
        if (left < 2) ok = false;
        else {
            if (ext[0] != '.') { *p++ = '.'; left--; }
            ok = part(ext);
        }
    }
    if (!ok) { buf[0] = 0; return ERANGE_; }
    *p = 0;
    return 0;
}
template <crt_dll D> static CDECL int tt__makepath_s(char *b, size_t n, const char *d, const char *dir, const char *f, const char *e) { int r = make_path_s<D == CRT_UCRT>(b, n, d, dir, f, e); return r ? crt_refuse<D>(r) : 0; }
template <crt_dll D> static CDECL int tt__wmakepath_s(WCHAR *b, size_t n, const WCHAR *d, const WCHAR *dir, const WCHAR *f, const WCHAR *e) { int r = make_path_s<false>(b, n, d, dir, f, e); return r == ERANGE_ ? invalid(r) : r ? crt_refuse<D>(r) : 0; }   /* no room: no recording */
/* _makepath: no size, the caller's buffer is large enough; the parts may overlap it */
template <class C> static void make_path_any(C *buf, const C *drive, const C *dir, const C *fname, const C *ext)
{
    if (!buf) return;
    C *p = buf;
    if (drive && drive[0]) { C d = drive[0]; *p++ = d; *p++ = ':'; }
    if (dir && dir[0]) { size_t len = slen(dir); memmove(p, dir, len * sizeof(C)); p += len; if (p[-1] != '/' && p[-1] != '\\') *p++ = '\\'; }
    if (fname && fname[0]) { size_t len = slen(fname); memmove(p, fname, len * sizeof(C)); p += len; }
    if (ext && ext[0]) { if (ext[0] != '.') *p++ = '.'; tt_copy_measured(p, ext, slen(ext)); }
    else *p = 0;
}
static CDECL void tt__makepath(char *b, const char *d, const char *dir, const char *f, const char *e) { make_path_any(b, d, dir, f, e); }
static CDECL void tt__wmakepath(WCHAR *b, const WCHAR *d, const WCHAR *dir, const WCHAR *f, const WCHAR *e) { make_path_any(b, d, dir, f, e); }

/* _searchenv: the file in the current directory (as a full path), else in the directories the
 * environment variable lists (';'-separated, double quotes removed); "" and ENOENT when it is nowhere */
static int search_env_vec(const WCHAR *file, const WCHAR *var, std::vector<WCHAR> &out, bool wide_env = true)
{
    out.clear();
    if (!file) return invalid(EINVAL_);
    auto attrs = K32_FN("GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    auto full = K32_FN("GetFullPathNameW", DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **));
    if (attrs(file) != 0xFFFFFFFF) {
        DWORD need = full(file, 0, nullptr, nullptr);
        if (!need) return fail(ERANGE_);
        for (;;) {
            if (!tt::try_vec_grow(out, (size_t)need + 1)) return fail(12 /* ENOMEM */);
            out.resize((size_t)need + 1);
            DWORD r = full(file, (DWORD)out.size(), out.data(), nullptr);
            if (!r) return fail(ERANGE_);
            if (r < out.size()) { out.resize((size_t)r + 1); return 0; }
            need = r;
        }
    }
    WCHAR *dup = var ? tt_crt::env_dup_for(var, wide_env) : nullptr;   /* a copy: another thread's _putenv frees the entry */
    if (!dup) return fail(2 /* ENOENT */);
    std::u16string list = (const char16_t *)dup;
    free(dup);
    const WCHAR *v = (const WCHAR *)list.c_str();
    size_t flen = slen(file);
    std::vector<WCHAR> path;
    for (const WCHAR *s = v; *s; ) {
        path.clear();
        while (*s && *s != ';') {
            if (*s == '"') {
                s++;
                while (*s && *s != '"') {
                    if (!tt::try_vec_grow(path, path.size() + 1)) return fail(12 /* ENOMEM */);
                    path.push_back(*s++);
                }
                if (*s == '"') s++;
                continue;
            }
            if (!tt::try_vec_grow(path, path.size() + 1)) return fail(12 /* ENOMEM */);
            path.push_back(*s++);
        }
        if (*s == ';') s++;
        if (path.empty()) continue;
        size_t need_sep = (path.back() != '\\' && path.back() != '/') ? 1u : 0u;
        size_t total = 0;
        if (__builtin_add_overflow(path.size(), need_sep, &total) ||
            __builtin_add_overflow(total, flen, &total) ||
            __builtin_add_overflow(total, (size_t)1, &total) ||
            !tt::try_vec_grow(path, total))
            return fail(12 /* ENOMEM */);
        if (need_sep) path.push_back('\\');
        size_t base = path.size();
        path.resize(total);
        tt_copy_measured(path.data() + base, file, flen);
        if (attrs(path.data()) == 0xFFFFFFFF) continue;
        out.swap(path);
        return 0;
    }
    return fail(2 /* ENOENT */);
}
static int search_env(const WCHAR *file, const WCHAR *var, WCHAR *buf, size_t n, bool wide_env = true)
{
    if (!file || !buf || !n) return invalid(EINVAL_);
    buf[0] = 0;
    std::vector<WCHAR> out;
    int r = search_env_vec(file, var, out, wide_env);
    if (r) return r;
    if (out.size() > n) return fail(ERANGE_);
    memcpy(buf, out.data(), out.size() * sizeof(WCHAR));
    return 0;
}
static CDECL int tt__wsearchenv_s(const WCHAR *file, const WCHAR *var, WCHAR *buf, size_t n) { return search_env(file, var, buf, n); }
static CDECL void tt__wsearchenv(const WCHAR *file, const WCHAR *var, WCHAR *buf) { search_env(file, var, buf, 260); }
template <crt_dll D, bool U = (D != CRT_MSVCRT)> static CDECL int tt__searchenv_s(const char *file, const char *var, char *buf, size_t n)
{
    if (!file || !buf || !n) { if (D != CRT_SHARED && buf && n) buf[0] = 0; return crt_refuse<D>(EINVAL_); }
    if (!*file && D != CRT_SHARED) { buf[0] = 0; return fail(2 /* ENOENT */); }   /* (sweep368 *._searchenv_s(empty,...)) */
    const bool u8cp = crt_ctype_cp(nullptr, U) == 65001;
    WCHAR *wf = u8cp ? tt_u2w(file, -1) : tt_acp2w(file, -1), *wv = var ? (u8cp ? tt_u2w(var, -1) : tt_acp2w(var, -1)) : nullptr;
    std::vector<WCHAR> wb;
    int r = wf ? search_env_vec(wf, wv, wb, false) : fail(12 /* ENOMEM */);
    free(wf); free(wv);
    buf[0] = 0;
    if (D == CRT_UCRT && r && !var) tt_crt_end();            /* a program with a handler ends too (sweep368 handler.ucrtbase._searchenv_s(cmd.exe,NULL,b,300)) */
    if (r) return r;
    std::string s; { char *a = u8cp ? tt_w2u(wb.data(), -1) : tt_w2acp(wb.data(), -1); s = a ? a : ""; free(a); }
    if (s.size() + 1 > n) return fail(ERANGE_);
    memcpy(buf, s.c_str(), s.size() + 1);
    return 0;
}
template <bool U = false> static CDECL void tt__searchenv(const char *file, const char *var, char *buf) { tt__searchenv_s<CRT_SHARED, U>(file, var, buf, 260); }

/* ---- temporary names, as the Windows CRTs form them ----
 * tmpnam: msvcrt.dll "\s<pid>." then "\s<pid>.1" ... (base 32, names in the current drive's root, TMP_MAX
 * 32767 names), tmpnam_s "\u<pid>." ... (TMP_MAX_S names); the UCRT "<GetTempPath>s<pid>.0", ".1", ...
 * with the process id and the number in base 36, one letter per function: tmpnam 's', tmpnam_s 'u',
 * _wtmpnam 'v', _wtmpnam_s 'x' (Wine's ucrtbase file test). Each function has its own counter, the wide
 * ones too (msvcrt.dll compiles its tmpfile.c once per character type). _tempnam: TMP if it names an
 * existing directory, else dir, else the root; prefix plus a decimal sequence number, no extension.
 * _mktemp: the last five X's become the thread id's last five digits, the X before them a letter 'a'..'z'
 * for the first name that does not exist.
 * (bugs: tmpnam returned "<temp>\s<hex>.tmp" in every CRT; _tempnam preferred dir over TMP and put
 * "tt" before the number when prefix was NULL; _mktemp(_s), _wmktemp(_s), _wtmpnam(_s) did not exist;
 * msvcrt.dll's tmpnam_s used tmpnam's "\s", the UCRT's names were base 32, and the wide functions shared
 * the narrow ones' letters and counters) */
constexpr int EEXIST_ = 17;
std::string b32(unsigned v) { std::string s; for (; v; v >>= 5) s.insert(s.begin(), "0123456789abcdefghijklmnopqrstuv"[v & 31]); return s; }
std::string b36(unsigned v) { std::string s; for (; v; v /= 36) s.insert(s.begin(), "0123456789abcdefghijklmnopqrstuvwxyz"[v % 36]); return s; }
/* the names here are UTF-8: GetFileAttributesW, never the A function (bug: UTF-8 names went through
 * GetFileAttributesA, which reads the ANSI code page) */
static DWORD attrs_u8(const char *n)
{
    DWORD (WINAPI *attrs)(const WCHAR *) = K32_FN("GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    tt::U16 w(n);
    return attrs(w);
}
/* _access(name, 0) fails, and not with EACCES; the thread's last error is left alone */
static bool name_free(const std::string &n)
{
    auto gle = TT_BUILTIN_FN("kernel32", GetLastError, DWORD, void);
    auto sle = TT_BUILTIN_FN("kernel32", SetLastError, void, DWORD);
    DWORD saved = gle();
    bool r = attrs_u8(n.c_str()) == 0xFFFFFFFF && gle() != 5 /* ERROR_ACCESS_DENIED */;
    sle(saved);
    return r;
}
static bool path_exists(const char *p)
{
    if (!p || !*p) return false;
    DWORD (WINAPI *gle)(void) = K32_FN("GetLastError", DWORD (WINAPI *)(void));
    void (WINAPI *sle)(DWORD) = K32_FN("SetLastError", void (WINAPI *)(DWORD));
    DWORD saved = gle();
    bool r = attrs_u8(p) != 0xFFFFFFFF;
    sle(saved);
    return r;
}
enum { TN_MS, TN_MS_S, TN_UCRT, TN_UCRT_S, TN_WIDE = 4 };   /* | TN_WIDE for the wide functions */
static unsigned tn_counter[8];
/* the next free name of a kind; false once its counter has run out */
static bool tmpnam_next(int kind, std::string &out)
{
    int k = kind & 3;
    bool s = k == TN_MS_S || k == TN_UCRT_S, ucrt = k >= TN_UCRT, wide = kind & TN_WIDE;
    unsigned max = s ? 2147483647u : 32767u;
    DWORD pid = K32_FN("GetCurrentProcessId", DWORD (WINAPI *)(void))();
    std::string base;
    if (ucrt) {
        WCHAR tmp[262];   /* UTF-8 inside (bug: GetTempPathA's ANSI bytes were taken as UTF-8) */
        DWORD n = K32_FN("GetTempPathW", DWORD (WINAPI *)(DWORD, WCHAR *))(262, tmp);
        if (!n || n >= 262) return false;
        tt::U8 u(tmp);
        if (!u.c_str()) return false;
        base = u.c_str();
        base += wide ? (s ? 'x' : 'v') : (s ? 'u' : 's');
        base += b36(pid) + ".";
    } else {
        base = s ? "\\u" : "\\s";
        base += b32(pid) + ".";
    }
    for (;;) {
        unsigned n = __atomic_load_n(&tn_counter[kind], __ATOMIC_RELAXED);
        do { if (n >= max) return false; } while (!__atomic_compare_exchange_n(&tn_counter[kind], &n, n + 1, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
        out = base + (ucrt ? (n ? b36(n) : "0") : b32(n));    /* msvcrt.dll's first name has an empty extension */
        if (name_free(out)) return true;
    }
}
struct extra_crt_tls { char tn_a[2][262]; WCHAR tn_w[2][262]; WCHAR werr[128]; WCHAR pwerr[256]; };
static pthread_key_t extra_crt_key;
static pthread_once_t extra_crt_key_once = PTHREAD_ONCE_INIT;
static void extra_crt_key_init(void) { pthread_key_create(&extra_crt_key, free); }
static extra_crt_tls *extra_crt_get(void)
{
    pthread_once(&extra_crt_key_once, extra_crt_key_init);
    extra_crt_tls *t = (extra_crt_tls *)pthread_getspecific(extra_crt_key);
    if (!t) {
        t = (extra_crt_tls *)calloc(1, sizeof *t);
        if (t && pthread_setspecific(extra_crt_key, t) != 0) { free(t); return nullptr; }
    }
    return t;
}
template <class C> static C *tmpnam_impl(C *buf, int kind)
{
    std::string n;
    if (!tmpnam_next(kind | (sizeof(C) == 1 ? 0 : TN_WIDE), n)) return nullptr;
    const bool ucrt = kind >= TN_UCRT;
    if constexpr (sizeof(C) == 1) {
        const bool u8cp = crt_ctype_cp(nullptr, ucrt) == 65001;
        tt::UA a(u8cp ? nullptr : n.c_str());
        const char *src = u8cp ? n.c_str() : a.c_str();
        if (!src) return nullptr;
        size_t len = strlen(src);
        C *d = buf;
        if (!d) {
            extra_crt_tls *t = extra_crt_get();
            if (!t || len >= 262) return nullptr;
            d = (C *)t->tn_a[ucrt];
        }
        memcpy(d, src, len + 1);
        return d;
    } else {
        int wn = tt_utf8_to_utf16(n.c_str(), -1, nullptr, 0);
        if (wn <= 0) return nullptr;
        C *d = buf;
        if (!d) {
            extra_crt_tls *t = extra_crt_get();
            if (!t || wn > 262) return nullptr;
            d = (C *)t->tn_w[ucrt];
        }
        tt_utf8_to_utf16(n.c_str(), -1, (WCHAR *)d, wn);
        return d;
    }
}
template <class C> static int tmpnam_s_impl(C *buf, size_t size, int kind)
{
    if (!buf || !size) return invalid(EINVAL_);
    std::string n;
    if (!tmpnam_next(kind | (sizeof(C) == 1 ? 0 : TN_WIDE), n)) { buf[0] = 0; return fail(EEXIST_); }
    const bool ucrt = kind >= TN_UCRT;
    if constexpr (sizeof(C) == 1) {
        const bool u8cp = crt_ctype_cp(nullptr, ucrt) == 65001;
        tt::UA a(u8cp ? nullptr : n.c_str());
        const char *src = u8cp ? n.c_str() : a.c_str();
        if (!src) { buf[0] = 0; return fail(12 /* ENOMEM */); }
        size_t len = strlen(src);
        if (len + 1 > size) { buf[0] = 0; return invalid(ERANGE_); }
        memcpy(buf, src, len + 1);
        return 0;
    } else {
        int wn = tt_utf8_to_utf16(n.c_str(), -1, nullptr, 0);
        if (wn <= 0) { buf[0] = 0; return fail(12 /* ENOMEM */); }
        if ((size_t)wn > size) { buf[0] = 0; return invalid(ERANGE_); }
        tt_utf8_to_utf16(n.c_str(), -1, (WCHAR *)buf, wn);
        return 0;
    }
}
static CDECL char *tt_tmpnam(char *b) { return tmpnam_impl(b, TN_MS); }
static CDECL WCHAR *tt__wtmpnam(WCHAR *b) { return tmpnam_impl(b, TN_MS); }
static CDECL int tt_tmpnam_s(char *b, size_t n) { return tmpnam_s_impl(b, n, TN_MS_S); }
static CDECL int tt__wtmpnam_s(WCHAR *b, size_t n) { return tmpnam_s_impl(b, n, TN_MS_S); }
static CDECL char *ucrt_tmpnam(char *b) { return tmpnam_impl(b, TN_UCRT); }
static CDECL WCHAR *ucrt__wtmpnam(WCHAR *b) { return tmpnam_impl(b, TN_UCRT); }
static CDECL int ucrt_tmpnam_s(char *b, size_t n) { return tmpnam_s_impl(b, n, TN_UCRT_S); }
static CDECL int ucrt__wtmpnam_s(WCHAR *b, size_t n) { return tmpnam_s_impl(b, n, TN_UCRT_S); }

static unsigned tempnam_off = 1;
static bool tempnam_u8(const char *dir, const char *prefix, std::string &out, bool wide_env)
{
    WCHAR *wtmp = tt_crt::env_dup_for((const WCHAR *)u"TMP", wide_env);   /* the CRT's table, as getenv */
    char *tmp = wtmp ? tt_w2u(wtmp, -1) : nullptr;
    free(wtmp);
    std::string d;
    if (path_exists(tmp)) d = tmp;
    else if (path_exists(dir)) d = dir;
    else if (path_exists("\\")) d = "\\";
    free(tmp);
    if (d.empty()) return false;
    if (d.back() != '\\' && d.back() != '/') d += '\\';
    if (prefix) d += prefix;
    for (unsigned tries = 0; tries <= 32767; tries++) {
        out = d + std::to_string(__atomic_add_fetch(&tempnam_off, 1, __ATOMIC_RELAXED));
        if (name_free(out)) return true;
    }
    return false;
}
template <bool U = false> static CDECL char *tt__tempnam(const char *dir, const char *prefix)
{
    int saved = errno;
    const bool u8cp = crt_ctype_cp(nullptr, U) == 65001;
    std::string n;
    tt::AU d(u8cp ? nullptr : dir), p(u8cp ? nullptr : prefix);   /* the ANSI code page */
    if (!u8cp && ((dir && !d.c_str()) || (prefix && !p.c_str()))) { errno = 12 /* ENOMEM */; return nullptr; }
    if (!tempnam_u8(u8cp ? dir : (const char *)d, u8cp ? prefix : (const char *)p, n, false)) return nullptr;
    errno = saved;
    tt::UA a(u8cp ? nullptr : n.c_str());
    const char *out = u8cp ? n.c_str() : a.c_str();
    if (!out) { errno = 12 /* ENOMEM */; return nullptr; }
    size_t l = strlen(out);
    CRT(malloc, void *(CDECL *)(size_t));
    char *r = (char *)malloc_(l + 1);
    if (r) memcpy(r, out, l + 1);
    return r;
}
static CDECL WCHAR *tt__wtempnam(const WCHAR *dir, const WCHAR *prefix)
{
    std::string n, d = u8(dir), p = u8(prefix);
    if (!tempnam_u8(dir ? d.c_str() : nullptr, prefix ? p.c_str() : nullptr, n, true)) return nullptr;
    int len = tt_utf8_to_utf16(n.c_str(), -1, nullptr, 0);
    CRT(malloc, void *(CDECL *)(size_t));
    WCHAR *r = (WCHAR *)malloc_((size_t)len * 2);
    if (r) tt_utf8_to_utf16(n.c_str(), -1, r, len);
    return r;
}

template <bool U = false, class C> static bool templ_free(const C *t)
{
    const int saved = errno;   /* the program's stays (sweep420 o.*mktemp*, old.msvcrt.*mktemp*) */
    bool r;
    if constexpr (sizeof(C) == 1) {
        if (crt_ctype_cp(nullptr, U) == 65001) r = name_free((const char *)t);
        else { tt::AU a((const char *)t); r = a.c_str() ? name_free(a.c_str()) : false; }
    }
    else r = name_free(u8((const WCHAR *)t));
    errno = saved;
    return r;
}
static unsigned mktemp_id(void) { return K32_FN("GetCurrentThreadId", DWORD (WINAPI *)(void))(); }
/* msvcrt.dll's _mktemp: a template under six characters stays as it is (sweep324 p3._mktemp shortX), one with
 * too few X's keeps the digits written so far; when all 26 names
 * exist it is left as the last one tried */
template <crt_dll D, class C> static C *mktemp_msvcrt(C *t)
{
    if (!t) { crt_refuse<D>(EINVAL_); return nullptr; }
    unsigned number = mktemp_id();
    C *p = t;
    while (*p) p++;
    int xcount = 0;
    if (p - t < 6) { crt_refuse<D>(EINVAL_); return nullptr; }
    while (p > t && p[-1] == 'X' && xcount < 5) { *--p = (C)('0' + number % 10); number /= 10; xcount++; }
    if (p == t || p[-1] != 'X' || xcount < 5) { crt_refuse<D>(EINVAL_); return nullptr; }
    p--;
    for (C letter = 'a'; letter <= 'z'; letter++) {
        *p = letter;
        if (templ_free<D != CRT_MSVCRT>(t)) return t;
    }
    fail(EEXIST_);
    return nullptr;
}
/* _mktemp_s (and the UCRT's _mktemp): the size is checked, and every failure empties the template */
template <crt_dll D, class C> static int mktemp_s_impl(C *t, size_t size)
{
    if (!t || !size) return crt_refuse<D>(EINVAL_);
    size_t len = 0;
    while (len < size && t[len]) len++;
    if (len >= size) { t[0] = 0; return crt_refuse<D>(EINVAL_); }        /* not terminated within size */
    if (len < 6 || size <= 6) { t[0] = 0; return crt_refuse<D>(EINVAL_); }
    unsigned number = mktemp_id();
    C *p = t + len;
    int xcount = 0;
    while (p > t && p[-1] == 'X' && xcount < 5) { *--p = (C)('0' + number % 10); number /= 10; xcount++; }
    if (p == t || p[-1] != 'X' || xcount < 5) { t[0] = 0; return crt_refuse<D>(EINVAL_); }
    p--;
    for (C letter = 'a'; letter <= 'z'; letter++) {
        *p = letter;
        if (templ_free<D != CRT_MSVCRT>(t)) return 0;
    }
    t[0] = 0;
    return fail(EEXIST_);
}
template <crt_dll D> static CDECL char *tt__mktemp(char *t) { return mktemp_msvcrt<D>(t); }
static CDECL WCHAR *tt__wmktemp(WCHAR *t) { if (!t) { crt_refuse<CRT_MSVCRT>(EINVAL_); return nullptr; } return mktemp_msvcrt<CRT_SHARED>(t); }
template <crt_dll D> static CDECL int tt__mktemp_s(char *t, size_t n) { return mktemp_s_impl<D>(t, n); }
template <crt_dll D> static CDECL int tt__wmktemp_s(WCHAR *t, size_t n) { return mktemp_s_impl<D>(t, n); }
template <crt_dll D, class C> static CDECL C *ucrt_mktemp(C *t)
{
    if (!t) { crt_refuse<D>(EINVAL_); return nullptr; }
    size_t n = 0; while (t[n]) n++;
    return mktemp_s_impl<D>(t, n + 1) ? nullptr : t;
}
template <crt_dll D> static CDECL char *ucrt__mktemp(char *t) { return ucrt_mktemp<D>(t); }
static CDECL WCHAR *ucrt__wmktemp(WCHAR *t) { if (!t) { crt_refuse<CRT_UCRT>(EINVAL_); return nullptr; } return ucrt_mktemp<CRT_SHARED>(t); }

/* ================================================================== time */
extern "C" void tt_crt_local_breakdown(int64_t t, void *out);   /* src/msvcrt_time.cpp */
extern "C" void tt_crt_ftime_zone(int64_t t, int16_t *tz, int16_t *dst);   /* src/msvcrt_time.cpp */
struct timeb64_ { I64 time_; uint16_t millitm; int16_t timezone_, dstflag; };
struct timeb32_ { int32_t time_; uint16_t millitm; int16_t timezone_, dstflag; };
/* page: msvcrt.dll reads GetSystemTimeAsFileTime's clock, the UCRT the exact one (recorded, 26100) */
static void now_timeb(int64_t *t, uint16_t *ms, int16_t *tz, int16_t *dst, bool page)
{
    int64_t sec;
    uint16_t msec;
    if (page) {
        uint64_t ft = tt_kuser_system_time();
        sec = tt_ft100_to_unix_sec(ft);
        msec = (uint16_t)((ft % (uint64_t)TT_FT_TICKS_PER_SEC) / 10000ULL);
    } else {
        tt_host_time ht = tt_host_clock(CLOCK_REALTIME);
        sec = ht.sec;
        msec = (uint16_t)(ht.nsec / 1000000u);
    }
    *t = sec;
    *ms = msec;
    /* _timezone / 60 (minutes west, standard time) and the CRT's summer-time flag (bug: the host zone was
     * asked, so a TZ set by the program was ignored, and a 30-minute summer shift counted as 60) */
    tt_crt_ftime_zone(sec, tz, dst);
}
template <crt_dll D, class T, bool page> static CDECL int ftime_s(T *b)
{
    if (!b) return crt_refuse<D>(EINVAL_);
    int64_t t; now_timeb(&t, &b->millitm, &b->timezone_, &b->dstflag, page); b->time_ = (decltype(b->time_))t;
    return 0;
}
template <crt_dll D, class T, bool page> static CDECL void ftime_v(T *b) { ftime_s<D, T, page>(b); }
/* a negative time: errno only, no handler (UCRT: _VALIDATE_RETURN_NOEXC) */
static CDECL double tt__difftime64(int64_t t1, int64_t t0) { if (t1 < 0 || t0 < 0) { fail(EINVAL_); return 0; } return (double)(t1 - t0); }
static CDECL double tt__difftime32(int32_t t1, int32_t t0) { if (t1 < 0 || t0 < 0) { fail(EINVAL_); return 0; } return (double)t1 - (double)t0; }
struct ms_tm { int sec, min, hour, mday, mon, year, wday, yday, isdst; };
template <crt_dll D> static CDECL int tt__localtime64_s(ms_tm *out, const int64_t *t)
{
    if (!out || !t) { if (out) memset(out, 0xFF, sizeof *out); return crt_refuse<D>(EINVAL_); }
    if (*t < 0 || *t > 32535215999LL) { memset(out, 0xFF, sizeof *out); return errno = EINVAL_; }   /* no handler (UCRT: _VALIDATE_RETURN_ERRCODE_NOEXC) */
    tt_crt_local_breakdown(*t, out);   /* TZ and the CRT's rules as localtime (bug: the host's localtime_r ignored them) */
    return 0;
}
static CDECL int tt__localtime32_s(ms_tm *out, const int32_t *t) { if (!t) return tt__localtime64_s<CRT_SHARED>(out, nullptr); int64_t v = *t; return tt__localtime64_s<CRT_SHARED>(out, &v); }
static void crt_now_local(ms_tm *lt) { tt_crt_local_breakdown(tt_ft100_to_unix_sec(tt_kuser_system_time()), lt); }
static CDECL char *tt__strdate(char *b)
{
    if (!b) { invalid(EINVAL_); return nullptr; }
    ms_tm lt; crt_now_local(&lt);
    snprintf(b, 9, "%02d/%02d/%02d", lt.mon + 1, lt.mday, ((lt.year % 100) + 100) % 100);
    return b;
}
static CDECL char *tt__strtime(char *b)
{
    if (!b) { invalid(EINVAL_); return nullptr; }
    ms_tm lt; crt_now_local(&lt);
    snprintf(b, 9, "%02d:%02d:%02d", lt.hour, lt.min, lt.sec);
    return b;
}
template <crt_dll D> static CDECL int tt__strdate_s(char *b, size_t n) { if (!b || !n) return crt_refuse<D>(EINVAL_); if (n < 9) { b[0] = 0; return crt_refuse<D>(ERANGE_); } tt__strdate(b); return 0; }
template <crt_dll D> static CDECL int tt__strtime_s(char *b, size_t n) { if (!b || !n) return crt_refuse<D>(EINVAL_); if (n < 9) { b[0] = 0; return crt_refuse<D>(ERANGE_); } tt__strtime(b); return 0; }
static CDECL WCHAR *tt__wstrdate(WCHAR *b) { if (!b) { invalid(EINVAL_); return nullptr; } char a[9]; tt__strdate(a); for (int i = 0; i < 9; i++) b[i] = (unsigned char)a[i]; return b; }
static CDECL WCHAR *tt__wstrtime(WCHAR *b) { if (!b) { invalid(EINVAL_); return nullptr; } char a[9]; tt__strtime(a); for (int i = 0; i < 9; i++) b[i] = (unsigned char)a[i]; return b; }
template <crt_dll D> static CDECL int tt__wstrdate_s(WCHAR *b, size_t n) { if (!b || !n) return crt_refuse<D>(EINVAL_); if (n < 9) { b[0] = 0; return crt_refuse<D>(ERANGE_); } tt__wstrdate(b); return 0; }
template <crt_dll D> static CDECL int tt__wstrtime_s(WCHAR *b, size_t n) { if (!b || !n) return crt_refuse<D>(EINVAL_); if (n < 9) { b[0] = 0; return crt_refuse<D>(ERANGE_); } tt__wstrtime(b); return 0; }

/* ================================================================== numbers and strings */
/* the _itoa/_itow families as msvcrt.dll writes them: a '-' (radix 10 only, otherwise the value's
 * unsigned bits), then the digits from the least significant one, reversed at the end; no room for
 * the terminator empties the buffer after writing what fitted (ERANGE). The non-_s forms write as
 * much as the number needs and take any radix from 2 up (itoa(100, b, 100) is "10"; digits past 'z'
 * go on through the character set); below 2, where msvcrt.dll divides by zero or never ends, "".
 * (bugs: _ultoa and _i64toa printed decimal for every radix but 16, and _itoa_s checked neither the
 * buffer nor the radix) */
template <crt_dll D> static WINAPI __attribute__((noinline, cold)) int int_to_str_refuse_ms(int e) { return crt_refuse<D>(e); }
static WINAPI __attribute__((noinline, cold)) void int_to_str_invalid_ms(void) { invalid(EINVAL_); }
template <crt_dll D, class C> static WINAPI int int_to_str(uint64_t v, bool neg, C *buf, size_t n, int radix, bool checked = true)
{
    int e = 0;
    if (!buf && !n) return int_to_str_refuse_ms<CRT_SHARED>(EINVAL_);  /* both at once: no recording */
    if (!buf || !n) e = EINVAL_;
    else if (!checked && radix < 2) { buf[0] = 0; return 0; }
    else if (checked && (radix < 2 || radix > 36)) { buf[0] = 0; e = EINVAL_; }
    else {
        size_t i = 0;
        if (neg) buf[i++] = '-';
        size_t first = i;
        do {
            if (i >= n) { e = ERANGE_; break; }
            int d = (int)(v % (unsigned)radix);
            buf[i++] = (C)(d < 10 ? '0' + d : 'a' + d - 10);
            v /= (unsigned)radix;
        } while (v);
        if (!e && i >= n) e = ERANGE_;
        if (e) buf[0] = 0;
        else {
            buf[i] = 0;
            for (size_t l = first, r = i - 1; l < r; l++, r--) { C t = buf[l]; buf[l] = buf[r]; buf[r] = t; }
        }
    }
    if (e) int_to_str_refuse_ms<D>(e);
    return e;
}
template <crt_dll D, class C> static WINAPI int sig_to_str(int64_t v, C *buf, size_t n, int radix, uint64_t mask, bool checked = true)
{
    bool neg = radix == 10 && v < 0;
    return int_to_str<D>(neg ? (uint64_t)0 - (uint64_t)v : (uint64_t)v & mask, neg, buf, n, radix, checked);
}
#define INT_TO_STR(C, sfx, name, T, sig, mask)                                                                             \
    static CDECL C *tt_##name(T v, C *b, int radix) { if (!b) { int_to_str_invalid_ms(); return nullptr; }                             \
        if (sig) sig_to_str<CRT_SHARED>((int64_t)v, b, 66, radix, mask, false); else int_to_str<CRT_SHARED>((uint64_t)v, false, b, 66, radix, false); return b; } \
    template <crt_dll D> static CDECL int tt_##name##_s(T v, C *b, size_t n, int radix)                                                           \
    { return sig ? sig_to_str<D>((int64_t)v, b, n, radix, mask) : int_to_str<D>((uint64_t)v, false, b, n, radix); }
INT_TO_STR(char, a, _itoa, int, true, 0xffffffffull)
INT_TO_STR(char, a, _ltoa, int32_t, true, 0xffffffffull)    /* long is 32-bit */
INT_TO_STR(char, a, _ultoa, uint32_t, false, 0)
INT_TO_STR(char, a, _i64toa, int64_t, true, ~0ull)
INT_TO_STR(char, a, _ui64toa, uint64_t, false, 0)
INT_TO_STR(WCHAR, w, _itow, int, true, 0xffffffffull)
INT_TO_STR(WCHAR, w, _ltow, int32_t, true, 0xffffffffull)
INT_TO_STR(WCHAR, w, _ultow, uint32_t, false, 0)
INT_TO_STR(WCHAR, w, _i64tow, int64_t, true, ~0ull)
INT_TO_STR(WCHAR, w, _ui64tow, uint64_t, false, 0)
#undef INT_TO_STR
static CDECL WCHAR *tt__wcsrev(WCHAR *s)
{
    if (!s) return s;
    size_t n = 0; while (s[n]) n++;
    for (size_t i = 0; i < n / 2; i++) { WCHAR t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
    return s;
}
static WCHAR *wcserror_(int e, bool ucrt)
{
    extra_crt_tls *t = extra_crt_get();
    if (!t) return nullptr;
    const char *m = crt_strerror(e, ucrt);
    tt_utf8_to_utf16(m ? m : "Unknown error", -1, t->werr, 128);
    t->werr[127] = 0;
    return t->werr;
}
static CDECL WCHAR *tt__wcserror(int e) { return wcserror_(e, false); }
static CDECL WCHAR *ucrt__wcserror(int e) { return wcserror_(e, true); }   /* + the POSIX supplement's texts */
static WCHAR *p_wcserror_(const WCHAR *prefix, bool ucrt)
{
    extra_crt_tls *t = extra_crt_get();
    if (!t) return nullptr;
    const WCHAR *m = wcserror_(*crt_errno(), ucrt);
    size_t o = 0;
    auto put = [&](const WCHAR *s) { for (; s && *s && o + 1 < 256; s++) t->pwerr[o++] = *s; };
    static const WCHAR sep[] = { ':', ' ', 0 }, nl[] = { '\n', 0 };
    if (prefix && *prefix) { put(prefix); put(sep); }
    put(m); put(nl);
    t->pwerr[o] = 0;
    return t->pwerr;
}
static CDECL WCHAR *tt___wcserror(const WCHAR *prefix) { return p_wcserror_(prefix, false); }
static CDECL WCHAR *ucrt___wcserror(const WCHAR *prefix) { return p_wcserror_(prefix, true); }
static CDECL void tt__swab(const char *src, char *dst, int n)
{
    if (!src || !dst || n < 0) { invalid(EINVAL_); return; }
    for (int i = 0; i + 1 < n; i += 2) { char a = src[i], b = src[i + 1]; dst[i] = b; dst[i + 1] = a; }
}
/* one WCHAR -> the locale's encoding; UTF-8: a high surrogate waits in the state for its partner */
template <bool U> static CDECL int wcrtomb_s_(size_t *ret, char *dst, size_t n, WCHAR wc, uint32_t *state)
{
    static __thread uint32_t own;
    uint32_t *st = state ? state : &own;
    if (ret) *ret = (size_t)-1;
    if (!dst && n) return invalid(EINVAL_);
    if (!dst) { *st = 0; if (ret) *ret = 1; return 0; }
    if (unsigned lcp = crt_ctype_cp(nullptr, U); lcp != 65001) {   /* bug: always UTF-8 */
        *st = 0;
        char b[4]; int k = crt_wc_char(lcp, wc, b);
        if (k < 0) { if (n) dst[0] = '?'; return fail(EILSEQ_); }
        if ((size_t)k > n) { if (n) dst[0] = 0; return fail(ERANGE_); }
        memcpy(dst, b, (size_t)k);
        if (ret) *ret = (size_t)k;
        return 0;
    }
    unsigned cp = wc;
    if (*st) {
        if (wc < 0xDC00 || wc > 0xDFFF || *st < 0xD800 || *st > 0xDBFF) { *st = 0; return fail(EILSEQ_); }
        cp = 0x10000 + ((*st - 0xD800) << 10) + (wc - 0xDC00);
        *st = 0;
    } else if (wc >= 0xD800 && wc <= 0xDBFF) {
        *st = wc;
        if (ret) *ret = 0;
        return 0;
    } else if (wc >= 0xDC00 && wc <= 0xDFFF) {
        return fail(EILSEQ_);
    }
    char b[4]; size_t k;
    if (cp < 0x80) { b[0] = (char)cp; k = 1; }
    else if (cp < 0x800) { b[0] = (char)(0xC0 | cp >> 6); b[1] = (char)(0x80 | (cp & 0x3F)); k = 2; }
    else if (cp < 0x10000) { b[0] = (char)(0xE0 | cp >> 12); b[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[2] = (char)(0x80 | (cp & 0x3F)); k = 3; }
    else { b[0] = (char)(0xF0 | cp >> 18); b[1] = (char)(0x80 | ((cp >> 12) & 0x3F)); b[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[3] = (char)(0x80 | (cp & 0x3F)); k = 4; }
    if (dst) { if (k > n) { if (n) dst[0] = 0; return fail(ERANGE_); } memcpy(dst, b, k); }
    if (ret) *ret = k;
    return 0;
}
/* multibyte (the locale's encoding; bug: always UTF-8) -> wide, with _TRUNCATE support */
template <crt_dll D, bool U = (D == CRT_UCRT)> static int mbstowcs_s_l(size_t *ret, WCHAR *dst, size_t n, const char *src, size_t count, void *loc)
{
    if (ret && (dst || !n || D == CRT_SHARED)) *ret = 0;                        /* (sweep324 p3.mbstowcs_s NULL,3) */
    if ((!dst && n) || (dst && !n) || !src) { if (dst && n) dst[0] = 0; return crt_refuse<D>(EINVAL_); }
    std::u16string w;
    unsigned cp = crt_ctype_cp(loc, U);
    /* like UCRT, read only min(count, n) wide chars' worth (count == _TRUNCATE is SIZE_MAX; n of them leave no room for
     * the NUL), checked before src[i]: a counted source need not be terminated (bug: read on to its NUL) */
    size_t lim = !dst ? (size_t)-1 : count < n ? count : n;
    if (cp == 65001) {
        for (size_t i = 0; w.size() < lim && src[i]; ) {
            unsigned char c = (unsigned char)src[i];
            uint32_t u = c;
            size_t len = c < 0x80 ? 1 : c < 0xC2 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF5 ? 4 : 0;
            if (!len) { if (dst) dst[0] = 0; return fail(EILSEQ_); }
            for (size_t k = 1; k < len; k++) {
                unsigned char t = (unsigned char)src[i + k];
                if ((t & 0xC0) != 0x80) { if (dst) dst[0] = 0; return fail(EILSEQ_); }
            }
            if (len == 2) u = ((uint32_t)(c & 0x1F) << 6) | ((unsigned char)src[i + 1] & 0x3Fu);
            else if (len == 3) {
                u = ((uint32_t)(c & 0x0F) << 12) | (((unsigned char)src[i + 1] & 0x3Fu) << 6) | ((unsigned char)src[i + 2] & 0x3Fu);
                if (u < 0x800 || (u >= 0xD800 && u <= 0xDFFF)) { if (dst) dst[0] = 0; return fail(EILSEQ_); }
            } else if (len == 4) {
                u = ((uint32_t)(c & 0x07) << 18) | (((unsigned char)src[i + 1] & 0x3Fu) << 12) |
                    (((unsigned char)src[i + 2] & 0x3Fu) << 6) | ((unsigned char)src[i + 3] & 0x3Fu);
                if (u < 0x10000 || u > 0x10FFFF) { if (dst) dst[0] = 0; return fail(EILSEQ_); }
            }
            if (u <= 0xFFFF) w.push_back((char16_t)u);
            else {
                if (w.size() + 2 > lim && lim == count) break;   /* past count: stop; past the buffer: truncated below */
                u -= 0x10000;
                w.push_back((char16_t)(0xD800 + (u >> 10)));
                w.push_back((char16_t)(0xDC00 + (u & 0x3FF)));
            }
            i += len;
        }
    } else {
        for (size_t i = 0; w.size() < lim && src[i];) {   /* bug: count was taken as bytes, cutting DBCS strings short */
            WCHAR c; int l = crt_mb_char(cp, src + i, 2, &c);   /* a lead byte's trail is checked for NUL */
            if (l <= 0) { if (dst) dst[0] = 0; return fail(EILSEQ_); }
            w.push_back(c); i += (size_t)l;
        }
    }
    int need = (int)w.size();
    if (!dst) { if (ret) *ret = (size_t)need + 1; return 0; }
    bool trunc = count == (size_t)-1;
    if ((size_t)need + 1 > n && !trunc) { if (D != CRT_SHARED) memcpy(dst, w.data(), ((size_t)need < n ? (size_t)need : n) * 2); dst[0] = 0; return crt_refuse<D>(ERANGE_); }
    size_t out = (size_t)need + 1 > n ? n - 1 : (size_t)need;
    if (out < (size_t)need && out > 0 && w[out - 1] >= 0xD800 && w[out - 1] <= 0xDBFF) out--;
    memcpy(dst, w.data(), out * 2);
    dst[out] = 0;
    if (ret) *ret = out + 1;
    return out < (size_t)need ? STRUNCATE_ : 0;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt_mbstowcs_s(size_t *ret, WCHAR *dst, size_t n, const char *src, size_t count) { return mbstowcs_s_l<D, U>(ret, dst, n, src, count, nullptr); }
/* the "_o_" one always writes *ret, as before: not asked (windows-questions-26 39) */
static CDECL int o_mbstowcs_s(size_t *ret, WCHAR *dst, size_t n, const char *src, size_t count) { if (ret) *ret = 0; return tt_mbstowcs_s<CRT_UCRT>(ret, dst, n, src, count); }
template <bool U> static CDECL int mbstowcs_s_l_(size_t *ret, WCHAR *dst, size_t n, const char *src, size_t count, void *loc) { return mbstowcs_s_l<CRT_SHARED, U>(ret, dst, n, src, count, loc); }
/* multibyte strings: locale codepage characters */
template <bool U> static CDECL size_t mbstrlen_l_(const char *s, void *loc)
{
    if (!s) return invalid(EINVAL_), (size_t)-1;
    size_t n = 0;
    if (unsigned cp = crt_ctype_cp(loc, U); cp != 65001) {
        for (size_t i = 0; s[i];) { WCHAR w; int l = crt_mb_char(cp, s + i, 2, &w); if (l <= 0) return fail(EILSEQ_), (size_t)-1; i += (size_t)l; n++; }
        return n;
    }
    for (size_t i = 0; s[i];) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80u) { i++; n++; continue; }
        int len = c >= 0xC2u && c <= 0xDFu ? 2 : c >= 0xE0u && c <= 0xEFu ? 3 : c >= 0xF0u && c <= 0xF4u ? 4 : 0;
        if (!len) return fail(EILSEQ_), (size_t)-1;
        uint32_t u = c & (0x7Fu >> len);
        for (int k = 1; k < len; k++) {
            unsigned char t = (unsigned char)s[i + k];
            if ((t & 0xC0u) != 0x80u) return fail(EILSEQ_), (size_t)-1;
            u = (u << 6) | (t & 0x3Fu);
        }
        if ((len == 3 && (u < 0x800u || (u >= 0xD800u && u <= 0xDFFFu))) || (len == 4 && (u < 0x10000u || u > 0x10FFFFu)))
            return fail(EILSEQ_), (size_t)-1;
        i += (size_t)len; n++;
    }
    return n;
}
template <bool U> static CDECL size_t mbstrlen_(const char *s) { return mbstrlen_l_<U>(s, nullptr); }
static CDECL intptr_t ucrt__get_heap_handle(void) { return (intptr_t)K32_FN("GetProcessHeap", HANDLE (WINAPI *)(void))(); }
/* CRT private heap handle (distinct from GetProcessHeap() as on Windows) */
static CDECL intptr_t tt__get_heap_handle(void)
{
    static HANDLE crt_heap = nullptr;
    HANDLE h = __atomic_load_n(&crt_heap, __ATOMIC_ACQUIRE);
    if (!h) {
        HANDLE nh = K32_FN("HeapCreate", HANDLE (WINAPI *)(DWORD, SIZE_T, SIZE_T))(0, 0, 0);
        if (!nh) return (intptr_t)K32_FN("GetProcessHeap", HANDLE (WINAPI *)(void))();
        HANDLE expect = nullptr;
        if (__atomic_compare_exchange_n(&crt_heap, &expect, nh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            h = nh;
        } else {
            K32_FN("HeapDestroy", BOOL (WINAPI *)(HANDLE))(nh);
            h = expect;
        }
    }
    return (intptr_t)h;
}
TT_SEH_PASS_API(void *, tt__lfind, (const void *key, const void *base, unsigned *num, unsigned width, int (CDECL *cmp)(const void *, const void *)))
{
    if (!key || !num || !cmp || (*num && !base) || !width) return invalid(EINVAL_), nullptr;
    for (unsigned i = 0; i < *num; i++) { const char *e = (const char *)base + (size_t)i * width; if (!cmp(key, e)) return (void *)e; }
    return nullptr;
}
template <crt_dll D> static CDECL void *lfind_(const void *key, const void *base, unsigned *num, unsigned width, int (CDECL *cmp)(const void *, const void *))
{
    if (!num || !cmp) return crt_refuse<D>(EINVAL_), nullptr;   /* (sweep368 none.*._lfind) */
    return tt__lfind(key, base, num, width, cmp);
}
TT_SEH_PASS_API(void *, tt__lsearch, (const void *key, void *base, unsigned *num, unsigned width, int (CDECL *cmp)(const void *, const void *)))
{
    if (!key || !base || !num || !width || !cmp) return invalid(EINVAL_), nullptr;
    void *r = TT_SEH_PASS_BODY(tt__lfind)(key, base, num, width, cmp);
    if (r) return r;
    char *e = (char *)base + (size_t)*num * width;
    memcpy(e, key, width);
    (*num)++;
    return e;
}

TT_SEH_PASS_API(void *, tt__lsearch_s, (const void *key, void *base, unsigned *num, size_t width,
                                         int (CDECL *cmp)(void *, const void *, const void *), void *ctx))
{
    if (!key || !base || !num || !width || !cmp) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        return nullptr;
    }
    char *p = (char *)base;
    unsigned n = *num;
    for (unsigned i = 0; i < n; i++, p += width)
        if (cmp(ctx, key, p) == 0) return p;
    memcpy(p, key, width);
    (*num)++;
    return p;
}

static CDECL size_t tt___wcsncnt(const WCHAR *s, size_t count)
{
    size_t n = 0;
    if (!s) return 0;
    while (n < count && s[n]) n++;
    return n;
}

template <crt_dll D> static CDECL int tt__strerror_s(char *buf, size_t sz, const char *prefix)
{
    if (!buf || sz == 0) { return crt_refuse<D>(EINVAL); }
    const char *msg = crt_strerror(errno, D != CRT_MSVCRT);
    std::string out;
    if (prefix && *prefix) { out = prefix; out += ": "; }
    out += msg ? msg : "Unknown error";
    /* a prefix without room for ": " ends the program in ucrtbase.dll, with a handler too; with less than six
     * characters behind it it is left out (sweep357 err.*._strerror_s_mess.size_*). msvcrt.dll below that: any text */
    if (prefix && *prefix) {
        size_t n = strlen(prefix) + 2;
        if (D == CRT_UCRT && sz <= n) tt_exit_process(0xC0000409);
        if (D != CRT_SHARED && sz > n && sz < n + 6) out.erase(0, n);
    }
    if (out.size() >= sz) {
        memcpy(buf, out.data(), sz - 1);
        buf[sz - 1] = 0;
    } else {
        memcpy(buf, out.data(), out.size() + 1);
    }
    return 0;
}

template <crt_dll D> static CDECL int tt__strset_s(char *dst, size_t sz, int val)
{
    if (!dst || sz == 0) { return crt_refuse<D>(EINVAL); }
    size_t len = 0;
    while (len < sz && dst[len]) len++;
    if (len >= sz) { dst[0] = 0; return crt_refuse<D>(EINVAL); }
    memset(dst, val, len);
    return 0;
}

static CDECL __attribute__((noinline)) void freea_heap_ms(void *base)
{
    tt_heap_free(base);
}
static CDECL __attribute__((no_stack_protector)) void tt__freea(void *p)
{
    if (!p) return;
    /* _malloca prepends a marker header (16 bytes on x64, 8 bytes on i386):
     * _ALLOCA_S_STACK_MARKER (0xCCCC) = stack (do not free),
     * _ALLOCA_S_HEAP_MARKER  (0xDDDD) = heap  (free base pointer). */
    constexpr size_t MARKER_SZ = sizeof(void *) == 8 ? 16u : 8u;
    if (__builtin_expect((uintptr_t)p < MARKER_SZ, 0)) return;
    const uint8_t *base = (const uint8_t *)p - MARKER_SZ;
    uint32_t marker = 0;
    if (!tt_peek_u32(base, &marker)) return;
    if (marker == 0xCCCCu) return;
    if (marker == 0xDDDDu) freea_heap_ms((void *)base);
}
static CDECL __attribute__((no_stack_protector)) void tt__freea_s(void *p) { tt__freea(p); }

static WINAPI void tt__freefls(void *p)
{
    if (p) tt_heap_free(p);
}

/* UCRT image-base / GS / app-type / environment helpers */
namespace {
thread_local uintptr_t tls_eh_image_base = 0;
thread_local uintptr_t tls_eh_throw_image_base = 0;
#ifdef __x86_64__
char *ucrt_init_narrow_env_null = nullptr;
char **ucrt_init_narrow_env = &ucrt_init_narrow_env_null;
#endif
} // namespace

static CDECL uintptr_t tt__GetImageBase(void) { return tls_eh_image_base; }
static CDECL void tt__SetImageBase(uintptr_t base) { tls_eh_image_base = base; }
static CDECL uintptr_t tt__GetThrowImageBase(void) { return tls_eh_throw_image_base; }
static CDECL void tt__SetThrowImageBase(uintptr_t base) { tls_eh_throw_image_base = base; }

/* MSVC C++ EH runtime helpers (__TypeMatch / __BuildCatchObjectHelper / __BuildCatchObject) */
struct msvc_eh_td { void *vf; void *spare; char name[1]; };
struct msvc_eh_ct { DWORD prop; DWORD ptype; int mdisp, pdisp, vdisp; int size; DWORD copy; };
struct msvc_eh_ti { DWORD attr; DWORD unwind; DWORD fwd; DWORD cta; };
struct msvc_eh_ht { DWORD adj; DWORD ptype; int disp; DWORD handler; };
static CDECL int tt___TypeMatch(const msvc_eh_ht *ht, const msvc_eh_ct *ct, const msvc_eh_ti *ti)
{
    (void)ti;
    if (!ht || !ct) return 0;
    if (!ht->ptype) return 1;   /* catch(...) */
#ifdef __x86_64__
    uintptr_t h_base = tt__GetImageBase();
    uintptr_t c_base = tt__GetThrowImageBase();
    if (h_base && c_base) {
        const auto *h_td = (const msvc_eh_td *)(h_base + (uintptr_t)ht->ptype);
        const auto *c_td = (const msvc_eh_td *)(c_base + (uintptr_t)ct->ptype);
        if (h_td == c_td) return 1;
        if (!tt_mem_readable(h_td, sizeof(msvc_eh_td)) || !tt_mem_readable(c_td, sizeof(msvc_eh_td))) return 0;
        return strcmp(h_td->name, c_td->name) == 0 ? 1 : 0;
    }
    return ht->ptype == ct->ptype ? 1 : 0;
#else
    const auto *h_td = (const msvc_eh_td *)(uintptr_t)ht->ptype;
    const auto *c_td = (const msvc_eh_td *)(uintptr_t)ct->ptype;
    if (h_td == c_td) return 1;
    if (!h_td || !c_td) return 0;
    return strcmp(h_td->name, c_td->name) == 0 ? 1 : 0;
#endif
}
static CDECL int tt___BuildCatchObjectHelper(void *exc_rec, void *rn, const msvc_eh_ht *ht, const msvc_eh_ct *ct)
{
    (void)exc_rec; (void)rn;
    if (!ht || !ct || !ht->ptype) return 0;
    return 0;
}
static CDECL void tt___BuildCatchObject(void *exc_rec, void *rn, const msvc_eh_ht *ht, const msvc_eh_ct *ct)
{
    (void)tt___BuildCatchObjectHelper(exc_rec, rn, ht, ct);
}

static CDECL void __attribute__((noreturn)) tt___report_gsfailure(uintptr_t cookie)
{
    (void)cookie;
    tt_exit_process((int)0xC0000409u);
}

static CDECL int tt__query_app_type(void)
{
    auto fn = API_FN("msvcrt", "__get_app_type", int (CDECL *)(void));
    int t = fn ? fn() : 0;
    return t ? t : 1 /* _crt_console_app */;
}

static CDECL WCHAR *tt___dcrt_get_wide_environment_from_os(void)
{
    auto pGet = K32_FN("GetEnvironmentStringsW", WCHAR *(WINAPI *)(void));
    auto pFree = K32_FN("FreeEnvironmentStringsW", BOOL (WINAPI *)(WCHAR *));
    if (!pGet) return nullptr;
    WCHAR *env = pGet();
    if (!env) return nullptr;
    size_t n = 0;
    while (env[n] || env[n + 1]) n++;
    n += 2;
    WCHAR *copy = (WCHAR *)tt_heap_alloc(n * sizeof(WCHAR), false);
    if (copy) memcpy(copy, env, n * sizeof(WCHAR));
    if (pFree) pFree(env);
    return copy;
}

/* ================================================================== exceptions, floating point, data */
/* _XcptFilter: exceptions that map to a signal() handler run it (the handler is reset first, as in the
 * CRT); SIG_IGN continues; without a handler the search goes on; other exceptions go to the
 * unhandled-exception filter */
static CDECL int tt__XcptFilter(DWORD code, void *ptrs)
{
    return tt_crt::crt_seh_filter(code, ptrs, true);
}
#ifdef __x86_64__
#define THISCALL
#else
#define THISCALL __attribute__((thiscall))
#endif
#ifdef __x86_64__
static int adjust_fdiv;                                                 /* no Pentium FDIV bug */
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct MsvcrtExtraLowData {
    int adjust_fdiv;
    char *init_narrow_env_null;
    char **init_narrow_env;
};
#endif

TT_EXPORTS("msvcrt", msvcrt_extra,
    TT_X(_iswalpha_l), TT_X(_iswcntrl_l), TT_X(_iswdigit_l), TT_X(_iswlower_l), TT_X(_iswprint_l), TT_X(_iswpunct_l), TT_X(_iswspace_l),
    TT_X(_iswupper_l), TT_X(_iswxdigit_l), { "_tolower_l", (void *)tolower_l_<false> }, { "_toupper_l", (void *)toupper_l_<false> },
    TT_X(isctype),
    TT_X(_stat32), TT_X(_wstat32), TT_X(_stat32i64), TT_X(_wstat32i64), TT_X(_stat64i32), TT_X(_wstat64i32),
    /* msvcrt.dll's names: x64 _stat = _stat64i32, _stati64 = _stat64; x86 _stat = _stat32, _stati64 = _stat32i64 */
    { "_stat", TT_64 ? (void *)tt__stat64i32 : (void *)tt__stat32 }, { "_wstat", TT_64 ? (void *)tt__wstat64i32 : (void *)tt__wstat32 },
    { "_stati64", TT_64 ? (void *)tt__stat64 : (void *)tt__stat32i64 }, { "_wstati64", TT_64 ? (void *)tt__wstat64 : (void *)tt__wstat32i64 },
    TT_X(_fstat32), TT_X(_fstat), { "_utime64", (void *)utime64_<false> }, { "_utime32", (void *)utime32_<false> }, TT_X(_wutime32), TT_X(_futime64), TT_X(_futime32),
    { "_utime", TT_64 ? (void *)utime64_<false> : (void *)utime32_<false> }, { "utime", TT_64 ? (void *)utime64_<false> : (void *)utime32_<false> }, { "_wutime", TT_64 ? (void *)tt__wutime64 : (void *)tt__wutime32 },
    { "_futime", TT_64 ? (void *)tt__futime64 : (void *)tt__futime32 },
    TT_X(_wutime64), TT_X(_wsplitpath), TT_MSVCRT(_wsplitpath_s), TT_MSVCRT(_splitpath), TT_MSVCRT(_splitpath_s), TT_MSVCRT(_makepath_s), TT_MSVCRT(_wmakepath_s), TT_X(_makepath), TT_X(_wmakepath), { "_searchenv", (void *)tt__searchenv<false> }, TT_MSVCRT(_searchenv_s),
    TT_X(_wsearchenv), TT_X(_wsearchenv_s), TT_X(_get_heap_handle), { "_tempnam", (void *)tt__tempnam<false> }, TT_X(_wtempnam),
    TT_X(tmpnam), TT_X(tmpnam_s), TT_X(_wtmpnam), TT_X(_wtmpnam_s), TT_MSVCRT(_mktemp), TT_X(_wmktemp), TT_MSVCRT(_mktemp_s),
    TT_MSVCRT(_wmktemp_s), { "_ftime64", (void *)ftime_v<CRT_MSVCRT, timeb64_, true> }, { "_ftime64_s", (void *)ftime_s<CRT_MSVCRT, timeb64_, true> },
    { "_ftime32", (void *)ftime_v<CRT_SHARED, timeb32_, true> }, { "_ftime32_s", (void *)ftime_s<CRT_SHARED, timeb32_, true> },
    { "_ftime", TT_64 ? (void *)ftime_v<CRT_SHARED, timeb64_, true> : (void *)ftime_v<CRT_SHARED, timeb32_, true> }, TT_X(_difftime64), TT_X(_difftime32),
    { "difftime", TT_64 ? (void *)tt__difftime64 : (void *)tt__difftime32 }, TT_MSVCRT(_localtime64_s), TT_X(_localtime32_s),
    { "localtime_s", TT_64 ? (void *)tt__localtime64_s<CRT_SHARED> : (void *)tt__localtime32_s }, TT_X(_strdate), TT_X(_strtime),
    TT_MSVCRT(_strdate_s), TT_MSVCRT(_strtime_s), TT_X(_wstrdate), TT_X(_wstrtime), TT_MSVCRT(_wstrdate_s), TT_MSVCRT(_wstrtime_s), TT_X(_itow), TT_MSVCRT(_itow_s), TT_X(_ltow), TT_MSVCRT(_ltow_s), TT_X(_ui64tow), TT_MSVCRT(_ui64tow_s),
    TT_X(_ultow), TT_MSVCRT(_ultow_s), TT_X(_i64tow), TT_MSVCRT(_i64tow_s), TT_X(_itoa), TT_MSVCRT(_itoa_s), TT_X(_ltoa), TT_MSVCRT(_ltoa_s), TT_X(_ultoa), TT_MSVCRT(_ultoa_s),
    TT_X(_i64toa), TT_MSVCRT(_i64toa_s), TT_X(_ui64toa), TT_MSVCRT(_ui64toa_s),
    TT_X(_wcsrev), TT_X(_wcserror), TT_X(__wcserror), TT_X(_swab), { "wcrtomb_s", (void *)wcrtomb_s_<false> }, TT_MSVCRT(mbstowcs_s), { "_mbstowcs_s_l", (void *)mbstowcs_s_l_<false> }, { "_mbstrlen", (void *)mbstrlen_<false> }, { "_mbstrlen_l", (void *)mbstrlen_l_<false> },
    { "_lfind", (void *)lfind_<CRT_MSVCRT> }, TT_X(_lsearch), TT_X(_lsearch_s), TT_X(_XcptFilter),
    TT_X(__wcsncnt), TT_MSVCRT(_strerror_s), TT_MSVCRT(_strset_s), TT_X(_freea), TT_X(_freea_s), TT_X(_freefls),
    TT_X(__TypeMatch), TT_X(__BuildCatchObjectHelper), TT_X(__BuildCatchObject)
#ifdef __x86_64__
    , { "_adjust_fdiv", (void *)&adjust_fdiv }
#endif
)
/* ends a program without a handler where Windows was recorded doing so */
TT_EXPORTS("ucrtbase", ucrt_extra_end,
    TT_UCRT(_wsplitpath_s), TT_UCRT(_splitpath_s), TT_UCRT(_splitpath), TT_UCRT(_localtime64_s), { "_lfind", (void *)lfind_<CRT_UCRT> },
    TT_UCRT(_makepath_s), TT_UCRT(_wmakepath_s), TT_UCRT(_searchenv_s), TT_UCRT(_mktemp_s),
    TT_UCRT(_wmktemp_s), TT_UCRT(_strdate_s), TT_UCRT(_strtime_s), TT_UCRT(_wstrdate_s), TT_UCRT(_wstrtime_s), TT_UCRT(_itow_s), TT_UCRT(_ltow_s),
    TT_UCRT(_ui64tow_s), TT_UCRT(_ultow_s), TT_UCRT(_i64tow_s), TT_UCRT(_itoa_s), TT_UCRT(_ltoa_s), TT_UCRT(_ultoa_s), TT_UCRT(_i64toa_s),
    TT_UCRT(_ui64toa_s), TT_UCRT(mbstowcs_s), TT_UCRT(_strerror_s), TT_UCRT(_strset_s),
    TT_O(_wsplitpath_s), TT_O(_splitpath_s), TT_O(_splitpath), TT_O(_localtime64_s), TT_O(_makepath_s), { "_o__lfind", (void *)lfind_<CRT_SHARED> }, TT_O(_wmakepath_s), TT_O(_searchenv_s),
    TT_O(_mktemp_s), TT_O(_wmktemp_s), TT_O(_strdate_s), TT_O(_strtime_s), TT_O(_wstrdate_s), TT_O(_wstrtime_s), TT_O(_itow_s), TT_O(_ltow_s),
    TT_O(_ui64tow_s), TT_O(_ultow_s), TT_O(_i64tow_s), TT_O(_itoa_s), TT_O(_ltoa_s), TT_O(_ultoa_s), TT_O(_i64toa_s), TT_O(_ui64toa_s))
static CDECL int o__wstat64(const WCHAR *p, ms_stat64 *o) { return stat_to<CRT_SHARED, ms_stat64, true, true>(nullptr, p, -1, o, true); }
TT_EXPORTS("ucrtbase", ucrt_ftime, { "_ftime64", (void *)ftime_v<CRT_UCRT, timeb64_, false> }, { "_ftime64_s", (void *)ftime_s<CRT_UCRT, timeb64_, false> },
    { "_ftime32", (void *)ftime_v<CRT_SHARED, timeb32_, false> }, { "_ftime32_s", (void *)ftime_s<CRT_SHARED, timeb32_, false> },
    { "_o__ftime64", (void *)ftime_v<CRT_SHARED, timeb64_, false> }, { "_o__ftime64_s", (void *)ftime_s<CRT_SHARED, timeb64_, false> })
TT_EXPORTS("ucrtbase", ucrt_stat,
    { "_stat32", (void *)ucrt__stat32 }, { "_wstat32", (void *)ucrt__wstat32 }, { "_stat32i64", (void *)ucrt__stat32i64 },
    { "_wstat32i64", (void *)ucrt__wstat32i64 }, { "_stat64i32", (void *)ucrt__stat64i32 }, { "_wstat64i32", (void *)ucrt__wstat64i32 },
    { "_stat64", (void *)ucrt__stat64 }, { "_wstat64", (void *)ucrt__wstat64 },
    { "_utime64", (void *)utime64_<true> }, { "_utime32", (void *)utime32_<true> },
    { "tmpnam", (void *)ucrt_tmpnam }, { "_wtmpnam", (void *)ucrt__wtmpnam }, { "tmpnam_s", (void *)ucrt_tmpnam_s },
    { "_wtmpnam_s", (void *)ucrt__wtmpnam_s }, { "_mktemp", (void *)ucrt__mktemp<CRT_UCRT> }, { "_wmktemp", (void *)ucrt__wmktemp },
    { "_searchenv", (void *)tt__searchenv<true> }, { "_tempnam", (void *)tt__tempnam<true> },
    { "_wcserror", (void *)ucrt__wcserror }, { "__wcserror", (void *)ucrt___wcserror },
    { "_get_heap_handle", (void *)ucrt__get_heap_handle },
    TT_X(_GetImageBase), TT_X(_SetImageBase), TT_X(_GetThrowImageBase), TT_X(_SetThrowImageBase),
    TT_X(__report_gsfailure), TT_X(_query_app_type),
    TT_X(__dcrt_get_wide_environment_from_os),
#ifdef __x86_64__
    { "__dcrt_initial_narrow_environment", (void *)&ucrt_init_narrow_env },
#endif
    { "_o__lsearch_s", (void *)tt__lsearch_s }, { "_o__strerror_s", (void *)tt__strerror_s<CRT_SHARED> }, { "_o__strset_s", (void *)tt__strset_s<CRT_SHARED> },
    { "wcrtomb_s", (void *)wcrtomb_s_<true> }, { "_mbstowcs_s_l", (void *)mbstowcs_s_l_<true> }, { "_mbstrlen", (void *)mbstrlen_<true> }, { "_mbstrlen_l", (void *)mbstrlen_l_<true> },
    { "_tolower_l", (void *)tolower_l_<true> }, { "_toupper_l", (void *)toupper_l_<true> },
    { "_o__wstat64", (void *)o__wstat64 }, { "_o_mbstowcs_s", (void *)o_mbstowcs_s }, { "_o__mktemp", (void *)ucrt__mktemp<CRT_SHARED> }, { "_o__wmktemp", (void *)ucrt_mktemp<CRT_SHARED, WCHAR> })

#ifndef __x86_64__
static tt_export msvcrt_extra_data_exp[1];
static tt_export_table msvcrt_extra_data_tab = { "msvcrt", msvcrt_extra_data_exp, 1, NULL };
static tt_export ucrt_extra_data_exp[1];
static tt_export_table ucrt_extra_data_tab = { "ucrtbase", ucrt_extra_data_exp, 1, NULL };
__attribute__((constructor)) static void msvcrt_extra_data_init(void)
{
    auto *d = static_cast<MsvcrtExtraLowData *>(tt_low_data_alloc(sizeof(MsvcrtExtraLowData), alignof(MsvcrtExtraLowData)));
    if (!d) return;
    d->adjust_fdiv = 0;
    d->init_narrow_env_null = nullptr;
    d->init_narrow_env = &d->init_narrow_env_null;
    msvcrt_extra_data_exp[0] = { "_adjust_fdiv", (void *)&d->adjust_fdiv };
    tt_register_exports(&msvcrt_extra_data_tab);
    ucrt_extra_data_exp[0] = { "__dcrt_initial_narrow_environment", (void *)&d->init_narrow_env };
    tt_register_exports(&ucrt_extra_data_tab);
}
#endif
