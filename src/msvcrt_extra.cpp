/*
 * C runtime functions real programs import that Titania's msvcrt group lacked (gen/import_census.py):
 * the _l locale variants (Titania's CRT locale is "C"), _sopen/_wsopen(_s), _creat/_tell/_eof,
 * _stat/_wstat/_stati64/_fstat32 in MSVC's exact layouts per architecture, _ftime*, difftime,
 * localtime_s, _ctime32, _strdate/_strtime, _tempnam/tmpnam, _wsplitpath/_wmakepath_s, wide integer
 * formatting, wcrtomb_s/mbstowcs_s, _mbstrlen and the MBCS queries (the ANSI code page is UTF-8, which
 * is not a DBCS page), _locking (byte-range locks through LockFile), _kbhit/_getch on the terminal,
 * _lfind/_lsearch, _swab, _wutime64/_utime64, _XcptFilter (the CRT's signal() table for exceptions),
 * type_info's destructor and _adjust_fdiv.
 */
#include "titania.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <string>

namespace {
template <class F> F crt(const char *n) { return (F)tt_builtin_lookup("msvcrt", n); }
template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
#define CRT(name, T) using name##_t = T; static name##_t name##_ = nullptr; if (!name##_) name##_ = crt<name##_t>(#name)
int *crt_errno() { static int *(CDECL *f)(void); if (!f) f = crt<int *(CDECL *)(void)>("_errno"); return f(); }
int fail(int e) { *crt_errno() = e; return e; }
constexpr int EINVAL_ = 22, ERANGE_ = 34, EILSEQ_ = 42, EACCES_ = 13, EDEADLOCK_ = 36, STRUNCATE_ = 80, EBADF_ = 9;
std::string u8(const WCHAR *w) { std::string s; if (!w) return s; int n = tt_utf16_to_utf8(w, -1, nullptr, 0); if (n > 0) { s.resize((size_t)n); tt_utf16_to_utf8(w, -1, s.data(), n); s.resize((size_t)n - 1); } return s; }
}

/* ================================================================== locale (_l) variants: one "C" locale */
#define L1(ret, name, base, T, A) static CDECL ret tt_##name(A a, void *loc) { (void)loc; CRT(base, T); return base##_(a); }
L1(int, _iswalpha_l, iswalpha, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswcntrl_l, iswcntrl, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswdigit_l, iswdigit, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswlower_l, iswlower, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswprint_l, iswprint, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswpunct_l, iswpunct, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswspace_l, iswspace, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswupper_l, iswupper, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswxdigit_l, iswxdigit, int (CDECL *)(WCHAR), WCHAR) L1(int, _tolower_l, tolower, int (CDECL *)(int), int)
L1(int, _toupper_l, toupper, int (CDECL *)(int), int) L1(WCHAR, _towlower_l, towlower, WCHAR (CDECL *)(WCHAR), WCHAR)
L1(WCHAR, _towupper_l, towupper, WCHAR (CDECL *)(WCHAR), WCHAR)
static CDECL int tt__isctype_l(int c, int mask, void *loc) { (void)loc; CRT(_isctype, int (CDECL *)(int, int)); return _isctype_(c, mask); }
static CDECL int tt_isctype(int c, int mask) { CRT(_isctype, int (CDECL *)(int, int)); return _isctype_(c, mask); }
static CDECL int tt__strcoll_l(const char *a, const char *b, void *loc) { (void)loc; CRT(strcoll, int (CDECL *)(const char *, const char *)); return strcoll_(a, b); }
static CDECL int tt__wcscoll_l(const WCHAR *a, const WCHAR *b, void *loc) { (void)loc; CRT(wcscoll, int (CDECL *)(const WCHAR *, const WCHAR *)); return wcscoll_(a, b); }
static CDECL size_t tt__strxfrm_l(char *d, const char *s, size_t n, void *loc) { (void)loc; CRT(strxfrm, size_t (CDECL *)(char *, const char *, size_t)); return strxfrm_(d, s, n); }
static CDECL size_t tt__wcsxfrm_l(WCHAR *d, const WCHAR *s, size_t n, void *loc) { (void)loc; CRT(wcsxfrm, size_t (CDECL *)(WCHAR *, const WCHAR *, size_t)); return wcsxfrm_(d, s, n); }
static CDECL double tt__strtod_l(const char *s, char **e, void *loc) { (void)loc; CRT(strtod, double (CDECL *)(const char *, char **)); return strtod_(s, e); }
static CDECL double tt__wcstold_l(const WCHAR *s, WCHAR **e, void *loc) { (void)loc; CRT(wcstod, double (CDECL *)(const WCHAR *, WCHAR **)); return wcstod_(s, e); }   /* long double is double */
static unsigned lc_handles[6];
static CDECL unsigned *tt____lc_handle_func(void) { return lc_handles; }                       /* LC_* locale handles: all "C" */

/* ================================================================== files */
static CDECL int tt__sopen(const char *p, int oflag, int share, int pmode) { (void)share; CRT(_open, int (CDECL *)(const char *, int, int)); return _open_(p, oflag, pmode); }
static CDECL int tt__wsopen(const WCHAR *p, int oflag, int share, int pmode) { (void)share; CRT(_wopen, int (CDECL *)(const WCHAR *, int, int)); return _wopen_(p, oflag, pmode); }
static CDECL int tt__sopen_s(int *fh, const char *p, int oflag, int share, int pmode)
{
    if (!fh || !p) return fail(EINVAL_);
    *fh = tt__sopen(p, oflag, share, pmode);
    return *fh < 0 ? *crt_errno() : 0;
}
static CDECL int tt__wsopen_s(int *fh, const WCHAR *p, int oflag, int share, int pmode)
{
    if (!fh || !p) return fail(EINVAL_);
    *fh = tt__wsopen(p, oflag, share, pmode);
    return *fh < 0 ? *crt_errno() : 0;
}
static CDECL int tt__creat(const char *p, int pmode) { return tt__sopen(p, 0x0100 /* _O_CREAT */ | 0x0200 /* _O_TRUNC */ | 0x0001 /* _O_WRONLY */, 0, pmode); }
static CDECL int64_t tt__telli64(int fd) { CRT(_lseeki64, int64_t (CDECL *)(int, int64_t, int)); return _lseeki64_(fd, 0, 1); }
static CDECL long tt__tell(int fd) { int64_t p = tt__telli64(fd); return p > 0x7FFFFFFF ? (fail(EINVAL_), -1L) : (long)p; }
static CDECL int tt__eof(int fd)
{
    CRT(_lseeki64, int64_t (CDECL *)(int, int64_t, int));
    int64_t cur = _lseeki64_(fd, 0, 1);
    if (cur < 0) return -1;
    int64_t end = _lseeki64_(fd, 0, 2);
    _lseeki64_(fd, cur, 0);
    return end < 0 ? -1 : cur >= end;
}
static CDECL int tt__wunlink(const WCHAR *p) { if (!p) return fail(EINVAL_), -1; CRT(_unlink, int (CDECL *)(const char *)); return _unlink_(u8(p).c_str()); }

/* MSVC's stat layouts (64-bit fields 8-aligned on both architectures) */
#define I64 int64_t __attribute__((aligned(8)))
struct ms_stat64 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; I64 size; I64 atime_; I64 mtime_; I64 ctime_; };
struct ms_stat32 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int32_t size; int32_t atime_, mtime_, ctime_; };
struct ms_stat32i64 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; I64 size; int32_t atime_, mtime_, ctime_; };
struct ms_stat64i32 { uint32_t dev; uint16_t ino, mode; int16_t nlink, uid, gid; uint32_t rdev; int32_t size; I64 atime_; I64 mtime_; I64 ctime_; };
static_assert(sizeof(ms_stat64) == 56 && sizeof(ms_stat32) == 36 && sizeof(ms_stat32i64) == 48 && sizeof(ms_stat64i32) == 48, "stat layouts");
template <class T> static void hdr(T *d, const ms_stat64 &s) { d->dev = s.dev; d->ino = s.ino; d->mode = s.mode; d->nlink = s.nlink; d->uid = s.uid; d->gid = s.gid; d->rdev = s.rdev; }
static int stat_any(const char *p, const WCHAR *w, int fd, ms_stat64 *st)
{
    if (fd >= 0) { CRT(_fstat64, int (CDECL *)(int, ms_stat64 *)); return _fstat64_(fd, st); }
    if (w) { CRT(_wstat64, int (CDECL *)(const WCHAR *, ms_stat64 *)); return _wstat64_(w, st); }
    CRT(_stat64, int (CDECL *)(const char *, ms_stat64 *)); return _stat64_(p, st);
}
template <class T, bool big_size, bool big_time> static int stat_to(const char *p, const WCHAR *w, int fd, T *out)
{
    if ((!p && !w && fd < 0) || !out) return fail(EINVAL_), -1;
    ms_stat64 s;
    if (stat_any(p, w, fd, &s)) return -1;
    if ((!big_size && s.size > 0x7FFFFFFF) || (!big_time && (s.mtime_ > 0x7FFFFFFF || s.atime_ > 0x7FFFFFFF || s.ctime_ > 0x7FFFFFFF)))
        return fail(132 /* EOVERFLOW */), -1;
    hdr(out, s);
    out->size = (decltype(out->size))s.size;
    out->atime_ = (decltype(out->atime_))s.atime_; out->mtime_ = (decltype(out->mtime_))s.mtime_; out->ctime_ = (decltype(out->ctime_))s.ctime_;
    return 0;
}
#ifdef __x86_64__
static CDECL int tt__stat(const char *p, ms_stat64i32 *o) { return stat_to<ms_stat64i32, false, true>(p, nullptr, -1, o); }
static CDECL int tt__wstat(const WCHAR *p, ms_stat64i32 *o) { return stat_to<ms_stat64i32, false, true>(nullptr, p, -1, o); }
static CDECL int tt__stati64(const char *p, ms_stat64 *o) { return stat_to<ms_stat64, true, true>(p, nullptr, -1, o); }
static CDECL int tt__wstati64(const WCHAR *p, ms_stat64 *o) { return stat_to<ms_stat64, true, true>(nullptr, p, -1, o); }
#else
static CDECL int tt__stat(const char *p, ms_stat32 *o) { return stat_to<ms_stat32, false, false>(p, nullptr, -1, o); }
static CDECL int tt__wstat(const WCHAR *p, ms_stat32 *o) { return stat_to<ms_stat32, false, false>(nullptr, p, -1, o); }
static CDECL int tt__stati64(const char *p, ms_stat32i64 *o) { return stat_to<ms_stat32i64, true, false>(p, nullptr, -1, o); }
static CDECL int tt__wstati64(const WCHAR *p, ms_stat32i64 *o) { return stat_to<ms_stat32i64, true, false>(nullptr, p, -1, o); }
#endif
static CDECL int tt__fstat32(int fd, ms_stat32 *o) { if (fd < 0) return fail(EBADF_), -1; return stat_to<ms_stat32, false, false>(nullptr, nullptr, fd, o); }

/* _locking: byte-range locks from the current position, through LockFile */
static CDECL int tt__locking(int fd, int mode, long n)
{
    CRT(_get_osfhandle, intptr_t (CDECL *)(int));
    intptr_t h = _get_osfhandle_(fd);
    if (h == -1 || n < 0) return fail(h == -1 ? EBADF_ : EINVAL_), -1;
    int64_t pos = tt__telli64(fd);
    if (pos < 0) return -1;
    DWORD lo = (DWORD)pos, hi = (DWORD)((uint64_t)pos >> 32);
    auto lock = k32<BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, DWORD)>("LockFile");
    auto unlock = k32<BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, DWORD)>("UnlockFile");
    switch (mode) {
    case 0: return unlock((HANDLE)h, lo, hi, (DWORD)n, 0) ? 0 : (fail(EACCES_), -1);                 /* _LK_UNLCK */
    case 2: case 4: return lock((HANDLE)h, lo, hi, (DWORD)n, 0) ? 0 : (fail(EACCES_), -1);           /* _LK_NBLCK, _LK_NBRLCK */
    case 1: case 3:                                                                                   /* _LK_LOCK, _LK_RLCK: 10 tries a second apart */
        for (int i = 0; i < 10; i++) { if (lock((HANDLE)h, lo, hi, (DWORD)n, 0)) return 0; if (i < 9) sleep(1); }
        return fail(EDEADLOCK_), -1;
    }
    return fail(EINVAL_), -1;
}
struct utimbuf64_ { I64 actime; I64 modtime; };
static CDECL int tt__utime64(const char *p, const utimbuf64_ *t)
{
    if (!p) return fail(EINVAL_), -1;
    char *u = tt_win_to_unix(p);
    struct timespec ts[2];
    if (t) { ts[0] = { (time_t)t->actime, 0 }; ts[1] = { (time_t)t->modtime, 0 }; }
    int r = u ? utimensat(AT_FDCWD, u, t ? ts : nullptr, 0) : -1;
    int e = errno;
    free(u);
    if (r) return fail(e == ENOENT ? 2 : e == EACCES || e == EPERM ? EACCES_ : EINVAL_), -1;
    return 0;
}
static CDECL int tt__wutime64(const WCHAR *p, const utimbuf64_ *t) { if (!p) return fail(EINVAL_), -1; return tt__utime64(u8(p).c_str(), t); }

/* ================================================================== paths */
template <class C> static int split_path(const C *path, C *drive, size_t dn, C *dir, size_t dirn, C *fname, size_t fn, C *ext, size_t en)
{
    if (!path || (drive && !dn) || (dir && !dirn) || (fname && !fn) || (ext && !en)) return EINVAL_;
    const C *p = path, *end = path;
    while (*end) end++;
    auto put = [](C *dst, size_t n, const C *a, const C *b) { if (!dst) return true; if ((size_t)(b - a) + 1 > n) { return false; } size_t i = 0; for (; a < b; a++) dst[i++] = *a; dst[i] = 0; return true; };
    const C *d0 = p;
    if (end - p >= 2 && p[1] == ':') p += 2;
    const C *last_sep = nullptr, *dot = nullptr;
    for (const C *q = p; q < end; q++) { if (*q == '\\' || *q == '/') last_sep = q; }
    const C *name = last_sep ? last_sep + 1 : p;
    for (const C *q = name; q < end; q++) if (*q == '.') dot = q;
    bool ok = put(drive, dn, d0, p) && put(dir, dirn, p, name) && put(fname, fn, name, dot ? dot : end) && put(ext, en, dot ? dot : end, end);
    if (!ok) { if (drive) *drive = 0; if (dir) *dir = 0; if (fname) *fname = 0; if (ext) *ext = 0; return ERANGE_; }
    return 0;
}
static CDECL void tt__wsplitpath(const WCHAR *p, WCHAR *d, WCHAR *dir, WCHAR *f, WCHAR *e) { if (split_path(p, d, 3, dir, 256, f, 256, e, 256)) fail(EINVAL_); }
static CDECL int tt__wsplitpath_s(const WCHAR *p, WCHAR *d, size_t dn, WCHAR *dir, size_t dirn, WCHAR *f, size_t fn, WCHAR *e, size_t en)
{ int r = split_path(p, d, dn, dir, dirn, f, fn, e, en); return r ? fail(r) : 0; }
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
static CDECL int tt__makepath_s(char *b, size_t n, const char *d, const char *dir, const char *f, const char *e) { int r = make_path(b, n, d, dir, f, e); return r ? fail(r) : 0; }
static CDECL int tt__wmakepath_s(WCHAR *b, size_t n, const WCHAR *d, const WCHAR *dir, const WCHAR *f, const WCHAR *e) { int r = make_path(b, n, d, dir, f, e); return r ? fail(r) : 0; }

/* temporary names in the Windows temp directory, unique when generated */
static std::string temp_name(const char *dir, const char *prefix)
{
    static unsigned counter;
    char tmp[260];
    auto attrs = k32<DWORD (WINAPI *)(const char *)>("GetFileAttributesA");
    std::string d;
    if (dir && *dir && attrs(dir) != 0xFFFFFFFF && (attrs(dir) & 0x10)) d = dir;
    else { k32<DWORD (WINAPI *)(DWORD, char *)>("GetTempPathA")(sizeof tmp, tmp); d = tmp; }
    if (!d.empty() && d.back() != '\\') d += '\\';
    for (int i = 0; i < 100000; i++) {
        char n[64];
        snprintf(n, sizeof n, "%s%x.tmp", prefix ? prefix : "tt", __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED) ^ (unsigned)getpid());
        std::string full = d + n;
        if (attrs(full.c_str()) == 0xFFFFFFFF) return full;
    }
    return "";
}
static CDECL char *tt__tempnam(const char *dir, const char *prefix)
{
    std::string n = temp_name(dir, prefix);
    if (n.empty()) return nullptr;
    CRT(malloc, void *(CDECL *)(size_t));
    char *r = (char *)malloc_(n.size() + 1);
    if (r) memcpy(r, n.c_str(), n.size() + 1);
    return r;
}
static CDECL WCHAR *tt__wtempnam(const WCHAR *dir, const WCHAR *prefix)
{
    std::string n = temp_name(dir ? u8(dir).c_str() : nullptr, prefix ? u8(prefix).c_str() : nullptr);
    if (n.empty()) return nullptr;
    int len = tt_utf8_to_utf16(n.c_str(), -1, nullptr, 0);
    CRT(malloc, void *(CDECL *)(size_t));
    WCHAR *r = (WCHAR *)malloc_((size_t)len * 2);
    if (r) tt_utf8_to_utf16(n.c_str(), -1, r, len);
    return r;
}
static CDECL char *tt_tmpnam(char *buf)
{
    static __thread char tls[260];
    std::string n = temp_name(nullptr, "s");
    if (n.empty()) return nullptr;
    char *d = buf ? buf : tls;
    snprintf(d, 260, "%s", n.c_str());
    return d;
}
static CDECL int tt_tmpnam_s(char *buf, size_t n)
{
    if (!buf || !n) return fail(EINVAL_);
    std::string s = temp_name(nullptr, "s");
    if (s.size() + 1 > n) { buf[0] = 0; return fail(ERANGE_); }
    memcpy(buf, s.c_str(), s.size() + 1);
    return 0;
}

/* ================================================================== time */
struct timeb64_ { I64 time_; uint16_t millitm; int16_t timezone_, dstflag; };
struct timeb32_ { int32_t time_; uint16_t millitm; int16_t timezone_, dstflag; };
static void now_timeb(int64_t *t, uint16_t *ms, int16_t *tz, int16_t *dst)
{
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    struct tm lt; time_t s = ts.tv_sec; localtime_r(&s, &lt);
    *t = ts.tv_sec; *ms = (uint16_t)(ts.tv_nsec / 1000000);
    *dst = lt.tm_isdst > 0;
    *tz = (int16_t)(-(lt.tm_gmtoff / 60) + (lt.tm_isdst > 0 ? 60 : 0));   /* minutes west of UTC, standard time */
}
static CDECL void tt__ftime64(timeb64_ *b) { if (!b) { fail(EINVAL_); return; } int64_t t; now_timeb(&t, &b->millitm, &b->timezone_, &b->dstflag); b->time_ = t; }
static CDECL int tt__ftime64_s(timeb64_ *b) { if (!b) return fail(EINVAL_); tt__ftime64(b); return 0; }
static CDECL void tt__ftime32(timeb32_ *b) { if (!b) { fail(EINVAL_); return; } int64_t t; now_timeb(&t, &b->millitm, &b->timezone_, &b->dstflag); b->time_ = (int32_t)t; }
static CDECL int tt__ftime32_s(timeb32_ *b) { if (!b) return fail(EINVAL_); tt__ftime32(b); return 0; }
static CDECL double tt__difftime64(int64_t t1, int64_t t0) { if (t1 < 0 || t0 < 0) { fail(EINVAL_); return 0; } return (double)(t1 - t0); }
static CDECL double tt__difftime32(int32_t t1, int32_t t0) { if (t1 < 0 || t0 < 0) { fail(EINVAL_); return 0; } return (double)t1 - (double)t0; }
struct ms_tm { int sec, min, hour, mday, mon, year, wday, yday, isdst; };
static CDECL int tt__localtime64_s(ms_tm *out, const int64_t *t)
{
    if (!out || !t) { if (out) memset(out, 0xFF, sizeof *out); return fail(EINVAL_); }
    if (*t < 0 || *t > 32535215999LL) { memset(out, 0xFF, sizeof *out); return fail(EINVAL_); }
    struct tm lt; time_t s = (time_t)*t;
    localtime_r(&s, &lt);
    *out = { lt.tm_sec, lt.tm_min, lt.tm_hour, lt.tm_mday, lt.tm_mon, lt.tm_year, lt.tm_wday, lt.tm_yday, lt.tm_isdst > 0 };
    return 0;
}
static CDECL int tt__localtime32_s(ms_tm *out, const int32_t *t) { if (!t) return tt__localtime64_s(out, nullptr); int64_t v = *t; return tt__localtime64_s(out, &v); }
static CDECL char *tt__ctime32(const int32_t *t) { if (!t) return fail(EINVAL_), nullptr; int64_t v = *t; CRT(_ctime64, char *(CDECL *)(const int64_t *)); return _ctime64_(&v); }
static CDECL char *tt__strdate(char *b) { time_t s = time(nullptr); struct tm lt; localtime_r(&s, &lt); strftime(b, 9, "%m/%d/%y", &lt); return b; }
static CDECL char *tt__strtime(char *b) { time_t s = time(nullptr); struct tm lt; localtime_r(&s, &lt); strftime(b, 9, "%H:%M:%S", &lt); return b; }
static CDECL int tt__strdate_s(char *b, size_t n) { if (!b || !n) return fail(EINVAL_); if (n < 9) { b[0] = 0; return fail(ERANGE_); } tt__strdate(b); return 0; }
static CDECL int tt__strtime_s(char *b, size_t n) { if (!b || !n) return fail(EINVAL_); if (n < 9) { b[0] = 0; return fail(ERANGE_); } tt__strtime(b); return 0; }

/* ================================================================== numbers and strings */
template <class C> static int int_to_str(uint64_t v, bool neg, C *buf, size_t n, int radix)
{
    if (!buf || !n) return EINVAL_;
    if (radix < 2 || radix > 36) { buf[0] = 0; return EINVAL_; }
    C tmp[72]; int i = 0;
    do { int d = (int)(v % (unsigned)radix); tmp[i++] = (C)(d < 10 ? '0' + d : 'a' + d - 10); v /= (unsigned)radix; } while (v);
    if (neg) tmp[i++] = '-';
    if ((size_t)i + 1 > n) { buf[0] = 0; return ERANGE_; }
    for (int k = 0; k < i; k++) buf[k] = tmp[i - 1 - k];
    buf[i] = 0;
    return 0;
}
static bool signed10(int radix, int64_t v) { return radix == 10 && v < 0; }
static CDECL WCHAR *tt__itow(int v, WCHAR *b, int radix) { int_to_str<WCHAR>(signed10(radix, v) ? (uint64_t)(-(int64_t)v) : (uint32_t)v, signed10(radix, v), b, 34, radix); return b; }
static CDECL int tt__itow_s(int v, WCHAR *b, size_t n, int radix) { int r = int_to_str<WCHAR>(signed10(radix, v) ? (uint64_t)(-(int64_t)v) : (uint32_t)v, signed10(radix, v), b, n, radix); return r ? fail(r) : 0; }
static CDECL WCHAR *tt__ltow(long v, WCHAR *b, int radix) { return tt__itow((int)v, b, radix); }   /* long is 32-bit */
static CDECL int tt__ltow_s(long v, WCHAR *b, size_t n, int radix) { return tt__itow_s((int)v, b, n, radix); }
static CDECL WCHAR *tt__ui64tow(uint64_t v, WCHAR *b, int radix) { int_to_str<WCHAR>(v, false, b, 66, radix); return b; }
static CDECL int tt__ui64tow_s(uint64_t v, WCHAR *b, size_t n, int radix) { int r = int_to_str<WCHAR>(v, false, b, n, radix); return r ? fail(r) : 0; }
static CDECL WCHAR *tt__wcsrev(WCHAR *s)
{
    if (!s) return s;
    size_t n = 0; while (s[n]) n++;
    for (size_t i = 0; i < n / 2; i++) { WCHAR t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; }
    return s;
}
static CDECL WCHAR *tt__wcserror(int e)
{
    static __thread WCHAR buf[128];
    CRT(strerror, const char *(CDECL *)(int));
    tt_utf8_to_utf16(strerror_(e), -1, buf, 128);
    buf[127] = 0;
    return buf;
}
static CDECL void tt__wperror(const WCHAR *msg)
{
    CRT(perror, void (CDECL *)(const char *));
    perror_(msg ? u8(msg).c_str() : nullptr);
}
static CDECL void tt__swab(const char *src, char *dst, int n)
{
    if (!src || !dst || n < 0) { fail(EINVAL_); return; }
    for (int i = 0; i + 1 < n; i += 2) { char a = src[i], b = src[i + 1]; dst[i] = b; dst[i + 1] = a; }
}
/* one WCHAR -> UTF-8 (a high surrogate waits in the state for its partner) */
static CDECL int tt_wcrtomb_s(size_t *ret, char *dst, size_t n, WCHAR wc, uint32_t *state)
{
    static __thread uint32_t own;
    uint32_t *st = state ? state : &own;
    if (ret) *ret = (size_t)-1;
    if (!dst && n) return fail(EINVAL_);
    unsigned cp = wc;
    if (wc >= 0xD800 && wc <= 0xDBFF) { *st = wc; if (ret) *ret = 0; return 0; }
    if (wc >= 0xDC00 && wc <= 0xDFFF) {
        if (!*st) return fail(EILSEQ_);
        cp = 0x10000 + ((*st - 0xD800) << 10) + (wc - 0xDC00);
        *st = 0;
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
/* multibyte (UTF-8) -> wide, with _TRUNCATE support */
static CDECL int tt_mbstowcs_s(size_t *ret, WCHAR *dst, size_t n, const char *src, size_t count)
{
    if (ret) *ret = 0;
    if ((!dst && n) || (dst && !n) || !src) { if (dst && n) dst[0] = 0; return fail(EINVAL_); }
    size_t slen = strnlen(src, count == (size_t)-1 ? (size_t)-1 >> 1 : count);
    int need = tt_utf8_to_utf16(src, (int)slen, nullptr, 0);
    if (need < 0) { if (dst) dst[0] = 0; return fail(EILSEQ_); }
    if (!dst) { if (ret) *ret = (size_t)need + 1; return 0; }
    bool trunc = count == (size_t)-1;
    if ((size_t)need + 1 > n && !trunc) { dst[0] = 0; return fail(ERANGE_); }
    size_t out = (size_t)need + 1 > n ? n - 1 : (size_t)need;
    std::u16string w((size_t)need, u'\0');
    tt_utf8_to_utf16(src, (int)slen, (WCHAR *)w.data(), need);
    memcpy(dst, w.data(), out * 2);
    dst[out] = 0;
    if (ret) *ret = out + 1;
    return out < (size_t)need ? STRUNCATE_ : 0;
}
/* multibyte strings: UTF-8 characters (not a DBCS code page) */
static CDECL size_t tt__mbstrlen(const char *s)
{
    if (!s) return fail(EINVAL_), (size_t)-1;
    size_t n = 0;
    for (size_t i = 0; s[i];) {
        unsigned char c = (unsigned char)s[i];
        int len = c < 0x80 ? 1 : c >= 0xC2 && c <= 0xDF ? 2 : c >= 0xE0 && c <= 0xEF ? 3 : c >= 0xF0 && c <= 0xF4 ? 4 : 0;
        if (!len) return fail(EILSEQ_), (size_t)-1;
        for (int k = 1; k < len; k++) if (((unsigned char)s[i + k] & 0xC0) != 0x80) return fail(EILSEQ_), (size_t)-1;
        i += (size_t)len; n++;
    }
    return n;
}
static CDECL size_t tt__mbslen(const unsigned char *s) { size_t r = tt__mbstrlen((const char *)s); return r == (size_t)-1 ? strlen((const char *)s) : r; }
static CDECL int tt__mbscmp(const unsigned char *a, const unsigned char *b) { if (!a || !b) return fail(EINVAL_), 0x7FFFFFFF; return strcmp((const char *)a, (const char *)b); }
static CDECL int tt__ismbblead(unsigned c) { (void)c; return 0; }
static CDECL int tt_isleadbyte(int c) { (void)c; return 0; }
static CDECL void *tt__lfind(const void *key, const void *base, unsigned *num, unsigned width, int (CDECL *cmp)(const void *, const void *))
{
    if (!key || !num || !cmp || (*num && !base) || !width) return fail(EINVAL_), nullptr;
    for (unsigned i = 0; i < *num; i++) { const char *e = (const char *)base + (size_t)i * width; if (!cmp(key, e)) return (void *)e; }
    return nullptr;
}
static CDECL void *tt__lsearch(const void *key, void *base, unsigned *num, unsigned width, int (CDECL *cmp)(const void *, const void *))
{
    void *r = tt__lfind(key, base, num, width, cmp);
    if (r || !num || !base || !key) return r;
    char *e = (char *)base + (size_t)*num * width;
    memcpy(e, key, width);
    (*num)++;
    return e;
}

/* ================================================================== console keyboard */
static CDECL int tt__kbhit(void)
{
    struct pollfd p = { 0, POLLIN, 0 };
    return poll(&p, 1, 0) > 0 && (p.revents & POLLIN) ? 1 : 0;
}
static CDECL int tt__getch(void)
{
    struct termios old, raw;
    bool tty = !tcgetattr(0, &old);
    if (tty) { raw = old; raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO); raw.c_cc[VMIN] = 1; raw.c_cc[VTIME] = 0; tcsetattr(0, TCSANOW, &raw); }
    unsigned char c = 0;
    ssize_t n = read(0, &c, 1);
    if (tty) tcsetattr(0, TCSANOW, &old);
    if (n != 1) return -1;
    return c == '\n' ? '\r' : c;                                          /* Enter reads as CR, as on Windows */
}

/* ================================================================== exceptions, floating point, data */
/* _XcptFilter: exceptions that map to a signal() handler run it (the handler is reset first, as in the
 * CRT); SIG_IGN continues; without a handler the search goes on; other exceptions go to the
 * unhandled-exception filter */
static CDECL int tt__XcptFilter(DWORD code, void *ptrs)
{
    int sig = code == 0xC0000005 ? 11 : code == 0xC000001D || code == 0xC0000096 ? 4
            : (code >= 0xC000008D && code <= 0xC0000093) || code == 0xC00002B4 || code == 0xC00002B5 ? 8 : 0;
    if (!sig) return k32<LONG (WINAPI *)(void *)>("UnhandledExceptionFilter")(ptrs);
    typedef void (CDECL *handler_t)(int, int);
    CRT(signal, handler_t (CDECL *)(int, handler_t));
    handler_t h = signal_(sig, nullptr);
    if (!h) return 0;                                                    /* SIG_DFL: EXCEPTION_CONTINUE_SEARCH */
    if (h == (handler_t)1) { signal_(sig, h); return -1; }               /* SIG_IGN: EXCEPTION_CONTINUE_EXECUTION */
    int fpe = sig == 8 ? (int)(code - 0xC000008D + 0x82) : 0;            /* _FPE_DENORMAL... */
    h(sig, fpe);
    return -1;
}
static CDECL unsigned tt__control87(unsigned v, unsigned mask) { CRT(_controlfp, unsigned (CDECL *)(unsigned, unsigned)); return _controlfp_(v, mask); }
#ifdef __x86_64__
#define THISCALL
#else
#define THISCALL __attribute__((thiscall))
#endif
/* type_info's destructor frees the undecorated name type_info::name() cached */
static THISCALL void tt_type_info_dtor(void *self)
{
    void **cache = (void **)((char *)self + sizeof(void *));
    if (*cache) { CRT(free, void (CDECL *)(void *)); free_(*cache); *cache = nullptr; }
}
static int adjust_fdiv;                                                 /* no Pentium FDIV bug */

TT_EXPORTS("msvcrt", msvcrt_extra,
    TT_X(_iswalpha_l), TT_X(_iswcntrl_l), TT_X(_iswdigit_l), TT_X(_iswlower_l), TT_X(_iswprint_l), TT_X(_iswpunct_l), TT_X(_iswspace_l),
    TT_X(_iswupper_l), TT_X(_iswxdigit_l), TT_X(_tolower_l), TT_X(_toupper_l), TT_X(_towlower_l), TT_X(_towupper_l), TT_X(_isctype_l),
    TT_X(isctype), TT_X(_strcoll_l), TT_X(_wcscoll_l), TT_X(_strxfrm_l), TT_X(_wcsxfrm_l), TT_X(_strtod_l), TT_X(_wcstold_l),
    TT_X(___lc_handle_func), TT_X(_sopen), TT_X(_wsopen), TT_X(_sopen_s), TT_X(_wsopen_s), TT_X(_creat), TT_X(_telli64), TT_X(_tell),
    TT_X(_eof), TT_X(_wunlink), TT_X(_stat), TT_X(_wstat), TT_X(_stati64), TT_X(_wstati64), TT_X(_fstat32), TT_X(_locking), TT_X(_utime64),
    TT_X(_wutime64), TT_X(_wsplitpath), TT_X(_wsplitpath_s), TT_X(_makepath_s), TT_X(_wmakepath_s), TT_X(_tempnam), TT_X(_wtempnam),
    TT_X(tmpnam), TT_X(tmpnam_s), TT_X(_ftime64), TT_X(_ftime64_s), TT_X(_ftime32), TT_X(_ftime32_s),
    { "_ftime", TT_64 ? (void *)tt__ftime64 : (void *)tt__ftime32 }, TT_X(_difftime64), TT_X(_difftime32),
    { "difftime", TT_64 ? (void *)tt__difftime64 : (void *)tt__difftime32 }, TT_X(_localtime64_s), TT_X(_localtime32_s),
    { "localtime_s", TT_64 ? (void *)tt__localtime64_s : (void *)tt__localtime32_s }, TT_X(_ctime32), TT_X(_strdate), TT_X(_strtime),
    TT_X(_strdate_s), TT_X(_strtime_s), TT_X(_itow), TT_X(_itow_s), TT_X(_ltow), TT_X(_ltow_s), TT_X(_ui64tow), TT_X(_ui64tow_s),
    TT_X(_wcsrev), TT_X(_wcserror), TT_X(_wperror), TT_X(_swab), TT_X(wcrtomb_s), TT_X(mbstowcs_s), TT_X(_mbstrlen), TT_X(_mbslen),
    TT_X(_mbscmp), TT_X(_ismbblead), TT_X(isleadbyte), TT_X(_lfind), TT_X(_lsearch), TT_X(_kbhit), TT_X(_getch), TT_X(_XcptFilter),
    TT_X(_control87), { TT_64 ? "??1type_info@@UEAA@XZ" : "??1type_info@@UAE@XZ", (void *)tt_type_info_dtor },
    { "_adjust_fdiv", (void *)&adjust_fdiv })
