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

/* ================================================================== locale (_l) variants of the classification functions (Unicode, locale-independent) */
#define L1(ret, name, base, T, A) static CDECL ret tt_##name(A a, void *loc) { (void)loc; CRT(base, T); return base##_(a); }
L1(int, _iswalpha_l, iswalpha, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswcntrl_l, iswcntrl, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswdigit_l, iswdigit, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswlower_l, iswlower, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswprint_l, iswprint, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswpunct_l, iswpunct, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswspace_l, iswspace, int (CDECL *)(WCHAR), WCHAR) L1(int, _iswupper_l, iswupper, int (CDECL *)(WCHAR), WCHAR)
L1(int, _iswxdigit_l, iswxdigit, int (CDECL *)(WCHAR), WCHAR) L1(int, _tolower_l, tolower, int (CDECL *)(int), int)
L1(int, _toupper_l, toupper, int (CDECL *)(int), int)
static CDECL int tt__isctype_l(int c, int mask, void *loc) { (void)loc; CRT(_isctype, int (CDECL *)(int, int)); return _isctype_(c, mask); }
static CDECL int tt_isctype(int c, int mask) { CRT(_isctype, int (CDECL *)(int, int)); return _isctype_(c, mask); }
static CDECL double tt__wcstold_l(const WCHAR *s, WCHAR **e, void *loc) { CRT(_wcstod_l, double (CDECL *)(const WCHAR *, WCHAR **, void *)); return _wcstod_l_(s, e, loc); }   /* long double is double */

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
extern "C" int tt_crt_stat_path(const WCHAR *path, ms_stat64 *m, bool ucrt);   /* msvcrt.cpp */
extern "C" int tt_crt_stat_fd(int fd, ms_stat64 *m);
/* one stat in every layout and for every name. msvcrt.dll refuses "dir\" (a trailing slash on anything
 * but a root), the UCRT accepts it. */
template <class T, bool big_size, bool big_time> static int stat_to(const char *p, const WCHAR *w, int fd, T *out, bool ucrt)
{
    if ((!p && !w && fd < 0) || !out) return fail(EINVAL_), -1;
    ms_stat64 s;
    int r;
    if (fd >= 0 || (!p && !w)) r = tt_crt_stat_fd(fd, &s);
    else if (w) r = tt_crt_stat_path(w, &s, ucrt);
    else { WCHAR *t = tt_u2w(p, -1); r = tt_crt_stat_path(t, &s, ucrt); free(t); }
    if (r) return -1;
    if ((!big_size && s.size > 0x7FFFFFFF) || (!big_time && (s.mtime_ > 0x7FFFFFFF || s.atime_ > 0x7FFFFFFF || s.ctime_ > 0x7FFFFFFF)))
        return fail(132 /* EOVERFLOW */), -1;
    memset(out, 0, sizeof *out);
    hdr(out, s);
    out->size = (decltype(out->size))s.size;
    out->atime_ = (decltype(out->atime_))s.atime_; out->mtime_ = (decltype(out->mtime_))s.mtime_; out->ctime_ = (decltype(out->ctime_))s.ctime_;
    return 0;
}
#define STAT_FAMILY(pre, ucrt)                                                                                                       \
    static CDECL int pre##_stat32(const char *p, ms_stat32 *o) { return stat_to<ms_stat32, false, false>(p, nullptr, -1, o, ucrt); }       \
    static CDECL int pre##_wstat32(const WCHAR *p, ms_stat32 *o) { return stat_to<ms_stat32, false, false>(nullptr, p, -1, o, ucrt); }    \
    static CDECL int pre##_stat32i64(const char *p, ms_stat32i64 *o) { return stat_to<ms_stat32i64, true, false>(p, nullptr, -1, o, ucrt); } \
    static CDECL int pre##_wstat32i64(const WCHAR *p, ms_stat32i64 *o) { return stat_to<ms_stat32i64, true, false>(nullptr, p, -1, o, ucrt); } \
    static CDECL int pre##_stat64i32(const char *p, ms_stat64i32 *o) { return stat_to<ms_stat64i32, false, true>(p, nullptr, -1, o, ucrt); } \
    static CDECL int pre##_wstat64i32(const WCHAR *p, ms_stat64i32 *o) { return stat_to<ms_stat64i32, false, true>(nullptr, p, -1, o, ucrt); } \
    static CDECL int pre##_stat64(const char *p, ms_stat64 *o) { return stat_to<ms_stat64, true, true>(p, nullptr, -1, o, ucrt); }         \
    static CDECL int pre##_wstat64(const WCHAR *p, ms_stat64 *o) { return stat_to<ms_stat64, true, true>(nullptr, p, -1, o, ucrt); }
STAT_FAMILY(tt_, false)
STAT_FAMILY(ucrt_, true)
static CDECL int tt__fstat32(int fd, ms_stat32 *o) { if (fd < 0) return fail(EBADF_), -1; return stat_to<ms_stat32, false, false>(nullptr, nullptr, fd, o, false); }
/* msvcrt.dll's _fstat: struct _stat64i32 on x64, struct _stat32 on x86 (bug: x86 got the x64 layout) */
static CDECL int tt__fstat(int fd, void *o)
{
    if (fd < 0) return fail(EBADF_), -1;
    if (TT_64) return stat_to<ms_stat64i32, false, true>(nullptr, nullptr, fd, (ms_stat64i32 *)o, false);
    return stat_to<ms_stat32, false, false>(nullptr, nullptr, fd, (ms_stat32 *)o, false);
}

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
struct utimbuf32_ { int32_t actime, modtime; };
static CDECL int tt__utime32(const char *p, const utimbuf32_ *t) { utimbuf64_ b; if (t) { b.actime = t->actime; b.modtime = t->modtime; } return tt__utime64(p, t ? &b : nullptr); }
static CDECL int tt__wutime32(const WCHAR *p, const utimbuf32_ *t) { if (!p) return fail(EINVAL_), -1; return tt__utime32(u8(p).c_str(), t); }
static CDECL int tt__futime64(int fd, const utimbuf64_ *t)
{
    struct timespec ts[2];
    if (t) { ts[0] = { (time_t)t->actime, 0 }; ts[1] = { (time_t)t->modtime, 0 }; }
    if (fd < 0 || futimens(fd, t ? ts : nullptr)) return fail(errno == EBADF || fd < 0 ? EBADF_ : EINVAL_), -1;
    return 0;
}
static CDECL int tt__futime32(int fd, const utimbuf32_ *t) { utimbuf64_ b; if (t) { b.actime = t->actime; b.modtime = t->modtime; } return tt__futime64(fd, t ? &b : nullptr); }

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
/* _makepath_s writes the parts in place, as far as they fit, then empties the buffer when one does not:
 * a part may be the buffer itself (the parts move, nothing is staged), and what a too-small buffer
 * holds afterwards is what Windows leaves there */
template <class C> static size_t slen(const C *s) { size_t n = 0; while (s[n]) n++; return n; }
template <class C> static int make_path_s(C *buf, size_t n, const C *drive, const C *dir, const C *fname, const C *ext)
{
    if (!buf || !n) return EINVAL_;
    C *p = buf;
    size_t left = n;
    auto part = [&](const C *s, size_t len) {   /* false: it did not fit (as much as fits was copied) */
        if (left < 2) return false;
        size_t c = len < left - 1 ? len : left - 1;
        memmove(p, s, c * sizeof(C));
        if (left <= len) return false;
        p += len; left -= len;
        return true;
    };
    bool ok = true;
    if (drive && drive[0]) {
        if (left <= 2) ok = false;
        else { p[0] = drive[0]; p[1] = ':'; p += 2; left -= 2; }
    }
    if (ok && dir && dir[0]) {
        size_t len = slen(dir);
        bool sep = dir[len - 1] != '/' && dir[len - 1] != '\\';
        ok = part(dir, len);
        if (ok && sep) { if (left < 2) ok = false; else { *p++ = '\\'; left--; } }
    }
    if (ok && fname && fname[0]) ok = part(fname, slen(fname));
    if (ok && ext && ext[0]) {
        if (left < 2) ok = false;
        else {
            if (ext[0] != '.') { *p++ = '.'; left--; }
            ok = part(ext, slen(ext));
        }
    }
    if (!ok) { buf[0] = 0; return ERANGE_; }
    *p = 0;
    return 0;
}
static CDECL int tt__makepath_s(char *b, size_t n, const char *d, const char *dir, const char *f, const char *e) { int r = make_path_s(b, n, d, dir, f, e); return r ? fail(r) : 0; }
static CDECL int tt__wmakepath_s(WCHAR *b, size_t n, const WCHAR *d, const WCHAR *dir, const WCHAR *f, const WCHAR *e) { int r = make_path_s(b, n, d, dir, f, e); return r ? fail(r) : 0; }
/* _makepath: no size, the caller's buffer is large enough; the parts may overlap it */
template <class C> static void make_path_any(C *buf, const C *drive, const C *dir, const C *fname, const C *ext)
{
    if (!buf) return;
    C *p = buf;
    if (drive && drive[0]) { C d = drive[0]; *p++ = d; *p++ = ':'; }
    if (dir && dir[0]) { size_t len = slen(dir); memmove(p, dir, len * sizeof(C)); p += len; if (p[-1] != '/' && p[-1] != '\\') *p++ = '\\'; }
    if (fname && fname[0]) { size_t len = slen(fname); memmove(p, fname, len * sizeof(C)); p += len; }
    if (ext && ext[0]) { if (ext[0] != '.') *p++ = '.'; size_t len = slen(ext); memmove(p, ext, (len + 1) * sizeof(C)); }
    else *p = 0;
}
static CDECL void tt__makepath(char *b, const char *d, const char *dir, const char *f, const char *e) { make_path_any(b, d, dir, f, e); }
static CDECL void tt__wmakepath(WCHAR *b, const WCHAR *d, const WCHAR *dir, const WCHAR *f, const WCHAR *e) { make_path_any(b, d, dir, f, e); }

/* _searchenv: the file in the current directory (as a full path), else in the directories the
 * environment variable lists (';'-separated, double quotes removed); "" and ENOENT when it is nowhere */
static int search_env(const WCHAR *file, const WCHAR *var, WCHAR *buf, size_t n)
{
    if (!file || !buf || !n) return fail(EINVAL_);
    buf[0] = 0;
    auto attrs = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW");
    auto full = k32<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("GetFullPathNameW");
    if (attrs(file) != 0xFFFFFFFF) {
        WCHAR tmp[260];
        DWORD r = full(file, 260, tmp, nullptr);
        if (!r || r >= 260) return fail(ERANGE_);
        if (r + 1 > n) return fail(ERANGE_);
        memcpy(buf, tmp, (r + 1) * sizeof(WCHAR));
        return 0;
    }
    CRT(_wgetenv, WCHAR *(CDECL *)(const WCHAR *));
    const WCHAR *v = var ? _wgetenv_(var) : nullptr;
    if (!v) return fail(2 /* ENOENT */);
    size_t flen = slen(file);
    for (const WCHAR *s = v; *s; ) {
        WCHAR path[260]; size_t len = 0;
        while (*s && *s != ';' && len < 260) {
            if (*s == '"') { s++; while (*s && *s != '"' && len < 260) path[len++] = *s++; if (*s == '"') s++; continue; }
            path[len++] = *s++;
        }
        while (*s && *s != ';') s++;
        if (*s == ';') s++;
        if (!len || len >= 260) continue;
        if (path[len - 1] != '\\' && path[len - 1] != '/') path[len++] = '\\';
        if (len + flen >= 260) continue;
        memcpy(path + len, file, (flen + 1) * sizeof(WCHAR));
        if (attrs(path) == 0xFFFFFFFF) continue;
        if (len + flen + 1 > n) return fail(ERANGE_);
        memcpy(buf, path, (len + flen + 1) * sizeof(WCHAR));
        return 0;
    }
    return fail(2 /* ENOENT */);
}
static CDECL int tt__wsearchenv_s(const WCHAR *file, const WCHAR *var, WCHAR *buf, size_t n) { return search_env(file, var, buf, n); }
static CDECL void tt__wsearchenv(const WCHAR *file, const WCHAR *var, WCHAR *buf) { search_env(file, var, buf, 260); }
static CDECL int tt__searchenv_s(const char *file, const char *var, char *buf, size_t n)
{
    if (!file || !buf || !n) return fail(EINVAL_);
    WCHAR *wf = tt_u2w(file, -1), *wv = var ? tt_u2w(var, -1) : nullptr, wb[260];
    int r = search_env(wf, wv, wb, 260);
    free(wf); free(wv);
    buf[0] = 0;
    if (r) return r;
    std::string s = u8(wb);
    if (s.size() + 1 > n) return fail(ERANGE_);
    memcpy(buf, s.c_str(), s.size() + 1);
    return 0;
}
static CDECL void tt__searchenv(const char *file, const char *var, char *buf) { tt__searchenv_s(file, var, buf, 260); }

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
static CDECL char *tt__strdate(char *b) { time_t s = time(nullptr); struct tm lt; localtime_r(&s, &lt); strftime(b, 9, "%m/%d/%y", &lt); return b; }
static CDECL char *tt__strtime(char *b) { time_t s = time(nullptr); struct tm lt; localtime_r(&s, &lt); strftime(b, 9, "%H:%M:%S", &lt); return b; }
static CDECL int tt__strdate_s(char *b, size_t n) { if (!b || !n) return fail(EINVAL_); if (n < 9) { b[0] = 0; return fail(ERANGE_); } tt__strdate(b); return 0; }
static CDECL int tt__strtime_s(char *b, size_t n) { if (!b || !n) return fail(EINVAL_); if (n < 9) { b[0] = 0; return fail(ERANGE_); } tt__strtime(b); return 0; }
static CDECL WCHAR *tt__wstrdate(WCHAR *b) { char a[9]; tt__strdate(a); for (int i = 0; i < 9; i++) b[i] = (unsigned char)a[i]; return b; }
static CDECL WCHAR *tt__wstrtime(WCHAR *b) { char a[9]; tt__strtime(a); for (int i = 0; i < 9; i++) b[i] = (unsigned char)a[i]; return b; }
static CDECL int tt__wstrdate_s(WCHAR *b, size_t n) { if (!b || !n) return fail(EINVAL_); if (n < 9) { b[0] = 0; return fail(ERANGE_); } tt__wstrdate(b); return 0; }
static CDECL int tt__wstrtime_s(WCHAR *b, size_t n) { if (!b || !n) return fail(EINVAL_); if (n < 9) { b[0] = 0; return fail(ERANGE_); } tt__wstrtime(b); return 0; }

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
/* the multibyte code page of the _mbs* functions: 0 (_MB_CP_SBCS) until _setmbcp; the special values
 * pick the ANSI (-3), OEM (-2) or LC_CTYPE (-4) page. Titania's _mbs* functions work on UTF-8 and
 * ASCII whatever the page; programs read it back. */
static int mb_codepage;
static CDECL int tt__getmbcp(void) { return __atomic_load_n(&mb_codepage, __ATOMIC_RELAXED); }
static CDECL int tt__setmbcp(int cp)
{
    auto acp = k32<UINT (WINAPI *)(void)>("GetACP");
    switch (cp) {
    case -3: case -4: cp = (int)acp(); break;                                     /* _MB_CP_ANSI, _MB_CP_LOCALE */
    case -2: cp = (int)k32<UINT (WINAPI *)(void)>("GetOEMCP")(); break;           /* _MB_CP_OEM */
    case 0: break;
    default:
        if (!k32<BOOL (WINAPI *)(UINT)>("IsValidCodePage")((UINT)cp)) return fail(EINVAL_), -1;
    }
    __atomic_store_n(&mb_codepage, cp, __ATOMIC_RELAXED);
    return 0;
}
/* the CRT heap is the process heap (malloc, HeapAlloc and LocalAlloc memory mix) */
static CDECL intptr_t tt__get_heap_handle(void) { return (intptr_t)k32<HANDLE (WINAPI *)(void)>("GetProcessHeap")(); }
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
    TT_X(_iswupper_l), TT_X(_iswxdigit_l), TT_X(_tolower_l), TT_X(_toupper_l), TT_X(_isctype_l),
    TT_X(isctype), TT_X(_wcstold_l),
    TT_X(_sopen), TT_X(_wsopen), TT_X(_sopen_s), TT_X(_wsopen_s), TT_X(_creat), TT_X(_telli64), TT_X(_tell),
    TT_X(_eof), TT_X(_wunlink), TT_X(_stat32), TT_X(_wstat32), TT_X(_stat32i64), TT_X(_wstat32i64), TT_X(_stat64i32), TT_X(_wstat64i32),
    /* msvcrt.dll's names: x64 _stat = _stat64i32, _stati64 = _stat64; x86 _stat = _stat32, _stati64 = _stat32i64 */
    { "_stat", TT_64 ? (void *)tt__stat64i32 : (void *)tt__stat32 }, { "_wstat", TT_64 ? (void *)tt__wstat64i32 : (void *)tt__wstat32 },
    { "_stati64", TT_64 ? (void *)tt__stat64 : (void *)tt__stat32i64 }, { "_wstati64", TT_64 ? (void *)tt__wstat64 : (void *)tt__wstat32i64 },
    TT_X(_fstat32), TT_X(_fstat), TT_X(_locking), TT_X(_utime64), TT_X(_utime32), TT_X(_wutime32), TT_X(_futime64), TT_X(_futime32),
    { "_utime", TT_64 ? (void *)tt__utime64 : (void *)tt__utime32 }, { "_wutime", TT_64 ? (void *)tt__wutime64 : (void *)tt__wutime32 },
    { "_futime", TT_64 ? (void *)tt__futime64 : (void *)tt__futime32 },
    TT_X(_wutime64), TT_X(_wsplitpath), TT_X(_wsplitpath_s), TT_X(_makepath_s), TT_X(_wmakepath_s), TT_X(_makepath), TT_X(_wmakepath), TT_X(_searchenv), TT_X(_searchenv_s),
    TT_X(_wsearchenv), TT_X(_wsearchenv_s), TT_X(_getmbcp), TT_X(_setmbcp), TT_X(_get_heap_handle), TT_X(_tempnam), TT_X(_wtempnam),
    TT_X(tmpnam), TT_X(tmpnam_s), TT_X(_ftime64), TT_X(_ftime64_s), TT_X(_ftime32), TT_X(_ftime32_s),
    { "_ftime", TT_64 ? (void *)tt__ftime64 : (void *)tt__ftime32 }, TT_X(_difftime64), TT_X(_difftime32),
    { "difftime", TT_64 ? (void *)tt__difftime64 : (void *)tt__difftime32 }, TT_X(_localtime64_s), TT_X(_localtime32_s),
    { "localtime_s", TT_64 ? (void *)tt__localtime64_s : (void *)tt__localtime32_s }, TT_X(_strdate), TT_X(_strtime),
    TT_X(_strdate_s), TT_X(_strtime_s), TT_X(_wstrdate), TT_X(_wstrtime), TT_X(_wstrdate_s), TT_X(_wstrtime_s), TT_X(_itow), TT_X(_itow_s), TT_X(_ltow), TT_X(_ltow_s), TT_X(_ui64tow), TT_X(_ui64tow_s),
    TT_X(_wcsrev), TT_X(_wcserror), TT_X(_wperror), TT_X(_swab), TT_X(wcrtomb_s), TT_X(mbstowcs_s), TT_X(_mbstrlen), TT_X(_mbslen),
    TT_X(_mbscmp), TT_X(_ismbblead), TT_X(isleadbyte), TT_X(_lfind), TT_X(_lsearch), TT_X(_XcptFilter),
    TT_X(_control87), { TT_64 ? "??1type_info@@UEAA@XZ" : "??1type_info@@UAE@XZ", (void *)tt_type_info_dtor },
    { "_adjust_fdiv", (void *)&adjust_fdiv })
/* the UCRT's stat functions: a trailing slash on a directory is fine there */
TT_EXPORTS("ucrtbase", ucrt_stat,
    { "_stat32", (void *)ucrt__stat32 }, { "_wstat32", (void *)ucrt__wstat32 }, { "_stat32i64", (void *)ucrt__stat32i64 },
    { "_wstat32i64", (void *)ucrt__wstat32i64 }, { "_stat64i32", (void *)ucrt__stat64i32 }, { "_wstat64i32", (void *)ucrt__wstat64i32 },
    { "_stat64", (void *)ucrt__stat64 }, { "_wstat64", (void *)ucrt__wstat64 })
