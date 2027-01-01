/* msvcrt_file.cpp: files: stdio and the descriptors (the rest is in msvcrt_io.cpp) (split from msvcrt.cpp) */
#include "crt_refuse.h"
#include "msvcrt_internal.h"
#include "util/ascii.h"
#include "util/dos_device.h"
#include "util/file_stamp.h"
#include "util/file_times.h"
#include "util/filetime.h"
#include "util/unwind_lock.h"
#include <sys/xattr.h>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ files (stdio and the descriptors: msvcrt_io.cpp) */

/* remove, rename, _mkdir, _rmdir: kernel32's calls with the CRT's error mapping (_doserrno = the Win32 error, errno
 * = _dosmaperr of it), as the CRT does. So rename never replaces an existing file or directory (MoveFileEx without
 * MOVEFILE_REPLACE_EXISTING: EEXIST, both kept; bug, audit 6.1: a host rename() replaced it), _rmdir of a directory
 * symlink removes the link (RemoveDirectory's reparse rule; audit 6.3: host rmdir() failed with ENOTDIR), a
 * non-empty directory is ENOTEMPTY 41 (audit 6.2: Linux's 39), and remove/_unlink are DeleteFile's: a directory or a
 * read-only file is EACCES, an open that does not share delete EACCES (ERROR_SHARING_VIOLATION; review 221 L7: a
 * host unlink() ignored it and left _doserrno alone). */
#define CRT_K32(name, ret, args) static ret (WINAPI *name##_k())args { static void *slot; return (ret (WINAPI *)args)tt_cached_builtin(&slot, "kernel32", #name); }
CRT_K32(MoveFileExW, BOOL, (const WCHAR *, const WCHAR *, DWORD))
CRT_K32(CreateDirectoryW, BOOL, (const WCHAR *, void *))
CRT_K32(RemoveDirectoryW, BOOL, (const WCHAR *))
CRT_K32(DeleteFileW, BOOL, (const WCHAR *))
CRT_K32(GetFileAttributesW, DWORD, (const WCHAR *))
constexpr DWORD NO_ATTRS = 0xFFFFFFFF, ATTR_DIRECTORY = 0x10;   /* INVALID_FILE_ATTRIBUTES, FILE_ATTRIBUTE_DIRECTORY */
/* a NULL path: the invalid-parameter handler, then EINVAL, as the CRT's _VALIDATE_RETURN (with no handler set Titania
 * goes on instead of ending the process where Windows was not asked). _access's mode bits beyond 2|4: ucrtbase.dll refuses
 * them, msvcrt.dll takes them (Win11 26100, sweep324 p3._access m9). */
template <crt_dll D = CRT_SHARED> static int crt_null() { crt_refuse<D>(); return -1; }
/* a NULL name for these is one that does not exist, without the handler (Win11 26100, sweep324 p3._mkdir NULL, _rmdir, _unlink, rename; sweep368 *.remove(NULL)) */
static int crt_no_name() { errno = ENOENT; return -1; }
static int crt_win32(BOOL ok) { return ok ? 0 : crt_dosmaperr(tt_get_last_error()); }
/* MOVEFILE_COPY_ALLOWED: a file on another drive (file system) is copied and deleted, as the UCRT asks for; a
 * directory there is EXDEV (MoveFileEx: ERROR_NOT_SAME_DEVICE). msvcrt.dll's rename is MoveFile, which refuses a file
 * across volumes as well (EXDEV); both CRTs share this one, the more permissive (known divergence, harmless). */
static CDECL int tt__wrename(const WCHAR *a, const WCHAR *b)
{
    if (!a) return crt_no_name();
    if (!b) return crt_null();   /* no recording */
    return crt_win32(MoveFileExW_k()(a, b, 2 /* MOVEFILE_COPY_ALLOWED */));
}
static CDECL int tt__wmkdir(const WCHAR *p) { if (!p) return crt_no_name(); return crt_win32(CreateDirectoryW_k()(p, nullptr)); }
static CDECL int tt__wrmdir(const WCHAR *p) { if (!p) return crt_no_name(); return crt_win32(RemoveDirectoryW_k()(p)); }
static CDECL int tt__wunlink(const WCHAR *p) { if (!p) return crt_no_name(); return crt_win32(DeleteFileW_k()(p)); }
static CDECL int tt__wremove(const WCHAR *p) { if (!p) return crt_null(); return crt_win32(DeleteFileW_k()(p)); }
template <bool U = false> static CDECL int tt_remove(const char *p)
{
    if (!p) return crt_no_name();
    WCHAR *w = crt_path_to_w(p, U);
    if (!w) { errno = ENOMEM; return -1; }
    int r = tt__wremove(w);
    free(w);
    return r;
}
template <bool U = false> static CDECL int tt__unlink(const char *p) { return tt_remove<U>(p); }
/* _access: existence, and for mode 2 (write) a file without the read-only attribute (GetFileAttributes' view) in one
 * stat: _access sits in asset-probe loops (review 221 M1: through GetFileAttributesW it cost two more conversions, a
 * user.DOSATTRIB read on every hit and a parent stat on every miss). A missing name is ERROR_FILE_NOT_FOUND, also when
 * its directory is missing (Windows: ERROR_PATH_NOT_FOUND, the same ENOENT); a non-directory parent is
 * ERROR_PATH_NOT_FOUND. The read-only attribute: no write bit, or READONLY in user.DOSATTRIB (read only for mode 2 on a
 * writable file). A directory only has to exist: the UCRT's rule; VC6-era msvcrt.dll failed mode 2 on a directory with
 * the READONLY attribute, which on Windows only marks a customised folder (deliberately not copied). A symlink is
 * followed (a dangling one is missing). A device ("NUL"): msvcrt.dll says it exists, the UCRT gives the error of
 * GetFileAttributesEx (Windows 11 26100, run18 sweep222 crt). */
extern bool tt_dev_is_no_xattr(dev_t dev);
extern void tt_dev_mark_no_xattr(dev_t dev);
static int u8_access(const char *p, int m, bool ucrt)
{
    if (!p) return crt_dosmaperr(ERROR_NOT_ENOUGH_MEMORY);
    int saved = errno;
    char dev[8];
    if (int k = tt_path_device(p, dev)) return ucrt || k == TT_PATH_DEVICE_NODIR ? crt_dosmaperr(tt_device_error(p, TT_DEV_QUERY)) : 0;
    size_t plen = strlen(p);
    while (plen && p[plen - 1] == ' ') plen--;
    bool has_trail = plen >= 2 && p[plen - 2] != ':' && (p[plen - 1] == '\\' || p[plen - 1] == '/');
    char *u = tt_win_to_unix(p);
    struct stat st;
    if (!u || stat(u, &st)) {
        int e = u ? errno : ENOENT;
        free(u);
        return crt_dosmaperr(e == ENOENT ? ERROR_FILE_NOT_FOUND : e == ENOTDIR ? ERROR_PATH_NOT_FOUND : tt_errno_to_win(e));
    }
    if (has_trail && !S_ISDIR(st.st_mode)) {
        free(u);
        return crt_dosmaperr(ERROR_PATH_NOT_FOUND);
    }
    bool ro = false;
    if ((m & 2) && !S_ISDIR(st.st_mode)) {
        ro = !(st.st_mode & S_IWUSR);
        if (!ro && !tt_dev_is_no_xattr(st.st_dev)) {
            char v[32];
            ssize_t n = getxattr(u, "user.DOSATTRIB", v, sizeof v - 1);
            if (n > 0) {
                v[n] = 0;
                ro = strtoul(v, nullptr, 0) & 1 /* FILE_ATTRIBUTE_READONLY */;
            } else if (n < 0 && S_ISREG(st.st_mode) && (errno == ENOTSUP || errno == EOPNOTSUPP)) {
                tt_dev_mark_no_xattr(st.st_dev);
            }
        }
    }
    free(u);
    if (ro) return crt_dosmaperr(ERROR_ACCESS_DENIED);
    errno = saved;   /* getxattr ENODATA must not leak into CRT errno on success */
    return 0;
}
/* the modes Windows was asked about: ucrtbase.dll refuses 8, 9 and -1 (_waccess, _access_s, _waccess_s: 9), msvcrt.dll takes 8 and 9
 * and refuses -1 (sweep324 p3._access m9, sweep368 *._access(folder,8)) */
/* the bits Windows was asked about: ucrtbase.dll refuses them, msvcrt.dll takes them (sweep396 misc.*, sweep324 p3._access m9) */
static constexpr bool access_bits(int m, bool narrow) { return m == 1 || m == 8 || m == 9 || (narrow && (m == 3 || m == 5 || m == 7)); }
template <bool ucrt> constexpr crt_dll ENDS = ucrt ? CRT_UCRT : CRT_MSVCRT;
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__waccess(const WCHAR *p, int m) { if (!p || (D == CRT_UCRT && access_bits(m, false))) return crt_null<D>(); char *a = tt_w2u(p, -1); if (!a) return crt_dosmaperr(ERROR_NOT_ENOUGH_MEMORY); int r = u8_access(a, m, ucrt); free(a); return r; }
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__access(const char *p, int m)
{
    if (!p || (D == CRT_UCRT && access_bits(m, true)) || (D != CRT_SHARED && m == -1)) return crt_null<D>();
    if (crt_ctype_cp(nullptr, ucrt) == 65001) return u8_access(p, m, ucrt);
    tt::AU a(p);
    return a.c_str() ? u8_access(a.c_str(), m, ucrt) : crt_dosmaperr(ERROR_NOT_ENOUGH_MEMORY);
}
template <crt_dll D> static bool access_s_bad(const void *p, int m)   /* a mode without a recording: the handler, never the end */
{
    if (p && (!(m & ~6) || (D == CRT_MSVCRT && access_bits(m, false)))) return false;
    if (!p || (D == CRT_UCRT && access_bits(m, false))) crt_refuse<D>(); else crt_null();
    return true;
}
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__access_s(const char *p, int m) { return access_s_bad<D>(p, m) || tt__access<ucrt, D>(p, m) ? errno : 0; }
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__waccess_s(const WCHAR *p, int m) { return access_s_bad<D>(p, m) || tt__waccess<ucrt, D>(p, m) ? errno : 0; }
template <crt_dll D> static CDECL int tt__chdrive(int drive)
{
    if (drive < 1 || drive > 26) { crt_refuse<D>(EACCES); return -1; }
    WCHAR buf[4] = { (WCHAR)('A' + drive - 1), ':', '\\', 0 };
    typedef BOOL (WINAPI *scd_t)(const WCHAR *);
    auto scd = (scd_t)TT_CACHED_BUILTIN("kernel32", "SetCurrentDirectoryW");
    if (!scd || !scd(buf)) return crt_dosmaperr(tt_get_last_error());   /* no such drive: 2 (sweep396 misc.*._chdrive(26)) */
    return 0;
}
template <crt_dll D> static CDECL char *tt__getdcwd(int drive, char *buf, int size)
{
    if (drive < 0 || drive > 26) { if (D != CRT_SHARED) crt_invalid<D>(); crt_refuse<D>(EACCES); return NULL; }   /* the handler is called twice (sweep324 p3._getdcwd 99) */
    if (!buf && size < 0 && D != CRT_MSVCRT) { crt_refuse<D>(); return NULL; }   /* (sweep396 misc.*: msvcrt.dll gives the folder) */
    if (buf && size <= 0) { crt_refuse<D>(D == CRT_MSVCRT ? ERANGE : EINVAL); return NULL; }
    typedef WCHAR *(CDECL *wgetdcwd_t)(int, WCHAR *, int);
    auto wg = (wgetdcwd_t)TT_CACHED_BUILTIN("msvcrt", "_wgetdcwd");
    WCHAR *w = wg ? wg(drive, NULL, 0) : NULL;
    if (!w) { if (D == CRT_UCRT && errno == EACCES) crt_refuse<D>(EACCES); return NULL; }   /* no such drive (sweep368 *._getdcwd(17,b,300)) */
    int need = crt_w_to_path(w, NULL, 0, D != CRT_MSVCRT);
    if (need <= 0) { tt_heap_free(w); errno = ENOENT; return NULL; }
    if (!buf) {
        int cap = size > need ? size : need;
        buf = (char *)tt_heap_alloc((size_t)cap, false);
        if (!buf) { tt_heap_free(w); errno = ENOMEM; return NULL; }
        size = cap;
    } else if (size < need) {
        tt_heap_free(w);
        errno = ERANGE;
        return NULL;
    }
    crt_w_to_path(w, buf, size, D != CRT_MSVCRT);
    tt_heap_free(w);
    return buf;
}
struct ms_diskfree_t { unsigned total_clusters, avail_clusters, sectors_per_cluster, bytes_per_sector; };
static CDECL unsigned tt__getdiskfree(unsigned disk, ms_diskfree_t *d)
{
    if (!d || disk > 26) { tt_crt_invalid_parameter(); errno = EINVAL; return 87 /* ERROR_INVALID_PARAMETER */; }
    WCHAR root[4] = { (WCHAR)('@' + disk), ':', '\\', 0 };
    DWORD spc = 0, bps = 0, free_c = 0, total_c = 0;
    typedef BOOL (WINAPI *gdfs_t)(const WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *gle_t)(void);
    auto gdfs = (gdfs_t)TT_CACHED_BUILTIN("kernel32", "GetDiskFreeSpaceW");
    auto gle = (gle_t)TT_CACHED_BUILTIN("kernel32", "GetLastError");
    if (gdfs && gdfs(disk ? root : NULL, &spc, &bps, &free_c, &total_c)) {
        d->sectors_per_cluster = spc;
        d->bytes_per_sector = bps;
        d->avail_clusters = free_c;
        d->total_clusters = total_c;
        return 0;
    }
    DWORD err = gle ? gle() : 15 /* ERROR_INVALID_DRIVE */;
    crt_dosmaperr(err);
    return err;
}
/* the narrow forms: paths in the active CRT code page (ACP or UTF-8) */
template <bool U = false, class F> static int crt_acp1(const char *p, F f)
{
    if (!p) return crt_no_name();
    WCHAR *w = crt_path_to_w(p, U);
    if (!w) { errno = ENOMEM; return -1; }
    int r = f(w);
    free(w);
    return r;
}
template <bool U = false> static CDECL int tt__rmdir(const char *p) { return crt_acp1<U>(p, [](const WCHAR *w) { return tt__wrmdir(w); }); }
/* As the Windows CRT: after the change, a drive-letter directory is also recorded in the "=X:" variable, which
 * RtlGetFullPathName_U reads for "X:foo" once another drive is current (SetCurrentDirectory itself does not set it,
 * on Windows neither). (Review 100 F10: nothing set them, "D:foo" after leaving D: resolved to D:'s root.) */
CDECL int tt_crt::u8_chdir(const char *p)
{
    /* through SetCurrentDirectoryW: a 32-bit process keeps the Windows name (C:\windows\system32, not the SysWOW64
     * that redirection makes of it). (Bug: a host chdir, so _getcwd and "=C:" named SysWOW64 there.) */
    typedef BOOL (WINAPI *scd_t)(const WCHAR *);
    auto scd = (scd_t)TT_CACHED_BUILTIN("kernel32", "SetCurrentDirectoryW");
    if (!p) { crt_einval(); return -1; }
    WCHAR *w = tt_u2w(p, -1);
    if (!w) { errno = ENOMEM; return -1; }
    int r = scd && scd(w) ? 0 : -1;
    free(w);
    if (r) errno = tt_get_last_error() == ERROR_ACCESS_DENIED ? EACCES : ENOENT;   /* (_dosmaperr) */
    if (r == 0) {
        char *w = tt_cwd_get();
        if (w && ((w[0] | 0x20) >= 'a' && (w[0] | 0x20) <= 'z') && w[1] == ':') {
            char var[4] = { '=', (char)(w[0] & ~0x20), ':', 0 };
            tt_env_set(var, w);
        }
        free(w);
    }
    return r;
}
/* the Win32 current directory (GetCurrentDirectory's): a 32-bit process sees C:\windows\system32, not the SysWOW64
 * redirection made of it (review 100 R5: a host getcwd, while "=C:" and GetCurrentDirectory said system32) */
CDECL char *tt_crt::u8_getcwd(char *b, int n) { char *w = tt_cwd_get(); if (!w) return NULL; if (!b) return w; snprintf(b, n, "%s", w); free(w); return b; }
/* the narrow functions: paths in the ANSI code page (the u8_ forms take UTF-8, for the wide ones) */
template <crt_dll D> static CDECL int tt_rename(const char *a, const char *b)
{
    if (!a || (!b && D == CRT_UCRT)) return crt_no_name();   /* (sweep368 none.ucrtbase.rename(ab,NULL)) */
    if (!b) return crt_null();   /* msvcrt.dll reads through it (EXC C0000005): that Titania does not copy */
    WCHAR *x = crt_path_to_w(a, D != CRT_MSVCRT), *y = x ? crt_path_to_w(b, D != CRT_MSVCRT) : NULL;
    if (!x || !y) { free(x); free(y); errno = ENOMEM; return -1; }
    int r = tt__wrename(x, y); free(x); free(y); return r;
}
template <bool U = false> static CDECL int tt__mkdir(const char *p) { return crt_acp1<U>(p, [](const WCHAR *w) { return tt__wmkdir(w); }); }
/* the "_o_" wide names: no recording of NULL, so the handler as before */
#define PATH_O(name) static CDECL int o_##name(const WCHAR *p) { return p ? tt_##name(p) : crt_null(); }
PATH_O(_wmkdir) PATH_O(_wrmdir) PATH_O(_wunlink)
static CDECL int o__wrename(const WCHAR *a, const WCHAR *b) { return a && b ? tt__wrename(a, b) : crt_null(); }
template <crt_dll D> static CDECL int tt__chdir(const char *p)
{
    if (!p && D != CRT_SHARED) return crt_null<D>();
    if (!p || crt_ctype_cp(nullptr, D != CRT_MSVCRT) == 65001) return u8_chdir(p);
    tt::AU u(p);
    if (!u.c_str()) { errno = ENOMEM; return -1; }
    return u8_chdir(u);
}
template <crt_dll D> static CDECL char *tt__getcwd(char *b, int n)
{
    if (b ? n <= 0 : D != CRT_MSVCRT && n < 0) { crt_refuse<D>(D == CRT_MSVCRT ? ERANGE : EINVAL); return NULL; }
    char *u = u8_getcwd(NULL, 0);
    if (!u) return NULL;
    char *a = crt_ctype_cp(nullptr, D != CRT_MSVCRT) == 65001 ? u : tt_u2a(u, -1, tt_acp);
    if (a != u) free(u);
    if (!a) { errno = ENOMEM; return NULL; }
    size_t need = strlen(a) + 1;
    if (!b) {
        size_t cap = n > 0 && (size_t)n > need ? (size_t)n : need;
        char *r = (char *)tt_heap_alloc(cap, false);
        if (!r) { free(a); errno = ENOMEM; return NULL; }
        memcpy(r, a, need);
        free(a);
        return r;
    }
    if ((size_t)n < need) { free(a); if (D == CRT_UCRT) b[0] = 0; errno = ERANGE; return NULL; }
    memcpy(b, a, need); free(a);
    return b;
}
/* _chmod: only _S_IWRITE matters on Windows (the read-only attribute) */
static CDECL int u8_chmod(const char *path, int mode)
{
    char *u = tt_win_to_unix(path);
    struct stat st;
    if (!u || stat(u, &st)) { free(u); errno = ENOENT; return -1; }
    mode_t m = st.st_mode & 07777;
    m = (mode & 0x80 /* _S_IWRITE */) ? (m | S_IWUSR) : (m & ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH));
    int r = chmod(u, m);
    extern void tt_readonly_attr(const char *u, bool ro);   /* file_path.cpp */
    if (r) errno = crt_host_errno(errno);
    else { const int e = errno; tt_readonly_attr(u, !(mode & 0x80)); errno = e; }
    free(u);
    return r;
}
template <crt_dll D> static CDECL int tt__chmod(const char *path, int mode)
{
    if (!path) return D != CRT_SHARED ? crt_null<D>() : (errno = ENOENT, -1);
    if (crt_ctype_cp(nullptr, D != CRT_MSVCRT) == 65001) return u8_chmod(path, mode);
    tt::AU u(path);
    if (!u.c_str()) { errno = ENOMEM; return -1; }
    return u8_chmod(u, mode);
}
template <crt_dll D> static CDECL int tt__wchmod(const WCHAR *path, int mode)
{
    if (!path) return D != CRT_SHARED ? crt_null<D>() : (errno = ENOENT, -1);
    char *a = tt_w2u(path, -1);
    if (!a) { errno = ENOMEM; return -1; }
    int r = u8_chmod(a, mode);
    free(a);
    return r;
}
/* abort() behaviour flags (_WRITE_ABORT_MSG 1, _CALL_REPORTFAULT 2: the UCRT's abort fast-fails, msvcrt.cpp) */
unsigned crt_abort_flags = 3;
static CDECL unsigned tt__set_abort_behavior(unsigned flags, unsigned mask)
{
    unsigned o = __atomic_load_n(&crt_abort_flags, __ATOMIC_RELAXED);
    while (!__atomic_compare_exchange_n(&crt_abort_flags, &o, (o & ~mask) | (flags & mask), true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    return o;
}

std::vector<BYTE> tt_crt_fd_table(void);   /* msvcrt_io.cpp */
static BOOL tt_CloseHandle(HANDLE h) { typedef BOOL (WINAPI *ch_t)(HANDLE); auto f = (ch_t)TT_CACHED_BUILTIN("kernel32", "CloseHandle"); return f(h); }
/* _spawn* / _cwait: CreateProcessW. Like the CRT, the arguments are joined with spaces as given (callers
 * quote them); _P_WAIT returns the exit code, _P_NOWAIT(O) the process handle, _P_OVERLAY exits with
 * the child's code, _P_DETACH returns 0. The p variants search PATH (CreateProcess's search). */
typedef BOOL (WINAPI *crt_cp_t)(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
typedef DWORD (WINAPI *crt_wait_t)(HANDLE, DWORD);
typedef BOOL (WINAPI *crt_gec_t)(HANDLE, DWORD *);
/* CreateProcess's error as the CRT's _dosmaperr reports it for the spawn family (bug: always ENOENT) */
static int spawn_errno(void)
{
    DWORD e = ((DWORD (WINAPI *)(void))TT_CACHED_BUILTIN("kernel32", "GetLastError"))();
    switch (e) {
    case 5: case 32: case 33: case 19: return EACCES;                       /* access denied, sharing/lock violation, write protect */
    case 191: case 193: case 11: case 216: return ENOEXEC;                  /* bad exe format */
    case 87: case 206: return E2BIG;                                        /* command line too long */
    case 8: case 14: return ENOMEM;
    default: return ENOENT;
    }
}
/* the program a _spawn/_exec runs, found as the CRT finds it: the name as given when it has an extension, else the
 * first of name.com, .exe, .bat, .cmd that exists; the p variants then try each %PATH% directory when the name has no
 * directory part. The path argument names the program, argv[0] is only the child's command line (bug, audit 6.5:
 * the p variants passed no application name, so CreateProcess ran whatever argv[0] named: "My Tool" ran "My"). */
static bool spawn_exists(const std::u16string &f)
{
    DWORD a = GetFileAttributesW_k()((const WCHAR *)f.c_str());
    return a != NO_ATTRS && !(a & ATTR_DIRECTORY);
}
static bool spawn_try(std::u16string f, std::u16string &out)
{
    size_t base = f.find_last_of(u"\\/:");
    if (f.find(u'.', base == std::u16string::npos ? 0 : base + 1) != std::u16string::npos) {
        if (!spawn_exists(f)) return false;
        out = f; return true;
    }
    for (const char16_t *ext : { u".com", u".exe", u".bat", u".cmd" })
        if (spawn_exists(f + ext)) { out = f + ext; return true; }
    return false;
}
static bool spawn_find(const WCHAR *path, bool search, std::u16string &out, bool wide_env)
{
    std::u16string name = (const char16_t *)path;
    if (name.empty()) return false;
    if (spawn_try(name, out)) return true;
    if (!search || name.find_first_of(u"\\/") != std::u16string::npos || (name.size() > 1 && name[1] == u':')) return false;
    WCHAR *pv = env_dup_for((const WCHAR *)u"PATH", wide_env);
    std::u16string dirs = pv ? (const char16_t *)pv : u"";
    free(pv);
    for (const char16_t *d = dirs.c_str(); *d;) {
        const char16_t *e = d; while (*e && *e != u';') e++;
        std::u16string dir(d, e);
        if (dir.size() >= 2 && dir.front() == u'"' && dir.back() == u'"') dir = dir.substr(1, dir.size() - 2);
        if (!dir.empty()) {
            if (dir.back() != u'\\' && dir.back() != u'/') dir += u'\\';
            if (spawn_try(dir + name, out)) return true;
        }
        d = *e ? e + 1 : e;
    }
    return false;
}
void __attribute__((noreturn)) tt_process_shutdown(UINT code);   /* ExitProcess (process_thread.cpp) */
static WINAPI intptr_t spawn_w(int mode, const WCHAR *path, const WCHAR *const *argv, const WCHAR *const *envp, bool search, bool wide_env = true)
{
    /* as the CRT: a program name and an argv[0] are required (EINVAL) */
    if (!path || !*path || !argv || !argv[0] || !*argv[0]) { crt_einval(); return -1; }
    const int was = errno;
    std::u16string cmd;
    for (int i = 0; argv[i]; i++) { if (i) cmd += u' '; cmd += (const char16_t *)argv[i]; }
    std::u16string env;
    if (envp) {   /* the list, and SystemRoot if it does not have it (Win11 26100, win-26100-q1440 sweep380) */
        bool root = false;
        for (int i = 0; envp[i]; i++) {
            root = root || tt_u16_ascii_ieq(std::u16string_view((const char16_t *)envp[i]).substr(0, 11), "SystemRoot=");
            env += (const char16_t *)envp[i]; env += u'\0';
        }
        if (WCHAR *r = root ? nullptr : env_dup_for((const WCHAR *)u"SystemRoot", wide_env)) { env += u"SystemRoot="; env += (const char16_t *)r; env += u'\0'; free(r); }
        env += u'\0'; if (env.size() == 1) env += u'\0';
    }
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    std::vector<BYTE> fdtab = tt_crt_fd_table();
    if (!fdtab.empty() && fdtab.size() <= 0xFFFF) { si.r2 = (WORD)fdtab.size(); si.r3 = fdtab.data(); }
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    std::vector<char16_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    DWORD flags = 0x400 /* CREATE_UNICODE_ENVIRONMENT */ | (mode == 4 /* _P_DETACH */ ? 0x8 /* DETACHED_PROCESS */ : 0);
    crt_cp_t cp = (crt_cp_t)TT_CACHED_BUILTIN("kernel32", "CreateProcessW");
    std::u16string app;
    if (!spawn_find(path, search, app, wide_env)) { errno = ENOENT; return -1; }
    if (!cp((const WCHAR *)app.c_str(), (LPWSTR)buf.data(), NULL, NULL, TRUE, flags, envp ? (void *)env.data() : NULL, NULL, &si, &pi)) {
        errno = spawn_errno(); return -1;
    }
    tt_CloseHandle(pi.t);
    /* _P_OVERLAY (_exec*): the caller ends at once with 0, as the CRT's _exit(0) after CreateProcess (bug:
     * it waited for the child and exited with its code, keeping its windows, locks and mutexes). The FLS callbacks and
     * DLL_PROCESS_DETACH run (Win11 26100, sweep380) */
    if (mode == 2) { tt_CloseHandle(pi.p); tt_process_shutdown(0); }
    intptr_t r = mode == 4 ? 0 : (intptr_t)pi.p;
    if (mode == 0 /* _P_WAIT */) {
        ((crt_wait_t)TT_CACHED_BUILTIN("kernel32", "WaitForSingleObject"))(pi.p, 0xFFFFFFFF);
        DWORD code = 0;
        ((crt_gec_t)TT_CACHED_BUILTIN("kernel32", "GetExitCodeProcess"))(pi.p, &code);
        r = (intptr_t)code;
    }
    if (mode == 0 || mode == 4) tt_CloseHandle(pi.p);
    errno = was;   /* success leaves it alone */
    return r;
}
static WCHAR **argv_w(const char *const *a, bool acp = false, bool ucrt = false)
{
    if (!a) return NULL;
    size_t n = 0; while (a[n]) n++;
    if (n == SIZE_MAX) return NULL;
    WCHAR **w = (WCHAR **)calloc(n + 1, sizeof *w);
    if (!w) return NULL;
    for (size_t i = 0; i < n; i++) {
        w[i] = acp ? tt_a2w(a[i], -1, tt_acp) : crt_path_to_w(a[i], ucrt);
        if (!w[i]) {
            for (size_t j = 0; j < i; j++) free(w[j]);
            free(w);
            return NULL;
        }
    }
    return w;
}
static void argv_w_free(WCHAR **w) { if (!w) return; for (size_t i = 0; w[i]; i++) free(w[i]); free(w); }
static WINAPI intptr_t spawn_a(int mode, const char *path, const char *const *argv, const char *const *envp, bool search, bool ucrt = false)
{
    WCHAR *p = path ? crt_path_to_w(path, ucrt) : NULL;
    if (path && !p) { errno = ENOMEM; return -1; }
    WCHAR **a = argv ? argv_w(argv, false, ucrt) : NULL;
    if (argv && !a) { free(p); errno = ENOMEM; return -1; }
    WCHAR **e = envp ? argv_w(envp, true, ucrt) : NULL;
    if (envp && !e) { free(p); argv_w_free(a); errno = ENOMEM; return -1; }
    intptr_t r = spawn_w(mode, p, a, e, search, false);
    free(p); argv_w_free(a); argv_w_free(e);
    return r;
}
/* a mode that is none is refused before anything else; the handler of ucrtbase.dll, msvcrt.dll has none (Win11 26100, sweep458 crt.*._spawnvp).
 * Without a handler the call goes on: no recording. D: SHARED for ucrtbase.dll */
template <crt_dll D> static bool bad_mode(int m) { return (m < 0 || m > 4 /* _P_DETACH */) && crt_refuse<D>(); }
template <crt_dll D> static CDECL intptr_t tt__wspawnv(int m, const WCHAR *p, const WCHAR *const *a) { return bad_mode<D>(m) ? -1 : spawn_w(m, p, a, NULL, false); }
template <crt_dll D> static CDECL intptr_t tt__wspawnve(int m, const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return bad_mode<D>(m) ? -1 : spawn_w(m, p, a, e, false); }
template <crt_dll D> static CDECL intptr_t tt__wspawnvp(int m, const WCHAR *p, const WCHAR *const *a) { return bad_mode<D>(m) ? -1 : spawn_w(m, p, a, NULL, true); }
template <crt_dll D> static CDECL intptr_t tt__wspawnvpe(int m, const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return bad_mode<D>(m) ? -1 : spawn_w(m, p, a, e, true); }
template <crt_dll D> static CDECL intptr_t tt__spawnv(int m, const char *p, const char *const *a) { return bad_mode<D>(m) ? -1 : spawn_a(m, p, a, NULL, false, D != CRT_MSVCRT); }
template <crt_dll D> static CDECL intptr_t tt__spawnve(int m, const char *p, const char *const *a, const char *const *e) { return bad_mode<D>(m) ? -1 : spawn_a(m, p, a, e, false, D != CRT_MSVCRT); }
template <crt_dll D> static CDECL intptr_t tt__spawnvp(int m, const char *p, const char *const *a) { return bad_mode<D>(m) ? -1 : spawn_a(m, p, a, NULL, true, D != CRT_MSVCRT); }
template <crt_dll D> static CDECL intptr_t tt__spawnvpe(int m, const char *p, const char *const *a, const char *const *e) { return bad_mode<D>(m) ? -1 : spawn_a(m, p, a, e, true, D != CRT_MSVCRT); }
/* the l variants: argument lists ending with NULL (and the environment after it for le/lpe) */
#define SPAWN_L(name, C, fn, search, env)                                                              \
    template <crt_dll D> static CDECL intptr_t name(int m, const C *p, const C *a0, ...)               \
    {                                                                                                  \
        const C *stk[256]; size_t n = 0; stk[n++] = a0;                                                \
        std::vector<const C *> dyn; bool oom = false;                                                  \
        tt_va_list ap; tt_va_start(ap, a0);                                                            \
        if (a0) for (const C *x; (x = __builtin_va_arg(ap, const C *)); ) {                            \
            if (dyn.empty() && n < 255) stk[n++] = x;                                                  \
            else if (!oom) {                                                                           \
                if (dyn.empty()) {                                                                     \
                    if (!tt::try_vec_grow(dyn, 512)) { oom = true; continue; }                         \
                    dyn.assign(stk, stk + n);                                                          \
                }                                                                                      \
                if (!tt::try_vec_grow(dyn, dyn.size() + 2)) { oom = true; continue; }                  \
                dyn.push_back(x);                                                                      \
            }                                                                                          \
        }                                                                                              \
        if (!oom) { if (dyn.empty()) stk[n] = NULL; else dyn.push_back(NULL); }                        \
        const C *const *e = env ? __builtin_va_arg(ap, const C *const *) : NULL;                       \
        tt_va_end(ap);                                                                                 \
        if (bad_mode<D>(m)) return -1;                                                                 \
        if (oom) { errno = ENOMEM; return -1; }                                                        \
        const C *const *args = dyn.empty() ? stk : dyn.data();                                         \
        if constexpr (sizeof(C) == 1) return fn(m, p, args, e, search, D != CRT_MSVCRT);               \
        else return fn(m, p, args, e, search);                                                         \
    }
SPAWN_L(tt__spawnl, char, spawn_a, false, false) SPAWN_L(tt__spawnle, char, spawn_a, false, true)
SPAWN_L(tt__spawnlp, char, spawn_a, true, false) SPAWN_L(tt__spawnlpe, char, spawn_a, true, true)
SPAWN_L(tt__wspawnl, WCHAR, spawn_w, false, false) SPAWN_L(tt__wspawnle, WCHAR, spawn_w, false, true)
SPAWN_L(tt__wspawnlp, WCHAR, spawn_w, true, false) SPAWN_L(tt__wspawnlpe, WCHAR, spawn_w, true, true)
template <crt_dll D> static CDECL intptr_t tt__cwait(int *status, intptr_t h, int action)
{
    (void)action;
    /* -1, what a failed _spawn gave, and -2 are the own process and thread here: no wait for them, and msvcrt.dll leaves the status alone
     * (Win11 26100, sweep458 crt.*._cwait; bug: waited for ever) */
    const bool own = h == -1 || h == -2;
    if (own || ((crt_wait_t)TT_CACHED_BUILTIN("kernel32", "WaitForSingleObject"))((HANDLE)h, 0xFFFFFFFF) != 0) {
        if (status && !(own && D == CRT_MSVCRT)) *status = -1;
        errno = ECHILD; return -1;
    }
    DWORD code = 0;
    ((crt_gec_t)TT_CACHED_BUILTIN("kernel32", "GetExitCodeProcess"))((HANDLE)h, &code);
    if (status) *status = (int)code;
    tt_CloseHandle((HANDLE)h);
    return h;
}

/* ---- the command interpreter: system, _wsystem, _popen, _wpopen, _pclose ----
 * As the CRT: "%ComSpec% /c command" (cmd.exe on the search path without ComSpec). system(NULL) says
 * whether the interpreter exists (0 and ENOENT if not); system returns the interpreter's exit code, or
 * -1 with errno when it cannot run. _popen connects the child's stdout ("r") or stdin ("w") to a pipe
 * and returns the other end as a stream; _pclose closes it, waits and returns the exit code.
 * (bugs: system was a stub returning -1; _wsystem, _popen, _wpopen and _pclose did not exist) */
static std::u16string crt_comspec(bool wide_env)
{
    WCHAR *v = env_dup_for((const WCHAR *)u"COMSPEC", wide_env);   /* the CRT's table, as getenv */
    std::u16string r = u"cmd.exe";
    if (v && *v) r = (const char16_t *)v;
    free(v);
    return r;
}
static bool crt_comspec_exists(const std::u16string &cs)
{
    typedef DWORD (WINAPI *sp_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    WCHAR b[4];
    return ((sp_t)TT_CACHED_BUILTIN("kernel32", "SearchPathW"))(NULL, (const WCHAR *)cs.c_str(), NULL, 4, b, NULL) != 0;
}
static int system_w(const WCHAR *cmd, bool wide_env = true)
{
    std::u16string cs = crt_comspec(wide_env);
    if (!cmd) { if (crt_comspec_exists(cs)) return 1; errno = ENOENT; return 0; }
    const WCHAR *argv[] = { (const WCHAR *)cs.c_str(), (const WCHAR *)u"/c", cmd, NULL };
    int r = (int)spawn_w(0 /* _P_WAIT */, argv[0], argv, NULL, true, wide_env);
    if (r == -1 && (errno == ENOENT || errno == EACCES) && cs != u"cmd.exe") {   /* as the CRT: cmd.exe on the search path */
        argv[0] = (const WCHAR *)u"cmd.exe";
        r = (int)spawn_w(0, argv[0], argv, NULL, true, wide_env);
    }
    return r;
}
static CDECL int tt__wsystem(const WCHAR *c) { return system_w(c); }
template <bool U = false> static CDECL int tt_system(const char *c)
{
    WCHAR *w = c ? crt_path_to_w(c, U) : NULL;
    if (c && !w) { errno = ENOMEM; return -1; }
    int r = system_w(w, false);
    free(w);
    return r;
}

struct popen_ent { void *file; HANDLE proc; };
static std::vector<popen_ent> popen_list;
static pthread_mutex_t popen_lock = PTHREAD_MUTEX_INITIALIZER;
static void *popen_w(const WCHAR *cmd, const WCHAR *mode, bool wide_env = true, bool ucrt = false)
{
    if (!cmd || !mode) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    /* as the CRT: blanks, 'r' or 'w', blanks, then optionally 't' or 'b' (bug: any order was taken) */
    const WCHAR *m = mode;
    while (*m == ' ') m++;
    bool rd = *m == 'r', bin = false;
    if (*m != 'r' && *m != 'w') { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    m++;
    while (*m == ' ') m++;
    if (*m && *m != 't' && *m != 'b') { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    bin = *m == 'b';
    typedef BOOL (WINAPI *cpipe_t)(HANDLE *, HANDLE *, void *, DWORD);
    typedef BOOL (WINAPI *shi_t)(HANDLE, DWORD, DWORD);
    typedef HANDLE (WINAPI *gsh_t)(DWORD);
    std::u16string command = (const char16_t *)cmd;   /* read before the lock: a bad pointer faults */
    /* the interpreter as both CRTs find it: %ComSpec%, else (unset or not there) "cmd.exe" on %PATH% (bug: no
     * fallback, a stale %ComSpec% made every _popen fail with ENOENT); resolve off-lock */
    std::u16string cs = crt_comspec(wide_env), app;
    if (!spawn_find((const WCHAR *)cs.c_str(), true, app, wide_env)) { cs = u"cmd.exe"; if (!spawn_find((const WCHAR *)cs.c_str(), true, app, wide_env)) app.clear(); }
    if (app.empty()) { errno = ENOENT; return NULL; }
    std::u16string line = cs + u" /c " + command;
    std::vector<char16_t> buf(line.begin(), line.end()); buf.push_back(0);
    HANDLE r = NULL, w = NULL, child = NULL, parent = NULL;
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    BOOL ok = FALSE;
    int cp_errno = 0;
    /* one _popen at a time from pipe creation to the close of the child's end: a concurrent child must not
     * inherit this one's end (bug: a reader then waited for both children to end); UnwindLock drops lock on SEH/thread end */
    {
        tt::UnwindLock lk(popen_lock);
        if (!((cpipe_t)TT_CACHED_BUILTIN("kernel32", "CreatePipe"))(&r, &w, NULL, 0)) { errno = EMFILE; return NULL; }
        child = rd ? w : r; parent = rd ? r : w;
        ((shi_t)TT_CACHED_BUILTIN("kernel32", "SetHandleInformation"))(child, 1 /* HANDLE_FLAG_INHERIT */, 1);
        gsh_t gsh = (gsh_t)TT_CACHED_BUILTIN("kernel32", "GetStdHandle");
        struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
        si.cb = sizeof si;
        si.flags = 0x100 /* STARTF_USESTDHANDLES */;
        si.in = rd ? gsh((DWORD)-10) : child; si.out = rd ? child : gsh((DWORD)-11); si.err = gsh((DWORD)-12);
        crt_cp_t cp = (crt_cp_t)TT_CACHED_BUILTIN("kernel32", "CreateProcessW");
        ok = cp((LPCWSTR)app.c_str(), (LPWSTR)buf.data(), NULL, NULL, TRUE, 0x400, NULL, NULL, &si, &pi);
        cp_errno = ok ? 0 : spawn_errno();
        tt_CloseHandle(child);
    }
    if (!ok) { tt_CloseHandle(parent); errno = cp_errno; return NULL; }
    tt_CloseHandle(pi.t);
    int fd = ((int (CDECL *)(intptr_t, int))TT_CACHED_BUILTIN("msvcrt", "_open_osfhandle"))((intptr_t)parent, (rd ? 0 : 1) | (bin ? 0x8000 : 0x4000));
    void *f = fd < 0 ? NULL : ((void *(CDECL *)(int, const char *))(ucrt ? TT_CACHED_BUILTIN("ucrtbase", "_fdopen") : TT_CACHED_BUILTIN("msvcrt", "_fdopen")))(fd, rd ? (bin ? "rb" : "rt") : (bin ? "wb" : "wt"));
    if (!f) {
        if (fd >= 0) ((int (CDECL *)(int))TT_CACHED_BUILTIN("msvcrt", "_close"))(fd); else tt_CloseHandle(parent);
        tt_CloseHandle(pi.p);
        errno = EMFILE;
        return NULL;
    }
    pthread_mutex_lock(&popen_lock);
    if (!tt::try_vec_grow(popen_list, popen_list.size() + 1u)) {
        pthread_mutex_unlock(&popen_lock);
        ((int (CDECL *)(void *))(ucrt ? TT_CACHED_BUILTIN("ucrtbase", "fclose") : TT_CACHED_BUILTIN("msvcrt", "fclose")))(f);
        tt_CloseHandle(pi.p);
        errno = ENOMEM;
        return NULL;
    }
    popen_list.push_back({ f, pi.p });
    pthread_mutex_unlock(&popen_lock);
    return f;
}
template <bool U = false> static CDECL void *tt__wpopen(const WCHAR *c, const WCHAR *m) { return popen_w(c, m, true, U); }
template <bool U = false> static CDECL void *tt__popen(const char *c, const char *m)
{
    WCHAR *wc = c ? crt_path_to_w(c, U) : NULL;
    if (c && !wc) { errno = ENOMEM; return NULL; }
    WCHAR *wm = m ? tt_u2w(m, -1) : NULL;
    if (m && !wm) { free(wc); errno = ENOMEM; return NULL; }
    void *f = popen_w(wc, wm, false, U);
    free(wc); free(wm);
    return f;
}
static CDECL int tt__pclose(void *f)
{
    if (!f) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    HANDLE proc = NULL;
    pthread_mutex_lock(&popen_lock);
    for (size_t i = 0; i < popen_list.size(); i++) if (popen_list[i].file == f) { proc = popen_list[i].proc; popen_list[i] = std::move(popen_list.back()); popen_list.pop_back(); break; }
    pthread_mutex_unlock(&popen_lock);
    if (!proc) { errno = EBADF; return -1; }                                   /* not a _popen stream */
    ((int (CDECL *)(void *))TT_CACHED_BUILTIN("msvcrt", "fclose"))(f);
    ((crt_wait_t)TT_CACHED_BUILTIN("kernel32", "WaitForSingleObject"))(proc, 0xFFFFFFFF);
    DWORD code = 0;
    ((crt_gec_t)TT_CACHED_BUILTIN("kernel32", "GetExitCodeProcess"))(proc, &code);
    tt_CloseHandle(proc);
    return (int)code;
}
/* _exec*: _spawn* with _P_OVERLAY (the process ends with 0 once the program started); -1 and errno when
 * the program cannot be started (bug: none existed) */
template <bool U = false> static CDECL intptr_t tt__execv(const char *p, const char *const *a) { return spawn_a(2, p, a, NULL, false, U); }
template <bool U = false> static CDECL intptr_t tt__execve(const char *p, const char *const *a, const char *const *e) { return spawn_a(2, p, a, e, false, U); }
template <bool U = false> static CDECL intptr_t tt__execvp(const char *p, const char *const *a) { return spawn_a(2, p, a, NULL, true, U); }
template <bool U = false> static CDECL intptr_t tt__execvpe(const char *p, const char *const *a, const char *const *e) { return spawn_a(2, p, a, e, true, U); }
static CDECL intptr_t tt__wexecv(const WCHAR *p, const WCHAR *const *a) { return spawn_w(2, p, a, NULL, false); }
static CDECL intptr_t tt__wexecve(const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(2, p, a, e, false); }
static CDECL intptr_t tt__wexecvp(const WCHAR *p, const WCHAR *const *a) { return spawn_w(2, p, a, NULL, true); }
static CDECL intptr_t tt__wexecvpe(const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(2, p, a, e, true); }
#define EXEC_L(name, C, fn, search, env)                                                               \
    template <bool U = false> static CDECL intptr_t name(const C *p, const C *a0, ...)                 \
    {                                                                                                  \
        const C *stk[256]; size_t n = 0; stk[n++] = a0;                                                \
        std::vector<const C *> dyn; bool oom = false;                                                  \
        tt_va_list ap; tt_va_start(ap, a0);                                                            \
        if (a0) for (const C *x; (x = __builtin_va_arg(ap, const C *)); ) {                            \
            if (dyn.empty() && n < 255) stk[n++] = x;                                                  \
            else if (!oom) {                                                                           \
                if (dyn.empty()) {                                                                     \
                    if (!tt::try_vec_grow(dyn, 512)) { oom = true; continue; }                         \
                    dyn.assign(stk, stk + n);                                                          \
                }                                                                                      \
                if (!tt::try_vec_grow(dyn, dyn.size() + 2)) { oom = true; continue; }                  \
                dyn.push_back(x);                                                                      \
            }                                                                                          \
        }                                                                                              \
        if (!oom) { if (dyn.empty()) stk[n] = NULL; else dyn.push_back(NULL); }                        \
        const C *const *e = env ? __builtin_va_arg(ap, const C *const *) : NULL;                       \
        tt_va_end(ap);                                                                                 \
        if (oom) { errno = ENOMEM; return -1; }                                                        \
        const C *const *args = dyn.empty() ? stk : dyn.data();                                         \
        if constexpr (sizeof(C) == 1) return fn(2, p, args, e, search, U);                             \
        else return fn(2, p, args, e, search);                                                         \
    }
EXEC_L(tt__execl, char, spawn_a, false, false) EXEC_L(tt__execle, char, spawn_a, false, true)
EXEC_L(tt__execlp, char, spawn_a, true, false) EXEC_L(tt__execlpe, char, spawn_a, true, true)
EXEC_L(tt__wexecl, WCHAR, spawn_w, false, false) EXEC_L(tt__wexecle, WCHAR, spawn_w, false, true)
EXEC_L(tt__wexeclp, WCHAR, spawn_w, true, false) EXEC_L(tt__wexeclpe, WCHAR, spawn_w, true, true)

static_assert(sizeof(ms_stat64) == 56, "struct _stat64");
/* Windows' st_mode: readable always, writable unless read-only, executable for directories and
 * .exe/.com/.bat/.cmd files, the owner bits copied to group and other (bug: the host's permission
 * bits came through, so a 0644 file was not writable for group/other and directories not 0777) */
static uint16_t win_mode(uint16_t type, bool readonly, bool exec)
{
    uint16_t m = type | 0444;
    if (!readonly) m |= 0222;
    if (exec) m |= 0111;
    return m;
}
static bool exec_ext(const WCHAR *p, size_t n)
{
    if (n < 5 || p[n - 4] != '.') return false;
    char e[4]; for (int i = 0; i < 3; i++) { WCHAR c = p[n - 3 + i]; e[i] = (char)(c < 0x80 ? tolower(c) : 0); } e[3] = 0;
    return !strcmp(e, "exe") || !strcmp(e, "com") || !strcmp(e, "bat") || !strcmp(e, "cmd");
}
int64_t tt_crt::ft_to_time(const DWORD *ft) { uint64_t v = ((uint64_t)ft[1] << 32) | ft[0]; return v ? tt_ft100_to_unix_sec(v) : -1; }
/* _stat on a path, as Windows: GetFileAttributesEx's view of the file (read-only flag, Windows path
 * rules: trailing spaces do not count), "X:" alone is not a file, and both msvcrt.dll and the UCRT
 * accept a trailing slash on directories (rejecting it on regular files). st_dev/st_rdev = drive (C: = 2). */
/* before 1970 and after 3000 there is no time_t: -1, and EINVAL beside the 0 (Win11 26100, sweep327 stat.*; bug: the number) */
static int64_t stat_time(int64_t t)
{
    if (t >= 0 && t <= MAX_TIME64) return t;
    errno = EINVAL;
    return -1;
}
extern "C" int tt_crt_stat_path(const WCHAR *path, ms_stat64 *m, bool ucrt)
{
    if (!m) { crt_einval(); return -1; }
    memset(m, 0, sizeof *m);
    if (!path) { crt_einval(); return -1; }
    size_t n = 0; while (path[n]) n++;
    while (n && path[n - 1] == ' ') n--;
    if (n == 2 && path[1] == ':') { errno = ENOENT; return -1; }
    bool has_trail = n >= 2 && path[n - 2] != ':' && (path[n - 1] == '\\' || path[n - 1] == '/');
    WCHAR *p = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!p) { errno = ENOMEM; return -1; }
    memcpy(p, path, n * sizeof(WCHAR)); p[n] = 0;
    WCHAR d = p[0] >= 'a' && p[0] <= 'z' ? (WCHAR)(p[0] - 32) : p[0];
    uint32_t drive = (n >= 2 && p[1] == ':' && d >= 'A' && d <= 'Z') ? (uint32_t)(d - 'A') : (uint32_t)(tt__getdrive() - 1);
    int saved = errno;   /* the host calls under GetFileAttributesEx / tt_path_device may set errno: a success leaves it alone */
    if (!has_trail) {
        /* NUL, CON, COM1...: UCRT reports _S_IFCHR (0x2000); msvcrt.dll FindFirstFileW reports _S_IFREG|0666 (0x81B6).
         * Check before GetFileAttributesExW because Win32 GetFileAttributesExW rejects DOS devices. */
        char *u8 = tt_w2u(p, -1);
        char dev[8];
        int dk = u8 ? tt_path_device(u8, dev) : 0;
        free(u8);
        if (dk == TT_PATH_DEVICE) {
            errno = saved;
            m->st_dev = m->st_rdev = drive;
            m->st_mode = ucrt ? 0x2000 : 0x81B6; m->st_nlink = 1;
            free(p);
            return 0;
        }
        if (dk == TT_PATH_DEVICE_NODIR) {
            free(p);
            errno = ENOENT;
            return -1;
        }
    }
    struct { DWORD attrs; DWORD ftc[2], fta[2], ftw[2]; DWORD size_hi, size_lo; } fa;
    typedef BOOL (WINAPI *gfaex_t)(const WCHAR *, int, void *);
    auto gfaex = (gfaex_t)TT_CACHED_BUILTIN("kernel32", "GetFileAttributesExW");
    BOOL ok = gfaex(p, 0 /* GetFileExInfoStandard */, &fa);
    if (!ok) { free(p); errno = ENOENT; return -1; }
    errno = saved;
    bool dir = (fa.attrs & 0x10) != 0;
    if (has_trail && !dir) { free(p); errno = ENOENT; return -1; }
    m->st_dev = m->st_rdev = drive;
    m->st_mode = win_mode(dir ? 0x4000 : 0x8000, fa.attrs & 0x01, dir || exec_ext(p, n));
    m->st_nlink = 1;
    m->st_size = dir ? 0 : (int64_t)(((uint64_t)fa.size_hi << 32) | fa.size_lo);
    m->st_mtime_ = stat_time(ft_to_time(fa.ftw));
    m->st_atime_ = fa.fta[0] | fa.fta[1] ? stat_time(ft_to_time(fa.fta)) : m->st_mtime_;
    m->st_ctime_ = fa.ftc[0] | fa.ftc[1] ? stat_time(ft_to_time(fa.ftc)) : m->st_mtime_;
    free(p);
    return 0;
}
/* _fstat on a descriptor: pipes are _S_IFIFO and character devices _S_IFCHR with the descriptor as
 * st_dev/st_rdev and no permission bits; files have st_dev 0 */
extern "C" int tt_crt_fd_host_stat(int fd, struct stat *st, tt_btime *birth, int *kind, int64_t *avail);   /* msvcrt_io.cpp */
extern "C" int tt_crt_stat_fd(int fd, ms_stat64 *m)
{
    if (!m) { crt_einval(); return -1; }
    memset(m, 0, sizeof *m);
    struct stat s; tt_btime birth;
    int kind; int64_t avail;
    if (tt_crt_fd_host_stat(fd, &s, &birth, &kind, &avail)) return -1;
    m->st_nlink = 1;
    if (kind != 1) {   /* pipes and character devices */
        m->st_mode = kind == 2 ? 0x2000 : 0x1000;
        m->st_dev = m->st_rdev = (uint32_t)fd;
        m->st_size = avail;
        return 0;
    }
    bool dir = S_ISDIR(s.st_mode);
    m->st_mode = win_mode(dir ? 0x4000 : 0x8000, !(s.st_mode & 0222), dir);
    m->st_size = dir ? 0 : s.st_size;
    tt_file_stamp_seen(s);   /* time() is not a second behind st_mtime */
    m->st_atime_ = stat_time(tt_atime(s, birth).tv_sec); m->st_mtime_ = stat_time(tt_mtime(s, birth).tv_sec); m->st_ctime_ = stat_time(birth.tv_sec);   /* MS st_ctime: creation */
    return 0;
}
static CDECL int tt__wstat64(const WCHAR *p, ms_stat64 *m) { if (!m || !p) return crt_null<CRT_MSVCRT>(); ms_stat64 s; int r = tt_crt_stat_path(p, &s, false); if (!r) *m = s; return r; }   /* a failure leaves *m alone (sweep324 p3._stat64 none) */
static CDECL int tt__stat64(const char *p, ms_stat64 *m)
{
    if (!m || !p) return crt_null<CRT_MSVCRT>();
    WCHAR *w = crt_path_to_w(p);
    if (!w) { errno = ENOMEM; return -1; }
    ms_stat64 s; int r = tt_crt_stat_path(w, &s, false); free(w); if (!r) *m = s; return r;
}
CDECL int tt_crt::tt__fstat64(int fd, ms_stat64 *m) { return tt_crt_stat_fd(fd, m); }
template <crt_dll D> static CDECL int fstat64_(int fd, ms_stat64 *m) { if (!m || fd == -1) { if (m) memset(m, 0, sizeof *m); crt_refuse<D>(m ? EBADF : EINVAL); return -1; } return tt__fstat64(fd, m); }
/* _fstat32i64: 32-bit times, 64-bit size */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; ms_i64 st_size; int32_t st_atime_, st_mtime_, st_ctime_; } ms_stati64;
static_assert(sizeof(ms_stati64) == 48, "struct _stat32i64");
static CDECL int tt__fstat32i64(int fd, ms_stati64 *m)
{
    if (!m) { crt_einval(); return -1; }
    memset(m, 0, sizeof *m);
    ms_stat64 t; int r = tt__fstat64(fd, &t);
    if (r) return r;
    m->st_dev = t.st_dev; m->st_ino = t.st_ino; m->st_mode = t.st_mode; m->st_nlink = t.st_nlink; m->st_uid = t.st_uid; m->st_gid = t.st_gid;
    m->st_rdev = t.st_rdev; m->st_size = t.st_size;
    m->st_atime_ = (int32_t)t.st_atime_; m->st_mtime_ = (int32_t)t.st_mtime_; m->st_ctime_ = (int32_t)t.st_ctime_;
    return 0;
}

TT_EXPORTS("msvcrt", crt_file, TT_X(_fstat32i64), { "_fstati64", TT_64 ? (void *)tt__fstat64 : (void *)tt__fstat32i64 }, { "remove", (void *)tt_remove<false> }, TT_X(_wremove),
    { "_unlink", (void *)tt__unlink<false> }, TT_X(_wunlink), TT_MSVCRT(rename), TT_X(_wrename), { "_access", (void *)tt__access<false> }, { "_waccess", (void *)tt__waccess<false> },
    { "_access_s", (void *)tt__access_s<false> }, { "_waccess_s", (void *)tt__waccess_s<false> }, { "_mkdir", (void *)tt__mkdir<false> }, TT_X(_wmkdir), { "_rmdir", (void *)tt__rmdir<false> }, TT_X(_wrmdir), TT_MSVCRT(_chdir), TT_MSVCRT(_chdrive),
    TT_MSVCRT(_getcwd), TT_MSVCRT(_getdcwd), TT_X(_getdiskfree), TT_X(_stat64), TT_X(_wstat64), { "_fstat64", (void *)fstat64_<CRT_MSVCRT> }, TT_X(_set_abort_behavior), TT_MSVCRT(_wspawnv), TT_MSVCRT(_wspawnve), TT_MSVCRT(_wspawnvp),
    TT_MSVCRT(_wspawnvpe), TT_MSVCRT(_spawnv), TT_MSVCRT(_spawnve), TT_MSVCRT(_spawnvp), TT_MSVCRT(_spawnvpe), TT_MSVCRT(_spawnl), TT_MSVCRT(_spawnle), TT_MSVCRT(_spawnlp), TT_MSVCRT(_spawnlpe), TT_MSVCRT(_wspawnl), TT_MSVCRT(_wspawnle), TT_MSVCRT(_wspawnlp), TT_MSVCRT(_wspawnlpe), TT_MSVCRT(_cwait), TT_X(_wsystem),
    { "_popen", (void *)tt__popen<false> }, { "_wpopen", (void *)tt__wpopen<false> }, TT_X(_pclose), { "_execv", (void *)tt__execv<false> }, { "_execve", (void *)tt__execve<false> }, { "_execvp", (void *)tt__execvp<false> }, { "_execvpe", (void *)tt__execvpe<false> }, TT_X(_wexecv), TT_X(_wexecve),
    TT_X(_wexecvp), TT_X(_wexecvpe), { "_execl", (void *)tt__execl<false> }, { "_execle", (void *)tt__execle<false> }, { "_execlp", (void *)tt__execlp<false> }, { "_execlpe", (void *)tt__execlpe<false> }, { "_wexecl", (void *)tt__wexecl<false> }, { "_wexecle", (void *)tt__wexecle<false> }, { "_wexeclp", (void *)tt__wexeclp<false> },
    { "_wexeclpe", (void *)tt__wexeclpe<false> }, TT_MSVCRT(_chmod), TT_MSVCRT(_wchmod), { "system", (void *)tt_system<false> })
TT_EXPORTS("ucrtbase", ucrt_spawn,
    { "_wspawnv", (void *)tt__wspawnv<CRT_SHARED> }, { "_wspawnve", (void *)tt__wspawnve<CRT_SHARED> }, { "_wspawnvp", (void *)tt__wspawnvp<CRT_SHARED> }, { "_wspawnvpe", (void *)tt__wspawnvpe<CRT_SHARED> },
    { "_spawnv", (void *)tt__spawnv<CRT_SHARED> }, { "_spawnve", (void *)tt__spawnve<CRT_SHARED> }, { "_spawnvp", (void *)tt__spawnvp<CRT_SHARED> }, { "_spawnvpe", (void *)tt__spawnvpe<CRT_SHARED> },
    { "_spawnl", (void *)tt__spawnl<CRT_SHARED> }, { "_spawnle", (void *)tt__spawnle<CRT_SHARED> }, { "_spawnlp", (void *)tt__spawnlp<CRT_SHARED> }, { "_spawnlpe", (void *)tt__spawnlpe<CRT_SHARED> },
    { "_wspawnl", (void *)tt__wspawnl<CRT_SHARED> }, { "_wspawnle", (void *)tt__wspawnle<CRT_SHARED> }, { "_wspawnlp", (void *)tt__wspawnlp<CRT_SHARED> }, { "_wspawnlpe", (void *)tt__wspawnlpe<CRT_SHARED> },
    { "_cwait", (void *)tt__cwait<CRT_SHARED> },
    { "_execv", (void *)tt__execv<true> }, { "_execve", (void *)tt__execve<true> }, { "_execvp", (void *)tt__execvp<true> }, { "_execvpe", (void *)tt__execvpe<true> },
    { "_execl", (void *)tt__execl<true> }, { "_execle", (void *)tt__execle<true> }, { "_execlp", (void *)tt__execlp<true> }, { "_execlpe", (void *)tt__execlpe<true> })
TT_EXPORTS("ucrtbase", ucrt_access, { "_access", (void *)tt__access<true> }, { "_waccess", (void *)tt__waccess<true> },
    { "_access_s", (void *)tt__access_s<true> }, { "_waccess_s", (void *)tt__waccess_s<true> },
    { "remove", (void *)tt_remove<true> }, { "_unlink", (void *)tt__unlink<true> }, { "_mkdir", (void *)tt__mkdir<true> }, { "_rmdir", (void *)tt__rmdir<true> },
    { "system", (void *)tt_system<true> }, { "_popen", (void *)tt__popen<true> }, { "_wpopen", (void *)tt__wpopen<true> },
    TT_UCRT(_chdir), TT_UCRT(_getcwd), TT_UCRT(_getdcwd), TT_UCRT(_chmod), TT_UCRT(_wchmod),
    TT_UCRT(rename), TT_UCRT(_chdrive), { "_fstat64", (void *)fstat64_<CRT_UCRT> },
    { "_o__access", (void *)tt__access<true, CRT_SHARED> }, { "_o__waccess", (void *)tt__waccess<true, CRT_SHARED> },
    { "_o__access_s", (void *)tt__access_s<true, CRT_SHARED> }, { "_o__waccess_s", (void *)tt__waccess_s<true, CRT_SHARED> },
    TT_O(_chdir), TT_O(_getcwd), TT_O(_getdcwd), TT_O(_chmod), TT_O(_wchmod), TT_O(_chdrive), { "_o__fstat64", (void *)tt__fstat64 },
    { "_o__wmkdir", (void *)o__wmkdir }, { "_o__wrmdir", (void *)o__wrmdir },
    { "_o__wunlink", (void *)o__wunlink }, { "_o__wrename", (void *)o__wrename })
