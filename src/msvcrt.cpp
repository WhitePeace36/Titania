/*
 * msvcrt / UCRT subset for PE programs (mingw-w64 msvcrt and UCRT builds, plus the parts of
 * the MSVC UCRT that games import through api-ms-win-crt-*).
 *
 * ABI notes:
 *  - LLP64: 'long' is 32 bits, wchar_t is 16 bits. Every function here is ms_abi.
 *  - Variadic ms_abi args are contiguous 8-byte slots, so printf is a small formatter that
 *    walks a uint64_t cursor and delegates single conversions to host snprintf.
 *  - libm is SysV and may clobber xmm6-15, which are callee-saved on Windows: all math
 *    functions go through ms_abi wrappers (the compiler saves/restores those registers).
 */
#include "titania.h"
#include "codepage.h"
#include "crt_locale.h"
#include <string>
#include <limits>
#include <type_traits>
#include <vector>
#include <math.h>
#include <fenv.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <wctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <strings.h>
#include <malloc.h>
#include <locale.h>
#include <signal.h>
#include <sys/ioctl.h>

/* ------------------------------------------------------------------ files (stdio and the descriptors: msvcrt_io.cpp) */

/* remove/_unlink delete files only (DeleteFile's rules): a directory or a read-only file is EACCES
 * (bug: Linux's remove() deleted read-only files and empty directories) */
/* a device name ("nul", "C:\\dir\\nul", "con"; the Win32 rules, tt_path_device): the calls that change the namespace
 * fail with EACCES (ENOENT for a missing directory) and leave a host file of that name alone (review 100 R3) */
static bool crt_device(const char *p)
{
    char dev[8];
    int k = tt_path_device(p, dev);
    if (k) errno = k == TT_PATH_DEVICE_NODIR ? ENOENT : EACCES;
    return k != 0;
}
static CDECL int u8_remove(const char *p)
{
    if (!p) { errno = EINVAL; return -1; }
    if (crt_device(p)) return -1;
    char *u = tt_win_to_unix(p);
    struct stat st;
    int r;
    if (u && !lstat(u, &st) && (S_ISDIR(st.st_mode) || (!S_ISLNK(st.st_mode) && !(st.st_mode & S_IWUSR)))) { errno = EACCES; r = -1; }
    else r = unlink(u);
    free(u);
    return r;
}
static CDECL int tt__wremove(const WCHAR *p) { char *a = tt_w2u(p, -1); int r = u8_remove(a); free(a); return r; }
static CDECL int tt__unlink(const char *p) { return u8_remove(tt::AU(p)); }
static CDECL int u8_rename(const char *a, const char *b)
{
    if (a && b && (crt_device(a) || crt_device(b))) return -1;
    char *x = tt_win_to_unix(a), *y = tt_win_to_unix(b); int r = rename(x, y); free(x); free(y); return r;
}
static CDECL int tt__wrename(const WCHAR *a, const WCHAR *b) { char *x = tt_w2u(a, -1), *y = tt_w2u(b, -1); int r = u8_rename(x, y); free(x); free(y); return r; }

static CDECL int u8_access(const char *p, int m)
{
    char dev[8];
    if (int k = tt_path_device(p, dev)) { if (k == TT_PATH_DEVICE) return 0; errno = ENOENT; return -1; }   /* a device exists, read and write */
    char *u = tt_win_to_unix(p); int r = access(u, m & 6); free(u); return r;
}
static CDECL int tt__waccess(const WCHAR *p, int m) { char *a = tt_w2u(p, -1); int r = u8_access(a, m); free(a); return r; }
static CDECL int u8_mkdir(const char *p) { if (p && crt_device(p)) return -1; char *u = tt_win_to_unix(p); int r = mkdir(u, 0755); free(u); return r; }
static CDECL int tt__wmkdir(const WCHAR *p) { char *a = tt_w2u(p, -1); int r = u8_mkdir(a); free(a); return r; }
static CDECL int tt__rmdir(const char *p) { if (p && crt_device(tt::AU(p))) return -1; char *u = tt_win_to_unix(tt::AU(p)); int r = rmdir(u); free(u); return r; }
/* As the Windows CRT: after the change, a drive-letter directory is also recorded in the "=X:" variable, which
 * RtlGetFullPathName_U reads for "X:foo" once another drive is current (SetCurrentDirectory itself does not set it,
 * on Windows neither). (Review 100 F10: nothing set them, "D:foo" after leaving D: resolved to D:'s root.) */
static CDECL int u8_chdir(const char *p)
{
    /* through SetCurrentDirectoryW: a 32-bit process keeps the Windows name (C:\windows\system32, not the SysWOW64
     * that redirection makes of it). (Bug: a host chdir, so _getcwd and "=C:" named SysWOW64 there.) */
    typedef BOOL (WINAPI *scd_t)(const WCHAR *);
    static scd_t scd;
    if (!__atomic_load_n(&scd, __ATOMIC_ACQUIRE)) __atomic_store_n(&scd, (scd_t)tt_builtin_lookup("kernel32", "SetCurrentDirectoryW"), __ATOMIC_RELEASE);
    if (!p) { errno = EINVAL; return -1; }
    WCHAR *w = tt_u2w(p, -1);
    int r = w && scd && scd(w) ? 0 : -1;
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
static CDECL char *u8_getcwd(char *b, int n) { char *w = tt_cwd_get(); if (!w) return NULL; if (!b) return w; snprintf(b, n, "%s", w); free(w); return b; }
/* the narrow functions: paths in the ANSI code page (the u8_ forms take UTF-8, for the wide ones) */
static CDECL int tt_remove(const char *p) { return u8_remove(tt::AU(p)); }
static CDECL int tt_rename(const char *a, const char *b) { tt::AU x(a), y(b); return u8_rename(x, y); }
static CDECL int tt__access(const char *p, int m) { return u8_access(tt::AU(p), m); }
static CDECL int tt__mkdir(const char *p) { return u8_mkdir(tt::AU(p)); }
static CDECL int tt__chdir(const char *p) { return u8_chdir(tt::AU(p)); }
static CDECL char *tt__getcwd(char *b, int n)
{
    char *u = u8_getcwd(NULL, 0);
    if (!u) return NULL;
    char *a = tt_u2a(u, -1, tt_acp); free(u);
    if (!b) return a;                                        /* caller frees (malloc) */
    snprintf(b, n, "%s", a); free(a);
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
    free(u);
    return r;
}
static CDECL int tt__chmod(const char *path, int mode) { return u8_chmod(tt::AU(path), mode); }
static CDECL int tt__wchmod(const WCHAR *path, int mode) { char *a = tt_w2u(path, -1); int r = u8_chmod(a, mode); free(a); return r; }
/* abort() behaviour flags (_WRITE_ABORT_MSG 1, _CALL_REPORTFAULT 2): kept, abort always just ends the process */
static unsigned crt_abort_flags = 3;
static CDECL unsigned tt__set_abort_behavior(unsigned flags, unsigned mask) { unsigned o = crt_abort_flags; crt_abort_flags = (o & ~mask) | (flags & mask); return o; }

std::vector<BYTE> tt_crt_fd_table(void);   /* msvcrt_io.cpp */
static BOOL tt_CloseHandle(HANDLE h) { typedef BOOL (WINAPI *ch_t)(HANDLE); static ch_t f; if (!f) f = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle"); return f(h); }
/* _spawn* / _cwait: CreateProcessW. Like the CRT, the arguments are joined with spaces as given (callers
 * quote them); _P_WAIT returns the exit code, _P_NOWAIT(O) the process handle, _P_OVERLAY exits with
 * the child's code, _P_DETACH returns 0. The p variants search PATH (CreateProcess's search). */
typedef BOOL (WINAPI *crt_cp_t)(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
typedef DWORD (WINAPI *crt_wait_t)(HANDLE, DWORD);
typedef BOOL (WINAPI *crt_gec_t)(HANDLE, DWORD *);
/* CreateProcess's error as the CRT's _dosmaperr reports it for the spawn family (bug: always ENOENT) */
static int spawn_errno(void)
{
    DWORD e = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetLastError"))();
    switch (e) {
    case 5: case 32: case 33: case 19: return EACCES;                       /* access denied, sharing/lock violation, write protect */
    case 191: case 193: case 11: case 216: return ENOEXEC;                  /* bad exe format */
    case 87: case 206: return E2BIG;                                        /* command line too long */
    case 8: case 14: return ENOMEM;
    default: return ENOENT;
    }
}
static intptr_t spawn_w(int mode, const WCHAR *path, const WCHAR *const *argv, const WCHAR *const *envp, bool search)
{
    if (!path || !argv) { errno = EINVAL; return -1; }
    std::u16string cmd;
    for (int i = 0; argv[i]; i++) { if (i) cmd += u' '; cmd += (const char16_t *)argv[i]; }
    std::u16string env;
    if (envp) { for (int i = 0; envp[i]; i++) { env += (const char16_t *)envp[i]; env += u'\0'; } env += u'\0'; if (env.size() == 1) env += u'\0'; }
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    std::vector<BYTE> fdtab = tt_crt_fd_table();
    if (!fdtab.empty()) { si.r2 = (WORD)fdtab.size(); si.r3 = fdtab.data(); }
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    std::vector<char16_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    DWORD flags = 0x400 /* CREATE_UNICODE_ENVIRONMENT */ | (mode == 4 /* _P_DETACH */ ? 0x8 /* DETACHED_PROCESS */ : 0);
    crt_cp_t cp = (crt_cp_t)tt_builtin_lookup("kernel32", "CreateProcessW");
    bool has_sep = false;
    for (const WCHAR *c = path; *c; c++) if (*c == '\\' || *c == '/' || *c == ':') has_sep = true;
    if (!cp((search && !has_sep) ? NULL : path, (LPWSTR)buf.data(), NULL, NULL, TRUE, flags, envp ? (void *)env.data() : NULL, NULL, &si, &pi)) {
        errno = spawn_errno(); return -1;
    }
    tt_CloseHandle(pi.t);
    /* _P_OVERLAY (_exec*): the caller ends at once with 0, as the CRT's _exit(0) after CreateProcess (bug:
     * it waited for the child and exited with its code, keeping its windows, locks and mutexes) */
    if (mode == 2) { tt_CloseHandle(pi.p); tt_exit_process(0); }
    if (mode == 0 /* _P_WAIT */) {
        ((crt_wait_t)tt_builtin_lookup("kernel32", "WaitForSingleObject"))(pi.p, 0xFFFFFFFF);
        DWORD code = 0;
        ((crt_gec_t)tt_builtin_lookup("kernel32", "GetExitCodeProcess"))(pi.p, &code);
        tt_CloseHandle(pi.p);
        return (intptr_t)code;
    }
    if (mode == 4) { tt_CloseHandle(pi.p); return 0; }
    return (intptr_t)pi.p;
}
static WCHAR **argv_w(const char *const *a)
{
    if (!a) return NULL;
    int n = 0; while (a[n]) n++;
    WCHAR **w = (WCHAR **)calloc((size_t)n + 1, sizeof *w);
    for (int i = 0; i < n; i++) w[i] = tt_acp2w(a[i], -1);   /* the ANSI code page */
    return w;
}
static void argv_w_free(WCHAR **w) { if (!w) return; for (int i = 0; w[i]; i++) free(w[i]); free(w); }
static intptr_t spawn_a(int mode, const char *path, const char *const *argv, const char *const *envp, bool search)
{
    WCHAR *p = path ? tt_acp2w(path, -1) : NULL;
    WCHAR **a = argv_w(argv), **e = argv_w(envp);
    intptr_t r = spawn_w(mode, p, a, e, search);
    free(p); argv_w_free(a); argv_w_free(e);
    return r;
}
static CDECL intptr_t tt__wspawnv(int m, const WCHAR *p, const WCHAR *const *a) { return spawn_w(m, p, a, NULL, false); }
static CDECL intptr_t tt__wspawnve(int m, const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(m, p, a, e, false); }
static CDECL intptr_t tt__wspawnvp(int m, const WCHAR *p, const WCHAR *const *a) { return spawn_w(m, p, a, NULL, true); }
static CDECL intptr_t tt__wspawnvpe(int m, const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(m, p, a, e, true); }
static CDECL intptr_t tt__spawnv(int m, const char *p, const char *const *a) { return spawn_a(m, p, a, NULL, false); }
static CDECL intptr_t tt__spawnve(int m, const char *p, const char *const *a, const char *const *e) { return spawn_a(m, p, a, e, false); }
static CDECL intptr_t tt__spawnvp(int m, const char *p, const char *const *a) { return spawn_a(m, p, a, NULL, true); }
static CDECL intptr_t tt__spawnvpe(int m, const char *p, const char *const *a, const char *const *e) { return spawn_a(m, p, a, e, true); }
/* the l variants: argument lists ending with NULL (and the environment after it for le/lpe) */
static CDECL intptr_t tt__spawnl(int m, const char *p, const char *a0, ...)
{
    const char *args[256]; int n = 0; args[n++] = a0;
    tt_va_list ap; tt_va_start(ap, a0);
    while (n < 255 && (args[n] = __builtin_va_arg(ap, const char *))) n++;
    tt_va_end(ap); args[n] = NULL;
    return spawn_a(m, p, args, NULL, false);
}
static CDECL intptr_t tt__spawnlp(int m, const char *p, const char *a0, ...)
{
    const char *args[256]; int n = 0; args[n++] = a0;
    tt_va_list ap; tt_va_start(ap, a0);
    while (n < 255 && (args[n] = __builtin_va_arg(ap, const char *))) n++;
    tt_va_end(ap); args[n] = NULL;
    return spawn_a(m, p, args, NULL, true);
}
static CDECL intptr_t tt__cwait(int *status, intptr_t h, int action)
{
    (void)action;
    if (((crt_wait_t)tt_builtin_lookup("kernel32", "WaitForSingleObject"))((HANDLE)h, 0xFFFFFFFF) != 0) { errno = ECHILD; return -1; }
    DWORD code = 0;
    ((crt_gec_t)tt_builtin_lookup("kernel32", "GetExitCodeProcess"))((HANDLE)h, &code);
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
extern "C" void tt_crt_invalid_parameter(void);
static std::u16string crt_comspec(void)
{
    char *v = tt_env_get("ComSpec");
    std::u16string r = u"cmd.exe";
    if (v && *v) { WCHAR *w = tt_u2w(v, -1); r = (const char16_t *)w; free(w); }
    free(v);
    return r;
}
static bool crt_comspec_exists(const std::u16string &cs)
{
    typedef DWORD (WINAPI *sp_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    WCHAR b[4];
    return ((sp_t)tt_builtin_lookup("kernel32", "SearchPathW"))(NULL, (const WCHAR *)cs.c_str(), NULL, 4, b, NULL) != 0;
}
static int system_w(const WCHAR *cmd)
{
    std::u16string cs = crt_comspec();
    if (!cmd) { if (crt_comspec_exists(cs)) return 1; errno = ENOENT; return 0; }
    const WCHAR *argv[] = { (const WCHAR *)cs.c_str(), (const WCHAR *)u"/c", cmd, NULL };
    int r = (int)spawn_w(0 /* _P_WAIT */, argv[0], argv, NULL, true);
    if (r == -1 && (errno == ENOENT || errno == EACCES) && cs != u"cmd.exe") {   /* as the CRT: cmd.exe on the search path */
        argv[0] = (const WCHAR *)u"cmd.exe";
        r = (int)spawn_w(0, argv[0], argv, NULL, true);
    }
    return r;
}
static CDECL int tt__wsystem(const WCHAR *c) { return system_w(c); }
static CDECL int tt_system(const char *c) { WCHAR *w = c ? tt_acp2w(c, -1) : NULL; int r = system_w(w); free(w); return r; }   /* the ANSI code page */

struct popen_ent { void *file; HANDLE proc; };
static std::vector<popen_ent> popen_list;
static pthread_mutex_t popen_lock = PTHREAD_MUTEX_INITIALIZER;
static void *popen_w(const WCHAR *cmd, const WCHAR *mode)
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
    HANDLE r, w;
    /* one _popen at a time from pipe creation to the close of the child's end: a concurrent child must not
     * inherit this one's end (bug: a reader then waited for both children to end) */
    pthread_mutex_lock(&popen_lock);
    if (!((cpipe_t)tt_builtin_lookup("kernel32", "CreatePipe"))(&r, &w, NULL, 0)) { pthread_mutex_unlock(&popen_lock); errno = EMFILE; return NULL; }
    HANDLE child = rd ? w : r, parent = rd ? r : w;
    ((shi_t)tt_builtin_lookup("kernel32", "SetHandleInformation"))(child, 1 /* HANDLE_FLAG_INHERIT */, 1);
    gsh_t gsh = (gsh_t)tt_builtin_lookup("kernel32", "GetStdHandle");
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    si.flags = 0x100 /* STARTF_USESTDHANDLES */;
    si.in = rd ? gsh((DWORD)-10) : child; si.out = rd ? child : gsh((DWORD)-11); si.err = gsh((DWORD)-12);
    std::u16string cs = crt_comspec(), line = cs + u" /c " + (const char16_t *)cmd;
    std::vector<char16_t> buf(line.begin(), line.end()); buf.push_back(0);
    bool has_sep = cs.find_first_of(u"\\/:") != std::u16string::npos;
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    crt_cp_t cp = (crt_cp_t)tt_builtin_lookup("kernel32", "CreateProcessW");
    BOOL ok = cp(has_sep ? (LPCWSTR)cs.c_str() : NULL, (LPWSTR)buf.data(), NULL, NULL, TRUE, 0x400, NULL, NULL, &si, &pi);
    int cp_errno = ok ? 0 : spawn_errno();
    tt_CloseHandle(child);
    pthread_mutex_unlock(&popen_lock);
    if (!ok) { tt_CloseHandle(parent); errno = cp_errno; return NULL; }
    tt_CloseHandle(pi.t);
    int fd = ((int (CDECL *)(intptr_t, int))tt_builtin_lookup("msvcrt", "_open_osfhandle"))((intptr_t)parent, (rd ? 0 : 1) | (bin ? 0x8000 : 0x4000));
    void *f = fd < 0 ? NULL : ((void *(CDECL *)(int, const char *))tt_builtin_lookup("msvcrt", "_fdopen"))(fd, rd ? (bin ? "rb" : "rt") : (bin ? "wb" : "wt"));
    if (!f) {
        if (fd >= 0) ((int (CDECL *)(int))tt_builtin_lookup("msvcrt", "_close"))(fd); else tt_CloseHandle(parent);
        tt_CloseHandle(pi.p);
        errno = EMFILE;
        return NULL;
    }
    pthread_mutex_lock(&popen_lock);
    popen_list.push_back({ f, pi.p });
    pthread_mutex_unlock(&popen_lock);
    return f;
}
static CDECL void *tt__wpopen(const WCHAR *c, const WCHAR *m) { return popen_w(c, m); }
static CDECL void *tt__popen(const char *c, const char *m)
{
    WCHAR *wc = c ? tt_acp2w(c, -1) : NULL, *wm = m ? tt_u2w(m, -1) : NULL;   /* the command: the ANSI code page */
    void *f = popen_w(wc, wm);
    free(wc); free(wm);
    return f;
}
static CDECL int tt__pclose(void *f)
{
    if (!f) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    HANDLE proc = NULL;
    pthread_mutex_lock(&popen_lock);
    for (size_t i = 0; i < popen_list.size(); i++) if (popen_list[i].file == f) { proc = popen_list[i].proc; popen_list.erase(popen_list.begin() + (long)i); break; }
    pthread_mutex_unlock(&popen_lock);
    if (!proc) { errno = EBADF; return -1; }                                   /* not a _popen stream */
    ((int (CDECL *)(void *))tt_builtin_lookup("msvcrt", "fclose"))(f);
    ((crt_wait_t)tt_builtin_lookup("kernel32", "WaitForSingleObject"))(proc, 0xFFFFFFFF);
    DWORD code = 0;
    ((crt_gec_t)tt_builtin_lookup("kernel32", "GetExitCodeProcess"))(proc, &code);
    tt_CloseHandle(proc);
    return (int)code;
}
/* _exec*: _spawn* with _P_OVERLAY (the process ends with 0 once the program started); -1 and errno when
 * the program cannot be started (bug: none existed) */
static CDECL intptr_t tt__execv(const char *p, const char *const *a) { return spawn_a(2, p, a, NULL, false); }
static CDECL intptr_t tt__execve(const char *p, const char *const *a, const char *const *e) { return spawn_a(2, p, a, e, false); }
static CDECL intptr_t tt__execvp(const char *p, const char *const *a) { return spawn_a(2, p, a, NULL, true); }
static CDECL intptr_t tt__execvpe(const char *p, const char *const *a, const char *const *e) { return spawn_a(2, p, a, e, true); }
static CDECL intptr_t tt__wexecv(const WCHAR *p, const WCHAR *const *a) { return spawn_w(2, p, a, NULL, false); }
static CDECL intptr_t tt__wexecve(const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(2, p, a, e, false); }
static CDECL intptr_t tt__wexecvp(const WCHAR *p, const WCHAR *const *a) { return spawn_w(2, p, a, NULL, true); }
static CDECL intptr_t tt__wexecvpe(const WCHAR *p, const WCHAR *const *a, const WCHAR *const *e) { return spawn_w(2, p, a, e, true); }
#define EXEC_L(name, C, fn, search, env)                                                               \
    static CDECL intptr_t name(const C *p, const C *a0, ...)                                           \
    {                                                                                                  \
        const C *args[256]; int n = 0; args[n++] = a0;                                                 \
        tt_va_list ap; tt_va_start(ap, a0);                                                            \
        bool many = false;                                                                             \
        if (a0) for (const C *x; (x = __builtin_va_arg(ap, const C *)); ) { if (n < 255) args[n++] = x; else many = true; } \
        args[n] = NULL;                                                                                \
        const C *const *e = env ? __builtin_va_arg(ap, const C *const *) : NULL;                       \
        tt_va_end(ap);                                                                                 \
        if (many) { errno = E2BIG; return -1; }       /* all arguments read first: the environment follows them */ \
        return fn(2, p, args, e, search);                                                              \
    }
EXEC_L(tt__execl, char, spawn_a, false, false) EXEC_L(tt__execle, char, spawn_a, false, true)
EXEC_L(tt__execlp, char, spawn_a, true, false) EXEC_L(tt__execlpe, char, spawn_a, true, true)
EXEC_L(tt__wexecl, WCHAR, spawn_w, false, false) EXEC_L(tt__wexecle, WCHAR, spawn_w, false, true)
EXEC_L(tt__wexeclp, WCHAR, spawn_w, true, false) EXEC_L(tt__wexeclpe, WCHAR, spawn_w, true, true)

/* MS struct _stat64. MSVC aligns 64-bit members to 8 bytes on i386 too (GCC would use 4). */
typedef int64_t ms_i64 __attribute__((aligned(8)));
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; ms_i64 st_size, st_atime_, st_mtime_, st_ctime_; } ms_stat64;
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
static int64_t ft_to_time(const DWORD *ft) { uint64_t v = ((uint64_t)ft[1] << 32) | ft[0]; return v ? (int64_t)(v / 10000000ULL) - 11644473600LL : -1; }
static CDECL unsigned tt__getdrive(void);
/* _stat on a path, as Windows: GetFileAttributesEx's view of the file (read-only flag, Windows path
 * rules: trailing spaces do not count), "X:" alone is not a file, and msvcrt.dll (not the UCRT) refuses
 * a trailing slash except on a root ("C:\"). st_dev and st_rdev are the drive number (C: = 2). */
extern "C" int tt_crt_stat_path(const WCHAR *path, ms_stat64 *m, bool ucrt)
{
    if (!path || !m) { errno = EINVAL; return -1; }
    size_t n = 0; while (path[n]) n++;
    while (n && path[n - 1] == ' ') n--;
    if (n == 2 && path[1] == ':') { errno = ENOENT; return -1; }
    if (!ucrt && n >= 2 && path[n - 2] != ':' && (path[n - 1] == '\\' || path[n - 1] == '/')) { errno = ENOENT; return -1; }
    WCHAR *p = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    memcpy(p, path, n * sizeof(WCHAR)); p[n] = 0;
    struct { DWORD attrs; DWORD ftc[2], fta[2], ftw[2]; DWORD size_hi, size_lo; } fa;
    typedef BOOL (WINAPI *gfaex_t)(const WCHAR *, int, void *);
    static gfaex_t gfaex = (gfaex_t)tt_builtin_lookup("kernel32", "GetFileAttributesExW");
    BOOL ok = gfaex(p, 0 /* GetFileExInfoStandard */, &fa);
    if (!ok) { free(p); errno = ENOENT; return -1; }
    memset(m, 0, sizeof *m);
    WCHAR d = p[0] >= 'a' && p[0] <= 'z' ? (WCHAR)(p[0] - 32) : p[0];
    m->st_dev = m->st_rdev = (n >= 2 && p[1] == ':' && d >= 'A' && d <= 'Z') ? (uint32_t)(d - 'A') : tt__getdrive() - 1;
    bool dir = fa.attrs & 0x10;
    m->st_mode = win_mode(dir ? 0x4000 : 0x8000, fa.attrs & 0x01, dir || exec_ext(p, n));
    m->st_nlink = 1;
    m->st_size = dir ? 0 : (int64_t)(((uint64_t)fa.size_hi << 32) | fa.size_lo);
    m->st_mtime_ = ft_to_time(fa.ftw);
    m->st_atime_ = fa.fta[0] | fa.fta[1] ? ft_to_time(fa.fta) : m->st_mtime_;
    m->st_ctime_ = fa.ftc[0] | fa.ftc[1] ? ft_to_time(fa.ftc) : m->st_mtime_;
    free(p);
    return 0;
}
/* _fstat on a descriptor: pipes are _S_IFIFO and character devices _S_IFCHR with the descriptor as
 * st_dev/st_rdev and no permission bits; files have st_dev 0 */
extern "C" int tt_crt_fd_host_stat(int fd, struct stat *st, int *kind, int64_t *avail);   /* msvcrt_io.cpp */
extern "C" int tt_crt_stat_fd(int fd, ms_stat64 *m)
{
    if (!m) { errno = EINVAL; return -1; }
    struct stat s;
    int kind; int64_t avail;
    if (tt_crt_fd_host_stat(fd, &s, &kind, &avail)) return -1;
    memset(m, 0, sizeof *m);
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
    m->st_atime_ = s.st_atime; m->st_mtime_ = s.st_mtime; m->st_ctime_ = s.st_ctime;
    return 0;
}
static CDECL int tt__wstat64(const WCHAR *p, ms_stat64 *m) { return tt_crt_stat_path(p, m, false); }
static CDECL int tt__stat64(const char *p, ms_stat64 *m) { if (!p) { errno = EINVAL; return -1; } WCHAR *w = tt_acp2w(p, -1); int r = tt_crt_stat_path(w, m, false); free(w); return r; }
static CDECL int tt__fstat64(int fd, ms_stat64 *m) { return tt_crt_stat_fd(fd, m); }
/* _fstat32i64: 32-bit times, 64-bit size */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; ms_i64 st_size; int32_t st_atime_, st_mtime_, st_ctime_; } ms_stati64;
static_assert(sizeof(ms_stati64) == 48, "struct _stat32i64");
static CDECL int tt__fstat32i64(int fd, ms_stati64 *m)
{
    ms_stat64 t; int r = tt__fstat64(fd, &t);
    if (r) return r;
    memset(m, 0, sizeof *m);
    m->st_dev = t.st_dev; m->st_ino = t.st_ino; m->st_mode = t.st_mode; m->st_nlink = t.st_nlink; m->st_uid = t.st_uid; m->st_gid = t.st_gid;
    m->st_rdev = t.st_rdev; m->st_size = t.st_size;
    m->st_atime_ = (int32_t)t.st_atime_; m->st_mtime_ = (int32_t)t.st_mtime_; m->st_ctime_ = (int32_t)t.st_ctime_;
    return 0;
}

/* ------------------------------------------------------------------ errno / locks / startup */

/* errno is the host's thread-local errno: Titania's CRT functions report through it, and the program's
 * own "errno = 0; strtod(...); if (errno)" sees exactly what the call set (copying the host value
 * into a separate variable on every _errno() call handed programs stale errors from unrelated calls). */
static CDECL int *tt__errno(void) { return &errno; }
static CDECL int tt__get_errno(int *e) { *e = errno; return 0; }
static CDECL int tt__set_errno(int e) { errno = e; return 0; }
static __thread unsigned long crt_doserrno;
extern "C" unsigned long *tt_crt_doserrno(void) { return &crt_doserrno; }
static CDECL unsigned long *tt___doserrno(void) { return &crt_doserrno; }

static pthread_mutex_t crt_locks[64];
__attribute__((constructor)) static void locks_init(void)
{
    pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    for (int i = 0; i < 64; i++) pthread_mutex_init(&crt_locks[i], &a);
}
static CDECL void tt__lock(int n) { pthread_mutex_lock(&crt_locks[n & 63]); }
static CDECL void tt__unlock(int n) { pthread_mutex_unlock(&crt_locks[n & 63]); }
extern "C" void tt_crt_lock(int n) { tt__lock(n); }
extern "C" void tt_crt_unlock(int n) { tt__unlock(n); }
/* for the flush at process exit: no waiting; *owner: the Linux thread that holds it (0: none seen). The owner is
 * read from glibc's mutex layout (__data.__owner, the holder's tid for every mutex kind since NPTL), like the
 * mutex kinds process.cpp's region filter reads: fine on glibc, the only libc Titania builds against. */
extern "C" bool tt_crt_trylock(int n, pid_t *owner)
{
    pthread_mutex_t *m = &crt_locks[n & 63];
    if (pthread_mutex_trylock(m) == 0) return true;
    *owner = (pid_t)__atomic_load_n(&m->__data.__owner, __ATOMIC_RELAXED);
    return false;
}
/* another thread holds lock n (it may be stopped there); the calling thread does not wait */
extern "C" bool tt_crt_lock_busy(int n)
{
    if (pthread_mutex_trylock(&crt_locks[n & 63])) return true;
    pthread_mutex_unlock(&crt_locks[n & 63]);
    return false;
}

static char **crt_environ, **crt_initenv;
static WCHAR **crt_wenviron, **crt_winitenv;
static int crt_argc; static char **crt_argv; static WCHAR **crt_wargv;
static char *crt_acmdln; static WCHAR *crt_wcmdln;
static unsigned crt_app_type;

static void build_env(void)
{
    if (crt_environ) return;
    extern char **tt_env; extern int tt_env_n;
    crt_environ = ((char**)calloc(tt_env_n + 1, sizeof(char *)));
    crt_wenviron = ((WCHAR**)calloc(tt_env_n + 1, sizeof(WCHAR *)));
    for (int i = 0; i < tt_env_n; i++) { crt_environ[i] = tt_u2a(tt_env[i], -1, tt_acp); crt_wenviron[i] = tt_u2w(tt_env[i], -1); }   /* _environ: ANSI */
    crt_initenv = crt_environ; crt_winitenv = crt_wenviron;
}
extern "C" void tt_crt_io_init(void);   /* msvcrt_io.cpp: the standard descriptors and streams before main */
static void build_pgmptr(void);
static void build_args(void)
{
    tt_crt_io_init();
    build_pgmptr();
    if (crt_argv) return;
    crt_argc = tt_argc;
    crt_argv = ((char**)calloc(tt_argc + 1, sizeof(char *)));
    crt_wargv = ((WCHAR**)calloc(tt_argc + 1, sizeof(WCHAR *)));
    /* argv and _acmdln in the ANSI code page */
    extern char *tt_cmdline_acp(void);
    for (int i = 0; i < tt_argc; i++) { crt_argv[i] = tt_cp_is_utf8(tt_acp) ? tt_argv[i] : tt_u2a(tt_argv[i], -1, tt_acp); crt_wargv[i] = tt_u2w(tt_argv[i], -1); }
    crt_acmdln = tt_cmdline_acp(); crt_wcmdln = tt_cmdline_w;
}

static CDECL int tt___getmainargs(int *argc, char ***argv, char ***env, int glob, void *si)
{ (void)glob; (void)si; build_args(); build_env(); *argc = crt_argc; *argv = crt_argv; *env = crt_environ; return 0; }
static CDECL int tt___wgetmainargs(int *argc, WCHAR ***argv, WCHAR ***env, int glob, void *si)
{ (void)glob; (void)si; build_args(); build_env(); *argc = crt_argc; *argv = crt_wargv; *env = crt_wenviron; return 0; }
static CDECL void tt___set_app_type(int t) { crt_app_type = (unsigned)t; }
static CDECL void tt__set_app_type(int t) { crt_app_type = (unsigned)t; }
static CDECL void tt___setusermatherr(void *f) { (void)f; }
static CDECL void tt__setusermatherr(void *f) { (void)f; }
typedef void (CDECL *vfn)(void);
typedef int (CDECL *ifn)(void);
static CDECL void tt__initterm(vfn *b, vfn *e) { for (; b < e; b++) if (*b) (*b)(); }
static CDECL int tt__initterm_e(ifn *b, ifn *e) { for (; b < e; b++) if (*b) { int r = (*b)(); if (r) return r; } return 0; }
static CDECL void tt__amsg_exit(int n) { tt_log("CRT runtime error R60%02d\n", n); tt_exit_process(255); }
static CDECL char ***tt___p__environ(void) { build_env(); return &crt_environ; }
static CDECL WCHAR ***tt___p__wenviron(void) { build_env(); return &crt_wenviron; }
static CDECL int *tt___p___argc(void) { build_args(); return &crt_argc; }
static CDECL char ***tt___p___argv(void) { build_args(); return &crt_argv; }
static CDECL WCHAR ***tt___p___wargv(void) { build_args(); return &crt_wargv; }
static CDECL char **tt___p__acmdln(void) { build_args(); return &crt_acmdln; }
static CDECL WCHAR **tt___p__wcmdln(void) { build_args(); return &crt_wcmdln; }
static CDECL int tt__configure_narrow_argv(int m) { (void)m; build_args(); return 0; }
static CDECL int tt__configure_wide_argv(int m) { (void)m; build_args(); return 0; }
static CDECL int tt__initialize_narrow_environment(void) { build_env(); return 0; }
static CDECL int tt__initialize_wide_environment(void) { build_env(); return 0; }
static CDECL char **tt__get_initial_narrow_environment(void) { build_env(); return crt_environ; }
static CDECL WCHAR **tt__get_initial_wide_environment(void) { build_env(); return crt_wenviron; }
static int mb_cur_max_var = 1;   /* __mb_cur_max: the data export older programs read */
/* the program's path (GetModuleFileName of the exe) and the Windows version Titania reports
 * (kernel32's GetVersionEx: 10.0.19045): msvcrt.dll's _pgmptr/_wpgmptr, _winver, _winmajor,
 * _winminor, _osver, _osplatform and their i386 __p__ accessors */
extern "C" void tt_crt_invalid_parameter(void);
static char *crt_pgmptr; static WCHAR *crt_wpgmptr;
static unsigned crt_winmajor = 10, crt_winminor = 0, crt_winver = 10 << 8, crt_osver = 19045, crt_osplatform = 2;
static void build_pgmptr(void)
{
    if (__atomic_load_n(&crt_wpgmptr, __ATOMIC_ACQUIRE)) return;
    typedef DWORD (WINAPI *gmfn_t)(HMODULE, WCHAR *, DWORD);
    WCHAR *w = (WCHAR *)calloc(32768, sizeof(WCHAR));
    if (!w) return;
    DWORD n = ((gmfn_t)tt_builtin_lookup("kernel32", "GetModuleFileNameW"))(NULL, w, 32768);
    w[n < 32768 ? n : 32767] = 0;
    char *a = tt_w2acp(w, -1);   /* _pgmptr: the ANSI code page */
    WCHAR *expected = NULL;
    if (__atomic_compare_exchange_n(&crt_wpgmptr, &expected, w, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) __atomic_store_n(&crt_pgmptr, a, __ATOMIC_RELEASE);
    else { free(w); free(a); }
}
static CDECL char **tt___p__pgmptr(void) { build_pgmptr(); return &crt_pgmptr; }
static CDECL WCHAR **tt___p__wpgmptr(void) { build_pgmptr(); return &crt_wpgmptr; }
static CDECL int tt__get_pgmptr(char **p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_pgmptr(); *p = crt_pgmptr; return 0; }
static CDECL int tt__get_wpgmptr(WCHAR **p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_pgmptr(); *p = crt_wpgmptr; return 0; }
static CDECL unsigned *tt___p__winver(void) { return &crt_winver; }
static CDECL unsigned *tt___p__winmajor(void) { return &crt_winmajor; }
static CDECL unsigned *tt___p__winminor(void) { return &crt_winminor; }
static CDECL unsigned *tt___p__osver(void) { return &crt_osver; }
#define CRT_GETTER(name, var) static CDECL int tt_##name(unsigned *v) { if (!v) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } *v = var; return 0; }
CRT_GETTER(_get_winver, crt_winver) CRT_GETTER(_get_winmajor, crt_winmajor) CRT_GETTER(_get_winminor, crt_winminor)
CRT_GETTER(_get_osver, crt_osver) CRT_GETTER(_get_osplatform, crt_osplatform)
#undef CRT_GETTER
static CDECL char ***tt___p___initenv(void) { build_env(); return &crt_initenv; }
static CDECL WCHAR ***tt___p___winitenv(void) { build_env(); return &crt_winitenv; }
static CDECL int *tt___p___mb_cur_max(void) { return &mb_cur_max_var; }
/* _get_environ/_get_wenviron: the current environment block pointer */
static CDECL int tt__get_environ(char ***p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_env(); *p = crt_environ; return 0; }
static CDECL int tt__get_wenviron(WCHAR ***p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_env(); *p = crt_wenviron; return 0; }
static CDECL int tt_mbtowc(WCHAR *d, const char *s, size_t n);
static CDECL size_t tt_mbstowcs(WCHAR *d, const char *s, size_t n);
static CDECL size_t tt_wcstombs(char *d, const WCHAR *s, size_t n);
static CDECL int tt_wctomb(char *d, WCHAR c);
static CDECL int tt__set_error_mode(int m) { (void)m; return 0; }
/* invalid parameter handlers: the thread-local one (_set_thread_local_invalid_parameter_handler) wins,
 * then the global one; without either, the call returns and the function reports EINVAL */
typedef void (CDECL *ip_handler_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
static void *crt_ip_handler;
extern "C" void *tt_crt_tl_ip_handler(void);
static CDECL void *tt__set_invalid_parameter_handler(void *h) { return __atomic_exchange_n(&crt_ip_handler, h, __ATOMIC_ACQ_REL); }
static CDECL void *tt__get_invalid_parameter_handler(void) { return __atomic_load_n(&crt_ip_handler, __ATOMIC_ACQUIRE); }
static CDECL void tt__invalid_parameter(const WCHAR *expr, const WCHAR *func, const WCHAR *file, unsigned line, uintptr_t r)
{
    void *h = tt_crt_tl_ip_handler();
    if (!h) h = __atomic_load_n(&crt_ip_handler, __ATOMIC_ACQUIRE);
    if (h) ((ip_handler_t)h)(expr, func, file, line, r);
    else TT_TRACE("CRT invalid parameter\n");
}
static CDECL void tt__invalid_parameter_noinfo(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); }
extern "C" void tt_crt_invalid_parameter(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); }
/* the handler runs, then the process ends as _invoke_watson ends it: __fastfail(FAST_FAIL_INVALID_ARG),
 * STATUS_STACK_BUFFER_OVERRUN (bug: no handler call, and STATUS_INVALID_PARAMETER) */
static CDECL void tt__invalid_parameter_noinfo_noreturn(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); tt_log("CRT invalid parameter (noreturn)\n"); tt_exit_process(0xC0000409); }
static CDECL void tt__invoke_watson(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; tt_exit_process(0xC0000409); }
static CDECL int tt__crt_debugger_hook(int x) { return x; }
static CDECL int tt__fpclass(double x) { switch (fpclassify(x)) { case FP_NAN: return 2; case FP_INFINITE: return signbit(x) ? 4 : 0x200; case FP_ZERO: return signbit(x) ? 0x20 : 0x40; case FP_SUBNORMAL: return signbit(x) ? 0x10 : 0x80; default: return signbit(x) ? 8 : 0x100; } }
static CDECL int tt__isnan(double x) { return isnan(x); }
static CDECL int tt__finite(double x) { return isfinite(x); }

/* exit handling */
static vfn exit_fns[256]; static int n_exit_fns;
static pthread_mutex_t exit_lock = PTHREAD_MUTEX_INITIALIZER;
static CDECL vfn tt__onexit(vfn f) { pthread_mutex_lock(&exit_lock); if (n_exit_fns < 256) exit_fns[n_exit_fns++] = f; pthread_mutex_unlock(&exit_lock); return f; }
static CDECL int tt_atexit(vfn f) { return tt__onexit(f) ? 0 : -1; }
static CDECL int tt__crt_atexit(vfn f) { return tt_atexit(f); }
static CDECL int tt__crt_at_quick_exit(vfn f) { (void)f; return 0; }
static void run_exit_fns(void)
{
    for (;;) {
        pthread_mutex_lock(&exit_lock);
        if (!n_exit_fns) { pthread_mutex_unlock(&exit_lock); break; }
        vfn f = exit_fns[--n_exit_fns];
        pthread_mutex_unlock(&exit_lock);
        f();
    }
}
static CDECL void tt__cexit(void) { run_exit_fns(); fflush(NULL); }
static CDECL void tt__c_exit(void) { fflush(NULL); }
/* exit flushes the streams and waits for a slow reader as long as it takes, as on Windows; everything after
 * that is under the exit watchdog */
static CDECL void __attribute__((noreturn)) tt_exit(int c) { run_exit_fns(); { extern void tt_crt_flush_all_exit(int mode); tt_crt_flush_all_exit(0); } tt_exit_process(c); }
static CDECL void __attribute__((noreturn)) tt__exit(int c) { tt_exit_process(c); }
static CDECL void __attribute__((noreturn)) tt_quick_exit(int c) { tt_exit_process(c); }
static CDECL void __attribute__((noreturn)) tt_abort(void) { tt_log("abort() called by application\n"); tt_exit_process(3); }
typedef void (CDECL *terminate_t)(void);
static terminate_t terminate_handler;
/* terminate(): the set_terminate handler first, then abort, as the C++ runtime does */
static CDECL void __attribute__((noreturn)) tt_terminate(void)
{
    if (terminate_handler) terminate_handler();
    tt_log("terminate() called by application\n");
    tt_exit_process(3);
}
typedef struct { vfn *first, *last, *end; } onexit_table;
static CDECL int tt__initialize_onexit_table(onexit_table *t) { if (!t) return -1; t->first = t->last = t->end = NULL; return 0; }
static CDECL int tt__register_onexit_function(onexit_table *t, vfn f)
{
    if (!t) return -1;
    if (t->last == t->end) {
        size_t n = t->first ? (size_t)(t->end - t->first) : 0, nn = n ? n * 2 : 32;
        vfn *b = ((void (CDECL **)())realloc(t->first, nn * sizeof(vfn)));
        t->last = b + (t->first ? t->last - t->first : 0); t->first = b; t->end = b + nn;
    }
    *t->last++ = f;
    return 0;
}
static CDECL int tt__execute_onexit_table(onexit_table *t) { if (!t || !t->first) return 0; for (vfn *p = t->last; p-- > t->first; ) if (*p) (*p)(); free(t->first); t->first = t->last = t->end = NULL; return 0; }
static CDECL void tt__register_thread_local_exe_atexit_callback(void *cb) { (void)cb; }
static CDECL int tt__seh_filter_exe(unsigned code, void *ep) { (void)code; (void)ep; return 0; }
static CDECL int tt__seh_filter_dll(unsigned code, void *ep) { (void)code; (void)ep; return 0; }

static void *sig_handlers[32];
static CDECL void *tt_signal(int sig, void *h) { if (sig < 0 || sig >= 32) return (void *)-1; void *o = sig_handlers[sig]; sig_handlers[sig] = h; return o; }
static CDECL int tt_raise(int sig) { void (CDECL *h)(int) = (void (CDECL *)(int))(sig >= 0 && sig < 32 ? sig_handlers[sig] : NULL); if ((uintptr_t)h > 1) { h(sig); return 0; } if (sig == 22 /* SIGABRT */) tt_abort(); return 0; }
static CDECL void *tt___pxcptinfoptrs(void) { static __thread void *p; return &p; }

/* ------------------------------------------------------------------ memory */

/* the CRT heap is the process heap (tt_heap_*, see kernel32.cpp), as in the UCRT and modern msvcrt */
/* _set_new_handler / _set_new_mode: with new mode 1, malloc, calloc and realloc call the new handler
 * when they fail and retry while it returns nonzero (the UCRT's _callnewh loop; bug: _callnewh,
 * _set_new_mode and _query_new_mode were stubs) */
typedef int (CDECL *new_handler_t)(size_t);
static new_handler_t new_handler;
static int new_mode;
static CDECL int tt__callnewh(size_t n)
{
    new_handler_t h = __atomic_load_n(&new_handler, __ATOMIC_ACQUIRE);
    return h && h(n) ? 1 : 0;
}
static CDECL int tt__query_new_mode(void) { return __atomic_load_n(&new_mode, __ATOMIC_RELAXED); }
static CDECL int tt__set_new_mode(int m)
{
    if (m != 0 && m != 1) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    return __atomic_exchange_n(&new_mode, m, __ATOMIC_ACQ_REL);
}
static CDECL new_handler_t tt__set_new_handler(new_handler_t h) { return __atomic_exchange_n(&new_handler, h, __ATOMIC_ACQ_REL); }
static CDECL new_handler_t tt__query_new_handler(void) { return __atomic_load_n(&new_handler, __ATOMIC_ACQUIRE); }
/* the cold path of a failed allocation: the new handler under new mode 1, else ENOMEM */
static __attribute__((noinline)) CDECL void *alloc_failed(void *old, size_t n, bool zero)
{
    /* sizes above _HEAP_MAXREQ fail without the handler, as in the UCRT (bug: a handler that always
     * returns nonzero turned malloc(-1) into an endless loop) */
    const size_t heap_maxreq = (size_t)-1 & ~(size_t)0x1F;
    while (n <= heap_maxreq && __atomic_load_n(&new_mode, __ATOMIC_RELAXED) && tt__callnewh(n)) {
        void *p = old ? tt_heap_realloc(old, n, false) : tt_heap_alloc(n ? n : 1, zero);
        if (p) return p;
    }
    errno = ENOMEM;
    return NULL;
}
static CDECL void *tt_malloc(size_t n) { void *p = tt_heap_alloc(n ? n : 1, false); return p ? p : alloc_failed(NULL, n, false); }
static CDECL void *tt_calloc(size_t a, size_t b)
{
    size_t n;
    if (__builtin_mul_overflow(a, b, &n)) { errno = ENOMEM; return NULL; }
    void *p = tt_heap_alloc(n ? n : 1, true); return p ? p : alloc_failed(NULL, n, true);
}
static CDECL void *tt_realloc(void *p, size_t n) { if (!n && p) { tt_heap_free(p); return NULL; } void *q = tt_heap_realloc(p, n, false); return q ? q : alloc_failed(p, n, false); }
static CDECL void tt_free(void *p) { tt_heap_free(p); }
static CDECL size_t tt__msize(void *p) { return tt_heap_size(p); }
static CDECL void *tt__recalloc(void *p, size_t a, size_t b) { size_t n; if (__builtin_mul_overflow(a, b, &n)) { errno = ENOMEM; return NULL; } return tt_heap_realloc(p, n ? n : 1, true); }
static CDECL void *tt__expand(void *p, size_t n) { size_t s = tt_heap_size(p); return s != (size_t)-1 && n <= s ? p : NULL; }
/* aligned blocks keep the original pointer just below the returned block so _aligned_free
 * and _aligned_realloc work on any alignment */
static CDECL void *tt__aligned_malloc(size_t n, size_t al)
{
    if (al < 16) al = 16;
    uint8_t *raw = ((uint8_t*)malloc(n + al + 16));
    if (!raw) return NULL;
    uint8_t *p = (uint8_t *)(((uintptr_t)raw + 16 + al - 1) & ~(al - 1));
    ((void **)p)[-1] = raw; ((size_t *)p)[-2] = n;
    return p;
}
static CDECL void tt__aligned_free(void *p) { if (p) free(((void **)p)[-1]); }
static CDECL void *tt__aligned_realloc(void *p, size_t n, size_t al)
{
    if (!p) return tt__aligned_malloc(n, al);
    if (!n) { tt__aligned_free(p); return NULL; }
    void *q = tt__aligned_malloc(n, al);
    if (q) { size_t old = ((size_t *)p)[-2]; memcpy(q, p, old < n ? old : n); tt__aligned_free(p); }
    return q;
}
static CDECL size_t tt__aligned_msize(void *p, size_t al, size_t off) { (void)al; (void)off; return ((size_t *)p)[-2]; }
static CDECL void *tt__malloc_base(size_t n) { return tt_malloc(n); }
static CDECL void tt__free_base(void *p) { free(p); }
static CDECL void *tt__calloc_base(size_t a, size_t b) { return tt_calloc(a, b); }
static CDECL void *tt__realloc_base(void *p, size_t n) { return tt_realloc(p, n); }
static CDECL int tt__heapchk(void) { return -2; /* _HEAPOK */ }
/* _resetstkoflw: puts the stack's guard back after a handled stack overflow (kernel32.cpp); 0 while still too deep */
extern int tt_stack_guard_reset(void);
static CDECL int tt__resetstkoflw(void) { return tt_stack_guard_reset(); }

static CDECL void *tt_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
static CDECL void *tt_memmove(void *d, const void *s, size_t n) { return memmove(d, s, n); }
static CDECL void *tt_memset(void *d, int c, size_t n) { return memset(d, c, n); }
static CDECL int tt_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
static CDECL void *tt_memchr(const void *s, int c, size_t n) { return ((void*)memchr(s, c, n)); }
static CDECL int tt__memicmp(const void *a, const void *b, size_t n) { const unsigned char *x = ((const unsigned char*)a), *y = ((const unsigned char*)b); for (size_t i = 0; i < n; i++) { int c = tolower(x[i]) - tolower(y[i]); if (c) return c; } return 0; }

/* ------------------------------------------------------------------ narrow strings */

static CDECL size_t tt_strlen(const char *s) { return strlen(s); }
static CDECL size_t tt_strnlen(const char *s, size_t n) { return strnlen(s, n); }
/* _stricmp/_strnicmp: ASCII case folding on unsigned bytes in every locale -- Titania's narrow ctype is the
 * "C" one in every locale (multibyte text is UTF-8, whose bytes above 0x7F have no case), which is what the
 * CRT's per-byte _tolower_l gives a UTF-8 locale on Windows. glibc's strcasecmp in the host's "C" locale
 * does exactly that. NULL: the invalid-parameter handler, EINVAL, _NLSCMPERROR (bug: it crashed). */
constexpr int NLSCMPERROR = 2147483647;
static __attribute__((noinline)) CDECL int stricmp_null(void) { tt_crt_invalid_parameter(); errno = EINVAL; return NLSCMPERROR; }
static CDECL int tt__stricmp(const char *a, const char *b) { if (__builtin_expect(!a || !b, 0)) return stricmp_null(); return strcasecmp(a, b); }
static CDECL int tt__strnicmp(const char *a, const char *b, size_t n) { if (__builtin_expect(!a || !b, 0)) return stricmp_null(); return strncasecmp(a, b, n); }
static CDECL int tt__stricmp_l(const char *a, const char *b, void *l) { (void)l; return tt__stricmp(a, b); }
static CDECL int tt__strnicmp_l(const char *a, const char *b, size_t n, void *l) { (void)l; return tt__strnicmp(a, b, n); }
static CDECL char *tt_strcpy(char *d, const char *s) { return strcpy(d, s); }
static CDECL char *tt_strncpy(char *d, const char *s, size_t n) { return strncpy(d, s, n); }
static CDECL char *tt_strcat(char *d, const char *s) { return strcat(d, s); }
static CDECL char *tt_strncat(char *d, const char *s, size_t n) { return strncat(d, s, n); }
static CDECL char *tt_strchr(const char *s, int c) { return ((char*)strchr(s, c)); }
static CDECL char *tt_strrchr(const char *s, int c) { return ((char*)strrchr(s, c)); }
static CDECL char *tt_strstr(const char *s, const char *n) { return ((char*)strstr(s, n)); }
static CDECL char *tt_strpbrk(const char *s, const char *a) { return ((char*)strpbrk(s, a)); }
static CDECL size_t tt_strspn(const char *s, const char *a) { return strspn(s, a); }
static CDECL size_t tt_strcspn(const char *s, const char *a) { return strcspn(s, a); }
static CDECL char *tt_strtok(char *s, const char *d) { static __thread char *save; return strtok_r(s, d, &save); }
static CDECL char *tt_strtok_s(char *s, const char *d, char **ctx) { return strtok_r(s, d, ctx); }
static CDECL char *tt__strdup(const char *s) { return s ? strdup(s) : NULL; }
/* _strlwr/_strupr: ASCII letters (the "C" locale; Titania's narrow strings are UTF-8, whose other bytes
 * keep their case), and only the bytes that change are written: a string literal that is already in
 * the case passes. The _s forms refuse a missing or unterminated buffer (EINVAL; unterminated empties
 * it). (bugs: every byte was written, and _strlwr_s read through NULL and ignored the size) */
static void ascii_case(char *s, size_t n, bool upper)
{
    for (size_t i = 0; i < n && s[i]; i++) {
        char c = s[i];
        if (upper ? (c >= 'a' && c <= 'z') : (c >= 'A' && c <= 'Z')) s[i] = (char)(c ^ 0x20);
    }
}
static CDECL char *tt__strlwr(char *s) { if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; } ascii_case(s, (size_t)-1, false); return s; }
static CDECL char *tt__strupr(char *s) { if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; } ascii_case(s, (size_t)-1, true); return s; }
static int str_case_s(char *s, size_t n, bool upper)
{
    if (!s || !n) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (strnlen(s, n) == n) { s[0] = 0; tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    ascii_case(s, n, upper);
    return 0;
}
static CDECL int tt__strlwr_s(char *s, size_t n) { return str_case_s(s, n, false); }
static CDECL int tt__strupr_s(char *s, size_t n) { return str_case_s(s, n, true); }
static CDECL int tt__strlwr_s_l(char *s, size_t n, void *l) { (void)l; return str_case_s(s, n, false); }
static CDECL int tt__strupr_s_l(char *s, size_t n, void *l) { (void)l; return str_case_s(s, n, true); }
static CDECL char *tt__strlwr_l(char *s, void *l) { (void)l; return tt__strlwr(s); }
static CDECL char *tt__strupr_l(char *s, void *l) { (void)l; return tt__strupr(s); }
static CDECL char *tt__strrev(char *s) { size_t n = strlen(s); for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; } return s; }
static CDECL char *tt_strerror(int e) { return strerror(e); }
static CDECL int tt_strerror_s(char *b, size_t n, int e) { snprintf(b, n, "%s", strerror(e)); return 0; }

static CDECL int tt_tolower(int c) { return tolower(c); }
static CDECL int tt_toupper(int c) { return toupper(c); }
static CDECL int tt__tolower(int c) { return c - 'A' + 'a'; }
static CDECL int tt__toupper(int c) { return c - 'a' + 'A'; }
static CDECL int tt_isalpha(int c) { return isalpha(c); }
static CDECL int tt_isdigit(int c) { return isdigit(c); }
static CDECL int tt_isalnum(int c) { return isalnum(c); }
static CDECL int tt_isspace(int c) { return isspace(c); }
static CDECL int tt_isupper(int c) { return isupper(c); }
static CDECL int tt_islower(int c) { return islower(c); }
static CDECL int tt_isxdigit(int c) { return isxdigit(c); }
static CDECL int tt_ispunct(int c) { return ispunct(c); }
static CDECL int tt_isprint(int c) { return isprint(c); }
static CDECL int tt_isgraph(int c) { return isgraph(c); }
static CDECL int tt_iscntrl(int c) { return iscntrl(c); }
static CDECL int tt_isblank(int c) { return isblank(c); }
static CDECL int tt__isctype(int c, int m) { int r = 0; if (isupper(c)) r |= 1; if (islower(c)) r |= 2; if (isdigit(c)) r |= 4; if (isspace(c)) r |= 8; if (ispunct(c)) r |= 0x10; if (iscntrl(c)) r |= 0x20; if (c == ' ') r |= 0x40; if (isxdigit(c)) r |= 0x80; if (isalpha(c)) r |= 0x100; return r & m; }
static WORD ctype_tab[257];
__attribute__((constructor)) static void ctype_init(void) { for (int c = 0; c < 256; c++) ctype_tab[c + 1] = (WORD)tt__isctype(c, 0x1FF); }
static WORD *ctype_ptr = ctype_tab + 1;
/* _pwctype: the wide classes of U+0000..U+00FF (Unicode, as msvcrt.dll's table) */
static WORD wctype_tab[257];
__attribute__((constructor)) static void wctype_init(void)
{
    for (int c = 0; c < 256; c++) {
        WORD v;
        if (c < 0x80) v = ctype_tab[c + 1];
        else if (c < 0xA0) v = 0x20;                                       /* C1 controls */
        else if (c == 0xA0) v = 0x08;                                      /* no-break space */
        else if (c < 0xC0 || c == 0xD7 || c == 0xF7) v = 0x10;             /* symbols and punctuation */
        else if (c < 0xDF) v = 0x101;                                      /* upper-case letters */
        else v = 0x102;                                                    /* lower-case letters, ß..ÿ */
        wctype_tab[c + 1] = v;
    }
}
static WORD *pwctype_ptr = wctype_tab + 1;
static CDECL WORD **tt___p__pctype(void) { return &ctype_ptr; }
static CDECL WORD **tt___p__pwctype(void) { return &pwctype_ptr; }
const WORD *tt_crt_pctype(void) { return ctype_tab + 1; }

/* numbers: LLP64 semantics (long = 32-bit); the parsers are below (wparse_int) */
template <class T> static T ato_wrap(const char *s);
static CDECL int tt_abs(int x) { return abs(x); }
static CDECL LONG tt_labs(LONG x) { return x < 0 ? -x : x; }
static CDECL long long tt_llabs(long long x) { return llabs(x); }
static CDECL int64_t tt__abs64(int64_t x) { return x < 0 ? -x : x; }
typedef struct { int q, r; } div_t32;
static CDECL uint64_t tt_div(int a, int b) { div_t32 d = { a / b, a % b }; uint64_t r; memcpy(&r, &d, 8); return r; }
static CDECL uint64_t tt_ldiv(LONG a, LONG b) { return tt_div(a, b); }

static uint32_t rand_state = 1;
static CDECL void tt_srand(unsigned s) { rand_state = s; }
static CDECL int tt_rand(void) { rand_state = rand_state * 214013 + 2531011; return (rand_state >> 16) & 0x7FFF; }
static CDECL int tt_rand_s(unsigned *v) { return syscall(318 /* getrandom */, v, 4, 0) == 4 ? 0 : 22; }

/* names and values in the ANSI code page */
static char *env_get_a(const char *n) { char *v = tt_env_get(tt::AU(n)); if (v && !tt_au_same(v, tt_acp)) { char *a = tt_u2a(v, -1, tt_acp); free(v); v = a; } return v; }
/* getenv/_wgetenv: Windows returns a pointer into the CRT's environment table, valid until that
   variable changes, so `a = getenv("A"), b = getenv("B")` keeps both. Keep one copy per name and
   value; a replaced value stays allocated because a caller may still hold it, but only the newest
   ENV_KEEP values of a name are kept (Windows frees the old one at once; bug: a program that changes a
   variable and reads it in a loop grew without bound, and A->B->A interned A twice). */
struct EnvIntern { EnvIntern *next; char *name; void *val; size_t bytes; };
static EnvIntern *env_intern_a, *env_intern_w;
static pthread_mutex_t env_intern_lock = PTHREAD_MUTEX_INITIALIZER;
static void *env_intern(EnvIntern **list, const char *name, const void *val, size_t bytes)
{
    enum { ENV_KEEP = 16 };
    tt::ScopedLock l(env_intern_lock);
    EnvIntern **oldest = nullptr; int count = 0;
    for (EnvIntern **pp = list; *pp; pp = &(*pp)->next) {
        EnvIntern *e = *pp;
        if (strcasecmp(e->name, name)) continue;
        if (e->bytes == bytes && !memcmp(e->val, val, bytes)) return e->val;
        count++; oldest = pp;   /* newest first: the last match is the oldest */
    }
    if (count >= ENV_KEEP) { EnvIntern *o = *oldest; *oldest = o->next; free(o->name); free(o->val); free(o); }
    EnvIntern *e = (EnvIntern *)malloc(sizeof(*e));
    char *nm = strdup(name); void *v = malloc(bytes);
    if (!e || !nm || !v) { free(e); free(nm); free(v); return nullptr; }
    memcpy(v, val, bytes); *e = { *list, nm, v, bytes }; *list = e;   /* newest first */
    return v;
}
static CDECL char *tt_getenv(const char *n)
{
    if (!n) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    char *v = env_get_a(n);
    if (!v) return nullptr;
    char *r = (char *)env_intern(&env_intern_a, n, v, strlen(v) + 1);
    free(v); return r;
}
static CDECL int tt_getenv_s(size_t *len, char *buf, size_t n, const char *name) { char *v = env_get_a(name); if (!v) { *len = 0; if (buf && n) buf[0] = 0; return 0; } *len = strlen(v) + 1; if (buf && n >= *len) memcpy(buf, v, *len); free(v); return 0; }
static CDECL int tt__dupenv_s(char **out, size_t *len, const char *name) { *out = NULL; char *v = env_get_a(name); if (v) { size_t l = strlen(v) + 1; *out = ((char*)malloc(l)); memcpy(*out, v, l); if (len) *len = l; free(v); } else if (len) *len = 0; return 0; }
static size_t wcslen16(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
static CDECL WCHAR *tt__wgetenv(const WCHAR *n)
{
    if (!n) { tt_crt_invalid_parameter(); errno = EINVAL; return nullptr; }
    char *a = tt_w2u(n, -1), *v = tt_env_get(a);
    WCHAR *r = nullptr;
    if (v) { WCHAR *w = tt_u2w(v, -1); r = (WCHAR *)env_intern(&env_intern_w, a, w, (wcslen16(w) + 1) * sizeof(WCHAR)); free(w); free(v); }
    free(a); return r;
}
static CDECL int u8_putenv(const char *s) { const char *eq = strchr(s, '='); if (!eq) return -1; char *n = strndup(s, eq - s); tt_env_set(n, eq[1] ? eq + 1 : NULL); free(n); return 0; }
static CDECL int u8_putenv_s(const char *n, const char *v) { tt_env_set(n, *v ? v : NULL); return 0; }
static CDECL int tt__putenv(const char *s) { return u8_putenv(tt::AU(s)); }
static CDECL int tt__putenv_s(const char *n, const char *v) { tt::AU a(n), b(v); return u8_putenv_s(a, b); }

/* qsort/bsearch with ms_abi comparators */
typedef int (CDECL *cmp_fn)(const void *, const void *);
typedef int (CDECL *cmp_s_fn)(void *, const void *, const void *);
static int qs_tramp(const void *a, const void *b, void *f) { return ((cmp_fn)f)(a, b); }
struct qs_s { cmp_s_fn f; void *ctx; };
static int qs_s_tramp(const void *a, const void *b, void *p) { struct qs_s *s = ((qs_s*)p); return s->f(s->ctx, a, b); }
static CDECL void tt_qsort(void *b, size_t n, size_t sz, cmp_fn f) { qsort_r(b, n, sz, qs_tramp, (void *)f); }
static CDECL void tt_qsort_s(void *b, size_t n, size_t sz, cmp_s_fn f, void *ctx) { struct qs_s s = { f, ctx }; qsort_r(b, n, sz, qs_s_tramp, &s); }
static CDECL void *tt_bsearch(const void *k, const void *b, size_t n, size_t sz, cmp_fn f)
{
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t mid = (lo + hi) / 2; const void *e = (const char *)b + mid * sz; int c = f(k, e); if (!c) return (void *)e; if (c < 0) hi = mid; else lo = mid + 1; }
    return NULL;
}

/* ------------------------------------------------------------------ wide strings (UTF-16) */

static size_t tt_wcslen_impl(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
static CDECL size_t tt_crt_wcslen(const WCHAR *s) { return tt_wcslen_impl(s); }
static CDECL size_t tt_wcsnlen(const WCHAR *s, size_t m) { size_t n = 0; while (n < m && s[n]) n++; return n; }
/* the bounds-checked copies, as msvcrt.dll checks them: no destination or no room is an invalid
 * parameter (EINVAL, nothing written), no source empties the destination (EINVAL), too long empties it
 * (ERANGE), _TRUNCATE cuts and says STRUNCATE (bug: NULL pointers were dereferenced and a size of 0
 * was ERANGE) */
template <class C> static int sec_fail(C *d, int e) { if (d) d[0] = 0; tt_crt_invalid_parameter(); errno = e; return e; }
template <class C> static int sec_cpy(C *d, size_t n, const C *s)
{
    if (!d || !n) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (!s) return sec_fail(d, EINVAL);
    for (size_t i = 0; i < n; i++) if (!(d[i] = s[i])) return 0;
    return sec_fail(d, ERANGE);
}
template <class C> static int sec_cat(C *d, size_t n, const C *s)
{
    if (!d || !n) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (!s) return sec_fail(d, EINVAL);
    size_t i = 0;
    while (i < n && d[i]) i++;
    if (i == n) return sec_fail(d, EINVAL);   /* not terminated */
    for (size_t j = 0; i + j < n; j++) if (!(d[i + j] = s[j])) return 0;
    return sec_fail(d, ERANGE);
}
template <class C> static int sec_ncpy(C *d, size_t n, const C *s, size_t count)
{
    if (!count) { if (d && n) *d = 0; return 0; }
    if (!d || !n) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (!s) return sec_fail(d, EINVAL);
    bool trunc = count == (size_t)-1;
    C *p = d;
    while (n && count && *s) { *p++ = *s++; n--; count--; }
    if (!n && trunc) { p[-1] = 0; return 80; /* STRUNCATE */ }
    if (!n) return sec_fail(d, ERANGE);
    *p = 0;
    return 0;
}
template <class C> static int sec_ncat(C *d, size_t n, const C *s, size_t count)
{
    if (!d || !n) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (!count) return 0;
    if (!s) return sec_fail(d, EINVAL);
    size_t i = 0;
    while (i < n && d[i]) i++;
    if (i == n) return sec_fail(d, EINVAL);
    for (size_t j = 0; i + j < n; j++) {
        if (count == (size_t)-1 && i + j == n - 1) { d[i + j] = 0; return 80; }
        if (j == count || !(d[i + j] = s[j])) { d[i + j] = 0; return 0; }
    }
    return sec_fail(d, ERANGE);
}
static CDECL int tt_strcpy_s(char *d, size_t n, const char *s) { return sec_cpy(d, n, s); }
static CDECL int tt_strcat_s(char *d, size_t n, const char *s) { return sec_cat(d, n, s); }
static CDECL int tt_strncpy_s(char *d, size_t n, const char *s, size_t c) { return sec_ncpy(d, n, s, c); }
static CDECL int tt_strncat_s(char *d, size_t n, const char *s, size_t c) { return sec_ncat(d, n, s, c); }
static CDECL int tt_wcscpy_s(WCHAR *d, size_t n, const WCHAR *s) { return sec_cpy(d, n, s); }
static CDECL int tt_wcscat_s(WCHAR *d, size_t n, const WCHAR *s) { return sec_cat(d, n, s); }
static CDECL int tt_wcsncpy_s(WCHAR *d, size_t n, const WCHAR *s, size_t c) { return sec_ncpy(d, n, s, c); }
static CDECL int tt_wcsncat_s(WCHAR *d, size_t n, const WCHAR *s, size_t c) { return sec_ncat(d, n, s, c); }
/* memcpy_s clears the destination when it refuses; memmove_s leaves it */
static CDECL int tt_memcpy_s(void *d, size_t dn, const void *s, size_t n)
{
    if (!n) return 0;
    if (!d) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (!s || n > dn) { memset(d, 0, dn); tt_crt_invalid_parameter(); errno = s ? ERANGE : EINVAL; return errno; }
    memmove(d, s, n);
    return 0;
}
static CDECL int tt_memmove_s(void *d, size_t dn, const void *s, size_t n)
{
    if (!n) return 0;
    if (!d || !s) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (n > dn) { tt_crt_invalid_parameter(); errno = ERANGE; return ERANGE; }
    memmove(d, s, n);
    return 0;
}
/* strcmp says -1/0/1; strncmp too on x64, the byte difference in 32-bit msvcrt.dll */
static CDECL int tt_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a > (unsigned char)*b ? 1 : (unsigned char)*a < (unsigned char)*b ? -1 : 0;
}
static CDECL int tt_strncmp(const char *a, const char *b, size_t n)
{
    if (!n) return 0;
    while (--n && *a && *a == *b) { a++; b++; }
    if (!TT_64) return (unsigned char)*a - (unsigned char)*b;
    return (unsigned char)*a > (unsigned char)*b ? 1 : (unsigned char)*a < (unsigned char)*b ? -1 : 0;
}
static CDECL int tt_wcscmp(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return (*a > *b) - (*a < *b); }
static CDECL int tt_wcsncmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) { if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; if (!a[i]) return 0; } return 0; }
static CDECL int tt__wcsicmp(const WCHAR *a, const WCHAR *b) { for (;; a++, b++) { WCHAR x = (WCHAR)towlower(*a), y = (WCHAR)towlower(*b); if (x != y) return x < y ? -1 : 1; if (!x) return 0; } }
static CDECL int tt__wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) { WCHAR x = (WCHAR)towlower(a[i]), y = (WCHAR)towlower(b[i]); if (x != y) return x < y ? -1 : 1; if (!x) return 0; } return 0; }
static CDECL WCHAR *tt_wcscpy(WCHAR *d, const WCHAR *s) { WCHAR *r = d; while ((*d++ = *s++)) {} return r; }
static CDECL WCHAR *tt_wcsncpy(WCHAR *d, const WCHAR *s, size_t n) { size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }
static CDECL WCHAR *tt_wcscat(WCHAR *d, const WCHAR *s) { tt_wcscpy(d + tt_wcslen_impl(d), s); return d; }
static CDECL WCHAR *tt_wcsncat(WCHAR *d, const WCHAR *s, size_t n) { WCHAR *e = d + tt_wcslen_impl(d); size_t i = 0; for (; i < n && s[i]; i++) e[i] = s[i]; e[i] = 0; return d; }
static CDECL WCHAR *tt_wcschr(const WCHAR *s, WCHAR c) { for (;; s++) { if (*s == c) return (WCHAR *)s; if (!*s) return NULL; } }
static CDECL WCHAR *tt_wcsrchr(const WCHAR *s, WCHAR c) { const WCHAR *r = NULL; for (;; s++) { if (*s == c) r = s; if (!*s) return (WCHAR *)r; } }
static CDECL WCHAR *tt_wcsstr(const WCHAR *s, const WCHAR *n) { size_t l = tt_wcslen_impl(n); if (!l) return (WCHAR *)s; for (; *s; s++) if (!memcmp(s, n, l * 2)) return (WCHAR *)s; return NULL; }
static CDECL WCHAR *tt_wcspbrk(const WCHAR *s, const WCHAR *a) { for (; *s; s++) for (const WCHAR *p = a; *p; p++) if (*s == *p) return (WCHAR *)s; return NULL; }
static CDECL size_t tt_wcsspn(const WCHAR *s, const WCHAR *a) { size_t n = 0; for (; s[n]; n++) { const WCHAR *p = a; while (*p && *p != s[n]) p++; if (!*p) break; } return n; }
static CDECL size_t tt_wcscspn(const WCHAR *s, const WCHAR *a) { size_t n = 0; for (; s[n]; n++) for (const WCHAR *p = a; *p; p++) if (*p == s[n]) return n; return n; }
/* _wcsdup(NULL) is NULL, errno untouched (bug: it read through the null pointer) */
static CDECL WCHAR *tt__wcsdup(const WCHAR *s) { if (!s) return NULL; size_t l = (tt_wcslen_impl(s) + 1) * 2; WCHAR *d = ((WCHAR*)malloc(l)); if (d) memcpy(d, s, l); return d; }
static CDECL WCHAR *tt_wcstok(WCHAR *s, const WCHAR *d, WCHAR **ctx)
{
    static __thread WCHAR *save;
    WCHAR **c = ctx ? ctx : &save;
    if (!s) s = *c;
    if (!s) return NULL;
    s += tt_wcsspn(s, d);
    if (!*s) { *c = NULL; return NULL; }
    WCHAR *e = s + tt_wcscspn(s, d);
    if (*e) { *e = 0; *c = e + 1; } else *c = NULL;
    return s;
}
static CDECL WCHAR *tt_wcstok_s(WCHAR *s, const WCHAR *d, WCHAR **ctx) { return tt_wcstok(s, d, ctx); }
static CDECL WCHAR *tt_wmemcpy(WCHAR *d, const WCHAR *s, size_t n) { return ((WCHAR*)memcpy(d, s, n * 2)); }
static CDECL WCHAR *tt_wmemmove(WCHAR *d, const WCHAR *s, size_t n) { return ((WCHAR*)memmove(d, s, n * 2)); }
static CDECL WCHAR *tt_wmemset(WCHAR *d, WCHAR c, size_t n) { for (size_t i = 0; i < n; i++) d[i] = c; return d; }
static CDECL int tt_wmemcmp(const WCHAR *a, const WCHAR *b, size_t n) { for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; return 0; }
static CDECL WCHAR *tt_wmemchr(const WCHAR *s, WCHAR c, size_t n) { for (size_t i = 0; i < n; i++) if (s[i] == c) return (WCHAR *)s + i; return NULL; }
/* Wide classification is Unicode on Windows regardless of the CRT locale. The result is a Windows ctype
 * mask: _UPPER 1 _LOWER 2 _DIGIT 4 _SPACE 8 _PUNCT 0x10 _CONTROL 0x20 _BLANK 0x40 _HEX 0x80 _ALPHA 0x100. */
/* the C1_* bits of GetStringTypeW (src/nls.cpp, Windows-verified), as the Windows CRT takes them; a
 * per-character cache keeps ICU out of loops over strings. (bugs: glibc's classification said
 * iswdigit(0x0660) and iswspace(0x00a0) were 0, the no-break spaces punctuation, U+0085 no space, the
 * fullwidth digits no hex digits, U+00B2 no digit) */
static WORD wide_cache[65536];
static WORD wide_mask(WCHAR c) {
    if (c < 0x80) return ctype_tab[c + 1];
    WORD v = __atomic_load_n(&wide_cache[c], __ATOMIC_RELAXED);
    if (v) return v & 0x1ff;
    typedef BOOL (WINAPI *gst_t)(DWORD, const WCHAR *, int, WORD *);
    static gst_t gst;
    if (!gst) gst = (gst_t)tt_builtin_lookup("kernel32", "GetStringTypeW");
    WORD t = 0;
    int saved = errno;   /* the first lookup loads ICU: errno stays the caller's (bug: wcstol(L"\xa0 42") left errno 2) */
    gst(1 /* CT_CTYPE1 */, &c, 1, &t);
    errno = saved;
    __atomic_store_n(&wide_cache[c], (WORD)(t | 0x8000), __ATOMIC_RELAXED);
    return t & 0x1ff;
}
static CDECL int tt_iswspace(WCHAR c) { return wide_mask(c) & 0x8; }
static CDECL int tt_iswdigit(WCHAR c) { return wide_mask(c) & 0x4; }
static CDECL int tt_iswalpha(WCHAR c) { return wide_mask(c) & 0x103; }
static CDECL int tt_iswalnum(WCHAR c) { return wide_mask(c) & 0x107; }
static CDECL int tt_iswupper(WCHAR c) { return wide_mask(c) & 0x1; }
static CDECL int tt_iswlower(WCHAR c) { return wide_mask(c) & 0x2; }
static CDECL int tt_iswxdigit(WCHAR c) { return wide_mask(c) & 0x80; }
static CDECL int tt_iswpunct(WCHAR c) { return wide_mask(c) & 0x10; }
static CDECL int tt_iswprint(WCHAR c) { return c == ' ' || (wide_mask(c) & 0x117); }
static CDECL int tt_iswgraph(WCHAR c) { return wide_mask(c) & 0x117; }
static CDECL int tt_iswcntrl(WCHAR c) { return wide_mask(c) & 0x20; }
static CDECL int tt_iswblank(WCHAR c) { return c == '\t' || (wide_mask(c) & 0x40); }
static CDECL int tt_iswascii(WCHAR c) { return c < 0x80; }
static CDECL int tt___isascii(int c) { return (unsigned)c < 0x80; }
static CDECL int tt_iswctype(WCHAR c, WORD m) { return wide_mask(c) & m; }
static CDECL int tt_is_wctype(WCHAR c, WORD m) { return wide_mask(c) & m; }
/* wctype() names -> masks, as in the UCRT (_ALPHA includes _UPPER|_LOWER) */
static CDECL WORD tt_wctype(const char *name) {
    static const struct { const char *n; WORD m; } tab[] = {
        { "alnum", 0x107 }, { "alpha", 0x103 }, { "blank", 0x40 }, { "cntrl", 0x20 }, { "digit", 0x4 },
        { "graph", 0x117 }, { "lower", 0x2 }, { "print", 0x157 }, { "punct", 0x10 }, { "space", 0x8 },
        { "upper", 0x1 }, { "xdigit", 0x80 } };
    if (name) for (auto &e : tab) if (!strcmp(name, e.n)) return e.m;
    return 0;
}
/* ---- wide integer parsing as the Windows CRT does it ----
 * Blanks are Unicode spaces (iswspace: U+00A0, U+2002, U+3000 ...), digits are the ASCII ones and those
 * of the scripts the CRT's _wchartodigit knows (Arabic-Indic, Devanagari ... Thai, Lao, Tibetan,
 * Myanmar, Khmer, Mongolian, fullwidth; not Tamil); the "0" of a "0x" prefix may be any of these zeros,
 * the letters are ASCII only. (bug: only the ASCII prefix of the string was parsed, so U+0660.. digits
 * and Unicode blanks ended the number) */
static int wdigit(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    static const WCHAR zeros[] = { 0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xc66, 0xce6,
                                   0xd66, 0xe50, 0xed0, 0xf20, 0x1040, 0x17e0, 0x1810, 0xff10 };
    for (WCHAR z : zeros) { if (c < z) break; if (c <= z + 9) return c - z; }
    return 99;
}
/* narrow: the blanks of the "C" ctype table (Titania's narrow ctype is the "C" one in every locale:
 * multibyte text is UTF-8), ASCII digits and letters */
static inline bool ndigit_space(char c) { return ctype_tab[(unsigned char)c + 1] & 0x8; }
static inline int ndigit(char c)
{
    unsigned u = (unsigned char)c;
    if (u - '0' < 10) return (int)(u - '0');
    u |= 0x20;
    return u - 'a' < 26 ? (int)(u - 'a' + 10) : 99;
}
static inline bool is_space(WCHAR c) { return tt_iswspace(c); }
static inline bool is_space(char c) { return ndigit_space(c); }
static inline int digit_of(WCHAR c) { return wdigit(c); }
static inline int digit_of(char c) { return ndigit(c); }
struct wparse { uint64_t mag; bool neg, over; };
/* the magnitude, saturated at 2^64-1 with over set; end as strtol sets it (the start when no digit:
 * "-0x" ends at '-'). NULL string or a base other than 0 and 2..36: the invalid-parameter handler and
 * EINVAL (bug: the narrow ones used glibc's strtoll: "-0x" ended after the 0, NULL crashed, and the
 * unsigned forms did not wrap negative overflow to 1) */
template <class C> static wparse wparse_int(const C *s, C **end, int base)
{
    wparse r = { 0, false, false };
    if (end) *end = (C *)s;
    if (!s || base < 0 || base == 1 || base > 36) { tt_crt_invalid_parameter(); errno = EINVAL; return r; }
    const C *p = s;
    while (is_space(*p)) p++;
    if (*p == '-') { r.neg = true; p++; } else if (*p == '+') p++;
    if ((base == 0 || base == 16) && digit_of(*p) == 0 && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
    if (base == 0) base = digit_of(*p) == 0 ? 8 : 10;
    const C *first = p;
    for (int v; (v = digit_of(*p)) < base; p++) {
        if (__builtin_expect(__builtin_mul_overflow(r.mag, (uint64_t)base, &r.mag) || __builtin_add_overflow(r.mag, (uint64_t)v, &r.mag), 0)) { r.over = true; r.mag = UINT64_MAX; }
    }
    if (p != first && end) *end = (C *)p;
    return r;
}
/* signed results clamp to the type's range; unsigned ones to its maximum, then the sign applies (msvcrt.dll:
 * wcstoul("-4294967296") is 1); ERANGE on overflow */
template <class T, class C> static T wto_signed(const C *s, std::type_identity_t<C> **e, int b)
{
    wparse r = wparse_int(s, e, b);
    uint64_t lim = r.neg ? (uint64_t)std::numeric_limits<T>::max() + 1 : (uint64_t)std::numeric_limits<T>::max();
    if (r.over || r.mag > lim) { errno = ERANGE; return r.neg ? std::numeric_limits<T>::min() : std::numeric_limits<T>::max(); }
    return r.neg ? (T)(0 - r.mag) : (T)r.mag;
}
template <class T, class C> static T wto_unsigned(const C *s, std::type_identity_t<C> **e, int b)
{
    wparse r = wparse_int(s, e, b);
    T v = (T)r.mag;
    if (r.over || r.mag > std::numeric_limits<T>::max()) { errno = ERANGE; v = std::numeric_limits<T>::max(); }
    return r.neg ? (T)(0 - v) : v;
}
static CDECL LONG tt_wcstol(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int32_t>(s, e, b); }
static CDECL ULONG tt_wcstoul(const WCHAR *s, WCHAR **e, int b) { return wto_unsigned<uint32_t>(s, e, b); }
static CDECL int64_t tt__wcstoi64(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int64_t>(s, e, b); }
static CDECL uint64_t tt__wcstoui64(const WCHAR *s, WCHAR **e, int b) { return wto_unsigned<uint64_t>(s, e, b); }
static CDECL LONG tt_strtol(const char *s, char **e, int b) { return wto_signed<int32_t>(s, e, b); }
static CDECL ULONG tt_strtoul(const char *s, char **e, int b) { return wto_unsigned<uint32_t>(s, e, b); }
static CDECL int64_t tt__strtoi64(const char *s, char **e, int b) { return wto_signed<int64_t>(s, e, b); }
static CDECL uint64_t tt__strtoui64(const char *s, char **e, int b) { return wto_unsigned<uint64_t>(s, e, b); }
static CDECL long long tt_strtoll(const char *s, char **e, int b) { return wto_signed<int64_t>(s, e, b); }
static CDECL unsigned long long tt_strtoull(const char *s, char **e, int b) { return wto_unsigned<uint64_t>(s, e, b); }
/* The UCRT's unsigned forms differ on negative overflow: its parse_integer stores the maximum with ERANGE
 * and negates only a value that fits, so strtoul("-4294967296") is ULONG_MAX there and 1 in msvcrt.dll
 * (whose strtoxl clamps, then negates; Wine's msvcrt tests). From the UCRT source (corecrt_internal_strtox.h). */
template <class T, class C> static T ucrt_unsigned(const C *s, std::type_identity_t<C> **e, int b)
{
    wparse r = wparse_int(s, e, b);
    if (r.over || r.mag > std::numeric_limits<T>::max()) { errno = ERANGE; return std::numeric_limits<T>::max(); }
    return r.neg ? (T)(0 - (T)r.mag) : (T)r.mag;
}
static CDECL ULONG ucrt_strtoul(const char *s, char **e, int b) { return ucrt_unsigned<uint32_t>(s, e, b); }
static CDECL uint64_t ucrt_strtoull(const char *s, char **e, int b) { return ucrt_unsigned<uint64_t>(s, e, b); }
static CDECL ULONG ucrt_wcstoul(const WCHAR *s, WCHAR **e, int b) { return ucrt_unsigned<uint32_t>(s, e, b); }
static CDECL uint64_t ucrt_wcstoull(const WCHAR *s, WCHAR **e, int b) { return ucrt_unsigned<uint64_t>(s, e, b); }
static CDECL ULONG ucrt_strtoul_l(const char *s, char **e, int b, void *) { return ucrt_unsigned<uint32_t>(s, e, b); }
static CDECL uint64_t ucrt_strtoull_l(const char *s, char **e, int b, void *) { return ucrt_unsigned<uint64_t>(s, e, b); }
static CDECL ULONG ucrt_wcstoul_l(const WCHAR *s, WCHAR **e, int b, void *) { return ucrt_unsigned<uint32_t>(s, e, b); }
static CDECL uint64_t ucrt_wcstoull_l(const WCHAR *s, WCHAR **e, int b, void *) { return ucrt_unsigned<uint64_t>(s, e, b); }
/* msvcrt.dll's _wtoi/_wtol/_wtoi64 (and atoi/atol): no range check, the value wraps, errno is not touched;
 * the UCRT's (and the _l forms) clamp with ERANGE */
template <class T> static T wto_wrap(const WCHAR *s)
{
    if (!s) { errno = EINVAL; return 0; }
    while (tt_iswspace(*s)) s++;
    bool neg = *s == '-';
    if (*s == '-' || *s == '+') s++;
    uint64_t v = 0;
    for (int d; (d = wdigit(*s)) < 10; s++) v = v * 10 + (uint64_t)d;
    return (T)(neg ? 0 - v : v);
}
static CDECL int tt__wtoi(const WCHAR *s) { return wto_wrap<int32_t>(s); }
static CDECL LONG tt__wtol(const WCHAR *s) { return wto_wrap<int32_t>(s); }
static CDECL int64_t tt__wtoi64(const WCHAR *s) { return wto_wrap<int64_t>(s); }
static CDECL int64_t tt__wtoi64_l(const WCHAR *s, void *l) { (void)l; return wto_wrap<int64_t>(s); }
static CDECL int tt__wtoi_l(const WCHAR *s, void *l) { (void)l; return wto_signed<int32_t>(s, nullptr, 10); }
static CDECL LONG tt__wtol_l(const WCHAR *s, void *l) { (void)l; return wto_signed<int32_t>(s, nullptr, 10); }
static CDECL int64_t tt__wtoll(const WCHAR *s) { return wto_signed<int64_t>(s, nullptr, 10); }
static CDECL int64_t tt__wtoll_l(const WCHAR *s, void *l) { (void)l; return wto_signed<int64_t>(s, nullptr, 10); }
static CDECL int ucrt__wtoi(const WCHAR *s) { return wto_signed<int32_t>(s, nullptr, 10); }
static CDECL int64_t ucrt__wtoi64(const WCHAR *s) { return wto_signed<int64_t>(s, nullptr, 10); }
/* narrow atoi/atol: msvcrt.dll wraps ("4294967296" is 0), the UCRT and _atoi_l/_atol_l clamp */
template <class T> static T ato_wrap(const char *s)
{
    if (!s) { errno = EINVAL; return 0; }
    while (*s == ' ' || (*s >= '\t' && *s <= '\r')) s++;
    bool neg = *s == '-';
    if (*s == '-' || *s == '+') s++;
    typedef std::make_unsigned_t<T> U;
    U v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = (U)(v * 10 + (U)(*s - '0'));
    return (T)(neg ? (U)(0 - v) : v);
}
static CDECL int tt_atoi(const char *s) { return ato_wrap<int32_t>(s); }
static CDECL LONG tt_atol(const char *s) { return ato_wrap<int32_t>(s); }
/* msvcrt.dll's _atoi64 wraps like its atoi and _wtoi64; atoll, the _l forms and the UCRT's clamp (ERANGE) */
static CDECL int64_t tt__atoi64(const char *s) { return ato_wrap<int64_t>(s); }
static CDECL long long tt_atoll(const char *s) { if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; } return wto_signed<int64_t>(s, nullptr, 10); }
static CDECL int ucrt_atoi(const char *s) { if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; } return tt_strtol(s, nullptr, 10); }
static CDECL int tt__atoi_l(const char *s, void *l) { (void)l; return ucrt_atoi(s); }
/* no source: the invalid-parameter handler, EINVAL, -1 (bug: it was read through) */
/* wcstombs/mbstowcs and the rest convert with LC_CTYPE's encoding (crt_ctype_cp: a code page, UTF-8, or
 * the "C" locale's bytes; bug: always UTF-8 while argv, fopen and the A functions use the ANSI code page).
 * A character the encoding has not: EILSEQ, -1. With a destination at most n units, whole characters. */
static size_t wcs_to_mbs(char *d, const WCHAR *s, size_t n, void *loc)
{
    if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; return (size_t)-1; }
    unsigned cp = crt_ctype_cp(loc);
    if (cp == 65001) { int l = tt_utf16_to_utf8(s, -1, NULL, 0) - 1; if (!d) return (size_t)l; char *t = tt_w2u(s, -1); size_t c = (size_t)l < n ? (size_t)l + 1 : n; memcpy(d, t, c); free(t); return (size_t)l < n ? (size_t)l : n; }
    size_t k = 0;
    for (const WCHAR *p = s;; p++) {
        if (!*p) { if (d && k < n) d[k] = 0; return k; }
        char b[4]; int l = crt_wc_char(cp, *p, b);
        if (l < 0) { errno = 42 /* EILSEQ */; return (size_t)-1; }
        if (d) { if (k + (size_t)l > n) return k; memcpy(d + k, b, (size_t)l); }
        k += (size_t)l;
    }
}
static size_t mbs_to_wcs(WCHAR *d, const char *s, size_t n, void *loc)
{
    if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; return (size_t)-1; }
    unsigned cp = crt_ctype_cp(loc);
    if (cp == 65001) { int l = tt_utf8_to_utf16(s, -1, NULL, 0) - 1; if (!d) return (size_t)l; WCHAR *t = tt_u2w(s, -1); size_t c = (size_t)l < n ? (size_t)l + 1 : n; memcpy(d, t, c * 2); free(t); return (size_t)l < n ? (size_t)l : n; }
    size_t k = 0;
    for (const char *p = s;;) {
        WCHAR w; int l = crt_mb_char(cp, p, *p ? 2 : 1, &w);   /* a lead byte's partner is there or the NUL */
        if (l < 0) { errno = 42 /* EILSEQ */; return (size_t)-1; }
        if (!l) { if (d && k < n) d[k] = 0; return k; }
        if (d) { if (k >= n) return k; d[k] = w; }
        k++; p += l;
    }
}
static CDECL size_t tt_wcstombs(char *d, const WCHAR *s, size_t n) { return wcs_to_mbs(d, s, n, nullptr); }
static CDECL size_t tt_mbstowcs(WCHAR *d, const char *s, size_t n) { return mbs_to_wcs(d, s, n, nullptr); }
static int utf8_mbtowc(WCHAR *d, const char *s, size_t n);
static const cp_table *mb_table(void *loc);
static size_t table_mbr(const cp_table *t, WCHAR *d, const char *s, size_t n, uint32_t *st);
static CDECL int tt__mbtowc_l(WCHAR *d, const char *s, size_t n, void *loc);
static CDECL int tt_mbtowc(WCHAR *d, const char *s, size_t n) { return tt__mbtowc_l(d, s, n, nullptr); }
static int utf8_mbtowc(WCHAR *d, const char *s, size_t n) { if (!s) return 0; if (!*s) { if (d) *d = 0; return 0; } WCHAR w[2]; int k = 1; unsigned char c = (unsigned char)*s; if (c >= 0xC0) k = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2; if ((size_t)k > n) return -1; tt_utf8_to_utf16(s, k, w, 2); if (d) *d = w[0]; return k; }
static int wctomb_l(char *d, WCHAR c, void *loc)
{
    if (!d) return 0;
    char b[4]; int l = crt_wc_char(crt_ctype_cp(loc), c, b);
    if (l < 0) { errno = 42 /* EILSEQ */; return -1; }
    memcpy(d, b, (size_t)l);
    return l;
}
static CDECL int tt_wctomb(char *d, WCHAR c) { return wctomb_l(d, c, nullptr); }
/* mbrtowc/mbrlen with their state: a character split over calls continues where the last call stopped (the
 * first 4 bytes of mbstate_t, msvcrt.dll's int, hold it: UTF-8 bytes pending as count << 24 | bytes, a
 * double-byte lead byte as 0x80000000 | lead). UTF-8 is Titania's multibyte encoding; in a locale with a
 * Windows code page (setlocale(LC_ALL, ".932"), ".1252") they convert with its table (codepage.cpp), a
 * double-byte lead byte alone waiting in the state as Windows does. Invalid or undefined sequences and a
 * state that is not one of ours:
 * EILSEQ, -1, the state cleared (bugs: the state was ignored, so a split character was lost, invalid bytes
 * said "incomplete"; then a garbage state was trusted, and mbrlen and mbrtowc disagreed in DBCS locales).
 * A character beyond the BMP does not fit one wchar_t: U+FFFD, as the UCRT's mbrtowc (pairs are
 * mbrtoc16's job); msvcrt.dll has no UTF-8 at all, so it gets the same. */
static __thread uint32_t mbr_internal_state;
constexpr int CRT_EILSEQ = 42;                         /* Windows' value (the host's is 84) */
static int utf8_seq_len(unsigned char c) { return c < 0x80 ? 1 : c < 0xC2 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF5 ? 4 : 0; }
static size_t mbr_fail(uint32_t *st) { *st = 0; errno = CRT_EILSEQ; return (size_t)-1; }
static size_t utf8_mbr(WCHAR *d, const char *s, size_t n, uint32_t *st)
{
    if (!s) { *st = 0; return 0; }                       /* mbrtowc(d, NULL, n, st): mbrtowc(NULL, "", 1, st) */
    if (!n) return (size_t)-2;
    unsigned char b[4];
    int have = (int)(*st >> 24);
    if (*st && (have < 1 || have > 3)) return mbr_fail(st);
    for (int i = 0; i < have; i++) b[i] = (unsigned char)(*st >> (8 * i));
    if (have && (utf8_seq_len(b[0]) <= have)) return mbr_fail(st);   /* not a lead byte, or nothing missing */
    for (int i = 1; i < have; i++) if ((b[i] & 0xC0) != 0x80) return mbr_fail(st);
    size_t used = 0;
    if (!have) {
        unsigned char c = (unsigned char)s[0];
        if (c < 0x80) { if (d) *d = c; return c ? 1 : 0; }
        if (!utf8_seq_len(c)) return mbr_fail(st);
        b[have++] = c; used = 1;
    }
    int need = utf8_seq_len(b[0]);
    while (have < need && used < n) {
        unsigned char c = (unsigned char)s[used];
        if ((c & 0xC0) != 0x80) return mbr_fail(st);
        b[have++] = c; used++;
    }
    if (have < need) {                                   /* all n bytes taken: the rest comes with the next call */
        *st = (uint32_t)have << 24 | (uint32_t)b[0] | (uint32_t)(have > 1 ? b[1] : 0) << 8 | (uint32_t)(have > 2 ? b[2] : 0) << 16;
        return (size_t)-2;
    }
    uint32_t cp = need == 2 ? (b[0] & 0x1Fu) << 6 | (b[1] & 0x3F) : need == 3 ? (b[0] & 0x0Fu) << 12 | (b[1] & 0x3Fu) << 6 | (b[2] & 0x3F)
                : (b[0] & 0x07u) << 18 | (b[1] & 0x3Fu) << 12 | (b[2] & 0x3Fu) << 6 | (b[3] & 0x3F);
    *st = 0;
    if ((need == 3 && (cp < 0x800 || (cp >= 0xD800 && cp < 0xE000))) || (need == 4 && (cp < 0x10000 || cp > 0x10FFFF))) return mbr_fail(st);
    if (d) *d = (WCHAR)(cp > 0xFFFF ? 0xFFFD : cp);
    return used;
}
static const cp_table *mb_table(void *loc)
{
    unsigned cp = crt_ctype_cp(loc);
    return cp == 65001 || !cp ? nullptr : tt_cp_find(cp);
}
static size_t table_mbr(const cp_table *t, WCHAR *d, const char *s, size_t n, uint32_t *st)
{
    if (!s) { *st = 0; return 0; }
    if (!n) return (size_t)-2;
    char b[2]; int len = 1; size_t used = 1;
    if (*st) {                                           /* the trail byte of a waiting lead byte */
        if ((*st & 0xFFFFFF00u) != 0x80000000u || t->maxchar != 2 || !tt_cp_lead(t, (unsigned char)*st)) return mbr_fail(st);
        b[0] = (char)*st; b[1] = s[0]; len = 2;
        *st = 0;
        if (!b[1]) return mbr_fail(st);
    } else {
        b[0] = s[0];
        if (t->maxchar == 2 && tt_cp_lead(t, (unsigned char)s[0])) {
            if (n == 1) { *st = 0x80000000u | (unsigned char)s[0]; return (size_t)-2; }
            if (!s[1]) return mbr_fail(st);
            b[1] = s[1]; len = 2; used = 2;
        } else if (!b[0]) { if (d) *d = 0; return 0; }
    }
    WCHAR w;
    if (tt_cp_mbstowcs(t, 8 /* MB_ERR_INVALID_CHARS */, b, len, &w, 1) != 1) return mbr_fail(st);
    if (d) *d = w;
    return used;
}
static size_t mbr(WCHAR *d, const char *s, size_t n, void *stp)
{
    uint32_t *st = stp ? (uint32_t *)stp : &mbr_internal_state;
    if (const cp_table *t = mb_table(nullptr)) return table_mbr(t, d, s, n, st);
    if (*st & 0x80000000u) return mbr_fail(st);          /* a double-byte state outside such a locale */
    if (!crt_ctype_cp(nullptr)) {                        /* the "C" locale: one byte, one character */
        if (*st) return mbr_fail(st);
        if (!s) return 0;
        if (!n) return (size_t)-2;
        if (d) *d = (unsigned char)*s;
        return *s ? 1 : 0;
    }
    return utf8_mbr(d, s, n, st);
}
static CDECL size_t tt_mbrtowc(WCHAR *d, const char *s, size_t n, void *st) { return mbr(d, s, n, st); }
static CDECL size_t tt_mbrlen(const char *s, size_t n, void *st) { return mbr(nullptr, s, n, st); }
static CDECL size_t tt_wcrtomb(char *d, WCHAR c, void *st) { (void)st; if (!d) return 1; return (size_t)wctomb_l(d, c, nullptr); }   /* no buffer: as for L'\0', 1 */
static CDECL int tt_mblen(const char *s, size_t n) { return tt_mbtowc(NULL, s, n); }
/* the _l variants take the locale's encoding. mbtowc: count 0 is 0, as the UCRT (bug: -1) */
static CDECL int tt__mbtowc_l(WCHAR *d, const char *s, size_t n, void *loc)
{
    if (!s || !n) return 0;
    if (const cp_table *t = mb_table(loc)) { uint32_t p = 0; size_t r = table_mbr(t, d, s, n, &p); if (r >= (size_t)-2) { errno = 42; return -1; } return (int)r; }
    if (!crt_ctype_cp(loc)) { if (d) *d = (unsigned char)*s; return *s ? 1 : 0; }   /* the "C" locale */
    return utf8_mbtowc(d, s, n);
}
static CDECL int tt__mblen_l(const char *s, size_t n, void *loc) { return tt__mbtowc_l(NULL, s, n, loc); }
static CDECL size_t tt__mbstowcs_l(WCHAR *d, const char *s, size_t n, void *loc) { return mbs_to_wcs(d, s, n, loc); }
static CDECL size_t tt__wcstombs_l(char *d, const WCHAR *s, size_t n, void *loc) { return wcs_to_mbs(d, s, n, loc); }
static CDECL int tt__wctomb_l(char *d, WCHAR c, void *loc) { return wctomb_l(d, c, loc); }
/* mbsrtowcs/wcsrtombs (UTF-8): with a destination, as many whole characters as fit; *s then points
 * at the first one not converted, or is NULL once the terminator was stored. No source is an invalid
 * parameter (EINVAL, -1). (bug: *s was always set to NULL, and a NULL s was dereferenced) */
static size_t utf8_seq_len(const char *p)
{
    unsigned char c = (unsigned char)*p;
    size_t l = c < 0x80 ? 1 : c >= 0xF0 && c < 0xF8 ? 4 : c >= 0xE0 ? 3 : c >= 0xC2 ? 2 : 1;
    for (size_t i = 1; i < l; i++) if (((unsigned char)p[i] & 0xC0) != 0x80) return 1;   /* cut short: one byte */
    return l;
}
static CDECL size_t tt_mbsrtowcs(WCHAR *d, const char **s, size_t n, void *st)
{
    (void)st;
    if (!s || !*s) { tt_crt_invalid_parameter(); errno = EINVAL; return (size_t)-1; }
    if (!d) return tt_mbstowcs(nullptr, *s, 0);
    const char *p = *s;
    size_t k = 0;
    if (unsigned cp = crt_ctype_cp(nullptr); cp != 65001) {   /* a code page or the "C" locale */
        while (k < n) {
            WCHAR w; int l = crt_mb_char(cp, p, *p ? 2 : 1, &w);
            if (l < 0) { *s = p; errno = 42; return (size_t)-1; }
            if (!l) { d[k] = 0; *s = nullptr; return k; }
            d[k++] = w; p += l;
        }
        *s = p;
        return k;
    }
    while (k < n) {
        if (!*p) { d[k] = 0; *s = nullptr; return k; }
        size_t l = utf8_seq_len(p);
        WCHAR w[2];
        int m = tt_utf8_to_utf16(p, (int)l, w, 2);
        if (m <= 0) m = 1, w[0] = 0xFFFD;
        if (k + (size_t)m > n) break;
        for (int i = 0; i < m; i++) d[k++] = w[i];
        p += l;
    }
    *s = p;
    return k;
}
static CDECL size_t tt_wcsrtombs(char *d, const WCHAR **s, size_t n, void *st)
{
    (void)st;
    if (!s || !*s) { tt_crt_invalid_parameter(); errno = EINVAL; return (size_t)-1; }
    if (!d) return tt_wcstombs(nullptr, *s, 0);
    const WCHAR *p = *s;
    size_t k = 0;
    if (unsigned cp = crt_ctype_cp(nullptr); cp != 65001) {
        while (k < n) {
            if (!*p) { d[k] = 0; *s = nullptr; return k; }
            char b[4]; int l = crt_wc_char(cp, *p, b);
            if (l < 0) { *s = p; errno = 42; return (size_t)-1; }
            if (k + (size_t)l > n) break;
            memcpy(d + k, b, (size_t)l); k += (size_t)l; p++;
        }
        *s = p;
        return k;
    }
    while (k < n) {
        if (!*p) { d[k] = 0; *s = nullptr; return k; }
        int l = (p[0] >= 0xD800 && p[0] < 0xDC00 && p[1] >= 0xDC00 && p[1] < 0xE000) ? 2 : 1;
        char b[8];
        int m = tt_utf16_to_utf8(p, l, b, sizeof b);
        if (m <= 0) break;
        if (k + (size_t)m > n) break;
        memcpy(d + k, b, (size_t)m);
        k += (size_t)m;
        p += l;
    }
    *s = p;
    return k;
}
/* btowc/wctob: a single-byte character of the locale's encoding (bug: ASCII only) */
static CDECL WCHAR tt_btowc(int c)
{
    if (c < 0 || c > 0xFF) return 0xFFFF;
    char b[2] = { (char)c, 0 }; WCHAR w;
    return crt_mb_char(crt_ctype_cp(nullptr), b, c ? 1 : 2, &w) == (c ? 1 : 0) ? w : 0xFFFF;
}
static CDECL int tt_wctob(WCHAR c) { char b[4]; return crt_wc_char(crt_ctype_cp(nullptr), c, b) == 1 ? (unsigned char)b[0] : -1; }

/* ------------------------------------------------------------------ time */

static CDECL int64_t tt__time64(int64_t *t) { int64_t v = time(NULL); if (t) *t = v; return v; }
static CDECL int32_t tt__time32(int32_t *t) { int32_t v = (int32_t)time(NULL); if (t) *t = v; return v; }
/* clock(): milliseconds (CLOCKS_PER_SEC is 1000) of QueryPerformanceCounter's clock since the first call. The
 * UCRT's is QPC since the CRT started, msvcrt.dll's the system time since the process started: both keep
 * counting while the machine is suspended, like QPC and GetTickCount (bug: CLOCK_MONOTONIC, which stops; a
 * program timing with clock() and QPC disagreed by the suspended time after a resume). One function serves
 * both CRTs here; neither follows wall clock changes.
 * Bug: the start was a plain static written without synchronisation (two first calls from two threads could
 * take different starts). */
static CDECL int32_t tt_clock(void)
{
    static uint64_t start;   /* 0: not taken yet; QPC is never 0 */
    uint64_t now = tt_qpc_100ns(), s = __atomic_load_n(&start, __ATOMIC_RELAXED);
    if (__builtin_expect(!s, 0)) {
        uint64_t expect = 0;
        s = __atomic_compare_exchange_n(&start, &expect, now, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED) ? now : expect;
        if (now < s) now = s;
    }
    return (int32_t)((now - s) / 10000);
}
/* ---- the time zone, as the Windows CRT keeps it ----
 * Until the first _tzset (or the first conversion that needs it: localtime, mktime, strftime %Z, _ftime)
 * the globals hold the CRT's built-in Pacific defaults, as in msvcrt.dll and the UCRT. _tzset reads TZ
 * from the program's environment, "tzn[+|-]hh[:mm[:ss]][dzn]": the first three characters name standard
 * time, _daylight becomes the first character after the offset (non-zero: summer time by the US rules,
 * 2007's from 2007 on), _dstbias is left as it was. Without TZ it reads GetTimeZoneInformation: the full
 * Windows names ("W. Europe Standard Time"), and local times come from the host's zone database.
 * The globals are 32-bit (Windows long) on both architectures: programs read and write them directly.
 * (bugs: _tzset only called the host's tzset, so a TZ the program set changed nothing; the globals held
 * the host's abbreviations; _timezone and _dstbias were 64-bit longs on x64, so a program's 4-byte store
 * left a stale upper half, and _get_timezone/_get_dstbias wrote 8 bytes into a 4-byte long) */
static int32_t crt_timezone = 28800, crt_dstbias = -3600, crt_daylight = 1;
static char crt_tzname0[64] = "PST", crt_tzname1[64] = "PDT"; static char *crt_tzname[2] = { crt_tzname0, crt_tzname1 };
static pthread_mutex_t crt_tz_lock = PTHREAD_MUTEX_INITIALIZER;
static int crt_tz_ready;          /* _tzset ran once */
static bool crt_tz_env;           /* the zone came from TZ: US rules */
struct crt_systime { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
typedef struct { LONG Bias; WCHAR StandardName[32]; crt_systime StandardDate; LONG StandardBias; WCHAR DaylightName[32]; crt_systime DaylightDate; LONG DaylightBias; } crt_tzi;
/* the CRT's atol: blanks, a sign, digits; 32-bit arithmetic as on Windows */
static int32_t tz_atol(const char *p)
{
    while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;
    bool neg = *p == '-';
    if (*p == '-' || *p == '+') p++;
    uint32_t v = 0;
    for (; *p >= '0' && *p <= '9'; p++) { v = v * 10 + (uint32_t)(*p - '0'); if (v > 0x7fffffffu + neg) { v = 0x7fffffffu + neg; while (p[1] >= '0' && p[1] <= '9') p++; } }
    return (int32_t)(neg ? 0u - v : v);
}
static void tz_name(char *dst, const WCHAR *src)
{
    char *u = tt_w2acp(src, -1);
    size_t l = u ? strlen(u) : 0;
    if (u && l < 63) memcpy(dst, u, l + 1); else dst[0] = 0;   /* WideCharToMultiByte into 63 bytes: too long -> empty */
    free(u);
}
static void tz_read_locked(void)
{
    char *e = tt_env_get("TZ");
    if (e && *e) {
        crt_tz_env = true;
        snprintf(crt_tzname0, sizeof crt_tzname0, "%.3s", e);
        const char *p = e + strnlen(e, 3);            /* Windows steps over 3 characters even past a shorter string's end */
        char minus = *p;
        if (minus == '-') p++;
        uint32_t tz = (uint32_t)tz_atol(p) * 3600u;
        while (*p == '+' || (*p >= '0' && *p <= '9')) p++;
        if (*p == ':') {
            tz += (uint32_t)tz_atol(++p) * 60u;
            while (*p >= '0' && *p <= '9') p++;
            if (*p == ':') {
                tz += (uint32_t)tz_atol(++p);
                while (*p >= '0' && *p <= '9') p++;
            }
        }
        crt_timezone = (int32_t)(minus == '-' ? 0u - tz : tz);
        crt_daylight = (signed char)*p;                 /* the character itself, as the CRT stores it */
        if (*p) snprintf(crt_tzname1, sizeof crt_tzname1, "%.3s", p); else crt_tzname1[0] = 0;
    } else {
        typedef DWORD (WINAPI *gtzi_t)(crt_tzi *);
        static gtzi_t gtzi;
        if (!gtzi) gtzi = (gtzi_t)tt_builtin_lookup("kernel32", "GetTimeZoneInformation");
        crt_tzi z;
        crt_tz_env = false;
        if (gtzi && gtzi(&z) != 0xFFFFFFFF) {
            crt_timezone = z.Bias * 60;
            if (z.StandardDate.wMonth) crt_timezone += z.StandardBias * 60;
            if (z.DaylightDate.wMonth && z.DaylightBias) { crt_daylight = 1; crt_dstbias = (z.DaylightBias - z.StandardBias) * 60; }
            else { crt_daylight = 0; crt_dstbias = 0; }
            tz_name(crt_tzname0, z.StandardName);
            tz_name(crt_tzname1, z.DaylightName);
        }
    }
    free(e);
}
static void tz_lazy(void)
{
    if (__atomic_load_n(&crt_tz_ready, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&crt_tz_lock);
    if (!crt_tz_ready) { tz_read_locked(); __atomic_store_n(&crt_tz_ready, 1, __ATOMIC_RELEASE); }
    pthread_mutex_unlock(&crt_tz_lock);
}
/* an explicit _tzset reads the zone but leaves the CRT's "first time" flag alone: the first local conversion
 * after it reads TZ again (bug: it set the flag, so a TZ changed between _tzset and the first localtime
 * was ignored, unlike Windows; Wine's time.c test__tzset followed by test_mktime) */
static CDECL void tt__tzset(void)
{
    pthread_mutex_lock(&crt_tz_lock);
    tz_read_locked();
    pthread_mutex_unlock(&crt_tz_lock);
}
/* The MSVC struct tm is the 9 int fields (36 bytes); glibc's adds tm_gmtoff and tm_zone, so every
 * function converts (writing the host struct into the caller's would overrun it). */
struct ms_tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
static_assert(sizeof(ms_tm) == 36, "MSVC struct tm");
static void tm_from_ms(const ms_tm *m, struct tm *h, bool local)
{
    memset(h, 0, sizeof *h);
    h->tm_sec = m->tm_sec; h->tm_min = m->tm_min; h->tm_hour = m->tm_hour; h->tm_mday = m->tm_mday; h->tm_mon = m->tm_mon;
    h->tm_year = m->tm_year; h->tm_wday = m->tm_wday; h->tm_yday = m->tm_yday; h->tm_isdst = m->tm_isdst;
    if (local) {   /* %Z is _tzname[tm_isdst != 0], %z (UCRT) -(_timezone + _dstbias in summer time) */
        tz_lazy();
        h->tm_zone = crt_tzname[m->tm_isdst ? 1 : 0];
        h->tm_gmtoff = -(long)(crt_timezone + (m->tm_isdst ? crt_dstbias : 0));
    } else h->tm_zone = "UTC";
}
/* Times are __time64_t internally. 32-bit Linux has a 32-bit time_t here, so the calendar is
 * computed directly (days from 1970-01-01, proleptic Gregorian) and the host only answers "what is
 * the UTC offset and is it summer time" -- for times past 2038 at the same date and weekday in an
 * equivalent year the host can represent. */
#define CRT_EINVAL 22
static const int64_t MAX_TIME64 = 32535215999LL;       /* _MAX__TIME64_T: 3000-12-31 23:59:59 UTC */
static const int64_t MAX_TIME32 = 0x7fffd27fLL;         /* _MAX__TIME32_T: 2038-01-18 23:59:59 UTC */
static int64_t days_from_civil(int64_t y, int m /* 1-12 */, int d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}
static bool is_leap(int64_t y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
static void gm_breakdown(int64_t t, ms_tm *o)
{
    int64_t days = t / 86400, secs = t % 86400;
    if (secs < 0) { secs += 86400; days--; }
    o->tm_hour = (int)(secs / 3600); o->tm_min = (int)(secs / 60 % 60); o->tm_sec = (int)(secs % 60);
    o->tm_wday = (int)(((days % 7) + 11) % 7);   /* 1970-01-01 was a Thursday */
    int64_t z = days + 719468, era = (z >= 0 ? z : z - 146096) / 146097, doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    int d = (int)(doy - (153 * mp + 2) / 5 + 1), m = (int)(mp < 10 ? mp + 3 : mp - 9);
    y += m <= 2;
    o->tm_year = (int)(y - 1900); o->tm_mon = m - 1; o->tm_mday = d;
    o->tm_yday = (int)(days - days_from_civil(y, 1, 1));
    o->tm_isdst = 0;
}
/* the host's UTC offset (seconds east) and summer-time flag at UTC time t */
static int host_offset(int64_t t, int *isdst)
{
    time_t ht = (time_t)t;
    if ((int64_t)ht != t) {   /* past the host's time_t: the same moment of an equivalent year in range */
        ms_tm u; gm_breakdown(t, &u);
        int64_t y = u.tm_year + 1900;
        int64_t jan1 = (days_from_civil(y, 1, 1) % 7 + 11) % 7;
        int64_t ey = 2012;
        for (int64_t c = 2009; c <= 2036; c++)
            if (is_leap(c) == is_leap(y) && (days_from_civil(c, 1, 1) % 7 + 11) % 7 == jan1) ey = c;
        ht = (time_t)(t + (days_from_civil(ey, 1, 1) - days_from_civil(y, 1, 1)) * 86400);
    }
    struct tm h;
    if (!localtime_r(&ht, &h)) { *isdst = 0; return 0; }
    *isdst = h.tm_isdst > 0;
    return (int)h.tm_gmtoff;
}
/* day of the year (0-based) of the week-th Sunday of mon (week 5: the last) */
static int64_t nth_sunday_yday(int64_t y, int mon, int week)
{
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int64_t first = days_from_civil(y, mon, 1);
    int dow = (int)(((first % 7) + 11) % 7);
    int64_t d = first + (7 - dow) % 7 + (int64_t)(week - 1) * 7;
    if (d >= first + mdays[mon - 1] + (mon == 2 && is_leap(y))) d -= 7;
    return d - days_from_civil(y, 1, 1);
}
/* the CRT's _isindst for a TZ zone: tb is local standard time; summer time from 02:00 standard time on
 * the start day until 02:00 summer time (02:00 + _dstbias standard time) on the end day */
static bool tz_us_isindst(const ms_tm *tb)
{
    int64_t y = (int64_t)tb->tm_year + 1900;
    int smon = 3, sweek = 2, emon = 11, eweek = 1;
    if (tb->tm_year < 107) { smon = 4; sweek = tb->tm_year < 87 ? 5 : 1; emon = 10; eweek = 5; }
    int64_t syd = nth_sunday_yday(y, smon, sweek), eyd = nth_sunday_yday(y, emon, eweek);
    int64_t sms = 2 * 3600000LL, ems = 2 * 3600000LL + (int64_t)crt_dstbias * 1000;
    while (ems < 0) { ems += 86400000; eyd--; }
    while (ems >= 86400000) { ems -= 86400000; eyd++; }
    if (tb->tm_yday < syd || tb->tm_yday > eyd) return false;
    if (tb->tm_yday > syd && tb->tm_yday < eyd) return true;
    int64_t ms = 1000LL * (tb->tm_sec + 60 * tb->tm_min + 3600 * tb->tm_hour);
    return tb->tm_yday == syd ? ms >= sms : ms < ems;
}
static bool local_breakdown(int64_t t, ms_tm *o)
{
    tz_lazy();
    if (crt_tz_env) {
        gm_breakdown(t - crt_timezone, o);
        if (crt_daylight && tz_us_isindst(o)) { gm_breakdown(t - crt_timezone - crt_dstbias, o); o->tm_isdst = 1; }
        return true;
    }
    int dst, off = host_offset(t, &dst);
    gm_breakdown(t + off, o);
    o->tm_isdst = dst;
    return true;
}
/* localtime_s (src/msvcrt_extra.cpp): the same conversion as localtime */
extern "C" void tt_crt_local_breakdown(int64_t t, void *out) { local_breakdown(t, (ms_tm *)out); }
/* _ftime's zone fields: minutes west in standard time, and whether t is summer time */
/* _ftime's zone fields: minutes west in standard time (_timezone, so TZ counts), and the summer-time flag,
 * which the Windows CRT takes from GetTimeZoneInformation (the system zone, whatever TZ says: daylight
 * now, with a DST rule and bias), asked again once a minute (bug: TZ's rules were applied) */
static int64_t ftime_dst_cache;                       /* (minute + 1) << 1 | flag */
extern "C" void tt_crt_ftime_zone(int64_t t, int16_t *tz, int16_t *dst)
{
    tz_lazy();
    *tz = (int16_t)(crt_timezone / 60);
    int64_t key = (t / 60 + 1) << 1, v = __atomic_load_n(&ftime_dst_cache, __ATOMIC_RELAXED);
    if ((v & ~(int64_t)1) != key) {
        typedef DWORD (WINAPI *gtzi_t)(crt_tzi *);
        static gtzi_t gtzi;
        if (!gtzi) gtzi = (gtzi_t)tt_builtin_lookup("kernel32", "GetTimeZoneInformation");
        crt_tzi z;
        DWORD id = gtzi ? gtzi(&z) : 0xFFFFFFFF;
        v = key | (id == 2 /* TIME_ZONE_ID_DAYLIGHT */ && z.DaylightDate.wMonth && z.DaylightBias);
        __atomic_store_n(&ftime_dst_cache, v, __ATOMIC_RELAXED);
    }
    *dst = (int16_t)(v & 1);
}
static __thread ms_tm tm_buf;
static ms_tm *crt_time_conv(int64_t t, int64_t max, bool local, ms_tm *out)
{
    if (t < 0 || t > max) { errno = EINVAL; return NULL; }
    if (local) local_breakdown(t, out); else gm_breakdown(t, out);
    return out;
}
static int crt_time_conv_s(ms_tm *o, const int64_t *t, int64_t max, bool local)
{
    if (!o) { errno = EINVAL; return CRT_EINVAL; }
    if (!t || *t < 0 || *t > max) { memset(o, 0xFF, sizeof *o); errno = EINVAL; return CRT_EINVAL; }
    if (local) local_breakdown(*t, o); else gm_breakdown(*t, o);
    return 0;
}
static CDECL ms_tm *tt__localtime64(const int64_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME64, true, &tm_buf); }
static CDECL ms_tm *tt__gmtime64(const int64_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME64, false, &tm_buf); }
static CDECL int tt__gmtime64_s(ms_tm *o, const int64_t *t) { return crt_time_conv_s(o, t, MAX_TIME64, false); }
static CDECL ms_tm *tt__localtime32(const int32_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME32, true, &tm_buf); }
static CDECL ms_tm *tt__gmtime32(const int32_t *t) { if (!t) { errno = EINVAL; return NULL; } return crt_time_conv(*t, MAX_TIME32, false, &tm_buf); }
static CDECL int tt__gmtime32_s(ms_tm *o, const int32_t *t) { int64_t v = t ? *t : -1; return crt_time_conv_s(o, t ? &v : NULL, MAX_TIME32, false); }
/* the fields as a count of seconds from 1970 (any out-of-range field carries over), normalised back */
static int64_t fields_to_utc(const ms_tm *t)
{
    int64_t mon = t->tm_mon, y = (int64_t)t->tm_year + 1900 + mon / 12;
    mon %= 12; if (mon < 0) { mon += 12; y--; }
    return (days_from_civil(y, (int)mon + 1, 1) + t->tm_mday - 1) * 86400 + (int64_t)t->tm_hour * 3600 + (int64_t)t->tm_min * 60 + t->tm_sec;
}
/* mktime: local fields to a time, the caller's struct normalised in place. tm_isdst > 0 says the fields
 * are summer time, 0 standard time, < 0 "find out". Results before 1970 or past max are -1. */
static int64_t crt_mktime(ms_tm *t, int64_t max, bool local)
{
    if (!t) { errno = EINVAL; return -1; }
    int64_t f = fields_to_utc(t), r = f;
    if (local) tz_lazy();
    if (local && crt_tz_env) {   /* the CRT's arithmetic: the fields plus _timezone, plus _dstbias in summer time */
        ms_tm n; gm_breakdown(f, &n);
        r = f + crt_timezone;
        if (t->tm_isdst > 0 || (t->tm_isdst < 0 && crt_daylight && tz_us_isindst(&n))) r += crt_dstbias;
    } else if (local) {
        int dst, off = host_offset(f, &dst);
        r = f - off;
        int dst2, off2 = host_offset(r, &dst2);   /* the offset at the result decides (DST edges) */
        r = f - off2;
        /* the caller's flag wins: summer-time fields in winter are an hour earlier, and the other way round */
        if (t->tm_isdst == 0 && dst2) r += 3600;
        else if (t->tm_isdst > 0 && !dst2) r -= 3600;
        (void)dst;
    }
    if (r < 0 || r > max) return -1;
    ms_tm n;
    if (local) local_breakdown(r, &n); else gm_breakdown(r, &n);
    *t = n;
    return r;
}
static CDECL int64_t tt__mktime64(ms_tm *t) { return crt_mktime(t, MAX_TIME64, true); }
static CDECL int32_t tt__mktime32(ms_tm *t) { return (int32_t)crt_mktime(t, MAX_TIME32, true); }
static CDECL int64_t tt__mkgmtime64(ms_tm *t) { return crt_mktime(t, MAX_TIME64, false); }
static CDECL int32_t tt__mkgmtime32(ms_tm *t) { return (int32_t)crt_mktime(t, MAX_TIME32, false); }
/* strftime with the LC_TIME names and pictures of td (NULL: the current locale's); c99: the UCRT */
static size_t format_time(char *b, size_t n, const char *f, const ms_tm *t, const crt_lc_time_data *td, bool c99)
{
    if (!b || !f || !n) { errno = EINVAL; return 0; }
    struct tm h; if (t) tm_from_ms(t, &h, true);
    return crt_format_time(b, n, f, t ? &h : nullptr, td, c99);
}
/* the narrow forms: format and result in LC_TIME's code page (the engine works in UTF-8; bug: UTF-8 out) */
static size_t format_time_cp(char *b, size_t n, const char *f, const ms_tm *t, const crt_lc_time_data *td, bool c99, void *loc)
{
    unsigned cp = crt_time_cp(loc);
    if (cp == 65001 || !b || !f || !n) return format_time(b, n, f, t, td, c99);
    std::u16string wf = crt_to_wide(cp, f, strlen(f));
    char *fu = tt_w2u((const WCHAR *)wf.c_str(), -1), out[4096];
    size_t r = format_time(out, sizeof out, fu ? fu : "", t, td, c99);
    free(fu);
    if (!r) { b[0] = 0; return 0; }
    std::u16string wo((size_t)tt_utf8_to_utf16(out, (int)r, nullptr, 0), u'\0');
    if (!wo.empty()) tt_utf8_to_utf16(out, (int)r, (WCHAR *)wo.data(), (int)wo.size());
    std::string a = crt_to_narrow(cp, (const WCHAR *)wo.data(), wo.size());
    if (a.size() + 1 > n) { b[0] = 0; errno = ERANGE; return 0; }
    memcpy(b, a.c_str(), a.size() + 1);
    return a.size();
}
/* cp: the code page of td's narrow strings (65001: the locale's own block; a _Gettnames copy: LC_TIME's) */
static size_t wformat_time(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, const crt_lc_time_data *td, bool c99, unsigned cp = 65001)
{
    if (!b || !f || !n) { errno = EINVAL; return 0; }
    char out[4096];
    std::string fa = crt_to_narrow(cp, f, tt_wcslen(f));
    size_t r = format_time(out, sizeof out, fa.c_str(), t, td, c99);
    if (!r) { b[0] = 0; return 0; }
    std::u16string w = crt_to_wide(cp, out, r);
    if (w.size() + 1 > n) { b[0] = 0; errno = ERANGE; return 0; }
    memcpy(b, w.data(), w.size() * 2);
    b[w.size()] = 0;
    return w.size();
}
static CDECL size_t tt_strftime(char *b, size_t n, const char *f, const ms_tm *t) { return format_time_cp(b, n, f, t, nullptr, false, nullptr); }
static CDECL size_t tt_wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t) { return wformat_time(b, n, f, t, nullptr, false); }
static CDECL size_t tt__strftime_l(char *b, size_t n, const char *f, const ms_tm *t, void *l) { return format_time_cp(b, n, f, t, crt_time_data(l), false, l); }
static CDECL size_t tt__wcsftime_l(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *l) { return wformat_time(b, n, f, t, crt_time_data(l), false); }
/* the UCRT's: C99 conversions (table "ucrtbase") */
static CDECL size_t ucrt_strftime(char *b, size_t n, const char *f, const ms_tm *t) { return format_time_cp(b, n, f, t, nullptr, true, nullptr); }
static CDECL size_t ucrt_wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t) { return wformat_time(b, n, f, t, nullptr, true); }
static CDECL size_t ucrt__strftime_l(char *b, size_t n, const char *f, const ms_tm *t, void *l) { return format_time_cp(b, n, f, t, crt_time_data(l), true, l); }
static CDECL size_t ucrt__wcsftime_l(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *l) { return wformat_time(b, n, f, t, crt_time_data(l), true); }
/* the UCRT's strncmp says -1/0/1 on x86 too */
static CDECL int ucrt_strncmp(const char *a, const char *b, size_t n)
{
    if (!n) return 0;
    while (--n && *a && *a == *b) { a++; b++; }
    return (unsigned char)*a > (unsigned char)*b ? 1 : (unsigned char)*a < (unsigned char)*b ? -1 : 0;
}
TT_EXPORTS("ucrtbase", ucrt_ato, { "_wtoi", (void *)ucrt__wtoi }, { "_wtol", (void *)ucrt__wtoi }, { "_wtoi64", (void *)ucrt__wtoi64 },
    { "atoi", (void *)ucrt_atoi }, { "atol", (void *)ucrt_atoi }, { "_atoi64", (void *)tt_atoll },
    { "strtoul", (void *)ucrt_strtoul }, { "strtoull", (void *)ucrt_strtoull }, { "_strtoui64", (void *)ucrt_strtoull },
    { "wcstoul", (void *)ucrt_wcstoul }, { "wcstoull", (void *)ucrt_wcstoull }, { "_wcstoui64", (void *)ucrt_wcstoull },
    { "_strtoul_l", (void *)ucrt_strtoul_l }, { "_strtoull_l", (void *)ucrt_strtoull_l }, { "_strtoui64_l", (void *)ucrt_strtoull_l },
    { "_wcstoul_l", (void *)ucrt_wcstoul_l }, { "_wcstoull_l", (void *)ucrt_wcstoull_l }, { "_wcstoui64_l", (void *)ucrt_wcstoull_l },
    { "strtoumax", (void *)ucrt_strtoull }, { "wcstoumax", (void *)ucrt_wcstoull })
TT_EXPORTS("ucrtbase", ucrt_strftime, { "strftime", (void *)ucrt_strftime }, { "wcsftime", (void *)ucrt_wcsftime },
    { "_strftime_l", (void *)ucrt__strftime_l }, { "_wcsftime_l", (void *)ucrt__wcsftime_l }, { "strncmp", (void *)ucrt_strncmp })
static CDECL WCHAR *tt__wgetcwd(WCHAR *b, int n);

/* the C++ library passes the time names it got from _Gettnames */
static CDECL size_t tt__Strftime(char *b, size_t n, const char *f, const ms_tm *t, void *lc) { return format_time(b, n, f, t, (const crt_lc_time_data *)lc, true); }
static CDECL size_t tt__Wcsftime(WCHAR *b, size_t n, const WCHAR *f, const ms_tm *t, void *lc) { return wformat_time(b, n, f, t, (const crt_lc_time_data *)lc, true, lc ? crt_time_cp(nullptr) : 65001); }

/* ---- smaller CRT functions ---- */
static CDECL terminate_t tt_set_terminate(terminate_t h) { terminate_t o = terminate_handler; terminate_handler = h; return o; }

/* C++ operator new/delete as msvcrt.dll exports them: new calls the _set_new_handler handler
 * until it gives up and then returns NULL (msvcrt.dll does not throw) */
static CDECL void *tt_operator_new(size_t n)
{
    for (;;) {
        if (void *p = tt_heap_alloc(n ? n : 1, false)) return p;
        if (!tt__callnewh(n)) { errno = ENOMEM; return nullptr; }
    }
}
static CDECL void tt_operator_delete(void *p) { if (p) tt_heap_free(p); }
/* a pure virtual call: the _set_purecall_handler handler, then R6025 */
typedef void (CDECL *purecall_t)(void);
static purecall_t purecall_handler;
static CDECL void __attribute__((noreturn)) tt__purecall(void)
{
    if (purecall_handler) purecall_handler();
    tt_log("R6025: pure virtual function call\n");
    tt_exit_process(3);
}
static CDECL purecall_t tt__set_purecall_handler(purecall_t h) { purecall_t o = purecall_handler; purecall_handler = h; return o; }
static CDECL purecall_t tt__get_purecall_handler(void) { return purecall_handler; }
/* msvcr100-120 internals that vcruntime-style startup code imports when the DLL is served by Titania */
static CDECL void *tt__calloc_crt(size_t n, size_t s) { if (s && n > (size_t)-1 / s) { errno = ENOMEM; return nullptr; } size_t b = n * s; return tt_heap_alloc(b ? b : 1, true); }
static CDECL void *tt__encoded_null(void) { return ((void *(WINAPI *)(void *))tt_builtin_lookup("kernel32", "EncodePointer"))(nullptr); }
static CDECL void tt___clean_type_info_names_internal(void *list) { (void)list; }
static CDECL void tt_type_info_dtor_internal(void *self) { (void)self; }   /* thiscall on i386: 'this' arrives in ecx, no stack arguments */
static CDECL int tt___CppXcptFilter(DWORD code, void *ptrs) { (void)ptrs; return code == 0xE06D7363 ? 1 /* EXECUTE_HANDLER */ : 0 /* CONTINUE_SEARCH */; }
static CDECL LONG tt___crtUnhandledException(void *ptrs) { return ((LONG (WINAPI *)(void *))tt_builtin_lookup("kernel32", "UnhandledExceptionFilter"))(ptrs); }
static CDECL void tt___crtTerminateProcess(UINT code) { tt_exit_process(code); }
/* msvcr100/msvcr120's kernel32 wrappers (the CRT's own downlevel layer; programs built against those
 * runtimes import them): the kernel32 functions themselves */
template <class F> static F k32f(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
static CDECL void *tt___crtSetUnhandledExceptionFilter(void *f) { return k32f<void *(WINAPI *)(void *)>("SetUnhandledExceptionFilter")(f); }
/* the nCmdShow the program was started with: STARTUPINFO's wShowWindow when STARTF_USESHOWWINDOW, else SW_SHOWDEFAULT */
static CDECL WORD tt___crtGetShowWindowMode(void)
{
    struct { DWORD cb; void *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    k32f<void (WINAPI *)(void *)>("GetStartupInfoW")(&si);
    return (si.flags & 1 /* STARTF_USESHOWWINDOW */) ? si.show : 10 /* SW_SHOWDEFAULT */;
}
static CDECL void tt___crtSleep(DWORD ms) { k32f<void (WINAPI *)(DWORD)>("Sleep")(ms); }
static CDECL DWORD tt___crtFlsAlloc(void *cb) { return k32f<DWORD (WINAPI *)(void *)>("FlsAlloc")(cb); }
static CDECL BOOL tt___crtFlsFree(DWORD i) { return k32f<BOOL (WINAPI *)(DWORD)>("FlsFree")(i); }
static CDECL void *tt___crtFlsGetValue(DWORD i) { return k32f<void *(WINAPI *)(DWORD)>("FlsGetValue")(i); }
static CDECL BOOL tt___crtFlsSetValue(DWORD i, void *v) { return k32f<BOOL (WINAPI *)(DWORD, void *)>("FlsSetValue")(i, v); }
static CDECL BOOL tt___crtInitializeCriticalSectionEx(void *cs, DWORD spin, DWORD fl) { return k32f<BOOL (WINAPI *)(void *, DWORD, DWORD)>("InitializeCriticalSectionEx")(cs, spin, fl); }
static CDECL BOOL tt___crtGetFileInformationByHandleEx(HANDLE h, int c, void *b, DWORD n) { return k32f<BOOL (WINAPI *)(HANDLE, int, void *, DWORD)>("GetFileInformationByHandleEx")(h, c, b, n); }
static CDECL BOOL tt___crtSetFileInformationByHandle(HANDLE h, int c, void *b, DWORD n) { return k32f<BOOL (WINAPI *)(HANDLE, int, void *, DWORD)>("SetFileInformationByHandle")(h, c, b, n); }
static CDECL BOOLEAN tt___crtCreateSymbolicLinkW(const WCHAR *l, const WCHAR *t, DWORD f) { return k32f<BOOLEAN (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("CreateSymbolicLinkW")(l, t, f); }
static CDECL int tt___crtGetLocaleInfoEx(const WCHAR *n, DWORD t, WCHAR *b, int c) { return k32f<int (WINAPI *)(const WCHAR *, DWORD, WCHAR *, int)>("GetLocaleInfoEx")(n, t, b, c); }
/* The CRT's NLS wrappers: same names, a different signature per CRT generation (review M4; the callers are
 * the msvcp DLLs programs ship, checked against msvcp100.dll (x86) and msvcp120.dll (x64) call sites):
 *   msvcrt.dll    (LCID, flags, ...)                    LCMapStringA also (..., code_page, error)
 *   msvcr80-100   A: (_locale_t, LCID, flags, ...)      W: (LCID, flags, ...)
 *   msvcr110/120  A: (_locale_t, locale name, flags, ...)  W: (locale name, flags, ...)
 * The code page arguments are the ANSI page's: Titania's multibyte text is UTF-8 whatever they say.
 * msvcrt.dll's __crtGetStringTypeW stays unresolved (its signature is uncertain), and __crtGetLocaleInfoW
 * is msvcrt.dll's only. */
typedef int (WINAPI *cmpa_t)(DWORD, DWORD, const char *, int, const char *, int);
typedef int (WINAPI *cmpw_t)(DWORD, DWORD, const WCHAR *, int, const WCHAR *, int);
typedef int (WINAPI *mapa_t)(DWORD, DWORD, const char *, int, char *, int);
typedef int (WINAPI *mapw_t)(DWORD, DWORD, const WCHAR *, int, WCHAR *, int);
static DWORD name_lcid(const WCHAR *name) { return k32f<DWORD (WINAPI *)(const WCHAR *, DWORD)>("LocaleNameToLCID")(name, 0); }
static CDECL int tt___crtCompareStringA(DWORD lcid, DWORD fl, const char *a, int na, const char *b, int nb) { return k32f<cmpa_t>("CompareStringA")(lcid, fl, a, na, b, nb); }
static CDECL int tt___crtCompareStringW(DWORD lcid, DWORD fl, const WCHAR *a, int na, const WCHAR *b, int nb) { return k32f<cmpw_t>("CompareStringW")(lcid, fl, a, na, b, nb); }
static CDECL int tt___crtLCMapStringA(DWORD lcid, DWORD fl, const char *s, int ns, char *d, int nd, unsigned cp, int xflag) { (void)cp; (void)xflag; return k32f<mapa_t>("LCMapStringA")(lcid, fl, s, ns, d, nd); }
static CDECL int tt___crtLCMapStringW(DWORD lcid, DWORD fl, const WCHAR *s, int ns, WCHAR *d, int nd) { return k32f<mapw_t>("LCMapStringW")(lcid, fl, s, ns, d, nd); }
static CDECL int tt___crtGetLocaleInfoW(DWORD lcid, DWORD t, WCHAR *b, int n) { return k32f<int (WINAPI *)(DWORD, DWORD, WCHAR *, int)>("GetLocaleInfoW")(lcid, t, b, n); }
/* msvcr80-100 */
static CDECL int crt80_CompareStringA(void *loc, DWORD lcid, DWORD fl, const char *a, int na, const char *b, int nb, int cp) { (void)loc; (void)cp; return k32f<cmpa_t>("CompareStringA")(lcid, fl, a, na, b, nb); }
static CDECL int crt80_LCMapStringA(void *loc, DWORD lcid, DWORD fl, const char *s, int ns, char *d, int nd, int cp, BOOL err) { (void)loc; (void)cp; (void)err; return k32f<mapa_t>("LCMapStringA")(lcid, fl, s, ns, d, nd); }
/* msvcr110/120 */
static CDECL int crt110_CompareStringA(void *loc, const WCHAR *name, DWORD fl, const char *a, int na, const char *b, int nb, int cp) { (void)loc; (void)cp; return k32f<cmpa_t>("CompareStringA")(name_lcid(name), fl, a, na, b, nb); }
static CDECL int crt110_LCMapStringA(void *loc, const WCHAR *name, DWORD fl, const char *s, int ns, char *d, int nd, int cp, BOOL err) { (void)loc; (void)cp; (void)err; return k32f<mapa_t>("LCMapStringA")(name_lcid(name), fl, s, ns, d, nd); }
static CDECL int crt110_CompareStringW(const WCHAR *name, DWORD fl, const WCHAR *a, int na, const WCHAR *b, int nb)
{ return k32f<int (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, int, const WCHAR *, int, void *, void *, LPARAM)>("CompareStringEx")(name, fl, a, na, b, nb, nullptr, nullptr, 0); }
static CDECL int crt110_LCMapStringW(const WCHAR *name, DWORD fl, const WCHAR *s, int ns, WCHAR *d, int nd)
{ return k32f<int (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, int, WCHAR *, int, void *, void *, LPARAM)>("LCMapStringEx")(name, fl, s, ns, d, nd, nullptr, nullptr, 0); }
/* a packaged (Store) app: GetCurrentPackageId knows its package */
static CDECL BOOL tt___crtIsPackagedApp(void)
{
    auto f = k32f<LONG (WINAPI *)(UINT32 *, BYTE *)>("GetCurrentPackageId");
    UINT32 n = 0;
    return f && f(&n, nullptr) != 15700 /* APPMODEL_ERROR_NO_PACKAGE */;
}
static CDECL void tt___crtCaptureCurrentContext(void *ctx) { ((void (WINAPI *)(void *))tt_builtin_lookup("kernel32", "RtlCaptureContext"))(ctx); }
static CDECL void tt___crt_debugger_hook(int reserved) { (void)reserved; }
static CDECL size_t tt___strncnt(const char *s, size_t n) { size_t i = 0; while (i < n && s[i]) i++; return i; }
static CDECL int tt__wrmdir(const WCHAR *p) { char *a = tt_w2u(p, -1); if (a && crt_device(a)) { free(a); return -1; } char *u = a ? tt_win_to_unix(a) : nullptr; int r = u ? rmdir(u) : -1; if (!u) errno = ENOENT; free(a); free(u); return r; }
static CDECL int tt_wmemmove_s(WCHAR *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!n) return 0;
    if (!d || !s) return EINVAL;
    if (n > dn) return ERANGE;
    memmove(d, s, n * sizeof(WCHAR));
    return 0;
}
static CDECL int tt__wgetenv_s(size_t *req, WCHAR *buf, size_t n, const WCHAR *name)
{
    if (!req || !name) return EINVAL;
    WCHAR *v = tt__wgetenv(name);
    if (!v) { *req = 0; if (buf && n) buf[0] = 0; return 0; }
    size_t l = tt_wcslen_impl(v) + 1;
    *req = l;
    if (!buf) return 0;
    if (n < l) { if (n) buf[0] = 0; return ERANGE; }
    memcpy(buf, v, l * sizeof(WCHAR));
    return 0;
}
static CDECL WCHAR *tt__wgetdcwd(int drive, WCHAR *b, int n) { (void)drive; return tt__wgetcwd(b, n); }
static int wcstombs_s_l(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n, void *loc)
{
    if (!s) { if (conv) *conv = 0; return d && dn ? (d[0] = 0, EINVAL) : EINVAL; }
    unsigned cp = crt_ctype_cp(loc);
    std::string u; std::vector<size_t> starts;   /* the locale's encoding (bug: always UTF-8) */
    for (const WCHAR *p = s; *p; p++) {
        char b[4]; int l = crt_wc_char(cp, *p, b);
        if (l < 0) { if (conv) *conv = (size_t)-1; if (d && dn) d[0] = 0; errno = 42; return 42 /* EILSEQ */; }
        starts.push_back(u.size()); u.append(b, (size_t)l);
    }
    /* at most n bytes, whole characters only (bug: a UTF-8 sequence could be cut in half) */
    auto whole = [&](size_t k) { if (k >= u.size()) return k; size_t b = 0; for (size_t st : starts) { if (st > k) break; b = st; } return b; };
    if (n != (size_t)-1 && u.size() > n) u.resize(whole(n));
    if (!d) { if (conv) *conv = u.size() + 1; return 0; }
    if (u.size() + 1 > dn) {
        if (n == (size_t)-1) { size_t k = whole(dn - 1); memcpy(d, u.data(), k); d[k] = 0; if (conv) *conv = k + 1; return 80 /* STRUNCATE */; }
        d[0] = 0; return ERANGE;
    }
    memcpy(d, u.c_str(), u.size() + 1);
    if (conv) *conv = u.size() + 1;
    return 0;
}
static CDECL int tt_wcstombs_s(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n) { return wcstombs_s_l(conv, d, dn, s, n, nullptr); }
static CDECL int tt__wcstombs_s_l(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n, void *loc) { return wcstombs_s_l(conv, d, dn, s, n, loc); }

/* asctime: "Thu Jan 01 00:00:00 1970\n" (26 bytes with the NUL). The fields are validated (tm_wday
 * 0-6, a day that exists in the month, years from 1900); tm_yday is not looked at. Years past 9999
 * print a ':' and on as their thousands digit, the way Windows computes it (bug: glibc's %Y and %a
 * printed any year and weekday, and an invalid struct was not refused). */
static bool asc_format(const ms_tm *t, char *b)
{
    static const char days[] = "SunMonTueWedThuFriSat", mons[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (!t || t->tm_year < 0 || t->tm_mon < 0 || t->tm_mon > 11 || t->tm_hour < 0 || t->tm_hour > 23 || t->tm_min < 0 ||
        t->tm_min > 59 || t->tm_sec < 0 || t->tm_sec > 59 || t->tm_wday < 0 || t->tm_wday > 6 || t->tm_mday < 1 ||
        t->tm_mday > mdays[t->tm_mon] + (t->tm_mon == 1 && is_leap((int64_t)t->tm_year + 1900))) return false;
    int y = t->tm_year + 1900;
    memcpy(b, days + t->tm_wday * 3, 3); b[3] = ' ';
    memcpy(b + 4, mons + t->tm_mon * 3, 3); b[7] = ' ';
    b[8] = (char)('0' + t->tm_mday / 10); b[9] = (char)('0' + t->tm_mday % 10); b[10] = ' ';
    b[11] = (char)('0' + t->tm_hour / 10); b[12] = (char)('0' + t->tm_hour % 10); b[13] = ':';
    b[14] = (char)('0' + t->tm_min / 10); b[15] = (char)('0' + t->tm_min % 10); b[16] = ':';
    b[17] = (char)('0' + t->tm_sec / 10); b[18] = (char)('0' + t->tm_sec % 10); b[19] = ' ';
    b[20] = (char)('0' + y / 1000); b[21] = (char)('0' + y / 100 % 10); b[22] = (char)('0' + y / 10 % 10); b[23] = (char)('0' + y % 10);
    b[24] = '\n'; b[25] = 0;
    return true;
}
static __thread char asc_buf[26];
static __thread WCHAR wasc_buf[26];
static CDECL char *tt_asctime(const ms_tm *t) { if (!asc_format(t, asc_buf)) { errno = EINVAL; return NULL; } return asc_buf; }
static CDECL WCHAR *tt__wasctime(const ms_tm *t)
{
    char b[26];
    if (!asc_format(t, b)) { errno = EINVAL; return NULL; }
    for (int i = 0; i < 26; i++) wasc_buf[i] = (unsigned char)b[i];
    return wasc_buf;
}
template <class C> static int asctime_s_impl(C *buf, size_t n, const ms_tm *t)
{
    if (!buf || !n) { errno = EINVAL; return CRT_EINVAL; }
    buf[0] = 0;
    if (n < 26) { errno = 34 /* ERANGE */; return 34; }
    char b[26];
    if (!asc_format(t, b)) { errno = EINVAL; return CRT_EINVAL; }
    for (int i = 0; i < 26; i++) buf[i] = (unsigned char)b[i];
    return 0;
}
static CDECL int tt_asctime_s(char *b, size_t n, const ms_tm *t) { return asctime_s_impl(b, n, t); }
static CDECL int tt__wasctime_s(WCHAR *b, size_t n, const ms_tm *t) { return asctime_s_impl(b, n, t); }
static CDECL char *tt__ctime64(const int64_t *t) { ms_tm *m = tt__localtime64(t); return m ? tt_asctime(m) : NULL; }
static CDECL char *tt__ctime32(const int32_t *t) { ms_tm *m = tt__localtime32(t); return m ? tt_asctime(m) : NULL; }
static CDECL WCHAR *tt__wctime64(const int64_t *t) { ms_tm *m = tt__localtime64(t); return m ? tt__wasctime(m) : NULL; }
static CDECL WCHAR *tt__wctime32(const int32_t *t) { ms_tm *m = tt__localtime32(t); return m ? tt__wasctime(m) : NULL; }
template <class C> static int ctime_s_impl(C *buf, size_t n, const int64_t *t, int64_t max)
{
    if (!buf || !n) { errno = EINVAL; return CRT_EINVAL; }
    buf[0] = 0;
    if (n < 26) { errno = 34; return 34; }
    ms_tm m;
    if (!t || !crt_time_conv(*t, max, true, &m)) { errno = EINVAL; return CRT_EINVAL; }
    return asctime_s_impl(buf, n, &m);
}
static CDECL int tt__ctime64_s(char *b, size_t n, const int64_t *t) { return ctime_s_impl(b, n, t, MAX_TIME64); }
static CDECL int tt__ctime32_s(char *b, size_t n, const int32_t *t) { int64_t v = t ? *t : 0; return ctime_s_impl(b, n, t ? &v : NULL, MAX_TIME32); }
static CDECL int tt__wctime64_s(WCHAR *b, size_t n, const int64_t *t) { return ctime_s_impl(b, n, t, MAX_TIME64); }
static CDECL int tt__wctime32_s(WCHAR *b, size_t n, const int32_t *t) { int64_t v = t ? *t : 0; return ctime_s_impl(b, n, t ? &v : NULL, MAX_TIME32); }
/* struct _timespec64 { __time64_t tv_sec; long tv_nsec; } (16 bytes on both architectures) */
struct ms_timespec64 { int64_t tv_sec; int32_t tv_nsec; };
static CDECL int tt__timespec64_get(ms_timespec64 *ts, int base)
{
    if (!ts || base != 1 /* TIME_UTC */) return 0;
    struct timespec h; clock_gettime(CLOCK_REALTIME, &h);
    ts->tv_sec = h.tv_sec; ts->tv_nsec = (int32_t)h.tv_nsec;
    return base;
}

/* ------------------------------------------------------------------ math (ms_abi wrappers) */

#define M1(n) static CDECL double tt_m_##n(double x) { return n(x); }
#define M2(n) static CDECL double tt_m_##n(double x, double y) { return n(x, y); }
#define M1F(n) static CDECL float tt_m_##n(float x) { return n(x); }
#define M2F(n) static CDECL float tt_m_##n(float x, float y) { return n(x, y); }
#define TT_M(n) { #n, (void *)tt_m_##n }
M1(sin) M1(cos) M1(tan) M1(asin) M1(acos) M1(atan) M1(sinh) M1(cosh) M1(tanh) M1(asinh) M1(acosh) M1(atanh)
M1(exp) M1(exp2) M1(expm1) M1(log) M1(log10) M1(log2) M1(log1p) M1(sqrt) M1(cbrt) M1(floor) M1(ceil) M1(round) M1(trunc)
M1(fabs) M1(rint) M1(nearbyint) M1(erf) M1(erfc) M1(tgamma) M1(lgamma) M1(logb)
M2(pow) M2(atan2) M2(fmod) M2(hypot) M2(fmin) M2(fmax) M2(copysign) M2(remainder) M2(nextafter) M2(fdim)
M1F(sinf) M1F(cosf) M1F(tanf) M1F(asinf) M1F(acosf) M1F(atanf) M1F(expf) M1F(exp2f) M1F(logf) M1F(log10f) M1F(log2f)
M1F(sqrtf) M1F(floorf) M1F(ceilf) M1F(roundf) M1F(truncf) M1F(fabsf) M1F(sinhf) M1F(coshf) M1F(tanhf) M1F(cbrtf) M1F(rintf)
M2F(powf) M2F(atan2f) M2F(fmodf) M2F(hypotf) M2F(fminf) M2F(fmaxf) M2F(copysignf)
static CDECL double tt_ldexp(double x, int e) { return ldexp(x, e); }
static CDECL double tt_frexp(double x, int *e) { return frexp(x, e); }
static CDECL double tt_modf(double x, double *i) { return modf(x, i); }
static CDECL float tt_modff(float x, float *i) { return modff(x, i); }
static CDECL float tt_ldexpf(float x, int e) { return ldexpf(x, e); }
static CDECL float tt_frexpf(float x, int *e) { return frexpf(x, e); }
static CDECL double tt_fma(double a, double b, double c) { return fma(a, b, c); }
static CDECL float tt_fmaf(float a, float b, float c) { return fmaf(a, b, c); }
static CDECL LONG tt_lround(double x) { return (LONG)lround(x); }
static CDECL LONG tt_lrint(double x) { return (LONG)lrint(x); }
static CDECL long long tt_llround(double x) { return llround(x); }
static CDECL long long tt_llrint(double x) { return llrint(x); }
static CDECL LONG tt_lroundf(float x) { return (LONG)lroundf(x); }
static CDECL LONG tt_lrintf(float x) { return (LONG)lrintf(x); }
static CDECL double tt__copysign(double x, double y) { return copysign(x, y); }
static CDECL double tt__chgsign(double x) { return -x; }
static CDECL double tt__hypot(double x, double y) { return hypot(x, y); }
static CDECL float tt__hypotf(float x, float y) { return hypotf(x, y); }
static CDECL double tt__logb(double x) { return logb(x); }
static CDECL double tt__nextafter(double x, double y) { return nextafter(x, y); }
static CDECL int tt__fdclass(float x);
static CDECL int tt__dclass(double x) { return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }
static CDECL int tt__fdclass(float x) { return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }   /* in float: 1e-40f is subnormal */
static CDECL int tt__dsign(double x) { return signbit(x) ? 0x8000 : 0; }
static CDECL int tt__fdsign(float x) { return signbit(x) ? 0x8000 : 0; }
/* MSVC's long double is double: the _ld* forms take and point to doubles. _dtest classifies through
 * a pointer, _dpcomp compares: _FP_LT 1, _FP_EQ 2, _FP_GT 4, 0 when unordered (NaN) */
static CDECL int tt__dtest(const double *x) { return tt__dclass(*x); }
static CDECL int tt__fdtest(const float *x) { return tt__fdclass(*x); }
static CDECL int tt__dpcomp(double x, double y) { return x < y ? 1 : x == y ? 2 : x > y ? 4 : 0; }
static CDECL int tt__fdpcomp(float x, float y) { return tt__dpcomp(x, y); }
static double crt_huge = HUGE_VAL;

/* ---- smaller msvcrt.dll exports Wine has and Titania lacked (src/msvcrt.cpp's ctype: the "C" table in every
 * locale, so the _l forms are the plain functions) ---- */
static CDECL int tt__isalnum_l(int c, void *) { return tt_isalnum(c); }
static CDECL int tt__isalpha_l(int c, void *) { return tt_isalpha(c); }
static CDECL int tt__iscntrl_l(int c, void *) { return tt_iscntrl(c); }
static CDECL int tt__isdigit_l(int c, void *) { return tt_isdigit(c); }
static CDECL int tt__isgraph_l(int c, void *) { return tt_isgraph(c); }
static CDECL int tt__islower_l(int c, void *) { return tt_islower(c); }
static CDECL int tt__isprint_l(int c, void *) { return tt_isprint(c); }
static CDECL int tt__isspace_l(int c, void *) { return tt_isspace(c); }
static CDECL int tt__isupper_l(int c, void *) { return tt_isupper(c); }
static CDECL int tt__isxdigit_l(int c, void *) { return tt_isxdigit(c); }
static CDECL int tt__iswalnum_l(WCHAR c, void *) { return tt_iswalnum(c); }
static CDECL int tt__iswgraph_l(WCHAR c, void *) { return tt_iswgraph(c); }
static CDECL int tt__iswctype_l(WCHAR c, WORD m, void *) { return tt_iswctype(c, m); }
static CDECL int tt___iscsym(int c) { return c == '_' || tt_isalnum(c); }
static CDECL int tt___iscsymf(int c) { return c == '_' || tt_isalpha(c); }
static CDECL int tt___toascii(int c) { return c & 0x7f; }
static CDECL int tt__memicmp_l(const void *a, const void *b, size_t n, void *) { return tt__memicmp(a, b, n); }
static CDECL int tt__wcsicmp_l(const WCHAR *a, const WCHAR *b, void *) { return tt__wcsicmp(a, b); }
static CDECL int tt__wcsnicmp_l(const WCHAR *a, const WCHAR *b, size_t n, void *) { return tt__wcsnicmp(a, b, n); }
/* _memccpy: copies up to n bytes, stopping after the first c; the byte after it in dst, or NULL */
static CDECL void *tt__memccpy(void *d, const void *s, int c, size_t n) { return memccpy(d, s, c, n); }
/* _strset/_strnset and the wide forms: the first n (all) characters become c */
static CDECL char *tt__strset(char *s, int c) { for (char *p = s; *p; p++) *p = (char)c; return s; }
static CDECL char *tt__strnset(char *s, int c, size_t n) { for (char *p = s; n && *p; p++, n--) *p = (char)c; return s; }
static CDECL WCHAR *tt__wcsset(WCHAR *s, WCHAR c) { for (WCHAR *p = s; *p; p++) *p = c; return s; }
static CDECL WCHAR *tt__wcsnset(WCHAR *s, WCHAR c, size_t n) { for (WCHAR *p = s; n && *p; p++, n--) *p = c; return s; }
/* the _s forms: the string must end within size (else it is emptied: invalid parameter, EINVAL) */
template <class C> static int strnset_s(C *s, size_t size, C c, size_t n)
{
    if (!s && !size && !n) return 0;
    if (!s || !size) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    size_t len = 0; while (len < size && s[len]) len++;
    if (len == size) { s[0] = 0; tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    for (size_t i = 0; i < len && i < n; i++) s[i] = c;
    return 0;
}
static CDECL int tt__strnset_s(char *s, size_t size, int c, size_t n) { return strnset_s<char>(s, size, (char)c, n); }
static CDECL int tt__wcsnset_s(WCHAR *s, size_t size, WCHAR c, size_t n) { return strnset_s<WCHAR>(s, size, c, n); }
static CDECL int tt__wcsset_s(WCHAR *s, size_t size, WCHAR c) { return strnset_s<WCHAR>(s, size, c, (size_t)-1); }
static CDECL ULONG tt__lrotl(ULONG v, int s) { s &= 31; return (v << s) | (v >> ((32 - s) & 31)); }
static CDECL ULONG tt__lrotr(ULONG v, int s) { s &= 31; return (v >> s) | (v << ((32 - s) & 31)); }
static CDECL uint64_t tt__rotr64(uint64_t v, int s) { s &= 63; return (v >> s) | (v << ((64 - s) & 63)); }
struct crt_complex { double x, y; };
static CDECL double tt__cabs(crt_complex z) { return hypot(z.x, z.y); }
/* Bessel functions: the C library's, EDOM for the second kind at x < 0 (and NaN) */
static CDECL double tt__j0(double x) { return j0(x); }
static CDECL double tt__j1(double x) { return j1(x); }
static CDECL double tt__jn(int n, double x) { return jn(n, x); }
static double bessel2(double x, double r) { if (!(x >= 0)) { errno = EDOM; return NAN; } return r; }
static CDECL double tt__y0(double x) { return bessel2(x, y0(x)); }
static CDECL double tt__y1(double x) { return bessel2(x, y1(x)); }
static CDECL double tt__yn(int n, double x) { return bessel2(x, yn(n, x)); }
/* the _s searches: the comparison gets the context first; NULL arguments are invalid parameters */
typedef int (CDECL *cmp_ctx_fn)(void *, const void *, const void *);
static CDECL void *tt_bsearch_s(const void *k, const void *b, size_t n, size_t sz, cmp_ctx_fn f, void *ctx)
{
    if (!k || !f || (n && (!b || !sz))) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t mid = lo + (hi - lo) / 2; const void *e = (const char *)b + mid * sz; int c = f(ctx, k, e); if (!c) return (void *)e; if (c < 0) hi = mid; else lo = mid + 1; }
    return NULL;
}
static CDECL void *tt__lfind_s(const void *k, const void *b, unsigned *num, size_t sz, cmp_ctx_fn f, void *ctx)
{
    if (!k || !num || !f || !sz || (*num && !b)) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    for (unsigned i = 0; i < *num; i++) { const char *e = (const char *)b + (size_t)i * sz; if (!f(ctx, k, e)) return (void *)e; }
    return NULL;
}

/* misc */
static CDECL unsigned tt__rotl(unsigned v, int s) { s &= 31; return (v << s) | (v >> ((32 - s) & 31)); }
static CDECL unsigned tt__rotr(unsigned v, int s) { s &= 31; return (v >> s) | (v << ((32 - s) & 31)); }
static CDECL uint64_t tt__rotl64(uint64_t v, int s) { s &= 63; return (v << s) | (v >> ((64 - s) & 63)); }
static CDECL unsigned short tt__byteswap_ushort(unsigned short v) { return __builtin_bswap16(v); }
static CDECL ULONG tt__byteswap_ulong(ULONG v) { return __builtin_bswap32(v); }
static CDECL uint64_t tt__byteswap_uint64(uint64_t v) { return __builtin_bswap64(v); }
static CDECL int tt__getpid(void) { return getpid(); }
static CDECL unsigned tt__getdrive(void) { return 3; }
static CDECL void tt__sleep(ULONG ms) { usleep(ms * 1000); }
static CDECL WCHAR *tt__wfullpath(WCHAR *buf, const WCHAR *path, size_t n);
/* bug: a buffer too small for the full path was filled anyway and returned (GetFullPathNameA's
 * "size needed" read as success); now NULL with ERANGE, as _wfullpath */
static CDECL char *tt__fullpath(char *b, const char *p, size_t n)
{
    WCHAR *wp = p ? tt_acp2w(p, -1) : NULL, *w = tt__wfullpath(NULL, wp, 0);
    free(wp);
    if (!w) return NULL;
    int need = tt_utf16_to_acp(w, -1, NULL, 0);
    if (!b) { b = (char *)tt_heap_alloc((size_t)need, false); n = (size_t)need; }   /* freed with free() */
    else if (n < (size_t)need) { tt_heap_free(w); errno = ERANGE; return NULL; }
    tt_utf16_to_acp(w, -1, b, need);
    tt_heap_free(w);
    return b;
}
static CDECL void tt__splitpath(const char *path, char *drv, char *dir, char *fn, char *ext)
{
    const char *p = path, *d = NULL, *e = NULL;
    if (path[0] && path[1] == ':') { if (drv) { drv[0] = path[0]; drv[1] = ':'; drv[2] = 0; } p += 2; } else if (drv) drv[0] = 0;
    for (const char *c = p; *c; c++) { if (*c == '\\' || *c == '/') d = c; if (*c == '.') e = c; }
    if (e && d && e < d) e = NULL;
    const char *fs = d ? d + 1 : p;
    if (dir) { size_t l = (size_t)(fs - p); memcpy(dir, p, l); dir[l] = 0; }
    if (fn) { size_t l = e ? (size_t)(e - fs) : strlen(fs); memcpy(fn, fs, l); fn[l] = 0; }
    if (ext) strcpy(ext, e ? e : "");
}
static CDECL int tt__splitpath_s(const char *p, char *d, size_t dn, char *di, size_t din, char *f, size_t fn, char *e, size_t en)
{ (void)dn; (void)din; (void)fn; (void)en; tt__splitpath(p, d, di, f, e); return 0; }

/* C++ operator new/delete (mingw libstdc++ is static; MSVC programs use msvcp/vcruntime) */
static CDECL void *tt__Znwm(size_t n) { return malloc(n ? n : 1); }
static CDECL void tt__ZdlPv(void *p) { free(p); }

/* data exports */
static int crt_argc_data;
static CDECL int *tt___p__dummy(void) { return &crt_argc_data; }

TT_EXPORTS("msvcrt", crt,
    TT_X(_Strftime), TT_X(_Wcsftime), TT_X(_strftime_l), TT_X(_wcsftime_l), TT_X(_set_new_handler), TT_X(_query_new_handler), { TT_64 ? "?_query_new_handler@@YAP6AH_K@ZXZ" : "?_query_new_handler@@YAP6AHI@ZXZ", (void *)tt__query_new_handler }, { TT_64 ? "?_set_new_handler@@YAP6AH_K@ZP6AH0@Z@Z" : "?_set_new_handler@@YAP6AHI@ZP6AHI@Z@Z", (void *)tt__set_new_handler },
    { "?_set_new_mode@@YAHH@Z", (void *)tt__set_new_mode }, { "?_query_new_mode@@YAHXZ", (void *)tt__query_new_mode }, TT_X(set_terminate), { "?set_terminate@@YAP6AXXZP6AXXZ@Z", (void *)tt_set_terminate },
    { "?terminate@@YAXXZ", (void *)tt_terminate }, { "_purecall", (void *)tt__purecall }, TT_X(_set_purecall_handler), TT_X(_get_purecall_handler),
    { TT_64 ? "??2@YAPEAX_K@Z" : "??2@YAPAXI@Z", (void *)tt_operator_new }, { TT_64 ? "??_U@YAPEAX_K@Z" : "??_U@YAPAXI@Z", (void *)tt_operator_new },
    { TT_64 ? "??3@YAXPEAX@Z" : "??3@YAXPAX@Z", (void *)tt_operator_delete }, { TT_64 ? "??_V@YAXPEAX@Z" : "??_V@YAXPAX@Z", (void *)tt_operator_delete },
    { "_malloc_crt", (void *)tt_malloc }, TT_X(_calloc_crt), TT_X(_encoded_null), TT_X(__clean_type_info_names_internal),
    { TT_64 ? "?_type_info_dtor_internal_method@type_info@@QEAAXXZ" : "?_type_info_dtor_internal_method@type_info@@QAEXXZ", (void *)tt_type_info_dtor_internal },
    TT_X(__CppXcptFilter), TT_X(__crtUnhandledException), TT_X(__crtTerminateProcess), TT_X(__crtSetUnhandledExceptionFilter), TT_X(__crtGetShowWindowMode),
    TT_X(__crtSleep), TT_X(__crtFlsAlloc), TT_X(__crtFlsFree), TT_X(__crtFlsGetValue), TT_X(__crtFlsSetValue), TT_X(__crtInitializeCriticalSectionEx),
    TT_X(__crtGetFileInformationByHandleEx), TT_X(__crtSetFileInformationByHandle), TT_X(__crtCreateSymbolicLinkW), TT_X(__crtGetLocaleInfoEx),
    TT_X(__crtIsPackagedApp), { "_realloc_crt", (void *)tt_realloc },  TT_X(__crtCaptureCurrentContext),
    { "__crtCapturePreviousContext", (void *)tt___crtCaptureCurrentContext }, TT_X(__crt_debugger_hook), TT_X(__strncnt), TT_X(_wrmdir), TT_X(wcsncat_s), TT_X(wmemmove_s), TT_X(_wgetenv_s), TT_X(_wgetdcwd), TT_X(wcstombs_s), TT_X(_wcstombs_s_l), { "__mb_cur_max", (void *)&mb_cur_max_var }, TT_X(_fstat32i64), { "_fstati64", TT_64 ? (void *)tt__fstat64 : (void *)tt__fstat32i64 },
    TT_X(remove), TT_X(_wremove), TT_X(_unlink), TT_X(rename), TT_X(_wrename), TT_X(_access), TT_X(_waccess), TT_X(_mkdir), TT_X(_wmkdir), TT_X(_rmdir), TT_X(_chdir), TT_X(_getcwd),
    TT_X(_stat64), TT_X(_wstat64), TT_X(_fstat64),
    TT_X(_errno), TT_X(_get_errno), TT_X(_set_errno), TT_X(__doserrno), TT_X(_lock), TT_X(_unlock),
    TT_X(__getmainargs), TT_X(__wgetmainargs), TT_X(__set_app_type), TT_X(_set_app_type), TT_X(__setusermatherr), TT_X(_setusermatherr),
    TT_X(_initterm), TT_X(_initterm_e), TT_X(_amsg_exit), TT_X(__p__environ), TT_X(__p__wenviron),
    TT_X(__p___argc), TT_X(__p___argv), TT_X(__p___wargv), TT_X(__p__acmdln), TT_X(__p__wcmdln),
    TT_X(__p__pgmptr), TT_X(__p__wpgmptr), TT_X(_get_pgmptr), TT_X(_get_wpgmptr), TT_X(__p__winver), TT_X(__p__winmajor),
    TT_X(__p__winminor), TT_X(__p__osver), TT_X(_get_winver), TT_X(_get_winmajor), TT_X(_get_winminor), TT_X(_get_osver),
    TT_X(_get_osplatform), TT_X(__p___initenv), TT_X(__p___winitenv), TT_X(__p___mb_cur_max), TT_X(__p__pctype), TT_X(__p__pwctype),
    TT_X(_get_environ), TT_X(_get_wenviron), { "_pwctype", (void *)&pwctype_ptr },
    { "_winver", (void *)&crt_winver }, { "_winmajor", (void *)&crt_winmajor }, { "_winminor", (void *)&crt_winminor },
    { "_osver", (void *)&crt_osver }, { "_osplatform", (void *)&crt_osplatform }, { "_pgmptr", (void *)&crt_pgmptr }, { "_wpgmptr", (void *)&crt_wpgmptr },
    TT_X(_configure_narrow_argv), TT_X(_configure_wide_argv), TT_X(_initialize_narrow_environment), TT_X(_initialize_wide_environment),
    TT_X(_get_initial_narrow_environment), TT_X(_get_initial_wide_environment), TT_X(_set_new_mode),
    TT_X(_set_error_mode), TT_X(_set_abort_behavior), TT_X(_wspawnv), TT_X(_wspawnve), TT_X(_wspawnvp), TT_X(_wspawnvpe), TT_X(_spawnv),
    TT_X(_spawnve), TT_X(_spawnvp), TT_X(_spawnvpe), TT_X(_spawnl), TT_X(_spawnlp), TT_X(_cwait), TT_X(_wsystem), TT_X(_popen), TT_X(_wpopen), TT_X(_pclose),
    TT_X(_execv), TT_X(_execve), TT_X(_execvp), TT_X(_execvpe), TT_X(_wexecv), TT_X(_wexecve), TT_X(_wexecvp), TT_X(_wexecvpe),
    TT_X(_execl), TT_X(_execle), TT_X(_execlp), TT_X(_execlpe), TT_X(_wexecl), TT_X(_wexecle), TT_X(_wexeclp), TT_X(_wexeclpe), TT_X(_chmod), TT_X(_wchmod), TT_X(_set_invalid_parameter_handler), TT_X(_get_invalid_parameter_handler), TT_X(_invalid_parameter), TT_X(_invalid_parameter_noinfo), TT_X(_invalid_parameter_noinfo_noreturn),
    TT_X(_invoke_watson), TT_X(_crt_debugger_hook),
    TT_X(_fpclass), TT_X(_isnan), TT_X(_finite),
    TT_X(_onexit), TT_X(atexit), TT_X(_crt_atexit), TT_X(_crt_at_quick_exit), TT_X(_cexit), TT_X(_c_exit), TT_X(exit), TT_X(_exit),
    TT_X(quick_exit), TT_X(abort), TT_X(terminate), TT_X(_initialize_onexit_table), TT_X(_register_onexit_function),
    TT_X(_execute_onexit_table), TT_X(_register_thread_local_exe_atexit_callback), TT_X(_seh_filter_exe), TT_X(_seh_filter_dll),
    TT_X(signal), TT_X(raise), TT_X(__pxcptinfoptrs),
    TT_X(malloc), TT_X(calloc), TT_X(realloc), TT_X(free), TT_X(_msize), TT_X(_recalloc), TT_X(_expand),
    TT_X(_aligned_malloc), TT_X(_aligned_free), TT_X(_aligned_realloc), TT_X(_aligned_msize),
    TT_X(_malloc_base), TT_X(_free_base), TT_X(_calloc_base), TT_X(_realloc_base), TT_X(_callnewh), TT_X(_query_new_mode), TT_X(_heapchk), TT_X(_resetstkoflw),
    TT_X(memcpy), TT_X(memmove), TT_X(memset), TT_X(memcmp), TT_X(memchr), TT_X(memcpy_s), TT_X(memmove_s), TT_X(_memicmp),
    TT_X(strlen), TT_X(strnlen), TT_X(strcmp), TT_X(strncmp), TT_X(_stricmp), TT_X(_strnicmp), TT_X(_stricmp_l), TT_X(_strnicmp_l), { "_strcmpi", (void *)tt__stricmp },
    { "stricmp", (void *)tt__stricmp }, { "strcasecmp", (void *)tt__stricmp }, { "strncasecmp", (void *)tt__strnicmp },
    TT_X(strcpy), TT_X(strncpy), TT_X(strcat), TT_X(strncat), TT_X(strcpy_s), TT_X(strcat_s), TT_X(strncpy_s), TT_X(strncat_s),
    TT_X(strchr), TT_X(strrchr), TT_X(strstr), TT_X(strpbrk), TT_X(strspn), TT_X(strcspn), TT_X(strtok), TT_X(strtok_s), TT_X(_strdup),
    { "strdup", (void *)tt__strdup }, TT_X(_strlwr), TT_X(_strupr), TT_X(_strlwr_s), TT_X(_strupr_s), TT_X(_strlwr_s_l), TT_X(_strupr_s_l), TT_X(_strlwr_l), TT_X(_strupr_l), TT_X(_strrev), TT_X(strerror), TT_X(strerror_s),
    TT_X(tolower), TT_X(toupper), TT_X(_tolower), TT_X(_toupper), TT_X(isalpha), TT_X(isdigit), TT_X(isalnum), TT_X(isspace), TT_X(isupper),
    TT_X(islower), TT_X(isxdigit), TT_X(ispunct), TT_X(isprint), TT_X(isgraph), TT_X(iscntrl), TT_X(isblank), TT_X(_isctype),
    { "_pctype", (void *)&ctype_ptr },
    TT_X(strtol), TT_X(strtoul), TT_X(_strtoi64), TT_X(_strtoui64), TT_X(strtoll), TT_X(strtoull),
    TT_X(atoi), TT_X(atol), TT_X(atoll), TT_X(_atoi64),
    TT_X(abs), TT_X(labs), TT_X(llabs), TT_X(_abs64), TT_X(div), TT_X(ldiv), TT_X(srand), TT_X(rand), TT_X(rand_s),
    TT_X(getenv), TT_X(getenv_s), TT_X(_dupenv_s), TT_X(_wgetenv), TT_X(_putenv), TT_X(_putenv_s),
    TT_X(qsort), TT_X(qsort_s), TT_X(bsearch),
    { "wcslen", (void *)tt_crt_wcslen }, TT_X(wcsnlen), TT_X(wcscmp), TT_X(wcsncmp), TT_X(_wcsicmp), TT_X(_wcsnicmp), TT_X(wcscpy), TT_X(wcsncpy), TT_X(wcscat), TT_X(wcsncat),
    TT_X(wcscpy_s), TT_X(wcscat_s), TT_X(wcsncpy_s), TT_X(wcschr), TT_X(wcsrchr), TT_X(wcsstr), TT_X(wcspbrk), TT_X(wcsspn), TT_X(wcscspn),
    TT_X(_wcsdup), TT_X(wcstok), TT_X(wcstok_s),
    TT_X(wmemcpy), TT_X(wmemmove), TT_X(wmemset), TT_X(wmemcmp), TT_X(wmemchr),
    TT_X(iswspace), TT_X(iswdigit), TT_X(iswalpha), TT_X(iswalnum), TT_X(iswupper), TT_X(iswlower), TT_X(iswxdigit), TT_X(iswpunct),
    TT_X(iswprint), TT_X(iswgraph), TT_X(iswcntrl), TT_X(iswblank), TT_X(iswascii), TT_X(__isascii), { "isascii", (void *)tt___isascii }, TT_X(iswctype), TT_X(is_wctype), TT_X(wctype), TT_X(wcstol), TT_X(wcstoul), TT_X(_wcstoi64), TT_X(_wtoi), TT_X(_wtol),
    TT_X(wcstombs), TT_X(mbstowcs), TT_X(mbtowc), TT_X(_mbtowc_l), TT_X(_mblen_l), TT_X(_mbstowcs_l), TT_X(_wcstombs_l), TT_X(_wctomb_l), TT_X(wctomb), TT_X(mbrtowc), TT_X(wcrtomb), TT_X(mbrlen), TT_X(mblen), TT_X(mbsrtowcs),
    TT_X(wcsrtombs), TT_X(btowc), TT_X(wctob),
    /* msvcrt.dll's names without a size take 32-bit times on x86 (bug: they were the 64-bit functions
     * there, and time(&t32) wrote 8 bytes) */
    TT_X(_time64), TT_X(_time32), { "time", TT_64 ? (void *)tt__time64 : (void *)tt__time32 }, TT_X(clock), TT_X(_localtime64), TT_X(_gmtime64),
    TT_X(_gmtime64_s), TT_X(_localtime32), { "localtime", TT_64 ? (void *)tt__localtime64 : (void *)tt__localtime32 },
    { "gmtime", TT_64 ? (void *)tt__gmtime64 : (void *)tt__gmtime32 }, { "gmtime_s", TT_64 ? (void *)tt__gmtime64_s : (void *)tt__gmtime32_s },
    TT_X(_gmtime32), TT_X(_gmtime32_s), TT_X(_mktime32), TT_X(_mkgmtime32), TT_X(wcsftime), TT_X(asctime), TT_X(asctime_s),
    TT_X(_wasctime), TT_X(_wasctime_s), TT_X(_ctime64), TT_X(_ctime32), { "ctime", TT_64 ? (void *)tt__ctime64 : (void *)tt__ctime32 },
    TT_X(_wctime64), TT_X(_wctime32), { "_wctime", TT_64 ? (void *)tt__wctime64 : (void *)tt__wctime32 }, TT_X(_ctime64_s), TT_X(_ctime32_s),
    TT_X(_wctime64_s), TT_X(_wctime32_s), { "ctime_s", TT_64 ? (void *)tt__ctime64_s : (void *)tt__ctime32_s },
    TT_X(_mktime64), { "mktime", TT_64 ? (void *)tt__mktime64 : (void *)tt__mktime32 }, TT_X(_mkgmtime64),
    { "_mkgmtime", TT_64 ? (void *)tt__mkgmtime64 : (void *)tt__mkgmtime32 }, TT_X(strftime), TT_X(_tzset), TT_X(_timespec64_get),
    TT_M(sin), TT_M(cos), TT_M(tan), TT_M(asin), TT_M(acos), TT_M(atan), TT_M(sinh), TT_M(cosh), TT_M(tanh), TT_M(asinh), TT_M(acosh), TT_M(atanh),
    TT_M(exp), TT_M(exp2), TT_M(expm1), TT_M(log), TT_M(log10), TT_M(log2), TT_M(log1p), TT_M(sqrt), TT_M(cbrt), TT_M(floor), TT_M(ceil),
    TT_M(round), TT_M(trunc), TT_M(fabs), TT_M(rint), TT_M(nearbyint), TT_M(erf), TT_M(erfc), TT_M(tgamma), TT_M(lgamma), TT_M(logb),
    TT_M(pow), TT_M(atan2), TT_M(fmod), TT_M(hypot), TT_M(fmin), TT_M(fmax), TT_M(copysign), TT_M(remainder), TT_M(nextafter), TT_M(fdim),
    TT_M(sinf), TT_M(cosf), TT_M(tanf), TT_M(asinf), TT_M(acosf), TT_M(atanf), TT_M(expf), TT_M(exp2f), TT_M(logf), TT_M(log10f), TT_M(log2f),
    TT_M(sqrtf), TT_M(floorf), TT_M(ceilf), TT_M(roundf), TT_M(truncf), TT_M(fabsf), TT_M(sinhf), TT_M(coshf), TT_M(tanhf), TT_M(cbrtf), TT_M(rintf),
    TT_M(powf), TT_M(atan2f), TT_M(fmodf), TT_M(hypotf), TT_M(fminf), TT_M(fmaxf), TT_M(copysignf),
    TT_X(ldexp), TT_X(frexp), TT_X(modf), TT_X(modff), TT_X(ldexpf), TT_X(frexpf), TT_X(fma), TT_X(fmaf), TT_X(lround), TT_X(lrint),
    TT_X(llround), TT_X(llrint), TT_X(lroundf), TT_X(lrintf), TT_X(_copysign), TT_X(_chgsign), TT_X(_hypot), TT_X(_hypotf), TT_X(_logb), TT_X(_nextafter),
    TT_X(_dclass), TT_X(_fdclass), TT_X(_dsign), TT_X(_fdsign), { "_ldclass", (void *)tt__dclass }, { "_ldsign", (void *)tt__dsign },
    TT_X(_dtest), TT_X(_fdtest), { "_ldtest", (void *)tt__dtest }, TT_X(_dpcomp), TT_X(_fdpcomp), { "_ldpcomp", (void *)tt__dpcomp }, { "_HUGE", (void *)&crt_huge },
    TT_X(_rotl), TT_X(_rotr), TT_X(_rotl64), TT_X(_rotr64), TT_X(_lrotl), TT_X(_lrotr), TT_X(_isalnum_l), TT_X(_isalpha_l), TT_X(_iscntrl_l),
    TT_X(_isdigit_l), TT_X(_isgraph_l), TT_X(_islower_l), TT_X(_isprint_l), TT_X(_isspace_l), TT_X(_isupper_l), TT_X(_isxdigit_l),
    TT_X(_iswalnum_l), TT_X(_iswgraph_l), TT_X(_iswctype_l), TT_X(__iscsym), TT_X(__iscsymf), TT_X(__toascii), TT_X(_memicmp_l),
    TT_X(_wcsicmp_l), TT_X(_wcsnicmp_l), TT_X(_memccpy), TT_X(_strset), TT_X(_strnset), TT_X(_wcsset), TT_X(_wcsnset), TT_X(_strnset_s),
    TT_X(_wcsnset_s), TT_X(_wcsset_s), TT_X(_cabs), TT_X(_j0), TT_X(_j1), TT_X(_jn), TT_X(_y0), TT_X(_y1), TT_X(_yn), TT_X(bsearch_s),
    TT_X(_lfind_s), TT_X(_byteswap_ushort), TT_X(_byteswap_ulong), TT_X(_byteswap_uint64),
    TT_X(_getpid), TT_X(_getdrive), TT_X(system), TT_X(_sleep), TT_X(_fullpath), TT_X(_splitpath), TT_X(_splitpath_s),
    TT_X(_Znwm), TT_X(_ZdlPv),
    { "__initenv", (void *)&crt_initenv }, { "__winitenv", (void *)&crt_winitenv }, { "_environ", (void *)&crt_environ },
    { "_wenviron", (void *)&crt_wenviron },
    { "__argc", (void *)&crt_argc }, { "__argv", (void *)&crt_argv }, { "__wargv", (void *)&crt_wargv },
    { "_acmdln", (void *)&crt_acmdln }, { "_wcmdln", (void *)&crt_wcmdln }, { "_dummy_p", (void *)tt___p__dummy })

/* ---- msvcrt.dll extras used by mingw-built games (Godot) ---- */
/* sharing flags (_SH_DENYRW ...) have no POSIX equivalent; Windows apps use them on their own files */
static CDECL WCHAR *tt__wgetcwd(WCHAR *b, int n)
{
    char *a = u8_getcwd(NULL, 0);
    if (!a) return NULL;
    WCHAR *w = tt_u2w(a, -1); free(a);
    if (!b) return w;                                        /* caller frees (malloc) */
    size_t l = tt_wcslen(w);
    if ((int)l + 1 > n) { free(w); errno = ERANGE; return NULL; }
    memcpy(b, w, (l + 1) * 2); free(w);
    return b;
}
static CDECL int tt__wchdir(const WCHAR *p) { char *a = tt_w2u(p, -1); int r = u8_chdir(a); free(a); return r; }
/* msvcrt x64 _fstat: struct _stat64i32 (32-bit size, 64-bit times), 48 bytes */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; int32_t st_size; ms_i64 st_atime_, st_mtime_, st_ctime_; } ms_stat64i32;
static_assert(sizeof(ms_stat64i32) == 48, "struct _stat64i32");
static_assert(sizeof(ms_stat64i32) == 48);
static CDECL int tt__fstat64i32(int fd, ms_stat64i32 *m)
{
    ms_stat64 s;
    int r = tt__fstat64(fd, &s);
    if (r) return r;
    m->st_dev = s.st_dev; m->st_ino = s.st_ino; m->st_mode = s.st_mode; m->st_nlink = s.st_nlink; m->st_uid = s.st_uid;
    m->st_gid = s.st_gid; m->st_rdev = s.st_rdev; m->st_size = (int32_t)s.st_size;
    m->st_atime_ = s.st_atime_; m->st_mtime_ = s.st_mtime_; m->st_ctime_ = s.st_ctime_;
    return 0;
}
/* timezone data (above, with _tzset): _timezone is seconds west of UTC, _tzname the standard/daylight names */
static CDECL int32_t *tt___p__timezone(void) { return &crt_timezone; }
static CDECL int32_t *tt___p__daylight(void) { return &crt_daylight; }
static CDECL int32_t *tt___p__dstbias(void) { return &crt_dstbias; }
static CDECL char **tt___p__tzname(void) { return crt_tzname; }

TT_EXPORTS("msvcrt", crt_games,
    TT_X(_wgetcwd), TT_X(_wchdir), TT_X(_fstat64i32),
    { "_timezone", (void *)&crt_timezone }, { "_daylight", (void *)&crt_daylight },
    { "_dstbias", (void *)&crt_dstbias }, { "_tzname", (void *)crt_tzname }, { "__p__timezone", (void *)tt___p__timezone },
    { "__p__daylight", (void *)tt___p__daylight }, { "__p__tzname", (void *)tt___p__tzname }, { "__p__dstbias", (void *)tt___p__dstbias })

/* ---- directory enumeration: _findfirst/_findnext/_findclose in all struct layouts ----
 * msvcrt's _findfirst/_wfindfirst use 64-bit times with a 32-bit size on x64 and 32-bit times on x86
 * (bug: x86 got the 64-bit times layout and programs read garbage times); the UCRT exports
 * every combination explicitly. All are built on FindFirstFileW. */
typedef struct { DWORD dwFileAttributes; DWORD ftC[2], ftA[2], ftW[2]; DWORD nFileSizeHigh, nFileSizeLow, r0, r1; WCHAR cFileName[260]; WCHAR cAlternateFileName[14]; DWORD x[3]; } crt_wfd;
typedef HANDLE (WINAPI *FindFirstFileW_fn)(const WCHAR *, crt_wfd *);
typedef BOOL (WINAPI *FindNextFileW_fn)(HANDLE, crt_wfd *);
typedef BOOL (WINAPI *FindClose_fn)(HANDLE);
enum find_layout { F32, F32I64, F64I32, F64 };
struct find_fields { unsigned attrib; int64_t tc, ta, tw; uint64_t size; const WCHAR *name; };
/* write one entry into the caller's struct; wide selects the name type */
static void find_store(void *out, find_layout L, bool wide, const find_fields &f)
{
    uint8_t *p = (uint8_t *)out;
    *(unsigned *)p = f.attrib;
    size_t name_off;
    switch (L) {
    case F32: *(int32_t *)(p + 4) = (int32_t)f.tc; *(int32_t *)(p + 8) = (int32_t)f.ta; *(int32_t *)(p + 12) = (int32_t)f.tw; *(uint32_t *)(p + 16) = (uint32_t)f.size; name_off = 20; break;
    case F32I64: *(int32_t *)(p + 4) = (int32_t)f.tc; *(int32_t *)(p + 8) = (int32_t)f.ta; *(int32_t *)(p + 12) = (int32_t)f.tw; *(uint64_t *)(p + 16) = f.size; name_off = 24; break;
    case F64I32: *(int64_t *)(p + 8) = f.tc; *(int64_t *)(p + 16) = f.ta; *(int64_t *)(p + 24) = f.tw; *(uint32_t *)(p + 32) = (uint32_t)f.size; name_off = 36; break;
    default: *(int64_t *)(p + 8) = f.tc; *(int64_t *)(p + 16) = f.ta; *(int64_t *)(p + 24) = f.tw; *(uint64_t *)(p + 32) = f.size; name_off = 40; break;
    }
    if (wide) { size_t n = tt_wcslen(f.name); if (n > 259) n = 259; memcpy(p + name_off, f.name, n * 2); ((WCHAR *)(p + name_off))[n] = 0; }
    else { char *u = tt_w2acp(f.name, -1); snprintf((char *)(p + name_off), 260, "%s", u); free(u); }
}
static void find_fill(void *out, find_layout L, bool wide, const crt_wfd &w)
{
    find_fields f;
    f.attrib = w.dwFileAttributes & 0x37;    /* _A_RDONLY|HIDDEN|SYSTEM|SUBDIR|ARCH */
    f.tc = ft_to_time(w.ftC); f.ta = ft_to_time(w.ftA); f.tw = ft_to_time(w.ftW);
    f.size = ((uint64_t)w.nFileSizeHigh << 32) | w.nFileSizeLow;
    f.name = w.cFileName;
    find_store(out, L, wide, f);
}
static intptr_t find_first(const WCHAR *spec, void *out, find_layout L, bool wide)
{
    static FindFirstFileW_fn ff = (FindFirstFileW_fn)tt_builtin_lookup("kernel32", "FindFirstFileW");
    crt_wfd w;
    HANDLE h = ff(spec, &w);
    if (h == (HANDLE)(LONG_PTR)-1) { errno = ENOENT; return -1; }
    find_fill(out, L, wide, w);
    return (intptr_t)h;
}
static int find_next(intptr_t h, void *out, find_layout L, bool wide)
{
    static FindNextFileW_fn fn = (FindNextFileW_fn)tt_builtin_lookup("kernel32", "FindNextFileW");
    crt_wfd w;
    if (h == -1 || !fn((HANDLE)h, &w)) { errno = ENOENT; return -1; }
    find_fill(out, L, wide, w);
    return 0;
}
static CDECL int tt__findclose(intptr_t h)
{
    static FindClose_fn fc = (FindClose_fn)tt_builtin_lookup("kernel32", "FindClose");
    if (h == -1 || !fc((HANDLE)h)) { errno = ENOENT; return -1; }
    return 0;
}
#define FIND_PAIR(suffix, layout)                                                                                         \
    static CDECL intptr_t tt__findfirst##suffix(const char *s, void *o) { WCHAR *w = tt_acp2w(s, -1); intptr_t r = find_first(w, o, layout, false); free(w); return r; } \
    static CDECL int tt__findnext##suffix(intptr_t h, void *o) { return find_next(h, o, layout, false); }               \
    static CDECL intptr_t tt__wfindfirst##suffix(const WCHAR *s, void *o) { return find_first(s, o, layout, true); }    \
    static CDECL int tt__wfindnext##suffix(intptr_t h, void *o) { return find_next(h, o, layout, true); }
FIND_PAIR(32, F32)
FIND_PAIR(32i64, F32I64)
FIND_PAIR(64i32, F64I32)
FIND_PAIR(64, F64)

/* ---- assorted UCRT/msvcrt entry points ---- */
/* __dllonexit(fn, &begin, &end): the onexit table of a DLL linked against the old msvcrt */
typedef void (CDECL *onexit_fn)(void);
static CDECL onexit_fn tt___dllonexit(onexit_fn fn, onexit_fn **begin, onexit_fn **end)
{
    if (!fn || !begin || !end) return NULL;
    size_t n = *begin ? (size_t)(*end - *begin) : 0;
    onexit_fn *t = (onexit_fn *)tt_heap_realloc(*begin, (n + 1) * sizeof *t, false);
    if (!t) return NULL;
    t[n] = fn; *begin = t; *end = t + n + 1;
    return fn;
}
static CDECL WCHAR *tt__wfullpath(WCHAR *buf, const WCHAR *path, size_t n)
{
    typedef DWORD (WINAPI *gfpn_fn)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static gfpn_fn gfpn = (gfpn_fn)tt_builtin_lookup("kernel32", "GetFullPathNameW");
    WCHAR dot[] = { '.', 0 };
    if (!path || !*path) path = dot;
    DWORD need = gfpn(path, 0, NULL, NULL);
    if (!need) { errno = ENOENT; return NULL; }
    if (!buf) { buf = (WCHAR *)tt_heap_alloc(need * sizeof(WCHAR), false); n = need; }   /* freed with free() */
    else if (n < need) { errno = ERANGE; return NULL; }
    gfpn(path, (DWORD)n, buf, NULL);
    return buf;
}
static CDECL int tt___lconv_init(void) { return 0; }
static CDECL void tt__lock_locales(void) {}
static CDECL void tt__unlock_locales(void) {}
/* sys_errlist: the CRT's messages, which follow the C library errno values */
static int crt_sys_nerr = 44;
static char *crt_sys_errlist[44];
__attribute__((constructor)) static void crt_errlist_init(void)
{
    static const char *const msgs[44] = { "No error", "Operation not permitted", "No such file or directory", "No such process",
        "Interrupted function call", "Input/output error", "No such device or address", "Arg list too long", "Exec format error",
        "Bad file descriptor", "No child processes", "Resource temporarily unavailable", "Not enough space", "Permission denied",
        "Bad address", "Unknown error", "Resource device", "File exists", "Improper link", "No such device", "Not a directory",
        "Is a directory", "Invalid argument", "Too many open files in system", "Too many open files", "Inappropriate I/O control operation",
        "Unknown error", "File too large", "No space left on device", "Invalid seek", "Read-only file system", "Too many links",
        "Broken pipe", "Domain error", "Result too large", "Unknown error", "Resource deadlock avoided", "Unknown error",
        "Filename too long", "No locks available", "Function not implemented", "Directory not empty", "Illegal byte sequence", "Unknown error" };
    for (int i = 0; i < 44; i++) crt_sys_errlist[i] = (char *)msgs[i];
}
static CDECL int *tt___sys_nerr(void) { return &crt_sys_nerr; }
static CDECL char **tt___sys_errlist(void) { return crt_sys_errlist; }
/* lpCmdLine as WinMain receives it: the command line after the program name */
template <class C> static C *after_program(C *s)
{
    if (!s) return s;
    bool q = false;
    while (*s && (q || (*s != ' ' && *s != '\t'))) { if (*s == '"') q = !q; s++; }
    while (*s == ' ' || *s == '\t') s++;
    return s;
}
static CDECL WCHAR *tt__get_wide_winmain_command_line(void) { return after_program(tt_cmdline_w); }
static CDECL char *tt__get_narrow_winmain_command_line(void) { extern char *tt_cmdline_acp(void); return after_program(tt_cmdline_acp()); }
/* FLT_ROUNDS: 0 toward zero, 1 nearest, 2 up, 3 down */
static CDECL int tt___fpe_flt_rounds(void)
{
    switch (fegetround()) { case FE_TOWARDZERO: return 0; case FE_UPWARD: return 2; case FE_DOWNWARD: return 3; default: return 1; }
}
static CDECL int tt__wputenv_s(const WCHAR *n, const WCHAR *v)
{
    if (!n || !v) { errno = EINVAL; return EINVAL; }
    char *a = tt_w2u(n, -1), *b = tt_w2u(v, -1);
    int r = u8_putenv_s(a, b); free(a); free(b);
    return r;
}
static CDECL int tt__wputenv(const WCHAR *s) { char *a = tt_w2u(s, -1); int r = u8_putenv(a); free(a); return r; }

TT_EXPORTS("msvcrt", crt_find,
    TT_X(_findfirst32), TT_X(_findnext32), TT_X(_wfindfirst32), TT_X(_wfindnext32), TT_X(_findfirst32i64), TT_X(_findnext32i64),
    TT_X(_wfindfirst32i64), TT_X(_wfindnext32i64), TT_X(_findfirst64i32), TT_X(_findnext64i32), TT_X(_wfindfirst64i32),
    TT_X(_wfindnext64i32), TT_X(_findfirst64), TT_X(_findnext64), TT_X(_wfindfirst64), TT_X(_wfindnext64), TT_X(_findclose),
    /* msvcrt.dll names: _finddata_t = 64-bit times (x86: 32-bit), 32-bit size; *i64 = 64-bit size */
    { "_findfirst", TT_64 ? (void *)tt__findfirst64i32 : (void *)tt__findfirst32 }, { "_findnext", TT_64 ? (void *)tt__findnext64i32 : (void *)tt__findnext32 },
    { "_wfindfirst", TT_64 ? (void *)tt__wfindfirst64i32 : (void *)tt__wfindfirst32 }, { "_wfindnext", TT_64 ? (void *)tt__wfindnext64i32 : (void *)tt__wfindnext32 },
    { "_findfirsti64", TT_64 ? (void *)tt__findfirst64 : (void *)tt__findfirst32i64 }, { "_findnexti64", TT_64 ? (void *)tt__findnext64 : (void *)tt__findnext32i64 },
    { "_wfindfirsti64", TT_64 ? (void *)tt__wfindfirst64 : (void *)tt__wfindfirst32i64 }, { "_wfindnexti64", TT_64 ? (void *)tt__wfindnext64 : (void *)tt__wfindnext32i64 },
    TT_X(__dllonexit), TT_X(_wfullpath), TT_X(__lconv_init), TT_X(_lock_locales), TT_X(_unlock_locales),
    TT_X(__sys_nerr), TT_X(__sys_errlist), { "_sys_nerr", (void *)&crt_sys_nerr },
    { "_sys_errlist", (void *)crt_sys_errlist }, TT_X(_get_wide_winmain_command_line), TT_X(_get_narrow_winmain_command_line),
    TT_X(__fpe_flt_rounds), TT_X(_wputenv_s), TT_X(_wputenv))

/* ---- UCRT accessors for the timezone globals (the UCRT exports functions, not data) ---- */
static CDECL int32_t *tt___timezone(void) { return &crt_timezone; }
static CDECL int32_t *tt___daylight(void) { return &crt_daylight; }
static CDECL int32_t *tt___dstbias(void) { return &crt_dstbias; }
static CDECL char **tt___tzname(void) { return crt_tzname; }
static CDECL int tt__get_timezone(int32_t *v) { if (!v) { errno = EINVAL; return EINVAL; } *v = crt_timezone; return 0; }
static CDECL int tt__get_daylight(int32_t *v) { if (!v) { errno = EINVAL; return EINVAL; } *v = crt_daylight; return 0; }
static CDECL int tt__get_dstbias(int32_t *v) { if (!v) { errno = EINVAL; return EINVAL; } *v = crt_dstbias; return 0; }
static CDECL int tt__get_tzname(size_t *ret, char *buf, size_t n, int i)
{
    /* the UCRT's order of checks: the buffer is emptied before the index is looked at */
    if (!buf != !n) { errno = EINVAL; return EINVAL; }
    if (buf) buf[0] = 0;
    if (!ret || i < 0 || i > 1) { errno = EINVAL; return EINVAL; }
    size_t l = strlen(crt_tzname[i]) + 1;
    *ret = l;
    if (!buf) return 0;
    if (n < l) return ERANGE;
    memcpy(buf, crt_tzname[i], l);
    return 0;
}
/* per-thread invalid parameter handlers (the handler is never called: Titania's CRT reports errors through errno) */
static thread_local void *crt_tl_ip_handler;
extern "C" void *tt_crt_tl_ip_handler(void) { return crt_tl_ip_handler; }
static CDECL void *tt__set_thread_local_invalid_parameter_handler(void *h) { void *o = crt_tl_ip_handler; crt_tl_ip_handler = h; return o; }
static CDECL void *tt__get_thread_local_invalid_parameter_handler(void) { return crt_tl_ip_handler; }
TT_EXPORTS("msvcrt", crt_tz_ucrt,
    TT_X(__timezone), TT_X(__daylight), TT_X(__dstbias), TT_X(__tzname), TT_X(_get_timezone), TT_X(_get_daylight),
    TT_X(_get_dstbias), TT_X(_get_tzname), TT_X(_set_thread_local_invalid_parameter_handler),
    TT_X(_get_thread_local_invalid_parameter_handler))



/* more of the integer/float conversion family; the locale only matters to the floating-point
 * forms (its decimal point) */
static CDECL int64_t tt__wcstoi64_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt__wcstoi64(s, e, b); }
static CDECL uint64_t tt__wcstoui64_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt__wcstoui64(s, e, b); }
static CDECL LONG tt__wcstol_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt_wcstol(s, e, b); }
static CDECL ULONG tt__wcstoul_l(const WCHAR *s, WCHAR **e, int b, void *l) { (void)l; return tt_wcstoul(s, e, b); }
static CDECL int64_t tt__atoi64_l(const char *s, void *l) { (void)l; return tt_atoll(s); }
static CDECL int64_t tt__strtoi64_l(const char *s, char **e, int b, void *l) { (void)l; return tt__strtoi64(s, e, b); }
static CDECL uint64_t tt__strtoui64_l(const char *s, char **e, int b, void *l) { (void)l; return tt__strtoui64(s, e, b); }
static CDECL LONG tt__strtol_l(const char *s, char **e, int b, void *l) { (void)l; return tt_strtol(s, e, b); }
static CDECL ULONG tt__strtoul_l(const char *s, char **e, int b, void *l) { (void)l; return tt_strtoul(s, e, b); }
TT_EXPORTS("msvcrt", crt_conv_more,
    TT_X(_wcstoui64), { "wcstoull", (void *)tt__wcstoui64 }, { "wcstoll", (void *)tt__wcstoi64 }, TT_X(_wtoi64),
    { "_wcstoll_l", (void *)tt__wcstoi64_l }, { "_wcstoull_l", (void *)tt__wcstoui64_l }, TT_X(_wtoi64_l), TT_X(_wtoi_l),
    TT_X(_wtol_l), TT_X(_wtoll), TT_X(_wtoll_l), TT_X(_atoi_l), { "_atol_l", (void *)tt__atoi_l }, TT_X(_atoi64_l),
    { "_atoll_l", (void *)tt__atoi64_l },
    TT_X(_wcstoi64_l), TT_X(_wcstoui64_l), TT_X(_wcstol_l), TT_X(_wcstoul_l), TT_X(_strtoi64_l), TT_X(_strtoui64_l),
    TT_X(_strtol_l), TT_X(_strtoul_l))

/* the NLS wrappers per CRT generation (see tt___crtCompareStringA); a NULL entry keeps msvcrt.dll's
 * signature from reaching a DLL where it differs */
TT_EXPORTS("msvcrt", crt_nls, TT_X(__crtCompareStringA), TT_X(__crtCompareStringW), TT_X(__crtLCMapStringA), TT_X(__crtLCMapStringW),
    TT_X(__crtGetLocaleInfoW))
#define CRT_NLS_80(dll, tag) TT_EXPORTS(dll, tag, { "__crtCompareStringA", (void *)crt80_CompareStringA }, { "__crtLCMapStringA", (void *)crt80_LCMapStringA }, \
    { "__crtCompareStringW", (void *)tt___crtCompareStringW }, { "__crtLCMapStringW", (void *)tt___crtLCMapStringW }, { "__crtGetLocaleInfoW", nullptr })
#define CRT_NLS_110(dll, tag) TT_EXPORTS(dll, tag, { "__crtCompareStringA", (void *)crt110_CompareStringA }, { "__crtLCMapStringA", (void *)crt110_LCMapStringA }, \
    { "__crtCompareStringW", (void *)crt110_CompareStringW }, { "__crtLCMapStringW", (void *)crt110_LCMapStringW }, { "__crtGetLocaleInfoW", nullptr })
CRT_NLS_80("msvcr80", crt_nls_80) CRT_NLS_80("msvcr90", crt_nls_90) CRT_NLS_80("msvcr100", crt_nls_100)
CRT_NLS_110("msvcr110", crt_nls_110) CRT_NLS_110("msvcr120", crt_nls_120)
/* the UCRT has none of them */
TT_EXPORTS("ucrtbase", crt_nls_ucrt, { "__crtCompareStringA", nullptr }, { "__crtLCMapStringA", nullptr }, { "__crtCompareStringW", nullptr },
    { "__crtLCMapStringW", nullptr }, { "__crtGetLocaleInfoW", nullptr })
