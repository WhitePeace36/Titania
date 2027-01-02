/*
 * msvcrt / UCRT subset for PE programs (mingw-w64 msvcrt and UCRT builds, plus the parts of
 * the MSVC UCRT that games import through api-ms-win-crt-*).
 * This file: errno, locks, startup and exit, memory, smaller CRT functions, math, the export tables.
 * The rest of the group (shared declarations in msvcrt_internal.h): msvcrt_file.cpp (stdio and
 * descriptors; more in msvcrt_io.cpp), msvcrt_str.cpp (narrow and wide strings, ctype),
 * msvcrt_time.cpp (time, time zones, strftime).
 *
 * ABI notes:
 *  - LLP64: 'long' is 32 bits, wchar_t is 16 bits. Every function here is ms_abi.
 *  - Variadic ms_abi args are contiguous 8-byte slots, so printf is a small formatter that
 *    walks a uint64_t cursor and delegates single conversions to host snprintf.
 *  - libm is SysV and may clobber xmm6-15, which are callee-saved on Windows: all math
 *    functions go through ms_abi wrappers (the compiler saves/restores those registers).
 */
#include "msvcrt_internal.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "crt_refuse.h"
#include "crt_o.h"
#include "crt_locale.h"
#include "crt_x87.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/leaf.h"
#include "util/mem_block.h"
#include "util/page_scan.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include <limits.h>
#include <sys/syscall.h>
#include <unordered_map>
/* ------------------------------------------------------------------ errno / locks / startup */

/* errno is the host's thread-local errno: Titania's CRT functions report through it, and the program's
 * own "errno = 0; strtod(...); if (errno)" sees exactly what the call set (copying the host value
 * into a separate variable on every _errno() call handed programs stale errors from unrelated calls). */
__thread int *tt_crt::tls_errno;
static TT_COLD_FN uintptr_t errno_init_cold(uintptr_t, uintptr_t)
{
    int *p = &errno;
    tls_errno = p;
    return (uintptr_t)p;
}
CDECL __attribute__((no_stack_protector)) int *tt_crt::tt__errno(void)
{
    int *p = tls_errno;
    return __builtin_expect(p != NULL, 1) ? p : (int *)TT_COLD_CALL(errno_init_cold, 0, 0);
}
WINAPI int tt_crt::crt_einval(int e) { tt_crt_invalid_parameter(); errno = e; return e; }
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int crt_invalid_param_einval_ms(void) { crt_invalid<D>(); return EINVAL; }
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int get_errno_slow_ms(int *e)
{
    if (!e) { crt_invalid<D>(); return EINVAL; }
    int *p = (int *)errno_init_cold(0, 0);
    *e = *p;
    return 0;
}
static CDECL __attribute__((noinline, cold)) int set_errno_init_ms(int e)
{
    int *p = (int *)errno_init_cold(0, 0);
    *p = e;
    return 0;
}
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) int tt__get_errno(int *e)
{
    int *p = tls_errno;
    if (__builtin_expect(!e || !p, 0)) return get_errno_slow_ms<D>(e);
    *e = *p;
    return 0;   /* NULL: errno is kept */
}
static CDECL __attribute__((no_stack_protector)) int tt__set_errno(int e)
{
    int *p = tls_errno;
    if (__builtin_expect(!p, 0)) return set_errno_init_ms(e);
    *p = e;
    return 0;
}
struct CrtTlsLow {
    ULONG doserrno;
    char asc_buf[26];
    WCHAR wasc_buf[26];
};
static pthread_key_t g_crt_tls_low_key;
static pthread_once_t g_crt_tls_low_once = PTHREAD_ONCE_INIT;
static bool g_crt_tls_low_ready = false;
static __thread CrtTlsLow *tls_crt_low;
static void crt_tls_low_dtor(void *p) { tls_crt_low = NULL; tt_heap_free(p); }
static void crt_tls_low_key_init(void) { g_crt_tls_low_ready = (pthread_key_create(&g_crt_tls_low_key, crt_tls_low_dtor) == 0); }
static CDECL __attribute__((noinline, cold)) CrtTlsLow *crt_tls_low_alloc_cold(void)
{
    pthread_once(&g_crt_tls_low_once, crt_tls_low_key_init);
    if (!g_crt_tls_low_ready) { errno = ENOMEM; return NULL; }
    auto *p = static_cast<CrtTlsLow *>(tt_heap_alloc(sizeof(CrtTlsLow), true));
    if (!p) { errno = ENOMEM; return NULL; }
    if (pthread_setspecific(g_crt_tls_low_key, p) != 0) { tt_heap_free(p); errno = ENOMEM; return NULL; }
    tls_crt_low = p;
    return p;
}
static inline CrtTlsLow *crt_tls_low_get(void)
{
    CrtTlsLow *p = tls_crt_low;
    return __builtin_expect(p != NULL, 1) ? p : crt_tls_low_alloc_cold();
}
/* kernel32's export as msvcrt's imports reach it: a program's inline hooks there (and on kernelbase) run */
extern WINAPI void *tt_builtin_export_hookable(void **slot, const char *dll, const char *name);   /* loader.cpp */
#ifdef __x86_64__
static __thread ULONG crt_doserrno;
extern "C" WINAPI ULONG *tt_crt_doserrno(void) { return &crt_doserrno; }
static CDECL ULONG *tt___doserrno(void) { TT_LEAF(); return &crt_doserrno; }
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) int tt__get_doserrno(ULONG *e)
{
    if constexpr (D == CRT_MSVCRT) TT_LEAF();
    if (__builtin_expect(!e, 0)) return crt_invalid_param_einval_ms<D>();   /* errno is kept */
    *e = crt_doserrno;
    return 0;
}
static CDECL int tt__set_doserrno(ULONG e) { TT_LEAF(); crt_doserrno = e; return 0; }
#else
static __thread ULONG crt_doserrno_oom_sink;
extern "C" WINAPI ULONG *tt_crt_doserrno(void) { CrtTlsLow *t = crt_tls_low_get(); return t ? &t->doserrno : &crt_doserrno_oom_sink; }
static CDECL ULONG *tt___doserrno(void) { CrtTlsLow *t = crt_tls_low_get(); return t ? &t->doserrno : NULL; }
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) int tt__get_doserrno(ULONG *e)
{
    if (__builtin_expect(!e, 0)) return crt_invalid_param_einval_ms<D>();   /* errno is kept */
    CrtTlsLow *t = crt_tls_low_get();
    if (!t) { *e = 0; return ENOMEM; }
    *e = t->doserrno;
    return 0;
}
static CDECL int tt__set_doserrno(ULONG e)
{
    CrtTlsLow *t = crt_tls_low_get();
    if (!t) return ENOMEM;
    t->doserrno = e;
    return 0;
}
#endif
/* a host (Linux) errno as the Windows CRT's: 1-34 are the same numbers except the two Linux-only ones; above that the
 * numbering differs (Linux's ENOTEMPTY 39 is Windows' ENOLCK, Windows' ENOTEMPTY is 41) and the POSIX supplement
 * lives at 100-140. Host codes Windows has no name for become EIO (the call failed in the
 * file system), quota becomes ENOSPC. (Audit 6.2: _rmdir on a non-empty directory left Linux's 39.) */
int tt_crt::crt_host_errno(int e)
{
    if (e >= 0 && e <= 34) return e == ENOTBLK ? 22 /* EINVAL */ : e == ETXTBSY ? 139 : e;
    switch (e) {
    case EDEADLK: return 36;          case ENAMETOOLONG: return 38;     case ENOLCK: return 39;
    case ENOSYS: return 40;           case ENOTEMPTY: return 41;        case EILSEQ: return 42;
    case EADDRINUSE: return 100;      case EADDRNOTAVAIL: return 101;   case EAFNOSUPPORT: return 102;
    case EALREADY: return 103;        case EBADMSG: return 104;         case ECANCELED: return 105;
    case ECONNABORTED: return 106;    case ECONNREFUSED: return 107;    case ECONNRESET: return 108;
    case EDESTADDRREQ: return 109;    case EHOSTUNREACH: return 110;    case EIDRM: return 111;
    case EINPROGRESS: return 112;     case EISCONN: return 113;         case ELOOP: return 114;
    case EMSGSIZE: return 115;        case ENETDOWN: return 116;        case ENETRESET: return 117;
    case ENETUNREACH: return 118;     case ENOBUFS: return 119;         case ENODATA: return 120;
    case ENOLINK: return 121;         case ENOMSG: return 122;          case ENOPROTOOPT: return 123;
    case ENOSR: return 124;           case ENOSTR: return 125;          case ENOTCONN: return 126;
    case ENOTRECOVERABLE: return 127; case ENOTSOCK: return 128;        case ENOTSUP: return 129;   /* = EOPNOTSUPP on Linux: from file systems (xattrs, fallocate) mostly, Windows' ENOTSUP */
    case EOVERFLOW: return 132;       case EOWNERDEAD: return 133;      case EPROTO: return 134;
    case EPROTONOSUPPORT: return 135; case EPROTOTYPE: return 136;      case ETIME: return 137;
    case ETIMEDOUT: return 138;
    case EDQUOT: return 28 /* ENOSPC */;
    }
    return 5 /* EIO */;
}

struct alignas(64) crt_lock_slot {
    uint32_t state;   /* 0 free, 1 held, 2 held with waiters */
    pid_t owner;
    uint32_t depth;
};
static crt_lock_slot crt_locks[64];
static __thread pid_t crt_self_tid __attribute__((tls_model("local-exec")));
static CDECL __attribute__((noinline, cold)) void crt_lock_slow(int idx)
{
    pid_t self = crt_self_tid;
    if (!self) { self = (pid_t)syscall(SYS_gettid); crt_self_tid = self; }
    crt_lock_slot *s = &crt_locks[idx];
    if (__atomic_load_n(&s->owner, __ATOMIC_RELAXED) == self) {
        s->depth++;
        return;
    }
    uint32_t c = 0;
    if (!__atomic_compare_exchange_n(&s->state, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (c != 2u) c = __atomic_exchange_n(&s->state, 2u, __ATOMIC_ACQUIRE);
        if (c != 0u) {
            extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;
            uintptr_t prev_futex = tt_blocked_futex;
            tt_blocked_futex = (uintptr_t)&s->state;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            do {
                tt_futex_wait(&s->state, 2u, NULL);
                c = __atomic_exchange_n(&s->state, 2u, __ATOMIC_ACQUIRE);
            } while (c != 0u);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
    }
    __atomic_store_n(&s->owner, self, __ATOMIC_RELAXED);
    s->depth = 1u;
}
static CDECL __attribute__((noinline, cold)) void crt_unlock_wake(int idx)
{
    tt_futex_wake(&crt_locks[idx].state, 1);
}
static CDECL __attribute__((no_stack_protector)) void tt__lock(int n)
{
    int idx = n & 63;
    pid_t self = crt_self_tid;
    if (__builtin_expect(self != 0, 1)) {
        crt_lock_slot *s = &crt_locks[idx];
        if (__atomic_load_n(&s->owner, __ATOMIC_RELAXED) == self) {
            s->depth++;
            return;
        }
        uint32_t c = 0;
        if (__builtin_expect(__atomic_compare_exchange_n(&s->state, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1)) {
            __atomic_store_n(&s->owner, self, __ATOMIC_RELAXED);
            s->depth = 1u;
            return;
        }
    }
    crt_lock_slow(idx);
}
static CDECL __attribute__((no_stack_protector)) void tt__unlock(int n)
{
    int idx = n & 63;
    crt_lock_slot *s = &crt_locks[idx];
    pid_t self = crt_self_tid;
    if (__builtin_expect(!self || __atomic_load_n(&s->owner, __ATOMIC_RELAXED) != self || s->depth == 0, 0)) return;
    if (--s->depth != 0) return;
    __atomic_store_n(&s->owner, 0, __ATOMIC_RELAXED);
    if (__builtin_expect(__atomic_exchange_n(&s->state, 0u, __ATOMIC_RELEASE) == 2u, 0))
        crt_unlock_wake(idx);
}
extern "C" void tt_crt_lock(int n) { tt__lock(n); }
extern "C" void tt_crt_unlock(int n) { tt__unlock(n); }
/* for the flush at process exit: no waiting; *owner: the Linux thread that holds it (0: none seen). */
extern "C" bool tt_crt_trylock(int n, pid_t *owner)
{
    pid_t self = crt_self_tid;
    if (!self) { self = (pid_t)syscall(SYS_gettid); crt_self_tid = self; }
    crt_lock_slot *s = &crt_locks[n & 63];
    if (__atomic_load_n(&s->owner, __ATOMIC_RELAXED) == self) { s->depth++; return true; }
    uint32_t c = 0;
    if (__atomic_compare_exchange_n(&s->state, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        __atomic_store_n(&s->owner, self, __ATOMIC_RELAXED);
        s->depth = 1u;
        return true;
    }
    *owner = __atomic_load_n(&s->owner, __ATOMIC_RELAXED);
    return false;
}

static const int CRT_NERR = 43;
static CDECL void __attribute__((noreturn)) tt__exit(int c);
#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
extern "C" WORD **tt_crt_low_pctype_slot(void);
extern "C" WORD **tt_crt_low_pwctype_slot(void);
extern "C" char ***tt_crt_low_environ_slot(void);
extern "C" char ***tt_crt_low_initenv_slot(void);
extern "C" WCHAR ***tt_crt_low_wenviron_slot(void);
extern "C" WCHAR ***tt_crt_low_winitenv_slot(void);
struct MsvcrtLowData {
    int mb_cur_max;
    void (CDECL *aexit_rtn)(int);
    unsigned winver;
    unsigned winmajor;
    unsigned winminor;
    unsigned osver;
    unsigned osplatform;
    char *pgmptr;
    WCHAR *wpgmptr;
    double huge;
    int argc;
    char **argv;
    WCHAR **wargv;
    char *acmdln;
    WCHAR *wcmdln;
    int ucrt_argc;
    char **ucrt_argv;
    WCHAR **ucrt_wargv;
    int dummy_data;
    int sys_nerr;
    char *sys_errlist[CRT_NERR + 1];
    const char *posix_errlist[41];
    const char *unknown_err;
};
static MsvcrtLowData *g_msvcrt_low;
static MsvcrtLowData *msvcrt_low_init(void);
static inline MsvcrtLowData *msvcrt_low(void)
{
    MsvcrtLowData *d = __atomic_load_n(&g_msvcrt_low, __ATOMIC_ACQUIRE);
    return __builtin_expect(d != nullptr, 1) ? d : msvcrt_low_init();
}
extern "C" int *tt_crt_low_mb_cur_max_slot(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->mb_cur_max : nullptr; }
static void *crt_argv_heap_alloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
#endif
static int crt_argc; static char **crt_argv; static WCHAR **crt_wargv;
static char *crt_acmdln; static WCHAR *crt_wcmdln;
static unsigned crt_app_type;

extern "C" void tt_crt_io_init(void);   /* msvcrt_io.cpp: the standard descriptors and streams before main */
static WINAPI void build_pgmptr(void);
extern "C" WCHAR **tt_cmdline_to_argv(const WCHAR *cl, bool ucrt, int *argc, void *(*alloc)(size_t), bool *quoted);
static void expand_wildcards(std::vector<WCHAR *> &out, WCHAR *arg);
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
/* the UCRT's own argv (ucrtbase parses by the VC++ 2008+ rules, msvcrt.dll by its older ones; misc.cpp) */
static int ucrt_argc; static char **ucrt_argv; static WCHAR **ucrt_wargv;
static pthread_mutex_t args_lock = PTHREAD_MUTEX_INITIALIZER;
/* __argc/__argv/__wargv from GetCommandLineW, as the runtime parses it (bug: argv came from Titania's own split,
 * by the UCRT's rules for msvcrt.dll too and with the general rules for the program name, so "a""b c" and
 * "C:\x\app.exe"arg differed from Windows); expand: the wildcards (__getmainargs's glob, setargv.obj) */
static void parse_args(bool ucrt, bool expand)
{
    int n = 0;
    bool *quoted = (bool *)calloc(tt_wcslen(tt_cmdline_w) / 2 + 3, sizeof(bool));
#ifdef __x86_64__
    WCHAR **w = quoted ? tt_cmdline_to_argv(tt_cmdline_w, ucrt, &n, malloc, quoted) : NULL;
#else
    WCHAR **w = quoted ? tt_cmdline_to_argv(tt_cmdline_w, ucrt, &n, crt_argv_heap_alloc, quoted) : NULL;
#endif
    if (!w) { free(quoted); return; }
    std::vector<WCHAR *> v;
    /* msvcrt.dll leaves a quoted argument as it is ("*.txt"); the UCRT expands it too */
    for (int i = 0; i < n; i++) { if (expand && i && (ucrt || !quoted[i])) expand_wildcards(v, w[i]); else v.push_back(w[i]); }
    free(quoted);
#ifdef __x86_64__
    WCHAR **wa = (WCHAR **)calloc(v.size() + 1, sizeof(WCHAR *));
    char **na = (char **)calloc(v.size() + 1, sizeof(char *));
    if (!wa || !na) { free(wa); free(na); return; }
    for (size_t i = 0; i < v.size(); i++) { wa[i] = v[i]; na[i] = tt_w2acp(v[i], -1); }   /* argv: the ANSI code page */
    /* earlier arrays stay: a program may still hold them (the strings live in their parse's block) */
    if (ucrt) { ucrt_argc = (int)v.size(); ucrt_argv = na; ucrt_wargv = wa; }
    else { crt_argc = (int)v.size(); crt_argv = na; crt_wargv = wa; }
#else
    WCHAR **wa = (WCHAR **)tt_heap_alloc((v.size() + 1) * sizeof(WCHAR *), true);
    char **na = (char **)tt_heap_alloc((v.size() + 1) * sizeof(char *), true);
    if (!wa || !na) { tt_heap_free(wa); tt_heap_free(na); return; }
    for (size_t i = 0; i < v.size(); i++) {
        wa[i] = v[i];
        char *tmp = tt_w2acp(v[i], -1);
        if (tmp) {
            size_t len = strlen(tmp) + 1;
            char *lows = (char *)tt_heap_alloc(len, false);
            if (lows) memcpy(lows, tmp, len);
            free(tmp);
            na[i] = lows;
        }
    }
    if (MsvcrtLowData *d = msvcrt_low()) {
        if (ucrt) { d->ucrt_argc = (int)v.size(); d->ucrt_argv = na; d->ucrt_wargv = wa; }
        else { d->argc = (int)v.size(); d->argv = na; d->wargv = wa; }
    }
    if (ucrt) { ucrt_argc = (int)v.size(); ucrt_argv = na; ucrt_wargv = wa; }
    else { crt_argc = (int)v.size(); crt_argv = na; crt_wargv = wa; }
#endif
}
static uint32_t crt_args_ready = 0;
static uint32_t ucrt_args_ready = 0;
static WINAPI __attribute__((noinline, cold)) void build_args_slow(void)
{
    tt_crt_io_init();
    build_pgmptr();
    pthread_mutex_lock(&args_lock);
#ifdef __x86_64__
    if (!crt_argv) {
        parse_args(false, false);
        extern char *tt_cmdline_acp(void);
        crt_acmdln = tt_cmdline_acp(); crt_wcmdln = tt_cmdline_w;
    }
#else
    MsvcrtLowData *d = msvcrt_low();
    if (!crt_argv) {
        parse_args(false, false);
        extern char *tt_cmdline_acp(void);
        char *ac = tt_cmdline_acp();
        if (ac && (uintptr_t)ac >= 0x80000000u) {
            size_t len = strlen(ac) + 1;
            char *lowc = (char *)tt_heap_alloc(len, false);
            if (lowc) memcpy(lowc, ac, len);
            ac = lowc;
        }
        WCHAR *wc = tt_cmdline_w;
        if (wc && (uintptr_t)wc >= 0x80000000u) {
            size_t len = tt_wcslen(wc) + 1;
            WCHAR *loww = (WCHAR *)tt_heap_alloc(len * sizeof(WCHAR), false);
            if (loww) memcpy(loww, wc, len * sizeof(WCHAR));
            wc = loww;
        }
        crt_acmdln = ac; crt_wcmdln = wc;
        if (d) { d->acmdln = ac; d->wcmdln = wc; }
    }
#endif
    if (crt_argv) __atomic_store_n(&crt_args_ready, 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&args_lock);
}
static inline __attribute__((always_inline)) void build_args(void)
{
    if (__builtin_expect(!__atomic_load_n(&crt_args_ready, __ATOMIC_ACQUIRE), 0)) build_args_slow();
}
static WINAPI __attribute__((noinline, cold)) void build_ucrt_args_slow(int mode)
{
    build_args();
    pthread_mutex_lock(&args_lock);
    if (mode || !ucrt_argv) {
        parse_args(true, mode == 2);
        if (ucrt_argv) __atomic_store_n(&ucrt_args_ready, 1u, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&args_lock);
}
static inline __attribute__((always_inline)) void build_ucrt_args(int mode)
{
    if (__builtin_expect(mode != 0 || !__atomic_load_n(&ucrt_args_ready, __ATOMIC_ACQUIRE), 0)) build_ucrt_args_slow(mode);
}

/* glob: _dowildcard (mingw) or setargv.obj: expand wildcards; every call parses again (a file made since shows) */
static CDECL int tt___getmainargs(int *argc, char ***argv, char ***env, int glob, void *si)
{
    (void)si; build_args(); env_init(false);
    pthread_mutex_lock(&args_lock); parse_args(false, glob != 0); pthread_mutex_unlock(&args_lock);
#ifdef __x86_64__
    *argc = crt_argc; *argv = crt_argv; *env = crt_environ; return 0;
#else
    MsvcrtLowData *d = msvcrt_low();
    char ***ep = tt_crt_low_environ_slot();
    *argc = d ? d->argc : 0; *argv = d ? d->argv : NULL; *env = ep ? *ep : NULL; return 0;
#endif
}
static CDECL int tt___wgetmainargs(int *argc, WCHAR ***argv, WCHAR ***env, int glob, void *si)
{
    (void)si; build_args(); env_init(false); env_init(true);   /* msvcrt.dll has _environ in a wmain program too */
    pthread_mutex_lock(&args_lock); parse_args(false, glob != 0); pthread_mutex_unlock(&args_lock);
#ifdef __x86_64__
    *argc = crt_argc; *argv = crt_wargv; *env = crt_wenviron; return 0;
#else
    MsvcrtLowData *d = msvcrt_low();
    WCHAR ***ep = tt_crt_low_wenviron_slot();
    *argc = d ? d->argc : 0; *argv = d ? d->wargv : NULL; *env = ep ? *ep : NULL; return 0;
#endif
}
static CDECL void tt___set_app_type(int t) { TT_LEAF(); __atomic_store_n(&crt_app_type, (unsigned)t, __ATOMIC_RELEASE); }
static CDECL void tt__set_app_type(int t) { TT_LEAF(); __atomic_store_n(&crt_app_type, (unsigned)t, __ATOMIC_RELEASE); }
static CDECL int tt___get_app_type(void) { TT_LEAF(); return (int)__atomic_load_n(&crt_app_type, __ATOMIC_ACQUIRE); }   /* what __set_app_type stored (msvcrt) */
struct ms_math_exception { int type; char *name; double arg1, arg2, retval; };
static_assert(offsetof(ms_math_exception, arg1) == (TT_64 ? 16 : 8));
typedef int (CDECL *matherr_fn)(ms_math_exception *);
static matherr_fn crt_matherr_func;
static double crt_math_error(int type, const char *name, double arg1, double arg2, double retval, int saved_errno, bool underflow_erange = false)
{
    ms_math_exception ex = { type, (char *)name, arg1, arg2, retval };
    matherr_fn fn = __atomic_load_n(&crt_matherr_func, __ATOMIC_ACQUIRE);
    bool callable = fn && tt_code_callable((const void *)fn);
    if (callable) {
        int handled = 0;
        { tt::AppCall app; handled = fn(&ex); }
        if (handled) {
            errno = saved_errno;
            return ex.retval;
        }
    }
    switch (type) {
    case 1: /* _DOMAIN */ errno = EDOM; break;
    case 2: /* _SING */
    case 3: /* _OVERFLOW */ errno = ERANGE; break;
    /* _UNDERFLOW: reported to the handler only; x64 UCRT pow sets ERANGE when the program has no handler (Win11
     * 26100: pow(2, -1075) ERANGE; with a handler that returns 0 errno stays, Wine's ucrtbase misc.c) */
    case 4: errno = underflow_erange && !callable ? ERANGE : saved_errno; break;
    default: break;
    }
    return ex.retval;
}
static CDECL void tt___setusermatherr(matherr_fn f) { TT_LEAF(); __atomic_store_n(&crt_matherr_func, f, __ATOMIC_RELEASE); }
static CDECL void tt__setusermatherr(matherr_fn f) { TT_LEAF(); __atomic_store_n(&crt_matherr_func, f, __ATOMIC_RELEASE); }
typedef void (CDECL *vfn)(void);
typedef int (CDECL *ifn)(void);
static CDECL void tt__initterm(vfn *b, vfn *e) { for (; b < e; b++) if (*b) (*b)(); }
static CDECL int tt__initterm_e(ifn *b, ifn *e) { for (; b < e; b++) if (*b) { int r = (*b)(); if (r) return r; } return 0; }
static void (CDECL *crt_aexit_rtn)(int) = tt__exit;
static CDECL void tt__amsg_exit(int n)
{
    tt_log("CRT runtime error R60%02d\n", n);
#ifdef __x86_64__
    void (CDECL *fn)(int) = __atomic_load_n(&crt_aexit_rtn, __ATOMIC_ACQUIRE);
#else
    MsvcrtLowData *d = msvcrt_low();
    void (CDECL *fn)(int) = d ? __atomic_load_n(&d->aexit_rtn, __ATOMIC_ACQUIRE) : tt__exit;
#endif
    if (fn && tt_code_callable((const void *)fn)) {
        if (tt_code_is_titania((const void *)fn)) fn(255);
        else { tt::AppCall app; fn(255); }
    }
    tt_exit_process(255);
}
#ifdef __x86_64__
static CDECL char ***tt___p__environ(void) { if (!crt_environ) env_init(false); return &crt_environ; }   /* UCRT programs come here for every use of environ */
static CDECL WCHAR ***tt___p__wenviron(void) { TT_LEAF(); return &crt_wenviron; }
static CDECL int *tt___p___argc(void) { build_args(); return &crt_argc; }
static CDECL char ***tt___p___argv(void) { build_args(); return &crt_argv; }
static CDECL WCHAR ***tt___p___wargv(void) { build_args(); return &crt_wargv; }
static CDECL char **tt___p__acmdln(void) { build_args(); return &crt_acmdln; }
static CDECL WCHAR **tt___p__wcmdln(void) { build_args(); return &crt_wcmdln; }
#else
static CDECL char ***tt___p__environ(void) { char ***ep = tt_crt_low_environ_slot(); if (!ep) return NULL; if (!*ep) env_init(false); return ep; }
static CDECL WCHAR ***tt___p__wenviron(void) { return tt_crt_low_wenviron_slot(); }
static CDECL int *tt___p___argc(void) { build_args(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->argc : NULL; }
static CDECL char ***tt___p___argv(void) { build_args(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->argv : NULL; }
static CDECL WCHAR ***tt___p___wargv(void) { build_args(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->wargv : NULL; }
static CDECL char **tt___p__acmdln(void) { build_args(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->acmdln : NULL; }
static CDECL WCHAR **tt___p__wcmdln(void) { build_args(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->wcmdln : NULL; }
#endif
/* _crt_argv_mode: 0 no arguments, 1 unexpanded, 2 expanded (setargv.obj); others: the invalid-parameter handler
 * and EINVAL (bug: every mode was taken) */
static CDECL int tt__configure_narrow_argv(int m)
{
    if (m < 0 || m > 2) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; }
    if (m) build_ucrt_args(m);
    return 0;
}
static CDECL int tt__configure_wide_argv(int m) { return tt__configure_narrow_argv(m); }
#ifdef __x86_64__
static CDECL int *tt_ucrt___p___argc(void) { build_ucrt_args(0); return &ucrt_argc; }
static CDECL char ***tt_ucrt___p___argv(void) { build_ucrt_args(0); return &ucrt_argv; }
static CDECL WCHAR ***tt_ucrt___p___wargv(void) { build_ucrt_args(0); return &ucrt_wargv; }
static CDECL int tt__initialize_narrow_environment(void) { env_init(false); return 0; }
static CDECL int tt__initialize_wide_environment(void) { env_init(true); return 0; }
static CDECL char **tt__get_initial_narrow_environment(void) { env_init(false); return crt_initenv; }
static CDECL WCHAR **tt__get_initial_wide_environment(void) { env_init(true); return crt_winitenv; }
#else
static CDECL int *tt_ucrt___p___argc(void) { build_ucrt_args(0); MsvcrtLowData *d = msvcrt_low(); return d ? &d->ucrt_argc : NULL; }
static CDECL char ***tt_ucrt___p___argv(void) { build_ucrt_args(0); MsvcrtLowData *d = msvcrt_low(); return d ? &d->ucrt_argv : NULL; }
static CDECL WCHAR ***tt_ucrt___p___wargv(void) { build_ucrt_args(0); MsvcrtLowData *d = msvcrt_low(); return d ? &d->ucrt_wargv : NULL; }
static CDECL int tt__initialize_narrow_environment(void) { env_init(false); return 0; }
static CDECL int tt__initialize_wide_environment(void) { env_init(true); return 0; }
static CDECL char **tt__get_initial_narrow_environment(void) { env_init(false); char ***ep = tt_crt_low_initenv_slot(); return ep ? *ep : NULL; }
static CDECL WCHAR **tt__get_initial_wide_environment(void) { env_init(true); WCHAR ***ep = tt_crt_low_winitenv_slot(); return ep ? *ep : NULL; }
#endif
int tt_crt::mb_cur_max_var = 1;   /* __mb_cur_max: the data export older programs read */
/* the program's path (GetModuleFileName of the exe) and the Windows version the program is told
 * (as kernel32's GetVersionEx: tt_crt_told_version): msvcrt.dll's _pgmptr/_wpgmptr, _winver, _winmajor,
 * _winminor, _osver, _osplatform and their i386 __p__ accessors */
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
static char *crt_pgmptr; static WCHAR *crt_wpgmptr;
static unsigned crt_winmajor = TT_WIN_MAJOR, crt_winminor = TT_WIN_MINOR, crt_winver = TT_WIN_MAJOR << 8 | TT_WIN_MINOR, crt_osver = TT_WIN_BUILD, crt_osplatform = 2;
void tt_crt_told_version(unsigned major, unsigned minor, unsigned build)   /* as GetVersionEx (recorded: crtext.c:1149) */
{
    extern unsigned crtdll_basemajor, crtdll_baseminor;   /* crt_legacy.cpp: crtdll's halves of _osver */
    crt_winmajor = major; crt_winminor = minor; crt_winver = major << 8 | minor; crt_osver = build;
    crtdll_basemajor = build >> 8; crtdll_baseminor = build & 0xFF;
#ifndef __x86_64__
    if (MsvcrtLowData *d = msvcrt_low()) {
        d->winmajor = major; d->winminor = minor; d->winver = major << 8 | minor; d->osver = build;
    }
#endif
}
static int pgmptr_ready;
static pthread_mutex_t pgmptr_lock = PTHREAD_MUTEX_INITIALIZER;
static WINAPI void build_pgmptr(void)
{
    if (__atomic_load_n(&pgmptr_ready, __ATOMIC_ACQUIRE)) return;
    typedef DWORD (WINAPI *gmfn_t)(HMODULE, WCHAR *, DWORD);
    WCHAR *w = (WCHAR *)calloc(32768, sizeof(WCHAR));
    if (!w) return;
    static void *s_gmfn;
    DWORD n = ((gmfn_t)tt_builtin_export_hookable(&s_gmfn, "kernel32", "GetModuleFileNameW"))(NULL, w, 32768);
    if (n >= 32768) n = 32767;
    w[n] = 0;
    char *a = tt_w2acp(w, -1);   /* _pgmptr: the ANSI code page */
    if (!a) { free(w); return; }
#ifndef __x86_64__
    WCHAR *lw = (WCHAR *)tt_heap_alloc(((size_t)n + 1) * sizeof(WCHAR), false);
    size_t alen = strlen(a) + 1;
    char *la = (char *)tt_heap_alloc(alen, false);
    if (lw) memcpy(lw, w, ((size_t)n + 1) * sizeof(WCHAR));
    if (la) memcpy(la, a, alen);
    free(w); free(a);
    if (!lw || !la) { tt_heap_free(lw); tt_heap_free(la); return; }
    {
        tt::ScopedLock lk(pgmptr_lock);
        if (!__atomic_load_n(&pgmptr_ready, __ATOMIC_RELAXED)) {
            crt_wpgmptr = lw;
            crt_pgmptr = la;
            if (MsvcrtLowData *d = msvcrt_low()) { d->wpgmptr = lw; d->pgmptr = la; }
            __atomic_store_n(&pgmptr_ready, 1, __ATOMIC_RELEASE);
            lw = nullptr; la = nullptr;
        }
    }
    tt_heap_free(lw);
    tt_heap_free(la);
#else
    {
        tt::ScopedLock lk(pgmptr_lock);
        if (!__atomic_load_n(&pgmptr_ready, __ATOMIC_RELAXED)) {
            crt_wpgmptr = w;
            crt_pgmptr = a;
            __atomic_store_n(&pgmptr_ready, 1, __ATOMIC_RELEASE);
            w = nullptr;
            a = nullptr;
        }
    }
    free(w);
    free(a);
#endif
}
#ifdef __x86_64__
static CDECL char **tt___p__pgmptr(void) { build_pgmptr(); return &crt_pgmptr; }
static CDECL WCHAR **tt___p__wpgmptr(void) { build_pgmptr(); return &crt_wpgmptr; }
static CDECL int tt__get_pgmptr(char **p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_pgmptr(); *p = crt_pgmptr; return 0; }
static CDECL int tt__get_wpgmptr(WCHAR **p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_pgmptr(); *p = crt_wpgmptr; return 0; }
static CDECL unsigned *tt___p__winver(void) { TT_LEAF(); return &crt_winver; }
static CDECL unsigned *tt___p__winmajor(void) { TT_LEAF(); return &crt_winmajor; }
static CDECL unsigned *tt___p__winminor(void) { TT_LEAF(); return &crt_winminor; }
static CDECL unsigned *tt___p__osver(void) { TT_LEAF(); return &crt_osver; }
#define CRT_GETTER(name, var) static CDECL int tt_##name(unsigned *v) { if (!v) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } *v = var; return 0; }
CRT_GETTER(_get_winver, crt_winver) CRT_GETTER(_get_winmajor, crt_winmajor) CRT_GETTER(_get_winminor, crt_winminor)
CRT_GETTER(_get_osver, crt_osver) CRT_GETTER(_get_osplatform, crt_osplatform)
#undef CRT_GETTER
static CDECL char ***tt___p___initenv(void) { env_init(false); return &crt_initenv; }
static CDECL WCHAR ***tt___p___winitenv(void) { TT_LEAF(); return &crt_winitenv; }
static CDECL int *tt___p___mb_cur_max(void) { TT_LEAF(); return &mb_cur_max_var; }
/* _get_environ/_get_wenviron: the current environment block pointer */
static CDECL int tt__get_environ(char ***p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } if (!crt_environ) env_init(false); *p = crt_environ; return 0; }
static CDECL int tt__get_wenviron(WCHAR ***p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } *p = crt_wenviron; return 0; }
#else
static CDECL char **tt___p__pgmptr(void) { build_pgmptr(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->pgmptr : NULL; }
static CDECL WCHAR **tt___p__wpgmptr(void) { build_pgmptr(); MsvcrtLowData *d = msvcrt_low(); return d ? &d->wpgmptr : NULL; }
static CDECL int tt__get_pgmptr(char **p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_pgmptr(); MsvcrtLowData *d = msvcrt_low(); if (!d) { errno = ENOMEM; return ENOMEM; } *p = d->pgmptr; return 0; }
static CDECL int tt__get_wpgmptr(WCHAR **p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } build_pgmptr(); MsvcrtLowData *d = msvcrt_low(); if (!d) { errno = ENOMEM; return ENOMEM; } *p = d->wpgmptr; return 0; }
static CDECL unsigned *tt___p__winver(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->winver : NULL; }
static CDECL unsigned *tt___p__winmajor(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->winmajor : NULL; }
static CDECL unsigned *tt___p__winminor(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->winminor : NULL; }
static CDECL unsigned *tt___p__osver(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->osver : NULL; }
#define CRT_GETTER(name, field) static CDECL int tt_##name(unsigned *v) { if (!v) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } MsvcrtLowData *d = msvcrt_low(); if (!d) { errno = ENOMEM; return ENOMEM; } *v = d->field; return 0; }
CRT_GETTER(_get_winver, winver) CRT_GETTER(_get_winmajor, winmajor) CRT_GETTER(_get_winminor, winminor)
CRT_GETTER(_get_osver, osver) CRT_GETTER(_get_osplatform, osplatform)
#undef CRT_GETTER
static CDECL char ***tt___p___initenv(void) { env_init(false); return tt_crt_low_initenv_slot(); }
static CDECL WCHAR ***tt___p___winitenv(void) { return tt_crt_low_winitenv_slot(); }
static CDECL int *tt___p___mb_cur_max(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->mb_cur_max : NULL; }
/* _get_environ/_get_wenviron: the current environment block pointer */
static CDECL int tt__get_environ(char ***p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } char ***ep = tt_crt_low_environ_slot(); if (!ep) { errno = ENOMEM; return ENOMEM; } if (!*ep) env_init(false); *p = *ep; return 0; }
static CDECL int tt__get_wenviron(WCHAR ***p) { if (!p) { tt_crt_invalid_parameter(); errno = EINVAL; return EINVAL; } WCHAR ***ep = tt_crt_low_wenviron_slot(); if (!ep) { errno = ENOMEM; return ENOMEM; } *p = *ep; return 0; }
#endif
static int crt_error_mode; /* _OUT_TO_DEFAULT = 0 */
template <crt_dll D> static CDECL int tt__set_error_mode(int m)
{
    if (m == 3 /* _REPORT_ERRMODE */)
        return __atomic_load_n(&crt_error_mode, __ATOMIC_ACQUIRE);
    if (m >= 0 && m <= 2)
        return __atomic_exchange_n(&crt_error_mode, m, __ATOMIC_ACQ_REL);
    crt_refuse<D>(EINVAL);
    return -1;
}
/* invalid parameter handlers: the thread-local one (_set_thread_local_invalid_parameter_handler) wins,
 * then the global one; without either, the call returns and the function reports EINVAL */
typedef void (CDECL *ip_handler_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
static void *crt_ip_handler;
extern "C" void *tt_crt_tl_ip_handler(void);
static CDECL void *tt__set_invalid_parameter_handler(void *h) { TT_LEAF(); return __atomic_exchange_n(&crt_ip_handler, h, __ATOMIC_ACQ_REL); }
static CDECL void *tt__get_invalid_parameter_handler(void) { TT_LEAF(); return __atomic_load_n(&crt_ip_handler, __ATOMIC_ACQUIRE); }
/* the UCRT's only: msvcrt.dll exports neither (Win11 26100; mingw-w64's msvcrt-os emulates them), its checks report here too */
TT_EXPORTS("ucrtbase", ucrt_iph_exp, TT_X(_set_invalid_parameter_handler), TT_X(_get_invalid_parameter_handler))
static CDECL void tt__invoke_watson(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r);
static CDECL void tt__invalid_parameter(const WCHAR *expr, const WCHAR *func, const WCHAR *file, unsigned line, uintptr_t r)
{
    const bool o = tt_crt_in_o();   /* an "_o_" call has handlers of its own; set to NULL, it ends the program (sweep406 *.o_set_to_NULL.*) */
    void *h = o ? tt_crt_o.handler : tt_crt_tl_ip_handler();
    if (!h) h = __atomic_load_n(o ? &tt_crt_o_handler : &crt_ip_handler, __ATOMIC_ACQUIRE);
    if (h && tt_code_callable(h)) { tt_crt_o_pause pause; tt::AppCall app; ((ip_handler_t)h)(expr, func, file, line, r); }
    else if (o) tt__invoke_watson(expr, func, file, line, r);
    else TT_TRACE("CRT invalid parameter\n");
}
static CDECL void tt__invalid_parameter_noinfo(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); }
extern "C" WINAPI void tt_crt_invalid_parameter(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); }
/* the handler runs, then the process ends as _invoke_watson ends it: __fastfail(FAST_FAIL_INVALID_ARG),
 * STATUS_STACK_BUFFER_OVERRUN (bug: no handler call, and STATUS_INVALID_PARAMETER) */
static CDECL void tt__invalid_parameter_noinfo_noreturn(void) { tt__invalid_parameter(NULL, NULL, NULL, 0, 0); tt_log("CRT invalid parameter (noreturn)\n"); tt_exit_process(0xC0000409); }
extern void tt_trace_exit(const char *what, const void *caller, const void *h, unsigned code);
void __attribute__((noreturn)) tt_process_shutdown(UINT code);   /* ExitProcess (process_thread.cpp) */
static CDECL void tt__invoke_watson(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r)
{
    (void)a; (void)b; (void)c; (void)l; (void)r;
    tt_log("CRT _invoke_watson\n");
    if (tt_debug) tt_trace_exit("_invoke_watson", __builtin_return_address(0), NULL, 0xC0000409u);
    tt_exit_process(0xC0000409);
}
/* ucrtbase.dll: the handler, and without one the end of the program. For the calls that Windows was recorded to end at
 * (win-26100-q1440, sweep241); the others still go on after tt_crt_invalid_parameter */
extern "C" WINAPI void tt_crt_invalid_or_end(void)
{
    if (tt_crt_in_o() || tt_crt_tl_ip_handler() || __atomic_load_n(&crt_ip_handler, __ATOMIC_ACQUIRE)) tt_crt_invalid_parameter();
    else tt__invoke_watson(NULL, NULL, NULL, 0, 0);
}
static CDECL void ucrt__invalid_parameter_noinfo(void) { tt_crt_invalid_or_end(); }   /* (sweep406 set.raise.*) */
TT_EXPORTS("ucrtbase", ucrt_noinfo, { "_invalid_parameter_noinfo", (void *)ucrt__invalid_parameter_noinfo })
extern "C" WINAPI void tt_crt_end(void) { tt__invoke_watson(NULL, NULL, NULL, 0, 0); __builtin_unreachable(); }
static CDECL int tt__crt_debugger_hook(int x) { TT_LEAF(); return x; }
static CDECL int tt__fpclass(double x) { TT_LEAF(); switch (fpclassify(x)) { case FP_NAN: return 2; case FP_INFINITE: return signbit(x) ? 4 : 0x200; case FP_ZERO: return signbit(x) ? 0x20 : 0x40; case FP_SUBNORMAL: return signbit(x) ? 0x10 : 0x80; default: return signbit(x) ? 8 : 0x100; } }
static CDECL int tt__isnan(double x) { TT_LEAF(); return isnan(x); }
static CDECL int tt__finite(double x) { TT_LEAF(); return isfinite(x); }

/* exit handling */
static vfn *exit_fns; static int n_exit_fns, cap_exit_fns;
static pthread_mutex_t exit_lock = PTHREAD_MUTEX_INITIALIZER;
static CDECL vfn tt__onexit(vfn f)
{
    if (!f) return NULL;
    pthread_mutex_lock(&exit_lock);
    if (n_exit_fns == cap_exit_fns) {
        if ((size_t)cap_exit_fns > SIZE_MAX / (2 * sizeof *exit_fns) || cap_exit_fns > INT_MAX / 2) { pthread_mutex_unlock(&exit_lock); return NULL; }
        int ncap = cap_exit_fns ? cap_exit_fns * 2 : 64;
        vfn *p = (vfn *)realloc(exit_fns, (size_t)ncap * sizeof *p);
        if (!p) { pthread_mutex_unlock(&exit_lock); return NULL; }
        exit_fns = p;
        cap_exit_fns = ncap;
    }
    exit_fns[n_exit_fns++] = f;
    pthread_mutex_unlock(&exit_lock);
    return f;
}
static CDECL int tt_atexit(vfn f) { return tt__onexit(f) ? 0 : -1; }
static CDECL int tt__crt_atexit(vfn f) { return tt_atexit(f); }
/* at_quick_exit (the header's inline calls _crt_at_quick_exit): quick_exit runs these, newest first, and nothing else */
static vfn *quick_exit_fns; static int n_quick_exit_fns, cap_quick_exit_fns;
static CDECL int tt__crt_at_quick_exit(vfn f)
{
    if (!f) return -1;
    pthread_mutex_lock(&exit_lock);
    if (n_quick_exit_fns == cap_quick_exit_fns) {
        if (cap_quick_exit_fns > INT_MAX / 2) { pthread_mutex_unlock(&exit_lock); return -1; }
        int ncap = cap_quick_exit_fns ? cap_quick_exit_fns * 2 : 32;
        vfn *p = (vfn *)realloc(quick_exit_fns, (size_t)ncap * sizeof *p);
        if (!p) { pthread_mutex_unlock(&exit_lock); return -1; }
        quick_exit_fns = p;
        cap_quick_exit_fns = ncap;
    }
    quick_exit_fns[n_quick_exit_fns++] = f;
    pthread_mutex_unlock(&exit_lock);
    return 0;
}
typedef void (WINAPI *tls_atexit_cb_t)(void *, ULONG, void *);
static tls_atexit_cb_t crt_tls_atexit_cb;
static void run_tls_atexit_cb(void)
{
    tls_atexit_cb_t cb = __atomic_exchange_n(&crt_tls_atexit_cb, nullptr, __ATOMIC_ACQ_REL);
    if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(NULL, 0 /* DLL_PROCESS_DETACH */, NULL); }
}
static void run_exit_fns(void)
{
    run_tls_atexit_cb();
    for (;;) {
        pthread_mutex_lock(&exit_lock);
        if (!n_exit_fns) { pthread_mutex_unlock(&exit_lock); break; }
        vfn f = exit_fns[--n_exit_fns];
        pthread_mutex_unlock(&exit_lock);
        if (f && tt_code_callable((const void *)f)) { tt::AppCall app; f(); }
    }
}
static CDECL void tt__cexit(void)
{
    run_exit_fns();
    extern void tt_crt_flush_all_exit(int mode);
    tt_crt_flush_all_exit(0);
}
static CDECL void tt__c_exit(void)
{
    extern void tt_crt_flush_all(void);
    tt_crt_flush_all();
}
/* exit flushes the streams and waits for a slow reader as long as it takes, as on Windows; everything after
 * that is under the exit watchdog */
static CDECL void __attribute__((noreturn)) tt_exit(int c)
{
    if (tt_debug) tt_trace_exit("exit", __builtin_return_address(0), NULL, (unsigned)c);
    run_exit_fns();
    { extern void tt_crt_flush_all_exit(int mode); tt_crt_flush_all_exit(0); }
    tt_process_shutdown((UINT)c);
}
/* _exit and _Exit (C99, the same in ucrtbase): the process ends at once with the code, no atexit functions, no flush of
 * the program's streams (bug: _Exit was missing; the unimplemented-import stub returned and the caller hit its int3).
 * exit, _exit and quick_exit all end in ExitProcess: the DLLs still get DLL_PROCESS_DETACH, which runs a DLL's own
 * atexit table and static destructors (bug: none of them ran) */
static CDECL void __attribute__((noreturn)) tt__exit(int c)
{
    if (tt_debug) tt_trace_exit("_exit", __builtin_return_address(0), NULL, (unsigned)c);
    tt_process_shutdown((UINT)c);
}
static CDECL void __attribute__((noreturn)) tt_quick_exit(int c)
{
    if (tt_debug) tt_trace_exit("quick_exit", __builtin_return_address(0), NULL, (unsigned)c);
    for (;;) {
        pthread_mutex_lock(&exit_lock);
        vfn f = n_quick_exit_fns ? quick_exit_fns[--n_quick_exit_fns] : nullptr;
        pthread_mutex_unlock(&exit_lock);
        if (!f) break;
        if (tt_code_callable((const void *)f)) { tt::AppCall app; f(); }
    }
    tt_process_shutdown((UINT)c);
}
static WINAPI void __attribute__((noreturn)) crt_abort(bool ucrt);
static CDECL void __attribute__((noreturn)) tt_abort(void) { crt_abort(false); }
static CDECL void __attribute__((noreturn)) ucrt_abort(void) { crt_abort(true); }
/* _assert / _wassert (Win11 26100 RUN22 FF 4): write "Assertion failed: expr, file f, line n\n\n"
 * to the program's stderr, flush it, then invoke CRT abort() so SIGABRT handlers run (exit 3 in
 * msvcrt.dll, 0xC0000409 in ucrtbase.dll). */
static WINAPI void crt_assert_write(const char *m, const char *f, unsigned l, bool ucrt)
{
    const char *ms = m ? m : "", *fs = f ? f : "";
    char stack_buf[512];
    char *buf = stack_buf;
    int n = snprintf(stack_buf, sizeof stack_buf, "Assertion failed: %s, file %s, line %u\n\n", ms, fs, l);
    if (n >= (int)sizeof stack_buf) {
        buf = (char *)malloc((size_t)n + 1);
        if (buf) snprintf(buf, (size_t)n + 1, "Assertion failed: %s, file %s, line %u\n\n", ms, fs, l);
        else { buf = stack_buf; n = (int)sizeof stack_buf - 1; }
    }
    if (n > 0) {
        typedef void *(CDECL *iob_fn_t)(unsigned);
        typedef size_t (CDECL *fwrite_fn_t)(const void *, size_t, size_t, void *);
        typedef int (CDECL *fflush_fn_t)(void *);
        auto iob_fn = (iob_fn_t)(ucrt ? TT_CACHED_FN("ucrtbase", "__acrt_iob_func")
                                      : TT_CACHED_FN("msvcrt", "__acrt_iob_func"));
        auto fw = (fwrite_fn_t)TT_CACHED_FN("msvcrt", "fwrite");
        auto fl = (fflush_fn_t)TT_CACHED_FN("msvcrt", "fflush");
        void *errfp = iob_fn ? iob_fn(2) : nullptr;
        if (errfp && fw) {
            fw(buf, 1, (size_t)n, errfp);
            if (fl) fl(errfp);
        }
    }
    if (buf != stack_buf) free(buf);
}
static WINAPI void __attribute__((noreturn)) crt_wassert(const WCHAR *m, const WCHAR *f, unsigned l, bool ucrt)
{
    char *a = m ? tt_w2u(m, -1) : nullptr;
    char *b = f ? tt_w2u(f, -1) : nullptr;
    crt_assert_write(a, b, l, ucrt);
    free(a);
    free(b);
    crt_abort(ucrt);
}
static CDECL void __attribute__((noreturn)) tt__assert(const char *m, const char *f, unsigned l) { crt_assert_write(m, f, l, false); crt_abort(false); }
static CDECL void __attribute__((noreturn)) tt__wassert(const WCHAR *m, const WCHAR *f, unsigned l) { crt_wassert(m, f, l, false); }
static CDECL void __attribute__((noreturn)) ucrt__assert(const char *m, const char *f, unsigned l) { crt_assert_write(m, f, l, true); crt_abort(true); }
static CDECL void __attribute__((noreturn)) ucrt__wassert(const WCHAR *m, const WCHAR *f, unsigned l) { crt_wassert(m, f, l, true); }
typedef void (CDECL *terminate_t)(void);
static terminate_t terminate_handler;
static CDECL terminate_t tt__get_terminate(void) { TT_LEAF(); return __atomic_load_n(&terminate_handler, __ATOMIC_ACQUIRE); }
/* terminate(): the set_terminate handler first, then abort, as the C++ runtime does */
static WINAPI void __attribute__((noreturn)) crt_terminate(bool ucrt)
{
    terminate_t h = __atomic_load_n(&terminate_handler, __ATOMIC_ACQUIRE);
    if (h && tt_code_callable((const void *)h)) { tt::AppCall app; h(); }
    tt_log("terminate() called by application\n");
    crt_abort(ucrt);
}
static CDECL void __attribute__((noreturn)) tt_terminate(void) { crt_terminate(false); }
static CDECL void __attribute__((noreturn)) ucrt_terminate(void) { crt_terminate(true); }
typedef struct { vfn *first, *last, *end; } onexit_table;
static pthread_mutex_t onexit_table_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, size_t> onexit_table_bufs;
static bool onexit_table_bounds_ok(const onexit_table &tab, size_t cap)
{
    uintptr_t f = (uintptr_t)tab.first, l = (uintptr_t)tab.last, e = (uintptr_t)tab.end;
    if (!f) return !l && !e;
    if (l < f || l > e) return false;
    if (((l - f) % sizeof(vfn)) != 0 || ((e - f) % sizeof(vfn)) != 0) return false;
    size_t max_bytes = cap * sizeof(vfn);
    if (e - f > max_bytes) return false;
    return true;
}
static CDECL TT_NOSP int tt__initialize_onexit_table(onexit_table *t)
{
    onexit_table tab;
    if (!t || !tt_peek_copy(&tab, t, sizeof tab)) return -1;
    if (tab.first != tab.end) return 0;
    tab.first = tab.last = tab.end = NULL;
    return tt_poke_copy(t, &tab, sizeof tab) ? 0 : -1;
}
static CDECL int tt__register_onexit_function(onexit_table *t, vfn f)
{
    if (!t) return -1;
    pthread_mutex_lock(&onexit_table_lock);
    onexit_table tab;
    if (!tt_peek_copy(&tab, t, sizeof tab)) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
    size_t alloc_cap = 0;
    auto it = onexit_table_bufs.end();
    if (tab.first) {
        it = onexit_table_bufs.find((uintptr_t)tab.first);
        if (it == onexit_table_bufs.end()) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
        alloc_cap = it->second;
    }
    if (!onexit_table_bounds_ok(tab, alloc_cap)) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
    if (tab.last == tab.end) {
        size_t used = tab.first ? (size_t)(tab.last - tab.first) : 0;
        size_t cap = tab.first ? (size_t)(tab.end - tab.first) : 0;
        if (cap > SIZE_MAX / (2 * sizeof(vfn))) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
        size_t ncap = cap ? cap * 2 : 32;
        vfn *old = tab.first;
        vfn *b = (vfn *)malloc(ncap * sizeof(vfn));
        if (!b) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
        if (!old && !tt::try_hash_insert_probe(onexit_table_bufs)) {
            free(b);
            pthread_mutex_unlock(&onexit_table_lock);
            return -1;
        }
        if (used && !tt_peek_copy(b, old, used * sizeof(vfn))) { free(b); pthread_mutex_unlock(&onexit_table_lock); return -1; }
        b[used] = f;
        onexit_table ntab = { b, b + used + 1, b + ncap };
        if (!tt_poke_copy(t, &ntab, sizeof ntab)) { free(b); pthread_mutex_unlock(&onexit_table_lock); return -1; }
        if (old) {
            auto nh = onexit_table_bufs.extract(it);
            free(old);
            nh.key() = (uintptr_t)b;
            nh.mapped() = ncap;
            onexit_table_bufs.insert(std::move(nh));
        } else {
            onexit_table_bufs[(uintptr_t)b] = ncap;
        }
        pthread_mutex_unlock(&onexit_table_lock);
        return 0;
    }
    if (!tt_poke_copy(tab.last, &f, sizeof(vfn))) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
    tab.last++;
    if (!tt_poke_copy(t, &tab, sizeof tab)) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
    pthread_mutex_unlock(&onexit_table_lock);
    return 0;
}
static CDECL int tt__execute_onexit_table(onexit_table *t)
{
    if (!t) return -1;
    for (;;) {
        if (!tt_mem_writable(t, sizeof *t)) return -1;
        pthread_mutex_lock(&onexit_table_lock);
        onexit_table tab;
        if (!tt_peek_copy(&tab, t, sizeof tab)) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
        size_t alloc_cap = 0;
        if (tab.first) {
            auto it = onexit_table_bufs.find((uintptr_t)tab.first);
            if (it == onexit_table_bufs.end()) {
                bool sentinel = (tab.first == (vfn *)(uintptr_t)-1 && tab.last == tab.first && tab.end == tab.first);
                pthread_mutex_unlock(&onexit_table_lock);
                return sentinel ? 0 : -1;
            }
            alloc_cap = it->second;
        }
        if (!onexit_table_bounds_ok(tab, alloc_cap)) {
            pthread_mutex_unlock(&onexit_table_lock);
            return -1;
        }
        if (!tab.first || tab.last == tab.first) {
            onexit_table empty = { NULL, NULL, NULL };
            if (!tt_poke_copy(t, &empty, sizeof empty)) { pthread_mutex_unlock(&onexit_table_lock); return -1; }
            vfn *buf = tab.first;
            if (buf) onexit_table_bufs.erase((uintptr_t)buf);
            pthread_mutex_unlock(&onexit_table_lock);
            free(buf);
            return 0;
        }
        vfn *slot = tab.last - 1;
        vfn f = nullptr;
        if (!tt_peek_copy(&f, slot, sizeof f)) {
            pthread_mutex_unlock(&onexit_table_lock);
            return -1;
        }
        if (!tt_poke_copy(&t->last, &slot, sizeof slot)) {
            pthread_mutex_unlock(&onexit_table_lock);
            return -1;
        }
        pthread_mutex_unlock(&onexit_table_lock);
        if (f && tt_code_callable((const void *)f)) { tt::AppCall app; f(); }
    }
}
static CDECL void tt__register_thread_local_exe_atexit_callback(tls_atexit_cb_t cb)
{
    TT_LEAF();
    __atomic_store_n(&crt_tls_atexit_cb, cb, __ATOMIC_RELEASE);
}

static void *sig_handlers[32];
static __thread int crt_fpecode;
static __thread void *crt_xcpt_info_ptr;
static CDECL int *tt___fpecode(void) { TT_LEAF(); return &crt_fpecode; }
static CDECL void *tt___pxcptinfoptrs(void) { TT_LEAF(); return &crt_xcpt_info_ptr; }
#ifdef __x86_64__
/* x64 code gets AbnormalTermination() as the __finally funclet's argument and never calls this; i386: src/msvcrt_eh32.cpp */
static CDECL int tt___intrinsic_abnormal_termination(void) { TT_LEAF(); return 0; }
#endif
static void *claim_sig_handler(int sig)
{
    void *h = __atomic_load_n(&sig_handlers[sig], __ATOMIC_ACQUIRE);
    for (;;) {
        if (!h || h == (void *)1) return h;
        if (__atomic_compare_exchange_n(&sig_handlers[sig], &h, nullptr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return h;
    }
}
/* Ctrl+C is SIGINT, every other console event SIGBREAK. As the UCRT: the handler runs in the control thread with the setting back
 * at SIG_DFL, SIG_IGN ends the event here, SIG_DFL leaves it to the handlers registered before this one */
static BOOL WINAPI signal_console_event(DWORD event)
{
    int sig = event == 0 /* CTRL_C_EVENT */ ? 2 /* SIGINT */ : 21 /* SIGBREAK */;
    void *h = claim_sig_handler(sig);
    if (!h) return FALSE;
    if (h != (void *)1 /* SIG_IGN */) ((void (CDECL *)(int))h)(sig);
    return TRUE;
}
static int8_t g_sig_console_reg = 0;
static pthread_mutex_t g_sig_console_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) void signal_console_register_cold(void)
{
    typedef BOOL (WINAPI *set_t)(BOOL (WINAPI *)(DWORD), BOOL);
    static void *s_set;
    tt::ScopedLock l(g_sig_console_mu);
    if (__atomic_load_n(&g_sig_console_reg, __ATOMIC_ACQUIRE)) return;
    set_t fn = (set_t)tt_cached_builtin(&s_set, "kernel32", "SetConsoleCtrlHandler");
    if (fn) fn(signal_console_event, TRUE);
    __atomic_store_n(&g_sig_console_reg, 1, __ATOMIC_RELEASE);
}
template <crt_dll D> static CDECL void *tt_signal(int sig, void *h)
{
    if (sig < 0 || sig >= 32 || h == (void *)-1) { if (D == CRT_UCRT) errno = EINVAL; return (void *)-1; }   /* (sweep324 p3.signal bad) */
    if ((sig == 2 || sig == 21) && __builtin_expect(!__atomic_load_n(&g_sig_console_reg, __ATOMIC_ACQUIRE), 0))
        signal_console_register_cold();
    return __atomic_exchange_n(&sig_handlers[sig], h, __ATOMIC_ACQ_REL);
}
static CDECL int tt_raise(int sig)
{
    if (sig < 0 || sig >= 32) { crt_einval(); return -1; }
    void *h = claim_sig_handler(sig);
    if (h == (void *)1) return 0; /* SIG_IGN */
    if (!h) { /* SIG_DFL */
        if (sig == 22 /* SIGABRT */ || sig == 2 /* SIGINT */ || sig == 15 /* SIGTERM */ ||
            sig == 21 /* SIGBREAK */ || sig == 8 /* SIGFPE */ || sig == 4 /* SIGILL */ || sig == 11 /* SIGSEGV */) {
            if (tt_debug) tt_trace_exit("raise(SIG_DFL)", __builtin_return_address(0), NULL, (unsigned)sig);
            tt_process_shutdown(3);   /* _exit(3) */
        }
        return 0;
    }
    if (sig == 8 /* SIGFPE */) {
        int old_fpe = crt_fpecode;
        void *old_ep = crt_xcpt_info_ptr;
        crt_fpecode = 0x8C; /* _FPE_EXPLICITGEN */
        crt_xcpt_info_ptr = nullptr;
        ((void (CDECL *)(int, int))h)(sig, 0x8C);
        crt_fpecode = old_fpe;
        crt_xcpt_info_ptr = old_ep;
    } else if (sig == 4 /* SIGILL */ || sig == 11 /* SIGSEGV */) {
        void *old_ep = crt_xcpt_info_ptr;
        crt_xcpt_info_ptr = nullptr;
        ((void (CDECL *)(int))h)(sig);
        crt_xcpt_info_ptr = old_ep;
    } else {
        ((void (CDECL *)(int))h)(sig);
    }
    return 0;
}
/* abort(): a SIGABRT handler runs first. Then the UCRT ends the process as __fastfail(FAST_FAIL_FATAL_APP_EXIT) does
 * under _CALL_REPORTFAULT (_set_abort_behavior's default): STATUS_STACK_BUFFER_OVERRUN, no DLL detach (Windows 11;
 * bug: exit code 3). msvcrt.dll, and the UCRT without that flag: _exit(3). */
static WINAPI void crt_abort(bool ucrt)
{
    if (__atomic_load_n(&sig_handlers[22], __ATOMIC_ACQUIRE)) tt_raise(22 /* SIGABRT */);
    tt_log("abort() called by application\n");
    if (ucrt && (__atomic_load_n(&crt_abort_flags, __ATOMIC_RELAXED) & 2 /* _CALL_REPORTFAULT */)) tt_exit_process((int)0xC0000409u);
    tt_process_shutdown(3);
}
static int seh_fpe_subcode(unsigned code)
{
    switch (code) {
    case 0xC000008Du: return 0x82; /* _FPE_DENORMAL */
    case 0xC000008Eu: return 0x83; /* _FPE_ZERODIVIDE */
    case 0xC000008Fu: return 0x86; /* _FPE_INEXACT */
    case 0xC0000090u: return 0x81; /* _FPE_INVALID */
    case 0xC0000091u: return 0x84; /* _FPE_OVERFLOW */
    case 0xC0000092u: return 0x8A; /* _FPE_STACKOVERFLOW */
    case 0xC0000093u: return 0x85; /* _FPE_UNDERFLOW */
    case 0xC00002B4u: return 0x8E; /* _FPE_MULTIPLE_FAULTS */
    case 0xC00002B5u: return 0x8D; /* _FPE_MULTIPLE_TRAPS */
    default:          return 0x81; /* _FPE_INVALID */
    }
}
namespace tt_crt {
int crt_seh_filter(unsigned code, void *ep, bool fallback_unhandled)
{
    unsigned exc_code = code;
    if (ep && tt_mem_readable(ep, 2 * sizeof(void *))) {
        struct { const DWORD *ExceptionRecord; void *ContextRecord; } ptrs;
        memcpy(&ptrs, ep, sizeof ptrs);
        DWORD rec_code = 0;
        if (ptrs.ExceptionRecord && tt_mem_readable(ptrs.ExceptionRecord, sizeof(DWORD)))
            memcpy(&rec_code, ptrs.ExceptionRecord, sizeof(DWORD));
        if (rec_code) exc_code = rec_code;
    } else if (!fallback_unhandled) {
        return 0; /* EXCEPTION_CONTINUE_SEARCH */
    }
    int sig = 0;
    switch (exc_code) {   /* the signal table: a C++ exception is not in it, it goes on to the unhandled-exception
                           * filter, whose terminate() ends the process (bug: EXECUTE_HANDLER, _exit(0xE06D7363)) */
    case 0xC0000005u: /* EXCEPTION_ACCESS_VIOLATION */
        sig = 11; /* SIGSEGV */
        break;
    case 0xC000001Du: /* EXCEPTION_ILLEGAL_INSTRUCTION */
    case 0xC0000096u: /* EXCEPTION_PRIV_INSTRUCTION */
        sig = 4; /* SIGILL */
        break;
    case 0xC000008Du: case 0xC000008Eu: case 0xC000008Fu: case 0xC0000090u:
    case 0xC0000091u: case 0xC0000092u: case 0xC0000093u:
        sig = 8; /* SIGFPE */
        break;
    case 0xC00002B4u: case 0xC00002B5u:
        /* Win11 26100 (sweep365): ucrtbase _seh_filter_exe maps 2B4/2B5 -> SIGFPE (0x8E/0x8D); msvcrt _XcptFilter does not */
        if (!fallback_unhandled) { sig = 8; break; }
        [[fallthrough]];
    default:
        return fallback_unhandled ? (int)((LONG (WINAPI *)(void *))TT_CACHED_FN("kernel32", "UnhandledExceptionFilter"))(ep) : 0;
    }
    void *h = claim_sig_handler(sig);
    if (!h) return 0; /* SIG_DFL -> EXCEPTION_CONTINUE_SEARCH */
    if (h == (void *)1) return -1; /* SIG_IGN -> EXCEPTION_CONTINUE_EXECUTION */
    void *old_ep = crt_xcpt_info_ptr;
    crt_xcpt_info_ptr = ep;
    if (sig == 8) {
        int fpe = seh_fpe_subcode(exc_code);
        int old_fpe = crt_fpecode;
        crt_fpecode = fpe;
        ((void (CDECL *)(int, int))h)(sig, fpe);
        crt_fpecode = old_fpe;
    } else {
        ((void (CDECL *)(int))h)(sig);
    }
    crt_xcpt_info_ptr = old_ep;
    return -1; /* EXCEPTION_CONTINUE_EXECUTION */
}
}
static CDECL int tt__seh_filter_exe(unsigned code, void *ep)
{
    return tt_crt::crt_seh_filter(code, ep, false);
}
static CDECL int tt__seh_filter_dll(unsigned code, void *ep)
{
    if (code != 0xE06D7363u) return 0; /* EXCEPTION_CONTINUE_SEARCH */
    return tt__seh_filter_exe(code, ep);
}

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
    tt_crt_o_pause pause;
    return h && h(n) ? 1 : 0;
}
static CDECL int tt__query_new_mode(void) { TT_LEAF(); return __atomic_load_n(&new_mode, __ATOMIC_RELAXED); }
static CDECL int tt__set_new_mode(int m)
{
    if (m != 0 && m != 1) { tt_crt_invalid_parameter(); errno = EINVAL; return -1; }
    return __atomic_exchange_n(&new_mode, m, __ATOMIC_ACQ_REL);
}
static CDECL new_handler_t tt__set_new_handler(new_handler_t h) { TT_LEAF(); return __atomic_exchange_n(&new_handler, h, __ATOMIC_ACQ_REL); }
static CDECL new_handler_t tt__query_new_handler(void) { TT_LEAF(); return __atomic_load_n(&new_handler, __ATOMIC_ACQUIRE); }
/* the cold path of a failed allocation: the new handler under new mode 1, else ENOMEM */
static __attribute__((noinline)) CDECL void *alloc_failed(void *old, size_t n, bool zero)
{
    /* sizes above _HEAP_MAXREQ fail without the handler, as in the UCRT (bug: a handler that always
     * returns nonzero turned malloc(-1) into an endless loop) */
    const size_t heap_maxreq = (size_t)-1 & ~(size_t)0x1F;
    while (n <= heap_maxreq && __atomic_load_n(&new_mode, __ATOMIC_RELAXED) && tt__callnewh(n)) {
        void *p = old ? tt_heap_realloc(old, n, zero) : tt_heap_alloc(n ? n : 1, zero);
        if (p) return p;
    }
    errno = ENOMEM;
    return NULL;
}
extern WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);
extern WINAPI void tt_heap_free_ms(void *p);
extern CDECL void tt_heap_free_cdecl(void *p);
extern WINAPI void *tt_heap_realloc_ms(void *p, size_t n, bool zero_new);
extern WINAPI size_t tt_heap_size_ms(const void *p);
static WINAPI __attribute__((noinline, cold)) void *alloc_failed_ms(void *old, size_t n, bool zero)
{
    return alloc_failed(old, n, zero);
}
static WINAPI __attribute__((noinline, cold)) void *alloc_enomem_ms(void)
{
    errno = ENOMEM;
    return NULL;
}
static CDECL __attribute__((no_stack_protector)) void *tt_malloc(size_t n)
{
    void *p = tt_heap_alloc_ms(n ? n : 1, false);
    return __builtin_expect(p != NULL, 1) ? p : alloc_failed_ms(NULL, n, false);
}
static CDECL __attribute__((no_stack_protector)) void *tt_calloc(size_t a, size_t b)
{
    size_t n;
    if (__builtin_expect(__builtin_mul_overflow(a, b, &n), 0)) return alloc_enomem_ms();
    void *p = tt_heap_alloc_ms(n ? n : 1, true);
    return __builtin_expect(p != NULL, 1) ? p : alloc_failed_ms(NULL, n, true);
}
static CDECL __attribute__((no_stack_protector)) void *tt_realloc(void *p, size_t n)
{
    if (__builtin_expect(!n && p, 0)) { tt_heap_free_ms(p); return NULL; }
    void *q = tt_heap_realloc_ms(p, n, false);
    return __builtin_expect(q != NULL, 1) ? q : alloc_failed_ms(p, n, false);
}
/* NULL (sweep324 p3._msize, p3._expand) */
template <crt_dll D> static CDECL __attribute__((noinline, cold)) size_t heap_null_ms(void) { if (D == CRT_SHARED) return tt_heap_size_ms(NULL); crt_refuse<D>(); return (size_t)-1; }
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) size_t tt__msize(void *p) { return __builtin_expect(!p, 0) ? heap_null_ms<D>() : tt_heap_size_ms(p); }
static CDECL __attribute__((no_stack_protector)) void *tt__recalloc(void *p, size_t a, size_t b)
{
    size_t n;
    if (__builtin_expect(__builtin_mul_overflow(a, b, &n), 0)) return alloc_enomem_ms();
    if (__builtin_expect(!n && p, 0)) { tt_heap_free_ms(p); return NULL; }
    void *q = tt_heap_realloc_ms(p, n ? n : 1, true);
    return __builtin_expect(q != NULL, 1) ? q : alloc_failed_ms(p, n, true);
}
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) void *tt__expand(void *p, size_t n) { size_t s = tt__msize<D>(p); return s != (size_t)-1 && n <= s ? p : NULL; }
/* operator new: the new handler until it gives up, then NULL (msvcrt.dll does not throw); the cold path off the fast one */
static WINAPI __attribute__((noinline, cold)) void *new_failed_ms(size_t n)
{
    const size_t heap_maxreq = (size_t)-1 & ~(size_t)0x1F;
    if (n > heap_maxreq) { errno = ENOMEM; return nullptr; }
    for (;;) {
        if (!tt__callnewh(n)) { errno = ENOMEM; return nullptr; }
        if (void *p = tt_heap_alloc_ms(n ? n : 1, false)) return p;
    }
}
static CDECL __attribute__((no_stack_protector)) void *tt__malloc_base(size_t n) { return tt_malloc(n); }
static CDECL __attribute__((no_stack_protector)) void *tt__calloc_base(size_t a, size_t b) { return tt_calloc(a, b); }
static CDECL __attribute__((no_stack_protector)) void *tt__realloc_base(void *p, size_t n) { return tt_realloc(p, n); }
static CDECL int tt__heapchk(void) { TT_LEAF(); return -2; /* _HEAPOK */ }
/* _resetstkoflw: puts the stack's guard back after a handled stack overflow (kernel32.cpp); 0 while still too deep */
extern int tt_stack_guard_reset(void);
static CDECL int tt__resetstkoflw(void) { return tt_stack_guard_reset(); }

/* short blocks without a call, long ones through an ms_abi function of its own: only that one saves xmm6-15 for glibc */
TT_BLOCK_LONG void *crt_memmove_large(void *d, const void *s, size_t n) { return memmove(d, s, n); }
TT_BLOCK_LONG void *crt_memset_large(void *d, int c, size_t n) { return memset(d, c, n); }
static CDECL __attribute__((noinline)) int crt_memcmp_large(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
static CDECL __attribute__((noinline)) void *crt_memchr_large(const void *s, int c, size_t n) { return (void *)memchr(s, c, n); }

/* no_icf: the same code twice, or GCC makes one a call of the other, with a stack frame around it */
#define CRT_BLOCK_FN __attribute__((no_stack_protector, no_icf, optimize("no-tree-loop-distribute-patterns")))
static CDECL CRT_BLOCK_FN void *tt_memcpy(void *d, const void *s, size_t n)
{
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) return crt_memmove_large(d, s, n);
    tt_block_move(d, s, n);
    return d;
}
static CDECL CRT_BLOCK_FN void *tt_memmove(void *d, const void *s, size_t n)
{
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) return crt_memmove_large(d, s, n);
    tt_block_move(d, s, n);
    return d;
}
static CDECL CRT_BLOCK_FN void *tt_memset(void *d, int c, size_t n)
{
    if (__builtin_expect(n > TT_BLOCK_MAX, 0)) return crt_memset_large(d, c, n);
    tt_block_fill(d, (uint8_t)c, n);
    return d;
}
static CDECL TT_SCAN_FN int tt_memcmp(const void *a, const void *b, size_t n)
{
    if (__builtin_expect(n > 64, 0)) return crt_memcmp_large(a, b, n);
    if (__builtin_expect(!n, 0)) return 0;
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    size_t i = x[0] != y[0] ? 0 : tt_mismatch(x, y, n, [](__m128i u, __m128i v) TT_SCAN_FN { return _mm_cmpeq_epi8(u, v); });
    return i < n ? (int)x[i] - (int)y[i] : 0;
}
static CDECL TT_SCAN_FN void *tt_memchr(const void *s, int c, size_t n)
{
    if (__builtin_expect(n > 64, 0)) return crt_memchr_large(s, c, n);
    __m128i k = tt_scan_all((uint8_t)c);
    size_t i = tt_scan((const uint8_t *)s, n, [k](__m128i v) TT_SCAN_FN { return _mm_cmpeq_epi8(v, k); });
    return i < n ? (uint8_t *)s + i : nullptr;
}
template <bool U> static CDECL __attribute__((noinline, cold)) int memicmp_slow_ms(const void *a, const void *b, size_t n, void *l)
{
    if ((!a || !b) && n) { tt_crt_invalid_parameter(); errno = EINVAL; return 2147483647 /* _NLSCMPERROR */; }
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b, *m = l ? crt_case_of(l, false, U) : crt_lower_cur<U>();
    for (size_t i = 0; i < n; i++) { int c = m[x[i]] - m[y[i]]; if (c) return c; }
    return 0;
}
template <bool U> static inline __attribute__((always_inline)) TT_SCAN_FN int memicmp_fast(const void *a, const void *b, size_t n, void *l)
{
    if (__builtin_expect(!n, 0)) return 0;
    const unsigned char *m = __atomic_load_n(&crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(!a || !b || l != nullptr || !m || m != crt_lower_ascii, 0))
        return memicmp_slow_ms<U>(a, b, n, l);
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    size_t i = x[0] != y[0] ? 0 : tt_mismatch(x, y, n, [](__m128i u, __m128i v) TT_SCAN_FN { return _mm_cmpeq_epi8(u, v); });
    if (i >= n) return 0;
    const unsigned char *lt = __atomic_load_n(&crt_lower_ascii, __ATOMIC_RELAXED);
    for (; i < n; i++) {
        unsigned char cx = x[i], cy = y[i];
        if (cx != cy) {
            int d = (int)lt[cx] - (int)lt[cy];
            if (d) return d;
        }
    }
    return 0;
}
template <bool U> static CDECL TT_SCAN_FN int memicmp_l_(const void *a, const void *b, size_t n, void *l) { return memicmp_fast<U>(a, b, n, l); }
template <bool U> static CDECL TT_SCAN_FN int memicmp_(const void *a, const void *b, size_t n) { return memicmp_fast<U>(a, b, n, nullptr); }

template <crt_dll D> static CDECL WCHAR *tt__wgetcwd(WCHAR *b, int n);

/* ---- smaller CRT functions ---- */
static CDECL terminate_t tt_set_terminate(terminate_t h) { TT_LEAF(); return __atomic_exchange_n(&terminate_handler, h, __ATOMIC_ACQ_REL); }

/* C++ operator new/delete as msvcrt.dll exports them: new calls the _set_new_handler handler
 * until it gives up and then returns NULL (msvcrt.dll does not throw) */
static CDECL __attribute__((no_stack_protector)) void *tt_operator_new(size_t n)
{
    void *p = tt_heap_alloc_ms(n ? n : 1, false);
    return __builtin_expect(p != NULL, 1) ? p : new_failed_ms(n);
}
static CDECL __attribute__((no_stack_protector)) void tt_operator_delete(void *p) { if (p) tt_heap_free_ms(p); }
/* a pure virtual call: the _set_purecall_handler handler, then R6025 */
typedef void (CDECL *purecall_t)(void);
static purecall_t purecall_handler;
static CDECL void __attribute__((noreturn)) tt__purecall(void)
{
    purecall_t h = __atomic_load_n(&purecall_handler, __ATOMIC_ACQUIRE);
    if (h && tt_code_callable((const void *)h)) { tt::AppCall app; h(); }
    tt_log("R6025: pure virtual function call\n");
    tt_exit_process(3);
}
static CDECL purecall_t tt__set_purecall_handler(purecall_t h) { TT_LEAF(); return __atomic_exchange_n(&purecall_handler, h, __ATOMIC_ACQ_REL); }
static CDECL purecall_t tt__get_purecall_handler(void) { TT_LEAF(); return __atomic_load_n(&purecall_handler, __ATOMIC_ACQUIRE); }
/* msvcr100-120 internals that vcruntime-style startup code imports when the DLL is served by Titania */
static CDECL __attribute__((no_stack_protector)) void *tt__calloc_crt(size_t n, size_t s)
{
    size_t b;
    if (__builtin_expect(__builtin_mul_overflow(n, s, &b), 0)) return alloc_enomem_ms();
    return tt_heap_alloc_ms(b ? b : 1, true);
}
static CDECL void *tt__encoded_null(void) { static void *s; return ((void *(WINAPI *)(void *))tt_builtin_export_hookable(&s, "kernel32", "EncodePointer"))(nullptr); }
static CDECL void tt___clean_type_info_names_internal(void *list) { TT_LEAF(); (void)list; }
static CDECL void tt_type_info_dtor_internal(void *self) { TT_LEAF(); (void)self; }   /* thiscall on i386: 'this' arrives in ecx, no stack arguments */
static CDECL int tt___CppXcptFilter(DWORD code, void *ptrs) { TT_LEAF(); (void)ptrs; return code == 0xE06D7363 ? 1 /* EXECUTE_HANDLER */ : 0 /* CONTINUE_SEARCH */; }
static CDECL LONG tt___crtUnhandledException(void *ptrs) { static void *s; return ((LONG (WINAPI *)(void *))tt_builtin_export_hookable(&s, "kernel32", "UnhandledExceptionFilter"))(ptrs); }
static CDECL void tt___crtTerminateProcess(UINT code)
{
    const void *caller = __builtin_return_address(0);
    if (tt_debug) tt_trace_exit("__crtTerminateProcess", caller, NULL, (unsigned)code);
    extern void tt_log_self_terminate(const char *what, const void *caller, unsigned code);
    tt_log_self_terminate("__crtTerminateProcess", caller, (unsigned)code);
    tt_exit_process(code);
}
/* msvcr100/msvcr120's kernel32 wrappers (the CRT's own downlevel layer; programs built against those
 * runtimes import them): the kernel32 functions themselves */
static TT_COLD_FN uintptr_t k32f_resolve_cold(uintptr_t slot_p, uintptr_t name_p)
{
    return (uintptr_t)tt_builtin_lookup_slot((void **)slot_p, "kernel32", (const char *)name_p);
}
template <class F> static inline __attribute__((always_inline)) F k32f_cached(void **slot, const char *n)
{
    void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!p, 0)) p = (void *)TT_COLD_CALL(k32f_resolve_cold, slot, n);
    return (F)p;
}
static CDECL void *tt___crtSetUnhandledExceptionFilter(void *f) { static void *s; return ((void *(WINAPI *)(void *))tt_builtin_export_hookable(&s, "kernel32", "SetUnhandledExceptionFilter"))(f); }
/* the nCmdShow the program was started with: STARTUPINFO's wShowWindow when STARTF_USESHOWWINDOW, else SW_SHOWDEFAULT */
static CDECL TT_NOSP WORD tt___crtGetShowWindowMode(void)
{
    struct { DWORD cb; void *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    ((void (WINAPI *)(void *))TT_CACHED_FN("kernel32", "GetStartupInfoW"))(&si);
    return (si.flags & 1 /* STARTF_USESHOWWINDOW */) ? si.show : 10 /* SW_SHOWDEFAULT */;
}
static CDECL __attribute__((no_stack_protector)) void tt___crtSleep(DWORD ms) { static void *p; k32f_cached<void (WINAPI *)(DWORD)>(&p, "Sleep")(ms); }
static CDECL __attribute__((no_stack_protector)) DWORD tt___crtFlsAlloc(void *cb) { static void *p; return k32f_cached<DWORD (WINAPI *)(void *)>(&p, "FlsAlloc")(cb); }
static CDECL __attribute__((no_stack_protector)) BOOL tt___crtFlsFree(DWORD i) { static void *p; return k32f_cached<BOOL (WINAPI *)(DWORD)>(&p, "FlsFree")(i); }
static CDECL __attribute__((no_stack_protector)) void *tt___crtFlsGetValue(DWORD i) { static void *p; return k32f_cached<void *(WINAPI *)(DWORD)>(&p, "FlsGetValue")(i); }
static CDECL __attribute__((no_stack_protector)) BOOL tt___crtFlsSetValue(DWORD i, void *v) { static void *p; return k32f_cached<BOOL (WINAPI *)(DWORD, void *)>(&p, "FlsSetValue")(i, v); }
static CDECL __attribute__((no_stack_protector)) BOOL tt___crtInitializeCriticalSectionEx(void *cs, DWORD spin, DWORD fl) { static void *p; return k32f_cached<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&p, "InitializeCriticalSectionEx")(cs, spin, fl); }
static CDECL __attribute__((no_stack_protector)) BOOL tt___crtGetFileInformationByHandleEx(HANDLE h, int c, void *b, DWORD n) { static void *p; return k32f_cached<BOOL (WINAPI *)(HANDLE, int, void *, DWORD)>(&p, "GetFileInformationByHandleEx")(h, c, b, n); }
static CDECL __attribute__((no_stack_protector)) BOOL tt___crtSetFileInformationByHandle(HANDLE h, int c, void *b, DWORD n) { static void *p; return k32f_cached<BOOL (WINAPI *)(HANDLE, int, void *, DWORD)>(&p, "SetFileInformationByHandle")(h, c, b, n); }
static CDECL BOOLEAN tt___crtCreateSymbolicLinkW(const WCHAR *l, const WCHAR *t, DWORD f) { static void *p; return k32f_cached<BOOLEAN (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>(&p, "CreateSymbolicLinkW")(l, t, f); }
static CDECL int tt___crtGetLocaleInfoEx(const WCHAR *n, DWORD t, WCHAR *b, int c) { static void *p; return k32f_cached<int (WINAPI *)(const WCHAR *, DWORD, WCHAR *, int)>(&p, "GetLocaleInfoEx")(n, t, b, c); }
/* msvcrt.dll's NLS wrappers (LCID, flags, ...; LCMapStringA also takes code_page, error). msvcr80-120 had other
 * signatures; those DLLs are Microsoft's now (src/redist.cpp). The code page arguments are the ANSI page's:
 * Titania's multibyte text is UTF-8 whatever they say. */
typedef int (WINAPI *cmpa_t)(DWORD, DWORD, const char *, int, const char *, int);
typedef int (WINAPI *cmpw_t)(DWORD, DWORD, const WCHAR *, int, const WCHAR *, int);
typedef int (WINAPI *mapa_t)(DWORD, DWORD, const char *, int, char *, int);
typedef int (WINAPI *mapw_t)(DWORD, DWORD, const WCHAR *, int, WCHAR *, int);
static CDECL __attribute__((no_stack_protector)) int tt___crtCompareStringA(DWORD lcid, DWORD fl, const char *a, int na, const char *b, int nb) { static void *p; return k32f_cached<cmpa_t>(&p, "CompareStringA")(lcid, fl, a, na, b, nb); }
static CDECL __attribute__((no_stack_protector)) int tt___crtCompareStringW(DWORD lcid, DWORD fl, const WCHAR *a, int na, const WCHAR *b, int nb) { static void *p; return k32f_cached<cmpw_t>(&p, "CompareStringW")(lcid, fl, a, na, b, nb); }
static CDECL __attribute__((no_stack_protector)) int tt___crtLCMapStringA(DWORD lcid, DWORD fl, const char *s, int ns, char *d, int nd, unsigned cp, int xflag) { (void)cp; (void)xflag; static void *p; return k32f_cached<mapa_t>(&p, "LCMapStringA")(lcid, fl, s, ns, d, nd); }
static CDECL __attribute__((no_stack_protector)) int tt___crtLCMapStringW(DWORD lcid, DWORD fl, const WCHAR *s, int ns, WCHAR *d, int nd, unsigned cp, int xflag) { (void)cp; (void)xflag; static void *p; return k32f_cached<mapw_t>(&p, "LCMapStringW")(lcid, fl, s, ns, d, nd); }
static CDECL __attribute__((no_stack_protector)) int tt___crtGetLocaleInfoW(DWORD lcid, DWORD t, WCHAR *b, int n) { static void *p; return k32f_cached<int (WINAPI *)(DWORD, DWORD, WCHAR *, int)>(&p, "GetLocaleInfoW")(lcid, t, b, n); }
static CDECL __attribute__((no_stack_protector)) BOOL tt___crtGetStringTypeW(DWORD unk, DWORD type, const WCHAR *src, int len, WORD *out)
{
    (void)unk;
    static void *p;
    return k32f_cached<BOOL (WINAPI *)(DWORD, const WCHAR *, int, WORD *)>(&p, "GetStringTypeW")(type, src, len, out);
}
static CDECL void tt__seterrormode(int mode) { ((UINT (WINAPI *)(UINT))TT_CACHED_FN("kernel32", "SetErrorMode"))((UINT)mode); }
static CDECL void tt__beep(unsigned freq, unsigned duration) { ((BOOL (WINAPI *)(DWORD, DWORD))TT_CACHED_FN("kernel32", "Beep"))(freq, duration); }
/* a packaged (Store) app: GetCurrentPackageId knows its package */
static CDECL TT_NOSP BOOL tt___crtIsPackagedApp(void)
{
    auto f = (LONG (WINAPI *)(UINT32 *, BYTE *))TT_CACHED_FN("kernel32", "GetCurrentPackageId");
    UINT32 n = 0;
    return f && f(&n, nullptr) != 15700 /* APPMODEL_ERROR_NO_PACKAGE */;
}
/* capture-here: the export walks i386 EBP, and this host frame has none */
static CDECL void tt___crtCaptureCurrentContext(void *ctx) { tt_capture_context_self((CONTEXT *)ctx); }
static CDECL void tt___crt_debugger_hook(int reserved) { TT_LEAF(); (void)reserved; }
static CDECL size_t tt___strncnt(const char *s, size_t n) { TT_LEAF(); size_t i = 0; while (i < n && s[i]) i++; return i; }
template <crt_dll D> CDECL int tt_memmove_s(void *d, size_t dn, const void *s, size_t n);   /* msvcrt_str.cpp */
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int wmemmove_s_overflow_ms(int e) { return crt_refuse<D>(e); }
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) int tt_wmemmove_s(WCHAR *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!n) return 0;
    constexpr size_t MAX_W = (size_t)-1 / sizeof(WCHAR);
    if (__builtin_expect((dn | n) > MAX_W, 0)) {
        if (!d || !s) return wmemmove_s_overflow_ms<D>(EINVAL);
        if (n > dn || n > MAX_W) return wmemmove_s_overflow_ms<D>(ERANGE);
        return tt_memmove_s<D>(d, (size_t)-1, s, n * sizeof(WCHAR));
    }
    return tt_memmove_s<D>(d, dn * sizeof(WCHAR), s, n * sizeof(WCHAR));
}
template <crt_dll D> static CDECL WCHAR *tt__wgetdcwd(int drive, WCHAR *b, int n)
{
    if (drive < 0 || drive > 26) { if (D != CRT_SHARED) crt_invalid<D>(); crt_refuse<D>(EACCES); return NULL; }   /* the handler is called twice (sweep324 p3._wgetdcwd 99) */
    if (!b && n < 0) { if (D != CRT_MSVCRT) { crt_refuse<D>(); return NULL; } n = 0; }   /* (sweep396 misc.*: msvcrt.dll gives the folder) */
    if (b && n <= 0) { crt_refuse<CRT_SHARED>(); return NULL; }   /* no recording */
    if (drive == 0) return tt__wgetcwd<CRT_SHARED>(b, n);
    DWORD drives = ((DWORD (WINAPI *)(void))TT_CACHED_FN("kernel32", "GetLogicalDrives"))();
    if (!(drives & (1u << (drive - 1)))) { errno = EACCES; return NULL; }
    WCHAR spec[4] = { (WCHAR)('A' + drive - 1), ':', '.', 0 };
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    gfpn_t gfpn = (gfpn_t)TT_CACHED_FN("kernel32", "GetFullPathNameW");
    DWORD need = gfpn ? gfpn(spec, 0, NULL, NULL) : 0;
    if (!need) { errno = EACCES; return NULL; }
    if (!b) {
        DWORD cap = (DWORD)n > need ? (DWORD)n : need;
        b = (WCHAR *)tt_heap_alloc((size_t)cap * sizeof(WCHAR), false);
        if (!b) { errno = ENOMEM; return NULL; }
        gfpn(spec, cap, b, NULL);
        return b;
    }
    if ((DWORD)n < need) { errno = ERANGE; return NULL; }
    gfpn(spec, (DWORD)n, b, NULL);
    return b;
}
static int utf16_to_u8_one(const WCHAR *&p, char out[4])
{
    uint32_t c = *p++;
    if (c >= 0xD800 && c <= 0xDBFF) {
        if (*p < 0xDC00 || *p > 0xDFFF) return -1;
        c = 0x10000u + ((c - 0xD800u) << 10) + (*p++ - 0xDC00u);
    } else if (c >= 0xDC00 && c <= 0xDFFF) return -1;
    if (c < 0x80) { out[0] = (char)c; return 1; }
    if (c < 0x800) { out[0] = (char)(0xC0 | (c >> 6)); out[1] = (char)(0x80 | (c & 0x3F)); return 2; }
    if (c < 0x10000) { out[0] = (char)(0xE0 | (c >> 12)); out[1] = (char)(0x80 | ((c >> 6) & 0x3F)); out[2] = (char)(0x80 | (c & 0x3F)); return 3; }
    out[0] = (char)(0xF0 | (c >> 18)); out[1] = (char)(0x80 | ((c >> 12) & 0x3F)); out[2] = (char)(0x80 | ((c >> 6) & 0x3F)); out[3] = (char)(0x80 | (c & 0x3F));
    return 4;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static int wcstombs_s_l(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n, void *loc)
{
    if (conv) *conv = 0;
    if (!s || (!d && dn) || (d && !dn)) { if (d && dn) d[0] = 0; return crt_refuse<D>(); }
    unsigned cp = crt_ctype_cp(loc, U);
    /* Size query (d == NULL, dn == 0): ignore count (n); in "C" locale return wcslen + 1 without EILSEQ */
    if (!d) {
        if (!cp) {
            if (D == CRT_UCRT) for (const WCHAR *p = s; *p; p++) if (*p > 0xFF) { if (conv) *conv = 0; errno = 42; return 42 /* EILSEQ (sweep324 p3.wcstombs_s badlen) */; }
            if (conv) *conv = tt_wcslen_impl(s) + 1;
            return 0;
        }
        size_t total = 0;
        for (const WCHAR *p = s; *p; ) {
            char b[4]; int l = cp == 65001 ? utf16_to_u8_one(p, b) : crt_wc_char(cp, *p++, b);
            if (l < 0) { errno = 42; return 42 /* EILSEQ */; }
            total += (size_t)l;
        }
        if (conv) *conv = total + 1;
        return 0;
    }
    std::string u; std::vector<size_t> starts;   /* the locale's encoding (bug: always UTF-8) */
    /* like UCRT, read only min(n, dn) bytes' worth (n == _TRUNCATE is SIZE_MAX): more cannot change the result, and a
     * counted source need not be terminated (bug: read on to its NUL, faulting past the caller's buffer) */
    size_t lim = n < dn ? n : dn;
    for (const WCHAR *p = s; u.size() < lim && *p; ) {
        char b[4]; int l = cp == 65001 ? utf16_to_u8_one(p, b) : crt_wc_char(cp, *p++, b);
        if (l < 0) { d[0] = 0; errno = 42; return 42 /* EILSEQ */; }
        starts.push_back(u.size()); u.append(b, (size_t)l);
    }
    /* at most n bytes, whole characters only (bug: a UTF-8 sequence could be cut in half) */
    auto whole = [&](size_t k) { if (k >= u.size()) return k; size_t b = 0; for (size_t st : starts) { if (st > k) break; b = st; } return b; };
    if (n != (size_t)-1 && u.size() > n) u.resize(whole(n));
    if (u.size() + 1 > dn) {
        if (n == (size_t)-1) { size_t k = whole(dn - 1); memcpy(d, u.data(), k); d[k] = 0; if (conv) *conv = k + 1; return 80 /* STRUNCATE */; }
        if (D != CRT_SHARED) memcpy(d, u.data(), u.size() < dn ? u.size() : dn);   /* (sweep324 p3.wcstombs_s short) */
        d[0] = 0;
        if (D == CRT_SHARED) { errno = ERANGE; return ERANGE; }
        return crt_refuse<D>(ERANGE);
    }
    memcpy(d, u.c_str(), u.size() + 1);
    if (conv) *conv = u.size() + 1;
    return 0;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt_wcstombs_s(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n) { return wcstombs_s_l<D, U>(conv, d, dn, s, n, nullptr); }
template <bool U> static CDECL int wcstombs_s_l_(size_t *conv, char *d, size_t dn, const WCHAR *s, size_t n, void *loc) { return wcstombs_s_l<CRT_SHARED, U>(conv, d, dn, s, n, loc); }

/* asctime: "Thu Jan 01 00:00:00 1970\n" (26 bytes with the NUL). The fields are validated (tm_wday
 * 0-6, a day that exists in the month, years from 1900); tm_yday is not looked at. Years past 9999
 * print a ':' and on as their thousands digit, the way Windows computes it (bug: glibc's %Y and %a
 * printed any year and weekday, and an invalid struct was not refused). */
static bool asc_format(const ms_tm *t, char *b, bool space_day = false, int max_sec = 59)
{
    static const char days[] = "SunMonTueWedThuFriSat", mons[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (!t || t->tm_year < 0 || t->tm_mon < 0 || t->tm_mon > 11 || t->tm_hour < 0 || t->tm_hour > 23 || t->tm_min < 0 ||
        t->tm_min > 59 || t->tm_sec < 0 || t->tm_sec > max_sec || t->tm_wday < 0 || t->tm_wday > 6 || t->tm_mday < 1 ||
        t->tm_mday > mdays[t->tm_mon] + (t->tm_mon == 1 && is_leap((int64_t)t->tm_year + 1900))) return false;
    int y = t->tm_year + 1900;
    memcpy(b, days + t->tm_wday * 3, 3); b[3] = ' ';
    memcpy(b + 4, mons + t->tm_mon * 3, 3); b[7] = ' ';
    b[8] = (space_day && t->tm_mday < 10) ? ' ' : (char)('0' + t->tm_mday / 10); b[9] = (char)('0' + t->tm_mday % 10); b[10] = ' ';
    b[11] = (char)('0' + t->tm_hour / 10); b[12] = (char)('0' + t->tm_hour % 10); b[13] = ':';
    b[14] = (char)('0' + t->tm_min / 10); b[15] = (char)('0' + t->tm_min % 10); b[16] = ':';
    b[17] = (char)('0' + t->tm_sec / 10); b[18] = (char)('0' + t->tm_sec % 10); b[19] = ' ';
    b[20] = (char)('0' + y / 1000); b[21] = (char)('0' + y / 100 % 10); b[22] = (char)('0' + y / 10 % 10); b[23] = (char)('0' + y % 10);
    b[24] = '\n'; b[25] = 0;
    return true;
}
static CDECL char *tt_asctime(const ms_tm *t)
{
    char b[26];
    if (!asc_format(t, b, false)) { crt_refuse<CRT_MSVCRT>(); return NULL; }
    CrtTlsLow *tls = crt_tls_low_get();
    if (!tls) return NULL;
    memcpy(tls->asc_buf, b, 26);
    return tls->asc_buf;
}
template <crt_dll D> static CDECL char *ucrt_asctime(const ms_tm *t)
{
    char b[26];
    if (!asc_format(t, b, true, D == CRT_UCRT ? 60 : 59)) { crt_refuse<D>(); return NULL; }   /* 60: sweep368 *.asctime(tm_sec=60) */
    CrtTlsLow *tls = crt_tls_low_get();
    if (!tls) return NULL;
    memcpy(tls->asc_buf, b, 26);
    return tls->asc_buf;
}
static CDECL WCHAR *tt__wasctime(const ms_tm *t)
{
    char b[26];
    if (!asc_format(t, b, false)) { crt_invalid(t ? CRT_SHARED : CRT_MSVCRT); errno = EINVAL; return NULL; }   /* a field: no recording */
    CrtTlsLow *tls = crt_tls_low_get();
    if (!tls) return NULL;
    for (int i = 0; i < 26; i++) tls->wasc_buf[i] = (unsigned char)b[i];
    return tls->wasc_buf;
}
template <crt_dll D> static CDECL WCHAR *ucrt__wasctime(const ms_tm *t)
{
    char b[26];
    if (!asc_format(t, b, true)) { crt_invalid(t ? CRT_SHARED : D); errno = EINVAL; return NULL; }
    CrtTlsLow *tls = crt_tls_low_get();
    if (!tls) return NULL;
    for (int i = 0; i < 26; i++) tls->wasc_buf[i] = (unsigned char)b[i];
    return tls->wasc_buf;
}
template <crt_dll D, class C> static int asctime_s_impl(C *buf, size_t n, const ms_tm *t, bool space_day = false)
{
    if (!buf || !n) return crt_refuse<D>();
    buf[0] = 0;
    if (n < 26) return crt_refuse<D>(D == CRT_SHARED ? ERANGE : EINVAL);                      /* (sweep324 p3.asctime_s short, p3._ctime64_s short) */
    char b[26];
    if (!asc_format(t, b, space_day, D == CRT_UCRT && sizeof(C) == 1 ? 60 : 59)) return crt_refuse<D>();
    for (int i = 0; i < 26; i++) buf[i] = (unsigned char)b[i];
    return 0;
}
template <crt_dll D> static CDECL int tt_asctime_s(char *b, size_t n, const ms_tm *t) { return asctime_s_impl<D>(b, n, t, false); }
template <crt_dll D> static CDECL int tt__wasctime_s(WCHAR *b, size_t n, const ms_tm *t) { return asctime_s_impl<D>(b, n, t, false); }
template <crt_dll D> static CDECL int ucrt_asctime_s(char *b, size_t n, const ms_tm *t) { return asctime_s_impl<D>(b, n, t, true); }
template <crt_dll D> static CDECL int ucrt__wasctime_s(WCHAR *b, size_t n, const ms_tm *t) { return asctime_s_impl<D>(b, n, t, true); }
/* the UCRT writes "Jan  8", msvcrt.dll "Jan 08", in the whole family (Win11 26100, sweep369 text.*.day.*); the 32-bit ones' NULL: no recording */
template <crt_dll D> static CDECL char *ctime_of(const ms_tm *m) { return D == CRT_UCRT ? ucrt_asctime<D>(m) : tt_asctime(m); }
template <crt_dll D> static CDECL WCHAR *wctime_of(const ms_tm *m) { return D == CRT_UCRT ? ucrt__wasctime<D>(m) : tt__wasctime(m); }
template <crt_dll D> static CDECL char *tt__ctime64(const int64_t *t) { if (!t) { crt_refuse<D>(); return NULL; } ms_tm *m = tt__localtime64(t); return m ? ctime_of<D>(m) : NULL; }
template <crt_dll D> static CDECL char *tt__ctime32(const int32_t *t) { ms_tm *m = tt__localtime32(t); return m ? ctime_of<D>(m) : NULL; }
template <crt_dll D> static CDECL WCHAR *tt__wctime64(const int64_t *t) { if (!t) { crt_refuse<D>(); return NULL; } ms_tm *m = tt__localtime64(t); return m ? wctime_of<D>(m) : NULL; }
template <crt_dll D> static CDECL WCHAR *tt__wctime32(const int32_t *t) { ms_tm *m = tt__localtime32(t); return m ? wctime_of<D>(m) : NULL; }
template <crt_dll D, class C> static int ctime_s_impl(C *buf, size_t n, const int64_t *t, int64_t max, bool space_day = D == CRT_UCRT)
{
    if (!buf || !n) return crt_refuse<D>();
    buf[0] = 0;
    if (n < 26) return crt_refuse<D>(D == CRT_SHARED ? ERANGE : EINVAL);                      /* (sweep324 p3.asctime_s short, p3._ctime64_s short) */
    ms_tm m;
    if (!t) return crt_refuse<D>();
    if (!crt_time_conv(*t, max, true, &m)) { errno = EINVAL; return CRT_EINVAL; }
    return asctime_s_impl<D>(buf, n, &m, space_day);
}
template <crt_dll D> static CDECL int tt__ctime64_s(char *b, size_t n, const int64_t *t) { return ctime_s_impl<D>(b, n, t, MAX_TIME64); }
template <crt_dll D> static CDECL int tt__ctime32_s(char *b, size_t n, const int32_t *t) { int64_t v = t ? *t : 0; return ctime_s_impl<CRT_SHARED>(b, n, t ? &v : NULL, MAX_TIME32, D == CRT_UCRT); }
template <crt_dll D> static CDECL int tt__wctime64_s(WCHAR *b, size_t n, const int64_t *t) { return ctime_s_impl<D>(b, n, t, MAX_TIME64); }
static CDECL int tt__wctime32_s(WCHAR *b, size_t n, const int32_t *t) { int64_t v = t ? *t : 0; return ctime_s_impl<CRT_SHARED>(b, n, t ? &v : NULL, MAX_TIME32); }   /* no recording */
/* struct _timespec64 { __time64_t tv_sec; long tv_nsec; } (16 bytes on both architectures; alignas(8) for i386) */
struct ms_timespec64 { alignas(8) int64_t tv_sec; int32_t tv_nsec; };
static_assert(sizeof(ms_timespec64) == 16 && offsetof(ms_timespec64, tv_nsec) == 8 && alignof(ms_timespec64) == 8);
static CDECL __attribute__((no_stack_protector)) int tt__timespec64_get(ms_timespec64 *ts, int base)
{
    if (__builtin_expect(!ts || base != 1 /* TIME_UTC */, 0)) return 0;
    uint64_t ft = tt_kuser_system_time();
    static constexpr int64_t FT_UNIX_EPOCH = 116444736000000000LL;
    int64_t diff = (int64_t)ft - FT_UNIX_EPOCH;
    int64_t sec = diff / 10000000LL;
    int64_t rem = diff % 10000000LL;
    if (__builtin_expect(rem < 0, 0)) { rem += 10000000LL; sec--; }
    ts->tv_sec = sec;
    ts->tv_nsec = (int32_t)(rem * 100LL);
    return base;
}

/* ------------------------------------------------------------------ math (ms_abi wrappers) */

/* a NaN made from a number has its sign set, but for these (Win11 26100, sweep458 crt.*.nan.*; bug: the sign the host's libm gives) */
static double domain_nan(const char *name) { return !strcmp(name, "tgamma") || (!TT_64 && !strncmp(name, "log2", 4)) ? NAN : -NAN; }
[[gnu::noinline, gnu::cold]] static double math_check1(const char *name, double x, double r, int saved)
{
    if (isnan(r) && !isnan(x)) return crt_math_error(1 /* _DOMAIN */, name, x, 0.0, domain_nan(name), saved);
    if (isinf(r) && isfinite(x)) return crt_math_error(x == 0.0 ? 2 /* _SING */ : 3 /* _OVERFLOW */, name, x, 0.0, r, saved);
    if (r == 0.0 && isfinite(x) && errno == ERANGE && saved != ERANGE) return crt_math_error(4 /* _UNDERFLOW */, name, x, 0.0, r, saved);
    if (r != 0.0 && isfinite(r) && errno == ERANGE && saved != ERANGE) errno = saved;
    return r;
}
[[gnu::noinline, gnu::cold]] static double math_check2(const char *name, double x, double y, double r, int saved)
{
    if (isnan(r) && !isnan(x) && !isnan(y)) return crt_math_error(1 /* _DOMAIN */, name, x, y, r, saved);
    if (isinf(r) && isfinite(x) && isfinite(y)) return crt_math_error(x == 0.0 ? 2 /* _SING */ : 3 /* _OVERFLOW */, name, x, y, r, saved);
    if (r == 0.0 && isfinite(x) && isfinite(y) && errno == ERANGE && saved != ERANGE) return crt_math_error(4 /* _UNDERFLOW */, name, x, y, r, saved);
    if (r != 0.0 && isfinite(r) && errno == ERANGE && saved != ERANGE) errno = saved;
    return r;
}
#define M1_AS(f, n) static CDECL double f(double x) { int s = errno; double r; { X87LibmPrecision p; r = p.out(n(p.in(x))); } return math_check1(#n, x, r, s); }
#define M1(n) M1_AS(tt_m_##n, n)
#define M1_NAN_EDOM_AS(f, n) static CDECL double f(double x) { int s = errno; if (isnan(x)) { errno = EDOM; return n(x); } double r; { X87LibmPrecision p; r = p.out(n(p.in(x))); } return math_check1(#n, x, r, s); }
#define M1_NAN_EDOM(n) M1_NAN_EDOM_AS(tt_m_##n, n)
/* C99 functions: errno (the host's EDOM and ERANGE, not for an underflow), no _matherr; the sign of a new NaN is clear (sweep458) */
#define MC1_AS(f, n) static CDECL double f(double x) { int s = errno; double r; { X87LibmPrecision p; r = p.out(n(p.in(x))); } if (r == 0.0 && errno == ERANGE) errno = s; return isnan(r) && !isnan(x) ? NAN : r; }
#define MC1(n) MC1_AS(tt_m_##n, n)
#define M2_AS(f, n) static CDECL double f(double x, double y) { int s = errno; double r; { X87LibmPrecision p; r = p.out(n(p.in(x), p.in(y))); } return math_check2(#n, x, y, r, s); }
#define M2(n) M2_AS(tt_m_##n, n)
#define M1F_AS(f, n) static CDECL float f(float x) { int s = errno; float r; { X87LibmPrecision p; r = p.out(n(p.in(x))); } return (float)math_check1(#n, (double)x, (double)r, s); }
#define M1F(n) M1F_AS(tt_m_##n, n)
#define M2F_AS(f, n) static CDECL float f(float x, float y) { int s = errno; float r; { X87LibmPrecision p; r = p.out(n(p.in(x), p.in(y))); } return (float)math_check2(#n, (double)x, (double)y, (double)r, s); }
#define M2F(n) M2F_AS(tt_m_##n, n)
/* Functions that cannot fail for the arguments `ok` lets through: the CPU's instruction, no call of the host's libm (that
 * costs the saved XMM6-15), no errno. A negative square root and CPUs without SSE4.1 take the way above.
 * The status flags are Windows' (Win11 26100: test_crt_numbers_1440.c, flags[]). A comparison or a difference of a denormal
 * sets its flag, and one of a signalling NaN "invalid": where Windows sets neither, only the bits of x are looked at. */
static const bool crt_sse41 = __builtin_cpu_supports("sse4.1");
#define SLOW [[gnu::noinline]]
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#define FAST1(n, T, AS, ok, expr) SLOW AS(slow_##n, n) \
    static CDECL TT_NOSP T tt_m_##n(T x) { return __builtin_expect(ok, 1) ? (expr) : slow_##n(x); }
#define FAST2(n, T, AS, ok, expr) SLOW AS(slow_##n, n) \
    static CDECL TT_NOSP T tt_m_##n(T x, T y) { return __builtin_expect(ok, 1) ? (expr) : slow_##n(x, y); }
/* roundsd/roundss; mode: _MM_FROUND_TO_*, with _MM_FROUND_NO_EXC (8) the status flags stay as they are */
template <int mode> static inline __attribute__((always_inline)) double sse_round(double x) { double r; __asm__("roundsd %2, %1, %0" : "=x"(r) : "x"(x), "i"(mode)); return r; }
template <int mode> static inline __attribute__((always_inline)) float sse_round(float x) { float r; __asm__("roundss %2, %1, %0" : "=x"(r) : "x"(x), "i"(mode)); return r; }
static inline __attribute__((always_inline)) double sse_sqrt(double x) { double r; __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x)); return r; }
static inline __attribute__((always_inline)) float sse_sqrt(float x) { float r; __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x)); return r; }
/* by the current rounding mode, without "inexact". i386: the x87 control word's, as the host's nearbyint does it, where
 * roundsd takes MXCSR's: a program may set one alone (__control87_2) */
template <class T> static inline __attribute__((always_inline)) T sse_nearbyint(T x)
{
#ifdef __x86_64__
    return sse_round<12>(x);
#else
    uint16_t cw; __asm__ volatile("fnstcw %0" : "=m"(cw));
    switch (cw >> 10 & 3) { case 0: return sse_round<8>(x); case 1: return sse_round<9>(x); case 2: return sse_round<10>(x); default: return sse_round<11>(x); }
#endif
}
template <class T> using bits_of = std::conditional_t<sizeof(T) == 8, uint64_t, uint32_t>;
template <class T> static inline __attribute__((always_inline)) bits_of<T> to_bits(T x) { return __builtin_bit_cast(bits_of<T>, x); }
template <class T> static constexpr int mant_bits = sizeof(T) == 8 ? 52 : 23;
template <class T> static inline __attribute__((always_inline)) bool bits_nan(T x) { return bits_of<T>(to_bits(x) << 1) > bits_of<T>(~bits_of<T>(0) << (mant_bits<T> + 1)); }
template <class T> static inline __attribute__((always_inline)) T quiet_nan(T x) { return __builtin_bit_cast(T, bits_of<T>(to_bits(x) | bits_of<T>(1) << (mant_bits<T> - 1))); }
/* halves away from zero; x - trunc(x) is exact, and so is the step by one below 2^52 (2^23); what is above, a NaN too, is x */
template <class T> static inline __attribute__((always_inline)) T sse_half_away(T x)
{
    constexpr unsigned half = sizeof(T) == 8 ? 1022 : 126;      /* the exponent of 0.5 */
    unsigned e = (unsigned)(bits_of<T>(to_bits(x) << 1) >> (mant_bits<T> + 1));
    if (e < half) return __builtin_bit_cast(T, bits_of<T>(to_bits(x) & bits_of<T>(1) << (sizeof(T) * 8 - 1)));
    if (e > half + mant_bits<T>) return x;
    T t = sse_round<11>(x), d = x - t;
    return d >= T(0.5) ? t + 1 : d <= T(-0.5) ? t - 1 : t;
}
/* Bit-level safe-domain predicates: no FP instructions (zero spurious flags on sNaN/denormals).
 * When true, glibc libm never sets errno and math_check is a no-op, skipping TLS errno + math_check. */
template <class T> static constexpr int exp_bits = sizeof(T) == 8 ? 11 : 8;
template <class T> static constexpr unsigned exp_max = (1u << exp_bits<T>) - 1u;
template <class T> static constexpr unsigned exp_bias = exp_max<T> >> 1;
template <class T> static inline __attribute__((always_inline)) unsigned bits_exp(T x) { return (unsigned)((to_bits(x) >> mant_bits<T>) & exp_max<T>); }
template <class T> static inline __attribute__((always_inline)) bits_of<T> bits_abs(T x) { return (bits_of<T>)(to_bits(x) << 1); }
template <class T> static inline __attribute__((always_inline)) bool bits_finite(T x) { return bits_exp(x) < exp_max<T>; }
template <class T> static inline __attribute__((always_inline)) bool bits_normal_or_zero(T x) { return (bits_exp(x) - 1u) < (exp_max<T> - 1u) || bits_abs(x) == 0; }
template <class T> static inline __attribute__((always_inline)) bool bits_pos_finite(T x) { constexpr bits_of<T> inf = (bits_of<T>)exp_max<T> << mant_bits<T>; return (bits_of<T>)(to_bits(x) - 1) < (inf - 1); }
template <class T> static inline __attribute__((always_inline)) bool bits_abs_le(T x, T lim) { return bits_abs(x) <= bits_abs(lim); }
template <class T> static inline __attribute__((always_inline)) bool fast_atan2_ok(T y, T x)
{
    unsigned ey = bits_exp(y), ex = bits_exp(x);
    if ((ey - 1u) < (exp_max<T> - 1u)) return bits_abs(x) == 0 || ((ex - 1u) < (exp_max<T> - 1u) && (int)ey - (int)ex > -(int)(exp_bias<T> - 4u));
    return bits_abs(y) == 0 && (ex - 1u) < (exp_max<T> - 1u);
}
template <class T> static inline __attribute__((always_inline)) bool fast_pow_ok(T x, T y)
{
    bits_of<T> ux = to_bits(x);
    if (ux >> (sizeof(T) * 8 - 1)) return false;
    unsigned ex = (unsigned)(ux >> mant_bits<T>);
    if (ex - 1u >= exp_max<T> - 1u) return false;
    unsigned ey = bits_exp(y);
    if (ey <= exp_bias<T> - 2u) return true;
    constexpr unsigned max_shift = sizeof(T) == 8 ? 11u : 8u;
    unsigned shift = ey - (exp_bias<T> - 1u);
    if (shift > max_shift) return false;
    unsigned dx = ex >= exp_bias<T> ? ex - exp_bias<T> + 1u : exp_bias<T> - ex;
    return (dx << shift) <= exp_bias<T> - 3u;
}
template <class T> static inline __attribute__((always_inline)) bool fast_fmod_ok(T x, T y) { return bits_finite(x) && bits_finite(y) && bits_abs(y) != 0; }
template <class T> static inline __attribute__((always_inline)) bool fast_hypot_ok(T x, T y) { return (bits_exp(x) - 1u) < (exp_max<T> - 3u) && (bits_exp(y) - 1u) < (exp_max<T> - 3u); }
template <class T> static inline __attribute__((always_inline)) bool fast_acosh_ok(T x) { constexpr bits_of<T> inf = (bits_of<T>)exp_max<T> << mant_bits<T>; return to_bits(x) >= to_bits(T(1)) && to_bits(x) < inf; }
template <class T> static inline __attribute__((always_inline)) bool fast_atanh_ok(T x) { return bits_abs(x) < bits_abs(T(1)) && bits_normal_or_zero(x); }
template <class T> static inline __attribute__((always_inline)) bool fast_log1p_ok(T x) { return bits_pos_finite(x) || (bits_abs_le(x, T(0.5)) && bits_normal_or_zero(x)); }

template <bool ieee, class T> static inline __attribute__((always_inline)) T x87_rem(T x, T y)
{
    unsigned short sw;
    if constexpr (ieee) {
        __asm__("1: fprem1\n\tfnstsw %%ax\n\ttestb $4, %%ah\n\tjnz 1b" : "+t"(x), "=&a"(sw) : "u"(y) : "cc");
    } else {
        __asm__("1: fprem\n\tfnstsw %%ax\n\ttestb $4, %%ah\n\tjnz 1b" : "+t"(x), "=&a"(sw) : "u"(y) : "cc");
    }
    return x;
}
template <class T> static inline __attribute__((always_inline)) bool crt_ldexp_fast(T x, int e, T *out)
{
    unsigned ex = bits_exp(x);
    if (__builtin_expect((ex - 1u) < (exp_max<T> - 1u), 1)) {
        int lo = 1 - (int)ex;
        int hi = (int)(exp_max<T> - 1u) - (int)ex;
        if (__builtin_expect(e >= lo && e <= hi, 1)) {
            constexpr bits_of<T> exp_mask = (bits_of<T>)exp_max<T> << mant_bits<T>;
            bits_of<T> new_exp = (bits_of<T>)(unsigned)((int)ex + e) << mant_bits<T>;
            *out = __builtin_bit_cast(T, (bits_of<T>)((to_bits(x) & ~exp_mask) | new_exp));
            return true;
        }
    } else if (__builtin_expect(bits_abs(x) == 0, 0)) {
        *out = x;
        return true;
    }
    return false;
}

#define COLD_SLOW [[gnu::noinline, gnu::cold]]
#define M1_FAST(n, ok) COLD_SLOW M1_AS(slow_##n, n) \
    static CDECL TT_NOSP double tt_m_##n(double x) { if (__builtin_expect(ok, 1)) { X87LibmPrecision p; return p.out(n(p.in(x))); } return slow_##n(x); }
#define M1_NAN_EDOM_FAST(n, ok) COLD_SLOW M1_NAN_EDOM_AS(slow_##n, n) \
    static CDECL TT_NOSP double tt_m_##n(double x) { if (__builtin_expect(ok, 1)) { X87LibmPrecision p; return p.out(n(p.in(x))); } return slow_##n(x); }
#define MC1_FAST(n, ok) COLD_SLOW MC1_AS(slow_##n, n) \
    static CDECL TT_NOSP double tt_m_##n(double x) { if (__builtin_expect(ok, 1)) { X87LibmPrecision p; return p.out(n(p.in(x))); } return slow_##n(x); }
#define M2_FAST(n, ok) COLD_SLOW M2_AS(slow_##n, n) \
    static CDECL TT_NOSP double tt_m_##n(double x, double y) { if (__builtin_expect(ok, 1)) { X87LibmPrecision p; return p.out(n(p.in(x), p.in(y))); } return slow_##n(x, y); }
#define M1F_FAST(n, ok) COLD_SLOW M1F_AS(slow_##n, n) \
    static CDECL TT_NOSP float tt_m_##n(float x) { if (__builtin_expect(ok, 1)) { X87LibmPrecision p; return p.out(n(p.in(x))); } return slow_##n(x); }
#define M2F_FAST(n, ok) COLD_SLOW M2F_AS(slow_##n, n) \
    static CDECL TT_NOSP float tt_m_##n(float x, float y) { if (__builtin_expect(ok, 1)) { X87LibmPrecision p; return p.out(n(p.in(x), p.in(y))); } return slow_##n(x, y); }

M1_FAST(sin, bits_normal_or_zero(x)) M1_FAST(cos, bits_finite(x)) M1_FAST(tan, bits_normal_or_zero(x))
M1_FAST(asin, bits_abs_le(x, 1.0) && bits_normal_or_zero(x)) M1_FAST(acos, bits_abs_le(x, 1.0)) M1_NAN_EDOM_FAST(atan, bits_normal_or_zero(x))
M1_FAST(sinh, bits_abs_le(x, 700.0) && bits_normal_or_zero(x)) M1_FAST(cosh, bits_abs_le(x, 700.0)) M1_NAN_EDOM_FAST(tanh, bits_normal_or_zero(x))
M1_FAST(asinh, bits_normal_or_zero(x)) MC1_FAST(acosh, fast_acosh_ok(x)) MC1_FAST(atanh, fast_atanh_ok(x))
M1_NAN_EDOM_FAST(exp, bits_abs_le(x, 700.0)) MC1_FAST(exp2, bits_abs_le(x, 1020.0)) M1_FAST(expm1, bits_abs_le(x, 700.0) && bits_normal_or_zero(x))
M1_FAST(log, bits_pos_finite(x)) M1_FAST(log10, bits_pos_finite(x)) M1_FAST(log2, bits_pos_finite(x)) MC1_FAST(log1p, fast_log1p_ok(x)) M1_FAST(cbrt, bits_normal_or_zero(x))
COLD_SLOW M1_AS(slow_ucrt_exp, exp)
static CDECL double ucrt_m_exp(double x) { if (__builtin_expect(bits_abs_le(x, 700.0), 1)) { X87LibmPrecision p; return p.out(exp(p.in(x))); } return slow_ucrt_exp(x); }
M1_FAST(erf, bits_normal_or_zero(x)) M1(erfc) M1(tgamma) M1(lgamma)
FAST1(logb, double, M1_AS, (bits_exp(x) - 1u) < (exp_max<double> - 1u), (double)((int)bits_exp(x) - (int)exp_bias<double>))
M2_FAST(pow, fast_pow_ok(x, y)) M2_FAST(atan2, fast_atan2_ok(x, y))
COLD_SLOW M2_AS(slow_fmod, fmod)
static CDECL TT_NOSP double tt_m_fmod(double x, double y) { if (__builtin_expect(fast_fmod_ok(x, y), 1)) { X87LibmPrecision p; return p.out(x87_rem<false>(p.in(x), p.in(y))); } return slow_fmod(x, y); }
M2_FAST(hypot, fast_hypot_ok(x, y))
COLD_SLOW M2_AS(slow_remainder, remainder)
static CDECL TT_NOSP double tt_m_remainder(double x, double y) { if (__builtin_expect(fast_fmod_ok(x, y), 1)) { X87LibmPrecision p; return p.out(x87_rem<true>(p.in(x), p.in(y))); } return slow_remainder(x, y); }
M2(nextafter)
SLOW M2_AS(slow_fdim, fdim)
static CDECL TT_NOSP double tt_m_fdim(double x, double y)
{
    if (__builtin_expect(bits_finite(x) && bits_finite(y), 1)) {
        if (x <= y) return 0.0;
        double d = x - y;
        if (__builtin_expect(bits_finite(d), 1)) return d;
    }
    return slow_fdim(x, y);
}
#ifdef __x86_64__
COLD_SLOW static CDECL double slow_ucrt_pow(double x, double y)
{
    int s = errno;
    double r = pow(x, y);
    if (r == 0.0 && x != 0.0 && isfinite(x) && isfinite(y)) return crt_math_error(4 /* _UNDERFLOW */, "pow", x, y, r, s, true);
    return math_check2("pow", x, y, r, s);
}
static CDECL double ucrt_m_pow(double x, double y) { return __builtin_expect(fast_pow_ok(x, y), 1) ? pow(x, y) : slow_ucrt_pow(x, y); }
/* fmod(1, 0): the sign of the NaN is clear here alone, not in msvcrt.dll and not on x86 (sweep458 crt.*.nan.fmod); an infinite x: no recording */
COLD_SLOW static CDECL double slow_ucrt_fmod(double x, double y)
{
    int s = errno;
    double r = fmod(x, y);
    return math_check2("fmod", x, y, isnan(r) && !isnan(x) && y == 0.0 ? NAN : r, s);
}
static CDECL TT_NOSP double ucrt_m_fmod(double x, double y) { return __builtin_expect(fast_fmod_ok(x, y), 1) ? x87_rem<false>(x, y) : slow_ucrt_fmod(x, y); }
#endif
M1F_FAST(sinf, bits_normal_or_zero(x)) M1F_FAST(cosf, bits_finite(x)) M1F_FAST(tanf, bits_normal_or_zero(x))
M1F_FAST(asinf, bits_abs_le(x, 1.0f) && bits_normal_or_zero(x)) M1F_FAST(acosf, bits_abs_le(x, 1.0f)) M1F_FAST(atanf, bits_normal_or_zero(x))
M1F_FAST(expf, bits_abs_le(x, 85.0f)) M1F_FAST(exp2f, bits_abs_le(x, 125.0f))
M1F_FAST(logf, bits_pos_finite(x)) M1F_FAST(log10f, bits_pos_finite(x)) M1F_FAST(log2f, bits_pos_finite(x))
M1F_FAST(sinhf, bits_abs_le(x, 85.0f) && bits_normal_or_zero(x)) M1F_FAST(coshf, bits_abs_le(x, 85.0f)) M1F_FAST(tanhf, bits_normal_or_zero(x)) M1F_FAST(cbrtf, bits_normal_or_zero(x))
M2F_FAST(powf, fast_pow_ok(x, y)) M2F_FAST(atan2f, fast_atan2_ok(x, y))
COLD_SLOW M2F_AS(slow_fmodf, fmodf)
static CDECL TT_NOSP float tt_m_fmodf(float x, float y) { if (__builtin_expect(fast_fmod_ok(x, y), 1)) { X87LibmPrecision p; return p.out(x87_rem<false>(p.in(x), p.in(y))); } return slow_fmodf(x, y); }
M2F_FAST(hypotf, fast_hypot_ok(x, y))
#ifdef __x86_64__   /* msvcrt.dll's: no flag at all; ceilf alone leaves a signalling NaN as it is */
#define MS1(n, T, AS, mode, nan) FAST1(n, T, AS, crt_sse41, __builtin_expect(bits_nan(x), 0) ? (nan) : sse_round<mode>(x))
MS1(floor, double, M1_AS, 9, quiet_nan(x)) MS1(floorf, float, M1F_AS, 9, quiet_nan(x)) MS1(ceil, double, M1_AS, 10, quiet_nan(x)) MS1(ceilf, float, M1F_AS, 10, x)
#else   /* "inexact" and the denormal flag */
FAST1(floor, double, M1_AS, crt_sse41 && x == x, sse_round<1>(x)) FAST1(floorf, float, M1F_AS, crt_sse41 && x == x, sse_round<1>(x))
FAST1(ceil, double, M1_AS, crt_sse41 && x == x, sse_round<2>(x)) FAST1(ceilf, float, M1F_AS, crt_sse41 && x == x, sse_round<2>(x))
#endif
#define UCRT1(n, T, expr) static CDECL TT_NOSP T ucrt_m_##n(T x) { return __builtin_expect(crt_sse41, 1) ? (expr) : slow_##n(x); }
UCRT1(floor, double, sse_round<9>(x)) UCRT1(floorf, float, sse_round<9>(x)) UCRT1(ceil, double, sse_round<10>(x)) UCRT1(ceilf, float, sse_round<10>(x))
FAST1(trunc, double, M1_AS, crt_sse41, sse_round<11>(x)) FAST1(truncf, float, M1F_AS, crt_sse41, sse_round<11>(x))
FAST1(nearbyint, double, M1_AS, crt_sse41, sse_nearbyint(x)) FAST1(nearbyintf, float, M1F_AS, crt_sse41, sse_nearbyint(x))
FAST1(rint, double, M1_AS, crt_sse41, sse_round<4>(x)) FAST1(rintf, float, M1F_AS, crt_sse41, sse_round<4>(x))
FAST1(round, double, M1_AS, crt_sse41, sse_half_away(x)) FAST1(roundf, float, M1F_AS, crt_sse41, sse_half_away(x))
#ifdef __x86_64__   /* a signalling NaN comes back quiet without "invalid", and a negative denormal sets nothing but that */
template <class T> static T slow_root(const char *name, T x)
{
    if (bits_nan(x)) return quiet_nan(x);
    if (!bits_of<T>(to_bits(x) << 1)) return x;                 /* -0 */
    double arg;
    if constexpr (sizeof(T) == 8) arg = x;
    else arg = to_bits(x) & 0x7F800000u ? (double)x : -(double)(int)(to_bits(x) & 0x7FFFFFu) * 0x1p-149;   /* to convert a denormal sets its flag */
    return (T)crt_math_error(1 /* _DOMAIN */, name, arg, 0.0, sse_sqrt(x), errno);
}
#define ROOT_AS(f, n) static CDECL decltype(n(0)) f(decltype(n(0)) x) { return slow_root(#n, x); }
FAST1(sqrt, double, ROOT_AS, to_bits(x) <= to_bits(__builtin_inf()), sse_sqrt(x)) FAST1(sqrtf, float, ROOT_AS, to_bits(x) <= to_bits(__builtin_inff()), sse_sqrt(x))
#else
FAST1(sqrt, double, M1_AS, __builtin_isgreaterequal(x, 0.0), sse_sqrt(x)) FAST1(sqrtf, float, M1F_AS, __builtin_isgreaterequal(x, 0.0f), sse_sqrt(x))
#endif
FAST1(fabs, double, M1_AS, !bits_nan(x), __builtin_fabs(x)) FAST1(fabsf, float, M1F_AS, !bits_nan(x), __builtin_fabsf(x))
static CDECL TT_NOSP double ucrt_m_fabs(double x) { TT_LEAF(); return __builtin_fabs(x); }
FAST2(copysign, double, M2_AS, x == x, __builtin_copysign(x, y)) FAST2(copysignf, float, M2F_AS, x == x, __builtin_copysignf(x, y))
/* two zeros of different sign: which one comes back is left to the host's */
#define PICKS(x, y) (__builtin_islessgreater(x, y) || (x == y && x != 0))
FAST2(fmin, double, M2_AS, PICKS(x, y), __builtin_isless(y, x) ? y : x) FAST2(fminf, float, M2F_AS, PICKS(x, y), __builtin_isless(y, x) ? y : x)
FAST2(fmax, double, M2_AS, PICKS(x, y), __builtin_isless(x, y) ? y : x) FAST2(fmaxf, float, M2F_AS, PICKS(x, y), __builtin_isless(x, y) ? y : x)
static double ldexp_slow_impl(double x, int e)
{
    int saved = errno;
    double r = ldexp(x, e);
    if (isfinite(x) && !isfinite(r)) return crt_math_error(3 /* _OVERFLOW */, "ldexp", x, (double)e, r, saved);
    if (x != 0.0 && isfinite(x) && r == 0.0) return crt_math_error(4 /* _UNDERFLOW */, "ldexp", x, (double)e, r, saved);
    return r;
}
COLD_SLOW static CDECL double slow_ucrt_ldexp(double x, int e) { return ldexp_slow_impl(x, e); }
static CDECL TT_NOSP double ucrt_ldexp(double x, int e) { double r; return crt_ldexp_fast(x, e, &r) ? r : slow_ucrt_ldexp(x, e); }
/* msvcrt.dll's ldexp (and _scalb): a NaN is a domain error (EDOM, _matherr); the UCRT's passes it quietly (Win11 26100) */
COLD_SLOW static CDECL double slow_tt_ldexp(double x, int e) { return isnan(x) ? crt_math_error(1 /* _DOMAIN */, "ldexp", x, (double)e, x, errno) : ldexp_slow_impl(x, e); }
static CDECL TT_NOSP double tt_ldexp(double x, int e) { double r; return crt_ldexp_fast(x, e, &r) ? r : slow_tt_ldexp(x, e); }
template <class T> static inline __attribute__((always_inline)) bool crt_frexp_fast(T x, int *e, T *out)
{
    unsigned ex = bits_exp(x);
    if (__builtin_expect((ex - 1u) < (exp_max<T> - 1u) && e != nullptr, 1)) {
        *e = (int)ex - (int)exp_bias<T> + 1;
        constexpr bits_of<T> exp_mask = (bits_of<T>)exp_max<T> << mant_bits<T>;
        constexpr bits_of<T> half_exp = (bits_of<T>)(exp_bias<T> - 1u) << mant_bits<T>;
        *out = __builtin_bit_cast(T, (bits_of<T>)((to_bits(x) & ~exp_mask) | half_exp));
        return true;
    }
    return false;
}
SLOW static CDECL double slow_ucrt_frexp(double x, int *e) { if (!isfinite(x)) { if (e) *e = -1; return x; } return frexp(x, e); }
static CDECL TT_NOSP double ucrt_frexp(double x, int *e) { double r; return crt_frexp_fast(x, e, &r) ? r : slow_ucrt_frexp(x, e); }
/* msvcrt.dll's frexp: -0 gives +0, an infinity the x86 default NaN (Win11 26100: frexp(-Inf) 0xFFF8..., exponent -1) */
SLOW static CDECL double slow_tt_frexp(double x, int *e) { return slow_ucrt_frexp(x == 0.0 ? 0.0 : isinf(x) ? -(double)NAN : x, e); }
static CDECL TT_NOSP double tt_frexp(double x, int *e) { double r; return crt_frexp_fast(x, e, &r) ? r : slow_tt_frexp(x, e); }
SLOW static CDECL double slow_modf(double x, double *i) { return modf(x, i); }
SLOW static CDECL float slow_modf(float x, float *i) { return modff(x, i); }
/* no float through double: with the denormal exception unmasked the conversion raises it */
static inline __attribute__((always_inline)) double sign_of(double size, double x) { return __builtin_copysign(size, x); }
static inline __attribute__((always_inline)) float sign_of(float size, float x) { return __builtin_copysignf(size, x); }
template <bool keep_sign, class T> static inline __attribute__((always_inline)) T crt_modf(T x, T *i)
{
    bits_of<T> size = to_bits(x) << 1;
    if (size < bits_of<T>(to_bits(T(1)) << 1)) { *i = sign_of(T(0), x); return x; }
    if (__builtin_expect(!crt_sse41 || size >= bits_of<T>(to_bits(T(__builtin_inf())) << 1), 0)) return slow_modf(x, i);
    T ip = sse_round<11>(x);
    *i = ip;
    return keep_sign ? sign_of(x - ip, x) : x - ip;
}
static CDECL TT_NOSP double ucrt_modf(double x, double *i) { return crt_modf<true>(x, i); }
/* x64 msvcrt.dll subtracts the integral part: a negative integral x has a +0 fraction (Win11 26100: modf(-1) +0; x86
 * and the UCRT keep the sign) */
static CDECL TT_NOSP double tt_modf(double x, double *i) { return crt_modf<!TT_64>(x, i); }
static CDECL TT_NOSP float tt_modff(float x, float *i) { return crt_modf<true>(x, i); }
COLD_SLOW static CDECL float slow_ldexpf(float x, int e)
{
    int saved = errno;
    float r = ldexpf(x, e);
    if (isfinite(x) && !isfinite(r)) return (float)crt_math_error(3 /* _OVERFLOW */, "ldexpf", (double)x, (double)e, (double)r, saved);
    if (x != 0.0f && isfinite(x) && r == 0.0f) return (float)crt_math_error(4 /* _UNDERFLOW */, "ldexpf", (double)x, (double)e, (double)r, saved);
    return r;
}
static CDECL TT_NOSP float tt_ldexpf(float x, int e) { float r; return crt_ldexp_fast(x, e, &r) ? r : slow_ldexpf(x, e); }
SLOW static CDECL float slow_frexpf(float x, int *e) { if (!isfinite(x)) { if (e) *e = -1; return x; } return frexpf(x, e); }
static CDECL TT_NOSP float tt_frexpf(float x, int *e) { float r; return crt_frexp_fast(x, e, &r) ? r : slow_frexpf(x, e); }
static CDECL TT_NOSP double tt__scalb(double x, LONG e) { double r; return crt_ldexp_fast(x, (int)e, &r) ? r : slow_tt_ldexp(x, (int)e); }
static int crt_sse2_enabled = 1;
static CDECL int tt__set_SSE2_enable(int flag)
{
    TT_LEAF();
    int v = flag ? 1 : 0;
    __atomic_store_n(&crt_sse2_enabled, v, __ATOMIC_RELEASE);
    return v;
}
#ifdef __x86_64__
static CDECL TT_NOSP float tt__scalbf(float x, LONG e) { float r; return crt_ldexp_fast(x, (int)e, &r) ? r : slow_ldexpf(x, (int)e); }
static CDECL int tt__fpclassf(float x)
{
    TT_LEAF();
    uint32_t u;
    memcpy(&u, &x, sizeof u);
    int e = (int)((u >> 23) & 0xff);
    int s = (int)(u >> 31);
    if (e == 0) {
        if (u & 0x7fffffu) return s ? 0x10 /* _FPCLASS_ND */ : 0x80 /* _FPCLASS_PD */;
        return s ? 0x20 /* _FPCLASS_NZ */ : 0x40 /* _FPCLASS_PZ */;
    }
    if (e == 0xff) {
        if (u & 0x7fffffu) return (u & 0x400000u) ? 2 /* _FPCLASS_QNAN */ : 1 /* _FPCLASS_SNAN */;
        return s ? 4 /* _FPCLASS_NINF */ : 0x200 /* _FPCLASS_PINF */;
    }
    return s ? 8 /* _FPCLASS_NN */ : 0x100 /* _FPCLASS_PN */;
}
static int crt_fma3_enabled;
static bool crt_fma3_supported(void) { return __builtin_cpu_supports("fma") != 0; }
static CDECL int tt__get_FMA3_enable(void) { TT_LEAF(); return __atomic_load_n(&crt_fma3_enabled, __ATOMIC_ACQUIRE); }
static CDECL int tt__set_FMA3_enable(int flag)
{
    TT_LEAF();
    int v = (flag && crt_fma3_supported()) ? 1 : 0;
    __atomic_store_n(&crt_fma3_enabled, v, __ATOMIC_RELEASE);
    return v;
}
#endif
static CDECL double tt_fma(double a, double b, double c) { X87LibmPrecision p; return p.out(fma(p.in(a), p.in(b), p.in(c))); }
static CDECL float tt_fmaf(float a, float b, float c) { X87LibmPrecision p; return p.out(fmaf(p.in(a), p.in(b), p.in(c))); }
/* the UCRT's lrint/lround family: NaN, an infinity or a value outside the type gives 0 (Win11 26100, x86 and x64:
 * lrint(DBL_MAX), lrint(-Inf), lrint(NaN) 0; the host's give the type's minimum, or its low bits for a long on x64) */
static LONG crt_long_or_0(double r) { return r >= -2147483648.0 && r <= 2147483647.0 ? (LONG)r : 0; }
static long long crt_llong_or_0(double r) { return r >= -9223372036854775808.0 && r < 9223372036854775808.0 ? (long long)r : 0; }
SLOW static CDECL LONG slow_lround(double x) { return crt_long_or_0(round(x)); }
static CDECL TT_NOSP LONG tt_lround(double x) { return __builtin_expect(crt_sse41, 1) ? crt_long_or_0(sse_half_away(x)) : slow_lround(x); }
template <class T> static T crt_rint(T x) { return crt_sse41 ? sse_round<4>(x) : (T)rint(x); }
static CDECL LONG tt_lrint(double x) { TT_LEAF(); return crt_long_or_0(crt_rint(x)); }
SLOW static CDECL long long slow_llround(double x) { return crt_llong_or_0(round(x)); }
static CDECL TT_NOSP long long tt_llround(double x) { return __builtin_expect(crt_sse41, 1) ? crt_llong_or_0(sse_half_away(x)) : slow_llround(x); }
static CDECL long long tt_llrint(double x) { TT_LEAF(); return crt_llong_or_0(crt_rint(x)); }
SLOW static CDECL LONG slow_lroundf(float x) { return crt_long_or_0(roundf(x)); }
static CDECL TT_NOSP LONG tt_lroundf(float x) { return __builtin_expect(crt_sse41, 1) ? crt_long_or_0(sse_half_away(x)) : slow_lroundf(x); }
static CDECL LONG tt_lrintf(float x) { TT_LEAF(); return crt_long_or_0(crt_rint(x)); }
SLOW static CDECL long long slow_llroundf(float x) { return crt_llong_or_0(roundf(x)); }
static CDECL TT_NOSP long long tt_llroundf(float x) { return __builtin_expect(crt_sse41, 1) ? crt_llong_or_0(sse_half_away(x)) : slow_llroundf(x); }
static CDECL long long tt_llrintf(float x) { TT_LEAF(); return crt_llong_or_0(crt_rint(x)); }
static CDECL double tt__copysign(double x, double y) { TT_LEAF(); return copysign(x, y); }
static CDECL double tt__chgsign(double x) { TT_LEAF(); return -x; }
static CDECL double tt__hypot(double x, double y) { X87LibmPrecision p; return p.out(hypot(p.in(x), p.in(y))); }
static CDECL float tt__hypotf(float x, float y) { X87LibmPrecision p; return p.out(hypotf(p.in(x), p.in(y))); }
/* _logb: a NaN is a domain error (EDOM, _matherr), an infinity comes back unchanged (Win11 26100: _logb(-Inf) -Inf) */
SLOW static CDECL double slow__logb(double x)
{
    int s = errno;
    if (isnan(x)) return crt_math_error(1 /* _DOMAIN */, "_logb", x, 0.0, x, s);
    return isinf(x) ? x : math_check1("_logb", x, logb(x), s);
}
static CDECL TT_NOSP double tt__logb(double x)
{
    unsigned e = bits_exp(x);
    if (__builtin_expect((e - 1u) < (exp_max<double> - 1u), 1)) return (double)((int)e - (int)exp_bias<double>);
    return slow__logb(x);
}
static CDECL double tt__nextafter(double x, double y) { return nextafter(x, y); }
static CDECL int tt__fdclass(float x);
static CDECL int tt__dclass(double x) { TT_LEAF(); return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }
static CDECL int tt__fdclass(float x) { TT_LEAF(); return fpclassify(x) == FP_NAN ? 2 : fpclassify(x) == FP_INFINITE ? 1 : fpclassify(x) == FP_ZERO ? 0 : fpclassify(x) == FP_SUBNORMAL ? -2 : -1; }   /* in float: 1e-40f is subnormal */
static CDECL int tt__dsign(double x) { TT_LEAF(); return signbit(x) ? 0x8000 : 0; }
static CDECL int tt__fdsign(float x) { TT_LEAF(); return signbit(x) ? 0x8000 : 0; }
/* MSVC's long double is double: the _ld* forms take and point to doubles. _dtest classifies through
 * a pointer, _dpcomp compares: _FP_LT 1, _FP_EQ 2, _FP_GT 4, 0 when unordered (NaN) */
static CDECL int tt__dtest(const double *x) { TT_LEAF(); return tt__dclass(*x); }
static CDECL int tt__fdtest(const float *x) { TT_LEAF(); return tt__fdclass(*x); }
static CDECL int tt__dpcomp(double x, double y) { TT_LEAF(); return x < y ? 1 : x == y ? 2 : x > y ? 4 : 0; }
static CDECL int tt__fdpcomp(float x, float y) { TT_LEAF(); return tt__dpcomp(x, y); }
static double crt_huge = HUGE_VAL;

/* ---- smaller msvcrt.dll exports Wine has and Titania lacked; the _l forms read the given locale's class table
 * (masks: msvcrt_str.cpp) ---- */
template <bool U> static CDECL __attribute__((noinline, cold)) int crt_ctype_l_slow_ms(int c, void *l, int m)
{
    const unsigned short *tab = l ? crt_pctype_of(l, U) : crt_pctype_cur<U>();
    return crt_ctype(tab, c, m);
}
template <bool U> static inline __attribute__((always_inline)) int crt_ctype_l(int c, void *l, int m)
{
    const unsigned short *tab = __atomic_load_n(&crt_pctype_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(l != nullptr || !tab, 0)) return crt_ctype_l_slow_ms<U>(c, l, m);
    return crt_ctype(tab, c, m);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) int isalnum_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 0x107); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isalpha_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 0x103); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int iscntrl_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 0x20); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isdigit_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 4); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isgraph_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 0x117); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int islower_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 2); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isprint_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 0x157); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isspace_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 8); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isupper_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 1); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int isxdigit_l_(int c, void *l) { return crt_ctype_l<U>(c, l, 0x80); }
static CDECL int tt__iswalnum_l(WCHAR c, void *) { return tt_iswalnum(c); }
static CDECL int tt__iswgraph_l(WCHAR c, void *) { return tt_iswgraph(c); }
static CDECL int tt__iswctype_l(WCHAR c, WORD m, void *) { return tt_iswctype(c, m); }
template <bool U> static CDECL __attribute__((noinline, cold)) int crt_iscsym_slow_ms(int c, int m)
{
    return c == '_' || crt_ctype(crt_pctype_cur<U>(), c, m);
}
template <bool U> static inline __attribute__((always_inline)) int crt_iscsym(int c, int m)
{
    const unsigned short *tab = __atomic_load_n(&crt_pctype_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(!tab, 0)) return crt_iscsym_slow_ms<U>(c, m);
    return c == '_' || crt_ctype(tab, c, m);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) int iscsym_(int c) { return crt_iscsym<U>(c, 0x107); }
template <bool U> static CDECL __attribute__((no_stack_protector)) int iscsymf_(int c) { return crt_iscsym<U>(c, 0x103); }
static CDECL int tt___toascii(int c) { TT_LEAF(); return c & 0x7f; }
static CDECL int tt__wcsicmp_l(const WCHAR *a, const WCHAR *b, void *) { return tt__wcsicmp(a, b); }
static CDECL int tt__wcsnicmp_l(const WCHAR *a, const WCHAR *b, size_t n, void *) { return tt__wcsnicmp(a, b, n); }
/* _memccpy: copies up to n bytes, stopping after the first c; the byte after it in dst, or NULL */
static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) void *tt__memccpy(void *d, const void *s, int c, size_t n)
{
    TT_LEAF();
    unsigned char *dp = (unsigned char *)d;
    const unsigned char *sp = (const unsigned char *)s;
    unsigned char target = (unsigned char)c;
    for (size_t i = 0; i < n; i++) {
        unsigned char b = sp[i];
        dp[i] = b;
        if (b == target) return dp + i + 1;
    }
    return NULL;
}
/* _strset/_strnset and the wide forms: the first n (all) characters become c */
static CDECL char *tt__strset(char *s, int c) { TT_LEAF(); for (char *p = s; *p; p++) *p = (char)c; return s; }
static CDECL char *tt__strnset(char *s, int c, size_t n) { TT_LEAF(); for (char *p = s; n && *p; p++, n--) *p = (char)c; return s; }
static CDECL WCHAR *tt__wcsset(WCHAR *s, WCHAR c) { TT_LEAF(); for (WCHAR *p = s; *p; p++) *p = c; return s; }
static CDECL WCHAR *tt__wcsnset(WCHAR *s, WCHAR c, size_t n) { TT_LEAF(); for (WCHAR *p = s; n && *p; p++, n--) *p = c; return s; }
/* the _s forms: the string must end within size (else it is emptied: invalid parameter, EINVAL) */
template <crt_dll D, class C> static int strnset_s(C *s, size_t size, C c, size_t n)
{
    if (!s && !size && !n) return 0;
    if (!s || !size) return n && (s || size) ? crt_refuse<D>() : crt_refuse<CRT_SHARED>();   /* (NULL, 0, n) and a count of 0: no recording */
    /* Windows fills while it looks for the terminator, so an unterminated buffer is left filled behind the emptied s[0] */
    auto get = [s](size_t k) { C v; memcpy(&v, s + k, sizeof v); return v; };   /* a caller's wide string may be unaligned */
    size_t i = 0;
    for (; i < size - 1 && i < n; i++) { if (!get(i)) return 0; memcpy(s + i, &c, sizeof c); }
    for (; i < size; i++) if (!get(i)) return 0;
    memset(s, 0, sizeof(C)); return crt_refuse<D>(EINVAL);
}
template <crt_dll D> static CDECL int tt__strnset_s(char *s, size_t size, int c, size_t n) { return strnset_s<D, char>(s, size, (char)c, n); }
template <crt_dll D> static CDECL int tt__wcsnset_s(WCHAR *s, size_t size, WCHAR c, size_t n) { return strnset_s<D, WCHAR>(s, size, c, n); }
template <crt_dll D> static CDECL int tt__wcsset_s(WCHAR *s, size_t size, WCHAR c) { return strnset_s<D, WCHAR>(s, size, c, (size_t)-1); }
static CDECL ULONG tt__lrotl(ULONG v, int s) { TT_LEAF(); s &= 31; return (v << s) | (v >> ((32 - s) & 31)); }
static CDECL ULONG tt__lrotr(ULONG v, int s) { TT_LEAF(); s &= 31; return (v >> s) | (v << ((32 - s) & 31)); }
static CDECL uint64_t tt__rotr64(uint64_t v, int s) { TT_LEAF(); s &= 63; return (v >> s) | (v << ((64 - s) & 63)); }
struct crt_complex { double x, y; };
static CDECL double tt__cabs(crt_complex z) { X87LibmPrecision p; z = p.in(z); return p.out(hypot(z.x, z.y)); }
/* Bessel functions: the C library's, EDOM for the second kind at x < 0 (and NaN) */
static CDECL double tt__j0(double x) { X87LibmPrecision p; return p.out(j0(p.in(x))); }
static CDECL double tt__j1(double x) { X87LibmPrecision p; return p.out(j1(p.in(x))); }
static CDECL double tt__jn(int n, double x) { X87LibmPrecision p; return p.out(jn(p.in(n), p.in(x))); }
static double bessel2(double x, double r) { if (!(x >= 0)) { errno = EDOM; return NAN; } return r; }
static CDECL double tt__y0(double x) { X87LibmPrecision p; const double r = bessel2(x, p.out(y0(p.in(x)))); return x < 0 ? -r : r; }   /* (sweep458 crt.*.nan._y0; _y1, _yn: no recording) */
static CDECL double tt__y1(double x) { X87LibmPrecision p; return bessel2(x, p.out(y1(p.in(x)))); }
static CDECL double tt__yn(int n, double x) { X87LibmPrecision p; return bessel2(x, p.out(yn(p.in(n), p.in(x)))); }
/* the _s searches: the comparison gets the context first; NULL arguments are invalid parameters */
typedef int (CDECL *cmp_ctx_fn)(void *, const void *, const void *);
TT_SEH_PASS_API(void *, tt_bsearch_s, (const void *k, const void *b, size_t n, size_t sz, cmp_ctx_fn f, void *ctx))
{
    if (!f || !sz || (n && (!k || !b))) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    /* the UCRT's halves: which of several equal elements is found, and the comparisons made, are what programs see */
    for (const char *lo = (const char *)b; n; ) {
        size_t half = n / 2;
        if (!half) return f(ctx, k, lo) ? NULL : (void *)lo;
        size_t before = n & 1 ? half : half - 1;
        const char *mid = lo + before * sz;
        int c = f(ctx, k, mid);
        if (!c) return (void *)mid;
        if (c < 0) n = before; else { lo = mid + sz; n = half; }
    }
    return NULL;
}
TT_SEH_PASS_API(void *, tt__lfind_s, (const void *k, const void *b, unsigned *num, size_t sz, cmp_ctx_fn f, void *ctx))
{
    if (!k || !num || !f || !sz || (*num && !b)) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
    for (unsigned i = 0; i < *num; i++) { const char *e = (const char *)b + (size_t)i * sz; if (!f(ctx, k, e)) return (void *)e; }
    return NULL;
}

/* misc */
static CDECL unsigned tt__rotl(unsigned v, int s) { TT_LEAF(); s &= 31; return (v << s) | (v >> ((32 - s) & 31)); }
static CDECL unsigned tt__rotr(unsigned v, int s) { TT_LEAF(); s &= 31; return (v >> s) | (v << ((32 - s) & 31)); }
static CDECL uint64_t tt__rotl64(uint64_t v, int s) { TT_LEAF(); s &= 63; return (v << s) | (v >> ((64 - s) & 63)); }
static CDECL unsigned short tt__byteswap_ushort(unsigned short v) { TT_LEAF(); return __builtin_bswap16(v); }
static CDECL ULONG tt__byteswap_ulong(ULONG v) { TT_LEAF(); return __builtin_bswap32(v); }
static CDECL uint64_t tt__byteswap_uint64(uint64_t v) { TT_LEAF(); return __builtin_bswap64(v); }
static CDECL __attribute__((no_stack_protector)) int tt__getpid(void) { return (int)tt_win_id(tt_self_pid()); }   /* the Windows PID (GetCurrentProcessId), not the host's */
CDECL unsigned tt_crt::tt__getdrive(void)
{
    char *w = tt_cwd_get();
    unsigned d = 3;
    if (w) {
        if (((w[0] >= 'A' && w[0] <= 'Z') || (w[0] >= 'a' && w[0] <= 'z')) && w[1] == ':')
            d = (unsigned)((w[0] | 0x20) - 'a' + 1);
        free(w);
    }
    return d;
}
static CDECL uintptr_t tt___threadhandle(void) { return (uintptr_t)((HANDLE (WINAPI *)(void))TT_CACHED_FN("kernel32", "GetCurrentThread"))(); }
static CDECL ULONG tt___threadid(void) { return ((DWORD (WINAPI *)(void))TT_CACHED_FN("kernel32", "GetCurrentThreadId"))(); }
static CDECL ULONG tt__getdrives(void) { return ((DWORD (WINAPI *)(void))TT_CACHED_FN("kernel32", "GetLogicalDrives"))(); }
static CDECL void tt__sleep(ULONG ms) { tt___crtSleep(ms); }
template <crt_dll D> static CDECL WCHAR *tt__wfullpath(WCHAR *buf, const WCHAR *path, size_t n);
/* bug: a buffer too small for the full path was filled anyway and returned (GetFullPathNameA's
 * "size needed" read as success); now NULL with ERANGE, as _wfullpath */
template <crt_dll D> static CDECL char *tt__fullpath(char *b, const char *p, size_t n)
{
    constexpr bool ucrt = D != CRT_MSVCRT;
    WCHAR *wp = p ? crt_path_to_w(p, ucrt) : NULL;
    if (p && !wp) { errno = ENOMEM; return NULL; }
    WCHAR *w = tt__wfullpath<D>(NULL, wp, 0);
    free(wp);
    if (!w) return NULL;
    int need = crt_w_to_path(w, NULL, 0, ucrt);
    if (need <= 0) { tt_heap_free(w); errno = ENOMEM; return NULL; }
    if (!b) {
        b = (char *)tt_heap_alloc((size_t)need, false);
        if (!b) { tt_heap_free(w); errno = ENOMEM; return NULL; }
        n = (size_t)need;
    } else if (n < (size_t)need) {
        tt_heap_free(w);
        errno = n || D != CRT_MSVCRT ? ERANGE : EINVAL;
        return NULL;
    }
    crt_w_to_path(w, b, need, ucrt);
    tt_heap_free(w);
    return b;
}

/* C++ operator new/delete (mingw libstdc++ is static; MSVC programs use msvcp/vcruntime) */
static CDECL __attribute__((no_stack_protector)) void *tt__Znwm(size_t n) { return tt_heap_alloc_ms(n ? n : 1, false); }
static CDECL __attribute__((no_stack_protector)) void tt__ZdlPv(void *p) { tt_heap_free_ms(p); }

/* data exports */
#ifdef __x86_64__
static int crt_argc_data;
static CDECL int *tt___p__dummy(void) { TT_LEAF(); return &crt_argc_data; }
#else
static CDECL int *tt___p__dummy(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->dummy_data : NULL; }
#endif

TT_EXPORTS("msvcrt", crt, TT_X(_set_new_handler), TT_X(_query_new_handler),
#ifdef __x86_64__
    { "?_query_new_handler@@YAP6AH_K@ZXZ", (void *)tt__query_new_handler },
    { "?_set_new_handler@@YAP6AH_K@ZP6AH0@Z@Z", (void *)tt__set_new_handler },
#else
    { "?_query_new_handler@@YAP6AHI@ZXZ", (void *)tt__query_new_handler },
    { "?_set_new_handler@@YAP6AHI@ZP6AHI@Z@Z", (void *)tt__set_new_handler },
#endif
    { "?_set_new_mode@@YAHH@Z", (void *)tt__set_new_mode }, { "?_query_new_mode@@YAHXZ", (void *)tt__query_new_mode }, TT_X(set_terminate),
    TT_X(_get_terminate), { "?set_terminate@@YAP6AXXZP6AXXZ@Z", (void *)tt_set_terminate }, { "?terminate@@YAXXZ", (void *)tt_terminate },
    { "_purecall", (void *)tt__purecall }, TT_X(_set_purecall_handler), TT_X(_get_purecall_handler),
#ifdef __x86_64__
    { "??2@YAPEAX_K@Z", (void *)tt_operator_new }, { "??_U@YAPEAX_K@Z", (void *)tt_operator_new },
    { "??3@YAXPEAX@Z", (void *)tt_operator_delete }, { "??_V@YAXPEAX@Z", (void *)tt_operator_delete },
    { "?_type_info_dtor_internal_method@type_info@@QEAAXXZ", (void *)tt_type_info_dtor_internal },
#else
    { "??2@YAPAXI@Z", (void *)tt_operator_new }, { "??_U@YAPAXI@Z", (void *)tt_operator_new },
    { "??3@YAXPAX@Z", (void *)tt_operator_delete }, { "??_V@YAXPAX@Z", (void *)tt_operator_delete },
    { "?_type_info_dtor_internal_method@type_info@@QAEXXZ", (void *)tt_type_info_dtor_internal },
#endif
    { "_malloc_crt", (void *)tt_malloc }, TT_X(_calloc_crt),
    TT_X(_encoded_null), TT_X(__clean_type_info_names_internal),
    TT_X(__CppXcptFilter), TT_X(__crtUnhandledException), TT_X(__crtTerminateProcess), TT_X(__crtSetUnhandledExceptionFilter),
    TT_X(__crtGetShowWindowMode), TT_X(__crtSleep), TT_X(__crtFlsAlloc), TT_X(__crtFlsFree), TT_X(__crtFlsGetValue), TT_X(__crtFlsSetValue),
    TT_X(__crtInitializeCriticalSectionEx), TT_X(__crtGetFileInformationByHandleEx), TT_X(__crtSetFileInformationByHandle),
    TT_X(__crtCreateSymbolicLinkW), TT_X(__crtGetLocaleInfoEx), TT_X(__crtIsPackagedApp), { "_realloc_crt", (void *)tt_realloc },
    TT_X(__crtCaptureCurrentContext), { "__crtCapturePreviousContext", (void *)tt___crtCaptureCurrentContext }, TT_X(__crt_debugger_hook),
    TT_X(__strncnt), TT_MSVCRT(wmemmove_s), TT_MSVCRT(_wgetdcwd), TT_MSVCRT(wcstombs_s), { "_wcstombs_s_l", (void *)wcstombs_s_l_<false> },
#ifdef __x86_64__
    { "__mb_cur_max", (void *)&mb_cur_max_var },
#endif
    TT_X(_errno), TT_MSVCRT(_get_errno), TT_X(_set_errno), TT_X(__doserrno),
    TT_MSVCRT(_get_doserrno), TT_X(_set_doserrno), TT_X(_lock), TT_X(_unlock),
    TT_X(__getmainargs), TT_X(__wgetmainargs), TT_X(__set_app_type), TT_X(_set_app_type), TT_X(__get_app_type), TT_X(__setusermatherr), TT_X(_setusermatherr),
    TT_X(_initterm), TT_X(_initterm_e), TT_X(_amsg_exit),
#ifdef __x86_64__
    { "_aexit_rtn", (void *)&crt_aexit_rtn },
#endif
    TT_X(__p__environ), TT_X(__p__wenviron), TT_X(__p___argc), TT_X(__p___argv),
    TT_X(__p___wargv), TT_X(__p__acmdln), TT_X(__p__wcmdln), TT_X(__p__pgmptr), TT_X(__p__wpgmptr), TT_X(_get_pgmptr), TT_X(_get_wpgmptr),
    TT_X(__p__winver), TT_X(__p__winmajor), TT_X(__p__winminor), TT_X(__p__osver), TT_X(_get_winver), TT_X(_get_winmajor), TT_X(_get_winminor),
    TT_X(_get_osver), TT_X(_get_osplatform), TT_X(__p___initenv), TT_X(__p___winitenv), TT_X(__p___mb_cur_max), TT_X(_get_environ),
    TT_X(_get_wenviron),
#ifdef __x86_64__
    { "_pwctype", (void *)&pwctype_ptr }, { "_winver", (void *)&crt_winver }, { "_winmajor", (void *)&crt_winmajor },
    { "_winminor", (void *)&crt_winminor }, { "_osver", (void *)&crt_osver }, { "_osplatform", (void *)&crt_osplatform },
    { "_pgmptr", (void *)&crt_pgmptr }, { "_wpgmptr", (void *)&crt_wpgmptr },
#endif
    TT_X(_configure_narrow_argv), TT_X(_configure_wide_argv),
    TT_X(_initialize_narrow_environment), TT_X(_initialize_wide_environment), TT_X(_get_initial_narrow_environment),
    TT_X(_get_initial_wide_environment), TT_X(_set_new_mode), TT_MSVCRT(_set_error_mode), TT_X(_seterrormode), TT_X(_beep),
    TT_X(_assert), TT_X(_wassert),
    TT_X(_invalid_parameter), TT_X(_invalid_parameter_noinfo),
    TT_X(_invalid_parameter_noinfo_noreturn), TT_X(_invoke_watson), TT_X(_crt_debugger_hook), TT_X(_fpclass),
#ifdef __x86_64__
    TT_X(_fpclassf), TT_X(_scalbf), TT_X(_get_FMA3_enable), TT_X(_set_FMA3_enable),
#endif
    TT_X(_scalb), TT_X(_set_SSE2_enable), TT_X(_isnan), TT_X(_finite), TT_X(_onexit), TT_X(atexit), TT_X(_crt_atexit),
    TT_X(_crt_at_quick_exit), TT_X(_cexit), TT_X(_c_exit), TT_X(exit), TT_X(_exit), { "_Exit", (void *)tt__exit }, TT_X(quick_exit), TT_X(abort), TT_X(terminate),
    TT_X(_initialize_onexit_table), TT_X(_register_onexit_function), TT_X(_execute_onexit_table), TT_X(_register_thread_local_exe_atexit_callback),
    TT_X(_seh_filter_exe), TT_X(_seh_filter_dll), TT_MSVCRT(signal), TT_X(raise), TT_X(__pxcptinfoptrs), TT_X(__fpecode),
#ifdef __x86_64__
    TT_X(__intrinsic_abnormal_termination),
#endif
    TT_X(malloc), TT_X(calloc), TT_X(realloc),
    { "free", (void *)tt_heap_free_cdecl }, TT_MSVCRT(_msize), TT_X(_recalloc), TT_MSVCRT(_expand),
    TT_X(_malloc_base), { "_free_base", (void *)tt_heap_free_cdecl }, TT_X(_calloc_base), TT_X(_realloc_base), TT_X(_callnewh), TT_X(_query_new_mode),
    TT_X(_heapchk), TT_X(_resetstkoflw), TT_X(memcpy), TT_X(memmove), TT_X(memset), TT_X(memcmp), TT_X(memchr), { "_memicmp", (void *)memicmp_<false> },
#ifdef __x86_64__
    { "_pctype", (void *)&ctype_ptr },
#endif
    TT_X(asctime), TT_MSVCRT(asctime_s), TT_X(_wasctime), TT_MSVCRT(_wasctime_s), TT_MSVCRT(_ctime64), TT_MSVCRT(_ctime32),
    { "ctime", TT_64 ? (void *)tt__ctime64<CRT_MSVCRT> : (void *)tt__ctime32<CRT_MSVCRT> }, TT_MSVCRT(_wctime64), TT_MSVCRT(_wctime32),
    { "_wctime", TT_64 ? (void *)tt__wctime64<CRT_MSVCRT> : (void *)tt__wctime32<CRT_MSVCRT> }, TT_MSVCRT(_ctime64_s), TT_MSVCRT(_ctime32_s), TT_MSVCRT(_wctime64_s), TT_X(_wctime32_s),
    { "ctime_s", TT_64 ? (void *)tt__ctime64_s<CRT_SHARED> : (void *)tt__ctime32_s<CRT_SHARED> }, TT_X(_timespec64_get),
    { "sin", (void *)tt_m_sin }, { "cos", (void *)tt_m_cos }, { "tan", (void *)tt_m_tan }, { "asin", (void *)tt_m_asin },
    { "acos", (void *)tt_m_acos }, { "atan", (void *)tt_m_atan }, { "sinh", (void *)tt_m_sinh }, { "cosh", (void *)tt_m_cosh },
    { "tanh", (void *)tt_m_tanh }, { "exp", (void *)tt_m_exp }, { "log", (void *)tt_m_log }, { "log10", (void *)tt_m_log10 },
    { "sqrt", (void *)tt_m_sqrt }, { "floor", (void *)tt_m_floor }, { "ceil", (void *)tt_m_ceil }, { "fabs", (void *)tt_m_fabs },
    { "pow", (void *)tt_m_pow }, { "atan2", (void *)tt_m_atan2 }, { "fmod", (void *)tt_m_fmod },
    { "sinf", (void *)tt_m_sinf }, { "cosf", (void *)tt_m_cosf }, { "tanf", (void *)tt_m_tanf }, { "asinf", (void *)tt_m_asinf },
    { "acosf", (void *)tt_m_acosf }, { "atanf", (void *)tt_m_atanf }, { "expf", (void *)tt_m_expf }, { "logf", (void *)tt_m_logf },
    { "log10f", (void *)tt_m_log10f }, { "sqrtf", (void *)tt_m_sqrtf }, { "floorf", (void *)tt_m_floorf }, { "ceilf", (void *)tt_m_ceilf },
    { "fabsf", (void *)tt_m_fabsf }, { "sinhf", (void *)tt_m_sinhf }, { "coshf", (void *)tt_m_coshf }, { "tanhf", (void *)tt_m_tanhf },
    { "powf", (void *)tt_m_powf }, { "atan2f", (void *)tt_m_atan2f }, { "fmodf", (void *)tt_m_fmodf },
    TT_X(ldexp), TT_X(frexp), TT_X(modf), TT_X(modff), TT_X(ldexpf), TT_X(frexpf),
    TT_X(_copysign), TT_X(_chgsign), TT_X(_hypot), TT_X(_hypotf), TT_X(_logb), TT_X(_nextafter),
#ifdef __x86_64__
    { "_HUGE", (void *)&crt_huge },
#endif
    TT_X(_rotl), TT_X(_rotr), TT_X(_rotl64), TT_X(_rotr64), TT_X(_lrotl),
    TT_X(_lrotr), { "_isalnum_l", (void *)isalnum_l_<false> }, { "_isalpha_l", (void *)isalpha_l_<false> }, { "_iscntrl_l", (void *)iscntrl_l_<false> },
    { "_isdigit_l", (void *)isdigit_l_<false> }, { "_isgraph_l", (void *)isgraph_l_<false> }, { "_islower_l", (void *)islower_l_<false> }, { "_isprint_l", (void *)isprint_l_<false> },
    { "_isspace_l", (void *)isspace_l_<false> }, { "_isupper_l", (void *)isupper_l_<false> }, { "_isxdigit_l", (void *)isxdigit_l_<false> },
    TT_X(_iswalnum_l), TT_X(_iswgraph_l), TT_X(_iswctype_l), { "__iscsym", (void *)iscsym_<false> }, { "__iscsymf", (void *)iscsymf_<false> },
    TT_X(__toascii), { "_memicmp_l", (void *)memicmp_l_<false> }, TT_X(_wcsicmp_l), TT_X(_wcsnicmp_l), TT_X(_memccpy), TT_X(_strset), TT_X(_strnset), TT_X(_wcsset),
    TT_X(_wcsnset), TT_MSVCRT(_strnset_s), TT_MSVCRT(_wcsnset_s), TT_MSVCRT(_wcsset_s), TT_X(_cabs), TT_X(_j0), TT_X(_j1), TT_X(_jn), TT_X(_y0), TT_X(_y1),
    TT_X(_yn), TT_X(bsearch_s), TT_X(_lfind_s), TT_X(_byteswap_ushort), TT_X(_byteswap_ulong), TT_X(_byteswap_uint64), TT_X(_getpid), TT_X(_getdrive),
    TT_X(_getdrives), TT_X(__threadhandle), TT_X(__threadid),
    TT_X(_sleep), TT_MSVCRT(_fullpath), TT_X(_Znwm), TT_X(_ZdlPv),
#ifdef __x86_64__
    { "__initenv", (void *)&crt_initenv },
    { "__winitenv", (void *)&crt_winitenv }, { "_environ", (void *)&crt_environ }, { "_wenviron", (void *)&crt_wenviron },
    { "__argc", (void *)&crt_argc }, { "__argv", (void *)&crt_argv }, { "__wargv", (void *)&crt_wargv }, { "_acmdln", (void *)&crt_acmdln },
    { "_wcmdln", (void *)&crt_wcmdln },
#endif
    { "_dummy_p", (void *)tt___p__dummy })
/* C99 <math.h> and the _d* classification functions are the UCRT's: msvcrt.dll exports none of them (Win11 26100:
 * GetProcAddress(msvcrt, "nearbyint"/"rint"/"lrint"/"fma"/"remquo") is NULL; Wine's msvcrt.spec) */
TT_EXPORTS("ucrtbase", ucrt_math,
    { "exp2", (void *)tt_m_exp2 }, { "expm1", (void *)tt_m_expm1 }, { "log2", (void *)tt_m_log2 }, { "log1p", (void *)tt_m_log1p },
    { "cbrt", (void *)tt_m_cbrt }, { "round", (void *)tt_m_round }, { "trunc", (void *)tt_m_trunc }, { "rint", (void *)tt_m_rint },
    { "nearbyint", (void *)tt_m_nearbyint }, { "nearbyintf", (void *)tt_m_nearbyintf }, { "nearbyintl", (void *)tt_m_nearbyint }, { "erf", (void *)tt_m_erf }, { "erfc", (void *)tt_m_erfc }, { "tgamma", (void *)tt_m_tgamma },
    { "lgamma", (void *)tt_m_lgamma }, { "logb", (void *)tt_m_logb }, { "hypot", (void *)tt_m_hypot }, { "fmin", (void *)tt_m_fmin },
    { "fmax", (void *)tt_m_fmax }, { "copysign", (void *)tt_m_copysign }, { "remainder", (void *)tt_m_remainder },
    { "nextafter", (void *)tt_m_nextafter }, { "fdim", (void *)tt_m_fdim }, { "asinh", (void *)tt_m_asinh }, { "acosh", (void *)tt_m_acosh },
    { "atanh", (void *)tt_m_atanh }, { "exp2f", (void *)tt_m_exp2f }, { "log2f", (void *)tt_m_log2f }, { "roundf", (void *)tt_m_roundf },
    { "truncf", (void *)tt_m_truncf }, { "cbrtf", (void *)tt_m_cbrtf }, { "rintf", (void *)tt_m_rintf }, { "hypotf", (void *)tt_m_hypotf },
    { "fminf", (void *)tt_m_fminf }, { "fmaxf", (void *)tt_m_fmaxf }, { "copysignf", (void *)tt_m_copysignf },
    TT_X(fma), TT_X(fmaf), TT_X(lround), TT_X(lrint), TT_X(llround), TT_X(llrint), TT_X(lroundf), TT_X(lrintf), TT_X(llroundf),
    TT_X(llrintf), { "lroundl", (void *)tt_lround }, { "lrintl", (void *)tt_lrint }, { "llroundl", (void *)tt_llround },
    { "llrintl", (void *)tt_llrint },
    TT_X(_dclass), TT_X(_fdclass), TT_X(_dsign), TT_X(_fdsign), { "_ldclass", (void *)tt__dclass }, { "_ldsign", (void *)tt__dsign },
    TT_X(_dtest), TT_X(_fdtest), { "_ldtest", (void *)tt__dtest }, TT_X(_dpcomp), TT_X(_fdpcomp), { "_ldpcomp", (void *)tt__dpcomp },
    { "ldexp", (void *)ucrt_ldexp }, { "frexp", (void *)ucrt_frexp }, { "modf", (void *)ucrt_modf })

/* ---- msvcrt.dll extras used by mingw-built games (Godot) ---- */
/* sharing flags (_SH_DENYRW ...) have no POSIX equivalent; Windows apps use them on their own files */
template <crt_dll D> static CDECL WCHAR *tt__wgetcwd(WCHAR *b, int n)
{
    if (!b && n < 0) { if (D != CRT_MSVCRT) { crt_refuse<D>(); return NULL; } n = 0; }   /* (sweep396 misc.*: msvcrt.dll gives the folder) */
    if (b && n <= 0) { crt_refuse<D>(D == CRT_MSVCRT ? ERANGE : EINVAL); return NULL; }
    char *a = u8_getcwd(NULL, 0);
    if (!a) return NULL;
    WCHAR *w = tt_u2w(a, -1); free(a);
    if (!w) { errno = ENOMEM; return NULL; }
    size_t need = tt_wcslen(w) + 1;
    if (!b) {
        size_t cap = (size_t)n > need ? (size_t)n : need;
        b = (WCHAR *)tt_heap_alloc(cap * sizeof(WCHAR), false);
        if (!b) { free(w); errno = ENOMEM; return NULL; }
        memcpy(b, w, need * sizeof(WCHAR));
        free(w);
        return b;
    }
    if ((size_t)n < need) {
        if (D == CRT_UCRT) { memcpy(b, w, (size_t)n * sizeof(WCHAR)); b[0] = 0; }   /* (sweep324 p3._wgetcwd 3) */
        free(w); errno = ERANGE; return NULL;
    }
    memcpy(b, w, need * sizeof(WCHAR)); free(w);
    return b;
}
template <crt_dll D> static CDECL int tt__wchdir(const WCHAR *p) { if (!p) { crt_refuse<D>(); return -1; } char *a = tt_w2u(p, -1); if (!a) { errno = ENOMEM; return -1; } int r = u8_chdir(a); free(a); return r; }
/* msvcrt x64 _fstat: struct _stat64i32 (32-bit size, 64-bit times), 48 bytes */
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; int32_t st_size; ms_i64 st_atime_, st_mtime_, st_ctime_; } ms_stat64i32;
static_assert(sizeof(ms_stat64i32) == 48, "struct _stat64i32");
static_assert(sizeof(ms_stat64i32) == 48);
static CDECL int tt__fstat64i32(int fd, ms_stat64i32 *m)
{
    if (!m) { crt_einval(); return -1; }
    memset(m, 0, sizeof *m);
    ms_stat64 s;
    int r = tt__fstat64(fd, &s);
    if (r) return r;
    m->st_dev = s.st_dev; m->st_ino = s.st_ino; m->st_mode = s.st_mode; m->st_nlink = s.st_nlink; m->st_uid = s.st_uid;
    m->st_gid = s.st_gid; m->st_rdev = s.st_rdev; m->st_size = (int32_t)s.st_size;
    m->st_atime_ = s.st_atime_; m->st_mtime_ = s.st_mtime_; m->st_ctime_ = s.st_ctime_;
    return 0;
}
TT_EXPORTS("ucrtbase", crt_args_ucrt, { "__p___argc", (void *)tt_ucrt___p___argc }, { "__p___argv", (void *)tt_ucrt___p___argv },
    { "__p___wargv", (void *)tt_ucrt___p___wargv })
TT_EXPORTS("msvcrt", crt_games,
    TT_MSVCRT(_wgetcwd), TT_MSVCRT(_wchdir), TT_X(_fstat64i32))
#ifdef __x86_64__
/* timezone data (above, with _tzset): _timezone is seconds west of UTC, _tzname the standard/daylight names; i386 exports live in msvcrt_time.cpp on < 2 GiB CrtTzCells */
static CDECL int32_t *tt___p__timezone(void) { TT_LEAF(); return &crt_timezone; }
static CDECL int32_t *tt___p__daylight(void) { TT_LEAF(); return &crt_daylight; }
static CDECL int32_t *tt___p__dstbias(void) { TT_LEAF(); return &crt_dstbias; }
static CDECL char **tt___p__tzname(void) { TT_LEAF(); return crt_tzname; }
TT_EXPORTS("msvcrt", crt_tz_data,
    { "_timezone", (void *)&crt_timezone }, { "_daylight", (void *)&crt_daylight },
    { "_dstbias", (void *)&crt_dstbias }, { "_tzname", (void *)crt_tzname }, { "__p__timezone", (void *)tt___p__timezone },
    { "__p__daylight", (void *)tt___p__daylight }, { "__p__tzname", (void *)tt___p__tzname }, { "__p__dstbias", (void *)tt___p__dstbias })
#endif

/* ---- directory enumeration: _findfirst/_findnext/_findclose in all struct layouts ----
 * msvcrt's _findfirst/_wfindfirst use 64-bit times with a 32-bit size on x64 and 32-bit times on x86
 * (bug: x86 got the 64-bit times layout and programs read garbage times); the UCRT exports
 * every combination explicitly. All are built on FindFirstFileW. */
typedef struct { DWORD dwFileAttributes; DWORD ftC[2], ftA[2], ftW[2]; DWORD nFileSizeHigh, nFileSizeLow, r0, r1; WCHAR cFileName[260]; WCHAR cAlternateFileName[14]; DWORD x[3]; } crt_wfd;
typedef HANDLE (WINAPI *FindFirstFileW_fn)(const WCHAR *, crt_wfd *);
typedef BOOL (WINAPI *FindNextFileW_fn)(HANDLE, crt_wfd *);
typedef BOOL (WINAPI *FindClose_fn)(HANDLE);
/* an argument with * or ? becomes the names that match it, after its directory part ("dir\*.txt": "dir\a.txt"),
 * "." and ".." left out, in the directory's order; without a match it stays as it is */
static void expand_wildcards(std::vector<WCHAR *> &out, WCHAR *arg)
{
    const WCHAR *dir_end = arg;
    bool wild = false;
    for (const WCHAR *c = arg; *c; c++) {
        if (*c == '*' || *c == '?') wild = true;
        else if (*c == '\\' || *c == '/' || *c == ':') dir_end = c + 1;
    }
    if (!wild) { out.push_back(arg); return; }
    static void *ff_slot, *fn_slot, *fc_slot;
    auto ff = (FindFirstFileW_fn)tt_cached_builtin(&ff_slot, "kernel32", "FindFirstFileW");
    auto fn = (FindNextFileW_fn)tt_cached_builtin(&fn_slot, "kernel32", "FindNextFileW");
    auto fc = (FindClose_fn)tt_cached_builtin(&fc_slot, "kernel32", "FindClose");
    crt_wfd w;
    HANDLE h = ff(arg, &w);
    size_t found = 0, pre = (size_t)(dir_end - arg);
    if (h != (HANDLE)(LONG_PTR)-1) {
        do {
            const WCHAR *n = w.cFileName;
            if (n[0] == '.' && (!n[1] || (n[1] == '.' && !n[2]))) continue;
            size_t l = tt_wcslen(n);
#ifdef __x86_64__
            WCHAR *e = (WCHAR *)malloc((pre + l + 1) * sizeof(WCHAR));
#else
            WCHAR *e = (WCHAR *)tt_heap_alloc((pre + l + 1) * sizeof(WCHAR), false);
#endif
            if (!e) continue;
            memcpy(e, arg, pre * sizeof(WCHAR)); memcpy(e + pre, n, (l + 1) * sizeof(WCHAR));
            out.push_back(e); found++;
        } while (fn(h, &w));
        fc(h);
    }
    if (!found) out.push_back(arg);
}
enum find_layout { F32, F32I64, F64I32, F64 };
struct find_fields { unsigned attrib; int64_t tc, ta, tw; uint64_t size; const WCHAR *name; };
/* write one entry into the caller's struct; wide selects the name type */
static void find_store(void *out, find_layout L, bool wide, const find_fields &f, bool ucrt)
{
    uint8_t *p = (uint8_t *)out;
    tt_wr32_le(p, f.attrib);
    size_t name_off;
    switch (L) {
    case F32: tt_wr32_le(p + 4, (uint32_t)(int32_t)f.tc); tt_wr32_le(p + 8, (uint32_t)(int32_t)f.ta); tt_wr32_le(p + 12, (uint32_t)(int32_t)f.tw); tt_wr32_le(p + 16, (uint32_t)f.size); name_off = 20; break;
    case F32I64: tt_wr32_le(p + 4, (uint32_t)(int32_t)f.tc); tt_wr32_le(p + 8, (uint32_t)(int32_t)f.ta); tt_wr32_le(p + 12, (uint32_t)(int32_t)f.tw); tt_wr64_le(p + 16, f.size); name_off = 24; break;
    case F64I32: tt_wr64_le(p + 8, (uint64_t)f.tc); tt_wr64_le(p + 16, (uint64_t)f.ta); tt_wr64_le(p + 24, (uint64_t)f.tw); tt_wr32_le(p + 32, (uint32_t)f.size); name_off = 36; break;
    default: tt_wr64_le(p + 8, (uint64_t)f.tc); tt_wr64_le(p + 16, (uint64_t)f.ta); tt_wr64_le(p + 24, (uint64_t)f.tw); tt_wr64_le(p + 32, f.size); name_off = 40; break;
    }
    if (wide) { size_t n = tt_wcslen(f.name); if (n > 259) n = 259; memcpy(p + name_off, f.name, n * 2); tt_wr16_le(p + name_off + n * 2, 0); }
    else {
        int n = crt_w_to_path(f.name, (char *)(p + name_off), 260, ucrt);
        if (n <= 0) {
            int need = crt_w_to_path(f.name, NULL, 0, ucrt);
            if (need > 0) {
                char *tmp = (char *)malloc((size_t)need);
                if (tmp) {
                    int got = crt_w_to_path(f.name, tmp, need, ucrt);
                    size_t copy_n = got > 0 ? (size_t)(got - 1) : 0;
                    if (copy_n > 259) copy_n = 259;
                    memcpy(p + name_off, tmp, copy_n);
                    ((char *)(p + name_off))[copy_n] = 0;
                    free(tmp);
                }
                else ((char *)(p + name_off))[0] = 0;
            } else ((char *)(p + name_off))[0] = 0;
        }
    }
}
/* false: a time without a time_t (1890, 1969, 3005) is -1 and leaves EINVAL beside the entry (Win11 26100, sweep327 stat.*) */
extern time_t tt_time_sat(int64_t s);   /* file.cpp */
/* asked: _findfirst64 and _findnext64, a time without a time_t is -1 and EINVAL (sweep341) */
static bool find_fill(void *out, find_layout L, bool wide, const crt_wfd &w, bool asked, bool ucrt)
{
    find_fields f;
    f.attrib = w.dwFileAttributes & 0x37;    /* _A_RDONLY|HIDDEN|SYSTEM|SUBDIR|ARCH */
    bool ok = true;
    auto time = [&](const DWORD *ft) {
        int64_t t = ft_to_time(ft);
        if (!asked) return L == F32 || L == F32I64 ? (int64_t)tt_time_sat(t) : t;
        if (t >= 0 && t <= MAX_TIME64) return t;
        if (ft[0] | ft[1]) ok = false;
        return (int64_t)-1;
    };
    f.tc = time(w.ftC); f.ta = time(w.ftA); f.tw = time(w.ftW);
    f.size = ((uint64_t)w.nFileSizeHigh << 32) | w.nFileSizeLow;
    f.name = w.cFileName;
    find_store(out, L, wide, f, ucrt);
    return ok;
}
/* the errno Microsoft documents for them (bug: ENOENT for everything); one that finds leaves it alone */
static int find_failed(void)
{
    switch (tt_get_last_error()) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_NO_MORE_FILES: errno = ENOENT; break;
    case ERROR_NOT_ENOUGH_MEMORY: errno = ENOMEM; break;
    default: errno = EINVAL;
    }
    return -1;
}
template <crt_dll D> static int find_refused(void) { crt_refuse<D>(); return -1; }
template <crt_dll D> static intptr_t find_first(const WCHAR *spec, void *out, find_layout L, bool wide)
{
    if (!spec || !out) return wide && spec ? find_refused<D == CRT_MSVCRT ? D : CRT_SHARED>() : find_refused<D>();   /* _wfindfirst64(name, NULL): no recording */
    const bool asked = D != CRT_SHARED && L == F64 && !wide;
    int saved = errno;
    static void *ff_slot;
    auto ff = (FindFirstFileW_fn)tt_cached_builtin(&ff_slot, "kernel32", "FindFirstFileW");
    crt_wfd w;
    HANDLE h = ff(spec, &w);
    if (h == (HANDLE)(LONG_PTR)-1) return find_failed();
    errno = find_fill(out, L, wide, w, asked, D != CRT_MSVCRT) ? saved : EINVAL;
    return (intptr_t)h;
}
template <crt_dll D> static int find_next(intptr_t h, void *out, find_layout L, bool wide)
{
    const bool asked = D != CRT_SHARED && L == F64 && !wide;                    /* (sweep368 *._findnext64) */
    if (!out && !(asked && D == CRT_UCRT)) return find_refused<D>();
    int saved = errno;
    static void *fn_slot;
    auto fn = (FindNextFileW_fn)tt_cached_builtin(&fn_slot, "kernel32", "FindNextFileW");
    crt_wfd w;
    if (h == -1) { if (asked) return find_refused<D>(); errno = ENOENT; return -1; }
    if (!fn((HANDLE)h, &w)) { if (out) return find_failed(); errno = ENOENT; return -1; }
    if (!out) return find_refused<CRT_SHARED>();
    errno = find_fill(out, L, wide, w, asked, D != CRT_MSVCRT) ? saved : EINVAL;
    return 0;
}
template <crt_dll D> static CDECL int tt__findclose(intptr_t h)
{
    static void *fc_slot;
    auto fc = (FindClose_fn)tt_cached_builtin(&fc_slot, "kernel32", "FindClose");
    if (h == -1 || !fc((HANDLE)h)) { errno = h == -1 && D != CRT_SHARED ? EINVAL : ENOENT; return -1; }
    return 0;
}
#define FIND_PAIR(suffix, layout)                                                                                         \
    template <crt_dll D> static CDECL intptr_t tt__findfirst##suffix(const char *s, void *o) { WCHAR *w = s ? crt_path_to_w(s, D != CRT_MSVCRT) : NULL; if (s && !w) { errno = ENOMEM; return -1; } intptr_t r = find_first<D>(w, o, layout, false); free(w); return r; } \
    template <crt_dll D> static CDECL int tt__findnext##suffix(intptr_t h, void *o) { return find_next<D>(h, o, layout, false); }               \
    template <crt_dll D> static CDECL intptr_t tt__wfindfirst##suffix(const WCHAR *s, void *o) { return find_first<D>(s, o, layout, true); }    \
    template <crt_dll D> static CDECL int tt__wfindnext##suffix(intptr_t h, void *o) { return find_next<D>(h, o, layout, true); }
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
    tt__lock(8);   /* _EXIT_LOCK1 */
    onexit_fn ret = NULL;
    void *b_raw = NULL, *e_raw = NULL;
    if (tt_peek_ptr(begin, &b_raw) && tt_peek_ptr(end, &e_raw) &&
        tt_mem_writable(begin, sizeof *begin) && tt_mem_writable(end, sizeof *end)) {
        onexit_fn *b = (onexit_fn *)b_raw, *e = (onexit_fn *)e_raw;
        if (!b || (e >= b && (((uintptr_t)e - (uintptr_t)b) % sizeof *b) == 0)) {
            size_t n = b ? (size_t)(e - b) : 0;
            if (n < SIZE_MAX / sizeof *b) {
                onexit_fn *t = (onexit_fn *)tt_heap_realloc(b, (n + 1) * sizeof *t, false);
                if (t) {
                    t[n] = fn;
                    if (tt_poke(begin, t) && tt_poke(end, t + n + 1)) ret = fn;
                }
            }
        }
    }
    tt__unlock(8);
    return ret;
}
template <crt_dll D> static CDECL WCHAR *tt__wfullpath(WCHAR *buf, const WCHAR *path, size_t n)
{
    typedef DWORD (WINAPI *gfpn_fn)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static void *gfpn_slot;
    auto gfpn = (gfpn_fn)tt_cached_builtin(&gfpn_slot, "kernel32", "GetFullPathNameW");
    WCHAR dot[] = { '.', 0 };
    if (!path || !*path) path = dot;
    DWORD need = gfpn(path, 0, NULL, NULL);
    if (!need) { errno = ENOENT; return NULL; }
    if (!buf) { if (!(buf = (WCHAR *)tt_heap_alloc(need * sizeof(WCHAR), false))) { errno = ENOMEM; return NULL; } n = need; }   /* freed with free() */
    else if (n < need) { if (D != CRT_SHARED) memset(buf, 0, n * sizeof(WCHAR)); errno = n || D != CRT_MSVCRT ? ERANGE : EINVAL; return NULL; }
    DWORD len = gfpn(path, (DWORD)n, buf, NULL);             /* path may be buf */
    if (D != CRT_SHARED && len < n) memset(buf + len, 0, (n - len) * sizeof(WCHAR));   /* all of it (sweep324 p3._wfullpath) */
    return buf;
}
extern WINAPI void crt_lconv_init_unsigned(void);
static CDECL int tt___lconv_init(void) { crt_lconv_init_unsigned(); return 0; }
static CDECL int tt___initialize_lconv_for_unsigned_char(void) { crt_lconv_init_unsigned(); return 0; }
static CDECL void tt__lock_locales(void) { TT_LEAF(); }
static CDECL void tt__unlock_locales(void) { TT_LEAF(); }
/* sys_errlist: the CRT's messages, which follow the C library errno values. _sys_nerr is 43: the trailing "Unknown
 * error" slot is not counted (review 221 nit: 44) */
static const char *const crt_errlist_msgs[CRT_NERR + 1] = { "No error", "Operation not permitted", "No such file or directory", "No such process",
    "Interrupted function call", "Input/output error", "No such device or address", "Arg list too long", "Exec format error",
    "Bad file descriptor", "No child processes", "Resource temporarily unavailable", "Not enough space", "Permission denied",
    "Bad address", "Unknown error", "Resource device", "File exists", "Improper link", "No such device", "Not a directory",
    "Is a directory", "Invalid argument", "Too many open files in system", "Too many open files", "Inappropriate I/O control operation",
    "Unknown error", "File too large", "No space left on device", "Invalid seek", "Read-only file system", "Too many links",
    "Broken pipe", "Domain error", "Result too large", "Unknown error", "Resource deadlock avoided", "Unknown error",
    "Filename too long", "No locks available", "Function not implemented", "Directory not empty", "Illegal byte sequence", "Unknown error" };
#ifdef __x86_64__
static int crt_sys_nerr = CRT_NERR;
static char *crt_sys_errlist[CRT_NERR + 1];
__attribute__((constructor)) static void crt_errlist_init(void)
{
    for (int i = 0; i <= CRT_NERR; i++) crt_sys_errlist[i] = (char *)crt_errlist_msgs[i];
}
#endif
/* the UCRT's texts for the POSIX supplement 100-140 (_sys_posix_errlist; msvcrt.dll has none: "Unknown error") */
static const char *const crt_posix_errlist[41] = { "address in use", "address not available", "address family not supported",
    "connection already in progress", "bad message", "operation canceled", "connection aborted", "connection refused",
    "connection reset", "destination address required", "host unreachable", "identifier removed", "operation in progress",
    "already connected", "too many symbolic link levels", "message size", "network down", "network reset",
    "network unreachable", "no buffer space", "no message available", "no link", "no message", "no protocol option",
    "no stream resources", "not a stream", "not connected", "state not recoverable", "not a socket", "not supported",
    "operation not supported", "Unknown error", "value too large", "owner dead", "protocol error", "protocol not supported",
    "wrong protocol type", "stream timeout", "timed out", "text file busy", "operation would block" };
#ifndef __x86_64__
static MsvcrtLowData *msvcrt_low_init(void)
{
    size_t str_bytes = strlen("Unknown error") + 1;
    for (int i = 0; i <= CRT_NERR; i++) str_bytes += strlen(crt_errlist_msgs[i]) + 1;
    for (int i = 0; i < 41; i++) str_bytes += strlen(crt_posix_errlist[i]) + 1;
    auto *d = static_cast<MsvcrtLowData *>(tt_low_data_alloc(sizeof(MsvcrtLowData), alignof(MsvcrtLowData)));
    char *sb = d ? static_cast<char *>(tt_low_data_alloc(str_bytes, 1)) : nullptr;
    if (!d || !sb) return nullptr;
    d->mb_cur_max = __atomic_load_n(&mb_cur_max_var, __ATOMIC_ACQUIRE);
    d->aexit_rtn = __atomic_load_n(&crt_aexit_rtn, __ATOMIC_ACQUIRE);
    d->winver = crt_winver;
    d->winmajor = crt_winmajor;
    d->winminor = crt_winminor;
    d->osver = crt_osver;
    d->osplatform = crt_osplatform;
    d->pgmptr = crt_pgmptr;
    d->wpgmptr = crt_wpgmptr;
    d->huge = crt_huge;
    d->argc = crt_argc;
    d->argv = crt_argv;
    d->wargv = crt_wargv;
    d->acmdln = crt_acmdln;
    d->wcmdln = crt_wcmdln;
    d->ucrt_argc = ucrt_argc;
    d->ucrt_argv = ucrt_argv;
    d->ucrt_wargv = ucrt_wargv;
    d->dummy_data = 0;
    d->sys_nerr = CRT_NERR;
    char *cur = sb;
    auto dup_low = [&](const char *s) -> char * {
        size_t n = strlen(s) + 1;
        memcpy(cur, s, n);
        char *r = cur;
        cur += n;
        return r;
    };
    d->unknown_err = dup_low("Unknown error");
    for (int i = 0; i <= CRT_NERR; i++) d->sys_errlist[i] = dup_low(crt_errlist_msgs[i]);
    for (int i = 0; i < 41; i++) d->posix_errlist[i] = dup_low(crt_posix_errlist[i]);
    MsvcrtLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_msvcrt_low, &expected, d, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return d;
}
#endif
/* strerror's text: the CRT's table, "Unknown error" outside it (bug: the host's strerror, "Success", "Cannot
 * allocate memory", and for Windows' own numbers Linux's text of a different error: 41 "Unknown error 41", 42 "No
 * message of desired type"); ucrt: ucrtbase's, which also names 100-140 (review 221 L5) */
WINAPI const char *tt_crt::crt_strerror(int e, bool ucrt)
{
#ifdef __x86_64__
    static const char unknown[] = "Unknown error";
    if (ucrt && e >= 100 && e <= 140) return crt_posix_errlist[e - 100];
    if (e < 0 || e >= CRT_NERR) return unknown;
    const char *m = crt_sys_errlist[e];
    return m ? m : unknown;
#else
    MsvcrtLowData *d = msvcrt_low();
    if (!d) return nullptr;
    if (ucrt && e >= 100 && e <= 140) return d->posix_errlist[e - 100];
    if (e < 0 || e >= CRT_NERR) return d->unknown_err;
    const char *m = d->sys_errlist[e];
    return m ? m : d->unknown_err;
#endif
}
#ifdef __x86_64__
static CDECL int *tt___sys_nerr(void) { TT_LEAF(); return &crt_sys_nerr; }
static CDECL char **tt___sys_errlist(void) { TT_LEAF(); return crt_sys_errlist; }
#else
static CDECL int *tt___sys_nerr(void) { MsvcrtLowData *d = msvcrt_low(); return d ? &d->sys_nerr : NULL; }
static CDECL char **tt___sys_errlist(void) { MsvcrtLowData *d = msvcrt_low(); return d ? d->sys_errlist : NULL; }
#endif
/* lpCmdLine as WinMain receives it: the command line after the program name */
template <class C> static C *after_program(C *s)
{
    if (!s) return s;
    bool q = false;
    while (*s && (q || (*s != ' ' && *s != '\t'))) { if (*s == '"') q = !q; s++; }
    while (*s == ' ' || *s == '\t') s++;
    return s;
}
static CDECL WCHAR *tt__get_wide_winmain_command_line(void) { TT_LEAF(); return after_program(tt_cmdline_w); }
static CDECL char *tt__get_narrow_winmain_command_line(void) { extern char *tt_cmdline_acp(void); return after_program(tt_cmdline_acp()); }
/* FLT_ROUNDS: 0 toward zero, 1 nearest, 2 up, 3 down (read MXCSR directly so _controlfp/fesetround match) */
static CDECL TT_NOSP int tt___fpe_flt_rounds(void)
{
    TT_LEAF();
#ifdef __x86_64__
    uint64_t mx;
    __asm__ __volatile__("subq $8, %%rsp\n\tstmxcsr (%%rsp)\n\tmovl (%%rsp), %k0\n\taddq $8, %%rsp" : "=r"(mx) : : "memory");
#else
    unsigned mx = 0;
    __asm__ __volatile__("stmxcsr %0" : "=m"(mx));
#endif
    switch ((mx >> 13) & 3u) { case 3: return 0; case 2: return 2; case 1: return 3; default: return 1; }
}
/* the UCRT's abort fast-fails (crt_abort); msvcrt.dll's ends with 3 */
TT_EXPORTS("ucrtbase", ucrt_abort_exp, { "abort", (void *)ucrt_abort }, { "terminate", (void *)ucrt_terminate },
    { "__std_terminate", (void *)ucrt_terminate }, { "_assert", (void *)ucrt__assert }, { "_wassert", (void *)ucrt__wassert })
TT_EXPORTS("ucrtbase", ucrt_asctime_exp,
    { "asctime", (void *)ucrt_asctime<CRT_UCRT> }, { "_wasctime", (void *)ucrt__wasctime<CRT_UCRT> }, { "_o__wasctime", (void *)ucrt__wasctime<CRT_SHARED> },
    { "_o_asctime_s", (void *)ucrt_asctime_s<CRT_SHARED> }, { "_o__wasctime_s", (void *)ucrt__wasctime_s<CRT_SHARED> },
    { "asctime_s", (void *)ucrt_asctime_s<CRT_UCRT> }, { "_wasctime_s", (void *)ucrt__wasctime_s<CRT_UCRT> },
#ifdef __x86_64__
    { "pow", (void *)ucrt_m_pow }, { "fmod", (void *)ucrt_m_fmod },
#endif
    { "floor", (void *)ucrt_m_floor }, { "floorf", (void *)ucrt_m_floorf }, { "ceil", (void *)ucrt_m_ceil }, { "ceilf", (void *)ucrt_m_ceilf },
    { "fabs", (void *)ucrt_m_fabs }, { "exp", (void *)ucrt_m_exp })

/* ends a program without a handler where Windows was recorded doing so */
TT_EXPORTS("ucrtbase", ucrt_end,
    TT_UCRT(wmemmove_s), TT_UCRT(_wgetdcwd), TT_UCRT(wcstombs_s), { "_wcstombs_s_l", (void *)wcstombs_s_l_<true> },
    { "_memicmp", (void *)memicmp_<true> }, { "_memicmp_l", (void *)memicmp_l_<true> },
    { "_isalnum_l", (void *)isalnum_l_<true> }, { "_isalpha_l", (void *)isalpha_l_<true> }, { "_iscntrl_l", (void *)iscntrl_l_<true> },
    { "_isdigit_l", (void *)isdigit_l_<true> }, { "_isgraph_l", (void *)isgraph_l_<true> }, { "_islower_l", (void *)islower_l_<true> }, { "_isprint_l", (void *)isprint_l_<true> },
    { "_isspace_l", (void *)isspace_l_<true> }, { "_isupper_l", (void *)isupper_l_<true> }, { "_isxdigit_l", (void *)isxdigit_l_<true> },
    { "__iscsym", (void *)iscsym_<true> }, { "__iscsymf", (void *)iscsymf_<true> },
    TT_UCRT(_get_errno), TT_UCRT(_get_doserrno), TT_UCRT(_set_error_mode),
    TT_UCRT(_msize), TT_UCRT(_expand), TT_UCRT(_ctime64_s), TT_UCRT(_wctime64_s), TT_UCRT(_ctime64), TT_UCRT(_ctime32), TT_UCRT(_wctime64), TT_UCRT(_wctime32),
    TT_UCRT(_ctime32_s), TT_UCRT(_strnset_s), TT_UCRT(_wcsnset_s), TT_UCRT(_wcsset_s),
    TT_UCRT(_wgetcwd), TT_UCRT(_wchdir), TT_UCRT(signal), TT_UCRT(_fullpath),
    TT_O(wmemmove_s), TT_O(_wgetdcwd), TT_O(_get_errno), TT_O(_get_doserrno), TT_O(_msize), TT_O(_expand),
    TT_O(_ctime64_s), TT_O(_wctime64_s), TT_O(_wctime64), TT_O(_wctime32), TT_O(_ctime32_s), TT_O(_strnset_s),
    TT_O(_wcsnset_s), TT_O(_wcsset_s), TT_O(_wgetcwd), TT_O(_wchdir), TT_O(_fullpath))

#define FIND_EXPORTS(suffix, D) \
    { "_findfirst" #suffix, (void *)tt__findfirst##suffix<D> }, { "_findnext" #suffix, (void *)tt__findnext##suffix<D> }, \
    { "_wfindfirst" #suffix, (void *)tt__wfindfirst##suffix<D> }, { "_wfindnext" #suffix, (void *)tt__wfindnext##suffix<D> }
TT_EXPORTS("ucrtbase", ucrt_find, TT_UCRT(_wfullpath), FIND_EXPORTS(32, CRT_SHARED), FIND_EXPORTS(32i64, CRT_SHARED), FIND_EXPORTS(64i32, CRT_SHARED), 
    { "_findfirst64", (void *)tt__findfirst64<CRT_UCRT> }, { "_wfindfirst64", (void *)tt__wfindfirst64<CRT_UCRT> },
    { "_findnext64", (void *)tt__findnext64<CRT_UCRT> }, { "_wfindnext64", (void *)tt__wfindnext64<CRT_SHARED> },
    TT_O(_wfullpath), TT_O(_findfirst64), TT_O(_wfindfirst64), TT_O(_findnext64))
TT_EXPORTS("msvcrt", crt_find,
    FIND_EXPORTS(32, CRT_MSVCRT), FIND_EXPORTS(32i64, CRT_MSVCRT), FIND_EXPORTS(64i32, CRT_MSVCRT), FIND_EXPORTS(64, CRT_MSVCRT), TT_MSVCRT(_findclose),
    /* msvcrt.dll names: _finddata_t = 64-bit times (x86: 32-bit), 32-bit size; *i64 = 64-bit size */
    { "_findfirst", TT_64 ? (void *)tt__findfirst64i32<CRT_MSVCRT> : (void *)tt__findfirst32<CRT_MSVCRT> }, { "_findnext", TT_64 ? (void *)tt__findnext64i32<CRT_MSVCRT> : (void *)tt__findnext32<CRT_MSVCRT> },
    { "_wfindfirst", TT_64 ? (void *)tt__wfindfirst64i32<CRT_MSVCRT> : (void *)tt__wfindfirst32<CRT_MSVCRT> }, { "_wfindnext", TT_64 ? (void *)tt__wfindnext64i32<CRT_MSVCRT> : (void *)tt__wfindnext32<CRT_MSVCRT> },
    { "_findfirsti64", TT_64 ? (void *)tt__findfirst64<CRT_MSVCRT> : (void *)tt__findfirst32i64<CRT_MSVCRT> }, { "_findnexti64", TT_64 ? (void *)tt__findnext64<CRT_MSVCRT> : (void *)tt__findnext32i64<CRT_MSVCRT> },
    { "_wfindfirsti64", TT_64 ? (void *)tt__wfindfirst64<CRT_MSVCRT> : (void *)tt__wfindfirst32i64<CRT_MSVCRT> }, { "_wfindnexti64", TT_64 ? (void *)tt__wfindnext64<CRT_MSVCRT> : (void *)tt__wfindnext32i64<CRT_MSVCRT> },
    TT_X(__dllonexit), TT_MSVCRT(_wfullpath), TT_X(__lconv_init), TT_X(__initialize_lconv_for_unsigned_char), TT_X(_lock_locales), TT_X(_unlock_locales),
    TT_X(__sys_nerr), TT_X(__sys_errlist),
#ifdef __x86_64__
    { "_sys_nerr", (void *)&crt_sys_nerr },
    { "_sys_errlist", (void *)crt_sys_errlist },
#endif
    TT_X(_get_wide_winmain_command_line), TT_X(_get_narrow_winmain_command_line),
    TT_X(__fpe_flt_rounds))

#ifndef __x86_64__
static tt_export msvcrt_data_exp[23];
static tt_export_table msvcrt_data_tab = { "msvcrt", msvcrt_data_exp, 23, NULL };
__attribute__((constructor)) static void msvcrt_data_init(void)
{
    MsvcrtLowData *d = msvcrt_low();
    WORD **pct = tt_crt_low_pctype_slot();
    WORD **pwct = tt_crt_low_pwctype_slot();
    char ***envp = tt_crt_low_environ_slot();
    char ***ienvp = tt_crt_low_initenv_slot();
    WCHAR ***wenvp = tt_crt_low_wenviron_slot();
    WCHAR ***wienvp = tt_crt_low_winitenv_slot();
    if (!d || !pct || !pwct || !envp || !ienvp || !wenvp || !wienvp) return;
    msvcrt_data_exp[0]  = { "__mb_cur_max", (void *)&d->mb_cur_max };
    msvcrt_data_exp[1]  = { "_aexit_rtn",   (void *)&d->aexit_rtn };
    msvcrt_data_exp[2]  = { "_pwctype",     (void *)pwct };
    msvcrt_data_exp[3]  = { "_winver",      (void *)&d->winver };
    msvcrt_data_exp[4]  = { "_winmajor",    (void *)&d->winmajor };
    msvcrt_data_exp[5]  = { "_winminor",    (void *)&d->winminor };
    msvcrt_data_exp[6]  = { "_osver",       (void *)&d->osver };
    msvcrt_data_exp[7]  = { "_osplatform",  (void *)&d->osplatform };
    msvcrt_data_exp[8]  = { "_pgmptr",      (void *)&d->pgmptr };
    msvcrt_data_exp[9]  = { "_wpgmptr",     (void *)&d->wpgmptr };
    msvcrt_data_exp[10] = { "_pctype",      (void *)pct };
    msvcrt_data_exp[11] = { "_HUGE",        (void *)&d->huge };
    msvcrt_data_exp[12] = { "__initenv",    (void *)ienvp };
    msvcrt_data_exp[13] = { "__winitenv",   (void *)wienvp };
    msvcrt_data_exp[14] = { "_environ",     (void *)envp };
    msvcrt_data_exp[15] = { "_wenviron",    (void *)wenvp };
    msvcrt_data_exp[16] = { "__argc",       (void *)&d->argc };
    msvcrt_data_exp[17] = { "__argv",       (void *)&d->argv };
    msvcrt_data_exp[18] = { "__wargv",      (void *)&d->wargv };
    msvcrt_data_exp[19] = { "_acmdln",      (void *)&d->acmdln };
    msvcrt_data_exp[20] = { "_wcmdln",      (void *)&d->wcmdln };
    msvcrt_data_exp[21] = { "_sys_nerr",    (void *)&d->sys_nerr };
    msvcrt_data_exp[22] = { "_sys_errlist", (void *)d->sys_errlist };
    tt_register_exports(&msvcrt_data_tab);
}
#endif

#ifdef __x86_64__
/* ---- UCRT accessors for the timezone globals (i386 exports live in msvcrt_time.cpp on < 2 GiB CrtTzCells) ---- */
static CDECL int32_t *tt___timezone(void) { TT_LEAF(); return &crt_timezone; }
static CDECL int32_t *tt___daylight(void) { TT_LEAF(); return &crt_daylight; }
static CDECL int32_t *tt___dstbias(void) { TT_LEAF(); return &crt_dstbias; }
static CDECL char **tt___tzname(void) { TT_LEAF(); return crt_tzname; }
template <crt_dll D> static CDECL int tt__get_timezone(int32_t *v) { if (!v) return crt_refuse<D>(); *v = crt_timezone; return 0; }
template <crt_dll D> static CDECL int tt__get_daylight(int32_t *v) { if (!v) return crt_refuse<D>(); *v = crt_daylight; return 0; }
template <crt_dll D> static CDECL int tt__get_dstbias(int32_t *v) { if (!v) return crt_refuse<D>(); *v = crt_dstbias; return 0; }
template <crt_dll D> static CDECL int tt__get_tzname(size_t *ret, char *buf, size_t n, int i)
{
    /* the UCRT's order of checks: the buffer is emptied before the index is looked at */
    if (!buf != !n) return crt_refuse<D>();
    if (buf) buf[0] = 0;
    if (!ret || i < 0 || i > 1) return crt_refuse<D>();
    size_t l = strlen(crt_tzname[i]) + 1;
    *ret = l;
    if (!buf) return 0;
    if (n < l) return ERANGE;
    memcpy(buf, crt_tzname[i], l);
    return 0;
}
TT_EXPORTS("ucrtbase", ucrt_tzname, TT_UCRT(_get_tzname), TT_UCRT(_get_timezone), TT_UCRT(_get_daylight), TT_UCRT(_get_dstbias),
    TT_O(_get_tzname), TT_O(_get_timezone), TT_O(_get_daylight), TT_O(_get_dstbias))
TT_EXPORTS("msvcrt", crt_tz_ucrt,
    TT_X(__timezone), TT_X(__daylight), TT_X(__dstbias), TT_X(__tzname), { "_get_timezone", (void *)tt__get_timezone<CRT_SHARED> }, { "_get_daylight", (void *)tt__get_daylight<CRT_SHARED> },
    { "_get_dstbias", (void *)tt__get_dstbias<CRT_SHARED> }, { "_get_tzname", (void *)tt__get_tzname<CRT_SHARED> })
#endif
/* per-thread invalid parameter handlers (the handler is never called: Titania's CRT reports errors through errno) */
static thread_local void *crt_tl_ip_handler;
extern "C" void *tt_crt_tl_ip_handler(void) { return crt_tl_ip_handler; }
static CDECL void *tt__set_thread_local_invalid_parameter_handler(void *h) { TT_LEAF(); void *o = crt_tl_ip_handler; crt_tl_ip_handler = h; return o; }
static CDECL void *tt__get_thread_local_invalid_parameter_handler(void) { TT_LEAF(); return crt_tl_ip_handler; }
TT_EXPORTS("msvcrt", crt_tl_iph,
    TT_X(_set_thread_local_invalid_parameter_handler), TT_X(_get_thread_local_invalid_parameter_handler))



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

TT_EXPORTS("msvcrt", crt_conv_more, { "_wcstoll_l", (void *)tt__wcstoi64_l }, { "_wcstoull_l", (void *)tt__wcstoui64_l },
    { "_wcstoimax_l", (void *)tt__wcstoi64_l }, { "_wcstoumax_l", (void *)tt__wcstoui64_l },
    { "_strtoll_l", (void *)tt__strtoi64_l }, { "_strtoimax_l", (void *)tt__strtoi64_l }, { "_strtoumax_l", (void *)tt__strtoui64_l },
    TT_X(_atoi64_l), { "_atoll_l", (void *)tt__atoi64_l }, TT_X(_wcstoi64_l), TT_X(_wcstoui64_l), TT_X(_wcstol_l), TT_X(_wcstoul_l), TT_X(_strtoi64_l),
    TT_X(_strtoui64_l), TT_X(_strtol_l), TT_X(_strtoul_l))

/* msvcrt.dll's NLS wrappers; the UCRT has none of them (the NULL entries below) */
TT_EXPORTS("msvcrt", crt_nls, TT_X(__crtCompareStringA), TT_X(__crtCompareStringW), TT_X(__crtLCMapStringA), TT_X(__crtLCMapStringW),
    TT_X(__crtGetLocaleInfoW), TT_X(__crtGetStringTypeW))
/* the UCRT has none of them */
TT_EXPORTS("ucrtbase", crt_nls_ucrt, { "__crtCompareStringA", nullptr }, { "__crtLCMapStringA", nullptr }, { "__crtCompareStringW", nullptr },
    { "__crtLCMapStringW", nullptr }, { "__crtGetLocaleInfoW", nullptr }, { "__crtGetStringTypeW", nullptr },
#ifdef __x86_64__
    { "_longjmpex", nullptr }, { "_set_SSE2_enable", nullptr },
#endif
    { "__p__timezone", nullptr }, { "__p__daylight", nullptr }, { "__p__dstbias", nullptr }, { "_fmode", nullptr })
