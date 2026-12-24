/*
 * Topic 456: P3-6 CRT Part 1 — zero stubs across p3-6-crt.md + ucrtbase & msvcrt parity.
 * Tests both x86_64 and i386 via GetProcAddress on ucrtbase.dll and msvcrt.dll.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <locale.h>
#include <limits.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define GPA(mod, name, type) ((type)GetProcAddress((mod), (name)))

/* ---- matherr callback state ---- */
struct ms_math_exc { int type; char *name; double arg1, arg2, retval; };
static int g_matherr_calls = 0;
static int g_matherr_last_type = 0;
static char g_matherr_last_name[32];
static double g_matherr_last_arg1 = 0.0;
static int g_matherr_override = 1;

static int __cdecl test_matherr_cb(struct ms_math_exc *e)
{
    g_matherr_calls++;
    g_matherr_last_type = e->type;
    strncpy(g_matherr_last_name, e->name ? e->name : "", sizeof(g_matherr_last_name) - 1);
    g_matherr_last_name[sizeof(g_matherr_last_name) - 1] = 0;
    g_matherr_last_arg1 = e->arg1;
    if (g_matherr_override) {
        e->retval = 42.5;
        return 1;
    }
    return 0;
}

/* ---- invalid parameter handler state ---- */
static int g_ip_calls = 0;
static void __cdecl test_ip_handler(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned l, uintptr_t r)
{
    (void)a; (void)b; (void)c; (void)l; (void)r;
    g_ip_calls++;
}

/* ---- SEH filter signal handler state ---- */
static int g_sig_calls = 0;
static int g_sig_last = 0;
static int g_sig_fpe_sub = 0;
static void *g_sig_ep_seen = NULL;
static int g_sig_fpecode_seen = 0;
static void **(__cdecl *p___pxcptinfoptrs)(void);
static int *(__cdecl *p___fpecode)(void);

static void __cdecl test_sig_handler(int sig)
{
    g_sig_calls++;
    g_sig_last = sig;
    if (p___pxcptinfoptrs) g_sig_ep_seen = *p___pxcptinfoptrs();
}
static void __cdecl test_fpe_handler(int sig, int sub)
{
    g_sig_calls++;
    g_sig_last = sig;
    g_sig_fpe_sub = sub;
    if (p___pxcptinfoptrs) g_sig_ep_seen = *p___pxcptinfoptrs();
    if (p___fpecode) g_sig_fpecode_seen = *p___fpecode();
}

/* ---- TLS exe atexit callback (used by child subprocesses) ---- */
static void WINAPI child_tls_atexit_cb(void *dll, ULONG reason, void *reserved)
{
    (void)dll; (void)reserved;
    printf("TLS_ATEXIT_RAN reason=%lu\n", (unsigned long)reason);
    fflush(stdout);
}

/* ---- fpieee handler ---- */
typedef struct __attribute__((aligned(16))) {
    union { double fp64; uint64_t raw[2]; };
    uint32_t flags;
    uint32_t pad[3];
} ms_fpval;
typedef struct __attribute__((aligned(16))) {
    uint32_t header, cause, enable, status;
    ms_fpval op1, op2, result;
} ms_fpieee_rec;

static int g_fpieee_calls = 0;
static uint32_t g_fpieee_cause = 0;
static int __cdecl test_fpieee_handler(ms_fpieee_rec *rec)
{
    g_fpieee_calls++;
    g_fpieee_cause = rec->cause;
    rec->result.fp64 = 99.0;
    return 1; /* EXCEPTION_EXECUTE_HANDLER */
}

/* ---- terminate handler ---- */
static void __cdecl dummy_terminate(void) {}

/* ---- C99 complex types ---- */
typedef struct __attribute__((aligned(8))) { double r, i; } ms_dcomplex;
typedef struct { float r, i; } ms_fcomplex;

/* ---- $I10_OUTPUT ---- */
typedef struct { unsigned char ld[10]; } ms_ldouble;
typedef struct { short pos; char sign; unsigned char len; char str[22]; } ms_i10_data;

/* ---- _diskfree_t ---- */
typedef struct { unsigned total_clusters, avail_clusters, sectors_per_cluster, bytes_per_sector; } ms_diskfree_t;

/* ---- _HEAPINFO ---- */
typedef struct { int *_pentry; size_t _size; int _useflag; } ms_heapinfo;

/* ---- C++ exception layout ---- */
typedef struct { const void *vptr; const char *name; int do_free; } ms_cxx_exc;

#ifdef __x86_64__
#define THISCALL_ATTR
#else
#define THISCALL_ATTR __attribute__((thiscall))
#endif

static int run_child_capture(const char *arg, char *out, size_t outsz)
{
    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return -1; }

    size_t pos = 0;
    DWORD got = 0;
    while (pos + 1 < outsz && ReadFile(rd, out + pos, (DWORD)(outsz - 1 - pos), &got, NULL) && got > 0)
        pos += got;
    out[pos] = 0;
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)code;
}

int main(int argc, char **argv)
{
    HMODULE hUcrt = LoadLibraryA("ucrtbase.dll");
    HMODULE hMsvc = LoadLibraryA("msvcrt.dll");
    if (!hUcrt || !hMsvc) {
        fprintf(stderr, "Failed to load ucrtbase (%p) or msvcrt (%p)\n", (void *)hUcrt, (void *)hMsvc);
        return 1;
    }

    /* Subprocess entry modes for exit/quick_exit/spawn tests */
    if (argc >= 2 && strcmp(argv[1], "child_atexit") == 0) {
        typedef void (__cdecl *reg_t)(void (WINAPI *)(void *, ULONG, void *));
        typedef void (__cdecl *exit_t)(int);
        reg_t reg = GPA(hUcrt, "_register_thread_local_exe_atexit_callback", reg_t);
        exit_t ex = GPA(hUcrt, "exit", exit_t);
        if (!reg || !ex) return 2;
        reg(child_tls_atexit_cb);
        ex(0);
    }
    if (argc >= 2 && strcmp(argv[1], "child_quick_exit") == 0) {
        typedef void (__cdecl *reg_t)(void (WINAPI *)(void *, ULONG, void *));
        typedef void (__cdecl *qexit_t)(int);
        reg_t reg = GPA(hUcrt, "_register_thread_local_exe_atexit_callback", reg_t);
        qexit_t qex = GPA(hUcrt, "quick_exit", qexit_t);
        if (!reg || !qex) return 2;
        reg(child_tls_atexit_cb);
        qex(0);
    }
    if (argc >= 2 && strcmp(argv[1], "child_spawn") == 0) {
        const char *v = getenv("P456_SPAWN_ENV");
        return (v && strcmp(v, "OK456") == 0) ? 42 : 41;
    }

    typedef void *(__cdecl *set_ip_t)(void *);
    set_ip_t set_ip = GPA(hUcrt, "_set_invalid_parameter_handler", set_ip_t);
    int *(__cdecl *p_errno)(void) = GPA(hUcrt, "_errno", int *(__cdecl *)(void));
    CHECK(set_ip != NULL && p_errno != NULL, "basic CRT helpers");
    set_ip((void *)test_ip_handler);

    /* M6 startup check: __lc_codepage must match ___lc_codepage_func() before any locale init */
    {
        unsigned int *p_lc_cp0 = GPA(hMsvc, "__lc_codepage", unsigned int *);
        unsigned int (__cdecl *p_lc_cp_fn0)(void) = GPA(hUcrt, "___lc_codepage_func", unsigned int (__cdecl *)(void));
        CHECK(p_lc_cp0 && p_lc_cp_fn0, "early __lc_codepage exports");
        if (p_lc_cp0 && p_lc_cp_fn0) {
            unsigned int early_cp = *p_lc_cp0;
            unsigned int func_cp = p_lc_cp_fn0();
            CHECK(early_cp == func_cp, "M6 early *__lc_codepage (%u) == ___lc_codepage_func() (%u)", early_cp, func_cp);
        }
    }

    /* ================================================================ 1. Replaced Stubs */
    /* 1a. __setusermatherr */
    {
        typedef void (__cdecl *setmatherr_t)(int (__cdecl *)(struct ms_math_exc *));
        typedef double (__cdecl *d1_t)(double);
        setmatherr_t p_setmatherr = GPA(hMsvc, "__setusermatherr", setmatherr_t);
        d1_t p_log = GPA(hUcrt, "log", d1_t);
        d1_t p_sqrt = GPA(hUcrt, "sqrt", d1_t);
        d1_t p_exp = GPA(hUcrt, "exp", d1_t);
        d1_t p_o_log = GPA(hUcrt, "_o_log", d1_t);
        CHECK(p_setmatherr && p_log && p_sqrt && p_exp && p_o_log, "matherr exports");

        p_setmatherr(test_matherr_cb);
        g_matherr_calls = 0; g_matherr_override = 1;
        *p_errno() = 7; /* M1: non-zero user matherr must leave errno untouched */
        double r1 = p_log(-1.0);
        CHECK(r1 == 42.5 && g_matherr_calls == 1 && g_matherr_last_type == 1 && strcmp(g_matherr_last_name, "log") == 0 && *p_errno() == 7,
              "matherr log(-1): r=%g calls=%d type=%d name=%s errno=%d", r1, g_matherr_calls, g_matherr_last_type, g_matherr_last_name, *p_errno());
        double r2 = p_sqrt(-4.0);
        CHECK(r2 == 42.5 && g_matherr_calls == 2 && g_matherr_last_type == 1 && g_matherr_last_arg1 == -4.0 && *p_errno() == 7,
              "matherr sqrt(-4): r=%g calls=%d type=%d errno=%d", r2, g_matherr_calls, g_matherr_last_type, *p_errno());
        double r3 = p_o_log(0.0);
        CHECK(r3 == 42.5 && g_matherr_calls == 3 && g_matherr_last_type == 2 && *p_errno() == 7,
              "matherr _o_log(0): r=%g calls=%d type=%d", r3, g_matherr_calls, g_matherr_last_type);
        double r4 = p_exp(1000.0);
        CHECK(r4 == 42.5 && g_matherr_calls == 4 && g_matherr_last_type == 3 && *p_errno() == 7,
              "matherr exp(1000): r=%g calls=%d type=%d", r4, g_matherr_calls, g_matherr_last_type);

        /* M1: _UNDERFLOW leaves errno alone when the handler returns 0 (Wine's ucrtbase test) */
        typedef double (__cdecl *ldexp_t)(double, int);
        ldexp_t p_ldexp = GPA(hUcrt, "ldexp", ldexp_t);
        CHECK(p_ldexp != NULL, "ldexp export");
        g_matherr_override = 0;
        *p_errno() = 0;
        double r5 = p_sqrt(-9.0);
        CHECK(isnan(r5) && *p_errno() == EDOM, "matherr return 0 sets EDOM (got %d)", *p_errno());
        *p_errno() = 0;
        double r6 = p_ldexp(1.0, -2000);
        CHECK(r6 == 0.0 && g_matherr_last_type == 4 && *p_errno() == 0,
              "M1 ldexp underflow: r=%g type=%d errno=%d", r6, g_matherr_last_type, *p_errno());
        p_setmatherr(NULL);
    }

    /* 1b. _set_error_mode */
    {
        typedef int (__cdecl *sem_t)(int);
        sem_t p_sem = GPA(hUcrt, "_set_error_mode", sem_t);
        CHECK(p_sem != NULL, "_set_error_mode export");
        CHECK(p_sem(3 /* _REPORT_ERRMODE */) == 0, "default error mode is 0");
        CHECK(p_sem(1 /* _OUT_TO_STDERR */) == 0, "set 1 returns old 0");
        CHECK(p_sem(3) == 1, "report returns 1");
        CHECK(p_sem(2 /* _OUT_TO_MSGBOX */) == 1, "set 2 returns old 1");
        CHECK(p_sem(3) == 2, "report returns 2");
        int ip_before = g_ip_calls;
        *p_errno() = 0;
        CHECK(p_sem(99) == -1 && *p_errno() == EINVAL && g_ip_calls > ip_before, "invalid error mode -> -1 + EINVAL");
        CHECK(p_sem(0) == 2, "restore 0");
    }

    /* 1c. isleadbyte / _isleadbyte_l / _o_isleadbyte / _o__isleadbyte_l */
    {
        typedef int (__cdecl *ilb_t)(int);
        typedef int (__cdecl *ilb_l_t)(int, void *);
        typedef void *(__cdecl *cloc_t)(int, const char *);
        typedef void (__cdecl *floc_t)(void *);
        typedef char *(__cdecl *sloc_t)(int, const char *);
        ilb_t p_ilb = GPA(hUcrt, "isleadbyte", ilb_t);
        ilb_l_t p_ilb_l = GPA(hUcrt, "_isleadbyte_l", ilb_l_t);
        ilb_t p_o_ilb = GPA(hUcrt, "_o_isleadbyte", ilb_t);
        ilb_l_t p_o_ilb_l = GPA(hUcrt, "_o__isleadbyte_l", ilb_l_t);
        cloc_t p_cloc = GPA(hUcrt, "_create_locale", cloc_t);
        floc_t p_floc = GPA(hUcrt, "_free_locale", floc_t);
        sloc_t p_sloc = GPA(hUcrt, "setlocale", sloc_t);
        CHECK(p_ilb && p_ilb_l && p_o_ilb && p_o_ilb_l && p_cloc && p_floc && p_sloc, "isleadbyte exports");

        void *loc932 = p_cloc(LC_CTYPE, "Japanese_Japan.932");
        void *loc936 = p_cloc(LC_CTYPE, "Chinese_China.936");
        void *loc1252 = p_cloc(LC_CTYPE, "English_United States.1252");
        CHECK(loc932 && loc936 && loc1252, "create CP932/CP936/CP1252 locales");
        if (loc932) {
            CHECK(p_ilb_l(0x81, loc932) != 0 && p_ilb_l(0x9F, loc932) != 0 && p_o_ilb_l(0xE0, loc932) != 0 && p_o_ilb_l(0xFC, loc932) != 0,
                  "CP932 lead bytes");
            /* H1: signed char negative values (-127..-2) must be recognized; EOF (-1) must return 0 */
            signed char sc_lead1 = (signed char)0x81, sc_lead2 = (signed char)0xE0;
            CHECK(p_ilb_l((int)sc_lead1, loc932) != 0 && p_o_ilb_l((int)sc_lead2, loc932) != 0,
                  "H1 signed char CP932 lead bytes");
            CHECK(p_ilb_l(0x41, loc932) == 0 && p_ilb_l(0xA0, loc932) == 0 && p_ilb_l(-1, loc932) == 0 && p_ilb_l(-200, loc932) == 0,
                  "CP932 non-lead bytes");
            p_floc(loc932);
        }
        if (loc936) {
            CHECK(p_ilb_l(0x81, loc936) != 0 && p_o_ilb_l(0xFE, loc936) != 0 && p_ilb_l(0x80, loc936) == 0 && p_ilb_l(0xFF, loc936) == 0,
                  "CP936 lead/non-lead bytes");
            p_floc(loc936);
        }
        if (loc1252) {
            CHECK(p_ilb_l(0x81, loc1252) == 0 && p_ilb_l(0xE0, loc1252) == 0, "CP1252 has no lead bytes");
            p_floc(loc1252);
        }
        CHECK(p_ilb(0x81) == 0 && p_o_ilb(0x81) == 0, "C locale has no lead bytes");
        if (p_sloc(LC_CTYPE, "Japanese_Japan.932")) {
            signed char sc81 = (signed char)0x81;
            CHECK(p_ilb(0x81) != 0 && p_ilb((int)sc81) != 0 && p_o_ilb(0xE0) != 0 && p_ilb(0x7F) == 0 && p_ilb(-1) == 0,
                  "active CP932 isleadbyte");
            p_sloc(LC_CTYPE, "C");
        }
    }

    /* 1d. _register_thread_local_exe_atexit_callback (exit runs it; quick_exit does NOT per L5/C++11) */
    {
        char out[4096] = {0};
        int rc1 = run_child_capture("child_atexit", out, sizeof out);
        CHECK(rc1 == 0 && strstr(out, "TLS_ATEXIT_RAN reason=0") != NULL,
              "child_atexit rc=%d out='%s'", rc1, out);
        memset(out, 0, sizeof out);
        int rc2 = run_child_capture("child_quick_exit", out, sizeof out);
        CHECK(rc2 == 0 && strstr(out, "TLS_ATEXIT_RAN") == NULL,
              "L5 child_quick_exit must not run TLS atexit cb: rc=%d out='%s'", rc2, out);
    }

    /* 1e. _seh_filter_exe / _o__seh_filter_exe / _seh_filter_dll / _o__seh_filter_dll */
    {
        typedef int (__cdecl *sehf_t)(unsigned, void *);
        typedef void *(__cdecl *sig_t)(int, void *);
        sehf_t p_exe = GPA(hUcrt, "_seh_filter_exe", sehf_t);
        sehf_t p_o_exe = GPA(hUcrt, "_o__seh_filter_exe", sehf_t);
        sehf_t p_dll = GPA(hUcrt, "_seh_filter_dll", sehf_t);
        sehf_t p_o_dll = GPA(hUcrt, "_o__seh_filter_dll", sehf_t);
        sig_t p_signal = GPA(hUcrt, "signal", sig_t);
        p___pxcptinfoptrs = GPA(hUcrt, "__pxcptinfoptrs", void **(__cdecl *)(void));
        p___fpecode = GPA(hUcrt, "__fpecode", int *(__cdecl *)(void));
        CHECK(p_exe && p_o_exe && p_dll && p_o_dll && p_signal && p___pxcptinfoptrs && p___fpecode, "seh_filter exports");

        EXCEPTION_RECORD er;
        CONTEXT ctx;
        EXCEPTION_POINTERS ep = { &er, &ctx };
        memset(&er, 0, sizeof er);
        memset(&ctx, 0, sizeof ctx);

        /* SIGSEGV: SIG_DFL -> 0, SIG_IGN -> -1, user handler -> called + reset + returns -1 */
        er.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
        p_signal(11, NULL);
        CHECK(p_exe(EXCEPTION_ACCESS_VIOLATION, &ep) == 0, "SIGSEGV SIG_DFL -> CONTINUE_SEARCH");
        p_signal(11, (void *)1);
        CHECK(p_o_exe(EXCEPTION_ACCESS_VIOLATION, &ep) == -1, "SIGSEGV SIG_IGN -> CONTINUE_EXECUTION");
        p_signal(11, (void *)test_sig_handler);
        g_sig_calls = 0; g_sig_last = 0; g_sig_ep_seen = NULL;
        CHECK(p_dll(EXCEPTION_ACCESS_VIOLATION, &ep) == 0, "_seh_filter_dll ignores ACCESS_VIOLATION");
        CHECK(p_o_dll(EXCEPTION_ACCESS_VIOLATION, &ep) == 0 && g_sig_calls == 0, "_o__seh_filter_dll ignores ACCESS_VIOLATION");
        CHECK(p_exe(EXCEPTION_ACCESS_VIOLATION, &ep) == -1, "_seh_filter_exe runs SIGSEGV handler");
        CHECK(g_sig_calls == 1 && g_sig_last == 11 && g_sig_ep_seen == &ep, "SIGSEGV handler args & pxcptinfoptrs");
        CHECK(p_exe(EXCEPTION_ACCESS_VIOLATION, &ep) == 0, "SIGSEGV handler reset to SIG_DFL");

        /* SIGILL */
        er.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION;
        p_signal(4, (void *)test_sig_handler);
        g_sig_calls = 0; g_sig_last = 0;
        CHECK(p_exe(EXCEPTION_ILLEGAL_INSTRUCTION, &ep) == -1 && g_sig_calls == 1 && g_sig_last == 4, "SIGILL dispatch");

        /* SIGFPE + _FPE_ZERODIVIDE (0x83) + __fpecode */
        er.ExceptionCode = EXCEPTION_FLT_DIVIDE_BY_ZERO;
        p_signal(8, (void *)test_fpe_handler);
        g_sig_calls = 0; g_sig_last = 0; g_sig_fpe_sub = 0; g_sig_fpecode_seen = 0;
        CHECK(p_exe(EXCEPTION_FLT_DIVIDE_BY_ZERO, &ep) == -1, "SIGFPE dispatch");
        CHECK(g_sig_calls == 1 && g_sig_last == 8 && g_sig_fpe_sub == 0x83 && g_sig_fpecode_seen == 0x83,
              "SIGFPE subcode=0x%x fpecode=0x%x", g_sig_fpe_sub, g_sig_fpecode_seen);

        /* CXX_EXCEPTION (0xE06D7363) is not in the signal table: CONTINUE_SEARCH, so an uncaught throw reaches the
         * unhandled-exception filter and terminate() (Windows 11: exit 0xC0000409, not _exit(0xE06D7363)) */
        er.ExceptionCode = 0xE06D7363u;
        CHECK(p_dll(0xE06D7363u, &ep) == 0 && p_o_dll(0xE06D7363u, &ep) == 0 && p_exe(0xE06D7363u, &ep) == 0,
              "_seh_filter_dll/exe CXX_EXCEPTION -> CONTINUE_SEARCH");

        /* Unmapped code */
        er.ExceptionCode = 0x12345678u;
        CHECK(p_exe(0x12345678u, &ep) == 0, "unmapped code -> CONTINUE_SEARCH");
    }

    /* ================================================================ 2. C99 Complex & Math */
    {
        typedef ms_dcomplex (__cdecl *cbuild_t)(double, double);
        typedef ms_fcomplex (__cdecl *fcbuild_t)(float, float);
        typedef double (__cdecl *dc_d_t)(ms_dcomplex);
        typedef float (__cdecl *fc_f_t)(ms_fcomplex);
        typedef ms_dcomplex (__cdecl *cexp_t)(ms_dcomplex);
        cbuild_t p_Cbuild = GPA(hUcrt, "_Cbuild", cbuild_t);
        fcbuild_t p_FCbuild = GPA(hUcrt, "_FCbuild", fcbuild_t);
        dc_d_t p_creal = GPA(hUcrt, "creal", dc_d_t);
        dc_d_t p_cimag = GPA(hUcrt, "cimag", dc_d_t);
        dc_d_t p_carg = GPA(hUcrt, "carg", dc_d_t);
        fc_f_t p_crealf = GPA(hUcrt, "crealf", fc_f_t);
        fc_f_t p_cimagf = GPA(hUcrt, "cimagf", fc_f_t);
        fc_f_t p_cargf = GPA(hUcrt, "cargf", fc_f_t);
        cexp_t p_cexp = GPA(hUcrt, "cexp", cexp_t);
        CHECK(p_Cbuild && p_FCbuild && p_creal && p_cimag && p_carg && p_crealf && p_cimagf && p_cargf && p_cexp, "complex exports");

        ms_dcomplex z = p_Cbuild(3.0, 4.0);
        CHECK(p_creal(z) == 3.0 && p_cimag(z) == 4.0, "_Cbuild/creal/cimag: (%g, %g)", p_creal(z), p_cimag(z));
        CHECK(fabs(p_carg(z) - atan2(4.0, 3.0)) < 1e-12, "carg(3+4i)");
        ms_dcomplex ez = p_cexp(p_Cbuild(0.0, 3.14159265358979323846));
        CHECK(fabs(ez.r + 1.0) < 1e-12 && fabs(ez.i) < 1e-12, "cexp(i*pi) = (%g, %g)", ez.r, ez.i);

        ms_fcomplex fz = p_FCbuild(1.5f, -2.5f);
        CHECK(p_crealf(fz) == 1.5f && p_cimagf(fz) == -2.5f, "_FCbuild/crealf/cimagf: (%g, %g)", p_crealf(fz), p_cimagf(fz));
        CHECK(fabsf(p_cargf(fz) - atan2f(-2.5f, 1.5f)) < 1e-6f, "cargf");

        typedef double (__cdecl *scalb_t)(double, long);
        typedef int (__cdecl *sse2_t)(int);
        scalb_t p_scalb = GPA(hUcrt, "_scalb", scalb_t);
        sse2_t p_sse2 = GPA(hMsvc, "_set_SSE2_enable", sse2_t);
        CHECK(p_scalb && p_scalb(1.5, 3) == 12.0, "_scalb(1.5, 3) == 12");
        CHECK(p_sse2 && p_sse2(1) == 1 && p_sse2(0) == 0 && p_sse2(1) == 1, "_set_SSE2_enable");

#ifdef __x86_64__
        typedef int (__cdecl *fpclassf_t)(float);
        typedef float (__cdecl *scalbf_t)(float, long);
        typedef int (__cdecl *getfma_t)(void);
        typedef int (__cdecl *setfma_t)(int);
        fpclassf_t p_fpclassf = GPA(hUcrt, "_fpclassf", fpclassf_t);
        scalbf_t p_scalbf = GPA(hUcrt, "_scalbf", scalbf_t);
        getfma_t p_getfma = GPA(hUcrt, "_get_FMA3_enable", getfma_t);
        setfma_t p_setfma = GPA(hUcrt, "_set_FMA3_enable", setfma_t);
        CHECK(p_fpclassf && p_fpclassf(0.0f) == 0x40 && p_fpclassf(-0.0f) == 0x20 && p_fpclassf(1.0f) == 0x100 && p_fpclassf(-1.0f) == 8, "_fpclassf");
        CHECK(p_scalbf && p_scalbf(2.5f, 2) == 10.0f, "_scalbf");
        CHECK(p_getfma && p_setfma && p_setfma(0) == 0 && p_getfma() == 0, "FMA3 enable");
#endif

        /* _fpieee_flt */
        typedef int (__cdecl *fpieee_t)(unsigned long, EXCEPTION_POINTERS *, int (__cdecl *)(ms_fpieee_rec *));
        fpieee_t p_fpieee = GPA(hUcrt, "_fpieee_flt", fpieee_t);
        CHECK(p_fpieee != NULL, "_fpieee_flt export");
        EXCEPTION_RECORD er;
        CONTEXT ctx;
        EXCEPTION_POINTERS ep = { &er, &ctx };
        memset(&er, 0, sizeof er);
        er.ExceptionCode = EXCEPTION_FLT_OVERFLOW;
        ms_fpieee_rec rec;
        memset(&rec, 0, sizeof rec);
        rec.cause = 0x04;
        er.NumberParameters = 1;
        er.ExceptionInformation[0] = (ULONG_PTR)&rec;
        g_fpieee_calls = 0; g_fpieee_cause = 0;
        CHECK(p_fpieee(EXCEPTION_FLT_OVERFLOW, &ep, test_fpieee_handler) == 1 && g_fpieee_calls == 1 && g_fpieee_cause == 0x04 && rec.result.fp64 == 99.0,
              "_fpieee_flt software record dispatch");
        CHECK(p_fpieee(EXCEPTION_ACCESS_VIOLATION, &ep, test_fpieee_handler) == 0, "_fpieee_flt ignores non-FP");
        /* H7: unprobed pointers & small-int hardware ExceptionInformation[0] must not crash */
        CHECK(p_fpieee(EXCEPTION_FLT_OVERFLOW, (EXCEPTION_POINTERS *)(uintptr_t)0x1234, test_fpieee_handler) == 0,
              "H7 _fpieee_flt bad ep -> 0");
        EXCEPTION_POINTERS bad_ep = { (EXCEPTION_RECORD *)(uintptr_t)0x1234, &ctx };
        CHECK(p_fpieee(EXCEPTION_FLT_OVERFLOW, &bad_ep, test_fpieee_handler) == 0,
              "H7 _fpieee_flt bad ExceptionRecord -> 0");
        er.ExceptionInformation[0] = 7; /* small integer subcode, NOT a pointer */
        g_fpieee_calls = 0; g_fpieee_cause = 0;
        CHECK(p_fpieee(EXCEPTION_FLT_OVERFLOW, &ep, test_fpieee_handler) == 1 && g_fpieee_calls == 1 && g_fpieee_cause == 0x04,
              "H7 _fpieee_flt small-int ExceptionInformation[0] falls back safely");

        /* __intrinsic_abnormal_termination */
        typedef int (__cdecl *abn_t)(void);
        abn_t p_abn = GPA(hUcrt, "__intrinsic_abnormal_termination", abn_t);
        CHECK(p_abn && p_abn() == 0, "__intrinsic_abnormal_termination");
    }

    /* ================================================================ 3. _ecvt / _fcvt / _gcvt / $I10_OUTPUT / __STRINGTOLD */
    {
        typedef char *(__cdecl *ecvt_t)(double, int, int *, int *);
        typedef int (__cdecl *ecvt_s_t)(char *, size_t, double, int, int *, int *);
        typedef char *(__cdecl *fcvt_t)(double, int, int *, int *);
        typedef int (__cdecl *fcvt_s_t)(char *, size_t, double, int, int *, int *);
        typedef char *(__cdecl *gcvt_t)(double, int, char *);
        typedef int (__cdecl *gcvt_s_t)(char *, size_t, double, int);
        ecvt_t p_ecvt = GPA(hUcrt, "_ecvt", ecvt_t);
        ecvt_s_t p_ecvt_s = GPA(hUcrt, "_ecvt_s", ecvt_s_t);
        fcvt_t p_fcvt = GPA(hUcrt, "_fcvt", fcvt_t);
        fcvt_s_t p_fcvt_s = GPA(hUcrt, "_fcvt_s", fcvt_s_t);
        gcvt_t p_gcvt = GPA(hUcrt, "_gcvt", gcvt_t);
        gcvt_s_t p_gcvt_s = GPA(hUcrt, "_gcvt_s", gcvt_s_t);
        CHECK(p_ecvt && p_ecvt_s && p_fcvt && p_fcvt_s && p_gcvt && p_gcvt_s, "ecvt/fcvt/gcvt exports");

        int dp = 0, sg = 0;
        char *es = p_ecvt(-123.45, 5, &dp, &sg);
        CHECK(es && strcmp(es, "12345") == 0 && dp == 3 && sg == 1, "_ecvt(-123.45): '%s' dp=%d sg=%d", es ? es : "", dp, sg);
        char eb[32];
        CHECK(p_ecvt_s(eb, sizeof eb, 0.00456, 3, &dp, &sg) == 0 && strcmp(eb, "456") == 0 && dp == -2 && sg == 0,
              "_ecvt_s(0.00456): '%s' dp=%d sg=%d", eb, dp, sg);
        CHECK(p_ecvt_s(eb, 4, 123.45, 5, &dp, &sg) == ERANGE, "_ecvt_s small buf -> ERANGE");
        CHECK(p_ecvt_s(NULL, 10, 1.0, 2, &dp, &sg) == EINVAL, "_ecvt_s NULL -> EINVAL");
        /* M5: _ecvt_s bufsz==0 -> EINVAL, bufsz==1 with ndigits<=0 valid, no double rounding on 4.6 */
        CHECK(p_ecvt_s(eb, 0, 1.0, 0, &dp, &sg) == EINVAL, "M5 _ecvt_s bufsz=0 -> EINVAL");
        CHECK(p_ecvt_s(eb, 1, 4.6, 0, &dp, &sg) == 0 && eb[0] == 0 && dp == 1,
              "M5 _ecvt_s(4.6, 0, bufsz=1): dp=%d", dp);
        CHECK(p_ecvt_s(eb, 1, 5.2, 0, &dp, &sg) == 0 && eb[0] == 0 && dp == 2,
              "M5 _ecvt_s(5.2, 0, bufsz=1): dp=%d", dp);

        char *fs = p_fcvt(12.345, 2, &dp, &sg);
        CHECK(fs && strcmp(fs, "1235") == 0 && dp == 2 && sg == 0, "_fcvt(12.345, 2): '%s' dp=%d", fs ? fs : "", dp);
        char fb[32];
        CHECK(p_fcvt_s(fb, sizeof fb, -0.025, 3, &dp, &sg) == 0 && strcmp(fb, "25") == 0 && dp == -1 && sg == 1,
              "_fcvt_s(-0.025, 3): '%s' dp=%d sg=%d", fb, dp, sg);
        CHECK(p_fcvt_s(fb, 2, 123.45, 2, &dp, &sg) == ERANGE && fb[0] == 0, "_fcvt_s ERANGE");
        /* H4: _fcvt INT_MIN no UB/crash, no double rounding on 44.6/-1, carry on 60.0/-2 */
        fs = p_fcvt(1.0, INT_MIN, &dp, &sg);
        CHECK(fs && fs[0] == 0 && dp == 1, "H4 _fcvt(1.0, INT_MIN): '%s' dp=%d", fs ? fs : "", dp);
        fs = p_fcvt(44.6, -1, &dp, &sg);
        CHECK(fs && strcmp(fs, "4") == 0 && dp == 2, "H4 _fcvt(44.6, -1): '%s' dp=%d", fs ? fs : "", dp);
        fs = p_fcvt(60.0, -2, &dp, &sg);
        CHECK(fs && strcmp(fs, "1") == 0 && dp == 3, "H4 _fcvt(60.0, -2): '%s' dp=%d", fs ? fs : "", dp);
        CHECK(p_fcvt_s(fb, 1, 60.0, -2, &dp, &sg) == ERANGE, "H4 _fcvt_s(60.0, -2, bufsz=1) -> ERANGE");

        char gb[32];
        CHECK(p_gcvt(3.14159, 4, gb) == gb && strcmp(gb, "3.142") == 0, "_gcvt: '%s'", gb);
        CHECK(p_gcvt_s(gb, sizeof gb, -42.5, 4) == 0 && strcmp(gb, "-42.5") == 0, "_gcvt_s: '%s'", gb);
        /* Win11 26100 ucrtbase/msvcrt _gcvt_s: (size_t)digits >= size (incl. digits < 0) -> ERANGE */
        CHECK(p_gcvt_s(gb, sizeof gb, 1.0, -1) == ERANGE, "M5 _gcvt_s digits<0 -> ERANGE");
        CHECK(p_gcvt_s(gb, 3, 12345.0, 5) == ERANGE, "M5 _gcvt_s digits>=size -> ERANGE");
        CHECK(p_gcvt_s(gb, 4, 12345.0, 2) == ERANGE, "M5 _gcvt_s formatted len>=size -> ERANGE");

        /* __STRINGTOLD and $I10_OUTPUT */
        typedef int (__cdecl *strtold_t)(ms_ldouble *, char **, const char *, int);
        typedef int (__cdecl *i10_t)(ms_ldouble, int, int, ms_i10_data *);
        strtold_t p_strtold = GPA(hMsvc, "__STRINGTOLD", strtold_t);
        i10_t p_i10 = GPA(hMsvc, "$I10_OUTPUT", i10_t);
        CHECK(p_strtold && p_i10, "__STRINGTOLD and $I10_OUTPUT exports");

        ms_ldouble ld;
        char *ep = NULL;
        int sr = p_strtold(&ld, &ep, "-123.45xyz", 0);
        CHECK(sr == 0 && ep && strcmp(ep, "xyz") == 0, "__STRINGTOLD rc=%d ep='%s'", sr, ep ? ep : "");
        ms_i10_data d10;
        memset(&d10, 0, sizeof d10);
        int ir = p_i10(ld, 5, 0, &d10);
        CHECK(ir == 1 && d10.sign == '-' && d10.pos == 3 && strcmp(d10.str, "12345") == 0,
              "$I10_OUTPUT rc=%d sign='%c' pos=%d str='%s'", ir, d10.sign, d10.pos, d10.str);
        /* H5: $I10_OUTPUT flag=1 fixed-point for values < 0.1 and rounding boundary 0.6 */
        p_strtold(&ld, &ep, "0.05", 0);
        memset(&d10, 0, sizeof d10);
        ir = p_i10(ld, 2, 1, &d10);
        CHECK(ir == 1 && d10.pos == -1 && strcmp(d10.str, "5") == 0,
              "H5 $I10_OUTPUT(0.05, 2, 1): pos=%d str='%s'", d10.pos, d10.str);
        p_strtold(&ld, &ep, "0.055", 0);
        memset(&d10, 0, sizeof d10);
        ir = p_i10(ld, 3, 1, &d10);
        CHECK(ir == 1 && d10.pos == -1 && strcmp(d10.str, "55") == 0,
              "H5 $I10_OUTPUT(0.055, 3, 1): pos=%d str='%s'", d10.pos, d10.str);
        p_strtold(&ld, &ep, "0.6", 0);
        memset(&d10, 0, sizeof d10);
        ir = p_i10(ld, 0, 1, &d10);
        CHECK(ir == 1 && d10.pos == 1 && strcmp(d10.str, "1") == 0,
              "H5 $I10_OUTPUT(0.6, 0, 1): pos=%d str='%s'", d10.pos, d10.str);
        int sr_empty = p_strtold(&ld, &ep, "abc", 0);
        CHECK(sr_empty == 4, "__STRINGTOLD no digits -> 4 (got %d)", sr_empty);
    }

    /* ================================================================ 4. Locale, ctype, errors, MBCS, strings */
    {
        unsigned int *p_lc_cp = GPA(hMsvc, "__lc_codepage", unsigned int *);
        int *p_lc_col = GPA(hMsvc, "__lc_collate_cp", int *);
        DWORD *p_lc_h = GPA(hMsvc, "__lc_handle", DWORD *);
        unsigned int *p_setlc_a = GPA(hMsvc, "__setlc_active", unsigned int *);
        unsigned int *p_ungrd_a = GPA(hMsvc, "__unguarded_readlc_active", unsigned int *);
        unsigned int (__cdecl *p_setlc_fn)(void) = GPA(hMsvc, "___setlc_active_func", unsigned int (__cdecl *)(void));
        unsigned int *(__cdecl *p_ungrd_fn)(void) = GPA(hMsvc, "___unguarded_readlc_active_add_func", unsigned int *(__cdecl *)(void));
        int (__cdecl *p_init_lconv)(void) = GPA(hUcrt, "__initialize_lconv_for_unsigned_char", int (__cdecl *)(void));
        const WORD *p_ctype = GPA(hMsvc, "_ctype", const WORD *);
        const WORD *p_wctype = GPA(hMsvc, "_wctype", const WORD *);
        const WORD *(__cdecl *p_pwctype_fn)(void) = GPA(hUcrt, "__pwctype_func", const WORD *(__cdecl *)(void));
        CHECK(p_lc_cp && p_lc_col && p_lc_h && p_setlc_a && p_ungrd_a && p_setlc_fn && p_ungrd_fn && p_init_lconv && p_ctype && p_wctype && p_pwctype_fn,
              "locale/ctype data & func exports");
        CHECK(p_setlc_fn() == *p_setlc_a && p_ungrd_fn() == p_ungrd_a, "setlc/unguarded_readlc match");
        CHECK(p_pwctype_fn() == p_wctype + 1, "__pwctype_func == _wctype + 1");
        CHECK((p_ctype['A' + 1] & 1) != 0 && (p_ctype['0' + 1] & 4) != 0, "_ctype bits");
        CHECK(p_init_lconv() == 0, "__initialize_lconv_for_unsigned_char");
        /* M6: unsigned lconv persists to newly interned locales with "C" LC_MONETARY */
        {
            typedef char *(__cdecl *sloc_t)(int, const char *);
            typedef struct lconv *(__cdecl *lconv_t)(void);
            sloc_t p_sloc2 = GPA(hUcrt, "setlocale", sloc_t);
            lconv_t p_lconv = GPA(hUcrt, "localeconv", lconv_t);
            if (p_sloc2 && p_lconv && p_sloc2(LC_CTYPE, "en-US")) {
                struct lconv *lc = p_lconv();
                CHECK(lc && (unsigned char)lc->frac_digits == 255 && (unsigned char)lc->int_frac_digits == 255,
                      "M6 unsigned lconv persists across new interned locale (frac_digits=%u)",
                      lc ? (unsigned char)lc->frac_digits : 0);
                p_sloc2(LC_ALL, "C");
            }
        }

        typedef int (__cdecl *ct_l_t)(int, void *);
        typedef int (__cdecl *wct_l_t)(wchar_t, void *);
        typedef int (__cdecl *wcsym_t)(wchar_t);
        typedef unsigned short (__cdecl *wctrans_t_fn)(const char *);
        typedef wchar_t (__cdecl *towctrans_t_fn)(wchar_t, unsigned short);
        ct_l_t p_isblank_l = GPA(hUcrt, "_isblank_l", ct_l_t);
        ct_l_t p_ispunct_l = GPA(hUcrt, "_ispunct_l", ct_l_t);
        wct_l_t p_iswblank_l = GPA(hUcrt, "_iswblank_l", wct_l_t);
        wcsym_t p_iswcsym = GPA(hUcrt, "__iswcsym", wcsym_t);
        wcsym_t p_iswcsymf = GPA(hUcrt, "__iswcsymf", wcsym_t);
        wctrans_t_fn p_wctrans = GPA(hUcrt, "wctrans", wctrans_t_fn);
        towctrans_t_fn p_towctrans = GPA(hUcrt, "towctrans", towctrans_t_fn);
        CHECK(p_isblank_l(' ', NULL) && !p_isblank_l('\t', NULL) && !p_isblank_l('a', NULL) && !p_isblank_l(-200, NULL) && !p_isblank_l(1000, NULL),
              "_isblank_l (incl. L3 bounds)");
        CHECK(p_ispunct_l('!', NULL) && !p_ispunct_l('A', NULL) && !p_ispunct_l(-200, NULL) && !p_ispunct_l(1000, NULL),
              "_ispunct_l (incl. L3 bounds)");
        CHECK(p_iswblank_l(L' ', NULL) && !p_iswblank_l(L'x', NULL), "_iswblank_l");
        CHECK(p_iswcsym(L'_') && p_iswcsym(L'9') && !p_iswcsym(L'-'), "__iswcsym");
        CHECK(p_iswcsymf(L'_') && p_iswcsymf(L'A') && p_iswcsymf(0x00E9 /* L'é' */) && !p_iswcsymf(L'9'),
              "__iswcsymf (incl. M2 Unicode letter)");
        unsigned short t_up = p_wctrans("toupper"), t_lo = p_wctrans("tolower");
        CHECK(t_up != 0 && t_lo != 0 && p_wctrans("bogus") == 0, "wctrans");
        CHECK(p_towctrans(L'a', t_up) == L'A' && p_towctrans(L'Z', t_lo) == L'z', "towctrans");

        /* __crtGetStringTypeW (M3: present in msvcrt, absent in ucrtbase) */
        typedef BOOL (__cdecl *gst_t)(DWORD, DWORD, const wchar_t *, int, WORD *);
        gst_t p_gst = GPA(hMsvc, "__crtGetStringTypeW", gst_t);
        WORD ct_out[2] = {0, 0};
        CHECK(p_gst && p_gst(0, CT_CTYPE1, L"A5", 2, ct_out) && (ct_out[0] & C1_UPPER) && (ct_out[1] & C1_DIGIT),
              "__crtGetStringTypeW");
        CHECK(GetProcAddress(hUcrt, "__crtGetStringTypeW") == NULL, "M3 __crtGetStringTypeW hidden from ucrtbase");

        /* doserrno, terminate, _strerror, __wcserror, _aexit_rtn, _seterrormode */
        typedef int (__cdecl *gdos_t)(unsigned long *);
        typedef int (__cdecl *sdos_t)(unsigned long);
        typedef void *(__cdecl *gterm_t)(void);
        typedef void *(__cdecl *sterm_t)(void *);
        typedef char *(__cdecl *pstrerr_t)(const char *);
        typedef wchar_t *(__cdecl *pwcserr_t)(const wchar_t *);
        typedef void (__cdecl *serrm_t)(int);
        gdos_t p_gdos = GPA(hUcrt, "_get_doserrno", gdos_t);
        sdos_t p_sdos = GPA(hUcrt, "_set_doserrno", sdos_t);
        gterm_t p_gterm = GPA(hUcrt, "_get_terminate", gterm_t);
        sterm_t p_sterm = GPA(hUcrt, "set_terminate", sterm_t);
        pstrerr_t p_strerr = GPA(hUcrt, "_strerror", pstrerr_t);
        pwcserr_t p_wcserr = GPA(hUcrt, "__wcserror", pwcserr_t);
        serrm_t p_serrm = GPA(hUcrt, "_seterrormode", serrm_t);
        void **p_aexit = GPA(hMsvc, "_aexit_rtn", void **);
        CHECK(p_gdos && p_sdos && p_gterm && p_sterm && p_strerr && p_wcserr && p_serrm && p_aexit && *p_aexit,
              "error/terminate exports");
        struct { uint32_t v; uint32_t guard; } dv = { 0, 0xA5A55A5Au };
        CHECK(p_sdos(1234) == 0 && p_gdos((unsigned long *)&dv.v) == 0 && dv.v == 1234 && dv.guard == 0xA5A55A5Au,
              "_set/_get_doserrno (4-byte LLP64 write)");
        *p_errno() = 7;
        CHECK(p_gdos(NULL) == EINVAL && *p_errno() == 7, "_get_doserrno NULL -> EINVAL, errno kept");
        void *old_t = p_sterm((void *)dummy_terminate);
        CHECK(p_gterm() == (void *)dummy_terminate, "_get_terminate");
        p_sterm(old_t);
        *p_errno() = ENOENT;
        char *se = p_strerr("pfx");
        wchar_t *we = p_wcserr(L"wpfx");
        CHECK(se && strncmp(se, "pfx: ", 5) == 0 && strchr(se, '\n') != NULL, "_strerror: '%s'", se ? se : "");
        CHECK(we && wcsncmp(we, L"wpfx: ", 6) == 0, "__wcserror");
        p_serrm(0);

        /* MBCS: _mbsncpy_s, _mbsncpy_s_l, _mbstrlen_l, _o_mbsnbcmp_l */
        typedef int (__cdecl *mbsncpy_s_t)(unsigned char *, size_t, const unsigned char *, size_t);
        typedef int (__cdecl *mbsncpy_s_l_t)(unsigned char *, size_t, const unsigned char *, size_t, void *);
        typedef size_t (__cdecl *mbstrlen_l_t)(const char *, void *);
        typedef int (__cdecl *mbsnbcmp_l_t)(const unsigned char *, const unsigned char *, size_t, void *);
        typedef void *(__cdecl *cloc_t)(int, const char *);
        typedef void (__cdecl *floc_t)(void *);
        mbsncpy_s_t p_mbsncpy_s = GPA(hUcrt, "_mbsncpy_s", mbsncpy_s_t);
        mbsncpy_s_l_t p_mbsncpy_s_l = GPA(hUcrt, "_mbsncpy_s_l", mbsncpy_s_l_t);
        mbstrlen_l_t p_mbstrlen_l = GPA(hUcrt, "_mbstrlen_l", mbstrlen_l_t);
        mbsnbcmp_l_t p_o_mbsnbcmp_l = GPA(hUcrt, "_o_mbsnbcmp_l", mbsnbcmp_l_t);
        cloc_t p_cloc = GPA(hUcrt, "_create_locale", cloc_t);
        floc_t p_floc = GPA(hUcrt, "_free_locale", floc_t);
        CHECK(p_mbsncpy_s && p_mbsncpy_s_l && p_mbstrlen_l && p_o_mbsnbcmp_l, "MBCS exports");
        unsigned char mdst[16];
        CHECK(p_mbsncpy_s(mdst, sizeof mdst, (const unsigned char *)"hello", 3) == 0 && strcmp((char *)mdst, "hel") == 0, "_mbsncpy_s ASCII");
        CHECK(p_mbsncpy_s(mdst, 3, (const unsigned char *)"hello", (size_t)-1) == 80 /* STRUNCATE */ && strcmp((char *)mdst, "he") == 0, "_mbsncpy_s _TRUNCATE");
        void *loc932 = p_cloc(LC_CTYPE, "Japanese_Japan.932");
        if (loc932) {
            const unsigned char sjis[] = { 0x82, 0xA0, 'X', 0 }; /* 2 chars: Shift-JIS 'あ' + 'X' */
            CHECK(p_mbstrlen_l((const char *)sjis, loc932) == 2, "_mbstrlen_l CP932 == 2");
            CHECK(p_mbsncpy_s_l(mdst, sizeof mdst, sjis, 1, loc932) == 0 && mdst[0] == 0x82 && mdst[1] == 0xA0 && mdst[2] == 0,
                  "_mbsncpy_s_l CP932 1 char");
            CHECK(p_o_mbsnbcmp_l((const unsigned char *)"abc", (const unsigned char *)"abd", 2, loc932) == 0, "_o_mbsnbcmp_l");
            p_floc(loc932);
        }

        /* wctomb_s / _wctomb_s_l / mbsrtowcs_s / wcsrtombs_s / _wdupenv_s / _strto*_l */
        typedef int (__cdecl *wctomb_s_t)(int *, char *, size_t, wchar_t);
        typedef int (__cdecl *wctomb_s_l_t)(int *, char *, size_t, wchar_t, void *);
        typedef int (__cdecl *mbsrtowcs_s_t)(size_t *, wchar_t *, size_t, const char **, size_t, void *);
        typedef int (__cdecl *wcsrtombs_s_t)(size_t *, char *, size_t, const wchar_t **, size_t, void *);
        typedef int (__cdecl *wdupenv_s_t)(wchar_t **, size_t *, const wchar_t *);
        typedef int64_t (__cdecl *strtoi_l_t)(const char *, char **, int, void *);
        typedef uint64_t (__cdecl *strtou_l_t)(const char *, char **, int, void *);
        typedef int64_t (__cdecl *wcstoi_l_t)(const wchar_t *, wchar_t **, int, void *);
        typedef uint64_t (__cdecl *wcstou_l_t)(const wchar_t *, wchar_t **, int, void *);
        wctomb_s_t p_wctomb_s = GPA(hUcrt, "wctomb_s", wctomb_s_t);
        wctomb_s_l_t p_wctomb_s_l = GPA(hUcrt, "_wctomb_s_l", wctomb_s_l_t);
        mbsrtowcs_s_t p_mbsrtowcs_s = GPA(hUcrt, "mbsrtowcs_s", mbsrtowcs_s_t);
        wcsrtombs_s_t p_wcsrtombs_s = GPA(hUcrt, "wcsrtombs_s", wcsrtombs_s_t);
        wdupenv_s_t p_wdupenv_s = GPA(hUcrt, "_wdupenv_s", wdupenv_s_t);
        strtoi_l_t p_strtoll_l = GPA(hUcrt, "_strtoll_l", strtoi_l_t);
        strtoi_l_t p_strtoimax_l = GPA(hUcrt, "_strtoimax_l", strtoi_l_t);
        strtou_l_t p_strtoumax_l = GPA(hUcrt, "_strtoumax_l", strtou_l_t);
        wcstoi_l_t p_wcstoimax_l = GPA(hUcrt, "_wcstoimax_l", wcstoi_l_t);
        wcstou_l_t p_wcstoumax_l = GPA(hUcrt, "_wcstoumax_l", wcstou_l_t);
        CHECK(p_wctomb_s && p_wctomb_s_l && p_mbsrtowcs_s && p_wcsrtombs_s && p_wdupenv_s &&
              p_strtoll_l && p_strtoimax_l && p_strtoumax_l && p_wcstoimax_l && p_wcstoumax_l, "conv/env exports");

        int wlen = 0; char mb[8] = {0};
        CHECK(p_wctomb_s(&wlen, mb, sizeof mb, L'Z') == 0 && wlen == 1 && mb[0] == 'Z', "wctomb_s");
        CHECK(p_wctomb_s_l(&wlen, mb, sizeof mb, L'A', NULL) == 0 && wlen == 1 && mb[0] == 'A', "_wctomb_s_l");
        /* H2: wctomb_s(NULL, 4) -> 0 and length 0, (NULL, 0) -> 0 and length 1 (sweep324 p3.wctomb_s NULL5, NULL0); the _l form was not asked */
        wlen = 99;
        CHECK(p_wctomb_s(&wlen, NULL, 4, L'A') == 0 && wlen == 0, "H2 wctomb_s(NULL, 4) -> 0");
        wlen = 99;
        CHECK(p_wctomb_s_l(&wlen, NULL, 4, L'A', NULL) == EINVAL && wlen == -1, "H2 _wctomb_s_l(NULL, 4) -> EINVAL");
        wlen = 99;
        CHECK(p_wctomb_s(&wlen, NULL, 0, L'A') == 0 && wlen == 1, "H2 wctomb_s(NULL, 0) -> 0");

        const char *msrc = "hello";
        wchar_t wdst[16];
        size_t conv = 0;
        CHECK(p_mbsrtowcs_s(&conv, wdst, 16, &msrc, 15, NULL) == 0 && conv == 6 && msrc == NULL && wcscmp(wdst, L"hello") == 0,
              "mbsrtowcs_s");
        const wchar_t *wsrc = L"world";
        char ndst[16];
        CHECK(p_wcsrtombs_s(&conv, ndst, 16, &wsrc, 15, NULL) == 0 && conv == 6 && wsrc == NULL && strcmp(ndst, "world") == 0,
              "wcsrtombs_s");
        /* H3: exact-fit _TRUNCATE -> 0 with *src==NULL; multi-byte / surrogate boundary -> ERANGE */
        {
            const char *exact_m = "abc";
            CHECK(p_mbsrtowcs_s(&conv, wdst, 4, &exact_m, (size_t)-1, NULL) == 0 && conv == 4 && exact_m == NULL && wcscmp(wdst, L"abc") == 0,
                  "H3 mbsrtowcs_s exact-fit _TRUNCATE");
            const wchar_t *exact_w = L"abc";
            CHECK(p_wcsrtombs_s(&conv, ndst, 4, &exact_w, (size_t)-1, NULL) == 0 && conv == 4 && exact_w == NULL && strcmp(ndst, "abc") == 0,
                  "H3 wcsrtombs_s exact-fit _TRUNCATE");

            typedef char *(__cdecl *sloc_t)(int, const char *);
            sloc_t p_sloc3 = GPA(hUcrt, "setlocale", sloc_t);
            if (p_sloc3 && p_sloc3(LC_CTYPE, ".UTF8")) {
                const wchar_t wmb[] = { L'a', 0x4E2D, 0 }; /* 1 + 3 UTF-8 bytes */
                const wchar_t *wp = wmb;
                ndst[0] = 'X';
                CHECK(p_wcsrtombs_s(&conv, ndst, 3, &wp, 10, NULL) == ERANGE && wp == wmb && ndst[0] == 0 && conv == 0,
                      "H3 wcsrtombs_s multi-byte boundary -> ERANGE");
                const char u8_emoji[] = "a\xF0\x9F\x98\x80"; /* 1 + 2 UTF-16 WCHARs */
                const char *mp = u8_emoji;
                wdst[0] = L'X';
                CHECK(p_mbsrtowcs_s(&conv, wdst, 2, &mp, 10, NULL) == ERANGE && mp == u8_emoji && wdst[0] == 0 && conv == 0,
                      "H3 mbsrtowcs_s surrogate boundary -> ERANGE");
                p_sloc3(LC_CTYPE, "C");
            }
        }

        SetEnvironmentVariableW(L"P456_TEST_VAR", L"Val456");
        wchar_t *envv = NULL; size_t envc = 0;
        CHECK(p_wdupenv_s(&envv, &envc, L"P456_TEST_VAR") == 0 && envv && wcscmp(envv, L"Val456") == 0 && envc == 7, "_wdupenv_s");
        if (envv) GPA(hUcrt, "free", void (__cdecl *)(void *))(envv);

        CHECK(p_strtoll_l("-9876543210", NULL, 10, NULL) == -9876543210LL, "_strtoll_l");
        CHECK(p_strtoimax_l("123456789012", NULL, 10, NULL) == 123456789012LL, "_strtoimax_l");
        CHECK(p_strtoumax_l("0x100000000", NULL, 16, NULL) == 0x100000000ULL, "_strtoumax_l");
        CHECK(p_wcstoimax_l(L"-42", NULL, 10, NULL) == -42LL, "_wcstoimax_l");
        CHECK(p_wcstoumax_l(L"9999999999", NULL, 10, NULL) == 9999999999ULL, "_wcstoumax_l");
    }

    /* ================================================================ 5. File, Drive, DLL, Heap, Scanf, Spawn */
    {
        typedef int (__cdecl *acc_s_t)(const char *, int);
        typedef int (__cdecl *wacc_s_t)(const wchar_t *, int);
        typedef int (__cdecl *chdrv_t)(int);
        typedef char *(__cdecl *gdcwd_t)(int, char *, int);
        typedef unsigned (__cdecl *gdf_t)(unsigned, ms_diskfree_t *);
        typedef intptr_t (__cdecl *ldll_t)(const char *);
        typedef int (__cdecl *udll_t)(intptr_t);
        typedef void *(__cdecl *gdpa_t)(intptr_t, const char *, intptr_t);
        typedef int (__cdecl *hwalk_t)(ms_heapinfo *);
        typedef int (__cdecl *hadd_t)(void *, size_t);
        typedef size_t (__cdecl *gsbh_t)(void);
        typedef int (__cdecl *ssbh_t)(size_t);
        acc_s_t p_acc_s = GPA(hUcrt, "_access_s", acc_s_t);
        wacc_s_t p_wacc_s = GPA(hUcrt, "_waccess_s", wacc_s_t);
        chdrv_t p_chdrv = GPA(hUcrt, "_chdrive", chdrv_t);
        gdcwd_t p_gdcwd = GPA(hUcrt, "_getdcwd", gdcwd_t);
        gdf_t p_gdf = GPA(hUcrt, "_getdiskfree", gdf_t);
        ldll_t p_ldll = GPA(hUcrt, "_loaddll", ldll_t);
        udll_t p_udll = GPA(hUcrt, "_unloaddll", udll_t);
        gdpa_t p_gdpa = GPA(hUcrt, "_getdllprocaddr", gdpa_t);
        hwalk_t p_hwalk = GPA(hUcrt, "_heapwalk", hwalk_t);
        hadd_t p_hadd = GPA(hMsvc, "_heapadd", hadd_t);
        gsbh_t p_gsbh = GPA(hMsvc, "_get_sbh_threshold", gsbh_t);
        ssbh_t p_ssbh = GPA(hMsvc, "_set_sbh_threshold", ssbh_t);
        CHECK(p_acc_s && p_wacc_s && p_chdrv && p_gdcwd && p_gdf && p_ldll && p_udll && p_gdpa && p_hwalk && p_hadd && p_gsbh && p_ssbh,
              "file/drive/dll/heap exports");

        CHECK(p_acc_s(".", 0) == 0 && p_wacc_s(L".", 0) == 0, "_access_s/_waccess_s '.'");
        CHECK(p_acc_s(".", 99) == EINVAL && p_wacc_s(NULL, 0) == EINVAL, "_access_s invalid params");
        CHECK(p_chdrv(99) == -1 && *p_errno() == EACCES, "_chdrive(99) -> -1/EACCES");
        char cwdbuf[MAX_PATH];
        CHECK(p_gdcwd(0, cwdbuf, sizeof cwdbuf) == cwdbuf && cwdbuf[0] != 0, "_getdcwd(0)");
        /* M4: invalid drive -> EACCES; bad buf/size -> EINVAL */
        *p_errno() = 0;
        CHECK(p_gdcwd(17, cwdbuf, sizeof cwdbuf) == NULL && *p_errno() == EACCES, "M4 _getdcwd(17) -> NULL/EACCES");
        *p_errno() = 0;
        CHECK(p_gdcwd(0, cwdbuf, 0) == NULL && *p_errno() == EINVAL, "M4 _getdcwd(buf, 0) -> NULL/EINVAL");
        *p_errno() = 0;
        CHECK(p_gdcwd(0, NULL, -1) == NULL && *p_errno() == EINVAL, "M4 _getdcwd(NULL, -1) -> NULL/EINVAL");
        ms_diskfree_t df = {0, 0, 0, 0};
        CHECK(p_gdf(0, &df) == 0 && df.bytes_per_sector > 0 && df.total_clusters > 0, "_getdiskfree(0)");
        *p_errno() = 0;
        CHECK(p_gdf(99, &df) == ERROR_INVALID_PARAMETER && *p_errno() == EINVAL, "L4 _getdiskfree(99) -> 87/EINVAL");

        intptr_t k32 = p_ldll("kernel32.dll");
        CHECK(k32 != 0 && p_gdpa(k32, "GetTickCount", -1) != NULL && p_gdpa(k32, "GetTickCount", 5) == NULL,
              "_loaddll/_getdllprocaddr");
#ifdef __x86_64__
        CHECK(p_gdpa(k32, NULL, (intptr_t)0x100000001LL) == NULL, "L1 _getdllprocaddr 64-bit out-of-range ordinal -> NULL");
#endif
        CHECK(p_udll(k32) == 0, "_unloaddll");

        ms_heapinfo hi = { NULL, 0, 0 };
        int wr = p_hwalk(&hi);
        CHECK(wr == -2 /* _HEAPOK */ || wr == -5 /* _HEAPEND */, "_heapwalk rc=%d", wr);
        CHECK(p_hadd(&hi, sizeof hi) == -1 && *p_errno() == 40 /* ENOSYS */, "_heapadd -> -1/ENOSYS");
        (void)p_gsbh();
#ifdef __x86_64__
        CHECK(p_ssbh(128) == 0, "_set_sbh_threshold x64 -> 0");
#else
        CHECK(p_ssbh(128) == 1 && p_gsbh() == 128 && p_ssbh(2000) == 0, "_set_sbh_threshold x86");
#endif

        /* scanf variants */
        typedef int (__cdecl *snscanf_l_t)(const char *, size_t, const char *, void *, ...);
        typedef int (__cdecl *snwscanf_s_l_t)(const wchar_t *, size_t, const wchar_t *, void *, ...);
        typedef int (__cdecl *swscanf_s_l_t)(const wchar_t *, const wchar_t *, void *, ...);
        typedef int (__cdecl *fscanf_l_t)(FILE *, const char *, void *, ...);
        typedef int (__cdecl *fwscanf_s_t)(FILE *, const wchar_t *, ...);
        snscanf_l_t p_snscanf_l = GPA(hMsvc, "_snscanf_l", snscanf_l_t);
        snscanf_l_t p_snscanf_s_l = GPA(hMsvc, "_snscanf_s_l", snscanf_l_t);
        snwscanf_s_l_t p_snwscanf_s_l = GPA(hMsvc, "_snwscanf_s_l", snwscanf_s_l_t);
        swscanf_s_l_t p_swscanf_s_l = GPA(hMsvc, "_swscanf_s_l", swscanf_s_l_t);
        fscanf_l_t p_fscanf_l = GPA(hMsvc, "_fscanf_l", fscanf_l_t);
        fwscanf_s_t p_fwscanf_s = GPA(hMsvc, "fwscanf_s", fwscanf_s_t);
        CHECK(p_snscanf_l && p_snscanf_s_l && p_snwscanf_s_l && p_swscanf_s_l && p_fscanf_l && p_fwscanf_s, "scanf exports");

        int a = 0, b = 0; char word[16] = {0}; wchar_t wword[16] = {0};
        CHECK(p_snscanf_l("12345", 3, "%d", NULL, &a) == 1 && a == 123, "_snscanf_l a=%d", a);
        CHECK(p_snscanf_s_l("hello 77", 8, "%s %d", NULL, word, (unsigned)sizeof word, &b) == 2 && strcmp(word, "hello") == 0 && b == 77,
              "_snscanf_s_l");
        CHECK(p_snwscanf_s_l(L"wide 88", 7, L"%s %d", NULL, wword, 16u, &b) == 2 && wcscmp(wword, L"wide") == 0 && b == 88,
              "_snwscanf_s_l");
        CHECK(p_swscanf_s_l(L"ok 99", L"%s %d", NULL, wword, 16u, &b) == 2 && wcscmp(wword, L"ok") == 0 && b == 99,
              "_swscanf_s_l");

        /* _spawnle */
        typedef intptr_t (__cdecl *spawnle_t)(int, const char *, const char *, ...);
        spawnle_t p_spawnle = GPA(hUcrt, "_spawnle", spawnle_t);
        CHECK(p_spawnle != NULL, "_spawnle export");
        char exe[MAX_PATH];
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        const char *envp[] = { "P456_SPAWN_ENV=OK456", NULL };
        intptr_t sp_rc = p_spawnle(0 /* _P_WAIT */, exe, exe, "child_spawn", (const char *)NULL, envp);
        CHECK(sp_rc == 42, "_spawnle rc=%lld", (long long)sp_rc);
    }

    /* ================================================================ 6. C++ exception / RTTI exports from msvcrt */
    {
        typedef ms_cxx_exc *(THISCALL_ATTR *exc_ctor_pp_t)(ms_cxx_exc *, const char *const *);
        typedef const char *(THISCALL_ATTR *exc_what_t)(const ms_cxx_exc *);
        typedef void (THISCALL_ATTR *exc_dtor_t)(ms_cxx_exc *);
        typedef void *(__cdecl *op_new_t)(size_t);
        typedef void (__cdecl *op_del_t)(void *);
#ifdef __x86_64__
        exc_ctor_pp_t p_ctor = GPA(hMsvc, "??0exception@@QEAA@AEBQEBD@Z", exc_ctor_pp_t);
        exc_what_t p_what = GPA(hMsvc, "?what@exception@@UEBAPEBDXZ", exc_what_t);
        exc_dtor_t p_dtor = GPA(hMsvc, "??1exception@@UEAA@XZ", exc_dtor_t);
        op_new_t p_new = GPA(hMsvc, "??2@YAPEAX_K@Z", op_new_t);
        op_del_t p_del = GPA(hMsvc, "??3@YAXPEAX@Z", op_del_t);
#else
        exc_ctor_pp_t p_ctor = GPA(hMsvc, "??0exception@@QAE@ABQBD@Z", exc_ctor_pp_t);
        exc_what_t p_what = GPA(hMsvc, "?what@exception@@UBEPBDXZ", exc_what_t);
        exc_dtor_t p_dtor = GPA(hMsvc, "??1exception@@UAE@XZ", exc_dtor_t);
        op_new_t p_new = GPA(hMsvc, "??2@YAPAXI@Z", op_new_t);
        op_del_t p_del = GPA(hMsvc, "??3@YAXPAX@Z", op_del_t);
#endif
        CHECK(p_ctor && p_what && p_dtor && p_new && p_del, "msvcrt C++ exports");
        if (p_ctor && p_what && p_dtor) {
            ms_cxx_exc e;
            const char *msg = "hello_exc";
            p_ctor(&e, &msg);
            CHECK(strcmp(p_what(&e), "hello_exc") == 0, "exception::what()");
            p_dtor(&e);
        }
        if (p_new && p_del) {
            void *p = p_new(64);
            CHECK(p != NULL, "operator new(64)");
            p_del(p);
        }
    }

    if (g_fails) {
        fprintf(stderr, "P3_CRT_456 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("P3_CRT_456 OK\n");
    return 0;
}
