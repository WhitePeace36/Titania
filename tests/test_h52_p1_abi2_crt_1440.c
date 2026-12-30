/*
 * Regression test for Hunt 52 P1 fixes:
 *  - H52-ABI-02: Non-LAA i386 < 2 GiB backing for ALL remaining non-code TT_EXPORTS data globals
 *    across msvcrt, ucrtbase, dplayx, aclui, kernelbase, ntdll, rpcrt4, win32u, gdi32,
 *    winsqlite3, wpcap, odbc32, and wdscore, unified with their accessors, plus msvcrt
 *    __doserrno / asctime / _wasctime / _ctime* / _wctime* / strerror / _strerror < 2 GiB TLS.
 *  - H52-PRF-02: _itoa/_ultoa/_i64toa/_ui64toa/_itow* (+ *_s) correctness.
 *  - H52-AV-06: wpcap handle/list/bpf/sendqueue and wdscore collection allocation/free paths.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static void *check_data_sym(HMODULE hm, const char *dll, const char *sym)
{
    void *p = (void *)GetProcAddress(hm, sym);
    CHECK(p != NULL, "%s!%s returned NULL", dll, sym);
#ifndef __x86_64__
    if (p) {
        CHECK((uintptr_t)p < 0x80000000u, "%s!%s = %p >= 2 GiB on i386", dll, sym, p);
    }
#endif
    return p;
}

static void check_low_ptr(const void *p, const char *label)
{
    CHECK(p != NULL, "%s returned NULL", label);
#ifndef __x86_64__
    if (p) {
        CHECK((uintptr_t)p < 0x80000000u, "%s = %p >= 2 GiB on i386", label, p);
    }
#endif
}

struct ms_tm_test { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };

typedef ULONG *(__cdecl *p_doserrno_fn)(void);
typedef int (__cdecl *get_doserrno_fn)(ULONG *);
typedef int (__cdecl *set_doserrno_fn)(ULONG);
typedef char *(__cdecl *asctime_fn)(const struct ms_tm_test *);
typedef WCHAR *(__cdecl *wasctime_fn)(const struct ms_tm_test *);
typedef char *(__cdecl *ctime64_fn)(const int64_t *);
typedef char *(__cdecl *ctime32_fn)(const int32_t *);
typedef WCHAR *(__cdecl *wctime64_fn)(const int64_t *);
typedef WCHAR *(__cdecl *wctime32_fn)(const int32_t *);
typedef char *(__cdecl *strerror_fn)(int);
typedef char *(__cdecl *pstrerror_fn)(const char *);

struct TlsWorkerCtx {
    HMODULE hmsv;
    HMODULE hucr;
    int fails;
};

static DWORD WINAPI tls_worker_proc(LPVOID arg)
{
    struct TlsWorkerCtx *ctx = (struct TlsWorkerCtx *)arg;
    p_doserrno_fn fn_dos = (p_doserrno_fn)GetProcAddress(ctx->hmsv, "__doserrno");
    set_doserrno_fn fn_set = (set_doserrno_fn)GetProcAddress(ctx->hmsv, "_set_doserrno");
    get_doserrno_fn fn_get = (get_doserrno_fn)GetProcAddress(ctx->hmsv, "_get_doserrno");
    asctime_fn fn_asc = (asctime_fn)GetProcAddress(ctx->hmsv, "asctime");
    wasctime_fn fn_wasc = (wasctime_fn)GetProcAddress(ctx->hmsv, "_wasctime");
    pstrerror_fn fn_pstr = (pstrerror_fn)GetProcAddress(ctx->hmsv, "_strerror");
    if (!fn_dos || !fn_set || !fn_get || !fn_asc || !fn_wasc || !fn_pstr) {
        ctx->fails++;
        return 1;
    }
    ULONG *pd = fn_dos();
    if (!pd) { ctx->fails++; return 1; }
#ifndef __x86_64__
    if ((uintptr_t)pd >= 0x80000000u) ctx->fails++;
#endif
    fn_set(0x1234u);
    ULONG got = 0;
    if (*pd != 0x1234u || fn_get(&got) != 0 || got != 0x1234u) ctx->fails++;

    struct ms_tm_test tm0 = { 5, 10, 12, 15, 0, 125, 3, 14, 0 };
    char *as = fn_asc(&tm0);
    WCHAR *was = fn_wasc(&tm0);
    char *ps = fn_pstr("thr");
    if (!as || !was || !ps) ctx->fails++;
#ifndef __x86_64__
    if (as && (uintptr_t)as >= 0x80000000u) ctx->fails++;
    if (was && (uintptr_t)was >= 0x80000000u) ctx->fails++;
    if (ps && (uintptr_t)ps >= 0x80000000u) ctx->fails++;
#endif
    return 0;
}

static void test_msvcrt_and_ucrt(void)
{
    HMODULE hmsv = LoadLibraryA("msvcrt.dll");
    HMODULE hucr = LoadLibraryA("ucrtbase.dll");
    CHECK(hmsv && hucr, "LoadLibrary msvcrt/ucrtbase");
    if (!hmsv || !hucr) return;

    typedef int *(__cdecl *p_int_fn)(void);
    typedef unsigned *(__cdecl *p_uint_fn)(void);
    typedef char **(__cdecl *p_cstr_fn)(void);
    typedef WCHAR **(__cdecl *p_wstr_fn)(void);
    typedef char ***(__cdecl *p_cvec_fn)(void);
    typedef WCHAR ***(__cdecl *p_wvec_fn)(void);
    typedef WORD **(__cdecl *p_wordp_fn)(void);
    typedef const WORD *(__cdecl *pwctype_fn)(void);
    typedef unsigned char *(__cdecl *p_uchar_fn)(void);
    typedef int (__cdecl *setmbcp_fn)(int);
    typedef int (__cdecl *get_uint_fn)(unsigned *);

    /* 1. All 23 msvcrt data globals + accessor unity */
    int *mb_max = (int *)check_data_sym(hmsv, "msvcrt", "__mb_cur_max");
    p_int_fn p_mb_max = (p_int_fn)GetProcAddress(hmsv, "__p___mb_cur_max");
    if (p_mb_max) CHECK(mb_max == p_mb_max(), "__mb_cur_max unity");

    void **aexit = (void **)check_data_sym(hmsv, "msvcrt", "_aexit_rtn");
    if (aexit) CHECK(*aexit != NULL, "_aexit_rtn NULL");

    WORD **pwct = (WORD **)check_data_sym(hmsv, "msvcrt", "_pwctype");
    WORD **pct = (WORD **)check_data_sym(hmsv, "msvcrt", "_pctype");
    WORD *ct_tab = (WORD *)check_data_sym(hmsv, "msvcrt", "_ctype");
    WORD *wct_tab = (WORD *)check_data_sym(hmsv, "msvcrt", "_wctype");
    p_wordp_fn p_pct = (p_wordp_fn)GetProcAddress(hmsv, "__p__pctype");
    p_wordp_fn p_pwct = (p_wordp_fn)GetProcAddress(hmsv, "__p__pwctype");
    pwctype_fn fn_pwct = (pwctype_fn)GetProcAddress(hmsv, "__pwctype_func");
    if (p_pct) CHECK(pct == p_pct(), "_pctype unity");
    if (p_pwct) CHECK(pwct == p_pwct(), "_pwctype unity");
    if (pct) check_low_ptr(*pct, "*_pctype");
    if (pwct) check_low_ptr(*pwct, "*_pwctype");
    if (pwct && fn_pwct) CHECK(*pwct == fn_pwct(), "_pwctype == __pwctype_func()");
    if (ct_tab && pct) CHECK(*pct == ct_tab + 1, "*_pctype == _ctype + 1");
    if (wct_tab && pwct) CHECK(*pwct == wct_tab + 1, "*_pwctype == _wctype + 1");

    /* Verify direct data exports _pctype & __mb_cur_max update synchronously on setlocale(".UTF8") without __p__* */
    typedef char *(__cdecl *setloc_fn)(int, const char *);
    setloc_fn fn_setloc = (setloc_fn)GetProcAddress(hmsv, "setlocale");
    if (fn_setloc && mb_max && pct) {
        if (fn_setloc(0 /* LC_ALL */, ".UTF8") != NULL) {
            CHECK(*mb_max == 4, "direct __mb_cur_max after setlocale(.UTF8) = %d (expected 4)", *mb_max);
            check_low_ptr(*pct, "*_pctype after setlocale(.UTF8)");
            CHECK((*pct)[0xC2] & 0x8000u, "*_pctype[0xC2] lead bit after setlocale(.UTF8)");
            fn_setloc(0 /* LC_ALL */, "C");
            CHECK(*mb_max == 1, "direct __mb_cur_max after restore C = %d", *mb_max);
            check_low_ptr(*pct, "*_pctype after restore C");
        }
    }

    unsigned *winver = (unsigned *)check_data_sym(hmsv, "msvcrt", "_winver");
    unsigned *winmaj = (unsigned *)check_data_sym(hmsv, "msvcrt", "_winmajor");
    unsigned *winmin = (unsigned *)check_data_sym(hmsv, "msvcrt", "_winminor");
    unsigned *osver  = (unsigned *)check_data_sym(hmsv, "msvcrt", "_osver");
    unsigned *osplat = (unsigned *)check_data_sym(hmsv, "msvcrt", "_osplatform");
    p_uint_fn p_wv = (p_uint_fn)GetProcAddress(hmsv, "__p__winver");
    p_uint_fn p_wmaj = (p_uint_fn)GetProcAddress(hmsv, "__p__winmajor");
    p_uint_fn p_wmin = (p_uint_fn)GetProcAddress(hmsv, "__p__winminor");
    p_uint_fn p_osv = (p_uint_fn)GetProcAddress(hmsv, "__p__osver");
    get_uint_fn g_osplat = (get_uint_fn)GetProcAddress(hmsv, "_get_osplatform");
    if (p_wv) CHECK(winver == p_wv(), "_winver unity");
    if (p_wmaj) CHECK(winmaj == p_wmaj(), "_winmajor unity");
    if (p_wmin) CHECK(winmin == p_wmin(), "_winminor unity");
    if (p_osv) CHECK(osver == p_osv(), "_osver unity");
    if (osplat && g_osplat) {
        unsigned v = 0;
        CHECK(g_osplat(&v) == 0 && v == *osplat && v == 2u, "_osplatform=%u", v);
    }

    char **pgm = (char **)check_data_sym(hmsv, "msvcrt", "_pgmptr");
    WCHAR **wpgm = (WCHAR **)check_data_sym(hmsv, "msvcrt", "_wpgmptr");
    p_cstr_fn p_pgm = (p_cstr_fn)GetProcAddress(hmsv, "__p__pgmptr");
    p_wstr_fn p_wpgm = (p_wstr_fn)GetProcAddress(hmsv, "__p__wpgmptr");
    if (p_pgm) { CHECK(pgm == p_pgm(), "_pgmptr unity"); check_low_ptr(*pgm, "*_pgmptr"); }
    if (p_wpgm) { CHECK(wpgm == p_wpgm(), "_wpgmptr unity"); check_low_ptr(*wpgm, "*_wpgmptr"); }

    double *hugep = (double *)check_data_sym(hmsv, "msvcrt", "_HUGE");
    if (hugep) CHECK(*hugep > 1e300, "_HUGE not huge");

    char ***ienv = (char ***)check_data_sym(hmsv, "msvcrt", "__initenv");
    WCHAR ***wienv = (WCHAR ***)check_data_sym(hmsv, "msvcrt", "__winitenv");
    char ***envp = (char ***)check_data_sym(hmsv, "msvcrt", "_environ");
    WCHAR ***wenvp = (WCHAR ***)check_data_sym(hmsv, "msvcrt", "_wenviron");
    p_cvec_fn p_ienv = (p_cvec_fn)GetProcAddress(hmsv, "__p___initenv");
    p_wvec_fn p_wienv = (p_wvec_fn)GetProcAddress(hmsv, "__p___winitenv");
    p_cvec_fn p_env = (p_cvec_fn)GetProcAddress(hmsv, "__p__environ");
    p_wvec_fn p_wenv = (p_wvec_fn)GetProcAddress(hmsv, "__p__wenviron");
    if (p_ienv) CHECK(ienv == p_ienv(), "__initenv unity");
    if (p_wienv) CHECK(wienv == p_wienv(), "__winitenv unity");
    if (p_env) { CHECK(envp == p_env(), "_environ unity"); check_low_ptr(*envp, "*_environ"); }
    if (p_wenv) CHECK(wenvp == p_wenv(), "_wenviron unity");

    int *p_argc_d = (int *)check_data_sym(hmsv, "msvcrt", "__argc");
    char ***p_argv_d = (char ***)check_data_sym(hmsv, "msvcrt", "__argv");
    WCHAR ***p_wargv_d = (WCHAR ***)check_data_sym(hmsv, "msvcrt", "__wargv");
    char **p_acmd_d = (char **)check_data_sym(hmsv, "msvcrt", "_acmdln");
    WCHAR **p_wcmd_d = (WCHAR **)check_data_sym(hmsv, "msvcrt", "_wcmdln");
    p_int_fn p_argc = (p_int_fn)GetProcAddress(hmsv, "__p___argc");
    p_cvec_fn p_argv = (p_cvec_fn)GetProcAddress(hmsv, "__p___argv");
    p_wvec_fn p_wargv = (p_wvec_fn)GetProcAddress(hmsv, "__p___wargv");
    p_cstr_fn p_acmd = (p_cstr_fn)GetProcAddress(hmsv, "__p__acmdln");
    p_wstr_fn p_wcmd = (p_wstr_fn)GetProcAddress(hmsv, "__p__wcmdln");
    if (p_argc) CHECK(p_argc_d == p_argc() && *p_argc_d >= 1, "__argc unity");
    if (p_argv) {
        CHECK(p_argv_d == p_argv(), "__argv unity");
        check_low_ptr(*p_argv_d, "*__argv");
        if (*p_argv_d) check_low_ptr((*p_argv_d)[0], "__argv[0]");
    }
    if (p_wargv) {
        CHECK(p_wargv_d == p_wargv(), "__wargv unity");
        check_low_ptr(*p_wargv_d, "*__wargv");
        if (*p_wargv_d) check_low_ptr((*p_wargv_d)[0], "__wargv[0]");
    }
    if (p_acmd) { CHECK(p_acmd_d == p_acmd(), "_acmdln unity"); check_low_ptr(*p_acmd_d, "*_acmdln"); }
    if (p_wcmd) { CHECK(p_wcmd_d == p_wcmd(), "_wcmdln unity"); check_low_ptr(*p_wcmd_d, "*_wcmdln"); }

    /* UCRT __p___argc / __p___argv / __p___wargv */
    p_int_fn u_argc = (p_int_fn)GetProcAddress(hucr, "__p___argc");
    p_cvec_fn u_argv = (p_cvec_fn)GetProcAddress(hucr, "__p___argv");
    p_wvec_fn u_wargv = (p_wvec_fn)GetProcAddress(hucr, "__p___wargv");
    if (u_argc) check_low_ptr(u_argc(), "ucrtbase!__p___argc()");
    if (u_argv) check_low_ptr(u_argv(), "ucrtbase!__p___argv()");
    if (u_wargv) check_low_ptr(u_wargv(), "ucrtbase!__p___wargv()");

    /* _sys_nerr, _sys_errlist, strerror, _strerror */
    int *snerr = (int *)check_data_sym(hmsv, "msvcrt", "_sys_nerr");
    char **selist = (char **)check_data_sym(hmsv, "msvcrt", "_sys_errlist");
    p_int_fn p_snerr = (p_int_fn)GetProcAddress(hmsv, "__sys_nerr");
    p_cstr_fn p_selist = (p_cstr_fn)GetProcAddress(hmsv, "__sys_errlist");
    if (p_snerr) CHECK(snerr == p_snerr() && *snerr == 43, "_sys_nerr unity=%d", snerr ? *snerr : -1);
    if (p_selist) CHECK(selist == p_selist(), "_sys_errlist unity");
    if (selist) {
        for (int i = 0; i <= 43; i++) check_low_ptr(selist[i], "_sys_errlist[i]");
        CHECK(strcmp(selist[2], "No such file or directory") == 0, "_sys_errlist[2]=%s", selist[2]);
    }
    strerror_fn m_strerr = (strerror_fn)GetProcAddress(hmsv, "strerror");
    strerror_fn u_strerr = (strerror_fn)GetProcAddress(hucr, "strerror");
    pstrerror_fn m_pstrerr = (pstrerror_fn)GetProcAddress(hmsv, "_strerror");
    pstrerror_fn u_pstrerr = (pstrerror_fn)GetProcAddress(hucr, "_strerror");
    if (m_strerr) {
        check_low_ptr(m_strerr(2), "msvcrt!strerror(2)");
        check_low_ptr(m_strerr(999), "msvcrt!strerror(999)");
    }
    if (u_strerr) {
        char *p100 = u_strerr(100);
        check_low_ptr(p100, "ucrtbase!strerror(100)");
        if (p100) CHECK(strcmp(p100, "address in use") == 0, "ucrt strerror(100)=%s", p100);
        check_low_ptr(u_strerr(999), "ucrtbase!strerror(999)");
    }
    if (m_pstrerr) check_low_ptr(m_pstrerr("pfx"), "msvcrt!_strerror");
    if (u_pstrerr) check_low_ptr(u_pstrerr("pfx"), "ucrtbase!_strerror");

    /* __doserrno + asctime/_wasctime/_ctime* + worker thread TLS cleanup */
    p_doserrno_fn fn_dos = (p_doserrno_fn)GetProcAddress(hmsv, "__doserrno");
    set_doserrno_fn fn_sdos = (set_doserrno_fn)GetProcAddress(hmsv, "_set_doserrno");
    get_doserrno_fn fn_gdos = (get_doserrno_fn)GetProcAddress(hmsv, "_get_doserrno");
    if (fn_dos && fn_sdos && fn_gdos) {
        ULONG *pd = fn_dos();
        check_low_ptr(pd, "msvcrt!__doserrno()");
        ULONG orig = pd ? *pd : 0;
        ULONG got = 0;
        CHECK(fn_sdos(0x5678u) == 0 && pd && *pd == 0x5678u && fn_gdos(&got) == 0 && got == 0x5678u, "__doserrno unity");
        fn_sdos(orig);
    }
    struct ms_tm_test tm1 = { 0, 30, 14, 5, 6, 125, 6, 185, 0 };
    int64_t t64 = 1700000000LL;
    int32_t t32 = 1700000000;
    asctime_fn m_asc = (asctime_fn)GetProcAddress(hmsv, "asctime");
    wasctime_fn m_wasc = (wasctime_fn)GetProcAddress(hmsv, "_wasctime");
    ctime64_fn m_c64 = (ctime64_fn)GetProcAddress(hmsv, "_ctime64");
    ctime32_fn m_c32 = (ctime32_fn)GetProcAddress(hmsv, "_ctime32");
    wctime64_fn m_wc64 = (wctime64_fn)GetProcAddress(hmsv, "_wctime64");
    wctime32_fn m_wc32 = (wctime32_fn)GetProcAddress(hmsv, "_wctime32");
    asctime_fn u_asc = (asctime_fn)GetProcAddress(hucr, "asctime");
    wasctime_fn u_wasc = (wasctime_fn)GetProcAddress(hucr, "_wasctime");
    if (m_asc) check_low_ptr(m_asc(&tm1), "msvcrt!asctime");
    if (m_wasc) check_low_ptr(m_wasc(&tm1), "msvcrt!_wasctime");
    if (m_c64) check_low_ptr(m_c64(&t64), "msvcrt!_ctime64");
    if (m_c32) check_low_ptr(m_c32(&t32), "msvcrt!_ctime32");
    if (m_wc64) check_low_ptr(m_wc64(&t64), "msvcrt!_wctime64");
    if (m_wc32) check_low_ptr(m_wc32(&t32), "msvcrt!_wctime32");
    if (u_asc) check_low_ptr(u_asc(&tm1), "ucrtbase!asctime");
    if (u_wasc) check_low_ptr(u_wasc(&tm1), "ucrtbase!_wasctime");

    struct TlsWorkerCtx wctx = { hmsv, hucr, 0 };
    HANDLE hth = CreateThread(NULL, 0, tls_worker_proc, &wctx, 0, NULL);
    CHECK(hth != NULL, "CreateThread tls_worker");
    if (hth) {
        WaitForSingleObject(hth, INFINITE);
        CloseHandle(hth);
        CHECK(wctx.fails == 0, "tls_worker fails=%d", wctx.fails);
    }

    /* 2. MBCS _mbctype / _mbcasemap + __p__* unity + _setmbcp sync */
    unsigned char *mbct = (unsigned char *)check_data_sym(hmsv, "msvcrt", "_mbctype");
    unsigned char *mbcm = (unsigned char *)check_data_sym(hmsv, "msvcrt", "_mbcasemap");
    p_uchar_fn p_mbct = (p_uchar_fn)GetProcAddress(hmsv, "__p__mbctype");
    p_uchar_fn p_mbcm = (p_uchar_fn)GetProcAddress(hmsv, "__p__mbcasemap");
    setmbcp_fn fn_setmbcp = (setmbcp_fn)GetProcAddress(hmsv, "_setmbcp");
    if (p_mbct) CHECK(mbct == p_mbct(), "_mbctype unity");
    if (p_mbcm) CHECK(mbcm == p_mbcm(), "_mbcasemap unity");
    if (mbct && fn_setmbcp) {
        CHECK(fn_setmbcp(932) == 0, "_setmbcp(932)");
        CHECK((mbct[0x81 + 1] & 0x04) != 0, "_mbctype[0x81+1] lead bit after _setmbcp(932)");
        fn_setmbcp(-3);
    }

    /* 3. _adjust_fdiv (i386-only in Win11 msvcrt EAT) + __dcrt_initial_narrow_environment + H52-PRF-02 _itoa* family */
#ifndef __x86_64__
    int *afdiv = (int *)check_data_sym(hmsv, "msvcrt", "_adjust_fdiv");
    if (afdiv) CHECK(*afdiv == 0, "_adjust_fdiv=%d", *afdiv);
#endif
    char ***dcrt_env = (char ***)check_data_sym(hucr, "ucrtbase", "__dcrt_initial_narrow_environment");
    if (dcrt_env) check_low_ptr(*dcrt_env, "*__dcrt_initial_narrow_environment");

    typedef char *(__cdecl *itoa_fn)(int, char *, int);
    typedef int (__cdecl *itoa_s_fn)(int, char *, size_t, int);
    typedef char *(__cdecl *i64toa_fn)(int64_t, char *, int);
    typedef WCHAR *(__cdecl *ui64tow_fn)(uint64_t, WCHAR *, int);
    itoa_fn fn_itoa = (itoa_fn)GetProcAddress(hmsv, "_itoa");
    itoa_s_fn fn_itoa_s = (itoa_s_fn)GetProcAddress(hmsv, "_itoa_s");
    i64toa_fn fn_i64toa = (i64toa_fn)GetProcAddress(hmsv, "_i64toa");
    ui64tow_fn fn_ui64tow = (ui64tow_fn)GetProcAddress(hmsv, "_ui64tow");
    if (fn_itoa && fn_itoa_s && fn_i64toa && fn_ui64tow) {
        char buf[68]; WCHAR wbuf[68];
        CHECK(strcmp(fn_itoa(-42, buf, 10), "-42") == 0, "_itoa(-42,10)=%s", buf);
        CHECK(fn_itoa_s(255, buf, sizeof(buf), 16) == 0 && strcmp(buf, "ff") == 0, "_itoa_s(255,16)=%s", buf);
        CHECK(strcmp(fn_i64toa(-1234567890123LL, buf, 10), "-1234567890123") == 0, "_i64toa=%s", buf);
        fn_ui64tow(0x123456789ULL, wbuf, 16);
        CHECK(wcscmp(wbuf, L"123456789") == 0, "_ui64tow mismatch");
    }

    /* 4. msvcrt_cxx & vcruntime vftables (??_7type_info@@6B@ is non-EAT in Win11 msvcrt, exported by msvcr71/msvcr120) */
    static const char *const cxx_syms[] = {
        "??_7exception@@6B@", "??_7bad_cast@@6B@", "??_7bad_typeid@@6B@",
        "??_7__non_rtti_object@@6B@"
    };
    for (size_t i = 0; i < sizeof(cxx_syms) / sizeof(cxx_syms[0]); i++) {
        void **vt = (void **)check_data_sym(hmsv, "msvcrt", cxx_syms[i]);
#ifndef __x86_64__
        if (vt) check_low_ptr(vt[-1], "cxx vtable locator");
#else
        (void)vt;
#endif
    }
    HMODULE hm71 = LoadLibraryA("msvcr71.dll");
    if (hm71) {
        void **tivt = (void **)check_data_sym(hm71, "msvcr71", "??_7type_info@@6B@");
#ifndef __x86_64__
        if (tivt) check_low_ptr(tivt[-1], "type_info vtable locator");
#else
        (void)tivt;
#endif
        FreeLibrary(hm71);
    }
}

static void test_other_modules(void)
{
    /* dplayx: gdwDPlaySPRefCount & #6 */
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    CHECK(hdp != NULL, "LoadLibrary(dplayx.dll)");
    if (hdp) {
        DWORD *r1 = (DWORD *)check_data_sym(hdp, "dplayx", "gdwDPlaySPRefCount");
        DWORD *r2 = (DWORD *)GetProcAddress(hdp, (LPCSTR)(uintptr_t)6);
        check_low_ptr(r2, "dplayx!#6");
        CHECK(r1 == r2, "dplayx gdwDPlaySPRefCount != #6 (%p vs %p)", r1, r2);
        FreeLibrary(hdp);
    }

    /* aclui: IID_ISecurityInformation */
    HMODULE hacl = LoadLibraryA("aclui.dll");
    CHECK(hacl != NULL, "LoadLibrary(aclui.dll)");
    if (hacl) {
        GUID *g = (GUID *)check_data_sym(hacl, "aclui", "IID_ISecurityInformation");
        if (g) CHECK(g->Data1 == 0x965FC360u, "IID_ISecurityInformation Data1=0x%08lx", (unsigned long)g->Data1);
        FreeLibrary(hacl);
    }

    /* kernelbase: __argc, __wargv (non-EAT on Win11 i386) + KernelbasePostInit */
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    CHECK(hkb != NULL, "GetModuleHandle(kernelbase.dll)");
    if (hkb) {
        typedef BOOL (WINAPI *kbpi_fn)(void);
        kbpi_fn fn_pi = (kbpi_fn)GetProcAddress(hkb, "KernelbasePostInit");
        if (fn_pi) CHECK(fn_pi() != 0, "KernelbasePostInit");
#ifdef __x86_64__
        int *ka = (int *)check_data_sym(hkb, "kernelbase", "__argc");
        WCHAR ***kw = (WCHAR ***)check_data_sym(hkb, "kernelbase", "__wargv");
        if (ka) CHECK(*ka >= 1, "kernelbase!__argc=%d", *ka);
        if (kw) check_low_ptr(*kw, "*kernelbase!__wargv");
#endif
    }

    /* ntdll: KiUserInvertedFunctionTable, RtlNtdllName, RtlpScpCfgNtdllExports (non-EAT on Win11 i386) */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll.dll)");
#ifdef __x86_64__
    if (hnt) {
        ULONG *inv = (ULONG *)check_data_sym(hnt, "ntdll", "KiUserInvertedFunctionTable");
        if (inv) CHECK(inv[1] == 512u, "KiUserInvertedFunctionTable.MaximumSize=%lu", (unsigned long)inv[1]);
        struct { USHORT Length, MaximumLength; WCHAR *Buffer; } *rnm =
            check_data_sym(hnt, "ntdll", "RtlNtdllName");
        if (rnm) {
            check_low_ptr(rnm->Buffer, "RtlNtdllName.Buffer");
            CHECK(rnm->Length == 18 && rnm->Buffer && wcscmp(rnm->Buffer, L"ntdll.dll") == 0, "RtlNtdllName content");
        }
        check_data_sym(hnt, "ntdll", "RtlpScpCfgNtdllExports");
    }
#endif

    /* rpcrt4: 8 NDR tables unified with accessors */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (hrpc) {
        ULONG *tflags = (ULONG *)check_data_sym(hrpc, "rpcrt4", "NdrTypeFlags");
        unsigned char *talign = (unsigned char *)check_data_sym(hrpc, "rpcrt4", "SimpleTypeAlignment");
        unsigned char *tbsz = (unsigned char *)check_data_sym(hrpc, "rpcrt4", "SimpleTypeBufferSize");
        unsigned char *tmsz = (unsigned char *)check_data_sym(hrpc, "rpcrt4", "SimpleTypeMemorySize");
        check_data_sym(hrpc, "rpcrt4", "pfnFreeRoutines");
        check_data_sym(hrpc, "rpcrt4", "pfnMarshallRoutines");
        check_data_sym(hrpc, "rpcrt4", "pfnSizeRoutines");
        check_data_sym(hrpc, "rpcrt4", "pfnUnmarshallRoutines");
        typedef unsigned char (WINAPI *ndr_u8_fn)(unsigned char);
        typedef ULONG (WINAPI *ndr_ul_fn)(unsigned char);
        ndr_u8_fn fn_al = (ndr_u8_fn)GetProcAddress(hrpc, "NdrGetSimpleTypeBufferAlignment");
        ndr_u8_fn fn_bs = (ndr_u8_fn)GetProcAddress(hrpc, "NdrGetSimpleTypeBufferSize");
        ndr_u8_fn fn_ms = (ndr_u8_fn)GetProcAddress(hrpc, "NdrGetSimpleTypeMemorySize");
        ndr_ul_fn fn_fl = (ndr_ul_fn)GetProcAddress(hrpc, "NdrGetTypeFlags");
        if (talign && fn_al) CHECK(talign[0x08] == 3 && fn_al(0x08) == 3, "NDR FC_LONG align");
        if (tbsz && fn_bs) CHECK(tbsz[0x08] == 4 && fn_bs(0x08) == 4, "NDR FC_LONG bsz");
        if (tmsz && fn_ms) CHECK(tmsz[0x08] == 4 && fn_ms(0x08) == 4, "NDR FC_LONG msz");
        if (tflags && fn_fl) CHECK(tflags[0x08] == 1u && fn_fl(0x08) == 1u, "NDR FC_LONG flags");
        FreeLibrary(hrpc);
    }

    /* win32u: gDispatchTableValues */
    HMODULE hw32u = LoadLibraryA("win32u.dll");
    CHECK(hw32u != NULL, "LoadLibrary(win32u.dll)");
    if (hw32u) {
        uint32_t *dt = (uint32_t *)check_data_sym(hw32u, "win32u", "gDispatchTableValues");
        if (dt) {
            uint32_t orig = dt[0];
            dt[0] = 0xCAFEBABEu;
            CHECK(dt[0] == 0xCAFEBABEu, "gDispatchTableValues rw");
            dt[0] = orig;
        }
        FreeLibrary(hw32u);
    }

    /* gdi32: LpkEditControl unified with LpkGetEditControl */
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "LoadLibrary(gdi32.dll)");
    if (hgdi) {
        void *lec = check_data_sym(hgdi, "gdi32", "LpkEditControl");
        typedef void *(WINAPI *lpk_get_fn)(void);
        lpk_get_fn fn_lpk = (lpk_get_fn)GetProcAddress(hgdi, "LpkGetEditControl");
        if (fn_lpk) {
            void *got = fn_lpk();
            check_low_ptr(got, "gdi32!LpkGetEditControl()");
#ifndef __x86_64__
            CHECK(lec == got, "LpkEditControl (%p) != LpkGetEditControl() (%p)", lec, got);
#endif
        }
    }

    /* winsqlite3: 5 data globals + sqlite3_win32_set_directory8 sync */
    HMODULE hsq = LoadLibraryA("winsqlite3.dll");
    CHECK(hsq != NULL, "LoadLibrary(winsqlite3.dll)");
    if (hsq) {
        check_data_sym(hsq, "winsqlite3", "sqlite3_data_directory");
        check_data_sym(hsq, "winsqlite3", "sqlite3_fts3_may_be_corrupt");
        char **tdir = (char **)check_data_sym(hsq, "winsqlite3", "sqlite3_temp_directory");
        char *ver = (char *)check_data_sym(hsq, "winsqlite3", "sqlite3_version");
        check_data_sym(hsq, "winsqlite3", "sqlite3_unsupported_selecttrace");
        if (ver) CHECK(ver[0] >= '3' && ver[1] == '.', "sqlite3_version=%s", ver);
        typedef int (WINAPI *set_dir8_fn)(DWORD, const char *);
        set_dir8_fn fn_sd8 = (set_dir8_fn)GetProcAddress(hsq, "sqlite3_win32_set_directory8");
        if (fn_sd8 && tdir) {
            CHECK(fn_sd8(2, "C:\\temp") == 0 && *tdir != NULL && strcmp(*tdir, "C:\\temp") == 0, "sqlite3_temp_directory sync");
            check_low_ptr(*tdir, "*sqlite3_temp_directory");
            fn_sd8(2, NULL);
        }
        FreeLibrary(hsq);
    }

    /* wpcap: eproto_db (+ strings), pcap_version, and hash-insert paths */
    HMODULE hpc = LoadLibraryA("wpcap.dll");
    CHECK(hpc != NULL, "LoadLibrary(wpcap.dll)");
    if (hpc) {
        struct { const char *s; unsigned short p; } *edb = check_data_sym(hpc, "wpcap", "eproto_db");
        char *pver = (char *)check_data_sym(hpc, "wpcap", "pcap_version");
        if (pver) CHECK(strstr(pver, "pcap") != NULL, "pcap_version=%s", pver);
        if (edb) {
            int cnt = 0;
            for (int i = 0; edb[i].s != NULL && i < 64; i++) {
                check_low_ptr(edb[i].s, "eproto_db[i].s");
                cnt++;
            }
            CHECK(cnt >= 15, "eproto_db count=%d", cnt);
        }
        typedef void *(__cdecl *open_dead_fn)(int, int);
        typedef void (__cdecl *close_fn)(void *);
        typedef int (__cdecl *list_dlt_fn)(void *, int **);
        typedef void (__cdecl *free_dlt_fn)(int *);
        typedef void *(__cdecl *sq_alloc_fn)(uint32_t);
        typedef void (__cdecl *sq_free_fn)(void *);
        open_dead_fn fn_od = (open_dead_fn)GetProcAddress(hpc, "pcap_open_dead");
        close_fn fn_cl = (close_fn)GetProcAddress(hpc, "pcap_close");
        list_dlt_fn fn_ld = (list_dlt_fn)GetProcAddress(hpc, "pcap_list_datalinks");
        free_dlt_fn fn_fd = (free_dlt_fn)GetProcAddress(hpc, "pcap_free_datalinks");
        sq_alloc_fn fn_sqa = (sq_alloc_fn)GetProcAddress(hpc, "pcap_sendqueue_alloc");
        sq_free_fn fn_sqf = (sq_free_fn)GetProcAddress(hpc, "pcap_sendqueue_destroy");
        if (fn_od && fn_cl && fn_ld && fn_fd && fn_sqa && fn_sqf) {
            void *ph = fn_od(1, 65535);
            CHECK(ph != NULL, "pcap_open_dead");
            if (ph) {
                int *dlts = NULL;
                int nd = fn_ld(ph, &dlts);
                CHECK(nd >= 1 && dlts != NULL, "pcap_list_datalinks nd=%d", nd);
                if (dlts) fn_fd(dlts);
                fn_cl(ph);
            }
            void *sq = fn_sqa(256);
            CHECK(sq != NULL, "pcap_sendqueue_alloc");
            if (sq) fn_sqf(sq);
        }
        FreeLibrary(hpc);
    }

    /* odbc32: g_hHeapMalloc + ODBCShared* */
    HMODULE hodbc = LoadLibraryA("odbc32.dll");
    CHECK(hodbc != NULL, "LoadLibrary(odbc32.dll)");
    if (hodbc) {
        check_data_sym(hodbc, "odbc32", "g_hHeapMalloc");
        check_data_sym(hodbc, "odbc32", "ODBCSharedPerfMon");
        check_data_sym(hodbc, "odbc32", "ODBCSharedTraceFlag");
        check_data_sym(hodbc, "odbc32", "ODBCSharedVSFlag");
        FreeLibrary(hodbc);
    }

    /* wdscore: g_Kernel32, g_bEnableDiagnosticMode + accessor unity + WdsAllocCollection */
    HMODULE hwds = LoadLibraryA("wdscore.dll");
    CHECK(hwds != NULL, "LoadLibrary(wdscore.dll)");
    if (hwds) {
        check_data_sym(hwds, "wdscore", "g_Kernel32");
        BOOL *diag = (BOOL *)check_data_sym(hwds, "wdscore", "g_bEnableDiagnosticMode");
        typedef BOOL (WINAPI *en_diag_fn)(BOOL);
        typedef BOOL (WINAPI *is_diag_fn)(void);
        typedef void *(WINAPI *alloc_col_fn)(void);
        typedef BOOL (WINAPI *free_col_fn)(void *);
        en_diag_fn fn_en = (en_diag_fn)GetProcAddress(hwds, "WdsEnableDiagnosticMode");
        is_diag_fn fn_is = (is_diag_fn)GetProcAddress(hwds, "WdsIsDiagnosticModeEnabled");
        alloc_col_fn fn_ac = (alloc_col_fn)GetProcAddress(hwds, "WdsAllocCollection");
        free_col_fn fn_fc = (free_col_fn)GetProcAddress(hwds, "WdsFreeCollection");
        if (diag && fn_en && fn_is) {
            BOOL orig = *diag;
            fn_en(FALSE);
            CHECK(*diag == FALSE && fn_is() == FALSE, "wdscore diag FALSE unity");
            fn_en(TRUE);
            CHECK(*diag == TRUE && fn_is() == TRUE, "wdscore diag TRUE unity");
            fn_en(orig);
        }
        if (fn_ac && fn_fc) {
            void *col = fn_ac();
            CHECK(col != NULL, "WdsAllocCollection");
            if (col) CHECK(fn_fc(col) != 0, "WdsFreeCollection");
        }
        FreeLibrary(hwds);
    }
}

int main(void)
{
    test_msvcrt_and_ucrt();
    test_other_modules();
    if (g_failures == 0) {
        printf("TEST_H52_P1_ABI2_CRT_1440 OK\n");
        return 0;
    }
    printf("TEST_H52_P1_ABI2_CRT_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
