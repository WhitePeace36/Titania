/*
 * Topic 461: P3-6 CRT Part 2A — Legacy CRT closure (crtdll, msvcrtd, msvcr70, msvcr71).
 * Tests both x86_64 and i386 via GetProcAddress on crtdll.dll, msvcrtd.dll, msvcr70.dll, msvcr71.dll.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <time.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define GPA(mod, name, type) ((type)(uintptr_t)GetProcAddress((mod), (name)))

/* ---- msvcrtd callback state ---- */
static int g_alloc_hook_calls = 0;
static int g_alloc_hook_deny = 0;
static int g_alloc_hook_last_type = 0;
static size_t g_alloc_hook_last_size = 0;

static int __cdecl test_alloc_hook(int allocType, void *userData, size_t size, int blockType,
                                   long reqNum, const unsigned char *filename, int lineNumber)
{
    (void)userData; (void)blockType; (void)reqNum; (void)filename; (void)lineNumber;
    g_alloc_hook_calls++;
    g_alloc_hook_last_type = allocType;
    g_alloc_hook_last_size = size;
    if (g_alloc_hook_deny && allocType == 1) return 0;
    return 1;
}

static int g_report_hook_calls = 0;
static char g_report_hook_last[512];

static int __cdecl test_report_hook(int reportType, char *message, int *retVal)
{
    (void)reportType;
    g_report_hook_calls++;
    if (message) {
        strncpy(g_report_hook_last, message, sizeof(g_report_hook_last) - 1);
        g_report_hook_last[sizeof(g_report_hook_last) - 1] = 0;
    }
    if (retVal) *retVal = 0;
    return 1; /* handled: suppress default output during test */
}

static int g_dump_client_calls = 0;
static void *g_dump_client_last_ptr = NULL;
static size_t g_dump_client_last_sz = 0;

static void __cdecl test_dump_client(void *userPortion, size_t blockSize)
{
    g_dump_client_calls++;
    g_dump_client_last_ptr = userPortion;
    g_dump_client_last_sz = blockSize;
}

static int g_client_enum_calls = 0;
static void *g_client_enum_ctx = NULL;
static void *g_client_enum_target = NULL;
static int g_client_enum_found = 0;

static void __cdecl test_client_enum(void *ptr, void *ctx)
{
    g_client_enum_calls++;
    g_client_enum_ctx = ctx;
    if (ptr == g_client_enum_target) g_client_enum_found = 1;
}

static void __cdecl test_purecall_handler(void) {}
static void __cdecl test_sec_handler(int code, void *data) { (void)code; (void)data; }

static void *g_dtor_this = NULL;
#ifdef _WIN64
static void WINAPI test_unwind_dtor(void *self) { g_dtor_this = self; }
#else
static void __attribute__((thiscall)) test_unwind_dtor(void *self) { g_dtor_this = self; }
#endif

typedef struct {
    void *pBlockHeader;
    size_t lCounts[5];
    size_t lSizes[5];
    size_t lHighWaterCount;
    size_t lTotalCount;
} test_crt_mem_state;

struct test_exc_obj {
    const void *vptr;
    const char *name;
    int do_free;
};

struct test_math_exc {
    int type;
    char *name;
    double arg1, arg2, retval;
};

static int call_vswprintf_helper(int (__cdecl *fn)(wchar_t *, size_t, const wchar_t *, va_list),
                                 wchar_t *buf, size_t cnt, const wchar_t *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = fn(buf, cnt, fmt, ap);
    va_end(ap);
    return r;
}

static void test_crtdll(HMODULE hMsvc)
{
    HMODULE hCrt = LoadLibraryA("crtdll.dll");
    CHECK(hCrt != NULL, "LoadLibraryA(crtdll.dll) failed (err=%lu)", (unsigned long)GetLastError());
    if (!hCrt) return;

    /* 1. *_dll data exports */
    double *p_huge = GPA(hCrt, "_HUGE_dll", double *);
    int *p_argc = GPA(hCrt, "__argc_dll", int *);
    char ***p_argv = GPA(hCrt, "__argv_dll", char ***);
    int *p_mbcurmax = GPA(hCrt, "__mb_cur_max_dll", int *);
    char **p_acmdln = GPA(hCrt, "_acmdln_dll", char **);
    void **p_aexit = GPA(hCrt, "_aexit_rtn_dll", void **);
    unsigned *p_bmaj = GPA(hCrt, "_basemajor_dll", unsigned *);
    unsigned *p_bmin = GPA(hCrt, "_baseminor_dll", unsigned *);
    unsigned *p_bver = GPA(hCrt, "_baseversion_dll", unsigned *);
    int *p_commode = GPA(hCrt, "_commode_dll", int *);
    unsigned *p_cpumode = GPA(hCrt, "_cpumode_dll", unsigned *);
    int *p_daylight = GPA(hCrt, "_daylight_dll", int *);
    char ***p_environ = GPA(hCrt, "_environ_dll", char ***);
    int *p_fileinfo = GPA(hCrt, "_fileinfo_dll", int *);
    int *p_fmode = GPA(hCrt, "_fmode_dll", int *);
    unsigned *p_osmaj = GPA(hCrt, "_osmajor_dll", unsigned *);
    unsigned *p_osmin = GPA(hCrt, "_osminor_dll", unsigned *);
    unsigned *p_osmode = GPA(hCrt, "_osmode_dll", unsigned *);
    unsigned *p_osver = GPA(hCrt, "_osver_dll", unsigned *);
    unsigned *p_osversion = GPA(hCrt, "_osversion_dll", unsigned *);
    unsigned short **p_pctype = GPA(hCrt, "_pctype_dll", unsigned short **);
    char **p_pgmptr = GPA(hCrt, "_pgmptr_dll", char **);
    unsigned short **p_pwctype = GPA(hCrt, "_pwctype_dll", unsigned short **);
    int *p_sys_nerr = GPA(hCrt, "_sys_nerr_dll", int *);
    int *p_timezone = GPA(hCrt, "_timezone_dll", int *);
    unsigned *p_winmaj = GPA(hCrt, "_winmajor_dll", unsigned *);
    unsigned *p_winmin = GPA(hCrt, "_winminor_dll", unsigned *);
    unsigned *p_winver = GPA(hCrt, "_winver_dll", unsigned *);

    CHECK(p_huge && isinf(*p_huge) && *p_huge > 0.0, "_HUGE_dll valid +inf");
    CHECK(p_argc && *p_argc >= 1, "__argc_dll >= 1");
    CHECK(p_argv && *p_argv && (*p_argv)[0] && (*p_argv)[0][0] != '\0', "__argv_dll populated");
    CHECK(p_mbcurmax && *p_mbcurmax >= 1, "__mb_cur_max_dll >= 1");
    CHECK(p_acmdln && *p_acmdln && (*p_acmdln)[0] != '\0', "_acmdln_dll populated");
    CHECK(p_aexit && *p_aexit != NULL, "_aexit_rtn_dll non-NULL");
    CHECK(p_bmaj && p_bmin && p_bver && *p_bver == ((*p_bmaj << 8) | *p_bmin),
          "_baseversion_dll matches _basemajor/_baseminor");
    CHECK(p_commode != NULL, "_commode_dll non-NULL");
    CHECK(p_cpumode && *p_cpumode == 1, "_cpumode_dll == 1");
    CHECK(p_daylight != NULL, "_daylight_dll non-NULL");
    CHECK(p_environ && *p_environ && (*p_environ)[0] != NULL, "_environ_dll populated");
    CHECK(p_fileinfo != NULL, "_fileinfo_dll non-NULL");
    CHECK(p_fmode != NULL, "_fmode_dll non-NULL");
    CHECK(p_osmaj && p_winmaj && *p_osmaj == *p_winmaj && *p_winmaj >= 6, "_osmajor/_winmajor");
    CHECK(p_osmin && p_winmin && *p_osmin == *p_winmin, "_osminor/_winminor");
    CHECK(p_osmode && *p_osmode == 1, "_osmode_dll == 1");
    CHECK(p_osver && p_bver && *p_osver == *p_bver, "_osver_dll == _baseversion_dll");
    CHECK(p_osversion && p_winver && *p_osversion == *p_winver && *p_winver == ((*p_winmaj << 8) | *p_winmin),
          "_osversion_dll == _winver_dll");
    CHECK(p_pctype && *p_pctype && ((*p_pctype)['A'] & 1) && ((*p_pctype)['0'] & 4), "_pctype_dll valid");
    CHECK(p_pgmptr && *p_pgmptr && strstr(*p_pgmptr, "p3_legacy_crt_461") != NULL, "_pgmptr_dll contains exe name");
    CHECK(p_pwctype && *p_pwctype != NULL, "_pwctype_dll non-NULL");
    CHECK(p_sys_nerr && *p_sys_nerr == 43, "_sys_nerr_dll == 43");
    CHECK(p_timezone != NULL, "_timezone_dll non-NULL");

    /* Live sync between crtdll!_fmode_dll and msvcrt!_fmode */
    int *p_msvc_fmode = GPA(hMsvc, "_fmode", int *);
    CHECK(p_fmode == p_msvc_fmode, "crtdll!_fmode_dll shares address with msvcrt!_fmode");
    if (p_fmode && p_msvc_fmode) {
        int saved = *p_fmode;
        *p_fmode = 0x8000;
        CHECK(*p_msvc_fmode == 0x8000, "_fmode_dll mutation reflected in msvcrt!_fmode");
        *p_fmode = saved;
    }

    /* 2. __GetMainArgs */
    void (__cdecl *p_GetMainArgs)(int *, char ***, char ***, int) =
        GPA(hCrt, "__GetMainArgs", void (__cdecl *)(int *, char ***, char ***, int));
    CHECK(p_GetMainArgs != NULL, "__GetMainArgs present");
    if (p_GetMainArgs) {
        int ac = 0; char **av = NULL; char **ev = NULL;
        p_GetMainArgs(&ac, &av, &ev, 0);
        CHECK(ac >= 1 && av && av[0] && ev && ev[0], "__GetMainArgs returns valid argc/argv/envp");
    }

    /* 3. _matherr & _str* helpers */
    int (__cdecl *p_matherr)(struct test_math_exc *) = GPA(hCrt, "_matherr", int (__cdecl *)(struct test_math_exc *));
    CHECK(p_matherr != NULL, "_matherr present");
    if (p_matherr) {
        struct test_math_exc me = { 1, "sqrt", -1.0, 0.0, 0.0 };
        CHECK(p_matherr(&me) == 0 && p_matherr(NULL) == 0, "_matherr returns 0");
        /* L3: invalid pointer must not fault */
        CHECK(p_matherr((struct test_math_exc *)(uintptr_t)0x1000) == 0, "_matherr invalid ptr returns 0 without fault");
    }

    char *(__cdecl *p_strdec)(const char *, const char *) = GPA(hCrt, "_strdec", char *(__cdecl *)(const char *, const char *));
    char *(__cdecl *p_strinc)(const char *) = GPA(hCrt, "_strinc", char *(__cdecl *)(const char *));
    size_t (__cdecl *p_strncnt)(const char *, size_t) = GPA(hCrt, "_strncnt", size_t (__cdecl *)(const char *, size_t));
    unsigned (__cdecl *p_strnextc)(const char *) = GPA(hCrt, "_strnextc", unsigned (__cdecl *)(const char *));
    char *(__cdecl *p_strninc)(const char *, size_t) = GPA(hCrt, "_strninc", char *(__cdecl *)(const char *, size_t));
    char *(__cdecl *p_strspnp)(const char *, const char *) = GPA(hCrt, "_strspnp", char *(__cdecl *)(const char *, const char *));
    CHECK(p_strdec && p_strinc && p_strncnt && p_strnextc && p_strninc && p_strspnp, "crtdll _str* helpers present");
    if (p_strdec && p_strinc && p_strncnt && p_strnextc && p_strninc && p_strspnp) {
        const char *s = "abcdef";
        CHECK(p_strinc(s) == s + 1, "_strinc");
        CHECK(p_strdec(s, s + 3) == s + 2 && p_strdec(s, s) == NULL, "_strdec");
        CHECK(p_strncnt(s, 4) == 4 && p_strncnt(s, 20) == 6 && p_strncnt(NULL, 5) == 0, "_strncnt");
        CHECK(p_strnextc("Zxy") == 'Z' && p_strnextc("") == 0, "_strnextc");
        CHECK(p_strninc(s, 3) == s + 3, "_strninc");
        CHECK(p_strspnp("aaabbc123", "abc") == NULL || strcmp(p_strspnp("aaabbc123", "abc"), "123") == 0, "_strspnp");
        CHECK(p_strspnp("aaabbc", "abc") == NULL, "_strspnp all-in-set returns NULL");
    }

    /* 4. Standard CRT functions + _getsystime + _ismbb* via crtdll */
    void *(__cdecl *p_malloc)(size_t) = GPA(hCrt, "malloc", void *(__cdecl *)(size_t));
    void (__cdecl *p_free)(void *) = GPA(hCrt, "free", void (__cdecl *)(void *));
    int (__cdecl *p_sprintf)(char *, const char *, ...) = GPA(hCrt, "sprintf", int (__cdecl *)(char *, const char *, ...));
    double (__cdecl *p_sqrt)(double) = GPA(hCrt, "sqrt", double (__cdecl *)(double));
    unsigned (__cdecl *p_getsystime)(struct tm *) = GPA(hCrt, "_getsystime", unsigned (__cdecl *)(struct tm *));
    unsigned (__cdecl *p_setsystime)(struct tm *, unsigned) = GPA(hCrt, "_setsystime", unsigned (__cdecl *)(struct tm *, unsigned));
    int (__cdecl *p_setmbcp)(int) = GPA(hCrt, "_setmbcp", int (__cdecl *)(int));
    int (__cdecl *p_ismbbalnum)(unsigned) = GPA(hCrt, "_ismbbalnum", int (__cdecl *)(unsigned));
    int (__cdecl *p_ismbbalpha)(unsigned) = GPA(hCrt, "_ismbbalpha", int (__cdecl *)(unsigned));
    int (__cdecl *p_ismbbkalnum)(unsigned) = GPA(hCrt, "_ismbbkalnum", int (__cdecl *)(unsigned));
    int (__cdecl *p_ismbbkpunct)(unsigned) = GPA(hCrt, "_ismbbkpunct", int (__cdecl *)(unsigned));
    int (__cdecl *p_ismbbkprint)(unsigned) = GPA(hCrt, "_ismbbkprint", int (__cdecl *)(unsigned));
    int (__cdecl *p_ismbbpunct)(unsigned) = GPA(hCrt, "_ismbbpunct", int (__cdecl *)(unsigned));
    int (__cdecl *p_ismbbprint)(unsigned) = GPA(hCrt, "_ismbbprint", int (__cdecl *)(unsigned));
    CHECK(p_malloc && p_free && p_sprintf && p_sqrt && p_getsystime && p_setsystime &&
          p_ismbbalnum && p_ismbbalpha && p_ismbbkalnum && p_ismbbkpunct && p_ismbbkprint && p_ismbbpunct && p_ismbbprint,
          "crtdll core C + systime + ismbb exports present");
    if (p_malloc && p_free && p_sprintf && p_sqrt) {
        char *buf = (char *)p_malloc(64);
        CHECK(buf != NULL, "crtdll malloc");
        if (buf) {
            p_sprintf(buf, "val=%.1f", p_sqrt(81.0));
            CHECK(strcmp(buf, "val=9.0") == 0, "crtdll sprintf+sqrt: %s", buf);
            p_free(buf);
        }
    }
    if (p_getsystime) {
        struct tm t;
        memset(&t, 0, sizeof(t));
        unsigned ms = p_getsystime(&t);
        CHECK(ms < 1000 && t.tm_year >= 120 && t.tm_mon >= 0 && t.tm_mon <= 11 && t.tm_mday >= 1 && t.tm_mday <= 31,
              "_getsystime valid (ms=%u, year=%d)", ms, t.tm_year + 1900);
        /* L2: ms > 999 (including 65536 wrap) must fail with ERROR_INVALID_PARAMETER (87) */
        if (p_setsystime) {
            CHECK(p_setsystime(&t, 1000) == 87 && p_setsystime(&t, 65536) == 87,
                  "_setsystime rejects ms > 999 without 16-bit wrap");
        }
    }
    if (p_ismbbalnum && p_ismbbalpha && p_ismbbkalnum && p_ismbbkpunct && p_ismbbkprint && p_ismbbpunct && p_ismbbprint) {
        CHECK(p_ismbbalnum('A') && p_ismbbalnum('7') && !p_ismbbalnum('!'), "_ismbbalnum");
        CHECK(p_ismbbpunct('!') && !p_ismbbpunct('A'), "_ismbbpunct");
        CHECK(p_ismbbprint(' ') && p_ismbbprint('~') && !p_ismbbprint('\n'), "_ismbbprint");
        /* M4: signed char (-128..-2) under CP932 + EOF (-1) rejected */
        if (p_setmbcp && p_setmbcp(932) == 0) {
            unsigned int kana_signed = (unsigned int)(int)(signed char)0xA6;
            unsigned int kpunct_signed = (unsigned int)(int)(signed char)0xA1;
            CHECK(p_ismbbkalnum(kana_signed) == 1 && p_ismbbalpha(kana_signed) == 1 && p_ismbbkprint(kana_signed) == 1,
                  "_ismbb* accepts sign-extended CP932 katakana byte 0xA6");
            CHECK(p_ismbbkpunct(kpunct_signed) == 1 && p_ismbbpunct(kpunct_signed) == 1,
                  "_ismbb* accepts sign-extended CP932 kana punct byte 0xA1");
            CHECK(p_ismbbkalnum((unsigned int)-1) == 0 && p_ismbbalpha((unsigned int)-1) == 0,
                  "_ismbb* rejects EOF (-1)");
            p_setmbcp(-3);
        }
    }

    /* M1: crtdll must not inherit msvcrtd/msvcr70 private exports */
    CHECK(GetProcAddress(hCrt, "_CrtSetDbgFlag") == NULL, "M1: crtdll!_CrtSetDbgFlag == NULL");
    CHECK(GetProcAddress(hCrt, "_set_security_error_handler") == NULL, "M1: crtdll!_set_security_error_handler == NULL");

    FreeLibrary(hCrt);
}

static void test_msvcrtd(HMODULE hMsvc)
{
    HMODULE hDbg = LoadLibraryA("msvcrtd.dll");
    CHECK(hDbg != NULL, "LoadLibraryA(msvcrtd.dll) failed (err=%lu)", (unsigned long)GetLastError());
    if (!hDbg) return;

    /* 1. Globals & __p__* accessors */
    int *p_assert_busy = GPA(hDbg, "_crtAssertBusy", int *);
    long *p_break_alloc = GPA(hDbg, "_crtBreakAlloc", long *);
    int *p_dbg_flag = GPA(hDbg, "_crtDbgFlag", int *);
    int *(__cdecl *f_p_assert)(void) = GPA(hDbg, "__p__crtAssertBusy", int *(__cdecl *)(void));
    long *(__cdecl *f_p_break)(void) = GPA(hDbg, "__p__crtBreakAlloc", long *(__cdecl *)(void));
    int *(__cdecl *f_p_flag)(void) = GPA(hDbg, "__p__crtDbgFlag", int *(__cdecl *)(void));
#ifdef _WIN64
    CHECK(p_assert_busy && f_p_assert && f_p_assert() == p_assert_busy, "_crtAssertBusy accessor match");
    CHECK(p_break_alloc && f_p_break && f_p_break() == p_break_alloc, "_crtBreakAlloc accessor match");
    CHECK(p_dbg_flag && f_p_flag && f_p_flag() == p_dbg_flag, "_crtDbgFlag accessor match");
#else
    /* H49-ABI-02: on i386 non-LAA, __p__crt* returns <2 GiB guest-mirrored cells synchronized with _CrtSet*. */
    CHECK(p_assert_busy && f_p_assert && f_p_assert() && (uintptr_t)f_p_assert() < 0x80000000u && *f_p_assert() == *p_assert_busy, "_crtAssertBusy accessor <2GiB");
    CHECK(p_break_alloc && f_p_break && f_p_break() && (uintptr_t)f_p_break() < 0x80000000u && *f_p_break() == *p_break_alloc, "_crtBreakAlloc accessor <2GiB");
    CHECK(p_dbg_flag && f_p_flag && f_p_flag() && (uintptr_t)f_p_flag() < 0x80000000u && *f_p_flag() == *p_dbg_flag, "_crtDbgFlag accessor <2GiB");
#endif

    /* 2. _CrtSetDbgFlag / _CrtSetBreakAlloc */
    int (__cdecl *p_SetDbgFlag)(int) = GPA(hDbg, "_CrtSetDbgFlag", int (__cdecl *)(int));
    long (__cdecl *p_SetBreakAlloc)(long) = GPA(hDbg, "_CrtSetBreakAlloc", long (__cdecl *)(long));
    CHECK(p_SetDbgFlag && p_SetBreakAlloc, "_CrtSetDbgFlag/_CrtSetBreakAlloc present");
    if (p_SetDbgFlag && p_dbg_flag) {
        int orig = p_SetDbgFlag(-1);
        CHECK(orig == *p_dbg_flag && (orig & 1), "_CrtSetDbgFlag report flag");
        int old = p_SetDbgFlag(orig | 0x20);
        CHECK(old == orig && (*p_dbg_flag & 0x20), "_CrtSetDbgFlag set");
        p_SetDbgFlag(orig);
    }
    if (p_SetBreakAlloc && p_break_alloc) {
        long old = p_SetBreakAlloc(999999);
        CHECK(old == -1 && *p_break_alloc == 999999, "_CrtSetBreakAlloc set");
        CHECK(p_SetBreakAlloc(-1) == 999999 && *p_break_alloc == -1, "_CrtSetBreakAlloc restore");
    }

    /* 3. Debug heap alloc/realloc/expand/msize/free/strdup/wcsdup + cross-free with msvcrt */
    void *(__cdecl *p_malloc_dbg)(size_t, int, const char *, int) =
        GPA(hDbg, "_malloc_dbg", void *(__cdecl *)(size_t, int, const char *, int));
    void *(__cdecl *p_calloc_dbg)(size_t, size_t, int, const char *, int) =
        GPA(hDbg, "_calloc_dbg", void *(__cdecl *)(size_t, size_t, int, const char *, int));
    void *(__cdecl *p_realloc_dbg)(void *, size_t, int, const char *, int) =
        GPA(hDbg, "_realloc_dbg", void *(__cdecl *)(void *, size_t, int, const char *, int));
    void *(__cdecl *p_expand_dbg)(void *, size_t, int, const char *, int) =
        GPA(hDbg, "_expand_dbg", void *(__cdecl *)(void *, size_t, int, const char *, int));
    void (__cdecl *p_free_dbg)(void *, int) = GPA(hDbg, "_free_dbg", void (__cdecl *)(void *, int));
    size_t (__cdecl *p_msize_dbg)(void *, int) = GPA(hDbg, "_msize_dbg", size_t (__cdecl *)(void *, int));
    char *(__cdecl *p_strdup_dbg)(const char *, int, const char *, int) =
        GPA(hDbg, "_strdup_dbg", char *(__cdecl *)(const char *, int, const char *, int));
    wchar_t *(__cdecl *p_wcsdup_dbg)(const wchar_t *, int, const char *, int) =
        GPA(hDbg, "_wcsdup_dbg", wchar_t *(__cdecl *)(const wchar_t *, int, const char *, int));

    void *(__cdecl *p_msvc_malloc)(size_t) = GPA(hMsvc, "malloc", void *(__cdecl *)(size_t));
    void (__cdecl *p_msvc_free)(void *) = GPA(hMsvc, "free", void (__cdecl *)(void *));

    CHECK(p_malloc_dbg && p_calloc_dbg && p_realloc_dbg && p_expand_dbg && p_free_dbg && p_msize_dbg && p_strdup_dbg && p_wcsdup_dbg,
          "msvcrtd *_dbg heap APIs present");
    if (p_malloc_dbg && p_calloc_dbg && p_realloc_dbg && p_expand_dbg && p_free_dbg && p_msize_dbg && p_strdup_dbg && p_wcsdup_dbg) {
        /* _CrtMemCheckpoint before allocations */
        void (__cdecl *p_Checkpoint)(test_crt_mem_state *) = GPA(hDbg, "_CrtMemCheckpoint", void (__cdecl *)(test_crt_mem_state *));
        int (__cdecl *p_MemDiff)(test_crt_mem_state *, const test_crt_mem_state *, const test_crt_mem_state *) =
            GPA(hDbg, "_CrtMemDifference", int (__cdecl *)(test_crt_mem_state *, const test_crt_mem_state *, const test_crt_mem_state *));
        void (__cdecl *p_DumpStats)(const test_crt_mem_state *) = GPA(hDbg, "_CrtMemDumpStatistics", void (__cdecl *)(const test_crt_mem_state *));
        void (__cdecl *p_DumpSince)(const test_crt_mem_state *) = GPA(hDbg, "_CrtMemDumpAllObjectsSince", void (__cdecl *)(const test_crt_mem_state *));
        int (__cdecl *p_DumpLeaks)(void) = GPA(hDbg, "_CrtDumpMemoryLeaks", int (__cdecl *)(void));
        int (__cdecl *p_CheckMem)(void) = GPA(hDbg, "_CrtCheckMemory", int (__cdecl *)(void));
        int (__cdecl *p_IsValidHeap)(const void *) = GPA(hDbg, "_CrtIsValidHeapPointer", int (__cdecl *)(const void *));
        int (__cdecl *p_IsValidPtr)(const void *, unsigned, int) = GPA(hDbg, "_CrtIsValidPointer", int (__cdecl *)(const void *, unsigned, int));
        int (__cdecl *p_IsMemBlk)(const void *, unsigned, long *, char **, int *) =
            GPA(hDbg, "_CrtIsMemoryBlock", int (__cdecl *)(const void *, unsigned, long *, char **, int *));
        void (__cdecl *p_SetBlkType)(void *, int) = GPA(hDbg, "_CrtSetDbgBlockType", void (__cdecl *)(void *, int));
        void (__cdecl *p_DoClient)(void (__cdecl *)(void *, void *), void *) =
            GPA(hDbg, "_CrtDoForAllClientObjects", void (__cdecl *)(void (__cdecl *)(void *, void *), void *));
        void *(__cdecl *p_SetAllocHook)(void *) = GPA(hDbg, "_CrtSetAllocHook", void *(__cdecl *)(void *));
        void *(__cdecl *p_SetDumpClient)(void *) = GPA(hDbg, "_CrtSetDumpClient", void *(__cdecl *)(void *));
        void *(__cdecl *p_SetReportHook)(void *) = GPA(hDbg, "_CrtSetReportHook", void *(__cdecl *)(void *));
        int (__cdecl *p_SetReportMode)(int, int) = GPA(hDbg, "_CrtSetReportMode", int (__cdecl *)(int, int));
        void *(__cdecl *p_SetReportFile)(int, void *) = GPA(hDbg, "_CrtSetReportFile", void *(__cdecl *)(int, void *));
        int (__cdecl *p_DbgReport)(int, const char *, int, const char *, const char *, ...) =
            GPA(hDbg, "_CrtDbgReport", int (__cdecl *)(int, const char *, int, const char *, const char *, ...));
        void (__cdecl *p_DbgBreak)(void) = GPA(hDbg, "_CrtDbgBreak", void (__cdecl *)(void));

        CHECK(p_Checkpoint && p_MemDiff && p_DumpStats && p_DumpSince && p_DumpLeaks && p_CheckMem &&
              p_IsValidHeap && p_IsValidPtr && p_IsMemBlk && p_SetBlkType && p_DoClient &&
              p_SetAllocHook && p_SetDumpClient && p_SetReportHook && p_SetReportMode && p_SetReportFile &&
              p_DbgReport && p_DbgBreak, "all _Crt* APIs present");

        test_crt_mem_state s1, s2, s3, diff;
        p_Checkpoint(&s1);

        unsigned char *p1 = (unsigned char *)p_malloc_dbg(128, 1 /* _NORMAL_BLOCK */, "test_file.c", 42);
        CHECK(p1 != NULL, "_malloc_dbg returned non-NULL");
        if (p1) {
            memset(p1, 0x5A, 128);
            CHECK(p_msize_dbg(p1, 1) == 128, "_msize_dbg == 128 (got %u)", (unsigned)p_msize_dbg(p1, 1));
            CHECK(p_IsValidHeap(p1) == 1, "_CrtIsValidHeapPointer(p1) == 1");
            long req = 0; char *fn = NULL; int ln = 0;
            CHECK(p_IsMemBlk(p1, 128, &req, &fn, &ln) == 1 && req > 0 && fn && strcmp(fn, "test_file.c") == 0 && ln == 42,
                  "_CrtIsMemoryBlock metadata matches");

            /* _realloc_dbg grows and preserves content */
            p1 = (unsigned char *)p_realloc_dbg(p1, 256, 1, "test_file.c", 43);
            CHECK(p1 != NULL && p1[0] == 0x5A && p1[127] == 0x5A && p_msize_dbg(p1, 1) == 256,
                  "_realloc_dbg grew & preserved data");

            /* _expand_dbg shrinks in-place and updates both _msize_dbg and msvcrt!_msize (H4) */
            size_t (__cdecl *p_msvc_msize)(void *) = GPA(hMsvc, "_msize", size_t (__cdecl *)(void *));
            void *pe = p_expand_dbg(p1, 192, 1, "test_file.c", 44);
            CHECK(pe == p1 && p_msize_dbg(p1, 1) == 192 && (!p_msvc_msize || p_msvc_msize(p1) == 192),
                  "_expand_dbg in-place shrink updates _msize_dbg and msvcrt!_msize");
        }

        /* _calloc_dbg zeroes memory */
        unsigned char *p2 = (unsigned char *)p_calloc_dbg(16, 4, 1, "test_file.c", 50);
        CHECK(p2 != NULL && p2[0] == 0 && p2[63] == 0 && p_msize_dbg(p2, 1) == 64, "_calloc_dbg zeroed");

        /* _strdup_dbg & _wcsdup_dbg */
        char *sd = p_strdup_dbg("hello_dbg", 1, "test_file.c", 51);
        wchar_t *wd = p_wcsdup_dbg(L"wide_dbg", 1, "test_file.c", 52);
        CHECK(sd && strcmp(sd, "hello_dbg") == 0, "_strdup_dbg");
        CHECK(wd && wcscmp(wd, L"wide_dbg") == 0, "_wcsdup_dbg");

        /* _CrtSetDbgBlockType + _CrtDoForAllClientObjects */
        void *p_client = p_malloc_dbg(32, 1, "client.c", 77);
        p_SetBlkType(p_client, 4 /* _CLIENT_BLOCK */);
        int marker = 1234;
        g_client_enum_calls = 0; g_client_enum_found = 0; g_client_enum_target = p_client;
        p_DoClient(test_client_enum, &marker);
        CHECK(g_client_enum_calls >= 1 && g_client_enum_found == 1 && g_client_enum_ctx == &marker,
              "_CrtDoForAllClientObjects found client block");

        /* Checkpoint s2 & difference + reporting hooks */
        p_Checkpoint(&s2);
        CHECK(p_MemDiff(&diff, &s1, &s2) == 1, "_CrtMemDifference detects new allocations");
        CHECK(diff.lCounts[1] >= 4 && diff.lCounts[4] >= 1 && diff.lSizes[4] == 32,
              "_CrtMemDifference counts/sizes match");

        CHECK(p_CheckMem() == 1, "_CrtCheckMemory() == 1");
        int stack_var = 0;
        CHECK(p_IsValidHeap(NULL) == 0 && p_IsValidHeap(&stack_var) == 0, "_CrtIsValidHeapPointer rejects NULL/stack");
        CHECK(p_IsValidPtr(&stack_var, sizeof(stack_var), 1) == 1 && p_IsValidPtr(NULL, 4, 0) == 0,
              "_CrtIsValidPointer");

        /* Report hook + mode + file + _CrtDbgReport + dump functions */
        void *old_rhook = p_SetReportHook((void *)test_report_hook);
        void *old_dcli = p_SetDumpClient((void *)test_dump_client);
        g_report_hook_calls = 0; g_dump_client_calls = 0;
        int old_mode = p_SetReportMode(0 /* _CRT_WARN */, -1);
        CHECK(old_mode >= 0 && p_SetReportMode(0, 2) == old_mode, "_CrtSetReportMode query/set");
        CHECK(p_SetReportMode(99, 2) == -1, "_CrtSetReportMode invalid type returns -1");
        void *old_file = p_SetReportFile(0, (void *)(intptr_t)-6 /* _CRTDBG_REPORT_FILE */);
        CHECK(p_SetReportFile(0, (void *)(intptr_t)-4 /* STDERR */) == old_file, "_CrtSetReportFile");
        p_SetReportFile(0, old_file);
        p_SetReportMode(0, old_mode);

        int rrep = p_DbgReport(0, "src.c", 10, "mod", "msg=%d", 42);
        CHECK(rrep == 0 && g_report_hook_calls == 1 && strstr(g_report_hook_last, "msg=42") != NULL,
              "_CrtDbgReport formatted & invoked hook: '%s'", g_report_hook_last);

        p_DumpStats(&diff);
        CHECK(g_report_hook_calls == 2 && strstr(g_report_hook_last, "Normal Blocks") != NULL,
              "_CrtMemDumpStatistics");

        p_DumpSince(&s1);
        CHECK(g_dump_client_calls >= 1 && g_dump_client_last_ptr == p_client && g_dump_client_last_sz == 32,
              "_CrtMemDumpAllObjectsSince invoked dump client");

        CHECK(p_DumpLeaks() == 1, "_CrtDumpMemoryLeaks reports active blocks");

        p_SetDumpClient(old_dcli);
        p_SetReportHook(old_rhook);

        /* Free all debug blocks */
        p_free_dbg(p1, 1);
        p_free_dbg(p2, 1);
        p_free_dbg(sd, 1);
        p_free_dbg(wd, 1);
        p_free_dbg(p_client, 4);

        p_Checkpoint(&s3);
        CHECK(p_MemDiff(&diff, &s1, &s3) == 0, "_CrtMemDifference == 0 after freeing all debug blocks");

        /* Cross-interoperability & H2 stale-entry tests */
        void *x1 = p_malloc_dbg(48, 1, "interop.c", 1);
        CHECK(x1 != NULL, "interop _malloc_dbg");
        if (x1 && p_msvc_free) p_msvc_free(x1);
        CHECK(p_msize_dbg(x1, 1) == (size_t)-1, "H2: _msize_dbg returns (size_t)-1 after msvcrt!free");
        CHECK(p_IsMemBlk(x1, 48, NULL, NULL, NULL) == 0, "interop _CrtIsMemoryBlock after msvcrt!free == 0");
        CHECK(p_CheckMem() == 1, "_CrtCheckMemory() == 1 after cross-free");

        /* H2: _malloc_dbg -> regular free -> _malloc_dbg(_IGNORE_BLOCK) must not leave stale leak */
        test_crt_mem_state si_before, si_after, si_diff;
        p_Checkpoint(&si_before);
        void *ig1 = p_malloc_dbg(64, 1 /* _NORMAL_BLOCK */, "stale.c", 1);
        if (ig1 && p_msvc_free) p_msvc_free(ig1);
        void *ig2 = p_malloc_dbg(64, 3 /* _IGNORE_BLOCK */, "ignore.c", 2);
        p_Checkpoint(&si_after);
        CHECK(p_MemDiff(&si_diff, &si_before, &si_after) == 0, "H2: _IGNORE_BLOCK clears any stale record on reuse");
        if (ig2) p_free_dbg(ig2, 3);

        void *x2 = p_msvc_malloc ? p_msvc_malloc(64) : NULL;
        CHECK(x2 != NULL && p_msize_dbg(x2, 1) >= 64, "interop msvcrt!malloc -> _msize_dbg");
        if (x2) p_free_dbg(x2, 1);

        /* H3: invalid/unwritable guest out-pointers in _CrtIsMemoryBlock / _CrtMemCheckpoint
         * must not crash or leave dbg_heap_lock deadlocked */
        void *h3_blk = p_malloc_dbg(32, 1, "h3.c", 10);
        if (h3_blk) {
            CHECK(p_IsMemBlk(h3_blk, 32, (long *)(uintptr_t)0x10, NULL, NULL) == 0,
                  "H3: _CrtIsMemoryBlock rejects unwritable out-pointer cleanly");
            p_Checkpoint((test_crt_mem_state *)(uintptr_t)0x10);
            CHECK(p_CheckMem() == 1, "H3: dbg_heap_lock remains unlocked after bad out-pointer calls");
            p_free_dbg(h3_blk, 1);
        }

        /* M2: unreadable filename pointer in dbg_blocks must not fault _CrtMemDumpAllObjectsSince */
        void *old_rh_m2 = p_SetReportHook((void *)test_report_hook);
        test_crt_mem_state sm2;
        p_Checkpoint(&sm2);
        void *badfn_blk = p_malloc_dbg(24, 1, (const char *)(uintptr_t)0x1000, 99);
        g_report_hook_calls = 0;
        p_DumpSince(&sm2);
        CHECK(g_report_hook_calls >= 1 && strstr(g_report_hook_last, "24 bytes long") != NULL,
              "M2: _CrtMemDumpAllObjectsSince safely handles unreadable filename");
        if (badfn_blk) p_free_dbg(badfn_blk, 1);
        p_SetReportHook(old_rh_m2);

        /* M3 + L1: dbg_report_output routes _CRTDBG_FILE_STDERR via GetStdHandle & omits stray ": " for module="" */
        HANDLE hr = NULL, hw = NULL;
        if (CreatePipe(&hr, &hw, NULL, 0)) {
            HANDLE orig_err = GetStdHandle(STD_ERROR_HANDLE);
            int om = p_SetReportMode(0, 1 /* _CRTDBG_MODE_FILE */);
            void *of = p_SetReportFile(0, (void *)(intptr_t)-4 /* _CRTDBG_FILE_STDERR */);
            void *oh = p_SetReportHook(NULL);
            SetStdHandle(STD_ERROR_HANDLE, hw);
            p_DbgReport(0, "m3.c", 5, "", "pipe_ok");
            /* Also check _CRTDBG_HFILE_ERROR (-2) is a clean no-op */
            p_SetReportFile(0, (void *)(intptr_t)-2);
            p_DbgReport(0, "m3.c", 6, "", "ignored");
            SetStdHandle(STD_ERROR_HANDLE, orig_err);
            p_SetReportHook(oh);
            p_SetReportFile(0, of);
            p_SetReportMode(0, om);
            CloseHandle(hw);
            char pbuf[256] = { 0 };
            DWORD got = 0;
            ReadFile(hr, pbuf, sizeof(pbuf) - 1, &got, NULL);
            CloseHandle(hr);
            CHECK(got > 0 && strcmp(pbuf, "m3.c(5) : pipe_ok") == 0,
                  "M3+L1: STD_ERROR_HANDLE pipe got exact report '%s'", pbuf);
        }

        /* _CrtSetAllocHook deny & allow */
        void *old_ahook = p_SetAllocHook((void *)test_alloc_hook);
        g_alloc_hook_calls = 0; g_alloc_hook_deny = 1;
        void *denied = p_malloc_dbg(32, 1, "hook.c", 1);
        CHECK(denied == NULL && g_alloc_hook_calls == 1 && g_alloc_hook_last_size == 32,
              "_CrtSetAllocHook denied allocation");
        g_alloc_hook_deny = 0;
        void *allowed = p_malloc_dbg(40, 1, "hook.c", 2);
        CHECK(allowed != NULL && g_alloc_hook_calls == 2, "_CrtSetAllocHook allowed allocation");
        if (allowed) p_free_dbg(allowed, 1);
        p_SetAllocHook(old_ahook);
    }

    /* 4. _chvalidator / _chvalidator_l and debug operator new */
    int (__cdecl *p_chval)(int, int) = GPA(hDbg, "_chvalidator", int (__cdecl *)(int, int));
    int (__cdecl *p_chval_l)(void *, int, int) = GPA(hDbg, "_chvalidator_l", int (__cdecl *)(void *, int, int));
    CHECK(p_chval && p_chval_l, "_chvalidator/_chvalidator_l present");
    if (p_chval && p_chval_l) {
        /* L4: exact ctype mask bits returned (not just boolean 1) */
        CHECK(p_chval('A', 0x101) == 0x101 && p_chval('a', 1) == 0 && p_chval(-1, 0xFF) == 0 && p_chval(300, 0xFF) == 0,
              "L4: _chvalidator returns exact mask bits");
        CHECK(p_chval_l(NULL, '9', 0x04) == 0x04 && p_chval_l(NULL, -1, 0xFF) == 0, "L4: _chvalidator_l exact mask bits");
    }

#ifdef _WIN64
    void *(__cdecl *p_new_dbg)(size_t, int, const char *, int) =
        GPA(hDbg, "??2@YAPEAX_KHPEBDH@Z", void *(__cdecl *)(size_t, int, const char *, int));
#else
    void *(__cdecl *p_new_dbg)(size_t, int, const char *, int) =
        GPA(hDbg, "??2@YAPAXIHPBDH@Z", void *(__cdecl *)(size_t, int, const char *, int));
#endif
    CHECK(p_new_dbg != NULL, "msvcrtd debug operator new present");
    if (p_new_dbg && p_free_dbg && p_msize_dbg) {
        void *np = p_new_dbg(88, 1, "new.cpp", 99);
        CHECK(np != NULL && p_msize_dbg(np, 1) == 88, "msvcrtd debug operator new tracked");
        if (np) p_free_dbg(np, 1);
    }

    FreeLibrary(hDbg);
}

static void test_msvcr7x(const char *dll_name, int is_71)
{
    HMODULE hMod = LoadLibraryA(dll_name);
    CHECK(hMod != NULL, "LoadLibraryA(%s) failed (err=%lu)", dll_name, (unsigned long)GetLastError());
    if (!hMod) return;

    /* 1. _aligned_malloc / _aligned_realloc / _aligned_free */
    void *(__cdecl *p_amalloc)(size_t, size_t) = GPA(hMod, "_aligned_malloc", void *(__cdecl *)(size_t, size_t));
    void *(__cdecl *p_arealloc)(void *, size_t, size_t) = GPA(hMod, "_aligned_realloc", void *(__cdecl *)(void *, size_t, size_t));
    void (__cdecl *p_afree)(void *) = GPA(hMod, "_aligned_free", void (__cdecl *)(void *));
    CHECK(p_amalloc && p_arealloc && p_afree, "%s _aligned_* present", dll_name);
    if (p_amalloc && p_arealloc && p_afree) {
        unsigned char *ap = (unsigned char *)p_amalloc(100, 64);
        CHECK(ap != NULL && (((uintptr_t)ap) & 63) == 0, "%s _aligned_malloc 64B aligned", dll_name);
        if (ap) {
            memset(ap, 0xAB, 100);
            ap = (unsigned char *)p_arealloc(ap, 200, 64);
            CHECK(ap != NULL && (((uintptr_t)ap) & 63) == 0 && ap[0] == 0xAB && ap[99] == 0xAB,
                  "%s _aligned_realloc preserved & aligned", dll_name);
            p_afree(ap);
        }
    }

    /* 2. _set_purecall_handler / _get_purecall_handler */
    typedef void (__cdecl *pc_fn)(void);
    pc_fn (__cdecl *p_set_pc)(pc_fn) = GPA(hMod, "_set_purecall_handler", pc_fn (__cdecl *)(pc_fn));
    pc_fn (__cdecl *p_get_pc)(void) = GPA(hMod, "_get_purecall_handler", pc_fn (__cdecl *)(void));
    CHECK(p_set_pc != NULL, "%s _set_purecall_handler present", dll_name);
    if (p_set_pc) {
        pc_fn prev = p_set_pc(test_purecall_handler);
        if (p_get_pc) CHECK(p_get_pc() == test_purecall_handler, "%s _get_purecall_handler", dll_name);
        CHECK(p_set_pc(prev) == test_purecall_handler, "%s _set_purecall_handler restore", dll_name);
    }

    /* 3. _set_security_error_handler / __security_error_handler / __set_buffer_overrun_handler / _CRT_RTC_INIT */
    typedef void (__cdecl *sec_fn)(int, void *);
    sec_fn (__cdecl *p_set_sec)(sec_fn) = GPA(hMod, "_set_security_error_handler", sec_fn (__cdecl *)(sec_fn));
    void *p_sec_handler = GPA(hMod, "__security_error_handler", void *);
    sec_fn (__cdecl *p_set_bo)(sec_fn) = GPA(hMod, "__set_buffer_overrun_handler", sec_fn (__cdecl *)(sec_fn));
    void *p_bo = GPA(hMod, "__buffer_overrun", void *);
    void *(__cdecl *p_rtc_init)(void *, void **, int, int, int) =
        GPA(hMod, "_CRT_RTC_INIT", void *(__cdecl *)(void *, void **, int, int, int));
    CHECK(p_set_sec && p_sec_handler && p_set_bo && p_bo && p_rtc_init,
          "%s security/buffer_overrun/RTC_INIT present", dll_name);
    if (p_set_sec) {
        sec_fn old = p_set_sec(test_sec_handler);
        CHECK(p_set_sec(old) == test_sec_handler, "%s _set_security_error_handler round-trip", dll_name);
    }
    if (p_rtc_init) {
        CHECK(p_rtc_init(NULL, NULL, 0, 1, 0) == NULL, "%s _CRT_RTC_INIT returns NULL", dll_name);
    }

    /* 4. __p__amblksiz, __p__fileinfo, _heapused, _mbsncoll/_mbsnicoll, _longjmpex */
    unsigned *(__cdecl *p_amblksiz)(void) = GPA(hMod, "__p__amblksiz", unsigned *(__cdecl *)(void));
    int *(__cdecl *p_fileinfo)(void) = GPA(hMod, "__p__fileinfo", int *(__cdecl *)(void));
    size_t (__cdecl *p_heapused)(size_t *, size_t *) = GPA(hMod, "_heapused", size_t (__cdecl *)(size_t *, size_t *));
    int (__cdecl *p_mbsncoll)(const unsigned char *, const unsigned char *, size_t) =
        GPA(hMod, "_mbsncoll", int (__cdecl *)(const unsigned char *, const unsigned char *, size_t));
    int (__cdecl *p_mbsnicoll)(const unsigned char *, const unsigned char *, size_t) =
        GPA(hMod, "_mbsnicoll", int (__cdecl *)(const unsigned char *, const unsigned char *, size_t));
    void (__cdecl *p_longjmpex)(jmp_buf, int) = GPA(hMod, "_longjmpex", void (__cdecl *)(jmp_buf, int));
    CHECK(p_amblksiz && p_fileinfo && p_heapused && p_mbsncoll && p_mbsnicoll && p_longjmpex,
          "%s shared legacy helpers present", dll_name);
    if (p_amblksiz) CHECK(*p_amblksiz() > 0, "%s __p__amblksiz > 0", dll_name);
    if (p_heapused) {
        size_t used = 0, commit = 0;
        size_t r = p_heapused(&used, &commit);
        CHECK(r == used && commit >= used, "%s _heapused consistent", dll_name);
    }
    if (p_mbsncoll && p_mbsnicoll) {
        CHECK(p_mbsncoll((const unsigned char *)"abcX", (const unsigned char *)"abcY", 3) == 0, "%s _mbsncoll", dll_name);
        CHECK(p_mbsnicoll((const unsigned char *)"AbCX", (const unsigned char *)"aBcY", 3) == 0, "%s _mbsnicoll", dll_name);
        CHECK(p_mbsncoll(NULL, (const unsigned char *)"a", 1) == 0x7fffffff, "%s _mbsncoll NULL -> _NLSCMPERROR", dll_name);
    }
    if (p_longjmpex) {
        jmp_buf jb;
        volatile int jumped = 0;
        int v = setjmp(jb);
        if (v == 0) {
            p_longjmpex(jb, 77);
        } else {
            jumped = v;
        }
        CHECK(jumped == 77, "%s _longjmpex returned 77 (got %d)", dll_name, (int)jumped);
    }

    /* 5. _strtoi64 / _strtoui64 / _wcstoi64 / _wcstoui64 */
    int64_t (__cdecl *p_strtoi64)(const char *, char **, int) =
        GPA(hMod, "_strtoi64", int64_t (__cdecl *)(const char *, char **, int));
    uint64_t (__cdecl *p_strtoui64)(const char *, char **, int) =
        GPA(hMod, "_strtoui64", uint64_t (__cdecl *)(const char *, char **, int));
    int64_t (__cdecl *p_wcstoi64)(const wchar_t *, wchar_t **, int) =
        GPA(hMod, "_wcstoi64", int64_t (__cdecl *)(const wchar_t *, wchar_t **, int));
    uint64_t (__cdecl *p_wcstoui64)(const wchar_t *, wchar_t **, int) =
        GPA(hMod, "_wcstoui64", uint64_t (__cdecl *)(const wchar_t *, wchar_t **, int));
    CHECK(p_strtoi64 && p_strtoui64 && p_wcstoi64 && p_wcstoui64, "%s *toi64/*toui64 present", dll_name);
    if (p_strtoi64 && p_strtoui64 && p_wcstoi64 && p_wcstoui64) {
        char *ep = NULL;
        CHECK(p_strtoi64("-9000000000000", &ep, 10) == -9000000000000LL && ep && *ep == 0, "%s _strtoi64", dll_name);
        CHECK(p_strtoui64("0x123456789ABCDEF0", &ep, 16) == 0x123456789ABCDEF0ULL, "%s _strtoui64", dll_name);
        wchar_t *wep = NULL;
        CHECK(p_wcstoi64(L"1234567890123", &wep, 10) == 1234567890123LL, "%s _wcstoi64", dll_name);
        CHECK(p_wcstoui64(L"18446744073709551615", &wep, 10) == 18446744073709551615ULL, "%s _wcstoui64", dll_name);
    }

    /* 6. C++ exception / bad_cast / type_info + __CxxCallUnwindDtor */
#ifdef _WIN64
    typedef struct test_exc_obj *(__cdecl *exc_ctor_t)(struct test_exc_obj *, const char *const *);
    typedef const char *(__cdecl *exc_what_t)(const struct test_exc_obj *);
    typedef void (__cdecl *exc_dtor_t)(struct test_exc_obj *);
    exc_ctor_t p_exc_ctor = GPA(hMod, "??0exception@@QEAA@AEBQEBD@Z", exc_ctor_t);
    exc_what_t p_exc_what = GPA(hMod, "?what@exception@@UEBAPEBDXZ", exc_what_t);
    exc_dtor_t p_exc_dtor = GPA(hMod, "??1exception@@UEAA@XZ", exc_dtor_t);
    void *p_bc_ctor = GPA(hMod, "??0bad_cast@@QEAA@PEBD@Z", void *);
    void *p_ti_dtor = GPA(hMod, "??1type_info@@UEAA@XZ", void *);
#else
    typedef struct test_exc_obj *(__attribute__((thiscall)) *exc_ctor_t)(struct test_exc_obj *, const char *const *);
    typedef const char *(__attribute__((thiscall)) *exc_what_t)(const struct test_exc_obj *);
    typedef void (__attribute__((thiscall)) *exc_dtor_t)(struct test_exc_obj *);
    exc_ctor_t p_exc_ctor = GPA(hMod, "??0exception@@QAE@ABQBD@Z", exc_ctor_t);
    exc_what_t p_exc_what = GPA(hMod, "?what@exception@@UBEPBDXZ", exc_what_t);
    exc_dtor_t p_exc_dtor = GPA(hMod, "??1exception@@UAE@XZ", exc_dtor_t);
    void *p_bc_ctor = GPA(hMod, "??0bad_cast@@QAE@PBD@Z", void *);
    void *p_ti_dtor = GPA(hMod, "??1type_info@@UAE@XZ", void *);
#endif
    CHECK(p_exc_ctor && p_exc_what && p_exc_dtor && p_bc_ctor && p_ti_dtor,
          "%s C++ exception/bad_cast/type_info present", dll_name);
    if (p_exc_ctor && p_exc_what && p_exc_dtor) {
        struct test_exc_obj ex;
        const char *msg = "legacy_crt_exc";
        p_exc_ctor(&ex, &msg);
        CHECK(strcmp(p_exc_what(&ex), "legacy_crt_exc") == 0, "%s exception::what()", dll_name);
        p_exc_dtor(&ex);
    }

    void (__cdecl *p_unwind_dtor)(void *, void *) =
        GPA(hMod, "__CxxCallUnwindDtor", void (__cdecl *)(void *, void *));
    CHECK(p_unwind_dtor != NULL, "%s __CxxCallUnwindDtor present", dll_name);
    if (p_unwind_dtor) {
        int dummy_obj = 0;
        g_dtor_this = NULL;
        p_unwind_dtor((void *)test_unwind_dtor, &dummy_obj);
        CHECK(g_dtor_this == &dummy_obj, "%s __CxxCallUnwindDtor called dtor with this", dll_name);
    }

    /* 7. msvcr71-specific C++ counted swprintf / vswprintf overloads + M1 isolation */
    if (!is_71) {
        CHECK(GetProcAddress(hMod, "?swprintf@@YAHPAGIPBGZZ") == NULL, "M1: msvcr70 does not leak msvcr71 ?swprintf");
        CHECK(GetProcAddress(hMod, "_CrtDbgReport") == NULL, "M1: msvcr70 does not leak msvcrtd _CrtDbgReport");
    }
    if (is_71) {
        int (__cdecl *p_swp1)(wchar_t *, size_t, const wchar_t *, ...) =
            GPA(hMod, "?swprintf@@YAHPAGIPBGZZ", int (__cdecl *)(wchar_t *, size_t, const wchar_t *, ...));
        int (__cdecl *p_swp2)(wchar_t *, size_t, const wchar_t *, ...) =
            GPA(hMod, "?swprintf@@YAHPA_WIPB_WZZ", int (__cdecl *)(wchar_t *, size_t, const wchar_t *, ...));
        int (__cdecl *p_vswp1)(wchar_t *, size_t, const wchar_t *, va_list) =
            GPA(hMod, "?vswprintf@@YAHPAGIPBGPAD@Z", int (__cdecl *)(wchar_t *, size_t, const wchar_t *, va_list));
        int (__cdecl *p_vswp2)(wchar_t *, size_t, const wchar_t *, va_list) =
            GPA(hMod, "?vswprintf@@YAHPA_WIPB_WPAD@Z", int (__cdecl *)(wchar_t *, size_t, const wchar_t *, va_list));
        CHECK(p_swp1 && p_swp2 && p_vswp1 && p_vswp2, "msvcr71 C++ swprintf/vswprintf overloads present");
        if (p_swp1 && p_swp2 && p_vswp1 && p_vswp2) {
            wchar_t wb[64];
            int r1 = p_swp1(wb, 64, L"n=%d", 123);
            CHECK(r1 == 5 && wcscmp(wb, L"n=123") == 0, "msvcr71 ?swprintf(PAG)");
            int r2 = p_swp2(wb, 64, L"s=%ls", L"ok");
            CHECK(r2 == 4 && wcscmp(wb, L"s=ok") == 0, "msvcr71 ?swprintf(PA_W)");
            int r3 = call_vswprintf_helper(p_vswp1, wb, 64, L"v=%d", 45);
            CHECK(r3 == 4 && wcscmp(wb, L"v=45") == 0, "msvcr71 ?vswprintf(PAG)");
            int r4 = call_vswprintf_helper(p_vswp2, wb, 64, L"x=%x", 0xAB);
            CHECK(r4 == 4 && wcscmp(wb, L"x=ab") == 0, "msvcr71 ?vswprintf(PA_W)");
        }
    }

#if !defined(_WIN64)
    /* 8. i386-only _chkesp + Pentium FDIV helpers */
    void *p_chkesp = GPA(hMod, "_chkesp", void *);
    void *p_fdiv_m16i = GPA(hMod, "_adj_fdiv_m16i", void *);
    void *p_fdiv_m32 = GPA(hMod, "_adj_fdiv_m32", void *);
    void *p_fdiv_m32i = GPA(hMod, "_adj_fdiv_m32i", void *);
    void *p_fdiv_m64 = GPA(hMod, "_adj_fdiv_m64", void *);
    void *p_fdivr_m32 = GPA(hMod, "_adj_fdivr_m32", void *);
    void *p_fdivr_m64 = GPA(hMod, "_adj_fdivr_m64", void *);
    void *p_fdiv_r = GPA(hMod, "_adj_fdiv_r", void *);
    void *p_safe_fdiv = GPA(hMod, "_safe_fdiv", void *);
    void *p_safe_fdivr = GPA(hMod, "_safe_fdivr", void *);
    void *p_fpatan = GPA(hMod, "_adj_fpatan", void *);
    void *p_fprem = GPA(hMod, "_adj_fprem", void *);
    void *p_fprem1 = GPA(hMod, "_adj_fprem1", void *);
    void *p_fptan = GPA(hMod, "_adj_fptan", void *);
    CHECK(p_chkesp && p_fdiv_m16i && p_fdiv_m32 && p_fdiv_m32i && p_fdiv_m64 &&
          p_fdivr_m32 && p_fdivr_m64 && p_fdiv_r && p_safe_fdiv && p_safe_fdivr &&
          p_fpatan && p_fprem && p_fprem1 && p_fptan,
          "%s i386 _chkesp & _adj_fdiv/_safe_fdiv exports present", dll_name);
    if (p_chkesp) {
        /* Set ZF=1 (cmp eax, eax) and call _chkesp: must return cleanly without trapping */
        __asm__ volatile("xorl %%eax, %%eax\n\tcall *%0" :: "r"(p_chkesp) : "eax", "cc");
    }
    if (p_fdiv_m64 && p_fdivr_m32 && p_safe_fdiv && p_safe_fdivr) {
        double num = 84.0, den = 2.0, res = 0.0;
        __asm__ volatile("fldl %2\n\tpushl 4+%3\n\tpushl %3\n\tcall *%1\n\tfstpl %0"
                         : "=m"(res) : "r"(p_fdiv_m64), "m"(num), "m"(den) : "st", "memory");
        CHECK(fabs(res - 42.0) < 1e-9, "%s _adj_fdiv_m64: got %f", dll_name, res);

        float fnum = 20.0f;
        double fden = 4.0;
        __asm__ volatile("fldl %2\n\tpushl %3\n\tcall *%1\n\tfstpl %0"
                         : "=m"(res) : "r"(p_fdivr_m32), "m"(fden), "m"(fnum) : "st", "memory");
        CHECK(fabs(res - 5.0) < 1e-9, "%s _adj_fdivr_m32: got %f", dll_name, res);

        double a = 15.0, b = 3.0;
        __asm__ volatile("fldl %2\n\tfldl %3\n\tcall *%1\n\tfstpl %0"
                         : "=m"(res) : "r"(p_safe_fdiv), "m"(a), "m"(b) : "st", "st(1)");
        CHECK(fabs(res - 5.0) < 1e-9, "%s _safe_fdiv: got %f", dll_name, res);

        __asm__ volatile("fldl %2\n\tfldl %3\n\tcall *%1\n\tfstpl %0"
                         : "=m"(res) : "r"(p_safe_fdivr), "m"(b), "m"(a) : "st", "st(1)");
        CHECK(fabs(res - 5.0) < 1e-9, "%s _safe_fdivr: got %f", dll_name, res);
    }
#endif

    FreeLibrary(hMod);
}

static void test_cgetws_eof_parent(void)
{
    /* H1: spawn child with empty-pipe stdin (EOF) so _cgetws sees WEOF (0xFFFF) cleanly */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hr = NULL, hw = NULL;
    CHECK(CreatePipe(&hr, &hw, &sa, 0) != 0, "H1: CreatePipe for _cgetws EOF");
    if (!hr || !hw) return;
    CloseHandle(hw); /* immediate EOF on read end */

    char exe[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --cgetws-eof", exe);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hr;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hr);
    CHECK(ok != 0, "H1: CreateProcessA --cgetws-eof");
    if (ok) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(ec == 0, "H1: _cgetws EOF child exited cleanly (ec=%lu)", (unsigned long)ec);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--cgetws-eof") == 0) {
        HMODULE h70 = LoadLibraryA("msvcr70.dll");
        if (!h70) return 2;
        wchar_t *(__cdecl *p_cgetws)(wchar_t *) = GPA(h70, "_cgetws", wchar_t *(__cdecl *)(wchar_t *));
        if (!p_cgetws) return 3;
        wchar_t buf[16];
        for (int i = 0; i < 16; i++) buf[i] = 0x1234;
        buf[0] = 10;
        wchar_t *r = p_cgetws(buf);
        if (r != NULL || buf[1] != 0 || buf[2] != 0 || buf[3] == 0xFFFF) return 4;
        return 0;
    }

    HMODULE hMsvc = LoadLibraryA("msvcrt.dll");
    CHECK(hMsvc != NULL, "LoadLibraryA(msvcrt.dll)");
    if (!hMsvc) return 1;

    /* M1: msvcrt must NEVER leak crtdll/msvcrtd/msvcr70/msvcr71 private exports */
    CHECK(GetProcAddress(hMsvc, "_HUGE_dll") == NULL, "M1: msvcrt!_HUGE_dll == NULL");
    CHECK(GetProcAddress(hMsvc, "__GetMainArgs") == NULL, "M1: msvcrt!__GetMainArgs == NULL");
    /* Windows' msvcrt.dll has the debug CRT's names (Wine msvcrt.spec lists them; 251e6bd2): only its siblings lack them */
    CHECK(GetProcAddress(hMsvc, "_CrtDbgReport") != NULL, "msvcrt!_CrtDbgReport");
    CHECK(GetProcAddress(hMsvc, "_malloc_dbg") != NULL, "msvcrt!_malloc_dbg");
    CHECK(GetProcAddress(hMsvc, "_set_security_error_handler") == NULL, "M1: msvcrt!_set_security_error_handler == NULL");
    CHECK(GetProcAddress(hMsvc, "?swprintf@@YAHPAGIPBGZZ") == NULL, "M1: msvcrt!?swprintf == NULL");

    test_crtdll(hMsvc);
    test_msvcrtd(hMsvc);
    test_msvcr7x("msvcr70.dll", 0);
    test_msvcr7x("msvcr71.dll", 1);
    test_cgetws_eof_parent();

    if (g_fails != 0) {
        fprintf(stderr, "P3_LEGACY_CRT_461 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("P3_LEGACY_CRT_461 OK\n");
    return 0;
}
