/* Regression test for New World & runtime-wide hot-path leaf prologue elimination:
 * CRT narrow/wide ctype/case/stricmp/wcsicmp (startup C-locale, explicit _locale_t,
 * global 1252/UTF-8, per-thread locale), fenv, ntdll CRT, Sleep/SleepEx/APC, CS, CV,
 * InitOnce, SRWLock, and QPC parity. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <errno.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

typedef int (__cdecl *fn_i_i)(int);
typedef int (__cdecl *fn_i_ip)(int, void *);
typedef int (__cdecl *fn_i_ii)(int, int);
typedef int (__cdecl *fn_i_iip)(int, int, void *);
typedef WCHAR (__cdecl *fn_w_w)(WCHAR);
typedef WCHAR (__cdecl *fn_w_wp)(WCHAR, void *);
typedef int (__cdecl *fn_i_w)(WCHAR);
typedef int (__cdecl *fn_i_ww)(WCHAR, WORD);
typedef int (__cdecl *fn_i_ss)(const char *, const char *);
typedef int (__cdecl *fn_i_ssp)(const char *, const char *, void *);
typedef int (__cdecl *fn_i_ssn)(const char *, const char *, size_t);
typedef int (__cdecl *fn_i_ssnp)(const char *, const char *, size_t, void *);
typedef int (__cdecl *fn_i_ws)(const WCHAR *, const WCHAR *);
typedef int (__cdecl *fn_i_wsn)(const WCHAR *, const WCHAR *, size_t);
typedef char *(__cdecl *fn_setloc)(int, const char *);
typedef void *(__cdecl *fn_createloc)(int, const char *);
typedef void (__cdecl *fn_freeloc)(void *);
typedef int (__cdecl *fn_cfgth)(int);
typedef int *(__cdecl *fn_errno)(void);
typedef unsigned (__cdecl *fn_u_v)(void);
typedef unsigned (__cdecl *fn_u_uu)(unsigned, unsigned);
typedef void (__cdecl *fn_v_v)(void);
typedef int (__cdecl *fn_i_v)(void);
typedef int (__cdecl *fn_i_mem)(const void *, const void *, size_t);
typedef WCHAR *(__cdecl *fn_ws_ws)(WCHAR *);
typedef int (__cdecl *fn_i_ws_n)(WCHAR *, size_t);
typedef char *(__cdecl *fn_s_s)(char *);
typedef int (__cdecl *fn_i_s_n_i)(char *, size_t, int);
typedef int (__cdecl *fn_i_s_n_i_n)(char *, size_t, int, size_t);
typedef int (__cdecl *fn_i_ws_n_w)(WCHAR *, size_t, WCHAR);
typedef int (__cdecl *fn_i_ws_n_w_n)(WCHAR *, size_t, WCHAR, size_t);
typedef WCHAR *(__cdecl *fn_wmemset)(WCHAR *, WCHAR, size_t);
typedef WCHAR *(__cdecl *fn_wcspbrk)(const WCHAR *, const WCHAR *);
typedef size_t (__cdecl *fn_wcsspn)(const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *fn_rtl_cs_locked)(CRITICAL_SECTION *);

#define GP(mod, type, name) ((type)(void *)GetProcAddress((mod), (name)))

struct per_thread_ctx {
    HMODULE mod;
    int ok;
};

static DWORD WINAPI per_thread_worker(LPVOID arg)
{
    struct per_thread_ctx *ctx = (struct per_thread_ctx *)arg;
    fn_i_i p_tolower = GP(ctx->mod, fn_i_i, "tolower");
    fn_i_i p_isalpha = GP(ctx->mod, fn_i_i, "isalpha");
    fn_i_ss p_stricmp = GP(ctx->mod, fn_i_ss, "_stricmp");
    fn_i_ip p_tolower_l = GP(ctx->mod, fn_i_ip, "_tolower_l");
    fn_w_w p_towlower = GP(ctx->mod, fn_w_w, "towlower");
    fn_setloc p_setloc = GP(ctx->mod, fn_setloc, "setlocale");

    /* Worker starts in global locale (or explicitly switches to "C" independently of main thread's 1252). */
    if (!p_setloc || !p_setloc(0 /* LC_ALL */, "C")) { ctx->ok = 0; return 1; }
    int good = 1;
    if (p_tolower('Z') != 'z') good = 0;
    if (p_tolower(0xC4) != 0xC4) good = 0;
    if (p_tolower_l(0xC4, NULL) != 0xC4) good = 0;
    if (p_isalpha(0xE4) != 0) good = 0;
    if (p_stricmp("\xC4", "\xE4") == 0) good = 0;
    if (p_towlower(0x00C4) != 0x00C4) good = 0;
    ctx->ok = good;
    return 0;
}

static void test_crt_dll(const char *dll_name)
{
    HMODULE mod = LoadLibraryA(dll_name);
    CHECK(mod != NULL, dll_name);
    if (!mod) return;

    fn_i_i p_tolower = GP(mod, fn_i_i, "tolower");
    fn_i_i p_toupper = GP(mod, fn_i_i, "toupper");
    fn_i_i p__tolower = GP(mod, fn_i_i, "_tolower");
    fn_i_i p__toupper = GP(mod, fn_i_i, "_toupper");
    fn_i_ip p_tolower_l = GP(mod, fn_i_ip, "_tolower_l");
    fn_i_ip p_toupper_l = GP(mod, fn_i_ip, "_toupper_l");
    fn_i_i p_isalpha = GP(mod, fn_i_i, "isalpha");
    fn_i_i p_isdigit = GP(mod, fn_i_i, "isdigit");
    fn_i_i p_isalnum = GP(mod, fn_i_i, "isalnum");
    fn_i_i p_isspace = GP(mod, fn_i_i, "isspace");
    fn_i_i p_isupper = GP(mod, fn_i_i, "isupper");
    fn_i_i p_islower = GP(mod, fn_i_i, "islower");
    fn_i_i p_isxdigit = GP(mod, fn_i_i, "isxdigit");
    fn_i_i p_ispunct = GP(mod, fn_i_i, "ispunct");
    fn_i_i p_isprint = GP(mod, fn_i_i, "isprint");
    fn_i_i p_isgraph = GP(mod, fn_i_i, "isgraph");
    fn_i_i p_iscntrl = GP(mod, fn_i_i, "iscntrl");
    fn_i_ii p_isctype = GP(mod, fn_i_ii, "_isctype");
    fn_i_iip p_isctype_l = GP(mod, fn_i_iip, "_isctype_l");
    fn_i_ip p_ispunct_l = GP(mod, fn_i_ip, "_ispunct_l");
    fn_i_ss p_stricmp = GP(mod, fn_i_ss, "_stricmp");
    fn_i_ssp p_stricmp_l = GP(mod, fn_i_ssp, "_stricmp_l");
    fn_i_ssn p_strnicmp = GP(mod, fn_i_ssn, "_strnicmp");
    fn_i_ssnp p_strnicmp_l = GP(mod, fn_i_ssnp, "_strnicmp_l");
    fn_i_ws p_wcsicmp = GP(mod, fn_i_ws, "_wcsicmp");
    fn_i_wsn p_wcsnicmp = GP(mod, fn_i_wsn, "_wcsnicmp");
    fn_w_w p_towlower = GP(mod, fn_w_w, "towlower");
    fn_w_w p_towupper = GP(mod, fn_w_w, "towupper");
    fn_w_wp p_towlower_l = GP(mod, fn_w_wp, "_towlower_l");
    fn_w_wp p_towupper_l = GP(mod, fn_w_wp, "_towupper_l");
    fn_setloc p_setloc = GP(mod, fn_setloc, "setlocale");
    fn_createloc p_createloc = GP(mod, fn_createloc, "_create_locale");
    fn_freeloc p_freeloc = GP(mod, fn_freeloc, "_free_locale");
    fn_cfgth p_cfgth = GP(mod, fn_cfgth, "_configthreadlocale");
    fn_errno p_errno = GP(mod, fn_errno, "_errno");

    CHECK(p_tolower && p_toupper && p_tolower_l && p_toupper_l, "case exports");
    CHECK(p_isalpha && p_isdigit && p_isalnum && p_isspace && p_isupper && p_islower && p_isxdigit, "ctype exports");
    CHECK(p_ispunct && p_isprint && p_isgraph && p_iscntrl && p_isctype && p_isctype_l && p_ispunct_l, "ctype ext exports");
    CHECK(p_stricmp && p_stricmp_l && p_strnicmp && p_strnicmp_l && p_wcsicmp && p_wcsnicmp, "icmp exports");
    CHECK(p_towlower && p_towupper && p_towlower_l && p_towupper_l, "tow exports");
    CHECK(p_setloc && p_createloc && p_freeloc && p_cfgth && p_errno, "locale exports");
    if (!p_tolower || !p_setloc || !p_createloc || !p_freeloc) return;

    /* 1. Startup C-locale BEFORE any setlocale() call (exercises static crt_*_fast[2] & crt_*_ascii). */
    CHECK(p_tolower('A') == 'a' && p_tolower('Z') == 'z' && p_tolower('a') == 'a' && p_tolower('0') == '0', "startup tolower ASCII");
    CHECK(p_toupper('a') == 'A' && p_toupper('z') == 'Z' && p_toupper('A') == 'A' && p_toupper('9') == '9', "startup toupper ASCII");
    CHECK(p_tolower(0xC4) == 0xC4 && p_toupper(0xE4) == 0xE4, "startup C-locale high byte unchanged");
    CHECK(p_tolower(-1) == -1 && p_toupper(-1) == -1 && p_tolower(300) == 300 && p_toupper(300) == 300, "startup EOF/OOB case");
    CHECK(p__tolower('A') == 'a' && p__toupper('a') == 'A', "_tolower/_toupper");
    CHECK(p_tolower_l('M', NULL) == 'm' && p_toupper_l('m', NULL) == 'M', "startup _tolower_l/_toupper_l NULL loc");
    CHECK(p_isalpha('A') != 0 && p_isalpha('z') != 0 && p_isalpha('0') == 0 && p_isalpha(0xE4) == 0 && p_isalpha(-1) == 0 && p_isalpha(256) == 0, "startup isalpha");
    CHECK(p_isdigit('5') != 0 && p_isdigit('a') == 0 && p_isalnum('7') != 0 && p_isspace(' ') != 0 && p_isspace('\t') != 0, "startup isdigit/alnum/space");
    CHECK(p_isupper('Q') != 0 && p_isupper('q') == 0 && p_islower('q') != 0 && p_islower('Q') == 0, "startup isupper/lower");
    CHECK(p_isxdigit('f') != 0 && p_isxdigit('F') != 0 && p_isxdigit('g') == 0, "startup isxdigit");
    CHECK(p_ispunct('!') != 0 && p_ispunct('a') == 0 && p_ispunct_l('!', NULL) != 0, "startup ispunct/_l");
    CHECK(p_isprint(' ') != 0 && p_isprint('\t') == 0 && p_isgraph('!') != 0 && p_isgraph(' ') == 0 && p_iscntrl('\n') != 0, "startup isprint/graph/cntrl");
    CHECK(p_isctype('A', 1) != 0 && p_isctype_l('a', 2, NULL) != 0 && p_isctype(300, 0x1ff) == 0, "startup _isctype/_l");

    CHECK(p_stricmp("Hello_World", "hello_world") == 0, "startup _stricmp eq");
    CHECK(p_stricmp("abc", "ABD") < 0 && p_stricmp("abd", "ABC") > 0, "startup _stricmp diff");
    CHECK(p_stricmp("\xC4", "\xE4") != 0, "startup _stricmp C-locale high byte");
    CHECK(p_stricmp_l("AbC", "aBc", NULL) == 0, "startup _stricmp_l NULL");
    CHECK(p_strnicmp("AbCd", "aBcX", 3) == 0 && p_strnicmp("AbCd", "aBcX", 4) < 0 && p_strnicmp("a", "z", 0) == 0, "startup _strnicmp");
    CHECK(p_strnicmp_l("AbCd", "aBcX", 3, NULL) == 0 && p_strnicmp_l("AbCd", "aBcX", 4, NULL) < 0, "startup _strnicmp_l");
    CHECK(p_wcsicmp(L"NewWorld", L"newworld") == 0 && p_wcsicmp(L"", L"") == 0, "startup _wcsicmp eq");
    CHECK(p_wcsicmp(L"abc", L"ABD") < 0 && p_wcsicmp(L"abD", L"abc") > 0, "startup _wcsicmp diff");
    CHECK(p_wcsnicmp(L"AbCd", L"aBcZ", 3) == 0 && p_wcsnicmp(L"AbCd", L"aBcZ", 4) < 0 && p_wcsnicmp(L"x", L"y", 0) == 0, "startup _wcsnicmp");
    CHECK(p_towlower(L'A') == L'a' && p_towlower(L'z') == L'z' && p_towlower(0x00C4) == 0x00C4, "startup towlower C-locale");
    CHECK(p_towupper(L'z') == L'Z' && p_towupper(L'A') == L'A' && p_towupper(0x00E4) == 0x00E4, "startup towupper C-locale");
    CHECK(p_towlower_l(L'A', NULL) == L'a' && p_towupper_l(L'a', NULL) == L'A', "startup _tow*_l NULL");

    /* 2. Explicit _locale_t (German_Germany.1252) while global is still C. */
    void *loc = p_createloc(0 /* LC_ALL */, "German_Germany.1252");
    CHECK(loc != NULL, "_create_locale German_Germany.1252");
    if (loc) {
        CHECK(p_tolower_l(0xC4, loc) == 0xE4 && p_toupper_l(0xE4, loc) == 0xC4, "_tolower_l/_toupper_l 1252");
        CHECK(p_isctype_l(0xE4, 0x103, loc) != 0 && p_ispunct_l(0xA7, loc) != 0, "_isctype_l/_ispunct_l 1252");
        CHECK(p_stricmp_l("\xC4", "\xE4", loc) == 0 && p_strnicmp_l("\xC4X", "\xE4Y", 1, loc) == 0, "_stricmp_l/_strnicmp_l 1252");
        CHECK(p_towlower_l(0x00C4, loc) == 0x00E4 && p_towupper_l(0x00E4, loc) == 0x00C4, "_towlower_l/_towupper_l 1252");
        /* Global must still be C. */
        CHECK(p_tolower(0xC4) == 0xC4 && p_towlower(0x00C4) == 0x00C4, "global still C with explicit _locale_t");
        p_freeloc(loc);
    }

    /* 3. Global 1252 locale, then UTF-8 locale (ensures UTF-8 towlower still maps non-ASCII). */
    CHECK(p_setloc(2 /* LC_CTYPE */, "German_Germany.1252") != NULL, "setlocale 1252");
    CHECK(p_tolower(0xC4) == 0xE4 && p_toupper(0xE4) == 0xC4, "global 1252 tolower/toupper");
    CHECK(p_isalpha(0xE4) != 0 && p_isupper(0xC4) != 0 && p_islower(0xE4) != 0, "global 1252 is*");
    CHECK(p_stricmp("\xC4", "\xE4") == 0 && p_strnicmp("\xC4" "Z", "\xE4" "A", 1) == 0, "global 1252 _stricmp/_strnicmp");
    CHECK(p_towlower(0x00C4) == 0x00E4 && p_towupper(0x00E4) == 0x00C4, "global 1252 towlower/towupper");

    if (p_setloc(2 /* LC_CTYPE */, ".UTF8") != NULL) {
        CHECK(p_tolower('A') == 'a' && p_tolower(0xC4) == 0xC4, "global UTF8 narrow tolower ASCII-only");
        CHECK(p_towlower(0x00C4) == 0x00E4 && p_towupper(0x00E4) == 0x00C4, "global UTF8 towlower/towupper Unicode");
    }

    /* 4. Per-thread locale (_configthreadlocale -> crt_*_fast[u] = NULL, exercises cold slow-path). */
    CHECK(p_setloc(0 /* LC_ALL */, "C") != NULL, "restore C before per-thread test");
    int prev_mode = p_cfgth(1 /* _ENABLE_PER_THREAD_LOCALE */);
    CHECK(prev_mode != -1, "_configthreadlocale enable");
    CHECK(p_setloc(2 /* LC_CTYPE */, "German_Germany.1252") != NULL, "per-thread setlocale 1252");
    CHECK(p_tolower(0xC4) == 0xE4 && p_isalpha(0xE4) != 0 && p_stricmp("\xC4", "\xE4") == 0, "per-thread main 1252");
    CHECK(p_tolower_l(0xC4, NULL) == 0xE4 && p_toupper_l(0xE4, NULL) == 0xC4, "per-thread main _tolower_l/_toupper_l");
    struct per_thread_ctx ctx = { mod, 0 };
    HANDLE th = CreateThread(NULL, 0, per_thread_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread per_thread_worker");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ctx.ok == 1, "per-thread worker independent C locale");
    }
    CHECK(p_setloc(0 /* LC_ALL */, "C") != NULL, "restore C");
    p_cfgth(prev_mode > 0 ? prev_mode : 2 /* _DISABLE_PER_THREAD_LOCALE */);

    /* 5. NULL / overflow error checks (only on msvcrt where invalid-param handler doesn't abort). */
    if (strcmp(dll_name, "msvcrt.dll") == 0) {
        *p_errno() = 0;
        CHECK(p_stricmp(NULL, "a") == INT_MAX && *p_errno() == EINVAL, "msvcrt _stricmp(NULL)");
        *p_errno() = 0;
        CHECK(p_strnicmp("a", "b", (size_t)INT_MAX + 1) == INT_MAX && *p_errno() == EINVAL, "msvcrt _strnicmp(>INT_MAX)");
        *p_errno() = 0;
        CHECK(p_wcsicmp(NULL, L"a") == INT_MAX && *p_errno() == EINVAL, "msvcrt _wcsicmp(NULL)");
    }

    /* 6. Wide ctype & pure-leaf helpers (exact 0/1 parity + & 0x1ff mask on cached wide_cache). */
    fn_i_w p_iswalpha = GP(mod, fn_i_w, "iswalpha");
    fn_i_w p_iswprint = GP(mod, fn_i_w, "iswprint");
    fn_i_w p_iswblank = GP(mod, fn_i_w, "iswblank");
    fn_i_w p_iswcsym = GP(mod, fn_i_w, "__iswcsym");
    fn_i_w p_iswcsymf = GP(mod, fn_i_w, "__iswcsymf");
    fn_i_w p_iswascii = GP(mod, fn_i_w, "iswascii");
    fn_i_i p_isascii = GP(mod, fn_i_i, "__isascii");
    fn_i_ww p_iswctype = GP(mod, fn_i_ww, "iswctype");
    fn_wmemset p_wmemset = GP(mod, fn_wmemset, "wmemset");
    fn_wcspbrk p_wcspbrk = GP(mod, fn_wcspbrk, "wcspbrk");
    fn_wcsspn p_wcsspn = GP(mod, fn_wcsspn, "wcsspn");
    fn_wcsspn p_wcscspn = GP(mod, fn_wcsspn, "wcscspn");
    if (p_iswalpha && p_iswprint && p_iswblank && p_iswcsym && p_iswcsymf && p_iswctype) {
        CHECK(p_iswprint(L' ') == 1 && p_iswprint(L'A') == 1 && p_iswprint(0x00E4) == 1 && p_iswprint(1) == 0, "iswprint 0/1 parity");
        CHECK(p_iswblank(L'\t') == 1 && p_iswblank(L' ') == 1 && p_iswblank(L'A') == 0, "iswblank 0/1 parity");
        CHECK(p_iswcsym(L'_') == 1 && p_iswcsym(L'5') == 1 && p_iswcsymf(L'_') == 1 && p_iswcsymf(L'5') == 0, "__iswcsym/__iswcsymf");
        CHECK(p_iswalpha(0x00E4) != 0 && p_iswctype(0x00E4, 0x8000) == 0, "iswctype 0x1ff mask on cached wide_cache");
    }
    if (p_iswascii && p_isascii) {
        CHECK(p_iswascii(0x7f) != 0 && p_iswascii(0x80) == 0 && p_isascii(0x7f) != 0 && p_isascii(0x80) == 0, "iswascii/__isascii");
    }
    if (p_wmemset && p_wcspbrk && p_wcsspn && p_wcscspn) {
        WCHAR wb[6];
        p_wmemset(wb, L'X', 5); wb[5] = 0;
        CHECK(wb[0] == L'X' && wb[4] == L'X', "wmemset");
        CHECK(p_wcspbrk(L"hello", L"lo") != NULL && *p_wcspbrk(L"hello", L"lo") == L'l', "wcspbrk");
        CHECK(p_wcsspn(L"aaab", L"a") == 3 && p_wcscspn(L"aaab", L"b") == 3, "wcsspn/wcscspn");
    }
}

struct ms_fenv_test { DWORD ctl, stat; };
typedef int (__cdecl *fn_i_fenv)(struct ms_fenv_test *);
typedef int (__cdecl *fn_i_cfenv)(const struct ms_fenv_test *);
typedef int (__cdecl *fn_i_u_i)(DWORD *, int);
typedef int (__cdecl *fn_i_cu_i)(const DWORD *, int);

struct fenv_loop_ctx {
    fn_i_fenv fegetenv;
    fn_i_cfenv fesetenv;
    fn_u_uu controlfp;
    fn_u_v statusfp;
    HANDLE ready;
    volatile LONG stop;
};

static DWORD WINAPI fenv_loop_worker(LPVOID arg)
{
    struct fenv_loop_ctx *c = (struct fenv_loop_ctx *)arg;
    struct ms_fenv_test env;
    SetEvent(c->ready);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->fegetenv(&env);
        c->fesetenv(&env);
        (void)c->controlfp(0, 0);
        (void)c->statusfp();
    }
    return 0;
}

static void test_fenv(void)
{
    HMODULE msv = LoadLibraryA("msvcrt.dll");
    HMODULE ucr = LoadLibraryA("ucrtbase.dll");
    CHECK(msv != NULL && ucr != NULL, "load msvcrt & ucrtbase for fenv");
    if (!msv || !ucr) return;

    fn_v_v p_fpreset = GP(msv, fn_v_v, "_fpreset");
    fn_u_v p_statusfp = GP(msv, fn_u_v, "_statusfp");
    fn_u_v p_clearfp = GP(msv, fn_u_v, "_clearfp");
    fn_u_uu p_controlfp = GP(msv, fn_u_uu, "_controlfp");
    fn_i_v p_fegetround = GP(ucr, fn_i_v, "fegetround");
    fn_i_i p_fesetround = GP(ucr, fn_i_i, "fesetround");
    fn_i_i p_fetestexcept = GP(ucr, fn_i_i, "fetestexcept");
    fn_i_i p_feclearexcept = GP(ucr, fn_i_i, "feclearexcept");
    fn_i_i p_feraiseexcept = GP(ucr, fn_i_i, "feraiseexcept");
    fn_i_fenv p_fegetenv = GP(ucr, fn_i_fenv, "fegetenv");
    fn_i_cfenv p_fesetenv = GP(ucr, fn_i_cfenv, "fesetenv");
    fn_i_fenv p_feholdexcept = GP(ucr, fn_i_fenv, "feholdexcept");
    fn_i_cfenv p_feupdateenv = GP(ucr, fn_i_cfenv, "feupdateenv");
    fn_i_u_i p_fegetexceptflag = GP(ucr, fn_i_u_i, "fegetexceptflag");
    fn_i_cu_i p_fesetexceptflag = GP(ucr, fn_i_cu_i, "fesetexceptflag");

    CHECK(p_fpreset && p_statusfp && p_clearfp && p_controlfp && p_fegetround && p_fesetround && p_fetestexcept && p_feclearexcept && p_feraiseexcept, "fenv exports");
    CHECK(p_fegetenv && p_fesetenv && p_feholdexcept && p_feupdateenv && p_fegetexceptflag && p_fesetexceptflag, "fenv env/flag exports");
    if (!p_fpreset || !p_feraiseexcept || !p_fegetenv) return;

    p_fpreset();
    CHECK(p_fegetround() == 0 /* FE_TONEAREST */, "fenv default round");
    CHECK(p_fesetround(0x200 /* FE_UPWARD */) == 0 && p_fegetround() == 0x200, "fenv fesetround/fegetround");
    CHECK(p_fesetround(0) == 0 && p_fegetround() == 0, "fenv restore FE_TONEAREST");

    CHECK(p_feclearexcept(0x1F) == 0 && p_fetestexcept(0x1F) == 0, "feclearexcept");
    CHECK(p_feraiseexcept(0x08 | 0x04 /* ZERODIVIDE | OVERFLOW */) == 0, "feraiseexcept");
    CHECK((p_fetestexcept(0x1F) & 0x0C) == 0x0C, "fetestexcept sees raised bits");
    CHECK((p_statusfp() & 0x0C) == 0x0C, "_statusfp sees raised bits");
    unsigned prev = p_clearfp();
    CHECK((prev & 0x0C) == 0x0C && p_fetestexcept(0x1F) == 0 && p_statusfp() == 0, "_clearfp returns & clears");

    /* Full fenv_t / fexcept_t roundtrip + _controlfp + async SuspendThread/GetThreadContext unwind check. */
    struct ms_fenv_test env = {0, 0};
    DWORD flag = 0;
    CHECK(p_fegetenv(&env) == 0, "fegetenv");
    CHECK(p_feraiseexcept(0x08 /* ZERODIVIDE */) == 0, "feraiseexcept ZERODIVIDE");
    CHECK(p_fegetexceptflag(&flag, 0x1F) == 0, "fegetexceptflag");
    CHECK(p_feclearexcept(0x1F) == 0 && p_fetestexcept(0x08) == 0, "clear before fesetexceptflag");
    CHECK(p_fesetexceptflag(&flag, 0x08) == 0 && (p_fetestexcept(0x1F) & 0x08) == 0x08, "fesetexceptflag restores");
    CHECK(p_feholdexcept(&env) == 0 && p_fetestexcept(0x1F) == 0, "feholdexcept clears");
    CHECK(p_feraiseexcept(0x04 /* OVERFLOW */) == 0, "feraiseexcept OVERFLOW under hold");
    CHECK(p_feupdateenv(&env) == 0 && (p_fetestexcept(0x1F) & 0x0C) == 0x0C, "feupdateenv merges");
    CHECK(p_fesetenv(&env) == 0, "fesetenv");
    p_fpreset();

    struct fenv_loop_ctx fctx = { p_fegetenv, p_fesetenv, p_controlfp, p_statusfp, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE fth = CreateThread(NULL, 0, fenv_loop_worker, &fctx, 0, NULL);
    CHECK(fth != NULL && fctx.ready != NULL, "CreateThread fenv_loop_worker");
    if (fth && fctx.ready) {
        WaitForSingleObject(fctx.ready, 5000);
        int susp_ok = 1;
        for (int i = 0; i < 16; i++) {
            if (SuspendThread(fth) == (DWORD)-1) { susp_ok = 0; break; }
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(fth, &ctx)) susp_ok = 0;
            if (ResumeThread(fth) == (DWORD)-1) { susp_ok = 0; break; }
            Sleep(0);
        }
        InterlockedExchange(&fctx.stop, 1);
        WaitForSingleObject(fth, 5000);
        CloseHandle(fth);
        CHECK(susp_ok, "SuspendThread/GetThreadContext over fenv %rbp-CFA functions");
    }
    if (fctx.ready) CloseHandle(fctx.ready);
}

static void test_ntdll_crt(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    fn_i_i p_isalpha = GP(nt, fn_i_i, "isalpha");
    fn_i_i p_isdigit = GP(nt, fn_i_i, "isdigit");
    fn_i_i p_isspace = GP(nt, fn_i_i, "isspace");
    fn_i_i p_isprint = GP(nt, fn_i_i, "isprint");
    fn_i_i p_tolower = GP(nt, fn_i_i, "tolower");
    fn_i_i p_toupper = GP(nt, fn_i_i, "toupper");
    fn_w_w p_towlower = GP(nt, fn_w_w, "towlower");
    fn_w_w p_towupper = GP(nt, fn_w_w, "towupper");
    fn_i_w p_iswalpha = GP(nt, fn_i_w, "iswalpha");
    fn_i_ww p_iswctype = GP(nt, fn_i_ww, "iswctype");
    fn_i_ss p_stricmp = GP(nt, fn_i_ss, "_stricmp");
    fn_i_ssn p_strnicmp = GP(nt, fn_i_ssn, "_strnicmp");
    fn_i_mem p_memicmp = GP(nt, fn_i_mem, "_memicmp");
    fn_i_ws p_wcsicmp = GP(nt, fn_i_ws, "_wcsicmp");
    fn_i_wsn p_wcsnicmp = GP(nt, fn_i_wsn, "_wcsnicmp");
    fn_ws_ws p_wcslwr = GP(nt, fn_ws_ws, "_wcslwr");
    fn_ws_ws p_wcsupr = GP(nt, fn_ws_ws, "_wcsupr");
    fn_i_ws_n p_wcslwr_s = GP(nt, fn_i_ws_n, "_wcslwr_s");
    fn_i_ws_n p_wcsupr_s = GP(nt, fn_i_ws_n, "_wcsupr_s");
    fn_s_s p_strlwr = GP(nt, fn_s_s, "_strlwr");
    fn_s_s p_strupr = GP(nt, fn_s_s, "_strupr");
    fn_i_s_n_i p_strset_s = GP(nt, fn_i_s_n_i, "_strset_s");
    fn_i_s_n_i_n p_strnset_s = GP(nt, fn_i_s_n_i_n, "_strnset_s");
    fn_i_ws_n_w p_wcsset_s = GP(nt, fn_i_ws_n_w, "_wcsset_s");
    fn_i_ws_n_w_n p_wcsnset_s = GP(nt, fn_i_ws_n_w_n, "_wcsnset_s");

    CHECK(p_isalpha('A') != 0 && p_isalpha(0x80) == 0 && p_isdigit('9') != 0 && p_isspace('\t') != 0 && p_isprint('\t') == 0, "ntdll is*");
    CHECK(p_tolower('Z') == 'z' && p_tolower(0x141) == 0x161 && p_toupper('a') == 'A', "ntdll tolower/toupper");
    CHECK(p_towlower(0x00C4) == 0x00E4 && p_towupper(0x00E4) == 0x00C4 && p_iswalpha(0x00C4) != 0 && p_iswctype(L'A', 1) != 0, "ntdll wide case/type");
    CHECK(p_stricmp("AbC", "aBc") == 0 && p_strnicmp("AbCd", "aBcX", 3) == 0 && p_memicmp("AbC", "aBc", 3) == 0, "ntdll narrow icmp");
    CHECK(p_wcsicmp(L"AbC", L"aBc") == 0 && p_wcsnicmp(L"AbCd", L"aBcX", 3) == 0, "ntdll wide icmp");
    WCHAR ws[8] = L"AbC";
    CHECK(p_wcslwr(ws) == ws && wcscmp(ws, L"abc") == 0, "ntdll _wcslwr");
    CHECK(p_wcsupr(ws) == ws && wcscmp(ws, L"ABC") == 0, "ntdll _wcsupr");
    CHECK(p_wcslwr_s(ws, 8) == 0 && wcscmp(ws, L"abc") == 0, "ntdll _wcslwr_s");
    CHECK(p_wcsupr_s(ws, 8) == 0 && wcscmp(ws, L"ABC") == 0, "ntdll _wcsupr_s");
    CHECK(p_wcsnset_s(ws, 8, L'x', 2) == 0 && wcscmp(ws, L"xxC") == 0, "ntdll _wcsnset_s");
    CHECK(p_wcsset_s(ws, 8, L'z') == 0 && wcscmp(ws, L"zzz") == 0, "ntdll _wcsset_s");
    char ns[8] = "AbC";
    CHECK(p_strlwr(ns) == ns && strcmp(ns, "abc") == 0, "ntdll _strlwr");
    CHECK(p_strupr(ns) == ns && strcmp(ns, "ABC") == 0, "ntdll _strupr");
    CHECK(p_strnset_s(ns, 8, 'x', 2) == 0 && strcmp(ns, "xxC") == 0, "ntdll _strnset_s");
    CHECK(p_strset_s(ns, 8, 'z') == 0 && strcmp(ns, "zzz") == 0, "ntdll _strset_s");
}

static volatile LONG g_apc_ran = 0;
static void CALLBACK apc_cb(ULONG_PTR p)
{
    InterlockedExchangeAdd(&g_apc_ran, (LONG)p);
}

struct cs_probe_ctx {
    CRITICAL_SECTION *cs;
    fn_rtl_cs_locked locked;
    fn_rtl_cs_locked locked_by_me;
    BOOL saw_locked;
    BOOL saw_by_me;
};

static DWORD WINAPI cs_probe_thread(LPVOID arg)
{
    struct cs_probe_ctx *c = (struct cs_probe_ctx *)arg;
    c->saw_locked = c->locked(c->cs);
    c->saw_by_me = c->locked_by_me(c->cs);
    return 0;
}

struct term_sleep_ctx {
    HANDLE ready;
    void *stack_base;
    int use_ex;
};

static DWORD WINAPI term_sleep_worker(LPVOID arg)
{
    struct term_sleep_ctx *c = (struct term_sleep_ctx *)arg;
    volatile int local = 0;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void *)&local, &mbi, sizeof mbi))
        c->stack_base = mbi.AllocationBase;
    SetEvent(c->ready);
    if (c->use_ex) SleepEx(INFINITE, TRUE);
    else Sleep(INFINITE);
    return 0;
}

static void test_terminate_sleep_stack_free(int use_ex, const char *label)
{
    struct term_sleep_ctx ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), NULL, use_ex };
    HANDLE th = CreateThread(NULL, 0, term_sleep_worker, &ctx, 0, NULL);
    CHECK(th != NULL && ctx.ready != NULL, label);
    if (th && ctx.ready) {
        WaitForSingleObject(ctx.ready, 5000);
        Sleep(20);
        CHECK(ctx.stack_base != NULL, "captured sleeping thread stack_base");
        CHECK(TerminateThread(th, 42) != 0, "TerminateThread sleeping worker");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "terminated worker exited");
        CloseHandle(th);
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(ctx.stack_base && VirtualQuery(ctx.stack_base, &mbi, sizeof mbi) && mbi.State == MEM_FREE, label);
    }
    if (ctx.ready) CloseHandle(ctx.ready);
}

static void test_sync_and_qpc(void)
{
    /* Sleep(0) / SleepEx(0, ...) fast path + alertable APC delivery + TerminateThread stack cleanup. */
    for (int i = 0; i < 16; i++) Sleep(0);
    CHECK(SleepEx(0, FALSE) == 0, "SleepEx(0, FALSE) == 0");
    CHECK(SleepEx(0, TRUE) == 0, "SleepEx(0, TRUE) without APC == 0");
    CHECK(QueueUserAPC(apc_cb, GetCurrentThread(), 7) != 0, "QueueUserAPC");
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && g_apc_ran == 7, "SleepEx(0, TRUE) runs APC");
    Sleep(1);
    test_terminate_sleep_stack_free(0, "TerminateThread in Sleep(INFINITE) frees stack (tt_wait_called)");
    test_terminate_sleep_stack_free(1, "TerminateThread in SleepEx(INFINITE, TRUE) frees stack (tt_wait_called)");

    /* InitializeCriticalSection*, SetCriticalSectionSpinCount, RtlIsCriticalSectionLocked*. */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_rtl_cs_locked p_locked = GP(nt, fn_rtl_cs_locked, "RtlIsCriticalSectionLocked");
    fn_rtl_cs_locked p_locked_me = GP(nt, fn_rtl_cs_locked, "RtlIsCriticalSectionLockedByThread");
    CHECK(p_locked && p_locked_me, "RtlIsCriticalSectionLocked* exports");

    CRITICAL_SECTION cs;
    memset(&cs, 0xAA, sizeof cs);
    InitializeCriticalSection(&cs);
    CHECK(cs.LockCount == -1 && cs.RecursionCount == 0 && cs.SpinCount == 4000, "InitializeCriticalSection");
    DeleteCriticalSection(&cs);

    SetLastError(0);
    CHECK(!InitializeCriticalSectionAndSpinCount(NULL, 100) && GetLastError() == ERROR_INVALID_PARAMETER, "InitCSAndSpin(NULL)");
    CHECK(InitializeCriticalSectionAndSpinCount(&cs, 1234) && cs.SpinCount == 1234, "InitCSAndSpin(1234)");
    CHECK(SetCriticalSectionSpinCount(&cs, 2345) == 1234 && cs.SpinCount == 2345, "SetCriticalSectionSpinCount");
    CHECK(!p_locked(&cs) && !p_locked_me(&cs), "CS unlocked initially");
    EnterCriticalSection(&cs);
    CHECK(p_locked(&cs) && p_locked_me(&cs), "CS locked by self");
    struct cs_probe_ctx pc = { &cs, p_locked, p_locked_me, FALSE, TRUE };
    HANDLE th = CreateThread(NULL, 0, cs_probe_thread, &pc, 0, NULL);
    CHECK(th != NULL, "CreateThread cs_probe");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(pc.saw_locked && !pc.saw_by_me, "other thread sees CS locked but not by self");
    }
    LeaveCriticalSection(&cs);
    CHECK(!p_locked(&cs) && !p_locked_me(&cs), "CS unlocked after leave");
    DeleteCriticalSection(&cs);

    CHECK(InitializeCriticalSectionEx(&cs, 500, 0) && cs.SpinCount == 500, "InitializeCriticalSectionEx");
    DeleteCriticalSection(&cs);

    /* InitializeConditionVariable & InitOnceInitialize. */
    CONDITION_VARIABLE cv;
    cv.Ptr = (PVOID)(uintptr_t)0x1234;
    InitializeConditionVariable(&cv);
    CHECK(cv.Ptr == NULL, "InitializeConditionVariable zeroes Ptr");
    INIT_ONCE once;
    once.Ptr = (PVOID)(uintptr_t)0x5678;
    InitOnceInitialize(&once);
    CHECK(once.Ptr == NULL, "InitOnceInitialize zeroes Ptr");

    /* SRWLock exclusive & shared fast paths. */
    SRWLOCK srw;
    InitializeSRWLock(&srw);
    CHECK(TryAcquireSRWLockExclusive(&srw) != 0, "TryAcquireSRWLockExclusive");
    CHECK(TryAcquireSRWLockExclusive(&srw) == 0, "TryAcquireSRWLockExclusive busy");
    ReleaseSRWLockExclusive(&srw);
    AcquireSRWLockExclusive(&srw);
    ReleaseSRWLockExclusive(&srw);
    AcquireSRWLockShared(&srw);
    CHECK(TryAcquireSRWLockShared(&srw) != 0, "TryAcquireSRWLockShared nested");
    ReleaseSRWLockShared(&srw);
    ReleaseSRWLockShared(&srw);

    /* QueryPerformanceFrequency & QueryPerformanceCounter monotonic. */
    LARGE_INTEGER freq = {0}, q0 = {0}, q1 = {0};
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    CHECK(QueryPerformanceCounter(&q0) && QueryPerformanceCounter(&q1) && q1.QuadPart >= q0.QuadPart, "QueryPerformanceCounter monotonic");
}

int main(void)
{
    /* Run ucrtbase BEFORE msvcrt so both CRTs are exercised cleanly from startup C-locale. */
    test_crt_dll("ucrtbase.dll");
    test_crt_dll("msvcrt.dll");
    test_fenv();
    test_ntdll_crt();
    test_sync_and_qpc();

    if (g_fail == 0) {
        printf("TEST_NW_PERF_CRT_1440 OK\n");
        return 0;
    }
    printf("TEST_NW_PERF_CRT_1440 FAILED (%d)\n", g_fail);
    return 1;
}
