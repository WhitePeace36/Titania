/*
 * sweep14_oracle.c - Codepages / Unicode / Collation / NLS Formatting Oracle
 *
 * Covers 6 deterministic, locale-independent, CI-safe Windows 11 10.0.26100 matrices:
 *   1. MultiByteToWideChar (UTF-8 valid/malformed/flags, CP1252/1251/28591/437/20127,
 *      DBCS 932/936/949/950, UTF-7/UTF-16/invalid CP, length/buffer/aliasing/NULL edges)
 *   2. WideCharToMultiByte (UTF-8 BMP/surrogates/invalid flags & default-char rules,
 *      CP1252 best-fit/default-char/compositecheck, DBCS & legacy CPs, edges)
 *   3. Collation & String Comparison (CompareStringEx, CompareStringOrdinal, FindNLSStringEx)
 *   4. Case & Transform Mapping (LCMapStringEx, FoldStringW, GetStringTypeW)
 *   5. Unicode Normalization (NormalizeString, IsNormalizedString via normaliz.dll/kernel32.dll)
 *   6. Locale-Aware Formatting & NLS Info (GetDateFormatEx, GetTimeFormatEx,
 *      GetNumberFormatEx, GetCurrencyFormatEx, GetCPInfoExW, IsValidCodePage,
 *      IsValidLocaleName, LocaleNameToLCID, LCIDToLocaleName)
 *
 * Compiles cleanly with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and MinGW GCC
 * (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror) importing ONLY
 * KERNEL32.dll + CRT.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

/* Fallback NLS constants so MSVC and MinGW C11 headers agree identically. */
#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS        0x00000080u
#endif
#ifndef WC_NO_BEST_FIT_CHARS
#define WC_NO_BEST_FIT_CHARS        0x00000400u
#endif
#ifndef LINGUISTIC_IGNORECASE
#define LINGUISTIC_IGNORECASE       0x00000010u
#endif
#ifndef LINGUISTIC_IGNOREDIACRITIC
#define LINGUISTIC_IGNOREDIACRITIC  0x00000020u
#endif
#ifndef NORM_LINGUISTIC_CASING
#define NORM_LINGUISTIC_CASING      0x08000000u
#endif
#ifndef SORT_DIGITSASNUMBERS
#define SORT_DIGITSASNUMBERS        0x00000008u
#endif
#ifndef FIND_STARTSWITH
#define FIND_STARTSWITH             0x00100000u
#endif
#ifndef FIND_ENDSWITH
#define FIND_ENDSWITH               0x00200000u
#endif
#ifndef FIND_FROMSTART
#define FIND_FROMSTART              0x00400000u
#endif
#ifndef FIND_FROMEND
#define FIND_FROMEND                0x00800000u
#endif
#ifndef LCMAP_TITLECASE
#define LCMAP_TITLECASE             0x00000300u
#endif
#ifndef LCMAP_LINGUISTIC_CASING
#define LCMAP_LINGUISTIC_CASING     0x01000000u
#endif
#ifndef MAP_EXPAND_LIGATURES
#define MAP_EXPAND_LIGATURES        0x00002000u
#endif
#ifndef LOCALE_ALLOW_NEUTRAL_NAMES
#define LOCALE_ALLOW_NEUTRAL_NAMES  0x08000000u
#endif
#ifndef LOCALE_NOUSEROVERRIDE
#define LOCALE_NOUSEROVERRIDE       0x80000000u
#endif
#ifndef LOCALE_INVARIANT
#define LOCALE_INVARIANT            0x0000007Fu
#endif

#define SW_NORM_OTHER  0
#define SW_NORM_C      1
#define SW_NORM_D      2
#define SW_NORM_KC     5
#define SW_NORM_KD     6

#define GLE_SENTINEL   0x55AA1234u
#define FILL_BYTE      0xA5u
#define CNT(a)         (sizeof(a) / sizeof((a)[0]))

/* Dynamic function pointer types (explicit WINAPI for x86 stdcall parity). */
typedef int  (WINAPI *fn_CompareStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
typedef int  (WINAPI *fn_CompareStringOrdinal)(LPCWSTR, int, LPCWSTR, int, BOOL);
typedef int  (WINAPI *fn_FindNLSStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, LPINT, void *, void *, LPARAM);
typedef int  (WINAPI *fn_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
typedef int  (WINAPI *fn_NormalizeString)(int, LPCWSTR, int, LPWSTR, int);
typedef BOOL (WINAPI *fn_IsNormalizedString)(int, LPCWSTR, int);
typedef int  (WINAPI *fn_GetDateFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, LPCWSTR);
typedef int  (WINAPI *fn_GetTimeFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
typedef int  (WINAPI *fn_GetNumberFormatEx)(LPCWSTR, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
typedef int  (WINAPI *fn_GetCurrencyFormatEx)(LPCWSTR, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
typedef BOOL (WINAPI *fn_IsValidLocaleName)(LPCWSTR);
typedef LCID (WINAPI *fn_LocaleNameToLCID)(LPCWSTR, DWORD);
typedef int  (WINAPI *fn_LCIDToLocaleName)(LCID, LPWSTR, int, DWORD);

static fn_CompareStringEx      pCompareStringEx;
static fn_CompareStringOrdinal pCompareStringOrdinal;
static fn_FindNLSStringEx      pFindNLSStringEx;
static fn_LCMapStringEx        pLCMapStringEx;
static fn_NormalizeString      pNormalizeString;
static fn_IsNormalizedString   pIsNormalizedString;
static fn_GetDateFormatEx      pGetDateFormatEx;
static fn_GetTimeFormatEx      pGetTimeFormatEx;
static fn_GetNumberFormatEx    pGetNumberFormatEx;
static fn_GetCurrencyFormatEx  pGetCurrencyFormatEx;
static fn_IsValidLocaleName    pIsValidLocaleName;
static fn_LocaleNameToLCID     pLocaleNameToLCID;
static fn_LCIDToLocaleName     pLCIDToLocaleName;

/* =========================================================================
 * Harness: dynamic loader, privilege drop, SEH/VEH guard, TSV emission
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

static void drop_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa(L"advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa(L"advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static char g_ebuf[512];

static const char *E(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_ebuf, sizeof(g_ebuf), fmt, ap);
    va_end(ap);
    return g_ebuf;
}

static void emit_row(const char *key, long long ret, DWORD gle, const char *extra)
{
    char gs[24];
    if (gle == GLE_SENTINEL) snprintf(gs, sizeof(gs), "UNCHANGED");
    else snprintf(gs, sizeof(gs), "%lu", (unsigned long)gle);
    printf("%s\t%lld\t%s\t%s\n", key, ret, gs, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    printf("%s\tEXC:0x%08lx\t-\t-\n", key, (unsigned long)code);
}

static void emit_skip(const char *key, const char *reason)
{
    printf("%s\tSKIP\t-\t%s\n", key, reason ? reason : "missing");
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf        g_veh_jmp;

static LONG CALLBACK sweep_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define PROBE_TRY(k_, ...) do { \
    const char *_pk = (k_); \
    if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1; __VA_ARGS__ g_veh_armed = 0; } \
    else { emit_exc(_pk, g_veh_code); } \
} while (0)
#else
#define PROBE_TRY(k_, ...) do { \
    const char *_pk = (k_); \
    __try { __VA_ARGS__ } \
    __except (EXCEPTION_EXECUTE_HANDLER) { emit_exc(_pk, GetExceptionCode()); } \
} while (0)
#endif

static int buf_mutated(const void *buf, size_t nbytes, unsigned char fill)
{
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < nbytes; i++) {
        if (p[i] != fill) return 1;
    }
    return 0;
}

static int count_fffd(const WCHAR *w, int n)
{
    int c = 0;
    for (int i = 0; i < n; i++) {
        if (w[i] == 0xFFFDu) c++;
    }
    return c;
}

static void hex_u16(const WCHAR *w, int n, char *dst, size_t cap)
{
    size_t o = 0;
    int lim = n > 24 ? 24 : n;
    if (!cap) return;
    dst[0] = '\0';
    if (n <= 0) { snprintf(dst, cap, "-"); return; }
    for (int i = 0; i < lim && o + 6 < cap; i++) {
        int r = snprintf(dst + o, cap - o, "%s%04x", i ? "," : "", (unsigned)w[i]);
        if (r > 0) o += (size_t)r;
    }
    if (n > lim && o + 4 < cap) snprintf(dst + o, cap - o, "...");
}

static void hex_u8(const unsigned char *b, int n, char *dst, size_t cap)
{
    size_t o = 0;
    int lim = n > 32 ? 32 : n;
    if (!cap) return;
    dst[0] = '\0';
    if (n <= 0) { snprintf(dst, cap, "-"); return; }
    for (int i = 0; i < lim && o + 4 < cap; i++) {
        int r = snprintf(dst + o, cap - o, "%s%02x", i ? "," : "", (unsigned)b[i]);
        if (r > 0) o += (size_t)r;
    }
    if (n > lim && o + 4 < cap) snprintf(dst + o, cap - o, "...");
}

static void wstr_esc(const WCHAR *s, int n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    dst[0] = '\0';
    if (!s || n == 0) { snprintf(dst, cap, "-"); return; }
    for (int i = 0; (n < 0 ? s[i] != 0 : i < n) && o + 1 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c >= 0x20u && c <= 0x7Eu && c != '\t') {
            dst[o++] = (char)c;
        } else if (o + 6 < cap) {
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        } else {
            break;
        }
    }
    dst[o] = '\0';
}

/* =========================================================================
 * Section 1: MultiByteToWideChar
 * ========================================================================= */
static void run_mb2wc_case(const char *key, UINT cp, DWORD flags,
                           const unsigned char *src, int cb, int cch_cap, int use_null_dst)
{
    PROBE_TRY(key, {
        WCHAR dst[64];
        memset(dst, FILL_BYTE, sizeof(dst));
        SetLastError(GLE_SENTINEL);
        int r = MultiByteToWideChar(cp, flags, (LPCSTR)src, cb,
                                    use_null_dst ? NULL : dst, cch_cap);
        DWORD g = GetLastError();
        if (r > 0 && !use_null_dst && cch_cap > 0) {
            char hx[160];
            int show = r < 64 ? r : 64;
            hex_u16(dst, show, hx, sizeof(hx));
            emit_row(_pk, r, g, E("fffd=%d;u16=%s", count_fffd(dst, show), hx));
        } else {
            int mut = use_null_dst ? 0 : buf_mutated(dst, sizeof(dst), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void probe_mb2wc(void)
{
    /* 1A. UTF-8 valid & malformed inputs under flags=0 and MB_ERR_INVALID_CHARS. */
    static const unsigned char u_ascii[]     = { 'H','e','l','l','o', 0 };
    static const unsigned char u_empty[]     = { 0 };
    static const unsigned char u_2b[]        = { 0xC3, 0xA9, 0 };
    static const unsigned char u_3b[]        = { 0xE2, 0x82, 0xAC, 0 };
    static const unsigned char u_cjk[]       = { 0xE3, 0x81, 0x82, 0 };
    static const unsigned char u_astral[]    = { 0xF0, 0x9F, 0x98, 0x80, 0 };
    static const unsigned char u_maxcp[]     = { 0xF4, 0x8F, 0xBF, 0xBF, 0 };
    static const unsigned char u_min2[]      = { 0xC2, 0x80, 0 };
    static const unsigned char u_min3[]      = { 0xE0, 0xA0, 0x80, 0 };
    static const unsigned char u_min4[]      = { 0xF0, 0x90, 0x80, 0x80, 0 };
    static const unsigned char u_presurr[]   = { 0xED, 0x9F, 0xBF, 0 };
    static const unsigned char u_postsurr[]  = { 0xEE, 0x80, 0x80, 0 };
    static const unsigned char u_embnul[]    = { 'a', 0x00, 'b', 0 };
    static const unsigned char u_bom[]       = { 0xEF, 0xBB, 0xBF, 'A', 0 };
    static const unsigned char u_ov2[]       = { 0xC0, 0xAF, 0 };
    static const unsigned char u_ovc1[]      = { 0xC1, 0xBF, 0 };
    static const unsigned char u_ov3[]       = { 0xE0, 0x80, 0xAF, 0 };
    static const unsigned char u_ov4[]       = { 0xF0, 0x80, 0x80, 0xAF, 0 };
    static const unsigned char u_cont1[]     = { 0x80, 0 };
    static const unsigned char u_cont2[]     = { 0x80, 0xBF, 0 };
    static const unsigned char u_tr2[]       = { 0xC3, 0 };
    static const unsigned char u_tr3_1[]     = { 0xE2, 0 };
    static const unsigned char u_tr3_2[]     = { 0xE2, 0x82, 0 };
    static const unsigned char u_tr4_2[]     = { 0xF0, 0x9F, 0 };
    static const unsigned char u_tr4_3[]     = { 0xF0, 0x9F, 0x98, 0 };
    static const unsigned char u_surr_hi[]   = { 0xED, 0xA0, 0x80, 0 };
    static const unsigned char u_surr_lo[]   = { 0xED, 0xBF, 0xBF, 0 };
    static const unsigned char u_above[]     = { 0xF4, 0x90, 0x80, 0x80, 0 };
    static const unsigned char u_feff[]      = { 0xFE, 0xFF, 0 };
    static const unsigned char u_mixed[]     = { 'A', 0x80, 'B', 0xC0, 0xAF, 'C', 0xF0, 0x9F, 'D', 0 };

    static const struct { const char *tag; const unsigned char *b; int len; } u8_cases[] = {
        { "ascii",     u_ascii,    5 },
        { "empty_nul", u_empty,   -1 },
        { "bmp_2b",    u_2b,       2 },
        { "bmp_3b",    u_3b,       3 },
        { "cjk_3b",    u_cjk,      3 },
        { "astral_4b", u_astral,   4 },
        { "max_cp",    u_maxcp,    4 },
        { "min_2b",    u_min2,     2 },
        { "min_3b",    u_min3,     3 },
        { "min_4b",    u_min4,     4 },
        { "pre_surr",  u_presurr,  3 },
        { "post_surr", u_postsurr, 3 },
        { "embed_nul", u_embnul,   3 },
        { "bom",       u_bom,      4 },
        { "overlong2", u_ov2,      2 },
        { "overlongc1",u_ovc1,     2 },
        { "overlong3", u_ov3,      3 },
        { "overlong4", u_ov4,      4 },
        { "lone_cont", u_cont1,    1 },
        { "two_cont",  u_cont2,    2 },
        { "trunc_2b",  u_tr2,      1 },
        { "trunc_3_1", u_tr3_1,    1 },
        { "trunc_3_2", u_tr3_2,    2 },
        { "trunc_4_2", u_tr4_2,    2 },
        { "trunc_4_3", u_tr4_3,    3 },
        { "surr_hi",   u_surr_hi,  3 },
        { "surr_lo",   u_surr_lo,  3 },
        { "above_max", u_above,    4 },
        { "bad_feff",  u_feff,     2 },
        { "mixed_bad", u_mixed,    9 }
    };
    static const struct { const char *tag; DWORD fl; } u8_fl[2] = {
        { "f0",  0 },
        { "err", MB_ERR_INVALID_CHARS }
    };
    char k[128];
    for (size_t f = 0; f < CNT(u8_fl); f++) {
        for (size_t i = 0; i < CNT(u8_cases); i++) {
            snprintf(k, sizeof(k), "mb2wc.utf8.%s.%s", u8_fl[f].tag, u8_cases[i].tag);
            run_mb2wc_case(k, CP_UTF8, u8_fl[f].fl, u8_cases[i].b, u8_cases[i].len, 64, 0);
        }
    }

    /* 1B. UTF-8 invalid flags. */
    static const struct { const char *tag; DWORD fl; } u8_badfl[] = {
        { "precomposed",    MB_PRECOMPOSED },
        { "composite",      MB_COMPOSITE },
        { "glyphchars",     MB_USEGLYPHCHARS },
        { "precomp_err",    MB_PRECOMPOSED | MB_ERR_INVALID_CHARS },
        { "bit0x100",       0x00000100u },
        { "bit0x80000000",  0x80000000u }
    };
    for (size_t i = 0; i < CNT(u8_badfl); i++) {
        snprintf(k, sizeof(k), "mb2wc.utf8.badfl.%s", u8_badfl[i].tag);
        run_mb2wc_case(k, CP_UTF8, u8_badfl[i].fl, u_ascii, 5, 64, 0);
    }

    /* 1C. CP1252: Euro, C1 undefined bytes (0x81,0x8D,0x8F,0x90,0x9D), flags. */
    static const unsigned char c1252_euro[] = { 0x80, 0x99, 0xE9, 0xFF, 0 };
    static const unsigned char c1252_ctrl[] = { 0x01, 0xE9, 0 };
    static const unsigned char c1252_c1[5][2] = {
        { 0x81, 0 }, { 0x8D, 0 }, { 0x8F, 0 }, { 0x90, 0 }, { 0x9D, 0 }
    };
    static const char *const c1_names[5] = { "0x81", "0x8d", "0x8f", "0x90", "0x9d" };
    run_mb2wc_case("mb2wc.cp1252.f0.valid",  1252, 0, c1252_euro, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp1252.err.valid", 1252, MB_ERR_INVALID_CHARS, c1252_euro, 4, 64, 0);
    for (size_t i = 0; i < 5; i++) {
        snprintf(k, sizeof(k), "mb2wc.cp1252.f0.%s", c1_names[i]);
        run_mb2wc_case(k, 1252, 0, c1252_c1[i], 1, 64, 0);
        snprintf(k, sizeof(k), "mb2wc.cp1252.err.%s", c1_names[i]);
        run_mb2wc_case(k, 1252, MB_ERR_INVALID_CHARS, c1252_c1[i], 1, 64, 0);
    }
    run_mb2wc_case("mb2wc.cp1252.precomp",    1252, MB_PRECOMPOSED, c1252_ctrl, 2, 64, 0);
    run_mb2wc_case("mb2wc.cp1252.composite",  1252, MB_COMPOSITE, c1252_ctrl, 2, 64, 0);
    run_mb2wc_case("mb2wc.cp1252.glyph",      1252, MB_USEGLYPHCHARS, c1252_ctrl, 2, 64, 0);
    run_mb2wc_case("mb2wc.cp1252.pre_and_cmp",1252, MB_PRECOMPOSED | MB_COMPOSITE, c1252_ctrl, 2, 64, 0);
    run_mb2wc_case("mb2wc.cp1252.badfl",      1252, 0x00001000u, c1252_ctrl, 2, 64, 0);

    /* 1D. Legacy SBCS: CP1251, ISO-8859-1 (28591), CP437, US-ASCII (20127). */
    static const unsigned char c1251_ok[]  = { 0xC0, 0xFF, 0xA8, 0xB8, 0 };
    static const unsigned char c1251_u98[] = { 0x98, 0 };
    static const unsigned char c28591_ok[] = { 0x80, 0xA0, 0xE9, 0xFF, 0 };
    static const unsigned char c437_ok[]   = { 0x80, 0x9B, 0xE0, 0xFE, 0 };
    static const unsigned char c20127_hi[] = { 'A', 0x80, 0xFF, 0 };
    run_mb2wc_case("mb2wc.cp1251.f0.ok",     1251,  0, c1251_ok, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp1251.f0.u98",    1251,  0, c1251_u98, 1, 64, 0);
    run_mb2wc_case("mb2wc.cp1251.err.u98",   1251,  MB_ERR_INVALID_CHARS, c1251_u98, 1, 64, 0);
    run_mb2wc_case("mb2wc.cp28591.f0.ok",    28591, 0, c28591_ok, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp28591.err.ok",   28591, MB_ERR_INVALID_CHARS, c28591_ok, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp437.f0.ok",      437,   0, c437_ok, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp437.glyph.ok",   437,   MB_USEGLYPHCHARS, c437_ok, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp20127.f0.ascii", 20127, 0, u_ascii, 5, 64, 0);
    run_mb2wc_case("mb2wc.cp20127.f0.hi",    20127, 0, c20127_hi, 3, 64, 0);
    run_mb2wc_case("mb2wc.cp20127.err.hi",   20127, MB_ERR_INVALID_CHARS, c20127_hi, 3, 64, 0);

    /* 1E. DBCS: Shift-JIS (932), GBK (936), EUC-KR (949), Big5 (950). */
    static const unsigned char sjis_hwk[]   = { 0xB1, 0xB2, 0xB3, 0 };
    static const unsigned char sjis_2b[]    = { 0x82, 0xA0, 0 };
    static const unsigned char sjis_mix[]   = { 'A', 0x82, 0xA0, 0xB1, 0 };
    static const unsigned char sjis_trail[] = { 0x82, 0 };
    static const unsigned char sjis_bad1[]  = { 0x82, 0x01, 0 };
    static const unsigned char sjis_bad2[]  = { 0x81, 0x7F, 0 };
    static const unsigned char gbk_ok[]     = { 0xD6, 0xD0, 0xCE, 0xC4, 0 };
    static const unsigned char gbk_trail[]  = { 0xD6, 0 };
    static const unsigned char gbk_bad[]    = { 0x81, 0x30, 0 };
    static const unsigned char kr_ok[]      = { 0xB0, 0xA1, 0 };
    static const unsigned char kr_trail[]   = { 0xB0, 0 };
    static const unsigned char big5_ok[]    = { 0xA4, 0xA4, 0xA4, 0xE5, 0 };
    static const unsigned char big5_trail[] = { 0xA4, 0 };

    static const struct { const char *tag; UINT cp; const unsigned char *b; int len; } dbcs[] = {
        { "cp932.hwkana",   932, sjis_hwk,   3 },
        { "cp932.valid2b",  932, sjis_2b,    2 },
        { "cp932.mixed",    932, sjis_mix,   4 },
        { "cp932.trail",    932, sjis_trail, 1 },
        { "cp932.badtrail", 932, sjis_bad1,  2 },
        { "cp932.bad7f",    932, sjis_bad2,  2 },
        { "cp936.valid",    936, gbk_ok,     4 },
        { "cp936.trail",    936, gbk_trail,  1 },
        { "cp936.badtrail", 936, gbk_bad,    2 },
        { "cp949.valid",    949, kr_ok,      2 },
        { "cp949.trail",    949, kr_trail,   1 },
        { "cp950.valid",    950, big5_ok,    4 },
        { "cp950.trail",    950, big5_trail, 1 }
    };
    for (size_t i = 0; i < CNT(dbcs); i++) {
        snprintf(k, sizeof(k), "mb2wc.%s.f0", dbcs[i].tag);
        run_mb2wc_case(k, dbcs[i].cp, 0, dbcs[i].b, dbcs[i].len, 64, 0);
        snprintf(k, sizeof(k), "mb2wc.%s.err", dbcs[i].tag);
        run_mb2wc_case(k, dbcs[i].cp, MB_ERR_INVALID_CHARS, dbcs[i].b, dbcs[i].len, 64, 0);
    }

    /* 1F. Special & invalid codepages: UTF-7 (65000), UTF-16 (1200/1201), UTF-32, 99999. */
    static const unsigned char utf7_s[] = { 'A', '+', 'A', 'C', 'w', '-', 'B', 0 };
    run_mb2wc_case("mb2wc.cp65000.f0.ascii",  CP_UTF7, 0, u_ascii, 5, 64, 0);
    run_mb2wc_case("mb2wc.cp65000.f0.shift",  CP_UTF7, 0, utf7_s, 7, 64, 0);
    run_mb2wc_case("mb2wc.cp65000.err.shift", CP_UTF7, MB_ERR_INVALID_CHARS, utf7_s, 7, 64, 0);
    run_mb2wc_case("mb2wc.cp1200.f0",         1200,    0, u_ascii, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp1201.f0",         1201,    0, u_ascii, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp12000.f0",        12000,   0, u_ascii, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp12001.f0",        12001,   0, u_ascii, 4, 64, 0);
    run_mb2wc_case("mb2wc.cp99999.f0",        99999,   0, u_ascii, 5, 64, 0);

    /* 1G. Length, size-query, undersized, aliasing, and NULL argument edges. */
    static const unsigned char u_hi[] = { 'H', 'i', 0 };
    static const unsigned char u_mix3[] = { 'a', 0xE2, 0x82, 0xAC, 0 };
    run_mb2wc_case("mb2wc.edge.cb0_cap64",      CP_UTF8, 0, u_hi,  0, 64, 0);
    run_mb2wc_case("mb2wc.edge.cb0_cap0",       CP_UTF8, 0, u_hi,  0,  0, 1);
    run_mb2wc_case("mb2wc.edge.cbm1_size",      CP_UTF8, 0, u_hi, -1,  0, 1);
    run_mb2wc_case("mb2wc.edge.cbm1_exact",     CP_UTF8, 0, u_hi, -1,  3, 0);
    run_mb2wc_case("mb2wc.edge.cbm1_small",     CP_UTF8, 0, u_hi, -1,  2, 0);
    run_mb2wc_case("mb2wc.edge.cbm2_size",      CP_UTF8, 0, u_hi, -2,  0, 1);
    run_mb2wc_case("mb2wc.edge.cbm2_conv",      CP_UTF8, 0, u_hi, -2, 64, 0);
    run_mb2wc_case("mb2wc.edge.cch0_utf8",      CP_UTF8, 0, u_mix3, 4, 0, 1);
    run_mb2wc_case("mb2wc.edge.cch0_cp1252",    1252,    0, c1252_euro, 4, 0, 1);
    run_mb2wc_case("mb2wc.edge.cchm1",          CP_UTF8, 0, u_hi,  2, -1, 0);
    run_mb2wc_case("mb2wc.edge.small_utf8",     CP_UTF8, 0, u_mix3, 4, 1, 0);
    run_mb2wc_case("mb2wc.edge.small_cp1252",   1252,    0, c1252_euro, 4, 2, 0);
    run_mb2wc_case("mb2wc.edge.null_src_cb5",   CP_UTF8, 0, NULL,  5, 64, 0);
    run_mb2wc_case("mb2wc.edge.null_src_cb0",   CP_UTF8, 0, NULL,  0, 64, 0);
    run_mb2wc_case("mb2wc.edge.null_src_cbm1",  CP_UTF8, 0, NULL, -1, 64, 0);
    run_mb2wc_case("mb2wc.edge.null_dst_cap0",  CP_UTF8, 0, u_hi,  2,  0, 1);
    run_mb2wc_case("mb2wc.edge.null_dst_cap8",  CP_UTF8, 0, u_hi,  2,  8, 1);

    PROBE_TRY("mb2wc.edge.alias_utf8_cap8", {
        WCHAR buf[16];
        memcpy(buf, "Hello", 6);
        SetLastError(GLE_SENTINEL);
        int r = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)buf, 5, buf, 8);
        emit_row(_pk, r, GetLastError(), "-");
    });
    PROBE_TRY("mb2wc.edge.alias_utf8_cap0", {
        WCHAR buf[16];
        memcpy(buf, "Hello", 6);
        SetLastError(GLE_SENTINEL);
        int r = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)buf, 5, buf, 0);
        emit_row(_pk, r, GetLastError(), "-");
    });
    PROBE_TRY("mb2wc.edge.alias_cp1252_cap8", {
        WCHAR buf[16];
        memcpy(buf, "Hello", 6);
        SetLastError(GLE_SENTINEL);
        int r = MultiByteToWideChar(1252, 0, (LPCSTR)buf, 5, buf, 8);
        emit_row(_pk, r, GetLastError(), "-");
    });
}

/* =========================================================================
 * Section 2: WideCharToMultiByte
 * ========================================================================= */
static void run_wc2mb_case(const char *key, UINT cp, DWORD flags,
                           const WCHAR *src, int cch, int cb_cap, int use_null_dst,
                           const char *defch, int track_used)
{
    PROBE_TRY(key, {
        unsigned char dst[96];
        BOOL used = (BOOL)0x5A;
        memset(dst, FILL_BYTE, sizeof(dst));
        SetLastError(GLE_SENTINEL);
        int r = WideCharToMultiByte(cp, flags, src, cch,
                                    use_null_dst ? NULL : (LPSTR)dst, cb_cap,
                                    defch, track_used ? &used : NULL);
        DWORD g = GetLastError();
        if (r > 0 && !use_null_dst && cb_cap > 0) {
            char hx[160];
            int show = r < 96 ? r : 96;
            hex_u8(dst, show, hx, sizeof(hx));
            if (track_used) emit_row(_pk, r, g, E("used=%d;u8=%s", (int)used, hx));
            else emit_row(_pk, r, g, E("u8=%s", hx));
        } else {
            int mut = use_null_dst ? 0 : buf_mutated(dst, sizeof(dst), FILL_BYTE);
            if (track_used) emit_row(_pk, r, g, E("used=%d;mut=%d", (int)used, mut));
            else emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void probe_wc2mb(void)
{
    /* 2A. UTF-8 valid & surrogate inputs under flags=0 and WC_ERR_INVALID_CHARS. */
    static const WCHAR w_ascii[]    = { 'H','e','l','l','o', 0 };
    static const WCHAR w_empty[]    = { 0 };
    static const WCHAR w_2b[]       = { 0x00E9, 0 };
    static const WCHAR w_3b[]       = { 0x20AC, 0 };
    static const WCHAR w_cjk[]      = { 0x3042, 0 };
    static const WCHAR w_pair[]     = { 0xD83D, 0xDE00, 0 };
    static const WCHAR w_maxpair[]  = { 0xDBFF, 0xDFFF, 0 };
    static const WCHAR w_embnul[]   = { 'a', 0, 'b', 0 };
    static const WCHAR w_lone_hi[]  = { 0xD800, 0 };
    static const WCHAR w_lone_lo[]  = { 0xDC00, 0 };
    static const WCHAR w_rev_surr[] = { 0xDC00, 0xD800, 0 };
    static const WCHAR w_hi_ascii[] = { 0xD800, 'A', 0 };

    static const struct { const char *tag; const WCHAR *w; int len; } u8w[] = {
        { "ascii",    w_ascii,    5 },
        { "empty_nul",w_empty,   -1 },
        { "bmp_2b",   w_2b,       1 },
        { "bmp_3b",   w_3b,       1 },
        { "cjk_3b",   w_cjk,      1 },
        { "pair",     w_pair,     2 },
        { "maxpair",  w_maxpair,  2 },
        { "embed_nul",w_embnul,   3 },
        { "lone_hi",  w_lone_hi,  1 },
        { "lone_lo",  w_lone_lo,  1 },
        { "rev_surr", w_rev_surr, 2 },
        { "hi_ascii", w_hi_ascii, 2 }
    };
    static const struct { const char *tag; DWORD fl; } u8w_fl[2] = {
        { "f0",  0 },
        { "err", WC_ERR_INVALID_CHARS }
    };
    char k[128];
    for (size_t f = 0; f < CNT(u8w_fl); f++) {
        for (size_t i = 0; i < CNT(u8w); i++) {
            snprintf(k, sizeof(k), "wc2mb.utf8.%s.%s", u8w_fl[f].tag, u8w[i].tag);
            run_wc2mb_case(k, CP_UTF8, u8w_fl[f].fl, u8w[i].w, u8w[i].len, 96, 0, NULL, 0);
        }
    }

    /* 2B. UTF-8 invalid flags & non-NULL lpDefaultChar / lpUsedDefaultChar rejections. */
    static const struct { const char *tag; DWORD fl; const char *dc; int udc; int cch; } u8_rej[] = {
        { "fl_nobestfit",  WC_NO_BEST_FIT_CHARS, NULL, 0, 5 },
        { "fl_composite",  WC_COMPOSITECHECK,    NULL, 0, 5 },
        { "fl_defchar",    WC_DEFAULTCHAR,       NULL, 0, 5 },
        { "fl_sepchars",   WC_SEPCHARS,          NULL, 0, 5 },
        { "fl_discardns",  WC_DISCARDNS,         NULL, 0, 5 },
        { "fl_highbit",    0x80000000u,          NULL, 0, 5 },
        { "nonnull_dc",    0,                    "?",  0, 5 },
        { "nonnull_udc",   0,                    NULL, 1, 5 },
        { "nonnull_both",  0,                    "?",  1, 5 },
        { "nonnull_dc_c0", 0,                    "?",  0, 0 }
    };
    for (size_t i = 0; i < CNT(u8_rej); i++) {
        snprintf(k, sizeof(k), "wc2mb.utf8.rej.%s", u8_rej[i].tag);
        run_wc2mb_case(k, CP_UTF8, u8_rej[i].fl, w_ascii, u8_rej[i].cch, 96, 0, u8_rej[i].dc, u8_rej[i].udc);
    }

    /* 2C. CP1252: exact, best-fit vs WC_NO_BEST_FIT_CHARS, unmappable & default char, compositecheck. */
    static const WCHAR w_1252_ok[]   = { 'c','a','f', 0x00E9, 0x20AC, 0x2122, 0 };
    static const WCHAR w_bf_inf[]    = { 0x221E, 0 }; /* infinity */
    static const WCHAR w_bf_amacr[]  = { 0x0100, 0 }; /* A macron */
    static const WCHAR w_bf_fwA[]    = { 0xFF21, 0 }; /* fullwidth A */
    static const WCHAR w_unmap_cjk[] = { 0x3042, 0x4E2D, 0 };
    static const WCHAR w_decomp_e[]  = { 'e', 0x0301, 0 };

    run_wc2mb_case("wc2mb.cp1252.ok",              1252, 0, w_1252_ok, 6, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.bf_inf.f0",       1252, 0, w_bf_inf, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.bf_inf.nobf",     1252, WC_NO_BEST_FIT_CHARS, w_bf_inf, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.bf_amacr.f0",     1252, 0, w_bf_amacr, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.bf_amacr.nobf",   1252, WC_NO_BEST_FIT_CHARS, w_bf_amacr, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.bf_fwA.f0",       1252, 0, w_bf_fwA, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.bf_fwA.nobf",     1252, WC_NO_BEST_FIT_CHARS, w_bf_fwA, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.unmap.def",       1252, 0, w_unmap_cjk, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.unmap.cust_hash", 1252, 0, w_unmap_cjk, 2, 96, 0, "#", 1);
    run_wc2mb_case("wc2mb.cp1252.unmap.cust_q",    1252, WC_NO_BEST_FIT_CHARS, w_unmap_cjk, 2, 96, 0, "?", 1);
    run_wc2mb_case("wc2mb.cp1252.unmap.cust_nul",  1252, 0, w_unmap_cjk, 2, 96, 0, "", 1);
    run_wc2mb_case("wc2mb.cp1252.comp.f0",         1252, 0, w_decomp_e, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.comp.check",      1252, WC_COMPOSITECHECK, w_decomp_e, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.comp.discard",    1252, WC_COMPOSITECHECK | WC_DISCARDNS, w_decomp_e, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.comp.sep",        1252, WC_COMPOSITECHECK | WC_SEPCHARS, w_decomp_e, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.comp.defch",      1252, WC_COMPOSITECHECK | WC_DEFAULTCHAR, w_decomp_e, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1252.badfl_err",       1252, WC_ERR_INVALID_CHARS, w_ascii, 5, 96, 0, NULL, 0);

    /* 2D. DBCS & other codepages (932, 936, 949, 950, 1251, 437, 28591, 20127, 65000, 1200, 99999). */
    static const WCHAR w_jp_hw[]  = { 0x3042, 0xFF71, 0 };
    static const WCHAR w_cyr[]    = { 0x0410, 0x044F, 0x0401, 0 };
    static const WCHAR w_zh[]     = { 0x4E2D, 0x6587, 0 };
    static const WCHAR w_kr[]     = { 0xAC00, 0 };
    static const WCHAR w_snow[]   = { 0x2603, 0 };
    static const WCHAR w_437[]    = { 0x00C7, 0x03B1, 0 };
    static const WCHAR w_latin1[] = { 0x00E9, 0x00FF, 0 };

    run_wc2mb_case("wc2mb.cp932.ok",        932,   0, w_jp_hw, 2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp932.unmap",     932,   0, w_snow,  1, 96, 0, "!",  1);
    run_wc2mb_case("wc2mb.cp932.unmap_nobf",932,   WC_NO_BEST_FIT_CHARS, w_snow, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp936.ok",        936,   0, w_zh,    2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp936.unmap",     936,   0, w_snow,  1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp949.ok",        949,   0, w_kr,    1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp949.unmap",     949,   0, w_snow,  1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp950.ok",        950,   0, w_zh,    2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp950.unmap",     950,   0, w_snow,  1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1251.ok",       1251,  0, w_cyr,   3, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp1251.unmap",    1251,  0, w_2b,    1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp437.ok",        437,   0, w_437,   2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp437.unmap",     437,   0, w_cjk,   1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp28591.ok",      28591, 0, w_latin1,2, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp28591.unmap",   28591, 0, w_3b,    1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp20127.ascii",   20127, 0, w_ascii, 5, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp20127.bf_e",    20127, 0, w_2b,    1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp20127.nobf_e",  20127, WC_NO_BEST_FIT_CHARS, w_2b, 1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp20127.unmap",   20127, 0, w_cjk,   1, 96, 0, NULL, 1);
    run_wc2mb_case("wc2mb.cp65000.ascii",   CP_UTF7, 0, w_ascii, 5, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.cp65000.euro",    CP_UTF7, 0, w_3b,    1, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.cp65000.rej_dc",  CP_UTF7, 0, w_ascii, 5, 96, 0, "?",  0);
    run_wc2mb_case("wc2mb.cp65000.rej_err", CP_UTF7, WC_ERR_INVALID_CHARS, w_ascii, 5, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.cp1200",          1200,  0, w_ascii, 5, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.cp1201",          1201,  0, w_ascii, 5, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.cp99999",         99999, 0, w_ascii, 5, 96, 0, NULL, 0);

    /* 2E. Length, size-query, undersized, aliasing, and NULL argument edges. */
    static const WCHAR w_hi[] = { 'H', 'i', 0 };
    run_wc2mb_case("wc2mb.edge.cch0_cap96",     CP_UTF8, 0, w_hi,    0, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cch0_cap0",      CP_UTF8, 0, w_hi,    0,  0, 1, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cchm1_size",     CP_UTF8, 0, w_hi,   -1,  0, 1, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cchm1_exact",    CP_UTF8, 0, w_hi,   -1,  3, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cchm1_small",    CP_UTF8, 0, w_hi,   -1,  2, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cchm2_size",     CP_UTF8, 0, w_hi,   -2,  0, 1, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cchm2_conv",     CP_UTF8, 0, w_hi,   -2, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cb0_pair",       CP_UTF8, 0, w_pair,  2,  0, 1, NULL, 0);
    run_wc2mb_case("wc2mb.edge.cb0_cp1252",     1252,    0, w_1252_ok, 6, 0, 1, NULL, 1);
    run_wc2mb_case("wc2mb.edge.cbm1",           CP_UTF8, 0, w_hi,    2, -1, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.small_utf8_mid", CP_UTF8, 0, w_pair,  2,  2, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.small_cp1252",   1252,    0, w_1252_ok, 6, 3, 0, NULL, 1);
    run_wc2mb_case("wc2mb.edge.null_src_cch5",  CP_UTF8, 0, NULL,    5, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.null_src_cch0",  CP_UTF8, 0, NULL,    0, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.null_src_cchm1", CP_UTF8, 0, NULL,   -1, 96, 0, NULL, 0);
    run_wc2mb_case("wc2mb.edge.null_dst_cap0",  CP_UTF8, 0, w_hi,    2,  0, 1, NULL, 0);
    run_wc2mb_case("wc2mb.edge.null_dst_cap8",  CP_UTF8, 0, w_hi,    2,  8, 1, NULL, 0);

    PROBE_TRY("wc2mb.edge.alias_utf8_cap16", {
        WCHAR buf[16] = { 'H','e','l','l','o', 0 };
        SetLastError(GLE_SENTINEL);
        int r = WideCharToMultiByte(CP_UTF8, 0, buf, 5, (LPSTR)buf, 16, NULL, NULL);
        emit_row(_pk, r, GetLastError(), "-");
    });
    PROBE_TRY("wc2mb.edge.alias_utf8_cap0", {
        WCHAR buf[16] = { 'H','e','l','l','o', 0 };
        SetLastError(GLE_SENTINEL);
        int r = WideCharToMultiByte(CP_UTF8, 0, buf, 5, (LPSTR)buf, 0, NULL, NULL);
        emit_row(_pk, r, GetLastError(), "-");
    });
    PROBE_TRY("wc2mb.edge.alias_cp1252_cap16", {
        WCHAR buf[16] = { 'H','e','l','l','o', 0 };
        SetLastError(GLE_SENTINEL);
        int r = WideCharToMultiByte(1252, 0, buf, 5, (LPSTR)buf, 16, NULL, NULL);
        emit_row(_pk, r, GetLastError(), "-");
    });
}

/* =========================================================================
 * Section 3: Collation & String Comparison
 * ========================================================================= */
static void run_cmpex(const char *key, LPCWSTR loc, DWORD fl,
                      LPCWSTR s1, int n1, LPCWSTR s2, int n2,
                      void *ver, void *res, LPARAM sh)
{
    if (!pCompareStringEx) { emit_skip(key, "no_CompareStringEx"); return; }
    PROBE_TRY(key, {
        SetLastError(GLE_SENTINEL);
        int r = pCompareStringEx(loc, fl, s1, n1, s2, n2, ver, res, sh);
        emit_row(_pk, r, GetLastError(), "-");
    });
}

static void run_cmpord(const char *key, LPCWSTR s1, int n1, LPCWSTR s2, int n2, BOOL ic)
{
    if (!pCompareStringOrdinal) { emit_skip(key, "no_CompareStringOrdinal"); return; }
    PROBE_TRY(key, {
        SetLastError(GLE_SENTINEL);
        int r = pCompareStringOrdinal(s1, n1, s2, n2, ic);
        emit_row(_pk, r, GetLastError(), "-");
    });
}

static void run_findnls(const char *key, LPCWSTR loc, DWORD fl,
                        LPCWSTR src, int nsrc, LPCWSTR val, int nval,
                        int pass_found, void *res)
{
    if (!pFindNLSStringEx) { emit_skip(key, "no_FindNLSStringEx"); return; }
    PROBE_TRY(key, {
        int found = -999;
        SetLastError(GLE_SENTINEL);
        int r = pFindNLSStringEx(loc, fl, src, nsrc, val, nval,
                                 pass_found ? &found : NULL, NULL, res, 0);
        DWORD g = GetLastError();
        if (pass_found) emit_row(_pk, r, g, E("found=%d", found));
        else emit_row(_pk, r, g, "-");
    });
}

static void probe_collation(void)
{
    static const WCHAR w_I[]       = { 'I', 0 };
    static const WCHAR w_i[]       = { 'i', 0 };
    static const WCHAR w_dotless[] = { 0x0131, 0 }; /* ı */
    static const WCHAR w_dottedI[] = { 0x0130, 0 }; /* İ */
    static const WCHAR w_ss_sz[]   = { 0x00DF, 0 }; /* ß */
    static const WCHAR w_ae_u[]    = { 0x00E4, 0 }; /* ä */
    static const WCHAR w_e_ac[]    = { 0x00E9, 0 }; /* é */
    static const WCHAR w_E_ac[]    = { 0x00C9, 0 }; /* É */
    static const WCHAR w_e_comb[]  = { 'e', 0x0301, 0 };
    static const WCHAR w_hira_a[]  = { 0x3042, 0 }; /* あ */
    static const WCHAR w_kata_a[]  = { 0x30A2, 0 }; /* ア */
    static const WCHAR w_fw_A[]    = { 0xFF21, 0 }; /* Ａ */
    static const WCHAR w_enul_b[]  = { 'a', 0, 'b', 0 };
    static const WCHAR w_enul_c[]  = { 'a', 0, 'c', 0 };
    static const WCHAR w_enul_B[]  = { 'a', 0, 'B', 0 };
    static const WCHAR w_cafe_ac[] = { 'c','a','f', 0x00E9, 0 };

    /* 3A. CompareStringEx core locales & flags. */
    static const struct {
        const char *k; LPCWSTR loc; DWORD fl; LPCWSTR a; int na; LPCWSTR b; int nb;
    } cex[] = {
        { "cmpex.en.a_b.f0",       L"en-US", 0, L"a", -1, L"b", -1 },
        { "cmpex.en.a_A.f0",       L"en-US", 0, L"a", -1, L"A", -1 },
        { "cmpex.en.a_A.ic",       L"en-US", NORM_IGNORECASE, L"a", -1, L"A", -1 },
        { "cmpex.inv.a_A.f0",      L"",      0, L"a", -1, L"A", -1 },
        { "cmpex.inv.a_A.ic",      L"",      NORM_IGNORECASE, L"a", -1, L"A", -1 },
        { "cmpex.de.a_A.f0",       L"de-DE", 0, L"a", -1, L"A", -1 },
        { "cmpex.tr.a_A.ic",       L"tr-TR", NORM_IGNORECASE, L"a", -1, L"A", -1 },

        /* Turkish dotted/dotless I matrix */
        { "cmpex.tr.I_dotless.ic",      L"tr-TR", NORM_IGNORECASE, w_I, -1, w_dotless, -1 },
        { "cmpex.tr.I_dotless.ic_ling", L"tr-TR", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_I, -1, w_dotless, -1 },
        { "cmpex.tr.I_dotless.lingic",  L"tr-TR", LINGUISTIC_IGNORECASE, w_I, -1, w_dotless, -1 },
        { "cmpex.tr.i_dottedI.ic",      L"tr-TR", NORM_IGNORECASE, w_i, -1, w_dottedI, -1 },
        { "cmpex.tr.i_dottedI.ic_ling", L"tr-TR", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_i, -1, w_dottedI, -1 },
        { "cmpex.tr.i_dottedI.lingic",  L"tr-TR", LINGUISTIC_IGNORECASE, w_i, -1, w_dottedI, -1 },
        { "cmpex.tr.I_i.ic",            L"tr-TR", NORM_IGNORECASE, w_I, -1, w_i, -1 },
        { "cmpex.tr.I_i.ic_ling",       L"tr-TR", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_I, -1, w_i, -1 },
        { "cmpex.en.I_dotless.ic",      L"en-US", NORM_IGNORECASE, w_I, -1, w_dotless, -1 },
        { "cmpex.en.I_dotless.ic_ling", L"en-US", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_I, -1, w_dotless, -1 },
        { "cmpex.en.i_dottedI.ic_ling", L"en-US", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_i, -1, w_dottedI, -1 },
        { "cmpex.en.I_i.ic_ling",       L"en-US", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_I, -1, w_i, -1 },
        { "cmpex.inv.I_dotless.ic",     L"",      NORM_IGNORECASE, w_I, -1, w_dotless, -1 },

        /* German sharp-S and umlaut */
        { "cmpex.de.sz_ss.f0",      L"de-DE", 0, w_ss_sz, -1, L"ss", -1 },
        { "cmpex.de.sz_ss.ic",      L"de-DE", NORM_IGNORECASE, w_ss_sz, -1, L"SS", -1 },
        { "cmpex.en.sz_ss.f0",      L"en-US", 0, w_ss_sz, -1, L"ss", -1 },
        { "cmpex.inv.sz_ss.f0",     L"",      0, w_ss_sz, -1, L"ss", -1 },
        { "cmpex.de.ae_a.f0",       L"de-DE", 0, w_ae_u,  -1, L"a",  -1 },
        { "cmpex.de.ae_a.ignns",    L"de-DE", NORM_IGNORENONSPACE, w_ae_u, -1, L"a", -1 },
        { "cmpex.de.ae_ae.f0",      L"de-DE", 0, w_ae_u,  -1, L"ae", -1 },

        /* Accents & canonical equivalence */
        { "cmpex.en.e_eac.f0",      L"en-US", 0, L"e", -1, w_e_ac,   -1 },
        { "cmpex.en.e_eac.ignns",   L"en-US", NORM_IGNORENONSPACE, L"e", -1, w_e_ac, -1 },
        { "cmpex.en.e_eac.lingdia", L"en-US", LINGUISTIC_IGNOREDIACRITIC, L"e", -1, w_e_ac, -1 },
        { "cmpex.en.eac_ecomb.f0",  L"en-US", 0, w_e_ac, -1, w_e_comb, -1 },
        { "cmpex.inv.eac_ecomb.f0", L"",      0, w_e_ac, -1, w_e_comb, -1 },
        { "cmpex.en.e_ecomb.ignns", L"en-US", NORM_IGNORENONSPACE, L"e", -1, w_e_comb, -1 },

        /* Word sort vs string sort vs ignore symbols */
        { "cmpex.en.coop.word",     L"en-US", 0, L"co-op", -1, L"coop", -1 },
        { "cmpex.en.coop.str",      L"en-US", SORT_STRINGSORT, L"co-op", -1, L"coop", -1 },
        { "cmpex.en.coop.ignsym",   L"en-US", NORM_IGNORESYMBOLS, L"co-op", -1, L"coop", -1 },
        { "cmpex.en.ab.word",       L"en-US", 0, L"a-b", -1, L"a_b", -1 },
        { "cmpex.en.ab.str",        L"en-US", SORT_STRINGSORT, L"a-b", -1, L"a_b", -1 },

        /* Digits as numbers */
        { "cmpex.en.dig.f0",        L"en-US", 0, L"file2", -1, L"file10", -1 },
        { "cmpex.en.dig.num",       L"en-US", SORT_DIGITSASNUMBERS, L"file2", -1, L"file10", -1 },
        { "cmpex.en.dig02.num",     L"en-US", SORT_DIGITSASNUMBERS, L"file02", -1, L"file2", -1 },
        { "cmpex.en.ver.f0",        L"en-US", 0, L"v1.2", -1, L"v1.10", -1 },
        { "cmpex.en.ver.num",       L"en-US", SORT_DIGITSASNUMBERS, L"v1.2", -1, L"v1.10", -1 },

        /* Kana type & width */
        { "cmpex.ja.kana.f0",       L"ja-JP", 0, w_hira_a, -1, w_kata_a, -1 },
        { "cmpex.ja.kana.ign",      L"ja-JP", NORM_IGNOREKANATYPE, w_hira_a, -1, w_kata_a, -1 },
        { "cmpex.ja.width.f0",      L"ja-JP", 0, L"A", -1, w_fw_A, -1 },
        { "cmpex.ja.width.ign",     L"ja-JP", NORM_IGNOREWIDTH, L"A", -1, w_fw_A, -1 },
        { "cmpex.en.width.ign",     L"en-US", NORM_IGNOREWIDTH, L"A", -1, w_fw_A, -1 },

        /* Empty, explicit lengths, embedded NUL, errors */
        { "cmpex.edge.empty_empty", L"en-US", 0, L"", -1, L"", -1 },
        { "cmpex.edge.empty_a",     L"en-US", 0, L"", -1, L"a", -1 },
        { "cmpex.edge.a_empty",     L"en-US", 0, L"a", -1, L"", -1 },
        { "cmpex.edge.sublen_eq",   L"en-US", 0, L"abc", 2, L"abz", 2 },
        { "cmpex.edge.len0_eq",     L"en-US", 0, L"abc", 0, L"xyz", 0 },
        { "cmpex.edge.embnul",      L"en-US", 0, w_enul_b, 3, w_enul_c, 3 },
        { "cmpex.edge.len_m2",      L"en-US", 0, L"a", -2, L"a", -2 },
        { "cmpex.edge.bad_loc",     L"zz-INVALID-999", 0, L"a", -1, L"b", -1 },
        { "cmpex.edge.bad_fl80",    L"en-US", 0x00000080u, L"a", -1, L"b", -1 },
        { "cmpex.edge.bad_flhi",    L"en-US", 0x80000000u, L"a", -1, L"b", -1 },
        { "cmpex.edge.null1_m1",    L"en-US", 0, NULL, -1, L"a", -1 },
        { "cmpex.edge.null2_m1",    L"en-US", 0, L"a", -1, NULL, -1 },
        { "cmpex.edge.null1_0",     L"en-US", 0, NULL,  0, L"a",  0 }
    };
    for (size_t i = 0; i < CNT(cex); i++) {
        run_cmpex(cex[i].k, cex[i].loc, cex[i].fl, cex[i].a, cex[i].na, cex[i].b, cex[i].nb, NULL, NULL, 0);
    }
    run_cmpex("cmpex.edge.nonnull_res", L"en-US", 0, L"a", -1, L"a", -1, NULL, (void *)(uintptr_t)1, 0);
    run_cmpex("cmpex.edge.nonzero_sh",  L"en-US", 0, L"a", -1, L"a", -1, NULL, NULL, 1);

    /* 3B. CompareStringOrdinal (case-sensitive and bIgnoreCase=TRUE). */
    static const struct {
        const char *k; LPCWSTR a; int na; LPCWSTR b; int nb; BOOL ic;
    } cord[] = {
        { "cmpord.eq.cs",         L"abc", -1, L"abc", -1, FALSE },
        { "cmpord.case.cs",       L"abc", -1, L"ABC", -1, FALSE },
        { "cmpord.case.ic",       L"abc", -1, L"ABC", -1, TRUE  },
        { "cmpord.a_B.cs",        L"a",   -1, L"B",   -1, FALSE },
        { "cmpord.a_B.ic",        L"a",   -1, L"B",   -1, TRUE  },
        { "cmpord.eac_Eac.cs",    w_e_ac, -1, w_E_ac, -1, FALSE },
        { "cmpord.eac_Eac.ic",    w_e_ac, -1, w_E_ac, -1, TRUE  },
        { "cmpord.eac_ecomb.cs",  w_e_ac, -1, w_e_comb, -1, FALSE },
        { "cmpord.eac_ecomb.ic",  w_e_ac, -1, w_e_comb, -1, TRUE  },
        { "cmpord.tr_I_dotl.ic",  w_I,    -1, w_dotless, -1, TRUE },
        { "cmpord.tr_i_dotI.ic",  w_i,    -1, w_dottedI, -1, TRUE },
        { "cmpord.sz_SS.ic",      w_ss_sz,-1, L"SS",  -1, TRUE  },
        { "cmpord.embnul_bc.cs",  w_enul_b, 3, w_enul_c, 3, FALSE },
        { "cmpord.embnul_bB.cs",  w_enul_b, 3, w_enul_B, 3, FALSE },
        { "cmpord.embnul_bB.ic",  w_enul_b, 3, w_enul_B, 3, TRUE  },
        { "cmpord.empty_empty",   L"",    -1, L"",    -1, FALSE },
        { "cmpord.empty_a",       L"",    -1, L"a",   -1, FALSE },
        { "cmpord.sublen_eq",     L"abcdef", 3, L"abcxyz", 3, FALSE },
        { "cmpord.len0_eq",       L"abc",  0, L"xyz",  0, FALSE },
        { "cmpord.len_m2",        L"abc", -2, L"abc", -2, FALSE },
        { "cmpord.null1_0",       NULL,    0, L"",     0, FALSE },
        { "cmpord.null1_m1",      NULL,   -1, L"a",   -1, FALSE },
        { "cmpord.null2_2",       L"ab",   2, NULL,    2, FALSE }
    };
    for (size_t i = 0; i < CNT(cord); i++) {
        run_cmpord(cord[i].k, cord[i].a, cord[i].na, cord[i].b, cord[i].nb, cord[i].ic);
    }

    /* 3C. FindNLSStringEx. */
    static const WCHAR w_str_sz[]   = { 'S','t','r','a', 0x00DF, 'e', 0 };
    static const WCHAR w_str_comb[] = { 'c','a','f','e', 0x0301, 0 };
    static const struct {
        const char *k; LPCWSTR loc; DWORD fl; LPCWSTR src; int ns; LPCWSTR val; int nv; int pf;
    } fnls[] = {
        { "findnls.en.start.hit",     L"en-US", FIND_FROMSTART, L"Hello World Hello", -1, L"Hello", -1, 1 },
        { "findnls.en.end.hit",       L"en-US", FIND_FROMEND,   L"Hello World Hello", -1, L"Hello", -1, 1 },
        { "findnls.en.sw.hit",        L"en-US", FIND_STARTSWITH,L"Hello World",       -1, L"Hello", -1, 1 },
        { "findnls.en.sw.miss",       L"en-US", FIND_STARTSWITH,L"Hello World",       -1, L"World", -1, 1 },
        { "findnls.en.ew.hit",        L"en-US", FIND_ENDSWITH,  L"Hello World",       -1, L"World", -1, 1 },
        { "findnls.en.ew.miss",       L"en-US", FIND_ENDSWITH,  L"Hello World",       -1, L"Hello", -1, 1 },
        { "findnls.en.case.miss",     L"en-US", FIND_FROMSTART, L"Hello World",       -1, L"world", -1, 1 },
        { "findnls.en.case.ic",       L"en-US", FIND_FROMSTART | NORM_IGNORECASE, L"Hello World", -1, L"world", -1, 1 },
        { "findnls.en.miss",          L"en-US", FIND_FROMSTART, L"Hello World",       -1, L"xyz",   -1, 1 },
        { "findnls.en.null_found",    L"en-US", FIND_FROMSTART, L"Hello World",       -1, L"World", -1, 0 },
        { "findnls.de.sz_in_ss",      L"de-DE", FIND_FROMSTART, L"Strasse",           -1, w_ss_sz,  -1, 1 },
        { "findnls.de.ss_in_sz",      L"de-DE", FIND_FROMSTART, w_str_sz,             -1, L"ss",    -1, 1 },
        { "findnls.en.eac_in_comb",   L"en-US", FIND_FROMSTART, w_str_comb,           -1, w_e_ac,   -1, 1 },
        { "findnls.en.comb_in_eac",   L"en-US", FIND_FROMSTART, w_cafe_ac,            -1, w_e_comb, -1, 1 },
        { "findnls.en.ignns_cafe",    L"en-US", FIND_FROMSTART | NORM_IGNORENONSPACE, w_cafe_ac, -1, L"cafe", -1, 1 },
        { "findnls.tr.I_dotl.ic_ling",L"tr-TR", FIND_FROMSTART | NORM_IGNORECASE | NORM_LINGUISTIC_CASING, w_dotless, -1, w_I, -1, 1 },
        { "findnls.inv.fromstart",    L"",      FIND_FROMSTART, L"abcDEF",            -1, L"DEF",   -1, 1 },
        { "findnls.edge.empty_val",   L"en-US", FIND_FROMSTART, L"abc",               -1, L"",      -1, 1 },
        { "findnls.edge.empty_both",  L"en-US", FIND_FROMSTART, L"",                  -1, L"",      -1, 1 },
        { "findnls.edge.fl0",         L"en-US", 0,              L"abc",               -1, L"a",     -1, 1 },
        { "findnls.edge.two_dir",     L"en-US", FIND_FROMSTART | FIND_FROMEND, L"abc",-1, L"a",     -1, 1 },
        { "findnls.edge.bad_flhi",    L"en-US", FIND_FROMSTART | 0x80000000u, L"abc", -1, L"a",     -1, 1 },
        { "findnls.edge.bad_loc",     L"zz-INVALID-999", FIND_FROMSTART, L"abc",      -1, L"a",     -1, 1 },
        { "findnls.edge.null_src",    L"en-US", FIND_FROMSTART, NULL,                 -1, L"a",     -1, 1 },
        { "findnls.edge.null_val",    L"en-US", FIND_FROMSTART, L"abc",               -1, NULL,     -1, 1 }
    };
    for (size_t i = 0; i < CNT(fnls); i++) {
        run_findnls(fnls[i].k, fnls[i].loc, fnls[i].fl, fnls[i].src, fnls[i].ns,
                    fnls[i].val, fnls[i].nv, fnls[i].pf, NULL);
    }
    run_findnls("findnls.edge.nonnull_res", L"en-US", FIND_FROMSTART, L"abc", -1, L"a", -1, 1, (void *)(uintptr_t)1);
}

/* =========================================================================
 * Section 4: Case & Transform Mapping (LCMapStringEx, FoldStringW, GetStringTypeW)
 * ========================================================================= */
static void run_lcmap(const char *key, LPCWSTR loc, DWORD fl,
                      LPCWSTR src, int cch_src, int cch_dst, int use_null_dst,
                      void *res, LPARAM sh)
{
    if (!pLCMapStringEx) { emit_skip(key, "no_LCMapStringEx"); return; }
    PROBE_TRY(key, {
        WCHAR dst[96];
        memset(dst, FILL_BYTE, sizeof(dst));
        SetLastError(GLE_SENTINEL);
        int r = pLCMapStringEx(loc, fl, src, cch_src, use_null_dst ? NULL : dst, cch_dst, NULL, res, sh);
        DWORD g = GetLastError();
        if (r > 0 && !use_null_dst && cch_dst > 0) {
            if (fl & LCMAP_SORTKEY) {
                char hx[160];
                hex_u8((const unsigned char *)dst, r < 192 ? r : 192, hx, sizeof(hx));
                emit_row(_pk, r, g, E("sk=%s", hx));
            } else {
                char hx[160];
                hex_u16(dst, r < 96 ? r : 96, hx, sizeof(hx));
                emit_row(_pk, r, g, E("u16=%s", hx));
            }
        } else {
            int mut = use_null_dst ? 0 : buf_mutated(dst, sizeof(dst), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void run_fold(const char *key, DWORD fl, LPCWSTR src, int cch_src, int cch_dst, int use_null_dst)
{
    PROBE_TRY(key, {
        WCHAR dst[64];
        memset(dst, FILL_BYTE, sizeof(dst));
        SetLastError(GLE_SENTINEL);
        int r = FoldStringW(fl, src, cch_src, use_null_dst ? NULL : dst, cch_dst);
        DWORD g = GetLastError();
        if (r > 0 && !use_null_dst && cch_dst > 0) {
            char hx[160];
            hex_u16(dst, r < 64 ? r : 64, hx, sizeof(hx));
            emit_row(_pk, r, g, E("u16=%s", hx));
        } else {
            int mut = use_null_dst ? 0 : buf_mutated(dst, sizeof(dst), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void probe_casemap(void)
{
    static const WCHAR w_tr_i[]    = { 'I', 0x0130, 'i', 0x0131, 0 };
    static const WCHAR w_de_sz[]   = { 's','t','r','a', 0x00DF, 'e', 0 };
    static const WCHAR w_cafe_up[] = { 'c','a','f', 0x00C9, 0 };
    static const WCHAR w_ja_hw[]   = { 'A','B','1', 0xFF71, 0 };
    static const WCHAR w_ja_fw[]   = { 0xFF21, 0xFF22, 0xFF11, 0x30A2, 0 };
    static const WCHAR w_ja_hira[] = { 0x3042, 0x3044, 0x3046, 0 };
    static const WCHAR w_ja_kata[] = { 0x30A2, 0x30A4, 0x30A6, 0 };
    static const WCHAR w_cafe[]    = { 'c','a','f', 0x00E9, 0 };

    /* 4A. LCMapStringEx. */
    static const struct { const char *k; LPCWSTR loc; DWORD fl; LPCWSTR s; int ns; int nd; } lcm[] = {
        { "lcmap.en.lower",          L"en-US", LCMAP_LOWERCASE, L"Hello WORLD 123", 15, 96 },
        { "lcmap.en.upper",          L"en-US", LCMAP_UPPERCASE, L"Hello world 123", 15, 96 },
        { "lcmap.en.title",          L"en-US", LCMAP_TITLECASE, L"hELLO wORLD aBc", 15, 96 },
        { "lcmap.en.cafe.lower",     L"en-US", LCMAP_LOWERCASE, w_cafe_up, 4, 96 },
        { "lcmap.inv.upper",         L"",      LCMAP_UPPERCASE, L"abcXYZ", 6, 96 },
        { "lcmap.tr.lower",          L"tr-TR", LCMAP_LOWERCASE, w_tr_i, 4, 96 },
        { "lcmap.tr.lower.ling",     L"tr-TR", LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, w_tr_i, 4, 96 },
        { "lcmap.tr.upper",          L"tr-TR", LCMAP_UPPERCASE, w_tr_i, 4, 96 },
        { "lcmap.tr.upper.ling",     L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, w_tr_i, 4, 96 },
        { "lcmap.en.tr_i.lower.ling",L"en-US", LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, w_tr_i, 4, 96 },
        { "lcmap.en.tr_i.upper.ling",L"en-US", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, w_tr_i, 4, 96 },
        { "lcmap.de.sz.upper",       L"de-DE", LCMAP_UPPERCASE, w_de_sz, 6, 96 },
        { "lcmap.de.sz.upper.ling",  L"de-DE", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, w_de_sz, 6, 96 },
        { "lcmap.ja.fullwidth",      L"ja-JP", LCMAP_FULLWIDTH, w_ja_hw, 4, 96 },
        { "lcmap.ja.halfwidth",      L"ja-JP", LCMAP_HALFWIDTH, w_ja_fw, 4, 96 },
        { "lcmap.ja.katakana",       L"ja-JP", LCMAP_KATAKANA,  w_ja_hira, 3, 96 },
        { "lcmap.ja.hiragana",       L"ja-JP", LCMAP_HIRAGANA,  w_ja_kata, 3, 96 },
        { "lcmap.ja.kata_hw",        L"ja-JP", LCMAP_KATAKANA | LCMAP_HALFWIDTH, w_ja_hira, 3, 96 },
        { "lcmap.en.sortkey.abc",    L"en-US", LCMAP_SORTKEY,   L"abc", 3, 96 },
        { "lcmap.en.sortkey.ABC",    L"en-US", LCMAP_SORTKEY,   L"ABC", 3, 96 },
        { "lcmap.en.sortkey.ic",     L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, L"ABC", 3, 96 },
        { "lcmap.en.sortkey.cafe",   L"en-US", LCMAP_SORTKEY,   w_cafe, 4, 96 },
        { "lcmap.inv.sortkey.abc",   L"",      LCMAP_SORTKEY,   L"abc", 3, 96 },
        { "lcmap.en.sortkey.size",   L"en-US", LCMAP_SORTKEY,   L"abc", 3, 0  },
        { "lcmap.en.byterev",        L"en-US", LCMAP_BYTEREV,   L"AB",  2, 96 },
        { "lcmap.en.sortkey_brev",   L"en-US", LCMAP_SORTKEY | LCMAP_BYTEREV, L"abc", 3, 96 },
        /* Size query, undersized, lengths, invalid flags & args */
        { "lcmap.edge.size_q",       L"en-US", LCMAP_UPPERCASE, L"Hello", 5, 0 },
        { "lcmap.edge.small_dst",    L"en-US", LCMAP_UPPERCASE, L"Hello", 5, 2 },
        { "lcmap.edge.cch0",         L"en-US", LCMAP_UPPERCASE, L"Hello", 0, 96 },
        { "lcmap.edge.cchm1",        L"en-US", LCMAP_UPPERCASE, L"Hi",   -1, 96 },
        { "lcmap.edge.cchm2",        L"en-US", LCMAP_UPPERCASE, L"Hi",   -2, 96 },
        { "lcmap.edge.dst_m1",       L"en-US", LCMAP_UPPERCASE, L"Hi",    2, -1 },
        { "lcmap.edge.fl0",          L"en-US", 0,               L"Hi",    2, 96 },
        { "lcmap.edge.low_and_up",   L"en-US", LCMAP_LOWERCASE | LCMAP_UPPERCASE, L"Hi", 2, 96 },
        { "lcmap.edge.fw_and_hw",    L"ja-JP", LCMAP_FULLWIDTH | LCMAP_HALFWIDTH, L"Hi", 2, 96 },
        { "lcmap.edge.hira_and_kata",L"ja-JP", LCMAP_HIRAGANA  | LCMAP_KATAKANA,  w_ja_hira, 3, 96 },
        { "lcmap.edge.sk_and_up",    L"en-US", LCMAP_SORTKEY   | LCMAP_UPPERCASE, L"Hi", 2, 96 },
        { "lcmap.edge.bad_flhi",     L"en-US", 0x80000000u,     L"Hi",    2, 96 },
        { "lcmap.edge.bad_loc",      L"zz-INVALID-999", LCMAP_UPPERCASE, L"Hi", 2, 96 }
    };
    for (size_t i = 0; i < CNT(lcm); i++) {
        run_lcmap(lcm[i].k, lcm[i].loc, lcm[i].fl, lcm[i].s, lcm[i].ns, lcm[i].nd, lcm[i].nd == 0, NULL, 0);
    }
    run_lcmap("lcmap.edge.null_src",    L"en-US", LCMAP_UPPERCASE, NULL, 2, 96, 0, NULL, 0);
    run_lcmap("lcmap.edge.null_dst_gt", L"en-US", LCMAP_UPPERCASE, L"Hi", 2, 8, 1, NULL, 0);
    run_lcmap("lcmap.edge.nonnull_res", L"en-US", LCMAP_UPPERCASE, L"Hi", 2, 96, 0, (void *)(uintptr_t)1, 0);
    run_lcmap("lcmap.edge.nonzero_sh",  L"en-US", LCMAP_UPPERCASE, L"Hi", 2, 96, 0, NULL, 1);

    if (!pLCMapStringEx) {
        emit_skip("lcmap.edge.alias_upper", "no_LCMapStringEx");
        emit_skip("lcmap.edge.alias_sortkey", "no_LCMapStringEx");
    } else {
        PROBE_TRY("lcmap.edge.alias_upper", {
            WCHAR buf[16] = { 'h','i', 0 };
            SetLastError(GLE_SENTINEL);
            int r = pLCMapStringEx(L"en-US", LCMAP_UPPERCASE, buf, 2, buf, 16, NULL, NULL, 0);
            DWORD g = GetLastError();
            char hx[64];
            hex_u16(buf, r > 0 && r < 16 ? r : 0, hx, sizeof(hx));
            emit_row(_pk, r, g, E("u16=%s", hx));
        });
        PROBE_TRY("lcmap.edge.alias_sortkey", {
            WCHAR buf[32] = { 'h','i', 0 };
            SetLastError(GLE_SENTINEL);
            int r = pLCMapStringEx(L"en-US", LCMAP_SORTKEY, buf, 2, buf, 32, NULL, NULL, 0);
            emit_row(_pk, r, GetLastError(), "-");
        });
    }

    /* 4B. FoldStringW. */
    static const WCHAR f_decomp[]  = { 'e', 0x0301, 'A', 0x030A, 0 };
    static const WCHAR f_precomp[] = { 0x00E9, 0x00C5, 0 };
    static const WCHAR f_czone[]   = { 0xFF21, 0xFF11, 0x2126, 0x00B2, 0 };
    static const WCHAR f_digits[]  = { 0x0660, 0x0661, 0x0669, 0x0966, 0xFF15, 0 };
    static const WCHAR f_ligs[]    = { 0x00C6, 0x00E6, 0x00DF, 0x0152, 0x0153, 0xFB01, 0 };

    static const struct { const char *k; DWORD fl; LPCWSTR s; int ns; int nd; int nul; } fcases[] = {
        { "fold.precomp.decomp",  MAP_PRECOMPOSED,      f_decomp,  4, 64, 0 },
        { "fold.precomp.already", MAP_PRECOMPOSED,      f_precomp, 2, 64, 0 },
        { "fold.comp.precomp",    MAP_COMPOSITE,        f_precomp, 2, 64, 0 },
        { "fold.comp.already",    MAP_COMPOSITE,        f_decomp,  4, 64, 0 },
        { "fold.czone",           MAP_FOLDCZONE,        f_czone,   4, 64, 0 },
        { "fold.digits",          MAP_FOLDDIGITS,       f_digits,  5, 64, 0 },
        { "fold.ligatures",       MAP_EXPAND_LIGATURES, f_ligs,    6, 64, 0 },
        { "fold.czone_digits",    MAP_FOLDCZONE | MAP_FOLDDIGITS, f_czone, 4, 64, 0 },
        { "fold.pre_digits",      MAP_PRECOMPOSED | MAP_FOLDDIGITS, f_decomp, 4, 64, 0 },
        { "fold.comp_ligs",       MAP_COMPOSITE | MAP_EXPAND_LIGATURES, f_ligs, 6, 64, 0 },
        { "fold.edge.fl0",        0,                    L"abc",    3, 64, 0 },
        { "fold.edge.pre_and_cmp",MAP_PRECOMPOSED | MAP_COMPOSITE, f_precomp, 2, 64, 0 },
        { "fold.edge.bad_flhi",   0x80000000u,          L"abc",    3, 64, 0 },
        { "fold.edge.cch0",       MAP_FOLDDIGITS,       L"123",    0, 64, 0 },
        { "fold.edge.cchm1",      MAP_FOLDDIGITS,       f_digits, -1, 64, 0 },
        { "fold.edge.cchm2",      MAP_FOLDDIGITS,       f_digits, -2, 64, 0 },
        { "fold.edge.size_q",     MAP_EXPAND_LIGATURES, f_ligs,    6,  0, 1 },
        { "fold.edge.small_dst",  MAP_EXPAND_LIGATURES, f_ligs,    6,  3, 0 },
        { "fold.edge.dst_m1",     MAP_FOLDDIGITS,       f_digits,  5, -1, 0 },
        { "fold.edge.null_src",   MAP_FOLDDIGITS,       NULL,      5, 64, 0 },
        { "fold.edge.null_dst_gt",MAP_FOLDDIGITS,       f_digits,  5,  8, 1 }
    };
    for (size_t i = 0; i < CNT(fcases); i++) {
        run_fold(fcases[i].k, fcases[i].fl, fcases[i].s, fcases[i].ns, fcases[i].nd, fcases[i].nul);
    }
    PROBE_TRY("fold.edge.alias", {
        WCHAR buf[16] = { 0xFF15, 0 };
        SetLastError(GLE_SENTINEL);
        int r = FoldStringW(MAP_FOLDDIGITS, buf, 1, buf, 16);
        emit_row(_pk, r, GetLastError(), "-");
    });

    /* 4C. GetStringTypeW (CT_CTYPE1, CT_CTYPE2, CT_CTYPE3). */
    static const struct { const char *tag; WCHAR ch; } st_chars[] = {
        { "upper_A",  'A'    },
        { "lower_z",  'z'    },
        { "digit_5",  '5'    },
        { "punct_ex", '!'    },
        { "space",    ' '    },
        { "cntrl_07", 0x0007 },
        { "e_acute",  0x00E9 },
        { "fw_A",     0xFF21 },
        { "kanji",    0x4E2D },
        { "arab_dig", 0x0661 },
        { "hebrew",   0x05D0 },
        { "comb_ac",  0x0301 }
    };
    static const struct { const char *tag; DWORD ty; } st_types[3] = {
        { "ct1", CT_CTYPE1 }, { "ct2", CT_CTYPE2 }, { "ct3", CT_CTYPE3 }
    };
    char k[128];
    for (size_t t = 0; t < CNT(st_types); t++) {
        for (size_t i = 0; i < CNT(st_chars); i++) {
            snprintf(k, sizeof(k), "strtype.%s.%s", st_types[t].tag, st_chars[i].tag);
            PROBE_TRY(k, {
                WORD out = 0xA5A5u;
                WCHAR c = st_chars[i].ch;
                SetLastError(GLE_SENTINEL);
                BOOL r = GetStringTypeW(st_types[t].ty, &c, 1, &out);
                emit_row(_pk, r ? 1 : 0, GetLastError(), E("val=0x%04x", (unsigned)out));
            });
        }
    }
    /* GetStringTypeW error & edge cases. */
    static const struct { const char *k; DWORD ty; int null_s; int cch; int null_o; } st_err[] = {
        { "strtype.edge.ty0",      0,         0,  1, 0 },
        { "strtype.edge.ty3",      3,         0,  1, 0 },
        { "strtype.edge.ty99",     99,        0,  1, 0 },
        { "strtype.edge.cch0",     CT_CTYPE1, 0,  0, 0 },
        { "strtype.edge.cchm1",    CT_CTYPE1, 0, -1, 0 },
        { "strtype.edge.cchm2",    CT_CTYPE1, 0, -2, 0 },
        { "strtype.edge.null_src", CT_CTYPE1, 1,  1, 0 },
        { "strtype.edge.null_out", CT_CTYPE1, 0,  1, 1 }
    };
    for (size_t i = 0; i < CNT(st_err); i++) {
        PROBE_TRY(st_err[i].k, {
            WCHAR s[4] = { 'A', '1', 0, 0 };
            WORD o[4] = { 0xA5A5u, 0xA5A5u, 0xA5A5u, 0xA5A5u };
            SetLastError(GLE_SENTINEL);
            BOOL r = GetStringTypeW(st_err[i].ty, st_err[i].null_s ? NULL : s,
                                    st_err[i].cch, st_err[i].null_o ? NULL : o);
            emit_row(_pk, r ? 1 : 0, GetLastError(), E("o0=0x%04x;o1=0x%04x", (unsigned)o[0], (unsigned)o[1]));
        });
    }
    PROBE_TRY("strtype.edge.alias", {
        WCHAR buf[4] = { 'A', 0 };
        SetLastError(GLE_SENTINEL);
        BOOL r = GetStringTypeW(CT_CTYPE1, buf, 1, (LPWORD)buf);
        emit_row(_pk, r ? 1 : 0, GetLastError(), "-");
    });
}

/* =========================================================================
 * Section 5: Unicode Normalization (NormalizeString, IsNormalizedString)
 * ========================================================================= */
static void run_norm(const char *key, int form, LPCWSTR src, int nsrc, int ndst, int use_null_dst)
{
    if (!pNormalizeString) { emit_skip(key, "no_NormalizeString"); return; }
    PROBE_TRY(key, {
        WCHAR dst[64];
        memset(dst, FILL_BYTE, sizeof(dst));
        SetLastError(GLE_SENTINEL);
        int r = pNormalizeString(form, src, nsrc, use_null_dst ? NULL : dst, ndst);
        DWORD g = GetLastError();
        if (r > 0 && !use_null_dst && ndst > 0) {
            char hx[160];
            hex_u16(dst, r < 64 ? r : 64, hx, sizeof(hx));
            emit_row(_pk, r, g, E("u16=%s", hx));
        } else {
            int mut = use_null_dst ? 0 : buf_mutated(dst, sizeof(dst), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void run_isnorm(const char *key, int form, LPCWSTR src, int nsrc)
{
    if (!pIsNormalizedString) { emit_skip(key, "no_IsNormalizedString"); return; }
    PROBE_TRY(key, {
        SetLastError(GLE_SENTINEL);
        BOOL r = pIsNormalizedString(form, src, nsrc);
        emit_row(_pk, r ? 1 : 0, GetLastError(), "-");
    });
}

static void probe_normalize(void)
{
    static const WCHAR n_ascii[]   = { 'H','e','l','l','o', 0 };
    static const WCHAR n_eac[]     = { 0x00E9, 0 };
    static const WCHAR n_ecomb[]   = { 'e', 0x0301, 0 };
    static const WCHAR n_sdot[]    = { 0x1E69, 0 };           /* ṩ */
    static const WCHAR n_sreord[]  = { 's', 0x0307, 0x0323, 0 }; /* non-canonical ccc order */
    static const WCHAR n_hangul[]  = { 0xAC00, 0 };           /* 가 */
    static const WCHAR n_jamo[]    = { 0x1100, 0x1161, 0 };   /* 가 */
    static const WCHAR n_lig_fi[]  = { 0xFB01, 0 };           /* ﬁ */
    static const WCHAR n_ohm[]     = { 0x2126, 0 };           /* Ω -> Ω */
    static const WCHAR n_compat[]  = { 0xFF21, 0x00B2, 0 };   /* Ａ² */
    static const WCHAR n_pair[]    = { 0xD83D, 0xDE00, 0 };   /* 😀 */
    static const WCHAR n_lone_hi[] = { 0xD800, 0 };
    static const WCHAR n_lone_lo[] = { 0xDC00, 0 };
    static const WCHAR n_rev_sur[] = { 0xDC00, 0xD800, 0 };
    static const WCHAR n_empty[]   = { 0 };
    static const WCHAR n_embnul[]  = { 'a', 0, 0x00E9, 0 };

    static const struct { const char *tag; int f; } forms[4] = {
        { "C",  SW_NORM_C  },
        { "D",  SW_NORM_D  },
        { "KC", SW_NORM_KC },
        { "KD", SW_NORM_KD }
    };
    static const struct { const char *tag; const WCHAR *w; int len; } nin[] = {
        { "ascii",  n_ascii,  5 },
        { "eac",    n_eac,    1 },
        { "ecomb",  n_ecomb,  2 },
        { "sdot",   n_sdot,   1 },
        { "sreord", n_sreord, 3 },
        { "hangul", n_hangul, 1 },
        { "jamo",   n_jamo,   2 },
        { "lig_fi", n_lig_fi, 1 },
        { "ohm",    n_ohm,    1 },
        { "compat", n_compat, 2 },
        { "pair",   n_pair,   2 }
    };
    char k[128];
    for (size_t f = 0; f < CNT(forms); f++) {
        for (size_t i = 0; i < CNT(nin); i++) {
            snprintf(k, sizeof(k), "norm.%s.%s", forms[f].tag, nin[i].tag);
            run_norm(k, forms[f].f, nin[i].w, nin[i].len, 64, 0);
        }
    }

    /* NormalizeString edge & error cases. */
    run_norm("norm.edge.form0",       SW_NORM_OTHER, n_ascii,  5, 64, 0);
    run_norm("norm.edge.form3",       3,             n_ascii,  5, 64, 0);
    run_norm("norm.edge.form4",       4,             n_ascii,  5, 64, 0);
    run_norm("norm.edge.form99",      99,            n_ascii,  5, 64, 0);
    run_norm("norm.edge.form_m1",     -1,            n_ascii,  5, 64, 0);
    run_norm("norm.edge.lone_hi",     SW_NORM_C,     n_lone_hi,1, 64, 0);
    run_norm("norm.edge.lone_lo",     SW_NORM_C,     n_lone_lo,1, 64, 0);
    run_norm("norm.edge.rev_surr",    SW_NORM_C,     n_rev_sur,2, 64, 0);
    run_norm("norm.edge.empty_m1",    SW_NORM_C,     n_empty, -1, 64, 0);
    run_norm("norm.edge.empty_0",     SW_NORM_C,     n_empty,  0, 64, 0);
    run_norm("norm.edge.src_m1",      SW_NORM_D,     n_eac,   -1, 64, 0);
    run_norm("norm.edge.src_m2",      SW_NORM_D,     n_eac,   -2, 64, 0);
    run_norm("norm.edge.embnul_D",    SW_NORM_D,     n_embnul, 3, 64, 0);
    run_norm("norm.edge.est_ascii",   SW_NORM_C,     n_ascii,  5,  0, 1);
    run_norm("norm.edge.est_eac_D",   SW_NORM_D,     n_eac,    1,  0, 1);
    run_norm("norm.edge.est_hang_D",  SW_NORM_D,     n_hangul, 1,  0, 1);
    run_norm("norm.edge.est_lig_KC",  SW_NORM_KC,    n_lig_fi, 1,  0, 1);
    run_norm("norm.edge.est_empty_m1",SW_NORM_C,     n_empty, -1,  0, 1);
    run_norm("norm.edge.small_hang_D",SW_NORM_D,     n_hangul, 1,  1, 0);
    run_norm("norm.edge.small_eac_Dm1",SW_NORM_D,    n_eac,   -1,  2, 0);
    run_norm("norm.edge.dst_m1",      SW_NORM_C,     n_ascii,  5, -1, 0);
    run_norm("norm.edge.null_src_5",  SW_NORM_C,     NULL,     5, 64, 0);
    run_norm("norm.edge.null_src_0",  SW_NORM_C,     NULL,     0, 64, 0);
    run_norm("norm.edge.null_src_m1", SW_NORM_C,     NULL,    -1, 64, 0);
    run_norm("norm.edge.null_dst_8",  SW_NORM_C,     n_ascii,  5,  8, 1);

    /* IsNormalizedString matrix. */
    static const struct { const char *tag; const WCHAR *w; int len; } isn[] = {
        { "ascii",  n_ascii,  5 },
        { "eac",    n_eac,    1 },
        { "ecomb",  n_ecomb,  2 },
        { "hangul", n_hangul, 1 },
        { "lig_fi", n_lig_fi, 1 },
        { "ohm",    n_ohm,    1 }
    };
    for (size_t f = 0; f < CNT(forms); f++) {
        for (size_t i = 0; i < CNT(isn); i++) {
            snprintf(k, sizeof(k), "isnorm.%s.%s", forms[f].tag, isn[i].tag);
            run_isnorm(k, forms[f].f, isn[i].w, isn[i].len);
        }
    }
    run_isnorm("isnorm.edge.form0",     SW_NORM_OTHER, n_ascii,   5);
    run_isnorm("isnorm.edge.form99",    99,            n_ascii,   5);
    run_isnorm("isnorm.edge.lone_hi",   SW_NORM_C,     n_lone_hi, 1);
    run_isnorm("isnorm.edge.empty_m1",  SW_NORM_C,     n_empty,  -1);
    run_isnorm("isnorm.edge.empty_0",   SW_NORM_C,     n_empty,   0);
    run_isnorm("isnorm.edge.null_m1",   SW_NORM_C,     NULL,     -1);
    run_isnorm("isnorm.edge.null_0",    SW_NORM_C,     NULL,      0);
}

/* =========================================================================
 * Section 6: Locale-Aware Formatting & NLS Info
 * ========================================================================= */
static void run_datefmt(const char *key, LPCWSTR loc, DWORD fl,
                        const SYSTEMTIME *st, LPCWSTR fmt, int cap, int nul_dst, LPCWSTR cal)
{
    if (!pGetDateFormatEx) { emit_skip(key, "no_GetDateFormatEx"); return; }
    PROBE_TRY(key, {
        WCHAR buf[128];
        memset(buf, FILL_BYTE, sizeof(buf));
        SetLastError(GLE_SENTINEL);
        int r = pGetDateFormatEx(loc, fl, st, fmt, nul_dst ? NULL : buf, cap, cal);
        DWORD g = GetLastError();
        if (r > 0 && !nul_dst && cap > 0) {
            char esc[256];
            int show = (r - 1) < 128 ? (r - 1) : 128;
            wstr_esc(buf, show, esc, sizeof(esc));
            emit_row(_pk, r, g, E("str=%s", esc));
        } else {
            int mut = nul_dst ? 0 : buf_mutated(buf, sizeof(buf), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void run_timefmt(const char *key, LPCWSTR loc, DWORD fl,
                        const SYSTEMTIME *st, LPCWSTR fmt, int cap, int nul_dst)
{
    if (!pGetTimeFormatEx) { emit_skip(key, "no_GetTimeFormatEx"); return; }
    PROBE_TRY(key, {
        WCHAR buf[128];
        memset(buf, FILL_BYTE, sizeof(buf));
        SetLastError(GLE_SENTINEL);
        int r = pGetTimeFormatEx(loc, fl, st, fmt, nul_dst ? NULL : buf, cap);
        DWORD g = GetLastError();
        if (r > 0 && !nul_dst && cap > 0) {
            char esc[256];
            int show = (r - 1) < 128 ? (r - 1) : 128;
            wstr_esc(buf, show, esc, sizeof(esc));
            emit_row(_pk, r, g, E("str=%s", esc));
        } else {
            int mut = nul_dst ? 0 : buf_mutated(buf, sizeof(buf), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void run_numfmt(const char *key, LPCWSTR loc, DWORD fl,
                       LPCWSTR val, const NUMBERFMTW *fmt, int cap, int nul_dst)
{
    if (!pGetNumberFormatEx) { emit_skip(key, "no_GetNumberFormatEx"); return; }
    PROBE_TRY(key, {
        WCHAR buf[128];
        memset(buf, FILL_BYTE, sizeof(buf));
        SetLastError(GLE_SENTINEL);
        int r = pGetNumberFormatEx(loc, fl, val, fmt, nul_dst ? NULL : buf, cap);
        DWORD g = GetLastError();
        if (r > 0 && !nul_dst && cap > 0) {
            char esc[256];
            int show = (r - 1) < 128 ? (r - 1) : 128;
            wstr_esc(buf, show, esc, sizeof(esc));
            emit_row(_pk, r, g, E("str=%s", esc));
        } else {
            int mut = nul_dst ? 0 : buf_mutated(buf, sizeof(buf), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void run_curfmt(const char *key, LPCWSTR loc, DWORD fl,
                       LPCWSTR val, const CURRENCYFMTW *fmt, int cap, int nul_dst)
{
    if (!pGetCurrencyFormatEx) { emit_skip(key, "no_GetCurrencyFormatEx"); return; }
    PROBE_TRY(key, {
        WCHAR buf[128];
        memset(buf, FILL_BYTE, sizeof(buf));
        SetLastError(GLE_SENTINEL);
        int r = pGetCurrencyFormatEx(loc, fl, val, fmt, nul_dst ? NULL : buf, cap);
        DWORD g = GetLastError();
        if (r > 0 && !nul_dst && cap > 0) {
            char esc[256];
            int show = (r - 1) < 128 ? (r - 1) : 128;
            wstr_esc(buf, show, esc, sizeof(esc));
            emit_row(_pk, r, g, E("str=%s", esc));
        } else {
            int mut = nul_dst ? 0 : buf_mutated(buf, sizeof(buf), FILL_BYTE);
            emit_row(_pk, r, g, E("mut=%d", mut));
        }
    });
}

static void probe_format_nls(void)
{
    /* Fixed timestamp: Friday 2025-07-04 15:09:05.123 */
    const SYSTEMTIME st_ok  = { 2025, 7, 5, 4, 15, 9, 5, 123 };
    const SYSTEMTIME st_m13 = { 2025, 13, 0, 4, 15, 9, 5, 0 };
    const SYSTEMTIME st_m0  = { 2025, 0, 0, 4, 15, 9, 5, 0 };
    const SYSTEMTIME st_d32 = { 2025, 7, 0, 32, 15, 9, 5, 0 };
    const SYSTEMTIME st_f29 = { 2025, 2, 0, 29, 15, 9, 5, 0 };
    const SYSTEMTIME st_h24 = { 2025, 7, 5, 4, 24, 0, 0, 0 };
    const SYSTEMTIME st_h25 = { 2025, 7, 5, 4, 25, 0, 0, 0 };
    const SYSTEMTIME st_mi60= { 2025, 7, 5, 4, 15, 60, 0, 0 };
    const SYSTEMTIME st_sc60= { 2025, 7, 5, 4, 15, 9, 60, 0 };

    /* 6A. GetDateFormatEx */
    run_datefmt("datefmt.en.iso",        L"en-US", 0, &st_ok, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.en.long_pat",   L"en-US", 0, &st_ok, L"dddd, MMMM d, yyyy", 128, 0, NULL);
    run_datefmt("datefmt.en.abbr_pat",   L"en-US", 0, &st_ok, L"ddd, MMM dd, yy", 128, 0, NULL);
    run_datefmt("datefmt.en.quoted",     L"en-US", 0, &st_ok, L"'Date:' yyyy/MM/dd", 128, 0, NULL);
    run_datefmt("datefmt.de.iso",        L"de-DE", 0, &st_ok, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.de.long_pat",   L"de-DE", 0, &st_ok, L"dddd, d. MMMM yyyy", 128, 0, NULL);
    run_datefmt("datefmt.en.short",      L"en-US", DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.de.short",      L"de-DE", DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.en.long",       L"en-US", DATE_LONGDATE  | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.de.long",       L"de-DE", DATE_LONGDATE  | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.en.ym",         L"en-US", DATE_YEARMONTH | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.inv.short",     L"",      DATE_SHORTDATE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.edge.m13",      L"en-US", 0, &st_m13, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.edge.m0",       L"en-US", 0, &st_m0,  L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.edge.d32",      L"en-US", 0, &st_d32, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.edge.feb29",    L"en-US", 0, &st_f29, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.edge.fl_n_fmt", L"en-US", DATE_SHORTDATE, &st_ok, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.edge.sh_n_lg",  L"en-US", DATE_SHORTDATE | DATE_LONGDATE, &st_ok, NULL, 128, 0, NULL);
    run_datefmt("datefmt.edge.bad_loc",  L"zz-INVALID-999", 0, &st_ok, L"yyyy-MM-dd", 128, 0, NULL);
    run_datefmt("datefmt.edge.size_q",   L"en-US", 0, &st_ok, L"yyyy-MM-dd", 0, 1, NULL);
    run_datefmt("datefmt.edge.small",    L"en-US", 0, &st_ok, L"yyyy-MM-dd", 4, 0, NULL);
    run_datefmt("datefmt.edge.cap_m1",   L"en-US", 0, &st_ok, L"yyyy-MM-dd", -1, 0, NULL);
    run_datefmt("datefmt.edge.nonnull_cal", L"en-US", 0, &st_ok, L"yyyy-MM-dd", 128, 0, L"gregorian");

    /* 6B. GetTimeFormatEx */
    run_timefmt("timefmt.en.24h",        L"en-US", 0, &st_ok, L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.en.12h_tt",     L"en-US", 0, &st_ok, L"hh:mm:ss tt", 128, 0);
    run_timefmt("timefmt.en.12h_t",      L"en-US", 0, &st_ok, L"h:m:s t", 128, 0);
    run_timefmt("timefmt.de.24h",        L"de-DE", 0, &st_ok, L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.en.def",        L"en-US", LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.en.f24",        L"en-US", TIME_FORCE24HOURFORMAT | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.en.nosec",      L"en-US", TIME_NOSECONDS | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.en.nominsec",   L"en-US", TIME_NOMINUTESORSECONDS | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.en.nomark",     L"en-US", TIME_NOTIMEMARKER | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.en.f24_nosec",  L"en-US", TIME_FORCE24HOURFORMAT | TIME_NOSECONDS | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.de.def",        L"de-DE", LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.de.nosec",      L"de-DE", TIME_NOSECONDS | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.inv.def",       L"",      0, &st_ok, NULL, 128, 0);
    run_timefmt("timefmt.edge.h24",      L"en-US", 0, &st_h24,  L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.edge.h25",      L"en-US", 0, &st_h25,  L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.edge.mi60",     L"en-US", 0, &st_mi60, L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.edge.sc60",     L"en-US", 0, &st_sc60, L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.edge.fl_n_fmt", L"en-US", TIME_NOSECONDS, &st_ok, L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.edge.bad_loc",  L"zz-INVALID-999", 0, &st_ok, L"HH:mm:ss", 128, 0);
    run_timefmt("timefmt.edge.size_q",   L"en-US", 0, &st_ok, L"HH:mm:ss", 0, 1);
    run_timefmt("timefmt.edge.small",    L"en-US", 0, &st_ok, L"HH:mm:ss", 4, 0);

    /* 6C. GetNumberFormatEx */
    WCHAR dec_comma[] = L",", thou_us[] = L"_", dec_dot[] = L".", thou_com[] = L",", sym_usd[] = L"USD";
    NUMBERFMTW nf1 = { 3, 1, 3, dec_comma, thou_us, 1 };
    NUMBERFMTW nf0 = { 2, 0, 3, dec_dot,   thou_com, 0 }; /* (x) negative, no leading zero */
    run_numfmt("numfmt.en.big",         L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 128, 0);
    run_numfmt("numfmt.en.neg_half",    L"en-US", LOCALE_NOUSEROVERRIDE, L"-0.5",       NULL, 128, 0);
    run_numfmt("numfmt.en.zero",        L"en-US", LOCALE_NOUSEROVERRIDE, L"0",          NULL, 128, 0);
    run_numfmt("numfmt.en.dot75",       L"en-US", LOCALE_NOUSEROVERRIDE, L".75",        NULL, 128, 0);
    run_numfmt("numfmt.de.big",         L"de-DE", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 128, 0);
    run_numfmt("numfmt.de.neg_half",    L"de-DE", LOCALE_NOUSEROVERRIDE, L"-0.5",       NULL, 128, 0);
    run_numfmt("numfmt.inv.big",        L"",      0,                     L"1234567.89", NULL, 128, 0);
    run_numfmt("numfmt.cust1.round",    L"en-US", 0,                     L"1234567.8955",&nf1, 128, 0);
    run_numfmt("numfmt.cust1.neg",      L"en-US", 0,                     L"-42.1",      &nf1, 128, 0);
    run_numfmt("numfmt.cust0.neg_nlz",  L"en-US", 0,                     L"-0.5",       &nf0, 128, 0);
    run_numfmt("numfmt.edge.alpha",     L"en-US", 0,                     L"abc",        NULL, 128, 0);
    run_numfmt("numfmt.edge.twodot",    L"en-US", 0,                     L"12..3",      NULL, 128, 0);
    run_numfmt("numfmt.edge.plus",      L"en-US", 0,                     L"+123",       NULL, 128, 0);
    run_numfmt("numfmt.edge.midminus",  L"en-US", 0,                     L"12-3",       NULL, 128, 0);
    run_numfmt("numfmt.edge.empty",     L"en-US", 0,                     L"",           NULL, 128, 0);
    run_numfmt("numfmt.edge.null_val",  L"en-US", 0,                     NULL,          NULL, 128, 0);
    run_numfmt("numfmt.edge.fl_n_fmt",  L"en-US", LOCALE_NOUSEROVERRIDE, L"12.3",       &nf1, 128, 0);
    run_numfmt("numfmt.edge.bad_loc",   L"zz-INVALID-999", 0,            L"12.3",       NULL, 128, 0);
    run_numfmt("numfmt.edge.size_q",    L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 0,   1);
    run_numfmt("numfmt.edge.small",     L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 4,   0);

    /* 6D. GetCurrencyFormatEx */
    CURRENCYFMTW cf1 = { 2, 1, 3, dec_dot, thou_com, 0, 3, sym_usd }; /* neg=(USD1.00), pos=1.00 USD */
    CURRENCYFMTW cf2 = { 2, 1, 3, dec_dot, thou_com, 1, 0, sym_usd }; /* neg=-USD1.00, pos=USD1.00 */
    run_curfmt("curfmt.en.big",         L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 128, 0);
    run_curfmt("curfmt.en.neg_half",    L"en-US", LOCALE_NOUSEROVERRIDE, L"-0.5",       NULL, 128, 0);
    run_curfmt("curfmt.en.zero",        L"en-US", LOCALE_NOUSEROVERRIDE, L"0",          NULL, 128, 0);
    run_curfmt("curfmt.de.big",         L"de-DE", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 128, 0);
    run_curfmt("curfmt.de.neg_half",    L"de-DE", LOCALE_NOUSEROVERRIDE, L"-0.5",       NULL, 128, 0);
    run_curfmt("curfmt.inv.big",        L"",      0,                     L"1234567.89", NULL, 128, 0);
    run_curfmt("curfmt.cust1.pos",      L"en-US", 0,                     L"1234.56",    &cf1, 128, 0);
    run_curfmt("curfmt.cust1.neg",      L"en-US", 0,                     L"-99.9",      &cf1, 128, 0);
    run_curfmt("curfmt.cust2.pos",      L"en-US", 0,                     L"1234.56",    &cf2, 128, 0);
    run_curfmt("curfmt.cust2.neg",      L"en-US", 0,                     L"-99.9",      &cf2, 128, 0);
    run_curfmt("curfmt.edge.alpha",     L"en-US", 0,                     L"abc",        NULL, 128, 0);
    run_curfmt("curfmt.edge.empty",     L"en-US", 0,                     L"",           NULL, 128, 0);
    run_curfmt("curfmt.edge.null_val",  L"en-US", 0,                     NULL,          NULL, 128, 0);
    run_curfmt("curfmt.edge.fl_n_fmt",  L"en-US", LOCALE_NOUSEROVERRIDE, L"12.3",       &cf1, 128, 0);
    run_curfmt("curfmt.edge.bad_loc",   L"zz-INVALID-999", 0,            L"12.3",       NULL, 128, 0);
    run_curfmt("curfmt.edge.size_q",    L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 0,   1);
    run_curfmt("curfmt.edge.small",     L"en-US", LOCALE_NOUSEROVERRIDE, L"1234567.89", NULL, 4,   0);

    /* 6E. GetCPInfoExW */
    static const UINT cpinfo_cps[] = { 65001, 1252, 1251, 932, 936, 949, 950, 437, 28591, 20127, 65000, 1200, 99999 };
    char k[128];
    for (size_t i = 0; i < CNT(cpinfo_cps); i++) {
        snprintf(k, sizeof(k), "cpinfo.cp%u", (unsigned)cpinfo_cps[i]);
        PROBE_TRY(k, {
            CPINFOEXW ci;
            memset(&ci, FILL_BYTE, sizeof(ci));
            SetLastError(GLE_SENTINEL);
            BOOL r = GetCPInfoExW(cpinfo_cps[i], 0, &ci);
            DWORD g = GetLastError();
            if (r) {
                emit_row(_pk, 1, g, E("max=%u;def=%02x,%02x;udef=%04x;cp=%u;lb=%02x,%02x,%02x,%02x;hasname=%d",
                         (unsigned)ci.MaxCharSize, (unsigned)ci.DefaultChar[0], (unsigned)ci.DefaultChar[1],
                         (unsigned)ci.UnicodeDefaultChar, (unsigned)ci.CodePage,
                         (unsigned)ci.LeadByte[0], (unsigned)ci.LeadByte[1],
                         (unsigned)ci.LeadByte[2], (unsigned)ci.LeadByte[3],
                         ci.CodePageName[0] != 0 ? 1 : 0));
            } else {
                emit_row(_pk, 0, g, E("mut=%d", buf_mutated(&ci, sizeof(ci), FILL_BYTE)));
            }
        });
    }
    PROBE_TRY("cpinfo.edge.bad_fl", {
        CPINFOEXW ci;
        memset(&ci, FILL_BYTE, sizeof(ci));
        SetLastError(GLE_SENTINEL);
        BOOL r = GetCPInfoExW(1252, 1, &ci);
        emit_row(_pk, r ? 1 : 0, GetLastError(), E("mut=%d", buf_mutated(&ci, sizeof(ci), FILL_BYTE)));
    });
    PROBE_TRY("cpinfo.edge.null_out", {
        SetLastError(GLE_SENTINEL);
        BOOL r = GetCPInfoExW(1252, 0, NULL);
        emit_row(_pk, r ? 1 : 0, GetLastError(), "-");
    });

    /* 6F. IsValidCodePage, IsValidLocaleName, LocaleNameToLCID, LCIDToLocaleName */
    static const UINT ivcp[] = { 65001, 1252, 932, 437, 20127, 65000, 1200, 1201, 0, 99999 };
    for (size_t i = 0; i < CNT(ivcp); i++) {
        snprintf(k, sizeof(k), "validcp.cp%u", (unsigned)ivcp[i]);
        PROBE_TRY(k, {
            SetLastError(GLE_SENTINEL);
            BOOL r = IsValidCodePage(ivcp[i]);
            emit_row(_pk, r ? 1 : 0, GetLastError(), "-");
        });
    }

    static const struct { const char *tag; LPCWSTR loc; } ivloc[] = {
        { "en_US",   L"en-US" },
        { "de_DE",   L"de-DE" },
        { "ja_JP",   L"ja-JP" },
        { "tr_TR",   L"tr-TR" },
        { "en",      L"en"    },
        { "inv",     L""      },
        { "invalid", L"zz-INVALID-999" }
    };
    for (size_t i = 0; i < CNT(ivloc); i++) {
        snprintf(k, sizeof(k), "validloc.%s", ivloc[i].tag);
        if (!pIsValidLocaleName) { emit_skip(k, "no_IsValidLocaleName"); continue; }
        PROBE_TRY(k, {
            SetLastError(GLE_SENTINEL);
            BOOL r = pIsValidLocaleName(ivloc[i].loc);
            emit_row(_pk, r ? 1 : 0, GetLastError(), "-");
        });
    }

    static const struct { const char *k; LPCWSTR loc; DWORD fl; } n2l[] = {
        { "name2lcid.en_US",       L"en-US", 0 },
        { "name2lcid.de_DE",       L"de-DE", 0 },
        { "name2lcid.ja_JP",       L"ja-JP", 0 },
        { "name2lcid.tr_TR",       L"tr-TR", 0 },
        { "name2lcid.inv",         L"",      0 },
        { "name2lcid.en_f0",       L"en",    0 },
        { "name2lcid.en_neutral",  L"en",    LOCALE_ALLOW_NEUTRAL_NAMES },
        { "name2lcid.invalid",     L"zz-INVALID-999", 0 },
        { "name2lcid.bad_fl",      L"en-US", 1 }
    };
    for (size_t i = 0; i < CNT(n2l); i++) {
        if (!pLocaleNameToLCID) { emit_skip(n2l[i].k, "no_LocaleNameToLCID"); continue; }
        PROBE_TRY(n2l[i].k, {
            SetLastError(GLE_SENTINEL);
            LCID id = pLocaleNameToLCID(n2l[i].loc, n2l[i].fl);
            emit_row(_pk, (long long)(unsigned long)id, GetLastError(), E("hex=0x%04lx", (unsigned long)id));
        });
    }

    static const struct { const char *k; LCID id; int cap; int nul; DWORD fl; } l2n[] = {
        { "lcid2name.0409",        0x0409u, 85, 0, 0 },
        { "lcid2name.0407",        0x0407u, 85, 0, 0 },
        { "lcid2name.0411",        0x0411u, 85, 0, 0 },
        { "lcid2name.041f",        0x041Fu, 85, 0, 0 },
        { "lcid2name.inv",         LOCALE_INVARIANT, 85, 0, 0 },
        { "lcid2name.0009_f0",     0x0009u, 85, 0, 0 },
        { "lcid2name.0009_neutral",0x0009u, 85, 0, LOCALE_ALLOW_NEUTRAL_NAMES },
        { "lcid2name.invalid",     0xFFFFu, 85, 0, 0 },
        { "lcid2name.size_q",      0x0409u,  0, 1, 0 },
        { "lcid2name.small",       0x0409u,  2, 0, 0 },
        { "lcid2name.bad_fl",      0x0409u, 85, 0, 1 }
    };
    for (size_t i = 0; i < CNT(l2n); i++) {
        if (!pLCIDToLocaleName) { emit_skip(l2n[i].k, "no_LCIDToLocaleName"); continue; }
        PROBE_TRY(l2n[i].k, {
            WCHAR buf[96];
            memset(buf, FILL_BYTE, sizeof(buf));
            SetLastError(GLE_SENTINEL);
            int r = pLCIDToLocaleName(l2n[i].id, l2n[i].nul ? NULL : buf, l2n[i].cap, l2n[i].fl);
            DWORD g = GetLastError();
            if (r > 0 && !l2n[i].nul && l2n[i].cap > 0) {
                char esc[128];
                int show = (r - 1) < 96 ? (r - 1) : 96;
                wstr_esc(buf, show, esc, sizeof(esc));
                emit_row(_pk, r, g, E("name=%s", esc));
            } else {
                int mut = l2n[i].nul ? 0 : buf_mutated(buf, sizeof(buf), FILL_BYTE);
                emit_row(_pk, r, g, E("mut=%d", mut));
            }
        });
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    install_noop_iph();
    drop_dangerous_privileges();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);

    pCompareStringEx      = (fn_CompareStringEx)gpa(L"kernel32.dll", "CompareStringEx");
    pCompareStringOrdinal = (fn_CompareStringOrdinal)gpa(L"kernel32.dll", "CompareStringOrdinal");
    pFindNLSStringEx      = (fn_FindNLSStringEx)gpa(L"kernel32.dll", "FindNLSStringEx");
    pLCMapStringEx        = (fn_LCMapStringEx)gpa(L"kernel32.dll", "LCMapStringEx");
    pGetDateFormatEx      = (fn_GetDateFormatEx)gpa(L"kernel32.dll", "GetDateFormatEx");
    pGetTimeFormatEx      = (fn_GetTimeFormatEx)gpa(L"kernel32.dll", "GetTimeFormatEx");
    pGetNumberFormatEx    = (fn_GetNumberFormatEx)gpa(L"kernel32.dll", "GetNumberFormatEx");
    pGetCurrencyFormatEx  = (fn_GetCurrencyFormatEx)gpa(L"kernel32.dll", "GetCurrencyFormatEx");
    pIsValidLocaleName    = (fn_IsValidLocaleName)gpa(L"kernel32.dll", "IsValidLocaleName");
    pLocaleNameToLCID     = (fn_LocaleNameToLCID)gpa(L"kernel32.dll", "LocaleNameToLCID");
    pLCIDToLocaleName     = (fn_LCIDToLocaleName)gpa(L"kernel32.dll", "LCIDToLocaleName");

    pNormalizeString      = (fn_NormalizeString)gpa(L"normaliz.dll", "NormalizeString");
    if (!pNormalizeString)  pNormalizeString = (fn_NormalizeString)gpa(L"kernel32.dll", "NormalizeString");
    pIsNormalizedString   = (fn_IsNormalizedString)gpa(L"normaliz.dll", "IsNormalizedString");
    if (!pIsNormalizedString) pIsNormalizedString = (fn_IsNormalizedString)gpa(L"kernel32.dll", "IsNormalizedString");

    printf("key\tret\tgle\textra\n");
    probe_mb2wc();
    probe_wc2mb();
    probe_collation();
    probe_casemap();
    probe_normalize();
    probe_format_nls();

    fflush(stdout);
    return 0;
}
