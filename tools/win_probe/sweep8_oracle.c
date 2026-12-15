/*
 * sweep8_oracle.c — Core CRT (ucrtbase.dll + msvcrt.dll) Deterministic Sweep Oracle
 *
 * Covers 8 core CRT surfaces directly via LoadLibraryA / GetProcAddress (__cdecl):
 *   1. printf / snprintf / vsnprintf / _snwprintf format specifiers & truncation
 *   2. sscanf / swscanf parsing
 *   3. String-to-number conversions (strtol..wcstoll, strtod/strtof/wcstod)
 *   4. Math edge cases & errno (ucrtbase)
 *   5. Time & Calendar (UTC _gmtime64_s, _mkgmtime64, strftime in "C" locale)
 *   6. Locale & Character Classification + multibyte/wide conversion ("C" & ".UTF-8")
 *   7. CRT File I/O & Filesystem (_wfopen_s, fread/fwrite/fseeki64, _waccess_s, _wstat64)
 *   8. String / Memory / Sort helpers (*_s, qsort_s, bsearch_s)
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror).
 *
 * 100% non-destructive, SEH/VEH + invalid-parameter-handler guarded, CI-safe
 * under elevated Admin tokens, and 100% deterministic (4-column TSV, no host
 * paths, PIDs, wall-clock timestamps, or local TZ offsets).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define FILL_BYTE 0xA5u
#define SW_LC_ALL 0
#define SW_TRUNCATE ((size_t)-1)

/* UCRT __stdio_common_* option flags (corecrt_stdio_config.h). */
#define OPT_PRINTF_LEGACY_NULL   0x0001ULL
#define OPT_PRINTF_STD_SNPRINTF  0x0002ULL
#define OPT_PRINTF_LEGACY_WIDE   0x0004ULL
#define OPT_PRINTF_LEGACY_EXP3   0x0010ULL
#define OPT_PRINTF_STD_ROUND     0x0020ULL
#define OPT_SCANF_STD            0x0000ULL
#define OPT_SCANF_LEGACY_WIDE    0x0002ULL

/* Manual ABI-exact structs with C11 static assertions (identical on x86 & x64). */
typedef struct _SW_TM {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
} SW_TM;
_Static_assert(sizeof(SW_TM) == 36, "SW_TM size");

typedef struct _SW_STAT64 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint16_t _pad0;
    uint32_t st_rdev;
    uint32_t _pad1;
    int64_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
} SW_STAT64;
_Static_assert(sizeof(SW_STAT64) == 56, "SW_STAT64 size");
_Static_assert(offsetof(SW_STAT64, st_rdev) == 16, "SW_STAT64 st_rdev");
_Static_assert(offsetof(SW_STAT64, st_size) == 24, "SW_STAT64 st_size");

typedef struct _SW_MBSTATE {
    uint32_t wchar_val;
    uint16_t byte_cnt;
    uint16_t state;
} SW_MBSTATE;
_Static_assert(sizeof(SW_MBSTATE) == 8, "SW_MBSTATE size");

/* CRT function pointer types — ALL strictly __cdecl on both x64 and x86. */
typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
typedef int * (__cdecl *fn_errno_t)(void);

typedef int (__cdecl *fn_ucrt_vsprintf_t)(uint64_t, char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *fn_ucrt_vswprintf_t)(uint64_t, WCHAR *, size_t, const WCHAR *, void *, va_list);
typedef int (__cdecl *fn_ucrt_vsscanf_t)(uint64_t, const char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *fn_ucrt_vswscanf_t)(uint64_t, const WCHAR *, size_t, const WCHAR *, void *, va_list);
typedef int (__cdecl *fn_ms_vsnprintf_t)(char *, size_t, const char *, va_list);
typedef int (__cdecl *fn_ms_vsnwprintf_t)(WCHAR *, size_t, const WCHAR *, va_list);
typedef int (__cdecl *fn_ms_sscanf_t)(const char *, const char *, ...);

typedef long (__cdecl *fn_strtol_t)(const char *, char **, int);
typedef unsigned long (__cdecl *fn_strtoul_t)(const char *, char **, int);
typedef int64_t (__cdecl *fn_strtoll_t)(const char *, char **, int);
typedef uint64_t (__cdecl *fn_strtoull_t)(const char *, char **, int);
typedef long (__cdecl *fn_wcstol_t)(const WCHAR *, WCHAR **, int);
typedef int64_t (__cdecl *fn_wcstoll_t)(const WCHAR *, WCHAR **, int);
typedef double (__cdecl *fn_strtod_t)(const char *, char **);
typedef float (__cdecl *fn_strtof_t)(const char *, char **);
typedef double (__cdecl *fn_wcstod_t)(const WCHAR *, WCHAR **);

typedef double (__cdecl *fn_math1_t)(double);
typedef double (__cdecl *fn_math2_t)(double, double);
typedef double (__cdecl *fn_frexp_t)(double, int *);
typedef double (__cdecl *fn_ldexp_t)(double, int);
typedef double (__cdecl *fn_modf_t)(double, double *);

typedef int (__cdecl *fn_gmtime64_s_t)(SW_TM *, const int64_t *);
typedef int64_t (__cdecl *fn_mkgmtime64_t)(SW_TM *);
typedef size_t (__cdecl *fn_strftime_t)(char *, size_t, const char *, const SW_TM *);

typedef char * (__cdecl *fn_setlocale_t)(int, const char *);
typedef int (__cdecl *fn_ctype_t)(int);
typedef int (__cdecl *fn_mbstowcs_s_t)(size_t *, WCHAR *, size_t, const char *, size_t);
typedef int (__cdecl *fn_wcstombs_s_t)(size_t *, char *, size_t, const WCHAR *, size_t);
typedef size_t (__cdecl *fn_mbrtowc_t)(WCHAR *, const char *, size_t, SW_MBSTATE *);
typedef size_t (__cdecl *fn_wcrtomb_t)(char *, WCHAR, SW_MBSTATE *);

typedef int (__cdecl *fn_wfopen_s_t)(void **, const WCHAR *, const WCHAR *);
typedef int (__cdecl *fn_fclose_t)(void *);
typedef size_t (__cdecl *fn_fread_t)(void *, size_t, size_t, void *);
typedef size_t (__cdecl *fn_fwrite_t)(const void *, size_t, size_t, void *);
typedef int (__cdecl *fn_fseeki64_t)(void *, int64_t, int);
typedef int64_t (__cdecl *fn_ftelli64_t)(void *);
typedef int (__cdecl *fn_fstate_t)(void *);
typedef int (__cdecl *fn_waccess_s_t)(const WCHAR *, int);
typedef int (__cdecl *fn_wstat64_t)(const WCHAR *, SW_STAT64 *);

typedef int (__cdecl *fn_strcpy_s_t)(char *, size_t, const char *);
typedef int (__cdecl *fn_strncpy_s_t)(char *, size_t, const char *, size_t);
typedef int (__cdecl *fn_strcat_s_t)(char *, size_t, const char *);
typedef int (__cdecl *fn_wcscpy_s_t)(WCHAR *, size_t, const WCHAR *);
typedef int (__cdecl *fn_memcpy_s_t)(void *, size_t, const void *, size_t);
typedef int (__cdecl *fn_memmove_s_t)(void *, size_t, const void *, size_t);
typedef int (__cdecl *fn_cmp_s_t)(void *, const void *, const void *);
typedef void (__cdecl *fn_qsort_s_t)(void *, size_t, size_t, fn_cmp_s_t, void *);
typedef void * (__cdecl *fn_bsearch_s_t)(const void *, const void *, size_t, size_t, fn_cmp_s_t, void *);

/* Global resolved pointers used by helpers. */
static fn_errno_t           g_ucrt_errno = NULL;
static fn_ucrt_vsprintf_t   g_ucrt_vsprintf = NULL;
static fn_ucrt_vswprintf_t  g_ucrt_vswprintf = NULL;
static fn_ucrt_vsscanf_t    g_ucrt_vsscanf = NULL;
static fn_ucrt_vswscanf_t   g_ucrt_vswscanf = NULL;
static fn_ms_vsnprintf_t    g_ms_vsnprintf = NULL;
static fn_ms_vsnwprintf_t   g_ms_vsnwprintf = NULL;
static fn_setlocale_t       g_setlocale = NULL;

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

static void __cdecl noop_invalid_param_handler(
    const wchar_t *expr, const wchar_t *func, const wchar_t *file,
    unsigned int line, uintptr_t reserved)
{
    (void)expr; (void)func; (void)file; (void)line; (void)reserved;
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK sweep8_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define SW_TRY_BEGIN() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define SW_TRY_END()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define SW_TRY_DONE()  } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  } while (0)
#endif

static void disable_dangerous_privileges(void)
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
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < sizeof(privs) / sizeof(privs[0]); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = 0;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static void ucrt_set_errno(int e)
{
    if (g_ucrt_errno) {
        int *p = g_ucrt_errno();
        if (p) *p = e;
    }
}

static int ucrt_get_errno(void)
{
    if (g_ucrt_errno) {
        int *p = g_ucrt_errno();
        if (p) return *p;
    }
    return -1;
}

static int buf_mutated(const unsigned char *buf, size_t len, unsigned char fill)
{
    if (!buf || !len) return 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != fill) return 1;
    }
    return 0;
}

static int buf_all_zero(const unsigned char *buf, size_t len)
{
    if (!buf || !len) return 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return 0;
    }
    return 1;
}

/* Portable 64-bit integer formatting (avoids MinGW msvcrt %lld printf drift). */
static void fmt_u64(char *dst, size_t cap, uint64_t v)
{
    char tmp[24];
    size_t n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    } else {
        while (v > 0 && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    size_t o = 0;
    while (n > 0 && o + 1 < cap) dst[o++] = tmp[--n];
    if (cap) dst[o] = '\0';
}

static void fmt_i64(char *dst, size_t cap, int64_t v)
{
    if (v < 0) {
        if (cap > 1) {
            dst[0] = '-';
            fmt_u64(dst + 1, cap - 1, (uint64_t)(-(v + 1)) + 1u);
        } else if (cap) {
            dst[0] = '\0';
        }
    } else {
        fmt_u64(dst, cap, (uint64_t)v);
    }
}

static double u64_to_d(uint64_t u)
{
    double d;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static uint64_t d_to_u64(double d)
{
    uint64_t u;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static uint32_t f_to_u32(float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof(u));
    return u;
}

/* Sanitize narrow string so TSV output never contains tabs, newlines, or raw control bytes. */
static void sanitize_bytes(char *dst, size_t cap, const char *src, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (size_t i = 0; i < n && o + 5 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20u && c <= 0x7Eu && c != '\\') {
            dst[o++] = (char)c;
        } else if (c == '\\') {
            dst[o++] = '\\'; dst[o++] = '\\';
        } else {
            dst[o++] = '\\'; dst[o++] = 'x';
            dst[o++] = hex[c >> 4]; dst[o++] = hex[c & 0xFu];
        }
    }
    if (cap) dst[o] = '\0';
}

static void sanitize_cstr(char *dst, size_t cap, const char *src, size_t max_scan)
{
    size_t len = 0;
    while (len < max_scan && src[len] != '\0') len++;
    sanitize_bytes(dst, cap, src, len);
}

static void sanitize_wstr(char *dst, size_t cap, const WCHAR *src, size_t max_scan)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (size_t i = 0; i < max_scan && src[i] != 0 && o + 7 < cap; i++) {
        uint16_t w = (uint16_t)src[i];
        if (w >= 0x20u && w <= 0x7Eu && w != '\\') {
            dst[o++] = (char)w;
        } else {
            dst[o++] = '\\'; dst[o++] = 'u';
            dst[o++] = hex[(w >> 12) & 0xFu];
            dst[o++] = hex[(w >> 8) & 0xFu];
            dst[o++] = hex[(w >> 4) & 0xFu];
            dst[o++] = hex[w & 0xFu];
        }
    }
    if (cap) dst[o] = '\0';
}

static void emit_row(const char *key, int exc, DWORD exc_code,
                     const char *ret_s, const char *aux_s, int mut)
{
    if (exc) {
        printf("%s\tret=EXC:0x%08lx\taux=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        printf("%s\tret=%s\taux=%s\tmutated=%d\n",
               key, (ret_s && ret_s[0]) ? ret_s : "-",
               (aux_s && aux_s[0]) ? aux_s : "-", mut);
    }
}

/* Thin variadic dispatchers into dynamically loaded ucrtbase / msvcrt functions. */
static int call_ucrt_snprintf(uint64_t opts, char *buf, size_t cnt, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vsprintf(opts, buf, cnt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_ucrt_snwprintf(uint64_t opts, WCHAR *buf, size_t cnt, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vswprintf(opts, buf, cnt, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_ucrt_sscanf(uint64_t opts, const char *src, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vsscanf(opts, src, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_ucrt_swscanf(uint64_t opts, const WCHAR *src, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vswscanf(opts, src, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_ms_snprintf(char *buf, size_t cnt, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ms_vsnprintf(buf, cnt, fmt, ap);
    va_end(ap);
    return r;
}

static int call_ms_snwprintf(WCHAR *buf, size_t cnt, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ms_vsnwprintf(buf, cnt, fmt, ap);
    va_end(ap);
    return r;
}

/* Classify IEEE-754 double deterministically: 0, -0, +inf, -inf, nan, or %.6g via ucrtbase. */
static void classify_double(char *dst, size_t cap, double v)
{
    uint64_t u = d_to_u64(v);
    uint64_t exp = (u >> 52) & 0x7FFu;
    uint64_t frac = u & 0xFFFFFFFFFFFFFULL;
    int neg = (int)(u >> 63);
    if (exp == 0x7FFu) {
        snprintf(dst, cap, frac ? "nan" : (neg ? "-inf" : "+inf"));
    } else if (exp == 0 && frac == 0) {
        snprintf(dst, cap, neg ? "-0" : "0");
    } else if (g_ucrt_vsprintf) {
        call_ucrt_snprintf(OPT_PRINTF_STD_SNPRINTF, dst, cap, "%.6g", v);
    } else {
        snprintf(dst, cap, "%.6g", v);
    }
}

static void classify_float(char *dst, size_t cap, float v)
{
    uint32_t u = f_to_u32(v);
    uint32_t exp = (u >> 23) & 0xFFu;
    uint32_t frac = u & 0x7FFFFFu;
    int neg = (int)(u >> 31);
    if (exp == 0xFFu) {
        snprintf(dst, cap, frac ? "nan" : (neg ? "-inf" : "+inf"));
    } else if (exp == 0 && frac == 0) {
        snprintf(dst, cap, neg ? "-0" : "0");
    } else {
        classify_double(dst, cap, (double)v);
    }
}

/* =========================================================================
 * Section 1: printf / snprintf / vsnprintf / _snwprintf (ucrtbase + msvcrt)
 * ========================================================================= */
static void emit_fmt_res(const char *key, int exc, DWORD exc_code, int r,
                         const char *buf, size_t bufsz, int check_mut)
{
    char rs[32], aux[256];
    snprintf(rs, sizeof(rs), "%d", r);
    if (buf && bufsz > 0) sanitize_cstr(aux, sizeof(aux), buf, bufsz);
    else snprintf(aux, sizeof(aux), "-");
    int mut = (check_mut && buf) ? buf_mutated((const unsigned char *)buf, bufsz, FILL_BYTE) : 0;
    emit_row(key, exc, exc_code, rs, aux, mut);
}

static void probe_printf_section(void)
{
    char buf[128], aux[256], rs[32], key[96];
    WCHAR wbuf[128];

    if (g_ucrt_vsprintf) {
        /* 1a. Integer / pointer / char / flag formats */
        #define RUN_FMT1(k, opts, fmt, a1) do { \
            memset(buf, FILL_BYTE, sizeof(buf)); \
            int r = -999; \
            SW_TRY_BEGIN(); \
                r = call_ucrt_snprintf((opts), buf, sizeof(buf), (fmt), (a1)); \
            SW_TRY_END(); \
            emit_fmt_res((k), _exc, _exc_code, r, buf, sizeof(buf), 1); \
            SW_TRY_DONE(); \
        } while (0)

        RUN_FMT1("ucrt.fmt.d.zero",      OPT_PRINTF_STD_SNPRINTF, "%d", 0);
        RUN_FMT1("ucrt.fmt.d.neg",       OPT_PRINTF_STD_SNPRINTF, "%d", -42);
        RUN_FMT1("ucrt.fmt.d.max",       OPT_PRINTF_STD_SNPRINTF, "%d", (int)2147483647);
        RUN_FMT1("ucrt.fmt.d.min",       OPT_PRINTF_STD_SNPRINTF, "%d", (int)(-2147483647 - 1));
        RUN_FMT1("ucrt.fmt.i.neg",       OPT_PRINTF_STD_SNPRINTF, "%i", -123);
        RUN_FMT1("ucrt.fmt.u.max",       OPT_PRINTF_STD_SNPRINTF, "%u", 4294967295u);
        RUN_FMT1("ucrt.fmt.x.deadbeef",  OPT_PRINTF_STD_SNPRINTF, "%x", 0xdeadbeefu);
        RUN_FMT1("ucrt.fmt.X.cafebabe",  OPT_PRINTF_STD_SNPRINTF, "%X", 0xcafebabeu);
        RUN_FMT1("ucrt.fmt.alt_x.zero",  OPT_PRINTF_STD_SNPRINTF, "%#x", 0u);
        RUN_FMT1("ucrt.fmt.alt_x.val",   OPT_PRINTF_STD_SNPRINTF, "%#x", 0x1au);
        RUN_FMT1("ucrt.fmt.alt_X.val",   OPT_PRINTF_STD_SNPRINTF, "%#X", 0x1au);
        RUN_FMT1("ucrt.fmt.o.val",       OPT_PRINTF_STD_SNPRINTF, "%o", 0755u);
        RUN_FMT1("ucrt.fmt.alt_o.zero",  OPT_PRINTF_STD_SNPRINTF, "%#o", 0u);
        RUN_FMT1("ucrt.fmt.alt_o.val",   OPT_PRINTF_STD_SNPRINTF, "%#o", 0755u);
        RUN_FMT1("ucrt.fmt.lld.min",     OPT_PRINTF_STD_SNPRINTF, "%lld", (long long)(-9223372036854775807LL - 1LL));
        RUN_FMT1("ucrt.fmt.llu.max",     OPT_PRINTF_STD_SNPRINTF, "%llu", 18446744073709551615ULL);
        RUN_FMT1("ucrt.fmt.zu.val",      OPT_PRINTF_STD_SNPRINTF, "%zu", (size_t)12345u);
        RUN_FMT1("ucrt.fmt.td.neg",      OPT_PRINTF_STD_SNPRINTF, "%td", (ptrdiff_t)-6789);
        RUN_FMT1("ucrt.fmt.p.null",      OPT_PRINTF_STD_SNPRINTF, "%p", (void *)NULL);
        RUN_FMT1("ucrt.fmt.p.1234",      OPT_PRINTF_STD_SNPRINTF, "%p", (void *)(uintptr_t)0x1234u);
        RUN_FMT1("ucrt.fmt.flag.plus",   OPT_PRINTF_STD_SNPRINTF, "%+d", 42);
        RUN_FMT1("ucrt.fmt.flag.space",  OPT_PRINTF_STD_SNPRINTF, "% d", 42);
        RUN_FMT1("ucrt.fmt.flag.zero",   OPT_PRINTF_STD_SNPRINTF, "%05d", 42);
        RUN_FMT1("ucrt.fmt.flag.zneg",   OPT_PRINTF_STD_SNPRINTF, "%05d", -42);
        RUN_FMT1("ucrt.fmt.flag.left",   OPT_PRINTF_STD_SNPRINTF, "%-6d|", 42);
        RUN_FMT1("ucrt.fmt.prec.d4",     OPT_PRINTF_STD_SNPRINTF, "%.4d", 7);
        RUN_FMT1("ucrt.fmt.prec.d0z",    OPT_PRINTF_STD_SNPRINTF, "%.0d", 0);
        RUN_FMT1("ucrt.fmt.c.A",         OPT_PRINTF_STD_SNPRINTF, "%c", 'A');
        RUN_FMT1("ucrt.fmt.pct",         OPT_PRINTF_STD_SNPRINTF, "%%=%d", 1);

        /* Dynamic width & precision */
        {
            memset(buf, FILL_BYTE, sizeof(buf));
            int r = -999;
            SW_TRY_BEGIN();
                r = call_ucrt_snprintf(OPT_PRINTF_STD_SNPRINTF, buf, sizeof(buf), "%*.*d", 8, 4, 42);
            SW_TRY_END();
            emit_fmt_res("ucrt.fmt.star.wp", _exc, _exc_code, r, buf, sizeof(buf), 1);
            SW_TRY_DONE();
        }

        /* 1b. String / wide-string formats (%s, %ls, %S) */
        RUN_FMT1("ucrt.fmt.s.basic",     OPT_PRINTF_STD_SNPRINTF, "%s", "hello");
        RUN_FMT1("ucrt.fmt.s.wleft",     OPT_PRINTF_STD_SNPRINTF, "%-8s|", "hi");
        RUN_FMT1("ucrt.fmt.s.wright",    OPT_PRINTF_STD_SNPRINTF, "%8s", "hi");
        RUN_FMT1("ucrt.fmt.s.prec",      OPT_PRINTF_STD_SNPRINTF, "%.3s", "hello");
        RUN_FMT1("ucrt.fmt.s.wprec",     OPT_PRINTF_STD_SNPRINTF, "%6.3s", "hello");
        RUN_FMT1("ucrt.fmt.s.null",      OPT_PRINTF_STD_SNPRINTF, "%s", (const char *)NULL);
        RUN_FMT1("ucrt.fmt.ls.basic",    OPT_PRINTF_STD_SNPRINTF, "%ls", L"wide");
        RUN_FMT1("ucrt.fmt.ls.prec",     OPT_PRINTF_STD_SNPRINTF, "%.2ls", L"wide");
        RUN_FMT1("ucrt.fmt.S.std",       OPT_PRINTF_STD_SNPRINTF, "%S", L"WIDE");
        RUN_FMT1("ucrt.fmt.S.legacy",    OPT_PRINTF_STD_SNPRINTF | OPT_PRINTF_LEGACY_WIDE, "%S", L"WIDE");

        /* 1c. Float formats (%f %e %E %g %G %a %A) across special & normal values */
        {
            static const struct { const char *name; uint64_t bits; } fvals[] = {
                { "p0",   0x0000000000000000ULL },
                { "m0",   0x8000000000000000ULL },
                { "1p5",  0x3FF8000000000000ULL },
                { "1e20", 0x4415AF1D78B58C40ULL },
                { "nan",  0x7FF8000000000000ULL },
                { "pinf", 0x7FF0000000000000ULL },
                { "minf", 0xFFF0000000000000ULL }
            };
            static const struct { const char *name; const char *fmt; } fspecs[] = {
                { "f", "%f" }, { "e", "%e" }, { "E", "%E" },
                { "g", "%g" }, { "G", "%G" }, { "a", "%a" }, { "A", "%A" }
            };
            for (size_t i = 0; i < sizeof(fvals) / sizeof(fvals[0]); i++) {
                double dv = u64_to_d(fvals[i].bits);
                for (size_t j = 0; j < sizeof(fspecs) / sizeof(fspecs[0]); j++) {
                    memset(buf, FILL_BYTE, sizeof(buf));
                    int r = -999;
                    snprintf(key, sizeof(key), "ucrt.fmt.flt.%s.%s", fspecs[j].name, fvals[i].name);
                    SW_TRY_BEGIN();
                        r = call_ucrt_snprintf(OPT_PRINTF_STD_SNPRINTF, buf, sizeof(buf), fspecs[j].fmt, dv);
                    SW_TRY_END();
                    emit_fmt_res(key, _exc, _exc_code, r, buf, sizeof(buf), 1);
                    SW_TRY_DONE();
                }
            }
        }

        /* Rounding ties-to-even (STANDARD_ROUNDING) vs default UCRT rounding + flags */
        {
            static const struct { const char *name; double v; } rvals[] = {
                { "0p5",  0.5 }, { "1p5",  1.5 }, { "2p5",  2.5 },
                { "m0p5", -0.5 }, { "m1p5", -1.5 }, { "m2p5", -2.5 }
            };
            for (size_t i = 0; i < sizeof(rvals) / sizeof(rvals[0]); i++) {
                snprintf(key, sizeof(key), "ucrt.fmt.rnd.def.%s", rvals[i].name);
                RUN_FMT1(key, OPT_PRINTF_STD_SNPRINTF, "%.0f", rvals[i].v);
                snprintf(key, sizeof(key), "ucrt.fmt.rnd.even.%s", rvals[i].name);
                RUN_FMT1(key, OPT_PRINTF_STD_SNPRINTF | OPT_PRINTF_STD_ROUND, "%.0f", rvals[i].v);
            }
            RUN_FMT1("ucrt.fmt.flt.alt_g",   OPT_PRINTF_STD_SNPRINTF, "%#g", 1.0);
            RUN_FMT1("ucrt.fmt.flt.exp3",    OPT_PRINTF_STD_SNPRINTF | OPT_PRINTF_LEGACY_EXP3, "%e", 1.5);
            RUN_FMT1("ucrt.fmt.flt.zpad",    OPT_PRINTF_STD_SNPRINTF, "%08.2f", -3.5);
        }

        /* 1d. Buffer truncation: C99 snprintf vs legacy _snprintf & NULL/0 size query */
        {
            static const struct { const char *name; uint64_t opts; int use_null; size_t cnt; } tcases[] = {
                { "c99.null0",    OPT_PRINTF_STD_SNPRINTF, 1, 0 },
                { "c99.buf0",     OPT_PRINTF_STD_SNPRINTF, 0, 0 },
                { "c99.buf3",     OPT_PRINTF_STD_SNPRINTF, 0, 3 },
                { "c99.buf5",     OPT_PRINTF_STD_SNPRINTF, 0, 5 },
                { "c99.buf6",     OPT_PRINTF_STD_SNPRINTF, 0, 6 },
                { "leg.null0",    OPT_PRINTF_LEGACY_NULL,  1, 0 },
                { "leg.buf0",     OPT_PRINTF_LEGACY_NULL,  0, 0 },
                { "leg.buf3",     OPT_PRINTF_LEGACY_NULL,  0, 3 },
                { "leg.buf5",     OPT_PRINTF_LEGACY_NULL,  0, 5 },
                { "leg.buf6",     OPT_PRINTF_LEGACY_NULL,  0, 6 }
            };
            for (size_t i = 0; i < sizeof(tcases) / sizeof(tcases[0]); i++) {
                memset(buf, FILL_BYTE, 16);
                int r = -999;
                snprintf(key, sizeof(key), "ucrt.trunc.%s", tcases[i].name);
                SW_TRY_BEGIN();
                    r = call_ucrt_snprintf(tcases[i].opts,
                                           tcases[i].use_null ? NULL : buf,
                                           tcases[i].cnt, "%s", "hello");
                SW_TRY_END();
                snprintf(rs, sizeof(rs), "%d", r);
                if (tcases[i].use_null) {
                    snprintf(aux, sizeof(aux), "-");
                } else {
                    char s[64];
                    sanitize_bytes(s, sizeof(s), buf, 6);
                    snprintf(aux, sizeof(aux), "b6=%s", s);
                }
                int mut = tcases[i].use_null ? 0 : buf_mutated((const unsigned char *)buf, 16, FILL_BYTE);
                emit_row(key, _exc, _exc_code, rs, aux, mut);
                SW_TRY_DONE();
            }
        }
        #undef RUN_FMT1
    }

    /* 1e. Wide __stdio_common_vswprintf (C99 vs legacy wide specifiers + truncation) */
    if (g_ucrt_vswprintf) {
        static const struct { const char *name; uint64_t opts; int use_null; size_t cnt; int mode; } wcases[] = {
            { "c99.ls",     OPT_PRINTF_STD_SNPRINTF,                        0, 32, 0 },
            { "c99.s_nar",  OPT_PRINTF_STD_SNPRINTF,                        0, 32, 1 },
            { "leg.s_wide", OPT_PRINTF_STD_SNPRINTF | OPT_PRINTF_LEGACY_WIDE, 0, 32, 2 },
            { "leg.S_nar",  OPT_PRINTF_STD_SNPRINTF | OPT_PRINTF_LEGACY_WIDE, 0, 32, 3 },
            { "c99.null0",  OPT_PRINTF_STD_SNPRINTF,                        1,  0, 0 },
            { "c99.buf3",   OPT_PRINTF_STD_SNPRINTF,                        0,  3, 0 },
            { "leg.buf3",   OPT_PRINTF_LEGACY_NULL,                         0,  3, 0 },
            { "leg.buf5",   OPT_PRINTF_LEGACY_NULL,                         0,  5, 0 }
        };
        for (size_t i = 0; i < sizeof(wcases) / sizeof(wcases[0]); i++) {
            memset(wbuf, FILL_BYTE, 16 * sizeof(WCHAR));
            int r = -999;
            snprintf(key, sizeof(key), "ucrt.wfmt.%s", wcases[i].name);
            SW_TRY_BEGIN();
                WCHAR *dst = wcases[i].use_null ? NULL : wbuf;
                if (wcases[i].mode == 0)
                    r = call_ucrt_snwprintf(wcases[i].opts, dst, wcases[i].cnt, L"%ls", L"hello");
                else if (wcases[i].mode == 1)
                    r = call_ucrt_snwprintf(wcases[i].opts, dst, wcases[i].cnt, L"%s", "hello");
                else if (wcases[i].mode == 2)
                    r = call_ucrt_snwprintf(wcases[i].opts, dst, wcases[i].cnt, L"%s", L"hello");
                else
                    r = call_ucrt_snwprintf(wcases[i].opts, dst, wcases[i].cnt, L"%S", "hello");
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            if (wcases[i].use_null) {
                snprintf(aux, sizeof(aux), "-");
            } else {
                sanitize_wstr(aux, sizeof(aux), wbuf, 8);
            }
            int mut = wcases[i].use_null ? 0 : buf_mutated((const unsigned char *)wbuf, 16 * sizeof(WCHAR), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 1f. msvcrt.dll distinct behavior (_vsnprintf / _vsnwprintf truncation & 3-digit exp) */
    if (g_ms_vsnprintf) {
        static const struct { const char *name; int use_null; size_t cnt; } mcases[] = {
            { "null0", 1, 0 }, { "buf0", 0, 0 }, { "buf3", 0, 3 }, { "buf5", 0, 5 }, { "buf6", 0, 6 }
        };
        for (size_t i = 0; i < sizeof(mcases) / sizeof(mcases[0]); i++) {
            memset(buf, FILL_BYTE, 16);
            int r = -999;
            snprintf(key, sizeof(key), "msvcrt.vsnprintf.%s", mcases[i].name);
            SW_TRY_BEGIN();
                r = call_ms_snprintf(mcases[i].use_null ? NULL : buf, mcases[i].cnt, "%s", "hello");
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            if (mcases[i].use_null) snprintf(aux, sizeof(aux), "-");
            else {
                char s[64];
                sanitize_bytes(s, sizeof(s), buf, 6);
                snprintf(aux, sizeof(aux), "b6=%s", s);
            }
            int mut = mcases[i].use_null ? 0 : buf_mutated((const unsigned char *)buf, 16, FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
        /* msvcrt %e uses 3-digit exponent by default */
        memset(buf, FILL_BYTE, sizeof(buf));
        int r = -999;
        SW_TRY_BEGIN();
            r = call_ms_snprintf(buf, sizeof(buf), "%e", 1.5);
        SW_TRY_END();
        emit_fmt_res("msvcrt.vsnprintf.e_1p5", _exc, _exc_code, r, buf, sizeof(buf), 1);
        SW_TRY_DONE();
    }
    if (g_ms_vsnwprintf) {
        static const struct { const char *name; int use_null; size_t cnt; } mwcases[] = {
            { "null0", 1, 0 }, { "buf3", 0, 3 }, { "buf5", 0, 5 }, { "buf6", 0, 6 }
        };
        for (size_t i = 0; i < sizeof(mwcases) / sizeof(mwcases[0]); i++) {
            memset(wbuf, FILL_BYTE, 16 * sizeof(WCHAR));
            int r = -999;
            snprintf(key, sizeof(key), "msvcrt.vsnwprintf.%s", mwcases[i].name);
            SW_TRY_BEGIN();
                r = call_ms_snwprintf(mwcases[i].use_null ? NULL : wbuf, mwcases[i].cnt, L"%s", L"hello");
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            if (mwcases[i].use_null) snprintf(aux, sizeof(aux), "-");
            else sanitize_wstr(aux, sizeof(aux), wbuf, 8);
            int mut = mwcases[i].use_null ? 0 : buf_mutated((const unsigned char *)wbuf, 16 * sizeof(WCHAR), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 2: sscanf / swscanf parsing (ucrtbase + msvcrt)
 * ========================================================================= */
static void probe_scanf_section(void)
{
    char rs[32], aux[192], key[96];

    if (g_ucrt_vsscanf) {
        /* 2a. Integer specifiers (%d, %i, %u, %x) */
        static const struct { const char *name; const char *src; const char *fmt; int is_u; } icases[] = {
            { "d.pos",      "42",          "%d", 0 },
            { "d.neg",      "  -123",      "%d", 0 },
            { "d.plus",     "+99",         "%d", 0 },
            { "d.nomatch",  "abc",         "%d", 0 },
            { "d.empty",    "",            "%d", 0 },
            { "d.spaces",   "   \t\n",     "%d", 0 },
            { "i.hex",      "0x10",        "%i", 0 },
            { "i.HEX",      "0X1F",        "%i", 0 },
            { "i.oct",      "010",         "%i", 0 },
            { "i.neg",      "-42",         "%i", 0 },
            { "i.neghex",   "-0x10",       "%i", 0 },
            { "i.zero",     "0",           "%i", 0 },
            { "u.max",      "4294967295",  "%u", 1 },
            { "u.neg1",     "-1",          "%u", 1 },
            { "x.dead",     "deadbeef",    "%x", 1 },
            { "x.0x1a",     "0x1a",        "%x", 1 }
        };
        for (size_t i = 0; i < sizeof(icases) / sizeof(icases[0]); i++) {
            unsigned int val = 0x5A5A5A5Au;
            int r = -999;
            snprintf(key, sizeof(key), "ucrt.sscanf.%s", icases[i].name);
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, icases[i].src, icases[i].fmt, &val);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            if (icases[i].is_u) snprintf(aux, sizeof(aux), "v=%u", val);
            else snprintf(aux, sizeof(aux), "v=%d", (int)val);
            emit_row(key, _exc, _exc_code, rs, aux, val != 0x5A5A5A5Au);
            SW_TRY_DONE();
        }

        /* 2b. Float specifiers (%f, %lf) */
        static const struct { const char *name; const char *src; const char *fmt; int is_dbl; } fcases[] = {
            { "f.sci",      "1.5e-2",    "%f",  0 },
            { "lf.sci",     "1.5e-2",    "%lf", 1 },
            { "lf.neg",     "-3.25",     "%lf", 1 },
            { "lf.inf",     "inf",       "%lf", 1 },
            { "lf.minf",    "-infinity", "%lf", 1 },
            { "lf.nan",     "nan",       "%lf", 1 },
            { "lf.hexflt",  "0x1.8p1",   "%lf", 1 },
            { "lf.nomatch", "abc",       "%lf", 1 }
        };
        for (size_t i = 0; i < sizeof(fcases) / sizeof(fcases[0]); i++) {
            double dv = -99.0;
            float fv = -99.0f;
            int r = -999;
            snprintf(key, sizeof(key), "ucrt.sscanf.%s", fcases[i].name);
            SW_TRY_BEGIN();
                if (fcases[i].is_dbl) r = call_ucrt_sscanf(OPT_SCANF_STD, fcases[i].src, fcases[i].fmt, &dv);
                else r = call_ucrt_sscanf(OPT_SCANF_STD, fcases[i].src, fcases[i].fmt, &fv);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            if (fcases[i].is_dbl) classify_double(aux, sizeof(aux), dv);
            else classify_float(aux, sizeof(aux), fv);
            int mut = fcases[i].is_dbl ? (d_to_u64(dv) != d_to_u64(-99.0)) : (f_to_u32(fv) != f_to_u32(-99.0f));
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }

        /* 2c. String / scanset / width / %n / partial match */
        static const struct { const char *name; const char *src; const char *fmt; } scases[] = {
            { "s.basic",    "  hello world", "%31s" },
            { "s.width3",   "abcdef",        "%3s" },
            { "s.empty",    "",              "%31s" },
            { "set.az",     "abc123",        "%31[a-z]" },
            { "set.az_no",  "123abc",        "%31[a-z]" },
            { "set.ncomma", "foo,bar",       "%31[^,]" },
            { "set.nc_no",  ",bar",          "%31[^,]" }
        };
        for (size_t i = 0; i < sizeof(scases) / sizeof(scases[0]); i++) {
            char out[32];
            memset(out, FILL_BYTE, sizeof(out));
            int r = -999;
            snprintf(key, sizeof(key), "ucrt.sscanf.%s", scases[i].name);
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, scases[i].src, scases[i].fmt, out);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            int mut = buf_mutated((const unsigned char *)out, sizeof(out), FILL_BYTE);
            if (mut) sanitize_cstr(aux, sizeof(aux), out, sizeof(out));
            else snprintf(aux, sizeof(aux), "UNCHANGED");
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }

        /* %n, width-split, partial match, suppressed assignment, %n on empty */
        {
            int a = -1, b = -1, c = -1, n = -1, r = -999;
            char s[32];
            memset(s, 0, sizeof(s));
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, "123 abc", "%d %31s%n", &a, s, &n);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            snprintf(aux, sizeof(aux), "a=%d,s=%s,n=%d", a, s, n);
            emit_row("ucrt.sscanf.pct_n", _exc, _exc_code, rs, aux, 1);
            SW_TRY_DONE();

            n = -1; r = -999;
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, "", "%n", &n);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            snprintf(aux, sizeof(aux), "n=%d", n);
            emit_row("ucrt.sscanf.pct_n_empty", _exc, _exc_code, rs, aux, n != -1);
            SW_TRY_DONE();

            a = -1; b = -1; r = -999;
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, "12345", "%2d%2d", &a, &b);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            snprintf(aux, sizeof(aux), "a=%d,b=%d", a, b);
            emit_row("ucrt.sscanf.width_split", _exc, _exc_code, rs, aux, 1);
            SW_TRY_DONE();

            a = -1; b = -1; c = -1; r = -999;
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, "10 20 xyz", "%d %d %d", &a, &b, &c);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            snprintf(aux, sizeof(aux), "a=%d,b=%d,c=%d", a, b, c);
            emit_row("ucrt.sscanf.partial", _exc, _exc_code, rs, aux, 1);
            SW_TRY_DONE();

            b = -1; r = -999;
            SW_TRY_BEGIN();
                r = call_ucrt_sscanf(OPT_SCANF_STD, "10 20", "%*d %d", &b);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r);
            snprintf(aux, sizeof(aux), "b=%d", b);
            emit_row("ucrt.sscanf.suppress", _exc, _exc_code, rs, aux, b != -1);
            SW_TRY_DONE();
        }
    }

    /* 2d. Wide swscanf (__stdio_common_vswscanf) */
    if (g_ucrt_vswscanf) {
        int a = -1, b = -1, n = -1, r = -999;
        unsigned int u = 0;
        double d = -99.0;
        WCHAR ws[32];
        char ns[32];
        memset(ws, 0, sizeof(ws));
        memset(ns, 0, sizeof(ns));

        SW_TRY_BEGIN();
            r = call_ucrt_swscanf(OPT_SCANF_STD, L"-42 0x10 ff 1.5e-2", L"%d %i %x %lf%n", &a, &b, &u, &d, &n);
        SW_TRY_END();
        {
            char ds[32];
            classify_double(ds, sizeof(ds), d);
            snprintf(rs, sizeof(rs), "%d", r);
            snprintf(aux, sizeof(aux), "a=%d,b=%d,u=%u,d=%s,n=%d", a, b, u, ds, n);
            emit_row("ucrt.swscanf.multi", _exc, _exc_code, rs, aux, 1);
        }
        SW_TRY_DONE();

        r = -999;
        SW_TRY_BEGIN();
            r = call_ucrt_swscanf(OPT_SCANF_STD, L"abcdef", L"%3ls", ws);
        SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", r);
        sanitize_wstr(aux, sizeof(aux), ws, 16);
        emit_row("ucrt.swscanf.ls_w3", _exc, _exc_code, rs, aux, ws[0] != 0);
        SW_TRY_DONE();

        memset(ws, 0, sizeof(ws));
        r = -999;
        SW_TRY_BEGIN();
            r = call_ucrt_swscanf(OPT_SCANF_LEGACY_WIDE, L"foo,bar", L"%31[^,]", ws);
        SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", r);
        sanitize_wstr(aux, sizeof(aux), ws, 16);
        emit_row("ucrt.swscanf.ncomma", _exc, _exc_code, rs, aux, ws[0] != 0);
        SW_TRY_DONE();

        r = -999;
        SW_TRY_BEGIN();
            r = call_ucrt_swscanf(OPT_SCANF_STD, L"hello", L"%3s", ns);
        SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", r);
        sanitize_cstr(aux, sizeof(aux), ns, 16);
        emit_row("ucrt.swscanf.std_narrow_s", _exc, _exc_code, rs, aux, ns[0] != 0);
        SW_TRY_DONE();

        a = -1; r = -999;
        SW_TRY_BEGIN();
            r = call_ucrt_swscanf(OPT_SCANF_STD, L"", L"%d", &a);
        SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", r);
        snprintf(aux, sizeof(aux), "a=%d", a);
        emit_row("ucrt.swscanf.empty", _exc, _exc_code, rs, aux, a != -1);
        SW_TRY_DONE();
    }

    /* 2e. msvcrt.dll sscanf / swscanf spot checks (hexfloat / inf / EOF parity) */
    {
        fn_ms_sscanf_t p_ms_sscanf = (fn_ms_sscanf_t)gpa("msvcrt.dll", "sscanf");
        if (p_ms_sscanf) {
            int iv = -1, r = -999;
            double dv = -99.0;
            SW_TRY_BEGIN(); r = p_ms_sscanf("0x10", "%i", &iv); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r); snprintf(aux, sizeof(aux), "v=%d", iv);
            emit_row("msvcrt.sscanf.i_hex", _exc, _exc_code, rs, aux, iv != -1);
            SW_TRY_DONE();

            r = -999; dv = -99.0;
            SW_TRY_BEGIN(); r = p_ms_sscanf("0x1.8p1", "%lf", &dv); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r); classify_double(aux, sizeof(aux), dv);
            emit_row("msvcrt.sscanf.lf_hexflt", _exc, _exc_code, rs, aux, d_to_u64(dv) != d_to_u64(-99.0));
            SW_TRY_DONE();

            r = -999; iv = -1;
            SW_TRY_BEGIN(); r = p_ms_sscanf("", "%d", &iv); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", r); snprintf(aux, sizeof(aux), "v=%d", iv);
            emit_row("msvcrt.sscanf.empty", _exc, _exc_code, rs, aux, iv != -1);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 3: String-to-number conversions (ucrtbase)
 * ========================================================================= */
static void probe_strtonum_section(void)
{
    fn_strtol_t   p_strtol   = (fn_strtol_t)gpa("ucrtbase.dll", "strtol");
    fn_strtoul_t  p_strtoul  = (fn_strtoul_t)gpa("ucrtbase.dll", "strtoul");
    fn_strtoll_t  p_strtoll  = (fn_strtoll_t)gpa("ucrtbase.dll", "strtoll");
    fn_strtoull_t p_strtoull = (fn_strtoull_t)gpa("ucrtbase.dll", "strtoull");
    fn_wcstol_t   p_wcstol   = (fn_wcstol_t)gpa("ucrtbase.dll", "wcstol");
    fn_wcstoll_t  p_wcstoll  = (fn_wcstoll_t)gpa("ucrtbase.dll", "wcstoll");
    fn_strtod_t   p_strtod   = (fn_strtod_t)gpa("ucrtbase.dll", "strtod");
    fn_strtof_t   p_strtof   = (fn_strtof_t)gpa("ucrtbase.dll", "strtof");
    fn_wcstod_t   p_wcstod   = (fn_wcstod_t)gpa("ucrtbase.dll", "wcstod");

    char rs[48], aux[128], key[96];

    if (p_strtol) {
        static const struct { const char *name; const char *s; int base; } cases[] = {
            { "b0.dec",     "42",                   0 },
            { "b0.oct",     "010",                  0 },
            { "b0.hex",     "0x1f",                 0 },
            { "b0.HEX",     "0X1F",                 0 },
            { "b0.neghex",  "-0x10",                0 },
            { "b0.0x_only", "0x",                   0 },
            { "b0.0xz",     "0xz",                  0 },
            { "b2.ok",      "10110",                2 },
            { "b2.stop",    "102",                  2 },
            { "b8.ok",      "0755",                 8 },
            { "b8.stop",    "78",                   8 },
            { "b10.ws",     "  \t\n+123abc",       10 },
            { "b10.neg",    "  -456",              10 },
            { "b16.0x",     "0x",                  16 },
            { "b16.ok",     "1a2b",                16 },
            { "b36.zz",     "ZZ",                  36 },
            { "inv.b1",     "10",                   1 },
            { "inv.b37",    "10",                  37 },
            { "inv.bm1",    "10",                  -1 },
            { "max",        "2147483647",          10 },
            { "ovf",        "2147483648",          10 },
            { "min",        "-2147483648",         10 },
            { "unf",        "-2147483649",         10 },
            { "empty",      "",                    10 },
            { "sign_only",  "-",                   10 },
            { "nodig",      "abc",                 10 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char *end = NULL;
            long v = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strtol.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_strtol(cases[i].s, &end, cases[i].base);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%ld", v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - cases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }

    if (p_strtoul) {
        static const struct { const char *name; const char *s; int base; } cases[] = {
            { "max",    "4294967295",  10 },
            { "ovf",    "4294967296",  10 },
            { "neg1",   "-1",          10 },
            { "negovf", "-4294967296", 10 },
            { "b16.0x", "0x",          16 },
            { "inv.b1", "10",           1 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char *end = NULL;
            unsigned long v = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strtoul.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_strtoul(cases[i].s, &end, cases[i].base);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%lu", v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - cases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }

    if (p_strtoll) {
        static const struct { const char *name; const char *s; int base; } cases[] = {
            { "max",    "9223372036854775807",   10 },
            { "ovf",    "9223372036854775808",   10 },
            { "min",    "-9223372036854775808",  10 },
            { "unf",    "-9223372036854775809",  10 },
            { "b0.hex", "0x7fffffffffffffff",     0 },
            { "b36",    "1y2p0ij32e8e7",         36 },
            { "inv.37", "10",                    37 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char *end = NULL;
            int64_t v = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strtoll.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_strtoll(cases[i].s, &end, cases[i].base);
                err = ucrt_get_errno();
            SW_TRY_END();
            fmt_i64(rs, sizeof(rs), v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - cases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }

    if (p_strtoull) {
        static const struct { const char *name; const char *s; int base; } cases[] = {
            { "max",    "18446744073709551615", 10 },
            { "ovf",    "18446744073709551616", 10 },
            { "neg1",   "-1",                   10 },
            { "b16.0x", "0x",                   16 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char *end = NULL;
            uint64_t v = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strtoull.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_strtoull(cases[i].s, &end, cases[i].base);
                err = ucrt_get_errno();
            SW_TRY_END();
            fmt_u64(rs, sizeof(rs), v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - cases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }

    if (p_wcstol) {
        static const struct { const char *name; const WCHAR *s; int base; } cases[] = {
            { "b0.neghex", L"  -0x2a",       0 },
            { "b0.0x",     L"0x",            0 },
            { "ovf",       L"999999999999", 10 },
            { "inv.b37",   L"10",           37 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            WCHAR *end = NULL;
            long v = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.wcstol.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_wcstol(cases[i].s, &end, cases[i].base);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%ld", v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - cases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }

    if (p_wcstoll) {
        static const struct { const char *name; const WCHAR *s; int base; } cases[] = {
            { "unf",    L"-9223372036854775809", 10 },
            { "b0.hex", L"0x7fffffffffffffff",    0 },
            { "b2",     L"10101",                 2 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            WCHAR *end = NULL;
            int64_t v = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.wcstoll.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_wcstoll(cases[i].s, &end, cases[i].base);
                err = ucrt_get_errno();
            SW_TRY_END();
            fmt_i64(rs, sizeof(rs), v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - cases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }

    /* strtod & strtof */
    {
        static const struct { const char *name; const char *s; } fcases[] = {
            { "zero",    "0" },
            { "mzero",   "-0" },
            { "inf",     "inf" },
            { "minfty",  "-infinity" },
            { "nan",     "nan" },
            { "nan_tag", "nan(123)" },
            { "hexflt",  "0x1.fp3" },
            { "ovf",     "1e400" },
            { "movf",    "-1e400" },
            { "unf",     "1e-400" },
            { "munf",    "-1e-400" },
            { "f_ovf",   "1e40" },
            { "abc",     "abc" },
            { "123abc",  "123abc" },
            { "empty",   "" },
            { "0x_only", "0x" }
        };
        if (p_strtod) {
            for (size_t i = 0; i < sizeof(fcases) / sizeof(fcases[0]); i++) {
                char *end = NULL;
                double v = 0.0;
                int err = 0;
                ucrt_set_errno(0);
                snprintf(key, sizeof(key), "ucrt.strtod.%s", fcases[i].name);
                SW_TRY_BEGIN();
                    v = p_strtod(fcases[i].s, &end);
                    err = ucrt_get_errno();
                SW_TRY_END();
                classify_double(rs, sizeof(rs), v);
                snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - fcases[i].s) : -1, err);
                emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
                SW_TRY_DONE();
            }
        }
        if (p_strtof) {
            for (size_t i = 0; i < sizeof(fcases) / sizeof(fcases[0]); i++) {
                char *end = NULL;
                float v = 0.0f;
                int err = 0;
                ucrt_set_errno(0);
                snprintf(key, sizeof(key), "ucrt.strtof.%s", fcases[i].name);
                SW_TRY_BEGIN();
                    v = p_strtof(fcases[i].s, &end);
                    err = ucrt_get_errno();
                SW_TRY_END();
                classify_float(rs, sizeof(rs), v);
                snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - fcases[i].s) : -1, err);
                emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
                SW_TRY_DONE();
            }
        }
    }

    if (p_wcstod) {
        static const struct { const char *name; const WCHAR *s; } wcases[] = {
            { "mzero",  L"-0" },
            { "minfty", L"-infinity" },
            { "nan",    L"nan" },
            { "hexflt", L"0x1.fp3" },
            { "ovf",    L"1e400" },
            { "unf",    L"1e-400" },
            { "123abc", L"123abc" },
            { "abc",    L"abc" }
        };
        for (size_t i = 0; i < sizeof(wcases) / sizeof(wcases[0]); i++) {
            WCHAR *end = NULL;
            double v = 0.0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.wcstod.%s", wcases[i].name);
            SW_TRY_BEGIN();
                v = p_wcstod(wcases[i].s, &end);
                err = ucrt_get_errno();
            SW_TRY_END();
            classify_double(rs, sizeof(rs), v);
            snprintf(aux, sizeof(aux), "end=%d,errno=%d", end ? (int)(end - wcases[i].s) : -1, err);
            emit_row(key, _exc, _exc_code, rs, aux, end != NULL);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 4: Math edge cases & errno (ucrtbase)
 * ========================================================================= */
static void probe_math_section(void)
{
    fn_math1_t p_sqrt      = (fn_math1_t)gpa("ucrtbase.dll", "sqrt");
    fn_math1_t p_log       = (fn_math1_t)gpa("ucrtbase.dll", "log");
    fn_math1_t p_log10     = (fn_math1_t)gpa("ucrtbase.dll", "log10");
    fn_math2_t p_pow       = (fn_math2_t)gpa("ucrtbase.dll", "pow");
    fn_math2_t p_fmod      = (fn_math2_t)gpa("ucrtbase.dll", "fmod");
    fn_math2_t p_atan2     = (fn_math2_t)gpa("ucrtbase.dll", "atan2");
    fn_math1_t p_acos      = (fn_math1_t)gpa("ucrtbase.dll", "acos");
    fn_math1_t p_asin      = (fn_math1_t)gpa("ucrtbase.dll", "asin");
    fn_math1_t p_ceil      = (fn_math1_t)gpa("ucrtbase.dll", "ceil");
    fn_math1_t p_floor     = (fn_math1_t)gpa("ucrtbase.dll", "floor");
    fn_math1_t p_trunc     = (fn_math1_t)gpa("ucrtbase.dll", "trunc");
    fn_math1_t p_round     = (fn_math1_t)gpa("ucrtbase.dll", "round");
    fn_math1_t p_nearbyint = (fn_math1_t)gpa("ucrtbase.dll", "nearbyint");
    fn_frexp_t p_frexp     = (fn_frexp_t)gpa("ucrtbase.dll", "frexp");
    fn_ldexp_t p_ldexp     = (fn_ldexp_t)gpa("ucrtbase.dll", "ldexp");
    fn_modf_t  p_modf      = (fn_modf_t)gpa("ucrtbase.dll", "modf");

    char rs[48], aux[128], key[96];

    const double p0   = u64_to_d(0x0000000000000000ULL);
    const double m0   = u64_to_d(0x8000000000000000ULL);
    const double pinf = u64_to_d(0x7FF0000000000000ULL);
    const double qnan = u64_to_d(0x7FF8000000000000ULL);

    #define RUN_M1(fn, k, x) do { \
        if (fn) { \
            double v = 0.0; int err = 0; \
            ucrt_set_errno(0); \
            SW_TRY_BEGIN(); v = (fn)(x); err = ucrt_get_errno(); SW_TRY_END(); \
            classify_double(rs, sizeof(rs), v); \
            snprintf(aux, sizeof(aux), "errno=%d", err); \
            emit_row((k), _exc, _exc_code, rs, aux, 0); \
            SW_TRY_DONE(); \
        } \
    } while (0)

    #define RUN_M2(fn, k, x, y) do { \
        if (fn) { \
            double v = 0.0; int err = 0; \
            ucrt_set_errno(0); \
            SW_TRY_BEGIN(); v = (fn)((x), (y)); err = ucrt_get_errno(); SW_TRY_END(); \
            classify_double(rs, sizeof(rs), v); \
            snprintf(aux, sizeof(aux), "errno=%d", err); \
            emit_row((k), _exc, _exc_code, rs, aux, 0); \
            SW_TRY_DONE(); \
        } \
    } while (0)

    RUN_M1(p_sqrt,  "ucrt.math.sqrt.m1",    -1.0);
    RUN_M1(p_sqrt,  "ucrt.math.sqrt.m0",     m0);
    RUN_M1(p_sqrt,  "ucrt.math.sqrt.p0",     p0);
    RUN_M1(p_sqrt,  "ucrt.math.sqrt.4",      4.0);
    RUN_M1(p_sqrt,  "ucrt.math.sqrt.pinf",   pinf);
    RUN_M1(p_sqrt,  "ucrt.math.sqrt.nan",    qnan);

    RUN_M1(p_log,   "ucrt.math.log.p0",      p0);
    RUN_M1(p_log,   "ucrt.math.log.m0",      m0);
    RUN_M1(p_log,   "ucrt.math.log.m1",     -1.0);
    RUN_M1(p_log,   "ucrt.math.log.1",       1.0);
    RUN_M1(p_log,   "ucrt.math.log.pinf",    pinf);

    RUN_M1(p_log10, "ucrt.math.log10.p0",    p0);
    RUN_M1(p_log10, "ucrt.math.log10.m1",   -1.0);
    RUN_M1(p_log10, "ucrt.math.log10.100", 100.0);

    RUN_M2(p_pow,   "ucrt.math.pow.0_0",     p0,   p0);
    RUN_M2(p_pow,   "ucrt.math.pow.0_m1",    p0,  -1.0);
    RUN_M2(p_pow,   "ucrt.math.pow.m0_m1",   m0,  -1.0);
    RUN_M2(p_pow,   "ucrt.math.pow.0_m2",    p0,  -2.0);
    RUN_M2(p_pow,   "ucrt.math.pow.m2_half",-2.0,  0.5);
    RUN_M2(p_pow,   "ucrt.math.pow.m2_3",   -2.0,  3.0);
    RUN_M2(p_pow,   "ucrt.math.pow.2_1024",  2.0, 1024.0);
    RUN_M2(p_pow,   "ucrt.math.pow.2_m1075", 2.0,-1075.0);
    RUN_M2(p_pow,   "ucrt.math.pow.1_nan",   1.0,  qnan);
    RUN_M2(p_pow,   "ucrt.math.pow.nan_0",   qnan, p0);

    RUN_M2(p_fmod,  "ucrt.math.fmod.5_0",    5.0,  p0);
    RUN_M2(p_fmod,  "ucrt.math.fmod.inf_2",  pinf, 2.0);
    RUN_M2(p_fmod,  "ucrt.math.fmod.5p5_2",  5.5,  2.0);
    RUN_M2(p_fmod,  "ucrt.math.fmod.m5p5_2",-5.5,  2.0);
    RUN_M2(p_fmod,  "ucrt.math.fmod.m0_2",   m0,   2.0);

    RUN_M2(p_atan2, "ucrt.math.atan2.0_0",   p0,   p0);
    RUN_M2(p_atan2, "ucrt.math.atan2.0_m0",  p0,   m0);
    RUN_M2(p_atan2, "ucrt.math.atan2.m0_0",  m0,   p0);
    RUN_M2(p_atan2, "ucrt.math.atan2.m0_m0", m0,   m0);
    RUN_M2(p_atan2, "ucrt.math.atan2.1_0",   1.0,  p0);
    RUN_M2(p_atan2, "ucrt.math.atan2.m1_0", -1.0,  p0);

    RUN_M1(p_acos,  "ucrt.math.acos.2",      2.0);
    RUN_M1(p_acos,  "ucrt.math.acos.m2",    -2.0);
    RUN_M1(p_acos,  "ucrt.math.acos.1",      1.0);
    RUN_M1(p_acos,  "ucrt.math.acos.m1",    -1.0);

    RUN_M1(p_asin,  "ucrt.math.asin.m2",    -2.0);
    RUN_M1(p_asin,  "ucrt.math.asin.2",      2.0);
    RUN_M1(p_asin,  "ucrt.math.asin.p0",     p0);
    RUN_M1(p_asin,  "ucrt.math.asin.m0",     m0);

    /* Rounding family across all required edge values */
    {
        struct { const char *name; fn_math1_t fn; } rfns[5];
        rfns[0].name = "ceil";      rfns[0].fn = p_ceil;
        rfns[1].name = "floor";     rfns[1].fn = p_floor;
        rfns[2].name = "trunc";     rfns[2].fn = p_trunc;
        rfns[3].name = "round";     rfns[3].fn = p_round;
        rfns[4].name = "nearbyint"; rfns[4].fn = p_nearbyint;

        static const struct { const char *name; uint64_t bits; } rvals[] = {
            { "m0p5", 0xBFE0000000000000ULL },
            { "0p5",  0x3FE0000000000000ULL },
            { "m1p5", 0xBFF8000000000000ULL },
            { "1p5",  0x3FF8000000000000ULL },
            { "2p5",  0x4004000000000000ULL },
            { "m0",   0x8000000000000000ULL },
            { "p0",   0x0000000000000000ULL }
        };
        for (size_t f = 0; f < 5; f++) {
            if (!rfns[f].fn) continue;
            for (size_t i = 0; i < sizeof(rvals) / sizeof(rvals[0]); i++) {
                snprintf(key, sizeof(key), "ucrt.math.%s.%s", rfns[f].name, rvals[i].name);
                RUN_M1(rfns[f].fn, key, u64_to_d(rvals[i].bits));
            }
        }
    }

    /* frexp */
    if (p_frexp) {
        static const struct { const char *name; uint64_t bits; } cases[] = {
            { "p0",   0x0000000000000000ULL },
            { "m0",   0x8000000000000000ULL },
            { "8",    0x4020000000000000ULL },
            { "m0p75",0xBFE8000000000000ULL },
            { "pinf", 0x7FF0000000000000ULL },
            { "nan",  0x7FF8000000000000ULL }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int exp = -999, err = 0;
            double v = 0.0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.math.frexp.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_frexp(u64_to_d(cases[i].bits), &exp);
                err = ucrt_get_errno();
            SW_TRY_END();
            classify_double(rs, sizeof(rs), v);
            snprintf(aux, sizeof(aux), "exp=%d,errno=%d", exp, err);
            emit_row(key, _exc, _exc_code, rs, aux, exp != -999);
            SW_TRY_DONE();
        }
    }

    /* ldexp */
    if (p_ldexp) {
        static const struct { const char *name; uint64_t bits; int e; } cases[] = {
            { "half_4",  0x3FE0000000000000ULL,    4 },
            { "ovf",     0x3FF0000000000000ULL, 1024 },
            { "unf",     0x3FF0000000000000ULL,-1075 },
            { "m0_10",   0x8000000000000000ULL,   10 },
            { "inf_m10", 0x7FF0000000000000ULL,  -10 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int err = 0;
            double v = 0.0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.math.ldexp.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_ldexp(u64_to_d(cases[i].bits), cases[i].e);
                err = ucrt_get_errno();
            SW_TRY_END();
            classify_double(rs, sizeof(rs), v);
            snprintf(aux, sizeof(aux), "errno=%d", err);
            emit_row(key, _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();
        }
    }

    /* modf */
    if (p_modf) {
        static const struct { const char *name; uint64_t bits; } cases[] = {
            { "3p25",  0x400A000000000000ULL },
            { "m3p25", 0xC00A000000000000ULL },
            { "p0",    0x0000000000000000ULL },
            { "m0",    0x8000000000000000ULL },
            { "pinf",  0x7FF0000000000000ULL },
            { "minf",  0xFFF0000000000000ULL },
            { "nan",   0x7FF8000000000000ULL }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            double ip = -99.0, v = 0.0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.math.modf.%s", cases[i].name);
            SW_TRY_BEGIN();
                v = p_modf(u64_to_d(cases[i].bits), &ip);
                err = ucrt_get_errno();
            SW_TRY_END();
            char ips[32];
            classify_double(rs, sizeof(rs), v);
            classify_double(ips, sizeof(ips), ip);
            snprintf(aux, sizeof(aux), "int=%s,errno=%d", ips, err);
            emit_row(key, _exc, _exc_code, rs, aux, d_to_u64(ip) != d_to_u64(-99.0));
            SW_TRY_DONE();
        }
    }
    #undef RUN_M1
    #undef RUN_M2
}

/* =========================================================================
 * Section 5: Time & Calendar (UTC _gmtime64_s, _mkgmtime64, strftime "C")
 * ========================================================================= */
static void probe_time_section(void)
{
    fn_gmtime64_s_t p_gmtime64_s = (fn_gmtime64_s_t)gpa("ucrtbase.dll", "_gmtime64_s");
    fn_mkgmtime64_t p_mkgmtime64 = (fn_mkgmtime64_t)gpa("ucrtbase.dll", "_mkgmtime64");
    fn_strftime_t   p_strftime   = (fn_strftime_t)gpa("ucrtbase.dll", "strftime");

    if (g_setlocale) g_setlocale(SW_LC_ALL, "C");

    char rs[48], aux[192], key[96];

    if (p_gmtime64_s) {
        static const struct { const char *name; int64_t t; int null_tm; int null_tp; } cases[] = {
            { "epoch0",    0LL,           0, 0 },
            { "neg1",      -1LL,          0, 0 },
            { "2000_0229", 951782400LL,   0, 0 },
            { "2024_0229", 1709164800LL,  0, 0 },
            { "2038_max",  2147483647LL,  0, 0 },
            { "2038_p1",   2147483648LL,  0, 0 },
            { "y3000_jan", 32503680000LL, 0, 0 },
            { "y3000_max", 32535215999LL, 0, 0 },
            { "y3001_ovf", 32535216000LL, 0, 0 },
            { "null_tm",   0LL,           1, 0 },
            { "null_tp",   0LL,           0, 1 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            SW_TM tm;
            memset(&tm, FILL_BYTE, sizeof(tm));
            int64_t tv = cases[i].t;
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.gmtime64_s.%s", cases[i].name);
            SW_TRY_BEGIN();
                rc = p_gmtime64_s(cases[i].null_tm ? NULL : &tm,
                                  cases[i].null_tp ? NULL : &tv);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (rc == 0) {
                snprintf(aux, sizeof(aux), "%04d-%02d-%02d_%02d:%02d:%02d_w%d_y%d_d%d,errno=%d",
                         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                         tm.tm_hour, tm.tm_min, tm.tm_sec,
                         tm.tm_wday, tm.tm_yday, tm.tm_isdst, err);
            } else {
                snprintf(aux, sizeof(aux), "sec=%d,errno=%d", cases[i].null_tm ? -999 : tm.tm_sec, err);
            }
            int mut = cases[i].null_tm ? 0 : buf_mutated((const unsigned char *)&tm, sizeof(tm), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    if (p_mkgmtime64) {
        static const struct { const char *name; int yr, mon, mday, hr, min, sec; int is_null; } cases[] = {
            { "epoch",     70,  0,  1,  0,  0,  0, 0 },
            { "mon13",    124, 12,  1,  0,  0,  0, 0 },
            { "day0",     124,  2,  0,  0,  0,  0, 0 },
            { "leap2000", 100,  1, 29, 12, 30, 45, 0 },
            { "leap2024", 124,  1, 29,  0,  0,  0, 0 },
            { "nleap23",  123,  1, 29,  0,  0,  0, 0 },
            { "nleap2100",200,  1, 29,  0,  0,  0, 0 },
            { "sec60",     70,  0,  1, 23, 59, 60, 0 },
            { "pre1970",   69, 11, 31, 23, 59, 59, 0 },
            { "y3001",   1101,  0,  1,  0,  0,  0, 0 },
            { "null",       0,  0,  0,  0,  0,  0, 1 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            SW_TM tm;
            memset(&tm, 0, sizeof(tm));
            tm.tm_year = cases[i].yr; tm.tm_mon = cases[i].mon; tm.tm_mday = cases[i].mday;
            tm.tm_hour = cases[i].hr; tm.tm_min = cases[i].min; tm.tm_sec  = cases[i].sec;
            SW_TM orig = tm;
            int64_t r = -999;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.mkgmtime64.%s", cases[i].name);
            SW_TRY_BEGIN();
                r = p_mkgmtime64(cases[i].is_null ? NULL : &tm);
                err = ucrt_get_errno();
            SW_TRY_END();
            fmt_i64(rs, sizeof(rs), r);
            if (!cases[i].is_null && r >= 0) {
                snprintf(aux, sizeof(aux), "%04d-%02d-%02d_%02d:%02d:%02d_w%d_y%d,errno=%d",
                         tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                         tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_wday, tm.tm_yday, err);
            } else {
                snprintf(aux, sizeof(aux), "errno=%d", err);
            }
            int mut = cases[i].is_null ? 0 : (memcmp(&tm, &orig, sizeof(tm)) != 0);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    if (p_strftime) {
        SW_TM tm_pm = { 5, 4, 15, 29, 1, 124, 4, 59, 0 }; /* 2024-02-29 15:04:05 Thu */
        SW_TM tm_am = { 9, 5,  0,  1, 0, 124, 1,  0, 0 }; /* 2024-01-01 00:05:09 Mon */
        static const struct { const char *name; const char *fmt; size_t cap; int use_am; int null_tm; } cases[] = {
            { "iso",      "%Y-%m-%d %H:%M:%S", 64, 0, 0 },
            { "names",    "%a %A %b %B",       64, 0, 0 },
            { "cal",      "%j %U %W %w",       64, 0, 0 },
            { "pm_12h",   "%p %I",             64, 0, 0 },
            { "am_12h",   "%p %I",             64, 1, 0 },
            { "pct",      "%%",                64, 0, 0 },
            { "short5",   "%Y-%m-%d",           5, 0, 0 },
            { "cap0",     "%Y",                 0, 0, 0 },
            { "inv_spec", "%Q",                64, 0, 0 },
            { "null_fmt", NULL,                64, 0, 0 },
            { "null_tm",  "%Y",                64, 0, 1 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char buf[64];
            memset(buf, FILL_BYTE, sizeof(buf));
            size_t r = (size_t)-1;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strftime.%s", cases[i].name);
            SW_TRY_BEGIN();
                const SW_TM *tp = cases[i].null_tm ? NULL : (cases[i].use_am ? &tm_am : &tm_pm);
                r = p_strftime(buf, cases[i].cap, cases[i].fmt, tp);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%lu", (unsigned long)r);
            if (r > 0 && r < sizeof(buf)) {
                char s[128];
                sanitize_cstr(s, sizeof(s), buf, sizeof(buf));
                snprintf(aux, sizeof(aux), "out=%s,errno=%d", s, err);
            } else {
                snprintf(aux, sizeof(aux), "b0=0x%02x,errno=%d", (unsigned char)buf[0], err);
            }
            emit_row(key, _exc, _exc_code, rs, aux, buf_mutated((const unsigned char *)buf, sizeof(buf), FILL_BYTE));
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 6: Locale, Character Classification & Multibyte/Wide Conversion
 * ========================================================================= */
static int str_has_utf8_ci(const char *s)
{
    if (!s) return 0;
    for (const char *p = s; *p; p++) {
        if (!p[1] || !p[2]) break;
        char c0 = (p[0] >= 'A' && p[0] <= 'Z') ? (char)(p[0] + 32) : p[0];
        char c1 = (p[1] >= 'A' && p[1] <= 'Z') ? (char)(p[1] + 32) : p[1];
        char c2 = (p[2] >= 'A' && p[2] <= 'Z') ? (char)(p[2] + 32) : p[2];
        if (c0 == 'u' && c1 == 't' && c2 == 'f') {
            if (p[3] == '8' || (p[3] == '-' && p[4] == '8')) return 1;
        }
    }
    return 0;
}

static void probe_mb_for_locale(const char *tag,
                                fn_mbstowcs_s_t p_m2w, fn_wcstombs_s_t p_w2m,
                                fn_mbrtowc_t p_mbr, fn_wcrtomb_t p_wcr)
{
    char rs[48], aux[192], key[96];

    static const unsigned char u8_ascii[]   = { 'H','e','l','l','o',0 };
    static const unsigned char u8_2byte[]   = { 0xC3, 0xA9, 0 };                   /* U+00E9 */
    static const unsigned char u8_3byte[]   = { 0xE2, 0x82, 0xAC, 0 };             /* U+20AC */
    static const unsigned char u8_4byte[]   = { 0xF0, 0x9F, 0x98, 0x80, 0 };       /* U+1F600 */
    static const unsigned char u8_invalid[] = { 0xFF, 0xFE, 0 };

    static const WCHAR w_ascii[] = { 'H','e','l','l','o',0 };
    static const WCHAR w_2byte[] = { 0x00E9, 0 };
    static const WCHAR w_3byte[] = { 0x20AC, 0 };
    static const WCHAR w_4byte[] = { 0xD83D, 0xDE00, 0 };
    static const WCHAR w_lone[]  = { 0xD800, 0 };

    if (p_m2w) {
        static const struct { const char *name; const unsigned char *src; size_t dstsz; size_t maxc; int null_dst; } cases[] = {
            { "ascii",     u8_ascii,   16, SW_TRUNCATE, 0 },
            { "sizeq",     u8_ascii,    0, 0,           1 },
            { "u8_2b",     u8_2byte,   16, SW_TRUNCATE, 0 },
            { "u8_3b",     u8_3byte,   16, SW_TRUNCATE, 0 },
            { "u8_4b",     u8_4byte,   16, SW_TRUNCATE, 0 },
            { "invalid",   u8_invalid, 16, SW_TRUNCATE, 0 },
            { "trunc",     u8_ascii,    3, SW_TRUNCATE, 0 },
            { "erange",    u8_ascii,    3, 5,           0 },
            { "null_src",  NULL,       16, SW_TRUNCATE, 0 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            WCHAR dst[16];
            memset(dst, FILL_BYTE, sizeof(dst));
            size_t conv = 9999;
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.mb.%s.mbstowcs_s.%s", tag, cases[i].name);
            SW_TRY_BEGIN();
                rc = p_m2w(&conv, cases[i].null_dst ? NULL : dst, cases[i].dstsz,
                           (const char *)cases[i].src, cases[i].maxc);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (!cases[i].null_dst && (rc == 0 || rc == 80)) {
                char ws[128];
                sanitize_wstr(ws, sizeof(ws), dst, 16);
                snprintf(aux, sizeof(aux), "n=%lu,w=%s,errno=%d", (unsigned long)conv, ws, err);
            } else {
                snprintf(aux, sizeof(aux), "n=%lu,w0=0x%04x,errno=%d",
                         (unsigned long)conv, cases[i].null_dst ? 0u : (unsigned)dst[0], err);
            }
            int mut = cases[i].null_dst ? 0 : buf_mutated((const unsigned char *)dst, sizeof(dst), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    if (p_w2m) {
        static const struct { const char *name; const WCHAR *src; size_t dstsz; size_t maxc; int null_dst; } cases[] = {
            { "ascii",    w_ascii, 16, SW_TRUNCATE, 0 },
            { "sizeq",    w_ascii,  0, 0,           1 },
            { "w_2b",     w_2byte, 16, SW_TRUNCATE, 0 },
            { "w_3b",     w_3byte, 16, SW_TRUNCATE, 0 },
            { "w_4b",     w_4byte, 16, SW_TRUNCATE, 0 },
            { "lone_sur", w_lone,  16, SW_TRUNCATE, 0 },
            { "trunc",    w_ascii,  3, SW_TRUNCATE, 0 },
            { "erange",   w_ascii,  3, 5,           0 },
            { "null_src", NULL,    16, SW_TRUNCATE, 0 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char dst[16];
            memset(dst, FILL_BYTE, sizeof(dst));
            size_t conv = 9999;
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.mb.%s.wcstombs_s.%s", tag, cases[i].name);
            SW_TRY_BEGIN();
                rc = p_w2m(&conv, cases[i].null_dst ? NULL : dst, cases[i].dstsz,
                           cases[i].src, cases[i].maxc);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (!cases[i].null_dst && (rc == 0 || rc == 80)) {
                char s[128];
                sanitize_cstr(s, sizeof(s), dst, 16);
                snprintf(aux, sizeof(aux), "n=%lu,s=%s,errno=%d", (unsigned long)conv, s, err);
            } else {
                snprintf(aux, sizeof(aux), "n=%lu,b0=0x%02x,errno=%d",
                         (unsigned long)conv, cases[i].null_dst ? 0u : (unsigned char)dst[0], err);
            }
            int mut = cases[i].null_dst ? 0 : buf_mutated((const unsigned char *)dst, sizeof(dst), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    if (p_mbr) {
        static const struct { const char *name; const unsigned char *src; size_t n; } cases[] = {
            { "ascii",   u8_ascii,   5 },
            { "nul",     u8_ascii + 5, 1 },
            { "len0",    u8_ascii,   0 },
            { "u8_2b",   u8_2byte,   2 },
            { "u8_3b",   u8_3byte,   3 },
            { "u8_4b",   u8_4byte,   4 },
            { "incomp",  u8_2byte,   1 },
            { "invalid", u8_invalid, 2 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            SW_MBSTATE st;
            memset(&st, 0, sizeof(st));
            WCHAR wc = 0x5A5Au;
            size_t r = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.mb.%s.mbrtowc.%s", tag, cases[i].name);
            SW_TRY_BEGIN();
                r = p_mbr(&wc, (const char *)cases[i].src, cases[i].n, &st);
                err = ucrt_get_errno();
            SW_TRY_END();
            if (r == (size_t)-1) snprintf(rs, sizeof(rs), "-1");
            else if (r == (size_t)-2) snprintf(rs, sizeof(rs), "-2");
            else snprintf(rs, sizeof(rs), "%lu", (unsigned long)r);
            snprintf(aux, sizeof(aux), "wc=0x%04x,errno=%d", (unsigned)wc, err);
            emit_row(key, _exc, _exc_code, rs, aux, wc != 0x5A5Au);
            SW_TRY_DONE();
        }
    }

    if (p_wcr) {
        static const struct { const char *name; WCHAR wc; } cases[] = {
            { "ascii",    'A' },
            { "nul",      0 },
            { "w_2b",     0x00E9 },
            { "w_3b",     0x20AC },
            { "lone_sur", 0xD800 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            SW_MBSTATE st;
            memset(&st, 0, sizeof(st));
            char out[8];
            memset(out, FILL_BYTE, sizeof(out));
            size_t r = 0;
            int err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.mb.%s.wcrtomb.%s", tag, cases[i].name);
            SW_TRY_BEGIN();
                r = p_wcr(out, cases[i].wc, &st);
                err = ucrt_get_errno();
            SW_TRY_END();
            if (r == (size_t)-1) {
                snprintf(rs, sizeof(rs), "-1");
                snprintf(aux, sizeof(aux), "errno=%d", err);
            } else {
                char s[48];
                sanitize_bytes(s, sizeof(s), out, r < sizeof(out) ? r : sizeof(out));
                snprintf(rs, sizeof(rs), "%lu", (unsigned long)r);
                snprintf(aux, sizeof(aux), "out=%s,errno=%d", s, err);
            }
            emit_row(key, _exc, _exc_code, rs, aux, buf_mutated((const unsigned char *)out, sizeof(out), FILL_BYTE));
            SW_TRY_DONE();
        }
    }
}

static void probe_locale_section(void)
{
    fn_mbstowcs_s_t p_m2w = (fn_mbstowcs_s_t)gpa("ucrtbase.dll", "mbstowcs_s");
    fn_wcstombs_s_t p_w2m = (fn_wcstombs_s_t)gpa("ucrtbase.dll", "wcstombs_s");
    fn_mbrtowc_t    p_mbr = (fn_mbrtowc_t)gpa("ucrtbase.dll", "mbrtowc");
    fn_wcrtomb_t    p_wcr = (fn_wcrtomb_t)gpa("ucrtbase.dll", "wcrtomb");

    char rs[48], aux[300], key[96];

    /* 6a. setlocale probes (always restore "C" immediately!) */
    if (g_setlocale) {
        static const struct { const char *name; const char *loc; int mode; } lcases[] = {
            /* mode 0: emit exact string; mode 1: host-default NONNULL/NULL; mode 2: NONNULL + utf8 flag */
            { "C",     "C",               0 },
            { "POSIX", "POSIX",           0 },
            { "empty", "",                1 },
            { "en_US", "en-US",           0 },
            { "utf8",  ".UTF-8",          2 },
            { "bogus", "BogusLocale_999", 0 }
        };
        for (size_t i = 0; i < sizeof(lcases) / sizeof(lcases[0]); i++) {
            const char *res = NULL;
            char snap[256];
            snap[0] = '\0';
            snprintf(key, sizeof(key), "ucrt.setlocale.%s", lcases[i].name);
            SW_TRY_BEGIN();
                res = g_setlocale(SW_LC_ALL, lcases[i].loc);
                if (res) sanitize_cstr(snap, sizeof(snap), res, sizeof(snap) - 1);
                g_setlocale(SW_LC_ALL, "C");
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%s", res ? "NONNULL" : "NULL");
            if (!res) snprintf(aux, sizeof(aux), "-");
            else if (lcases[i].mode == 0) snprintf(aux, sizeof(aux), "val=%s", snap);
            else if (lcases[i].mode == 1) snprintf(aux, sizeof(aux), "host_default");
            else snprintf(aux, sizeof(aux), "utf8=%d", str_has_utf8_ci(snap));
            emit_row(key, _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();
        }
    }

    /* 6b. Character classification in "C" locale */
    {
        struct { const char *name; fn_ctype_t fn; int is_bool; } cfns[7];
        cfns[0].name = "isalpha"; cfns[0].fn = (fn_ctype_t)gpa("ucrtbase.dll", "isalpha"); cfns[0].is_bool = 1;
        cfns[1].name = "isdigit"; cfns[1].fn = (fn_ctype_t)gpa("ucrtbase.dll", "isdigit"); cfns[1].is_bool = 1;
        cfns[2].name = "isspace"; cfns[2].fn = (fn_ctype_t)gpa("ucrtbase.dll", "isspace"); cfns[2].is_bool = 1;
        cfns[3].name = "isupper"; cfns[3].fn = (fn_ctype_t)gpa("ucrtbase.dll", "isupper"); cfns[3].is_bool = 1;
        cfns[4].name = "islower"; cfns[4].fn = (fn_ctype_t)gpa("ucrtbase.dll", "islower"); cfns[4].is_bool = 1;
        cfns[5].name = "toupper"; cfns[5].fn = (fn_ctype_t)gpa("ucrtbase.dll", "toupper"); cfns[5].is_bool = 0;
        cfns[6].name = "tolower"; cfns[6].fn = (fn_ctype_t)gpa("ucrtbase.dll", "tolower"); cfns[6].is_bool = 0;

        static const struct { const char *name; int ch; } chs[] = {
            { "A", 'A' }, { "z", 'z' }, { "5", '5' }, { "sp", ' ' }, { "eof", -1 }, { "0x80", 0x80 }
        };
        for (size_t f = 0; f < 7; f++) {
            if (!cfns[f].fn) continue;
            for (size_t c = 0; c < sizeof(chs) / sizeof(chs[0]); c++) {
                int r = -999;
                snprintf(key, sizeof(key), "ucrt.ctype.%s.%s", cfns[f].name, chs[c].name);
                SW_TRY_BEGIN(); r = cfns[f].fn(chs[c].ch); SW_TRY_END();
                snprintf(rs, sizeof(rs), "%d", cfns[f].is_bool ? (r != 0) : r);
                emit_row(key, _exc, _exc_code, rs, "-", 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 6c. Multibyte/wide conversions under "C" and ".UTF-8" */
    if (g_setlocale) g_setlocale(SW_LC_ALL, "C");
    probe_mb_for_locale("C", p_m2w, p_w2m, p_mbr, p_wcr);

    if (g_setlocale && g_setlocale(SW_LC_ALL, ".UTF-8")) {
        probe_mb_for_locale("UTF8", p_m2w, p_w2m, p_mbr, p_wcr);
        g_setlocale(SW_LC_ALL, "C");
    }
}

/* =========================================================================
 * Section 7: CRT File I/O & Filesystem (strictly inside work_dir)
 * ========================================================================= */
static void create_seed_file(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, len, &w, NULL);
        CloseHandle(h);
    }
}

static void probe_fileio_section(const WCHAR *work_dir)
{
    fn_wfopen_s_t  p_wfopen_s  = (fn_wfopen_s_t)gpa("ucrtbase.dll", "_wfopen_s");
    fn_fclose_t    p_fclose    = (fn_fclose_t)gpa("ucrtbase.dll", "fclose");
    fn_fread_t     p_fread     = (fn_fread_t)gpa("ucrtbase.dll", "fread");
    fn_fwrite_t    p_fwrite    = (fn_fwrite_t)gpa("ucrtbase.dll", "fwrite");
    fn_fseeki64_t  p_fseeki64  = (fn_fseeki64_t)gpa("ucrtbase.dll", "_fseeki64");
    fn_ftelli64_t  p_ftelli64  = (fn_ftelli64_t)gpa("ucrtbase.dll", "_ftelli64");
    fn_fstate_t    p_feof      = (fn_fstate_t)gpa("ucrtbase.dll", "feof");
    fn_fstate_t    p_ferror    = (fn_fstate_t)gpa("ucrtbase.dll", "ferror");
    fn_waccess_s_t p_waccess_s = (fn_waccess_s_t)gpa("ucrtbase.dll", "_waccess_s");
    fn_wstat64_t   p_wstat64   = (fn_wstat64_t)gpa("ucrtbase.dll", "_wstat64");

    char rs[48], aux[192], key[96];
    WCHAR pbuf[MAX_PATH];

    /* 7a. _wfopen_s mode matrix on missing vs existing file */
    if (p_wfopen_s && p_fclose) {
        static const struct { const char *name; const WCHAR *mode; } modes[] = {
            { "r",   L"r" },  { "w",   L"w" },  { "a",   L"a" },
            { "rp",  L"r+" }, { "wp",  L"w+" }, { "ap",  L"a+" },
            { "rb",  L"rb" }, { "wb",  L"wb" }, { "wx",  L"wx" },
            { "inv", L"invalid" }
        };
        for (int exist = 0; exist <= 1; exist++) {
            for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
                swprintf(pbuf, MAX_PATH, L"%ls\\fo_%d_%lu.bin", work_dir, exist, (unsigned long)i);
                DeleteFileW(pbuf);
                if (exist) create_seed_file(pbuf, "0123456789", 10);

                void *sentinel = (void *)(uintptr_t)0x5Au;
                void *fp = sentinel;
                int rc = -999, err = 0;
                ucrt_set_errno(0);
                snprintf(key, sizeof(key), "ucrt.wfopen_s.%s.%s", exist ? "exist" : "miss", modes[i].name);
                SW_TRY_BEGIN();
                    rc = p_wfopen_s(&fp, pbuf, modes[i].mode);
                    err = ucrt_get_errno();
                SW_TRY_END();
                int opened = (rc == 0 && fp != NULL && fp != sentinel);
                if (opened) p_fclose(fp);
                DeleteFileW(pbuf);
                snprintf(rs, sizeof(rs), "%d", rc);
                snprintf(aux, sizeof(aux), "fp=%d,errno=%d", opened, err);
                emit_row(key, _exc, _exc_code, rs, aux, fp != sentinel);
                SW_TRY_DONE();
            }
        }
        /* Invalid NULL args to _wfopen_s */
        {
            void *fp = (void *)(uintptr_t)0x5Au;
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            SW_TRY_BEGIN(); rc = p_wfopen_s(NULL, L"x", L"r"); err = ucrt_get_errno(); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc); snprintf(aux, sizeof(aux), "errno=%d", err);
            emit_row("ucrt.wfopen_s.null_pfp", _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();

            fp = (void *)(uintptr_t)0x5Au; rc = -999; ucrt_set_errno(0);
            SW_TRY_BEGIN(); rc = p_wfopen_s(&fp, NULL, L"r"); err = ucrt_get_errno(); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc); snprintf(aux, sizeof(aux), "fp_null=%d,errno=%d", fp == NULL, err);
            emit_row("ucrt.wfopen_s.null_path", _exc, _exc_code, rs, aux, fp != (void *)(uintptr_t)0x5Au);
            SW_TRY_DONE();

            fp = (void *)(uintptr_t)0x5Au; rc = -999; ucrt_set_errno(0);
            SW_TRY_BEGIN(); rc = p_wfopen_s(&fp, L"x", NULL); err = ucrt_get_errno(); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc); snprintf(aux, sizeof(aux), "fp_null=%d,errno=%d", fp == NULL, err);
            emit_row("ucrt.wfopen_s.null_mode", _exc, _exc_code, rs, aux, fp != (void *)(uintptr_t)0x5Au);
            SW_TRY_DONE();
        }
    }

    /* 7b. Stream I/O: fwrite / fread / _fseeki64 / _ftelli64 / feof / ferror */
    if (p_wfopen_s && p_fclose && p_fread && p_fwrite && p_fseeki64 && p_ftelli64 && p_feof && p_ferror) {
        swprintf(pbuf, MAX_PATH, L"%ls\\io_stream.bin", work_dir);
        DeleteFileW(pbuf);
        void *fp = NULL;
        if (p_wfopen_s(&fp, pbuf, L"w+b") == 0 && fp) {
            char rbuf[16];
            size_t nw = 0, nr = 0;
            int sr = -999, eof_v = -1, ferr_v = -1, err = 0;
            int64_t pos = -999;

            SW_TRY_BEGIN(); nw = p_fwrite("ABCDEFGH", 1, 8, fp); pos = p_ftelli64(fp); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%lu", (unsigned long)nw);
            fmt_i64(aux, sizeof(aux), pos);
            emit_row("ucrt.file.fwrite8", _exc, _exc_code, rs, aux, 1);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); sr = p_fseeki64(fp, 0, SEEK_SET); pos = p_ftelli64(fp); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", sr); fmt_i64(aux, sizeof(aux), pos);
            emit_row("ucrt.file.seek_set0", _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();

            memset(rbuf, 0, sizeof(rbuf));
            SW_TRY_BEGIN();
                nr = p_fread(rbuf, 1, 4, fp);
                eof_v = p_feof(fp) != 0;
                ferr_v = p_ferror(fp) != 0;
                pos = p_ftelli64(fp);
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%lu", (unsigned long)nr);
            snprintf(aux, sizeof(aux), "s=%.4s,pos=%ld,eof=%d,ferr=%d", rbuf, (long)pos, eof_v, ferr_v);
            emit_row("ucrt.file.fread4", _exc, _exc_code, rs, aux, 1);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); sr = p_fseeki64(fp, 2, SEEK_CUR); pos = p_ftelli64(fp); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", sr); fmt_i64(aux, sizeof(aux), pos);
            emit_row("ucrt.file.seek_cur2", _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();

            memset(rbuf, 0, sizeof(rbuf));
            SW_TRY_BEGIN();
                nr = p_fread(rbuf, 1, 10, fp);
                eof_v = p_feof(fp) != 0;
                ferr_v = p_ferror(fp) != 0;
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%lu", (unsigned long)nr);
            snprintf(aux, sizeof(aux), "s=%.2s,eof=%d,ferr=%d", rbuf, eof_v, ferr_v);
            emit_row("ucrt.file.fread_eof", _exc, _exc_code, rs, aux, 1);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                sr = p_fseeki64(fp, -3, SEEK_END);
                pos = p_ftelli64(fp);
                eof_v = p_feof(fp) != 0;
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", sr);
            snprintf(aux, sizeof(aux), "pos=%ld,eof=%d", (long)pos, eof_v);
            emit_row("ucrt.file.seek_end_m3", _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();

            ucrt_set_errno(0);
            SW_TRY_BEGIN(); sr = p_fseeki64(fp, -100, SEEK_SET); err = ucrt_get_errno(); SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", sr); snprintf(aux, sizeof(aux), "errno=%d", err);
            emit_row("ucrt.file.seek_neg", _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();

            p_fclose(fp);
        }

        /* Write to read-only stream triggers ferror */
        fp = NULL;
        if (p_wfopen_s(&fp, pbuf, L"rb") == 0 && fp) {
            size_t nw = 99;
            int ferr_v = -1, err = 0;
            ucrt_set_errno(0);
            SW_TRY_BEGIN();
                nw = p_fwrite("X", 1, 1, fp);
                ferr_v = p_ferror(fp) != 0;
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%lu", (unsigned long)nw);
            snprintf(aux, sizeof(aux), "ferr=%d,errno=%d", ferr_v, err);
            emit_row("ucrt.file.fwrite_ro", _exc, _exc_code, rs, aux, 0);
            SW_TRY_DONE();
            p_fclose(fp);
        }
        DeleteFileW(pbuf);
    }

    /* 7c. _waccess_s & _wstat64 on file, subdir, missing, NULL */
    {
        WCHAR fpath[MAX_PATH], dpath[MAX_PATH], mpath[MAX_PATH];
        swprintf(fpath, MAX_PATH, L"%ls\\stat_f.bin", work_dir);
        swprintf(dpath, MAX_PATH, L"%ls\\stat_d", work_dir);
        swprintf(mpath, MAX_PATH, L"%ls\\no_such.bin", work_dir);
        create_seed_file(fpath, "HelloStat1234", 13);
        CreateDirectoryW(dpath, NULL);
        DeleteFileW(mpath);

        if (p_waccess_s) {
            static const int amodes[5] = { 0, 2, 4, 6, 99 };
            const char *tnames[4] = { "file", "dir", "miss", "null" };
            const WCHAR *tpaths[4];
            tpaths[0] = fpath; tpaths[1] = dpath; tpaths[2] = mpath; tpaths[3] = NULL;
            for (int t = 0; t < 4; t++) {
                int max_m = (t == 3) ? 1 : 5;
                for (int m = 0; m < max_m; m++) {
                    int rc = -999, err = 0;
                    ucrt_set_errno(0);
                    snprintf(key, sizeof(key), "ucrt.waccess_s.%s.m%d", tnames[t], amodes[m]);
                    SW_TRY_BEGIN();
                        rc = p_waccess_s(tpaths[t], amodes[m]);
                        err = ucrt_get_errno();
                    SW_TRY_END();
                    snprintf(rs, sizeof(rs), "%d", rc);
                    snprintf(aux, sizeof(aux), "errno=%d", err);
                    emit_row(key, _exc, _exc_code, rs, aux, 0);
                    SW_TRY_DONE();
                }
            }
        }

        if (p_wstat64) {
            const char *tnames[5] = { "file", "dir", "miss", "null_path", "null_buf" };
            const WCHAR *tpaths[5];
            tpaths[0] = fpath; tpaths[1] = dpath; tpaths[2] = mpath; tpaths[3] = NULL; tpaths[4] = fpath;
            for (int t = 0; t < 5; t++) {
                SW_STAT64 st;
                memset(&st, FILL_BYTE, sizeof(st));
                int rc = -999, err = 0;
                ucrt_set_errno(0);
                snprintf(key, sizeof(key), "ucrt.wstat64.%s", tnames[t]);
                SW_TRY_BEGIN();
                    rc = p_wstat64(tpaths[t], (t == 4) ? NULL : &st);
                    err = ucrt_get_errno();
                SW_TRY_END();
                snprintf(rs, sizeof(rs), "%d", rc);
                if (rc == 0) {
                    char szs[32];
                    fmt_i64(szs, sizeof(szs), st.st_size);
                    snprintf(aux, sizeof(aux), "type=0x%04x,size=%s,errno=%d",
                             (unsigned)(st.st_mode & 0xF000u), szs, err);
                } else {
                    snprintf(aux, sizeof(aux), "errno=%d", err);
                }
                int mut = (t == 4) ? 0 : buf_mutated((const unsigned char *)&st, sizeof(st), FILL_BYTE);
                emit_row(key, _exc, _exc_code, rs, aux, mut);
                SW_TRY_DONE();
            }
        }

        DeleteFileW(fpath);
        RemoveDirectoryW(dpath);
    }
}

/* =========================================================================
 * Section 8: String / Memory / Sort helpers (*_s, qsort_s, bsearch_s)
 * ========================================================================= */
static int __cdecl cmp_int_s(void *ctx, const void *a, const void *b)
{
    int dir = ctx ? *(const int *)ctx : 1;
    int va = *(const int *)a;
    int vb = *(const int *)b;
    int d = (va > vb) - (va < vb);
    return d * dir;
}

static void probe_str_mem_sort_section(void)
{
    fn_strcpy_s_t  p_strcpy_s  = (fn_strcpy_s_t)gpa("ucrtbase.dll", "strcpy_s");
    fn_strncpy_s_t p_strncpy_s = (fn_strncpy_s_t)gpa("ucrtbase.dll", "strncpy_s");
    fn_strcat_s_t  p_strcat_s  = (fn_strcat_s_t)gpa("ucrtbase.dll", "strcat_s");
    fn_wcscpy_s_t  p_wcscpy_s  = (fn_wcscpy_s_t)gpa("ucrtbase.dll", "wcscpy_s");
    fn_memcpy_s_t  p_memcpy_s  = (fn_memcpy_s_t)gpa("ucrtbase.dll", "memcpy_s");
    fn_memmove_s_t p_memmove_s = (fn_memmove_s_t)gpa("ucrtbase.dll", "memmove_s");
    fn_qsort_s_t   p_qsort_s   = (fn_qsort_s_t)gpa("ucrtbase.dll", "qsort_s");
    fn_bsearch_s_t p_bsearch_s = (fn_bsearch_s_t)gpa("ucrtbase.dll", "bsearch_s");

    char rs[48], aux[192], key[96];

    /* 8a. strcpy_s */
    if (p_strcpy_s) {
        static const struct { const char *name; int null_dst; size_t dsz; const char *src; } cases[] = {
            { "ok",       0, 8, "hello" },
            { "exact",    0, 6, "hello" },
            { "erange",   0, 4, "hello" },
            { "dsz0",     0, 0, "hello" },
            { "null_src", 0, 8, NULL },
            { "null_dst", 1, 8, "hello" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char dst[12];
            memset(dst, FILL_BYTE, sizeof(dst));
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strcpy_s.%s", cases[i].name);
            SW_TRY_BEGIN();
                rc = p_strcpy_s(cases[i].null_dst ? NULL : dst, cases[i].dsz, cases[i].src);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (rc == 0) snprintf(aux, sizeof(aux), "s=%s,errno=%d", dst, err);
            else snprintf(aux, sizeof(aux), "z0=%d,errno=%d", cases[i].null_dst ? -1 : (dst[0] == 0), err);
            int mut = cases[i].null_dst ? 0 : buf_mutated((const unsigned char *)dst, sizeof(dst), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 8b. strncpy_s */
    if (p_strncpy_s) {
        static const struct { const char *name; int null_dst; size_t dsz; const char *src; size_t cnt; } cases[] = {
            { "ok",        0, 8, "hello", 5 },
            { "partial",   0, 8, "hello", 3 },
            { "trunc_ok",  0, 8, "hello", SW_TRUNCATE },
            { "trunc_cut", 0, 4, "hello", SW_TRUNCATE },
            { "erange",    0, 4, "hello", 5 },
            { "cnt0_nsrc", 0, 4, NULL,    0 },
            { "null_src",  0, 8, NULL,    3 },
            { "null_dst",  1, 8, "hello", 3 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char dst[12];
            memset(dst, FILL_BYTE, sizeof(dst));
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strncpy_s.%s", cases[i].name);
            SW_TRY_BEGIN();
                rc = p_strncpy_s(cases[i].null_dst ? NULL : dst, cases[i].dsz, cases[i].src, cases[i].cnt);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (rc == 0 || rc == 80) snprintf(aux, sizeof(aux), "s=%s,errno=%d", dst, err);
            else snprintf(aux, sizeof(aux), "z0=%d,errno=%d", cases[i].null_dst ? -1 : (dst[0] == 0), err);
            int mut = cases[i].null_dst ? 0 : buf_mutated((const unsigned char *)dst, sizeof(dst), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 8c. strcat_s */
    if (p_strcat_s) {
        static const struct { const char *name; int null_dst; int unterm; size_t dsz; const char *src; } cases[] = {
            { "ok",       0, 0, 10, "!" },
            { "exact",    0, 0,  4, "!" },
            { "erange",   0, 0,  3, "!" },
            { "unterm",   0, 1,  4, "!" },
            { "null_src", 0, 0, 10, NULL },
            { "null_dst", 1, 0, 10, "!" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char dst[12];
            if (cases[i].unterm) {
                memset(dst, 'A', sizeof(dst));
            } else {
                memset(dst, FILL_BYTE, sizeof(dst));
                dst[0] = 'h'; dst[1] = 'i'; dst[2] = '\0';
            }
            char orig[12];
            memcpy(orig, dst, sizeof(orig));
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.strcat_s.%s", cases[i].name);
            SW_TRY_BEGIN();
                rc = p_strcat_s(cases[i].null_dst ? NULL : dst, cases[i].dsz, cases[i].src);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (rc == 0) snprintf(aux, sizeof(aux), "s=%s,errno=%d", dst, err);
            else snprintf(aux, sizeof(aux), "z0=%d,errno=%d", cases[i].null_dst ? -1 : (dst[0] == 0), err);
            int mut = cases[i].null_dst ? 0 : (memcmp(dst, orig, sizeof(dst)) != 0);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 8d. wcscpy_s */
    if (p_wcscpy_s) {
        static const struct { const char *name; int null_dst; size_t dsz; const WCHAR *src; } cases[] = {
            { "ok",       0, 8, L"hello" },
            { "erange",   0, 4, L"hello" },
            { "null_src", 0, 8, NULL },
            { "null_dst", 1, 8, L"hello" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            WCHAR dst[12];
            memset(dst, FILL_BYTE, sizeof(dst));
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.wcscpy_s.%s", cases[i].name);
            SW_TRY_BEGIN();
                rc = p_wcscpy_s(cases[i].null_dst ? NULL : dst, cases[i].dsz, cases[i].src);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (rc == 0) {
                char ws[64];
                sanitize_wstr(ws, sizeof(ws), dst, 12);
                snprintf(aux, sizeof(aux), "w=%s,errno=%d", ws, err);
            } else {
                snprintf(aux, sizeof(aux), "z0=%d,errno=%d", cases[i].null_dst ? -1 : (dst[0] == 0), err);
            }
            int mut = cases[i].null_dst ? 0 : buf_mutated((const unsigned char *)dst, sizeof(dst), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 8e. memcpy_s */
    if (p_memcpy_s) {
        static const struct { const char *name; int null_dst; size_t dsz; const char *src; size_t cnt; } cases[] = {
            { "ok",        0, 8, "ABCD",   4 },
            { "cnt0_nsrc", 0, 4, NULL,     0 },
            { "erange",    0, 4, "ABCDEF", 6 },
            { "null_src",  0, 4, NULL,     4 },
            { "null_dst",  1, 4, "ABCD",   4 },
            { "all_zero",  1, 0, NULL,     0 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            unsigned char dst[8];
            memset(dst, FILL_BYTE, sizeof(dst));
            int rc = -999, err = 0;
            ucrt_set_errno(0);
            snprintf(key, sizeof(key), "ucrt.memcpy_s.%s", cases[i].name);
            SW_TRY_BEGIN();
                rc = p_memcpy_s(cases[i].null_dst ? NULL : dst, cases[i].dsz, cases[i].src, cases[i].cnt);
                err = ucrt_get_errno();
            SW_TRY_END();
            snprintf(rs, sizeof(rs), "%d", rc);
            if (rc == 0 && cases[i].cnt > 0) {
                char s[32];
                sanitize_bytes(s, sizeof(s), (const char *)dst, cases[i].cnt);
                snprintf(aux, sizeof(aux), "out=%s,errno=%d", s, err);
            } else if (!cases[i].null_dst && cases[i].dsz > 0) {
                snprintf(aux, sizeof(aux), "zall=%d,errno=%d", buf_all_zero(dst, cases[i].dsz), err);
            } else {
                snprintf(aux, sizeof(aux), "errno=%d", err);
            }
            int mut = cases[i].null_dst ? 0 : buf_mutated(dst, sizeof(dst), FILL_BYTE);
            emit_row(key, _exc, _exc_code, rs, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 8f. memmove_s */
    if (p_memmove_s) {
        char buf[8];
        int rc = -999, err = 0;

        memcpy(buf, "ABCDEFGH", 8);
        rc = -999; err = 0; ucrt_set_errno(0);
        SW_TRY_BEGIN(); rc = p_memmove_s(buf + 2, 6, buf, 4); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", rc);
        snprintf(aux, sizeof(aux), "out=%.6s,errno=%d", buf, err);
        emit_row("ucrt.memmove_s.ovl_fwd", _exc, _exc_code, rs, aux, 1);
        SW_TRY_DONE();

        memcpy(buf, "ABCDEFGH", 8);
        rc = -999; err = 0; ucrt_set_errno(0);
        SW_TRY_BEGIN(); rc = p_memmove_s(buf, 8, buf + 2, 4); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", rc);
        snprintf(aux, sizeof(aux), "out=%.6s,errno=%d", buf, err);
        emit_row("ucrt.memmove_s.ovl_bwd", _exc, _exc_code, rs, aux, 1);
        SW_TRY_DONE();

        memset(buf, FILL_BYTE, 8);
        rc = -999; err = 0; ucrt_set_errno(0);
        SW_TRY_BEGIN(); rc = p_memmove_s(buf, 4, "ABCDEF", 6); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", rc);
        snprintf(aux, sizeof(aux), "zall=%d,errno=%d", buf_all_zero((const unsigned char *)buf, 4), err);
        emit_row("ucrt.memmove_s.erange", _exc, _exc_code, rs, aux, buf_mutated((const unsigned char *)buf, 8, FILL_BYTE));
        SW_TRY_DONE();

        memset(buf, FILL_BYTE, 8);
        rc = -999; err = 0; ucrt_set_errno(0);
        SW_TRY_BEGIN(); rc = p_memmove_s(buf, 4, NULL, 4); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", rc);
        snprintf(aux, sizeof(aux), "zall=%d,errno=%d", buf_all_zero((const unsigned char *)buf, 4), err);
        emit_row("ucrt.memmove_s.null_src", _exc, _exc_code, rs, aux, buf_mutated((const unsigned char *)buf, 8, FILL_BYTE));
        SW_TRY_DONE();

        rc = -999; err = 0; ucrt_set_errno(0);
        SW_TRY_BEGIN(); rc = p_memmove_s(NULL, 4, "ABCD", 4); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", rc); snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.memmove_s.null_dst", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();
    }

    /* 8g. qsort_s */
    if (p_qsort_s) {
        int asc = 1, desc = -1;
        int a1[1] = { 42 };
        int a7[7] = { 5, 1, 3, 1, 4, 2, 3 };
        int err = 0;

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(a1, 0, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "v=%d,errno=%d", a1[0], err);
        emit_row("ucrt.qsort_s.n0", _exc, _exc_code, "0", aux, a1[0] != 42);
        SW_TRY_DONE();

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(a1, 1, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "v=%d,errno=%d", a1[0], err);
        emit_row("ucrt.qsort_s.n1", _exc, _exc_code, "0", aux, a1[0] != 42);
        SW_TRY_DONE();

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(a7, 7, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "%d,%d,%d,%d,%d,%d,%d,errno=%d",
                 a7[0], a7[1], a7[2], a7[3], a7[4], a7[5], a7[6], err);
        emit_row("ucrt.qsort_s.dup_asc", _exc, _exc_code, "0", aux, 1);
        SW_TRY_DONE();

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(a7, 7, sizeof(int), cmp_int_s, &desc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "%d,%d,%d,%d,%d,%d,%d,errno=%d",
                 a7[0], a7[1], a7[2], a7[3], a7[4], a7[5], a7[6], err);
        emit_row("ucrt.qsort_s.dup_desc", _exc, _exc_code, "0", aux, 1);
        SW_TRY_DONE();

        /* Invalid NULL / 0-width args */
        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(NULL, 3, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.qsort_s.null_base_n3", _exc, _exc_code, "0", aux, 0);
        SW_TRY_DONE();

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(NULL, 0, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.qsort_s.null_base_n0", _exc, _exc_code, "0", aux, 0);
        SW_TRY_DONE();

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(a7, 7, 0, cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.qsort_s.width0", _exc, _exc_code, "0", aux, 0);
        SW_TRY_DONE();

        ucrt_set_errno(0);
        SW_TRY_BEGIN(); p_qsort_s(a7, 7, sizeof(int), NULL, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.qsort_s.null_cmp", _exc, _exc_code, "0", aux, 0);
        SW_TRY_DONE();
    }

    /* 8h. bsearch_s */
    if (p_bsearch_s) {
        int asc = 1, desc = -1;
        static const int s1[1] = { 42 };
        static const int s7[7] = { 1, 1, 2, 3, 3, 4, 5 };
        static const int sd[5] = { 9, 7, 4, 2, 1 };
        int k = 0, err = 0;
        void *res = NULL;

        k = 42; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s1, 0, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL");
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.n0", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 42; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s1, 1, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", res ? (int)((const int *)res - s1) : -1);
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.n1_hit", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 7; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s1, 1, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL");
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.n1_miss", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 3; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s7, 7, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL");
        snprintf(aux, sizeof(aux), "val=%d,errno=%d", res ? *(const int *)res : -1, err);
        emit_row("ucrt.bsearch_s.dup_hit", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 4; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, sd, 5, sizeof(int), cmp_int_s, &desc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%d", res ? (int)((const int *)res - sd) : -1);
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.desc_hit", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 99; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s7, 7, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL");
        snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.miss", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        /* Invalid NULL / 0-width args */
        res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(NULL, s7, 7, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL"); snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.null_key", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 3; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, NULL, 7, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL"); snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.null_base_n7", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 3; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, NULL, 0, sizeof(int), cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL"); snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.null_base_n0", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 3; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s7, 7, 0, cmp_int_s, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL"); snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.width0", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();

        k = 3; res = NULL; ucrt_set_errno(0);
        SW_TRY_BEGIN(); res = p_bsearch_s(&k, s7, 7, sizeof(int), NULL, &asc); err = ucrt_get_errno(); SW_TRY_END();
        snprintf(rs, sizeof(rs), "%s", res ? "FOUND" : "NULL"); snprintf(aux, sizeof(aux), "errno=%d", err);
        emit_row("ucrt.bsearch_s.null_cmp", _exc, _exc_code, rs, aux, 0);
        SW_TRY_DONE();
    }
}

int main(void)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep8_veh);
#endif
    disable_dangerous_privileges();

    /* Install no-op invalid-parameter handlers on ucrtbase (and msvcrt) so bad args never abort. */
    {
        fn_set_iph_t p_uiph = (fn_set_iph_t)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
        fn_set_iph_t p_miph = (fn_set_iph_t)gpa("msvcrt.dll", "_set_invalid_parameter_handler");
        fn_set_abort_t p_ab = (fn_set_abort_t)gpa("ucrtbase.dll", "_set_abort_behavior");
        if (p_uiph) p_uiph(noop_invalid_param_handler);
        if (p_miph) p_miph(noop_invalid_param_handler);
        if (p_ab) p_ab(0, 3u);
    }

    g_ucrt_errno     = (fn_errno_t)gpa("ucrtbase.dll", "_errno");
    g_ucrt_vsprintf  = (fn_ucrt_vsprintf_t)gpa("ucrtbase.dll", "__stdio_common_vsprintf");
    g_ucrt_vswprintf = (fn_ucrt_vswprintf_t)gpa("ucrtbase.dll", "__stdio_common_vswprintf");
    g_ucrt_vsscanf   = (fn_ucrt_vsscanf_t)gpa("ucrtbase.dll", "__stdio_common_vsscanf");
    g_ucrt_vswscanf  = (fn_ucrt_vswscanf_t)gpa("ucrtbase.dll", "__stdio_common_vswscanf");
    g_ms_vsnprintf   = (fn_ms_vsnprintf_t)gpa("msvcrt.dll", "_vsnprintf");
    g_ms_vsnwprintf  = (fn_ms_vsnwprintf_t)gpa("msvcrt.dll", "_vsnwprintf");
    g_setlocale      = (fn_setlocale_t)gpa("ucrtbase.dll", "setlocale");

    /* Dedicated disposable working directory inside %TEMP%\tt_sweep8_<pid>. */
    WCHAR tmp_root[MAX_PATH], work_dir[MAX_PATH];
    tmp_root[0] = 0;
    DWORD tl = GetTempPathW(MAX_PATH, tmp_root);
    if (tl == 0 || tl >= MAX_PATH) {
        tmp_root[0] = L'.';
        tmp_root[1] = 0;
    } else {
        while (tl > 0 && tmp_root[tl - 1] == L'\\') tmp_root[--tl] = 0;
    }
    swprintf(work_dir, MAX_PATH, L"%ls\\tt_sweep8_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work_dir, NULL);

    printf("# sweep8_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    probe_printf_section();
    probe_scanf_section();
    probe_strtonum_section();
    probe_math_section();
    probe_time_section();
    probe_locale_section();
    probe_fileio_section(work_dir);
    probe_str_mem_sort_section();

    /* Restore "C" locale & remove disposable directory cleanly. */
    if (g_setlocale) g_setlocale(SW_LC_ALL, "C");
    RemoveDirectoryW(work_dir);
    fflush(stdout);
    return 0;
}
