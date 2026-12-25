/*
 * test_bdo_crt_perf_1440.c: Regression & perf test for BDO CRT printf + libm hot paths:
 *   1. msvcrt/ucrtbase printf family formatting parity (flags, width, precision, %d/%u/%x/%X/%o/%p/%s/%ls/%hs/%c/%f/%e/%g/%a,
 *      truncation, _TRUNCATE, _vscprintf/_scprintf, long >1 KiB spill, positional _sprintf_p, %n).
 *   2. msvcrt/ucrtbase libm fast-path + slow-path parity (normal finite, exact 0, subnormal, underflow, overflow,
 *      domain/singularity, NaN/Inf, pre-call errno preservation, __setusermatherr callback).
 *   3. Optional "bench" mode measuring snprintf/swprintf and cosf/sinf/atan2f/powf/sqrtf throughput.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <math.h>
#include <float.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define CRT_EDOM   33
#define CRT_ERANGE 34
#define CRT_EACCES 13
#define CRT_TRUNCATE ((size_t)-1)

struct crt_exception {
    int type;
    char *name;
    double arg1, arg2, retval;
};

typedef int (__cdecl *fn_matherr_t)(struct crt_exception *);
typedef int *(__cdecl *fn_errno_t)(void);
typedef void (__cdecl *fn_setusermatherr_t)(fn_matherr_t);
typedef int (__cdecl *fn_set_count_out_t)(int);
typedef int (__cdecl *fn_sprintf_t)(char *, const char *, ...);
typedef int (__cdecl *fn_snprintf_t)(char *, size_t, const char *, ...);
typedef int (__cdecl *fn_snwprintf_t)(WCHAR *, size_t, const WCHAR *, ...);
typedef int (__cdecl *fn_swprintf2_t)(WCHAR *, const WCHAR *, ...);
typedef int (__cdecl *fn_snprintf_s_t)(char *, size_t, size_t, const char *, ...);
typedef int (__cdecl *fn_snwprintf_s_t)(WCHAR *, size_t, size_t, const WCHAR *, ...);
typedef int (__cdecl *fn_scprintf_t)(const char *, ...);
typedef int (__cdecl *fn_scwprintf_t)(const WCHAR *, ...);
typedef int (__cdecl *fn_sprintf_p_t)(char *, size_t, const char *, ...);
typedef int (__cdecl *fn_swprintf_p_t)(WCHAR *, size_t, const WCHAR *, ...);
typedef int (__cdecl *fn_ucrt_vsprintf_t)(uint64_t, char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *fn_ucrt_vswprintf_t)(uint64_t, WCHAR *, size_t, const WCHAR *, void *, va_list);

typedef double (__cdecl *fn_d1_t)(double);
typedef double (__cdecl *fn_d2_t)(double, double);
typedef float  (__cdecl *fn_f1_t)(float);
typedef float  (__cdecl *fn_f2_t)(float, float);

static int g_me_calls = 0;
static int g_me_last_type = 0;
static char g_me_last_name[32];
static int g_me_handle = 0;
static double g_me_override = 0.0;

static int __cdecl test_matherr(struct crt_exception *ex)
{
    g_me_calls++;
    g_me_last_type = ex->type;
    g_me_last_name[0] = 0;
    if (ex->name) {
        size_t n = strlen(ex->name);
        if (n >= sizeof(g_me_last_name)) n = sizeof(g_me_last_name) - 1;
        memcpy(g_me_last_name, ex->name, n);
        g_me_last_name[n] = 0;
    }
    if (g_me_handle) {
        ex->retval = g_me_override;
        return 1;
    }
    return 0;
}

static fn_ucrt_vsprintf_t g_ucrt_vsprintf;
static fn_ucrt_vswprintf_t g_ucrt_vswprintf;

static int call_ucrt_sprintf(uint64_t opt, char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vsprintf(opt, buf, n, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int call_ucrt_swprintf(uint64_t opt, WCHAR *buf, size_t n, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vswprintf(opt, buf, n, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static void test_printf_parity(HMODULE ms, HMODULE uc)
{
    fn_errno_t ms_errno = (fn_errno_t)GetProcAddress(ms, "_errno");
    fn_sprintf_t ms_sprintf = (fn_sprintf_t)GetProcAddress(ms, "sprintf");
    fn_snprintf_t ms_snprintf = (fn_snprintf_t)GetProcAddress(ms, "snprintf");
    fn_snprintf_t ms__snprintf = (fn_snprintf_t)GetProcAddress(ms, "_snprintf");
    fn_snwprintf_t ms__snwprintf = (fn_snwprintf_t)GetProcAddress(ms, "_snwprintf");
    fn_swprintf2_t ms_swprintf = (fn_swprintf2_t)GetProcAddress(ms, "swprintf");
    fn_snprintf_s_t ms__snprintf_s = (fn_snprintf_s_t)GetProcAddress(ms, "_snprintf_s");
    fn_snwprintf_s_t ms__snwprintf_s = (fn_snwprintf_s_t)GetProcAddress(ms, "_snwprintf_s");
    fn_scprintf_t ms__scprintf = (fn_scprintf_t)GetProcAddress(ms, "_scprintf");
    fn_scwprintf_t ms__scwprintf = (fn_scwprintf_t)GetProcAddress(ms, "_scwprintf");
    fn_sprintf_p_t ms__sprintf_p = (fn_sprintf_p_t)GetProcAddress(ms, "_sprintf_p");
    fn_swprintf_p_t ms__swprintf_p = (fn_swprintf_p_t)GetProcAddress(ms, "_swprintf_p");
    fn_set_count_out_t ms_set_count = (fn_set_count_out_t)GetProcAddress(ms, "_set_printf_count_output");

    g_ucrt_vsprintf = (fn_ucrt_vsprintf_t)GetProcAddress(uc, "__stdio_common_vsprintf");
    g_ucrt_vswprintf = (fn_ucrt_vswprintf_t)GetProcAddress(uc, "__stdio_common_vswprintf");

    CHECK(ms_sprintf && ms_snprintf && ms__snprintf && ms__snwprintf && ms_swprintf &&
          ms__snprintf_s && ms__snwprintf_s && ms__scprintf && ms__scwprintf &&
          ms__sprintf_p && ms__swprintf_p && g_ucrt_vsprintf && g_ucrt_vswprintf,
          "all printf symbols resolved");
    if (g_fail) return;

    char buf[2048];
    WCHAR wbuf[2048];
    int r;

    /* Integer formatting, flags, width, precision, octal #, hex #, sizes */
    r = ms_snprintf(buf, sizeof(buf), "%d|%i|%u|%o|%x|%X|%#x|%#X|%#x",
                    -42, 42, 4294967295u, 0755u, 0xdeadbeefu, 0xCAFEu, 0xab, 0xCD, 0);
    CHECK(r > 0 && strcmp(buf, "-42|42|4294967295|755|deadbeef|CAFE|0xab|0XCD|0") == 0,
          "int basic: got '%s'", buf);

    r = ms_snprintf(buf, sizeof(buf), "%#o|%#.0o|%#.1o|%#.3o|%#o|%#.0o|%#.2o|%#.3o",
                    0, 0, 0, 0, 8, 8, 8, 8);
    CHECK(r > 0 && strcmp(buf, "0|0|0|000|010|010|010|010") == 0,
          "octal hash: got '%s'", buf);

    r = ms_snprintf(buf, sizeof(buf), "[%+d][% d][%05d][%-5d][%05.3d][%+.0d][%.0d][%+06d][% 06d]",
                    7, 7, -7, 7, 7, 0, 0, 7, 7);
    CHECK(r > 0 && strcmp(buf, "[+7][ 7][-0007][7    ][  007][+][][+00007][ 00007]") == 0,
          "int flags/pad: got '%s'", buf);

    r = ms_snprintf(buf, sizeof(buf), "%I64d|%lld|%I64u|%zu|%hd|%hu|%*.*d|%*d",
                    (int64_t)-9223372036854775807LL - 1, (long long)1234567890123LL,
                    (uint64_t)18446744073709551615ULL, (size_t)12345,
                    (short)-32768, (unsigned short)65535, 6, 4, 12, -5, 9);
    CHECK(r > 0 && strcmp(buf, "-9223372036854775808|1234567890123|18446744073709551615|12345|-32768|65535|  0012|9    ") == 0,
          "int sizes/star: got '%s'", buf);

    /* Negative precision ignored */
    r = ms_snprintf(buf, sizeof(buf), "[%.*d][%05.*d]", -3, 0, -2, 7);
    CHECK(r > 0 && strcmp(buf, "[0][00007]") == 0, "neg prec: got '%s'", buf);

    /* Pointer %p */
    r = ms_snprintf(buf, sizeof(buf), "%p|%p", (void *)0, (void *)(uintptr_t)0x1234abcd);
#ifdef _WIN64
    CHECK(r == 33 && strcmp(buf, "0000000000000000|000000001234ABCD") == 0, "ptr x64: got '%s'", buf);
#else
    CHECK(r == 17 && strcmp(buf, "00000000|1234ABCD") == 0, "ptr x86: got '%s'", buf);
#endif

    /* Strings, %ls, %hs, %c, NULL, precision, width */
    r = ms_snprintf(buf, sizeof(buf), "[%s][%.3s][%-6.4s][%ls][%.*ls][%s][%3c][%-3c]",
                    "hello", "hello", "abcdef", L"wide", 2, L"ABCD", (const char *)NULL, 'X', 'Y');
    CHECK(r > 0 && strcmp(buf, "[hello][hel][abcd  ][wide][AB][(null)][  X][Y  ]") == 0,
          "strings narrow: got '%s'", buf);

    r = ms__snwprintf(wbuf, 256, L"[%s][%.3s][%hs][%.*hs][%d][%#x][%.2f]",
                      L"hello", L"hello", "narrow", 3, "abcdef", -99, 0x2a, 3.14159);
    CHECK(r > 0 && wcscmp(wbuf, L"[hello][hel][narrow][abc][-99][0x2a][3.14]") == 0,
          "strings wide: len=%d", r);

    /* Floating-point parity: %f, %e, %g, %a, special values, rounding, # flag */
    r = ms_snprintf(buf, sizeof(buf), "%.2f|%.0f|%#.0f|%.2f|%.2f|%.6f|%.2f",
                    0.0, -0.0, 5.0, 0.005, 0.004, 0.005, 123.456);
    CHECK(r > 0 && strcmp(buf, "0.00|-0|5.|0.01|0.00|0.005000|123.46") == 0,
          "float fixed: got '%s'", buf);

    r = ms_snprintf(buf, sizeof(buf), "%g|%#g|%g|%g|%g|%g|%.3e|%.3E",
                    100.0, 100.0, 0.005, 1e-5, 1e20, 0.0, 1.5, -0.025);
    CHECK(r > 0 && strcmp(buf, "100|100.000|0.005|1e-005|1e+020|0|1.500e+000|-2.500E-002") == 0,
          "float g/e msvcrt: got '%s'", buf);

    r = call_ucrt_sprintf(2 /* O_STANDARD_SNPRINTF */, buf, sizeof(buf),
                          "%.3e|%g|%f|%f|%f|%.4a|%.0a",
                          1.5, 1e-5, INFINITY, -INFINITY, NAN, 1.5, 1.0);
    CHECK(r > 0 && strcmp(buf, "1.500e+00|1e-05|inf|-inf|nan|0x1.8000p+0|0x1p+0") == 0,
          "float ucrt: got '%s'", buf);

    /* Legacy msvcrt Inf/NaN */
    r = ms_snprintf(buf, sizeof(buf), "%.2f|%.2e", INFINITY, -INFINITY);
    CHECK(r > 0 && strcmp(buf, "1.#J|-1.#Je+000") == 0, "float msvcrt inf: got '%s'", buf);

    /* Multi-specifier > 8 pieces (BDO-style format string) */
    r = ms_snprintf(buf, sizeof(buf),
                    "id=%u pos=(%.2f,%.2f,%.2f) zone=%d name=%s flags=0x%08x hp=%d/%d",
                    1024u, 123.45, -67.89, 0.5, 42, "Velia", 0x1a2b3c4du, 950, 1000);
    CHECK(r > 0 && strcmp(buf, "id=1024 pos=(123.45,-67.89,0.50) zone=42 name=Velia flags=0x1a2b3c4d hp=950/1000") == 0,
          "multi-spec: got '%s'", buf);

    /* Truncation & NUL-termination & size queries */
    r = ms_snprintf(NULL, 0, "hello %d %.2f", 12345, 6.75);
    CHECK(r == 16, "snprintf(NULL,0) = %d, want 16", r);

    memset(buf, '#', 16);
    r = ms_snprintf(buf, 5, "abcdef");
    CHECK(r == 6 && memcmp(buf, "abcd\0#", 6) == 0, "snprintf trunc: r=%d buf='%s'", r, buf);

    memset(buf, '#', 16);
    *ms_errno() = 0;
    r = ms__snprintf(buf, 4, "abcd");
    CHECK(r == 4 && memcmp(buf, "abcd#", 5) == 0, "_snprintf exact fit: r=%d", r);

    memset(buf, '#', 16);
    *ms_errno() = 0;
    r = ms__snprintf(buf, 4, "abcde");
    CHECK(r == -1 && memcmp(buf, "abcd#", 5) == 0 && *ms_errno() == CRT_ERANGE,
          "_snprintf trunc: r=%d errno=%d", r, *ms_errno());

    memset(buf, '#', 16);
    r = ms__snprintf_s(buf, 6, CRT_TRUNCATE, "abcdefghij");
    CHECK(r == -1 && strcmp(buf, "abcde") == 0, "_snprintf_s _TRUNCATE: r=%d buf='%s'", r, buf);

    memset(buf, '#', 16);
    r = ms__snprintf_s(buf, 10, 4, "abcdefghij");
    CHECK(r == -1 && strcmp(buf, "abcd") == 0, "_snprintf_s count<size: r=%d buf='%s'", r, buf);

    /* UCRT default swprintf truncation returns -2 */
    r = call_ucrt_swprintf(0, wbuf, 4, L"abcdef");
    CHECK(r == -2 && wcscmp(wbuf, L"abc") == 0, "ucrt swprintf trunc: r=%d", r);

    /* Long > 1 KiB spill strings (inline buffer spill + count-only > 1 KiB) */
    char long_in[1200];
    memset(long_in, 'A', 1199);
    long_in[1199] = 0;
    r = ms__scprintf("pre:%s:%050d:%.400f:post", long_in, 7, 1.25);
    CHECK(r == 4 + 1199 + 1 + 50 + 1 + 402 + 5, "_scprintf long = %d", r);

    r = ms_snprintf(buf, sizeof(buf), "pre:%s:%050d:%.400f:post", long_in, 7, 1.25);
    CHECK(r == 4 + 1199 + 1 + 50 + 1 + 402 + 5 &&
          memcmp(buf, "pre:AAAA", 8) == 0 &&
          memcmp(buf + r - 5, ":post", 5) == 0 &&
          buf[r] == 0,
          "snprintf long spill: r=%d", r);

    WCHAR long_w[600];
    for (int i = 0; i < 599; i++) long_w[i] = L'W';
    long_w[599] = 0;
    r = ms__scwprintf(L"W:%s:%050d", long_w, 9);
    CHECK(r == 2 + 599 + 1 + 50, "_scwprintf long = %d", r);

    r = ms_swprintf(wbuf, L"W:%s:%050d", long_w, 9);
    CHECK(r == 2 + 599 + 1 + 50 && wbuf[0] == L'W' && wbuf[r - 1] == L'9' && wbuf[r] == 0,
          "swprintf long spill: r=%d", r);

    /* Positional _sprintf_p / _swprintf_p */
    r = ms__sprintf_p(buf, sizeof(buf), "%2$d:%1$s:%2$#x", "ok", 26);
    CHECK(r == 10 && strcmp(buf, "26:ok:0x1a") == 0, "_sprintf_p: got '%s'", buf);
    r = ms__swprintf_p(wbuf, 64, L"%2$d:%1$s", L"ok", 77);
    CHECK(r == 5 && wcscmp(wbuf, L"77:ok") == 0, "_swprintf_p: r=%d", r);

    /* %n with _set_printf_count_output */
    if (ms_set_count) {
        int prev = ms_set_count(1);
        int pos = -1;
        r = ms_snprintf(buf, sizeof(buf), "abc%d%nxyz", 42, &pos);
        ms_set_count(prev);
        CHECK(r == 8 && pos == 5 && strcmp(buf, "abc42xyz") == 0, "%%n: r=%d pos=%d buf='%s'", r, pos, buf);
    }
}

static void test_libm_parity(HMODULE ms, HMODULE uc)
{
    fn_errno_t ms_errno = (fn_errno_t)GetProcAddress(ms, "_errno");
    fn_errno_t uc_errno = (fn_errno_t)GetProcAddress(uc, "_errno");
    fn_setusermatherr_t ms_setme = (fn_setusermatherr_t)GetProcAddress(ms, "__setusermatherr");
    fn_setusermatherr_t uc_setme = (fn_setusermatherr_t)GetProcAddress(uc, "__setusermatherr");

    fn_d1_t ms_sin = (fn_d1_t)GetProcAddress(ms, "sin");
    fn_d1_t ms_cos = (fn_d1_t)GetProcAddress(ms, "cos");
    fn_d1_t ms_tan = (fn_d1_t)GetProcAddress(ms, "tan");
    fn_d1_t ms_asin = (fn_d1_t)GetProcAddress(ms, "asin");
    fn_d1_t ms_acos = (fn_d1_t)GetProcAddress(ms, "acos");
    fn_d1_t ms_atan = (fn_d1_t)GetProcAddress(ms, "atan");
    fn_d1_t ms_sinh = (fn_d1_t)GetProcAddress(ms, "sinh");
    fn_d1_t ms_cosh = (fn_d1_t)GetProcAddress(ms, "cosh");
    fn_d1_t ms_tanh = (fn_d1_t)GetProcAddress(ms, "tanh");
    fn_d1_t ms_exp = (fn_d1_t)GetProcAddress(ms, "exp");
    fn_d1_t ms_log = (fn_d1_t)GetProcAddress(ms, "log");
    fn_d1_t ms_log10 = (fn_d1_t)GetProcAddress(ms, "log10");
    fn_d1_t ms_sqrt = (fn_d1_t)GetProcAddress(ms, "sqrt");
    fn_d2_t ms_pow = (fn_d2_t)GetProcAddress(ms, "pow");
    fn_d2_t ms_atan2 = (fn_d2_t)GetProcAddress(ms, "atan2");
    fn_d2_t ms_fmod = (fn_d2_t)GetProcAddress(ms, "fmod");

    fn_d1_t uc_exp = (fn_d1_t)GetProcAddress(uc, "exp");
    fn_d2_t uc_pow = (fn_d2_t)GetProcAddress(uc, "pow");
    fn_d2_t uc_fmod = (fn_d2_t)GetProcAddress(uc, "fmod");
    fn_f1_t uc_sinf = (fn_f1_t)GetProcAddress(uc, "sinf");
    fn_f1_t uc_cosf = (fn_f1_t)GetProcAddress(uc, "cosf");
    fn_f1_t uc_tanf = (fn_f1_t)GetProcAddress(uc, "tanf");
    fn_f1_t uc_asinf = (fn_f1_t)GetProcAddress(uc, "asinf");
    fn_f1_t uc_acosf = (fn_f1_t)GetProcAddress(uc, "acosf");
    fn_f1_t uc_atanf = (fn_f1_t)GetProcAddress(uc, "atanf");
    fn_f1_t uc_expf = (fn_f1_t)GetProcAddress(uc, "expf");
    fn_f1_t uc_logf = (fn_f1_t)GetProcAddress(uc, "logf");
    fn_f1_t uc_sqrtf = (fn_f1_t)GetProcAddress(uc, "sqrtf");
    fn_f2_t uc_powf = (fn_f2_t)GetProcAddress(uc, "powf");
    fn_f2_t uc_atan2f = (fn_f2_t)GetProcAddress(uc, "atan2f");
    fn_f2_t uc_fmodf = (fn_f2_t)GetProcAddress(uc, "fmodf");
    fn_f2_t uc_hypotf = (fn_f2_t)GetProcAddress(uc, "hypotf");

    CHECK(ms_errno && uc_errno && ms_setme && ms_sin && ms_cos && ms_tan && ms_asin && ms_acos &&
          ms_atan && ms_sinh && ms_cosh && ms_tanh && ms_exp && ms_log && ms_log10 && ms_sqrt &&
          ms_pow && ms_atan2 && ms_fmod && uc_exp && uc_pow && uc_fmod &&
          uc_sinf && uc_cosf && uc_tanf && uc_asinf && uc_acosf && uc_atanf &&
          uc_expf && uc_logf && uc_sqrtf && uc_powf && uc_atan2f && uc_fmodf && uc_hypotf,
          "all libm symbols resolved");
    if (g_fail) return;

    ms_setme(test_matherr);
    if (uc_setme) uc_setme(test_matherr);

    /* 1. Normal finite fast paths MUST preserve pre-call errno and NEVER call _matherr */
    g_me_calls = 0;
    g_me_handle = 0;
    *ms_errno() = CRT_EACCES;
    CHECK(fabs(ms_sin(0.5) - 0.479425538604203) < 1e-12 && *ms_errno() == CRT_EACCES, "sin(0.5)");
    CHECK(fabs(ms_cos(0.5) - 0.8775825618903728) < 1e-12 && *ms_errno() == CRT_EACCES, "cos(0.5)");
    CHECK(fabs(ms_tan(0.5) - 0.5463024898437905) < 1e-12 && *ms_errno() == CRT_EACCES, "tan(0.5)");
    CHECK(fabs(ms_asin(0.5) - 0.5235987755982989) < 1e-12 && *ms_errno() == CRT_EACCES, "asin(0.5)");
    CHECK(fabs(ms_acos(0.5) - 1.0471975511965979) < 1e-12 && *ms_errno() == CRT_EACCES, "acos(0.5)");
    CHECK(fabs(ms_atan(1.0) - 0.7853981633974483) < 1e-12 && *ms_errno() == CRT_EACCES, "atan(1.0)");
    CHECK(fabs(ms_sinh(1.0) - 1.1752011936438014) < 1e-12 && *ms_errno() == CRT_EACCES, "sinh(1.0)");
    CHECK(fabs(ms_cosh(1.0) - 1.5430806348152437) < 1e-12 && *ms_errno() == CRT_EACCES, "cosh(1.0)");
    CHECK(fabs(ms_tanh(1.0) - 0.7615941559557649) < 1e-12 && *ms_errno() == CRT_EACCES, "tanh(1.0)");
    CHECK(fabs(ms_exp(1.0) - 2.718281828459045) < 1e-12 && *ms_errno() == CRT_EACCES, "exp(1.0)");
    CHECK(fabs(uc_exp(1.0) - 2.718281828459045) < 1e-12 && *uc_errno() == CRT_EACCES, "ucrt exp(1.0)");
    CHECK(fabs(ms_log(2.718281828459045) - 1.0) < 1e-12 && *ms_errno() == CRT_EACCES, "log(e)");
    CHECK(fabs(ms_log10(1000.0) - 3.0) < 1e-12 && *ms_errno() == CRT_EACCES, "log10(1000)");
    CHECK(fabs(ms_sqrt(9.0) - 3.0) < 1e-12 && *ms_errno() == CRT_EACCES, "sqrt(9)");
    CHECK(fabs(ms_pow(2.0, 10.0) - 1024.0) < 1e-12 && *ms_errno() == CRT_EACCES, "pow(2,10)");
    CHECK(fabs(uc_pow(0.5, 2.2) - pow(0.5, 2.2)) < 1e-12 && *uc_errno() == CRT_EACCES, "ucrt pow(0.5,2.2)");
    CHECK(fabs(ms_atan2(1.0, 1.0) - 0.7853981633974483) < 1e-12 && *ms_errno() == CRT_EACCES, "atan2(1,1)");
    CHECK(fabs(ms_fmod(5.5, 2.0) - 1.5) < 1e-12 && *ms_errno() == CRT_EACCES, "fmod(5.5,2)");
    CHECK(fabs(uc_fmod(5.5, 2.0) - 1.5) < 1e-12 && *uc_errno() == CRT_EACCES, "ucrt fmod(5.5,2)");

    CHECK(fabsf(uc_sinf(0.5f) - 0.47942554f) < 1e-6f && *uc_errno() == CRT_EACCES, "sinf(0.5)");
    CHECK(fabsf(uc_cosf(0.5f) - 0.87758256f) < 1e-6f && *uc_errno() == CRT_EACCES, "cosf(0.5)");
    CHECK(fabsf(uc_tanf(0.5f) - 0.5463025f) < 1e-6f && *uc_errno() == CRT_EACCES, "tanf(0.5)");
    CHECK(fabsf(uc_asinf(0.5f) - 0.5235988f) < 1e-6f && *uc_errno() == CRT_EACCES, "asinf(0.5)");
    CHECK(fabsf(uc_acosf(0.5f) - 1.0471976f) < 1e-6f && *uc_errno() == CRT_EACCES, "acosf(0.5)");
    CHECK(fabsf(uc_atanf(1.0f) - 0.7853982f) < 1e-6f && *uc_errno() == CRT_EACCES, "atanf(1.0)");
    CHECK(fabsf(uc_expf(1.0f) - 2.7182818f) < 1e-5f && *uc_errno() == CRT_EACCES, "expf(1.0)");
    CHECK(fabsf(uc_logf(1.0f)) == 0.0f && *uc_errno() == CRT_EACCES, "logf(1.0)");
    CHECK(fabsf(uc_sqrtf(16.0f) - 4.0f) < 1e-6f && *uc_errno() == CRT_EACCES, "sqrtf(16)");
    CHECK(fabsf(uc_powf(0.5f, 2.2f) - powf(0.5f, 2.2f)) < 1e-6f && *uc_errno() == CRT_EACCES, "powf(0.5,2.2)");
    CHECK(fabsf(uc_atan2f(1.0f, 1.0f) - 0.7853982f) < 1e-6f && *uc_errno() == CRT_EACCES, "atan2f(1,1)");
    CHECK(fabsf(uc_fmodf(5.5f, 2.0f) - 1.5f) < 1e-6f && *uc_errno() == CRT_EACCES, "fmodf(5.5,2)");
    CHECK(fabsf(uc_hypotf(3.0f, 4.0f) - 5.0f) < 1e-6f && *uc_errno() == CRT_EACCES, "hypotf(3,4)");
    CHECK(g_me_calls == 0, "normal finite calls must not trigger _matherr (got %d)", g_me_calls);

    /* 2. Exact zeros even when pre-call errno == ERANGE must NOT trigger _UNDERFLOW */
    *ms_errno() = CRT_ERANGE;
    CHECK(ms_sin(0.0) == 0.0 && ms_sin(-0.0) == 0.0 && signbit(ms_sin(-0.0)), "sin(+-0)");
    CHECK(ms_cos(0.0) == 1.0 && ms_tan(0.0) == 0.0 && ms_asin(0.0) == 0.0, "cos/tan/asin(0)");
    CHECK(ms_acos(1.0) == 0.0 && ms_log(1.0) == 0.0 && ms_atan2(0.0, 1.0) == 0.0, "acos(1)/log(1)/atan2(0,1)");
    CHECK(fabs(ms_atan2(1.0, 0.0) - 1.5707963267948966) < 1e-12, "atan2(1,0)");
    CHECK(ms_atan2(0.0, 0.0) == 0.0, "atan2(0,0)");
    CHECK(ms_fmod(0.0, 1.0) == 0.0, "fmod(0,1)");
    CHECK(*ms_errno() == CRT_ERANGE && g_me_calls == 0,
          "exact zeros preserve ERANGE without _matherr: errno=%d calls=%d", *ms_errno(), g_me_calls);

    /* 3. Subnormal inputs & subnormal outputs MUST preserve pre-call errno and NOT call _matherr */
    *ms_errno() = CRT_EACCES;
    double sub_exp = ms_exp(-710.0);
    CHECK(sub_exp > 0.0 && sub_exp < DBL_MIN && *ms_errno() == CRT_EACCES,
          "exp(-710) subnormal preserves errno: r=%g errno=%d", sub_exp, *ms_errno());
    float sub_expf = uc_expf(-90.0f);
    CHECK(sub_expf > 0.0f && sub_expf < FLT_MIN && *uc_errno() == CRT_EACCES,
          "expf(-90) subnormal preserves errno: r=%g errno=%d", (double)sub_expf, *uc_errno());
    double sub_pow = ms_pow(2.0, -1025.0);
    CHECK(sub_pow > 0.0 && sub_pow < DBL_MIN && *ms_errno() == CRT_EACCES,
          "pow(2,-1025) subnormal preserves errno: r=%g errno=%d", sub_pow, *ms_errno());
    double sub_sin = ms_sin(1e-310);
    CHECK(sub_sin > 0.0 && *ms_errno() == CRT_EACCES,
          "sin(1e-310) subnormal preserves errno: errno=%d", *ms_errno());
    CHECK(ms_cos(DBL_TRUE_MIN) == 1.0 && *ms_errno() == CRT_EACCES, "cos(DBL_TRUE_MIN)");
    CHECK(ms_log(DBL_TRUE_MIN) < -700.0 && *ms_errno() == CRT_EACCES, "log(DBL_TRUE_MIN)");
    CHECK(g_me_calls == 0, "subnormals must not trigger _matherr (got %d)", g_me_calls);

    /* 4. Underflow to 0.0 */
    g_me_calls = 0;
    *ms_errno() = CRT_EACCES;
    double uf = ms_exp(-1000.0);
    CHECK(uf == 0.0 && g_me_calls == 1 && g_me_last_type == 4 /* _UNDERFLOW */ && *ms_errno() == CRT_EACCES,
          "exp(-1000) underflow: r=%g calls=%d type=%d errno=%d", uf, g_me_calls, g_me_last_type, *ms_errno());

    g_me_calls = 0;
    *uc_errno() = CRT_EACCES;
    float uff = uc_expf(-120.0f);
    CHECK(uff == 0.0f && g_me_calls == 1 && g_me_last_type == 4 && *uc_errno() == CRT_EACCES,
          "expf(-120) underflow: r=%g calls=%d type=%d errno=%d", (double)uff, g_me_calls, g_me_last_type, *uc_errno());

    /* 5. Overflow to +Inf */
    g_me_calls = 0;
    *ms_errno() = 0;
    double ov = ms_exp(1000.0);
    CHECK(isinf(ov) && ov > 0 && *ms_errno() == CRT_ERANGE && g_me_calls == 1 && g_me_last_type == 3 /* _OVERFLOW */,
          "exp(1000) overflow: r=%g errno=%d type=%d", ov, *ms_errno(), g_me_last_type);

    g_me_calls = 0;
    *ms_errno() = 0;
    double ovp = ms_pow(2.0, 10000.0);
    CHECK(isinf(ovp) && ovp > 0 && *ms_errno() == CRT_ERANGE && g_me_calls == 1 && g_me_last_type == 3,
          "pow(2,10000) overflow: r=%g errno=%d type=%d", ovp, *ms_errno(), g_me_last_type);

    g_me_calls = 0;
    *uc_errno() = 0;
    float ovpf = uc_powf(2.0f, 1000.0f);
    CHECK(isinf(ovpf) && ovpf > 0 && *uc_errno() == CRT_ERANGE && g_me_calls == 1 && g_me_last_type == 3,
          "powf(2,1000) overflow: r=%g errno=%d type=%d", (double)ovpf, *uc_errno(), g_me_last_type);

    /* 6. Domain errors */
    struct { const char *label; double r; } doms[] = {
        { "sqrt(-1)", ms_sqrt(-1.0) },
        { "acos(2)",  ms_acos(2.0) },
        { "asin(2)",  ms_asin(2.0) },
        { "log(-1)",  ms_log(-1.0) },
        { "pow(-2,0.5)", ms_pow(-2.0, 0.5) },
        { "fmod(1,0)", ms_fmod(1.0, 0.0) },
        { "cos(Inf)", ms_cos(INFINITY) },
    };
    (void)doms; /* test each individually to inspect errno and _matherr */
    #define CHECK_DOM(expr, lbl) do { \
        g_me_calls = 0; *ms_errno() = 0; \
        double _r = (expr); \
        CHECK(isnan(_r) && *ms_errno() == CRT_EDOM && g_me_calls == 1 && g_me_last_type == 1, \
              "%s domain: r=%g errno=%d calls=%d type=%d", lbl, _r, *ms_errno(), g_me_calls, g_me_last_type); \
    } while (0)
    CHECK_DOM(ms_sqrt(-1.0), "sqrt(-1)");
    CHECK_DOM(ms_acos(2.0), "acos(2)");
    CHECK_DOM(ms_asin(2.0), "asin(2)");
    CHECK_DOM(ms_log(-1.0), "log(-1)");
    CHECK_DOM(ms_pow(-2.0, 0.5), "pow(-2,0.5)");
    CHECK_DOM(ms_fmod(1.0, 0.0), "fmod(1,0)");
    CHECK_DOM(ms_cos(INFINITY), "cos(Inf)");
    CHECK_DOM((double)uc_sqrtf(-1.0f), "sqrtf(-1)");
    CHECK_DOM((double)uc_acosf(2.0f), "acosf(2)");
    CHECK_DOM((double)uc_logf(-1.0f), "logf(-1)");
    CHECK_DOM((double)uc_powf(-2.0f, 0.5f), "powf(-2,0.5)");
    CHECK_DOM((double)uc_fmodf(1.0f, 0.0f), "fmodf(1,0)");

    /* 7. Singularity (_SING) */
    g_me_calls = 0; *ms_errno() = 0;
    double sg = ms_log(0.0);
    CHECK(isinf(sg) && sg < 0 && *ms_errno() == CRT_ERANGE && g_me_calls == 1 && g_me_last_type == 2 /* _SING */,
          "log(0) _SING: r=%g errno=%d type=%d", sg, *ms_errno(), g_me_last_type);

    g_me_calls = 0; *uc_errno() = 0;
    float sgf = uc_logf(0.0f);
    CHECK(isinf(sgf) && sgf < 0 && *uc_errno() == CRT_ERANGE && g_me_calls == 1 && g_me_last_type == 2,
          "logf(0) _SING: r=%g errno=%d type=%d", (double)sgf, *uc_errno(), g_me_last_type);

    /* 8. NaN EDOM on msvcrt atan/tanh/exp */
    *ms_errno() = 0;
    CHECK(isnan(ms_atan(NAN)) && *ms_errno() == CRT_EDOM, "atan(NaN) EDOM: errno=%d", *ms_errno());
    *ms_errno() = 0;
    CHECK(isnan(ms_tanh(NAN)) && *ms_errno() == CRT_EDOM, "tanh(NaN) EDOM: errno=%d", *ms_errno());
    *ms_errno() = 0;
    CHECK(isnan(ms_exp(NAN)) && *ms_errno() == CRT_EDOM, "exp(NaN) EDOM: errno=%d", *ms_errno());

    /* 9. _matherr handler returning 1 overrides retval AND restores pre-call errno! */
    g_me_calls = 0;
    g_me_handle = 1;
    g_me_override = 42.5;
    *ms_errno() = CRT_EACCES;
    double ovr = ms_acos(2.0);
    CHECK(ovr == 42.5 && *ms_errno() == CRT_EACCES && g_me_calls == 1,
          "_matherr override: r=%g errno=%d calls=%d", ovr, *ms_errno(), g_me_calls);

    /* 10. Clear handler; x64 UCRT pow(2, -1075) sets ERANGE when no handler */
    ms_setme(NULL);
    if (uc_setme) uc_setme(NULL);
#ifdef _WIN64
    *uc_errno() = 0;
    double up = uc_pow(2.0, -1075.0);
    CHECK(up == 0.0 && *uc_errno() == CRT_ERANGE, "x64 ucrt pow(2,-1075) ERANGE: r=%g errno=%d", up, *uc_errno());
#endif
}

static void run_bench(HMODULE ms, HMODULE uc)
{
    fn_snprintf_t ms_snprintf = (fn_snprintf_t)GetProcAddress(ms, "snprintf");
    fn_snwprintf_t ms__snwprintf = (fn_snwprintf_t)GetProcAddress(ms, "_snwprintf");
    fn_f1_t uc_cosf = (fn_f1_t)GetProcAddress(uc, "cosf");
    fn_f1_t uc_sinf = (fn_f1_t)GetProcAddress(uc, "sinf");
    fn_f2_t uc_atan2f = (fn_f2_t)GetProcAddress(uc, "atan2f");
    fn_f2_t uc_powf = (fn_f2_t)GetProcAddress(uc, "powf");
    fn_f1_t uc_sqrtf = (fn_f1_t)GetProcAddress(uc, "sqrtf");

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    char buf[256];
    WCHAR wbuf[256];

    const int NP = 200000;
    volatile int sink_i = 0;
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < NP; i++) {
        sink_i += ms_snprintf(buf, sizeof(buf), "obj_%d_%04x_%.2f_%s", i, i * 17, (double)i * 0.125, "mesh");
    }
    QueryPerformanceCounter(&t1);
    double ms_p = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;

    QueryPerformanceCounter(&t0);
    for (int i = 0; i < NP; i++) {
        sink_i += ms__snwprintf(wbuf, 256, L"obj_%d_%04x_%.2f_%s", i, i * 17, (double)i * 0.125, L"mesh");
    }
    QueryPerformanceCounter(&t1);
    double ms_wp = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;

    const int NM = 2000000;
    volatile float sink_f = 0.0f;
    float acc = 0.0f;
    QueryPerformanceCounter(&t0);
    for (int i = 1; i <= NM; i++) {
        float x = (float)(i & 1023) * 0.003f + 0.1f;
        float y = (float)((i + 37) & 1023) * 0.003f + 0.1f;
        acc += uc_cosf(x) + uc_sinf(y) + uc_atan2f(y, x) + uc_powf(x, 2.2f) + uc_sqrtf(x);
    }
    sink_f = acc;
    QueryPerformanceCounter(&t1);
    double ms_m = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;

    printf("BENCH snprintf:  %.2f ms (%.1f ns/call) sink=%d\n", ms_p, ms_p * 1e6 / NP, (int)sink_i);
    printf("BENCH snwprintf: %.2f ms (%.1f ns/call)\n", ms_wp, ms_wp * 1e6 / NP);
    printf("BENCH libm(5x):  %.2f ms (%.1f ns/5calls) sink=%.3f\n", ms_m, ms_m * 1e6 / NM, (double)sink_f);
}

int main(int argc, char **argv)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms != NULL && uc != NULL, "LoadLibrary msvcrt/ucrtbase");
    if (g_fail) return 1;

    if (argc > 1 && strcmp(argv[1], "bench") == 0) {
        run_bench(ms, uc);
        return 0;
    }

    test_printf_parity(ms, uc);
    test_libm_parity(ms, uc);

    if (g_fail) {
        fprintf(stderr, "TEST_BDO_CRT_PERF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_BDO_CRT_PERF_1440 OK\n");
    return 0;
}
