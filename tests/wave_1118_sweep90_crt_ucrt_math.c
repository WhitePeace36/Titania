/* Wave 1118: sweep90 crt_ucrt_math on Windows 11 26100 terms (live oracle fuzz.crt_ucrt_math, x64 and x86). Each runtime
 * is called by name, as the oracle does:
 *   - msvcrt.dll exports no C99 <math.h>, <fenv.h> or _d* function (nearbyint, rint, lrint, fma, remquo, ...); ucrtbase does;
 *   - the UCRT's lrint family gives 0 for NaN, an infinity or a value outside the type (bug: x86 0x80000000);
 *   - the UCRT's remquo stores quotient 0 when there is none (bug: x64 left it unwritten);
 *   - msvcrt.dll: frexp(-0) +0, frexp(-Inf) the default NaN; x64 modf(-1) has a +0 fraction; ldexp(NaN) and _logb(NaN) EDOM;
 *     _logb(-Inf) -Inf (the UCRT's frexp/modf/ldexp keep the C99 results);
 *   - _snprintf_s / __stdio_common_vsnprintf_s termination: msvcrt.dll terminates the area's last character (count + 1 or
 *     the size), the UCRT the buffer's last when count does not cut; LEGACY_VSPRINTF_NULL "0xff" in 4 is 4; a failure
 *     empties the buffer; STANDARD_SNPRINTF returns the full length; msvcrt's narrow form leaves ERANGE for a cut at count;
 *   - msvcrt.dll's _s formats reject %a (EINVAL) while _snwprintf prints it; _snwprintf sets ERANGE without room for the NUL.
 */
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <math.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef void (__cdecl *iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
static void __cdecl quiet_iph(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned int line, uintptr_t r) {}

static HMODULE g_ms, g_uc;
static FARPROC sym(HMODULE m, const char *n) { return GetProcAddress(m, n); }
static int *err(HMODULE m) { return ((int *(__cdecl *)(void))(void *)sym(m, "_errno"))(); }
static uint64_t bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static double dbl(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
#define DBL_MAX_ (dbl(0x7FEFFFFFFFFFFFFFULL))
#define INF (dbl(0x7FF0000000000000ULL))
#define QNAN (dbl(0x7FF8000000000000ULL))

static void test_exports(void)
{
    static const char *const ucrt_only[] = { "nearbyint", "rint", "lrint", "llrint", "lround", "fma", "remquo", "round", "trunc",
                                             "cbrt", "hypot", "copysign", "nextafter", "logb", "ilogb", "scalbn", "nan", "erf",
                                             "fesetround", "fegetround", "feclearexcept", "_dclass", "_ldclass", "_dtest", "creal" };
    static const char *const both[] = { "_logb", "_nextafter", "_copysign", "ldexp", "frexp", "modf", "_controlfp", "floor", "pow",
                                        "_snprintf_s", "_snwprintf_s" };
    for (size_t i = 0; i < sizeof(ucrt_only) / sizeof(*ucrt_only); i++) {
        CHECK(!sym(g_ms, ucrt_only[i]), "msvcrt!%s exported", ucrt_only[i]);
        CHECK(sym(g_uc, ucrt_only[i]) != NULL, "ucrtbase!%s missing", ucrt_only[i]);
    }
    for (size_t i = 0; i < sizeof(both) / sizeof(*both); i++) CHECK(sym(g_ms, both[i]) != NULL, "msvcrt!%s missing", both[i]);
    CHECK(sym(g_uc, "ldexp") != sym(g_ms, "ldexp") && sym(g_uc, "frexp") != sym(g_ms, "frexp"), "ldexp/frexp: UCRT's own");
}

static void test_ucrt_rounding(void)
{
    long (__cdecl *lrint_)(double) = (void *)sym(g_uc, "lrint");
    long (__cdecl *lround_)(double) = (void *)sym(g_uc, "lround");
    long (__cdecl *lrintf_)(float) = (void *)sym(g_uc, "lrintf");
    long long (__cdecl *llrint_)(double) = (void *)sym(g_uc, "llrint");
    long long (__cdecl *llround_)(double) = (void *)sym(g_uc, "llround");
    long (__cdecl *lrintl_)(double) = (void *)sym(g_uc, "lrintl");
    int (__cdecl *fesetround_)(int) = (void *)sym(g_uc, "fesetround");
    if (!lrint_ || !lround_ || !lrintf_ || !llrint_ || !llround_ || !lrintl_ || !fesetround_) { CHECK(0, "ucrt rounding exports"); return; }
    /* out of range, NaN, infinities: 0 (oracle rows 036/082/100/194) */
    CHECK(lrint_(DBL_MAX_) == 0 && lrint_(-INF) == 0 && lrint_(INF) == 0 && lrint_(QNAN) == 0, "lrint out of range");
    CHECK(lrint_(dbl(0x4330000000000001ULL)) == 0 && lrint_(2147483648.0) == 0 && lrint_(-2147483649.0) == 0, "lrint beyond LONG");
    CHECK(lrintl_(DBL_MAX_) == 0 && lrintf_(3e9f) == 0 && lround_(QNAN) == 0 && lround_(2147483647.5) == 0, "lrintl/lrintf/lround");
    CHECK(llrint_(1e19) == 0 && llrint_(QNAN) == 0 && llround_(-INF) == 0, "llrint/llround out of range");
    /* in range, at the edges */
    CHECK(lrint_(2147483647.0) == 2147483647L && lrint_(-2147483648.0) == (long)0x80000000UL, "lrint LONG edges");
    CHECK(llrint_(-9223372036854775808.0) == (long long)0x8000000000000000ULL && llrint_(4503599627370497.0) == 4503599627370497LL, "llrint edges");
    CHECK(lrint_(2.5) == 2 && lrint_(-2.5) == -2 && lround_(2.5) == 3 && lround_(-2.5) == -3 && llround_(0.5) == 1, "rounding");
    CHECK(fesetround_(0x200 /* FE_UPWARD */) == 0, "fesetround");
    long up = lrint_(0.25);
    fesetround_(0);
    CHECK(up == 1, "lrint follows the rounding mode: %ld", up);
}

static void test_ucrt_remquo(void)
{
    double (__cdecl *remquo_)(double, double, int *) = (void *)sym(g_uc, "remquo");
    float (__cdecl *remquof_)(float, float, int *) = (void *)sym(g_uc, "remquof");
    if (!remquo_ || !remquof_) { CHECK(0, "remquo exports"); return; }
    int q = 0x7777;
    double r = remquo_(0.0, -QNAN, &q);
    CHECK(isnan(r) && q == 0, "remquo(0, NaN) q %d", q);
    q = 0x7777; r = remquo_(INF, 2.0, &q);
    CHECK(isnan(r) && q == 0, "remquo(Inf, 2) q %d", q);
    q = 0x7777; r = remquo_(1.0, 0.0, &q);
    CHECK(isnan(r) && q == 0, "remquo(1, 0) q %d", q);
    q = 0x7777; float rf = remquof_(1.0f, NAN, &q);
    CHECK(isnan(rf) && q == 0, "remquof(1, NaN) q %d", q);
    q = 0x7777; r = remquo_(5.0, INF, &q);
    CHECK(r == 5.0 && q == 0, "remquo(5, Inf) %g q %d", r, q);
    q = 0; r = remquo_(5.0, 3.0, &q);
    CHECK(r == -1.0 && q == 2, "remquo(5, 3) %g q %d", r, q);
}

static void test_msvcrt_misc(void)
{
    double (__cdecl *m_ldexp)(double, int) = (void *)sym(g_ms, "ldexp"), (__cdecl *u_ldexp)(double, int) = (void *)sym(g_uc, "ldexp");
    double (__cdecl *m_frexp)(double, int *) = (void *)sym(g_ms, "frexp"), (__cdecl *u_frexp)(double, int *) = (void *)sym(g_uc, "frexp");
    double (__cdecl *m_modf)(double, double *) = (void *)sym(g_ms, "modf"), (__cdecl *u_modf)(double, double *) = (void *)sym(g_uc, "modf");
    double (__cdecl *m_logb)(double) = (void *)sym(g_ms, "_logb");
    double (__cdecl *m_scalb)(double, long) = (void *)sym(g_ms, "_scalb");
    int ex;
    double ip, r;
    /* frexp: -0 -> +0, -Inf -> the default NaN (rows 039, 092); the UCRT keeps -0 */
    ex = 7; r = m_frexp(-0.0, &ex);
    CHECK(bits(r) == 0 && ex == 0, "msvcrt frexp(-0) %016llx %d", (unsigned long long)bits(r), ex);
    ex = 7; r = m_frexp(-INF, &ex);
    CHECK(bits(r) == 0xFFF8000000000000ULL && ex == -1, "msvcrt frexp(-Inf) %016llx %d", (unsigned long long)bits(r), ex);
    ex = 7; r = m_frexp(QNAN, &ex);
    CHECK(bits(r) == 0x7FF8000000000000ULL && ex == -1, "msvcrt frexp(NaN)");
    ex = 7; r = m_frexp(-2.5, &ex);
    CHECK(r == -0.625 && ex == 2, "msvcrt frexp(-2.5)");
    ex = 7; r = u_frexp(-0.0, &ex);
    CHECK(bits(r) == 0x8000000000000000ULL && ex == 0, "ucrt frexp(-0)");
    ex = 7; r = u_frexp(-INF, &ex);
    CHECK(bits(r) == 0xFFF0000000000000ULL && ex == -1, "ucrt frexp(-Inf)");
    /* modf: x64 msvcrt.dll's fraction of -1 is +0 (row 044); x86 and the UCRT keep -0 */
    ip = 9; r = m_modf(-1.0, &ip);
    CHECK(bits(r) == (sizeof(void *) == 8 ? 0 : 0x8000000000000000ULL) && ip == -1.0, "msvcrt modf(-1) %016llx", (unsigned long long)bits(r));
    ip = 9; r = m_modf(-0.0, &ip);
    CHECK(bits(r) == 0x8000000000000000ULL && bits(ip) == 0x8000000000000000ULL, "msvcrt modf(-0)");
    ip = 9; r = m_modf(-2.5, &ip);
    CHECK(r == -0.5 && ip == -2.0, "msvcrt modf(-2.5)");
    ip = 9; r = m_modf(-INF, &ip);
    CHECK(bits(r) == 0x8000000000000000ULL && ip == -INF, "msvcrt modf(-Inf)");
    ip = 9; r = u_modf(-1.0, &ip);
    CHECK(bits(r) == 0x8000000000000000ULL && ip == -1.0, "ucrt modf(-1)");
    /* ldexp/_scalb/_logb of a NaN: EDOM in msvcrt.dll (rows 139, 197); the UCRT's ldexp is quiet */
    *err(g_ms) = 0; r = m_ldexp(QNAN, 300);
    CHECK(isnan(r) && *err(g_ms) == EDOM, "msvcrt ldexp(NaN) errno %d", *err(g_ms));
    *err(g_ms) = 0; r = m_ldexp(-QNAN, -900);
    CHECK(bits(r) == 0xFFF8000000000000ULL && *err(g_ms) == EDOM, "msvcrt ldexp(-NaN)");
    if (m_scalb) { *err(g_ms) = 0; r = m_scalb(QNAN, 3); CHECK(isnan(r) && *err(g_ms) == EDOM, "msvcrt _scalb(NaN)"); }
    *err(g_ms) = 0; r = m_ldexp(1.5, 2);
    CHECK(r == 6.0 && *err(g_ms) == 0, "msvcrt ldexp(1.5, 2)");
    *err(g_uc) = 0; r = u_ldexp(QNAN, -900);
    CHECK(isnan(r) && *err(g_uc) == 0, "ucrt ldexp(NaN) errno %d", *err(g_uc));
    *err(g_ms) = 0; r = m_logb(QNAN);
    CHECK(isnan(r) && *err(g_ms) == EDOM, "msvcrt _logb(NaN) errno %d", *err(g_ms));
    *err(g_ms) = 0; r = m_logb(-INF);
    CHECK(r == -INF && *err(g_ms) == 0, "msvcrt _logb(-Inf) %g errno %d", r, *err(g_ms));
    *err(g_ms) = 0; r = m_logb(INF);
    CHECK(r == INF && *err(g_ms) == 0, "msvcrt _logb(Inf)");
    *err(g_ms) = 0; r = m_logb(0.0);
    CHECK(r == -INF && *err(g_ms) == ERANGE, "msvcrt _logb(0) errno %d", *err(g_ms));
    *err(g_ms) = 0; r = m_logb(-1.0);
    CHECK(r == 0.0 && *err(g_ms) == 0, "msvcrt _logb(-1)");
#ifdef __x86_64__
    float (__cdecl *m_logbf)(float) = (void *)sym(g_ms, "_logbf");
    if (m_logbf) {
        *err(g_ms) = 0; float rf = m_logbf(NAN);
        CHECK(isnan(rf) && *err(g_ms) == EDOM, "msvcrt _logbf(NaN) errno %d", *err(g_ms));
        *err(g_ms) = 0; rf = m_logbf(-INFINITY);
        CHECK(isinf(rf) && rf < 0 && *err(g_ms) == 0, "msvcrt _logbf(-Inf) %g", (double)rf);
        *err(g_ms) = 0; rf = m_logbf(0.0f);
        CHECK(isinf(rf) && rf < 0 && *err(g_ms) == ERANGE, "msvcrt _logbf(0) errno %d", *err(g_ms));
    }
#endif
}

/* the UCRT's __stdio_common_vsn(w)printf_s through a va_list, as its inline headers call them */
typedef int (__cdecl *uvsn_t)(unsigned long long, char *, size_t, size_t, const char *, _locale_t, va_list);
typedef int (__cdecl *uvsnw_t)(unsigned long long, wchar_t *, size_t, size_t, const wchar_t *, _locale_t, va_list);
static uvsn_t g_uvsn;
static uvsnw_t g_uvsnw;
static int u_sn(unsigned long long o, char *b, size_t n, size_t c, const char *f, ...)
{ va_list ap; va_start(ap, f); int r = g_uvsn(o, b, n, c, f, NULL, ap); va_end(ap); return r; }
static int u_snw(unsigned long long o, wchar_t *b, size_t n, size_t c, const wchar_t *f, ...)
{ va_list ap; va_start(ap, f); int r = g_uvsnw(o, b, n, c, f, NULL, ap); va_end(ap); return r; }

static void fill(char *b, wchar_t *w) { memset(b, '#', 72); for (int i = 0; i < 72; i++) w[i] = '#'; }

static void test_printf(void)
{
    int (__cdecl *m_sn)(char *, size_t, size_t, const char *, ...) = (void *)sym(g_ms, "_snprintf_s");
    int (__cdecl *m_snw)(wchar_t *, size_t, size_t, const wchar_t *, ...) = (void *)sym(g_ms, "_snwprintf_s");
    int (__cdecl *m_snwc)(wchar_t *, size_t, const wchar_t *, ...) = (void *)sym(g_ms, "_snwprintf");
    int (__cdecl *m_sprintf_s)(char *, size_t, const char *, ...) = (void *)sym(g_ms, "sprintf_s");
    g_uvsn = (uvsn_t)(void *)sym(g_uc, "__stdio_common_vsnprintf_s");
    g_uvsnw = (uvsnw_t)(void *)sym(g_uc, "__stdio_common_vsnwprintf_s");
    if (!m_sn || !m_snw || !m_snwc || !m_sprintf_s || !g_uvsn || !g_uvsnw) { CHECK(0, "printf exports"); return; }
    char nb[72];
    wchar_t wb[72];
    int r;
    /* msvcrt.dll: the area's last character is terminated (rows 031, 065, 040, 185) */
    fill(nb, wb); *err(g_ms) = 0; r = m_sn(nb, 8, _TRUNCATE, "%.0f", 2.5);
    CHECK(r == 1 && !memcmp(nb, "3\0#####\0", 8) && *err(g_ms) == 0, "msvcrt _snprintf_s TRUNC %d", r);
    fill(nb, wb); r = m_sn(nb, 4, 3, "%c", 'x');
    CHECK(r == 1 && !memcmp(nb, "x\0#\0", 4) && nb[4] == '#', "msvcrt _snprintf_s count 3 %d", r);
    fill(nb, wb); r = m_snw(wb, 8, 8, L"%d", -1);
    CHECK(r == 2 && !memcmp(wb, L"-1\0####\0", 16) && wb[8] == '#', "msvcrt _snwprintf_s count = size %d", r);
    /* a cut at count: -1; the narrow form leaves ERANGE, the wide does not (rows 004, 075; matched 029) */
    fill(nb, wb); *err(g_ms) = 0; r = m_sn(nb, 1, 0, "%lld", -1LL);
    CHECK(r == -1 && nb[0] == 0 && *err(g_ms) == ERANGE, "msvcrt _snprintf_s cut at 0: %d errno %d", r, *err(g_ms));
    fill(nb, wb); *err(g_ms) = 0; r = m_snw(wb, 4, 3, L"%.17g", 0.1);
    CHECK(r == -1 && !memcmp(wb, L"0.1\0", 8) && *err(g_ms) == 0, "msvcrt _snwprintf_s cut at 3: %d errno %d", r, *err(g_ms));
    /* too small without _TRUNCATE: invalid parameter, ERANGE, emptied */
    fill(nb, wb); *err(g_ms) = 0; r = m_sn(nb, 4, 8, "%s", "abcdef");
    CHECK(r == -1 && nb[0] == 0 && *err(g_ms) == ERANGE, "msvcrt _snprintf_s too small %d", r);
    /* msvcrt.dll's _s formats have no %a (rows 047, 111): EINVAL, the buffer emptied and terminated at count */
    fill(nb, wb); *err(g_ms) = 0; r = m_snw(wb, 4, 3, L"%a", 1.0);
    CHECK(r == -1 && *err(g_ms) == EINVAL && wb[0] == 0 && wb[1] == '#' && wb[2] == '#' && wb[3] == 0, "msvcrt _snwprintf_s %%a %d errno %d", r, *err(g_ms));
    fill(nb, wb); *err(g_ms) = 0; r = m_sn(nb, 16, _TRUNCATE, "%.3A", 0.1);
    CHECK(r == -1 && *err(g_ms) == EINVAL && nb[0] == 0, "msvcrt _snprintf_s %%A %d", r);
    fill(nb, wb); *err(g_ms) = 0; r = m_sprintf_s(nb, 16, "%a", 1.0);
    CHECK(r == -1 && *err(g_ms) == EINVAL && nb[0] == 0, "msvcrt sprintf_s %%a %d", r);
    /* _snwprintf prints %a, and with no room for the NUL sets ERANGE (rows 073, 192, 014) */
    fill(nb, wb); *err(g_ms) = 0; r = m_snwc(wb, 4, L"%.3a", 0.1);
    CHECK(r == -1 && !memcmp(wb, L"0x1.", 8) && wb[4] == '#' && *err(g_ms) == ERANGE, "msvcrt _snwprintf cut %d errno %d", r, *err(g_ms));
    fill(nb, wb); *err(g_ms) = 0; r = m_snwc(wb, 1, L"%.0f", 1.5);
    CHECK(r == 1 && wb[0] == '2' && wb[1] == '#' && *err(g_ms) == ERANGE, "msvcrt _snwprintf exact %d errno %d", r, *err(g_ms));
    fill(nb, wb); *err(g_ms) = 0; r = m_snwc(wb, 8, L"%d", 42);
    CHECK(r == 2 && !wcscmp(wb, L"42") && *err(g_ms) == 0, "msvcrt _snwprintf fits %d", r);
    /* misuse */
    *err(g_ms) = 0; r = m_sn(NULL, 4, 3, "x");
    CHECK(r == -1 && *err(g_ms) == EINVAL, "msvcrt _snprintf_s NULL buffer");
    fill(nb, wb); *err(g_ms) = 0; r = m_sn(nb, 4, 3, NULL);
    CHECK(r == -1 && *err(g_ms) == EINVAL && nb[0] == '#', "msvcrt _snprintf_s NULL format");

    /* the UCRT: LEGACY_VSPRINTF_NULL just fitting returns the length, the last character terminated (row 131) */
    fill(nb, wb); *err(g_uc) = 0; r = u_sn(1, nb, 4, _TRUNCATE, "%#x", 255);
    CHECK(r == 4 && !memcmp(nb, "0xf\0", 4) && *err(g_uc) == 0, "ucrt LEGACY_NULL fit %d", r);
    /* ... and cut: -1, buffer emptied, quietly (row 018) */
    fill(nb, wb); *err(g_uc) = 0; r = u_sn(1, nb, 8, _TRUNCATE, "%I64x", 0x123456789LL);
    CHECK(r == -1 && !memcmp(nb, "\0" "234567\0", 8) && *err(g_uc) == 0, "ucrt LEGACY_NULL cut %d errno %d", r, *err(g_uc));
    /* default, too small: emptied, the rest left as formatted, ERANGE (row 145) */
    fill(nb, wb); *err(g_uc) = 0; r = u_sn(16, nb, 8, 8, "%I64x", 0x123456789LL);
    CHECK(r == -1 && !memcmp(nb, "\0" "234567\0", 8) && *err(g_uc) == ERANGE, "ucrt too small %d errno %d", r, *err(g_uc));
    /* STANDARD_SNPRINTF: the full length (row 160) */
    fill(nb, wb); *err(g_uc) = 0; r = u_sn(2, nb, 1, 1, "%-8d|", -3);
    CHECK(r == 9 && nb[0] == 0 && *err(g_uc) == 0, "ucrt STANDARD %d errno %d", r, *err(g_uc));
    /* count not cutting: the buffer's last character terminated, also after a bad format (rows 071, 146, 147) */
    fill(nb, wb); r = u_snw(4, wb, 64, 68, L"%f", INF);
    CHECK(r == 3 && !wcscmp(wb, L"inf") && wb[4] == '#' && wb[63] == 0 && wb[64] == '#', "ucrt wide fit %d", r);
    fill(nb, wb); *err(g_uc) = 0; r = u_snw(4 | 16, wb, 64, 64, L"%5%|");
    CHECK(r == -1 && *err(g_uc) == EINVAL && wb[0] == 0 && wb[1] == '#' && wb[63] == 0, "ucrt wide bad format %d errno %d", r, *err(g_uc));
    /* count cutting: the buffer's end untouched (matched rows) */
    fill(nb, wb); r = u_sn(2, nb, 4, 3, "%lld", -1LL);
    CHECK(r == 2 && !memcmp(nb, "-1\0#", 4), "ucrt count 3 %d", r);
    fill(nb, wb); *err(g_uc) = 0; r = u_sn(16, nb, 4, 3, "%s", "abcdef");
    CHECK(r == -1 && !memcmp(nb, "abc\0", 4) && *err(g_uc) == 0, "ucrt cut at count %d", r);
    /* the UCRT keeps %a in its _s functions */
    fill(nb, wb); r = u_sn(0, nb, 64, _TRUNCATE, "%a", 1.0);
    CHECK(r > 0 && !strncmp(nb, "0x1.", 4), "ucrt %%a %d", r);
    /* misuse: nothing to do is 0; a NULL buffer or format is EINVAL */
    CHECK(u_sn(0, NULL, 0, 0, "x") == 0, "ucrt NULL/0/0");
    *err(g_uc) = 0; r = u_sn(0, NULL, 4, 3, "x");
    CHECK(r == -1 && *err(g_uc) == EINVAL, "ucrt NULL buffer %d", r);
    fill(nb, wb); *err(g_uc) = 0; r = u_sn(0, nb, 4, 3, NULL);
    CHECK(r == -1 && *err(g_uc) == EINVAL && nb[0] == '#', "ucrt NULL format %d", r);
}

int main(void)
{
    g_ms = LoadLibraryA("msvcrt.dll");
    g_uc = LoadLibraryA("ucrtbase.dll");
    if (!g_ms || !g_uc) { fprintf(stderr, "FAIL: msvcrt %p ucrtbase %p\n", (void *)g_ms, (void *)g_uc); return 1; }
    iph_t (__cdecl *set_ms)(iph_t) = (void *)sym(g_ms, "_set_invalid_parameter_handler");
    iph_t (__cdecl *set_uc)(iph_t) = (void *)sym(g_uc, "_set_invalid_parameter_handler");
    CHECK(!set_ms && set_uc, "_set_invalid_parameter_handler (ucrtbase only on Win11)");
    if (set_uc) set_uc(quiet_iph);
    test_exports();
    test_ucrt_rounding();
    test_ucrt_remquo();
    test_msvcrt_misc();
    test_printf();
    if (g_fail) { printf("WAVE_1118 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1118 OK\n");
    return 0;
}
