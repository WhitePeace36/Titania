/*
 * The C runtime's numbers and short strings (msvcrt.dll and ucrtbase.dll), each compared with a second, plain
 * calculation in this file:
 *   print    %f %e %g of exact, tied, huge, tiny and random doubles with both roundings and msvcrt.dll's 17 digits,
 *            and what they cost: the digits worked out (TITANIA_TEST_HOOKS=1), not the time
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <float.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c) && ++fails <= 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static HMODULE dll[2];   /* 0: ucrtbase.dll, 1: msvcrt.dll */
static const char *const dll_name[2] = { "ucrtbase", "msvcrt" };
#define SYM(d, n) ((void *)GetProcAddress(dll[d], n))

static uint64_t bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static double dbl(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
static uint32_t bitsf(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static float flt(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
static uint64_t next_random(void) { static uint64_t r = 88172645463325252ull; r ^= r << 13; r ^= r >> 7; r ^= r << 17; return r; }

/* ================================================================== print */

/* all digits of |v|, by multiplying the mantissa, written in decimal, by 2 or 5 as often as the exponent says */
struct digits { int n, e10; char d[1200]; };   /* 0.d * 10^(e10 + 1), no zeros at the end */
static void all_digits(double v, struct digits *x)
{
    static unsigned char big[1200];             /* lowest digit first */
    uint64_t m = bits(v) & 0xFFFFFFFFFFFFFull;
    int e = (int)(bits(v) >> 52 & 0x7ff), n = 0;
    if (e) m |= 1ull << 52; else e = 1;
    e -= 1075;
    if (!m) { x->n = 1; x->e10 = 0; x->d[0] = '0'; return; }
    while (!(m & 1)) { m >>= 1; e++; }
    for (; m; m /= 10) big[n++] = (unsigned char)(m % 10);
    for (int left = e < 0 ? -e : e; left;) {
        int k = left < 6 ? left : 6;
        unsigned by = 1, carry = 0;
        for (int i = 0; i < k; i++) by *= e < 0 ? 5 : 2;
        for (int i = 0; i < n; i++) { unsigned t = big[i] * by + carry; big[i] = (unsigned char)(t % 10); carry = t / 10; }
        for (; carry; carry /= 10) big[n++] = (unsigned char)(carry % 10);
        left -= k;
    }
    x->e10 = n - 1 + (e < 0 ? e : 0);
    int low = 0;
    while (!big[low]) low++;
    x->n = n - low;
    for (int i = 0; i < x->n; i++) x->d[i] = (char)('0' + big[n - 1 - i]);
}
static void round_to(struct digits *x, int keep, int even)
{
    if (keep < 0) { x->n = 1; x->d[0] = '0'; return; }
    if (keep >= x->n) return;
    int up = x->d[keep] >= '5';
    if (even && x->d[keep] == '5') {
        int rest = 0;
        for (int i = keep + 1; i < x->n; i++) if (x->d[i] != '0') rest = 1;
        if (!rest) up = keep > 0 && (x->d[keep - 1] - '0') % 2;
    }
    x->n = keep;
    for (int i = keep - 1; up && i >= 0; i--) { if (x->d[i] == '9') x->d[i] = '0'; else { x->d[i]++; up = 0; } }
    if (up) { memmove(x->d + 1, x->d, (size_t)x->n); x->d[0] = '1'; x->n++; x->e10++; }
    while (x->n > 1 && x->d[x->n - 1] == '0') x->n--;
    if (!x->n || (x->n == 1 && x->d[0] == '0')) { x->n = 1; x->d[0] = '0'; x->e10 = 0; }
}
static char digit_of(const struct digits *x, int power) { int i = x->e10 - power; return i >= 0 && i < x->n ? x->d[i] : '0'; }
enum { UCRT, UCRT_EVEN, MSVCRT };              /* half away from zero; to even; msvcrt.dll: 17 digits first, "e+005" */
static void expected(char *out, double v, const struct digits *all, char conv, int prec, int kind)
{
    static struct digits x, y;
    x = *all;
    if (kind == MSVCRT) round_to(&x, 17, 0);
    int style = conv, places = prec, strip = 0, even = kind == UCRT_EVEN;
    if (conv == 'g') {
        int p = prec ? prec : 1;
        y = x; round_to(&y, p, even);
        style = y.e10 < -4 || y.e10 >= p ? 'e' : 'f';
        places = style == 'e' ? p - 1 : p - 1 - y.e10;
        strip = 1;
    }
    if (bits(v) >> 63) *out++ = '-';
    int first, e10 = 0;
    if (style == 'f') { round_to(&x, x.e10 + 1 + places, even); first = x.e10 > 0 ? x.e10 : 0; }
    else { round_to(&x, places + 1, even); first = e10 = x.e10; }
    int last_int = style == 'f' ? 0 : e10;
    for (int p = first; p >= last_int; p--) *out++ = digit_of(&x, p);
    char *point = out;
    *out++ = '.';
    for (int p = last_int - 1; p >= last_int - places; p--) *out++ = digit_of(&x, p);
    if (strip) while (out[-1] == '0') out--;
    if (out == point + 1) out = point;
    *out = 0;
    if (style == 'e') sprintf(out, kind == MSVCRT ? "e%c%03d" : "e%c%02d", e10 < 0 ? '-' : '+', e10 < 0 ? -e10 : e10);
}

static int (__cdecl *vsprintf_u)(uint64_t, char *, size_t, const char *, void *, va_list);
static int (__cdecl *vswprintf_u)(uint64_t, WCHAR *, size_t, const WCHAR *, void *, va_list);
static int (__cdecl *sprintf_m)(char *, const char *, ...);
static int (__cdecl *snwprintf_m)(WCHAR *, size_t, const WCHAR *, ...);
static unsigned (__cdecl *digits_made)(void);
static int print_u(uint64_t o, char *b, const char *f, ...) { va_list a; va_start(a, f); int r = vsprintf_u(o, b, 2000, f, NULL, a); va_end(a); return r; }
static int print_w(uint64_t o, WCHAR *b, const WCHAR *f, ...) { va_list a; va_start(a, f); int r = vswprintf_u(o, b, 2000, f, NULL, a); va_end(a); return r; }

static int printed;
static void check_print(double v, const struct digits *all, char conv, int prec, int kind)
{
    static char want[2100], got[2100];
    static WCHAR wide[2100];
    char f[16]; WCHAR wf[16];
    sprintf(f, "%%.%d%c", prec, conv);
    for (int i = 0; i < 16; i++) wf[i] = (WCHAR)f[i];
    expected(want, v, all, conv, prec, kind);
    unsigned before = digits_made ? digits_made() : 0;
    int n = kind == MSVCRT ? sprintf_m(got, f, v) : print_u(kind == UCRT_EVEN ? 0x20 : 0, got, f, v);
    unsigned cost = digits_made ? digits_made() - before : 0;
    printed++;
    CHECK(n == (int)strlen(want) && !strcmp(got, want), "%s of %016llx, kind %d: \"%.80s\", expected \"%.80s\"", f, (unsigned long long)bits(v), kind, got, want);
    n = kind == MSVCRT ? snwprintf_m(wide, 2000, wf, v) : print_w(kind == UCRT_EVEN ? 0x20 : 0, wide, wf, v);
    int same = n == (int)strlen(want);
    for (int i = 0; same && i <= n; i++) same = wide[i] == (WCHAR)want[i];
    CHECK(same, "wide %s of %016llx, kind %d differs", f, (unsigned long long)bits(v), kind);
    /* the zeros in front, the whole integer part, what the rounding looks at, and two blocks of nine only partly used */
    int sig = kind == MSVCRT ? 18 : conv == 'f' ? all->e10 + 2 + prec : prec + 2;
    unsigned most = (unsigned)((all->e10 < 0 ? -all->e10 : 0) + (sig > all->e10 + 1 ? sig : all->e10 + 1) + 17);
    if (conv == 'f' && kind != MSVCRT) most = (unsigned)((all->e10 > 0 ? all->e10 : 0) + prec + 2 + 17);
    CHECK(cost <= most, "%s of %016llx, kind %d: %u digits worked out, enough are %u", f, (unsigned long long)bits(v), kind, cost, most);
}
static void test_print(void)
{
    static const double some[] = {
        0.0, 0.5, 1.25, 60.0, 100.0, 1999.0, 0.25, 1.0, 1.5, 2.5, 0.125, 0.375, 0.0625, 10.0, 1e5, 1e6, 999999.5, 9.5, 99.5, 0.95, 0.995,
        9.995, 1.005, 0.045, 0.15, 0.285, 16.67, 0.1, 0.2, 0.3, 1e15, 1e16, 1e17, 1e21, 1e22, 1e23, 1e100, 1e308, DBL_MAX, DBL_MIN, 5e-324,
        2.2250738585072009e-308, 9007199254740991.0, 9007199254740992.0, 9007199254740994.0, 4503599627370495.5, 4294967296.0, 999999999.0,
        1000000000.0, 999999999999999999.0, 1e-5, 0.0001, 0.00001234, 9.9999999999999995e-8, 5e-7, 4.9999999999999998e-7, 1e-300, 1e-22,
        123456789012345678.0, 0.99999999999999989, 1.0000000000000002, 1.7976931348623155e308 };
    static const struct { char conv; int prec; } how[] = { { 'f', 0 }, { 'f', 1 }, { 'f', 2 }, { 'f', 3 }, { 'f', 6 }, { 'f', 15 }, { 'f', 20 },
        { 'e', 0 }, { 'e', 1 }, { 'e', 3 }, { 'e', 6 }, { 'e', 16 }, { 'e', 25 }, { 'g', 0 }, { 'g', 2 }, { 'g', 3 }, { 'g', 6 }, { 'g', 15 }, { 'g', 17 }, { 'g', 21 } };
    double (__cdecl *read_[2])(const char *, char **) = { SYM(0, "strtod"), SYM(1, "strtod") };
    static struct digits all;
    char b[128];

    vsprintf_u = SYM(0, "__stdio_common_vsprintf"); vswprintf_u = SYM(0, "__stdio_common_vswprintf");
    sprintf_m = SYM(1, "sprintf"); snwprintf_m = SYM(1, "_snwprintf"); digits_made = SYM(1, "TitaniaDecimalDigits");
    CHECK(vsprintf_u && vswprintf_u && sprintf_m && snwprintf_m && read_[0] && read_[1], "exports");
    if (!vsprintf_u || !vswprintf_u || !sprintf_m || !snwprintf_m || !read_[0] || !read_[1]) return;
    CHECK(digits_made != NULL, "msvcrt!TitaniaDecimalDigits is missing: older runtime, or no TITANIA_TEST_HOOKS=1");

    /* Windows 11 26100, rows p13.crt.fmt.round_legacy and round_standard */
    print_u(0, b, "%.0f %.0f %.0f %.1f", 0.5, 1.5, 2.5, 0.25); CHECK(!strcmp(b, "1 2 3 0.3"), "legacy rounding: %s", b);
    print_u(0x20, b, "%.0f %.0f %.0f %.1f", 0.5, 1.5, 2.5, 0.25); CHECK(!strcmp(b, "0 2 2 0.2"), "standard rounding: %s", b);
    print_u(0, b, "%+#.0f|%08.2f|%-8.1f|% g|%#g|%#.3g|%E", 2.0, -1.5, 0.5, 100.0, 100.0, 1e10, 0.5);
    CHECK(!strcmp(b, "+2.|-0001.50|0.5     | 100|100.000|1.00e+10|5.000000E-01"), "flags: %s", b);

    /* round numbers are the usual ones: a few digits, not all 767 */
    static const double round_[] = { 0.5, 1.25, 60.0, 100.0, 1999.0, 0.25, 1.0 };
    for (int i = 0; digits_made && i < 7; i++) for (int k = 0; k < 3; k++) {
        static const char *const f[] = { "%f", "%g", "%e" };
        unsigned before = digits_made();
        print_u(0, b, f[k], round_[i]);
        CHECK(digits_made() - before <= 18 && digits_made() != before, "%s of %g: %u digits worked out", f[k], round_[i], digits_made() - before);
    }

    int table = (int)(sizeof some / sizeof *some);
    for (int i = 0; i < table + 740; i++) {
        double v;
        int left = i - table;
        if (left < 0) v = some[i];
        else if (left < 60) v = left < 30 ? dbl((uint64_t)(left * 70 + 1) << 52) : dbl(1ull << (left - 30));       /* 2^n, denormals too */
        else if (left < 260) v = (double)(2 * ((left - 60) / 10) + 1) / (double)(1 << ((left - 60) % 10 + 1));    /* ties: odd / 2^k */
        else if (left < 300) v = 9007199254740992.0 + (left - 280);
        else if (left < 360) v = dbl(next_random() & 0x7fefffffffffffffull);                                       /* the whole range */
        else v = dbl((next_random() & (0xFFFFFFFFFFFFFull << (left % 53) & 0xFFFFFFFFFFFFFull)) | (uint64_t)(1023 - 50 + next_random() % 100) << 52);
        if (i % 3 == 2) v = -v;
        all_digits(v, &all);
        for (int k = 0; k < (int)(sizeof how / sizeof *how); k++)
            for (int kind = UCRT; kind <= MSVCRT; kind++) check_print(v, &all, how[k].conv, how[k].prec, kind);
        for (int d = 0; d < 2; d++) {                                                                              /* and back */
            char *end;
            if (d) sprintf_m(b, "%.17g", v); else print_u(0, b, "%.17g", v);
            double r = read_[d](b, &end);
            CHECK(bits(r) == bits(v) && !*end, "%s!strtod(\"%s\") is %016llx, printed was %016llx", dll_name[d], b, (unsigned long long)bits(r), (unsigned long long)bits(v));
        }
    }
    /* every digit there is, and zeros behind them */
    static const double whole[] = { 5e-324, 2.2250738585072009e-308, DBL_MAX, 0.1, 0.5, 100.0 };
    for (int i = 0; i < 6; i++) {
        all_digits(whole[i], &all);
        for (int kind = UCRT; kind <= MSVCRT; kind++) { check_print(whole[i], &all, 'f', 1100, kind); check_print(whole[i], &all, 'e', 800, kind); check_print(whole[i], &all, 'g', 1000, kind); }
    }
    CHECK(printed > 40000, "%d conversions", printed);
}

int main(void)
{
    dll[0] = LoadLibraryA("ucrtbase.dll"); dll[1] = LoadLibraryA("msvcrt.dll");
    if (!dll[0] || !dll[1]) { printf("FAIL: no C runtime\n"); return 1; }
    test_print();
    if (fails) printf("%d checks failed\n", fails); else printf("TEST_CRT_NUMBERS_1440 OK\n");
    return fails != 0;
}
