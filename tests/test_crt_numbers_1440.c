/*
 * The C runtime's numbers and short strings (msvcrt.dll and ucrtbase.dll), each compared with a second, plain
 * calculation in this file:
 *   print    %f %e %g of exact, tied, huge, tiny and random doubles with both roundings and msvcrt.dll's 17 digits,
 *            and what they cost: the digits worked out (TITANIA_TEST_HOOKS=1), not the time
 *   strings  compares and searches of every length to 80 with a difference at every place, before an unreadable page
 *   math     rounding, square roots, fmin, fabs and others by their bits, with errno, _matherr and the status flags
 *   locale   the decimal point of wide and narrow text where it is not ASCII, and what strtod, wcstod and scanf read back
 *   read     long numbers, how far strtod and wcstod look, scanf's locale and its rounding
 *   recorded what Windows 11 26100 answered where no calculation helps: the locales' signs, scanf's text and errno, the
 *            status flags, _gcvt, msvcirt's streams (win-26100-q1440, run 18, the rows of sweep221 named there)
 *   control  the rounding modes, the readers' too, and denormals while the program has its exceptions unmasked (last: a
 *            runtime that raises one there ends the program)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <float.h>
#include <locale.h>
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

/* ================================================================== strings */

static unsigned unit(const volatile void *p, size_t i, int wide)
{
    const volatile unsigned char *c = p;
    return wide ? c[2 * i] | (unsigned)c[2 * i + 1] << 8 : c[i];
}
static unsigned low(unsigned c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
/* the plain loop: the difference of the first two characters that differ */
static int plain_cmp(const void *a, const void *b, size_t n, int wide, int string, int fold)
{
    for (size_t i = 0; i < n; i++) {
        unsigned x = unit(a, i, wide), y = unit(b, i, wide);
        if (fold) { x = low(x); y = low(y); }
        if (x != y) return (int)x - (int)y;
        if (string && !x) return 0;
    }
    return 0;
}
static const void *plain_find(const void *s, unsigned c, size_t n, int wide, int string, int last)
{
    const char *found = NULL;
    for (size_t i = 0; i < n; i++) {
        unsigned x = unit(s, i, wide);
        if (x == c) { found = (const char *)s + (i << wide); if (!last) return found; }
        if (string && !x) break;
    }
    return found;
}
static int sign(int r) { return (r > 0) - (r < 0); }
static BYTE *guarded(void)                      /* three pages that can be used, between unreadable ones */
{
    BYTE *p = VirtualAlloc(NULL, 5 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!p || !VirtualProtect(p, 4096, PAGE_NOACCESS, &old) || !VirtualProtect(p + 4 * 4096, 4096, PAGE_NOACCESS, &old)) { printf("FAIL: no pages\n"); ExitProcess(1); }
    return p + 4096;
}
enum { AREA = 3 * 4096 };

typedef int (__cdecl *cmp_t)(const void *, const void *);
typedef int (__cdecl *ncmp_t)(const void *, const void *, size_t);
typedef void *(__cdecl *chr_t)(const void *, int);
typedef void *(__cdecl *mchr_t)(const void *, int, size_t);
typedef size_t (__cdecl *len_t)(const void *);
typedef size_t (__cdecl *nlen_t)(const void *, size_t);
/* result: 1: -1, 0 or 1; 0: the difference; 2: the difference in 32-bit msvcrt.dll only (recorded: strncmp);
 * 3: the difference in 64-bit programs, of which 32-bit ones check the sign only (not recorded) */
static const struct { const char *name; int wide, counted, string, fold, result; } cmps[] = {
    { "memcmp", 0, 1, 0, 0, 0 }, { "_memicmp", 0, 1, 0, 1, 0 }, { "strcmp", 0, 0, 1, 0, 1 }, { "strncmp", 0, 1, 1, 0, 2 },
    { "_stricmp", 0, 0, 1, 1, 3 }, { "_strnicmp", 0, 1, 1, 1, 3 }, { "wcscmp", 1, 0, 1, 0, 1 }, { "wcsncmp", 1, 1, 1, 0, 1 },
    { "_wcsicmp", 1, 0, 1, 1, 0 }, { "_wcsnicmp", 1, 1, 1, 1, 0 } };
static const struct { const char *name; int wide, counted, string, last; } finds[] = {
    { "memchr", 0, 1, 0, 0 }, { "strchr", 0, 0, 1, 0 }, { "strrchr", 0, 0, 1, 1 }, { "wcschr", 1, 0, 1, 0 }, { "wcsrchr", 1, 0, 1, 1 } };
static void *cmp_fn[2][10], *find_fn[2][5], *len_fn[2][4];

/* two blocks of n characters, the last one 0 for strings, that differ at place p (p == n: nowhere) */
static void check_pair(int d, const BYTE *a, const BYTE *b, size_t n, int wide, int string)
{
    for (int k = 0; k < 10; k++) {
        void *f = cmp_fn[d][k];
        if (!f || cmps[k].wide != wide || (cmps[k].string && !string)) continue;
        for (int more = 0; more <= (cmps[k].string && cmps[k].counted); more++) {      /* a count beyond the end of the string */
            size_t count = more ? 0x7fffffff : n;
            int want = plain_cmp(a, b, cmps[k].string && !cmps[k].counted ? (size_t)-1 : count, wide, cmps[k].string, cmps[k].fold);
            int r = cmps[k].counted ? ((ncmp_t)f)(a, b, count) : ((cmp_t)f)(a, b);
            int differs = cmps[k].result == 0 || (cmps[k].result == 2 && sizeof(void *) == 4 && d == 1) || (cmps[k].result == 3 && sizeof(void *) == 8);
            if (!differs) want = sign(want);
            if (cmps[k].result == 3 && sizeof(void *) == 4) r = sign(r);
            if (cmps[k].string || n <= 64) CHECK(r == want, "%s!%s of %u at %x and %x: %d, expected %d", dll_name[d], cmps[k].name, (unsigned)n, (unsigned)(ULONG_PTR)a & 4095, (unsigned)(ULONG_PTR)b & 4095, r, want);
            else CHECK(sign(r) == sign(want), "%s!%s of %u: %d, expected sign %d", dll_name[d], cmps[k].name, (unsigned)n, r, sign(want));
        }
    }
}
static void check_finds(int d, const BYTE *s, size_t n, unsigned c, int wide, int string)
{
    for (int k = 0; k < 5; k++) {
        void *f = find_fn[d][k];
        if (!f || finds[k].wide != wide || (finds[k].string && !string)) continue;
        const void *want = plain_find(s, c, finds[k].string ? (size_t)-1 : n, wide, finds[k].string, finds[k].last);
        int arg = wide ? (int)c : (int)(c | 0x5500);                                   /* only the low byte counts */
        void *r = finds[k].counted ? ((mchr_t)f)(s, arg, n) : ((chr_t)f)(s, arg);
        CHECK(r == want, "%s!%s(%x) of %u at %x: %p, expected %p", dll_name[d], finds[k].name, c, (unsigned)n, (unsigned)(ULONG_PTR)s & 4095, r, want);
        /* a count far beyond the readable memory, when the character is there */
        if (finds[k].counted && want) CHECK(((mchr_t)f)(s, arg, 100000) == want, "%s!memchr of a count too large", dll_name[d]);
    }
    len_t len = len_fn[d][2 * wide];
    nlen_t nlen = len_fn[d][2 * wide + 1];
    if (!string) return;
    size_t want = (size_t)((const BYTE *)plain_find(s, 0, (size_t)-1, wide, 1, 0) - s) >> wide;
    CHECK(len(s) == want, "%s length %u, expected %u", dll_name[d], (unsigned)len(s), (unsigned)want);
    if (nlen) CHECK(nlen(s, n) == want && nlen(s, want / 2) == want / 2 && nlen(s, 0x7fffffff) == want, "%s counted length", dll_name[d]);
}

static void *bad_address, *jump[5];
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    bad_address = (void *)e->ExceptionRecord->ExceptionInformation[1];
    __builtin_longjmp(jump, 1);
}
static __attribute__((noinline)) void *fault_of(len_t f, const void *s)
{
    void *h = AddVectoredExceptionHandler(1, on_fault);
    bad_address = NULL;
    if (!__builtin_setjmp(jump)) f(s);
    RemoveVectoredExceptionHandler(h);
    return bad_address;
}
static void test_strings(void)
{
    static const char *const len_name[] = { "strlen", "strnlen", "wcslen", "wcsnlen" };
    BYTE *A = guarded(), *B = guarded();
    for (int d = 0; d < 2; d++) {
        for (int k = 0; k < 10; k++) { cmp_fn[d][k] = SYM(d, cmps[k].name); CHECK(cmp_fn[d][k], "%s!%s", dll_name[d], cmps[k].name); }
        for (int k = 0; k < 5; k++) { find_fn[d][k] = SYM(d, finds[k].name); CHECK(find_fn[d][k], "%s!%s", dll_name[d], finds[k].name); }
        for (int k = 0; k < 4; k++) { len_fn[d][k] = SYM(d, len_name[k]); CHECK(len_fn[d][k] || k == 1 || k == 3, "%s!%s", dll_name[d], len_name[k]); }
        if (!len_fn[d][0] || !len_fn[d][2]) return;
    }
    static const unsigned change[] = { 0x01, 0x20, 0x80, 0xff };      /* the next letter, the other case, above 0x7f, all bits */
    for (int wide = 0; wide < 2; wide++) for (int n = 0; n <= 80; n++) for (int p = 0; p <= n; p++) {
        size_t bytes = (size_t)n << wide;
        /* both at the end of the last page; at two places in a page; over the end of a page; at the start of the first */
        for (int where = 0; where < 4; where++) {
            BYTE *a = where == 0 ? A + AREA - bytes : where == 1 ? A + 100 + p % 17 : where == 2 ? A + 4096 - (p + n) % 40 : A;
            BYTE *b = where == 0 ? B + AREA - bytes : where == 1 ? B + 300 + n % 19 : where == 2 ? B + 8192 - n % 50 : B + AREA - bytes;
            if (where != (n + p) % 4 && n > 20) continue;              /* one place each for the long ones */
            for (int string = 0; string < 2; string++) {
                if (string && !n) continue;
                for (int i = 0; i < n; i++) {
                    unsigned c = string && i == n - 1 ? 0 : i % 5 == 4 ? 0x0100 | '[' : (unsigned)("aZmBz"[i % 5]);
                    if (!wide) c &= 0xff;
                    unsigned c2 = i == p && !(string && i == n - 1) ? c ^ change[(n + p) % 4] : c;
                    if (wide) { memcpy(a + 2 * i, &c, 2); memcpy(b + 2 * i, &c2, 2); } else { a[i] = (BYTE)c; b[i] = (BYTE)c2; }
                }
                int d = (n + p + where) % 2;
                check_pair(d, a, b, (size_t)n, wide, string);
                check_pair(d, b, a, (size_t)n, wide, string);
                check_finds(d, a, (size_t)n, p < n ? unit(a, (size_t)p, wide) : 0x7e, wide, string);
                check_finds(d, b, (size_t)n, p < n ? unit(b, (size_t)p, wide) : 0, wide, string);
            }
        }
    }
    /* what stands behind the count or the terminator does not matter */
    memset(A, 'x', 256); memset(B, 'x', 256);
    A[40] = 'y'; A[90] = 0; B[90] = 0;
    for (int d = 0; d < 2; d++) {
        for (int n = 0; n <= 40; n++) CHECK(!((ncmp_t)cmp_fn[d][0])(A, B, (size_t)n) && !((ncmp_t)cmp_fn[d][3])(A, B, (size_t)n) && !((mchr_t)find_fn[d][0])(A, 'y', (size_t)n), "beyond %d", n);
        A[60] = B[60] = 0; A[61] = 'q';
        CHECK(((cmp_t)cmp_fn[d][2])(A + 41, B + 41) == 0 && !((chr_t)find_fn[d][2])(A, 'q'), "behind the terminator");
        A[60] = B[60] = 'x'; A[61] = 'x';
        /* a long block: the first 64 bytes and the rest */
        A[90] = 'x'; memset(A, 'x', 4000); A[3999] = 'z';
        CHECK(((mchr_t)find_fn[d][0])(A, 'z', 4000) == A + 3999 && !((mchr_t)find_fn[d][0])(A, 'z', 3999), "memchr of 4000");
        A[40] = 'y'; A[90] = 0;
    }
    /* a bad pointer: the exception names its own address */
    for (int d = 0; d < 2; d++) for (int k = 0; k < 2; k++) {
        void *at = fault_of((len_t)len_fn[d][k * 2], A + AREA + 6);
        CHECK(at == A + AREA + 6, "%s!%s of a bad pointer: address %p, expected %p", dll_name[d], len_name[k * 2], at, A + AREA + 6);
    }
}

/* ================================================================== math */

static double plain_trunc(double x)
{
    int e = (int)(bits(x) >> 52 & 0x7ff) - 1023;
    if (e >= 52) return x;                                              /* whole, infinite or NaN */
    if (e < 0) return dbl(bits(x) & 1ull << 63);
    return dbl(bits(x) & ~(0xFFFFFFFFFFFFFull >> e));
}
static double step(double t, double x) { return x < 0 ? t - 1 : t + 1; }   /* away from zero */
static double plain(int k, double x)
{
    if (x != x) return dbl(bits(x) | 1ull << 51);                       /* quiet, the same payload */
    double t = plain_trunc(x), d = x - t;
    if (t == x) return x;
    if (d < 0) d = -d;
    switch (k) {
    case 0: return x < 0 ? step(t, x) : t;                              /* floor */
    case 1: return x > 0 ? step(t, x) : t;                              /* ceil */
    case 2: return t;                                                   /* trunc */
    case 3: return d >= 0.5 ? step(t, x) : t;                           /* round */
    default: return d > 0.5 || (d == 0.5 && plain_trunc(t / 2) != t / 2) ? step(t, x) : t;   /* nearbyint: to even */
    }
}
static int matherr_calls;
static int __cdecl on_matherr(struct _exception *e)
{
    matherr_calls++;
    if (e->type != _DOMAIN || strcmp(e->name, "sqrt") || e->arg1 != -4.0) matherr_calls += 100;
    e->retval = 5.0;
    return 1;
}
static void test_math(void)
{
    static const char *const names[] = { "floor", "ceil", "trunc", "round", "nearbyint" };
    static const uint64_t some[] = {
        0, 0x3FE0000000000000ull, 0x3FF0000000000000ull, 0x3FF8000000000000ull, 0x4004000000000000ull, 0x3FDFFFFFFFFFFFFFull, 0x3FE0000000000001ull,
        0x3FEFFFFFFFFFFFFFull, 0x4330000000000000ull, 0x4330000000000001ull, 0x432FFFFFFFFFFFFFull, 0x432FFFFFFFFFFFFEull, 0x4340000000000000ull,
        0x433FFFFFFFFFFFFFull, 0x4340000000000001ull, 0x4160000000000000ull, 0x415FFFFFE0000000ull, 0x415FFFFFF0000000ull, 0x4170000000000000ull,
        1, 0x000FFFFFFFFFFFFFull, 0x0010000000000000ull, 0x36A0000000000000ull, 0x7FEFFFFFFFFFFFFFull, 0x7FF0000000000000ull,
        0x7FF8000000000000ull, 0x7FF8000012340000ull, 0x41DFFFFFFFC00000ull, 0x41EFFFFFFFF00000ull, 0x43E0000000000000ull };
    static double v[1200];
    int n = 0, tested = 0;
    for (int i = 0; i < (int)(sizeof some / sizeof *some); i++) { v[n++] = dbl(some[i]); v[n++] = dbl(some[i] | 1ull << 63); }
    for (int i = -20; i < 20; i++) v[n++] = i + 0.5;
    while (n < 1200) v[n++] = dbl((next_random() & 0x800FFFFFFFFFFFFFull) | (uint64_t)(1020 + next_random() % 60) << 52);

    for (int d = 0; d < 2; d++) {
        int *(__cdecl *errno_)(void) = SYM(d, "_errno");
        unsigned (__cdecl *status)(void) = SYM(d, "_statusfp"), (__cdecl *clear)(void) = SYM(d, "_clearfp");
        void (__cdecl *set_matherr)(int (__cdecl *)(struct _exception *)) = SYM(d, "__setusermatherr");
        CHECK(errno_ && status && clear && set_matherr, "%s: exports", dll_name[d]);
        if (!errno_ || !status || !clear || !set_matherr) continue;
        char name[16];
        for (int k = 0; k < 5; k++) {
            double (__cdecl *f)(double) = SYM(d, names[k]);
            sprintf(name, "%sf", names[k]);
            float (__cdecl *ff)(float) = SYM(d, name);
            tested += !!f + !!ff;
            *errno_() = 77;
            clear();
            for (int i = 0; i < n; i++) {
                if (f) { double r = f(v[i]); CHECK(bits(r) == bits(plain(k, v[i])), "%s!%s(%016llx) is %016llx, expected %016llx", dll_name[d], names[k], (unsigned long long)bits(v[i]), (unsigned long long)bits(r), (unsigned long long)bits(plain(k, v[i]))); }
            }
            CHECK(!(status() & (_SW_ZERODIVIDE | _SW_OVERFLOW | _SW_UNDERFLOW)), "%s!%s: status %x", dll_name[d], names[k], status());
            /* a changed value is "inexact" for the 32-bit msvcrt.dll's floor and ceil alone (sweep221 status.<dll>.<function>.1.5) */
            unsigned changed = d && sizeof(void *) == 4 ? _SW_INEXACT : 0;
            if (f) { clear(); f(3.0); unsigned whole = status(); f(-1.3); CHECK(!whole && status() == changed, "%s!%s: status %x, then %x", dll_name[d], names[k], whole, status()); }
            if (ff) { clear(); ff(3.0f); unsigned whole = status(); ff(-1.5f); CHECK(!whole && status() == changed, "%s!%s: status %x, then %x", dll_name[d], name, whole, status()); }
            for (int i = 0; ff && i < n; i++) {
                float x = (float)v[i], want = (float)plain(k, x), r = ff(x);
                CHECK(bitsf(r) == bitsf(want), "%s!%s(%08x) is %08x, expected %08x", dll_name[d], name, bitsf(x), bitsf(r), bitsf(want));
            }
            CHECK(*errno_() == 77, "%s!%s: errno %d", dll_name[d], names[k], *errno_());
        }
        double (__cdecl *root)(double) = SYM(d, "sqrt"), (__cdecl *fabs_)(double) = SYM(d, "fabs");
        double (__cdecl *min_)(double, double) = SYM(d, "fmin"), (__cdecl *max_)(double, double) = SYM(d, "fmax"), (__cdecl *copysign_)(double, double) = SYM(d, "copysign");
        float (__cdecl *rootf)(float) = SYM(d, "sqrtf"), (__cdecl *fabsf_)(float) = SYM(d, "fabsf"), (__cdecl *copysignf_)(float, float) = SYM(d, "copysignf");
        float (__cdecl *minf)(float, float) = SYM(d, "fminf"), (__cdecl *maxf)(float, float) = SYM(d, "fmaxf");
        tested += !!root + !!fabs_ + !!min_ + !!max_ + !!copysign_ + !!rootf + !!fabsf_ + !!copysignf_ + !!minf + !!maxf;
        for (int i = 0; i < n; i++) {
            double x = v[i], y = v[(i * 7 + 3) % n], r;
            float g = (float)x, h = (float)y;
            int nan = x != x || y != y, zeros = x == 0 && y == 0, nanf_ = g != g || h != h, zerosf = g == 0 && h == 0;
            if (fabs_) { r = fabs_(x); CHECK(bits(r) == (bits(x) & ~(1ull << 63)), "%s!fabs(%016llx) is %016llx", dll_name[d], (unsigned long long)bits(x), (unsigned long long)bits(r)); }
            if (fabsf_) { float q = fabsf_(g); CHECK(bitsf(q) == (bitsf(g) & 0x7fffffffu), "%s!fabsf(%08x) is %08x", dll_name[d], bitsf(g), bitsf(q)); }
            if (copysign_) { r = copysign_(x, y); CHECK(bits(r) == ((bits(x) & ~(1ull << 63)) | (bits(y) & 1ull << 63)), "%s!copysign", dll_name[d]); }
            if (copysignf_) { float q = copysignf_(g, h); CHECK(bitsf(q) == ((bitsf(g) & 0x7fffffffu) | (bitsf(h) & 0x80000000u)), "%s!copysignf", dll_name[d]); }
            if (min_ && !zeros) { r = min_(x, y); CHECK(nan ? (x != x ? y != y || r == y : r == x) : bits(r) == bits(x < y ? x : y), "%s!fmin(%g, %g) is %g", dll_name[d], x, y, r); }
            if (max_ && !zeros) { r = max_(x, y); CHECK(nan ? (x != x ? y != y || r == y : r == x) : bits(r) == bits(x > y ? x : y), "%s!fmax(%g, %g) is %g", dll_name[d], x, y, r); }
            if (minf && !zerosf) { float q = minf(g, h); CHECK(nanf_ ? (g != g ? h != h || q == h : q == g) : bitsf(q) == bitsf(g < h ? g : h), "%s!fminf(%g, %g) is %g", dll_name[d], g, h, q); }
            if (maxf && !zerosf) { float q = maxf(g, h); CHECK(nanf_ ? (g != g ? h != h || q == h : q == g) : bitsf(q) == bitsf(g > h ? g : h), "%s!fmaxf(%g, %g) is %g", dll_name[d], g, h, q); }
        }
        if (!root) continue;
        static const uint64_t roots[][2] = { { 0x4000000000000000ull, 0x3FF6A09E667F3BCDull }, { 0x4008000000000000ull, 0x3FFBB67AE8584CAAull },
            { 0x4024000000000000ull, 0x40094C583ADA5B53ull }, { 0x3FD0000000000000ull, 0x3FE0000000000000ull }, { 0x7FEFFFFFFFFFFFFFull, 0x5FEFFFFFFFFFFFFFull },
            { 1, 0x1E60000000000000ull }, { 0, 0 }, { 1ull << 63, 1ull << 63 }, { 0x7FF0000000000000ull, 0x7FF0000000000000ull }, { 0x7FF8000012340000ull, 0x7FF8000012340000ull } };
        *errno_() = 77;
        for (int i = 0; i < 9; i++) { double r = root(dbl(roots[i][0])); CHECK(bits(r) == roots[i][1], "%s!sqrt(%016llx) is %016llx", dll_name[d], (unsigned long long)roots[i][0], (unsigned long long)bits(r)); }
        for (int i = 0; i < 500; i++) {
            double w = (double)(next_random() & 0x3ffffff), r = root(w * w);
            CHECK(r == w, "%s!sqrt(%.0f squared) is %.17g", dll_name[d], w, r);
            float g = flt((uint32_t)(next_random() % 0x7f800000u)), want = (float)root(g);
            if (rootf) { float q = rootf(g); CHECK(bitsf(q) == bitsf(want), "%s!sqrtf(%08x) is %08x, expected %08x", dll_name[d], bitsf(g), bitsf(q), bitsf(want)); }
        }
        CHECK(*errno_() == 77, "%s!sqrt: errno %d", dll_name[d], *errno_());
        clear(); root(4.0); CHECK(!(status() & _SW_INEXACT), "%s!sqrt(4): status %x", dll_name[d], status());
        root(2.0); CHECK((status() & (_SW_INEXACT | _SW_INVALID)) == _SW_INEXACT, "%s!sqrt(2): status %x", dll_name[d], status());
        clear();
        double r = root(-1.0);
        CHECK(r != r && *errno_() == 33 /* EDOM */ && (status() & _SW_INVALID), "%s!sqrt(-1) is %016llx, errno %d, status %x", dll_name[d], (unsigned long long)bits(r), *errno_(), status());
        if (rootf) { *errno_() = 77; float q = rootf(-1.0f); CHECK(q != q && *errno_() == 33, "%s!sqrtf(-1): errno %d", dll_name[d], *errno_()); }
        clear();
        *errno_() = 77; matherr_calls = 0; set_matherr(on_matherr);
        r = root(-4.0);
        CHECK(r == 5.0 && matherr_calls == 1 && *errno_() == 77, "%s: _matherr for sqrt(-4): result %g, calls %d, errno %d", dll_name[d], r, matherr_calls, *errno_());
        double (__cdecl *down)(double) = SYM(d, "floor");
        down(-0.5); down(dbl(0x7FF8000000000000ull)); down(1e300);
        CHECK(matherr_calls == 1, "%s: floor called _matherr", dll_name[d]);
        set_matherr(NULL);
        long (__cdecl *lround_)(double) = SYM(d, "lround"); long long (__cdecl *llroundf_)(float) = SYM(d, "llroundf");
        if (lround_ && llroundf_) CHECK(lround_(2.5) == 3 && lround_(-2.5) == -3 && lround_(0.49999999999999994) == 0 && lround_(2147483647.5) == 0 && llroundf_(-0.5f) == -1 && llroundf_(8388609.0f) == 8388609, "%s: lround", dll_name[d]);
    }
    CHECK(tested == 28, "%d math functions found", tested);
}

/* ================================================================== locale */

static int print_lw(void *l, WCHAR *b, const WCHAR *f, ...) { va_list a; va_start(a, f); int r = vswprintf_u(0, b, 2000, f, l, a); va_end(a); return r; }
static int print_l(void *l, char *b, const char *f, ...) { va_list a; va_start(a, f); int r = vsprintf_u(0, b, 2000, f, l, a); va_end(a); return r; }
static int scan_l(int d, void *l, const char *s, const char *f, ...)
{
    int (__cdecl *u)(uint64_t, const char *, size_t, const char *, void *, va_list) = SYM(0, "__stdio_common_vsscanf");
    int (__cdecl *m)(const char *, const char *, void *, ...) = SYM(1, "_sscanf_l");
    va_list a; va_start(a, f); void *p = va_arg(a, void *), *q = va_arg(a, void *); va_end(a);
    va_start(a, f); int r = d ? m(s, f, l, p, q) : u(0, s, (size_t)-1, f, l, a); va_end(a); return r;
}
static int scan_lw(int d, void *l, const WCHAR *s, const WCHAR *f, ...)
{
    int (__cdecl *u)(uint64_t, const WCHAR *, size_t, const WCHAR *, void *, va_list) = SYM(0, "__stdio_common_vswscanf");
    int (__cdecl *m)(const WCHAR *, const WCHAR *, void *, ...) = SYM(1, "_swscanf_l");
    va_list a; va_start(a, f); void *p = va_arg(a, void *), *q = va_arg(a, void *); va_end(a);
    va_start(a, f); int r = d ? m(s, f, l, p, q) : u(0, s, (size_t)-1, f, l, a); va_end(a); return r;
}
/* each DLL's own locale; msvcrt.dll knows only the long names, and no UTF-8 */
static void *locale_of(int d, const char *name) { void *(__cdecl *create)(int, const char *) = SYM(d, "_create_locale"); return create ? create(0 /* LC_ALL */, name) : NULL; }
static void locale_free(int d, void *l) { void (__cdecl *release)(void *) = SYM(d, "_free_locale"); if (l) release(l); }

/* what printf wrote is the number again for strtod, wcstod, sscanf and swscanf of the same locale: they all take the decimal
 * point from the same place */
static void read_back(int d, void *l, const char *name, const WCHAR *wide, const char *narrow, double want)
{
    double (__cdecl *wide_to)(const WCHAR *, WCHAR **, void *) = SYM(d, "_wcstod_l"), (__cdecl *narrow_to)(const char *, char **, void *) = SYM(d, "_strtod_l");
    WCHAR *end = NULL; char *end8 = NULL;
    double v = wide_to(wide, &end, l), v8 = narrow_to(narrow, &end8, l), s = -1, s8 = -1;
    CHECK(v == want && (!want || !*end || *end == '|' || *end == ' '), "%s!_wcstod_l, %s: %g, stopped at %04x", dll_name[d], name, v, *end);
    CHECK(v8 == want && (!want || !*end8 || *end8 == '|' || *end8 == ' '), "%s!_strtod_l, %s: %s is %g, stopped at %02x", dll_name[d], name, narrow, v8, (BYTE)*end8);
    CHECK(scan_lw(d, l, wide, L"%lf", &s) == 1 && s == want, "%s!swscanf, %s: %g", dll_name[d], name, s);
    CHECK(scan_l(d, l, narrow, "%lf", &s8) == 1 && s8 == want, "%s!sscanf, %s: %s is %g", dll_name[d], name, narrow, s8);
}
static void test_locale(void)
{
    static const char *const tag[] = { "fa-IR", "ar-EG", "ar-SA", "ps-AF", "ur-IN", "de-DE", "en-US", "ar-EG", "fa-IR", "ur-IN", "de-DE" };
    /* what Windows has (sweep221 point.localeconv.*); NULL: not recorded */
    static const WCHAR *const recorded[] = { L"/", L".", NULL, NULL, NULL, L",", L".", L".", L"/", NULL, L"," };
    /* ucrtbase.dll's names: the first 7 with UTF-8; a tag takes no other code page */
    static const char *const long_name[] = { "ar-EG", "Persian_Iran.1256", "Urdu_India.1256", "de-DE" };
    /* msvcrt.dll's names of the last four */
    static const char *const old[] = { "Arabic_Egypt.1256", "Persian_Iran.1256", "Urdu_India.1256", "German_Germany.1252" };
    /* before and behind the decimal point of 1.5 */
    static const struct { const WCHAR *format, *before, *behind; } how[] = { { L"%.1f", L"1", L"5" }, { L"%e", L"1", L"500000e+00" }, { L"%G", L"1", L"5" },
        { L"%6.1f|", L"   1", L"5|" }, { L"%-6.1f|", L"1", L"5   |" }, { L"%06.1f", L"0001", L"5" }, { L"%#.0f", L"2", L"" }, { L"%.1a", L"0x1", L"8p+0" } };
    void *(__cdecl *create)(int, const char *) = SYM(0, "_create_locale");
    void (__cdecl *release)(void *) = SYM(0, "_free_locale");
    CHECK(create && release, "_create_locale");
    if (!create || !release || !vswprintf_u || !vsprintf_u) return;
    for (int i = 0; i < 11; i++) {
        char name[32]; WCHAR wtag[16], point[8] = L"", want[64], got[64]; char narrow[64], want8[128], got8[128];
        UINT cp = i < 7 ? CP_UTF8 : i < 10 ? 1256 : 1252;
        sprintf(name, i < 7 ? "%s.UTF-8" : "%s", i < 7 ? tag[i] : long_name[i - 7]); MultiByteToWideChar(CP_UTF8, 0, tag[i], -1, wtag, 16);
        void *l1 = i < 7 ? NULL : locale_of(1, old[i - 7]);
        CHECK(i < 7 || l1, "msvcrt: no locale %s", old[i - 7]);
        void *l = create(0 /* LC_ALL */, name);
        CHECK(l && GetLocaleInfoEx(wtag, LOCALE_SDECIMAL | LOCALE_NOUSEROVERRIDE, point, 8), "%s", name);
        if (!l) continue;
        CHECK(!recorded[i] || !wcscmp(point, recorded[i]), "%s: the decimal point is %04x", name, point[0]);
        for (int k = 0; k < 8; k++) {
            wcscpy(want, how[k].before); wcscat(want, point); wcscat(want, how[k].behind);
            print_lw(l, got, how[k].format, 1.5);
            CHECK(!wcscmp(got, want), "%s: wide %ls of 1.5: %04x %04x %04x %04x, the point is %04x", tag[i], how[k].format, got[0], got[1], got[2], got[3], point[0]);
            WideCharToMultiByte(CP_UTF8, 0, how[k].format, -1, narrow, 64, NULL, NULL);
            print_l(l, got8, narrow, 1.5);
            double value = k == 6 ? 2.0 : 1.5;
            read_back(0, l, name, got, got8, value);
            if (l1) read_back(1, l1, old[i - 7], got, got8, k == 7 ? 0.0 : value);   /* no hexadecimal numbers in msvcrt.dll */
            if (strchr(narrow, '6')) continue;                          /* a width counts bytes there */
            WideCharToMultiByte(cp, 0, want, -1, want8, 128, NULL, NULL);
            CHECK(!strcmp(got8, want8), "%s: %s of 1.5 is %s, expected %s", tag[i], narrow, got8, want8);
        }
        release(l);
        locale_free(1, l1);
    }
}

/* ================================================================== read */

static BYTE *beyond; static volatile LONG looked_beyond;      /* an unreadable page, readable from the first look at it */
static LONG CALLBACK on_look(EXCEPTION_POINTERS *e)
{
    DWORD was;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (BYTE *)e->ExceptionRecord->ExceptionInformation[1] - beyond >= 4096u) return EXCEPTION_CONTINUE_SEARCH;
    looked_beyond++;
    return VirtualProtect(beyond, 4096, PAGE_READWRITE, &was) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static void test_read(void)
{
    static const char *const odd[] = { "nan(abc)x", "nan(", "nan(a b)", "NAN(snan)", "-nan(ind)", "infinityx", "-inf", "infinit", "0x1.8p+1z", "0x", "0x.p1", "0xg", " \t\v\r\n+1e5e", "1e+", "1e+5+5",
        ".5.5", "-.e1", ".", "+", "", "1.5;2", "1_000", "+-1", "- 1", "1d5", "1.5\xe9", "(1)", "1 2" };
    static char text[8000]; static WCHAR wtext[8000];
    static const char *const german[] = { "de-DE", "German_Germany.1252" };
    BYTE *page = VirtualAlloc(NULL, 2 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *veh = AddVectoredExceptionHandler(1, on_look);
    beyond = page + 4096;
    for (int d = 0; d < 2; d++) {
        double (__cdecl *wide_to)(const WCHAR *, WCHAR **, void *) = SYM(d, "_wcstod_l"), (__cdecl *narrow_to)(const char *, char **, void *) = SYM(d, "_strtod_l");
        void *l = locale_of(d, german[d]);
        CHECK(l && page && veh, "%s: %s", dll_name[d], german[d]);
        if (!l || !page) continue;
        for (int g = 0; g < 2; g++) {                                   /* the "C" locale and the German one */
            void *use = g ? l : NULL; char point = g ? ',' : '.', *end; WCHAR *wend;
            /* a number of more than 4096 characters: 5000 zeros, 1 and e2 or .000...25e2 */
            for (int k = 0; k < 2; k++) {
                memset(text, '0', sizeof text); text[5000] = '1';
                if (k) text[5001] = point;
                strcpy(text + (k ? 7000 : 5001), k ? "25e2;" : "e2;");
                int n = (int)strlen(text) - 1;
                for (int i = 0; i <= n + 1; i++) wtext[i] = (WCHAR)text[i];
                double v = narrow_to(text, &end, use), w = wide_to(wtext, &wend, use);
                CHECK(v == 100 && end - text == n, "%s!_strtod_l of %d characters is %g, %d read", dll_name[d], n, v, (int)(end - text));
                CHECK(w == 100 && wend - wtext == n, "%s!_wcstod_l of %d characters is %g, %d read", dll_name[d], n, w, (int)(wend - wtext));
            }
            /* the narrow function of the "C" locale is the measure of the other three */
            for (int k = 0; k < 28; k++) {
                char *c_end;
                double want = narrow_to(odd[k], &c_end, NULL);
                strcpy(text, odd[k]); for (char *p = text; *p; p++) if (*p == '.') *p = point;
                for (int i = 0; !i || text[i - 1]; i++) wtext[i] = (BYTE)text[i];
                double v = narrow_to(text, &end, use), w = wide_to(wtext, &wend, use);
                CHECK(bits(v) == bits(want) && end - text == c_end - odd[k], "%s!_strtod_l(\"%s\") is %g, %d read, expected %g, %d", dll_name[d], text, v, (int)(end - text), want, (int)(c_end - odd[k]));
                CHECK(bits(w) == bits(want) && wend - wtext == c_end - odd[k], "%s!_wcstod_l(\"%s\") is %g, %d read, expected %g, %d", dll_name[d], text, w, (int)(wend - wtext), want, (int)(c_end - odd[k]));
            }
            /* no look at what follows the number: it cost 90 times the number itself in a long text */
            for (int wide = 0; wide < 2; wide++) {
                DWORD was;
                double v;
                sprintf(text, "1%c5 ", point);
                for (int i = 0; i < 4; i++) wtext[i] = (WCHAR)text[i];
                memcpy(beyond - (wide ? 8 : 4), wide ? (void *)wtext : (void *)text, wide ? 8 : 4);
                looked_beyond = 0;
                VirtualProtect(beyond, 4096, PAGE_NOACCESS, &was);
                v = wide ? wide_to((WCHAR *)(beyond - 8), NULL, use) : narrow_to((char *)beyond - 4, NULL, use);
                CHECK(v == 1.5 && !looked_beyond, "%s!%s reads beyond the blank behind the number (locale %d), %g", dll_name[d], wide ? "_wcstod_l" : "_strtod_l", g, v);
            }
        }
        /* scanf ends a number where strtod does: '.' is no part of it here (sweep221 scan.<dll>.<locale>._l.sscanf) */
        int n = -1; double v = -1; float f = -1;
        CHECK(scan_l(d, l, "1.5", "%lf%n", &v, &n) == 1 && v == 1 && n == 1, "%s!sscanf(1.5) in German is %g, %d read", dll_name[d], v, n);
        CHECK(scan_lw(d, l, L"1.5", L"%lf%n", &v, &n) == 1 && v == 1 && n == 1, "%s!swscanf(1.5) in German is %g, %d read", dll_name[d], v, n);
        CHECK(scan_l(d, l, "-1,57e1", "%4lf%n", &v, &n) == 1 && v == -1.5 && n == 4, "%s!sscanf(%%4lf) in German is %g, %d read", dll_name[d], v, n);
        CHECK(scan_l(d, NULL, "1,5", "%lf%n", &v, &n) == 1 && v == 1 && n == 1, "%s!sscanf(1,5) in C is %g, %d read", dll_name[d], v, n);
        CHECK(scan_lw(d, NULL, L"1.5", L"%lf%n", &v, &n) == 1 && v == 1.5 && n == 3, "%s!swscanf(1.5) in C is %g, %d read", dll_name[d], v, n);
        /* just below the middle of two floats, which is the double next to it: rounded once */
        CHECK(scan_l(d, NULL, "1.00000017881393432617187499", "%f", &f) == 1 && bitsf(f) == 0x3f800001, "%s!sscanf(%%f) is %08x", dll_name[d], bitsf(f));
        /* scanf's numbers of every length around the room it has for them: zeros and 25e-1, 1 and as many zeros as its exponent takes away */
        for (int k = 0; k < 2; k++) for (int zeros = 1; zeros < 5000; zeros += zeros < 530 ? 1 : 1117) {
            double got[2] = { -1, -1 }, want = k ? 1 : 2.5; float gotf[2] = { -1, -1 }; int read[4] = { -1, -1, -1, -1 };
            memset(text, '0', (size_t)zeros + 1);
            if (k) text[0] = '1';
            sprintf(text + zeros + k, k ? "e-%d 7" : "25e-1 7", zeros);
            int length = (int)strcspn(text, " ");
            for (int i = 0; !i || text[i - 1]; i++) wtext[i] = (BYTE)text[i];
            scan_l(d, NULL, text, "%lf%n", &got[0], &read[0]); scan_lw(d, NULL, wtext, L"%lf%n", &got[1], &read[1]);
            scan_l(d, NULL, text, "%f%n", &gotf[0], &read[2]); scan_lw(d, NULL, wtext, L"%f%n", &gotf[1], &read[3]);
            CHECK(got[0] == want && got[1] == want && gotf[0] == want && gotf[1] == want && read[0] == length && read[1] == length && read[2] == length && read[3] == length,
                  "%s: scanf of %d characters: %g %g %g %g, %d %d %d %d read, expected %g", dll_name[d], length, got[0], got[1], gotf[0], gotf[1], read[0], read[1], read[2], read[3], want);
        }
        locale_free(d, l);
    }
    /* the current locale, a stream, and a decimal point of two bytes: whole, and only its first one */
    char *(__cdecl *set)(int, const char *) = SYM(0, "setlocale"); FILE *(__cdecl *temp)(void) = SYM(0, "tmpfile"); int (__cdecl *puts_)(const char *, FILE *) = SYM(0, "fputs");
    void (__cdecl *rewind_)(FILE *) = SYM(0, "rewind"); int (__cdecl *close_)(FILE *) = SYM(0, "fclose"), (__cdecl *scan)(uint64_t, FILE *, const char *, void *, void *) = SYM(0, "__stdio_common_vfscanf");
    FILE *f = temp();
    CHECK(f && set(0 /* LC_ALL */, "ps-AF.UTF-8"), "a stream and ps-AF.UTF-8");   /* (fa-IR has '/' on Windows; of ps-AF nothing is recorded) */
    if (f) {
        double v[3] = { -1, -1, -1 }; void *to[3] = { &v[0], &v[1], &v[2] };
        puts_("1\xd9\xab" "5 2\xd9" "e3 4", f); rewind_(f);
        int r = scan(0, f, "%lf%lf", NULL, to), r2;
        CHECK(r == 2 && v[0] == 1.5 && v[1] == 2, "fscanf with a point of two bytes: %d, %g, %g", r, v[0], v[1]);
        to[0] = text; to[1] = &v[2];
        r2 = scan(0, f, "%s%lf", NULL, to);
        CHECK(r2 == 2 && !strcmp(text, "e3") && v[2] == 4, "fscanf behind it: %d, %s, %g", r2, text, v[2]);
        set(0, "C");
        close_(f);
    }
    RemoveVectoredExceptionHandler(veh);
}

/* ================================================================== control */

typedef double (__cdecl *fn_t)(double);
typedef float (__cdecl *fnf_t)(float);
/* a call with the argument given by its bits: 32-bit code would pass a denormal through the x87, whose store of it is an
 * underflow of the program's own, reported at the next x87 instruction (inside the function) */
#ifdef _WIN64
#define CALL(ret, f, x) ((ret (__cdecl *)(double))(f))(dbl(x))
#define CALLF(ret, f, x) ((ret (__cdecl *)(float))(f))(flt(x))
#else
#define CALL(ret, f, x) ((ret (__cdecl *)(uint64_t))(void *)(f))(x)
#define CALLF(ret, f, x) ((ret (__cdecl *)(uint32_t))(void *)(f))(x)
#endif
static void __cdecl on_invalid(const WCHAR *e, const WCHAR *f, const WCHAR *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; }
/* what strtod and scanf make of the rounding mode a program has set (sweep250 round.*); they leave its control words alone.
 * ucrtbase.dll's readers follow it: in 64-bit programs MXCSR alone counts, in 32-bit ones two words that disagree mean "cut".
 * msvcrt.dll's always give the nearest value */
static void set_words(int x87, int sse)                  /* 0 to 3: nearest, down, up, cut; -1: as it is */
{
    unsigned short w; unsigned m;
    __asm__ volatile("fnstcw %0" : "=m"(w)); if (x87 >= 0) { w = (unsigned short)((w & ~0xC00) | x87 << 10); __asm__ volatile("fldcw %0" : : "m"(w)); }
    __asm__ volatile("stmxcsr %0" : "=m"(m)); if (sse >= 0) { m = (m & ~0x6000u) | (unsigned)sse << 13; __asm__ volatile("ldmxcsr %0" : : "m"(m)); }
}
static unsigned x87_word(void) { unsigned short w; __asm__ volatile("fnstcw %0" : "=m"(w)); return w; }
static void check_read_modes(void)
{
    static const unsigned mode[] = { _RC_NEAR, _RC_DOWN, _RC_UP, _RC_CHOP };
    static const struct { const char *text; uint64_t v[4]; uint32_t f[4]; } num[] = {
        { "0.1", { 0x3FB999999999999Aull, 0x3FB9999999999999ull, 0x3FB999999999999Aull, 0x3FB9999999999999ull }, { 0x3DCCCCCD, 0x3DCCCCCC, 0x3DCCCCCD, 0x3DCCCCCC } },
        { "0.3", { 0x3FD3333333333333ull, 0x3FD3333333333333ull, 0x3FD3333333333334ull, 0x3FD3333333333333ull }, { 0x3E99999A, 0x3E999999, 0x3E99999A, 0x3E999999 } },
        { "-0.1", { 0xBFB999999999999Aull, 0xBFB999999999999Aull, 0xBFB9999999999999ull, 0xBFB9999999999999ull }, { 0xBDCCCCCD, 0xBDCCCCCD, 0xBDCCCCCC, 0xBDCCCCCC } } };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 3; i++) for (int m = 0; m < 4; m++) for (int how = 0; how < 3; how++) {     /* both, the x87 word alone, MXCSR alone */
        unsigned (__cdecl *control)(unsigned, unsigned) = SYM(d, "_controlfp");
        double (__cdecl *to)(const char *, char **) = SYM(d, "strtod"), (__cdecl *wto)(const WCHAR *, WCHAR **) = SYM(d, "wcstod"), (__cdecl *ato)(const char *) = SYM(d, "atof"), (__cdecl *wato)(const WCHAR *) = SYM(d, "_wtof");
        float (__cdecl *tof)(const char *, char **) = SYM(0, "strtof"), (__cdecl *wtof_)(const WCHAR *, WCHAR **) = SYM(0, "wcstof");
        const char *t = num[i].text; WCHAR w[8]; volatile double v[6] = { 0 }; volatile float f[4] = { 0 };
        for (int k = 0; !k || t[k - 1]; k++) w[k] = (BYTE)t[k];
        int in_ucrt = !how ? m : sizeof(void *) == 4 ? (m ? 3 : 0) : how == 2 ? m : 0, in = d ? 0 : in_ucrt;
        if (how) set_words(how == 1 ? m : -1, how == 2 ? m : -1); else control(mode[m], _MCW_RC);
        unsigned before = control(0, 0), x87 = x87_word();
        v[0] = to(t, NULL); v[1] = wto(w, NULL); v[2] = ato(t); v[3] = wato(w);
        f[0] = tof(t, NULL); f[1] = wtof_(w, NULL);
        scan_l(d, NULL, t, "%lf", (void *)&v[4], NULL); scan_lw(d, NULL, w, L"%lf", (void *)&v[5], NULL); scan_l(d, NULL, t, "%f", (void *)&f[2], NULL); scan_lw(d, NULL, w, L"%f", (void *)&f[3], NULL);
        unsigned after = control(0, 0), x87_after = x87_word();
        if (how) set_words(0, 0); else control(_RC_NEAR, _MCW_RC);
        CHECK(before == after && x87 == x87_after, "%s, rounding mode %d: control word %x, then %x, x87 %x, then %x", dll_name[d], m, before, after, x87, x87_after);
        for (int k = 0; k < 6; k++) CHECK(bits(v[k]) == num[i].v[in], "%s, rounding mode %d (%d): reader %d of %s: %016llx, expected %016llx", dll_name[d], m, how, k, t, (unsigned long long)bits(v[k]), (unsigned long long)num[i].v[in]);
        for (int k = 0; k < 4; k++) { int w4 = k < 2 ? in_ucrt : in; CHECK(bitsf(f[k]) == num[i].f[w4], "%s, rounding mode %d (%d): float reader %d of %s: %08x, expected %08x", dll_name[d], m, how, k, t, bitsf(f[k]), num[i].f[w4]); }   /* (strtof is ucrtbase's) */
    }
    /* msvcrt.dll's _atodbl, _atoldbl and __STRINGTOLD and ucrtbase.dll's _atoldbl do not follow the mode that _controlfp sets (never:
     * MXCSR alone in a 64-bit program, both words alike in a 32-bit one), ucrtbase.dll's _atodbl and _atoflt do (sweep280
     * round.<dll>._atodbl_and_others.*). Every other pair is not recorded, as Titania always had it: MXCSR in a 64-bit program if that
     * is not set to nearest, else the x87 word; _atoflt MXCSR */
    static const uint64_t wide[3][4] = { { 0xCCCCCCCCCCCCCCCDull, 0xCCCCCCCCCCCCCCCCull, 0xCCCCCCCCCCCCCCCDull, 0xCCCCCCCCCCCCCCCCull },
        { 0x999999999999999Aull, 0x9999999999999999ull, 0x999999999999999Aull, 0x9999999999999999ull }, { 0xCCCCCCCCCCCCCCCDull, 0xCCCCCCCCCCCCCCCDull, 0xCCCCCCCCCCCCCCCCull, 0xCCCCCCCCCCCCCCCCull } };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 3; i++) for (int x87 = 0; x87 < 4; x87++) for (int sse = 0; sse < 4; sse++) {
        int m = sizeof(void *) == 8 && sse ? sse : x87, never = (sizeof(void *) == 8 ? !x87 : x87 == sse) ? 0 : m;
        int (__cdecl *ato[4])(void *, const char *, void *) = { SYM(d, "_atodbl"), SYM(d, "_atodbl_l"), SYM(d, "_atoflt"), SYM(d, "_atoflt_l") };
        int (__cdecl *ld)(void *, const char *) = SYM(d, "_atoldbl"), (__cdecl *str)(void *, char **, const char *, int) = SYM(d, "__STRINGTOLD");
        uint64_t v[4] = { 0 }, x[2][2] = { { 0 } }; char *end;
        for (int k = 0; k < 4; k++) if (ato[k]) { set_words(x87, sse); ato[k](&v[k], num[i].text, NULL); set_words(0, 0); uint64_t w = k < 2 ? num[i].v[d ? never : m] : num[i].f[sse]; CHECK(v[k] == w, "%s, rounding modes %d and %d: %s of %s: %016llx, expected %016llx", dll_name[d], x87, sse, k < 2 ? "_atodbl" : "_atoflt", num[i].text, (unsigned long long)v[k], (unsigned long long)w); }
        set_words(x87, sse);
        if (ld) ld(x[0], num[i].text);
        if (str) str(x[1], &end, num[i].text, 0);
        set_words(0, 0);
        CHECK((!ld || x[0][0] == wide[i][never]) && (!str || x[1][0] == wide[i][never]), "%s, rounding modes %d and %d: _atoldbl of %s: %016llx, __STRINGTOLD %016llx", dll_name[d], x87, sse, num[i].text, (unsigned long long)x[0][0], (unsigned long long)x[1][0]);
    }
    /* _gcvt, _ecvt and _fcvt never follow it, and a tie goes away from zero (the same rows) */
    static const struct { double v; int digits; const char *gcvt, *ecvt, *fcvt; int point_e, point_f; } tie[] = {
        { 0.25, 1, "0.3", "3", "3", 0, 0 }, { 0.35, 1, "0.3", "3", "3", 0, 0 }, { 0.125, 2, "0.13", "13", "13", 0, 0 }, { -0.25, 1, "-0.3", "3", "3", 0, 0 }, { 2.5, 1, "3", "3", "25", 1, 1 } };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 5; i++) for (int m = 0; m < 4; m++) {
        char *(__cdecl *g)(double, int, char *) = SYM(d, "_gcvt"), *(__cdecl *e)(double, int, int *, int *) = SYM(d, "_ecvt"), *(__cdecl *f)(double, int, int *, int *) = SYM(d, "_fcvt");
        char a[40], b[40] = "", c[40] = ""; const char *r; int point[2] = { -9, -9 }, minus[2] = { -9, -9 };
        set_words(m, m);
        g(tie[i].v, tie[i].digits, a);
        if ((r = e(tie[i].v, tie[i].digits, &point[0], &minus[0]))) strcpy(b, r);
        if ((r = f(tie[i].v, tie[i].digits, &point[1], &minus[1]))) strcpy(c, r);
        set_words(0, 0);
        CHECK(!strcmp(a, tie[i].gcvt) && !strcmp(b, tie[i].ecvt) && !strcmp(c, tie[i].fcvt) && point[0] == tie[i].point_e && point[1] == tie[i].point_f && minus[0] == (i == 3) && minus[1] == (i == 3),
              "%s, rounding mode %d: _gcvt(%g, %d) is %s, _ecvt %s (%d,%d), _fcvt %s (%d,%d)", dll_name[d], m, tie[i].v, tie[i].digits, a, b, point[0], minus[0], c, point[1], minus[1]);
    }
}
/* modf and modff against the plain calculation; x64 msvcrt.dll's modf(-1) has no sign (Win11 26100), and ntdll's _wcsicmp */
static void check_modf(void)
{
    static const double x[] = { 0.0, 0.25, 0.999, 1.0, 1.5, 7.0, 7.75, 8388607.5, 8388609.0, 4503599627370495.5, 1e30, 1e-40, 1e-320 };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 13; i++) for (int neg = 0; neg < 2; neg++) {
        double (__cdecl *f)(double, double *) = SYM(d, "modf"); float (__cdecl *ff)(float, float *) = SYM(0, "modff");
        double v = neg ? -x[i] : x[i], whole = -5, part = f(v, &whole), w = plain_trunc(v);
        int bare = d && sizeof(void *) == 8 && x[i] >= 1;
        CHECK(bits(whole) == bits(copysign(w, v)) && bits(part) == bits(bare ? v - w : copysign(v - w, v)), "%s!modf(%g): %g and %g", dll_name[d], v, whole, part);
        float vf = (float)v, wholef = -5, partf = ff(vf, &wholef), wf = (float)plain_trunc(vf);
        CHECK(bitsf(wholef) == bitsf(copysignf(wf, vf)) && bitsf(partf) == bitsf(copysignf(vf - wf, vf)), "ucrtbase!modff(%g): %g and %g", vf, wholef, partf);
        if (i) continue;
        v = neg ? -INFINITY : INFINITY; part = f(v, &whole); partf = ff((float)v, &wholef);
        CHECK(whole == v && part == 0 && !signbit(part) == !neg && wholef == (float)v && partf == 0 && !signbit(partf) == !neg, "%s!modf(%g): %g and %g, modff %g and %g", dll_name[d], v, whole, part, wholef, partf);
        part = f(NAN, &whole); partf = ff(NAN, &wholef);
        CHECK(part != part && whole != whole && partf != partf && wholef != wholef, "%s!modf(NaN): %g and %g", dll_name[d], whole, part);
    }
    int (__cdecl *icmp)(const WCHAR *, const WCHAR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "_wcsicmp"), (__cdecl *nicmp)(const WCHAR *, const WCHAR *, size_t) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "_wcsnicmp");
    BYTE *A = guarded(), *B = guarded();
    for (int n = 0; n <= 40; n++) for (int p = 0; p <= n; p++) for (int by = 0; by < 2; by++) {
        WCHAR *a = (WCHAR *)(A + AREA - by * 7) - n - 1, *b = (WCHAR *)(B + AREA) - n - 1;
        for (int i = 0; i < n; i++) { WCHAR c = L"aZ[`\xe4"[i % 5], c2 = i % 5 < 2 ? c ^ 0x20 : c; if (i == p) c2 ^= p % 2 ? 0x101 : 0x20; memcpy(a + i, &c, 2); memcpy(b + i, &c2, 2); }
        memset(a + n, 0, 2); memset(b + n, 0, 2);
        int want = plain_cmp(a, b, (size_t)n + 1, 1, 1, 1);
        CHECK(icmp(a, b) == want && icmp(b, a) == -want && nicmp(a, b, (size_t)-1) == want && nicmp(a, b, (size_t)n) == want && nicmp(a, b, (size_t)p) == plain_cmp(a, b, (size_t)p, 1, 1, 1), "ntdll!_wcsicmp of %d, %d: %d, expected %d", n, p, icmp(a, b), want);
    }
}
static void test_control(void)
{
    static const char *const names[] = { "floor", "ceil", "trunc", "round", "nearbyint" };
    static const unsigned mode[] = { _RC_NEAR, _RC_DOWN, _RC_UP, _RC_CHOP };
    static const int rounds_as[] = { 4, 0, 1, 2 };                      /* nearbyint follows the mode, the others do not */
    static const float x[] = { 0.0f, -0.0f, 0.25f, -0.25f, 0.5f, -0.5f, 0.75f, -0.75f, 1.5f, -1.5f, 2.5f, -2.5f, 2.75f, -2.75f, 3.0f, 8388607.5f, -8388607.5f, 1e30f };
    static const char *const longs[] = { "lround", "lroundf", "llround", "llroundf" };
    char name[16];
    /* _wcsicmp folds 16 bytes at once: letters that differ behind the terminator, and a real difference before it */
    for (int d = 0; d < 2; d++) {
        int (__cdecl *icmp)(const WCHAR *, const WCHAR *) = SYM(d, "_wcsicmp"), (__cdecl *nicmp)(const WCHAR *, const WCHAR *, size_t) = SYM(d, "_wcsnicmp");
        static const WCHAR a[] = L"Path\0abcdefghij", b[] = L"pATH\0Zyxwvutsrq", c[] = L"pATH1\0bcdefghi", e[] = L"@[`{", g[] = L"`{@[";
        CHECK(icmp && nicmp && icmp(a, b) == 0 && nicmp(a, b, 16) == 0 && icmp(a, c) == -'1' && nicmp(c, a, 16) == '1' && icmp(e, g) == '@' - '`', "%s!_wcsicmp", dll_name[d]);
        /* NULL is an invalid parameter, unless the count is 0 */
        void *(__cdecl *set_invalid)(void *) = SYM(d, "_set_invalid_parameter_handler");
        if (!nicmp || !set_invalid) continue;
        void *was = set_invalid((void *)on_invalid);
        CHECK(nicmp(NULL, a, 0) == 0 && nicmp(NULL, a, 1) == 0x7fffffff && nicmp(a, NULL, 1) == 0x7fffffff, "%s!_wcsnicmp(NULL)", dll_name[d]);
        set_invalid(was);
    }
    for (int d = 0; d < 2; d++) {
        unsigned (__cdecl *control)(unsigned, unsigned) = SYM(d, "_controlfp"), (__cdecl *status)(void) = SYM(d, "_statusfp"), (__cdecl *clear)(void) = SYM(d, "_clearfp");
        CHECK(control && status && clear, "%s: exports", dll_name[d]);
        if (!control || !status || !clear) return;
        for (int k = 0; k < 5; k++) {
            fn_t f = SYM(d, names[k]); sprintf(name, "%sf", names[k]); fnf_t ff = SYM(d, name);
            for (int m = 0; m < 4; m++) for (int i = 0; i < 18; i++) {
                volatile double r = 0; volatile float rf = 0;
                double want = plain(k == 4 ? rounds_as[m] : k, x[i]);
                control(mode[m], _MCW_RC);
                if (f) r = f(x[i]);
                if (ff) rf = ff(x[i]);
                control(_RC_NEAR, _MCW_RC);
                if (f) CHECK(bits(r) == bits(want), "%s!%s(%g) with rounding mode %d is %g", dll_name[d], names[k], x[i], m, r);
                if (ff) CHECK(bitsf(rf) == bitsf((float)want), "%s!%s(%g) with rounding mode %d is %g", dll_name[d], name, x[i], m, rf);
            }
#ifndef _WIN64
            /* a program that sets the x87 word alone: nearbyint follows that one (as Titania always had it) */
            int (__cdecl *control2)(unsigned, unsigned, unsigned *, unsigned *) = SYM(d, "__control87_2");
            for (int m = 0; f && control2 && m < 4; m++) for (int i = 0; i < 18; i++) {
                unsigned word; volatile double r;
                double want = plain(k == 4 ? rounds_as[m] : k, x[i]);
                control2(mode[m], _MCW_RC, &word, NULL);
                r = f(x[i]);
                control(_RC_NEAR, _MCW_RC);
                CHECK(bits(r) == bits(want), "%s!%s(%g) with x87 rounding mode %d is %g", dll_name[d], names[k], x[i], m, r);
            }
#endif
        }
        /* lround of a denormal leaves no trace */
        for (int k = 0; k < 4; k++) {
            void *f = SYM(d, longs[k]);
            if (!f) continue;
            clear();
            if (k & 1) CALLF(long, f, 1); else CALL(long, f, 1);
            CHECK(!status(), "%s!%s of a denormal: status %x", dll_name[d], longs[k], status());
        }
    }
    check_read_modes();
    check_modf();
    /* denormals, all but "inexact" unmasked: none of these is an underflow */
    printf("denormals with unmasked exceptions\n"); fflush(stdout);
    /* modff of one with the denormal exception itself unmasked in MXCSR: no arithmetic on it */
    for (int neg = 0; neg < 2; neg++) {
        void *f = SYM(0, "modff");
        const uint32_t tinyf = neg ? 0x80000001u : 1; uint32_t whole = 5; unsigned csr = 0x1F80 & ~0x100u, masked = 0x1F80; volatile float part;
        __asm__ volatile("ldmxcsr %0" : : "m"(csr));
#ifdef _WIN64
        part = ((float (__cdecl *)(float, void *))f)(flt(tinyf), &whole);
#else
        part = ((float (__cdecl *)(uint32_t, void *))f)(tinyf, &whole);
#endif
        __asm__ volatile("ldmxcsr %0" : : "m"(masked));
        CHECK(bitsf(part) == tinyf && whole == (neg ? 0x80000000u : 0), "modff of a denormal (%d): %08x and %08x", neg, bitsf(part), whole);
    }
    for (int d = 0; d < 2; d++) for (int neg = 0; neg < 2; neg++) {
        unsigned (__cdecl *control)(unsigned, unsigned) = SYM(d, "_controlfp"), (__cdecl *clear)(void) = SYM(d, "_clearfp");
        const uint64_t tiny = neg ? 1ull << 63 | 1 : 1; const uint32_t tinyf = neg ? 0x80000001u : 1;
        for (int k = 0; k < 5; k++) {
            fn_t f = SYM(d, names[k]); sprintf(name, "%sf", names[k]); fnf_t ff = SYM(d, name);
            volatile double r = 0; volatile float rf = 0;
            double want = plain(k, dbl(tiny));
            clear(); control(_EM_INEXACT, _MCW_EM);
            if (f) r = CALL(double, f, tiny);
            if (ff) rf = CALLF(float, ff, tinyf);
            clear(); control(_MCW_EM, _MCW_EM);
            if (f) CHECK(bits(r) == bits(want), "%s!%s of a denormal (%d) is %g", dll_name[d], names[k], neg, r);
            if (ff) CHECK(bitsf(rf) == bitsf((float)want), "%s!%s of a denormal (%d) is %g", dll_name[d], name, neg, rf);
        }
        for (int k = 0; k < 4; k++) {
            void *f = SYM(d, longs[k]);
            volatile long long r = 0;
            if (!f) continue;
            clear(); control(_EM_INEXACT, _MCW_EM);
            if (k == 0) r = CALL(long, f, tiny); else if (k == 1) r = CALLF(long, f, tinyf);
            else if (k == 2) r = CALL(long long, f, tiny); else r = CALLF(long long, f, tinyf);
            clear(); control(_MCW_EM, _MCW_EM);
            CHECK(!r, "%s!%s of a denormal is %lld", dll_name[d], longs[k], r);
        }
        fn_t root = SYM(d, "sqrt"); fnf_t rootf = SYM(d, "sqrtf");
        volatile double r = 0; volatile float rf = 0;
        if (neg || !root || !rootf) continue;
        clear(); control(_EM_INEXACT, _MCW_EM);
        r = CALL(double, root, tiny); rf = CALLF(float, rootf, tinyf);
        clear(); control(_MCW_EM, _MCW_EM);
        CHECK(bits(r) == 0x1E60000000000000ull && bitsf(rf) == 0x1A3504F3u, "%s!sqrt of a denormal is %g, sqrtf %g", dll_name[d], r, rf);
    }
}

/* ================================================================== recorded */

/* _statusfp after one call with a denormal, the negative one, 1.5, 2, 0 and a signalling NaN, and what becomes of that NaN
 * (q: a quiet one, s: as it was, -: no floating-point result), for each DLL (sweep221 status.<dll>.<function>.*).
 * 0: nothing, 1: "inexact", i: "invalid", d: the denormal flag, D: d and 1, e: d and i; NULL: Windows does not export it.
 * The x86 rows of lrint and lrintf have "invalid" for every value: from the recording program, which called them as double
 * functions and took their result from an empty x87 stack */
static const struct { const char *name, *x64[2], *x86[2]; } flags[] = {
    { "floor",      { "00000iq", "000000q" }, { "00000iq", "DD100iq" } }, { "floorf", { "00000iq", "000000q" }, { NULL, NULL } },
    { "ceil",       { "00000iq", "000000q" }, { "00000iq", "DD100iq" } }, { "ceilf",  { "00000iq", "000000s" }, { NULL, NULL } },
    { "trunc",      { "00000iq", NULL },      { "00000iq", NULL } },      { "truncf", { "00000iq", NULL },      { "00000iq", NULL } },
    { "round",      { "000000s", NULL },      { "00000iq", NULL } },      { "roundf", { "000000s", NULL },      { "00000iq", NULL } },
    { "nearbyint",  { "00000iq", NULL },      { "00000iq", NULL } },      { "nearbyintf", { "00000iq", NULL },  { "00000iq", NULL } },
    { "rint",       { "11100iq", NULL },      { "11100iq", NULL } },      { "rintf",  { "11100iq", NULL },      { "11100iq", NULL } },
    { "lrint",      { "11100i-", NULL },      { "11100i-", NULL } },      { "lrintf", { "11100i-", NULL },      { "11100i-", NULL } },
    { "fabs",       { "000000s", "00000is" }, { "dd000iq", "dd000iq" } },
    { "sqrt",       { "di1100q", "di1100q" }, { "de110iq", "de110iq" } }, { "sqrtf",  { "Di1100q", "Di1100q" }, { NULL, NULL } } };
static void check_flags(void)
{
    static const uint64_t arg[] = { 1, 1ull << 63 | 1, 0x3FF8000000000000ull, 0x4000000000000000ull, 0, 0x7FF0000000000123ull, 0xFFF0000000000123ull };
    static const uint32_t argf[] = { 1, 1u << 31 | 1, 0x3FC00000u, 0x40000000u, 0, 0x7F800123u, 0xFF800123u };
    for (int d = 0; d < 2; d++) for (int k = 0; k < (int)(sizeof flags / sizeof *flags); k++) {
        unsigned (__cdecl *status)(void) = SYM(d, "_statusfp"), (__cdecl *clear)(void) = SYM(d, "_clearfp");
        const char *name = flags[k].name, *want = sizeof(void *) == 8 ? flags[k].x64[d] : flags[k].x86[d];
        void *f = SYM(d, name);
        int is_float = name[strlen(name) - 1] == 'f';
        if (!want) continue;
        CHECK(f, "%s!%s", dll_name[d], name);
        for (int i = 0; f && i < 7; i++) {
            char c = want[i < 5 ? i : 5];
            unsigned flag = c == '1' ? _SW_INEXACT : c == 'i' ? _SW_INVALID : c == 'd' ? _SW_DENORMAL : c == 'D' ? _SW_DENORMAL | _SW_INEXACT : c == 'e' ? _SW_DENORMAL | _SW_INVALID : 0, got;
            uint64_t r = 0;
            clear();
            if (want[6] == '-') { if (is_float) CALLF(long, f, argf[i]); else CALL(long, f, arg[i]); got = status(); }
            else if (is_float) { float v = CALLF(float, f, argf[i]); got = status(); r = bitsf(v); }
            else { double v = CALL(double, f, arg[i]); got = status(); r = bits(v); }
            CHECK(got == flag, "%s!%s, argument %d: status %05x, on Windows %05x", dll_name[d], name, i, got, flag);
            if (i < 5 || want[6] == '-') continue;
            uint64_t nan = is_float ? argf[i] | (want[6] == 'q' ? 0x400000u : 0) : arg[i] | (want[6] == 'q' ? 1ull << 51 : 0);
            if (!strcmp(name, "fabs")) nan &= ~(1ull << 63);
            CHECK(r == nan, "%s!%s of a signalling NaN is %016llx, on Windows %016llx", dll_name[d], name, (unsigned long long)r, (unsigned long long)nan);
        }
    }
}
/* each reader takes the locale's own decimal point and no other (sweep221 point.localeconv.*, scan.*) */
static void check_signs(void)
{
    static const struct { int d; const char *name, *point, *thousands; } loc[] = { { 0, "C", ".", "" }, { 0, "ar-EG", ".", "," }, { 0, "fa-IR.UTF-8", "/", "," },
        { 0, "ar-EG.UTF-8", ".", "," }, { 0, "de-DE", ",", "." }, { 0, "de-DE.UTF-8", ",", "." }, { 1, "C", ".", "" }, { 1, "Arabic_Egypt.1256", ".", "," },
        { 1, "Persian_Iran.1256", "/", "," }, { 1, "German_Germany.1252", ",", "." } };
    static const char *const text[] = { "1,5", "1.5", "1/5", "1\xd9\xab" "5", "1\xd9" "5", "1?5", "1\xab" "5" };
    for (int i = 0; i < 10; i++) {
        int d = loc[i].d;
        char *(__cdecl *set)(int, const char *) = SYM(d, "setlocale"); struct lconv *(__cdecl *conv)(void) = SYM(d, "localeconv");
        double (__cdecl *to)(const char *, char **) = SYM(d, "strtod"), (__cdecl *wto)(const WCHAR *, WCHAR **) = SYM(d, "wcstod"), (__cdecl *ato)(const char *) = SYM(d, "atof"), (__cdecl *wato)(const WCHAR *) = SYM(d, "_wtof");
        CHECK(set(0, loc[i].name), "%s!setlocale(%s)", dll_name[d], loc[i].name);
        const struct lconv *c = conv();
        CHECK(!strcmp(c->decimal_point, loc[i].point) && !strcmp(c->thousands_sep, loc[i].thousands), "%s, %s: decimal point %s, thousands %s", dll_name[d], loc[i].name, c->decimal_point, c->thousands_sep);
        void *l = i % 6 ? locale_of(d, loc[i].name) : NULL;
        for (int k = 0; k < 7; k++) {
            int own = !text[k][3] && text[k][1] == loc[i].point[0], read = own ? 3 : 1, n = -1, wn = -1;
            double want = own ? 1.5 : 1, v[6]; char *e; WCHAR w[8], *we;
            for (int m = 0; !m || text[k][m - 1]; m++) w[m] = (BYTE)text[k][m];
            v[0] = to(text[k], &e); v[1] = wto(w, &we); v[2] = ato(text[k]); v[3] = wato(w); v[4] = v[5] = -1;
            scan_l(d, l, text[k], "%lf%n", &v[4], &n); scan_lw(d, l, w, L"%lf%n", &v[5], &wn);
            for (int m = 0; m < 6; m++) CHECK(v[m] == want, "%s, %s: reader %d takes text %d for %g, on Windows %g", dll_name[d], loc[i].name, m, k, v[m], want);
            CHECK(e - text[k] == read && we - w == read && n == read && wn == read, "%s, %s: of text %d %d, %d, %d and %d read, on Windows %d", dll_name[d], loc[i].name, k, (int)(e - text[k]), (int)(we - w), n, wn, read);
        }
        locale_free(d, l);
        set(0, "C");
    }
    /* ucrtbase.dll: a tag with a code page other than UTF-8 is no locale (point.localeconv.ucrtbase.fa-IR.1256, own-tests crtext.c:115) */
    char *(__cdecl *set)(int, const char *) = SYM(0, "setlocale");
    CHECK(!set(0, "fa-IR.1256") && !set(0, "fr-FR.1252") && !strcmp(set(0, NULL), "C") && !locale_of(0, "fa-IR.1256"), "ucrtbase takes fa-IR.1256");
}
/* scanf's text conversions: ucrtbase.dll makes a unit of the signed char, whatever the locale, and bytes with the current
 * locale even in the _l functions, as msvcrt.dll does; a character without bytes is nothing there and ends msvcrt.dll's scan
 * (sweep221 chars.*; how: 0 the "C" locale, 1 _l alone, 2 setlocale) */
static void check_chars(void)
{
    static const char *const german[] = { "de-DE", "German_Germany.1252" };
    static const struct { WCHAR of80, of_e9; const char *euro; int assigned; } want[2][3] = {
        { { 0xff80, 0xffe9, "", 1 }, { 0xff80, 0xffe9, "", 1 }, { 0xff80, 0xffe9, "\x80", 1 } }, { { 0x80, 0xe9, "", 0 }, { 0x20ac, 0xe9, "", 0 }, { 0x20ac, 0xe9, "\x80", 1 } } };
    for (int d = 0; d < 2; d++) for (int how = 0; how < 3; how++) {
        char *(__cdecl *set)(int, const char *) = SYM(d, "setlocale");
        void *l = how == 1 ? locale_of(d, german[d]) : NULL;
        WCHAR w[3][8]; char b[8]; int n[4] = { -1, -1, -1, -1 };
        memset(w, 0x55, sizeof w); memset(b, 0x55, sizeof b);
        if (how == 2) set(0, german[d]);
        int r = scan_l(d, l, "\x80 7", "%ls%n", w[0], &n[0]) + scan_l(d, l, "\xe9 7", "%ls%n", w[1], &n[1]) + scan_l(d, l, "\x80 7", "%S%n", w[2], &n[2]), rb = scan_lw(d, l, L"\x20ac 7", L"%hs%n", b, &n[3]);
        set(0, "C"); locale_free(d, l);
        CHECK(r == 3 && w[0][0] == want[d][how].of80 && !w[0][1] && w[1][0] == want[d][how].of_e9 && !w[1][1] && w[2][0] == want[d][how].of80 && !w[2][1] && n[0] == 1 && n[1] == 1 && n[2] == 1,
              "%s!sscanf(%%ls), locale %d: %d, %04x %04x %04x", dll_name[d], how, r, w[0][0], w[1][0], w[2][0]);
        CHECK(rb == want[d][how].assigned && !strcmp(b, want[d][how].euro) && n[3] == (rb ? 1 : -1), "%s!swscanf(%%hs), locale %d: %d, %02x, %d read", dll_name[d], how, rb, (BYTE)b[0], n[3]);
    }
    char *(__cdecl *set)(int, const char *) = SYM(0, "setlocale"); WCHAR w[8] = L""; char b[8] = "";
    set(0, "ar-EG.UTF-8");
    int r = scan_l(0, NULL, "\x80 7", "%ls", w, NULL), rb = scan_lw(0, NULL, L"\x20ac 7", L"%hs", b, NULL);
    set(0, "C");
    CHECK(r == 1 && w[0] == 0xff80 && !w[1] && rb == 1 && !strcmp(b, "\xe2\x82\xac"), "ucrtbase's sscanf(%%ls) and swscanf(%%hs) with UTF-8: %04x, %02x", w[0], (BYTE)b[0]);
}
/* values at the ends, and errno, which scanf and atof leave alone (sweep221 small.*) */
static void check_small(void)
{
    static const struct { const char *text; uint64_t value; uint32_t f, f_ms; int range, rangef; } num[] = {
        { "1.00000017881393432617187499", 0x3FF0000030000000ull, 0x3F800001, 0x3F800001, 0, 0 }, { "1.0000000596046447753906249", 0x3FF0000010000000ull, 0x3F800000, 0x3F800000, 0, 0 },
        { "1.0000000596046447753906251", 0x3FF0000010000000ull, 0x3F800001, 0x3F800000, 0, 0 }, { "1e300", 0x7E37E43C8800759Cull, 0x7F800000, 0x7F800000, 0, 34 },
        { "1e400", 0x7FF0000000000000ull, 0x7F800000, 0x7F800000, 34, 34 }, { "1e-60", 0x3379B604AAACA626ull, 0, 0, 0, 34 }, { "1e-400", 0, 0, 0, 34, 34 },
        { "1e-310", 0x000012688B70E62Bull, 0, 0, 0, 34 }, { "1e39", 0x48078287F49C4A1Dull, 0x7F800000, 0x7F800000, 0, 34 }, { "1e-40", 0x37A16C262777579Cull, 0x000116C2, 0x000116C2, 0, 0 },
        { "1.5", 0x3FF8000000000000ull, 0x3FC00000, 0x3FC00000, 0, 0 } };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 11; i++) {
        int *(__cdecl *errno_)(void) = SYM(d, "_errno");
        double (__cdecl *to)(const char *, char **) = SYM(d, "strtod"), (__cdecl *wto)(const WCHAR *, WCHAR **) = SYM(d, "wcstod"), (__cdecl *ato)(const char *) = SYM(d, "atof");
        float (__cdecl *tof)(const char *, char **) = SYM(d, "strtof");
        const char *t = num[i].text; WCHAR w[40]; double v[5] = { -1, -1, -1, -1, -1 }; float f[3] = { -1, -1, -1 }; int e[4];
        for (int m = 0; !m || t[m - 1]; m++) w[m] = (BYTE)t[m];
        *errno_() = 77;
        scan_l(d, NULL, t, "%f", &f[0], NULL); scan_lw(d, NULL, w, L"%f", &f[1], NULL); scan_l(d, NULL, t, "%lf", &v[0], NULL); scan_lw(d, NULL, w, L"%lf", &v[1], NULL); e[0] = *errno_();
        v[2] = ato(t); e[1] = *errno_();
        *errno_() = 77; v[3] = to(t, NULL); e[2] = *errno_();
        *errno_() = 77; v[4] = wto(w, NULL); e[3] = *errno_();
        CHECK(e[0] == 77 && e[1] == 77, "%s: errno is %d after scanf and %d after atof of %s", dll_name[d], e[0], e[1], t);
        CHECK(e[2] == (num[i].range ? num[i].range : 77) && e[3] == e[2], "%s: errno is %d after strtod and %d after wcstod of %s", dll_name[d], e[2], e[3], t);
        uint32_t want = d ? num[i].f_ms : num[i].f;
        CHECK(bitsf(f[0]) == want && bitsf(f[1]) == want, "%s!sscanf(%%f) of %s is %08x, swscanf's %08x, on Windows %08x", dll_name[d], t, bitsf(f[0]), bitsf(f[1]), want);
        for (int m = 0; m < 5; m++) CHECK(bits(v[m]) == num[i].value, "%s: reader %d of %s: %016llx, on Windows %016llx", dll_name[d], m, t, (unsigned long long)bits(v[m]), (unsigned long long)num[i].value);
        /* _wtof and the _l forms as atof (sweep241 errno.*) */
        double (__cdecl *wato)(const WCHAR *) = SYM(d, "_wtof"), (__cdecl *atol_)(const char *, void *) = SYM(d, "_atof_l"), (__cdecl *watol)(const WCHAR *, void *) = SYM(d, "_wtof_l");
        void *l = locale_of(d, "C"); double o[3]; int eo[3];
        *errno_() = 77; o[0] = wato(w); eo[0] = *errno_(); *errno_() = 77; o[1] = atol_(t, l); eo[1] = *errno_(); *errno_() = 77; o[2] = watol(w, l); eo[2] = *errno_();
        locale_free(d, l);
        for (int m = 0; m < 3; m++) CHECK(bits(o[m]) == num[i].value && eo[m] == 77, "%s!%s(%s): %016llx, errno %d", dll_name[d], m == 0 ? "_wtof" : m == 1 ? "_atof_l" : "_wtof_l", t, (unsigned long long)bits(o[m]), eo[m]);
        if (d || !tof) continue;                                        /* Windows' msvcrt.dll has no strtof */
        *errno_() = 77; f[2] = tof(t, NULL);
        CHECK(bitsf(f[2]) == num[i].f && *errno_() == (num[i].rangef ? num[i].rangef : 77), "ucrtbase!strtof(%s) is %08x, errno %d", t, bitsf(f[2]), *errno_());
    }
}
/* _gcvt writes every digit and closes up afterwards: what is left behind the end, and the room _gcvt_s asks for (sweep221
 * print._gcvt.*, print._gcvt_s.*); msvcirt.dll's streams write with msvcrt.dll's locale and read "1.5" up to its sign (streams.*) */
static void check_gcvt_and_streams(void)
{
    static const char *const name[2][3] = { { "C", "fa-IR.UTF-8", "de-DE" }, { "C", "Persian_Iran.1256", "German_Germany.1252" } };
    for (int d = 0; d < 2; d++) for (int i = 0; i < 3; i++) {
        char *(__cdecl *set)(int, const char *) = SYM(d, "setlocale"), *(__cdecl *gcvt_)(double, int, char *) = SYM(d, "_gcvt"); int (__cdecl *gcvt_s_)(char *, size_t, double, int) = SYM(d, "_gcvt_s");
        char b[10], want[10] = { '1', "./,"[i], '5', 0, '0', '0', 0, 0x55, 0x55, 0x55 };
        void *(__cdecl *set_invalid)(void *) = SYM(d, "_set_invalid_parameter_handler"), *was = set_invalid ? set_invalid((void *)on_invalid) : NULL;
        CHECK(set(0, name[d][i]), "%s!setlocale(%s)", dll_name[d], name[d][i]);
        memset(b, 0x55, sizeof b);
        CHECK(gcvt_(1.5, 5, b) == b && !memcmp(b, want, 10), "%s!_gcvt, %s: %02x %02x %02x %02x %02x %02x %02x %02x", dll_name[d], name[d][i], (BYTE)b[0], (BYTE)b[1], (BYTE)b[2], (BYTE)b[3], (BYTE)b[4], (BYTE)b[5], (BYTE)b[6], (BYTE)b[7]);
        for (int size = 3; size <= 9; size++) {
            if (size == 7 || size == 8) continue;                       /* not recorded */
            memset(b, 0x55, sizeof b);
            int r = gcvt_s_(b, (size_t)size, 1.5, 5);
            CHECK(size < 9 ? r == 34 && !b[0] && b[1] == 0x55 : !r && !memcmp(b, want, 10), "%s!_gcvt_s with room for %d, %s: %d, %02x %02x", dll_name[d], size, name[d][i], r, (BYTE)b[0], (BYTE)b[1]);
        }
        set(0, "C");
        /* what closing up must find: the exponent, no zeros, no digits behind the point, no point at all (sweep280 text.*._gcvt) */
        static const struct { double v; int digits; const char *text; } form[] = { { 1e10, 5, "1.e+010" }, { -1.25e-7, 6, "-1.25e-007" }, { 1.5e300, 4, "1.5e+300" }, { 1e100, 1, "1e+100" }, { 12345, 5, "12345" },
            { 100, 3, "100" }, { -0.001, 3, "-1.e-003" }, { 0, 4, "0." }, { 1.0 / 3, 6, "0.333333" } };
        for (int k = 0; k < 9; k++) {
            char g[40], g_s[40];
            CHECK(gcvt_(form[k].v, form[k].digits, g) == g && !gcvt_s_(g_s, sizeof g_s, form[k].v, form[k].digits) && !strcmp(g, form[k].text) && !strcmp(g_s, g), "%s!_gcvt(%g, %d) is %s, _gcvt_s's %s", dll_name[d], form[k].v, form[k].digits, g, g_s);
        }
        if (set_invalid) set_invalid(was);
    }
#ifdef _WIN64
#define MEMBER
#define MANGLED(x64, x86) x64
#else
#define MEMBER __attribute__((thiscall))
#define MANGLED(x64, x86) x86
#endif
    HMODULE m = LoadLibraryA("msvcirt.dll");
    void *(MEMBER *in)(void *, char *, int) = (void *)GetProcAddress(m, MANGLED("??0istrstream@@QEAA@PEAD@Z", "??0istrstream@@QAE@PAD@Z"));
    void *(MEMBER *out)(void *, char *, int, int, int) = (void *)GetProcAddress(m, MANGLED("??0ostrstream@@QEAA@PEADHH@Z", "??0ostrstream@@QAE@PADHH@Z"));
    void *(MEMBER *get)(void *, double *) = (void *)GetProcAddress(m, MANGLED("??5istream@@QEAAAEAV0@AEAN@Z", "??5istream@@QAEAAV0@AAN@Z"));
    void *(MEMBER *put)(void *, double) = (void *)GetProcAddress(m, MANGLED("??6ostream@@QEAAAEAV0@N@Z", "??6ostream@@QAEAAV0@N@Z"));
    char *(__cdecl *set)(int, const char *) = SYM(1, "setlocale");
    CHECK(in && out && get && put, "msvcirt.dll");
    static ULONGLONG object[6][64];
    static const char *const text[] = { "1,5", "1.5" };
    for (int i = 0; in && out && get && put && i < 2; i++) {
        double v[2] = { -1, -1 }; char b[40] = "", copy[4];
        set(0, i ? "German" : "C");
        for (int k = 0; k < 2; k++) { strcpy(copy, text[k]); in(object[i * 3 + k], copy, 1); get(object[i * 3 + k], &v[k]); }
        out(object[i * 3 + 2], b, 40, 2, 1); put(object[i * 3 + 2], 1.5);
        set(0, "C");
        CHECK(v[0] == 1 && v[1] == (i ? 1 : 1.5) && !strcmp(b, text[!i]), "msvcirt, %s: reads %g and %g, writes %s", i ? "German" : "C", v[0], v[1], b);
    }
}
/* a thread's own locale (_configthreadlocale) is the one its numbers follow, and the other threads keep the global one. Last:
 * the runtime's short way to the global locale is closed from here on */
static double (__cdecl *to_number)(const char *, char **);
static DWORD WINAPI read_in_thread(void *result) { *(double *)result = to_number("1,5", NULL); return 0; }
static void check_thread_locale(void)
{
    int (__cdecl *config)(int) = SYM(0, "_configthreadlocale"); char *(__cdecl *set)(int, const char *) = SYM(0, "setlocale");
    double own = -1, other = -1, scanned = -1;
    to_number = SYM(0, "strtod");
    double before = to_number("1,5", NULL);
    config(1 /* _ENABLE_PER_THREAD_LOCALE */); set(0, "de-DE");
    own = to_number("1,5", NULL); scan_l(0, NULL, "1,5", "%lf", &scanned, NULL);
    HANDLE t = CreateThread(NULL, 0, read_in_thread, &other, 0, NULL);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    config(2 /* _DISABLE_PER_THREAD_LOCALE */);
    double after = to_number("1,5", NULL);
    CHECK(before == 1 && own == 1.5 && scanned == 1.5 && other == 1 && after == 1, "a thread's own locale: %g before, %g and %g in it, %g in another thread, %g after", before, own, scanned, other, after);
}
static void test_recorded(void)
{
    check_flags();
    check_signs();
    check_chars();
    check_small();
    check_gcvt_and_streams();
    check_thread_locale();
}

int main(void)
{
    dll[0] = LoadLibraryA("ucrtbase.dll"); dll[1] = LoadLibraryA("msvcrt.dll");
    if (!dll[0] || !dll[1]) { printf("FAIL: no C runtime\n"); return 1; }
    test_print();
    test_strings();
    test_math();
    test_locale();
    test_read();
    test_recorded();
    test_control();
    if (fails) printf("%d checks failed\n", fails); else printf("TEST_CRT_NUMBERS_1440 OK\n");
    return fails != 0;
}
