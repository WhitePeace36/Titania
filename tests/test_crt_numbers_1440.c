/*
 * The C runtime's numbers and short strings (msvcrt.dll and ucrtbase.dll), each compared with a second, plain
 * calculation in this file:
 *   print    %f %e %g of exact, tied, huge, tiny and random doubles with both roundings and msvcrt.dll's 17 digits,
 *            and what they cost: the digits worked out (TITANIA_TEST_HOOKS=1), not the time
 *   strings  compares and searches of every length to 80 with a difference at every place, before an unreadable page
 *   math     rounding, square roots, fmin, fabs and others by their bits, with errno, _matherr and the status flags
 *   locale   the decimal point of wide and narrow text where it is not ASCII, and what strtod, wcstod and scanf read back
 *   read     long numbers, how far strtod and wcstod look, scanf's locale and its rounding
 *   control  the rounding modes, signalling NaNs, and denormals while the program has its exceptions unmasked (last: a
 *            runtime that raises one there ends the program)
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
            /* "inexact" for a changed value from floor, ceil and trunc, not from round and nearbyint (as Titania always had it) */
            if (f) { clear(); f(3.0); unsigned whole = status(); f(-1.3); CHECK(!(whole & 31) && (status() & 31) == (k < 3 ? _SW_INEXACT : 0), "%s!%s: status %x, then %x", dll_name[d], names[k], whole, status()); }
            if (ff) { clear(); ff(3.0f); unsigned whole = status(); ff(-1.5f); CHECK(!(whole & 31) && (status() & 31) == (k < 3 ? _SW_INEXACT : 0), "%s!%s: status %x, then %x", dll_name[d], name, whole, status()); }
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
 * point from the same place (that the scanf functions follow the locale is documented, not yet recorded: question 274) */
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
    static const char *const tag[] = { "fa-IR", "ar-EG", "ar-SA", "ps-AF", "ur-IN", "de-DE", "en-US", "ar-EG", "fa-IR.1256", "ur-IN.1256", "de-DE" };   /* the first 7 with UTF-8 */
    /* msvcrt.dll's names of the last four */
    static const char *const old[] = { "Arabic_Egypt.1256", "Persian_Iran.1256", "Urdu_India.1256", "German_Germany.1252" };
    /* before and behind the decimal point of 1.5 */
    static const struct { const WCHAR *format, *before, *behind; } how[] = { { L"%.1f", L"1", L"5" }, { L"%e", L"1", L"500000e+00" }, { L"%G", L"1", L"5" },
        { L"%6.1f|", L"   1", L"5|" }, { L"%-6.1f|", L"1", L"5   |" }, { L"%06.1f", L"0001", L"5" }, { L"%#.0f", L"2", L"" }, { L"%.1a", L"0x1", L"8p+0" } };
    void *(__cdecl *create)(int, const char *) = SYM(0, "_create_locale");
    void (__cdecl *release)(void *) = SYM(0, "_free_locale");
    int beyond_ascii = 0;
    CHECK(create && release, "_create_locale");
    if (!create || !release || !vswprintf_u || !vsprintf_u) return;
    for (int i = 0; i < 11; i++) {
        char name[32]; WCHAR wtag[16], point[8] = L"", want[64], got[64]; char narrow[64], want8[128], got8[128];
        UINT cp = i < 7 ? CP_UTF8 : i < 10 ? 1256 : 1252;
        sprintf(name, i < 7 ? "%s.UTF-8" : "%s", tag[i]); MultiByteToWideChar(CP_UTF8, 0, tag[i], -1, wtag, 16);
        if (wcschr(wtag, '.')) *wcschr(wtag, '.') = 0;
        void *l1 = i < 7 ? NULL : locale_of(1, old[i - 7]);
        CHECK(i < 7 || l1, "msvcrt: no locale %s", old[i - 7]);
        void *l = create(0 /* LC_ALL */, name);
        CHECK(l && GetLocaleInfoEx(wtag, LOCALE_SDECIMAL | LOCALE_NOUSEROVERRIDE, point, 8), "%s", name);
        if (!l) continue;
        beyond_ascii += point[0] >= 0x80;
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
    CHECK(beyond_ascii, "no decimal point beyond ASCII");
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
        /* scanf ends a number where strtod does (question 274): '.' is no part of it here */
        int n = -1; double v = -1; float f = -1; char bytes[8] = ""; WCHAR chars[8] = L"";
        CHECK(scan_l(d, l, "1.5", "%lf%n", &v, &n) == 1 && v == 1 && n == 1, "%s!sscanf(1.5) in German is %g, %d read", dll_name[d], v, n);
        CHECK(scan_lw(d, l, L"1.5", L"%lf%n", &v, &n) == 1 && v == 1 && n == 1, "%s!swscanf(1.5) in German is %g, %d read", dll_name[d], v, n);
        CHECK(scan_l(d, l, "-1,57e1", "%4lf%n", &v, &n) == 1 && v == -1.5 && n == 4, "%s!sscanf(%%4lf) in German is %g, %d read", dll_name[d], v, n);
        CHECK(scan_l(d, NULL, "1,5", "%lf%n", &v, &n) == 1 && v == 1 && n == 1, "%s!sscanf(1,5) in C is %g, %d read", dll_name[d], v, n);
        CHECK(scan_lw(d, NULL, L"1.5", L"%lf%n", &v, &n) == 1 && v == 1.5 && n == 3, "%s!swscanf(1.5) in C is %g, %d read", dll_name[d], v, n);
        /* the text conversions use the code page of the same locale */
        CHECK(scan_l(d, l, "\x80 1", "%ls%d", chars, &n) == 2 && chars[0] == 0x20ac && !chars[1], "%s!sscanf(%%ls) with 1252 is %04x", dll_name[d], chars[0]);
        CHECK(scan_lw(d, l, L"\x20ac 1", L"%hs%d", bytes, &n) == 2 && !strcmp(bytes, "\x80"), "%s!swscanf(%%hs) with 1252 is %02x", dll_name[d], (BYTE)bytes[0]);
        /* just below the middle of two floats, which is the double next to it: rounded once */
        CHECK(scan_l(d, NULL, "1.00000017881393432617187499", "%f", &f) == 1 && bitsf(f) == 0x3f800001, "%s!sscanf(%%f) is %08x", dll_name[d], bitsf(f));
        locale_free(d, l);
    }
    /* the current locale, a stream, and a decimal point of two bytes: whole, and only its first one */
    char *(__cdecl *set)(int, const char *) = SYM(0, "setlocale"); FILE *(__cdecl *temp)(void) = SYM(0, "tmpfile"); int (__cdecl *puts_)(const char *, FILE *) = SYM(0, "fputs");
    void (__cdecl *rewind_)(FILE *) = SYM(0, "rewind"); int (__cdecl *close_)(FILE *) = SYM(0, "fclose"), (__cdecl *scan)(uint64_t, FILE *, const char *, void *, void *) = SYM(0, "__stdio_common_vfscanf");
    FILE *f = temp();
    CHECK(f && set(0 /* LC_ALL */, "fa-IR.UTF-8"), "a stream and fa-IR.UTF-8");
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
#ifdef _WIN64
        /* a signalling NaN is an invalid operation; floor, ceil and trunc hand it back as it is, round and nearbyint a quiet
         * one (as Titania always had it, not recorded on Windows; a 32-bit program gets it through the x87, always quiet) */
        for (int k = 0; k < 5; k++) for (int neg = 0; neg < 2; neg++) {
            fn_t f = SYM(d, names[k]);
            uint64_t nan = 0x7FF0000000000123ull | (uint64_t)neg << 63, want = k < 3 ? nan : nan | 1ull << 51;
            if (!f) continue;
            clear();
            double r = f(dbl(nan));
            CHECK(bits(r) == want && (status() & 31) == _SW_INVALID, "%s!%s of a signalling NaN is %016llx, status %x", dll_name[d], names[k], (unsigned long long)bits(r), status());
        }
#endif
#ifdef _WIN64
        /* nearbyint of a denormal leaves no trace, as nearbyintf always did here. The C standard exempts it from "inexact"
         * alone, not from the denormal flag; not recorded on Windows (question 274) */
        { fn_t f = SYM(d, "nearbyint"); fnf_t ff = SYM(d, "nearbyintf");
          if (f && ff) { clear(); f(dbl(1)); unsigned s = status(); clear(); ff(flt(1)); CHECK(!s && !status(), "%s!nearbyint of a denormal: status %x, nearbyintf %x", dll_name[d], s, status()); } }
#endif
        /* lround of a denormal leaves no trace */
        for (int k = 0; k < 4; k++) {
            void *f = SYM(d, longs[k]);
            if (!f) continue;
            clear();
            if (k & 1) CALLF(long, f, 1); else CALL(long, f, 1);
            CHECK(!status(), "%s!%s of a denormal: status %x", dll_name[d], longs[k], status());
        }
    }
    /* denormals, all but "inexact" unmasked: none of these is an underflow */
    printf("denormals with unmasked exceptions\n"); fflush(stdout);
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

int main(void)
{
    dll[0] = LoadLibraryA("ucrtbase.dll"); dll[1] = LoadLibraryA("msvcrt.dll");
    if (!dll[0] || !dll[1]) { printf("FAIL: no C runtime\n"); return 1; }
    test_print();
    test_strings();
    test_math();
    test_locale();
    test_read();
    test_control();
    if (fails) printf("%d checks failed\n", fails); else printf("TEST_CRT_NUMBERS_1440 OK\n");
    return fails != 0;
}
