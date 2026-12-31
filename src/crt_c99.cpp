/*
 * The C99 parts of the Universal CRT that real programs import and msvcrt.cpp lacks: the float and
 * long double math variants (MSVC's long double is double), nan/scalbn/remquo/nexttoward/ilogb,
 * <inttypes.h> conversions and divisions, the _s variants of a few string/time functions, the
 * aligned-offset allocator, conio's echo/unget/wide calls, and the UCRT's "_o_" aliases (see
 * src/loader.cpp: _o_X resolves to X).
 */
#include "crt_refuse.h"
#include "titania.h"
#include "crt_x87.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include <complex>
#include <math.h>
#include <fenv.h>
#include <poll.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>
#define TT_NOSP __attribute__((no_stack_protector))

namespace tt_crt { WINAPI int crt_einval(int e = EINVAL); }   /* msvcrt.cpp: the invalid-parameter handler, then errno */
using tt_crt::crt_einval;
namespace {
#define CRT_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#define CRT(name, ...) CRT_API("msvcrt", name, __VA_ARGS__)
WINAPI int *crt_errno() { return CRT("_errno", int *(CDECL *)(void))(); }
static CDECL __attribute__((noinline, cold)) int fail(int e) { *crt_errno() = e; return e; }
constexpr int EINVAL_ = 22, ERANGE_ = 34, EDOM_ = 33;
/* a forbidden argument: ucrtbase.dll calls the program's handler, msvcrt.dll has none (Win11 26100, sweep324 p3.*) */
template <bool ucrt> constexpr crt_dll ENDS = ucrt ? CRT_UCRT : CRT_MSVCRT;   /* ends a program without a handler: only the recorded calls (sweep324 bare.*) */
template <bool ucrt> int invalid() { return ucrt ? crt_einval() : fail(EINVAL_); }
/* domain and range errors set the CRT's errno as the UCRT does. clear: the sign of a new NaN is clear (Win11 26100, sweep458 crt.ucrtbase.dll.nan.*
 * of acosh, atanh, log1p, tgamma; bug: the sign the host's libm gives) */
template <bool clear = false, class T> T checked(T r, T x)
{
    if (isnan(r) && !isnan(x)) { fail(EDOM_); if (clear) return (T)NAN; }
    else if (isinf(r) && !isinf(x)) fail(ERANGE_);
    return r;
}
}

/* ------------------------------------------------------------------ math */
#define F1(n, c) static CDECL float tt_##n##f(float x) { X87LibmPrecision p; return checked<true>(p.out(c##f(p.in(x))), x); } \
                 static CDECL double tt_##n##l(double x) { X87LibmPrecision p; return checked<true>(p.out(c(p.in(x))), x); }
#define L1(n) static CDECL double tt_##n##l(double x) { X87LibmPrecision p; return checked(p.out(n(p.in(x))), x); }
F1(acosh, acosh) F1(asinh, asinh) F1(atanh, atanh) F1(expm1, expm1) F1(log1p, log1p) F1(erf, erf) F1(erfc, erfc)
F1(tgamma, tgamma) F1(lgamma, lgamma) F1(logb, logb)
L1(acos) L1(asin) L1(atan) L1(cbrt) L1(cos) L1(cosh) L1(exp) L1(exp2) L1(fabs) L1(log) L1(log10)
L1(log2) L1(rint) L1(round) L1(sin) L1(sinh) L1(tan) L1(tanh)
static inline uint64_t f64_bits(double x) { uint64_t u; memcpy(&u, &x, 8); return u; }
static inline double bits_f64(uint64_t u) { double x; memcpy(&x, &u, 8); return x; }
static inline uint32_t f32_bits(float x) { uint32_t u; memcpy(&u, &x, 4); return u; }
static inline float bits_f32(uint32_t u) { float x; memcpy(&x, &u, 4); return x; }
static CDECL __attribute__((noinline, cold)) double sqrtl_neg_cold(double x)
{
    X87LibmPrecision p;
    return checked(p.out(sqrt(p.in(x))), x);
}
static CDECL TT_NOSP double tt_sqrtl(double x)
{
    if (__builtin_expect(x < 0.0, 0)) return sqrtl_neg_cold(x);
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
}
static CDECL TT_NOSP double tt_truncl(double x)
{
    uint64_t u = f64_bits(x);
    int exp = (int)((u >> 52) & 0x7FFu) - 1023;
    if (exp >= 52) return exp == 1024 ? x + x : x;
    if (exp < 0) return bits_f64(u & (1ull << 63));
    uint64_t mask = (1ull << (52 - exp)) - 1ull;
    return bits_f64(u & ~mask);
}
static CDECL TT_NOSP double tt_floorl(double x)
{
    uint64_t u = f64_bits(x);
    int exp = (int)((u >> 52) & 0x7FFu) - 1023;
    if (exp >= 52) return exp == 1024 ? x + x : x;
    if (exp < 0) {
        if ((u << 1) == 0) return x;
        return (u >> 63) ? -1.0 : 0.0;
    }
    uint64_t mask = (1ull << (52 - exp)) - 1ull;
    if ((u >> 63) && (u & mask)) u += 1ull << (52 - exp);
    return bits_f64(u & ~mask);
}
static CDECL TT_NOSP double tt_ceill(double x)
{
    uint64_t u = f64_bits(x);
    int exp = (int)((u >> 52) & 0x7FFu) - 1023;
    if (exp >= 52) return exp == 1024 ? x + x : x;
    if (exp < 0) {
        if ((u << 1) == 0) return x;
        return (u >> 63) ? -0.0 : 1.0;
    }
    uint64_t mask = (1ull << (52 - exp)) - 1ull;
    if (!(u >> 63) && (u & mask)) u += 1ull << (52 - exp);
    return bits_f64(u & ~mask);
}
static CDECL double tt_atan2l(double y, double x) { X87LibmPrecision p; return p.out(atan2(p.in(y), p.in(x))); }
static CDECL TT_NOSP double tt_copysignl(double x, double y) { return copysign(x, y); }
static CDECL TT_NOSP double tt_fdiml(double x, double y)
{
    if (__builtin_expect(isnan(x) || isnan(y), 0)) return x + y;
    return x > y ? x - y : 0.0;
}
static CDECL TT_NOSP float tt_fdimf(float x, float y)
{
    if (__builtin_expect(isnan(x) || isnan(y), 0)) return x + y;
    return x > y ? x - y : 0.0f;
}
static CDECL double tt_fmal(double a, double b, double c) { X87LibmPrecision p; return p.out(fma(p.in(a), p.in(b), p.in(c))); }
static CDECL TT_NOSP double tt_fmaxl(double x, double y)
{
    if (__builtin_expect(isnan(y), 0)) return isnan(x) ? x + y : x;
    if (__builtin_expect(isnan(x), 0)) return y;
    if (x > y) return x;
    if (y > x) return y;
    return signbit(x) ? y : x;
}
static CDECL TT_NOSP double tt_fminl(double x, double y)
{
    if (__builtin_expect(isnan(y), 0)) return isnan(x) ? x + y : x;
    if (__builtin_expect(isnan(x), 0)) return y;
    if (x < y) return x;
    if (y < x) return y;
    return signbit(x) ? x : y;
}
static CDECL double tt_fmodl(double x, double y) { return fmod(x, y); }
static CDECL double tt_frexpl(double x, int *e) { if (!isfinite(x)) { if (e) *e = -1; return x; } return frexp(x, e); }
static CDECL double tt_hypotl(double x, double y) { X87LibmPrecision p; return p.out(hypot(p.in(x), p.in(y))); }
static CDECL __attribute__((noinline, cold)) double ldexpl_cold(double x, int e) { return checked(ldexp(x, e), x); }
static CDECL TT_NOSP double tt_ldexpl(double x, int e)
{
    uint64_t u = f64_bits(x);
    int exp = (int)((u >> 52) & 0x7FFu);
    if (__builtin_expect(exp > 0 && exp < 0x7FF, 1)) {
        int64_t ne = (int64_t)exp + (int64_t)e;
        if (__builtin_expect(ne > 0 && ne < 0x7FF, 1))
            return bits_f64((u & ~(0x7FFull << 52)) | ((uint64_t)ne << 52));
    } else if ((u << 1) == 0) {
        return x;
    }
    return ldexpl_cold(x, e);
}
static CDECL double tt_modfl(double x, double *i) { return modf(x, i); }
static CDECL double tt_powl(double x, double y) { X87LibmPrecision p; return p.out(pow(p.in(x), p.in(y))); }
static CDECL double tt_remainderl(double x, double y) { return remainder(x, y); }
static CDECL float tt_remainderf(float x, float y) { return remainderf(x, y); }
/* the quotient is 0 when there is none (NaN, an infinite x, a zero y) or an infinite y: Win11 26100 remquo(0, NaN)
 * stores 0; host x64 glibc leaves *q unwritten and i386 glibc overwrites *q with 4 on Inf/0/NaN */
static CDECL double tt_remquo(double x, double y, int *q)
{
    int t = 0;
    double r = remquo(x, y, &t);
    if (q) *q = (isnan(r) || isinf(y)) ? 0 : t;
    return r;
}
static CDECL float tt_remquof(float x, float y, int *q)
{
    int t = 0;
    float r = remquof(x, y, &t);
    if (q) *q = (isnan(r) || isinf(y)) ? 0 : t;
    return r;
}
static CDECL float tt_nextafterf(float x, float y) { return nextafterf(x, y); }
static CDECL double tt_nextafterl(double x, double y) { return nextafter(x, y); }
/* nexttoward's second argument is a long double, which is double for MSVC */
static CDECL double tt_nexttoward(double x, double y) { return nextafter(x, y); }
static CDECL float tt_nexttowardf(float x, double y) { return nexttowardf(x, (long double)y); }
static CDECL double tt_nexttowardl(double x, double y) { return nextafter(x, y); }
static CDECL __attribute__((noinline, cold)) double scalbn_cold(double x, long n) { return scalbln(x, n); }
static CDECL __attribute__((noinline, cold)) float scalbnf_cold(float x, long n) { return scalblnf(x, n); }
static CDECL __attribute__((noinline, cold)) int ilogb_cold(double x) { return ilogb(x); }
static CDECL __attribute__((noinline, cold)) int ilogbf_cold(float x) { return ilogbf(x); }
static inline double scalbn_fast(double x, long n)
{
    uint64_t u = f64_bits(x);
    int e = (int)((u >> 52) & 0x7FFu);
    if (__builtin_expect(e > 0 && e < 0x7FF, 1)) {
        int64_t ne = (int64_t)e + (int64_t)n;
        if (__builtin_expect(ne > 0 && ne < 0x7FF, 1))
            return bits_f64((u & ~(0x7FFull << 52)) | ((uint64_t)ne << 52));
    } else if ((u << 1) == 0) {
        return x;
    }
    return scalbn_cold(x, n);
}
static inline float scalbnf_fast(float x, long n)
{
    uint32_t u = f32_bits(x);
    int e = (int)((u >> 23) & 0xFFu);
    if (__builtin_expect(e > 0 && e < 0xFF, 1)) {
        int64_t ne = (int64_t)e + (int64_t)n;
        if (__builtin_expect(ne > 0 && ne < 0xFF, 1))
            return bits_f32((u & ~(0xFFu << 23)) | ((uint32_t)ne << 23));
    } else if ((u << 1) == 0) {
        return x;
    }
    return scalbnf_cold(x, n);
}
static CDECL TT_NOSP double tt_scalbn(double x, int n) { return scalbn_fast(x, n); }
static CDECL TT_NOSP float tt_scalbnf(float x, int n) { return scalbnf_fast(x, n); }
static CDECL TT_NOSP double tt_scalbnl(double x, int n) { return scalbn_fast(x, n); }
/* scalbln's exponent is a long: 32-bit on Windows */
static CDECL TT_NOSP double tt_scalbln(double x, LONG n) { return scalbn_fast(x, n); }
static CDECL TT_NOSP float tt_scalblnf(float x, LONG n) { return scalbnf_fast(x, n); }
static CDECL TT_NOSP double tt_scalblnl(double x, LONG n) { return scalbn_fast(x, n); }
static inline int ilogb_fast(double x)
{
    uint64_t u = f64_bits(x);
    int e = (int)((u >> 52) & 0x7FFu);
    if (__builtin_expect(e > 0 && e < 0x7FF, 1)) return e - 1023;
    uint64_t m = u & ((1ull << 52) - 1ull);
    if (e == 0 && m != 0) return -1011 - __builtin_clzll(m);
    return ilogb_cold(x);
}
static inline int ilogbf_fast(float x)
{
    uint32_t u = f32_bits(x);
    int e = (int)((u >> 23) & 0xFFu);
    if (__builtin_expect(e > 0 && e < 0xFF, 1)) return e - 127;
    uint32_t m = u & 0x7FFFFFu;
    if (e == 0 && m != 0) return -118 - __builtin_clz(m);
    return ilogbf_cold(x);
}
static CDECL TT_NOSP int tt_ilogb(double x) { return ilogb_fast(x); }
static CDECL TT_NOSP int tt_ilogbf(float x) { return ilogbf_fast(x); }
static CDECL TT_NOSP int tt_ilogbl(double x) { return ilogb_fast(x); }
/* nan("n-char-sequence"): a quiet NaN; the sequence sets the payload as with strtod("NAN(...)") */
static CDECL double tt_nan(const char *s) { if (!s) { fail(EINVAL_); return 0; } return nan(s); }
static CDECL float tt_nanf(const char *s) { if (!s) { fail(EINVAL_); return 0; } return nanf(s); }
static CDECL double tt_nanl(const char *s) { return tt_nan(s); }
/* the x64 float forms of the old _ functions */
static CDECL int tt__isnanf(float x) { return isnan(x) ? 1 : 0; }
static CDECL int tt__finitef(float x) { return isfinite(x) ? 1 : 0; }
static CDECL float tt__copysignf(float x, float y) { return copysignf(x, y); }
static CDECL float tt__nextafterf(float x, float y) { return nextafterf(x, y); }
static CDECL float tt__logbf(float x)
{
    if (isnan(x)) { fail(EDOM_); return x; }
    return isinf(x) ? x : checked(logbf(x), x);
}
static CDECL float tt__chgsignf(float x) { return -x; }
static CDECL double tt__chgsignl(double x) { return -x; }
static CDECL double tt__copysignl(double x, double y) { return copysign(x, y); }

/* ------------------------------------------------------------------ <inttypes.h>, <stdlib.h> */
namespace { struct lldiv_ms { long long quot, rem; }; }
/* x86: the 16-byte result goes through a hidden pointer that the caller pops (MSVC's cdecl); GCC's i386 Linux
 * default pops it in the callee, which moved every caller's esp by 4 */
#ifdef __x86_64__
#define CALLER_POPS_RESULT_PTR
#else
#define CALLER_POPS_RESULT_PTR __attribute__((callee_pop_aggregate_return(0)))
#endif
static CDECL CALLER_POPS_RESULT_PTR lldiv_ms tt_lldiv(long long n, long long d) { lldiv_ms r = { n / d, n % d }; return r; }
static CDECL CALLER_POPS_RESULT_PTR lldiv_ms tt_imaxdiv(long long n, long long d) { return tt_lldiv(n, d); }
static CDECL long long tt_imaxabs(long long v) { return v < 0 ? -v : v; }
static CDECL long long tt_strtoimax(const char *s, char **e, int b) { return CRT("strtoll", long long (CDECL *)(const char *, char **, int))(s, e, b); }
static CDECL unsigned long long tt_strtoumax(const char *s, char **e, int b) { return CRT("strtoull", unsigned long long (CDECL *)(const char *, char **, int))(s, e, b); }
static CDECL long long tt_wcstoimax(const WCHAR *s, WCHAR **e, int b) { return CRT("_wcstoi64", long long (CDECL *)(const WCHAR *, WCHAR **, int))(s, e, b); }
static CDECL unsigned long long tt_wcstoumax(const WCHAR *s, WCHAR **e, int b) { return CRT("_wcstoui64", unsigned long long (CDECL *)(const WCHAR *, WCHAR **, int))(s, e, b); }
template <crt_dll D> CDECL int tt_memcpy_s(void *d, size_t dn, const void *s, size_t n);
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int wmemcpy_s_overflow_ms(WCHAR *d, size_t dn, int e)
{
    if (d && dn && dn <= (size_t)-1 / sizeof(WCHAR)) memset(d, 0, dn * sizeof(WCHAR));
    return crt_refuse<D>(e);
}
template <crt_dll D> static CDECL __attribute__((no_stack_protector)) int tt_wmemcpy_s(WCHAR *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!n) return 0;
    constexpr size_t MAX_W = (size_t)-1 / sizeof(WCHAR);
    if (__builtin_expect((dn | n) > MAX_W, 0)) {
        if (!d || !s) return wmemcpy_s_overflow_ms<D>(d, dn, EINVAL_);
        if (n > dn || n > MAX_W) return wmemcpy_s_overflow_ms<D>(d, dn, ERANGE_);
        return tt_memcpy_s<D>(d, (size_t)-1, s, n * sizeof(WCHAR));
    }
    return tt_memcpy_s<D>(d, dn * sizeof(WCHAR), s, n * sizeof(WCHAR));
}

/* ------------------------------------------------------------------ errors and time as text */
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__wcserror_s(WCHAR *buf, size_t n, int e)
{
    if (!buf || !n) return crt_refuse<D>();
    static const WCHAR fallback[] = { 'U','n','k','n','o','w','n',' ','e','r','r','o','r', 0 };
    WCHAR *(CDECL *fn)(int);
    if constexpr (ucrt) fn = CRT_API("ucrtbase", "_wcserror", WCHAR *(CDECL *)(int));
    else                fn = CRT_API("msvcrt", "_wcserror", WCHAR *(CDECL *)(int));
    const WCHAR *m = fn ? fn(e) : nullptr;
    if (!m) m = fallback;
    size_t l = tt_wcslen(m);
    if (l >= n) l = n - 1;                                   /* truncates, as strerror_s does */
    memcpy(buf, m, l * sizeof(WCHAR)); buf[l] = 0;
    return 0;
}
/* __wcserror_s: "prefix: message", without a line end (sweep324 p3.__wcserror_s ok) */
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt___wcserror_s(WCHAR *buf, size_t n, const WCHAR *prefix)
{
    if (!buf || !n) return crt_refuse<D>();
    static const WCHAR fallback[] = { 'U','n','k','n','o','w','n',' ','e','r','r','o','r', 0 };
    WCHAR *(CDECL *fn)(int);
    if constexpr (ucrt) fn = CRT_API("ucrtbase", "_wcserror", WCHAR *(CDECL *)(int));
    else                fn = CRT_API("msvcrt", "_wcserror", WCHAR *(CDECL *)(int));
    const WCHAR *m = fn ? fn(*crt_errno()) : nullptr;
    if (!m) m = fallback;
    /* as _strerror_s (sweep357 err.*.__wcserror_s_mess.size_*) */
    if (prefix && *prefix) {
        size_t with = tt_wcslen(prefix) + 2;
        if (D == CRT_UCRT && n <= with) tt_exit_process(0xC0000409);
        if (D != CRT_SHARED && n > with && n < with + 6) prefix = nullptr;
    }
    size_t o = 0;
    auto put = [&](const WCHAR *s) { for (; s && *s && o + 1 < n; s++) buf[o++] = *s; };
    static const WCHAR sep[] = { ':', ' ', 0 };
    if (prefix && *prefix) { put(prefix); put(sep); }
    put(m);
    buf[o] = 0;
    return 0;
}
namespace { struct ms_timespec32 { int32_t tv_sec; LONG tv_nsec; }; }
static CDECL int tt__timespec32_get(ms_timespec32 *ts, int base)
{
    if (!ts || base != 1 /* TIME_UTC */) return 0;
    struct timespec h; clock_gettime(CLOCK_REALTIME, &h);
    ts->tv_sec = (int32_t)h.tv_sec; ts->tv_nsec = (LONG)h.tv_nsec;
    return base;
}

/* ------------------------------------------------------------------ aligned allocations (with an offset): the
 * block's (address + offset) is aligned; the word before the returned pointer holds the base of the malloc block,
 * the one before that the size (the layout _aligned_free and _aligned_msize read). As the CRT: the alignment must be
 * a power of two (0 counts, the CRT's IS_2_POW_N, and like 1-4 means pointer alignment), else EINVAL; a size whose
 * padding would wrap is ENOMEM. _aligned_malloc/_realloc/_recalloc are the offset-0 forms (bug, audit 9.1: their own
 * copy checked neither, so _aligned_malloc((size_t)-8, 16) returned a 24-byte block and alignment 24 a misaligned one). */
static bool bad_align(size_t al) { return (al & (al - 1)) != 0; }
/* an odd _aligned_offset_malloc offset leaves r misaligned: read/write the header with memcpy */
static inline void aligned_meta_put(uint8_t *r, void *base, size_t n)
{
    memcpy(r - sizeof(void *), &base, sizeof base);
    memcpy(r - 2 * sizeof(void *), &n, sizeof n);
}
static inline void *aligned_meta_base(const void *p) { void *b; memcpy(&b, (const uint8_t *)p - sizeof(void *), sizeof b); return b; }
static inline size_t aligned_meta_size(const void *p) { size_t n; memcpy(&n, (const uint8_t *)p - 2 * sizeof(void *), sizeof n); return n; }
template <bool ucrt, crt_dll D = ucrt ? CRT_SHARED : CRT_MSVCRT> static CDECL void *tt__aligned_offset_malloc(size_t n, size_t al, size_t off)
{
    if (bad_align(al) || (off && off >= n)) { crt_refuse<D>(); return nullptr; }
    if (al < sizeof(void *)) al = sizeof(void *);
    size_t hdr = 2 * sizeof(void *);
    if (n > (size_t)-1 - al - hdr - sizeof(void *) || al > (size_t)-1 - hdr - sizeof(void *)) { fail(12 /* ENOMEM */); return nullptr; }   /* size math would wrap */
    uint8_t *base = (uint8_t *)tt_heap_alloc(n + al + hdr + sizeof(void *), false);
    if (!base) { fail(12 /* ENOMEM */); return nullptr; }
    uintptr_t p = (uintptr_t)base + hdr + off;
    p = (p + al - 1) & ~(uintptr_t)(al - 1);
    uint8_t *r = (uint8_t *)(p - off);
    aligned_meta_put(r, base, n);
    return r;
}
extern WINAPI void tt_heap_free_ms(void *p);
static CDECL __attribute__((no_stack_protector)) void tt__aligned_free(void *p) { if (p) tt_heap_free_ms(aligned_meta_base(p)); }
/* a failed realloc (EINVAL, ENOMEM) leaves the old block as it was; size 0 frees it */
template <bool ucrt> static CDECL void *tt__aligned_offset_realloc(void *p, size_t n, size_t al, size_t off)
{
    if (!p) return tt__aligned_offset_malloc<ucrt>(n, al, off);
    if (!n) { tt__aligned_free(p); return nullptr; }
    void *q = tt__aligned_offset_malloc<ucrt>(n, al, off);
    if (!q) return nullptr;
    size_t old = aligned_meta_size(p);
    memcpy(q, p, old < n ? old : n);
    tt__aligned_free(p);
    return q;
}
template <bool ucrt> static CDECL void *tt__aligned_offset_recalloc(void *p, size_t cnt, size_t sz, size_t al, size_t off)
{
    if (sz && cnt > (size_t)-1 / sz) { fail(12); return nullptr; }
    size_t n = cnt * sz, old = p ? aligned_meta_size(p) : 0;
    void *q = tt__aligned_offset_realloc<ucrt>(p, n, al, off);
    if (q && n > old) memset((uint8_t *)q + old, 0, n - old);
    return q;
}
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL void *tt__aligned_malloc(size_t n, size_t al) { if (bad_align(al) || (D == CRT_UCRT && !al)) { crt_refuse<D>(); return nullptr; } return tt__aligned_offset_malloc<ucrt>(n, al, 0); }
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL void *tt__aligned_realloc(void *p, size_t n, size_t al) { if (bad_align(al)) { crt_refuse<D>(); return nullptr; } return tt__aligned_offset_realloc<ucrt>(p, n, al, 0); }
template <bool ucrt> static CDECL void *tt__aligned_recalloc(void *p, size_t cnt, size_t sz, size_t al) { return tt__aligned_offset_recalloc<ucrt>(p, cnt, sz, al, 0); }
/* _aligned_msize: the size asked for; NULL is EINVAL, -1. An alignment that is none is counted like any other: the CRT takes the
 * padding of the one asked about from the block's, which has that of the one it was made with (Win11 26100, sweep368: 108 of 100) */
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL size_t tt__aligned_msize(void *p, size_t al, size_t off)
{
    (void)off;
    if (!p || (D != CRT_UCRT && bad_align(al))) { crt_refuse<D>(); return (size_t)-1; }
    size_t n = aligned_meta_size(p);
    if (D != CRT_UCRT || (al && !bad_align(al))) return n;
    size_t made = tt_heap_size(aligned_meta_base(p)) - n - 3 * sizeof(void *);   /* the alignment of tt__aligned_offset_malloc */
    return n + made - (al > sizeof(void *) ? al : sizeof(void *));
}
/* _heapmin: give free memory back to the system */
extern "C" int malloc_trim(size_t);
static CDECL int tt__heapmin(void) { tt_heap_compact_process(); tt_nosuspend_enter(); malloc_trim(0); tt_nosuspend_leave(); return 0; }   /* (a no-suspend region: see HeapCompact) */

/* ------------------------------------------------------------------ conio: the console, not stdio. Input
 * comes from the terminal raw (no echo, no line buffering); _ungetch pushes one character back */
extern int64_t tt_console_getch(bool wide, bool look);   /* console_input.cpp */
extern bool tt_tty_fg(void);                             /* console_tty.cpp */
extern ssize_t tt_pipe_raw_read(int fd, void *buf, size_t n, bool *rest);   /* pipe.cpp */
extern ssize_t tt_pipe_raw_write(int fd, const void *buf, size_t n);        /* pipe.cpp */
namespace {
int pushed = -1;                               /* _ungetch, or the second code of a key without a character */
int console_key(bool wide)                     /* -2: no console, the bytes of stdin instead */
{
    const int64_t k = tt_console_getch(wide, false);
    if (k < 0 || !(k >> 31)) return (int)k;
    pushed = (int)(k >> 8 & 0xFF);
    return (int)(k & 0xFF);
}
int con_out() { static int fd = -2; if (fd == -2) { tt::KeepErrno ke; int t = tt_open_eintr("/dev/tty", O_WRONLY | O_CLOEXEC | O_NOCTTY); fd = t >= 0 ? t : 1; } return fd; }
int raw_byte()
{
    struct termios old, raw;
    int r;
    bool tty = tt_tty_fg();
    if (tty) {
        tt::KeepErrno ke;
        do { r = tcgetattr(0, &old); } while (r < 0 && errno == EINTR);
        tty = !r;
    }
    if (tty) {
        tt::KeepErrno ke;
        raw = old;
        raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
        raw.c_cc[VMIN] = 1; raw.c_cc[VTIME] = 0;
        do { r = tcsetattr(0, TCSANOW, &raw); } while (r < 0 && errno == EINTR);
        if (r < 0) tty = false;
    }
    unsigned char c = 0;
    ssize_t n;
    do { n = tt_pipe_raw_read(0, &c, 1, nullptr); } while (n < 0 && errno == EINTR);
    if (tty && tt_tty_fg()) {
        tt::KeepErrno ke;
        do { r = tcsetattr(0, TCSANOW, &old); } while (r < 0 && errno == EINTR);
    }
    return n == 1 ? (c == '\n' ? '\r' : c) : -1;
}
WINAPI void put_utf8(unsigned cp)
{
    if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
    char b[4]; int k;
    if (cp < 0x80u) { b[0] = (char)cp; k = 1; }
    else if (cp < 0x800u) { b[0] = (char)(0xC0u | (cp >> 6)); b[1] = (char)(0x80u | (cp & 0x3Fu)); k = 2; }
    else if (cp < 0x10000u) { b[0] = (char)(0xE0u | (cp >> 12)); b[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu)); b[2] = (char)(0x80u | (cp & 0x3Fu)); k = 3; }
    else { b[0] = (char)(0xF0u | (cp >> 18)); b[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu)); b[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu)); b[3] = (char)(0x80u | (cp & 0x3Fu)); k = 4; }
    ssize_t w;
    do { w = tt_pipe_raw_write(con_out(), b, (size_t)k); } while (w < 0 && errno == EINTR);
}
}
static CDECL int tt__ungetch(int c)
{
    if (c == -1 || pushed != -1) return -1;                  /* EOF; only one character of pushback */
    pushed = c & 0xFF;
    return pushed;
}
static CDECL int tt__ungetwch(unsigned short c)
{
    if (c == 0xFFFF || pushed != -1) return 0xFFFF;          /* WEOF */
    pushed = c;
    return c;
}
static CDECL int tt__kbhit(void)
{
    if (pushed != -1) return 1;
    const int k = (int)tt_console_getch(true, true);
    if (k >= 0) return k;
    struct pollfd p = { 0, POLLIN, 0 };
    int r;
    do { r = poll(&p, 1, 0); } while (r < 0 && errno == EINTR);
    return r > 0 && (p.revents & POLLIN) ? 1 : 0;
}
static CDECL int tt__getch_conio(void) { if (pushed != -1) { int c = pushed; pushed = -1; return c; } int k = console_key(false); return k == -2 ? raw_byte() : k; }
static CDECL unsigned short tt__getwch(void)
{
    if (pushed != -1) { int c = pushed; pushed = -1; return (unsigned short)c; }
    int c = console_key(true);
    if (c != -2) return (unsigned short)c;
    c = raw_byte();
    if (c < 0) return 0xFFFF;
    if (c < 0x80) return (unsigned short)c;
    int len = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2;
    unsigned cp = (unsigned)c & (0x3F >> (len - 1));
    for (int i = 1; i < len; i++) { int d = raw_byte(); if (d < 0) return 0xFFFF; cp = cp << 6 | ((unsigned)d & 0x3F); }
    return cp > 0xFFFF ? (unsigned short)0xFFFD : (unsigned short)cp;
}
static CDECL int tt__putch(int c)
{
    unsigned char b = (unsigned char)c;
    ssize_t w;
    do { w = tt_pipe_raw_write(con_out(), &b, 1); } while (w < 0 && errno == EINTR);
    return w == 1 ? (c & 0xFF) : -1;
}
static CDECL unsigned short tt__putwch(unsigned short c) { put_utf8(c); return c; }
static CDECL int tt__getche(void) { int c = tt__getch_conio(); if (c >= 0) tt__putch(c); return c; }
static CDECL unsigned short tt__getwche(void) { unsigned short c = tt__getwch(); if (c != 0xFFFF) tt__putwch(c); return c; }
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__cputs(const char *s)
{
    if (!s) { crt_refuse<D>(); return -1; }
    size_t n = strlen(s), off = 0;
    int fd = con_out();
    while (off < n) {
        ssize_t w = tt_pipe_raw_write(fd, s + off, n - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL int tt__cputws(const WCHAR *s)
{
    if (!s) { crt_refuse<D>(); return -1; }
    for (; *s; s++) put_utf8(*s);
    return 0;
}
template <bool ucrt, crt_dll D = ENDS<ucrt>> static CDECL char *tt__cgets(char *str)
{
    if (!str) { crt_refuse<D>(); return nullptr; }
    if (!str[0]) { invalid<ucrt>(); return nullptr; }
    unsigned max_len = (unsigned char)str[0];
    char *buf = str + 2;
    unsigned len = 0;
    while (len + 1 < max_len) {
        int c = tt__getch_conio();
        if (c < 0) { if (!len) { str[1] = 0; buf[0] = 0; return nullptr; } break; }
        if (c == '\r' || c == '\n') { tt__putch('\r'); tt__putch('\n'); break; }
        if (c == '\b' || c == 0x7F) {
            if (len > 0) { len--; tt__putch('\b'); tt__putch(' '); tt__putch('\b'); }
            continue;
        }
        buf[len++] = (char)c;
        tt__putch(c);
    }
    buf[len] = 0;
    str[1] = (char)len;
    return buf;
}

/* ------------------------------------------------------------------ C99 complex (UCRT) */
namespace {
struct alignas(8) ms_dcomplex { double r, i; };
struct ms_fcomplex { float r, i; };
static_assert(sizeof(ms_dcomplex) == 16 && alignof(ms_dcomplex) == 8);
static_assert(sizeof(ms_fcomplex) == 8);
}
static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt__Cbuild(double r, double i) { ms_dcomplex z = { r, i }; return z; }
#ifdef __x86_64__
static CDECL ms_fcomplex tt__FCbuild(float r, float i) { ms_fcomplex z = { r, i }; return z; }
#else
static CDECL uint64_t tt__FCbuild(float r, float i)
{
    ms_fcomplex z = { r, i };
    uint64_t u;
    memcpy(&u, &z, sizeof u);
    return u;
}
#endif
static CDECL double tt_creal(ms_dcomplex z) { return z.r; }
static CDECL double tt_cimag(ms_dcomplex z) { return z.i; }
static CDECL double tt_carg(ms_dcomplex z) { X87LibmPrecision p; return p.out(atan2(p.in(z.i), p.in(z.r))); }
static CDECL float tt_crealf(ms_fcomplex z) { return z.r; }
static CDECL float tt_cimagf(ms_fcomplex z) { return z.i; }
static CDECL float tt_cargf(ms_fcomplex z) { X87LibmPrecision p; return p.out(atan2f(p.in(z.i), p.in(z.r))); }
static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt_cexp(ms_dcomplex z)
{
    X87LibmPrecision p;   /* expl and the long double products below too */
    double x = p.in(z.r), y = p.in(z.i);
    ms_dcomplex out;
    if (isinf(x)) {
        if (x < 0.0) {
            if (isfinite(y)) { out.r = copysign(0.0, cos(y)); out.i = copysign(0.0, sin(y)); }
            else { out.r = 0.0; out.i = (isinf(y) && signbit(y)) ? -0.0 : 0.0; }
        } else {
            if (y == 0.0) { out.r = HUGE_VAL; out.i = y; }
            else if (isfinite(y)) { out.r = HUGE_VAL * cos(y); out.i = HUGE_VAL * sin(y); }
            else {
                if (isinf(y)) errno = EDOM;
                out.r = HUGE_VAL; out.i = NAN;
            }
        }
        return p.out(out);
    }
    if (isnan(x)) {
        out.r = NAN;
        out.i = (y == 0.0) ? y : NAN;
        return p.out(out);
    }
    if (!isfinite(y)) {
        if (isinf(y)) errno = EDOM;
        out.r = NAN; out.i = NAN;
        return p.out(out);
    }
    if (y == 0.0) {
        double e = exp(x);
        if (isinf(e)) errno = ERANGE;
        out.r = e; out.i = y;
        return p.out(out);
    }
    if (x > 700.0) {
        long double el = expl((long double)x);
        double cy = cos(y), sy = sin(y);
        out.r = (double)(el * (long double)cy);
        out.i = (double)(el * (long double)sy);
        if (isinf(out.r) || isinf(out.i)) errno = ERANGE;
        return p.out(out);
    }
    double e = exp(x);
    out.r = e * cos(y);
    out.i = e * sin(y);
    if (isinf(out.r) || isinf(out.i)) errno = ERANGE;
    return p.out(out);
}

/* ------------------------------------------------------------------ UCRT C99 complex (68) & C11 uchar.h (6) */
namespace {
using dc_t = std::complex<double>;
using fc_t = std::complex<float>;
#ifdef __x86_64__
using fc_ret_t = ms_fcomplex;
static inline fc_ret_t pack_fc(float r, float i) { return ms_fcomplex{ r, i }; }
#else
using fc_ret_t = uint64_t;
static inline fc_ret_t pack_fc(float r, float i) { ms_fcomplex z = { r, i }; uint64_t u; memcpy(&u, &z, sizeof u); return u; }
#endif
static inline ms_dcomplex pack_dc(double r, double i) { return ms_dcomplex{ r, i }; }
static inline dc_t to_dc(ms_dcomplex z) { return dc_t(z.r, z.i); }
static inline fc_t to_fc(ms_fcomplex z) { return fc_t(z.r, z.i); }
} // namespace

static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt__Cmulcc(ms_dcomplex a, ms_dcomplex b) { auto c = to_dc(a) * to_dc(b); return pack_dc(c.real(), c.imag()); }
static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt__Cmulcr(ms_dcomplex a, double b) { return pack_dc(a.r * b, a.i * b); }
static CDECL fc_ret_t tt__FCmulcc(ms_fcomplex a, ms_fcomplex b) { auto c = to_fc(a) * to_fc(b); return pack_fc(c.real(), c.imag()); }
static CDECL fc_ret_t tt__FCmulcr(ms_fcomplex a, float b) { return pack_fc(a.r * b, a.i * b); }

static CDECL double tt_cabs(ms_dcomplex z) { X87LibmPrecision p; return p.out(hypot(p.in(z.r), p.in(z.i))); }
static CDECL float  tt_cabsf(ms_fcomplex z) { X87LibmPrecision p; return p.out(hypotf(p.in(z.r), p.in(z.i))); }
static CDECL double tt_norm(ms_dcomplex z) { return z.r * z.r + z.i * z.i; }
static CDECL float  tt_normf(ms_fcomplex z) { return z.r * z.r + z.i * z.i; }

static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt_conj(ms_dcomplex z) { return pack_dc(z.r, -z.i); }
static CDECL fc_ret_t tt_conjf(ms_fcomplex z) { return pack_fc(z.r, -z.i); }

static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt_cproj(ms_dcomplex z)
{
    if (isinf(z.r) || isinf(z.i)) return pack_dc(HUGE_VAL, copysign(0.0, z.i));
    return z;
}
static CDECL fc_ret_t tt_cprojf(ms_fcomplex z)
{
    if (isinf(z.r) || isinf(z.i)) return pack_fc(HUGE_VALF, copysignf(0.0f, z.i));
    return pack_fc(z.r, z.i);
}

#define DEF_C99_UNARY(name, fn_d, fn_f) \
    static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt_##name(ms_dcomplex z) { X87LibmPrecision p; auto c = p.out(fn_d(to_dc(p.in(z)))); return pack_dc(c.real(), c.imag()); } \
    static CDECL fc_ret_t tt_##name##f(ms_fcomplex z) { X87LibmPrecision p; auto c = p.out(fn_f(to_fc(p.in(z)))); return pack_fc(c.real(), c.imag()); }

DEF_C99_UNARY(cacos,  std::acos,  std::acos)
DEF_C99_UNARY(cacosh, std::acosh, std::acosh)
DEF_C99_UNARY(casin,  std::asin,  std::asin)
DEF_C99_UNARY(casinh, std::asinh, std::asinh)
DEF_C99_UNARY(catan,  std::atan,  std::atan)
DEF_C99_UNARY(catanh, std::atanh, std::atanh)
DEF_C99_UNARY(ccos,   std::cos,   std::cos)
DEF_C99_UNARY(ccosh,  std::cosh,  std::cosh)
DEF_C99_UNARY(clog,   std::log,   std::log)
DEF_C99_UNARY(clog10, std::log10, std::log10)
DEF_C99_UNARY(csin,   std::sin,   std::sin)
DEF_C99_UNARY(csinh,  std::sinh,  std::sinh)
DEF_C99_UNARY(csqrt,  std::sqrt,  std::sqrt)
DEF_C99_UNARY(ctan,   std::tan,   std::tan)
DEF_C99_UNARY(ctanh,  std::tanh,  std::tanh)
#undef DEF_C99_UNARY

static CDECL fc_ret_t tt_cexpf(ms_fcomplex z) { X87LibmPrecision p; auto c = p.out(std::exp(to_fc(p.in(z)))); return pack_fc(c.real(), c.imag()); }
static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt_cpow(ms_dcomplex a, ms_dcomplex b) { X87LibmPrecision p; auto c = p.out(std::pow(to_dc(p.in(a)), to_dc(p.in(b)))); return pack_dc(c.real(), c.imag()); }
static CDECL fc_ret_t tt_cpowf(ms_fcomplex a, ms_fcomplex b) { X87LibmPrecision p; auto c = p.out(std::pow(to_fc(p.in(a)), to_fc(p.in(b)))); return pack_fc(c.real(), c.imag()); }

/* C11 <uchar.h>: UTF-16 / UTF-32 <-> UTF-8 (Titania CRT narrow encoding is UTF-8) */
struct crt_mbstate_ { uint32_t w; uint16_t b, s; };
static constexpr int CRT_EILSEQ_ = 42;   /* Windows EILSEQ (Linux EILSEQ is 84) */

static size_t utf8_encode_cp(char *s, uint32_t cp)
{
    size_t len = (cp < 0x80u) ? 1u : (cp < 0x800u) ? 2u : (cp < 0x10000u) ? 3u : 4u;
    if (!tt_mem_writable(s, len)) { *crt_errno() = EINVAL; return (size_t)-1; }
    if (len == 1u) { s[0] = (char)cp; }
    else if (len == 2u) { s[0] = (char)(0xC0u | (cp >> 6)); s[1] = (char)(0x80u | (cp & 0x3Fu)); }
    else if (len == 3u) { s[0] = (char)(0xE0u | (cp >> 12)); s[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu)); s[2] = (char)(0x80u | (cp & 0x3Fu)); }
    else {
        s[0] = (char)(0xF0u | (cp >> 18)); s[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        s[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu)); s[3] = (char)(0x80u | (cp & 0x3Fu));
    }
    return len;
}

static CDECL size_t tt_c16rtomb(char *s, uint16_t c16, void *ps)
{
    static thread_local crt_mbstate_ def_st{};
    auto *st = ps ? (crt_mbstate_ *)ps : &def_st;
    if (!s) { memset(st, 0, sizeof *st); return 1; }
    uint32_t cp = c16;
    if (st->s) {
        if (c16 < 0xDC00u || c16 > 0xDFFFu) { memset(st, 0, sizeof *st); *crt_errno() = CRT_EILSEQ_; return (size_t)-1; }
        cp = 0x10000u + (((uint32_t)(st->w - 0xD800u)) << 10) + (uint32_t)(c16 - 0xDC00u);
        st->s = 0; st->w = 0;
    } else if (c16 >= 0xD800u && c16 <= 0xDBFFu) {
        st->w = c16; st->s = 1;
        return 0;
    } else if (c16 >= 0xDC00u && c16 <= 0xDFFFu) {
        *crt_errno() = CRT_EILSEQ_; return (size_t)-1;
    }
    return utf8_encode_cp(s, cp);
}

static CDECL size_t tt_c32rtomb(char *s, uint32_t c32, void *ps)
{
    static thread_local crt_mbstate_ def_st{};
    auto *st = ps ? (crt_mbstate_ *)ps : &def_st;
    if (!s) { memset(st, 0, sizeof *st); return 1; }
    if (c32 > 0x10FFFFu || (c32 >= 0xD800u && c32 <= 0xDFFFu)) { *crt_errno() = CRT_EILSEQ_; return (size_t)-1; }
    return utf8_encode_cp(s, c32);
}

static CDECL size_t tt_mbrtoc32(uint32_t *pc32, const char *s, size_t n, void *ps)
{
    static thread_local crt_mbstate_ def_st{};
    auto *st = ps ? (crt_mbstate_ *)ps : &def_st;
    if (!s) { pc32 = nullptr; s = ""; n = 1; }
    if (n == 0) return (size_t)-2;
    const unsigned char *p = (const unsigned char *)s;
    size_t consumed = 0;
    uint32_t cp = st->w;
    unsigned seq_len = st->b;
    unsigned need = st->s;
    if (need == 0) {
        unsigned char b0 = p[0];
        if (b0 < 0x80u) { if (pc32) *pc32 = b0; return b0 ? 1u : 0u; }
        /* Win11 UCRT returns (size_t)-2 on 1-byte overlong/out-of-range UTF-8 leads (0xC0/0xC1, 0xF5..0xF7)
         * until continuation bytes arrive; min_cp/max_cp below rejects the completed sequence with EILSEQ. */
        if ((b0 & 0xE0u) == 0xC0u) { cp = b0 & 0x1Fu; need = 1; seq_len = 2; }
        else if ((b0 & 0xF0u) == 0xE0u) { cp = b0 & 0x0Fu; need = 2; seq_len = 3; }
        else if ((b0 & 0xF8u) == 0xF0u) { cp = b0 & 0x07u; need = 3; seq_len = 4; }
        else { *crt_errno() = CRT_EILSEQ_; return (size_t)-1; }
        consumed = 1;
    }
    while (need > 0 && consumed < n) {
        unsigned char bx = p[consumed];
        if ((bx & 0xC0u) != 0x80u) { memset(st, 0, sizeof *st); *crt_errno() = CRT_EILSEQ_; return (size_t)-1; }
        cp = (cp << 6) | (bx & 0x3Fu);
        consumed++;
        need--;
    }
    if (need > 0) { st->w = cp; st->b = (uint16_t)seq_len; st->s = (uint16_t)need; return (size_t)-2; }
    memset(st, 0, sizeof *st);
    uint32_t min_cp = (seq_len == 2u) ? 0x80u : (seq_len == 3u) ? 0x800u : (seq_len == 4u) ? 0x10000u : 0u;
    if (cp < min_cp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) { *crt_errno() = CRT_EILSEQ_; return (size_t)-1; }
    if (pc32) *pc32 = cp;
    return cp ? consumed : 0u;
}

static CDECL size_t tt_mbrtoc16(uint16_t *pc16, const char *s, size_t n, void *ps)
{
    static thread_local crt_mbstate_ def_st{};
    auto *st = ps ? (crt_mbstate_ *)ps : &def_st;
    if (!s) {
        if (st->b == 0x8002u) { memset(st, 0, sizeof *st); return 0u; }
        pc16 = nullptr; s = ""; n = 1;
    }
    if (st->b == 0x8002u) {
        if (pc16) *pc16 = (uint16_t)st->w;
        memset(st, 0, sizeof *st);
        return (size_t)-3;
    }
    uint32_t cp = 0;
    size_t r = tt_mbrtoc32(&cp, s, n, st);
    if (r == (size_t)-1 || r == (size_t)-2) return r;
    if (cp <= 0xFFFFu) {
        if (pc16) *pc16 = (uint16_t)cp;
        return r;
    }
    cp -= 0x10000u;
    if (pc16) *pc16 = (uint16_t)(0xD800u + (cp >> 10));
    st->w = 0xDC00u + (cp & 0x3FFu);
    st->b = 0x8002u;
    return r;
}

static CDECL void tt__NLG_Return(void) {}

TT_EXPORTS("ucrtbase", ucrt_c99_complex,
    TT_X(_NLG_Return),
    TT_X(_Cmulcc), TT_X(_Cmulcr), TT_X(_FCmulcc), TT_X(_FCmulcr),
    { "_LCbuild", (void *)tt__Cbuild }, { "_LCmulcc", (void *)tt__Cmulcc }, { "_LCmulcr", (void *)tt__Cmulcr },
    TT_X(cabs), TT_X(cabsf), { "cabsl", (void *)tt_cabs },
    TT_X(cacos), TT_X(cacosf), { "cacosl", (void *)tt_cacos },
    TT_X(cacosh), TT_X(cacoshf), { "cacoshl", (void *)tt_cacosh },
    { "cargl", (void *)tt_carg },
    TT_X(casin), TT_X(casinf), { "casinl", (void *)tt_casin },
    TT_X(casinh), TT_X(casinhf), { "casinhl", (void *)tt_casinh },
    TT_X(catan), TT_X(catanf), { "catanl", (void *)tt_catan },
    TT_X(catanh), TT_X(catanhf), { "catanhl", (void *)tt_catanh },
    TT_X(ccos), TT_X(ccosf), { "ccosl", (void *)tt_ccos },
    TT_X(ccosh), TT_X(ccoshf), { "ccoshl", (void *)tt_ccosh },
    TT_X(cexpf), { "cexpl", (void *)tt_cexp },
    { "cimagl", (void *)tt_cimag },
    TT_X(clog), TT_X(clogf), { "clogl", (void *)tt_clog },
    TT_X(clog10), TT_X(clog10f), { "clog10l", (void *)tt_clog10 },
    TT_X(conj), TT_X(conjf), { "conjl", (void *)tt_conj },
    TT_X(cpow), TT_X(cpowf), { "cpowl", (void *)tt_cpow },
    TT_X(cproj), TT_X(cprojf), { "cprojl", (void *)tt_cproj },
    { "creall", (void *)tt_creal },
    TT_X(csin), TT_X(csinf), { "csinl", (void *)tt_csin },
    TT_X(csinh), TT_X(csinhf), { "csinhl", (void *)tt_csinh },
    TT_X(csqrt), TT_X(csqrtf), { "csqrtl", (void *)tt_csqrt },
    TT_X(ctan), TT_X(ctanf), { "ctanl", (void *)tt_ctan },
    TT_X(ctanh), TT_X(ctanhf), { "ctanhl", (void *)tt_ctanh },
    TT_X(norm), TT_X(normf), { "norml", (void *)tt_norm },
    TT_X(c16rtomb), TT_X(c32rtomb), TT_X(mbrtoc16), TT_X(mbrtoc32),
    { "_o_mbrtoc16", (void *)tt_mbrtoc16 }, { "_o_mbrtoc32", (void *)tt_mbrtoc32 })

/* the C99 <math.h> functions are the UCRT's: msvcrt.dll exports none of them (Win11 26100; Wine's msvcrt.spec) */
TT_EXPORTS("ucrtbase", ucrt_c99_math,
    TT_X(acoshf), TT_X(acoshl), TT_X(asinhf), TT_X(asinhl), TT_X(atanhf), TT_X(atanhl), TT_X(expm1f), TT_X(expm1l),
    TT_X(log1pf), TT_X(log1pl), TT_X(erff), TT_X(erfl), TT_X(erfcf), TT_X(erfcl), TT_X(tgammaf), TT_X(tgammal),
    TT_X(lgammaf), TT_X(lgammal), TT_X(logbf), TT_X(logbl),
    TT_X(acosl), TT_X(asinl), TT_X(atanl), TT_X(cbrtl), TT_X(ceill), TT_X(cosl), TT_X(coshl), TT_X(expl), TT_X(exp2l),
    TT_X(fabsl), TT_X(floorl), TT_X(logl), TT_X(log10l), TT_X(log2l), TT_X(rintl), TT_X(roundl), TT_X(sinl), TT_X(sinhl),
    TT_X(sqrtl), TT_X(tanl), TT_X(tanhl), TT_X(truncl), TT_X(atan2l), TT_X(copysignl), TT_X(fdiml), TT_X(fdimf), TT_X(fmal),
    TT_X(fmaxl), TT_X(fminl), TT_X(fmodl), TT_X(frexpl), TT_X(hypotl), TT_X(ldexpl), TT_X(modfl), TT_X(powl),
    TT_X(remainderl), TT_X(remainderf), TT_X(remquo), TT_X(remquof), { "remquol", (void *)tt_remquo }, TT_X(nextafterf),
    TT_X(nextafterl), TT_X(nexttoward), TT_X(nexttowardf), TT_X(nexttowardl), TT_X(scalbn), TT_X(scalbnf), TT_X(scalbnl),
    TT_X(scalbln), TT_X(scalblnf), TT_X(scalblnl), TT_X(ilogb), TT_X(ilogbf), TT_X(ilogbl), TT_X(nan), TT_X(nanf), TT_X(nanl),
    TT_X(_Cbuild), TT_X(_FCbuild), TT_X(creal), TT_X(cimag), TT_X(carg), TT_X(crealf), TT_X(cimagf), TT_X(cargf), TT_X(cexp))

#define REFUSING(ucrt)                                                                                                             \
    { "_wcserror_s", (void *)tt__wcserror_s<ucrt> }, { "__wcserror_s", (void *)tt___wcserror_s<ucrt> },                            \
    { "_aligned_offset_malloc", (void *)tt__aligned_offset_malloc<ucrt, ENDS<ucrt>> }, { "_aligned_offset_realloc", (void *)tt__aligned_offset_realloc<ucrt> }, \
    { "_aligned_offset_recalloc", (void *)tt__aligned_offset_recalloc<ucrt> }, { "_aligned_malloc", (void *)tt__aligned_malloc<ucrt> },              \
    { "_aligned_realloc", (void *)tt__aligned_realloc<ucrt> }, { "_aligned_recalloc", (void *)tt__aligned_recalloc<ucrt> },        \
    { "_aligned_msize", (void *)tt__aligned_msize<ucrt> },                                                                         \
    { "_cputs", (void *)tt__cputs<ucrt> }, { "_cputws", (void *)tt__cputws<ucrt> }, { "_cgets", (void *)tt__cgets<ucrt> }
#define C99_O(name) { "_o_" #name, (void *)tt_##name<true, CRT_SHARED> }
TT_EXPORTS("ucrtbase", ucrt_c99_refusing, REFUSING(true), TT_UCRT(wmemcpy_s), TT_O(wmemcpy_s), C99_O(_wcserror_s), C99_O(_aligned_malloc),
    C99_O(_aligned_offset_malloc), C99_O(_aligned_realloc), C99_O(_aligned_msize), C99_O(_cputs), C99_O(_cputws), C99_O(_cgets))
TT_EXPORTS("msvcrt", crt_c99,
    TT_X(_isnanf), TT_X(_finitef), TT_X(_copysignf), TT_X(_nextafterf), TT_X(_logbf), TT_X(_chgsignf), TT_X(_chgsignl),
    TT_X(_copysignl),
    TT_X(lldiv), TT_X(imaxdiv), TT_X(imaxabs), TT_X(strtoimax), TT_X(strtoumax), TT_X(wcstoimax), TT_X(wcstoumax),
    TT_MSVCRT(wmemcpy_s),
    TT_X(_timespec32_get),
    REFUSING(false), TT_X(_heapmin), TT_X(_aligned_free),
    TT_X(_kbhit), { "_getch", (void *)tt__getch_conio }, TT_X(_ungetch), TT_X(_ungetwch), TT_X(_getwch), TT_X(_putch), TT_X(_putwch), TT_X(_getche), TT_X(_getwche),
    { "_getwch_nolock", (void *)tt__getwch }, { "_putwch_nolock", (void *)tt__putwch },
    { "_getch_nolock", (void *)tt__getch_conio }, { "_putch_nolock", (void *)tt__putch }, { "_ungetch_nolock", (void *)tt__ungetch },
    { "_getche_nolock", (void *)tt__getche }, { "_getwche_nolock", (void *)tt__getwche }, { "_ungetwch_nolock", (void *)tt__ungetwch })
