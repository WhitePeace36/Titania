/*
 * The C99 parts of the Universal CRT that real programs import and msvcrt.cpp lacks: the float and
 * long double math variants (MSVC's long double is double), nan/scalbn/remquo/nexttoward/ilogb,
 * <inttypes.h> conversions and divisions, the _s variants of a few string/time functions, the
 * aligned-offset allocator, conio's echo/unget/wide calls, and the UCRT's "_o_" aliases (see
 * src/loader.cpp: _o_X resolves to X).
 */
#include "titania.h"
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

namespace {
template <class F> F crt(const char *n) { return (F)tt_builtin_lookup("msvcrt", n); }
int *crt_errno() { static int *(CDECL *f)(void); if (!f) f = crt<int *(CDECL *)(void)>("_errno"); return f(); }
int fail(int e) { *crt_errno() = e; return e; }
constexpr int EINVAL_ = 22, ERANGE_ = 34, EDOM_ = 33;
/* domain and range errors set the CRT's errno as the UCRT does */
template <class T> T checked(T r, T x)
{
    if (isnan(r) && !isnan(x)) fail(EDOM_);
    else if (isinf(r) && !isinf(x)) fail(ERANGE_);
    return r;
}
}

/* ------------------------------------------------------------------ math */
#define F1(n, c) static CDECL float tt_##n##f(float x) { return checked(c##f(x), x); } \
                 static CDECL double tt_##n##l(double x) { return checked(c(x), x); }
#define L1(n) static CDECL double tt_##n##l(double x) { return checked(n(x), x); }
F1(acosh, acosh) F1(asinh, asinh) F1(atanh, atanh) F1(expm1, expm1) F1(log1p, log1p) F1(erf, erf) F1(erfc, erfc)
F1(tgamma, tgamma) F1(lgamma, lgamma) F1(logb, logb) F1(nearbyint, nearbyint)
L1(acos) L1(asin) L1(atan) L1(cbrt) L1(ceil) L1(cos) L1(cosh) L1(exp) L1(exp2) L1(fabs) L1(floor) L1(log) L1(log10)
L1(log2) L1(rint) L1(round) L1(sin) L1(sinh) L1(sqrt) L1(tan) L1(tanh) L1(trunc)
static CDECL double tt_atan2l(double y, double x) { return atan2(y, x); }
static CDECL double tt_copysignl(double x, double y) { return copysign(x, y); }
static CDECL double tt_fdiml(double x, double y) { return fdim(x, y); }
static CDECL float tt_fdimf(float x, float y) { return fdimf(x, y); }
static CDECL double tt_fmal(double a, double b, double c) { return fma(a, b, c); }
static CDECL double tt_fmaxl(double x, double y) { return fmax(x, y); }
static CDECL double tt_fminl(double x, double y) { return fmin(x, y); }
static CDECL double tt_fmodl(double x, double y) { return fmod(x, y); }
static CDECL double tt_frexpl(double x, int *e) { return frexp(x, e); }
static CDECL double tt_hypotl(double x, double y) { return hypot(x, y); }
static CDECL double tt_ldexpl(double x, int e) { return checked(ldexp(x, e), x); }
static CDECL double tt_modfl(double x, double *i) { return modf(x, i); }
static CDECL double tt_powl(double x, double y) { return pow(x, y); }
static CDECL double tt_remainderl(double x, double y) { return remainder(x, y); }
static CDECL float tt_remainderf(float x, float y) { return remainderf(x, y); }
static CDECL double tt_remquo(double x, double y, int *q) { return remquo(x, y, q); }
static CDECL float tt_remquof(float x, float y, int *q) { return remquof(x, y, q); }
static CDECL double tt_remquol(double x, double y, int *q) { return remquo(x, y, q); }
static CDECL float tt_nextafterf(float x, float y) { return nextafterf(x, y); }
static CDECL double tt_nextafterl(double x, double y) { return nextafter(x, y); }
/* nexttoward's second argument is a long double, which is double for MSVC */
static CDECL double tt_nexttoward(double x, double y) { return nextafter(x, y); }
static CDECL float tt_nexttowardf(float x, double y) { return nexttowardf(x, (long double)y); }
static CDECL double tt_nexttowardl(double x, double y) { return nextafter(x, y); }
static CDECL double tt_scalbn(double x, int n) { return scalbn(x, n); }
static CDECL float tt_scalbnf(float x, int n) { return scalbnf(x, n); }
static CDECL double tt_scalbnl(double x, int n) { return scalbn(x, n); }
/* scalbln's exponent is a long: 32-bit on Windows */
static CDECL double tt_scalbln(double x, LONG n) { return scalbln(x, n); }
static CDECL float tt_scalblnf(float x, LONG n) { return scalblnf(x, n); }
static CDECL double tt_scalblnl(double x, LONG n) { return scalbln(x, n); }
static CDECL int tt_ilogb(double x) { return ilogb(x); }
static CDECL int tt_ilogbf(float x) { return ilogbf(x); }
static CDECL int tt_ilogbl(double x) { return ilogb(x); }
static CDECL long long tt_llroundf(float x) { return llroundf(x); }
static CDECL long long tt_llroundl(double x) { return llround(x); }
static CDECL long long tt_llrintf(float x) { return llrintf(x); }
static CDECL long long tt_llrintl(double x) { return llrint(x); }
static CDECL LONG tt_lroundl(double x) { return (LONG)lround(x); }
static CDECL LONG tt_lrintl(double x) { return (LONG)lrint(x); }
/* nan("n-char-sequence"): a quiet NaN; the sequence sets the payload as with strtod("NAN(...)") */
static CDECL double tt_nan(const char *s) { if (!s) { fail(EINVAL_); return 0; } return nan(s); }
static CDECL float tt_nanf(const char *s) { if (!s) { fail(EINVAL_); return 0; } return nanf(s); }
static CDECL double tt_nanl(const char *s) { return tt_nan(s); }
/* the x64 float forms of the old _ functions */
static CDECL int tt__isnanf(float x) { return isnan(x) ? 1 : 0; }
static CDECL int tt__finitef(float x) { return isfinite(x) ? 1 : 0; }
static CDECL float tt__copysignf(float x, float y) { return copysignf(x, y); }
static CDECL float tt__nextafterf(float x, float y) { return nextafterf(x, y); }
static CDECL float tt__logbf(float x) { return logbf(x); }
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
/* errno ERANGE on overflow is the host's: copy it to the CRT's */
static CDECL long long tt_strtoimax(const char *s, char **e, int b)
{
    errno = 0; long long r = strtoll(s, e, b);
    if (errno == ERANGE) fail(ERANGE_);
    return r;
}
static CDECL unsigned long long tt_strtoumax(const char *s, char **e, int b)
{
    errno = 0; unsigned long long r = strtoull(s, e, b);
    if (errno == ERANGE) fail(ERANGE_);
    return r;
}
static CDECL long long tt_wcstoimax(const WCHAR *s, WCHAR **e, int b) { return crt<long long (CDECL *)(const WCHAR *, WCHAR **, int)>("_wcstoi64")(s, e, b); }
static CDECL unsigned long long tt_wcstoumax(const WCHAR *s, WCHAR **e, int b) { return crt<unsigned long long (CDECL *)(const WCHAR *, WCHAR **, int)>("_wcstoui64")(s, e, b); }
static CDECL int tt_wmemcpy_s(WCHAR *d, size_t dn, const WCHAR *s, size_t n)
{
    if (!n) return 0;
    if (!d) return fail(EINVAL_);
    if (!s) { memset(d, 0, dn * sizeof(WCHAR)); return fail(EINVAL_); }
    if (n > dn) { memset(d, 0, dn * sizeof(WCHAR)); return fail(ERANGE_); }
    memcpy(d, s, n * sizeof(WCHAR));
    return 0;
}

/* ------------------------------------------------------------------ errors and time as text */
static CDECL int tt__wcserror_s(WCHAR *buf, size_t n, int e)
{
    if (!buf || !n) return fail(EINVAL_);
    const WCHAR *m = crt<WCHAR *(CDECL *)(int)>("_wcserror")(e);
    size_t l = tt_wcslen(m);
    if (l >= n) l = n - 1;                                   /* truncates, as strerror_s does */
    memcpy(buf, m, l * sizeof(WCHAR)); buf[l] = 0;
    return 0;
}
/* __wcserror_s: "prefix: message\n" (the user's text first, as _wperror prints it) */
static CDECL int tt___wcserror_s(WCHAR *buf, size_t n, const WCHAR *prefix)
{
    if (!buf || !n) return fail(EINVAL_);
    const WCHAR *m = crt<WCHAR *(CDECL *)(int)>("_wcserror")(*crt_errno());
    size_t o = 0;
    auto put = [&](const WCHAR *s) { for (; s && *s && o + 1 < n; s++) buf[o++] = *s; };
    static const WCHAR sep[] = { ':', ' ', 0 }, nl[] = { '\n', 0 };
    if (prefix && *prefix) { put(prefix); put(sep); }
    put(m); put(nl);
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
static CDECL void *tt__aligned_offset_malloc(size_t n, size_t al, size_t off)
{
    if (bad_align(al) || (off && off >= n)) { fail(EINVAL_); return nullptr; }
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
static CDECL void tt__aligned_free(void *p) { if (p) tt_heap_free(aligned_meta_base(p)); }
/* a failed realloc (EINVAL, ENOMEM) leaves the old block as it was; size 0 frees it */
static CDECL void *tt__aligned_offset_realloc(void *p, size_t n, size_t al, size_t off)
{
    if (!p) return tt__aligned_offset_malloc(n, al, off);
    if (!n) { tt__aligned_free(p); return nullptr; }
    void *q = tt__aligned_offset_malloc(n, al, off);
    if (!q) return nullptr;
    size_t old = aligned_meta_size(p);
    memcpy(q, p, old < n ? old : n);
    tt__aligned_free(p);
    return q;
}
static CDECL void *tt__aligned_offset_recalloc(void *p, size_t cnt, size_t sz, size_t al, size_t off)
{
    if (sz && cnt > (size_t)-1 / sz) { fail(12); return nullptr; }
    size_t n = cnt * sz, old = p ? aligned_meta_size(p) : 0;
    void *q = tt__aligned_offset_realloc(p, n, al, off);
    if (q && n > old) memset((uint8_t *)q + old, 0, n - old);
    return q;
}
static CDECL void *tt__aligned_malloc(size_t n, size_t al) { return tt__aligned_offset_malloc(n, al, 0); }
static CDECL void *tt__aligned_realloc(void *p, size_t n, size_t al) { return tt__aligned_offset_realloc(p, n, al, 0); }
static CDECL void *tt__aligned_recalloc(void *p, size_t cnt, size_t sz, size_t al) { return tt__aligned_offset_recalloc(p, cnt, sz, al, 0); }
/* _aligned_msize: the size asked for; NULL or a bad alignment is EINVAL, -1 */
static CDECL size_t tt__aligned_msize(void *p, size_t al, size_t off)
{
    (void)off;
    if (!p || bad_align(al)) { fail(EINVAL_); return (size_t)-1; }
    return aligned_meta_size(p);
}
/* _heapmin: give free memory back to the system */
extern "C" int malloc_trim(size_t);
static CDECL int tt__heapmin(void) { tt_heap_compact_process(); tt_nosuspend_enter(); malloc_trim(0); tt_nosuspend_leave(); return 0; }   /* (a no-suspend region: see HeapCompact) */

/* ------------------------------------------------------------------ conio: the console, not stdio. Input
 * comes from the terminal raw (no echo, no line buffering); _ungetch pushes one character back */
namespace {
int pushed = -1;
int con_out() { static int fd = -2; if (fd == -2) { int t = open("/dev/tty", O_WRONLY | O_CLOEXEC | O_NOCTTY); fd = t >= 0 ? t : 1; } return fd; }
int raw_byte()
{
    struct termios old, raw;
    bool tty = !tcgetattr(0, &old);
    if (tty) { raw = old; raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO); raw.c_cc[VMIN] = 1; raw.c_cc[VTIME] = 0; tcsetattr(0, TCSANOW, &raw); }
    unsigned char c = 0;
    ssize_t n;
    do { n = read(0, &c, 1); } while (n < 0 && errno == EINTR);
    if (tty) tcsetattr(0, TCSANOW, &old);
    return n == 1 ? (c == '\n' ? '\r' : c) : -1;
}
void put_utf8(unsigned cp)
{
    char b[4]; int k;
    if (cp < 0x80) { b[0] = (char)cp; k = 1; }
    else if (cp < 0x800) { b[0] = (char)(0xC0 | cp >> 6); b[1] = (char)(0x80 | (cp & 0x3F)); k = 2; }
    else { b[0] = (char)(0xE0 | cp >> 12); b[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); b[2] = (char)(0x80 | (cp & 0x3F)); k = 3; }
    ssize_t w;
    do { w = write(con_out(), b, (size_t)k); } while (w < 0 && errno == EINTR);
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
    struct pollfd p = { 0, POLLIN, 0 };
    return poll(&p, 1, 0) > 0 && (p.revents & POLLIN) ? 1 : 0;
}
static CDECL int tt__getch_conio(void) { if (pushed != -1) { int c = pushed; pushed = -1; return c; } return raw_byte(); }
static CDECL unsigned short tt__getwch(void)
{
    if (pushed != -1) { int c = pushed; pushed = -1; return (unsigned short)c; }
    int c = raw_byte();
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
    do { w = write(con_out(), &b, 1); } while (w < 0 && errno == EINTR);
    return w == 1 ? (c & 0xFF) : -1;
}
static CDECL unsigned short tt__putwch(unsigned short c) { put_utf8(c); return c; }
static CDECL int tt__getche(void) { int c = tt__getch_conio(); if (c >= 0) tt__putch(c); return c; }
static CDECL unsigned short tt__getwche(void) { unsigned short c = tt__getwch(); if (c != 0xFFFF) tt__putwch(c); return c; }
static CDECL int tt__cputs(const char *s)
{
    if (!s) { fail(EINVAL_); return -1; }
    size_t n = strlen(s), off = 0;
    int fd = con_out();
    while (off < n) {
        ssize_t w = write(fd, s + off, n - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
static CDECL int tt__cputws(const WCHAR *s)
{
    if (!s) { fail(EINVAL_); return -1; }
    for (; *s; s++) put_utf8(*s);
    return 0;
}
static CDECL char *tt__cgets(char *str)
{
    if (!str || (unsigned char)str[0] == 0) { fail(EINVAL_); return nullptr; }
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
static CDECL double tt_carg(ms_dcomplex z) { return atan2(z.i, z.r); }
static CDECL float tt_crealf(ms_fcomplex z) { return z.r; }
static CDECL float tt_cimagf(ms_fcomplex z) { return z.i; }
static CDECL float tt_cargf(ms_fcomplex z) { return atan2f(z.i, z.r); }
static CDECL CALLER_POPS_RESULT_PTR ms_dcomplex tt_cexp(ms_dcomplex z)
{
    double x = z.r, y = z.i;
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
        return out;
    }
    if (isnan(x)) {
        out.r = NAN;
        out.i = (y == 0.0) ? y : NAN;
        return out;
    }
    if (!isfinite(y)) {
        if (isinf(y)) errno = EDOM;
        out.r = NAN; out.i = NAN;
        return out;
    }
    if (y == 0.0) {
        double e = exp(x);
        if (isinf(e)) errno = ERANGE;
        out.r = e; out.i = y;
        return out;
    }
    if (x > 700.0) {
        long double el = expl((long double)x);
        double cy = cos(y), sy = sin(y);
        out.r = (double)(el * (long double)cy);
        out.i = (double)(el * (long double)sy);
        if (isinf(out.r) || isinf(out.i)) errno = ERANGE;
        return out;
    }
    double e = exp(x);
    out.r = e * cos(y);
    out.i = e * sin(y);
    if (isinf(out.r) || isinf(out.i)) errno = ERANGE;
    return out;
}

TT_EXPORTS("msvcrt", crt_c99,
    TT_X(acoshf), TT_X(acoshl), TT_X(asinhf), TT_X(asinhl), TT_X(atanhf), TT_X(atanhl), TT_X(expm1f), TT_X(expm1l),
    TT_X(log1pf), TT_X(log1pl), TT_X(erff), TT_X(erfl), TT_X(erfcf), TT_X(erfcl), TT_X(tgammaf), TT_X(tgammal),
    TT_X(lgammaf), TT_X(lgammal), TT_X(logbf), TT_X(logbl), TT_X(nearbyintf), TT_X(nearbyintl),
    TT_X(acosl), TT_X(asinl), TT_X(atanl), TT_X(cbrtl), TT_X(ceill), TT_X(cosl), TT_X(coshl), TT_X(expl), TT_X(exp2l),
    TT_X(fabsl), TT_X(floorl), TT_X(logl), TT_X(log10l), TT_X(log2l), TT_X(rintl), TT_X(roundl), TT_X(sinl), TT_X(sinhl),
    TT_X(sqrtl), TT_X(tanl), TT_X(tanhl), TT_X(truncl), TT_X(atan2l), TT_X(copysignl), TT_X(fdiml), TT_X(fdimf), TT_X(fmal),
    TT_X(fmaxl), TT_X(fminl), TT_X(fmodl), TT_X(frexpl), TT_X(hypotl), TT_X(ldexpl), TT_X(modfl), TT_X(powl),
    TT_X(remainderl), TT_X(remainderf), TT_X(remquo), TT_X(remquof), TT_X(remquol), TT_X(nextafterf), TT_X(nextafterl),
    TT_X(nexttoward), TT_X(nexttowardf), TT_X(nexttowardl), TT_X(scalbn), TT_X(scalbnf), TT_X(scalbnl), TT_X(scalbln),
    TT_X(scalblnf), TT_X(scalblnl), TT_X(ilogb), TT_X(ilogbf), TT_X(ilogbl), TT_X(llroundf), TT_X(llroundl), TT_X(llrintf),
    TT_X(llrintl), TT_X(lroundl), TT_X(lrintl), TT_X(nan), TT_X(nanf), TT_X(nanl),
    TT_X(_isnanf), TT_X(_finitef), TT_X(_copysignf), TT_X(_nextafterf), TT_X(_logbf), TT_X(_chgsignf), TT_X(_chgsignl),
    TT_X(_copysignl),
    TT_X(lldiv), TT_X(imaxdiv), TT_X(imaxabs), TT_X(strtoimax), TT_X(strtoumax), TT_X(wcstoimax), TT_X(wcstoumax),
    TT_X(wmemcpy_s),
    TT_X(_wcserror_s), TT_X(__wcserror_s),
    TT_X(_timespec32_get),
    TT_X(_aligned_offset_malloc), TT_X(_aligned_offset_realloc), TT_X(_aligned_offset_recalloc), TT_X(_heapmin),
    TT_X(_aligned_malloc), TT_X(_aligned_free), TT_X(_aligned_realloc), TT_X(_aligned_recalloc), TT_X(_aligned_msize),
    TT_X(_kbhit), { "_getch", (void *)tt__getch_conio }, TT_X(_ungetch), TT_X(_ungetwch), TT_X(_getwch), TT_X(_putch), TT_X(_putwch), TT_X(_getche), TT_X(_getwche),
    TT_X(_cputs), TT_X(_cputws), TT_X(_cgets), { "_getwch_nolock", (void *)tt__getwch }, { "_putwch_nolock", (void *)tt__putwch },
    { "_getch_nolock", (void *)tt__getch_conio }, { "_putch_nolock", (void *)tt__putch }, { "_ungetch_nolock", (void *)tt__ungetch },
    { "_getche_nolock", (void *)tt__getche }, { "_getwche_nolock", (void *)tt__getwche }, { "_ungetwch_nolock", (void *)tt__ungetwch },
    TT_X(_Cbuild), TT_X(_FCbuild), TT_X(creal), TT_X(cimag), TT_X(carg), TT_X(crealf), TT_X(cimagf), TT_X(cargf), TT_X(cexp))
