/* Wave 1057: Wine CRT conformance (msvcrt:file, ucrtbase:misc) on Windows 11 26100 terms:
 *   _O_U8TEXT _read with room for fewer than 4 UTF-16 units reads 4 bytes and fails with EINVAL when they do not fit;
 *   i386 math runs the host libm at 64-bit x87 precision whatever the program's _PC_ setting (exp(709.78) was inf);
 *   x64 pow underflow is ERANGE only without a matherr handler; ucrtbase's encoded fenv_t/fexcept_t; the _DN_ values.
 */
#include <windows.h>
#include <fcntl.h>
#include <float.h>
#include <io.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static void *gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

/* ---- _O_U8TEXT _read (Wine msvcrt file.c:1594) */
typedef int (__cdecl *open_t)(const char *, int, ...);
typedef int (__cdecl *read_t)(int, void *, unsigned);
typedef long (__cdecl *lseek_t)(int, long, int);
typedef int (__cdecl *close_t)(int);
typedef int *(__cdecl *errno_t_)(void);

static void test_u8_read(const char *dll)
{
    open_t p_open = (open_t)gp(dll, "_open");
    read_t p_read = (read_t)gp(dll, "_read");
    lseek_t p_lseek = (lseek_t)gp(dll, "_lseek");
    close_t p_close = (close_t)gp(dll, "_close");
    errno_t_ p_errno = (errno_t_)gp(dll, "_errno");
    CHECK(p_open && p_read && p_lseek && p_close && p_errno, "%s: lowio exports", dll);
    if (!p_open || !p_read || !p_lseek || !p_close || !p_errno) return;

    HANDLE h = CreateFileA("w1057_u8.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, "\xef\xbb\xbf" "a\r\nb", 7, &n, NULL) && n == 7, "write file");
    CloseHandle(h);

    unsigned char b[16];
    int fd = p_open("w1057_u8.txt", _O_RDONLY | _O_WTEXT);
    CHECK(fd >= 0, "%s: open", dll);
    if (fd < 0) return;
    memset(b, 0xcc, sizeof b);
    CHECK(p_read(fd, b, sizeof b) == 6 && !memcmp(b, "a\0\n\0b\0", 6), "%s: whole read", dll);
    /* room for 2 UTF-16 units: 4 bytes are read ("a\r\nb" = 3 units) and do not fit */
    *p_errno() = 0;
    CHECK(p_lseek(fd, 3, SEEK_SET) == 3, "%s: seek", dll);
    int r = p_read(fd, b, 4);
    CHECK(r == -1 && *p_errno() == EINVAL, "%s: small read r=%d errno=%d", dll, r, *p_errno());
    /* what fits is returned */
    CHECK(p_lseek(fd, 6, SEEK_SET) == 6 && p_read(fd, b, 2) == 2 && !memcmp(b, "b\0", 2), "%s: one unit", dll);
    CHECK(p_lseek(fd, 3, SEEK_SET) == 3 && p_read(fd, b, 6) == 6 && !memcmp(b, "a\0\n\0b\0", 6), "%s: 3 units", dll);
    /* misuse: an odd count */
    *p_errno() = 0;
    CHECK(p_lseek(fd, 3, SEEK_SET) == 3 && p_read(fd, b, 3) == -1 && *p_errno() == EINVAL, "%s: odd count", dll);
    p_close(fd);
    DeleteFileA("w1057_u8.txt");
}

/* ---- math */
typedef double (__cdecl *d1_t)(double);
typedef double (__cdecl *d2_t)(double, double);
typedef unsigned (__cdecl *controlfp_t)(unsigned, unsigned);
typedef double (__cdecl *d3_t)(double, double, double);
typedef float (__cdecl *f1_t)(float);
typedef float (__cdecl *f2_t)(float, float);
typedef float (__cdecl *f3_t)(float, float, float);

static int64_t ulps(double a, double b)
{
    int64_t x, y;
    memcpy(&x, &a, 8);
    memcpy(&y, &b, 8);
    if (x < 0) x = INT64_MIN - x;
    if (y < 0) y = INT64_MIN - y;
    return x > y ? x - y : y - x;
}

static int64_t ulpsf(float a, float b)
{
    int32_t x, y;
    memcpy(&x, &a, 4);
    memcpy(&y, &b, 4);
    if (x < 0) x = INT32_MIN - x;
    if (y < 0) y = INT32_MIN - y;
    return x > y ? (int64_t)x - y : (int64_t)y - x;
}

static void test_precision(const char *dll, const char *what)
{
    d1_t p_exp = (d1_t)gp(dll, "exp"), p_asin = (d1_t)gp(dll, "asin");
    d2_t p_pow = (d2_t)gp(dll, "pow"), p_hypot = (d2_t)gp(dll, "_hypot");
    errno_t_ p_errno = (errno_t_)gp(dll, "_errno");
    CHECK(p_exp && p_asin && p_pow && p_hypot && p_errno, "%s: math exports", dll);
    if (!p_exp || !p_asin || !p_pow || !p_hypot || !p_errno) return;
    volatile double a = 709.7, b = 709.782712893384, c = 2.5, d = 300.3, e = -0.21123414636181395, f = 3e200, g = 4e200;
    *p_errno() = -1;
    double r = p_exp(b);
    CHECK(ulps(r, 1.7976931348622732e+308) <= 2 && *p_errno() == -1, "%s %s: exp(709.782712893384) = %.17g errno %d", dll, what, r, *p_errno());
    r = p_exp(a);
    CHECK(ulps(r, 1.6549840276802644e+308) <= 2, "%s %s: exp(709.7) = %.17g", dll, what, r);
    r = p_pow(c, d);
    CHECK(ulps(r, 3.1723756242930357e+119) <= 2, "%s %s: pow(2.5, 300.3) = %.17g", dll, what, r);
    r = p_asin(e);
    CHECK(ulps(r, -0.21283742502449793) <= 2, "%s %s: asin = %.17g", dll, what, r);
    r = p_hypot(f, g);
    CHECK(ulps(r, 5e200) <= 2, "%s %s: _hypot = %.17g", dll, what, r);
    d1_t p_tanh = (d1_t)gp(dll, "tanh");
    CHECK(p_tanh != NULL, "%s: tanh", dll);
    volatile double t = 0.3;
    if (p_tanh) { r = p_tanh(t); CHECK(ulps(r, 0.2913126124515909) <= 2, "%s %s: tanh(0.3) = %.17g", dll, what, r); }
    if (strcmp(dll, "ucrtbase.dll")) return;   /* the C99 functions: msvcrt.dll does not have them all */
    /* inputs where the host's i386 libm is millions of ULPs off at 24 bits (the float ones 3 and 5): a libm
     * call the compiler moves out of X87LibmPrecision fails here */
    static const struct { const char *name; double x, want; } d1[] = {
        { "cbrt", 2.5, 1.3572088082974534 }, { "erf", 0.75, 0.71115563365351508 }, { "asinh", 0.9, 0.80886693565278245 },
    };
    for (int i = 0; i < 3; i++) {
        d1_t fn = (d1_t)gp(dll, d1[i].name);
        CHECK(fn != NULL, "%s: %s", dll, d1[i].name);
        volatile double x = d1[i].x;
        if (fn) { r = fn(x); CHECK(ulps(r, d1[i].want) <= 2, "%s %s: %s(%g) = %.17g", dll, what, d1[i].name, d1[i].x, r); }
    }
    static const struct { const char *name; float x, want; } f1[] = {
        { "cbrtf", 0x1.e7cdecp-1f, 0x1.f7cde6p-1f }, { "tanhf", 0x1.90a5c2p+2f, 0x1.ffff0ap-1f },
    };
    for (int i = 0; i < 2; i++) {
        f1_t fn = (f1_t)gp(dll, f1[i].name);
        CHECK(fn != NULL, "%s: %s", dll, f1[i].name);
        volatile float x = f1[i].x;
        if (fn) { float rf = fn(x); CHECK(ulpsf(rf, f1[i].want) <= 1, "%s %s: %s(%a) = %a", dll, what, f1[i].name, (double)f1[i].x, (double)rf); }
    }
    /* exact results: fma keeps the product's low bits, _hypotf scales */
    d3_t p_fma = (d3_t)gp(dll, "fma");
    f3_t p_fmaf = (f3_t)gp(dll, "fmaf");
    f2_t p_hypotf = (f2_t)gp(dll, "_hypotf");
    CHECK(p_fma && p_fmaf && p_hypotf, "%s: fma, fmaf, _hypotf", dll);
    volatile double fa = 0x1.00000004p+0, fc = -0x1.00000008p+0;   /* (1 + 2^-30)^2 - (1 + 2^-29) */
    volatile float ga = 0x1.001p+0f, gc = -0x1.002p+0f, hx = 0x1.8p+101f, hy = 0x1p+102f;   /* (1 + 2^-12)^2 - (1 + 2^-11); 3,4,5 * 2^100 */
    if (p_fma) { r = p_fma(fa, fa, fc); CHECK(r == 0x1p-60, "%s %s: fma = %a", dll, what, r); }
    if (p_fmaf) { float rf = p_fmaf(ga, ga, gc); CHECK(rf == 0x1p-24f, "%s %s: fmaf = %a", dll, what, (double)rf); }
    if (p_hypotf) { float rf = p_hypotf(hx, hy); CHECK(rf == 0x1.4p+102f, "%s %s: _hypotf = %a", dll, what, (double)rf); }
}

static void test_math(void)
{
    test_precision("msvcrt.dll", "default");
    test_precision("ucrtbase.dll", "default");
#ifdef __i386__
    /* Windows threads start at 53 bits (MinGW's startup fninit leaves 64), Direct3D sets 24: neither reaches libm,
     * and the program's setting is kept */
    controlfp_t p_controlfp = (controlfp_t)gp("ucrtbase.dll", "_controlfp");
    CHECK(p_controlfp != NULL, "_controlfp");
    if (p_controlfp) {
        static const struct { unsigned pc; const char *name; } pcs[] = { { _PC_53, "_PC_53" }, { _PC_24, "_PC_24" }, { _PC_64, "_PC_64" } };
        unsigned old = p_controlfp(0, 0);
        for (int i = 0; i < 3; i++) {
            p_controlfp(pcs[i].pc, _MCW_PC);
            test_precision("ucrtbase.dll", pcs[i].name);
            test_precision("msvcrt.dll", pcs[i].name);
            CHECK((p_controlfp(0, 0) & _MCW_PC) == pcs[i].pc, "%s kept", pcs[i].name);
        }
        p_controlfp(old, _MCW_PC);
    }
#endif
}

/* ---- pow underflow: ERANGE on x64 without a handler only (Win11 26100; Wine ucrtbase misc.c:868) */
struct ms_exception { int type; char *name; double arg1, arg2, retval; };
static int g_type;
static int __cdecl matherr_cb(struct ms_exception *e) { g_type = e->type; return 0; }
typedef void (__cdecl *setmatherr_t)(int (__cdecl *)(struct ms_exception *));

static void test_pow_underflow(void)
{
    d2_t p_pow = (d2_t)gp("ucrtbase.dll", "pow");
    errno_t_ p_errno = (errno_t_)gp("ucrtbase.dll", "_errno");
    setmatherr_t p_set = (setmatherr_t)gp("ucrtbase.dll", "__setusermatherr");
    CHECK(p_pow && p_errno && p_set, "pow exports");
    if (!p_pow || !p_errno || !p_set) return;
    volatile double big = 1e100, m10 = -10, two = 2, m1075 = -1075;
    *p_errno() = 0;
    double r = p_pow(two, m1075);
    CHECK(r == 0.0 && *p_errno() == (sizeof(void *) == 8 ? ERANGE : 0), "pow(2,-1075) no handler: errno %d", *p_errno());
    p_set(matherr_cb);
    *p_errno() = -1;
    g_type = -1;
    r = p_pow(big, m10);
    CHECK(r == 0.0 && *p_errno() == -1 && g_type == 4 /* _UNDERFLOW */, "pow(1e100,-10) handler: errno %d type %d", *p_errno(), g_type);
    *p_errno() = -1;
    g_type = -1;
    r = p_pow(two, m1075);
    CHECK(r == 0.0 && *p_errno() == -1 && g_type == 4, "pow(2,-1075) handler: errno %d type %d", *p_errno(), g_type);
    p_set(NULL);
}

/* ---- ucrtbase fenv_t / fexcept_t: x87 (x86) and SSE encoded in one ULONG (Wine ucrtbase misc.c test_fenv) */
#define MS_FE_INEXACT 0x1
#define MS_FE_UNDERFLOW 0x2
#define MS_FE_ALL 0x1f
#define MS_FE_TONEAREST 0
#define MS_FE_UPWARD 0x200
typedef struct { unsigned long ctl, stat; } ms_fenv_t;
static unsigned long fenc(unsigned e) { return sizeof(void *) == 8 ? e << 24 | e : e << 24 | e << 16 | e; }

static void test_fenv(void)
{
    int (__cdecl *p_fegetenv)(ms_fenv_t *) = (void *)gp("ucrtbase.dll", "fegetenv");
    int (__cdecl *p_fesetenv)(const ms_fenv_t *) = (void *)gp("ucrtbase.dll", "fesetenv");
    int (__cdecl *p_fesetround)(int) = (void *)gp("ucrtbase.dll", "fesetround");
    int (__cdecl *p_fegetround)(void) = (void *)gp("ucrtbase.dll", "fegetround");
    int (__cdecl *p_fetestexcept)(int) = (void *)gp("ucrtbase.dll", "fetestexcept");
    int (__cdecl *p_feclearexcept)(int) = (void *)gp("ucrtbase.dll", "feclearexcept");
    int (__cdecl *p_fegetexceptflag)(unsigned long *, int) = (void *)gp("ucrtbase.dll", "fegetexceptflag");
    int (__cdecl *p_fesetexceptflag)(const unsigned long *, int) = (void *)gp("ucrtbase.dll", "fesetexceptflag");
    int (__cdecl *p_feholdexcept)(ms_fenv_t *) = (void *)gp("ucrtbase.dll", "feholdexcept");
    int (__cdecl *p_feupdateenv)(const ms_fenv_t *) = (void *)gp("ucrtbase.dll", "feupdateenv");
    unsigned (__cdecl *p_clearfp)(void) = (void *)gp("ucrtbase.dll", "_clearfp");
    CHECK(p_fegetenv && p_fesetenv && p_fesetround && p_fegetround && p_fetestexcept && p_feclearexcept &&
          p_fegetexceptflag && p_fesetexceptflag && p_feholdexcept && p_feupdateenv && p_clearfp, "fenv exports");
    if (!p_fegetenv || !p_fesetenv || !p_fesetround || !p_fegetround || !p_fetestexcept || !p_feclearexcept ||
        !p_fegetexceptflag || !p_fesetexceptflag || !p_feholdexcept || !p_feupdateenv || !p_clearfp) return;

    ms_fenv_t env, env2;
    unsigned long ex;
    p_clearfp();
    CHECK(p_fegetenv(&env) == 0, "fegetenv");
    CHECK(env.ctl >> 24 == (env.ctl & 0xff) && (env.ctl & 0xff) == 0x3f, "encoded control %#lx", env.ctl);
    CHECK(env.stat == 0, "status %#lx", env.stat);
    CHECK(p_fesetround(MS_FE_UPWARD) == 0 && p_fegetenv(&env2) == 0 && env2.ctl != env.ctl, "rounding in the control word");
    CHECK(p_fesetenv(&env) == 0 && p_fegetround() == MS_FE_TONEAREST, "fesetenv restores");

    ex = fenc(MS_FE_ALL);
    CHECK(p_fesetexceptflag(&ex, MS_FE_INEXACT | MS_FE_UNDERFLOW) == 0, "fesetexceptflag");
    CHECK(p_fetestexcept(MS_FE_ALL) == (MS_FE_INEXACT | MS_FE_UNDERFLOW), "flags %#x", p_fetestexcept(MS_FE_ALL));
    ex = ~0ul;
    CHECK(p_fegetexceptflag(&ex, ~0) == 0 && ex == fenc(MS_FE_INEXACT | MS_FE_UNDERFLOW), "fegetexceptflag %#lx", ex);
    ex = ~0ul;
    CHECK(p_fegetexceptflag(&ex, MS_FE_UNDERFLOW) == 0 && ex == fenc(MS_FE_UNDERFLOW), "fegetexceptflag one %#lx", ex);
    /* the environment carries the flags too */
    CHECK(p_fegetenv(&env2) == 0 && env2.stat == fenc(MS_FE_INEXACT | MS_FE_UNDERFLOW), "status %#lx", env2.stat);
    CHECK(p_feclearexcept(~MS_FE_ALL) == 0 && p_fetestexcept(MS_FE_ALL) == (MS_FE_INEXACT | MS_FE_UNDERFLOW), "feclearexcept(~all)");
    /* misuse: no flags, NULL is not read */
    CHECK(p_fesetexceptflag(NULL, 0) == 0 && p_fetestexcept(MS_FE_ALL) == (MS_FE_INEXACT | MS_FE_UNDERFLOW), "fesetexceptflag(NULL, 0)");
    /* only the flags asked for */
    p_clearfp();
    ex = fenc(MS_FE_INEXACT | MS_FE_UNDERFLOW);
    CHECK(p_fesetexceptflag(&ex, MS_FE_UNDERFLOW) == 0 && p_fetestexcept(MS_FE_ALL) == MS_FE_UNDERFLOW, "one of two flags");
    ex = fenc(MS_FE_INEXACT);
    CHECK(p_fesetexceptflag(&ex, MS_FE_UNDERFLOW) == 0 && p_fetestexcept(MS_FE_ALL) == 0, "a flag not asked for");
    /* feholdexcept/feupdateenv take the same format */
    p_clearfp();
    CHECK(p_feholdexcept(&env2) == 0 && env2.ctl == env.ctl, "feholdexcept %#lx", env2.ctl);
    CHECK(p_feupdateenv(&env2) == 0 && p_fegetenv(&env2) == 0 && env2.ctl == env.ctl, "feupdateenv");
    p_clearfp();
}

static unsigned mxcsr(void) { unsigned v; __asm__ __volatile__("stmxcsr %0" : "=m"(v)); return v; }   /* no -msse for i686 */

/* ---- _DN_FLUSH_OPERANDS_SAVE_RESULTS is DAZ (MXCSR 0x40), _DN_SAVE_OPERANDS_FLUSH_RESULTS FTZ (0x8000) */
static void test_denormal_control(void)
{
    controlfp_t p_controlfp = (controlfp_t)gp("ucrtbase.dll", "_controlfp");
    CHECK(p_controlfp != NULL, "_controlfp");
    if (!p_controlfp) return;
    p_controlfp(0x02000000, 0x03000000);
    CHECK((mxcsr() & 0x8040) == 0x40 && (p_controlfp(0, 0) & 0x03000000) == 0x02000000, "flush operands: %#x", mxcsr());
    p_controlfp(0x03000000, 0x03000000);
    CHECK((mxcsr() & 0x8040) == 0x8000 && (p_controlfp(0, 0) & 0x03000000) == 0x03000000, "flush results: %#x", mxcsr());
    p_controlfp(0x01000000, 0x03000000);
    CHECK((mxcsr() & 0x8040) == 0x8040 && (p_controlfp(0, 0) & 0x03000000) == 0x01000000, "flush: %#x", mxcsr());
    p_controlfp(0, 0x03000000);
    CHECK((mxcsr() & 0x8040) == 0 && (p_controlfp(0, 0) & 0x03000000) == 0, "save");
}

int main(void)
{
    char dir[MAX_PATH];
    if (GetTempPathA(sizeof dir, dir)) SetCurrentDirectoryA(dir);
    test_u8_read("msvcrt.dll");
    test_u8_read("ucrtbase.dll");
    test_math();
    test_pow_underflow();
    test_fenv();
    test_denormal_control();
    if (g_fail) { printf("WAVE_1057 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1057 OK\n");
    return 0;
}
