/* CRT details that native DLLs built against the UCRT depend on (DXVK, VKD3D-Proton):
 * setjmp/longjmp (mingw-UCRT emits __intrinsic_setjmp), Unicode wide ctype, wctype().
 * Run with TITANIA_STRICT=1 so any unimplemented import aborts. */
#include <stdio.h>
#include <setjmp.h>
#include <wctype.h>
#include <wchar.h>
#include <windows.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static jmp_buf jb;
static volatile int depth;
__attribute__((noinline)) static void jump_back(int v) { depth++; longjmp(jb, v); }

__attribute__((noinline)) static double xmm_work(double x) {
    /* keep values live in callee-saved xmm registers across setjmp/longjmp */
    register double a = x * 1.5, b = x * 2.5, c = x * 3.5;
    volatile int round = 0;
    if (setjmp(jb) == 0) { jump_back(0); }
    round++;
    return a + b + c + round;
}

#ifndef _WIN64
/* _libm_sse2_*: operands in XMM0/XMM1, result in XMM0 */
__attribute__((target("sse2"), noinline)) static double sse_call2(void *fn, double a, double b)
{
    double r;
    __asm__ volatile("movsd %1, %%xmm0\n\tmovsd %2, %%xmm1\n\tcall *%3\n\tmovsd %%xmm0, %0" : "=m"(r) : "m"(a), "m"(b), "r"(fn)
                     : "eax", "ecx", "edx", "xmm0", "xmm1", "memory");
    return r;
}
/* the helpers called with esp = off mod 16 at the call (off 0, 4, 8, 12): Windows promises 4-byte alignment only.
 * The operands are loaded before esp moves (an "m" operand may be esp-relative) */
__attribute__((target("sse2"), noinline)) static double sse_call2_at(void *fn, double a, double b, unsigned off)
{
    double r;
    __asm__ volatile("movsd %1, %%xmm0\n\tmovsd %2, %%xmm1\n\tmovl %%esp, %%esi\n\tandl $-16, %%esp\n\tsubl %4, %%esp\n\t"
                     "call *%3\n\tmovl %%esi, %%esp\n\tmovsd %%xmm0, %0"
                     : "=m"(r) : "m"(a), "m"(b), "r"(fn), "r"(off) : "eax", "ecx", "edx", "esi", "xmm0", "xmm1", "memory");
    return r;
}
/* _CI*: x in ST(0) (binary: x in ST(1), y in ST(0)) */
__attribute__((noinline)) static double ci_call_at(void *fn, double x, double y, int binary, unsigned off)
{
    double r;
    if (binary)
        __asm__ volatile("fldl %1\n\tfldl %2\n\tmovl %%esp, %%esi\n\tandl $-16, %%esp\n\tsubl %4, %%esp\n\t"
                         "call *%3\n\tmovl %%esi, %%esp\n\tfstpl %0"
                         : "=m"(r) : "m"(x), "m"(y), "r"(fn), "r"(off) : "eax", "ecx", "edx", "esi", "memory");
    else
        __asm__ volatile("fldl %1\n\tmovl %%esp, %%esi\n\tandl $-16, %%esp\n\tsubl %3, %%esp\n\t"
                         "call *%2\n\tmovl %%esi, %%esp\n\tfstpl %0"
                         : "=m"(r) : "m"(x), "r"(fn), "r"(off) : "eax", "ecx", "edx", "esi", "memory");
    return r;
}
static int same_bits(double a, double b) { return !memcmp(&a, &b, sizeof a); }
/* Every x87/SSE2 math helper from each stack alignment: the host's libm is entered as its ABI wants (esp = 12
 * mod 16), bit-identical to msvcrt's own function. Bug: the helpers passed the program's alignment on, and a
 * lib32 libm that spills with movaps (CachyOS, x86-64-v3) faulted inside sin()/pow() of a /arch:SSE2 program.
 * The probes (TITANIA_TEST_HOOKS=1) are the helpers' four shapes around a stand-in for libm that adds the
 * misalignment of its argument block to the result. */
static void math_helper_alignment_tests(void)
{
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    static const char *un[] = { "acos", "asin", "atan", "cos", "cosh", "exp", "log", "log10", "sin", "sinh", "sqrt", "tan", "tanh" };
    static const char *bin[] = { "atan2", "fmod", "pow" };
    static const char *sse[] = { "acos", "asin", "atan", "cos", "exp", "log", "log10", "sin", "sqrt", "tan" };
    /* edge values: zeros of both signs, the domain ends, out of domain, huge arguments, infinities, NaN */
    const double inf = __builtin_inf(), nan = __builtin_nan("");
    const double xs[] = { 0.5, -0.0, 0.0, 1.0, -1.0, 2.0, 1e300, -1e-310, 710.0, inf, -inf, nan };
    const double ys[] = { 10.0, -1.0, 0.0, 0.5, -0.0, inf, nan };
    void *p[4] = { GetProcAddress(crt, "TitaniaMathProbeCI1"), GetProcAddress(crt, "TitaniaMathProbeCI2"),
                   GetProcAddress(crt, "TitaniaMathProbeSSE1"), GetProcAddress(crt, "TitaniaMathProbeSSE2") };
    CHECK(p[0] && p[1] && p[2] && p[3]);
    for (unsigned off = 0; off < 16; off += 4) {
        char fn[48];
        if (p[0] && p[1] && p[2] && p[3]) {
            double r[4] = { ci_call_at(p[0], 2.5, 0, 0, off), ci_call_at(p[1], 2.5, 0.5, 1, off),
                            sse_call2_at(p[2], 2.5, 0, off), sse_call2_at(p[3], 2.5, 0.5, off) };
            for (int i = 0; i < 4; i++)
                if (r[i] != (i & 1 ? 2.0 : 2.5)) { printf("FAIL probe %d at %u mod 16: %g (libm misaligned by %g)\n", i, off, r[i], r[i] - (i & 1 ? 2.0 : 2.5)); fails++; }
        }
        for (size_t f = 0; f < sizeof un / sizeof *un; f++) {
            double (__cdecl *ref)(double) = (double (__cdecl *)(double))GetProcAddress(crt, un[f]);
            snprintf(fn, sizeof fn, "_CI%s", un[f]);
            void *h = GetProcAddress(crt, fn);
            CHECK(ref && h);
            if (!ref || !h) continue;
            for (size_t i = 0; i < sizeof xs / sizeof *xs; i++) {
                double want = ref(xs[i]), got = ci_call_at(h, xs[i], 0, 0, off);
                if (!same_bits(got, want)) { printf("FAIL %s(%g) at %u mod 16: %.17g, want %.17g\n", fn, xs[i], off, got, want); fails++; }
            }
        }
        for (size_t f = 0; f < sizeof bin / sizeof *bin; f++) {
            double (__cdecl *ref)(double, double) = (double (__cdecl *)(double, double))GetProcAddress(crt, bin[f]);
            snprintf(fn, sizeof fn, "_CI%s", bin[f]);
            void *h = GetProcAddress(crt, fn);
            snprintf(fn, sizeof fn, "_libm_sse2_%s_precise", bin[f]);
            void *hs = !strcmp(bin[f], "pow") ? GetProcAddress(crt, fn) : (void *)1;
            CHECK(ref && h && hs);
            if (!ref || !h || !hs) continue;
            for (size_t i = 0; i < sizeof xs / sizeof *xs; i++)
                for (size_t j = 0; j < sizeof ys / sizeof *ys; j++) {
                    double want = ref(xs[i], ys[j]), got = ci_call_at(h, xs[i], ys[j], 1, off);
                    if (!same_bits(got, want)) { printf("FAIL _CI%s(%g, %g) at %u mod 16: %.17g, want %.17g\n", bin[f], xs[i], ys[j], off, got, want); fails++; }
                    if (hs == (void *)1) continue;
                    got = sse_call2_at(hs, xs[i], ys[j], off);
                    if (!same_bits(got, want)) { printf("FAIL %s(%g, %g) at %u mod 16: %.17g, want %.17g\n", fn, xs[i], ys[j], off, got, want); fails++; }
                }
        }
        for (size_t f = 0; f < sizeof sse / sizeof *sse; f++) {
            double (__cdecl *ref)(double) = (double (__cdecl *)(double))GetProcAddress(crt, sse[f]);
            snprintf(fn, sizeof fn, "_libm_sse2_%s_precise", sse[f]);
            void *h = GetProcAddress(crt, fn);
            CHECK(ref && h);
            if (!ref || !h) continue;
            for (size_t i = 0; i < sizeof xs / sizeof *xs; i++) {
                double want = ref(xs[i]), got = sse_call2_at(h, xs[i], 99.0, off);
                if (!same_bits(got, want)) { printf("FAIL %s(%g) at %u mod 16: %.17g, want %.17g\n", fn, xs[i], off, got, want); fails++; }
            }
        }
    }
}
#endif
/* _dup vs _dup2 concurrency helpers (audit Critical #9) */
typedef int (__cdecl *dup_fn)(int);
typedef int (__cdecl *dup2_fn)(int, int);
typedef int (__cdecl *close_fn)(int);
struct dup_ctx { dup_fn pdup; dup2_fn pdup2; close_fn pclose; int fd0, fd1; volatile LONG stop; };
static DWORD WINAPI dup_worker(void *arg)
{
    struct dup_ctx *c = (struct dup_ctx *)arg;
    for (int i = 0; i < 400; i++) {
        int d = c->pdup(c->fd0);
        if (d >= 0) c->pclose(d);
    }
    return 0;
}
static DWORD WINAPI dup2_worker(void *arg)
{
    struct dup_ctx *c = (struct dup_ctx *)arg;
    for (int i = 0; i < 400; i++) c->pdup2(c->fd0, c->fd1);
    return 0;
}

/* UCRT onexit table & >256 _onexit helpers (audit High #16) */
typedef int (__cdecl *onexit_cb_t)(void);
typedef struct { onexit_cb_t *first, *last, *end; } ucrt_onexit_table_t;
static int (__cdecl *p_reg_onexit)(ucrt_onexit_table_t *, onexit_cb_t);
static ucrt_onexit_table_t *g_rereg_tbl;
static int g_tbl_calls, g_tbl_rereg_calls;
static int __cdecl tbl_leaf_cb(void) { g_tbl_calls++; return 0; }
static int __cdecl tbl_extra_cb(void) { g_tbl_rereg_calls++; return 0; }
static int __cdecl tbl_rereg_cb(void)
{
    g_tbl_calls++;
    /* Register 64 new functions during execution to force realloc(t->first) mid-execute */
    for (int i = 0; i < 64; i++) p_reg_onexit(g_rereg_tbl, tbl_extra_cb);
    return 0;
}
static volatile LONG g_env_stop;
static DWORD WINAPI env_mut_worker(void *arg)
{
    (void)arg;
    char val[32];
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&g_env_stop, 0, 0); i++) {
        snprintf(val, sizeof val, "v%d", i);
        SetEnvironmentVariableA("TT_CRT_ENV_RACE", val);
    }
    return 0;
}
/* rand's seed is per thread (the CRT's per-thread data): a new thread starts from seed 1, whatever another
 * thread seeded (wave 819; bug: one process-wide unsynchronised seed) */
static DWORD WINAPI rand_worker(void *p) { int *out = (int *)p; for (int i = 0; i < 3; i++) out[i] = rand(); return 0; }
static int g_exit_count;
static void __cdecl exit_counter_fn(void) { g_exit_count++; }
static void __cdecl exit_report_fn(void) { printf("ONEXIT=%d\n", g_exit_count); fflush(stdout); }

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "fastfail")) {           /* __fastfail(FAST_FAIL_FATAL_APP_EXIT) */
        __asm__ volatile("int $0x29" :: "c"(7));
        printf("FASTFAIL RETURNED\n");
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "onexit_child")) {
        /* Registered first -> runs last (LIFO), printing the count of the 300 handlers registered after it */
        atexit(exit_report_fn);
        for (int i = 0; i < 300; i++) {
            if (atexit(exit_counter_fn) != 0) return 2;
        }
        return 0;
    }
    /* setjmp returns 0, longjmp(…, 0) makes it return 1, locals declared volatile survive */
    volatile int counter = 0;
    int r = setjmp(jb);
    if (r == 0) { counter = 41; jump_back(0); }
    CHECK(r == 1); CHECK(counter == 41); CHECK(depth == 1);
    r = setjmp(jb);
    if (r == 0) jump_back(7);
    CHECK(r == 7);
    CHECK(xmm_work(2.0) == 3.0 + 5.0 + 7.0 + 1.0);

    /* wide ctype is Unicode, independent of the narrow C locale */
    CHECK(iswalpha(0xE9)); CHECK(iswlower(0xE9)); CHECK(!iswupper(0xE9));
    CHECK(iswupper(0xC9)); CHECK(iswalpha(0x3B1));          /* é É α */
    CHECK(iswspace(0x3000)); CHECK(iswpunct(0x2014));        /* ideographic space, em dash */
    CHECK(iswdigit(L'5')); CHECK(!iswalpha(L'5')); CHECK(iswxdigit(L'f')); CHECK(!iswxdigit(L'g'));
    CHECK(iswalnum(0xE9)); CHECK(iswprint(L' ')); CHECK(!iswprint(L'\n')); CHECK(iswcntrl(L'\n'));
    CHECK(iswblank(L'\t')); CHECK(iswgraph(L'x')); CHECK(!iswgraph(L' '));
    /* case mapping, unlike classification, follows the CRT locale: "C" maps only ASCII */
    CHECK(towupper(L'a') == L'A'); CHECK(towlower(L'Z') == L'z'); CHECK(towupper(0xE9) == 0xE9);
    wctype_t alpha = wctype("alpha"), upper = wctype("upper"), space = wctype("space");
    CHECK(alpha && upper && space); CHECK(wctype("nonsense") == 0);
    CHECK(iswctype(0xE9, alpha)); CHECK(!iswctype(0xE9, upper)); CHECK(iswctype(L'Q', upper));
    CHECK(iswctype(0x3000, space)); CHECK(!iswctype(L'1', alpha));
    CHECK(iswascii(L'A') && !iswascii(0xE9));

    /* old msvcrt putc/getc macros call _flsbuf/_filbuf (VLC's plugins use them) */
    {
        HMODULE ms = LoadLibraryA("msvcrt.dll");
        int (__cdecl *flsbuf)(int, FILE *) = (int (__cdecl *)(int, FILE *))GetProcAddress(ms, "_flsbuf");
        int (__cdecl *filbuf)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ms, "_filbuf");
        FILE *(__cdecl *ms_fopen)(const char *, const char *) = (FILE *(__cdecl *)(const char *, const char *))GetProcAddress(ms, "fopen");
        int (__cdecl *ms_fclose)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ms, "fclose");
        void (__cdecl *ms_rewind)(FILE *) = (void (__cdecl *)(FILE *))GetProcAddress(ms, "rewind");
        int (__cdecl *ms_fgetc)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ms, "fgetc");
        CHECK(flsbuf && filbuf && ms_fopen && ms_fclose && ms_rewind && ms_fgetc);
        FILE *f = ms_fopen ? ms_fopen("flsbuf.tmp", "w+b") : NULL;
        CHECK(f != NULL);
        if (f) {
            CHECK(flsbuf('Q', f) == 'Q' && flsbuf(0x1A5, f) == 0xA5);   /* the character is stored as unsigned char */
            ms_rewind(f);
            /* _filbuf fills the buffer and returns its first byte; the rest is buffered (fgetc), and a
             * _filbuf at the end of the file reads nothing */
            CHECK(filbuf(f) == 'Q' && ms_fgetc(f) == 0xA5 && filbuf(f) == EOF);
            ms_fclose(f);
        }
        DeleteFileA("flsbuf.tmp");
    }

    /* secure bounded printf: _TRUNCATE cuts and returns -1; a count limits; overflow empties */
    {
        wchar_t wb[8]; char nb[8];
        CHECK(_snwprintf_s(wb, 8, _TRUNCATE, L"%ls %ls", L"ab", L"cd") == 5 && !wcscmp(wb, L"ab cd"));
        CHECK(_snwprintf_s(wb, 8, _TRUNCATE, L"%ls", L"0123456789") == -1 && !wcscmp(wb, L"0123456"));
        CHECK(_snwprintf_s(wb, 8, 3, L"%d", 12345) == -1 && !wcscmp(wb, L"123"));
        CHECK(_snprintf_s(nb, 8, _TRUNCATE, "%s-%d", "x", 7) == 3 && !strcmp(nb, "x-7"));
        CHECK(_scwprintf(L"%d:%ls", 42, L"abc") == 6);
    }
    /* regression: %a without a precision gave glibc's shortest form ("0x1p+0"); Windows prints every hex digit */
    {
        char hb[96];
        CHECK(_snprintf(hb, sizeof hb, "%a|%A|%.2a", 1.0, -0.5, 1.0) > 0 && !strcmp(hb, "0x1.0000000000000p+0|-0X1.0000000000000P-1|0x1.00p+0"));
        CHECK(_snprintf(hb, sizeof hb, "%a", 0.0) > 0 && !strcmp(hb, "0x0.0000000000000p+0"));
    }

    /* wide number parsing: end pointers count characters */
    {
        wchar_t *end;
        CHECK(_wcstoui64(L"  0x1Fz", &end, 16) == 0x1F && *end == L'z');
        CHECK(_wcstoui64(L"18446744073709551615", NULL, 10) == 18446744073709551615ull);
        CHECK(wcstoll(L"-42é", &end, 10) == -42 && *end == 0xE9);
        CHECK(_wtoi64(L"9000000000") == 9000000000ll);
        CHECK(wcstoul(L"777", &end, 8) == 511 && *end == 0);
        CHECK(wcstof(L"2.5e1x", &end) == 25.0f && *end == L'x');
    }

#ifndef _WIN64
    /* x86 math helpers with private conventions: x87 stack (_CI*) and XMM0/XMM1 (_libm_sse2_*) */
    {
        HMODULE crt = GetModuleHandleA("msvcrt.dll");
        void *cipow = GetProcAddress(crt, "_CIpow"), *cisin = GetProcAddress(crt, "_CIsin");
        void *ssepow = GetProcAddress(crt, "_libm_sse2_pow_precise"), *ssesqrt = GetProcAddress(crt, "_libm_sse2_sqrt_precise");
        CHECK(cipow && cisin && ssepow && ssesqrt);
        if (cipow && cisin && ssepow && ssesqrt) {
            double x = 2.0, y = 10.0, r = 0, z = 0.0;
            __asm__ volatile("fldl %1\n\tfldl %2\n\tcall *%3\n\tfstpl %0" : "=m"(r) : "m"(x), "m"(y), "r"(cipow) : "eax", "ecx", "edx", "memory");
            CHECK(r == 1024.0);
            __asm__ volatile("fldl %1\n\tcall *%2\n\tfstpl %0" : "=m"(r) : "m"(z), "r"(cisin) : "eax", "ecx", "edx", "memory");
            CHECK(r == 0.0);
            CHECK(sse_call2(ssepow, x, y) == 1024.0);
            CHECK(sse_call2(ssesqrt, 16.0, 0.0) == 4.0);
        }
    }
    math_helper_alignment_tests();
#endif
    /* C++ runtime entry points of msvcrt.dll: operator new/delete, handlers */
    {
        HMODULE crt = GetModuleHandleA("msvcrt.dll");
        if (!crt) crt = LoadLibraryA("msvcrt.dll");
#ifdef _WIN64
        const char *nn = "??2@YAPEAX_K@Z", *dd = "??3@YAXPEAX@Z";
#else
        const char *nn = "??2@YAPAXI@Z", *dd = "??3@YAXPAX@Z";
#endif
        void *(__cdecl *op_new)(size_t) = (void *(__cdecl *)(size_t))GetProcAddress(crt, nn);
        void (__cdecl *op_delete)(void *) = (void (__cdecl *)(void *))GetProcAddress(crt, dd);
        typedef void (__cdecl *ph_t)(void);
        ph_t (__cdecl *set_ph)(ph_t) = (ph_t (__cdecl *)(ph_t))GetProcAddress(crt, "_set_purecall_handler");
        ph_t (__cdecl *get_ph)(void) = (ph_t (__cdecl *)(void))GetProcAddress(crt, "_get_purecall_handler");
        CHECK(op_new && op_delete && set_ph && get_ph && GetProcAddress(crt, "_purecall") && GetProcAddress(crt, "?terminate@@YAXXZ"));
        if (op_new && op_delete && set_ph && get_ph) {
            CHECK(op_new((size_t)-1 / 2) == NULL);                              /* error: no memory, no new handler -> NULL */
            int *p = (int *)op_new(64);
            CHECK(p != NULL);                                                   /* success */
            if (p) { p[15] = 7; CHECK(p[15] == 7); }
            op_delete(p);
            op_delete(NULL);                                                    /* deleting NULL is allowed */
            CHECK(get_ph() == NULL);
            CHECK(set_ph((ph_t)abort) == NULL && get_ph() == (ph_t)abort && set_ph(NULL) == (ph_t)abort);
        }
    }
#ifndef _WIN64
    /* 32-bit kernel32 exports the Interlocked functions */
    {
        HMODULE k = GetModuleHandleA("kernel32.dll");
        LONG (WINAPI *inc)(volatile LONG *) = (LONG (WINAPI *)(volatile LONG *))GetProcAddress(k, "InterlockedIncrement");
        LONG (WINAPI *dec)(volatile LONG *) = (LONG (WINAPI *)(volatile LONG *))GetProcAddress(k, "InterlockedDecrement");
        LONG (WINAPI *cmpx)(volatile LONG *, LONG, LONG) = (LONG (WINAPI *)(volatile LONG *, LONG, LONG))GetProcAddress(k, "InterlockedCompareExchange");
        LONG (WINAPI *xchg)(volatile LONG *, LONG) = (LONG (WINAPI *)(volatile LONG *, LONG))GetProcAddress(k, "InterlockedExchange");
        LONGLONG (WINAPI *cmpx64)(volatile LONGLONG *, LONGLONG, LONGLONG) = (LONGLONG (WINAPI *)(volatile LONGLONG *, LONGLONG, LONGLONG))GetProcAddress(k, "InterlockedCompareExchange64");
        CHECK(inc && dec && cmpx && xchg && cmpx64);
        if (inc && dec && cmpx && xchg && cmpx64) {
            volatile LONG v = 5; volatile LONGLONG w = 0x100000000LL;
            CHECK(inc(&v) == 6 && dec(&v) == 5);
            CHECK(cmpx(&v, 9, 4) == 5 && v == 5);                               /* error: comparand differs, nothing stored */
            CHECK(cmpx(&v, 9, 5) == 5 && v == 9);                               /* success */
            CHECK(xchg(&v, 1) == 9 && v == 1);
            CHECK(cmpx64(&w, 7, 1) == 0x100000000LL && w == 0x100000000LL);
            CHECK(cmpx64(&w, 7, 0x100000000LL) == 0x100000000LL && w == 7);
        }
    }
#endif
    /* UCRT floating-point classification. Bug: _ldclass was missing, and Microsoft's msvcp140 divided
     * by zero after the unimplemented-import stub returned 0 (MSVC's long double is a double) */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        short (__cdecl *dclass)(double) = (void *)GetProcAddress(u, "_dclass");
        short (__cdecl *ldclass)(double) = (void *)GetProcAddress(u, "_ldclass");
        short (__cdecl *fdclass)(float) = (void *)GetProcAddress(u, "_fdclass");
        short (__cdecl *dtest)(const double *) = (void *)GetProcAddress(u, "_dtest");
        short (__cdecl *ldtest)(const double *) = (void *)GetProcAddress(u, "_ldtest");
        short (__cdecl *fdtest)(const float *) = (void *)GetProcAddress(u, "_fdtest");
        int (__cdecl *dpcomp)(double, double) = (void *)GetProcAddress(u, "_dpcomp");
        int (__cdecl *ldpcomp)(double, double) = (void *)GetProcAddress(u, "_ldpcomp");
        int (__cdecl *fdpcomp)(float, float) = (void *)GetProcAddress(u, "_fdpcomp");
        int (__cdecl *ldsign)(double) = (void *)GetProcAddress(u, "_ldsign");
        CHECK(dclass && ldclass && fdclass && dtest && ldtest && fdtest && dpcomp && ldpcomp && fdpcomp && ldsign);
        if (ldclass && dtest && ldtest && fdtest && dpcomp && ldpcomp && fdpcomp && ldsign) {
            volatile double zero = 0.0, nan = zero / zero, inf = 1.0 / zero, one = 1.0, tiny = 1e-310;
            double v[5] = { one, zero, inf, nan, tiny };
            short want[5] = { -1 /* FP_NORMAL */, 0 /* FP_ZERO */, 1 /* FP_INFINITE */, 2 /* FP_NAN */, -2 /* FP_SUBNORMAL */ };
            for (int i = 0; i < 5; i++) CHECK(ldclass(v[i]) == want[i] && dtest(&v[i]) == want[i] && ldtest(&v[i]) == want[i]);
            float ff = 1e-40f, fn = (float)nan;
            CHECK(fdtest(&ff) == -2 && fdtest(&fn) == 2 && fdclass(3.0f) == -1);
            CHECK(dpcomp(1, 2) == 1 && dpcomp(2, 2) == 2 && dpcomp(3, 2) == 4 && ldpcomp(-inf, inf) == 1);
            CHECK(dpcomp(nan, 1) == 0 && ldpcomp(1, nan) == 0 && fdpcomp(1.0f, 0.5f) == 4);   /* unordered */
            CHECK(ldsign(-one) == 0x8000 && ldsign(one) == 0);
        }
    }
    /* fopen "x": exclusive create. Bug: the mode letter was dropped, so "wx" replaced an existing file
     * (msvcp140's _Fiopen with ios_base::_Noreplace relies on it) */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        FILE *(__cdecl *uf)(const char *, const char *) = (void *)GetProcAddress(u, "fopen");
        FILE *(__cdecl *uwf)(const wchar_t *, const wchar_t *, int) = (void *)GetProcAddress(u, "_wfsopen");
        int (__cdecl *ufc)(FILE *) = (void *)GetProcAddress(u, "fclose");
        int *(__cdecl *uerr)(void) = (void *)GetProcAddress(u, "_errno");
        DeleteFileA("crt_excl.tmp");
        FILE *f = uf("crt_excl.tmp", "wx");
        CHECK(f != NULL);                                   /* new file: created */
        if (f) ufc(f);
        *uerr() = 0;
        CHECK(uf("crt_excl.tmp", "wx") == NULL && *uerr() == 17 /* EEXIST */);
        CHECK(uwf(L"crt_excl.tmp", L"w+xb", 0x40) == NULL);
        f = uf("crt_excl.tmp", "w");                        /* without x: truncated as before */
        CHECK(f != NULL);
        if (f) ufc(f);
        DeleteFileA("crt_excl.tmp");
    }
    /* remove/_wremove/_unlink follow DeleteFile: read-only files and directories are EACCES. Bug: Linux's
     * remove() deleted a read-only file (Microsoft's msvcp140 _Unlink then reported success) */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        int (__cdecl *urem)(const char *) = (void *)GetProcAddress(u, "remove");
        int (__cdecl *uwrem)(const wchar_t *) = (void *)GetProcAddress(u, "_wremove");
        int (__cdecl *uwunl)(const wchar_t *) = (void *)GetProcAddress(u, "_wunlink");
        int *(__cdecl *uerr)(void) = (void *)GetProcAddress(u, "_errno");
        CloseHandle(CreateFileA("crt_ro.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        SetFileAttributesA("crt_ro.tmp", FILE_ATTRIBUTE_READONLY);
        *uerr() = 0;
        CHECK(uwrem(L"crt_ro.tmp") == -1 && *uerr() == 13 /* EACCES */ && GetFileAttributesA("crt_ro.tmp") != INVALID_FILE_ATTRIBUTES);
        *uerr() = 0;
        CHECK(uwunl(L"crt_ro.tmp") == -1 && *uerr() == 13);
        SetFileAttributesA("crt_ro.tmp", FILE_ATTRIBUTE_NORMAL);
        CHECK(urem("crt_ro.tmp") == 0 && GetFileAttributesA("crt_ro.tmp") == INVALID_FILE_ATTRIBUTES);
        *uerr() = 0;
        CHECK(urem("crt_ro.tmp") == -1 && *uerr() == 2 /* ENOENT */);
        CreateDirectoryA("crt_rmdir.tmp", NULL);
        *uerr() = 0;
        CHECK(urem("crt_rmdir.tmp") == -1 && *uerr() == 13 && GetFileAttributesA("crt_rmdir.tmp") != INVALID_FILE_ATTRIBUTES);
        RemoveDirectoryA("crt_rmdir.tmp");
    }
    /* Audit regressions: rand_s (x64 & i386 SYS_getrandom + NULL->EINVAL), _dup vs _dup2 concurrency,
     * fwrite large + broken pipe, UCRT onexit table re-registration, and >256 atexit/_onexit handlers */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        int (__cdecl *prand_s)(unsigned *) = (void *)GetProcAddress(u, "rand_s");
        int *(__cdecl *uerr)(void) = (void *)GetProcAddress(u, "_errno");
        CHECK(prand_s != NULL && uerr != NULL);
        if (prand_s && uerr) {
            unsigned vals[8] = { 0 };
            int any_diff = 0;
            for (int i = 0; i < 8; i++) {
                *uerr() = 37;
                CHECK(prand_s(&vals[i]) == 0 && *uerr() == 37);
                if (i > 0 && vals[i] != vals[0]) any_diff = 1;
            }
            CHECK(any_diff);
            *uerr() = 0;
            CHECK(prand_s(NULL) == 22 && *uerr() == 22);
        }
        /* build_env synchronized with SetEnvironmentVariable (review Medium #3) */
        {
            char **(__cdecl *p_get_env)(void) = (void *)GetProcAddress(u, "_get_initial_narrow_environment");
            CHECK(p_get_env != NULL);
            if (p_get_env) {
                g_env_stop = 0;
                HANDLE th = CreateThread(NULL, 0, env_mut_worker, NULL, 0, NULL);
                for (int i = 0; i < 100; i++) CHECK(p_get_env() != NULL);
                InterlockedExchange(&g_env_stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                SetEnvironmentVariableA("TT_CRT_ENV_RACE", NULL);
            }
        }
        /* _dup vs _dup2 concurrency (must never AB-BA deadlock) */
        int (__cdecl *popen_crt)(const char *, int, int) = (void *)GetProcAddress(u, "_open");
        dup_fn pdup = (void *)GetProcAddress(u, "_dup");
        dup2_fn pdup2 = (void *)GetProcAddress(u, "_dup2");
        close_fn pclose = (void *)GetProcAddress(u, "_close");
        CHECK(popen_crt && pdup && pdup2 && pclose);
        if (popen_crt && pdup && pdup2 && pclose) {
            int fd0 = popen_crt("crt_dup.tmp", 0x0100 | 0x0200 | 0x0002 | 0x8000 /* O_CREAT|O_TRUNC|O_RDWR|O_BINARY */, 0600);
            int fd1 = fd0 >= 0 ? pdup(fd0) : -1;
            CHECK(fd0 >= 0 && fd1 >= 0);
            if (fd0 >= 0 && fd1 >= 0) {
                struct dup_ctx dc = { pdup, pdup2, pclose, fd0, fd1, 0 };
                HANDLE t1 = CreateThread(NULL, 0, dup_worker, &dc, 0, NULL);
                HANDLE t2 = CreateThread(NULL, 0, dup2_worker, &dc, 0, NULL);
                CHECK(t1 && t2);
                if (t1) { CHECK(WaitForSingleObject(t1, 10000) == WAIT_OBJECT_0); CloseHandle(t1); }
                if (t2) { CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0); CloseHandle(t2); }
                pclose(fd1);
                pclose(fd0);
            }
            DeleteFileA("crt_dup.tmp");
        }
        /* fwrite large write readback + broken-pipe error */
        {
            static unsigned char bigw[20000], bigr[20000];
            for (size_t i = 0; i < sizeof bigw; i++) bigw[i] = (unsigned char)(i * 31 + 7);
            FILE *fw = fopen("crt_fw.tmp", "wb");
            CHECK(fw != NULL);
            if (fw) {
                CHECK(fwrite(bigw, 1, sizeof bigw, fw) == sizeof bigw && !ferror(fw));
                fclose(fw);
                FILE *fr = fopen("crt_fw.tmp", "rb");
                CHECK(fr && fread(bigr, 1, sizeof bigr, fr) == sizeof bigr && !memcmp(bigw, bigr, sizeof bigw));
                if (fr) fclose(fr);
            }
            DeleteFileA("crt_fw.tmp");
            /* broken pipe: fwrite must set ferror and return < n */
            HANDLE rp = NULL, wp = NULL;
            CHECK(CreatePipe(&rp, &wp, NULL, 4096));
            if (rp && wp) {
                CloseHandle(rp);
                int (__cdecl *p_osf)(intptr_t, int) = (void *)GetProcAddress(u, "_open_osfhandle");
                void *(__cdecl *p_fdopen)(int, const char *) = (void *)GetProcAddress(u, "_fdopen");
                size_t (__cdecl *p_fwrite)(const void *, size_t, size_t, void *) = (void *)GetProcAddress(u, "fwrite");
                int (__cdecl *p_ferror)(void *) = (void *)GetProcAddress(u, "ferror");
                int (__cdecl *p_fclose)(void *) = (void *)GetProcAddress(u, "fclose");
                int pfd = p_osf ? p_osf((intptr_t)wp, 0x8000 /* _O_BINARY */) : -1;
                void *pf = pfd >= 0 && p_fdopen ? p_fdopen(pfd, "wb") : NULL;
                CHECK(pf != NULL);
                if (pf) {
                    size_t nw = p_fwrite(bigw, 1, 8192, pf);
                    CHECK(nw < 8192 && p_ferror(pf) != 0);
                    p_fclose(pf);
                } else {
                    if (pfd >= 0 && pclose) pclose(pfd); else CloseHandle(wp);
                }
            }
        }
        /* UCRT onexit table: >32 entries + re-registration forcing realloc mid-execute + NULL checks */
        int (__cdecl *p_init_tbl)(ucrt_onexit_table_t *) = (void *)GetProcAddress(u, "_initialize_onexit_table");
        p_reg_onexit = (void *)GetProcAddress(u, "_register_onexit_function");
        int (__cdecl *p_exec_tbl)(ucrt_onexit_table_t *) = (void *)GetProcAddress(u, "_execute_onexit_table");
        CHECK(p_init_tbl && p_reg_onexit && p_exec_tbl);
        if (p_init_tbl && p_reg_onexit && p_exec_tbl) {
            CHECK(p_init_tbl(NULL) == -1 && p_reg_onexit(NULL, tbl_leaf_cb) == -1 && p_exec_tbl(NULL) == -1);
            ucrt_onexit_table_t tbl = { 0 };
            CHECK(p_init_tbl(&tbl) == 0);
            g_rereg_tbl = &tbl; g_tbl_calls = 0; g_tbl_rereg_calls = 0;
            for (int i = 0; i < 40; i++) CHECK(p_reg_onexit(&tbl, tbl_leaf_cb) == 0);
            CHECK(p_reg_onexit(&tbl, tbl_rereg_cb) == 0);
            for (int i = 0; i < 20; i++) CHECK(p_reg_onexit(&tbl, tbl_leaf_cb) == 0);
            CHECK(p_exec_tbl(&tbl) == 0);
            CHECK(g_tbl_calls == 61 && g_tbl_rereg_calls == 64);
            CHECK(tbl.first == NULL && tbl.last == NULL && tbl.end == NULL);
        }
        /* >256 atexit/_onexit handlers in a child process (must NOT silently drop past 256) */
        {
            char self[MAX_PATH], cmd[MAX_PATH + 32];
            GetModuleFileNameA(NULL, self, MAX_PATH);
            snprintf(cmd, sizeof cmd, "\"%s\" onexit_child", self);
            SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
            HANDLE rp = NULL, wp = NULL;
            CHECK(CreatePipe(&rp, &wp, &sa, 0));
            SetHandleInformation(rp, HANDLE_FLAG_INHERIT, 0);
            STARTUPINFOA si = { sizeof si };
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdOutput = wp; si.hStdError = wp;
            PROCESS_INFORMATION pi = { 0 };
            CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
            CloseHandle(wp);
            char out[128] = { 0 }; DWORD nr = 0;
            ReadFile(rp, out, sizeof out - 1, &nr, NULL);
            CloseHandle(rp);
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
            DWORD ec = 99; GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0 && strstr(out, "ONEXIT=300") != NULL);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
    }
    {
        int ref[3], th[3] = { 0 };
        srand(1); for (int i = 0; i < 3; i++) ref[i] = rand();
        srand(12345); (void)rand();
        HANDLE t = CreateThread(NULL, 0, rand_worker, th, 0, NULL);
        CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        if (t) CloseHandle(t);
        int next = rand();
        CHECK(!memcmp(ref, th, sizeof ref));   /* the thread's own seed 1 */
        srand(12345); (void)rand(); CHECK(rand() == next);   /* this thread's sequence not advanced by the other's draws */
    }
    if (!fails) printf("CRT OK\n");
    return fails;
}
