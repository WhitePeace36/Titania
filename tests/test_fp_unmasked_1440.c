/*
 * Programs that unmask floating-point exceptions: every Delphi and Borland program (x87 word 1332h), engines and tools (_controlfp).
 *   read      numbers read and written while all is unmasked (CRTs, oleaut32): the values, texts and errno of a masked call, the
 *             control words and the sticky flags as they were (I32-1: the process ended)
 *   math      a CRT function that raises one: STATUS_FLOAT_* for a vectored and for a frame's handler, the program goes on with its
 *             control words, and a handler that masks the exception gets the function's result (CRTN-6: the process ended)
 *   pending   i386: the program's own x87 exception, which the first x87 instruction in the runtime reports, is the program's (CRTN-6b)
 *   thread    the runtime's own threads do not start with the words of the program's thread that made them, and one that becomes a
 *             program's thread has Windows' words, 027Fh and 1F80h (CNR-1; TITANIA_TEST_HOOKS=1). Says nothing about a runtime from
 *             before 2026-12-24: that one has no hook 4 or 5 and answers with the number of processors
 *   recalloc  I32-6: size 0 frees, a failure sets ENOMEM and asks the new handler
 * Recorded on Windows 11 26100 (sweep392 num.*): atof, strtod, strtof, _atoflt, sscanf raise none, give the masked call's bits and
 * errno and leave no flag, except msvcrt's strtod: a subnormal result leaves "denormal" (02) in MXCSR, on x86 in the x87 word, too.
 * Inferred: the same for the other readers and the writers, and that math functions raise the CPU's exception (parameters are not
 * looked at).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <float.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c) && ++fails <= 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static HMODULE dll[2];
static const char *const dll_name[2] = { "ucrtbase", "msvcrt" };
#define SYM(d, n) ((void *)GetProcAddress(dll[d], n))

static uint64_t bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

struct words { unsigned mxcsr; unsigned short cw, sw; };
static struct words words(void)
{
    struct words w;
    __asm__ volatile("stmxcsr %0\n\tfnstcw %1\n\tfnstsw %2" : "=m"(w.mxcsr), "=m"(w.cw), "=m"(w.sw));
    w.sw &= 0x3f;
    return w;
}
/* fninit: a handler that leaves an x87 function leaves its registers in use, too */
static void load(unsigned mxcsr, unsigned short cw) { __asm__ volatile("fninit\n\tldmxcsr %0\n\tfldcw %1" : : "m"(mxcsr), "m"(cw)); }

/* ================================================================== read */

/* the end of a text is the end of the readable memory: a reader that faults there has the program's words unchanged */
static struct result { uint64_t v; int err; char text[400]; } out;
static int *(__cdecl *errno_of[2])(void);
/* a double as the function's argument: on i386 by its bits, as this file's x87 code would raise the exception of a signalling NaN itself */
#ifdef _WIN64
#define ARG(u) __extension__({ uint64_t u_ = (u); double d_; memcpy(&d_, &u_, 8); d_; })
typedef double arg_t;
#else
#define ARG(u) (u)
typedef uint64_t arg_t;
#endif
static int __cdecl print(int d, char *buf, const char *fmt, ...)
{
    va_list a; va_start(a, fmt);
    int r = d ? ((int (__cdecl *)(char *, const char *, va_list))SYM(1, "vsprintf"))(buf, fmt, a)
              : ((int (__cdecl *)(uint64_t, char *, size_t, const char *, void *, va_list))SYM(0, "__stdio_common_vsprintf"))(0, buf, sizeof out.text, fmt, NULL, a);
    va_end(a);
    return r;
}
static HRESULT (WINAPI *var_from_str)(const WCHAR *, LCID, ULONG, double *);
static const char *const texts[] = { "1e400", "-1e400", "1e60", "1e39", "1e-400", "1e-310", "1e-50", "0.1", "16777217.5", "1.7976931348623159e308", "2.4703282292062327e-324", "4.9e-324", "2.5" };
static const uint64_t values[] = { 0x7FF0000000000001ull, 0x7FF8000000000001ull, 0xFFF8000000000000ull, 0x7FF0000000000000ull, 1, 0x000FFFFFFFFFFFFFull, 0x3FB999999999999Aull, 0x7FEFFFFFFFFFFFFFull, 0 };
static const char *const formats[] = { "%f", "%.3e", "%g", "%a", "%.0f", "%.20g" };
enum { READERS = 9, WRITERS = 6 };
static int one_case(int d, int how, int i)
{
    const char *s = texts[i % 13];
    WCHAR w[40]; int n = 0;
    double v = 0; float f = 0;
    void *fn;
    do w[n] = (unsigned char)s[n]; while (s[n++]);
    switch (how) {
    case 0: v = ((double (__cdecl *)(const char *))SYM(d, "atof"))(s); break;
    case 1: v = ((double (__cdecl *)(const char *, char **))SYM(d, "strtod"))(s, NULL); break;
    case 2: v = ((double (__cdecl *)(const WCHAR *, WCHAR **))SYM(d, "wcstod"))(w, NULL); break;
    case 3: if (!(fn = SYM(d, "strtof"))) return 0; f = ((float (__cdecl *)(const char *, char **))fn)(s, NULL); break;
    case 4: ((int (__cdecl *)(double *, const char *))SYM(d, "_atodbl"))(&v, s); break;
    case 5: ((int (__cdecl *)(float *, const char *))SYM(d, "_atoflt"))(&f, s); break;
    case 6: case 7: {
        void *to = how == 6 ? (void *)&v : (void *)&f;
        const char *fmt = how == 6 ? "%lf" : "%f";
        if (d) ((int (__cdecl *)(const char *, const char *, ...))SYM(1, "sscanf"))(s, fmt, to);
        else ((int (__cdecl *)(uint64_t, const char *, size_t, const char *, void *, void *))SYM(0, "__stdio_common_vsscanf"))(0, s, (size_t)-1, fmt, NULL, &to);
        break;
    }
    case 8: out.err = var_from_str(w, 0x409, 0, &v); break;
    }
    if (how < READERS) { memcpy(&out.v, &v, 8); if (how == 3 || how == 5 || how == 7) memcpy(&out.v, &f, 4); return 1; }
    uint64_t u = values[i % 9];
    int point = 0, sign = 0;
    if (how < READERS + WRITERS) print(d, out.text, formats[how - READERS], u);
    else if (how == READERS + WRITERS) ((char *(__cdecl *)(arg_t, int, char *))SYM(d, "_gcvt"))(ARG(u), 5, out.text);
    else {
        const char *t = ((char *(__cdecl *)(arg_t, int, int *, int *))SYM(d, how == READERS + WRITERS + 1 ? "_ecvt" : "_fcvt"))(ARG(u), i & 1 ? 0 : 5, &point, &sign);
        for (n = 0; t && t[n] && n < 399; n++) out.text[n] = t[n];
        out.v = (uint64_t)(unsigned)point << 32 | (unsigned)sign;
    }
    return 1;
}
static void test_read(void)
{
    /* IE ZE OE unmasked as in Delphi, on both architectures; MXCSR: all six. The x87 word leaves the three masked that this file's own
     * store of a returned denormal raises on i386 */
#ifdef _WIN64
    static const unsigned short cws[] = { 0x1332, 0x37f, 0x1040 };
#else
    static const unsigned short cws[] = { 0x1332, 0x37f, 0x1072 };
#endif
    static const unsigned mxcsrs[] = { 0x0024, 0x1f80, 0x6004 };
    static const double least = 4.9406564584124654e-324;
    for (int k = 0; k < 3; k++) for (int d = 0; d < 2; d++) for (int how = 0; how < READERS + WRITERS + 3; how++) for (int i = 0; i < 13; i++) {
        struct result want;
        double t;
        unsigned rounding = mxcsrs[k] & 0x6000;
        memset(&out, 0, sizeof out);
        load(0x1f80 | rounding, cws[k] | 0x3f);
        *errno_of[d]() = 0;
        int done = one_case(d, how, i);
        if (how != 8) out.err = *errno_of[d]();
        want = out;
        memset(&out, 0, sizeof out);
        *errno_of[d]() = 0;
        if (k != 1) {
            load(0x1f80, 0x37f);
            __asm__ volatile("fldl %1\n\tfadds %2\n\tfstpl %0" : "=m"(t) : "m"(least), "m"(*&(const float){ 1.0f }));   /* the flags of a denormal and "inexact" */
            __asm__ volatile("ldmxcsr %0\n\tfldcw %1" : : "m"(mxcsrs[k]), "m"(cws[k]));
        } else load(mxcsrs[k], cws[k]);
        struct words before = words();
        if (done) one_case(d, how, i);
        struct words after = words();
        load(0x1f80, 0x37f);
        if (!done) continue;
        if (how != 8) out.err = *errno_of[d]();
        CHECK(!memcmp(&out, &want, sizeof out), "%s case %d %d, words %d: %I64x \"%s\" %d, masked %I64x \"%s\" %d", dll_name[d], how, i, k, out.v, out.text, out.err, want.v, want.text, want.err);
        if (d == 1 && how == 1 && out.v << 1 && !(out.v << 1 >> 53)) {   /* CNR-7 */
            before.mxcsr |= 2;
#ifndef _WIN64
            CHECK(after.sw & 2, "msvcrt strtod case %d, words %d: x87 status %x", i, k, after.sw);
#endif
        }
        CHECK(before.mxcsr == after.mxcsr && before.cw == after.cw && (k == 1 || before.sw == after.sw), "%s case %d %d, words %d: MXCSR %x -> %x, x87 %x -> %x, status %x -> %x", dll_name[d], how, i, k,
              before.mxcsr, after.mxcsr, before.cw, after.cw, before.sw, after.sw);
    }
}

/* ================================================================== math */

static jmp_buf jb;
static int calls, let_run;
static EXCEPTION_RECORD seen;
static LONG CALLBACK on_exception(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    calls++; seen = *ep->ExceptionRecord;
    if (calls > 5) { printf("FAIL: exception %lx again and again\n", seen.ExceptionCode); fflush(stdout); ExitProcess(1); }
    if (!let_run) return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
    c->MxCsr |= 0x1f80; c->FltSave.MxCsr |= 0x1f80; c->FltSave.ControlWord |= 0x3f;
#else
    c->FloatSave.ControlWord |= 0x3f; c->ExtendedRegisters[0] |= 0x3f;
    *(DWORD *)(c->ExtendedRegisters + 24) |= 0x1f80;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* fn(), in a frame whose handler takes every exception: 1 when one came */
#ifdef _WIN64
int fp_guarded(void (*fn)(void));
__asm__(".text\n.globl fp_guarded\n.def fp_guarded; .scl 2; .type 32; .endef\n.seh_proc fp_guarded\nfp_guarded:\n"
        "push %rbx\n.seh_pushreg %rbx\nsub $0x20, %rsp\n.seh_stackalloc 0x20\n.seh_endprologue\n"
        "movabs $0x1111111111111111, %rbx\n.Lfp_begin:\ncall *%rcx\nnop\n.Lfp_end:\nxor %eax, %eax\njmp .Lfp_out\n"
        ".Lfp_except:\nmovabs $0x1111111111111111, %rcx\nxor %eax, %eax\ncmp %rcx, %rbx\nsete %al\n"
        ".Lfp_out:\nadd $0x20, %rsp\npop %rbx\nret\n"
        ".seh_handler __C_specific_handler, @except\n.seh_handlerdata\n.long 1\n.rva .Lfp_begin, .Lfp_end\n.long 1\n.rva .Lfp_except\n.text\n.seh_endproc\n");
#else
struct frame { struct frame *prev; void *handler; };
static EXCEPTION_DISPOSITION __cdecl frame_handler(EXCEPTION_RECORD *rec, struct frame *f, CONTEXT *ctx, void *disp)
{
    (void)f; (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;
    longjmp(jb, 1);
}
static int fp_guarded(void (*fn)(void))
{
    volatile int caught = 0;
    struct frame f = { (struct frame *)__readfsdword(0), frame_handler };
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(jb)) fn(); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
static void *math_fn;
static int math_args;   /* 1, 2 doubles; -1, -2 floats; 3 a double, a long back */
static double math_x, math_y, math_r;
static float math_xf, math_yf;
static void call_math(void)
{
    switch (math_args) {
    case 1: math_r = ((double (__cdecl *)(double))math_fn)(math_x); break;
    case 2: math_r = ((double (__cdecl *)(double, double))math_fn)(math_x, math_y); break;
    case -1: math_r = ((float (__cdecl *)(float))math_fn)(math_xf); break;
    case -2: math_r = ((float (__cdecl *)(float, float))math_fn)(math_xf, math_yf); break;
    case 3: ((long (__cdecl *)(double))math_fn)(math_x); break;
    }
}
static void test_math(void)
{
    static const struct { const char *name; int args; uint64_t x, y; DWORD code; } c[] = {
        { "sqrt",   1, 0xBFF0000000000000ull, 0, STATUS_FLOAT_INVALID_OPERATION },
        { "log",    1, 0, 0,                     STATUS_FLOAT_DIVIDE_BY_ZERO },
        { "log",    1, 0xBFF0000000000000ull, 0, STATUS_FLOAT_INVALID_OPERATION },
        { "exp",    1, 0x408F400000000000ull, 0, STATUS_FLOAT_OVERFLOW },
        { "pow",    2, 0, 0xBFF0000000000000ull, STATUS_FLOAT_DIVIDE_BY_ZERO },
        { "pow",    2, 0x4024000000000000ull, 0x4079000000000000ull, STATUS_FLOAT_OVERFLOW },
        { "fmod",   2, 0x3FF0000000000000ull, 0, STATUS_FLOAT_INVALID_OPERATION },
        { "acos",   1, 0x4000000000000000ull, 0, STATUS_FLOAT_INVALID_OPERATION },
        { "sqrtf", -1, 0xBFF0000000000000ull, 0, STATUS_FLOAT_INVALID_OPERATION },
        { "logf",  -1, 0, 0,                     STATUS_FLOAT_DIVIDE_BY_ZERO },
        { "expf",  -1, 0x408F400000000000ull, 0, STATUS_FLOAT_OVERFLOW },
        { "powf",  -2, 0, 0xBFF0000000000000ull, STATUS_FLOAT_DIVIDE_BY_ZERO },
        { "exp2f", -1, 0x408F400000000000ull, 0, STATUS_FLOAT_OVERFLOW },   /* i386: libm has SSE code for these two */
        { "log2f", -1, 0, 0,                     STATUS_FLOAT_DIVIDE_BY_ZERO },
        { "lround", 3, 0x7FF8000000000000ull, 0, STATUS_FLOAT_INVALID_OPERATION },
    };
    void *h = AddVectoredExceptionHandler(1, on_exception);
    for (int d = 0; d < 2; d++) for (unsigned i = 0; i < sizeof c / sizeof *c; i++) for (let_run = 0; let_run < 2; let_run++) {
        unsigned (__cdecl *control)(unsigned, unsigned) = SYM(d, "_controlfp");
        if (!(math_fn = SYM(d, c[i].name))) continue;                    /* (the float forms are macros of the 32-bit headers) */
        math_args = c[i].args;
        memcpy(&math_x, &c[i].x, 8); memcpy(&math_y, &c[i].y, 8); math_xf = (float)math_x; math_yf = (float)math_y;
        load(0x1f80, 0x27f);
        call_math();
        uint64_t want = bits(math_r);
        math_r = 0; calls = 0;
        load(0x1f80, 0x27f);
#ifndef _WIN64
        control(_PC_24, _MCW_PC);
#endif
        control(_MCW_EM & ~(_EM_INVALID | _EM_ZERODIVIDE | _EM_OVERFLOW), _MCW_EM);
        struct words before = words();
        int caught = fp_guarded(call_math);
        struct words after = words();
        load(0x1f80, 0x27f);
        BOOL code = seen.ExceptionCode == c[i].code;
#ifndef _WIN64
        code |= seen.ExceptionCode == 0xC00002B4 || seen.ExceptionCode == 0xC00002B5;   /* what WOW64 makes of one in SSE code */
#endif
        CHECK(calls == 1 && code, "%s!%s, row %u: %d exceptions, code %lx", dll_name[d], c[i].name, i, calls, seen.ExceptionCode);
        CHECK(caught == !let_run, "%s!%s, row %u: caught %d", dll_name[d], c[i].name, i, caught);
        if (let_run) CHECK(bits(math_r) == want, "%s!%s, row %u, masked by the handler: %I64x, want %I64x", dll_name[d], c[i].name, i, bits(math_r), want);
        else CHECK((before.mxcsr ^ after.mxcsr) < 0x40 && before.cw == after.cw, "%s!%s, row %u: MXCSR %x -> %x, x87 %x -> %x", dll_name[d], c[i].name, i, before.mxcsr, after.mxcsr, before.cw, after.cw);
    }
    let_run = 0;
    RemoveVectoredExceptionHandler(h);
}

/* ================================================================== pending, thread, recalloc */

#ifndef _WIN64
extern char tiny_store[];
static void call_after_store(void)
{
    static const long double tiny = 1e-4000L;
    static float to;
    /* the store underflows; the next x87 instruction, which reports it, is one of the runtime. The argument: 1.5 */
    __asm__ volatile("fldt %1\n.globl _tiny_store\n_tiny_store:\n\tfstps %0\n\tpushl $0x3ff80000\n\tpushl $0\n\tcall *%2\n\taddl $8, %%esp"
                     : "=m"(to) : "m"(tiny), "r"(math_fn) : "eax", "ecx", "edx", "memory", "cc");
}
static void test_pending(void)
{
    static const char *const names[] = { "floor", "round", "exp" };
    void *h = AddVectoredExceptionHandler(1, on_exception);
    for (int i = 0; i < 3; i++) {
        math_fn = SYM(0, names[i]); calls = 0;
        load(0x1f80, 0x26f);
        int caught = fp_guarded(call_after_store);
        __asm__ volatile("fninit");
        load(0x1f80, 0x27f);
        CHECK(caught && calls == 1 && seen.ExceptionCode == STATUS_FLOAT_UNDERFLOW && seen.ExceptionAddress == (void *)tiny_store,
              "%s: caught %d, %d exceptions, code %lx at %p, the store is at %p", names[i], caught, calls, seen.ExceptionCode, seen.ExceptionAddress, (void *)tiny_store);
    }
    RemoveVectoredExceptionHandler(h);
}
#else
static void test_pending(void) {}
#endif
static void test_thread(void)
{
    LONG (WINAPI *hook)(DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaStackCallTest");
    CHECK(hook, "no hook");
    if (!hook) return;
    load(0x6000, 0x0c40);
    LONG got = hook(4), attached = hook(5);
    struct words after = words();
    load(0x1f80, 0x27f);
    CHECK(got == 0x037f1f80, "a thread of the runtime starts with %lx (x87 word, MXCSR)", got);
    CHECK(attached == 0x027f1f80, "a thread of the runtime that became a program's has %lx", attached);
    CHECK(after.mxcsr == 0x6000 && after.cw == 0x0c40, "the program's words: MXCSR %x, x87 %x", after.mxcsr, after.cw);
}
static int asked;
static int __cdecl no_memory(size_t n) { (void)n; asked++; return asked < 3; }
static void test_recalloc(void)
{
    const size_t huge = (size_t)-1 / 4 * 3;                            /* no such room */
    for (int d = 0; d < 2; d++) {
        void *(__cdecl *re)(void *, size_t, size_t) = SYM(d, "_recalloc"), *(__cdecl *get)(size_t) = SYM(d, "malloc");
        void (__cdecl *give)(void *) = SYM(d, "free");
        int (__cdecl *mode)(int) = SYM(d, "_set_new_mode");
        void *(__cdecl *handler)(void *) = SYM(d, "?_set_new_handler@@YAP6AHI@ZP6AHI@Z@Z");
        if (!handler) handler = SYM(d, "?_set_new_handler@@YAP6AH_K@ZP6AH0@Z@Z");
        if (!handler) handler = SYM(d, "_set_new_handler");
        if (!re) continue;
        char *p = get(16);
        memset(p, 0x5a, 16);
        *errno_of[d]() = 0;
        void *q = re(p, 1, huge);
        CHECK(!q && *errno_of[d]() == 12, "%s!_recalloc of %Iu bytes: %p, errno %d", dll_name[d], huge, q, *errno_of[d]());
        CHECK(p[0] == 0x5a && p[15] == 0x5a, "%s!_recalloc: the old block", dll_name[d]);
        CHECK(mode && handler, "%s: _set_new_mode %p, _set_new_handler %p", dll_name[d], (void *)mode, (void *)handler);
        if (mode && handler) {
            asked = 0; mode(1); handler((void *)no_memory);
            q = re(p, 1, huge);
            CHECK(!q && asked == 3, "%s!_recalloc: the new handler was asked %d times", dll_name[d], asked);
            handler(NULL); mode(0);
        }
        char *big = re(p, 32, 1);
        int zero = 1;
        for (int i = 16; big && i < 32; i++) zero &= !big[i];
        CHECK(big && big[15] == 0x5a && zero, "%s!_recalloc grows: %p", dll_name[d], big);
        CHECK(!re(big, 0, 5), "%s!_recalloc(p, 0, 5) gives a block", dll_name[d]);
        q = re(NULL, 0, 5);
        CHECK(q != NULL, "%s!_recalloc(NULL, 0, 5)", dll_name[d]);
        give(q);
    }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*test)(void); } parts[] = {
        { "read", test_read }, { "math", test_math }, { "pending", test_pending }, { "thread", test_thread }, { "recalloc", test_recalloc } };
    dll[0] = LoadLibraryA("ucrtbase.dll"); dll[1] = LoadLibraryA("msvcrt.dll");
    if (!dll[0] || !dll[1]) { printf("FAIL: no C runtime\n"); return 1; }
    for (int d = 0; d < 2; d++) errno_of[d] = SYM(d, "_errno");
    var_from_str = (void *)GetProcAddress(LoadLibraryA("oleaut32.dll"), "VarR8FromStr");
    for (int i = 0; i < 5; i++) if (argc > 1 && !strcmp(argv[1], parts[i].name)) {
        parts[i].test();
        if (fails) printf("%d checks failed\n", fails); else printf("FP UNMASKED %s OK\n", argv[1]);
        return fails != 0;
    }
    printf("FAIL: no such part\n");
    return 1;
}
