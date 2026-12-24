/*
 * The x86 MSVC runtime's math entry points with private calling conventions (32-bit only):
 *  - _CIxxx: operands on the x87 stack (binary ones: x in ST(1), y in ST(0)), result in ST(0);
 *  - _libm_sse2_xxx_precise: operand in XMM0 (pow: XMM0, XMM1), result in XMM0.
 * Compilers emit calls to them for sin(), pow() and friends with /arch:SSE2 or /Oi; they forward
 * to the host's libm. (_ldclass is msvcrt.cpp's _dclass: long double is double for MSVC.)
 */
#ifndef __x86_64__
#include "titania.h"
#include "crt_x87.h"
#include <math.h>
#include <stdlib.h>

extern "C" {
/* The program calls these with any 4-byte stack alignment (Windows promises no more), but the host's libm is
 * entered as the i386 SysV ABI wants it: esp = 12 mod 16 at its entry (the call made from 16-byte alignment).
 * A lib32 libm built for x86-64-v2/v3 (CachyOS) may keep SSE values on the stack with movaps and fault on any
 * other alignment. Bug: they called libm with the program's alignment (the stack only moved by a constant), so
 * a 32-bit /arch:SSE2 program's sin()/pow() could take a general protection fault inside libm. The frame costs
 * three instructions (push, mov, and; leave replaces the add): sin() through it 20.5 ns against 20.2 before (i386
 * microbenchmark, best of 12 runs; the result goes through 8(%esp): through the argument's slot it was 21.7 ns).
 * xmm registers are volatile in both conventions.
 * MATH_HELPER_BEGIN opens a frame aligned to 16 at its call, with 16 bytes of argument space at (%esp). */
#define MATH_HELPER_BEGIN(name) \
    ".text\n.globl " #name "\n.type " #name ",@function\n" #name ":\n\t.cfi_startproc\n\t" \
    "pushl %ebp\n\t.cfi_def_cfa_offset 8\n\t.cfi_offset %ebp, -8\n\tmovl %esp, %ebp\n\t.cfi_def_cfa_register %ebp\n\t" \
    "andl $-16, %esp\n\tsubl $16, %esp\n\t"
#define MATH_HELPER_END(name) \
    "leave\n\t.cfi_def_cfa %esp, 4\n\tret\n\t.cfi_endproc\n.size " #name ",.-" #name "\n"
/* libm through local cdecl wrappers: a direct `call acos` from asm is a text relocation against libm in the
 * position-independent binary (27 of them made build32/titania TEXTREL: refused by SELinux execmod, PaX and
 * -z text hosts); the compiler calls libm from the wrappers through the PLT */
/* (a NaN made from a number has its sign set, as the plain functions': domain_nan in msvcrt.cpp) */
#define M_UNARY(fn) static __attribute__((used, noinline)) double tt_m_##fn(double x) { X87LibmPrecision p; const double r = p.out(fn(p.in(x))); return isnan(r) && !isnan(x) ? -NAN : r; }
#define M_BINARY(fn) static __attribute__((used, noinline)) double tt_m_##fn(double x, double y) { X87LibmPrecision p; return p.out(fn(p.in(x), p.in(y))); }
M_UNARY(acos) M_UNARY(asin) M_UNARY(atan) M_UNARY(cos) M_UNARY(cosh) M_UNARY(exp) M_UNARY(log) M_UNARY(log10)
M_UNARY(sin) M_UNARY(sinh) M_UNARY(sqrt) M_UNARY(tan) M_UNARY(tanh) M_BINARY(atan2) M_BINARY(fmod) M_BINARY(pow)
/* x87: pop the operands into a cdecl frame, call libm, the result is already in ST(0) */
#define CI_UNARY(name, fn) \
    void name(void); \
    __asm__(MATH_HELPER_BEGIN(name) "fstpl (%esp)\n\tcall " #fn "\n\t" MATH_HELPER_END(name));
#define CI_BINARY(name, fn) \
    void name(void); \
    __asm__(MATH_HELPER_BEGIN(name) "fstpl 8(%esp)\n\tfstpl (%esp)\n\tcall " #fn "\n\t" MATH_HELPER_END(name));
CI_UNARY(tt__CIacos, tt_m_acos) CI_UNARY(tt__CIasin, tt_m_asin) CI_UNARY(tt__CIatan, tt_m_atan) CI_UNARY(tt__CIcos, tt_m_cos)
CI_UNARY(tt__CIcosh, tt_m_cosh) CI_UNARY(tt__CIexp, tt_m_exp) CI_UNARY(tt__CIlog, tt_m_log) CI_UNARY(tt__CIlog10, tt_m_log10)
CI_UNARY(tt__CIsin, tt_m_sin) CI_UNARY(tt__CIsinh, tt_m_sinh) CI_UNARY(tt__CIsqrt, tt_m_sqrt) CI_UNARY(tt__CItan, tt_m_tan)
CI_UNARY(tt__CItanh, tt_m_tanh) CI_BINARY(tt__CIatan2, tt_m_atan2) CI_BINARY(tt__CIfmod, tt_m_fmod) CI_BINARY(tt__CIpow, tt_m_pow)

/* SSE2: XMM0 (and XMM1) in, XMM0 out; libm returns in ST(0) */
#define SSE_UNARY(name, fn) \
    void name(void); \
    __asm__(MATH_HELPER_BEGIN(name) "movsd %xmm0, (%esp)\n\tcall " #fn "\n\tfstpl 8(%esp)\n\tmovsd 8(%esp), %xmm0\n\t" MATH_HELPER_END(name));
#define SSE_BINARY(name, fn) \
    void name(void); \
    __asm__(MATH_HELPER_BEGIN(name) "movsd %xmm0, (%esp)\n\tmovsd %xmm1, 8(%esp)\n\tcall " #fn "\n\t" \
            "fstpl 8(%esp)\n\tmovsd 8(%esp), %xmm0\n\t" MATH_HELPER_END(name));
SSE_UNARY(tt__libm_sse2_acos_precise, tt_m_acos) SSE_UNARY(tt__libm_sse2_asin_precise, tt_m_asin) SSE_UNARY(tt__libm_sse2_atan_precise, tt_m_atan)
SSE_UNARY(tt__libm_sse2_cos_precise, tt_m_cos) SSE_UNARY(tt__libm_sse2_exp_precise, tt_m_exp) SSE_UNARY(tt__libm_sse2_log_precise, tt_m_log)
SSE_UNARY(tt__libm_sse2_log10_precise, tt_m_log10) SSE_UNARY(tt__libm_sse2_sin_precise, tt_m_sin) SSE_UNARY(tt__libm_sse2_tan_precise, tt_m_tan)
SSE_BINARY(tt__libm_sse2_pow_precise, tt_m_pow)
/* msvcrt.dll's __libm_sse2_xxx (compilers with /arch:SSE2 call them for the CRT's math): the same XMM0 (atan2, pow:
 * XMM0, XMM1) in, XMM0 out convention; the f forms take and return floats in the low lane */
#define MF_UNARY(fn) static __attribute__((used, noinline)) float tt_m_##fn(float x) { X87LibmPrecision p; return p.out(fn(p.in(x))); }
#define MF_BINARY(fn) static __attribute__((used, noinline)) float tt_m_##fn(float x, float y) { X87LibmPrecision p; return p.out(fn(p.in(x), p.in(y))); }
MF_UNARY(acosf) MF_UNARY(asinf) MF_UNARY(atanf) MF_UNARY(cosf) MF_UNARY(expf) MF_UNARY(logf) MF_UNARY(log10f)
MF_UNARY(sinf) MF_UNARY(tanf) MF_BINARY(powf)
#define SSEF_UNARY(name, fn) \
    void name(void); \
    __asm__(MATH_HELPER_BEGIN(name) "movss %xmm0, (%esp)\n\tcall " #fn "\n\tfstps 8(%esp)\n\tmovss 8(%esp), %xmm0\n\t" MATH_HELPER_END(name));
#define SSEF_BINARY(name, fn) \
    void name(void); \
    __asm__(MATH_HELPER_BEGIN(name) "movss %xmm0, (%esp)\n\tmovss %xmm1, 4(%esp)\n\tcall " #fn "\n\t" \
            "fstps 8(%esp)\n\tmovss 8(%esp), %xmm0\n\t" MATH_HELPER_END(name));
SSE_UNARY(tt___libm_sse2_acos, tt_m_acos) SSE_UNARY(tt___libm_sse2_asin, tt_m_asin) SSE_UNARY(tt___libm_sse2_atan, tt_m_atan)
SSE_UNARY(tt___libm_sse2_cos, tt_m_cos) SSE_UNARY(tt___libm_sse2_exp, tt_m_exp) SSE_UNARY(tt___libm_sse2_log, tt_m_log)
SSE_UNARY(tt___libm_sse2_log10, tt_m_log10) SSE_UNARY(tt___libm_sse2_sin, tt_m_sin) SSE_UNARY(tt___libm_sse2_tan, tt_m_tan)
SSE_BINARY(tt___libm_sse2_atan2, tt_m_atan2) SSE_BINARY(tt___libm_sse2_pow, tt_m_pow)
SSEF_UNARY(tt___libm_sse2_acosf, tt_m_acosf) SSEF_UNARY(tt___libm_sse2_asinf, tt_m_asinf) SSEF_UNARY(tt___libm_sse2_atanf, tt_m_atanf)
SSEF_UNARY(tt___libm_sse2_cosf, tt_m_cosf) SSEF_UNARY(tt___libm_sse2_expf, tt_m_expf) SSEF_UNARY(tt___libm_sse2_logf, tt_m_logf)
SSEF_UNARY(tt___libm_sse2_log10f, tt_m_log10f) SSEF_UNARY(tt___libm_sse2_sinf, tt_m_sinf) SSEF_UNARY(tt___libm_sse2_tanf, tt_m_tanf)
SSEF_BINARY(tt___libm_sse2_powf, tt_m_powf)
/* sqrtsd inline; only x < 0 (not -0, not NaN) goes through libm, which sets errno = EDOM as Windows does */
SSE_UNARY(tt_libm_sse2_sqrt_domain, tt_m_sqrt)
void tt__libm_sse2_sqrt_precise(void);
__asm__(".text\n.globl tt__libm_sse2_sqrt_precise\ntt__libm_sse2_sqrt_precise:\n\txorpd %xmm1, %xmm1\n\tucomisd %xmm0, %xmm1\n\t"
        "ja tt_libm_sse2_sqrt_domain\n\tsqrtsd %xmm0, %xmm0\n\tret\n");
/* test hooks (TITANIA_TEST_HOOKS=1, tests/crt.c): the four helper shapes around a stand-in for libm that returns
 * x (unary) or x - y (binary) plus the misalignment of its argument block (0 when entered as the ABI wants) */
__asm__(".text\ntt_math_align_probe1:\n\tleal 4(%esp), %eax\n\tandl $15, %eax\n\tpushl %eax\n\tfildl (%esp)\n\taddl $4, %esp\n\t"
        "faddl 4(%esp)\n\tret\n"
        "tt_math_align_probe2:\n\tleal 4(%esp), %eax\n\tandl $15, %eax\n\tpushl %eax\n\tfildl (%esp)\n\taddl $4, %esp\n\t"
        "fldl 4(%esp)\n\tfsubl 12(%esp)\n\tfaddp\n\tret\n");
CI_UNARY(tt_TitaniaMathProbeCI1, tt_math_align_probe1) CI_BINARY(tt_TitaniaMathProbeCI2, tt_math_align_probe2)
SSE_UNARY(tt_TitaniaMathProbeSSE1, tt_math_align_probe1) SSE_BINARY(tt_TitaniaMathProbeSSE2, tt_math_align_probe2)
/* _ftol, _ftol2: ST(0) truncated to a 64-bit integer in EDX:EAX; ST(0) is popped. Out of range and NaN
 * give the integer indefinite 0x8000000000000000 with the invalid-operation flag raised. The
 * extended-precision value is converted as is, not rounded to double first. With SSE3, fisttp truncates
 * whatever the rounding control (same result, indefinite and flags as fistp under "chop", no fldcw pair);
 * the fwait after it raises a pending unmasked exception here, as the fldcw does on the other path. (bug:
 * none of the four existed, so a 32-bit MSVC program's casts called address 0)
 * _ftol2_sse: the 32-bit cast (int)x of compilers with SSE2 code: ST(0) stored as a double (rounded by the
 * current rounding control), cvttsd2si into EAX, 0x80000000 out of range or for NaN. EDX is not written,
 * as in msvcrt.dll: only the 32-bit result is defined.
 * _ftol2_sse_excpt (/fp:except code): the SSE conversion only while all x87 exceptions are masked; with
 * any unmasked the x87 path, so that the program's exception handler sees the fault.
 * All four live between tt_fpconv_begin and tt_fpconv_end: src/seh32.cpp treats a floating-point fault
 * there as the program's own (STATUS_FLOAT_* to its handlers), not as a crash in Titania. */
unsigned char tt_fpconv_sse3;
void tt__ftol(void); void tt__ftol2_sse(void); void tt__ftol2_sse_excpt(void);
__asm__(".pushsection .text.tt_fpconv,\"ax\",@progbits\n"
        ".globl tt_fpconv_begin\n.globl tt_fpconv_end\n.globl tt__ftol\n.globl tt__ftol2_sse\n.globl tt__ftol2_sse_excpt\n"
        ".p2align 4\ntt_fpconv_begin:\n"
        "tt__ftol:\n\t"   /* (the flag PC-relative through EAX, which the result overwrites: no text relocation) */
        "call 2f\n2:\n\tpopl %eax\n\ttestb $1, tt_fpconv_sse3-2b(%eax)\n\tjz 1f\n\t"
        "subl $12, %esp\n\tfisttpll (%esp)\n\tfwait\n\t"
        "movl (%esp), %eax\n\tmovl 4(%esp), %edx\n\taddl $12, %esp\n\tret\n"
        "1:\n\t"
        "pushl %ebp\n\tmovl %esp, %ebp\n\tsubl $12, %esp\n\t"
        "fnstcw (%esp)\n\tmovzwl (%esp), %eax\n\torl $0xc00, %eax\n\tmovw %ax, 2(%esp)\n\t"
        "fldcw 2(%esp)\n\tfistpq 4(%esp)\n\tfldcw (%esp)\n\t"
        "movl 4(%esp), %eax\n\tmovl 8(%esp), %edx\n\tleave\n\tret\n"
        ".p2align 4\ntt__ftol2_sse:\n\t"
        "pushl %ebp\n\tmovl %esp, %ebp\n\tsubl $8, %esp\n\tandl $-8, %esp\n\t"
        "fstpl (%esp)\n\tcvttsd2si (%esp), %eax\n\tleave\n\tret\n"
        ".p2align 4\ntt__ftol2_sse_excpt:\n\t"
        "subl $4, %esp\n\tfnstcw (%esp)\n\tmovzwl (%esp), %eax\n\taddl $4, %esp\n\tnotl %eax\n\ttestl $0x3f, %eax\n\t"
        "jnz tt__ftol\n\tjmp tt__ftol2_sse\n"
        "tt_fpconv_end:\n"
        ".popsection\n");
/* TITANIA_TEST_FPCONV_X87=1 (tests/run_tests.sh): the fistp path on SSE3 machines too */
__attribute__((constructor)) static void fpconv_init(void)
{
    const char *x87 = getenv("TITANIA_TEST_FPCONV_X87");
    tt_fpconv_sse3 = __builtin_cpu_supports("sse3") && !(x87 && *x87 == '1') ? 1 : 0;
}
}


TT_EXPORTS("msvcrt", math32,
    { "_ftol", (void *)tt__ftol }, { "_ftol2", (void *)tt__ftol }, { "_ftol2_sse", (void *)tt__ftol2_sse },
    { "_ftol2_sse_excpt", (void *)tt__ftol2_sse_excpt },
    { "_CIacos", (void *)tt__CIacos }, { "_CIasin", (void *)tt__CIasin }, { "_CIatan", (void *)tt__CIatan }, { "_CIcos", (void *)tt__CIcos },
    { "_CIcosh", (void *)tt__CIcosh }, { "_CIexp", (void *)tt__CIexp }, { "_CIlog", (void *)tt__CIlog }, { "_CIlog10", (void *)tt__CIlog10 },
    { "_CIsin", (void *)tt__CIsin }, { "_CIsinh", (void *)tt__CIsinh }, { "_CIsqrt", (void *)tt__CIsqrt }, { "_CItan", (void *)tt__CItan },
    { "_CItanh", (void *)tt__CItanh }, { "_CIatan2", (void *)tt__CIatan2 }, { "_CIfmod", (void *)tt__CIfmod }, { "_CIpow", (void *)tt__CIpow },
    { "_libm_sse2_acos_precise", (void *)tt__libm_sse2_acos_precise }, { "_libm_sse2_asin_precise", (void *)tt__libm_sse2_asin_precise },
    { "_libm_sse2_atan_precise", (void *)tt__libm_sse2_atan_precise }, { "_libm_sse2_cos_precise", (void *)tt__libm_sse2_cos_precise },
    { "_libm_sse2_exp_precise", (void *)tt__libm_sse2_exp_precise }, { "_libm_sse2_log_precise", (void *)tt__libm_sse2_log_precise },
    { "_libm_sse2_log10_precise", (void *)tt__libm_sse2_log10_precise }, { "_libm_sse2_pow_precise", (void *)tt__libm_sse2_pow_precise },
    { "_libm_sse2_sin_precise", (void *)tt__libm_sse2_sin_precise }, { "_libm_sse2_sqrt_precise", (void *)tt__libm_sse2_sqrt_precise },
    { "_libm_sse2_tan_precise", (void *)tt__libm_sse2_tan_precise },
    TT_X(__libm_sse2_acos), TT_X(__libm_sse2_asin), TT_X(__libm_sse2_atan), TT_X(__libm_sse2_atan2), TT_X(__libm_sse2_cos),
    TT_X(__libm_sse2_exp), TT_X(__libm_sse2_log), TT_X(__libm_sse2_log10), TT_X(__libm_sse2_pow), TT_X(__libm_sse2_sin),
    TT_X(__libm_sse2_tan), TT_X(__libm_sse2_acosf), TT_X(__libm_sse2_asinf), TT_X(__libm_sse2_atanf), TT_X(__libm_sse2_cosf),
    TT_X(__libm_sse2_expf), TT_X(__libm_sse2_logf), TT_X(__libm_sse2_log10f), TT_X(__libm_sse2_powf), TT_X(__libm_sse2_sinf),
    TT_X(__libm_sse2_tanf),
    { "TitaniaMathProbeCI1", (void *)tt_TitaniaMathProbeCI1 }, { "TitaniaMathProbeCI2", (void *)tt_TitaniaMathProbeCI2 },
    { "TitaniaMathProbeSSE1", (void *)tt_TitaniaMathProbeSSE1 }, { "TitaniaMathProbeSSE2", (void *)tt_TitaniaMathProbeSSE2 })
/* ntdll's 64-bit integer helpers that 32-bit MSVC code calls for long long arithmetic (ntdll exports them
 * on x86 only). _allmul/_alldiv/_allrem/_aulldiv/_aullrem: two 64-bit operands on the stack, the callee
 * pops them (stdcall), result in EDX:EAX; division by zero faults (EXCEPTION_INT_DIVIDE_BY_ZERO) as the
 * divide instruction does. _alldvrm/_aulldvrm: quotient in EDX:EAX, remainder in EBX:ECX.
 * _allshl/_allshr/_aullshr: the value in EDX:EAX, the count in CL; counts of 64 and more give 0
 * (or the sign for _allshr), counts are not taken modulo 64. */
extern "C" {
/* the divide fault happens between tt_int64_begin and tt_int64_end: src/seh32.cpp hands faults there to the
 * program's handlers like faults in its own code */
void tt_int64_divzero(void);
__asm__(".text\n.globl tt_int64_begin\n.globl tt_int64_end\n.globl tt_int64_divzero\n"
        "tt_int64_begin:\ntt_int64_divzero:\n\txorl %ecx, %ecx\n\txorl %edx, %edx\n\tdivl %ecx\n\tret\ntt_int64_end:\n");
static __attribute__((noinline)) long long sdiv(long long a, long long b) { if (!b) tt_int64_divzero(); return b ? a / b : 0; }
static __attribute__((noinline)) unsigned long long udiv(unsigned long long a, unsigned long long b) { if (!b) tt_int64_divzero(); return b ? a / b : 0; }
static __attribute__((noinline)) long long srem(long long a, long long b) { if (!b) return sdiv(a, b); return a % b; }
static __attribute__((noinline)) unsigned long long urem(unsigned long long a, unsigned long long b) { if (!b) return udiv(a, b); return a % b; }
WINAPI long long tt__allmul(long long a, long long b) { return (long long)((unsigned long long)a * (unsigned long long)b); }
WINAPI long long tt__alldiv(long long a, long long b) { return b == -1 ? (long long)(0 - (unsigned long long)a) : sdiv(a, b); }
WINAPI long long tt__allrem(long long a, long long b) { return b == -1 ? 0 : srem(a, b); }
WINAPI unsigned long long tt__aulldiv(unsigned long long a, unsigned long long b) { return udiv(a, b); }
WINAPI unsigned long long tt__aullrem(unsigned long long a, unsigned long long b) { return urem(a, b); }
__attribute__((cdecl, used)) long long tt_dvrm_s(long long a, long long b, long long *rem) { long long q = tt__alldiv(a, b); *rem = tt__allrem(a, b); return q; }
__attribute__((cdecl, used)) unsigned long long tt_dvrm_u(unsigned long long a, unsigned long long b, unsigned long long *rem) { unsigned long long q = udiv(a, b); *rem = a - q * b; return q; }
void tt__alldvrm(void); void tt__aulldvrm(void); void tt__allshl(void); void tt__allshr(void); void tt__aullshr(void);
/* the four operand dwords are copied into a 16-byte-aligned cdecl frame (a, b, &rem) with rem 8-byte aligned */
#define DVRM(name, helper) \
    __asm__(".text\n.globl " #name "\n.type " #name ",@function\n" #name ":\n\t.cfi_startproc\n\t" \
            "pushl %ebp\n\t.cfi_def_cfa_offset 8\n\t.cfi_offset %ebp, -8\n\tmovl %esp, %ebp\n\t.cfi_def_cfa_register %ebp\n\t" \
            "andl $-16, %esp\n\tsubl $32, %esp\n\t" \
            "leal 24(%esp), %eax\n\tmovl %eax, 16(%esp)\n\t" \
            "movl 20(%ebp), %eax\n\tmovl %eax, 12(%esp)\n\t" \
            "movl 16(%ebp), %eax\n\tmovl %eax, 8(%esp)\n\t" \
            "movl 12(%ebp), %eax\n\tmovl %eax, 4(%esp)\n\t" \
            "movl 8(%ebp), %eax\n\tmovl %eax, (%esp)\n\t" \
            "call " #helper "\n\t" \
            "movl 24(%esp), %ecx\n\tmovl 28(%esp), %ebx\n\t" \
            "movl %ebp, %esp\n\tpopl %ebp\n\t.cfi_def_cfa %esp, 4\n\tret $16\n\t.cfi_endproc\n.size " #name ",.-" #name "\n");
DVRM(tt__alldvrm, tt_dvrm_s)
DVRM(tt__aulldvrm, tt_dvrm_u)
__asm__(".text\n.globl tt__allshl\ntt__allshl:\n\t"
        "cmpb $64, %cl\n\tjae 2f\n\tcmpb $32, %cl\n\tjae 1f\n\tshldl %cl, %eax, %edx\n\tshll %cl, %eax\n\tret\n"
        "1:\n\tmovl %eax, %edx\n\txorl %eax, %eax\n\tandb $31, %cl\n\tshll %cl, %edx\n\tret\n"
        "2:\n\txorl %eax, %eax\n\txorl %edx, %edx\n\tret\n");
__asm__(".text\n.globl tt__allshr\ntt__allshr:\n\t"
        "cmpb $64, %cl\n\tjae 2f\n\tcmpb $32, %cl\n\tjae 1f\n\tshrdl %cl, %edx, %eax\n\tsarl %cl, %edx\n\tret\n"
        "1:\n\tmovl %edx, %eax\n\tsarl $31, %edx\n\tandb $31, %cl\n\tsarl %cl, %eax\n\tret\n"
        "2:\n\tsarl $31, %edx\n\tmovl %edx, %eax\n\tret\n");
__asm__(".text\n.globl tt__aullshr\ntt__aullshr:\n\t"
        "cmpb $64, %cl\n\tjae 2f\n\tcmpb $32, %cl\n\tjae 1f\n\tshrdl %cl, %edx, %eax\n\tshrl %cl, %edx\n\tret\n"
        "1:\n\tmovl %edx, %eax\n\txorl %edx, %edx\n\tandb $31, %cl\n\tshrl %cl, %eax\n\tret\n"
        "2:\n\txorl %eax, %eax\n\txorl %edx, %edx\n\tret\n");
}
TT_EXPORTS("ntdll", int64_32,
    { "_allmul", (void *)tt__allmul }, { "_alldiv", (void *)tt__alldiv }, { "_allrem", (void *)tt__allrem }, { "_aulldiv", (void *)tt__aulldiv },
    { "_aullrem", (void *)tt__aullrem }, { "_alldvrm", (void *)tt__alldvrm }, { "_aulldvrm", (void *)tt__aulldvrm },
    { "_allshl", (void *)tt__allshl }, { "_allshr", (void *)tt__allshr }, { "_aullshr", (void *)tt__aullshr })
#endif
