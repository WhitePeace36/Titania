/*
 * The x86 MSVC runtime's math entry points with private calling conventions (32-bit only):
 *  - _CIxxx: operands on the x87 stack (binary ones: x in ST(1), y in ST(0)), result in ST(0);
 *  - _libm_sse2_xxx_precise: operand in XMM0 (pow: XMM0, XMM1), result in XMM0.
 * Compilers emit calls to them for sin(), pow() and friends with /arch:SSE2 or /Oi; they forward
 * to the host's libm. (_ldclass is msvcrt.cpp's _dclass: long double is double for MSVC.)
 */
#ifndef __x86_64__
#include "titania.h"
#include <math.h>
#include <stdlib.h>

extern "C" {
/* x87: pop the operands into a cdecl frame, call libm, the result is already in ST(0) */
#define CI_UNARY(name, fn) \
    void name(void); \
    __asm__(".text\n.globl " #name "\n" #name ":\n\t" \
            "subl $12, %esp\n\tfstpl (%esp)\n\tcall " #fn "\n\taddl $12, %esp\n\tret\n");
#define CI_BINARY(name, fn) \
    void name(void); \
    __asm__(".text\n.globl " #name "\n" #name ":\n\t" \
            "subl $20, %esp\n\tfstpl 8(%esp)\n\tfstpl (%esp)\n\tcall " #fn "\n\taddl $20, %esp\n\tret\n");
CI_UNARY(tt__CIacos, acos) CI_UNARY(tt__CIasin, asin) CI_UNARY(tt__CIatan, atan) CI_UNARY(tt__CIcos, cos) CI_UNARY(tt__CIcosh, cosh)
CI_UNARY(tt__CIexp, exp) CI_UNARY(tt__CIlog, log) CI_UNARY(tt__CIlog10, log10) CI_UNARY(tt__CIsin, sin) CI_UNARY(tt__CIsinh, sinh)
CI_UNARY(tt__CIsqrt, sqrt) CI_UNARY(tt__CItan, tan) CI_UNARY(tt__CItanh, tanh)
CI_BINARY(tt__CIatan2, atan2) CI_BINARY(tt__CIfmod, fmod) CI_BINARY(tt__CIpow, pow)

/* SSE2: XMM0 (and XMM1) in, XMM0 out; libm returns in ST(0) */
#define SSE_UNARY(name, fn) \
    void name(void); \
    __asm__(".text\n.globl " #name "\n" #name ":\n\t" \
            "subl $28, %esp\n\tmovsd %xmm0, (%esp)\n\tcall " #fn "\n\tfstpl (%esp)\n\tmovsd (%esp), %xmm0\n\taddl $28, %esp\n\tret\n");
SSE_UNARY(tt__libm_sse2_acos_precise, acos) SSE_UNARY(tt__libm_sse2_asin_precise, asin) SSE_UNARY(tt__libm_sse2_atan_precise, atan)
SSE_UNARY(tt__libm_sse2_cos_precise, cos) SSE_UNARY(tt__libm_sse2_exp_precise, exp) SSE_UNARY(tt__libm_sse2_log_precise, log)
SSE_UNARY(tt__libm_sse2_log10_precise, log10) SSE_UNARY(tt__libm_sse2_sin_precise, sin) SSE_UNARY(tt__libm_sse2_tan_precise, tan)
void tt__libm_sse2_sqrt_precise(void);
__asm__(".text\n.globl tt__libm_sse2_sqrt_precise\ntt__libm_sse2_sqrt_precise:\n\tsqrtsd %xmm0, %xmm0\n\tret\n");
void tt__libm_sse2_pow_precise(void);
__asm__(".text\n.globl tt__libm_sse2_pow_precise\ntt__libm_sse2_pow_precise:\n\t"
        "subl $28, %esp\n\tmovsd %xmm0, (%esp)\n\tmovsd %xmm1, 8(%esp)\n\tcall pow\n\tfstpl (%esp)\n\tmovsd (%esp), %xmm0\n\taddl $28, %esp\n\tret\n");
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
        "tt__ftol:\n\t"
        "testb $1, tt_fpconv_sse3\n\tjz 1f\n\t"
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
    { "_libm_sse2_tan_precise", (void *)tt__libm_sse2_tan_precise })
#endif
