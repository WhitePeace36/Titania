/*
 * The x86 MSVC runtime's math entry points with private calling conventions (32-bit only):
 *  - _CIxxx: operands on the x87 stack (binary ones: x in ST(1), y in ST(0)), result in ST(0);
 *  - _libm_sse2_xxx_precise: operand in XMM0 (pow: XMM0, XMM1), result in XMM0.
 * Compilers emit calls to them for sin(), pow() and friends with /arch:SSE2 or /Oi; they forward
 * to the host's libm. _ldclass (long double is double for MSVC).
 */
#ifndef __x86_64__
#include "titania.h"
#include <math.h>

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
}

static CDECL int tt__ldclass(double x)
{
    switch (fpclassify(x)) { case FP_NAN: return 2; case FP_INFINITE: return 1; case FP_ZERO: return 0; case FP_SUBNORMAL: return -2; default: return -1; }
}

TT_EXPORTS("msvcrt", math32,
    { "_CIacos", (void *)tt__CIacos }, { "_CIasin", (void *)tt__CIasin }, { "_CIatan", (void *)tt__CIatan }, { "_CIcos", (void *)tt__CIcos },
    { "_CIcosh", (void *)tt__CIcosh }, { "_CIexp", (void *)tt__CIexp }, { "_CIlog", (void *)tt__CIlog }, { "_CIlog10", (void *)tt__CIlog10 },
    { "_CIsin", (void *)tt__CIsin }, { "_CIsinh", (void *)tt__CIsinh }, { "_CIsqrt", (void *)tt__CIsqrt }, { "_CItan", (void *)tt__CItan },
    { "_CItanh", (void *)tt__CItanh }, { "_CIatan2", (void *)tt__CIatan2 }, { "_CIfmod", (void *)tt__CIfmod }, { "_CIpow", (void *)tt__CIpow },
    { "_libm_sse2_acos_precise", (void *)tt__libm_sse2_acos_precise }, { "_libm_sse2_asin_precise", (void *)tt__libm_sse2_asin_precise },
    { "_libm_sse2_atan_precise", (void *)tt__libm_sse2_atan_precise }, { "_libm_sse2_cos_precise", (void *)tt__libm_sse2_cos_precise },
    { "_libm_sse2_exp_precise", (void *)tt__libm_sse2_exp_precise }, { "_libm_sse2_log_precise", (void *)tt__libm_sse2_log_precise },
    { "_libm_sse2_log10_precise", (void *)tt__libm_sse2_log10_precise }, { "_libm_sse2_pow_precise", (void *)tt__libm_sse2_pow_precise },
    { "_libm_sse2_sin_precise", (void *)tt__libm_sse2_sin_precise }, { "_libm_sse2_sqrt_precise", (void *)tt__libm_sse2_sqrt_precise },
    { "_libm_sse2_tan_precise", (void *)tt__libm_sse2_tan_precise }, TT_X(_ldclass))
#endif
