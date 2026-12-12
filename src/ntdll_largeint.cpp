/*
 * ntdll's 32-bit-only LARGE_INTEGER helpers and byte swaps (Windows' i386 ntdll exports them; 64-bit ntdll does not,
 * as there a compiler does the arithmetic inline). The LARGE_INTEGER results come back in edx:eax as Windows'
 * (LONGLONG here: GCC would return a struct through memory). Division by zero raises STATUS_INTEGER_DIVIDE_BY_ZERO, as
 * the x86 divide under them does on Windows; a 64-by-32 divide's quotient that does not fit 32 bits STATUS_INTEGER_OVERFLOW.
 * RtlLargeIntegerDivide is _alldiv's divide in software: INT64_MIN / -1 wraps to INT64_MIN, no fault. Shift counts use
 * their low 6 bits.
 */
#include "titania.h"

#ifndef __x86_64__
namespace {
constexpr NTSTATUS ST_DIVIDE_BY_ZERO = (NTSTATUS)0xC0000094, ST_INTEGER_OVERFLOW = (NTSTATUS)0xC0000095;
/* the divide error a program's handlers see (Windows: the hardware fault of x86 div), raised here: a handler that
 * continues resumes after this call, and the divide returns 0 */
[[gnu::noinline, gnu::cold]] void divide_fault(NTSTATUS st)
{
    typedef void (WINAPI *raise_t)(EXCEPTION_RECORD *);
    static void *slot;
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = (DWORD)st;
    rec.ExceptionAddress = __builtin_return_address(0);
    if (auto fn = (raise_t)tt_cached_builtin(&slot, "ntdll", "RtlRaiseException")) fn(&rec);
}
}

static WINAPI LONGLONG tt_RtlConvertLongToLargeInteger(LONG v) { return v; }
static WINAPI ULONGLONG tt_RtlConvertUlongToLargeInteger(ULONG v) { return v; }
static WINAPI LONGLONG tt_RtlEnlargedIntegerMultiply(LONG a, LONG b) { return (LONGLONG)a * b; }
static WINAPI ULONGLONG tt_RtlEnlargedUnsignedMultiply(ULONG a, ULONG b) { return (ULONGLONG)a * b; }
static WINAPI LONGLONG tt_RtlExtendedIntegerMultiply(LONGLONG a, LONG b) { return (LONGLONG)((ULONGLONG)a * (ULONGLONG)(LONGLONG)b); }
static WINAPI LONGLONG tt_RtlLargeIntegerAdd(LONGLONG a, LONGLONG b) { return (LONGLONG)((ULONGLONG)a + (ULONGLONG)b); }
static WINAPI LONGLONG tt_RtlLargeIntegerSubtract(LONGLONG a, LONGLONG b) { return (LONGLONG)((ULONGLONG)a - (ULONGLONG)b); }
static WINAPI LONGLONG tt_RtlLargeIntegerNegate(LONGLONG a) { return (LONGLONG)(0 - (ULONGLONG)a); }
static WINAPI LONGLONG tt_RtlLargeIntegerShiftLeft(LONGLONG a, char n) { return (LONGLONG)((ULONGLONG)a << (n & 63)); }
static WINAPI LONGLONG tt_RtlLargeIntegerShiftRight(LONGLONG a, char n) { return (LONGLONG)((ULONGLONG)a >> (n & 63)); }
static WINAPI LONGLONG tt_RtlLargeIntegerArithmeticShift(LONGLONG a, char n) { return a >> (n & 63); }

/* a 64-by-32 divide with a 32-bit quotient (x86 "div"): remainder optional */
static WINAPI ULONG tt_RtlEnlargedUnsignedDivide(ULONGLONG a, ULONG b, ULONG *rem)
{
    if (!b || (a >> 32) >= b) { divide_fault(b ? ST_INTEGER_OVERFLOW : ST_DIVIDE_BY_ZERO); return 0; }
    if (rem) *rem = (ULONG)(a % b);
    return (ULONG)(a / b);
}
/* a signed dividend by an unsigned 32-bit divisor; the remainder keeps the dividend's sign */
static WINAPI LONGLONG tt_RtlExtendedLargeIntegerDivide(LONGLONG a, ULONG b, ULONG *rem)
{
    if (!b) { divide_fault(ST_DIVIDE_BY_ZERO); return 0; }
    LONGLONG q = a / (LONGLONG)b;
    if (rem) *rem = (ULONG)(a - q * (LONGLONG)b);
    return q;
}
static WINAPI LONGLONG tt_RtlLargeIntegerDivide(LONGLONG a, LONGLONG b, LONGLONG *rem)
{
    if (!b) { divide_fault(ST_DIVIDE_BY_ZERO); return 0; }
    if (b == -1) { if (rem) *rem = 0; return (LONGLONG)(0 - (ULONGLONG)a); }   /* (INT64_MIN wraps, as _alldiv's) */
    LONGLONG q = a / b;
    if (rem) *rem = a - q * b;
    return q;
}
/* (|a| * magic) >> 64 >> shift with a's sign: the reciprocal multiply a compiler makes of a constant divide */
static WINAPI LONGLONG tt_RtlExtendedMagicDivide(LONGLONG a, LONGLONG magic, char shift)
{
    bool neg = a < 0;
    ULONGLONG ua = neg ? 0 - (ULONGLONG)a : (ULONGLONG)a;
    ULONGLONG m = (ULONGLONG)magic, al = (ULONG)ua, ah = ua >> 32, ml = (ULONG)m, mh = m >> 32;   /* (no __int128 on i386) */
    ULONGLONG lh = al * mh, hl = ah * ml, mid = ((al * ml) >> 32) + (ULONG)lh + (ULONG)hl;
    ULONGLONG q = (ah * mh + (lh >> 32) + (hl >> 32) + (mid >> 32)) >> (shift & 63);
    return neg ? (LONGLONG)(0 - q) : (LONGLONG)q;
}

/* __fastcall: the value in ecx (a 64-bit one on the stack, popped) */
static __attribute__((fastcall)) USHORT tt_RtlUshortByteSwap(USHORT v) { return __builtin_bswap16(v); }
static __attribute__((fastcall)) ULONG tt_RtlUlongByteSwap(ULONG v) { return __builtin_bswap32(v); }
static __attribute__((fastcall)) ULONGLONG tt_RtlUlonglongByteSwap(ULONGLONG v) { return __builtin_bswap64(v); }

TT_EXPORTS("ntdll", ntdll_largeint_i386,
    TT_X(RtlConvertLongToLargeInteger), TT_X(RtlConvertUlongToLargeInteger), TT_X(RtlEnlargedIntegerMultiply),
    TT_X(RtlEnlargedUnsignedMultiply), TT_X(RtlEnlargedUnsignedDivide), TT_X(RtlExtendedIntegerMultiply),
    TT_X(RtlExtendedLargeIntegerDivide), TT_X(RtlExtendedMagicDivide), TT_X(RtlLargeIntegerAdd),
    TT_X(RtlLargeIntegerArithmeticShift), TT_X(RtlLargeIntegerDivide), TT_X(RtlLargeIntegerNegate),
    TT_X(RtlLargeIntegerShiftLeft), TT_X(RtlLargeIntegerShiftRight), TT_X(RtlLargeIntegerSubtract),
    TT_X(RtlUshortByteSwap), TT_X(RtlUlongByteSwap), TT_X(RtlUlonglongByteSwap))
#endif
