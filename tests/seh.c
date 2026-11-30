#include <stdio.h>
#include <windows.h>
static int finally_ran = 0;
static LONG WINAPI veh(EXCEPTION_POINTERS *ep) { return EXCEPTION_CONTINUE_SEARCH; }
static int filter(DWORD code, int *seen) { *seen = code; return EXCEPTION_EXECUTE_HANDLER; }
__attribute__((noinline)) static void poke(volatile int *p, int v) { *p = v; }          /* faults */
__attribute__((noinline)) static int divide(volatile int *a, volatile int *b) { return *a / *b; }
__attribute__((noinline)) static void inner(volatile int *p) {
    __try { poke(p, 42); }             /* access violation in a callee */
    __finally { finally_ran++; }       /* must run during unwind */
}
/* SSE floating-point faults (unmasked in MXCSR): the code follows the cause, with the MXCSR as
 * parameter (Wine's ntdll/tests/exception.c simd_fault_handler values) */
static DWORD fp_code, fp_nparams; static ULONG_PTR fp_info0, fp_info1; static DWORD fp_ctx_mxcsr;
static int fp_filter(EXCEPTION_POINTERS *ep)
{
    fp_code = ep->ExceptionRecord->ExceptionCode; fp_nparams = ep->ExceptionRecord->NumberParameters;
    fp_info0 = ep->ExceptionRecord->ExceptionInformation[0]; fp_info1 = ep->ExceptionRecord->ExceptionInformation[1];
    fp_ctx_mxcsr = ep->ContextRecord->MxCsr;
    return EXCEPTION_EXECUTE_HANDLER;
}
__attribute__((noinline)) static void sse_op(unsigned unmask, float a, float b)
{
    unsigned csr, newcsr;
    __asm__ volatile("stmxcsr %0" : "=m"(csr));
    newcsr = csr & ~unmask;
    __asm__ volatile("ldmxcsr %0\n\tdivss %2, %1" : : "m"(newcsr), "x"(a), "x"(b) : "memory");
    __asm__ volatile("ldmxcsr %0" : : "m"(csr));
}
static int sse_fault(unsigned unmask, float a, float b, DWORD want)
{
    unsigned csr;
    __asm__ volatile("stmxcsr %0" : "=m"(csr));
    fp_code = 0;
    __try { sse_op(unmask, a, b); }
    __except (fp_filter(GetExceptionInformation())) { }
    __asm__ volatile("ldmxcsr %0" : : "m"(csr));
    printf("SSE fault %#lx (want %#lx), %lu params, info %#Ix %#Ix, mxcsr %#lx\n", fp_code, want, fp_nparams, fp_info0, fp_info1, fp_ctx_mxcsr);
    return fp_code == want && fp_nparams == 2 && fp_info0 == 0 && fp_info1 == fp_ctx_mxcsr;
}

int main(void) {
    AddVectoredExceptionHandler(1, veh);
    int fp_ok = 1;
    /* bug: every floating-point fault was reported as STATUS_FLOAT_DIVIDE_BY_ZERO without parameters */
    if (!sse_fault(0x200, 1.0f, 0.0f, STATUS_FLOAT_DIVIDE_BY_ZERO)) fp_ok = 0;      /* ZM: 1/0 */
    if (!sse_fault(0x080, 0.0f, 0.0f, STATUS_FLOAT_INVALID_OPERATION)) fp_ok = 0;   /* IM: 0/0 */
    if (!sse_fault(0x400, 3e38f, 1e-38f, STATUS_FLOAT_OVERFLOW)) fp_ok = 0;          /* OM */
    int seen = 0, ok = 1;
    __try { inner((volatile int *)0x10); printf("not reached\n"); ok = 0; }
    __except (filter(GetExceptionCode(), &seen)) { printf("caught AV: code=%#x finally_ran=%d\n", seen, finally_ran); }
    if (seen != (int)0xC0000005 || finally_ran != 1) ok = 0;
    __try { RaiseException(0xE0001234, 0, 0, NULL); ok = 0; }
    __except (GetExceptionCode() == 0xE0001234 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { printf("caught RaiseException 0xE0001234\n"); }
    volatile int zero = 0; int r = 0;
    volatile int ten = 10;
    __try { r = divide(&ten, &zero); ok = 0; }
    __except (EXCEPTION_EXECUTE_HANDLER) { printf("caught divide by zero: %#lx\n", GetExceptionCode()); if (GetExceptionCode() != EXCEPTION_INT_DIVIDE_BY_ZERO) ok = 0; }
    for (int i = 0; i < 1000; i++) { __try { poke((volatile int *)0, i); } __except (EXCEPTION_EXECUTE_HANDLER) { r++; } }
    printf("1000 faults handled: %d\n", r);
    if (r != 1000) ok = 0;
    if (!fp_ok) ok = 0;
    printf("%s\n", ok ? "SEH OK" : "SEH FAIL");
    return !ok;
}
