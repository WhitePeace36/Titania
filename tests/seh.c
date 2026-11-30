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

/* dynamic function tables (JITs): RtlAddFunctionTable, RtlInstallFunctionTableCallback,
 * RtlLookupFunctionEntry, RtlDeleteFunctionTable, growable tables. Code regions outside any module. */
static BYTE *jit; static RUNTIME_FUNCTION cb_rf[1], other_rf[1];
static int cb_calls, cb_inner_ok;
static RUNTIME_FUNCTION *WINAPI table_cb(DWORD64 pc, void *ctx)
{
    cb_calls++;
    /* bug: the dynamic-table lock was not recursive and held while callbacks ran, so a callback that
     * adds a table or looks up another entry (JITs do) deadlocked. Wine and Windows allow it. */
    DWORD64 ob = (DWORD64)(jit + 0x10000), b = 0;
    BOOLEAN added = RtlAddFunctionTable(other_rf, 1, ob);
    RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(ob + 0x18, &b, NULL);
    cb_inner_ok = ctx == (void *)0x1234 && pc == (DWORD64)jit + 0x120 && added && f == &other_rf[0] && b == ob && RtlDeleteFunctionTable(other_rf);
    return &cb_rf[0];
}
static DWORD WINAPI cb_lookup_thread(void *arg)
{
    DWORD64 b = 0;
    *(RUNTIME_FUNCTION **)arg = RtlLookupFunctionEntry((DWORD64)jit + 0x120, &b, NULL);
    return b == (DWORD64)jit ? 0 : 1;
}
static int dyn_tables(void)
{
    int ok = 1;
    jit = VirtualAlloc(NULL, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD64 base = (DWORD64)jit, b = 0;
    static RUNTIME_FUNCTION rf[2];
    rf[0].BeginAddress = 0x100; rf[0].EndAddress = 0x180; rf[0].UnwindData = 0x1000;
    rf[1].BeginAddress = 0x200; rf[1].EndAddress = 0x280; rf[1].UnwindData = 0x1000;
    other_rf[0].BeginAddress = 0x10; other_rf[0].EndAddress = 0x20; other_rf[0].UnwindData = 0x1000;
    cb_rf[0].BeginAddress = 0x100; cb_rf[0].EndAddress = 0x140; cb_rf[0].UnwindData = 0x1000;
    /* RtlAddFunctionTable / RtlLookupFunctionEntry / RtlDeleteFunctionTable */
    if (RtlLookupFunctionEntry(base + 0x110, &b, NULL) != NULL) ok = 0;   /* not registered yet */
    if (!RtlAddFunctionTable(rf, 2, base)) ok = 0;
    if (RtlLookupFunctionEntry(base + 0x210, &b, NULL) != &rf[1] || b != base) ok = 0;
    b = 1;
    if (RtlLookupFunctionEntry(base + 0x1C0, &b, NULL) != NULL) ok = 0;   /* a gap between entries */
    if (!RtlDeleteFunctionTable(rf)) ok = 0;
    if (RtlDeleteFunctionTable(rf)) ok = 0;                                /* no longer registered */
    if (RtlLookupFunctionEntry(base + 0x210, &b, NULL) != NULL) ok = 0;
    printf("function tables: %s\n", ok ? "ok" : "FAIL");
    /* RtlInstallFunctionTableCallback: the identifier's two low bits must be set */
    if (RtlInstallFunctionTableCallback(base, base, 0x1000, table_cb, (void *)0x1234, NULL)) { ok = 0; printf("callback: identifier without low bits accepted\n"); }
    if (!RtlInstallFunctionTableCallback(base | 3, base, 0x1000, table_cb, (void *)0x1234, NULL)) ok = 0;
    RUNTIME_FUNCTION *found = NULL;
    HANDLE th = CreateThread(NULL, 0, cb_lookup_thread, &found, 0, NULL);
    if (WaitForSingleObject(th, 5000) != WAIT_OBJECT_0) {
        printf("callback lookup deadlocked\nSEH FAIL\n"); fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    DWORD code = 1; GetExitCodeThread(th, &code); CloseHandle(th);
    if (code || found != &cb_rf[0] || cb_calls != 1 || !cb_inner_ok) { ok = 0; printf("callback: code %lu found %p calls %d inner %d\n", code, found, cb_calls, cb_inner_ok); }
    if (!RtlDeleteFunctionTable((RUNTIME_FUNCTION *)(base | 3))) ok = 0;
    if (RtlLookupFunctionEntry(base + 0x120, &b, NULL) != NULL || cb_calls != 1) ok = 0;
    /* growable tables: entries become visible as the table grows */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    DWORD (WINAPI *pRtlAddGrowableFunctionTable)(void **, RUNTIME_FUNCTION *, DWORD, DWORD, ULONG_PTR, ULONG_PTR) = (void *)GetProcAddress(nt, "RtlAddGrowableFunctionTable");
    void (WINAPI *pRtlGrowFunctionTable)(void *, DWORD) = (void *)GetProcAddress(nt, "RtlGrowFunctionTable");
    void (WINAPI *pRtlDeleteGrowableFunctionTable)(void *) = (void *)GetProcAddress(nt, "RtlDeleteGrowableFunctionTable");
    void *gt = NULL;
    if (pRtlAddGrowableFunctionTable(&gt, rf, 1, 2, base, base + 0x1000) != 0 || !gt) ok = 0;
    if (RtlLookupFunctionEntry(base + 0x110, &b, NULL) != &rf[0] || RtlLookupFunctionEntry(base + 0x210, &b, NULL) != NULL) ok = 0;
    pRtlGrowFunctionTable(gt, 2);
    if (RtlLookupFunctionEntry(base + 0x210, &b, NULL) != &rf[1]) ok = 0;
    pRtlDeleteGrowableFunctionTable(gt);
    if (RtlLookupFunctionEntry(base + 0x110, &b, NULL) != NULL) ok = 0;
    printf("dynamic function tables: %s\n", ok ? "ok" : "FAIL");
    VirtualFree(jit, 0, MEM_RELEASE);
    return ok;
}

int main(void) {
    AddVectoredExceptionHandler(1, veh);
    if (!dyn_tables()) { printf("SEH FAIL\n"); return 1; }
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
