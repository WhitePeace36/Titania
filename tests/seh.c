#include <stdio.h>
#include <string.h>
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

/* Calls into memory that cannot run: a PAGE_NOACCESS page, a freed range, NULL. Windows raises
 * STATUS_ACCESS_VIOLATION at the target with { 8 (execute), target } for VEH and __except.
 * Bug: the fault handler read the faulting instruction (its __fastfail check), which faulted
 * again inside the handler and killed the process. */
static DWORD xf_code, xf_n, xf_veh_code; static ULONG_PTR xf_info0, xf_info1, xf_veh_info0; static void *xf_addr;
static int xf_filter(EXCEPTION_POINTERS *ep)
{
    xf_code = ep->ExceptionRecord->ExceptionCode; xf_n = ep->ExceptionRecord->NumberParameters;
    xf_info0 = ep->ExceptionRecord->ExceptionInformation[0]; xf_info1 = ep->ExceptionRecord->ExceptionInformation[1];
    xf_addr = ep->ExceptionRecord->ExceptionAddress;
    return EXCEPTION_EXECUTE_HANDLER;
}
static LONG WINAPI xf_veh(EXCEPTION_POINTERS *ep)
{
    xf_veh_code = ep->ExceptionRecord->ExceptionCode; xf_veh_info0 = ep->ExceptionRecord->ExceptionInformation[0];
    return EXCEPTION_CONTINUE_SEARCH;
}
__attribute__((noinline)) static int exec_fault(const char *what, void *target)
{
    xf_code = xf_n = xf_veh_code = 0; xf_info0 = xf_info1 = xf_veh_info0 = 0; xf_addr = NULL;
    void *h = AddVectoredExceptionHandler(1, xf_veh);
    __try { ((void (*)(void))target)(); }
    __except (xf_filter(GetExceptionInformation())) { }
    RemoveVectoredExceptionHandler(h);
    int ok = xf_code == EXCEPTION_ACCESS_VIOLATION && xf_n == 2 && xf_info0 == 8 && xf_info1 == (ULONG_PTR)target
             && xf_addr == target && xf_veh_code == EXCEPTION_ACCESS_VIOLATION && xf_veh_info0 == 8;
    printf("execute %s: code %#lx params %lu { %lu, %p } at %p, VEH %#lx: %s\n", what, xf_code, xf_n, (unsigned long)xf_info0,
           (void *)xf_info1, xf_addr, xf_veh_code, ok ? "ok" : "FAIL");
    return ok;
}
#ifdef _WIN64
/* The program's own jmp (not a call: [rsp] is no return address) into its memory that cannot run. Windows raises
 * STATUS_ACCESS_VIOLATION (PAGE_NOACCESS) or STATUS_GUARD_PAGE_VIOLATION (PAGE_GUARD, the guard is lifted and the
 * retry runs) with { 8 (execute), target } at the target.
 * Bug (115-R1): an instruction fetch fault was decided only by [rsp]: the process died as a crash in host code,
 * and in the PAGE_GUARD case the guard was used up and the jump silently retried. */
int jmp_into(void *target);   /* pushes 0 (no return address at [rsp]), jumps to target */
void jmp_back(void);          /* where the VEH resumes: returns 0 */
__asm__(".text\n.globl jmp_into\njmp_into:\n\tpushq $0\n\tjmp *%rcx\n"
        ".globl jmp_back\njmp_back:\n\txorl %eax, %eax\n\taddq $8, %rsp\n\tret\n");
static DWORD jf_code, jf_n, jf_calls; static ULONG_PTR jf_info0, jf_info1; static void *jf_addr;
static LONG WINAPI jf_veh(EXCEPTION_POINTERS *ep)
{
    jf_calls++;
    jf_code = ep->ExceptionRecord->ExceptionCode; jf_n = ep->ExceptionRecord->NumberParameters;
    jf_info0 = ep->ExceptionRecord->ExceptionInformation[0]; jf_info1 = ep->ExceptionRecord->ExceptionInformation[1];
    jf_addr = ep->ExceptionRecord->ExceptionAddress;
    ep->ContextRecord->Rip = (DWORD64)(ULONG_PTR)jmp_back;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static int jmp_fault(const char *what, void *target, DWORD want)
{
    jf_code = jf_n = jf_calls = 0; jf_info0 = jf_info1 = 0; jf_addr = NULL;
    void *h = AddVectoredExceptionHandler(1, jf_veh);
    int r = jmp_into(target);
    RemoveVectoredExceptionHandler(h);
    int ok = r == 0 && jf_calls == 1 && jf_code == want && jf_n == 2 && jf_info0 == 8 && jf_info1 == (ULONG_PTR)target
             && jf_addr == target;
    printf("jmp into %s: %d, code %#lx params %lu { %lu, %p } at %p: %s\n", what, r, jf_code, jf_n, (unsigned long)jf_info0,
           (void *)jf_info1, jf_addr, ok ? "ok" : "FAIL");
    return ok;
}
static int jmp_faults(void)
{
    int ok = 1;
    static const BYTE code[] = { 0xb8, 42, 0, 0, 0,          /* mov $42, %eax */
                                 0x48, 0x83, 0xc4, 0x08,     /* add $8, %rsp (the 0 jmp_into pushed) */
                                 0xc3 };                     /* ret */
    BYTE *p = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    DWORD old;
    memcpy(p, code, sizeof code);
    memcpy(p + 0x1000, code, sizeof code);
    if (jmp_into(p) != 42) { printf("jmp into code: FAIL\n"); ok = 0; }
    if (!VirtualProtect(p, 0x1000, PAGE_NOACCESS, &old)) ok = 0;
    if (!jmp_fault("PAGE_NOACCESS", p, EXCEPTION_ACCESS_VIOLATION)) ok = 0;
    if (!jmp_fault("PAGE_NOACCESS again", p, EXCEPTION_ACCESS_VIOLATION)) ok = 0;
    if (!VirtualProtect(p, 0x1000, PAGE_READWRITE, &old)) ok = 0;   /* no execute */
    if (!jmp_fault("PAGE_READWRITE", p, EXCEPTION_ACCESS_VIOLATION)) ok = 0;
    BYTE *g = p + 0x1000;
    if (!VirtualProtect(g, 0x1000, PAGE_EXECUTE_READ | PAGE_GUARD, &old)) ok = 0;
    if (!jmp_fault("PAGE_GUARD|PAGE_EXECUTE_READ", g, STATUS_GUARD_PAGE_VIOLATION)) ok = 0;
    /* the guard is gone: the page is PAGE_EXECUTE_READ and the jump runs */
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(g, &mbi, sizeof mbi) || mbi.Protect != PAGE_EXECUTE_READ) { printf("guard after fault: %#lx FAIL\n", mbi.Protect); ok = 0; }
    jf_calls = 0;
    void *h = AddVectoredExceptionHandler(1, jf_veh);
    int r = jmp_into(g);
    RemoveVectoredExceptionHandler(h);
    printf("jmp into the former guard page: %d, %lu exceptions\n", r, jf_calls);
    if (r != 42 || jf_calls) ok = 0;
    VirtualFree(p, 0, MEM_RELEASE);
    return ok;
}
#endif
static int exec_faults(void)
{
    int ok = 1;
    BYTE *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    DWORD old;
    p[0] = 0xC3;   /* ret */
    ((void (*)(void))p)();
    if (!VirtualProtect(p, 0x1000, PAGE_NOACCESS, &old)) ok = 0;
    if (!exec_fault("PAGE_NOACCESS", p)) ok = 0;
    /* code without function tables in the program's memory (a JIT) that reads NULL+0x10: the program's fault,
     * caught through a leaf frame (bug: a pc in no module was taken for Titania's own code, the process died) */
    static const BYTE jit_read[] = { 0x8b, 0x04, 0x25, 0x10, 0, 0, 0,   /* mov 0x10, %eax */
                                     0xc3 };
    if (!VirtualProtect(p, 0x1000, PAGE_EXECUTE_READWRITE, &old)) ok = 0;
    memcpy(p, jit_read, sizeof jit_read);
    xf_code = xf_n = 0; xf_info0 = xf_info1 = 0; xf_addr = NULL;
    __try { ((void (*)(void))p)(); }
    __except (xf_filter(GetExceptionInformation())) { }
    printf("JIT read fault: code %#lx { %lu, %p } at %p\n", xf_code, (unsigned long)xf_info0, (void *)xf_info1, xf_addr);
    if (xf_code != EXCEPTION_ACCESS_VIOLATION || xf_n != 2 || xf_info0 != 0 || xf_info1 != 0x10 || xf_addr != p) ok = 0;
    VirtualFree(p, 0, MEM_RELEASE);
    if (!exec_fault("freed memory", p)) ok = 0;
    if (!exec_fault("NULL", NULL)) ok = 0;
    return ok;
}

/* Collided unwinds: a __finally that runs during an unwind raises, and an outer handler catches the new
 * exception. Its unwind collides with the first one and must go on from the scope after the __finally
 * that raised (DISPATCHER_CONTEXT.ScopeIndex), so every __finally runs exactly once (bug: the frame was
 * unwound again from scope 0, so the __finally that raised ran twice; it raises only the first time). */
static int cu_inner, cu_mid, cu_outer, cu_leaf;
/* the outer handler catches A (that starts the unwind) and B (raised by a __finally during it); B must win */
static int cu_filter(DWORD code, DWORD a) { return (code & ~0xF00u) == a ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH; }
__attribute__((noinline)) static void cu_raise(DWORD code) { RaiseException(code, 0, 0, NULL); }
/* one frame: the __finally that raises B and the __except that catches B are in the same function */
__attribute__((noinline)) static int cu_one_frame(void) {
    DWORD got = 0;
    __try {
        __try { cu_raise(0xE0000A01); }
        __finally { if (++cu_inner == 1 && AbnormalTermination()) cu_raise(0xE0000B01); }
    }
    __except (cu_filter(GetExceptionCode(), 0xE0000001)) { got = GetExceptionCode(); }
    return got == 0xE0000B01;
}
/* three levels: inner __finally raises B, then the middle and the outer __finally of the same frame run once */
__attribute__((noinline)) static void cu_three_levels(void) {
    __try {
        __try {
            __try { cu_raise(0xE0000A02); }
            __finally { if (++cu_inner == 1 && AbnormalTermination()) cu_raise(0xE0000B02); }
        }
        __finally { cu_mid++; }
    }
    __finally { cu_outer++; }
}
/* across two frames: a leaf frame with its own __finally below the frame whose __finally raises */
__attribute__((noinline)) static void cu_leaf_frame(void) { __try { cu_raise(0xE0000A03); } __finally { cu_leaf++; } }
__attribute__((noinline)) static void cu_two_frames(void) {
    __try { cu_leaf_frame(); }
    __finally { if (++cu_inner == 1 && AbnormalTermination()) cu_raise(0xE0000B03); }
}
__attribute__((noinline)) static void cu_two_frames_outer(void) { __try { cu_two_frames(); } __finally { cu_outer++; } }
/* phase 1 too: B is searched in the frame being unwound from the scope after the __finally, so the inner
 * __except the first unwind already left does not catch it (bug: it did, and the __finally ran again) */
static int cu_wrong;
__attribute__((noinline)) static void cu_passed_except(void) {
    __try {
        __try { cu_raise(0xE0000A04); }
        __except (GetExceptionCode() == 0xE0000B04 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { cu_wrong = 1; }
    }
    __finally { if (++cu_inner == 1 && AbnormalTermination()) cu_raise(0xE0000B04); }
}
/* a collision inside a collision: the middle __finally raises C while B's unwind runs it */
__attribute__((noinline)) static void cu_nested(void) {
    __try {
        __try {
            __try { cu_raise(0xE0000A05); }
            __finally { if (++cu_inner == 1 && AbnormalTermination()) cu_raise(0xE0000B05); }
        }
        __finally { if (++cu_mid == 1 && AbnormalTermination()) cu_raise(0xE0000C05); }
    }
    __finally { cu_outer++; }
}
static int collided_unwinds(void)
{
    int ok = 1, got;
    cu_inner = 0;
    got = cu_one_frame();
    printf("collided unwind, one frame: caught=%d inner_fin=%d\n", got, cu_inner);
    if (!got || cu_inner != 1) ok = 0;
    cu_inner = cu_mid = cu_outer = 0; got = 0;
    __try { cu_three_levels(); }
    __except (cu_filter(GetExceptionCode(), 0xE0000002)) { got = GetExceptionCode() == 0xE0000B02; }
    printf("collided unwind, three levels: caught=%d fin=%d/%d/%d\n", got, cu_inner, cu_mid, cu_outer);
    if (!got || cu_inner != 1 || cu_mid != 1 || cu_outer != 1) ok = 0;
    cu_inner = cu_outer = cu_leaf = 0; got = 0;
    __try { cu_two_frames_outer(); }
    __except (cu_filter(GetExceptionCode(), 0xE0000003)) { got = GetExceptionCode() == 0xE0000B03; }
    printf("collided unwind, two frames: caught=%d fin=%d/%d/%d\n", got, cu_leaf, cu_inner, cu_outer);
    if (!got || cu_leaf != 1 || cu_inner != 1 || cu_outer != 1) ok = 0;
    cu_inner = cu_wrong = 0; got = 0;
    __try { cu_passed_except(); }
    __except (cu_filter(GetExceptionCode(), 0xE0000004)) { got = GetExceptionCode() == 0xE0000B04; }
    printf("collided unwind, inner __except already passed: caught=%d wrong=%d fin=%d\n", got, cu_wrong, cu_inner);
    if (!got || cu_wrong || cu_inner != 1) ok = 0;
    cu_inner = cu_mid = cu_outer = 0; got = 0;
    __try { cu_nested(); }
    __except ((GetExceptionCode() & ~0xF00u) == 0xE0000005 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { got = GetExceptionCode() == 0xE0000C05; }
    printf("collided unwind, nested collision: caught=%d fin=%d/%d/%d\n", got, cu_inner, cu_mid, cu_outer);
    if (!got || cu_inner != 1 || cu_mid != 1 || cu_outer != 1) ok = 0;
    return ok;
}

/* tt_seh_guard (src/seh.cpp), the catch point builtins put around program callbacks (RPC server routines), through
 * kernel32's TitaniaSehGuardTest(callback, arg, only code or 0): an exception the program does not handle becomes the
 * guard's result after the frames in between are unwound (__finally runs), not the end of the process */
typedef DWORD (WINAPI *guard_test_t)(void (WINAPI *)(void *), void *, DWORD);
static guard_test_t guard_test;
static int g_finally, g_after, g_count;
static DWORD g_inner;
static void WINAPI g_ok(void *p) { (*(int *)p)++; }
static void WINAPI g_raise(void *p)
{
    __try {
        __try { RaiseException((DWORD)(ULONG_PTR)p, 0, 0, NULL); g_after++; }
        __except (EXCEPTION_CONTINUE_SEARCH) { g_after++; }   /* a program filter that declines it */
    }
    __finally { g_finally++; }
}
static void WINAPI g_fault(void *p) { (void)p; __try { poke((volatile int *)0x18, 1); g_after++; } __finally { g_finally++; } }
static void WINAPI g_handled(void *p) { __try { RaiseException(0xE0000004, 0, 0, NULL); } __except (EXCEPTION_EXECUTE_HANDLER) { (*(int *)p)++; } }
static void WINAPI g_nested(void *p)
{
    (void)p;
    g_inner = guard_test(g_raise, (void *)0xE0000002, 0);   /* the inner guard takes its own */
    RaiseException(0xE0000003, 0, 0, NULL);                 /* the outer one this */
    g_after++;
}
static int g_in_filter(void)   /* a guard inside an __except filter: a nested dispatch */
{
    g_inner = guard_test(g_raise, (void *)0xE0000009, 0);
    return EXCEPTION_EXECUTE_HANDLER;
}
/* review 165 H1: only the innermost guard, and only where the walk passed no program frame. The unhandled exception
 * filter continues the code: a guard that took it would return its code instead */
static int g_uef_n, g_p1_filter, g_p1_finally;
static DWORD g_uef_code;
static LONG WINAPI g_uef(EXCEPTION_POINTERS *ep) { g_uef_n++; g_uef_code = ep->ExceptionRecord->ExceptionCode; return EXCEPTION_CONTINUE_EXECUTION; }
static int g_p1_filt(void) { g_p1_filter++; return EXCEPTION_CONTINUE_SEARCH; }
static void WINAPI g_p2(void *p) { (void)p; RaiseException(0xE00000C3, 0, 0, NULL); }
static void WINAPI g_p1(void *p)   /* outer guard -> P1 -> inner guard declining -> P2 raises */
{
    (void)p;
    __try { __try { g_inner = guard_test(g_p2, NULL, 0xE00000D4); } __except (g_p1_filt()) { } }
    __finally { g_p1_finally++; }
}
static BOOL WINAPI g_once_cb(INIT_ONCE *o, void *p, void **c) { (void)o; (void)p; (void)c; RaiseException(0xE00000C5, 0, 0, NULL); return TRUE; }
static void WINAPI g_api(void *p)   /* guard -> P1 -> a Titania API -> a program callback raises */
{
    (void)p;
    __try { __try { INIT_ONCE once = INIT_ONCE_STATIC_INIT; InitOnceExecuteOnce(&once, g_once_cb, NULL, NULL); } __except (g_p1_filt()) { } }
    __finally { g_p1_finally++; }
}
/* review 165 M3: each fiber has its own guards. A's guard returns while B's is set; B's then still takes B's raise */
static void *fb_main, *fb_b;
static DWORD fb_code = 1;
static void WINAPI fb_cb_b(void *p) { (void)p; SwitchToFiber(fb_main); RaiseException(0xE00000F1, 0, 0, NULL); }
static void WINAPI fb_proc_b(void *p) { (void)p; fb_code = guard_test(fb_cb_b, NULL, 0); for (;;) SwitchToFiber(fb_main); }
static void WINAPI fb_cb_a(void *p) { (void)p; SwitchToFiber(fb_b); }
static DWORD WINAPI fb_thread(void *p)
{
    (void)p;
    fb_main = ConvertThreadToFiber(NULL);
    fb_b = CreateFiber(0, fb_proc_b, NULL);
    DWORD a = guard_test(fb_cb_a, NULL, 0);
    SwitchToFiber(fb_b);
    DeleteFiber(fb_b);
    ConvertFiberToThread();
    return a;
}
static int guard_order_tests(void)
{
    int ok = 1;
    LPTOP_LEVEL_EXCEPTION_FILTER old = SetUnhandledExceptionFilter(g_uef);
    g_uef_n = g_p1_filter = g_p1_finally = 0; g_inner = 1;
    DWORD c = guard_test(g_p1, NULL, 0);
    if (c || g_uef_n != 1 || g_uef_code != 0xE00000C3 || g_inner || g_p1_finally != 1) {
        printf("guard: an outer guard took what the inner declined: %#lx uef %d inner %#lx finally %d\n", c, g_uef_n, g_inner, g_p1_finally); ok = 0;
    }
    g_uef_n = g_p1_filter = g_p1_finally = 0;
    c = guard_test(g_api, NULL, 0);
    if (c || g_uef_n != 1 || g_uef_code != 0xE00000C5 || g_p1_finally != 1) {
        printf("guard: taken past program frames above an API: %#lx uef %d finally %d\n", c, g_uef_n, g_p1_finally); ok = 0;
    }
    /* review 165 M2: a lock held between the guard and the program code (test hook): not taken */
    g_uef_n = g_finally = g_after = 0;
    c = guard_test(g_raise, (void *)0xE00000C7, 0x7E570001);
    if (c == 0xFFFFFFFF) printf("guard: lock case skipped (TITANIA_TEST_HOOKS=1)\n");
    else if (c || g_uef_n != 1 || g_finally != 1 || g_after != 1) { printf("guard: taken with a lock held: %#lx uef %d finally %d after %d\n", c, g_uef_n, g_finally, g_after); ok = 0; }
    HANDLE t = CreateThread(NULL, 0, fb_thread, NULL, 0, NULL);
    DWORD a = 1;
    WaitForSingleObject(t, 20000); GetExitCodeThread(t, &a); CloseHandle(t);
    if (a || fb_code != 0xE00000F1) { printf("guard: fibers %#lx %#lx\n", a, fb_code); ok = 0; }
    SetUnhandledExceptionFilter(old);
    return ok;
}
static int guard_tests(void)
{
    int ok = 1, n = 0;
    guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    if (!guard_test) { printf("guard: no TitaniaSehGuardTest\n"); return 0; }
    if (guard_test(g_ok, &n, 0) != 0 || n != 1) { printf("guard: return %d\n", n); ok = 0; }
    g_finally = g_after = 0;
    DWORD c = guard_test(g_raise, (void *)0xE0000001, 0);
    if (c != 0xE0000001 || g_finally != 1 || g_after) { printf("guard: raise %#lx finally %d after %d\n", c, g_finally, g_after); ok = 0; }
    g_finally = g_after = 0;
    c = guard_test(g_fault, NULL, 0);
    if (c != 0xC0000005 || g_finally != 1 || g_after) { printf("guard: fault %#lx finally %d after %d\n", c, g_finally, g_after); ok = 0; }
    n = 0;   /* the program's own handler comes first */
    if ((c = guard_test(g_handled, &n, 0)) != 0 || n != 1) { printf("guard: handled %#lx %d\n", c, n); ok = 0; }
    g_finally = g_after = 0; g_inner = 0;
    c = guard_test(g_nested, NULL, 0);
    if (c != 0xE0000003 || g_inner != 0xE0000002 || g_finally != 1 || g_after) { printf("guard: nested %#lx inner %#lx\n", c, g_inner); ok = 0; }
    if ((c = guard_test(g_raise, (void *)0xE0000005, 0xE0000005)) != 0xE0000005) { printf("guard: filter %#lx\n", c); ok = 0; }
    g_inner = 0; c = 0;
    __try { RaiseException(0xE0000008, 0, 0, NULL); }
    __except (g_in_filter()) { c = GetExceptionCode(); }
    if (c != 0xE0000008 || g_inner != 0xE0000009) { printf("guard: in a filter %#lx inner %#lx\n", c, g_inner); ok = 0; }
    /* afterwards the dispatcher is as before: an ordinary __except still takes a fault */
    c = 0;
    for (int i = 0; i < 100; i++) { __try { poke((volatile int *)0, i); } __except (EXCEPTION_EXECUTE_HANDLER) { g_count++; } }
    if (g_count != 100) { printf("guard: later faults %d\n", g_count); ok = 0; }
    if (!guard_order_tests()) ok = 0;
    /* a code the filter declines is not taken: unhandled, the process ends with it */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" guardreject", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("guard: no child\n"); return 0; }
    WaitForSingleObject(pi.hProcess, 20000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    if (code != 0xE0000006) { printf("guard: declined, the child ended with %#lx\n", code); ok = 0; }
    printf("guard: %s\n", ok ? "ok" : "FAIL");
    return ok;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "guardreject")) {
        guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
        if (guard_test) guard_test(g_raise, (void *)0xE0000006, 0xE0000007);
        return 1;
    }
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
    if (!exec_faults()) ok = 0;
    if (!guard_tests()) ok = 0;
    if (!collided_unwinds()) ok = 0;
#ifdef _WIN64
    if (!jmp_faults()) ok = 0;
#endif
    printf("%s\n", ok ? "SEH OK" : "SEH FAIL");
    return !ok;
}
