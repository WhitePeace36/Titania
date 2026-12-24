#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <stddef.h>
#include <windows.h>
#include <delayimp.h>
#include "test_hooks.h"
static int finally_ran = 0;
static LONG WINAPI veh(EXCEPTION_POINTERS *ep) { return EXCEPTION_CONTINUE_SEARCH; }
static int filter(DWORD code, int *seen) { *seen = code; return EXCEPTION_EXECUTE_HANDLER; }
__attribute__((noinline)) static void poke(volatile int *p, int v) { *p = v; }          /* faults */
__attribute__((noinline)) static int divide(volatile int *a, volatile int *b) { return *a / *b; }
__attribute__((noinline)) static void inner(volatile int *p) {
    __try { poke(p, 42); }             /* access violation in a callee */
    __finally { finally_ran++; }       /* must run during unwind */
}
/* topic 587: a fault below a stdio call releases the stream's lock before the __finally blocks run (bug: after them, so one
 * that waits for a thread using the stream hung) */
static DWORD WINAPI put_stream(void *f) { return fputc('x', (FILE *)f) == 'x'; }
static int stream_free;
__attribute__((noinline)) static void faulting_write(FILE *f, const char *bad) {
    __try { fwrite(bad, 1, 100, f); }
    __finally {
        HANDLE th = CreateThread(NULL, 0, put_stream, f, 0, NULL);
        stream_free = WaitForSingleObject(th, 5000) == WAIT_OBJECT_0;
        CloseHandle(th);
    }
}
static int finally_stream(void) {
    int code = 0;
    FILE *f = fopen("seh587.txt", "w+b");
    const char *bad = (const char *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (!f) return 0;
    __try { faulting_write(f, bad); }
    __except (filter(GetExceptionCode(), &code)) { }
    if (!stream_free || code != (int)0xC0000005) { printf("stream lock in __finally: free=%d code=%#x\n", stream_free, code); return 0; }
    fclose(f);
    remove("seh587.txt");
    return 1;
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
    /* SE-6b / CBK-1 (raw Win11 26100 proof: win-26100-q1440/run14/p1_sweep143_win26100_x64.tsv
     * q1440.cb2.LoadLibraryW.DllMain.program_try_that_declines.InitOnceExecuteOnce.raise.try ->
     * OK 0 1114 handler_reached=0 unhandled_filter=no; EnumResourceNamesW.InitOnceExecuteOnce.raise.try ->
     * OK 0 3758101044 handler_reached=0 unhandled_filter=no): after inner declining filter/API, the
     * enclosing guard swallows the exception once P1's filter and __finally have run (matching i386 & Win11). */
    g_uef_n = g_p1_filter = g_p1_finally = 0; g_inner = 1;
    DWORD c = guard_test(g_p1, NULL, 0);
    if (c != 0xE00000C3 || g_uef_n != 0 || g_p1_filter != 1 || g_p1_finally != 1 || g_inner != 1) {
        printf("guard: outer guard after inner decline: %#lx uef %d inner %#lx filt %d finally %d\n", c, g_uef_n, g_inner, g_p1_filter, g_p1_finally); ok = 0;
    }
    g_uef_n = g_p1_filter = g_p1_finally = 0;
    c = guard_test(g_api, NULL, 0);
    if (c != 0xE00000C5 || g_uef_n != 0 || g_p1_filter != 1 || g_p1_finally != 1) {
        printf("guard: outer guard across nested API: %#lx uef %d filt %d finally %d\n", c, g_uef_n, g_p1_filter, g_p1_finally); ok = 0;
    }
    /* review 165 M2: a lock held between the guard and the program code (test hook): not taken */
    g_uef_n = g_finally = g_after = 0;
    c = guard_test(g_raise, (void *)0xE00000C7, 0x7E570001);
    if (c == 0xFFFFFFFF) { printf("guard: lock case skipped (TITANIA_TEST_HOOKS=1)\n"); if (test_hooks_on()) ok = 0; }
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

#ifdef _WIN64
/* RaiseException raises from inside kernelbase, as on Windows: ExceptionAddress and the context's Rip lie in
 * kernelbase.dll (always loaded), and continuing returns to the caller with its registers. Bug: they were the
 * caller's return address, and the .NET Framework took every NullReferenceException (clr.dll re-raises the fault
 * from its own code) for a fault in the runtime and failed fast. */
static void *ra_addr; static DWORD64 ra_rip; static int ra_calls;
static LONG WINAPI ra_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE0000A01) return EXCEPTION_CONTINUE_SEARCH;
    ra_calls++; ra_addr = ep->ExceptionRecord->ExceptionAddress; ra_rip = ep->ContextRecord->Rip;
    return EXCEPTION_CONTINUE_EXECUTION;
}
__attribute__((noinline)) static int ra_raise(int x)
{
    register long keep __asm__("rbx") = 0x5EED0000 + x;   /* a callee-saved register across the continued raise */
    __asm__ volatile("" : "+r"(keep));
    RaiseException(0xE0000A01, 0, 0, NULL);
    __asm__ volatile("" : "+r"(keep));
    return (int)(keep - 0x5EED0000);
}
static int raise_address(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll"), at = NULL;
    void *h = AddVectoredExceptionHandler(1, ra_veh);
    int r = ra_raise(7);
    RemoveVectoredExceptionHandler(h);
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const char *)ra_addr, &at);
    int ok = kb && r == 7 && ra_calls == 1 && ra_rip == (DWORD64)ra_addr && at == kb;
    printf("RaiseException address %p (kernelbase %p, module %p), continued %d: %s\n", ra_addr, (void *)kb, (void *)at, r, ok ? "ok" : "FAIL");
    return ok;
}

/* A language handler that returns ExceptionCollidedUnwind with another frame in the dispatcher context: Windows
 * calls that frame's handler next and goes on from its caller, in both phases. The .NET Framework's stubs that a
 * managed fault is redirected through put the faulting frame back on the walk this way. Here col_g's handler names
 * col_f's frame: col_m between them is skipped. Bug: the disposition was reported as invalid (phase 1) or
 * ignored (phase 2), col_m's handler ran and the walk went on through the stub's frame. */
void col_f(void); void col_m(void); void col_g(void);
__asm__(".text\n"
    ".globl col_f\n.def col_f; .scl 2; .type 32; .endef\n.seh_proc col_f\ncol_f:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler col_hf, @except, @unwind\n"
    "\tcall col_m\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n"
    ".globl col_m\n.def col_m; .scl 2; .type 32; .endef\n.seh_proc col_m\ncol_m:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler col_hm, @except, @unwind\n"
    "\tcall col_g\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n"
    ".globl col_g\n.def col_g; .scl 2; .type 32; .endef\n.seh_proc col_g\ncol_g:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler col_hg, @except, @unwind\n"
    "\tcall col_raise\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
void col_raise(void) { RaiseException(0xE0000C01, 0, 0, NULL); }
static int col_f1, col_f2, col_f2_collided, col_m1, col_m2, col_g1, col_g2;
static DWORD64 col_f_frame, col_f_seen_frame, col_f_frame2, col_f_seen_frame2;
static int col_badstack;   /* child "colbad": phase 2 names a leaf frame whose stack cannot be read */
EXCEPTION_DISPOSITION col_hf(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx; (void)dc;
    if (rec->ExceptionCode != 0xE0000C01) return ExceptionContinueSearch;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) { col_f2++; col_f_seen_frame2 = (DWORD64)frame; if (rec->ExceptionFlags & 0x40 /* EXCEPTION_COLLIDED_UNWIND */) col_f2_collided++; }
    else { col_f1++; col_f_seen_frame = (DWORD64)frame; }
    return ExceptionContinueSearch;
}
EXCEPTION_DISPOSITION col_hm(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionCode == 0xE0000C01) { if (rec->ExceptionFlags & EXCEPTION_UNWINDING) col_m2++; else col_m1++; }
    return ExceptionContinueSearch;
}
EXCEPTION_DISPOSITION col_hg(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame;
    if (rec->ExceptionCode != 0xE0000C01) return ExceptionContinueSearch;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) col_g2++; else col_g1++;
    /* col_f's own context: unwind from the raise (phase 1) or this frame (phase 2) up to the first pc in col_f */
    CONTEXT c = *(rec->ExceptionFlags & EXCEPTION_UNWINDING ? dc->ContextRecord : ctx);
    for (int i = 0; i < 16; i++) {
        DWORD64 base = 0, fr = 0; void *hd = NULL;
        if (c.Rip > (DWORD64)col_f && c.Rip < (DWORD64)col_m) break;
        RUNTIME_FUNCTION *fe = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (fe) RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, fe, &c, &hd, &fr, NULL);
        else { c.Rip = *(DWORD64 *)c.Rsp; c.Rsp += 8; }
    }
    if (!(c.Rip > (DWORD64)col_f && c.Rip < (DWORD64)col_m)) return ExceptionContinueSearch;
    *dc->ContextRecord = c;
    dc->ControlPc = c.Rip;
    dc->FunctionEntry = RtlLookupFunctionEntry(c.Rip, &dc->ImageBase, NULL);
    CONTEXT tmp = c;
    dc->LanguageHandler = RtlVirtualUnwind(UNW_FLAG_EHANDLER, dc->ImageBase, c.Rip, dc->FunctionEntry, &tmp, &dc->HandlerData, &dc->EstablisherFrame, NULL);
    col_f_frame = dc->EstablisherFrame;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) {
        /* phase 2: the handler's EstablisherFrame is the one the frame's handler gets, as Windows' RtlUnwindEx keeps it
         * (bug: the dispatcher's own virtual unwind replaced it) */
        dc->EstablisherFrame -= 16; col_f_frame2 = dc->EstablisherFrame;
        if (col_badstack) { dc->FunctionEntry = NULL; dc->ContextRecord->Rsp = 0x10; }
    }
    return ExceptionCollidedUnwind;
}
static int collided_unwind(void)
{
    int caught = 0;
    __try { col_f(); }
    __except (GetExceptionCode() == 0xE0000C01 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { caught = 1; }
    int ok = caught && col_g1 == 1 && col_f1 == 1 && col_f_seen_frame == col_f_frame && col_m1 == 0
             && col_g2 == 1 && col_f2 == 1 && col_f2_collided == 1 && col_m2 == 0 && col_f_seen_frame2 == col_f_frame2;
    printf("collided unwind: caught %d, phase 1 g %d f %d m %d, phase 2 g %d f %d (collided %d) m %d, frame %s: %s\n", caught,
           col_g1, col_f1, col_m1, col_g2, col_f2, col_f2_collided, col_m2, col_f_seen_frame2 == col_f_frame2 ? "kept" : "replaced", ok ? "ok" : "FAIL");
    return ok;
}
static int child_colbad(void)
{
    col_badstack = 1;
    __try { col_f(); }
    __except (GetExceptionCode() == 0xE0000C01 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return 0; }
    return 1;
}
static DWORD run_child(const char *mode, char *out, DWORD cap)
{
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (out && !CreatePipe(&rd, &wr, &sa, 0)) return 0xFFFFFFFF;
    if (rd) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF, got = 0, n;
    if (out) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr; }
    if (!CreateProcessA(NULL, cmd, NULL, NULL, out != NULL, 0, NULL, NULL, &si, &pi)) { if (out) { CloseHandle(rd); CloseHandle(wr); } return 0xFFFFFFFF; }
    if (out) {
        CloseHandle(wr);
        while (got + 1 < cap && ReadFile(rd, out + got, cap - 1 - got, &n, NULL) && n) got += n;
        out[got] = 0;
        CloseHandle(rd);
    }
    if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xDEAD);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
/* a collided unwind that names a leaf frame whose stack cannot be read: the process ends (STATUS_BAD_STACK). Bug:
 * the unwind went on to the target with that frame's registers, the __except block ran on a stack at 0x10. */
static int collided_bad_stack(void)
{
    DWORD code = run_child("colbad", NULL, 0);
    printf("collided unwind, unreadable leaf stack: child ended with %#lx\n", code);
    return code == 0xC0000028;
}

/* A collided jump past a nested dispatch: col_hm raises a second exception from its handler for the first; the
 * second's handler (nj_hg) names nj_f's frame, above the first dispatch. The walk goes on from nj_f's caller, the
 * guard's host code, where the guard takes it. Bug: the first dispatch's saved context stayed, the walk went back
 * down into it and asked nj_m's and again nj_f's handler about the second exception. */
void nj_f(void); void nj_m(void); void nj_g(void);
__asm__(".text\n"
    ".globl nj_f\n.def nj_f; .scl 2; .type 32; .endef\n.seh_proc nj_f\nnj_f:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler nj_hf, @except, @unwind\n"
    "\tcall nj_m\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n"
    ".globl nj_m\n.def nj_m; .scl 2; .type 32; .endef\n.seh_proc nj_m\nnj_m:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler nj_hm, @except, @unwind\n"
    "\tcall nj_raise1\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n"
    ".globl nj_g\n.def nj_g; .scl 2; .type 32; .endef\n.seh_proc nj_g\nnj_g:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler nj_hg, @except, @unwind\n"
    "\tcall nj_raise2\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
void nj_raise1(void) { RaiseException(0xE0000C11, 0, 0, NULL); }
void nj_raise2(void) { RaiseException(0xE0000C12, 0, 0, NULL); }
static int nj_f_e2, nj_m_e2, nj_g_e2;
static CONTEXT nj_f_ctx;
EXCEPTION_DISPOSITION nj_hf(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionCode == 0xE0000C12 && !(rec->ExceptionFlags & EXCEPTION_UNWINDING)) nj_f_e2++;
    return ExceptionContinueSearch;
}
EXCEPTION_DISPOSITION nj_hm(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame; (void)ctx;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) return ExceptionContinueSearch;
    if (rec->ExceptionCode == 0xE0000C12) nj_m_e2++;
    if (rec->ExceptionCode == 0xE0000C11) { nj_f_ctx = *dc->ContextRecord; nj_g(); }   /* nj_f's context: this frame's caller */
    return ExceptionContinueSearch;
}
EXCEPTION_DISPOSITION nj_hg(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)frame; (void)ctx;
    if (rec->ExceptionCode != 0xE0000C12 || (rec->ExceptionFlags & EXCEPTION_UNWINDING)) return ExceptionContinueSearch;
    if (nj_g_e2++) return ExceptionContinueSearch;
    CONTEXT c = nj_f_ctx;
    *dc->ContextRecord = c;
    dc->ControlPc = c.Rip;
    dc->FunctionEntry = RtlLookupFunctionEntry(c.Rip, &dc->ImageBase, NULL);
    CONTEXT tmp = c;
    dc->LanguageHandler = RtlVirtualUnwind(UNW_FLAG_EHANDLER, dc->ImageBase, c.Rip, dc->FunctionEntry, &tmp, &dc->HandlerData, &dc->EstablisherFrame, NULL);
    return ExceptionCollidedUnwind;
}
static void WINAPI nj_call(void *p) { (void)p; nj_f(); }
static int collided_past_nested(void)
{
    if (!guard_test) guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    if (!guard_test) { printf("collided past a nested dispatch: no hook\n"); return 0; }
    DWORD code = guard_test(nj_call, NULL, 0xE0000C12);
    int ok = code == 0xE0000C12 && nj_g_e2 == 1 && nj_f_e2 == 1 && nj_m_e2 == 0;
    printf("collided past a nested dispatch: caught %#lx, g %d f %d m %d: %s\n", code, nj_g_e2, nj_f_e2, nj_m_e2, ok ? "ok" : "FAIL");
    return ok;
}

/* the log names the code that called RaiseException, not only kernelbase's raise address */
static int unhandled_names_caller(void)
{
    static char out[8192];
    DWORD code = run_child("raiseunhandled", out, sizeof out);
    const char *l = strstr(out, "unhandled exception 0xe0000c21");
    int ok = code == 0xE0000C21 && l && strstr(l, ", raised by seh.exe+");
    printf("unhandled raise: child ended with %#lx, log %s: %s\n", code, l ? "found" : "missing", ok ? "ok" : "FAIL");
    if (!ok) printf("child output: %.600s\n", out);
    return ok;
}

/* Tail-preserving child runner (never blocks on a full pipe under TITANIA_DEBUG=1). */
static DWORD run_child_tail(const char *mode, char *out, DWORD cap)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (out && !CreatePipe(&rd, &wr, &sa, 0)) return 0xFFFFFFFF;
    if (rd) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF;
    if (out) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr; }
    if (!CreateProcessA(NULL, cmd, NULL, NULL, out != NULL, 0, NULL, NULL, &si, &pi)) {
        if (out) { CloseHandle(rd); CloseHandle(wr); }
        return 0xFFFFFFFF;
    }
    if (out) {
        CloseHandle(wr);
        DWORD got = 0, n;
        char chunk[4096];
        while (ReadFile(rd, chunk, sizeof chunk, &n, NULL) && n) {
            if (got + n < cap) { memcpy(out + got, chunk, n); got += n; }
            else if (n >= cap - 1) { memcpy(out, chunk + n - (cap - 1), cap - 1); got = cap - 1; }
            else { DWORD keep = (cap - 1) - n; memmove(out, out + got - keep, keep); memcpy(out + keep, chunk, n); got = cap - 1; }
        }
        out[got] = 0;
        CloseHandle(rd);
    }
    if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xDEAD);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}

/* M2 regression helper: trigger a caught AV with RSP 64 bytes below a PAGE_GUARD page */
void fault_on_alt_rsp(void *new_rsp);
extern char fault_on_alt_rsp_resume[];
__asm__(".text\n"
    ".globl fault_on_alt_rsp\n.def fault_on_alt_rsp; .scl 2; .type 32; .endef\n"
    "fault_on_alt_rsp:\n"
    "\tmovq %rsp, %rdx\n"
    "\tmovq %rcx, %rsp\n"
    "\tmovl $0x28, %eax\n"
    "\tmovl (%rax), %eax\n"
    ".globl fault_on_alt_rsp_resume\n"
    "fault_on_alt_rsp_resume:\n"
    "\tmovq %rdx, %rsp\n"
    "\tret\n");
static volatile int guard_av_hits;
static LONG WINAPI guard_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        ep->ExceptionRecord->ExceptionInformation[1] == 0x28) {
        guard_av_hits++;
        ep->ContextRecord->Rip = (DWORD64)(ULONG_PTR)fault_on_alt_rsp_resume;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

__attribute__((noinline)) static BYTE peek_byte(volatile BYTE *p) { return *p; }

static LONG CALLBACK exc_repeat_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    return c == 0xE0000C29 || c == 0xE0000C2A ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static int child_diag_mode(const char *mode)
{
    SetErrorMode(SEM_NOGPFAULTERRORBOX);
    const DWORD EXC_MOD = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND);
    const DWORD EXC_PROC = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND);
    DelayLoadInfo dli;
    memset(&dli, 0, sizeof dli);
    dli.cb = sizeof dli;
    ULONG_PTR arg = (ULONG_PTR)&dli;

    if (!strcmp(mode, "dl_proc_name")) {
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "CallMsgFilterW";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_proc_ord")) {
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = FALSE;
        dli.dlp.szProcName = (LPCSTR)(ULONG_PTR)0xDEADBEEF00000000ULL;   /* dirty high 32 bits must be ignored */
        dli.dlp.dwOrdinal = 42;
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_mod_name")) {
        dli.szDll = "missing_mod.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "MissingApi";
        dli.dwLastError = ERROR_MOD_NOT_FOUND;
        RaiseException(EXC_MOD, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_mod_only")) {
        dli.szDll = "missing_only.dll";
        dli.dlp.fImportByName = FALSE;
        dli.dlp.dwOrdinal = 0;
        dli.dwLastError = ERROR_MOD_NOT_FOUND;
        RaiseException(EXC_MOD, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_caught")) {
        /* 1. Caught delay-load failure: must be decoded on dispatch under TITANIA_DEBUG=1 */
        dli.szDll = "caught.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "CaughtProc";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        __try { RaiseException(EXC_PROC, 0, 1, &arg); }
        __except (GetExceptionCode() == EXC_PROC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        /* 2. Page-boundary test: valid string ending at page end, unterminated string hitting PAGE_NOACCESS */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!pages) return 2;
        DWORD old = 0;
        VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &old);
        const char edge_dll[] = "edge.dll";
        char *dll_at_end = (char *)(pages + 0x1000 - sizeof edge_dll);
        memcpy(dll_at_end, edge_dll, sizeof edge_dll);
        /* Separate two-page mapping for the unterminated proc name flush against PAGE_NOACCESS */
        BYTE *pages2 = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!pages2) return 2;
        VirtualProtect(pages2 + 0x1000, 0x1000, PAGE_NOACCESS, &old);
        char *unterm_at_end = (char *)(pages2 + 0x1000 - 4);
        memcpy(unterm_at_end, "ABCD", 4);
        dli.szDll = dll_at_end;
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = unterm_at_end;
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        __try { RaiseException(EXC_PROC, 0, 1, &arg); }
        __except (GetExceptionCode() == EXC_PROC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        /* 3. Forged 0xE06D7363 and forged + valid 0x0EEDFADE (Delphi): must not crash Titania */
        ULONG_PTR bad_cxx[4] = { 0x19930520, 0x1234, 0x1234, 0x1234 };
        __try { RaiseException(0xE06D7363, 0, 4, bad_cxx); }
        __except (GetExceptionCode() == 0xE06D7363 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        ULONG_PTR bad_delphi1[2] = { 0, 0x1234 };
        __try { RaiseException(0x0EEDFADE, 0, 2, bad_delphi1); }
        __except (GetExceptionCode() == 0x0EEDFADE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        struct { void *vmt; const WCHAR *msg; } dobj = { NULL, (const WCHAR *)(ULONG_PTR)0x1234 };
        ULONG_PTR bad_delphi2[2] = { 0, (ULONG_PTR)&dobj };
        __try { RaiseException(0x0EEDFADE, 0, 2, bad_delphi2); }
        __except (GetExceptionCode() == 0x0EEDFADE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        dobj.msg = L"delphi boom";
        __try { RaiseException(0x0EEDFADE, 0, 2, bad_delphi2); }
        __except (GetExceptionCode() == 0x0EEDFADE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        /* 4. Sanitization (C0/C1/non-ASCII/surrogates) and truncated NumberParameters */
        dli.szDll = "a\rb\nc\x1b.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "p\x01\x7f\x80q";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        __try { RaiseException(EXC_PROC, 0, 1, &arg); }
        __except (GetExceptionCode() == EXC_PROC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        static const WCHAR delphi_san[] = { 'h', 'i', 0x0007, 0x0085, 0x009B, 0x00E9, 0xD800, '!', 0 };
        dobj.msg = delphi_san;
        __try { RaiseException(0x0EEDFADE, 0, 2, bad_delphi2); }
        __except (GetExceptionCode() == 0x0EEDFADE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        __try { RaiseException(0xE06D7363, 0, 1, &arg); }
        __except (GetExceptionCode() == 0xE06D7363 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        __try { RaiseException(0x0EEDFADE, 0, 1, &arg); }
        __except (GetExceptionCode() == 0x0EEDFADE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        /* 5. PAGE_GUARD preservation: diagnostic delay-load read & caught AV stack scan must not consume PAGE_GUARD */
        BYTE *gmem = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!gmem) return 2;
        VirtualProtect(gmem + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        dli.szDll = "guard_dl.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = (LPCSTR)(gmem + 0x1000);
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        __try { RaiseException(EXC_PROC, 0, 1, &arg); }
        __except (GetExceptionCode() == EXC_PROC ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        DWORD gcode1 = 0;
        __try { (void)peek_byte(gmem + 0x1000); }
        __except (gcode1 = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {}
        VirtualFree(gmem, 0, MEM_RELEASE);
        if (gcode1 != STATUS_GUARD_PAGE_VIOLATION) return 3;

        BYTE *stk = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!stk) return 4;
        VirtualProtect(stk + 0xF000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        guard_av_hits = 0;
        PVOID vh = AddVectoredExceptionHandler(1, guard_av_veh);
        fault_on_alt_rsp(stk + 0xF000 - 64);
        RemoveVectoredExceptionHandler(vh);
        DWORD gcode2 = 0;
        __try { (void)peek_byte(stk + 0xF000); }
        __except (gcode2 = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {}
        VirtualFree(stk, 0, MEM_RELEASE);
        if (guard_av_hits != 1 || gcode2 != STATUS_GUARD_PAGE_VIOLATION) return 5;

        VirtualFree(pages2, 0, MEM_RELEASE);
        VirtualFree(pages, 0, MEM_RELEASE);
        return 0;
    }
    if (!strcmp(mode, "dl_noparam")) {
        RaiseException(EXC_PROC, 0, 0, NULL);
        return 1;
    }
    if (!strcmp(mode, "dl_nullinfo")) {
        ULONG_PTR p = 0;
        RaiseException(EXC_PROC, 0, 1, &p);
        return 1;
    }
    if (!strcmp(mode, "dl_badinfo")) {
        ULONG_PTR p = 0x1234;
        RaiseException(EXC_PROC, 0, 1, &p);
        return 1;
    }
    if (!strcmp(mode, "dl_baddll")) {
        dli.szDll = (LPCSTR)(ULONG_PTR)0x1234;
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "RealProc";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_badproc")) {
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = (LPCSTR)(ULONG_PTR)0x1234;
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_tinycb")) {
        dli.cb = sizeof(DelayLoadInfo) - 1;
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "ShouldNotRead";
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_bigcb")) {
        dli.cb = 4097;
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "ShouldNotRead";
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "failfast_bad")) {
        RaiseFailFastException((EXCEPTION_RECORD *)(ULONG_PTR)0x1234, NULL, 0);
        return 1;
    }
    if (!strcmp(mode, "failfast_dl")) {
        dli.szDll = "ff.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "FfProc";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = EXC_PROC;
        rec.NumberParameters = 1;
        rec.ExceptionInformation[0] = arg;
        RaiseFailFastException(&rec, NULL, 0);
        return 1;
    }
    if (!strcmp(mode, "cxx_valid") || !strcmp(mode, "cxx_badwhat")) {
        struct fake_cxx {
            DWORD ti[4];
            DWORD cta[2];
            DWORD ct[2];
            struct { void *vt; void *spare; char name[32]; } td;
            struct { void *vt; const char *what; } obj;
        } fx;
        memset(&fx, 0, sizeof fx);
        fx.ti[3] = (DWORD)offsetof(struct fake_cxx, cta);
        fx.cta[0] = 1;
        fx.cta[1] = (DWORD)offsetof(struct fake_cxx, ct);
        fx.ct[1] = (DWORD)offsetof(struct fake_cxx, td);
        if (!strcmp(mode, "cxx_valid")) {
            strcpy(fx.td.name, ".?AVtest_exception@@");
            fx.obj.what = "boom";
        } else {
            strcpy(fx.td.name, ".?AVbad_exception@@");
            fx.obj.what = (const char *)(ULONG_PTR)0x42;   /* unmapped what() pointer: must not crash */
        }
        ULONG_PTR args[4] = { 0x19930520, (ULONG_PTR)&fx.obj, (ULONG_PTR)fx.ti, (ULONG_PTR)&fx };
        RaiseException(0xE06D7363, 0, 4, args);
        return 1;
    }
    if (!strcmp(mode, "exc_repeat")) {   /* a crash handler retrying forever: one exception, same address, 100 times */
        PVOID h = AddVectoredExceptionHandler(1, exc_repeat_veh);
        for (int i = 0; i < 100; i++) RaiseException(0xE0000C29, 0, 0, NULL);
        RaiseException(0xE0000C2A, 0, 0, NULL);   /* a different one: the final count */
        RemoveVectoredExceptionHandler(h);
        return 0;
    }
    if (!strcmp(mode, "av_rip16") || !strcmp(mode, "av_rip_page")) {
        /* 2 pages: first page PAGE_NOACCESS for av_rip_page so code@(RIP-16) crosses page boundary */
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!pg) return 2;
        if (!strcmp(mode, "av_rip_page")) {
            DWORD old = 0;
            VirtualProtect(pg, 0x1000, PAGE_NOACCESS, &old);
            /* 4 preceding bytes (90 90 31 c0 = nop; nop; xor eax, eax) then 8b 00 (mov eax, [rax]) at page+4 */
            BYTE *c = pg + 0x1000;
            c[0] = 0x90; c[1] = 0x90; c[2] = 0x31; c[3] = 0xC0;
            c[4] = 0x8B; c[5] = 0x00; c[6] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), c, 16);
            ((void (*)(void))c)();
        } else {
            BYTE *c = pg + 0x100;
            /* 16 bytes: 14 NOPs + xor eax, eax (31 c0), then mov eax, [rax] (8b 00) + ret (c3) */
            memset(c, 0x90, 14);
            c[14] = 0x31; c[15] = 0xC0;
            c[16] = 0x8B; c[17] = 0x00; c[18] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), c, 32);
            ((void (*)(void))c)();
        }
        return 3;
    }
    return -1;
}

static int diag_tests(void)
{
    static char out[32768];
    const DWORD EXC_MOD = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND);
    const DWORD EXC_PROC = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND);
    int ok = 1;
    struct { const char *mode; DWORD expect_code; const char *want1; const char *want2; } cases[] = {
        { "dl_proc_name", EXC_PROC, "delay-load failure (proc not found): user32.dll!CallMsgFilterW (err=127)", "unhandled exception 0xc06d007f" },
        { "dl_proc_ord",  EXC_PROC, "delay-load failure (proc not found): user32.dll!#42 (err=127)", NULL },
        { "dl_mod_name",  EXC_MOD,  "delay-load failure (module not found): missing_mod.dll!MissingApi (err=126)", NULL },
        { "dl_mod_only",  EXC_MOD,  "delay-load failure (module not found): missing_only.dll (err=126)", NULL },
        { "dl_caught",    0,        NULL, NULL },
        { "dl_noparam",   EXC_PROC, "delay-load failure (proc not found): <no DelayLoadInfo>", NULL },
        { "dl_nullinfo",  EXC_PROC, "delay-load failure (proc not found): <null DelayLoadInfo>", NULL },
        { "dl_badinfo",   EXC_PROC, "delay-load failure (proc not found): <unreadable DelayLoadInfo>", NULL },
        { "dl_baddll",    EXC_PROC, "delay-load failure (proc not found): <unreadable>!RealProc (err=127)", NULL },
        { "dl_badproc",   EXC_PROC, "delay-load failure (proc not found): user32.dll!<unreadable> (err=127)", NULL },
        { "dl_tinycb",    EXC_PROC, "delay-load failure (proc not found): <invalid DelayLoadInfo cb=71>", NULL },
        { "dl_bigcb",     EXC_PROC, "delay-load failure (proc not found): <invalid DelayLoadInfo cb=4097>", NULL },
        { "failfast_bad", 0xC0000409, "RaiseFailFastException(0)", NULL },
        { "failfast_dl",  0xC0000409, "delay-load failure (proc not found): ff.dll!FfProc (err=127)", NULL },
        { "cxx_valid",    0xE06D7363, "C++ exception .?AVtest_exception@@: boom", "unhandled exception 0xe06d7363" },
        { "cxx_badwhat",  0xE06D7363, "C++ exception .?AVbad_exception@@\n", "unhandled exception 0xe06d7363" },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        out[0] = 0;
        DWORD code = run_child_tail(cases[i].mode, out, sizeof out);
        int pass = code == cases[i].expect_code
                   && (!cases[i].want1 || strstr(out, cases[i].want1) != NULL)
                   && (!cases[i].want2 || strstr(out, cases[i].want2) != NULL)
                   && strstr(out, "dispatching exception") == NULL;
        printf("diag %s: code=%#lx: %s\n", cases[i].mode, code, pass ? "ok" : "FAIL");
        if (!pass) { printf("  output: %.800s\n", out); ok = 0; }
    }
    return ok;
}

/* Run under TITANIA_DEBUG=1 from run_tests.sh: verifies dispatch-time decoding as well as unhandled. */
static int diag_debug_tests(void)
{
    static char out[32768];
    const DWORD EXC_PROC = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND);
    int ok = 1;
    out[0] = 0;
    DWORD code = run_child_tail("dl_proc_name", out, sizeof out);
    const char *want = "delay-load failure (proc not found): user32.dll!CallMsgFilterW (err=127)";
    const char *first = strstr(out, want);
    int pass = code == EXC_PROC && strstr(out, "dispatching exception") != NULL
               && strstr(out, "unhandled exception 0xc06d007f") != NULL
               && first && strstr(first + 1, want) != NULL;
    printf("diagdbg dl_proc_name: code=%#lx: %s\n", code, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }

    out[0] = 0;
    code = run_child_tail("dl_caught", out, sizeof out);
    pass = code == 0
           && strstr(out, "delay-load failure (proc not found): caught.dll!CaughtProc (err=127)") != NULL
           && strstr(out, "delay-load failure (proc not found): edge.dll!<unreadable> (err=127)") != NULL
           && strstr(out, "delay-load failure (proc not found): a?b?c?.dll!p???q (err=127)") != NULL
           && strstr(out, "delay-load failure (proc not found): guard_dl.dll!<unreadable> (err=127)") != NULL
           && strstr(out, "Delphi exception: delphi boom") != NULL
           && strstr(out, "Delphi exception: hi???\xC3\xA9?!") != NULL;
    printf("diagdbg dl_caught: code=%#lx: %s\n", code, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }

    /* Topic 369: code@(RIP-16) dump under TITANIA_DEBUG=1 (normal and page-boundary) */
    out[0] = 0;
    code = run_child_tail("av_rip16", out, sizeof out);
    pass = code == STATUS_ACCESS_VIOLATION
           && strstr(out, "(RIP-16): 90 90 90 90 90 90 90 90 90 90 90 90 90 90 31 c0") != NULL
           && strstr(out, ": 8b 00 c3") != NULL;
    printf("diagdbg av_rip16: code=%#lx: %s\n", code, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }

    out[0] = 0;
    code = run_child_tail("av_rip_page", out, sizeof out);
    pass = code == STATUS_ACCESS_VIOLATION
           && strstr(out, "(RIP-4): 90 90 31 c0") != NULL
           && strstr(out, ": 8b 00 c3") != NULL;
    printf("diagdbg av_rip_page: code=%#lx: %s\n", code, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }

    /* identical exceptions repeating back to back: 8 logged, then counts only (no log flood) */
    out[0] = 0;
    code = run_child_tail("exc_repeat", out, sizeof out);
    int lines = 0;
    for (const char *p = out; (p = strstr(p, "dispatching exception 0xe0000c29")); p++) lines++;
    pass = code == 0 && lines == 8 && strstr(out, "0xe0000c29 at ") && strstr(out, "repeated 64 times (identical lines suppressed)")
           && strstr(out, "repeated 99 times in all") && strstr(out, "dispatching exception 0xe0000c2a");
    printf("diagdbg exc_repeat: code=%#lx lines=%d: %s\n", code, lines, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }

    if (ok) printf("SEH DIAG OK\n");
    return ok ? 0 : 1;
}

/* A handler that resumes from inside the unwind it started (RtlRestoreContext from its target unwind call, as the
 * .NET Framework's personality routine does after running a catch): RtlUnwindEx never returns. Bug: the
 * dispatcher's saved contexts of the abandoned dispatch stayed, its stack was full after 64 such exceptions and
 * the next unwind walked into a dead context ("target frame not found", the process ended). */
void rs_frame(void);
__asm__(".text\n"
    ".globl rs_frame\n.def rs_frame; .scl 2; .type 32; .endef\n.seh_proc rs_frame\nrs_frame:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler rs_h, @except, @unwind\n"
    "\tcall rs_raise\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
void rs_raise(void) { RaiseException(0xE0000D01, 0, 0, NULL); }
static CONTEXT rs_resume;
static volatile int rs_count, rs_targets;
EXCEPTION_DISPOSITION rs_h(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx;
    if (rec->ExceptionCode != 0xE0000D01) return ExceptionContinueSearch;
    if (!(rec->ExceptionFlags & EXCEPTION_UNWINDING)) RtlUnwindEx(frame, (void *)dc->ControlPc, rec, NULL, dc->ContextRecord, dc->HistoryTable);
    else if (rec->ExceptionFlags & 0x20 /* EXCEPTION_TARGET_UNWIND */) { rs_targets++; rs_count++; RtlRestoreContext(&rs_resume, NULL); }
    return ExceptionContinueSearch;
}
static int resume_in_unwind(void)
{
    RtlCaptureContext(&rs_resume);
    if (rs_count < 200) {
        volatile char *pad = __builtin_alloca(64 + (rs_count % 7) * 208);   /* a different stack layout each time */
        pad[0] = 0;
        rs_frame();
    }
    int ok = rs_count == 200 && rs_targets == 200;
    printf("resume from inside an unwind: %d times: %s\n", rs_count, ok ? "ok" : "FAIL");
    return ok;
}
/* Call fn(a1, a2, a3, a4) with RSP 0 mod 16 at entry (8 bytes misaligned, as inline API hooks can do: AION 2). */
__asm__(".text\n"
        ".globl call_misaligned\n"
        ".seh_proc call_misaligned\n"
        "call_misaligned:\n"
        "\tsubq $0x30, %rsp\n"
        "\t.seh_stackalloc 0x30\n"
        "\t.seh_endprologue\n"
        "\tmovq %rcx, %rax\n"
        "\tmovq %rdx, %rcx\n"
        "\tmovq %r8, %rdx\n"
        "\tmovq %r9, %r8\n"
        "\tmovq 0x58(%rsp), %r9\n"
        "\tcall *%rax\n"
        "\taddq $0x30, %rsp\n"
        "\tret\n"
        "\t.seh_endproc\n");
extern void *call_misaligned(void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4);

static unsigned char iret_raw[sizeof(CONTEXT) + 32];
static volatile int iret_stage, iret_steps;
static LONG WINAPI iret_tf_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_SINGLE_STEP) {
        iret_steps++;
        ep->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int misaligned_context_calls(void)
{
    int ok = 1;
    /* GetProcAddress wine-name path (denied wglWine* AND public __wine_*) AND slow/normal path with misaligned RSP */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ogl = LoadLibraryA("opengl32.dll");
    void *gpa = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcAddress");
    if (!ogl || call_misaligned(gpa, (ULONG_PTR)ogl, (ULONG_PTR)"wglWineExportDmaBufWINE", 0, 0) != NULL) ok = 0;
    if (call_misaligned(gpa, (ULONG_PTR)nt, (ULONG_PTR)"__wine_get_unix_env", 0, 0) == NULL) ok = 0;
    if (ogl) FreeLibrary(ogl);
    if (call_misaligned(gpa, (ULONG_PTR)nt, (ULONG_PTR)"NtClose", 0, 0) == NULL) ok = 0;
    void *gmha = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetModuleHandleA");
    if (call_misaligned(gmha, (ULONG_PTR)"kernel32.dll", 0, 0, 0) == NULL) ok = 0;
    /* Direct RtlCaptureContext on an 8-byte-aligned CONTEXT buffer */
    unsigned char raw[sizeof(CONTEXT) + 32];
    CONTEXT *uc = (CONTEXT *)((((ULONG_PTR)raw + 15) & ~(ULONG_PTR)15) + 8);
    memset(uc, 0, sizeof *uc);
    RtlCaptureContext(uc);
    if ((uc->ContextFlags & CONTEXT_FULL) != CONTEXT_FULL) ok = 0;
    /* RtlRestoreContext on an 8-byte-aligned CONTEXT: normal (tt_restore_context_asm),
     * RF (0x10000: tt_restore_context_iret), and TF (0x100: tt_restore_context_iret + single-step).
     * Bug: tt_restore_context_iret executed unguarded fxrstor 0x100(%rcx) and faulted with #GP. */
    {
        CONTEXT *volatile uc2 = (CONTEXT *)((((ULONG_PTR)iret_raw + 15) & ~(ULONG_PTR)15) + 8);
        memset((void *)uc2, 0, sizeof *uc2);
        iret_stage = 0; iret_steps = 0;
        void *volatile vh = AddVectoredExceptionHandler(1, iret_tf_veh);
        RtlCaptureContext((CONTEXT *)uc2);
        if (iret_stage == 0) {
            iret_stage = 1;
            RtlRestoreContext((CONTEXT *)uc2, NULL);
        } else if (iret_stage == 1) {
            iret_stage = 2;
            ((CONTEXT *)uc2)->EFlags |= 0x10000u;
            RtlRestoreContext((CONTEXT *)uc2, NULL);
        } else if (iret_stage == 2) {
            iret_stage = 3;
            ((CONTEXT *)uc2)->EFlags = (((CONTEXT *)uc2)->EFlags & ~0x10000u) | 0x100u;
            RtlRestoreContext((CONTEXT *)uc2, NULL);
        }
        RemoveVectoredExceptionHandler(vh);
        if (iret_stage != 3 || iret_steps != 1) ok = 0;
    }
    /* longjmp (tt_longjmp_raw) and RTTI CXX_GUARDED thunk (__RTCastToVoid) with misaligned RSP */
    {
        HMODULE crt = LoadLibraryA("msvcrt.dll");
        void *lj = (void *)GetProcAddress(crt, "longjmp");
        jmp_buf jb;
        int jv = setjmp(jb);
        if (jv == 0) {
            call_misaligned(lj, (ULONG_PTR)jb, 42, 0, 0);
            ok = 0;
        } else if (jv != 42) ok = 0;
        void *ctv = (void *)GetProcAddress(crt, "__RTCastToVoid");
        if (ctv && call_misaligned(ctv, 0, 0, 0, 0) != NULL) ok = 0;
    }
    /* RaiseException with misaligned RSP */
    int caught = 0;
    void *re = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RaiseException");
    __try { call_misaligned(re, 0xE0005678, 0, 0, 0); ok = 0; }
    __except (GetExceptionCode() == 0xE0005678 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { caught = 1; }
    if (!caught) ok = 0;
    /* RtlCaptureStackBackTrace with misaligned RSP */
    void *frames[4] = {};
    void *bt = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RtlCaptureStackBackTrace");
    if ((ULONG_PTR)call_misaligned(bt, 0, 4, (ULONG_PTR)frames, 0) == 0) ok = 0;
    printf("misaligned_context_calls: %s\n", ok ? "ok" : "FAIL");
    return ok;
}

typedef struct { DWORD code, nparams; ULONG_PTR info0, info1; } md5_seh_info;
static LONG md5_seh_filter(EXCEPTION_POINTERS *ep, md5_seh_info *out)
{
    out->code = ep->ExceptionRecord->ExceptionCode;
    out->nparams = ep->ExceptionRecord->NumberParameters;
    out->info0 = out->nparams >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
    out->info1 = out->nparams >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    return out->code == STATUS_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
static volatile int md5_fin_ran;
static __attribute__((noinline)) void md5_inner_finally(void (WINAPI *pInit)(void *), void *p)
{
    __try { pInit(p); }
    __finally { md5_fin_ran++; }
}
static int md5_seh_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void (WINAPI *pInit)(void *) = (void *)GetProcAddress(nt, "MD5Init");
    void (WINAPI *pUpdate)(void *, const unsigned char *, unsigned int) = (void *)GetProcAddress(nt, "MD5Update");
    void (WINAPI *pFinal)(void *) = (void *)GetProcAddress(nt, "MD5Final");
    if (!pInit || !pUpdate || !pFinal) { printf("md5_seh_tests: missing exports\n"); return 0; }
    unsigned char *two = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    unsigned char *ro = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!two || !ro || VirtualAlloc(two, 4096, MEM_COMMIT, PAGE_READWRITE) != two) return 0;
    memset(two, 0x55, 4096);
    pInit(ro);
    DWORD oldp = 0;
    if (!VirtualProtect(ro, 4096, PAGE_READONLY, &oldp)) return 0;

    int ok = 1;
    md5_seh_info info;
    unsigned char sample[4] = { 1, 2, 3, 4 };
    unsigned char ctx[104];

    /* MD5Init((void*)0x4) through an inner __finally frame -> real x64 .pdata unwind */
    md5_fin_ran = 0;
    memset(&info, 0, sizeof info);
    __try { md5_inner_finally(pInit, (void *)(ULONG_PTR)0x4); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 1 || info.info1 != 0x4 || md5_fin_ran != 1) ok = 0;

    /* MD5Init on PAGE_READONLY */
    memset(&info, 0, sizeof info);
    __try { pInit(ro); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 1 || info.info1 != (ULONG_PTR)ro) ok = 0;

    /* MD5Init(NULL) -> write AV at 0 (H1) */
    memset(&info, 0, sizeof info);
    __try { pInit(NULL); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 1 || info.info1 != 0) ok = 0;

    /* MD5Update((void*)0x4, ...), MD5Update(ro, NULL, 0), and MD5Update(&ctx, NULL, 4) */
    memset(&info, 0, sizeof info);
    __try { pUpdate((void *)(ULONG_PTR)0x4, sample, 4); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 0 || info.info1 != 0x4) ok = 0;

    memset(&info, 0, sizeof info);
    __try { pUpdate(ro, NULL, 0); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 1 || info.info1 != (ULONG_PTR)ro) ok = 0;

    pInit(ctx);
    memset(&info, 0, sizeof info);
    __try { pUpdate(ctx, NULL, 4); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 0 || info.info1 != 0) ok = 0;

    /* MD5Update(&ctx, boundary_unmapped, 16) */
    pInit(ctx);
    memset(&info, 0, sizeof info);
    __try { pUpdate(ctx, two + 4090, 16); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 0 || info.info1 != (ULONG_PTR)(two + 4096)) ok = 0;

    /* MD5Final((void*)0x4), MD5Final(NULL), & MD5Final(ro) */
    memset(&info, 0, sizeof info);
    __try { pFinal((void *)(ULONG_PTR)0x4); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 0 || info.info1 != 0x4) ok = 0;

    memset(&info, 0, sizeof info);
    __try { pFinal(NULL); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 0 || info.info1 != 0) ok = 0;

    memset(&info, 0, sizeof info);
    __try { pFinal(ro); ok = 0; }
    __except (md5_seh_filter(GetExceptionInformation(), &info)) { }
    if (info.code != STATUS_ACCESS_VIOLATION || info.nparams != 2 || info.info0 != 1 || info.info1 != (ULONG_PTR)ro) ok = 0;

    VirtualFree(two, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    printf("md5_seh_tests: %s\n", ok ? "ok" : "FAIL");
    return ok;
}
#endif

/* VEH self-removal & peer-removal + concurrent mutation regression test (audit Critical #5) */
static PVOID veh_hA, veh_hB, veh_hC;
static volatile LONG veh_hitsA, veh_hitsB, veh_hitsC, veh_churn_stop;
static LONG WINAPI veh_cb_A(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000BEEF) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh_hitsA);
    RemoveVectoredExceptionHandler(veh_hA); veh_hA = NULL;
    RemoveVectoredExceptionHandler(veh_hB); veh_hB = NULL;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI veh_cb_B(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000BEEF) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh_hitsB);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI veh_cb_C(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000BEEF) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh_hitsC);
    RemoveVectoredExceptionHandler(veh_hC); veh_hC = NULL;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI veh_cb_dummy(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }
static DWORD WINAPI veh_churn_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&veh_churn_stop, 0, 0)) {
        PVOID h = AddVectoredExceptionHandler(0, veh_cb_dummy);
        if (h) RemoveVectoredExceptionHandler(h);
    }
    return 0;
}
static int veh_self_remove_tests(void)
{
    int ok = 1;
    veh_churn_stop = 0;
    HANDLE th = CreateThread(NULL, 0, veh_churn_thread, NULL, 0, NULL);
    for (int i = 0; i < 100; i++) {
        veh_hitsA = veh_hitsB = veh_hitsC = 0;
        veh_hA = AddVectoredExceptionHandler(1, veh_cb_A);
        veh_hB = AddVectoredExceptionHandler(0, veh_cb_B);
        veh_hC = AddVectoredExceptionHandler(0, veh_cb_C);
        if (!veh_hA || !veh_hB || !veh_hC) { ok = 0; break; }
        __try { RaiseException(0xE000BEEF, 0, 0, NULL); ok = 0; }
        __except (GetExceptionCode() == 0xE000BEEF ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
        if (veh_hitsA != 1 || veh_hitsB != 0 || veh_hitsC != 1) {
            printf("veh_self_remove iter %d: A=%ld B=%ld C=%ld\n", i, (long)veh_hitsA, (long)veh_hitsB, (long)veh_hitsC);
            ok = 0; break;
        }
    }
    InterlockedExchange(&veh_churn_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    /* Nit #2: a NULL VEH handler at head (i == 0) must not crash on dispatch */
    PVOID hnull = AddVectoredExceptionHandler(1, NULL);
    __try { RaiseException(0xE000BEEF, 0, 0, NULL); ok = 0; }
    __except (GetExceptionCode() == 0xE000BEEF ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
    if (hnull) RemoveVectoredExceptionHandler(hnull);
    return ok;
}

/* Medium #2: GetModuleHandleExA/W with unreadable pointers must fail cleanly BEFORE taking tt_loader_lock */
static DWORD WINAPI gmhex_probe_thread(void *arg)
{
    HMODULE h = NULL;
    BOOL ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "kernel32.dll", &h);
    *(int *)arg = (ok && h == GetModuleHandleA("kernel32.dll")) ? 1 : 0;
    return 0;
}
static int gmhex_fault_does_not_leak_loader_lock(void)
{
    HMODULE h = (HMODULE)(ULONG_PTR)0x1;
    int ok = 1;
    SetLastError(0);
    if (GetModuleHandleExA(0, (LPCSTR)(ULONG_PTR)0x40, &h) || GetLastError() != ERROR_NOACCESS || h != NULL) ok = 0;
    h = (HMODULE)(ULONG_PTR)0x1;
    SetLastError(0);
    if (GetModuleHandleExW(0, (LPCWSTR)(ULONG_PTR)0x40, &h) || GetLastError() != ERROR_NOACCESS || h != NULL) ok = 0;
    SetLastError(0);
    if (GetModuleHandleExA(0, "kernel32.dll", (HMODULE *)(ULONG_PTR)0x40) || GetLastError() != ERROR_NOACCESS) ok = 0;

    /* Unterminated string flush against PAGE_NOACCESS must also fail cleanly with ERROR_NOACCESS */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (pg) {
        DWORD old = 0;
        VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &old);
        memcpy(pg + 0x1000 - 4, "kern", 4);
        h = (HMODULE)(ULONG_PTR)0x1;
        SetLastError(0);
        if (GetModuleHandleExA(0, (LPCSTR)(pg + 0x1000 - 4), &h) || GetLastError() != ERROR_NOACCESS || h != NULL) ok = 0;
        VirtualFree(pg, 0, MEM_RELEASE);
    } else {
        ok = 0;
    }

    int probe_ok = 0;
    HANDLE th = CreateThread(NULL, 0, gmhex_probe_thread, &probe_ok, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 5000);
    CloseHandle(th);
    if (!ok || w != WAIT_OBJECT_0 || !probe_ok)
        printf("gmhex_fault_does_not_leak_loader_lock FAIL: ok=%d w=%lu probe=%d\n", ok, (unsigned long)w, probe_ok);
    return ok && w == WAIT_OBJECT_0 && probe_ok;
}

#ifdef _WIN64
/* RtlGrowFunctionTable + RtlDeleteGrowableFunctionTable + RtlVirtualUnwind UNW_FLAG_CHAININFO (audit High #20) */
static int growable_and_chain_unwind_tests(void)
{
    int ok = 1;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    DWORD (WINAPI *pAddGrow)(void **, RUNTIME_FUNCTION *, DWORD, DWORD, ULONG_PTR, ULONG_PTR) =
        (void *)GetProcAddress(nt, "RtlAddGrowableFunctionTable");
    void (WINAPI *pGrow)(void *, DWORD) = (void *)GetProcAddress(nt, "RtlGrowFunctionTable");
    void (WINAPI *pDelGrow)(void *) = (void *)GetProcAddress(nt, "RtlDeleteGrowableFunctionTable");
    if (!pAddGrow || !pGrow || !pDelGrow) return 0;

    RUNTIME_FUNCTION grow_tab[2] = { { 0x100, 0x200, 0x300 }, { 0x200, 0x300, 0x320 } };
    ULONG_PTR gbase = 0x0000012340000000ULL;
    void *gh = NULL;
    if (pAddGrow(&gh, grow_tab, 0, 2, gbase, gbase + 0x1000) != 0 || !gh) return 0;
    DWORD64 found_base = 0;
    if (RtlLookupFunctionEntry(gbase + 0x150, &found_base, NULL) != NULL) ok = 0;
    pGrow(gh, 1);
    if (RtlLookupFunctionEntry(gbase + 0x150, &found_base, NULL) != &grow_tab[0] || found_base != gbase) ok = 0;
    pDelGrow(gh);
    /* Deleting an unknown/already-deleted handle must NOT crash or double-free */
    pDelGrow(gh);
    pDelGrow((void *)(ULONG_PTR)0x12345678);
    if (RtlLookupFunctionEntry(gbase + 0x150, &found_base, NULL) != NULL) ok = 0;

    /* UNW_FLAG_CHAININFO: child allocates 0x20, chains to parent with FrameRegister == 0,
     * UWOP_SAVE_NONVOL(Rbx, 0x10), SizeOfProlog = 0x20, UNW_FLAG_EHANDLER, and BeginAddress > child PC */
    BYTE *img = (BYTE *)VirtualAlloc(NULL, 0x8000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img) return 0;
    DWORD parent_off = 0x3000, child_off = 0x3100, handler_off = 0x5500;
    BYTE *pu = img + parent_off;
    pu[0] = (BYTE)(1 | (1 << 3));   /* Version 1 | UNW_FLAG_EHANDLER */
    pu[1] = 0x20;                   /* SizeOfProlog = 0x20 */
    pu[2] = 2;                      /* CountOfCodes = 2 (UWOP_SAVE_NONVOL) */
    pu[3] = 0;                      /* FrameRegister = 0 */
    pu[4] = 0x08; pu[5] = (BYTE)(4 | (3 << 4));   /* UWOP_SAVE_NONVOL, Rbx (3) */
    *(USHORT *)(pu + 6) = 2;        /* offset = 2 * 8 = 0x10 */
    *(DWORD *)(pu + 8) = handler_off;

    BYTE *cu = img + child_off;
    cu[0] = (BYTE)(1 | (4 << 3));   /* Version 1 | UNW_FLAG_CHAININFO */
    cu[1] = 0x04;                   /* SizeOfProlog = 0x04 */
    cu[2] = 1;                      /* CountOfCodes = 1 (UWOP_ALLOC_SMALL) */
    cu[3] = 0;                      /* FrameRegister = 0 */
    cu[4] = 0x04; cu[5] = (BYTE)(2 | (3 << 4));   /* UWOP_ALLOC_SMALL, (3+1)*8 = 0x20 */
    cu[6] = 0; cu[7] = 0;           /* align to 4 bytes */
    RUNTIME_FUNCTION *chained = (RUNTIME_FUNCTION *)(cu + 8);
    chained->BeginAddress = 0x2000; /* intentionally > child PC offset 0x1010 */
    chained->EndAddress = 0x2100;
    chained->UnwindData = parent_off;

    RUNTIME_FUNCTION child_fe = { 0x1000, 0x1100, child_off };
    DWORD64 stk[16];
    memset(stk, 0, sizeof stk);
    stk[2] = 0xCAFEBABE12345678ULL; /* Win11 RtlVirtualUnwind: EstablisherFrame stays at primary frame (initial Rsp = stk+0) across UNW_FLAG_CHAININFO */
    stk[4] = 0x7777777700001234ULL; /* return address at Rsp + 0x20 */
    stk[6] = 0xBADBADBADBADBADBULL;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.Rip = (DWORD64)(ULONG_PTR)(img + 0x1010);
    ctx.Rsp = (DWORD64)(ULONG_PTR)&stk[0];
    ctx.Rbx = 0x1111111111111111ULL;
    void *hdata = NULL;
    DWORD64 eframe = 0;
    PEXCEPTION_ROUTINE h = RtlVirtualUnwind(1 /* UNW_FLAG_EHANDLER */, (DWORD64)(ULONG_PTR)img,
                                            ctx.Rip, &child_fe, &ctx, &hdata, &eframe, NULL);
    if (ctx.Rbx != 0xCAFEBABE12345678ULL || ctx.Rip != 0x7777777700001234ULL ||
        ctx.Rsp != (DWORD64)(ULONG_PTR)&stk[5] || eframe != (DWORD64)(ULONG_PTR)&stk[0] ||
        h != (PEXCEPTION_ROUTINE)(ULONG_PTR)(img + handler_off)) {
        printf("chain_unwind fail: rbx=%#llx rip=%#llx eframe=%#llx want=%#llx h=%p want=%p\n",
               (unsigned long long)ctx.Rbx, (unsigned long long)ctx.Rip,
               (unsigned long long)eframe, (unsigned long long)(ULONG_PTR)&stk[0],
               (void *)h, (void *)(img + handler_off));
        ok = 0;
    }
    VirtualFree(img, 0, MEM_RELEASE);
    return ok;
}

/* Topic 364 (H4, H5, H6): x64 tt_restore_context_asm EFlags + GPRs, Dr0-Dr7 capture on
 * hardware faults / RaiseException / RtlRaiseException, CONTEXT_AMD64 mask on Dr* restore,
 * and tt_context_to_ucontext EFlags sanitization + CONTEXT_CONTROL preserving Rbp. */
volatile DWORD64 h4_saved_rflags;
volatile DWORD64 h4_saved_regs[16];
static jmp_buf h4_jb;
void __attribute__((noinline, used)) h4_leave(void) { longjmp(h4_jb, 1); }
extern void h4_landing(void);
__asm__(
    ".text\n"
    ".globl h4_landing\n"
    "h4_landing:\n"
    "  pushq %rax\n"
    "  pushfq\n"
    "  cld\n"
    "  popq %rax\n"
    "  movq %rax, h4_saved_rflags(%rip)\n"
    "  popq %rax\n"
    "  movq %rax, h4_saved_regs+0(%rip)\n"
    "  movq %rcx, h4_saved_regs+8(%rip)\n"
    "  movq %rdx, h4_saved_regs+16(%rip)\n"
    "  movq %rbx, h4_saved_regs+24(%rip)\n"
    "  movq %rsp, h4_saved_regs+32(%rip)\n"
    "  movq %rbp, h4_saved_regs+40(%rip)\n"
    "  movq %rsi, h4_saved_regs+48(%rip)\n"
    "  movq %rdi, h4_saved_regs+56(%rip)\n"
    "  movq %r8,  h4_saved_regs+64(%rip)\n"
    "  movq %r9,  h4_saved_regs+72(%rip)\n"
    "  movq %r10, h4_saved_regs+80(%rip)\n"
    "  movq %r11, h4_saved_regs+88(%rip)\n"
    "  movq %r12, h4_saved_regs+96(%rip)\n"
    "  movq %r13, h4_saved_regs+104(%rip)\n"
    "  movq %r14, h4_saved_regs+112(%rip)\n"
    "  movq %r15, h4_saved_regs+120(%rip)\n"
    "  andq $-16, %rsp\n"
    "  subq $32, %rsp\n"
    "  call h4_leave\n"
);

static volatile int h5_var0, h5_var1, h5_var2;
static volatile DWORD h5_seen_flags;
static volatile DWORD64 h5_seen_dr0, h5_seen_dr1, h5_seen_dr6, h5_seen_dr7;
static volatile int h5_mode;
static BYTE *h5_ro_page;
static LONG WINAPI h5_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (h5_mode == 1 && code == EXCEPTION_ACCESS_VIOLATION) {
        h5_seen_dr6 = ep->ContextRecord->Dr6;
        h5_seen_flags = ep->ContextRecord->ContextFlags;
        h5_seen_dr0 = ep->ContextRecord->Dr0;
        h5_seen_dr1 = ep->ContextRecord->Dr1;
        h5_seen_dr7 = ep->ContextRecord->Dr7;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (h5_mode == 2 && (code == 0xE0003645u || code == 0xE0003646u)) {
        h5_seen_flags = ep->ContextRecord->ContextFlags;
        h5_seen_dr0 = ep->ContextRecord->Dr0;
        h5_seen_dr1 = ep->ContextRecord->Dr1;
        h5_seen_dr7 = ep->ContextRecord->Dr7;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (h5_mode == 3 && code == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->ExceptionInformation[1] == (ULONG_PTR)h5_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(h5_ro_page, 4096, PAGE_READWRITE, &oldp);
        h5_seen_flags = ep->ContextRecord->ContextFlags;
        h5_seen_dr0 = ep->ContextRecord->Dr0;
        h5_seen_dr1 = ep->ContextRecord->Dr1;
        h5_seen_dr7 = ep->ContextRecord->Dr7;
        /* Update ONLY Dr1; Dr0 must be preserved on EXCEPTION_CONTINUE_EXECUTION */
        ep->ContextRecord->Dr1 = (DWORD64)(ULONG_PTR)&h5_var2;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

struct h6_spin_state {
    volatile LONG ready;
    volatile LONG stop;
    volatile DWORD64 final_rbp;
    volatile DWORD64 final_rflags;
};
static DWORD WINAPI h6_spin_thread(LPVOID arg)
{
    struct h6_spin_state *st = (struct h6_spin_state *)arg;
    DWORD64 out_rbp = 0, out_efl = 0;
    __asm__ volatile(
        "pushq %%rbp\n"
        "movabsq $0x1122334455667788, %%rbp\n"
        "movl $1, %[ready]\n"
        "1:\n"
        "pause\n"
        "cmpl $0, %[stop]\n"
        "je 1b\n"
        "pushfq\n"
        "popq %[efl]\n"
        "movq %%rbp, %[rbp]\n"
        "popq %%rbp\n"
        : [rbp] "=&r"(out_rbp), [efl] "=&r"(out_efl), [ready] "+m"(st->ready)
        : [stop] "m"(st->stop)
        : "cc", "memory"
    );
    st->final_rbp = out_rbp;
    st->final_rflags = out_efl;
    return 0;
}

static int seh_context_parity_364(void)
{
    int ok = 1;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pNtContinue)(CONTEXT *, BOOLEAN) = (void *)GetProcAddress(nt, "NtContinue");
    void (WINAPI *pRtlRaiseException)(EXCEPTION_RECORD *) = (void *)GetProcAddress(nt, "RtlRaiseException");
    if (!pNtContinue || !pRtlRaiseException) { printf("364: missing NtContinue/RtlRaiseException\n"); return 0; }

    /* H4: NtContinue via tt_restore_context_asm (TF=0, RF=0) restores sanitized EFlags and all 16 GPRs */
    {
        static DWORD64 land_stack[128] __attribute__((aligned(16)));
        DWORD64 target_rsp = (DWORD64)(ULONG_PTR)&land_stack[96];
        CONTEXT c;
        memset(&c, 0, sizeof c);
        RtlCaptureContext(&c);
        c.ContextFlags = CONTEXT_FULL;
        c.Rip = (DWORD64)(ULONG_PTR)h4_landing;
        c.Rsp = target_rsp;
        /* CF|PF|AF|ZF|SF|DF|OF = 0xcd5, plus bogus IOPL(0x3000) & NT(0x4000) which must be stripped */
        c.EFlags = 0x00007CD5u;
        c.Rax = 0x1010101010101001ULL; c.Rcx = 0x2020202020202002ULL;
        c.Rdx = 0x3030303030303003ULL; c.Rbx = 0x4040404040404004ULL;
        c.Rbp = 0x5050505050505005ULL; c.Rsi = 0x6060606060606006ULL;
        c.Rdi = 0x7070707070707007ULL; c.R8  = 0x8080808080808008ULL;
        c.R9  = 0x9090909090909009ULL; c.R10 = 0xA0A0A0A0A0A0A00AULL;
        c.R11 = 0xB0B0B0B0B0B0B00BULL; c.R12 = 0xC0C0C0C0C0C0C00CULL;
        c.R13 = 0xD0D0D0D0D0D0D00DULL; c.R14 = 0xE0E0E0E0E0E0E00EULL;
        c.R15 = 0xF0F0F0F0F0F0F00FULL;
        if (!setjmp(h4_jb)) pNtContinue(&c, FALSE);
        DWORD64 want_efl = (0x00007CD5u & 0x250fd5u) | 0x202u;
        if ((h4_saved_rflags & 0x257fd7u) != want_efl) {
            printf("H4 FAIL: rflags=%#llx want=%#llx\n", (unsigned long long)h4_saved_rflags, (unsigned long long)want_efl);
            ok = 0;
        }
        const DWORD64 want_regs[16] = {
            c.Rax, c.Rcx, c.Rdx, c.Rbx, target_rsp, c.Rbp, c.Rsi, c.Rdi,
            c.R8, c.R9, c.R10, c.R11, c.R12, c.R13, c.R14, c.R15
        };
        for (int i = 0; i < 16; i++) {
            if (h4_saved_regs[i] != want_regs[i]) {
                printf("H4 FAIL: reg[%d]=%#llx want=%#llx\n", i, (unsigned long long)h4_saved_regs[i], (unsigned long long)want_regs[i]);
                ok = 0;
            }
        }
    }

    /* H5: a fault's context carries Dr0-Dr7 & CONTEXT_DEBUG_REGISTERS; RaiseException's and RtlRaiseException's do not
     * (Win11 26100 x64: 0x10004f, tools/win_probe/trap raise.*) */
    {
        CONTEXT dr;
        memset(&dr, 0, sizeof dr);
        dr.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        dr.Dr0 = (DWORD64)(ULONG_PTR)&h5_var0;
        dr.Dr1 = (DWORD64)(ULONG_PTR)&h5_var1;
        dr.Dr7 = 0x5; /* L0 | L1 (execute bps on data vars: never fire) */
        if (!SetThreadContext(GetCurrentThread(), &dr)) { printf("H5 FAIL: SetThreadContext DR\n"); ok = 0; }

        void *vh = AddVectoredExceptionHandler(1, h5_veh);
        /* (a) Hardware AV */
        h5_seen_flags = 0; h5_seen_dr0 = h5_seen_dr1 = h5_seen_dr7 = 0; h5_mode = 1;
        __try { poke((volatile int *)0x10, 1); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        if ((h5_seen_flags & CONTEXT_DEBUG_REGISTERS) != CONTEXT_DEBUG_REGISTERS ||
            h5_seen_dr0 != (DWORD64)(ULONG_PTR)&h5_var0 || h5_seen_dr1 != (DWORD64)(ULONG_PTR)&h5_var1 ||
            h5_seen_dr7 != 0x405 || h5_seen_dr6 != 0xFFFF0FF0) {   /* recorded on 26100 for exactly this, p29_sweep282 (seh.c:1706): 405, not the 5 that stood here */
            printf("H5(a) AV FAIL: flags=%#lx dr0=%#llx dr1=%#llx dr7=%#llx\n",
                   h5_seen_flags, (unsigned long long)h5_seen_dr0, (unsigned long long)h5_seen_dr1, (unsigned long long)h5_seen_dr7);
            ok = 0;
        }
        /* (b) RaiseException */
        h5_seen_flags = 0; h5_seen_dr0 = h5_seen_dr1 = h5_seen_dr7 = 0; h5_mode = 2;
        __try { RaiseException(0xE0003645u, 0, 0, NULL); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        if (!h5_seen_flags || (h5_seen_flags & 0x10) /* CONTEXT_DEBUG_REGISTERS */) {
            printf("H5(b) RaiseException FAIL: flags=%#lx dr0=%#llx dr1=%#llx dr7=%#llx\n",
                   h5_seen_flags, (unsigned long long)h5_seen_dr0, (unsigned long long)h5_seen_dr1, (unsigned long long)h5_seen_dr7);
            ok = 0;
        }
        /* (c) RtlRaiseException */
        h5_seen_flags = 0; h5_seen_dr0 = h5_seen_dr1 = h5_seen_dr7 = 0; h5_mode = 2;
        EXCEPTION_RECORD rrec;
        memset(&rrec, 0, sizeof rrec);
        rrec.ExceptionCode = 0xE0003646u;
        __try { pRtlRaiseException(&rrec); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        if (!h5_seen_flags || (h5_seen_flags & 0x10) /* CONTEXT_DEBUG_REGISTERS */) {
            printf("H5(c) RtlRaiseException FAIL: flags=%#lx dr0=%#llx dr1=%#llx dr7=%#llx\n",
                   h5_seen_flags, (unsigned long long)h5_seen_dr0, (unsigned long long)h5_seen_dr1, (unsigned long long)h5_seen_dr7);
            ok = 0;
        }
        /* (d) VEH updates Dr1 on AV and continues: Dr0 preserved and Dr1 updated */
        h5_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        h5_mode = 3;
        *(volatile BYTE *)h5_ro_page = 0x5A;
        CONTEXT got;
        memset(&got, 0, sizeof got);
        got.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(GetCurrentThread(), &got) ||
            got.Dr0 != (DWORD64)(ULONG_PTR)&h5_var0 || got.Dr1 != (DWORD64)(ULONG_PTR)&h5_var2 || got.Dr7 != 0x405 /* recorded, p29_sweep282 (seh.c:1736) */) {
            printf("H5(d) continue FAIL: dr0=%#llx dr1=%#llx dr7=%#llx\n",
                   (unsigned long long)got.Dr0, (unsigned long long)got.Dr1, (unsigned long long)got.Dr7);
            ok = 0;
        }
        VirtualFree(h5_ro_page, 0, MEM_RELEASE);
        h5_mode = 0;
        RemoveVectoredExceptionHandler(vh);

        /* H6(a): NtContinue with CONTEXT_i386 | 0x10 applies the debug registers, returns 0 and does not jump; Dr7 = 0 leaves all of them 0.
         * (Recorded on 26100 for exactly these values, p29_sweep282, seh.c:1758; what stood here before, "nothing applied", was wrong) */
        static DWORD64 dr_stack[128] __attribute__((aligned(16)));
        CONTEXT bad;
        memset(&bad, 0, sizeof bad);
        RtlCaptureContext(&bad);
        bad.ContextFlags = 0x00010010u; /* CONTEXT_i386 | 0x10, missing CONTEXT_AMD64 */
        bad.Rip = (DWORD64)(ULONG_PTR)h4_landing;
        bad.Rsp = (DWORD64)(ULONG_PTR)&dr_stack[96];
        bad.Dr0 = 0xDEADULL; bad.Dr1 = 0xBEEFULL; bad.Dr7 = 0;
        volatile NTSTATUS cont = -1;
        if (!setjmp(h4_jb)) cont = pNtContinue(&bad, FALSE);
        memset(&got, 0xCC, sizeof got);
        got.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (cont != 0 || !GetThreadContext(GetCurrentThread(), &got) || got.Dr0 || got.Dr1 || got.Dr2 || got.Dr3 || got.Dr6 || got.Dr7) {
            printf("H6(a) DR mask FAIL: status=%#lx (-1: it jumped) dr0=%#llx dr1=%#llx dr7=%#llx\n", (unsigned long)cont,
                   (unsigned long long)got.Dr0, (unsigned long long)got.Dr1, (unsigned long long)got.Dr7);
            ok = 0;
        }

        /* Clear debug registers */
        memset(&dr, 0, sizeof dr);
        dr.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        SetThreadContext(GetCurrentThread(), &dr);
    }

    /* H6(b): SetThreadContext(CONTEXT_CONTROL) on suspended x64 thread must NOT clobber Rbp and must sanitize EFlags */
    {
        struct h6_spin_state st = { 0, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, h6_spin_thread, &st, 0, NULL);
        if (!th) { printf("H6(b) FAIL: CreateThread\n"); ok = 0; }
        else {
            while (!st.ready) Sleep(1);
            Sleep(5);
            if (SuspendThread(th) == (DWORD)-1) { printf("H6(b) FAIL: SuspendThread\n"); ok = 0; }
            else {
                CONTEXT sc;
                memset(&sc, 0, sizeof sc);
                sc.ContextFlags = CONTEXT_FULL;
                if (!GetThreadContext(th, &sc)) { printf("H6(b) FAIL: GetThreadContext\n"); ok = 0; }
                else {
                    CONTEXT mod = sc;
                    mod.ContextFlags = CONTEXT_CONTROL;
                    mod.Rbp = 0xDEADBEEFCAFEBABEULL;
                    mod.EFlags |= 0x7000u; /* bogus IOPL=3, NT=1 */
                    if (!SetThreadContext(th, &mod)) { printf("H6(b) FAIL: SetThreadContext\n"); ok = 0; }
                }
                ResumeThread(th);
            }
            InterlockedExchange(&st.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            if (st.final_rbp != 0x1122334455667788ULL) {
                printf("H6(b) FAIL: CONTEXT_CONTROL clobbered Rbp=%#llx\n", (unsigned long long)st.final_rbp);
                ok = 0;
            }
            if ((st.final_rflags & 0x7000u) != 0 || (st.final_rflags & 0x202u) != 0x202u) {
                printf("H6(b) FAIL: unsanitized rflags=%#llx\n", (unsigned long long)st.final_rflags);
                ok = 0;
            }
        }
    }
    printf("seh_context_parity_364: %s\n", ok ? "ok" : "FAIL");
    return ok;
}

/* Topic 369: ntdll!RtlSetUnhandledExceptionFilter, ntdll!RtlLookupFunctionTable,
 * unsorted RtlAddFunctionTable (min/max scan), overlapping dynamic tables, and code@(RIP-16) dump. */
static volatile int t369_uef_hits;
static volatile ULONG_PTR t369_uef_addr, t369_uef_expect;
static LONG WINAPI t369_uef(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress == t369_uef_expect) {
        t369_uef_hits++;
        t369_uef_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
        ep->ContextRecord->Rip += 2;   /* skip 8b 00 (mov eax, [rax]) */
        ep->ContextRecord->Rax = 0x12345678u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static volatile int t369_jit_handler_hits;
static EXCEPTION_DISPOSITION WINAPI t369_jit_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)frame; (void)disp;
    if (rec->ExceptionCode == STATUS_ACCESS_VIOLATION && !(rec->ExceptionFlags & 6)) {
        t369_jit_handler_hits++;
        ctx->Rip += 2;   /* skip 8b 00 */
        ctx->Rax = 0xCAFEBABEu;
        return ExceptionContinueExecution;
    }
    return ExceptionContinueSearch;
}
static volatile int t369_cb_a_calls, t369_cb_b_calls;
static RUNTIME_FUNCTION t369_cb_b_rf[1];
static RUNTIME_FUNCTION *WINAPI t369_cb_null(DWORD64 pc, void *ctx)
{
    (void)pc; (void)ctx;
    t369_cb_a_calls++;
    return NULL;
}
static RUNTIME_FUNCTION *WINAPI t369_cb_hit(DWORD64 pc, void *ctx)
{
    (void)pc; (void)ctx;
    t369_cb_b_calls++;
    return &t369_cb_b_rf[0];
}

static int topic369_seh_tests(void)
{
    int ok = 1;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    /* 1. ntdll!RtlSetUnhandledExceptionFilter (not on kernel32) */
    void (WINAPI *pRtlSetUef)(LPTOP_LEVEL_EXCEPTION_FILTER) = (void *)GetProcAddress(nt, "RtlSetUnhandledExceptionFilter");
    if (!pRtlSetUef || GetProcAddress(k32, "RtlSetUnhandledExceptionFilter") != NULL) {
        printf("369 RtlSetUnhandledExceptionFilter export FAIL\n");
        ok = 0;
    } else {
        BYTE *code = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!code) ok = 0;
        else {
            /* xor eax, eax; mov eax, [rax]; ret */
            code[0] = 0x31; code[1] = 0xC0;
            code[2] = 0x8B; code[3] = 0x00;
            code[4] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), code, 16);
            LPTOP_LEVEL_EXCEPTION_FILTER orig = SetUnhandledExceptionFilter(NULL);
            pRtlSetUef(t369_uef);
            t369_uef_hits = 0; t369_uef_addr = 0; t369_uef_expect = (ULONG_PTR)(code + 2);
            DWORD res = ((DWORD (*)(void))code)();
            LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(orig);
            if (t369_uef_hits != 1 || t369_uef_addr != (ULONG_PTR)(code + 2) || res != 0x12345678u || prev != t369_uef) {
                printf("369 RtlSetUnhandledExceptionFilter behavior FAIL: hits=%d res=%#lx prev=%p\n",
                       t369_uef_hits, res, prev);
                ok = 0;
            }
            VirtualFree(code, 0, MEM_RELEASE);
        }
    }

    /* 2. ntdll!RtlLookupFunctionTable (not on kernel32) */
    RUNTIME_FUNCTION *(WINAPI *pRtlLookupTab)(DWORD64, DWORD64 *, ULONG *) =
        (void *)GetProcAddress(nt, "RtlLookupFunctionTable");
    if (!pRtlLookupTab || GetProcAddress(k32, "RtlLookupFunctionTable") != NULL) {
        printf("369 RtlLookupFunctionTable export FAIL\n");
        ok = 0;
    } else {
        DWORD64 img = 0; ULONG len = 0;
        RUNTIME_FUNCTION *tab = pRtlLookupTab((DWORD64)(ULONG_PTR)&topic369_seh_tests, &img, &len);
        if (!tab || img != (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL) || len == 0 || (len % sizeof(RUNTIME_FUNCTION)) != 0) {
            printf("369 RtlLookupFunctionTable module FAIL: tab=%p img=%#llx len=%lu\n", tab, (unsigned long long)img, len);
            ok = 0;
        } else {
            DWORD rva = (DWORD)((DWORD64)(ULONG_PTR)&topic369_seh_tests - img);
            int found = 0;
            for (ULONG i = 0; i < len / sizeof(RUNTIME_FUNCTION); i++) {
                if (rva >= tab[i].BeginAddress && rva < tab[i].EndAddress) { found = 1; break; }
            }
            if (!found) { printf("369 RtlLookupFunctionTable entry search FAIL\n"); ok = 0; }
        }
        img = 0xDEADBEEF; len = 999;
        if (pRtlLookupTab(0x1234, &img, &len) != NULL || img != 0 || len != 0) {
            printf("369 RtlLookupFunctionTable unmapped FAIL: img=%#llx len=%lu\n", (unsigned long long)img, len);
            ok = 0;
        }
    }

    /* 3. Unsorted RtlAddFunctionTable (min/max scan + trailing zero entry) + real SEH dispatch */
    {
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!mem) ok = 0;
        else {
            DWORD64 base = (DWORD64)(ULONG_PTR)mem;
            /* Unwind info at offset 0x1000 with EHANDLER pointing to a jmp-to-t369_jit_handler thunk at offset 0x1040 */
            BYTE *ui = mem + 0x1000;
            ui[0] = 1 | (1 << 3); /* Version=1, Flags=UNW_FLAG_EHANDLER */
            ui[1] = 0;            /* SizeOfProlog */
            ui[2] = 0;            /* CountOfCodes */
            ui[3] = 0;            /* FrameRegister/Offset */
            DWORD handler_rva = 0x1040;
            memcpy(ui + 4, &handler_rva, 4);
            /* Handler thunk at 0x1040: mov rax, &t369_jit_handler; jmp rax */
            BYTE *ht = mem + 0x1040;
            void *hfn = (void *)t369_jit_handler;
            ht[0] = 0x48; ht[1] = 0xB8; memcpy(ht + 2, &hfn, 8); ht[10] = 0xFF; ht[11] = 0xE0;
            /* Faulting JIT function at 0x100: xor eax, eax; mov eax, [rax]; ret */
            BYTE *fn1 = mem + 0x100;
            fn1[0] = 0x31; fn1[1] = 0xC0; fn1[2] = 0x8B; fn1[3] = 0x00; fn1[4] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), mem, 0x2000);

            /* Deliberately unsorted + trailing zero entry: [0x300, 0x380), [0x100, 0x180), {0, 0, 0} */
            static RUNTIME_FUNCTION rf_unsorted[3];
            rf_unsorted[0].BeginAddress = 0x300; rf_unsorted[0].EndAddress = 0x380; rf_unsorted[0].UnwindData = 0x1000;
            rf_unsorted[1].BeginAddress = 0x100; rf_unsorted[1].EndAddress = 0x180; rf_unsorted[1].UnwindData = 0x1000;
            rf_unsorted[2].BeginAddress = 0;     rf_unsorted[2].EndAddress = 0;     rf_unsorted[2].UnwindData = 0;

            if (!RtlAddFunctionTable(rf_unsorted, 3, base)) ok = 0;
            DWORD64 b = 0;
            if (RtlLookupFunctionEntry(base + 0x102, &b, NULL) != &rf_unsorted[1] || b != base) {
                printf("369 unsorted lookup[1] FAIL\n"); ok = 0;
            }
            if (RtlLookupFunctionEntry(base + 0x320, &b, NULL) != &rf_unsorted[0] || b != base) {
                printf("369 unsorted lookup[0] FAIL\n"); ok = 0;
            }
            if (RtlLookupFunctionEntry(base + 0x200, &b, NULL) != NULL) {
                printf("369 unsorted gap FAIL\n"); ok = 0;
            }
            if (pRtlLookupTab) {
                DWORD64 tb = 0; ULONG tl = 0;
                if (pRtlLookupTab(base + 0x102, &tb, &tl) != rf_unsorted || tb != base || tl != sizeof rf_unsorted) {
                    printf("369 RtlLookupFunctionTable dynamic FAIL\n"); ok = 0;
                }
            }
            /* Real SEH dispatch through unsorted dynamic function table */
            t369_jit_handler_hits = 0;
            DWORD jres = ((DWORD (*)(void))fn1)();
            if (t369_jit_handler_hits != 1 || jres != 0xCAFEBABEu) {
                printf("369 unsorted SEH dispatch FAIL: hits=%d res=%#lx\n", t369_jit_handler_hits, jres);
                ok = 0;
            }
            if (!RtlDeleteFunctionTable(rf_unsorted)) ok = 0;

            /* 4. Overlapping dynamic tables: inner added first, outer with gap added second (LIFO scans outer first!) */
            static RUNTIME_FUNCTION rf_inner[1], rf_outer[2];
            rf_inner[0].BeginAddress = 0x200; rf_inner[0].EndAddress = 0x280; rf_inner[0].UnwindData = 0x1000;
            rf_outer[0].BeginAddress = 0x100; rf_outer[0].EndAddress = 0x180; rf_outer[0].UnwindData = 0x1000;
            rf_outer[1].BeginAddress = 0x400; rf_outer[1].EndAddress = 0x480; rf_outer[1].UnwindData = 0x1000;
            if (!RtlAddFunctionTable(rf_inner, 1, base) || !RtlAddFunctionTable(rf_outer, 2, base)) ok = 0;
            b = 0;
            if (RtlLookupFunctionEntry(base + 0x220, &b, NULL) != &rf_inner[0] || b != base) {
                printf("369 overlapping static table FAIL\n"); ok = 0;
            }
            if (RtlLookupFunctionEntry(base + 0x120, &b, NULL) != &rf_outer[0] || b != base) {
                printf("369 overlapping outer[0] FAIL\n"); ok = 0;
            }
            if (RtlLookupFunctionEntry(base + 0x420, &b, NULL) != &rf_outer[1] || b != base) {
                printf("369 overlapping outer[1] FAIL\n"); ok = 0;
            }
            if (pRtlLookupTab) {
                DWORD64 tb = 0; ULONG tl = 0;
                if (pRtlLookupTab(base + 0x220, &tb, &tl) != rf_inner || tb != base || tl != sizeof rf_inner) {
                    printf("369 overlapping RtlLookupFunctionTable FAIL\n"); ok = 0;
                }
            }
            if (!RtlDeleteFunctionTable(rf_outer) || !RtlDeleteFunctionTable(rf_inner)) ok = 0;

            /* Overlapping callback tables: first callback returns NULL, second returns entry */
            t369_cb_b_rf[0].BeginAddress = 0x500; t369_cb_b_rf[0].EndAddress = 0x580; t369_cb_b_rf[0].UnwindData = 0x1000;
            t369_cb_a_calls = t369_cb_b_calls = 0;
            if (!RtlInstallFunctionTableCallback((base + 0x2000) | 3, base, 0x1000, t369_cb_hit, NULL, NULL) ||
                !RtlInstallFunctionTableCallback((base + 0x2100) | 3, base, 0x1000, t369_cb_null, NULL, NULL)) ok = 0;
            b = 0;
            if (RtlLookupFunctionEntry(base + 0x520, &b, NULL) != &t369_cb_b_rf[0] || b != base ||
                t369_cb_a_calls != 1 || t369_cb_b_calls != 1) {
                printf("369 overlapping callbacks FAIL: a=%d b=%d\n", t369_cb_a_calls, t369_cb_b_calls);
                ok = 0;
            }
            if (!RtlDeleteFunctionTable((RUNTIME_FUNCTION *)((base + 0x2100) | 3)) ||
                !RtlDeleteFunctionTable((RUNTIME_FUNCTION *)((base + 0x2000) | 3))) ok = 0;
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    printf("topic369_seh_tests: %s\n", ok ? "ok" : "FAIL");
    return ok;
}

typedef ULONG (WINAPI *pRtlWalkFrameChain_t)(void **, ULONG, ULONG);
typedef void  (WINAPI *pRtlGetCallersAddress_t)(void **, void **);

static __attribute__((noinline)) int t388_leaf_check(pRtlWalkFrameChain_t pWalk, pRtlGetCallersAddress_t pCallers)
{
    int ok = 1;
    void *bt[16] = { 0 }, *wc0[16] = { 0 }, *wc1[16] = { 0 }, *wskip[16] = { 0 };
    USHORT nbt = RtlCaptureStackBackTrace(0, 16, bt, NULL);
    ULONG n0 = pWalk(wc0, 16, 0);
    ULONG n1 = pWalk(wc1, 16, 1 /* RTL_WALK_USER_MODE_STACK */);
    if (nbt < 3 || n0 != nbt || n1 != nbt) { printf("t388 walk count mismatch: bt=%u n0=%lu n1=%lu\n", nbt, n0, n1); ok = 0; }
    for (ULONG i = 1; i < n0 && i < nbt; i++) {
        if (wc0[i] != bt[i] || wc1[i] != bt[i]) { printf("t388 frame %lu mismatch\n", i); ok = 0; }
    }
    ULONG ns = pWalk(wskip, 16, 1u << 8);
    if (ns + 1 != n0 || (ns > 0 && wskip[0] != bt[1])) { printf("t388 skip1 mismatch: ns=%lu n0=%lu\n", ns, n0); ok = 0; }
    ULONG ns2 = pWalk(wskip, 16, (2u << 8) | 1u);
    if (ns2 + 2 != n0 || (ns2 > 0 && wskip[0] != bt[2])) { printf("t388 skip2 mismatch: ns2=%lu n0=%lu\n", ns2, n0); ok = 0; }

    /* Edge cases: NULL/0/skip>=count/unmapped output buffer (zero faults) */
    if (pWalk(NULL, 16, 0) != 0) ok = 0;
    if (pWalk(wc0, 0, 0) != 0) ok = 0;
    if (pWalk(wc0, 2, 2u << 8) != 0) ok = 0;
    if (pWalk((void **)(ULONG_PTR)0x1000, 4, 0) != 0) ok = 0;

    /* RtlGetCallersAddress matches bt[1] and bt[2], and is NULL-safe */
    void *c1 = (void *)0xdead, *c2 = (void *)0xbeef;
    pCallers(&c1, &c2);
    if (c1 != bt[1] || c2 != bt[2]) { printf("t388 callers mismatch: c1=%p/%p c2=%p/%p\n", c1, bt[1], c2, bt[2]); ok = 0; }
    pCallers(NULL, NULL);
    void *only1 = NULL, *only2 = NULL;
    pCallers(&only1, NULL);
    pCallers(NULL, &only2);
    if (only1 != bt[1] || only2 != bt[2]) { printf("t388 callers null-param mismatch\n"); ok = 0; }
    return ok;
}
static __attribute__((noinline)) int t388_mid_call(pRtlWalkFrameChain_t pWalk, pRtlGetCallersAddress_t pCallers)
{
    volatile int guard = 1;
    int r = t388_leaf_check(pWalk, pCallers);
    return r + (guard - 1);
}
static int topic388_stackwalk_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlWalkFrameChain_t pWalk = (pRtlWalkFrameChain_t)GetProcAddress(nt, "RtlWalkFrameChain");
    pRtlGetCallersAddress_t pCallers = (pRtlGetCallersAddress_t)GetProcAddress(nt, "RtlGetCallersAddress");
    if (!pWalk || !pCallers) { printf("topic388_stackwalk_tests: missing exports\n"); return 0; }
    int ok = t388_mid_call(pWalk, pCallers);
    printf("topic388_stackwalk_tests: %s\n", ok ? "ok" : "FAIL");
    return ok;
}

/* Topic 497 (AION 2 bb64.dll): executable JIT leaf stub with NO .pdata that pushes non-code
 * register(s) onto the stack before triggering EXCEPTION_SINGLE_STEP (0x80000004).
 * Real Windows x64 unwinds !fe frames unconditionally as Rip = [Rsp]; Rsp += 8, walking past
 * pushed data/stack pointers up to the caller's .pdata & __C_specific_handler. */
static volatile DWORD t497_code;
static volatile void *t497_addr;
static volatile int t497_finally;
static int t497_filter(EXCEPTION_POINTERS *ep)
{
    t497_code = ep->ExceptionRecord->ExceptionCode;
    t497_addr = ep->ExceptionRecord->ExceptionAddress;
    return EXCEPTION_EXECUTE_HANDLER;
}
__attribute__((noinline)) static void t497_invoke_stub(void (*stub)(void), ULONG_PTR rbx_seed, ULONG_PTR *rbx_out)
{
    register ULONG_PTR rbx_val __asm__("rbx") = rbx_seed;
    __asm__ volatile("call *%1" : "+r"(rbx_val) : "r"(stub)
                     : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory", "cc");
    *rbx_out = rbx_val;
}
__attribute__((noinline)) static void t497_call_with_finally(void (*stub)(void), ULONG_PTR rbx_seed, ULONG_PTR *rbx_out)
{
    __try {
        t497_invoke_stub(stub, rbx_seed, rbx_out);
    } __finally {
        t497_finally++;
    }
}
__attribute__((noinline)) static int t497_run_one(void (*stub)(void), void *expect_addr, ULONG_PTR seed)
{
    ULONG_PTR rbx_after = 0;
    volatile DWORD64 sp_before = 0, sp_after = 0;
    t497_code = 0; t497_addr = NULL; t497_finally = 0;
    __asm__ volatile("movq %%rsp, %0" : "=m"(sp_before));
    __try {
        t497_call_with_finally(stub, seed, &rbx_after);
    } __except (t497_filter(GetExceptionInformation())) {
        __asm__ volatile("movq %%rsp, %0" : "=m"(sp_after));
    }
    return t497_code == STATUS_SINGLE_STEP && t497_addr == expect_addr &&
           t497_finally == 1 && sp_before == sp_after;
}
static int topic497_jit_leaf_push_single_step(void)
{
    int ok = 1;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) { printf("topic497_jit_leaf_push_single_step: VirtualAlloc FAIL\n"); return 0; }
    /* Stub 1: push rbx; pushfq; or qword ptr [rsp], 0x100; popfq; nop; pop rbx; ret */
    static const BYTE stub1[] = {
        0x53,                                           /* push rbx */
        0x9C,                                           /* pushfq */
        0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, /* or qword ptr [rsp], 0x100 */
        0x9D,                                           /* popfq */
        0x90,                                           /* nop -> TF traps right after nop */
        0x5B,                                           /* pop rbx (ExceptionAddress = p + 0x0C) */
        0xC3                                            /* ret */
    };
    memcpy(p, stub1, sizeof stub1);
    FlushInstructionCache(GetCurrentProcess(), p, sizeof stub1);
    /* Case 1a: rbx holds non-code immediate value (unreadable address) */
    if (!t497_run_one((void (*)(void))p, p + 0x0C, 0x1122334455667788ULL)) {
        printf("t497 stub1 imm FAIL: code=%#lx addr=%p (want %p) fin=%d\n",
               t497_code, (void *)t497_addr, p + 0x0C, t497_finally);
        ok = 0;
    }
    /* Case 1b: rbx holds readable non-code stack pointer (must NOT be misclassified as host code!) */
    int stack_var = 0x12345678;
    if (!t497_run_one((void (*)(void))p, p + 0x0C, (ULONG_PTR)&stack_var)) {
        printf("t497 stub1 stackptr FAIL: code=%#lx addr=%p (want %p) fin=%d\n",
               t497_code, (void *)t497_addr, p + 0x0C, t497_finally);
        ok = 0;
    }
    /* Case 1c: caller holds preserved rbx across the __try/__except around stub1 */
    {
        register ULONG_PTR keep_rbx __asm__("rbx") = 0x55AA123499887766ULL;
        __asm__ volatile("" : "+r"(keep_rbx));
        t497_code = 0; t497_addr = NULL;
        __try {
            ((void (*)(void))p)();
        } __except (t497_filter(GetExceptionInformation())) { }
        __asm__ volatile("" : "+r"(keep_rbx));
        if (t497_code != STATUS_SINGLE_STEP || t497_addr != p + 0x0C || keep_rbx != 0x55AA123499887766ULL) {
            printf("t497 stub1 rbx-preserve FAIL: code=%#lx rbx=%#llx\n", t497_code, (unsigned long long)keep_rbx);
            ok = 0;
        }
    }
    /* Stub 2: multi-push JIT leaf (push rbx; push rbp; push rsi; pushfq; or [rsp], 0x100; popfq; nop; pop rsi; pop rbp; pop rbx; ret) */
    static const BYTE stub2[] = {
        0x53, 0x55, 0x56,                               /* push rbx; push rbp; push rsi */
        0x9C,                                           /* pushfq */
        0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, /* or qword ptr [rsp], 0x100 */
        0x9D,                                           /* popfq */
        0x90,                                           /* nop */
        0x5E, 0x5D, 0x5B,                               /* pop rsi; pop rbp; pop rbx (ExceptionAddress = p + 0x4E) */
        0xC3                                            /* ret */
    };
    memcpy(p + 0x40, stub2, sizeof stub2);
    FlushInstructionCache(GetCurrentProcess(), p + 0x40, sizeof stub2);
    if (!t497_run_one((void (*)(void))(p + 0x40), p + 0x4E, 0xFEEDFACECAFEBABEULL)) {
        printf("t497 stub2 multi-push FAIL: code=%#lx addr=%p (want %p) fin=%d\n",
               t497_code, (void *)t497_addr, p + 0x4E, t497_finally);
        ok = 0;
    }
    VirtualFree(p, 0, MEM_RELEASE);
    printf("topic497_jit_leaf_push_single_step: %s\n", ok ? "ok" : "FAIL");
    return ok;
}
#endif

/* longjmp out of a __try (audit vm-seh 1, 2): the builtin CRT's longjmp unwinds to the setjmp frame, as Windows' does,
 * so the __finally blocks of the frames it leaves run once (bug: never; a critical section left in one stayed owned);
 * a longjmp back into the same __try leaves its __finally for the __try's end (bug: __C_specific_handler ran it at the
 * jump, then again at the end). A jmp_buf without a Frame jumps without an unwind. */
static jmp_buf lj_jb;
static volatile int lj_fin, lj_fin_outer;
static CRITICAL_SECTION lj_cs;
__attribute__((noinline)) static void lj_jump(int v) { longjmp(lj_jb, v); }
__attribute__((noinline)) static void lj_inner(void)
{
    __try { EnterCriticalSection(&lj_cs); lj_jump(7); }
    __finally { lj_fin++; LeaveCriticalSection(&lj_cs); }
}
__attribute__((noinline)) static void lj_nested(void)
{
    __try { lj_inner(); }
    __finally { lj_fin_outer++; }
}
static DWORD WINAPI lj_try_cs(void *p) { (void)p; if (!TryEnterCriticalSection(&lj_cs)) return 0; LeaveCriticalSection(&lj_cs); return 1; }
static int longjmp_finally(void)
{
    int ok = 1;
    InitializeCriticalSection(&lj_cs);
    /* out of two frames' __try blocks to the caller: each __finally once, the lock free for another thread */
    lj_fin = lj_fin_outer = 0;
    volatile int got = setjmp(lj_jb);
    if (!got) { lj_nested(); ok = 0; }
    DWORD free_cs = 0;
    HANDLE th = CreateThread(NULL, 0, lj_try_cs, NULL, 0, NULL);
    if (th) { WaitForSingleObject(th, 5000); GetExitCodeThread(th, &free_cs); CloseHandle(th); }
    if (got != 7 || lj_fin != 1 || lj_fin_outer != 1 || !free_cs || lj_cs.RecursionCount) {
        printf("longjmp out of __try: got=%d finally=%d/%d cs free=%lu\n", got, lj_fin, lj_fin_outer, free_cs); ok = 0;
    }
    /* back into the same __try: no __finally at the jump, one when the __try ends */
    lj_fin = 0;
    volatile int jumps = 0, early = -1;
    __try {
        if (!setjmp(lj_jb)) { jumps++; lj_jump(0); }   /* longjmp(.., 0): setjmp returns 1 */
        early = lj_fin;
    }
    __finally { lj_fin++; }
    if (jumps != 1 || early != 0 || lj_fin != 1) { printf("longjmp into the same __try: jumps=%d early=%d finally=%d\n", jumps, early, lj_fin); ok = 0; }
    /* a nested __try around the jump inside the outer one: the inner __finally runs once, the outer one at its end */
    lj_fin = lj_fin_outer = 0;
    __try {
        if (!setjmp(lj_jb)) { __try { lj_jump(3); } __finally { lj_fin++; } }
        early = lj_fin_outer;
    }
    __finally { lj_fin_outer++; }
    if (lj_fin != 1 || early != 0 || lj_fin_outer != 1) { printf("longjmp out of a nested __try: inner=%d early=%d outer=%d\n", lj_fin, early, lj_fin_outer); ok = 0; }
    /* no Frame: the direct jump, no __finally (Windows: the same) */
    lj_fin = lj_fin_outer = 0;
    if (!setjmp(lj_jb)) { ((_JUMP_BUFFER *)lj_jb)->Frame = 0; lj_nested(); ok = 0; }
    if (lj_fin || lj_fin_outer) { printf("longjmp without a Frame ran __finally: %d/%d\n", lj_fin, lj_fin_outer); ok = 0; }
    LeaveCriticalSection(&lj_cs);   /* (taken by lj_inner, which no unwind left) */
    DeleteCriticalSection(&lj_cs);
    printf("longjmp_finally: %s\n", ok ? "ok" : "FAIL");
    return ok;
}

int main(int argc, char **argv) {
#ifdef _WIN64
    if (argc > 1 && !strcmp(argv[1], "colbad")) return child_colbad();
    if (argc > 1 && !strcmp(argv[1], "raiseunhandled")) { SetErrorMode(SEM_NOGPFAULTERRORBOX); RaiseException(0xE0000C21, 0, 0, NULL); return 1; }
    if (argc > 1 && !strcmp(argv[1], "diagdbg")) return diag_debug_tests();
    if (argc > 1) { int r = child_diag_mode(argv[1]); if (r >= 0) return r; }
#endif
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
    {   /* review 584 C2: EnterCriticalSection on a contended section whose LockSemaphore is not Titania's raises
         * STATUS_INVALID_HANDLE; the unwind to this frame crosses the cold path's and RaiseException's host frames */
        CRITICAL_SECTION cs; int cs_code = 0;
        InitializeCriticalSection(&cs);
        cs.LockSemaphore = (HANDLE)(ULONG_PTR)0xdeadbeef; cs.LockCount = 0;
        __try { EnterCriticalSection(&cs); ok = 0; }
        __except (filter(GetExceptionCode(), &cs_code)) { }
        if (cs_code != (int)0xC0000008 || !cs.LockCount) { printf("bad LockSemaphore: code=%#x LockCount=%ld\n", cs_code, (long)cs.LockCount); ok = 0; }
        /* the same class: HeapAlloc with HEAP_GENERATE_EXCEPTIONS raises STATUS_NO_MEMORY from its slow path */
        HANDLE small = HeapCreate(0, 0x1000, 0x10000); int heap_code = 0;
        __try { if (HeapAlloc(small, HEAP_GENERATE_EXCEPTIONS, 0x1000000)) ok = 0; else ok = 0; }
        __except (filter(GetExceptionCode(), &heap_code)) { }
        if (heap_code != (int)0xC0000017) { printf("HEAP_GENERATE_EXCEPTIONS: code=%#x\n", heap_code); ok = 0; }
        HeapDestroy(small);
        /* and the APIs that raise: the frame walk starts in the runtime's code (bug: only vectored handlers saw it) */
        void (WINAPI *rpc_raise)(LONG) = (void (WINAPI *)(LONG))GetProcAddress(LoadLibraryA("rpcrt4.dll"), "RpcRaiseException");
        void (WINAPI *raise_status)(LONG) = (void (WINAPI *)(LONG))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRaiseStatus");
        int rpc_code = 0, status_code = 0, dbg_code = 0;
        __try { rpc_raise(1722 /* RPC_S_SERVER_UNAVAILABLE */); ok = 0; }
        __except (filter(GetExceptionCode(), &rpc_code)) { }
        __try { raise_status(0xC0000120); ok = 0; }
        __except (filter(GetExceptionCode(), &status_code)) { }
        __try { OutputDebugStringA("not for frame handlers"); }
        __except (filter(GetExceptionCode(), &dbg_code)) { }
        if (rpc_code != 1722 || status_code != (int)0xC0000120 || dbg_code) { printf("raising APIs: %d %#x %#x\n", rpc_code, status_code, dbg_code); ok = 0; }
    }
    if (!finally_stream()) ok = 0;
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
    if (!veh_self_remove_tests()) ok = 0;
    if (!gmhex_fault_does_not_leak_loader_lock()) ok = 0;
#ifdef _WIN64
    if (!growable_and_chain_unwind_tests()) ok = 0;
    if (!jmp_faults()) ok = 0;
    if (!raise_address()) ok = 0;
    if (!collided_unwind()) ok = 0;
    if (!collided_bad_stack()) ok = 0;
    if (!collided_past_nested()) ok = 0;
    if (!unhandled_names_caller()) ok = 0;
    if (!diag_tests()) ok = 0;
    if (!resume_in_unwind()) ok = 0;
    if (!misaligned_context_calls()) ok = 0;
    if (!md5_seh_tests()) ok = 0;
    if (!seh_context_parity_364()) ok = 0;
    if (!topic369_seh_tests()) ok = 0;
    if (!topic388_stackwalk_tests()) ok = 0;
    if (!topic497_jit_leaf_push_single_step()) ok = 0;
    if (!longjmp_finally()) ok = 0;
#endif
    printf("%s\n", ok ? "SEH OK" : "SEH FAIL");
    return !ok;
}
