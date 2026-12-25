/*
 * Regression test for RWP-29A / PTR3-3: i386 (and x64) SetThreadContext during syscall wait.
 * Exercises:
 *  1. NtWaitForSingleObject & NtRemoveIoCompletion deferred SetThreadContext (once & twice).
 *  2. i386 hijacker writing 9-DWORD frame directly below shown Esp while wait stays active (SPV-1 + PTR3-3).
 *  3. i386 direct `call fs:[0xC0]` wait + nonvolatile register preservation (ebx/ebp/esi/edi/esp) on Eip-only Set.
 *  4. Alertable NtWaitForSingleObject -> User APC on guest stack with SEH (fs:0 on i386) / VEH + nested wait SetThreadContext.
 *  5. Alertable NtWaitForSingleObject -> User APC longjmp unwind out of SYSSTACK + subsequent wait.
 *  6. Alertable NtWaitForSingleObject -> User APC SwitchToFiber + syscall wait on other fiber + return.
 *  7. SetThreadContext with TF (0x100) during syscall wait (same PC and moved PC) -> single step after wait.
 */
#include <windows.h>
#include <winternl.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define SOON 5000

#ifdef _WIN64
#define CTX_PC Rip
#define CTX_SP Rsp
#else
#define CTX_PC Eip
#define CTX_SP Esp
#endif
typedef CONTEXT __attribute__((aligned(16))) context_t;

typedef LONG (WINAPI *wait_single_fn)(HANDLE, BOOLEAN, LARGE_INTEGER *);
typedef LONG (WINAPI *remove_iocp_fn)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK *, LARGE_INTEGER *);

static wait_single_fn pNtWaitForSingleObject;
static remove_iocp_fn pNtRemoveIoCompletion;
static int (WINAPI *pQueued)(HANDLE);

static void until_waiting(HANDLE t)
{
    if (!pQueued || pQueued(t) < 0) { Sleep(50); return; }
    DWORD end = GetTickCount() + SOON;
    while (!pQueued(t) && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(pQueued(t) == 1, "thread never entered wait");
}

static void susp_get(HANDLE t, context_t *c)
{
    CHECK(SuspendThread(t) != (DWORD)-1, "SuspendThread: %lu", GetLastError());
    memset(c, 0, sizeof *c);
    c->ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(t, c), "GetThreadContext: %lu", GetLastError());
}

static void set_resume(HANDLE t, context_t *c)
{
    CHECK(SetThreadContext(t, c), "SetThreadContext: %lu", GetLastError());
    CHECK(ResumeThread(t) != (DWORD)-1, "ResumeThread: %lu", GetLastError());
}

/* ---- 1. Deferred SetThreadContext during NtWaitForSingleObject & NtRemoveIoCompletion ---- */
static HANDLE g_ev, g_port, g_landed_ev;
static volatile LONG g_came_back;

static void landed_exit(void)
{
    SetEvent(g_landed_ev);
    ExitThread(6);
}

static DWORD WINAPI wait_worker(void *p)
{
    int mode = (int)(INT_PTR)p;
    if (mode == 0) {
        pNtWaitForSingleObject(g_ev, FALSE, NULL);
    } else {
        ULONG_PTR key = 0; void *ov = NULL; IO_STATUS_BLOCK io;
        pNtRemoveIoCompletion(g_port, &key, &ov, &io, NULL);
    }
    InterlockedIncrement(&g_came_back);
    return 0;
}

static void test_defer_basic(void)
{
    g_came_back = 0;
    for (int mode = 0; mode < 2; mode++) {
        for (int twice = 0; twice < 2; twice++) {
            ResetEvent(g_landed_ev);
            HANDLE t = CreateThread(NULL, 0, wait_worker, (void *)(INT_PTR)mode, 0, NULL);
            until_waiting(t);
            context_t c;
            susp_get(t, &c);
            c.CTX_PC = (ULONG_PTR)landed_exit;
            c.CTX_SP = ((c.CTX_SP - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
            set_resume(t, &c);
            CHECK(WaitForSingleObject(g_landed_ev, 50) == WAIT_TIMEOUT, "mode %d twice %d: exited wait immediately", mode, twice);
            if (twice) {
                context_t d;
                susp_get(t, &d);
                CHECK(d.CTX_PC == c.CTX_PC && d.CTX_SP == c.CTX_SP, "mode %d: second Get mismatched %p %p", mode, (void *)d.CTX_PC, (void *)d.CTX_SP);
                set_resume(t, &d);
                CHECK(WaitForSingleObject(g_landed_ev, 50) == WAIT_TIMEOUT, "mode %d: exited wait after second Set", mode);
            }
            if (mode == 0) SetEvent(g_ev); else PostQueuedCompletionStatus(g_port, 7, 1, NULL);
            CHECK(WaitForSingleObject(g_landed_ev, SOON) == WAIT_OBJECT_0, "mode %d twice %d: never reached landed_exit", mode, twice);
            DWORD code = 0;
            CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 6, "mode %d: exit code %lx", mode, code);
            if (mode == 0) {
                CHECK(WaitForSingleObject(g_ev, 0) == WAIT_TIMEOUT, "mode 0: event was not consumed");
            } else {
                DWORD len; ULONG_PTR key; OVERLAPPED *ov;
                CHECK(!GetQueuedCompletionStatus(g_port, &len, &key, &ov, 0), "mode 1: IOCP packet was not consumed");
            }
            CloseHandle(t);
        }
    }
    CHECK(g_came_back == 0, "waiter returned to original caller %ld times", g_came_back);
}

#ifndef _WIN64
/* ---- 2. i386: write 9-DWORD frame directly below shown Esp while wait stays active (SPV-1 + PTR3-3) ---- */
static volatile DWORD below_sum;
static WINAPI int below_call(DWORD a, DWORD b, DWORD c, DWORD d, DWORD e, DWORD f, DWORD g, DWORD h)
{
    below_sum = a | (b << 4) | (c << 8) | (d << 12) | (e << 16) | (f << 20) | (g << 24) | (h << 28);
    return 0;
}
static void below_done(void) { SetEvent(g_landed_ev); ExitThread(7); }

static void test_below_while_waiting(void)
{
    ResetEvent(g_landed_ev);
    below_sum = 0;
    HANDLE t = CreateThread(NULL, 0, wait_worker, (void *)0, 0, NULL);
    until_waiting(t);
    context_t c;
    susp_get(t, &c);
    DWORD frame[9] = { (DWORD)below_done, 1, 2, 3, 4, 5, 6, 7, 8 };
    c.Esp -= sizeof frame;
    memcpy((void *)c.Esp, frame, sizeof frame);
    c.Eip = (DWORD)below_call;
    set_resume(t, &c);
    CHECK(WaitForSingleObject(g_landed_ev, 50) == WAIT_TIMEOUT, "below_wait: exited wait early");
    SetEvent(g_ev);
    CHECK(WaitForSingleObject(g_landed_ev, SOON) == WAIT_OBJECT_0, "below_wait: never ran below_call");
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7, "below_wait: exit code %lx", code);
    CHECK(below_sum == 0x87654321u, "below_wait: sum=%lx", below_sum);
    CHECK(WaitForSingleObject(g_ev, 0) == WAIT_TIMEOUT, "below_wait: event not consumed");
    CloseHandle(t);
}

/* ---- 3. i386: direct `call fs:[0xC0]` wait + nonvolatile register preservation ---- */
DWORD regs_before[5], regs_after[5];
void raw_wait32(HANDLE h);
extern char raw_wait32_back[], regs_landed32[];
__asm__(".text\n"
        "_raw_wait32:\n"
        " movl 4(%esp), %ecx\n"
        " pushl %ebx\n pushl %ebp\n pushl %esi\n pushl %edi\n"
        " movl $0x11012201, %ebx\n movl $0x11022202, %ebp\n movl $0x11032203, %esi\n movl $0x11042204, %edi\n"
        " pushl $0\n pushl $0\n pushl %ecx\n pushl $0\n"  /* timeout=NULL, alertable=0, handle, fake caller ret */
        " movl %ebx, _regs_before\n movl %ebp, _regs_before+4\n movl %esi, _regs_before+8\n movl %edi, _regs_before+12\n movl %esp, _regs_before+16\n"
        " movl $4, %eax\n"                               /* NtWaitForSingleObject = 4 */
        " call *%fs:0xC0\n"
        "_raw_wait32_back:\n"
        " addl $16, %esp\n"
        " popl %edi\n popl %esi\n popl %ebp\n popl %ebx\n"
        " ret\n"
        "_regs_landed32:\n"
        " movl %ebx, _regs_after\n movl %ebp, _regs_after+4\n movl %esi, _regs_after+8\n movl %edi, _regs_after+12\n movl %esp, _regs_after+16\n"
        " andl $-16, %esp\n pushl $8\n call _ExitThread@4\n");

static DWORD WINAPI raw_wait32_worker(void *p) { raw_wait32((HANDLE)p); return 0; }

static void test_regs_and_direct_wow64(void)
{
    memset(regs_before, 0, sizeof regs_before);
    memset(regs_after, 0, sizeof regs_after);
    HANDLE t = CreateThread(NULL, 0, raw_wait32_worker, g_ev, 0, NULL);
    until_waiting(t);
    context_t c;
    susp_get(t, &c);
    CHECK(c.Eip == (DWORD)(ULONG_PTR)raw_wait32_back, "direct fs:[0xC0] Eip=%lx expected %lx", c.Eip, (DWORD)(ULONG_PTR)raw_wait32_back);
    DWORD shown[5] = { c.Ebx, c.Ebp, c.Esi, c.Edi, c.Esp };
    for (int i = 0; i < 5; i++)
        CHECK(shown[i] == regs_before[i], "Get reg[%d]: %lx != %lx", i, shown[i], regs_before[i]);
    c.Eip = (DWORD)(ULONG_PTR)regs_landed32;
    set_resume(t, &c);
    CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT, "regs32: exited wait early");
    SetEvent(g_ev);
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 8, "regs32: exit %lx", code);
    for (int i = 0; i < 5; i++)
        CHECK(regs_after[i] == regs_before[i], "landed reg[%d]: %lx != %lx", i, regs_after[i], regs_before[i]);
    CloseHandle(t);
}
#endif

/* ---- 4. Alertable wait -> APC on guest stack + SEH/VEH + nested wait SetThreadContext ---- */
static HANDLE g_apc_ev1, g_apc_ev2, g_apc_done_ev;
static volatile LONG g_apc_on_guest, g_apc_seh_caught, g_apc_entering_inner, g_apc_nested_landed;

#ifndef _WIN64
typedef struct {
    void *next;
    void *handler;
    jmp_buf jb;
} seh_reg32;

static int __cdecl apc_seh_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    (void)disp; (void)ctx;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (rec->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        seh_reg32 *r = (seh_reg32 *)frame;
        g_apc_seh_caught = 1;
        longjmp(r->jb, 1);
    }
    return ExceptionContinueSearch;
}

static void trigger_seh_in_apc(void)
{
    seh_reg32 reg;
    void *prev = NULL;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(prev));
    reg.next = prev;
    reg.handler = (void *)apc_seh_handler;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&reg) : "memory");
    if (setjmp(reg.jb) == 0) {
        *(volatile int *)0 = 0x1234;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(prev) : "memory");
}
#else
static volatile int g_apc_dummy;
static LONG CALLBACK apc_veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->ExceptionInformation[1] == 0x10) {
        g_apc_seh_caught = 1;
        ep->ContextRecord->Rax = (ULONG_PTR)&g_apc_dummy;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void nested_apc_landed(void)
{
    g_apc_nested_landed = 1;
    SetEvent(g_apc_done_ev);
    ExitThread(9);
}

static void CALLBACK apc_seh_nested_fn(ULONG_PTR arg)
{
    (void)arg;
    volatile int local_var = 0;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    ULONG_PTR sp = (ULONG_PTR)&local_var;
    if (sp >= (ULONG_PTR)tib->StackLimit && sp < (ULONG_PTR)tib->StackBase)
        g_apc_on_guest = 1;
#ifndef _WIN64
    trigger_seh_in_apc();
#else
    __asm__ volatile("movl $1, (%%rax)" : : "a"((ULONG_PTR)0x10) : "memory");
#endif
    InterlockedExchange(&g_apc_entering_inner, 1);
    /* Nested syscall wait inside the APC: main thread redirects this inner wait! */
    pNtWaitForSingleObject(g_apc_ev2, FALSE, NULL);
}

static DWORD WINAPI alertable_waiter(void *p)
{
    (void)p;
    pNtWaitForSingleObject(g_apc_ev1, TRUE, NULL);
    return 0;
}

static void test_apc_seh_nested(void)
{
    g_apc_on_guest = 0;
    g_apc_seh_caught = 0;
    g_apc_entering_inner = 0;
    g_apc_nested_landed = 0;
    ResetEvent(g_apc_ev1);
    ResetEvent(g_apc_ev2);
    ResetEvent(g_apc_done_ev);
#ifdef _WIN64
    void *veh = AddVectoredExceptionHandler(1, apc_veh_handler);
#endif
    HANDLE t = CreateThread(NULL, 0, alertable_waiter, NULL, 0, NULL);
    until_waiting(t);
    CHECK(QueueUserAPC(apc_seh_nested_fn, t, 0) != 0, "QueueUserAPC failed: %lu", GetLastError());
    /* Wait until APC finishes SEH/VEH check and is about to block on inner g_apc_ev2 */
    DWORD end = GetTickCount() + SOON;
    while (!g_apc_entering_inner && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(g_apc_seh_caught == 1, "APC SEH/VEH was not caught");
    CHECK(g_apc_on_guest == 1, "APC did not run on guest stack");
    until_waiting(t);
    context_t c;
    susp_get(t, &c);
    c.CTX_PC = (ULONG_PTR)nested_apc_landed;
    c.CTX_SP = ((c.CTX_SP - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
    set_resume(t, &c);
    CHECK(WaitForSingleObject(g_apc_done_ev, 50) == WAIT_TIMEOUT, "nested wait exited early");
    SetEvent(g_apc_ev2);
    CHECK(WaitForSingleObject(g_apc_done_ev, SOON) == WAIT_OBJECT_0, "nested wait never reached landed");
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 9, "nested exit code %lx", code);
    CHECK(g_apc_nested_landed == 1, "nested_apc_landed not set");
    CloseHandle(t);
#ifdef _WIN64
    RemoveVectoredExceptionHandler(veh);
#endif
}

/* ---- 5. Alertable wait -> APC longjmp unwind out of SYSSTACK + subsequent wait ---- */
static jmp_buf g_lj_buf;
static HANDLE g_lj_ev1, g_lj_ev2;
static volatile LONG g_lj_stage;

static void CALLBACK apc_longjmp_fn(ULONG_PTR arg)
{
    (void)arg;
    longjmp(g_lj_buf, 1);
}

static DWORD WINAPI longjmp_waiter(void *p)
{
    (void)p;
    if (setjmp(g_lj_buf) == 0) {
        pNtWaitForSingleObject(g_lj_ev1, TRUE, NULL);
        return 99;
    }
    g_lj_stage = 1;
    /* Subsequent wait after unwinding out of SYSSTACK must work cleanly! */
    LONG st = pNtWaitForSingleObject(g_lj_ev2, FALSE, NULL);
    return st == 0 ? 11 : (DWORD)st;
}

static void test_apc_longjmp_unwind(void)
{
    g_lj_stage = 0;
    ResetEvent(g_lj_ev1);
    ResetEvent(g_lj_ev2);
    HANDLE t = CreateThread(NULL, 0, longjmp_waiter, NULL, 0, NULL);
    until_waiting(t);
    CHECK(QueueUserAPC(apc_longjmp_fn, t, 0) != 0, "QueueUserAPC(longjmp): %lu", GetLastError());
    DWORD end = GetTickCount() + SOON;
    while (!g_lj_stage && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(g_lj_stage == 1, "longjmp out of APC did not land");
    /* Signaling the unwound first event must NOT crash! */
    SetEvent(g_lj_ev1);
    until_waiting(t);
    SetEvent(g_lj_ev2);
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 11, "longjmp post-wait exit=%lx", code);
    CloseHandle(t);
}

/* ---- 6. Alertable wait -> APC SwitchToFiber -> syscall wait on other fiber -> return ---- */
static void *g_fib_main, *g_fib_other;
static HANDLE g_fib_ev1, g_fib_ev2;
static volatile LONG g_fib_other_ran;

static void WINAPI fib_other_proc(void *p)
{
    (void)p;
    LONG st = pNtWaitForSingleObject(g_fib_ev2, FALSE, NULL);
    if (st == 0) g_fib_other_ran = 1;
    SwitchToFiber(g_fib_main);
}

static void CALLBACK apc_fiber_fn(ULONG_PTR arg)
{
    (void)arg;
    SwitchToFiber(g_fib_other);
}

static DWORD WINAPI fiber_waiter(void *p)
{
    (void)p;
    g_fib_main = ConvertThreadToFiber(NULL);
    g_fib_other = CreateFiber(0, fib_other_proc, NULL);
    LONG st = pNtWaitForSingleObject(g_fib_ev1, TRUE, NULL);
    DeleteFiber(g_fib_other);
    ConvertFiberToThread();
    return st == 0xC0 /* STATUS_USER_APC */ ? 12 : (DWORD)st;
}

static void test_apc_fiber_switch(void)
{
    g_fib_other_ran = 0;
    ResetEvent(g_fib_ev1);
    ResetEvent(g_fib_ev2);
    HANDLE t = CreateThread(NULL, 0, fiber_waiter, NULL, 0, NULL);
    until_waiting(t);
    CHECK(QueueUserAPC(apc_fiber_fn, t, 0) != 0, "QueueUserAPC(fiber): %lu", GetLastError());
    /* Give APC time to switch to fib_other and block on g_fib_ev2 */
    Sleep(20);
    until_waiting(t);
    SetEvent(g_fib_ev2);
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 12, "fiber APC wait exit=%lx", code);
    CHECK(g_fib_other_ran == 1, "other fiber wait did not succeed");
    CloseHandle(t);
}

/* ---- 7. Trap flag (TF=0x100) via SetThreadContext during syscall wait ---- */
static volatile LONG g_tf_steps;
static HANDLE g_tf_ev;

static LONG CALLBACK tf_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_tf_steps);
    ep->ContextRecord->EFlags &= ~0x100u;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void tf_landed(void) { ExitThread(13); }

static DWORD WINAPI tf_waiter(void *p)
{
    (void)p;
    LONG st = pNtWaitForSingleObject(g_tf_ev, FALSE, NULL);
    return st == 0 ? 14 : (DWORD)st;
}

static void test_trap_flag(void)
{
    void *veh = AddVectoredExceptionHandler(1, tf_veh);
    for (int moved = 0; moved < 2; moved++) {
        g_tf_steps = 0;
        ResetEvent(g_tf_ev);
        HANDLE t = CreateThread(NULL, 0, tf_waiter, NULL, 0, NULL);
        until_waiting(t);
        context_t c;
        susp_get(t, &c);
        c.EFlags |= 0x100u;
        if (moved) {
            c.CTX_PC = (ULONG_PTR)tf_landed;
            c.CTX_SP = ((c.CTX_SP - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
        }
        set_resume(t, &c);
        CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT && g_tf_steps == 0, "tf moved=%d: fired during wait (%ld)", moved, g_tf_steps);
        SetEvent(g_tf_ev);
        DWORD code = 0;
        DWORD want_code = moved ? 13 : 14;
        CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == want_code, "tf moved=%d: exit=%lx want=%lx", moved, code, want_code);
        CHECK(g_tf_steps == 1, "tf moved=%d: steps=%ld", moved, g_tf_steps);
        CloseHandle(t);
    }
    RemoveVectoredExceptionHandler(veh);
}

/* ---- 8. Ping-pong dual-APC fibers + DeleteFiber(parked) + post-reclaim deferred wait ---- */
static void *g_pp_m, *g_pp_a, *g_pp_b, *g_pp_c;
static HANDLE g_pp_eva, g_pp_evb, g_pp_evc, g_pp_evdone;
static volatile LONG g_pp_stage, g_pp_a_ok, g_pp_b_ok;

static void CALLBACK pp_apc_a(ULONG_PTR arg) { (void)arg; SwitchToFiber(g_pp_b); }
static void CALLBACK pp_apc_b(ULONG_PTR arg) { (void)arg; SwitchToFiber(g_pp_a); }
static void CALLBACK pp_apc_c(ULONG_PTR arg) { (void)arg; SwitchToFiber(g_pp_m); }

static void WINAPI pp_fiber_a(void *p)
{
    (void)p;
    InterlockedExchange(&g_pp_stage, 1);
    LONG st = pNtWaitForSingleObject(g_pp_eva, TRUE, NULL);
    if (st == 0xC0 /* STATUS_USER_APC */) g_pp_a_ok = 1;
    SwitchToFiber(g_pp_b);
}

static void WINAPI pp_fiber_b(void *p)
{
    (void)p;
    InterlockedExchange(&g_pp_stage, 2);
    LONG st = pNtWaitForSingleObject(g_pp_evb, TRUE, NULL);
    if (st == 0xC0 /* STATUS_USER_APC */) g_pp_b_ok = 1;
    SwitchToFiber(g_pp_c);
}

static void WINAPI pp_fiber_c(void *p)
{
    (void)p;
    InterlockedExchange(&g_pp_stage, 3);
    pNtWaitForSingleObject(g_pp_evc, TRUE, NULL);
    SwitchToFiber(g_pp_m);
}

static DWORD WINAPI pp_fiber_worker(void *p)
{
    (void)p;
    g_pp_m = ConvertThreadToFiber(NULL);
    g_pp_a = CreateFiber(0, pp_fiber_a, NULL);
    g_pp_b = CreateFiber(0, pp_fiber_b, NULL);
    g_pp_c = CreateFiber(0, pp_fiber_c, NULL);
    SwitchToFiber(g_pp_a);
    /* Back on M after C parked in APC 3: delete parked C without resuming it! */
    DeleteFiber(g_pp_c);
    DeleteFiber(g_pp_b);
    DeleteFiber(g_pp_a);
    ConvertFiberToThread();
    InterlockedExchange(&g_pp_stage, 4);
    pNtWaitForSingleObject(g_pp_evdone, FALSE, NULL);
    return 99;
}

static void wait_stage(volatile LONG *st, LONG want)
{
    DWORD end = GetTickCount() + SOON;
    while (*st != want && (int)(end - GetTickCount()) > 0) Sleep(1);
    CHECK(*st == want, "stage=%ld want=%ld", *st, want);
}

static void test_fiber_pingpong_and_delete(void)
{
    g_pp_stage = 0; g_pp_a_ok = 0; g_pp_b_ok = 0;
    ResetEvent(g_pp_eva); ResetEvent(g_pp_evb); ResetEvent(g_pp_evc); ResetEvent(g_pp_evdone);
    ResetEvent(g_landed_ev);
    HANDLE t = CreateThread(NULL, 0, pp_fiber_worker, NULL, 0, NULL);
    wait_stage(&g_pp_stage, 1); until_waiting(t);
    CHECK(QueueUserAPC(pp_apc_a, t, 0) != 0, "pp_apc_a");
    wait_stage(&g_pp_stage, 2); until_waiting(t);
    CHECK(QueueUserAPC(pp_apc_b, t, 0) != 0, "pp_apc_b");
    wait_stage(&g_pp_stage, 3); until_waiting(t);
    CHECK(QueueUserAPC(pp_apc_c, t, 0) != 0, "pp_apc_c");
    wait_stage(&g_pp_stage, 4); until_waiting(t);
    CHECK(g_pp_a_ok == 1 && g_pp_b_ok == 1, "pp fiber A=%ld B=%ld", g_pp_a_ok, g_pp_b_ok);
    context_t c;
    susp_get(t, &c);
    c.CTX_PC = (ULONG_PTR)landed_exit;
    c.CTX_SP = ((c.CTX_SP - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
    set_resume(t, &c);
    CHECK(WaitForSingleObject(g_landed_ev, 50) == WAIT_TIMEOUT, "pp post-delete wait exited early");
    SetEvent(g_pp_evdone);
    CHECK(WaitForSingleObject(g_landed_ev, SOON) == WAIT_OBJECT_0, "pp post-delete never landed");
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 6, "pp exit=%lx", code);
    CloseHandle(t);
}

#ifndef _WIN64
/* ---- 9. i386 SYSSTACK watermark recovery across 400 PAGE_GUARD faults + arg-copy fault (incl. inside APC) ---- */
static BYTE *g_guard_buf;
static volatile LONG g_guard_hits, g_guard_on_buf, g_guard_ready;
static HANDLE g_guard_ev_sig, g_guard_ev_wait, g_guard_apc_ev;
static DWORD g_wait_sc_num;

static LONG CALLBACK guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    volatile int local = 0;
    ULONG_PTR sp = (ULONG_PTR)&local;
    if (g_guard_buf && sp >= (ULONG_PTR)g_guard_buf && sp < (ULONG_PTR)(g_guard_buf + 0x2000))
        InterlockedIncrement(&g_guard_on_buf);
    InterlockedIncrement(&g_guard_hits);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG call_wait_straddling_guard(BYTE *buf, DWORD sc_num, HANDLE ev, LARGE_INTEGER *to)
{
    /* Stack at buf + 0x2000 - 12: [esp]=ret, [esp+4]=dummy_ra, [esp+8]=ev (page 1), [esp+12]=0, [esp+16]=to (page 2, GUARD!) */
    DWORD *sp = (DWORD *)(buf + 0x2000 - 12);
    sp[1] = 0;                /* caller ret slot (unused by call fs:[0xC0]) */
    sp[2] = (DWORD)(ULONG_PTR)ev;
    sp[3] = 0;                /* Alertable = FALSE (on page 2!) */
    sp[4] = (DWORD)(ULONG_PTR)to;
    DWORD oldp = 0;
    VirtualProtect(buf + 0x2000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp);
    LONG st;
    __asm__ volatile(
        "movl %%esp, %%edi\n"
        "movl %2, %%esp\n"
        "call *%%fs:0xC0\n"
        "movl %%edi, %%esp\n"
        : "=a"(st)
        : "a"(sc_num), "r"(sp + 1)
        : "ecx", "edx", "edi", "cc", "memory");
    return st;
}

static void CALLBACK guard_apc_fn(ULONG_PTR arg)
{
    (void)arg;
    LARGE_INTEGER zero = {0};
    /* Arg-copy PAGE_GUARD fault inside a nested APC: fault_frame must land on buf (active guest_esp), not outer APC stack! */
    LONG st = call_wait_straddling_guard(g_guard_buf, g_wait_sc_num, g_guard_ev_sig, &zero);
    CHECK(st == 0, "APC straddle wait st=%lx", st);
}

static DWORD WINAPI guard_worker(void *p)
{
    (void)p;
    LARGE_INTEGER zero = {0};
    for (int i = 0; i < 400; i++) {
        LONG st = call_wait_straddling_guard(g_guard_buf, g_wait_sc_num, g_guard_ev_sig, &zero);
        if (st != 0) { CHECK(st == 0, "iter %d st=%lx", i, st); break; }
    }
    /* Enter alertable wait for nested APC straddle test, then block on g_guard_ev_wait for deferred SetThreadContext */
    InterlockedExchange(&g_guard_ready, 1);
    pNtWaitForSingleObject(g_guard_apc_ev, TRUE, NULL);
    InterlockedExchange(&g_guard_ready, 2);
    pNtWaitForSingleObject(g_guard_ev_wait, FALSE, NULL);
    return 99;
}

static void test_fault_watermark_and_arg_guard(void)
{
    const BYTE *stub = (const BYTE *)pNtWaitForSingleObject;
    CHECK(stub[0] == 0xB8, "NtWaitForSingleObject stub opcode %02x", stub[0]);
    memcpy(&g_wait_sc_num, stub + 1, 4);
    g_guard_buf = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_guard_buf != NULL, "VirtualAlloc guard_buf");
    g_guard_hits = 0; g_guard_on_buf = 0; g_guard_ready = 0;
    SetEvent(g_guard_ev_sig);
    ResetEvent(g_guard_ev_wait);
    ResetEvent(g_guard_apc_ev);
    ResetEvent(g_landed_ev);
    void *veh = AddVectoredExceptionHandler(1, guard_veh);
    HANDLE t = CreateThread(NULL, 0, guard_worker, NULL, 0, NULL);
    wait_stage(&g_guard_ready, 1); until_waiting(t);
    CHECK(QueueUserAPC(guard_apc_fn, t, 0) != 0, "QueueUserAPC(guard)");
    wait_stage(&g_guard_ready, 2); until_waiting(t);
    CHECK(g_guard_hits == 401 && g_guard_on_buf == 401, "guard hits=%ld on_buf=%ld (want 401/401)", g_guard_hits, g_guard_on_buf);
    /* After 401 recoverable faults on SYSSTACK, deferred SetThreadContext must still work (no watermark exhaustion!) */
    context_t c;
    susp_get(t, &c);
    c.CTX_PC = (ULONG_PTR)landed_exit;
    c.CTX_SP = ((c.CTX_SP - 0x100) & ~(ULONG_PTR)15) - sizeof(void *);
    set_resume(t, &c);
    CHECK(WaitForSingleObject(g_landed_ev, 50) == WAIT_TIMEOUT, "post-401-faults wait exited early (SYSSTACK leaked!)");
    SetEvent(g_guard_ev_wait);
    CHECK(WaitForSingleObject(g_landed_ev, SOON) == WAIT_OBJECT_0, "post-401-faults never landed");
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, SOON) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 6, "guard exit=%lx", code);
    CloseHandle(t);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_guard_buf, 0, MEM_RELEASE);
    g_guard_buf = NULL;
}
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtWaitForSingleObject = (wait_single_fn)GetProcAddress(ntdll, "NtWaitForSingleObject");
    pNtRemoveIoCompletion = (remove_iocp_fn)GetProcAddress(ntdll, "NtRemoveIoCompletion");
    pQueued = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued");
    g_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    g_landed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_apc_ev1 = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_apc_ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_apc_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_lj_ev1 = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_lj_ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_fib_ev1 = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_fib_ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_tf_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_pp_eva = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_pp_evb = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_pp_evc = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_pp_evdone = CreateEventA(NULL, FALSE, FALSE, NULL);
#ifndef _WIN64
    g_guard_ev_sig = CreateEventA(NULL, TRUE, TRUE, NULL);
    g_guard_ev_wait = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_guard_apc_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
#endif

    test_defer_basic();
#ifndef _WIN64
    test_below_while_waiting();
    test_regs_and_direct_wow64();
#endif
    test_apc_seh_nested();
    test_apc_longjmp_unwind();
    test_apc_fiber_switch();
    test_trap_flag();
    test_fiber_pingpong_and_delete();
#ifndef _WIN64
    test_fault_watermark_and_arg_guard();
#endif

    CloseHandle(g_ev); CloseHandle(g_port); CloseHandle(g_landed_ev);
    CloseHandle(g_apc_ev1); CloseHandle(g_apc_ev2); CloseHandle(g_apc_done_ev);
    CloseHandle(g_lj_ev1); CloseHandle(g_lj_ev2);
    CloseHandle(g_fib_ev1); CloseHandle(g_fib_ev2);
    CloseHandle(g_tf_ev);
    CloseHandle(g_pp_eva); CloseHandle(g_pp_evb); CloseHandle(g_pp_evc); CloseHandle(g_pp_evdone);
#ifndef _WIN64
    CloseHandle(g_guard_ev_sig); CloseHandle(g_guard_ev_wait); CloseHandle(g_guard_apc_ev);
#endif

    printf(fails ? "TEST_P2_RWP29A_I386_WAIT_CTX_1440: %d failed\n" : "TEST_P2_RWP29A_I386_WAIT_CTX_1440 OK\n", fails);
    return fails != 0;
}
