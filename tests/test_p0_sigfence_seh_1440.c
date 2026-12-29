/*
 * Regression test for:
 *  - SIB-SIGFENCE-2 [P0]: region_save()/region_restore() TLS & stopped_writers
 *    ordering under concurrent SuspendThread/ResumeThread/TerminateThread + SRWLOCK + SEH/VEH.
 *  - SIB-SIGFENCE-8 [P2]: program_return_slot() tt_unwind_guard signal fences.
 *  - H34-DLK-01 [P1]: tt_fault_gp() (int 0x80 in VirtualAlloc JIT page) under
 *    concurrent mem_lock contention + SuspendThread/TerminateThread.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

#ifdef _WIN64
#define CTX_PC Rip
#else
#define CTX_PC Eip
#endif

/* ---- Shared VEH state ---- */
static volatile void *g_jit_int80_pc;
static volatile LONG g_jit_av_hits;
static volatile LONG g_custom_exc_hits;
static volatile LONG g_guard_hits;
static volatile BYTE *g_fault_page;
static volatile LONG g_page_av_hits;

#define CUSTOM_EXC_CODE 0xE000F140u

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    void *addr = ep->ExceptionRecord->ExceptionAddress;

    if (code == EXCEPTION_ACCESS_VIOLATION && addr == (void *)g_jit_int80_pc) {
        InterlockedIncrement(&g_jit_av_hits);
        ep->ContextRecord->CTX_PC += 2; /* skip int 0x80 */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == CUSTOM_EXC_CODE) {
        InterlockedIncrement(&g_custom_exc_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_GUARD_PAGE) {
        InterlockedIncrement(&g_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2 &&
        g_fault_page != NULL) {
        ULONG_PTR fa = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR base = (ULONG_PTR)g_fault_page;
        if (fa >= base && fa < base + 4096) {
            DWORD oldp = 0;
            VirtualProtect((void *)base, 4096, PAGE_READWRITE, &oldp);
            InterlockedIncrement(&g_page_av_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Subtest 1: region_save / region_restore + SRWLOCK + Suspend/Terminate storm ---- */
typedef struct {
    SRWLOCK srw;
    volatile LONG stop;
    volatile LONG reader_iters;
    volatile LONG writer_iters;
    volatile LONG exc_iters;
} srw_ctx_t;

static DWORD WINAPI srw_reader_proc(void *arg)
{
    srw_ctx_t *c = (srw_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        AcquireSRWLockShared(&c->srw);
        InterlockedIncrement(&c->reader_iters);
        ReleaseSRWLockShared(&c->srw);
    }
    return 0;
}

static DWORD WINAPI srw_writer_exc_proc(void *arg)
{
    srw_ctx_t *c = (srw_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        AcquireSRWLockExclusive(&c->srw);
        InterlockedIncrement(&c->writer_iters);
        ReleaseSRWLockExclusive(&c->srw);
        /* Trigger region_save() + VEH EXCEPTION_CONTINUE_EXECUTION + region_restore(same_frame=true). */
        RaiseException(CUSTOM_EXC_CODE, 0, 0, NULL);
        InterlockedIncrement(&c->exc_iters);
    }
    return 0;
}

typedef struct {
    SRWLOCK *srw;
    volatile LONG entered;
} wait_victim_t;

static DWORD WINAPI srw_wait_victim_proc(void *arg)
{
    wait_victim_t *v = (wait_victim_t *)arg;
    InterlockedExchange(&v->entered, 1);
    /* Blocked waiting for exclusive while main holds shared -> tt_srw_writer != NULL. */
    AcquireSRWLockExclusive(v->srw);
    ReleaseSRWLockExclusive(v->srw);
    return 0;
}

static DWORD WINAPI srw_probe_reader_proc(void *arg)
{
    SRWLOCK *srw = (SRWLOCK *)arg;
    AcquireSRWLockShared(srw);
    ReleaseSRWLockShared(srw);
    return 0;
}

static void test_region_save_restore_srw(void)
{
    srw_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    InitializeSRWLock(&ctx.srw);

    HANDLE r1 = CreateThread(NULL, 0, srw_reader_proc, &ctx, 0, NULL);
    HANDLE r2 = CreateThread(NULL, 0, srw_reader_proc, &ctx, 0, NULL);
    HANDLE w1 = CreateThread(NULL, 0, srw_writer_exc_proc, &ctx, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, srw_writer_exc_proc, &ctx, 0, NULL);
    CHECK(r1 && r2 && w1 && w2, "CreateThread failed");
    if (!r1 || !r2 || !w1 || !w2) return;

    /* Hammer SuspendThread/ResumeThread on both writer/exception threads while readers contend. */
    for (int i = 0; i < 400; i++) {
        HANDLE target = (i & 1) ? w1 : w2;
        DWORD s = SuspendThread(target);
        if (s != (DWORD)-1) {
            if ((i & 15) == 0) Sleep(0);
            ResumeThread(target);
        }
    }

    /* Spawn contending SRW writers guaranteed to be blocked (never holding SRW_EXCL), suspend/resume
     * and TerminateThread them, then verify new SRWLOCK readers never deadlock. */
    for (int round = 0; round < 6; round++) {
        SRWLOCK wait_srw;
        InitializeSRWLock(&wait_srw);
        AcquireSRWLockShared(&wait_srw);
        wait_victim_t v = { &wait_srw, 0 };
        HANDLE victim = CreateThread(NULL, 0, srw_wait_victim_proc, &v, 0, NULL);
        CHECK(victim != NULL, "CreateThread victim failed");
        if (!victim) { ReleaseSRWLockShared(&wait_srw); break; }
        while (!InterlockedCompareExchange(&v.entered, 0, 0)) Sleep(0);
        Sleep(2);
        SuspendThread(victim);
        ResumeThread(victim);
        TerminateThread(victim, 0x5140u);
        CHECK(WaitForSingleObject(victim, 5000) == WAIT_OBJECT_0,
              "victim thread hung after TerminateThread (round %d)", round);
        CloseHandle(victim);
        ReleaseSRWLockShared(&wait_srw);

        /* Verify a new SRWLOCK reader acquires & releases immediately (stopped_writers != 0). */
        HANDLE probe = CreateThread(NULL, 0, srw_probe_reader_proc, &wait_srw, 0, NULL);
        CHECK(probe != NULL, "CreateThread probe failed");
        if (probe) {
            CHECK(WaitForSingleObject(probe, 3000) == WAIT_OBJECT_0,
                  "SRWLOCK reader deadlocked after waiting-writer terminate round %d", round);
            CloseHandle(probe);
        }
    }

    /* Verify recoverable host-fault (PAGE_NOACCESS + PAGE_GUARD) + SuspendThread storm. */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc fault page failed");
    if (page) {
        g_fault_page = page;
        LONG av_before = InterlockedCompareExchange(&g_page_av_hits, 0, 0);
        LONG gd_before = InterlockedCompareExchange(&g_guard_hits, 0, 0);
        for (int i = 0; i < 32; i++) {
            DWORD oldp = 0;
            VirtualProtect(page, 4096, PAGE_NOACCESS, &oldp);
            page[0] = (BYTE)(i + 1);
            VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            volatile BYTE b = page[0];
            (void)b;
        }
        CHECK(InterlockedCompareExchange(&g_page_av_hits, 0, 0) - av_before == 32,
              "expected 32 recoverable page AV hits, got %ld",
              InterlockedCompareExchange(&g_page_av_hits, 0, 0) - av_before);
        CHECK(InterlockedCompareExchange(&g_guard_hits, 0, 0) - gd_before == 32,
              "expected 32 guard page hits, got %ld",
              InterlockedCompareExchange(&g_guard_hits, 0, 0) - gd_before);
        g_fault_page = NULL;
        VirtualFree(page, 0, MEM_RELEASE);
    }

    InterlockedExchange(&ctx.stop, 1);
    HANDLE hs[4] = { r1, r2, w1, w2 };
    CHECK(WaitForMultipleObjects(4, hs, TRUE, 5000) == WAIT_OBJECT_0,
          "SRW/exception workers hung on shutdown");
    for (int i = 0; i < 4; i++) CloseHandle(hs[i]);

    CHECK(InterlockedCompareExchange(&ctx.reader_iters, 0, 0) > 100, "too few reader iters");
    CHECK(InterlockedCompareExchange(&ctx.writer_iters, 0, 0) > 50, "too few writer iters");
    CHECK(InterlockedCompareExchange(&g_custom_exc_hits, 0, 0) > 50, "too few custom exc hits");
}

/* ---- Subtest 2: H34-DLK-01 — tt_fault_gp (JIT int 0x80) under mem_lock + suspend/terminate storm ---- */
typedef struct {
    void (*jit_fn)(void);
    volatile LONG stop;
    volatile LONG calls;
    volatile LONG vm_ops;
} jit_gp_ctx_t;

static DWORD WINAPI vm_mutator_proc(void *arg)
{
    jit_gp_ctx_t *c = (jit_gp_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *p = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (p) {
            DWORD oldp = 0;
            VirtualProtect(p, 65536, PAGE_READONLY, &oldp);
            VirtualProtect(p, 65536, PAGE_READWRITE, &oldp);
            VirtualFree(p, 0, MEM_RELEASE);
            InterlockedIncrement(&c->vm_ops);
        }
    }
    return 0;
}

static DWORD WINAPI jit_int80_proc(void *arg)
{
    jit_gp_ctx_t *c = (jit_gp_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->jit_fn();
        InterlockedIncrement(&c->calls);
    }
    return 0;
}

static void test_jit_int80_under_memlock_and_suspend(void)
{
    /* mov eax, 20 (SYS_getpid on i386 if it ever leaked); int 0x80; ret */
    static const BYTE stub[] = { 0xB8, 0x14, 0x00, 0x00, 0x00, 0xCD, 0x80, 0xC3 };
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL, "VirtualAlloc JIT page failed");
    if (!code) return;
    memcpy(code, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), code, sizeof(stub));
    g_jit_int80_pc = code + 5;
    InterlockedExchange(&g_jit_av_hits, 0);

    jit_gp_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.jit_fn = (void (*)(void))code;

    /* Sanity check single call first. */
    ctx.jit_fn();
    CHECK(InterlockedCompareExchange(&g_jit_av_hits, 0, 0) == 1,
          "single JIT int 0x80 did not raise AV (hits=%ld)",
          InterlockedCompareExchange(&g_jit_av_hits, 0, 0));

    HANDLE vm1 = CreateThread(NULL, 0, vm_mutator_proc, &ctx, 0, NULL);
    HANDLE vm2 = CreateThread(NULL, 0, vm_mutator_proc, &ctx, 0, NULL);
    HANDLE jt1 = CreateThread(NULL, 0, jit_int80_proc, &ctx, 0, NULL);
    CHECK(vm1 && vm2 && jt1, "CreateThread failed");
    if (!vm1 || !vm2 || !jt1) return;

    /* Hammer SuspendThread/ResumeThread on the JIT int 0x80 thread while mem_lock is heavily contended. */
    for (int i = 0; i < 300; i++) {
        DWORD s = SuspendThread(jt1);
        if (s != (DWORD)-1) {
            if ((i & 15) == 0) Sleep(0);
            ResumeThread(jt1);
        }
    }

    /* Also race TerminateThread against a JIT int 0x80 thread under mem_lock contention (tests
     * tt_in_fault_handler deferral in tt_nosuspend_leave_slow when mem_lock_leave fires in tt_fault_gp). */
    for (int round = 0; round < 6; round++) {
        HANDLE victim = CreateThread(NULL, 0, jit_int80_proc, &ctx, 0, NULL);
        CHECK(victim != NULL, "CreateThread jit victim failed");
        if (!victim) break;
        Sleep(5);
        TerminateThread(victim, 0x5141u);
        CHECK(WaitForSingleObject(victim, 5000) == WAIT_OBJECT_0,
              "JIT int 0x80 victim hung on TerminateThread (round %d)", round);
        CloseHandle(victim);
    }

    InterlockedExchange(&ctx.stop, 1);
    HANDLE hs[3] = { vm1, vm2, jt1 };
    CHECK(WaitForMultipleObjects(3, hs, TRUE, 5000) == WAIT_OBJECT_0,
          "JIT/VM workers hung on shutdown");
    for (int i = 0; i < 3; i++) CloseHandle(hs[i]);

    LONG calls = InterlockedCompareExchange(&ctx.calls, 0, 0);
    LONG hits = InterlockedCompareExchange(&g_jit_av_hits, 0, 0);
    LONG vm_ops = InterlockedCompareExchange(&ctx.vm_ops, 0, 0);
    CHECK(calls >= 50, "too few JIT int 0x80 calls (%ld)", calls);
    CHECK(vm_ops >= 20, "too few VM mutator ops (%ld)", vm_ops);
    /* Every completed call (plus initial sanity call) must have raised AV, never leaked as Linux syscall. */
    CHECK(hits >= calls + 1, "JIT int 0x80 leaked as Linux syscall (hits=%ld < calls+1=%ld)",
          hits, calls + 1);

    g_jit_int80_pc = NULL;
    VirtualFree(code, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    test_region_save_restore_srw();
    test_jit_int80_under_memlock_and_suspend();

    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        printf("TEST_P0_SIGFENCE_SEH_1440 FAILED (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P0_SIGFENCE_SEH_1440 OK\n");
    return 0;
}
