/*
 * Hunt-13 Wave 3A (H13C-1, H13C-2):
 *   H13C-1: Threadpool finalization_cb and cleanup-group cancel_cb wrapped in tt::AppCall
 *           and tt::UnwindUndo (no dangling tp_disassoc_head UAF, no permanent deadlock on
 *           disassoc_group / owner_done, no leaked batch claims or group_unref).
 *   H13C-2: x64 DeleteFiber on a suspended fiber holding NTB host-bridge frames reclaims
 *           tt_ntb_fiber_parked (same-thread, cross-thread, and migrated) so tt_ntb_stack_cur
 *           resets instead of ratcheting to NTB stack overflow.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails;
#define CHECK(c, ...) do { if (!(c)) { \
    InterlockedIncrement(&g_fails); \
    printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); \
    fflush(stdout); \
} } while (0)

/* ---- Dual-arch SEH __try/__except helper ---- */
struct seh_node {
    volatile DWORD code;
    DWORD want;
};

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != n->want) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (r->ExceptionCode != f->n->want) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ================================================================== H13C-1 */

static HANDLE g_ev_fin_entered;
static HANDLE g_ev_work_go;
static HANDLE g_ev_work_in;
static HANDLE g_ev_work_done;
static volatile LONG g_fin_hits;
static volatile LONG g_cancel_hits;
static volatile LONG g_w1_ran;
static volatile LONG g_w2_ran;

static VOID CALLBACK noop_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
}

static VOID CALLBACK noop_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
}

typedef LONG (WINAPI *nt_term_thread_t)(HANDLE, LONG);
static nt_term_thread_t g_nt_term_thread;

static VOID CALLBACK fin_exit_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_fin_hits);
    SetEvent(g_ev_fin_entered);
    g_nt_term_thread((HANDLE)(LONG_PTR)-2, 0);
}

static VOID CALLBACK fin_disassoc_exit_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)ctx;
    DisassociateCurrentThreadFromCallback(inst);
    InterlockedIncrement(&g_fin_hits);
    SetEvent(g_ev_fin_entered);
    g_nt_term_thread((HANDLE)(LONG_PTR)-2, 0);
}

static DWORD WINAPI close_group_members_thread(void *arg)
{
    CloseThreadpoolCleanupGroupMembers((PTP_CLEANUP_GROUP)arg, FALSE, NULL);
    return 0;
}

static DWORD WINAPI wait_timer_thread(void *arg)
{
    WaitForThreadpoolTimerCallbacks((PTP_TIMER)arg, FALSE);
    return 0;
}

/* H13C-1a: TP_WORK in cleanup group whose finalization_cb exits thread must release disassoc_group */
static void test_h13c1_fin_work_exit(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    CHECK(pool && g, "create pool/group gle=%lu", GetLastError());
    if (!pool || !g) return;
    SetThreadpoolThreadMaximum(pool, 2);
    SetThreadpoolThreadMinimum(pool, 1);

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    env.FinalizationCallback = fin_exit_cb;

    ResetEvent(g_ev_fin_entered);
    g_fin_hits = 0;
    PTP_WORK w = CreateThreadpoolWork(noop_work_cb, NULL, &env);
    CHECK(w != NULL, "CreateThreadpoolWork gle=%lu", GetLastError());
    if (w) {
        SubmitThreadpoolWork(w);
        CHECK(WaitForSingleObject(g_ev_fin_entered, 2000) == WAIT_OBJECT_0, "fin_exit_cb did not run");
        /* Let ExitThread finish winding down the worker before waiting */
        HANDLE ht = CreateThread(NULL, 0, close_group_members_thread, g, 0, NULL);
        CHECK(ht != NULL, "CreateThread gle=%lu", GetLastError());
        if (ht) {
            DWORD wr = WaitForSingleObject(ht, 1500);
            CHECK(wr == WAIT_OBJECT_0, "CloseThreadpoolCleanupGroupMembers hung (wr=%lu, disassoc leaked)", wr);
            if (wr != WAIT_OBJECT_0) TerminateThread(ht, 1);
            CloseHandle(ht);
        }
    }
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpoolCleanupGroup(g);
    CloseThreadpool(pool);
}

/* H13C-1b: TP_TIMER (not disassociated) whose finalization_cb exits thread must run owner_done */
static void test_h13c1_fin_timer_exit(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "create pool gle=%lu", GetLastError());
    if (!pool) return;
    SetThreadpoolThreadMaximum(pool, 2);
    SetThreadpoolThreadMinimum(pool, 1);

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    env.FinalizationCallback = fin_exit_cb;

    ResetEvent(g_ev_fin_entered);
    g_fin_hits = 0;
    PTP_TIMER t = CreateThreadpoolTimer(noop_timer_cb, NULL, &env);
    CHECK(t != NULL, "CreateThreadpoolTimer gle=%lu", GetLastError());
    if (t) {
        FILETIME due;
        LONGLONG rel = -10000LL; /* 1 ms */
        due.dwLowDateTime = (DWORD)rel;
        due.dwHighDateTime = (DWORD)(rel >> 32);
        SetThreadpoolTimer(t, &due, 0, 0);
        CHECK(WaitForSingleObject(g_ev_fin_entered, 2000) == WAIT_OBJECT_0, "timer fin_exit_cb did not run");
        HANDLE ht = CreateThread(NULL, 0, wait_timer_thread, t, 0, NULL);
        CHECK(ht != NULL, "CreateThread gle=%lu", GetLastError());
        if (ht) {
            DWORD wr = WaitForSingleObject(ht, 1500);
            CHECK(wr == WAIT_OBJECT_0, "WaitForThreadpoolTimerCallbacks hung (wr=%lu, owner_done skipped)", wr);
            if (wr != WAIT_OBJECT_0) TerminateThread(ht, 1);
            CloseHandle(ht);
        }
        CloseThreadpoolTimer(t);
    }
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
}

/* H13C-1c: TP_TIMER in cleanup group whose finalization_cb calls DisassociateCurrentThreadFromCallback
 * then ExitThread(0) — tests dynamic handoff from owner_done to group_disassoc_done without double-done. */
static void test_h13c1_fin_timer_disassoc_exit(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    CHECK(pool && g, "create pool/group gle=%lu", GetLastError());
    if (!pool || !g) return;
    SetThreadpoolThreadMaximum(pool, 2);
    SetThreadpoolThreadMinimum(pool, 1);

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    env.FinalizationCallback = fin_disassoc_exit_cb;

    ResetEvent(g_ev_fin_entered);
    PTP_TIMER t = CreateThreadpoolTimer(noop_timer_cb, NULL, &env);
    CHECK(t != NULL, "CreateThreadpoolTimer gle=%lu", GetLastError());
    if (t) {
        FILETIME due;
        LONGLONG rel = -10000LL;
        due.dwLowDateTime = (DWORD)rel;
        due.dwHighDateTime = (DWORD)(rel >> 32);
        SetThreadpoolTimer(t, &due, 0, 0);
        CHECK(WaitForSingleObject(g_ev_fin_entered, 2000) == WAIT_OBJECT_0, "fin_disassoc_exit_cb did not run");
        HANDLE ht = CreateThread(NULL, 0, close_group_members_thread, g, 0, NULL);
        CHECK(ht != NULL, "CreateThread gle=%lu", GetLastError());
        if (ht) {
            DWORD wr = WaitForSingleObject(ht, 1500);
            CHECK(wr == WAIT_OBJECT_0, "CloseThreadpoolCleanupGroupMembers hung after timer disassoc exit (wr=%lu)", wr);
            if (wr != WAIT_OBJECT_0) TerminateThread(ht, 1);
            CloseHandle(ht);
        }
    }
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpoolCleanupGroup(g);
    CloseThreadpool(pool);
}

/* H13C-1d: finalization_cb on line 527 path (after last SetThreadpoolCallbackLibrary DLL ref drops),
 * calling CallbackMayRunLong(inst) inside post-DllMain finalization_cb before exiting (R1 finding #2). */
static volatile LONG g_post_dll_may_long;
static volatile LONG g_post_dll_unloaded;
static const char *g_post_dll_name = "cabinet.dll";
static VOID CALLBACK dll_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work; (void)ctx;
    SetEvent(g_ev_work_in);
    WaitForSingleObject(g_ev_work_go, 2000);
}

static VOID CALLBACK fin_dll_exit_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)ctx;
    if (!GetModuleHandleA(g_post_dll_name)) InterlockedIncrement(&g_post_dll_unloaded);
    if (CallbackMayRunLong(inst)) InterlockedIncrement(&g_post_dll_may_long);
    InterlockedIncrement(&g_fin_hits);
    SetEvent(g_ev_fin_entered);
    g_nt_term_thread((HANDLE)(LONG_PTR)-2, 0);
}

static VOID CALLBACK probe_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    SetEvent((HANDLE)ctx);
}

static void test_h13c1_fin_dll_last(void)
{
    HMODULE dll = LoadLibraryA(g_post_dll_name);
    CHECK(dll != NULL, "LoadLibrary(%s) gle=%lu", g_post_dll_name, GetLastError());
    if (!dll) return;

    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "create pool gle=%lu", GetLastError());
    if (!pool) { FreeLibrary(dll); return; }
    SetThreadpoolThreadMaximum(pool, 4);
    SetThreadpoolThreadMinimum(pool, 1);

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackLibrary(&env, dll);
    env.FinalizationCallback = fin_dll_exit_cb;

    ResetEvent(g_ev_work_in);
    ResetEvent(g_ev_work_go);
    ResetEvent(g_ev_fin_entered);
    g_fin_hits = 0;
    g_post_dll_may_long = 0;
    g_post_dll_unloaded = 0;

    PTP_WORK w = CreateThreadpoolWork(dll_work_cb, NULL, &env);
    CHECK(w != NULL, "CreateThreadpoolWork gle=%lu", GetLastError());
    if (w) {
        SubmitThreadpoolWork(w);
        CHECK(WaitForSingleObject(g_ev_work_in, 2000) == WAIT_OBJECT_0, "dll_work_cb did not start");
        FreeLibrary(dll); /* callback now holds the last reference */
        SetEvent(g_ev_work_go);
        CHECK(WaitForSingleObject(g_ev_fin_entered, 2000) == WAIT_OBJECT_0, "line-527 finalization_cb did not run");
        CHECK(g_post_dll_unloaded == 1, "expected post-DllMain line-527 path (unloaded=%ld)", g_post_dll_unloaded);
        CHECK(g_post_dll_may_long == 1, "CallbackMayRunLong inside post-DllMain finalization_cb=%ld", g_post_dll_may_long);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
    } else {
        FreeLibrary(dll);
    }
    DestroyThreadpoolEnvironment(&env);

    /* Verify pool still runs follow-up work cleanly after post-DllMain long_undo unwind */
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    HANDLE ev_probe = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK wp = CreateThreadpoolWork(probe_work_cb, ev_probe, &env);
    CHECK(wp != NULL, "probe work gle=%lu", GetLastError());
    if (wp) {
        SubmitThreadpoolWork(wp);
        CHECK(WaitForSingleObject(ev_probe, 2000) == WAIT_OBJECT_0, "follow-up pool work hung");
        WaitForThreadpoolWorkCallbacks(wp, FALSE);
        CloseThreadpoolWork(wp);
    }
    CloseHandle(ev_probe);
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
}

/* H13C-1e: CloseThreadpoolCleanupGroupMembers cancel_cb throws SEH exception & ExitThread */
static VOID CALLBACK blocking_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    int id = (int)(intptr_t)ctx;
    if (id == 1) {
        InterlockedIncrement(&g_w1_ran);
        SetEvent(g_ev_work_in);
        WaitForSingleObject(g_ev_work_go, 2000);
        SetEvent(g_ev_work_done);
    } else {
        InterlockedIncrement(&g_w2_ran);
    }
}

static VOID CALLBACK cancel_throw_cb(PVOID obj_ctx, PVOID cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    InterlockedIncrement(&g_cancel_hits);
    RaiseException(0xE13C0001u, 0, 0, NULL);
}

static VOID CALLBACK cancel_exit_cb(PVOID obj_ctx, PVOID cleanup_ctx)
{
    (void)obj_ctx; (void)cleanup_ctx;
    InterlockedIncrement(&g_cancel_hits);
    ExitThread(0x42);
}

static void call_close_members_cancel(void *arg)
{
    CloseThreadpoolCleanupGroupMembers((PTP_CLEANUP_GROUP)arg, TRUE, NULL);
}

static DWORD WINAPI close_members_exit_thread(void *arg)
{
    CloseThreadpoolCleanupGroupMembers((PTP_CLEANUP_GROUP)arg, TRUE, NULL);
    return 0;
}

static void test_h13c1_cancel_cb_unwind(void)
{
    /* Part 1: SEH exception thrown out of cancel_cb on first member while remaining members are claimed */
    PTP_POOL pool = CreateThreadpool(NULL);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    CHECK(pool && g, "create pool/group gle=%lu", GetLastError());
    if (!pool || !g) return;
    SetThreadpoolThreadMaximum(pool, 1);
    SetThreadpoolThreadMinimum(pool, 1);

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, g, cancel_throw_cb);

    ResetEvent(g_ev_work_in);
    ResetEvent(g_ev_work_go);
    ResetEvent(g_ev_work_done);
    g_cancel_hits = 0;
    g_w1_ran = 0;
    g_w2_ran = 0;

    PTP_WORK w0 = CreateThreadpoolWork(blocking_work_cb, (void *)0, &env);
    PTP_WORK w1 = CreateThreadpoolWork(blocking_work_cb, (void *)1, &env);
    PTP_WORK w2 = CreateThreadpoolWork(blocking_work_cb, (void *)2, &env);
    PTP_WORK w3 = CreateThreadpoolWork(blocking_work_cb, (void *)3, &env);
    CHECK(w0 && w1 && w2 && w3, "CreateThreadpoolWork gle=%lu", GetLastError());
    if (w0 && w1 && w2 && w3) {
        SubmitThreadpoolWork(w1);
        CHECK(WaitForSingleObject(g_ev_work_in, 2000) == WAIT_OBJECT_0, "w1 did not start");
        SubmitThreadpoolWork(w2); /* queued behind w1; Pass 1 cancels it */

        struct seh_node n = { 0, 0xE13C0001u };
        int caught = seh_call(call_close_members_cancel, g, &n);
        CHECK(caught == 1 && n.code == 0xE13C0001u && g_cancel_hits == 1,
              "cancel_cb SEH caught=%d code=%#lx hits=%ld", caught, (unsigned long)n.code, g_cancel_hits);

        SetEvent(g_ev_work_go);
        CHECK(WaitForSingleObject(g_ev_work_done, 2000) == WAIT_OBJECT_0, "w1 did not finish");
        CHECK(g_w1_ran == 1 && g_w2_ran == 0, "w1=%ld w2=%ld", g_w1_ran, g_w2_ran);

        /* Second call on now-empty group must return cleanly without hanging */
        CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL);
    }
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpoolCleanupGroup(g);
    CloseThreadpool(pool);

    /* Part 2: cancel_cb calls ExitThread while remaining claimed members exist (at_end=true non-blocking release) */
    pool = CreateThreadpool(NULL);
    g = CreateThreadpoolCleanupGroup();
    CHECK(pool && g, "create pool/group 2 gle=%lu", GetLastError());
    if (!pool || !g) return;
    SetThreadpoolThreadMaximum(pool, 1);
    SetThreadpoolThreadMinimum(pool, 1);

    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, g, cancel_exit_cb);

    ResetEvent(g_ev_work_in);
    ResetEvent(g_ev_work_go);
    ResetEvent(g_ev_work_done);
    g_cancel_hits = 0;

    w0 = CreateThreadpoolWork(blocking_work_cb, (void *)0, &env);
    w1 = CreateThreadpoolWork(blocking_work_cb, (void *)1, &env);
    w2 = CreateThreadpoolWork(blocking_work_cb, (void *)2, &env);
    CHECK(w0 && w1 && w2, "CreateThreadpoolWork 2 gle=%lu", GetLastError());
    if (w0 && w1 && w2) {
        SubmitThreadpoolWork(w1);
        CHECK(WaitForSingleObject(g_ev_work_in, 2000) == WAIT_OBJECT_0, "w1 (part 2) did not start");

        HANDLE ht = CreateThread(NULL, 0, close_members_exit_thread, g, 0, NULL);
        CHECK(ht != NULL, "CreateThread gle=%lu", GetLastError());
        if (ht) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(ht, 2000) == WAIT_OBJECT_0, "cancel_exit thread hung");
            CHECK(GetExitCodeThread(ht, &ec) && ec == 0x42, "exit code=%#lx", (unsigned long)ec);
            CloseHandle(ht);
        }
        SetEvent(g_ev_work_go);
        CHECK(WaitForSingleObject(g_ev_work_done, 2000) == WAIT_OBJECT_0, "w1 (part 2) did not finish");
        CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL);
    }
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpoolCleanupGroup(g);
    CloseThreadpool(pool);
}

/* H13C-1f (R1 finding #1): armed TP_TIMER & TP_WAIT members released via release_claimed_async
 * during cancel_cb unwind / TerminateThread must disarm cleanly with zero timer_main/waiter_main UAF. */
static volatile LONG g_spurious_timer_wait;
static VOID CALLBACK armed_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER t)
{
    (void)inst; (void)ctx; (void)t;
    InterlockedIncrement(&g_spurious_timer_wait);
}
static VOID CALLBACK armed_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT w, TP_WAIT_RESULT r)
{
    (void)inst; (void)ctx; (void)w; (void)r;
    InterlockedIncrement(&g_spurious_timer_wait);
}
static void test_h13c1_armed_timer_wait_unwind(void)
{
    HANDLE ev_wait = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_nap = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_POOL pool = CreateThreadpool(NULL);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    CHECK(ev_wait && ev_nap && pool && g, "setup gle=%lu", GetLastError());
    if (!ev_wait || !ev_nap || !pool || !g) return;
    SetThreadpoolThreadMaximum(pool, 2);
    SetThreadpoolThreadMinimum(pool, 1);

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, g, cancel_throw_cb);

    g_spurious_timer_wait = 0;
    g_cancel_hits = 0;
    PTP_WORK w0 = CreateThreadpoolWork(noop_work_cb, NULL, &env);
    PTP_TIMER ts[4] = { 0 };
    PTP_WAIT ws[4] = { 0 };
    FILETIME due;
    LONGLONG rel = -200000LL; /* 20 ms */
    due.dwLowDateTime = (DWORD)rel;
    due.dwHighDateTime = (DWORD)(rel >> 32);
    for (int i = 0; i < 4; i++) {
        ts[i] = CreateThreadpoolTimer(armed_timer_cb, NULL, &env);
        ws[i] = CreateThreadpoolWait(armed_wait_cb, NULL, &env);
        if (ts[i]) SetThreadpoolTimer(ts[i], &due, 0, 0);
        if (ws[i]) SetThreadpoolWait(ws[i], ev_wait, NULL);
    }
    CHECK(w0 != NULL && ts[3] != NULL && ws[3] != NULL, "create armed members gle=%lu", GetLastError());

    struct seh_node n = { 0, 0xE13C0001u };
    int caught = seh_call(call_close_members_cancel, g, &n);
    CHECK(caught == 1 && n.code == 0xE13C0001u, "armed SEH caught=%d code=%#lx", caught, (unsigned long)n.code);

    /* Signal wait event and wait past timer due time: disarmed timers/waits must not UAF or fire */
    SetEvent(ev_wait);
    WaitForSingleObject(ev_nap, 40);
    CHECK(g_spurious_timer_wait == 0, "spurious armed timer/wait fired=%ld", g_spurious_timer_wait);

    CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL);
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpoolCleanupGroup(g);

    /* Part 2: TerminateThread a thread running CloseThreadpoolCleanupGroupMembers with armed timers/waits */
    ResetEvent(ev_wait);
    g = CreateThreadpoolCleanupGroup();
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    for (int i = 0; i < 8; i++) {
        PTP_TIMER t = CreateThreadpoolTimer(armed_timer_cb, NULL, &env);
        PTP_WAIT w = CreateThreadpoolWait(armed_wait_cb, NULL, &env);
        if (t) SetThreadpoolTimer(t, &due, 0, 0);
        if (w) SetThreadpoolWait(w, ev_wait, NULL);
    }
    HANDLE ht = CreateThread(NULL, 0, close_members_exit_thread, g, 0, NULL);
    CHECK(ht != NULL, "CreateThread term gle=%lu", GetLastError());
    if (ht) {
        TerminateThread(ht, 0x43);
        WaitForSingleObject(ht, 2000);
        CloseHandle(ht);
    }
    SetEvent(ev_wait);
    WaitForSingleObject(ev_nap, 40);
    CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL);
    DestroyThreadpoolEnvironment(&env);
    CloseThreadpoolCleanupGroup(g);
    CloseThreadpool(pool);
    CloseHandle(ev_wait);
    CloseHandle(ev_nap);
}

/* ================================================================== H13C-2 (x64 NTB fiber park) */

#ifdef _WIN64
typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *nt_create_file_t)(
    HANDLE *, ACCESS_MASK, void *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);

static nt_create_file_t g_orig_nt_create;
static BYTE *g_fn_nt_create;
static BYTE g_saved_nt_create[16];
static size_t g_len_nt_create;
static WCHAR g_tmp_file[MAX_PATH];

static volatile LONG g_hook_mode; /* 0 = pass-through, 1 = switch to g_park_back, 2 = migrate/re-park, 4 = verify NTB host bridge */
static void *volatile g_park_back;
static void *volatile g_mig_back;
static volatile LONG g_hook_hits;
static volatile LONG g_ntb_fallback_seen;
static HMODULE g_self_exe;

static void check_ntb_bridge_unwinds_to_exe(void)
{
    CONTEXT ctx;
    RtlCaptureContext(&ctx);
    /* Unwind check_ntb_bridge_unwinds_to_exe -> hook_nt_create -> kb_ntcall -> Win32 caller (in g_self_exe).
     * When tt_ntb_fiber_parked leaks and exhausts the 256 KiB NTB host stack, tt_ntb_bridge falls back
     * to .Lntb_guest_fallback, so unwinding past kb_ntcall lands in host ELF (no RUNTIME_FUNCTION / not g_self_exe). */
    int saw_kb = 0, saw_exe = 0;
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    for (int step = 0; step < 8; step++) {
        DWORD64 base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
        if (!rf) break;
        if (base == (DWORD64)kb) saw_kb = 1;
        else if (saw_kb && base == (DWORD64)g_self_exe) { saw_exe = 1; break; }
        void *hd = NULL;
        DWORD64 est = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, rf, &ctx, &hd, &est, NULL);
        if (!ctx.Rip) break;
    }
    if (!saw_exe) InterlockedIncrement(&g_ntb_fallback_seen);
}

static NTSTATUS WINAPI hook_nt_create(
    HANDLE *fh, ACCESS_MASK acc, void *oa, void *iosb, LARGE_INTEGER *alloc,
    ULONG attr, ULONG share, ULONG disp, ULONG opts, void *ea, ULONG ealen)
{
    InterlockedIncrement(&g_hook_hits);
    LONG mode = g_hook_mode;
    if (mode == 1) {
        /* Suspend this fiber while holding a live tt_ntb_host_rec on the owning thread's NTB stack */
        SwitchToFiber(g_park_back);
    } else if (mode == 2) {
        /* First hop: suspend on T1 -> resume on T2 -> issue nested CreateFileW on T2 -> suspend on T2 */
        g_hook_mode = 3;
        SwitchToFiber(g_park_back);
        /* Now running on T2 while still holding T1's NTB frame! Issue nested CreateFileW on T2 */
        HANDLE h2 = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    } else if (mode == 3) {
        g_hook_mode = 0;
        SwitchToFiber(g_mig_back);
    } else if (mode == 4) {
        check_ntb_bridge_unwinds_to_exe();
    }
    return g_orig_nt_create(fh, acc, oa, iosb, alloc, attr, share, disp, opts, ea, ealen);
}

static size_t x64_head_len(const BYTE *p, size_t need)
{
    size_t n = 0;
    while (n < need) {
        const BYTE *q = p + n;
        if (q[0] == 0x4C && q[1] == 0x8B && q[2] == 0xD1) n += 3;
        else if (q[0] == 0x48 && q[1] == 0x8B && q[2] >= 0xC0) n += 3;
        else if (q[0] == 0x8B && q[1] >= 0xC0) n += 2;
        else if (q[0] == 0xB8) n += 5;
        else if (q[0] == 0x90) n += 1;
        else return 0;
    }
    return n;
}

static void x64_put_jmp(BYTE *at, const void *to)
{
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
}

static int install_nt_create_hook(BYTE **out_page)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew);
    ULONG_PTR hint = ((ULONG_PTR)nt + nth->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    BYTE *page = NULL;
    for (int i = 0; i < 4096 && !page; i++, hint += 0x10000)
        page = (BYTE *)VirtualAlloc((void *)hint, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!page) return 0;

    BYTE *fn = (BYTE *)GetProcAddress(nt, "NtCreateFile");
    if (!fn) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    size_t len = x64_head_len(fn, 6);
    if (!len) { VirtualFree(page, 0, MEM_RELEASE); return 0; }

    BYTE *tramp = page, *relay = page + 32;
    memcpy(tramp, fn, len);
    x64_put_jmp(tramp + len, fn + len);
    x64_put_jmp(relay, (const void *)hook_nt_create);

    int64_t rel = (int64_t)(uintptr_t)relay - (int64_t)((uintptr_t)fn + 6);
    if (rel < INT32_MIN || rel > INT32_MAX) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    int32_t r32 = (int32_t)rel;

    DWORD old = 0, tmp = 0;
    if (!VirtualProtect(fn, len, PAGE_EXECUTE_READWRITE, &old)) { VirtualFree(page, 0, MEM_RELEASE); return 0; }
    memcpy(g_saved_nt_create, fn, len);
    BYTE patch[16];
    memset(patch, 0x90, sizeof patch);
    patch[1] = 0xE9;
    memcpy(patch + 2, &r32, 4);
    memcpy(fn, patch, len);
    VirtualProtect(fn, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), fn, len);

    g_fn_nt_create = fn;
    g_len_nt_create = len;
    g_orig_nt_create = (nt_create_file_t)(void *)tramp;
    *out_page = page;
    return 1;
}

static void uninstall_nt_create_hook(BYTE *page)
{
    DWORD old = 0, tmp = 0;
    if (g_fn_nt_create && g_len_nt_create &&
        VirtualProtect(g_fn_nt_create, g_len_nt_create, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(g_fn_nt_create, g_saved_nt_create, g_len_nt_create);
        VirtualProtect(g_fn_nt_create, g_len_nt_create, old, &tmp);
        FlushInstructionCache(GetCurrentProcess(), g_fn_nt_create, g_len_nt_create);
    }
    if (page) VirtualFree(page, 0, MEM_RELEASE);
}

static void WINAPI ntb_park_fiber(void *arg)
{
    (void)arg;
    HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    SwitchToFiber(g_park_back);
}

/* Cross-thread deleter helper */
static HANDLE g_ev_del_req, g_ev_del_done;
static void *volatile g_fiber_to_del;
static volatile LONG g_del_stop;

static DWORD WINAPI cross_deleter_thread(void *arg)
{
    (void)arg;
    for (;;) {
        WaitForSingleObject(g_ev_del_req, INFINITE);
        if (g_del_stop) break;
        void *f = g_fiber_to_del;
        g_fiber_to_del = NULL;
        if (f) DeleteFiber(f);
        SetEvent(g_ev_del_done);
    }
    return 0;
}

/* Migration helper thread (resumes T1-parked fiber on T2, re-parks on T2, then verifies T2 NTB stack) */
static void *volatile g_mig_fiber;
static HANDLE g_ev_mig_parked, g_ev_mig_deleted;

static DWORD WINAPI migrate_thread(void *arg)
{
    (void)arg;
    void *t2_main = ConvertThreadToFiber(NULL);
    if (!t2_main) return 1;
    g_mig_back = t2_main;
    /* Resume g_mig_fiber on T2: it holds T1's NTB frame and will park a new NTB frame on T2 */
    SwitchToFiber(g_mig_fiber);
    SetEvent(g_ev_mig_parked);
    WaitForSingleObject(g_ev_mig_deleted, 2000);
    /* Reclaim cross-park via SwitchToFiber/ConvertFiberToThread and stress T2's NTB stack */
    ConvertFiberToThread();
    for (int i = 0; i < 300; i++) {
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return 2;
        CloseHandle(h);
    }
    return 0;
}

static void test_h13c2_fiber_ntb_delete(void)
{
    WCHAR tmpdir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW gle=%lu", GetLastError());
    swprintf(g_tmp_file, MAX_PATH, L"%sh13c2_ntb_%lu.tmp", tmpdir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(g_tmp_file, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file gle=%lu", GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;
    CloseHandle(hf);

    BYTE *page = NULL;
    CHECK(install_nt_create_hook(&page), "install_nt_create_hook failed");
    if (!page) { DeleteFileW(g_tmp_file); return; }

    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber gle=%lu", GetLastError());
    if (!main_fib) { uninstall_nt_create_hook(page); DeleteFileW(g_tmp_file); return; }
    g_park_back = main_fib;

    /* 2A: Same-thread DeleteFiber of NTB-parked fiber x 600 (256 KiB NTB stack exhausts into .Lntb_guest_fallback if leaked) */
    g_self_exe = GetModuleHandleW(NULL);
    g_ntb_fallback_seen = 0;
    g_hook_hits = 0;
    g_hook_mode = 1;
    for (int i = 0; i < 600; i++) {
        void *f = CreateFiber(0, ntb_park_fiber, NULL);
        CHECK(f != NULL, "CreateFiber 2A iter=%d gle=%lu", i, GetLastError());
        if (!f) break;
        SwitchToFiber(f);
        DeleteFiber(f);
    }
    g_hook_mode = 4;
    {
        HANDLE hv = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hv != INVALID_HANDLE_VALUE, "2A verify CreateFileW gle=%lu", GetLastError());
        if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
    }
    g_hook_mode = 0;
    CHECK(g_hook_hits >= 601 && g_ntb_fallback_seen == 0,
          "2A NTB stack exhausted (hits=%ld, fallback=%ld)", g_hook_hits, g_ntb_fallback_seen);

    /* 2B: Cross-thread DeleteFiber of NTB-parked fiber x 400 */
    g_ev_del_req = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_del_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_del_stop = 0;
    HANDLE hdel = CreateThread(NULL, 0, cross_deleter_thread, NULL, 0, NULL);
    CHECK(hdel != NULL, "CreateThread deleter gle=%lu", GetLastError());
    if (hdel) {
        g_ntb_fallback_seen = 0;
        g_hook_mode = 1;
        for (int i = 0; i < 400; i++) {
            void *f = CreateFiber(0, ntb_park_fiber, NULL);
            CHECK(f != NULL, "CreateFiber 2B iter=%d gle=%lu", i, GetLastError());
            if (!f) break;
            SwitchToFiber(f);
            g_fiber_to_del = f;
            SetEvent(g_ev_del_req);
            CHECK(WaitForSingleObject(g_ev_del_done, 2000) == WAIT_OBJECT_0, "deleter timeout iter=%d", i);
        }
        g_hook_mode = 4;
        {
            HANDLE hv = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hv != INVALID_HANDLE_VALUE, "2B verify CreateFileW gle=%lu", GetLastError());
            if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
        }
        g_hook_mode = 0;
        CHECK(g_ntb_fallback_seen == 0, "2B cross-thread NTB stack exhausted (fallback=%ld)", g_ntb_fallback_seen);
        g_del_stop = 1;
        SetEvent(g_ev_del_req);
        WaitForSingleObject(hdel, 2000);
        CloseHandle(hdel);
    }
    CloseHandle(g_ev_del_req);
    CloseHandle(g_ev_del_done);

    /* 2C: Migrated fiber parked on T1, resumed & re-parked on T2, deleted by T1 */
    g_ev_mig_parked = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_mig_deleted = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_mig_fiber = CreateFiber(0, ntb_park_fiber, NULL);
    CHECK(g_mig_fiber != NULL, "CreateFiber 2C gle=%lu", GetLastError());
    if (g_mig_fiber) {
        g_hook_mode = 2;
        SwitchToFiber(g_mig_fiber); /* parks on T1 */
        HANDLE hmig = CreateThread(NULL, 0, migrate_thread, NULL, 0, NULL);
        CHECK(hmig != NULL, "CreateThread migrate gle=%lu", GetLastError());
        if (hmig) {
            CHECK(WaitForSingleObject(g_ev_mig_parked, 2000) == WAIT_OBJECT_0, "mig parked timeout");
            DeleteFiber(g_mig_fiber);
            SetEvent(g_ev_mig_deleted);
            DWORD ec = 99;
            CHECK(WaitForSingleObject(hmig, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(hmig, &ec) && ec == 0,
                  "migrate_thread ec=%lu", (unsigned long)ec);
            CloseHandle(hmig);
        }
    }
    CloseHandle(g_ev_mig_parked);
    CloseHandle(g_ev_mig_deleted);

    CHECK(ConvertFiberToThread(), "ConvertFiberToThread gle=%lu", GetLastError());

    /* Verify normal hooked CreateFileW calls still succeed on T1 */
    g_hook_mode = 0;
    for (int i = 0; i < 64; i++) {
        HANDLE h = CreateFileW(g_tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "post-test CreateFileW iter=%d gle=%lu", i, GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    uninstall_nt_create_hook(page);
    DeleteFileW(g_tmp_file);
}
#endif

int main(void)
{
    g_nt_term_thread = (nt_term_thread_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread");
    CHECK(g_nt_term_thread != NULL, "GetProcAddress(NtTerminateThread)");
    if (!g_nt_term_thread) return 1;
    g_ev_fin_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_work_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_work_in = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_work_done = CreateEventW(NULL, TRUE, FALSE, NULL);

    test_h13c1_fin_work_exit();
    test_h13c1_fin_timer_exit();
    test_h13c1_fin_timer_disassoc_exit();
    test_h13c1_fin_dll_last();
    test_h13c1_cancel_cb_unwind();
    test_h13c1_armed_timer_wait_unwind();
#ifdef _WIN64
    test_h13c2_fiber_ntb_delete();
#endif

    CloseHandle(g_ev_fin_entered);
    CloseHandle(g_ev_work_go);
    CloseHandle(g_ev_work_in);
    CloseHandle(g_ev_work_done);

    if (g_fails) {
        printf("TEST_H13_W3A_TP_FIBER_1440 FAILED (%ld)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W3A_TP_FIBER_1440 OK\n");
    return 0;
}
