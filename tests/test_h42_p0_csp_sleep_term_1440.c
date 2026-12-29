/*
 * Regression test for:
 *  - H42-CSP-01 [P0] (src/process_suspend.cpp, src/process_thread.cpp):
 *    1) 320 iterations (> 256) of SuspendThread on a sleeping WaitForSingleObject
 *       thread (TT_SUSP_IN_SLEEP) followed by TerminateThread: verifies asleep[]
 *       never leaks, tt_stopped_stack_free() frees stacks, and exit codes match.
 *    2) SuspendThread + TerminateThread on a thread sleeping in wait_core() while
 *       holding an at_end=true UnwindUndo (DeleteTimerQueueEx(..., INVALID_HANDLE_VALUE)),
 *       verifying tt_undo_thread_ended() runs cleanly with no deadlock.
 *    3) 264 concurrently sleeping & suspended threads (> 256, dynamic asleep[] growth):
 *       verifies double-SuspendThread + ResumeThread, GetThreadContext promotion,
 *       and TerminateThread on asleep threads all complete cleanly.
 *    4) ExitProcess with multiple suspended sleeping threads in a child process:
 *       verifies terminate_other_threads() promotes asleep threads and exits cleanly
 *       with the requested exit code (no watchdog hang).
 *  - H44-DLK-01 [P1] (src/process.cpp):
 *    CreateThread() with non-NULL SECURITY_ATTRIBUTES (hold_for_sd == true) under
 *    intense concurrent SuspendThread/ResumeThread on the creator thread: verifies
 *    no ABBA deadlock or 250ms stalls against suspend_lock.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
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

typedef struct {
    HANDLE ready_ev;
    HANDLE block_ev;
} sleep_arg_t;

static DWORD WINAPI sleeper_thread(LPVOID p)
{
    sleep_arg_t *a = (sleep_arg_t *)p;
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->block_ev, INFINITE);
    return 0;
}

/* ---- Test 1: 320x SuspendThread on sleeping thread + TerminateThread ---- */
static void test_sleep_suspend_terminate_320(void)
{
    HANDLE ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ready_ev && block_ev, "CreateEvent failed");
    if (!ready_ev || !block_ev) return;

    sleep_arg_t arg = { ready_ev, block_ev };
    for (DWORD i = 0; i < 320; i++) {
        HANDLE th = CreateThread(NULL, 64 * 1024, sleeper_thread, &arg,
                                 STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(th != NULL, "iter %lu: CreateThread failed err=%lu", (unsigned long)i, GetLastError());
        if (!th) break;
        DWORD wr = WaitForSingleObject(ready_ev, 5000);
        CHECK(wr == WAIT_OBJECT_0, "iter %lu: ready_ev wr=%lu", (unsigned long)i, (unsigned long)wr);
        /* Give the worker a brief moment to enter wait_core (TT_SLEEP_STOPPABLE) */
        if ((i & 7u) == 0) Sleep(1); else SwitchToThread();
        DWORD prev = SuspendThread(th);
        CHECK(prev == 0, "iter %lu: SuspendThread prev=%lu err=%lu", (unsigned long)i, (unsigned long)prev, GetLastError());
        DWORD code = 0xCAFE0000u + i;
        BOOL tr = TerminateThread(th, code);
        CHECK(tr, "iter %lu: TerminateThread failed err=%lu", (unsigned long)i, GetLastError());
        wr = WaitForSingleObject(th, 5000);
        CHECK(wr == WAIT_OBJECT_0, "iter %lu: join wr=%lu", (unsigned long)i, (unsigned long)wr);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(th, &ec) && ec == code,
              "iter %lu: exit code=%#lx want=%#lx", (unsigned long)i, (unsigned long)ec, (unsigned long)code);
        CloseHandle(th);
    }

    CloseHandle(ready_ev);
    CloseHandle(block_ev);
}

/* ---- Test 2: SuspendThread + TerminateThread while holding at_end=true UnwindUndo ---- */
typedef struct {
    HANDLE cb_started;
    HANDLE cb_release;
    HANDLE del_ready;
    HANDLE tq;
} tq_test_t;

static VOID CALLBACK tq_blocking_cb(PVOID p, BOOLEAN fired)
{
    (void)fired;
    tq_test_t *st = (tq_test_t *)p;
    SetEvent(st->cb_started);
    WaitForSingleObject(st->cb_release, 10000);
}

static DWORD WINAPI tq_deleter_thread(LPVOID p)
{
    tq_test_t *st = (tq_test_t *)p;
    SetEvent(st->del_ready);
    /* Pushes tq_wait_undo (at_end=true UnwindUndo) and sleeps in wait_core() */
    DeleteTimerQueueEx(st->tq, INVALID_HANDLE_VALUE);
    return 0;
}

static void test_sleep_term_at_end_undo(void)
{
    for (int round = 0; round < 8; round++) {
        tq_test_t st = { 0 };
        st.cb_started = CreateEventW(NULL, TRUE, FALSE, NULL);
        st.cb_release = CreateEventW(NULL, TRUE, FALSE, NULL);
        st.del_ready  = CreateEventW(NULL, TRUE, FALSE, NULL);
        st.tq         = CreateTimerQueue();
        CHECK(st.cb_started && st.cb_release && st.del_ready && st.tq, "round %d setup failed", round);
        if (!st.cb_started || !st.cb_release || !st.del_ready || !st.tq) break;

        HANDLE timer = NULL;
        BOOL ok = CreateTimerQueueTimer(&timer, st.tq, tq_blocking_cb, &st, 0, 0, WT_EXECUTEDEFAULT);
        CHECK(ok && timer != NULL, "round %d CreateTimerQueueTimer failed", round);
        CHECK(WaitForSingleObject(st.cb_started, 5000) == WAIT_OBJECT_0, "round %d cb_started timeout", round);

        HANDLE del = CreateThread(NULL, 64 * 1024, tq_deleter_thread, &st,
                                  STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(del != NULL, "round %d CreateThread del failed", round);
        if (del) {
            CHECK(WaitForSingleObject(st.del_ready, 5000) == WAIT_OBJECT_0, "round %d del_ready timeout", round);
            Sleep(10);
            DWORD prev = SuspendThread(del);
            CHECK(prev == 0, "round %d SuspendThread prev=%lu", round, (unsigned long)prev);
            CHECK(TerminateThread(del, 0x51EE0000u + (DWORD)round), "round %d TerminateThread failed", round);
            CHECK(WaitForSingleObject(del, 5000) == WAIT_OBJECT_0, "round %d del join timeout", round);
            CloseHandle(del);
        }

        /* Release callback and verify pool/timers finish cleanly without deadlock */
        SetEvent(st.cb_release);
        Sleep(10);
        CloseHandle(st.cb_started);
        CloseHandle(st.cb_release);
        CloseHandle(st.del_ready);
    }
}

/* ---- Test 3: 264 (> 256) concurrently asleep-suspended threads ---- */
typedef struct {
    volatile LONG *ready_cnt;
    HANDLE block_ev;
} bulk_arg_t;

static DWORD WINAPI bulk_sleeper(LPVOID p)
{
    bulk_arg_t *a = (bulk_arg_t *)p;
    InterlockedIncrement(a->ready_cnt);
    WaitForSingleObject(a->block_ev, INFINITE);
    return 77;
}

static void test_asleep_grow_past_256(void)
{
    enum { N = 264 };
    HANDLE th[N];
    memset(th, 0, sizeof th);
    volatile LONG ready_cnt = 0;
    HANDLE block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(block_ev != NULL, "bulk CreateEvent failed");
    if (!block_ev) return;

    bulk_arg_t arg = { &ready_cnt, block_ev };
    int created = 0;
    for (int i = 0; i < N; i++) {
        th[i] = CreateThread(NULL, 64 * 1024, bulk_sleeper, &arg,
                             STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!th[i]) break;
        created++;
    }
    CHECK(created == N, "bulk created %d/%d threads err=%lu", created, N, GetLastError());

    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&ready_cnt, 0, 0) < created && GetTickCount() - t0 < 10000)
        Sleep(1);
    CHECK(InterlockedCompareExchange(&ready_cnt, 0, 0) == created,
          "bulk ready %ld/%d", (long)ready_cnt, created);
    Sleep(20);

    /* Suspend all 264 sleeping threads concurrently -> grows asleep[] past 256 */
    for (int i = 0; i < created; i++) {
        DWORD prev = SuspendThread(th[i]);
        CHECK(prev == 0, "bulk[%d] SuspendThread #1 prev=%lu", i, (unsigned long)prev);
    }

    /* Double-suspend + single-resume on first 16 (promotes from asleep[] and resets wake_sleeping) */
    for (int i = 0; i < 16 && i < created; i++) {
        DWORD p2 = SuspendThread(th[i]);
        CHECK(p2 == 1, "bulk[%d] SuspendThread #2 prev=%lu", i, (unsigned long)p2);
        DWORD r1 = ResumeThread(th[i]);
        CHECK(r1 == 2, "bulk[%d] ResumeThread #1 prev=%lu", i, (unsigned long)r1);
    }

    /* GetThreadContext on threads 16..31 (asleep_to_handler promotion) */
    for (int i = 16; i < 32 && i < created; i++) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(th[i], &ctx), "bulk[%d] GetThreadContext err=%lu", i, GetLastError());
    }

    /* Terminate half of the threads (including entries > 256) directly while suspended */
    for (int i = created / 2; i < created; i++) {
        CHECK(TerminateThread(th[i], 0xBEEF0000u + (DWORD)i),
              "bulk[%d] TerminateThread err=%lu", i, GetLastError());
    }
    for (int i = created / 2; i < created; i++) {
        CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "bulk[%d] term join timeout", i);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(th[i], &ec) && ec == 0xBEEF0000u + (DWORD)i,
              "bulk[%d] term ec=%#lx", i, (unsigned long)ec);
        CloseHandle(th[i]);
        th[i] = NULL;
    }

    /* Resume the remaining half and wake them cleanly via block_ev */
    SetEvent(block_ev);
    for (int i = 0; i < created / 2; i++) {
        DWORD prev = ResumeThread(th[i]);
        CHECK(prev == 1, "bulk[%d] ResumeThread prev=%lu", i, (unsigned long)prev);
    }
    for (int i = 0; i < created / 2; i++) {
        CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "bulk[%d] resume join timeout", i);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(th[i], &ec) && ec == 77, "bulk[%d] resume ec=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
    CloseHandle(block_ev);
}

/* ---- Test 4: ExitProcess with suspended sleeping threads in child process ---- */
static int run_child_exit(void)
{
    enum { N = 8 };
    volatile LONG ready_cnt = 0;
    HANDLE block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    bulk_arg_t arg = { &ready_cnt, block_ev };
    HANDLE th[N];
    for (int i = 0; i < N; i++)
        th[i] = CreateThread(NULL, 64 * 1024, bulk_sleeper, &arg, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&ready_cnt, 0, 0) < N && GetTickCount() - t0 < 5000)
        Sleep(1);
    Sleep(15);
    for (int i = 0; i < N; i++)
        if (th[i]) SuspendThread(th[i]);
    ExitProcess(42);
    return 1;
}

static void test_exit_process_with_asleep_threads(void)
{
    WCHAR exe[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(len > 0 && len < MAX_PATH, "GetModuleFileNameW failed");
    if (!len || len >= MAX_PATH) return;

    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child-exit", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW child failed err=%lu", GetLastError());
    if (!ok) return;

    DWORD t0 = GetTickCount();
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD dt = GetTickCount() - t0;
    CHECK(wr == WAIT_OBJECT_0, "child ExitProcess timed out wr=%lu dt=%lums", (unsigned long)wr, (unsigned long)dt);
    DWORD ec = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 42,
          "child exit code=%lu want=42", (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- Test 5 (H44-DLK-01): CreateThread(sa != NULL) under concurrent Suspend/Resume ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG suspends;
    HANDLE target_thread;
} sd_harass_t;

static DWORD WINAPI noop_child(LPVOID p)
{
    (void)p;
    return 123;
}

static DWORD WINAPI creator_sd_thread(LPVOID p)
{
    volatile LONG *created_out = (volatile LONG *)p;
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = &sd;
    sa.bInheritHandle = FALSE;

    for (int i = 0; i < 160; i++) {
        DWORD tid = 0;
        HANDLE h = CreateThread(&sa, 64 * 1024, noop_child, NULL,
                                STACK_SIZE_PARAM_IS_A_RESERVATION, &tid);
        CHECK(h != NULL && tid != 0, "sd CreateThread[%d] failed err=%lu", i, GetLastError());
        if (h) {
            CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "sd child[%d] join timeout", i);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(h, &ec) && ec == 123, "sd child[%d] ec=%lu", i, (unsigned long)ec);
            CloseHandle(h);
            InterlockedIncrement(created_out);
        }
    }
    return 0;
}

static DWORD WINAPI harasser_thread(LPVOID p)
{
    sd_harass_t *h = (sd_harass_t *)p;
    DWORD n = 0;
    while (!InterlockedCompareExchange(&h->stop, 0, 0)) {
        DWORD t0 = GetTickCount();
        DWORD prev = SuspendThread(h->target_thread);
        DWORD dt = GetTickCount() - t0;
        if (prev != (DWORD)-1) {
            CHECK(dt < 200, "H44-DLK-01 SuspendThread stalled %lums (>= 200ms ABBA inversion)", (unsigned long)dt);
            InterlockedIncrement(&h->suspends);
            ResumeThread(h->target_thread);
        }
        if ((++n & 7u) == 0) Sleep(1);
        else SwitchToThread();
    }
    return 0;
}

static void test_h44_dlk01_sd_create_under_suspend(void)
{
    volatile LONG created = 0;
    HANDLE creator = CreateThread(NULL, 0, creator_sd_thread, (LPVOID)&created, CREATE_SUSPENDED, NULL);
    CHECK(creator != NULL, "CreateThread creator failed");
    if (!creator) return;

    sd_harass_t hs = { 0, 0, creator };
    HANDLE harasser = CreateThread(NULL, 0, harasser_thread, &hs, 0, NULL);
    CHECK(harasser != NULL, "CreateThread harasser failed");
    ResumeThread(creator);

    DWORD t0 = GetTickCount();
    DWORD wr = WaitForSingleObject(creator, 10000);
    DWORD dt = GetTickCount() - t0;
    InterlockedExchange(&hs.stop, 1);
    if (harasser) {
        CHECK(WaitForSingleObject(harasser, 5000) == WAIT_OBJECT_0, "harasser join timeout");
        CloseHandle(harasser);
    }
    CHECK(wr == WAIT_OBJECT_0, "H44-DLK-01 creator hung (wr=%lu dt=%lums created=%ld suspends=%ld)",
          (unsigned long)wr, (unsigned long)dt, (long)created, (long)hs.suspends);
    CHECK(created == 160, "H44-DLK-01 created=%ld want=160", (long)created);
    CHECK(hs.suspends > 0, "H44-DLK-01 harasser got 0 suspends");
    CloseHandle(creator);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child-exit") == 0)
        return run_child_exit();

    test_sleep_suspend_terminate_320();
    test_sleep_term_at_end_undo();
    test_asleep_grow_past_256();
    test_exit_process_with_asleep_threads();
    test_h44_dlk01_sd_create_under_suspend();

    if (g_fails) {
        printf("TEST_H42_P0_CSP_SLEEP_TERM_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H42_P0_CSP_SLEEP_TERM_1440 OK\n");
    return 0;
}
