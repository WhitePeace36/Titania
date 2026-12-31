/*
 * Strafe-judder P1 pure scheduler-independent sync/futex/spin/named-object regression test:
 *   1. T-3:         wait_deadline_expired (sync.cpp) & obj_deadline_expired (ntdll_obj.cpp):
 *                   short QPC shortfall spins cleanly without early return (QPC/GTC64 monotonicity)
 *                   across Sleep, NtDelayExecution, WaitForSingleObject, WaitOnAddress,
 *                   SleepConditionVariableSRW, NtWaitForAlertByThreadId, NtWaitForKeyedEvent.
 *   2. SJ-SCHED-3:  Per-object direct-mapped TLS adaptive spin cache keyed by objs[0]:
 *                   long >20us waits on one object never poison tight handoff objects on the same thread.
 *   3. SJ-SCHED-4:  Single-process named mutexes/events skip /proc probes, 100ms POLL_MUTEX, and
 *                   relay wakeups (local abandon still works); cross-process 1->2 transition on a
 *                   pre-blocked WaitAll waiter arms POLL_MUTEX and detects dead owner (WAIT_ABANDONED_0);
 *                   cross-process event/pulse ping-pong + local wakes stay lossless when tm_pad > 1.
 *   4. SJ-SCHED-6:  Per-thread cached sync_multi_refs: concurrent WaitForMultipleObjects /
 *                   NtWaitForMultipleObjects, nested APC multi-wait, short-lived thread churn,
 *                   and TerminateThread unwind cleanup.
 *   5. ABI parity:  x86_64 XMM6-15 callee-saved preservation on hot sync paths.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pfn_NtDelayExecution)(BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pfn_NtWaitForMultipleObjects)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pfn_NtWaitForAlertByThreadId)(PVOID, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pfn_NtCreateKeyedEvent)(PHANDLE, ACCESS_MASK, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtWaitForKeyedEvent)(HANDLE, PVOID, BOOLEAN, const LARGE_INTEGER *);
typedef BOOL (WINAPI *pfn_WaitOnAddress)(volatile VOID *, PVOID, SIZE_T, DWORD);
typedef VOID (WINAPI *pfn_WakeByAddressSingle)(PVOID);

static pfn_NtDelayExecution pNtDelayExecution;
static pfn_NtWaitForMultipleObjects pNtWaitForMultipleObjects;
static pfn_NtWaitForAlertByThreadId pNtWaitForAlertByThreadId;
static pfn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static pfn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static pfn_WaitOnAddress pWaitOnAddress;
static pfn_WakeByAddressSingle pWakeByAddressSingle;

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

static uint64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (uint64_t)li.QuadPart;
}

static uint64_t qpc_freq(void)
{
    LARGE_INTEGER li;
    QueryPerformanceFrequency(&li);
    return (uint64_t)li.QuadPart;
}

/* ---------------- 1. T-3: QPC deadline short-spin & monotonicity ---------------- */
static void test_t3_deadlines(void)
{
    uint64_t freq = qpc_freq();
    CHECK(freq > 0, "QPF > 0");
    uint64_t ticks_1ms = freq / 1000ULL;

    /* Sleep(1) and NtDelayExecution sub-ms / 1ms */
    for (int i = 0; i < 12; i++) {
        uint64_t q0 = qpc_now();
        ULONGLONG t0 = GetTickCount64();
        Sleep(1);
        uint64_t q1 = qpc_now();
        ULONGLONG t1 = GetTickCount64();
        CHECK(q1 >= q0 + ticks_1ms, "Sleep(1) iter %d early QPC: dq=%llu need=%llu",
              i, (unsigned long long)(q1 - q0), (unsigned long long)ticks_1ms);
        CHECK(t1 >= t0 + 1, "Sleep(1) iter %d early GTC64: dt=%llu", i, (unsigned long long)(t1 - t0));
    }

    if (pNtDelayExecution) {
        const int64_t spans_100ns[] = { 100, 1000, 5000, 10000 }; /* 10us, 100us, 500us, 1ms */
        for (int s = 0; s < 4; s++) {
            uint64_t need = (uint64_t)spans_100ns[s] * freq / 10000000ULL;
            for (int i = 0; i < 8; i++) {
                LARGE_INTEGER rel;
                rel.QuadPart = -spans_100ns[s];
                uint64_t q0 = qpc_now();
                NTSTATUS st = pNtDelayExecution(FALSE, &rel);
                uint64_t q1 = qpc_now();
                CHECK(st == 0, "NtDelayExecution(%lld) st=0x%lx", (long long)spans_100ns[s], (unsigned long)st);
                CHECK(q1 >= q0 + need, "NtDelayExecution(%lld) iter %d early: dq=%llu need=%llu",
                      (long long)spans_100ns[s], i, (unsigned long long)(q1 - q0), (unsigned long long)need);
            }
        }
    }

    /* WaitForSingleObject(unsignaled, 1) */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");
    for (int i = 0; i < 10; i++) {
        uint64_t q0 = qpc_now();
        DWORD r = WaitForSingleObject(ev, 1);
        uint64_t q1 = qpc_now();
        CHECK(r == WAIT_TIMEOUT, "WFSO(1) r=%lu", (unsigned long)r);
        CHECK(q1 >= q0 + ticks_1ms, "WFSO(1) iter %d early: dq=%llu need=%llu",
              i, (unsigned long long)(q1 - q0), (unsigned long long)ticks_1ms);
    }
    CloseHandle(ev);

    /* WaitOnAddress(1ms timeout) */
    if (pWaitOnAddress) {
        volatile LONG val = 42;
        LONG cmp = 42;
        for (int i = 0; i < 8; i++) {
            uint64_t q0 = qpc_now();
            BOOL ok = pWaitOnAddress(&val, &cmp, sizeof(val), 1);
            DWORD gle = GetLastError();
            uint64_t q1 = qpc_now();
            CHECK(!ok && gle == ERROR_TIMEOUT, "WaitOnAddress(1) ok=%d gle=%lu", (int)ok, (unsigned long)gle);
            CHECK(q1 >= q0 + ticks_1ms, "WaitOnAddress(1) iter %d early: dq=%llu", i, (unsigned long long)(q1 - q0));
        }
    }

    /* SleepConditionVariableSRW(1ms timeout) */
    {
        SRWLOCK srw = SRWLOCK_INIT;
        CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
        AcquireSRWLockExclusive(&srw);
        for (int i = 0; i < 8; i++) {
            uint64_t q0 = qpc_now();
            BOOL ok = SleepConditionVariableSRW(&cv, &srw, 1, 0);
            DWORD gle = GetLastError();
            uint64_t q1 = qpc_now();
            CHECK(!ok && gle == ERROR_TIMEOUT, "SleepCVSRW(1) ok=%d gle=%lu", (int)ok, (unsigned long)gle);
            CHECK(q1 >= q0 + ticks_1ms, "SleepCVSRW(1) iter %d early: dq=%llu", i, (unsigned long long)(q1 - q0));
        }
        ReleaseSRWLockExclusive(&srw);
    }

    /* NtWaitForAlertByThreadId & NtWaitForKeyedEvent (ntdll_obj.cpp obj_deadline_expired) */
    if (pNtWaitForAlertByThreadId) {
        int addr = 0;
        for (int i = 0; i < 8; i++) {
            LARGE_INTEGER rel;
            rel.QuadPart = -10000; /* 1ms */
            uint64_t q0 = qpc_now();
            NTSTATUS st = pNtWaitForAlertByThreadId(&addr, &rel);
            uint64_t q1 = qpc_now();
            CHECK(st == 0x102 /* STATUS_TIMEOUT */, "NtWaitForAlertByThreadId st=0x%lx", (unsigned long)st);
            CHECK(q1 >= q0 + ticks_1ms, "NtWaitForAlertByThreadId iter %d early: dq=%llu", i, (unsigned long long)(q1 - q0));
        }
    }
    if (pNtCreateKeyedEvent && pNtWaitForKeyedEvent) {
        HANDLE ke = NULL;
        NTSTATUS st = pNtCreateKeyedEvent(&ke, 0x001F0003u, NULL, 0);
        CHECK(st == 0 && ke != NULL, "NtCreateKeyedEvent st=0x%lx", (unsigned long)st);
        if (ke) {
            int key = 0;
            for (int i = 0; i < 8; i++) {
                LARGE_INTEGER rel;
                rel.QuadPart = -10000; /* 1ms */
                uint64_t q0 = qpc_now();
                st = pNtWaitForKeyedEvent(ke, &key, FALSE, &rel);
                uint64_t q1 = qpc_now();
                CHECK(st == 0x102 /* STATUS_TIMEOUT */, "NtWaitForKeyedEvent st=0x%lx", (unsigned long)st);
                CHECK(q1 >= q0 + ticks_1ms, "NtWaitForKeyedEvent iter %d early: dq=%llu", i, (unsigned long long)(q1 - q0));
            }
            CloseHandle(ke);
        }
    }
}

/* ---------------- 2. SJ-SCHED-3: Per-object TLS spin cache ---------------- */
typedef struct SpinPingCtx {
    HANDLE ping;
    HANDLE pong;
    volatile LONG stop;
} SpinPingCtx;

static DWORD WINAPI spin_ping_worker(LPVOID arg)
{
    SpinPingCtx *c = (SpinPingCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD r = WaitForSingleObject(c->ping, 2000);
        if (r != WAIT_OBJECT_0) break;
        if (InterlockedCompareExchange(&c->stop, 0, 0)) break;
        SetEvent(c->pong);
    }
    return 0;
}

static void test_sj_sched3_spin_cache(void)
{
    HANDLE e_long = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ping = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE pong = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(e_long && ping && pong, "CreateEvent for spin cache");

    SpinPingCtx ctx = { ping, pong, 0 };
    HANDLE th = CreateThread(NULL, 0, spin_ping_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread spin_ping_worker");

    /* Interleave long waits on e_long (saturating e_long's slot to misses=3) with tight handoffs on pong */
    for (int i = 0; i < 32; i++) {
        DWORD r0 = WaitForSingleObject(e_long, 1);
        CHECK(r0 == WAIT_TIMEOUT, "e_long iter %d r=%lu", i, (unsigned long)r0);
        SetEvent(ping);
        DWORD r1 = WaitForSingleObject(pong, 5000);
        CHECK(r1 == WAIT_OBJECT_0, "pong iter %d r=%lu", i, (unsigned long)r1);
    }

    /* Exercise > 16 distinct objects to cover direct-mapped TLS slot replacement */
    HANDLE extra[24];
    for (int i = 0; i < 24; i++) {
        extra[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(extra[i] != NULL, "extra[%d]", i);
    }
    for (int i = 0; i < 24; i++) {
        LARGE_INTEGER rel;
        rel.QuadPart = -100; /* 10us */
        DWORD r = WaitForSingleObject(extra[i], 1);
        CHECK(r == WAIT_TIMEOUT, "extra[%d] r=%lu", i, (unsigned long)r);
        (void)rel;
    }
    for (int i = 0; i < 24; i++) CloseHandle(extra[i]);

    InterlockedExchange(&ctx.stop, 1);
    SetEvent(ping);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join spin_ping_worker");
    CloseHandle(th);
    CloseHandle(e_long);
    CloseHandle(ping);
    CloseHandle(pong);
}

/* ---------------- 3. SJ-SCHED-4: Single-process & cross-process named sync ---------------- */
typedef struct LocalAbandonCtx {
    HANDLE mx;
    HANDLE held;
    HANDLE go_exit;
} LocalAbandonCtx;

static DWORD WINAPI local_abandon_thread(LPVOID arg)
{
    LocalAbandonCtx *c = (LocalAbandonCtx *)arg;
    DWORD r = WaitForSingleObject(c->mx, 5000);
    if (r != WAIT_OBJECT_0) return 1;
    SetEvent(c->held);
    WaitForSingleObject(c->go_exit, 5000);
    /* Exit thread WITHOUT releasing mutex -> local abandon_mutexes() must wake waiter */
    return 0;
}

typedef struct WaitAllCtx {
    HANDLE objs[2];
    DWORD res;
} WaitAllCtx;

static DWORD WINAPI wait_all_thread(LPVOID arg)
{
    WaitAllCtx *c = (WaitAllCtx *)arg;
    c->res = WaitForMultipleObjects(2, c->objs, TRUE, 10000);
    if (c->res == WAIT_OBJECT_0 || c->res == WAIT_ABANDONED_0)
        ReleaseMutex(c->objs[0]);
    return 0;
}

static HANDLE spawn_self(const char *argline)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof(exe));
    if (!n || n >= sizeof(exe)) return NULL;
    char cmd[MAX_PATH + 128];
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, argline);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static void test_sj_sched4_named_sync(void)
{
    DWORD pid = GetCurrentProcessId();
    char nm_loc[64], nm_x[64], ne_rdy[64], ne_lck[64], ne_p2c[64], ne_c2p[64], ne_pls[64];
    snprintf(nm_loc, sizeof(nm_loc), "TitaniaSJ4LocM_%lu", (unsigned long)pid);
    snprintf(nm_x,   sizeof(nm_x),   "TitaniaSJ4XM_%lu",   (unsigned long)pid);
    snprintf(ne_rdy, sizeof(ne_rdy), "TitaniaSJ4Rdy_%lu",  (unsigned long)pid);
    snprintf(ne_lck, sizeof(ne_lck), "TitaniaSJ4Lck_%lu",  (unsigned long)pid);
    snprintf(ne_p2c, sizeof(ne_p2c), "TitaniaSJ4P2C_%lu",  (unsigned long)pid);
    snprintf(ne_c2p, sizeof(ne_c2p), "TitaniaSJ4C2P_%lu",  (unsigned long)pid);
    snprintf(ne_pls, sizeof(ne_pls), "TitaniaSJ4Pls_%lu",  (unsigned long)pid);

    /* 3a. Single-process named mutex: rapid acquire/release + local thread exit abandonment */
    {
        HANDLE mx = CreateMutexA(NULL, FALSE, nm_loc);
        HANDLE held = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE go_exit = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(mx && held && go_exit, "single-proc named mutex setup");
        for (int i = 0; i < 100; i++) {
            CHECK(WaitForSingleObject(mx, 1000) == WAIT_OBJECT_0, "loc mx acq %d", i);
            CHECK(ReleaseMutex(mx), "loc mx rel %d", i);
        }
        LocalAbandonCtx ac = { mx, held, go_exit };
        HANDLE th = CreateThread(NULL, 0, local_abandon_thread, &ac, 0, NULL);
        CHECK(th != NULL, "local_abandon_thread");
        CHECK(WaitForSingleObject(held, 5000) == WAIT_OBJECT_0, "local_abandon held");
        /* Confirm immediate poll sees timeout (obj_maybe_signaled fast check when tm_pad==1) */
        CHECK(WaitForSingleObject(mx, 0) == WAIT_TIMEOUT, "loc mx owned immediate timeout");
        SetEvent(go_exit);
        DWORD r = WaitForSingleObject(mx, 5000);
        CHECK(r == WAIT_ABANDONED_0, "local named mutex abandon expected WAIT_ABANDONED_0 got %lu", (unsigned long)r);
        if (r == WAIT_OBJECT_0 || r == WAIT_ABANDONED_0) ReleaseMutex(mx);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join local_abandon_thread");
        CloseHandle(th);
        CloseHandle(go_exit);
        CloseHandle(held);
        CloseHandle(mx);
    }

    /* 3b. Cross-process 1->2 transition on pre-blocked WaitAll waiter + hard child termination */
    {
        HANDLE mx = CreateMutexA(NULL, TRUE, nm_x);
        HANDLE gate = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE rdy = CreateEventA(NULL, FALSE, FALSE, ne_rdy);
        HANDLE lck = CreateEventA(NULL, FALSE, FALSE, ne_lck);
        CHECK(mx && gate && rdy && lck, "xproc abandon setup");

        /* Start WaitAll waiter BEFORE child exists (tm_pad == 1, mutex_polled == 0) */
        WaitAllCtx wc = { { mx, gate }, 0xFFFFFFFFu };
        HANDLE wth = CreateThread(NULL, 0, wait_all_thread, &wc, 0, NULL);
        CHECK(wth != NULL, "wait_all_thread");
        Sleep(20); /* let wth queue into wait_core with tm_pad == 1 */

        char args[64];
        snprintf(args, sizeof(args), "--child-abandon %lu", (unsigned long)pid);
        HANDLE ch = spawn_self(args);
        CHECK(ch != NULL, "spawn --child-abandon");
        CHECK(WaitForSingleObject(rdy, 10000) == WAIT_OBJECT_0, "child opened mx (1->2)");
        /* Release mx so child acquires it, then set gate while child holds mx, then child crashes */
        CHECK(ReleaseMutex(mx), "parent ReleaseMutex");
        CHECK(WaitForSingleObject(lck, 10000) == WAIT_OBJECT_0, "child locked mx");
        SetEvent(gate);
        CHECK(WaitForSingleObject(ch, 10000) == WAIT_OBJECT_0, "child terminated");
        CHECK(WaitForSingleObject(wth, 10000) == WAIT_OBJECT_0, "wait_all_thread woke after child crash");
        CHECK(wc.res == WAIT_ABANDONED_0, "WaitAll expected WAIT_ABANDONED_0 got 0x%lx", (unsigned long)wc.res);
        CloseHandle(ch);
        CloseHandle(wth);
        CloseHandle(lck);
        CloseHandle(rdy);
        CloseHandle(gate);
        CloseHandle(mx);
    }

    /* 3c. Cross-process named event ping-pong + PulseEvent with tm_pad > 1 (no lost remote wakes) */
    {
        HANDLE p2c = CreateEventA(NULL, FALSE, FALSE, ne_p2c);
        HANDLE c2p = CreateEventA(NULL, FALSE, FALSE, ne_c2p);
        HANDLE pls = CreateEventA(NULL, TRUE, FALSE, ne_pls);
        CHECK(p2c && c2p && pls, "xproc event setup");
        char args[64];
        snprintf(args, sizeof(args), "--child-ev %lu", (unsigned long)pid);
        HANDLE ch = spawn_self(args);
        CHECK(ch != NULL, "spawn --child-ev");
        CHECK(WaitForSingleObject(c2p, 10000) == WAIT_OBJECT_0, "child-ev ready");
        for (int i = 0; i < 20; i++) {
            CHECK(SetEvent(p2c), "SetEvent p2c %d", i);
            CHECK(WaitForSingleObject(c2p, 10000) == WAIT_OBJECT_0, "Wait c2p %d", i);
        }
        /* Child waits on pls; parent PulseEvents it */
        Sleep(10);
        CHECK(PulseEvent(pls), "PulseEvent pls");
        CHECK(WaitForSingleObject(c2p, 10000) == WAIT_OBJECT_0, "child saw PulseEvent");
        DWORD ec = 99;
        CHECK(WaitForSingleObject(ch, 10000) == WAIT_OBJECT_0, "child-ev exit");
        GetExitCodeProcess(ch, &ec);
        CHECK(ec == 0, "child-ev exit code=%lu", (unsigned long)ec);
        CloseHandle(ch);
        CloseHandle(pls);
        CloseHandle(c2p);
        CloseHandle(p2c);
    }
}

/* ---------------- 4. SJ-SCHED-6: Per-thread sync_multi_refs TLS cache ---------------- */
typedef struct MultiWorkerCtx {
    HANDLE evs[4];
    int iters;
    int fails;
} MultiWorkerCtx;

static DWORD WINAPI multi_worker(LPVOID arg)
{
    MultiWorkerCtx *c = (MultiWorkerCtx *)arg;
    for (int i = 0; i < c->iters; i++) {
        HANDLE hs[3] = { c->evs[0], c->evs[1], c->evs[2] };
        /* Timed wait (forces non-ro-fast blocking path -> sync_multi_alloc/free) */
        DWORD r = WaitForMultipleObjects(3, hs, FALSE, 1);
        if (r != WAIT_TIMEOUT) c->fails++;
        if (pNtWaitForMultipleObjects) {
            LARGE_INTEGER rel;
            rel.QuadPart = -1000; /* 100us */
            NTSTATUS st = pNtWaitForMultipleObjects(3, hs, 1 /* WaitAny */, FALSE, &rel);
            if (st != 0x102 /* STATUS_TIMEOUT */) c->fails++;
        }
    }
    return 0;
}

static HANDLE g_apc_evs[2];
static int g_apc_ran;
static void WINAPI nested_multi_apc(ULONG_PTR p)
{
    (void)p;
    DWORD r = WaitForMultipleObjects(2, g_apc_evs, FALSE, 1);
    if (r == WAIT_TIMEOUT) g_apc_ran = 1;
}

static DWORD WINAPI short_multi_thread(LPVOID arg)
{
    HANDLE *hs = (HANDLE *)arg;
    WaitForMultipleObjects(2, hs, FALSE, 1);
    return 0;
}

static DWORD WINAPI term_multi_thread(LPVOID arg)
{
    HANDLE *hs = (HANDLE *)arg;
    SetEvent(hs[2]);
    WaitForMultipleObjects(2, hs, FALSE, INFINITE);
    return 0;
}

static void test_sj_sched6_multi_tls(void)
{
    HANDLE evs[4];
    for (int i = 0; i < 4; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(evs[i] != NULL, "multi ev[%d]", i);
    }

    /* 4a. Concurrent threads hammering blocking WaitForMultipleObjects + NtWaitForMultipleObjects */
    MultiWorkerCtx wctx[6];
    HANDLE wth[6];
    for (int t = 0; t < 6; t++) {
        for (int i = 0; i < 4; i++) wctx[t].evs[i] = evs[i];
        wctx[t].iters = 25;
        wctx[t].fails = 0;
        wth[t] = CreateThread(NULL, 0, multi_worker, &wctx[t], 0, NULL);
        CHECK(wth[t] != NULL, "multi_worker[%d]", t);
    }
    for (int t = 0; t < 6; t++) {
        CHECK(WaitForSingleObject(wth[t], 10000) == WAIT_OBJECT_0, "join multi_worker[%d]", t);
        CHECK(wctx[t].fails == 0, "multi_worker[%d] fails=%d", t, wctx[t].fails);
        CloseHandle(wth[t]);
    }

    /* 4b. Nested WaitForMultipleObjects inside a User APC */
    g_apc_evs[0] = evs[0];
    g_apc_evs[1] = evs[1];
    g_apc_ran = 0;
    CHECK(QueueUserAPC(nested_multi_apc, GetCurrentThread(), 0) != 0, "QueueUserAPC");
    DWORD ar = WaitForMultipleObjectsEx(2, g_apc_evs, FALSE, 100, TRUE);
    CHECK(ar == WAIT_IO_COMPLETION && g_apc_ran == 1, "nested APC multi-wait ar=%lu ran=%d",
          (unsigned long)ar, g_apc_ran);

    /* 4c. Short-lived thread churn (clean tls_multi_ref_flush on exit) */
    for (int i = 0; i < 48; i++) {
        HANDLE th = CreateThread(NULL, 0, short_multi_thread, evs, 0, NULL);
        CHECK(th != NULL, "short_multi_thread[%d]", i);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join short_multi_thread[%d]", i);
            CloseHandle(th);
        }
    }

    /* 4d. TerminateThread while blocked in WaitForMultipleObjects (sync_retire_multi_cb) */
    for (int i = 0; i < 4; i++) {
        HANDLE rdy = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE args[3] = { evs[0], evs[1], rdy };
        HANDLE th = CreateThread(NULL, 0, term_multi_thread, args, 0, NULL);
        CHECK(th != NULL, "term_multi_thread[%d]", i);
        CHECK(WaitForSingleObject(rdy, 5000) == WAIT_OBJECT_0, "term_multi_thread ready[%d]", i);
        Sleep(5);
        CHECK(TerminateThread(th, 77), "TerminateThread[%d]", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join term_multi_thread[%d]", i);
        CloseHandle(th);
        CloseHandle(rdy);
    }

    for (int i = 0; i < 4; i++) CloseHandle(evs[i]);
}

/* ---------------- 5. XMM6-15 preservation on hot sync paths ---------------- */
typedef struct XmmSyncCtx {
    HANDLE evs[2];
    SRWLOCK srw;
    CONDITION_VARIABLE cv;
    volatile LONG val;
} XmmSyncCtx;

static void xmm_sync_probe(void *p)
{
    XmmSyncCtx *c = (XmmSyncCtx *)p;
    WaitForSingleObject(c->evs[0], 1);
    WaitForMultipleObjects(2, c->evs, FALSE, 1);
    Sleep(1);
    if (pWaitOnAddress) {
        LONG cmp = 1;
        pWaitOnAddress(&c->val, &cmp, sizeof(cmp), 1);
    }
    AcquireSRWLockExclusive(&c->srw);
    SleepConditionVariableSRW(&c->cv, &c->srw, 1, 0);
    ReleaseSRWLockExclusive(&c->srw);
}

static void test_xmm_preservation(void)
{
    XmmSyncCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.evs[0] = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.evs[1] = CreateEventA(NULL, TRUE, FALSE, NULL);
    InitializeSRWLock(&ctx.srw);
    InitializeConditionVariable(&ctx.cv);
    ctx.val = 1;
    CHECK(run_check_xmm(xmm_sync_probe, &ctx, 0x1122334455667788ULL), "XMM6-15 preserved across sync waits");
    CloseHandle(ctx.evs[0]);
    CloseHandle(ctx.evs[1]);
}

/* ---------------- Child entry points ---------------- */
static int run_child_abandon(const char *pid_s)
{
    char nm_x[64], ne_rdy[64], ne_lck[64];
    snprintf(nm_x,   sizeof(nm_x),   "TitaniaSJ4XM_%s",  pid_s);
    snprintf(ne_rdy, sizeof(ne_rdy), "TitaniaSJ4Rdy_%s", pid_s);
    snprintf(ne_lck, sizeof(ne_lck), "TitaniaSJ4Lck_%s", pid_s);
    HANDLE mx = OpenMutexA(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, nm_x);
    HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, ne_rdy);
    HANDLE lck = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, ne_lck);
    if (!mx || !rdy || !lck) return 10;
    SetEvent(rdy);
    DWORD r = WaitForSingleObject(mx, 10000);
    if (r != WAIT_OBJECT_0) return 11;
    SetEvent(lck);
    Sleep(20); /* let parent set gate before we crash */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

static int run_child_ev(const char *pid_s)
{
    char ne_p2c[64], ne_c2p[64], ne_pls[64];
    snprintf(ne_p2c, sizeof(ne_p2c), "TitaniaSJ4P2C_%s", pid_s);
    snprintf(ne_c2p, sizeof(ne_c2p), "TitaniaSJ4C2P_%s", pid_s);
    snprintf(ne_pls, sizeof(ne_pls), "TitaniaSJ4Pls_%s", pid_s);
    HANDLE p2c = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, ne_p2c);
    HANDLE c2p = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, ne_c2p);
    HANDLE pls = OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, ne_pls);
    if (!p2c || !c2p || !pls) return 20;
    SetEvent(c2p);
    for (int i = 0; i < 20; i++) {
        if (WaitForSingleObject(p2c, 10000) != WAIT_OBJECT_0) return 21;
        if (!SetEvent(c2p)) return 22;
    }
    if (WaitForSingleObject(pls, 10000) != WAIT_OBJECT_0) return 23;
    SetEvent(c2p);
    CloseHandle(pls);
    CloseHandle(c2p);
    CloseHandle(p2c);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--child-abandon") == 0)
        return run_child_abandon(argv[2]);
    if (argc == 3 && strcmp(argv[1], "--child-ev") == 0)
        return run_child_ev(argv[2]);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    if (ntdll) {
        pNtDelayExecution = (pfn_NtDelayExecution)GetProcAddress(ntdll, "NtDelayExecution");
        pNtWaitForMultipleObjects = (pfn_NtWaitForMultipleObjects)GetProcAddress(ntdll, "NtWaitForMultipleObjects");
        pNtWaitForAlertByThreadId = (pfn_NtWaitForAlertByThreadId)GetProcAddress(ntdll, "NtWaitForAlertByThreadId");
        pNtCreateKeyedEvent = (pfn_NtCreateKeyedEvent)GetProcAddress(ntdll, "NtCreateKeyedEvent");
        pNtWaitForKeyedEvent = (pfn_NtWaitForKeyedEvent)GetProcAddress(ntdll, "NtWaitForKeyedEvent");
    }
    if (kbase) {
        pWaitOnAddress = (pfn_WaitOnAddress)GetProcAddress(kbase, "WaitOnAddress");
        pWakeByAddressSingle = (pfn_WakeByAddressSingle)GetProcAddress(kbase, "WakeByAddressSingle");
    }

    test_t3_deadlines();
    test_sj_sched3_spin_cache();
    test_sj_sched4_named_sync();
    test_sj_sched6_multi_tls();
    test_xmm_preservation();

    if (g_fails) {
        printf("TEST_SJ_P1_SYNC_SPIN_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SJ_P1_SYNC_SPIN_1440 OK\n");
    return 0;
}
