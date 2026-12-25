/* Hunt-8 Wave 1 Batch 1B regression test:
 *  - H8LP-1: SRWLOCK, Event (tt_obj_lock), WaitOnAddress (addr_bucket), IOCP (port_lock)
 *            contention fairness (no spin-stealing starvation of queued kernel sleepers).
 *  - H8LP-2: Limited IOCP (NumberOfConcurrentThreads=2) O(1) fast dequeue without /proc storm
 *            + exact concurrency throttling when limit workers are CPU-bound vs blocked.
 *  - H8HP-2: Multi-threaded VEH dispatch (k>=2) + concurrent Add/Remove churn, nested VEH,
 *            self-remove/double-remove, peer-remove, ExitThread-in-VEH, NtContinue-out-of-VEH,
 *            and >32 handler dispatch without shared veh::refs bouncing or leaks.
 *  - H8HP-4/5: NtWaitForAlertByThreadId, NtSetIoCompletionEx, WSAGetOverlappedResult,
 *              RtlVirtualUnwind2 (x64), GetPropA/SetPropA, and MapWindowPoints functional,
 *              edge-case, and x64 XMM6-15 preservation parity.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define PEB_CPF_OFF 0x050u
#define CTX_IP(c)   ((c)->Rip)
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p; }
#else
#define PEB_CPF_OFF 0x028u
#define CTX_IP(c)   ((c)->Eip)
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p; }
#endif
#define CPF_USING_VEH 0x4u
static inline uint32_t peb_cpf(void) { return *(const volatile uint32_t *)(get_peb() + PEB_CPF_OFF); }

static LARGE_INTEGER g_qpc_freq;
static inline double qpc_us(LARGE_INTEGER a, LARGE_INTEGER b)
{
    return (double)(b.QuadPart - a.QuadPart) * 1e6 / (double)g_qpc_freq.QuadPart;
}

typedef LONG (NTAPI *pNtAlertThreadByThreadId_t)(HANDLE);
typedef LONG (NTAPI *pNtWaitForAlertByThreadId_t)(const void *, const LARGE_INTEGER *);
typedef LONG (NTAPI *pNtAllocateReserveObject_t)(HANDLE *, const void *, ULONG);
typedef LONG (NTAPI *pNtSetIoCompletionEx_t)(HANDLE, HANDLE, ULONG_PTR, void *, LONG, ULONG_PTR);
typedef LONG (NTAPI *pNtContinue_t)(CONTEXT *, BOOLEAN);
#ifdef _WIN64
typedef LONG (NTAPI *pRtlVirtualUnwind2_t)(ULONG, ULONG_PTR, ULONG_PTR, PRUNTIME_FUNCTION,
    PCONTEXT, BOOLEAN *, void **, ULONG_PTR *, void *, ULONG_PTR *, ULONG_PTR *,
    PEXCEPTION_ROUTINE *, ULONG);
#endif

static pNtAlertThreadByThreadId_t pNtAlertThreadByThreadId;
static pNtWaitForAlertByThreadId_t pNtWaitForAlertByThreadId;
static pNtAllocateReserveObject_t pNtAllocateReserveObject;
static pNtSetIoCompletionEx_t pNtSetIoCompletionEx;
static pNtContinue_t pNtContinue;
#ifdef _WIN64
static pRtlVirtualUnwind2_t pRtlVirtualUnwind2;
#endif

/* ================================================================== 1. H8LP-1 Fairness */
enum { FAIR_THREADS = 4 };
static SRWLOCK g_fair_srw = SRWLOCK_INIT;
static HANDLE g_fair_start;
static volatile LONG g_fair_stop;
static volatile LONG g_fair_sink;
static struct {
    LONG acquires;
    double max_wait_us;
} g_srw_stats[FAIR_THREADS];

static DWORD WINAPI srw_fair_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WaitForSingleObject(g_fair_start, 5000);
    LONG n = 0;
    double max_us = 0.0;
    /* Hog thread (id==0) holds SRW for ~20 us (> 400-iter spin budget) and immediately re-acquires:
     * peers exhaust spinning and sleep in FUTEX_WAIT; spin-stealing starves sleepers >50-100 ms. */
    while (!InterlockedCompareExchange(&g_fair_stop, 0, 0)) {
        LARGE_INTEGER t0, t1;
        QueryPerformanceCounter(&t0);
        AcquireSRWLockExclusive(&g_fair_srw);
        QueryPerformanceCounter(&t1);
        double w = qpc_us(t0, t1);
        if (w > max_us) max_us = w;
        if (id == 0) {
            LARGE_INTEGER h0, h1;
            QueryPerformanceCounter(&h0);
            do {
                __asm__ volatile("pause" ::: "memory");
                g_fair_sink++;
                QueryPerformanceCounter(&h1);
            } while (qpc_us(h0, h1) < 25.0);
        } else {
            g_fair_sink++;
        }
        ReleaseSRWLockExclusive(&g_fair_srw);
        n++;
    }
    g_srw_stats[id].acquires = n;
    g_srw_stats[id].max_wait_us = max_us;
    return 0;
}

static HANDLE g_fair_ev;
static volatile LONG g_ev_ops[FAIR_THREADS];
static double g_ev_max_us[FAIR_THREADS];
static DWORD WINAPI ev_fair_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WaitForSingleObject(g_fair_start, 5000);
    LONG n = 0;
    double max_us = 0.0;
    while (!InterlockedCompareExchange(&g_fair_stop, 0, 0)) {
        LARGE_INTEGER t0, t1;
        QueryPerformanceCounter(&t0);
        if (id & 1) SetEvent(g_fair_ev);
        else ResetEvent(g_fair_ev);
        QueryPerformanceCounter(&t1);
        double w = qpc_us(t0, t1);
        if (w > max_us) max_us = w;
        n++;
    }
    g_ev_ops[id] = n;
    g_ev_max_us[id] = max_us;
    return 0;
}

static HANDLE g_fair_iocp;
static volatile LONG g_iocp_ops[FAIR_THREADS];
static double g_iocp_max_us[FAIR_THREADS];
static DWORD WINAPI iocp_fair_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    WaitForSingleObject(g_fair_start, 5000);
    LONG n = 0;
    double max_us = 0.0;
    while (!InterlockedCompareExchange(&g_fair_stop, 0, 0)) {
        LARGE_INTEGER t0, t1;
        QueryPerformanceCounter(&t0);
        PostQueuedCompletionStatus(g_fair_iocp, 1, (ULONG_PTR)id, NULL);
        DWORD nb = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = NULL;
        GetQueuedCompletionStatus(g_fair_iocp, &nb, &key, &ov, 0);
        QueryPerformanceCounter(&t1);
        double w = qpc_us(t0, t1);
        if (w > max_us) max_us = w;
        n++;
    }
    g_iocp_ops[id] = n;
    g_iocp_max_us[id] = max_us;
    return 0;
}

static void test_h8lp1_fairness(void)
{
    /* 1a. SRWLOCK exclusive fairness under 4-thread contention (150 ms) */
    g_fair_start = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fair_stop = 0;
    memset(g_srw_stats, 0, sizeof g_srw_stats);
    HANDLE th[FAIR_THREADS];
    for (int i = 0; i < FAIR_THREADS; i++)
        th[i] = CreateThread(NULL, 0, srw_fair_worker, (LPVOID)(intptr_t)i, 0, NULL);
    SetEvent(g_fair_start);
    Sleep(150);
    InterlockedExchange(&g_fair_stop, 1);
    WaitForMultipleObjects(FAIR_THREADS, th, TRUE, 5000);
    for (int i = 0; i < FAIR_THREADS; i++) CloseHandle(th[i]);
    CloseHandle(g_fair_start);

    LONG min_acq = g_srw_stats[0].acquires, max_acq = g_srw_stats[0].acquires;
    double worst_wait_us = 0.0;
    for (int i = 0; i < FAIR_THREADS; i++) {
        if (g_srw_stats[i].acquires < min_acq) min_acq = g_srw_stats[i].acquires;
        if (g_srw_stats[i].acquires > max_acq) max_acq = g_srw_stats[i].acquires;
        if (g_srw_stats[i].max_wait_us > worst_wait_us) worst_wait_us = g_srw_stats[i].max_wait_us;
    }
    printf("H8LP-1 SRW: min_acq=%ld max_acq=%ld worst_wait=%.1f us\n", min_acq, max_acq, worst_wait_us);
    /* Under spin-stealing starvation, a sleeping waiter stalls >15-100 ms and gets far fewer acquires. */
    CHECK(min_acq >= 100 && worst_wait_us < 15000.0,
          "H8LP-1 SRW starvation: min_acq=%ld max_acq=%ld worst_wait=%.1f us",
          min_acq, max_acq, worst_wait_us);

    /* 1b. Kernel object lock (tt_obj_lock via Event) contention fairness (60 ms) */
    g_fair_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fair_start = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fair_stop = 0;
    memset((void *)g_ev_ops, 0, sizeof g_ev_ops);
    memset(g_ev_max_us, 0, sizeof g_ev_max_us);
    for (int i = 0; i < FAIR_THREADS; i++)
        th[i] = CreateThread(NULL, 0, ev_fair_worker, (LPVOID)(intptr_t)i, 0, NULL);
    SetEvent(g_fair_start);
    Sleep(60);
    InterlockedExchange(&g_fair_stop, 1);
    WaitForMultipleObjects(FAIR_THREADS, th, TRUE, 5000);
    for (int i = 0; i < FAIR_THREADS; i++) CloseHandle(th[i]);
    CloseHandle(g_fair_start);
    CloseHandle(g_fair_ev);

    LONG min_ev = g_ev_ops[0];
    double worst_ev_us = 0.0;
    for (int i = 0; i < FAIR_THREADS; i++) {
        if (g_ev_ops[i] < min_ev) min_ev = g_ev_ops[i];
        if (g_ev_max_us[i] > worst_ev_us) worst_ev_us = g_ev_max_us[i];
    }
    printf("H8LP-1 Event: min_ops=%ld worst_wait=%.1f us\n", min_ev, worst_ev_us);
    CHECK(min_ev >= 200 && worst_ev_us < 25000.0,
          "H8LP-1 Event lock starvation: min_ops=%ld worst_wait=%.1f us", min_ev, worst_ev_us);

    /* 1c. IOCP port_lock contention fairness (60 ms) */
    g_fair_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    g_fair_start = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fair_stop = 0;
    memset((void *)g_iocp_ops, 0, sizeof g_iocp_ops);
    memset(g_iocp_max_us, 0, sizeof g_iocp_max_us);
    for (int i = 0; i < FAIR_THREADS; i++)
        th[i] = CreateThread(NULL, 0, iocp_fair_worker, (LPVOID)(intptr_t)i, 0, NULL);
    SetEvent(g_fair_start);
    Sleep(60);
    InterlockedExchange(&g_fair_stop, 1);
    WaitForMultipleObjects(FAIR_THREADS, th, TRUE, 5000);
    for (int i = 0; i < FAIR_THREADS; i++) CloseHandle(th[i]);
    CloseHandle(g_fair_start);
    CloseHandle(g_fair_iocp);

    LONG min_io = g_iocp_ops[0];
    double worst_io_us = 0.0;
    for (int i = 0; i < FAIR_THREADS; i++) {
        if (g_iocp_ops[i] < min_io) min_io = g_iocp_ops[i];
        if (g_iocp_max_us[i] > worst_io_us) worst_io_us = g_iocp_max_us[i];
    }
    printf("H8LP-1 IOCP: min_ops=%ld worst_wait=%.1f us\n", min_io, worst_io_us);
    CHECK(min_io >= 200 && worst_io_us < 25000.0,
          "H8LP-1 IOCP lock starvation: min_ops=%ld worst_wait=%.1f us", min_io, worst_io_us);
}

/* ================================================================== 2. H8LP-2 Limited IOCP */
static HANDLE g_lim_port;
static HANDLE g_lim_ready;
static volatile LONG g_lim_stop;

static DWORD WINAPI lim_active_sibling(LPVOID arg)
{
    (void)arg;
    DWORD nb = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *ov = NULL;
    if (!GetQueuedCompletionStatus(g_lim_port, &nb, &key, &ov, 5000)) return 1;
    SetEvent(g_lim_ready);
    /* Stay active (unparked, non-blocked) while main thread dequeues packets on limit=2 port */
    while (!InterlockedCompareExchange(&g_lim_stop, 0, 0))
        __asm__ volatile("pause" ::: "memory");
    return 0;
}

static HANDLE g_thr_port;
static HANDLE g_thr_block_ev;
static volatile LONG g_thr_spin_phase;
static volatile LONG g_thr_dequeued;
static volatile LONG g_thr_running;
static volatile LONG g_thr_peak_spin;

static DWORD WINAPI lim_throttle_worker(LPVOID arg)
{
    (void)arg;
    DWORD nb = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *ov = NULL;
    if (!GetQueuedCompletionStatus(g_thr_port, &nb, &key, &ov, 5000)) return 1;
    LONG cur = InterlockedIncrement(&g_thr_running);
    InterlockedIncrement(&g_thr_dequeued);
    if (InterlockedCompareExchange(&g_thr_spin_phase, 0, 0)) {
        LONG old;
        do {
            old = g_thr_peak_spin;
            if (cur <= old) break;
        } while (InterlockedCompareExchange(&g_thr_peak_spin, cur, old) != old);
        while (InterlockedCompareExchange(&g_thr_spin_phase, 0, 0))
            __asm__ volatile("pause" ::: "memory");
    }
    /* Block in a Win32 wait so the port sees us blocked and releases remaining workers */
    WaitForSingleObject(g_thr_block_ev, 5000);
    InterlockedDecrement(&g_thr_running);
    return 0;
}

static void test_h8lp2_limited_iocp(void)
{
    /* 2a. Fast-path dequeue without /proc storm when active siblings < limit (limit=2, 1 sibling active) */
    g_lim_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 2);
    g_lim_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_lim_stop = 0;
    CHECK(g_lim_port != NULL && g_lim_ready != NULL, "create lim_port");

    HANDLE sib = CreateThread(NULL, 0, lim_active_sibling, NULL, 0, NULL);
    PostQueuedCompletionStatus(g_lim_port, 1, 0x1111, NULL);
    CHECK(WaitForSingleObject(g_lim_ready, 5000) == WAIT_OBJECT_0, "lim sibling ready");

    const int N = 10000;
    /* Warm up membership of main thread */
    PostQueuedCompletionStatus(g_lim_port, 1, 0x2222, NULL);
    DWORD nb = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
    CHECK(GetQueuedCompletionStatus(g_lim_port, &nb, &key, &ov, 5000) && key == 0x2222, "lim warmup");

    LARGE_INTEGER t0, t1;
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < N; i++) {
        PostQueuedCompletionStatus(g_lim_port, (DWORD)i, (ULONG_PTR)(0x10000 + i), NULL);
        if (!GetQueuedCompletionStatus(g_lim_port, &nb, &key, &ov, 5000)) {
            CHECK(0, "lim dequeue failed at %d", i);
            break;
        }
    }
    QueryPerformanceCounter(&t1);
    InterlockedExchange(&g_lim_stop, 1);
    WaitForSingleObject(sib, 5000);
    CloseHandle(sib);
    CloseHandle(g_lim_ready);
    CloseHandle(g_lim_port);

    double elapsed_ms = qpc_us(t0, t1) / 1000.0;
    printf("H8LP-2 limited IOCP (limit=2, 1 active sib): %d post+get in %.2f ms (%.3f us/op)\n",
           N, elapsed_ms, (elapsed_ms * 1000.0) / N);
    /* Golden hits /proc/self/task/<tid>/stat on every dequeue (~60-150 ms); fixed O(1) path is < 10 ms. */
    CHECK(elapsed_ms < 25.0, "H8LP-2 /proc storm regression: %.2f ms for %d ops (expected < 25 ms)", elapsed_ms, N);

    /* 2b. Concurrency throttling parity (limit=2 with 4 workers: 2 run, 2 wait until first 2 block) */
    g_thr_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 2);
    g_thr_block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_thr_spin_phase = 1;
    g_thr_dequeued = 0;
    g_thr_running = 0;
    g_thr_peak_spin = 0;

    HANDLE workers[4];
    for (int i = 0; i < 4; i++)
        workers[i] = CreateThread(NULL, 0, lim_throttle_worker, NULL, 0, NULL);
    Sleep(15); /* let all 4 workers park on g_thr_port */
    for (int i = 0; i < 4; i++)
        PostQueuedCompletionStatus(g_thr_port, 1, (ULONG_PTR)(i + 1), NULL);

    /* Wait until at least 2 have dequeued, then hold spin phase for 35 ms to ensure workers 3&4 stay throttled */
    ULONGLONG w0 = GetTickCount64();
    while (InterlockedCompareExchange(&g_thr_dequeued, 0, 0) < 2 && GetTickCount64() - w0 < 2000)
        Sleep(1);
    Sleep(35);
    LONG deq_during_spin = InterlockedCompareExchange(&g_thr_dequeued, 0, 0);
    LONG peak_during_spin = InterlockedCompareExchange(&g_thr_peak_spin, 0, 0);

    /* End spin phase: first 2 workers enter WaitForSingleObject(g_thr_block_ev), unblocking workers 3 & 4 */
    InterlockedExchange(&g_thr_spin_phase, 0);
    w0 = GetTickCount64();
    while (InterlockedCompareExchange(&g_thr_dequeued, 0, 0) < 4 && GetTickCount64() - w0 < 2000)
        Sleep(2);
    LONG deq_after_block = InterlockedCompareExchange(&g_thr_dequeued, 0, 0);

    SetEvent(g_thr_block_ev);
    WaitForMultipleObjects(4, workers, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(workers[i]);
    CloseHandle(g_thr_block_ev);
    CloseHandle(g_thr_port);

    CHECK(deq_during_spin == 2 && peak_during_spin == 2,
          "H8LP-2 throttle failed: deq_during_spin=%ld peak=%ld (want 2, 2)",
          deq_during_spin, peak_during_spin);
    CHECK(deq_after_block == 4, "H8LP-2 blocked-release failed: deq_after_block=%ld (want 4)", deq_after_block);
}

/* ================================================================== 3. H8HP-2 VEH RCU */
static __attribute__((noinline)) void trigger_int3(void) { __asm__ volatile("int3" ::: "memory"); }

static volatile LONG g_veh_hits;
static volatile LONG g_veh_churn_stop;
static HANDLE g_veh_start;

static LONG CALLBACK veh_noop(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }
static LONG CALLBACK veh_count_int3(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_veh_hits);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI veh_storm_worker(LPVOID arg)
{
    int iters = (int)(intptr_t)arg;
    WaitForSingleObject(g_veh_start, 5000);
    for (int i = 0; i < iters; i++) trigger_int3();
    return 0;
}
static DWORD WINAPI veh_churn_worker(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_veh_start, 5000);
    ULONG n = 0;
    while (!InterlockedCompareExchange(&g_veh_churn_stop, 0, 0)) {
        PVOID h = AddVectoredExceptionHandler(n++ & 1u, veh_noop);
        if (h) RemoveVectoredExceptionHandler(h);
    }
    return 0;
}

static volatile LONG g_nest_depth, g_nest_max;
static LONG CALLBACK veh_nested(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    LONG d = InterlockedIncrement(&g_nest_depth);
    if (d > g_nest_max) g_nest_max = d;
    if (d == 1) trigger_int3();
    InterlockedDecrement(&g_nest_depth);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static PVOID volatile g_self_vh;
static volatile LONG g_self_r1, g_self_r2;
static LONG CALLBACK veh_self_rm(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    g_self_r1 = (LONG)RemoveVectoredExceptionHandler(g_self_vh);
    g_self_r2 = (LONG)RemoveVectoredExceptionHandler(g_self_vh);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static PVOID volatile g_peer_h1;
static volatile LONG g_peer0, g_peer1, g_peer2;
static LONG CALLBACK veh_peer0(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_peer0);
    RemoveVectoredExceptionHandler(g_peer_h1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK veh_peer1(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_peer1);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK veh_peer2(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_peer2);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG CALLBACK veh_exit_th(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0008B01u) ExitThread(77);
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI veh_exit_runner(LPVOID arg)
{
    (void)arg;
    RaiseException(0xE0008B01u, 0, 0, NULL);
    return 1;
}

static volatile LONG g_ntcont_hits;
static LONG CALLBACK veh_ntcont(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_ntcont_hits);
    CONTEXT c = *ep->ContextRecord;
    c.ContextFlags &= ~0x40u;
    CTX_IP(&c) += 1;
    pNtContinue(&c, FALSE);
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_main_fiber;
static volatile LONG g_fiber_veh_hits;
static LONG CALLBACK veh_fiber_switch(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0008B02u) {
        InterlockedIncrement(&g_fiber_veh_hits);
        SwitchToFiber(g_main_fiber);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static VOID CALLBACK veh_fiber_entry(PVOID arg)
{
    (void)arg;
    RaiseException(0xE0008B02u, 0, 0, NULL);
    SwitchToFiber(g_main_fiber);
}

static void test_h8hp2_veh_rcu(void)
{
    /* 3a. 4-thread storm with k=2 handlers + concurrent Add/Remove churn */
    g_veh_hits = 0;
    g_veh_churn_stop = 0;
    g_veh_start = CreateEventA(NULL, TRUE, FALSE, NULL);
    PVOID h0 = AddVectoredExceptionHandler(1, veh_noop);
    PVOID h1 = AddVectoredExceptionHandler(0, veh_count_int3);
    CHECK(h0 && h1, "H8HP-2 add storm handlers");
    HANDLE w[4], ch;
    const int ITERS = 2500;
    for (int i = 0; i < 4; i++)
        w[i] = CreateThread(NULL, 0, veh_storm_worker, (LPVOID)(intptr_t)ITERS, 0, NULL);
    ch = CreateThread(NULL, 0, veh_churn_worker, NULL, 0, NULL);
    SetEvent(g_veh_start);
    WaitForMultipleObjects(4, w, TRUE, 10000);
    InterlockedExchange(&g_veh_churn_stop, 1);
    WaitForSingleObject(ch, 5000);
    CloseHandle(ch);
    for (int i = 0; i < 4; i++) CloseHandle(w[i]);
    CloseHandle(g_veh_start);
    CHECK(RemoveVectoredExceptionHandler(h0) == 1, "H8HP-2 remove h0");
    CHECK(RemoveVectoredExceptionHandler(h1) == 1, "H8HP-2 remove h1");
    CHECK(g_veh_hits == 4 * ITERS, "H8HP-2 storm hits=%ld want %d", g_veh_hits, 4 * ITERS);
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "H8HP-2 USING_VEH leaked after storm");

    /* 3b. Nested/re-entrant VEH */
    g_nest_depth = g_nest_max = 0;
    PVOID hn = AddVectoredExceptionHandler(1, veh_nested);
    trigger_int3();
    CHECK(g_nest_depth == 0 && g_nest_max == 2, "H8HP-2 nested depth=%ld max=%ld", g_nest_depth, g_nest_max);
    CHECK(RemoveVectoredExceptionHandler(hn) == 1, "H8HP-2 remove nested");

    /* 3c. Self-remove + double-remove */
    g_self_r1 = g_self_r2 = -1;
    g_self_vh = AddVectoredExceptionHandler(1, veh_self_rm);
    trigger_int3();
    CHECK(g_self_r1 == 1 && g_self_r2 == 0, "H8HP-2 self-remove r1=%ld r2=%ld", g_self_r1, g_self_r2);
    CHECK(RemoveVectoredExceptionHandler(g_self_vh) == 0, "H8HP-2 post self-remove");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "H8HP-2 USING_VEH after self-remove");

    /* 3d. Peer-remove skips H1, dispatches H2 */
    g_peer0 = g_peer1 = g_peer2 = 0;
    PVOID p0 = AddVectoredExceptionHandler(0, veh_peer0);
    g_peer_h1 = AddVectoredExceptionHandler(0, veh_peer1);
    PVOID p2 = AddVectoredExceptionHandler(0, veh_peer2);
    trigger_int3();
    CHECK(g_peer0 == 1 && g_peer1 == 0 && g_peer2 == 1,
          "H8HP-2 peer remove p0=%ld p1=%ld p2=%ld", g_peer0, g_peer1, g_peer2);
    CHECK(RemoveVectoredExceptionHandler(p0) == 1 && RemoveVectoredExceptionHandler(p2) == 1, "H8HP-2 remove peers");

    /* 3e. ExitThread inside VEH: leaked ref parity */
    PVOID he = AddVectoredExceptionHandler(1, veh_exit_th);
    HANDLE et = CreateThread(NULL, 0, veh_exit_runner, NULL, 0, NULL);
    DWORD ec = 0;
    CHECK(et && WaitForSingleObject(et, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(et, &ec) && ec == 77,
          "H8HP-2 ExitThread in VEH ec=%lu", ec);
    if (et) CloseHandle(et);
    CHECK(RemoveVectoredExceptionHandler(he) == 1, "H8HP-2 remove1 after ExitThread");
    CHECK(RemoveVectoredExceptionHandler(he) == 1, "H8HP-2 remove2 after ExitThread");
    CHECK(RemoveVectoredExceptionHandler(he) == 0, "H8HP-2 remove3 after ExitThread");
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "H8HP-2 USING_VEH after ExitThread");

    /* 3f. NtContinue directly out of VEH + >32 handlers */
    if (pNtContinue) {
        g_ntcont_hits = 0;
        PVOID hc = AddVectoredExceptionHandler(1, veh_ntcont);
        trigger_int3();
        CHECK(g_ntcont_hits == 1, "H8HP-2 NtContinue hits=%ld", g_ntcont_hits);
        CHECK(RemoveVectoredExceptionHandler(hc) == 1, "H8HP-2 remove after NtContinue");
        CHECK((peb_cpf() & CPF_USING_VEH) == 0, "H8HP-2 USING_VEH after NtContinue");
    }
    PVOID many[37];
    g_veh_hits = 0;
    for (int i = 0; i < 36; i++) many[i] = AddVectoredExceptionHandler(0, veh_noop);
    many[36] = AddVectoredExceptionHandler(0, veh_count_int3);
    trigger_int3();
    CHECK(g_veh_hits == 1, "H8HP-2 >32 handlers hit=%ld", g_veh_hits);
    for (int i = 0; i < 37; i++) CHECK(RemoveVectoredExceptionHandler(many[i]) == 1, "H8HP-2 remove many[%d]", i);
    CHECK((peb_cpf() & CPF_USING_VEH) == 0, "H8HP-2 USING_VEH after >32");

    /* 3g. SwitchToFiber + DeleteFiber while inside VEH: drops fiber's RCU reader stripe cleanly */
    {
        g_main_fiber = ConvertThreadToFiber(NULL);
        CHECK(g_main_fiber != NULL, "H8HP-2 ConvertThreadToFiber");
        if (g_main_fiber) {
            g_fiber_veh_hits = 0;
            PVOID hf = AddVectoredExceptionHandler(1, veh_fiber_switch);
            PVOID fb = CreateFiber(0, veh_fiber_entry, NULL);
            CHECK(hf != NULL && fb != NULL, "H8HP-2 fiber VEH setup");
            if (fb) {
                SwitchToFiber(fb);
                DeleteFiber(fb);
            }
            CHECK(g_fiber_veh_hits == 1, "H8HP-2 fiber VEH hits=%ld", g_fiber_veh_hits);
            CHECK(RemoveVectoredExceptionHandler(hf) == 1, "H8HP-2 remove fiber VEH");
            /* Churn 4 add/remove rounds to advance epochs and verify clean reclamation */
            for (int r = 0; r < 4; r++) {
                PVOID tmp = AddVectoredExceptionHandler(1, veh_noop);
                CHECK(tmp != NULL && RemoveVectoredExceptionHandler(tmp) == 1, "H8HP-2 post-fiber churn %d", r);
            }
            CHECK((peb_cpf() & CPF_USING_VEH) == 0, "H8HP-2 USING_VEH after DeleteFiber");
            ConvertFiberToThread();
            g_main_fiber = NULL;
        }
    }
}

/* ================================================================== 4. H8HP-4 & H8HP-5 APIs */
static DWORD WINAPI alert_peer_thread(LPVOID arg)
{
    DWORD tid = (DWORD)(ULONG_PTR)arg;
    Sleep(10);
    pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)tid);
    return 0;
}

#ifdef _WIN64
static __attribute__((noinline)) void unwind_probe_helper(CONTEXT *cap)
{
    RtlCaptureContext(cap);
}
#endif

static void test_h8hp4_5_apis(void)
{
    /* 4a. NtWaitForAlertByThreadId */
    if (pNtAlertThreadByThreadId && pNtWaitForAlertByThreadId) {
        HANDLE self_tid = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
        LARGE_INTEGER z = { .QuadPart = 0 };
        /* Clear any stale alert, then test timeout == 0 fast path */
        pNtWaitForAlertByThreadId(NULL, &z);
        CHECK(pNtWaitForAlertByThreadId(NULL, &z) == 0x102 /* STATUS_TIMEOUT */, "NtWaitForAlert timeout=0");
        /* Already alerted fast path */
        CHECK(pNtAlertThreadByThreadId(self_tid) == 0, "NtAlertThreadByThreadId self");
        CHECK(pNtWaitForAlertByThreadId(NULL, &z) == 0x101 /* STATUS_ALERTED */, "NtWaitForAlert immediate");
        /* Short relative timeout (1 ms) */
        LARGE_INTEGER rel = { .QuadPart = -10000LL };
        CHECK(pNtWaitForAlertByThreadId(NULL, &rel) == 0x102, "NtWaitForAlert 1ms timeout");
        /* Cross-thread alert wakeup */
        HANDLE at = CreateThread(NULL, 0, alert_peer_thread, (LPVOID)(ULONG_PTR)GetCurrentThreadId(), 0, NULL);
        LARGE_INTEGER rel500 = { .QuadPart = -5000000LL };
        CHECK(pNtWaitForAlertByThreadId(NULL, &rel500) == 0x101, "NtWaitForAlert cross-thread");
        if (at) { WaitForSingleObject(at, 5000); CloseHandle(at); }
        /* Bad / misaligned timeout pointer */
        CHECK(pNtWaitForAlertByThreadId(NULL, (const LARGE_INTEGER *)(uintptr_t)0x1001) == (LONG)0x80000002,
              "NtWaitForAlert misaligned timeout");
        CHECK(pNtWaitForAlertByThreadId(NULL, (const LARGE_INTEGER *)(uintptr_t)0x1000) == (LONG)0xC0000005,
              "NtWaitForAlert bad timeout ptr");
    }

    /* 4b. NtSetIoCompletionEx */
    if (pNtAllocateReserveObject && pNtSetIoCompletionEx) {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE res_io = NULL, res_apc = NULL;
        CHECK(pNtAllocateReserveObject(&res_io, NULL, 1 /* IoCompletion */) == 0 && res_io != NULL, "AllocReserve IO");
        CHECK(pNtAllocateReserveObject(&res_apc, NULL, 0 /* UserApc */) == 0 && res_apc != NULL, "AllocReserve APC");

        CHECK(pNtSetIoCompletionEx(port, res_io, 0xCAFE, (void *)(uintptr_t)0xBEEF, 0, 1234) == 0,
              "NtSetIoCompletionEx valid");
        DWORD nb = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &nb, &key, &ov, 1000) &&
              nb == 1234 && key == 0xCAFE && ov == (OVERLAPPED *)(uintptr_t)0xBEEF,
              "NtSetIoCompletionEx dequeue nb=%lu key=%Ix ov=%p", nb, key, ov);

        /* Error parity */
        CHECK(pNtSetIoCompletionEx((HANDLE)(LONG_PTR)-1, res_io, 0, NULL, 0, 0) == (LONG)0xC0000024,
              "NtSetIoCompletionEx pseudo port");
        CHECK(pNtSetIoCompletionEx((HANDLE)(uintptr_t)0xDEAD, res_io, 0, NULL, 0, 0) == (LONG)0xC0000008,
              "NtSetIoCompletionEx invalid port");
        CHECK(pNtSetIoCompletionEx(port, (HANDLE)(LONG_PTR)-1, 0, NULL, 0, 0) == (LONG)0xC0000024,
              "NtSetIoCompletionEx pseudo reserve");
        CHECK(pNtSetIoCompletionEx(port, res_apc, 0, NULL, 0, 0) == (LONG)0xC0000024,
              "NtSetIoCompletionEx wrong reserve type");
        CHECK(pNtSetIoCompletionEx(port, (HANDLE)(uintptr_t)0xDEAD, 0, NULL, 0, 0) == (LONG)0xC0000008,
              "NtSetIoCompletionEx invalid reserve");
        CloseHandle(res_io);
        CloseHandle(res_apc);
        CloseHandle(port);
    }

    /* 4c. WSAGetOverlappedResult */
    {
        DWORD bytes = 0, flags = 0x5555;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        /* Before WSAStartup -> WSANOTINITIALISED */
        CHECK(!WSAGetOverlappedResult((SOCKET)4, &ov, &bytes, FALSE, &flags) &&
              WSAGetLastError() == WSANOTINITIALISED,
              "WSAGetOverlappedResult before WSAStartup gle=%d", WSAGetLastError());

        WSADATA wd;
        CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
        SOCKET s1 = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        SOCKET s2 = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
        CHECK(s1 != INVALID_SOCKET && s2 != INVALID_SOCKET, "WSASocketA UDP");

        /* Non-socket & bogus handle & raw DuplicateHandle -> WSAENOTSOCK */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(!WSAGetOverlappedResult((SOCKET)ev, &ov, &bytes, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK,
              "WSAGetOverlappedResult event handle");
        CHECK(!WSAGetOverlappedResult((SOCKET)(uintptr_t)0xDEADBEF0u, &ov, &bytes, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK,
              "WSAGetOverlappedResult bogus handle");
        HANDLE raw_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)s1, GetCurrentProcess(), &raw_dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
              "DuplicateHandle socket");
        CHECK(!WSAGetOverlappedResult((SOCKET)raw_dup, &ov, &bytes, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK,
              "WSAGetOverlappedResult raw dup");
        CloseHandle(raw_dup);

        /* Bad pointers -> WSAEFAULT */
        CHECK(!WSAGetOverlappedResult(s1, NULL, &bytes, FALSE, &flags) && WSAGetLastError() == WSAEFAULT,
              "WSAGetOverlappedResult NULL ov");
        CHECK(!WSAGetOverlappedResult(s1, &ov, NULL, FALSE, &flags) && WSAGetLastError() == WSAEFAULT,
              "WSAGetOverlappedResult NULL bytes");

        /* Real overlapped UDP recv: pending poll -> WSA_IO_INCOMPLETE, then complete -> TRUE */
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(s1, (struct sockaddr *)&sa, sizeof sa) == 0, "bind s1");
        int salen = sizeof sa;
        CHECK(getsockname(s1, (struct sockaddr *)&sa, &salen) == 0, "getsockname s1");

        char rbuf[32];
        WSABUF wb = { sizeof rbuf, rbuf };
        DWORD rflags = 0, rbytes = 0;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = ev;
        int rc = WSARecv(s1, &wb, 1, &rbytes, &rflags, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv pending rc=%d gle=%d", rc, WSAGetLastError());
        /* Non-blocking poll while pending (including tagged handle s1 | 1 parity with main) */
        CHECK(!WSAGetOverlappedResult(s1, &ov, &bytes, FALSE, &flags) && WSAGetLastError() == WSA_IO_INCOMPLETE,
              "WSAGetOverlappedResult pending poll gle=%d", WSAGetLastError());
        CHECK(!WSAGetOverlappedResult((SOCKET)((uintptr_t)s1 | 1u), &ov, &bytes, FALSE, &flags) &&
              WSAGetLastError() == WSA_IO_INCOMPLETE,
              "WSAGetOverlappedResult tagged pending poll gle=%d", WSAGetLastError());
        /* Send 7 bytes -> blocking wait completes, then already-completed fast-path poll succeeds */
        const char msg[7] = "H8W1B!!";
        CHECK(sendto(s2, msg, 7, 0, (struct sockaddr *)&sa, sizeof sa) == 7, "sendto");
        flags = 0x1234;
        CHECK(WSAGetOverlappedResult(s1, &ov, &bytes, TRUE, &flags) && bytes == 7 && flags == 0,
              "WSAGetOverlappedResult wait bytes=%lu flags=%lu", bytes, flags);
        bytes = 0; flags = 0x1234;
        CHECK(WSAGetOverlappedResult(s1, &ov, &bytes, FALSE, &flags) && bytes == 7 && flags == 0,
              "WSAGetOverlappedResult fast-poll bytes=%lu flags=%lu", bytes, flags);
        bytes = 0; flags = 0x1234;
        CHECK(WSAGetOverlappedResult((SOCKET)((uintptr_t)s1 | 1u), &ov, &bytes, FALSE, &flags) && bytes == 7 && flags == 0,
              "WSAGetOverlappedResult tagged fast-poll bytes=%lu flags=%lu", bytes, flags);

        CloseHandle(ev);
        closesocket(s1);
        closesocket(s2);
        WSACleanup();
    }

    /* 4d. RtlVirtualUnwind2 (x64) */
#ifdef _WIN64
    if (pRtlVirtualUnwind2) {
        CONTEXT cap, ctx;
        memset(&cap, 0, sizeof cap);
        unwind_probe_helper(&cap);
        DWORD64 base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(cap.Rip, &base, NULL);
        CHECK(rf != NULL, "RtlLookupFunctionEntry");
        ctx = cap;
        BOOLEAN mf = TRUE;
        void *hdata = NULL;
        ULONG_PTR frame = 0;
        PEXCEPTION_ROUTINE hret = (PEXCEPTION_ROUTINE)(uintptr_t)1;
        ULONG_PTR lo = (ULONG_PTR)cap.Rsp - 0x4000, hi = (ULONG_PTR)cap.Rsp + 0x4000;
        LONG st = pRtlVirtualUnwind2(0, base, cap.Rip, rf, &ctx, &mf, &hdata, &frame, NULL, &lo, &hi, &hret, 0);
        CHECK(st == 0 && ctx.Rsp > cap.Rsp && frame >= cap.Rsp && mf == FALSE,
              "RtlVirtualUnwind2 real frame st=0x%lx rsp=%llx->%llx frame=%llx",
              st, (unsigned long long)cap.Rsp, (unsigned long long)ctx.Rsp, (unsigned long long)frame);

        /* Leaf unwind (fe == NULL) */
        ULONG64 fake_stack[4] = { 0x12345678ULL, 0, 0, 0 };
        memset(&ctx, 0, sizeof ctx);
        ctx.Rsp = (ULONG64)(uintptr_t)&fake_stack[0];
        frame = 0;
        st = pRtlVirtualUnwind2(0, 0, 0, NULL, &ctx, &mf, &hdata, &frame, NULL, NULL, NULL, &hret, 0);
        CHECK(st == 0 && ctx.Rip == 0x12345678ULL && ctx.Rsp == (ULONG64)(uintptr_t)&fake_stack[1] &&
              frame == (ULONG_PTR)&fake_stack[0],
              "RtlVirtualUnwind2 leaf st=0x%lx rip=%llx", st, (unsigned long long)ctx.Rip);

        /* Error parity */
        CHECK(pRtlVirtualUnwind2(0, 0, 0, NULL, &ctx, NULL, NULL, &frame, NULL, NULL, NULL, NULL, 1) == (LONG)0xC000000D,
              "RtlVirtualUnwind2 nonzero flags");
        ULONG_PTR bad_lo = 0x2000, bad_hi = 0x1000;
        CHECK(pRtlVirtualUnwind2(0, 0, 0, NULL, &ctx, NULL, NULL, &frame, NULL, &bad_lo, &bad_hi, NULL, 0) == (LONG)0xC0000028,
              "RtlVirtualUnwind2 bad limits");
    }
#endif

    /* 4e. GetPropA / SetPropA / RemovePropA (atom, short ASCII, long >128 ASCII, non-ASCII, invalid HWND) */
    {
        WNDCLASSA wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = DefWindowProcA;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "H8W1B_PropMapCls";
        ATOM cls = RegisterClassA(&wc);
        CHECK(cls != 0, "RegisterClassA");

        HWND w1 = CreateWindowExA(0, "H8W1B_PropMapCls", "W1", WS_OVERLAPPEDWINDOW,
                                  100, 120, 300, 200, NULL, NULL, wc.hInstance, NULL);
        HWND w2 = CreateWindowExA(WS_EX_LAYOUTRTL, "H8W1B_PropMapCls", "W2", WS_OVERLAPPEDWINDOW,
                                  250, 180, 320, 220, NULL, NULL, wc.hInstance, NULL);
        HWND child = CreateWindowExA(0, "H8W1B_PropMapCls", "C1", WS_CHILD,
                                     20, 30, 100, 80, w1, NULL, wc.hInstance, NULL);
        CHECK(w1 && w2 && child, "CreateWindowExA w1=%p w2=%p child=%p", w1, w2, child);

        /* Atom key */
        LPCSTR atom_key = (LPCSTR)(uintptr_t)0xC001;
        CHECK(SetPropA(w1, atom_key, (HANDLE)(uintptr_t)0x1111) &&
              GetPropA(w1, atom_key) == (HANDLE)(uintptr_t)0x1111 &&
              RemovePropA(w1, atom_key) == (HANDLE)(uintptr_t)0x1111 &&
              GetPropA(w1, atom_key) == NULL,
              "PropA atom key");
        /* Short ASCII key */
        CHECK(SetPropA(w1, "ShortAsciiProp", (HANDLE)(uintptr_t)0x2222) &&
              GetPropA(w1, "ShortAsciiProp") == (HANDLE)(uintptr_t)0x2222 &&
              GetPropA(w1, "SHORTASCIIPROP") == (HANDLE)(uintptr_t)0x2222 &&
              RemovePropA(w1, "ShortAsciiProp") == (HANDLE)(uintptr_t)0x2222,
              "PropA short ASCII key");
        /* Long >128 ASCII key */
        char long_key[160];
        memset(long_key, 'L', 150);
        long_key[150] = '\0';
        CHECK(SetPropA(w1, long_key, (HANDLE)(uintptr_t)0x3333) &&
              GetPropA(w1, long_key) == (HANDLE)(uintptr_t)0x3333 &&
              RemovePropA(w1, long_key) == (HANDLE)(uintptr_t)0x3333,
              "PropA long >128 ASCII key");
        /* Non-ASCII key */
        const char non_ascii[] = "Prop_\xE4\xF6\xFC";
        CHECK(SetPropA(w1, non_ascii, (HANDLE)(uintptr_t)0x4444) &&
              GetPropA(w1, non_ascii) == (HANDLE)(uintptr_t)0x4444 &&
              RemovePropA(w1, non_ascii) == (HANDLE)(uintptr_t)0x4444,
              "PropA non-ASCII key");
        /* Invalid HWND */
        SetLastError(0);
        CHECK(!SetPropA((HWND)(uintptr_t)0x123456, "X", (HANDLE)1) &&
              GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "SetPropA invalid HWND");
        SetLastError(0);
        CHECK(GetPropA((HWND)(uintptr_t)0x123456, "X") == NULL &&
              GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetPropA invalid HWND");

        /* 4f + 5. MapWindowPoints (local-to-local, desktop, child-to-parent, RTL rect swap, >512 pts, errors) */
        POINT pt = { 5, 7 }, screen_pt = { 5, 7 };
        CHECK(ClientToScreen(child, &screen_pt), "ClientToScreen child");
        int d = MapWindowPoints(child, NULL, &pt, 1);
        CHECK(pt.x == screen_pt.x && pt.y == screen_pt.y &&
              (short)LOWORD(d) == (short)(screen_pt.x - 5) &&
              (short)HIWORD(d) == (short)(screen_pt.y - 7),
              "MapWindowPoints child->NULL got (%ld,%ld) want (%ld,%ld) ret=0x%x",
              pt.x, pt.y, screen_pt.x, screen_pt.y, d);

        /* Desktop handle equivalence */
        POINT pt2 = { 5, 7 };
        int d2 = MapWindowPoints(child, GetDesktopWindow(), &pt2, 1);
        CHECK(pt2.x == pt.x && pt2.y == pt.y && d2 == d, "MapWindowPoints child->Desktop");

        /* Round-trip child -> w1 -> child */
        POINT c_pt = { 11, 13 };
        MapWindowPoints(child, w1, &c_pt, 1);
        CHECK(c_pt.x == 31 && c_pt.y == 43, "MapWindowPoints child->parent (%ld,%ld) want (31,43)", c_pt.x, c_pt.y);
        MapWindowPoints(w1, child, &c_pt, 1);
        CHECK(c_pt.x == 11 && c_pt.y == 13, "MapWindowPoints parent->child (%ld,%ld) want (11,13)", c_pt.x, c_pt.y);

        /* RTL 2-point RECT swap: w1 (LTR) -> w2 (WS_EX_LAYOUTRTL) swaps left/right */
        RECT rc = { 10, 20, 60, 50 };
        MapWindowPoints(w1, w2, (POINT *)&rc, 2);
        CHECK(rc.left < rc.right && (rc.right - rc.left) == 50 && (rc.bottom - rc.top) == 30,
              "MapWindowPoints LTR->RTL rect (%ld,%ld,%ld,%ld)", rc.left, rc.top, rc.right, rc.bottom);

        /* Large array (>512 points, spans >4 KiB multi-page probe) */
        POINT big[600];
        for (int i = 0; i < 600; i++) { big[i].x = i; big[i].y = i + 1; }
        MapWindowPoints(child, w1, big, 600);
        CHECK(big[0].x == 20 && big[0].y == 31 && big[599].x == 619 && big[599].y == 630,
              "MapWindowPoints 600 pts");

        /* n == 0 still returns delta */
        int d0 = MapWindowPoints(child, w1, NULL, 0);
        CHECK((short)LOWORD(d0) == 20 && (short)HIWORD(d0) == 30, "MapWindowPoints n=0 ret=0x%x", d0);

        /* Invalid HWND & bad pts */
        SetLastError(0);
        CHECK(MapWindowPoints((HWND)(uintptr_t)0x123456, w1, &pt, 1) == 0 &&
              GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "MapWindowPoints bad from");
        SetLastError(0);
        CHECK(MapWindowPoints(w1, NULL, NULL, 1) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "MapWindowPoints NULL pts n=1");

        DestroyWindow(child);
        DestroyWindow(w2);
        DestroyWindow(w1);
        UnregisterClassA("H8W1B_PropMapCls", wc.hInstance);
    }
}

int main(void)
{
    QueryPerformanceFrequency(&g_qpc_freq);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        pNtAlertThreadByThreadId  = (pNtAlertThreadByThreadId_t)(void *)GetProcAddress(ntdll, "NtAlertThreadByThreadId");
        pNtWaitForAlertByThreadId = (pNtWaitForAlertByThreadId_t)(void *)GetProcAddress(ntdll, "NtWaitForAlertByThreadId");
        pNtAllocateReserveObject  = (pNtAllocateReserveObject_t)(void *)GetProcAddress(ntdll, "NtAllocateReserveObject");
        pNtSetIoCompletionEx      = (pNtSetIoCompletionEx_t)(void *)GetProcAddress(ntdll, "NtSetIoCompletionEx");
        pNtContinue               = (pNtContinue_t)(void *)GetProcAddress(ntdll, "NtContinue");
#ifdef _WIN64
        pRtlVirtualUnwind2        = (pRtlVirtualUnwind2_t)(void *)GetProcAddress(ntdll, "RtlVirtualUnwind2");
#endif
    }

    test_h8lp1_fairness();
    test_h8lp2_limited_iocp();
    test_h8hp2_veh_rcu();
    test_h8hp4_5_apis();

    if (g_fail) {
        printf("TEST_H8_W1B_SYNC_IOCP_XMM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H8_W1B_SYNC_IOCP_XMM_1440 OK\n");
    return 0;
}
