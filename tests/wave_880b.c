/*
 * Wave 880B regression test:
 *   1. P0 concurrent writer + IsBadWritePtr race (0 lost updates via atomic lock addb $0)
 *   2. Zero-syscall IsBadReadPtr / IsBadWritePtr / IsBadCodePtr / IsBadStringPtrA / W parity
 *      (valid, RO, PAGE_NOACCESS, PAGE_GUARD, NULL, len==0, wraparound, page-straddling)
 *   3. Lock-free threadpool magic validation (bogus/unaligned/RO/forged/wrong-kind/freed pointers)
 *      + multi-threaded work/timer/wait concurrency (timer_main & wait_set lock-drop paths)
 *   4. Mailslot c->mu guest-pointer lift (GetMailslotInfo, write/read, server close cancel)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- Part 1: Concurrent writer + IsBadWritePtr stress test ---- */
struct race_ctx {
    BYTE *buf;
    volatile LONG ready;
    volatile LONG stop;
    volatile LONG bad_seen;
    volatile LONG probes;
};

static DWORD WINAPI probe_thread(void *arg)
{
    struct race_ctx *rc = (struct race_ctx *)arg;
    InterlockedExchange(&rc->ready, 1);
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        if (IsBadWritePtr(rc->buf, 8192))
            InterlockedIncrement(&rc->bad_seen);
        InterlockedIncrement(&rc->probes);
    }
    return 0;
}

static void test_concurrent_isbadwriteptr(void)
{
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL);
    if (!buf) return;
    volatile LONG *p0 = (volatile LONG *)buf;
    volatile LONG *p1 = (volatile LONG *)(buf + 4096);
    *p0 = 0;
    *p1 = 0;

    struct race_ctx rc = { buf, 0, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, probe_thread, &rc, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        while (!InterlockedCompareExchange(&rc.ready, 0, 0)) Sleep(0);
        for (int i = 0; i < 200000; i++) {
            InterlockedIncrement(p0);
            InterlockedIncrement(p1);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
    CHECK(*p0 == 200000, "p0=%ld (expected 200000)", (long)*p0);
    CHECK(*p1 == 200000, "p1=%ld (expected 200000)", (long)*p1);
    CHECK(rc.bad_seen == 0, "bad_seen=%ld", (long)rc.bad_seen);
    CHECK(rc.probes > 0, "probes=%ld", (long)rc.probes);
    VirtualFree(buf, 0, MEM_RELEASE);
}

/* ---- Part 2: IsBad*Ptr parity ---- */
static void test_isbad_parity(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL);
    if (!p) return;
    DWORD oldp = 0;
    MEMORY_BASIC_INFORMATION mbi;

    /* NULL, zero-length, unmapped, wraparound */
    CHECK(!IsBadReadPtr(NULL, 0));
    CHECK(IsBadReadPtr(NULL, 1));
    CHECK(!IsBadWritePtr(NULL, 0));
    CHECK(IsBadWritePtr(NULL, 1));
    CHECK(!IsBadReadPtr((void *)(uintptr_t)0x12340000, 0));
    CHECK(!IsBadWritePtr((void *)(uintptr_t)0x12340000, 0));
    CHECK(IsBadReadPtr((void *)(uintptr_t)-4, 8));
    CHECK(IsBadWritePtr((void *)(uintptr_t)-4, 8));
    CHECK(IsBadCodePtr(NULL));
    CHECK(!IsBadCodePtr((FARPROC)(void *)test_isbad_parity));

    /* Valid RW multi-page */
    CHECK(!IsBadReadPtr(p, 0x3000));
    CHECK(!IsBadWritePtr(p, 0x3000));

    /* Read-only page: readable, NOT writable */
    CHECK(VirtualProtect(p + 0x1000, 0x1000, PAGE_READONLY, &oldp));
    CHECK(!IsBadReadPtr(p + 0x1000, 0x1000));
    CHECK(IsBadWritePtr(p + 0x1000, 1));
    CHECK(IsBadWritePtr(p + 0x1000, 0x1000));
    /* Spanning RW -> RO: readable, NOT writable */
    CHECK(!IsBadReadPtr(p + 0x800, 0x1000));
    CHECK(IsBadWritePtr(p + 0x800, 0x1000));

    /* PAGE_NOACCESS on page 2 */
    CHECK(VirtualProtect(p + 0x2000, 0x1000, PAGE_NOACCESS, &oldp));
    CHECK(IsBadReadPtr(p + 0x2000, 1));
    CHECK(IsBadWritePtr(p + 0x2000, 1));
    CHECK(IsBadReadPtr(p + 0x1800, 0x1000));
    CHECK(IsBadWritePtr(p, 0x3000));

    /* PAGE_GUARD | PAGE_READWRITE: IsBadReadPtr consumes guard and returns TRUE once */
    CHECK(VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(IsBadReadPtr(p, 16));
    CHECK(VirtualQuery(p, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE);
    CHECK(!IsBadReadPtr(p, 16));

    /* PAGE_GUARD | PAGE_READWRITE: IsBadWritePtr consumes guard and returns TRUE once */
    CHECK(VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(IsBadWritePtr(p, 16));
    CHECK(VirtualQuery(p, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE);
    CHECK(!IsBadWritePtr(p, 16));

    /* PAGE_GUARD | PAGE_READONLY: IsBadWritePtr consumes guard, still returns TRUE on second call */
    CHECK(VirtualProtect(p, 0x1000, PAGE_READONLY | PAGE_GUARD, &oldp));
    CHECK(IsBadWritePtr(p, 16));
    CHECK(VirtualQuery(p, &mbi, sizeof mbi) && mbi.Protect == PAGE_READONLY);
    CHECK(IsBadWritePtr(p, 16));
    CHECK(!IsBadReadPtr(p, 16));
    CHECK(VirtualProtect(p, 0x1000, PAGE_READWRITE, &oldp));

    /* IsBadStringPtrA / IsBadStringPtrW */
    CHECK(!IsBadStringPtrA(NULL, 0));
    CHECK(IsBadStringPtrA(NULL, 1));
    CHECK(!IsBadStringPtrW(NULL, 0));
    CHECK(IsBadStringPtrW(NULL, 1));
    CHECK(IsBadStringPtrA((const char *)(uintptr_t)-2, 4));
    CHECK(IsBadStringPtrW((const WCHAR *)(uintptr_t)-1, 2));

    /* NUL right before PAGE_NOACCESS page 2 -> stops before page 2 */
    CHECK(VirtualProtect(p + 0x1000, 0x1000, PAGE_READWRITE, &oldp));
    p[0x1FFC] = 'a'; p[0x1FFD] = 'b'; p[0x1FFE] = 'c'; p[0x1FFF] = '\0';
    CHECK(!IsBadStringPtrA((const char *)(p + 0x1FFC), 100));
    p[0x1FFF] = 'd';   /* no NUL before page 2 */
    CHECK(IsBadStringPtrA((const char *)(p + 0x1FFC), 100));
    CHECK(!IsBadStringPtrA((const char *)(p + 0x1FFC), 4));

    /* WCHAR string terminating at 0x1FFE..0x1FFF */
    WCHAR *ws = (WCHAR *)(p + 0x1FFA);
    ws[0] = L'x'; ws[1] = L'y'; ws[2] = 0;
    CHECK(!IsBadStringPtrW(ws, 100));
    ws[2] = L'z';
    CHECK(IsBadStringPtrW(ws, 100));
    CHECK(!IsBadStringPtrW(ws, 3));
    /* Odd-aligned WCHAR straddling [0x1FFF (RW), 0x2000 (NOACCESS)] */
    CHECK(IsBadStringPtrW((const WCHAR *)(p + 0x1FFF), 1));

    /* PAGE_GUARD with IsBadStringPtrA / W */
    p[0] = 'h'; p[1] = 0;
    CHECK(VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(IsBadStringPtrA((const char *)p, 8));
    CHECK(!IsBadStringPtrA((const char *)p, 8));
    ((WCHAR *)p)[0] = L'h'; ((WCHAR *)p)[1] = 0;
    CHECK(VirtualProtect(p, 0x1000, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECK(IsBadStringPtrW((const WCHAR *)p, 8));
    CHECK(!IsBadStringPtrW((const WCHAR *)p, 8));

    VirtualFree(p, 0, MEM_RELEASE);
}

/* ---- Part 3: Threadpool lock-free validation + concurrent stress ---- */
static volatile LONG g_work_count;
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement((volatile LONG *)ctx);
}

static DWORD WINAPI submit_worker(void *arg)
{
    PTP_WORK w = (PTP_WORK)arg;
    for (int i = 0; i < 500; i++)
        SubmitThreadpoolWork(w);
    return 0;
}

static volatile LONG g_timer_count;
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    InterlockedIncrement((volatile LONG *)ctx);
}

struct wait_item_ctx {
    volatile LONG *fired;
    HANDLE done_ev;
};

static volatile LONG g_wait_count;
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    struct wait_item_ctx *c = (struct wait_item_ctx *)ctx;
    InterlockedIncrement(c->fired);
    SetEvent(c->done_ev);
}

struct wait_storm_arg {
    HANDLE start_ev;
    volatile LONG *fired;
};

static DWORD WINAPI wait_storm_thread(void *arg)
{
    struct wait_storm_arg *a = (struct wait_storm_arg *)arg;
    WaitForSingleObject(a->start_ev, INFINITE);
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE done_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    struct wait_item_ctx wctx = { a->fired, done_ev };
    for (int i = 0; i < 20; i++) {
        PTP_WAIT w = CreateThreadpoolWait(wait_cb, &wctx, NULL);
        if (w) {
            SetThreadpoolWait(w, ev, NULL);
            WaitForSingleObject(done_ev, 10000);
            WaitForThreadpoolWaitCallbacks(w, FALSE);
            CloseThreadpoolWait(w);
        }
    }
    CloseHandle(done_ev);
    CloseHandle(ev);
    return 0;
}

static void test_threadpool_validation_and_perf(void)
{
    /* Bogus / unaligned / unmapped / RO / forged pointers must all fail safely */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro != NULL);
    if (ro) {
        memset(ro, 0xA5, 4096);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    }
    void *bad_tp = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_tp != NULL);
    void *bad_ptrs[] = {
        NULL,
        (void *)(uintptr_t)0x3,
        bad_tp,
        ro,
        ro ? ro + 1 : NULL,
    };
    for (size_t i = 0; i < sizeof(bad_ptrs) / sizeof(bad_ptrs[0]); i++) {
        void *bp = bad_ptrs[i];
        SubmitThreadpoolWork((PTP_WORK)bp);
        WaitForThreadpoolWorkCallbacks((PTP_WORK)bp, FALSE);
        CloseThreadpoolWork((PTP_WORK)bp);
        SetThreadpoolTimer((PTP_TIMER)bp, NULL, 0, 0);
        CHECK(!IsThreadpoolTimerSet((PTP_TIMER)bp));
        CloseThreadpoolTimer((PTP_TIMER)bp);
        SetThreadpoolWait((PTP_WAIT)bp, NULL, NULL);
        CloseThreadpoolWait((PTP_WAIT)bp);
        CloseThreadpool((PTP_POOL)bp);
        CloseThreadpoolCleanupGroup((PTP_CLEANUP_GROUP)bp);
        CHECK(!DeleteTimerQueueEx(bp, NULL));
        CHECK(!UnregisterWaitEx(bp, NULL));
    }
    if (bad_tp) VirtualFree(bad_tp, 0, MEM_RELEASE);

    /* Cross-kind mismatch: pass a live PTP_WORK to timer/wait/group APIs */
    g_work_count = 0;
    PTP_WORK w = CreateThreadpoolWork(work_cb, (PVOID)&g_work_count, NULL);
    CHECK(w != NULL);
    if (w) {
        CHECK(!IsThreadpoolTimerSet((PTP_TIMER)w));
        CloseThreadpoolTimer((PTP_TIMER)w);
        CloseThreadpoolWait((PTP_WAIT)w);
        CloseThreadpoolCleanupGroup((PTP_CLEANUP_GROUP)w);
        /* Multi-threaded submit stress (4 x 500 = 2000) */
        HANDLE ths[4];
        for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, submit_worker, w, 0, NULL);
        WaitForMultipleObjects(4, ths, TRUE, INFINITE);
        for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(g_work_count == 2000, "work_count=%ld", (long)g_work_count);
        CloseThreadpoolWork(w);
        /* Freed pointer must now be rejected safely */
        SubmitThreadpoolWork(w);
    }

    /* Concurrent timers firing + closing (exercises timer_main unlock before submit) */
    g_timer_count = 0;
    FILETIME ft_now = { 0, 0 };
    PTP_TIMER timers[32];
    for (int i = 0; i < 32; i++) {
        timers[i] = CreateThreadpoolTimer(timer_cb, (PVOID)&g_timer_count, NULL);
        CHECK(timers[i] != NULL);
        if (timers[i]) SetThreadpoolTimer(timers[i], &ft_now, 0, 0);
    }
    for (int tries = 0; tries < 500 && InterlockedCompareExchange(&g_timer_count, 0, 0) < 32; tries++)
        Sleep(5);
    for (int i = 0; i < 32; i++) {
        if (timers[i]) {
            WaitForThreadpoolTimerCallbacks(timers[i], FALSE);
            CloseThreadpoolTimer(timers[i]);
        }
    }
    CHECK(g_timer_count == 32, "timer_count=%ld", (long)g_timer_count);

    /* Concurrent wait storm (exercises wait_set unlock before CreateThread + waiter_spawning) */
    g_wait_count = 0;
    HANDLE start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct wait_storm_arg wsa = { start_ev, &g_wait_count };
    HANDLE wths[4];
    for (int i = 0; i < 4; i++) wths[i] = CreateThread(NULL, 0, wait_storm_thread, &wsa, 0, NULL);
    Sleep(10);
    SetEvent(start_ev);
    WaitForMultipleObjects(4, wths, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) CloseHandle(wths[i]);
    CloseHandle(start_ev);
    CHECK(g_wait_count == 80, "wait_count=%ld", (long)g_wait_count);

    /* Cleanup group double-close must be a safe no-op */
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL);
    if (cg) {
        CloseThreadpoolCleanupGroup(cg);
        CloseThreadpoolCleanupGroup(cg);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- Part 4: Mailslot c->mu lift sanity ---- */
static void test_mailslot_cmulift(void)
{
    HANDLE srv = CreateMailslotW(L"\\\\.\\mailslot\\wave880b_slot", 0, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    DWORD max_sz = 99, next_sz = 99, cnt = 99, to = 99;
    CHECK(GetMailslotInfo(srv, &max_sz, &next_sz, &cnt, &to));
    CHECK(next_sz == MAILSLOT_NO_MESSAGE && cnt == 0 && to == 0);

    HANDLE cli = CreateFileW(L"\\\\.\\mailslot\\wave880b_slot", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "err=%lu", GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        const char msg[] = "wave880b-hello";
        DWORD wr = 0;
        CHECK(WriteFile(cli, msg, (DWORD)sizeof(msg), &wr, NULL) && wr == sizeof(msg));

        CHECK(GetMailslotInfo(srv, &max_sz, &next_sz, &cnt, &to));
        CHECK(next_sz == sizeof(msg) && cnt == 1);

        char rbuf[64] = { 0 };
        DWORD rd = 0;
        CHECK(ReadFile(srv, rbuf, sizeof(rbuf), &rd, NULL) && rd == sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0);

        /* Bad write buffer must fail cleanly without faulting under lock */
        void *bad_wr = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_wr != NULL);
        if (bad_wr) {
            SetLastError(0);
            CHECK(!WriteFile(cli, bad_wr, 16, &wr, NULL));
            VirtualFree(bad_wr, 0, MEM_RELEASE);
        }
        CloseHandle(cli);
    }
    CloseHandle(srv);
}

int main(void)
{
    test_concurrent_isbadwriteptr();
    test_isbad_parity();
    test_threadpool_validation_and_perf();
    test_mailslot_cmulift();
    if (fails) {
        printf("WAVE_880B FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_880B OK\n");
    return 0;
}
