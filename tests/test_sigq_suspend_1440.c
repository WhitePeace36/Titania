/*
 * Regression test for SIB-SIGQ-1: SIG_SUSPEND RT-signal queue exhaustion (SigQ),
 * stale suspend_handler fast-path livelock prevention, susp_seen cleanup,
 * SUSP_SELF, and x64 SPECIAL_USER_APC coalescing.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

#ifdef _WIN64
#define CTX_PC Rip
#else
#define CTX_PC Eip
#endif
typedef CONTEXT __attribute__((aligned(16))) aligned_context;

static int read_sigq(long *cur, long *lim)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\status", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[4096];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &got, NULL);
    CloseHandle(h);
    if (!ok || got == 0) return 0;
    buf[got] = '\0';
    const char *p = strstr(buf, "SigQ:");
    if (!p) return 0;
    return sscanf(p + 5, "%ld/%ld", cur, lim) == 2;
}

static long sample_sigq_delta(long base, long *peak)
{
    long cur = 0, lim = 0;
    if (!read_sigq(&cur, &lim)) return 0;
    long d = cur - base;
    if (d > *peak) *peak = d;
    return d;
}

/* ---- Test 1 & 2: busy workers for rapid SuspendThread/ResumeThread storms ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG ticks;
} spin_worker_t;

static DWORD WINAPI spin_worker(void *arg)
{
    spin_worker_t *w = (spin_worker_t *)arg;
    while (!InterlockedCompareExchange(&w->stop, 0, 0)) {
        InterlockedIncrement(&w->ticks);
    }
    return 0;
}

static void test_single_target_storm(void)
{
    long base = 0, lim = 0, peak = 0;
    CHECK(read_sigq(&base, &lim), "cannot read Z:\\proc\\self\\status SigQ");

    spin_worker_t w = { 0, 0 };
    HANDLE th = CreateThread(NULL, 0, spin_worker, &w, 0, NULL);
    CHECK(th != NULL, "CreateThread failed (%lu)", GetLastError());
    if (!th) return;

    DWORD deadline = GetTickCount() + 2000;
    while (InterlockedCompareExchange(&w.ticks, 0, 0) < 10 && (int)(deadline - GetTickCount()) > 0)
        Sleep(1);
    CHECK(InterlockedCompareExchange(&w.ticks, 0, 0) >= 10, "worker did not start");

    const int iters = 3000;
    for (int i = 0; i < iters; i++) {
        DWORD s = SuspendThread(th);
        if (s == (DWORD)-1) {
            CHECK(0, "SuspendThread iter %d failed (%lu)", i, GetLastError());
            break;
        }
        DWORD r = ResumeThread(th);
        if (r == (DWORD)-1) {
            CHECK(0, "ResumeThread iter %d failed (%lu)", i, GetLastError());
            break;
        }
        if ((i & 255) == 255)
            sample_sigq_delta(base, &peak);
    }
    sample_sigq_delta(base, &peak);

    /* Unmodified 56bbb514b queues ~1000-3000 SIG_SUSPEND entries here; coalescing caps it <= 2 per thread. */
    CHECK(peak < 128, "SigQ spiked by %ld during %d tight suspend/resume cycles (base=%ld lim=%ld)",
          peak, iters, base, lim);

    /* Verify worker makes immediate forward progress (no stale-signal livelock). */
    LONG before = InterlockedCompareExchange(&w.ticks, 0, 0);
    deadline = GetTickCount() + 500;
    while (InterlockedCompareExchange(&w.ticks, 0, 0) - before < 1000 && (int)(deadline - GetTickCount()) > 0)
        Sleep(1);
    LONG progressed = InterlockedCompareExchange(&w.ticks, 0, 0) - before;
    CHECK(progressed >= 1000, "worker livelocked after storm (progressed=%ld)", progressed);

    InterlockedExchange(&w.stop, 1);
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "worker did not exit");
    CloseHandle(th);
}

typedef struct {
    HANDLE targets[2];
    volatile LONG *err_cnt;
    volatile LONG *peak_delta;
    long base;
} storm_ctx_t;

static DWORD WINAPI multi_suspender(void *arg)
{
    storm_ctx_t *c = (storm_ctx_t *)arg;
    for (int i = 0; i < 1200; i++) {
        HANDLE h = c->targets[i & 1];
        if (SuspendThread(h) == (DWORD)-1) {
            InterlockedIncrement(c->err_cnt);
            break;
        }
        if ((i & 63) == 0) {
            aligned_context ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(h, &ctx) || ctx.CTX_PC == 0)
                InterlockedIncrement(c->err_cnt);
        }
        if (ResumeThread(h) == (DWORD)-1) {
            InterlockedIncrement(c->err_cnt);
            break;
        }
        if ((i & 255) == 255) {
            long cur = 0, lim = 0;
            if (read_sigq(&cur, &lim)) {
                long d = cur - c->base;
                long old = InterlockedCompareExchange(c->peak_delta, 0, 0);
                while (d > old) {
                    long prev = InterlockedCompareExchange(c->peak_delta, d, old);
                    if (prev == old) break;
                    old = prev;
                }
            }
        }
    }
    return 0;
}

static void test_multi_suspender_storm(void)
{
    long base = 0, lim = 0;
    read_sigq(&base, &lim);

    spin_worker_t w[2] = { { 0, 0 }, { 0, 0 } };
    HANDLE workers[2];
    for (int i = 0; i < 2; i++) {
        workers[i] = CreateThread(NULL, 0, spin_worker, &w[i], 0, NULL);
        CHECK(workers[i] != NULL, "worker %d CreateThread failed", i);
    }
    if (!workers[0] || !workers[1]) return;

    DWORD deadline = GetTickCount() + 2000;
    while ((InterlockedCompareExchange(&w[0].ticks, 0, 0) < 10 ||
            InterlockedCompareExchange(&w[1].ticks, 0, 0) < 10) &&
           (int)(deadline - GetTickCount()) > 0)
        Sleep(1);

    volatile LONG err_cnt = 0;
    volatile LONG peak = 0;
    storm_ctx_t sc = { { workers[0], workers[1] }, &err_cnt, &peak, base };
    HANDLE susp[2];
    for (int i = 0; i < 2; i++) {
        susp[i] = CreateThread(NULL, 0, multi_suspender, &sc, 0, NULL);
        CHECK(susp[i] != NULL, "suspender %d CreateThread failed", i);
    }
    for (int i = 0; i < 2; i++) {
        if (susp[i]) {
            CHECK(WaitForSingleObject(susp[i], 3000) == WAIT_OBJECT_0, "suspender %d hung", i);
            CloseHandle(susp[i]);
        }
    }
    CHECK(err_cnt == 0, "multi-suspender errors: %ld", err_cnt);
    CHECK(peak < 128, "multi-suspender SigQ peak delta=%ld", peak);

    for (int i = 0; i < 2; i++) {
        LONG before = InterlockedCompareExchange(&w[i].ticks, 0, 0);
        deadline = GetTickCount() + 500;
        while (InterlockedCompareExchange(&w[i].ticks, 0, 0) - before < 1000 &&
               (int)(deadline - GetTickCount()) > 0)
            Sleep(1);
        CHECK(InterlockedCompareExchange(&w[i].ticks, 0, 0) - before >= 1000,
              "worker %d stalled after multi-suspender storm", i);
        InterlockedExchange(&w[i].stop, 1);
        CHECK(WaitForSingleObject(workers[i], 2000) == WAIT_OBJECT_0, "worker %d exit", i);
        CloseHandle(workers[i]);
    }
}

/* ---- Test 3: In-region GetThreadContext + ResumeThread does not leave susp_seen stuck ---- */
typedef struct {
    volatile LONG phase;
    volatile LONG p1_ticks;
    volatile LONG p2_ticks;
} region_worker_t;

static __attribute__((noinline)) void phase2_spin(region_worker_t *w)
{
    while (InterlockedCompareExchange(&w->phase, 0, 0) == 1)
        InterlockedIncrement(&w->p2_ticks);
}

static DWORD WINAPI region_worker(void *arg)
{
    region_worker_t *w = (region_worker_t *)arg;
    while (InterlockedCompareExchange(&w->phase, 0, 0) == 0) {
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        if (ev) CloseHandle(ev);
        InterlockedIncrement(&w->p1_ticks);
    }
    phase2_spin(w);
    return 0;
}

static void test_in_region_get_context_fresh(void)
{
    region_worker_t w = { 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, region_worker, &w, 0, NULL);
    CHECK(th != NULL, "region_worker CreateThread failed");
    if (!th) return;

    DWORD deadline = GetTickCount() + 2000;
    while (InterlockedCompareExchange(&w.p1_ticks, 0, 0) < 5 && (int)(deadline - GetTickCount()) > 0)
        Sleep(1);

    for (int i = 0; i < 150; i++) {
        CHECK(SuspendThread(th) != (DWORD)-1, "phase1 suspend %d", i);
        aligned_context ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(th, &ctx), "phase1 GetThreadContext %d", i);
        CHECK(ResumeThread(th) != (DWORD)-1, "phase1 resume %d", i);
    }

    InterlockedExchange(&w.phase, 1);
    deadline = GetTickCount() + 2000;
    while (InterlockedCompareExchange(&w.p2_ticks, 0, 0) < 1000 && (int)(deadline - GetTickCount()) > 0)
        Sleep(1);
    CHECK(InterlockedCompareExchange(&w.p2_ticks, 0, 0) >= 1000, "phase2 did not run");

    CHECK(SuspendThread(th) != (DWORD)-1, "phase2 suspend");
    aligned_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(th, &ctx), "phase2 GetThreadContext");
    CHECK(ResumeThread(th) != (DWORD)-1, "phase2 resume");

    ULONG_PTR fn = (ULONG_PTR)(void *)&phase2_spin;
    CHECK(ctx.CTX_PC >= fn && ctx.CTX_PC < fn + 4096,
          "phase2 PC not inside phase2_spin (susp_seen sticky?): pc=%p fn=%p",
          (void *)ctx.CTX_PC, (void *)fn);

    InterlockedExchange(&w.phase, 2);
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "region_worker exit");
    CloseHandle(th);
}

/* ---- Test 4: Self-suspend (SUSP_SELF), nested suspend, and TerminateThread ---- */
typedef struct {
    HANDLE ready;
    volatile LONG resumed;
} self_susp_t;

static DWORD WINAPI self_susp_worker(void *arg)
{
    self_susp_t *s = (self_susp_t *)arg;
    SetEvent(s->ready);
    DWORD prev = SuspendThread(GetCurrentThread());
    if (prev != 0) return 100 + prev;
    InterlockedExchange(&s->resumed, 1);
    return 42;
}

static void test_self_nested_and_terminate(void)
{
    self_susp_t s = { CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, self_susp_worker, &s, 0, NULL);
    CHECK(th != NULL, "self_susp_worker CreateThread");
    if (th) {
        CHECK(WaitForSingleObject(s.ready, 2000) == WAIT_OBJECT_0, "self_susp ready");
        DWORD deadline = GetTickCount() + 2000;
        DWORD prev = 0;
        while ((int)(deadline - GetTickCount()) > 0) {
            prev = ResumeThread(th);
            if (prev == 1) break;
            Sleep(1);
        }
        CHECK(prev == 1, "ResumeThread on self-suspended thread returned %lu", prev);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "self_susp exit");
        DWORD code = 0;
        CHECK(GetExitCodeThread(th, &code) && code == 42, "self_susp exit code=%lu", code);
        CHECK(InterlockedCompareExchange(&s.resumed, 0, 0) == 1, "self_susp resumed flag");
        CloseHandle(th);
    }
    CloseHandle(s.ready);

    /* Nested suspend + TerminateThread while suspended. */
    spin_worker_t w = { 0, 0 };
    HANDLE t2 = CreateThread(NULL, 0, spin_worker, &w, 0, NULL);
    CHECK(t2 != NULL, "nested worker CreateThread");
    if (t2) {
        DWORD deadline = GetTickCount() + 2000;
        while (InterlockedCompareExchange(&w.ticks, 0, 0) < 10 && (int)(deadline - GetTickCount()) > 0)
            Sleep(1);
        CHECK(SuspendThread(t2) == 0, "nested suspend 1");
        CHECK(SuspendThread(t2) == 1, "nested suspend 2");
        CHECK(ResumeThread(t2) == 2, "nested resume 1");
        CHECK(TerminateThread(t2, 0x1234) != 0, "TerminateThread while suspended");
        CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0, "terminated thread wait");
        DWORD code = 0;
        CHECK(GetExitCodeThread(t2, &code) && code == 0x1234, "terminated exit code=%lx", code);
        CloseHandle(t2);
    }
}

#ifdef _WIN64
/* ---- Test 5 (x64): SPECIAL_USER_APC burst coalescing ---- */
typedef BOOL (WINAPI *pfn_QueueUserAPC2)(PAPCFUNC, HANDLE, ULONG_PTR, DWORD);
static volatile LONG g_apc_ran;
static void WINAPI special_apc_cb(ULONG_PTR param)
{
    (void)param;
    InterlockedIncrement(&g_apc_ran);
}

static void test_special_apc_sigq(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pfn_QueueUserAPC2 q2 = kb ? (pfn_QueueUserAPC2)(void *)GetProcAddress(kb, "QueueUserAPC2") : NULL;
    if (!q2) return;

    long base = 0, lim = 0, peak = 0;
    read_sigq(&base, &lim);

    spin_worker_t w = { 0, 0 };
    HANDLE th = CreateThread(NULL, 0, spin_worker, &w, 0, NULL);
    CHECK(th != NULL, "apc worker CreateThread");
    if (!th) return;

    DWORD deadline = GetTickCount() + 2000;
    while (InterlockedCompareExchange(&w.ticks, 0, 0) < 10 && (int)(deadline - GetTickCount()) > 0)
        Sleep(1);

    InterlockedExchange(&g_apc_ran, 0);
    CHECK(SuspendThread(th) != (DWORD)-1, "apc suspend");
    const int n = 256;
    for (int i = 0; i < n; i++) {
        CHECK(q2(special_apc_cb, th, (ULONG_PTR)i, 1 /* QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC */),
              "QueueUserAPC2 %d failed (%lu)", i, GetLastError());
    }
    sample_sigq_delta(base, &peak);
    CHECK(peak < 128, "QueueUserAPC2 burst spiked SigQ by %ld", peak);
    CHECK(ResumeThread(th) != (DWORD)-1, "apc resume");

    deadline = GetTickCount() + 2000;
    while (InterlockedCompareExchange(&g_apc_ran, 0, 0) < n && (int)(deadline - GetTickCount()) > 0)
        Sleep(1);
    CHECK(InterlockedCompareExchange(&g_apc_ran, 0, 0) == n,
          "expected %d special APCs, ran %ld", n, g_apc_ran);

    InterlockedExchange(&w.stop, 1);
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "apc worker exit");
    CloseHandle(th);
}
#endif

int main(void)
{
    test_single_target_storm();
    test_multi_suspender_storm();
    test_in_region_get_context_fresh();
    test_self_nested_and_terminate();
#ifdef _WIN64
    test_special_apc_sigq();
#endif
    if (g_fails == 0) {
        printf("TEST_SIGQ_SUSPEND_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_SIGQ_SUSPEND_1440 FAILED (%d)\n", g_fails);
    fflush(stdout);
    return 1;
}
