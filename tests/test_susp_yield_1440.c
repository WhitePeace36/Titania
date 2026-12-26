/* test_susp_yield_1440.c: Regression test for SUSP-YIELD-1 (5.0s suspend stall on Sleep(0)/SwitchToThread spinning threads). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static volatile LONG g_stop = 0;
static volatile LONG g_iters = 0;

static DWORD WINAPI sleep0_worker(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        InterlockedIncrement(&g_iters);
        Sleep(0);
    }
    return 0;
}

static DWORD WINAPI switch_worker(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        InterlockedIncrement(&g_iters);
        SwitchToThread();
    }
    return 0;
}

static double elapsed_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

int main(void)
{
    LARGE_INTEGER freq = {0};
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QPF");

    /* 1. Tight Sleep(0) spin: 20x SuspendThread + Get/SetThreadContext + ResumeThread
     *    Must complete well below the 5000 ms SUSP_FORCE cliff. */
    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_iters, 0);
    HANDLE h = CreateThread(NULL, 0, sleep0_worker, NULL, 0, NULL);
    CHECK(h != NULL, "CreateThread sleep0");
    if (h) {
        while (InterlockedCompareExchange(&g_iters, 0, 0) < 10)
            Sleep(1);
        LONG start_iters = InterlockedCompareExchange(&g_iters, 0, 0);

        LARGE_INTEGER total0, total1;
        QueryPerformanceCounter(&total0);
        double max_single_ms = 0.0;
        int ok = 1;
        for (int i = 0; i < 20; i++) {
            LARGE_INTEGER s0, s1;
            QueryPerformanceCounter(&s0);
            DWORD prev = SuspendThread(h);
            QueryPerformanceCounter(&s1);
            double ms = elapsed_ms(s0, s1, freq);
            if (ms > max_single_ms) max_single_ms = ms;
            if (prev == (DWORD)-1) { ok = 0; break; }

            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
            if (!GetThreadContext(h, &ctx)) { ok = 0; ResumeThread(h); break; }
#ifdef _WIN64
            ctx.R10 ^= 0x1440u;
#else
            ctx.Edx ^= 0x1440u;
#endif
            if (!SetThreadContext(h, &ctx)) { ok = 0; ResumeThread(h); break; }
            LONG before = InterlockedCompareExchange(&g_iters, 0, 0);
            if (ResumeThread(h) != 1) { ok = 0; break; }
            /* Ensure the worker exits the handler, runs guest code, and re-enters Sleep(0). */
            while (InterlockedCompareExchange(&g_iters, 0, 0) == before)
                Sleep(0);
        }
        QueryPerformanceCounter(&total1);
        double total_ms = elapsed_ms(total0, total1, freq);

        InterlockedExchange(&g_stop, 1);
        DWORD w = WaitForSingleObject(h, 5000);
        DWORD ec = 1;
        GetExitCodeThread(h, &ec);
        CloseHandle(h);

        LONG end_iters = InterlockedCompareExchange(&g_iters, 0, 0);
        CHECK(ok, "sleep0 suspend/ctx/resume loop failed");
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "sleep0 exit w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        CHECK(end_iters > start_iters, "sleep0 worker made no progress (%ld -> %ld)", (long)start_iters, (long)end_iters);
        CHECK(max_single_ms < 500.0, "single Sleep(0) SuspendThread stalled: %.1f ms (SUSP_FORCE cliff)", max_single_ms);
        CHECK(total_ms < 1500.0, "20x Sleep(0) SuspendThread total too slow: %.1f ms", total_ms);
    }

    /* 2. Tight SwitchToThread() spin: 6x TerminateThread must not stall on SUSP_FORCE. */
    LARGE_INTEGER term0, term1;
    QueryPerformanceCounter(&term0);
    for (int i = 0; i < 6; i++) {
        InterlockedExchange(&g_stop, 0);
        InterlockedExchange(&g_iters, 0);
        HANDLE th = CreateThread(NULL, 0, switch_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread switch[%d]", i);
        if (th) {
            while (InterlockedCompareExchange(&g_iters, 0, 0) < 10)
                Sleep(1);
            CHECK(TerminateThread(th, 0x77), "TerminateThread[%d]", i);
            DWORD w = WaitForSingleObject(th, 2000);
            DWORD ec = 0;
            GetExitCodeThread(th, &ec);
            CloseHandle(th);
            CHECK(w == WAIT_OBJECT_0 && ec == 0x77, "switch term[%d] w=%lu ec=0x%lx", i, (unsigned long)w, (unsigned long)ec);
        }
    }
    QueryPerformanceCounter(&term1);
    double term_ms = elapsed_ms(term0, term1, freq);
    CHECK(term_ms < 1500.0, "6x SwitchToThread TerminateThread too slow: %.1f ms", term_ms);

    if (g_fail) {
        fprintf(stderr, "TEST_SUSP_YIELD_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SUSP_YIELD_1440 OK\n");
    return 0;
}
