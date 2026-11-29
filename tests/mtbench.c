/* Multi-thread scaling of kernel-object calls.
 * Part 1: every thread works on its own objects, so ideal scaling keeps ns/op flat as threads
 * are added. Global locks show up as growing ns/op.
 * Part 2: contended patterns (threads share objects or hand work to each other).
 * usage: mtbench.exe [max_threads] */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

#define OPS 400000
static volatile LONG go;
static int mode;
static DWORD WINAPI worker(void *p)
{
    (void)p;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), sem = CreateSemaphoreW(NULL, 0, 1 << 30, NULL);
    HANDLE pair[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    CRITICAL_SECTION cs; InitializeCriticalSection(&cs);
    while (!go) YieldProcessor();
    for (int i = 0; i < OPS; i++) {
        switch (mode) {
        case 0: SetEvent(ev); WaitForSingleObject(ev, 0); break;            /* event set + wait */
        case 1: ReleaseSemaphore(sem, 1, NULL); WaitForSingleObject(sem, 0); break;
        case 2: { DWORD f; GetHandleInformation(ev, &f); break; }           /* handle lookup only */
        case 3: EnterCriticalSection(&cs); LeaveCriticalSection(&cs); break;   /* user-mode, no handle */
        case 4: WaitForSingleObject(mtx, INFINITE); ReleaseMutex(mtx); break;
        case 5: SetEvent(pair[0]); SetEvent(pair[1]); WaitForMultipleObjects(2, pair, TRUE, 0); break;   /* wait-all */
        }
    }
    CloseHandle(ev); CloseHandle(sem); CloseHandle(pair[0]); CloseHandle(pair[1]); CloseHandle(mtx); DeleteCriticalSection(&cs);
    return 0;
}

static double qpc_ns(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e9 / f.QuadPart; }

/* ---- part 2 ---- */
#define PING_OPS 50000
struct pair_arg { HANDLE a, b; };
static DWORD WINAPI ping(void *p) { struct pair_arg *x = p; while (!go) YieldProcessor(); for (int i = 0; i < PING_OPS; i++) { SetEvent(x->a); WaitForSingleObject(x->b, INFINITE); } return 0; }
static DWORD WINAPI pong(void *p) { struct pair_arg *x = p; for (int i = 0; i < PING_OPS; i++) { WaitForSingleObject(x->a, INFINITE); SetEvent(x->b); } return 0; }

#define PC_OPS 200000
static HANDLE pc_sem; static volatile LONG pc_left;
static DWORD WINAPI consumer(void *p) { (void)p; for (;;) { WaitForSingleObject(pc_sem, INFINITE); if (InterlockedDecrement(&pc_left) < 0) return 0; } }

#define SHARED_OPS 100000
static HANDLE shared_sems[64], shared_mtx;
static DWORD WINAPI any64(void *p)
{
    unsigned s = (unsigned)(ULONG_PTR)p * 2654435761u + 1;
    while (!go) YieldProcessor();
    for (int i = 0; i < SHARED_OPS; i++) {
        s = s * 1103515245u + 12345u;
        ReleaseSemaphore(shared_sems[(s >> 16) & 63], 1, NULL);
        WaitForMultipleObjects(64, shared_sems, FALSE, INFINITE);
    }
    return 0;
}
static DWORD WINAPI mtx_worker(void *p) { (void)p; while (!go) YieldProcessor(); for (int i = 0; i < SHARED_OPS; i++) { WaitForSingleObject(shared_mtx, INFINITE); ReleaseMutex(shared_mtx); } return 0; }

int main(int argc, char **argv)
{
    int maxt = argc > 1 ? atoi(argv[1]) : 6;
    static const char *names[] = { "SetEvent+Wait", "ReleaseSemaphore+Wait", "GetHandleInformation", "CriticalSection", "Mutex wait+release", "2x SetEvent+wait-all" };
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    printf("own objects (ns per op per thread):\n");
    for (mode = 0; mode < 6; mode++) {
        printf("%-22s", names[mode]);
        for (int n = 1; n <= maxt; n *= 2) {
            HANDLE t[64]; go = 0;
            for (int i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
            Sleep(50);
            LARGE_INTEGER a, b; QueryPerformanceCounter(&a);
            go = 1;
            WaitForMultipleObjects(n, t, TRUE, INFINITE);
            QueryPerformanceCounter(&b);
            for (int i = 0; i < n; i++) CloseHandle(t[i]);
            double ns = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / OPS;   /* wall ns per op per thread */
            printf("  %dT %7.1f ns", n, ns);
        }
        printf("\n");
    }

    printf("contended:\n");
    /* P independent thread pairs, each ping-pongs on its own two auto-reset events */
    printf("%-22s", "event ping-pong pairs");
    for (int p = 1; p <= 3 && 2 * p <= (maxt < 2 ? 2 : maxt); p++) {
        HANDLE t[8]; struct pair_arg x[4]; go = 0;
        for (int i = 0; i < p; i++) {
            x[i].a = CreateEventW(NULL, FALSE, FALSE, NULL); x[i].b = CreateEventW(NULL, FALSE, FALSE, NULL);
            t[2 * i] = CreateThread(NULL, 0, pong, &x[i], 0, NULL); t[2 * i + 1] = CreateThread(NULL, 0, ping, &x[i], 0, NULL);
        }
        Sleep(50);
        double a = qpc_ns(); go = 1;
        WaitForMultipleObjects(2 * p, t, TRUE, INFINITE);
        double us = (qpc_ns() - a) / PING_OPS / 1000;
        for (int i = 0; i < 2 * p; i++) CloseHandle(t[i]);
        for (int i = 0; i < p; i++) { CloseHandle(x[i].a); CloseHandle(x[i].b); }
        printf("  %dP %7.2f us", p, us);
    }
    printf("   (round trip)\n");

    /* one producer thread (this one) feeds C consumers through one semaphore */
    printf("%-22s", "semaphore 1->C");
    for (int c = 1; c <= 4 && c < (maxt < 2 ? 2 : maxt); c *= 2) {
        HANDLE t[8];
        pc_sem = CreateSemaphoreW(NULL, 0, 1 << 30, NULL); pc_left = PC_OPS;
        for (int i = 0; i < c; i++) t[i] = CreateThread(NULL, 0, consumer, NULL, 0, NULL);
        Sleep(50);
        double a = qpc_ns();
        for (int i = 0; i < PC_OPS; i++) ReleaseSemaphore(pc_sem, 1, NULL);
        ReleaseSemaphore(pc_sem, c, NULL);   /* one extra each: they see pc_left < 0 and leave */
        WaitForMultipleObjects(c, t, TRUE, INFINITE);
        double ns = (qpc_ns() - a) / PC_OPS;
        for (int i = 0; i < c; i++) CloseHandle(t[i]);
        CloseHandle(pc_sem);
        printf("  %dC %7.1f ns", c, ns);
    }
    printf("   (per item)\n");

    /* N threads release a random one of 64 shared semaphores, then wait for any of them */
    printf("%-22s", "wait-any 64 shared");
    for (int n = 1; n <= maxt; n *= 2) {
        HANDLE t[64]; go = 0;
        for (int i = 0; i < 64; i++) shared_sems[i] = CreateSemaphoreW(NULL, 0, 1 << 30, NULL);
        for (int i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, any64, (void *)(ULONG_PTR)i, 0, NULL);
        Sleep(50);
        double a = qpc_ns(); go = 1;
        WaitForMultipleObjects(n, t, TRUE, INFINITE);
        double ns = (qpc_ns() - a) / SHARED_OPS;
        for (int i = 0; i < n; i++) CloseHandle(t[i]);
        for (int i = 0; i < 64; i++) CloseHandle(shared_sems[i]);
        printf("  %dT %7.1f ns", n, ns);
    }
    printf("   (per op per thread)\n");

    /* N threads take and release one shared mutex */
    printf("%-22s", "shared mutex");
    for (int n = 1; n <= maxt; n *= 2) {
        HANDLE t[64]; go = 0;
        shared_mtx = CreateMutexW(NULL, FALSE, NULL);
        for (int i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, mtx_worker, NULL, 0, NULL);
        Sleep(50);
        double a = qpc_ns(); go = 1;
        WaitForMultipleObjects(n, t, TRUE, INFINITE);
        double ns = (qpc_ns() - a) / ((double)SHARED_OPS * n);
        for (int i = 0; i < n; i++) CloseHandle(t[i]);
        CloseHandle(shared_mtx);
        printf("  %dT %7.1f ns", n, ns);
    }
    printf("   (per acquisition, all threads)\n");
    return 0;
}
