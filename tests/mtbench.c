/* Multi-thread scaling of kernel-object calls: every thread works on its own objects, so ideal
 * scaling keeps ns/op flat as threads are added. Global locks show up as growing ns/op.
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
    CRITICAL_SECTION cs; InitializeCriticalSection(&cs);
    while (!go) YieldProcessor();
    for (int i = 0; i < OPS; i++) {
        switch (mode) {
        case 0: SetEvent(ev); WaitForSingleObject(ev, 0); break;            /* event set + wait */
        case 1: ReleaseSemaphore(sem, 1, NULL); WaitForSingleObject(sem, 0); break;
        case 2: { DWORD f; GetHandleInformation(ev, &f); break; }           /* handle lookup only */
        case 3: EnterCriticalSection(&cs); LeaveCriticalSection(&cs); break;   /* user-mode, no handle */
        }
    }
    CloseHandle(ev); CloseHandle(sem); DeleteCriticalSection(&cs);
    return 0;
}

int main(int argc, char **argv)
{
    int maxt = argc > 1 ? atoi(argv[1]) : 6;
    static const char *names[] = { "SetEvent+Wait", "ReleaseSemaphore+Wait", "GetHandleInformation", "CriticalSection" };
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    for (mode = 0; mode < 4; mode++) {
        printf("%-22s", names[mode]);
        for (int n = 1; n <= maxt; n *= 2) {
            if (n > maxt) break;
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
    return 0;
}
