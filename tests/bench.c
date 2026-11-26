/* Microbenchmarks for hot Win32 paths (ns per operation). */
#include <stdio.h>
#include <windows.h>
static double now_ns(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e9 / f.QuadPart; }
static HANDLE ev_a, ev_b; static volatile LONG stop;
static DWORD WINAPI pong(void *p) { for (;;) { WaitForSingleObject(ev_a, INFINITE); if (stop) return 0; SetEvent(ev_b); } }
static SRWLOCK srw; static CONDITION_VARIABLE cv; static volatile int turn;
static DWORD WINAPI cvpong(void *p) { AcquireSRWLockExclusive(&srw); for (;;) { while (turn != 1) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); if (stop) break; turn = 0; WakeAllConditionVariable(&cv); } ReleaseSRWLockExclusive(&srw); return 0; }
static DWORD WINAPI nop(void *p) { return 0; }
int main(void) {
    const int N = 2000000; double t;
    CRITICAL_SECTION cs; InitializeCriticalSection(&cs);
    t = now_ns(); for (int i = 0; i < N; i++) { EnterCriticalSection(&cs); LeaveCriticalSection(&cs); } printf("CriticalSection enter+leave   %7.1f ns\n", (now_ns() - t) / N);
    t = now_ns(); for (int i = 0; i < N; i++) { AcquireSRWLockExclusive(&srw); ReleaseSRWLockExclusive(&srw); } printf("SRWLOCK exclusive acq+rel     %7.1f ns\n", (now_ns() - t) / N);
    LARGE_INTEGER q; t = now_ns(); for (int i = 0; i < N; i++) QueryPerformanceCounter(&q); printf("QueryPerformanceCounter       %7.1f ns\n", (now_ns() - t) / N);
    DWORD k = TlsAlloc(); t = now_ns(); for (int i = 0; i < N; i++) TlsGetValue(k); printf("TlsGetValue                   %7.1f ns\n", (now_ns() - t) / N);
    HANDLE e = CreateEventA(NULL, TRUE, TRUE, NULL); t = now_ns(); for (int i = 0; i < N / 10; i++) WaitForSingleObject(e, 0); printf("WaitForSingleObject(signaled) %7.1f ns\n", (now_ns() - t) / (N / 10));
    ev_a = CreateEventA(NULL, FALSE, FALSE, NULL); ev_b = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, pong, NULL, 0, NULL); int R = 20000;
    t = now_ns(); for (int i = 0; i < R; i++) { SetEvent(ev_a); WaitForSingleObject(ev_b, INFINITE); } printf("event ping-pong round trip    %7.1f us\n", (now_ns() - t) / R / 1000);
    stop = 1; SetEvent(ev_a); WaitForSingleObject(th, INFINITE); stop = 0;
    th = CreateThread(NULL, 0, cvpong, NULL, 0, NULL);
    t = now_ns(); AcquireSRWLockExclusive(&srw); for (int i = 0; i < R; i++) { turn = 1; WakeAllConditionVariable(&cv); while (turn != 0) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); } stop = 1; turn = 1; WakeAllConditionVariable(&cv); ReleaseSRWLockExclusive(&srw);
    printf("SRW+CONDVAR ping-pong         %7.1f us\n", (now_ns() - t) / R / 1000);
    WaitForSingleObject(th, INFINITE);
    int C = 2000; t = now_ns(); for (int i = 0; i < C; i++) { HANDLE h = CreateThread(NULL, 0, nop, NULL, 0, NULL); WaitForSingleObject(h, INFINITE); CloseHandle(h); } printf("CreateThread+join             %7.1f us\n", (now_ns() - t) / C / 1000);
    return 0;
}
