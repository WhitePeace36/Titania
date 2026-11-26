#include <stdio.h>
#include <windows.h>
static CRITICAL_SECTION cs; static SRWLOCK srw = SRWLOCK_INIT; static CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
static volatile LONG counter = 0; static long plain = 0, srw_plain = 0; static int ready = 0; static DWORD tls;
static __thread int tl_var = 5;
static HANDLE ev;
static DWORD WINAPI worker(LPVOID arg) {
    TlsSetValue(tls, arg); tl_var += (int)(INT_PTR)arg;
    for (int i = 0; i < 100000; i++) { InterlockedIncrement(&counter); EnterCriticalSection(&cs); plain++; LeaveCriticalSection(&cs);
        AcquireSRWLockExclusive(&srw); srw_plain++; ReleaseSRWLockExclusive(&srw); }
    if (TlsGetValue(tls) != arg) return 99;
    AcquireSRWLockExclusive(&srw); while (!ready) SleepConditionVariableSRW(&cv, &srw, INFINITE, 0); ReleaseSRWLockExclusive(&srw);
    WaitForSingleObject(ev, INFINITE);
    return (DWORD)(INT_PTR)arg + (tl_var == 5 + (int)(INT_PTR)arg ? 0 : 1000);
}
int main(void) {
    InitializeCriticalSection(&cs); tls = TlsAlloc();
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, worker, (LPVOID)(INT_PTR)(i + 1), 0, NULL);
    Sleep(50);
    AcquireSRWLockExclusive(&srw); ready = 1; WakeAllConditionVariable(&cv); ReleaseSRWLockExclusive(&srw);
    DWORD r = WaitForMultipleObjects(4, th, TRUE, 50); printf("wait-all before event: %s\n", r == WAIT_TIMEOUT ? "timeout(ok)" : "BAD");
    SetEvent(ev);
    r = WaitForMultipleObjects(4, th, TRUE, 5000); printf("wait-all after event: %lu\n", r);
    int ok = 1;
    for (int i = 0; i < 4; i++) { DWORD code; GetExitCodeThread(th[i], &code); printf("thread %d exit=%lu\n", i, code); if (code != (DWORD)i + 1) ok = 0; CloseHandle(th[i]); }
    printf("counter=%ld plain=%ld srw=%ld tl_var(main)=%d\n", counter, plain, srw_plain, tl_var);
    HANDLE sem = CreateSemaphoreA(NULL, 2, 2, NULL);
    printf("sem: %lu %lu %lu\n", WaitForSingleObject(sem, 0), WaitForSingleObject(sem, 0), WaitForSingleObject(sem, 0));
    HANDLE mtx = CreateMutexA(NULL, FALSE, NULL);
    printf("mutex recursive: %lu %lu\n", WaitForSingleObject(mtx, 0), WaitForSingleObject(mtx, 0));
    ReleaseMutex(mtx); ReleaseMutex(mtx);
    HANDLE evs[2] = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, TRUE, NULL) };
    printf("wait-any idx: %lu\n", WaitForMultipleObjects(2, evs, FALSE, 0));
    volatile LONG addr = 0;
    LONG cmp = 0; printf("WaitOnAddress timeout: %d\n", WaitOnAddress(&addr, &cmp, sizeof addr, 10));
    ok = ok && counter == 400000 && plain == 400000 && srw_plain == 400000;
    printf("%s\n", ok ? "THREADS OK" : "THREADS FAIL");
    return ok ? 0 : 1;
}
