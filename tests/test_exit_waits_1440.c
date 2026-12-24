/* Wave 1440, CXR-1: what a program waits for while ExitProcess calls it (DLL_PROCESS_DETACH, here of a TLS callback, and an FlsCallback)
 * when the thread that would end the wait was ended by it (bug: it stood until the watchdog after 5 s; a std::mutex is a SRW lock).
 * Recorded on Windows 11 26100, both arches (q1440.a/b/c.*, sweep405): a SRW lock the ended thread holds ends the process at once with the
 * code of ExitProcess, nothing after the wait runs; the pool's waits for a callback of an ended thread come back at once. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

enum { EXCL_EXCL, SHARED_EXCL, EXCL_SHARED, CV_THEN_EXCL, TRY_EXCL, FREE_EXCL, WORK, TIMER, KINDS };
static const struct { const char *name; int back; } kinds[] = {
    { "AcquireSRWLockExclusive, held exclusive", 0 }, { "AcquireSRWLockShared, held exclusive", 0 }, { "AcquireSRWLockExclusive, held shared", 0 },
    { "SleepConditionVariableSRW of 60 ms, then AcquireSRWLockExclusive of a held one", 0 }, { "TryAcquireSRWLockExclusive, held", 1 },
    { "AcquireSRWLockExclusive, free", 1 }, { "WaitForThreadpoolWorkCallbacks", 1 }, { "WaitForThreadpoolTimerCallbacks", 1 },
};
static int kind = -1, in_fls;
static volatile LONG *came;   /* bit 0: the wait began, bit 1: it came back, bit 2: DLL_PROCESS_DETACH after it, bit 3: a wrong result */
static SRWLOCK held = SRWLOCK_INIT, freed = SRWLOCK_INIT, mine = SRWLOCK_INIT;
static HANDLE there;
static PTP_WORK work;
static PTP_TIMER timer;

static void wait_now(void)
{
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    InterlockedOr(came, 1);
    switch (kind) {
    case CV_THEN_EXCL:
        AcquireSRWLockExclusive(&mine);
        if (SleepConditionVariableSRW(&cv, &mine, 60, 0) || GetLastError() != ERROR_TIMEOUT) InterlockedOr(came, 8);
        /* fall through */
    case EXCL_EXCL: case EXCL_SHARED: AcquireSRWLockExclusive(&held); break;
    case SHARED_EXCL: AcquireSRWLockShared(&held); break;
    case TRY_EXCL: if (TryAcquireSRWLockExclusive(&held)) InterlockedOr(came, 8); break;
    case FREE_EXCL: AcquireSRWLockExclusive(&freed); ReleaseSRWLockExclusive(&freed); break;
    case WORK: WaitForThreadpoolWorkCallbacks(work, FALSE); break;
    case TIMER: WaitForThreadpoolTimerCallbacks(timer, FALSE); break;
    }
    InterlockedOr(came, 2);
}
static void NTAPI tls_cb(void *h, DWORD why, void *end)
{
    (void)h; (void)end;
    if (why != DLL_PROCESS_DETACH || !came) return;
    if (!in_fls) wait_now();
    InterlockedOr(came, 4);
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK exit_waits_tls = tls_cb;
static void WINAPI fls_cb(void *p) { if (p == (void *)&kind) wait_now(); }

static DWORD WINAPI holder(void *p)
{
    (void)p;
    if (kind == EXCL_SHARED) AcquireSRWLockShared(&held); else AcquireSRWLockExclusive(&held);
    SetEvent(there);
    for (;;) Sleep(INFINITE);
}
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; SetEvent(there); Sleep(INFINITE); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; SetEvent(there); Sleep(INFINITE); }

static int child(char **v)
{
    LONG *p = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(v[4], NULL, 10), FILE_MAP_WRITE, 0, 0, 0);
    if (!p) return 98;
    kind = atoi(v[2]); in_fls = atoi(v[3]);
    there = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (kind == WORK) SubmitThreadpoolWork(work = CreateThreadpoolWork(work_cb, NULL, NULL));
    else if (kind == TIMER) { FILETIME now = { 0 }; SetThreadpoolTimer(timer = CreateThreadpoolTimer(timer_cb, NULL, NULL), &now, 0, 0); }
    else CreateThread(NULL, 0, holder, NULL, 0, NULL);
    if (WaitForSingleObject(there, 10000)) return 97;
    if (in_fls) FlsSetValue(FlsAlloc(fls_cb), (void *)&kind);
    came = p;
    ExitProcess(42);
}

int main(int argc, char **argv)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    int fails = 0;
    if (argc > 4) return child(argv);
    GetModuleFileNameA(NULL, self, sizeof self);
    for (int k = 0; k < KINDS; k++) for (int f = 0; f < 2; f++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
        LONG *p = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        snprintf(cmd, sizeof cmd, "\"%s\" x %d %d %llu", self, k, f, (unsigned long long)(ULONG_PTR)m);
        if (!p || !CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { printf("FAIL no child, %lu\n", GetLastError()); return 1; }
        /* over 2 s: it stands (the row's measure on Windows) */
        DWORD w = WaitForSingleObject(pi.hProcess, 2000), code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        LONG want = kinds[k].back ? 7 : 1;
        int ok = !w && code == 42 && *p == want;
        printf("%s %s, in %s: %s, code %lu, came %#lx (want %#lx)\n", ok ? "    " : "FAIL", kinds[k].name, f ? "an FlsCallback" : "DLL_PROCESS_DETACH", w ? "STANDS" : "ended", code, *p, want);
        if (!ok) fails++;
        if (w) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); UnmapViewOfFile(p); CloseHandle(m);
    }
    printf(fails ? "EXIT WAITS: %d failed\n" : "EXIT WAITS OK\n", fails);
    return fails != 0;
}
