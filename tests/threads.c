#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#ifdef _WIN64
#define PC Rip
#define SP Rsp
#else
#define PC Eip
#define SP Esp
#endif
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
/* SuspendThread / GetThreadContext / SetThreadContext */
static volatile LONG64 spins; static volatile LONG redirected; static volatile LONG stop_spin;
static DWORD WINAPI ideal_thread(void *p) { (void)p; return 0; }
static DWORD WINAPI spinner(LPVOID arg) { (void)arg; while (!stop_spin) spins++; return 7; }
static DWORD WINAPI waiter(LPVOID arg) { return WaitForSingleObject((HANDLE)arg, 10000) == WAIT_OBJECT_0 ? 11 : 12; }
static void __attribute__((noreturn)) landing(void) { InterlockedExchange(&redirected, 1); ExitThread(9); }
static int suspend_tests(void)
{
    int ok = 1;
#define T(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ok = 0; } } while (0)
    HANDLE t = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
    while (spins < 1000) Sleep(1);
    T(SuspendThread(t) == 0);
    LONG64 a = spins; Sleep(50);
    T(spins == a);                                     /* really stopped */
    T(SuspendThread(t) == 1);                          /* nested */
    CONTEXT c = { 0 }; c.ContextFlags = CONTEXT_FULL;
    T(GetThreadContext(t, &c) && c.PC && c.SP);
    T(ResumeThread(t) == 2);
    Sleep(20); T(spins == a);                          /* still suspended once */
    T(ResumeThread(t) == 1);
    Sleep(20); T(spins != a);                          /* running again */
    T(ResumeThread(t) == 0);                           /* not suspended */
    /* redirect the thread: a call-like stack (16-byte aligned minus the return address) */
    T(SuspendThread(t) == 0);
    c.ContextFlags = CONTEXT_FULL; T(GetThreadContext(t, &c));
    c.PC = (ULONG_PTR)landing; c.SP = ((c.SP - 256) & ~(ULONG_PTR)15) - sizeof(void *);
    T(SetThreadContext(t, &c));
    T(ResumeThread(t) == 1);
    DWORD code = 0;
    T(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && redirected && GetExitCodeThread(t, &code) && code == 9);
    CloseHandle(t);
    /* a thread blocked in a wait survives suspension and still sees its event */
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    t = CreateThread(NULL, 0, waiter, ev2, 0, NULL);
    Sleep(50);
    T(SuspendThread(t) == 0);
    SetEvent(ev2);
    Sleep(50);
    T(WaitForSingleObject(t, 0) == WAIT_TIMEOUT);      /* cannot finish while suspended */
    T(ResumeThread(t) == 1);
    T(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 11);
    CloseHandle(t); CloseHandle(ev2);
    /* a sampling profiler: back-to-back suspend/resume must never lose an acknowledgement */
    stop_spin = 0;
    t = CreateThread(NULL, 0, spinner, NULL, 0, NULL);
    int cycles = 0;
    for (; cycles < 20000; cycles++) {
        if (SuspendThread(t) != 0) break;
        c.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(t, &c) || !c.PC) break;
        if (ResumeThread(t) != 1) break;
    }
    T(cycles == 20000);
    stop_spin = 1;
    T(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CloseHandle(t);
#undef T
    return ok;
}

/* priorities and affinity: at least one successful and one failing case each */
static int pfails;
#define PCHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); pfails++; } } while (0)
static DWORD WINAPI idle_thread(void *p) { WaitForSingleObject((HANDLE)p, INFINITE); return 0; }
/* the CPUs Linux lets a task of this process run on ("0-13", "3"): /proc/self/task/<tid>/status */
static int task_affinity(DWORD tid, char list[64])
{
    char path[64], line[256]; int ok = 0;
    snprintf(path, sizeof path, "/proc/self/task/%lu/status", (unsigned long)tid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "Cpus_allowed_list: %63s", list) == 1) { ok = 1; break; }
    fclose(f);
    return ok;
}
/* the tasks of the process; *differ: those whose CPU list is not `list` */
static int tasks_not_on(const char *list, int *differ)
{
    WIN32_FIND_DATAA fd; int n = 0; char l[64];
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    *differ = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] < '0' || fd.cFileName[0] > '9') continue;
        if (!task_affinity(strtoul(fd.cFileName, NULL, 10), l)) continue;   /* ended meanwhile */
        n++;
        if (strcmp(l, list)) { (*differ)++; printf("task %s runs on %s, not %s\n", fd.cFileName, l, list); }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static int test_priority_affinity(void)
{
    HANDLE me = GetCurrentThread(), bad = (HANDLE)(ULONG_PTR)0xdead0;
    SetLastError(0);
    PCHECK(!SetThreadPriority(bad, THREAD_PRIORITY_LOWEST) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    PCHECK(!SetThreadPriority(me, 7) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetThreadPriority(me, THREAD_PRIORITY_BELOW_NORMAL) && GetThreadPriority(me) == THREAD_PRIORITY_BELOW_NORMAL);
    SetLastError(0);
    PCHECK(GetThreadPriority(bad) == THREAD_PRIORITY_ERROR_RETURN && GetLastError() == ERROR_INVALID_HANDLE);
    PCHECK(SetThreadPriority(me, THREAD_MODE_BACKGROUND_BEGIN));
    SetLastError(0);
    PCHECK(!SetThreadPriority(me, THREAD_MODE_BACKGROUND_BEGIN) && GetLastError() == ERROR_THREAD_MODE_ALREADY_BACKGROUND);
    PCHECK(SetThreadPriority(me, THREAD_MODE_BACKGROUND_END));
    SetLastError(0);
    PCHECK(!SetThreadPriority(me, THREAD_MODE_BACKGROUND_END) && GetLastError() == ERROR_THREAD_MODE_NOT_BACKGROUND);
    /* a suspended thread: the priority waits for it to start */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, idle_thread, ev, CREATE_SUSPENDED, NULL);
    PCHECK(t && SetThreadPriority(t, THREAD_PRIORITY_IDLE) && GetThreadPriority(t) == THREAD_PRIORITY_IDLE);
    ResumeThread(t);
    PCHECK(GetThreadPriority(t) == THREAD_PRIORITY_IDLE);
    SetEvent(ev); WaitForSingleObject(t, 5000); CloseHandle(t); CloseHandle(ev);
    PCHECK(SetThreadPriority(me, THREAD_PRIORITY_NORMAL));
    /* priority classes */
    SetLastError(0);
    PCHECK(!SetPriorityClass(GetCurrentProcess(), 0x1234) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == BELOW_NORMAL_PRIORITY_CLASS);
    PCHECK(SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) && GetPriorityClass(GetCurrentProcess()) == NORMAL_PRIORITY_CLASS);
    SetLastError(0);
    PCHECK(!GetPriorityClass(bad) && GetLastError() == ERROR_INVALID_HANDLE);
    /* affinity */
    DWORD_PTR pm = 0, sm = 0;
    SetLastError(0);
    PCHECK(!GetProcessAffinityMask(GetCurrentProcess(), NULL, &sm) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm && pm == sm);
    SetLastError(0);
    PCHECK(!SetThreadAffinityMask(me, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetThreadAffinityMask(me, 1) == pm);                                   /* returns the previous mask */
    PCHECK(SetThreadAffinityMask(me, pm) == 1);
    SetLastError(0);
    PCHECK(!SetProcessAffinityMask(GetCurrentProcess(), 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    PCHECK(SetProcessAffinityMask(GetCurrentProcess(), 1) && GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm == 1);
    SetLastError(0);
    PCHECK(!SetThreadAffinityMask(me, 2) && GetLastError() == ERROR_INVALID_PARAMETER || sm == 1);   /* outside the process mask */
    PCHECK(SetProcessAffinityMask(GetCurrentProcess(), sm));
    /* ideal processor. Audit 5.5: SetThreadIdealProcessor returned 0 for any handle and processor */
    {
        DWORD ncpu = GetActiveProcessorCount(0), maxp = MAXIMUM_PROCESSORS;
        PROCESSOR_NUMBER pn, prev;
        PCHECK(SetThreadIdealProcessor(me, 0) != (DWORD)-1);
        PCHECK(SetThreadIdealProcessor(me, maxp) == 0);                               /* MAXIMUM_PROCESSORS: query only */
        PCHECK(SetThreadIdealProcessor(me, ncpu - 1) == 0 && SetThreadIdealProcessor(me, maxp) == ncpu - 1);
        DWORD bad_cpu[] = { ncpu, maxp + 1, 0x7FFFFFFF, 0xFFFFFFFF };
        for (int i = 0; i < 4; i++) {
            if (bad_cpu[i] == maxp) continue;
            SetLastError(0);
            PCHECK(SetThreadIdealProcessor(me, bad_cpu[i]) == (DWORD)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
        }
        PCHECK(SetThreadIdealProcessor(me, maxp) == ncpu - 1);                        /* failures change nothing */
        SetLastError(0);
        PCHECK(SetThreadIdealProcessor(bad, 0) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(SetThreadIdealProcessor(NULL, 0) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE);
        /* the Ex functions share it */
        memset(&pn, 0x5a, sizeof pn);
        PCHECK(GetThreadIdealProcessorEx(me, &pn) && pn.Group == 0 && pn.Number == ncpu - 1 && pn.Reserved == 0);
        pn.Group = 0; pn.Number = 0; pn.Reserved = 0; memset(&prev, 0x5a, sizeof prev);
        PCHECK(SetThreadIdealProcessorEx(me, &pn, &prev) && prev.Group == 0 && prev.Number == ncpu - 1 && prev.Reserved == 0);
        PCHECK(SetThreadIdealProcessorEx(me, &pn, NULL) && SetThreadIdealProcessor(me, maxp) == 0);
        pn.Group = 1; memset(&prev, 0x5a, sizeof prev); SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(me, &pn, &prev) && GetLastError() == ERROR_INVALID_PARAMETER && prev.Group == 0x5a5a);
        pn.Group = 0; pn.Number = (BYTE)(ncpu < 255 ? ncpu : 255); SetLastError(0);
        PCHECK(ncpu > 255 || (!SetThreadIdealProcessorEx(me, &pn, NULL) && GetLastError() == ERROR_INVALID_PARAMETER));
        SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(me, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        pn.Number = 0; SetLastError(0);
        PCHECK(!SetThreadIdealProcessorEx(bad, &pn, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(!GetThreadIdealProcessorEx(bad, &pn) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        PCHECK(!GetThreadIdealProcessorEx(me, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* per thread: another thread's does not move ours */
        HANDLE t = CreateThread(NULL, 0, ideal_thread, NULL, CREATE_SUSPENDED, NULL);
        PCHECK(t != NULL);
        if (t) {
            PCHECK(SetThreadIdealProcessor(t, ncpu - 1) != (DWORD)-1 && SetThreadIdealProcessor(t, maxp) == ncpu - 1);
            PCHECK(SetThreadIdealProcessor(me, maxp) == 0);
            ResumeThread(t); WaitForSingleObject(t, 5000); CloseHandle(t);
        }
    }
    /* The process mask reaches every Linux thread of the process, not only the Windows threads. Bug: the
     * process's original thread (the pid: what taskset -p and /proc/<pid>/status show) and Titania's own
     * threads stayed on every CPU. */
    if (sm != 1) {
        char before[64], list[64], now[64]; int n, differ;
        PCHECK(task_affinity(GetCurrentProcessId(), before) && (strchr(before, '-') || strchr(before, ',')));
        PCHECK(SetProcessAffinityMask(GetCurrentProcess(), 1));
        PCHECK(task_affinity(GetCurrentProcessId(), list) && !strchr(list, '-') && !strchr(list, ','));   /* one CPU */
        n = tasks_not_on(list, &differ);
        PCHECK(n >= 2 && differ == 0);                                            /* every task, this thread and the original one among them */
        PCHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm == 1);
        PCHECK(SetProcessAffinityMask(GetCurrentProcess(), 3));                       /* two CPUs: the thread mask stays inside */
        PCHECK(SetThreadAffinityMask(me, 2) != 0);
        PCHECK(task_affinity(GetCurrentProcessId(), now) && (strchr(now, '-') || strchr(now, ',')));   /* the original thread: the process mask */
        PCHECK(task_affinity(GetCurrentThreadId(), list) && !strchr(list, '-') && !strchr(list, ','));   /* this thread: its own */
        PCHECK(SetThreadAffinityMask(me, 3) == 2);
        PCHECK(task_affinity(GetCurrentThreadId(), list) && !strcmp(list, now));
        PCHECK(SetProcessAffinityMask(GetCurrentProcess(), sm));
        PCHECK(SetThreadAffinityMask(me, sm) == 3);
        PCHECK(task_affinity(GetCurrentProcessId(), now) && !strcmp(now, before));     /* back on what it had */
        PCHECK(tasks_not_on(before, &differ) >= 2 && differ == 0);
    }
    return pfails;
}
/* TlsAlloc/TlsFree (Wine's kernel32/tests/thread.c values) */
static int tls_free_tests(void)
{
    int ok = 1;
#define T(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ok = 0; } } while (0)
    DWORD i = TlsAlloc();
    T(i != TLS_OUT_OF_INDEXES);
    T(TlsGetValue(i) == NULL);
    SetLastError(0xCAFEF00D);
    T(TlsFree(i) && GetLastError() == 0xCAFEF00D);
    /* bug: freeing an index twice, out of range or never allocated did not fail with
     * ERROR_INVALID_PARAMETER (TRUE for an unallocated one, no error code otherwise) */
    SetLastError(0xCAFEF00D);
    T(!TlsFree(i) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xCAFEF00D);
    T(!TlsFree(TLS_OUT_OF_INDEXES) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xCAFEF00D);
    T(!TlsFree(1087) && GetLastError() == ERROR_INVALID_PARAMETER);   /* the last expansion slot, never allocated */
#undef T
    return ok;
}

/* SetThreadDescription / GetThreadDescription (Wine's kernel32/tests/thread.c values) */
static DWORD WINAPI quick_thread(void *p) { (void)p; return 0; }
static DWORD WINAPI own_id_thread(void *p) { (void)p; return GetCurrentThreadId(); }
static int thread_description_tests(void)
{
    int ok = 1;
#define T(c) do { if (!(c)) { printf("description FAIL line %d: %s\n", __LINE__, #c); ok = 0; } } while (0)
    WCHAR *d = NULL;
    T(GetThreadDescription(GetCurrentThread(), &d) == S_OK && d && !wcscmp(d, L"")); LocalFree(d);
    T(SetThreadDescription(GetCurrentThread(), L"main thread") == S_OK);
    T(GetThreadDescription(GetCurrentThread(), &d) == S_OK && d && !wcscmp(d, L"main thread")); LocalFree(d);
    /* bug: a NULL description failed with E_HANDLE; Windows clears the description */
    T(SetThreadDescription(GetCurrentThread(), NULL) == S_OK);
    T(GetThreadDescription(GetCurrentThread(), &d) == S_OK && d && !wcscmp(d, L"")); LocalFree(d);
    /* bug: an invalid handle gave HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE); Windows returns
     * HRESULT_FROM_NT(STATUS_INVALID_HANDLE) */
    T(SetThreadDescription((HANDLE)(ULONG_PTR)0xdead0, L"x") == (HRESULT)0xD0000008);
    d = (WCHAR *)1;
    T(GetThreadDescription((HANDLE)(ULONG_PTR)0xdead0, &d) == (HRESULT)0xD0000008 && d == NULL);
    T(SetThreadDescription(CreateEventA(NULL, FALSE, FALSE, NULL), L"x") == (HRESULT)0xC0000024 + 0x10000000);   /* STATUS_OBJECT_TYPE_MISMATCH */
    /* bug: naming a thread that had ended renamed whichever Linux thread had since been given the
     * ended thread's pthread descriptor (glibc reuses them); the name stays with the thread object */
    HANDLE a = CreateThread(NULL, 0, quick_thread, NULL, 0, NULL);
    T(WaitForSingleObject(a, 5000) == WAIT_OBJECT_0);
    Sleep(50);   /* let the ended thread give its stack back */
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE b = CreateThread(NULL, 0, idle_thread, go, 0, NULL);
    T(SetThreadDescription(b, L"other") == S_OK);
    T(SetThreadDescription(a, L"stale") == S_OK);
    T(GetThreadDescription(a, &d) == S_OK && d && !wcscmp(d, L"stale")); LocalFree(d);
    /* bug: GetThreadId gave 0 for a thread that had not run yet (the ID was only known once it
     * started); Windows assigns it at creation, and the comm check below read task/0 */
    for (int i = 0; i < 20; i++) {
        HANDLE s = CreateThread(NULL, 0, own_id_thread, NULL, CREATE_SUSPENDED, NULL);
        DWORD id = GetThreadId(s), code = 0;
        HANDLE o = OpenThread(THREAD_QUERY_INFORMATION, FALSE, id);
        T(id != 0 && o != NULL);
        T(GetThreadId((HANDLE)(ULONG_PTR)0xdead0) == 0 && GetThreadId(GetCurrentThread()) == GetCurrentThreadId());
        if (o) { T(GetThreadId(o) == id); CloseHandle(o); }
        ResumeThread(s);
        T(WaitForSingleObject(s, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(s, &code) && code == id);
        CloseHandle(s);
    }
    char path[96], comm[32] = ""; DWORD n = 0;
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\comm", GetThreadId(b));
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, comm, sizeof comm - 1, &n, NULL); CloseHandle(f); comm[n] = 0; }
    T(!strncmp(comm, "other", 5));
    SetEvent(go); WaitForSingleObject(b, 5000);
    CloseHandle(a); CloseHandle(b); CloseHandle(go);
#undef T
    return ok;
}

/* ---- NtYieldExecution / SwitchToThread / Sleep(0) / NtSetTimerResolution ---- */
static volatile LONG64 sib_spins; static volatile LONG sib_stop;
static DWORD WINAPI sibling(void *p) { (void)p; while (!sib_stop) sib_spins++; return 0; }
typedef LONG (WINAPI *NtYield_t)(void);
typedef LONG (WINAPI *NtSetRes_t)(ULONG, BOOLEAN, ULONG *);
typedef LONG (WINAPI *NtQueryRes_t)(ULONG *, ULONG *, ULONG *);
/* the smallest step of KUSER_SHARED_DATA's TickCount seen in ~100 ms: the clock period. The page,
 * not GetTickCount: that reads the clock itself and has 1 ms steps whatever the period is. */
static DWORD page_tick(void) { return *(const volatile DWORD *)(ULONG_PTR)0x7FFE0320; }
static DWORD tick_step(void)
{
    DWORD best = 1000, last = page_tick(), t0 = GetTickCount();
    while (GetTickCount() - t0 < 100) {
        DWORD t = page_tick();
        if (t != last) { if (t - last < best) best = t - last; last = t; }
    }
    return best;
}
/* tick_step() over up to five windows: a loaded machine can keep this thread off the CPU for most of
 * a window and so miss every short step. Fine: a majority (3) of the windows saw a step of at most
 * 2 ms (one late updater step of a coarse page cannot fake that); coarse: one window in range. */
static int tick_fine(void) { int n = 0; for (int i = 0; i < 5 && n < 3; i++) n += tick_step() <= 2; return n >= 3; }   /* a majority */
static DWORD tick_coarse(void)
{
    DWORD s = 0;
    for (int i = 0; i < 5; i++) { s = tick_step(); if (s >= 10 && s <= 16) break; }
    return s;
}
static DWORD WINAPI res_thread(void *p)
{
    NtSetRes_t set = (NtSetRes_t)p; ULONG cur;
    for (int i = 0; i < 200; i++) { set(10000 + i, TRUE, &cur); set(0, FALSE, &cur); SwitchToThread(); }
    return 0;
}
static int yield_tests(void)
{
    int fails = 0;
#define Y(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtYield_t pNtYieldExecution = (NtYield_t)GetProcAddress(nt, "NtYieldExecution");
    NtSetRes_t pNtSetTimerResolution = (NtSetRes_t)GetProcAddress(nt, "NtSetTimerResolution");
    NtQueryRes_t pNtQueryTimerResolution = (NtQueryRes_t)GetProcAddress(nt, "NtQueryTimerResolution");
    Y(pNtYieldExecution && pNtSetTimerResolution && pNtQueryTimerResolution);
    if (!pNtYieldExecution || !pNtSetTimerResolution || !pNtQueryTimerResolution) return fails;

    /* A ready thread on this processor: yielding hands it the CPU and reports STATUS_SUCCESS.
     * bug: NtYieldExecution returned STATUS_NO_YIELD_PERFORMED exactly when sched_yield succeeded. */
    DWORD_PTR pm, sm; GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
    DWORD_PTR cpu = pm & -pm;
    DWORD_PTR old = SetThreadAffinityMask(GetCurrentThread(), cpu);
    HANDLE t = CreateThread(NULL, 0, sibling, NULL, CREATE_SUSPENDED, NULL);
    SetThreadAffinityMask(t, cpu); ResumeThread(t);
    while (!sib_spins) Sleep(1);
    int yielded = 0, switched = 0, progressed = 0;
    for (int i = 0; i < 50; i++) {
        LONG64 a = sib_spins;
        if (pNtYieldExecution() == 0) yielded++;
        if (sib_spins != a) progressed++;
        if (SwitchToThread()) switched++;
    }
    LONG64 a = sib_spins; Sleep(0); int sleep0_ran = sib_spins != a;   /* Sleep(0) yields to ready threads too */
    sib_stop = 1;
    Y(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t);
    /* the scheduler may decline a yield while the sibling is not eligible yet (EEVDF, other load on
     * the CPU), so only "some of them did" is certain; the bug made every one report no yield */
    if (!yielded || !switched || !progressed)
        printf("yield with a ready sibling: NtYieldExecution success %d/50, SwitchToThread TRUE %d/50, sibling ran %d/50, Sleep(0) %d\n",
               yielded, switched, progressed, sleep0_ran);
    Y(yielded >= 1 && switched >= 1 && progressed >= 1);
    /* Alone on the processor there is usually nobody to yield to: STATUS_NO_YIELD_PERFORMED and
     * SwitchToThread FALSE. Other processes may own this CPU at any moment, so only the values are pinned. */
    int noyield = 0, falses = 0;
    for (int i = 0; i < 2000; i++) {
        LONG r = pNtYieldExecution();
        Y(r == 0 || r == 0x40000024);
        if (r == 0x40000024) noyield++;
        BOOL b = SwitchToThread();
        Y(b == TRUE || b == FALSE);
        if (!b) falses++;
    }
    if (!noyield || !falses) printf("note: no idle processor seen (NO_YIELD %d, FALSE %d of 2000)\n", noyield, falses);
    SetThreadAffinityMask(GetCurrentThread(), old);

    /* NtSetTimerResolution drives the clock period like timeBeginPeriod (winmm calls it on Windows).
     * bug: it only echoed the value; the tick count in KUSER_SHARED_DATA kept ticking at 15.6 ms.
     * run_tests.sh runs this with TITANIA_TICK_MS=15.625 (the default period is 1 ms;
     * tests/kernelext.c covers that). */
    ULONG mn = 0, mx = 0, cur = 0;
    Y(pNtQueryTimerResolution(&mn, &mx, &cur) == 0 && mn == 156250 && mx <= 10000 && cur >= mx && cur <= mn);
    Y(pNtSetTimerResolution(10000, FALSE, &cur) == (LONG)0xC0000245);   /* STATUS_TIMER_RESOLUTION_NOT_SET */
    DWORD coarse = tick_coarse();
    Y(coarse >= 10 && coarse <= 16);   /* 15.625 ms ticks (a late wake-up under load shortens one step) */
    Y(pNtSetTimerResolution(10000, TRUE, &cur) == 0 && cur <= 10000 && cur >= mx);
    Y(tick_fine());
    Y(pNtQueryTimerResolution(&mn, &mx, &cur) == 0 && cur <= 10000);
    Y(pNtSetTimerResolution(1, TRUE, &cur) == 0 && cur == mx);            /* clamped to the finest */
    Y(pNtSetTimerResolution(0, FALSE, &cur) == 0);                        /* releases the process's request */
    Y(pNtSetTimerResolution(0, FALSE, &cur) == (LONG)0xC0000245);
    /* misuse: NULL outputs fail with STATUS_ACCESS_VIOLATION and change nothing; a huge request is
     * the coarsest, not a wrapped-around fine one (bug: (want + 9999) overflowed to a 1 ms period) */
    Y(pNtQueryTimerResolution(NULL, &mx, &cur) == (LONG)0xC0000005);
    Y(pNtQueryTimerResolution(&mn, &mx, NULL) == (LONG)0xC0000005);
    Y(pNtSetTimerResolution(10000, TRUE, NULL) == (LONG)0xC0000005);
    Y(pNtSetTimerResolution(0, FALSE, &cur) == (LONG)0xC0000245);         /* the NULL call set nothing */
    Y(pNtSetTimerResolution(0xFFFFFFFF, TRUE, &cur) == 0 && cur >= mx && cur <= mn);
    Sleep(40);
    { DWORD s = tick_coarse(); if (s < 10) printf("tick step after a huge request: %lu\n", s); Y(s >= 10 && s <= 16); }
    Y(pNtSetTimerResolution(10000, TRUE, &cur) == 0);                     /* a second Set replaces the first */
    Y(tick_fine());
    Y(pNtSetTimerResolution(0, FALSE, &cur) == 0);
    /* threads requesting and releasing at once: the lock keeps the request consistent */
    { HANDLE th[4]; for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, res_thread, (void *)pNtSetTimerResolution, 0, NULL);
      WaitForMultipleObjects(4, th, TRUE, 10000); for (int i = 0; i < 4; i++) CloseHandle(th[i]); }
    Y(pNtSetTimerResolution(0, FALSE, &cur) == 0 || pNtSetTimerResolution(0, FALSE, &cur) == (LONG)0xC0000245);
    Sleep(40);   /* the first coarse tick after a fine one is a partial step */
    DWORD back = tick_coarse();
    if (back < 10 || back > 16) printf("tick step after release: %lu (coarse %lu)\n", back, coarse);
    Y(back >= 10 && back <= 16);
    /* timeBeginPeriod(1): Sleep(1) sleeps about a millisecond, never less than the request rounded to ticks */
    Y(timeBeginPeriod(1) == TIMERR_NOERROR);
    LARGE_INTEGER f, q0, q1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&q0);
    for (int i = 0; i < 20; i++) Sleep(1);
    QueryPerformanceCounter(&q1);
    double ms = (double)(q1.QuadPart - q0.QuadPart) * 1000.0 / (double)f.QuadPart;
    Y(ms >= 10.0 && ms < 200.0);
    Y(timeEndPeriod(1) == TIMERR_NOERROR);
    Y(timeEndPeriod(1) == TIMERR_NOCANDO);
#undef Y
    return fails;
}

/* The stack at a thread's start routine, as Wine lays it out (x86: RtlUserThreadStart aligns to 16, BaseThreadInitThunk
 * pushes five values and calls: esp = 4 mod 16 at the entry; x64: rsp = 8 mod 16, any call). Bug: x86 entered it with
 * esp = 12 mod 16; Easy Anti-Cheat's 32-bit EOS bootstrapper runs its Linux module on such a thread, whose fork() in a
 * host libc using movaps on the stack took a general protection fault (BattleBit Remastered on CachyOS). */
DWORD WINAPI start_sp_probe(void *arg);
#ifdef _WIN64
__asm__(".globl start_sp_probe\nstart_sp_probe:\n    movq %rsp, %rax\n    andl $15, %eax\n    ret\n");
#else
__asm__(".globl _start_sp_probe@4\n_start_sp_probe@4:\n    movl %esp, %eax\n    andl $15, %eax\n    ret $4\n");
#endif
static int start_stack_tests(void)
{
    DWORD want = sizeof(void *) == 8 ? 8 : 4, code[3] = { 99, 99, 99 };
    for (int i = 0; i < 3; i++) {   /* the same on every thread, whatever the host stack */
        HANDLE t = CreateThread(NULL, i ? 65536u * i : 0, start_sp_probe, NULL, 0, NULL);
        PCHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code[i]));
        if (t) CloseHandle(t);
        PCHECK(code[i] == want);
    }
    printf("start routine stack: %lu %lu %lu mod 16\n", code[0], code[1], code[2]);
    return pfails;
}
int main(void) {
    int sus_ok = suspend_tests() & tls_free_tests() & thread_description_tests();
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
    ok = ok && sus_ok && counter == 400000 && plain == 400000 && srw_plain == 400000;
    if (test_priority_affinity()) ok = 0;
    if (yield_tests()) ok = 0;
    if (start_stack_tests()) ok = 0;
    printf("%s\n", ok ? "THREADS OK" : "THREADS FAIL");
    return ok ? 0 : 1;
}
