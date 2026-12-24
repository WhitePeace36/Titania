/*
 * The clocks a program reads thousands of times a second, and whether their answers agree with each other
 * (src/kernel32.cpp, src/kuser.cpp).
 *
 *  - order: no clock goes back, on any thread, and the clocks stay in order among each other: the page at 7FFE0000 never
 *    ahead of the call that reads the clock itself, a message's time between two tick counts and the time of day between
 *    two system times read around it.
 *    TITANIA_TEST_TSC_CLOCK=1 runs it on the clock that is read without the kernel's help (the time stamp counter), also
 *    on a PC whose Linux has another clock source. Bug: 32-bit programs never had that clock (HOT-7).
 *  - tsc (TITANIA_TEST_HOOKS=1): the time stamp counter begins to run 1 % too fast or too slow. TITANIA_TEST_TSC_CLOCK=2: as one
 *    that Linux finds unstable while a program runs. Bug (CLK-10): QueryPerformanceCounter ran away from the time for good.
 *    =1: Linux still keeps time with it, a time service corrects the kernel's clock. Bug: the counter was given up for good.
 *    The thread that steers the counter is interrupted now and then while it writes. Bug: a reader took the kernel's clock then,
 *    up to 1 ms away, and the other threads read less afterwards.
 *  - yield (TITANIA_TEST_TSC_CLOCK=1 TITANIA_TEST_HOOKS=1): SwitchToThread and NtYieldExecution say that there was no other thread
 *    (documented) when there was none. Bug (WM7-1): on the time stamp counter a yield's system call was caught with SIGSYS, which took
 *    so long that it always seemed as if another thread had run.
 *  - files (TIME-7, CLK-9; recorded: 0 of 300 each): no time of a new, written, renamed or opened file or folder is before the
 *    system time read before that, none after the one read afterwards.
 *  - timers (TIME-3; recorded: 0 of 60): after a timer or a wait with an absolute time the program reads that time, no earlier one.
 *  - exact (CLK-19; recorded, sweep260: 0 of 1800 waits early, 0 of 50 files older): after a wait with an absolute time, with
 *    timeBeginPeriod(1) and with a high-resolution timer without it, 40 ms ahead, so that the program pauses, the page, the API
 *    and a file made then are not before the due time. How late it ends is only printed: Windows' medians are 0.3 to 0.6 ms.
 *  - crt (TIME-17): time() of ucrtbase and msvcrt is the clock of GetSystemTimeAsFileTime, not the exact one: Windows 11 26100
 *    is still in the old second after GetSystemTimePreciseAsFileTime has reached the new one, at 3 of 3 changes of the
 *    second, both DLLs, x64 and x86 (RUN17-ANSWERS.md, 9). So it is never behind the system time read before it, and never
 *    a second ahead of the one read after it (RUN18-ANSWERS.md, 251). _ftime64: the same in msvcrt, the exact clock in ucrtbase.
 *  - zone (TIME-9): TimeZoneId in the page and from NtQuerySystemInformation is what GetTimeZoneInformation returns, 0 in
 *    a zone without daylight saving time.
 *  - calendar (HOT-17): every day from 1601 to 9999, and the last moment of the FILETIME, against a calendar of its own.
 *  - memory (HOT-12): GetProcessMemoryInfo follows an allocation at once; reserved memory, also of thread stacks, and sections do
 *    not count as private (RUN18-ANSWERS.md, R), and the peak never goes down.
 */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)

typedef LONG (NTAPI *nt_qpc)(LARGE_INTEGER *, LARGE_INTEGER *);
typedef LONG (NTAPI *nt_qsi)(ULONG, void *, ULONG, ULONG *);
static nt_qpc NtQpc;
static void (WINAPI *it_api)(ULONGLONG *), (WINAPI *it_precise)(ULONGLONG *), (WINAPI *uit_precise)(ULONGLONG *);
static void (WINAPI *st_precise)(FILETIME *);
static DWORD (WINAPI *time_get_time)(void);

#define PAGE ((const volatile BYTE *)0x7FFE0000)
static ULONGLONG ksystem_time(size_t off)   /* as native code reads it */
{
    const volatile ULONG *p = (const volatile ULONG *)(PAGE + off); ULONG hi, lo;
    do { hi = p[1]; lo = p[0]; } while (hi != p[2]);
    return (ULONGLONG)hi << 32 | lo;
}
static ULONGLONG ft64(FILETIME f) { return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime; }
static ULONGLONG c_qpc(void) { LARGE_INTEGER q; QueryPerformanceCounter(&q); return (ULONGLONG)q.QuadPart; }
static ULONGLONG c_ntqpc(void) { LARGE_INTEGER q; NtQpc(&q, NULL); return (ULONGLONG)q.QuadPart; }
static ULONGLONG c_tick64(void) { return GetTickCount64(); }
static ULONGLONG c_page_tick(void) { return ksystem_time(0x320); }
static ULONGLONG c_it(void) { ULONGLONG t; it_api(&t); return t; }
static ULONGLONG c_page_it(void) { return ksystem_time(0x008); }
static ULONGLONG c_it_precise(void) { ULONGLONG t; it_precise(&t); return t; }
static ULONGLONG c_uit(void) { ULONGLONG t; QueryUnbiasedInterruptTime(&t); return t; }
static ULONGLONG c_uit_precise(void) { ULONGLONG t; uit_precise(&t); return t; }
static ULONGLONG c_st(void) { FILETIME f; GetSystemTimeAsFileTime(&f); return ft64(f); }
static ULONGLONG c_page_st(void) { return ksystem_time(0x014); }
static ULONGLONG c_st_precise(void) { FILETIME f; st_precise(&f); return ft64(f); }

/* ---- order */
static struct clock { const char *name; ULONGLONG (*read)(void); volatile LONG64 last; volatile LONG back; } clocks[] = {
    { "QueryPerformanceCounter", c_qpc }, { "NtQueryPerformanceCounter", c_ntqpc }, { "GetTickCount64", c_tick64 },
    { "the page's TickCount", c_page_tick }, { "QueryInterruptTime", c_it }, { "the page's InterruptTime", c_page_it },
    { "QueryInterruptTimePrecise", c_it_precise }, { "QueryUnbiasedInterruptTime", c_uit }, { "QueryUnbiasedInterruptTimePrecise", c_uit_precise },
};
enum { CLOCKS = sizeof clocks / sizeof *clocks };
/* the first is read before the second and can never be ahead of it; the last two are one clock under two names */
static struct pair { int a, b; volatile LONG wrong; LONG64 worst; } pairs[] = {
    { 0, 1 }, { 1, 0 }, { 3, 2 }, { 5, 6 }, { 4, 6 }, { 7, 8 }, { 8, 6 }, { 7, 4 },
};
enum { PAIRS = sizeof pairs / sizeof *pairs };
static ULONGLONG stop_at;
static volatile LONG rounds;
static DWORD WINAPI order_thread(void *arg)
{
    (void)arg;
    LONG n = 0;
    for (; c_qpc() < stop_at; n++) {
        for (int i = 0; i < CLOCKS; i++) {   /* no thread reads less than another one has read before */
            LONG64 seen = InterlockedCompareExchange64(&clocks[i].last, 0, 0), t = (LONG64)clocks[i].read();
            if (t < seen) InterlockedIncrement(&clocks[i].back);
            while (t > seen) { LONG64 was = InterlockedCompareExchange64(&clocks[i].last, t, seen); if (was == seen) break; seen = was; }
        }
        for (int i = 0; i < PAIRS; i++) {
            ULONGLONG a = clocks[pairs[i].a].read(), b = clocks[pairs[i].b].read();
            if (a > b) { InterlockedIncrement(&pairs[i].wrong); if ((LONG64)(a - b) > pairs[i].worst) pairs[i].worst = (LONG64)(a - b); }
        }
        DWORD t0 = GetTickCount(), t1 = time_get_time(), t2 = GetTickCount();
        if (t1 - t0 > 0x7FFFFFFF || t2 - t1 > 0x7FFFFFFF) { CHECK(0, "GetTickCount %lu, timeGetTime %lu, GetTickCount %lu", t0, t1, t2); break; }
    }
    InterlockedExchangeAdd(&rounds, n);
    return 0;
}
static void order_threads(ULONGLONG length, void (*meanwhile)(void))
{
    HANDLE t[3];
    stop_at = c_qpc() + length;
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, order_thread, NULL, 0, NULL);
    if (meanwhile) meanwhile();
    WaitForMultipleObjects(3, t, TRUE, INFINITE);
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    for (int i = 0; i < CLOCKS; i++) CHECK(!clocks[i].back, "%s went back %ld times in %ld rounds of 3 threads", clocks[i].name, clocks[i].back, rounds);
    for (int i = 0; i < PAIRS; i++)
        CHECK(!pairs[i].wrong, "%s was ahead of %s read after it %ld times in %ld rounds, by at most %lld", clocks[pairs[i].a].name, clocks[pairs[i].b].name, pairs[i].wrong, rounds, (long long)pairs[i].worst);
    CHECK(rounds > 1000, "%ld rounds", rounds);
}
static void test_order(void)
{
    order_threads(4000000, NULL);   /* 0.4 s */

    /* the time of a message lies between the tick counts read before it was posted and after it was taken */
    MSG m;
    int early = 0, late = 0;
    PeekMessageA(&m, NULL, WM_USER, WM_USER, PM_NOREMOVE);
    for (int i = 0; i < 20000; i++) {
        DWORD before = GetTickCount();
        PostThreadMessageA(GetCurrentThreadId(), WM_USER, 0, 0);
        DWORD after = GetTickCount();
        if (!PeekMessageA(&m, NULL, WM_USER, WM_USER, PM_REMOVE)) { CHECK(0, "message %d", i); break; }
        if ((LONG)(m.time - before) < 0) early++;
        if ((LONG)(after - m.time) < 0) late++;
    }
    CHECK(!early && !late, "of 20000 messages %d were older than the tick count read before, %d newer than the one read after", early, late);

    /* NtQuerySystemInformation's time of day is the page's system time (bug: the exact clock, ahead of what is read after it) */
    nt_qsi qsi = (nt_qsi)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    int before = 0, ahead = 0;
    for (int i = 0; i < 20000; i++) {
        ULONGLONG tod[6] = { 0 }, a = c_st();
        qsi(3, tod, sizeof tod, NULL);
        ULONGLONG b = c_st();
        if (tod[1] < a) before++;
        if (tod[1] > b) ahead++;
    }
    CHECK(!before && !ahead, "the time of day was %d times before the system time read before it, %d of 20000 times ahead of the one read after it", before, ahead);
}

/* ---- tsc: how far the counter is ahead of the exact time, and that it comes back */
static LONG64 ahead_now(void)   /* 100 ns; of ten readings the one with the least time around it */
{
    LONG64 best = 0; ULONGLONG gap = ~0ull;
    for (int i = 0; i < 10; i++) {
        ULONGLONG a = c_qpc(), t = c_st_precise(), b = c_qpc();
        if (b - a < gap) { gap = b - a; best = (LONG64)(a + (b - a) / 2 - t); }
    }
    return best;
}
static LONG rate; static BOOL rate_set;
static LONG64 off_most, off_end; static BOOL in_use;
static void watch_counter(void)
{
    BOOL (WINAPI *set)(LONG) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestCounterRate");
    LONG64 start = ahead_now(), d = 0;
    for (int i = 0; set && !rate_set && i < 200; i++, Sleep(1)) rate_set = set(rate);   /* (calibrated 5 ms after the start) */
    while (c_qpc() < stop_at) { d = ahead_now() - start; if ((d < 0 ? -d : d) > off_most) off_most = d < 0 ? -d : d; Sleep(1); }
    off_end = d;
    in_use = set && set(0);
}
static void test_tsc(const char *permille, BOOL stays)
{
    rate = atoi(permille);
    order_threads(7000000, watch_counter);   /* 0.7 s */
    CHECK(rate_set, "no hook: TITANIA_TEST_TSC_CLOCK TITANIA_TEST_HOOKS=1");
    CHECK(!in_use == !stays, "at the end the clocks %s the time stamp counter", in_use ? "read" : "do not read");
    CHECK(off_most > 3000, "the counter was never wrong: at most %.3f ms", (double)off_most / 10000);
    CHECK(off_most < 30000 && off_end < 500 && off_end > -500, "QueryPerformanceCounter was up to %.3f ms from the time, %.3f ms at the end", (double)off_most / 10000, (double)off_end / 10000);
}

/* ---- yield */
static void test_yield(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    BOOL (WINAPI *set)(LONG) = (void *)GetProcAddress(k, "TitaniaTestCounterRate"), tsc = FALSE;
    LONGLONG (WINAPI *hook)(int, DWORD) = (void *)GetProcAddress(k, "TitaniaRegionTest");
    LONG (NTAPI *nt_yield)(void) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtYieldExecution");
    for (int i = 0; set && !(tsc = set(0)) && i < 200; i++) Sleep(1);
    CHECK(tsc && hook && nt_yield, "no hook: TITANIA_TEST_TSC_CLOCK TITANIA_TEST_HOOKS=1");
    if (fails) return;
    hook(41, 1);   /* (x64: system calls that are caught, so that the place of the last one is the hook's own) */
    LONGLONG place = hook(43, 1);
    int most = 0;   /* (of 20 rounds: in one of them another program's thread may want this processor) */
    for (int round = 0; round < 20 && most < 90; round++) {
        int alone = 0;
        for (int i = 0; i < 100; i++) alone += i & 1 ? nt_yield() == 0x40000024 /* STATUS_NO_YIELD_PERFORMED */ : !SwitchToThread();
        if (alone > most) most = alone;
    }
    CHECK(most >= 90, "of 100 yields of a thread that is alone only %d found no other thread", most);
    CHECK(hook(43, 1) == place, "a yield made a system call that was caught with SIGSYS, at ...%08lx", (DWORD)hook(43, 1));
}

/* ---- files */
static void test_files(void)
{
    char dir[MAX_PATH], name[MAX_PATH + 32];
    int older[3] = { 0 }; ULONGLONG worst = 0;
    GetTempPathA(sizeof dir, dir);
    for (int i = 0; i < 300; i++) {
        snprintf(name, sizeof name, "%sclocks%lu_%d.tmp", dir, GetCurrentProcessId(), i);
        ULONGLONG now = i & 1 ? c_st() : c_page_st(), t[3];
        HANDLE f = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        DWORD n; FILETIME c, a, w;
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "x", 1, &n, NULL) && GetFileTime(f, &c, &a, &w), "%s: %lu", name, GetLastError());
        CloseHandle(f);
        if (f == INVALID_HANDLE_VALUE) return;
        t[0] = ft64(c); t[1] = ft64(a); t[2] = ft64(w);
        for (int k = 0; k < 3; k++) if (t[k] < now) { older[k]++; if (now - t[k] > worst) worst = now - t[k]; }
    }
    CHECK(!older[0] && !older[1] && !older[2], "of 300 new files %d were made, %d read and %d written before the system time read before that, by at most %.3f ms", older[0], older[1], older[2], (double)worst / 10000);
    /* the other side: made, written, renamed, closed and opened again, then the clock, then the file's times are asked for;
     * or the times first, by each way there is, and then the clock */
    static const char *const kind[] = { "a new file", "a file written again", "a new folder", "a renamed file", "GetFileTime", "GetFileAttributesEx", "FindFirstFile", "NtQueryInformationFile" };
    enum { KINDS = sizeof kind / sizeof *kind };
    int before[KINDS] = { 0 }, after[KINDS] = { 0 }; ULONGLONG most[KINDS] = { 0 };
    LONG (NTAPI *qif)(HANDLE, void *, void *, ULONG, int) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationFile");
    for (int i = 0; i < 60 * KINDS; i++) {
        const int k = i % KINDS; char name2[MAX_PATH + 40]; DWORD n; HANDLE f; FILETIME c, a, w; BY_HANDLE_FILE_INFORMATION bi; ULONGLONG t0, t1, t;
        snprintf(name, sizeof name, "%sclocks%lu_%db.tmp", dir, GetCurrentProcessId(), i); snprintf(name2, sizeof name2, "%s2", name);
        if (k == 1 || k == 3) { f = CreateFileA(name, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(f, "x", 1, &n, NULL); CloseHandle(f); }
        t0 = c_st();
        if (k == 2) CreateDirectoryA(name, NULL);
        else if (k == 3) MoveFileA(name, name2);
        else { f = CreateFileA(name, GENERIC_WRITE, 7, NULL, k == 1 ? OPEN_EXISTING : CREATE_ALWAYS, 0, NULL); WriteFile(f, "xy", 2, &n, NULL); CloseHandle(f); }
        f = k == 5 || k == 6 ? NULL : CreateFileA(k == 3 ? name2 : name, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", name, GetLastError());
        BOOL ok = TRUE;
        if (k < 4) { t1 = c_st(); ok = GetFileInformationByHandle(f, &bi); t = ft64(bi.ftLastWriteTime); if (k != 1 && k != 3 && ft64(bi.ftCreationTime) > t) t = ft64(bi.ftCreationTime); }
        else {
            if (k == 4) { DWORD w1; HANDLE g = CreateFileA(name, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL); WriteFile(g, "z", 1, &w1, NULL); CloseHandle(g); ok = GetFileTime(f, &c, &a, &w); t = ft64(w); }
            else if (k == 5) { WIN32_FILE_ATTRIBUTE_DATA d; ok = GetFileAttributesExA(name, GetFileExInfoStandard, &d); t = ft64(d.ftLastWriteTime); }
            else if (k == 6) { WIN32_FIND_DATAA d; HANDLE h = FindFirstFileA(name, &d); ok = h != INVALID_HANDLE_VALUE; t = ft64(d.ftLastWriteTime); FindClose(h); }
            else { ULONGLONG basic[5] = { 0 }; void *iosb[2]; ok = !qif(f, iosb, basic, sizeof basic, 4 /* FileBasicInformation */); t = basic[3] > basic[2] ? basic[3] : basic[2]; }
            t1 = c_st();
        }
        CHECK(ok, "%s: %lu", kind[k], GetLastError());
        if (k != 3 && t < t0) before[k]++;   /* (a rename leaves these times) */
        if (t > t1) { after[k]++; if (t - t1 > most[k]) most[k] = t - t1; }
        if (f) CloseHandle(f);
        if (k == 2) RemoveDirectoryA(name); else DeleteFileA(k == 3 ? name2 : name);
    }
    for (int k = 0; k < KINDS; k++)
        CHECK(!before[k] && !after[k], "%s: of 60 %d were older than the system time read before, %d newer than the one read after, by at most %.3f ms", kind[k], before[k], after[k], (double)most[k] / 10000);
    /* and the system time is no older than Windows', whose steps are at most 2 ms (10: the PC is busy) */
    int stale = 0;
    for (int i = 0; i < 50; i++) { ULONGLONG p = c_st_precise(), s = c_st(); if (s + 100000 < p) stale++; Sleep(1); }
    CHECK(stale <= 5, "the system time was more than 10 ms old in %d of 50 reads", stale);
}

/* ---- timers: 50 absolute times each; the system time read afterwards is not before them */
typedef LONG (NTAPI *nt_wait)(HANDLE, BOOLEAN, const LONGLONG *);
static HANDLE never, port;   /* never signalled, always empty */
static SRWLOCK srw = SRWLOCK_INIT; static CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
static void *nt(const char *name) { return (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name); }
struct pool_done { ULONGLONG at; HANDLE done; };
static void CALLBACK pool_timer(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_TIMER t) { struct pool_done *c = ctx; (void)i; (void)t; c->at = c_st(); SetEvent(c->done); }
static void CALLBACK pool_wait(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { struct pool_done *c = ctx; (void)i; (void)w; (void)r; c->at = c_st(); SetEvent(c->done); }
static ULONGLONG w_waitable(LONGLONG due) { static HANDLE t; if (!t) t = CreateWaitableTimerA(NULL, FALSE, NULL); SetWaitableTimer(t, (LARGE_INTEGER *)&due, 0, NULL, NULL, FALSE); WaitForSingleObject(t, INFINITE); return c_st(); }
static VOID CALLBACK timer_apc(void *ctx, DWORD low, DWORD high)
{
    ULONGLONG at = low | (ULONGLONG)high << 32, now = c_st();
    CHECK(at <= now, "the timer's APC was told a time %.3f ms after the system time", (double)(at - now) / 10000);
    *(ULONGLONG *)ctx = at;
}
static ULONGLONG w_apc(LONGLONG due)
{
    static HANDLE t; ULONGLONG at = 0;
    if (!t) t = CreateWaitableTimerA(NULL, FALSE, NULL);
    SetWaitableTimer(t, (LARGE_INTEGER *)&due, 0, timer_apc, &at, FALSE); while (!at) SleepEx(INFINITE, TRUE); return at;
}
static ULONGLONG w_highres(LONGLONG due) { static HANDLE t; if (!t) t = CreateWaitableTimerExW(NULL, NULL, 2 /* HIGH_RESOLUTION */, TIMER_ALL_ACCESS); SetWaitableTimer(t, (LARGE_INTEGER *)&due, 0, NULL, NULL, FALSE); WaitForSingleObject(t, INFINITE); return c_st(); }
static ULONGLONG w_nttimer(LONGLONG due)
{
    static HANDLE t; LONG (NTAPI *set)(HANDLE, LONGLONG *, void *, void *, BOOLEAN, LONG, BOOLEAN *) = nt("NtSetTimer");
    if (!t) t = CreateWaitableTimerA(NULL, TRUE, NULL);
    set(t, &due, NULL, NULL, FALSE, 0, NULL); WaitForSingleObject(t, INFINITE); return c_st();
}
static ULONGLONG w_pooltimer(LONGLONG due)
{
    static struct pool_done c; static PTP_TIMER t;
    if (!t) { c.done = CreateEventA(NULL, FALSE, FALSE, NULL); t = CreateThreadpoolTimer(pool_timer, &c, NULL); }
    FILETIME f = { (DWORD)due, (DWORD)(due >> 32) }; SetThreadpoolTimer(t, &f, 0, 0); WaitForSingleObject(c.done, INFINITE); return c.at;
}
static ULONGLONG w_poolwait(LONGLONG due)
{
    static struct pool_done c; static PTP_WAIT w;
    if (!w) { c.done = CreateEventA(NULL, FALSE, FALSE, NULL); w = CreateThreadpoolWait(pool_wait, &c, NULL); }
    FILETIME f = { (DWORD)due, (DWORD)(due >> 32) }; SetThreadpoolWait(w, never, &f); WaitForSingleObject(c.done, INFINITE); return c.at;
}
static ULONGLONG w_single(LONGLONG due) { ((nt_wait)nt("NtWaitForSingleObject"))(never, FALSE, &due); return c_st(); }
static ULONGLONG w_multiple(LONGLONG due) { HANDLE h[2] = { never, never }; ((LONG (NTAPI *)(ULONG, HANDLE *, ULONG, BOOLEAN, LONGLONG *))nt("NtWaitForMultipleObjects"))(2, h, 1, FALSE, &due); return c_st(); }
static ULONGLONG w_delay(LONGLONG due) { ((LONG (NTAPI *)(BOOLEAN, LONGLONG *))nt("NtDelayExecution"))(FALSE, &due); return c_st(); }
static ULONGLONG w_condition(LONGLONG due) { AcquireSRWLockExclusive(&srw); ((LONG (NTAPI *)(void *, void *, LONGLONG *, ULONG))nt("RtlSleepConditionVariableSRW"))(&cv, &srw, &due, 0); ReleaseSRWLockExclusive(&srw); return c_st(); }
static ULONGLONG w_address(LONGLONG due) { static LONG a; LONG same = 0; ((LONG (NTAPI *)(void *, void *, SIZE_T, LONGLONG *))nt("RtlWaitOnAddress"))(&a, &same, sizeof a, &due); return c_st(); }
static ULONGLONG w_port(LONGLONG due) { void *key, *ctx, *iosb[2]; ((LONG (NTAPI *)(HANDLE, void **, void **, void *, LONGLONG *))nt("NtRemoveIoCompletion"))(port, &key, &ctx, iosb, &due); return c_st(); }
static ULONGLONG w_signal(LONGLONG due) { static HANDLE e; if (!e) e = CreateEventA(NULL, TRUE, FALSE, NULL); ((LONG (NTAPI *)(HANDLE, HANDLE, BOOLEAN, LONGLONG *))nt("NtSignalAndWaitForSingleObject"))(e, never, FALSE, &due); return c_st(); }
static ULONGLONG w_alert(LONGLONG due) { static LONG a; ((LONG (NTAPI *)(void *, LONGLONG *))nt("NtWaitForAlertByThreadId"))(&a, &due); return c_st(); }
static ULONGLONG w_keyed(LONGLONG due) { static LONG a[2]; ((LONG (NTAPI *)(HANDLE, void *, BOOLEAN, LONGLONG *))nt("NtWaitForKeyedEvent"))(NULL, &a[0], FALSE, &due); return c_st(); }
static ULONGLONG w_alpc(LONGLONG due)
{
    static HANDLE h; static BYTE msg[512]; SIZE_T size = sizeof msg;
    if (!h) {
        struct { ULONG size; HANDLE root; void *name; ULONG flags; void *sd, *qos; } oa = { sizeof oa };
        ((LONG (NTAPI *)(HANDLE *, void *, void *))nt("NtAlpcCreatePort"))(&h, &oa, NULL);
    }
    LONG st = ((LONG (NTAPI *)(HANDLE, ULONG, void *, void *, void *, SIZE_T *, void *, LONGLONG *))nt("NtAlpcSendWaitReceivePort"))(h, 0, NULL, NULL, msg, &size, NULL, &due);
    CHECK(st == 0x102, "NtAlpcSendWaitReceivePort(%p): %08lx", h, st);
    return c_st();
}
static struct { const char *name; ULONGLONG (*wait)(LONGLONG); int early; ULONGLONG worst; } waits[] = {
    { "SetWaitableTimer", w_waitable }, { "SetWaitableTimer's APC", w_apc }, { "a high-resolution timer", w_highres }, { "NtSetTimer", w_nttimer }, { "SetThreadpoolTimer", w_pooltimer },
    { "SetThreadpoolWait", w_poolwait }, { "NtWaitForSingleObject", w_single }, { "NtWaitForMultipleObjects", w_multiple }, { "NtDelayExecution", w_delay },
    { "RtlSleepConditionVariableSRW", w_condition }, { "RtlWaitOnAddress", w_address }, { "NtRemoveIoCompletion", w_port },
    { "NtSignalAndWaitForSingleObject", w_signal }, { "NtWaitForAlertByThreadId", w_alert }, { "NtWaitForKeyedEvent", w_keyed },
    { "NtAlpcSendWaitReceivePort", w_alpc },
};
enum { WAITS = sizeof waits / sizeof *waits };
/* how often a thread of this process has gone to sleep: the calling one, or the one of that name */
static long sleeps(const char *comm)
{
    char dir[64] = "Z:\\proc\\thread-self", name[128], text[4096]; long n = -1; WIN32_FIND_DATAA d; HANDLE h = INVALID_HANDLE_VALUE; DWORD got;
    if (comm && (h = FindFirstFileA("Z:\\proc\\self\\task\\*", &d)) == INVALID_HANDLE_VALUE) return -1;
    do {
        if (comm) snprintf(dir, sizeof dir, "Z:\\proc\\self\\task\\%.20s", d.cFileName);
        snprintf(name, sizeof name, "%s\\status", dir);
        HANDLE f = CreateFileA(name, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        got = 0; ReadFile(f, text, sizeof text - 1, &got, NULL); text[got] = 0; CloseHandle(f);
        const char *t = strstr(text, "\nvoluntary_ctxt_switches:"), *c = strstr(text, "Name:\t");
        if (t && c && (!comm || !strncmp(c + 6, comm, strlen(comm)))) n = atol(t + 25);
    } while (n < 0 && comm && FindNextFileA(h, &d));
    if (comm) FindClose(h);
    return n;
}
static void test_timers(void)   /* one kind after the other: what one does for the page must not hide another */
{
    never = CreateEventA(NULL, TRUE, FALSE, NULL); port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    for (int k = 0; k < WAITS; k++) {
        const char *const comm = waits[k].wait == w_waitable ? "tt-timers" : NULL;
        waits[k].wait((LONGLONG)c_st() + (comm ? 1000000 : 0));   /* (its thread is there: only a time still to come needs one) */
        const long slept = sleeps(comm); int over = 0;
        for (int i = 0; i < 50; i++) {   /* from "over already on the exact clock" to 2 ms ahead, at every place of a tick */
            ULONGLONG due = c_st() + 1000 + i * 1777 % 20000, now;
            over += due <= c_st_precise() + 1000;   /* (needs no sleep) */
            now = waits[k].wait((LONGLONG)due);
            if (now < due) { waits[k].early++; if (due - now > waits[k].worst) waits[k].worst = due - now; }
        }
        /* one sleep and at most three more until the kernel's clock shows the tick; a timer's thread is also woken when it is set.
         * Bug: 11 sleeps for each */
        const long n = sleeps(comm) - slept, least = 50 - over, most = 50 * (comm ? 5 : 4) - over;
        if (comm || waits[k].wait == w_delay || waits[k].wait == w_single) CHECK(slept >= 0 && n >= least && n <= most, "%s: 50 waits, %d of them over at once, %ld sleeps", waits[k].name, over, n);
        CHECK(!waits[k].early, "%s: the system time was before the absolute time %d times of 50, by at most %.3f ms", waits[k].name, waits[k].early, (double)waits[k].worst / 10000);
    }
    CloseHandle(never); CloseHandle(port);
}

/* ---- exact */
static int by_time(const void *a, const void *b) { LONG64 d = *(const LONG64 *)a - *(const LONG64 *)b; return d < 0 ? -1 : d > 0; }
static void test_exact(void)
{
    static const struct { const char *name; ULONGLONG (*wait)(LONGLONG); UINT period; ULONGLONG ahead; } row[] = {
        { "SetWaitableTimer", w_waitable, 1, 10000 }, { "a high-resolution timer", w_highres, 1, 10000 }, { "NtDelayExecution", w_delay, 1, 10000 },
        { "a high-resolution timer after a pause", w_highres, 0, 400000 },
    };
    HMODULE winmm = LoadLibraryA("winmm.dll");
    UINT (WINAPI *begin)(UINT) = (void *)GetProcAddress(winmm, "timeBeginPeriod"), (WINAPI *end)(UINT) = (void *)GetProcAddress(winmm, "timeEndPeriod");
    char dir[MAX_PATH], name[MAX_PATH + 32];
    GetTempPathA(sizeof dir, dir);
    snprintf(name, sizeof name, "%sclocks_1440_exact_%lu", dir, GetCurrentProcessId());
    for (int k = 0; k < (int)(sizeof row / sizeof *row); k++) {
        LONG64 late[50]; int page = 0, api = 0, file = 0, older = 0;
        if (row[k].period) begin(row[k].period);
        for (int i = 0; i < 50; i++) {
            ULONGLONG due = c_st_precise() + row[k].ahead + i * 1777 % 10000;
            ULONGLONG st = row[k].wait((LONGLONG)due), p = c_page_st();
            late[i] = (LONG64)(c_st_precise() - due);
            FILETIME made = { 0 };
            HANDLE f = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
            CHECK(f != INVALID_HANDLE_VALUE && GetFileTime(f, &made, NULL, NULL), "a file: %lu", GetLastError());
            CloseHandle(f);
            api += st < due; page += p < due; file += ft64(made) < due; older += ft64(made) < p;
        }
        if (row[k].period) end(row[k].period);
        qsort(late, 50, sizeof *late, by_time);
        printf("%s: %.3f, %.3f, %.3f ms late (least, median, most)\n", row[k].name, (double)late[0] / 10000, (double)late[25] / 10000, (double)late[49] / 10000);
        CHECK(!page && !api && late[0] >= 0, "%s: before the due time in 50 waits: the page %d, GetSystemTimeAsFileTime %d, the exact time by %.3f ms", row[k].name, page, api, (double)-late[0] / 10000);
        CHECK(!file && !older, "%s: of 50 files made after it %d are older than the due time, %d than the page's time read before", row[k].name, file, older);
    }
}

/* ---- crt: around the end of a second */
static __int64 (__cdecl *crt_t64[2])(__int64 *);
static __int32 (__cdecl *crt_t32[2])(__int32 *);
static void (__cdecl *crt_ftime[2])(void *);
static volatile LONG crt_behind[2], crt_wrong[2], crt_ahead[2], crt_ftime_wrong[2];
static ULONGLONG crt_end;
static DWORD WINAPI crt_thread(void *arg)
{
    (void)arg;
    for (int n = 0; c_st_precise() < crt_end; n++) {
        const int k = n & 1;   /* the two DLLs in turn */
        __int64 page = (__int64)(c_st() / 10000000) - 11644473600LL, exact = (__int64)(c_st_precise() / 10000000) - 11644473600LL;
        __int64 t = n & 2 ? crt_t64[k](NULL) : crt_t32[k](NULL), after = (__int64)(c_st_precise() / 10000000) - 11644473600LL;
        if (t < exact) InterlockedIncrement(&crt_behind[k]);
        if (t < page || t > after) InterlockedIncrement(&crt_wrong[k]);
        t = n & 2 ? crt_t64[k](NULL) : crt_t32[k](NULL); page = (__int64)(c_st() / 10000000) - 11644473600LL;
        if (t > page) InterlockedIncrement(&crt_ahead[k]);
        struct { __int64 sec; WORD ms, zone, dst; } f = { 0 };   /* _ftime64 in ms */
        __int64 lo = (__int64)((k ? c_st() : c_st_precise()) / 10000) - 11644473600000LL; crt_ftime[k](&f); __int64 hi = (__int64)((k ? c_st() : c_st_precise()) / 10000) - 11644473600000LL;
        if (f.sec * 1000 + f.ms < lo || f.sec * 1000 + f.ms > hi) InterlockedIncrement(&crt_ftime_wrong[k]);
    }
    return 0;
}
static void test_crt(void)
{
    static const char *const dll[2] = { "ucrtbase.dll", "msvcrt.dll" };
    HANDLE t[3];
    for (int k = 0; k < 2; k++) {
        HMODULE m = LoadLibraryA(dll[k]);
        crt_t64[k] = (void *)GetProcAddress(m, "_time64"); crt_t32[k] = (void *)GetProcAddress(m, "_time32");
        crt_ftime[k] = (void *)GetProcAddress(m, "_ftime64");
        CHECK(crt_t64[k] && crt_t32[k] && crt_ftime[k], "%s", dll[k]);
        if (!crt_t64[k] || !crt_t32[k] || !crt_ftime[k]) return;
    }
    /* the system time is behind the exact one for less than 2 ms: on a busy PC no thread may run just then (seen: once in 9).
     * So up to three changes of the second; a time() on the exact clock is behind at none of them */
    for (int again = 0; again < 3 && !(crt_behind[0] && crt_behind[1]); again++) {
        DWORD ms = (DWORD)(c_st_precise() / 10000 % 1000);
        Sleep(ms < 985 ? 985 - ms : 1985 - ms);
        crt_end = (c_st_precise() / 10000000 + 1) * 10000000 + 100000;   /* to 10 ms into the next second */
        for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, crt_thread, NULL, 0, NULL);
        WaitForMultipleObjects(3, t, TRUE, INFINITE);
        for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    }
    for (int k = 0; k < 2; k++) {
        CHECK(!crt_wrong[k], "%s: time() was %ld times behind the system time read before it or ahead of the exact time read after it", dll[k], crt_wrong[k]);
        CHECK(crt_behind[k], "%s: time() was in the new second as soon as the exact clock", dll[k]);
        CHECK(!crt_ahead[k], "%s: time() was %ld times a second ahead of the system time read after it", dll[k], crt_ahead[k]);
        CHECK(!crt_ftime_wrong[k], "%s: _ftime64 was %ld times not between two readings of %s", dll[k], crt_ftime_wrong[k], k ? "the system time" : "the exact clock");
    }
}

/* ---- zones: "zone <none|dst>", one process for each; the host's zone comes from the TZ Titania was started with */
static int zone(const char *want, int minutes)
{
    struct { LONGLONG boot, now, bias; ULONG id, reserved; ULONGLONG boot_bias, sleep_bias; } tod;
    TIME_ZONE_INFORMATION tz; DYNAMIC_TIME_ZONE_INFORMATION dtz;
    nt_qsi qsi = (nt_qsi)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    DWORD id = GetTimeZoneInformation(&tz), did = GetDynamicTimeZoneInformation(&dtz), page = *(const volatile DWORD *)(PAGE + 0x240);
    LONG st = qsi(3, &tod, sizeof tod, NULL);
    CHECK(st == 0, "NtQuerySystemInformation: %08lx", st);
    CHECK(id == did && page == id && tod.id == id, "%ls: GetTimeZoneInformation %lu, GetDynamicTimeZoneInformation %lu, the page %lu, NtQuerySystemInformation %lu", tz.StandardName, id, did, page, tod.id);
    CHECK(*want == 'd' ? id == 1 || id == 2 : id == 0, "%ls: %lu", tz.StandardName, id);
    CHECK(tz.Bias == minutes, "%ls: Bias %ld (is TZ the host's?)", tz.StandardName, tz.Bias);
    /* the id names the bias in effect */
    LONGLONG bias = (LONGLONG)ksystem_time(0x020) / 600000000;
    CHECK(bias == tz.Bias + (id == 2 ? tz.DaylightBias : id == 1 ? tz.StandardBias : 0), "%ls: the page's bias %lld, the zone's %ld + %ld or %ld, id %lu", tz.StandardName, bias, tz.Bias, tz.StandardBias, tz.DaylightBias, id);
    CHECK(bias * 600000000 == tod.bias, "%ls: NtQuerySystemInformation's bias %lld", tz.StandardName, tod.bias);
    return fails;
}
/* ---- calendar */
static void test_calendar(void)
{
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int y = 1601, m = 1, d = 1, wd = 1, bad = 0;   /* 1 January 1601: a Monday */
    ULONGLONG t = 0; ULONG rnd = 12345;
    for (ULONG day = 0; y < 10000 && bad < 5; day++, t += 864000000000ull) {
        rnd = rnd * 1664525 + 1013904223;
        ULONG ms = day % 3 == 0 ? 0 : day % 3 == 1 ? 86399999 : rnd % 86400000, sub = rnd % 10000;
        ULONGLONG v = t + (ULONGLONG)ms * 10000 + sub;
        FILETIME f = { (DWORD)v, (DWORD)(v >> 32) }, back; SYSTEMTIME s;
        BOOL ok = FileTimeToSystemTime(&f, &s) && SystemTimeToFileTime(&s, &back);
        if (!ok || s.wYear != y || s.wMonth != m || s.wDay != d || s.wDayOfWeek != wd || s.wHour != ms / 3600000 || s.wMinute != ms / 60000 % 60
            || s.wSecond != ms / 1000 % 60 || s.wMilliseconds != ms % 1000 || ft64(back) != v - sub) {
            bad++;
            CHECK(0, "%d-%d-%d (%d) + %lu ms: %d-%d-%d (%d) %d:%d:%d.%d", y, m, d, wd, ms, s.wYear, s.wMonth, s.wDay, s.wDayOfWeek, s.wHour, s.wMinute, s.wSecond, s.wMilliseconds);
        }
        wd = (wd + 1) % 7;
        if (++d > mdays[m - 1] + (m == 2 && y % 4 == 0 && (y % 100 || y % 400 == 0))) { d = 1; if (++m > 12) { m = 1; y++; } }
    }
    static const SYSTEMTIME end = { 30828, 9, 4, 14, 2, 48, 5, 477 };   /* 7FFFFFFFFFFFFFFF */
    FILETIME f = { 0xFFFFFFFF, 0x7FFFFFFF }; SYSTEMTIME s = { 0 };
    CHECK(FileTimeToSystemTime(&f, &s) && !memcmp(&s, &end, sizeof s), "the last time: %d-%d-%d (%d) %d:%d:%d.%d", s.wYear, s.wMonth, s.wDay, s.wDayOfWeek, s.wHour, s.wMinute, s.wSecond, s.wMilliseconds);
    f.dwHighDateTime = 0x80000000;
    CHECK(!FileTimeToSystemTime(&f, &s) && GetLastError() == ERROR_INVALID_PARAMETER, "a negative time: %lu", GetLastError());
    /* GetSystemTime is the page's time */
    for (int i = 0; i < 1000; i++) {
        SYSTEMTIME now; FILETIME n; ULONGLONG a = c_page_st(), b;
        GetSystemTime(&now); b = c_page_st();
        if (!SystemTimeToFileTime(&now, &n) || ft64(n) < a - a % 10000 || ft64(n) > b) { CHECK(0, "GetSystemTime %llu between %llu and %llu", ft64(n), a, b); break; }
    }
}

/* ---- memory */
static volatile LONG waiting;
static DWORD WINAPI wait_for(void *event) { InterlockedIncrement(&waiting); return WaitForSingleObject(event, INFINITE); }
static void test_memory(void)
{
    BOOL (WINAPI *info)(HANDLE, PROCESS_MEMORY_COUNTERS *, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetProcessMemoryInfo");
    PROCESS_MEMORY_COUNTERS_EX a = { sizeof a }, b = a, c = a, o = a; MEMORYSTATUSEX s = { sizeof s };
    const SIZE_T N = 64 << 20;
    HANDLE self = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(info(GetCurrentProcess(), (void *)&a, sizeof a), "GetProcessMemoryInfo: %lu", GetLastError());
    BYTE *p = VirtualAlloc(NULL, N, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc");
    if (!p) return;
    for (SIZE_T i = 0; i < N; i += 4096) p[i] = 1;
    CHECK(info(GetCurrentProcess(), (void *)&b, sizeof b) && info(self, (void *)&o, sizeof o), "GetProcessMemoryInfo: %lu", GetLastError());
    VirtualFree(p, 0, MEM_RELEASE);
    CHECK(info(GetCurrentProcess(), (void *)&c, sizeof c), "GetProcessMemoryInfo: %lu", GetLastError());
    const SIZE_T most = N + (8 << 20), least = N - (8 << 20);
#define GREW(x, y, f) CHECK((y).f >= (x).f + least && (y).f <= (x).f + most, #f ": %llu, %llu", (ULONGLONG)(x).f, (ULONGLONG)(y).f)
    GREW(a, b, WorkingSetSize); GREW(a, b, PrivateUsage); GREW(a, b, PagefileUsage); GREW(c, b, WorkingSetSize); GREW(c, b, PrivateUsage);
    GREW(a, o, WorkingSetSize);
    /* the peak of the private memory is what was in use then (bug: the address space, 138 TB) */
    CHECK(b.PeakWorkingSetSize >= b.WorkingSetSize && b.PeakPagefileUsage >= b.PagefileUsage, "peaks %llu %llu, now %llu %llu", (ULONGLONG)b.PeakWorkingSetSize, (ULONGLONG)b.PeakPagefileUsage, (ULONGLONG)b.WorkingSetSize, (ULONGLONG)b.PagefileUsage);
    CHECK(c.PeakPagefileUsage + (8 << 20) >= b.PagefileUsage && c.PeakPagefileUsage <= b.PagefileUsage + (16 << 20), "the peak %llu, %llu were in use", (ULONGLONG)c.PeakPagefileUsage, (ULONGLONG)b.PagefileUsage);
    struct { ULONGLONG avail, priv, peak, total; } app = { 0 };
    BOOL (WINAPI *gpi)(HANDLE, int, void *, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessInformation");
    CHECK(gpi(GetCurrentProcess(), 2 /* ProcessAppMemoryInfo */, &app, sizeof app) && app.priv <= app.total && app.priv <= app.peak && app.peak <= b.PagefileUsage + (16 << 20) && app.total <= b.PagefileUsage + (16 << 20),
        "ProcessAppMemoryInfo: private %llu, peak %llu, total %llu", app.priv, app.peak, app.total);
    CHECK(b.PageFaultCount > a.PageFaultCount, "page faults %lu, %lu", a.PageFaultCount, b.PageFaultCount);
    for (int i = 0; i < 3; i++)
        CHECK(GlobalMemoryStatusEx(&s) && s.ullTotalPhys > s.ullAvailPhys && s.ullAvailPhys && s.ullTotalPageFile >= s.ullAvailPageFile && s.ullTotalPageFile >= s.ullTotalPhys, "GlobalMemoryStatusEx: %llu of %llu, %llu of %llu", s.ullAvailPhys, s.ullTotalPhys, s.ullAvailPageFile, s.ullTotalPageFile);
    /* reserved is not in use, neither by the program nor for the stacks of 64 threads that wait (bug: 40 MB x64, 130 MB x86);
     * a section is no private memory and does not move the peak, whatever is mapped */
    PROCESS_MEMORY_COUNTERS_EX r = { sizeof r }, m = r, x = r, y = r; HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL), t[64];
    p = VirtualAlloc(NULL, N, MEM_RESERVE, PAGE_READWRITE); info(GetCurrentProcess(), (void *)&r, sizeof r);
    VirtualFree(p, 0, MEM_RELEASE);
    CHECK(r.PrivateUsage <= c.PrivateUsage + (4 << 20), "PrivateUsage with 64 MB reserved: %llu, before %llu", (ULONGLONG)r.PrivateUsage, (ULONGLONG)c.PrivateUsage);
    for (int i = 0; i < 64; i++) t[i] = CreateThread(NULL, 0, wait_for, go, 0, NULL);
    while (waiting < 64) Sleep(1);
    info(GetCurrentProcess(), (void *)&m, sizeof m);
    SetEvent(go); WaitForMultipleObjects(64, t, TRUE, INFINITE);
    for (int i = 0; i < 64; i++) CloseHandle(t[i]);
    CloseHandle(go);
    CHECK(m.PrivateUsage <= r.PrivateUsage + (8 << 20), "PrivateUsage with 64 more threads: %llu, before %llu", (ULONGLONG)m.PrivateUsage, (ULONGLONG)r.PrivateUsage);
    HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)N, NULL);
    p = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(p != NULL, "MapViewOfFile: %lu", GetLastError());
    if (!p) return;
    for (SIZE_T i = 0; i < N; i += 4096) p[i] = 1;
    info(GetCurrentProcess(), (void *)&x, sizeof x);
    CHECK(gpi(GetCurrentProcess(), 2, &app, sizeof app) && app.total >= app.priv + least && app.priv <= c.PrivateUsage + (8 << 20), "ProcessAppMemoryInfo with a section: private %llu, total %llu", app.priv, app.total);
    UnmapViewOfFile(p); CloseHandle(sec);
    info(GetCurrentProcess(), (void *)&y, sizeof y);
    GREW(c, x, WorkingSetSize);
    CHECK(x.PrivateUsage <= c.PrivateUsage + (8 << 20), "PrivateUsage with a touched section: %llu, before %llu", (ULONGLONG)x.PrivateUsage, (ULONGLONG)c.PrivateUsage);
    CHECK(c.PeakPagefileUsage >= b.PeakPagefileUsage && x.PeakPagefileUsage >= c.PeakPagefileUsage && y.PeakPagefileUsage >= x.PeakPagefileUsage && y.PeakPagefileUsage <= b.PagefileUsage + (16 << 20),
        "PeakPagefileUsage: %llu, %llu, with a touched section %llu, without it %llu", (ULONGLONG)b.PeakPagefileUsage, (ULONGLONG)c.PeakPagefileUsage, (ULONGLONG)x.PeakPagefileUsage, (ULONGLONG)y.PeakPagefileUsage);
    CloseHandle(self);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } part[] = {
        { "order", test_order }, { "files", test_files }, { "timers", test_timers }, { "exact", test_exact }, { "crt", test_crt }, { "calendar", test_calendar }, { "memory", test_memory },
    };
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    NtQpc = (nt_qpc)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryPerformanceCounter");
    it_api = (void *)GetProcAddress(kb, "QueryInterruptTime"); it_precise = (void *)GetProcAddress(kb, "QueryInterruptTimePrecise");
    uit_precise = (void *)GetProcAddress(kb, "QueryUnbiasedInterruptTimePrecise");
    st_precise = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemTimePreciseAsFileTime");
    time_get_time = (void *)GetProcAddress(LoadLibraryA("winmm.dll"), "timeGetTime");
    if (!NtQpc || !it_api || !it_precise || !uit_precise || !st_precise || !time_get_time) { printf("FAIL: a clock is missing\n"); return 1; }
    if (argc > 3 && !strcmp(argv[1], "tsc")) { test_tsc(argv[2], !strcmp(argv[3], "stays")); if (fails) return 1; printf("CLOCKS 1440 TSC OK\n"); return 0; }
    if (argc > 1 && !strcmp(argv[1], "yield")) { test_yield(); if (fails) return 1; printf("CLOCKS 1440 YIELD OK\n"); return 0; }
    if (argc > 3 && !strcmp(argv[1], "zone")) { if (zone(argv[2], atoi(argv[3]))) return 1; printf("CLOCKS 1440 ZONE OK\n"); return 0; }
    int ran = 0;
    for (int i = 0; i < (int)(sizeof part / sizeof *part); i++)
        for (int a = 1; a < argc || argc < 2; a++) if (argc < 2 || !strcmp(argv[a], part[i].name)) { part[i].run(); ran++; break; }
    if (fails || ran < argc - 1 || !ran) { printf("%ld failures\n", fails); return 1; }
    printf("CLOCKS 1440 OK\n");
    return 0;
}
