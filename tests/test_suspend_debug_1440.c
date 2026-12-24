/*
 * Threads that are suspended in a wait, and what garbage collectors, protections and debuggers ask of them (batch SUSPEND-DEBUG).
 *
 *   asleep    SuspendThread of a thread that waits for an object wakes nobody (SCALE-4; bug: 48 threads took 1.3 ms, each woken and waited
 *             for in turn), and is a stop all the same: signals, APCs and time limits that come meanwhile let nothing of the program run,
 *             contexts are shown and set, TerminateThread works, the process ends with threads suspended that way
 *   storm     three waiters suspended and resumed all the time, 6000 releases of a semaphore: each is taken once, none is lost
 *   apc       SWR-11 (q1440.ways.*, sweep402, x64 = x86): suspended in an alertable wait, an APC and a signal in either order: C0h, one APC, the
 *             event stays signaled; not alertable: 0. Bug: 0, no APC
 *   ticks     q1440.ways.periodic_*: a periodic timer that ticks three times meanwhile is one signal
 *   pulse     EVT-2: PulseEvent and NtPulseEvent release the threads of other processes too: a manual event's all, an automatic event's one
 *             each, none that comes later. Bug: none
 *   pulses    EVT-2: how many of three waiters a pulse releases, as recorded (q1440.pulse.*)
 *   context   KR1-3: NtGetContextThread of the calling thread shows 53h and 2Bh in FS and GS. W19-211: ContextSwitches counts
 *             (q1440.read.*: the same while a thread waits, more after it was woken)
 *   ended     RRH-6: the main thread, and one whose own stack is a fiber's, end on an 8 KiB stack: FLS callbacks do not write below it
 *   moved     IW-8: a thread that SetThreadContext takes out of a wait does not count as waiting for the clock of KUSER_SHARED_DATA
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
#define LONG_MS 10000
#ifdef __x86_64__
#define PC(c) ((c).Rip)
#define SP(c) ((c).Rsp)
#else
#define PC(c) ((c).Eip)
#define SP(c) ((c).Esp)
#endif
static int (WINAPI *queued)(HANDLE);   /* TITANIA_TEST_HOOKS: wait-list entries of a thread */
static LONGLONG (WINAPI *hook)(int, DWORD);
static HANDLE obj, never;
static HANDLE named(const char *what, BOOL manual);
static NTSTATUS (WINAPI *query_system)(ULONG, void *, ULONG, ULONG *), (WINAPI *query_thread)(HANDLE, ULONG, void *, ULONG, ULONG *);

static HANDLE start(LPTHREAD_START_ROUTINE f, void *arg)
{
    HANDLE t = CreateThread(NULL, 0x10000, f, arg, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!t) { printf("FAIL: CreateThread: error %lu\n", GetLastError()); exit(1); }
    return t;
}
/* on its wait list, and asleep for Linux; switches: how often it was given a processor */
static BOOL asleep(HANDLE t, unsigned long *switches)
{
    char path[64], line[128];
    unsigned long n;
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 <= LONG_MS; Sleep(1)) {
        if (queued(t) < 1) continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\status", linux_id(GetThreadId(t)));
        FILE *f = fopen(path, "rb");
        BOOL sleeps = FALSE;
        if (switches) *switches = 0;
        while (f && fgets(line, sizeof line, f)) {
            if (!strncmp(line, "State:\tS", 8)) sleeps = TRUE;
            char *c = strstr(line, "ctxt_switches:");
            if (c && switches && sscanf(c + 14, "%lu", &n) == 1) *switches += n;
        }
        if (f) fclose(f);
        if (sleeps) return TRUE;
    }
    return FALSE;
}
static DWORD ended_with(HANDLE t) { DWORD r = 0xDEAD; return WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0 && GetExitCodeThread(t, &r) ? r : 0xDEAD; }

/* ---------------------------------------------------------------- asleep */
enum { PARKED = 48 };
static volatile LONG apcs, came_back;
static void CALLBACK apc(ULONG_PTR p) { (void)p; InterlockedIncrement(&apcs); }
static __attribute__((noinline)) DWORD WINAPI parked(void *p) { DWORD r = WaitForSingleObject((HANDLE)p, INFINITE); InterlockedIncrement(&came_back); return r; }
static __attribute__((noinline)) DWORD WINAPI parked_ex(void *p) { DWORD r = WaitForSingleObjectEx((HANDLE)p, 60000, TRUE); InterlockedIncrement(&came_back); return r; }
static DWORD WINAPI limited(void *p) { DWORD r = WaitForSingleObject((HANDLE)p, 50); InterlockedIncrement(&came_back); return r; }
static HANDLE mine;
static DWORD WINAPI owner(void *p) { WaitForSingleObject(mine, 0); return WaitForSingleObject((HANDLE)p, INFINITE); }
static void landed(void) { ExitThread(0x77); }
static volatile LONG spins, spins_end;
static void spinning(void) { while (!spins_end) spins++; ExitThread(0x78); }
/* the thread's first function is WaitForSingleObject: no frame of the program's is behind it, a new context is taken at once and
 * not at the end of the wait. It runs then, and the next SuspendThread must not take it for asleep */
static void taken_out(void)
{
    static __attribute__((aligned(16))) CONTEXT c;
    HANDLE t = CreateThread(NULL, 0, parked, never, CREATE_SUSPENDED, NULL);
    void *wait = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WaitForSingleObject");
    int ran = 0;
    c.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(t, &c), "error %lu", GetLastError());
    SP(c) = ((SP(c) - 0x400) & ~(ULONG_PTR)15) - sizeof(void *);
    const ULONG_PTR sp = SP(c);
    PC(c) = (ULONG_PTR)wait;
    memset((void *)sp, 0, 4 * sizeof(void *));
#ifdef __x86_64__
    c.Rcx = (ULONG_PTR)never; c.Rdx = INFINITE;
#else
    ((ULONG_PTR *)sp)[1] = (ULONG_PTR)never; ((ULONG_PTR *)sp)[2] = INFINITE;
#endif
    CHECK(SetThreadContext(t, &c) && ResumeThread(t) == 1 && asleep(t, NULL) && SuspendThread(t) == 0, "a thread that starts in WaitForSingleObject: %lu", GetLastError());
    c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(t, &c), "error %lu", GetLastError());
    PC(c) = (ULONG_PTR)spinning; SP(c) = sp - 0x400;
    CHECK(SetThreadContext(t, &c) && ResumeThread(t) == 1, "error %lu", GetLastError());
    for (DWORD t0 = GetTickCount(); !spins && GetTickCount() - t0 < LONG_MS; ) YieldProcessor();
    CHECK(spins, "it is not taken out of the wait");
    for (int i = 0; i < 20; i++) {
        CHECK(SuspendThread(t) == 0, "suspend");
        LONG n = spins;
        for (int k = 0; k < 20000; k++) YieldProcessor();
        ran += spins != n;
        ResumeThread(t);
    }
    CHECK(!ran, "%d of 20 times the thread ran after SuspendThread returned", ran);
    spins_end = 1;
    CHECK(ended_with(t) == 0x78, "it ends");
}
/* Suspended in its sleep, the sleep has ended meanwhile: it is in the stop handler and has to answer whoever stops it once more
 * (SDR2-1: nobody woke it for that). Each in a process of its own, which hangs or not */
enum { AGAIN, TERMINATED, PROCESS_ENDS, OTHER_ONE_SHOWN, PROCESS_SUSPENDED, DEBUGGER, STOPS };
static const char *const stop_name[] = { "a second SuspendThread", "TerminateThread", "ExitProcess", "GetThreadContext of another one, then a second SuspendThread",
    "NtSuspendProcess", "a debugger's freeze" };
static DWORD WINAPI limited_150(void *p) { return WaitForSingleObject((HANDLE)p, 150); }
static int stopped_child(int how)
{
    static __attribute__((aligned(16))) CONTEXT c;
    HANDLE a = start(limited_150, never), b = NULL;
    CHECK(asleep(a, NULL) && SuspendThread(a) == 0, "suspend");
    if (how == OTHER_ONE_SHOWN) {
        obj = CreateEventA(NULL, TRUE, FALSE, NULL);
        b = start(parked, obj);
        CHECK(asleep(b, NULL) && SuspendThread(b) == 0, "suspend");
        c.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(a, &c), "error %lu", GetLastError());
    }
    Sleep(200);
    switch (how) {
    case AGAIN: CHECK(SuspendThread(a) == 1 && ResumeThread(a) == 2, "the counts"); break;
    case TERMINATED: CHECK(TerminateThread(a, 0x55) && ended_with(a) == 0x55, "TerminateThread"); return fails != 0;
    case PROCESS_ENDS: ExitProcess(fails != 0);
    case OTHER_ONE_SHOWN:
        CHECK(SuspendThread(b) == 1 && ResumeThread(b) == 2 && ResumeThread(b) == 1 && SetEvent(obj) && ended_with(b) == WAIT_OBJECT_0, "the other thread");
        break;
    case PROCESS_SUSPENDED: SetEvent(named("s-ready", FALSE)); CHECK(WaitForSingleObject(named("s-go", FALSE), LONG_MS) == WAIT_OBJECT_0, "go"); break;
    default: OutputDebugStringA("stopped"); break;
    }
    CHECK(ResumeThread(a) == 1 && ended_with(a) == WAIT_TIMEOUT, "it goes on");
    return fails != 0;
}
static DWORD WINAPI suspends_process(void *process)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *stop_it)(HANDLE) = (void *)GetProcAddress(nt, "NtSuspendProcess"), (WINAPI *go_on)(HANDLE) = (void *)GetProcAddress(nt, "NtResumeProcess");
    CHECK(!stop_it(process) && !go_on(process), "NtSuspendProcess, NtResumeProcess");
    SetEvent(named("s-go", FALSE));
    return 0;
}
static void stopped_again(void)
{
    enum { LIMIT = 4000 };   /* (they take 0.4 s; the watchdog of a process that cannot end: 5 s) */
    HANDLE ready = named("s-ready", FALSE), go = named("s-go", FALSE);
    for (int how = 0; how < STOPS; how++) {
        char cmd[MAX_PATH + 32];
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DEBUG_EVENT ev;
        DWORD code = 99, t0 = GetTickCount(), past;
        HANDLE s = NULL;
        snprintf(cmd, sizeof cmd, "\"%s\" stopped-child %d", _pgmptr, how);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, how == DEBUGGER ? DEBUG_ONLY_THIS_PROCESS : 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess: error %lu", GetLastError()); return; }
        if (how == PROCESS_SUSPENDED && WaitForSingleObject(ready, LIMIT) == WAIT_OBJECT_0) s = start(suspends_process, pi.hProcess);
        for (BOOL over = how != DEBUGGER; !over && GetTickCount() - t0 < LIMIT; ) {
            if (!WaitForDebugEvent(&ev, 50)) continue;
            over = ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) CloseHandle(ev.u.CreateProcessInfo.hFile);
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) CloseHandle(ev.u.LoadDll.hFile);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        past = GetTickCount() - t0;
        CHECK(WaitForSingleObject(pi.hProcess, past < LIMIT ? LIMIT - past : 0) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && !code,
              "%s of a thread whose wait ended while it was suspended: %s", stop_name[how], code == 99 ? "hangs" : "wrong");
        if (code) TerminateProcess(pi.hProcess, 1);
        if (s) { WaitForSingleObject(s, LONG_MS); CloseHandle(s); }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    CloseHandle(ready); CloseHandle(go);
}
static void group_asleep(void)
{
    stopped_again();
    static HANDLE th[PARKED];
    static unsigned long before[PARKED], after[PARKED];
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    CONTEXT c;
    DWORD ms;
    int woken = 0, wrong = 0;
    for (int i = 0; i < PARKED; i++) th[i] = start(i & 1 ? parked_ex : parked, go);
    for (int i = 0; i < PARKED; i++) CHECK(asleep(th[i], &before[i]), "thread %d does not sleep", i);
    for (int i = 0; i < PARKED; i++) wrong += SuspendThread(th[i]) != 0;
    CHECK(!wrong, "SuspendThread, %d of %d", wrong, PARKED);
    for (int i = 0; i < PARKED; i++) { CHECK(asleep(th[i], &after[i]), "thread %d", i); woken += after[i] != before[i]; }
    CHECK(!woken, "SuspendThread woke %d of %d threads that sleep in a wait", woken, PARKED);
    for (int i = 0; i < PARKED; i++) {   /* the place shown is the program's */
        c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        ULONG_PTR f = (ULONG_PTR)(i & 1 ? parked_ex : parked);
        wrong += !GetThreadContext(th[i], &c) || PC(c) - f - 1 > 200;
    }
    CHECK(!wrong, "GetThreadContext, %d of %d", wrong, PARKED);
    for (int i = 0; i < PARKED; i++) wrong += SuspendThread(th[i]) != 1 || ResumeThread(th[i]) != 2 || ResumeThread(th[i]) != 1;
    CHECK(!wrong, "the counts, %d", wrong);
    /* everything that ends a wait comes while they are suspended (every third one looked at): nothing of the program runs */
    for (int i = 0; i < PARKED; i++) { CHECK(asleep(th[i], NULL), "thread %d waits on", i); wrong += SuspendThread(th[i]) != 0; if (i % 3 == 0) { c.ContextFlags = CONTEXT_CONTROL; wrong += !GetThreadContext(th[i], &c); } }
    for (int i = 1; i < PARKED; i += 4) wrong += !QueueUserAPC(apc, th[i], 0);
    SetEvent(go);
    HANDLE late = start(limited, never);
    CHECK(asleep(late, NULL) && SuspendThread(late) == 0, "a wait with a time limit");
    CHECK(WaitForSingleObject(late, 100) == WAIT_TIMEOUT && !came_back && !apcs, "suspended threads ran: %ld came back, %ld APCs", came_back, apcs);
    for (int i = 0; i < PARKED; i++) {   /* and they are still shown where they wait */
        c.ContextFlags = CONTEXT_CONTROL;
        ULONG_PTR f = (ULONG_PTR)(i & 1 ? parked_ex : parked);
        wrong += !GetThreadContext(th[i], &c) || PC(c) - f - 1 > 200;
    }
    CHECK(!wrong, "GetThreadContext after the end of the wait, %d of %d", wrong, PARKED);
    for (int i = 0; i < PARKED; i++) wrong += ResumeThread(th[i]) != 1;
    CHECK(!wrong, "%d calls", wrong);
    for (int i = 0; i < PARKED; i++) { DWORD want = i % 4 == 1 ? WAIT_IO_COMPLETION : WAIT_OBJECT_0, r = ended_with(th[i]); CHECK(r == want, "thread %d: %lx, not %lx", i, r, want); CloseHandle(th[i]); }
    CHECK(apcs == PARKED / 4, "%ld APCs", apcs);
    CHECK(ResumeThread(late) == 1 && ended_with(late) == WAIT_TIMEOUT, "the time limit that passed");
    /* another context, TerminateThread */
    obj = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE t = start(parked, obj);
    CHECK(asleep(t, NULL) && SuspendThread(t) == 0, "suspend");
    c.ContextFlags = CONTEXT_CONTROL;
    CHECK(GetThreadContext(t, &c), "%lu", GetLastError());
    PC(c) = (ULONG_PTR)landed; SP(c) = ((SP(c) - 0x400) & ~(ULONG_PTR)15) - sizeof(void *);
    CHECK(SetThreadContext(t, &c) && ResumeThread(t) == 1 && SetEvent(obj), "error %lu", GetLastError());
    CHECK((ms = ended_with(t)) == 0x77, "a new context, taken at the end of the wait: %lx", ms);
    taken_out();
    mine = CreateMutexA(NULL, FALSE, NULL);
    for (int twice = 0; twice < 2; twice++) {
        t = start(owner, never);
        CHECK(asleep(t, NULL) && SuspendThread(t) == 0, "suspend");
        if (twice) CHECK(SuspendThread(t) == 1, "twice");
        CHECK(TerminateThread(t, 0x55) && ended_with(t) == 0x55, "TerminateThread");
        CHECK(WaitForSingleObject(mine, LONG_MS) == WAIT_ABANDONED, "its mutex");
        ReleaseMutex(mine);
    }
    for (int i = 0; i < 4; i++) { t = start(parked, never); CHECK(asleep(t, NULL) && SuspendThread(t) == 0, "suspend"); }   /* the process ends with them */
}

/* ---------------------------------------------------------------- storm */
static volatile LONG taken, stop;
static DWORD WINAPI taker(void *p) { while (!stop) if (WaitForSingleObject((HANDLE)p, INFINITE) == WAIT_OBJECT_0) InterlockedIncrement(&taken); return 0; }
static DWORD WINAPI stopper(void *p)
{
    HANDLE *th = p;
    CONTEXT c;
    for (unsigned n = 0; !stop; n++) {
        HANDLE t = th[n % 3];
        c.ContextFlags = CONTEXT_CONTROL;
        if (SuspendThread(t) == (DWORD)-1 || (n % 5 == 0 && !GetThreadContext(t, &c))) { CHECK(0, "error %lu", GetLastError()); break; }
        if (n % 7 == 0) SwitchToThread();
        if (ResumeThread(t) != 1) { CHECK(0, "ResumeThread"); break; }
    }
    return 0;
}
static void group_storm(void)
{
    enum { N = 6000 };
    HANDLE s = CreateSemaphoreA(NULL, 0, N + 3, NULL), th[3], st;
    for (int i = 0; i < 3; i++) th[i] = start(taker, s);
    st = start(stopper, th);
    for (int i = 0; i < N; i++) { ReleaseSemaphore(s, 1, NULL); if (i % 3 == 0) for (int k = 0; k < 200 && taken < i; k++) YieldProcessor(); }
    for (DWORD t0 = GetTickCount(); taken < N && GetTickCount() - t0 < LONG_MS; ) Sleep(1);
    CHECK(taken == N, "%ld of %d taken", taken, N);
    CHECK(WaitForSingleObject(s, 0) == WAIT_TIMEOUT, "one is left");
    stop = 1;
    CHECK(WaitForSingleObject(st, LONG_MS) == WAIT_OBJECT_0, "the thread that suspends them hangs");
    ReleaseSemaphore(s, 3, NULL);
    CHECK(WaitForMultipleObjects(3, th, TRUE, LONG_MS) == WAIT_OBJECT_0, "a waiter hangs");
}

/* ---------------------------------------------------------------- apc, ticks */
enum { ALERTABLE, ANY, ALL, MESSAGES, AND_SIGNAL, PLAIN, WAYS };
static const char *const way_name[] = { "WaitForSingleObjectEx", "WaitForMultipleObjectsEx any", "all", "MsgWaitForMultipleObjectsEx", "SignalObjectAndWait", "not alertable" };
static HANDLE is_set, spare;
static DWORD WINAPI way_waiter(void *p)
{
    HANDLE any[2] = { obj, never }, all[2] = { obj, is_set };
    switch ((int)(INT_PTR)p) {
    case ALERTABLE: return WaitForSingleObjectEx(obj, 5000, TRUE);
    case ANY: return WaitForMultipleObjectsEx(2, any, FALSE, 5000, TRUE);
    case ALL: return WaitForMultipleObjectsEx(2, all, TRUE, 5000, TRUE);
    case MESSAGES: return MsgWaitForMultipleObjectsEx(1, &obj, 5000, QS_ALLINPUT, MWMO_ALERTABLE);
    case AND_SIGNAL: return SignalObjectAndWait(spare, obj, 5000, TRUE);
    default: return WaitForSingleObject(obj, 5000);
    }
}
static void group_apc(void)
{
    obj = CreateEventA(NULL, FALSE, FALSE, NULL); is_set = CreateEventA(NULL, TRUE, TRUE, NULL); spare = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int way = 0; way < WAYS; way++) for (int first = 0; first < 2; first++) for (int seen = 0; seen < 2; seen++) {
        CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
        HANDLE t = start(way_waiter, (void *)(INT_PTR)way);
        apcs = 0;
        CHECK(asleep(t, NULL) && SuspendThread(t) == 0 && (!seen || GetThreadContext(t, &c)), "%s", way_name[way]);
        if (first) SetEvent(obj);
        QueueUserAPC(apc, t, 0);
        if (!first) SetEvent(obj);
        ResumeThread(t);
        DWORD r = ended_with(t), left = WaitForSingleObject(obj, 0), alertable = way != PLAIN;
        CHECK(r == (alertable ? WAIT_IO_COMPLETION : WAIT_OBJECT_0) && apcs == (LONG)alertable && left == (alertable ? WAIT_OBJECT_0 : WAIT_TIMEOUT),
              "%s, %s first: %lx, %ld APCs, then the event %lx", way_name[way], first ? "signal" : "APC", r, apcs, left);
        CloseHandle(t);
    }
}
static void group_ticks(void)
{
    for (int manual = 0; manual < 2; manual++) for (int cancelled = 0; cancelled < 2; cancelled++) {
        LARGE_INTEGER due = { .QuadPart = -200000 };   /* 20 ms, then every 60 */
        obj = CreateWaitableTimerA(NULL, manual, NULL);
        HANDLE t = start(way_waiter, (void *)(INT_PTR)PLAIN);
        CHECK(asleep(t, NULL) && SuspendThread(t) == 0 && SetWaitableTimer(obj, &due, 60, NULL, NULL, FALSE), "start");
        Sleep(160);   /* 20, 80, 140 */
        if (cancelled) CancelWaitableTimer(obj);
        ResumeThread(t);
        DWORD r = ended_with(t), left = WaitForSingleObject(obj, 0);
        CHECK(r == WAIT_OBJECT_0 && left == (manual ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "manual %d, cancelled %d: %lx, then the timer %lx", manual, cancelled, r, left);
        CloseHandle(t); CloseHandle(obj);
    }
}

/* ---------------------------------------------------------------- pulse */
static HANDLE named(const char *what, BOOL manual)
{
    char n[64]; snprintf(n, sizeof n, "titania-pulse-1440-%s", what);
    HANDLE h = CreateEventA(NULL, manual, FALSE, n);
    if (!h) { printf("FAIL: CreateEvent %s: error %lu\n", n, GetLastError()); exit(1); }
    return h;
}
static HANDLE e_manual, e_auto, e_ready, e_go, e_manual_done, e_auto_one, e_late, e_quit;
static void pulse_names(void)
{
    e_manual = named("manual", TRUE); e_auto = named("auto", FALSE); e_ready = named("ready", FALSE); e_go = named("go", FALSE);
    e_manual_done = named("manual-done", FALSE); e_auto_one = named("auto-one", FALSE); e_late = named("late", FALSE); e_quit = named("quit", TRUE);
}
static DWORD WINAPI pulse_waiter(void *p)
{
    HANDLE two[2] = { never, (HANDLE)p };
    return (HANDLE)p == e_manual ? WaitForSingleObject(e_manual, LONG_MS) : WaitForMultipleObjects(2, two, FALSE, LONG_MS) - 1;
}
static int pulse_child(void)
{
    HANDLE t[4];
    pulse_names();
    for (int i = 0; i < 4; i++) { t[i] = start(pulse_waiter, i < 2 ? e_manual : e_auto); if (!asleep(t[i], NULL)) return 1; }
    SetEvent(e_ready);
    if (ended_with(t[0]) || ended_with(t[1])) return 2;
    SetEvent(e_manual_done);
    for (int i = 0; i < 2; i++) {
        DWORD k = WaitForMultipleObjects(2 - i, t + 2, FALSE, LONG_MS);
        if (k > 1 || ended_with(t[2 + k])) return 3;
        if (!i && k == 0) t[2] = t[3];
        if (!i && WaitForSingleObject(t[2], 50) != WAIT_TIMEOUT) return 4;   /* one pulse, one thread */
        SetEvent(e_auto_one);
    }
    /* nobody waits: these pulses are gone for who comes later */
    if (WaitForSingleObject(e_go, LONG_MS)) return 5;
    if (WaitForSingleObject(e_auto, 50) != WAIT_TIMEOUT || WaitForSingleObject(e_manual, 0) != WAIT_TIMEOUT) return 6;
    SetEvent(e_late);
    return WaitForSingleObject(e_quit, LONG_MS) ? 7 : 0;
}
static void group_pulse(void)
{
    char cmd[MAX_PATH + 16];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    LONG (WINAPI *nt_pulse)(HANDLE, LONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtPulseEvent");
    LONG prev = 9;
    pulse_names();
    snprintf(cmd, sizeof cmd, "\"%s\" pulse-child", _pgmptr);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: CreateProcess: error %lu\n", GetLastError()); exit(1); }
    HANDLE own = start(pulse_waiter, e_manual), w[2] = { e_ready, pi.hProcess };
    CHECK(asleep(own, NULL) && WaitForMultipleObjects(2, w, FALSE, LONG_MS) == 0, "the other process does not wait");
    CHECK(PulseEvent(e_manual), "error %lu", GetLastError());
    w[0] = e_manual_done;
    CHECK(WaitForMultipleObjects(2, w, FALSE, 2000) == 0, "PulseEvent did not release the threads of the other process");
    CHECK(ended_with(own) == 0, "nor the one of this process");
    w[0] = e_auto_one;
    if (!fails) {
        CHECK(PulseEvent(e_auto) && WaitForMultipleObjects(2, w, FALSE, 2000) == 0, "the automatic event");
        CHECK(nt_pulse(e_auto, &prev) == 0 && !prev && WaitForMultipleObjects(2, w, FALSE, 2000) == 0, "NtPulseEvent for the second thread");
        PulseEvent(e_auto); PulseEvent(e_manual);
        w[0] = e_late;
        SetEvent(e_go);
        CHECK(WaitForMultipleObjects(2, w, FALSE, 2000) == 0, "a pulse was there for a thread that came later");
        SetEvent(e_quit);
        DWORD code = 99;
        CHECK(WaitForSingleObject(pi.hProcess, LONG_MS) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && !code, "the other process: %lu", code);
    }
    if (fails) TerminateProcess(pi.hProcess, 1);
}

/* ---------------------------------------------------------------- pulses: q1440.pulse.{named,inherited}.*.3_waiters, x64 = x86 */
static const char *const pulse_way[] = { "PulseEvent", "NtPulseEvent", "PulseEvent twice" };
enum { BOTH = 10 };
static DWORD WINAPI pulsed(void *e) { return WaitForSingleObject((HANDLE)e, INFINITE); }
/* three threads of this process wait, the other one pulses: a manual event releases all, an automatic one a thread for each pulse */
static int pulses_child(HANDLE inh_manual, HANDLE inh_auto)
{
    HANDLE ev[4] = { named("p-manual", TRUE), named("p-auto", FALSE), inh_manual, inh_auto }, ready = named("p-ready", FALSE), done = named("p-done", FALSE);
    for (int c = 0; c < 12; c++) {
        HANDLE t[3], e = ev[c / 3];
        const int want = c / 3 % 2 == 0 ? 3 : c % 3 == 2 ? 2 : 1;
        int back = 0;
        for (int i = 0; i < 3; i++) { t[i] = start(pulsed, e); if (!asleep(t[i], NULL)) { printf("FAIL: a waiter does not sleep\n"); return 1; } }
        SetEvent(ready);
        if (WaitForSingleObject(done, LONG_MS)) { printf("FAIL: no pulse\n"); return 1; }
        for (DWORD t0 = GetTickCount(); back < want && GetTickCount() - t0 < 1000; Sleep(1))
            for (int i = back = 0; i < 3; i++) back += WaitForSingleObject(t[i], 0) == WAIT_OBJECT_0;
        Sleep(30);
        for (int i = back = 0; i < 3; i++) back += WaitForSingleObject(t[i], 0) == WAIT_OBJECT_0;
        CHECK(back == want, "%s %s event, %s: %d of 3 released, Windows %d", c < 6 ? "named" : "inherited", c / 3 % 2 ? "automatic" : "manual", pulse_way[c % 3], back, want);
        CHECK(WaitForSingleObject(e, 0) == WAIT_TIMEOUT, "case %d: the event is signaled afterwards", c);
        for (int i = 0; i < 3; i++) { while (WaitForSingleObject(t[i], 5) == WAIT_TIMEOUT) SetEvent(e); CloseHandle(t[i]); }
        ResetEvent(e);
    }
    /* SDR2-2: this process pulses right after the other one, before it has looked at that pulse: two pulses, two threads */
    volatile LONG *turn = MapViewOfFile(CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "titania-pulses-turn-1440"), FILE_MAP_WRITE, 0, 0, 0);
    for (int n = 1; n <= BOTH; n++) {
        HANDLE t[3];
        int back = 0;
        for (int i = 0; i < 3; i++) { t[i] = start(pulsed, ev[1]); if (!asleep(t[i], NULL)) { printf("FAIL: a waiter does not sleep\n"); return 1; } }
        SetEvent(ready);
        for (DWORD t0 = GetTickCount(); *turn != n; ) { YieldProcessor(); if (GetTickCount() - t0 > LONG_MS) { printf("FAIL: no pulse\n"); return 1; } }
        PulseEvent(ev[1]);
        for (DWORD t0 = GetTickCount(); back < 2 && GetTickCount() - t0 < 300; Sleep(1))
            for (int i = back = 0; i < 3; i++) back += WaitForSingleObject(t[i], 0) == WAIT_OBJECT_0;
        Sleep(10);
        for (int i = back = 0; i < 3; i++) back += WaitForSingleObject(t[i], 0) == WAIT_OBJECT_0;
        CHECK(back == 2, "two processes pulse an automatic event: %d of 3 released", back);
        for (int i = 0; i < 3; i++) { while (WaitForSingleObject(t[i], 5) == WAIT_TIMEOUT) SetEvent(ev[1]); CloseHandle(t[i]); }
        ResetEvent(ev[1]);
    }
    return fails != 0;
}
static void group_pulses(void)
{
    volatile LONG *turn = MapViewOfFile(CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "titania-pulses-turn-1440"), FILE_MAP_WRITE, 0, 0, 0);
    SECURITY_ATTRIBUTES inherit = { sizeof inherit, NULL, TRUE };
    char cmd[MAX_PATH + 64];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    LONG (WINAPI *nt_pulse)(HANDLE, LONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtPulseEvent");
    HANDLE ev[4] = { named("p-manual", TRUE), named("p-auto", FALSE), CreateEventA(&inherit, TRUE, FALSE, NULL), CreateEventA(&inherit, FALSE, FALSE, NULL) };
    HANDLE done = named("p-done", FALSE), w[2] = { named("p-ready", FALSE), NULL };
    DWORD code = 99;
    snprintf(cmd, sizeof cmd, "\"%s\" pulses-child %llu %llu", _pgmptr, (unsigned long long)(ULONG_PTR)ev[2], (unsigned long long)(ULONG_PTR)ev[3]);
    fflush(stdout);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: CreateProcess: error %lu\n", GetLastError()); exit(1); }
    w[1] = pi.hProcess;
    for (int c = 0; c < 12; c++) {
        LONG prev = 9;
        if (WaitForMultipleObjects(2, w, FALSE, LONG_MS)) break;
        if (c % 3 == 1) CHECK(nt_pulse(ev[c / 3], &prev) == 0 && !prev, "NtPulseEvent: previous %ld", prev);
        else for (int i = 0; i <= c % 3 / 2; i++) CHECK(PulseEvent(ev[c / 3]), "PulseEvent: error %lu", GetLastError());
        SetEvent(done);
    }
    for (int n = 1; n <= BOTH && !WaitForMultipleObjects(2, w, FALSE, LONG_MS); n++) { PulseEvent(ev[1]); *turn = n; }
    CHECK(WaitForSingleObject(pi.hProcess, LONG_MS) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && !code, "the other process: %lu", code);
    if (fails) TerminateProcess(pi.hProcess, 1);
}

/* ---------------------------------------------------------------- context */
static DWORD WINAPI answers(void *p) { while (WaitForSingleObject((HANDLE)p, INFINITE) == WAIT_OBJECT_0 && !stop) SetEvent(spare); return 0; }
static ULONG switches(DWORD tid)
{
    static BYTE buf[1 << 20];
    ULONG n = 0;
    if (query_system(5, buf, sizeof buf, &n) < 0) return 0;
    for (BYTE *b = buf;;) {
        SYSTEM_PROCESS_INFORMATION *p = (void *)b;
        /* the header is 0x100 (x86 0xB8) bytes; SYSTEM_THREAD_INFORMATION: ClientId behind four LARGE_INTEGER sized fields and the start address */
        const SIZE_T head = sizeof(void *) == 8 ? 0x100 : 0xB8, one = sizeof(void *) == 8 ? 0x50 : 0x40;
        for (ULONG i = 0; i < p->NumberOfThreads; i++) {
            BYTE *t = b + head + i * one;
            ULONG_PTR id = *(ULONG_PTR *)(t + (sizeof(void *) == 8 ? 0x30 : 0x24));
            if (id == tid) return *(ULONG *)(t + (sizeof(void *) == 8 ? 0x40 : 0x30));
        }
        if (!p->NextEntryOffset) return 0;
        b += p->NextEntryOffset;
    }
}
static void group_context(void)
{
    LONG (WINAPI *get)(HANDLE, CONTEXT *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtGetContextThread");
    static __attribute__((aligned(16))) CONTEXT c;
    c.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
    CHECK(get(GetCurrentThread(), &c) == 0 && c.SegFs == 0x53 && c.SegGs == 0x2b, "NtGetContextThread of the calling thread: FS %lx, GS %lx", (ULONG)c.SegFs, (ULONG)c.SegGs);
    CHECK(c.SegDs == 0x2b && c.SegEs == 0x2b && c.SegSs == 0x2b && c.SegCs == (sizeof(void *) == 8 ? 0x33 : 0x23), "DS %lx, ES %lx, SS %lx, CS %lx", (ULONG)c.SegDs, (ULONG)c.SegEs, (ULONG)c.SegSs, (ULONG)c.SegCs);
    obj = CreateEventA(NULL, FALSE, FALSE, NULL); spare = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE t = start(answers, obj);
    DWORD tid = GetThreadId(t);
    CHECK(asleep(t, NULL), "it waits");
    ULONG a = switches(tid);
    Sleep(50);
    ULONG b = switches(tid);
    for (int i = 0; i < 20; i++) { SetEvent(obj); WaitForSingleObject(spare, LONG_MS); CHECK(asleep(t, NULL), "it waits"); }
    ULONG d = switches(tid);
    CHECK(a >= 1 && b == a, "ContextSwitches %lu, 50 ms later %lu, of a thread that waits", a, b);
    CHECK(d >= b + 20 && d < b + 200, "ContextSwitches %lu, after 20 answers %lu", b, d);
    stop = 1; SetEvent(obj);
    CHECK(ended_with(t) == 0, "it ends");
}

/* ---------------------------------------------------------------- ended */
static BYTE *area;   /* 64 KiB, the last 8 are a stack */
static DWORD fls;
static HANDLE all_told;
static volatile LONG called;
static void WINAPI uses_stack(void *p) { volatile BYTE room[0x5000]; (void)p; for (int i = 0; i < 0x5000; i += 16) room[i] = 1; (void)room[0]; InterlockedIncrement(&called); }
static __attribute__((noreturn)) void ends_here(void) { ExitThread(0x46); }
static __attribute__((noreturn, noinline)) void end_on_small_stack(void)
{
    BYTE *sp = area + 0x10000 - 0x80;
#ifdef __x86_64__
    __asm__ volatile("movq %0, %%rsp\n\tcall *%1" : : "r"(sp), "r"(ends_here) : "memory");
#else
    __asm__ volatile("movl %0, %%esp\n\tcall *%1" : : "r"(sp), "r"(ends_here) : "memory");
#endif
    __builtin_unreachable();
}
static int below(void) { int bad = 0; for (int i = 0; i < 0xE000; i++) bad += area[i] != 0xA5; return bad; }
static void CALLBACK other_fiber(void *p) { (void)p; FlsSetValue(fls, area); end_on_small_stack(); }
static DWORD WINAPI fiber_thread(void *p)
{
    (void)p;
    ConvertThreadToFiber(NULL);
    SwitchToFiber(CreateFiber(0, other_fiber, NULL));
    return 0;
}
static DWORD WINAPI judge(void *p)
{
    HANDLE m = p;
    CHECK(ended_with(m) == 0x46, "the main thread");
    int bad = below();
    CHECK(called == 2 && !bad, "the main thread's end: %ld callbacks, %d bytes below the 8 KiB stack overwritten", called, bad);
    if (!fails) printf("SUSPEND-DEBUG ended OK\n");
    ExitProcess(fails != 0);
}
static void group_ended(void)
{
    HANDLE m;
    area = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(area, 0xA5, 0x10000);
    fls = FlsAlloc(uses_stack);
    CHECK(area && fls != FLS_OUT_OF_INDEXES, "set-up");
    HANDLE f = start(fiber_thread, NULL);
    for (DWORD t0 = GetTickCount(); !called && GetTickCount() - t0 < LONG_MS; ) Sleep(1);
    DWORD code = 0;
    CHECK(WaitForSingleObject(f, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(f, &code) && code == 0x46, "the fiber's thread: %lx", code);
    int bad = below();
    CHECK(called == 1 && !bad, "a thread's end on another fiber: %ld callbacks, %d bytes below the 8 KiB stack overwritten", called, bad);
    memset(area, 0xA5, 0x10000);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &m, 0, FALSE, DUPLICATE_SAME_ACCESS);
    start(judge, m);
    FlsSetValue(fls, area);
    end_on_small_stack();
}

/* ---------------------------------------------------------------- moved */
/* the runtime's mark "this thread waits" (src/util/known_wait.h), in a page of the TEB that the program never sees used */
#define MARK(teb) (*(volatile ULONG *)((BYTE *)(teb) + 0x1FF0))
static volatile LONG mark_then = -1, slow_with, slow_without;
static LONG slowed(void) { LONG n = 0; for (int i = 0; i < 10; i++) { hook(56, 10); n += !hook(58, 1); } return n; }   /* pauses of its own that nobody knows as waits */
static void after_wait(void)
{
    mark_then = MARK(NtCurrentTeb());
    slow_without = slowed();
    MARK(NtCurrentTeb()) = 1;   /* the proof that slowed() sees a mark left behind */
    slow_with = slowed();
    MARK(NtCurrentTeb()) = 0;
    ExitThread(3);
}
static void group_moved(void)
{
    static __attribute__((aligned(16))) char stack[0x8000];
    struct { LONG status; void *teb; ULONG_PTR id[2], mask; LONG prio, base; } bi = { 0 };
    CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
    /* (no frame of the program's: the context is applied where the thread stands, not at the return of its call) */
    HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)hook, (void *)57, 0, NULL);
    CHECK(query_thread(th, 0, &bi, sizeof bi, NULL) == 0 && bi.teb, "its TEB");
    for (DWORD t0 = GetTickCount(); !MARK(bi.teb) && GetTickCount() - t0 < LONG_MS; ) YieldProcessor();
    CHECK(SuspendThread(th) == 0 && GetThreadContext(th, &c) && MARK(bi.teb) == 1, "suspended in a wait, mark %lu", MARK(bi.teb));
    SP(c) = (ULONG_PTR)stack + sizeof stack - 0x100 - sizeof(void *);
    PC(c) = (ULONG_PTR)after_wait;
    CHECK(SetThreadContext(th, &c) && ResumeThread(th) == 1, "SetThreadContext, ResumeThread: %lu", GetLastError());
    CHECK(ended_with(th) == 3, "it ends");
    CHECK(mark_then == 0 && !slow_without, "taken out of a wait it still counts as waiting: mark %ld, the clock slow %ld of 10 times", mark_then, slow_without);
    CHECK(slow_with, "the clock never was slow: nothing was tested");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *g = argc > 1 ? argv[1] : "";
    queued = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued");
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    query_system = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    query_thread = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread");
    never = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!queued || !hook) { printf("FAIL: no test hooks\n"); return 1; }
    if (!strcmp(g, "stopped-child") && argc > 2) return stopped_child(atoi(argv[2]));
    if (!strcmp(g, "pulse-child")) return pulse_child();
    if (!strcmp(g, "pulses-child") && argc > 3) return pulses_child((HANDLE)(ULONG_PTR)strtoull(argv[2], NULL, 10), (HANDLE)(ULONG_PTR)strtoull(argv[3], NULL, 10));
    if (!strcmp(g, "asleep")) group_asleep();
    else if (!strcmp(g, "storm")) group_storm();
    else if (!strcmp(g, "apc")) group_apc();
    else if (!strcmp(g, "ticks")) group_ticks();
    else if (!strcmp(g, "pulse")) group_pulse();
    else if (!strcmp(g, "pulses")) group_pulses();
    else if (!strcmp(g, "context")) group_context();
    else if (!strcmp(g, "ended")) group_ended();
    else if (!strcmp(g, "moved")) group_moved();
    else { printf("unknown group %s\n", g); return 2; }
    if (!fails) printf("SUSPEND-DEBUG %s OK\n", g);
    return fails != 0;
}
