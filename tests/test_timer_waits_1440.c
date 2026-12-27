/*
 * Waits for waitable timers, and what NtQueryTimer, NtSetTimer and NtCancelTimer say about them (src/sync.cpp, src/ntdll_obj.cpp).
 *
 *  - cost (HOT-9): a thread that waits for a timer of its own process is woken once, by itself. Bug: a helper thread was woken when the
 *    timer was set and again when it was due, and then it woke the waiter; a timer that was set and cancelled woke it too.
 *  - orders: what other threads and processes do to a timer meanwhile: set again (sooner, later), cancel, a second waiter, a waiter that is
 *    suspended, busy or ended, a routine, other objects in the same wait, a time limit, a wait completion packet, a child process.
 *  - query (TM-1b, KL-4; q1440.timer.*, sweep189, x64 = x86): the remaining time of a timer that does not run is minus the uptime.
 *    Bug: 0 once it had been set. NtSetTimer and NtCancelTimer refuse a high-resolution timer with C000000D. Bug: C0000024.
 *  - alert (R10): NtAlertThreadByThreadId reaches the thread with that id, however many there are, and never one that has ended.
 *    With "alert N M": N idle threads and M alerts for one of them, for tests/count_instructions.py. Bug: it walked the list of all threads.
 *  - worker (WS-31): a worker that was ended in NtWaitForWorkViaWorkerFactory is not counted as waiting. Bug: for good.
 *  - tls (REP-1): TlsAlloc gives the lowest free index, with holes, up to the last one.
 *    With "refill N": for tests/count_instructions.py. Bug: it asked for every index in use by itself, with a guarded copy each.
 *
 * No check here needs a computer that is not busy: a time is only ever a lower limit, or 10 s for something that takes milliseconds.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
#define NT(ret, name, args) ret (NTAPI *name) args = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), #name)
#define LONG_MS 10000
#define HIGH_RES 2

typedef struct { LARGE_INTEGER left; BOOLEAN on; } timer_info;
static NTSTATUS (NTAPI *NtSetTimer_)(HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
static NTSTATUS (NTAPI *NtCancelTimer_)(HANDLE, BOOLEAN *);
static NTSTATUS (NTAPI *NtQueryTimer_)(HANDLE, int, void *, ULONG, ULONG *);
#ifdef _WIN64
static NTSTATUS (NTAPI *queue_apc)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
#endif
static int (WINAPI *queued)(HANDLE);   /* TITANIA_TEST_HOOKS: wait-list entries of a thread */

static double now_ms(void) { LARGE_INTEGER q, f; QueryPerformanceCounter(&q); QueryPerformanceFrequency(&f); return (double)q.QuadPart * 1000 / (double)f.QuadPart; }
static void set(HANDLE t, double ms, LONG period)
{
    LARGE_INTEGER due = { .QuadPart = -(LONGLONG)(ms * 10000) };
    CHECK(SetWaitableTimer(t, &due, period, NULL, NULL, FALSE), "error %lu", GetLastError());
}
static HANDLE timer(int manual, int high) { HANDLE t = CreateWaitableTimerExW(NULL, NULL, (manual ? 1 : 0) | (high ? HIGH_RES : 0), TIMER_ALL_ACCESS); CHECK(t, "error %lu", GetLastError()); return t; }

/* the times the helper thread went to sleep, from Linux's /proc; 0: there is none */
static long helper_sleeps(void)
{
    WIN32_FIND_DATAA fd; char p[MAX_PATH], line[256]; long n = 0;
    HANDLE f = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    CHECK(f != INVALID_HANDLE_VALUE, "no /proc: error %lu", GetLastError());
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == '.') continue;
        snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%s\\status", fd.cFileName);
        FILE *s = fopen(p, "rb"); int mine = 0;
        while (s && fgets(line, sizeof line, s)) {
            if (!strncmp(line, "Name:", 5)) mine = strstr(line, "tt-timers") != NULL;
            if (mine && !strncmp(line, "voluntary_ctxt_switches:", 24)) n = atol(line + 24);
        }
        if (s) fclose(s);
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    return n;
}
static void test_cost(void)
{
    for (int high = 0; high < 2; high++) for (int c = 0; c < 4; c++) {
        static const char *const name[] = { "set, wait", "periodic, wait", "set, cancel", "set, wait for it or an event" };
        HANDLE h[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), timer(0, high) }, t = h[1];
        long before = helper_sleeps();
        if (c == 1) set(t, 2, 2);
        for (int i = 0; i < 60; i++) {
            if (c != 1) set(t, 2, 0);
            if (c == 2) CHECK(CancelWaitableTimer(t), "cancel");
            else if (c == 3) CHECK(WaitForMultipleObjects(2, h, FALSE, LONG_MS) == 1, "%s", name[c]);
            else CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "%s", name[c]);
        }
        long n = helper_sleeps() - before;
        printf("%s%s: the helper thread woke %ld times in 60 waits\n", name[c], high ? " (high resolution)" : "", n);
        CHECK(n < 10, "%s, high %d: %ld", name[c], high, n);
        CancelWaitableTimer(t);
        CloseHandle(h[0]); CloseHandle(t);
    }
}

typedef struct { HANDLE h[2]; DWORD n, all, limit, got; double at; int msg, alertable; } waiter;
static DWORD WINAPI wait_thread(void *p)
{
    waiter *w = p;
    w->got = w->msg ? MsgWaitForMultipleObjects(w->n, w->h, w->all, w->limit, QS_ALLINPUT) : WaitForMultipleObjectsEx(w->n, w->h, w->all, w->limit, w->alertable);
    w->at = now_ms();
    return 0;
}
static HANDLE start(waiter *w)   /* until it is in its wait, or already out of it */
{
    HANDLE t = CreateThread(NULL, 0, wait_thread, w, 0, NULL);
    CHECK(t, "thread");
    while (queued(t) != (int)w->n && WaitForSingleObject(t, 0)) SwitchToThread();
    return t;
}
static void ended(HANDLE t, const waiter *w, DWORD want, const char *what)
{
    CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "%s: still waiting", what);
    CHECK(w->got == want, "%s: %#lx", what, w->got);
    CloseHandle(t);
}
/* t stands still from now on; the time when it did */
static double stand_still(HANDLE t) { CONTEXT c = { .ContextFlags = CONTEXT_CONTROL }; SuspendThread(t); GetThreadContext(t, &c); return now_ms(); }
static BOOL (WINAPI *hold_object)(HANDLE, volatile LONG *, volatile LONG *);   /* TITANIA_TEST_HOOKS */
static volatile LONG held, let_go;
static DWORD WINAPI holder(void *h) { if (!hold_object(h, &held, &let_go)) { CHECK(0, "TitaniaTestHoldObject"); held = 1; } return 0; }
#ifdef _WIN64
static void NTAPI busy(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { (void)a; (void)b; (void)c; Sleep(60); }
#endif
static volatile LONG routines;
static void CALLBACK routine(void *arg, DWORD lo, DWORD hi) { (void)arg; (void)lo; (void)hi; routines++; }
static void test_orders(void)
{
    for (int high = 0; high < 2; high++) for (int manual = 0; manual < 2; manual++) {
        char what[64]; snprintf(what, sizeof what, "%s%s", manual ? "manual" : "auto", high ? ", high resolution" : "");
        HANDLE t = timer(manual, high), ev = CreateEventW(NULL, TRUE, FALSE, NULL), th, th2;
        double at;
#define W(...) (waiter){ .h = { t }, .n = 1, .limit = 3 * LONG_MS, ##__VA_ARGS__ }

        /* set again by another thread during the wait: sooner, later */
        waiter a = W(), b = W();
        set(t, 3600000, 0); th = start(&a); set(t, 3, 0); ended(th, &a, 0, what);
        /* (on a busy computer the first time can be over before the second one is set: then with more time) */
        for (double ms = 20, first;; ms *= 2) {
            first = now_ms(); set(t, ms, 0); a = W(); th = start(&a); at = now_ms(); set(t, 3 * ms, 0);
            if (now_ms() - first >= ms) { ended(th, &a, 0, what); WaitForSingleObject(t, (DWORD)(4 * ms)); continue; }
            ended(th, &a, 0, what);
            CHECK(a.at - at > 3 * ms - 0.1, "%s: after %.1f ms, set to %.0f", what, a.at - at, 3 * ms);
            break;
        }
        /* cancelled during the wait: its old time ends nothing, a new one does */
        for (double ms = 20, first;; ms *= 2) {
            first = now_ms(); set(t, ms, 0); a = W(); th = start(&a); CancelWaitableTimer(t);
            bool in_time = now_ms() - first < ms;
            if (in_time) CHECK(WaitForSingleObject(th, (DWORD)(2 * ms)) == WAIT_TIMEOUT, "%s: ended by a cancelled timer", what);
            set(t, 1, 0); ended(th, &a, 0, what);
            if (in_time) break;
        }

        /* two threads: one expiry is for one of them, or for both */
        set(t, 20, 0); a = W(); b = W(); th = start(&a); th2 = start(&b);
        CHECK(WaitForSingleObject(th, LONG_MS) == WAIT_OBJECT_0, "%s: the first waiter comes first", what);
        if (!manual) { CHECK(WaitForSingleObject(th2, 40) == WAIT_TIMEOUT, "%s: one expiry ended two waits", what); set(t, 1, 0); }
        ended(th, &a, 0, what); ended(th2, &b, 0, what);
        /* the first one gives up: the other one stays */
        set(t, 3600000, 0); a = W(.limit = 10); b = W(); th = start(&a); th2 = start(&b);
        ended(th, &a, WAIT_TIMEOUT, what); set(t, 1, 0); ended(th2, &b, 0, what);
        set(t, 30, 0); a = W(.limit = 1); b = W(); th = start(&a); th2 = start(&b);
        CHECK(WaitForSingleObject(th, LONG_MS) == 0 && WaitForSingleObject(th2, a.got || manual ? LONG_MS : 0) == (a.got || manual ? 0 : WAIT_TIMEOUT), "%s: the other one", what);
        if (!a.got && !manual) set(t, 1, 0);
        ended(th, &a, a.got, what); ended(th2, &b, 0, what);

        /* a time limit before the due time, then the rest of it; an event before it */
        at = now_ms(); set(t, 40, 0);
        DWORD early = WaitForSingleObject(t, 5);
        CHECK(early == WAIT_TIMEOUT || (early == WAIT_OBJECT_0 && now_ms() - at > 39), "%s: before it was due", what);
        if (early != WAIT_TIMEOUT) { at = now_ms(); set(t, 40, 0); }   /* (a busy computer: that wait has taken it) */
        CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0 && now_ms() - at > 39, "%s: %.1f ms", what, now_ms() - at);
        set(t, 3600000, 0); a = (waiter){ .h = { t, ev }, .n = 2, .limit = 3 * LONG_MS }; th = start(&a); SetEvent(ev); ended(th, &a, 1, what);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "%s: set again and not due", what);
        /* for all: the event is set, the timer comes; the timer has come, the event is set later */
        set(t, 5, 0); CHECK(WaitForMultipleObjects(2, (HANDLE[]){ ev, t }, TRUE, LONG_MS) == 0, "%s: all", what);
        ResetEvent(ev); set(t, 5, 0); a = (waiter){ .h = { t, ev }, .n = 2, .all = 1, .limit = 3 * LONG_MS }; th = start(&a);
        CHECK(WaitForSingleObject(th, 30) == WAIT_TIMEOUT, "%s: all, without the event", what); SetEvent(ev); ended(th, &a, 0, what);
        ResetEvent(ev);
        /* a message wait, SignalObjectAndWait */
        set(t, 5, 0); a = W(.msg = 1); th = start(&a); ended(th, &a, 0, what);
        set(t, 5, 0); CHECK(SignalObjectAndWait(ev, t, LONG_MS, FALSE) == WAIT_OBJECT_0 && WaitForSingleObject(ev, 0) == 0, "%s: SignalObjectAndWait", what);
        ResetEvent(ev);

        /* nobody waits: it has expired when somebody asks */
        set(t, 1, 0); Sleep(5); CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "%s: asked after it was due", what);
        CHECK(WaitForSingleObject(t, 0) == (manual ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s: asked twice", what);
        /* due and nobody saw it: a cancel leaves it signaled, a new time does not */
        set(t, 1, 0); Sleep(5); CancelWaitableTimer(t); CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "%s: cancelled after it was due", what);
        set(t, 1, 0); Sleep(5); set(t, 3600000, 0); CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "%s: set again after it was due", what);

        /* periodic: every tick, on the beat of the first one, also after a pause */
        at = now_ms(); set(t, 5, 5);
        if (!manual) for (int i = 1; i <= 8; i++) {
            CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "%s: tick %d", what, i);
            CHECK(now_ms() - at > 5 * i - 0.1, "%s: tick %d after %.2f ms", what, i, now_ms() - at);
        } else { CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "%s", what); Sleep(12); CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "%s: stays", what); }
        CancelWaitableTimer(t); WaitForSingleObject(t, 0);

        /* the waiter is suspended while the timer comes, which is then set again: a suspended thread does not take a synchronization timer
         * (q1440.susp.synchronization_timer.alone.the_main_thread_polls: suspended=waits, resumed=waits, signal again: resumed=0) and waits for
         * the new time. (Bug: its wait had ended.) A manual-reset one ended its wait at that time (not recorded).
         * Suspended only after the timer had come (a busy computer), a case says nothing: then it is set up again with more time. */
        for (double ms = 30, first;; ms *= 2) {
            first = now_ms(); set(t, ms, 0); a = W(); th = start(&a);
            bool in_time = stand_still(th) < first + ms;
            Sleep((DWORD)ms + 10); set(t, 3600000, 0); ResumeThread(th);
            if (!manual && in_time) CHECK(WaitForSingleObject(th, 20) == WAIT_TIMEOUT, "%s: suspended, it took the timer", what);
            if (!manual) set(t, 1, 0);
            ended(th, &a, 0, what);
            if (in_time) break;
        }
        /* suspended for several ticks: they are one signal, for whoever asks first (the same row: poll=0, resumed=waits) */
        for (double ms = 20, first;; ms *= 2) {
            first = now_ms(); set(t, ms, (LONG)ms); a = W(); th = start(&a);
            bool in_time = stand_still(th) < first + ms;
            Sleep((DWORD)(3.5 * ms)); CHECK(WaitForSingleObject(t, 0) == WAIT_OBJECT_0, "%s: a second tick", what);
            CancelWaitableTimer(t); if (!manual) WaitForSingleObject(t, 0);   /* (a tick after the poll) */
            ResumeThread(th);
            if (!manual && in_time) CHECK(WaitForSingleObject(th, 20) == WAIT_TIMEOUT, "%s: suspended, it took a tick", what);
            if (!manual) set(t, 1, 0);
            ended(th, &a, 0, what); CancelWaitableTimer(t); WaitForSingleObject(t, 0);
            if (in_time) break;
        }
        /* nobody else asks: the one signal is for the resumed thread, the next one comes at the next tick. Suspended at once, asleep, and
         * when its wait is in the timer's list and has not looked at the timer yet; for one object, for one of two, for both (SWR-9; a wait for both locks
         * both before it is in a list, the hook cannot stop it behind that) */
        if (!manual) for (int way = 0; way < 5; way++) for (double ms = 30, first;; ms *= 2) {
            static const char *const way_name[] = { "at once", "asleep", "on the way into the wait", "for all, at once", "for all, asleep" };
            HANDLE h = NULL;
            if (way >= 3) SetEvent(ev); else ResetEvent(ev);
            if (way % 3 == 2) { held = let_go = 0; h = CreateThread(NULL, 0, holder, ev, 0, NULL); while (!held) SwitchToThread(); }
            first = now_ms(); set(t, ms, (LONG)ms); a = way ? (waiter){ .h = { t, ev }, .n = 2, .all = way >= 3, .limit = 3 * LONG_MS } : W();
            if (h) { th = CreateThread(NULL, 0, wait_thread, &a, 0, NULL); while (queued(th) < 1) SwitchToThread(); } else th = start(&a);
            if (way % 3 == 1) Sleep((DWORD)(ms / 2));
            bool in_time = stand_still(th) < first + ms;
            InterlockedExchange(&let_go, 1);
            while (now_ms() < first + 2 * ms + 2) Sleep(1);
            ResumeThread(th); ended(th, &a, 0, what);
            DWORD twice = WaitForSingleObject(t, 0);
            in_time &= now_ms() < first + 3 * ms;   /* (else the third tick was there) */
            if (in_time) CHECK(twice == WAIT_TIMEOUT, "%s, %s: ticks of a suspended wait were two signals", what, way_name[way]);
            CancelWaitableTimer(t); WaitForSingleObject(t, 0);
            if (h) { WaitForSingleObject(h, LONG_MS); CloseHandle(h); }
            if (in_time) break;
        }
        ResetEvent(ev);
        /* suspended: others go on */
        set(t, 30, 0); a = W(); th = start(&a); SuspendThread(th); { CONTEXT c = { .ContextFlags = CONTEXT_CONTROL }; GetThreadContext(th, &c); }
        b = W(); th2 = start(&b); if (!manual) { Sleep(35); set(t, 1, 0); } ended(th2, &b, 0, what); ResumeThread(th); ended(th, &a, 0, what);
        /* ended: the timer is still there for the next one */
        for (double ms = 30, first;; ms *= 2) {
            first = now_ms(); set(t, ms, 0); a = W(); th = start(&a); TerminateThread(th, 7); WaitForSingleObject(th, LONG_MS); CloseHandle(th);
            if (now_ms() - first >= ms) continue;   /* (a busy computer: the waiter may have taken it) */
            CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0, "%s: after the end of the waiter", what);
            break;
        }
#ifdef _WIN64
        /* busy with a special APC (i386 refuses them) from before the due time until after the limit: the timer came first
         * (TIM2-5; bug: WAIT_TIMEOUT, and the timer was still signaled) */
        set(t, 20, 0); a = W(.limit = 50); th = start(&a); Sleep(5);   /* (so that it sleeps) */
        CHECK(!queue_apc(th, (HANDLE)1, busy, 0, 0, 0), "%s: a special APC", what);
        ended(th, &a, 0, what);
        CHECK(WaitForSingleObject(t, 0) == (manual ? WAIT_OBJECT_0 : WAIT_TIMEOUT), "%s: due while its waiter was busy", what);
#endif
        /* its last handle is closed during the wait */
        HANDLE t2 = timer(manual, high); set(t2, 20, 0); a = W(.h = { t2 }); th = start(&a); CloseHandle(t2); ended(th, &a, 0, what);

        /* with a routine: regular timers run it on this thread; high-res IRTimer rejects APC routines
         * (Win11 26100 sweep121_win26100_{x64,x86}.tsv S121-OSS-16: apc=0/87). */
        LARGE_INTEGER due = { .QuadPart = -50000 }; routines = 0;
        if (high) {
            SetLastError(0);
            CHECK(!SetWaitableTimer(t, &due, 0, routine, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "%s: routine rejected", what);
        } else {
            CHECK(SetWaitableTimer(t, &due, 0, routine, NULL, FALSE), "routine");
            CHECK(WaitForSingleObject(t, LONG_MS) == WAIT_OBJECT_0 && routines == 0 && SleepEx(0, TRUE) == WAIT_IO_COMPLETION && routines == 1, "%s: %ld routines", what, routines);
        }
        CloseHandle(t); CloseHandle(ev);
    }
}
static void CALLBACK pool_wait(void *ev, BOOLEAN timeout) { if (!timeout) SetEvent(ev); }
static void test_others(const char *exe)   /* those that wait for a timer without a thread of the program: pool, packet, child */
{
    HANDLE t = timer(0, 1), ev = CreateEventW(NULL, FALSE, FALSE, NULL), reg = NULL;
    set(t, 20, 0);
    CHECK(RegisterWaitForSingleObject(&reg, t, pool_wait, ev, INFINITE, WT_EXECUTEONLYONCE), "register");
    CHECK(WaitForSingleObject(ev, LONG_MS) == 0, "a registered wait");
    if (reg) UnregisterWaitEx(reg, INVALID_HANDLE_VALUE);

    NT(NTSTATUS, NtCreateWaitCompletionPacket, (HANDLE *, ACCESS_MASK, void *));
    NT(NTSTATUS, NtAssociateWaitCompletionPacket, (HANDLE, HANDLE, HANDLE, void *, void *, NTSTATUS, ULONG_PTR, BOOLEAN *));
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0), pkt = NULL;
    CHECK(!NtCreateWaitCompletionPacket(&pkt, MAXIMUM_ALLOWED, NULL), "packet");
    for (int late = 0; late < 2; late++) {
        BOOLEAN already = 9; DWORD n; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        set(t, late ? 1 : 20, 0); if (late) Sleep(5);
        CHECK(!NtAssociateWaitCompletionPacket(pkt, port, t, (void *)5, (void *)6, 0, 0, &already) && already == late, "late %d: already %d", late, already);
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, LONG_MS) && key == 5 && ov == (void *)6, "late %d: a packet for a timer", late);
    }
    CloseHandle(pkt); CloseHandle(port);

    for (int c = 0; c < 3; c++) {   /* set before a child gets it, then not due yet, due already, not due yet and only the child waits */
        HANDLE m; char cmd[MAX_PATH + 64]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
        DuplicateHandle(GetCurrentProcess(), timer(1, c == 1), GetCurrentProcess(), &m, 0, TRUE, DUPLICATE_SAME_ACCESS);
        set(m, c == 1 ? 1 : 300, 0); if (c == 1) Sleep(5);
        waiter a = { .h = { m }, .n = 1, .limit = 3 * LONG_MS };
        HANDLE th = c ? NULL : start(&a);
        snprintf(cmd, sizeof cmd, "\"%s\" child %Iu", exe, (size_t)m);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "child: error %lu", GetLastError());
        if (c == 1) CHECK(WaitForSingleObject(m, LONG_MS) == 0, "due before the child got it");
        else if (!c) ended(th, &a, 0, "a waiter here, the timer is a child's too");
        CHECK(WaitForSingleObject(pi.hProcess, 3 * LONG_MS) == 0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "child %d: %lu", c, code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(m);
    }
    CloseHandle(t); CloseHandle(ev);
}

static LONGLONG uptime(void) { ULONGLONG t; QueryUnbiasedInterruptTime(&t); return (LONGLONG)t; }
#define MINUS_UPTIME(i) ((i).left.QuadPart < 0 && (i).left.QuadPart + uptime() > -10000000 && (i).left.QuadPart + uptime() < LONG_MS * 10000ll)
static timer_info query(HANDLE t) { timer_info i; ULONG n = 0; memset(&i, 0xCC, sizeof i); NTSTATUS s = NtQueryTimer_(t, 0, &i, sizeof i, &n); CHECK(!s && n == 16, "NtQueryTimer: %#lx", s); return i; }
static void test_query(void)
{
    NT(NTSTATUS, NtCreateTimer, (HANDLE *, ACCESS_MASK, void *, int));
    for (int kind = 0; kind < 3; kind++) {   /* q1440.timer.NtCreateTimer_0, NtCreateTimer_1, CreateWaitableTimerExW_manual */
        HANDLE t = NULL; BOOLEAN st = 0xCC; timer_info i;
        LARGE_INTEGER soon = { .QuadPart = -50000 }, later = { .QuadPart = -100000000 };
        if (kind == 2) t = timer(1, 0); else CHECK(!NtCreateTimer(&t, TIMER_ALL_ACCESS, NULL, kind), "create");
#define STOPPED(what, sig) do { i = query(t); CHECK(MINUS_UPTIME(i) && i.on == (sig), "kind %d, %s: %lld, state %d", kind, what, i.left.QuadPart, i.on); } while (0)
#define RUNS(what) do { i = query(t); CHECK(i.left.QuadPart > 0 && i.left.QuadPart <= 100000000 && !i.on, "kind %d, %s: %lld, state %d", kind, what, i.left.QuadPart, i.on); } while (0)
        STOPPED("never set", 0);
        CHECK(!NtCancelTimer_(t, &st) && st == 0, "kind %d", kind); STOPPED("never set, cancelled", 0);
        for (int waits = 0; waits < 2; waits++) {
            int left = !waits || kind != 1;   /* .fires: a wait takes the state of a synchronization timer */
            CHECK(!NtSetTimer_(t, &soon, NULL, NULL, FALSE, 0, &st) && st == 0, "kind %d: before %d", kind, st);
            if (waits) CHECK(WaitForSingleObject(t, LONG_MS) == 0, "kind %d", kind); else Sleep(15);
            STOPPED(waits ? "after the wait" : "nobody waits", left);
            CHECK(!NtSetTimer_(t, &later, NULL, NULL, FALSE, 0, &st) && st == left, "kind %d: before %d", kind, st);
            RUNS("set again");
            CHECK(!NtCancelTimer_(t, &st) && st == 0, "kind %d", kind); STOPPED("cancelled", 0);
            CHECK(!NtCancelTimer_(t, &st) && st == 0, "kind %d", kind); STOPPED("cancelled twice", 0);
        }
        CHECK(!NtSetTimer_(t, &soon, NULL, NULL, FALSE, 0, NULL), "set"); Sleep(15);   /* sweep157 timer.NtCancelTimer.*.once.fired */
        CHECK(!NtCancelTimer_(t, &st) && st == 1, "kind %d: cancelled after it was due, state %d", kind, st);
        STOPPED("cancelled after it was due", 1); CHECK(WaitForSingleObject(t, 0) == 0, "kind %d", kind);
        CHECK(!NtSetTimer_(t, &soon, NULL, NULL, FALSE, 500, NULL), "set"); Sleep(15);   /* .fires.nobody_waits.period_100: the time to the next tick */
        i = query(t); CHECK(i.left.QuadPart > 0 && i.left.QuadPart <= 5000000 && i.on == 1, "kind %d, periodic: %lld, state %d", kind, i.left.QuadPart, i.on);
        CloseHandle(t);
    }
    for (int manual = 0; manual < 2; manual++) {   /* q1440.timer.CreateWaitableTimerExW_high_resolution.* */
        HANDLE t = timer(manual, 1); LARGE_INTEGER due = { .QuadPart = -10000 }; BOOLEAN st = 0xCC; BYTE q[16]; ULONG n = 77;
        memset(q, 0xCC, sizeof q);
        CHECK(NtSetTimer_(t, &due, NULL, NULL, FALSE, 0, &st) == (NTSTATUS)0xC000000D && st == 0xCC, "NtSetTimer, state %#x", st);
        CHECK(WaitForSingleObject(t, 10) == WAIT_TIMEOUT, "it does not run");
        CHECK(NtCancelTimer_(t, &st) == (NTSTATUS)0xC000000D && st == 0xCC, "NtCancelTimer, state %#x", st);
        CHECK(NtQueryTimer_(t, 0, q, 16, &n) == (NTSTATUS)0xC0000024 && q[0] == 0xCC && q[8] == 0xCC, "NtQueryTimer");
        CloseHandle(t);
    }
}

static NTSTATUS (NTAPI *alert)(HANDLE), (NTAPI *wait_alert)(const void *, const LARGE_INTEGER *);
static volatile LONG alerted, stop;
static DWORD WINAPI alert_thread(void *p)
{
    (void)p;
    LARGE_INTEGER limit = { .QuadPart = -30ll * LONG_MS * 10000 / 10 };
    while (!stop) { NTSTATUS s = wait_alert(NULL, &limit); if (s != 0x101) { CHECK(0, "%#lx", s); break; } InterlockedIncrement(&alerted); }
    return 0;
}
static DWORD WINAPI alert_once(void *p) { (void)p; LARGE_INTEGER limit = { .QuadPart = -30ll * LONG_MS * 10000 / 10 }; if (wait_alert(NULL, &limit) == 0x101) InterlockedIncrement(&alerted); return 0; }
static DWORD WINAPI idle(void *ev) { WaitForSingleObject(ev, INFINITE); return 0; }
static void test_alert(int others, int alerts)
{
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL), *h = calloc((size_t)others + 1, sizeof *h); DWORD tid;
    alerted = stop = 0;
    HANDLE t = CreateThread(NULL, 0, alert_thread, NULL, 0, &tid);
    for (int i = 0; i < others; i++) CHECK(h[i] = CreateThread(NULL, 128 << 10, idle, go, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL), "thread %d", i);
    for (int i = 0; i < alerts; i++) if (alert((HANDLE)(ULONG_PTR)tid)) { CHECK(0, "alert %d", i); break; }
    while (alerts && !alerted) SwitchToThread();
    /* the same id again and again: an ended thread with a handle takes it, without one the id means nothing */
    stop = 1; CHECK(!alert((HANDLE)(ULONG_PTR)tid), "the last one");
    CHECK(WaitForSingleObject(t, 3 * LONG_MS) == 0, "it did not end");
    CHECK(alert((HANDLE)(ULONG_PTR)tid) == 0, "an ended thread with a handle");
    CloseHandle(t);
    NTSTATUS s = 0;
    for (double end = now_ms() + LONG_MS; !(s = alert((HANDLE)(ULONG_PTR)tid)) && now_ms() < end;) SwitchToThread();   /* (its Linux thread still ends) */
    CHECK(s == (NTSTATUS)0xC000000B, "an ended thread without a handle: %#lx", s);
    SetEvent(go);
    for (int i = 0; i < others; i++) { WaitForSingleObject(h[i], INFINITE); CloseHandle(h[i]); }
    free(h); CloseHandle(go);

    /* a thread that has not run yet keeps the alert for its first wait */
    LONG was = alerted; stop = 1;
    t = CreateThread(NULL, 0, alert_once, NULL, CREATE_SUSPENDED, &tid);
    CHECK(!alert((HANDLE)(ULONG_PTR)tid), "a thread that has not run yet");
    ResumeThread(t);
    CHECK(WaitForSingleObject(t, LONG_MS) == 0 && alerted == was + 1, "its first wait");
    CloseHandle(t);
}
/* n alerts for a thread that sleeps in another wait (so it does nothing), the oldest one of `threads` */
static void alert_steps(int threads, int n)
{
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL); DWORD first = 0, tid;
    for (int i = 0; i < threads; i++) { CHECK(CreateThread(NULL, 128 << 10, idle, go, STACK_SIZE_PARAM_IS_A_RESERVATION, &tid), "thread %d", i); if (!i) first = tid; }
    while (n--) if (alert((HANDLE)(ULONG_PTR)first)) { CHECK(0, "alert"); return; }
}

static HANDLE factory;
static LONG (NTAPI *wait_work)(HANDLE, void *, ULONG, ULONG *, void *);
static DWORD WINAPI worker(void *p) { static BYTE pkt[2][64]; ULONG n; (void)p; wait_work(factory, pkt, 1, &n, NULL); return 0; }
static ULONG waiting(void)
{
    NT(NTSTATUS, NtQueryInformationWorkerFactory, (HANDLE, int, void *, ULONG, ULONG *));
    struct { LONGLONG t[3]; BOOLEAN flags[8]; ULONG binding, min, max, pending, waiting, total, release; LONGLONG goal; BYTE rest[128]; } b;
    ULONG n = 0; NTSTATUS s = -1;
    for (ULONG len = 88; len <= 160 && s; len += 4) s = NtQueryInformationWorkerFactory(factory, 7, &b, len, &n);
    CHECK(!s, "query: %#lx", s);
    return b.waiting;
}
static void test_worker(void)
{
    NT(NTSTATUS, NtCreateWorkerFactory, (HANDLE *, ACCESS_MASK, void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T));
    wait_work = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForWorkViaWorkerFactory");
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(!NtCreateWorkerFactory(&factory, 0xF00FF, NULL, port, GetCurrentProcess(), worker, NULL, 4, 0, 0), "factory");
    HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    while (waiting() != 1) SwitchToThread();
    TerminateThread(t, 1); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(waiting() == 0, "%lu wait after the only one has ended", waiting());
    CloseHandle(factory); CloseHandle(port);
}
static void test_tls(void)
{
    static DWORD got[1200]; int n = 0;
    while (n < 1200 && (got[n] = TlsAlloc()) != TLS_OUT_OF_INDEXES) { CHECK(!n || got[n] > got[n - 1], "%lu after %lu", got[n], n ? got[n - 1] : 0); n++; }
    CHECK(got[n] == TLS_OUT_OF_INDEXES && GetLastError() == ERROR_NO_MORE_ITEMS && n > 1000 && got[n - 1] == 1087, "%d indexes, error %lu", n, GetLastError());
    static const int hole[] = { 3, 40, 70, 500, 900 };
    for (int i = 4; i >= 0; i--) { CHECK(TlsSetValue(got[hole[i]], (void *)7), "set"); CHECK(TlsFree(got[hole[i]]), "free"); }
    for (int i = 0; i < 5; i++) { DWORD x = TlsAlloc(); CHECK(x == got[hole[i]] && TlsGetValue(x) == NULL, "hole %d: %lu", hole[i], x); }
    CHECK(TlsAlloc() == TLS_OUT_OF_INDEXES, "none left");
    while (n) TlsFree(got[--n]);
}

/* "refill N": the last of 1000 indexes freed and allocated N times, for tests/count_instructions.py */
static void test_refill(int n)
{
    DWORD last = 0;
    for (int i = 0; i < 1000; i++) last = TlsAlloc();
    while (n--) { TlsFree(last); if (TlsAlloc() != last) { CHECK(0, "another index"); return; } }
}

/* "measure": how late a wait of 5 ms ends, and the instructions of the paths that must not change ("event", "address", "srw") */
static HANDLE ping, pong;
static DWORD WINAPI ponger(void *p) { for (int n = (int)(INT_PTR)p; n--;) { WaitForSingleObject(ping, INFINITE); SetEvent(pong); } return 0; }
static int by_value(const void *a, const void *b) { double d = *(const double *)a - *(const double *)b; return d < 0 ? -1 : d > 0; }
static int measure(const char *what, int n)
{
    if (!strcmp(what, "late")) {
        static double late[200]; HANDLE t = timer(0, 1);
        for (int i = 0; i < 200; i++) { double at = now_ms(); set(t, 5, 0); WaitForSingleObject(t, INFINITE); late[i] = (now_ms() - at - 5) * 1000; }
        qsort(late, 200, sizeof *late, by_value);
        printf("late: median %.1f us, 95 %% %.1f us, worst %.1f us\n", late[100], late[190], late[199]);
    } else if (!strcmp(what, "timer")) {
        HANDLE t = timer(0, 1);
        while (n--) { set(t, 0.1, 0); WaitForSingleObject(t, INFINITE); }
    } else if (!strcmp(what, "event")) {   /* SetEvent and a wait that does not sleep, then n / 100 that do */
        ping = CreateEventW(NULL, FALSE, FALSE, NULL); pong = CreateEventW(NULL, FALSE, FALSE, NULL);
        for (int i = 0; i < n; i++) { SetEvent(ping); WaitForSingleObject(ping, INFINITE); }
    } else if (!strcmp(what, "sleep")) {   /* waits that run into their limit: the whole of wait_core */
        ping = CreateEventW(NULL, FALSE, FALSE, NULL);
        while (n--) WaitForSingleObject(ping, 1);
    } else if (!strcmp(what, "address")) {
        static LONG v = 1; LONG other = 0;
        while (n--) { WaitOnAddress(&v, &other, 4, INFINITE); WakeByAddressSingle(&v); }
    } else if (!strcmp(what, "srw")) {
        SRWLOCK l = SRWLOCK_INIT;
        while (n--) { AcquireSRWLockExclusive(&l); ReleaseSRWLockExclusive(&l); }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    alert = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAlertThreadByThreadId");
    wait_alert = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForAlertByThreadId");
    NtSetTimer_ = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetTimer");
    NtCancelTimer_ = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCancelTimer");
    NtQueryTimer_ = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryTimer");
#ifdef _WIN64
    queue_apc = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueueApcThreadEx");
#endif
    if (!strcmp(part, "child")) return argc < 3 || WaitForSingleObject((HANDLE)(size_t)strtoull(argv[2], NULL, 10), LONG_MS) != 0;
    if (!strcmp(part, "measure")) return measure(argc > 2 ? argv[2] : "", argc > 3 ? atoi(argv[3]) : 0);
    if (!strcmp(part, "alert") && argc == 4) { alert_steps(atoi(argv[2]), atoi(argv[3])); return fails != 0; }
    if (!strcmp(part, "refill") && argc == 3) { test_refill(atoi(argv[2])); return fails != 0; }
    queued = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestWaitQueued");
    hold_object = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestHoldObject");
    if (!queued) { printf("FAIL: TitaniaTestWaitQueued is missing\n"); return 1; }
#define PART(n, call) do { if (!*part || !strcmp(part, n)) call; } while (0)
    PART("cost", test_cost());
    PART("orders", test_orders());
    PART("others", test_others(argv[0]));
    PART("query", test_query());
    PART("alert", test_alert(20, 2000));
    PART("worker", test_worker());
    PART("tls", test_tls());
    if (!fails) printf("TEST_TIMER_WAITS_1440 OK\n");
    return fails != 0;
}
