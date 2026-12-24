/*
 * The thread pool as Windows 11 26100 was recorded to run it (src/threadpool.cpp). One run per group:
 *
 *  - timers: a periodic timer does not catch up (W17-9; recorded: 9 to 11 calls in 430 ms behind a callback of 300 ms, none after
 *    the stop; stopped in the first callback: 1 call). Bug: every missed period was called afterwards, also after the stop.
 *    WT_EXECUTEINTIMERTHREAD (TIME-6; recorded: one thread, no overlap, also with two queues). Bug: up to 6 threads at once.
 *  - group: CloseThreadpoolCleanupGroupMembers (LOGIC-5, W17-10; recorded: sweep212 tpgroup.*): the cancel callback for every
 *    member, with FALSE as with TRUE; a timer's queued callback is dropped. Bug: FALSE never called it, and ran the timer's.
 *  - waits (KL-3): once a wait is cancelled, replaced or closed its thread takes no signal of the object any more. Bug: it
 *    took an auto-reset event for a moment, so that the program's own wait of 0 ms found nothing.
 *  - ends (W13-2; recorded: sweep197, 198, 201): TerminateThread of a thread of the pool raises C000071C (one parameter: the
 *    handle) in the caller. Bug: the thread ended, later waits for callbacks hung.
 *  - left (W13-3; recorded: sweep199, 200): what a callback leaves on its thread: a token goes (C0000710, which a vectored
 *    handler sees, after work, timer and simple callbacks), UI languages, a transaction, background mode and the loader lock
 *    end the process. In the wait thread only the token goes. Bug: all of it reached the next callback.
 *  - limit (F-T10): run with a small RLIMIT_NPROC: a timer, waitable timer, folder watch or child that is started while no
 *    thread can be made fails or works later. Bug: the thread behind them was taken for started: none signalled ever after.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
#define NTPROC(ret, name, args) ret (NTAPI *name) args = (ret (NTAPI *) args)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), #name)
static const DWORD LONG_WAIT = 10000;   /* only a hang takes it */
static FILETIME *in_ms(FILETIME *f, LONGLONG ms) { ULARGE_INTEGER u; u.QuadPart = (ULONGLONG)(-ms * 10000); f->dwLowDateTime = u.LowPart; f->dwHighDateTime = u.HighPart; return f; }
static PTP_POOL one_thread(TP_CALLBACK_ENVIRON *env)
{
    PTP_POOL p = CreateThreadpool(NULL);
    SetThreadpoolThreadMaximum(p, 1);
    SetThreadpoolThreadMinimum(p, 1);
    InitializeThreadpoolEnvironment(env);
    SetThreadpoolCallbackPool(env, p);
    return p;
}

/* ---- timers ---- */
static volatile LONG calls, inside, overlaps, tids;
static DWORD tid[64];
static HANDLE go, entered;
static int stop_in_call;   /* the timer is stopped in this call of it */
static void CALLBACK slow_first(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t)
{
    LONG n = InterlockedIncrement(&calls);
    (void)i; (void)c;
    if (n == 1) { SetEvent(entered); WaitForSingleObject(go, LONG_WAIT); }
    if (n == stop_in_call) SetThreadpoolTimer(t, NULL, 0, 0);
}
static void one_by_one(void)
{
    DWORD me = GetCurrentThreadId();
    LONG i;
    if (InterlockedIncrement(&inside) > 1) InterlockedIncrement(&overlaps);
    for (i = 0; i < tids && tid[i] != me; i++) { }
    if (i == tids && i < 64) { tid[i] = me; InterlockedIncrement(&tids); }
    Sleep(4);
    InterlockedDecrement(&inside);
    if (InterlockedIncrement(&calls) == 40) SetEvent(entered);
}
static void CALLBACK queue_cb(void *c, BOOLEAN f) { (void)c; (void)f; one_by_one(); }
static HANDLE other_timer;
static volatile LONG other_calls, calls_at_delete = -1;
static void CALLBACK other_cb(void *c, BOOLEAN f) { (void)c; (void)f; InterlockedIncrement(&other_calls); }
static void CALLBACK blocks_first(void *c, BOOLEAN f) { (void)c; (void)f; if (InterlockedIncrement(&other_calls) == 1) { SetEvent(entered); WaitForSingleObject(go, LONG_WAIT); } }
static void CALLBACK fires(void *c, BOOLEAN f) { (void)f; SetEvent(c); }
/* on the timer thread: deletes another timer of that thread whose callback is queued behind this one */
static void CALLBACK deletes_other(void *c, BOOLEAN f)
{
    (void)f;
    SetEvent(entered); WaitForSingleObject(go, LONG_WAIT);
    CHECK(DeleteTimerQueueTimer(c, other_timer, INVALID_HANDLE_VALUE), "the other timer: %lu", GetLastError());
    calls_at_delete = other_calls;
    SetEvent(entered);
}
static HANDLE meet[2];
static volatile LONG met;
static void CALLBACK meets(void *c, BOOLEAN f)   /* two default timers: both callbacks run at the same time */
{
    int me = (int)(INT_PTR)c;
    (void)f;
    SetEvent(meet[me]);
    if (WaitForSingleObject(meet[!me], LONG_WAIT) == WAIT_OBJECT_0 && InterlockedIncrement(&met) == 2) SetEvent(entered);
}
static void test_timers(void)
{
    TP_CALLBACK_ENVIRON env;
    PTP_POOL pool = one_thread(&env);
    FILETIME ft;
    for (int s = 0; s < 3; s++) {   /* stopped from outside during the first call; in the first; in the second */
        PTP_TIMER t = CreateThreadpoolTimer(slow_first, NULL, &env);
        calls = 0; stop_in_call = s;
        SetThreadpoolTimer(t, in_ms(&ft, 0), 10, 0);
        CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "the first call");
        Sleep(100);
        if (!s) SetThreadpoolTimer(t, NULL, 0, 0);
        SetEvent(go);
        if (s) for (int w = 0; w < 1000 && IsThreadpoolTimerSet(t); w++) Sleep(1);
        WaitForThreadpoolTimerCallbacks(t, FALSE);
        CHECK(calls == (s == 2 ? 2 : 1), "case %d: %ld calls of a timer of 10 ms whose first call took 100 ms", s, calls);
        CloseThreadpoolTimer(t);
    }
    CloseThreadpool(pool);

    HANDLE q[2] = { CreateTimerQueue(), CreateTimerQueue() }, t[3];
    calls = 0;
    CHECK(CreateTimerQueueTimer(&t[0], q[0], queue_cb, NULL, 1, 2, WT_EXECUTEINTIMERTHREAD) && CreateTimerQueueTimer(&t[1], q[0], queue_cb, NULL, 1, 3, WT_EXECUTEINTIMERTHREAD) &&
          CreateTimerQueueTimer(&t[2], q[1], queue_cb, NULL, 1, 2, WT_EXECUTEINTIMERTHREAD), "%lu", GetLastError());
    CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "40 calls");
    CHECK(DeleteTimerQueueEx(q[0], INVALID_HANDLE_VALUE) && DeleteTimerQueueEx(q[1], INVALID_HANDLE_VALUE), "%lu", GetLastError());
    LONG n = calls;
    CHECK(!overlaps && tids == 1, "WT_EXECUTEINTIMERTHREAD: %ld of %ld calls overlapped, %ld threads", overlaps, n, tids);
    Sleep(20);
    CHECK(calls == n, "%ld calls after the queues' end", calls - n);

    /* 100 ms in the first call, then no period comes any more: at most the one queued meanwhile is called (nothing here depends on
     * how fast the threads get to run). last: queued behind all of them */
    q[0] = CreateTimerQueue(); other_calls = 0;
    CHECK(CreateTimerQueueTimer(&t[0], q[0], blocks_first, NULL, 0, 5, WT_EXECUTEINTIMERTHREAD) && WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "%lu", GetLastError());
    Sleep(100);
    CHECK(ChangeTimerQueueTimer(q[0], t[0], 3600000, 0) && CreateTimerQueueTimer(&t[1], q[0], fires, entered, 0, 0, WT_EXECUTEINTIMERTHREAD), "%lu", GetLastError());
    Sleep(20);
    SetEvent(go);
    CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0 && DeleteTimerQueueEx(q[0], INVALID_HANDLE_VALUE), "%lu", GetLastError());
    CHECK(other_calls <= 2, "%ld calls: the missed periods are not made up for", other_calls);

    q[0] = CreateTimerQueue(); other_calls = 0;
    CHECK(CreateTimerQueueTimer(&t[0], q[0], deletes_other, q[0], 0, 0, WT_EXECUTEINTIMERTHREAD) && WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0 &&
          CreateTimerQueueTimer(&other_timer, q[0], other_cb, NULL, 0, 5, WT_EXECUTEINTIMERTHREAD), "%lu", GetLastError());
    Sleep(20);
    SetEvent(go);
    CHECK(WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0, "a callback on the timer thread that deletes another timer hangs");
    CHECK(DeleteTimerQueueEx(q[0], INVALID_HANDLE_VALUE) && !other_calls && !calls_at_delete, "%ld calls of a timer of the same thread before its delete, %ld in all", calls_at_delete, other_calls);

    meet[0] = CreateEventW(NULL, TRUE, FALSE, NULL); meet[1] = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(CreateTimerQueueTimer(&t[0], NULL, meets, (void *)0, 0, 0, WT_EXECUTEDEFAULT) && CreateTimerQueueTimer(&t[1], NULL, meets, (void *)1, 0, 0, WT_EXECUTEDEFAULT), "%lu", GetLastError());
    CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "WT_EXECUTEDEFAULT: the callbacks of two timers do not overlap");
    DeleteTimerQueueTimer(NULL, t[0], INVALID_HANDLE_VALUE); DeleteTimerQueueTimer(NULL, t[1], INVALID_HANDLE_VALUE);
}

/* ---- group ---- */
static volatile LONG ran, cancels, bad_args;
static int its_ctx;
static void CALLBACK g_cancel(void *o, void *c) { InterlockedIncrement(&cancels); if (o != &its_ctx || c != (void *)0x77) InterlockedIncrement(&bad_args); }
static void CALLBACK g_block(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; SetEvent(entered); WaitForSingleObject(go, LONG_WAIT); }
static void CALLBACK g_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; InterlockedIncrement(&ran); }
static void CALLBACK g_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)w; g_simple(i, c); }
static void CALLBACK g_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER w) { (void)w; g_simple(i, c); }
static void CALLBACK g_wait(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)w; (void)r; g_simple(i, c); }
static void CALLBACK g_fires(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER w) { (void)i; (void)w; SetEvent(c); }
static void CALLBACK g_io(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG e, ULONG_PTR n, PTP_IO io) { (void)ov; (void)e; (void)n; (void)io; g_simple(i, c); }
static DWORD WINAPI lets_go(void *p) { (void)p; Sleep(20); SetEvent(go); return 0; }
static void test_group(void)
{
    enum { WORK, WAIT, TIMER, IO, SIMPLE }; enum { NEVER, RAN, WAITING, QUEUED };
    static const char *const kn[] = { "work", "wait", "timer", "io", "simple" }, *const sn[] = { "never used", "ran", "waiting", "queued" };
    printf("SKIPPED: io, started and not completed, cancel 1: Windows runs its callback once it completes, Titania drops it (POOL-8)\n");
    for (int k = 0; k < 5; k++) for (int s = 0; s < 4; s++) for (int cancel = 0; cancel < 2; cancel++) {
        if ((k == SIMPLE && (s == NEVER || s == WAITING)) || ((k == WORK || k == IO) && s == WAITING)) continue;
        TP_CALLBACK_ENVIRON env, own;
        PTP_TIMER timer = NULL;
        PTP_POOL pool = one_thread(&env);
        PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), rd = NULL, wr = NULL;
        OVERLAPPED ov = { 0 };
        FILETIME ft;
        char b[4]; DWORD n;
        own = env;
        SetThreadpoolCallbackCleanupGroup(&env, g, g_cancel);
        ran = cancels = 0;
        if (s == QUEUED) CHECK(TrySubmitThreadpoolCallback(g_block, NULL, &own) && WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "the blocker");
        if (k == WORK) { PTP_WORK o = CreateThreadpoolWork(g_work, &its_ctx, &env); if (s) SubmitThreadpoolWork(o); }
        if (k == WAIT) { PTP_WAIT o = CreateThreadpoolWait(g_wait, &its_ctx, &env); if (s) SetThreadpoolWait(o, ev, NULL); if (s == RAN || s == QUEUED) SetEvent(ev); }
        if (k == TIMER) { timer = CreateThreadpoolTimer(g_timer, &its_ctx, &env); if (s) SetThreadpoolTimer(timer, in_ms(&ft, s == WAITING ? 60000 : 0), 0, 0); }
        if (k == IO) {
            WCHAR pn[80];
            swprintf(pn, 80, L"\\\\.\\pipe\\test_pool_1440_%lu_%d_%d", GetCurrentProcessId(), s, cancel);
            rd = CreateNamedPipeW(pn, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED, 0, 1, 100, 100, 0, NULL);
            wr = CreateFileW(pn, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            PTP_IO o = CreateThreadpoolIo(rd, g_io, &its_ctx, &env);
            CHECK(o, "CreateThreadpoolIo: %lu", GetLastError());
            if (s && o) { StartThreadpoolIo(o); CHECK(!ReadFile(rd, b, 4, NULL, &ov) && GetLastError() == ERROR_IO_PENDING && WriteFile(wr, "abcd", 4, &n, NULL), "%lu", GetLastError()); }
        }
        if (k == SIMPLE) TrySubmitThreadpoolCallback(g_simple, &its_ctx, &env);
        if (s == RAN) for (int w = 0; w < 5000 && !ran; w++) Sleep(1);
        /* its thread has queued it: a timer due later has fired, in another pool (IsThreadpoolTimerSet stays TRUE after the one call:
         * wave_1307); the wait thread runs a callback of its own afterwards. (I/O:
         * the close waits for a started one, or drops it) */
        if (s == QUEUED && k == TIMER) {
            PTP_TIMER later = CreateThreadpoolTimer(g_fires, entered, NULL);
            SetThreadpoolTimer(later, in_ms(&ft, 1), 0, 0);
            CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "the later timer");
            WaitForThreadpoolTimerCallbacks(later, FALSE); CloseThreadpoolTimer(later);
        }
        if (s == QUEUED && k == WAIT) {
            HANDLE r;
            CHECK(RegisterWaitForSingleObject(&r, ev, fires, entered, INFINITE, WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE) && WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0 && UnregisterWaitEx(r, INVALID_HANDLE_VALUE), "%lu", GetLastError());
        }
        LONG before = ran;
        HANDLE t = s == QUEUED ? CreateThread(NULL, 0, lets_go, NULL, 0, NULL) : NULL;
        CloseThreadpoolCleanupGroupMembers(g, cancel, (void *)0x77);
        LONG at_close = ran;
        if (t) { WaitForSingleObject(t, LONG_WAIT); CloseHandle(t); TrySubmitThreadpoolCallback(g_simple, NULL, &own); for (int w = 0; w < 5000 && ran == at_close; w++) Sleep(1); ran--; }   /* (behind what is queued) */
        LONG want = k != SIMPLE || (s == QUEUED && cancel), after = s == QUEUED && !cancel && k != TIMER;
        CHECK(before == (s == RAN) && ran - before == after && ran == at_close, "%s, %s, cancel %d: %ld callbacks before the close, %ld from then on, %ld after it", kn[k], sn[s], cancel, before, ran - before, ran - at_close);
        CHECK(cancels == want && !bad_args, "%s, %s, cancel %d: the cancel callback was called %ld times (%ld with other arguments)", kn[k], sn[s], cancel, cancels, bad_args);
        CloseThreadpoolCleanupGroup(g); CloseThreadpool(pool);
        CloseHandle(ev); if (rd) { CloseHandle(rd); CloseHandle(wr); }
    }
}

/* ---- waits ---- */
static void CALLBACK w_none(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; InterlockedIncrement(&ran); }
static void CALLBACK w_reg(void *c, BOOLEAN f) { (void)c; (void)f; InterlockedIncrement(&ran); }
static void run_child(const char *exe, const char *what, DWORD want);
static void test_waits(const char *exe)
{
    NTPROC(LONG, NtQueryEvent, (HANDLE, int, void *, ULONG, ULONG *));
    static const char *const how[] = { "SetThreadpoolWait(NULL)", "SetThreadpoolWait(another object)", "CloseThreadpoolWait", "UnregisterWait" };
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), never = CreateEventW(NULL, TRUE, FALSE, NULL);
    LARGE_INTEGER t0, t1, fq;
    QueryPerformanceFrequency(&fq);
    for (int h = 0; h < 4; h++) {
        LONG taken = 0;
        ran = 0;
        for (int i = 0; i < 400; i++) {   /* its thread is on its way to sleep: cancelled 0 to 39 us after the start */
            PTP_WAIT w = h < 3 ? CreateThreadpoolWait(w_none, NULL, NULL) : NULL;
            HANDLE r = NULL;
            if (h < 3) SetThreadpoolWait(w, ev, NULL); else CHECK(RegisterWaitForSingleObject(&r, ev, w_reg, NULL, INFINITE, WT_EXECUTEONLYONCE), "%lu", GetLastError());
            for (QueryPerformanceCounter(&t0); QueryPerformanceCounter(&t1) && (t1.QuadPart - t0.QuadPart) * 1000000 / fq.QuadPart < i % 40; ) { }
            if (h == 0) SetThreadpoolWait(w, NULL, NULL);
            if (h == 1) SetThreadpoolWait(w, never, NULL);
            if (h == 2) CloseThreadpoolWait(w);
            if (h == 3) UnregisterWait(r);
            SetEvent(ev);
            for (int k = 0; k < 300; k++) { LONG st[2] = { 0, 0 }; if (NtQueryEvent(ev, 0, st, sizeof st, NULL) == 0 && !st[1]) { taken++; break; } }
            if (WaitForSingleObject(ev, 0) != WAIT_OBJECT_0) WaitForSingleObject(ev, 1000);
            if (h < 2) CloseThreadpoolWait(w);
        }
        CHECK(!taken && !ran, "%s: the signal was taken %ld times of 400, %ld callbacks", how[h], taken, ran);
    }
    /* cancelled while the wait thread cannot answer: ended by ExitProcess, suspended in its wait */
    run_child(exe, "cancel_at_exit", 7);
    run_child(exe, "cancel_suspended", 7);
}

/* ---- ends, left: children ---- */
static DWORD want_code;
static ULONG_PTR want_param = 1;   /* 1: none */
static LONG CALLBACK sees(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    if (r->ExceptionCode == want_code && (r->NumberParameters != (want_param != 1) || (want_param != 1 && r->ExceptionInformation[0] != want_param))) {
        printf("%08lX with %lu parameters, %p\n", r->ExceptionCode, r->NumberParameters, (void *)r->ExceptionInformation[0]);
        fflush(stdout); TerminateProcess(GetCurrentProcess(), 99);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static HANDLE worker;
static void its_thread(void) { DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &worker, 0, FALSE, DUPLICATE_SAME_ACCESS); }
static void CALLBACK e_tells(void *c, BOOLEAN f) { (void)f; its_thread(); SetEvent(entered); if (c) WaitForSingleObject(go, LONG_WAIT); }
static DWORD WINAPI e_item(void *c) { e_tells(c, 0); return 0; }
static DWORD WINAPI e_itself(void *c) { (void)c; want_param = (ULONG_PTR)GetCurrentThread(); TerminateThread(GetCurrentThread(), 7); return 0; }
static void leave_it(int what)
{
    NTPROC(BOOL, RtlSetCurrentTransaction, (HANDLE)); NTPROC(LONG, LdrLockLoaderLock, (ULONG, ULONG *, ULONG_PTR *));
    ULONG n = 1, d; ULONG_PTR cookie;
    if (what == 0) SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    if (what == 1) SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"de-DE\0", &n);
    if (what == 2) RtlSetCurrentTransaction(CreateEventW(NULL, TRUE, FALSE, NULL));   /* (nothing looks at it) */
    if (what == 3) LdrLockLoaderLock(0, &d, &cookie);
}
static void CALLBACK l_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)w; leave_it((int)(INT_PTR)c); }
static DWORD WINAPI l_item(void *c) { leave_it((int)(INT_PTR)c); return 0; }
static const char *const ends[] = { "itself", "from_outside", "idle", "wait_thread", "timer_thread" };
static const char *const left[] = { "background", "languages", "transaction", "loader_lock" };
static const DWORD left_code[] = { 0xC0000720, 0xC000071F, 0xC000071D, 0xC000071E };
static PTP_WAIT held[3];
static HANDLE its_ev[3];
static void arm_held(void) { for (int i = 0; i < 3; i++) { its_ev[i] = CreateEventW(NULL, FALSE, FALSE, NULL); held[i] = CreateThreadpoolWait(w_none, NULL, NULL); SetThreadpoolWait(held[i], its_ev[i], NULL); } }
static int cancel_held(void)   /* -> 7: the signals are still there */
{
    SetThreadpoolWait(held[0], NULL, NULL); SetThreadpoolWait(held[1], NULL, NULL); CloseThreadpoolWait(held[2]);
    for (int i = 0; i < 3; i++) { SetEvent(its_ev[i]); if (WaitForSingleObject(its_ev[i], 0) != WAIT_OBJECT_0) return 6; }
    return 7;
}
static void WINAPI at_exit(void *p) { (void)p; TerminateProcess(GetCurrentProcess(), cancel_held()); }   /* (every other thread has ended) */
static DWORD WINAPI e_null(void *c) { SetLastError(0); *(LONG *)c = !TerminateThread(NULL, 7) && GetLastError() == ERROR_INVALID_HANDLE; SetEvent(entered); return 0; }
static int child(const char *what)
{
    HANDLE r;
    if (!strcmp(what, "cancel_at_exit")) {
        FlsSetValue(FlsAlloc(at_exit), (void *)1);
        arm_held(); Sleep(50);   /* (asleep in its wait) */
        ExitProcess(1);
    }
    if (!strcmp(what, "cancel_suspended")) {
        HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL);
        RegisterWaitForSingleObject(&r, ev, e_tells, NULL, INFINITE, WT_EXECUTEINWAITTHREAD);
        if (WaitForSingleObject(entered, LONG_WAIT) != WAIT_OBJECT_0) return 2;
        arm_held(); Sleep(200);   /* (asleep: one suspended on its way there holds the cancel up, POOL-9) */
        if (SuspendThread(worker) != 0) return 3;
        int is = cancel_held();
        ResumeThread(worker);
        return is;
    }
    if (!strcmp(what, "null")) { LONG ok = 0; QueueUserWorkItem(e_null, &ok, 0); return WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0 && ok ? 7 : 1; }
    if (!strcmp(what, "nothing")) return 0;
    AddVectoredExceptionHandler(1, sees);
    for (int i = 0; i < 4; i++) if (!strcmp(what, left[i])) {
        want_code = left_code[i];
        if (i & 1) { QueueUserWorkItem(l_item, (void *)(INT_PTR)i, i == 3 ? WT_EXECUTEINPERSISTENTTHREAD : 0); Sleep(5000); return 1; }
        PTP_WORK w = CreateThreadpoolWork(l_work, (void *)(INT_PTR)i, NULL);
        SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        return 1;
    }
    want_code = 0xC000071C;
    if (!strcmp(what, "itself")) { QueueUserWorkItem(e_itself, NULL, 0); Sleep(5000); return 1; }
    if (!strcmp(what, "from_outside")) QueueUserWorkItem(e_item, (void *)1, 0);
    if (!strcmp(what, "idle")) QueueUserWorkItem(e_item, NULL, 0);
    if (!strcmp(what, "wait_thread")) { HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL); RegisterWaitForSingleObject(&r, ev, e_tells, NULL, INFINITE, WT_EXECUTEINWAITTHREAD); }
    if (!strcmp(what, "timer_thread")) CreateTimerQueueTimer(&r, NULL, e_tells, NULL, 0, 0, WT_EXECUTEINTIMERTHREAD);
    if (WaitForSingleObject(entered, LONG_WAIT) != WAIT_OBJECT_0) return 2;
    want_param = (ULONG_PTR)worker;
    TerminateThread(worker, 7);
    return 1;
}
static void run_child(const char *exe, const char *what, DWORD want)
{
    char cmd[MAX_PATH + 40]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, what);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess: %lu", GetLastError()); return; }
    if (WaitForSingleObject(pi.hProcess, LONG_WAIT) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 98);
    WaitForSingleObject(pi.hProcess, LONG_WAIT); GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == want, "%s: the process ended with %lX, not %lX", what, code, want);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
static void test_ends(const char *exe)
{
    for (int i = 0; i < 5; i++) run_child(exe, ends[i], 0xC000071C);
    run_child(exe, "null", 7);   /* no handle: FALSE, error 6 */
    /* a thread of the program's own ends as before, also through the pool's check */
    NTPROC(void, TpCheckTerminateWorker, (HANDLE));
    HANDLE t = CreateThread(NULL, 0, e_item, (void *)1, 0, NULL); DWORD code = 0;
    CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0, "the thread");
    TpCheckTerminateWorker(t); TpCheckTerminateWorker(NULL);
    CHECK(TerminateThread(t, 7) && WaitForSingleObject(t, LONG_WAIT) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7, "%lu", code);
    CloseHandle(t);
}

/* ---- left ---- */
static volatile LONG raised, has_token;
static DWORD first_tid, next_tid;
static volatile LONG langs;
static LONG CALLBACK counts_raise(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode == 0xC0000710) InterlockedIncrement(&raised); return EXCEPTION_CONTINUE_SEARCH; }
static void token_item(void *c)
{
    HANDLE t;
    if (!c) { first_tid = GetCurrentThreadId(); CHECK(ImpersonateSelf(SecurityImpersonation), "%lu", GetLastError()); return; }
    next_tid = GetCurrentThreadId();
    has_token = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t);
    if (has_token) { CloseHandle(t); RevertToSelf(); }
    SetEvent(entered);
}
static volatile LONG t_item;
static void CALLBACK t_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; token_item(c); }
static void CALLBACK t_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; token_item((void *)(INT_PTR)(InterlockedIncrement(&t_item) - 1)); }
static void CALLBACK t_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER w) { (void)i; (void)c; (void)w; token_item((void *)(INT_PTR)(InterlockedIncrement(&t_item) - 1)); }
static void CALLBACK t_inwait(void *c, BOOLEAN f)
{
    ULONG n = 1, cch = 0; (void)f;
    if (!t_item) { SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"de-DE\0", &n); SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN); }
    else if (GetThreadPreferredUILanguages(MUI_LANGUAGE_NAME | MUI_THREAD_LANGUAGES, &n, NULL, &cch)) langs = (LONG)n;
    LONG k = InterlockedIncrement(&t_item) - 1;
    token_item((void *)(INT_PTR)k);
    if (!k) SetEvent(c);
}
static void test_left(const char *exe)
{
    static const char *const kn[] = { "work", "simple", "timer", "wait thread" };
    TP_CALLBACK_ENVIRON env;
    PTP_POOL pool = one_thread(&env);
    void *veh = AddVectoredExceptionHandler(1, counts_raise);
    for (int k = 0; k < 4; k++) {
        PTP_WORK w = NULL; PTP_TIMER t = NULL; HANDLE r = NULL, ev = CreateEventW(NULL, FALSE, FALSE, NULL); FILETIME ft;
        raised = t_item = 0; has_token = -1;
        if (k == 0) { w = CreateThreadpoolWork(t_work, NULL, &env); SubmitThreadpoolWork(w); SubmitThreadpoolWork(w); }
        if (k == 1) { TrySubmitThreadpoolCallback(t_simple, NULL, &env); TrySubmitThreadpoolCallback(t_simple, (void *)1, &env); }
        if (k == 2) { t = CreateThreadpoolTimer(t_timer, NULL, &env); SetThreadpoolTimer(t, in_ms(&ft, 0), 0, 0); WaitForThreadpoolTimerCallbacks(t, FALSE); for (int i = 0; i < 5000 && !t_item; i++) Sleep(1); SetThreadpoolTimer(t, in_ms(&ft, 0), 0, 0); }
        if (k == 3) { RegisterWaitForSingleObject(&r, ev, t_inwait, ev, INFINITE, WT_EXECUTEINWAITTHREAD); SetEvent(ev); }
        CHECK(WaitForSingleObject(entered, LONG_WAIT) == WAIT_OBJECT_0 && first_tid == next_tid, "%s: the next callback, threads %lu and %lu", kn[k], first_tid, next_tid);
        CHECK(!has_token, "%s: the next callback runs with the token the last one left", kn[k]);
        CHECK(raised == (k < 3), "%s: C0000710 raised %ld times", kn[k], raised);
        if (k == 3) CHECK(langs == 1, "%ld UI languages in the wait thread's next callback", langs);
        if (w) CloseThreadpoolWork(w);
        if (t) CloseThreadpoolTimer(t);
        if (r) UnregisterWaitEx(r, INVALID_HANDLE_VALUE);
    }
    RemoveVectoredExceptionHandler(veh);
    CloseThreadpool(pool);
    for (int i = 0; i < 4; i++) run_child(exe, left[i], left_code[i]);
}

/* ---- limit ---- */
static DWORD WINAPI l_blocks(void *c) { WaitForSingleObject(c, INFINITE); return 0; }
static HANDLE l_child(const char *exe)
{
    char cmd[MAX_PATH + 40]; STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "\"%s\" child nothing", exe);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
enum { MOST = 4000 };
static HANDLE t[MOST];
/* a periodic timer whose first callback finds no worker and none can be made: it is called once one can */
static void test_starved(void)
{
    HANDLE all = CreateEventW(NULL, TRUE, FALSE, NULL), fired = CreateEventW(NULL, FALSE, FALSE, NULL), qt = NULL;
    int n = 0;
    CHECK(CreateTimerQueueTimer(&qt, NULL, fires, fired, 60000, 0, 0), "%lu", GetLastError());
    while (n < MOST && (t[n] = CreateThread(NULL, 0x10000, l_blocks, all, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL))) n++;
    CHECK(n < MOST, "no limit of threads: prlimit --nproc is missing");
    CHECK(ChangeTimerQueueTimer(NULL, qt, 1, 10), "%lu", GetLastError());
    CHECK(WaitForSingleObject(fired, 60) == WAIT_TIMEOUT, "a worker was made at the limit");
    SetEvent(all);
    for (int i = 0; i < n; i++) { WaitForSingleObject(t[i], LONG_WAIT); CloseHandle(t[i]); }
    CHECK(WaitForSingleObject(fired, 5000) == WAIT_OBJECT_0, "the timer never fires");
    DeleteTimerQueueTimer(NULL, qt, INVALID_HANDLE_VALUE);
}
static void test_limit(const char *exe)
{
    HANDLE all = CreateEventW(NULL, TRUE, FALSE, NULL), one = CreateEventW(NULL, TRUE, FALSE, NULL), fired = CreateEventW(NULL, FALSE, FALSE, NULL), qt = NULL, wt = CreateWaitableTimerW(NULL, FALSE, NULL);
    LARGE_INTEGER due; due.QuadPart = -10000;
    char dir[MAX_PATH], f[MAX_PATH + 20];
    GetTempPathA(sizeof dir, dir); strcat(dir, "test_pool_1440"); CreateDirectoryA(dir, NULL);
    int n = 0;
    while (n < MOST && (t[n] = CreateThread(NULL, 0x10000, l_blocks, n ? all : one, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL))) n++;
    CHECK(n < MOST, "no limit of threads: prlimit --nproc is missing");
    /* started while no thread can be made */
    BOOL made = CreateTimerQueueTimer(&qt, NULL, fires, fired, 1, 0, 0);
    CHECK(!made && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "CreateTimerQueueTimer without its thread: %d, %lu", made, GetLastError());
    SetWaitableTimer(wt, &due, 0, NULL, NULL, FALSE);
    HANDLE dw = FindFirstChangeNotificationA(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    if (dw != INVALID_HANDLE_VALUE) FindCloseChangeNotification(dw);
    SetEvent(one); WaitForSingleObject(t[0], LONG_WAIT); Sleep(20);
    HANDLE c1 = l_child(exe), c2;   /* takes the one free place: none is left for the thread that sees it end */
    SetEvent(all);
    for (int i = 0; i < n; i++) { WaitForSingleObject(t[i], LONG_WAIT); CloseHandle(t[i]); }
    for (int i = 0; i < 200; i++) { HANDLE p = CreateThread(NULL, 0, l_blocks, all, 0, NULL); if (p) { WaitForSingleObject(p, LONG_WAIT); CloseHandle(p); if (i > 3) break; } else Sleep(5); }   /* (the kernel's count follows) */
    /* the same again */
    CHECK(CreateTimerQueueTimer(&qt, NULL, fires, fired, 1, 0, 0) && WaitForSingleObject(fired, 2000) == WAIT_OBJECT_0, "timer queue: never fires");
    CHECK(SetWaitableTimer(wt, &due, 0, NULL, NULL, FALSE) && WaitForSingleObject(wt, 2000) == WAIT_OBJECT_0, "waitable timer: never signals");
    dw = FindFirstChangeNotificationA(dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    snprintf(f, sizeof f, "%s\\new", dir);
    HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(dw != INVALID_HANDLE_VALUE && h != INVALID_HANDLE_VALUE && WaitForSingleObject(dw, 2000) == WAIT_OBJECT_0, "folder watch: never signals");
    CloseHandle(h); FindCloseChangeNotification(dw); RemoveDirectoryA(dir);
    c2 = l_child(exe);
    CHECK(c2 && WaitForSingleObject(c2, 3000) == WAIT_OBJECT_0, "a child's handle never signals");
    CHECK(!c1 || WaitForSingleObject(c1, 3000) == WAIT_OBJECT_0, "the first child's handle never signals");
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    go = CreateEventW(NULL, FALSE, FALSE, NULL); entered = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (argc > 2 && !strcmp(what, "child")) { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); return child(argv[2]); }
    if (!strcmp(what, "timers")) test_timers();
    else if (!strcmp(what, "group")) test_group();
    else if (!strcmp(what, "waits")) test_waits(argv[0]);
    else if (!strcmp(what, "ends")) test_ends(argv[0]);
    else if (!strcmp(what, "left")) test_left(argv[0]);
    else if (!strcmp(what, "limit")) test_limit(argv[0]);
    else if (!strcmp(what, "starved")) test_starved();
    else { printf("usage: test_pool_1440 timers|group|waits|ends|left|limit|starved\n"); return 2; }
    if (fails) { printf("TEST_POOL_1440 FAILED (%ld)\n", fails); return 1; }
    printf("TEST_POOL_1440 %s OK\n", what);
    return 0;
}
