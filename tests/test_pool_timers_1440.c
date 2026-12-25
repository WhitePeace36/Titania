/*
 * Timers, waits and the limit of threads of the thread pool (src/threadpool.cpp). One run per group:
 *
 *  - timers (SHE-2, SHE-3; recorded: sweep404 cancel.*, race.*, fired.*): what SetThreadpoolTimerEx says and does. TRUE: the timer was
 *    cancelled, its callback does not come, also when it waits for a thread already. A one-shot timer has nothing to cancel from the start
 *    of its callback on, a periodic one always; IsThreadpoolTimerSet stays TRUE until the NULL. Bug: TRUE everywhere, and the queued
 *    callback of a one-shot timer still came: a program that drops a reference on TRUE dropped it twice. CloseThreadpoolTimer and
 *    CloseThreadpoolWait take a queued callback back, too (sweep440 timer.*, sweep439 wait.queued_behind_a_busy_pool.*).
 *  - contexts (PLD-4; recorded: sweep423 which.*, environment.*, left.*): the activation context of I/O callbacks and of
 *    WT_EXECUTEINWAITTHREAD is the one active when the object was made; an object made with a context whose callback leaves another one
 *    active ends the process with C0150010.
 *  - left (PLU-1, PLU-5; recorded: sweep439 left.*, left_old.*, many.*): the same for a context in the environment, simple callbacks and work
 *    items, and for whatever else is not just that context, once, at the end of the callback; above contexts that callbacks before it
 *    left (any number) C015000F for another one on top. What a timer queue's or a registered wait's callback leaves is not seen by the next work item.
 *    PCV-2, 4: what was not recorded answers as before: callbacks that Titania's own work items call (MFPutWorkItem), the old functions
 *    with WT_ flags, other kinds than work above older contexts.
 *  - next (review of POOL-5; TITANIA_TEST_TP_REAP=1 holds the threads in this order): a job that finds no thread just when the pool stops to
 *    look for one, because the job before it is served, runs too, once a thread has ended.
 *  - work, wait (POOL-5, POOL-2): queued and armed at the limit of threads (RLIMIT_NPROC), they run once ONE thread has ended (wait: two, its
 *    wait thread and a worker). Bug: never. work also (review): closed pools get workers, a wait given up without a thread lets its object go.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <mfobjects.h>
#include <stdio.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
static const DWORD LONG_WAIT = 4000;   /* only a hang takes it */
#define ARRIVES(e) (WaitForSingleObject(e, LONG_WAIT) == WAIT_OBJECT_0)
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
static BOOL (WINAPI *set_ex)(PTP_TIMER, FILETIME *, DWORD, DWORD);
static BOOL (WINAPI *wait_ex)(PTP_WAIT, HANDLE, FILETIME *, void *);
static HANDLE go, inside, over, later;
static volatile LONG calls;
static int in_call;   /* what the callback does */
static int said[5];
enum { NOTHING, ASKS, SETS, STAYS };
static void ask(PTP_TIMER t) { said[0] = IsThreadpoolTimerSet(t); said[1] = set_ex(t, NULL, 0, 0); said[2] = set_ex(t, NULL, 0, 0); said[3] = IsThreadpoolTimerSet(t); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t)
{
    FILETIME f;
    (void)i; (void)c;
    InterlockedIncrement(&calls);
    if (in_call == SETS) said[4] = set_ex(t, in_ms(&f, 60000), 0, 0);
    if (in_call == ASKS || in_call == SETS) ask(t);
    SetEvent(inside);
    if (in_call == STAYS) ARRIVES(go);
}
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; InterlockedIncrement(&calls); SetEvent(inside); }
static void CALLBACK blocker(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; SetEvent(inside); ARRIVES(go); }
static void CALLBACK says(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; SetEvent(c); }
static void CALLBACK later_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; SetEvent(later); }
/* a timer due later has fired, in another pool: what was due before is queued */
static void all_due_queued(void)
{
    FILETIME f;
    PTP_TIMER t = CreateThreadpoolTimer(later_cb, NULL, NULL);
    SetThreadpoolTimer(t, in_ms(&f, 1), 0, 0);
    CHECK(ARRIVES(later), "the later timer");
    WaitForThreadpoolTimerCallbacks(t, FALSE); CloseThreadpoolTimer(t);
}
static void is(const char *what, DWORD period, int set, int cancel, LONG n)
{
    CHECK(said[0] == set && said[1] == cancel && !said[2] && !said[3], "%s, period %lu: set %d, cancelled %d, again %d, set then %d; recorded %d %d 0 0", what, period, said[0], said[1], said[2], said[3], set, cancel);
    CHECK(calls == n, "%s, period %lu: %ld callbacks, not %ld", what, period, calls, n);
}
static void test_timers(void)
{
    static const DWORD periods[] = { 0, 60000, 50 };
    TP_CALLBACK_ENVIRON env;
    FILETIME f;
    for (int p = 0; p < 3; p++) {
        const DWORD per = periods[p];
        const int again = per != 0;   /* a periodic timer can be cancelled at any time */
        if (p < 2) {
            PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, NULL);
            in_call = NOTHING; calls = 0;
            CHECK(!set_ex(t, in_ms(&f, 1), per, 0), "the first set");
            CHECK(ARRIVES(inside), "no callback");
            WaitForThreadpoolTimerCallbacks(t, FALSE);
            ask(t); is("callback over", per, 1, again, 1);
            calls = 0; SetThreadpoolTimer(t, in_ms(&f, 0), per, 0);
            CHECK(ARRIVES(inside), "no callback");
            WaitForThreadpoolTimerCallbacks(t, FALSE);
            said[4] = set_ex(t, in_ms(&f, 60000), 0, 0);
            CHECK(said[4] == again, "over, set anew, period %lu: %d", per, said[4]);
            ask(t); is("set anew after the callback", per, 1, 1, 1);

            in_call = ASKS; calls = 0; SetThreadpoolTimer(t, in_ms(&f, 0), per, 0);
            CHECK(ARRIVES(inside), "no callback");
            is("in the callback", per, 1, again, 1);
            in_call = SETS; calls = 0; SetThreadpoolTimer(t, in_ms(&f, 0), per, 0);
            CHECK(ARRIVES(inside), "no callback");
            CHECK(said[4] == again, "set anew in the callback, period %lu: %d", per, said[4]);
            is("set anew in the callback", per, 1, 1, 1);

            for (int anew = 0; anew < 2; anew++) {
                WaitForThreadpoolTimerCallbacks(t, FALSE);
                in_call = STAYS; calls = 0; SetThreadpoolTimer(t, in_ms(&f, 0), per, 0);
                CHECK(ARRIVES(inside), "no callback");
                if (anew) { said[4] = set_ex(t, in_ms(&f, 60000), 0, 0); CHECK(said[4] == again, "set anew while the callback runs, period %lu: %d", per, said[4]); }
                ask(t); is(anew ? "set anew while the callback runs" : "while the callback runs", per, 1, anew || again, 1);
                SetEvent(go);
            }
            WaitForThreadpoolTimerCallbacks(t, FALSE);
            CloseThreadpoolTimer(t);
        }
        /* due, but the one thread of its pool is busy. how: 0 asked, 1 after SetThreadpoolTimer(NULL), 2 after a cancelling wait, 3 set anew (documented:
         * a set cancels the timer it replaces) */
        for (int how = 0; how < 4; how++) {
            static const char *const hn[] = { "queued", "queued, SetThreadpoolTimer(NULL)", "queued, wait with cancel", "queued, set anew" };
            PTP_POOL pool = one_thread(&env);
            PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, &env);
            in_call = NOTHING; calls = 0;
            CHECK(TrySubmitThreadpoolCallback(blocker, NULL, &env) && ARRIVES(inside), "the blocker");
            SetThreadpoolTimer(t, in_ms(&f, 0), per, 0);
            all_due_queued();
            if (how == 1) SetThreadpoolTimer(t, NULL, 0, 0);
            if (how == 2) WaitForThreadpoolTimerCallbacks(t, TRUE);
            if (how == 3) {
                said[4] = set_ex(t, in_ms(&f, 0), 0, 0);
                CHECK(said[4] == 1, "%s, period %lu: %d", hn[how], per, said[4]);
                all_due_queued();
            } else ask(t);
            SetEvent(go);
            TrySubmitThreadpoolCallback(says, over, &env);   /* behind all of it */
            CHECK(ARRIVES(over), "%s: the pool hangs", hn[how]);
            ResetEvent(inside);   /* (the callback that came) */
            if (how == 3) CHECK(calls == 1, "%s, period %lu: %ld callbacks for the one that was not cancelled", hn[how], per, calls);
            else is(hn[how], per, how == 0, how == 0, 0);
            CloseThreadpoolTimer(t); CloseThreadpool(pool);
        }
    }
    /* the queued callback of a timer or a wait that is closed does not come */
    LONG (NTAPI *query)(HANDLE, int, void *, ULONG, ULONG *) = (LONG (NTAPI *)(HANDLE, int, void *, ULONG, ULONG *))(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryEvent");
    for (int wait = 0; wait < 2; wait++) {
        PTP_POOL pool = one_thread(&env);
        PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, &env);
        PTP_WAIT a = CreateThreadpoolWait(wait_cb, NULL, &env);
        HANDLE e = CreateEventW(NULL, FALSE, TRUE, NULL);
        LONG state[2] = { 0, 1 };
        calls = 0; in_call = NOTHING;
        CHECK(TrySubmitThreadpoolCallback(blocker, NULL, &env) && ARRIVES(inside), "the blocker");
        if (wait) { SetThreadpoolWait(a, e, NULL); while (state[1]) { Sleep(1); query(e, 0, state, sizeof state, NULL); } }   /* the wait took it */
        else SetThreadpoolTimer(t, in_ms(&f, 0), 0, 0);
        all_due_queued();
        CloseThreadpoolTimer(t); CloseThreadpoolWait(a);
        SetEvent(go); TrySubmitThreadpoolCallback(says, over, &env);
        CHECK(ARRIVES(over) && calls == 0, "%s closed while its callback was queued: %ld callbacks", wait ? "a wait" : "a timer", calls);
        ResetEvent(inside);
        CloseThreadpool(pool); CloseHandle(e);
    }
}

/* ---- contexts ---- */
static HANDLE seen, leaves, ctx_a, ctx_b;
static DWORD seen_tid;
enum { W_C, W_NULL, W_A, W_C_A, W_A_NULL, W_FREE_STACK, W_EMPTY, W_WAYS };
static const char *const wn[] = { "another one", "NULL", "its own once more", "another one and its own", "its own and NULL", "RtlFreeThreadActivationContextStack", "an empty stack" };
static int way;
static void look(void)
{
    ULONG_PTR k;
    seen = (HANDLE)1; seen_tid = GetCurrentThreadId();
    if (GetCurrentActCtx(&seen) && seen) ReleaseActCtx(seen);
    if (leaves && (way == W_C || way == W_C_A)) ActivateActCtx(leaves, &k);
    if (way == W_A || way == W_C_A || way == W_A_NULL) ActivateActCtx(ctx_a, &k);
    if (way == W_NULL || way == W_A_NULL) ActivateActCtx(NULL, &k);
    if (way == W_FREE_STACK) ((void (NTAPI *)(void))(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlFreeThreadActivationContextStack"))();
    if (way == W_EMPTY) **(void ***)((char *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x2C8 : 0x1A8)) = NULL;   /* ActivationContextStackPointer->ActiveFrame */
    SetEvent(inside);
}
static void CALLBACK c_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; look(); }
static void CALLBACK c_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; look(); }
static void CALLBACK c_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; look(); }
static void CALLBACK c_wait(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; look(); }
static void CALLBACK c_io(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG err, ULONG_PTR n, PTP_IO io) { (void)i; (void)c; (void)ov; (void)err; (void)n; (void)io; look(); }
static void CALLBACK c_old(void *c, BOOLEAN f) { (void)c; (void)f; look(); }
static DWORD WINAPI c_item(void *c) { (void)c; look(); return 0; }
static void CALLBACK c_bound(DWORD e, DWORD n, OVERLAPPED *ov) { (void)e; (void)n; (void)ov; look(); }
static HANDLE new_context(const char *name)
{
    static const char xml[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"q1440.pool\" version=\"1.0.0.0\"/></assembly>";
    char dir[MAX_PATH], path[MAX_PATH + 60]; DWORD n;
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%spool_timers_%lu_%s", dir, GetCurrentProcessId(), name);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, xml, sizeof xml - 1, &n, NULL); CloseHandle(f);
    ACTCTXA a; memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.lpSource = path;
    HANDLE h = CreateActCtxA(&a);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtx: %lu", GetLastError());
    DeleteFileA(path);
    return h;
}
enum { K_WORK, K_TIMER, K_WAIT, K_IO, K_SIMPLE, K_BOUND, K_QUEUE_TIMER, K_TIMER_THREAD, K_REGISTERED, K_WAIT_THREAD, K_LONG_FUNCTION, K_ITEM, K_KINDS, K_ITEM_LONG = K_KINDS };
static const char *const kn[] = { "work", "timer", "wait", "I/O", "simple", "BindIoCompletionCallback", "timer queue", "WT_EXECUTEINTIMERTHREAD", "registered wait", "WT_EXECUTEINWAITTHREAD", "WT_EXECUTELONGFUNCTION", "work item", "work item, WT_EXECUTELONGFUNCTION" };
static PTP_POOL in_pool;
/* one callback of an object made while `made` is active -> the context it sees; its object stays */
static HANDLE sees(int k, HANDLE made, HANDLE in_env)
{
    static int no;
    TP_CALLBACK_ENVIRON env;
    PTP_WORK w = NULL; PTP_TIMER t = NULL; PTP_WAIT a = NULL; PTP_IO io = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL), f = NULL, r;
    static OVERLAPPED ov[64];
    ULONG_PTR cookie = 0;
    char dir[MAX_PATH], path[MAX_PATH + 60];
    FILETIME now = { 0, 0 };
    InitializeThreadpoolEnvironment(&env); env.ActivationContext = in_env;
    if (in_pool) SetThreadpoolCallbackPool(&env, in_pool);
    if (k == K_IO || k == K_BOUND) {
        GetTempPathA(sizeof dir, dir);
        snprintf(path, sizeof path, "%spool_timers_%lu_%d.io", dir, GetCurrentProcessId(), ++no);
        f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    }
    if (made) CHECK(ActivateActCtx(made, &cookie), "%lu", GetLastError());
    if (k == K_WORK) w = CreateThreadpoolWork(c_work, NULL, &env);
    if (k == K_TIMER) t = CreateThreadpoolTimer(c_timer, NULL, &env);
    if (k == K_WAIT) a = CreateThreadpoolWait(c_wait, NULL, &env);
    if (k == K_IO) io = CreateThreadpoolIo(f, c_io, NULL, &env);
    if (k == K_SIMPLE) TrySubmitThreadpoolCallback(c_simple, NULL, &env);
    if (k == K_BOUND) BindIoCompletionCallback(f, c_bound, 0);
    if (k == K_QUEUE_TIMER || k == K_TIMER_THREAD) CreateTimerQueueTimer(&r, NULL, c_old, NULL, 0, 0, k == K_TIMER_THREAD ? WT_EXECUTEINTIMERTHREAD : 0);
    if (k == K_ITEM || k == K_ITEM_LONG) QueueUserWorkItem(c_item, NULL, k == K_ITEM ? 0 : WT_EXECUTELONGFUNCTION);
    if (k >= K_REGISTERED && k < K_ITEM) RegisterWaitForSingleObject(&r, ev, c_old, NULL, INFINITE, WT_EXECUTEONLYONCE | (k == K_WAIT_THREAD ? WT_EXECUTEINWAITTHREAD : k == K_LONG_FUNCTION ? WT_EXECUTELONGFUNCTION : 0));
    if (made) CHECK(DeactivateActCtx(0, cookie), "%lu", GetLastError());
    if (w) SubmitThreadpoolWork(w);
    if (t) SetThreadpoolTimer(t, &now, 0, 0);
    if (a) SetThreadpoolWait(a, ev, NULL);
    if (io) StartThreadpoolIo(io);
    if (f) CHECK(WriteFile(f, "x", 1, NULL, &ov[no & 63]) || GetLastError() == ERROR_IO_PENDING, "%lu", GetLastError());
    CHECK(ARRIVES(inside), "%s: no callback", kn[k]);
    return seen;
}
static HANDLE puts_on_top;
static void CALLBACK c_leaves(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { ULONG_PTR k; (void)i; (void)c; (void)w; ActivateActCtx(puts_on_top, &k); }
static PTP_WORK made_with(PTP_WORK_CALLBACK cb, HANDLE ctx, TP_CALLBACK_ENVIRON *env)
{
    ULONG_PTR k = 0;
    if (ctx) ActivateActCtx(ctx, &k);
    PTP_WORK w = CreateThreadpoolWork(cb, NULL, env);
    if (ctx) DeactivateActCtx(0, k);
    return w;
}
/* a callback above many contexts that callbacks before it left has its own all the same */
static void lives(int many)
{
    TP_CALLBACK_ENVIRON env;
    PTP_POOL pool = one_thread(&env);
    PTP_WORK w[] = { made_with(c_work, NULL, &env), made_with(c_leaves, NULL, &env), made_with(c_work, ctx_a, &env) };
    printf("(a process that ends here: %d contexts left on the worker by an object made without one)\n", many);
    puts_on_top = ctx_b;
    for (int i = 0; i < many; i++) SubmitThreadpoolWork(w[1]);
    WaitForThreadpoolWorkCallbacks(w[1], FALSE);
    SubmitThreadpoolWork(w[2]); WaitForThreadpoolWorkCallbacks(w[2], FALSE);
    CHECK(ARRIVES(inside), "no callback");
    CHECK(seen == ctx_a, "above %d others: %p, not %p", many, seen, ctx_a);
    SubmitThreadpoolWork(w[0]); WaitForThreadpoolWorkCallbacks(w[0], FALSE);
    CHECK(ARRIVES(inside) && seen == ctx_b, "the next one after %d others: %p, not %p", many, seen, ctx_b);
    for (int i = 0; i < 3; i++) CloseThreadpoolWork(w[i]);
    CloseThreadpool(pool);
}
static HRESULT WINAPI mf_qi(IMFAsyncCallback *t, REFIID iid, void **out) { (void)iid; *out = t; return S_OK; }
static ULONG WINAPI mf_ref(IMFAsyncCallback *t) { (void)t; return 2; }
static HRESULT WINAPI mf_params(IMFAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI mf_invoke(IMFAsyncCallback *t, IMFAsyncResult *r) { (void)t; (void)r; look(); return S_OK; }
static HRESULT (WINAPI *put)(DWORD, IMFAsyncCallback *, IUnknown *);
static void sees_mf(void)   /* a callback that a work item of Titania's own calls */
{
    static IMFAsyncCallbackVtbl v = { mf_qi, mf_ref, mf_ref, mf_params, mf_invoke };
    static IMFAsyncCallback cb = { &v };
    ULONG_PTR k;
    ActivateActCtx(ctx_a, &k);
    CHECK(put(1 /* MFASYNC_CALLBACK_QUEUE_STANDARD */, &cb, NULL) == S_OK && ARRIVES(inside), "MFPutWorkItem");
    DeactivateActCtx(0, k);
}
/* child KIND MADE(0: in the environment, 1: active when made) WAY; child many N; child old KIND; child lives KIND(-1: MFPutWorkItem) WAY; child above KIND */
static int child(char **a, int n)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    HANDLE c = new_context("c");
    ctx_a = new_context("d");
    if (!strcmp(a[0], "many")) {
        ctx_b = leaves = c;
        lives(atoi(a[1]));   /* its last callback but one ends the process */
    } else if (!strcmp(a[0], "old")) {
        leaves = c;
        sees(atoi(a[1]), NULL, NULL);
        const DWORD on = seen_tid;
        leaves = NULL; seen_tid = 0;
        for (int i = 0; i < 1000 && seen_tid != on; i++) { Sleep(2); sees(K_ITEM, NULL, NULL); }   /* (until that thread takes one) */
        return seen_tid != on ? 2 : seen ? 3 : 27;
    } else if (!strcmp(a[0], "lives")) {   /* its thread takes another one after it */
        const int k = atoi(a[1]);
        HMODULE mf = LoadLibraryA("mfplat.dll");
        put = (void *)GetProcAddress(mf, "MFPutWorkItem");
        if (k < 0) ((HRESULT (WINAPI *)(ULONG, DWORD))(void *)GetProcAddress(mf, "MFStartup"))(0x20070, 0);
        leaves = c; way = atoi(a[2]);
        if (k < 0) sees_mf(); else sees(k, ctx_a, NULL);
        const DWORD on = seen_tid;
        leaves = NULL; way = W_C; seen_tid = 0;
        for (int i = 0; i < 1000 && seen_tid != on; i++) { Sleep(2); if (k < 0) sees_mf(); else sees(k, NULL, NULL); }
        return seen_tid != on ? 2 : 27;
    } else if (!strcmp(a[0], "above")) {   /* on top of what one before it left */
        TP_CALLBACK_ENVIRON env;
        in_pool = one_thread(&env);
        leaves = c;
        sees(K_WORK, NULL, NULL); sees(atoi(a[1]), ctx_a, NULL); sees(K_WORK, NULL, NULL);
        return 27;
    } else {
        leaves = c; way = n > 2 ? atoi(a[2]) : W_C;
        const int made = n > 1 ? atoi(a[1]) : 1;
        sees(atoi(a[0]), made ? ctx_a : NULL, made ? NULL : ctx_a);
    }
    Sleep(LONG_WAIT);
    return 1;
}
static void ends(const char *exe, const char *args, DWORD want, const char *what, const char *left)
{
    char cmd[MAX_PATH + 40]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, args);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "%lu", GetLastError()); return; }
    CHECK(ARRIVES(pi.hProcess) && GetExitCodeProcess(pi.hProcess, &code) && code == want, "%s leaves %s active: the process ended with %lX, not %lX", what, left, code, want);
    if (code == STILL_ACTIVE) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
static void test_left(const char *exe)
{
    static const int kinds[] = { K_WORK, K_TIMER, K_WAIT, K_SIMPLE, K_QUEUE_TIMER, K_REGISTERED, K_ITEM };
    char a[40], what[80];
    for (int i = 0; i < 7; i++) for (int w = W_NULL; w < W_WAYS; w++) {
        if (i && (w + i) % 3) continue;   /* all ways of work, two of every other kind */
        snprintf(a, sizeof a, "%d 1 %d", kinds[i], w); snprintf(what, sizeof what, "%s, made with a context,", kn[kinds[i]]);
        ends(exe, a, 0xC0150010, what, wn[w]);
    }
    for (int i = 0; i < 4; i++) for (int w = W_C; w <= i; w += i ? i : 1) {
        snprintf(a, sizeof a, "%d 0 %d", kinds[i], w); snprintf(what, sizeof what, "%s, a context in the environment,", kn[kinds[i]]);
        ends(exe, a, 0xC0150010, what, wn[w]);
    }
    ends(exe, "many 10", 0xC015000F, "work above 10 contexts", wn[W_C]);
    ends(exe, "many 4200", 0xC015000F, "work above 4200 contexts", wn[W_C]);
    snprintf(a, sizeof a, "above %d", K_TIMER); ends(exe, a, 0xC0150010, "a timer above another context", wn[W_C]);   /* these as before: not recorded */
    snprintf(a, sizeof a, "above %d", K_SIMPLE); ends(exe, a, 27, "a simple callback above another context", wn[W_C]);
    snprintf(a, sizeof a, "lives -1 %d", W_C); ends(exe, a, 27, "MFPutWorkItem's callback", wn[W_C]);
    snprintf(a, sizeof a, "lives -1 %d", W_NULL); ends(exe, a, 27, "MFPutWorkItem's callback", wn[W_NULL]);
    snprintf(a, sizeof a, "lives %d %d", K_TIMER_THREAD, W_NULL); ends(exe, a, 27, kn[K_TIMER_THREAD], wn[W_NULL]);
    snprintf(a, sizeof a, "lives %d %d", K_LONG_FUNCTION, W_NULL); ends(exe, a, 27, kn[K_LONG_FUNCTION], wn[W_NULL]);
    snprintf(a, sizeof a, "lives %d %d", K_ITEM_LONG, W_C); ends(exe, a, 27, kn[K_ITEM_LONG], wn[W_C]);
    snprintf(a, sizeof a, "old %d", K_QUEUE_TIMER); ends(exe, a, 27, "a timer queue's callback before a work item", wn[W_C]);
    snprintf(a, sizeof a, "old %d", K_REGISTERED); ends(exe, a, 27, "a registered wait's callback before a work item", wn[W_C]);
}
static void test_contexts(const char *exe)
{
    ctx_a = new_context("a"); ctx_b = new_context("b");
    for (int k = 0; k < K_KINDS; k++) {
        HANDLE want = k == K_BOUND ? NULL : ctx_a, got = sees(k, ctx_a, NULL);
        CHECK(got == want, "%s made while a context is active: %p, not %p", kn[k], got, want);
        got = sees(k, NULL, NULL);
        CHECK(!got, "%s made while none is active: %p", kn[k], got);
        if (k <= K_SIMPLE) { got = sees(k, ctx_b, ctx_a); CHECK(got == ctx_a, "%s, a context in the environment while another one is active: %p, not %p", kn[k], got, ctx_a); }
    }
    for (int k = 0; k < K_KINDS; k++) {
        char a[16], what[80];
        if (k == K_BOUND) continue;   /* (has none) */
        snprintf(a, sizeof a, "%d", k); snprintf(what, sizeof what, "%s, made with a context,", kn[k]);
        ends(exe, a, 0xC0150010, what, wn[W_C]);
    }
    lives(4200);
}

/* ---- work, wait ---- */
enum { MOST = 4000 };
static HANDLE t[MOST];
static int n;
static DWORD WINAPI blocks(void *c) { WaitForSingleObject(c, INFINITE); return 0; }
static DWORD WINAPI item(void *c) { SetEvent(c); return 0; }
/* the threads of the process that Linux knows by this name */
static int named(const char *name, int *all)
{
    WIN32_FIND_DATAA d; char path[MAX_PATH + 40], got[16]; DWORD k; int with = 0;
    HANDLE f = FindFirstFileA("Z:\\proc\\self\\task\\*", &d);
    *all = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        if (d.cFileName[0] == '.') continue;
        snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%s\\comm", d.cFileName);
        HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        memset(got, 0, sizeof got);
        if (ReadFile(h, got, sizeof got - 1, &k, NULL) && k) { ++*all; with += !strncmp(got, name, strlen(name)); }
        CloseHandle(h);
    } while (FindNextFileA(f, &d));
    FindClose(f);
    return with;
}
static void CALLBACK fires(void *c, BOOLEAN f) { (void)f; SetEvent(c); }
static void CALLBACK w_fires(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)w; (void)r; SetEvent(c); }
static HANDLE last;   /* lets the thread made last end */
static void CALLBACK says_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)w; SetEvent(c); }
static PTP_POOL one_thread_later(TP_CALLBACK_ENVIRON *env)   /* (no minimum: at the limit of threads that would fail) */
{
    PTP_POOL p = CreateThreadpool(NULL);
    SetThreadpoolThreadMaximum(p, 1);
    InitializeThreadpoolEnvironment(env);
    SetThreadpoolCallbackPool(env, p);
    return p;
}
static volatile LONG meet;
static void CALLBACK meets(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)w; if (!InterlockedDecrement(&meet)) SetEvent(c); WaitForSingleObject(c, 2 * LONG_WAIT); }
/* PLU-3: more callbacks than a submit starts workers for (max(4, processors)), in a pool that is closed */
static void all_wait_for_each_other(void)
{
    HANDLE met = CreateEventW(NULL, TRUE, FALSE, NULL);
    TP_CALLBACK_ENVIRON env;
    PTP_POOL p = CreateThreadpool(NULL);
    InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, p);
    PTP_WORK w = CreateThreadpoolWork(meets, met, &env);
    const LONG many = meet = max(4, (LONG)GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)) + 4;
    for (LONG i = 0; i < many; i++) SubmitThreadpoolWork(w);
    CloseThreadpool(p);
    CHECK(ARRIVES(met), "%ld callbacks of a closed pool that wait for each other: %ld never start", many, meet);
    WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w);
}
static void to_the_limit(HANDLE all)
{
    while (n < MOST && (t[n] = CreateThread(NULL, 0x10000, blocks, n < 2 ? last : all, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL))) n++;
    CHECK(n < MOST, "no limit of threads: prlimit --nproc is missing");
}
static void test_limit(int waits)
{
    HANDLE all = CreateEventW(NULL, TRUE, FALSE, NULL), done[3], ev = CreateEventW(NULL, TRUE, TRUE, NULL), never = CreateEventW(NULL, FALSE, FALSE, NULL), r = NULL;
    PTP_WAIT w[2] = { 0 };
    last = CreateEventW(NULL, waits != 0, FALSE, NULL);   /* work: lets one end, wait: two */
    for (int i = 0; i < 3; i++) done[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (waits) for (int i = 0; i < 2; i++) w[i] = CreateThreadpoolWait(w_fires, done[i], NULL);
    to_the_limit(all);
    if (waits) {
        SetThreadpoolWait(w[0], ev, NULL);
        SetThreadpoolWait(w[1], never, NULL);
        CHECK(wait_ex(w[1], NULL, NULL, NULL), "a wait armed at the limit is not armed");
        CHECK(RegisterWaitForSingleObject(&r, ev, fires, done[2], INFINITE, WT_EXECUTEONLYONCE), "%lu", GetLastError());
    } else CHECK(QueueUserWorkItem(item, done[0], 0), "%lu", GetLastError());
    HANDLE more = CreateThread(NULL, 0x10000, blocks, all, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(!more, "the limit was not reached");
    SetEvent(last);
    CHECK(ARRIVES(done[0]), "%s at the limit of threads: never runs", waits ? "SetThreadpoolWait" : "QueueUserWorkItem");
    if (waits) {
        CHECK(ARRIVES(done[2]), "RegisterWaitForSingleObject at the limit of threads: never fires");
        CHECK(WaitForSingleObject(done[1], 0) == WAIT_TIMEOUT && UnregisterWaitEx(r, INVALID_HANDLE_VALUE), "%lu", GetLastError());
        for (int i = 0; i < 2; i++) CloseThreadpoolWait(w[i]);
    }
    else {
        int threads, clocks = named("tt-kuser", &threads);
        CHECK(threads > n / 2 && clocks == 1, "%d of %d threads have the name of the one that keeps the clocks: a worker, too (PLU-4)", clocks, threads);
        /* PLU-3 / WNN-2: closed pools, still at the limit: a work object still runs; a queued simple callback is dropped (Win11 26100 run30/p80_sweep477 KY.8) */
        PTP_POOL p[2]; TP_CALLBACK_ENVIRON env[2];
        for (int i = 0; i < 2; i++) p[i] = one_thread_later(&env[i]);
        PTP_WORK k = CreateThreadpoolWork(says_work, done[1], &env[0]);
        SubmitThreadpoolWork(k);
        CHECK(TrySubmitThreadpoolCallback(says, done[2], &env[1]), "%lu", GetLastError());
        for (int i = 0; i < 2; i++) CloseThreadpool(p[i]);
        /* PLU-2: a wait that is given up before its thread could be made */
        HANDLE named = CreateEventA(NULL, TRUE, FALSE, "q1440.pool_timers.given_up"), left;
        w[0] = CreateThreadpoolWait(w_fires, done[0], NULL);
        SetThreadpoolWait(w[0], named, NULL);
        SetThreadpoolWait(w[0], NULL, NULL);
        CloseHandle(named);
        more = CreateThread(NULL, 0x10000, blocks, all, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(!more, "the limit was not reached");
        SetEvent(all); SetEvent(last);
        CHECK(ARRIVES(done[1]), "a work object of a pool closed at the limit of threads: never runs");
        CHECK(WaitForSingleObject(done[2], 200) == WAIT_TIMEOUT, "a simple callback of a pool closed at the limit of threads: ran despite CloseThreadpool (WNN-2, run30/p80_sweep477 KY.8)");
        const ULONGLONG until = GetTickCount64() + LONG_WAIT;
        while ((left = OpenEventA(SYNCHRONIZE, FALSE, "q1440.pool_timers.given_up")) && GetTickCount64() < until) { CloseHandle(left); Sleep(2); }
        CHECK(!left, "a wait given up at the limit of threads keeps its event");
        CloseThreadpoolWork(k); CloseThreadpoolWait(w[0]);
    }
    SetEvent(all); SetEvent(last);
    for (int i = 0; i < n; i++) { ARRIVES(t[i]); SetEvent(last); CloseHandle(t[i]); }
    if (!waits) all_wait_for_each_other();
}

static TP_CALLBACK_ENVIRON one_env[2];
static volatile LONG queued_at_limit;
static void CALLBACK queues_next(PTP_CALLBACK_INSTANCE i, void *c)
{
    (void)i;
    HANDLE more = CreateThread(NULL, 0x10000, blocks, last, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(!more, "the limit was not reached");
    queued_at_limit = TrySubmitThreadpoolCallback(says, c, &one_env[1]);
    SetEvent(inside);
}
static void test_next(void)
{
    HANDLE all = CreateEventW(NULL, TRUE, FALSE, NULL), done = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_POOL p[2];
    last = CreateEventW(NULL, FALSE, FALSE, NULL);   /* lets one end */
    for (int i = 0; i < 2; i++) { p[i] = CreateThreadpool(NULL); SetThreadpoolThreadMaximum(p[i], 1); InitializeThreadpoolEnvironment(&one_env[i]); SetThreadpoolCallbackPool(&one_env[i], p[i]); }
    to_the_limit(all);
    CHECK(TrySubmitThreadpoolCallback(queues_next, done, &one_env[0]), "%lu", GetLastError());
    SetEvent(last);
    CHECK(ARRIVES(inside) && queued_at_limit, "the first job never runs");
    CHECK(WaitForSingleObject(done, 0) == WAIT_TIMEOUT, "the second job has found a thread at the limit");
    SetEvent(last);
    CHECK(ARRIVES(done), "a job queued at the limit of threads just when the one before it is served never runs");
    SetEvent(all); SetEvent(last);
    for (int i = 0; i < n; i++) { ARRIVES(t[i]); CloseHandle(t[i]); }
    for (int i = 0; i < 2; i++) CloseThreadpool(p[i]);
}

static void CALLBACK cost_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER x) { FILETIME f; (void)i; (void)c; if (InterlockedDecrement(&calls) > 0) SetThreadpoolTimer(x, in_ms(&f, 0), 0, 0); else SetEvent(over); }
static void CALLBACK cost_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; if (InterlockedDecrement(&calls) > 0) TrySubmitThreadpoolCallback(cost_simple, NULL, NULL); else SetEvent(over); }
static DWORD WINAPI cost_item(void *c) { (void)c; if (InterlockedDecrement(&calls) > 0) QueueUserWorkItem(cost_item, NULL, 0); else SetEvent(over); return 0; }
static void CALLBACK cost_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; if (InterlockedDecrement(&calls) > 0) SubmitThreadpoolWork(w); else SetEvent(over); }
/* "cost KIND N": N times one thing after another, for tests/count_instructions.py (by hand) */
static int cost(const char *kind, LONG rounds)
{
    FILETIME f;
    calls = rounds;
    if (!strcmp(kind, "expiry")) SetThreadpoolTimer(CreateThreadpoolTimer(cost_timer, NULL, NULL), in_ms(&f, 0), 0, 0);
    else if (!strcmp(kind, "simple")) TrySubmitThreadpoolCallback(cost_simple, NULL, NULL);
    else if (!strcmp(kind, "work")) SubmitThreadpoolWork(CreateThreadpoolWork(cost_work, NULL, NULL));
    else if (!strcmp(kind, "set")) { PTP_TIMER x = CreateThreadpoolTimer(timer_cb, NULL, NULL); while (calls-- > 0) SetThreadpoolTimer(x, in_ms(&f, 60000 + (calls & 7)), 0, 0); SetEvent(over); }
    else if (!strcmp(kind, "item")) QueueUserWorkItem(cost_item, NULL, 0);
    else { PTP_WAIT x = CreateThreadpoolWait(w_fires, NULL, NULL); (void)x; while (calls-- > 0) SetThreadpoolWait(x, NULL, NULL); SetEvent(over); }
    return WaitForSingleObject(over, INFINITE) != WAIT_OBJECT_0;
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    set_ex = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadpoolTimerEx");
    wait_ex = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadpoolWaitEx");
    go = CreateEventW(NULL, FALSE, FALSE, NULL); inside = CreateEventW(NULL, FALSE, FALSE, NULL); over = CreateEventW(NULL, FALSE, FALSE, NULL); later = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (argc > 2 && !strcmp(what, "child")) return child(argv + 2, argc - 2);
    if (argc > 3 && !strcmp(what, "cost")) return cost(argv[2], atoi(argv[3]));
    if (!strcmp(what, "timers")) test_timers();
    else if (!strcmp(what, "contexts")) test_contexts(argv[0]);
    else if (!strcmp(what, "left")) test_left(argv[0]);
    else if (!strcmp(what, "work")) test_limit(0);
    else if (!strcmp(what, "next")) test_next();
    else if (!strcmp(what, "wait")) test_limit(1);
    else { printf("usage: test_pool_timers_1440 timers|contexts|left|work|wait|next\n"); return 2; }
    if (fails) { printf("TEST_POOL_TIMERS_1440 FAILED (%ld)\n", fails); return 1; }
    printf("TEST_POOL_TIMERS_1440 %s OK\n", what);
    return 0;
}
