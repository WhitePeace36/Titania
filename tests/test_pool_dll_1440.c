/*
 * What a callback of the thread pool runs with (src/threadpool.cpp). One run per group:
 *
 *  - context (BRK-1, PLX-1; recorded: sweep413 where.*): the activation context of the callback environment, else the one that was active
 *    when the object was made, or at the call of TrySubmitThreadpoolCallback and QueueUserWorkItem; not one that is active only at
 *    Submit/Set (CreateThreadpoolIo, WT_EXECUTEINWAITTHREAD and what a callback leaves active: sweep423). Bug: a thread of the pool kept the context of the thread that had caused its start, for every later callback; the
 *    context was never freed, the one of the environment ignored.
 *  - library (LOAD-4; recorded: sweep353 race.library.*): with SetThreadpoolCallbackLibrary queued work or a callback that runs holds
 *    the DLL; an object, a timer, a wait or a queued simple callback (sweep413 group.*) does not, and is not called any more once the
 *    DLL is gone; nor are I/O callbacks (PLX-2; recorded: sweep409 race.*). NCH-1, PLD-3: also a callback that starts while the DLL is
 *    still in its DllMain(ATTACH), or while another thread has the loader lock and DLLs import each other. Bug: it ran without the reference.
 *  - detach (LD3-1, 3, 4, 9; recorded: sweep393 pool.*, sweep353 race.order.*): FreeLibrary returns at once, DLL_PROCESS_DETACH runs in
 *    the pool's thread, after the callback and after its waiters are woken, before the finalization callback. Run with
 *    TITANIA_TEST_TP_REAP=1: a thread of the pool stays 200 ms where the waiters are woken. PLD-2 (sweep440 dll.*): a wait for work returns
 *    before the finalization callback, which the close of a cleanup group still waits for.
 *  - ends (POOL-1; recorded: sweep197, 198, 201, 393): ExitThread, FreeLibraryAndExitThread and RtlExitUserThread in a thread of the
 *    pool end the process with C000071C, NtTerminateThread(-2) in a simple callback with C0000409 (sweep440 dll.*, also after
 *    DisassociateCurrentThreadFromCallback). Bug: the thread ended, waits for its callback hung.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
static const DWORD LONG_WAIT = 4000;   /* only a hang takes it */
#define ARRIVES(e) (WaitForSingleObject(e, LONG_WAIT) == WAIT_OBJECT_0)
static char dir[MAX_PATH];
static PTP_POOL pool;
static TP_CALLBACK_ENVIRON env;
static void new_env(void) { InitializeThreadpoolEnvironment(&env); SetThreadpoolCallbackPool(&env, pool); }
static void new_pool(void) { pool = CreateThreadpool(NULL); SetThreadpoolThreadMaximum(pool, 1); new_env(); }
static FILETIME now_ft;   /* 0: at once */

/* ---- context ---- */
static HANDLE ran, seen[8], leave;
static ULONG_PTR left;   /* the cookie of what a callback left active; the next one puts it right when put_right is set */
static BOOL put_right;
static DWORD left_tid;
static LONG nseen;
static void look(void)
{
    HANDLE h = (HANDLE)1;
    CHECK(GetCurrentActCtx(&h), "%lu", GetLastError());
    if (h) ReleaseActCtx(h);
    seen[nseen++ & 7] = h;
    if (put_right && GetCurrentThreadId() == left_tid) { CHECK(DeactivateActCtx(0, left), "%lu", GetLastError()); put_right = FALSE; }
    if (leave) { CHECK(ActivateActCtx(leave, &left), "%lu", GetLastError()); leave = NULL; left_tid = GetCurrentThreadId(); }
    SetEvent(ran);
}
static void CALLBACK c_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; look(); }
static void CALLBACK c_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; look(); }
static void CALLBACK c_timer(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)i; (void)c; (void)t; look(); }
static void CALLBACK c_wait(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; look(); }
static DWORD WINAPI c_item(void *c) { (void)c; look(); return 0; }
static void CALLBACK c_registered(void *c, BOOLEAN f) { (void)c; (void)f; look(); }
static HANDLE new_context(const char *name)
{
    static const char xml[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"q1440.pool\" version=\"1.0.0.0\"/></assembly>";
    char path[MAX_PATH + 20]; DWORD n;
    snprintf(path, sizeof path, "%s\\%s", dir, name);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, xml, sizeof xml - 1, &n, NULL); CloseHandle(f);
    ACTCTXA a; memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.lpSource = path;
    HANDLE h = CreateActCtxA(&a);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateActCtx: %lu", GetLastError());
    DeleteFileA(path);
    return h;
}
static BOOL alive(HANDLE ctx)   /* (Titania looks a handle up before it uses it) */
{
    ACTIVATION_CONTEXT_BASIC_INFORMATION b; SIZE_T n;
    return QueryActCtxW(0, ctx, NULL, ActivationContextBasicInformation, &b, sizeof b, &n);
}
static HANDLE one(int kind)   /* the context one callback sees */
{
    HANDLE ev = CreateEventA(NULL, FALSE, TRUE, NULL), r = NULL;
    nseen = 0; seen[0] = (HANDLE)2;
    if (kind == 0) { PTP_WORK w = CreateThreadpoolWork(c_work, NULL, &env); SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w); }
    if (kind == 1) CHECK(TrySubmitThreadpoolCallback(c_simple, NULL, &env), "%lu", GetLastError());
    if (kind == 2) { PTP_TIMER t = CreateThreadpoolTimer(c_timer, NULL, &env); SetThreadpoolTimer(t, &now_ft, 0, 0); ARRIVES(ran); SetEvent(ran); CloseThreadpoolTimer(t); }
    if (kind == 3) { PTP_WAIT w = CreateThreadpoolWait(c_wait, NULL, &env); SetThreadpoolWait(w, ev, NULL); ARRIVES(ran); SetEvent(ran); CloseThreadpoolWait(w); }
    if (kind == 4) QueueUserWorkItem(c_item, NULL, 0);
    if (kind == 7) RegisterWaitForSingleObject(&r, ev, c_registered, NULL, INFINITE, WT_EXECUTEONLYONCE);
    if (kind == 5) { RegisterWaitForSingleObject(&r, ev, c_registered, NULL, INFINITE, WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE); ARRIVES(ran); SetEvent(ran); UnregisterWaitEx(r, INVALID_HANDLE_VALUE); }
    if (kind == 6) CreateTimerQueueTimer(&r, NULL, c_registered, NULL, 0, 0, 0);
    CHECK(ARRIVES(ran), "kind %d: no callback", kind);
    if (kind == 6) DeleteTimerQueueTimer(NULL, r, INVALID_HANDLE_VALUE);
    if (kind == 7) UnregisterWaitEx(r, INVALID_HANDLE_VALUE);
    CloseHandle(ev);
    return seen[0];
}
static HANDLE made_and_set(int kind, HANDLE made, HANDLE set)   /* the contexts active then */
{
    HANDLE ev = CreateEventA(NULL, FALSE, TRUE, NULL);
    ULONG_PTR k; PTP_WORK w = NULL; PTP_TIMER t = NULL; PTP_WAIT a = NULL;
    nseen = 0; seen[0] = (HANDLE)2;
    if (made) ActivateActCtx(made, &k);
    if (kind == 0) w = CreateThreadpoolWork(c_work, NULL, &env);
    if (kind == 2) t = CreateThreadpoolTimer(c_timer, NULL, &env);
    if (kind == 3) a = CreateThreadpoolWait(c_wait, NULL, &env);
    if (made) DeactivateActCtx(0, k);
    if (set) ActivateActCtx(set, &k);
    if (w) SubmitThreadpoolWork(w);
    if (t) SetThreadpoolTimer(t, &now_ft, 0, 0);
    if (a) SetThreadpoolWait(a, ev, NULL);
    if (set) DeactivateActCtx(0, k);
    CHECK(ARRIVES(ran), "kind %d: no callback", kind);
    if (w) { WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w); }
    if (t) { WaitForThreadpoolTimerCallbacks(t, FALSE); CloseThreadpoolTimer(t); }
    if (a) { WaitForThreadpoolWaitCallbacks(a, FALSE); CloseThreadpoolWait(a); }
    CloseHandle(ev);
    return seen[0];
}
static void CALLBACK c_io(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG err, ULONG_PTR n, PTP_IO io) { (void)i; (void)c; (void)ov; (void)err; (void)n; (void)io; look(); }
static void *home;
static void CALLBACK on_fiber(void *a)
{
    ULONG_PTR k;
    CHECK(ActivateActCtx(a, &k), "%lu", GetLastError());
    SwitchToFiber(home);   /* and comes back in another thread */
    one(1);
    CHECK(DeactivateActCtx(0, k), "%lu", GetLastError());
    SwitchToFiber(home);
}
static DWORD WINAPI goes_on(void *fiber) { home = ConvertThreadToFiber(NULL); SwitchToFiber(fiber); ConvertFiberToThread(); return 0; }
static void io_and_fiber(HANDLE a)
{
    char path[MAX_PATH + 20]; OVERLAPPED ov; ULONG_PTR k;
    new_pool();
    snprintf(path, sizeof path, "%s\\io.tmp", dir);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(ActivateActCtx(a, &k), "%lu", GetLastError());
    PTP_IO io = CreateThreadpoolIo(f, c_io, NULL, &env);
    nseen = 0; seen[0] = (HANDLE)2; ResetEvent(ran);
    memset(&ov, 0, sizeof ov);
    StartThreadpoolIo(io);
    CHECK(WriteFile(f, "x", 1, NULL, &ov) || GetLastError() == ERROR_IO_PENDING, "WriteFile: %lu", GetLastError());
    CHECK(ARRIVES(ran) && seen[0] == a, "I/O: %p, not the context active at CreateThreadpoolIo (%p)", seen[0], a);   /* sweep423 which.ThreadpoolIo.made_while_A.started_while_A */
    CHECK(DeactivateActCtx(0, k), "%lu", GetLastError());
    WaitForThreadpoolIoCallbacks(io, FALSE); CloseThreadpoolIo(io); CloseHandle(f);
    /* PLW-5: the context belongs to the fiber, whatever thread runs it */
    void *fiber = CreateFiber(0, on_fiber, a);
    HANDLE t = NULL;
    home = ConvertThreadToFiber(NULL);
    SwitchToFiber(fiber);
    ConvertFiberToThread();
    seen[0] = (HANDLE)2;
    t = CreateThread(NULL, 0, goes_on, fiber, 0, NULL);
    CHECK(ARRIVES(t) && seen[0] == a, "submitted by a fiber from another thread: %p, not %p", seen[0], a);
    CloseHandle(t); DeleteFiber(fiber);
    CloseThreadpool(pool);
}
static void context(void)
{
    static const char *const kn[] = { "work", "simple", "timer", "wait", "QueueUserWorkItem", "wait thread", "CreateTimerQueueTimer", "RegisterWaitForSingleObject" };
    ULONG_PTR k;
    HANDLE a = new_context("a.manifest"), b = new_context("b.manifest");
    ran = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 8; i++) {
        new_pool();
        CHECK(ActivateActCtx(a, &k), "%lu", GetLastError());
        one(i);   /* starts the thread */
        CHECK(seen[0] == a, "%s: %p, not the context active at the call (%p)", kn[i], seen[0], a);   /* (wait thread: sweep423 which.RegisterWait.EXECUTEINWAITTHREAD.made_while_A.started_while_A) */
        {   /* a thread of the program's own does take it over (recorded: kernel32 thread.c test_thread_actctx) */
            nseen = 0;
            HANDLE t = CreateThread(NULL, 0, c_item, NULL, 0, NULL);
            CHECK(ARRIVES(t) && seen[0] == a, "CreateThread: %p, not %p", seen[0], a);
            CloseHandle(t); ARRIVES(ran);
        }
        CHECK(DeactivateActCtx(0, k), "%lu", GetLastError());
        CHECK(one(i) == NULL, "%s: %p, the context of the thread that caused the start (%p)", kn[i], seen[0], a);
        CHECK(ActivateActCtx(b, &k), "%lu", GetLastError());
        CHECK(one(i) != a, "%s: that context while another one is active", kn[i]);
        CHECK(seen[0] == b, "%s: %p, not the context active at the call (%p)", kn[i], seen[0], b);
        if (i < 4) {
            env.ActivationContext = (void *)(LONG_PTR)-1;
            CHECK(one(i) == NULL, "%s: %p, the environment says none", kn[i], seen[0]);
            env.ActivationContext = NULL;
        }
        CHECK(DeactivateActCtx(0, k), "%lu", GetLastError());
        if (i == 0 || i == 2 || i == 3) {
            CHECK(made_and_set(i, a, NULL) == a, "%s: %p, not the context the object was made with (%p)", kn[i], seen[0], a);
            CHECK(made_and_set(i, NULL, a) == NULL, "%s: %p, a context active only when it was set", kn[i], seen[0]);
        }
        if (i < 4) {
            env.ActivationContext = b;
            CHECK(one(i) == b, "%s: %p, not the context of its environment (%p)", kn[i], seen[0], b);
            CHECK(one(i) == b, "%s: %p, not the context of its environment (%p)", kn[i], seen[0], b);   /* (one that leaves a: test_pool_timers_1440 left) */
            env.ActivationContext = (void *)(LONG_PTR)-1;   /* TpSetCallbackNoActivationContext */
            CHECK(one(i) == NULL, "%s: %p after a callback with a context", kn[i], seen[0]);
            env.ActivationContext = NULL;
        }
        leave = a;
        one(i);
        if (i != 4) {   /* these leave it to the next one in the thread (recorded for work and simple: where.left_active_by_a_callback.*) */
            put_right = TRUE;
            for (int n = 0; n < 60 && put_right; n++) one(i);
            CHECK(!put_right && seen[0] == a, "%s: %p, not the context the last callback left active (%p)", kn[i], seen[0], a);
        }
        CHECK(one(i) == NULL, "%s: %p, the context the last callback left active", kn[i], seen[0]);
        CloseThreadpool(pool);
    }
    {   /* the object keeps the context, and lets it go */
        HANDLE c = new_context("c.manifest");
        new_pool();
        env.ActivationContext = c;
        PTP_WORK w = CreateThreadpoolWork(c_work, NULL, &env);
        ReleaseActCtx(c);
        nseen = 0;
        SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(nseen == 1 && seen[0] == c, "%p, released by the program, not %p", seen[0], c);
        CloseThreadpoolWork(w);
        CHECK(!alive(c), "the context of a closed object is not freed");
        CloseThreadpool(pool);
    }
    io_and_fiber(a);
    ReleaseActCtx(a); ReleaseActCtx(b);
    CHECK(!alive(a) && !alive(b), "a context is not freed (%d %d)", alive(a), alive(b));
}

/* ---- library, detach ---- */
static HANDLE go, inside, detached, attaching, attach_go;
static LONG calls, finals, final_after_detach;
static HMODULE raced;
static int loaded_at_end;
static DWORD detach_tid;
static void (*in_detach)(void);
static BOOL there(void) { return GetModuleHandleA("pd_race.dll") != NULL; }
static void note(int id, DWORD reason)
{
    (void)id;
    if (reason == DLL_THREAD_ATTACH && attach_go) { SetEvent(attaching); ARRIVES(attach_go); }
    if (reason != DLL_PROCESS_DETACH) return;
    detach_tid = GetCurrentThreadId();
    if (in_detach) in_detach();
    SetEvent(detached);
}
static DWORD call_tid;
static HMODULE free_after;
static void one_call(PTP_CALLBACK_INSTANCE i)
{
    call_tid = GetCurrentThreadId();
    if (free_after) FreeLibraryWhenCallbackReturns(i, free_after);
    SetEvent(inside);
    ARRIVES(go);
    loaded_at_end = there();
    InterlockedIncrement(&calls);
}
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)c; (void)w; one_call(i); }
static void CALLBACK simple_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)c; one_call(i); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)c; (void)t; one_call(i); }
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)c; (void)w; (void)r; one_call(i); }
static HANDLE final_go;
static void CALLBACK final_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; if (final_go) ARRIVES(final_go); final_after_detach = WaitForSingleObject(detached, 0) == WAIT_OBJECT_0; InterlockedIncrement(&finals); SetEvent(ran); }
static void race_dll(void)   /* and an environment that names it */
{
    char from[MAX_PATH + 40], to[MAX_PATH + 40];
    GetModuleFileNameA(NULL, from, MAX_PATH); strcpy(strrchr(from, '\\'), "\\test_loader_2_dep.dll");
    snprintf(to, sizeof to, "%s\\pd_race.dll", dir);
    CopyFileA(from, to, FALSE);
    raced = LoadLibraryA(to);
    CHECK(raced, "LoadLibrary: %lu", GetLastError());
    *(void (**)(int, DWORD))GetProcAddress(raced, "l2_note") = note;
    ResetEvent(go); ResetEvent(inside); ResetEvent(detached); ResetEvent(ran);
    calls = finals = 0; loaded_at_end = -1; in_detach = NULL; free_after = NULL;
    new_env(); SetThreadpoolCallbackLibrary(&env, raced);
}
static BOOL gone(DWORD ms) { return WaitForSingleObject(detached, ms) == WAIT_OBJECT_0; }
static void free_it(const char *what, BOOL holds)
{
    CHECK(FreeLibrary(raced), "%s: FreeLibrary", what);
    CHECK(gone(0) != holds && there() == holds, "%s: the DLL is %s", what, holds ? "gone" : "still there");
}
static void runs(const char *after)   /* a callback that runs: work, simple, timer */
{
    static const char *const whats[] = { "work", "simple", "timer" };
    for (int kind = 0; kind < 3; kind++) {
        race_dll();
        PTP_WORK w = kind == 0 ? CreateThreadpoolWork(work_cb, NULL, &env) : NULL;
        PTP_TIMER t = kind == 2 ? CreateThreadpoolTimer(timer_cb, NULL, &env) : NULL;
        if (w) SubmitThreadpoolWork(w);
        if (t) SetThreadpoolTimer(t, &now_ft, 0, 0);
        if (kind == 1) CHECK(TrySubmitThreadpoolCallback(simple_cb, NULL, &env), "%lu", GetLastError());
        CHECK(ARRIVES(inside), "%s%s: no callback", whats[kind], after);
        free_it(whats[kind], TRUE);
        SetEvent(go);
        CHECK(gone(LONG_WAIT) && loaded_at_end == 1 && detach_tid == call_tid, "%s%s: DETACH after it (%d) in its thread (%lu, %lu)", whats[kind], after, loaded_at_end, detach_tid, call_tid);
        if (w) CloseThreadpoolWork(w);
        if (t) CloseThreadpoolTimer(t);
    }
}
static void CALLBACK io_cb(PTP_CALLBACK_INSTANCE i, void *c, void *ov, ULONG err, ULONG_PTR n, PTP_IO io) { (void)c; (void)ov; (void)err; (void)n; (void)io; one_call(i); }
static HMODULE at_cancel;
static LONG cancels;
static void CALLBACK cancel_cb(void *o, void *c) { (void)o; (void)c; at_cancel = GetModuleHandleA("pd_race.dll"); cancels++; }
static void queued_simple(void)   /* recorded: group.FreeLibrary_before_the_close.cancel */
{
    race_dll();
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    SetThreadpoolCallbackLibrary(&env, NULL);
    PTP_WORK first = CreateThreadpoolWork(work_cb, NULL, &env);
    SubmitThreadpoolWork(first);
    ARRIVES(inside);
    SetThreadpoolCallbackLibrary(&env, raced); SetThreadpoolCallbackCleanupGroup(&env, g, cancel_cb);
    CHECK(TrySubmitThreadpoolCallback(simple_cb, NULL, &env), "%lu", GetLastError());
    free_it("a queued simple callback", FALSE);
    cancels = 0; at_cancel = (HMODULE)1;
    CloseThreadpoolCleanupGroupMembers(g, TRUE, NULL); CloseThreadpoolCleanupGroup(g);
    CHECK(cancels == 1 && !at_cancel, "%ld cancel callbacks, the DLL then %p", cancels, (void *)at_cancel);
    SetEvent(go);
    WaitForThreadpoolWorkCallbacks(first, FALSE); CloseThreadpoolWork(first);
    CHECK(calls == 1, "cancelled: %ld calls", calls);
}
static void unloaded(int there_at_all)   /* PLX-2: simple and I/O callbacks */
{
    char path[MAX_PATH + 40]; BYTE buf[8]; DWORD n = 0; OVERLAPPED ov;
    race_dll();
    SetEvent(go);
    snprintf(path, sizeof path, "%s\\pd_race.dll", dir);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    PTP_IO io = CreateThreadpoolIo(f, io_cb, NULL, &env);
    CHECK(io, "CreateThreadpoolIo: %lu", GetLastError());
    if (!there_at_all) free_it("simple and I/O", FALSE);
    memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    StartThreadpoolIo(io);
    CHECK(ReadFile(f, buf, sizeof buf, NULL, &ov) || GetLastError() == ERROR_IO_PENDING, "ReadFile: %lu", GetLastError());
    CHECK(GetOverlappedResult(f, &ov, &n, TRUE) && n == sizeof buf, "the read: %lu", n);
    WaitForThreadpoolIoCallbacks(io, FALSE);
    CHECK(calls == there_at_all, "I/O, DLL %d: %ld calls", there_at_all, calls);
    CloseThreadpoolIo(io); CloseHandle(f); CloseHandle(ov.hEvent);
    calls = 0;
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    CHECK(TrySubmitThreadpoolCallback(simple_cb, NULL, &env), "%lu", GetLastError());
    CloseThreadpoolCleanupGroupMembers(g, FALSE, NULL); CloseThreadpoolCleanupGroup(g);
    CHECK(calls == there_at_all, "simple, DLL %d: %ld calls", there_at_all, calls);
    if (there_at_all) free_it("simple and I/O", FALSE);
}
static DWORD WINAPI holds_lock(void *c)
{
    LONG (NTAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (LONG (NTAPI *)(ULONG, ULONG *, ULONG_PTR *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    LONG (NTAPI *unlock)(ULONG, ULONG_PTR) = (LONG (NTAPI *)(ULONG, ULONG_PTR))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    ULONG_PTR k; HANDLE *e = c;
    lock(0, NULL, &k); SetEvent(e[0]); ARRIVES(e[1]); unlock(0, k);
    return 0;
}
static int attach_kind, attach_ran;
static HMODULE itself;
static void CALLBACK second_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; InterlockedIncrement(&calls); SetEvent(ran); }
static void waits_for_second(void)   /* PCV-1: the only thread of the pool must get past the first callback while DllMain has the loader lock */
{
    ResetEvent(ran);
    TrySubmitThreadpoolCallback(simple_cb, NULL, &env);
    if (attach_kind == 5) { ARRIVES(inside); FreeLibrary(itself); SetThreadpoolCallbackLibrary(&env, NULL); }   /* the first one holds the last reference */
    SetEvent(go);
    TrySubmitThreadpoolCallback(second_cb, NULL, &env);
    attach_ran = ARRIVES(ran);
}
static void note_attach(int id, DWORD reason)
{
    if (reason != DLL_PROCESS_ATTACH) { note(id, reason); return; }
    if (attach_kind > 2) { waits_for_second(); return; }
    if (attach_kind == 1) SetThreadpoolTimer(CreateThreadpoolTimer(timer_cb, NULL, &env), &now_ft, 0, 0);
    else TrySubmitThreadpoolCallback(simple_cb, NULL, &env);
    attach_ran = ARRIVES(inside);   /* the callback runs before DllMain is over */
}
struct loaded { ULONG flags; const void *full, *base; HMODULE dll; ULONG size; };
static void CALLBACK on_load(ULONG reason, const struct loaded *d, void *c)   /* before DllMain */
{
    (void)c;
    void *at = reason == 1 ? (void *)GetProcAddress(d->dll, "l2_note") : NULL;
    if (!at) return;
    *(void (**)(int, DWORD))at = note_attach;
    itself = d->dll;
    if (attach_kind == 4) return;   /* its callbacks are for the DLL that was there before */
    raced = d->dll;
    *(BOOL *)(void *)GetProcAddress(d->dll, "l2_fails") = attach_kind == 2;
    new_env(); SetThreadpoolCallbackLibrary(&env, raced);
}
static void started_in_attach(const char *after)   /* NCH-1 */
{
    static const char *const whats[] = { "simple", "timer", "simple, DllMain returns FALSE" };
    LONG (NTAPI *reg)(ULONG, void *, void *, void **) = (LONG (NTAPI *)(ULONG, void *, void *, void **))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrRegisterDllNotification");
    LONG (NTAPI *unreg)(void *) = (LONG (NTAPI *)(void *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnregisterDllNotification");
    char f[MAX_PATH + 20]; snprintf(f, sizeof f, "%s\\pd_race.dll", dir);
    for (attach_kind = 0; attach_kind < 3; attach_kind++) {
        const char *what = whats[attach_kind];
        const BOOL refused = attach_kind == 2;
        ResetEvent(go); ResetEvent(inside); ResetEvent(detached);
        calls = attach_ran = 0; in_detach = NULL; free_after = NULL;
        void *k = NULL;
        CHECK(!reg(0, (void *)on_load, NULL, &k), "LdrRegisterDllNotification");
        SetLastError(0);
        HMODULE h = LoadLibraryA(f);
        const DWORD err = GetLastError();
        unreg(k);
        CHECK(refused ? !h && err == ERROR_DLL_INIT_FAILED : h && h == raced, "%s%s: %p, %lu", what, after, (void *)h, err);
        CHECK(attach_ran, "%s%s: no callback during DllMain", what, after);
        if (h) free_it(what, TRUE);
        MEMORY_BASIC_INFORMATION mi;
        CHECK(VirtualQuery((void *)raced, &mi, sizeof mi) && mi.State == MEM_COMMIT, "%s%s: the DLL is unmapped under its callback", what, after);
        if (refused) CHECK(!LoadLibraryA(f) && GetLastError() == ERROR_DLL_INIT_FAILED, "%s%s: a DLL that was refused is given out", what, after);
        SetEvent(go);
        CHECK(gone(LONG_WAIT) && calls == 1, "%s%s: %ld calls, the DLL stays", what, after, calls);
        new_env(); one(0);   /* the only thread is through */
        CHECK(!there(), "%s%s: still loaded", what, after);
    }
}
static void waited_for_in_attach(const char *after)
{
    static const char *const whats[] = { "for its own DLL", "for a DLL loaded before", "for a DLL that has freed itself" };
    LONG (NTAPI *reg)(ULONG, void *, void *, void **) = (LONG (NTAPI *)(ULONG, void *, void *, void **))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrRegisterDllNotification");
    LONG (NTAPI *unreg)(void *) = (LONG (NTAPI *)(void *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnregisterDllNotification");
    char f[MAX_PATH + 20], f2[MAX_PATH + 20]; snprintf(f, sizeof f, "%s\\pd_race.dll", dir); snprintf(f2, sizeof f2, "%s\\pd_other.dll", dir);
    CopyFileA(f, f2, FALSE);
    for (attach_kind = 3; attach_kind < 6; attach_kind++) {
        const char *what = whats[attach_kind - 3];
        void *k = NULL;
        if (attach_kind == 4) race_dll();
        ResetEvent(go); ResetEvent(inside); ResetEvent(detached);
        calls = attach_ran = 0; in_detach = NULL; free_after = NULL;
        reg(0, (void *)on_load, NULL, &k);
        HMODULE h = LoadLibraryA(attach_kind == 4 ? f2 : f);
        unreg(k);
        CHECK(h, "%s%s: %lu", what, after, GetLastError());
        CHECK(attach_ran && calls == 2, "DllMain waits for the second callback, %s%s: %ld calls", what, after, calls);
        new_env(); one(0);   /* the only thread is through */
        if (attach_kind == 5) CHECK(!there() && !gone(0), "%s%s: loaded %d, DETACH %d", what, after, there(), gone(0));   /* freed in its own load: no DETACH (RUN24 u.dll.free_in_*) */
        else {
            if (attach_kind == 4) { *(void (**)(int, DWORD))(void *)GetProcAddress(h, "l2_note") = NULL; CHECK(FreeLibrary(h), "%lu", GetLastError()); }
            free_it(what, FALSE);
        }
    }
    DeleteFileA(f2);
}
static void submitted_behind_the_lock(void)   /* PLX-4, PLD-3: with an import cycle, too, the submit takes the reference (sweep353 race.library.*) */
{
    HANDLE e[2] = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL) };
    race_dll();
    PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
    SetThreadpoolCallbackLibrary(&env, NULL);
    PTP_WORK first = CreateThreadpoolWork(work_cb, NULL, &env);
    SubmitThreadpoolWork(first);
    ARRIVES(inside);
    HANDLE t = CreateThread(NULL, 0, holds_lock, e, 0, NULL);
    CHECK(ARRIVES(e[0]), "the loader lock");
    SubmitThreadpoolWork(w);
    SetEvent(e[1]); ARRIVES(t); CloseHandle(t);
    CHECK(FreeLibrary(raced), "%lu", GetLastError());
    const BOOL went = !there();
    SetEvent(go);
    WaitForThreadpoolWorkCallbacks(first, FALSE); WaitForThreadpoolWorkCallbacks(w, FALSE);
    CHECK(!went && calls == 2, "submitted behind the loader lock: %ld calls, the DLL was %s", calls, went ? "gone" : "there");
    CHECK(gone(LONG_WAIT), "submitted behind the loader lock: the DLL stays");
    CloseThreadpoolWork(w); CloseThreadpoolWork(first);
    CloseHandle(e[0]); CloseHandle(e[1]);
}
static void events(void)
{
    go = CreateEventA(NULL, TRUE, FALSE, NULL); inside = CreateEventA(NULL, FALSE, FALSE, NULL); detached = CreateEventA(NULL, TRUE, FALSE, NULL);
    ran = CreateEventA(NULL, FALSE, FALSE, NULL);
    new_pool();
}
static void library(void)
{
    events();
    runs("");
    for (int cancel = 0; cancel < 2; cancel++) {   /* queued behind another one, twice; then cancelled */
        race_dll();
        PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
        SetThreadpoolCallbackLibrary(&env, NULL);
        PTP_WORK first = CreateThreadpoolWork(work_cb, NULL, &env);
        SubmitThreadpoolWork(first);
        ARRIVES(inside);
        SubmitThreadpoolWork(w); SubmitThreadpoolWork(w);
        free_it("queued", TRUE);
        if (cancel) { WaitForThreadpoolWorkCallbacks(w, TRUE); CHECK(gone(0), "cancelled: the DLL stays"); }
        SetEvent(go);
        CHECK(gone(LONG_WAIT), "queued, cancel %d: the DLL stays", cancel);
        WaitForThreadpoolWorkCallbacks(first, FALSE); WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(calls == (cancel ? 1 : 3), "queued, cancel %d: %ld calls", cancel, calls);
        calls = 0;
        SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(!calls, "work for a DLL that is gone");
        CloseThreadpoolWork(w); CloseThreadpoolWork(first);
    }
    for (int kind = 0; kind < 3; kind++) {   /* hold nothing */
        static const char *const whats[] = { "a work object", "a queued timer callback", "a queued wait callback" };
        race_dll();
        HANDLE e = CreateEventA(NULL, FALSE, TRUE, NULL);
        PTP_WORK w = kind == 0 ? CreateThreadpoolWork(work_cb, NULL, &env) : NULL;
        PTP_TIMER t = kind == 1 ? CreateThreadpoolTimer(timer_cb, NULL, &env) : NULL;
        PTP_WAIT a = kind == 2 ? CreateThreadpoolWait(wait_cb, NULL, &env) : NULL;
        SetThreadpoolCallbackLibrary(&env, NULL);
        TrySubmitThreadpoolCallback(simple_cb, NULL, &env);
        ARRIVES(inside);   /* the only thread is busy */
        if (t) SetThreadpoolTimer(t, &now_ft, 0, 0);
        if (a) SetThreadpoolWait(a, e, NULL);
        if (kind) Sleep(60);   /* (queued by now; if not, it comes for a DLL that is gone as well) */
        free_it(whats[kind], FALSE);
        SetEvent(go);
        if (t) { WaitForThreadpoolTimerCallbacks(t, FALSE); CloseThreadpoolTimer(t); }
        if (a) { WaitForThreadpoolWaitCallbacks(a, FALSE); CloseThreadpoolWait(a); }
        if (w) CloseThreadpoolWork(w);
        w = CreateThreadpoolWork(c_work, NULL, &env); SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w);   /* all before it is through */
        CHECK(calls == 1, "%s: called after its DLL has gone (%ld)", whats[kind], calls);
        CloseHandle(e);
    }
    {   /* submitted while another thread is in a DllMain: the loader lock is not free */
        race_dll();
        attaching = CreateEventA(NULL, FALSE, FALSE, NULL); attach_go = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_POOL old = pool; new_pool(); SetThreadpoolCallbackLibrary(&env, raced);
        PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
        SetThreadpoolCallbackLibrary(&env, NULL);
        TrySubmitThreadpoolCallback(simple_cb, NULL, &env);   /* starts the thread */
        CHECK(ARRIVES(attaching), "no DLL_THREAD_ATTACH");
        SubmitThreadpoolWork(w);
        SetEvent(attach_go);
        ARRIVES(inside);
        attach_go = NULL;
        free_it("submitted during a DllMain", TRUE);
        SetEvent(go);
        CHECK(gone(LONG_WAIT) && loaded_at_end == 1, "submitted during a DllMain: %d", loaded_at_end);
        WaitForThreadpoolWorkCallbacks(w, FALSE); CloseThreadpoolWork(w);
        CloseThreadpool(pool); pool = old;
    }
    queued_simple();
    unloaded(1);
    unloaded(0);
    started_in_attach("");
    waited_for_in_attach("");
    HMODULE cyc = LoadLibraryA("unload_cyc_a.dll");   /* DLLs that import each other: from now on references change under the loader lock */
    CHECK(cyc, "%lu", GetLastError());
    runs(" with an import cycle");
    submitted_behind_the_lock();
    started_in_attach(" with an import cycle");
    waited_for_in_attach(" with an import cycle");
    FreeLibrary(cyc);
}
static PTP_TIMER timer;
static PTP_WORK work;
static void stops_timer(void) { SetThreadpoolTimer(timer, NULL, 0, 0); SetEvent(go); WaitForThreadpoolTimerCallbacks(timer, FALSE); }
static void waits_work(void) { WaitForThreadpoolWorkCallbacks(work, FALSE); }
static PTP_WORK late;
static void submits(void) { late = CreateThreadpoolWork(work_cb, NULL, &env); SubmitThreadpoolWork(late); }
static void CALLBACK slow_final_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; Sleep(30); InterlockedIncrement(&finals); }
static void after_the_wait(void)   /* LD3-4: who has waited for the callback gives the last reference back itself; the finalization callback comes after the wait */
{
    final_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int final = 0; final < 2; final++) {
        race_dll();
        if (final) env.FinalizationCallback = final_cb;
        PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
        SetEvent(go);
        SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(finals == 0, "after the wait: %ld finalization callbacks", finals);
        SetEvent(final_go);
        CHECK(!final || ARRIVES(ran), "no finalization callback");
        CHECK(finals == final, "%ld finalization callbacks", finals);
        ResetEvent(final_go);
        CloseThreadpoolWork(w);
        free_it("after the wait", FALSE);
        CHECK(gone(0) && detach_tid == GetCurrentThreadId(), "after the wait: DETACH in thread %lu", detach_tid);
    }
    CloseHandle(final_go); final_go = NULL;
    new_env();
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
    SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    env.FinalizationCallback = slow_final_cb; finals = 0;
    SubmitThreadpoolWork(CreateThreadpoolWork(work_cb, NULL, &env));
    CloseThreadpoolCleanupGroupMembers(g, FALSE, NULL);
    CHECK(finals == 1, "after the close of its group: %ld finalization callbacks", finals);
    CloseThreadpoolCleanupGroup(g);
}
static void lock_taken_at_the_end(void)   /* PLW-3: with an import cycle, the callback cannot find out whether it holds the last reference */
{
    HANDLE e[2] = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL) };
    race_dll();
    env.FinalizationCallback = final_cb; final_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
    SubmitThreadpoolWork(w);
    ARRIVES(inside);
    HANDLE t = CreateThread(NULL, 0, holds_lock, e, 0, NULL);
    CHECK(ARRIVES(e[0]), "the loader lock");
    SetEvent(go);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CHECK(finals == 0, "the loader lock is taken: %ld finalization callbacks after the wait", finals);
    SetEvent(final_go);
    CHECK(ARRIVES(ran) && finals == 1, "the loader lock is taken: %ld finalization callbacks", finals);
    SetEvent(e[1]); ARRIVES(t); CloseHandle(t);
    CHECK(FreeLibrary(raced) && gone(LONG_WAIT), "the loader lock was taken: the DLL stays");
    CloseThreadpoolWork(w);
    new_env(); one(0);   /* the only thread is through */
    CHECK(finals == 1, "the loader lock was taken: %ld finalization callbacks", finals);
    CloseHandle(final_go); final_go = NULL;
    CloseHandle(e[0]); CloseHandle(e[1]);
}
static void detach(void)
{
    events();
    {   /* LD3-1: DETACH holds the loader lock and waits for a queued callback */
        race_dll();
        timer = CreateThreadpoolTimer(timer_cb, NULL, &env);
        SetThreadpoolCallbackLibrary(&env, NULL);
        PTP_WORK first = CreateThreadpoolWork(work_cb, NULL, &env);
        SubmitThreadpoolWork(first);
        ARRIVES(inside);
        SetThreadpoolTimer(timer, &now_ft, 0, 0);   /* (a periodic one would be taken out of the queue: nothing to wait for) */
        Sleep(60);
        in_detach = stops_timer;
        free_it("DETACH stops the timer", FALSE);
        WaitForThreadpoolWorkCallbacks(first, FALSE);
        CHECK(calls == 1, "DETACH stops the timer: %ld", calls);
        CloseThreadpoolTimer(timer); CloseThreadpoolWork(first);
    }
    for (int final = 0; final < 2; final++) {   /* LD3-9: DETACH waits for the callback that held the last reference */
        race_dll();
        if (final) env.FinalizationCallback = final_cb;
        work = CreateThreadpoolWork(work_cb, NULL, &env);
        in_detach = waits_work;
        SubmitThreadpoolWork(work);
        ARRIVES(inside);
        free_it("DETACH waits for the callback", TRUE);
        SetEvent(go);
        CHECK(gone(LONG_WAIT) && loaded_at_end == 1 && detach_tid == call_tid, "DETACH waits for the callback: %d, %lu, %lu", loaded_at_end, detach_tid, call_tid);
        if (final) CHECK(ARRIVES(ran) && finals == 1 && final_after_detach, "the finalization callback: %ld, after DETACH %ld", finals, final_after_detach);
        CloseThreadpoolWork(work);
    }
    for (int simple = 0; simple < 2; simple++) {   /* LD3-3: FreeLibraryWhenCallbackReturns gives the last reference of the program back */
        race_dll();
        env.FinalizationCallback = final_cb;
        free_after = raced;
        SetEvent(go);
        if (simple) TrySubmitThreadpoolCallback(simple_cb, NULL, &env);
        else { PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env); SubmitThreadpoolWork(w); CloseThreadpoolWork(w); }
        CHECK(ARRIVES(ran) && finals == 1 && final_after_detach, "FreeLibraryWhenCallbackReturns, %d: finalization %ld, after DETACH %ld", simple, finals, final_after_detach);
    }
    after_the_wait();
    {   /* work that DETACH submits for its own DLL does not run */
        race_dll();
        PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
        in_detach = submits;
        SubmitThreadpoolWork(w);
        ARRIVES(inside);
        free_it("DETACH submits work", TRUE);
        SetEvent(go);
        CHECK(gone(LONG_WAIT), "DETACH submits work: no DETACH");
        WaitForThreadpoolWorkCallbacks(late, FALSE);
        CHECK(calls == 1, "DETACH submits work: %ld calls", calls);
        CloseThreadpoolWork(w); CloseThreadpoolWork(late);
    }
    HMODULE cyc = LoadLibraryA("unload_cyc_a.dll");
    CHECK(cyc, "%lu", GetLastError());
    after_the_wait();   /* PLX-3: with an import cycle */
    lock_taken_at_the_end();
    FreeLibrary(cyc);
}

/* ---- ends ---- */
static const char *const ends[] = { "ExitThread", "FreeLibraryAndExitThread", "RtlExitUserThread", "wait_thread", "apc", "NtTerminateThread", "Let go, NtTerminateThread", "work item, NtTerminateThread" };
static HANDLE worker;
static void end_it(const char *how)
{
    void (NTAPI *rtl)(ULONG) = (void (NTAPI *)(ULONG))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlExitUserThread");
    if (!strncmp(how, "Free", 4)) { HMODULE m; GetModuleHandleExA(4, (LPCSTR)(void *)end_it, &m); FreeLibraryAndExitThread(m, 7); }
    if (!strncmp(how, "Rtl", 3)) rtl(7);
    if (strstr(how, "NtTerminateThread")) ((LONG (NTAPI *)(HANDLE, LONG))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTerminateThread"))((HANDLE)(LONG_PTR)-2, 7);
    ExitThread(7);
}
static DWORD WINAPI e_item(void *how) { end_it(how); return 0; }
static void CALLBACK e_wait(void *how, BOOLEAN f) { (void)f; end_it(how); }
static DWORD WINAPI e_tells(void *c) { (void)c; DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &worker, 0, FALSE, DUPLICATE_SAME_ACCESS); SetEvent(ran); return 0; }
static void CALLBACK e_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; e_tells(c); }
static void CALLBACK e_direct(PTP_CALLBACK_INSTANCE i, void *how) { (void)i; end_it(how); }
static DWORD WINAPI e_tells_first(void *how) { e_tells(how); end_it(how); return 0; }
static void CALLBACK e_lets_go(PTP_CALLBACK_INSTANCE i, void *how) { DisassociateCurrentThreadFromCallback(i); end_it(how); }
static void CALLBACK e_apc(ULONG_PTR how) { end_it((const char *)how); }
static int child(const char *how)
{
    HANDLE r;
    ran = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!strcmp(how, "wait_thread")) { RegisterWaitForSingleObject(&r, CreateEventA(NULL, FALSE, TRUE, NULL), e_wait, (void *)how, INFINITE, WT_EXECUTEINWAITTHREAD); }
    else if (!strcmp(how, "apc")) { QueueUserWorkItem(e_tells, NULL, 0); ARRIVES(ran); Sleep(50); QueueUserAPC(e_apc, worker, (ULONG_PTR)how); }
    else if (!strncmp(how, "Let go", 6)) TrySubmitThreadpoolCallback(e_lets_go, (void *)how, NULL);
    else if (!strncmp(how, "Nt", 2)) TrySubmitThreadpoolCallback(e_direct, (void *)how, NULL);
    else if (!strncmp(how, "work item", 9)) {   /* not recorded: the thread ends, the process goes on, as before */
        DWORD code = 0;
        QueueUserWorkItem(e_tells_first, (void *)how, 0);
        return ARRIVES(ran) && ARRIVES(worker) && GetExitCodeThread(worker, &code) && code == 7 ? 27 : 2;
    } else QueueUserWorkItem(e_item, (void *)how, 0);
    Sleep(2000);
    return 1;
}
static void test_ends(const char *exe)
{
    for (int i = 0; i < 8; i++) {
        char cmd[MAX_PATH + 40]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        snprintf(cmd, sizeof cmd, "\"%s\" child \"%s\"", exe, ends[i]);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess: %lu", GetLastError()); return; }
        CHECK(ARRIVES(pi.hProcess) && GetExitCodeProcess(pi.hProcess, &code) && code == (i < 5 ? 0xC000071C : i < 7 ? 0xC0000409 : 27), "%s: the process ended with %lX", ends[i], code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    for (int n = 0; n < 4; n++) {   /* a thread of the program's own ends as before */
        const int i = n < 3 ? n : 5;
        HANDLE t = CreateThread(NULL, 0, e_item, (void *)ends[i], 0, NULL); DWORD code = 0;
        CHECK(ARRIVES(t) && GetExitCodeThread(t, &code) && code == 7, "%s: %lu", ends[i], code);
        CloseHandle(t);
    }
    /* and a thread that the pool ends itself */
    ran = CreateEventA(NULL, FALSE, FALSE, NULL);
    new_pool();
    TrySubmitThreadpoolCallback(e_simple, NULL, &env);
    ARRIVES(ran);
    CloseThreadpool(pool);
    CHECK(ARRIVES(worker), "the thread of a closed pool goes on");
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "child")) return child(argv[2]);
    char tmp[MAX_PATH]; GetTempPathA(sizeof tmp, tmp);
    snprintf(dir, sizeof dir, "%.200spd%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    if (!strcmp(what, "context")) context();
    else if (!strcmp(what, "library")) library();
    else if (!strcmp(what, "detach")) detach();
    else if (!strcmp(what, "ends")) test_ends(argv[0]);
    else { printf("FAIL: which group?\n"); return 2; }
    char f[MAX_PATH + 20]; snprintf(f, sizeof f, "%s\\pd_race.dll", dir); DeleteFileA(f); RemoveDirectoryA(dir);
    printf(fails ? "POOL DLL %s: %ld failed\n" : "POOL DLL %s OK\n", what, fails);
    return fails != 0;
}
