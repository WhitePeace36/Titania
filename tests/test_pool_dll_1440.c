/*
 * What a callback of the thread pool runs with (src/threadpool.cpp). One run per group:
 *
 *  - context (BRK-1): the activation context of the callback environment, else none (what Windows has for a callback queued while a
 *    context is active is question W3 and not checked). Bug: a thread of the pool kept the context of the thread that had
 *    caused its start, for every later callback; the context was never freed, the one of the environment ignored.
 *  - library (LOAD-4; recorded: sweep353 race.library.*): with SetThreadpoolCallbackLibrary a callback that is queued or runs holds
 *    the DLL; an object, a timer or a wait does not, and is not called any more once the DLL is gone.
 *  - detach (LD3-1, 3, 4, 9; recorded: sweep393 pool.*, sweep353 race.order.*): FreeLibrary returns at once, DLL_PROCESS_DETACH runs in
 *    the pool's thread, after the callback and after its waiters are woken, before the finalization callback. Run with
 *    TITANIA_TEST_TP_REAP=1: a thread of the pool stays 200 ms where the waiters are woken.
 *  - ends (POOL-1; recorded: sweep197, 198, 201, 393): ExitThread, FreeLibraryAndExitThread and RtlExitUserThread in a thread of the
 *    pool end the process with C000071C. Bug: the thread ended, waits for its callback hung.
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
static LONG nseen;
static void look(void)
{
    ULONG_PTR k;
    HANDLE h = (HANDLE)1;
    CHECK(GetCurrentActCtx(&h), "%lu", GetLastError());
    if (h) ReleaseActCtx(h);
    seen[nseen++ & 7] = h;
    if (leave) { CHECK(ActivateActCtx(leave, &k), "%lu", GetLastError()); leave = NULL; }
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
    if (kind == 5) { RegisterWaitForSingleObject(&r, ev, c_registered, NULL, INFINITE, WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE); ARRIVES(ran); SetEvent(ran); UnregisterWaitEx(r, INVALID_HANDLE_VALUE); }
    CHECK(ARRIVES(ran), "kind %d: no callback", kind);
    CloseHandle(ev);
    return seen[0];
}
static void context(void)
{
    static const char *const kn[] = { "work", "simple", "timer", "wait", "QueueUserWorkItem", "wait thread" };
    ULONG_PTR k;
    HANDLE a = new_context("a.manifest"), b = new_context("b.manifest");
    ran = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 6; i++) {
        new_pool();
        CHECK(ActivateActCtx(a, &k), "%lu", GetLastError());
        one(i);   /* starts the thread */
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
        CHECK(DeactivateActCtx(0, k), "%lu", GetLastError());
        if (i < 4) {
            env.ActivationContext = b;
            CHECK(one(i) == b, "%s: %p, not the context of its environment (%p)", kn[i], seen[0], b);
            leave = a;
            CHECK(one(i) == b, "%s: %p, not the context of its environment (%p)", kn[i], seen[0], b);
            env.ActivationContext = (void *)(LONG_PTR)-1;   /* TpSetCallbackNoActivationContext */
            CHECK(one(i) == NULL, "%s: %p after a callback with a context", kn[i], seen[0]);
            env.ActivationContext = NULL;
        }
        leave = a;
        one(i);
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
static void CALLBACK final_cb(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; final_after_detach = WaitForSingleObject(detached, 0) == WAIT_OBJECT_0; InterlockedIncrement(&finals); SetEvent(ran); }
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
    HMODULE cyc = LoadLibraryA("unload_cyc_a.dll");   /* DLLs that import each other: from now on references change under the loader lock */
    CHECK(cyc, "%lu", GetLastError());
    runs(" with an import cycle");
    FreeLibrary(cyc);
}
static PTP_TIMER timer;
static PTP_WORK work;
static void stops_timer(void) { SetThreadpoolTimer(timer, NULL, 0, 0); SetEvent(go); WaitForThreadpoolTimerCallbacks(timer, FALSE); }
static void waits_work(void) { WaitForThreadpoolWorkCallbacks(work, FALSE); }
static PTP_WORK late;
static void submits(void) { late = CreateThreadpoolWork(work_cb, NULL, &env); SubmitThreadpoolWork(late); }
static void detach(void)
{
    events();
    {   /* LD3-1: DETACH holds the loader lock and waits for a queued callback */
        race_dll();
        timer = CreateThreadpoolTimer(timer_cb, NULL, &env);
        SetThreadpoolCallbackLibrary(&env, NULL);
        TrySubmitThreadpoolCallback(simple_cb, NULL, &env);
        ARRIVES(inside);
        SetThreadpoolTimer(timer, &now_ft, 1, 0);
        Sleep(60);
        in_detach = stops_timer;
        free_it("DETACH stops the timer", FALSE);
        CHECK(calls == 1, "DETACH stops the timer: %ld", calls);
        CloseThreadpoolTimer(timer);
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
    {   /* LD3-4: who has waited for the callback gives the last reference back itself */
        race_dll();
        PTP_WORK w = CreateThreadpoolWork(work_cb, NULL, &env);
        SetEvent(go);
        SubmitThreadpoolWork(w); WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
        free_it("after the wait", FALSE);
        CHECK(gone(0) && detach_tid == GetCurrentThreadId(), "after the wait: DETACH in thread %lu", detach_tid);
    }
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
}

/* ---- ends ---- */
static const char *const ends[] = { "ExitThread", "FreeLibraryAndExitThread", "RtlExitUserThread", "wait_thread", "apc" };
static HANDLE worker;
static void end_it(const char *how)
{
    void (NTAPI *rtl)(ULONG) = (void (NTAPI *)(ULONG))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlExitUserThread");
    if (!strncmp(how, "Free", 4)) { HMODULE m; GetModuleHandleExA(4, (LPCSTR)(void *)end_it, &m); FreeLibraryAndExitThread(m, 7); }
    if (!strncmp(how, "Rtl", 3)) rtl(7);
    ExitThread(7);
}
static DWORD WINAPI e_item(void *how) { end_it(how); return 0; }
static void CALLBACK e_wait(void *how, BOOLEAN f) { (void)f; end_it(how); }
static DWORD WINAPI e_tells(void *c) { (void)c; DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &worker, 0, FALSE, DUPLICATE_SAME_ACCESS); SetEvent(ran); return 0; }
static void CALLBACK e_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; e_tells(c); }
static void CALLBACK e_apc(ULONG_PTR how) { end_it((const char *)how); }
static int child(const char *how)
{
    HANDLE r;
    ran = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!strcmp(how, "wait_thread")) { RegisterWaitForSingleObject(&r, CreateEventA(NULL, FALSE, TRUE, NULL), e_wait, (void *)how, INFINITE, WT_EXECUTEINWAITTHREAD); }
    else if (!strcmp(how, "apc")) { QueueUserWorkItem(e_tells, NULL, 0); ARRIVES(ran); Sleep(50); QueueUserAPC(e_apc, worker, (ULONG_PTR)how); }
    else QueueUserWorkItem(e_item, (void *)how, 0);
    Sleep(2000);
    return 1;
}
static void test_ends(const char *exe)
{
    for (int i = 0; i < 5; i++) {
        char cmd[MAX_PATH + 40]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 0;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        snprintf(cmd, sizeof cmd, "\"%s\" child %s", exe, ends[i]);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess: %lu", GetLastError()); return; }
        CHECK(ARRIVES(pi.hProcess) && GetExitCodeProcess(pi.hProcess, &code) && code == 0xC000071C, "%s: the process ended with %lX", ends[i], code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    for (int i = 0; i < 3; i++) {   /* a thread of the program's own ends as before */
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
