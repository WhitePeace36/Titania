/* Regression test for Hunt 68 P1:
 *   1. H68-DLK-05 (src/threadpool.cpp: run_counted):
 *      - Pooled heap-owned cb_run_state (no stack &cus/&df in UnwindUndo cb_undo or tp_disassoc_head)
 *      - Burst of DisassociateCurrentThreadFromCallback + cleanup group waits
 *      - Same-thread fiber switch + DisassociateCurrentThreadFromCallback + WaitForThreadpoolWorkCallbacks
 *      - DeleteFiber on suspended callback fiber + ExitThread (at_end=true cb_undo safety)
 *      - Direct ExitThread and cross-thread TerminateThread inside threadpool callbacks
 *   2. H68-PRF-02 remaining (src/orpc.cpp: O(1) lock-free per-thread/per-fiber ComCallNode stack):
 *      - Outside-call RPC_E_CALL_COMPLETE parity (preserving *out sentinel)
 *      - Concurrent 4-thread cross-process MTA ORPC stress (400 calls) with CoGetCallContext,
 *        QueryBlanket, CoImpersonateClient, CoRevertToSelf, sibling-fiber switch visibility,
 *        auto-revert on return, and SEH unwind inside server method
 *      - STA server sibling-fiber call context & auto-revert + clean post-call RPC_E_CALL_COMPLETE
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* =========================================================================
 * Helper: run callback on a temporary sibling fiber on the same OS thread
 * ========================================================================= */
typedef struct {
    void *main_fib;
    void (*fn)(void *);
    void *arg;
} SibFiberArg;

static VOID CALLBACK sib_fiber_entry(PVOID p)
{
    SibFiberArg *a = (SibFiberArg *)p;
    a->fn(a->arg);
    SwitchToFiber(a->main_fib);
}

static void run_on_sibling_fiber(void (*fn)(void *), void *arg)
{
    int converted = 0;
    void *main_fib = NULL;
    if (IsThreadAFiber()) {
        main_fib = GetCurrentFiber();
    } else {
        main_fib = ConvertThreadToFiber(NULL);
        converted = 1;
    }
    if (!main_fib) return;
    SibFiberArg sfa = { main_fib, fn, arg };
    void *sib = CreateFiber(0, sib_fiber_entry, &sfa);
    if (sib) {
        SwitchToFiber(sib);
        DeleteFiber(sib);
    }
    if (converted) ConvertFiberToThread();
}

/* =========================================================================
 * Part 1: H68-DLK-05 (src/threadpool.cpp run_counted)
 * ========================================================================= */
typedef struct {
    volatile LONG ran;
    HANDLE ev_last;
    LONG target;
} BurstCtx;

static VOID CALLBACK tp_burst_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    BurstCtx *b = (BurstCtx *)ctx;
    DisassociateCurrentThreadFromCallback(inst);
    CallbackMayRunLong(inst);
    if (InterlockedIncrement(&b->ran) == b->target)
        SetEventWhenCallbackReturns(inst, b->ev_last);
}

typedef struct {
    PTP_WORK work;
    HANDLE ev_disassoc_done;
    int wait_returned;
} TpSibCtx;

static void tp_sib_wait_fn(void *p)
{
    TpSibCtx *c = (TpSibCtx *)p;
    WaitForThreadpoolWorkCallbacks(c->work, FALSE);
    c->wait_returned = 1;
}

static VOID CALLBACK tp_fiber_disassoc_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    TpSibCtx *c = (TpSibCtx *)ctx;
    c->work = work;
    DisassociateCurrentThreadFromCallback(inst);
    run_on_sibling_fiber(tp_sib_wait_fn, c);
    SetEvent(c->ev_disassoc_done);
}

typedef struct {
    void *orig_fib;
    HANDLE ev_deleted;
} DelFibArg;

typedef LONG (WINAPI *pfn_NtTerminateThread)(HANDLE, LONG);
static void terminate_self_thread(LONG code)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_NtTerminateThread fn = ntdll ? (pfn_NtTerminateThread)(void *)GetProcAddress(ntdll, "NtTerminateThread") : NULL;
    if (fn) fn(NULL, code);
    ExitThread((DWORD)code);
}

static VOID CALLBACK tp_delete_orig_fib_entry(PVOID p)
{
    DelFibArg *a = (DelFibArg *)p;
    HANDLE ev = a->ev_deleted;
    DeleteFiber(a->orig_fib);
    HeapFree(GetProcessHeap(), 0, a);
    SetEvent(ev);
    terminate_self_thread(0);
}

static VOID CALLBACK tp_delete_fiber_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    HANDLE ev_deleted = (HANDLE)ctx;
    DisassociateCurrentThreadFromCallback(inst);
    void *orig = ConvertThreadToFiber(NULL);
    if (!orig) { SetEvent(ev_deleted); terminate_self_thread(0); }
    DelFibArg *a = (DelFibArg *)HeapAlloc(GetProcessHeap(), 0, sizeof(*a));
    a->orig_fib = orig;
    a->ev_deleted = ev_deleted;
    void *sib = CreateFiber(0, tp_delete_orig_fib_entry, a);
    if (!sib) { ConvertFiberToThread(); HeapFree(GetProcessHeap(), 0, a); SetEvent(ev_deleted); terminate_self_thread(0); }
    SwitchToFiber(sib);
    /* Never reached: sib deletes orig and exits the thread. */
}

static VOID CALLBACK tp_exit_thread_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    HANDLE ev = (HANDLE)ctx;
    DisassociateCurrentThreadFromCallback(inst);
    SetEvent(ev);
    terminate_self_thread(0);
}

static VOID CALLBACK tp_raw_exit_child_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    DisassociateCurrentThreadFromCallback(inst);
    ExitThread(0);
}

static int run_child_tp_exit(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    if (!pool) return 81;
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    PTP_WORK w = CreateThreadpoolWork(tp_raw_exit_child_cb, NULL, &env);
    if (!w) return 82;
    SubmitThreadpoolWork(w);
    Sleep(5000);
    return 83;
}

typedef struct {
    HANDLE ev_in;
    HANDLE ev_never;
    HANDLE thr_handle;
} TermCbCtx;

static VOID CALLBACK tp_term_target_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    TermCbCtx *t = (TermCbCtx *)ctx;
    DisassociateCurrentThreadFromCallback(inst);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &t->thr_handle,
                    THREAD_TERMINATE | SYNCHRONIZE, FALSE, 0);
    SetEvent(t->ev_in);
    WaitForSingleObject(t->ev_never, INFINITE);
}

static VOID CALLBACK tp_ping_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    SetEvent((HANDLE)ctx);
}

static void inner_longjmp_disassoc(PTP_CALLBACK_INSTANCE inst, jmp_buf *jb)
{
    DisassociateCurrentThreadFromCallback(inst);
    longjmp(*jb, 42);
}

static VOID CALLBACK tp_longjmp_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    jmp_buf jb;
    if (setjmp(jb) == 0) {
        inner_longjmp_disassoc(inst, &jb);
    }
    SetEvent((HANDLE)ctx);
}

static void test_h68_dlk05_threadpool(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (!pool) return;
    SetThreadpoolThreadMaximum(pool, 4);
    SetThreadpoolThreadMinimum(pool, 2);

    /* 1a: Burst of 400 disassociated callbacks in a cleanup group */
    {
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        CHECK(grp != NULL, "CreateThreadpoolCleanupGroup (1a)");
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);

        BurstCtx b = { 0, CreateEventA(NULL, TRUE, FALSE, NULL), 400 };
        PTP_WORK w = CreateThreadpoolWork(tp_burst_cb, &b, &env);
        CHECK(w != NULL, "CreateThreadpoolWork (1a)");
        for (int i = 0; i < 400; i++) SubmitThreadpoolWork(w);
        DWORD wr = WaitForSingleObject(b.ev_last, 10000);
        CHECK(wr == WAIT_OBJECT_0, "1a burst completed (wr=%lu ran=%ld)", (unsigned long)wr, (long)b.ran);
        CloseThreadpoolCleanupGroupMembers(grp, FALSE, NULL);
        CloseThreadpoolCleanupGroup(grp);
        DestroyThreadpoolEnvironment(&env);
        CloseHandle(b.ev_last);
        CHECK(b.ran == 400, "1a ran=%ld want 400", (long)b.ran);
    }

    /* 1b: Same-thread sibling fiber calls WaitForThreadpoolWorkCallbacks after Disassociate */
    {
        PTP_CLEANUP_GROUP grp = CreateThreadpoolCleanupGroup();
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        SetThreadpoolCallbackCleanupGroup(&env, grp, NULL);

        TpSibCtx sc = { NULL, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        PTP_WORK w = CreateThreadpoolWork(tp_fiber_disassoc_cb, &sc, &env);
        CHECK(w != NULL, "CreateThreadpoolWork (1b)");
        SubmitThreadpoolWork(w);
        DWORD wr = WaitForSingleObject(sc.ev_disassoc_done, 5000);
        CHECK(wr == WAIT_OBJECT_0 && sc.wait_returned == 1,
              "1b fiber disassoc wait (wr=%lu ret=%d)", (unsigned long)wr, sc.wait_returned);
        CloseThreadpoolCleanupGroupMembers(grp, FALSE, NULL);
        CloseThreadpoolCleanupGroup(grp);
        DestroyThreadpoolEnvironment(&env);
        CloseHandle(sc.ev_disassoc_done);
    }

    /* 1c: DeleteFiber on suspended callback fiber + ExitThread (at_end=true cb_undo) */
    {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WORK w = CreateThreadpoolWork(tp_delete_fiber_cb, ev, &env);
        SubmitThreadpoolWork(w);
        DWORD wr = WaitForSingleObject(ev, 5000);
        CHECK(wr == WAIT_OBJECT_0, "1c DeleteFiber+ExitThread in callback (wr=%lu)", (unsigned long)wr);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
        CloseHandle(ev);
        DestroyThreadpoolEnvironment(&env);
    }

    /* 1d: Direct ExitThread + cross-thread TerminateThread inside callback */
    {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);

        HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WORK w1 = CreateThreadpoolWork(tp_exit_thread_cb, ev1, &env);
        SubmitThreadpoolWork(w1);
        CHECK(WaitForSingleObject(ev1, 5000) == WAIT_OBJECT_0, "1d ExitThread callback");
        WaitForThreadpoolWorkCallbacks(w1, FALSE);
        CloseThreadpoolWork(w1);
        CloseHandle(ev1);

        TermCbCtx tc = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
        PTP_WORK w2 = CreateThreadpoolWork(tp_term_target_cb, &tc, &env);
        SubmitThreadpoolWork(w2);
        CHECK(WaitForSingleObject(tc.ev_in, 5000) == WAIT_OBJECT_0, "1d TerminateThread target entered");
        if (tc.thr_handle) {
            HMODULE ntdll = GetModuleHandleA("ntdll.dll");
            pfn_NtTerminateThread nt_term = ntdll ? (pfn_NtTerminateThread)(void *)GetProcAddress(ntdll, "NtTerminateThread") : NULL;
            CHECK(nt_term != NULL && nt_term(tc.thr_handle, 0x1440) == 0, "1d NtTerminateThread");
            CHECK(WaitForSingleObject(tc.thr_handle, 5000) == WAIT_OBJECT_0, "1d terminated worker exited");
            CloseHandle(tc.thr_handle);
        }
        WaitForThreadpoolWorkCallbacks(w2, FALSE);
        CloseThreadpoolWork(w2);
        CloseHandle(tc.ev_in);
        CloseHandle(tc.ev_never);

        /* 1e: longjmp inside callback after Disassociate + verify pool still healthy */
        HANDLE ev_lj = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WORK w_lj = CreateThreadpoolWork(tp_longjmp_cb, ev_lj, &env);
        SubmitThreadpoolWork(w_lj);
        CHECK(WaitForSingleObject(ev_lj, 5000) == WAIT_OBJECT_0, "1e longjmp after disassoc");
        WaitForThreadpoolWorkCallbacks(w_lj, FALSE);
        CloseThreadpoolWork(w_lj);
        CloseHandle(ev_lj);

        HANDLE ev_ping = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WORK w_ping = CreateThreadpoolWork(tp_ping_cb, ev_ping, &env);
        SubmitThreadpoolWork(w_ping);
        CHECK(WaitForSingleObject(ev_ping, 5000) == WAIT_OBJECT_0, "1e pool still healthy after unwinds");
        WaitForThreadpoolWorkCallbacks(w_ping, FALSE);
        CloseThreadpoolWork(w_ping);
        CloseHandle(ev_ping);

        /* 1f: Child ExitThread in TP worker raises Win11 STATUS_INVALID_THREADPOOL_CALLBACK (0xC000071C) cleanly */
        {
            char self[MAX_PATH], cmd[MAX_PATH + 32];
            GetModuleFileNameA(NULL, self, MAX_PATH);
            snprintf(cmd, sizeof cmd, "\"%s\" --child-tp-exit", self);
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            memset(&pi, 0, sizeof pi);
            si.cb = sizeof si;
            BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "1f spawn --child-tp-exit");
            if (ok) {
                DWORD pwr = WaitForSingleObject(pi.hProcess, 5000);
                DWORD ec = 0;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(pwr == WAIT_OBJECT_0 && ec == 0xC000071Cu,
                      "1f child ExitThread in TP worker (pwr=%lu ec=%#lx want 0xc000071c)",
                      (unsigned long)pwr, (unsigned long)ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }

        DestroyThreadpoolEnvironment(&env);
    }

    CloseThreadpool(pool);
}

/* =========================================================================
 * Part 2: H68-PRF-02 (src/orpc.cpp O(1) lock-free per-thread/fiber ComCallNode)
 * ========================================================================= */
typedef struct {
    IStream iface;
    volatile LONG refs;
    volatile LONG calls;
    HANDLE ev_stop;
    char killed_ev_name[64];
    BYTE objref[4096];
    DWORD objref_len;
} OrpcCtxStream;

typedef struct {
    OrpcCtxStream *srv;
    DWORD depth;
    HANDLE ev_done;
    HRESULT hr;
    ULONG out;
} NestCallArg;

static DWORD WINAPI nest_sta_caller(void *p)
{
    NestCallArg *a = (NestCallArg *)p;
    a->hr = E_FAIL;
    a->out = 0;
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, a->srv->objref_len);
        if (hg) {
            void *dst = GlobalLock(hg);
            memcpy(dst, a->srv->objref, a->srv->objref_len);
            GlobalUnlock(hg);
            IStream *mstm = NULL, *proxy = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &mstm)) && mstm) {
                CoUnmarshalInterface(mstm, &IID_IStream, (void **)&proxy);
                IStream_Release(mstm);
            }
            if (proxy) {
                DWORD req[2] = { 5u, a->depth };
                a->hr = IStream_Write(proxy, req, sizeof(req), &a->out);
                IStream_Release(proxy);
            }
        }
        CoUninitialize();
    }
    SetEvent(a->ev_done);
    return 0;
}

typedef struct {
    HANDLE target_thr;
    HANDLE ev_ready;
    char killed_ev_name[64];
} KillWorkerArg;

static DWORD WINAPI kill_orpc_worker_fn(void *p)
{
    KillWorkerArg *k = (KillWorkerArg *)p;
    WaitForSingleObject(k->ev_ready, 5000);
    Sleep(10);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_NtTerminateThread nt_term = ntdll ? (pfn_NtTerminateThread)(void *)GetProcAddress(ntdll, "NtTerminateThread") : NULL;
    if (nt_term && nt_term(k->target_thr, 0x1440) == 0 &&
        WaitForSingleObject(k->target_thr, 5000) == WAIT_OBJECT_0) {
        HANDLE ev_k = OpenEventA(EVENT_MODIFY_STATE, FALSE, k->killed_ev_name);
        if (ev_k) { SetEvent(ev_k); CloseHandle(ev_k); }
    }
    CloseHandle(k->target_thr);
    CloseHandle(k->ev_ready);
    HeapFree(GetProcessHeap(), 0, k);
    return 0;
}

static HRESULT WINAPI ocs_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ocs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((OrpcCtxStream *)s)->refs); }
static ULONG WINAPI ocs_release(IStream *s) { return (ULONG)InterlockedDecrement(&((OrpcCtxStream *)s)->refs); }
static HRESULT WINAPI ocs_read(IStream *s, void *b, ULONG n, ULONG *g) { (void)s; (void)b; (void)n; if (g) *g = 0; return S_OK; }

typedef struct {
    int phase;
    DWORD bits;
} OrpcSibArg;

static void orpc_sib_check_fn(void *p)
{
    OrpcSibArg *a = (OrpcSibArg *)p;
    IServerSecurity *sec = NULL;
    if (a->phase == 0) {
        if (CoGetCallContext(&IID_IServerSecurity, (void **)&sec) == S_OK && sec) {
            a->bits |= 1u;
            DWORD authn = 0, level = 0, imp = 0;
            if (IServerSecurity_QueryBlanket(sec, &authn, NULL, NULL, &level, &imp, NULL, NULL) == S_OK)
                a->bits |= 2u;
            if (!IServerSecurity_IsImpersonating(sec)) a->bits |= 4u;
            if (CoImpersonateClient() == S_OK) a->bits |= 8u;
            if (IServerSecurity_IsImpersonating(sec)) a->bits |= 16u;
            IServerSecurity_Release(sec);
        }
    } else if (a->phase == 1) {
        if (CoRevertToSelf() == S_OK) a->bits |= 32u;
        if (CoGetCallContext(&IID_IServerSecurity, (void **)&sec) == S_OK && sec) {
            if (!IServerSecurity_IsImpersonating(sec)) a->bits |= 64u;
            IServerSecurity_Release(sec);
        }
    }
}

/* Mode passed in first DWORD of Write() buffer:
 *   0 = normal check (query + impersonate + revert)
 *   1 = sibling fiber check (impersonate on sib -> visible on primary -> revert on sib -> visible on primary)
 *   2 = leave impersonating on return (verify auto-revert on next call)
 *   3 = impersonate then RaiseException (verify SEH unwind pops context & reverts)
 *   4 = impersonate then block until remotely terminated via NtTerminateThread (exercises tt_orpc_call_thread_terminated)
 *   5 = deep nested re-entrant STA call (depth in 2nd DWORD > 4 cache cap; verifies outer/inner stack & >4 pop)
 *   99 = stop server
 */
static HRESULT WINAPI ocs_write(IStream *s, const void *b, ULONG n, ULONG *w)
{
    OrpcCtxStream *c = (OrpcCtxStream *)s;
    DWORD mode = 0;
    DWORD depth = 0;
    if (b && n >= sizeof(DWORD)) memcpy(&mode, b, sizeof(DWORD));
    if (b && n >= 2 * sizeof(DWORD)) memcpy(&depth, (const BYTE *)b + sizeof(DWORD), sizeof(DWORD));
    if (mode == 99) {
        SetEvent(c->ev_stop);
        if (w) *w = 0x99u;
        return S_OK;
    }
    InterlockedIncrement(&c->calls);
    DWORD bits = 0;
    IServerSecurity *sec = NULL;
    if (CoGetCallContext(&IID_IServerSecurity, (void **)&sec) == S_OK && sec) {
        bits |= 1u;
        DWORD authn = 0, level = 0, imp = 0;
        if (IServerSecurity_QueryBlanket(sec, &authn, NULL, NULL, &level, &imp, NULL, NULL) == S_OK)
            bits |= 2u;
        if (!IServerSecurity_IsImpersonating(sec))
            bits |= 4u;
        if (mode == 0) {
            if (CoImpersonateClient() == S_OK) bits |= 8u;
            if (IServerSecurity_IsImpersonating(sec)) bits |= 16u;
            if (IServerSecurity_RevertToSelf(sec) == S_OK) bits |= 32u;
            if (!IServerSecurity_IsImpersonating(sec)) bits |= 64u;
        } else if (mode == 1) {
            OrpcSibArg a0 = { 0, 0 };
            run_on_sibling_fiber(orpc_sib_check_fn, &a0);
            if (a0.bits == 31u) bits |= 8u;
            if (IServerSecurity_IsImpersonating(sec)) bits |= 16u;
            OrpcSibArg a1 = { 1, 0 };
            run_on_sibling_fiber(orpc_sib_check_fn, &a1);
            if (a1.bits == 96u) bits |= 32u;
            if (!IServerSecurity_IsImpersonating(sec)) bits |= 64u;
        } else if (mode == 2) {
            if (CoImpersonateClient() == S_OK && IServerSecurity_IsImpersonating(sec))
                bits |= (8u | 16u | 32u | 64u);
            /* Intentionally leave impersonating: must auto-revert on return */
        } else if (mode == 3) {
            CoImpersonateClient();
            IServerSecurity_Release(sec);
            RaiseException(0xE0001440u, 0, 0, NULL);
        } else if (mode == 4) {
            CoImpersonateClient();
            IServerSecurity_Release(sec);
            KillWorkerArg *k = (KillWorkerArg *)HeapAlloc(GetProcessHeap(), 0, sizeof(*k));
            if (k) {
                k->target_thr = NULL;
                DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                                GetCurrentProcess(), &k->target_thr,
                                THREAD_TERMINATE | SYNCHRONIZE, FALSE, 0);
                k->ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
                snprintf(k->killed_ev_name, sizeof(k->killed_ev_name), "%s", c->killed_ev_name);
                HANDLE hk = CreateThread(NULL, 0, kill_orpc_worker_fn, k, 0, NULL);
                if (hk) CloseHandle(hk);
                SetEvent(k->ev_ready);
                Sleep(INFINITE);
            }
            return E_FAIL;
        } else if (mode == 5) {
            if (CoImpersonateClient() == S_OK) bits |= 8u;
            if (IServerSecurity_IsImpersonating(sec)) bits |= 16u;
            if (depth > 1u) {
                NestCallArg na = { c, depth - 1u, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
                HANDLE ht = CreateThread(NULL, 0, nest_sta_caller, &na, 0, NULL);
                if (ht) {
                    DWORD t0 = GetTickCount();
                    while (WaitForSingleObject(na.ev_done, 0) != WAIT_OBJECT_0 && GetTickCount() - t0 < 10000) {
                        MSG msg;
                        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
                        MsgWaitForMultipleObjects(1, &na.ev_done, FALSE, 20, QS_ALLINPUT);
                    }
                    WaitForSingleObject(ht, 5000);
                    CloseHandle(ht);
                }
                CloseHandle(na.ev_done);
                if (na.hr == S_OK && na.out == 127u) bits |= 32u;
                /* Outer impersonation must still be intact after inner call popped */
                if (IServerSecurity_IsImpersonating(sec)) bits |= 64u;
            } else {
                if (IServerSecurity_RevertToSelf(sec) == S_OK) bits |= 32u;
                if (!IServerSecurity_IsImpersonating(sec)) bits |= 64u;
            }
        }
        IServerSecurity_Release(sec);
    }
    if (w) *w = bits;
    return S_OK;
}

static HRESULT WINAPI ocs_seek(IStream *s, LARGE_INTEGER o, DWORD org, ULARGE_INTEGER *p) { (void)s; (void)o; (void)org; if (p) p->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ocs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI ocs_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ocs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ocs_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI ocs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return S_OK; }
static HRESULT WINAPI ocs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof *st); st->type = STGTY_STREAM; return S_OK; }
static HRESULT WINAPI ocs_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_ocs_vtbl = {
    ocs_qi, ocs_addref, ocs_release, ocs_read, ocs_write, ocs_seek, ocs_setsize,
    ocs_copyto, ocs_commit, ocs_revert, ocs_lock, ocs_lock, ocs_stat, ocs_clone
};

static int run_child_orpc_server(int sta_mode, const char *path_utf8, const char *ev_name)
{
    DWORD coinit = sta_mode ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED;
    if (FAILED(CoInitializeEx(NULL, coinit))) return 90;
    OrpcCtxStream srv;
    memset(&srv, 0, sizeof srv);
    srv.iface.lpVtbl = &g_ocs_vtbl;
    srv.refs = 1;
    srv.ev_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    snprintf(srv.killed_ev_name, sizeof(srv.killed_ev_name), "%s_killed", ev_name);
    IStream *mstm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &mstm)) || !mstm) return 91;
    if (FAILED(CoMarshalInterface(mstm, &IID_IStream, (IUnknown *)&srv.iface,
                                  MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLESTRONG))) return 92;
    HGLOBAL hg = NULL;
    GetHGlobalFromStream(mstm, &hg);
    SIZE_T sz = GlobalSize(hg);
    void *ptr = GlobalLock(hg);
    if (sz <= sizeof(srv.objref)) {
        memcpy(srv.objref, ptr, sz);
        srv.objref_len = (DWORD)sz;
    }
    HANDLE hf = CreateFileA(path_utf8, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 93;
    DWORD wr = 0;
    WriteFile(hf, ptr, (DWORD)sz, &wr, NULL);
    CloseHandle(hf);
    GlobalUnlock(hg);

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }

    DWORD t0 = GetTickCount();
    if (sta_mode) {
        while (WaitForSingleObject(srv.ev_stop, 0) != WAIT_OBJECT_0 && GetTickCount() - t0 < 15000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
            MsgWaitForMultipleObjects(1, &srv.ev_stop, FALSE, 20, QS_ALLINPUT);
        }
    } else {
        WaitForSingleObject(srv.ev_stop, 15000);
    }

    LARGE_INTEGER zero = { { 0, 0 } };
    IStream_Seek(mstm, zero, STREAM_SEEK_SET, NULL);
    CoReleaseMarshalData(mstm);
    IStream_Release(mstm);

    /* Outside any incoming call, CoGetCallContext/CoImpersonateClient/CoRevertToSelf must return RPC_E_CALL_COMPLETE */
    IServerSecurity *sentinel = (IServerSecurity *)(ULONG_PTR)0x1440u;
    IServerSecurity *sec = sentinel;
    HRESULT hr1 = CoGetCallContext(&IID_IServerSecurity, (void **)&sec);
    HRESULT hr2 = CoImpersonateClient();
    HRESULT hr3 = CoRevertToSelf();
    CloseHandle(srv.ev_stop);
    CoUninitialize();
    if (hr1 != (HRESULT)RPC_E_CALL_COMPLETE || sec != sentinel) return 94;
    if (hr2 != (HRESULT)RPC_E_CALL_COMPLETE) return 95;
    if (hr3 != (HRESULT)RPC_E_CALL_COMPLETE) return 96;
    return 0;
}

typedef struct {
    const BYTE *objref;
    DWORD objref_len;
    int tid_idx;
    int iters;
    int ok_count;
    int seh_count;
    int err_count;
} ClientWorkerArg;

static DWORD WINAPI orpc_client_worker(void *p)
{
    ClientWorkerArg *a = (ClientWorkerArg *)p;
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) { a->err_count++; return 1; }

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, a->objref_len);
    void *dst = GlobalLock(hg);
    memcpy(dst, a->objref, a->objref_len);
    GlobalUnlock(hg);
    IStream *mstm = NULL;
    IStream *proxy = NULL;
    if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &mstm)) && mstm) {
        CoUnmarshalInterface(mstm, &IID_IStream, (void **)&proxy);
        IStream_Release(mstm);
    }
    if (!proxy) { a->err_count++; CoUninitialize(); return 1; }

    for (int i = 0; i < a->iters; i++) {
        DWORD mode = 0;
        if ((i % 11) == 10) mode = 3;      /* SEH unwind inside server call */
        else if ((i % 5) == 4) mode = 2;   /* leave impersonating */
        else if ((i % 3) == 2) mode = 1;   /* sibling fiber switch */
        ULONG out = 0;
        HRESULT hr = IStream_Write(proxy, &mode, sizeof(mode), &out);
        if (mode == 3) {
            if (FAILED(hr)) a->seh_count++;
            else a->err_count++;
        } else {
            if (hr == S_OK && out == 127u) a->ok_count++;
            else a->err_count++;
        }
    }
    IStream_Release(proxy);
    CoUninitialize();
    return 0;
}

typedef struct {
    const BYTE *objref;
    DWORD objref_len;
    HRESULT hr;
} KillCallArg;

static DWORD WINAPI orpc_kill_caller_thread(void *p)
{
    KillCallArg *a = (KillCallArg *)p;
    a->hr = S_OK;
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, a->objref_len);
        if (hg) {
            void *dst = GlobalLock(hg);
            memcpy(dst, a->objref, a->objref_len);
            GlobalUnlock(hg);
            IStream *mstm = NULL, *proxy = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &mstm)) && mstm) {
                CoUnmarshalInterface(mstm, &IID_IStream, (void **)&proxy);
                IStream_Release(mstm);
            }
            if (proxy) {
                DWORD kill_mode = 4u;
                ULONG kout = 0;
                a->hr = IStream_Write(proxy, &kill_mode, sizeof(kill_mode), &kout);
                IStream_Release(proxy);
            }
        }
        CoUninitialize();
    }
    return 0;
}

static void run_orpc_suite(int sta_mode)
{
    char self[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], ev_name[64], cmd[MAX_PATH * 2];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    GetTempPathA(MAX_PATH, dir);
    DWORD pid = GetCurrentProcessId();
    snprintf(fpath, sizeof fpath, "%s\\h68_orpc_%s_%lu.bin", dir, sta_mode ? "sta" : "mta", (unsigned long)pid);
    snprintf(ev_name, sizeof ev_name, "Local\\h68_orpc_%s_%lu", sta_mode ? "sta" : "mta", (unsigned long)pid);
    snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\" %s",
             self, sta_mode ? "--child-sta" : "--child-mta", fpath, ev_name);

    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev_ready != NULL, "CreateEventA(%s)", ev_name);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA(%s)", sta_mode ? "STA" : "MTA");
    if (!ok) { CloseHandle(ev_ready); return; }

    DWORD wr = WaitForSingleObject(ev_ready, 10000);
    CHECK(wr == WAIT_OBJECT_0, "%s server ready (wr=%lu)", sta_mode ? "STA" : "MTA", (unsigned long)wr);
    CloseHandle(ev_ready);

    BYTE objref[4096];
    DWORD objref_len = 0;
    HANDLE hf = CreateFileA(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        ReadFile(hf, objref, sizeof objref, &objref_len, NULL);
        CloseHandle(hf);
    }
    CHECK(objref_len > 0, "%s objref read (%lu bytes)", sta_mode ? "STA" : "MTA", (unsigned long)objref_len);

    if (objref_len > 0) {
        int nthr = sta_mode ? 2 : 4;
        int iters = sta_mode ? 40 : 100;
        ClientWorkerArg args[4];
        HANDLE thrs[4];
        memset(args, 0, sizeof args);
        for (int t = 0; t < nthr; t++) {
            args[t].objref = objref;
            args[t].objref_len = objref_len;
            args[t].tid_idx = t;
            args[t].iters = iters;
            thrs[t] = CreateThread(NULL, 0, orpc_client_worker, &args[t], 0, NULL);
            CHECK(thrs[t] != NULL, "CreateThread client %d", t);
        }
        DWORD wres = WaitForMultipleObjects((DWORD)nthr, thrs, TRUE, 20000);
        CHECK(wres == WAIT_OBJECT_0, "%s client workers finished (wres=%lu)", sta_mode ? "STA" : "MTA", (unsigned long)wres);
        int tot_ok = 0, tot_seh = 0, tot_err = 0;
        for (int t = 0; t < nthr; t++) {
            CloseHandle(thrs[t]);
            tot_ok += args[t].ok_count;
            tot_seh += args[t].seh_count;
            tot_err += args[t].err_count;
        }
        CHECK(tot_err == 0 && (tot_ok + tot_seh) == nthr * iters && tot_seh > 0,
              "%s ORPC stress: ok=%d seh=%d err=%d (want %d total)",
              sta_mode ? "STA" : "MTA", tot_ok, tot_seh, tot_err, nthr * iters);

        /* Signal stop */
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, objref_len);
        void *dst = GlobalLock(hg);
        memcpy(dst, objref, objref_len);
        GlobalUnlock(hg);
        IStream *mstm = NULL, *proxy = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &mstm)) && mstm) {
            CoUnmarshalInterface(mstm, &IID_IStream, (void **)&proxy);
            IStream_Release(mstm);
        }
        HANDLE hk_kill = NULL;
        KillCallArg ka = { objref, objref_len, S_OK };
        if (proxy) {
            if (!sta_mode) {
                /* Mode 4: remote NtTerminateThread of server RPC worker on a separate client thread/connection
                 * (exercises tt_orpc_call_thread_terminated while leaving main proxy/server healthy). */
                char killed_ev_name[80];
                snprintf(killed_ev_name, sizeof killed_ev_name, "%s_killed", ev_name);
                HANDLE ev_killed = CreateEventA(NULL, TRUE, FALSE, killed_ev_name);
                CHECK(ev_killed != NULL, "CreateEventA(%s)", killed_ev_name);
                hk_kill = CreateThread(NULL, 0, orpc_kill_caller_thread, &ka, 0, NULL);
                CHECK(hk_kill != NULL, "CreateThread(orpc_kill_caller_thread)");
                if (ev_killed) {
                    DWORD kw = WaitForSingleObject(ev_killed, 5000);
                    CHECK(kw == WAIT_OBJECT_0, "MTA server worker terminated via NtTerminateThread (kw=%lu)", (unsigned long)kw);
                    CloseHandle(ev_killed);
                }
                /* Follow-up normal call on main proxy must still succeed with non-impersonating context */
                DWORD check_mode = 0u;
                ULONG cout = 0;
                HRESULT chr = IStream_Write(proxy, &check_mode, sizeof(check_mode), &cout);
                CHECK(chr == S_OK && cout == 127u, "MTA post-terminate call healthy (hr=%#lx out=%#lx)",
                      (unsigned long)chr, (unsigned long)cout);
            } else {
                /* Mode 5: depth-6 nested re-entrant STA calls (> 4 free-cache cap) */
                DWORD nest_req[2] = { 5u, 6u };
                ULONG nout = 0;
                HRESULT nhr = IStream_Write(proxy, nest_req, sizeof(nest_req), &nout);
                CHECK(nhr == S_OK && nout == 127u, "STA depth-6 nested ORPC call (hr=%#lx out=%#lx)",
                      (unsigned long)nhr, (unsigned long)nout);
            }
            DWORD stop_mode = 99;
            ULONG out = 0;
            HRESULT hr = IStream_Write(proxy, &stop_mode, sizeof(stop_mode), &out);
            CHECK(hr == S_OK && out == 0x99u, "%s stop call (hr=%#lx out=%#lx)",
                  sta_mode ? "STA" : "MTA", (unsigned long)hr, (unsigned long)out);
            IStream_Release(proxy);
        }
        CoUninitialize();
        if (hk_kill) {
            DWORD kw = WaitForSingleObject(hk_kill, 5000);
            CHECK(kw == WAIT_OBJECT_0 && FAILED(ka.hr),
                  "MTA killed caller unblocked with error on server exit (kw=%lu hr=%#lx)",
                  (unsigned long)kw, (unsigned long)ka.hr);
            CloseHandle(hk_kill);
        }
    }

    DWORD pwr = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(pwr == WAIT_OBJECT_0 && ec == 0, "%s server exited cleanly (pwr=%lu ec=%lu)",
          sta_mode ? "STA" : "MTA", (unsigned long)pwr, (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DeleteFileA(fpath);
}

static void test_h68_prf02_orpc(void)
{
    /* Outside-call parity before any ORPC call on this thread */
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx main");
    IServerSecurity *sentinel = (IServerSecurity *)(ULONG_PTR)0x1234u;
    IServerSecurity *sec = sentinel;
    HRESULT hr = CoGetCallContext(&IID_IServerSecurity, (void **)&sec);
    CHECK(hr == (HRESULT)RPC_E_CALL_COMPLETE && sec == sentinel,
          "outside-call CoGetCallContext hr=%#lx sec=%p", (unsigned long)hr, (void *)sec);
    CHECK(CoImpersonateClient() == (HRESULT)RPC_E_CALL_COMPLETE, "outside-call CoImpersonateClient");
    CHECK(CoRevertToSelf() == (HRESULT)RPC_E_CALL_COMPLETE, "outside-call CoRevertToSelf");
    CoUninitialize();

    run_orpc_suite(0); /* Concurrent 4-thread MTA ORPC stress */
    run_orpc_suite(1); /* Concurrent 2-thread STA ORPC stress + fiber switch */
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-tp-exit") == 0)
        return run_child_tp_exit();
    if (argc >= 4 && strcmp(argv[1], "--child-mta") == 0)
        return run_child_orpc_server(0, argv[2], argv[3]);
    if (argc >= 4 && strcmp(argv[1], "--child-sta") == 0)
        return run_child_orpc_server(1, argv[2], argv[3]);

    test_h68_dlk05_threadpool();
    test_h68_prf02_orpc();

    if (g_fail) {
        fprintf(stderr, "TEST_H68_DLK5_ORPC_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_H68_DLK5_ORPC_1440 OK\n");
    return 0;
}
