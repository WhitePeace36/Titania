/*
 * Regression test for SIB-FIBER-EXIT-03, SIB-FIBER-EXIT-05, and SIB-FIBER-EXIT-06:
 *   1. SIB-FIBER-EXIT-03 (threadpool.cpp, ntdll_thread.cpp:849, process_suspend.cpp:4174):
 *      - Same-thread fiber switch inside TP_WORK callback:
 *        (a) Sibling fiber calls CloseThreadpoolCleanupGroupMembers (no disassociate) -> no self-deadlock.
 *        (b) Sibling fiber calls DisassociateCurrentThreadFromCallback + WaitForThreadpoolWorkCallbacks
 *            + CloseThreadpoolCleanupGroupMembers -> no self-deadlock.
 *        (c) Callback fiber disassociates, switches to sibling fiber, sibling fiber calls
 *            WaitForThreadpoolWorkCallbacks + CloseThreadpoolCleanupGroupMembers -> no self-deadlock.
 *      - Same-thread fiber switch inside timer-queue timer callback -> sibling fiber calls
 *        DeleteTimerQueueTimer(..., INVALID_HANDLE_VALUE) and DeleteTimerQueueEx(..., INVALID_HANDLE_VALUE)
 *        -> returns TRUE without self-deadlock.
 *      - Same-thread fiber switch inside RegisterWaitForSingleObject callback -> sibling fiber calls
 *        UnregisterWaitEx(..., INVALID_HANDLE_VALUE) -> returns TRUE without self-deadlock.
 *      - Same-thread fiber switch inside TrySubmitThreadpoolCallback -> sibling fiber calls
 *        NtTerminateThread(-2, 0) -> terminates process with 0xC0000409 (STATUS_STACK_BUFFER_OVERRUN).
 *      - Cross-thread migration of TrySubmitThreadpoolCallback fiber to non-pool user thread ->
 *        NtTerminateThread(-2, 0x1234) exits only that user thread (no false 0xC0000409).
 *      - Same-thread fiber switch inside rtworkq callback -> sibling fiber calls ExitThread(0) ->
 *        does NOT raise 0xC000071C (tt_tp_runs_own_callback), and RtwqUnlockWorkQueue does not hang.
 *   2. SIB-FIBER-EXIT-05 (wmvcore, dnsapi, rtworkq, orpc, ole32_storage):
 *      - wmvcore: same-thread fiber switch inside IWMReaderCallback::OnStatus(WMT_OPENED) ->
 *        (a) sibling fiber calls IWMReader::Close() -> returns S_OK without self-deadlock.
 *        (b) sibling fiber calls ExitThread(0) (off-fiber worker exit) -> main thread's Close()
 *            returns without hanging forever.
 *      - rtworkq: same-thread fiber switch inside UserQueue callback (RtwqUnlockWorkQueue),
 *        periodic callback (RtwqShutdown), and IRtwqPlatformEvents (InitializationComplete ->
 *        RtwqShutdown; ShutdownStart -> RtwqStartup) -> no self-deadlock.
 *      - dnsapi: same-thread fiber switch inside MDNS_QUERY_CALLBACK -> sibling fiber calls
 *        DnsStopMulticastQuery -> returns ERROR_SUCCESS without self-deadlock.
 *      - orpc: same-thread fiber switch inside STA Export pin AddRef -> sibling fiber calls
 *        CoUninitialize() -> returns without self-deadlock.
 *      - ole32_storage: same-thread fiber switch inside foreign CopyTo destination -> sibling fiber
 *        calls root->DestroyElement(source) -> returns STG_E_ACCESSDENIED without self-deadlock.
 *   3. SIB-FIBER-EXIT-06 (orpc.cpp, misc.cpp):
 *      - Cross-process COM call: inside server IStream::Write, switch to sibling fiber on same OS
 *        thread -> CoGetCallContext(IID_IServerSecurity), QueryBlanket, CoImpersonateClient,
 *        IServerSecurity::IsImpersonating (visible across both fibers), CoRevertToSelf, and
 *        automatic revert when the call completes.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define __WINESRC__
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <windns.h>
#include <wmsdk.h>
#include <nserror.h>
#include <rtworkq.h>
#include <mfobjects.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef LONG (WINAPI *pNtTerminateThread)(HANDLE, LONG);
static pNtTerminateThread fn_NtTerminateThread;

/* Helper: run `fn(arg)` on a fresh sibling fiber on the CURRENT OS thread, then return to caller. */
typedef struct {
    void (*fn)(void *);
    void *arg;
    void *back_fiber;
    int exit_thread_after;
} SibCall;

static void WINAPI sib_fiber_proc(void *p)
{
    SibCall *sc = (SibCall *)p;
    sc->fn(sc->arg);
    if (sc->exit_thread_after) ExitThread(0);
    SwitchToFiber(sc->back_fiber);
}

static void run_on_sibling_fiber(void (*fn)(void *), void *arg, int exit_thread_after)
{
    BOOL was_fiber = IsThreadAFiber();
    void *cur = was_fiber ? GetCurrentFiber() : ConvertThreadToFiber(NULL);
    CHECK(cur != NULL, "ConvertThreadToFiber/GetCurrentFiber failed (gle=%lu)", (unsigned long)GetLastError());
    if (!cur) return;
    SibCall sc = { fn, arg, cur, exit_thread_after };
    void *sib = CreateFiber(0, sib_fiber_proc, &sc);
    CHECK(sib != NULL, "CreateFiber failed (gle=%lu)", (unsigned long)GetLastError());
    if (sib) {
        SwitchToFiber(sib);
        DeleteFiber(sib);
    }
    if (!was_fiber) ConvertFiberToThread();
}

/* ============================================================================
 * 1. SIB-FIBER-EXIT-03: Threadpool work / cleanup group / timer / wait
 * ============================================================================ */
typedef struct {
    int mode; /* 0 = group close no disassoc; 1 = disassoc on sib + wait + group; 2 = disassoc on A + sib wait + group */
    PTP_CALLBACK_INSTANCE inst;
    PTP_WORK work;
    PTP_CLEANUP_GROUP group;
    HANDLE ev_done;
    volatile LONG ok;
} TpWorkCtx;

static void tp_work_sib_fn(void *p)
{
    TpWorkCtx *c = (TpWorkCtx *)p;
    if (c->mode == 1) {
        DisassociateCurrentThreadFromCallback(c->inst);
        WaitForThreadpoolWorkCallbacks(c->work, FALSE);
        CloseThreadpoolCleanupGroupMembers(c->group, FALSE, NULL);
    } else if (c->mode == 2) {
        WaitForThreadpoolWorkCallbacks(c->work, FALSE);
        CloseThreadpoolCleanupGroupMembers(c->group, FALSE, NULL);
    } else {
        CloseThreadpoolCleanupGroupMembers(c->group, FALSE, NULL);
    }
    InterlockedExchange(&c->ok, 1);
}

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    TpWorkCtx *c = (TpWorkCtx *)ctx;
    c->inst = inst;
    c->work = work;
    if (c->mode == 2) DisassociateCurrentThreadFromCallback(inst);
    run_on_sibling_fiber(tp_work_sib_fn, c, 0);
    SetEvent(c->ev_done);
}

static void test_tp_work_and_group_fiber_switch(void)
{
    for (int mode = 0; mode < 3; mode++) {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup();
        CHECK(g != NULL, "mode %d: CreateThreadpoolCleanupGroup", mode);
        SetThreadpoolCallbackCleanupGroup(&env, g, NULL);

        TpWorkCtx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.mode = mode;
        ctx.group = g;
        ctx.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);

        PTP_WORK w = CreateThreadpoolWork(tp_work_cb, &ctx, &env);
        CHECK(w != NULL, "mode %d: CreateThreadpoolWork", mode);
        SubmitThreadpoolWork(w);
        DWORD wr = WaitForSingleObject(ctx.ev_done, 5000);
        CHECK(wr == WAIT_OBJECT_0 && ctx.ok == 1, "mode %d: work sibling fiber returned without deadlock (wr=%lu ok=%ld)",
              mode, (unsigned long)wr, (long)ctx.ok);
        /* Wait for worker to finish post-callback cleanup before closing group handle */
        CloseThreadpoolCleanupGroupMembers(g, FALSE, NULL);
        CloseThreadpoolCleanupGroup(g);
        DestroyThreadpoolEnvironment(&env);
        CloseHandle(ctx.ev_done);
    }
}

typedef struct {
    HANDLE tq;
    HANDLE timer;
    int delete_queue;
    HANDLE ev_done;
    BOOL rc;
} TpTimerCtx;

static void tp_timer_sib_fn(void *p)
{
    TpTimerCtx *c = (TpTimerCtx *)p;
    if (c->delete_queue) c->rc = DeleteTimerQueueEx(c->tq, INVALID_HANDLE_VALUE);
    else c->rc = DeleteTimerQueueTimer(c->tq, c->timer, INVALID_HANDLE_VALUE);
}

static void CALLBACK tp_timer_cb(void *ctx, BOOLEAN fired)
{
    (void)fired;
    TpTimerCtx *c = (TpTimerCtx *)ctx;
    run_on_sibling_fiber(tp_timer_sib_fn, c, 0);
    SetEvent(c->ev_done);
}

typedef struct {
    HANDLE wait_h;
    HANDLE ev_done;
    BOOL rc;
} TpWaitCtx;

static void tp_wait_sib_fn(void *p)
{
    TpWaitCtx *c = (TpWaitCtx *)p;
    c->rc = UnregisterWaitEx(c->wait_h, INVALID_HANDLE_VALUE);
}

static void CALLBACK tp_wait_cb(void *ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    TpWaitCtx *c = (TpWaitCtx *)ctx;
    run_on_sibling_fiber(tp_wait_sib_fn, c, 0);
    SetEvent(c->ev_done);
}

static void test_tp_timer_and_wait_fiber_switch(void)
{
    /* DeleteTimerQueueTimer(..., INVALID_HANDLE_VALUE) from sibling fiber */
    for (int del_q = 0; del_q < 2; del_q++) {
        TpTimerCtx tc;
        memset(&tc, 0, sizeof tc);
        tc.delete_queue = del_q;
        tc.tq = CreateTimerQueue();
        tc.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(tc.tq != NULL, "del_q=%d: CreateTimerQueue", del_q);
        BOOL ok = CreateTimerQueueTimer(&tc.timer, tc.tq, tp_timer_cb, &tc, 10, 0, WT_EXECUTEONLYONCE);
        CHECK(ok, "del_q=%d: CreateTimerQueueTimer", del_q);
        DWORD wr = WaitForSingleObject(tc.ev_done, 5000);
        CHECK(wr == WAIT_OBJECT_0 && tc.rc, "del_q=%d: timer sibling fiber delete returned TRUE (wr=%lu rc=%d)",
              del_q, (unsigned long)wr, tc.rc);
        if (!del_q) DeleteTimerQueueEx(tc.tq, INVALID_HANDLE_VALUE);
        CloseHandle(tc.ev_done);
    }

    /* UnregisterWaitEx(..., INVALID_HANDLE_VALUE) from sibling fiber */
    {
        TpWaitCtx wc;
        memset(&wc, 0, sizeof wc);
        HANDLE sig = CreateEventA(NULL, TRUE, FALSE, NULL);
        wc.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL ok = RegisterWaitForSingleObject(&wc.wait_h, sig, tp_wait_cb, &wc, INFINITE, WT_EXECUTEONLYONCE);
        CHECK(ok, "RegisterWaitForSingleObject");
        SetEvent(sig);
        DWORD wr = WaitForSingleObject(wc.ev_done, 5000);
        CHECK(wr == WAIT_OBJECT_0 && wc.rc, "UnregisterWaitEx sibling fiber returned TRUE (wr=%lu rc=%d)",
              (unsigned long)wr, wc.rc);
        CloseHandle(sig);
        CloseHandle(wc.ev_done);
    }
}

/* Child mode: TrySubmitThreadpoolCallback -> sibling fiber NtTerminateThread(-2, 0) -> 0xC0000409 */
static void tp_simple_kill_sib(void *p)
{
    (void)p;
    fn_NtTerminateThread((HANDLE)(LONG_PTR)-2, 0);
}

static void CALLBACK tp_simple_sib_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    run_on_sibling_fiber(tp_simple_kill_sib, NULL, 0);
}

static int run_child_tp_simple_sib(void)
{
    if (!fn_NtTerminateThread) return 99;
    if (!TrySubmitThreadpoolCallback(tp_simple_sib_cb, NULL, NULL)) return 98;
    Sleep(5000);
    return 97; /* should have terminated process with 0xC0000409 */
}

/* Child mode: TrySubmitThreadpoolCallback fiber migrates to non-pool user thread -> NtTerminateThread(-2) must NOT raise 0xC0000409 */
static struct {
    void *volatile f_cb;
    void *volatile f_pool_sib;
    HANDLE ev_ready_for_user;
    HANDLE ev_user_done;
} g_mig_tp;

static void WINAPI mig_pool_sib_proc(void *p)
{
    (void)p;
    SetEvent(g_mig_tp.ev_ready_for_user);
    WaitForSingleObject(g_mig_tp.ev_user_done, 5000);
    /* Wait briefly then stay parked while process exits cleanly */
    Sleep(2000);
    ExitProcess(0);
}

static void CALLBACK tp_simple_mig_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    g_mig_tp.f_cb = ConvertThreadToFiber(NULL);
    g_mig_tp.f_pool_sib = CreateFiber(0, mig_pool_sib_proc, NULL);
    SwitchToFiber(g_mig_tp.f_pool_sib);
    /* Resumed on non-pool user thread T2! NtTerminateThread(-2, 0x1234) must exit only T2, NOT process. */
    fn_NtTerminateThread((HANDLE)(LONG_PTR)-2, 0x1234);
}

static DWORD WINAPI mig_user_thread(void *p)
{
    (void)p;
    WaitForSingleObject(g_mig_tp.ev_ready_for_user, 5000);
    Sleep(20);
    void *f = ConvertThreadToFiber(NULL);
    (void)f;
    SwitchToFiber(g_mig_tp.f_cb);
    return 0;
}

static int run_child_tp_simple_migrated(void)
{
    if (!fn_NtTerminateThread) return 99;
    g_mig_tp.ev_ready_for_user = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_mig_tp.ev_user_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hUser = CreateThread(NULL, 0, mig_user_thread, NULL, 0, NULL);
    if (!hUser) return 98;
    if (!TrySubmitThreadpoolCallback(tp_simple_mig_cb, NULL, NULL)) return 97;
    DWORD wr = WaitForSingleObject(hUser, 5000);
    DWORD code = 0;
    GetExitCodeThread(hUser, &code);
    SetEvent(g_mig_tp.ev_user_done);
    CloseHandle(hUser);
    CloseHandle(g_mig_tp.ev_ready_for_user);
    CloseHandle(g_mig_tp.ev_user_done);
    return (wr == WAIT_OBJECT_0 && code == 0x1234) ? 0 : 96;
}

static DWORD spawn_self_wait(const char *arg)
{
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 128];
    WCHAR warg[128];
    MultiByteToWideChar(CP_UTF8, 0, arg, -1, warg, 128);
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" %ls", exe, warg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW(%s) failed (gle=%lu)", arg, (unsigned long)GetLastError());
    if (!ok) return 0xFFFFFFFFu;
    DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
    CHECK(wr == WAIT_OBJECT_0, "child %s exited within 10s (wr=%lu)", arg, (unsigned long)wr);
    DWORD ec = 0xFFFFFFFFu;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 999);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static void test_tp_simple_nt_terminate(void)
{
    DWORD ec1 = spawn_self_wait("--child-tp-simple-sib");
    CHECK(ec1 == 0xC0000409u, "simple cb sibling fiber NtTerminateThread(-2) exit=%#lx want 0xc0000409", (unsigned long)ec1);
    DWORD ec2 = spawn_self_wait("--child-tp-simple-migrated");
    CHECK(ec2 == 0u, "migrated simple cb on user thread NtTerminateThread(-2) exit=%#lx want 0", (unsigned long)ec2);
}

/* ============================================================================
 * 2. SIB-FIBER-EXIT-03 & SIB-FIBER-EXIT-05: rtworkq
 * ============================================================================ */
static HRESULT (WINAPI *pRtwqStartup)(void);
static HRESULT (WINAPI *pRtwqShutdown)(void);
static HRESULT (WINAPI *pRtwqAllocateWorkQueue)(RTWQ_WORKQUEUE_TYPE, DWORD *);
static HRESULT (WINAPI *pRtwqUnlockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
static HRESULT (WINAPI *pRtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);
static HRESULT (WINAPI *pRtwqAddPeriodicCallback)(RTWQPERIODICCALLBACK, IUnknown *, DWORD *);
static HRESULT (WINAPI *pRtwqRemovePeriodicCallback)(DWORD);
static HRESULT (WINAPI *pRtwqRegisterPlatformEvents)(IRtwqPlatformEvents *);
static HRESULT (WINAPI *pRtwqUnregisterPlatformEvents)(IRtwqPlatformEvents *);

typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    DWORD queue_id;
    int mode; /* 0 = unlock on sib fiber; 1 = ExitThread on sib fiber */
    HANDLE ev_done;
    HRESULT hr_res;
} RtwqTestCb;

static HRESULT WINAPI rtwq_cb_qi(IRtwqAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncCallback)) {
        *out = t; IRtwqAsyncCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rtwq_cb_addref(IRtwqAsyncCallback *t) { return InterlockedIncrement(&((RtwqTestCb *)t)->ref); }
static ULONG WINAPI rtwq_cb_release(IRtwqAsyncCallback *t) { return InterlockedDecrement(&((RtwqTestCb *)t)->ref); }
static HRESULT WINAPI rtwq_cb_params(IRtwqAsyncCallback *t, DWORD *flags, DWORD *q)
{
    (void)t;
    if (flags) *flags = 0;
    if (q) *q = 0;
    return E_NOTIMPL;
}
static void rtwq_sib_unlock_fn(void *p)
{
    RtwqTestCb *c = (RtwqTestCb *)p;
    c->hr_res = pRtwqUnlockWorkQueue(c->queue_id);
}
static void rtwq_sib_exit_fn(void *p)
{
    RtwqTestCb *c = (RtwqTestCb *)p;
    SetEvent(c->ev_done);
}
static HRESULT WINAPI rtwq_cb_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r)
{
    (void)r;
    RtwqTestCb *c = (RtwqTestCb *)t;
    if (c->mode == 0) {
        run_on_sibling_fiber(rtwq_sib_unlock_fn, c, 0);
        SetEvent(c->ev_done);
    } else {
        /* Switch to sibling fiber on this pool worker and call ExitThread(0):
         * must NOT raise 0xC000071C (SIB-FIBER-EXIT-03) and main thread unlock must not hang (SIB-FIBER-EXIT-05). */
        run_on_sibling_fiber(rtwq_sib_exit_fn, c, 1);
    }
    return S_OK;
}
static IRtwqAsyncCallbackVtbl g_rtwq_cb_vtbl = { rtwq_cb_qi, rtwq_cb_addref, rtwq_cb_release, rtwq_cb_params, rtwq_cb_invoke };

/* Periodic callback calling RtwqShutdown on sibling fiber */
static HANDLE g_per_ev;
static volatile LONG g_per_once;
static HRESULT g_per_hr;
static void rtwq_per_sib_fn(void *p)
{
    (void)p;
    g_per_hr = pRtwqShutdown();
}
static void CALLBACK rtwq_per_cb(IUnknown *ctx)
{
    (void)ctx;
    if (InterlockedCompareExchange(&g_per_once, 1, 0) == 0) {
        run_on_sibling_fiber(rtwq_per_sib_fn, NULL, 0);
        SetEvent(g_per_ev);
    }
}

/* PlatformEvents calling RtwqShutdown in InitializationComplete & RtwqStartup in ShutdownStart on sibling fiber */
typedef struct {
    IRtwqPlatformEvents iface;
    volatile LONG ref;
    volatile LONG in_init_test;
    volatile LONG in_shut_test;
    HRESULT init_shut_hr;
    HRESULT shut_start_hr;
} RtwqPlatEv;

static HRESULT WINAPI rpev_qi(IRtwqPlatformEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqPlatformEvents)) {
        *out = t; IRtwqPlatformEvents_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rpev_addref(IRtwqPlatformEvents *t) { return InterlockedIncrement(&((RtwqPlatEv *)t)->ref); }
static ULONG WINAPI rpev_release(IRtwqPlatformEvents *t) { return InterlockedDecrement(&((RtwqPlatEv *)t)->ref); }
static void rpev_sib_shutdown(void *p) { ((RtwqPlatEv *)p)->init_shut_hr = pRtwqShutdown(); }
static void rpev_sib_startup(void *p) { ((RtwqPlatEv *)p)->shut_start_hr = pRtwqStartup(); }
static HRESULT WINAPI rpev_init(IRtwqPlatformEvents *t)
{
    RtwqPlatEv *e = (RtwqPlatEv *)t;
    if (InterlockedCompareExchange(&e->in_init_test, 0, 1) == 1)
        run_on_sibling_fiber(rpev_sib_shutdown, e, 0);
    return S_OK;
}
static HRESULT WINAPI rpev_sstart(IRtwqPlatformEvents *t)
{
    RtwqPlatEv *e = (RtwqPlatEv *)t;
    if (InterlockedCompareExchange(&e->in_shut_test, 0, 1) == 1)
        run_on_sibling_fiber(rpev_sib_startup, e, 0);
    return S_OK;
}
static HRESULT WINAPI rpev_sdone(IRtwqPlatformEvents *t) { (void)t; return S_OK; }
static IRtwqPlatformEventsVtbl g_rpev_vtbl = { rpev_qi, rpev_addref, rpev_release, rpev_init, rpev_sstart, rpev_sdone };

static void test_rtworkq_fiber_exit_and_switches(void)
{
    HMODULE h = LoadLibraryA("rtworkq.dll");
    CHECK(h != NULL, "LoadLibrary(rtworkq.dll)");
    if (!h) return;
    pRtwqStartup = (void *)GetProcAddress(h, "RtwqStartup");
    pRtwqShutdown = (void *)GetProcAddress(h, "RtwqShutdown");
    pRtwqAllocateWorkQueue = (void *)GetProcAddress(h, "RtwqAllocateWorkQueue");
    pRtwqUnlockWorkQueue = (void *)GetProcAddress(h, "RtwqUnlockWorkQueue");
    pRtwqCreateAsyncResult = (void *)GetProcAddress(h, "RtwqCreateAsyncResult");
    pRtwqPutWorkItem = (void *)GetProcAddress(h, "RtwqPutWorkItem");
    pRtwqAddPeriodicCallback = (void *)GetProcAddress(h, "RtwqAddPeriodicCallback");
    pRtwqRemovePeriodicCallback = (void *)GetProcAddress(h, "RtwqRemovePeriodicCallback");
    pRtwqRegisterPlatformEvents = (void *)GetProcAddress(h, "RtwqRegisterPlatformEvents");
    pRtwqUnregisterPlatformEvents = (void *)GetProcAddress(h, "RtwqUnregisterPlatformEvents");
    CHECK(pRtwqStartup && pRtwqShutdown && pRtwqAllocateWorkQueue && pRtwqUnlockWorkQueue &&
          pRtwqCreateAsyncResult && pRtwqPutWorkItem && pRtwqAddPeriodicCallback &&
          pRtwqRemovePeriodicCallback && pRtwqRegisterPlatformEvents && pRtwqUnregisterPlatformEvents,
          "rtworkq exports loaded");

    /* (a) UserQueue callback sibling fiber calls RtwqUnlockWorkQueue */
    CHECK(pRtwqStartup() == S_OK, "RtwqStartup");
    {
        DWORD q = 0;
        CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == S_OK && q != 0, "RtwqAllocateWorkQueue");
        RtwqTestCb cb = { { &g_rtwq_cb_vtbl }, 1, q, 0, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
        IRtwqAsyncResult *ar = NULL;
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &ar) == S_OK && ar, "RtwqCreateAsyncResult");
        CHECK(pRtwqPutWorkItem(q, 0, ar) == S_OK, "RtwqPutWorkItem");
        IRtwqAsyncResult_Release(ar);
        DWORD wr = WaitForSingleObject(cb.ev_done, 5000);
        CHECK(wr == WAIT_OBJECT_0 && cb.hr_res == S_OK, "rtworkq UserQueue sibling-fiber unlock (wr=%lu hr=%#lx)",
              (unsigned long)wr, (unsigned long)cb.hr_res);
        CloseHandle(cb.ev_done);
    }

    /* (b) UserQueue callback sibling fiber calls ExitThread(0) on pool worker:
     * must not raise 0xC000071C and main thread RtwqUnlockWorkQueue must not hang! */
    {
        DWORD q = 0;
        CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &q) == S_OK && q != 0, "RtwqAllocateWorkQueue exit");
        RtwqTestCb cb = { { &g_rtwq_cb_vtbl }, 1, q, 1, CreateEventA(NULL, TRUE, FALSE, NULL), S_OK };
        IRtwqAsyncResult *ar = NULL;
        CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &ar) == S_OK && ar, "RtwqCreateAsyncResult exit");
        CHECK(pRtwqPutWorkItem(q, 0, ar) == S_OK, "RtwqPutWorkItem exit");
        IRtwqAsyncResult_Release(ar);
        DWORD wr = WaitForSingleObject(cb.ev_done, 5000);
        CHECK(wr == WAIT_OBJECT_0, "rtworkq exit callback ran (wr=%lu)", (unsigned long)wr);
        Sleep(30); /* let worker reach ExitThread */
        CHECK(pRtwqUnlockWorkQueue(q) == S_OK, "RtwqUnlockWorkQueue after off-fiber ExitThread");
        CloseHandle(cb.ev_done);
    }

    /* (c) Periodic callback sibling fiber calls RtwqShutdown */
    {
        g_per_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_per_once = 0;
        g_per_hr = E_FAIL;
        DWORD key = 0;
        CHECK(pRtwqAddPeriodicCallback(rtwq_per_cb, NULL, &key) == S_OK && key != 0, "RtwqAddPeriodicCallback");
        DWORD wr = WaitForSingleObject(g_per_ev, 5000);
        CHECK(wr == WAIT_OBJECT_0 && g_per_hr == S_OK, "periodic sibling-fiber RtwqShutdown (wr=%lu hr=%#lx)",
              (unsigned long)wr, (unsigned long)g_per_hr);
        CloseHandle(g_per_ev);
        Sleep(30);
    }

    /* (d) PlatformEvents sibling-fiber transitions (InitializationComplete -> RtwqShutdown; ShutdownStart -> RtwqStartup) */
    {
        RtwqPlatEv pev = { { &g_rpev_vtbl }, 1, 1, 0, E_FAIL, E_FAIL };
        CHECK(pRtwqRegisterPlatformEvents(&pev.iface) == S_OK, "RtwqRegisterPlatformEvents");
        CHECK(pRtwqStartup() == S_OK, "RtwqStartup with sibling-fiber RtwqShutdown in InitComplete");
        CHECK(pev.init_shut_hr == S_OK, "InitComplete sibling-fiber RtwqShutdown hr=%#lx", (unsigned long)pev.init_shut_hr);

        /* Now test ShutdownStart -> sibling-fiber RtwqStartup */
        CHECK(pRtwqStartup() == S_OK, "RtwqStartup #2");
        pev.in_shut_test = 1;
        CHECK(pRtwqShutdown() == S_OK, "RtwqShutdown with sibling-fiber RtwqStartup in ShutdownStart");
        CHECK(pev.shut_start_hr == S_OK, "ShutdownStart sibling-fiber RtwqStartup hr=%#lx", (unsigned long)pev.shut_start_hr);
        CHECK(pRtwqUnregisterPlatformEvents(&pev.iface) == S_OK, "RtwqUnregisterPlatformEvents");
        CHECK(pRtwqShutdown() == S_OK, "final RtwqShutdown");
    }
}

/* ============================================================================
 * 3. SIB-FIBER-EXIT-05: wmvcore same-thread fiber Close() + off-fiber ExitThread
 * ============================================================================ */
typedef struct {
    IWMReaderCallback iface;
    volatile LONG ref;
    IWMReader *reader;
    int mode; /* 0 = sibling fiber Close(); 1 = sibling fiber ExitThread(0) */
    HANDLE ev_done;
    HRESULT close_hr;
} WmvTestCb;

static HRESULT WINAPI wmv_qi(IWMReaderCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWMStatusCallback) || IsEqualIID(iid, &IID_IWMReaderCallback)) {
        *out = t; IWMReaderCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wmv_addref(IWMReaderCallback *t) { return InterlockedIncrement(&((WmvTestCb *)t)->ref); }
static ULONG WINAPI wmv_release(IWMReaderCallback *t) { return InterlockedDecrement(&((WmvTestCb *)t)->ref); }
static void wmv_sib_close(void *p)
{
    WmvTestCb *c = (WmvTestCb *)p;
    c->close_hr = IWMReader_Close(c->reader);
}
static void wmv_sib_exit(void *p)
{
    WmvTestCb *c = (WmvTestCb *)p;
    SetEvent(c->ev_done);
}
static HRESULT WINAPI wmv_on_status(IWMReaderCallback *t, WMT_STATUS st, HRESULT hr, WMT_ATTR_DATATYPE dt, BYTE *val, void *ctx)
{
    (void)hr; (void)dt; (void)val; (void)ctx;
    WmvTestCb *c = (WmvTestCb *)t;
    if (st == WMT_OPENED) {
        if (c->mode == 0) {
            run_on_sibling_fiber(wmv_sib_close, c, 0);
            SetEvent(c->ev_done);
        } else {
            run_on_sibling_fiber(wmv_sib_exit, c, 1);
        }
    }
    return S_OK;
}
static HRESULT WINAPI wmv_on_sample(IWMReaderCallback *t, DWORD out, QWORD t1, QWORD d, DWORD f, INSSBuffer *b, void *ctx)
{
    (void)t; (void)out; (void)t1; (void)d; (void)f; (void)b; (void)ctx;
    return S_OK;
}
static IWMReaderCallbackVtbl g_wmv_vtbl = { wmv_qi, wmv_addref, wmv_release, wmv_on_status, wmv_on_sample };

static BOOL write_tiny_wav(WCHAR *path_out)
{
    WCHAR dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir)) return FALSE;
    swprintf(path_out, MAX_PATH, L"%ls\\sib_fiber_exit2_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileW(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    /* 0.1s 8kHz 16-bit mono PCM WAV (1600 bytes of audio + 44-byte header) */
    uint8_t hdr[44] = {
        'R','I','F','F', 0x64,0x06,0x00,0x00, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1F,0,0, 0x80,0x3E,0,0, 2,0, 16,0,
        'd','a','t','a', 0x40,0x06,0x00,0x00
    };
    uint8_t pcm[1600];
    memset(pcm, 0, sizeof pcm);
    DWORD w = 0;
    BOOL ok = WriteFile(f, hdr, sizeof hdr, &w, NULL) && w == sizeof hdr &&
              WriteFile(f, pcm, sizeof pcm, &w, NULL) && w == sizeof pcm;
    CloseHandle(f);
    return ok;
}

static void test_wmvcore_fiber_close_and_off_fiber_exit(void)
{
    HMODULE h = LoadLibraryA("wmvcore.dll");
    if (!h) return;
    HRESULT (WINAPI *pWMCreateReader)(IUnknown *, DWORD, IWMReader **) = (void *)GetProcAddress(h, "WMCreateReader");
    if (!pWMCreateReader) return;

    WCHAR wav[MAX_PATH];
    CHECK(write_tiny_wav(wav), "write_tiny_wav");

    for (int mode = 0; mode < 2; mode++) {
        IWMReader *r = NULL;
        CHECK(pWMCreateReader(NULL, 0, &r) == S_OK && r, "wmv mode %d: WMCreateReader", mode);
        WmvTestCb cb = { { &g_wmv_vtbl }, 1, r, mode, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
        HRESULT hr = IWMReader_Open(r, wav, &cb.iface, NULL);
        if (hr == (HRESULT)NS_E_UNRECOGNIZED_STREAM_TYPE) {
            /* 32-bit builds without FFmpeg: skip gracefully */
            IWMReader_Release(r);
            CloseHandle(cb.ev_done);
            break;
        }
        CHECK(hr == S_OK, "wmv mode %d: IWMReader_Open hr=%#lx", mode, (unsigned long)hr);
        DWORD wr = WaitForSingleObject(cb.ev_done, 5000);
        CHECK(wr == WAIT_OBJECT_0, "wmv mode %d: WMT_OPENED callback ran (wr=%lu)", mode, (unsigned long)wr);
        if (mode == 0) {
            CHECK(cb.close_hr == S_OK, "wmv mode 0: sibling-fiber Close() hr=%#lx", (unsigned long)cb.close_hr);
        } else {
            Sleep(30); /* let delivery worker exit on sibling fiber */
            HRESULT chr = IWMReader_Close(r);
            CHECK(chr == S_OK || chr == (HRESULT)NS_E_INVALID_REQUEST,
                  "wmv mode 1: main Close() after off-fiber ExitThread hr=%#lx", (unsigned long)chr);
        }
        IWMReader_Release(r);
        CloseHandle(cb.ev_done);
    }
    DeleteFileW(wav);
}

/* ============================================================================
 * 4. SIB-FIBER-EXIT-05: dnsapi DnsStopMulticastQuery on sibling fiber
 * ============================================================================ */
typedef DNS_STATUS (WINAPI *pDnsStopMdns_t)(PMDNS_QUERY_HANDLE);
static pDnsStopMdns_t g_dns_stop;

typedef struct {
    MDNS_QUERY_HANDLE *mh;
    HANDLE ev_done;
    volatile LONG once;
    DNS_STATUS stop_rc;
    void (WINAPI *rec_free)(PDNS_RECORD, DNS_FREE_TYPE);
} DnsFibCtx;

static void dns_sib_stop_fn(void *p)
{
    DnsFibCtx *c = (DnsFibCtx *)p;
    c->stop_rc = g_dns_stop(c->mh);
}

static void WINAPI dns_mdns_cb(void *ctx, PMDNS_QUERY_HANDLE h, PDNS_QUERY_RESULT qr)
{
    (void)h;
    DnsFibCtx *c = (DnsFibCtx *)ctx;
    if (qr && qr->pQueryRecords && c->rec_free) c->rec_free(qr->pQueryRecords, DnsFreeRecordList);
    if (InterlockedCompareExchange(&c->once, 1, 0) == 0) {
        run_on_sibling_fiber(dns_sib_stop_fn, c, 0);
        SetEvent(c->ev_done);
    }
}

static void WINAPI dns_reg_cb(DWORD status, void *ctx, PDNS_SERVICE_INSTANCE inst)
{
    (void)status; (void)inst;
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_dnsapi_mdns_fiber_stop(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibrary(dnsapi.dll)");
    if (!h) return;
    PDNS_SERVICE_INSTANCE (WINAPI *fnCtor)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *) =
        (void *)GetProcAddress(h, "DnsServiceConstructInstance");
    void (WINAPI *fnFreeInst)(PDNS_SERVICE_INSTANCE) = (void *)GetProcAddress(h, "DnsServiceFreeInstance");
    void (WINAPI *fnRecFree)(PDNS_RECORD, DNS_FREE_TYPE) = (void *)GetProcAddress(h, "DnsRecordListFree");
    DWORD (WINAPI *fnReg)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL) = (void *)GetProcAddress(h, "DnsServiceRegister");
    DWORD (WINAPI *fnDeReg)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL) = (void *)GetProcAddress(h, "DnsServiceDeRegister");
    DNS_STATUS (WINAPI *fnStartMdns)(PMDNS_QUERY_REQUEST, PMDNS_QUERY_HANDLE) = (void *)GetProcAddress(h, "DnsStartMulticastQuery");
    g_dns_stop = (void *)GetProcAddress(h, "DnsStopMulticastQuery");
    if (!fnCtor || !fnFreeInst || !fnRecFree || !fnReg || !fnDeReg || !fnStartMdns || !g_dns_stop) return;

    WCHAR inst_name[128], host_name[128];
    DWORD pid = GetCurrentProcessId();
    swprintf(inst_name, 128, L"FibTest%lu._sibfib._tcp.local", (unsigned long)pid);
    swprintf(host_name, 128, L"fibhost%lu.local", (unsigned long)pid);
    IP4_ADDRESS ip4 = 0x0100007Fu; /* 127.0.0.1 */
    PDNS_SERVICE_INSTANCE inst = fnCtor(inst_name, host_name, &ip4, NULL, 42424, 0, 0, 0, NULL, NULL);
    CHECK(inst != NULL, "DnsServiceConstructInstance");
    if (!inst) return;

    HANDLE ev_reg = CreateEventA(NULL, TRUE, FALSE, NULL);
    DNS_SERVICE_REGISTER_REQUEST rreq;
    memset(&rreq, 0, sizeof rreq);
    rreq.Version = DNS_QUERY_REQUEST_VERSION1;
    rreq.pServiceInstance = inst;
    rreq.pRegisterCompletionCallback = dns_reg_cb;
    rreq.pQueryContext = ev_reg;
    rreq.unicastEnabled = FALSE;
    DNS_SERVICE_CANCEL rcan = { 0 };
    DWORD rrc = fnReg(&rreq, &rcan);
    CHECK(rrc == DNS_REQUEST_PENDING || rrc == ERROR_SUCCESS, "DnsServiceRegister rc=%lu", (unsigned long)rrc);
    WaitForSingleObject(ev_reg, 3000);

    MDNS_QUERY_HANDLE mh;
    memset(&mh, 0, sizeof mh);
    DnsFibCtx dctx = { &mh, CreateEventA(NULL, TRUE, FALSE, NULL), 0, (DNS_STATUS)-1, fnRecFree };
    MDNS_QUERY_REQUEST mreq;
    memset(&mreq, 0, sizeof mreq);
    mreq.Version = DNS_QUERY_REQUEST_VERSION1;
    mreq.Query = host_name;
    mreq.QueryType = DNS_TYPE_A;
    mreq.pQueryCallback = dns_mdns_cb;
    mreq.pQueryContext = &dctx;
    CHECK(fnStartMdns(&mreq, &mh) == ERROR_SUCCESS, "DnsStartMulticastQuery");
    DWORD wr = WaitForSingleObject(dctx.ev_done, 5000);
    CHECK(wr == WAIT_OBJECT_0 && dctx.stop_rc == ERROR_SUCCESS,
          "dnsapi sibling-fiber DnsStopMulticastQuery (wr=%lu rc=%ld)", (unsigned long)wr, (long)dctx.stop_rc);

    ResetEvent(ev_reg);
    fnDeReg(&rreq, NULL);
    WaitForSingleObject(ev_reg, 2000);
    fnFreeInst(inst);
    CloseHandle(ev_reg);
    CloseHandle(dctx.ev_done);
}

/* ============================================================================
 * 5. SIB-FIBER-EXIT-05 (orpc STA pin) & SIB-FIBER-EXIT-06 (CoGetCallContext)
 * ============================================================================ */
typedef struct {
    IUnknown iface;
    volatile LONG refs;
    volatile LONG calls;
    volatile LONG triggered;
} StaPinObj;

static HRESULT WINAPI stapin_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static void stapin_sib_uninit(void *p)
{
    (void)p;
    CoUninitialize();
}
static ULONG WINAPI stapin_addref(IUnknown *t)
{
    StaPinObj *o = (StaPinObj *)t;
    LONG r = InterlockedIncrement(&o->refs);
    LONG seq = InterlockedIncrement(&o->calls);
    /* 2nd AddRef is inside export_itf_add while e is pinned in exp_pinners on this STA thread */
    if (seq == 2 && InterlockedCompareExchange(&o->triggered, 1, 0) == 0)
        run_on_sibling_fiber(stapin_sib_uninit, NULL, 0);
    return (ULONG)r;
}
static ULONG WINAPI stapin_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((StaPinObj *)t)->refs); }
static IUnknownVtbl g_stapin_vtbl = { stapin_qi, stapin_addref, stapin_release };

static DWORD WINAPI orpc_sta_uninit_thread(void *p)
{
    (void)p;
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "STA CoInitializeEx");
    StaPinObj obj = { { &g_stapin_vtbl }, 1, 0, 0 };
    IStream *stm = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm, "CreateStreamOnHGlobal");
    if (stm) {
        (void)CoMarshalInterface(stm, &IID_IUnknown, &obj.iface, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        IStream_Release(stm);
    }
    CHECK(obj.triggered == 1, "STA pin sibling-fiber CoUninitialize triggered without deadlock");
    if (!obj.triggered) CoUninitialize();
    return 0;
}

/* SIB-FIBER-EXIT-06: Cross-process IStream server verifying CoGetCallContext / CoImpersonateClient on sibling fiber */
typedef struct {
    IStream iface;
    volatile LONG refs;
    volatile LONG calls;
    DWORD expected_client;
    DWORD mask;
    HANDLE ev_done;
} CallCtxStream;

static HRESULT WINAPI ccs_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        *out = s; IStream_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ccs_addref(IStream *s) { return InterlockedIncrement(&((CallCtxStream *)s)->refs); }
static ULONG WINAPI ccs_release(IStream *s) { return InterlockedDecrement(&((CallCtxStream *)s)->refs); }
static HRESULT WINAPI ccs_read(IStream *s, void *b, ULONG n, ULONG *g) { (void)s; (void)b; (void)n; if (g) *g = 0; return S_OK; }

typedef struct {
    CallCtxStream *s;
    int phase; /* 0 = query+impersonate on sib; 1 = revert on sib; 2 = leave impersonating on sib */
    DWORD bits;
} CcsSibArg;

static void ccs_sib_fn(void *p)
{
    CcsSibArg *a = (CcsSibArg *)p;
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
    } else if (a->phase == 2) {
        /* Leave impersonating when call returns: next call must start non-impersonating */
        if (CoImpersonateClient() == S_OK) a->bits |= 128u;
    }
}

static HRESULT WINAPI ccs_write(IStream *s, const void *b, ULONG n, ULONG *w)
{
    (void)b;
    CallCtxStream *c = (CallCtxStream *)s;
    LONG call_no = InterlockedIncrement(&c->calls);
    DWORD bits = 0;
    if (call_no == 1) {
        CcsSibArg a0 = { c, 0, 0 };
        run_on_sibling_fiber(ccs_sib_fn, &a0, 0);
        bits |= a0.bits;
        /* Back on Fiber A: impersonation set by Fiber B must be visible on Fiber A too! */
        IServerSecurity *sec = NULL;
        if (CoGetCallContext(&IID_IServerSecurity, (void **)&sec) == S_OK && sec) {
            if (IServerSecurity_IsImpersonating(sec)) bits |= 256u;
            IServerSecurity_Release(sec);
        }
        CcsSibArg a1 = { c, 1, 0 };
        run_on_sibling_fiber(ccs_sib_fn, &a1, 0);
        bits |= a1.bits;
        /* Back on Fiber A: revert done by Fiber B must be visible on Fiber A too! */
        if (CoGetCallContext(&IID_IServerSecurity, (void **)&sec) == S_OK && sec) {
            if (!IServerSecurity_IsImpersonating(sec)) bits |= 512u;
            IServerSecurity_Release(sec);
        }
        CcsSibArg a2 = { c, 2, 0 };
        run_on_sibling_fiber(ccs_sib_fn, &a2, 0);
        bits |= a2.bits;
    } else if (call_no == 2) {
        /* Second call: previous call's impersonation must have been automatically reverted */
        IServerSecurity *sec = NULL;
        if (CoGetCallContext(&IID_IServerSecurity, (void **)&sec) == S_OK && sec) {
            if (!IServerSecurity_IsImpersonating(sec)) bits |= 1024u;
            IServerSecurity_Release(sec);
        }
        SetEvent(c->ev_done);
    }
    if (w) *w = bits;
    return S_OK;
}
static HRESULT WINAPI ccs_seek(IStream *s, LARGE_INTEGER o, DWORD org, ULARGE_INTEGER *p) { (void)s; (void)o; (void)org; if (p) p->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ccs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI ccs_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ccs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ccs_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI ccs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return S_OK; }
static HRESULT WINAPI ccs_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof *st); st->type = STGTY_STREAM; return S_OK; }
static HRESULT WINAPI ccs_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_ccs_vtbl = {
    ccs_qi, ccs_addref, ccs_release, ccs_read, ccs_write, ccs_seek, ccs_setsize,
    ccs_copyto, ccs_commit, ccs_revert, ccs_lock, ccs_lock, ccs_stat, ccs_clone
};

static int run_child_orpc_server(const char *path_utf8, const char *ev_name)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return 90;
    CallCtxStream srv = { { &g_ccs_vtbl }, 1, 0, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
    IStream *mstm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &mstm)) || !mstm) return 91;
    if (FAILED(CoMarshalInterface(mstm, &IID_IStream, (IUnknown *)&srv.iface, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL))) return 92;
    HGLOBAL hg = NULL;
    GetHGlobalFromStream(mstm, &hg);
    SIZE_T sz = GlobalSize(hg);
    void *ptr = GlobalLock(hg);
    HANDLE hf = CreateFileA(path_utf8, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 93;
    DWORD wr = 0;
    WriteFile(hf, ptr, (DWORD)sz, &wr, NULL);
    CloseHandle(hf);
    GlobalUnlock(hg);
    IStream_Release(mstm);

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }

    DWORD t0 = GetTickCount();
    while (WaitForSingleObject(srv.ev_done, 0) != WAIT_OBJECT_0 && GetTickCount() - t0 < 8000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        MsgWaitForMultipleObjects(1, &srv.ev_done, FALSE, 20, QS_ALLINPUT);
    }
    /* Outside any incoming call, CoGetCallContext must return RPC_E_CALL_COMPLETE */
    IServerSecurity *sec = NULL;
    HRESULT out_hr = CoGetCallContext(&IID_IServerSecurity, (void **)&sec);
    if (sec) IServerSecurity_Release(sec);
    CloseHandle(srv.ev_done);
    CoUninitialize();
    return (out_hr == (HRESULT)RPC_E_CALL_COMPLETE) ? 0 : 94;
}

static void test_orpc_sta_uninit_and_call_context(void)
{
    /* (a) SIB-FIBER-EXIT-05: STA sibling-fiber CoUninitialize inside export pin */
    HANDLE ht = CreateThread(NULL, 0, orpc_sta_uninit_thread, NULL, 0, NULL);
    CHECK(ht != NULL, "CreateThread(orpc_sta_uninit_thread)");
    if (ht) {
        DWORD wr = WaitForSingleObject(ht, 5000);
        CHECK(wr == WAIT_OBJECT_0, "orpc STA sibling-fiber CoUninitialize returned without deadlock (wr=%lu)", (unsigned long)wr);
        CloseHandle(ht);
    }

    /* (b) SIB-FIBER-EXIT-06: Cross-process CoGetCallContext / CoImpersonateClient on sibling fiber */
    char dir[MAX_PATH], fpath[MAX_PATH], ev_name[64], arg[MAX_PATH + 128];
    GetTempPathA(MAX_PATH, dir);
    DWORD pid = GetCurrentProcessId();
    snprintf(fpath, sizeof fpath, "%s\\sib_orpc_obj_%lu.bin", dir, (unsigned long)pid);
    snprintf(ev_name, sizeof ev_name, "Local\\sib_orpc_rdy_%lu", (unsigned long)pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_name);
    snprintf(arg, sizeof arg, "--child-orpc-server \"%s\" %s", fpath, ev_name);

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 256], warg[MAX_PATH + 128];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    MultiByteToWideChar(CP_UTF8, 0, arg, -1, warg, MAX_PATH + 128);
    swprintf(cmd, MAX_PATH + 256, L"\"%ls\" %ls", exe, warg);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si; memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn --child-orpc-server");
    if (ok) {
        DWORD wr = WaitForSingleObject(ev_ready, 5000);
        CHECK(wr == WAIT_OBJECT_0, "orpc server ready (wr=%lu)", (unsigned long)wr);
        if (wr == WAIT_OBJECT_0) {
            CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "parent MTA CoInitializeEx");
            HANDLE hf = CreateFileA(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "open marshaled objref file");
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD sz = GetFileSize(hf, NULL);
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sz);
                void *ptr = GlobalLock(hg);
                DWORD rd = 0;
                ReadFile(hf, ptr, sz, &rd, NULL);
                GlobalUnlock(hg);
                CloseHandle(hf);
                IStream *mstm = NULL;
                CHECK(SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &mstm)) && mstm, "CreateStreamOnHGlobal parent");
                IStream *proxy = NULL;
                HRESULT uhr = CoUnmarshalInterface(mstm, &IID_IStream, (void **)&proxy);
                IStream_Release(mstm);
                CHECK(SUCCEEDED(uhr) && proxy != NULL, "CoUnmarshalInterface hr=%#lx", (unsigned long)uhr);
                if (proxy) {
                    ULONG bits1 = 0, bits2 = 0;
                    BYTE dummy = 1;
                    CHECK(IStream_Write(proxy, &dummy, 1, &bits1) == S_OK, "IStream_Write #1");
                    CHECK(bits1 == 1023u, "sibling-fiber CoGetCallContext/Impersonate bits=%#lx want 0x3ff", (unsigned long)bits1);
                    CHECK(IStream_Write(proxy, &dummy, 1, &bits2) == S_OK, "IStream_Write #2");
                    CHECK(bits2 == 1024u, "2nd call auto-revert bits=%#lx want 0x400", (unsigned long)bits2);
                    IStream_Release(proxy);
                }
            }
            CoUninitialize();
        }
        DWORD pwr = WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 0xFFFFFFFFu;
        if (pwr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
        else TerminateProcess(pi.hProcess, 998);
        CHECK(pwr == WAIT_OBJECT_0 && ec == 0, "orpc server child exited cleanly (pwr=%lu ec=%lu)", (unsigned long)pwr, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileA(fpath);
    CloseHandle(ev_ready);
}

/* ============================================================================
 * 6. SIB-FIBER-EXIT-05: ole32_storage CopyTo foreign dest -> sibling fiber DestroyElement(source)
 * ============================================================================ */
typedef struct {
    IStorage iface;
    volatile LONG refs;
    IStorage *root;
    HRESULT destroy_hr;
    int triggered;
} ForeignDstStg;

static HRESULT WINAPI fdst_qi(IStorage *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStorage)) { *out = s; IStorage_AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fdst_addref(IStorage *s) { return InterlockedIncrement(&((ForeignDstStg *)s)->refs); }
static ULONG WINAPI fdst_release(IStorage *s) { return InterlockedDecrement(&((ForeignDstStg *)s)->refs); }
static void fdst_sib_destroy(void *p)
{
    ForeignDstStg *f = (ForeignDstStg *)p;
    f->destroy_hr = IStorage_DestroyElement(f->root, L"src");
}
static HRESULT WINAPI fdst_create_stream(IStorage *s, const OLECHAR *name, DWORD m, DWORD r1, DWORD r2, IStream **out)
{
    (void)name; (void)m; (void)r1; (void)r2;
    ForeignDstStg *f = (ForeignDstStg *)s;
    if (out) *out = NULL;
    if (!f->triggered) {
        f->triggered = 1;
        run_on_sibling_fiber(fdst_sib_destroy, f, 0);
    }
    return E_ABORT;
}
static HRESULT WINAPI fdst_open_stream(IStorage *s, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o) { (void)s;(void)n;(void)r1;(void)m;(void)r2; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fdst_create_stg(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)s;(void)n;(void)m;(void)r1;(void)r2; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fdst_open_stg(IStorage *s, const OLECHAR *n, IStorage *p, DWORD m, SNB b, DWORD r, IStorage **o) { (void)s;(void)n;(void)p;(void)m;(void)b;(void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fdst_copy_to(IStorage *s, DWORD c, const IID *i, SNB b, IStorage *d) { (void)s;(void)c;(void)i;(void)b;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fdst_move(IStorage *s, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)s;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI fdst_commit(IStorage *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI fdst_revert(IStorage *s) { (void)s; return S_OK; }
static HRESULT WINAPI fdst_enum(IStorage *s, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o) { (void)s;(void)r1;(void)r2;(void)r3; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fdst_destroy(IStorage *s, const OLECHAR *n) { (void)s;(void)n; return S_OK; }
static HRESULT WINAPI fdst_rename(IStorage *s, const OLECHAR *o, const OLECHAR *n) { (void)s;(void)o;(void)n; return S_OK; }
static HRESULT WINAPI fdst_settimes(IStorage *s, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)s;(void)n;(void)c;(void)a;(void)m; return S_OK; }
static HRESULT WINAPI fdst_setclass(IStorage *s, REFCLSID c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI fdst_setbits(IStorage *s, DWORD b, DWORD m) { (void)s;(void)b;(void)m; return S_OK; }
static HRESULT WINAPI fdst_stat(IStorage *s, STATSTG *st, DWORD f) { (void)s;(void)f; memset(st, 0, sizeof *st); st->type = STGTY_STORAGE; return S_OK; }

static IStorageVtbl g_fdst_vtbl = {
    fdst_qi, fdst_addref, fdst_release, fdst_create_stream, fdst_open_stream, fdst_create_stg, fdst_open_stg,
    fdst_copy_to, fdst_move, fdst_commit, fdst_revert, fdst_enum, fdst_destroy, fdst_rename,
    fdst_settimes, fdst_setclass, fdst_setbits, fdst_stat
};

static void test_ole32_storage_fiber_copy_destroy(void)
{
    IStorage *root = NULL, *src = NULL;
    IStream *stm = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &root);
    CHECK(hr == S_OK && root != NULL, "StgCreateDocfile hr=%#lx", (unsigned long)hr);
    if (!root) return;
    hr = IStorage_CreateStorage(root, L"src", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &src);
    CHECK(hr == S_OK && src != NULL, "CreateStorage(src) hr=%#lx", (unsigned long)hr);
    if (src) {
        hr = IStorage_CreateStream(src, L"data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStream(data)");
        if (stm) {
            ULONG w = 0;
            IStream_Write(stm, "abcd", 4, &w);
            IStream_Release(stm);
        }
        ForeignDstStg fdst = { { &g_fdst_vtbl }, 1, root, S_OK, 0 };
        (void)IStorage_CopyTo(src, 0, NULL, NULL, &fdst.iface);
        CHECK(fdst.triggered == 1 && fdst.destroy_hr == STG_E_ACCESSDENIED,
              "ole32_storage sibling-fiber DestroyElement(src) during CopyTo hr=%#lx want STG_E_ACCESSDENIED",
              (unsigned long)fdst.destroy_hr);
        IStorage_Release(src);
    }
    IStorage_Release(root);
}

int main(int argc, char **argv)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    fn_NtTerminateThread = hnt ? (pNtTerminateThread)GetProcAddress(hnt, "NtTerminateThread") : NULL;

    if (argc >= 2 && strcmp(argv[1], "--child-tp-simple-sib") == 0) return run_child_tp_simple_sib();
    if (argc >= 2 && strcmp(argv[1], "--child-tp-simple-migrated") == 0) return run_child_tp_simple_migrated();
    if (argc >= 4 && strcmp(argv[1], "--child-orpc-server") == 0) return run_child_orpc_server(argv[2], argv[3]);

    test_tp_work_and_group_fiber_switch();
    test_tp_timer_and_wait_fiber_switch();
    test_tp_simple_nt_terminate();
    test_rtworkq_fiber_exit_and_switches();
    test_wmvcore_fiber_close_and_off_fiber_exit();
    test_dnsapi_mdns_fiber_stop();
    test_orpc_sta_uninit_and_call_context();
    test_ole32_storage_fiber_copy_destroy();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_SIB_FIBER_EXIT2_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_SIB_FIBER_EXIT2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
