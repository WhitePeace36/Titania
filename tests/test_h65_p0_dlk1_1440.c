/*
 * Regression tests for Hunt 65 P0 Deadlock/UAF Fixes:
 *   1. H65-DLK-01 (process.cpp, process_suspend.cpp, seh_host_unwind.cpp, fiber.cpp):
 *      - ExitThread() inside a host callback holding an at_end=true UnwindUndo (ETW enable
 *        callback) must run tt_undo_thread_ended(t) BEFORE DLL_THREAD_DETACH / FLS callbacks,
 *        BEFORE tt_fiber_thread_exiting() frees tt_cur_fiber_tls, and BEFORE tt_thread_finished()
 *        signals hThread.
 *      - Verified deterministically via an FLS callback that triggers EventUnregister() on a
 *        peer thread and waits for completion (100% deadlock if slot_unwind hadn't run yet),
 *        plus classic ETW (FiberObj + at_end=true) on a fiber thread and START_KILLED TerminateThread.
 *   2. H65-DLK-02 (rpc_rt.cpp):
 *      - t_call and t_call_impersonating moved from raw __thread to tt::FiberVal<>.
 *      - Live ncalrpc RPC server dispatch: Fiber A on T1 calls RpcImpersonateClient(NULL),
 *        switches to sibling Fiber B on T1 (Fiber B must see RPC_S_NO_CALL_ACTIVE), migrates
 *        Fiber A to T2 (Fiber A keeps t_call & client PID on T2, returns from dispatch,
 *        auto-reverts impersonation and deletes ServerCall on T2), then Fiber B on T1 queries
 *        RPC call APIs after ServerCall is freed (must return RPC_S_NO_CALL_ACTIVE, zero UAF).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <rpc.h>
#include <rpcndr.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. H65-DLK-01: ExitThread() at_end=true unwind ordering vs FLS / fiber TLS / WaitForSingleObject
 * ============================================================================ */

static const GUID g_etw_prov1 = {
    0x65d1c001u, 0x1440, 0x4565, { 0x81, 0x01, 0x65, 0x01, 0x00, 0x14, 0x40, 0x01 }
};
static const GUID g_etw_prov2 = {
    0x65d1c002u, 0x1440, 0x4565, { 0x82, 0x02, 0x65, 0x02, 0x00, 0x14, 0x40, 0x02 }
};
static const GUID g_etw_cls2 = {
    0x65d1c003u, 0x1440, 0x4565, { 0x83, 0x03, 0x65, 0x03, 0x00, 0x14, 0x40, 0x03 }
};

typedef struct {
    TRACEHANDLE sess;
    REGHANDLE reg;
    DWORD fls_idx;
    HANDLE ev_in_fls;
    HANDLE ev_unreg_done;
    volatile LONG cb_ran;
    volatile LONG fls_ran;
    volatile LONG fls_saw_unreg;
    volatile ULONG unreg_rc;
} EtwExitCtx;

static void WINAPI etw_exit_enable_cb(LPCGUID src, ULONG ctl, UCHAR lvl, ULONGLONG any,
                                      ULONGLONG all, PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{
    EtwExitCtx *c = (EtwExitCtx *)ctx;
    (void)src; (void)ctl; (void)lvl; (void)any; (void)all; (void)f;
    if (InterlockedExchange(&c->cb_ran, 1) == 0)
        ExitThread(42);
}

static void WINAPI etw_exit_fls_cb(PVOID val)
{
    EtwExitCtx *c = (EtwExitCtx *)val;
    if (!c) return;
    InterlockedExchange(&c->fls_ran, 1);
    /* Signal peer thread to call EventUnregister(c->reg) right now, while this thread is still
     * inside FLS teardown. Before H65-DLK-01, etw's at_end=true slot_unwind had NOT run yet
     * (p.cb_active remained 1 until ~at_end() after thread_trampoline returned), deadlocking
     * EventUnregister on the peer thread while this FLS callback waits on ev_unreg_done. */
    SetEvent(c->ev_in_fls);
    if (WaitForSingleObject(c->ev_unreg_done, 5000) == WAIT_OBJECT_0)
        InterlockedExchange(&c->fls_saw_unreg, 1);
}

static DWORD WINAPI etw_unreg_peer_proc(void *arg)
{
    EtwExitCtx *c = (EtwExitCtx *)arg;
    if (WaitForSingleObject(c->ev_in_fls, 5000) == WAIT_OBJECT_0) {
        c->unreg_rc = EventUnregister(c->reg);
        SetEvent(c->ev_unreg_done);
    }
    return 0;
}

static DWORD WINAPI etw_exit_worker_proc(void *arg)
{
    EtwExitCtx *c = (EtwExitCtx *)arg;
    FlsSetValue(c->fls_idx, c);
    EnableTraceEx2(c->sess, &g_etw_prov1, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0xFF, 0, 0, NULL);
    return 99; /* unreachable: etw_exit_enable_cb calls ExitThread(42) */
}

typedef struct {
    TRACEHANDLE sess;
    TRACEHANDLE reg;
    volatile LONG cb_ran;
} ClassicExitCtx;

static ULONG WINAPI classic_exit_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *len, PVOID buf)
{
    ClassicExitCtx *c = (ClassicExitCtx *)ctx;
    (void)code; (void)len; (void)buf;
    if (InterlockedExchange(&c->cb_ran, 1) == 0)
        ExitThread(43);
    return 0;
}

static DWORD WINAPI classic_fiber_worker_proc(void *arg)
{
    ClassicExitCtx *c = (ClassicExitCtx *)arg;
    void *f = ConvertThreadToFiber(NULL);
    if (!f) return 101;
    EnableTraceEx2(c->sess, &g_etw_prov2, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0xFF, 0, 0, NULL);
    ConvertFiberToThread();
    return 102;
}

static DWORD WINAPI dummy_suspended_proc(void *arg)
{
    (void)arg;
    return 55;
}

static void test_h65_dlk_01_exit_thread_at_end(void)
{
    struct { EVENT_TRACE_PROPERTIES p; char name[64]; } props;
    memset(&props, 0, sizeof props);
    props.p.Wnode.BufferSize = sizeof props;
    props.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.p.LoggerNameOffset = sizeof props.p;

    char sname[64];
    snprintf(sname, sizeof sname, "H65Dlk01Sess_%lu", (unsigned long)GetCurrentProcessId());
    TRACEHANDLE sess = 0;
    ULONG rc = StartTraceA(&sess, sname, &props.p);
    CHECK(rc == ERROR_SUCCESS && sess != 0, "StartTraceA rc=%lu", (unsigned long)rc);
    if (rc != ERROR_SUCCESS || !sess) return;

    /* Sub-test 1A: ExitThread inside ETW enable callback -> at_end=true slot_unwind runs BEFORE
     * FLS callback so peer thread's EventUnregister completes without deadlocking. */
    EtwExitCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.sess = sess;
    ctx.unreg_rc = (ULONG)-1;
    ctx.fls_idx = FlsAlloc(etw_exit_fls_cb);
    ctx.ev_in_fls = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_unreg_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.fls_idx != FLS_OUT_OF_INDEXES && ctx.ev_in_fls && ctx.ev_unreg_done, "setup 1A");

    rc = EventRegister(&g_etw_prov1, etw_exit_enable_cb, &ctx, &ctx.reg);
    CHECK(rc == ERROR_SUCCESS && ctx.reg != 0, "EventRegister rc=%lu", (unsigned long)rc);

    HANDLE hPeer = CreateThread(NULL, 0, etw_unreg_peer_proc, &ctx, 0, NULL);
    HANDLE hWorker = CreateThread(NULL, 0, etw_exit_worker_proc, &ctx, 0, NULL);
    CHECK(hPeer && hWorker, "create 1A threads");

    DWORD w1 = WaitForSingleObject(hWorker, 6000);
    DWORD w2 = WaitForSingleObject(hPeer, 6000);
    DWORD ec = 0;
    CHECK(w1 == WAIT_OBJECT_0, "1A worker exited without hang (w=%lu)", (unsigned long)w1);
    CHECK(w2 == WAIT_OBJECT_0, "1A peer EventUnregister finished without deadlock (w=%lu)", (unsigned long)w2);
    CHECK(GetExitCodeThread(hWorker, &ec) && ec == 42, "1A exit code=%lu expected 42", (unsigned long)ec);
    CHECK(ctx.cb_ran == 1 && ctx.fls_ran == 1, "1A cb_ran=%ld fls_ran=%ld", (long)ctx.cb_ran, (long)ctx.fls_ran);
    CHECK(ctx.fls_saw_unreg == 1 && ctx.unreg_rc == ERROR_SUCCESS,
          "1A fls_saw_unreg=%ld unreg_rc=%lu", (long)ctx.fls_saw_unreg, (unsigned long)ctx.unreg_rc);

    CloseHandle(hWorker);
    CloseHandle(hPeer);
    CloseHandle(ctx.ev_in_fls);
    CloseHandle(ctx.ev_unreg_done);
    FlsFree(ctx.fls_idx);

    /* Sub-test 1B: Classic ETW (FiberObj<ActiveClassicCb> + at_end=true slot_unwind) on a
     * fiber-converted worker calling ExitThread(43); immediate UnregisterTraceGuids after
     * WaitForSingleObject(hThread) must see completed cleanup with zero UAF/hang. */
    ClassicExitCtx cctx;
    memset(&cctx, 0, sizeof cctx);
    cctx.sess = sess;
    TRACE_GUID_REGISTRATION tgr[1] = { { &g_etw_cls2, NULL } };
    rc = RegisterTraceGuidsA(classic_exit_cb, &cctx, &g_etw_prov2, 1, tgr, NULL, NULL, &cctx.reg);
    CHECK(rc == ERROR_SUCCESS && cctx.reg != 0, "RegisterTraceGuidsA rc=%lu", (unsigned long)rc);

    HANDLE hFib = CreateThread(NULL, 0, classic_fiber_worker_proc, &cctx, 0, NULL);
    CHECK(hFib != NULL, "create 1B thread");
    DWORD wf = WaitForSingleObject(hFib, 6000);
    ec = 0;
    CHECK(wf == WAIT_OBJECT_0, "1B fiber worker exited (w=%lu)", (unsigned long)wf);
    CHECK(GetExitCodeThread(hFib, &ec) && ec == 43, "1B exit code=%lu expected 43", (unsigned long)ec);
    CHECK(cctx.cb_ran == 1, "1B classic_exit_cb ran=%ld", (long)cctx.cb_ran);
    rc = UnregisterTraceGuids(cctx.reg);
    CHECK(rc == ERROR_SUCCESS, "1B immediate UnregisterTraceGuids rc=%lu", (unsigned long)rc);
    CloseHandle(hFib);

    /* Sub-test 1C: START_KILLED path (CREATE_SUSPENDED + TerminateThread -> thread_let_go THREAD_ENDS). */
    HANDLE hSusp = CreateThread(NULL, 0, dummy_suspended_proc, NULL, CREATE_SUSPENDED, NULL);
    CHECK(hSusp != NULL, "create 1C suspended thread");
    CHECK(TerminateThread(hSusp, 77), "TerminateThread suspended");
    DWORD ws = WaitForSingleObject(hSusp, 5000);
    ec = 0;
    CHECK(ws == WAIT_OBJECT_0 && GetExitCodeThread(hSusp, &ec) && ec == 77,
          "1C START_KILLED w=%lu ec=%lu", (unsigned long)ws, (unsigned long)ec);
    CloseHandle(hSusp);

    ControlTraceA(sess, NULL, &props.p, EVENT_TRACE_CONTROL_STOP);
}

/* ============================================================================
 * 2. H65-DLK-02: Cross-thread fiber migration during live ncalrpc server dispatch
 * ============================================================================ */

typedef RPC_STATUS (WINAPI *pI_RpcBindingInqLocalClientPID_t)(RPC_BINDING_HANDLE, unsigned long *);

static const RPC_SYNTAX_IDENTIFIER g_ndr_syntax = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};
static const RPC_SYNTAX_IDENTIFIER g_rpc_if_id = {
    { 0x65d21440u, 0x1440, 0x4565, { 0x9B, 0x02, 0x65, 0x02, 0x08, 0x14, 0x40, 0xBB } },
    { 1, 0 }
};

typedef struct {
    pI_RpcBindingInqLocalClientPID_t pInqPid;
    void *volatile fiber_a;
    void *volatile fiber_b;
    void *volatile fiber_t2_orig;
    volatile DWORD t1_tid;
    volatile DWORD t2_tid;
    volatile LONG call_num;
    HANDLE ev_b_checked;
    HANDLE ev_call1_freed;
    HANDLE ev_t2_released;
    /* Observed results */
    RPC_STATUS st_a_t1_pid;
    unsigned long pid_a_t1;
    RPC_STATUS st_a_t1_imp;
    RPC_STATUS st_b_during_pid;
    RPC_STATUS st_b_during_imp;
    RPC_STATUS st_a_t2_pid;
    unsigned long pid_a_t2;
    RPC_STATUS st_a_t2_rev;
    RPC_STATUS st_a_t2_imp2;
    DWORD tid_a_after_mig;
    RPC_STATUS st_b_after_free_pid;
    RPC_STATUS st_b_after_free_rev;
    RPC_STATUS st_b_after_free_imp;
    DWORD tid_a_back_on_t1;
    RPC_STATUS st_a_call2_pid;
    volatile LONG stub_finished;
    /* ExitThread inside RPC stub -> FLS callback post-free t_call check */
    DWORD exit_fls_idx;
    HANDLE ev_exit_fls_done;
    RPC_STATUS st_exit_stub_pid;
    RPC_STATUS st_exit_fls_pid;
    RPC_STATUS st_exit_fls_imp;
    RPC_STATUS st_exit_fls_rev;
    volatile LONG exit_fls_ran;
} RpcMigCtx;

static RpcMigCtx g_rpc_mig;

static void WINAPI rpc_fiber_b_proc(void *arg)
{
    RpcMigCtx *c = (RpcMigCtx *)arg;
    unsigned long pid = 0xDEADBEEFu;
    /* While Fiber A is suspended mid-RPC on this same OS thread T1, Fiber B must NOT see Fiber A's call. */
    c->st_b_during_pid = c->pInqPid(NULL, &pid);
    c->st_b_during_imp = RpcImpersonateClient(NULL);

    /* Hand Fiber A to T2. */
    SetEvent(c->ev_b_checked);

    /* Wait until Fiber A finishes call #1 serve_call() + delete call on T2. */
    WaitForSingleObject(c->ev_call1_freed, 8000);

    /* Critical UAF check on T1 after call #1's ServerCall was freed on T2: raw __thread t_call
     * would still point to freed memory on T1 here. FiberVal returns NULL -> RPC_S_NO_CALL_ACTIVE. */
    pid = 0xDEADBEEFu;
    c->st_b_after_free_pid = c->pInqPid(NULL, &pid);
    c->st_b_after_free_rev = RpcRevertToSelf();
    c->st_b_after_free_imp = RpcImpersonateClient(NULL);

    /* Wait for T2 to hand Fiber A back during call #2 so T1 resumes its original conn_thread stack. */
    WaitForSingleObject(c->ev_t2_released, 8000);
    SwitchToFiber(c->fiber_a);
}

static DWORD WINAPI rpc_t2_proc(void *arg)
{
    RpcMigCtx *c = (RpcMigCtx *)arg;
    c->t2_tid = GetCurrentThreadId();
    if (WaitForSingleObject(c->ev_b_checked, 8000) != WAIT_OBJECT_0)
        return 1;
    void *orig = ConvertThreadToFiber(NULL);
    if (!orig) return 2;
    c->fiber_t2_orig = orig;
    /* Switch T2 onto Fiber A (inside call #1). Fiber A finishes call #1 (deleting ServerCall on T2),
     * then receives call #2 on T2 and switches back to orig so T2 exits cleanly. */
    SwitchToFiber(c->fiber_a);
    ConvertFiberToThread();
    SetEvent(c->ev_t2_released);
    return 0;
}

static void RPC_ENTRY rpc_mig_stub(PRPC_MESSAGE msg)
{
    RpcMigCtx *c = &g_rpc_mig;
    LONG n = InterlockedIncrement(&c->call_num);

    if (n == 1) {
        c->t1_tid = GetCurrentThreadId();

        unsigned long pid = 0;
        c->st_a_t1_pid = c->pInqPid(NULL, &pid);
        c->pid_a_t1 = pid;
        c->st_a_t1_imp = RpcImpersonateClient(NULL);

        void *fa = ConvertThreadToFiber(NULL);
        if (fa) {
            c->fiber_a = fa;
            void *fb = CreateFiber(0, rpc_fiber_b_proc, c);
            if (fb) {
                c->fiber_b = fb;
                /* Yields T1 to Fiber B; resumes on T2 when rpc_t2_proc switches to fa! */
                SwitchToFiber(fb);
            }
        }

        /* Now executing Fiber A on Thread T2! */
        c->tid_a_after_mig = GetCurrentThreadId();
        pid = 0;
        c->st_a_t2_pid = c->pInqPid(NULL, &pid);
        c->pid_a_t2 = pid;
        c->st_a_t2_rev = RpcRevertToSelf();
        /* Re-impersonate on T2 and intentionally leave active so serve_call must auto-revert it. */
        c->st_a_t2_imp2 = RpcImpersonateClient(NULL);

        msg->BufferLength = 4;
        if (I_RpcGetBuffer(msg) == 0 && msg->Buffer) {
            DWORD resp = 0x00C0FFEEu;
            memcpy(msg->Buffer, &resp, 4);
        }
        return;
    }

    /* Call #2 enters on T2 (same conn_thread on Fiber A); bounce Fiber A back to T1 for clean exit. */
    if (c->fiber_t2_orig)
        SwitchToFiber(c->fiber_t2_orig);

    /* Now back on T1! */
    c->tid_a_back_on_t1 = GetCurrentThreadId();
    unsigned long pid2 = 0;
    c->st_a_call2_pid = c->pInqPid(NULL, &pid2);
    if (c->fiber_b) {
        DeleteFiber(c->fiber_b);
        c->fiber_b = NULL;
    }
    ConvertFiberToThread();

    msg->BufferLength = 4;
    if (I_RpcGetBuffer(msg) == 0 && msg->Buffer) {
        DWORD resp = 0x00C0FFE2u;
        memcpy(msg->Buffer, &resp, 4);
    }
    InterlockedExchange(&c->stub_finished, 1);
}

static void WINAPI rpc_exit_fls_cb(PVOID val)
{
    RpcMigCtx *c = (RpcMigCtx *)val;
    if (!c) return;
    unsigned long pid = 0xDEADBEEFu;
    c->st_exit_fls_pid = c->pInqPid(NULL, &pid);
    c->st_exit_fls_imp = RpcImpersonateClient(NULL);
    c->st_exit_fls_rev = RpcRevertToSelf();
    InterlockedExchange(&c->exit_fls_ran, 1);
    SetEvent(c->ev_exit_fls_done);
}

static void RPC_ENTRY rpc_exit_fls_stub(PRPC_MESSAGE msg)
{
    RpcMigCtx *c = &g_rpc_mig;
    (void)msg;
    unsigned long pid = 0;
    c->st_exit_stub_pid = c->pInqPid(NULL, &pid);
    FlsSetValue(c->exit_fls_idx, c);
    /* ExitThread inside RPC server dispatch: tt_ExitThread runs serve_call_unwind (clearing t_call
     * and retiring call) + tt_retire_obj_drain (deleting call) BEFORE rpc_exit_fls_cb runs. */
    ExitThread(0);
}

static void test_h65_dlk_02_rpc_fiber_migration(void)
{
    HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
    if (!rpc) rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "rpcrt4.dll loaded");
    if (!rpc) return;

    memset(&g_rpc_mig, 0, sizeof g_rpc_mig);
    g_rpc_mig.pInqPid = (pI_RpcBindingInqLocalClientPID_t)(void *)GetProcAddress(rpc, "I_RpcBindingInqLocalClientPID");
    CHECK(g_rpc_mig.pInqPid != NULL, "I_RpcBindingInqLocalClientPID found");
    if (!g_rpc_mig.pInqPid) return;

    g_rpc_mig.ev_b_checked = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_mig.ev_call1_freed = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_mig.ev_t2_released = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_mig.ev_exit_fls_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_mig.exit_fls_idx = FlsAlloc(rpc_exit_fls_cb);
    CHECK(g_rpc_mig.ev_b_checked && g_rpc_mig.ev_call1_freed && g_rpc_mig.ev_t2_released &&
          g_rpc_mig.ev_exit_fls_done && g_rpc_mig.exit_fls_idx != FLS_OUT_OF_INDEXES, "create rpc events/fls");

    static RPC_DISPATCH_FUNCTION fns[] = { rpc_mig_stub, rpc_exit_fls_stub };
    static RPC_DISPATCH_TABLE dt = { 2, fns, 0 };
    static RPC_SERVER_INTERFACE srv_if;
    memset(&srv_if, 0, sizeof srv_if);
    srv_if.Length = sizeof srv_if;
    srv_if.InterfaceId = g_rpc_if_id;
    srv_if.TransferSyntax = g_ndr_syntax;
    srv_if.DispatchTable = &dt;

    char ep[64], sb[128];
    snprintf(ep, sizeof ep, "h65_dlk02_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(sb, sizeof sb, "ncalrpc:[%s]", ep);

    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == 0, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIf(&srv_if, NULL, NULL) == 0, "RpcServerRegisterIf");
    CHECK(RpcServerListen(1, 10, TRUE) == 0, "RpcServerListen");

    HANDLE hT2 = CreateThread(NULL, 0, rpc_t2_proc, &g_rpc_mig, 0, NULL);
    CHECK(hT2 != NULL, "CreateThread T2");

    RPC_CLIENT_INTERFACE ci;
    memset(&ci, 0, sizeof ci);
    ci.Length = sizeof ci;
    ci.InterfaceId = g_rpc_if_id;
    ci.TransferSyntax = g_ndr_syntax;

    RPC_BINDING_HANDLE ch = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)sb, &ch) == 0 && ch != NULL, "RpcBindingFromStringBindingA");
    if (ch) {
        /* Call #1: Fiber A migrates T1 -> T2, completes serve_call, and frees ServerCall on T2. */
        RPC_MESSAGE m;
        memset(&m, 0, sizeof m);
        m.Handle = ch;
        m.RpcInterfaceInformation = &ci;
        m.BufferLength = 4;
        CHECK(I_RpcGetBuffer(&m) == 0 && m.Buffer != NULL, "client call1 I_RpcGetBuffer");
        if (m.Buffer) {
            DWORD req = 0x55AA1234u;
            memcpy(m.Buffer, &req, 4);
            RPC_STATUS st = I_RpcSendReceive(&m);
            CHECK(st == 0 && m.Buffer && m.BufferLength >= 4, "call1 I_RpcSendReceive st=%ld", (long)st);
            if (st == 0 && m.Buffer && m.BufferLength >= 4) {
                DWORD resp = 0;
                memcpy(&resp, m.Buffer, 4);
                CHECK(resp == 0x00C0FFEEu, "call1 reply=0x%08lx expected 0x00C0FFEE", (unsigned long)resp);
                I_RpcFreeBuffer(&m);
            }
        }
        /* Give serve_call() on T2 a brief beat after write_all() to finish delete call, then wake Fiber B on T1. */
        Sleep(30);
        SetEvent(g_rpc_mig.ev_call1_freed);

        /* Call #2 on same connection: hands Fiber A back from T2 -> T1 so both T1 and T2 exit cleanly. */
        memset(&m, 0, sizeof m);
        m.Handle = ch;
        m.RpcInterfaceInformation = &ci;
        m.BufferLength = 4;
        CHECK(I_RpcGetBuffer(&m) == 0 && m.Buffer != NULL, "client call2 I_RpcGetBuffer");
        if (m.Buffer) {
            DWORD req = 0x55AA5678u;
            memcpy(m.Buffer, &req, 4);
            RPC_STATUS st = I_RpcSendReceive(&m);
            CHECK(st == 0 && m.Buffer && m.BufferLength >= 4, "call2 I_RpcSendReceive st=%ld", (long)st);
            if (st == 0 && m.Buffer && m.BufferLength >= 4) {
                DWORD resp = 0;
                memcpy(&resp, m.Buffer, 4);
                CHECK(resp == 0x00C0FFE2u, "call2 reply=0x%08lx expected 0x00C0FFE2", (unsigned long)resp);
                I_RpcFreeBuffer(&m);
            }
        }
        RpcBindingFree(&ch);
    }

    DWORD wt2 = WaitForSingleObject(hT2, 8000);
    CHECK(wt2 == WAIT_OBJECT_0, "T2 exited cleanly (w=%lu)", (unsigned long)wt2);

    DWORD my_pid = GetCurrentProcessId();
    CHECK(g_rpc_mig.stub_finished == 1, "rpc_mig_stub call #2 completed");
    CHECK(g_rpc_mig.st_a_t1_pid == 0 && g_rpc_mig.pid_a_t1 == my_pid,
          "Fiber A on T1 InqPID st=%ld pid=%lu", (long)g_rpc_mig.st_a_t1_pid, g_rpc_mig.pid_a_t1);
    CHECK(g_rpc_mig.st_a_t1_imp == 0, "Fiber A on T1 Impersonate st=%ld", (long)g_rpc_mig.st_a_t1_imp);
    CHECK(g_rpc_mig.st_b_during_pid == RPC_S_NO_CALL_ACTIVE,
          "Fiber B on T1 during call InqPID=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_b_during_pid);
    CHECK(g_rpc_mig.st_b_during_imp == RPC_S_NO_CALL_ACTIVE,
          "Fiber B on T1 during call Impersonate=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_b_during_imp);
    CHECK(g_rpc_mig.tid_a_after_mig == g_rpc_mig.t2_tid && g_rpc_mig.t2_tid != g_rpc_mig.t1_tid,
          "Fiber A migrated T1=%lu -> T2=%lu (got %lu)",
          (unsigned long)g_rpc_mig.t1_tid, (unsigned long)g_rpc_mig.t2_tid, (unsigned long)g_rpc_mig.tid_a_after_mig);
    CHECK(g_rpc_mig.st_a_t2_pid == 0 && g_rpc_mig.pid_a_t2 == my_pid,
          "Fiber A on T2 InqPID st=%ld pid=%lu", (long)g_rpc_mig.st_a_t2_pid, g_rpc_mig.pid_a_t2);
    CHECK(g_rpc_mig.st_a_t2_rev == 0 && g_rpc_mig.st_a_t2_imp2 == 0,
          "Fiber A on T2 Revert=%ld ReImp=%ld", (long)g_rpc_mig.st_a_t2_rev, (long)g_rpc_mig.st_a_t2_imp2);
    CHECK(g_rpc_mig.st_b_after_free_pid == RPC_S_NO_CALL_ACTIVE,
          "Fiber B on T1 post-free InqPID=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_b_after_free_pid);
    CHECK(g_rpc_mig.st_b_after_free_rev == RPC_S_NO_CALL_ACTIVE,
          "Fiber B on T1 post-free Revert=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_b_after_free_rev);
    CHECK(g_rpc_mig.st_b_after_free_imp == RPC_S_NO_CALL_ACTIVE,
          "Fiber B on T1 post-free Impersonate=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_b_after_free_imp);
    CHECK(g_rpc_mig.tid_a_back_on_t1 == g_rpc_mig.t1_tid && g_rpc_mig.st_a_call2_pid == 0,
          "Fiber A returned to T1=%lu (got %lu) call2 st=%ld",
          (unsigned long)g_rpc_mig.t1_tid, (unsigned long)g_rpc_mig.tid_a_back_on_t1, (long)g_rpc_mig.st_a_call2_pid);

    CloseHandle(hT2);
    CloseHandle(g_rpc_mig.ev_b_checked);
    CloseHandle(g_rpc_mig.ev_call1_freed);
    CloseHandle(g_rpc_mig.ev_t2_released);

    /* Sub-test 2B: RPC server handler calls ExitThread(0); FLS callback on exiting RPC worker
     * must observe RPC_S_NO_CALL_ACTIVE (not freed ServerCall* UAF). */
    RPC_BINDING_HANDLE ch2 = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)sb, &ch2) == 0 && ch2 != NULL, "2B FromString");
    if (ch2) {
        RPC_MESSAGE m;
        memset(&m, 0, sizeof m);
        m.Handle = ch2;
        m.RpcInterfaceInformation = &ci;
        m.ProcNum = 1;
        m.BufferLength = 4;
        CHECK(I_RpcGetBuffer(&m) == 0 && m.Buffer != NULL, "2B I_RpcGetBuffer");
        if (m.Buffer) {
            DWORD req = 0x11223344u;
            memcpy(m.Buffer, &req, 4);
            RPC_STATUS st = I_RpcSendReceive(&m);
            CHECK(st != 0, "2B I_RpcSendReceive fails cleanly when server thread calls ExitThread (st=%ld)", (long)st);
            if (st == 0 && m.Buffer) I_RpcFreeBuffer(&m);
        }
        RpcBindingFree(&ch2);
    }
    DWORD wfls = WaitForSingleObject(g_rpc_mig.ev_exit_fls_done, 6000);
    CHECK(wfls == WAIT_OBJECT_0 && g_rpc_mig.exit_fls_ran == 1,
          "2B FLS callback ran after ExitThread in RPC stub (w=%lu ran=%ld)",
          (unsigned long)wfls, (long)g_rpc_mig.exit_fls_ran);
    CHECK(g_rpc_mig.st_exit_stub_pid == 0, "2B stub InqPID st=%ld", (long)g_rpc_mig.st_exit_stub_pid);
    CHECK(g_rpc_mig.st_exit_fls_pid == RPC_S_NO_CALL_ACTIVE,
          "2B FLS InqPID=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_exit_fls_pid);
    CHECK(g_rpc_mig.st_exit_fls_imp == RPC_S_NO_CALL_ACTIVE,
          "2B FLS Impersonate=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_exit_fls_imp);
    CHECK(g_rpc_mig.st_exit_fls_rev == RPC_S_NO_CALL_ACTIVE,
          "2B FLS Revert=%ld expected RPC_S_NO_CALL_ACTIVE", (long)g_rpc_mig.st_exit_fls_rev);
    CloseHandle(g_rpc_mig.ev_exit_fls_done);
    FlsFree(g_rpc_mig.exit_fls_idx);

    CHECK(RpcMgmtStopServerListening(NULL) == 0, "RpcMgmtStopServerListening");
    CHECK(RpcMgmtWaitServerListen() == 0, "RpcMgmtWaitServerListen");
    CHECK(RpcServerUnregisterIf(&srv_if, NULL, 1) == 0, "RpcServerUnregisterIf");
}

int main(void)
{
    test_h65_dlk_01_exit_thread_at_end();
    test_h65_dlk_02_rpc_fiber_migration();

    if (g_fails == 0) {
        printf("TEST_H65_P0_DLK1_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H65_P0_DLK1_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
