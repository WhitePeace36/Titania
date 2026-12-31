/* Regression test for Hunt 65 P0 H65-DLK-03 & H65-DLK-07 (wnf, upnp, dshow_base, threadpool):
 * 1. src/wnf.cpp: fiber-keyed running_fid (Mode A cross-thread migration unsubscribe &
 *    Mode B same-thread sibling fiber isolation) + OOM-guarded WNF store/sub ops.
 * 2. src/threadpool.cpp: FiberVal<waiter *> tp_in_waiter (Mode A cross-thread migration
 *    WT_EXECUTEINWAITTHREAD peer UnregisterWaitEx & Mode B same-thread sibling fiber isolation).
 * 3. src/upnp.cpp: fiber-keyed worker_fid (Mode A cross-thread migration CancelAsyncFind &
 *    finder Release inside SearchComplete, plus normal cross-thread blocking CancelAsyncFind).
 * 4. src/dshow_base.cpp: fiber-keyed ds::thread_wait / ds::thread_join (Mode A cross-thread
 *    migration IBaseFilter::Stop inside Renderer::eos_thread_proc, plus normal cross-thread Stop).
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); InterlockedIncrement(&g_fails); } } while (0)

/* ==================================================================
 * Reusable Worker-Callback Cross-Thread Fiber Migration (Mode A)
 *   Callback runs on worker thread T1 (Fiber f_cb).
 *   Converts T1 to fiber, switches to f_park on T1, spawns T2 which
 *   resumes f_cb on T2, executes action_fn() ON T2 (different OS TID),
 *   returns f_cb to T2's main fiber (T2 exits), f_park switches back
 *   to f_cb on T1, deletes f_park and ConvertFiberToThread().
 * ================================================================== */
typedef void (*mig_action_fn)(void *ctx);

typedef struct {
    mig_action_fn action;
    void *ctx;
    void *volatile f_cb;
    void *volatile f_park;
    void *volatile f_t2_main;
    DWORD tid_t1;
    DWORD tid_t2;
    volatile LONG ran_on_t2;
} WorkerMig;

static DWORD WINAPI wmig_thread_t2(void *p)
{
    WorkerMig *m = (WorkerMig *)p;
    m->tid_t2 = GetCurrentThreadId();
    m->f_t2_main = ConvertThreadToFiber(NULL);
    CHECK(m->f_t2_main != NULL);
    if (m->f_t2_main && m->f_cb)
        SwitchToFiber(m->f_cb);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void WINAPI wmig_park_proc(void *p)
{
    WorkerMig *m = (WorkerMig *)p;
    CHECK(GetCurrentThreadId() == m->tid_t1);
    HANDLE t2 = CreateThread(NULL, 0, wmig_thread_t2, m, 0, NULL);
    CHECK(t2 != NULL);
    if (t2) {
        CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0);
        CloseHandle(t2);
    }
    SwitchToFiber(m->f_cb);
}

static void run_on_migrated_worker_fiber(mig_action_fn action, void *ctx)
{
    WorkerMig m;
    memset(&m, 0, sizeof m);
    m.action = action;
    m.ctx = ctx;
    m.tid_t1 = GetCurrentThreadId();
    m.f_cb = ConvertThreadToFiber(NULL);
    CHECK(m.f_cb != NULL);
    if (!m.f_cb) return;
    m.f_park = CreateFiber(0, wmig_park_proc, &m);
    CHECK(m.f_park != NULL);
    if (!m.f_park) {
        ConvertFiberToThread();
        return;
    }
    /* Switch to f_park on T1 -> T2 resumes f_cb on T2. */
    SwitchToFiber(m.f_park);
    /* Now running on T2! */
    CHECK(GetCurrentThreadId() == m.tid_t2);
    CHECK(m.tid_t2 != m.tid_t1);
    m.action(m.ctx);
    InterlockedExchange(&m.ran_on_t2, 1);
    /* Return to T2's main fiber so T2 exits and f_park switches us back to T1. */
    SwitchToFiber(m.f_t2_main);
    /* Back on T1! */
    CHECK(GetCurrentThreadId() == m.tid_t1);
    CHECK(m.ran_on_t2 == 1);
    DeleteFiber(m.f_park);
    CHECK(ConvertFiberToThread());
}

/* ==================================================================
 * 1. src/wnf.cpp: WNF_SHEL_FOREGROUND callback unsubscribe
 *    Mode A: cross-thread fiber migration unsubscribe (no deadlock)
 *    Mode B: same-thread sibling fiber isolation (must wait for f_cb)
 * ================================================================== */
typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *fn_NtQueryWnfStateData)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_RtlSubscribeWnf)(void **, ULONGLONG, ULONG, void *, void *, const void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlUnsubscribeWnfWait)(void *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateWnfStateName)(ULONGLONG *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
typedef NTSTATUS_ (WINAPI *fn_NtSubscribeWnfStateChange)(const ULONGLONG *, ULONG, ULONG, ULONGLONG *);
typedef NTSTATUS_ (WINAPI *fn_NtUpdateWnfStateData)(const ULONGLONG *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtDeleteWnfStateName)(const ULONGLONG *);

static const ULONGLONG kWnfFg = 0x0D83063EA3BC7875ULL;
static fn_NtQueryWnfStateData pNtQueryWnf;
static fn_RtlSubscribeWnf pRtlSubWnf;
static fn_RtlUnsubscribeWnfWait pRtlUnsubWnfWait;

static struct {
    void *sub;
    HANDLE ev_done;
    volatile LONG entered;
    volatile LONG unsub_ok;
} g_wnf_a;

static void wnf_mode_a_action(void *ctx)
{
    (void)ctx;
    NTSTATUS_ st = pRtlUnsubWnfWait(g_wnf_a.sub);
    CHECK(st == 0);
    if (st == 0) InterlockedExchange(&g_wnf_a.unsub_ok, 1);
}

static NTSTATUS_ WINAPI wnf_mode_a_cb(ULONGLONG state, ULONG stamp, const void *type, void *ctx, const void *buf, ULONG sz)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)sz;
    if (InterlockedCompareExchange(&g_wnf_a.entered, 1, 0) == 0) {
        run_on_migrated_worker_fiber(wnf_mode_a_action, NULL);
        SetEvent(g_wnf_a.ev_done);
    }
    return 0;
}

/* Mode B for WNF: f_cb runs sub2 callback on T1, switches to sibling f_sib on T1;
 * T2 resumes f_cb and holds it inside sub2 callback; f_sib calls RtlUnsubscribeWnf(sub2) on T1
 * (must block until T3 releases f_cb); sub_bounce (same stamp!) bounces f_cb back to T1 cleanly. */
static struct {
    void *sub_target;
    void *sub_bounce;
    void *volatile f_cb;
    void *volatile f_sib;
    void *volatile f_t2_main;
    DWORD tid_t1;
    DWORD tid_t2;
    HANDLE ev_on_t2;
    HANDLE ev_sib_entered;
    HANDLE ev_cb_release;
    HANDLE ev_sib_done;
    HANDLE ev_bounce_done;
    volatile LONG target_entered;
    volatile LONG bounce_entered;
    volatile LONG cb_leaving;
    volatile LONG sib_done;
    volatile LONG sib_premature;
} g_wnf_b;

static DWORD WINAPI wnf_b_t2(void *p)
{
    (void)p;
    g_wnf_b.tid_t2 = GetCurrentThreadId();
    g_wnf_b.f_t2_main = ConvertThreadToFiber(NULL);
    CHECK(g_wnf_b.f_t2_main != NULL);
    if (g_wnf_b.f_t2_main && g_wnf_b.f_cb)
        SwitchToFiber(g_wnf_b.f_cb);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI wnf_b_releaser(void *p)
{
    (void)p;
    CHECK(WaitForSingleObject(g_wnf_b.ev_sib_entered, 10000) == WAIT_OBJECT_0);
    Sleep(70);
    if (InterlockedCompareExchange(&g_wnf_b.sib_done, 0, 0) != 0)
        InterlockedExchange(&g_wnf_b.sib_premature, 1);
    SetEvent(g_wnf_b.ev_cb_release);
    return 0;
}

static void WINAPI wnf_b_sib_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_wnf_b.tid_t1);
    HANDLE t2 = CreateThread(NULL, 0, wnf_b_t2, NULL, 0, NULL);
    CHECK(t2 != NULL);
    CHECK(WaitForSingleObject(g_wnf_b.ev_on_t2, 10000) == WAIT_OBJECT_0);

    HANDLE t3 = CreateThread(NULL, 0, wnf_b_releaser, NULL, 0, NULL);
    CHECK(t3 != NULL);

    /* Sibling fiber on SAME OS thread T1 calls RtlUnsubscribeWnfWait: MUST block! */
    SetEvent(g_wnf_b.ev_sib_entered);
    CHECK(pRtlUnsubWnfWait(g_wnf_b.sub_target) == 0);
    InterlockedExchange(&g_wnf_b.sib_done, 1);
    CHECK(InterlockedCompareExchange(&g_wnf_b.cb_leaving, 0, 0) == 1);

    CHECK(WaitForSingleObject(t3, 10000) == WAIT_OBJECT_0);
    CloseHandle(t3);
    SetEvent(g_wnf_b.ev_sib_done);

    /* Wait for T2 to exit (sub_bounce returns f_cb -> f_t2_main), then switch f_cb back to T1. */
    CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0);
    CloseHandle(t2);
    SwitchToFiber(g_wnf_b.f_cb);
}

static NTSTATUS_ WINAPI wnf_b_target_cb(ULONGLONG state, ULONG stamp, const void *type, void *ctx, const void *buf, ULONG sz)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)sz;
    if (InterlockedCompareExchange(&g_wnf_b.target_entered, 1, 0) == 0) {
        g_wnf_b.tid_t1 = GetCurrentThreadId();
        g_wnf_b.f_cb = ConvertThreadToFiber(NULL);
        g_wnf_b.f_sib = CreateFiber(0, wnf_b_sib_proc, NULL);
        CHECK(g_wnf_b.f_cb && g_wnf_b.f_sib);
        if (g_wnf_b.f_cb && g_wnf_b.f_sib) {
            SwitchToFiber(g_wnf_b.f_sib);
            /* Resumed on T2! Stay inside callback until releaser checks sib_done == 0. */
            CHECK(GetCurrentThreadId() == g_wnf_b.tid_t2);
            CHECK(g_wnf_b.tid_t2 != g_wnf_b.tid_t1);
            SetEvent(g_wnf_b.ev_on_t2);
            CHECK(WaitForSingleObject(g_wnf_b.ev_cb_release, 10000) == WAIT_OBJECT_0);
            InterlockedExchange(&g_wnf_b.cb_leaving, 1);
        }
    }
    return 0;
}

static NTSTATUS_ WINAPI wnf_b_bounce_cb(ULONGLONG state, ULONG stamp, const void *type, void *ctx, const void *buf, ULONG sz)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)sz;
    if (InterlockedCompareExchange(&g_wnf_b.bounce_entered, 1, 0) == 0) {
        CHECK(WaitForSingleObject(g_wnf_b.ev_sib_done, 10000) == WAIT_OBJECT_0);
        /* Return f_cb from T2 back to T1 via f_t2_main -> t2 exit -> f_sib -> f_cb. */
        SwitchToFiber(g_wnf_b.f_t2_main);
        CHECK(GetCurrentThreadId() == g_wnf_b.tid_t1);
        DeleteFiber(g_wnf_b.f_sib);
        CHECK(ConvertFiberToThread());
        CHECK(pRtlUnsubWnfWait(g_wnf_b.sub_bounce) == 0);
        SetEvent(g_wnf_b.ev_bounce_done);
    }
    return 0;
}

static void pump_until(HANDLE ev, DWORD ms_total)
{
    DWORD start = GetTickCount();
    MSG msg;
    while (GetTickCount() - start < ms_total) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        if (WaitForSingleObject(ev, 20) == WAIT_OBJECT_0) return;
    }
}

static void test_wnf(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryWnf = (fn_NtQueryWnfStateData)(void *)GetProcAddress(nt, "NtQueryWnfStateData");
    pRtlSubWnf = (fn_RtlSubscribeWnf)(void *)GetProcAddress(nt, "RtlSubscribeWnfStateChangeNotification");
    pRtlUnsubWnfWait = (fn_RtlUnsubscribeWnfWait)(void *)GetProcAddress(nt, "RtlUnsubscribeWnfNotificationWaitForCompletion");
    CHECK(pNtQueryWnf && pRtlSubWnf && pRtlUnsubWnfWait);
    if (!pNtQueryWnf || !pRtlSubWnf || !pRtlUnsubWnfWait) return;

    /* Mode A: cross-thread fiber migration unsubscribe */
    memset(&g_wnf_a, 0, sizeof g_wnf_a);
    g_wnf_a.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    ULONG stamp = 0, sz = 4;
    DWORD pid = 0;
    CHECK(pNtQueryWnf(&kWnfFg, NULL, NULL, &stamp, &pid, &sz) == 0);
    CHECK(pRtlSubWnf(&g_wnf_a.sub, kWnfFg, stamp, (void *)wnf_mode_a_cb, NULL, NULL, 0, 0) == 0 && g_wnf_a.sub);
    HWND w = CreateWindowExA(0, "STATIC", "h65_wnf_a", WS_OVERLAPPEDWINDOW, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
    CHECK(w != NULL);
    ShowWindow(w, SW_SHOW);
    pump_until(g_wnf_a.ev_done, 10000);
    CHECK(g_wnf_a.entered == 1);
    CHECK(g_wnf_a.unsub_ok == 1);
    CloseHandle(g_wnf_a.ev_done);

    /* Mode B: same-thread sibling fiber isolation (trigger fg change via DestroyWindow(w)) */
    memset(&g_wnf_b, 0, sizeof g_wnf_b);
    g_wnf_b.ev_on_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_wnf_b.ev_sib_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_wnf_b.ev_cb_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_wnf_b.ev_sib_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_wnf_b.ev_bounce_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    sz = 4;
    CHECK(pNtQueryWnf(&kWnfFg, NULL, NULL, &stamp, &pid, &sz) == 0);
    CHECK(pRtlSubWnf(&g_wnf_b.sub_target, kWnfFg, stamp, (void *)wnf_b_target_cb, NULL, NULL, 0, 0) == 0);
    CHECK(pRtlSubWnf(&g_wnf_b.sub_bounce, kWnfFg, stamp, (void *)wnf_b_bounce_cb, NULL, NULL, 0, 0) == 0);
    DestroyWindow(w);
    pump_until(g_wnf_b.ev_bounce_done, 10000);
    CHECK(g_wnf_b.target_entered == 1);
    CHECK(g_wnf_b.sib_done == 1);
    CHECK(g_wnf_b.sib_premature == 0);
    CHECK(g_wnf_b.bounce_entered == 1);
    CloseHandle(g_wnf_b.ev_on_t2);
    CloseHandle(g_wnf_b.ev_sib_entered);
    CloseHandle(g_wnf_b.ev_cb_release);
    CloseHandle(g_wnf_b.ev_sib_done);
    CloseHandle(g_wnf_b.ev_bounce_done);

    /* Sanity check guarded WNF state name/sub/update paths (H65-DLK-07 #7) */
    fn_NtCreateWnfStateName pCreateWnf = (fn_NtCreateWnfStateName)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
    fn_NtSubscribeWnfStateChange pSubChange = (fn_NtSubscribeWnfStateChange)(void *)GetProcAddress(nt, "NtSubscribeWnfStateChange");
    fn_NtUpdateWnfStateData pUpdWnf = (fn_NtUpdateWnfStateData)(void *)GetProcAddress(nt, "NtUpdateWnfStateData");
    fn_NtDeleteWnfStateName pDelWnf = (fn_NtDeleteWnfStateName)(void *)GetProcAddress(nt, "NtDeleteWnfStateName");
    if (pCreateWnf && pSubChange && pUpdWnf && pDelWnf) {
        BYTE sd[20];
        memset(sd, 0, sizeof sd);
        sd[0] = 1; /* Revision */
        sd[2] = 0x00; sd[3] = 0x80; /* SE_SELF_RELATIVE */
        ULONGLONG sname = 0, sub_id = 0;
        CHECK(pCreateWnf(&sname, 3 /* Temporary */, 2 /* Session */, FALSE, NULL, 64, sd) == 0 && sname != 0);
        CHECK(pSubChange(&sname, 0, 1, &sub_id) == 0 && sub_id != 0);
        DWORD payload = 0x12345678u;
        CHECK(pUpdWnf(&sname, &payload, sizeof payload, NULL, NULL, 0, 0) == 0);
        CHECK(pDelWnf(&sname) == 0);
    }
}

/* ==================================================================
 * 2. src/threadpool.cpp: WT_EXECUTEINWAITTHREAD peer UnregisterWaitEx
 *    Mode A: cross-thread fiber migration peer unregister (no deadlock)
 *    Mode B: same-thread sibling fiber isolation (must wait for W1)
 * ================================================================== */
static struct {
    HANDLE w1;
    HANDLE w2;
    HANDLE w3;
    HANDLE ev_done;
    volatile LONG peer_unreg_ok;
} g_tp_a;

static void tp_mode_a_action(void *ctx)
{
    (void)ctx;
    /* Unregister BOTH an armed peer (w2) AND an already-signaled same-batch peer (w3) from T2! */
    BOOL ok2 = UnregisterWaitEx(g_tp_a.w2, INVALID_HANDLE_VALUE);
    BOOL ok3 = UnregisterWaitEx(g_tp_a.w3, INVALID_HANDLE_VALUE);
    CHECK(ok2 && ok3);
    if (ok2 && ok3) InterlockedExchange(&g_tp_a.peer_unreg_ok, 1);
}

static void CALLBACK tp_a_w1_cb(void *ctx, BOOLEAN timed_out)
{
    (void)ctx; (void)timed_out;
    run_on_migrated_worker_fiber(tp_mode_a_action, NULL);
    SetEvent(g_tp_a.ev_done);
}

static void CALLBACK tp_a_dummy_cb(void *ctx, BOOLEAN timed_out)
{
    (void)ctx; (void)timed_out;
}

static struct {
    HANDLE w1;
    HANDLE w2;
    HANDLE w_back;
    HANDLE ev_back;
    void *volatile f_cb;
    void *volatile f_sib;
    void *volatile f_t2_main;
    DWORD tid_t1;
    DWORD tid_t2;
    HANDLE ev_on_t2;
    HANDLE ev_sib_entered;
    HANDLE ev_cb_release;
    HANDLE ev_done;
    volatile LONG cb_leaving;
    volatile LONG sib_done;
    volatile LONG sib_premature;
} g_tp_b;

static DWORD WINAPI tp_b_t2(void *p)
{
    (void)p;
    g_tp_b.tid_t2 = GetCurrentThreadId();
    g_tp_b.f_t2_main = ConvertThreadToFiber(NULL);
    CHECK(g_tp_b.f_t2_main != NULL);
    if (g_tp_b.f_t2_main && g_tp_b.f_cb)
        SwitchToFiber(g_tp_b.f_cb);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI tp_b_releaser(void *p)
{
    (void)p;
    CHECK(WaitForSingleObject(g_tp_b.ev_sib_entered, 10000) == WAIT_OBJECT_0);
    Sleep(70);
    if (InterlockedCompareExchange(&g_tp_b.sib_done, 0, 0) != 0)
        InterlockedExchange(&g_tp_b.sib_premature, 1);
    SetEvent(g_tp_b.ev_cb_release);
    return 0;
}

static void WINAPI tp_b_sib_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_tp_b.tid_t1);
    HANDLE t2 = CreateThread(NULL, 0, tp_b_t2, NULL, 0, NULL);
    CHECK(t2 != NULL);
    CHECK(WaitForSingleObject(g_tp_b.ev_on_t2, 10000) == WAIT_OBJECT_0);

    HANDLE t3 = CreateThread(NULL, 0, tp_b_releaser, NULL, 0, NULL);
    CHECK(t3 != NULL);

    /* Sibling fiber on SAME waiter OS thread T1 unregisters W1: MUST wait until f_cb leaves W1! */
    SetEvent(g_tp_b.ev_sib_entered);
    CHECK(UnregisterWaitEx(g_tp_b.w1, INVALID_HANDLE_VALUE));
    InterlockedExchange(&g_tp_b.sib_done, 1);
    CHECK(InterlockedCompareExchange(&g_tp_b.cb_leaving, 0, 0) == 1);
    CHECK(UnregisterWaitEx(g_tp_b.w2, INVALID_HANDLE_VALUE));

    CHECK(WaitForSingleObject(t3, 10000) == WAIT_OBJECT_0);
    CloseHandle(t3);

    /* Bounce f_cb back to T1 via w_back on ev_back so waiter thread T1 stays intact. */
    SetEvent(g_tp_b.ev_back);
    CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0);
    CloseHandle(t2);
    SwitchToFiber(g_tp_b.f_cb);
}

static void CALLBACK tp_b_w1_cb(void *ctx, BOOLEAN timed_out)
{
    (void)ctx; (void)timed_out;
    g_tp_b.tid_t1 = GetCurrentThreadId();
    g_tp_b.f_cb = ConvertThreadToFiber(NULL);
    g_tp_b.f_sib = CreateFiber(0, tp_b_sib_proc, NULL);
    CHECK(g_tp_b.f_cb && g_tp_b.f_sib);
    if (g_tp_b.f_cb && g_tp_b.f_sib) {
        SwitchToFiber(g_tp_b.f_sib);
        CHECK(GetCurrentThreadId() == g_tp_b.tid_t2);
        CHECK(g_tp_b.tid_t2 != g_tp_b.tid_t1);
        SetEvent(g_tp_b.ev_on_t2);
        CHECK(WaitForSingleObject(g_tp_b.ev_cb_release, 10000) == WAIT_OBJECT_0);
        InterlockedExchange(&g_tp_b.cb_leaving, 1);
    }
}

static void CALLBACK tp_b_back_cb(void *ctx, BOOLEAN timed_out)
{
    (void)ctx; (void)timed_out;
    SwitchToFiber(g_tp_b.f_t2_main);
    CHECK(GetCurrentThreadId() == g_tp_b.tid_t1);
    DeleteFiber(g_tp_b.f_sib);
    CHECK(ConvertFiberToThread());
    SetEvent(g_tp_b.ev_done);
}

static void test_threadpool_waiter(void)
{
    /* Mode A: cross-thread fiber migration inside WT_EXECUTEINWAITTHREAD */
    memset(&g_tp_a, 0, sizeof g_tp_a);
    g_tp_a.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev3 = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(RegisterWaitForSingleObject(&g_tp_a.w1, ev1, tp_a_w1_cb, NULL, INFINITE,
                                      WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD));
    CHECK(RegisterWaitForSingleObject(&g_tp_a.w2, ev2, tp_a_dummy_cb, NULL, INFINITE,
                                      WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD));
    CHECK(RegisterWaitForSingleObject(&g_tp_a.w3, ev3, tp_a_dummy_cb, NULL, INFINITE,
                                      WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD));
    SetEvent(ev1);
    SetEvent(ev3);
    CHECK(WaitForSingleObject(g_tp_a.ev_done, 10000) == WAIT_OBJECT_0);
    CHECK(g_tp_a.peer_unreg_ok == 1);
    CHECK(UnregisterWaitEx(g_tp_a.w1, INVALID_HANDLE_VALUE));
    CloseHandle(ev1); CloseHandle(ev2); CloseHandle(ev3); CloseHandle(g_tp_a.ev_done);

    /* Mode B: same-thread sibling fiber isolation */
    memset(&g_tp_b, 0, sizeof g_tp_b);
    g_tp_b.ev_on_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_b.ev_sib_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_b.ev_cb_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_b.ev_back = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_b.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE b_ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE b_ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(RegisterWaitForSingleObject(&g_tp_b.w1, b_ev1, tp_b_w1_cb, NULL, INFINITE,
                                      WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD));
    CHECK(RegisterWaitForSingleObject(&g_tp_b.w2, b_ev2, tp_a_dummy_cb, NULL, INFINITE,
                                      WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD));
    CHECK(RegisterWaitForSingleObject(&g_tp_b.w_back, g_tp_b.ev_back, tp_b_back_cb, NULL, INFINITE,
                                      WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD));
    SetEvent(b_ev1);
    CHECK(WaitForSingleObject(g_tp_b.ev_done, 10000) == WAIT_OBJECT_0);
    CHECK(g_tp_b.sib_done == 1);
    CHECK(g_tp_b.sib_premature == 0);
    CHECK(UnregisterWaitEx(g_tp_b.w_back, INVALID_HANDLE_VALUE));
    CloseHandle(b_ev1); CloseHandle(b_ev2);
    CloseHandle(g_tp_b.ev_on_t2); CloseHandle(g_tp_b.ev_sib_entered);
    CloseHandle(g_tp_b.ev_cb_release); CloseHandle(g_tp_b.ev_back); CloseHandle(g_tp_b.ev_done);
}

/* Mode B2: migrated TP_WORK callback (with & without DisassociateCurrentThreadFromCallback):
 * sibling fiber on originating pool thread T1 calls CloseThreadpoolCleanupGroupMembers and
 * MUST wait until f_cb finishes on T2 (pins both is_self_owner & self_disassoc_count). */
static struct {
    int do_disassoc;
    PTP_POOL pool;
    PTP_CLEANUP_GROUP grp;
    PTP_WORK w_back;
    void *volatile f_cb;
    void *volatile f_sib;
    void *volatile f_t2_main;
    DWORD tid_t1;
    DWORD tid_t2;
    HANDLE ev_on_t2;
    HANDLE ev_sib_entered;
    HANDLE ev_cb_release;
    HANDLE ev_done;
    volatile LONG cb_leaving;
    volatile LONG sib_done;
    volatile LONG sib_premature;
} g_tp_w;

static DWORD WINAPI tp_w_t2(void *p)
{
    (void)p;
    g_tp_w.tid_t2 = GetCurrentThreadId();
    g_tp_w.f_t2_main = ConvertThreadToFiber(NULL);
    CHECK(g_tp_w.f_t2_main != NULL);
    if (g_tp_w.f_t2_main && g_tp_w.f_cb)
        SwitchToFiber(g_tp_w.f_cb);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI tp_w_releaser(void *p)
{
    (void)p;
    CHECK(WaitForSingleObject(g_tp_w.ev_sib_entered, 10000) == WAIT_OBJECT_0);
    Sleep(70);
    if (InterlockedCompareExchange(&g_tp_w.sib_done, 0, 0) != 0)
        InterlockedExchange(&g_tp_w.sib_premature, 1);
    SetEvent(g_tp_w.ev_cb_release);
    return 0;
}

static void WINAPI tp_w_sib_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_tp_w.tid_t1);
    HANDLE t2 = CreateThread(NULL, 0, tp_w_t2, NULL, 0, NULL);
    CHECK(t2 != NULL);
    CHECK(WaitForSingleObject(g_tp_w.ev_on_t2, 10000) == WAIT_OBJECT_0);

    HANDLE t3 = CreateThread(NULL, 0, tp_w_releaser, NULL, 0, NULL);
    CHECK(t3 != NULL);

    SetEvent(g_tp_w.ev_sib_entered);
    CloseThreadpoolCleanupGroupMembers(g_tp_w.grp, FALSE, NULL);
    InterlockedExchange(&g_tp_w.sib_done, 1);
    CHECK(InterlockedCompareExchange(&g_tp_w.cb_leaving, 0, 0) == 1);

    CHECK(WaitForSingleObject(t3, 10000) == WAIT_OBJECT_0);
    CloseHandle(t3);

    /* Bounce f_cb back to T1 via w_back on the single-worker pool so pool thread T1 exits cleanly. */
    SubmitThreadpoolWork(g_tp_w.w_back);
    CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0);
    CloseHandle(t2);
    SwitchToFiber(g_tp_w.f_cb);
}

static void CALLBACK tp_w_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    if (g_tp_w.do_disassoc) DisassociateCurrentThreadFromCallback(inst);
    g_tp_w.tid_t1 = GetCurrentThreadId();
    g_tp_w.f_cb = ConvertThreadToFiber(NULL);
    g_tp_w.f_sib = CreateFiber(0, tp_w_sib_proc, NULL);
    CHECK(g_tp_w.f_cb && g_tp_w.f_sib);
    if (g_tp_w.f_cb && g_tp_w.f_sib) {
        SwitchToFiber(g_tp_w.f_sib);
        CHECK(GetCurrentThreadId() == g_tp_w.tid_t2);
        CHECK(g_tp_w.tid_t2 != g_tp_w.tid_t1);
        SetEvent(g_tp_w.ev_on_t2);
        CHECK(WaitForSingleObject(g_tp_w.ev_cb_release, 10000) == WAIT_OBJECT_0);
        InterlockedExchange(&g_tp_w.cb_leaving, 1);
    }
}

static void CALLBACK tp_w_back_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    SwitchToFiber(g_tp_w.f_t2_main);
    CHECK(GetCurrentThreadId() == g_tp_w.tid_t1);
    DeleteFiber(g_tp_w.f_sib);
    CHECK(ConvertFiberToThread());
    SetEvent(g_tp_w.ev_done);
}

static void test_threadpool_work_migrated_group(void)
{
    for (int dis = 0; dis < 2; dis++) {
        memset(&g_tp_w, 0, sizeof g_tp_w);
        g_tp_w.do_disassoc = dis;
        g_tp_w.pool = CreateThreadpool(NULL);
        CHECK(g_tp_w.pool != NULL);
        SetThreadpoolThreadMaximum(g_tp_w.pool, 1);
        CHECK(SetThreadpoolThreadMinimum(g_tp_w.pool, 1));
        g_tp_w.grp = CreateThreadpoolCleanupGroup();
        CHECK(g_tp_w.grp != NULL);
        g_tp_w.ev_on_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_tp_w.ev_sib_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_tp_w.ev_cb_release = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_tp_w.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);

        TP_CALLBACK_ENVIRON env_grp, env_back;
        InitializeThreadpoolEnvironment(&env_grp);
        SetThreadpoolCallbackPool(&env_grp, g_tp_w.pool);
        SetThreadpoolCallbackCleanupGroup(&env_grp, g_tp_w.grp, NULL);
        InitializeThreadpoolEnvironment(&env_back);
        SetThreadpoolCallbackPool(&env_back, g_tp_w.pool);

        PTP_WORK w = CreateThreadpoolWork(tp_w_work_cb, NULL, &env_grp);
        g_tp_w.w_back = CreateThreadpoolWork(tp_w_back_cb, NULL, &env_back);
        CHECK(w != NULL && g_tp_w.w_back != NULL);
        SubmitThreadpoolWork(w);
        CHECK(WaitForSingleObject(g_tp_w.ev_done, 10000) == WAIT_OBJECT_0);
        CHECK(g_tp_w.sib_done == 1);
        CHECK(g_tp_w.sib_premature == 0);
        WaitForThreadpoolWorkCallbacks(g_tp_w.w_back, FALSE);
        CloseThreadpoolWork(g_tp_w.w_back);
        CloseThreadpoolCleanupGroupMembers(g_tp_w.grp, FALSE, NULL);
        CloseThreadpoolCleanupGroup(g_tp_w.grp);
        DestroyThreadpoolEnvironment(&env_grp);
        DestroyThreadpoolEnvironment(&env_back);
        CloseThreadpool(g_tp_w.pool);
        CloseHandle(g_tp_w.ev_on_t2);
        CloseHandle(g_tp_w.ev_sib_entered);
        CloseHandle(g_tp_w.ev_cb_release);
        CloseHandle(g_tp_w.ev_done);
    }
}

/* Mode B3 (review #5599 Item 1): 2-worker fiber swap reusing T1's tp_worker_cb across generations.
 * T1 (F1, gen 1) and T2 (F2) swap fibers so F2 returns to worker_main on T1 while F1 stays inside C1 on T2.
 * F2 runs C3 (gen 2) and C3b (gen 3) on T1's reused slot1:
 *   (a) F2 parked on T1 while stale F1 (gen 1) switches on T2 -> must NOT corrupt slot1 tid to T2 (no deadlock).
 *   (b) F2 migrated to T3 while stale F1 (gen 1) parks on T2 -> must NOT corrupt slot1 tid to 0 (must wait for T3). */
static struct {
    PTP_POOL pool;
    PTP_CLEANUP_GROUP grp_a;
    PTP_CLEANUP_GROUP grp_b;
    PTP_WORK w_back;
    void *volatile f1;
    void *volatile f2;
    void *volatile f1_hop;
    void *volatile f2_hop;
    void *volatile f1_dummy;
    void *volatile f_sib_a;
    void *volatile f_sib_b;
    void *volatile f_t3_main;
    DWORD tid_t1;
    DWORD tid_t2;
    DWORD tid_t3;
    HANDLE ev_both_in;
    volatile LONG entered;
    HANDLE ev_t1_parked;
    HANDLE ev_t2_parked;
    HANDLE ev_f2_on_t1;
    HANDLE ev_f1_on_t2;
    HANDLE ev_f1_switch_a;
    HANDLE ev_f1_switched_a;
    HANDLE ev_f1_park_b;
    HANDLE ev_f1_parked_b;
    HANDLE ev_f1_unpark_b;
    HANDLE ev_f1_finish;
    HANDLE ev_c1_done;
    HANDLE ev_a_done;
    HANDLE ev_b_on_t3;
    HANDLE ev_b_sib_in;
    HANDLE ev_b_release;
    HANDLE ev_b_done;
    volatile LONG b_cb_leaving;
    volatile LONG b_sib_done;
    volatile LONG b_sib_premature;
} g_swap;

static void WINAPI swap_f1_dummy_proc(void *p)
{
    (void)p;
    /* Mode (a): immediately switch back to F1 on T2 (triggers tid=T2 write attempt from stale gen 1). */
    SwitchToFiber(g_swap.f1);
    /* Mode (b): F1 parked onto us (triggers tid=0 write attempt from stale gen 1); hold until F_sib_b finishes. */
    SetEvent(g_swap.ev_f1_parked_b);
    CHECK(WaitForSingleObject(g_swap.ev_f1_unpark_b, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f1);
}

static void WINAPI swap_f1_hop_proc(void *p)
{
    (void)p;
    SetEvent(g_swap.ev_t1_parked);
    CHECK(WaitForSingleObject(g_swap.ev_t2_parked, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f2);
}

static void WINAPI swap_f2_hop_proc(void *p)
{
    (void)p;
    SetEvent(g_swap.ev_t2_parked);
    CHECK(WaitForSingleObject(g_swap.ev_t1_parked, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f1);
}

static void CALLBACK swap_c1_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    g_swap.tid_t1 = GetCurrentThreadId();
    g_swap.f1 = ConvertThreadToFiber(NULL);
    g_swap.f1_hop = CreateFiber(0, swap_f1_hop_proc, NULL);
    g_swap.f1_dummy = CreateFiber(0, swap_f1_dummy_proc, NULL);
    CHECK(g_swap.f1 && g_swap.f1_hop && g_swap.f1_dummy);
    if (InterlockedIncrement(&g_swap.entered) == 2) SetEvent(g_swap.ev_both_in);
    CHECK(WaitForSingleObject(g_swap.ev_both_in, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f1_hop);
    /* Now running on T2 while still inside C1 (stale gen 1 of T1's slot1)! */
    CHECK(GetCurrentThreadId() == g_swap.tid_t2);
    SetEvent(g_swap.ev_f1_on_t2);

    /* Case (a): bounce to f1_dummy and back on T2 while F2 is parked on T1 (gen 2). */
    CHECK(WaitForSingleObject(g_swap.ev_f1_switch_a, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f1_dummy);
    SetEvent(g_swap.ev_f1_switched_a);

    /* Case (b): park onto f1_dummy on T2 while F2 is migrated on T3 (gen 3). */
    CHECK(WaitForSingleObject(g_swap.ev_f1_park_b, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f1_dummy);

    CHECK(WaitForSingleObject(g_swap.ev_f1_finish, 10000) == WAIT_OBJECT_0);
    DeleteFiber(g_swap.f1_dummy);
    DeleteFiber(g_swap.f2_hop);
    CHECK(ConvertFiberToThread());
    SetEvent(g_swap.ev_c1_done);
}

static void CALLBACK swap_c2_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    g_swap.tid_t2 = GetCurrentThreadId();
    g_swap.f2 = ConvertThreadToFiber(NULL);
    g_swap.f2_hop = CreateFiber(0, swap_f2_hop_proc, NULL);
    CHECK(g_swap.f2 && g_swap.f2_hop);
    if (InterlockedIncrement(&g_swap.entered) == 2) SetEvent(g_swap.ev_both_in);
    CHECK(WaitForSingleObject(g_swap.ev_both_in, 10000) == WAIT_OBJECT_0);
    SwitchToFiber(g_swap.f2_hop);
    /* Now running on T1! Return to worker_main on T1 so T1 reuses slot1 for C3/C3b. */
    CHECK(GetCurrentThreadId() == g_swap.tid_t1);
    DeleteFiber(g_swap.f1_hop);
    SetEvent(g_swap.ev_f2_on_t1);
}

static void WINAPI swap_sib_a_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_swap.tid_t1);
    /* Trigger stale gen-1 F1 switch on T2 while F2 (gen 2) is parked on T1. */
    SetEvent(g_swap.ev_f1_switch_a);
    CHECK(WaitForSingleObject(g_swap.ev_f1_switched_a, 10000) == WAIT_OBJECT_0);
    /* Must NOT deadlock: slot1 gen 2 is still parked on T1. */
    CloseThreadpoolCleanupGroupMembers(g_swap.grp_a, FALSE, NULL);
    SwitchToFiber(g_swap.f2);
}

static void CALLBACK swap_c3a_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    CHECK(GetCurrentThreadId() == g_swap.tid_t1);
    g_swap.f_sib_a = CreateFiber(0, swap_sib_a_proc, NULL);
    CHECK(g_swap.f_sib_a != NULL);
    if (g_swap.f_sib_a) {
        SwitchToFiber(g_swap.f_sib_a);
        DeleteFiber(g_swap.f_sib_a);
    }
    SetEvent(g_swap.ev_a_done);
}

static DWORD WINAPI swap_t3(void *p)
{
    (void)p;
    g_swap.tid_t3 = GetCurrentThreadId();
    g_swap.f_t3_main = ConvertThreadToFiber(NULL);
    CHECK(g_swap.f_t3_main != NULL);
    if (g_swap.f_t3_main && g_swap.f2)
        SwitchToFiber(g_swap.f2);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI swap_b_releaser(void *p)
{
    (void)p;
    CHECK(WaitForSingleObject(g_swap.ev_b_sib_in, 10000) == WAIT_OBJECT_0);
    Sleep(70);
    if (InterlockedCompareExchange(&g_swap.b_sib_done, 0, 0) != 0)
        InterlockedExchange(&g_swap.b_sib_premature, 1);
    SetEvent(g_swap.ev_b_release);
    return 0;
}

static void WINAPI swap_sib_b_proc(void *p)
{
    (void)p;
    CHECK(GetCurrentThreadId() == g_swap.tid_t1);
    HANDLE t3 = CreateThread(NULL, 0, swap_t3, NULL, 0, NULL);
    CHECK(t3 != NULL);
    CHECK(WaitForSingleObject(g_swap.ev_b_on_t3, 10000) == WAIT_OBJECT_0);

    /* Trigger stale gen-1 F1 park (tid=0 write attempt) on T2 while F2 (gen 3) runs on T3. */
    SetEvent(g_swap.ev_f1_park_b);
    CHECK(WaitForSingleObject(g_swap.ev_f1_parked_b, 10000) == WAIT_OBJECT_0);

    HANDLE rel = CreateThread(NULL, 0, swap_b_releaser, NULL, 0, NULL);
    CHECK(rel != NULL);

    /* Must WAIT until F2 finishes C3b on T3 despite stale F1 parking on T2! */
    SetEvent(g_swap.ev_b_sib_in);
    CloseThreadpoolCleanupGroupMembers(g_swap.grp_b, FALSE, NULL);
    InterlockedExchange(&g_swap.b_sib_done, 1);
    CHECK(InterlockedCompareExchange(&g_swap.b_cb_leaving, 0, 0) == 1);

    CHECK(WaitForSingleObject(rel, 10000) == WAIT_OBJECT_0);
    CloseHandle(rel);
    SetEvent(g_swap.ev_f1_unpark_b);

    /* Bounce F2 back to T1 via w_back (only T1/F2 is idle while F1 waits on ev_f1_finish). */
    SubmitThreadpoolWork(g_swap.w_back);
    CHECK(WaitForSingleObject(t3, 10000) == WAIT_OBJECT_0);
    CloseHandle(t3);
    SwitchToFiber(g_swap.f2);
}

static void CALLBACK swap_c3b_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    CHECK(GetCurrentThreadId() == g_swap.tid_t1);
    g_swap.f_sib_b = CreateFiber(0, swap_sib_b_proc, NULL);
    CHECK(g_swap.f_sib_b != NULL);
    if (g_swap.f_sib_b) {
        SwitchToFiber(g_swap.f_sib_b);
        CHECK(GetCurrentThreadId() == g_swap.tid_t3);
        SetEvent(g_swap.ev_b_on_t3);
        CHECK(WaitForSingleObject(g_swap.ev_b_release, 10000) == WAIT_OBJECT_0);
        InterlockedExchange(&g_swap.b_cb_leaving, 1);
    }
}

static void CALLBACK swap_back_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    SwitchToFiber(g_swap.f_t3_main);
    CHECK(GetCurrentThreadId() == g_swap.tid_t1);
    DeleteFiber(g_swap.f_sib_b);
    CHECK(ConvertFiberToThread());
    SetEvent(g_swap.ev_b_done);
}

static void test_threadpool_slot_gen_swap(void)
{
    memset(&g_swap, 0, sizeof g_swap);
    g_swap.pool = CreateThreadpool(NULL);
    CHECK(g_swap.pool != NULL);
    SetThreadpoolThreadMaximum(g_swap.pool, 2);
    CHECK(SetThreadpoolThreadMinimum(g_swap.pool, 2));
    g_swap.grp_a = CreateThreadpoolCleanupGroup();
    g_swap.grp_b = CreateThreadpoolCleanupGroup();
    CHECK(g_swap.grp_a && g_swap.grp_b);

    g_swap.ev_both_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_t1_parked = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_t2_parked = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f2_on_t1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_on_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_switch_a = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_switched_a = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_park_b = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_parked_b = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_unpark_b = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_f1_finish = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_c1_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_a_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_b_on_t3 = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_b_sib_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_b_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_swap.ev_b_done = CreateEventA(NULL, TRUE, FALSE, NULL);

    TP_CALLBACK_ENVIRON env_base, env_a, env_b;
    InitializeThreadpoolEnvironment(&env_base);
    SetThreadpoolCallbackPool(&env_base, g_swap.pool);
    InitializeThreadpoolEnvironment(&env_a);
    SetThreadpoolCallbackPool(&env_a, g_swap.pool);
    SetThreadpoolCallbackCleanupGroup(&env_a, g_swap.grp_a, NULL);
    InitializeThreadpoolEnvironment(&env_b);
    SetThreadpoolCallbackPool(&env_b, g_swap.pool);
    SetThreadpoolCallbackCleanupGroup(&env_b, g_swap.grp_b, NULL);

    PTP_WORK w1 = CreateThreadpoolWork(swap_c1_cb, NULL, &env_base);
    PTP_WORK w2 = CreateThreadpoolWork(swap_c2_cb, NULL, &env_base);
    PTP_WORK w3a = CreateThreadpoolWork(swap_c3a_cb, NULL, &env_a);
    PTP_WORK w3b = CreateThreadpoolWork(swap_c3b_cb, NULL, &env_b);
    g_swap.w_back = CreateThreadpoolWork(swap_back_cb, NULL, &env_base);
    CHECK(w1 && w2 && w3a && w3b && g_swap.w_back);

    SubmitThreadpoolWork(w1);
    SubmitThreadpoolWork(w2);
    CHECK(WaitForSingleObject(g_swap.ev_f1_on_t2, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(g_swap.ev_f2_on_t1, 10000) == WAIT_OBJECT_0);
    WaitForThreadpoolWorkCallbacks(w2, FALSE);

    /* Case (a): F2 reuses T1's slot1 (gen 2), parks on T1 while stale gen-1 F1 switches on T2. */
    SubmitThreadpoolWork(w3a);
    CHECK(WaitForSingleObject(g_swap.ev_a_done, 10000) == WAIT_OBJECT_0);
    CloseThreadpoolCleanupGroupMembers(g_swap.grp_a, FALSE, NULL);

    /* Case (b): F2 reuses T1's slot1 (gen 3), migrates to T3 while stale gen-1 F1 parks on T2. */
    SubmitThreadpoolWork(w3b);
    CHECK(WaitForSingleObject(g_swap.ev_b_done, 10000) == WAIT_OBJECT_0);
    CHECK(g_swap.b_sib_done == 1);
    CHECK(g_swap.b_sib_premature == 0);
    WaitForThreadpoolWorkCallbacks(g_swap.w_back, FALSE);
    CloseThreadpoolCleanupGroupMembers(g_swap.grp_b, FALSE, NULL);

    /* Release F1 on T2 and clean up. */
    SetEvent(g_swap.ev_f1_finish);
    CHECK(WaitForSingleObject(g_swap.ev_c1_done, 10000) == WAIT_OBJECT_0);
    WaitForThreadpoolWorkCallbacks(w1, FALSE);

    CloseThreadpoolWork(w1);
    CloseThreadpoolWork(w2);
    CloseThreadpoolWork(g_swap.w_back);
    CloseThreadpoolCleanupGroup(g_swap.grp_a);
    CloseThreadpoolCleanupGroup(g_swap.grp_b);
    DestroyThreadpoolEnvironment(&env_base);
    DestroyThreadpoolEnvironment(&env_a);
    DestroyThreadpoolEnvironment(&env_b);
    CloseThreadpool(g_swap.pool);

    CloseHandle(g_swap.ev_both_in); CloseHandle(g_swap.ev_t1_parked); CloseHandle(g_swap.ev_t2_parked);
    CloseHandle(g_swap.ev_f2_on_t1); CloseHandle(g_swap.ev_f1_on_t2);
    CloseHandle(g_swap.ev_f1_switch_a); CloseHandle(g_swap.ev_f1_switched_a);
    CloseHandle(g_swap.ev_f1_park_b); CloseHandle(g_swap.ev_f1_parked_b); CloseHandle(g_swap.ev_f1_unpark_b);
    CloseHandle(g_swap.ev_f1_finish); CloseHandle(g_swap.ev_c1_done);
    CloseHandle(g_swap.ev_a_done); CloseHandle(g_swap.ev_b_on_t3);
    CloseHandle(g_swap.ev_b_sib_in); CloseHandle(g_swap.ev_b_release); CloseHandle(g_swap.ev_b_done);
}

/* ==================================================================
 * 3. src/upnp.cpp: UPnPDeviceFinderImpl async find cancel & release
 *    Mode A: cross-thread fiber migration CancelAsyncFind & Release
 *    Normal cross-thread CancelAsyncFind: must wait for callback exit
 * ================================================================== */
static const GUID kCLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID kIID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };
static const GUID kIID_IUPnPDeviceFinderCallback = { 0x415a984a, 0x88b3, 0x49f3, { 0x92,0xaf,0x05,0x08,0xbe,0xdf,0x0d,0x6c } };

typedef struct IUPnPDeviceFinder_T IUPnPDeviceFinder_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_T *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_T *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_T *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_T *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_T *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_T *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_T *, BSTR, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(IUPnPDeviceFinder_T *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(IUPnPDeviceFinder_T *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(IUPnPDeviceFinder_T *, LONG);
    HRESULT (WINAPI *FindByUDN)(IUPnPDeviceFinder_T *, BSTR, void **);
} IUPnPDeviceFinder_Vtbl;
struct IUPnPDeviceFinder_T { const IUPnPDeviceFinder_Vtbl *lpVtbl; };

typedef struct UpnpCb UpnpCb;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(UpnpCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(UpnpCb *);
    ULONG   (WINAPI *Release)(UpnpCb *);
    HRESULT (WINAPI *DeviceAdded)(UpnpCb *, LONG, IUnknown *);
    HRESULT (WINAPI *DeviceRemoved)(UpnpCb *, LONG, BSTR);
    HRESULT (WINAPI *SearchComplete)(UpnpCb *, LONG);
} UpnpCbVtbl;

struct UpnpCb {
    const UpnpCbVtbl *lpVtbl;
    volatile LONG refs;
    int mode; /* 0 = Mode A CancelAsyncFind, 1 = Mode A Release finder, 2 = cross-thread blocking wait */
    IUPnPDeviceFinder_T *finder;
    LONG find_id;
    HANDLE ev_entered;
    HANDLE ev_release;
    HANDLE ev_done;
    volatile LONG leaving;
    volatile LONG action_ok;
};

static HRESULT WINAPI upnp_cb_qi(UpnpCb *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IUPnPDeviceFinderCallback)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_cb_addref(UpnpCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI upnp_cb_release(UpnpCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI upnp_cb_added(UpnpCb *s, LONG id, IUnknown *dev) { (void)s; (void)id; (void)dev; return S_OK; }
static HRESULT WINAPI upnp_cb_removed(UpnpCb *s, LONG id, BSTR udn) { (void)s; (void)id; (void)udn; return S_OK; }

static void upnp_mig_action(void *ctx)
{
    UpnpCb *s = (UpnpCb *)ctx;
    if (s->mode == 0) {
        HRESULT hr = s->finder->lpVtbl->CancelAsyncFind(s->finder, s->find_id);
        CHECK(hr == S_OK);
        if (hr == S_OK) InterlockedExchange(&s->action_ok, 1);
    } else if (s->mode == 1) {
        ULONG r = s->finder->lpVtbl->Release(s->finder);
        CHECK(r == 0);
        s->finder = NULL;
        InterlockedExchange(&s->action_ok, 1);
    }
}

static HRESULT WINAPI upnp_cb_complete(UpnpCb *s, LONG id)
{
    (void)id;
    if (s->mode == 0 || s->mode == 1) {
        run_on_migrated_worker_fiber(upnp_mig_action, s);
        SetEvent(s->ev_done);
    } else {
        SetEvent(s->ev_entered);
        CHECK(WaitForSingleObject(s->ev_release, 10000) == WAIT_OBJECT_0);
        InterlockedExchange(&s->leaving, 1);
        SetEvent(s->ev_done);
    }
    return S_OK;
}

static const UpnpCbVtbl g_upnp_cb_vtbl = {
    upnp_cb_qi, upnp_cb_addref, upnp_cb_release, upnp_cb_added, upnp_cb_removed, upnp_cb_complete
};

static DWORD WINAPI upnp_delay_release(void *p)
{
    UpnpCb *cb = (UpnpCb *)p;
    Sleep(70);
    SetEvent(cb->ev_release);
    return 0;
}

static void test_upnp(void)
{
    BSTR uri = SysAllocString(L"upnp:rootdevice");
    CHECK(uri != NULL);
    if (!uri) return;

    /* Mode A (0 = CancelAsyncFind on T2, 1 = final finder Release on T2) */
    for (int mode = 0; mode < 2; mode++) {
        IUPnPDeviceFinder_T *finder = NULL;
        CHECK(CoCreateInstance(&kCLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER,
                               &kIID_IUPnPDeviceFinder, (void **)&finder) == S_OK && finder);
        if (!finder) continue;
        UpnpCb cb;
        memset(&cb, 0, sizeof cb);
        cb.lpVtbl = &g_upnp_cb_vtbl;
        cb.refs = 1;
        cb.mode = mode;
        cb.finder = finder;
        cb.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(finder->lpVtbl->CreateAsyncFind(finder, uri, 0, (IUnknown *)&cb, &cb.find_id) == S_OK);
        CHECK(finder->lpVtbl->StartAsyncFind(finder, cb.find_id) == S_OK);
        CHECK(WaitForSingleObject(cb.ev_done, 10000) == WAIT_OBJECT_0);
        CHECK(cb.action_ok == 1);
        if (cb.finder) cb.finder->lpVtbl->Release(cb.finder);
        /* Wait briefly for worker's final job->release() to drop cb.refs back to 1. */
        for (int i = 0; i < 50 && InterlockedCompareExchange(&cb.refs, 0, 0) > 1; i++) Sleep(10);
        CHECK(cb.refs == 1);
        CloseHandle(cb.ev_done);
    }

    /* Cross-thread CancelAsyncFind: must wait until worker exits SearchComplete */
    {
        IUPnPDeviceFinder_T *finder = NULL;
        CHECK(CoCreateInstance(&kCLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER,
                               &kIID_IUPnPDeviceFinder, (void **)&finder) == S_OK && finder);
        if (finder) {
            UpnpCb cb;
            memset(&cb, 0, sizeof cb);
            cb.lpVtbl = &g_upnp_cb_vtbl;
            cb.refs = 1;
            cb.mode = 2;
            cb.finder = finder;
            cb.ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
            cb.ev_release = CreateEventA(NULL, TRUE, FALSE, NULL);
            cb.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(finder->lpVtbl->CreateAsyncFind(finder, uri, 0, (IUnknown *)&cb, &cb.find_id) == S_OK);
            CHECK(finder->lpVtbl->StartAsyncFind(finder, cb.find_id) == S_OK);
            CHECK(WaitForSingleObject(cb.ev_entered, 10000) == WAIT_OBJECT_0);
            HANDLE rel = CreateThread(NULL, 0, upnp_delay_release, &cb, 0, NULL);
            CHECK(rel != NULL);
            CHECK(finder->lpVtbl->CancelAsyncFind(finder, cb.find_id) == S_OK);
            CHECK(InterlockedCompareExchange(&cb.leaving, 0, 0) == 1);
            CHECK(WaitForSingleObject(rel, 10000) == WAIT_OBJECT_0);
            CloseHandle(rel);
            finder->lpVtbl->Release(finder);
            CHECK(cb.refs == 1);
            CloseHandle(cb.ev_entered); CloseHandle(cb.ev_release); CloseHandle(cb.ev_done);
        }
    }
    SysFreeString(uri);
}

/* ==================================================================
 * 4. src/dshow_base.cpp: ds::thread_wait / ds::thread_join
 *    Exercises Renderer::eos_thread_proc via CLSID_NullRenderer +
 *    guest IReferenceClock::GetTime().
 *    Mode A: cross-thread fiber migration calling IBaseFilter::Stop()
 *            from inside eos_thread_proc -> ds::thread_join must NOT deadlock.
 *    Cross-thread Stop(): must wait until eos_thread_proc leaves GetTime().
 * ================================================================== */
static const GUID kCLSID_NullRenderer = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };

typedef struct {
    IPin iface;
    volatile LONG refs;
} DummyOutPin;

static HRESULT WINAPI dop_qi(IPin *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&((DummyOutPin *)p)->refs);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dop_addref(IPin *p) { return (ULONG)InterlockedIncrement(&((DummyOutPin *)p)->refs); }
static ULONG WINAPI dop_release(IPin *p) { return (ULONG)InterlockedDecrement(&((DummyOutPin *)p)->refs); }
static HRESULT WINAPI dop_connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *m) { (void)p; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dop_recv_conn(IPin *p, IPin *c, const AM_MEDIA_TYPE *m) { (void)p; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dop_disconn(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI dop_conn_to(IPin *p, IPin **o) { (void)p; *o = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dop_conn_mt(IPin *p, AM_MEDIA_TYPE *m) { (void)p; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dop_qinfo(IPin *p, PIN_INFO *i) { (void)p; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; lstrcpyW(i->achName, L"Out"); return S_OK; }
static HRESULT WINAPI dop_qdir(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dop_qid(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dop_qaccept(IPin *p, const AM_MEDIA_TYPE *m) { (void)p; (void)m; return S_OK; }
static HRESULT WINAPI dop_enum_mt(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dop_qinternal(IPin *p, IPin **a, ULONG *n) { (void)p; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dop_eos(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI dop_bf(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI dop_ef(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI dop_ns(IPin *p, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)p; (void)s; (void)e; (void)r; return S_OK; }

static IPinVtbl g_dop_vtbl = {
    dop_qi, dop_addref, dop_release, dop_connect, dop_recv_conn, dop_disconn, dop_conn_to, dop_conn_mt,
    dop_qinfo, dop_qdir, dop_qid, dop_qaccept, dop_enum_mt, dop_qinternal, dop_eos, dop_bf, dop_ef, dop_ns
};

typedef struct {
    IMediaSample iface;
    volatile LONG refs;
    BYTE buf[16];
    REFERENCE_TIME st;
    REFERENCE_TIME en;
} FakeSample;

static HRESULT WINAPI fs_qi(IMediaSample *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) {
        InterlockedIncrement(&((FakeSample *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((FakeSample *)s)->refs); }
static ULONG WINAPI fs_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((FakeSample *)s)->refs); }
static HRESULT WINAPI fs_getptr(IMediaSample *s, BYTE **pp) { *pp = ((FakeSample *)s)->buf; return S_OK; }
static long WINAPI fs_getsize(IMediaSample *s) { (void)s; return (long)sizeof(((FakeSample *)0)->buf); }
static HRESULT WINAPI fs_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { *a = ((FakeSample *)s)->st; *b = ((FakeSample *)s)->en; return S_OK; }
static HRESULT WINAPI fs_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { if (a) ((FakeSample *)s)->st = *a; if (b) ((FakeSample *)s)->en = *b; return S_OK; }
static HRESULT WINAPI fs_issync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI fs_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI fs_ispreroll(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI fs_setpreroll(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static long WINAPI fs_getactual(IMediaSample *s) { (void)s; return 4; }
static HRESULT WINAPI fs_setactual(IMediaSample *s, long n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI fs_getmt(IMediaSample *s, AM_MEDIA_TYPE **m) { (void)s; *m = NULL; return S_FALSE; }
static HRESULT WINAPI fs_setmt(IMediaSample *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI fs_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI fs_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI fs_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI fs_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }

static IMediaSampleVtbl g_fs_vtbl = {
    fs_qi, fs_addref, fs_release, fs_getptr, fs_getsize, fs_gettime, fs_settime,
    fs_issync, fs_setsync, fs_ispreroll, fs_setpreroll, fs_getactual, fs_setactual,
    fs_getmt, fs_setmt, fs_isdisc, fs_setdisc, fs_getmtime, fs_setmtime
};

typedef struct {
    IReferenceClock iface;
    volatile LONG refs;
    DWORD main_tid;
    int mode; /* 0 = Mode A Stop on migrated fiber, 1 = cross-thread Stop waits */
    IBaseFilter *nr;
    HANDLE ev_worker_in;
    HANDLE ev_worker_release;
    HANDLE ev_done;
    volatile LONG worker_hit;
    volatile LONG stop_ok;
    volatile LONG worker_leaving;
} HookClock;

static HRESULT WINAPI hc_qi(IReferenceClock *c, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IReferenceClock)) {
        InterlockedIncrement(&((HookClock *)c)->refs);
        *out = c;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hc_addref(IReferenceClock *c) { return (ULONG)InterlockedIncrement(&((HookClock *)c)->refs); }
static ULONG WINAPI hc_release(IReferenceClock *c) { return (ULONG)InterlockedDecrement(&((HookClock *)c)->refs); }
static HRESULT WINAPI hc_adv_time(IReferenceClock *c, REFERENCE_TIME b, REFERENCE_TIME o, HEVENT ev, DWORD_PTR *ck) { (void)c; (void)b; (void)o; (void)ev; (void)ck; return E_NOTIMPL; }
static HRESULT WINAPI hc_adv_per(IReferenceClock *c, REFERENCE_TIME s, REFERENCE_TIME p, HSEMAPHORE sm, DWORD_PTR *ck) { (void)c; (void)s; (void)p; (void)sm; (void)ck; return E_NOTIMPL; }
static HRESULT WINAPI hc_unadv(IReferenceClock *c, DWORD_PTR ck) { (void)c; (void)ck; return S_OK; }

static void dshow_mig_stop(void *ctx)
{
    HookClock *hc = (HookClock *)ctx;
    HRESULT hr = IBaseFilter_Stop(hc->nr);
    CHECK(hr == S_OK);
    if (hr == S_OK) InterlockedExchange(&hc->stop_ok, 1);
}

static HRESULT WINAPI hc_gettime(IReferenceClock *c, REFERENCE_TIME *t)
{
    HookClock *hc = (HookClock *)c;
    if (GetCurrentThreadId() != hc->main_tid && InterlockedCompareExchange(&hc->worker_hit, 1, 0) == 0) {
        if (hc->mode == 0) {
            /* Inside Renderer::eos_thread_proc (ds::thread_start worker thread)! */
            run_on_migrated_worker_fiber(dshow_mig_stop, hc);
            SetEvent(hc->ev_done);
            *t = 10000000LL;
            return S_OK;
        } else {
            SetEvent(hc->ev_worker_in);
            CHECK(WaitForSingleObject(hc->ev_worker_release, 10000) == WAIT_OBJECT_0);
            InterlockedExchange(&hc->worker_leaving, 1);
            *t = 10000000LL;
            return S_OK;
        }
    }
    *t = 0;
    return S_OK;
}

static IReferenceClockVtbl g_hc_vtbl = {
    hc_qi, hc_addref, hc_release, hc_gettime, hc_adv_time, hc_adv_per, hc_unadv
};

static DWORD WINAPI dshow_delay_release(void *p)
{
    HookClock *hc = (HookClock *)p;
    Sleep(70);
    SetEvent(hc->ev_worker_release);
    return 0;
}

static void test_dshow_worker(void)
{
    for (int mode = 0; mode < 2; mode++) {
        IBaseFilter *nr = NULL;
        CHECK(CoCreateInstance(&kCLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IBaseFilter, (void **)&nr) == S_OK && nr);
        if (!nr) continue;

        HookClock hc;
        memset(&hc, 0, sizeof hc);
        hc.iface.lpVtbl = &g_hc_vtbl;
        hc.refs = 1;
        hc.main_tid = GetCurrentThreadId();
        hc.mode = mode;
        hc.nr = nr;
        hc.ev_worker_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        hc.ev_worker_release = CreateEventA(NULL, TRUE, FALSE, NULL);
        hc.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);

        CHECK(IBaseFilter_SetSyncSource(nr, &hc.iface) == S_OK);
        IPin *pin = NULL;
        CHECK(IBaseFilter_FindPin(nr, L"In", &pin) == S_OK && pin);
        IMemInputPin *mip = NULL;
        if (pin) CHECK(IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mip) == S_OK && mip);

        DummyOutPin dop;
        memset(&dop, 0, sizeof dop);
        dop.iface.lpVtbl = &g_dop_vtbl;
        dop.refs = 1;
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof mt);
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB32;
        CHECK(pin && IPin_ReceiveConnection(pin, &dop.iface, &mt) == S_OK);

        CHECK(IBaseFilter_Run(nr, 0) == S_OK);
        FakeSample fs;
        memset(&fs, 0, sizeof fs);
        fs.iface.lpVtbl = &g_fs_vtbl;
        fs.refs = 1;
        fs.st = 0;
        fs.en = 5000000LL; /* 500 ms -> triggers eos_thread_proc */
        if (mip) CHECK(IMemInputPin_Receive(mip, &fs.iface) == S_OK);
        if (pin) CHECK(IPin_EndOfStream(pin) == S_OK);

        if (mode == 0) {
            CHECK(WaitForSingleObject(hc.ev_done, 10000) == WAIT_OBJECT_0);
            CHECK(hc.worker_hit == 1);
            CHECK(hc.stop_ok == 1);
        } else {
            CHECK(WaitForSingleObject(hc.ev_worker_in, 10000) == WAIT_OBJECT_0);
            HANDLE rel = CreateThread(NULL, 0, dshow_delay_release, &hc, 0, NULL);
            CHECK(rel != NULL);
            CHECK(IBaseFilter_Stop(nr) == S_OK);
            CHECK(InterlockedCompareExchange(&hc.worker_leaving, 0, 0) == 1);
            CHECK(WaitForSingleObject(rel, 10000) == WAIT_OBJECT_0);
            CloseHandle(rel);
        }

        if (mip) IMemInputPin_Release(mip);
        if (pin) IPin_Release(pin);
        IBaseFilter_SetSyncSource(nr, NULL);
        IBaseFilter_Release(nr);
        /* Wait briefly for eos_thread_proc to drop its temporary clock pin if Mode A returned early. */
        for (int i = 0; i < 50 && InterlockedCompareExchange(&hc.refs, 0, 0) > 1; i++) Sleep(10);
        CHECK(hc.refs == 1);
        CloseHandle(hc.ev_worker_in);
        CloseHandle(hc.ev_worker_release);
        CloseHandle(hc.ev_done);
    }
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    test_wnf();
    test_threadpool_waiter();
    test_threadpool_work_migrated_group();
    test_threadpool_slot_gen_swap();
    test_upnp();
    test_dshow_worker();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_H65_P0_DLK2_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H65_P0_DLK2_1440 OK\n");
    return 0;
}
