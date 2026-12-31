/* Regression test for Hunt 67 P0-P1 (H67-DLK-01, H67-DLK-02, H67-DLK-03):
 *   1. H67-DLK-02 (user32_hooks): FiberObj<HookFrameTls> across cross-thread fiber
 *      migration (CallNextHookEx chain intact) & 40x DeleteFiber inside HOOKPROC
 *      (> HOOK_DEPTH=25, zero HOOK_DEPTH exhaustion or freed-tt_hook/mark UAF).
 *   2. H67-DLK-01 (p2_web_mshtml_classes ProtocolObj): fiber-keyed worker_fid_ +
 *      worker_done_ + RetireObjPin/at_end=true ref cleanup:
 *      - Mode A: cross-thread fiber migration self-Terminate() does NOT deadlock.
 *      - Mode B: same-thread sibling fiber Terminate() WAITS for migrated worker fiber.
 *      - Mode C: TerminateThread mid-ReportProgress does NOT hang Terminate()/Release().
 *   3. H67-DLK-03 (kernel32_p3_ext DequeueUmsCompletionListItems): TerminateThread
 *      mid-INFINITE wait drops lst->refs via at_end=true UnwindUndo so
 *      DeleteUmsCompletionList() succeeds instead of failing with ERROR_BUSY.
 *   4. H67-DLK-03 (dshow_classes RecThreadCtx): AudioRecord worker Run/Pause/Stop
 *      & TerminateThread mid-Receive releases stop_ev/COM refs cleanly.
 *   5. H67-DLK-03 (qmgr notify_end): BITS completion callback under implicit MTA
 *      (tt_com_mta_usage) + TerminateThread/DeleteFiber mid-notification drains
 *      CallbackCall/NotifyRef without leaking COM refs or apartment init counts.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <dshow.h>
#include <bits.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
static DWORD g_main_tid;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fflush(stdout); InterlockedIncrement(&g_fails); } } while (0)

DEFINE_GUID(T_CLSID_HttpProtocol, 0x79EAC9E2, 0xBAF9, 0x11CE, 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEFINE_GUID(T_CLSID_AudioRecord,  0xe30629d2, 0x27e5, 0x11ce, 0x87,0x5d,0x00,0x60,0x8c,0xb7,0x80,0x66);
DEFINE_GUID(T_CLSID_NullRenderer, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37);

/* ==================================================================
 * 1. H67-DLK-02: user32_hooks FiberObj<HookFrameTls>
 * ================================================================== */
static struct {
    void *volatile work_f;
    void *volatile main_a;
    void *volatile main_b;
    DWORD tid_a;
    DWORD tid_b;
    volatile LONG h1_hits;
    volatile LONG h2_hits;
    volatile LONG migrated;
    volatile BOOL filter_res;
} g_hk_mig;

static LRESULT CALLBACK hk_mig_inner(int code, WPARAM wp, LPARAM lp)
{
    (void)code; (void)wp; (void)lp;
    InterlockedIncrement(&g_hk_mig.h2_hits);
    return 0x1337;
}

static LRESULT CALLBACK hk_mig_outer(int code, WPARAM wp, LPARAM lp)
{
    if (InterlockedIncrement(&g_hk_mig.h1_hits) == 1) {
        CHECK(GetCurrentThreadId() == g_hk_mig.tid_a);
        SwitchToFiber(g_hk_mig.main_a);
        CHECK(GetCurrentThreadId() == g_hk_mig.tid_b);
        CHECK(g_hk_mig.tid_b != g_hk_mig.tid_a);
        InterlockedExchange(&g_hk_mig.migrated, 1);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void WINAPI hk_mig_work(void *p)
{
    (void)p;
    MSG msg;
    memset(&msg, 0, sizeof msg);
    msg.message = WM_USER + 1;
    g_hk_mig.filter_res = CallMsgFilterW(&msg, 1);
    SwitchToFiber(g_hk_mig.main_b ? g_hk_mig.main_b : g_hk_mig.main_a);
}

static DWORD WINAPI hk_mig_thread_a(void *p)
{
    (void)p;
    g_hk_mig.tid_a = GetCurrentThreadId();
    g_hk_mig.main_a = ConvertThreadToFiber(NULL);
    CHECK(g_hk_mig.main_a != NULL);
    g_hk_mig.work_f = CreateFiber(0, hk_mig_work, NULL);
    CHECK(g_hk_mig.work_f != NULL);
    if (g_hk_mig.main_a && g_hk_mig.work_f)
        SwitchToFiber(g_hk_mig.work_f);
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI hk_mig_thread_b(void *p)
{
    (void)p;
    g_hk_mig.tid_b = GetCurrentThreadId();
    g_hk_mig.main_b = ConvertThreadToFiber(NULL);
    CHECK(g_hk_mig.main_b != NULL);
    if (g_hk_mig.main_b && g_hk_mig.work_f)
        SwitchToFiber(g_hk_mig.work_f);
    if (g_hk_mig.work_f) {
        DeleteFiber(g_hk_mig.work_f);
        g_hk_mig.work_f = NULL;
    }
    CHECK(ConvertFiberToThread());
    return 0;
}

static struct {
    void *main_f;
    volatile LONG park_hits;
    volatile LONG post_h1;
    volatile LONG post_h2;
} g_hk_del;

static LRESULT CALLBACK hk_del_park(int code, WPARAM wp, LPARAM lp)
{
    (void)code; (void)wp; (void)lp;
    InterlockedIncrement(&g_hk_del.park_hits);
    SwitchToFiber(g_hk_del.main_f);
    return 0;
}

static void WINAPI hk_del_work(void *p)
{
    (void)p;
    MSG msg;
    memset(&msg, 0, sizeof msg);
    msg.message = WM_USER + 2;
    CallMsgFilterW(&msg, 2);
    SwitchToFiber(g_hk_del.main_f);
}

static LRESULT CALLBACK hk_post_inner(int code, WPARAM wp, LPARAM lp)
{
    (void)code; (void)wp; (void)lp;
    InterlockedIncrement(&g_hk_del.post_h2);
    return 0x4242;
}

static LRESULT CALLBACK hk_post_outer(int code, WPARAM wp, LPARAM lp)
{
    InterlockedIncrement(&g_hk_del.post_h1);
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_hooks_fiber_migration_and_delete(void)
{
    /* 1A: Cross-thread fiber migration preserves CallNextHookEx chain */
    memset(&g_hk_mig, 0, sizeof g_hk_mig);
    HMODULE self_mod = GetModuleHandleW(NULL);
    HHOOK h2 = SetWindowsHookExW(WH_MSGFILTER, hk_mig_inner, self_mod, 0);
    HHOOK h1 = SetWindowsHookExW(WH_MSGFILTER, hk_mig_outer, self_mod, 0);
    CHECK(h2 != NULL && h1 != NULL);

    HANDLE ta = CreateThread(NULL, 0, hk_mig_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 10000) == WAIT_OBJECT_0);
    CloseHandle(ta);

    HANDLE tb = CreateThread(NULL, 0, hk_mig_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(tb, 10000) == WAIT_OBJECT_0);
    CloseHandle(tb);

    CHECK(UnhookWindowsHookEx(h1));
    CHECK(UnhookWindowsHookEx(h2));
    CHECK(g_hk_mig.migrated == 1);
    CHECK(g_hk_mig.h1_hits == 1);
    CHECK(g_hk_mig.h2_hits == 1);
    CHECK(g_hk_mig.filter_res == TRUE);

    /* 1B: 40x DeleteFiber while parked inside HOOKPROC (> HOOK_DEPTH=25) */
    memset(&g_hk_del, 0, sizeof g_hk_del);
    g_hk_del.main_f = ConvertThreadToFiber(NULL);
    CHECK(g_hk_del.main_f != NULL);
    DWORD tid = GetCurrentThreadId();
    for (int i = 0; i < 40; i++) {
        HHOOK h = SetWindowsHookExW(WH_MSGFILTER, hk_del_park, NULL, tid);
        CHECK(h != NULL);
        void *wf = CreateFiber(0, hk_del_work, NULL);
        CHECK(wf != NULL);
        if (wf) {
            SwitchToFiber(wf);
            if (h) CHECK(UnhookWindowsHookEx(h));
            DeleteFiber(wf);
        } else if (h) {
            UnhookWindowsHookEx(h);
        }
    }
    CHECK(g_hk_del.park_hits == 40);

    /* Verify hook chain on this thread is NOT exhausted or corrupted */
    HHOOK p2 = SetWindowsHookExW(WH_MSGFILTER, hk_post_inner, NULL, tid);
    HHOOK p1 = SetWindowsHookExW(WH_MSGFILTER, hk_post_outer, NULL, tid);
    CHECK(p2 != NULL && p1 != NULL);
    MSG msg;
    memset(&msg, 0, sizeof msg);
    msg.message = WM_USER + 3;
    BOOL r = CallMsgFilterW(&msg, 3);
    CHECK(r == TRUE);
    CHECK(g_hk_del.post_h1 == 1);
    CHECK(g_hk_del.post_h2 == 1);
    if (p1) CHECK(UnhookWindowsHookEx(p1));
    if (p2) CHECK(UnhookWindowsHookEx(p2));
    CHECK(ConvertFiberToThread());
}

/* ==================================================================
 * 2. H67-DLK-01: ProtocolObj fiber-keyed worker stop
 * ================================================================== */
typedef struct {
    IInternetBindInfo iface;
    LONG ref;
} TestBindInfo;

static HRESULT WINAPI bi_qi(IInternetBindInfo *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInternetBindInfo)) {
        *out = i;
        InterlockedIncrement(&((TestBindInfo *)i)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bi_addref(IInternetBindInfo *i) { return InterlockedIncrement(&((TestBindInfo *)i)->ref); }
static ULONG WINAPI bi_release(IInternetBindInfo *i) { return InterlockedDecrement(&((TestBindInfo *)i)->ref); }
static HRESULT WINAPI bi_get_bind_info(IInternetBindInfo *i, DWORD *grf, BINDINFO *pbi)
{
    (void)i;
    if (grf) *grf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA;
    if (pbi) pbi->dwBindVerb = BINDVERB_GET;
    return S_OK;
}
static HRESULT WINAPI bi_get_bind_string(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG c, ULONG *f)
{
    (void)i; (void)t; (void)s; (void)c;
    if (f) *f = 0;
    return INET_E_USE_DEFAULT_SETTING;
}
static IInternetBindInfoVtbl g_bi_vtbl = { bi_qi, bi_addref, bi_release, bi_get_bind_info, bi_get_bind_string };

enum { PROTO_MODE_MIG = 1, PROTO_MODE_SIB = 2, PROTO_MODE_TERM = 3 };

typedef struct {
    IInternetProtocolSink iface;
    LONG ref;
    int mode;
    IInternetProtocol *proto;
    volatile LONG entered;
    volatile LONG term_done;
    volatile LONG worker_after_sleep;
    volatile LONG premature;
    DWORD worker_tid;
    void *volatile worker_f;
    void *volatile helper_f;
    void *volatile main_b;
    HANDLE ev_ready;
    HANDLE ev_back;
    HANDLE ev_sib_in;
    HANDLE ev_done;
    HANDLE t2;
} ProtoSink;

static DWORD WINAPI proto_mig_t2(void *p)
{
    ProtoSink *s = (ProtoSink *)p;
    s->main_b = ConvertThreadToFiber(NULL);
    CHECK(s->main_b != NULL);
    if (s->main_b && s->worker_f)
        SwitchToFiber(s->worker_f);
    SetEvent(s->ev_back);
    CHECK(ConvertFiberToThread());
    return 0;
}

static void WINAPI proto_mig_helper(void *p)
{
    ProtoSink *s = (ProtoSink *)p;
    HANDLE t2 = CreateThread(NULL, 0, proto_mig_t2, s, 0, NULL);
    CHECK(t2 != NULL);
    WaitForSingleObject(s->ev_back, 10000);
    if (t2) {
        WaitForSingleObject(t2, 10000);
        CloseHandle(t2);
    }
    SwitchToFiber(s->worker_f);
}

static DWORD WINAPI proto_sib_t2(void *p)
{
    ProtoSink *s = (ProtoSink *)p;
    s->main_b = ConvertThreadToFiber(NULL);
    if (s->main_b && s->worker_f)
        SwitchToFiber(s->worker_f);
    return 0;
}

static void WINAPI proto_sib_fiber(void *p)
{
    ProtoSink *s = (ProtoSink *)p;
    s->t2 = CreateThread(NULL, 0, proto_sib_t2, s, 0, NULL);
    CHECK(s->t2 != NULL);
    WaitForSingleObject(s->ev_ready, 10000);
    SetEvent(s->ev_sib_in);
    /* Same OS thread as original worker_tid_, different fiber -> MUST WAIT for worker_f on T2! */
    HRESULT hr = IInternetProtocol_Terminate(s->proto, 0);
    CHECK(hr == S_OK);
    if (InterlockedCompareExchange(&s->worker_after_sleep, 0, 0) == 0)
        InterlockedExchange(&s->premature, 1);
    InterlockedExchange(&s->term_done, 1);
    SetEvent(s->ev_done);
    ExitThread(0);
}

static HRESULT WINAPI ps_qi(IInternetProtocolSink *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInternetProtocolSink)) {
        *out = i;
        InterlockedIncrement(&((ProtoSink *)i)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ps_addref(IInternetProtocolSink *i) { return InterlockedIncrement(&((ProtoSink *)i)->ref); }
static ULONG WINAPI ps_release(IInternetProtocolSink *i) { return InterlockedDecrement(&((ProtoSink *)i)->ref); }
static HRESULT WINAPI ps_switch(IInternetProtocolSink *i, PROTOCOLDATA *d) { (void)i; (void)d; return S_OK; }
static HRESULT WINAPI ps_report_progress(IInternetProtocolSink *i, ULONG st, LPCWSTR txt)
{
    (void)txt;
    if (st != BINDSTATUS_SENDINGREQUEST) return S_OK;
    ProtoSink *s = (ProtoSink *)i;
    if (InterlockedCompareExchange(&s->entered, 1, 0) != 0) return S_OK;
    s->worker_tid = GetCurrentThreadId();
    CHECK(s->worker_tid != g_main_tid);
    if (s->mode == PROTO_MODE_MIG) {
        s->worker_f = ConvertThreadToFiber(NULL);
        CHECK(s->worker_f != NULL);
        s->helper_f = CreateFiber(0, proto_mig_helper, s);
        CHECK(s->helper_f != NULL);
        if (s->worker_f && s->helper_f) {
            SwitchToFiber(s->helper_f);
            /* Now running on T2 (different OS thread, same fiber_id!) */
            CHECK(GetCurrentThreadId() != s->worker_tid);
            HRESULT hr = IInternetProtocol_Terminate(s->proto, 0);
            CHECK(hr == S_OK);
            InterlockedExchange(&s->term_done, 1);
            SwitchToFiber(s->main_b);
            /* Back on T1 */
            DeleteFiber(s->helper_f);
            s->helper_f = NULL;
        }
        ConvertFiberToThread();
        SetEvent(s->ev_done);
    } else if (s->mode == PROTO_MODE_SIB) {
        s->worker_f = ConvertThreadToFiber(NULL);
        CHECK(s->worker_f != NULL);
        s->helper_f = CreateFiber(0, proto_sib_fiber, s);
        CHECK(s->helper_f != NULL);
        if (s->worker_f && s->helper_f) {
            SwitchToFiber(s->helper_f);
            /* Now running on T2 while sibling fiber calls Terminate(0) on T1 */
            CHECK(GetCurrentThreadId() != s->worker_tid);
            SetEvent(s->ev_ready);
            WaitForSingleObject(s->ev_sib_in, 10000);
            Sleep(80);
            InterlockedExchange(&s->worker_after_sleep, 1);
            /* Exit T2 cleanly so worker_done_u (at_end=true) marks worker_done_ and wakes sib on T1 */
            ExitThread(0);
        }
    } else if (s->mode == PROTO_MODE_TERM) {
        SetEvent(s->ev_ready);
        Sleep(INFINITE);
    }
    return S_OK;
}
static HRESULT WINAPI ps_report_data(IInternetProtocolSink *i, DWORD f, ULONG p, ULONG m) { (void)i; (void)f; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI ps_report_result(IInternetProtocolSink *i, HRESULT hr, DWORD e, LPCWSTR r) { (void)i; (void)hr; (void)e; (void)r; return S_OK; }
static IInternetProtocolSinkVtbl g_ps_vtbl = { ps_qi, ps_addref, ps_release, ps_switch, ps_report_progress, ps_report_data, ps_report_result };

static void test_protocol_obj_fiber_worker(void)
{
    /* 2A: Cross-thread fiber migration self-Terminate */
    {
        IInternetProtocol *proto = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&proto);
        CHECK(hr == S_OK && proto != NULL);
        if (proto) {
            TestBindInfo bi = { { &g_bi_vtbl }, 1 };
            ProtoSink sink;
            memset(&sink, 0, sizeof sink);
            sink.iface.lpVtbl = &g_ps_vtbl;
            sink.ref = 1;
            sink.mode = PROTO_MODE_MIG;
            sink.proto = proto;
            sink.ev_back = CreateEventW(NULL, TRUE, FALSE, NULL);
            sink.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
            hr = IInternetProtocol_Start(proto, L"http://127.0.0.1:1/h67_mig", &sink.iface, &bi.iface, 0, 0);
            CHECK(hr == S_OK);
            CHECK(WaitForSingleObject(sink.ev_done, 10000) == WAIT_OBJECT_0);
            if (sink.t2) {
                CHECK(WaitForSingleObject(sink.t2, 10000) == WAIT_OBJECT_0);
                CloseHandle(sink.t2);
                sink.t2 = NULL;
            }
            CHECK(sink.term_done == 1);
            CHECK(IInternetProtocol_Terminate(proto, 0) == S_OK);
            IInternetProtocol_Release(proto);
            CloseHandle(sink.ev_back);
            CloseHandle(sink.ev_done);
        }
    }

    /* 2B: Same-thread sibling fiber Terminate() waits for migrated worker fiber */
    {
        IInternetProtocol *proto = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&proto);
        CHECK(hr == S_OK && proto != NULL);
        if (proto) {
            TestBindInfo bi = { { &g_bi_vtbl }, 1 };
            ProtoSink sink;
            memset(&sink, 0, sizeof sink);
            sink.iface.lpVtbl = &g_ps_vtbl;
            sink.ref = 1;
            sink.mode = PROTO_MODE_SIB;
            sink.proto = proto;
            sink.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            sink.ev_sib_in = CreateEventW(NULL, TRUE, FALSE, NULL);
            sink.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
            hr = IInternetProtocol_Start(proto, L"http://127.0.0.1:1/h67_sib", &sink.iface, &bi.iface, 0, 0);
            CHECK(hr == S_OK);
            CHECK(WaitForSingleObject(sink.ev_done, 10000) == WAIT_OBJECT_0);
            if (sink.t2) {
                CHECK(WaitForSingleObject(sink.t2, 10000) == WAIT_OBJECT_0);
                CloseHandle(sink.t2);
                sink.t2 = NULL;
            }
            CHECK(sink.term_done == 1);
            CHECK(sink.worker_after_sleep == 1);
            CHECK(sink.premature == 0);
            IInternetProtocol_Release(proto);
            CloseHandle(sink.ev_ready);
            CloseHandle(sink.ev_sib_in);
            CloseHandle(sink.ev_done);
        }
    }

    /* 2C: TerminateThread mid-ReportProgress */
    {
        IInternetProtocol *proto = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&proto);
        CHECK(hr == S_OK && proto != NULL);
        if (proto) {
            TestBindInfo bi = { { &g_bi_vtbl }, 1 };
            ProtoSink sink;
            memset(&sink, 0, sizeof sink);
            sink.iface.lpVtbl = &g_ps_vtbl;
            sink.ref = 1;
            sink.mode = PROTO_MODE_TERM;
            sink.proto = proto;
            sink.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
            hr = IInternetProtocol_Start(proto, L"http://127.0.0.1:1/h67_term", &sink.iface, &bi.iface, 0, 0);
            CHECK(hr == S_OK);
            CHECK(WaitForSingleObject(sink.ev_ready, 10000) == WAIT_OBJECT_0);
            HANDLE wth = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, sink.worker_tid);
            CHECK(wth != NULL);
            if (wth) {
                CHECK(TerminateThread(wth, 1));
                CHECK(WaitForSingleObject(wth, 10000) == WAIT_OBJECT_0);
                CloseHandle(wth);
            }
            CHECK(IInternetProtocol_Terminate(proto, 0) == S_OK);
            IInternetProtocol_Release(proto);
            /* Drain any retired worker ref via a fresh ProtocolObj::Terminate */
            IInternetProtocol *drain = NULL;
            if (CoCreateInstance(&T_CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&drain) == S_OK && drain) {
                IInternetProtocol_Terminate(drain, 0);
                IInternetProtocol_Release(drain);
            }
            CloseHandle(sink.ev_ready);
        }
    }
}

/* ==================================================================
 * 3. H67-DLK-03a: DequeueUmsCompletionListItems TerminateThread
 * ================================================================== */
typedef BOOL (WINAPI *pfn_CreateUmsCompletionList)(void **);
typedef BOOL (WINAPI *pfn_DequeueUmsCompletionListItems)(void *, DWORD, void **);
typedef BOOL (WINAPI *pfn_DeleteUmsCompletionList)(void *);

static struct {
    pfn_DequeueUmsCompletionListItems dequeue;
    void *list;
    HANDLE ev_started;
} g_ums;

static DWORD WINAPI ums_wait_thread(void *p)
{
    (void)p;
    void *item = NULL;
    SetEvent(g_ums.ev_started);
    g_ums.dequeue(g_ums.list, INFINITE, &item);
    return 0;
}

static void test_ums_dequeue_terminate(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    pfn_CreateUmsCompletionList pCreate = (pfn_CreateUmsCompletionList)(void *)GetProcAddress(k32, "CreateUmsCompletionList");
    pfn_DequeueUmsCompletionListItems pDequeue = (pfn_DequeueUmsCompletionListItems)(void *)GetProcAddress(k32, "DequeueUmsCompletionListItems");
    pfn_DeleteUmsCompletionList pDelete = (pfn_DeleteUmsCompletionList)(void *)GetProcAddress(k32, "DeleteUmsCompletionList");
#ifdef _WIN64
    CHECK(pCreate && pDequeue && pDelete);
#endif
    if (!pCreate || !pDequeue || !pDelete) return;

    void *list = NULL;
    CHECK(pCreate(&list) && list != NULL);
    if (!list) return;

    g_ums.dequeue = pDequeue;
    g_ums.list = list;
    g_ums.ev_started = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, ums_wait_thread, NULL, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK(WaitForSingleObject(g_ums.ev_started, 10000) == WAIT_OBJECT_0);
        Sleep(40);
        CHECK(TerminateThread(th, 1));
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }
    CloseHandle(g_ums.ev_started);

    /* Must succeed (NOT fail with ERROR_BUSY due to leaked lst->refs) */
    CHECK(pDelete(list) == TRUE);
}

/* ==================================================================
 * 4. H67-DLK-03b: dshow_classes AudioRecord RecThreadCtx cleanup
 * ================================================================== */
static IPin *find_first_pin(IBaseFilter *f, PIN_DIRECTION dir)
{
    IEnumPins *ep = NULL;
    if (IBaseFilter_EnumPins(f, &ep) != S_OK || !ep) return NULL;
    IPin *pin = NULL, *res = NULL;
    while (IEnumPins_Next(ep, 1, &pin, NULL) == S_OK) {
        PIN_DIRECTION d;
        if (IPin_QueryDirection(pin, &d) == S_OK && d == dir) { res = pin; break; }
        IPin_Release(pin);
    }
    IEnumPins_Release(ep);
    return res;
}

static void test_dshow_audiorecord_cleanup(void)
{
    IFilterGraph2 *g = NULL;
    IMediaControl *mc = NULL;
    IBaseFilter *ar = NULL, *nr = NULL;
    IPin *out = NULL, *in = NULL;
    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&g) == S_OK && g);
    CHECK(CoCreateInstance(&T_CLSID_AudioRecord, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar) == S_OK && ar);
    CHECK(CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr) == S_OK && nr);
    if (g && ar && nr) {
        CHECK(IFilterGraph2_AddFilter(g, ar, L"rec") == S_OK);
        CHECK(IFilterGraph2_AddFilter(g, nr, L"null") == S_OK);
        out = find_first_pin(ar, PINDIR_OUTPUT);
        in = find_first_pin(nr, PINDIR_INPUT);
        CHECK(out && in);
        if (out && in) {
            CHECK(IFilterGraph2_ConnectDirect(g, out, in, NULL) == S_OK);
            CHECK(IFilterGraph2_QueryInterface(g, &IID_IMediaControl, (void **)&mc) == S_OK && mc);
            if (mc) {
                CHECK(SUCCEEDED(IMediaControl_Run(mc)));
                Sleep(60);
                CHECK(SUCCEEDED(IBaseFilter_Pause(nr)));
                Sleep(40);
                CHECK(SUCCEEDED(IBaseFilter_Pause(ar)));
                CHECK(SUCCEEDED(IMediaControl_Stop(mc)));
                IMediaControl_Release(mc);
            }
        }
    }
    if (in) IPin_Release(in);
    if (out) IPin_Release(out);
    if (nr) IBaseFilter_Release(nr);
    if (ar) IBaseFilter_Release(ar);
    if (g) IFilterGraph2_Release(g);
}

/* ==================================================================
 * 5. H67-DLK-03c: qmgr notify_end MTA + TerminateThread cleanup
 * ================================================================== */
typedef struct {
    IBackgroundCopyCallback iface;
    LONG ref;
    int mode; /* 0 = normal, 1 = block for TerminateThread */
    DWORD cb_tid;
    HANDLE ev_called;
} BitsCb;

static HRESULT WINAPI bcb_qi(IBackgroundCopyCallback *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IBackgroundCopyCallback)) {
        *out = i;
        InterlockedIncrement(&((BitsCb *)i)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bcb_addref(IBackgroundCopyCallback *i) { return InterlockedIncrement(&((BitsCb *)i)->ref); }
static ULONG WINAPI bcb_release(IBackgroundCopyCallback *i) { return InterlockedDecrement(&((BitsCb *)i)->ref); }
static HRESULT WINAPI bcb_transferred(IBackgroundCopyCallback *i, IBackgroundCopyJob *job)
{
    (void)job;
    BitsCb *b = (BitsCb *)i;
    b->cb_tid = GetCurrentThreadId();
    SetEvent(b->ev_called);
    if (b->mode == 1) Sleep(INFINITE);
    return S_OK;
}
static HRESULT WINAPI bcb_error(IBackgroundCopyCallback *i, IBackgroundCopyJob *job, IBackgroundCopyError *err)
{
    (void)i; (void)job; (void)err;
    return S_OK;
}
static HRESULT WINAPI bcb_mod(IBackgroundCopyCallback *i, IBackgroundCopyJob *job, DWORD r)
{
    (void)i; (void)job; (void)r;
    return S_OK;
}
static IBackgroundCopyCallbackVtbl g_bcb_vtbl = { bcb_qi, bcb_addref, bcb_release, bcb_transferred, bcb_error, bcb_mod };

static void make_file_url(const WCHAR *path, WCHAR *out, size_t cap)
{
    size_t n = 0;
    const WCHAR *pfx = L"file:///";
    while (*pfx && n + 1 < cap) out[n++] = *pfx++;
    for (size_t i = 0; path[i] && n + 1 < cap; i++)
        out[n++] = (path[i] == L'\\') ? L'/' : path[i];
    out[n] = 0;
}

static void run_bits_case(int mode)
{
    WCHAR tmp_dir[MAX_PATH], src_path[MAX_PATH], dst_path[MAX_PATH], src_url[MAX_PATH + 32];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    CHECK(GetTempFileNameW(tmp_dir, L"h67", 0, src_path) != 0);
    CHECK(GetTempFileNameW(tmp_dir, L"h6d", 0, dst_path) != 0);
    DeleteFileW(dst_path);

    HANDLE hf = CreateFileW(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char msg[] = "h67-bits-payload";
        WriteFile(hf, msg, (DWORD)(sizeof msg - 1), &wr, NULL);
        CloseHandle(hf);
    }
    make_file_url(src_path, src_url, sizeof src_url / sizeof src_url[0]);

    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER, &IID_IBackgroundCopyManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL);
    if (mgr) {
        GUID id;
        IBackgroundCopyJob *job = NULL;
        hr = IBackgroundCopyManager_CreateJob(mgr, mode ? L"h67_term" : L"h67_ok", BG_JOB_TYPE_DOWNLOAD, &id, &job);
        CHECK(hr == S_OK && job != NULL);
        if (job) {
            BitsCb cb;
            memset(&cb, 0, sizeof cb);
            cb.iface.lpVtbl = &g_bcb_vtbl;
            cb.ref = 1;
            cb.mode = mode;
            cb.ev_called = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(IBackgroundCopyJob_AddFile(job, src_url, dst_path) == S_OK);
            CHECK(IBackgroundCopyJob_SetNotifyInterface(job, (IUnknown *)&cb.iface) == S_OK);
            CHECK(IBackgroundCopyJob_SetNotifyFlags(job, BG_NOTIFY_JOB_TRANSFERRED) == S_OK);
            CHECK(IBackgroundCopyJob_Resume(job) == S_OK);

            CHECK(WaitForSingleObject(cb.ev_called, 10000) == WAIT_OBJECT_0);
            if (mode == 1) {
                HANDLE wth = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb.cb_tid);
                CHECK(wth != NULL);
                if (wth) {
                    CHECK(TerminateThread(wth, 1));
                    CHECK(WaitForSingleObject(wth, 10000) == WAIT_OBJECT_0);
                    CloseHandle(wth);
                }
            } else {
                Sleep(40);
            }
            CHECK(IBackgroundCopyJob_SetNotifyInterface(job, NULL) == S_OK);
            CHECK(IBackgroundCopyJob_Complete(job) == S_OK);
            IBackgroundCopyJob_Release(job);

            /* Trigger cb_call_drain_retired() via another CreateJob/Cancel and confirm callback ref == 1 (no leak!) */
            GUID id2;
            IBackgroundCopyJob *drain = NULL;
            if (IBackgroundCopyManager_CreateJob(mgr, L"h67_drain", BG_JOB_TYPE_DOWNLOAD, &id2, &drain) == S_OK && drain) {
                IBackgroundCopyJob_Cancel(drain);
                IBackgroundCopyJob_Release(drain);
            }
            for (int k = 0; k < 20 && InterlockedCompareExchange(&cb.ref, 0, 0) > 1; k++) {
                Sleep(20);
                if (IBackgroundCopyManager_CreateJob(mgr, L"h67_drain2", BG_JOB_TYPE_DOWNLOAD, &id2, &drain) == S_OK && drain) {
                    IBackgroundCopyJob_Cancel(drain);
                    IBackgroundCopyJob_Release(drain);
                }
            }
            CHECK(InterlockedCompareExchange(&cb.ref, 0, 0) == 1);
            CloseHandle(cb.ev_called);
        }
        IBackgroundCopyManager_Release(mgr);
    }
    DeleteFileW(src_path);
    DeleteFileW(dst_path);
}

static void test_qmgr_notify_cleanup(void)
{
    run_bits_case(0);
    run_bits_case(1);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    test_hooks_fiber_migration_and_delete();
    test_protocol_obj_fiber_worker();
    test_ums_dequeue_terminate();
    test_dshow_audiorecord_cleanup();
    test_qmgr_notify_cleanup();

    CoUninitialize();
    if (g_fails != 0) {
        printf("TEST_H67_P0_DLK1_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H67_P0_DLK1_1440 OK\n");
    return 0;
}
