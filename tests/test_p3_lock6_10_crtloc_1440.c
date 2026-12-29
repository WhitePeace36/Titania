/*
 * test_p3_lock6_10_crtloc_1440.c — Dual-arch regression test (x86_64 & i386):
 *   1. LOCK-6 (src/marshal.cpp):
 *      - A thread SUSPENDED inside QueryInterface or AddRef through an in-process proxy
 *        must NOT block CoDisconnectObject or CoUninitialize of the object's apartment.
 *      - Deferred teardown must keep the COM object alive while the suspended thread is
 *        still inside the callback, then cleanly release the stub's ref when the last
 *        pinner unpins (after ResumeThread or after TerminateThread + drain).
 *   2. CRTN-7 (src/msvcrt_printf.cpp) & CRTN-9 (src/msvcrt_scanf.cpp):
 *      - Wide printf of floats under non-ASCII decimal-point locales (fa-IR, ar-EG: U+066B)
 *        writes single WCHAR U+066B (not UTF-8 bytes U+00D9 U+00AB / U+FFD9 U+FFAB).
 *      - sscanf/swscanf and _sscanf_l/_swscanf_l honor locale decimal point (de-DE ",", fa-IR U+066B).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <locale.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef HRESULT (WINAPI *fn_QI_t)(void *, REFIID, void **);
typedef ULONG (WINAPI *fn_AddRef_t)(void *);
typedef ULONG (WINAPI *fn_Release_t)(void *);
static HRESULT com_qi(void *p, REFIID iid, void **out) { return ((fn_QI_t)(*(void ***)p)[0])(p, iid, out); }
static ULONG com_rel(void *p) { return p ? ((fn_Release_t)(*(void ***)p)[2])(p) : 0; }

static const GUID IID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IClassFactory_t = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* =========================================================================
 * 1. LOCK-6 (src/marshal.cpp)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG arm_qi;
    volatile LONG arm_addref;
    volatile LONG hold_spin;
    volatile LONG qi_hits;
    volatile LONG addref_hits;
    HANDLE entered_ev;
} MockCFObj;

static HRESULT WINAPI mcf_qi(void *self, REFIID iid, void **out)
{
    MockCFObj *o = (MockCFObj *)self;
    if (!out) return E_POINTER;
    if (!memcmp(iid, &IID_IClassFactory_t, 16)) {
        InterlockedIncrement(&o->qi_hits);
        if (InterlockedExchange(&o->arm_qi, 0) == 1) {
            SetEvent(o->entered_ev);
            while (InterlockedCompareExchange(&o->hold_spin, 0, 0) != 0)
                YieldProcessor();
        }
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    if (!memcmp(iid, &IID_IUnknown_t, 16)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_addref(void *self)
{
    MockCFObj *o = (MockCFObj *)self;
    InterlockedIncrement(&o->addref_hits);
    if (InterlockedExchange(&o->arm_addref, 0) == 1) {
        SetEvent(o->entered_ev);
        while (InterlockedCompareExchange(&o->hold_spin, 0, 0) != 0)
            YieldProcessor();
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI mcf_release(void *self)
{
    MockCFObj *o = (MockCFObj *)self;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI mcf_create(void *self, IUnknown *outer, REFIID iid, void **out)
{
    (void)self; (void)outer; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI mcf_lock(void *self, BOOL f) { (void)self; (void)f; return S_OK; }

static void *g_mcf_vtbl[5] = {
    (void *)mcf_qi, (void *)mcf_addref, (void *)mcf_release,
    (void *)mcf_create, (void *)mcf_lock
};

static void pump_sta(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if ((int)(GetTickCount() - end) >= 0) break;
        Sleep(2);
    }
}

typedef struct {
    IStream *stm;
    int mode; /* 0 = QI IClassFactory, 1 = QI cached IClassFactory, 2 = re-marshal proxy (stub_acquire_identity) */
    MockCFObj *obj;
    HANDLE ready_to_arm_ev;
    HANDLE go_ev;
    HRESULT out_hr;
} ProxyWorkerCtx;

static DWORD WINAPI proxy_worker_thread(void *arg)
{
    ProxyWorkerCtx *c = (ProxyWorkerCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(c->stm, &IID_IUnknown_t, &proxy);
    if (FAILED(hr) || !proxy) {
        c->out_hr = hr;
        SetEvent(c->ready_to_arm_ev);
        CoUninitialize();
        return 1;
    }
    if (c->mode == 1) {
        /* Prime stub->ifaces cache for IID_IClassFactory first. */
        void *cf0 = NULL;
        HRESULT hr0 = com_qi(proxy, &IID_IClassFactory_t, &cf0);
        if (SUCCEEDED(hr0) && cf0) com_rel(cf0);
    }
    SetEvent(c->ready_to_arm_ev);
    WaitForSingleObject(c->go_ev, 5000);

    if (c->mode == 0 || c->mode == 1) {
        void *cf = NULL;
        c->out_hr = com_qi(proxy, &IID_IClassFactory_t, &cf);
        if (cf) com_rel(cf);
    } else {
        IStream *stm2 = NULL;
        c->out_hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown_t, (IUnknown *)proxy, &stm2);
        if (stm2) IStream_Release(stm2);
    }
    com_rel(proxy);
    CoUninitialize();
    return 0;
}

static void test_lock6_disconnect_while_suspended(int mode, const char *label)
{
    MockCFObj obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = g_mcf_vtbl;
    obj.refs = 1;
    obj.hold_spin = 1;
    obj.entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(obj.entered_ev != NULL, "%s: CreateEvent entered", label);

    IStream *stm = NULL;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown_t, (IUnknown *)&obj, &stm);
    CHECK(hr == S_OK && stm != NULL, "%s: CoMarshal hr=%lx", label, (unsigned long)hr);

    ProxyWorkerCtx wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.stm = stm;
    wctx.mode = mode;
    wctx.obj = &obj;
    wctx.ready_to_arm_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.out_hr = E_PENDING;

    HANDLE th = CreateThread(NULL, 0, proxy_worker_thread, &wctx, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread", label);
    CHECK(WaitForSingleObject(wctx.ready_to_arm_ev, 5000) == WAIT_OBJECT_0, "%s: worker ready", label);

    /* Arm the target callback spin and let worker enter it. */
    if (mode == 0) InterlockedExchange(&obj.arm_qi, 1);
    else InterlockedExchange(&obj.arm_addref, 1);
    SetEvent(wctx.go_ev);

    CHECK(WaitForSingleObject(obj.entered_ev, 5000) == WAIT_OBJECT_0, "%s: worker entered callback", label);
    Sleep(15); /* let worker leave SetEvent and enter pure user-space spin */
    DWORD sc = SuspendThread(th);
    CHECK(sc != (DWORD)-1, "%s: SuspendThread sc=%lu", label, (unsigned long)sc);
    InterlockedExchange(&obj.hold_spin, 0);

    /* CoDisconnectObject MUST NOT hang while worker is suspended inside QI/AddRef! */
    DWORD t0 = GetTickCount();
    hr = CoDisconnectObject((IUnknown *)&obj, 0);
    DWORD dt = GetTickCount() - t0;
    CHECK(hr == S_OK, "%s: CoDisconnectObject hr=%lx", label, (unsigned long)hr);
    CHECK(dt < 2000, "%s: CoDisconnectObject stalled %lu ms", label, (unsigned long)dt);
    /* Stub ref must still be held (not released early while worker is suspended in callback). */
    LONG refs_while_suspended = InterlockedCompareExchange(&obj.refs, 0, 0);
    CHECK(refs_while_suspended >= 2, "%s: refs_while_suspended=%ld (expected >=2)", label, (long)refs_while_suspended);

    /* Resume worker; deferred teardown must complete without deadlocking against STA join. */
    DWORD rc = ResumeThread(th);
    CHECK(rc != (DWORD)-1, "%s: ResumeThread rc=%lu", label, (unsigned long)rc);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "%s: worker join", label);
    pump_sta(50);

    if (mode == 0 || mode == 1)
        CHECK(wctx.out_hr == (HRESULT)0x80010108u /* RPC_E_DISCONNECTED */,
              "%s: worker QI hr=%lx (expected RPC_E_DISCONNECTED)", label, (unsigned long)wctx.out_hr);
    else
        CHECK(wctx.out_hr == (HRESULT)0x800401FDu /* CO_E_OBJNOTCONNECTED */,
              "%s: worker re-marshal hr=%lx (expected CO_E_OBJNOTCONNECTED)", label, (unsigned long)wctx.out_hr);
    LONG final_refs = InterlockedCompareExchange(&obj.refs, 0, 0);
    CHECK(final_refs == 1, "%s: final refs=%ld (expected 1)", label, (long)final_refs);

    CloseHandle(th);
    CloseHandle(wctx.ready_to_arm_ev);
    CloseHandle(wctx.go_ev);
    CloseHandle(obj.entered_ev);
}

typedef struct {
    MockCFObj *obj;
    IStream *stm;
    HANDLE marshaled_ev;
    HANDLE uninit_go_ev;
    HANDLE uninit_done_ev;
    HRESULT marshal_hr;
} StaUninitCtx;

static DWORD WINAPI sta_uninit_thread(void *arg)
{
    StaUninitCtx *s = (StaUninitCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    s->marshal_hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown_t, (IUnknown *)s->obj, &s->stm);
    SetEvent(s->marshaled_ev);
    WaitForSingleObject(s->uninit_go_ev, 5000);
    /* CoUninitialize MUST NOT hang while another thread is suspended in QI on our stub! */
    CoUninitialize();
    SetEvent(s->uninit_done_ev);
    return 0;
}

static void test_lock6_couninit_while_suspended(void)
{
    MockCFObj obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = g_mcf_vtbl;
    obj.refs = 1;
    obj.hold_spin = 1;
    obj.entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    StaUninitCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.obj = &obj;
    sctx.marshaled_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sctx.uninit_go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sctx.uninit_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE sta_th = CreateThread(NULL, 0, sta_uninit_thread, &sctx, 0, NULL);
    CHECK(sta_th != NULL, "couninit: CreateThread STA");
    CHECK(WaitForSingleObject(sctx.marshaled_ev, 5000) == WAIT_OBJECT_0, "couninit: STA marshaled");
    CHECK(sctx.marshal_hr == S_OK && sctx.stm != NULL, "couninit: marshal hr=%lx", (unsigned long)sctx.marshal_hr);

    ProxyWorkerCtx wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.stm = sctx.stm;
    wctx.mode = 0;
    wctx.obj = &obj;
    wctx.ready_to_arm_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE w_th = CreateThread(NULL, 0, proxy_worker_thread, &wctx, 0, NULL);
    CHECK(w_th != NULL, "couninit: CreateThread worker");
    CHECK(WaitForSingleObject(wctx.ready_to_arm_ev, 5000) == WAIT_OBJECT_0, "couninit: worker ready");

    InterlockedExchange(&obj.arm_qi, 1);
    SetEvent(wctx.go_ev);
    CHECK(WaitForSingleObject(obj.entered_ev, 5000) == WAIT_OBJECT_0, "couninit: worker in QI");
    Sleep(15);
    CHECK(SuspendThread(w_th) != (DWORD)-1, "couninit: SuspendThread");
    InterlockedExchange(&obj.hold_spin, 0);

    /* Tell STA thread to call CoUninitialize() while worker is suspended in QI. */
    DWORD t0 = GetTickCount();
    SetEvent(sctx.uninit_go_ev);
    DWORD wr = WaitForSingleObject(sctx.uninit_done_ev, 3000);
    DWORD dt = GetTickCount() - t0;
    CHECK(wr == WAIT_OBJECT_0, "couninit: STA CoUninitialize finished (wr=%lu, dt=%lu ms)", (unsigned long)wr, (unsigned long)dt);
    CHECK(WaitForSingleObject(sta_th, 3000) == WAIT_OBJECT_0, "couninit: STA thread exit");

    /* Resume suspended worker: deferred teardown must release stub ref cleanly after STA exited. */
    CHECK(ResumeThread(w_th) != (DWORD)-1, "couninit: ResumeThread");
    CHECK(WaitForSingleObject(w_th, 5000) == WAIT_OBJECT_0, "couninit: worker join");
    CHECK(wctx.out_hr == (HRESULT)0x80010108u, "couninit: worker hr=%lx", (unsigned long)wctx.out_hr);
    LONG final_refs = InterlockedCompareExchange(&obj.refs, 0, 0);
    CHECK(final_refs == 1, "couninit: final refs=%ld (expected 1)", (long)final_refs);

    CloseHandle(w_th);
    CloseHandle(sta_th);
    CloseHandle(wctx.ready_to_arm_ev);
    CloseHandle(wctx.go_ev);
    CloseHandle(sctx.marshaled_ev);
    CloseHandle(sctx.uninit_go_ev);
    CloseHandle(sctx.uninit_done_ev);
    CloseHandle(obj.entered_ev);
}

static void test_lock6_terminate_suspended_pinner(void)
{
    MockCFObj obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = g_mcf_vtbl;
    obj.refs = 1;
    obj.hold_spin = 1;
    obj.entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    IStream *stm = NULL;
    HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown_t, (IUnknown *)&obj, &stm);
    CHECK(hr == S_OK && stm != NULL, "term_susp: CoMarshal hr=%lx", (unsigned long)hr);

    ProxyWorkerCtx wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.stm = stm;
    wctx.mode = 0;
    wctx.obj = &obj;
    wctx.ready_to_arm_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE th = CreateThread(NULL, 0, proxy_worker_thread, &wctx, 0, NULL);
    CHECK(th != NULL, "term_susp: CreateThread");
    CHECK(WaitForSingleObject(wctx.ready_to_arm_ev, 5000) == WAIT_OBJECT_0, "term_susp: worker ready");

    InterlockedExchange(&obj.arm_qi, 1);
    SetEvent(wctx.go_ev);
    CHECK(WaitForSingleObject(obj.entered_ev, 5000) == WAIT_OBJECT_0, "term_susp: worker in QI");
    Sleep(15);
    CHECK(SuspendThread(th) != (DWORD)-1, "term_susp: SuspendThread");

    /* Disconnect while worker is suspended, then TerminateThread without ever resuming. */
    hr = CoDisconnectObject((IUnknown *)&obj, 0);
    CHECK(hr == S_OK, "term_susp: CoDisconnectObject hr=%lx", (unsigned long)hr);
    CHECK(TerminateThread(th, 77), "term_susp: TerminateThread");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "term_susp: terminated worker join");

    /* Trigger marshal_drain_teardowns via another CoDisconnectObject call; stub ref must drop to 1. */
    hr = CoDisconnectObject((IUnknown *)&obj, 0);
    CHECK(hr == S_OK, "term_susp: drain CoDisconnectObject hr=%lx", (unsigned long)hr);
    pump_sta(50);
    LONG final_refs = InterlockedCompareExchange(&obj.refs, 0, 0);
    CHECK(final_refs == 1, "term_susp: final refs=%ld (expected 1)", (long)final_refs);

    CloseHandle(th);
    CloseHandle(wctx.ready_to_arm_ev);
    CloseHandle(wctx.go_ev);
    CloseHandle(obj.entered_ev);
}

/* IExternalConnection::ReleaseConnection pin regression: concurrent unpin must NOT release
 * stub identity ref before ReleaseConnection returns, and suspended pinner must not block it. */
static const GUID IID_IExternalConnection_t = { 0x00000019, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG arm_qi;
    volatile LONG hold_spin;
    volatile LONG release_spin_in_relconn;
    volatile LONG relconn_calls;
    volatile LONG relconn_saw_alive;
    volatile LONG relconn_min_refs;
    HANDLE entered_ev;
} MockExtConnObj;

static HRESULT WINAPI mec_qi(void *self, REFIID iid, void **out)
{
    MockExtConnObj *o = (MockExtConnObj *)self;
    if (!out) return E_POINTER;
    if (!memcmp(iid, &IID_IClassFactory_t, 16)) {
        if (InterlockedExchange(&o->arm_qi, 0) == 1) {
            SetEvent(o->entered_ev);
            while (InterlockedCompareExchange(&o->hold_spin, 0, 0) != 0)
                YieldProcessor();
        }
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    if (!memcmp(iid, &IID_IUnknown_t, 16) || !memcmp(iid, &IID_IExternalConnection_t, 16)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mec_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockExtConnObj *)self)->refs); }
static ULONG WINAPI mec_release(void *self) { return (ULONG)InterlockedDecrement(&((MockExtConnObj *)self)->refs); }
static DWORD WINAPI mec_addconn(void *self, DWORD extconn, DWORD reserved) { (void)self; (void)extconn; (void)reserved; return 1; }
static DWORD WINAPI mec_relconn(void *self, DWORD extconn, DWORD reserved, BOOL fLastReleaseCloses)
{
    MockExtConnObj *o = (MockExtConnObj *)self;
    (void)extconn; (void)reserved; (void)fLastReleaseCloses;
    InterlockedIncrement(&o->relconn_calls);
    if (InterlockedExchange(&o->release_spin_in_relconn, 0) == 1) {
        /* Let the concurrent pinner exit QI and unpin while we are STILL inside ReleaseConnection. */
        InterlockedExchange(&o->hold_spin, 0);
        Sleep(30);
    }
    LONG r = InterlockedCompareExchange(&o->refs, 0, 0);
    InterlockedExchange(&o->relconn_min_refs, r);
    /* Stub identity ref (+1) plus caller ref (+1) must still be alive (>=2) during ReleaseConnection! */
    if (r >= 2) InterlockedExchange(&o->relconn_saw_alive, 1);
    return 0;
}

static void *g_mec_vtbl[5] = {
    (void *)mec_qi, (void *)mec_addref, (void *)mec_release,
    (void *)mec_addconn, (void *)mec_relconn
};

static void test_lock6_extconn_release_order(int suspend_worker, const char *label)
{
    MockExtConnObj obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = g_mec_vtbl;
    obj.refs = 1;
    obj.hold_spin = 1;
    obj.entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    StaUninitCtx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.obj = (MockCFObj *)&obj;
    sctx.marshaled_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sctx.uninit_go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sctx.uninit_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE sta_th = CreateThread(NULL, 0, sta_uninit_thread, &sctx, 0, NULL);
    CHECK(sta_th != NULL, "%s: CreateThread STA", label);
    CHECK(WaitForSingleObject(sctx.marshaled_ev, 5000) == WAIT_OBJECT_0, "%s: STA marshaled", label);
    CHECK(sctx.marshal_hr == S_OK && sctx.stm != NULL, "%s: marshal hr=%lx", label, (unsigned long)sctx.marshal_hr);

    ProxyWorkerCtx wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.stm = sctx.stm;
    wctx.mode = 0;
    wctx.obj = (MockCFObj *)&obj;
    wctx.ready_to_arm_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE w_th = CreateThread(NULL, 0, proxy_worker_thread, &wctx, 0, NULL);
    CHECK(w_th != NULL, "%s: CreateThread worker", label);
    CHECK(WaitForSingleObject(wctx.ready_to_arm_ev, 5000) == WAIT_OBJECT_0, "%s: worker ready", label);

    InterlockedExchange(&obj.arm_qi, 1);
    SetEvent(wctx.go_ev);
    CHECK(WaitForSingleObject(obj.entered_ev, 5000) == WAIT_OBJECT_0, "%s: worker in QI", label);

    if (suspend_worker) {
        Sleep(15);
        CHECK(SuspendThread(w_th) != (DWORD)-1, "%s: SuspendThread", label);
        InterlockedExchange(&obj.hold_spin, 0);
    } else {
        /* Release worker from inside ReleaseConnection so worker races unpinning mid-ReleaseConnection. */
        InterlockedExchange(&obj.release_spin_in_relconn, 1);
    }

    SetEvent(sctx.uninit_go_ev);
    CHECK(WaitForSingleObject(sctx.uninit_done_ev, 3000) == WAIT_OBJECT_0, "%s: STA CoUninitialize finished", label);
    CHECK(WaitForSingleObject(sta_th, 3000) == WAIT_OBJECT_0, "%s: STA thread exit", label);
    CHECK(InterlockedCompareExchange(&obj.relconn_calls, 0, 0) >= 1, "%s: ReleaseConnection called", label);
    CHECK(InterlockedCompareExchange(&obj.relconn_saw_alive, 0, 0) == 1,
          "%s: stub ref stayed alive across ReleaseConnection (refs=%ld)", label,
          (long)InterlockedCompareExchange(&obj.relconn_min_refs, 0, 0));

    if (suspend_worker) {
        CHECK(InterlockedCompareExchange(&obj.refs, 0, 0) >= 2, "%s: refs still >=2 while suspended", label);
        CHECK(ResumeThread(w_th) != (DWORD)-1, "%s: ResumeThread", label);
    }
    CHECK(WaitForSingleObject(w_th, 5000) == WAIT_OBJECT_0, "%s: worker join", label);
    CHECK(wctx.out_hr == (HRESULT)0x80010108u, "%s: worker hr=%lx", label, (unsigned long)wctx.out_hr);
    LONG final_refs = InterlockedCompareExchange(&obj.refs, 0, 0);
    CHECK(final_refs == 1, "%s: final refs=%ld (expected 1)", label, (long)final_refs);

    CloseHandle(w_th);
    CloseHandle(sta_th);
    CloseHandle(wctx.ready_to_arm_ev);
    CloseHandle(wctx.go_ev);
    CloseHandle(sctx.marshaled_ev);
    CloseHandle(sctx.uninit_go_ev);
    CloseHandle(sctx.uninit_done_ev);
    CloseHandle(obj.entered_ev);
}

typedef struct {
    IStream *stm;
    HRESULT out_hr;
} WeakSuspendCtx;

static DWORD WINAPI weak_suspend_unmarshal_thread(void *arg)
{
    WeakSuspendCtx *c = (WeakSuspendCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *out = NULL;
    c->out_hr = CoUnmarshalInterface(c->stm, &IID_IUnknown_t, (void **)&out);
    if (out) IUnknown_Release(out);
    CoUninitialize();
    return 0;
}

typedef struct {
    HANDLE target_th;
    HANDLE go_ev;
    DWORD delay_ms;
    DWORD sc;
} DelayedSuspendCtx;

static DWORD WINAPI delayed_suspend_thread(void *arg)
{
    DelayedSuspendCtx *d = (DelayedSuspendCtx *)arg;
    WaitForSingleObject(d->go_ev, 5000);
    Sleep(d->delay_ms);
    d->sc = SuspendThread(d->target_th);
    return 0;
}

/* MSHLFLAGS_TABLEWEAK pinner running when CoDisconnectObject enters wait, then suspended mid-wait:
 * tt_look_wake must wake CoDisconnectObject immediately and defer teardown until ResumeThread. */
static void test_lock6_tableweak_suspend_mid_wait(void)
{
    MockCFObj obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = g_mcf_vtbl;
    obj.refs = 1;
    obj.hold_spin = 1;
    obj.entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(obj.entered_ev != NULL, "tableweak_midwait: CreateEvent");

    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "tableweak_midwait: CreateStream hr=%lx", (unsigned long)hr);
    hr = CoMarshalInterface(stm, &IID_IUnknown_t, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLEWEAK);
    CHECK(hr == S_OK, "tableweak_midwait: CoMarshal TABLEWEAK hr=%lx", (unsigned long)hr);
    LARGE_INTEGER zero = { 0 };
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "tableweak_midwait: Seek");

    InterlockedExchange(&obj.arm_addref, 1);
    WeakSuspendCtx wctx = { stm, E_PENDING };
    HANDLE w_th = CreateThread(NULL, 0, weak_suspend_unmarshal_thread, &wctx, 0, NULL);
    CHECK(w_th != NULL, "tableweak_midwait: CreateThread worker");
    CHECK(WaitForSingleObject(obj.entered_ev, 5000) == WAIT_OBJECT_0, "tableweak_midwait: worker in AddRef");

    DelayedSuspendCtx dctx = { w_th, CreateEventW(NULL, TRUE, FALSE, NULL), 40, (DWORD)-1 };
    HANDLE d_th = CreateThread(NULL, 0, delayed_suspend_thread, &dctx, 0, NULL);
    CHECK(d_th != NULL, "tableweak_midwait: CreateThread suspender");
    SetEvent(dctx.go_ev);

    /* CoDisconnectObject starts waiting for the running pinner, then wakes immediately once d_th suspends w_th. */
    DWORD t0 = GetTickCount();
    hr = CoDisconnectObject((IUnknown *)&obj, 0);
    DWORD dt = GetTickCount() - t0;
    CHECK(hr == S_OK, "tableweak_midwait: CoDisconnectObject hr=%lx", (unsigned long)hr);
    CHECK(dt < 2000, "tableweak_midwait: CoDisconnectObject stalled %lu ms", (unsigned long)dt);
    CHECK(WaitForSingleObject(d_th, 5000) == WAIT_OBJECT_0, "tableweak_midwait: suspender join");
    CHECK(dctx.sc != (DWORD)-1, "tableweak_midwait: SuspendThread sc=%lu", (unsigned long)dctx.sc);
    CHECK(InterlockedCompareExchange(&obj.refs, 0, 0) >= 2, "tableweak_midwait: refs >= 2 while suspended");

    InterlockedExchange(&obj.hold_spin, 0);
    CHECK(ResumeThread(w_th) != (DWORD)-1, "tableweak_midwait: ResumeThread");
    CHECK(WaitForSingleObject(w_th, 5000) == WAIT_OBJECT_0, "tableweak_midwait: worker join");
    pump_sta(50);
    CHECK(wctx.out_hr == (HRESULT)0x800401FDu /* CO_E_OBJNOTCONNECTED */,
          "tableweak_midwait: worker hr=%lx (expected CO_E_OBJNOTCONNECTED)", (unsigned long)wctx.out_hr);
    CHECK(InterlockedCompareExchange(&obj.refs, 0, 0) == 1,
          "tableweak_midwait: final refs=%ld (expected 1)", (long)InterlockedCompareExchange(&obj.refs, 0, 0));

    CloseHandle(d_th);
    CloseHandle(dctx.go_ev);
    CloseHandle(w_th);
    IStream_Release(stm);
    CloseHandle(obj.entered_ev);
}

/* =========================================================================
 * 2. CRTN-7 & CRTN-9 sanity verification (ucrtbase.dll & msvcrt.dll)
 * ========================================================================= */
typedef char * (__cdecl *fn_setlocale_t)(int, const char *);
typedef int (__cdecl *fn_sscanf_t)(const char *, const char *, ...);
typedef int (__cdecl *fn_swscanf_t)(const wchar_t *, const wchar_t *, ...);
typedef void * (__cdecl *fn_create_locale_t)(int, const char *);
typedef void (__cdecl *fn_free_locale_t)(void *);
typedef int (__cdecl *fn_sscanf_l_t)(const char *, const char *, void *, ...);
typedef int (__cdecl *fn_swscanf_l_t)(const wchar_t *, const wchar_t *, void *, ...);
typedef int (__cdecl *fn_u_vswprintf_t)(uint64_t, wchar_t *, size_t, const wchar_t *, void *, void *);
typedef int (__cdecl *fn_u_vsscanf_t)(uint64_t, const char *, size_t, const char *, void *, void *);
typedef int (__cdecl *fn_u_vswscanf_t)(uint64_t, const wchar_t *, size_t, const wchar_t *, void *, void *);

static void test_crt_locale_numbers(void)
{
    /* ucrtbase.dll: BCP-47 tags ps-AF.UTF-8 (U+066B) & de-DE (',') */
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(uc != NULL, "LoadLibrary ucrtbase.dll");
    if (uc) {
        fn_setlocale_t u_setlocale = (fn_setlocale_t)GetProcAddress(uc, "setlocale");
        fn_create_locale_t u_create = (fn_create_locale_t)GetProcAddress(uc, "_create_locale");
        fn_free_locale_t u_free = (fn_free_locale_t)GetProcAddress(uc, "_free_locale");
        fn_u_vswprintf_t u_vswprintf = (fn_u_vswprintf_t)GetProcAddress(uc, "__stdio_common_vswprintf");
        fn_u_vsscanf_t u_vsscanf = (fn_u_vsscanf_t)GetProcAddress(uc, "__stdio_common_vsscanf");
        fn_u_vswscanf_t u_vswscanf = (fn_u_vswscanf_t)GetProcAddress(uc, "__stdio_common_vswscanf");
        CHECK(u_setlocale && u_create && u_free && u_vswprintf && u_vsscanf && u_vswscanf,
              "ucrtbase exports loaded");
        if (u_setlocale && u_create && u_free && u_vswprintf && u_vsscanf && u_vswscanf) {
            /* CRTN-7: wide printf under ps-AF.UTF-8 writes single WCHAR U+066B */
            char *loc = u_setlocale(LC_NUMERIC, "ps-AF.UTF-8");
            CHECK(loc != NULL, "ucrt setlocale(LC_NUMERIC, ps-AF.UTF-8)");
            wchar_t wbuf[32] = {0};
            double val = 1.5;
            int n = u_vswprintf(0, wbuf, 32, L"%.1f", NULL, &val);
            CHECK(n == 3 && wbuf[0] == L'1' && wbuf[1] == 0x066B && wbuf[2] == L'5',
                  "CRTN-7 ps-AF swprintf: n=%d [0]=%04x [1]=%04x [2]=%04x",
                  n, (unsigned)wbuf[0], (unsigned)wbuf[1], (unsigned)wbuf[2]);

            /* CRTN-9: wide & UTF-8 narrow scanf under ps-AF.UTF-8 */
            double dv = 0.0;
            void *vp = &dv;
            int sc = u_vswscanf(0, L"1\x066B" L"5", (size_t)-1, L"%lf", NULL, &vp);
            CHECK(sc == 1 && fabs(dv - 1.5) < 1e-12, "CRTN-9 ps-AF swscanf sc=%d dv=%g", sc, dv);
            dv = 0.0;
            sc = u_vsscanf(0, "1\xD9\xAB" "5", (size_t)-1, "%lf", NULL, &vp);
            CHECK(sc == 1 && fabs(dv - 1.5) < 1e-12, "CRTN-9 ps-AF sscanf sc=%d dv=%g", sc, dv);

            /* CRTN-9: de-DE ',' decimal point in ucrtbase sscanf & swscanf */
            loc = u_setlocale(LC_NUMERIC, "de-DE");
            CHECK(loc != NULL, "ucrt setlocale(LC_NUMERIC, de-DE)");
            dv = 0.0;
            sc = u_vsscanf(0, "1,5", (size_t)-1, "%lf", NULL, &vp);
            CHECK(sc == 1 && fabs(dv - 1.5) < 1e-12, "CRTN-9 ucrt de-DE sscanf sc=%d dv=%g", sc, dv);
            dv = 0.0;
            sc = u_vswscanf(0, L"2,25", (size_t)-1, L"%lf", NULL, &vp);
            CHECK(sc == 1 && fabs(dv - 2.25) < 1e-12, "CRTN-9 ucrt de-DE swscanf sc=%d dv=%g", sc, dv);
            u_setlocale(LC_NUMERIC, "C");

            /* explicit _create_locale("de-DE") under "C" */
            void *de = u_create(LC_NUMERIC, "de-DE");
            CHECK(de != NULL, "ucrt _create_locale de-DE");
            if (de) {
                dv = 0.0;
                sc = u_vsscanf(0, "3,75", (size_t)-1, "%lf", de, &vp);
                CHECK(sc == 1 && fabs(dv - 3.75) < 1e-12, "CRTN-9 ucrt de-DE _l sscanf sc=%d dv=%g", sc, dv);
                dv = 0.0;
                sc = u_vswscanf(0, L"4,5", (size_t)-1, L"%lf", de, &vp);
                CHECK(sc == 1 && fabs(dv - 4.5) < 1e-12, "CRTN-9 ucrt de-DE _l swscanf sc=%d dv=%g", sc, dv);
                u_free(de);
            }
        }
    }

    /* msvcrt.dll: legacy German_Germany.1252 locale */
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    CHECK(ms != NULL, "LoadLibrary msvcrt.dll");
    if (!ms) return;
    fn_setlocale_t p_setlocale = (fn_setlocale_t)GetProcAddress(ms, "setlocale");
    fn_sscanf_t p_sscanf = (fn_sscanf_t)GetProcAddress(ms, "sscanf");
    fn_swscanf_t p_swscanf = (fn_swscanf_t)GetProcAddress(ms, "swscanf");
    fn_create_locale_t p_create = (fn_create_locale_t)GetProcAddress(ms, "_create_locale");
    fn_free_locale_t p_free = (fn_free_locale_t)GetProcAddress(ms, "_free_locale");
    fn_sscanf_l_t p_sscanf_l = (fn_sscanf_l_t)GetProcAddress(ms, "_sscanf_l");
    fn_swscanf_l_t p_swscanf_l = (fn_swscanf_l_t)GetProcAddress(ms, "_swscanf_l");
    CHECK(p_setlocale && p_sscanf && p_swscanf && p_create && p_free && p_sscanf_l && p_swscanf_l,
          "msvcrt exports loaded");

    if (p_setlocale && p_sscanf && p_swscanf && p_create && p_free && p_sscanf_l && p_swscanf_l) {
        char *loc = p_setlocale(LC_NUMERIC, "German_Germany.1252");
        CHECK(loc != NULL, "msvcrt setlocale(LC_NUMERIC, German_Germany.1252)");
        double dv = 0.0;
        int sc = p_sscanf("1,5", "%lf", &dv);
        CHECK(sc == 1 && fabs(dv - 1.5) < 1e-12, "CRTN-9 msvcrt de sscanf sc=%d dv=%g", sc, dv);
        dv = 0.0;
        sc = p_swscanf(L"2,25", L"%lf", &dv);
        CHECK(sc == 1 && fabs(dv - 2.25) < 1e-12, "CRTN-9 msvcrt de swscanf sc=%d dv=%g", sc, dv);

        p_setlocale(LC_NUMERIC, "C");
        void *de = p_create(LC_NUMERIC, "German_Germany.1252");
        CHECK(de != NULL, "msvcrt _create_locale German_Germany.1252");
        if (de) {
            dv = 0.0;
            sc = p_sscanf_l("3,75", "%lf", de, &dv);
            CHECK(sc == 1 && fabs(dv - 3.75) < 1e-12, "CRTN-9 msvcrt _sscanf_l de sc=%d dv=%g", sc, dv);
            dv = 0.0;
            sc = p_swscanf_l(L"4,5", L"%lf", de, &dv);
            CHECK(sc == 1 && fabs(dv - 4.5) < 1e-12, "CRTN-9 msvcrt _swscanf_l de sc=%d dv=%g", sc, dv);
            p_free(de);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "CoInitializeEx hr=%lx", (unsigned long)hr);

    test_lock6_disconnect_while_suspended(0, "lock6_qi_uncached");
    test_lock6_disconnect_while_suspended(1, "lock6_addref_cached");
    test_lock6_disconnect_while_suspended(2, "lock6_addref_identity");
    test_lock6_couninit_while_suspended();
    test_lock6_terminate_suspended_pinner();
    test_lock6_extconn_release_order(0, "lock6_extconn_race_unpin");
    test_lock6_extconn_release_order(1, "lock6_extconn_suspended");
    test_lock6_tableweak_suspend_mid_wait();
    test_crt_locale_numbers();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_P3_LOCK6_10_CRTLOC_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_P3_LOCK6_10_CRTLOC_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
