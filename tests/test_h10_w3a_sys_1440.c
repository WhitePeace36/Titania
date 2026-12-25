/*
 * Hunt-10 Wave 3A regression tests:
 *   H10M-6: DirectShow worker/UI thread guards
 *           (quartz.cpp Graph::async_run_main worker_starting_/worker_ref_,
 *            dshow_source.cpp Splitter::Stop/stop_streaming stop_pending_/stopping_,
 *            dshow_render.cpp ensure_quartz_ui_thread g_ui_starting + {ev, th} wait)
 *   H10M-8: Steam bridge batched staging + lock-free StageStatSig stamp (via --noop + run_tests.sh)
 *   H10M-9: XUSB fault-safe OVERLAPPED writes under xs.lock (via --xusb + fake_xusb.py)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <dshow.h>
#include <setupapi.h>
#include <winternl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

/* Internal Titania FFmpeg splitter CLSID */
static const GUID CLSID_TtFFmpegSplitter_t = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b,0x51,0x0e,0x2f,0x6a,0x77,0x42,0x01 } };
static const GUID GUID_DEVINTERFACE_XUSB_t = { 0xEC87F1E3, 0xC13B, 0x4100, { 0xB5,0xF7,0x8B,0x84,0xD5,0x42,0x60,0xCB } };

/* ================================================================== SEH VEH helper */
static jmp_buf g_veh_jb;
static volatile DWORD g_veh_code = 0;
static volatile LONG g_veh_caught = 0;

static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_code && ep->ExceptionRecord->ExceptionCode == g_veh_code) {
        InterlockedIncrement(&g_veh_caught);
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== H10M-6a: quartz.cpp Graph::async_run_main */
static IFilterGraph2 *g_6a_graph = NULL;
static HWND g_msg_hwnd = NULL;
static volatile LONG g_6a_msg_done = 0;
static volatile LONG g_6b_raise_msg = 0;

static LRESULT CALLBACK msg_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) {
        if (g_6a_graph) {
            /* Inside SendMessageW while async_run_main has worker_starting_ = true:
             * triggers Graph::Release() -> worker_ref_ = true (balanced with AddRef). */
            IFilterGraph2_AddRef(g_6a_graph);
            IFilterGraph2_Release(g_6a_graph);
        }
        InterlockedExchange(&g_6a_msg_done, 1);
        return 1;
    }
    if (m == WM_APP + 2) {
        if (InterlockedExchange(&g_6b_raise_msg, 0))
            RaiseException(0xE0001441u, 0, 0, NULL);
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

typedef struct {
    IBaseFilter iface;
    LONG refs;
    FILTER_STATE state;
    volatile LONG cue_pending;
    volatile LONG exit_on_run;   /* 1=ExitThread(0), 2=signal ev_in_run and wait forever for TerminateThread */
    volatile LONG run_count;
    HANDLE volatile worker_th;
    HANDLE ev_in_run;
    HANDLE ev_never;
} MockRunFilter;

static HRESULT WINAPI mrf_QI(IBaseFilter *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) ||
        IsEqualIID(iid, &IID_IMediaFilter) || IsEqualIID(iid, &IID_IBaseFilter)) {
        IBaseFilter_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mrf_AddRef(IBaseFilter *self) { return (ULONG)InterlockedIncrement(&((MockRunFilter *)self)->refs); }
static ULONG WINAPI mrf_Release(IBaseFilter *self) { return (ULONG)InterlockedDecrement(&((MockRunFilter *)self)->refs); }
static HRESULT WINAPI mrf_GetClassID(IBaseFilter *self, CLSID *id) { (void)self; memset(id, 0, sizeof *id); return S_OK; }
static HRESULT WINAPI mrf_Stop(IBaseFilter *self) { ((MockRunFilter *)self)->state = State_Stopped; return S_OK; }
static HRESULT WINAPI mrf_Pause(IBaseFilter *self) { ((MockRunFilter *)self)->state = State_Paused; return S_FALSE; /* force async cueing */ }
static HRESULT WINAPI mrf_Run(IBaseFilter *self, REFERENCE_TIME start)
{
    MockRunFilter *f = (MockRunFilter *)self;
    (void)start;
    f->state = State_Running;
    InterlockedIncrement(&f->run_count);
    LONG mode = InterlockedExchange(&f->exit_on_run, 0);
    if (mode == 1) {
        f->worker_th = OpenThread(SYNCHRONIZE, FALSE, GetCurrentThreadId());
        SendMessageW(g_msg_hwnd, WM_APP + 1, 0, 0);
        ExitThread(0);
    } else if (mode == 2) {
        f->worker_th = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, GetCurrentThreadId());
        SendMessageW(g_msg_hwnd, WM_APP + 1, 0, 0);
        if (f->ev_in_run) SetEvent(f->ev_in_run);
        if (f->ev_never) WaitForSingleObject(f->ev_never, INFINITE);
    }
    return S_OK;
}
static HRESULT WINAPI mrf_GetState(IBaseFilter *self, DWORD ms, FILTER_STATE *st)
{
    MockRunFilter *f = (MockRunFilter *)self;
    *st = f->state;
    if (ms == 0 && InterlockedCompareExchange(&f->cue_pending, 0, 1) == 1)
        return VFW_S_STATE_INTERMEDIATE;
    return S_OK;
}
static HRESULT WINAPI mrf_SetSyncSource(IBaseFilter *self, IReferenceClock *c) { (void)self; (void)c; return S_OK; }
static HRESULT WINAPI mrf_GetSyncSource(IBaseFilter *self, IReferenceClock **c) { (void)self; *c = NULL; return S_OK; }
static HRESULT WINAPI mrf_EnumPins(IBaseFilter *self, IEnumPins **ep) { (void)self; *ep = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mrf_FindPin(IBaseFilter *self, LPCWSTR id, IPin **p) { (void)self; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI mrf_QueryFilterInfo(IBaseFilter *self, FILTER_INFO *fi) { (void)self; memset(fi, 0, sizeof *fi); return S_OK; }
static HRESULT WINAPI mrf_JoinFilterGraph(IBaseFilter *self, IFilterGraph *g, LPCWSTR n) { (void)self; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI mrf_QueryVendorInfo(IBaseFilter *self, LPWSTR *v) { (void)self; *v = NULL; return E_NOTIMPL; }

static IBaseFilterVtbl g_mrf_vtbl = {
    mrf_QI, mrf_AddRef, mrf_Release, mrf_GetClassID,
    mrf_Stop, mrf_Pause, mrf_Run, mrf_GetState,
    mrf_SetSyncSource, mrf_GetSyncSource, mrf_EnumPins, mrf_FindPin,
    mrf_QueryFilterInfo, mrf_JoinFilterGraph, mrf_QueryVendorInfo
};

typedef struct {
    IMediaControl *mc;
    HRESULT hr;
    OAFilterState st;
} GetStateCtx;

static DWORD WINAPI get_state_thread(void *arg)
{
    GetStateCtx *c = (GetStateCtx *)arg;
    c->hr = IMediaControl_GetState(c->mc, INFINITE, &c->st);
    return 0;
}

static void test_h10m6a_quartz_worker_unwind(void)
{
    IFilterGraph2 *fg = NULL;
    IMediaControl *mc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "6a: FilterGraph create hr=%08lx", (unsigned long)hr);
    if (!fg) return;
    hr = IFilterGraph2_QueryInterface(fg, &IID_IMediaControl, (void **)&mc);
    CHECK(hr == S_OK && mc != NULL, "6a: QI IMediaControl hr=%08lx", (unsigned long)hr);
    if (!mc) { IFilterGraph2_Release(fg); return; }

    MockRunFilter f;
    memset(&f, 0, sizeof f);
    f.iface.lpVtbl = &g_mrf_vtbl;
    f.refs = 1;
    f.cue_pending = 1;
    f.exit_on_run = 1;

    g_6a_graph = fg;
    g_6a_msg_done = 0;

    hr = IFilterGraph2_AddFilter(fg, &f.iface, L"MockRun");
    CHECK(hr == S_OK, "6a: AddFilter hr=%08lx", (unsigned long)hr);

    hr = IMediaControl_Run(mc);
    CHECK(hr == S_FALSE || hr == S_OK, "6a: Run hr=%08lx", (unsigned long)hr);

    /* Pump messages so SendMessageW from async_run_main completes and sets worker_ref_ */
    ULONGLONG t0 = GetTickCount64();
    while (!g_6a_msg_done && GetTickCount64() - t0 < 2000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(5);
    }
    CHECK(g_6a_msg_done == 1, "6a: async_run_main sent WM_APP+1");
    CHECK(f.worker_th != NULL, "6a: captured worker thread handle");
    if (f.worker_th) {
        DWORD wr = WaitForSingleObject(f.worker_th, 1500);
        CHECK(wr == WAIT_OBJECT_0, "6a: worker exited cleanly wr=%lu", (unsigned long)wr);
        CloseHandle(f.worker_th);
        f.worker_th = NULL;
    }

    /* On golden, worker_ref_ stayed true forever -> GetState(INFINITE) hangs forever! */
    GetStateCtx gsc = { mc, E_FAIL, -1 };
    HANDLE hgs = CreateThread(NULL, 0, get_state_thread, &gsc, 0, NULL);
    DWORD wr = WaitForSingleObject(hgs, 1200);
    CHECK(wr == WAIT_OBJECT_0, "6a: GetState(INFINITE) must not hang after worker ExitThread (wr=%lu)", (unsigned long)wr);
    if (wr != WAIT_OBJECT_0) {
        TerminateThread(hgs, 1);
        WaitForSingleObject(hgs, 500);
        CloseHandle(hgs);
        g_6a_graph = NULL;
        return;
    }
    CloseHandle(hgs);
    CHECK(SUCCEEDED(gsc.hr), "6a: GetState hr=%08lx", (unsigned long)gsc.hr);

    /* Subsequent Stop + Run must respawn worker cleanly and deliver Run #2 */
    hr = IMediaControl_Stop(mc);
    CHECK(hr == S_OK, "6a: Stop hr=%08lx", (unsigned long)hr);
    f.cue_pending = 1;
    hr = IMediaControl_Run(mc);
    CHECK(hr == S_FALSE || hr == S_OK, "6a: Run #2 hr=%08lx", (unsigned long)hr);
    OAFilterState st = -1;
    hr = IMediaControl_GetState(mc, 1500, &st);
    CHECK(SUCCEEDED(hr) && st == State_Running, "6a: GetState #2 hr=%08lx st=%ld", (unsigned long)hr, (long)st);
    CHECK(f.run_count >= 2, "6a: filter Run called twice after worker respawn (got %ld)", (long)f.run_count);

    IMediaControl_Stop(mc);
    g_6a_graph = NULL;
    IMediaControl_Release(mc);
    ULONG rem = IFilterGraph2_Release(fg);
    CHECK(rem == 0, "6a: Graph refcount reached 0 with no worker_ref_ leak (got %lu)", (unsigned long)rem);
    CHECK(f.refs == 1, "6a: MockRunFilter refs back to 1 with no FilterBox leak (got %ld)", (long)f.refs);

    /* 6a-2 (review #1731 findings #1 & #2): TerminateThread of async_thread_ inside MockRunFilter::Run()
     * must clean changers_/worker_ref_/worker_boxes_, allow GetState(INFINITE) + respawn, and rapid
     * Stop+Release right after TerminateThread must never UAF or leak. */
    for (int iter = 0; iter < 3; iter++) {
        fg = NULL; mc = NULL;
        hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&fg);
        CHECK(hr == S_OK && fg != NULL, "6a-2[%d]: FilterGraph create", iter);
        hr = IFilterGraph2_QueryInterface(fg, &IID_IMediaControl, (void **)&mc);
        CHECK(hr == S_OK && mc != NULL, "6a-2[%d]: QI IMediaControl", iter);
        if (!fg || !mc) { if (mc) IMediaControl_Release(mc); if (fg) IFilterGraph2_Release(fg); break; }

        MockRunFilter ft;
        memset(&ft, 0, sizeof ft);
        ft.iface.lpVtbl = &g_mrf_vtbl;
        ft.refs = 1;
        ft.cue_pending = 1;
        ft.exit_on_run = 2;
        ft.ev_in_run = CreateEventW(NULL, TRUE, FALSE, NULL);
        ft.ev_never = CreateEventW(NULL, TRUE, FALSE, NULL);

        g_6a_graph = fg;
        g_6a_msg_done = 0;
        CHECK(IFilterGraph2_AddFilter(fg, &ft.iface, L"MockTermRun") == S_OK, "6a-2[%d]: AddFilter", iter);
        hr = IMediaControl_Run(mc);
        CHECK(hr == S_FALSE || hr == S_OK, "6a-2[%d]: Run hr=%08lx", iter, (unsigned long)hr);

        t0 = GetTickCount64();
        while (!g_6a_msg_done && GetTickCount64() - t0 < 2000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(5);
        }
        CHECK(WaitForSingleObject(ft.ev_in_run, 1500) == WAIT_OBJECT_0, "6a-2[%d]: worker parked in Run", iter);
        CHECK(ft.worker_th != NULL, "6a-2[%d]: worker handle captured", iter);
        if (ft.worker_th) {
            CHECK(TerminateThread(ft.worker_th, 0), "6a-2[%d]: TerminateThread", iter);
            CHECK(WaitForSingleObject(ft.worker_th, 1500) == WAIT_OBJECT_0, "6a-2[%d]: worker terminated", iter);
            CloseHandle(ft.worker_th);
            ft.worker_th = NULL;
        }
        if (iter == 0) {
            /* First iteration: verify GetState(INFINITE) returns immediately + respawn works */
            GetStateCtx gsc2 = { mc, E_FAIL, -1 };
            HANDLE hgs2 = CreateThread(NULL, 0, get_state_thread, &gsc2, 0, NULL);
            DWORD wr2 = WaitForSingleObject(hgs2, 1200);
            CHECK(wr2 == WAIT_OBJECT_0, "6a-2: GetState(INFINITE) must not hang after TerminateThread (wr=%lu)", (unsigned long)wr2);
            if (wr2 != WAIT_OBJECT_0) { TerminateThread(hgs2, 1); WaitForSingleObject(hgs2, 500); }
            CloseHandle(hgs2);
            CHECK(SUCCEEDED(gsc2.hr), "6a-2: GetState hr=%08lx", (unsigned long)gsc2.hr);

            CHECK(IMediaControl_Stop(mc) == S_OK, "6a-2: Stop after TerminateThread");
            ft.cue_pending = 1;
            hr = IMediaControl_Run(mc);
            CHECK(hr == S_FALSE || hr == S_OK, "6a-2: Run #2 hr=%08lx", (unsigned long)hr);
            OAFilterState st2 = -1;
            hr = IMediaControl_GetState(mc, 1500, &st2);
            CHECK(SUCCEEDED(hr) && st2 == State_Running, "6a-2: GetState #2 hr=%08lx st=%ld", (unsigned long)hr, (long)st2);
            CHECK(ft.run_count >= 2, "6a-2: worker respawned after TerminateThread (run_count=%ld)", (long)ft.run_count);
        }
        /* Immediate Stop + Release right after TerminateThread (tests AsyncGate post-signal teardown safety) */
        IMediaControl_Stop(mc);
        g_6a_graph = NULL;
        IMediaControl_Release(mc);
        rem = IFilterGraph2_Release(fg);
        CHECK(rem == 0, "6a-2[%d]: Graph refcount reached 0 (got %lu)", iter, (unsigned long)rem);
        CHECK(ft.refs == 1, "6a-2[%d]: MockRunFilter refs back to 1 (got %ld)", iter, (long)ft.refs);
        CloseHandle(ft.ev_in_run);
        CloseHandle(ft.ev_never);
    }
}

/* ================================================================== H10M-6b: dshow_source.cpp Splitter Stop/stop_streaming */
typedef struct {
    IMemAllocator iface;
    LONG refs;
    IMemAllocator *inner;
    volatile LONG raise_in_decommit;
    HANDLE ev_in_decommit;
} HookAlloc;

static HRESULT WINAPI ha_QI(IMemAllocator *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMemAllocator)) {
        IMemAllocator_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ha_AddRef(IMemAllocator *s) { return (ULONG)InterlockedIncrement(&((HookAlloc *)s)->refs); }
static ULONG WINAPI ha_Release(IMemAllocator *s) { return (ULONG)InterlockedDecrement(&((HookAlloc *)s)->refs); }
static HRESULT WINAPI ha_SetProperties(IMemAllocator *s, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{ return IMemAllocator_SetProperties(((HookAlloc *)s)->inner, req, act); }
static HRESULT WINAPI ha_GetProperties(IMemAllocator *s, ALLOCATOR_PROPERTIES *p)
{ return IMemAllocator_GetProperties(((HookAlloc *)s)->inner, p); }
static HRESULT WINAPI ha_Commit(IMemAllocator *s) { return IMemAllocator_Commit(((HookAlloc *)s)->inner); }
static HRESULT WINAPI ha_Decommit(IMemAllocator *s)
{
    HookAlloc *h = (HookAlloc *)s;
    if (InterlockedExchange(&h->raise_in_decommit, 0))
        RaiseException(0xE0001440u, 0, 0, NULL);
    HRESULT hr = IMemAllocator_Decommit(h->inner);
    if (h->ev_in_decommit) SetEvent(h->ev_in_decommit);
    return hr;
}
static HRESULT WINAPI ha_GetBuffer(IMemAllocator *s, IMediaSample **smp, REFERENCE_TIME *st, REFERENCE_TIME *en, DWORD fl)
{ return IMemAllocator_GetBuffer(((HookAlloc *)s)->inner, smp, st, en, fl); }
static HRESULT WINAPI ha_ReleaseBuffer(IMemAllocator *s, IMediaSample *smp)
{ return IMemAllocator_ReleaseBuffer(((HookAlloc *)s)->inner, smp); }

static IMemAllocatorVtbl g_ha_vtbl = {
    ha_QI, ha_AddRef, ha_Release, ha_SetProperties, ha_GetProperties,
    ha_Commit, ha_Decommit, ha_GetBuffer, ha_ReleaseBuffer
};

typedef struct {
    IPin pin;
    IMemInputPin mem;
    LONG refs;
    IPin *peer;
    AM_MEDIA_TYPE mt;
    HookAlloc *alloc;
    volatile LONG rx_count;
    volatile LONG send_msg_mode;
    HANDLE ev_rx_ready;
    HANDLE ev_in_decommit;
} SinkPin;

static SinkPin *sink_from_mem(IMemInputPin *m)
{ return (SinkPin *)((char *)m - offsetof(SinkPin, mem)); }

static HRESULT WINAPI sp_QI(IPin *s, REFIID iid, void **out)
{
    SinkPin *p = (SinkPin *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&p->refs);
        *out = &p->pin;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IMemInputPin)) {
        InterlockedIncrement(&p->refs);
        *out = &p->mem;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_AddRef(IPin *s) { return (ULONG)InterlockedIncrement(&((SinkPin *)s)->refs); }
static ULONG WINAPI sp_Release(IPin *s) { return (ULONG)InterlockedDecrement(&((SinkPin *)s)->refs); }
static HRESULT WINAPI sp_Connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *mt) { (void)s; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI sp_ReceiveConnection(IPin *s, IPin *conn, const AM_MEDIA_TYPE *mt)
{
    SinkPin *p = (SinkPin *)s;
    p->peer = conn;
    if (conn) IPin_AddRef(conn);
    if (mt) p->mt = *mt;
    return S_OK;
}
static HRESULT WINAPI sp_Disconnect(IPin *s)
{
    SinkPin *p = (SinkPin *)s;
    if (p->peer) { IPin_Release(p->peer); p->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI sp_ConnectedTo(IPin *s, IPin **out)
{
    SinkPin *p = (SinkPin *)s;
    *out = p->peer;
    if (*out) { IPin_AddRef(*out); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI sp_ConnectionMediaType(IPin *s, AM_MEDIA_TYPE *mt) { *mt = ((SinkPin *)s)->mt; return S_OK; }
static HRESULT WINAPI sp_QueryPinInfo(IPin *s, PIN_INFO *pi) { (void)s; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI sp_QueryDirection(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI sp_QueryId(IPin *s, LPWSTR *id) { (void)s; *id = CoTaskMemAlloc(6); if (*id) wcscpy(*id, L"In"); return S_OK; }
static HRESULT WINAPI sp_QueryAccept(IPin *s, const AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI sp_EnumMediaTypes(IPin *s, IEnumMediaTypes **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_QueryInternalConnections(IPin *s, IPin **a, ULONG *n) { (void)s; (void)a; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI sp_EndOfStream(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_BeginFlush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_EndFlush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI sp_NewSegment(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_sp_vtbl = {
    sp_QI, sp_AddRef, sp_Release, sp_Connect, sp_ReceiveConnection, sp_Disconnect,
    sp_ConnectedTo, sp_ConnectionMediaType, sp_QueryPinInfo, sp_QueryDirection,
    sp_QueryId, sp_QueryAccept, sp_EnumMediaTypes, sp_QueryInternalConnections,
    sp_EndOfStream, sp_BeginFlush, sp_EndFlush, sp_NewSegment
};

static HRESULT WINAPI sm_QI(IMemInputPin *m, REFIID iid, void **out) { return sp_QI(&sink_from_mem(m)->pin, iid, out); }
static ULONG WINAPI sm_AddRef(IMemInputPin *m) { return sp_AddRef(&sink_from_mem(m)->pin); }
static ULONG WINAPI sm_Release(IMemInputPin *m) { return sp_Release(&sink_from_mem(m)->pin); }
static HRESULT WINAPI sm_GetAllocator(IMemInputPin *m, IMemAllocator **a)
{
    SinkPin *p = sink_from_mem(m);
    *a = &p->alloc->iface;
    IMemAllocator_AddRef(*a);
    return S_OK;
}
static HRESULT WINAPI sm_NotifyAllocator(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)m; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI sm_GetAllocatorRequirements(IMemInputPin *m, ALLOCATOR_PROPERTIES *ap) { (void)m; memset(ap, 0, sizeof *ap); return E_NOTIMPL; }
static HRESULT WINAPI sm_Receive(IMemInputPin *m, IMediaSample *smp)
{
    SinkPin *p = sink_from_mem(m);
    (void)smp;
    InterlockedIncrement(&p->rx_count);
    if (InterlockedExchange(&p->send_msg_mode, 0)) {
        SetEvent(p->ev_rx_ready);
        WaitForSingleObject(p->ev_in_decommit, 2000);
        /* Main thread is now inside stop_streaming() -> thread_join() -> answer_sent_messages() */
        SendMessageW(g_msg_hwnd, WM_APP + 2, 0, 0);
    }
    return S_OK;
}
static HRESULT WINAPI sm_ReceiveMultiple(IMemInputPin *m, IMediaSample **s, LONG n, LONG *d) { (void)m; (void)s; (void)n; *d = 0; return S_OK; }
static HRESULT WINAPI sm_ReceiveCanBlock(IMemInputPin *m) { (void)m; return S_OK; }

static IMemInputPinVtbl g_sm_vtbl = {
    sm_QI, sm_AddRef, sm_Release, sm_GetAllocator, sm_NotifyAllocator,
    sm_GetAllocatorRequirements, sm_Receive, sm_ReceiveMultiple, sm_ReceiveCanBlock
};

static int write_tiny_wav(WCHAR *path, size_t cap)
{
    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, cap, L"%ls\\h10_w3a_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return 0;
    uint32_t data_sz = 32000; /* 2 seconds @ 8kHz mono 16-bit */
    uint8_t hdr[44];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr + 0, "RIFF", 4);
    uint32_t riff_sz = 36 + data_sz;
    memcpy(hdr + 4, &riff_sz, 4);
    memcpy(hdr + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16; memcpy(hdr + 16, &fmt_sz, 4);
    uint16_t pcm = 1, ch = 1, ba = 2, bps = 16;
    uint32_t sr = 8000, br = 16000;
    memcpy(hdr + 20, &pcm, 2); memcpy(hdr + 22, &ch, 2);
    memcpy(hdr + 24, &sr, 4);  memcpy(hdr + 28, &br, 4);
    memcpy(hdr + 32, &ba, 2);  memcpy(hdr + 34, &bps, 2);
    memcpy(hdr + 36, "data", 4); memcpy(hdr + 40, &data_sz, 4);
    DWORD wr = 0;
    WriteFile(fh, hdr, sizeof hdr, &wr, NULL);
    uint8_t *zeros = (uint8_t *)calloc(1, data_sz);
    WriteFile(fh, zeros, data_sz, &wr, NULL);
    free(zeros);
    CloseHandle(fh);
    return 1;
}

static IPin *find_pin_dir(IBaseFilter *f, PIN_DIRECTION want)
{
    IEnumPins *ep = NULL;
    if (FAILED(IBaseFilter_EnumPins(f, &ep)) || !ep) return NULL;
    IPin *p = NULL, *res = NULL;
    while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION d;
        if (SUCCEEDED(IPin_QueryDirection(p, &d)) && d == want) { res = p; break; }
        IPin_Release(p);
    }
    IEnumPins_Release(ep);
    return res;
}

static void test_h10m6b_splitter_stop_unwind(void)
{
    WCHAR wav[MAX_PATH];
    CHECK(write_tiny_wav(wav, MAX_PATH), "6b: create wav");

    IBaseFilter *src = NULL, *spl = NULL;
    IFileSourceFilter *fsf = NULL;
    IMemAllocator *base_alloc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src);
    CHECK(hr == S_OK && src, "6b: AsyncReader hr=%08lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_TtFFmpegSplitter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
    CHECK(hr == S_OK && spl, "6b: TtFFmpegSplitter hr=%08lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&base_alloc);
    CHECK(hr == S_OK && base_alloc, "6b: MemoryAllocator hr=%08lx", (unsigned long)hr);
    if (!src || !spl || !base_alloc) { DeleteFileW(wav); return; }

    hr = IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fsf);
    CHECK(hr == S_OK && fsf, "6b: QI IFileSourceFilter");
    hr = IFileSourceFilter_Load(fsf, wav, NULL);
    CHECK(hr == S_OK, "6b: Load wav hr=%08lx", (unsigned long)hr);
    IFileSourceFilter_Release(fsf);

    IPin *src_out = find_pin_dir(src, PINDIR_OUTPUT);
    IPin *spl_in = find_pin_dir(spl, PINDIR_INPUT);
    CHECK(src_out && spl_in, "6b: find AsyncReader->Splitter pins");
    hr = IPin_Connect(src_out, spl_in, NULL);
    CHECK(hr == S_OK, "6b: AsyncReader->Splitter Connect hr=%08lx", (unsigned long)hr);
    IPin *spl_out = find_pin_dir(spl, PINDIR_OUTPUT);
    CHECK(spl_out != NULL, "6b: find Splitter Audio output pin");

    HANDLE ev_rx_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_in_decommit = CreateEventW(NULL, TRUE, FALSE, NULL);

    HookAlloc ha;
    memset(&ha, 0, sizeof ha);
    ha.iface.lpVtbl = &g_ha_vtbl;
    ha.refs = 1;
    ha.inner = base_alloc;
    ha.ev_in_decommit = ev_in_decommit;

    SinkPin sink;
    memset(&sink, 0, sizeof sink);
    sink.pin.lpVtbl = &g_sp_vtbl;
    sink.mem.lpVtbl = &g_sm_vtbl;
    sink.refs = 1;
    sink.alloc = &ha;
    sink.ev_rx_ready = ev_rx_ready;
    sink.ev_in_decommit = ev_in_decommit;

    hr = IPin_Connect(spl_out, &sink.pin, NULL);
    CHECK(hr == S_OK, "6b: Splitter->Sink Connect hr=%08lx", (unsigned long)hr);

    /* Part 1: SEH unwind in HookAlloc::Decommit during Splitter::Stop() must clear stop_pending_ */
    sink.rx_count = 0;
    hr = IBaseFilter_Pause(spl);
    CHECK(hr == S_OK, "6b-1: Pause hr=%08lx", (unsigned long)hr);
    for (int i = 0; i < 200 && sink.rx_count == 0; i++) Sleep(5);
    CHECK(sink.rx_count > 0, "6b-1: streaming started (rx=%ld)", (long)sink.rx_count);

    ha.raise_in_decommit = 1;
    g_veh_code = 0xE0001440u;
    g_veh_caught = 0;
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    if (setjmp(g_veh_jb) == 0) {
        IBaseFilter_Stop(spl);
    }
    RemoveVectoredExceptionHandler(vh);
    g_veh_code = 0;
    CHECK(g_veh_caught == 1, "6b-1: caught SEH unwind from Decommit");

    /* Right after Decommit unwind, stop_pending_ MUST NOT stay stuck true:
     * Run() must transition to State_Running (on golden, stuck stop_pending_ cancels Run()). */
    hr = IBaseFilter_Run(spl, 0);
    FILTER_STATE st = (FILTER_STATE)-1;
    IBaseFilter_GetState(spl, 500, &st);
    CHECK(hr == S_OK && st == State_Running, "6b-1: post-Decommit-unwind Run state=%d (want State_Running=2)", (int)st);

    /* Stop must then reach State_Stopped cleanly */
    hr = IBaseFilter_Stop(spl);
    st = (FILTER_STATE)-1;
    IBaseFilter_GetState(spl, 500, &st);
    CHECK(hr == S_OK && st == State_Stopped, "6b-1: post-unwind Stop state=%d (want 0)", (int)st);

    /* Part 2: SEH unwind inside stop_streaming() -> thread_join() -> answer_sent_messages()
     * must clear stopping_ and stop_pending_ without leaking live threads */
    ResetEvent(ev_rx_ready);
    ResetEvent(ev_in_decommit);
    InterlockedExchange(&g_6b_raise_msg, 1);
    InterlockedExchange(&sink.send_msg_mode, 1);
    sink.rx_count = 0;
    hr = IBaseFilter_Pause(spl);
    CHECK(hr == S_OK, "6b-2: Pause hr=%08lx", (unsigned long)hr);
    DWORD wr = WaitForSingleObject(ev_rx_ready, 1500);
    CHECK(wr == WAIT_OBJECT_0, "6b-2: streaming thread entered Receive for SendMessage");

    g_veh_code = 0xE0001441u;
    g_veh_caught = 0;
    vh = AddVectoredExceptionHandler(1, test_veh);
    if (setjmp(g_veh_jb) == 0) {
        IBaseFilter_Stop(spl);
    }
    RemoveVectoredExceptionHandler(vh);
    g_veh_code = 0;
    CHECK(g_veh_caught == 1, "6b-2: caught SEH unwind from thread_join message dispatch");

    /* Retry Stop: on golden, stopping_ stayed true so Stop() skipped stop_streaming and state stayed State_Paused! */
    hr = IBaseFilter_Stop(spl);
    st = (FILTER_STATE)-1;
    IBaseFilter_GetState(spl, 500, &st);
    CHECK(hr == S_OK && st == State_Stopped, "6b-2: post-join-unwind Stop state=%d (want 0)", (int)st);

    /* Verify Pause/stream/Stop works cleanly after recovery */
    sink.rx_count = 0;
    hr = IBaseFilter_Pause(spl);
    for (int i = 0; i < 200 && sink.rx_count == 0; i++) Sleep(5);
    CHECK(hr == S_OK && sink.rx_count > 0, "6b-2: recovery Pause streamed samples (rx=%ld)", (long)sink.rx_count);
    hr = IBaseFilter_Stop(spl);
    st = (FILTER_STATE)-1;
    IBaseFilter_GetState(spl, 500, &st);
    CHECK(hr == S_OK && st == State_Stopped, "6b-2: final Stop state=%d (want 0)", (int)st);

    IPin_Disconnect(spl_out);
    IPin_Disconnect(&sink.pin);
    IPin_Disconnect(src_out);
    IPin_Disconnect(spl_in);
    IPin_Release(spl_out);
    IPin_Release(spl_in);
    IPin_Release(src_out);
    IMemAllocator_Release(base_alloc);
    IBaseFilter_Release(spl);
    IBaseFilter_Release(src);
    CloseHandle(ev_rx_ready);
    CloseHandle(ev_in_decommit);
    DeleteFileW(wav);
}

/* ================================================================== H10M-6c: dshow_render.cpp ensure_quartz_ui_thread */
static volatile LONG g_cbt_mode = 0; /* 1=ExitThread immediately, 2=hold+ExitThread, 3=hold+succeed (counting creates) */
static volatile LONG g_ui_create_count = 0;
static DWORD g_main_tid = 0;
static HANDLE g_ev_ui_entered = NULL;
static HANDLE g_ev_ui_release = NULL;

static LRESULT CALLBACK cbt_hook_proc(int code, WPARAM w, LPARAM l)
{
    if (code == HCBT_CREATEWND && GetCurrentThreadId() != g_main_tid) {
        LONG mode = InterlockedCompareExchange(&g_cbt_mode, 0, 1);
        if (mode == 1) {
            ExitThread(0);
        }
        mode = InterlockedCompareExchange(&g_cbt_mode, 0, 2);
        if (mode == 2) {
            SetEvent(g_ev_ui_entered);
            WaitForSingleObject(g_ev_ui_release, 3000);
            ExitThread(0);
        }
        if (g_cbt_mode == 3) {
            LONG n = InterlockedIncrement(&g_ui_create_count);
            if (n == 1) {
                SetEvent(g_ev_ui_entered);
                WaitForSingleObject(g_ev_ui_release, 3000);
            }
        }
    }
    return CallNextHookEx(NULL, code, w, l);
}

/* Minimal video output pin + IEnumMediaTypes offering RGB32 so IGraphBuilder::Render triggers VideoRenderer in threaded graph */
typedef struct {
    IEnumMediaTypes iface;
    LONG refs;
    int idx;
} VideoEnumMT;

static AM_MEDIA_TYPE *make_rgb32_mt(void)
{
    AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof *mt);
    VIDEOINFOHEADER *vi = (VIDEOINFOHEADER *)CoTaskMemAlloc(sizeof *vi);
    memset(mt, 0, sizeof *mt);
    memset(vi, 0, sizeof *vi);
    mt->majortype = MEDIATYPE_Video;
    mt->subtype = MEDIASUBTYPE_RGB32;
    mt->bFixedSizeSamples = TRUE;
    mt->lSampleSize = 16 * 16 * 4;
    mt->formattype = FORMAT_VideoInfo;
    mt->cbFormat = sizeof *vi;
    mt->pbFormat = (BYTE *)vi;
    vi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vi->bmiHeader.biWidth = 16;
    vi->bmiHeader.biHeight = 16;
    vi->bmiHeader.biPlanes = 1;
    vi->bmiHeader.biBitCount = 32;
    vi->bmiHeader.biSizeImage = 16 * 16 * 4;
    return mt;
}

static HRESULT WINAPI vem_QI(IEnumMediaTypes *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumMediaTypes)) {
        IEnumMediaTypes_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI vem_AddRef(IEnumMediaTypes *s) { return (ULONG)InterlockedIncrement(&((VideoEnumMT *)s)->refs); }
static ULONG WINAPI vem_Release(IEnumMediaTypes *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&((VideoEnumMT *)s)->refs);
    if (!r) free(s);
    return r;
}
static HRESULT WINAPI vem_Next(IEnumMediaTypes *s, ULONG c, AM_MEDIA_TYPE **out, ULONG *got)
{
    VideoEnumMT *e = (VideoEnumMT *)s;
    ULONG n = 0;
    if (c > 0 && e->idx == 0) { out[0] = make_rgb32_mt(); e->idx = 1; n = 1; }
    if (got) *got = n;
    return n == c ? S_OK : S_FALSE;
}
static HRESULT WINAPI vem_Skip(IEnumMediaTypes *s, ULONG c) { ((VideoEnumMT *)s)->idx += (int)c; return S_OK; }
static HRESULT WINAPI vem_Reset(IEnumMediaTypes *s) { ((VideoEnumMT *)s)->idx = 0; return S_OK; }
static HRESULT WINAPI vem_Clone(IEnumMediaTypes *s, IEnumMediaTypes **out) { (void)s; *out = NULL; return E_NOTIMPL; }
static IEnumMediaTypesVtbl g_vem_vtbl = { vem_QI, vem_AddRef, vem_Release, vem_Next, vem_Skip, vem_Reset, vem_Clone };

typedef struct {
    IPin iface;
    LONG refs;
    IPin *peer;
} VideoOutPin;

static HRESULT WINAPI vop_QI(IPin *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        IPin_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI vop_AddRef(IPin *s) { return (ULONG)InterlockedIncrement(&((VideoOutPin *)s)->refs); }
static ULONG WINAPI vop_Release(IPin *s) { return (ULONG)InterlockedDecrement(&((VideoOutPin *)s)->refs); }
static HRESULT WINAPI vop_Connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *mt)
{
    VideoOutPin *p = (VideoOutPin *)s;
    AM_MEDIA_TYPE *use = mt ? (AM_MEDIA_TYPE *)mt : make_rgb32_mt();
    HRESULT hr = IPin_ReceiveConnection(r, s, use);
    if (!mt) { CoTaskMemFree(use->pbFormat); CoTaskMemFree(use); }
    if (SUCCEEDED(hr)) { p->peer = r; IPin_AddRef(r); }
    return hr;
}
static HRESULT WINAPI vop_ReceiveConnection(IPin *s, IPin *c, const AM_MEDIA_TYPE *mt) { (void)s; (void)c; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI vop_Disconnect(IPin *s)
{
    VideoOutPin *p = (VideoOutPin *)s;
    if (p->peer) { IPin_Release(p->peer); p->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI vop_ConnectedTo(IPin *s, IPin **out)
{
    VideoOutPin *p = (VideoOutPin *)s;
    *out = p->peer;
    if (*out) { IPin_AddRef(*out); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI vop_ConnectionMediaType(IPin *s, AM_MEDIA_TYPE *mt) { (void)s; memset(mt, 0, sizeof *mt); return E_NOTIMPL; }
static HRESULT WINAPI vop_QueryPinInfo(IPin *s, PIN_INFO *pi) { (void)s; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI vop_QueryDirection(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI vop_QueryId(IPin *s, LPWSTR *id) { (void)s; *id = CoTaskMemAlloc(8); if (*id) wcscpy(*id, L"Out"); return S_OK; }
static HRESULT WINAPI vop_QueryAccept(IPin *s, const AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI vop_EnumMediaTypes(IPin *s, IEnumMediaTypes **out)
{
    (void)s;
    VideoEnumMT *e = (VideoEnumMT *)calloc(1, sizeof *e);
    e->iface.lpVtbl = &g_vem_vtbl;
    e->refs = 1;
    *out = &e->iface;
    return S_OK;
}
static HRESULT WINAPI vop_QueryInternalConnections(IPin *s, IPin **a, ULONG *n) { (void)s; (void)a; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI vop_EndOfStream(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI vop_BeginFlush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI vop_EndFlush(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI vop_NewSegment(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_vop_vtbl = {
    vop_QI, vop_AddRef, vop_Release, vop_Connect, vop_ReceiveConnection, vop_Disconnect,
    vop_ConnectedTo, vop_ConnectionMediaType, vop_QueryPinInfo, vop_QueryDirection,
    vop_QueryId, vop_QueryAccept, vop_EnumMediaTypes, vop_QueryInternalConnections,
    vop_EndOfStream, vop_BeginFlush, vop_EndFlush, vop_NewSegment
};

static DWORD WINAPI render_video_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    if (SUCCEEDED(hr) && gb) {
        VideoOutPin vpin;
        memset(&vpin, 0, sizeof vpin);
        vpin.iface.lpVtbl = &g_vop_vtbl;
        vpin.refs = 1;
        hr = IGraphBuilder_Render(gb, &vpin.iface);
        if (vpin.peer) { IPin_Disconnect(vpin.peer); IPin_Disconnect(&vpin.iface); }
        IGraphBuilder_Release(gb);
    }
    CoUninitialize();
    return SUCCEEDED(hr) ? 0 : 1;
}

static void test_h10m6c_quartz_ui_thread_guards(void)
{
    g_main_tid = GetCurrentThreadId();
    g_ev_ui_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_ui_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    HHOOK hh = SetWindowsHookExW(WH_CBT, cbt_hook_proc, GetModuleHandleW(NULL), 0);
    CHECK(hh != NULL, "6c: SetWindowsHookExW(WH_CBT)");
    if (!hh) return;

    /* 6c-1: UI thread exits before SetEvent(init->ready): ensure_quartz_ui_thread MUST NOT hang */
    InterlockedExchange(&g_cbt_mode, 1);
    HANDLE t1 = CreateThread(NULL, 0, render_video_thread, NULL, 0, NULL);
    DWORD wr = WaitForSingleObject(t1, 1500);
    CHECK(wr == WAIT_OBJECT_0, "6c-1: ensure_quartz_ui_thread must not hang when UI thread exits early (wr=%lu)", (unsigned long)wr);
    if (wr != WAIT_OBJECT_0) {
        TerminateThread(t1, 1);
        WaitForSingleObject(t1, 500);
        CloseHandle(t1);
        UnhookWindowsHookEx(hh);
        CloseHandle(g_ev_ui_entered);
        CloseHandle(g_ev_ui_release);
        return;
    }
    CloseHandle(t1);

    /* 6c-2: Starter thread A terminated while holding g_ui_starting = true:
     * waiter thread B MUST wake up via UnwindUndo (with g_cbt_mode=1 so g_quartz_ui_hwnd stays NULL for 6c-3). */
    ResetEvent(g_ev_ui_entered);
    ResetEvent(g_ev_ui_release);
    InterlockedExchange(&g_cbt_mode, 2);
    HANDLE tA = CreateThread(NULL, 0, render_video_thread, NULL, 0, NULL);
    wr = WaitForSingleObject(g_ev_ui_entered, 1500);
    CHECK(wr == WAIT_OBJECT_0, "6c-2: UI thread entered HCBT_CREATEWND");

    HANDLE tB = CreateThread(NULL, 0, render_video_thread, NULL, 0, NULL);
    Sleep(50); /* let tB block on g_ui_cv while g_ui_starting == true */

    TerminateThread(tA, 0);
    WaitForSingleObject(tA, 1000);
    CloseHandle(tA);

    InterlockedExchange(&g_cbt_mode, 1); /* let tB wake, spawn UI thread, return cleanly, keeping g_quartz_ui_hwnd NULL */
    SetEvent(g_ev_ui_release);
    wr = WaitForSingleObject(tB, 2000);
    CHECK(wr == WAIT_OBJECT_0, "6c-2: waiter thread B must wake after starter TerminateThread (wr=%lu)", (unsigned long)wr);
    if (wr != WAIT_OBJECT_0) {
        TerminateThread(tB, 1);
        WaitForSingleObject(tB, 500);
    }
    CloseHandle(tB);

    /* 6c-3 (review #1731 finding #3): TerminateThread of a WAITER in ensure_quartz_ui_thread() while starter
     * is paused in HCBT_CREATEWND must NOT clear starter's g_ui_starting or let a 3rd thread spawn a duplicate UI thread! */
    ResetEvent(g_ev_ui_entered);
    ResetEvent(g_ev_ui_release);
    InterlockedExchange(&g_ui_create_count, 0);
    InterlockedExchange(&g_cbt_mode, 3);
    HANDLE tS = CreateThread(NULL, 0, render_video_thread, NULL, 0, NULL);
    wr = WaitForSingleObject(g_ev_ui_entered, 1500);
    CHECK(wr == WAIT_OBJECT_0, "6c-3: starter UI thread entered HCBT_CREATEWND");

    HANDLE tW = CreateThread(NULL, 0, render_video_thread, NULL, 0, NULL);
    Sleep(50); /* let waiter tW block in cond_wait_ms while g_ui_starting == true */
    CHECK(TerminateThread(tW, 0), "6c-3: TerminateThread waiter tW");
    WaitForSingleObject(tW, 1000);
    CloseHandle(tW);

    /* 3rd thread tC must stay blocked waiting on starter tS (NOT spawn a duplicate UI thread) */
    HANDLE tC = CreateThread(NULL, 0, render_video_thread, NULL, 0, NULL);
    Sleep(80);
    CHECK(g_ui_create_count == 1, "6c-3: terminating waiter must not allow duplicate UI thread (creates=%ld)", (long)g_ui_create_count);
    CHECK(WaitForSingleObject(tC, 0) == WAIT_TIMEOUT, "6c-3: 3rd thread still waiting on starter");

    /* Release starter's UI thread -> both tS and tC finish cleanly with only 1 UI thread created */
    InterlockedExchange(&g_cbt_mode, 0);
    SetEvent(g_ev_ui_release);
    wr = WaitForSingleObject(tS, 2000);
    CHECK(wr == WAIT_OBJECT_0, "6c-3: starter finished cleanly (wr=%lu)", (unsigned long)wr);
    wr = WaitForSingleObject(tC, 2000);
    CHECK(wr == WAIT_OBJECT_0, "6c-3: 3rd thread finished cleanly (wr=%lu)", (unsigned long)wr);
    CHECK(g_ui_create_count == 1, "6c-3: total UI thread creates remained 1 (got %ld)", (long)g_ui_create_count);
    if (WaitForSingleObject(tS, 0) != WAIT_OBJECT_0) { TerminateThread(tS, 1); WaitForSingleObject(tS, 500); }
    if (WaitForSingleObject(tC, 0) != WAIT_OBJECT_0) { TerminateThread(tC, 1); WaitForSingleObject(tC, 500); }
    CloseHandle(tS);
    CloseHandle(tC);

    UnhookWindowsHookEx(hh);
    CloseHandle(g_ev_ui_entered);
    CloseHandle(g_ev_ui_release);
}

/* ================================================================== H10M-9: xusb.cpp fault-safe OVERLAPPED under xs.lock */
static HANDLE open_xusb_overlapped(void)
{
    HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_XUSB_t, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA ifd;
    memset(&ifd, 0, sizeof ifd);
    ifd.cbSize = sizeof ifd;
    union { SP_DEVICE_INTERFACE_DETAIL_DATA_W d; char buf[1024]; } u;
    memset(&u, 0, sizeof u);
    u.d.cbSize = sizeof u.d;
    HANDLE h = INVALID_HANDLE_VALUE;
    if (SetupDiEnumDeviceInterfaces(set, NULL, &GUID_DEVINTERFACE_XUSB_t, 0, &ifd) &&
        SetupDiGetDeviceInterfaceDetailW(set, &ifd, &u.d, sizeof u, NULL, NULL)) {
        h = CreateFileW(u.d.DevicePath, GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED, NULL);
    }
    SetupDiDestroyDeviceInfoList(set);
    return h;
}

static DWORD WINAPI dummy_thread(void *arg) { (void)arg; return 0; }

typedef NTSTATUS (NTAPI *pNtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

typedef struct {
    HANDLE h;
    OVERLAPPED *ov;
    BOOL ok;
    DWORD err;
} XusbPendCtx;

static DWORD WINAPI xusb_hold_lock_thread(void *arg)
{
    HANDLE h = (HANDLE)arg;
    BYTE pwr[4] = { 0x01, 0x01, 0, 15 }; /* TITANIA_TEST_HOOKS=1: holds xs.lock for 150 ms */
    DWORD ret = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    DeviceIoControl(h, 0x8000A01Cu /* IOCTL_XUSB_POWER_DOWN */, pwr, 4, NULL, 0, &ret, &ov);
    return 0;
}

static DWORD WINAPI xusb_pend_thread(void *arg)
{
    XusbPendCtx *c = (XusbPendCtx *)arg;
    BYTE in[4] = { 0x03, 0x01, 0, 1 };
    BYTE out[32];
    memset(out, 0, sizeof out);
    SetLastError(0);
    c->ok = DeviceIoControl(c->h, 0x8000E388u /* IOCTL_XUSB_WAIT_SYSTEM_EVENT */, in, 4, out, 24, NULL, c->ov);
    c->err = GetLastError();
    return 0;
}

static int run_xusb_test(void)
{
    HANDLE h = INVALID_HANDLE_VALUE;
    for (ULONGLONG t = GetTickCount64(); h == INVALID_HANDLE_VALUE && GetTickCount64() - t < 3000; ) {
        h = open_xusb_overlapped();
        if (h == INVALID_HANDLE_VALUE) Sleep(20);
    }
    CHECK(h != INVALID_HANDLE_VALUE, "9: open XUSB overlapped handle");
    if (h == INVALID_HANDLE_VALUE) return 1;

    BYTE in[4] = { 0x03, 0x01, 0, 1 };
    BYTE out[32];
    memset(out, 0, sizeof out);

    /* Allocate OVERLAPPED page (initially PAGE_READWRITE so upfront probe passes) */
    OVERLAPPED *ovp = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ovp != NULL, "9: VirtualAlloc OVERLAPPED page");
    DWORD old_prot = 0;

    /* 9a: Deterministic TOCTOU: hold xs.lock via POWER_DOWN hook, park DeviceIoControl on xs.lock
     * after upfront probe, then VirtualProtect(PAGE_READONLY) before xs.lock is released!
     * On golden, raw o->InternalHigh = 0 faults under xs.lock -> fatal crash / process-wide deadlock. */
    HANDLE hHold = CreateThread(NULL, 0, xusb_hold_lock_thread, h, 0, NULL);
    Sleep(25);
    XusbPendCtx ctx = { h, ovp, TRUE, 0 };
    HANDLE hPend = CreateThread(NULL, 0, xusb_pend_thread, &ctx, 0, NULL);
    Sleep(35); /* hPend is now past upfront probe and waiting on xs.lock */
    CHECK(VirtualProtect(ovp, 4096, PAGE_READONLY, &old_prot), "9a: VirtualProtect PAGE_READONLY");
    CHECK(WaitForSingleObject(hHold, 1500) == WAIT_OBJECT_0, "9a: hold thread done");
    CHECK(WaitForSingleObject(hPend, 1500) == WAIT_OBJECT_0, "9a: pend thread returned without crash/deadlock");
    CloseHandle(hHold);
    CloseHandle(hPend);
    CHECK(!ctx.ok && ctx.err == ERROR_NOACCESS, "9a: TOCTOU PAGE_READONLY ok=%d err=%lu (want 0, 998)", ctx.ok, (unsigned long)ctx.err);

    /* 9b: Deterministic TOCTOU with PAGE_NOACCESS (exercises tt_peek_ptr(&o->hEvent) before tt_poke) */
    CHECK(VirtualProtect(ovp, 4096, PAGE_READWRITE, &old_prot), "9b: restore PAGE_READWRITE");
    hHold = CreateThread(NULL, 0, xusb_hold_lock_thread, h, 0, NULL);
    Sleep(25);
    ctx.ok = TRUE; ctx.err = 0;
    hPend = CreateThread(NULL, 0, xusb_pend_thread, &ctx, 0, NULL);
    Sleep(35);
    CHECK(VirtualProtect(ovp, 4096, PAGE_NOACCESS, &old_prot), "9b: VirtualProtect PAGE_NOACCESS");
    CHECK(WaitForSingleObject(hHold, 1500) == WAIT_OBJECT_0, "9b: hold thread done");
    CHECK(WaitForSingleObject(hPend, 1500) == WAIT_OBJECT_0, "9b: pend thread returned without crash/deadlock");
    CloseHandle(hHold);
    CloseHandle(hPend);
    CHECK(!ctx.ok && ctx.err == ERROR_NOACCESS, "9b: TOCTOU PAGE_NOACCESS ok=%d err=%lu (want 0, 998)", ctx.ok, (unsigned long)ctx.err);

    /* 9c: NtDeviceIoControlFile with PAGE_READONLY IO_STATUS_BLOCK */
    CHECK(VirtualProtect(ovp, 4096, PAGE_READONLY, &old_prot), "9c: VirtualProtect PAGE_READONLY");
    pNtDeviceIoControlFile fnNt = (pNtDeviceIoControlFile)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
    if (fnNt) {
        NTSTATUS st = fnNt(h, NULL, NULL, NULL, (IO_STATUS_BLOCK *)ovp, 0x8000E388u, in, 4, out, 24);
        CHECK(st != 0 && st != (NTSTATUS)0x00000103u, "9c: NtDeviceIoControlFile PAGE_READONLY iosb st=%08lx", (unsigned long)st);
    }

    VirtualFree(ovp, 0, MEM_RELEASE);

    /* 9d: Verify xs.lock is NOT deadlocked: LED query, valid overlapped pend + CancelIoEx, and thread exit */
    BYTE led_in[3] = { 0x01, 0x01, 0 }, led_out[8] = { 0 };
    DWORD ret = 0;
    OVERLAPPED good_ov;
    memset(&good_ov, 0, sizeof good_ov);
    good_ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = DeviceIoControl(h, 0x8000E008u /* IOCTL_XUSB_GET_LED_STATE */, led_in, 3, led_out, 3, &ret, &good_ov);
    CHECK(ok && ret == 3, "9d: post-fault GET_LED_STATE ok=%d ret=%lu", ok, (unsigned long)ret);

    ResetEvent(good_ov.hEvent);
    ok = DeviceIoControl(h, 0x8000E388u, in, 4, out, 24, NULL, &good_ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "9d: post-fault valid pend ok=%d err=%lu", ok, (unsigned long)GetLastError());
    CHECK(CancelIoEx(h, &good_ov), "9d: CancelIoEx");
    CHECK(WaitForSingleObject(good_ov.hEvent, 1000) == WAIT_OBJECT_0, "9d: cancelled event signaled");
    CloseHandle(good_ov.hEvent);

    /* Thread exit invokes tt_xusb_thread_gone() which locks xs.lock */
    HANDLE dt = CreateThread(NULL, 0, dummy_thread, NULL, 0, NULL);
    CHECK(dt && WaitForSingleObject(dt, 1000) == WAIT_OBJECT_0, "9d: dummy thread exited without xs.lock deadlock");
    if (dt) CloseHandle(dt);

    CloseHandle(h);
    if (g_fails) return 1;
    printf("TEST_H10_W3A_SYS_1440 XUSB OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--noop")) {
        printf("TEST_H10_W3A_SYS_1440 NOOP OK\n");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--xusb")) {
        return run_xusb_test();
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = msg_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H10W3AMsgWin";
    RegisterClassW(&wc);
    g_msg_hwnd = CreateWindowExW(0, L"H10W3AMsgWin", L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_msg_hwnd != NULL, "create message window");

    test_h10m6a_quartz_worker_unwind();
    test_h10m6b_splitter_stop_unwind();
    test_h10m6c_quartz_ui_thread_guards();

    if (g_msg_hwnd) DestroyWindow(g_msg_hwnd);
    CoUninitialize();
    if (g_fails) {
        printf("TEST_H10_W3A_SYS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H10_W3A_SYS_1440 OK\n");
    return 0;
}
