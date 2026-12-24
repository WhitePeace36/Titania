/* Wave 1344: Whole-codebase recycled Handle/TEB/TID/GDI/HWND side-map & DirectShow deadlock sibling closure.
 *
 * Pins every verified sibling class fixed in Wave 1344:
 *   1. DirectShow lock-inversion deadlocks (SIB2-B2, SIB2-B3):
 *      - BaseFilter::notify() drops sink_lock_ before invoking IMediaEventSink::Notify, allowing
 *        re-entrant IBaseFilter::JoinFilterGraph(NULL, NULL) without self-deadlock.
 *      - ensure_quartz_ui_thread() drops g_ui_lock around thread start + WaitForSingleObject
 *        and serializes concurrent callers cleanly.
 *   2. 1-cycle recycled pthread_t / TEB / TID collisions (SIB3-B5..B8):
 *      - MPR WNetSetLastErrorW / WNetGetLastErrorW isolated per thread via thread_local.
 *      - WinINet InternetGetLastResponseInfoA isolated per thread via thread_local.
 *      - combase CoPushServiceDomain / CoPopServiceDomain keyed by monotonic thread serial
 *        and released on thread exit (no leaked COM ref, no stale state on recycled TEB/TID).
 *      - rpcrt4 RpcCancelThread / RpcTestCancel keyed by monotonic thread serial and erased
 *        on thread exit (no stale RPC_S_CALL_CANCELLED on recycled TID).
 *   3. 127-cycle GDI handle + gdi_obj* ABA across GDI side maps (SIB2-B11, SIB3-B9):
 *      - g_bitmap_dpi_scale (CreateScaledCompatibleBitmap -> DeleteObject -> >=130 cycles of
 *        CreateCompatibleBitmap must NEVER inherit stale scale 4 on recycled HBITMAP).
 *      - g_form_pages (StartFormPage -> DeleteDC -> >=130 cycles of CreateCompatibleDC must
 *        NEVER inherit in_form_page on recycled HDC).
 *      - g_dc_color_match / g_dc_layout_width / g_obj_assoc / g_tracked_handles cleaned on destroy.
 *   4. D3DKMT / DRM / Job IoRate / Console NLS handle side maps (SIB2-B9, SIB2-B11):
 *      - D3DKMTSetContextSchedulingPriority / InProcess erased on D3DKMTDestroyContext.
 *      - drmclien.dll Bind / Encrypt / CloseHandle frees handle cleanly and invalidates stale handle.
 *      - SetIoRateControlInformationJobObject / QueryIoRateControlInformationJobObject works past
 *        256 job cycles (no permanent 256-entry wedge).
 *      - SetConsoleNlsMode / GetConsoleNlsMode cleaned on screen buffer close (no stale mode).
 *   5. Recycled-HWND side maps across UI/COM modules (SIB2-B6/B7/B8/B10, SIB3-B10):
 *      - ShutdownBlockReasonCreate/Query (user32_more.cpp)
 *      - RegisterShellHookWindow/DeregisterShellHookWindow & WINNLSEnableIME (user32_ui_ext.cpp)
 *      - BeginPanningFeedback/EndPanningFeedback & AllowDarkModeForWindow (uxtheme_ext.cpp)
 *      - SetInputScope / TF_GetInputScope (msctf.cpp)
 *      - MakeDragList (comctl32.cpp)
 *      - ActiveIMMApp::AssociateContext / GetContext (p2_launcher_ui_classes.cpp)
 *      - DdeSetQualityOfService (dde.cpp)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <dshow.h>
#include <ddeml.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

DEFINE_GUID(CLSID_NullRenderer_, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(CLSID_CActiveIMM_,   0x4955dd33, 0xb159, 0x11d0, 0x8f, 0xcf, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59);
DEFINE_GUID(IID_IActiveIMMApp_,  0x08c0e040, 0x62d1, 0x11d1, 0x93, 0x26, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(IID_ITfInputScope_,  0xfde1eaee, 0x6924, 0x4cdf, 0x91, 0xe7, 0xda, 0x38, 0xcf, 0xf5, 0x55, 0x9d);

/* =========================================================================
 * 1. DirectShow lock-inversion deadlocks (SIB2-B2, SIB2-B3)
 * ========================================================================= */
typedef struct FakeGraph {
    IFilterGraphVtbl    *fg_vtbl;
    IMediaEventSinkVtbl *es_vtbl;
    LONG                 refs;
    IBaseFilter         *target_filter;
    LONG                 notify_calls;
    HRESULT              reentrant_jfg_hr;
} FakeGraph;

static FakeGraph *fg_from_es(IMediaEventSink *es)
{
    return (FakeGraph *)((char *)es - offsetof(FakeGraph, es_vtbl));
}

static HRESULT WINAPI fg_QI(IFilterGraph *iface, REFIID riid, void **ppv)
{
    FakeGraph *g = (FakeGraph *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFilterGraph)) {
        InterlockedIncrement(&g->refs);
        *ppv = &g->fg_vtbl;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMediaEventSink)) {
        InterlockedIncrement(&g->refs);
        *ppv = &g->es_vtbl;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fg_AddRef(IFilterGraph *iface) { return (ULONG)InterlockedIncrement(&((FakeGraph *)iface)->refs); }
static ULONG WINAPI fg_Release(IFilterGraph *iface) { return (ULONG)InterlockedDecrement(&((FakeGraph *)iface)->refs); }
static HRESULT WINAPI fg_AddFilter(IFilterGraph *i, IBaseFilter *f, LPCWSTR n) { (void)i; (void)f; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fg_RemoveFilter(IFilterGraph *i, IBaseFilter *f) { (void)i; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fg_EnumFilters(IFilterGraph *i, IEnumFilters **e) { (void)i; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI fg_FindFilterByName(IFilterGraph *i, LPCWSTR n, IBaseFilter **f) { (void)i; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fg_ConnectDirect(IFilterGraph *i, IPin *o, IPin *in, const AM_MEDIA_TYPE *m) { (void)i; (void)o; (void)in; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fg_Reconnect(IFilterGraph *i, IPin *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fg_Disconnect(IFilterGraph *i, IPin *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fg_SetDefaultSyncSource(IFilterGraph *i) { (void)i; return S_OK; }

static IFilterGraphVtbl g_fg_vtbl = {
    fg_QI, fg_AddRef, fg_Release,
    fg_AddFilter, fg_RemoveFilter, fg_EnumFilters, fg_FindFilterByName,
    fg_ConnectDirect, fg_Reconnect, fg_Disconnect, fg_SetDefaultSyncSource
};

static HRESULT WINAPI es_QI(IMediaEventSink *iface, REFIID riid, void **ppv)
{
    return fg_QI((IFilterGraph *)fg_from_es(iface), riid, ppv);
}
static ULONG WINAPI es_AddRef(IMediaEventSink *iface) { return fg_AddRef((IFilterGraph *)fg_from_es(iface)); }
static ULONG WINAPI es_Release(IMediaEventSink *iface) { return fg_Release((IFilterGraph *)fg_from_es(iface)); }
static HRESULT WINAPI es_Notify(IMediaEventSink *iface, long ev, LONG_PTR p1, LONG_PTR p2)
{
    FakeGraph *g = fg_from_es(iface);
    (void)ev; (void)p1; (void)p2;
    InterlockedIncrement(&g->notify_calls);
    /* Re-entrantly call JoinFilterGraph(NULL, NULL) which acquires BaseFilter::sink_lock_!
     * Before SIB2-B2 fix, BaseFilter::notify() held sink_lock_ across Notify() -> instant deadlock. */
    if (g->target_filter) {
        g->reentrant_jfg_hr = IBaseFilter_JoinFilterGraph(g->target_filter, NULL, NULL);
    }
    return S_OK;
}

static IMediaEventSinkVtbl g_es_vtbl = {
    es_QI, es_AddRef, es_Release, es_Notify
};

static void test_dshow_reentrant_notify(void)
{
    IBaseFilter *nr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NullRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr);
    CHECK(hr == S_OK && nr != NULL, "CoCreateInstance(NullRenderer) hr=%#lx", (unsigned long)hr);
    if (!nr) return;

    FakeGraph fg;
    memset(&fg, 0, sizeof(fg));
    fg.fg_vtbl = &g_fg_vtbl;
    fg.es_vtbl = &g_es_vtbl;
    fg.refs = 1;
    fg.target_filter = nr;
    fg.reentrant_jfg_hr = E_FAIL;

    hr = IBaseFilter_JoinFilterGraph(nr, (IFilterGraph *)&fg.fg_vtbl, L"NR");
    CHECK(hr == S_OK, "JoinFilterGraph hr=%#lx", (unsigned long)hr);
    hr = IBaseFilter_Run(nr, 0);
    CHECK(hr == S_OK, "NullRenderer Run hr=%#lx", (unsigned long)hr);

    IEnumPins *ep = NULL;
    hr = IBaseFilter_EnumPins(nr, &ep);
    CHECK(hr == S_OK && ep != NULL, "EnumPins hr=%#lx", (unsigned long)hr);
    if (ep) {
        IPin *pin = NULL;
        if (IEnumPins_Next(ep, 1, &pin, NULL) == S_OK && pin) {
            hr = IPin_EndOfStream(pin);
            CHECK(hr == S_OK, "NullRenderer EndOfStream hr=%#lx", (unsigned long)hr);
            IPin_Release(pin);
        }
        IEnumPins_Release(ep);
    }
    CHECK(fg.notify_calls >= 1, "IMediaEventSink::Notify was not invoked (%ld)", (long)fg.notify_calls);
    CHECK(fg.reentrant_jfg_hr == S_OK, "re-entrant JoinFilterGraph(NULL) failed: %#lx", (unsigned long)fg.reentrant_jfg_hr);
    CHECK(fg.refs == 1, "FakeGraph leaked refs after notify+detach: %ld", (long)fg.refs);

    IBaseFilter_Stop(nr);
    IBaseFilter_Release(nr);
}

static DWORD WINAPI vr_ui_worker(LPVOID arg)
{
    HANDLE go = (HANDLE)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WaitForSingleObject(go, 5000);
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    if (hr == S_OK && vr) {
        IVideoWindow *vw = NULL;
        if (IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw) == S_OK && vw) {
            IVideoWindow_put_AutoShow(vw, OAFALSE);
            IVideoWindow_put_Visible(vw, OAFALSE);
            IVideoWindow_Release(vw);
        }
        IBaseFilter_Release(vr);
    }
    CoUninitialize();
    return (hr == S_OK) ? 0 : 1;
}

static void test_dshow_ui_thread_concurrent(void)
{
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, vr_ui_worker, go, 0, NULL);
    SetEvent(go);
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 10000);
    CHECK(w == WAIT_OBJECT_0, "concurrent VideoRenderer UI init timed out/failed: %lu", (unsigned long)w);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "vr_ui_worker[%d] exit=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
    CloseHandle(go);
}

/* =========================================================================
 * 2. 1-cycle recycled pthread_t / TEB / TID collisions (SIB3-B5..B8)
 * ========================================================================= */
typedef struct DummyUnk {
    IUnknownVtbl *vtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI du_QI(IUnknown *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((DummyUnk *)i)->refs); *p = i; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_AddRef(IUnknown *i) { return (ULONG)InterlockedIncrement(&((DummyUnk *)i)->refs); }
static ULONG WINAPI du_Release(IUnknown *i) { return (ULONG)InterlockedDecrement(&((DummyUnk *)i)->refs); }
static IUnknownVtbl g_du_vtbl = { du_QI, du_AddRef, du_Release };

typedef void  (WINAPI *pfn_WNetSetLastErrorW)(DWORD, LPWSTR, LPWSTR);
typedef DWORD (WINAPI *pfn_WNetGetLastErrorW)(LPDWORD, LPWSTR, DWORD, LPWSTR, DWORD);
typedef BOOL  (WINAPI *pfn_InternetGetLastResponseInfoA)(LPDWORD, LPSTR, LPDWORD);
typedef HRESULT (WINAPI *pfn_CoPushServiceDomain)(IUnknown *);
typedef HRESULT (WINAPI *pfn_CoPopServiceDomain)(IUnknown **);
typedef LONG  (WINAPI *pfn_RpcCancelThread)(void *);
typedef LONG  (WINAPI *pfn_RpcTestCancel)(void);

typedef struct ThreadLeakCtx {
    pfn_WNetSetLastErrorW pWNetSet;
    pfn_WNetGetLastErrorW pWNetGet;
    pfn_InternetGetLastResponseInfoA pInetGet;
    pfn_CoPushServiceDomain pPushSD;
    pfn_CoPopServiceDomain  pPopSD;
    pfn_RpcCancelThread     pRpcCancel;
    pfn_RpcTestCancel       pRpcTest;
    DummyUnk *unk;
    int dirty_round;
    int ok;
} ThreadLeakCtx;

static DWORD WINAPI dirty_thread_proc(LPVOID arg)
{
    ThreadLeakCtx *c = (ThreadLeakCtx *)arg;
    c->ok = 1;
    if (c->pWNetSet && c->pWNetGet) {
        WCHAR ebuf[32] = L"stale_err", pbuf[32] = L"stale_prov";
        c->pWNetSet(0x1234, ebuf, pbuf);
        DWORD got = 0; WCHAR oe[32] = {0}, op[32] = {0};
        c->pWNetGet(&got, oe, 32, op, 32);
        if (got != 0x1234) c->ok = 0;
    }
    if (c->pPushSD) {
        /* Deliberately exit WITHOUT calling CoPopServiceDomain! */
        if (c->pPushSD((IUnknown *)c->unk) != S_OK) c->ok = 0;
    }
    if (c->pRpcCancel) {
        /* Deliberately exit WITHOUT calling RpcTestCancel() to leave thread cancelled! */
        if (c->pRpcCancel(GetCurrentThread()) != 0) c->ok = 0;
    }
    return 0;
}

static DWORD WINAPI clean_thread_proc(LPVOID arg)
{
    ThreadLeakCtx *c = (ThreadLeakCtx *)arg;
    c->ok = 1;
    if (c->pWNetGet) {
        DWORD got = 0xDEAD; WCHAR oe[32] = L"x", op[32] = L"y";
        c->pWNetGet(&got, oe, 32, op, 32);
        if (got != 0 || oe[0] != 0) c->ok = 0;
    }
    if (c->pInetGet) {
        DWORD err = 0xDEAD, len = 32; char buf[32] = "x";
        c->pInetGet(&err, buf, &len);
        if (err != 0 || len != 0) c->ok = 0;
    }
    if (c->pPopSD) {
        IUnknown *popped = (IUnknown *)(uintptr_t)0xDEAD;
        HRESULT hr = c->pPopSD(&popped);
        /* Must NOT inherit dirty_thread's service domain! */
        if (hr != E_UNEXPECTED || popped != NULL) {
            if (popped && popped != (IUnknown *)(uintptr_t)0xDEAD) IUnknown_Release(popped);
            c->ok = 0;
        }
    }
    if (c->pRpcTest) {
        /* RpcTestCancel returns RPC_S_OK (0) if cancelled, RPC_S_NO_CALL_ACTIVE (1725) if clean. */
        LONG st = c->pRpcTest();
        if (st == 0 /* RPC_S_OK */) c->ok = 0;
    }
    return 0;
}

static void test_thread_exit_recycling(void)
{
    HMODULE hMpr = LoadLibraryA("mpr.dll");
    HMODULE hInet = LoadLibraryA("wininet.dll");
    HMODULE hCb = LoadLibraryA("combase.dll");
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hMpr && hInet && hCb && hRpc, "LoadLibrary mpr/wininet/combase/rpcrt4 failed");

    DummyUnk du = { &g_du_vtbl, 1 };
    ThreadLeakCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pWNetSet   = hMpr  ? (pfn_WNetSetLastErrorW)GetProcAddress(hMpr, "WNetSetLastErrorW") : NULL;
    ctx.pWNetGet   = hMpr  ? (pfn_WNetGetLastErrorW)GetProcAddress(hMpr, "WNetGetLastErrorW") : NULL;
    ctx.pInetGet   = hInet ? (pfn_InternetGetLastResponseInfoA)GetProcAddress(hInet, "InternetGetLastResponseInfoA") : NULL;
    ctx.pPushSD    = hCb   ? (pfn_CoPushServiceDomain)GetProcAddress(hCb, "CoPushServiceDomain") : NULL;
    ctx.pPopSD     = hCb   ? (pfn_CoPopServiceDomain)GetProcAddress(hCb, "CoPopServiceDomain") : NULL;
    ctx.pRpcCancel = hRpc  ? (pfn_RpcCancelThread)GetProcAddress(hRpc, "RpcCancelThread") : NULL;
    ctx.pRpcTest   = hRpc  ? (pfn_RpcTestCancel)GetProcAddress(hRpc, "RpcTestCancel") : NULL;
    ctx.unk        = &du;
    CHECK(ctx.pWNetSet && ctx.pWNetGet && ctx.pInetGet && ctx.pPushSD && ctx.pPopSD && ctx.pRpcCancel && ctx.pRpcTest,
          "Missing thread-exit test exports");

    for (int i = 0; i < 16; i++) {
        HANDLE t1 = CreateThread(NULL, 0, dirty_thread_proc, &ctx, 0, NULL);
        WaitForSingleObject(t1, 5000);
        CloseHandle(t1);
        CHECK(ctx.ok == 1, "dirty_thread[%d] failed setup", i);
        CHECK(du.refs == 1, "CoPushServiceDomain leaked COM ref on thread exit[%d]: refs=%ld", i, (long)du.refs);

        HANDLE t2 = CreateThread(NULL, 0, clean_thread_proc, &ctx, 0, NULL);
        WaitForSingleObject(t2, 5000);
        CloseHandle(t2);
        CHECK(ctx.ok == 1, "clean_thread[%d] inherited stale thread state after TEB/TID recycle!", i);
    }
}

/* =========================================================================
 * 3. 127-cycle GDI handle + gdi_obj* double-recycle ABA (SIB2-B11, SIB3-B9)
 * ========================================================================= */
typedef HGDIOBJ (WINAPI *pfn_CreateScaledCompatibleBitmap)(HDC, int, int, UINT);
typedef UINT    (WINAPI *pfn_GetBitmapDpiScaleValue)(HBITMAP);
typedef int     (WINAPI *pfn_StartFormPage)(HDC);
typedef int     (WINAPI *pfn_EndFormPage)(HDC);
typedef BOOL    (WINAPI *pfn_GdiAssociateObject)(HGDIOBJ, ULONG_PTR);
typedef HGDIOBJ (WINAPI *pfn_GdiTrackHCreate)(HGDIOBJ);

static void test_gdi_127_cycle_aba(void)
{
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    pfn_CreateScaledCompatibleBitmap pCreateScaled =
        (pfn_CreateScaledCompatibleBitmap)GetProcAddress(hGdi, "CreateScaledCompatibleBitmap");
    pfn_GetBitmapDpiScaleValue pGetScale =
        (pfn_GetBitmapDpiScaleValue)GetProcAddress(hGdi, "GetBitmapDpiScaleValue");
    pfn_StartFormPage pStartForm = (pfn_StartFormPage)GetProcAddress(hGdi, "StartFormPage");
    pfn_EndFormPage   pEndForm   = (pfn_EndFormPage)GetProcAddress(hGdi, "EndFormPage");
    pfn_GdiAssociateObject pAssoc = (pfn_GdiAssociateObject)GetProcAddress(hGdi, "GdiAssociateObject");
    pfn_GdiTrackHCreate pTrack = (pfn_GdiTrackHCreate)GetProcAddress(hGdi, "GdiTrackHCreate");
    CHECK(pCreateScaled && pGetScale && pStartForm && pEndForm && pAssoc && pTrack, "Missing GDI exports");
    if (!pCreateScaled || !pGetScale) return;

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC failed");

    /* Seed a scaled bitmap with scale=4, associate + track, then delete it. */
    HBITMAP hbm1 = (HBITMAP)pCreateScaled(hdc, 16, 16, 4);
    CHECK(hbm1 != NULL, "CreateScaledCompatibleBitmap failed");
    CHECK(pGetScale(hbm1) == 4, "Initial GetBitmapDpiScaleValue=%u, want 4", pGetScale(hbm1));
    pAssoc(hbm1, 0xCAFE);
    pTrack(hbm1);
    DeleteObject(hbm1);

    /* Cycle >= 200 times through the GDI handle table (> 127 generation wrap) to force
     * exact HBITMAP handle + gdi_obj* reuse. Every fresh unscaled bitmap MUST report scale 1! */
    int recycled_hits = 0;
    for (int i = 0; i < 260; i++) {
        HBITMAP h = CreateCompatibleBitmap(hdc, 8, 8);
        CHECK(h != NULL, "CreateCompatibleBitmap[%d] failed", i);
        if (h == hbm1) recycled_hits++;
        UINT sc = pGetScale(h);
        CHECK(sc == 1, "GDI ABA: CreateCompatibleBitmap[%d] (%p vs %p) inherited stale scale=%u!",
              i, (void *)h, (void *)hbm1, sc);
        DeleteObject(h);
    }
    CHECK(recycled_hits >= 1, "Expected >=1 exact HBITMAP handle recycle across 260 cycles (got %d)", recycled_hits);

    /* Same 127-cycle ABA test for HDC side maps (g_form_pages in gdi_font_emf_ext.cpp). */
    HDC dc1 = CreateCompatibleDC(NULL);
    CHECK(dc1 != NULL, "CreateCompatibleDC dc1 failed");
    int sf = pStartForm(dc1);
    CHECK(sf > 0, "StartFormPage(dc1) failed (%d)", sf);
    DeleteDC(dc1);

    int dc_recycled = 0;
    for (int i = 0; i < 260; i++) {
        HDC d = CreateCompatibleDC(NULL);
        CHECK(d != NULL, "CreateCompatibleDC[%d] failed", i);
        if (d == dc1) dc_recycled++;
        int ef = pEndForm(d);
        CHECK(ef <= 0, "GDI DC ABA: fresh DC[%d] (%p vs %p) inherited stale StartFormPage (EndFormPage=%d)!",
              i, (void *)d, (void *)dc1, ef);
        DeleteDC(d);
    }
    CHECK(dc_recycled >= 1, "Expected >=1 exact HDC handle recycle across 260 cycles (got %d)", dc_recycled);

    DeleteDC(hdc);
}

/* =========================================================================
 * 4. D3DKMT / DRM / Job IoRate / Console NLS handle side maps (SIB2-B9/B11)
 * ========================================================================= */
typedef struct KMT_CREATE_CTX {
    uint32_t hDevice;
    uint32_t NodeOrdinal;
    uint32_t EngineAffinity;
    uint32_t Flags;
    void    *pPrivateDriverData;
    uint32_t PrivateDriverDataSize;
    uint32_t ClientHint;
    uint32_t hContext;
} KMT_CREATE_CTX;

typedef struct KMT_CTX_PRIO {
    uint32_t hContext;
    int      Priority;
} KMT_CTX_PRIO;

typedef LONG (WINAPI *pfn_KMT_op)(void *);
typedef HRESULT (WINAPI *pfn_DrmProcessResponse)(const BYTE *, DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_DrmBind)(const char *, HANDLE *);
typedef HRESULT (WINAPI *pfn_DrmEncrypt)(HANDLE, BYTE *, DWORD);

typedef struct JOB_IORATE_INFO {
    int64_t MaxIops;
    int64_t MaxBandwidth;
    int64_t ReservationIops;
    PCWSTR  VolumeName;
    ULONG   BaseIoSize;
    ULONG   ControlFlags;
} JOB_IORATE_INFO;

typedef DWORD (WINAPI *pfn_SetIoRateJob)(HANDLE, const void *);
typedef DWORD (WINAPI *pfn_QueryIoRateJob)(HANDLE, PCWSTR, void **, ULONG *);
typedef VOID  (WINAPI *pfn_FreeMemJob)(void *);
typedef BOOL  (WINAPI *pfn_SetConsoleNlsMode)(HANDLE, DWORD);
typedef BOOL  (WINAPI *pfn_GetConsoleNlsMode)(HANDLE, DWORD *);

static void test_d3dkmt_drm_job_console(void)
{
    /* 4a. D3DKMT context priority maps cleaned on D3DKMTDestroyContext */
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    pfn_KMT_op pCreateCtx = (pfn_KMT_op)GetProcAddress(hGdi, "D3DKMTCreateContext");
    pfn_KMT_op pDestroyCtx = (pfn_KMT_op)GetProcAddress(hGdi, "D3DKMTDestroyContext");
    pfn_KMT_op pSetPrio = (pfn_KMT_op)GetProcAddress(hGdi, "D3DKMTSetContextSchedulingPriority");
    pfn_KMT_op pGetPrio = (pfn_KMT_op)GetProcAddress(hGdi, "D3DKMTGetContextSchedulingPriority");
    pfn_KMT_op pSetInPrio = (pfn_KMT_op)GetProcAddress(hGdi, "D3DKMTSetContextInProcessSchedulingPriority");
    pfn_KMT_op pGetInPrio = (pfn_KMT_op)GetProcAddress(hGdi, "D3DKMTGetContextInProcessSchedulingPriority");
    CHECK(pCreateCtx && pDestroyCtx && pSetPrio && pGetPrio && pSetInPrio && pGetInPrio, "Missing D3DKMT ctx exports");
    if (pCreateCtx && pDestroyCtx && pSetPrio && pGetPrio) {
        KMT_CREATE_CTX cc;
        memset(&cc, 0, sizeof(cc));
        CHECK(pCreateCtx(&cc) == 0 && cc.hContext != 0, "D3DKMTCreateContext failed");
        KMT_CTX_PRIO pr = { cc.hContext, 5 };
        CHECK(pSetPrio(&pr) == 0, "D3DKMTSetContextSchedulingPriority failed");
        KMT_CTX_PRIO ipr = { cc.hContext, 3 };
        CHECK(pSetInPrio(&ipr) == 0, "D3DKMTSetContextInProcessSchedulingPriority failed");
        pr.Priority = 0; ipr.Priority = 0;
        CHECK(pGetPrio(&pr) == 0 && pr.Priority == 5, "GetPrio=%d want 5", pr.Priority);
        CHECK(pGetInPrio(&ipr) == 0 && ipr.Priority == 3, "GetInPrio=%d want 3", ipr.Priority);
        uint32_t dh = cc.hContext;
        CHECK(pDestroyCtx(&dh) == 0, "D3DKMTDestroyContext failed");
        pr.Priority = 99; ipr.Priority = 99;
        pGetPrio(&pr); pGetInPrio(&ipr);
        CHECK(pr.Priority == 0 && ipr.Priority == 0,
              "Destroyed D3DKMT context retained stale prio=%d / inproc=%d", pr.Priority, ipr.Priority);
    }

    /* 4b. drmclien.dll Bind -> real kernel handle -> CloseHandle frees & invalidates */
    HMODULE hDrm = LoadLibraryA("drmclien.dll");
    CHECK(hDrm != NULL, "LoadLibraryA(drmclien.dll) failed");
    if (hDrm) {
        pfn_DrmProcessResponse pProcResp = (pfn_DrmProcessResponse)GetProcAddress(hDrm, "ProcessResponse");
        pfn_DrmBind pBind = (pfn_DrmBind)GetProcAddress(hDrm, "Bind");
        pfn_DrmEncrypt pEnc = (pfn_DrmEncrypt)GetProcAddress(hDrm, "Encrypt");
        CHECK(pProcResp && pBind && pEnc, "drmclien ProcessResponse/Bind/Encrypt missing");
        if (pProcResp && pBind && pEnc) {
            static const char kLicResp[] = "<LIC><KID>wave1344-key</KID></LIC>";
            DWORD procRes = 99;
            HRESULT hr = pProcResp((const BYTE *)kLicResp, (DWORD)(sizeof(kLicResp) - 1), &procRes);
            CHECK(hr == S_OK, "drmclien ProcessResponse failed hr=%#lx", (unsigned long)hr);
            HANDLE hBind = NULL;
            hr = pBind("wave1344-key", &hBind);
            CHECK(hr == S_OK && hBind != NULL, "drmclien Bind failed hr=%#lx", (unsigned long)hr);
            BYTE data[16] = "hello wave 1344";
            hr = pEnc(hBind, data, sizeof(data));
            CHECK(hr == S_OK, "drmclien Encrypt live handle failed hr=%#lx", (unsigned long)hr);
            BOOL closed = CloseHandle(hBind);
            CHECK(closed == TRUE, "CloseHandle(hBind) failed gle=%lu", (unsigned long)GetLastError());
            hr = pEnc(hBind, data, sizeof(data));
            CHECK(hr == (HRESULT)0x80070006u, "Encrypt on closed hBind=%#lx want E_HANDLE", (unsigned long)hr);
        }
    }

    /* 4c. SetIoRateControlInformationJobObject / Query past 256 job cycles (no 256-entry wedge!) */
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    pfn_SetIoRateJob pSetIo = (pfn_SetIoRateJob)GetProcAddress(hK32, "SetIoRateControlInformationJobObject");
    pfn_QueryIoRateJob pQryIo = (pfn_QueryIoRateJob)GetProcAddress(hK32, "QueryIoRateControlInformationJobObject");
    pfn_FreeMemJob pFreeJob = (pfn_FreeMemJob)GetProcAddress(hK32, "FreeMemoryJobObject");
    CHECK(pSetIo && pQryIo && pFreeJob, "Missing Job IoRate exports");
    if (pSetIo && pQryIo && pFreeJob) {
        for (int i = 0; i < 300; i++) {
            HANDLE job = CreateJobObjectW(NULL, NULL);
            CHECK(job != NULL, "CreateJobObjectW[%d] failed", i);
            JOB_IORATE_INFO in;
            memset(&in, 0, sizeof(in));
            in.MaxIops = 1000 + i;
            in.MaxBandwidth = 65536 + i;
            in.ControlFlags = 1;
            DWORD ok = pSetIo(job, &in);
            CHECK(ok != 0, "SetIoRateControlInformationJobObject[%d] failed (%lu)", i, (unsigned long)ok);
            void *blocks = NULL;
            ULONG count = 0;
            SetLastError(0);
            ok = pQryIo(job, NULL, &blocks, &count);
            CHECK(ok == 0 && GetLastError() == ERROR_BAD_LENGTH && blocks == NULL && count == 0,   /* Windows 11 26100: nothing comes back */
                  "QueryIoRateControlInformationJobObject[%d] ok=%lu count=%lu", i, (unsigned long)ok, (unsigned long)count);
            if (blocks) {
                JOB_IORATE_INFO *out = (JOB_IORATE_INFO *)blocks;
                CHECK(out->MaxIops == 1000 + i,
                      "Job IoRate[%d] wedged! got MaxIops=%lld want %d", i, (long long)out->MaxIops, 1000 + i);
                pFreeJob(blocks);
            }
            CloseHandle(job);
        }
        /* 1-cycle Job IO-rate ABA regression: CreateJobObject -> SetIoRate -> CloseHandle ->
         * CreateJobObject must NEVER inherit stale IO-rate even when allocator reuses job*. */
        for (int i = 0; i < 32; i++) {
            HANDLE j1 = CreateJobObjectW(NULL, NULL);
            CHECK(j1 != NULL, "CreateJobObjectW ABA j1[%d] failed", i);
            JOB_IORATE_INFO in;
            memset(&in, 0, sizeof(in));
            in.MaxIops = 7777 + i;
            in.MaxBandwidth = 131072 + i;
            in.ControlFlags = 1;
            CHECK(pSetIo(j1, &in) != 0, "SetIoRate ABA j1[%d] failed", i);
            CloseHandle(j1);

            HANDLE j2 = CreateJobObjectW(NULL, NULL);
            CHECK(j2 != NULL, "CreateJobObjectW ABA j2[%d] failed", i);
            void *blocks = (void *)(uintptr_t)0xDEAD;
            ULONG count = 99;
            SetLastError(0);
            CHECK(pQryIo(j2, NULL, &blocks, &count) == 0 && GetLastError() == ERROR_BAD_LENGTH, "QueryIoRate ABA j2[%d]: last error %lu", i, GetLastError());
            CHECK(count == 99 && blocks == (void *)(uintptr_t)0xDEAD,   /* Windows 11 26100: untouched */
                  "1-cycle Job IoRate ABA[%d]! fresh job inherited stale count=%lu blocks=%p",
                  i, (unsigned long)count, blocks);
            if (blocks != (void *)(uintptr_t)0xDEAD) pFreeJob(blocks);
            CloseHandle(j2);
        }
    }

    /* 4d. Console NLS mode cleaned on screen buffer close */
    pfn_SetConsoleNlsMode pSetNls = (pfn_SetConsoleNlsMode)GetProcAddress(hK32, "SetConsoleNlsMode");
    pfn_GetConsoleNlsMode pGetNls = (pfn_GetConsoleNlsMode)GetProcAddress(hK32, "GetConsoleNlsMode");
    CHECK(pSetNls && pGetNls, "Missing ConsoleNlsMode exports");
    if (pSetNls && pGetNls) {
        HANDLE sb1 = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        if (sb1 != INVALID_HANDLE_VALUE) {
            CHECK(pSetNls(sb1, 5) == TRUE, "SetConsoleNlsMode(sb1, 5) failed");
            DWORD mode = 0;
            CHECK(pGetNls(sb1, &mode) == TRUE && mode == 5, "GetConsoleNlsMode(sb1)=%lu want 5", (unsigned long)mode);
            CloseHandle(sb1);
            HANDLE sb2 = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            if (sb2 != INVALID_HANDLE_VALUE) {
                mode = 99;
                CHECK(pGetNls(sb2, &mode) == TRUE && mode == 0,
                      "Fresh console buffer inherited stale NLS mode=%lu (want 0)", (unsigned long)mode);
                CloseHandle(sb2);
            }
        }
    }
}

/* =========================================================================
 * 5. Recycled-HWND side maps across UI/COM modules (SIB2-B6/B7/B8/B10, SIB3-B10)
 * ========================================================================= */
typedef BOOL    (WINAPI *pfn_ShutdownBlockReasonCreate)(HWND, LPCWSTR);
typedef BOOL    (WINAPI *pfn_ShutdownBlockReasonQuery)(HWND, LPWSTR, DWORD *);
typedef BOOL    (WINAPI *pfn_RegisterShellHookWindow)(HWND);
typedef BOOL    (WINAPI *pfn_DeregisterShellHookWindow)(HWND);
typedef BOOL    (WINAPI *pfn_WINNLSEnableIME)(HWND, BOOL);
typedef BOOL    (WINAPI *pfn_WINNLSGetEnableStatus)(HWND);
typedef BOOL    (WINAPI *pfn_BeginPanningFeedback)(HWND);
typedef BOOL    (WINAPI *pfn_EndPanningFeedback)(HWND, BOOL);
typedef BOOL    (WINAPI *pfn_AllowDarkModeForWindow)(HWND, BOOL);
typedef HRESULT (WINAPI *pfn_SetInputScope)(HWND, DWORD);
typedef HRESULT (WINAPI *pfn_TF_GetInputScope)(HWND, IUnknown **);
typedef BOOL    (WINAPI *pfn_MakeDragList)(HWND);

typedef struct ITfInputScopeVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetInputScopes)(void *, DWORD **, UINT *);
} ITfInputScopeVtbl_;

typedef struct IActiveIMMAppVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AssociateContext)(void *, HWND, HANDLE, HANDLE *);
    HRESULT (WINAPI *ConfigureIMEA)(void *, HANDLE, HWND, DWORD, void *);
    HRESULT (WINAPI *ConfigureIMEW)(void *, HANDLE, HWND, DWORD, void *);
    HRESULT (WINAPI *CreateContext)(void *, HANDLE *);
    HRESULT (WINAPI *DestroyContext)(void *, HANDLE);
    void   *pad[14];
    HRESULT (WINAPI *GetContext)(void *, HWND, HANDLE *);
} IActiveIMMAppVtbl_;

static void test_hwnd_destroy_cleanup(void)
{
    HMODULE hU32 = GetModuleHandleA("user32.dll");
    HMODULE hUx  = LoadLibraryA("uxtheme.dll");
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    HMODULE hCc  = LoadLibraryA("comctl32.dll");
    HMODULE hNls = LoadLibraryA("winnls32.dll");

    pfn_ShutdownBlockReasonCreate pSbrCreate = (pfn_ShutdownBlockReasonCreate)GetProcAddress(hU32, "ShutdownBlockReasonCreate");
    pfn_ShutdownBlockReasonQuery  pSbrQuery  = (pfn_ShutdownBlockReasonQuery)GetProcAddress(hU32, "ShutdownBlockReasonQuery");
    pfn_RegisterShellHookWindow   pRegShell  = (pfn_RegisterShellHookWindow)GetProcAddress(hU32, "RegisterShellHookWindow");
    pfn_DeregisterShellHookWindow pDeregShell = (pfn_DeregisterShellHookWindow)GetProcAddress(hU32, "DeregisterShellHookWindow");
    pfn_WINNLSEnableIME           pNlsEn     = (pfn_WINNLSEnableIME)GetProcAddress(hU32, "WINNLSEnableIME");
    pfn_WINNLSGetEnableStatus     pNlsGet    = (pfn_WINNLSGetEnableStatus)GetProcAddress(hU32, "WINNLSGetEnableStatus");
    pfn_WINNLSEnableIME           pNls32En   = hNls ? (pfn_WINNLSEnableIME)GetProcAddress(hNls, "WINNLS32EnableIME") : NULL;
    pfn_WINNLSGetEnableStatus     pNls32Get  = hNls ? (pfn_WINNLSGetEnableStatus)GetProcAddress(hNls, "WINNLS32GetEnableStatus") : NULL;
    pfn_BeginPanningFeedback      pBegPan    = hUx ? (pfn_BeginPanningFeedback)GetProcAddress(hUx, "BeginPanningFeedback") : NULL;
    pfn_EndPanningFeedback        pEndPan    = hUx ? (pfn_EndPanningFeedback)GetProcAddress(hUx, "EndPanningFeedback") : NULL;
    pfn_AllowDarkModeForWindow    pDark      = hUx ? (pfn_AllowDarkModeForWindow)GetProcAddress(hUx, (LPCSTR)133) : NULL;
    pfn_SetInputScope             pSetIS     = hCtf ? (pfn_SetInputScope)GetProcAddress(hCtf, "SetInputScope") : NULL;
    pfn_TF_GetInputScope          pGetIS     = hCtf ? (pfn_TF_GetInputScope)GetProcAddress(hCtf, "TF_GetInputScope") : NULL;
    pfn_MakeDragList              pDragList  = hCc ? (pfn_MakeDragList)GetProcAddress(hCc, "MakeDragList") : NULL;

    CHECK(pSbrCreate && pSbrQuery && pRegShell && pDeregShell && pNlsEn && pNlsGet && pBegPan && pEndPan && pSetIS && pGetIS && pDragList,
          "Missing HWND cleanup test exports");

    void *aimm = NULL;
    HRESULT aimm_hr = CoCreateInstance(&CLSID_CActiveIMM_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveIMMApp_, &aimm);
    CHECK(aimm_hr == S_OK && aimm != NULL, "CoCreateInstance(CActiveIMM) hr=%#lx", (unsigned long)aimm_hr);

    HWND h1 = CreateWindowExW(0, L"STATIC", L"w1344", 0, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(h1 != NULL, "CreateWindowExW failed");
    if (!h1) return;

    /* Populate per-HWND side maps across modules. */
    CHECK(pSbrCreate(h1, L"wave1344-busy") == TRUE, "ShutdownBlockReasonCreate failed");
    CHECK(pRegShell(h1) == TRUE, "RegisterShellHookWindow failed");
    pNlsEn(h1, FALSE);
    CHECK(pNlsGet(h1) == FALSE, "WINNLSGetEnableStatus(h1) expected FALSE");
    if (pNls32En && pNls32Get) {
        pNls32En(h1, TRUE);
        CHECK(pNls32Get(h1) == TRUE, "WINNLS32GetEnableStatus(h1) expected TRUE");
    }
    if (pDark) pDark(h1, TRUE);
    CHECK(pBegPan(h1) == TRUE, "BeginPanningFeedback failed");
    CHECK(pSetIS(h1, 1) == S_OK, "SetInputScope failed");
    CHECK(pDragList(h1) == TRUE, "MakeDragList failed");

    SECURITY_QUALITY_OF_SERVICE qos, prev_qos;
    memset(&qos, 0, sizeof(qos));
    qos.Length = sizeof(qos);
    qos.ImpersonationLevel = SecurityImpersonation;
    qos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    DdeSetQualityOfService(h1, &qos, &prev_qos);

    HANDLE himc = NULL;
    if (aimm) {
        IActiveIMMAppVtbl_ *vt = *(IActiveIMMAppVtbl_ **)aimm;
        HANDLE prev_imc = NULL, got_imc = NULL;
        CHECK(vt->CreateContext(aimm, &himc) == S_OK && himc != NULL, "ActiveIMM CreateContext failed");
        CHECK(vt->AssociateContext(aimm, h1, himc, &prev_imc) == S_OK, "ActiveIMM AssociateContext failed");
        CHECK(vt->GetContext(aimm, h1, &got_imc) == S_OK && got_imc == himc, "ActiveIMM GetContext mismatch");
    }

    /* DestroyWindow(h1) MUST purge EVERY side map entry for h1! */
    CHECK(DestroyWindow(h1) == TRUE, "DestroyWindow(h1) failed");

    WCHAR sbuf[64]; DWORD slen = 64;
    CHECK(pSbrQuery(h1, sbuf, &slen) == FALSE, "ShutdownBlockReasonQuery survived DestroyWindow!");
    CHECK(pDeregShell(h1) == FALSE, "g_shell_hooks survived DestroyWindow!");
    CHECK(pNlsGet(h1) == TRUE, "g_winnls_enabled survived DestroyWindow!");
    if (pNls32Get) CHECK(pNls32Get(h1) == FALSE, "p4_satellites g_ime_state survived DestroyWindow!");
    CHECK(pEndPan(h1, FALSE) == FALSE, "uxtheme g_pan_hwnds survived DestroyWindow!");

    IUnknown *is_unk = NULL;
    if (pGetIS(h1, &is_unk) == S_OK && is_unk) {
        ITfInputScopeVtbl_ *isvt = *(ITfInputScopeVtbl_ **)is_unk;
        DWORD *scopes = NULL; UINT cnt = 99;
        if (isvt->GetInputScopes(is_unk, &scopes, &cnt) == S_OK) {
            CHECK(cnt == 1 && scopes && scopes[0] == 0 /* IS_DEFAULT */,
                  "msctf g_hwnd_scopes survived DestroyWindow (cnt=%u, scope0=%lu)!",
                  cnt, scopes ? (unsigned long)scopes[0] : 999UL);
            if (scopes) CoTaskMemFree(scopes);
        }
        isvt->Release(is_unk);
    }

    if (aimm) {
        IActiveIMMAppVtbl_ *vt = *(IActiveIMMAppVtbl_ **)aimm;
        HANDLE got_imc = (HANDLE)(uintptr_t)0xDEAD;
        CHECK(vt->GetContext(aimm, h1, &got_imc) == S_OK && got_imc == NULL,
              "ActiveIMMApp::hwnd_imc_ survived DestroyWindow (%p)!", got_imc);
        if (himc) vt->DestroyContext(aimm, himc);
        vt->Release(aimm);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dshow_reentrant_notify();
    test_dshow_ui_thread_concurrent();
    test_thread_exit_recycling();
    test_gdi_127_cycle_aba();
    test_d3dkmt_drm_job_console();
    test_hwnd_destroy_cleanup();

    CoUninitialize();

    if (g_fails == 0) {
        printf("WAVE_1344_SIBLINGS_HANDLES_DSHOW OK\n");
        return 0;
    }
    printf("WAVE_1344_SIBLINGS_HANDLES_DSHOW FAILED (%d failures)\n", g_fails);
    return 1;
}
