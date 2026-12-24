/*
 * test_launcher_web_mf_1440.c: Regression tests for B29-LAUNCHERS-BROWSER-MSHTML + MFPLAT-TRACK-1:
 *   mfplat  : MFPLAT-TRACK-1 (Sample::Release vs SetAllocator concurrency race + untracked destroy)
 *   web     : W1 (async non-blocking WebBrowser HTTP load, Stop cancel, javascript:void(0)) +
 *             W11-19 (Draw HRESULTs for fresh/sited control & document; IPersistStreamInit/Storage Save/GetSizeMax; no IPersistMemory)
 *   mshtml  : SCX-1 (el.onclick, attachEvent, addEventListener, IElementTraversal via script IDispatch) +
 *             SCY-2 / LEAK-2 (page script teardown drops script handlers/cycles while preserving program handlers/expandos)
 *   stats   : TDA-2 / STL-5 (IGameStatistics::Save writes non-empty stats atomically, reloads across process, preserves file on write failure)
 *   cp932   : PSTR-1 (UrlCanonicalizeA / UrlCombineA under CP932 with 0x5C trail byte)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <exdisp.h>
#include <exdispid.h>
#include <mshtml.h>
#include <dispex.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. MFPLAT-TRACK-1 */

typedef struct IMFMediaBuffer_t IMFMediaBuffer_t;
typedef struct IMFSample_t IMFSample_t;
typedef struct IMFAsyncResult_t IMFAsyncResult_t;
typedef struct IMFAsyncCallback_t IMFAsyncCallback_t;
typedef struct IMFTrackedSample_t IMFTrackedSample_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAsyncResult_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAsyncResult_t *);
    ULONG   (WINAPI *Release)(IMFAsyncResult_t *);
    HRESULT (WINAPI *GetState)(IMFAsyncResult_t *, IUnknown **);
    HRESULT (WINAPI *GetStatus)(IMFAsyncResult_t *);
    HRESULT (WINAPI *SetStatus)(IMFAsyncResult_t *, HRESULT);
    HRESULT (WINAPI *GetObject)(IMFAsyncResult_t *, IUnknown **);
    IUnknown *(WINAPI *GetStateNoAddRef)(IMFAsyncResult_t *);
} IMFAsyncResultVtbl_t;
struct IMFAsyncResult_t { const IMFAsyncResultVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFAsyncCallback_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAsyncCallback_t *);
    ULONG   (WINAPI *Release)(IMFAsyncCallback_t *);
    HRESULT (WINAPI *GetParameters)(IMFAsyncCallback_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(IMFAsyncCallback_t *, IMFAsyncResult_t *);
} IMFAsyncCallbackVtbl_t;
struct IMFAsyncCallback_t { const IMFAsyncCallbackVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFTrackedSample_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFTrackedSample_t *);
    ULONG   (WINAPI *Release)(IMFTrackedSample_t *);
    HRESULT (WINAPI *SetAllocator)(IMFTrackedSample_t *, IMFAsyncCallback_t *, IUnknown *);
} IMFTrackedSampleVtbl_t;
struct IMFTrackedSample_t { const IMFTrackedSampleVtbl_t *lpVtbl; };

static const GUID kIID_IMFSample        = { 0xc40a00f2, 0xb93a, 0x4d80, { 0xae,0x8c,0x5a,0x1c,0x63,0x4f,0x58,0xe4 } };
static const GUID kIID_IMFTrackedSample = { 0x245bf8e9, 0x0755, 0x40f7, { 0x88,0xa5,0xae,0x0f,0x18,0xd5,0x5e,0x17 } };
static const GUID kIID_IMFAsyncCallback = { 0xa27003cf, 0x2354, 0x4f2a, { 0x8d,0x6a,0xab,0x7c,0xff,0x15,0x43,0x7e } };

typedef struct {
    IMFAsyncCallback_t iface;
    LONG refs;
    LONG calls;
    HANDLE done;
    IUnknown *obj;
    IUnknown *state;
} TrackCb;

static HRESULT WINAPI tcb_qi(IMFAsyncCallback_t *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IMFAsyncCallback)) {
        i->lpVtbl->AddRef(i);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tcb_addref(IMFAsyncCallback_t *i) { return (ULONG)InterlockedIncrement(&((TrackCb *)i)->refs); }
static ULONG WINAPI tcb_release(IMFAsyncCallback_t *i) { return (ULONG)InterlockedDecrement(&((TrackCb *)i)->refs); }
static HRESULT WINAPI tcb_params(IMFAsyncCallback_t *i, DWORD *fl, DWORD *q) { (void)i; *fl = 0; *q = 0; return S_OK; }
static HRESULT WINAPI tcb_invoke(IMFAsyncCallback_t *i, IMFAsyncResult_t *r)
{
    TrackCb *c = (TrackCb *)i;
    c->obj = NULL;
    c->state = NULL;
    r->lpVtbl->GetObject(r, &c->obj);
    r->lpVtbl->GetState(r, &c->state);
    InterlockedIncrement(&c->calls);
    SetEvent(c->done);
    return S_OK;
}
static const IMFAsyncCallbackVtbl_t g_tcb_vtbl = { tcb_qi, tcb_addref, tcb_release, tcb_params, tcb_invoke };

typedef struct {
    volatile LONG phase; /* 0 = idle, 1 = release now, 2 = quit */
    IUnknown * volatile sample;
} RaceWorker;

static DWORD WINAPI race_release_worker(void *arg)
{
    RaceWorker *w = (RaceWorker *)arg;
    for (;;) {
        LONG p = InterlockedCompareExchange(&w->phase, 0, 0);
        if (p == 2) break;
        if (p == 1) {
            IUnknown *u = w->sample;
            w->sample = NULL;
            InterlockedExchange(&w->phase, 0);
            if (u) IUnknown_Release(u);
        } else {
            SwitchToThread();
        }
    }
    return 0;
}

static void test_mfplat_track_race(void)
{
    typedef HRESULT (WINAPI *fn_startup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_shutdown)(void);
    typedef HRESULT (WINAPI *fn_create_tracked)(IMFTrackedSample_t **);
    HMODULE mf = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL, "LoadLibrary(mfplat.dll)");
    if (!mf) return;
    fn_startup pStart = (fn_startup)(void *)GetProcAddress(mf, "MFStartup");
    fn_shutdown pShut = (fn_shutdown)(void *)GetProcAddress(mf, "MFShutdown");
    fn_create_tracked pTrack = (fn_create_tracked)(void *)GetProcAddress(mf, "MFCreateTrackedSample");
    CHECK(pStart && pShut && pTrack, "mfplat exports");
    if (!pStart || !pShut || !pTrack) { FreeLibrary(mf); return; }
    CHECK(pStart(0x00020070u, 0) == S_OK, "MFStartup");

    /* 1a. Releasing a tracked sample without SetAllocator must reach refcount 0 cleanly */
    {
        IMFTrackedSample_t *t = NULL;
        IUnknown *s = NULL;
        CHECK(pTrack(&t) == S_OK && t, "MFCreateTrackedSample untracked");
        if (t) {
            CHECK(t->lpVtbl->QueryInterface(t, &kIID_IMFSample, (void **)&s) == S_OK && s, "QI IMFSample");
            CHECK(t->lpVtbl->Release(t) == 1, "untracked Release -> 1");
            CHECK(IUnknown_Release(s) == 0, "untracked final Release -> 0");
        }
    }

    /* 1b. Concurrent worker Release vs main SetAllocator + Release (MFPLAT-TRACK-1) */
    TrackCb cb = { { &g_tcb_vtbl }, 1, 0, CreateEventW(NULL, FALSE, FALSE, NULL), NULL, NULL };
    RaceWorker rw = { 0, NULL };
    HANDLE th = CreateThread(NULL, 0, race_release_worker, &rw, 0, NULL);
    CHECK(th != NULL, "CreateThread race worker");
    if (th) {
        int misses = 0;
        for (int iter = 0; iter < 600; iter++) {
            IMFTrackedSample_t *t = NULL;
            IUnknown *s = NULL;
            if (pTrack(&t) != S_OK || !t) { CHECK(0, "pTrack iter %d", iter); break; }
            if (t->lpVtbl->QueryInterface(t, &kIID_IMFSample, (void **)&s) != S_OK || !s) {
                t->lpVtbl->Release(t);
                CHECK(0, "QI iter %d", iter);
                break;
            }
            /* Give worker an extra reference on the sample while tracked_result_ is still NULL */
            IUnknown_AddRef(s);
            rw.sample = s;
            ResetEvent(cb.done);
            InterlockedExchange(&rw.phase, 1);

            /* Tiny stagger on odd iterations to sweep the unlock->Attributes::Release window */
            if (iter & 1) {
                for (volatile int k = 0; k < (iter & 31); k++) {}
            }
            IUnknown *st_arg = (iter % 3 == 0) ? s : NULL;
            HRESULT hr = t->lpVtbl->SetAllocator(t, &cb.iface, st_arg);
            CHECK(hr == S_OK, "SetAllocator iter %d hr=%08lx", iter, (unsigned long)hr);
            t->lpVtbl->Release(t);
            IUnknown_Release(s);

            DWORD w = WaitForSingleObject(cb.done, 400);
            while (InterlockedCompareExchange(&rw.phase, 0, 0) != 0) SwitchToThread();
            if (w != WAIT_OBJECT_0) {
                misses++;
                CHECK(0, "MFPLAT-TRACK-1 race missed tracked callback at iter %d (wait=%lu)", iter, w);
                break;
            }
            if (cb.state) { IUnknown_Release(cb.state); cb.state = NULL; }
            if (cb.obj) {
                /* Recycle immediately while rtworkq worker may still be releasing old AsyncResult */
                IMFTrackedSample_t *t2 = NULL;
                if (IUnknown_QueryInterface(cb.obj, &kIID_IMFTrackedSample, (void **)&t2) == S_OK && t2) {
                    ResetEvent(cb.done);
                    if (t2->lpVtbl->SetAllocator(t2, &cb.iface, NULL) == S_OK) {
                        t2->lpVtbl->Release(t2);
                        IUnknown_Release(cb.obj);
                        cb.obj = NULL;
                        if (WaitForSingleObject(cb.done, 400) != WAIT_OBJECT_0) {
                            misses++;
                            CHECK(0, "MFPLAT-TRACK-1 recycle race missed callback at iter %d", iter);
                            break;
                        }
                    } else {
                        t2->lpVtbl->Release(t2);
                    }
                }
                if (cb.state) { IUnknown_Release(cb.state); cb.state = NULL; }
                if (cb.obj) { IUnknown_Release(cb.obj); cb.obj = NULL; }
            }
        }
        InterlockedExchange(&rw.phase, 2);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CHECK(misses == 0, "MFPLAT-TRACK-1 had %d missed callbacks", misses);
        /* Wait briefly for rtworkq worker to drop its ref on TrackCb */
        for (int i = 0; i < 100 && InterlockedCompareExchange(&cb.refs, 0, 0) != 1; i++) Sleep(1);
        CHECK(cb.refs == 1, "MFPLAT-TRACK-1 TrackCb ref leak: %ld", cb.refs);
    }
    CloseHandle(cb.done);
    pShut();
    FreeLibrary(mf);
}

/* ================================================================== 2. W1 + W11-19 (WebBrowser) */

static const GUID kCLSID_WebBrowser    = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };
static const GUID kIID_IPersistMemory  = { 0xbd1ae5e0, 0xa6ae, 0x11ce, { 0xbd,0x37,0x50,0x42,0x00,0xc1,0x00,0x00 } };
static const GUID kDIID_DWebBrowserEv2 = { 0x34a715a0, 0x6587, 0x11d0, { 0x92,0x4a,0x00,0x20,0xaf,0xc7,0xac,0x4d } };

static HWND g_wb_host = NULL;
static RECT g_wb_rc = { 0, 0, 320, 240 };
static volatile LONG g_ui_ping_got = 0;
static volatile LONG g_doc_complete = 0;

static LRESULT WINAPI wb_host_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 42) { InterlockedIncrement(&g_ui_ping_got); return 1; }
    return DefWindowProcW(h, m, w, l);
}

static HRESULT WINAPI wbs_QI(IOleClientSite *i, REFIID r, void **p);
static ULONG WINAPI wbs_AddRef(IOleClientSite *i) { (void)i; return 2; }
static ULONG WINAPI wbs_Release(IOleClientSite *i) { (void)i; return 1; }
static HRESULT WINAPI wbs_Save(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI wbs_Mon(IOleClientSite *i, DWORD a, DWORD b, IMoniker **p) { (void)i; (void)a; (void)b; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wbs_Cont(IOleClientSite *i, IOleContainer **p) { (void)i; *p = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI wbs_Show(IOleClientSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI wbs_OnShow(IOleClientSite *i, BOOL f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI wbs_Lay(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static IOleClientSiteVtbl g_wbs_vtbl = { wbs_QI, wbs_AddRef, wbs_Release, wbs_Save, wbs_Mon, wbs_Cont, wbs_Show, wbs_OnShow, wbs_Lay };
static IOleClientSite g_wbs = { &g_wbs_vtbl };

static HRESULT WINAPI wbip_QI(IOleInPlaceSite *i, REFIID r, void **p) { (void)i; return wbs_QI(&g_wbs, r, p); }
static ULONG WINAPI wbip_AddRef(IOleInPlaceSite *i) { (void)i; return 2; }
static ULONG WINAPI wbip_Release(IOleInPlaceSite *i) { (void)i; return 1; }
static HRESULT WINAPI wbip_GetWin(IOleInPlaceSite *i, HWND *h) { (void)i; *h = g_wb_host; return S_OK; }
static HRESULT WINAPI wbip_Help(IOleInPlaceSite *i, BOOL b) { (void)i; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI wbip_Ok(IOleInPlaceSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI wbip_Ctx(IOleInPlaceSite *i, IOleInPlaceFrame **f, IOleInPlaceUIWindow **d, RECT *pos, RECT *clip, OLEINPLACEFRAMEINFO *fi)
{
    (void)i; (void)fi;
    *f = NULL; *d = NULL; *pos = g_wb_rc; *clip = g_wb_rc;
    return S_OK;
}
static HRESULT WINAPI wbip_Scroll(IOleInPlaceSite *i, SIZE s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI wbip_UIDeact(IOleInPlaceSite *i, BOOL b) { (void)i; (void)b; return S_OK; }
static HRESULT WINAPI wbip_Pos(IOleInPlaceSite *i, const RECT *r) { (void)i; (void)r; return S_OK; }
static IOleInPlaceSiteVtbl g_wbip_vtbl = { wbip_QI, wbip_AddRef, wbip_Release, wbip_GetWin, wbip_Help, wbip_Ok, wbip_Ok, wbip_Ok, wbip_Ctx, wbip_Scroll, wbip_UIDeact, wbip_Ok, wbip_Ok, wbip_Ok, wbip_Pos };
static IOleInPlaceSite g_wbip = { &g_wbip_vtbl };

static HRESULT WINAPI wbs_QI(IOleClientSite *i, REFIID r, void **p)
{
    (void)i; *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IOleClientSite)) *p = &g_wbs;
    else if (IsEqualGUID(r, &IID_IOleInPlaceSite) || IsEqualGUID(r, &IID_IOleWindow)) *p = &g_wbip;
    return *p ? S_OK : E_NOINTERFACE;
}

static HRESULT WINAPI wbev_QI(IDispatch *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) || IsEqualGUID(r, &kDIID_DWebBrowserEv2)) {
        *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wbev_AddRef(IDispatch *i) { (void)i; return 2; }
static ULONG WINAPI wbev_Release(IDispatch *i) { (void)i; return 1; }
static HRESULT WINAPI wbev_GTIC(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI wbev_GTI(IDispatch *i, UINT a, LCID b, ITypeInfo **c) { (void)i; (void)a; (void)b; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wbev_GID(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI wbev_Inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)i; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae;
    if (id == DISPID_DOCUMENTCOMPLETE) InterlockedIncrement(&g_doc_complete);
    return S_OK;
}
static IDispatchVtbl g_wbev_vtbl = { wbev_QI, wbev_AddRef, wbev_Release, wbev_GTIC, wbev_GTI, wbev_GID, wbev_Inv };
static IDispatch g_wbev = { &g_wbev_vtbl };

typedef struct {
    SOCKET ls;
    HANDLE ev_accepted;
    HANDLE ev_release;
    HANDLE ev_closed;
    volatile LONG stop;
    int req_count;
} SlowHttpSrv;

static DWORD WINAPI slow_http_srv(void *arg)
{
    SlowHttpSrv *s = (SlowHttpSrv *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s->ls, &rf);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rf, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        s->req_count++;
        char req[1024];
        recv(c, req, sizeof req - 1, 0);
        SetEvent(s->ev_accepted);
        /* Post UI ping while HTTP response is held: UI thread must receive it BEFORE response is sent */
        if (g_wb_host) PostMessageW(g_wb_host, WM_APP + 42, 0, 0);
        /* Hold the HTTP response until UI thread signals ev_release or cancels/closes the client socket */
        DWORD end = GetTickCount() + 1200;
        BOOL client_gone = FALSE;
        while ((LONG)(end - GetTickCount()) > 0) {
            if (WaitForSingleObject(s->ev_release, 15) == WAIT_OBJECT_0) break;
            fd_set cf;
            FD_ZERO(&cf);
            FD_SET(c, &cf);
            struct timeval ctv = { 0, 0 };
            if (select(0, &cf, NULL, NULL, &ctv) > 0) {
                char probe[16];
                if (recv(c, probe, sizeof probe, 0) <= 0) {
                    client_gone = TRUE;
                    SetEvent(s->ev_closed);
                    break;
                }
            }
        }
        if (!client_gone) {
            static const char resp[] =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                "Content-Length: 47\r\n"
                "Connection: close\r\n\r\n"
                "<html><title>AsyncOK</title><body>Hi</body></html>";
            send(c, resp, (int)sizeof(resp) - 1, 0);
        }
        closesocket(c);
    }
    return 0;
}

static void pump_until(BOOL (*pred)(void *), void *ctx, DWORD timeout_ms)
{
    DWORD end = GetTickCount() + timeout_ms;
    MSG m;
    while (!pred(ctx) && (LONG)(end - GetTickCount()) > 0) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if (pred(ctx)) break;
        Sleep(2);
    }
}
static BOOL pred_ui_ping(void *ctx) { (void)ctx; return InterlockedCompareExchange(&g_ui_ping_got, 0, 0) > 0; }
static BOOL pred_doc_done(void *ctx) { LONG want = *(LONG *)ctx; return InterlockedCompareExchange(&g_doc_complete, 0, 0) >= want; }
static BOOL pred_ev_set(void *ctx) { return WaitForSingleObject((HANDLE)ctx, 0) == WAIT_OBJECT_0; }

static ULONG stream_save_len(IUnknown *unk, HRESULT want_hr, char *buf, ULONG cap)
{
    IPersistStreamInit *ps = NULL;
    IStream *stm = NULL;
    ULARGE_INTEGER sz = { .QuadPart = 0 };
    LARGE_INTEGER zero = { .QuadPart = 0 };
    ULONG got = 0;
    if (IUnknown_QueryInterface(unk, &IID_IPersistStreamInit, (void **)&ps) != S_OK || !ps) {
        CHECK(0, "QI IPersistStreamInit");
        return 0;
    }
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    HRESULT hr = IPersistStreamInit_Save(ps, stm, FALSE);
    CHECK(hr == want_hr, "IPersistStreamInit::Save hr=%08lx want=%08lx", (unsigned long)hr, (unsigned long)want_hr);
    IStream_Seek(stm, zero, STREAM_SEEK_END, &sz);
    if (buf && cap) {
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        IStream_Read(stm, buf, cap, &got);
    }
    IStream_Release(stm);
    IPersistStreamInit_Release(ps);
    return (ULONG)sz.QuadPart;
}

static void test_webbrowser_async_and_codes(void)
{
    /* 2a. W11-19 fresh (never-sited) WebBrowser Draw & Persist codes */
    {
        IWebBrowser2 *fresh = NULL;
        CHECK(CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&fresh) == S_OK && fresh, "create fresh WebBrowser");
        if (fresh) {
            void *pm = (void *)1;
            CHECK(IWebBrowser2_QueryInterface(fresh, &kIID_IPersistMemory, &pm) == E_NOINTERFACE && !pm,
                  "W11-19: fresh WebBrowser must NOT expose IPersistMemory");
            IViewObject *vo = NULL;
            CHECK(IWebBrowser2_QueryInterface(fresh, &IID_IViewObject, (void **)&vo) == S_OK && vo, "QI IViewObject fresh");
            if (vo) {
                HDC dc = CreateCompatibleDC(NULL);
                RECTL rc = { 0, 0, 100, 100 };
                CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == (HRESULT)0x80040007u,
                      "W11-19: never-sited Draw(CONTENT) == OLE_E_BLANK 0x80040007");
                CHECK(IViewObject_Draw(vo, DVASPECT_ICON, -1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0) == (HRESULT)0x80040007u,
                      "W11-19: never-sited Draw(ICON, null DC, null bounds) == 0x80040007");
                DeleteDC(dc);
                IViewObject_Release(vo);
            }
            IPersistStreamInit *ps = NULL;
            CHECK(IWebBrowser2_QueryInterface(fresh, &IID_IPersistStreamInit, (void **)&ps) == S_OK && ps, "QI IPersistStreamInit fresh");
            if (ps) {
                ULARGE_INTEGER smax = { .QuadPart = 0 };
                CHECK(IPersistStreamInit_GetSizeMax(ps, &smax) == S_OK && smax.QuadPart == 8224,
                      "W11-19: fresh GetSizeMax == 8224 (got %llu)", (unsigned long long)smax.QuadPart);
                IPersistStreamInit_Release(ps);
            }
            ULONG n = stream_save_len((IUnknown *)fresh, S_OK, NULL, 0);
            CHECK(n == 156, "W11-19: fresh IPersistStreamInit::Save wrote %lu bytes, want 156", n);

            IPersistStorage *pst = NULL;
            IStorage *stg = NULL;
            if (IWebBrowser2_QueryInterface(fresh, &IID_IPersistStorage, (void **)&pst) == S_OK && pst &&
                StgCreateDocfile(NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE | STGM_DELETEONRELEASE, 0, &stg) == S_OK && stg) {
                CHECK(IPersistStorage_InitNew(pst, stg) == S_OK, "fresh storage InitNew");
                CHECK(IPersistStorage_Save(pst, stg, FALSE) == S_OK, "W11-19: fresh IPersistStorage::Save == S_OK");
            }
            if (pst) IPersistStorage_Release(pst);
            if (stg) IStorage_Release(stg);
            IWebBrowser2_Release(fresh);
        }
    }

    /* 2b. Hosted WebBrowser: W11-19 Draw/Save/javascript:void(0) + W1 async HTTP load */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wb_host_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WbAsyncHost1440";
    RegisterClassW(&wc);
    g_wb_host = CreateWindowW(wc.lpszClassName, L"host", WS_POPUP, 0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_wb_host != NULL, "create host window");

    IWebBrowser2 *wb = NULL;
    IOleObject *oo = NULL;
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    DWORD cookie = 0;
    CHECK(CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb) == S_OK && wb, "create hosted WebBrowser");
    if (!wb || !g_wb_host) { if (wb) IWebBrowser2_Release(wb); if (g_wb_host) DestroyWindow(g_wb_host); return; }

    IWebBrowser2_QueryInterface(wb, &IID_IOleObject, (void **)&oo);
    CHECK(oo && IOleObject_SetClientSite(oo, &g_wbs) == S_OK, "SetClientSite");
    CHECK(oo && IOleObject_DoVerb(oo, OLEIVERB_INPLACEACTIVATE, NULL, &g_wbs, 0, g_wb_host, &g_wb_rc) == S_OK, "InPlaceActivate");
    if (IWebBrowser2_QueryInterface(wb, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
        if (IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_DWebBrowserEv2, &cp) == S_OK && cp)
            IConnectionPoint_Advise(cp, (IUnknown *)&g_wbev, &cookie);
    }

    /* Navigate to about:blank */
    g_doc_complete = 0;
    BSTR bBlank = SysAllocString(L"about:blank");
    CHECK(IWebBrowser2_Navigate(wb, bBlank, NULL, NULL, NULL, NULL) == S_OK, "Navigate about:blank");
    SysFreeString(bBlank);
    LONG want1 = 1;
    pump_until(pred_doc_done, &want1, 1500);
    CHECK(g_doc_complete >= 1, "about:blank DocumentComplete");

    /* W11-19 hosted control Draw & Save & javascript:void(0) */
    {
        IViewObject *vo = NULL;
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(dc, 64, 64);
        HGDIOBJ old = SelectObject(dc, bmp);
        RECTL rc = { 0, 0, 64, 64 };
        CHECK(IWebBrowser2_QueryInterface(wb, &IID_IViewObject, (void **)&vo) == S_OK && vo, "QI IViewObject hosted");
        if (vo) {
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == S_OK, "hosted Draw(CONTENT)");
            CHECK(IViewObject_Draw(vo, DVASPECT_ICON, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == S_OK, "W11-19: hosted Draw(ICON) == S_OK");
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, NULL, &rc, NULL, NULL, 0) == S_OK, "W11-19: hosted Draw(null DC) == S_OK");
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, NULL, NULL, NULL, 0) == S_OK, "W11-19: hosted Draw(null bounds) == S_OK");
            IViewObject_Release(vo);
        }
        ULONG n = stream_save_len((IUnknown *)wb, S_OK, NULL, 0);
        CHECK(n == 214, "W11-19: hosted IPersistStreamInit::Save wrote %lu bytes, want 214", n);

        /* Control's document Draw & Save */
        IDispatch *docd = NULL;
        CHECK(IWebBrowser2_get_Document(wb, &docd) == S_OK && docd, "get_Document");
        if (docd) {
            IViewObject *dvo = NULL;
            CHECK(IDispatch_QueryInterface(docd, &IID_IViewObject, (void **)&dvo) == S_OK && dvo, "QI doc IViewObject");
            if (dvo) {
                CHECK(IViewObject_Draw(dvo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == S_OK, "doc Draw(CONTENT)");
                CHECK(IViewObject_Draw(dvo, DVASPECT_DOCPRINT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == S_OK, "doc Draw(DOCPRINT)");
                CHECK(IViewObject_Draw(dvo, DVASPECT_THUMBNAIL, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == (HRESULT)0x8004006Bu,
                      "W11-19: doc Draw(THUMBNAIL) == DV_E_DVASPECT 0x8004006B");
                CHECK(IViewObject_Draw(dvo, DVASPECT_ICON, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == E_FAIL,
                      "W11-19: doc Draw(ICON) == E_FAIL 0x80004005");
                CHECK(IViewObject_Draw(dvo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, NULL, &rc, NULL, NULL, 0) == (HRESULT)0x80070006u,
                      "W11-19: doc Draw(null DC) == E_HANDLE 0x80070006");
                CHECK(IViewObject_Draw(dvo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, NULL, NULL, NULL, 0) == S_OK,
                      "W11-19: doc Draw(null bounds) == S_OK");
                IViewObject_Release(dvo);
            }
            /* Document Save on empty doc -> 181-byte HTML 4.0 skeleton; after Load raw bytes -> exact unchanged bytes */
            char sbuf[512];
            ULONG dn = stream_save_len((IUnknown *)docd, S_OK, sbuf, sizeof sbuf);
            CHECK(dn == 181, "W11-19: empty doc Save wrote %lu bytes, want 181", dn);

            static const char raw_gbk[] = "<html><head><meta charset=gbk></head><body>\xC4\xE3\xBA\xC3</body></html>";
            IPersistStreamInit *dps = NULL;
            IStream *istm = NULL;
            if (IDispatch_QueryInterface(docd, &IID_IPersistStreamInit, (void **)&dps) == S_OK && dps) {
                CreateStreamOnHGlobal(NULL, TRUE, &istm);
                IStream_Write(istm, raw_gbk, sizeof raw_gbk - 1, NULL);
                IStream_Seek(istm, (LARGE_INTEGER){ .QuadPart = 0 }, STREAM_SEEK_SET, NULL);
                CHECK(IPersistStreamInit_Load(dps, istm) == S_OK, "doc Load raw_gbk");
                IStream_Release(istm);
                IPersistStreamInit_Release(dps);
                memset(sbuf, 0, sizeof sbuf);
                dn = stream_save_len((IUnknown *)docd, S_OK, sbuf, sizeof sbuf);
                CHECK(dn == sizeof raw_gbk - 1 && memcmp(sbuf, raw_gbk, dn) == 0,
                      "W11-19: doc Save preserves loaded raw bytes unchanged (len=%lu want=%lu)", dn, (unsigned long)(sizeof raw_gbk - 1));
            }
            IDispatch_Release(docd);
        }
        SelectObject(dc, old); DeleteObject(bmp); DeleteDC(dc);

        /* W11-19: javascript:void(0) stays at about:blank with ReadyState == READYSTATE_LOADING (1) */
        BSTR bVoid = SysAllocString(L"javascript:void(0)");
        CHECK(IWebBrowser2_Navigate(wb, bVoid, NULL, NULL, NULL, NULL) == S_OK, "Navigate javascript:void(0)");
        SysFreeString(bVoid);
        for (int i = 0; i < 25; i++) {
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
            Sleep(2);
        }
        BSTR loc = NULL;
        READYSTATE rs = READYSTATE_UNINITIALIZED;
        IWebBrowser2_get_LocationURL(wb, &loc);
        IWebBrowser2_get_ReadyState(wb, &rs);
        CHECK(loc && wcscmp(loc, L"about:blank") == 0, "W11-19: javascript:void(0) LocationURL='%ls' want about:blank", loc ? loc : L"(null)");
        CHECK(rs == READYSTATE_LOADING, "W11-19: javascript:void(0) ReadyState=%d want 1 (READYSTATE_LOADING)", (int)rs);
        if (loc) SysFreeString(loc);
    }

    /* 2c. W1: Async HTTP navigation MUST NOT freeze the window thread! */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa = { 0 };
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = sizeof sa;
        if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 &&
            listen(ls, 4) == 0 && getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
            unsigned short port = ntohs(sa.sin_port);
            SlowHttpSrv srv = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
            HANDLE sth = CreateThread(NULL, 0, slow_http_srv, &srv, 0, NULL);

            WCHAR url[128];
            swprintf(url, 128, L"http://127.0.0.1:%u/slow.html", port);
            LONG base_done = g_doc_complete;
            BSTR bUrl = SysAllocString(url);
            CHECK(IWebBrowser2_Navigate(wb, bUrl, NULL, NULL, NULL, NULL) == S_OK, "Navigate slow HTTP");
            SysFreeString(bUrl);

            /* Pump until server accepts the request AND UI thread receives WM_APP+42 while response is STILL held! */
            g_ui_ping_got = 0;
            DWORD t0 = GetTickCount();
            pump_until(pred_ui_ping, NULL, 900);
            DWORD dt = GetTickCount() - t0;
            CHECK(WaitForSingleObject(srv.ev_accepted, 0) == WAIT_OBJECT_0, "slow HTTP server accepted request");
            CHECK(g_ui_ping_got == 1 && dt < 900, "W1: UI thread froze during HTTP fetch (ping=%ld dt=%lu ms)", g_ui_ping_got, dt);

            /* Now release the HTTP response and verify DocumentComplete arrives on UI thread */
            SetEvent(srv.ev_release);
            LONG want_next = base_done + 1;
            pump_until(pred_doc_done, &want_next, 1500);
            CHECK(g_doc_complete >= want_next, "W1: async HTTP DocumentComplete arrived");
            BSTR title = NULL;
            IWebBrowser2_get_LocationName(wb, &title);
            CHECK(title && wcscmp(title, L"AsyncOK") == 0, "W1: async HTTP LocationName='%ls' want 'AsyncOK'", title ? title : L"(null)");
            if (title) SysFreeString(title);

            /* Also verify Stop() cancels an in-flight slow fetch cleanly */
            ResetEvent(srv.ev_accepted);
            ResetEvent(srv.ev_release);
            base_done = g_doc_complete;
            swprintf(url, 128, L"http://127.0.0.1:%u/cancel.html", port);
            bUrl = SysAllocString(url);
            CHECK(IWebBrowser2_Navigate(wb, bUrl, NULL, NULL, NULL, NULL) == S_OK, "Navigate cancel HTTP");
            SysFreeString(bUrl);
            pump_until(pred_ev_set, srv.ev_accepted, 1500);
            CHECK(IWebBrowser2_Stop(wb) == S_OK, "Stop() during in-flight fetch");
            SetEvent(srv.ev_release);
            for (int i = 0; i < 20; i++) {
                MSG m;
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
                Sleep(3);
            }
            CHECK(g_doc_complete == base_done, "W1: cancelled fetch must not fire stale DocumentComplete");

            /* Review #480 #2: non-fetch navigation (about:blank) must also cancel an in-flight HTTP fetch promptly */
            ResetEvent(srv.ev_accepted);
            ResetEvent(srv.ev_release);
            ResetEvent(srv.ev_closed);
            swprintf(url, 128, L"http://127.0.0.1:%u/cancel_blank.html", port);
            bUrl = SysAllocString(url);
            CHECK(IWebBrowser2_Navigate(wb, bUrl, NULL, NULL, NULL, NULL) == S_OK, "Navigate cancel_blank HTTP");
            SysFreeString(bUrl);
            pump_until(pred_ev_set, srv.ev_accepted, 1500);
            CHECK(WaitForSingleObject(srv.ev_accepted, 0) == WAIT_OBJECT_0, "cancel_blank accepted");
            bBlank = SysAllocString(L"about:blank");
            CHECK(IWebBrowser2_Navigate(wb, bBlank, NULL, NULL, NULL, NULL) == S_OK, "Navigate about:blank to cancel fetch");
            SysFreeString(bBlank);
            pump_until(pred_ev_set, srv.ev_closed, 500);
            CHECK(WaitForSingleObject(srv.ev_closed, 0) == WAIT_OBJECT_0,
                  "W1 review #2: about:blank navigation did not cancel in-flight HTTP fetch");
            SetEvent(srv.ev_release);

            InterlockedExchange(&srv.stop, 1);
            closesocket(ls);
            if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
            CloseHandle(srv.ev_accepted);
            CloseHandle(srv.ev_release);
            CloseHandle(srv.ev_closed);
        } else if (ls != INVALID_SOCKET) {
            closesocket(ls);
        }
        WSACleanup();
    }

    if (cp && cookie) IConnectionPoint_Unadvise(cp, cookie);
    if (cp) IConnectionPoint_Release(cp);
    if (cpc) IConnectionPointContainer_Release(cpc);
    if (oo) { IOleObject_Close(oo, OLECLOSE_NOSAVE); IOleObject_SetClientSite(oo, NULL); IOleObject_Release(oo); }
    IWebBrowser2_Release(wb);
    DestroyWindow(g_wb_host);
    g_wb_host = NULL;
}

/* ================================================================== 3. SCX-1 + SCY-2 + LEAK-2 */

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
static const GUID kIID_IEventTarget   = { 0x305104b9, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };

typedef struct IEventTarget_t IEventTarget_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEventTarget_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEventTarget_t *);
    ULONG   (WINAPI *Release)(IEventTarget_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IEventTarget_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IEventTarget_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IEventTarget_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IEventTarget_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addEventListener)(IEventTarget_t *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *removeEventListener)(IEventTarget_t *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *dispatchEvent)(IEventTarget_t *, IDispatch *, VARIANT_BOOL *);
} IEventTargetVtbl_t;
struct IEventTarget_t { const IEventTargetVtbl_t *lpVtbl; };

typedef struct {
    IDispatch iface;
    LONG refs;
    LONG calls;
    LONG addrefs;
} ProgHandler;

static HRESULT WINAPI ph_QI(IDispatch *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        i->lpVtbl->AddRef(i);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ph_AddRef(IDispatch *i)
{
    ProgHandler *ph = (ProgHandler *)i;
    InterlockedIncrement(&ph->addrefs);
    return (ULONG)InterlockedIncrement(&ph->refs);
}
static ULONG WINAPI ph_Release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((ProgHandler *)i)->refs); }
static HRESULT WINAPI ph_GTIC(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI ph_GTI(IDispatch *i, UINT a, LCID b, ITypeInfo **c) { (void)i; (void)a; (void)b; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ph_GID(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI ph_Inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (vr) VariantInit(vr);
    InterlockedIncrement(&((ProgHandler *)i)->calls);
    return S_OK;
}
static IDispatchVtbl g_ph_vtbl = { ph_QI, ph_AddRef, ph_Release, ph_GTIC, ph_GTI, ph_GID, ph_Inv };

static IHTMLDocument3 *load_html_doc(const char *html)
{
    IPersistStreamInit *ps = NULL;
    IStream *stm = NULL;
    IHTMLDocument3 *doc = NULL;
    MSG m;
    LARGE_INTEGER zero = { .QuadPart = 0 };
    if (CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&ps) != S_OK || !ps)
        return NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    IStream_Write(stm, html, (ULONG)strlen(html), NULL);
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    if (IPersistStreamInit_Load(ps, stm) == S_OK) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        IPersistStreamInit_QueryInterface(ps, &IID_IHTMLDocument3, (void **)&doc);
    }
    IStream_Release(stm);
    IPersistStreamInit_Release(ps);
    return doc;
}

static IHTMLElement *get_el(IHTMLDocument3 *doc, const WCHAR *id)
{
    IHTMLElement *el = NULL;
    BSTR b = SysAllocString(id);
    IHTMLDocument3_getElementById(doc, b, &el);
    SysFreeString(b);
    return el;
}

static void check_class(IHTMLElement *el, const WCHAR *want, const char *label)
{
    BSTR b = NULL;
    HRESULT hr = IHTMLElement_get_className(el, &b);
    CHECK(hr == S_OK && wcscmp(b ? b : L"", want) == 0, "%s: className='%ls' want='%ls' hr=%08lx",
          label, b ? b : L"", want, (unsigned long)hr);
    if (b) SysFreeString(b);
}

static size_t mem_private(void)
{
    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(&pmc, 0, sizeof pmc);
    pmc.cb = sizeof pmc;
    return GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc) ? pmc.PrivateUsage : 0;
}

static void test_mshtml_script_events_and_program_handlers(void)
{
    /* 3a. SCX-1: script el.onclick, typeof el.onclick, el.attachEvent, el.addEventListener, IElementTraversal */
    {
        static const char html[] =
            "<!DOCTYPE html><html><body>"
            "<div id=\"box\"><span id=\"s1\">a</span><span id=\"s2\">b</span></div>"
            "<div id=\"out\"></div>"
            "<script>"
            "var box = document.getElementById('box');"
            "var out = document.getElementById('out');"
            "var t0 = typeof box.onclick;"
            "var isNull0 = (box.onclick === null);"
            "var log = '';"
            "box.onclick = function() { log += 'O'; out.className = log; };"
            "var t1 = typeof box.onclick;"
            "function hAtt() { log += 'A'; out.className = log; }"
            "function hLis() { log += 'L'; out.className = log; }"
            "var aOk = box.attachEvent('onclick', hAtt);"
            "box.addEventListener('click', hLis, false);"
            "var trav = box.firstElementChild.id + ',' + box.lastElementChild.id + ',' + "
            "  box.firstElementChild.nextElementSibling.id + ',' + box.lastElementChild.previousElementSibling.id + ',' + box.childElementCount;"
            "box.className = t0 + '|' + isNull0 + '|' + t1 + '|' + aOk + '|' + trav;"
            "</script></body></html>";
        IHTMLDocument3 *doc = load_html_doc(html);
        CHECK(doc != NULL, "SCX-1 load_html_doc");
        if (doc) {
            IHTMLElement *box = get_el(doc, L"box");
            IHTMLElement *out = get_el(doc, L"out");
            CHECK(box && out, "SCX-1 get_el");
            if (box && out) {
                check_class(box, L"object|true|function|true|s1,s2,s2,s1,2", "SCX-1 typeof/attachEvent/traversal");
                CHECK(IHTMLElement_click(box) == S_OK, "SCX-1 click");
                /* All 3 script handlers (onclick + attachEvent + addEventListener) must have run! */
                BSTR cls = NULL;
                IHTMLElement_get_className(out, &cls);
                CHECK(cls && wcschr(cls, L'O') && wcschr(cls, L'A') && wcschr(cls, L'L'),
                      "SCX-1 click handlers ran: got '%ls' want O, A, L", cls ? cls : L"");
                if (cls) SysFreeString(cls);
                IHTMLElement_Release(box);
                IHTMLElement_Release(out);
            }
            IHTMLDocument3_Release(doc);
        }
    }

    /* 3b. SCY-2: page with <script> drops ONLY script handlers/cycles, NEVER program handlers/expandos! */
    {
        static const char html[] =
            "<!DOCTYPE html><html><body>"
            "<div id=\"a\">one</div><div id=\"b\">two</div>"
            "<script>"
            "var a = document.getElementById('a'), b = document.getElementById('b');"
            "a.onclick = function() { a.className = 'script_hit'; };"
            "a.sc_obj = { me: a }; a.self_el = a; a.num = 42;"
            "b.other = a; a.other = b;"
            "</script></body></html>";
        IHTMLDocument3 *doc = load_html_doc(html);
        CHECK(doc != NULL, "SCY-2 load_html_doc");
        if (doc) {
            IHTMLElement *a = get_el(doc, L"a");
            IHTMLElement *b = get_el(doc, L"b");
            ProgHandler ph_on  = { { &g_ph_vtbl }, 1, 0, 0 };
            ProgHandler ph_att = { { &g_ph_vtbl }, 1, 0, 0 };
            ProgHandler ph_lis = { { &g_ph_vtbl }, 1, 0, 0 };
            ProgHandler ph_exp = { { &g_ph_vtbl }, 1, 0, 0 };

            /* Attach program handlers on a (attachEvent + addEventListener + IDispatchEx expando) and b (put_onclick + attachEvent) */
            IHTMLElement2 *a2 = NULL, *b2 = NULL;
            IEventTarget_t *aet = NULL;
            IDispatchEx *adex = NULL;
            IHTMLElement_QueryInterface(a, &IID_IHTMLElement2, (void **)&a2);
            IHTMLElement_QueryInterface(b, &IID_IHTMLElement2, (void **)&b2);
            IHTMLElement_QueryInterface(a, &kIID_IEventTarget, (void **)&aet);
            IHTMLElement_QueryInterface(a, &IID_IDispatchEx, (void **)&adex);

            BSTR bOnClick = SysAllocString(L"onclick");
            BSTR bClick   = SysAllocString(L"click");
            VARIANT_BOOL vb = VARIANT_FALSE;
            if (a2) CHECK(IHTMLElement2_attachEvent(a2, bOnClick, &ph_att.iface, &vb) == S_OK && vb == VARIANT_TRUE, "a attachEvent prog");
            if (aet) CHECK(aet->lpVtbl->addEventListener(aet, bClick, &ph_lis.iface, VARIANT_FALSE) == S_OK, "a addEventListener prog");

            VARIANT vOn;
            VariantInit(&vOn);
            V_VT(&vOn) = VT_DISPATCH;
            V_DISPATCH(&vOn) = &ph_on.iface;
            CHECK(IHTMLElement_put_onclick(b, vOn) == S_OK, "b put_onclick prog");
            if (b2) CHECK(IHTMLElement2_attachEvent(b2, bOnClick, &ph_on.iface, &vb) == S_OK && vb == VARIANT_TRUE, "b attachEvent prog");

            /* Store program IDispatch object as expando on a via IDispatchEx */
            if (adex) {
                BSTR bProp = SysAllocString(L"progObj");
                DISPID pid = -1;
                CHECK(IDispatchEx_GetDispID(adex, bProp, fdexNameEnsure, &pid) == S_OK, "GetDispID progObj");
                DISPID putid = DISPID_PROPERTYPUT;
                VARIANT vExp;
                VariantInit(&vExp);
                V_VT(&vExp) = VT_DISPATCH;
                V_DISPATCH(&vExp) = &ph_exp.iface;
                DISPPARAMS dp = { &vExp, &putid, 1, 1 };
                CHECK(IDispatchEx_InvokeEx(adex, pid, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK, "InvokeEx put progObj");
                SysFreeString(bProp);
            }

            /* Sanity before release: script onclick runs on a, program handlers run on a & b */
            IHTMLElement_click(a);
            check_class(a, L"script_hit", "before release script onclick");
            CHECK(ph_att.calls == 1 && ph_lis.calls == 1, "before release a prog calls=%ld/%ld", ph_att.calls, ph_lis.calls);
            IHTMLElement_click(b);
            CHECK(ph_on.calls == 2, "before release b prog calls=%ld want 2", ph_on.calls);

            /* Reset className and release the document while holding elements a & b */
            BSTR bClean = SysAllocString(L"clean");
            IHTMLElement_put_className(a, bClean);
            SysFreeString(bClean);
            LONG ar_att_before = ph_att.addrefs, ar_lis_before = ph_lis.addrefs;
            IHTMLDocument3_Release(doc);
            /* Review #480 #1: teardown must copy ComBox without calling guest AddRef() under EventTargetStore::mu_ */
            CHECK(ph_att.addrefs == ar_att_before && ph_lis.addrefs == ar_lis_before,
                  "SCY-2 review #1: teardown called guest AddRef() (%ld->%ld, %ld->%ld)",
                  ar_att_before, ph_att.addrefs, ar_lis_before, ph_lis.addrefs);

            /* After document release:
             * - script onclick on a MUST be dropped (class stays "clean")
             * - program handlers on a (attachEvent + addEventListener) and b (put_onclick + attachEvent) MUST STILL FIRE!
             * - program expando progObj on a MUST STILL BE PRESENT!
             * - script expando sc_obj / self_el on a MUST be dropped, primitive num=42 kept! */
            IHTMLElement_click(a);
            check_class(a, L"clean", "SCY-2/LEAK-2 script onclick dropped after doc release");
            CHECK(ph_att.calls == 2, "SCY-2: program attachEvent dropped! calls=%ld want 2", ph_att.calls);
            CHECK(ph_lis.calls == 2, "SCY-2: program addEventListener dropped! calls=%ld want 2", ph_lis.calls);

            IHTMLElement_click(b);
            CHECK(ph_on.calls == 4, "SCY-2: program put_onclick+attachEvent dropped! calls=%ld want 4", ph_on.calls);

            if (adex) {
                BSTR bProp = SysAllocString(L"progObj");
                DISPID pid = -1;
                VARIANT vr;
                VariantInit(&vr);
                DISPPARAMS empty = { NULL, NULL, 0, 0 };
                CHECK(IDispatchEx_GetDispID(adex, bProp, 0, &pid) == S_OK &&
                      IDispatchEx_InvokeEx(adex, pid, 0, DISPATCH_PROPERTYGET, &empty, &vr, NULL, NULL) == S_OK &&
                      V_VT(&vr) == VT_DISPATCH && V_DISPATCH(&vr) == &ph_exp.iface,
                      "SCY-2: program IDispatchEx expando was dropped! vt=%d", V_VT(&vr));
                VariantClear(&vr);
                SysFreeString(bProp);

                BSTR bNum = SysAllocString(L"num");
                VariantInit(&vr);
                CHECK(IHTMLElement_getAttribute(a, bNum, 0, &vr) == S_OK && V_VT(&vr) == VT_I4 && V_I4(&vr) == 42,
                      "SCY-2: primitive expando preserved");
                VariantClear(&vr);
                SysFreeString(bNum);
            }

            SysFreeString(bOnClick);
            SysFreeString(bClick);
            if (adex) IDispatchEx_Release(adex);
            if (aet) aet->lpVtbl->Release(aet);
            if (a2) IHTMLElement2_Release(a2);
            if (b2) IHTMLElement2_Release(b2);
            IHTMLElement_Release(a);
            IHTMLElement_Release(b);
            CHECK(ph_on.refs == 1 && ph_att.refs == 1 && ph_lis.refs == 1 && ph_exp.refs == 1,
                  "SCY-2: program object ref leak (%ld,%ld,%ld,%ld)", ph_on.refs, ph_att.refs, ph_lis.refs, ph_exp.refs);
        }
    }

    /* 3c. LEAK-2: 120 pages with element <-> script closure cycles must not leak */
    {
        static const char leak_html[] =
            "<html><body><div id=\"a\">one</div><script>"
            "var e = document.getElementById('a');"
            "e.onclick = function() { e.className = 'x'; };"
            "e.y = { me: e }; e.self = e;"
            "</script></body></html>";
        size_t base_mem = 0;
        for (int i = 0; i < 120; i++) {
            if (i == 20) base_mem = mem_private();
            IHTMLDocument3 *d = load_html_doc(leak_html);
            if (d) IHTMLDocument3_Release(d);
        }
        size_t delta = mem_private() - base_mem;
        CHECK((SSIZE_T)delta < (1 << 20), "LEAK-2: 100 script-closure documents leaked %ld KB", (long)((SSIZE_T)delta / 1024));
    }
}

/* ================================================================== 4. TDA-2 + STL-5 (GameStatistics) */

static const GUID kCLSID_GameStatistics    = { 0xDBC85A2C, 0xC0DC, 0x4961, { 0xB6,0xE2,0xD2,0x8B,0x62,0xC1,0x1A,0xD4 } };
static const GUID kIID_IGameStatisticsMgr  = { 0xAFF3EA11, 0xE70E, 0x407D, { 0x95,0xDD,0x35,0xE6,0x12,0xC4,0x1C,0xE2 } };

typedef struct IGameStats_t IGameStats_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IGameStats_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IGameStats_t *);
    ULONG   (WINAPI *Release)(IGameStats_t *);
    HRESULT (WINAPI *GetMaxCategoryLength)(IGameStats_t *, UINT *);
    HRESULT (WINAPI *GetMaxNameLength)(IGameStats_t *, UINT *);
    HRESULT (WINAPI *GetMaxValueLength)(IGameStats_t *, UINT *);
    HRESULT (WINAPI *GetMaxCategories)(IGameStats_t *, WORD *);
    HRESULT (WINAPI *GetMaxStatsPerCategory)(IGameStats_t *, WORD *);
    HRESULT (WINAPI *SetCategoryTitle)(IGameStats_t *, WORD, const WCHAR *);
    HRESULT (WINAPI *GetCategoryTitle)(IGameStats_t *, WORD, WCHAR **);
    HRESULT (WINAPI *GetStatistic)(IGameStats_t *, WORD, WORD, WCHAR **, WCHAR **);
    HRESULT (WINAPI *SetStatistic)(IGameStats_t *, WORD, WORD, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *Save)(IGameStats_t *, BOOL);
    HRESULT (WINAPI *SetLastPlayedCategory)(IGameStats_t *, UINT);
    HRESULT (WINAPI *GetLastPlayedCategory)(IGameStats_t *, UINT *);
} IGameStatsVtbl_t;
struct IGameStats_t { const IGameStatsVtbl_t *lpVtbl; };

typedef struct IGameStatsMgr_t IGameStatsMgr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IGameStatsMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IGameStatsMgr_t *);
    ULONG   (WINAPI *Release)(IGameStatsMgr_t *);
    HRESULT (WINAPI *GetGameStatistics)(IGameStatsMgr_t *, const WCHAR *, DWORD, DWORD *, IGameStats_t **);
    HRESULT (WINAPI *RemoveGameStatistics)(IGameStatsMgr_t *, const WCHAR *);
} IGameStatsMgrVtbl_t;
struct IGameStatsMgr_t { const IGameStatsMgrVtbl_t *lpVtbl; };

static void test_gamestats_reload_child(const WCHAR *gdf_path)
{
    IGameStatsMgr_t *mgr = NULL;
    CHECK(CoCreateInstance(&kCLSID_GameStatistics, NULL, CLSCTX_INPROC_SERVER, &kIID_IGameStatisticsMgr, (void **)&mgr) == S_OK && mgr,
          "child CoCreateInstance GameStatistics");
    if (!mgr) return;
    IGameStats_t *st = NULL;
    DWORD open_res = 99;
    HRESULT hr = mgr->lpVtbl->GetGameStatistics(mgr, gdf_path, 1 /* OPENONLY */, &open_res, &st);
    CHECK(hr == S_OK && st != NULL && open_res == 1 /* OPENED */, "TDA-2: child OPENONLY reload hr=%08lx res=%lu", (unsigned long)hr, open_res);
    if (st) {
        WCHAR *title = NULL, *nm = NULL, *vl = NULL;
        UINT lp = 99;
        CHECK(st->lpVtbl->GetCategoryTitle(st, 0, &title) == S_OK && title && wcscmp(title, L"Campaign") == 0,
              "child reloaded title='%ls'", title ? title : L"(null)");
        CHECK(st->lpVtbl->GetStatistic(st, 0, 1, &nm, &vl) == S_OK && nm && vl &&
              wcscmp(nm, L"Score") == 0 && wcscmp(vl, L"9001") == 0,
              "child reloaded stat(0,1)='%ls'='%ls'", nm ? nm : L"", vl ? vl : L"");
        if (title) CoTaskMemFree(title);
        if (nm) CoTaskMemFree(nm);
        if (vl) CoTaskMemFree(vl);
        nm = vl = NULL;
        CHECK(st->lpVtbl->GetStatistic(st, 0, 2, &nm, &vl) == S_OK && nm && vl &&
              wcscmp(nm, L"A&B<\"C\">") == 0 && wcscmp(vl, L"x'y&z") == 0,
              "child reloaded XML-escaped stat(0,2)='%ls'='%ls'", nm ? nm : L"", vl ? vl : L"");
        if (nm) CoTaskMemFree(nm);
        if (vl) CoTaskMemFree(vl);
        CHECK(st->lpVtbl->GetLastPlayedCategory(st, &lp) == S_OK && lp == 2, "child reloaded last_played=%u", lp);
        st->lpVtbl->Release(st);
    }
    mgr->lpVtbl->Release(mgr);
}

static void test_gamestats_save_and_reload(void)
{
    WCHAR self_path[MAX_PATH], tmp_dir[MAX_PATH], gdf_path[MAX_PATH], local_app[MAX_PATH], stats_file[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(gdf_path, MAX_PATH, L"%lsgdf_test_1440_%lu.exe", tmp_dir, GetCurrentProcessId());
    CHECK(CopyFileW(self_path, gdf_path, FALSE), "copy self for GDF resource");

    static const char gdf_xml[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<GameDefinitionFile><GameDefinition gameID=\"{12345678-1234-5678-9ABC-DEF012345678}\"/></GameDefinitionFile>";
    HANDLE hu = BeginUpdateResourceW(gdf_path, FALSE);
    CHECK(hu != NULL, "BeginUpdateResourceW");
    if (hu) {
        CHECK(UpdateResourceW(hu, L"DATA", L"__GDF_XML", 0, (void *)gdf_xml, (DWORD)strlen(gdf_xml)), "UpdateResourceW __GDF_XML");
        CHECK(EndUpdateResourceW(hu, FALSE), "EndUpdateResourceW");
    }

    CHECK(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, local_app) == S_OK, "SHGetFolderPathW LOCAL_APPDATA");
    swprintf(stats_file, MAX_PATH,
             L"%ls\\Microsoft\\Windows\\GameExplorer\\GameStatistics\\{12345678-1234-5678-9ABC-DEF012345678}\\{12345678-1234-5678-9ABC-DEF012345678}.gamestats",
             local_app);
    SetFileAttributesW(stats_file, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(stats_file);

    IGameStatsMgr_t *mgr = NULL;
    CHECK(CoCreateInstance(&kCLSID_GameStatistics, NULL, CLSCTX_INPROC_SERVER, &kIID_IGameStatisticsMgr, (void **)&mgr) == S_OK && mgr,
          "CoCreateInstance GameStatistics");
    if (mgr) {
        IGameStats_t *st = NULL;
        DWORD open_res = 99;
        CHECK(mgr->lpVtbl->GetGameStatistics(mgr, gdf_path, 0 /* OPENORCREATE */, &open_res, &st) == S_OK && st && open_res == 0,
              "GetGameStatistics OPENORCREATE");
        if (st) {
            CHECK(st->lpVtbl->SetCategoryTitle(st, 0, L"Campaign") == S_OK, "SetCategoryTitle");
            CHECK(st->lpVtbl->SetStatistic(st, 0, 1, L"Score", L"9001") == S_OK, "SetStatistic Score");
            CHECK(st->lpVtbl->SetStatistic(st, 0, 2, L"A&B<\"C\">", L"x'y&z") == S_OK, "SetStatistic XML chars");
            CHECK(st->lpVtbl->SetLastPlayedCategory(st, 2) == S_OK, "SetLastPlayedCategory");
            CHECK(st->lpVtbl->Save(st, FALSE) == S_OK, "IGameStatistics::Save");

            /* TDA-2 / STL-5: .gamestats file MUST be non-empty and contain serialized stats! */
            HANDLE hf = CreateFileW(stats_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "stats_file exists");
            DWORD fsz = 0, rd = 0;
            char fbuf[4096];
            if (hf != INVALID_HANDLE_VALUE) {
                fsz = GetFileSize(hf, NULL);
                if (fsz > 0 && fsz < sizeof fbuf) ReadFile(hf, fbuf, fsz, &rd, NULL);
                fbuf[rd] = 0;
                CloseHandle(hf);
            }
            CHECK(fsz > 20 && strstr(fbuf, "Campaign") && strstr(fbuf, "9001"),
                  "TDA-2/STL-5: .gamestats was empty or missing stats (size=%lu)", fsz);

            /* Verify read-only file fails Save WITHOUT truncating/destroying existing stats! */
            CHECK(SetFileAttributesW(stats_file, FILE_ATTRIBUTE_READONLY), "set stats_file readonly");
            CHECK(st->lpVtbl->SetStatistic(st, 0, 1, L"Score", L"1") == S_OK, "update Score before failed Save");
            HRESULT ro_hr = st->lpVtbl->Save(st, FALSE);
            CHECK(FAILED(ro_hr), "TDA-2/STL-5: Save to read-only file must fail, got %08lx", (unsigned long)ro_hr);
            SetFileAttributesW(stats_file, FILE_ATTRIBUTE_NORMAL);

            hf = CreateFileW(stats_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD fsz2 = GetFileSize(hf, NULL);
                char fbuf2[4096];
                DWORD rd2 = 0;
                if (fsz2 > 0 && fsz2 < sizeof fbuf2) ReadFile(hf, fbuf2, fsz2, &rd2, NULL);
                fbuf2[rd2] = 0;
                CloseHandle(hf);
                CHECK(fsz2 == fsz && memcmp(fbuf2, fbuf, fsz) == 0,
                      "TDA-2/STL-5: failed Save corrupted existing .gamestats (%lu vs %lu)", fsz2, fsz);
            }
            st->lpVtbl->Release(st);

            /* Spawn child process to prove cross-process reload from disk with OPENONLY */
            WCHAR cmd[MAX_PATH * 2 + 64];
            swprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" stats_reload \"%ls\"", self_path, gdf_path);
            STARTUPINFOW si = { sizeof si };
            PROCESS_INFORMATION pi = { 0 };
            CHECK(CreateProcessW(self_path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn stats_reload child");
            if (pi.hProcess) {
                CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "stats_reload child finished");
                DWORD rc = 99;
                GetExitCodeProcess(pi.hProcess, &rc);
                CHECK(rc == 0, "stats_reload child exit code %lu", rc);
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
            }
        }
        mgr->lpVtbl->RemoveGameStatistics(mgr, gdf_path);
        mgr->lpVtbl->Release(mgr);
    }
    SetFileAttributesW(stats_file, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(stats_file);
    DeleteFileW(gdf_path);
}

/* ================================================================== 5. PSTR-1 (CP932 URL) */

#define HYO "\x95\x5C"   /* Shift-JIS U+8868 (trail byte 0x5C = '\') */
#define JI  "\x8E\xA6"

static void test_shlwapi_url_cp932(void)
{
    CHECK(GetACP() == 932, "PSTR-1 test requires CP932 (GetACP=%u)", GetACP());
    char out[256];
    DWORD n;

    n = sizeof out;
    CHECK(UrlCanonicalizeA("file:///C:/" HYO "/x", out, &n, 0) == S_OK &&
          strcmp(out, "file:///C:/" HYO "/x") == 0 && n == strlen(out),
          "PSTR-1 UrlCanonicalizeA HYO: got '%s' (len=%lu)", out, n);

    n = sizeof out;
    CHECK(UrlCanonicalizeA("file:///C:/" HYO "/../" JI HYO "/x", out, &n, 0) == S_OK &&
          strcmp(out, "file:///C:/" JI HYO "/x") == 0 && n == strlen(out),
          "PSTR-1 UrlCanonicalizeA dotdot HYO: got '%s' (len=%lu)", out, n);

    n = sizeof out;
    CHECK(UrlCanonicalizeA("file:///C:/" HYO "/x", out, &n, URL_FILE_USE_PATHURL) == S_OK &&
          strcmp(out, "file://C:\\" HYO "\\x") == 0 && n == strlen(out),
          "PSTR-1 UrlCanonicalizeA PATHURL HYO: got '%s' (len=%lu)", out, n);

    n = sizeof out;
    CHECK(UrlCombineA("file:///C:/" HYO "/a.html", "b.html", out, &n, 0) == S_OK &&
          strcmp(out, "file:///C:/" HYO "/b.html") == 0 && n == strlen(out),
          "PSTR-1 UrlCombineA HYO: got '%s' (len=%lu)", out, n);

    n = sizeof out;
    CHECK(UrlCombineA("file:///C:/" HYO "/dir/", "../" HYO "/x", out, &n, 0) == S_OK &&
          strcmp(out, "file:///C:/" HYO "/" HYO "/x") == 0 && n == strlen(out),
          "PSTR-1 UrlCombineA dotdot HYO: got '%s' (len=%lu)", out, n);

    /* Exact ANSI byte-length sizing on UrlCombineA (must count 2-byte CP932 chars as 2 bytes, not 1 WCHAR!) */
    const char *want = "file:///C:/" HYO "/b.html";
    DWORD want_len = (DWORD)strlen(want);
    n = 0;
    CHECK(UrlCombineA("file:///C:/" HYO "/a.html", "b.html", NULL, &n, 0) == E_POINTER && n == want_len + 1,
          "PSTR-1 UrlCombineA size query NULL: n=%lu want=%lu", n, want_len + 1);
    memset(out, 'Z', sizeof out);
    n = want_len; /* 1 byte too small for NUL */
    CHECK(UrlCombineA("file:///C:/" HYO "/a.html", "b.html", out, &n, 0) == E_POINTER &&
          n == want_len + 1 && out[0] == 'Z' && out[want_len] == 'Z',
          "PSTR-1 UrlCombineA exact-too-small buffer overflow check: n=%lu want=%lu", n, want_len + 1);
    n = want_len + 1;
    CHECK(UrlCombineA("file:///C:/" HYO "/a.html", "b.html", out, &n, 0) == S_OK &&
          n == want_len && strcmp(out, want) == 0,
          "PSTR-1 UrlCombineA exact-fit: n=%lu want=%lu", n, want_len);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (strcmp(mode, "stats_reload") == 0 && argc > 2) {
        WCHAR gdf[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, gdf, MAX_PATH);
        test_gamestats_reload_child(gdf);
        CoUninitialize();
        return g_fail != 0;
    }
    if (strcmp(mode, "all") == 0 || strcmp(mode, "mfplat") == 0) test_mfplat_track_race();
    if (strcmp(mode, "all") == 0 || strcmp(mode, "web") == 0)    test_webbrowser_async_and_codes();
    if (strcmp(mode, "all") == 0 || strcmp(mode, "mshtml") == 0) test_mshtml_script_events_and_program_handlers();
    if (strcmp(mode, "all") == 0 || strcmp(mode, "stats") == 0)  test_gamestats_save_and_reload();
    if (strcmp(mode, "cp932") == 0)                              test_shlwapi_url_cp932();
    CoUninitialize();
    if (!g_fail) printf("TEST_LAUNCHER_WEB_MF_1440 %s OK\n", mode);
    else fprintf(stderr, "TEST_LAUNCHER_WEB_MF_1440 %s FAILED (%d)\n", mode, g_fail);
    return g_fail != 0;
}
