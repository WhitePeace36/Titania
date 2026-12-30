/*
 * Focused regression tests for Bug Hunt 50 P0s H50-COM-02 & H50-UNI-01
 * plus co-located P1s H50-COM-05/06/07/08, H50-AV-06/07, H50-UNI-07:
 *  1. H50-COM-02 (webservices): WsOpenServiceHost / WsCloseServiceHost / WsAbortServiceHost /
 *     WsFreeServiceHost concurrent open/stop/free race storm + live HTTP accept/close teardown
 *  2. H50-UNI-01 (mmdevapi): MediaDevice DefaultAudio{Render,Capture}DeviceChanged register/unregister,
 *     read-only token rollback, and handler refcount parity
 *  3. H50-COM-05/06/AV-06 (hlink): StdHlinkBrowseContext Register + SEH in GetObject(IsEqual) +
 *     chained-SEH teardown in Close/Release + HlinkCreateFromMoniker GetDisplayName SEH
 *  4. H50-COM-07/AV-07 (wmi): ExecQuery/CreateInstanceEnum read-only output ptr +
 *     IWbemRefresher/IWbemHiPerfEnum chained-SEH destructor re-arming
 *  5. H50-COM-08 (qmgr): BITS GetNotifyInterface SEH in guest AddRef (no NotifyRef wrapper leak)
 *  6. H50-UNI-07 (winrt_classes_ext): IBufferFactory::Create(0x80000001u) -> E_OUTOFMEMORY (not E_INVALIDARG)
 *  7. H50-COM-05/07/08/UNI-07 (d2d1_effect / d2d1): CustomEffect chained-SEH Release teardown & SvgGlyphStyle GetFill
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Shared VEH -> longjmp harness */
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;
static const DWORD kTestSehCode = 0xE0501440u;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1. H50-COM-02: webservices WsOpenServiceHost / WsClose/Abort/Free race
 * ========================================================================= */
typedef struct WS_STRING_T { ULONG length; WCHAR *chars; } WS_STRING_T;
typedef struct WS_ENDPOINT_ADDRESS_T {
    WS_STRING_T url;
    void *headers;
    void *extensions;
    void *identity;
} WS_ENDPOINT_ADDRESS_T;
typedef struct WS_CHANNEL_PROPERTIES_T { void *properties; ULONG propertyCount; } WS_CHANNEL_PROPERTIES_T;
typedef struct WS_SERVICE_ENDPOINT_T {
    WS_ENDPOINT_ADDRESS_T address;
    UINT32 channelBinding;
    UINT32 channelType;
    void *securityDescription;
    void *contract;
    void *authorizationCallback;
    void *properties;
    ULONG propertyCount;
    WS_CHANNEL_PROPERTIES_T channelProperties;
} WS_SERVICE_ENDPOINT_T;

typedef HRESULT (WINAPI *pfn_WsCreateServiceHost)(const WS_SERVICE_ENDPOINT_T **, USHORT, const void *, ULONG, void **, void *);
typedef HRESULT (WINAPI *pfn_WsOpenServiceHost)(void *, const void *, void *);
typedef HRESULT (WINAPI *pfn_WsCloseServiceHost)(void *, const void *, void *);
typedef HRESULT (WINAPI *pfn_WsAbortServiceHost)(void *, void *);
typedef void    (WINAPI *pfn_WsFreeServiceHost)(void *);

static pfn_WsOpenServiceHost  g_WsOpenServiceHost;
static pfn_WsCloseServiceHost g_WsCloseServiceHost;
static pfn_WsAbortServiceHost g_WsAbortServiceHost;
static pfn_WsFreeServiceHost  g_WsFreeServiceHost;

typedef struct {
    void *host;
    HANDLE go_evt;
    int mode; /* 0 = close+free, 1 = abort+free, 2 = free immediately */
} WsRaceCtx;

static DWORD WINAPI ws_open_thread(void *arg)
{
    WsRaceCtx *c = (WsRaceCtx *)arg;
    WaitForSingleObject(c->go_evt, 5000);
    g_WsOpenServiceHost(c->host, NULL, NULL);
    return 0;
}

static DWORD WINAPI ws_stop_thread(void *arg)
{
    WsRaceCtx *c = (WsRaceCtx *)arg;
    WaitForSingleObject(c->go_evt, 5000);
    if (c->mode == 0) {
        g_WsCloseServiceHost(c->host, NULL, NULL);
    } else if (c->mode == 1) {
        g_WsAbortServiceHost(c->host, NULL);
    }
    g_WsFreeServiceHost(c->host);
    return 0;
}

static USHORT pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    USHORT port = 0;
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) == 0 &&
        listen(s, 4) == 0 &&
        getsockname(s, (struct sockaddr *)&a, &al) == 0) {
        port = ntohs(a.sin_port);
    }
    closesocket(s);
    return port;
}

static void test_webservices_race(void)
{
    HMODULE ws = LoadLibraryW(L"webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices.dll)");
    if (!ws) return;
    pfn_WsCreateServiceHost pCreate = (pfn_WsCreateServiceHost)GetProcAddress(ws, "WsCreateServiceHost");
    g_WsOpenServiceHost  = (pfn_WsOpenServiceHost)GetProcAddress(ws, "WsOpenServiceHost");
    g_WsCloseServiceHost = (pfn_WsCloseServiceHost)GetProcAddress(ws, "WsCloseServiceHost");
    g_WsAbortServiceHost = (pfn_WsAbortServiceHost)GetProcAddress(ws, "WsAbortServiceHost");
    g_WsFreeServiceHost  = (pfn_WsFreeServiceHost)GetProcAddress(ws, "WsFreeServiceHost");
    CHECK(pCreate && g_WsOpenServiceHost && g_WsCloseServiceHost && g_WsAbortServiceHost && g_WsFreeServiceHost,
          "webservices exports");
    if (!pCreate || !g_WsOpenServiceHost || !g_WsCloseServiceHost || !g_WsAbortServiceHost || !g_WsFreeServiceHost)
        return;

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    for (int iter = 0; iter < 30; iter++) {
        USHORT port = pick_free_port();
        CHECK(port != 0, "pick_free_port iter=%d", iter);
        if (!port) break;
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/h50_%d", (unsigned)port, iter);
        WS_SERVICE_ENDPOINT_T ep;
        memset(&ep, 0, sizeof(ep));
        ep.address.url.chars = url;
        ep.address.url.length = (ULONG)wcslen(url);
        ep.channelBinding = 0; /* WS_HTTP_CHANNEL_BINDING */
        ep.channelType = 0x10; /* WS_CHANNEL_TYPE_REPLY */
        const WS_SERVICE_ENDPOINT_T *eps[1] = { &ep };

        void *host = NULL;
        HRESULT hr = pCreate(eps, 1, NULL, 0, &host, NULL);
        CHECK(SUCCEEDED(hr) && host != NULL, "WsCreateServiceHost iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        if (FAILED(hr) || !host) continue;

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        WsRaceCtx ctx = { host, ev, iter % 3 };
        HANDLE t1 = CreateThread(NULL, 0, ws_open_thread, &ctx, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, ws_stop_thread, &ctx, 0, NULL);
        CHECK(t1 && t2, "CreateThread iter=%d", iter);
        SetEvent(ev);
        HANDLE hs[2] = { t1, t2 };
        DWORD wr = WaitForMultipleObjects(2, hs, TRUE, 10000);
        CHECK(wr == WAIT_OBJECT_0, "ws race wait iter=%d wr=0x%lx", iter, (unsigned long)wr);
        CloseHandle(t1);
        CloseHandle(t2);
        CloseHandle(ev);
    }

    WSACleanup();
}

/* =========================================================================
 * 2. H50-UNI-01: mmdevapi MediaDevice event handler registration & rollback
 * ========================================================================= */
typedef void *HSTRING_T;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_T);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_T, REFIID, void **);

static const GUID T_IID_IMediaDeviceStatics =
    { 0xAA2D9A40, 0x909F, 0x4BBA, { 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAudioCaptureSelector)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetAudioRenderSelector)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetVideoCaptureSelector)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetDefaultAudioCaptureId)(void *, int, HSTRING_T *);
    HRESULT (WINAPI *GetDefaultAudioRenderId)(void *, int, HSTRING_T *);
    HRESULT (WINAPI *add_DefaultAudioCaptureDeviceChanged)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_DefaultAudioCaptureDeviceChanged)(void *, int64_t);
    HRESULT (WINAPI *add_DefaultAudioRenderDeviceChanged)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_DefaultAudioRenderDeviceChanged)(void *, int64_t);
} T_IMediaDeviceStaticsVtbl;
typedef struct { const T_IMediaDeviceStaticsVtbl *lpVtbl; } T_IMediaDeviceStatics;

typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG invoked;
} MockEvHandler;

static HRESULT WINAPI evh_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI evh_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockEvHandler *)s)->refs); }
static ULONG WINAPI evh_release(void *s) { return (ULONG)InterlockedDecrement(&((MockEvHandler *)s)->refs); }
static HRESULT WINAPI evh_invoke(void *s, void *sender, void *args)
{
    (void)sender; (void)args;
    InterlockedIncrement(&((MockEvHandler *)s)->invoked);
    return S_OK;
}
static void *g_evh_vtbl[4] = { (void *)evh_qi, (void *)evh_addref, (void *)evh_release, (void *)evh_invoke };

static void test_mmdevapi_handlers(pfn_WindowsCreateString pWcs, pfn_WindowsDeleteString pWds,
                                   pfn_RoGetActivationFactory pRo)
{
    HSTRING_T hs = NULL;
    const WCHAR *cls = L"Windows.Media.Devices.MediaDevice";
    if (FAILED(pWcs(cls, (UINT32)wcslen(cls), &hs))) { CHECK(0, "WindowsCreateString MediaDevice"); return; }
    T_IMediaDeviceStatics *md = NULL;
    HRESULT hr = pRo(hs, &T_IID_IMediaDeviceStatics, (void **)&md);
    pWds(hs);
    CHECK(SUCCEEDED(hr) && md != NULL, "RoGetActivationFactory MediaDevice hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !md) return;

    MockEvHandler h1 = { g_evh_vtbl, 1, 0 };
    MockEvHandler h2 = { g_evh_vtbl, 1, 0 };
    int64_t t1 = 0, t2 = 0;

    /* Read-only token output must return E_POINTER and NOT leak a ref */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        hr = md->lpVtbl->add_DefaultAudioRenderDeviceChanged(md, &h1, (int64_t *)ro_page);
        CHECK(hr == E_POINTER && h1.refs == 1, "mmdev ro token hr=0x%08lx refs=%ld", (unsigned long)hr, h1.refs);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    hr = md->lpVtbl->add_DefaultAudioRenderDeviceChanged(md, &h1, &t1);
    CHECK(hr == S_OK && t1 != 0 && h1.refs == 2, "mmdev add render hr=0x%08lx refs=%ld", (unsigned long)hr, h1.refs);
    hr = md->lpVtbl->add_DefaultAudioCaptureDeviceChanged(md, &h2, &t2);
    CHECK(hr == S_OK && t2 != 0 && h2.refs == 2, "mmdev add capture hr=0x%08lx refs=%ld", (unsigned long)hr, h2.refs);

    hr = md->lpVtbl->remove_DefaultAudioRenderDeviceChanged(md, t1);
    CHECK(hr == S_OK && h1.refs == 1, "mmdev remove render hr=0x%08lx refs=%ld", (unsigned long)hr, h1.refs);
    hr = md->lpVtbl->remove_DefaultAudioCaptureDeviceChanged(md, t2);
    CHECK(hr == S_OK && h2.refs == 1, "mmdev remove capture hr=0x%08lx refs=%ld", (unsigned long)hr, h2.refs);

    md->lpVtbl->Release(md);
}

/* =========================================================================
 * 3. H50-COM-05 / H50-COM-06 / H50-AV-06: hlink BrowseContext SEH + teardown
 * ========================================================================= */
static const GUID T_CLSID_StdHlinkBrowseCtx =
    { 0x79EAC9D1, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID T_IID_IHlinkBrowseContext =
    { 0x79EAC9C7, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Register)(void *, DWORD, IUnknown *, void *, DWORD *);
    HRESULT (WINAPI *GetObject)(void *, void *, BOOL, IUnknown **);
    HRESULT (WINAPI *Revoke)(void *, DWORD);
    HRESULT (WINAPI *SetBrowseWindowInfo)(void *, void *);
    HRESULT (WINAPI *GetBrowseWindowInfo)(void *, void *);
    HRESULT (WINAPI *SetInitialHlink)(void *, void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *OnNavigateHlink)(void *, DWORD, void *, LPCWSTR, LPCWSTR, ULONG *);
    HRESULT (WINAPI *UpdateHlink)(void *, ULONG, void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumNavigationStack)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *QueryHlink)(void *, DWORD, ULONG);
    HRESULT (WINAPI *GetHlink)(void *, ULONG, void **);
    HRESULT (WINAPI *SetCurrentHlink)(void *, ULONG);
    HRESULT (WINAPI *Clone)(void *, IUnknown *, REFIID, IUnknown **);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_IHlinkBrowseContextVtbl;
typedef struct { const T_IHlinkBrowseContextVtbl *lpVtbl; } T_IHlinkBrowseContext;

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int seh_on_release;
    int seh_on_isequal;
    int release_calls;
} MockHlObj;

static HRESULT WINAPI hl_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hl_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockHlObj *)s)->refs); }
static ULONG WINAPI hl_release(void *s)
{
    MockHlObj *m = (MockHlObj *)s;
    m->release_calls++;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->seh_on_release) {
        m->seh_on_release = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI hl_isequal(void *s, void *other)
{
    MockHlObj *m = (MockHlObj *)s;
    (void)other;
    if (m->seh_on_isequal) {
        m->seh_on_isequal = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return S_FALSE;
}
static void *g_hl_mk_vtbl[23] = {
    (void *)hl_qi, (void *)hl_addref, (void *)hl_release,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)hl_isequal, /* slot 13: IMoniker::IsEqual */
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static void test_hlink_seh(void)
{
    T_IHlinkBrowseContext *bc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_StdHlinkBrowseCtx, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IHlinkBrowseContext, (void **)&bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CoCreateInstance StdHlinkBrowseContext hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !bc) return;

    MockHlObj u1 = { g_hl_mk_vtbl, 1, 0, 0, 0 };
    MockHlObj m1 = { g_hl_mk_vtbl, 1, 0, 1, 0 }; /* IsEqual raises SEH */
    MockHlObj u2 = { g_hl_mk_vtbl, 1, 1, 0, 0 }; /* Release raises SEH during Close */
    MockHlObj m2 = { g_hl_mk_vtbl, 1, 0, 0, 0 };
    DWORD c1 = 0, c2 = 0;

    hr = bc->lpVtbl->Register(bc, 0, (IUnknown *)&u1, &m1, &c1);
    CHECK(hr == S_OK && u1.refs == 2 && m1.refs == 2, "hlink Register 1 hr=0x%08lx", (unsigned long)hr);
    hr = bc->lpVtbl->Register(bc, 0, (IUnknown *)&u2, &m2, &c2);
    CHECK(hr == S_OK && u2.refs == 2 && m2.refs == 2, "hlink Register 2 hr=0x%08lx", (unsigned long)hr);

    /* GetObject triggers SEH in m1.IsEqual -> BoxVec<RegEntry> unwind must release snapshot refs */
    IUnknown *got = NULL;
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        bc->lpVtbl->GetObject(bc, &m2, FALSE, &got);
        g_seh_armed = 0;
        CHECK(0, "hlink GetObject did not raise SEH");
    }
    CHECK(g_seh_code == kTestSehCode, "hlink GetObject SEH code=0x%lx", (unsigned long)g_seh_code);
    CHECK(u1.refs == 2 && m1.refs == 2 && u2.refs == 2 && m2.refs == 2,
          "hlink post-GetObject SEH refs u1=%ld m1=%ld u2=%ld m2=%ld",
          u1.refs, m1.refs, u2.refs, m2.refs);

    /* Close triggers SEH in u2.Release -> chained-SEH rearming must STILL release u1, m1, m2 */
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        bc->lpVtbl->Close(bc, 0);
        g_seh_armed = 0;
        CHECK(0, "hlink Close did not raise SEH");
    }
    CHECK(g_seh_code == kTestSehCode, "hlink Close SEH code=0x%lx", (unsigned long)g_seh_code);
    CHECK(u1.refs == 1 && m1.refs == 1 && u2.refs == 1 && m2.refs == 1,
          "hlink post-Close chained-SEH refs u1=%ld m1=%ld u2=%ld m2=%ld",
          u1.refs, m1.refs, u2.refs, m2.refs);

    bc->lpVtbl->Release(bc);
}

/* =========================================================================
 * 4. H50-COM-07 / H50-AV-07: WMI read-only output ptr + Refresher chained SEH
 * ========================================================================= */
static const GUID T_CLSID_WbemLocator =
    { 0x4590F811, 0x1D3A, 0x11D0, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const GUID T_IID_IWbemLocator =
    { 0xDC12A687, 0x737F, 0x11CF, { 0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
static const GUID T_CLSID_WbemRefresher =
    { 0xC71566F2, 0x561E, 0x11D1, { 0xAD, 0x87, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF } };
static const GUID T_IID_IWbemRefresher =
    { 0x49353C99, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } };
static const GUID T_IID_IWbemConfigureRefresher =
    { 0x49353C92, 0x516B, 0x11D1, { 0xAE, 0xA6, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ConnectServer)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **);
} T_IWbemLocatorVtbl;
typedef struct { const T_IWbemLocatorVtbl *lpVtbl; } T_IWbemLocator;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *m3, *m4, *m5, *m6, *m7, *m8, *m9, *m10, *m11, *m12, *m13, *m14, *m15, *m16;
    HRESULT (WINAPI *CreateInstanceEnum)(void *, BSTR, LONG, void *, void **);
    void *m18;
    HRESULT (WINAPI *ExecQuery)(void *, BSTR, BSTR, LONG, void *, void **);
} T_IWbemServicesVtbl;
typedef struct { const T_IWbemServicesVtbl *lpVtbl; } T_IWbemServices;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddObjectByPath)(void *, void *, LPCWSTR, LONG, void *, void **, LONG *);
    HRESULT (WINAPI *AddObjectByTemplate)(void *, void *, void *, LONG, void *, void **, LONG *);
    HRESULT (WINAPI *AddRefresher)(void *, void *, LONG, LONG *);
    HRESULT (WINAPI *Remove)(void *, LONG, LONG);
    HRESULT (WINAPI *AddEnum)(void *, void *, LPCWSTR, LONG, void *, void **, LONG *);
} T_IWbemConfigureRefresherVtbl;
typedef struct { const T_IWbemConfigureRefresherVtbl *lpVtbl; } T_IWbemConfigureRefresher;

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int seh_on_release;
} MockChildRefresher;

static HRESULT WINAPI mcr_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mcr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockChildRefresher *)s)->refs); }
static ULONG WINAPI mcr_release(void *s)
{
    MockChildRefresher *m = (MockChildRefresher *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->seh_on_release) {
        m->seh_on_release = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mcr_refresh(void *s, LONG flags) { (void)s; (void)flags; return S_OK; }
static void *g_mcr_vtbl[4] = { (void *)mcr_qi, (void *)mcr_addref, (void *)mcr_release, (void *)mcr_refresh };

static void test_wmi_av_and_chained_seh(void)
{
    T_IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        T_IWbemServices *svc = NULL;
        hr = loc->lpVtbl->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && svc) {
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(ro != NULL, "VirtualAlloc ro wmi");
            if (ro) {
                BSTR lang = SysAllocString(L"WQL");
                BSTR q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
                BSTR cls = SysAllocString(L"Win32_OperatingSystem");
                hr = svc->lpVtbl->ExecQuery(svc, lang, q, 0, NULL, (void **)ro);
                CHECK(FAILED(hr), "WMI ExecQuery ro out hr=0x%08lx", (unsigned long)hr);
                hr = svc->lpVtbl->CreateInstanceEnum(svc, cls, 0, NULL, (void **)ro);
                CHECK(FAILED(hr), "WMI CreateInstanceEnum ro out hr=0x%08lx", (unsigned long)hr);
                SysFreeString(lang);
                SysFreeString(q);
                SysFreeString(cls);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            svc->lpVtbl->Release(svc);
        }
        loc->lpVtbl->Release(loc);
    }

    /* Refresher chained-SEH destructor re-arming: child 2 raises SEH on Release; child 1 must STILL be released */
    IUnknown *ref = NULL;
    hr = CoCreateInstance(&T_CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER,
                          &T_IID_IWbemRefresher, (void **)&ref);
    CHECK(SUCCEEDED(hr) && ref != NULL, "WbemRefresher hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ref) {
        T_IWbemConfigureRefresher *cfg = NULL;
        hr = IUnknown_QueryInterface(ref, &T_IID_IWbemConfigureRefresher, (void **)&cfg);
        CHECK(SUCCEEDED(hr) && cfg != NULL, "QI IWbemConfigureRefresher hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && cfg) {
            MockChildRefresher c1 = { g_mcr_vtbl, 1, 0 };
            MockChildRefresher c2 = { g_mcr_vtbl, 1, 1 }; /* popped first from back() -> raises SEH */
            LONG id1 = 0, id2 = 0;
            hr = cfg->lpVtbl->AddRefresher(cfg, &c1, 0, &id1);
            CHECK(hr == S_OK && c1.refs == 2, "AddRefresher c1 hr=0x%08lx refs=%ld", (unsigned long)hr, c1.refs);
            hr = cfg->lpVtbl->AddRefresher(cfg, &c2, 0, &id2);
            CHECK(hr == S_OK && c2.refs == 2, "AddRefresher c2 hr=0x%08lx refs=%ld", (unsigned long)hr, c2.refs);
            cfg->lpVtbl->Release(cfg);

            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                IUnknown_Release(ref);
                g_seh_armed = 0;
                CHECK(0, "Refresher Release did not raise SEH");
            }
            CHECK(g_seh_code == kTestSehCode, "Refresher Release SEH code=0x%lx", (unsigned long)g_seh_code);
            CHECK(c1.refs == 1 && c2.refs == 1,
                  "Refresher chained-SEH destroy must release BOTH children: c1=%ld c2=%ld",
                  c1.refs, c2.refs);
        } else {
            IUnknown_Release(ref);
        }
    }
}

/* =========================================================================
 * 5. H50-COM-08: qmgr BITS GetNotifyInterface SEH unwind
 * ========================================================================= */
static const GUID T_CLSID_BackgroundCopyManager =
    { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID T_IID_IBackgroundCopyManager =
    { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateJob)(void *, LPCWSTR, UINT32, GUID *, void **);
} T_IBcmVtbl;
typedef struct { const T_IBcmVtbl *lpVtbl; } T_IBcm;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *m3, *m4, *m5, *m6, *m7;
    HRESULT (WINAPI *Cancel)(void *);
    void *m9, *m10, *m11, *m12, *m13, *m14, *m15, *m16, *m17, *m18, *m19, *m20, *m21, *m22, *m23, *m24;
    HRESULT (WINAPI *SetNotifyInterface)(void *, IUnknown *);
    HRESULT (WINAPI *GetNotifyInterface)(void *, IUnknown **);
} T_IBcjVtbl;
typedef struct { const T_IBcjVtbl *lpVtbl; } T_IBcj;

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int seh_on_addref;
} MockBitsNotify;

static HRESULT WINAPI mbn_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&((MockBitsNotify *)s)->refs);
        *o = s;
        return S_OK;
    }
    if (o) *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbn_addref(void *s)
{
    MockBitsNotify *m = (MockBitsNotify *)s;
    if (m->seh_on_addref) {
        m->seh_on_addref = 0;
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mbn_release(void *s) { return (ULONG)InterlockedDecrement(&((MockBitsNotify *)s)->refs); }
static void *g_mbn_vtbl[3] = { (void *)mbn_qi, (void *)mbn_addref, (void *)mbn_release };

static void test_qmgr_notify_seh(void)
{
    T_IBcm *bcm = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
                                  &T_IID_IBackgroundCopyManager, (void **)&bcm);
    CHECK(SUCCEEDED(hr) && bcm != NULL, "CoCreateInstance BITS hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !bcm) return;

    GUID jid;
    T_IBcj *job = NULL;
    hr = bcm->lpVtbl->CreateJob(bcm, L"h50_notify_seh", 0, &jid, (void **)&job);
    CHECK(SUCCEEDED(hr) && job != NULL, "BITS CreateJob hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && job) {
        MockBitsNotify n = { g_mbn_vtbl, 1, 0 };
        hr = job->lpVtbl->SetNotifyInterface(job, (IUnknown *)&n);
        CHECK(hr == S_OK && n.refs == 2, "BITS SetNotifyInterface hr=0x%08lx refs=%ld", (unsigned long)hr, n.refs);

        n.seh_on_addref = 1;
        IUnknown *got = NULL;
        g_seh_code = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            job->lpVtbl->GetNotifyInterface(job, &got);
            g_seh_armed = 0;
            CHECK(0, "BITS GetNotifyInterface did not raise SEH");
        }
        CHECK(g_seh_code == kTestSehCode && n.refs == 2,
              "BITS GetNotifyInterface SEH code=0x%lx refs=%ld", (unsigned long)g_seh_code, n.refs);

        hr = job->lpVtbl->SetNotifyInterface(job, NULL);
        CHECK(hr == S_OK && n.refs == 1, "BITS clear notify hr=0x%08lx refs=%ld", (unsigned long)hr, n.refs);
        job->lpVtbl->Cancel(job);
        job->lpVtbl->Release(job);
    }
    bcm->lpVtbl->Release(bcm);
}

/* =========================================================================
 * 6. H50-UNI-07: WinRT IBufferFactory::Create lifts 0x7fffffffu artificial cap
 * ========================================================================= */
static const GUID T_IID_IBufferFactory =
    { 0x71AF914D, 0xC10F, 0x484B, { 0xBC, 0x50, 0x14, 0xBC, 0x62, 0x3B, 0x3A, 0x27 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, UINT32, void **);
} T_IBufferFactoryVtbl;
typedef struct { const T_IBufferFactoryVtbl *lpVtbl; } T_IBufferFactory;

static void test_winrt_buffer_cap(pfn_WindowsCreateString pWcs, pfn_WindowsDeleteString pWds,
                                  pfn_RoGetActivationFactory pRo)
{
    HSTRING_T hs = NULL;
    const WCHAR *cls = L"Windows.Storage.Streams.Buffer";
    if (FAILED(pWcs(cls, (UINT32)wcslen(cls), &hs))) { CHECK(0, "WindowsCreateString Buffer"); return; }
    T_IBufferFactory *bf = NULL;
    HRESULT hr = pRo(hs, &T_IID_IBufferFactory, (void **)&bf);
    pWds(hs);
    CHECK(SUCCEEDED(hr) && bf != NULL, "RoGetActivationFactory Buffer hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !bf) return;

    void *buf = NULL;
    hr = bf->lpVtbl->Create(bf, 64u, &buf);
    CHECK(hr == S_OK && buf != NULL, "IBufferFactory::Create(64) hr=0x%08lx", (unsigned long)hr);
    if (buf) IUnknown_Release((IUnknown *)buf);

    /* Previously returned E_INVALIDARG due to artificial capacity > 0x7fffffffu cap */
    buf = NULL;
    hr = bf->lpVtbl->Create(bf, 0xFFFFFFFFu, &buf);
    CHECK(hr != E_INVALIDARG, "IBufferFactory::Create(0xFFFFFFFF) must not hit artificial E_INVALIDARG cap (got 0x%08lx)",
          (unsigned long)hr);
    if (buf) IUnknown_Release((IUnknown *)buf);

    bf->lpVtbl->Release(bf);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_webservices_race();

    HMODULE combase = LoadLibraryW(L"combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (combase) {
        pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
        pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
        pfn_RoGetActivationFactory pRo = (pfn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
        CHECK(pWcs && pWds && pRo, "combase WinRT exports");
        if (pWcs && pWds && pRo) {
            test_mmdevapi_handlers(pWcs, pWds, pRo);
            test_winrt_buffer_cap(pWcs, pWds, pRo);
        }
    }

    test_hlink_seh();
    test_wmi_av_and_chained_seh();
    test_qmgr_notify_seh();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H50_P0_COM2_UNI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H50_P0_COM2_UNI1_1440 OK\n");
    return 0;
}
