/*
 * Regression tests for Wave T (Phase 1 Win11 10.0.26100 conformance burn-down):
 *   1. ddraw: exclusive fullscreen focus-loss -> ShowWindow(SW_RESTORE / SW_SHOW / SW_SHOWMINIMIZED)
 *      mode & window rect restoration across IDirectDraw and IDirectDraw7
 *   2. wsdapi: IWSDiscoveryPublisher GetXMLContext(NULL), SetAddressFamily repeat, sink refcounts
 *   3. dmloader: IDirectMusicLoader8 SetSearchDirectory, ScanDirectory, EnableCache parity
 *   4. inetmib1: SnmpExtensionInit region, GET unsupported OID, GETNEXT ifTable / ipAddrTable
 *   5. win32u: NtUserGetClassName integer class #1 & NtUserGetAtomName pinned user atom parity
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <objbase.h>
#include <snmp.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. DirectDraw exclusive focus-loss -> SW_RESTORE / SW_SHOW / SW_SHOWMINIMIZED ---- */

typedef struct {
    int wp_changing;
    int disp_change;
    int last_disp_w;
    int last_disp_h;
    int act_app_true;
} DdMsgLog;

static DdMsgLog g_ddlog;

static LRESULT CALLBACK dd_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_WINDOWPOSCHANGING) {
        g_ddlog.wp_changing++;
    } else if (msg == WM_DISPLAYCHANGE) {
        g_ddlog.disp_change++;
        g_ddlog.last_disp_w = (int)(WORD)(lp & 0xFFFF);
        g_ddlog.last_disp_h = (int)(WORD)((lp >> 16) & 0xFFFF);
    } else if (msg == WM_ACTIVATEAPP && wp) {
        g_ddlog.act_app_true++;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void run_ddraw_focus_restore_case(int use_v7)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dd_test_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = use_v7 ? "WaveTDdraw7Class" : "WaveTDdraw1Class";
    RegisterClassA(&wc);

    DEVMODEA reg_dm;
    memset(&reg_dm, 0, sizeof(reg_dm));
    reg_dm.dmSize = sizeof(reg_dm);
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &reg_dm) != 0, "v%d EnumDisplaySettings reg", use_v7 ? 7 : 1);

    HWND wnd = CreateWindowA(wc.lpszClassName, "dd_excl", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND fg = CreateWindowA("static", "dd_fg", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                            20, 20, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(wnd != NULL && fg != NULL, "v%d windows created", use_v7 ? 7 : 1);
    if (!wnd || !fg) return;

    IDirectDraw *dd1 = NULL;
    IDirectDraw7 *dd7 = NULL;
    HRESULT hr;
    if (use_v7) {
        hr = DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
        CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
        if (!dd7) goto cleanup;
        hr = IDirectDraw7_SetCooperativeLevel(dd7, wnd, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "dd7 SetCooperativeLevel hr=%#lx", (unsigned long)hr);
        hr = IDirectDraw7_SetDisplayMode(dd7, 320, 200, 32, 0, 0);
        CHECK(hr == DD_OK, "dd7 SetDisplayMode(320,200) hr=%#lx", (unsigned long)hr);
    } else {
        hr = DirectDrawCreate(NULL, &dd1, NULL);
        CHECK(hr == DD_OK && dd1 != NULL, "DirectDrawCreate hr=%#lx", (unsigned long)hr);
        if (!dd1) goto cleanup;
        hr = IDirectDraw_SetCooperativeLevel(dd1, wnd, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "dd1 SetCooperativeLevel hr=%#lx", (unsigned long)hr);
        hr = IDirectDraw_SetDisplayMode(dd1, 320, 200, 32);
        CHECK(hr == DD_OK, "dd1 SetDisplayMode(320,200) hr=%#lx", (unsigned long)hr);
    }

    RECT r = {0, 0, 0, 0};
    GetWindowRect(wnd, &r);
    CHECK(r.left == 0 && r.top == 0 && r.right == 320 && r.bottom == 200,
          "v%d initial excl rect (%ld,%ld)-(%ld,%ld)", use_v7 ? 7 : 1, r.left, r.top, r.right, r.bottom);

    /* Switch foreground away: exclusive window minimizes and desktop mode is restored. */
    CHECK(SetForegroundWindow(fg) != 0, "v%d SetForegroundWindow(fg)", use_v7 ? 7 : 1);
    CHECK(IsIconic(wnd) != 0, "v%d exclusive window minimized on focus loss", use_v7 ? 7 : 1);

    DEVMODEA dm;
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm) != 0 &&
          dm.dmPelsWidth == reg_dm.dmPelsWidth && dm.dmPelsHeight == reg_dm.dmPelsHeight,
          "v%d mode after focus loss=%lux%lu want %lux%lu", use_v7 ? 7 : 1,
          dm.dmPelsWidth, dm.dmPelsHeight, reg_dm.dmPelsWidth, reg_dm.dmPelsHeight);

    /* Core regression: ShowWindow(SW_RESTORE) must re-apply 320x200 mode, emit ddraw's
     * second WM_WINDOWPOSCHANGING + WM_DISPLAYCHANGE + WM_ACTIVATEAPP(1), and resize window. */
    memset(&g_ddlog, 0, sizeof(g_ddlog));
    ShowWindow(wnd, SW_RESTORE);
    CHECK(g_ddlog.wp_changing >= 2, "v%d SW_RESTORE wp_changing=%d (want >=2)", use_v7 ? 7 : 1, g_ddlog.wp_changing);
    CHECK(g_ddlog.disp_change >= 1 && g_ddlog.last_disp_w == 320 && g_ddlog.last_disp_h == 200,
          "v%d SW_RESTORE disp_change=%d (%dx%d)", use_v7 ? 7 : 1, g_ddlog.disp_change, g_ddlog.last_disp_w, g_ddlog.last_disp_h);
    CHECK(g_ddlog.act_app_true >= 1, "v%d SW_RESTORE WM_ACTIVATEAPP(1) count=%d", use_v7 ? 7 : 1, g_ddlog.act_app_true);

    GetWindowRect(wnd, &r);
    CHECK(r.left == 0 && r.top == 0 && r.right == 320 && r.bottom == 200,
          "v%d SW_RESTORE rect (%ld,%ld)-(%ld,%ld) want (0,0)-(320,200)", use_v7 ? 7 : 1, r.left, r.top, r.right, r.bottom);
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm) != 0 &&
          dm.dmPelsWidth == 320 && dm.dmPelsHeight == 200,
          "v%d SW_RESTORE mode=%lux%lu want 320x200", use_v7 ? 7 : 1, dm.dmPelsWidth, dm.dmPelsHeight);

    /* Edge case: SW_HIDE then SW_SHOWMINIMIZED on suspended window must NOT falsely restore mode. */
    SetForegroundWindow(fg);
    ShowWindow(wnd, SW_HIDE);
    memset(&g_ddlog, 0, sizeof(g_ddlog));
    ShowWindow(wnd, SW_SHOWMINIMIZED);
    CHECK(IsIconic(wnd) != 0, "v%d SW_SHOWMINIMIZED remains iconic", use_v7 ? 7 : 1);
    CHECK(g_ddlog.disp_change == 0, "v%d SW_SHOWMINIMIZED no spurious WM_DISPLAYCHANGE (%d)", use_v7 ? 7 : 1, g_ddlog.disp_change);
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm) != 0 &&
          dm.dmPelsWidth == reg_dm.dmPelsWidth && dm.dmPelsHeight == reg_dm.dmPelsHeight,
          "v%d SW_SHOWMINIMIZED keeps desktop mode %lux%lu", use_v7 ? 7 : 1, dm.dmPelsWidth, dm.dmPelsHeight);

    /* Edge case: SW_HIDE then SW_SHOWNORMAL on suspended minimized window DOES restore 320x200 mode. */
    ShowWindow(wnd, SW_HIDE);
    memset(&g_ddlog, 0, sizeof(g_ddlog));
    ShowWindow(wnd, SW_SHOWNORMAL);
    CHECK(!IsIconic(wnd), "v%d SW_SHOWNORMAL clears iconic", use_v7 ? 7 : 1);
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm) != 0 &&
          dm.dmPelsWidth == 320 && dm.dmPelsHeight == 200,
          "v%d SW_SHOWNORMAL restores 320x200 mode (got %lux%lu)", use_v7 ? 7 : 1, dm.dmPelsWidth, dm.dmPelsHeight);

    if (use_v7) {
        IDirectDraw7_RestoreDisplayMode(dd7);
        IDirectDraw7_SetCooperativeLevel(dd7, wnd, DDSCL_NORMAL);
    } else {
        IDirectDraw_RestoreDisplayMode(dd1);
        IDirectDraw_SetCooperativeLevel(dd1, wnd, DDSCL_NORMAL);
    }

cleanup:
    if (dd7) IDirectDraw7_Release(dd7);
    if (dd1) IDirectDraw_Release(dd1);
    DestroyWindow(fg);
    DestroyWindow(wnd);
    UnregisterClassA(wc.lpszClassName, wc.hInstance);
}

static void test_ddraw7_texture_mipmaps(void)
{
    IDirectDraw7 *dd = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "dd7 tex CreateEx hr=%#lx", (unsigned long)hr);
    if (!dd) return;
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL) == DD_OK, "dd7 tex coop");

    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.dwWidth = 16;
    sd.dwHeight = 16;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP;
    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "dd7 mipmap texture CreateSurface hr=%#lx", (unsigned long)hr);
    if (surf) IDirectDrawSurface7_Release(surf);

    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_TEXTURE;
    surf = (IDirectDrawSurface7 *)(ULONG_PTR)1;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(hr == DDERR_INVALIDCAPS && surf == NULL, "dd7 primary+texture hr=%#lx", (unsigned long)hr);
    IDirectDraw7_Release(dd);
}

/* ---- 2. wsdapi IWSDiscoveryPublisher parity ---- */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *Publish)(void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *UnPublish)(void *, LPCWSTR, ULONGLONG, ULONGLONG, LPCWSTR, const void *);
    HRESULT (WINAPI *MatchProbe)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *MatchResolve)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *);
    HRESULT (WINAPI *PublishEx)(void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *MatchProbeEx)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *MatchResolveEx)(void *, const void *, void *, LPCWSTR, ULONGLONG, ULONGLONG, ULONGLONG, LPCWSTR, const void *, const void *, const void *, const void *, const void *, const void *, const void *, const void *);
    HRESULT (WINAPI *RegisterScopeMatchingRule)(void *, void *);
    HRESULT (WINAPI *UnRegisterScopeMatchingRule)(void *, void *);
    HRESULT (WINAPI *GetXMLContext)(void *, void **);
} WsdPubVtbl;

typedef struct { const WsdPubVtbl *lpVtbl; } WsdPub;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ProbeHandler)(void *, const void *, void *);
    HRESULT (WINAPI *ResolveHandler)(void *, const void *, void *);
} WsdSinkVtbl;

typedef struct {
    const WsdSinkVtbl *lpVtbl;
    LONG refs;
} WsdSink;

static HRESULT WINAPI sink_qi(void *p, REFIID r, void **o) { (void)p; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sink_addref(void *p) { return (ULONG)InterlockedIncrement(&((WsdSink *)p)->refs); }
static ULONG WINAPI sink_release(void *p) { return (ULONG)InterlockedDecrement(&((WsdSink *)p)->refs); }
static HRESULT WINAPI sink_probe(void *p, const void *m, void *pr) { (void)p; (void)m; (void)pr; return S_OK; }
static HRESULT WINAPI sink_resolve(void *p, const void *m, void *pr) { (void)p; (void)m; (void)pr; return S_OK; }
static const WsdSinkVtbl g_sink_vtbl = { sink_qi, sink_addref, sink_release, sink_probe, sink_resolve };

static void test_wsdapi_publisher(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "LoadLibrary(wsdapi.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *fn_pub_t)(void *, void **);
    fn_pub_t pCreatePub = (fn_pub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pCreatePub != NULL, "GetProcAddress(WSDCreateDiscoveryPublisher)");
    if (!pCreatePub) { FreeLibrary(m); return; }

    WsdPub *pub = NULL;
    HRESULT hr = pCreatePub(NULL, (void **)&pub);
    CHECK(hr == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher hr=%#lx", (unsigned long)hr);
    if (pub) {
        hr = pub->lpVtbl->GetXMLContext(pub, NULL);
        CHECK(hr == E_INVALIDARG, "GetXMLContext(NULL) hr=%#lx want E_INVALIDARG", (unsigned long)hr);
        hr = pub->lpVtbl->SetAddressFamily(pub, 12345);
        CHECK(hr == E_INVALIDARG, "SetAddressFamily(12345) hr=%#lx", (unsigned long)hr);
        hr = pub->lpVtbl->SetAddressFamily(pub, 1 /* IPV4 */);
        CHECK(hr == S_OK, "SetAddressFamily(IPV4) hr=%#lx", (unsigned long)hr);
        hr = pub->lpVtbl->SetAddressFamily(pub, 2 /* IPV6 */);
        CHECK(hr == STG_E_INVALIDFUNCTION, "SetAddressFamily repeat hr=%#lx want STG_E_INVALIDFUNCTION", (unsigned long)hr);

        WsdSink sink = { &g_sink_vtbl, 1 };
        hr = pub->lpVtbl->UnRegisterNotificationSink(pub, &sink);
        CHECK(hr == E_FAIL, "UnRegister before Register hr=%#lx want E_FAIL", (unsigned long)hr);
        hr = pub->lpVtbl->RegisterNotificationSink(pub, &sink);
        CHECK(hr == S_OK && sink.refs == 2, "RegisterNotificationSink hr=%#lx refs=%ld", (unsigned long)hr, sink.refs);
        hr = pub->lpVtbl->UnRegisterNotificationSink(pub, &sink);
        CHECK(hr == S_OK && sink.refs == 1, "UnRegisterNotificationSink hr=%#lx refs=%ld", (unsigned long)hr, sink.refs);
        CHECK(pub->lpVtbl->Release(pub) == 0, "WsdPub Release==0");
    }
    FreeLibrary(m);
}

/* ---- 3. dmloader IDirectMusicLoader8 parity ---- */

DEFINE_GUID(TT_CLSID_DirectMusicLoader, 0xd2ac2892, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(TT_IID_IDirectMusicLoader8, 0x19e7c08c, 0x0a44, 0x4e6a, 0xa1, 0x16, 0x59, 0x5a, 0x7c, 0xd5, 0xde, 0x8c);
DEFINE_GUID(TT_GUID_DirectMusicAllTypes, 0xd2ac2893, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(TT_CLSID_DirectMusicContainer, 0x9301e380, 0x1f22, 0x11d3, 0x82, 0x26, 0xd2, 0xfa, 0x76, 0x25, 0x5d, 0x47);

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetObject)(void *, void *, REFIID, void **);
    HRESULT (WINAPI *SetObject)(void *, void *);
    HRESULT (WINAPI *SetSearchDirectory)(void *, REFGUID, WCHAR *, BOOL);
    HRESULT (WINAPI *ScanDirectory)(void *, REFGUID, WCHAR *, WCHAR *);
    HRESULT (WINAPI *CacheObject)(void *, void *);
    HRESULT (WINAPI *ReleaseObject)(void *, void *);
    HRESULT (WINAPI *ClearCache)(void *, REFGUID);
    HRESULT (WINAPI *EnableCache)(void *, REFGUID, BOOL);
} DmLoader8Vtbl;

typedef struct { const DmLoader8Vtbl *lpVtbl; } DmLoader8;

static void test_dmloader_parity(void)
{
    HRESULT hr = CoInitialize(NULL);
    CHECK(SUCCEEDED(hr), "CoInitialize hr=%#lx", (unsigned long)hr);
    DmLoader8 *ldr = NULL;
    hr = CoCreateInstance(&TT_CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &TT_IID_IDirectMusicLoader8, (void **)&ldr);
    CHECK(hr == S_OK && ldr != NULL, "CoCreateInstance(DirectMusicLoader8) hr=%#lx", (unsigned long)hr);
    if (ldr) {
        WCHAR bad[] = L"/invalid path";
        WCHAR empty[] = L"";
        WCHAR con[] = L"con";
        WCHAR tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);

        CHECK(ldr->lpVtbl->SetSearchDirectory(ldr, &TT_GUID_DirectMusicAllTypes, NULL, FALSE) == E_POINTER,
              "SetSearchDirectory(NULL) == E_POINTER");
        CHECK(ldr->lpVtbl->SetSearchDirectory(ldr, &TT_GUID_DirectMusicAllTypes, bad, FALSE) == (HRESULT)0x88781181u,
              "SetSearchDirectory(bad) == DMUS_E_LOADER_BADPATH");
        CHECK(ldr->lpVtbl->SetSearchDirectory(ldr, &TT_GUID_DirectMusicAllTypes, tmp, FALSE) == S_OK,
              "SetSearchDirectory(tmp) #1 == S_OK");
        CHECK(ldr->lpVtbl->SetSearchDirectory(ldr, &TT_GUID_DirectMusicAllTypes, tmp, FALSE) == S_FALSE,
              "SetSearchDirectory(tmp) #2 == S_FALSE");
        CHECK(ldr->lpVtbl->SetSearchDirectory(ldr, &TT_GUID_DirectMusicAllTypes, empty, FALSE) == S_OK,
              "SetSearchDirectory(empty) #1 == S_OK");
        CHECK(ldr->lpVtbl->SetSearchDirectory(ldr, &TT_GUID_DirectMusicAllTypes, empty, FALSE) == S_FALSE,
              "SetSearchDirectory(empty) #2 == S_FALSE");
        CHECK(ldr->lpVtbl->ScanDirectory(ldr, &TT_GUID_DirectMusicAllTypes, con, NULL) == REGDB_E_CLASSNOTREG,
              "ScanDirectory(AllTypes) == REGDB_E_CLASSNOTREG");
        CHECK(ldr->lpVtbl->EnableCache(ldr, &TT_CLSID_DirectMusicContainer, TRUE) == S_FALSE,
              "EnableCache(default TRUE) == S_FALSE");
        CHECK(ldr->lpVtbl->EnableCache(ldr, &TT_GUID_DirectMusicAllTypes, FALSE) == S_OK,
              "EnableCache(All, FALSE) == S_OK");
        CHECK(ldr->lpVtbl->EnableCache(ldr, &TT_GUID_DirectMusicAllTypes, TRUE) == S_OK,
              "EnableCache(All, TRUE) == S_OK");
        CHECK(ldr->lpVtbl->EnableCache(ldr, &TT_CLSID_DirectMusicContainer, FALSE) == S_OK,
              "EnableCache(Container, FALSE) == S_OK");
        CHECK(ldr->lpVtbl->EnableCache(ldr, &TT_GUID_DirectMusicAllTypes, TRUE) == S_FALSE,
              "EnableCache(All, TRUE again) == S_FALSE");
        ldr->lpVtbl->Release(ldr);
    }
    CoUninitialize();
}

/* ---- 4. inetmib1 SnmpExtensionInit / SnmpExtensionQuery parity ---- */

static void test_inetmib1_parity(void)
{
    HMODULE m_mib = LoadLibraryA("inetmib1.dll");
    HMODULE m_api = LoadLibraryA("snmpapi.dll");
    CHECK(m_mib != NULL && m_api != NULL, "LoadLibrary(inetmib1, snmpapi)");
    if (!m_mib || !m_api) { if (m_mib) FreeLibrary(m_mib); if (m_api) FreeLibrary(m_api); return; }

    typedef BOOL (WINAPI *fn_init_t)(DWORD, HANDLE *, AsnObjectIdentifier *);
    typedef BOOL (WINAPI *fn_query_t)(BYTE, SnmpVarBindList *, AsnInteger32 *, AsnInteger32 *);
    typedef LPSTR (WINAPI *fn_to_a_t)(AsnObjectIdentifier *);
    typedef INT (WINAPI *fn_cpy_t)(AsnObjectIdentifier *, AsnObjectIdentifier *);
    typedef VOID (WINAPI *fn_free_vb_t)(SnmpVarBind *);
    fn_init_t pInit = (fn_init_t)(void *)GetProcAddress(m_mib, "SnmpExtensionInit");
    fn_query_t pQuery = (fn_query_t)(void *)GetProcAddress(m_mib, "SnmpExtensionQuery");
    fn_to_a_t pOidToA = (fn_to_a_t)(void *)GetProcAddress(m_api, "SnmpUtilOidToA");
    fn_cpy_t pOidCpy = (fn_cpy_t)(void *)GetProcAddress(m_api, "SnmpUtilOidCpy");
    fn_free_vb_t pVbFree = (fn_free_vb_t)(void *)GetProcAddress(m_api, "SnmpUtilVarBindFree");
    CHECK(pInit && pQuery && pOidToA && pOidCpy && pVbFree, "inetmib1/snmpapi exports resolved");
    if (pInit && pQuery && pOidToA && pOidCpy && pVbFree) {
        HANDLE ev = NULL;
        AsnObjectIdentifier region = {0, NULL};
        CHECK(pInit(0, &ev, &region) != 0, "SnmpExtensionInit");
        CHECK(!strcmp(pOidToA(&region), "1.3.6.1.2.1.1"), "region=%s", pOidToA(&region));

        UINT bogus[] = { 1, 2, 3, 4 };
        SnmpVarBind vb;
        memset(&vb, 0, sizeof(vb));
        vb.name.idLength = 4;
        vb.name.ids = bogus;
        SnmpVarBindList list = { &vb, 1 };
        AsnInteger32 err = -1, idx = -1;
        CHECK(pQuery(SNMP_PDU_GET, &list, &err, &idx) && err == SNMP_ERRORSTATUS_NOERROR && idx == 0,
              "GET bogus err=%ld idx=%ld", (long)err, (long)idx);
        CHECK(!strcmp(pOidToA(&vb.name), "1.2.3.4"), "bogus OID unchanged");

        UINT if_descr[] = { 1, 3, 6, 1, 2, 1, 2, 2, 1, 2 };
        AsnObjectIdentifier src = { 10, if_descr };
        memset(&vb, 0, sizeof(vb));
        pOidCpy(&vb.name, &src);
        CHECK(pQuery(SNMP_PDU_GETNEXT, &list, &err, &idx) && err == SNMP_ERRORSTATUS_NOERROR && idx == 0,
              "GETNEXT ifDescr err=%ld idx=%ld", (long)err, (long)idx);
        CHECK(vb.name.idLength == 11 && vb.value.asnType == ASN_OCTETSTRING,
              "ifDescr len=%u type=%#x", vb.name.idLength, vb.value.asnType);
        pVbFree(&vb);

        UINT ip_addr[] = { 1, 3, 6, 1, 2, 1, 4, 20, 1, 1 };
        AsnObjectIdentifier src_ip = { 10, ip_addr };
        memset(&vb, 0, sizeof(vb));
        pOidCpy(&vb.name, &src_ip);
        CHECK(pQuery(SNMP_PDU_GETNEXT, &list, &err, &idx) && err == SNMP_ERRORSTATUS_NOERROR && idx == 0,
              "GETNEXT ipAddr err=%ld idx=%ld", (long)err, (long)idx);
        CHECK(vb.name.idLength == 14 && vb.value.asnType == ASN_IPADDRESS,
              "ipAddr len=%u type=%#x", vb.name.idLength, vb.value.asnType);
        pVbFree(&vb);
    }
    FreeLibrary(m_mib);
    FreeLibrary(m_api);
}

/* ---- 5. win32u NtUserGetClassName / NtUserGetAtomName parity ---- */

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UStr_;

static void test_win32u_atoms(void)
{
    HMODULE m = LoadLibraryA("win32u.dll");
    CHECK(m != NULL, "LoadLibrary(win32u.dll)");
    if (!m) return;
    typedef ULONG (WINAPI *fn_get_atom_t)(WORD, UStr_ *);
    typedef INT (WINAPI *fn_get_cls_t)(HWND, BOOL, UStr_ *);
    fn_get_atom_t pGetAtom = (fn_get_atom_t)(void *)GetProcAddress(m, "NtUserGetAtomName");
    fn_get_cls_t pGetCls = (fn_get_cls_t)(void *)GetProcAddress(m, "NtUserGetClassName");
    CHECK(pGetAtom != NULL && pGetCls != NULL, "win32u atom/class exports");
    if (pGetAtom && pGetCls) {
        WCHAR buf[64];
        UStr_ u = { 0xdead, sizeof(buf), buf };
        SetLastError(0);
        CHECK(pGetAtom(0xC000, &u) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
              "NtUserGetAtomName(0xC000) == ERROR_INVALID_HANDLE");
        memset(buf, 0xcc, sizeof(buf));
        u.Length = 0xdead;
        ULONG n = pGetAtom(0xC001, &u);
        CHECK(n == 6 && u.Length == 0xdead && wcscmp(buf, L"USER32") == 0,
              "NtUserGetAtomName(0xC001) n=%lu len=%#x", n, u.Length);

        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = MAKEINTRESOURCEW(1);
        ATOM a = RegisterClassW(&wc);
        CHECK(a == 1, "RegisterClassW(#1) atom=%u", (unsigned)a);
        HWND hw = CreateWindowW(MAKEINTRESOURCEW(1), NULL, WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowW(#1)");
        if (hw) {
            memset(buf, 0xcc, sizeof(buf));
            u.Length = 0xdead;
            u.MaximumLength = 8;
            INT cn = pGetCls(hw, FALSE, &u);
            CHECK(cn == 2 && u.Length == 0xdead && wcscmp(buf, L"#1") == 0,
                  "NtUserGetClassName(#1) cn=%d len=%#x", cn, u.Length);
            DestroyWindow(hw);
        }
        UnregisterClassW(L"#1", GetModuleHandleW(NULL));
    }
    FreeLibrary(m);
}

int main(void)
{
    run_ddraw_focus_restore_case(0);
    run_ddraw_focus_restore_case(1);
    test_ddraw7_texture_mipmaps();
    test_wsdapi_publisher();
    test_dmloader_parity();
    test_inetmib1_parity();
    test_win32u_atoms();

    printf("test_wave_t_conf_win32u_wsd_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        puts("TEST_WAVE_T_CONF_WIN32U_WSD_1439 OK");
        return 0;
    }
    return 1;
}
