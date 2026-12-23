/*
 * test_p2_ieframe_w1_1440.c: Regression test for Phase 2 Wave 2D (ieframe
 * conformance burn-down: InternetShortcut, InternetExplorer, WebBrowser/V1).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <shlobj.h>
#include <intshcut.h>
#include <exdisp.h>
#include <exdispid.h>
#include <mshtml.h>
#include <mshtmhst.h>
#include <mshtmdid.h>
#include <idispids.h>
#include <propidl.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_InternetShortcut = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84,0x88,0x00,0xaa,0x00,0x3e,0x56,0xf8 } };
static const GUID kIID_IUrlA              = { 0xfbf23b80, 0xe3f0, 0x101b, { 0x84,0x88,0x00,0xaa,0x00,0x3e,0x56,0xf8 } };
static const GUID kIID_IUrlW              = { 0xcabb0da0, 0xda57, 0x11cf, { 0x99,0x74,0x00,0x20,0xaf,0xd7,0x97,0x62 } };
static const GUID kFMTID_Intshcut         = { 0x000214a0, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_WebBrowser       = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };
static const GUID kCLSID_WebBrowserV1     = { 0xeab22ac3, 0x30c1, 0x11cf, { 0xa7,0xeb,0x00,0x00,0xc0,0x5b,0xae,0x0b } };
static const GUID kCLSID_InternetExplorer = { 0x0002df01, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_IEManager        = { 0xdf4fcc34, 0x067a, 0x4e0a, { 0x83,0x52,0x4a,0x1a,0x50,0x95,0x34,0x6e } };
static const GUID kIID_IEManager          = { 0xacc84351, 0x04ff, 0x44f9, { 0xb2,0x3f,0x65,0x5e,0xd1,0x68,0xc6,0xd5 } };
static const GUID kCLSID_URLSearchHook    = { 0xcfbfae00, 0x17a6, 0x11d0, { 0x99,0xcb,0x00,0xc0,0x4f,0xd6,0x44,0x97 } };
static const GUID kIID_IURLSearchHook2    = { 0x5ee44da4, 0x6d32, 0x46e3, { 0x86,0xbc,0x07,0x54,0x0d,0xed,0xd0,0xe0 } };
static const GUID kIID_IHlinkFrame        = { 0x79eac9c5, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID kIID_ITargetFrame       = { 0xd5f78c80, 0x5252, 0x11cf, { 0x90,0xfa,0x00,0xaa,0x00,0x42,0x10,0x6e } };
static const GUID kIID_ITargetFrame2      = { 0x86d52e11, 0x94a8, 0x11d0, { 0x82,0xaf,0x00,0xc0,0x4f,0xd5,0xae,0x38 } };
static const GUID kIID_IShellBrowser      = { 0x000214e2, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IBrowserService    = { 0x02ba3b52, 0x0547, 0x11d1, { 0xb8,0x33,0x00,0xc0,0x4f,0xc9,0xb3,0x1f } };
static const GUID kIID_IDocObjectService  = { 0x3050f801, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const GUID kIID_IHTMLPrivateWindow = { 0x3050f6dc, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const GUID kIID_OuterProbe         = { 0x06d4cd6c, 0x18dd, 0x11ea, { 0x8e,0x76,0xfc,0xaa,0x14,0x72,0x2d,0xac } };
static const GUID kIID_IDocHostUIHandler2 = { 0x3050f6d0, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };

/* ---- Local C COM vtables for interfaces not uniformly exposed by mingw C headers ---- */
struct IURLSearchHook2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IURLSearchHook2_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct IURLSearchHook2_c *);
    ULONG (WINAPI *Release)(struct IURLSearchHook2_c *);
    HRESULT (WINAPI *Translate)(struct IURLSearchHook2_c *, LPWSTR, DWORD);
    HRESULT (WINAPI *TranslateWithSearchContext)(struct IURLSearchHook2_c *, LPWSTR, DWORD, void *);
} IURLSearchHook2_c_Vtbl;
struct IURLSearchHook2_c { const IURLSearchHook2_c_Vtbl *lpVtbl; };

struct IEManager_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IEManager_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct IEManager_c *);
    ULONG (WINAPI *Release)(struct IEManager_c *);
    HRESULT (WINAPI *CreateObject)(struct IEManager_c *, DWORD, LPCWSTR, REFIID, void **);
} IEManager_c_Vtbl;
struct IEManager_c { const IEManager_c_Vtbl *lpVtbl; };

struct IHlinkFrame_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IHlinkFrame_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct IHlinkFrame_c *);
    ULONG (WINAPI *Release)(struct IHlinkFrame_c *);
    HRESULT (WINAPI *SetBrowseContext)(struct IHlinkFrame_c *, void *);
    HRESULT (WINAPI *GetBrowseContext)(struct IHlinkFrame_c *, void **);
} IHlinkFrame_c_Vtbl;
struct IHlinkFrame_c { const IHlinkFrame_c_Vtbl *lpVtbl; };

struct ITargetFrame_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct ITargetFrame_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct ITargetFrame_c *);
    ULONG (WINAPI *Release)(struct ITargetFrame_c *);
    HRESULT (WINAPI *SetFrameName)(struct ITargetFrame_c *, LPCWSTR);
    HRESULT (WINAPI *GetFrameName)(struct ITargetFrame_c *, LPWSTR *);
    HRESULT (WINAPI *GetParentFrame)(struct ITargetFrame_c *, IUnknown **);
    HRESULT (WINAPI *FindFrame)(struct ITargetFrame_c *, LPCWSTR, IUnknown *, DWORD, IUnknown **);
    HRESULT (WINAPI *SetFrameSrc)(struct ITargetFrame_c *, LPCWSTR);
    HRESULT (WINAPI *GetFrameSrc)(struct ITargetFrame_c *, LPWSTR *);
    HRESULT (WINAPI *GetFramesContainer)(struct ITargetFrame_c *, IOleContainer **);
    HRESULT (WINAPI *SetFrameOptions)(struct ITargetFrame_c *, DWORD);
    HRESULT (WINAPI *GetFrameOptions)(struct ITargetFrame_c *, DWORD *);
} ITargetFrame_c_Vtbl;
struct ITargetFrame_c { const ITargetFrame_c_Vtbl *lpVtbl; };

struct ITargetFrame2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct ITargetFrame2_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct ITargetFrame2_c *);
    ULONG (WINAPI *Release)(struct ITargetFrame2_c *);
    HRESULT (WINAPI *SetFrameName)(struct ITargetFrame2_c *, LPCWSTR);
    HRESULT (WINAPI *GetFrameName)(struct ITargetFrame2_c *, LPWSTR *);
    HRESULT (WINAPI *GetParentFrame)(struct ITargetFrame2_c *, IUnknown **);
    HRESULT (WINAPI *SetFrameSrc)(struct ITargetFrame2_c *, LPCWSTR);
    HRESULT (WINAPI *GetFrameSrc)(struct ITargetFrame2_c *, LPWSTR *);
    HRESULT (WINAPI *GetFramesContainer)(struct ITargetFrame2_c *, IOleContainer **);
    HRESULT (WINAPI *SetFrameOptions)(struct ITargetFrame2_c *, DWORD);
    HRESULT (WINAPI *GetFrameOptions)(struct ITargetFrame2_c *, DWORD *);
} ITargetFrame2_c_Vtbl;
struct ITargetFrame2_c { const ITargetFrame2_c_Vtbl *lpVtbl; };

struct IShellBrowser_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IShellBrowser_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct IShellBrowser_c *);
    ULONG (WINAPI *Release)(struct IShellBrowser_c *);
    HRESULT (WINAPI *GetWindow)(struct IShellBrowser_c *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(struct IShellBrowser_c *, BOOL);
} IShellBrowser_c_Vtbl;
struct IShellBrowser_c { const IShellBrowser_c_Vtbl *lpVtbl; };

struct IBrowserService_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IBrowserService_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct IBrowserService_c *);
    ULONG (WINAPI *Release)(struct IBrowserService_c *);
    HRESULT (WINAPI *GetParentSite)(struct IBrowserService_c *, IOleInPlaceSite **);
    HRESULT (WINAPI *SetTitle)(struct IBrowserService_c *, void *, LPCWSTR);
    HRESULT (WINAPI *GetTitle)(struct IBrowserService_c *, void *, LPWSTR, DWORD);
    HRESULT (WINAPI *GetOleObject)(struct IBrowserService_c *, IOleObject **);
    void *pad[17];
    DWORD (WINAPI *GetBrowserIndex)(struct IBrowserService_c *);
} IBrowserService_c_Vtbl;
struct IBrowserService_c { const IBrowserService_c_Vtbl *lpVtbl; };

struct IDocObjectService_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IDocObjectService_c *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct IDocObjectService_c *);
    ULONG (WINAPI *Release)(struct IDocObjectService_c *);
    void *pad[9];
    HRESULT (WINAPI *IsErrorUrl)(struct IDocObjectService_c *, LPCWSTR, BOOL *);
} IDocObjectService_c_Vtbl;
struct IDocObjectService_c { const IDocObjectService_c_Vtbl *lpVtbl; };

/* ---- Minimal outer IUnknown for aggregation check ---- */
static int g_outer_qi_hits = 0;
static HRESULT WINAPI outer_QI(IUnknown *iface, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &kIID_OuterProbe)) {
        g_outer_qi_hits++;
        *ppv = (void *)0x12345678;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI outer_AddRef(IUnknown *iface) { (void)iface; return 2; }
static ULONG WINAPI outer_Release(IUnknown *iface) { (void)iface; return 1; }
static IUnknownVtbl kOuterVtbl = { outer_QI, outer_AddRef, outer_Release };

/* ---- Minimal DWebBrowserEvents2 sink ---- */
static int g_ev_before = 0, g_ev_navcomp = 0, g_ev_doccomp = 0, g_ev_closing = 0;
static int g_ev_cancel_before = 0, g_ev_onquit = 0;
static IWebBrowser2 *g_ev_release_on_quit = NULL;
static HRESULT WINAPI ev_QI(IDispatch *iface, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) ||
        IsEqualGUID(riid, &DIID_DWebBrowserEvents2)) {
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ev_AddRef(IDispatch *iface) { (void)iface; return 2; }
static ULONG WINAPI ev_Release(IDispatch *iface) { (void)iface; return 1; }
static HRESULT WINAPI ev_GetTIC(IDispatch *i, UINT *p) { (void)i; *p = 0; return S_OK; }
static HRESULT WINAPI ev_GetTI(IDispatch *i, UINT a, LCID b, ITypeInfo **p) { (void)i;(void)a;(void)b;*p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ev_GetIDs(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ev_Invoke(IDispatch *iface, DISPID dispid, REFIID riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)iface; (void)riid; (void)lcid; (void)flags; (void)res; (void)ei; (void)ae;
    if (dispid == DISPID_BEFORENAVIGATE2) {
        g_ev_before++;
        if (g_ev_cancel_before && dp && dp->cArgs >= 1 && V_VT(&dp->rgvarg[0]) == (VT_BYREF | VT_BOOL))
            *V_BOOLREF(&dp->rgvarg[0]) = VARIANT_TRUE;
    } else if (dispid == DISPID_NAVIGATECOMPLETE2) g_ev_navcomp++;
    else if (dispid == DISPID_DOCUMENTCOMPLETE) g_ev_doccomp++;
    else if (dispid == DISPID_ONQUIT) {
        g_ev_onquit++;
        if (g_ev_release_on_quit) {
            IWebBrowser2 *tmp = g_ev_release_on_quit;
            g_ev_release_on_quit = NULL;
            IWebBrowser2_Release(tmp);
        }
    } else if (dispid == DISPID_WINDOWCLOSING && dp && dp->cArgs >= 1 && V_VT(&dp->rgvarg[0]) == (VT_BYREF | VT_BOOL)) {
        g_ev_closing++;
        *V_BOOLREF(&dp->rgvarg[0]) = VARIANT_TRUE;
    }
    return S_OK;
}
static IDispatchVtbl kEvVtbl = { ev_QI, ev_AddRef, ev_Release, ev_GetTIC, ev_GetTI, ev_GetIDs, ev_Invoke };
static IDispatch g_ev_sink = { &kEvVtbl };

/* ---- Minimal AdviseSink ---- */
static int g_on_close = 0;
static HRESULT WINAPI adv_QI(IAdviseSink *i, REFIID r, void **p) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IAdviseSink)) { *p = i; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI adv_AddRef(IAdviseSink *i) { (void)i; return 2; }
static ULONG WINAPI adv_Release(IAdviseSink *i) { (void)i; return 1; }
static void WINAPI adv_Data(IAdviseSink *i, FORMATETC *f, STGMEDIUM *m) { (void)i;(void)f;(void)m; }
static void WINAPI adv_View(IAdviseSink *i, DWORD a, LONG l) { (void)i;(void)a;(void)l; }
static void WINAPI adv_Ren(IAdviseSink *i, IMoniker *m) { (void)i;(void)m; }
static void WINAPI adv_Save(IAdviseSink *i) { (void)i; }
static void WINAPI adv_Close(IAdviseSink *i) { (void)i; g_on_close++; }
static IAdviseSinkVtbl kAdvVtbl = { adv_QI, adv_AddRef, adv_Release, adv_Data, adv_View, adv_Ren, adv_Save, adv_Close };
static IAdviseSink g_adv_sink = { &kAdvVtbl };

/* ---- Minimal ClientSite + Ambient IDispatch ---- */
static int g_amb_silent = 0, g_amb_offline = 0, g_get_container = 0;
static HRESULT WINAPI site_QI(IOleClientSite *i, REFIID r, void **p);
static ULONG WINAPI site_AddRef(IOleClientSite *i) { (void)i; return 2; }
static ULONG WINAPI site_Release(IOleClientSite *i) { (void)i; return 1; }
static HRESULT WINAPI site_Save(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI site_GetMon(IOleClientSite *i, DWORD a, DWORD b, IMoniker **p) { (void)i;(void)a;(void)b;*p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_GetCont(IOleClientSite *i, IOleContainer **p) { (void)i; g_get_container++; *p = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI site_Show(IOleClientSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI site_OnShow(IOleClientSite *i, BOOL f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI site_ReqLayout(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static IOleClientSiteVtbl kSiteVtbl = {
    site_QI, site_AddRef, site_Release, site_Save, site_GetMon, site_GetCont, site_Show, site_OnShow, site_ReqLayout
};
static IOleClientSite g_site = { &kSiteVtbl };

static HRESULT WINAPI amb_QI(IDispatch *i, REFIID r, void **p) { (void)i; return site_QI(&g_site, r, p); }
static HRESULT WINAPI amb_Invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)i;(void)r;(void)l;(void)f;(void)dp;(void)ei;(void)ae;
    if (id == DISPID_AMBIENT_SILENT) { g_amb_silent++; V_VT(res) = VT_BOOL; V_BOOL(res) = VARIANT_FALSE; return S_OK; }
    if (id == DISPID_AMBIENT_OFFLINEIFNOTCONNECTED) { g_amb_offline++; V_VT(res) = VT_BOOL; V_BOOL(res) = VARIANT_FALSE; return S_OK; }
    return E_NOTIMPL;
}
static IDispatchVtbl kAmbVtbl = { amb_QI, ev_AddRef, ev_Release, ev_GetTIC, ev_GetTI, ev_GetIDs, amb_Invoke };
static IDispatch g_amb_disp = { &kAmbVtbl };

static HRESULT WINAPI site_QI(IOleClientSite *i, REFIID r, void **p)
{
    (void)i;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IOleClientSite)) { *p = &g_site; return S_OK; }
    if (IsEqualGUID(r, &IID_IDispatch)) { *p = &g_amb_disp; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}

/* ---- Real refcounted + re-entrant IOleClientSite for refcount/lock tests ---- */
typedef struct {
    IOleClientSite iface;
    LONG refs;
    IWebBrowser2 *reenter_wb;
    int addref_reenter_ok;
    int release_reenter_ok;
} RefSite;

static HRESULT WINAPI refsite_QI(IOleClientSite *i, REFIID r, void **p)
{
    RefSite *rs = (RefSite *)i;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IOleClientSite)) {
        IOleClientSite_AddRef(&rs->iface);
        *p = &rs->iface;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI refsite_AddRef(IOleClientSite *i)
{
    RefSite *rs = (RefSite *)i;
    LONG r = InterlockedIncrement(&rs->refs);
    if (rs->reenter_wb) {
        VARIANT_BOOL b = VARIANT_TRUE;
        if (IWebBrowser2_get_Offline(rs->reenter_wb, &b) == S_OK) rs->addref_reenter_ok++;
    }
    return (ULONG)r;
}
static ULONG WINAPI refsite_Release(IOleClientSite *i)
{
    RefSite *rs = (RefSite *)i;
    LONG r = InterlockedDecrement(&rs->refs);
    if (rs->reenter_wb) {
        VARIANT_BOOL b = VARIANT_TRUE;
        if (IWebBrowser2_get_Offline(rs->reenter_wb, &b) == S_OK) rs->release_reenter_ok++;
    }
    return (ULONG)r;
}
static IOleClientSiteVtbl kRefSiteVtbl = {
    refsite_QI, refsite_AddRef, refsite_Release, site_Save, site_GetMon, site_GetCont, site_Show, site_OnShow, site_ReqLayout
};

static void test_intshcut(void)
{
    HMODULE hIe = LoadLibraryW(L"ieframe.dll");
    CHECK(hIe != NULL, "LoadLibrary(ieframe.dll)");
    if (hIe) {
        typedef HRESULT (WINAPI *dgco_fn)(REFCLSID, REFIID, void **);
        dgco_fn dgco = (dgco_fn)GetProcAddress(hIe, "DllGetClassObject");
        CHECK(dgco != NULL, "ieframe!DllGetClassObject");
        if (dgco) {
            IClassFactory *cf = NULL;
            HRESULT hr = dgco(&kCLSID_InternetShortcut, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "ieframe!DllGetClassObject(InternetShortcut) hr=0x%lx", (unsigned long)hr);
            if (cf) IClassFactory_Release(cf);
        }
    }

    IUniformResourceLocatorA *urlA = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_ALL, &kIID_IUrlA, (void **)&urlA);
    CHECK(hr == S_OK && urlA != NULL, "CoCreateInstance(InternetShortcut) hr=0x%lx", (unsigned long)hr);
    if (!urlA) return;

    /* Schemeless URL without GUESS_PROTOCOL clears URL -> GetURL returns S_FALSE + NULL */
    hr = urlA->lpVtbl->SetURL(urlA, "www.example.org", 0);
    CHECK(hr == S_OK, "SetURL schemeless hr=0x%lx", (unsigned long)hr);
    LPSTR out = (LPSTR)0xdeadbeef;
    hr = urlA->lpVtbl->GetURL(urlA, &out);
    CHECK(hr == S_FALSE && out == NULL, "GetURL after schemeless hr=0x%lx out=%p", (unsigned long)hr, (void *)out);

    /* GUESS_PROTOCOL canonicalizes www -> http://.../ and ftp -> ftp://.../ */
    hr = urlA->lpVtbl->SetURL(urlA, "www.example.org", IURL_SETURL_FL_GUESS_PROTOCOL);
    CHECK(hr == S_OK, "SetURL guess www");
    hr = urlA->lpVtbl->GetURL(urlA, &out);
    CHECK(hr == S_OK && out && strcmp(out, "http://www.example.org/") == 0, "GetURL www got=%s", out ? out : "(null)");
    if (out) CoTaskMemFree(out);

    hr = urlA->lpVtbl->SetURL(urlA, "ftp.example.org", IURL_SETURL_FL_GUESS_PROTOCOL);
    CHECK(hr == S_OK, "SetURL guess ftp");
    hr = urlA->lpVtbl->GetURL(urlA, &out);
    CHECK(hr == S_OK && out && strcmp(out, "ftp://ftp.example.org/") == 0, "GetURL ftp got=%s", out ? out : "(null)");
    if (out) CoTaskMemFree(out);

    /* Save + IPropertySetStorage WriteMultiple + Commit + reload round-trip */
    WCHAR path[MAX_PATH];
    GetTempPathW(MAX_PATH, path);
    lstrcatW(path, L"test_p2_ieframe_1440.url");
    IPersistFile *pf = NULL;
    hr = urlA->lpVtbl->QueryInterface(urlA, &IID_IPersistFile, (void **)&pf);
    CHECK(hr == S_OK && pf, "QI IPersistFile");
    if (pf) {
        CHECK(IPersistFile_Save(pf, path, TRUE) == S_OK, "IPersistFile::Save");
        IPersistFile_Release(pf);
    }

    IPropertySetStorage *pss = NULL;
    hr = urlA->lpVtbl->QueryInterface(urlA, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(hr == S_OK && pss, "QI IPropertySetStorage");
    if (pss) {
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Open(pss, &kFMTID_Intshcut, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(hr == S_OK && ps, "Open FMTID_Intshcut rw");
        if (ps) {
            PROPSPEC spec[2] = { { PRSPEC_PROPID, { PID_IS_ICONFILE } }, { PRSPEC_PROPID, { PID_IS_ICONINDEX } } };
            PROPVARIANT val[2];
            memset(val, 0, sizeof(val));
            val[0].vt = VT_LPWSTR;
            val[0].pwszVal = (LPWSTR)L"C:\\icons\\app.ico";
            val[1].vt = VT_I4;
            val[1].lVal = 5;
            CHECK(IPropertyStorage_WriteMultiple(ps, 2, spec, val, 0) == S_OK, "WriteMultiple");
            CHECK(IPropertyStorage_Commit(ps, STGC_DEFAULT) == S_OK, "Commit");
            IPropertyStorage_Release(ps);
        }
        IPropertySetStorage_Release(pss);
    }
    urlA->lpVtbl->Release(urlA);

    /* Reload and verify committed properties + STGM_READ access denial */
    IUniformResourceLocatorW *urlW = NULL;
    hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_ALL, &kIID_IUrlW, (void **)&urlW);
    CHECK(hr == S_OK && urlW, "CoCreateInstance reload");
    if (urlW) {
        IPersistFile *pf2 = NULL;
        if (SUCCEEDED(urlW->lpVtbl->QueryInterface(urlW, &IID_IPersistFile, (void **)&pf2))) {
            CHECK(IPersistFile_Load(pf2, path, 0) == S_OK, "IPersistFile::Load");
            IPersistFile_Release(pf2);
        }
        IPropertySetStorage *pss2 = NULL;
        if (SUCCEEDED(urlW->lpVtbl->QueryInterface(urlW, &IID_IPropertySetStorage, (void **)&pss2))) {
            IPropertyStorage *ps2 = NULL;
            if (SUCCEEDED(IPropertySetStorage_Open(pss2, &kFMTID_Intshcut, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps2))) {
                PROPSPEC spec[2] = { { PRSPEC_PROPID, { PID_IS_ICONFILE } }, { PRSPEC_PROPID, { PID_IS_ICONINDEX } } };
                PROPVARIANT rd[2];
                memset(rd, 0, sizeof(rd));
                CHECK(IPropertyStorage_ReadMultiple(ps2, 2, spec, rd) == S_OK, "ReadMultiple reload");
                CHECK(rd[0].vt == VT_LPWSTR && rd[0].pwszVal && wcscmp(rd[0].pwszVal, L"C:\\icons\\app.ico") == 0, "iconfile mismatch");
                CHECK(rd[1].vt == VT_I4 && rd[1].lVal == 5, "iconindex mismatch");
                PropVariantClear(&rd[0]);
                PropVariantClear(&rd[1]);
                CHECK(IPropertyStorage_WriteMultiple(ps2, 2, spec, rd, 0) == STG_E_ACCESSDENIED, "STGM_READ write denied");
                IPropertyStorage_Release(ps2);
            }
            IPropertySetStorage_Release(pss2);
        }
        /* Check IShellLinkW & IQueryInfo tearoffs */
        IShellLinkW *sl = NULL;
        CHECK(urlW->lpVtbl->QueryInterface(urlW, &IID_IShellLinkW, (void **)&sl) == S_OK && sl, "QI IShellLinkW");
        if (sl) {
            WCHAR ico[MAX_PATH] = {0};
            int idx = -1;
            CHECK(IShellLinkW_GetIconLocation(sl, ico, MAX_PATH, &idx) == S_OK && idx == 5 && wcscmp(ico, L"C:\\icons\\app.ico") == 0, "IShellLinkW::GetIconLocation");
            IShellLinkW_Release(sl);
        }
        struct IQueryInfo_c;
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(struct IQueryInfo_c *, REFIID, void **);
            ULONG (WINAPI *AddRef)(struct IQueryInfo_c *);
            ULONG (WINAPI *Release)(struct IQueryInfo_c *);
            HRESULT (WINAPI *GetInfoTip)(struct IQueryInfo_c *, DWORD, LPWSTR *);
            HRESULT (WINAPI *GetInfoFlags)(struct IQueryInfo_c *, DWORD *);
        } IQueryInfo_c_Vtbl;
        struct IQueryInfo_c { const IQueryInfo_c_Vtbl *lpVtbl; };
        struct IQueryInfo_c *qi = NULL;
        CHECK(urlW->lpVtbl->QueryInterface(urlW, &IID_IQueryInfo, (void **)&qi) == S_OK && qi, "QI IQueryInfo");
        if (qi) {
            LPWSTR tip = NULL;
            DWORD flags = 0xdeadbeef;
            CHECK(qi->lpVtbl->GetInfoTip(qi, 0, &tip) == S_OK && tip && wcscmp(tip, L"ftp://ftp.example.org/") == 0, "IQueryInfo::GetInfoTip");
            CHECK(qi->lpVtbl->GetInfoFlags(qi, &flags) == S_OK && flags == 0, "IQueryInfo::GetInfoFlags");
            if (tip) CoTaskMemFree(tip);
            qi->lpVtbl->Release(qi);
        }
        urlW->lpVtbl->Release(urlW);
    }
    DeleteFileW(path);

    /* IPropertyStorage::DeleteMultiple deletes PID_IS_ICONFILE & PID_IS_URL */
    IUniformResourceLocatorW *delUrl = NULL;
    hr = CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_ALL, &kIID_IUrlW, (void **)&delUrl);
    CHECK(hr == S_OK && delUrl, "CoCreateInstance DeleteMultiple");
    if (delUrl) {
        CHECK(delUrl->lpVtbl->SetURL(delUrl, L"http://del.example.org/", 0) == S_OK, "DeleteMultiple SetURL");
        IPropertySetStorage *dpss = NULL;
        if (SUCCEEDED(delUrl->lpVtbl->QueryInterface(delUrl, &IID_IPropertySetStorage, (void **)&dpss)) && dpss) {
            IPropertyStorage *dps = NULL;
            if (SUCCEEDED(IPropertySetStorage_Open(dpss, &kFMTID_Intshcut, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &dps)) && dps) {
                PROPSPEC wr_spec = { PRSPEC_PROPID, { PID_IS_ICONFILE } };
                PROPVARIANT wr_val;
                memset(&wr_val, 0, sizeof(wr_val));
                wr_val.vt = VT_LPWSTR;
                wr_val.pwszVal = (LPWSTR)L"C:\\del.ico";
                CHECK(IPropertyStorage_WriteMultiple(dps, 1, &wr_spec, &wr_val, 0) == S_OK, "DeleteMultiple seed icon");
                PROPSPEC del_specs[2] = { { PRSPEC_PROPID, { PID_IS_ICONFILE } }, { PRSPEC_PROPID, { PID_IS_URL } } };
                CHECK(IPropertyStorage_DeleteMultiple(dps, 2, del_specs) == S_OK, "DeleteMultiple icon+url");
                PROPVARIANT rd[2];
                memset(rd, 0, sizeof(rd));
                CHECK(IPropertyStorage_ReadMultiple(dps, 2, del_specs, rd) == S_FALSE &&
                      rd[0].vt == VT_EMPTY && rd[1].vt == VT_EMPTY, "ReadMultiple after DeleteMultiple");
                IPropertyStorage_Release(dps);
            }
            IPropertySetStorage_Release(dpss);
        }
        LPWSTR uout = (LPWSTR)0xdeadbeef;
        CHECK(delUrl->lpVtbl->GetURL(delUrl, &uout) == S_FALSE && uout == NULL, "GetURL after DeleteMultiple PID_IS_URL");
        delUrl->lpVtbl->Release(delUrl);
    }

    /* IURLSearchHook2::TranslateWithSearchContext rejects unmapped COM pointer */
    struct IURLSearchHook2_c *hook2 = NULL;
    hr = CoCreateInstance(&kCLSID_URLSearchHook, NULL, CLSCTX_INPROC_SERVER, &kIID_IURLSearchHook2, (void **)&hook2);
    CHECK(hr == S_OK && hook2, "CoCreateInstance(URLSearchHook) hr=0x%lx", (unsigned long)hr);
    if (hook2) {
        WCHAR buf[64] = L"example.org";
        hr = hook2->lpVtbl->TranslateWithSearchContext(hook2, buf, 64, (void *)(ULONG_PTR)0x1000);
        CHECK(hr == E_INVALIDARG, "TranslateWithSearchContext bad ctx hr=0x%lx", (unsigned long)hr);
        hook2->lpVtbl->Release(hook2);
    }
}

static void test_ie(void)
{
    IWebBrowser2 *wb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InternetExplorer, NULL, CLSCTX_SERVER, &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb, "CoCreateInstance(InternetExplorer) hr=0x%lx", (unsigned long)hr);
    if (!wb) return;

    VARIANT_BOOL vb = 0x1234;
    CHECK(IWebBrowser2_get_Visible(wb, &vb) == S_OK && vb == VARIANT_FALSE, "IE initial Visible=FALSE");
    CHECK(IWebBrowser2_put_Visible(wb, VARIANT_TRUE) == S_OK, "IE put_Visible(TRUE)");
    CHECK(IWebBrowser2_get_Visible(wb, &vb) == S_OK && vb == VARIANT_TRUE, "IE Visible=TRUE");
    CHECK(IWebBrowser2_put_Visible(wb, VARIANT_FALSE) == S_OK, "IE put_Visible(FALSE)");
    CHECK(IWebBrowser2_get_Busy(wb, &vb) == S_OK && vb == VARIANT_FALSE, "IE Busy=FALSE");

    SHANDLE_PTR h = 0;
    CHECK(IWebBrowser2_get_HWND(wb, &h) == S_OK && h != 0, "IE get_HWND");
    char cls[64] = {0};
    GetClassNameA((HWND)h, cls, sizeof(cls));
    CHECK(strcmp(cls, "IEFrame") == 0, "IE class=%s", cls);

    /* SID_SHTMLWindow service and negative IHTMLPrivateWindow */
    IServiceProvider *sp = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IServiceProvider, (void **)&sp) == S_OK && sp, "IE QI IServiceProvider");
    if (sp) {
        IHTMLWindow2 *win = NULL;
        CHECK(IServiceProvider_QueryService(sp, &SID_SHTMLWindow, &IID_IHTMLWindow2, (void **)&win) == S_OK && win, "IE QueryService SHTMLWindow");
        if (win) {
            void *priv = (void *)0xdeadbeef;
            CHECK(IHTMLWindow2_QueryInterface(win, &kIID_IHTMLPrivateWindow, &priv) == E_NOINTERFACE && priv == NULL, "IHTMLWindow2 rejects IHTMLPrivateWindow");
            IHTMLWindow2_Release(win);
        }
        IServiceProvider_Release(sp);
    }

    /* Connection point + about:blank navigation */
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    DWORD cookie = 0;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "IE QI CPC");
    if (cpc) {
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_DWebBrowserEvents2, &cp) == S_OK && cp, "IE FindCP");
        if (cp) CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&g_ev_sink, &cookie) == S_OK && cookie != 0, "IE Advise");
        IConnectionPointContainer_Release(cpc);
    }

    g_ev_before = g_ev_navcomp = g_ev_doccomp = 0;
    VARIANT u, empty;
    V_VT(&u) = VT_BSTR;
    V_BSTR(&u) = SysAllocString(L"about:blank");
    V_VT(&empty) = VT_EMPTY;
    CHECK(IWebBrowser2_Navigate2(wb, &u, &empty, &empty, &empty, &empty) == S_OK, "IE Navigate2");
    SysFreeString(V_BSTR(&u));
    MSG msg;
    int guard = 0;
    while (!g_ev_doccomp && guard++ < 50 && GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CHECK(g_ev_before == 1 && g_ev_navcomp == 1 && g_ev_doccomp == 1, "IE nav events b=%d n=%d d=%d", g_ev_before, g_ev_navcomp, g_ev_doccomp);

    if (cp) {
        CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK, "IE Unadvise");
        IConnectionPoint_Release(cp);
    }
    CHECK(IWebBrowser2_Quit(wb) == S_OK, "IE Quit");
    ULONG ref = IWebBrowser2_Release(wb);
    CHECK(ref == 0, "IE final ref=%lu", (unsigned long)ref);

    /* CLSID_InternetExplorerManager (a server of its own: sweep209 q1440.classes.*) + re-entrant last-ref Release inside DISPID_ONQUIT */
    struct IEManager_c *mgr = NULL;
    hr = CoCreateInstance(&kCLSID_IEManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IEManager, (void **)&mgr);
    CHECK(hr == REGDB_E_CLASSNOTREG && !mgr, "IEManager in this process hr=0x%lx", (unsigned long)hr);
    hr = CoCreateInstance(&kCLSID_IEManager, NULL, CLSCTX_LOCAL_SERVER, &kIID_IEManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr, "CoCreateInstance(IEManager) hr=0x%lx", (unsigned long)hr);
    if (mgr) {
        IWebBrowser2 *ie_m = NULL;
        hr = mgr->lpVtbl->CreateObject(mgr, 0, NULL, &IID_IWebBrowser2, (void **)&ie_m);
        CHECK(hr == S_OK && ie_m, "IEManager::CreateObject hr=0x%lx", (unsigned long)hr);
        if (ie_m) {
            IConnectionPointContainer *mcpc = NULL;
            IConnectionPoint *mcp = NULL;
            DWORD mcookie = 0;
            if (SUCCEEDED(IWebBrowser2_QueryInterface(ie_m, &IID_IConnectionPointContainer, (void **)&mcpc)) && mcpc) {
                if (SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(mcpc, &DIID_DWebBrowserEvents2, &mcp)) && mcp) {
                    IConnectionPoint_Advise(mcp, (IUnknown *)&g_ev_sink, &mcookie);
                    IConnectionPoint_Release(mcp);
                }
                IConnectionPointContainer_Release(mcpc);
            }
            g_ev_onquit = 0;
            g_ev_release_on_quit = ie_m;
            CHECK(IWebBrowser2_Quit(ie_m) == S_OK && g_ev_onquit == 1 && g_ev_release_on_quit == NULL,
                  "Quit with re-entrant last-ref Release on DISPID_ONQUIT");
        }
        CHECK(mgr->lpVtbl->Release(mgr) == 0, "IEManager final ref");
    }
}

static void test_webbrowser(void)
{
    /* Aggregation check */
    IClassFactory *cf = NULL;
    CHECK(CoGetClassObject(&kCLSID_WebBrowser, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf, "CoGetClassObject(WebBrowser)");
    if (cf) {
        IUnknown outer = { &kOuterVtbl };
        IUnknown *inner = NULL;
        IWebBrowser *wb1 = NULL;
        IUnknown *probed = NULL;
        CHECK(IClassFactory_CreateInstance(cf, &outer, &IID_IUnknown, (void **)&inner) == S_OK && inner, "WebBrowser agg CreateInstance");
        if (inner) {
            CHECK(IUnknown_QueryInterface(inner, &IID_IWebBrowser, (void **)&wb1) == S_OK && wb1, "WebBrowser agg QI IWebBrowser");
            if (wb1) {
                g_outer_qi_hits = 0;
                CHECK(IWebBrowser_QueryInterface(wb1, &kIID_OuterProbe, (void **)&probed) == S_OK && probed == (void *)0x12345678 && g_outer_qi_hits == 1, "WebBrowser agg outer delegate");
                IWebBrowser_Release(wb1);
            }
            IUnknown_Release(inner);
        }
        IClassFactory_Release(cf);
    }

    /* Full WebBrowser lifecycle */
    IWebBrowser2 *wb = NULL;
    CHECK(CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb) == S_OK && wb, "CoCreateInstance(WebBrowser)");
    if (!wb) return;

    /* Negative QI & out-param zeroing */
    void *bad = (void *)0xdeadbeef;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IQuickActivate, &bad) == E_NOINTERFACE && bad == NULL, "reject IQuickActivate");
    bad = (void *)0xdeadbeef;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IMarshal, &bad) == E_NOINTERFACE && bad == NULL, "reject IMarshal");

    /* IProvideClassInfo2 */
    IProvideClassInfo2 *pci = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IProvideClassInfo2, (void **)&pci) == S_OK && pci, "QI IProvideClassInfo2");
    if (pci) {
        GUID g = {0};
        CHECK(IProvideClassInfo2_GetGUID(pci, GUIDKIND_DEFAULT_SOURCE_DISP_IID, &g) == S_OK && IsEqualGUID(&g, &DIID_DWebBrowserEvents2), "PCI2 GetGUID V2");
        CHECK(IProvideClassInfo2_GetGUID(pci, 0, NULL) == E_POINTER, "PCI2 NULL ptr");
        ITypeInfo *ti = NULL;
        CHECK(IProvideClassInfo2_GetClassInfo(pci, &ti) == S_OK && ti, "PCI2 GetClassInfo");
        if (ti) {
            TYPEATTR *ta = NULL;
            CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, &kCLSID_WebBrowser), "TYPEATTR guid");
            if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
            ITypeInfo_Release(ti);
        }
        IProvideClassInfo2_Release(pci);
    }

    /* IOleObject: SetClientSite ambient callbacks, Advise/OnClose, Close */
    IOleObject *oo = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IOleObject, (void **)&oo) == S_OK && oo, "QI IOleObject");
    DWORD adv_c = 0;
    if (oo) {
        CHECK(IOleObject_Advise(oo, &g_adv_sink, &adv_c) == S_OK && adv_c == 1, "IOleObject::Advise");
        g_amb_silent = g_amb_offline = g_get_container = 0;
        CHECK(IOleObject_SetClientSite(oo, &g_site) == S_OK, "SetClientSite");
        CHECK(g_get_container == 1 && g_amb_offline == 1 && g_amb_silent == 1, "SetClientSite callbacks c=%d o=%d s=%d", g_get_container, g_amb_offline, g_amb_silent);
    }

    /* Navigate2 + window.close -> DISPID_WINDOWCLOSING + DocHost GetExternal -> IShellUIHelper */
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    DWORD cp_c = 0;
    if (SUCCEEDED(IWebBrowser2_QueryInterface(wb, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
        if (SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_DWebBrowserEvents2, &cp)) && cp)
            IConnectionPoint_Advise(cp, (IUnknown *)&g_ev_sink, &cp_c);
        IConnectionPointContainer_Release(cpc);
    }
    g_ev_before = g_ev_navcomp = g_ev_doccomp = g_ev_closing = 0;
    VARIANT u;
    V_VT(&u) = VT_BSTR;
    V_BSTR(&u) = SysAllocString(L"about:blank");
    CHECK(IWebBrowser2_Navigate2(wb, &u, NULL, NULL, NULL, NULL) == S_OK, "WB Navigate2");
    SysFreeString(V_BSTR(&u));
    MSG msg;
    int guard = 0;
    while (!g_ev_doccomp && guard++ < 50 && GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CHECK(g_ev_doccomp == 1, "WB DOCUMENTCOMPLETE");

    IDispatch *doc_disp = NULL;
    CHECK(IWebBrowser2_get_Document(wb, &doc_disp) == S_OK && doc_disp, "WB get_Document");
    if (doc_disp) {
        IHTMLDocument2 *doc = NULL;
        CHECK(IDispatch_QueryInterface(doc_disp, &IID_IHTMLDocument2, (void **)&doc) == S_OK && doc == (IHTMLDocument2 *)doc_disp, "doc identity");
        if (doc) {
            IHTMLWindow2 *win = NULL;
            if (SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win) {
                CHECK(IHTMLWindow2_close(win) == S_OK && g_ev_closing == 1, "window.close -> WINDOWCLOSING");
                IHTMLWindow2_Release(win);
            }
            IOleObject *doc_oo = NULL;
            if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&doc_oo)) && doc_oo) {
                IOleClientSite *dh = NULL;
                if (SUCCEEDED(IOleObject_GetClientSite(doc_oo, &dh)) && dh) {
                    IDocHostUIHandler2 *ui = NULL;
                    if (SUCCEEDED(IOleClientSite_QueryInterface(dh, &kIID_IDocHostUIHandler2, (void **)&ui)) && ui) {
                        IDispatch *ext = NULL;
                        CHECK(IDocHostUIHandler2_GetExternal(ui, &ext) == S_OK && ext, "DocHost GetExternal");
                        if (ext) {
                            IShellUIHelper *sh = NULL;
                            CHECK(IDispatch_QueryInterface(ext, &IID_IShellUIHelper, (void **)&sh) == S_OK && sh, "GetExternal IShellUIHelper");
                            if (sh) {
                                BSTR sub_u = SysAllocString(L"http://example.org/");
                                VARIANT_BOOL sub_b = VARIANT_TRUE;
                                CHECK(IShellUIHelper_IsSubscribed(sh, sub_u, &sub_b) == S_OK && sub_b == VARIANT_FALSE,
                                      "IShellUIHelper::IsSubscribed");
                                SysFreeString(sub_u);
                                IShellUIHelper_Release(sh);
                            }
                            IDispatch_Release(ext);
                        }
                        IDocHostUIHandler2_Release(ui);
                    }
                    /* Verify real vtables on DocHost IShellBrowser, IBrowserService, IDocObjectService */
                    struct IShellBrowser_c *sb = NULL;
                    CHECK(IOleClientSite_QueryInterface(dh, &kIID_IShellBrowser, (void **)&sb) == S_OK && sb, "DocHost QI IShellBrowser");
                    if (sb) {
                        HWND sb_hw = (HWND)(ULONG_PTR)0xdead;
                        CHECK(sb->lpVtbl->GetWindow(sb, &sb_hw) == S_OK, "IShellBrowser::GetWindow");
                        sb->lpVtbl->Release(sb);
                    }
                    struct IBrowserService_c *bs = NULL;
                    CHECK(IOleClientSite_QueryInterface(dh, &kIID_IBrowserService, (void **)&bs) == S_OK && bs, "DocHost QI IBrowserService");
                    if (bs) {
                        IOleObject *bs_oo = NULL;
                        CHECK(bs->lpVtbl->GetOleObject(bs, &bs_oo) == S_OK && bs_oo != NULL, "IBrowserService::GetOleObject");
                        if (bs_oo) IOleObject_Release(bs_oo);
                        CHECK(bs->lpVtbl->GetBrowserIndex(bs) == 0, "IBrowserService::GetBrowserIndex");
                        bs->lpVtbl->Release(bs);
                    }
                    struct IDocObjectService_c *dos = NULL;
                    CHECK(IOleClientSite_QueryInterface(dh, &kIID_IDocObjectService, (void **)&dos) == S_OK && dos, "DocHost QI IDocObjectService");
                    if (dos) {
                        BOOL is_err = TRUE;
                        CHECK(dos->lpVtbl->IsErrorUrl(dos, L"about:blank", &is_err) == S_OK && is_err == FALSE,
                              "IDocObjectService::IsErrorUrl");
                        dos->lpVtbl->Release(dos);
                    }
                    IOleClientSite_Release(dh);
                }
                IOleObject_Release(doc_oo);
            }
            IHTMLDocument2_Release(doc);
        }
        IDispatch_Release(doc_disp);
    }

    /* Verify real vtables on WebBrowser IHlinkFrame, ITargetFrame, ITargetFrame2 */
    struct IHlinkFrame_c *hlf = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &kIID_IHlinkFrame, (void **)&hlf) == S_OK && hlf, "WB QI IHlinkFrame");
    if (hlf) {
        void *bc = (void *)0xdeadbeef;
        CHECK(hlf->lpVtbl->GetBrowseContext(hlf, &bc) == E_NOTIMPL && bc == NULL, "IHlinkFrame::GetBrowseContext");
        hlf->lpVtbl->Release(hlf);
    }
    struct ITargetFrame_c *tf = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &kIID_ITargetFrame, (void **)&tf) == S_OK && tf, "WB QI ITargetFrame");
    if (tf) {
        LPWSTR fn = NULL;
        DWORD opts = 0;
        CHECK(tf->lpVtbl->SetFrameName(tf, L"main_frame") == S_OK, "ITargetFrame::SetFrameName");
        CHECK(tf->lpVtbl->GetFrameName(tf, &fn) == S_OK && fn && wcscmp(fn, L"main_frame") == 0, "ITargetFrame::GetFrameName");
        if (fn) CoTaskMemFree(fn);
        CHECK(tf->lpVtbl->SetFrameOptions(tf, 0x55) == S_OK, "ITargetFrame::SetFrameOptions");
        CHECK(tf->lpVtbl->GetFrameOptions(tf, &opts) == S_OK && opts == 0x55, "ITargetFrame::GetFrameOptions");
        tf->lpVtbl->Release(tf);
    }
    struct ITargetFrame2_c *tf2 = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &kIID_ITargetFrame2, (void **)&tf2) == S_OK && tf2, "WB QI ITargetFrame2");
    if (tf2) {
        LPWSTR fn2 = NULL;
        DWORD opts2 = 0;
        CHECK(tf2->lpVtbl->GetFrameName(tf2, &fn2) == S_OK && fn2 && wcscmp(fn2, L"main_frame") == 0, "ITargetFrame2::GetFrameName");
        if (fn2) CoTaskMemFree(fn2);
        CHECK(tf2->lpVtbl->GetFrameOptions(tf2, &opts2) == S_OK && opts2 == 0x55, "ITargetFrame2::GetFrameOptions");
        tf2->lpVtbl->Release(tf2);
    }

    if (cp) { IConnectionPoint_Unadvise(cp, cp_c); IConnectionPoint_Release(cp); }
    if (oo) {
        g_on_close = 0;
        CHECK(IOleObject_Close(oo, OLECLOSE_NOSAVE) == S_OK && g_on_close == 1, "IOleObject::Close OnClose");
        CHECK(IOleObject_Unadvise(oo, adv_c) == S_OK, "IOleObject::Unadvise");
        IOleObject_Release(oo);
    }
    ULONG ref = IWebBrowser2_Release(wb);
    CHECK(ref == 0, "WB final ref=%lu", (unsigned long)ref);

    /* WebBrowser_V1 GetGUID check */
    IWebBrowser2 *wbv1 = NULL;
    CHECK(CoCreateInstance(&kCLSID_WebBrowserV1, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wbv1) == S_OK && wbv1, "CoCreateInstance(WebBrowser_V1)");
    if (wbv1) {
        IProvideClassInfo2 *pci1 = NULL;
        if (SUCCEEDED(IWebBrowser2_QueryInterface(wbv1, &IID_IProvideClassInfo2, (void **)&pci1)) && pci1) {
            GUID g = {0};
            CHECK(IProvideClassInfo2_GetGUID(pci1, GUIDKIND_DEFAULT_SOURCE_DISP_IID, &g) == S_OK && IsEqualGUID(&g, &DIID_DWebBrowserEvents), "V1 DIID_DWebBrowserEvents");
            IProvideClassInfo2_Release(pci1);
        }
        CHECK(IWebBrowser2_Release(wbv1) == 0, "V1 final ref");
    }

    /* SetClientSite refcount balance + Close/SetClientSite(NULL) + re-entrant AddRef/Release off-lock */
    IWebBrowser2 *wb_rc = NULL;
    CHECK(CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb_rc) == S_OK && wb_rc, "CoCreateInstance refcount WB");
    if (wb_rc) {
        IOleObject *oo_rc = NULL;
        CHECK(IWebBrowser2_QueryInterface(wb_rc, &IID_IOleObject, (void **)&oo_rc) == S_OK && oo_rc, "QI IOleObject refcount");
        if (oo_rc) {
            RefSite rs;
            memset(&rs, 0, sizeof(rs));
            rs.iface.lpVtbl = &kRefSiteVtbl;
            rs.refs = 1;
            rs.reenter_wb = wb_rc;
            CHECK(IOleObject_SetClientSite(oo_rc, &rs.iface) == S_OK && rs.refs == 2,
                  "SetClientSite refcount=%ld", (long)rs.refs);
            CHECK(IOleObject_SetClientSite(oo_rc, NULL) == S_OK && rs.refs == 1,
                  "SetClientSite(NULL) exact balance refcount=%ld", (long)rs.refs);
            CHECK(rs.addref_reenter_ok > 0 && rs.release_reenter_ok > 0,
                  "re-entrant AddRef/Release off-lock add=%d rel=%d", rs.addref_reenter_ok, rs.release_reenter_ok);
            CHECK(IOleObject_SetClientSite(oo_rc, &rs.iface) == S_OK && rs.refs == 2, "SetClientSite before Close");
            CHECK(IOleObject_Close(oo_rc, OLECLOSE_NOSAVE) == S_OK && rs.refs == 2, "Close moves site->saved_site without cycle ref=%ld", (long)rs.refs);
            CHECK(IOleObject_SetClientSite(oo_rc, NULL) == S_OK && rs.refs == 1, "SetClientSite(NULL) after Close releases saved_site ref=%ld", (long)rs.refs);
            CHECK(IOleObject_SetClientSite(oo_rc, &rs.iface) == S_OK && rs.refs == 2, "SetClientSite before dtor");
            CHECK(IOleObject_Close(oo_rc, OLECLOSE_NOSAVE) == S_OK, "Close before dtor");
            rs.reenter_wb = NULL;
            IOleObject_Release(oo_rc);
            CHECK(IWebBrowser2_Release(wb_rc) == 0, "refcount WB final ref");
            CHECK(rs.refs == 1, "WB dtor releases saved_site ref=%ld", (long)rs.refs);
        } else {
            IWebBrowser2_Release(wb_rc);
        }
    }

    /* Headless WebBrowser Navigate2 (no SetClientSite) + GoBack cancel rollback */
    IWebBrowser2 *wb_h = NULL;
    CHECK(CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb_h) == S_OK && wb_h, "CoCreateInstance headless WB");
    if (wb_h) {
        IConnectionPointContainer *hcpc = NULL;
        IConnectionPoint *hcp = NULL;
        DWORD hcookie = 0;
        if (SUCCEEDED(IWebBrowser2_QueryInterface(wb_h, &IID_IConnectionPointContainer, (void **)&hcpc)) && hcpc) {
            if (SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(hcpc, &DIID_DWebBrowserEvents2, &hcp)) && hcp)
                IConnectionPoint_Advise(hcp, (IUnknown *)&g_ev_sink, &hcookie);
            IConnectionPointContainer_Release(hcpc);
        }
        g_ev_before = g_ev_navcomp = g_ev_doccomp = g_ev_cancel_before = 0;
        VARIANT u1, u2;
        V_VT(&u1) = VT_BSTR; V_BSTR(&u1) = SysAllocString(L"about:blank");
        CHECK(IWebBrowser2_Navigate2(wb_h, &u1, NULL, NULL, NULL, NULL) == S_OK, "headless Navigate2 #1");
        SysFreeString(V_BSTR(&u1));
        int hguard = 0;
        while (g_ev_doccomp < 1 && hguard++ < 50 && GetMessageW(&msg, NULL, 0, 0)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
        CHECK(g_ev_doccomp == 1, "headless DOCUMENTCOMPLETE #1 got=%d", g_ev_doccomp);

        V_VT(&u2) = VT_BSTR; V_BSTR(&u2) = SysAllocString(L"about:tabs");
        CHECK(IWebBrowser2_Navigate2(wb_h, &u2, NULL, NULL, NULL, NULL) == S_OK, "headless Navigate2 #2");
        SysFreeString(V_BSTR(&u2));
        hguard = 0;
        while (g_ev_doccomp < 2 && hguard++ < 50 && GetMessageW(&msg, NULL, 0, 0)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
        CHECK(g_ev_doccomp == 2, "headless DOCUMENTCOMPLETE #2 got=%d", g_ev_doccomp);

        /* Cancelled GoBack must roll back history_pos_ so a second uncancelled GoBack still reaches about:blank */
        g_ev_cancel_before = 1;
        CHECK(IWebBrowser2_GoBack(wb_h) == S_OK, "cancelled GoBack");
        g_ev_cancel_before = 0;
        BSTR loc = NULL;
        CHECK(IWebBrowser2_get_LocationURL(wb_h, &loc) == S_OK && loc && wcscmp(loc, L"about:tabs") == 0,
              "LocationURL unchanged after cancelled GoBack");
        if (loc) SysFreeString(loc);

        CHECK(IWebBrowser2_GoBack(wb_h) == S_OK, "uncancelled GoBack after cancel rollback");
        hguard = 0;
        while (g_ev_doccomp < 3 && hguard++ < 50 && GetMessageW(&msg, NULL, 0, 0)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
        CHECK(g_ev_doccomp == 3, "GoBack DOCUMENTCOMPLETE #3 got=%d", g_ev_doccomp);
        loc = NULL;
        CHECK(IWebBrowser2_get_LocationURL(wb_h, &loc) == S_OK && loc && wcscmp(loc, L"about:blank") == 0,
              "LocationURL restored to about:blank after GoBack");
        if (loc) SysFreeString(loc);

        if (hcp) { IConnectionPoint_Unadvise(hcp, hcookie); IConnectionPoint_Release(hcp); }
        CHECK(IWebBrowser2_Release(wb_h) == 0, "headless WB final ref");
    }
}

int main(void)
{
    OleInitialize(NULL);
    test_intshcut();
    test_ie();
    test_webbrowser();
    OleUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_IEFRAME_W1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_IEFRAME_W1_1440 OK\n");
    return 0;
}
