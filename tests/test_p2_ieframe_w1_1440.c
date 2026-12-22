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
static const GUID kIID_IHTMLPrivateWindow = { 0x3050f6dc, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };
static const GUID kIID_OuterProbe         = { 0x06d4cd6c, 0x18dd, 0x11ea, { 0x8e,0x76,0xfc,0xaa,0x14,0x72,0x2d,0xac } };
static const GUID kIID_IDocHostUIHandler2 = { 0x3050f6d0, 0x98b5, 0x11cf, { 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b } };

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
    if (dispid == DISPID_BEFORENAVIGATE2) g_ev_before++;
    else if (dispid == DISPID_NAVIGATECOMPLETE2) g_ev_navcomp++;
    else if (dispid == DISPID_DOCUMENTCOMPLETE) g_ev_doccomp++;
    else if (dispid == DISPID_WINDOWCLOSING && dp && dp->cArgs >= 1 && V_VT(&dp->rgvarg[0]) == (VT_BYREF | VT_BOOL)) {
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
                            if (sh) IShellUIHelper_Release(sh);
                            IDispatch_Release(ext);
                        }
                        IDocHostUIHandler2_Release(ui);
                    }
                    IOleClientSite_Release(dh);
                }
                IOleObject_Release(doc_oo);
            }
            IHTMLDocument2_Release(doc);
        }
        IDispatch_Release(doc_disp);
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
