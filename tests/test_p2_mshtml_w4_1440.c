/*
 * Regression test for Phase 2 Wave 4: mshtml ActiveScript Hosting & ActiveX <object> Hosting
 *   1. Inline <script> execution mutating DOM + setting window.wineProp (case-insensitive GetDispID +
 *      GetMemberName preserving original casing + CollectGarbage DISPID parity)
 *   2. window.execScript (JScript & VBScript + invalid language -> CO_E_CLASSSTRING without clobbering pvarRet)
 *   3. Inline HTML event attributes (<body onload="..."> and <button onclick="..."> via click())
 *   4. setTimeout / clearTimeout with both string code evaluation and IDispatch callback
 *   5. javascript: URL evaluation via IHTMLWindow2::navigate and IHTMLLocation::put_href
 *   6. <object classid="clsid:..."> ActiveX hosting via CoRegisterClassObject:
 *      - IObjectSafety, IOleControl::FreezeEvents, IQuickActivate, IOleClientSite/IAdviseSinkEx/
 *        IPropertyNotifySink/IOleInPlaceSiteEx/IOleControlSite/IBindHost/IServiceProvider
 *      - IPropertyBag / IPropertyBag2 <param> reading (BSTR, VT_I4 coercion, DISP_E_TYPEMISMATCH, E_INVALIDARG)
 *      - IHTMLObjectElement::get_object, get_classid, IHTMLObjectElement2::put_classid
 *      - IDispatch property/method forwarding from both script (<script>axobj.ping();</script>) and C++ IDispatchEx
 *      - Clean document unload/teardown with zero refcount leaks / crashes
 *   7. Bad-pointer probing (NULL and unmapped 0x1) across Wave 4 APIs
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <urlmon.h>
#include <mshtml.h>
#include <mshtmdid.h>
#include <docobj.h>
#include <dispex.h>
#include <servprov.h>
#include <ocidl.h>
#include <objsafe.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_TestAxW4     = { 0x91A4C2E1, 0x7B3D, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x09 } };
#define TEST_AX_W4_STR "91A4C2E1-7B3D-4E8A-9215-3C6F4A81D209"

static void pump_messages(int max_iters)
{
    MSG msg;
    for (int i = 0; i < max_iters; i++) {
        if (!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) break;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static IHTMLDocument2 *load_doc_html(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    HGLOBAL hg;
    IStream *stm = NULL;
    size_t len = strlen(utf8);

    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        IHTMLDocument2_Release(doc);
        return NULL;
    }
    hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p && len) memcpy(p, utf8, len);
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPersistStreamInit_Load(psi, stm);
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    IPersistStreamInit_Release(psi);
    pump_messages(64);
    return doc;
}

static HRESULT get_win_prop(IHTMLWindow2 *win, const WCHAR *name, DWORD flags, VARIANT *out, DISPID *out_id)
{
    IDispatchEx *dx = NULL;
    HRESULT hr = IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&dx);
    if (FAILED(hr) || !dx) return hr;
    BSTR bn = SysAllocString(name);
    DISPID id = -1;
    hr = IDispatchEx_GetDispID(dx, bn, flags, &id);
    SysFreeString(bn);
    if (out_id) *out_id = id;
    if (SUCCEEDED(hr) && out) {
        DISPPARAMS dp = { 0 };
        EXCEPINFO ei = { 0 };
        VariantInit(out);
        hr = IDispatchEx_InvokeEx(dx, id, LOCALE_NEUTRAL, DISPATCH_PROPERTYGET, &dp, out, &ei, NULL);
    }
    IDispatchEx_Release(dx);
    return hr;
}

/* ================================================================== Timer IDispatch Callback */

typedef struct TimerCbObj {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    int calls;
} TimerCbObj;

static HRESULT WINAPI tcb_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = iface;
        IDispatch_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tcb_addref(IDispatch *iface) { return InterlockedIncrement(&((TimerCbObj *)iface)->refs); }
static ULONG WINAPI tcb_release(IDispatch *iface) { return InterlockedDecrement(&((TimerCbObj *)iface)->refs); }
static HRESULT WINAPI tcb_tic(IDispatch *iface, UINT *n) { if (n) *n = 0; return S_OK; }
static HRESULT WINAPI tcb_ti(IDispatch *iface, UINT i, LCID l, ITypeInfo **t) { (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tcb_ids(IDispatch *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI tcb_inv(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)id;(void)r;(void)l;(void)f;(void)dp;(void)ei;(void)ae;
    ((TimerCbObj *)iface)->calls++;
    if (vr) VariantInit(vr);
    return S_OK;
}

static IDispatchVtbl g_tcb_vtbl = { tcb_qi, tcb_addref, tcb_release, tcb_tic, tcb_ti, tcb_ids, tcb_inv };

/* ================================================================== Mock ActiveX Control */

static LONG g_ax_refs = 0;
static int g_ax_created = 0;
static int g_ax_freeze_true = 0;
static int g_ax_freeze_false = 0;
static int g_ax_quickact = 0;
static int g_ax_bag_load = 0;
static int g_ax_bag_initnew = 0;
static int g_ax_safety_set = 0;
static int g_ax_doverb = 0;
static int g_ax_close = 0;
static int g_ax_set_cs_null = 0;
static int g_ax_ping_calls = 0;
static int g_ax_prop_gets = 0;
static int g_ax_secctx_calls = 0;
static WCHAR g_ax_param_greeting[64];
static LONG g_ax_param_count = -1;

#define DISPID_AX_PING     1201
#define DISPID_AX_VAL      1202
#define DISPID_AX_COLLIDE1 1     /* collides with DomNode innerHTML (1) if not remapped */
#define DISPID_AX_COLLIDE6 6     /* collides with DomNode id (6) if not remapped */

/* Custom interface with a 7-arg slot-3 method to exercise 64-slot COM wrapper ABI on x64 & i386 */
static const GUID IID_ITestAxCustom = {
    0x77771440, 0xAAAA, 0x4BBB, { 0x9C, 0xCC, 0x14, 0x40, 0xAA, 0xBB, 0xCC, 0xDD }
};
typedef struct ITestAxCustom ITestAxCustom;
typedef struct ITestAxCustomVtbl {
    HRESULT (WINAPI *QueryInterface)(ITestAxCustom *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITestAxCustom *);
    ULONG   (WINAPI *Release)(ITestAxCustom *);
    HRESULT (WINAPI *Add6)(ITestAxCustom *, int a, int b, int c, int d, int e, int f, int *out);
} ITestAxCustomVtbl;
struct ITestAxCustom { const ITestAxCustomVtbl *lpVtbl; };

typedef struct TestAxObj {
    IOleObject          ole_iface;
    IOleControl         ctrl_iface;
    IQuickActivate      qa_iface;
    IPersistPropertyBag bag_iface;
    IObjectSafety       safe_iface;
    IDispatch           disp_iface;
    ITestAxCustom       custom_iface;
    IOleClientSite     *site;
} TestAxObj;

static TestAxObj *ax_from_ole(IOleObject *p)          { return (TestAxObj *)((char *)p - offsetof(TestAxObj, ole_iface)); }
static TestAxObj *ax_from_ctrl(IOleControl *p)        { return (TestAxObj *)((char *)p - offsetof(TestAxObj, ctrl_iface)); }
static TestAxObj *ax_from_qa(IQuickActivate *p)       { return (TestAxObj *)((char *)p - offsetof(TestAxObj, qa_iface)); }
static TestAxObj *ax_from_bag(IPersistPropertyBag *p) { return (TestAxObj *)((char *)p - offsetof(TestAxObj, bag_iface)); }
static TestAxObj *ax_from_safe(IObjectSafety *p)      { return (TestAxObj *)((char *)p - offsetof(TestAxObj, safe_iface)); }
static TestAxObj *ax_from_disp(IDispatch *p)          { return (TestAxObj *)((char *)p - offsetof(TestAxObj, disp_iface)); }
static TestAxObj *ax_from_custom(ITestAxCustom *p)    { return (TestAxObj *)((char *)p - offsetof(TestAxObj, custom_iface)); }

static HRESULT ax_common_qi(TestAxObj *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleObject)) *ppv = &self->ole_iface;
    else if (IsEqualIID(riid, &IID_IOleControl))        *ppv = &self->ctrl_iface;
    else if (IsEqualIID(riid, &IID_IQuickActivate))     *ppv = &self->qa_iface;
    else if (IsEqualIID(riid, &IID_IPersistPropertyBag))*ppv = &self->bag_iface;
    else if (IsEqualIID(riid, &IID_IObjectSafety))      *ppv = &self->safe_iface;
    else if (IsEqualIID(riid, &IID_IDispatch))          *ppv = &self->disp_iface;
    else if (IsEqualIID(riid, &IID_ITestAxCustom))      *ppv = &self->custom_iface;
    else return E_NOINTERFACE;
    InterlockedIncrement(&g_ax_refs);
    return S_OK;
}
static ULONG ax_common_addref(TestAxObj *self) { (void)self; return (ULONG)InterlockedIncrement(&g_ax_refs); }
static ULONG ax_common_release(TestAxObj *self)
{
    LONG r = InterlockedDecrement(&g_ax_refs);
    if (r == 0) {
        if (self->site) { IOleClientSite_Release(self->site); self->site = NULL; }
        free(self);
    }
    return (ULONG)r;
}

/* IOleObject */
static HRESULT WINAPI ax_ole_qi(IOleObject *p, REFIID r, void **v) { return ax_common_qi(ax_from_ole(p), r, v); }
static ULONG WINAPI ax_ole_ar(IOleObject *p) { return ax_common_addref(ax_from_ole(p)); }
static ULONG WINAPI ax_ole_rl(IOleObject *p) { return ax_common_release(ax_from_ole(p)); }
static HRESULT WINAPI ax_ole_setcs(IOleObject *p, IOleClientSite *cs)
{
    TestAxObj *self = ax_from_ole(p);
    if (self->site) { IOleClientSite_Release(self->site); self->site = NULL; }
    if (cs) { IOleClientSite_AddRef(cs); self->site = cs; }
    else g_ax_set_cs_null++;
    return S_OK;
}
static HRESULT WINAPI ax_ole_getcs(IOleObject *p, IOleClientSite **cs) { (void)p; if (cs) *cs = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_sethn(IOleObject *p, LPCOLESTR a, LPCOLESTR b) { (void)p;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI ax_ole_close(IOleObject *p, DWORD opt) { (void)p;(void)opt; g_ax_close++; return S_OK; }
static HRESULT WINAPI ax_ole_setmk(IOleObject *p, DWORD w, IMoniker *m) { (void)p;(void)w;(void)m; return S_OK; }
static HRESULT WINAPI ax_ole_getmk(IOleObject *p, DWORD a, DWORD w, IMoniker **m) { (void)p;(void)a;(void)w; if (m) *m = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_initfd(IOleObject *p, IDataObject *d, BOOL f, DWORD r) { (void)p;(void)d;(void)f;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_getcd(IOleObject *p, DWORD r, IDataObject **d) { (void)p;(void)r; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_doverb(IOleObject *p, LONG v, LPMSG m, IOleClientSite *cs, LONG li, HWND hw, LPCRECT rc)
{
    (void)p;(void)v;(void)m;(void)cs;(void)li;(void)hw;(void)rc;
    g_ax_doverb++;
    return S_OK;
}
static HRESULT WINAPI ax_ole_enumv(IOleObject *p, IEnumOLEVERB **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_upd(IOleObject *p) { (void)p; return S_OK; }
static HRESULT WINAPI ax_ole_isup(IOleObject *p) { (void)p; return S_OK; }
static HRESULT WINAPI ax_ole_getcls(IOleObject *p, CLSID *c) { (void)p; if (c) *c = kCLSID_TestAxW4; return S_OK; }
static HRESULT WINAPI ax_ole_getut(IOleObject *p, DWORD f, LPOLESTR *u) { (void)p;(void)f; if (u) *u = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_setext(IOleObject *p, DWORD a, SIZEL *s) { (void)p;(void)a;(void)s; return S_OK; }
static HRESULT WINAPI ax_ole_getext(IOleObject *p, DWORD a, SIZEL *s) { (void)p;(void)a; if (s) { s->cx = 1000; s->cy = 1000; } return S_OK; }
static HRESULT WINAPI ax_ole_adv(IOleObject *p, IAdviseSink *a, DWORD *c) { (void)p;(void)a; if (c) *c = 1; return S_OK; }
static HRESULT WINAPI ax_ole_unadv(IOleObject *p, DWORD c) { (void)p;(void)c; return S_OK; }
static HRESULT WINAPI ax_ole_enuma(IOleObject *p, IEnumSTATDATA **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_ole_misc(IOleObject *p, DWORD a, DWORD *m) { (void)p;(void)a; if (m) *m = 0; return S_OK; }
static HRESULT WINAPI ax_ole_cs(IOleObject *p, LOGPALETTE *lp) { (void)p;(void)lp; return E_NOTIMPL; }

static IOleObjectVtbl g_ax_ole_vtbl = {
    ax_ole_qi, ax_ole_ar, ax_ole_rl, ax_ole_setcs, ax_ole_getcs, ax_ole_sethn, ax_ole_close,
    ax_ole_setmk, ax_ole_getmk, ax_ole_initfd, ax_ole_getcd, ax_ole_doverb, ax_ole_enumv,
    ax_ole_upd, ax_ole_isup, ax_ole_getcls, ax_ole_getut, ax_ole_setext, ax_ole_getext,
    ax_ole_adv, ax_ole_unadv, ax_ole_enuma, ax_ole_misc, ax_ole_cs
};

/* IOleControl */
static HRESULT WINAPI ax_ctrl_qi(IOleControl *p, REFIID r, void **v) { return ax_common_qi(ax_from_ctrl(p), r, v); }
static ULONG WINAPI ax_ctrl_ar(IOleControl *p) { return ax_common_addref(ax_from_ctrl(p)); }
static ULONG WINAPI ax_ctrl_rl(IOleControl *p) { return ax_common_release(ax_from_ctrl(p)); }
static HRESULT WINAPI ax_ctrl_gci(IOleControl *p, CONTROLINFO *ci) { (void)p;(void)ci; return E_NOTIMPL; }
static HRESULT WINAPI ax_ctrl_mn(IOleControl *p, MSG *m) { (void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI ax_ctrl_amb(IOleControl *p, DISPID d) { (void)p;(void)d; return S_OK; }
static HRESULT WINAPI ax_ctrl_frz(IOleControl *p, BOOL b) { (void)p; if (b) g_ax_freeze_true++; else g_ax_freeze_false++; return S_OK; }
static IOleControlVtbl g_ax_ctrl_vtbl = { ax_ctrl_qi, ax_ctrl_ar, ax_ctrl_rl, ax_ctrl_gci, ax_ctrl_mn, ax_ctrl_amb, ax_ctrl_frz };

/* IQuickActivate */
static HRESULT WINAPI ax_qa_qi(IQuickActivate *p, REFIID r, void **v) { return ax_common_qi(ax_from_qa(p), r, v); }
static ULONG WINAPI ax_qa_ar(IQuickActivate *p) { return ax_common_addref(ax_from_qa(p)); }
static ULONG WINAPI ax_qa_rl(IQuickActivate *p) { return ax_common_release(ax_from_qa(p)); }
static HRESULT WINAPI ax_qa_act(IQuickActivate *p, QACONTAINER *c, QACONTROL *ctrl)
{
    TestAxObj *self = ax_from_qa(p);
    g_ax_quickact++;
    CHECK(c != NULL && c->cbSize == sizeof(*c), "QuickActivate valid QACONTAINER");
    CHECK(c->pClientSite != NULL && c->pAdviseSink != NULL && c->pPropertyNotifySink != NULL,
          "QuickActivate provides ClientSite/AdviseSink/PropertyNotifySink");
    if (c->pClientSite) {
        IUnknown *u = NULL;
        CHECK(IOleClientSite_QueryInterface(c->pClientSite, &IID_IOleInPlaceSiteEx, (void **)&u) == S_OK && u != NULL,
              "Site supports IOleInPlaceSiteEx");
        if (u) IUnknown_Release(u);
        CHECK(IOleClientSite_QueryInterface(c->pClientSite, &IID_IBindHost, (void **)&u) == S_OK && u != NULL,
              "Site supports IBindHost");
        if (u) IUnknown_Release(u);
        CHECK(IOleClientSite_QueryInterface(c->pClientSite, &IID_IServiceProvider, (void **)&u) == S_OK && u != NULL,
              "Site supports IServiceProvider");
        if (u) IUnknown_Release(u);
        IOleClientSite_AddRef(c->pClientSite);
        if (self->site) IOleClientSite_Release(self->site);
        self->site = c->pClientSite;
    }
    if (ctrl) {
        ctrl->dwMiscStatus = OLEMISC_SETCLIENTSITEFIRST | OLEMISC_ACTIVATEWHENVISIBLE;
        ctrl->dwViewStatus = 0x18;
    }
    return S_OK;
}
static HRESULT WINAPI ax_qa_se(IQuickActivate *p, LPSIZEL s) { (void)p;(void)s; return S_OK; }
static HRESULT WINAPI ax_qa_ge(IQuickActivate *p, LPSIZEL s) { (void)p;(void)s; return S_OK; }
static IQuickActivateVtbl g_ax_qa_vtbl = { ax_qa_qi, ax_qa_ar, ax_qa_rl, ax_qa_act, ax_qa_se, ax_qa_ge };

/* IPersistPropertyBag */
static HRESULT WINAPI ax_bag_qi(IPersistPropertyBag *p, REFIID r, void **v) { return ax_common_qi(ax_from_bag(p), r, v); }
static ULONG WINAPI ax_bag_ar(IPersistPropertyBag *p) { return ax_common_addref(ax_from_bag(p)); }
static ULONG WINAPI ax_bag_rl(IPersistPropertyBag *p) { return ax_common_release(ax_from_bag(p)); }
static HRESULT WINAPI ax_bag_cls(IPersistPropertyBag *p, CLSID *c) { (void)p; if (c) *c = kCLSID_TestAxW4; return S_OK; }
static HRESULT WINAPI ax_bag_init(IPersistPropertyBag *p) { (void)p; g_ax_bag_initnew++; return S_OK; }
static HRESULT WINAPI ax_bag_load(IPersistPropertyBag *p, IPropertyBag *bag, IErrorLog *err)
{
    VARIANT v;
    HRESULT hr;
    IPropertyBag2 *bag2 = NULL;
    (void)p; (void)err;
    g_ax_bag_load++;
    CHECK(IPropertyBag_QueryInterface(bag, &IID_IPropertyBag2, (void **)&bag2) == S_OK && bag2 != NULL,
          "PropertyBag supports IPropertyBag2");
    if (bag2) IPropertyBag2_Release(bag2);

    VariantInit(&v);
    V_VT(&v) = VT_BSTR;
    hr = IPropertyBag_Read(bag, L"greeting", &v, NULL);
    CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) != NULL, "PropertyBag Read greeting");
    if (SUCCEEDED(hr) && V_VT(&v) == VT_BSTR && V_BSTR(&v)) {
        wcsncpy(g_ax_param_greeting, V_BSTR(&v), 63);
        g_ax_param_greeting[63] = 0;
    }
    VariantClear(&v);

    /* Non-numeric string coerced to VT_I4 must fail DISP_E_TYPEMISMATCH without clobbering v */
    V_VT(&v) = VT_I4;
    V_I4(&v) = 0x12345678;
    hr = IPropertyBag_Read(bag, L"greeting", &v, NULL);
    CHECK(hr == DISP_E_TYPEMISMATCH && V_VT(&v) == VT_I4 && V_I4(&v) == 0x12345678,
          "PropertyBag Read type mismatch preserves variant (hr=0x%lx)", (unsigned long)hr);

    /* Numeric string coerced to VT_I4 */
    V_VT(&v) = VT_I4;
    V_I4(&v) = -1;
    hr = IPropertyBag_Read(bag, L"count", &v, NULL);
    CHECK(hr == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 7, "PropertyBag Read count=7");
    if (SUCCEEDED(hr) && V_VT(&v) == VT_I4) g_ax_param_count = V_I4(&v);

    /* Missing property returns E_INVALIDARG without clobbering v */
    V_VT(&v) = VT_I4;
    V_I4(&v) = 0x55AA55AA;
    hr = IPropertyBag_Read(bag, L"missing_param", &v, NULL);
    CHECK(hr == E_INVALIDARG && V_VT(&v) == VT_I4 && V_I4(&v) == 0x55AA55AA,
          "PropertyBag Read missing preserves variant (hr=0x%lx)", (unsigned long)hr);
    return S_OK;
}
static HRESULT WINAPI ax_bag_save(IPersistPropertyBag *p, IPropertyBag *b, BOOL c, BOOL s) { (void)p;(void)b;(void)c;(void)s; return S_OK; }
static IPersistPropertyBagVtbl g_ax_bag_vtbl = { ax_bag_qi, ax_bag_ar, ax_bag_rl, ax_bag_cls, ax_bag_init, ax_bag_load, ax_bag_save };

/* IObjectSafety */
static HRESULT WINAPI ax_safe_qi(IObjectSafety *p, REFIID r, void **v) { return ax_common_qi(ax_from_safe(p), r, v); }
static ULONG WINAPI ax_safe_ar(IObjectSafety *p) { return ax_common_addref(ax_from_safe(p)); }
static ULONG WINAPI ax_safe_rl(IObjectSafety *p) { return ax_common_release(ax_from_safe(p)); }
static HRESULT WINAPI ax_safe_get(IObjectSafety *p, REFIID r, DWORD *sup, DWORD *ena)
{
    (void)p;(void)r;
    if (sup) *sup = INTERFACESAFE_FOR_UNTRUSTED_CALLER | INTERFACESAFE_FOR_UNTRUSTED_DATA;
    if (ena) *ena = 0;
    return S_OK;
}
static HRESULT WINAPI ax_safe_set(IObjectSafety *p, REFIID r, DWORD m, DWORD e)
{
    (void)p;(void)r;(void)m;(void)e;
    g_ax_safety_set++;
    return S_OK;
}
static IObjectSafetyVtbl g_ax_safe_vtbl = { ax_safe_qi, ax_safe_ar, ax_safe_rl, ax_safe_get, ax_safe_set };

/* IDispatch */
static HRESULT WINAPI ax_disp_qi(IDispatch *p, REFIID r, void **v) { return ax_common_qi(ax_from_disp(p), r, v); }
static ULONG WINAPI ax_disp_ar(IDispatch *p) { return ax_common_addref(ax_from_disp(p)); }
static ULONG WINAPI ax_disp_rl(IDispatch *p) { return ax_common_release(ax_from_disp(p)); }
static HRESULT WINAPI ax_disp_tic(IDispatch *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI ax_disp_ti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_disp_ids(IDispatch *p, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)p;(void)r;(void)l;
    if (!names || !ids || c == 0) return E_INVALIDARG;
    if (_wcsicmp(names[0], L"ping") == 0) { ids[0] = DISPID_AX_PING; return S_OK; }
    if (_wcsicmp(names[0], L"magicVal") == 0) { ids[0] = DISPID_AX_VAL; return S_OK; }
    if (_wcsicmp(names[0], L"axCollideOne") == 0) { ids[0] = DISPID_AX_COLLIDE1; return S_OK; }
    if (_wcsicmp(names[0], L"axCollideSix") == 0) { ids[0] = DISPID_AX_COLLIDE6; return S_OK; }
    ids[0] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI ax_disp_inv(IDispatch *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p;(void)r;(void)l;(void)f;(void)dp;(void)ei;(void)ae;
    if (id == DISPID_READYSTATE) {
        if (vr) { V_VT(vr) = VT_I4; V_I4(vr) = READYSTATE_COMPLETE; }
        return S_OK;
    }
    if (id == DISPID_SECURITYCTX) {
        g_ax_secctx_calls++;
        return DISP_E_MEMBERNOTFOUND;
    }
    if (id == DISPID_AX_PING) {
        g_ax_ping_calls++;
        if (vr) { V_VT(vr) = VT_I4; V_I4(vr) = 4242; }
        return S_OK;
    }
    if (id == DISPID_AX_VAL) {
        g_ax_prop_gets++;
        if (vr) { V_VT(vr) = VT_I4; V_I4(vr) = 9001; }
        return S_OK;
    }
    if (id == DISPID_AX_COLLIDE1) {
        if (vr) { V_VT(vr) = VT_I4; V_I4(vr) = 1111; }
        return S_OK;
    }
    if (id == DISPID_AX_COLLIDE6) {
        if (vr) { V_VT(vr) = VT_I4; V_I4(vr) = 6666; }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl g_ax_disp_vtbl = { ax_disp_qi, ax_disp_ar, ax_disp_rl, ax_disp_tic, ax_disp_ti, ax_disp_ids, ax_disp_inv };

static HRESULT WINAPI ax_custom_qi(ITestAxCustom *p, REFIID r, void **v) { return ax_common_qi(ax_from_custom(p), r, v); }
static ULONG   WINAPI ax_custom_ar(ITestAxCustom *p) { return ax_common_addref(ax_from_custom(p)); }
static ULONG   WINAPI ax_custom_rl(ITestAxCustom *p) { return ax_common_release(ax_from_custom(p)); }
static HRESULT WINAPI ax_custom_add6(ITestAxCustom *p, int a, int b, int c, int d, int e, int f, int *out)
{
    (void)p;
    if (!out) return E_POINTER;
    *out = a + b + c + d + e + f;
    return S_OK;
}
static const ITestAxCustomVtbl g_ax_custom_vtbl = { ax_custom_qi, ax_custom_ar, ax_custom_rl, ax_custom_add6 };

/* ClassFactory for TestAxObj */
static HRESULT WINAPI axcf_qi(IClassFactory *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *v = p; return S_OK; }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI axcf_ar(IClassFactory *p) { (void)p; return 2; }
static ULONG WINAPI axcf_rl(IClassFactory *p) { (void)p; return 1; }
static HRESULT WINAPI axcf_create(IClassFactory *p, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    TestAxObj *obj = (TestAxObj *)calloc(1, sizeof(*obj));
    if (!obj) return E_OUTOFMEMORY;
    obj->ole_iface.lpVtbl  = &g_ax_ole_vtbl;
    obj->ctrl_iface.lpVtbl = &g_ax_ctrl_vtbl;
    obj->qa_iface.lpVtbl   = &g_ax_qa_vtbl;
    obj->bag_iface.lpVtbl  = &g_ax_bag_vtbl;
    obj->safe_iface.lpVtbl = &g_ax_safe_vtbl;
    obj->disp_iface.lpVtbl = &g_ax_disp_vtbl;
    obj->custom_iface.lpVtbl = &g_ax_custom_vtbl;
    g_ax_created++;
    InterlockedIncrement(&g_ax_refs);
    HRESULT hr = ax_common_qi(obj, riid, ppv);
    ax_common_release(obj);
    return hr;
}
static HRESULT WINAPI axcf_lock(IClassFactory *p, BOOL f) { (void)p;(void)f; return S_OK; }
static IClassFactoryVtbl g_axcf_vtbl = { axcf_qi, axcf_ar, axcf_rl, axcf_create, axcf_lock };
static IClassFactory g_axcf = { &g_axcf_vtbl };

/* ================================================================== Tests */

static void test_inline_script_and_execscript(void)
{
    const char *html =
        "<html><head></head>"
        "<body onload=\"window.loadedFlag = 77;\">"
        "<div id=\"msg\">initial</div>"
        "<button id=\"btn\" onclick=\"window.clickCount = (window.clickCount || 0) + 1;\">Go</button>"
        "<script type=\"text/javascript\">"
        "  window.wineProp = 42;"
        "  document.getElementById('msg').innerHTML = 'mutated_by_js';"
        "</script>"
        "<script language=\"vbscript\">"
        "  vbProp = 314\r\n"
        "  window.status = \"vb_ran\"\r\n"
        "</script>"
        "</body></html>";

    IHTMLDocument2 *doc = load_doc_html(html);
    CHECK(doc != NULL, "load_doc_html succeeded");
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3 != NULL,
          "QI IHTMLDocument3");

    /* 1. Verify inline <script> mutated DOM */
    IHTMLElement *msg = NULL;
    BSTR bid = SysAllocString(L"msg");
    CHECK(IHTMLDocument3_getElementById(doc3, bid, &msg) == S_OK && msg != NULL, "getElementById('msg')");
    SysFreeString(bid);
    if (msg) {
        BSTR ih = NULL;
        CHECK(IHTMLElement_get_innerHTML(msg, &ih) == S_OK && ih && wcscmp(ih, L"mutated_by_js") == 0,
              "inline <script> mutated DOM innerHTML (got '%ls')", ih ? ih : L"(null)");
        SysFreeString(ih);
        IHTMLElement_Release(msg);
    }

    /* 2. Verify window.wineProp case-insensitive lookup & GetMemberName casing preservation */
    IHTMLWindow2 *win = NULL;
    CHECK(IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win != NULL, "get_parentWindow");
    if (win) {
        VARIANT v;
        DISPID id = -1;
        CHECK(get_win_prop(win, L"WINEprop", fdexNameCaseInsensitive, &v, &id) == S_OK &&
              V_VT(&v) == VT_I4 && V_I4(&v) == 42,
              "window.wineProp == 42 via case-insensitive GetDispID");
        VariantClear(&v);

        IDispatchEx *wdx = NULL;
        CHECK(IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&wdx) == S_OK && wdx != NULL,
              "window QI IDispatchEx");
        if (wdx) {
            BSTR mname = NULL;
            CHECK(IDispatchEx_GetMemberName(wdx, id, &mname) == S_OK && mname && wcscmp(mname, L"wineProp") == 0,
                  "GetMemberName preserves 'wineProp' casing (got '%ls')", mname ? mname : L"(null)");
            SysFreeString(mname);

            DISPID cg1 = -1, cg2 = -2;
            BSTR b1 = SysAllocString(L"coLLecTgarbAGE");
            BSTR b2 = SysAllocString(L"CollectGarbage");
            CHECK(IDispatchEx_GetDispID(wdx, b1, fdexNameCaseInsensitive, &cg1) == S_OK, "GetDispID coLLecTgarbAGE");
            CHECK(IDispatchEx_GetDispID(wdx, b2, 0, &cg2) == S_OK && cg1 == cg2, "CollectGarbage DISPID parity");
            SysFreeString(b1);
            SysFreeString(b2);
            IDispatchEx_Release(wdx);
        }

        /* 3. Verify VBScript <script> executed (global var exposed on window + window.status mutated) */
        CHECK(get_win_prop(win, L"vbProp", fdexNameCaseInsensitive, &v, NULL) == S_OK &&
              V_VT(&v) == VT_I2 && V_I2(&v) == 314,
              "VBScript <script> global vbProp == 314 via window (vt=%d val=%d)",
              V_VT(&v), V_VT(&v) == VT_I2 ? (int)V_I2(&v) : (int)V_I4(&v));
        VariantClear(&v);
        {
            BSTR wst = NULL;
            CHECK(IHTMLWindow2_get_status(win, &wst) == S_OK && wst && wcscmp(wst, L"vb_ran") == 0,
                  "VBScript <script> set window.status == 'vb_ran' (got '%ls')", wst ? wst : L"(null)");
            SysFreeString(wst);
        }

        /* 4. Verify <body onload="..."> executed */
        CHECK(get_win_prop(win, L"loadedFlag", 0, &v, NULL) == S_OK &&
              V_VT(&v) == VT_I4 && V_I4(&v) == 77,
              "<body onload> set window.loadedFlag == 77");
        VariantClear(&v);

        /* 5. Verify inline onclick="..." attribute fires on click() */
        IHTMLElement *btn = NULL;
        BSTR bbtn = SysAllocString(L"btn");
        CHECK(IHTMLDocument3_getElementById(doc3, bbtn, &btn) == S_OK && btn != NULL, "getElementById('btn')");
        SysFreeString(bbtn);
        if (btn) {
            CHECK(IHTMLElement_click(btn) == S_OK, "btn.click() #1");
            CHECK(IHTMLElement_click(btn) == S_OK, "btn.click() #2");
            CHECK(get_win_prop(win, L"clickCount", 0, &v, NULL) == S_OK &&
                  V_VT(&v) == VT_I4 && V_I4(&v) == 2,
                  "inline onclick incremented window.clickCount to 2");
            VariantClear(&v);
            IHTMLElement_Release(btn);
        }

        /* 6. window.execScript (JScript, VBScript, invalid lang -> CO_E_CLASSSTRING) */
        VARIANT ret;
        VariantInit(&ret);
        BSTR bjs = SysAllocString(L"window.execJsVal = 999;");
        BSTR bljs = SysAllocString(L"JavaScript");
        CHECK(IHTMLWindow2_execScript(win, bjs, bljs, &ret) == S_OK, "execScript JScript");
        SysFreeString(bjs); SysFreeString(bljs);
        VariantClear(&ret);
        CHECK(get_win_prop(win, L"execJsVal", 0, &v, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 999,
              "execScript JScript set window.execJsVal == 999");
        VariantClear(&v);

        BSTR bvbs = SysAllocString(L"execVbVal = 888");
        BSTR blvbs = SysAllocString(L"VBScript");
        CHECK(IHTMLWindow2_execScript(win, bvbs, blvbs, &ret) == S_OK, "execScript VBScript");
        SysFreeString(bvbs); SysFreeString(blvbs);
        VariantClear(&ret);
        CHECK(get_win_prop(win, L"execVbVal", fdexNameCaseInsensitive, &v, NULL) == S_OK && V_VT(&v) == VT_I2 && V_I2(&v) == 888,
              "execScript VBScript global execVbVal == 888 via window (vt=%d val=%d)",
              V_VT(&v), V_VT(&v) == VT_I2 ? (int)V_I2(&v) : (int)V_I4(&v));
        VariantClear(&v);

        BSTR bcode = SysAllocString(L"1");
        BSTR bbad  = SysAllocString(L"NoSuchScriptEngine_W4");
        V_VT(&ret) = 100;
        HRESULT hr_bad = IHTMLWindow2_execScript(win, bcode, bbad, &ret);
        CHECK(hr_bad == CO_E_CLASSSTRING && V_VT(&ret) == 100,
              "execScript invalid lang returns CO_E_CLASSSTRING without clobbering ret (hr=0x%lx vt=%d)",
              (unsigned long)hr_bad, V_VT(&ret));
        SysFreeString(bcode); SysFreeString(bbad);

        /* 7. javascript: URL via navigate & location.href */
        BSTR bnav = SysAllocString(L"javascript:window.jsNav = 555;");
        CHECK(IHTMLWindow2_navigate(win, bnav) == S_OK, "window.navigate('javascript:...')");
        SysFreeString(bnav);
        CHECK(get_win_prop(win, L"jsNav", 0, &v, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 555,
              "javascript: navigate set window.jsNav == 555");
        VariantClear(&v);

        IHTMLLocation *loc = NULL;
        CHECK(IHTMLWindow2_get_location(win, &loc) == S_OK && loc != NULL, "get_location");
        if (loc) {
            BSTR bloc = SysAllocString(L"javascript:window.jsLoc = 666;");
            CHECK(IHTMLLocation_put_href(loc, bloc) == S_OK, "location.put_href('javascript:...')");
            SysFreeString(bloc);
            CHECK(get_win_prop(win, L"jsLoc", 0, &v, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 666,
                  "javascript: location.href set window.jsLoc == 666");
            VariantClear(&v);
            IHTMLLocation_Release(loc);
        }

        /* 8. setTimeout string code + IDispatch callback + clearTimeout */
        LONG tid1 = 0, tid2 = 0, tid3 = 0;
        BSTR bt1 = SysAllocString(L"window.timerStrVal = 123;");
        BSTR bt3 = SysAllocString(L"window.timerCancelled = 999;");
        CHECK(IHTMLWindow2_setTimeout(win, bt1, 15, NULL, &tid1) == S_OK && tid1 > 0, "setTimeout(BSTR)");
        CHECK(IHTMLWindow2_setTimeout(win, bt3, 15, NULL, &tid3) == S_OK && tid3 > 0, "setTimeout(BSTR cancel)");
        CHECK(IHTMLWindow2_clearTimeout(win, tid3) == S_OK, "clearTimeout");
        SysFreeString(bt1); SysFreeString(bt3);

        TimerCbObj cb = { &g_tcb_vtbl, 1, 0 };
        IHTMLWindow3 *win3 = NULL;
        CHECK(IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow3, (void **)&win3) == S_OK && win3 != NULL,
              "QI IHTMLWindow3");
        if (win3) {
            VARIANT vcb;
            VariantInit(&vcb);
            V_VT(&vcb) = VT_DISPATCH;
            V_DISPATCH(&vcb) = (IDispatch *)&cb;
            CHECK(IHTMLWindow3_setTimeout(win3, &vcb, 15, NULL, &tid2) == S_OK && tid2 > 0, "setTimeout(IDispatch)");
            IHTMLWindow3_Release(win3);
        }

        for (int tries = 0; tries < 40; tries++) {
            pump_messages(16);
            if (cb.calls > 0 && get_win_prop(win, L"timerStrVal", 0, &v, NULL) == S_OK) {
                VariantClear(&v);
                break;
            }
            Sleep(10);
        }
        CHECK(get_win_prop(win, L"timerStrVal", 0, &v, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 123,
              "setTimeout string evaluated window.timerStrVal == 123");
        VariantClear(&v);
        CHECK(cb.calls == 1, "setTimeout IDispatch callback invoked once (got %d)", cb.calls);
        CHECK(get_win_prop(win, L"timerCancelled", 0, &v, NULL) != S_OK, "cleared timer did not fire");

        /* Bad-pointer probes on Window script/timer APIs */
        CHECK(IHTMLWindow2_setTimeout(win, NULL, 10, NULL, NULL) == E_POINTER, "setTimeout(NULL timerID) -> E_POINTER");
        CHECK(IHTMLWindow2_setTimeout(win, NULL, 10, NULL, (LONG *)0x1) == E_POINTER, "setTimeout(0x1 timerID) -> E_POINTER");
        CHECK(IHTMLWindow2_execScript(win, (BSTR)0x1, NULL, NULL) == E_INVALIDARG, "execScript(0x1 code) -> E_INVALIDARG");
        CHECK(IHTMLWindow2_execScript(win, NULL, NULL, (VARIANT *)0x1) == E_POINTER, "execScript(0x1 ret) -> E_POINTER");

        IHTMLWindow2_Release(win);
    }

    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

static void test_activex_object_hosting(void)
{
    DWORD reg_cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_TestAxW4, (IUnknown *)&g_axcf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject TestAxW4 (hr=0x%lx)", (unsigned long)hr);
    if (FAILED(hr)) return;

    const char *html =
        "<html><head></head><body>"
        "<object id=\"axobj\" classid=\"clsid:" TEST_AX_W4_STR "\" width=\"240\" height=\"120\">"
        "  <param name=\"greeting\" value=\"hello_activex\">"
        "  <param name=\"count\" value=\"7\">"
        "</object>"
        "<script type=\"text/javascript\">"
        "  window.axPingRes = axobj.ping();"
        "  window.axMagic = axobj.magicVal;"
        "</script>"
        "</body></html>";

    IHTMLDocument2 *doc = load_doc_html(html);
    CHECK(doc != NULL, "load_doc_html with <object> succeeded");
    if (doc) {
        CHECK(g_ax_created == 1, "ActiveX CoCreateInstance called once (got %d)", g_ax_created);
        CHECK(g_ax_safety_set >= 1, "IObjectSafety::SetInterfaceSafetyOptions called");
        CHECK(g_ax_freeze_true == 1 && g_ax_freeze_false == 1,
              "IOleControl::FreezeEvents TRUE/FALSE balanced (%d/%d)", g_ax_freeze_true, g_ax_freeze_false);
        CHECK(g_ax_quickact == 1, "IQuickActivate::QuickActivate called");
        CHECK(g_ax_bag_load == 1, "IPersistPropertyBag::Load called");
        CHECK(wcscmp(g_ax_param_greeting, L"hello_activex") == 0,
              "PropertyBag param greeting == 'hello_activex' (got '%ls')", g_ax_param_greeting);
        CHECK(g_ax_param_count == 7, "PropertyBag param count == 7 (got %ld)", g_ax_param_count);
        CHECK(g_ax_doverb == 1, "IOleObject::DoVerb(INPLACEACTIVATE) called");
        CHECK(g_ax_ping_calls == 1, "Script called axobj.ping() (got %d)", g_ax_ping_calls);
        CHECK(g_ax_prop_gets == 1, "Script read axobj.magicVal (got %d)", g_ax_prop_gets);
        CHECK(g_ax_secctx_calls >= 2, "DISPID_SECURITYCTX checked on ActiveX calls");

        IHTMLWindow2 *win = NULL;
        if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
            VARIANT v;
            CHECK(get_win_prop(win, L"axPingRes", 0, &v, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 4242,
                  "window.axPingRes == 4242");
            VariantClear(&v);
            CHECK(get_win_prop(win, L"axMagic", 0, &v, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 9001,
                  "window.axMagic == 9001");
            VariantClear(&v);
            IHTMLWindow2_Release(win);
        }

        IHTMLDocument3 *doc3 = NULL;
        if (IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3) {
            IHTMLElement *el = NULL;
            BSTR bid = SysAllocString(L"axobj");
            if (IHTMLDocument3_getElementById(doc3, bid, &el) == S_OK && el) {
                IHTMLObjectElement *obj = NULL;
                CHECK(IHTMLElement_QueryInterface(el, &IID_IHTMLObjectElement, (void **)&obj) == S_OK && obj != NULL,
                      "QI IHTMLObjectElement");
                if (obj) {
                    IDispatch *axd = NULL;
                    CHECK(IHTMLObjectElement_get_object(obj, &axd) == S_OK && axd != NULL, "get_object returns IDispatch");
                    if (axd) IDispatch_Release(axd);

                    BSTR cid = NULL;
                    CHECK(IHTMLObjectElement_get_classid(obj, &cid) == S_OK && cid != NULL &&
                          _wcsicmp(cid, L"clsid:" TEST_AX_W4_STR) == 0,
                          "get_classid matches");
                    SysFreeString(cid);

                    /* 64-slot COM wrapper ABI test (slot-3 7-arg method forwarding on x64 & i386) */
                    ITestAxCustom *cust = NULL;
                    CHECK(IHTMLElement_QueryInterface(el, &IID_ITestAxCustom, (void **)&cust) == S_OK && cust != NULL,
                          "QI custom ActiveX interface via 64-slot wrapper");
                    if (cust) {
                        int sum = 0;
                        CHECK(cust->lpVtbl->Add6(cust, 1, 2, 3, 4, 5, 6, &sum) == S_OK && sum == 21,
                              "64-slot wrapper forwarded 7-arg Add6 -> 21 (got %d)", sum);
                        cust->lpVtbl->Release(cust);
                    }

                    /* Colliding ActiveX DISPIDs (1=innerHTML, 6=id) must be remapped disjointly from DOM built-ins */
                    IDispatchEx *el_dx = NULL;
                    CHECK(IHTMLElement_QueryInterface(el, &IID_IDispatchEx, (void **)&el_dx) == S_OK && el_dx != NULL,
                          "QI IDispatchEx on <object>");
                    if (el_dx) {
                        DISPID d1 = -1, d6 = -1;
                        BSTR n1 = SysAllocString(L"axCollideOne");
                        BSTR n6 = SysAllocString(L"axCollideSix");
                        CHECK(IDispatchEx_GetDispID(el_dx, n1, 0, &d1) == S_OK && d1 >= 0x40000000,
                              "axCollideOne remapped DISPID >= 0x40000000 (got 0x%lx)", (unsigned long)d1);
                        CHECK(IDispatchEx_GetDispID(el_dx, n6, 0, &d6) == S_OK && d6 >= 0x40000000 && d6 != d1,
                              "axCollideSix remapped DISPID >= 0x40000000 (got 0x%lx)", (unsigned long)d6);
                        SysFreeString(n1);
                        SysFreeString(n6);

                        DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                        VARIANT vr;
                        VariantInit(&vr);
                        CHECK(IDispatchEx_InvokeEx(el_dx, d1, 0, DISPATCH_PROPERTYGET, &dp0, &vr, NULL, NULL) == S_OK &&
                              V_VT(&vr) == VT_I4 && V_I4(&vr) == 1111,
                              "axCollideOne (raw DISPID 1) returns 1111 (vt=%d val=%ld)", V_VT(&vr), V_I4(&vr));
                        VariantClear(&vr);
                        CHECK(IDispatchEx_InvokeEx(el_dx, d6, 0, DISPATCH_PROPERTYGET, &dp0, &vr, NULL, NULL) == S_OK &&
                              V_VT(&vr) == VT_I4 && V_I4(&vr) == 6666,
                              "axCollideSix (raw DISPID 6) returns 6666 (vt=%d val=%ld)", V_VT(&vr), V_I4(&vr));
                        VariantClear(&vr);

                        /* Verify DOM built-in 'id' still works cleanly */
                        BSTR el_id = NULL;
                        CHECK(IHTMLElement_get_id(el, &el_id) == S_OK && el_id && wcscmp(el_id, L"axobj") == 0,
                              "<object> built-in id still 'axobj'");
                        SysFreeString(el_id);

                        /* Unwritable pvarRes probe on InvokeEx */
                        CHECK(IDispatchEx_InvokeEx(el_dx, d1, 0, DISPATCH_PROPERTYGET, &dp0, (VARIANT *)0x1, NULL, NULL) == E_POINTER,
                              "InvokeEx(0x1 pvarRes) -> E_POINTER");
                        IDispatchEx_Release(el_dx);
                    }

                    /* Direct IDispatch::GetIDsOfNames + IDispatch::Invoke on <object> (non-IDispatchEx callers / VBScript) */
                    IDispatch *el_disp = NULL;
                    CHECK(IHTMLElement_QueryInterface(el, &IID_IDispatch, (void **)&el_disp) == S_OK && el_disp != NULL,
                          "QI IDispatch on <object>");
                    if (el_disp) {
                        LPOLESTR nm_c1 = L"axCollideOne";
                        LPOLESTR nm_pg = L"ping";
                        DISPID id_c1 = -1, id_pg = -1;
                        DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                        VARIANT vr;
                        VariantInit(&vr);
                        CHECK(IDispatch_GetIDsOfNames(el_disp, &IID_NULL, &nm_c1, 1, 0, &id_c1) == S_OK && id_c1 >= 0x40000000,
                              "IDispatch::GetIDsOfNames('axCollideOne') remapped >= 0x40000000");
                        CHECK(IDispatch_Invoke(el_disp, id_c1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vr, NULL, NULL) == S_OK &&
                              V_VT(&vr) == VT_I4 && V_I4(&vr) == 1111,
                              "IDispatch::Invoke('axCollideOne') -> 1111 (vt=%d val=%ld)", V_VT(&vr), V_I4(&vr));
                        VariantClear(&vr);
                        CHECK(IDispatch_GetIDsOfNames(el_disp, &IID_NULL, &nm_pg, 1, 0, &id_pg) == S_OK && id_pg >= 0x40000000,
                              "IDispatch::GetIDsOfNames('ping') remapped >= 0x40000000");
                        CHECK(IDispatch_Invoke(el_disp, id_pg, &IID_NULL, 0, DISPATCH_METHOD, &dp0, &vr, NULL, NULL) == S_OK &&
                              V_VT(&vr) == VT_I4 && V_I4(&vr) == 4242,
                              "IDispatch::Invoke('ping') -> 4242 (vt=%d val=%ld)", V_VT(&vr), V_I4(&vr));
                        VariantClear(&vr);
                        IDispatch_Release(el_disp);
                    }

                    /* Bad-pointer probes on IHTMLObjectElement */
                    CHECK(IHTMLObjectElement_get_object(obj, NULL) == E_POINTER, "get_object(NULL) -> E_POINTER");
                    CHECK(IHTMLObjectElement_get_object(obj, (IDispatch **)0x1) == E_POINTER, "get_object(0x1) -> E_POINTER");
                    CHECK(IHTMLObjectElement_get_classid(obj, (BSTR *)0x1) == E_POINTER, "get_classid(0x1) -> E_POINTER");

                    IHTMLObjectElement2 *obj2 = NULL;
                    CHECK(IHTMLObjectElement_QueryInterface(obj, &IID_IHTMLObjectElement2, (void **)&obj2) == S_OK && obj2 != NULL,
                          "QI IHTMLObjectElement2");
                    if (obj2) {
                        CHECK(IHTMLObjectElement2_put_classid(obj2, (BSTR)0x1) == E_INVALIDARG,
                              "put_classid(0x1) -> E_INVALIDARG");
                        IHTMLObjectElement2_Release(obj2);
                    }
                    IHTMLObjectElement_Release(obj);
                }
                IHTMLElement_Release(el);
            }
            SysFreeString(bid);
            IHTMLDocument3_Release(doc3);
        }

        /* Document teardown must cleanly close ActiveX control with ZERO refcount leaks */
        IHTMLDocument2_Release(doc);
        CHECK(g_ax_close == 1, "ActiveX IOleObject::Close called on doc destroy (got %d)", g_ax_close);
        CHECK(g_ax_set_cs_null == 1, "ActiveX SetClientSite(NULL) called on doc destroy (got %d)", g_ax_set_cs_null);
        CHECK(g_ax_refs == 0, "ActiveX refcount leaked: %ld", g_ax_refs);
    }

    CoRevokeClassObject(reg_cookie);
}

static void test_hardening_and_lifecycle(void)
{
    /* 1. Mid-script document.open/write/close (replacing script_host_ while exec_script is on stack: zero UAF) */
    {
        IHTMLDocument2 *doc = load_doc_html("<html><body><div id=\"old\">old</div></body></html>");
        CHECK(doc != NULL, "hardening: load doc for mid-script replace");
        if (doc) {
            IHTMLWindow2 *win = NULL;
            if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
                VARIANT ret;
                VariantInit(&ret);
                BSTR code = SysAllocString(L"document.open(); document.write('<div id=\"replaced\">fresh</div>'); document.close();");
                BSTR lang = SysAllocString(L"JavaScript");
                HRESULT hr = IHTMLWindow2_execScript(win, code, lang, &ret);
                CHECK(SUCCEEDED(hr), "mid-script document.write replace succeeded without UAF (hr=0x%lx)", (unsigned long)hr);
                SysFreeString(code);
                SysFreeString(lang);
                VariantClear(&ret);
                IHTMLWindow2_Release(win);
            }
            IHTMLDocument3 *doc3 = NULL;
            if (IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3) {
                IHTMLElement *rep = NULL;
                BSTR bid = SysAllocString(L"replaced");
                CHECK(IHTMLDocument3_getElementById(doc3, bid, &rep) == S_OK && rep != NULL,
                      "mid-script document.write created #replaced");
                if (rep) IHTMLElement_Release(rep);
                SysFreeString(bid);
                IHTMLDocument3_Release(doc3);
            }
            IHTMLDocument2_Release(doc);
        }
    }

    /* 2. Recursion cap on execScript and onclick="this.click()" (no stack overflow) */
    {
        IHTMLDocument2 *doc = load_doc_html("<html><body><button id=\"rec\" onclick=\"this.click();\">R</button></body></html>");
        CHECK(doc != NULL, "hardening: load doc for recursion cap");
        if (doc) {
            IHTMLDocument3 *doc3 = NULL;
            if (IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3) {
                IHTMLElement *rec = NULL;
                BSTR bid = SysAllocString(L"rec");
                if (IHTMLDocument3_getElementById(doc3, bid, &rec) == S_OK && rec) {
                    IHTMLElement_click(rec);
                    CHECK(1, "recursive onclick='this.click()' returned safely");
                    IHTMLElement_Release(rec);
                }
                SysFreeString(bid);
                IHTMLDocument3_Release(doc3);
            }
            IHTMLWindow2 *win = NULL;
            if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
                VARIANT ret;
                VariantInit(&ret);
                BSTR code = SysAllocString(L"function r(){ window.execScript('r()','JavaScript'); } r();");
                BSTR lang = SysAllocString(L"JavaScript");
                IHTMLWindow2_execScript(win, code, lang, &ret);
                CHECK(1, "self-recursive window.execScript terminated safely without stack overflow");
                SysFreeString(code);
                SysFreeString(lang);
                VariantClear(&ret);
                IHTMLWindow2_Release(win);
            }
            IHTMLDocument2_Release(doc);
        }
    }

    /* 3. Cycle teardown: var d = document; window.d = document; document.selfRef = document; -> Close + SetClientSite(NULL) -> refs == 0 */
    {
        IHTMLDocument2 *doc = load_doc_html(
            "<html><body><script>var d = document; window.d = document; document.selfRef = document;</script></body></html>");
        CHECK(doc != NULL, "hardening: load doc for cycle teardown");
        if (doc) {
            IOleObject *ole = NULL;
            if (IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&ole) == S_OK && ole) {
                CHECK(IOleObject_Close(ole, OLECLOSE_NOSAVE) == S_OK, "IOleObject::Close breaks script/expando cycles");
                CHECK(IOleObject_SetClientSite(ole, NULL) == S_OK, "IOleObject::SetClientSite(NULL)");
                IOleObject_Release(ole);
            }
            ULONG rem = IHTMLDocument2_Release(doc);
            CHECK(rem == 0, "cycle teardown left zero leaked document refs (rem=%lu)", (unsigned long)rem);
        }
    }

    /* 4. Malformed DISPPARAMS (overflow cArgs, >64 cArgs, and page-boundary OOB rgvarg) on doc, win, elem */
    {
        IHTMLDocument2 *doc = load_doc_html("<html><body><div id=\"d1\">x</div></body></html>");
        CHECK(doc != NULL, "hardening: load doc for malformed DISPPARAMS");
        if (doc) {
            /* Guard page: 1 valid VARIANT right before PAGE_NOACCESS */
            char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD oldp = 0;
            if (pages) VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            VARIANT *edge_arg = pages ? (VARIANT *)(pages + 4096 - sizeof(VARIANT)) : NULL;
            if (edge_arg) {
                VariantInit(edge_arg);
                V_VT(edge_arg) = VT_BSTR;
                V_BSTR(edge_arg) = SysAllocString(L"d1");
            }

            DISPPARAMS dp_ovf  = { edge_arg, NULL, 0x10000001u, 0 };
            DISPPARAMS dp_big  = { edge_arg, NULL, 100u, 0 };
            DISPPARAMS dp_oob  = { edge_arg, NULL, 2u, 0 };
            VARIANT res;
            VariantInit(&res);

            /* Document getElementById */
            LPOLESTR nm_gebi = L"getElementById";
            DISPID id_gebi = -1;
            if (IHTMLDocument2_GetIDsOfNames(doc, &IID_NULL, &nm_gebi, 1, 0, &id_gebi) == S_OK) {
                CHECK(IHTMLDocument2_Invoke(doc, id_gebi, &IID_NULL, 0, DISPATCH_METHOD, &dp_ovf, &res, NULL, NULL) == E_INVALIDARG,
                      "doc.getElementById(cArgs=0x10000001) -> E_INVALIDARG");
                CHECK(IHTMLDocument2_Invoke(doc, id_gebi, &IID_NULL, 0, DISPATCH_METHOD, &dp_big, &res, NULL, NULL) == E_INVALIDARG,
                      "doc.getElementById(cArgs=100) -> E_INVALIDARG");
                if (edge_arg)
                    CHECK(IHTMLDocument2_Invoke(doc, id_gebi, &IID_NULL, 0, DISPATCH_METHOD, &dp_oob, &res, NULL, NULL) == E_INVALIDARG,
                          "doc.getElementById(cArgs=2 at guard page) -> E_INVALIDARG");
            }

            /* Window execScript */
            IHTMLWindow2 *win = NULL;
            if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
                LPOLESTR nm_es = L"execScript";
                DISPID id_es = -1;
                if (IHTMLWindow2_GetIDsOfNames(win, &IID_NULL, &nm_es, 1, 0, &id_es) == S_OK) {
                    CHECK(IHTMLWindow2_Invoke(win, id_es, &IID_NULL, 0, DISPATCH_METHOD, &dp_ovf, &res, NULL, NULL) == E_INVALIDARG,
                          "win.execScript(cArgs=0x10000001) -> E_INVALIDARG");
                    CHECK(IHTMLWindow2_Invoke(win, id_es, &IID_NULL, 0, DISPATCH_METHOD, &dp_big, &res, NULL, NULL) == E_INVALIDARG,
                          "win.execScript(cArgs=100) -> E_INVALIDARG");
                    if (edge_arg)
                        CHECK(IHTMLWindow2_Invoke(win, id_es, &IID_NULL, 0, DISPATCH_METHOD, &dp_oob, &res, NULL, NULL) == E_INVALIDARG,
                              "win.execScript(cArgs=2 at guard page) -> E_INVALIDARG");
                }
                IHTMLWindow2_Release(win);
            }

            /* Element getAttribute */
            IHTMLDocument3 *doc3 = NULL;
            if (IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3) {
                IHTMLElement *el = NULL;
                BSTR bid = SysAllocString(L"d1");
                if (IHTMLDocument3_getElementById(doc3, bid, &el) == S_OK && el) {
                    LPOLESTR nm_ga = L"getAttribute";
                    DISPID id_ga = -1;
                    if (IHTMLElement_GetIDsOfNames(el, &IID_NULL, &nm_ga, 1, 0, &id_ga) == S_OK) {
                        CHECK(IHTMLElement_Invoke(el, id_ga, &IID_NULL, 0, DISPATCH_METHOD, &dp_ovf, &res, NULL, NULL) == E_INVALIDARG,
                              "elem.getAttribute(cArgs=0x10000001) -> E_INVALIDARG");
                        if (edge_arg)
                            CHECK(IHTMLElement_Invoke(el, id_ga, &IID_NULL, 0, DISPATCH_METHOD, &dp_oob, &res, NULL, NULL) == E_INVALIDARG,
                                  "elem.getAttribute(cArgs=2 at guard page) -> E_INVALIDARG");
                    }
                    IHTMLElement_Release(el);
                }
                SysFreeString(bid);
                IHTMLDocument3_Release(doc3);
            }

            if (edge_arg) VariantClear(edge_arg);
            if (pages) VirtualFree(pages, 0, MEM_RELEASE);
            IHTMLDocument2_Release(doc);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitialize(NULL);
    CHECK(SUCCEEDED(hr), "CoInitialize");

    test_inline_script_and_execscript();
    test_activex_object_hosting();
    test_hardening_and_lifecycle();

    CoUninitialize();
    printf("Checks: %d, Failures: %d\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_P2_MSHTML_W4_1440 OK\n");
        return 0;
    }
    return 1;
}
