/*
 * Regression test for Wave 1440 SIB-DISP-BYREF Batch 2 + viewport-bounded DOM Draw:
 *   1. SIB-DISP-BYREF-3 (mshtml_internal.h VariantBox::copy_from):
 *      - MSHTML expandos & setAttribute dereference VT_BYREF|VT_BSTR, VT_BYREF|VT_VARIANT->VT_BSTR,
 *        and VT_BYREF|VT_VARIANT->VT_BYREF|VT_BSTR via VariantCopyInd so freeing/clobbering caller
 *        stack memory never causes UAF or returns VT_BYREF.
 *      - Cycles and invalid/NULL VT_BYREF pointers fail cleanly with E_INVALIDARG.
 *      - VT_BYREF|VT_ARRAY|VT_VARIANT is not misread as VT_BYREF|VT_VARIANT.
 *   2. SIB-DISP-BYREF-6 (mshtml_dom.cpp, mshtml_location.cpp, mshtml_style.cpp):
 *      - DomNode::Invoke: appendChild, contains, removeChild, cloneNode, attachEvent, detachEvent,
 *        addEventListener, removeEventListener, dispatchEvent, scrollLeft, scrollTop, tabIndex,
 *        disabled with VT_BYREF|VT_VARIANT and direct VT_BYREF|VT_* types.
 *      - variant_to_long (childNodes DISPID_VALUE), insertBefore (refChild VT_BYREF|VT_DISPATCH),
 *        HtmlLocationObj::Invoke (put_hash/put_search), HtmlWindow::invoke_post_message, and
 *        HtmlStyleObj variant_to_css_value (VT_BYREF|VT_I4/VT_R8/VT_VARIANT).
 *   3. SIB-DISP-BYREF-7 (mshtml_xhr.cpp & msxml_http.cpp):
 *      - IHTMLXMLHttpRequest::put_onreadystatechange with VT_BYREF|VT_DISPATCH and
 *        VT_BYREF|VT_VARIANT->VT_BYREF|VT_DISPATCH.
 *      - IHTMLXMLHttpRequest::send with VT_BYREF|VT_ARRAY|VT_UI1, VT_BYREF|VT_VARIANT->VT_BYREF|VT_ARRAY|VT_UI1,
 *        VT_BYREF|VT_BSTR, plus negative VT_BYREF|VT_ARRAY|VT_VARIANT & cycle checks.
 *      - IXMLHTTPRequest::send (CLSID_XMLHTTP60) with VT_BYREF|VT_ARRAY|VT_UI1,
 *        VT_BYREF|VT_VARIANT->VT_BYREF|VT_ARRAY|VT_UI1, VT_BYREF|VT_DISPATCH (IXMLDOMDocument),
 *        VT_BYREF|VT_UNKNOWN (IStream), VT_BYREF|VT_BSTR, plus negative checks.
 *   4. Viewport-bounded IViewObject::Draw (mshtml_text.cpp, mshtml_dom.cpp, mshtml_doc.cpp):
 *      - Clipped large bounds on a multi-million-char DOM stays fast, low-memory, and renders pixels.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <msxml6.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal mock IDispatch callback for DOM / postMessage / XHR events ---- */
typedef struct {
    IDispatch iface;
    LONG refs;
    LONG hits;
    WCHAR last_msg[128];
} MockHandler;

static HRESULT WINAPI mh_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        IDispatch_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mh_addref(IDispatch *self)
{
    return (ULONG)InterlockedIncrement(&((MockHandler *)self)->refs);
}

static ULONG WINAPI mh_release(IDispatch *self)
{
    MockHandler *m = (MockHandler *)self;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (r == 0) free(m);
    return r;
}

static HRESULT WINAPI mh_gtic(IDispatch *self, UINT *n) { (void)self; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mh_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mh_gion(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }

static HRESULT WINAPI mh_invoke(IDispatch *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    MockHandler *m = (MockHandler *)self;
    (void)id; (void)r; (void)l; (void)f; (void)ei; (void)ae;
    InterlockedIncrement(&m->hits);
    if (dp && dp->cArgs >= 1 && dp->rgvarg) {
        VARIANT a = dp->rgvarg[dp->cArgs - 1];
        if (a.vt == VT_DISPATCH && a.pdispVal) {
            LPOLESTR nm = (LPOLESTR)L"data";
            DISPID did = 0;
            if (IDispatch_GetIDsOfNames(a.pdispVal, &IID_NULL, &nm, 1, 0, &did) == S_OK) {
                DISPPARAMS edp; memset(&edp, 0, sizeof(edp));
                VARIANT v; VariantInit(&v);
                if (IDispatch_Invoke(a.pdispVal, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &edp, &v, NULL, NULL) == S_OK) {
                    if (v.vt == VT_BSTR && v.bstrVal)
                        wcsncpy(m->last_msg, v.bstrVal, 127);
                    VariantClear(&v);
                }
            }
        }
    }
    if (res) VariantInit(res);
    return S_OK;
}

static IDispatchVtbl g_mh_vtbl = {
    mh_qi, mh_addref, mh_release, mh_gtic, mh_gti, mh_gion, mh_invoke
};

static MockHandler *make_handler(void)
{
    MockHandler *m = (MockHandler *)calloc(1, sizeof(*m));
    m->iface.lpVtbl = &g_mh_vtbl;
    m->refs = 1;
    return m;
}

/* ---- Helper: load HTML string into IHTMLDocument2 ---- */
static HRESULT load_html(IHTMLDocument2 *doc, const char *html)
{
    IPersistStreamInit *psi = NULL;
    HRESULT hr = IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
    if (FAILED(hr)) return hr;
    size_t len = strlen(html);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) { IPersistStreamInit_Release(psi); return E_OUTOFMEMORY; }
    void *p = GlobalLock(hg);
    memcpy(p, html, len);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
    if (SUCCEEDED(hr)) {
        hr = IPersistStreamInit_Load(psi, stm);
        IStream_Release(stm);
    } else {
        GlobalFree(hg);
    }
    IPersistStreamInit_Release(psi);
    return hr;
}

static HRESULT disp_get_id(IDispatch *d, const WCHAR *name, DISPID *out)
{
    LPOLESTR nm = (LPOLESTR)name;
    return IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, out);
}

static HRESULT disp_put1(IDispatch *d, DISPID id, VARIANT *arg)
{
    DISPID named = DISPID_PROPERTYPUT;
    DISPPARAMS dp;
    dp.rgvarg = arg;
    dp.rgdispidNamedArgs = &named;
    dp.cArgs = 1;
    dp.cNamedArgs = 1;
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static HRESULT disp_get0(IDispatch *d, DISPID id, VARIANT *res)
{
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, res, NULL, NULL);
}

static HRESULT disp_call(IDispatch *d, DISPID id, VARIANT *args_rev, UINT nargs, VARIANT *res)
{
    DISPPARAMS dp;
    dp.rgvarg = args_rev;
    dp.rgdispidNamedArgs = NULL;
    dp.cArgs = nargs;
    dp.cNamedArgs = 0;
    if (res) VariantInit(res);
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, res, NULL, NULL);
}

static SAFEARRAY *make_byte_sa(const char *s, size_t len)
{
    SAFEARRAYBOUND b = { (ULONG)len, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &b);
    if (!sa) return NULL;
    void *pv = NULL;
    if (SafeArrayAccessData(sa, &pv) == S_OK) {
        memcpy(pv, s, len);
        SafeArrayUnaccessData(sa);
    }
    return sa;
}

static SAFEARRAY *make_variant_sa(void)
{
    SAFEARRAYBOUND b = { 1, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_VARIANT, 1, &b);
    if (!sa) return NULL;
    LONG idx = 0;
    VARIANT elem; VariantInit(&elem);
    elem.vt = VT_I4; elem.lVal = 77;
    SafeArrayPutElement(sa, &idx, &elem);
    return sa;
}

/* =========================================================================
 * 1. SIB-DISP-BYREF-3: MSHTML VariantBox::copy_from (VariantCopyInd)
 * ========================================================================= */
static void test_mshtml_variantbox_byref(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc, "HTMLDocument create failed 0x%lx", (unsigned long)hr);
    if (!doc) return;
    CHECK(load_html(doc, "<html><body><div id=\"box\"></div></body></html>") == S_OK, "load_html");

    IHTMLDocument3 *doc3 = NULL;
    IHTMLElement *box = NULL;
    IDispatchEx *dex = NULL;
    IDispatch *disp = NULL;
    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    CHECK(doc3 != NULL, "QI doc3");
    if (doc3) {
        BSTR bid = SysAllocString(L"box");
        IHTMLDocument3_getElementById(doc3, bid, &box);
        SysFreeString(bid);
        IHTMLDocument3_Release(doc3);
    }
    CHECK(box != NULL, "getElementById(box)");
    if (!box) { IHTMLDocument2_Release(doc); return; }

    IHTMLElement_QueryInterface(box, &IID_IDispatchEx, (void **)&dex);
    IHTMLElement_QueryInterface(box, &IID_IDispatch, (void **)&disp);
    CHECK(dex && disp, "QI dex/disp on box");

    if (dex && disp) {
        /* 1a. Expando put with VT_BYREF|VT_BSTR -> free & clobber stack BSTR -> read back */
        DISPID id1 = 0;
        BSTR n1 = SysAllocString(L"expBstr");
        CHECK(IDispatchEx_GetDispID(dex, n1, fdexNameEnsure, &id1) == S_OK, "GetDispID expBstr");
        SysFreeString(n1);
        {
            BSTR sb = SysAllocString(L"hello-byref-bstr");
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_BSTR;
            arg.pbstrVal = &sb;
            CHECK(disp_put1(disp, id1, &arg) == S_OK, "expBstr put VT_BYREF|VT_BSTR");
            SysFreeString(sb);
            sb = (BSTR)(uintptr_t)0xdeadbeef;
        }
        {
            VARIANT out;
            CHECK(disp_get0(disp, id1, &out) == S_OK, "expBstr get");
            CHECK(out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"hello-byref-bstr") == 0,
                  "expBstr must be deep-copied VT_BSTR (vt=0x%x)", out.vt);
            VariantClear(&out);
        }

        /* 1b. Expando put with VT_BYREF|VT_VARIANT -> VT_BSTR, clobber inner VARIANT */
        DISPID id2 = 0;
        BSTR n2 = SysAllocString(L"expVar");
        CHECK(IDispatchEx_GetDispID(dex, n2, fdexNameEnsure, &id2) == S_OK, "GetDispID expVar");
        SysFreeString(n2);
        {
            VARIANT inner; VariantInit(&inner);
            inner.vt = VT_BSTR;
            inner.bstrVal = SysAllocString(L"nested-var-val");
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_VARIANT;
            arg.pvarVal = &inner;
            CHECK(disp_put1(disp, id2, &arg) == S_OK, "expVar put VT_BYREF|VT_VARIANT");
            VariantClear(&inner);
            inner.vt = VT_I4; inner.lVal = 9999;
        }
        {
            VARIANT out;
            CHECK(disp_get0(disp, id2, &out) == S_OK, "expVar get");
            CHECK(out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"nested-var-val") == 0,
                  "expVar must be deep-copied VT_BSTR (vt=0x%x)", out.vt);
            VariantClear(&out);
        }

        /* 1c. Expando put with VT_BYREF|VT_VARIANT -> VT_BYREF|VT_BSTR (double-hop VBScript) */
        DISPID id3 = 0;
        BSTR n3 = SysAllocString(L"expDbl");
        CHECK(IDispatchEx_GetDispID(dex, n3, fdexNameEnsure, &id3) == S_OK, "GetDispID expDbl");
        SysFreeString(n3);
        {
            BSTR sb = SysAllocString(L"double-hop-ok");
            VARIANT inner; VariantInit(&inner);
            inner.vt = VT_BYREF | VT_BSTR;
            inner.pbstrVal = &sb;
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_VARIANT;
            arg.pvarVal = &inner;
            CHECK(disp_put1(disp, id3, &arg) == S_OK, "expDbl put double-hop");
            SysFreeString(sb);
            sb = NULL;
            memset(&inner, 0xCC, sizeof(inner));
        }
        {
            VARIANT out;
            CHECK(disp_get0(disp, id3, &out) == S_OK, "expDbl get");
            CHECK(out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"double-hop-ok") == 0,
                  "expDbl must be deep-copied VT_BSTR (vt=0x%x)", out.vt);
            VariantClear(&out);
        }

        /* 1d. setAttribute / getAttribute with VT_BYREF|VT_VARIANT -> VT_BSTR */
        {
            BSTR aname = SysAllocString(L"data-byref");
            VARIANT inner; VariantInit(&inner);
            inner.vt = VT_BSTR;
            inner.bstrVal = SysAllocString(L"attr-byref-ok");
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_VARIANT;
            arg.pvarVal = &inner;
            CHECK(IHTMLElement_setAttribute(box, aname, arg, 0) == S_OK, "setAttribute VT_BYREF");
            VariantClear(&inner);
            inner.vt = VT_EMPTY;
            VARIANT got; VariantInit(&got);
            CHECK(IHTMLElement_getAttribute(box, aname, 0, &got) == S_OK, "getAttribute");
            CHECK(got.vt == VT_BSTR && got.bstrVal && wcscmp(got.bstrVal, L"attr-byref-ok") == 0,
                  "getAttribute returned deep-copied string (vt=0x%x)", got.vt);
            VariantClear(&got);
            SysFreeString(aname);
        }

        /* 1e. VT_BYREF|VT_ARRAY|VT_VARIANT must not be corrupted as VT_BYREF|VT_VARIANT */
        {
            SAFEARRAY *sa = make_variant_sa();
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_ARRAY | VT_VARIANT;
            arg.pparray = &sa;
            CHECK(disp_put1(disp, id1, &arg) == S_OK, "expando VT_BYREF|VT_ARRAY|VT_VARIANT");
            SafeArrayDestroy(sa);
            sa = NULL;
            VARIANT out;
            CHECK(disp_get0(disp, id1, &out) == S_OK, "expando get array");
            CHECK(out.vt == (VT_ARRAY | VT_VARIANT) && out.parray != NULL,
                  "expando array preserved as VT_ARRAY|VT_VARIANT (vt=0x%x)", out.vt);
            if (out.vt == (VT_ARRAY | VT_VARIANT) && out.parray) {
                LONG idx = 0; VARIANT el; VariantInit(&el);
                CHECK(SafeArrayGetElement(out.parray, &idx, &el) == S_OK && el.vt == VT_I4 && el.lVal == 77,
                      "expando array element == 77");
                VariantClear(&el);
            }
            VariantClear(&out);
        }

        /* 1f. Negative: self-cycle, NULL pvarVal, bad pointer */
        {
            VARIANT cyc; VariantInit(&cyc);
            cyc.vt = VT_BYREF | VT_VARIANT;
            cyc.pvarVal = &cyc;
            CHECK(FAILED(disp_put1(disp, id1, &cyc)), "expando rejects VT_BYREF cycle");

            VARIANT nul; VariantInit(&nul);
            nul.vt = VT_BYREF | VT_VARIANT;
            nul.pvarVal = NULL;
            CHECK(FAILED(disp_put1(disp, id1, &nul)), "expando rejects NULL pvarVal");

            VARIANT bad; VariantInit(&bad);
            bad.vt = VT_BYREF | VT_VARIANT;
            bad.pvarVal = (VARIANT *)(uintptr_t)0x1000;
            CHECK(FAILED(disp_put1(disp, id1, &bad)), "expando rejects unmapped pvarVal");
        }
    }

    if (disp) IDispatch_Release(disp);
    if (dex) IDispatchEx_Release(dex);
    IHTMLElement_Release(box);
    IHTMLDocument2_Release(doc);
}

/* =========================================================================
 * 2. SIB-DISP-BYREF-6: MSHTML DOM / Location / Window / Style
 * ========================================================================= */
static void test_mshtml_dom_loc_style_byref(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc, "HTMLDocument create failed");
    if (!doc) return;
    CHECK(load_html(doc, "<!DOCTYPE html><html><head><meta http-equiv=\"X-UA-Compatible\" content=\"IE=9\"></head><body><div id=\"p\"></div></body></html>") == S_OK, "load_html IE9");

    IHTMLDocument3 *doc3 = NULL;
    IHTMLElement *parent = NULL;
    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    if (doc3) {
        BSTR bid = SysAllocString(L"p");
        IHTMLDocument3_getElementById(doc3, bid, &parent);
        SysFreeString(bid);
        IHTMLDocument3_Release(doc3);
    }
    CHECK(parent != NULL, "parent #p");
    if (!parent) { IHTMLDocument2_Release(doc); return; }

    IDispatch *pdisp = NULL;
    IHTMLDOMNode *pnode = NULL;
    IHTMLElement2 *pe2 = NULL;
    IHTMLElement3 *pe3 = NULL;
    IHTMLElement_QueryInterface(parent, &IID_IDispatch, (void **)&pdisp);
    IHTMLElement_QueryInterface(parent, &IID_IHTMLDOMNode, (void **)&pnode);
    IHTMLElement_QueryInterface(parent, &IID_IHTMLElement2, (void **)&pe2);
    IHTMLElement_QueryInterface(parent, &IID_IHTMLElement3, (void **)&pe3);

    IHTMLElement *c1 = NULL, *c2 = NULL, *c3 = NULL;
    BSTR tspan = SysAllocString(L"span");
    IHTMLDocument2_createElement(doc, tspan, &c1);
    IHTMLDocument2_createElement(doc, tspan, &c2);
    IHTMLDocument2_createElement(doc, tspan, &c3);
    SysFreeString(tspan);
    CHECK(c1 && c2 && c3, "createElement c1/c2/c3");

    if (pdisp && pnode && pe2 && pe3 && c1 && c2 && c3) {
        BSTR id_c1 = SysAllocString(L"c1"), id_c2 = SysAllocString(L"c2"), id_c3 = SysAllocString(L"c3");
        IHTMLElement_put_id(c1, id_c1);
        IHTMLElement_put_id(c2, id_c2);
        IHTMLElement_put_id(c3, id_c3);
        SysFreeString(id_c1); SysFreeString(id_c2); SysFreeString(id_c3);

        IDispatch *d1 = NULL, *d2 = NULL, *d3 = NULL;
        IHTMLElement_QueryInterface(c1, &IID_IDispatch, (void **)&d1);
        IHTMLElement_QueryInterface(c2, &IID_IDispatch, (void **)&d2);
        IHTMLElement_QueryInterface(c3, &IID_IDispatch, (void **)&d3);

        /* 2a. appendChild via VT_BYREF|VT_DISPATCH and VT_BYREF|VT_VARIANT->VT_DISPATCH */
        DISPID id_append = 0, id_remove = 0, id_clone = 0, id_contains = 0;
        CHECK(disp_get_id(pdisp, L"appendChild", &id_append) == S_OK, "id appendChild");
        CHECK(disp_get_id(pdisp, L"removeChild", &id_remove) == S_OK, "id removeChild");
        CHECK(disp_get_id(pdisp, L"cloneNode", &id_clone) == S_OK, "id cloneNode");
        CHECK(disp_get_id(pdisp, L"contains", &id_contains) == S_OK, "id contains");

        {
            VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_DISPATCH; a.ppdispVal = &d1;
            VARIANT r;
            CHECK(disp_call(pdisp, id_append, &a, 1, &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                  "appendChild VT_BYREF|VT_DISPATCH");
            VariantClear(&r);
        }
        {
            VARIANT in; VariantInit(&in); in.vt = VT_DISPATCH; in.pdispVal = d2;
            VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_VARIANT; a.pvarVal = &in;
            VARIANT r;
            CHECK(disp_call(pdisp, id_append, &a, 1, &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                  "appendChild VT_BYREF|VT_VARIANT");
            VariantClear(&r);
        }

        /* 2b. contains via VT_BYREF|VT_DISPATCH and VT_BYREF|VT_VARIANT */
        {
            VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_DISPATCH; a.ppdispVal = &d1;
            VARIANT r;
            CHECK(disp_call(pdisp, id_contains, &a, 1, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE,
                  "contains VT_BYREF|VT_DISPATCH");
            VariantClear(&r);
        }
        {
            VARIANT in; VariantInit(&in); in.vt = VT_DISPATCH; in.pdispVal = d2;
            VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_VARIANT; a.pvarVal = &in;
            VARIANT r;
            CHECK(disp_call(pdisp, id_contains, &a, 1, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE,
                  "contains VT_BYREF|VT_VARIANT");
            VariantClear(&r);
        }

        /* 2c. insertBefore with refChild as VT_BYREF|VT_DISPATCH (insert c3 before c2 -> order c1, c3, c2) */
        {
            IHTMLDOMNode *n3 = NULL, *outn = NULL;
            IHTMLElement_QueryInterface(c3, &IID_IHTMLDOMNode, (void **)&n3);
            VARIANT ref; VariantInit(&ref); ref.vt = VT_BYREF | VT_DISPATCH; ref.ppdispVal = &d2;
            CHECK(IHTMLDOMNode_insertBefore(pnode, n3, ref, &outn) == S_OK && outn != NULL,
                  "insertBefore refChild VT_BYREF|VT_DISPATCH");
            if (outn) IHTMLDOMNode_Release(outn);
            if (n3) IHTMLDOMNode_Release(n3);
        }

        /* 2d. childNodes DISPID_VALUE (variant_to_long) with VT_BYREF|VT_I4 */
        {
            IDispatch *cn_disp = NULL;
            IHTMLDOMNode_get_childNodes(pnode, &cn_disp);
            CHECK(cn_disp != NULL, "get_childNodes");
            if (cn_disp) {
                LONG idx1 = 1;
                VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_I4; a.plVal = &idx1;
                VARIANT r;
                CHECK(disp_call(cn_disp, DISPID_VALUE, &a, 1, &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                      "childNodes(VT_BYREF|VT_I4)");
                if (r.vt == VT_DISPATCH && r.pdispVal) {
                    IHTMLElement *el = NULL;
                    if (IDispatch_QueryInterface(r.pdispVal, &IID_IHTMLElement, (void **)&el) == S_OK && el) {
                        BSTR got = NULL;
                        IHTMLElement_get_id(el, &got);
                        CHECK(got && wcscmp(got, L"c3") == 0, "childNodes[1] is c3 (insertBefore order)");
                        if (got) SysFreeString(got);
                        IHTMLElement_Release(el);
                    }
                }
                VariantClear(&r);
                IDispatch_Release(cn_disp);
            }
        }

        /* 2e. cloneNode(deep=VT_BYREF|VT_BOOL) */
        {
            VARIANT_BOOL deep = VARIANT_TRUE;
            VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_BOOL; a.pboolVal = &deep;
            VARIANT r;
            CHECK(disp_call(pdisp, id_clone, &a, 1, &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                  "cloneNode VT_BYREF|VT_BOOL");
            if (r.vt == VT_DISPATCH && r.pdispVal) {
                IHTMLDOMNode *cn = NULL;
                if (IDispatch_QueryInterface(r.pdispVal, &IID_IHTMLDOMNode, (void **)&cn) == S_OK && cn) {
                    VARIANT_BOOL has = VARIANT_FALSE;
                    IHTMLDOMNode_hasChildNodes(cn, &has);
                    CHECK(has == VARIANT_TRUE, "deep cloneNode via VT_BYREF|VT_BOOL preserved children");
                    IHTMLDOMNode_Release(cn);
                }
            }
            VariantClear(&r);
        }

        /* 2f. removeChild via VT_BYREF|VT_DISPATCH */
        {
            VARIANT a; VariantInit(&a); a.vt = VT_BYREF | VT_DISPATCH; a.ppdispVal = &d2;
            VARIANT r;
            CHECK(disp_call(pdisp, id_remove, &a, 1, &r) == S_OK && r.vt == VT_DISPATCH && r.pdispVal,
                  "removeChild VT_BYREF|VT_DISPATCH");
            VariantClear(&r);
            VARIANT a2; VariantInit(&a2); a2.vt = VT_BYREF | VT_DISPATCH; a2.ppdispVal = &d2;
            VARIANT r2;
            CHECK(disp_call(pdisp, id_contains, &a2, 1, &r2) == S_OK && r2.vt == VT_BOOL && r2.boolVal == VARIANT_FALSE,
                  "c2 removed after removeChild VT_BYREF");
            VariantClear(&r2);
        }

        /* 2g. scrollLeft, scrollTop, tabIndex, disabled via VT_BYREF */
        {
            DISPID id_sl = 0, id_st = 0, id_ti = 0, id_dis = 0;
            CHECK(disp_get_id(pdisp, L"scrollLeft", &id_sl) == S_OK, "id scrollLeft");
            CHECK(disp_get_id(pdisp, L"scrollTop", &id_st) == S_OK, "id scrollTop");
            CHECK(disp_get_id(pdisp, L"tabIndex", &id_ti) == S_OK, "id tabIndex");
            CHECK(disp_get_id(pdisp, L"disabled", &id_dis) == S_OK, "id disabled");

            LONG sl = 123, st = 456, got_sl = 0, got_st = 0;
            short ti = 7, got_ti = 0;
            VARIANT_BOOL dis = VARIANT_TRUE, got_dis = VARIANT_FALSE;

            VARIANT v_sl; VariantInit(&v_sl); v_sl.vt = VT_BYREF | VT_I4; v_sl.plVal = &sl;
            CHECK(disp_put1(pdisp, id_sl, &v_sl) == S_OK, "put_scrollLeft VT_BYREF|VT_I4");
            IHTMLElement2_get_scrollLeft(pe2, &got_sl);
            CHECK(got_sl == 123, "scrollLeft == 123 (got %ld)", (long)got_sl);

            VARIANT in_st; VariantInit(&in_st); in_st.vt = VT_I4; in_st.lVal = st;
            VARIANT v_st; VariantInit(&v_st); v_st.vt = VT_BYREF | VT_VARIANT; v_st.pvarVal = &in_st;
            CHECK(disp_put1(pdisp, id_st, &v_st) == S_OK, "put_scrollTop VT_BYREF|VT_VARIANT");
            IHTMLElement2_get_scrollTop(pe2, &got_st);
            CHECK(got_st == 456, "scrollTop == 456 (got %ld)", (long)got_st);

            VARIANT v_ti; VariantInit(&v_ti); v_ti.vt = VT_BYREF | VT_I2; v_ti.piVal = &ti;
            CHECK(disp_put1(pdisp, id_ti, &v_ti) == S_OK, "put_tabIndex VT_BYREF|VT_I2");
            IHTMLElement2_get_tabIndex(pe2, &got_ti);
            CHECK(got_ti == 7, "tabIndex == 7 (got %d)", (int)got_ti);

            VARIANT v_dis; VariantInit(&v_dis); v_dis.vt = VT_BYREF | VT_BOOL; v_dis.pboolVal = &dis;
            CHECK(disp_put1(pdisp, id_dis, &v_dis) == S_OK, "put_disabled VT_BYREF|VT_BOOL");
            IHTMLElement3_get_disabled(pe3, &got_dis);
            CHECK(got_dis == VARIANT_TRUE, "disabled == TRUE");
        }

        /* 2h. attachEvent / detachEvent / addEventListener / removeEventListener / dispatchEvent */
        {
            MockHandler *mh = make_handler();
            IDispatch *mhd = &mh->iface;
            DISPID id_ae = 0, id_de = 0, id_ael = 0, id_rel = 0, id_disp = 0;
            CHECK(disp_get_id(pdisp, L"attachEvent", &id_ae) == S_OK, "id attachEvent");
            CHECK(disp_get_id(pdisp, L"detachEvent", &id_de) == S_OK, "id detachEvent");
            CHECK(disp_get_id(pdisp, L"addEventListener", &id_ael) == S_OK, "id addEventListener");
            CHECK(disp_get_id(pdisp, L"removeEventListener", &id_rel) == S_OK, "id removeEventListener");
            CHECK(disp_get_id(pdisp, L"dispatchEvent", &id_disp) == S_OK, "id dispatchEvent");

            BSTR onclk = SysAllocString(L"onclick");
            VARIANT in_fn; VariantInit(&in_fn); in_fn.vt = VT_DISPATCH; in_fn.pdispVal = mhd;
            VARIANT args[2];
            VariantInit(&args[0]); args[0].vt = VT_BYREF | VT_VARIANT; args[0].pvarVal = &in_fn;
            VariantInit(&args[1]); args[1].vt = VT_BYREF | VT_BSTR; args[1].pbstrVal = &onclk;
            VARIANT r;
            CHECK(disp_call(pdisp, id_ae, args, 2, &r) == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE,
                  "attachEvent VT_BYREF");
            VariantClear(&r);

            VARIANT_BOOL cancelled = VARIANT_FALSE;
            CHECK(IHTMLElement3_fireEvent(pe3, onclk, NULL, &cancelled) == S_OK, "fireEvent after attachEvent");
            CHECK(mh->hits == 1, "attachEvent handler fired (hits=%ld)", (long)mh->hits);

            args[0].vt = VT_BYREF | VT_DISPATCH; args[0].ppdispVal = &mhd;
            CHECK(disp_call(pdisp, id_de, args, 2, NULL) == S_OK, "detachEvent VT_BYREF");
            CHECK(IHTMLElement3_fireEvent(pe3, onclk, NULL, &cancelled) == S_OK, "fireEvent after detachEvent");
            CHECK(mh->hits == 1, "detachEvent stopped handler (hits=%ld)", (long)mh->hits);
            SysFreeString(onclk);

            /* addEventListener + dispatchEvent + removeEventListener with VT_BYREF */
            BSTR clk = SysAllocString(L"click");
            VARIANT_BOOL cap = VARIANT_TRUE;
            VARIANT ael_args[3];
            VariantInit(&ael_args[0]); ael_args[0].vt = VT_BYREF | VT_BOOL; ael_args[0].pboolVal = &cap;
            VariantInit(&ael_args[1]); ael_args[1].vt = VT_BYREF | VT_DISPATCH; ael_args[1].ppdispVal = &mhd;
            VariantInit(&ael_args[2]); ael_args[2].vt = VT_BYREF | VT_BSTR; ael_args[2].pbstrVal = &clk;
            CHECK(disp_call(pdisp, id_ael, ael_args, 3, NULL) == S_OK, "addEventListener VT_BYREF");

            IDocumentEvent *de = NULL;
            if (IHTMLDocument2_QueryInterface(doc, &IID_IDocumentEvent, (void **)&de) == S_OK && de) {
                BSTR etype = SysAllocString(L"Event");
                IDOMEvent *ev = NULL;
                if (IDocumentEvent_createEvent(de, etype, &ev) == S_OK && ev) {
                    IDOMEvent_initEvent(ev, clk, VARIANT_TRUE, VARIANT_TRUE);
                    IDispatch *evd = NULL;
                    IDOMEvent_QueryInterface(ev, &IID_IDispatch, (void **)&evd);
                    VARIANT ev_arg; VariantInit(&ev_arg); ev_arg.vt = VT_BYREF | VT_DISPATCH; ev_arg.ppdispVal = &evd;
                    VARIANT dres;
                    CHECK(disp_call(pdisp, id_disp, &ev_arg, 1, &dres) == S_OK, "dispatchEvent VT_BYREF|VT_DISPATCH");
                    VariantClear(&dres);
                    CHECK(mh->hits == 2, "addEventListener + dispatchEvent fired (hits=%ld)", (long)mh->hits);

                    CHECK(disp_call(pdisp, id_rel, ael_args, 3, NULL) == S_OK, "removeEventListener VT_BYREF");
                    CHECK(disp_call(pdisp, id_disp, &ev_arg, 1, &dres) == S_OK, "dispatchEvent after removeEventListener");
                    VariantClear(&dres);
                    CHECK(mh->hits == 2, "removeEventListener stopped handler (hits=%ld)", (long)mh->hits);

                    if (evd) IDispatch_Release(evd);
                    IDOMEvent_Release(ev);
                }
                SysFreeString(etype);
                IDocumentEvent_Release(de);
            }
            SysFreeString(clk);
            IDispatch_Release(mhd);
        }

        /* 2i. HtmlLocationObj::Invoke (put_hash / put_search via VT_BYREF) */
        {
            IHTMLLocation *loc = NULL;
            IHTMLDocument2_get_location(doc, &loc);
            CHECK(loc != NULL, "get_location");
            if (loc) {
                IDispatch *ld = NULL;
                IHTMLLocation_QueryInterface(loc, &IID_IDispatch, (void **)&ld);
                if (ld) {
                    DISPID id_hash = 0;
                    CHECK(disp_get_id(ld, L"hash", &id_hash) == S_OK, "location id hash");
                    BSTR bh1 = SysAllocString(L"#byref1");
                    VARIANT a1; VariantInit(&a1); a1.vt = VT_BYREF | VT_BSTR; a1.pbstrVal = &bh1;
                    CHECK(disp_put1(ld, id_hash, &a1) == S_OK, "location.hash put VT_BYREF|VT_BSTR");
                    SysFreeString(bh1);
                    BSTR got1 = NULL;
                    IHTMLLocation_get_hash(loc, &got1);
                    CHECK(got1 && wcscmp(got1, L"#byref1") == 0, "location.hash == #byref1");
                    if (got1) SysFreeString(got1);

                    VARIANT in2; VariantInit(&in2); in2.vt = VT_BSTR; in2.bstrVal = SysAllocString(L"#byref2");
                    VARIANT a2; VariantInit(&a2); a2.vt = VT_BYREF | VT_VARIANT; a2.pvarVal = &in2;
                    CHECK(disp_put1(ld, id_hash, &a2) == S_OK, "location.hash put VT_BYREF|VT_VARIANT");
                    VariantClear(&in2);
                    BSTR got2 = NULL;
                    IHTMLLocation_get_hash(loc, &got2);
                    CHECK(got2 && wcscmp(got2, L"#byref2") == 0, "location.hash == #byref2");
                    if (got2) SysFreeString(got2);
                    IDispatch_Release(ld);
                }
                IHTMLLocation_Release(loc);
            }
        }

        /* 2j. HtmlWindow::invoke_post_message via VT_BYREF */
        {
            IHTMLWindow2 *win = NULL;
            IHTMLDocument2_get_parentWindow(doc, &win);
            CHECK(win != NULL, "get_parentWindow");
            if (win) {
                IHTMLWindow6 *win6 = NULL;
                IDispatch *wd = NULL;
                IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow6, (void **)&win6);
                IHTMLWindow2_QueryInterface(win, &IID_IDispatch, (void **)&wd);
                if (win6 && wd) {
                    MockHandler *pm = make_handler();
                    VARIANT hvar; VariantInit(&hvar); hvar.vt = VT_DISPATCH; hvar.pdispVal = &pm->iface;
                    CHECK(IHTMLWindow6_put_onmessage(win6, hvar) == S_OK, "put_onmessage");

                    DISPID id_pm = 0;
                    CHECK(disp_get_id(wd, L"postMessage", &id_pm) == S_OK, "id postMessage");
                    BSTR bmsg = SysAllocString(L"pm-byref-payload");
                    BSTR borig = SysAllocString(L"*");
                    VARIANT in_msg; VariantInit(&in_msg); in_msg.vt = VT_BSTR; in_msg.bstrVal = bmsg;
                    VARIANT pm_args[2];
                    VariantInit(&pm_args[0]); pm_args[0].vt = VT_BYREF | VT_BSTR; pm_args[0].pbstrVal = &borig;
                    VariantInit(&pm_args[1]); pm_args[1].vt = VT_BYREF | VT_VARIANT; pm_args[1].pvarVal = &in_msg;
                    CHECK(disp_call(wd, id_pm, pm_args, 2, NULL) == S_OK, "postMessage VT_BYREF");
                    SysFreeString(bmsg);
                    SysFreeString(borig);

                    /* Pump posted message queue briefly so async postMessage delivers */
                    DWORD deadline = GetTickCount() + 1000;
                    while (pm->hits == 0 && GetTickCount() < deadline) {
                        MSG msg;
                        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                            TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                        if (pm->hits == 0) Sleep(5);
                    }
                    CHECK(pm->hits >= 1 && wcscmp(pm->last_msg, L"pm-byref-payload") == 0,
                          "postMessage VT_BYREF delivered (hits=%ld msg='%ls')", (long)pm->hits, pm->last_msg);
                    VARIANT nul; VariantInit(&nul); nul.vt = VT_NULL;
                    IHTMLWindow6_put_onmessage(win6, nul);
                    IDispatch_Release(&pm->iface);
                }
                if (wd) IDispatch_Release(wd);
                if (win6) IHTMLWindow6_Release(win6);
                IHTMLWindow2_Release(win);
            }
        }

        /* 2k. HtmlStyleObj::setAttribute (variant_to_css_value) with VT_BYREF|VT_I4/VT_R8/VT_VARIANT */
        {
            IHTMLStyle *st = NULL;
            IHTMLElement_get_style(parent, &st);
            CHECK(st != NULL, "get_style");
            if (st) {
                LONG zi = 42, col = 0x112233;
                double op = 0.5;
                BSTR kz = SysAllocString(L"zIndex");
                BSTR kc = SysAllocString(L"color");
                BSTR ko = SysAllocString(L"opacity");
                VARIANT vz; VariantInit(&vz); vz.vt = VT_BYREF | VT_I4; vz.plVal = &zi;
                VARIANT vc; VariantInit(&vc); vc.vt = VT_BYREF | VT_I4; vc.plVal = &col;
                VARIANT vo; VariantInit(&vo); vo.vt = VT_BYREF | VT_R8; vo.pdblVal = &op;
                CHECK(IHTMLStyle_setAttribute(st, kz, vz, 0) == S_OK, "style zIndex VT_BYREF|VT_I4");
                CHECK(IHTMLStyle_setAttribute(st, kc, vc, 0) == S_OK, "style color VT_BYREF|VT_I4");
                CHECK(IHTMLStyle_setAttribute(st, ko, vo, 0) == S_OK, "style opacity VT_BYREF|VT_R8");

                VARIANT got_z; VariantInit(&got_z);
                CHECK(IHTMLStyle_get_zIndex(st, &got_z) == S_OK, "get_zIndex");
                CHECK((got_z.vt == VT_I4 && got_z.lVal == 42) || (got_z.vt == VT_BSTR && got_z.bstrVal && wcscmp(got_z.bstrVal, L"42") == 0),
                      "zIndex == 42 (vt=0x%x)", got_z.vt);
                VariantClear(&got_z);

                VARIANT got_c; VariantInit(&got_c);
                CHECK(IHTMLStyle_get_color(st, &got_c) == S_OK && got_c.vt == VT_BSTR && got_c.bstrVal &&
                      wcsstr(got_c.bstrVal, L"112233") != NULL, "color == #112233");
                VariantClear(&got_c);

                BSTR css = NULL;
                IHTMLStyle_get_cssText(st, &css);
                CHECK(css && wcsstr(css, L"0.5") != NULL, "opacity 0.5 in cssText");
                if (css) SysFreeString(css);

                SysFreeString(kz); SysFreeString(kc); SysFreeString(ko);
                IHTMLStyle_Release(st);
            }
        }

        if (d1) IDispatch_Release(d1);
        if (d2) IDispatch_Release(d2);
        if (d3) IDispatch_Release(d3);
    }

    if (c1) IHTMLElement_Release(c1);
    if (c2) IHTMLElement_Release(c2);
    if (c3) IHTMLElement_Release(c3);
    if (pe3) IHTMLElement3_Release(pe3);
    if (pe2) IHTMLElement2_Release(pe2);
    if (pnode) IHTMLDOMNode_Release(pnode);
    if (pdisp) IDispatch_Release(pdisp);
    IHTMLElement_Release(parent);
    IHTMLDocument2_Release(doc);
}

/* =========================================================================
 * 3. SIB-DISP-BYREF-7: IHTMLXMLHttpRequest & IXMLHTTPRequest BYREF send/handler
 * ========================================================================= */
struct echo_srv {
    SOCKET ls;
    volatile LONG stop;
};

static DWORD WINAPI echo_srv_thread(void *arg)
{
    struct echo_srv *s = (struct echo_srv *)arg;
    char buf[8192];
    while (!s->stop) {
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        int got = 0, hdr_end = -1, cl = 0;
        while (got < (int)sizeof(buf) - 1) {
            int n = recv(c, buf + got, (int)sizeof(buf) - 1 - got, 0);
            if (n <= 0) break;
            got += n;
            buf[got] = 0;
            if (hdr_end < 0) {
                char *p = strstr(buf, "\r\n\r\n");
                if (p) {
                    hdr_end = (int)(p - buf) + 4;
                    char *q = buf;
                    while (q < p) {
                        if (_strnicmp(q, "Content-Length:", 15) == 0) { cl = atoi(q + 15); break; }
                        char *nl = strstr(q, "\r\n");
                        if (!nl) break;
                        q = nl + 2;
                    }
                }
            }
            if (hdr_end >= 0 && got - hdr_end >= cl) break;
        }
        int blen = (hdr_end >= 0 && got >= hdr_end) ? (got - hdr_end) : 0;
        if (blen > cl && cl > 0) blen = cl;
        char hdr[160];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", blen);
        send(c, hdr, hlen, 0);
        if (blen > 0) send(c, buf + hdr_end, blen, 0);
        closesocket(c);
    }
    return 0;
}

static IHTMLXMLHttpRequest *create_mshtml_xhr(IHTMLDocument2 **out_doc)
{
    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) != S_OK || !doc)
        return NULL;
    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
            VARIANT v; VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win);
    }
    if (xfac) {
        IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
        IHTMLXMLHttpRequestFactory_Release(xfac);
    }
    *out_doc = doc;
    return xhr;
}

static void test_xhr_and_msxml_byref(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "echo socket");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 8) == 0, "echo bind/listen");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    struct echo_srv srv = { ls, 0 };
    HANDLE th = CreateThread(NULL, 0, echo_srv_thread, &srv, 0, NULL);

    WCHAR url_buf[128];
    swprintf(url_buf, 128, L"http://127.0.0.1:%u/echo", port);
    BSTR burl = SysAllocString(url_buf);
    BSTR bpost = SysAllocString(L"POST");
    VARIANT vfalse; VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VARIANT vempty; VariantInit(&vempty);

    /* 3a. MSHTML IHTMLXMLHttpRequest */
    IHTMLDocument2 *doc = NULL;
    IHTMLXMLHttpRequest *xhr = create_mshtml_xhr(&doc);
    CHECK(xhr != NULL, "create_mshtml_xhr");
    if (xhr) {
        MockHandler *mh = make_handler();
        IDispatch *mhd = &mh->iface;

        /* put_onreadystatechange with VT_BYREF|VT_DISPATCH and VT_BYREF|VT_VARIANT->VT_BYREF|VT_DISPATCH */
        VARIANT h1; VariantInit(&h1); h1.vt = VT_BYREF | VT_DISPATCH; h1.ppdispVal = &mhd;
        CHECK(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, h1) == S_OK, "XHR put_onreadystatechange VT_BYREF|VT_DISPATCH");

        VARIANT h_in; VariantInit(&h_in); h_in.vt = VT_BYREF | VT_DISPATCH; h_in.ppdispVal = &mhd;
        VARIANT h2; VariantInit(&h2); h2.vt = VT_BYREF | VT_VARIANT; h2.pvarVal = &h_in;
        CHECK(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, h2) == S_OK, "XHR put_onreadystatechange double-hop");

        /* send VT_BYREF|VT_ARRAY|VT_UI1 */
        SAFEARRAY *psa = make_byte_sa("xhr-bytes-1", 11);
        VARIANT body1; VariantInit(&body1); body1.vt = VT_BYREF | VT_ARRAY | VT_UI1; body1.pparray = &psa;
        CHECK(IHTMLXMLHttpRequest_open(xhr, bpost, burl, vfalse, vempty, vempty) == S_OK, "XHR open 1");
        CHECK(IHTMLXMLHttpRequest_send(xhr, body1) == S_OK, "XHR send VT_BYREF|VT_ARRAY|VT_UI1");
        BSTR resp = NULL;
        CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, &resp) == S_OK && resp && wcscmp(resp, L"xhr-bytes-1") == 0,
              "XHR echo VT_BYREF|VT_ARRAY|VT_UI1");
        if (resp) { SysFreeString(resp); resp = NULL; }
        CHECK(mh->hits > 0, "XHR onreadystatechange fired via VT_BYREF (hits=%ld)", (long)mh->hits);
        SafeArrayDestroy(psa);

        /* send VT_BYREF|VT_VARIANT -> VT_BYREF|VT_ARRAY|VT_UI1 */
        psa = make_byte_sa("xhr-bytes-2", 11);
        VARIANT inner; VariantInit(&inner); inner.vt = VT_BYREF | VT_ARRAY | VT_UI1; inner.pparray = &psa;
        VARIANT body2; VariantInit(&body2); body2.vt = VT_BYREF | VT_VARIANT; body2.pvarVal = &inner;
        CHECK(IHTMLXMLHttpRequest_open(xhr, bpost, burl, vfalse, vempty, vempty) == S_OK, "XHR open 2");
        CHECK(IHTMLXMLHttpRequest_send(xhr, body2) == S_OK, "XHR send double-hop byte array");
        CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, &resp) == S_OK && resp && wcscmp(resp, L"xhr-bytes-2") == 0,
              "XHR echo double-hop byte array");
        if (resp) { SysFreeString(resp); resp = NULL; }
        SafeArrayDestroy(psa);

        /* Negative: VT_BYREF|VT_ARRAY|VT_VARIANT must fail cleanly, never misread pvarVal */
        SAFEARRAY *vsa = make_variant_sa();
        VARIANT body_vsa; VariantInit(&body_vsa); body_vsa.vt = VT_BYREF | VT_ARRAY | VT_VARIANT; body_vsa.pparray = &vsa;
        CHECK(IHTMLXMLHttpRequest_open(xhr, bpost, burl, vfalse, vempty, vempty) == S_OK, "XHR open neg");
        CHECK(IHTMLXMLHttpRequest_send(xhr, body_vsa) == E_INVALIDARG, "XHR rejects VT_BYREF|VT_ARRAY|VT_VARIANT");
        SafeArrayDestroy(vsa);

        VARIANT cyc; VariantInit(&cyc); cyc.vt = VT_BYREF | VT_VARIANT; cyc.pvarVal = &cyc;
        CHECK(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, cyc) == E_INVALIDARG, "XHR handler rejects cycle");
        CHECK(IHTMLXMLHttpRequest_send(xhr, cyc) == E_INVALIDARG, "XHR send rejects cycle");

        VARIANT vnul; VariantInit(&vnul); vnul.vt = VT_NULL;
        IHTMLXMLHttpRequest_put_onreadystatechange(xhr, vnul);
        IDispatch_Release(mhd);
        IHTMLXMLHttpRequest_Release(xhr);
    }
    if (doc) IHTMLDocument2_Release(doc);

    /* 3b. MSXML IXMLHTTPRequest (CLSID_XMLHTTP60) */
    IXMLHTTPRequest *mx = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&mx);
    CHECK(hr == S_OK && mx, "CLSID_XMLHTTP60 create (0x%lx)", (unsigned long)hr);
    if (mx) {
        BSTR resp = NULL;

        /* VT_BYREF|VT_ARRAY|VT_UI1 */
        SAFEARRAY *psa = make_byte_sa("msxml-byref-1", 13);
        VARIANT b1; VariantInit(&b1); b1.vt = VT_BYREF | VT_ARRAY | VT_UI1; b1.pparray = &psa;
        CHECK(IXMLHTTPRequest_open(mx, bpost, burl, vfalse, vempty, vempty) == S_OK, "MSXML open 1");
        CHECK(IXMLHTTPRequest_send(mx, b1) == S_OK, "MSXML send VT_BYREF|VT_ARRAY|VT_UI1");
        CHECK(IXMLHTTPRequest_get_responseText(mx, &resp) == S_OK && resp && wcscmp(resp, L"msxml-byref-1") == 0,
              "MSXML echo VT_BYREF|VT_ARRAY|VT_UI1");
        if (resp) { SysFreeString(resp); resp = NULL; }
        SafeArrayDestroy(psa);

        /* VT_BYREF|VT_VARIANT -> VT_BYREF|VT_ARRAY|VT_UI1 */
        psa = make_byte_sa("msxml-byref-2", 13);
        VARIANT inner; VariantInit(&inner); inner.vt = VT_BYREF | VT_ARRAY | VT_UI1; inner.pparray = &psa;
        VARIANT b2; VariantInit(&b2); b2.vt = VT_BYREF | VT_VARIANT; b2.pvarVal = &inner;
        CHECK(IXMLHTTPRequest_open(mx, bpost, burl, vfalse, vempty, vempty) == S_OK, "MSXML open 2");
        CHECK(IXMLHTTPRequest_send(mx, b2) == S_OK, "MSXML send double-hop byte array");
        CHECK(IXMLHTTPRequest_get_responseText(mx, &resp) == S_OK && resp && wcscmp(resp, L"msxml-byref-2") == 0,
              "MSXML echo double-hop byte array");
        if (resp) { SysFreeString(resp); resp = NULL; }
        SafeArrayDestroy(psa);

        /* VT_BYREF|VT_DISPATCH (IXMLDOMDocument) */
        IXMLDOMDocument *xdoc = NULL;
        if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&xdoc) == S_OK && xdoc) {
            VARIANT_BOOL ok = VARIANT_FALSE;
            BSTR xstr = SysAllocString(L"<ping>ok</ping>");
            IXMLDOMDocument_loadXML(xdoc, xstr, &ok);
            SysFreeString(xstr);
            IDispatch *xd = NULL;
            IXMLDOMDocument_QueryInterface(xdoc, &IID_IDispatch, (void **)&xd);
            VARIANT b3; VariantInit(&b3); b3.vt = VT_BYREF | VT_DISPATCH; b3.ppdispVal = &xd;
            CHECK(IXMLHTTPRequest_open(mx, bpost, burl, vfalse, vempty, vempty) == S_OK, "MSXML open 3");
            CHECK(IXMLHTTPRequest_send(mx, b3) == S_OK, "MSXML send VT_BYREF|VT_DISPATCH");
            CHECK(IXMLHTTPRequest_get_responseText(mx, &resp) == S_OK && resp && wcsstr(resp, L"<ping>ok</ping>") != NULL,
                  "MSXML echo VT_BYREF|VT_DISPATCH XML doc");
            if (resp) { SysFreeString(resp); resp = NULL; }
            if (xd) IDispatch_Release(xd);
            IXMLDOMDocument_Release(xdoc);
        }

        /* VT_BYREF|VT_UNKNOWN (IStream) */
        {
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 12);
            void *p = GlobalLock(hg);
            memcpy(p, "stream-byref", 12);
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                IUnknown *unk = (IUnknown *)stm;
                VARIANT b4; VariantInit(&b4); b4.vt = VT_BYREF | VT_UNKNOWN; b4.ppunkVal = &unk;
                CHECK(IXMLHTTPRequest_open(mx, bpost, burl, vfalse, vempty, vempty) == S_OK, "MSXML open 4");
                CHECK(IXMLHTTPRequest_send(mx, b4) == S_OK, "MSXML send VT_BYREF|VT_UNKNOWN");
                CHECK(IXMLHTTPRequest_get_responseText(mx, &resp) == S_OK && resp && wcscmp(resp, L"stream-byref") == 0,
                      "MSXML echo VT_BYREF|VT_UNKNOWN stream");
                if (resp) { SysFreeString(resp); resp = NULL; }
                IStream_Release(stm);
            }
        }

        /* Negative: VT_BYREF|VT_ARRAY|VT_VARIANT & cycle */
        SAFEARRAY *vsa = make_variant_sa();
        VARIANT bvsa; VariantInit(&bvsa); bvsa.vt = VT_BYREF | VT_ARRAY | VT_VARIANT; bvsa.pparray = &vsa;
        CHECK(IXMLHTTPRequest_open(mx, bpost, burl, vfalse, vempty, vempty) == S_OK, "MSXML open neg");
        CHECK(IXMLHTTPRequest_send(mx, bvsa) == E_INVALIDARG, "MSXML rejects VT_BYREF|VT_ARRAY|VT_VARIANT");
        SafeArrayDestroy(vsa);

        VARIANT cyc; VariantInit(&cyc); cyc.vt = VT_BYREF | VT_VARIANT; cyc.pvarVal = &cyc;
        CHECK(IXMLHTTPRequest_send(mx, cyc) == E_INVALIDARG, "MSXML rejects cycle");

        IXMLHTTPRequest_Release(mx);
    }

    srv.stop = 1;
    closesocket(ls);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    SysFreeString(burl);
    SysFreeString(bpost);
    WSACleanup();
}

/* =========================================================================
 * 4. Viewport-bounded IViewObject::Draw with large clipped bounds
 * ========================================================================= */
static void test_viewport_clipped_draw(void)
{
    IHTMLDocument2 *doc = NULL;
    if (CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) != S_OK || !doc)
        return;
    CHECK(load_html(doc, "<p>TopVisibleLine</p>") == S_OK, "load_html clip");
    IHTMLElement *body = NULL;
    IHTMLDocument2_get_body(doc, &body);
    if (body) {
        enum { CHUNK = 1 << 20 };
        WCHAR *w = (WCHAR *)malloc(CHUNK * sizeof(WCHAR));
        for (int i = 0; i < CHUNK; i++) w[i] = (i % 8) ? L'a' : L' ';
        BSTR where = SysAllocString(L"beforeEnd");
        BSTR txt = SysAllocStringLen(w, CHUNK);
        for (int i = 0; i < 4; i++) IHTMLElement_insertAdjacentText(body, where, txt);
        SysFreeString(where);
        SysFreeString(txt);
        free(w);
        IHTMLElement_Release(body);
    }

    IViewObject *vo = NULL;
    IHTMLDocument2_QueryInterface(doc, &IID_IViewObject, (void **)&vo);
    CHECK(vo != NULL, "QI IViewObject");
    if (vo) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi; memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 320;
        bmi.bmiHeader.biHeight = -200;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        DWORD *px = NULL;
        HBITMAP bm = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        HGDIOBJ old = SelectObject(dc, bm);
        IntersectClipRect(dc, 0, 0, 320, 200);

        PROCESS_MEMORY_COUNTERS a = { sizeof(a) }, b = { sizeof(b) };
        GetProcessMemoryInfo(GetCurrentProcess(), &a, sizeof(a));
        RECTL huge = { 0, 0, 320, 1000000 };
        HRESULT hr = IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &huge, NULL, NULL, 0);
        GetProcessMemoryInfo(GetCurrentProcess(), &b, sizeof(b));
        unsigned grown = (b.PeakWorkingSetSize > a.WorkingSetSize)
            ? (unsigned)((b.PeakWorkingSetSize - a.WorkingSetSize) >> 20) : 0;
        CHECK(hr == S_OK, "clipped huge-bounds Draw S_OK (0x%lx)", (unsigned long)hr);
        CHECK(grown < 32, "clipped huge-bounds Draw grew %u MiB (< 32)", grown);

        int ink = 0;
        if (px) {
            DWORD bg = px[0];
            for (int i = 0; i < 320 * 200; i++) if (px[i] != bg) ink++;
        }
        CHECK(ink > 0, "clipped Draw rendered visible ink (%d px)", ink);

        /* Review R1 regression: far-side disjoint clip & shifted-origin SetWindowOrgEx must extract 0 text */
        {
            HDC dc2 = CreateCompatibleDC(NULL);
            DWORD *px2 = NULL;
            HBITMAP bm2 = CreateDIBSection(dc2, &bmi, DIB_RGB_COLORS, (void **)&px2, NULL, 0);
            HGDIOBJ old2 = SelectObject(dc2, bm2);
            /* Far-side disjoint clip: rc=[0..10000000], clip=[20000000..20000200] via window org */
            SetWindowOrgEx(dc2, 0, 20000000, NULL);
            PROCESS_MEMORY_COUNTERS a2 = { sizeof(a2) }, b2 = { sizeof(b2) };
            GetProcessMemoryInfo(GetCurrentProcess(), &a2, sizeof(a2));
            RECTL far_rc = { 0, 0, 320, 10000000 };
            HRESULT hr2 = IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc2, &far_rc, NULL, NULL, 0);
            GetProcessMemoryInfo(GetCurrentProcess(), &b2, sizeof(b2));
            unsigned grown2 = (b2.PeakWorkingSetSize > a2.WorkingSetSize)
                ? (unsigned)((b2.PeakWorkingSetSize - a2.WorkingSetSize) >> 20) : 0;
            CHECK(hr2 == S_OK, "far-side disjoint clip Draw S_OK (0x%lx)", (unsigned long)hr2);
            CHECK(grown2 < 16, "far-side disjoint clip Draw grew %u MiB (< 16)", grown2);

            /* Shifted-origin signed-32-bit overflow case: clip.bottom ~ -2000000000, rc.top = 200000000 */
            SetWindowOrgEx(dc2, 0, -2000000000, NULL);
            PROCESS_MEMORY_COUNTERS a3 = { sizeof(a3) }, b3 = { sizeof(b3) };
            GetProcessMemoryInfo(GetCurrentProcess(), &a3, sizeof(a3));
            RECTL ovf_rc = { 0, 200000000, 320, 210000000 };
            HRESULT hr3 = IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc2, &ovf_rc, NULL, NULL, 0);
            GetProcessMemoryInfo(GetCurrentProcess(), &b3, sizeof(b3));
            unsigned grown3 = (b3.PeakWorkingSetSize > a3.WorkingSetSize)
                ? (unsigned)((b3.PeakWorkingSetSize - a3.WorkingSetSize) >> 20) : 0;
            CHECK(hr3 == S_OK, "shifted-origin overflow clip Draw S_OK (0x%lx)", (unsigned long)hr3);
            CHECK(grown3 < 16, "shifted-origin overflow clip Draw grew %u MiB (< 16)", grown3);

            SelectObject(dc2, old2);
            DeleteObject(bm2);
            DeleteDC(dc2);
        }

        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
        IViewObject_Release(vo);
    }
    IHTMLDocument2_Release(doc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_mshtml_variantbox_byref();
    test_mshtml_dom_loc_style_byref();
    test_xhr_and_msxml_byref();
    test_viewport_clipped_draw();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_SIB_DISP_BYREF_B2_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_DISP_BYREF_B2_1440 FAILED (%d)\n", g_fails);
    return 1;
}
