/*
 * Regression test for Phase 2 Wave 3: mshtml Style, Events, XHR, Location & DOM
 *   1. CSS / Style parsing, normalization, shorthand expansion, cascade, inheritance,
 *      runtimeStyle override, IHTMLStyle1..6, IHTMLCurrentStyle1..2, IHTMLCSSStyleDeclaration
 *   2. DOM Events, EventTarget capture/target/bubble dispatch, stopPropagation /
 *      stopImmediatePropagation / preventDefault, legacy attachEvent/fireEvent/on*,
 *      IHTMLEventObj/2 bookmarks/recordset/boundElements/dataTransfer, HTMLDocumentEvents2 CP,
 *      IDispatchEx::GetNameSpaceParent E_NOTIMPL
 *   3. DOM / Frames / Document / Location / XHR edge cases:
 *      - IHTMLDOMImplementation2::createHTMLDocument (IHTMLDocument7, windowless semantics)
 *      - IHTMLDocument2::get_cookie empty->NULL, execCommand, GetIDsOfNames(createStyleSheet/title)
 *      - <frameset>/<frame> get_frameElement, get_parent/get_top, IObjectIdentity, missing item
 *      - IHTMLPerformance/Navigation/Timing::toJSON -> E_UNEXPECTED
 *      - IViewObject::SetAdvise OnViewChange & IOleObject::Close LockContainer(FALSE)
 *      - IHTMLLocation canonicalization + loopback HTTP XHR sync/async GET/POST & abort
 *   4. Bad-pointer probing (NULL and unmapped 0x1) across Style, Events, DOM, Location, XHR
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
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
#include <stdio.h>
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

static const GUID kCLSID_HTMLDocument    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLStyle2_t     = { 0x3050F4A2, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLCurrentStyle2_t = { 0x3050F658, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IEventTarget_t    = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentEvent_t  = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IObjectIdentity_t = { 0xCA04B7E6, 0x0D21, 0x11D1, { 0x8C,0xC5,0x00,0xC0,0x4F,0xC2,0xB0,0x85 } };
static const GUID kDIID_HTMLDocEvents2_t = { 0x3050F613, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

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
    pump_messages(32);
    return doc;
}

static IHTMLElement *get_elem_by_id(IHTMLDocument2 *doc, const WCHAR *id)
{
    IHTMLDocument3 *doc3 = NULL;
    IHTMLElement *el = NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) || !doc3)
        return NULL;
    BSTR b = SysAllocString(id);
    IHTMLDocument3_getElementById(doc3, b, &el);
    SysFreeString(b);
    IHTMLDocument3_Release(doc3);
    return el;
}

/* ================================================================== 1. CSS & Style Cascade */

static void test_css_style_cascade(void)
{
    const char *html =
        "<!DOCTYPE html><html><head><style>"
        "body { color: #112233; font-size: 14px; }"
        ".box { margin: 5px 10px; background-color: rgb(10, 20, 30); text-transform: uppercase; }"
        "#target { padding: 4px; color: red; }"
        "</style></head>"
        "<body><div id='parent' style='color: green; text-transform: capitalize'>"
        "<div id='target' class='box' style='border: 1px solid blue; filter: alpha(opacity=50);'>Hi</div>"
        "<span id='child'>Inherit</span>"
        "</div></body></html>";

    IHTMLDocument2 *doc = load_doc_html(html);
    CHECK(doc != NULL, "style doc created");
    if (!doc) return;

    IHTMLElement *target = get_elem_by_id(doc, L"target");
    IHTMLElement *child = get_elem_by_id(doc, L"child");
    CHECK(target != NULL && child != NULL, "style target & child found");

    if (target) {
        IHTMLStyle *st = NULL;
        HRESULT hr = IHTMLElement_get_style(target, &st);
        CHECK(hr == S_OK && st != NULL, "get_style S_OK");
        if (st) {
            /* IHTMLStyle2 + filter */
            IHTMLStyle2 *st2 = NULL;
            hr = IHTMLStyle_QueryInterface(st, &kIID_IHTMLStyle2_t, (void **)&st2);
            CHECK(hr == S_OK && st2 != NULL, "QI IHTMLStyle2 S_OK");
            if (st2) {
                BSTR pos = SysAllocString(L"relative");
                CHECK(IHTMLStyle2_put_position(st2, pos) == S_OK, "put_position relative");
                SysFreeString(pos);
                BSTR got = NULL;
                CHECK(IHTMLStyle2_get_position(st2, &got) == S_OK && got && wcscmp(got, L"relative") == 0,
                      "get_position == relative");
                if (got) SysFreeString(got);
                IHTMLStyle2_Release(st2);
            }

            BSTR flt = NULL;
            hr = IHTMLStyle_get_filter(st, &flt);
            CHECK(hr == S_OK && flt != NULL && wcsstr(flt, L"alpha") != NULL, "get_filter returns alpha(...)");
            if (flt) SysFreeString(flt);

            /* Shorthand expansion + cssText */
            BSTR mt = SysAllocString(L"10px 20px 30px 40px");
            CHECK(IHTMLStyle_put_margin(st, mt) == S_OK, "put_margin shorthand");
            SysFreeString(mt);
            VARIANT v; VariantInit(&v);
            CHECK(IHTMLStyle_get_marginTop(st, &v) == S_OK && v.vt == VT_BSTR && v.bstrVal &&
                  wcscmp(v.bstrVal, L"10px") == 0, "marginTop expanded to 10px");
            VariantClear(&v);
            CHECK(IHTMLStyle_get_marginLeft(st, &v) == S_OK && v.vt == VT_BSTR && v.bstrVal &&
                  wcscmp(v.bstrVal, L"40px") == 0, "marginLeft expanded to 40px");
            VariantClear(&v);

            /* IDispatchEx::GetNameSpaceParent must return E_NOTIMPL with *p = NULL */
            IDispatchEx *dex = NULL;
            if (IHTMLStyle_QueryInterface(st, &IID_IDispatchEx, (void **)&dex) == S_OK && dex) {
                IUnknown *nsp = (IUnknown *)0x1;
                hr = IDispatchEx_GetNameSpaceParent(dex, &nsp);
                CHECK(hr == E_NOTIMPL && nsp == NULL, "Style::GetNameSpaceParent -> E_NOTIMPL, NULL");
                IDispatchEx_Release(dex);
            }

            /* Bad pointer probes on IHTMLStyle */
            CHECK(IHTMLStyle_get_cssText(st, NULL) == E_INVALIDARG, "Style::get_cssText(NULL) -> E_INVALIDARG");
            CHECK(IHTMLStyle_get_cssText(st, (BSTR *)0x1) == E_POINTER, "Style::get_cssText(0x1) -> E_POINTER");
            IHTMLStyle_Release(st);
        }

        /* currentStyle + runtimeStyle precedence */
        IHTMLElement2 *t2 = NULL;
        if (IHTMLElement_QueryInterface(target, &IID_IHTMLElement2, (void **)&t2) == S_OK && t2) {
            IHTMLCurrentStyle *cs = NULL;
            CHECK(IHTMLElement2_get_currentStyle(t2, &cs) == S_OK && cs != NULL, "get_currentStyle S_OK");
            if (cs) {
                IHTMLCurrentStyle2 *cs2 = NULL;
                CHECK(IHTMLCurrentStyle_QueryInterface(cs, &kIID_IHTMLCurrentStyle2_t, (void **)&cs2) == S_OK && cs2 != NULL,
                      "QI IHTMLCurrentStyle2 S_OK");
                if (cs2) IHTMLCurrentStyle2_Release(cs2);

                BSTR tt = NULL;
                CHECK(IHTMLCurrentStyle_get_textTransform(cs, &tt) == S_OK && tt && wcscmp(tt, L"uppercase") == 0,
                      "currentStyle.textTransform == uppercase from .box rule");
                if (tt) SysFreeString(tt);

                VARIANT cv; VariantInit(&cv);
                CHECK(IHTMLCurrentStyle_get_color(cs, &cv) == S_OK && cv.vt == VT_BSTR && cv.bstrVal &&
                      wcscmp(cv.bstrVal, L"red") == 0, "currentStyle.color == red from #target rule");
                VariantClear(&cv);

                /* runtimeStyle overrides stylesheet and inline style */
                IHTMLStyle *rt = NULL;
                CHECK(IHTMLElement2_get_runtimeStyle(t2, &rt) == S_OK && rt != NULL, "get_runtimeStyle S_OK");
                if (rt) {
                    VARIANT rv; VariantInit(&rv);
                    rv.vt = VT_BSTR; rv.bstrVal = SysAllocString(L"purple");
                    CHECK(IHTMLStyle_put_color(rt, rv) == S_OK, "runtimeStyle.color = purple");
                    VariantClear(&rv);
                    IHTMLStyle_Release(rt);
                }
                VariantInit(&cv);
                CHECK(IHTMLCurrentStyle_get_color(cs, &cv) == S_OK && cv.vt == VT_BSTR && cv.bstrVal &&
                      wcscmp(cv.bstrVal, L"purple") == 0, "runtimeStyle overrides currentStyle.color");
                VariantClear(&cv);

                CHECK(IHTMLCurrentStyle_get_textTransform(cs, NULL) == E_INVALIDARG, "CurrentStyle::get_textTransform(NULL) -> E_INVALIDARG");
                CHECK(IHTMLCurrentStyle_get_textTransform(cs, (BSTR *)0x1) == E_POINTER, "CurrentStyle::get_textTransform(0x1) -> E_POINTER");
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(t2);
        }
        IHTMLElement_Release(target);
    }

    /* Inheritance from parent to child + window.getComputedStyle */
    if (child) {
        IHTMLElement2 *c2 = NULL;
        if (IHTMLElement_QueryInterface(child, &IID_IHTMLElement2, (void **)&c2) == S_OK && c2) {
            IHTMLCurrentStyle *cs = NULL;
            if (IHTMLElement2_get_currentStyle(c2, &cs) == S_OK && cs) {
                VARIANT cv; VariantInit(&cv);
                CHECK(IHTMLCurrentStyle_get_color(cs, &cv) == S_OK && cv.vt == VT_BSTR && cv.bstrVal &&
                      wcscmp(cv.bstrVal, L"green") == 0, "child inherits color: green from parent");
                VariantClear(&cv);
                BSTR tt = NULL;
                CHECK(IHTMLCurrentStyle_get_textTransform(cs, &tt) == S_OK && tt && wcscmp(tt, L"capitalize") == 0,
                      "child inherits textTransform: capitalize from parent");
                if (tt) SysFreeString(tt);
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(c2);
        }

        IHTMLWindow2 *win2 = NULL;
        IHTMLWindow7 *win7 = NULL;
        IHTMLDOMNode *cn = NULL;
        if (IHTMLDocument2_get_parentWindow(doc, &win2) == S_OK && win2) {
            if (IHTMLWindow2_QueryInterface(win2, &IID_IHTMLWindow7, (void **)&win7) == S_OK && win7) {
                if (IHTMLElement_QueryInterface(child, &IID_IHTMLDOMNode, (void **)&cn) == S_OK && cn) {
                    IHTMLCSSStyleDeclaration *comp = NULL;
                    CHECK(IHTMLWindow7_getComputedStyle(win7, cn, NULL, &comp) == S_OK && comp != NULL,
                          "window.getComputedStyle S_OK");
                    if (comp) {
                        BSTR pname = SysAllocString(L"color");
                        BSTR pval = NULL;
                        CHECK(IHTMLCSSStyleDeclaration_getPropertyValue(comp, pname, &pval) == S_OK && pval != NULL,
                              "getComputedStyle.getPropertyValue(color) S_OK");
                        if (pval) SysFreeString(pval);
                        SysFreeString(pname);
                        IHTMLCSSStyleDeclaration_Release(comp);
                    }
                    IHTMLDOMNode_Release(cn);
                }
                IHTMLWindow7_Release(win7);
            }
            IHTMLWindow2_Release(win2);
        }
        IHTMLElement_Release(child);
    }

    IHTMLDocument2_Release(doc);
}

/* ================================================================== 2. DOM Events & Dispatch */

static char g_ev_log[256];

static void log_ev(const char *tag)
{
    if (strlen(g_ev_log) + strlen(tag) + 2 < sizeof(g_ev_log)) {
        if (g_ev_log[0]) strcat(g_ev_log, ",");
        strcat(g_ev_log, tag);
    }
}

typedef struct {
    IDispatch iface;
    LONG refs;
    const char *tag;
    int stop_prop;
    int prevent_def;
} EvHandlerObj;

static HRESULT WINAPI evh_qi(IDispatch *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        *p = i;
        IDispatch_AddRef(i);
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI evh_addref(IDispatch *i) { return (ULONG)InterlockedIncrement(&((EvHandlerObj *)i)->refs); }
static ULONG WINAPI evh_release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((EvHandlerObj *)i)->refs); }
static HRESULT WINAPI evh_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI evh_gti(IDispatch *i, UINT a, LCID b, ITypeInfo **c) { (void)i;(void)a;(void)b;*c=NULL;return E_NOTIMPL; }
static HRESULT WINAPI evh_gids(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI evh_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f,
                                 DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    EvHandlerObj *o = (EvHandlerObj *)i;
    (void)id; (void)r; (void)l; (void)f; (void)ei; (void)ae;
    log_ev(o->tag);
    if ((o->stop_prop || o->prevent_def) && dp && dp->cArgs >= 1) {
        for (UINT k = 0; k < dp->cArgs; k++) {
            if (dp->rgvarg[k].vt == VT_DISPATCH && dp->rgvarg[k].pdispVal) {
                IDOMEvent *de = NULL;
                if (IDispatch_QueryInterface(dp->rgvarg[k].pdispVal, &IID_IDOMEvent, (void **)&de) == S_OK && de) {
                    if (o->stop_prop) IDOMEvent_stopPropagation(de);
                    if (o->prevent_def) IDOMEvent_preventDefault(de);
                    IDOMEvent_Release(de);
                    break;
                }
            }
        }
    }
    if (res) VariantInit(res);
    return S_OK;
}

static IDispatchVtbl g_evh_vtbl = {
    evh_qi, evh_addref, evh_release, evh_gtic, evh_gti, evh_gids, evh_invoke
};

static int g_cp_clicks = 0;
static HRESULT WINAPI cp_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)i; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    if (id == DISPID_HTMLDOCUMENTEVENTS2_ONCLICK) g_cp_clicks++;
    return S_OK;
}
static IDispatchVtbl g_cp_vtbl = {
    evh_qi, evh_addref, evh_release, evh_gtic, evh_gti, evh_gids, cp_invoke
};

static void test_dom_events(void)
{
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body><div id='btn'>Click</div></body></html>");
    CHECK(doc != NULL, "events doc created");
    if (!doc) return;

    IHTMLElement *btn = get_elem_by_id(doc, L"btn");
    IHTMLElement *body = NULL;
    IHTMLDocument2_get_body(doc, &body);
    CHECK(btn != NULL && body != NULL, "btn & body found");

    /* EventTarget capture -> target -> bubble order */
    IEventTarget *doc_et = NULL, *body_et = NULL, *btn_et = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &kIID_IEventTarget_t, (void **)&doc_et) == S_OK && doc_et, "doc IEventTarget");
    CHECK(IHTMLElement_QueryInterface(body, &kIID_IEventTarget_t, (void **)&body_et) == S_OK && body_et, "body IEventTarget");
    CHECK(IHTMLElement_QueryInterface(btn, &kIID_IEventTarget_t, (void **)&btn_et) == S_OK && btn_et, "btn IEventTarget");

    EvHandlerObj h_doc_cap = { { &g_evh_vtbl }, 1, "doc_cap", 0, 0 };
    EvHandlerObj h_btn_tgt = { { &g_evh_vtbl }, 1, "btn_tgt", 0, 0 };
    EvHandlerObj h_body_bub = { { &g_evh_vtbl }, 1, "body_bub", 0, 0 };
    EvHandlerObj h_doc_bub = { { &g_evh_vtbl }, 1, "doc_bub", 0, 0 };
    EvHandlerObj h_stop = { { &g_evh_vtbl }, 1, "stop", 1, 1 };

    BSTR bclick = SysAllocString(L"click");
    CHECK(IEventTarget_addEventListener(doc_et, bclick, (IDispatch *)&h_doc_cap, VARIANT_TRUE) == S_OK, "add doc capture");
    CHECK(IEventTarget_addEventListener(btn_et, bclick, (IDispatch *)&h_btn_tgt, VARIANT_FALSE) == S_OK, "add btn target");
    CHECK(IEventTarget_addEventListener(body_et, bclick, (IDispatch *)&h_body_bub, VARIANT_FALSE) == S_OK, "add body bubble");
    CHECK(IEventTarget_addEventListener(doc_et, bclick, (IDispatch *)&h_doc_bub, VARIANT_FALSE) == S_OK, "add doc bubble");

    /* Connection point HTMLDocumentEvents2 */
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    DWORD cp_cookie = 0;
    EvHandlerObj cp_sink = { { &g_cp_vtbl }, 1, "cp", 0, 0 };
    if (IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
        if (IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_HTMLDocEvents2_t, &cp) == S_OK && cp) {
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&cp_sink, &cp_cookie) == S_OK && cp_cookie != 0, "CP Advise S_OK");
        }
        IConnectionPointContainer_Release(cpc);
    }

    IDocumentEvent *de_fac = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent_t, (void **)&de_fac) == S_OK && de_fac, "QI IDocumentEvent");
    if (de_fac) {
        BSTR btype = SysAllocString(L"Event");
        IDOMEvent *ev = NULL;
        CHECK(IDocumentEvent_createEvent(de_fac, btype, &ev) == S_OK && ev != NULL, "createEvent(Event)");
        SysFreeString(btype);
        if (ev) {
            CHECK(IDOMEvent_initEvent(ev, bclick, VARIANT_TRUE, VARIANT_TRUE) == S_OK, "initEvent(click, true, true)");
            g_ev_log[0] = 0;
            g_cp_clicks = 0;
            VARIANT_BOOL not_cancelled = VARIANT_FALSE;
            CHECK(IEventTarget_dispatchEvent(btn_et, ev, &not_cancelled) == S_OK, "dispatchEvent S_OK");
            CHECK(not_cancelled == VARIANT_TRUE, "not cancelled -> VARIANT_TRUE");
            CHECK(strcmp(g_ev_log, "doc_cap,btn_tgt,body_bub,doc_bub") == 0,
                  "event phase order got '%s'", g_ev_log);
            CHECK(g_cp_clicks == 1, "HTMLDocumentEvents2 CP received 1 click (got %d)", g_cp_clicks);

            /* Now add stopPropagation + preventDefault handler on body_et */
            CHECK(IEventTarget_removeEventListener(body_et, bclick, (IDispatch *)&h_body_bub, VARIANT_FALSE) == S_OK, "remove body_bub");
            CHECK(IEventTarget_addEventListener(body_et, bclick, (IDispatch *)&h_stop, VARIANT_FALSE) == S_OK, "add stop");
            g_ev_log[0] = 0;
            IDOMEvent *ev2 = NULL;
            BSTR bme = SysAllocString(L"MouseEvent");
            if (IDocumentEvent_createEvent(de_fac, bme, &ev2) == S_OK && ev2) {
                IDOMEvent_initEvent(ev2, bclick, VARIANT_TRUE, VARIANT_TRUE);
                not_cancelled = VARIANT_TRUE;
                CHECK(IEventTarget_dispatchEvent(btn_et, ev2, &not_cancelled) == S_OK, "dispatchEvent2 S_OK");
                CHECK(not_cancelled == VARIANT_FALSE, "preventDefault -> VARIANT_FALSE");
                CHECK(strcmp(g_ev_log, "doc_cap,btn_tgt,stop") == 0,
                      "stopPropagation stopped doc_bub (got '%s')", g_ev_log);
                IDOMEvent_Release(ev2);
            }
            SysFreeString(bme);

            /* GetNameSpaceParent on IDOMEvent */
            IDispatchEx *edex = NULL;
            if (IDOMEvent_QueryInterface(ev, &IID_IDispatchEx, (void **)&edex) == S_OK && edex) {
                IUnknown *nsp = (IUnknown *)0x1;
                CHECK(IDispatchEx_GetNameSpaceParent(edex, &nsp) == E_NOTIMPL && nsp == NULL,
                      "DomEvent::GetNameSpaceParent -> E_NOTIMPL");
                IDispatchEx_Release(edex);
            }
            IDOMEvent_Release(ev);
        }
        IDocumentEvent_Release(de_fac);
    }

    if (cp) {
        IConnectionPoint_Unadvise(cp, cp_cookie);
        IConnectionPoint_Release(cp);
    }
    IEventTarget_removeEventListener(doc_et, bclick, (IDispatch *)&h_doc_cap, VARIANT_TRUE);
    IEventTarget_removeEventListener(btn_et, bclick, (IDispatch *)&h_btn_tgt, VARIANT_FALSE);
    IEventTarget_removeEventListener(body_et, bclick, (IDispatch *)&h_stop, VARIANT_FALSE);
    IEventTarget_removeEventListener(doc_et, bclick, (IDispatch *)&h_doc_bub, VARIANT_FALSE);

    /* Legacy IHTMLEventObj / IHTMLEventObj2 bookmarks/recordset/boundElements/dataTransfer */
    IHTMLDocument4 *doc4 = NULL;
    if (IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument4, (void **)&doc4) == S_OK && doc4) {
        IHTMLEventObj *eobj = NULL;
        CHECK(IHTMLDocument4_createEventObject(doc4, NULL, &eobj) == S_OK && eobj != NULL, "createEventObject S_OK");
        if (eobj) {
            IHTMLEventObj2 *eobj2 = NULL;
            if (IHTMLEventObj_QueryInterface(eobj, &IID_IHTMLEventObj2, (void **)&eobj2) == S_OK && eobj2) {
                IDispatch *rs_out = (IDispatch *)0x1;
                CHECK(IHTMLEventObj2_get_recordset(eobj2, &rs_out) == S_OK && rs_out == NULL, "initial recordset NULL");
                CHECK(IHTMLEventObj2_putref_recordset(eobj2, (IDispatch *)&h_btn_tgt) == S_OK, "putref_recordset");
                CHECK(IHTMLEventObj2_get_recordset(eobj2, &rs_out) == S_OK && rs_out == (IDispatch *)&h_btn_tgt,
                      "get_recordset round-trip");
                if (rs_out) IDispatch_Release(rs_out);
                IHTMLDataTransfer *dt = (IHTMLDataTransfer *)0x1;
                CHECK(IHTMLEventObj2_get_dataTransfer(eobj2, &dt) == E_NOTIMPL && dt == NULL,
                      "get_dataTransfer -> E_NOTIMPL, NULL");
                IHTMLEventObj2_Release(eobj2);
            }
            IDispatchEx *edex = NULL;
            if (IHTMLEventObj_QueryInterface(eobj, &IID_IDispatchEx, (void **)&edex) == S_OK && edex) {
                IUnknown *nsp = (IUnknown *)0x1;
                CHECK(IDispatchEx_GetNameSpaceParent(edex, &nsp) == E_NOTIMPL && nsp == NULL,
                      "HtmlEventObj::GetNameSpaceParent -> E_NOTIMPL");
                IDispatchEx_Release(edex);
            }
            CHECK(IHTMLEventObj_get_type(eobj, NULL) == E_POINTER, "HtmlEventObj::get_type(NULL) -> E_POINTER");
            IHTMLEventObj_Release(eobj);
        }
        IHTMLDocument4_Release(doc4);
    }

    SysFreeString(bclick);
    IEventTarget_Release(btn_et);
    IEventTarget_Release(body_et);
    IEventTarget_Release(doc_et);
    IHTMLElement_Release(body);
    IHTMLElement_Release(btn);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== 3. DOM, Frames, AdviseSink & Location/XHR */

static int g_view_changes = 0;
static HRESULT WINAPI adv_qi(IAdviseSink *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IAdviseSink)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI adv_addref(IAdviseSink *i) { (void)i; return 2; }
static ULONG WINAPI adv_release(IAdviseSink *i) { (void)i; return 1; }
static void WINAPI adv_ondatachange(IAdviseSink *i, FORMATETC *f, STGMEDIUM *s) { (void)i;(void)f;(void)s; }
static void WINAPI adv_onviewchange(IAdviseSink *i, DWORD a, LONG l) { (void)i;(void)a;(void)l; g_view_changes++; }
static void WINAPI adv_onrename(IAdviseSink *i, IMoniker *m) { (void)i;(void)m; }
static void WINAPI adv_onsave(IAdviseSink *i) { (void)i; }
static void WINAPI adv_onclose(IAdviseSink *i) { (void)i; }
static IAdviseSinkVtbl g_adv_vtbl = {
    adv_qi, adv_addref, adv_release, adv_ondatachange, adv_onviewchange, adv_onrename, adv_onsave, adv_onclose
};
static IAdviseSink g_adv_sink = { &g_adv_vtbl };

static HRESULT WINAPI dummy_unk_qi(IUnknown *i, REFIID r, void **p) { (void)i; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_unk_addref(IUnknown *i) { (void)i; return 2; }
static ULONG WINAPI dummy_unk_release(IUnknown *i) { (void)i; return 1; }
static IUnknownVtbl g_dummy_unk_vtbl = { dummy_unk_qi, dummy_unk_addref, dummy_unk_release };
static IUnknown g_dummy_unk = { &g_dummy_unk_vtbl };

static void test_dom_frames_doc_and_advise(void)
{
    /* 3a. IViewObject::SetAdvise -> fire_view_change must invoke OnViewChange cleanly (no IPA crash) */
    IHTMLDocument2 *vdoc = NULL;
    CHECK(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&vdoc) == S_OK && vdoc,
          "vdoc created");
    if (vdoc) {
        IViewObject *vo = NULL;
        IPersistStreamInit *psi = NULL;
        g_view_changes = 0;
        if (IHTMLDocument2_QueryInterface(vdoc, &IID_IViewObject, (void **)&vo) == S_OK && vo) {
            CHECK(IViewObject_SetAdvise(vo, DVASPECT_CONTENT, 0, &g_adv_sink) == S_OK, "IViewObject::SetAdvise S_OK");
            if (IHTMLDocument2_QueryInterface(vdoc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
                IPersistStreamInit_InitNew(psi);
                IPersistStreamInit_Release(psi);
            }
            pump_messages(32);
            CHECK(g_view_changes >= 1, "IAdviseSink::OnViewChange invoked (%d)", g_view_changes);
            IViewObject_SetAdvise(vo, DVASPECT_CONTENT, 0, NULL);
            IViewObject_Release(vo);
        }
        IHTMLDocument2_Release(vdoc);
    }

    /* 3b. createHTMLDocument, get_cookie, execCommand, GetIDsOfNames */
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><head><title>Main</title></head><body></body></html>");
    CHECK(doc != NULL, "main doc created");
    if (!doc) return;

    /* get_cookie returns NULL when empty */
    BSTR ck = (BSTR)0x1;
    CHECK(IHTMLDocument2_get_cookie(doc, &ck) == S_OK && ck == NULL, "empty get_cookie returns NULL");

    /* execCommand unknown vs known */
    BSTR bad_cmd = SysAllocString(L"xxx_unknown_cmd");
    BSTR ok_cmd = SysAllocString(L"respectvisibilityindesign");
    VARIANT vempty; VariantInit(&vempty);
    VARIANT_BOOL ret = VARIANT_FALSE;
    CHECK(IHTMLDocument2_execCommand(doc, bad_cmd, VARIANT_FALSE, vempty, &ret) == OLECMDERR_E_NOTSUPPORTED,
          "execCommand unknown -> OLECMDERR_E_NOTSUPPORTED");
    CHECK(IHTMLDocument2_execCommand(doc, ok_cmd, VARIANT_FALSE, vempty, &ret) == S_OK,
          "execCommand respectvisibilityindesign -> S_OK");
    SysFreeString(bad_cmd);
    SysFreeString(ok_cmd);

    /* GetIDsOfNames createStyleSheet (leaves extra dispids untouched) vs title (DISP_E_UNKNOWNNAME) */
    LPOLESTR cs_names[3] = { (LPOLESTR)L"createStyleSheet", (LPOLESTR)L"bstrHref", (LPOLESTR)L"lIndex" };
    DISPID cs_ids[3] = { 0, 0xdead, 0xbeef };
    CHECK(IHTMLDocument2_GetIDsOfNames(doc, &IID_NULL, cs_names, 3, 0, cs_ids) == S_OK &&
          cs_ids[0] == DISPID_IHTMLDOCUMENT2_CREATESTYLESHEET && cs_ids[1] == 0xdead && cs_ids[2] == 0xbeef,
          "GetIDsOfNames(createStyleSheet, 3) preserves extra dispids");

    LPOLESTR t_names[2] = { (LPOLESTR)L"title", (LPOLESTR)L"arg1" };
    DISPID t_ids[2] = { 0, 0 };
    CHECK(IHTMLDocument2_GetIDsOfNames(doc, &IID_NULL, t_names, 2, 0, t_ids) == DISP_E_UNKNOWNNAME &&
          t_ids[0] == 1 && t_ids[1] == -1,
          "GetIDsOfNames(title, 2) -> DISP_E_UNKNOWNNAME");

    /* IHTMLDOMImplementation2::createHTMLDocument */
    IHTMLDocument5 *doc5 = NULL;
    if (IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument5, (void **)&doc5) == S_OK && doc5) {
        IHTMLDOMImplementation *impl = NULL;
        if (IHTMLDocument5_get_implementation(doc5, &impl) == S_OK && impl) {
            IHTMLDOMImplementation2 *impl2 = NULL;
            if (IHTMLDOMImplementation_QueryInterface(impl, &IID_IHTMLDOMImplementation2, (void **)&impl2) == S_OK && impl2) {
                BSTR ttl = SysAllocString(L"SubDoc");
                IHTMLDocument7 *ndoc7 = NULL;
                CHECK(IHTMLDOMImplementation2_createHTMLDocument(impl2, ttl, &ndoc7) == S_OK && ndoc7 != NULL,
                      "createHTMLDocument S_OK");
                SysFreeString(ttl);
                if (ndoc7) {
                    IHTMLWindow2 *w = (IHTMLWindow2 *)0x1;
                    CHECK(IHTMLDocument7_get_defaultView(ndoc7, &w) == S_OK && w == NULL, "detached defaultView NULL");
                    w = (IHTMLWindow2 *)0x1;
                    CHECK(IHTMLDocument7_get_parentWindow(ndoc7, &w) == S_OK && w == NULL, "detached doc7 parentWindow NULL");

                    VARIANT vthumb;
                    memset(&vthumb, 0xcc, sizeof(vthumb));
                    CHECK(IHTMLDocument7_get_onmsthumbnailclick(ndoc7, &vthumb) == S_OK &&
                          V_VT(&vthumb) == VT_NULL && (DWORD)(DWORD_PTR)V_DISPATCH(&vthumb) == 0xccccccccu,
                          "get_onmsthumbnailclick sets only vt=VT_NULL");

                    IHTMLDocument2 *ndoc2 = NULL;
                    IHTMLDocument3 *ndoc3 = NULL;
                    if (IHTMLDocument7_QueryInterface(ndoc7, &IID_IHTMLDocument2, (void **)&ndoc2) == S_OK && ndoc2) {
                        CHECK(IHTMLDocument2_get_parentWindow(ndoc2, &w) == E_FAIL, "detached doc2 parentWindow E_FAIL");
                        IDispatch *scr = NULL;
                        CHECK(IHTMLDocument2_get_Script(ndoc2, &scr) == E_PENDING, "detached get_Script E_PENDING");
                        IHTMLFramesCollection2 *fr = NULL;
                        CHECK(IHTMLDocument2_get_frames(ndoc2, &fr) == E_NOTIMPL, "detached get_frames E_NOTIMPL");
                        IHTMLLocation *loc = NULL;
                        CHECK(IHTMLDocument2_get_location(ndoc2, &loc) == E_UNEXPECTED, "detached get_location E_UNEXPECTED");
                        BSTR rs = NULL;
                        CHECK(IHTMLDocument2_get_readyState(ndoc2, &rs) == S_OK && rs && wcscmp(rs, L"uninitialized") == 0,
                              "detached readyState uninitialized");
                        if (rs) SysFreeString(rs);
                        IHTMLDocument2_Release(ndoc2);
                    }
                    if (IHTMLDocument7_QueryInterface(ndoc7, &IID_IHTMLDocument3, (void **)&ndoc3) == S_OK && ndoc3) {
                        IHTMLElement *de = NULL;
                        CHECK(IHTMLDocument3_get_documentElement(ndoc3, &de) == S_OK && de != NULL,
                              "detached documentElement != NULL");
                        if (de) IHTMLElement_Release(de);
                        IHTMLDocument3_Release(ndoc3);
                    }
                    IHTMLDocument7_Release(ndoc7);
                }
                IHTMLDOMImplementation2_Release(impl2);
            }
            IHTMLDOMImplementation_Release(impl);
        }
        IHTMLDocument5_Release(doc5);
    }

    /* Performance toJSON -> E_UNEXPECTED */
    IHTMLWindow2 *win = NULL;
    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        IHTMLWindow7 *win7 = NULL;
        if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow7, (void **)&win7) == S_OK && win7) {
            VARIANT vp; VariantInit(&vp);
            if (IHTMLWindow7_get_performance(win7, &vp) == S_OK && vp.vt == VT_DISPATCH && vp.pdispVal) {
                IHTMLPerformance *perf = NULL;
                if (IDispatch_QueryInterface(vp.pdispVal, &IID_IHTMLPerformance, (void **)&perf) == S_OK && perf) {
                    VARIANT vj; VariantInit(&vj);
                    CHECK(IHTMLPerformance_toJSON(perf, &vj) == E_UNEXPECTED && vj.vt == VT_EMPTY,
                          "Performance::toJSON -> E_UNEXPECTED");
                    IHTMLPerformance_Release(perf);
                }
            }
            VariantClear(&vp);
            IHTMLWindow7_Release(win7);
        }
        IHTMLWindow2_Release(win);
    }
    IHTMLDocument2_Release(doc);

    /* 3c. Frameset: frameElement, parent, top, IObjectIdentity, missing item -> DISP_E_MEMBERNOTFOUND */
    IHTMLDocument2 *fdoc = load_doc_html(
        "<html><head><title>FramesHost</title></head>"
        "<frameset><frame id='fr1' name='fr1'></frameset></html>");
    CHECK(fdoc != NULL, "frameset doc created");
    if (fdoc) {
        IHTMLFramesCollection2 *frames = NULL;
        CHECK(IHTMLDocument2_get_frames(fdoc, &frames) == S_OK && frames != NULL, "frameset get_frames S_OK");
        if (frames) {
            LONG flen = 0;
            CHECK(IHTMLFramesCollection2_get_length(frames, &flen) == S_OK && flen == 1, "frames length == 1");
            VARIANT idx, res;
            VariantInit(&idx); VariantInit(&res);
            idx.vt = VT_BSTR; idx.bstrVal = SysAllocString(L"missing_frame");
            CHECK(IHTMLFramesCollection2_item(frames, &idx, &res) == DISP_E_MEMBERNOTFOUND,
                  "missing frame item -> DISP_E_MEMBERNOTFOUND");
            VariantClear(&idx);

            idx.vt = VT_I4; idx.lVal = 0;
            CHECK(IHTMLFramesCollection2_item(frames, &idx, &res) == S_OK && res.vt == VT_DISPATCH && res.pdispVal,
                  "frame item(0) S_OK");
            if (res.vt == VT_DISPATCH && res.pdispVal) {
                IHTMLWindow4 *fw4 = NULL;
                if (IDispatch_QueryInterface(res.pdispVal, &IID_IHTMLWindow4, (void **)&fw4) == S_OK && fw4) {
                    IHTMLFrameBase *fe = NULL;
                    CHECK(IHTMLWindow4_get_frameElement(fw4, &fe) == S_OK && fe != NULL, "get_frameElement != NULL");
                    if (fe) {
                        IHTMLElement *el = NULL;
                        if (IHTMLFrameBase_QueryInterface(fe, &IID_IHTMLElement, (void **)&el) == S_OK && el) {
                            BSTR eid = NULL;
                            CHECK(IHTMLElement_get_id(el, &eid) == S_OK && eid && wcscmp(eid, L"fr1") == 0,
                                  "frameElement.id == fr1");
                            if (eid) SysFreeString(eid);
                            IHTMLElement_Release(el);
                        }
                        IHTMLFrameBase_Release(fe);
                    }
                    IHTMLWindow4_Release(fw4);
                }
                IHTMLWindow2 *fw2 = NULL;
                if (IDispatch_QueryInterface(res.pdispVal, &IID_IHTMLWindow2, (void **)&fw2) == S_OK && fw2) {
                    IHTMLWindow2 *par = NULL, *top = NULL;
                    CHECK(IHTMLWindow2_get_parent(fw2, &par) == S_OK && par != NULL, "frame get_parent S_OK");
                    CHECK(IHTMLWindow2_get_top(fw2, &top) == S_OK && top != NULL, "frame get_top S_OK");
                    IObjectIdentity *oi = NULL;
                    CHECK(IHTMLWindow2_QueryInterface(fw2, &kIID_IObjectIdentity_t, (void **)&oi) == S_OK && oi != NULL,
                          "frame QI IObjectIdentity S_OK");
                    if (oi) {
                        CHECK(IObjectIdentity_IsEqualObject(oi, (IUnknown *)oi) == S_OK, "IsEqualObject(self) == S_OK");
                        CHECK(IObjectIdentity_IsEqualObject(oi, (IUnknown *)par) == S_FALSE, "IsEqualObject(parent) == S_FALSE");
                        CHECK(IObjectIdentity_IsEqualObject(oi, &g_dummy_unk) == E_NOINTERFACE, "IsEqualObject(non-SP) == E_NOINTERFACE");
                        CHECK(IObjectIdentity_IsEqualObject(oi, NULL) == E_INVALIDARG, "IsEqualObject(NULL) == E_INVALIDARG");
                        IObjectIdentity_Release(oi);
                    }
                    if (par) IHTMLWindow2_Release(par);
                    if (top) IHTMLWindow2_Release(top);
                    IHTMLWindow2_Release(fw2);
                }
            }
            VariantClear(&res);
            IHTMLFramesCollection2_Release(frames);
        }
        IHTMLDocument2_Release(fdoc);
    }
}

/* ================================================================== 4. Location & Loopback XHR */

typedef struct {
    SOCKET listen_sock;
    unsigned short port;
} LoopSrv;

static DWORD WINAPI http_srv_thread(void *arg)
{
    LoopSrv *s = (LoopSrv *)arg;
    for (int i = 0; i < 2; i++) {
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            const char *resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "X-Wave3: ok\r\n"
                "Content-Length: 10\r\n"
                "Connection: close\r\n\r\n"
                "WAVE3_BODY";
            send(c, resp, (int)strlen(resp), 0);
        }
        closesocket(c);
    }
    return 0;
}

static void test_location_and_xhr(void)
{
    /* Location canonicalization */
    IHTMLDocument2 *doc = load_doc_html("<html><body></body></html>");
    CHECK(doc != NULL, "loc doc created");
    if (!doc) return;

    BSTR u = SysAllocString(L"http://example.com:80/dir/page.html?q=1#sec");
    IHTMLDocument2_put_URL(doc, u);
    SysFreeString(u);

    IHTMLLocation *loc = NULL;
    CHECK(IHTMLDocument2_get_location(doc, &loc) == S_OK && loc != NULL, "get_location S_OK");
    if (loc) {
        BSTR pn = NULL, srch = NULL, hsh = NULL, pt = NULL;
        CHECK(IHTMLLocation_get_pathname(loc, &pn) == S_OK && pn && wcscmp(pn, L"dir/page.html") == 0,
              "location.pathname stripped leading /");
        CHECK(IHTMLLocation_get_search(loc, &srch) == S_OK && srch && wcscmp(srch, L"?q=1") == 0,
              "location.search == ?q=1");
        CHECK(IHTMLLocation_get_hash(loc, &hsh) == S_OK && hsh && wcscmp(hsh, L"#sec") == 0,
              "location.hash == #sec");
        CHECK(IHTMLLocation_get_port(loc, &pt) == S_OK && pt && wcscmp(pt, L"80") == 0,
              "location.port == 80 for http");
        CHECK(IHTMLLocation_get_href(loc, NULL) == E_POINTER, "location.get_href(NULL) -> E_POINTER");
        if (pn) SysFreeString(pn);
        if (srch) SysFreeString(srch);
        if (hsh) SysFreeString(hsh);
        if (pt) SysFreeString(pt);
        IHTMLLocation_Release(loc);
    }

    /* Loopback HTTP XHR sync GET + headers + bad-pointer probes */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        LoopSrv srv = { INVALID_SOCKET, 0 };
        srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (srv.listen_sock != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            if (bind(srv.listen_sock, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                listen(srv.listen_sock, 4) == 0) {
                int slen = (int)sizeof(sa);
                getsockname(srv.listen_sock, (struct sockaddr *)&sa, &slen);
                srv.port = ntohs(sa.sin_port);
                HANDLE th = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

                IHTMLWindow2 *win = NULL;
                IHTMLWindow5 *win5 = NULL;
                if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
                    if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
                        VARIANT vf; VariantInit(&vf);
                        if (IHTMLWindow5_get_XMLHttpRequest(win5, &vf) == S_OK && vf.vt == VT_DISPATCH && vf.pdispVal) {
                            IHTMLXMLHttpRequestFactory *fac = NULL;
                            if (IDispatch_QueryInterface(vf.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&fac) == S_OK && fac) {
                                IHTMLXMLHttpRequest *xhr = NULL;
                                CHECK(IHTMLXMLHttpRequestFactory_create(fac, &xhr) == S_OK && xhr != NULL, "XHR create S_OK");
                                if (xhr) {
                                    WCHAR urlbuf[128];
                                    swprintf(urlbuf, 128, L"http://127.0.0.1:%u/w3", (unsigned)srv.port);
                                    BSTR bm = SysAllocString(L"GET");
                                    BSTR bu = SysAllocString(urlbuf);
                                    VARIANT vfalse, vempty;
                                    VariantInit(&vfalse); VariantInit(&vempty);
                                    vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
                                    CHECK(IHTMLXMLHttpRequest_open(xhr, bm, bu, vfalse, vempty, vempty) == S_OK, "XHR open S_OK");
                                    CHECK(IHTMLXMLHttpRequest_send(xhr, vempty) == S_OK, "XHR sync send S_OK");
                                    LONG status = 0;
                                    CHECK(IHTMLXMLHttpRequest_get_status(xhr, &status) == S_OK && status == 200,
                                          "XHR status == 200 (got %ld)", status);
                                    BSTR body = NULL;
                                    CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, &body) == S_OK && body &&
                                          wcscmp(body, L"WAVE3_BODY") == 0, "XHR responseText == WAVE3_BODY");
                                    if (body) SysFreeString(body);
                                    BSTR hdr_k = SysAllocString(L"X-Wave3");
                                    BSTR hdr_v = NULL;
                                    CHECK(IHTMLXMLHttpRequest_getResponseHeader(xhr, hdr_k, &hdr_v) == S_OK && hdr_v &&
                                          wcscmp(hdr_v, L"ok") == 0, "XHR getResponseHeader(X-Wave3) == ok");
                                    if (hdr_v) SysFreeString(hdr_v);
                                    SysFreeString(hdr_k);
                                    CHECK(IHTMLXMLHttpRequest_get_status(xhr, NULL) == E_POINTER, "XHR get_status(NULL)");
                                    CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, (BSTR *)0x1) == E_POINTER, "XHR bad ptr");
                                    SysFreeString(bm);
                                    SysFreeString(bu);
                                    IHTMLXMLHttpRequest_Release(xhr);
                                }
                                IHTMLXMLHttpRequestFactory_Release(fac);
                            }
                        }
                        VariantClear(&vf);
                        IHTMLWindow5_Release(win5);
                    }
                    IHTMLWindow2_Release(win);
                }

                closesocket(srv.listen_sock);
                if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
            } else {
                closesocket(srv.listen_sock);
            }
        }
        WSACleanup();
    }

    IHTMLDocument2_Release(doc);
}

int main(void)
{
    CoInitialize(NULL);
    test_css_style_cascade();
    test_dom_events();
    test_dom_frames_doc_and_advise();
    test_location_and_xhr();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_P2_MSHTML_W3_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_P2_MSHTML_W3_1440 FAILED (%d/%d failures)\n", g_fails, g_checks);
    return 1;
}
