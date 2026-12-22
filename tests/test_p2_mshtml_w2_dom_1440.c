/*
 * Regression test for Phase 2 Wave 2J:
 *   Part 0: WM_MSHTML_DOC_READY weak-token lifetime fix (stack-allocated sink + moniker
 *           synchronous destruction with exact refcount 0, followed by unrelated DispatchMessageW)
 *   Part 1: Trident Core DOM & HTMLDocument (IHTMLDOMNode1..3, TextNode1..2, Comment1..2,
 *           Attribute1..3 & AttributeCollection1..4, expando VARIANT reflection, cycle/depth
 *           guards & iterative deep-tree teardown, <frameset> parser deadlock regression,
 *           typed HTML elements, innerHTML/outerHTML/outerText/insertAdjacentHTML,
 *           live collections, querySelector/All, DOMRange, TxtRange, Selection, StyleSheets,
 *           IHTMLDocument2..8, documentMode/compatMode, IHTMLWindow2..7/getComputedStyle/
 *           performance/IHTMLPrivateWindow, COM aggregation, ServiceProvider, bad-pointer probes)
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

static const GUID kCLSID_HTMLDocument     = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_OuterProbe         = { 0xCAFEBABE, 0x1440, 0x2026, { 0xAA,0xBB, 0xCC,0xDD,0xEE,0xFF,0x01,0x02 } };
static const GUID kIID_IWindowForBindUI   = { 0x79EAC9D5, 0xBAFA, 0x11CE, { 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kSID_SContainerDispatch = { 0xB722BE00, 0x4E68, 0x101B, { 0xA2,0xBC, 0x00,0xAA,0x00,0x40,0x47,0x70 } };
static const GUID kSID_SHTMLEditServices  = { 0x3050F7F9, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLEditServices  = { 0x3050F663, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLPrivateWindow = { 0x3050F6DC, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IEventTarget       = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLStyleElem2    = { 0x3051072A, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCGID_MSHTML            = { 0xDE4BA900, 0x59CA, 0x11CF, { 0x95,0x92, 0x44,0x45,0x53,0x54,0x00,0x00 } };

static IHTMLDocument2 *create_doc_html(const char *utf8)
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
    return doc;
}

/* ================================================================== Part 0: WM_MSHTML_DOC_READY Lifetime */

typedef struct {
    IPropertyNotifySink iface;
    LONG refs;
    int alive;
    int on_changed_calls;
} StackPropSink;

static HRESULT WINAPI stack_pns_qi(IPropertyNotifySink *i, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IPropertyNotifySink)) {
        *ppv = i;
        IPropertyNotifySink_AddRef(i);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stack_pns_addref(IPropertyNotifySink *i)
{
    StackPropSink *s = (StackPropSink *)i;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI stack_pns_release(IPropertyNotifySink *i)
{
    StackPropSink *s = (StackPropSink *)i;
    CHECK(s->alive == 0x12345678, "Part0 UAF: stack sink Release() called after stack frame popped!");
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI stack_pns_onchanged(IPropertyNotifySink *i, DISPID id)
{
    StackPropSink *s = (StackPropSink *)i;
    (void)id;
    CHECK(s->alive == 0x12345678, "Part0 UAF: stack sink OnChanged() called after stack frame popped!");
    s->on_changed_calls++;
    return S_OK;
}
static HRESULT WINAPI stack_pns_onreqedit(IPropertyNotifySink *i, DISPID id) { (void)i; (void)id; return S_OK; }

static IPropertyNotifySinkVtbl kStackPnsVtbl = {
    stack_pns_qi, stack_pns_addref, stack_pns_release,
    stack_pns_onchanged, stack_pns_onreqedit
};

static int g_mon_refs_after_doc_release = -1;

static void __attribute__((noinline)) run_stack_sink_without_pumping(void)
{
    StackPropSink sink;
    IHTMLDocument2 *doc = NULL;
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    IPersistMoniker *pm = NULL;
    IMoniker *mon = NULL;
    DWORD cookie = 0;
    ULONG ref;
    HRESULT hr;

    memset(&sink, 0, sizeof(sink));
    sink.iface.lpVtbl = &kStackPnsVtbl;
    sink.refs = 1;
    sink.alive = 0x12345678;

    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "Part0 CoCreateInstance failed: 0x%08lx", hr);
    if (!doc) return;

    hr = IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "Part0 QI CPC failed: 0x%08lx", hr);
    if (cpc) {
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp);
        CHECK(hr == S_OK && cp != NULL, "Part0 FindCP(IPropertyNotifySink) failed: 0x%08lx", hr);
        if (cp) {
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink.iface, &cookie);
            CHECK(hr == S_OK && cookie != 0, "Part0 Advise failed: 0x%08lx", hr);
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    hr = CreateURLMoniker(NULL, L"about:blank", &mon);
    CHECK(hr == S_OK && mon != NULL, "Part0 CreateURLMoniker failed: 0x%08lx", hr);
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IPersistMoniker, (void **)&pm);
    CHECK(hr == S_OK && pm != NULL, "Part0 QI IPersistMoniker failed: 0x%08lx", hr);
    if (pm && mon) {
        hr = IPersistMoniker_Load(pm, FALSE, mon, NULL, 0);
        CHECK(hr == S_OK, "Part0 IPersistMoniker::Load failed: 0x%08lx", hr);
    }
    if (pm) IPersistMoniker_Release(pm);

    /* Release document WITHOUT pumping messages — must destroy synchronously! */
    ref = IHTMLDocument2_Release(doc);
    CHECK(ref == 0, "Part0 doc ref after Release without pump = %lu (expected 0)", ref);
    CHECK(sink.refs == 1, "Part0 stack sink refs = %ld (expected 1, doc must have released it)", sink.refs);

    /* Release moniker — must hit 0 immediately (urlmon:url:3535 parity!) */
    if (mon) {
        g_mon_refs_after_doc_release = (int)IMoniker_Release(mon);
        CHECK(g_mon_refs_after_doc_release == 0,
              "Part0 moniker ref after doc Release = %d (expected 0)", g_mon_refs_after_doc_release);
    }

    /* Poison stack vtable before returning (simulates popped stack frame / msxml.c crash!) */
    sink.alive = 0;
    sink.iface.lpVtbl = NULL;
}

static void __attribute__((noinline)) clobber_stack_frame(void)
{
    volatile unsigned char pad[1024];
    memset((void *)pad, 0, sizeof(pad));
}

static void test_part0_doc_ready_lifetime(void)
{
    MSG msg;
    int pumped = 0;

    run_stack_sink_without_pumping();
    clobber_stack_frame();

    /* Pump all queued messages (including stale WM_MSHTML_DOC_READY) — must NOT crash! */
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
        if (++pumped > 100) break;
    }
    CHECK(g_mon_refs_after_doc_release == 0, "Part0 moniker destroyed synchronously");
}

/* ================================================================== Part 1A: Core DOM Tree, Cycles, Depth Cap */

static void test_dom_tree_and_safety(void)
{
    IHTMLDocument2 *doc = create_doc_html("<!DOCTYPE html><html><head><title>Wave2J</title></head>"
                                          "<body><div id=\"root\"><span class=\"a\">hello</span><!-- cmt --></div></body></html>");
    IHTMLDocument3 *doc3 = NULL;
    IHTMLDocument5 *doc5 = NULL;
    IHTMLDocument6 *doc6 = NULL;
    IHTMLElement *root_el = NULL, *child1 = NULL, *child2 = NULL;
    IHTMLDOMNode *root_nd = NULL, *c1_nd = NULL, *c2_nd = NULL, *out_nd = NULL;
    BSTR b = NULL, tag = NULL;
    VARIANT v;
    HRESULT hr;

    CHECK(doc != NULL, "create_doc_html failed");
    if (!doc) return;

    /* Document title & compatMode / documentMode */
    hr = IHTMLDocument2_get_title(doc, &b);
    CHECK(hr == S_OK && b && wcscmp(b, L"Wave2J") == 0, "get_title mismatch");
    if (b) SysFreeString(b);

    hr = IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument5, (void **)&doc5);
    CHECK(hr == S_OK && doc5 != NULL, "QI IHTMLDocument5 failed");
    if (doc5) {
        b = NULL;
        hr = IHTMLDocument5_get_compatMode(doc5, &b);
        CHECK(hr == S_OK && b && wcscmp(b, L"CSS1Compat") == 0, "compatMode expected CSS1Compat");
        if (b) SysFreeString(b);
    }

    hr = IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument6, (void **)&doc6);
    CHECK(hr == S_OK && doc6 != NULL, "QI IHTMLDocument6 failed");
    if (doc6) {
        VariantInit(&v);
        hr = IHTMLDocument6_get_documentMode(doc6, &v);
        CHECK(hr == S_OK && V_VT(&v) == VT_R4 && V_R4(&v) >= 7.0f, "documentMode expected >= 7");
        VariantClear(&v);
        IHTMLDocument6_Release(doc6);
    }

    hr = IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    CHECK(hr == S_OK && doc3 != NULL, "QI IHTMLDocument3 failed");
    if (doc3) {
        b = SysAllocString(L"root");
        hr = IHTMLDocument3_getElementById(doc3, b, &root_el);
        SysFreeString(b);
        CHECK(hr == S_OK && root_el != NULL, "getElementById(root) failed");
    }

    if (root_el) {
        IHTMLElement_QueryInterface(root_el, &IID_IHTMLDOMNode, (void **)&root_nd);
        tag = SysAllocString(L"p");
        IHTMLDocument2_createElement(doc, tag, &child1);
        IHTMLDocument2_createElement(doc, tag, &child2);
        SysFreeString(tag);
        CHECK(child1 && child2, "createElement(p) failed");

        IHTMLElement_QueryInterface(child1, &IID_IHTMLDOMNode, (void **)&c1_nd);
        IHTMLElement_QueryInterface(child2, &IID_IHTMLDOMNode, (void **)&c2_nd);

        /* appendChild & parent cycle prevention */
        out_nd = NULL;
        hr = IHTMLDOMNode_appendChild(root_nd, c1_nd, &out_nd);
        CHECK(hr == S_OK && out_nd != NULL, "appendChild(c1) failed: 0x%08lx", hr);
        if (out_nd) IHTMLDOMNode_Release(out_nd);

        out_nd = NULL;
        hr = IHTMLDOMNode_appendChild(c1_nd, c2_nd, &out_nd);
        CHECK(hr == S_OK && out_nd != NULL, "appendChild(c2) failed");
        if (out_nd) IHTMLDOMNode_Release(out_nd);

        /* Cycle: c2.appendChild(root) MUST fail! */
        out_nd = (IHTMLDOMNode *)0x1;
        hr = IHTMLDOMNode_appendChild(c2_nd, root_nd, &out_nd);
        CHECK(FAILED(hr) && out_nd == NULL, "Cycle appendChild(ancestor) must fail & zero out");

        /* Self-cycle: c1.appendChild(c1) MUST fail! */
        out_nd = (IHTMLDOMNode *)0x1;
        hr = IHTMLDOMNode_appendChild(c1_nd, c1_nd, &out_nd);
        CHECK(FAILED(hr) && out_nd == NULL, "Self appendChild must fail & zero out");

        /* Deep tree (depth 400) + depth cap (>512 rejected) + iterative teardown without stack overflow */
        IHTMLDOMNode *cur = c2_nd;
        IHTMLDOMNode_AddRef(cur);
        int i, hit_cap = 0;
        tag = SysAllocString(L"div");
        for (i = 0; i < 600; i++) {
            IHTMLElement *el = NULL;
            IHTMLDOMNode *nd = NULL;
            IHTMLDocument2_createElement(doc, tag, &el);
            if (!el) break;
            IHTMLElement_QueryInterface(el, &IID_IHTMLDOMNode, (void **)&nd);
            IHTMLElement_Release(el);
            out_nd = NULL;
            hr = IHTMLDOMNode_appendChild(cur, nd, &out_nd);
            if (FAILED(hr)) {
                hit_cap = i;
                IHTMLDOMNode_Release(nd);
                break;
            }
            if (out_nd) IHTMLDOMNode_Release(out_nd);
            IHTMLDOMNode_Release(cur);
            cur = nd;
        }
        SysFreeString(tag);
        IHTMLDOMNode_Release(cur);
        CHECK(hit_cap > 450 && hit_cap <= 520, "Depth cap expected around 512, got %d", hit_cap);

        /* removeChild */
        out_nd = NULL;
        hr = IHTMLDOMNode_removeChild(root_nd, c1_nd, &out_nd);
        CHECK(hr == S_OK && out_nd != NULL, "removeChild(c1) failed");
        if (out_nd) IHTMLDOMNode_Release(out_nd);

        /* outerText on <body> MUST fail and leave body intact */
        IHTMLElement *body = NULL;
        hr = IHTMLDocument2_get_body(doc, &body);
        CHECK(hr == S_OK && body != NULL, "get_body failed");
        if (body) {
            b = SysAllocString(L"nope");
            hr = IHTMLElement_put_outerText(body, b);
            SysFreeString(b);
            CHECK(FAILED(hr), "put_outerText on BODY must fail, got 0x%08lx", hr);
            IHTMLElement_Release(body);
            body = NULL;
            hr = IHTMLDocument2_get_body(doc, &body);
            CHECK(hr == S_OK && body != NULL, "body must remain intact after failed put_outerText");
            if (body) IHTMLElement_Release(body);
        }

        IHTMLDOMNode_Release(c2_nd);
        IHTMLDOMNode_Release(c1_nd);
        IHTMLElement_Release(child2);
        IHTMLElement_Release(child1);
        IHTMLDOMNode_Release(root_nd);
        IHTMLElement_Release(root_el);
    }
    if (doc5) IHTMLDocument5_Release(doc5);
    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);

    /* <frameset> replacing default <body> must NOT deadlock tree_->mu_! */
    IHTMLDocument2 *fdoc = create_doc_html("<html><head><title>FS</title></head>"
                                           "<frameset rows=\"50%,*\"><frame id=\"f1\" src=\"about:blank\"></frameset></html>");
    CHECK(fdoc != NULL, "frameset doc creation/parse failed");
    if (fdoc) {
        IHTMLFramesCollection2 *fc = NULL;
        hr = IHTMLDocument2_get_frames(fdoc, &fc);
        CHECK(hr == S_OK && fc != NULL, "get_frames on frameset doc failed");
        if (fc) {
            LONG flen = -1;
            hr = IHTMLFramesCollection2_get_length(fc, &flen);
            CHECK(hr == S_OK && flen >= 0, "IHTMLFramesCollection2::get_length failed");
            IHTMLFramesCollection2_Release(fc);
        }
        IHTMLDocument2_Release(fdoc);
    }
}

/* ================================================================== Part 1B: Attrs, Expandos, Text, Comment */

static void test_attrs_text_comment(void)
{
    IHTMLDocument2 *doc = create_doc_html("<!DOCTYPE html><html><head><meta http-equiv=\"x-ua-compatible\" content=\"IE=9\"></head>"
                                          "<body><div id=\"box\" custom=\"v1\"></div></body></html>");
    IHTMLDocument3 *doc3 = NULL;
    IHTMLDocument5 *doc5 = NULL;
    IHTMLElement *div = NULL;
    IHTMLElement4 *div4 = NULL;
    IHTMLElement6 *div6 = NULL;
    IDispatchEx *dispex = NULL;
    IHTMLDOMAttribute *attr = NULL;
    IHTMLDOMAttribute2 *attr2 = NULL;
    BSTR b = NULL;
    VARIANT v;
    DISPID did = -1;
    HRESULT hr;

    CHECK(doc != NULL, "IE9 doc create failed");
    if (!doc) return;

    /* IEventTarget must be available in documentMode >= 9 */
    IUnknown *et = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &kIID_IEventTarget, (void **)&et);
    CHECK(hr == S_OK && et != NULL, "IEventTarget expected in IE9 mode");
    if (et) IUnknown_Release(et);

    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument5, (void **)&doc5);
    b = SysAllocString(L"box");
    IHTMLDocument3_getElementById(doc3, b, &div);
    SysFreeString(b);
    CHECK(div != NULL, "getElementById(box) failed");

    if (div) {
        IHTMLElement_QueryInterface(div, &IID_IHTMLElement4, (void **)&div4);
        IHTMLElement_QueryInterface(div, &IID_IHTMLElement6, (void **)&div6);
        IHTMLElement_QueryInterface(div, &IID_IDispatchEx, (void **)&dispex);

        /* IHTMLElement4::getAttributeNode returns unspecified builtin; IHTMLElement6 returns NULL */
        b = SysAllocString(L"tabIndex");
        attr = NULL;
        hr = IHTMLElement4_getAttributeNode(div4, b, &attr);
        CHECK(hr == S_OK && attr != NULL, "elem4 getAttributeNode(tabIndex) expected non-NULL");
        if (attr) {
            VARIANT_BOOL sp = VARIANT_TRUE;
            IHTMLDOMAttribute_get_specified(attr, &sp);
            CHECK(sp == VARIANT_FALSE, "tabIndex specified expected FALSE");
            IHTMLDOMAttribute_Release(attr);
        }
        attr2 = (IHTMLDOMAttribute2 *)0x1;
        hr = IHTMLElement6_getAttributeNode(div6, b, &attr2);
        CHECK(hr == S_OK && attr2 == NULL, "elem6 getAttributeNode(tabIndex) expected NULL");
        SysFreeString(b);

        /* Expando VT_I4 put via IDispatchEx reflected in getAttributeNode::nodeValue */
        b = SysAllocString(L"myNum");
        hr = IDispatchEx_GetDispID(dispex, b, fdexNameEnsure, &did);
        CHECK(hr == S_OK && did != -1, "GetDispID(myNum, fdexNameEnsure) failed");
        if (hr == S_OK) {
            DISPPARAMS dp;
            DISPID put_id = DISPID_PROPERTYPUT;
            VARIANT arg;
            VariantInit(&arg);
            V_VT(&arg) = VT_I4;
            V_I4(&arg) = 1234;
            memset(&dp, 0, sizeof(dp));
            dp.cArgs = 1; dp.rgvarg = &arg;
            dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put_id;
            hr = IDispatchEx_InvokeEx(dispex, did, LOCALE_NEUTRAL, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            CHECK(hr == S_OK, "InvokeEx put myNum failed: 0x%08lx", hr);
        }
        attr = NULL;
        hr = IHTMLElement4_getAttributeNode(div4, b, &attr);
        CHECK(hr == S_OK && attr != NULL, "getAttributeNode(myNum) failed");
        if (attr) {
            VariantInit(&v);
            hr = IHTMLDOMAttribute_get_nodeValue(attr, &v);
            CHECK(hr == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 1234,
                  "expando attr nodeValue vt=%u val=%ld", V_VT(&v), V_I4(&v));
            VariantClear(&v);
            IHTMLDOMAttribute_Release(attr);
        }
        SysFreeString(b);

        /* IHTMLAttributeCollection v1 (builtins + specified) vs v4 (specified only) */
        IHTMLDOMNode *dn = NULL;
        IDispatch *adisp = NULL;
        IHTMLElement_QueryInterface(div, &IID_IHTMLDOMNode, (void **)&dn);
        IHTMLDOMNode_get_attributes(dn, &adisp);
        CHECK(adisp != NULL, "get_attributes failed");
        if (adisp) {
            IHTMLAttributeCollection *ac1 = NULL;
            IHTMLAttributeCollection4 *ac4 = NULL;
            LONG l1 = 0, l4 = 0;
            IDispatch_QueryInterface(adisp, &IID_IHTMLAttributeCollection, (void **)&ac1);
            IDispatch_QueryInterface(adisp, &IID_IHTMLAttributeCollection4, (void **)&ac4);
            CHECK(ac1 && ac4, "QI IHTMLAttributeCollection 1/4 failed");
            if (ac1 && ac4) {
                IHTMLAttributeCollection_get_length(ac1, &l1);
                IHTMLAttributeCollection4_get_length(ac4, &l4);
                CHECK(l4 == 3 && l1 > l4, "attr col lengths l1=%ld l4=%ld (expected l4=3, l1>l4)", l1, l4);
            }
            if (ac4) IHTMLAttributeCollection4_Release(ac4);
            if (ac1) IHTMLAttributeCollection_Release(ac1);
            IDispatch_Release(adisp);
        }
        IHTMLDOMNode_Release(dn);

        /* TextNode1..2 & Comment1..2 */
        b = SysAllocString(L"hello world");
        IHTMLDOMNode *tn = NULL;
        hr = IHTMLDocument3_createTextNode(doc3, b, &tn);
        SysFreeString(b);
        CHECK(hr == S_OK && tn != NULL, "createTextNode failed");
        if (tn) {
            IHTMLDOMTextNode2 *tn2 = NULL;
            hr = IHTMLDOMNode_QueryInterface(tn, &IID_IHTMLDOMTextNode2, (void **)&tn2);
            CHECK(hr == S_OK && tn2 != NULL, "QI IHTMLDOMTextNode2 failed");
            if (tn2) {
                BSTR sub = NULL;
                hr = IHTMLDOMTextNode2_substringData(tn2, 6, 5, &sub);
                CHECK(hr == S_OK && sub && wcscmp(sub, L"world") == 0, "substringData mismatch");
                if (sub) SysFreeString(sub);
                IHTMLDOMTextNode2_Release(tn2);
            }
            IHTMLDOMNode_Release(tn);
        }

        b = SysAllocString(L"hi");
        IHTMLDOMNode *cm = NULL;
        hr = IHTMLDocument5_createComment(doc5, b, &cm);
        SysFreeString(b);
        CHECK(hr == S_OK && cm != NULL, "createComment failed");
        if (cm) {
            IHTMLCommentElement2 *cm2 = NULL;
            hr = IHTMLDOMNode_QueryInterface(cm, &IID_IHTMLCommentElement2, (void **)&cm2);
            CHECK(hr == S_OK && cm2 != NULL, "QI IHTMLCommentElement2 failed");
            if (cm2) {
                BSTR app = SysAllocString(L" there"), got = NULL;
                IHTMLCommentElement2_appendData(cm2, app);
                SysFreeString(app);
                IHTMLCommentElement2_get_data(cm2, &got);
                CHECK(got && wcscmp(got, L"hi there") == 0, "Comment2 data mismatch");
                if (got) SysFreeString(got);
                IHTMLCommentElement2_Release(cm2);
            }
            IHTMLDOMNode_Release(cm);
        }

        IDispatchEx_Release(dispex);
        IHTMLElement6_Release(div6);
        IHTMLElement4_Release(div4);
        IHTMLElement_Release(div);
    }

    if (doc5) IHTMLDocument5_Release(doc5);
    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== Part 1C: Typed Elements, Selectors, Ranges, StyleSheets, Window */

static void test_typed_elements_selectors_ranges_window(void)
{
    IHTMLDocument2 *doc = create_doc_html(
        "<!DOCTYPE html><html><head><meta http-equiv=\"x-ua-compatible\" content=\"IE=9\"></head>"
        "<body>"
        "<form id=\"f1\"><input id=\"in1\" type=\"text\" value=\"abc\"><select id=\"sel1\"><option value=\"o1\">One</option></select></form>"
        "<table id=\"tbl1\"><tr><td id=\"td1\">cell</td></tr></table>"
        "<a id=\"a1\" href=\"http://example.com/p\">link</a>"
        "<iframe id=\"if1\"></iframe>"
        "</body></html>");
    IDocumentSelector *dsel = NULL;
    IHTMLElement *el = NULL;
    IHTMLDOMChildrenCollection *list = NULL;
    BSTR b = NULL;
    HRESULT hr;

    CHECK(doc != NULL, "typed elements doc create failed");
    if (!doc) return;

    /* querySelector / querySelectorAll returning IHTMLDOMChildrenCollection */
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IDocumentSelector, (void **)&dsel);
    CHECK(hr == S_OK && dsel != NULL, "QI IDocumentSelector failed");
    if (dsel) {
        b = SysAllocString(L"#in1");
        hr = IDocumentSelector_querySelector(dsel, b, &el);
        SysFreeString(b);
        CHECK(hr == S_OK && el != NULL, "querySelector(#in1) failed");
        if (el) {
            IHTMLInputElement *inp = NULL;
            hr = IHTMLElement_QueryInterface(el, &IID_IHTMLInputElement, (void **)&inp);
            CHECK(hr == S_OK && inp != NULL, "QI IHTMLInputElement failed");
            if (inp) {
                BSTR val = NULL;
                IHTMLInputElement_get_value(inp, &val);
                CHECK(val && wcscmp(val, L"abc") == 0, "input value expected abc");
                if (val) SysFreeString(val);
                IHTMLInputElement_Release(inp);
            }
            IHTMLElement_Release(el);
        }

        b = SysAllocString(L"form, table, a");
        hr = IDocumentSelector_querySelectorAll(dsel, b, &list);
        SysFreeString(b);
        CHECK(hr == S_OK && list != NULL, "querySelectorAll failed");
        if (list) {
            LONG len = 0;
            IHTMLDOMChildrenCollection_get_length(list, &len);
            CHECK(len == 3, "querySelectorAll expected 3, got %ld", len);
            IHTMLDOMChildrenCollection_Release(list);
        }
        IDocumentSelector_Release(dsel);
    }

    /* Table insertRow / insertCell */
    IHTMLDocument3 *doc3 = NULL;
    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    b = SysAllocString(L"tbl1");
    el = NULL;
    IHTMLDocument3_getElementById(doc3, b, &el);
    SysFreeString(b);
    if (el) {
        IHTMLTable *tbl = NULL;
        hr = IHTMLElement_QueryInterface(el, &IID_IHTMLTable, (void **)&tbl);
        CHECK(hr == S_OK && tbl != NULL, "QI IHTMLTable failed");
        if (tbl) {
            IDispatch *row_d = NULL;
            hr = IHTMLTable_insertRow(tbl, -1, &row_d);
            CHECK(hr == S_OK && row_d != NULL, "insertRow failed");
            if (row_d) {
                IHTMLTableRow *row = NULL;
                IDispatch_QueryInterface(row_d, &IID_IHTMLTableRow, (void **)&row);
                if (row) {
                    IDispatch *cell_d = NULL;
                    hr = IHTMLTableRow_insertCell(row, -1, &cell_d);
                    CHECK(hr == S_OK && cell_d != NULL, "insertCell failed");
                    if (cell_d) IDispatch_Release(cell_d);
                    IHTMLTableRow_Release(row);
                }
                IDispatch_Release(row_d);
            }
            IHTMLTable_Release(tbl);
        }
        IHTMLElement_Release(el);
    }

    /* IHTMLTxtRange + IOleCommandTarget */
    IHTMLElement *body = NULL;
    IHTMLDocument2_get_body(doc, &body);
    if (body) {
        IHTMLBodyElement *be = NULL;
        IHTMLElement_QueryInterface(body, &IID_IHTMLBodyElement, (void **)&be);
        if (be) {
            IHTMLTxtRange *tr = NULL;
            hr = IHTMLBodyElement_createTextRange(be, &tr);
            CHECK(hr == S_OK && tr != NULL, "createTextRange failed");
            if (tr) {
                BSTR txt = NULL;
                IHTMLTxtRange_get_text(tr, &txt);
                CHECK(txt != NULL && wcsstr(txt, L"link") != NULL, "TxtRange text missing 'link'");
                if (txt) SysFreeString(txt);
                IOleCommandTarget *ct = NULL;
                hr = IHTMLTxtRange_QueryInterface(tr, &IID_IOleCommandTarget, (void **)&ct);
                CHECK(hr == S_OK && ct != NULL, "TxtRange QI IOleCommandTarget failed");
                if (ct) IOleCommandTarget_Release(ct);
                IHTMLTxtRange_Release(tr);
            }
            IHTMLBodyElement_Release(be);
        }
        IHTMLElement_Release(body);
    }

    /* createStyleSheet & IHTMLStyleElement / IHTMLStyleElement2 identity */
    IHTMLStyleSheet *ss1 = NULL;
    hr = IHTMLDocument2_createStyleSheet(doc, NULL, -1, &ss1);
    CHECK(hr == S_OK && ss1 != NULL, "createStyleSheet failed: 0x%08lx", hr);
    if (ss1) {
        IHTMLElementCollection *stcol = NULL;
        b = SysAllocString(L"style");
        IHTMLDocument3_getElementsByTagName(doc3, b, &stcol);
        SysFreeString(b);
        if (stcol) {
            VARIANT idx, empty;
            IDispatch *sd = NULL;
            VariantInit(&idx); VariantInit(&empty);
            V_VT(&idx) = VT_I4; V_I4(&idx) = 0;
            IHTMLElementCollection_item(stcol, idx, empty, &sd);
            CHECK(sd != NULL, "created <style> element missing");
            if (sd) {
                IHTMLStyleElement *se = NULL;
                IHTMLStyleSheet *ss2 = NULL;
                IDispatch_QueryInterface(sd, &IID_IHTMLStyleElement, (void **)&se);
                if (se) {
                    IHTMLStyleElement_get_styleSheet(se, &ss2);
                    CHECK(ss2 != NULL, "IHTMLStyleElement::get_styleSheet NULL");
                    if (ss2) {
                        IUnknown *u1 = NULL, *u2 = NULL;
                        IHTMLStyleSheet_QueryInterface(ss1, &IID_IUnknown, (void **)&u1);
                        IHTMLStyleSheet_QueryInterface(ss2, &IID_IUnknown, (void **)&u2);
                        CHECK(u1 == u2, "createStyleSheet identity mismatch with <style>.styleSheet");
                        if (u1) IUnknown_Release(u1);
                        if (u2) IUnknown_Release(u2);
                        IHTMLStyleSheet_Release(ss2);
                    }
                    IHTMLStyleElement_Release(se);
                }
                IUnknown *se2 = NULL;
                hr = IDispatch_QueryInterface(sd, &kIID_IHTMLStyleElem2, (void **)&se2);
                CHECK(hr == S_OK && se2 != NULL, "QI IHTMLStyleElement2 failed");
                if (se2) IUnknown_Release(se2);
                IDispatch_Release(sd);
            }
            IHTMLElementCollection_Release(stcol);
        }
        IHTMLStyleSheet_Release(ss1);
    }

    /* Window7: getComputedStyle read-only 0x80700007, put/get_performance, IHTMLPrivateWindow */
    IHTMLWindow2 *win = NULL;
    hr = IHTMLDocument2_get_parentWindow(doc, &win);
    CHECK(hr == S_OK && win != NULL, "get_parentWindow failed");
    if (win) {
        IHTMLWindow7 *win7 = NULL;
        hr = IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow7, (void **)&win7);
        CHECK(hr == S_OK && win7 != NULL, "QI IHTMLWindow7 failed");
        if (win7) {
            VARIANT vp, vout;
            VariantInit(&vp); V_VT(&vp) = VT_I2; V_I2(&vp) = 42;
            hr = IHTMLWindow7_put_performance(win7, vp);
            CHECK(hr == S_OK, "put_performance failed");
            VariantInit(&vout);
            hr = IHTMLWindow7_get_performance(win7, &vout);
            CHECK(hr == S_OK && V_VT(&vout) == VT_I2 && V_I2(&vout) == 42, "get_performance mismatch");
            VariantClear(&vout);

            IHTMLElement *b_el = NULL;
            IHTMLDOMNode *b_nd = NULL;
            IHTMLDocument2_get_body(doc, &b_el);
            if (b_el) {
                IHTMLElement_QueryInterface(b_el, &IID_IHTMLDOMNode, (void **)&b_nd);
                IHTMLCSSStyleDeclaration *cs = NULL;
                hr = IHTMLWindow7_getComputedStyle(win7, b_nd, NULL, &cs);
                CHECK(hr == S_OK && cs != NULL, "getComputedStyle failed");
                if (cs) {
                    BSTR none = SysAllocString(L"none");
                    hr = IHTMLCSSStyleDeclaration_put_display(cs, none);
                    CHECK(hr == (HRESULT)0x80700007u, "computedStyle put_display expected 0x80700007, got 0x%08lx", hr);
                    BSTR prop = SysAllocString(L"display"), rem = NULL;
                    hr = IHTMLCSSStyleDeclaration_removeProperty(cs, prop, &rem);
                    CHECK(hr == (HRESULT)0x80700007u, "computedStyle removeProperty expected 0x80700007");
                    VARIANT vnone; VariantInit(&vnone); V_VT(&vnone) = VT_BSTR; V_BSTR(&vnone) = none;
                    hr = IHTMLCSSStyleDeclaration_setProperty(cs, prop, &vnone, NULL);
                    CHECK(hr == (HRESULT)0x80700007u, "computedStyle setProperty expected 0x80700007");
                    SysFreeString(prop);
                    SysFreeString(none);
                    IHTMLCSSStyleDeclaration_Release(cs);
                }
                IHTMLDOMNode_Release(b_nd);
                IHTMLElement_Release(b_el);
            }
            IHTMLWindow7_Release(win7);
        }

        IUnknown *pw = NULL;
        hr = IHTMLWindow2_QueryInterface(win, &kIID_IHTMLPrivateWindow, (void **)&pw);
        CHECK(hr == S_OK && pw != NULL, "QI IHTMLPrivateWindow failed");
        if (pw) IUnknown_Release(pw);
        IHTMLWindow2_Release(win);
    }

    /* IServiceProvider services + IOleCommandTarget edit commands */
    IServiceProvider *sp = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IServiceProvider, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "QI IServiceProvider failed");
    if (sp) {
        IUnknown *u = NULL;
        hr = IServiceProvider_QueryService(sp, &kSID_SContainerDispatch, &IID_IHTMLDocument2, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "QueryService(SID_SContainerDispatch) failed");
        if (u) IUnknown_Release(u);

        u = NULL;
        hr = IServiceProvider_QueryService(sp, &kSID_SHTMLEditServices, &kIID_IHTMLEditServices, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "QueryService(SID_SHTMLEditServices) failed");
        if (u) IUnknown_Release(u);

        u = NULL;
        hr = IServiceProvider_QueryService(sp, &kIID_IWindowForBindUI, &kIID_IWindowForBindUI, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "QueryService(IWindowForBindingUI) failed");
        if (u) IUnknown_Release(u);
        IServiceProvider_Release(sp);
    }

    IOleCommandTarget *oct = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IOleCommandTarget, (void **)&oct);
    CHECK(hr == S_OK && oct != NULL, "QI IOleCommandTarget failed");
    if (oct) {
        hr = IOleCommandTarget_Exec(oct, &kCGID_MSHTML, 2127 /* IDM_EDITMODE */, 0, NULL, NULL);
        CHECK(hr == S_OK, "Exec(IDM_EDITMODE) failed");
        VARIANT fin, fout;
        VariantInit(&fin); VariantInit(&fout);
        V_VT(&fin) = VT_BSTR; V_BSTR(&fin) = SysAllocString(L"Arial");
        hr = IOleCommandTarget_Exec(oct, &kCGID_MSHTML, 18 /* IDM_FONTNAME */, 0, &fin, &fout);
        CHECK(hr == S_OK && V_VT(&fout) == VT_BSTR && wcscmp(V_BSTR(&fout), L"Arial") == 0, "Exec(IDM_FONTNAME) mismatch");
        VariantClear(&fin); VariantClear(&fout);
        hr = IOleCommandTarget_Exec(oct, &kCGID_MSHTML, 60 /* IDM_JUSTIFYRIGHT */, 0, NULL, NULL);
        CHECK(hr == S_OK, "Exec(IDM_JUSTIFYRIGHT) failed");
        OLECMD cmd = { 60, 0 };
        hr = IOleCommandTarget_QueryStatus(oct, &kCGID_MSHTML, 1, &cmd, NULL);
        CHECK(hr == S_OK && (cmd.cmdf & OLECMDF_LATCHED), "QueryStatus(IDM_JUSTIFYRIGHT) expected LATCHED");
        IOleCommandTarget_Release(oct);
    }

    if (doc3) IHTMLDocument3_Release(doc3);
    ULONG dref = IHTMLDocument2_Release(doc);
    CHECK(dref == 0, "doc ref after full test = %lu (expected 0, zero leak/cycle)", dref);
}

/* ================================================================== Part 1D: COM Aggregation & Probe Guards */

static int g_outer_qi_hit = 0;

static HRESULT WINAPI agg_outer_qi(IUnknown *i, REFIID riid, void **ppv)
{
    (void)i;
    if (IsEqualGUID(riid, &kIID_OuterProbe)) {
        g_outer_qi_hit++;
        *ppv = (void *)(uintptr_t)0xdeadbeef;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI agg_outer_addref(IUnknown *i) { (void)i; return 2; }
static ULONG WINAPI agg_outer_release(IUnknown *i) { (void)i; return 1; }
static IUnknownVtbl kAggOuterVtbl = { agg_outer_qi, agg_outer_addref, agg_outer_release };

static void test_aggregation_and_probes(void)
{
    IUnknown outer = { &kAggOuterVtbl };
    IClassFactory *cf = NULL;
    IUnknown *inner = NULL, *disp = NULL, *probe = NULL;
    HRESULT hr;

    hr = CoGetClassObject(&kCLSID_HTMLDocument, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(CLSID_HTMLDocument) failed: 0x%08lx", hr);
    if (cf) {
        /* Non-IUnknown aggregated CreateInstance must fail with E_INVALIDARG and zero out */
        disp = (IUnknown *)0x1;
        hr = IClassFactory_CreateInstance(cf, &outer, &IID_IDispatch, (void **)&disp);
        CHECK(hr == E_INVALIDARG && disp == NULL, "Aggregated non-IUnknown expected E_INVALIDARG, got 0x%08lx", hr);

        hr = IClassFactory_CreateInstance(cf, &outer, &IID_IUnknown, (void **)&inner);
        CHECK(hr == S_OK && inner != NULL, "Aggregated CreateInstance failed: 0x%08lx", hr);
        if (inner) {
            hr = IUnknown_QueryInterface(inner, &IID_IDispatch, (void **)&disp);
            CHECK(hr == S_OK && disp != NULL, "Inner QI(IDispatch) failed");
            if (disp) {
                g_outer_qi_hit = 0;
                hr = IUnknown_QueryInterface(disp, &kIID_OuterProbe, (void **)&probe);
                CHECK(hr == S_OK && g_outer_qi_hit == 1 && probe == (IUnknown *)(uintptr_t)0xdeadbeef,
                      "Aggregated outer QI delegation failed");
                IUnknown_Release(disp);
            }
            IUnknown_Release(inner);
        }
        IClassFactory_Release(cf);
    }

    /* Bad / unmapped guest pointer probes */
    IHTMLDocument2 *doc = create_doc_html("<html><body><div id=\"p\">ok</div></body></html>");
    CHECK(doc != NULL, "probe doc create failed");
    if (doc) {
        void *bad = (void *)(uintptr_t)0x1;
        hr = IHTMLDocument2_QueryInterface(doc, &IID_IUnknown, (void **)bad);
        CHECK(hr == E_POINTER, "QI bad out ptr expected E_POINTER, got 0x%08lx", hr);
        hr = IHTMLDocument2_get_body(doc, (IHTMLElement **)bad);
        CHECK(hr == E_POINTER, "get_body bad out ptr expected E_POINTER, got 0x%08lx", hr);
        hr = IHTMLDocument2_createElement(doc, (BSTR)bad, (IHTMLElement **)bad);
        CHECK(hr == E_POINTER || hr == E_INVALIDARG, "createElement bad ptr expected E_POINTER/E_INVALIDARG");
        IHTMLDocument2_Release(doc);
    }
}

int main(void)
{
    HRESULT hr = CoInitialize(NULL);
    CHECK(SUCCEEDED(hr), "CoInitialize failed: 0x%08lx", hr);

    test_part0_doc_ready_lifetime();
    test_dom_tree_and_safety();
    test_attrs_text_comment();
    test_typed_elements_selectors_ranges_window();
    test_aggregation_and_probes();

    CoUninitialize();
    printf("test_p2_mshtml_w2_dom_1440: %d checks, %d failures\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_P2_MSHTML_W2_DOM_1440 OK\n");
        return 0;
    }
    return 1;
}
