/*
 * Regression test for Hunt-15 P5B MSHTML DOM/ActiveX/Script/XHR findings:
 *   H15L-3  [P1]: ElemSub::click() re-entrant UAF on self-removing onclick + SEH unwind leak of form.
 *   H15L-4  [P1]: Cross-tree mergeAttributes & post-adoption/rebind mutex bypasses in
 *                 DomChildrenCollection, DomElemCollection, DomAttrCollection, DomRangeObj,
 *                 HtmlTxtRangeObj, and HtmlStyleSheetObj (including ownerDocument/tree parity).
 *   H15L-21 [P1]: ActiveXHostImpl::{refresh_readystate, query_inplace_window} concurrent race vs close().
 *   H15L-22 [P1]: ActiveXHostImpl::forward_invoke frees local_ei BSTRs when caller passes ei == NULL.
 *   H15L-23 [P1]: SEH unwind COM/TYPEATTR/FUNCDESC leaks & dangling entry->site host_ UAF in
 *                 mshtml_script.cpp (create_engine_for_clsid) and mshtml_activex.cpp
 *                 (discover_event_interface, GetWindowContext, SpSub::QueryService).
 *   H15L-24 [P1]: Missing SelfPin + SEH unwind leaks in mshtml_doc.cpp (DocDispExSub::Invoke,
 *                 GetBrowseContext, fire_view_change) and mshtml_location.cpp (window_invoke_ex,
 *                 get_performance, Option/ImageFactory::create, dispatchEvent).
 *   H15L-25 [P1]: SEH unwind leaks across mshtml_dom.cpp (expando Invoke, replaceNode, insertNode,
 *                 Select::add), mshtml_events.cpp (get_returnValue, get_srcElement),
 *                 mshtml_xhr.cpp (get_onreadystatechange), and mshtml_style.cpp (getAttribute/Invoke).
 *   H15L-32 [P2]: extract_body_bytes uses fallible tt::TryBuf without throwing STL copies
 *                 (SAFEARRAY >64 MiB -> E_OUTOFMEMORY, UTF-16 chunk-boundary surrogate pair roundtrip).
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
#include <docobj.h>
#include <dispex.h>
#include <ocidl.h>
#include <objsafe.h>
#include <mshtmhst.h>
#include <setjmp.h>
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

static const GUID kCLSID_HTMLDocument     = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument7     = { 0x305104B8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode       = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode2      = { 0x3050F80B, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode3      = { 0x305106E0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentRange     = { 0x305104AF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLWindow5       = { 0x3051040E, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLWindow7       = { 0x305104B7, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IEventTarget       = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHlinkTarget       = { 0x79EAC9C4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IHTMLXhrFactory    = { 0x3051040C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXhr           = { 0x3051040A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IActiveScript      = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef __x86_64__
static const GUID kIID_IActiveScriptParse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const GUID kIID_IActiveScriptParse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif
static const GUID kCLSID_H15AxMock        = { 0xA1501440, 0x4D53, 0x4854, { 0x81,0x21,0x22,0x23,0x00,0x14,0x40,0x01 } };
static const GUID kCLSID_H15ScrMock       = { 0xA1501440, 0x4D53, 0x4854, { 0x81,0x23,0x53,0x43,0x00,0x14,0x40,0x02 } };
static const GUID kDIID_H15AxEvents       = { 0xA1501440, 0x4D53, 0x4854, { 0x81,0x23,0x45,0x56,0x00,0x14,0x40,0x03 } };

/* ================================================================== Dual-arch SEH helper */
struct seh_node {
    volatile DWORD code;
    volatile LONG asked;
};
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_run_land[];
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static inline void **vtbl_of(void *p) { return *(void ***)p; }

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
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
    return doc;
}

static IHTMLElement *get_elem_by_id(IHTMLDocument2 *doc, const WCHAR *id)
{
    IHTMLDocument3 *doc3 = NULL;
    IHTMLElement *el = NULL;
    BSTR b;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) || !doc3)
        return NULL;
    b = SysAllocString(id);
    IHTMLDocument3_getElementById(doc3, b, &el);
    SysFreeString(b);
    IHTMLDocument3_Release(doc3);
    return el;
}

/* ================================================================== Generic Throw/Track IDispatch */
typedef struct {
    IDispatch iface;
    volatile LONG refs;
    volatile LONG addref_calls;
    LONG throw_on_addref_n;   /* if >0, RaiseException when addref_calls == N */
    int throw_on_invoke;
    int throw_on_qi_domnode;
    void (*on_invoke)(void *ctx);
    void *ctx;
    DWORD exc_code;
} TrackDisp;

static HRESULT WINAPI td_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    TrackDisp *t = (TrackDisp *)iface;
    *ppv = NULL;
    if (t->throw_on_qi_domnode && !IsEqualIID(riid, &IID_IUnknown) && !IsEqualIID(riid, &IID_IDispatch))
        RaiseException(t->exc_code ? t->exc_code : 0xE0015099u, 0, 0, NULL);
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        IDispatch_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *iface)
{
    TrackDisp *t = (TrackDisp *)iface;
    LONG n = InterlockedIncrement(&t->addref_calls);
    if (t->throw_on_addref_n > 0 && n == t->throw_on_addref_n)
        RaiseException(t->exc_code ? t->exc_code : 0xE0015025u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI td_release(IDispatch *iface)
{
    TrackDisp *t = (TrackDisp *)iface;
    return (ULONG)InterlockedDecrement(&t->refs);
}
static HRESULT WINAPI td_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *i, UINT a, LCID b, ITypeInfo **t) { (void)i;(void)a;(void)b; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_gid(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI td_inv(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    TrackDisp *t = (TrackDisp *)iface;
    (void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)ae;
    if (t->on_invoke) t->on_invoke(t->ctx);
    if (t->throw_on_invoke)
        RaiseException(t->exc_code ? t->exc_code : 0xE0015003u, 0, 0, NULL);
    return S_OK;
}
static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gtic, td_gti, td_gid, td_inv };

static void td_init(TrackDisp *t, DWORD exc_code)
{
    memset(t, 0, sizeof(*t));
    t->iface.lpVtbl = &g_td_vtbl;
    t->refs = 1;
    t->exc_code = exc_code;
}

/* ================================================================== H15L-3: ElemSub::click() */
struct h15l3_self_ctx {
    IHTMLDOMNode *form_node;
    IHTMLElement *btn;
    int fired;
};
static void h15l3_self_remove(void *p)
{
    struct h15l3_self_ctx *c = (struct h15l3_self_ctx *)p;
    IHTMLDOMNode *btn_node = NULL, *removed = NULL;
    c->fired = 1;
    if (SUCCEEDED(IHTMLElement_QueryInterface(c->btn, &kIID_IHTMLDOMNode, (void **)&btn_node)) && btn_node) {
        IHTMLDOMNode_removeChild(c->form_node, btn_node, &removed);
        if (removed) IHTMLDOMNode_Release(removed);
        IHTMLDOMNode_Release(btn_node);
    }
    /* Drop caller's last ref to btn while inside onclick! */
    IHTMLElement_Release(c->btn);
    c->btn = NULL;
    /* Churn heap allocations to expose UAF if click() did not pin n_ */
    for (int i = 0; i < 16; i++) {
        BSTR b = SysAllocString(L"churn_heap_h15l3_padding_payload_1234567890");
        if (b) SysFreeString(b);
    }
}

struct h15l3_click_arg { IHTMLElement *el; };
static void h15l3_do_click(void *p) { IHTMLElement_click(((struct h15l3_click_arg *)p)->el); }

static void test_h15l_3(void)
{
    /* (a) Re-entrant self-removing onclick dropping caller's last ref to <input type=submit> */
    IHTMLDocument2 *doc = load_doc_html("<html><body><form id='f'></form></body></html>");
    CHECK(doc != NULL, "H15L-3: load_doc_html");
    if (!doc) return;
    IHTMLElement *form = get_elem_by_id(doc, L"f");
    IHTMLDOMNode *form_node = NULL;
    CHECK(form && SUCCEEDED(IHTMLElement_QueryInterface(form, &kIID_IHTMLDOMNode, (void **)&form_node)), "H15L-3: get form");
    if (form && form_node) {
        for (int iter = 0; iter < 16; iter++) {
            BSTR btag = SysAllocString(L"INPUT");
            BSTR btype = SysAllocString(L"type");
            BSTR bsub = SysAllocString(L"submit");
            BSTR bclk = SysAllocString(L"onclick");
            IHTMLElement *btn = NULL;
            IHTMLElement2 *btn2 = NULL;
            IHTMLDOMNode *btn_node = NULL, *app_out = NULL;
            VARIANT_BOOL ok = VARIANT_FALSE;
            VARIANT vsub;
            VariantInit(&vsub); vsub.vt = VT_BSTR; vsub.bstrVal = bsub;
            IHTMLDocument2_createElement(doc, btag, &btn);
            if (btn) {
                IHTMLElement_setAttribute(btn, btype, vsub, 0);
                if (SUCCEEDED(IHTMLElement_QueryInterface(btn, &kIID_IHTMLDOMNode, (void **)&btn_node)) && btn_node) {
                    IHTMLDOMNode_appendChild(form_node, btn_node, &app_out);
                    if (app_out) IHTMLDOMNode_Release(app_out);
                    IHTMLDOMNode_Release(btn_node);
                }
                TrackDisp handler;
                td_init(&handler, 0);
                struct h15l3_self_ctx sctx = { form_node, btn, 0 };
                handler.on_invoke = h15l3_self_remove;
                handler.ctx = &sctx;
                if (SUCCEEDED(IHTMLElement_QueryInterface(btn, &IID_IHTMLElement2, (void **)&btn2)) && btn2) {
                    IHTMLElement2_attachEvent(btn2, bclk, &handler.iface, &ok);
                    IHTMLElement2_Release(btn2);
                }
                IHTMLElement_click(btn);
                CHECK(sctx.fired == 1 && sctx.btn == NULL, "H15L-3a: self-remove onclick ran iter=%d", iter);
                if (sctx.btn) IHTMLElement_Release(sctx.btn);
            }
            SysFreeString(btag); SysFreeString(btype); SysFreeString(bsub); SysFreeString(bclk);
        }
    }

    /* (b) SEH unwind inside form onsubmit must NOT leak form refcount */
    if (form && form_node) {
        BSTR btag = SysAllocString(L"INPUT");
        BSTR btype = SysAllocString(L"type");
        BSTR bsub = SysAllocString(L"submit");
        BSTR bonsub = SysAllocString(L"onsubmit");
        IHTMLElement *btn = NULL;
        IHTMLElement2 *form2 = NULL;
        IHTMLDOMNode *btn_node = NULL, *app_out = NULL;
        VARIANT_BOOL ok = VARIANT_FALSE;
        VARIANT vsub;
        VariantInit(&vsub); vsub.vt = VT_BSTR; vsub.bstrVal = bsub;
        IHTMLDocument2_createElement(doc, btag, &btn);
        CHECK(btn != NULL, "H15L-3b: createElement INPUT");
        if (btn) {
            IHTMLElement_setAttribute(btn, btype, vsub, 0);
            if (SUCCEEDED(IHTMLElement_QueryInterface(btn, &kIID_IHTMLDOMNode, (void **)&btn_node)) && btn_node) {
                IHTMLDOMNode_appendChild(form_node, btn_node, &app_out);
                if (app_out) IHTMLDOMNode_Release(app_out);
                IHTMLDOMNode_Release(btn_node);
            }
            TrackDisp sub_throw;
            td_init(&sub_throw, 0xE0015003u);
            sub_throw.throw_on_invoke = 1;
            if (SUCCEEDED(IHTMLElement_QueryInterface(form, &IID_IHTMLElement2, (void **)&form2)) && form2) {
                IHTMLElement2_attachEvent(form2, bonsub, &sub_throw.iface, &ok);
                ULONG ref_before = com_refcount((IUnknown *)form);
                struct seh_node sn = { 0, 0 };
                struct h15l3_click_arg carg = { btn };
                int caught = seh_run(h15l3_do_click, &carg, &sn);
                ULONG ref_after = com_refcount((IUnknown *)form);
                CHECK(caught == 1 && sn.code == 0xE0015003u, "H15L-3b: SEH caught from form onsubmit (caught=%d code=%lx)", caught, (unsigned long)sn.code);
                CHECK(ref_after == ref_before, "H15L-3b: form refcount must not leak on SEH unwind (before=%lu after=%lu)",
                      (unsigned long)ref_before, (unsigned long)ref_after);
                IHTMLElement2_detachEvent(form2, bonsub, &sub_throw.iface);
                IHTMLElement2_Release(form2);
            }
            IHTMLElement_Release(btn);
        }
        SysFreeString(btag); SysFreeString(btype); SysFreeString(bsub); SysFreeString(bonsub);
    }
    if (form_node) IHTMLDOMNode_Release(form_node);
    if (form) IHTMLElement_Release(form);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== H15L-4: Cross-tree & Post-adoption */
typedef HRESULT (WINAPI *fn_doc7_adopt)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_docrange_create)(void *, void **);
typedef HRESULT (WINAPI *fn_domrange_sel_contents)(void *, IDispatch *);
typedef HRESULT (WINAPI *fn_domrange_tostr)(void *, BSTR *);

struct h15l4_race_ctx {
    IHTMLDocument2 *doc1;
    IHTMLDocument2 *doc2;
    IHTMLElement *el1;
    IHTMLElement *el_other;
    IHTMLDOMChildrenCollection *kids;
    IHTMLElementCollection *elems;
    IDispatch *attrs;
    void *dom_range;
    IHTMLTxtRange *txt_range;
    IHTMLStyleSheet *sheet;
    volatile LONG stop;
};

static DWORD WINAPI h15l4_reader_thread(void *arg)
{
    struct h15l4_race_ctx *c = (struct h15l4_race_ctx *)arg;
    IHTMLElement2 *el1_2 = NULL;
    IHTMLElement_QueryInterface(c->el1, &IID_IHTMLElement2, (void **)&el1_2);
    BSTR bsel = SysAllocString(L"p");
    BSTR bsty = SysAllocString(L"color:red");
    for (int i = 0; i < 120 && !c->stop; i++) {
        LONG len = 0;
        if (c->kids) IHTMLDOMChildrenCollection_get_length(c->kids, &len);
        if (c->elems) IHTMLElementCollection_get_length(c->elems, &len);
        if (c->attrs) {
            IHTMLAttributeCollection *ac = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(c->attrs, &IID_IHTMLAttributeCollection, (void **)&ac)) && ac) {
                IHTMLAttributeCollection_get_length(ac, &len);
                IHTMLAttributeCollection_Release(ac);
            }
        }
        if (c->dom_range) {
            BSTR s = NULL;
            ((fn_domrange_tostr)vtbl_of(c->dom_range)[29])(c->dom_range, &s);
            if (s) SysFreeString(s);
        }
        if (c->txt_range) {
            BSTR t = NULL;
            IHTMLTxtRange_get_text(c->txt_range, &t);
            if (t) SysFreeString(t);
        }
        if (c->sheet) {
            BSTR css = NULL;
            IHTMLStyleSheet_get_cssText(c->sheet, &css);
            if (css) SysFreeString(css);
        }
        if (el1_2 && c->el_other) {
            IHTMLElement2_mergeAttributes(el1_2, c->el_other);
        }
    }
    SysFreeString(bsel); SysFreeString(bsty);
    if (el1_2) IHTMLElement2_Release(el1_2);
    return 0;
}

static void test_h15l_4(void)
{
    IHTMLDocument2 *doc1 = load_doc_html("<html><head><style id='st1'>body { color: blue; }</style></head>"
                                         "<body><div id='d1' data-a='1'><span>hello</span></div><div id='dother' data-x='9'></div></body></html>");
    IHTMLDocument2 *doc2 = load_doc_html("<html><body><div id='host2'></div></body></html>");
    CHECK(doc1 && doc2, "H15L-4: load doc1 & doc2");
    if (!doc1 || !doc2) return;

    IHTMLElement *d1 = get_elem_by_id(doc1, L"d1");
    IHTMLElement *dother = get_elem_by_id(doc1, L"dother");
    IHTMLElement *st_el = get_elem_by_id(doc1, L"st1");
    IHTMLElement *body1 = NULL;
    IHTMLDocument2_get_body(doc1, &body1);
    CHECK(d1 && dother && st_el && body1, "H15L-4: fetch elements");
    if (!d1 || !dother || !st_el || !body1) goto done;

    /* Acquire wrappers while nodes still belong to doc1 */
    IHTMLDOMNode *d1_node = NULL;
    IHTMLDOMChildrenCollection *kids = NULL;
    IDispatch *kids_disp = NULL, *attrs_disp = NULL, *children_disp = NULL;
    IHTMLElementCollection *elems = NULL;
    IHTMLElement_QueryInterface(d1, &kIID_IHTMLDOMNode, (void **)&d1_node);
    if (d1_node) {
        IHTMLDOMNode_get_childNodes(d1_node, &kids_disp);
        if (kids_disp) { IDispatch_QueryInterface(kids_disp, &IID_IHTMLDOMChildrenCollection, (void **)&kids); IDispatch_Release(kids_disp); }
        IHTMLDOMNode_get_attributes(d1_node, &attrs_disp);
    }
    IHTMLElement_get_children(d1, &children_disp);
    if (children_disp) { IDispatch_QueryInterface(children_disp, &IID_IHTMLElementCollection, (void **)&elems); IDispatch_Release(children_disp); }

    void *doc_range = NULL, *dom_range = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc1, &kIID_IDocumentRange, &doc_range)) && doc_range) {
        ((fn_docrange_create)vtbl_of(doc_range)[7])(doc_range, &dom_range);
        if (dom_range && d1_node) ((fn_domrange_sel_contents)vtbl_of(dom_range)[21])(dom_range, (IDispatch *)d1_node);
        IUnknown_Release((IUnknown *)doc_range);
    }

    IHTMLBodyElement *b1_iface = NULL;
    IHTMLTxtRange *txt_range = NULL;
    if (SUCCEEDED(IHTMLElement_QueryInterface(body1, &IID_IHTMLBodyElement, (void **)&b1_iface)) && b1_iface) {
        IHTMLBodyElement_createTextRange(b1_iface, &txt_range);
        if (txt_range) IHTMLTxtRange_moveToElementText(txt_range, d1);
        IHTMLBodyElement_Release(b1_iface);
    }

    IHTMLStyleElement *st_iface = NULL;
    IHTMLStyleSheet *sheet = NULL;
    if (SUCCEEDED(IHTMLElement_QueryInterface(st_el, &IID_IHTMLStyleElement, (void **)&st_iface)) && st_iface) {
        IHTMLStyleElement_get_styleSheet(st_iface, &sheet);
        IHTMLStyleElement_Release(st_iface);
    }

    /* Adopt d1 and st_el into doc2 */
    void *doc7 = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &kIID_IHTMLDocument7, &doc7)) && doc7, "H15L-4: QI doc2 IHTMLDocument7");
    if (doc7) {
        void *ad1 = NULL, *ad2 = NULL;
        HRESULT hr1 = ((fn_doc7_adopt)vtbl_of(doc7)[20])(doc7, d1_node, &ad1);
        HRESULT hr2 = ((fn_doc7_adopt)vtbl_of(doc7)[20])(doc7, st_el, &ad2);
        CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2), "H15L-4: adoptNode d1 & style into doc2 (hr1=%lx hr2=%lx)", (unsigned long)hr1, (unsigned long)hr2);
        if (ad1) IUnknown_Release((IUnknown *)ad1);
        if (ad2) IUnknown_Release((IUnknown *)ad2);
        IUnknown_Release((IUnknown *)doc7);
    }

    /* Deterministic post-adoption tree ownership check: HtmlTxtRangeObj::put_text on adopted d1
     * must create its #text child under doc2's DomTree (NOT stale doc1)! */
    if (txt_range && d1_node) {
        BSTR bnew = SysAllocString(L"adopted_text");
        HRESULT phr = IHTMLTxtRange_put_text(txt_range, bnew);
        SysFreeString(bnew);
        CHECK(SUCCEEDED(phr), "H15L-4: txt_range->put_text on adopted element");
        IHTMLDOMNode *fc = NULL;
        if (SUCCEEDED(IHTMLDOMNode_get_firstChild(d1_node, &fc)) && fc) {
            IHTMLDOMNode2 *fc2 = NULL;
            IDispatch *owner_doc = NULL;
            IUnknown *u_owner = NULL, *u_doc2 = NULL;
            if (SUCCEEDED(IHTMLDOMNode_QueryInterface(fc, &kIID_IHTMLDOMNode2, (void **)&fc2)) && fc2) {
                IHTMLDOMNode2_get_ownerDocument(fc2, &owner_doc);
                IHTMLDOMNode2_Release(fc2);
            }
            if (owner_doc) {
                IDispatch_QueryInterface(owner_doc, &IID_IUnknown, (void **)&u_owner);
                IDispatch_Release(owner_doc);
            }
            IHTMLDocument2_QueryInterface(doc2, &IID_IUnknown, (void **)&u_doc2);
            CHECK(u_owner != NULL && u_owner == u_doc2,
                  "H15L-4: post-adoption TxtRange::put_text child ownerDocument must be doc2 (got=%p doc2=%p)",
                  (void *)u_owner, (void *)u_doc2);
            if (u_owner) IUnknown_Release(u_owner);
            if (u_doc2) IUnknown_Release(u_doc2);
            IHTMLDOMNode_Release(fc);
        } else {
            CHECK(0, "H15L-4: firstChild missing after TxtRange::put_text");
        }
    }

    /* Concurrent stress: mutate adopted nodes in doc2 & dother in doc1 while reader uses stale-tree wrappers + mergeAttributes */
    struct h15l4_race_ctx rctx = { doc1, doc2, d1, dother, kids, elems, attrs_disp, dom_range, txt_range, sheet, 0 };
    HANDLE th = CreateThread(NULL, 0, h15l4_reader_thread, &rctx, 0, NULL);
    BSTR battr = SysAllocString(L"data-k");
    BSTR bval = SysAllocString(L"v");
    BSTR bspan = SysAllocString(L"SPAN");
    VARIANT vv; VariantInit(&vv); vv.vt = VT_BSTR; vv.bstrVal = bval;
    for (int i = 0; i < 120; i++) {
        IHTMLElement_setAttribute(d1, battr, vv, 0);
        IHTMLElement_setAttribute(dother, battr, vv, 0);
        IHTMLElement *ch = NULL;
        if (SUCCEEDED(IHTMLDocument2_createElement(doc2, bspan, &ch)) && ch) {
            IHTMLDOMNode *cn = NULL, *ao = NULL, *ro = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(ch, &kIID_IHTMLDOMNode, (void **)&cn)) && cn) {
                IHTMLDOMNode_appendChild(d1_node, cn, &ao);
                if (ao) IHTMLDOMNode_Release(ao);
                IHTMLDOMNode_removeChild(d1_node, cn, &ro);
                if (ro) IHTMLDOMNode_Release(ro);
                IHTMLDOMNode_Release(cn);
            }
            IHTMLElement_Release(ch);
        }
        VARIANT_BOOL rm = VARIANT_FALSE;
        IHTMLElement_removeAttribute(dother, battr, 0, &rm);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    SysFreeString(battr); SysFreeString(bval); SysFreeString(bspan);
    CHECK(1, "H15L-4: concurrent cross-tree & post-adoption wrapper stress completed cleanly");

    if (sheet) IHTMLStyleSheet_Release(sheet);
    if (txt_range) IHTMLTxtRange_Release(txt_range);
    if (dom_range) IUnknown_Release((IUnknown *)dom_range);
    if (elems) IHTMLElementCollection_Release(elems);
    if (attrs_disp) IDispatch_Release(attrs_disp);
    if (kids) IHTMLDOMChildrenCollection_Release(kids);
    if (d1_node) IHTMLDOMNode_Release(d1_node);
done:
    if (body1) IHTMLElement_Release(body1);
    if (st_el) IHTMLElement_Release(st_el);
    if (dother) IHTMLElement_Release(dother);
    if (d1) IHTMLElement_Release(d1);
    IHTMLDocument2_Release(doc2);
    IHTMLDocument2_Release(doc1);
}

/* ================================================================== H15L-21/22/23: ActiveX & Script */
/* Mock ActiveX control implementing IDispatch, IOleObject, IProvideClassInfo, ITypeInfo, IConnectionPointContainer */
static volatile LONG g_ax_ta_live = 0;
static volatile LONG g_ax_fd_live = 0;
static volatile LONG g_ax_ti_refs = 0;
static volatile LONG g_ax_cpc_refs = 0;
static volatile LONG g_ax_cp_refs = 0;
static volatile LONG g_ax_throw_in_getnames = 0;
static volatile LONG g_ax_ei_populated = 0;
static IOleClientSite *g_ax_captured_site = NULL;

typedef struct { ITypeInfo iface; volatile LONG refs; int is_source; } MockTi;
static TYPEATTR g_co_ta, g_src_ta;
static FUNCDESC g_src_fd;

static HRESULT WINAPI mti_qi(ITypeInfo *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ITypeInfo)) { ITypeInfo_AddRef(i); *p = i; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_ar(ITypeInfo *i) { MockTi *m = (MockTi *)i; InterlockedIncrement(&g_ax_ti_refs); return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mti_rel(ITypeInfo *i) { MockTi *m = (MockTi *)i; InterlockedDecrement(&g_ax_ti_refs); return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI mti_gta(ITypeInfo *i, TYPEATTR **pp)
{
    MockTi *m = (MockTi *)i;
    InterlockedIncrement(&g_ax_ta_live);
    *pp = m->is_source ? &g_src_ta : &g_co_ta;
    return S_OK;
}
static HRESULT WINAPI mti_gfd(ITypeInfo *i, UINT idx, FUNCDESC **pp)
{
    (void)i; (void)idx;
    InterlockedIncrement(&g_ax_fd_live);
    *pp = &g_src_fd;
    return S_OK;
}
static HRESULT WINAPI mti_gn(ITypeInfo *i, MEMBERID id, BSTR *rg, UINT maxn, UINT *got)
{
    (void)i; (void)id; (void)maxn;
    if (g_ax_throw_in_getnames)
        RaiseException(0xE0015023u, 0, 0, NULL);
    rg[0] = SysAllocString(L"OnPing");
    *got = 1;
    return S_OK;
}
static HRESULT WINAPI mti_grt(ITypeInfo *i, UINT idx, HREFTYPE *hr) { (void)i;(void)idx; *hr = 1; return S_OK; }
static HRESULT WINAPI mti_gitf(ITypeInfo *i, UINT idx, INT *fl) { (void)i;(void)idx; *fl = 0x3; return S_OK; }
static MockTi g_src_ti_obj;
static HRESULT WINAPI mti_grti(ITypeInfo *i, HREFTYPE hr, ITypeInfo **pp) { (void)i;(void)hr; mti_ar(&g_src_ti_obj.iface); *pp = &g_src_ti_obj.iface; return S_OK; }
static void WINAPI mti_rta(ITypeInfo *i, TYPEATTR *p) { (void)i;(void)p; InterlockedDecrement(&g_ax_ta_live); }
static void WINAPI mti_rfd(ITypeInfo *i, FUNCDESC *p) { (void)i;(void)p; InterlockedDecrement(&g_ax_fd_live); }
static HRESULT WINAPI mti_ni1(ITypeInfo *i, void *a) { (void)i;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni2(ITypeInfo *i, UINT a, void *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni4(ITypeInfo *i, void *a, void *b, void *c, void *d) { (void)i;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni5(ITypeInfo *i, MEMBERID a, void *b, void *c, void *d, void *e) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni3(ITypeInfo *i, void *a, UINT b, void *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni7(ITypeInfo *i, void *a, MEMBERID b, WORD c, void *d, void *e, void *f, void *g) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni4b(ITypeInfo *i, MEMBERID a, INVOKEKIND b, void *c, void *d) { (void)i;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni2b(ITypeInfo *i, void *a, void *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni3b(ITypeInfo *i, void *a, REFIID b, void *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_ni3c(ITypeInfo *i, MEMBERID a, INVOKEKIND b, void *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static void WINAPI mti_rvd(ITypeInfo *i, VARDESC *p) { (void)i;(void)p; }

static ITypeInfoVtbl g_mti_vtbl = {
    .QueryInterface = mti_qi,
    .AddRef = mti_ar,
    .Release = mti_rel,
    .GetTypeAttr = mti_gta,
    .GetTypeComp = (void *)mti_ni1,
    .GetFuncDesc = mti_gfd,
    .GetVarDesc = (void *)mti_ni2,
    .GetNames = mti_gn,
    .GetRefTypeOfImplType = mti_grt,
    .GetImplTypeFlags = mti_gitf,
    .GetIDsOfNames = (void *)mti_ni3,
    .Invoke = (void *)mti_ni7,
    .GetDocumentation = (void *)mti_ni5,
    .GetDllEntry = (void *)mti_ni4b,
    .GetRefTypeInfo = mti_grti,
    .AddressOfMember = (void *)mti_ni3c,
    .CreateInstance = (void *)mti_ni3b,
    .GetMops = (void *)mti_ni2b,
    .GetContainingTypeLib = (void *)mti_ni2b,
    .ReleaseTypeAttr = mti_rta,
    .ReleaseFuncDesc = mti_rfd,
    .ReleaseVarDesc = mti_rvd
};
static MockTi g_co_ti_obj = { { &g_mti_vtbl }, 0, 0 };
static MockTi g_src_ti_obj = { { &g_mti_vtbl }, 0, 1 };

typedef struct {
    IDispatch disp;
    IOleObject ole;
    IProvideClassInfo pci;
    volatile LONG refs;
} MockAx;

static MockAx *ax_from_ole(IOleObject *o) { return (MockAx *)((char *)o - offsetof(MockAx, ole)); }
static MockAx *ax_from_pci(IProvideClassInfo *p) { return (MockAx *)((char *)p - offsetof(MockAx, pci)); }

static HRESULT WINAPI max_qi(IDispatch *i, REFIID r, void **pp)
{
    MockAx *m = (MockAx *)i;
    *pp = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { InterlockedIncrement(&m->refs); *pp = &m->disp; return S_OK; }
    if (IsEqualIID(r, &IID_IOleObject)) { InterlockedIncrement(&m->refs); *pp = &m->ole; return S_OK; }
    if (IsEqualIID(r, &IID_IProvideClassInfo)) { InterlockedIncrement(&m->refs); *pp = &m->pci; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI max_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((MockAx *)i)->refs); }
static ULONG WINAPI max_rel(IDispatch *i)
{
    MockAx *m = (MockAx *)i;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) free(m);
    return (ULONG)r;
}
static HRESULT WINAPI max_gid(IDispatch *i, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *ids)
{
    (void)i;(void)r;(void)l;
    if (c >= 1 && nm && nm[0] && lstrcmpiW(nm[0], L"boomExcep") == 0) { ids[0] = 777; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI max_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)i;(void)r;(void)l;(void)f;(void)dp;(void)ae;
    if (id == -525 /* DISPID_READYSTATE */ && vr) { vr->vt = VT_I4; vr->lVal = 4; return S_OK; }
    if (id == 777) {
        if (ei) {
            ei->wCode = 1001;
            ei->bstrSource = SysAllocString(L"MockAxSource");
            ei->bstrDescription = SysAllocString(L"MockAxDescription_H15L22");
            ei->bstrHelpFile = SysAllocString(L"MockAxHelp.hlp");
            InterlockedIncrement(&g_ax_ei_populated);
        }
        return DISP_E_EXCEPTION;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl g_max_disp_vtbl = { max_qi, max_ar, max_rel, td_gtic, td_gti, max_gid, max_inv };

static HRESULT WINAPI mole_qi(IOleObject *o, REFIID r, void **p) { return max_qi(&ax_from_ole(o)->disp, r, p); }
static ULONG WINAPI mole_ar(IOleObject *o) { return max_ar(&ax_from_ole(o)->disp); }
static ULONG WINAPI mole_rel(IOleObject *o) { return max_rel(&ax_from_ole(o)->disp); }
static HRESULT WINAPI mole_scs(IOleObject *o, IOleClientSite *cs)
{
    (void)o;
    if (g_ax_captured_site) { IOleClientSite_Release(g_ax_captured_site); g_ax_captured_site = NULL; }
    if (cs) { IOleClientSite_AddRef(cs); g_ax_captured_site = cs; }
    return S_OK;
}
static HRESULT WINAPI mole_stub_ok(IOleObject *o) { (void)o; return S_OK; }
static HRESULT WINAPI mole_stub_1(IOleObject *o, void *a) { (void)o;(void)a; return S_OK; }
static HRESULT WINAPI mole_stub_2(IOleObject *o, void *a, void *b) { (void)o;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mole_stub_dv(IOleObject *o, LONG a, LPMSG b, IOleClientSite *c, LONG d, HWND e, LPCRECT f) { (void)o;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI mole_stub_gms(IOleObject *o, DWORD a, DWORD *b) { (void)o;(void)a; if (b) *b = 0; return S_OK; }
static IOleObjectVtbl g_max_ole_vtbl = {
    mole_qi, mole_ar, mole_rel,
    mole_scs, (void *)mole_stub_1, (void *)mole_stub_2, (void *)mole_stub_1,
    (void *)mole_stub_2, (void *)mole_stub_1, (void *)mole_stub_1, (void *)mole_stub_2,
    mole_stub_dv, (void *)mole_stub_1, mole_stub_ok, (void *)mole_stub_1,
    (void *)mole_stub_1, (void *)mole_stub_1, (void *)mole_stub_2, (void *)mole_stub_2,
    (void *)mole_stub_2, (void *)mole_stub_1, (void *)mole_stub_1, mole_stub_gms, (void *)mole_stub_1
};

static HRESULT WINAPI mpci_qi(IProvideClassInfo *p, REFIID r, void **pp) { return max_qi(&ax_from_pci(p)->disp, r, pp); }
static ULONG WINAPI mpci_ar(IProvideClassInfo *p) { return max_ar(&ax_from_pci(p)->disp); }
static ULONG WINAPI mpci_rel(IProvideClassInfo *p) { return max_rel(&ax_from_pci(p)->disp); }
static HRESULT WINAPI mpci_gci(IProvideClassInfo *p, ITypeInfo **pp)
{
    (void)p;
    mti_ar(&g_co_ti_obj.iface);
    *pp = &g_co_ti_obj.iface;
    return S_OK;
}
static IProvideClassInfoVtbl g_max_pci_vtbl = { mpci_qi, mpci_ar, mpci_rel, mpci_gci };

typedef struct { IClassFactory iface; int kind; /* 0 = Ax, 1 = Script */ } MockCf;
static HRESULT WINAPI mcf_qi(IClassFactory *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *p = i; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI mcf_rel(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI mcf_lock(IClassFactory *i, BOOL f) { (void)i;(void)f; return S_OK; }

/* Mock ActiveScript engine that throws SEH inside AddNamedItem AFTER SetScriptSite */
static volatile LONG g_scr_live = 0;
static volatile LONG g_scr_closed = 0;
static int g_scr_fail_ani_throw_close = 0;
static IUnknown *g_scr_captured_site = NULL;

typedef struct {
    void **as_vtbl;
    void **asp_vtbl;
    volatile LONG refs;
} MockScript;

static MockScript *ms_from_asp(void *p) { return (MockScript *)((char *)p - offsetof(MockScript, asp_vtbl)); }
static HRESULT WINAPI ms_qi(void *self, REFIID r, void **pp)
{
    MockScript *m = (MockScript *)self;
    *pp = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IActiveScript)) { InterlockedIncrement(&m->refs); *pp = &m->as_vtbl; return S_OK; }
    if (IsEqualIID(r, &kIID_IActiveScriptParse)) { InterlockedIncrement(&m->refs); *pp = &m->asp_vtbl; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(void *self) { return (ULONG)InterlockedIncrement(&((MockScript *)self)->refs); }
static ULONG WINAPI ms_rel(void *self)
{
    MockScript *m = (MockScript *)self;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) { InterlockedDecrement(&g_scr_live); free(m); }
    return (ULONG)r;
}
static HRESULT WINAPI ms_sss(void *self, IUnknown *site)
{
    (void)self;
    if (g_scr_captured_site) { IUnknown_Release(g_scr_captured_site); g_scr_captured_site = NULL; }
    if (site) { IUnknown_AddRef(site); g_scr_captured_site = site; }
    return S_OK;
}
static HRESULT WINAPI ms_gss(void *self, DWORD *st) { (void)self; if (st) *st = 1; return S_OK; }
static HRESULT WINAPI ms_setss(void *self, DWORD st) { (void)self; (void)st; return S_OK; }
static HRESULT WINAPI ms_close(void *self)
{
    (void)self;
    InterlockedIncrement(&g_scr_closed);
    if (g_scr_fail_ani_throw_close)
        RaiseException(0xE0015025u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ms_ani(void *self, LPCOLESTR nm, DWORD fl)
{
    (void)self;(void)nm;(void)fl;
    if (g_scr_fail_ani_throw_close) return E_FAIL;
    RaiseException(0xE0015024u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ms_ni(void *self) { (void)self; return E_NOTIMPL; }
static void *g_ms_as_vtbl[16] = {
    (void *)ms_qi, (void *)ms_ar, (void *)ms_rel,
    (void *)ms_sss, (void *)ms_ni, (void *)ms_setss, (void *)ms_gss,
    (void *)ms_close, (void *)ms_ani, (void *)ms_ni, (void *)ms_ni,
    (void *)ms_ni, (void *)ms_ni, (void *)ms_ni, (void *)ms_ni, (void *)ms_ni
};
static HRESULT WINAPI msp_qi(void *self, REFIID r, void **pp) { return ms_qi(ms_from_asp(self), r, pp); }
static ULONG WINAPI msp_ar(void *self) { return ms_ar(ms_from_asp(self)); }
static ULONG WINAPI msp_rel(void *self) { return ms_rel(ms_from_asp(self)); }
static HRESULT WINAPI msp_initnew(void *self) { (void)self; return S_OK; }
static void *g_ms_asp_vtbl[8] = {
    (void *)msp_qi, (void *)msp_ar, (void *)msp_rel,
    (void *)msp_initnew, (void *)ms_ni, (void *)ms_ni, (void *)ms_ni, (void *)ms_ni
};

static DWORD g_ax_create_throw = 0;

static HRESULT WINAPI mcf_create(IClassFactory *i, IUnknown *outer, REFIID riid, void **ppv)
{
    MockCf *cf = (MockCf *)i;
    *ppv = NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (cf->kind == 0) {
        if (g_ax_create_throw) RaiseException(g_ax_create_throw, 0, 0, NULL);
        MockAx *m = (MockAx *)calloc(1, sizeof(MockAx));
        if (!m) return E_OUTOFMEMORY;
        m->disp.lpVtbl = &g_max_disp_vtbl;
        m->ole.lpVtbl = &g_max_ole_vtbl;
        m->pci.lpVtbl = &g_max_pci_vtbl;
        m->refs = 1;
        HRESULT hr = max_qi(&m->disp, riid, ppv);
        max_rel(&m->disp);
        return hr;
    } else {
        MockScript *m = (MockScript *)calloc(1, sizeof(MockScript));
        if (!m) return E_OUTOFMEMORY;
        m->as_vtbl = g_ms_as_vtbl;
        m->asp_vtbl = g_ms_asp_vtbl;
        m->refs = 1;
        InterlockedIncrement(&g_scr_live);
        HRESULT hr = ms_qi(m, riid, ppv);
        ms_rel(m);
        return hr;
    }
}
static IClassFactoryVtbl g_mcf_vtbl = { mcf_qi, mcf_ar, mcf_rel, mcf_create, mcf_lock };
static MockCf g_ax_cf = { { &g_mcf_vtbl }, 0 };
static MockCf g_scr_cf = { { &g_mcf_vtbl }, 1 };

struct h15l21_ctx { IOleClientSite *site; volatile LONG stop; };
static DWORD WINAPI h15l21_worker(void *arg)
{
    struct h15l21_ctx *c = (struct h15l21_ctx *)arg;
    IPropertyNotifySink *pns = NULL;
    if (c->site && SUCCEEDED(IOleClientSite_QueryInterface(c->site, &IID_IPropertyNotifySink, (void **)&pns)) && pns) {
        for (int i = 0; i < 80 && !c->stop; i++)
            IPropertyNotifySink_OnChanged(pns, -525 /* DISPID_READYSTATE */);
        IPropertyNotifySink_Release(pns);
    }
    return 0;
}

struct h15l23_exec_arg { IHTMLWindow2 *win; BSTR code; BSTR lang; };
static void h15l23_do_exec(void *p)
{
    struct h15l23_exec_arg *a = (struct h15l23_exec_arg *)p;
    VARIANT vr; VariantInit(&vr);
    IHTMLWindow2_execScript(a->win, a->code, a->lang, &vr);
    VariantClear(&vr);
}

struct h15l23_bind_arg { IHTMLDocument2 *doc; };
static void h15l23_load_bind_doc(void *p)
{
    struct h15l23_bind_arg *a = (struct h15l23_bind_arg *)p;
    IHTMLDocument2 *d = load_doc_html(
        "<html><body>"
        "<object id='ax1' classid='clsid:A1501440-4D53-4854-8121-222300144001'></object>"
        "<script for='ax1' event='OnPing'>var x = 1;</script>"
        "</body></html>");
    a->doc = d;
}

static void test_h15l_21_22_23(void)
{
    DWORD ck_ax = 0, ck_scr = 0;
    CHECK(SUCCEEDED(CoRegisterClassObject(&kCLSID_H15AxMock, (IUnknown *)&g_ax_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck_ax)),
          "H15L-21/22/23: register mock ActiveX");
    CHECK(SUCCEEDED(CoRegisterClassObject(&kCLSID_H15ScrMock, (IUnknown *)&g_scr_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck_scr)),
          "H15L-23: register mock ActiveScript");

    /* Register ProgID for mock script engine in HKCU */
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\H15LMockScript\\CLSID", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR clsid_str[] = L"{A1501440-4D53-4854-8123-534300144002}";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, sizeof(clsid_str));
        RegCloseKey(hk);
    }

    /* H15L-22: ActiveXHostImpl::forward_invoke with ei == NULL must free local_ei BSTRs & return DISP_E_EXCEPTION */
    IHTMLDocument2 *doc = load_doc_html(
        "<html><body><object id='ax0' classid='clsid:A1501440-4D53-4854-8121-222300144001'></object></body></html>");
    CHECK(doc != NULL, "H15L-22: load ActiveX doc");
    if (doc) {
        IHTMLElement *ax_el = get_elem_by_id(doc, L"ax0");
        CHECK(ax_el != NULL, "H15L-22: get <object>");
        if (ax_el) {
            LPOLESTR nm = (LPOLESTR)L"boomExcep";
            DISPID did = -1;
            HRESULT hr = IHTMLElement_GetIDsOfNames(ax_el, &IID_NULL, &nm, 1, 0, &did);
            CHECK(SUCCEEDED(hr) && did != -1, "H15L-22: GetIDsOfNames boomExcep (hr=%lx did=%ld)", (unsigned long)hr, (long)did);
            if (SUCCEEDED(hr)) {
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT vr; VariantInit(&vr);
                g_ax_ei_populated = 0;
                hr = IHTMLElement_Invoke(ax_el, did, &IID_NULL, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL);
                CHECK(hr == DISP_E_EXCEPTION && g_ax_ei_populated == 1,
                      "H15L-22: forward_invoke with NULL ei returns DISP_E_EXCEPTION (hr=%lx pop=%ld)",
                      (unsigned long)hr, (long)g_ax_ei_populated);
                VariantClear(&vr);
            }
            IHTMLElement_Release(ax_el);
        }

        /* H15L-21: Race refresh_readystate (via captured AxPluginSite::OnChanged) against doc teardown/close() */
        if (g_ax_captured_site) {
            struct h15l21_ctx rctx = { g_ax_captured_site, 0 };
            IOleClientSite_AddRef(rctx.site);
            HANDLE th = CreateThread(NULL, 0, h15l21_worker, &rctx, 0, NULL);
            Sleep(1);
            IHTMLDocument2_Release(doc);
            doc = NULL;
            InterlockedExchange(&rctx.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            IOleClientSite_Release(rctx.site);
            CHECK(1, "H15L-21: concurrent refresh_readystate vs ActiveXHostImpl::close() survived cleanly");
        }
        if (doc) IHTMLDocument2_Release(doc);
    }
    if (g_ax_captured_site) { IOleClientSite_Release(g_ax_captured_site); g_ax_captured_site = NULL; }

    /* H15L-23 (ActiveX): SEH unwind in discover_event_interface must release co_ti, src_ti, TYPEATTR, FUNCDESC */
    memset(&g_co_ta, 0, sizeof(g_co_ta));
    g_co_ta.cImplTypes = 1;
    memset(&g_src_ta, 0, sizeof(g_src_ta));
    g_src_ta.guid = kDIID_H15AxEvents;
    g_src_ta.cFuncs = 1;
    memset(&g_src_fd, 0, sizeof(g_src_fd));
    g_src_fd.memid = 1;
    g_ax_ta_live = 0; g_ax_fd_live = 0; g_ax_ti_refs = 0;
    g_ax_throw_in_getnames = 1;
    {
        struct seh_node sn = { 0, 0 };
        struct h15l23_bind_arg ba = { NULL };
        int caught = seh_run(h15l23_load_bind_doc, &ba, &sn);
        CHECK(caught == 1 && sn.code == 0xE0015023u, "H15L-23(AX): SEH caught in discover_event_interface (caught=%d code=%lx)",
              caught, (unsigned long)sn.code);
        CHECK(g_ax_ta_live == 0, "H15L-23(AX): TYPEATTR must not leak on SEH unwind (live=%ld)", (long)g_ax_ta_live);
        CHECK(g_ax_fd_live == 0, "H15L-23(AX): FUNCDESC must not leak on SEH unwind (live=%ld)", (long)g_ax_fd_live);
        CHECK(g_ax_ti_refs == 0, "H15L-23(AX): ITypeInfo refs must not leak on SEH unwind (refs=%ld)", (long)g_ax_ti_refs);
        if (ba.doc) IHTMLDocument2_Release(ba.doc);
    }
    g_ax_throw_in_getnames = 0;
    if (g_ax_captured_site) { IOleClientSite_Release(g_ax_captured_site); g_ax_captured_site = NULL; }

    /* H15L-23 (Script): SEH unwind in create_engine_for_clsid must close engine, detach site, and release COM refs */
    g_scr_live = 0; g_scr_closed = 0;
    IHTMLDocument2 *sdoc = load_doc_html("<html><body></body></html>");
    CHECK(sdoc != NULL, "H15L-23(Scr): load_doc_html");
    if (sdoc) {
        IHTMLWindow2 *win = NULL;
        IHTMLDocument2_get_parentWindow(sdoc, &win);
        CHECK(win != NULL, "H15L-23(Scr): get_parentWindow");
        if (win) {
            struct h15l23_exec_arg ea = { win, SysAllocString(L"1+1"), SysAllocString(L"H15LMockScript") };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l23_do_exec, &ea, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015024u, "H15L-23(Scr): SEH caught in AddNamedItem (caught=%d code=%lx)",
                  caught, (unsigned long)sn.code);
            CHECK(g_scr_live == 0, "H15L-23(Scr): MockScript must not leak on SEH unwind (live=%ld)", (long)g_scr_live);
            CHECK(g_scr_closed >= 1, "H15L-23(Scr): close_engine must run on SEH unwind (closed=%ld)", (long)g_scr_closed);
            SysFreeString(ea.code); SysFreeString(ea.lang);
            IHTMLWindow2_Release(win);
        }
        IHTMLDocument2_Release(sdoc);
        /* If entry->site was NOT detached on unwind, calling QueryService on captured site after doc destruction would UAF host_! */
        if (g_scr_captured_site) {
            IServiceProvider *sp = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(g_scr_captured_site, &IID_IServiceProvider, (void **)&sp)) && sp) {
                void *out = NULL;
                HRESULT hr = IServiceProvider_QueryService(sp, &IID_IHTMLWindow2, &IID_IHTMLWindow2, &out);
                CHECK(hr == E_NOINTERFACE && out == NULL, "H15L-23(Scr): detached site QueryService returns E_NOINTERFACE (hr=%lx)", (unsigned long)hr);
                IServiceProvider_Release(sp);
            }
            IUnknown_Release(g_scr_captured_site);
            g_scr_captured_site = NULL;
        }
    }

    /* H15L-23 (Script R1): SEH unwind inside close_engine() must still detach site before Close() and delete EngineEntry */
    g_scr_live = 0; g_scr_closed = 0; g_scr_fail_ani_throw_close = 1;
    IHTMLDocument2 *sdoc2 = load_doc_html("<html><body></body></html>");
    if (sdoc2) {
        IHTMLWindow2 *win = NULL;
        IHTMLDocument2_get_parentWindow(sdoc2, &win);
        if (win) {
            struct h15l23_exec_arg ea = { win, SysAllocString(L"1+1"), SysAllocString(L"H15LMockScript") };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l23_do_exec, &ea, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015025u, "H15L-23(Scr-close): SEH caught in close_engine (caught=%d code=%lx)",
                  caught, (unsigned long)sn.code);
            CHECK(g_scr_live == 0, "H15L-23(Scr-close): MockScript must not leak when Close() unwinds (live=%ld)", (long)g_scr_live);
            SysFreeString(ea.code); SysFreeString(ea.lang);
            IHTMLWindow2_Release(win);
        }
        IHTMLDocument2_Release(sdoc2);
        if (g_scr_captured_site) {
            IServiceProvider *sp = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(g_scr_captured_site, &IID_IServiceProvider, (void **)&sp)) && sp) {
                void *out = NULL;
                HRESULT hr = IServiceProvider_QueryService(sp, &IID_IHTMLWindow2, &IID_IHTMLWindow2, &out);
                CHECK(hr == E_NOINTERFACE && out == NULL, "H15L-23(Scr-close): site detached before Close() unwinds (hr=%lx)", (unsigned long)hr);
                IServiceProvider_Release(sp);
            }
            IUnknown_Release(g_scr_captured_site);
            g_scr_captured_site = NULL;
        }
    }
    g_scr_fail_ani_throw_close = 0;

    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H15LMockScript\\CLSID");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H15LMockScript");
    if (ck_ax) CoRevokeClassObject(ck_ax);
    if (ck_scr) CoRevokeClassObject(ck_scr);
}

/* ================================================================== H15L-24: Doc & Location */
typedef HRESULT (WINAPI *fn_hlink_setbc)(void *, IUnknown *);
typedef HRESULT (WINAPI *fn_hlink_getbc)(void *, IUnknown **);
typedef HRESULT (WINAPI *fn_win7_put_perf)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_win7_get_perf)(void *, VARIANT *);
typedef HRESULT (WINAPI *fn_evtarget_add)(void *, BSTR, IDispatch *, VARIANT_BOOL);
typedef HRESULT (WINAPI *fn_evtarget_disp)(void *, void *, VARIANT_BOOL *);

struct h15l24_inv_arg { IDispatchEx *dex; DISPID id; };
static void h15l24_do_dex_call(void *p)
{
    struct h15l24_inv_arg *a = (struct h15l24_inv_arg *)p;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT vr; VariantInit(&vr);
    IDispatchEx_InvokeEx(a->dex, a->id, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL);
    VariantClear(&vr);
}
struct h15l24_getbc_arg { void *hl; };
static void h15l24_do_getbc(void *p)
{
    IUnknown *out = NULL;
    ((fn_hlink_getbc)vtbl_of(((struct h15l24_getbc_arg *)p)->hl)[4])(((struct h15l24_getbc_arg *)p)->hl, &out);
    if (out) IUnknown_Release(out);
}
struct h15l24_perf_arg { void *w7; };
static void h15l24_do_getperf(void *p)
{
    VARIANT v; VariantInit(&v);
    ((fn_win7_get_perf)vtbl_of(((struct h15l24_perf_arg *)p)->w7)[11])(((struct h15l24_perf_arg *)p)->w7, &v);
    VariantClear(&v);
}
struct h15l24_opt_arg { IHTMLOptionElementFactory *fac; IDispatch *arg; };
static void h15l24_do_opt(void *p)
{
    struct h15l24_opt_arg *a = (struct h15l24_opt_arg *)p;
    VARIANT vt, ve;
    VariantInit(&vt); vt.vt = VT_DISPATCH; vt.pdispVal = a->arg;
    VariantInit(&ve);
    IHTMLOptionElement *opt = NULL;
    IHTMLOptionElementFactory_create(a->fac, vt, ve, ve, ve, &opt);
    if (opt) IHTMLOptionElement_Release(opt);
}
struct h15l24_ev_arg { void *et; void *ev; };
static void h15l24_do_evdisp(void *p)
{
    struct h15l24_ev_arg *a = (struct h15l24_ev_arg *)p;
    VARIANT_BOOL ok = VARIANT_FALSE;
    ((fn_evtarget_disp)vtbl_of(a->et)[9])(a->et, a->ev, &ok);
}

static void test_h15l_24(void)
{
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body></body></html>");
    CHECK(doc != NULL, "H15L-24: load_doc_html");
    if (!doc) return;

    /* (a) DocDispExSub::Invoke expando VariantBox SEH unwind leak */
    IDispatchEx *doc_dex = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IDispatchEx, (void **)&doc_dex)) && doc_dex) {
        BSTR bnm = SysAllocString(L"h15ExpFn");
        DISPID did = -1;
        CHECK(SUCCEEDED(IDispatchEx_GetDispID(doc_dex, bnm, fdexNameEnsure, &did)), "H15L-24a: GetDispID doc expando");
        SysFreeString(bnm);
        TrackDisp fn;
        td_init(&fn, 0xE0015026u);
        fn.throw_on_invoke = 1;
        VARIANT vfn; VariantInit(&vfn); vfn.vt = VT_DISPATCH; vfn.pdispVal = &fn.iface;
        DISPID putid = DISPID_PROPERTYPUT;
        DISPPARAMS dp_put = { &vfn, &putid, 1, 1 };
        IDispatchEx_InvokeEx(doc_dex, did, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
        LONG refs_before = fn.refs;
        struct h15l24_inv_arg ia = { doc_dex, did };
        struct seh_node sn = { 0, 0 };
        int caught = seh_run(h15l24_do_dex_call, &ia, &sn);
        CHECK(caught == 1 && sn.code == 0xE0015026u, "H15L-24a: SEH caught in DocDispExSub::Invoke");
        /* Clear expando: if VariantBox leaked on unwind, fn.refs stays > 1! */
        VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
        DISPPARAMS dp_clr = { &vnull, &putid, 1, 1 };
        IDispatchEx_InvokeEx(doc_dex, did, 0, DISPATCH_PROPERTYPUT, &dp_clr, NULL, NULL, NULL);
        CHECK(fn.refs == 1, "H15L-24a: DocDispExSub::Invoke must not leak VariantBox on SEH (before=%ld after=%ld)",
              (long)refs_before, (long)fn.refs);
        IDispatchEx_Release(doc_dex);
    }

    /* (b) IHlinkTarget::GetBrowseContext SEH unwind leak on guest AddRef */
    void *hl = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IHlinkTarget, &hl)) && hl) {
        TrackDisp bc;
        td_init(&bc, 0xE0015027u);
        ((fn_hlink_setbc)vtbl_of(hl)[3])(hl, (IUnknown *)&bc.iface);
        bc.throw_on_addref_n = bc.addref_calls + 1;
        struct h15l24_getbc_arg ga = { hl };
        struct seh_node sn = { 0, 0 };
        int caught = seh_run(h15l24_do_getbc, &ga, &sn);
        CHECK(caught == 1 && sn.code == 0xE0015027u, "H15L-24b: SEH caught in GetBrowseContext");
        ((fn_hlink_setbc)vtbl_of(hl)[3])(hl, NULL);
        CHECK(bc.refs == 1, "H15L-24b: GetBrowseContext must not leak browse_ctx_ on SEH (refs=%ld)", (long)bc.refs);
        IUnknown_Release((IUnknown *)hl);
    }

    /* (c) window_invoke_ex + get_performance + OptionFactory::create + EventTarget::dispatchEvent */
    IHTMLWindow2 *win = NULL;
    IHTMLDocument2_get_parentWindow(doc, &win);
    CHECK(win != NULL, "H15L-24c: get_parentWindow");
    if (win) {
        IDispatchEx *win_dex = NULL;
        if (SUCCEEDED(IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&win_dex)) && win_dex) {
            BSTR bnm = SysAllocString(L"h15WinFn");
            DISPID did = -1;
            CHECK(SUCCEEDED(IDispatchEx_GetDispID(win_dex, bnm, fdexNameEnsure, &did)), "H15L-24c: GetDispID win expando");
            SysFreeString(bnm);
            TrackDisp fn;
            td_init(&fn, 0xE0015028u);
            fn.throw_on_invoke = 1;
            VARIANT vfn; VariantInit(&vfn); vfn.vt = VT_DISPATCH; vfn.pdispVal = &fn.iface;
            DISPID putid = DISPID_PROPERTYPUT;
            DISPPARAMS dp_put = { &vfn, &putid, 1, 1 };
            IDispatchEx_InvokeEx(win_dex, did, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
            struct h15l24_inv_arg ia = { win_dex, did };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l24_do_dex_call, &ia, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015028u, "H15L-24c: SEH caught in window_invoke_ex");
            VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
            DISPPARAMS dp_clr = { &vnull, &putid, 1, 1 };
            IDispatchEx_InvokeEx(win_dex, did, 0, DISPATCH_PROPERTYPUT, &dp_clr, NULL, NULL, NULL);
            CHECK(fn.refs == 1, "H15L-24c: window_invoke_ex must not leak VariantBox on SEH (refs=%ld)", (long)fn.refs);
            IDispatchEx_Release(win_dex);
        }

        void *w7 = NULL;
        if (SUCCEEDED(IHTMLWindow2_QueryInterface(win, &kIID_IHTMLWindow7, &w7)) && w7) {
            TrackDisp perf;
            td_init(&perf, 0xE0015029u);
            VARIANT vp; VariantInit(&vp); vp.vt = VT_DISPATCH; vp.pdispVal = &perf.iface;
            ((fn_win7_put_perf)vtbl_of(w7)[10])(w7, vp);
            perf.throw_on_addref_n = perf.addref_calls + 1;
            struct h15l24_perf_arg pa = { w7 };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l24_do_getperf, &pa, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015029u, "H15L-24d: SEH caught in get_performance");
            VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
            ((fn_win7_put_perf)vtbl_of(w7)[10])(w7, vnull);
            CHECK(perf.refs == 1, "H15L-24d: get_performance must not leak VariantBox on SEH (refs=%ld)", (long)perf.refs);
            IUnknown_Release((IUnknown *)w7);
        }

        /* Window EventTarget::dispatchEvent host_ refcount leak check */
        void *et = NULL;
        IDocumentEvent *dev = NULL;
        if (SUCCEEDED(IHTMLWindow2_QueryInterface(win, &kIID_IEventTarget, &et)) && et &&
            SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IDocumentEvent, (void **)&dev)) && dev) {
            IDOMEvent *ev = NULL;
            BSTR btype = SysAllocString(L"Event");
            BSTR bnm = SysAllocString(L"h15ping");
            IDocumentEvent_createEvent(dev, btype, &ev);
            if (ev) {
                IDOMEvent_initEvent(ev, bnm, VARIANT_FALSE, VARIANT_FALSE);
                TrackDisp lsn;
                td_init(&lsn, 0xE001502Au);
                lsn.throw_on_invoke = 1;
                ((fn_evtarget_add)vtbl_of(et)[7])(et, bnm, &lsn.iface, VARIANT_FALSE);
                ULONG doc_before = com_refcount((IUnknown *)doc);
                struct h15l24_ev_arg ea = { et, ev };
                struct seh_node sn = { 0, 0 };
                int caught = seh_run(h15l24_do_evdisp, &ea, &sn);
                ULONG doc_after = com_refcount((IUnknown *)doc);
                CHECK(caught == 1 && sn.code == 0xE001502Au, "H15L-24e: SEH caught in window dispatchEvent");
                CHECK(doc_after == doc_before, "H15L-24e: window dispatchEvent must not leak doc host_ ref (before=%lu after=%lu)",
                      (unsigned long)doc_before, (unsigned long)doc_after);
                IDOMEvent_Release(ev);
            }
            SysFreeString(btype); SysFreeString(bnm);
            IDocumentEvent_Release(dev);
            IUnknown_Release((IUnknown *)et);
        }

        /* OptionFactory::create SEH unwind must not leak opt */
        IHTMLOptionElementFactory *opt_fac = NULL;
        if (SUCCEEDED(IHTMLWindow2_get_Option(win, &opt_fac)) && opt_fac) {
            TrackDisp bad_arg;
            td_init(&bad_arg, 0xE001502Bu);
            bad_arg.throw_on_invoke = 1;
            struct h15l24_opt_arg oa = { opt_fac, &bad_arg.iface };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l24_do_opt, &oa, &sn);
            CHECK(caught == 1 && sn.code == 0xE001502Bu, "H15L-24f: SEH caught in OptionFactory::create");
            IHTMLOptionElementFactory_Release(opt_fac);
        }

        IHTMLWindow2_Release(win);
    }
    IHTMLDocument2_Release(doc);
}

/* ================================================================== H15L-25: DOM/Events/XHR/Style */
typedef HRESULT (WINAPI *fn_win5_get_xhr)(void *, VARIANT *);
typedef HRESULT (WINAPI *fn_xhrf_create)(void *, void **);
typedef HRESULT (WINAPI *fn_xhr_put_orsc)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_xhr_get_orsc)(void *, VARIANT *);
typedef HRESULT (WINAPI *fn_domrange_insert)(void *, IDispatch *);

struct h15l25_ev_arg { IHTMLEventObj *ev; };
static void h15l25_do_ev_ret(void *p)
{
    VARIANT v; VariantInit(&v);
    IHTMLEventObj_get_returnValue(((struct h15l25_ev_arg *)p)->ev, &v);
    VariantClear(&v);
}
struct h15l25_sty_arg { IHTMLStyle *st; BSTR nm; };
static void h15l25_do_sty_get(void *p)
{
    struct h15l25_sty_arg *a = (struct h15l25_sty_arg *)p;
    VARIANT v; VariantInit(&v);
    IHTMLStyle_getAttribute(a->st, a->nm, 0, &v);
    VariantClear(&v);
}
struct h15l25_xhr_arg { void *xhr; };
static void h15l25_do_xhr_get(void *p)
{
    VARIANT v; VariantInit(&v);
    ((fn_xhr_get_orsc)vtbl_of(((struct h15l25_xhr_arg *)p)->xhr)[14])(((struct h15l25_xhr_arg *)p)->xhr, &v);
    VariantClear(&v);
}
struct h15l25_dom_arg { IDispatchEx *dex; DISPID id; };
static void h15l25_do_dom_get(void *p)
{
    struct h15l25_dom_arg *a = (struct h15l25_dom_arg *)p;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT v; VariantInit(&v);
    IDispatchEx_InvokeEx(a->dex, a->id, 0, DISPATCH_PROPERTYGET, &dp, &v, NULL, NULL);
    VariantClear(&v);
}
struct h15l25_rep_arg { IHTMLDOMNode *child; IHTMLDOMNode *bad; };
static void h15l25_do_repnode(void *p)
{
    struct h15l25_rep_arg *a = (struct h15l25_rep_arg *)p;
    IHTMLDOMNode *out = NULL;
    IHTMLDOMNode_replaceNode(a->child, a->bad, &out);
    if (out) IHTMLDOMNode_Release(out);
}
struct h15l25_sel_arg { IHTMLSelectElement *sel; IHTMLElement *opt; };
static void h15l25_do_sel_add(void *p)
{
    struct h15l25_sel_arg *a = (struct h15l25_sel_arg *)p;
    VARIANT vb; VariantInit(&vb); vb.vt = VT_I4; vb.lVal = 0;
    IHTMLSelectElement_add(a->sel, a->opt, vb);
}

static void test_h15l_25(void)
{
    IHTMLDocument2 *doc = load_doc_html("<html><body><div id='p'><span id='c'></span></div><select id='s'><option id='o0'>x</option></select></body></html>");
    CHECK(doc != NULL, "H15L-25: load_doc_html");
    if (!doc) return;

    /* (a) mshtml_events.cpp: HtmlEventObj::get_returnValue SEH unwind leak */
    IHTMLDocument4 *doc4 = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument4, (void **)&doc4)) && doc4) {
        IHTMLEventObj *ev = NULL;
        VARIANT ve; VariantInit(&ve);
        if (SUCCEEDED(IHTMLDocument4_createEventObject(doc4, &ve, &ev)) && ev) {
            TrackDisp rv;
            td_init(&rv, 0xE0015031u);
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &rv.iface;
            IHTMLEventObj_put_returnValue(ev, v);
            rv.throw_on_addref_n = rv.addref_calls + 1;
            struct h15l25_ev_arg ea = { ev };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l25_do_ev_ret, &ea, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015031u, "H15L-25a: SEH caught in get_returnValue");
            VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
            IHTMLEventObj_put_returnValue(ev, vnull);
            CHECK(rv.refs == 1, "H15L-25a: get_returnValue must not leak VariantBox on SEH (refs=%ld)", (long)rv.refs);
            IHTMLEventObj_Release(ev);
        }
        IHTMLDocument4_Release(doc4);
    }

    /* (b) mshtml_style.cpp: HtmlStyleObj::getAttribute SEH unwind leak */
    IHTMLElement *p_el = get_elem_by_id(doc, L"p");
    if (p_el) {
        IHTMLStyle *st = NULL;
        if (SUCCEEDED(IHTMLElement_get_style(p_el, &st)) && st) {
            BSTR bnm = SysAllocString(L"myExpStyle");
            TrackDisp sv;
            td_init(&sv, 0xE0015032u);
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &sv.iface;
            IHTMLStyle_setAttribute(st, bnm, v, 0);
            sv.throw_on_addref_n = sv.addref_calls + 1;
            struct h15l25_sty_arg sa = { st, bnm };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l25_do_sty_get, &sa, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015032u, "H15L-25b: SEH caught in style.getAttribute");
            VARIANT_BOOL rm = VARIANT_FALSE;
            IHTMLStyle_removeAttribute(st, bnm, 0, &rm);
            CHECK(sv.refs == 1, "H15L-25b: style.getAttribute must not leak VariantBox on SEH (refs=%ld)", (long)sv.refs);
            SysFreeString(bnm);
            IHTMLStyle_Release(st);
        }

        /* (d1) mshtml_dom.cpp: DomNode::Invoke expando GET SEH unwind leak */
        IDispatchEx *el_dex = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(p_el, &IID_IDispatchEx, (void **)&el_dex)) && el_dex) {
            BSTR bnm = SysAllocString(L"myExpNode");
            DISPID did = -1;
            if (SUCCEEDED(IDispatchEx_GetDispID(el_dex, bnm, fdexNameEnsure, &did))) {
                TrackDisp nv;
                td_init(&nv, 0xE0015033u);
                VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &nv.iface;
                DISPID putid = DISPID_PROPERTYPUT;
                DISPPARAMS dp_put = { &v, &putid, 1, 1 };
                IDispatchEx_InvokeEx(el_dex, did, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
                nv.throw_on_addref_n = nv.addref_calls + 1;
                struct h15l25_dom_arg da = { el_dex, did };
                struct seh_node sn = { 0, 0 };
                int caught = seh_run(h15l25_do_dom_get, &da, &sn);
                CHECK(caught == 1 && sn.code == 0xE0015033u, "H15L-25d1: SEH caught in DomNode expando GET");
                VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
                DISPPARAMS dp_clr = { &vnull, &putid, 1, 1 };
                IDispatchEx_InvokeEx(el_dex, did, 0, DISPATCH_PROPERTYPUT, &dp_clr, NULL, NULL, NULL);
                CHECK(nv.refs == 1, "H15L-25d1: DomNode expando GET must not leak VariantBox on SEH (refs=%ld)", (long)nv.refs);
            }
            SysFreeString(bnm);
            IDispatchEx_Release(el_dex);
        }

        /* (d2) mshtml_dom.cpp: replaceNode SEH unwind must not leak parent refcount */
        IHTMLElement *c_el = get_elem_by_id(doc, L"c");
        if (c_el) {
            IHTMLDOMNode *cn = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(c_el, &kIID_IHTMLDOMNode, (void **)&cn)) && cn) {
                TrackDisp bad_rep;
                td_init(&bad_rep, 0xE0015034u);
                bad_rep.throw_on_qi_domnode = 1;
                ULONG p_before = com_refcount((IUnknown *)p_el);
                struct h15l25_rep_arg ra = { cn, (IHTMLDOMNode *)&bad_rep.iface };
                struct seh_node sn = { 0, 0 };
                int caught = seh_run(h15l25_do_repnode, &ra, &sn);
                ULONG p_after = com_refcount((IUnknown *)p_el);
                CHECK(caught == 1 && sn.code == 0xE0015034u, "H15L-25d2: SEH caught in replaceNode");
                CHECK(p_after == p_before, "H15L-25d2: replaceNode must not leak parent ref on SEH (before=%lu after=%lu)",
                      (unsigned long)p_before, (unsigned long)p_after);
                IHTMLDOMNode_Release(cn);
            }
            IHTMLElement_Release(c_el);
        }
        IHTMLElement_Release(p_el);
    }

    /* (d3) mshtml_dom.cpp: HtmlSelectSub::add SEH unwind must not leak el or ref_node */
    IHTMLElement *s_el = get_elem_by_id(doc, L"s");
    IHTMLElement *o0_el = get_elem_by_id(doc, L"o0");
    if (s_el && o0_el) {
        IHTMLSelectElement *sel = NULL;
        BSTR bopt = SysAllocString(L"OPTION");
        IHTMLElement *opt = NULL;
        IHTMLDocument2_createElement(doc, bopt, &opt);
        SysFreeString(bopt);
        if (opt && SUCCEEDED(IHTMLElement_QueryInterface(s_el, &IID_IHTMLSelectElement, (void **)&sel)) && sel) {
            BSTR bobj = SysAllocString(L"<object classid='clsid:A1501440-4D53-4854-8121-222300144001'></object>");
            IHTMLElement_put_innerHTML(opt, bobj);
            SysFreeString(bobj);
            DWORD ax_ck = 0;
            CoRegisterClassObject(&kCLSID_H15AxMock, (IUnknown *)&g_ax_cf.iface,
                                  CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ax_ck);
            g_ax_create_throw = 0xE0015035u;
            ULONG opt_before = com_refcount((IUnknown *)opt);
            ULONG o0_before = com_refcount((IUnknown *)o0_el);
            struct h15l25_sel_arg sa = { sel, opt };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l25_do_sel_add, &sa, &sn);
            g_ax_create_throw = 0;
            if (ax_ck) CoRevokeClassObject(ax_ck);
            IHTMLSelectElement_remove(sel, 0);
            ULONG opt_after = com_refcount((IUnknown *)opt);
            ULONG o0_after = com_refcount((IUnknown *)o0_el);
            CHECK(caught == 1 && sn.code == 0xE0015035u, "H15L-25d3: SEH caught in Select::add");
            CHECK(opt_after == opt_before, "H15L-25d3: Select::add must not leak el on SEH (before=%lu after=%lu)",
                  (unsigned long)opt_before, (unsigned long)opt_after);
            CHECK(o0_after == o0_before, "H15L-25d3: Select::add must not leak ref_node on SEH (before=%lu after=%lu)",
                  (unsigned long)o0_before, (unsigned long)o0_after);
            IHTMLSelectElement_Release(sel);
        }
        if (opt) IHTMLElement_Release(opt);
    }
    if (o0_el) IHTMLElement_Release(o0_el);
    if (s_el) IHTMLElement_Release(s_el);

    /* (c) mshtml_xhr.cpp: get_onreadystatechange SEH unwind leak */
    IHTMLWindow2 *win = NULL;
    IHTMLDocument2_get_parentWindow(doc, &win);
    if (win) {
        void *win5 = NULL, *xhr = NULL;
        if (SUCCEEDED(IHTMLWindow2_QueryInterface(win, &kIID_IHTMLWindow5, &win5)) && win5) {
            VARIANT vf; VariantInit(&vf);
            if (SUCCEEDED(((fn_win5_get_xhr)vtbl_of(win5)[8])(win5, &vf)) && vf.vt == VT_DISPATCH && vf.pdispVal) {
                void *fac = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(vf.pdispVal, &kIID_IHTMLXhrFactory, &fac)) && fac) {
                    ((fn_xhrf_create)vtbl_of(fac)[7])(fac, &xhr);
                    IUnknown_Release((IUnknown *)fac);
                }
                VariantClear(&vf);
            }
            IUnknown_Release((IUnknown *)win5);
        }
        if (xhr) {
            TrackDisp cb;
            td_init(&cb, 0xE0015036u);
            VARIANT vh; VariantInit(&vh); vh.vt = VT_DISPATCH; vh.pdispVal = &cb.iface;
            ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vh);
            cb.throw_on_addref_n = cb.addref_calls + 1;
            struct h15l25_xhr_arg xa = { xhr };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(h15l25_do_xhr_get, &xa, &sn);
            CHECK(caught == 1 && sn.code == 0xE0015036u, "H15L-25c: SEH caught in XHR get_onreadystatechange");
            VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
            ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vnull);
            CHECK(cb.refs == 1, "H15L-25c: get_onreadystatechange must not leak ComBox on SEH (refs=%ld)", (long)cb.refs);
            IUnknown_Release((IUnknown *)xhr);
        }
        IHTMLWindow2_Release(win);
    }
    IHTMLDocument2_Release(doc);
}

/* ================================================================== H15L-32: XHR TryBuf body */
typedef HRESULT (WINAPI *fn_xhr_open)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
typedef HRESULT (WINAPI *fn_xhr_send)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_xhr_get_status)(void *, LONG *);

struct h15l32_srv {
    SOCKET ls;
    unsigned short port;
    char *got_body;
    size_t got_len;
};

static DWORD WINAPI h15l32_http_srv(void *arg)
{
    struct h15l32_srv *s = (struct h15l32_srv *)arg;
    SOCKET cs = accept(s->ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    char *buf = (char *)malloc(32768);
    size_t used = 0, hdr_end = 0, clen = 0;
    while (buf && used < 32760) {
        int r = recv(cs, buf + used, (int)(32760 - used), 0);
        if (r <= 0) break;
        used += (size_t)r;
        buf[used] = 0;
        if (!hdr_end) {
            char *p = strstr(buf, "\r\n\r\n");
            if (p) {
                hdr_end = (size_t)(p - buf) + 4;
                char *cl = strstr(buf, "Content-Length:");
                if (!cl) cl = strstr(buf, "content-length:");
                if (cl) clen = (size_t)strtoul(cl + 15, NULL, 10);
            }
        }
        if (hdr_end && used >= hdr_end + clen) break;
    }
    if (buf && hdr_end && used >= hdr_end) {
        s->got_len = used - hdr_end;
        s->got_body = (char *)malloc(s->got_len + 1);
        if (s->got_body) {
            memcpy(s->got_body, buf + hdr_end, s->got_len);
            s->got_body[s->got_len] = 0;
        }
    }
    free(buf);
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
    send(cs, resp, (int)strlen(resp), 0);
    closesocket(cs);
    return 0;
}

static void test_h15l_32(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    IHTMLDocument2 *doc = load_doc_html("<html><body></body></html>");
    IHTMLWindow2 *win = NULL;
    void *win5 = NULL, *xhr = NULL;
    if (doc) IHTMLDocument2_get_parentWindow(doc, &win);
    if (win && SUCCEEDED(IHTMLWindow2_QueryInterface(win, &kIID_IHTMLWindow5, &win5)) && win5) {
        VARIANT vf; VariantInit(&vf);
        if (SUCCEEDED(((fn_win5_get_xhr)vtbl_of(win5)[8])(win5, &vf)) && vf.vt == VT_DISPATCH && vf.pdispVal) {
            void *fac = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(vf.pdispVal, &kIID_IHTMLXhrFactory, &fac)) && fac) {
                ((fn_xhrf_create)vtbl_of(fac)[7])(fac, &xhr);
                IUnknown_Release((IUnknown *)fac);
            }
            VariantClear(&vf);
        }
        IUnknown_Release((IUnknown *)win5);
    }
    CHECK(xhr != NULL, "H15L-32: create XHR");
    if (!xhr) goto done;

    /* (a) Fake SAFEARRAY with NULL pvData (65 MiB) returns E_INVALIDARG cleanly */
    {
        SAFEARRAY fake_sa;
        memset(&fake_sa, 0, sizeof(fake_sa));
        fake_sa.cDims = 1;
        fake_sa.cbElements = 1;
        fake_sa.rgsabound[0].cElements = 65u * 1024u * 1024u;
        VARIANT va, ve, vb;
        VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
        VariantInit(&ve);
        VariantInit(&vb); vb.vt = VT_ARRAY | VT_UI1; vb.parray = &fake_sa;
        BSTR bm = SysAllocString(L"POST");
        BSTR bu = SysAllocString(L"http://127.0.0.1:1/oom");
        ((fn_xhr_open)vtbl_of(xhr)[16])(xhr, bm, bu, va, ve, ve);
        HRESULT hr = ((fn_xhr_send)vtbl_of(xhr)[17])(xhr, vb);
        CHECK(hr == E_INVALIDARG, "H15L-32a: NULL pvData SAFEARRAY returns E_INVALIDARG (hr=%lx)", (unsigned long)hr);
        SysFreeString(bm); SysFreeString(bu);
    }

    /* (b) UTF-16 BSTR body with surrogate pair straddling the 4096-unit chunk boundary round-trips intact */
    {
        struct h15l32_srv srv;
        memset(&srv, 0, sizeof(srv));
        srv.ls = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        if (srv.ls != INVALID_SOCKET && bind(srv.ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(srv.ls, 2) == 0) {
            int slen = sizeof(sin);
            getsockname(srv.ls, (struct sockaddr *)&sin, &slen);
            srv.port = ntohs(sin.sin_port);
            HANDLE th = CreateThread(NULL, 0, h15l32_http_srv, &srv, 0, NULL);

            /* 4095 'A' + surrogate pair U+1F600 (0xD83D 0xDE00) at indices 4095..4096 + 'Z' */
            WCHAR wbody[4099];
            for (int i = 0; i < 4095; i++) wbody[i] = L'A';
            wbody[4095] = 0xD83D;
            wbody[4096] = 0xDE00;
            wbody[4097] = L'Z';
            wbody[4098] = 0;

            WCHAR url[64];
            wsprintfW(url, L"http://127.0.0.1:%u/surr", (unsigned)srv.port);
            BSTR bm = SysAllocString(L"POST");
            BSTR bu = SysAllocString(url);
            BSTR bb = SysAllocStringLen(wbody, 4098);
            VARIANT va, ve, vb;
            VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
            VariantInit(&ve);
            VariantInit(&vb); vb.vt = VT_BSTR; vb.bstrVal = bb;
            ((fn_xhr_open)vtbl_of(xhr)[16])(xhr, bm, bu, va, ve, ve);
            HRESULT hr = ((fn_xhr_send)vtbl_of(xhr)[17])(xhr, vb);
            LONG st = 0;
            ((fn_xhr_get_status)vtbl_of(xhr)[11])(xhr, &st);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            closesocket(srv.ls);
            CHECK(SUCCEEDED(hr) && st == 200, "H15L-32b: chunked BSTR POST succeeded (hr=%lx st=%ld)", (unsigned long)hr, (long)st);
            /* Expected UTF-8: 4095 'A' + F0 9F 98 80 (4 bytes) + 'Z' = 4100 bytes */
            CHECK(srv.got_body && srv.got_len == 4100 &&
                  (unsigned char)srv.got_body[4095] == 0xF0 &&
                  (unsigned char)srv.got_body[4096] == 0x9F &&
                  (unsigned char)srv.got_body[4097] == 0x98 &&
                  (unsigned char)srv.got_body[4098] == 0x80 &&
                  srv.got_body[4099] == 'Z',
                  "H15L-32b: surrogate pair across 4096-unit chunk boundary encoded cleanly (len=%lu)",
                  (unsigned long)srv.got_len);
            free(srv.got_body);
            SysFreeString(bm); SysFreeString(bu); SysFreeString(bb);
        } else {
            if (srv.ls != INVALID_SOCKET) closesocket(srv.ls);
            CHECK(0, "H15L-32b: loopback server bind failed");
        }
    }

done:
    if (xhr) IUnknown_Release((IUnknown *)xhr);
    if (win) IHTMLWindow2_Release(win);
    if (doc) IHTMLDocument2_Release(doc);
    WSACleanup();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_h15l_3();
    test_h15l_4();
    test_h15l_21_22_23();
    test_h15l_24();
    test_h15l_25();
    test_h15l_32();
    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H15L_DOM_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H15L_DOM_1440 OK (%d checks)\n", g_checks);
    return 0;
}
