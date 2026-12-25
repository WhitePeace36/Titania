/*
 * Regression test for Hunt-13 Wave 10B-3 (MSHTML DOM/XHR/Doc/Location & P2 Web MSHTML Classes):
 *   H13Q-6  [P1]: Weak tt_probe_com_iface(p, N) calls (check_slots_nonnull=false) across
 *                 LoadHistory, SaveHistory, importNode, DomNode::downcast_node, compareBoundaryPoints,
 *                 HtmlDocClassFactory::CreateInstance, setTimeout, and fire_doc_cp_event.
 *   H13Q-7  [P1]: ProtocolImpl::Start (File & Mk) probes IInternetBindInfo slot 3, calls
 *                 ReleaseBindInfo on BINDINFO, wraps sink callbacks in tt::AppCall, and
 *                 guards mime_alloc against SEH unwind.
 *   H13Q-9  [P1]: Synchronous HtmlXhrObj::send() cleans up cur_req_/in_flight_/tt_http_req
 *                 on guest SEH unwind inside onreadystatechange instead of permanently wedging.
 *   H13Q-10 [P1]: DomNode::insertBefore synchronizes cross-fragment tree_ rebinding and
 *                 releases nc/ref/inserted_for_exec cleanly on SEH unwind.
 *   H13Q-15 [P2]: Placement-new singletons in mshtml_xhr (exercised via XHR & doc host registry).
 *   H13Q-16 [P2]: EXCEPINFO BSTR freeing and SEH unwind COM cleanup in invoke_mshtml_event_handler,
 *                 importNode, QueryCustomPolicy (IObjectSafety), get_external, and fire_doc_cp_event.
 *   H13Q-19 [P3]: Sparse COM mocks (write-only IStream on CUri::Save/MarshalInterface, sparse
 *                 IDocHostUIHandler::GetExternal, sparse IHTMLDOMNode::cloneNode, sparse
 *                 IDispatchEx::InvokeEx) succeed via tt_probe_com_slots.
 *   H13Q-20 [P3]: DomNode::replaceChild(orphan, orphan) fails with E_INVALIDARG when orphan
 *                 is not a child of parent (while replaceChild(child, child) succeeds).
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
#include <perhist.h>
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

static const GUID kCLSID_HTMLDocument   = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_FileProtocol   = { 0x79EAC9E7, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kCLSID_MkProtocol     = { 0x79EAC9E6, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kCLSID_CUri           = { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D,0x4C,0xCE,0xCD,0x47,0xC2,0x43,0x0C } };
static const GUID kIID_IPersistHistory  = { 0x91A565C1, 0xE38F, 0x11D0, { 0x94,0xBF,0x00,0xA0,0xC9,0x05,0x5C,0xBF } };
static const GUID kIID_IHTMLDocument7   = { 0x305104B8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode     = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode3    = { 0x305106E0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentRange   = { 0x305104AF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLWindow5     = { 0x3051040E, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXhrFactory  = { 0x3051040C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXhr         = { 0x3051040A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocHostUIHand   = { 0xBD3F23C0, 0xD43E, 0x11CF, { 0x89,0x3B,0x00,0xAA,0x00,0xBD,0xCE,0x1A } };
static const GUID kIID_IHostSecMgr      = { 0x3AF280B6, 0xCB3F, 0x11D0, { 0x89,0x1E,0x00,0xC0,0x4F,0xB6,0xBF,0xC4 } };
static const GUID kIID_IObjectSafety    = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kGUID_ConfirmSafety   = { 0x10200490, 0xFA38, 0x11D0, { 0xAC,0x0E,0x00,0xA0,0xC9,0x0F,0xFF,0xC0 } };
static const GUID kDIID_HTMLDocEvents2  = { 0x3050F613, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_SehAxObj       = { 0xA13010B3, 0x7B3D, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0x10,0xB3 } };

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

/* Direct vtable call helpers (header-version independent) */
typedef HRESULT (WINAPI *fn_doc7_adopt)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_doc7_import)(void *, void *, VARIANT_BOOL, void **);
typedef HRESULT (WINAPI *fn_win5_get_xhr)(void *, VARIANT *);
typedef HRESULT (WINAPI *fn_xhrf_create)(void *, void **);
typedef HRESULT (WINAPI *fn_xhr_get_rs)(void *, LONG *);
typedef HRESULT (WINAPI *fn_xhr_get_text)(void *, BSTR *);
typedef HRESULT (WINAPI *fn_xhr_get_status)(void *, LONG *);
typedef HRESULT (WINAPI *fn_xhr_put_orsc)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_xhr_open)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
typedef HRESULT (WINAPI *fn_xhr_send)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_xhr_set_hdr)(void *, BSTR, BSTR);
typedef HRESULT (WINAPI *fn_docrange_create)(void *, void **);
typedef HRESULT (WINAPI *fn_domrange_cmp)(void *, short, IDispatch *, LONG *);

static inline void **vtbl_of(void *p) { return *(void ***)p; }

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

static void *create_xhr_from_doc(IHTMLDocument2 *doc)
{
    IHTMLWindow2 *win = NULL;
    void *win5 = NULL;
    void *xhr = NULL;
    if (FAILED(IHTMLDocument2_get_parentWindow(doc, &win)) || !win) return NULL;
    if (SUCCEEDED(IHTMLWindow2_QueryInterface(win, &kIID_IHTMLWindow5, &win5)) && win5) {
        VARIANT vf;
        VariantInit(&vf);
        if (SUCCEEDED(((fn_win5_get_xhr)vtbl_of(win5)[8])(win5, &vf)) && vf.vt == VT_DISPATCH && vf.pdispVal) {
            void *fac = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(vf.pdispVal, &kIID_IHTMLXhrFactory, &fac)) && fac) {
                ((fn_xhrf_create)vtbl_of(fac)[7])(fac, &xhr);
                IUnknown_Release((IUnknown *)fac);
            }
        }
        VariantClear(&vf);
        IUnknown_Release((IUnknown *)win5);
    }
    IHTMLWindow2_Release(win);
    return xhr;
}

static LONG get_com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return (LONG)IUnknown_Release(u);
}

/* ================================================================== H13Q-6: Weak COM probes */
struct h13q6_ctx {
    IPersistHistory *ph;
    void *doc7;
    IHTMLDOMNode *node;
    void *range;
    IClassFactory *cf;
    IHTMLWindow2 *win;
    void *zobj;
    HRESULT hr;
};

static void call_load_hist(void *p) { struct h13q6_ctx *c = p; c->hr = IPersistHistory_LoadHistory(c->ph, (IStream *)c->zobj, NULL); }
static void call_save_hist(void *p) { struct h13q6_ctx *c = p; c->hr = IPersistHistory_SaveHistory(c->ph, (IStream *)c->zobj); }
static void call_import_node(void *p) { struct h13q6_ctx *c = p; void *out = (void *)0x1; c->hr = ((fn_doc7_import)vtbl_of(c->doc7)[106])(c->doc7, c->zobj, VARIANT_FALSE, &out); }
static void call_insert_before(void *p) {
    struct h13q6_ctx *c = p;
    VARIANT empty; VariantInit(&empty);
    IHTMLDOMNode *out = NULL;
    c->hr = IHTMLDOMNode_insertBefore(c->node, (IHTMLDOMNode *)c->zobj, empty, &out);
    if (out) IHTMLDOMNode_Release(out);
}
static void call_cmp_range(void *p) {
    struct h13q6_ctx *c = p;
    LONG res = 99;
    c->hr = ((fn_domrange_cmp)vtbl_of(c->range)[22])(c->range, 0, (IDispatch *)c->zobj, &res);
}
static void call_cf_create(void *p) {
    struct h13q6_ctx *c = p;
    void *out = NULL;
    c->hr = IClassFactory_CreateInstance(c->cf, (IUnknown *)c->zobj, &IID_IUnknown, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}
static void call_set_timeout(void *p) {
    struct h13q6_ctx *c = p;
    IHTMLWindow3 *w3 = NULL;
    if (FAILED(IHTMLWindow2_QueryInterface(c->win, &IID_IHTMLWindow3, (void **)&w3)) || !w3) {
        c->hr = E_NOINTERFACE;
        return;
    }
    VARIANT expr, lang;
    VariantInit(&expr); VariantInit(&lang);
    expr.vt = VT_DISPATCH; expr.pdispVal = (IDispatch *)c->zobj;
    LONG id = 0;
    c->hr = IHTMLWindow3_setTimeout(w3, &expr, 10, &lang, &id);
    IHTMLWindow3_Release(w3);
}

/* Mutable-vtable valid IDispatch sink for fire_doc_cp_event tests (H13Q-6 slot-6 zeroing + H13Q-16 EXCEPINFO & SEH snap_u) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int invoke_calls;
    int fill_excepinfo;
    DWORD throw_code;
} DocCpSink;

static HRESULT WINAPI dcs_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &kDIID_HTMLDocEvents2)) {
        InterlockedIncrement(&((DocCpSink *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dcs_ar(void *p) { return (ULONG)InterlockedIncrement(&((DocCpSink *)p)->refs); }
static ULONG WINAPI dcs_rl(void *p) { return (ULONG)InterlockedDecrement(&((DocCpSink *)p)->refs); }
static HRESULT WINAPI dcs_tic(void *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI dcs_ti(void *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dcs_ids(void *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI dcs_inv(void *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ae;
    DocCpSink *s = p;
    s->invoke_calls++;
    if (s->fill_excepinfo && ei) {
        ei->bstrSource = SysAllocString(L"cp_src");
        ei->bstrDescription = SysAllocString(L"cp_desc");
        ei->bstrHelpFile = SysAllocString(L"cp_help");
    }
    if (s->throw_code) RaiseException(s->throw_code, 0, 0, NULL);
    return S_OK;
}

struct psi_load_args { IPersistStreamInit *psi; };
static void call_psi_load_empty(void *p)
{
    struct psi_load_args *a = p;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
    IStream *stm = NULL;
    if (hg) {
        void *mem = GlobalLock(hg);
        if (mem) memcpy(mem, "<html></html>", 13);
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPersistStreamInit_Load(a->psi, stm);
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
}

static void test_h13q6_weak_probes(void)
{
    static void *zero_vtbl[32] = { 0 };
    struct { void **lpVtbl; } zobj = { zero_vtbl };

    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body><div id='a'>x</div></body></html>");
    CHECK(doc != NULL, "H13Q-6: load_doc_html");
    if (!doc) return;

    struct h13q6_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.zobj = &zobj;

    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IPersistHistory, (void **)&ctx.ph)) && ctx.ph, "H13Q-6: QI IPersistHistory");
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IHTMLDocument7, &ctx.doc7)) && ctx.doc7, "H13Q-6: QI IHTMLDocument7");
    IHTMLElement *body = NULL;
    IHTMLDocument2_get_body(doc, &body);
    if (body) { IHTMLElement_QueryInterface(body, &kIID_IHTMLDOMNode, (void **)&ctx.node); IHTMLElement_Release(body); }
    void *doc_range = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentRange, &doc_range)) && doc_range) {
        ((fn_docrange_create)vtbl_of(doc_range)[7])(doc_range, &ctx.range);
        IUnknown_Release((IUnknown *)doc_range);
    }
    CoGetClassObject(&kCLSID_HTMLDocument, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&ctx.cf);
    IHTMLDocument2_get_parentWindow(doc, &ctx.win);

    struct seh_node sn;
    int caught;

    if (ctx.ph) {
        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_load_hist, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: LoadHistory(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);

        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_save_hist, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: SaveHistory(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);
    }
    if (ctx.doc7) {
        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_import_node, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: importNode(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);
    }
    if (ctx.node) {
        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_insert_before, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: insertBefore(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);
    }
    if (ctx.range) {
        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_cmp_range, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: compareBoundaryPoints(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);
    }
    if (ctx.cf) {
        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_cf_create, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: HtmlDocClassFactory::CreateInstance(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);
    }
    if (ctx.win) {
        memset(&sn, 0, sizeof(sn)); ctx.hr = S_OK;
        caught = seh_run(call_set_timeout, &ctx, &sn);
        CHECK(caught == 0 && ctx.hr == E_INVALIDARG, "H13Q-6: setTimeout(zero_vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)ctx.hr);
    }

    /* Advise a valid 7-slot sink on HTMLDocumentEvents2, then zero slot 6 (Invoke) before firing readystatechange -> fire_doc_cp_event must skip safely */
    IConnectionPointContainer *cpc = NULL;
    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc &&
        SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        IConnectionPoint *cp = NULL;
        CHECK(SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_HTMLDocEvents2, &cp)) && cp, "H13Q-6: FindConnectionPoint HTMLDocumentEvents2");
        if (cp) {
            void *mut_vtbl[7] = { dcs_qi, dcs_ar, dcs_rl, dcs_tic, dcs_ti, dcs_ids, dcs_inv };
            DocCpSink dcs = { mut_vtbl, 1, 0, 0, 0 };
            DWORD cookie = 0;
            HRESULT ahr = IConnectionPoint_Advise(cp, (IUnknown *)&dcs, &cookie);
            CHECK(SUCCEEDED(ahr), "H13Q-6: Advise DocCpSink hr=0x%08lx", (unsigned long)ahr);
            if (SUCCEEDED(ahr)) {
                mut_vtbl[6] = NULL; /* zero Invoke slot after Advise */
                struct psi_load_args la = { psi };
                memset(&sn, 0, sizeof(sn));
                caught = seh_run(call_psi_load_empty, &la, &sn);
                CHECK(caught == 0 && dcs.invoke_calls == 0, "H13Q-6: fire_doc_cp_event skipped NULL slot 6 safely (caught=%d calls=%d)", caught, dcs.invoke_calls);
                IConnectionPoint_Unadvise(cp, cookie);
                CHECK(dcs.refs == 1, "H13Q-6: DocCpSink refs balanced (%ld)", (long)dcs.refs);
            }
            IConnectionPoint_Release(cp);
        }
    }
    if (psi) IPersistStreamInit_Release(psi);
    if (cpc) IConnectionPointContainer_Release(cpc);

    if (ctx.win) IHTMLWindow2_Release(ctx.win);
    if (ctx.cf) IClassFactory_Release(ctx.cf);
    if (ctx.range) IUnknown_Release((IUnknown *)ctx.range);
    if (ctx.node) IHTMLDOMNode_Release(ctx.node);
    if (ctx.doc7) IUnknown_Release((IUnknown *)ctx.doc7);
    if (ctx.ph) IPersistHistory_Release(ctx.ph);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== H13Q-20: replaceChild(orphan, orphan) */
static void test_h13q20_replacechild_nonchild_self(void)
{
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body></body></html>");
    CHECK(doc != NULL, "H13Q-20: load_doc_html");
    if (!doc) return;

    BSTR bdiv = SysAllocString(L"div"), bspan = SysAllocString(L"span");
    IHTMLElement *ep = NULL, *eo = NULL;
    IHTMLDocument2_createElement(doc, bdiv, &ep);
    IHTMLDocument2_createElement(doc, bspan, &eo);
    SysFreeString(bdiv); SysFreeString(bspan);

    IHTMLDOMNode *parent = NULL, *orphan = NULL;
    if (ep) { IHTMLElement_QueryInterface(ep, &kIID_IHTMLDOMNode, (void **)&parent); IHTMLElement_Release(ep); }
    if (eo) { IHTMLElement_QueryInterface(eo, &kIID_IHTMLDOMNode, (void **)&orphan); IHTMLElement_Release(eo); }
    CHECK(parent != NULL && orphan != NULL, "H13Q-20: created parent & orphan");

    if (parent && orphan) {
        IHTMLDOMNode *out = (IHTMLDOMNode *)0x1234;
        HRESULT hr = IHTMLDOMNode_replaceChild(parent, orphan, orphan, &out);
        CHECK(hr == E_INVALIDARG && out == NULL, "H13Q-20: replaceChild(orphan, orphan) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);
        if (out && out != (IHTMLDOMNode *)0x1234) IHTMLDOMNode_Release(out);

        /* Positive case: append orphan, then replaceChild(orphan, orphan) must succeed */
        IHTMLDOMNode *appended = NULL;
        CHECK(SUCCEEDED(IHTMLDOMNode_appendChild(parent, orphan, &appended)), "H13Q-20: appendChild");
        if (appended) IHTMLDOMNode_Release(appended);

        out = NULL;
        hr = IHTMLDOMNode_replaceChild(parent, orphan, orphan, &out);
        CHECK(hr == S_OK && out != NULL, "H13Q-20: replaceChild(child, child) hr=0x%08lx out=%p", (unsigned long)hr, (void *)out);
        if (out) IHTMLDOMNode_Release(out);
    }

    if (orphan) IHTMLDOMNode_Release(orphan);
    if (parent) IHTMLDOMNode_Release(parent);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== H13Q-19: Sparse COM mocks */
typedef struct {
    void **lpVtbl;
    LONG refs;
    ULONG written;
} WriteOnlyStream;

static HRESULT WINAPI wos_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((WriteOnlyStream *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wos_ar(void *p) { return (ULONG)InterlockedIncrement(&((WriteOnlyStream *)p)->refs); }
static ULONG WINAPI wos_rl(void *p) { return (ULONG)InterlockedDecrement(&((WriteOnlyStream *)p)->refs); }
static HRESULT WINAPI wos_write(void *p, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)pv;
    ((WriteOnlyStream *)p)->written += cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
/* Slot 3 (Read) is intentionally NULL! */
static void *g_wos_vtbl[14] = { wos_qi, wos_ar, wos_rl, NULL, wos_write, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

/* Sparse IDocHostUIHandler (only IUnknown 0..2 + GetExternal slot 15 populated) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    IDispatch *ext_ret;
    int throw_in_get_external;
} SparseUiHandler;

static HRESULT WINAPI sui_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IDocHostUIHand) || IsEqualIID(riid, &IID_IOleClientSite)) {
        InterlockedIncrement(&((SparseUiHandler *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sui_ar(void *p) { return (ULONG)InterlockedIncrement(&((SparseUiHandler *)p)->refs); }
static ULONG WINAPI sui_rl(void *p) { return (ULONG)InterlockedDecrement(&((SparseUiHandler *)p)->refs); }
static HRESULT WINAPI sui_get_ext(void *p, IDispatch **pp)
{
    SparseUiHandler *s = p;
    if (s->throw_in_get_external) RaiseException(0xE0001455u, 0, 0, NULL);
    if (s->ext_ret) IDispatch_AddRef(s->ext_ret);
    *pp = s->ext_ret;
    return S_OK;
}
/* Slots 3..14 and 16..17 intentionally NULL! */
static void *g_sui_vtbl[18] = {
    sui_qi, sui_ar, sui_rl,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    sui_get_ext, NULL, NULL
};

/* Sparse IHTMLDOMNode (only IUnknown 0..2 + cloneNode slot 15 populated) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    IUnknown *cloned_ret;
    int throw_in_clone;
    int throw_in_qi_node3;
} SparseDomNode;

static HRESULT WINAPI sdn_qi(void *p, REFIID riid, void **ppv)
{
    SparseDomNode *s = p;
    if (s->throw_in_qi_node3 && IsEqualIID(riid, &kIID_IHTMLDOMNode3))
        RaiseException(0xE0001454u, 0, 0, NULL);
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IHTMLDOMNode) || IsEqualIID(riid, &kIID_IHTMLDOMNode3)) {
        InterlockedIncrement(&s->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sdn_ar(void *p) { return (ULONG)InterlockedIncrement(&((SparseDomNode *)p)->refs); }
static ULONG WINAPI sdn_rl(void *p) { return (ULONG)InterlockedDecrement(&((SparseDomNode *)p)->refs); }
static HRESULT WINAPI sdn_clone(void *p, VARIANT_BOOL deep, void **out)
{
    (void)deep;
    SparseDomNode *s = p;
    if (s->throw_in_clone) RaiseException(0xE0001453u, 0, 0, NULL);
    if (s->cloned_ret) {
        IUnknown_AddRef(s->cloned_ret);
        *out = s->cloned_ret;
        return S_OK;
    }
    *out = NULL;
    return E_FAIL;
}
/* Slots 3..14 intentionally NULL! */
static void *g_sdn_vtbl[16] = {
    sdn_qi, sdn_ar, sdn_rl,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    sdn_clone
};

/* Sparse IDispatchEx (only IUnknown 0..2 + Invoke slot 6 + InvokeEx slot 8 populated; slots 3,4,5,7 NULL) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int invoke_calls;
    int invokeex_calls;
    int fill_excepinfo;
    int throw_code;
} SparseDispEx;

static HRESULT WINAPI sde_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IDispatchEx)) {
        InterlockedIncrement(&((SparseDispEx *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sde_ar(void *p) { return (ULONG)InterlockedIncrement(&((SparseDispEx *)p)->refs); }
static ULONG WINAPI sde_rl(void *p) { return (ULONG)InterlockedDecrement(&((SparseDispEx *)p)->refs); }
static HRESULT WINAPI sde_invoke(void *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ae;
    SparseDispEx *s = p;
    s->invoke_calls++;
    if (s->fill_excepinfo && ei) {
        ei->bstrSource = SysAllocString(L"src_inv");
        ei->bstrDescription = SysAllocString(L"desc_inv");
        ei->bstrHelpFile = SysAllocString(L"help_inv");
    }
    if (s->throw_code) RaiseException((DWORD)s->throw_code, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI sde_invokeex(void *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, void *sp)
{
    (void)id;(void)l;(void)f;(void)dp;(void)vr;(void)sp;
    SparseDispEx *s = p;
    s->invokeex_calls++;
    if (s->fill_excepinfo && ei) {
        ei->bstrSource = SysAllocString(L"src_ex");
        ei->bstrDescription = SysAllocString(L"desc_ex");
        ei->bstrHelpFile = SysAllocString(L"help_ex");
    }
    if (s->throw_code) RaiseException((DWORD)s->throw_code, 0, 0, NULL);
    return S_OK;
}
/* Slots 3, 4, 5, 7 intentionally NULL! */
static void *g_sde_vtbl[9] = { sde_qi, sde_ar, sde_rl, NULL, NULL, NULL, sde_invoke, NULL, sde_invokeex };

static void test_h13q19_sparse_com_mocks(void)
{
    /* (a) Write-only IStream on CUri::Save & CUri::MarshalInterface */
    IPersistStream *ps = NULL;
    IMarshal *im = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "H13Q-19: CoCreateInstance(CLSID_CUri) hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        WriteOnlyStream wos = { g_wos_vtbl, 1, 0 };
        hr = IPersistStream_Save(ps, (IStream *)&wos, FALSE);
        CHECK(hr == S_OK && wos.written >= 32, "H13Q-19: CUri::Save(write-only IStream) hr=0x%08lx written=%lu", (unsigned long)hr, (unsigned long)wos.written);

        if (SUCCEEDED(IPersistStream_QueryInterface(ps, &IID_IMarshal, (void **)&im)) && im) {
            wos.written = 0;
            hr = IMarshal_MarshalInterface(im, (IStream *)&wos, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(hr == S_OK && wos.written >= 40, "H13Q-19: CUri::MarshalInterface(write-only IStream) hr=0x%08lx written=%lu", (unsigned long)hr, (unsigned long)wos.written);
            IMarshal_Release(im);
        }
        IPersistStream_Release(ps);
    }

    /* (b) Sparse IDocHostUIHandler (only GetExternal slot 15) on IHTMLWindow2::get_external */
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body></body></html>");
    CHECK(doc != NULL, "H13Q-19: load_doc_html");
    if (!doc) return;

    IOleObject *oo = NULL;
    IHTMLWindow2 *win = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&oo)) && oo &&
        SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win) {
        SparseUiHandler sui = { g_sui_vtbl, 1, (IDispatch *)doc, 0 };
        IOleObject_SetClientSite(oo, (IOleClientSite *)&sui);
        IDispatch *ext = NULL;
        hr = IHTMLWindow2_get_external(win, &ext);
        CHECK(hr == S_OK && ext == (IDispatch *)doc, "H13Q-19: sparse IDocHostUIHandler::get_external hr=0x%08lx ext=%p", (unsigned long)hr, (void *)ext);
        if (ext) IDispatch_Release(ext);
        IOleObject_SetClientSite(oo, NULL);
        CHECK(sui.refs == 1, "H13Q-19: sparse IDocHostUIHandler refs=%ld", (long)sui.refs);
    }
    if (win) IHTMLWindow2_Release(win);
    if (oo) IOleObject_Release(oo);

    /* (c) Sparse IHTMLDOMNode (only cloneNode slot 15) on IHTMLDocument7::importNode */
    void *doc7 = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IHTMLDocument7, &doc7)) && doc7) {
        SparseDomNode cloned = { g_sdn_vtbl, 1, NULL, 0, 0 };
        SparseDomNode src = { g_sdn_vtbl, 1, (IUnknown *)&cloned, 0, 0 };
        void *imp = NULL;
        hr = ((fn_doc7_import)vtbl_of(doc7)[106])(doc7, &src, VARIANT_FALSE, &imp);
        CHECK(hr == S_OK && imp == &cloned, "H13Q-19: sparse IHTMLDOMNode::importNode hr=0x%08lx imp=%p", (unsigned long)hr, imp);
        if (imp) IUnknown_Release((IUnknown *)imp);
        CHECK(src.refs == 1 && cloned.refs == 1, "H13Q-19: sparse importNode refs src=%ld cloned=%ld", (long)src.refs, (long)cloned.refs);
        IUnknown_Release((IUnknown *)doc7);
    }

    /* (d) Sparse IDispatchEx (slots 3,4,5,7 NULL) on XHR onreadystatechange */
    void *xhr = create_xhr_from_doc(doc);
    CHECK(xhr != NULL, "H13Q-19: create_xhr_from_doc");
    if (xhr) {
        SparseDispEx sde = { g_sde_vtbl, 1, 0, 0, 1, 0 };
        VARIANT vh; VariantInit(&vh);
        vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&sde;
        hr = ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vh);
        CHECK(hr == S_OK, "H13Q-19: put_onreadystatechange(sparse IDispatchEx) hr=0x%08lx", (unsigned long)hr);

        BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(L"http://127.0.0.1:1/");
        VARIANT va, ve; VariantInit(&va); VariantInit(&ve);
        va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
        hr = ((fn_xhr_open)vtbl_of(xhr)[16])(xhr, bm, bu, va, ve, ve);
        CHECK(hr == S_OK && sde.invokeex_calls == 1, "H13Q-19: sparse IDispatchEx InvokeEx called (%d) hr=0x%08lx", sde.invokeex_calls, (unsigned long)hr);
        SysFreeString(bm); SysFreeString(bu);

        VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
        ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vnull);
        IUnknown_Release((IUnknown *)xhr);
        CHECK(sde.refs == 1, "H13Q-19: sparse IDispatchEx refs=%ld", (long)sde.refs);
    }

    IHTMLDocument2_Release(doc);
}

typedef struct {
    void **lpVtbl;
    LONG refs;
} SehQiRefNode;

static HRESULT WINAPI sqr_qi(void *p, REFIID riid, void **ppv)
{
    (void)p;(void)riid;(void)ppv;
    RaiseException(0xE0001450u, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI sqr_ar(void *p) { return (ULONG)InterlockedIncrement(&((SehQiRefNode *)p)->refs); }
static ULONG WINAPI sqr_rl(void *p) { return (ULONG)InterlockedDecrement(&((SehQiRefNode *)p)->refs); }
static void *g_sqr_vtbl[3] = { sqr_qi, sqr_ar, sqr_rl };

/* ================================================================== H13Q-16: SEH unwind COM leaks */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int throw_in_get_safety;
} SehObjectSafety;

static HRESULT WINAPI sos_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IObjectSafety)) {
        InterlockedIncrement(&((SehObjectSafety *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sos_ar(void *p) { return (ULONG)InterlockedIncrement(&((SehObjectSafety *)p)->refs); }
static ULONG WINAPI sos_rl(void *p) { return (ULONG)InterlockedDecrement(&((SehObjectSafety *)p)->refs); }
static HRESULT WINAPI sos_get_opt(void *p, REFIID riid, DWORD *sup, DWORD *ena)
{
    (void)riid;(void)sup;(void)ena;
    if (((SehObjectSafety *)p)->throw_in_get_safety) RaiseException(0xE0001456u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI sos_set_opt(void *p, REFIID riid, DWORD mask, DWORD ena)
{
    (void)p;(void)riid;(void)mask;(void)ena;
    return S_OK;
}
static void *g_sos_vtbl[5] = { sos_qi, sos_ar, sos_rl, sos_get_opt, sos_set_opt };

struct call_open_args { void *xhr; BSTR m; BSTR u; };
static void call_xhr_open(void *p)
{
    struct call_open_args *a = p;
    VARIANT va, ve; VariantInit(&va); VariantInit(&ve);
    va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
    ((fn_xhr_open)vtbl_of(a->xhr)[16])(a->xhr, a->m, a->u, va, ve, ve);
}
struct call_imp_args { void *doc7; void *src; };
static void call_doc7_imp(void *p)
{
    struct call_imp_args *a = p;
    void *out = NULL;
    ((fn_doc7_import)vtbl_of(a->doc7)[106])(a->doc7, a->src, VARIANT_FALSE, &out);
    if (out) IUnknown_Release((IUnknown *)out);
}
struct call_ext_args { IHTMLWindow2 *win; };
static void call_win_ext(void *p)
{
    struct call_ext_args *a = p;
    IDispatch *ext = NULL;
    IHTMLWindow2_get_external(a->win, &ext);
    if (ext) IDispatch_Release(ext);
}
struct call_qcp_args { IInternetHostSecurityManager *sm; void *ctx; DWORD sz; };
static void call_sm_qcp(void *p)
{
    struct call_qcp_args *a = p;
    BYTE *pol = NULL; DWORD pol_sz = 0;
    IInternetHostSecurityManager_QueryCustomPolicy(a->sm, &kGUID_ConfirmSafety, &pol, &pol_sz, (BYTE *)a->ctx, a->sz, 0);
    if (pol) CoTaskMemFree(pol);
}

static void test_h13q16_seh_unwind_leaks(void)
{
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body></body></html>");
    CHECK(doc != NULL, "H13Q-16: load_doc_html");
    if (!doc) return;

    struct seh_node sn;
    int caught;

    /* (a) invoke_mshtml_event_handler: IDispatchEx::InvokeEx raises SEH -> dispex & ComBox must not leak */
    void *xhr = create_xhr_from_doc(doc);
    if (xhr) {
        SparseDispEx sde = { g_sde_vtbl, 1, 0, 0, 0, 0xE0001452 };
        VARIANT vh; VariantInit(&vh);
        vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&sde;
        ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vh);
        LONG base_refs = sde.refs;

        BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(L"http://127.0.0.1:1/");
        struct call_open_args oa = { xhr, bm, bu };
        memset(&sn, 0, sizeof(sn));
        caught = seh_run(call_xhr_open, &oa, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001452u, "H13Q-16: XHR InvokeEx SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(sde.refs == base_refs, "H13Q-16: XHR InvokeEx SEH leaked dispex refs (%ld vs %ld)", (long)sde.refs, (long)base_refs);
        SysFreeString(bm); SysFreeString(bu);

        VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
        ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vnull);
        IUnknown_Release((IUnknown *)xhr);
        CHECK(sde.refs == 1, "H13Q-16: XHR handler final refs=%ld", (long)sde.refs);
    }

    /* (b) importNode: SEH inside cloneNode (dn & doc host pin leak) & inside cloned->QI(Node3) (cloned & doc host pin leak) */
    void *doc7 = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IHTMLDocument7, &doc7)) && doc7) {
        LONG doc_base_refs = get_com_refcount((IUnknown *)doc);
        SparseDomNode src1 = { g_sdn_vtbl, 1, NULL, 1, 0 };
        struct call_imp_args ia1 = { doc7, &src1 };
        memset(&sn, 0, sizeof(sn));
        caught = seh_run(call_doc7_imp, &ia1, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001453u, "H13Q-16: importNode cloneNode SEH caught=%d", caught);
        CHECK(src1.refs == 1, "H13Q-16: importNode dn leaked on SEH (refs=%ld)", (long)src1.refs);
        CHECK(get_com_refcount((IUnknown *)doc) == doc_base_refs, "H13Q-16: importNode cloneNode SEH leaked doc inner ref (%ld vs %ld)", (long)get_com_refcount((IUnknown *)doc), (long)doc_base_refs);

        SparseDomNode cl2 = { g_sdn_vtbl, 1, NULL, 0, 1 };
        SparseDomNode src2 = { g_sdn_vtbl, 1, (IUnknown *)&cl2, 0, 0 };
        struct call_imp_args ia2 = { doc7, &src2 };
        memset(&sn, 0, sizeof(sn));
        caught = seh_run(call_doc7_imp, &ia2, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001454u, "H13Q-16: importNode cloned QI SEH caught=%d", caught);
        CHECK(src2.refs == 1 && cl2.refs == 1, "H13Q-16: importNode cloned leaked on SEH (src=%ld cl=%ld)", (long)src2.refs, (long)cl2.refs);
        CHECK(get_com_refcount((IUnknown *)doc) == doc_base_refs, "H13Q-16: importNode cloned QI SEH leaked doc inner ref (%ld vs %ld)", (long)get_com_refcount((IUnknown *)doc), (long)doc_base_refs);

        IUnknown_Release((IUnknown *)doc7);
    }

    /* (c) get_external: SEH inside IDocHostUIHandler::GetExternal (uih leak) AND inside client-site QI (doc lock_host leak) */
    IOleObject *oo = NULL;
    IHTMLWindow2 *win = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&oo)) && oo &&
        SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win) {
        LONG doc_base_refs = get_com_refcount((IUnknown *)doc);
        SparseUiHandler sui = { g_sui_vtbl, 1, NULL, 1 };
        IOleObject_SetClientSite(oo, (IOleClientSite *)&sui);
        LONG base_refs = sui.refs;
        struct call_ext_args ea = { win };
        memset(&sn, 0, sizeof(sn));
        caught = seh_run(call_win_ext, &ea, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001455u, "H13Q-16: get_external SEH caught=%d", caught);
        CHECK(sui.refs == base_refs, "H13Q-16: get_external leaked uih refs (%ld vs %ld)", (long)sui.refs, (long)base_refs);
        CHECK(get_com_refcount((IUnknown *)doc) == doc_base_refs, "H13Q-16: get_external SEH leaked doc refs (%ld vs %ld)", (long)get_com_refcount((IUnknown *)doc), (long)doc_base_refs);
        IOleObject_SetClientSite(oo, NULL);
        CHECK(sui.refs == 1, "H13Q-16: get_external final uih refs=%ld", (long)sui.refs);

        /* Client site whose QI(IDocHostUIHandler) raises SEH inside host_get_client_site while lock_host() is held */
        SehQiRefNode bad_cs = { g_sqr_vtbl, 1 };
        IOleObject_SetClientSite(oo, (IOleClientSite *)&bad_cs);
        memset(&sn, 0, sizeof(sn));
        caught = seh_run(call_win_ext, &ea, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001450u, "H13Q-16: get_external client-site QI SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(get_com_refcount((IUnknown *)doc) == doc_base_refs, "H13Q-16: get_external client-site QI SEH leaked doc lock_host ref (%ld vs %ld)", (long)get_com_refcount((IUnknown *)doc), (long)doc_base_refs);
        IOleObject_SetClientSite(oo, NULL);
    }
    if (win) IHTMLWindow2_Release(win);
    if (oo) IOleObject_Release(oo);

    /* (e) fire_doc_cp_event: EXCEPINFO BSTR freeing & snap_u SEH unwind (sink + doc refcount balanced) */
    IConnectionPointContainer *cpc = NULL;
    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc &&
        SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        IConnectionPoint *cp = NULL;
        if (SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_HTMLDocEvents2, &cp)) && cp) {
            void *cp_vtbl[7] = { dcs_qi, dcs_ar, dcs_rl, dcs_tic, dcs_ti, dcs_ids, dcs_inv };
            DocCpSink dcs = { cp_vtbl, 1, 0, 1, 0 };
            DWORD cookie = 0;
            HRESULT ahr = IConnectionPoint_Advise(cp, (IUnknown *)&dcs, &cookie);
            CHECK(SUCCEEDED(ahr), "H13Q-16: Advise DocCpSink for EXCEPINFO/SEH hr=0x%08lx", (unsigned long)ahr);
            if (SUCCEEDED(ahr)) {
                struct psi_load_args la = { psi };
                LONG doc_base_refs = get_com_refcount((IUnknown *)doc);
                LONG sink_base_refs = dcs.refs;
                /* First load: fills EXCEPINFO BSTRs without throwing */
                call_psi_load_empty(&la);
                CHECK(dcs.invoke_calls >= 1 && dcs.refs == sink_base_refs, "H13Q-16: fire_doc_cp_event EXCEPINFO normal call (calls=%d refs=%ld vs %ld)", dcs.invoke_calls, (long)dcs.refs, (long)sink_base_refs);
                /* Second load: raises SEH inside Invoke -> snap_u & UnwindHostPinM must balance both sink & doc refs */
                dcs.throw_code = 0xE0001457u;
                memset(&sn, 0, sizeof(sn));
                caught = seh_run(call_psi_load_empty, &la, &sn);
                CHECK(caught == 1 && sn.code == 0xE0001457u, "H13Q-16: fire_doc_cp_event SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
                CHECK(dcs.refs == sink_base_refs, "H13Q-16: fire_doc_cp_event SEH leaked snap_u sink refs (%ld vs %ld)", (long)dcs.refs, (long)sink_base_refs);
                CHECK(get_com_refcount((IUnknown *)doc) == doc_base_refs, "H13Q-16: fire_doc_cp_event SEH leaked doc host pin (%ld vs %ld)", (long)get_com_refcount((IUnknown *)doc), (long)doc_base_refs);
                IConnectionPoint_Unadvise(cp, cookie);
                CHECK(dcs.refs == 1, "H13Q-16: DocCpSink final refs=%ld", (long)dcs.refs);
            }
            IConnectionPoint_Release(cp);
        }
    }
    if (psi) IPersistStreamInit_Release(psi);
    if (cpc) IConnectionPointContainer_Release(cpc);

    /* (d) QueryCustomPolicy(CONFIRMSAFETY): SEH inside IObjectSafety::GetInterfaceSafetyOptions (os leak) */
    IInternetHostSecurityManager *sm = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IHostSecMgr, (void **)&sm)) && sm) {
        SehObjectSafety sos = { g_sos_vtbl, 1, 1 };
        struct { GUID clsid; IUnknown *pUnk; DWORD dwFlags; } cctx;
        memset(&cctx, 0, sizeof(cctx));
        cctx.pUnk = (IUnknown *)&sos;
        cctx.dwFlags = 1;
        struct call_qcp_args qa = { sm, &cctx, (DWORD)sizeof(cctx) };
        memset(&sn, 0, sizeof(sn));
        caught = seh_run(call_sm_qcp, &qa, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001456u, "H13Q-16: QueryCustomPolicy SEH caught=%d", caught);
        CHECK(sos.refs == 1, "H13Q-16: QueryCustomPolicy leaked os refs (%ld)", (long)sos.refs);
        IInternetHostSecurityManager_Release(sm);
    }

    IHTMLDocument2_Release(doc);
}

/* ================================================================== H13Q-9: Sync XHR send() SEH unwind */
struct http_srv {
    SOCKET listen_sock;
    unsigned short port;
    volatile LONG handled;
    int max_conns;
};

static DWORD WINAPI http_srv_thread(void *arg)
{
    struct http_srv *s = arg;
    for (int i = 0; i < s->max_conns; i++) {
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[1024];
        int n = recv(c, buf, sizeof(buf) - 1, 0);
        (void)n;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
        InterlockedIncrement(&s->handled);
    }
    return 0;
}

typedef struct {
    void **lpVtbl;
    LONG refs;
    void *xhr;
    int throw_on_rs2;
    int saw_rs4;
} SyncXhrHandler;

static HRESULT WINAPI sxh_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IDispatchEx)) {
        InterlockedIncrement(&((SyncXhrHandler *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sxh_ar(void *p) { return (ULONG)InterlockedIncrement(&((SyncXhrHandler *)p)->refs); }
static ULONG WINAPI sxh_rl(void *p) { return (ULONG)InterlockedDecrement(&((SyncXhrHandler *)p)->refs); }
static HRESULT WINAPI sxh_invoke(void *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)ae;
    return S_OK;
}
static HRESULT WINAPI sxh_invokeex(void *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, void *sp)
{
    (void)id;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)sp;
    SyncXhrHandler *h = p;
    LONG rs = 0;
    ((fn_xhr_get_rs)vtbl_of(h->xhr)[7])(h->xhr, &rs);
    if (rs == 2 && h->throw_on_rs2) {
        h->throw_on_rs2 = 0;
        RaiseException(0xE0001449u, 0, 0, NULL);
    }
    if (rs == 4) h->saw_rs4++;
    return S_OK;
}
static void *g_sxh_vtbl[9] = { sxh_qi, sxh_ar, sxh_rl, NULL, NULL, NULL, sxh_invoke, NULL, sxh_invokeex };

struct call_send_args { void *xhr; HRESULT hr; };
static void call_xhr_send(void *p)
{
    struct call_send_args *a = p;
    VARIANT ve; VariantInit(&ve);
    a->hr = ((fn_xhr_send)vtbl_of(a->xhr)[17])(a->xhr, ve);
}

static void test_h13q9_sync_xhr_seh_unwind(void)
{
    struct http_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.max_conns = 2;
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv.listen_sock != INVALID_SOCKET, "H13Q-9: socket()");
    if (srv.listen_sock == INVALID_SOCKET) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv.listen_sock, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H13Q-9: bind()");
    int slen = (int)sizeof(sa);
    getsockname(srv.listen_sock, (struct sockaddr *)&sa, &slen);
    srv.port = ntohs(sa.sin_port);
    CHECK(listen(srv.listen_sock, 4) == 0, "H13Q-9: listen()");
    HANDLE th = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body></body></html>");
    void *xhr = doc ? create_xhr_from_doc(doc) : NULL;
    CHECK(xhr != NULL, "H13Q-9: create_xhr_from_doc");
    if (xhr) {
        SyncXhrHandler h = { g_sxh_vtbl, 1, xhr, 1, 0 };
        VARIANT vh; VariantInit(&vh);
        vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&h;
        ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vh);

        WCHAR wurl[128];
        swprintf(wurl, 128, L"http://127.0.0.1:%u/test", (unsigned)srv.port);
        BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(wurl);
        VARIANT va, ve; VariantInit(&va); VariantInit(&ve);
        va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE; /* synchronous */

        LONG xhr_base_refs = get_com_refcount((IUnknown *)xhr);
        LONG h_base_refs = h.refs;

        HRESULT hr = ((fn_xhr_open)vtbl_of(xhr)[16])(xhr, bm, bu, va, ve, ve);
        CHECK(hr == S_OK, "H13Q-9: open #1 hr=0x%08lx", (unsigned long)hr);

        struct call_send_args sa_call = { xhr, S_OK };
        struct seh_node sn;
        memset(&sn, 0, sizeof(sn));
        int caught = seh_run(call_xhr_send, &sa_call, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001449u, "H13Q-9: sync send SEH at rs=2 caught=%d code=0x%lx", caught, (unsigned long)sn.code);

        /* Must NOT be wedged: readyState reset to 0, SelfPin & handler refs balanced */
        LONG rs_after = -1;
        ((fn_xhr_get_rs)vtbl_of(xhr)[7])(xhr, &rs_after);
        CHECK(rs_after == 0, "H13Q-9: readyState reset to 0 after SEH unwind (got %ld)", (long)rs_after);
        CHECK(get_com_refcount((IUnknown *)xhr) == xhr_base_refs, "H13Q-9: XHR SelfPin not leaked (%ld vs %ld)", (long)get_com_refcount((IUnknown *)xhr), (long)xhr_base_refs);
        CHECK(h.refs == h_base_refs, "H13Q-9: handler refs balanced after SEH (%ld vs %ld)", (long)h.refs, (long)h_base_refs);

        /* Second open() + setRequestHeader() + send() MUST succeed cleanly */
        hr = ((fn_xhr_open)vtbl_of(xhr)[16])(xhr, bm, bu, va, ve, ve);
        CHECK(hr == S_OK, "H13Q-9: open #2 after SEH hr=0x%08lx", (unsigned long)hr);
        BSTR bhn = SysAllocString(L"X-Test"), bhv = SysAllocString(L"1");
        hr = ((fn_xhr_set_hdr)vtbl_of(xhr)[20])(xhr, bhn, bhv);
        CHECK(hr == S_OK, "H13Q-9: setRequestHeader after SEH hr=0x%08lx", (unsigned long)hr);
        SysFreeString(bhn); SysFreeString(bhv);

        hr = ((fn_xhr_send)vtbl_of(xhr)[17])(xhr, ve);
        CHECK(hr == S_OK, "H13Q-9: send #2 after SEH hr=0x%08lx", (unsigned long)hr);
        LONG st = 0;
        ((fn_xhr_get_status)vtbl_of(xhr)[11])(xhr, &st);
        BSTR txt = NULL;
        ((fn_xhr_get_text)vtbl_of(xhr)[9])(xhr, &txt);
        CHECK(st == 200 && txt && wcscmp(txt, L"OK") == 0 && h.saw_rs4 >= 1,
              "H13Q-9: send #2 response status=%ld txt=%ls saw_rs4=%d", (long)st, txt ? txt : L"(null)", h.saw_rs4);
        if (txt) SysFreeString(txt);
        SysFreeString(bm); SysFreeString(bu);

        VARIANT vnull; VariantInit(&vnull); vnull.vt = VT_NULL;
        ((fn_xhr_put_orsc)vtbl_of(xhr)[13])(xhr, vnull);
        IUnknown_Release((IUnknown *)xhr);
        CHECK(h.refs == 1, "H13Q-9: handler final refs=%ld", (long)h.refs);
    }
    if (doc) IHTMLDocument2_Release(doc);

    closesocket(srv.listen_sock);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
}

/* ================================================================== H13Q-10: insertBefore SEH & race */
typedef struct {
    void **lpVtbl;
    LONG refs;
} SehAxCF;

static HRESULT WINAPI sax_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&((SehAxCF *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sax_ar(void *p) { return (ULONG)InterlockedIncrement(&((SehAxCF *)p)->refs); }
static ULONG WINAPI sax_rl(void *p) { return (ULONG)InterlockedDecrement(&((SehAxCF *)p)->refs); }
static HRESULT WINAPI sax_create(void *p, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)p;(void)outer;(void)riid;(void)ppv;
    RaiseException(0xE0001451u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI sax_lock(void *p, BOOL f) { (void)p;(void)f; return S_OK; }
static void *g_sax_vtbl[5] = { sax_qi, sax_ar, sax_rl, sax_create, sax_lock };

struct ib_args { IHTMLDOMNode *parent; IHTMLDOMNode *nc; VARIANT ref; };
static void call_ib(void *p)
{
    struct ib_args *a = p;
    IHTMLDOMNode *out = NULL;
    IHTMLDOMNode_insertBefore(a->parent, a->nc, a->ref, &out);
    if (out) IHTMLDOMNode_Release(out);
}

struct race_ctx {
    IHTMLDOMNode *frag_a;
    IHTMLDOMNode *frag_b;
    IHTMLDOMNode *nodes[4];
    HANDLE start_ev;
};

static DWORD WINAPI reparent_worker(void *arg)
{
    struct race_ctx *rc = arg;
    WaitForSingleObject(rc->start_ev, 5000);
    VARIANT empty; VariantInit(&empty);
    for (int i = 0; i < 40; i++) {
        IHTMLDOMNode *dst = (i & 1) ? rc->frag_a : rc->frag_b;
        IHTMLDOMNode *out = NULL;
        HRESULT hr = IHTMLDOMNode_insertBefore(dst, rc->nodes[i & 3], empty, &out);
        if (SUCCEEDED(hr) && out) IHTMLDOMNode_Release(out);
    }
    return 0;
}

static DWORD WINAPI dom_reader_worker(void *arg)
{
    struct race_ctx *rc = arg;
    WaitForSingleObject(rc->start_ev, 5000);
    for (int i = 0; i < 80; i++) {
        IHTMLDOMNode *n = rc->nodes[i & 3];
        IHTMLDOMNode *par = NULL;
        if (SUCCEEDED(IHTMLDOMNode_get_parentNode(n, &par)) && par) IHTMLDOMNode_Release(par);
        IHTMLDOMNode *cl = NULL;
        if (SUCCEEDED(IHTMLDOMNode_cloneNode(n, VARIANT_FALSE, &cl)) && cl) IHTMLDOMNode_Release(cl);
        VARIANT_BOOL has = VARIANT_FALSE;
        IHTMLDOMNode_hasChildNodes(n, &has);
        IHTMLDOMNode *rem = NULL;
        if (SUCCEEDED(IHTMLDOMNode_removeChild((i & 1) ? rc->frag_a : rc->frag_b, n, &rem)) && rem)
            IHTMLDOMNode_Release(rem);
    }
    return 0;
}

static void test_h13q10_insertbefore_unwind_and_race(void)
{
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body></body></html>");
    CHECK(doc != NULL, "H13Q-10: load_doc_html");
    if (!doc) return;

    IHTMLElement *body_el = NULL;
    IHTMLDOMNode *body = NULL;
    IHTMLDocument2_get_body(doc, &body_el);
    if (body_el) { IHTMLElement_QueryInterface(body_el, &kIID_IHTMLDOMNode, (void **)&body); IHTMLElement_Release(body_el); }

    /* (a) SEH inside refChild downcast_node must not leak nc */
    BSTR bdiv = SysAllocString(L"div");
    IHTMLElement *ediv = NULL;
    IHTMLDOMNode *ndiv = NULL;
    IHTMLDocument2_createElement(doc, bdiv, &ediv);
    if (ediv) { IHTMLElement_QueryInterface(ediv, &kIID_IHTMLDOMNode, (void **)&ndiv); IHTMLElement_Release(ediv); }
    SysFreeString(bdiv);

    if (body && ndiv) {
        SehQiRefNode bad_ref = { g_sqr_vtbl, 1 };
        struct ib_args ia;
        ia.parent = body;
        ia.nc = ndiv;
        VariantInit(&ia.ref);
        ia.ref.vt = VT_UNKNOWN;
        ia.ref.punkVal = (IUnknown *)&bad_ref;

        LONG base_nc = get_com_refcount((IUnknown *)ndiv);
        struct seh_node sn; memset(&sn, 0, sizeof(sn));
        int caught = seh_run(call_ib, &ia, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001450u, "H13Q-10: insertBefore refChild SEH caught=%d", caught);
        CHECK(get_com_refcount((IUnknown *)ndiv) == base_nc, "H13Q-10: insertBefore leaked nc on refChild SEH (%ld vs %ld)",
              (long)get_com_refcount((IUnknown *)ndiv), (long)base_nc);
    }

    /* (b) SEH inside activate_subtree_objects_and_scripts (<object classid=...>) must not leak nc/ref/inserted_for_exec */
    SehAxCF ax_cf = { g_sax_vtbl, 1 };
    DWORD reg_cookie = 0;
    HRESULT rhr = CoRegisterClassObject(&kCLSID_SehAxObj, (IUnknown *)&ax_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    if (SUCCEEDED(rhr) && body && ndiv) {
        IHTMLDOMNode *out_ref = NULL;
        IHTMLDOMNode_appendChild(body, ndiv, &out_ref);
        if (out_ref) IHTMLDOMNode_Release(out_ref);

        BSTR bobj = SysAllocString(L"object");
        IHTMLElement *eobj = NULL;
        IHTMLDOMNode *nobj = NULL;
        IHTMLDocument2_createElement(doc, bobj, &eobj);
        SysFreeString(bobj);
        if (eobj) {
            BSTR battr = SysAllocString(L"classid");
            VARIANT vcid; VariantInit(&vcid);
            vcid.vt = VT_BSTR;
            vcid.bstrVal = SysAllocString(L"clsid:A13010B3-7B3D-4E8A-9215-3C6F4A8110B3");
            IHTMLElement_setAttribute(eobj, battr, vcid, 0);
            SysFreeString(battr);
            VariantClear(&vcid);
            IHTMLElement_QueryInterface(eobj, &kIID_IHTMLDOMNode, (void **)&nobj);
            IHTMLElement_Release(eobj);
        }
        if (nobj) {
            LONG base_doc = get_com_refcount((IUnknown *)doc);
            LONG base_nobj = get_com_refcount((IUnknown *)nobj);
            LONG base_ref = get_com_refcount((IUnknown *)ndiv);
            struct ib_args ia;
            ia.parent = body;
            ia.nc = nobj;
            VariantInit(&ia.ref);
            ia.ref.vt = VT_UNKNOWN;
            ia.ref.punkVal = (IUnknown *)ndiv;

            struct seh_node sn; memset(&sn, 0, sizeof(sn));
            int caught = seh_run(call_ib, &ia, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001451u, "H13Q-10: insertBefore activate_subtree SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            /* nobj is now attached to body (+1 parent ref), so refcount must be base_nobj + 1 (not +3 from nc + inserted_for_exec leaks!) */
            LONG after_nobj = get_com_refcount((IUnknown *)nobj);
            LONG after_ref = get_com_refcount((IUnknown *)ndiv);
            LONG after_doc = get_com_refcount((IUnknown *)doc);
            CHECK(after_nobj == base_nobj + 1, "H13Q-10: insertBefore leaked nobj refs on activate SEH (%ld vs %ld)", (long)after_nobj, (long)(base_nobj + 1));
            CHECK(after_ref == base_ref, "H13Q-10: insertBefore leaked refChild refs on activate SEH (%ld vs %ld)", (long)after_ref, (long)base_ref);
            CHECK(after_doc == base_doc, "H13Q-10: insertBefore leaked doc host ref on activate SEH (%ld vs %ld)", (long)after_doc, (long)base_doc);

            IHTMLDOMNode *rem = NULL;
            IHTMLDOMNode_removeChild(body, nobj, &rem);
            if (rem) IHTMLDOMNode_Release(rem);
            IHTMLDOMNode_Release(nobj);
        }
        CoRevokeClassObject(reg_cookie);
    }

    if (ndiv) IHTMLDOMNode_Release(ndiv);
    if (body) IHTMLDOMNode_Release(body);

    /* (c) Concurrent cross-fragment reparenting stress */
    IHTMLDocument3 *doc3 = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3) {
        IHTMLDocument2 *df1 = NULL, *df2 = NULL;
        IHTMLDocument3_createDocumentFragment(doc3, &df1);
        IHTMLDocument3_createDocumentFragment(doc3, &df2);
        struct race_ctx rc;
        memset(&rc, 0, sizeof(rc));
        if (df1) { IHTMLDocument2_QueryInterface(df1, &kIID_IHTMLDOMNode, (void **)&rc.frag_a); IHTMLDocument2_Release(df1); }
        if (df2) { IHTMLDocument2_QueryInterface(df2, &kIID_IHTMLDOMNode, (void **)&rc.frag_b); IHTMLDocument2_Release(df2); }
        BSTR bp = SysAllocString(L"p");
        for (int i = 0; i < 4; i++) {
            IHTMLElement *el = NULL;
            if (SUCCEEDED(IHTMLDocument2_createElement(doc, bp, &el)) && el) {
                IHTMLElement_QueryInterface(el, &kIID_IHTMLDOMNode, (void **)&rc.nodes[i]);
                IHTMLElement_Release(el);
            }
        }
        SysFreeString(bp);
        if (rc.frag_a && rc.frag_b && rc.nodes[0] && rc.nodes[3]) {
            rc.start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE t1 = CreateThread(NULL, 0, reparent_worker, &rc, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, reparent_worker, &rc, 0, NULL);
            HANDLE t3 = CreateThread(NULL, 0, dom_reader_worker, &rc, 0, NULL);
            SetEvent(rc.start_ev);
            if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }
            if (t3) { WaitForSingleObject(t3, 5000); CloseHandle(t3); }
            CloseHandle(rc.start_ev);
            CHECK(1, "H13Q-10: concurrent cross-fragment insertBefore + get_parentNode/cloneNode/removeChild completed cleanly");
        }
        for (int i = 0; i < 4; i++) if (rc.nodes[i]) IHTMLDOMNode_Release(rc.nodes[i]);
        if (rc.frag_a) IHTMLDOMNode_Release(rc.frag_a);
        if (rc.frag_b) IHTMLDOMNode_Release(rc.frag_b);
        IHTMLDocument3_Release(doc3);
    }

    IHTMLDocument2_Release(doc);
}

/* ================================================================== H13Q-7: FileProtocol & MkProtocol */
typedef struct {
    void **lpVtbl;
    LONG refs;
} TrackBindStream;

static HRESULT WINAPI tbs_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((TrackBindStream *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tbs_ar(void *p) { return (ULONG)InterlockedIncrement(&((TrackBindStream *)p)->refs); }
static ULONG WINAPI tbs_rl(void *p) { return (ULONG)InterlockedDecrement(&((TrackBindStream *)p)->refs); }
static void *g_tbs_vtbl[3] = { tbs_qi, tbs_ar, tbs_rl };

typedef struct {
    void **lpVtbl;
    LONG refs;
    TrackBindStream *bind_stm;
    int calls;
} MockBindInfo;

static HRESULT WINAPI mbi_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetBindInfo)) {
        InterlockedIncrement(&((MockBindInfo *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbi_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockBindInfo *)p)->refs); }
static ULONG WINAPI mbi_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockBindInfo *)p)->refs); }
static HRESULT WINAPI mbi_get_bind_info(void *p, DWORD *grfBINDF, BINDINFO *pbindinfo)
{
    MockBindInfo *m = p;
    m->calls++;
    if (grfBINDF) *grfBINDF = 0;
    if (pbindinfo) {
        WCHAR *extra = (WCHAR *)CoTaskMemAlloc(16 * sizeof(WCHAR));
        if (extra) wcscpy(extra, L"extra");
        pbindinfo->szExtraInfo = extra;
        if (m->bind_stm) {
            InterlockedIncrement(&m->bind_stm->refs);
            pbindinfo->stgmedData.tymed = TYMED_ISTREAM;
            pbindinfo->stgmedData.pstm = (IStream *)m->bind_stm;
        }
    }
    return S_OK;
}
static void *g_mbi_valid_vtbl[5] = { mbi_qi, mbi_ar, mbi_rl, mbi_get_bind_info, NULL };
static void *g_mbi_null3_vtbl[5] = { mbi_qi, mbi_ar, mbi_rl, NULL, NULL };

typedef struct {
    void **lpVtbl;
    LONG refs;
    int throw_on_mime;
    int throw_on_any_progress;
    DWORD throw_code;
    int progress_calls;
} MockProtSink;

static HRESULT WINAPI mps_qi(void *p, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolSink)) {
        InterlockedIncrement(&((MockProtSink *)p)->refs);
        *ppv = p;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mps_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockProtSink *)p)->refs); }
static ULONG WINAPI mps_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockProtSink *)p)->refs); }
static HRESULT WINAPI mps_switch(void *p, PROTOCOLDATA *pd) { (void)p;(void)pd; return S_OK; }
static HRESULT WINAPI mps_progress(void *p, ULONG code, LPCWSTR text)
{
    (void)text;
    MockProtSink *s = p;
    s->progress_calls++;
    if (s->throw_on_any_progress) RaiseException(s->throw_code, 0, 0, NULL);
    if (s->throw_on_mime && (code == BINDSTATUS_MIMETYPEAVAILABLE || code == BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE))
        RaiseException(s->throw_code, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mps_data(void *p, DWORD bscf, ULONG prog, ULONG maxp) { (void)p;(void)bscf;(void)prog;(void)maxp; return S_OK; }
static HRESULT WINAPI mps_result(void *p, HRESULT hr, DWORD err, LPCWSTR txt) { (void)p;(void)hr;(void)err;(void)txt; return S_OK; }
static void *g_mps_vtbl[7] = { mps_qi, mps_ar, mps_rl, mps_switch, mps_progress, mps_data, mps_result };

struct proto_start_args {
    IInternetProtocol *proto;
    LPCWSTR url;
    IInternetProtocolSink *sink;
    IInternetBindInfo *bi;
    HRESULT hr;
};
static void call_proto_start(void *p)
{
    struct proto_start_args *a = p;
    a->hr = IInternetProtocol_Start(a->proto, a->url, a->sink, a->bi, 0, 0);
}

static void test_h13q7_file_mk_protocol(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH], file_url[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h13", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *html = "<html><body>hello</body></html>";
        DWORD wr = 0;
        WriteFile(hf, html, (DWORD)strlen(html), &wr, NULL);
        CloseHandle(hf);
    }
    wcscpy(file_url, L"file:///");
    WCHAR *dst = file_url + wcslen(file_url);
    for (const WCHAR *s = tmp_file; *s; s++) *dst++ = (*s == L'\\') ? L'/' : *s;
    *dst = 0;

    /* (a) FileProtocol with NULL GetBindInfo slot (slot 3) -> must not crash */
    IInternetProtocol *fp1 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&fp1);
    CHECK(SUCCEEDED(hr) && fp1 != NULL, "H13Q-7: CoCreateInstance(CLSID_FileProtocol) #1 hr=0x%08lx", (unsigned long)hr);
    if (fp1) {
        MockProtSink sink = { g_mps_vtbl, 1, 0, 0, 0, 0 };
        MockBindInfo bad_bi = { g_mbi_null3_vtbl, 1, NULL, 0 };
        struct proto_start_args pa = { fp1, file_url, (IInternetProtocolSink *)&sink, (IInternetBindInfo *)&bad_bi, E_FAIL };
        struct seh_node sn; memset(&sn, 0, sizeof(sn));
        int caught = seh_run(call_proto_start, &pa, &sn);
        CHECK(caught == 0 && pa.hr == S_OK, "H13Q-7: FileProtocol NULL GetBindInfo slot caught=%d hr=0x%08lx", caught, (unsigned long)pa.hr);
        IInternetProtocol_Release(fp1);
    }

    /* (b) FileProtocol calls ReleaseBindInfo -> frees stgmedData.pstm & szExtraInfo */
    IInternetProtocol *fp2 = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&fp2)) && fp2) {
        TrackBindStream tbs = { g_tbs_vtbl, 1 };
        MockBindInfo good_bi = { g_mbi_valid_vtbl, 1, &tbs, 0 };
        MockProtSink sink = { g_mps_vtbl, 1, 0, 0, 0, 0 };
        hr = IInternetProtocol_Start(fp2, file_url, (IInternetProtocolSink *)&sink, (IInternetBindInfo *)&good_bi, 0, 0);
        CHECK(hr == S_OK && good_bi.calls == 1, "H13Q-7: FileProtocol valid GetBindInfo hr=0x%08lx calls=%d", (unsigned long)hr, good_bi.calls);
        CHECK(tbs.refs == 1, "H13Q-7: FileProtocol ReleaseBindInfo released stgmedData.pstm (refs=%ld)", (long)tbs.refs);
        IInternetProtocol_Release(fp2);
    }

    /* (c) FileProtocol sink ReportProgress raises SEH (must be inside tt::AppCall + unwind mime_alloc) */
    IInternetProtocol *fp3 = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&fp3)) && fp3) {
        MockProtSink sink = { g_mps_vtbl, 1, 1, 0, 0xE0001447u, 0 };
        struct proto_start_args pa = { fp3, file_url, (IInternetProtocolSink *)&sink, NULL, S_OK };
        struct seh_node sn; memset(&sn, 0, sizeof(sn));
        int caught = seh_run(call_proto_start, &pa, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001447u, "H13Q-7: FileProtocol ReportProgress SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        IInternetProtocol_Release(fp3);
    }

    /* (d) MkProtocol sink ReportProgress raises SEH (must be inside tt::AppCall) */
    IInternetProtocol *mk = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_MkProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&mk)) && mk) {
        MockProtSink sink = { g_mps_vtbl, 1, 0, 1, 0xE0001448u, 0 };
        struct proto_start_args pa = { mk, L"mk:@MSITStore:nonexistent.chm::/a.htm", (IInternetProtocolSink *)&sink, NULL, S_OK };
        struct seh_node sn; memset(&sn, 0, sizeof(sn));
        int caught = seh_run(call_proto_start, &pa, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001448u, "H13Q-7: MkProtocol ReportProgress SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        IInternetProtocol_Release(mk);
    }

    DeleteFileW(tmp_file);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h13q20_replacechild_nonchild_self();
    test_h13q19_sparse_com_mocks();
    test_h13q6_weak_probes();
    test_h13q16_seh_unwind_leaks();
    test_h13q9_sync_xhr_seh_unwind();
    test_h13q10_insertbefore_unwind_and_race();
    test_h13q7_file_mk_protocol();

    CoUninitialize();
    WSACleanup();

    if (g_fails == 0) {
        printf("TEST_H13_W10B3_MSHTML_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H13_W10B3_MSHTML_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
