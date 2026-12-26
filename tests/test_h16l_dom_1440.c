/*
 * Regression test for Hunt-16 P5B MSHTML DOM/Doc/Events/Location/XHR findings (H16L-18, H16L-23):
 *   1. mshtml_dom.cpp:
 *      - DomNode::Invoke(appendChild/removeChild/contains) missing SelfPin (re-entrant Release UAF)
 *        and post-AppCall raw guest writes into *res (PAGE_READONLY -> E_POINTER, 0 SIGSEGV, 0 leak).
 *      - Direct downcast_node callers (removeChild, replaceChild, contains, isEqualNode, isSameNode,
 *        compareDocumentPosition, HtmlTxtRangeObj::compareEndPoints) missing SelfPin + post-AppCall raw writes.
 *   2. mshtml_doc.cpp:
 *      - HostSecMgrSub::QueryCustomPolicy(CONFIRMSAFETY) post-AppCall raw writes to *ppPolicy/*pcbPolicy.
 *      - addref_guest_sp_dc (IHlinkTarget::GetBrowseContext) post-AppCall raw write to *pp + ref leak.
 *      - IOleDocument::CreateView missing UnwindHostPinDc + post-AppCall raw write to *ppView.
 *   3. mshtml_events.cpp:
 *      - StoreConnPointObj::Advise missing SelfPin (re-entrant CP Release UAF) + tt_mshtml_ev_cp_advise
 *        post-AppCall raw write to *cookie (must rollback sink registration & return E_POINTER).
 *      - tt_mshtml_ev_attach post-AppCall raw write to *pfResult.
 *      - tt_mshtml_fire_event_on_chain post-AppCall raw write to *pfCancelled.
 *   4. mshtml_location.cpp:
 *      - IHTMLWindow2::get_external post-AppCall raw write on E_NOINTERFACE and S_OK.
 *      - IHTMLWindow7::put_performance missing WinSelfPin across VariantCopy AddRef.
 *   5. mshtml_xhr.cpp:
 *      - get_handler_var (get_onreadystatechange) post-AppCall raw write to *p + ref leak.
 *      - put_onreadystatechange missing SelfPin across handler AddRef.
 *      - HtmlXhrObj::Release() SEH unwind leak (releasing onreadystatechange throws SEH -> ontimeout still released).
 *      - get_responseXML: H16S-HOST-MALLOC-GUEST (.rodata kLoadXml passed to GetIDsOfNames -> must be
 *        guest-addressable VirtualQuery memory) + post-AppCall raw write to *p (PAGE_READONLY -> E_POINTER, 0 leak).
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

static const GUID kCLSID_HTMLDocument   = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_DOMDocument    = { 0x2933BF90, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID kIID_IXMLDOMDocument  = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID kIID_IHTMLDOMNode     = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode3    = { 0x305106E0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLElement     = { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLElement2    = { 0x3050F434, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLElement3    = { 0x3050F673, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLWindow5     = { 0x3051040E, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLWindow7     = { 0x305104B7, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXhrFactory  = { 0x3051040C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXhr         = { 0x3051040A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLXhr2        = { 0x30510482, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHlinkTarget     = { 0x79EAC9C4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IOleDocument     = { 0xB722BCC5, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };
static const GUID kIID_IHostSecMgr      = { 0x3AF280B6, 0xCB3F, 0x11D0, { 0x89,0x1E,0x00,0xC0,0x4F,0xB6,0xBF,0xC4 } };
static const GUID kIID_IObjectSafety    = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kGUID_ConfirmSafety   = { 0x10200490, 0xFA38, 0x11D0, { 0xAC,0x0E,0x00,0xA0,0xC9,0x0F,0xFF,0xC0 } };
static const GUID kIID_IDocHostUIHand   = { 0xBD3F23C0, 0xD43E, 0x11CF, { 0x89,0x3B,0x00,0xAA,0x00,0xBD,0xCE,0x1A } };
static const GUID kDIID_HTMLElemEvents2 = { 0x3050F60F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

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

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void protect_ro(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
}

static void protect_rw(void *page)
{
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
}

static IHTMLDocument2 *create_doc(void)
{
    IHTMLDocument2 *doc = NULL;
    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        IPersistStreamInit_InitNew(psi);
        IPersistStreamInit_Release(psi);
    }
    return doc;
}

/* ================================================================== Case 1: mshtml_dom.cpp */

typedef struct {
    IUnknown iface;
    LONG refs;
    IUnknown *forward_target;   /* target to delegate QI to (e.g. a real DomNode) */
    IUnknown *release_on_qi;    /* object to Release() once during QI (tests SelfPin!) */
    void *protect_page;         /* page to flip PAGE_READONLY during QI (tests post-AppCall raw write!) */
    int qi_calls;
    int riid_in_guest_vm;       /* Finding 5: VirtualQuery(riid) == MEM_COMMIT */
    int fail_qi_with_bogus_out; /* Finding 1b: return E_NOINTERFACE with bogus non-null *ppv */
    int return_self_on_domnode; /* Finding 1a: return self for IHTMLDOMNode, forward priv IID */
    int throw_on_release;       /* Finding 1a: raise SEH inside Release() */
} DomEvilArg;

static HRESULT WINAPI dom_evil_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    DomEvilArg *self = (DomEvilArg *)iface;
    *ppv = NULL;
    self->qi_calls++;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(riid, &mbi, sizeof(mbi)) != 0 && mbi.State == MEM_COMMIT)
        self->riid_in_guest_vm++;
    if (self->fail_qi_with_bogus_out) {
        *ppv = (void *)(uintptr_t)0xDEADBEEFu;
        return E_NOINTERFACE;
    }
    if (self->release_on_qi) {
        IUnknown *rel = self->release_on_qi;
        self->release_on_qi = NULL;
        IUnknown_Release(rel);
    }
    if (self->protect_page) {
        void *pg = self->protect_page;
        self->protect_page = NULL;
        protect_ro(pg);
    }
    if (self->return_self_on_domnode && IsEqualGUID(riid, &kIID_IHTMLDOMNode)) {
        InterlockedIncrement(&self->refs);
        *ppv = iface;
        return S_OK;
    }
    if (self->forward_target)
        return IUnknown_QueryInterface(self->forward_target, riid, ppv);
    return E_NOINTERFACE;
}
static ULONG WINAPI dom_evil_addref(IUnknown *iface)
{
    DomEvilArg *self = (DomEvilArg *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI dom_evil_release(IUnknown *iface)
{
    DomEvilArg *self = (DomEvilArg *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(0xE0001619u, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_dom_evil_vtbl = { dom_evil_qi, dom_evil_addref, dom_evil_release };

typedef struct {
    IDispatch *pdisp;
    DISPID dispid;
    DISPPARAMS *dp;
    VARIANT *res;
} SehInvokeArg;

static void seh_invoke_fn(void *arg)
{
    SehInvokeArg *a = (SehInvokeArg *)arg;
    IDispatch_Invoke(a->pdisp, a->dispid, &IID_NULL, 0, DISPATCH_METHOD, a->dp, a->res, NULL, NULL);
}

typedef struct {
    IDispatch iface;
    LONG refs;
    IUnknown *release_on_addref;
} SoleDropDisp;

static HRESULT WINAPI sd_qi(IDispatch *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((SoleDropDisp *)i)->refs);
        *p = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sd_addref(IDispatch *i)
{
    SoleDropDisp *self = (SoleDropDisp *)i;
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->release_on_addref) {
        IUnknown *rel = self->release_on_addref;
        self->release_on_addref = NULL;
        IUnknown_Release(rel);
    }
    return r;
}
static ULONG WINAPI sd_release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((SoleDropDisp *)i)->refs); }
static HRESULT WINAPI sd_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI sd_gti(IDispatch *i, UINT x, LCID l, ITypeInfo **t) { (void)i; (void)x; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sd_gid(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI sd_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)i; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return S_OK; }
static IDispatchVtbl g_sd_vtbl = { sd_qi, sd_addref, sd_release, sd_gtic, sd_gti, sd_gid, sd_invoke };

static void test_mshtml_dom(void)
{
    IHTMLDocument2 *doc = create_doc();
    CHECK(doc != NULL, "dom: create_doc");
    if (!doc) return;

    void *page = alloc_page();
    CHECK(page != NULL, "dom: alloc_page");
    if (!page) { IHTMLDocument2_Release(doc); return; }

    /* 1a. DomNode::Invoke(appendChild): SelfPin across QI + post-AppCall raw write to res */
    {
        BSTR bdiv = SysAllocString(L"DIV");
        BSTR bspan = SysAllocString(L"SPAN");
        IHTMLElement *parent_el = NULL, *child_el = NULL;
        CHECK(SUCCEEDED(IHTMLDocument2_createElement(doc, bdiv, &parent_el)) && parent_el, "dom: createElement parent");
        CHECK(SUCCEEDED(IHTMLDocument2_createElement(doc, bspan, &child_el)) && child_el, "dom: createElement child");
        SysFreeString(bdiv);
        SysFreeString(bspan);

        if (parent_el && child_el) {
            IDispatch *pdisp = NULL;
            IHTMLDOMNode *pnode = NULL;
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(parent_el, &IID_IDispatch, (void **)&pdisp)) && pdisp, "dom: QI IDispatch");
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(parent_el, &kIID_IHTMLDOMNode, (void **)&pnode)) && pnode, "dom: QI IHTMLDOMNode");
            /* Release parent_el and pnode so pdisp holds the SOLE external ref on parent DomNode! */
            IHTMLElement_Release(parent_el);
            IHTMLDOMNode_Release(pnode);

            ULONG child_refs_before = com_refcount((IUnknown *)child_el);

            DomEvilArg evil = { { &g_dom_evil_vtbl }, 1, (IUnknown *)child_el, (IUnknown *)pdisp, page, 0, 0, 0, 0, 0 };
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_UNKNOWN;
            arg.punkVal = &evil.iface;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT *res = (VARIANT *)page;
            VariantInit(res);

            /* Invoke appendChild (0x8001041C): evil QI drops pdisp's sole ref AND flips res PAGE_READONLY */
            HRESULT hr = IDispatch_Invoke(pdisp, (DISPID)0x8001041Cu, &IID_NULL, 0, DISPATCH_METHOD, &dp, res, NULL, NULL);
            CHECK(hr == E_POINTER, "dom: Invoke(appendChild) RO res hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(evil.qi_calls >= 1, "dom: Invoke(appendChild) evil QI called (%d)", evil.qi_calls);
            CHECK(evil.riid_in_guest_vm == evil.qi_calls, "dom: REFIID in guest VM (%d/%d)", evil.riid_in_guest_vm, evil.qi_calls);
            /* pdisp was released inside QI and parent had no other external refs -> destroyed when Invoke returns,
             * which also drops parent's ref to child_el. Verify out_n wasn't leaked! */
            ULONG child_refs_after = com_refcount((IUnknown *)child_el);
            CHECK(child_refs_after == child_refs_before, "dom: Invoke(appendChild) leaked child ref (%lu vs %lu)",
                  (unsigned long)child_refs_after, (unsigned long)child_refs_before);
            IHTMLElement_Release(child_el);
            protect_rw(page);
        }
    }

    /* 1a2. DomNode::Invoke(appendChild) failing QI with bogus non-null *ppv + SEH in arg Release must not leak out_n */
    {
        BSTR bdiv = SysAllocString(L"DIV");
        BSTR bspan = SysAllocString(L"SPAN");
        IHTMLElement *parent_el = NULL, *child_el = NULL;
        IHTMLDocument2_createElement(doc, bdiv, &parent_el);
        IHTMLDocument2_createElement(doc, bspan, &child_el);
        SysFreeString(bdiv);
        SysFreeString(bspan);
        if (parent_el && child_el) {
            IDispatch *pdisp = NULL;
            IHTMLElement_QueryInterface(parent_el, &IID_IDispatch, (void **)&pdisp);
            /* Bogus non-null *ppv on E_NOINTERFACE must be rejected cleanly */
            DomEvilArg bogus = { { &g_dom_evil_vtbl }, 1, NULL, NULL, NULL, 0, 0, 1, 0, 0 };
            VARIANT arg; VariantInit(&arg); arg.vt = VT_UNKNOWN; arg.punkVal = &bogus.iface;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            HRESULT hr = IDispatch_Invoke(pdisp, (DISPID)0x8001041Cu, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "dom: Invoke(appendChild) failed QI w/ bogus out hr=0x%08lx", (unsigned long)hr);

            /* SEH in nc->Release() after appendChild succeeds must not leak out_n */
            ULONG child_before = com_refcount((IUnknown *)child_el);
            DomEvilArg thrower = { { &g_dom_evil_vtbl }, 1, (IUnknown *)child_el, NULL, NULL, 0, 0, 0, 1, 1 };
            arg.punkVal = &thrower.iface;
            SehInvokeArg sia = { pdisp, (DISPID)0x8001041Cu, &dp, &res };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_invoke_fn, &sia, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001619u, "dom: Invoke(appendChild) nc Release SEH caught=%d code=0x%lx",
                  caught, (unsigned long)sn.code);
            /* parent_el holds 1 child ref; out_n must have been released by out_u -> child_before + 1 */
            ULONG child_after = com_refcount((IUnknown *)child_el);
            CHECK(child_after == child_before + 1, "dom: Invoke(appendChild) SEH leaked out_n (%lu vs %lu)",
                  (unsigned long)child_after, (unsigned long)(child_before + 1));

            IDispatch_Release(pdisp);
            IHTMLElement_Release(child_el);
            IHTMLElement_Release(parent_el);
        }
    }

    /* 1a3. Sole-ref SelfPin in IHTMLElement::setAttribute & IHTMLDOMAttribute::put_nodeValue */
    {
        BSTR bdiv = SysAllocString(L"DIV");
        BSTR bkey = SysAllocString(L"data-k");
        IHTMLElement *el = NULL;
        IHTMLDocument2_createElement(doc, bdiv, &el);
        if (el) {
            SoleDropDisp sd = { { &g_sd_vtbl }, 1, (IUnknown *)el };
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &sd.iface;
            HRESULT hr = IHTMLElement_setAttribute(el, bkey, v, 0);
            CHECK(SUCCEEDED(hr), "dom: setAttribute sole-ref SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(sd.release_on_addref == NULL && sd.refs == 1, "dom: setAttribute sole-ref dropped & cleaned (%ld)", (long)sd.refs);
        }
        IHTMLElement *el2 = NULL;
        IHTMLDocument2_createElement(doc, bdiv, &el2);
        if (el2) {
            VARIANT vs; VariantInit(&vs); vs.vt = VT_BSTR; vs.bstrVal = SysAllocString(L"v");
            IHTMLElement_setAttribute(el2, bkey, vs, 0);
            VariantClear(&vs);
            IHTMLDOMNode *n2 = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(el2, &kIID_IHTMLDOMNode, (void **)&n2)) && n2) {
                IDispatch *attrs_d = NULL;
                if (SUCCEEDED(IHTMLDOMNode_get_attributes(n2, &attrs_d)) && attrs_d) {
                    IHTMLAttributeCollection *ac = NULL;
                    if (SUCCEEDED(IDispatch_QueryInterface(attrs_d, &IID_IHTMLAttributeCollection, (void **)&ac)) && ac) {
                        VARIANT vk; VariantInit(&vk); vk.vt = VT_BSTR; vk.bstrVal = bkey;
                        IDispatch *ad = NULL;
                        if (SUCCEEDED(IHTMLAttributeCollection_item(ac, &vk, &ad)) && ad) {
                            IHTMLDOMAttribute *attr = NULL;
                            if (SUCCEEDED(IDispatch_QueryInterface(ad, &IID_IHTMLDOMAttribute, (void **)&attr)) && attr) {
                                IDispatch_Release(ad); ad = NULL;
                                IHTMLAttributeCollection_Release(ac); ac = NULL;
                                IDispatch_Release(attrs_d); attrs_d = NULL;
                                IHTMLDOMNode_Release(n2); n2 = NULL;
                                IHTMLElement_Release(el2); el2 = NULL;
                                SoleDropDisp sd2 = { { &g_sd_vtbl }, 1, (IUnknown *)attr };
                                VARIANT v2; VariantInit(&v2); v2.vt = VT_DISPATCH; v2.pdispVal = &sd2.iface;
                                HRESULT hr = IHTMLDOMAttribute_put_nodeValue(attr, v2);
                                CHECK(SUCCEEDED(hr), "dom: DomAttr::put_nodeValue sole-ref SelfPin hr=0x%08lx", (unsigned long)hr);
                                CHECK(sd2.release_on_addref == NULL && sd2.refs == 1,
                                      "dom: DomAttr::put_nodeValue cleaned (%ld)", (long)sd2.refs);
                            }
                            if (ad) IDispatch_Release(ad);
                        }
                        if (ac) IHTMLAttributeCollection_Release(ac);
                    }
                    if (attrs_d) IDispatch_Release(attrs_d);
                }
                if (n2) IHTMLDOMNode_Release(n2);
            }
            if (el2) IHTMLElement_Release(el2);
        }
        SysFreeString(bdiv);
        SysFreeString(bkey);
    }

    /* 1b. DomNode::Invoke(removeChild) + DomNode::Invoke(contains) post-AppCall raw write + SelfPin */
    {
        BSTR bdiv = SysAllocString(L"DIV");
        BSTR bp = SysAllocString(L"P");
        IHTMLElement *parent_el = NULL, *child_el = NULL;
        IHTMLDocument2_createElement(doc, bdiv, &parent_el);
        IHTMLDocument2_createElement(doc, bp, &child_el);
        SysFreeString(bdiv);
        SysFreeString(bp);

        if (parent_el && child_el) {
            IHTMLDOMNode *pnode = NULL, *cnode = NULL, *out_n = NULL;
            IHTMLElement_QueryInterface(parent_el, &kIID_IHTMLDOMNode, (void **)&pnode);
            IHTMLElement_QueryInterface(child_el, &kIID_IHTMLDOMNode, (void **)&cnode);
            IHTMLDOMNode_appendChild(pnode, cnode, &out_n);
            if (out_n) IHTMLDOMNode_Release(out_n);

            /* Invoke(contains) (DISPID 72) with RO res */
            IDispatch *pdisp = NULL;
            IHTMLElement_QueryInterface(parent_el, &IID_IDispatch, (void **)&pdisp);
            DomEvilArg evil_c = { { &g_dom_evil_vtbl }, 1, (IUnknown *)child_el, NULL, page, 0, 0, 0, 0, 0 };
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_UNKNOWN;
            arg.punkVal = &evil_c.iface;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT *res = (VARIANT *)page;
            VariantInit(res);
            HRESULT hr = IDispatch_Invoke(pdisp, 72, &IID_NULL, 0, DISPATCH_METHOD, &dp, res, NULL, NULL);
            CHECK(hr == E_POINTER, "dom: Invoke(contains) RO res hr=0x%08lx", (unsigned long)hr);
            protect_rw(page);

            /* Invoke(removeChild) (0x8001041D) with RO res */
            ULONG child_refs_attached = com_refcount((IUnknown *)child_el);
            DomEvilArg evil_r = { { &g_dom_evil_vtbl }, 1, (IUnknown *)cnode, NULL, page, 0, 0, 0, 0, 0 };
            arg.punkVal = &evil_r.iface;
            VariantInit(res);
            hr = IDispatch_Invoke(pdisp, (DISPID)0x8001041Du, &IID_NULL, 0, DISPATCH_METHOD, &dp, res, NULL, NULL);
            CHECK(hr == E_POINTER, "dom: Invoke(removeChild) RO res hr=0x%08lx", (unsigned long)hr);
            /* Child was detached from parent AND out_n must be released on poke failure -> refcount drops by 1 */
            ULONG child_refs_detached = com_refcount((IUnknown *)child_el);
            CHECK(child_refs_detached == child_refs_attached - 1,
                  "dom: Invoke(removeChild) leaked out_n ref (%lu vs %lu)",
                  (unsigned long)child_refs_detached, (unsigned long)(child_refs_attached - 1));
            protect_rw(page);

            /* Direct IHTMLDOMNode::removeChild + IHTMLElement::contains + IHTMLDOMNode3::isEqualNode */
            IHTMLDOMNode_appendChild(pnode, cnode, &out_n);
            if (out_n) IHTMLDOMNode_Release(out_n);
            DomEvilArg evil_d1 = { { &g_dom_evil_vtbl }, 1, (IUnknown *)cnode, NULL, page, 0, 0, 0, 0, 0 };
            hr = IHTMLDOMNode_removeChild(pnode, (IHTMLDOMNode *)&evil_d1.iface, (IHTMLDOMNode **)page);
            CHECK(hr == E_POINTER, "dom: direct removeChild RO out hr=0x%08lx", (unsigned long)hr);
            protect_rw(page);

            DomEvilArg evil_d2 = { { &g_dom_evil_vtbl }, 1, (IUnknown *)child_el, NULL, page, 0, 0, 0, 0, 0 };
            hr = IHTMLElement_contains(parent_el, (IHTMLElement *)&evil_d2.iface, (VARIANT_BOOL *)page);
            CHECK(hr == E_POINTER, "dom: direct contains RO out hr=0x%08lx", (unsigned long)hr);
            protect_rw(page);

            IHTMLDOMNode3 *pnode3 = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(parent_el, &kIID_IHTMLDOMNode3, (void **)&pnode3)) && pnode3) {
                DomEvilArg evil_d3 = { { &g_dom_evil_vtbl }, 1, (IUnknown *)cnode, NULL, page, 0, 0, 0, 0, 0 };
                hr = IHTMLDOMNode3_isEqualNode(pnode3, (IHTMLDOMNode3 *)&evil_d3.iface, (VARIANT_BOOL *)page);
                CHECK(hr == E_POINTER, "dom: isEqualNode RO out hr=0x%08lx", (unsigned long)hr);
                protect_rw(page);

                DomEvilArg evil_d4 = { { &g_dom_evil_vtbl }, 1, (IUnknown *)cnode, NULL, page, 0, 0, 0, 0, 0 };
                hr = IHTMLDOMNode3_isSameNode(pnode3, (IHTMLDOMNode3 *)&evil_d4.iface, (VARIANT_BOOL *)page);
                CHECK(hr == E_POINTER, "dom: isSameNode RO out hr=0x%08lx", (unsigned long)hr);
                protect_rw(page);

                DomEvilArg evil_d5 = { { &g_dom_evil_vtbl }, 1, (IUnknown *)cnode, NULL, page, 0, 0, 0, 0, 0 };
                hr = IHTMLDOMNode3_compareDocumentPosition(pnode3, (IHTMLDOMNode *)&evil_d5.iface, (unsigned short *)page);
                CHECK(hr == E_POINTER, "dom: compareDocumentPosition RO out hr=0x%08lx", (unsigned long)hr);
                protect_rw(page);
                IHTMLDOMNode3_Release(pnode3);
            }

            IDispatch_Release(pdisp);
            IHTMLDOMNode_Release(cnode);
            IHTMLDOMNode_Release(pnode);
            IHTMLElement_Release(child_el);
            IHTMLElement_Release(parent_el);
        }
    }

    VirtualFree(page, 0, MEM_RELEASE);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== Case 2: mshtml_doc.cpp */

typedef struct {
    IObjectSafety iface;
    LONG refs;
    void *protect_page;
    int riid_checks;
    int riid_in_guest_vm;
} EvilSafetyObj;

static HRESULT WINAPI evil_safety_qi(IObjectSafety *iface, REFIID riid, void **ppv)
{
    EvilSafetyObj *self = (EvilSafetyObj *)iface;
    *ppv = NULL;
    self->riid_checks++;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(riid, &mbi, sizeof(mbi)) != 0 && mbi.State == MEM_COMMIT)
        self->riid_in_guest_vm++;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IObjectSafety)) {
        InterlockedIncrement(&self->refs);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_safety_addref(IObjectSafety *iface)
{
    return (ULONG)InterlockedIncrement(&((EvilSafetyObj *)iface)->refs);
}
static ULONG WINAPI evil_safety_release(IObjectSafety *iface)
{
    return (ULONG)InterlockedDecrement(&((EvilSafetyObj *)iface)->refs);
}
static HRESULT WINAPI evil_safety_get(IObjectSafety *iface, REFIID riid, DWORD *sup, DWORD *ena)
{
    (void)iface; (void)riid;
    *sup = 0x0Fu;
    *ena = 0;
    return S_OK;
}
static HRESULT WINAPI evil_safety_set(IObjectSafety *iface, REFIID riid, DWORD mask, DWORD ena)
{
    EvilSafetyObj *self = (EvilSafetyObj *)iface;
    (void)riid; (void)mask; (void)ena;
    if (self->protect_page) {
        void *pg = self->protect_page;
        self->protect_page = NULL;
        protect_ro(pg);
    }
    return S_OK;
}
static IObjectSafetyVtbl g_evil_safety_vtbl = {
    evil_safety_qi, evil_safety_addref, evil_safety_release,
    evil_safety_get, evil_safety_set
};

typedef struct {
    IUnknown iface;
    LONG refs;
    void *protect_on_addref;
    int addref_armed;
    int throw_on_release;
} EvilAddRefUnk;

static HRESULT WINAPI evil_ar_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_ar_addref(IUnknown *iface)
{
    EvilAddRefUnk *self = (EvilAddRefUnk *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->addref_armed && self->protect_on_addref) {
        self->addref_armed = 0;
        protect_ro(self->protect_on_addref);
    }
    return r;
}
static ULONG WINAPI evil_ar_release(IUnknown *iface)
{
    EvilAddRefUnk *self = (EvilAddRefUnk *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(0xE000161Bu, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_evil_ar_vtbl = { evil_ar_qi, evil_ar_addref, evil_ar_release };

static void seh_rel_doc_unk(void *arg)
{
    IUnknown_Release((IUnknown *)arg);
}

static void test_mshtml_doc(void)
{
    IHTMLDocument2 *doc = create_doc();
    CHECK(doc != NULL, "doc: create_doc");
    if (!doc) return;

    void *page = alloc_page();
    CHECK(page != NULL, "doc: alloc_page");
    if (!page) { IHTMLDocument2_Release(doc); return; }

    /* 2a. QueryCustomPolicy(CONFIRMSAFETY) post-AppCall raw writes to *ppPolicy / *pcbPolicy */
    IServiceProvider *sp = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IServiceProvider, (void **)&sp)) && sp, "doc: QI ISP");
    if (sp) {
        IInternetHostSecurityManager *sm = NULL;
        CHECK(SUCCEEDED(IServiceProvider_QueryService(sp, &kIID_IHostSecMgr, &kIID_IHostSecMgr, (void **)&sm)) && sm, "doc: QS IHostSecMgr");
        if (sm) {
            struct { GUID clsid; IUnknown *pUnk; DWORD dwFlags; } ctx;
            memset(&ctx, 0, sizeof(ctx));
            EvilSafetyObj safety = { { &g_evil_safety_vtbl }, 1, page, 0, 0 };
            ctx.pUnk = (IUnknown *)&safety.iface;
            ctx.dwFlags = 1;

            BYTE **ppPol = (BYTE **)page;
            DWORD *pcbPol = (DWORD *)((BYTE *)page + 64);
            HRESULT hr = IInternetHostSecurityManager_QueryCustomPolicy(
                sm, &kGUID_ConfirmSafety, ppPol, pcbPol, (BYTE *)&ctx, sizeof(ctx), 0);
            CHECK(hr == E_POINTER, "doc: QueryCustomPolicy RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(safety.refs == 1, "doc: QueryCustomPolicy leaked safety ref (%ld)", (long)safety.refs);
            CHECK(safety.riid_checks >= 2 && safety.riid_in_guest_vm == safety.riid_checks,
                  "doc: QueryCustomPolicy REFIID in guest VM (%d/%d)", safety.riid_in_guest_vm, safety.riid_checks);
            protect_rw(page);
            IInternetHostSecurityManager_Release(sm);
        }
        IServiceProvider_Release(sp);
    }

    /* 2b. IHlinkTarget::GetBrowseContext (addref_guest_sp_dc) post-AppCall raw write + ref release */
    {
        typedef HRESULT (WINAPI *hlt_set_fn)(IUnknown *, IUnknown *);
        typedef HRESULT (WINAPI *hlt_get_fn)(IUnknown *, IUnknown **);
        IUnknown *hlt = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IHlinkTarget, (void **)&hlt)) && hlt) {
            void **vt = *(void ***)hlt;
            hlt_set_fn set_bc = (hlt_set_fn)vt[3];
            hlt_get_fn get_bc = (hlt_get_fn)vt[4];
            EvilAddRefUnk bc = { { &g_evil_ar_vtbl }, 1, page, 0, 0 };
            CHECK(SUCCEEDED(set_bc(hlt, &bc.iface)), "doc: SetBrowseContext");
            CHECK(bc.refs == 2, "doc: SetBrowseContext refs=%ld", (long)bc.refs);
            bc.addref_armed = 1;
            HRESULT hr = get_bc(hlt, (IUnknown **)page);
            CHECK(hr == E_POINTER, "doc: GetBrowseContext RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(bc.refs == 2, "doc: GetBrowseContext leaked extra ref (%ld vs 2)", (long)bc.refs);
            protect_rw(page);
            set_bc(hlt, NULL);
            CHECK(bc.refs == 1, "doc: SetBrowseContext(NULL) refs=%ld", (long)bc.refs);
            IUnknown_Release(hlt);
        }
    }

    /* 2c. IOleDocument::CreateView post-AppCall raw write + ref cleanup */
    {
        IOleDocument *od = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IOleDocument, (void **)&od)) && od) {
            ULONG doc_refs_before = com_refcount((IUnknown *)doc);
            EvilAddRefUnk site = { { &g_evil_ar_vtbl }, 1, page, 1, 0 };
            HRESULT hr = IOleDocument_CreateView(od, (IOleInPlaceSite *)&site.iface, NULL, 0, (IOleDocumentView **)page);
            CHECK(hr == E_POINTER, "doc: CreateView RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            ULONG doc_refs_after = com_refcount((IUnknown *)doc);
            CHECK(doc_refs_after == doc_refs_before, "doc: CreateView leaked doc ref (%lu vs %lu)",
                  (unsigned long)doc_refs_after, (unsigned long)doc_refs_before);
            protect_rw(page);
            IOleDocument_Release(od);
        }
    }

    /* 2d. ~DocExtensionsImpl() SEH unwind: throwing in view_adv_sink Release must still release browse_ctx */
    {
        IHTMLDocument2 *doc_seh = create_doc();
        if (doc_seh) {
            typedef HRESULT (WINAPI *hlt_set_fn)(IUnknown *, IUnknown *);
            IUnknown *hlt = NULL;
            IViewObject *vo = NULL;
            EvilAddRefUnk bc_s = { { &g_evil_ar_vtbl }, 1, NULL, 0, 0 };
            EvilAddRefUnk vs_s = { { &g_evil_ar_vtbl }, 1, NULL, 0, 0 };
            if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc_seh, &kIID_IHlinkTarget, (void **)&hlt)) && hlt) {
                hlt_set_fn set_bc = (hlt_set_fn)((*(void ***)hlt)[3]);
                set_bc(hlt, &bc_s.iface);
                IUnknown_Release(hlt);
            }
            if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc_seh, &IID_IViewObject, (void **)&vo)) && vo) {
                IViewObject_SetAdvise(vo, DVASPECT_CONTENT, 0, (IAdviseSink *)&vs_s.iface);
                IViewObject_Release(vo);
            }
            CHECK(bc_s.refs == 2 && vs_s.refs == 2, "doc: 2d setup refs bc=%ld vs=%ld", (long)bc_s.refs, (long)vs_s.refs);
            vs_s.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_rel_doc_unk, doc_seh, &sn);
            CHECK(caught == 1 && sn.code == 0xE000161Bu, "doc: ~DocExtensionsImpl SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(vs_s.refs == 1, "doc: ~DocExtensionsImpl dropped view_adv_sink (%ld)", (long)vs_s.refs);
            CHECK(bc_s.refs == 1, "doc: ~DocExtensionsImpl SEH leaked browse_ctx (%ld vs 1)", (long)bc_s.refs);
        }
    }

    VirtualFree(page, 0, MEM_RELEASE);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== Case 3: mshtml_events.cpp */

typedef struct {
    IDispatch iface;
    LONG refs;
    IUnknown *release_on_qi;
    void *protect_on_qi;
    void *protect_on_addref;
    void *protect_on_invoke;
    int invoke_calls;
} EvilEvSink;

static HRESULT WINAPI evil_ev_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    EvilEvSink *self = (EvilEvSink *)iface;
    *ppv = NULL;
    if (self->release_on_qi) {
        IUnknown *rel = self->release_on_qi;
        self->release_on_qi = NULL;
        IUnknown_Release(rel);
    }
    if (self->protect_on_qi) {
        void *pg = self->protect_on_qi;
        self->protect_on_qi = NULL;
        protect_ro(pg);
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&self->refs);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_ev_addref(IDispatch *iface)
{
    EvilEvSink *self = (EvilEvSink *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->protect_on_addref) {
        void *pg = self->protect_on_addref;
        self->protect_on_addref = NULL;
        protect_ro(pg);
    }
    return r;
}
static ULONG WINAPI evil_ev_release(IDispatch *iface)
{
    return (ULONG)InterlockedDecrement(&((EvilEvSink *)iface)->refs);
}
static HRESULT WINAPI evil_ev_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI evil_ev_gti(IDispatch *i, UINT x, LCID l, ITypeInfo **t) { (void)i; (void)x; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI evil_ev_gid(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI evil_ev_invoke(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    EvilEvSink *self = (EvilEvSink *)iface;
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    self->invoke_calls++;
    if (self->protect_on_invoke) {
        void *pg = self->protect_on_invoke;
        self->protect_on_invoke = NULL;
        protect_ro(pg);
    }
    return S_OK;
}
static IDispatchVtbl g_evil_ev_vtbl = {
    evil_ev_qi, evil_ev_addref, evil_ev_release,
    evil_ev_gtic, evil_ev_gti, evil_ev_gid, evil_ev_invoke
};

static void test_mshtml_events(void)
{
    IHTMLDocument2 *doc = create_doc();
    CHECK(doc != NULL, "events: create_doc");
    if (!doc) return;

    void *page = alloc_page();
    CHECK(page != NULL, "events: alloc_page");
    if (!page) { IHTMLDocument2_Release(doc); return; }

    BSTR bdiv = SysAllocString(L"DIV");
    IHTMLElement *el = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_createElement(doc, bdiv, &el)) && el, "events: createElement");
    SysFreeString(bdiv);

    if (el) {
        /* 3a. StoreConnPointObj::Advise: SelfPin across sink QI + post-AppCall raw write to *cookie + rollback */
        IConnectionPointContainer *cpc = NULL;
        CHECK(SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc, "events: QI ICPC");
        if (cpc) {
            IConnectionPoint *cp = NULL;
            CHECK(SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_HTMLElemEvents2, &cp)) && cp, "events: FindCP");
            if (cp) {
                /* cp holds sole ref; evil sink QI drops cp's ref AND makes cookie page RO! */
                EvilEvSink sink = { { &g_evil_ev_vtbl }, 1, (IUnknown *)cp, page, NULL, NULL, 0 };
                HRESULT hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink.iface, (DWORD *)page);
                CHECK(hr == E_POINTER, "events: CP::Advise RO cookie hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                CHECK(sink.refs == 1, "events: CP::Advise leaked sink ref after rollback (%ld)", (long)sink.refs);
                protect_rw(page);
                /* cp was already released inside evil_ev_qi! */
            }
            IConnectionPointContainer_Release(cpc);
        }

        /* 3b. attachEvent post-AppCall raw write to *pfResult */
        IHTMLElement2 *el2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &kIID_IHTMLElement2, (void **)&el2)) && el2) {
            BSTR bev = SysAllocString(L"onclick");
            EvilEvSink sink = { { &g_evil_ev_vtbl }, 1, NULL, NULL, page, NULL, 0 };
            HRESULT hr = IHTMLElement2_attachEvent(el2, bev, &sink.iface, (VARIANT_BOOL *)page);
            CHECK(hr == E_POINTER, "events: attachEvent RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(sink.refs == 1, "events: attachEvent leaked sink ref (%ld)", (long)sink.refs);
            protect_rw(page);

            /* 3c. fireEvent post-AppCall raw write to *pfCancelled */
            EvilEvSink h = { { &g_evil_ev_vtbl }, 1, NULL, NULL, NULL, page, 0 };
            VARIANT_BOOL ok_vb = VARIANT_FALSE;
            CHECK(SUCCEEDED(IHTMLElement2_attachEvent(el2, bev, &h.iface, &ok_vb)) && ok_vb == VARIANT_TRUE, "events: attachEvent ok");
            IHTMLElement3 *el3 = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(el, &kIID_IHTMLElement3, (void **)&el3)) && el3) {
                VARIANT empty;
                VariantInit(&empty);
                hr = IHTMLElement3_fireEvent(el3, bev, &empty, (VARIANT_BOOL *)page);
                CHECK(hr == E_POINTER, "events: fireEvent RO pfCancelled hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                CHECK(h.invoke_calls == 1, "events: fireEvent handler invoked (%d)", h.invoke_calls);
                protect_rw(page);
                IHTMLElement3_Release(el3);
            }
            IHTMLElement2_detachEvent(el2, bev, &h.iface);
            SysFreeString(bev);
            IHTMLElement2_Release(el2);
        }
        IHTMLElement_Release(el);
    }

    /* 3d. HtmlEventObj::put_returnValue sole-ref SelfPin across VariantCopy AddRef */
    {
        IHTMLDocument4 *doc4 = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument4, (void **)&doc4)) && doc4) {
            IHTMLEventObj *ev = NULL;
            if (SUCCEEDED(IHTMLDocument4_createEventObject(doc4, NULL, &ev)) && ev) {
                SoleDropDisp sd = { { &g_sd_vtbl }, 1, (IUnknown *)ev };
                VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = &sd.iface;
                HRESULT hr = IHTMLEventObj_put_returnValue(ev, v);
                CHECK(SUCCEEDED(hr), "events: HtmlEventObj::put_returnValue sole-ref SelfPin hr=0x%08lx", (unsigned long)hr);
                CHECK(sd.release_on_addref == NULL && sd.refs == 1,
                      "events: HtmlEventObj::put_returnValue cleaned (%ld)", (long)sd.refs);
            }
            IHTMLDocument4_Release(doc4);
        }
    }

    VirtualFree(page, 0, MEM_RELEASE);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== Case 4: mshtml_location.cpp */

typedef struct {
    IDocHostUIHandler iface;
    LONG refs;
    void *protect_page;
    HRESULT ret_hr;
    IDispatch *ret_ext;
    int skip_addref_ret_ext; /* Finding 2: write unowned pointer on hr < 0 */
    int throw_on_release;    /* Finding 2: SEH in uih->Release() */
} EvilUIHandler;

static HRESULT WINAPI evil_uih_qi(IDocHostUIHandler *iface, REFIID riid, void **ppv)
{
    EvilUIHandler *self = (EvilUIHandler *)iface;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IDocHostUIHand)) {
        InterlockedIncrement(&self->refs);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_uih_addref(IDocHostUIHandler *iface) { return (ULONG)InterlockedIncrement(&((EvilUIHandler *)iface)->refs); }
static ULONG WINAPI evil_uih_release(IDocHostUIHandler *iface)
{
    EvilUIHandler *self = (EvilUIHandler *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(0xE000161Au, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI evil_uih_get_external(IDocHostUIHandler *iface, IDispatch **ppDispatch)
{
    EvilUIHandler *self = (EvilUIHandler *)iface;
    if (self->ret_ext) {
        if (!self->skip_addref_ret_ext) IDispatch_AddRef(self->ret_ext);
        *ppDispatch = self->ret_ext;
    }
    if (self->protect_page) {
        void *pg = self->protect_page;
        self->protect_page = NULL;
        protect_ro(pg);
    }
    return self->ret_hr;
}
static IDocHostUIHandlerVtbl g_evil_uih_vtbl = {
    evil_uih_qi, evil_uih_addref, evil_uih_release,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    evil_uih_get_external, NULL, NULL
};

typedef struct {
    IOleClientSite iface;
    LONG refs;
    EvilUIHandler *uih;
} EvilClientSite;

static HRESULT WINAPI evil_cs_qi(IOleClientSite *iface, REFIID riid, void **ppv)
{
    EvilClientSite *self = (EvilClientSite *)iface;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IOleClientSite)) {
        InterlockedIncrement(&self->refs);
        *ppv = iface;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IDocHostUIHand) && self->uih) {
        InterlockedIncrement(&self->uih->refs);
        *ppv = &self->uih->iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_cs_addref(IOleClientSite *iface) { return (ULONG)InterlockedIncrement(&((EvilClientSite *)iface)->refs); }
static ULONG WINAPI evil_cs_release(IOleClientSite *iface) { return (ULONG)InterlockedDecrement(&((EvilClientSite *)iface)->refs); }
static IOleClientSiteVtbl g_evil_cs_vtbl = {
    evil_cs_qi, evil_cs_addref, evil_cs_release,
    NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    IDispatch iface;
    LONG refs;
    IUnknown *release_on_addref;
} EvilRelOnAddRefDisp;

static HRESULT WINAPI evil_road_qi(IDispatch *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((EvilRelOnAddRefDisp *)i)->refs);
        *p = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_road_addref(IDispatch *i)
{
    EvilRelOnAddRefDisp *self = (EvilRelOnAddRefDisp *)i;
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->release_on_addref) {
        IUnknown *rel = self->release_on_addref;
        self->release_on_addref = NULL;
        IUnknown_Release(rel);
    }
    return r;
}
static ULONG WINAPI evil_road_release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((EvilRelOnAddRefDisp *)i)->refs); }
static IDispatchVtbl g_evil_road_vtbl = {
    evil_road_qi, evil_road_addref, evil_road_release,
    evil_ev_gtic, evil_ev_gti, evil_ev_gid, evil_ev_invoke
};

typedef struct {
    IHTMLWindow2 *win;
    IDispatch **out;
} SehGetExtArg;

static void seh_get_ext_fn(void *arg)
{
    SehGetExtArg *a = (SehGetExtArg *)arg;
    IHTMLWindow2_get_external(a->win, a->out);
}

static void test_mshtml_location(void)
{
    IHTMLDocument2 *doc = create_doc();
    CHECK(doc != NULL, "loc: create_doc");
    if (!doc) return;

    void *page = alloc_page();
    CHECK(page != NULL, "loc: alloc_page");
    if (!page) { IHTMLDocument2_Release(doc); return; }

    EvilUIHandler uih = { { &g_evil_uih_vtbl }, 1, NULL, E_NOINTERFACE, NULL, 0, 0 };
    EvilClientSite cs = { { &g_evil_cs_vtbl }, 1, &uih };
    IOleObject *ole = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IOleObject, (void **)&ole)) && ole, "loc: QI IOleObject");
    if (ole) {
        CHECK(SUCCEEDED(IOleObject_SetClientSite(ole, &cs.iface)), "loc: SetClientSite");
    }

    IHTMLWindow2 *win = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win, "loc: get_parentWindow");
    if (win) {
        /* 4a. get_external: E_NOINTERFACE with RO out page -> E_POINTER, 0 SIGSEGV */
        uih.protect_page = page;
        uih.ret_hr = E_NOINTERFACE;
        uih.ret_ext = NULL;
        HRESULT hr = IHTMLWindow2_get_external(win, (IDispatch **)page);
        CHECK(hr == E_POINTER, "loc: get_external(E_NOINTERFACE) RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
        protect_rw(page);

        /* 4b. get_external: S_OK with RO out page -> E_POINTER, 0 SIGSEGV, releases returned ext */
        EvilRelOnAddRefDisp ext_obj = { { &g_evil_road_vtbl }, 1, NULL };
        uih.protect_page = page;
        uih.ret_hr = S_OK;
        uih.ret_ext = &ext_obj.iface;
        hr = IHTMLWindow2_get_external(win, (IDispatch **)page);
        CHECK(hr == E_POINTER, "loc: get_external(S_OK) RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
        CHECK(ext_obj.refs == 1, "loc: get_external(S_OK) leaked ext ref (%ld)", (long)ext_obj.refs);
        protect_rw(page);

        /* 4b2. get_external: failing GetExternal writes unowned *ppDispatch + uih->Release throws SEH -> must NOT release unowned ext! */
        {
            EvilRelOnAddRefDisp unowned_ext = { { &g_evil_road_vtbl }, 1, NULL };
            uih.protect_page = NULL;
            uih.ret_hr = E_FAIL;
            uih.ret_ext = &unowned_ext.iface;
            uih.skip_addref_ret_ext = 1;
            uih.throw_on_release = 1;
            IDispatch *out_ext = NULL;
            SehGetExtArg sga = { win, &out_ext };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_get_ext_fn, &sga, &sn);
            CHECK(caught == 1 && sn.code == 0xE000161Au, "loc: get_external uih Release SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(unowned_ext.refs == 1, "loc: get_external released unowned ext on hr<0 SEH (%ld vs 1)", (long)unowned_ext.refs);
            uih.skip_addref_ret_ext = 0;
            uih.ret_ext = NULL;
        }

        /* 4c. IHTMLWindow7::put_performance genuine sole-ref SelfPin across VariantCopy AddRef */
        {
            IHTMLDocument2 *doc2 = create_doc();
            IHTMLWindow2 *w2 = NULL;
            IHTMLWindow7 *win7 = NULL;
            if (doc2 && SUCCEEDED(IHTMLDocument2_get_parentWindow(doc2, &w2)) && w2) {
                if (SUCCEEDED(IHTMLWindow2_QueryInterface(w2, &kIID_IHTMLWindow7, (void **)&win7)) && win7) {
                    /* Release w2 AND doc2 so win7 holds the GENUINE sole remaining ref to HtmlWindowObj! */
                    IHTMLWindow2_Release(w2); w2 = NULL;
                    IHTMLDocument2_Release(doc2); doc2 = NULL;
                    CHECK(com_refcount((IUnknown *)win7) == 1, "loc: put_performance win7 sole ref=%lu", (unsigned long)com_refcount((IUnknown *)win7));
                    EvilRelOnAddRefDisp perf_obj = { { &g_evil_road_vtbl }, 1, (IUnknown *)win7 };
                    VARIANT vp;
                    VariantInit(&vp);
                    vp.vt = VT_DISPATCH;
                    vp.pdispVal = &perf_obj.iface;
                    hr = IHTMLWindow7_put_performance(win7, vp);
                    CHECK(SUCCEEDED(hr), "loc: put_performance sole-ref SelfPin hr=0x%08lx", (unsigned long)hr);
                    CHECK(perf_obj.release_on_addref == NULL && perf_obj.refs == 1,
                          "loc: put_performance sole-ref cleaned (%ld)", (long)perf_obj.refs);
                }
                if (w2) IHTMLWindow2_Release(w2);
            }
            if (doc2) IHTMLDocument2_Release(doc2);
        }
        IHTMLWindow2_Release(win);
    }

    if (ole) {
        IOleObject_SetClientSite(ole, NULL);
        IOleObject_Release(ole);
    }
    VirtualFree(page, 0, MEM_RELEASE);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== Case 5: mshtml_xhr.cpp */

typedef struct {
    IDispatch iface;
    LONG refs;
    void *protect_on_addref;
    IUnknown *release_on_addref;
    int throw_on_release;
    int released_to_base;
} EvilXhrHandler;

static HRESULT WINAPI evil_xh_qi(IDispatch *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((EvilXhrHandler *)i)->refs);
        *p = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_xh_addref(IDispatch *i)
{
    EvilXhrHandler *self = (EvilXhrHandler *)i;
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (self->protect_on_addref) {
        void *pg = self->protect_on_addref;
        self->protect_on_addref = NULL;
        protect_ro(pg);
    }
    if (self->release_on_addref) {
        IUnknown *rel = self->release_on_addref;
        self->release_on_addref = NULL;
        IUnknown_Release(rel);
    }
    return r;
}
static ULONG WINAPI evil_xh_release(IDispatch *i)
{
    EvilXhrHandler *self = (EvilXhrHandler *)i;
    LONG r = InterlockedDecrement(&self->refs);
    if (r == 1) self->released_to_base = 1;
    if (self->throw_on_release) {
        self->throw_on_release = 0;
        RaiseException(0xE0001618u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IDispatchVtbl g_evil_xh_vtbl = {
    evil_xh_qi, evil_xh_addref, evil_xh_release,
    evil_ev_gtic, evil_ev_gti, evil_ev_gid, evil_ev_invoke
};

static void seh_release_unk(void *arg)
{
    IUnknown_Release((IUnknown *)arg);
}

/* Mock DOMDocument registered via CoRegisterClassObject to inspect loadXML string pointer & protect *p */
typedef struct {
    IDispatch iface;
    LONG refs;
    void *protect_page;
    int got_loadxml;
    int loadxml_in_guest_vm;
    WCHAR loadxml_copy[16];
} MockXmlDoc;

static MockXmlDoc *g_mock_xml = NULL;

static HRESULT WINAPI mock_xml_qi(IDispatch *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) || IsEqualGUID(r, &kIID_IXMLDOMDocument)) {
        InterlockedIncrement(&((MockXmlDoc *)i)->refs);
        *p = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_xml_addref(IDispatch *i) { return (ULONG)InterlockedIncrement(&((MockXmlDoc *)i)->refs); }
static ULONG WINAPI mock_xml_release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((MockXmlDoc *)i)->refs); }
static HRESULT WINAPI mock_xml_gid(IDispatch *i, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    MockXmlDoc *self = (MockXmlDoc *)i;
    (void)r; (void)l;
    if (c >= 1 && names && names[0]) {
        self->got_loadxml = 1;
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        /* Host .rodata is NOT in guest VM (VirtualQuery fails or returns MEM_FREE).
         * tt_heap_alloc memory MUST be committed guest memory (MEM_COMMIT). */
        SIZE_T vq = VirtualQuery(names[0], &mbi, sizeof(mbi));
        self->loadxml_in_guest_vm = (vq != 0 && mbi.State == MEM_COMMIT);
        wcsncpy(self->loadxml_copy, names[0], 15);
        self->loadxml_copy[15] = 0;
        if (self->protect_page) {
            void *pg = self->protect_page;
            self->protect_page = NULL;
            protect_ro(pg);
        }
        ids[0] = 101;
        return S_OK;
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI mock_xml_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)i; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (res) { VariantInit(res); res->vt = VT_BOOL; res->boolVal = VARIANT_TRUE; }
    return S_OK;
}
static IDispatchVtbl g_mock_xml_vtbl = {
    mock_xml_qi, mock_xml_addref, mock_xml_release,
    evil_ev_gtic, evil_ev_gti, mock_xml_gid, mock_xml_invoke
};

typedef struct {
    IClassFactory iface;
    LONG refs;
} MockXmlCF;

static HRESULT WINAPI mock_cf_qi(IClassFactory *i, REFIID r, void **p)
{
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&((MockXmlCF *)i)->refs);
        *p = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_cf_addref(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((MockXmlCF *)i)->refs); }
static ULONG WINAPI mock_cf_release(IClassFactory *i) { return (ULONG)InterlockedDecrement(&((MockXmlCF *)i)->refs); }
static HRESULT WINAPI mock_cf_create(IClassFactory *i, IUnknown *outer, REFIID r, void **p)
{
    (void)i; (void)outer;
    *p = NULL;
    if (!g_mock_xml) return E_FAIL;
    return IDispatch_QueryInterface(&g_mock_xml->iface, r, p);
}
static HRESULT WINAPI mock_cf_lock(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static IClassFactoryVtbl g_mock_cf_vtbl = {
    mock_cf_qi, mock_cf_addref, mock_cf_release, mock_cf_create, mock_cf_lock
};

/* Minimal one-shot loopback HTTP server returning "<r/>" */
typedef struct {
    SOCKET lsock;
    unsigned short port;
} MiniHttp;

static DWORD WINAPI mini_http_thread(void *arg)
{
    MiniHttp *h = (MiniHttp *)arg;
    SOCKET cs = accept(h->lsock, NULL, NULL);
    if (cs != INVALID_SOCKET) {
        char buf[512];
        recv(cs, buf, sizeof(buf), 0);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 4\r\nConnection: close\r\n\r\n<r/>";
        send(cs, resp, (int)strlen(resp), 0);
        closesocket(cs);
    }
    closesocket(h->lsock);
    return 0;
}

static IHTMLXMLHttpRequest *create_xhr(IHTMLDocument2 *doc)
{
    IHTMLWindow2 *win = NULL;
    if (FAILED(IHTMLDocument2_get_parentWindow(doc, &win)) || !win) return NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (SUCCEEDED(IHTMLWindow2_QueryInterface(win, &kIID_IHTMLWindow5, (void **)&win5)) && win5) {
        VARIANT vx;
        VariantInit(&vx);
        if (SUCCEEDED(IHTMLWindow5_get_XMLHttpRequest(win5, &vx)) && vx.vt == VT_DISPATCH && vx.pdispVal) {
            IHTMLXMLHttpRequestFactory *fac = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(vx.pdispVal, &kIID_IHTMLXhrFactory, (void **)&fac)) && fac) {
                IHTMLXMLHttpRequestFactory_create(fac, &xhr);
                IHTMLXMLHttpRequestFactory_Release(fac);
            }
            VariantClear(&vx);
        }
        IHTMLWindow5_Release(win5);
    }
    IHTMLWindow2_Release(win);
    return xhr;
}

static void test_mshtml_xhr(void)
{
    IHTMLDocument2 *doc = create_doc();
    CHECK(doc != NULL, "xhr: create_doc");
    if (!doc) return;

    void *page = alloc_page();
    CHECK(page != NULL, "xhr: alloc_page");
    if (!page) { IHTMLDocument2_Release(doc); return; }

    /* 5a. get_handler_var (get_onreadystatechange) post-AppCall raw write + ref leak */
    {
        IHTMLXMLHttpRequest *xhr = create_xhr(doc);
        CHECK(xhr != NULL, "xhr: create_xhr (5a)");
        if (xhr) {
            EvilXhrHandler h = { { &g_evil_xh_vtbl }, 1, NULL, NULL, 0, 0 };
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = &h.iface;
            CHECK(SUCCEEDED(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, v)), "xhr: put_onreadystatechange");
            CHECK(h.refs == 2, "xhr: put_onreadystatechange refs=%ld", (long)h.refs);

            h.protect_on_addref = page;
            HRESULT hr = IHTMLXMLHttpRequest_get_onreadystatechange(xhr, (VARIANT *)page);
            CHECK(hr == E_POINTER, "xhr: get_onreadystatechange RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(h.refs == 2, "xhr: get_onreadystatechange leaked ref (%ld vs 2)", (long)h.refs);
            protect_rw(page);
            IHTMLXMLHttpRequest_Release(xhr);
            CHECK(h.refs == 1, "xhr: release dropped handler (%ld)", (long)h.refs);
        }
    }

    /* 5b. put_onreadystatechange SelfPin across handler AddRef */
    {
        IHTMLXMLHttpRequest *xhr = create_xhr(doc);
        CHECK(xhr != NULL, "xhr: create_xhr (5b)");
        if (xhr) {
            /* xhr has refcount == 1; handler AddRef releases xhr's sole external ref! */
            EvilXhrHandler h = { { &g_evil_xh_vtbl }, 1, NULL, (IUnknown *)xhr, 0, 0 };
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = &h.iface;
            HRESULT hr = IHTMLXMLHttpRequest_put_onreadystatechange(xhr, v);
            CHECK(SUCCEEDED(hr), "xhr: put_onreadystatechange SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(h.release_on_addref == NULL, "xhr: put_onreadystatechange AddRef ran");
            /* xhr was destroyed when put_onreadystatechange returned -> handler released cleanly */
            CHECK(h.refs == 1, "xhr: put_onreadystatechange final handler refs=%ld", (long)h.refs);
        }
    }

    /* 5c. HtmlXhrObj::Release() SEH unwind: throwing in onreadystatechange Release must still release ontimeout */
    {
        IHTMLXMLHttpRequest *xhr = create_xhr(doc);
        CHECK(xhr != NULL, "xhr: create_xhr (5c)");
        if (xhr) {
            IHTMLXMLHttpRequest2 *xhr2 = NULL;
            CHECK(SUCCEEDED(IHTMLXMLHttpRequest_QueryInterface(xhr, &kIID_IHTMLXhr2, (void **)&xhr2)) && xhr2, "xhr: QI XHR2");
            EvilXhrHandler h_rs = { { &g_evil_xh_vtbl }, 1, NULL, NULL, 0, 0 };
            EvilXhrHandler h_to = { { &g_evil_xh_vtbl }, 1, NULL, NULL, 0, 0 };
            VARIANT v1, v2;
            VariantInit(&v1); v1.vt = VT_DISPATCH; v1.pdispVal = &h_rs.iface;
            VariantInit(&v2); v2.vt = VT_DISPATCH; v2.pdispVal = &h_to.iface;
            CHECK(SUCCEEDED(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, v1)), "xhr: set onreadystatechange");
            if (xhr2) {
                CHECK(SUCCEEDED(IHTMLXMLHttpRequest2_put_ontimeout(xhr2, v2)), "xhr: set ontimeout");
                IHTMLXMLHttpRequest2_Release(xhr2);
            }
            /* Arm throw on onreadystatechange Release; verify ontimeout STILL drops to ref 1! */
            h_rs.throw_on_release = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(seh_release_unk, xhr, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001618u, "xhr: Release SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            CHECK(h_rs.refs == 1, "xhr: Release dropped h_rs (%ld)", (long)h_rs.refs);
            CHECK(h_to.refs == 1, "xhr: Release SEH leaked ontimeout (%ld vs 1)", (long)h_to.refs);
        }
    }

    /* 5d. get_responseXML: H16S-HOST-MALLOC-GUEST (loadXML in guest VM) + post-AppCall raw write to *p */
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            int slen = sizeof(sa);
            if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                listen(ls, 1) == 0 && getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
                MiniHttp mh = { ls, ntohs(sa.sin_port) };
                HANDLE th = CreateThread(NULL, 0, mini_http_thread, &mh, 0, NULL);

                IHTMLXMLHttpRequest *xhr = create_xhr(doc);
                if (xhr) {
                    WCHAR url[64];
                    swprintf(url, 64, L"http://127.0.0.1:%u/x.xml", (unsigned)mh.port);
                    BSTR bm = SysAllocString(L"GET");
                    BSTR bu = SysAllocString(url);
                    VARIANT vfalse, vempty;
                    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
                    VariantInit(&vempty);
                    HRESULT hr = IHTMLXMLHttpRequest_open(xhr, bm, bu, vfalse, vempty, vempty);
                    CHECK(SUCCEEDED(hr), "xhr: open sync hr=0x%08lx", (unsigned long)hr);
                    hr = IHTMLXMLHttpRequest_send(xhr, vempty);
                    CHECK(SUCCEEDED(hr), "xhr: send sync hr=0x%08lx", (unsigned long)hr);
                    SysFreeString(bm);
                    SysFreeString(bu);

                    MockXmlDoc mdoc = { { &g_mock_xml_vtbl }, 1, page, 0, 0, { 0 } };
                    MockXmlCF mcf = { { &g_mock_cf_vtbl }, 1 };
                    g_mock_xml = &mdoc;
                    DWORD reg_cookie = 0;
                    HRESULT rhr = CoRegisterClassObject(&kCLSID_DOMDocument, (IUnknown *)&mcf.iface,
                                                        CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
                    CHECK(SUCCEEDED(rhr), "xhr: CoRegisterClassObject hr=0x%08lx", (unsigned long)rhr);

                    hr = IHTMLXMLHttpRequest_get_responseXML(xhr, (IDispatch **)page);
                    CHECK(mdoc.got_loadxml == 1, "xhr: get_responseXML called GetIDsOfNames(loadXML)");
                    CHECK(wcscmp(mdoc.loadxml_copy, L"loadXML") == 0, "xhr: GetIDsOfNames name ok");
                    CHECK(mdoc.loadxml_in_guest_vm == 1, "xhr: H16L-23 loadXML string must be in guest VM (not host .rodata)");
                    CHECK(hr == E_POINTER, "xhr: get_responseXML RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                    CHECK(mdoc.refs == 1, "xhr: get_responseXML leaked xml_disp ref (%ld vs 1)", (long)mdoc.refs);
                    protect_rw(page);

                    if (SUCCEEDED(rhr)) CoRevokeClassObject(reg_cookie);
                    g_mock_xml = NULL;
                    IHTMLXMLHttpRequest_Release(xhr);
                }
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            } else if (ls != INVALID_SOCKET) {
                closesocket(ls);
            }
            WSACleanup();
        }
    }

    VirtualFree(page, 0, MEM_RELEASE);
    IHTMLDocument2_Release(doc);
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        fprintf(stderr, "CoInitializeEx failed\n");
        return 1;
    }

    if (!only || strcmp(only, "dom") == 0)      test_mshtml_dom();
    if (!only || strcmp(only, "doc") == 0)      test_mshtml_doc();
    if (!only || strcmp(only, "events") == 0)   test_mshtml_events();
    if (!only || strcmp(only, "location") == 0) test_mshtml_location();
    if (!only || strcmp(only, "xhr") == 0)      test_mshtml_xhr();

    CoUninitialize();
    if (g_fails == 0 && g_checks > 0) {
        printf("TEST_H16L_DOM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H16L_DOM_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
