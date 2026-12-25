/*
 * Regression test for Hunt-11 Wave 1I (mshtml):
 *   H11W-10 [P1]: ActiveXHost::discover_event_interface probes 21 ITypeInfo slots
 *                 (co_ti + src_ti) before invoking slots 14/19/20, while valid
 *                 22-slot ITypeInfo still binds events cleanly.
 *   H11W-11 [P1]: TEB-less async_fetch_worker pthread never invokes DomNode::Release()
 *                 or guest COM Release(); apartment teardown releases in-flight
 *                 <img>/<link> fetch refs on the apartment thread without crashing or leaking.
 *   H11W-13 [P2]: tt_mshtml_dispatch_event unwinds window.event stack, current_target,
 *                 dispatching state, event COM objects, and IDispatchEx ref on SEH/longjmp
 *                 (both top-level and nested dispatch).
 *   H11W-18 [P3]: In-flight async XHR / XDR workers release their COM refs on the
 *                 apartment thread upon apartment teardown instead of leaking permanently.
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
#include <ocidl.h>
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

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IDocumentEvent = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IEventTarget   = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

/* Custom CLSIDs for H11W-10 */
static const GUID kCLSID_AxTruncCo  = { 0xA1101001, 0x7B3D, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x01 } };
static const GUID kCLSID_AxTruncSrc = { 0xA1101002, 0x7B3D, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x02 } };
static const GUID kCLSID_AxValidTi  = { 0xA1101003, 0x7B3D, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x03 } };
static const GUID kDIID_AxEvents    = { 0xA110100F, 0x7B3D, 0x4E8A, { 0x92,0x15,0x3C,0x6F,0x4A,0x81,0xD2,0x0F } };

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

/* ================================================================== H11W-10: Truncated ITypeInfo vtables */

static volatile LONG g_ti_refs = 0;
static volatile LONG g_ti_get_typeattr_calls = 0;
static volatile LONG g_ax_advise_calls = 0;
static volatile LONG g_ax_unadvise_calls = 0;
static volatile LONG g_ax_obj_refs = 0;
static ITypeInfo *g_src_ti_to_return = NULL;

typedef struct {
    void **lpVtbl;
    LONG refs;
    int is_src;
} MockTi;

static HRESULT WINAPI mti_qi(ITypeInfo *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ITypeInfo)) {
        ITypeInfo_AddRef(p); *v = p; return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_ar(ITypeInfo *p)
{
    MockTi *m = (MockTi *)p;
    InterlockedIncrement(&g_ti_refs);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mti_rl(ITypeInfo *p)
{
    MockTi *m = (MockTi *)p;
    InterlockedDecrement(&g_ti_refs);
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) free(m);
    return (ULONG)r;
}
static HRESULT WINAPI mti_get_ta(ITypeInfo *p, TYPEATTR **pp)
{
    MockTi *m = (MockTi *)p;
    InterlockedIncrement(&g_ti_get_typeattr_calls);
    TYPEATTR *ta = (TYPEATTR *)calloc(1, sizeof(*ta));
    if (!ta) return E_OUTOFMEMORY;
    if (m->is_src) {
        ta->guid = kDIID_AxEvents;
        ta->cFuncs = 1;
    } else {
        ta->cImplTypes = 1;
    }
    *pp = ta;
    return S_OK;
}
static HRESULT WINAPI mti_get_tc(ITypeInfo *p, ITypeComp **pp) { (void)p; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_fd(ITypeInfo *p, UINT idx, FUNCDESC **pp)
{
    (void)p;
    if (idx != 0 || !pp) return TYPE_E_ELEMENTNOTFOUND;
    FUNCDESC *fd = (FUNCDESC *)calloc(1, sizeof(*fd));
    if (!fd) return E_OUTOFMEMORY;
    fd->memid = 777;
    *pp = fd;
    return S_OK;
}
static HRESULT WINAPI mti_get_vd(ITypeInfo *p, UINT i, VARDESC **pp) { (void)p;(void)i; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_names(ITypeInfo *p, MEMBERID id, BSTR *rg, UINT cMax, UINT *pc)
{
    (void)p;(void)id;
    if (!rg || cMax < 1 || !pc) return E_INVALIDARG;
    rg[0] = SysAllocString(L"OnPing");
    *pc = 1;
    return S_OK;
}
static HRESULT WINAPI mti_get_ref_impl(ITypeInfo *p, UINT i, HREFTYPE *hr) { (void)p;(void)i; *hr = 1; return S_OK; }
static HRESULT WINAPI mti_get_impl_flags(ITypeInfo *p, UINT i, INT *fl) { (void)p;(void)i; *fl = IMPLTYPEFLAG_FDEFAULT | IMPLTYPEFLAG_FSOURCE; return S_OK; }
static HRESULT WINAPI mti_get_ids(ITypeInfo *p, LPOLESTR *n, UINT c, MEMBERID *m) { (void)p;(void)n;(void)c;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mti_invoke(ITypeInfo *p, PVOID a, MEMBERID b, WORD c, DISPPARAMS *d, VARIANT *e, EXCEPINFO *f, UINT *g) { (void)p;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_doc(ITypeInfo *p, MEMBERID a, BSTR *b, BSTR *c, DWORD *d, BSTR *e) { (void)p;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_dll(ITypeInfo *p, MEMBERID a, INVOKEKIND b, BSTR *c, BSTR *d, WORD *e) { (void)p;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_refti(ITypeInfo *p, HREFTYPE hr, ITypeInfo **pp)
{
    (void)p;(void)hr;
    if (!g_src_ti_to_return) { *pp = NULL; return E_FAIL; }
    ITypeInfo_AddRef(g_src_ti_to_return);
    *pp = g_src_ti_to_return;
    return S_OK;
}
static HRESULT WINAPI mti_addr(ITypeInfo *p, MEMBERID a, INVOKEKIND b, PVOID *c) { (void)p;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_create_inst(ITypeInfo *p, IUnknown *a, REFIID b, PVOID *c) { (void)p;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mti_mops(ITypeInfo *p, MEMBERID a, BSTR *b) { (void)p;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mti_get_tl(ITypeInfo *p, ITypeLib **a, UINT *b) { (void)p;(void)a;(void)b; return E_NOTIMPL; }
static void WINAPI mti_rel_ta(ITypeInfo *p, TYPEATTR *ta) { (void)p; free(ta); }
static void WINAPI mti_rel_fd(ITypeInfo *p, FUNCDESC *fd) { (void)p; free(fd); }
static void WINAPI mti_rel_vd(ITypeInfo *p, VARDESC *vd) { (void)p; free(vd); }

static ITypeInfoVtbl g_full_ti_vtbl = {
    mti_qi, mti_ar, mti_rl,
    mti_get_ta, mti_get_tc, mti_get_fd, mti_get_vd,
    mti_get_names, mti_get_ref_impl, mti_get_impl_flags,
    mti_get_ids, mti_invoke, mti_get_doc, mti_get_dll,
    mti_get_refti, mti_addr, mti_create_inst, mti_mops,
    mti_get_tl, mti_rel_ta, mti_rel_fd, mti_rel_vd
};

/* Allocate a 12-slot vtable right before a PAGE_NOACCESS guard page so probing
 * 12 slots succeeds, while slot 14/19/20 is unmapped (guaranteed crash if unprobed). */
static void **alloc_trunc12_ti_vtbl(void **out_base)
{
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!mem) return NULL;
    DWORD oldp = 0;
    VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **vtbl = (void **)(mem + 4096 - 12 * sizeof(void *));
    memcpy(vtbl, &g_full_ti_vtbl, 12 * sizeof(void *));
    *out_base = mem;
    return vtbl;
}

static MockTi *make_mock_ti(void **vtbl, int is_src)
{
    MockTi *m = (MockTi *)calloc(1, sizeof(*m));
    m->lpVtbl = vtbl;
    m->refs = 1;
    m->is_src = is_src;
    InterlockedIncrement(&g_ti_refs);
    return m;
}

/* Mock ActiveX control implementing IUnknown, IProvideClassInfo, IConnectionPointContainer, IConnectionPoint */
typedef struct MockAx {
    IProvideClassInfo pci;
    IConnectionPointContainer cpc;
    IConnectionPoint cp;
    LONG refs;
    int mode; /* 0 = trunc co_ti, 1 = trunc src_ti, 2 = valid full ti */
    void *guard_base;
    void **trunc_vtbl;
    IUnknown *advised_sink;
} MockAx;

static MockAx *ax_from_pci(IProvideClassInfo *p) { return (MockAx *)((char *)p - offsetof(MockAx, pci)); }
static MockAx *ax_from_cpc(IConnectionPointContainer *p) { return (MockAx *)((char *)p - offsetof(MockAx, cpc)); }
static MockAx *ax_from_cp(IConnectionPoint *p) { return (MockAx *)((char *)p - offsetof(MockAx, cp)); }

static ULONG ax_addref(MockAx *o)
{
    InterlockedIncrement(&g_ax_obj_refs);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG ax_release(MockAx *o)
{
    InterlockedDecrement(&g_ax_obj_refs);
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        if (o->advised_sink) IUnknown_Release(o->advised_sink);
        if (o->guard_base) VirtualFree(o->guard_base, 0, MEM_RELEASE);
        free(o);
    }
    return (ULONG)r;
}
static HRESULT ax_qi(MockAx *o, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IProvideClassInfo)) {
        ax_addref(o); *v = &o->pci; return S_OK;
    }
    if (IsEqualIID(r, &IID_IConnectionPointContainer)) {
        ax_addref(o); *v = &o->cpc; return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}

static HRESULT WINAPI ax_pci_qi(IProvideClassInfo *p, REFIID r, void **v) { return ax_qi(ax_from_pci(p), r, v); }
static ULONG   WINAPI ax_pci_ar(IProvideClassInfo *p) { return ax_addref(ax_from_pci(p)); }
static ULONG   WINAPI ax_pci_rl(IProvideClassInfo *p) { return ax_release(ax_from_pci(p)); }
static HRESULT WINAPI ax_pci_get_ci(IProvideClassInfo *p, ITypeInfo **ppTI)
{
    MockAx *o = ax_from_pci(p);
    if (!ppTI) return E_POINTER;
    if (o->mode == 0) {
        *ppTI = (ITypeInfo *)make_mock_ti(o->trunc_vtbl, 0);
        return S_OK;
    }
    if (g_src_ti_to_return) { ITypeInfo_Release(g_src_ti_to_return); g_src_ti_to_return = NULL; }
    if (o->mode == 1) {
        g_src_ti_to_return = (ITypeInfo *)make_mock_ti(o->trunc_vtbl, 1);
    } else {
        g_src_ti_to_return = (ITypeInfo *)make_mock_ti((void **)&g_full_ti_vtbl, 1);
    }
    *ppTI = (ITypeInfo *)make_mock_ti((void **)&g_full_ti_vtbl, 0);
    return S_OK;
}
static IProvideClassInfoVtbl g_ax_pci_vtbl = { ax_pci_qi, ax_pci_ar, ax_pci_rl, ax_pci_get_ci };

static HRESULT WINAPI ax_cpc_qi(IConnectionPointContainer *p, REFIID r, void **v) { return ax_qi(ax_from_cpc(p), r, v); }
static ULONG   WINAPI ax_cpc_ar(IConnectionPointContainer *p) { return ax_addref(ax_from_cpc(p)); }
static ULONG   WINAPI ax_cpc_rl(IConnectionPointContainer *p) { return ax_release(ax_from_cpc(p)); }
static HRESULT WINAPI ax_cpc_enum(IConnectionPointContainer *p, IEnumConnectionPoints **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_cpc_find(IConnectionPointContainer *p, REFIID riid, IConnectionPoint **ppCP)
{
    MockAx *o = ax_from_cpc(p);
    if (!ppCP) return E_POINTER;
    if (IsEqualIID(riid, &kDIID_AxEvents)) {
        ax_addref(o);
        *ppCP = &o->cp;
        return S_OK;
    }
    *ppCP = NULL;
    return CONNECT_E_NOCONNECTION;
}
static IConnectionPointContainerVtbl g_ax_cpc_vtbl = { ax_cpc_qi, ax_cpc_ar, ax_cpc_rl, ax_cpc_enum, ax_cpc_find };

static HRESULT WINAPI ax_cp_qi(IConnectionPoint *p, REFIID r, void **v) { return ax_qi(ax_from_cp(p), r, v); }
static ULONG   WINAPI ax_cp_ar(IConnectionPoint *p) { return ax_addref(ax_from_cp(p)); }
static ULONG   WINAPI ax_cp_rl(IConnectionPoint *p) { return ax_release(ax_from_cp(p)); }
static HRESULT WINAPI ax_cp_gid(IConnectionPoint *p, IID *id) { (void)p; *id = kDIID_AxEvents; return S_OK; }
static HRESULT WINAPI ax_cp_gcpc(IConnectionPoint *p, IConnectionPointContainer **c) { MockAx *o = ax_from_cp(p); ax_addref(o); *c = &o->cpc; return S_OK; }
static HRESULT WINAPI ax_cp_advise(IConnectionPoint *p, IUnknown *sink, DWORD *cookie)
{
    MockAx *o = ax_from_cp(p);
    InterlockedIncrement(&g_ax_advise_calls);
    if (o->advised_sink) IUnknown_Release(o->advised_sink);
    o->advised_sink = sink;
    if (sink) IUnknown_AddRef(sink);
    if (cookie) *cookie = 101;
    return S_OK;
}
static HRESULT WINAPI ax_cp_unadvise(IConnectionPoint *p, DWORD cookie)
{
    MockAx *o = ax_from_cp(p);
    (void)cookie;
    InterlockedIncrement(&g_ax_unadvise_calls);
    if (o->advised_sink) { IUnknown_Release(o->advised_sink); o->advised_sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI ax_cp_enum(IConnectionPoint *p, IEnumConnections **e) { (void)p; if (e) *e = NULL; return E_NOTIMPL; }
static IConnectionPointVtbl g_ax_cp_vtbl = { ax_cp_qi, ax_cp_ar, ax_cp_rl, ax_cp_gid, ax_cp_gcpc, ax_cp_advise, ax_cp_unadvise, ax_cp_enum };

typedef struct { IClassFactory cf; int mode; } AxFactory;
static HRESULT WINAPI cf_qi(IClassFactory *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *v = p; return S_OK; }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_ar(IClassFactory *p) { (void)p; return 2; }
static ULONG WINAPI cf_rl(IClassFactory *p) { (void)p; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *p, IUnknown *outer, REFIID riid, void **ppv)
{
    AxFactory *f = (AxFactory *)p;
    if (outer) return CLASS_E_NOAGGREGATION;
    MockAx *o = (MockAx *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->pci.lpVtbl = &g_ax_pci_vtbl;
    o->cpc.lpVtbl = &g_ax_cpc_vtbl;
    o->cp.lpVtbl  = &g_ax_cp_vtbl;
    o->refs = 1;
    o->mode = f->mode;
    InterlockedIncrement(&g_ax_obj_refs);
    if (o->mode == 0 || o->mode == 1) {
        o->trunc_vtbl = alloc_trunc12_ti_vtbl(&o->guard_base);
        if (!o->trunc_vtbl) { ax_release(o); return E_OUTOFMEMORY; }
    }
    HRESULT hr = ax_qi(o, riid, ppv);
    ax_release(o);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *p, BOOL b) { (void)p;(void)b; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_ar, cf_rl, cf_create, cf_lock };

static void test_h11w10_mode(int mode, const GUID *clsid, const char *clsid_str, const char *label)
{
    AxFactory fac = { { &g_cf_vtbl }, mode };
    DWORD reg = 0;
    CHECK(CoRegisterClassObject(clsid, (IUnknown *)&fac.cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK,
          "%s: CoRegisterClassObject", label);

    g_ti_refs = 0;
    g_ti_get_typeattr_calls = 0;
    g_ax_advise_calls = 0;
    g_ax_unadvise_calls = 0;
    g_ax_obj_refs = 0;

    char html[512];
    snprintf(html, sizeof(html),
             "<html><body>"
             "<object id=\"axobj\" classid=\"clsid:%s\"></object>"
             "<script for=\"axobj\" event=\"OnPing\" language=\"JavaScript\">window.gotPing = 1;</script>"
             "</body></html>",
             clsid_str);

    IHTMLDocument2 *doc = load_doc_html(html);
    CHECK(doc != NULL, "%s: load_doc_html succeeded without crashing", label);
    if (g_src_ti_to_return) { ITypeInfo_Release(g_src_ti_to_return); g_src_ti_to_return = NULL; }
    if (doc) {
        IHTMLDocument2_Release(doc);
        pump_messages(32);
    }

    if (mode == 0) {
        CHECK(g_ti_get_typeattr_calls == 0, "%s: truncated co_ti rejected before GetTypeAttr (got %ld)", label, g_ti_get_typeattr_calls);
        CHECK(g_ax_advise_calls == 0, "%s: truncated co_ti did not advise", label);
    } else if (mode == 1) {
        CHECK(g_ti_get_typeattr_calls == 1, "%s: valid co_ti queried once, truncated src_ti rejected before GetTypeAttr (got %ld)", label, g_ti_get_typeattr_calls);
        CHECK(g_ax_advise_calls == 0, "%s: truncated src_ti did not advise", label);
    } else {
        CHECK(g_ti_get_typeattr_calls == 2, "%s: full co_ti + src_ti queried (got %ld)", label, g_ti_get_typeattr_calls);
        CHECK(g_ax_advise_calls == 1 && g_ax_unadvise_calls == 1, "%s: full ITypeInfo advised/unadvised cleanly (%ld/%ld)",
              label, g_ax_advise_calls, g_ax_unadvise_calls);
    }
    CHECK(g_ti_refs == 0, "%s: ITypeInfo refs == 0 (got %ld)", label, g_ti_refs);
    CHECK(g_ax_obj_refs == 0, "%s: MockAx refs == 0 (got %ld)", label, g_ax_obj_refs);
    CoRevokeClassObject(reg);
}

/* ================================================================== Loopback hold-open HTTP server (H11W-11 & H11W-18) */

typedef struct {
    SOCKET listen_sock;
    unsigned short port;
    HANDLE ev_accepted;
    HANDLE ev_release;
    HANDLE thread;
    volatile LONG expect_conns;
    volatile LONG got_conns;
} HoldServer;

static DWORD WINAPI hold_server_proc(void *arg)
{
    HoldServer *s = (HoldServer *)arg;
    SOCKET clients[4] = { INVALID_SOCKET, INVALID_SOCKET, INVALID_SOCKET, INVALID_SOCKET };
    int n = 0;
    while (n < s->expect_conns && n < 4) {
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        /* Drain initial HTTP request bytes non-blocking/briefly so client is parked waiting for response */
        char buf[512];
        int r = recv(c, buf, sizeof(buf), 0);
        (void)r;
        clients[n++] = c;
        if (InterlockedIncrement(&s->got_conns) >= s->expect_conns)
            SetEvent(s->ev_accepted);
    }
    WaitForSingleObject(s->ev_release, 3000);
    for (int i = 0; i < n; i++) closesocket(clients[i]);
    return 0;
}

static int hold_server_start(HoldServer *s, LONG expect_conns)
{
    memset(s, 0, sizeof(*s));
    s->expect_conns = expect_conns;
    s->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s->listen_sock == INVALID_SOCKET) return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s->listen_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s->listen_sock, 4) != 0) {
        closesocket(s->listen_sock);
        s->listen_sock = INVALID_SOCKET;
        return 0;
    }
    int alen = sizeof(addr);
    getsockname(s->listen_sock, (struct sockaddr *)&addr, &alen);
    s->port = ntohs(addr.sin_port);
    s->ev_accepted = CreateEventW(NULL, TRUE, FALSE, NULL);
    s->ev_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    s->thread = CreateThread(NULL, 0, hold_server_proc, s, 0, NULL);
    return s->thread != NULL;
}

static void hold_server_stop(HoldServer *s)
{
    if (s->ev_release) SetEvent(s->ev_release);
    if (s->listen_sock != INVALID_SOCKET) { closesocket(s->listen_sock); s->listen_sock = INVALID_SOCKET; }
    if (s->thread) { WaitForSingleObject(s->thread, 3000); CloseHandle(s->thread); s->thread = NULL; }
    if (s->ev_accepted) { CloseHandle(s->ev_accepted); s->ev_accepted = NULL; }
    if (s->ev_release) { CloseHandle(s->ev_release); s->ev_release = NULL; }
}

/* Ref-counted guest IDispatch tracking Release count and Release thread ID */
typedef struct {
    IDispatch disp;
    LONG refs;
    volatile LONG released_count;
    volatile DWORD release_tid;
    volatile LONG invalid_teb_seen;
} TrackedDisp;

static HRESULT WINAPI td_qi(IDispatch *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        IDispatch_AddRef(p); *v = p; return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI td_ar(IDispatch *p)
{
    TrackedDisp *t = (TrackedDisp *)p;
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG WINAPI td_rl(IDispatch *p)
{
    TrackedDisp *t = (TrackedDisp *)p;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        /* Calling GetCurrentThreadId() touches TEB — would crash on TEB-less thread! */
        DWORD tid = GetCurrentThreadId();
        t->release_tid = tid;
        if (tid == 0) InterlockedIncrement(&t->invalid_teb_seen);
        InterlockedIncrement(&t->released_count);
    }
    return (ULONG)r;
}
static HRESULT WINAPI td_tic(IDispatch *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI td_ti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_ids(IDispatch *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI td_inv(IDispatch *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)ae;
    return S_OK;
}
static IDispatchVtbl g_td_vtbl = { td_qi, td_ar, td_rl, td_tic, td_ti, td_ids, td_inv };

static void tracked_disp_init(TrackedDisp *t)
{
    memset(t, 0, sizeof(*t));
    t->disp.lpVtbl = &g_td_vtbl;
    t->refs = 1;
}

/* ================================================================== H11W-11: AsyncFetch apartment teardown */

typedef struct {
    unsigned short port;
    HANDLE ev_accepted;
    TrackedDisp *img_cb;
    TrackedDisp *link_cb;
    volatile DWORD worker_tid;
    volatile int setup_ok;
} FetchThreadArg;

static DWORD WINAPI h11w11_worker_thread(void *arg)
{
    FetchThreadArg *a = (FetchThreadArg *)arg;
    a->worker_tid = GetCurrentThreadId();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    IHTMLDocument2 *doc = load_doc_html("<html><body></body></html>");
    if (doc) {
        IHTMLElement *im_el = NULL, *lk_el = NULL;
        BSTR bim = SysAllocString(L"img"), blk = SysAllocString(L"link");
        IHTMLDocument2_createElement(doc, bim, &im_el);
        IHTMLDocument2_createElement(doc, blk, &lk_el);
        SysFreeString(bim);
        SysFreeString(blk);
        CHECK(im_el != NULL, "H11W-11: createElement(img)");
        CHECK(lk_el != NULL, "H11W-11: createElement(link)");

        WCHAR u_img[128], u_lnk[128];
        swprintf(u_img, 128, L"http://127.0.0.1:%u/slow.png", (unsigned)a->port);
        swprintf(u_lnk, 128, L"http://127.0.0.1:%u/slow.css", (unsigned)a->port);

        if (im_el) {
            IHTMLElement2 *e2 = NULL;
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(im_el, &IID_IHTMLElement2, (void **)&e2)) && e2, "H11W-11: im QI IHTMLElement2");
            if (e2) {
                BSTR bev = SysAllocString(L"onload");
                VARIANT_BOOL vb = VARIANT_FALSE;
                CHECK(SUCCEEDED(IHTMLElement2_attachEvent(e2, bev, &a->img_cb->disp, &vb)) && vb == VARIANT_TRUE, "H11W-11: im attachEvent");
                SysFreeString(bev);
                IHTMLElement2_Release(e2);
            }
            IHTMLImgElement *img = NULL;
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(im_el, &IID_IHTMLImgElement, (void **)&img)) && img, "H11W-11: im QI IHTMLImgElement");
            if (img) {
                BSTR bs = SysAllocString(u_img);
                CHECK(SUCCEEDED(IHTMLImgElement_put_src(img, bs)), "H11W-11: im put_src");
                SysFreeString(bs);
                IHTMLImgElement_Release(img);
            }
            IHTMLElement_Release(im_el);
        }
        if (lk_el) {
            IHTMLElement2 *e2 = NULL;
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(lk_el, &IID_IHTMLElement2, (void **)&e2)) && e2, "H11W-11: lk QI IHTMLElement2");
            if (e2) {
                BSTR bev = SysAllocString(L"onload");
                VARIANT_BOOL vb = VARIANT_FALSE;
                CHECK(SUCCEEDED(IHTMLElement2_attachEvent(e2, bev, &a->link_cb->disp, &vb)) && vb == VARIANT_TRUE, "H11W-11: lk attachEvent");
                SysFreeString(bev);
                IHTMLElement2_Release(e2);
            }
            IHTMLLinkElement *lk = NULL;
            CHECK(SUCCEEDED(IHTMLElement_QueryInterface(lk_el, &IID_IHTMLLinkElement, (void **)&lk)) && lk, "H11W-11: lk QI IHTMLLinkElement");
            if (lk) {
                BSTR bh = SysAllocString(u_lnk);
                CHECK(SUCCEEDED(IHTMLLinkElement_put_href(lk, bh)), "H11W-11: lk put_href");
                SysFreeString(bh);
                IHTMLLinkElement_Release(lk);
            }
            IHTMLElement_Release(lk_el);
        }
        a->setup_ok = 1;
    }
    if (doc) IHTMLDocument2_Release(doc);
    /* Drop caller's initial refs so ONLY the DomNodes pinned by in-flight AsyncFetchJobs hold img_cb/link_cb */
    IDispatch_Release(&a->img_cb->disp);
    IDispatch_Release(&a->link_cb->disp);

    /* Wait until both HTTP requests are deterministically in flight on background pthreads */
    CHECK(WaitForSingleObject(a->ev_accepted, 3000) == WAIT_OBJECT_0, "H11W-11: server accepted both fetches");
    CHECK(a->img_cb->refs >= 1 && a->link_cb->refs >= 1,
          "H11W-11: handlers still pinned by in-flight fetches before exit (img=%ld link=%ld)",
          a->img_cb->refs, a->link_cb->refs);

    CoUninitialize();
    /* Returning from thread tears down apartment while both HTTP fetches are still held open! */
    return 0;
}

static void test_h11w11_async_fetch_teardown(void)
{
    HoldServer srv;
    CHECK(hold_server_start(&srv, 2), "H11W-11: loopback hold server started");
    if (!srv.thread) return;

    TrackedDisp img_cb, link_cb;
    tracked_disp_init(&img_cb);
    tracked_disp_init(&link_cb);

    FetchThreadArg arg = { srv.port, srv.ev_accepted, &img_cb, &link_cb, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, h11w11_worker_thread, &arg, 0, NULL);
    CHECK(th != NULL, "H11W-11: worker thread created");
    if (th) {
        CHECK(WaitForSingleObject(th, 4000) == WAIT_OBJECT_0, "H11W-11: apartment thread exited cleanly");
        CloseHandle(th);
    }
    /* Apartment teardown MUST have cancelled/released both fetches BEFORE the server even closes the sockets! */
    CHECK(img_cb.released_count == 1 && link_cb.released_count == 1,
          "H11W-11: released during apartment teardown before server stop (img=%ld/%lu link=%ld/%lu want_tid=%lu)",
          img_cb.released_count, (unsigned long)img_cb.release_tid,
          link_cb.released_count, (unsigned long)link_cb.release_tid, (unsigned long)arg.worker_tid);
    /* Now release the server sockets so any detached background pthread unblocks immediately.
     * On unpatched golden, async_fetch_worker calls DomNode::Release() -> img_cb->Release()
     * on the TEB-less pthread -> instant SIGSEGV / wrong thread! */
    hold_server_stop(&srv);
    Sleep(50);

    CHECK(arg.setup_ok == 1, "H11W-11: setup succeeded");
    CHECK(img_cb.released_count == 1 && img_cb.refs == 0,
          "H11W-11: <img> handler released cleanly (count=%ld refs=%ld)", img_cb.released_count, img_cb.refs);
    CHECK(img_cb.release_tid == arg.worker_tid && img_cb.invalid_teb_seen == 0,
          "H11W-11: <img> handler released on apartment thread (got tid=%lu want=%lu)",
          (unsigned long)img_cb.release_tid, (unsigned long)arg.worker_tid);
    CHECK(link_cb.released_count == 1 && link_cb.refs == 0,
          "H11W-11: <link> handler released cleanly (count=%ld refs=%ld)", link_cb.released_count, link_cb.refs);
    CHECK(link_cb.release_tid == arg.worker_tid && link_cb.invalid_teb_seen == 0,
          "H11W-11: <link> handler released on apartment thread (got tid=%lu want=%lu)",
          (unsigned long)link_cb.release_tid, (unsigned long)arg.worker_tid);
}

/* ================================================================== H11W-18: XHR & XDR apartment teardown */

typedef struct {
    unsigned short port;
    HANDLE ev_accepted;
    TrackedDisp *xhr_cb;
    TrackedDisp *xdr_cb;
    volatile DWORD worker_tid;
    volatile int setup_ok;
} XhrThreadArg;

static DWORD WINAPI h11w18_worker_thread(void *arg)
{
    XhrThreadArg *a = (XhrThreadArg *)arg;
    a->worker_tid = GetCurrentThreadId();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    IHTMLDocument2 *doc = load_doc_html("<html><body>xhr/xdr teardown</body></html>");
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLWindow6 *win6 = NULL;
    if (doc && SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win) {
        IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5);
        IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow6, (void **)&win6);
        IHTMLWindow2_Release(win);
    }

    WCHAR u_xhr[128], u_xdr[128];
    swprintf(u_xhr, 128, L"http://127.0.0.1:%u/xhr", (unsigned)a->port);
    swprintf(u_xdr, 128, L"http://127.0.0.1:%u/xdr", (unsigned)a->port);

    int ok_xhr = 0, ok_xdr = 0;
    if (win5) {
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(IHTMLWindow5_get_XMLHttpRequest(win5, &v)) && v.vt == VT_DISPATCH && v.pdispVal) {
            IHTMLXMLHttpRequestFactory *xfac = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac)) && xfac) {
                IHTMLXMLHttpRequest *xhr = NULL;
                if (SUCCEEDED(IHTMLXMLHttpRequestFactory_create(xfac, &xhr)) && xhr) {
                    VARIANT vh, vt, ve;
                    VariantInit(&vh); VariantInit(&vt); VariantInit(&ve);
                    vh.vt = VT_DISPATCH; vh.pdispVal = &a->xhr_cb->disp;
                    vt.vt = VT_BOOL; vt.boolVal = VARIANT_TRUE;
                    BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(u_xhr);
                    if (SUCCEEDED(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, vh)) &&
                        SUCCEEDED(IHTMLXMLHttpRequest_open(xhr, bm, bu, vt, ve, ve)) &&
                        SUCCEEDED(IHTMLXMLHttpRequest_send(xhr, ve))) {
                        ok_xhr = 1;
                    }
                    SysFreeString(bm); SysFreeString(bu);
                    IHTMLXMLHttpRequest_Release(xhr);
                }
                IHTMLXMLHttpRequestFactory_Release(xfac);
            }
        }
        VariantClear(&v);
        IHTMLWindow5_Release(win5);
    }
    if (win6) {
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(IHTMLWindow6_get_XDomainRequest(win6, &v)) && v.vt == VT_DISPATCH && v.pdispVal) {
            IHTMLXDomainRequestFactory *dfac = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXDomainRequestFactory, (void **)&dfac)) && dfac) {
                IHTMLXDomainRequest *xdr = NULL;
                if (SUCCEEDED(IHTMLXDomainRequestFactory_create(dfac, &xdr)) && xdr) {
                    VARIANT vh, ve;
                    VariantInit(&vh); VariantInit(&ve);
                    vh.vt = VT_DISPATCH; vh.pdispVal = &a->xdr_cb->disp;
                    BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(u_xdr);
                    if (SUCCEEDED(IHTMLXDomainRequest_put_onload(xdr, vh)) &&
                        SUCCEEDED(IHTMLXDomainRequest_open(xdr, bm, bu)) &&
                        SUCCEEDED(IHTMLXDomainRequest_send(xdr, ve))) {
                        ok_xdr = 1;
                    }
                    SysFreeString(bm); SysFreeString(bu);
                    IHTMLXDomainRequest_Release(xdr);
                }
                IHTMLXDomainRequestFactory_Release(dfac);
            }
        }
        VariantClear(&v);
        IHTMLWindow6_Release(win6);
    }
    if (doc) IHTMLDocument2_Release(doc);
    a->setup_ok = (ok_xhr && ok_xdr);

    /* Drop caller's initial refs so ONLY in-flight HtmlXhrObj/HtmlXdrObj hold xhr_cb/xdr_cb */
    IDispatch_Release(&a->xhr_cb->disp);
    IDispatch_Release(&a->xdr_cb->disp);

    WaitForSingleObject(a->ev_accepted, 3000);
    CoUninitialize();
    return 0;
}

static void test_h11w18_xhr_xdr_teardown(void)
{
    HoldServer srv;
    CHECK(hold_server_start(&srv, 2), "H11W-18: loopback hold server started");
    if (!srv.thread) return;

    TrackedDisp xhr_cb, xdr_cb;
    tracked_disp_init(&xhr_cb);
    tracked_disp_init(&xdr_cb);

    XhrThreadArg arg = { srv.port, srv.ev_accepted, &xhr_cb, &xdr_cb, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, h11w18_worker_thread, &arg, 0, NULL);
    CHECK(th != NULL, "H11W-18: worker thread created");
    if (th) {
        CHECK(WaitForSingleObject(th, 4000) == WAIT_OBJECT_0, "H11W-18: apartment thread exited cleanly");
        CloseHandle(th);
    }
    CHECK(xhr_cb.released_count == 1 && xdr_cb.released_count == 1,
          "H11W-18: released during apartment teardown before server stop (xhr=%ld/%lu xdr=%ld/%lu want_tid=%lu)",
          xhr_cb.released_count, (unsigned long)xhr_cb.release_tid,
          xdr_cb.released_count, (unsigned long)xdr_cb.release_tid, (unsigned long)arg.worker_tid);
    hold_server_stop(&srv);
    Sleep(50);

    CHECK(arg.setup_ok == 1, "H11W-18: XHR + XDR async send setup succeeded");
    CHECK(xhr_cb.released_count == 1 && xhr_cb.refs == 0,
          "H11W-18: HtmlXhrObj released on apartment teardown (count=%ld refs=%ld)", xhr_cb.released_count, xhr_cb.refs);
    CHECK(xhr_cb.release_tid == arg.worker_tid && xhr_cb.invalid_teb_seen == 0,
          "H11W-18: HtmlXhrObj released on apartment thread (got tid=%lu want=%lu)",
          (unsigned long)xhr_cb.release_tid, (unsigned long)arg.worker_tid);
    CHECK(xdr_cb.released_count == 1 && xdr_cb.refs == 0,
          "H11W-18: HtmlXdrObj released on apartment teardown (count=%ld refs=%ld)", xdr_cb.released_count, xdr_cb.refs);
    CHECK(xdr_cb.release_tid == arg.worker_tid && xdr_cb.invalid_teb_seen == 0,
          "H11W-18: HtmlXdrObj released on apartment thread (got tid=%lu want=%lu)",
          (unsigned long)xdr_cb.release_tid, (unsigned long)arg.worker_tid);
}

/* ================================================================== H11W-13: Event dispatch SEH unwind */

typedef struct {
    IDispatchEx dex;
    LONG refs;
    IHTMLWindow2 *win;
    int throw_now;
    int saw_win_event;
    int nested_check_ok;
    IEventTarget *nested_target;
    IDOMEvent *nested_ev;
} ThrowHandler;

static void dispatch_ev_call(void *arg)
{
    struct { IEventTarget *et; IDOMEvent *ev; VARIANT_BOOL res; } *p = arg;
    IEventTarget_dispatchEvent(p->et, p->ev, &p->res);
}

static HRESULT WINAPI th_qi(IDispatchEx *p, REFIID r, void **v)
{
    if (!v) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IDispatchEx)) {
        IDispatchEx_AddRef(p); *v = p; return S_OK;
    }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI th_ar(IDispatchEx *p) { return (ULONG)InterlockedIncrement(&((ThrowHandler *)p)->refs); }
static ULONG WINAPI th_rl(IDispatchEx *p) { return (ULONG)InterlockedDecrement(&((ThrowHandler *)p)->refs); }
static HRESULT WINAPI th_tic(IDispatchEx *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI th_ti(IDispatchEx *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI th_ids(IDispatchEx *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI th_inv(IDispatchEx *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)ae;
    return S_OK;
}
static HRESULT WINAPI th_getdispid(IDispatchEx *p, BSTR b, DWORD f, DISPID *id) { (void)p;(void)b;(void)f;(void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI th_invokeex(IDispatchEx *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    ThrowHandler *h = (ThrowHandler *)p;
    (void)id;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)sp;
    if (h->win) {
        IHTMLEventObj *ev = NULL;
        if (SUCCEEDED(IHTMLWindow2_get_event(h->win, &ev)) && ev) {
            h->saw_win_event++;
            IHTMLEventObj_Release(ev);
        }
    }
    if (h->nested_target && h->nested_ev) {
        /* Dispatch nested event whose handler throws SEH; catch it here and check outer window.event! */
        struct { IEventTarget *et; IDOMEvent *ev; VARIANT_BOOL res; } call = { h->nested_target, h->nested_ev, VARIANT_FALSE };
        struct seh_node sn = { 0, 0 };
        int caught = seh_run(dispatch_ev_call, &call, &sn);
        IHTMLEventObj *outer_ev = NULL;
        BSTR btype = NULL;
        int type_ok = 0;
        if (SUCCEEDED(IHTMLWindow2_get_event(h->win, &outer_ev)) && outer_ev) {
            if (SUCCEEDED(IHTMLEventObj_get_type(outer_ev, &btype)) && btype) {
                type_ok = (_wcsicmp(btype, L"outerev") == 0);
                SysFreeString(btype);
            }
            IHTMLEventObj_Release(outer_ev);
        }
        h->nested_check_ok = (caught == 1 && sn.code == 0xE0001440u && type_ok);
        return S_OK;
    }
    if (h->throw_now) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI th_delname(IDispatchEx *p, BSTR b, DWORD f) { (void)p;(void)b;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI th_delid(IDispatchEx *p, DISPID id) { (void)p;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI th_props(IDispatchEx *p, DISPID id, DWORD f, DWORD *o) { (void)p;(void)id;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI th_mname(IDispatchEx *p, DISPID id, BSTR *o) { (void)p;(void)id;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI th_next(IDispatchEx *p, DWORD f, DISPID id, DISPID *o) { (void)p;(void)f;(void)id;(void)o; return S_FALSE; }
static HRESULT WINAPI th_nsp(IDispatchEx *p, IUnknown **o) { (void)p;(void)o; return E_NOTIMPL; }

static IDispatchExVtbl g_th_vtbl = {
    th_qi, th_ar, th_rl, th_tic, th_ti, th_ids, th_inv,
    th_getdispid, th_invokeex, th_delname, th_delid, th_props, th_mname, th_next, th_nsp
};

static void test_h11w13_dispatch_event_unwind(void)
{
    IHTMLDocument2 *doc = load_doc_html("<!DOCTYPE html><html><body><div id=\"btn\">click</div><div id=\"inner\">in</div></body></html>");
    CHECK(doc != NULL, "H11W-13: load_doc_html");
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    IHTMLWindow2 *win = NULL;
    IDocumentEvent *de = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3, "H11W-13: QI doc3");
    CHECK(IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win, "H11W-13: get_parentWindow");
    CHECK(IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent, (void **)&de) == S_OK && de, "H11W-13: QI IDocumentEvent");

    IHTMLElement *btn = NULL, *inner = NULL;
    BSTR bbtn = SysAllocString(L"btn"), binner = SysAllocString(L"inner");
    if (doc3) {
        IHTMLDocument3_getElementById(doc3, bbtn, &btn);
        IHTMLDocument3_getElementById(doc3, binner, &inner);
    }
    SysFreeString(bbtn); SysFreeString(binner);

    IEventTarget *btn_et = NULL, *inner_et = NULL;
    if (btn) IHTMLElement_QueryInterface(btn, &kIID_IEventTarget, (void **)&btn_et);
    if (inner) IHTMLElement_QueryInterface(inner, &kIID_IEventTarget, (void **)&inner_et);
    CHECK(btn_et != NULL && inner_et != NULL, "H11W-13: QI IEventTarget on btn and inner");

    if (win && de && btn_et && inner_et) {
        /* 1. Top-level SEH out of event listener */
        ThrowHandler h_throw;
        memset(&h_throw, 0, sizeof(h_throw));
        h_throw.dex.lpVtbl = &g_th_vtbl;
        h_throw.refs = 1;
        h_throw.win = win;
        h_throw.throw_now = 1;

        BSTR bclick = SysAllocString(L"click");
        BSTR bev_cls = SysAllocString(L"Event");
        CHECK(IEventTarget_addEventListener(btn_et, bclick, (IDispatch *)&h_throw.dex, VARIANT_FALSE) == S_OK, "H11W-13: addEventListener");

        IDOMEvent *ev = NULL;
        CHECK(IDocumentEvent_createEvent(de, bev_cls, &ev) == S_OK && ev, "H11W-13: createEvent");
        if (ev) {
            IDOMEvent_initEvent(ev, bclick, VARIANT_TRUE, VARIANT_TRUE);
            struct { IEventTarget *et; IDOMEvent *ev; VARIANT_BOOL res; } call = { btn_et, ev, VARIANT_FALSE };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(dispatch_ev_call, &call, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001440u, "H11W-13: SEH caught (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);
            CHECK(h_throw.saw_win_event == 1, "H11W-13: window.event was live inside listener");

            /* Key check: window.event MUST be popped (NULL) after SEH unwind! */
            IHTMLEventObj *after = (IHTMLEventObj *)(uintptr_t)0x1;
            HRESULT hr_ev = IHTMLWindow2_get_event(win, &after);
            CHECK(hr_ev == S_OK && after == NULL, "H11W-13: window.event == NULL after SEH unwind (hr=0x%lx ptr=%p)",
                  (unsigned long)hr_ev, (void *)after);
            if (after && after != (IHTMLEventObj *)(uintptr_t)0x1) IHTMLEventObj_Release(after);

            /* Key check: event phase & currentTarget cleared, and same event can be re-dispatched cleanly */
            USHORT phase = 99;
            IDOMEvent_get_eventPhase(ev, &phase);
            CHECK(phase == 0, "H11W-13: eventPhase reset to 0 after SEH unwind (got %u)", (unsigned)phase);
            IEventTarget *ct = (IEventTarget *)(uintptr_t)0x1;
            IDOMEvent_get_currentTarget(ev, &ct);
            CHECK(ct == NULL, "H11W-13: currentTarget cleared after SEH unwind (got %p)", (void *)ct);
            if (ct && ct != (IEventTarget *)(uintptr_t)0x1) IEventTarget_Release(ct);

            /* Remove listener & check zero leaked IDispatchEx refs from invoke_event_handler */
            IEventTarget_removeEventListener(btn_et, bclick, (IDispatch *)&h_throw.dex, VARIANT_FALSE);
            CHECK(h_throw.refs == 1, "H11W-13: IDispatchEx handler refcount clean (got %ld, want 1)", h_throw.refs);

            /* Re-dispatch the SAME event object with a non-throwing handler to prove ev->dispatching was cleared */
            h_throw.throw_now = 0;
            h_throw.saw_win_event = 0;
            IEventTarget_addEventListener(btn_et, bclick, (IDispatch *)&h_throw.dex, VARIANT_FALSE);
            VARIANT_BOOL ok2 = VARIANT_FALSE;
            CHECK(IEventTarget_dispatchEvent(btn_et, ev, &ok2) == S_OK && ok2 == VARIANT_TRUE, "H11W-13: re-dispatch same IDOMEvent succeeded");
            CHECK(h_throw.saw_win_event == 1, "H11W-13: re-dispatch invoked listener");
            IEventTarget_removeEventListener(btn_et, bclick, (IDispatch *)&h_throw.dex, VARIANT_FALSE);
            IDOMEvent_Release(ev);
        }

        /* 2. Nested dispatch: inner listener throws SEH caught inside outer listener -> outer window.event restored! */
        ThrowHandler h_outer, h_inner;
        memset(&h_outer, 0, sizeof(h_outer));
        memset(&h_inner, 0, sizeof(h_inner));
        h_outer.dex.lpVtbl = &g_th_vtbl; h_outer.refs = 1; h_outer.win = win;
        h_inner.dex.lpVtbl = &g_th_vtbl; h_inner.refs = 1; h_inner.win = win; h_inner.throw_now = 1;

        BSTR bouter = SysAllocString(L"outerev"), binnerev = SysAllocString(L"innerev");
        IDOMEvent *ev_out = NULL, *ev_in = NULL;
        IDocumentEvent_createEvent(de, bev_cls, &ev_out);
        IDocumentEvent_createEvent(de, bev_cls, &ev_in);
        if (ev_out && ev_in) {
            IDOMEvent_initEvent(ev_out, bouter, VARIANT_TRUE, VARIANT_TRUE);
            IDOMEvent_initEvent(ev_in, binnerev, VARIANT_TRUE, VARIANT_TRUE);
            h_outer.nested_target = inner_et;
            h_outer.nested_ev = ev_in;
            IEventTarget_addEventListener(btn_et, bouter, (IDispatch *)&h_outer.dex, VARIANT_FALSE);
            IEventTarget_addEventListener(inner_et, binnerev, (IDispatch *)&h_inner.dex, VARIANT_FALSE);
            VARIANT_BOOL ok_n = VARIANT_FALSE;
            CHECK(IEventTarget_dispatchEvent(btn_et, ev_out, &ok_n) == S_OK, "H11W-13 nested: outer dispatchEvent S_OK");
            CHECK(h_outer.nested_check_ok == 1, "H11W-13 nested: inner SEH unwound inner event only, restoring outer window.event");

            IHTMLEventObj *after2 = (IHTMLEventObj *)(uintptr_t)0x1;
            CHECK(IHTMLWindow2_get_event(win, &after2) == S_OK && after2 == NULL,
                  "H11W-13 nested: window.event == NULL after outer finishes (ptr=%p)", (void *)after2);
            if (after2 && after2 != (IHTMLEventObj *)(uintptr_t)0x1) IHTMLEventObj_Release(after2);

            IEventTarget_removeEventListener(btn_et, bouter, (IDispatch *)&h_outer.dex, VARIANT_FALSE);
            IEventTarget_removeEventListener(inner_et, binnerev, (IDispatch *)&h_inner.dex, VARIANT_FALSE);
            CHECK(h_outer.refs == 1 && h_inner.refs == 1, "H11W-13 nested: handler refcounts clean (%ld/%ld)",
                  h_outer.refs, h_inner.refs);
        }
        if (ev_out) IDOMEvent_Release(ev_out);
        if (ev_in) IDOMEvent_Release(ev_in);
        SysFreeString(bouter); SysFreeString(binnerev);
        SysFreeString(bclick); SysFreeString(bev_cls);
    }

    if (btn_et) IEventTarget_Release(btn_et);
    if (inner_et) IEventTarget_Release(inner_et);
    if (btn) IHTMLElement_Release(btn);
    if (inner) IHTMLElement_Release(inner);
    if (de) IDocumentEvent_Release(de);
    if (win) IHTMLWindow2_Release(win);
    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    const char *only = (argc >= 2) ? argv[1] : NULL;
    if (!only || strcmp(only, "h11w10a") == 0)
        test_h11w10_mode(0, &kCLSID_AxTruncCo, "A1101001-7B3D-4E8A-9215-3C6F4A81D201", "H11W-10a trunc co_ti");
    if (!only || strcmp(only, "h11w10b") == 0)
        test_h11w10_mode(1, &kCLSID_AxTruncSrc, "A1101002-7B3D-4E8A-9215-3C6F4A81D202", "H11W-10b trunc src_ti");
    if (!only || strcmp(only, "h11w10c") == 0)
        test_h11w10_mode(2, &kCLSID_AxValidTi, "A1101003-7B3D-4E8A-9215-3C6F4A81D203", "H11W-10c valid ti");
    if (!only || strcmp(only, "h11w11") == 0)
        test_h11w11_async_fetch_teardown();
    if (!only || strcmp(only, "h11w13") == 0)
        test_h11w13_dispatch_event_unwind();
    if (!only || strcmp(only, "h11w18") == 0)
        test_h11w18_xhr_xdr_teardown();

    CoUninitialize();
    WSACleanup();
    if (g_fails == 0) {
        printf("TEST_H11_W1I_MSHTML_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H11_W1I_MSHTML_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
