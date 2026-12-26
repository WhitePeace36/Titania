/*
 * Regression tests for Push-136 Bug Hunt 18 Slice 6 P1 fixes:
 *   - H18F-9 (mshtml_activex.cpp): ActiveXHostImpl::{get_object, query_wrapped_iface,
 *       forward_get_dispid, on_size_changed} SEH AxComState leak + post-AppCall tt_poke rollback
 *   - H18F-12 + caps (msctf.cpp): guest COM QI stack-local IIDs (CreateContext, Push,
 *       RangeBackup::Restore, range_get_acp_bounds), CreateContext SelfPin,
 *       Unserialize guest-mem Read buffer, and artificial cap removals
 *   - H18F-12 + caps (uiautomation.cpp): guest COM QI stack-local IIDs across UIA
 *       condition/provider/proxy paths, and artificial cap removals (IntNativeArray,
 *       RaiseStructureChangedEvent, RaiseChangesEvent, UiaFind >256 nodes)
 *   - H18F-3 + H18F-14 (urlmon.cpp): handle_sink_switch SelfPin + SEH safety,
 *       NsBindSink SpTO/HttpNegTO/finish_storage guest-mem IID + SEH + tt_poke,
 *       UrlMoniker::{BindToObject, BindToStorage} SelfPin + guest-mem IID + SEH + tt_poke,
 *       and artificial cap removals (SetZoneCustomPolicy >16 MiB, CreateUri >128K,
 *       RegisterMediaTypeClass >1024 without eviction)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <mshtml.h>
#include <urlmon.h>
#include <msctf.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Portable SEH helper (x64 vectored handler / i386 fs:0 frame) ---- */
typedef struct { jmp_buf jb; DWORD code; } SehNote;
#ifdef __x86_64__
static SehNote *g_seh_active = NULL;
static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_active && ep->ExceptionRecord->ExceptionCode == 0xE0136440u) {
        g_seh_active->code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_seh_active->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int seh_call(void (*fn)(void *), void *arg, SehNote *n)
{
    PVOID veh = AddVectoredExceptionHandler(1, seh_veh);
    SehNote *prev = g_seh_active;
    int caught = 0;
    n->code = 0;
    g_seh_active = n;
    if (!setjmp(n->jb)) fn(arg); else caught = 1;
    g_seh_active = prev;
    if (veh) RemoveVectoredExceptionHandler(veh);
    return caught;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; SehNote *n; };
static EXCEPTION_DISPOSITION __cdecl seh_handler(EXCEPTION_RECORD *er, void *ef, CONTEXT *ctx, void *dc)
{
    struct seh_frame *f = (struct seh_frame *)ef;
    (void)ctx; (void)dc;
    if (!(er->ExceptionFlags & 6) && er->ExceptionCode == 0xE0136440u) {
        f->n->code = er->ExceptionCode;
        longjmp(f->n->jb, 1);
    }
    return ExceptionContinueSearch;
}
static int seh_call(void (*fn)(void *), void *arg, SehNote *n)
{
    struct seh_frame f;
    int caught = 0;
    n->code = 0;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(n->jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int is_guest_mem_ptr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef __x86_64__
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    if (VirtualQuery(p, &mbi, sizeof mbi) == 0) return 0;
    return mbi.State == MEM_COMMIT;
}

static ULONG probe_rc(IUnknown *u)
{
    ULONG r = IUnknown_AddRef(u);
    IUnknown_Release(u);
    return r - 1;
}

/* ==================================================================
 * SECTION 1: H18F-9 mshtml_activex.cpp
 * ================================================================== */
static const CLSID kCLSID_P136Ax = { 0x13601440, 0x4158, 0x4354, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x14, 0x40 } };
static const IID   kIID_P136Wrap = { 0x13601441, 0x4158, 0x4354, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x14, 0x41 } };
static const CLSID kCLSID_HtmlDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };

typedef struct P136AxCtrl {
    const void *disp_vtbl;
    const void *ole_vtbl;
    const void *wrap_vtbl;
    LONG refs;
    int seh_on_addref;
    int seh_on_qi_wrap;
    int seh_on_getids;
    void *ro_on_addref;
    void *ro_on_wrap_rel;
    void *ro_on_getids;
} P136AxCtrl;

static P136AxCtrl *g_ax_ctrl = NULL;

static HRESULT WINAPI ax_qi(IUnknown *self, REFIID iid, void **out)
{
    P136AxCtrl *c = (P136AxCtrl *)self;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) {
        InterlockedIncrement(&c->refs);
        *out = &c->disp_vtbl;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IOleObject)) {
        InterlockedIncrement(&c->refs);
        *out = &c->ole_vtbl;
        return S_OK;
    }
    if (IsEqualIID(iid, &kIID_P136Wrap)) {
        if (c->seh_on_qi_wrap) {
            c->seh_on_qi_wrap = 0;
            RaiseException(0xE0136440u, 0, 0, NULL);
        }
        InterlockedIncrement(&c->refs);
        *out = &c->wrap_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ax_addref(IUnknown *self)
{
    P136AxCtrl *c = (P136AxCtrl *)self;
    if (c->seh_on_addref) {
        c->seh_on_addref = 0;
        RaiseException(0xE0136440u, 0, 0, NULL);
    }
    if (c->ro_on_addref) {
        DWORD oldp = 0;
        void *pg = c->ro_on_addref;
        c->ro_on_addref = NULL;
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
    }
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI ax_rel(IUnknown *self)
{
    P136AxCtrl *c = (P136AxCtrl *)self;
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT WINAPI ax_gti_cnt(IDispatch *s, UINT *p) { (void)s; *p = 0; return S_OK; }
static HRESULT WINAPI ax_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **p) { (void)s; (void)i; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ax_getids(IDispatch *s, REFIID r, LPOLESTR *names, UINT cnt, LCID l, DISPID *ids)
{
    P136AxCtrl *c = (P136AxCtrl *)s;
    (void)r; (void)names; (void)cnt; (void)l;
    if (c->seh_on_getids) {
        c->seh_on_getids = 0;
        RaiseException(0xE0136440u, 0, 0, NULL);
    }
    if (c->ro_on_getids) {
        DWORD oldp = 0;
        void *pg = c->ro_on_getids;
        c->ro_on_getids = NULL;
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
    }
    if (ids && cnt > 0) ids[0] = 42;
    return S_OK;
}
static HRESULT WINAPI ax_invoke(IDispatch *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)s; (void)d; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    return DISP_E_MEMBERNOTFOUND;
}
static const void *g_ax_disp_vtbl[] = {
    (void *)ax_qi, (void *)ax_addref, (void *)ax_rel,
    (void *)ax_gti_cnt, (void *)ax_gti, (void *)ax_getids, (void *)ax_invoke
};

static P136AxCtrl *ole_to_ctrl(void *self) { return (P136AxCtrl *)((char *)self - offsetof(P136AxCtrl, ole_vtbl)); }
static HRESULT WINAPI ax_ole_qi(IUnknown *s, REFIID i, void **o) { return ax_qi((IUnknown *)ole_to_ctrl(s), i, o); }
static ULONG WINAPI ax_ole_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&ole_to_ctrl(s)->refs); }
static ULONG WINAPI ax_ole_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&ole_to_ctrl(s)->refs); }
static HRESULT WINAPI ax_ole_stub(void *s) { (void)s; return S_OK; }
static const void *g_ax_ole_vtbl[] = {
    (void *)ax_ole_qi, (void *)ax_ole_ar, (void *)ax_ole_rl,
    (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub,
    (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub,
    (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub,
    (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub,
    (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub, (void *)ax_ole_stub,
    (void *)ax_ole_stub
};

static P136AxCtrl *wrap_to_ctrl(void *self) { return (P136AxCtrl *)((char *)self - offsetof(P136AxCtrl, wrap_vtbl)); }
static HRESULT WINAPI ax_wrap_qi(IUnknown *s, REFIID i, void **o) { return ax_qi((IUnknown *)wrap_to_ctrl(s), i, o); }
static ULONG WINAPI ax_wrap_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&wrap_to_ctrl(s)->refs); }
static ULONG WINAPI ax_wrap_rl(IUnknown *s)
{
    P136AxCtrl *c = wrap_to_ctrl(s);
    if (c->ro_on_wrap_rel) {
        DWORD oldp = 0;
        void *pg = c->ro_on_wrap_rel;
        c->ro_on_wrap_rel = NULL;
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
    }
    return (ULONG)InterlockedDecrement(&c->refs);
}
static const void *g_ax_wrap_vtbl[] = { (void *)ax_wrap_qi, (void *)ax_wrap_ar, (void *)ax_wrap_rl };

typedef struct { const IClassFactoryVtbl *vtbl; LONG refs; } P136AxCf;
static HRESULT WINAPI axcf_qi(IClassFactory *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = s; IClassFactory_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI axcf_ar(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((P136AxCf *)s)->refs); }
static ULONG WINAPI axcf_rl(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((P136AxCf *)s)->refs); }
static HRESULT WINAPI axcf_ci(IClassFactory *s, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!g_ax_ctrl) return E_FAIL;
    return ax_qi((IUnknown *)g_ax_ctrl, riid, ppv);
}
static HRESULT WINAPI axcf_ls(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const IClassFactoryVtbl g_axcf_vtbl = { axcf_qi, axcf_ar, axcf_rl, axcf_ci, axcf_ls };

typedef struct { IHTMLObjectElement *obj_el; IDispatch *disp_el; void *out; HRESULT hr; } AxCallCtx;
static void call_get_obj(void *p) { AxCallCtx *c = (AxCallCtx *)p; c->hr = IHTMLObjectElement_get_object(c->obj_el, (IDispatch **)c->out); }
static void call_qi_wrap(void *p) { AxCallCtx *c = (AxCallCtx *)p; c->hr = IHTMLObjectElement_QueryInterface(c->obj_el, &kIID_P136Wrap, (void **)c->out); }
static void call_get_dispid(void *p)
{
    AxCallCtx *c = (AxCallCtx *)p;
    LPOLESTR nm = (LPOLESTR)L"p136method";
    c->hr = IDispatch_GetIDsOfNames(c->disp_el, &IID_NULL, &nm, 1, 0, (DISPID *)c->out);
}

static void test_mshtml_activex_h18f9(void)
{
    P136AxCtrl ctrl;
    memset(&ctrl, 0, sizeof ctrl);
    ctrl.disp_vtbl = g_ax_disp_vtbl;
    ctrl.ole_vtbl = g_ax_ole_vtbl;
    ctrl.wrap_vtbl = g_ax_wrap_vtbl;
    ctrl.refs = 1;
    g_ax_ctrl = &ctrl;

    P136AxCf cf = { &g_axcf_vtbl, 1 };
    DWORD ck = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_P136Ax, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck);
    CHECK(hr == S_OK, "CoRegisterClassObject P136Ax hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr)) { g_ax_ctrl = NULL; return; }

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HtmlDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%lx", (unsigned long)hr);
    if (doc) {
        IPersistStreamInit *psi = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            const char *html = "<html><body><object id='ax' classid='clsid:13601440-4158-4354-8122-334455661440'></object></body></html>";
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(html));
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, html, strlen(html)); GlobalUnlock(hg); }
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                    IPersistStreamInit_Load(psi, stm);
                    IStream_Release(stm);
                } else GlobalFree(hg);
            }
            IPersistStreamInit_Release(psi);
        }

        IHTMLDocument3 *doc3 = NULL;
        IHTMLElement *el = NULL;
        IHTMLObjectElement *obj_el = NULL;
        IDispatch *disp_el = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3) {
            BSTR bid = SysAllocString(L"ax");
            IHTMLDocument3_getElementById(doc3, bid, &el);
            SysFreeString(bid);
            IHTMLDocument3_Release(doc3);
        }
        if (el) {
            IHTMLElement_QueryInterface(el, &IID_IHTMLObjectElement, (void **)&obj_el);
            IHTMLElement_QueryInterface(el, &IID_IDispatch, (void **)&disp_el);
            IHTMLElement_Release(el);
        }
        CHECK(obj_el != NULL && disp_el != NULL, "H18F-9 got <object> IHTMLObjectElement/IDispatch");
        if (obj_el && disp_el) {
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc page");
            if (page) {
                /* 1a: get_object SEH unwind inside AddRef (must not leak AxComState!) */
                IDispatch *out_d = NULL;
                AxCallCtx ctx = { obj_el, disp_el, &out_d, S_OK };
                SehNote sn;
                ctrl.seh_on_addref = 1;
                int caught = seh_call(call_get_obj, &ctx, &sn);
                CHECK(caught == 1 && sn.code == 0xE0136440u, "H18F-9 get_object SEH caught=%d", caught);

                /* 1b: get_object post-AppCall RO out-ptr -> E_POINTER + refcount rollback */
                LONG rc_before = ctrl.refs;
                DWORD oldp = 0;
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                ctrl.ro_on_addref = page;
                hr = IHTMLObjectElement_get_object(obj_el, (IDispatch **)page);
                CHECK(hr == E_POINTER, "H18F-9 get_object post-AppCall RO expected E_POINTER got 0x%lx", (unsigned long)hr);
                CHECK(ctrl.refs == rc_before, "H18F-9 get_object post-AppCall RO leaked disp ref (%ld -> %ld)",
                      (long)rc_before, (long)ctrl.refs);

                /* 1c: query_wrapped_iface SEH unwind inside QI (must not leak AxComState!) */
                void *out_w = NULL;
                ctx.out = &out_w;
                ctrl.seh_on_qi_wrap = 1;
                caught = seh_call(call_qi_wrap, &ctx, &sn);
                CHECK(caught == 1, "H18F-9 query_wrapped_iface SEH caught=%d", caught);

                /* 1d: query_wrapped_iface post-AppCall RO ppv -> E_POINTER + ref rollback */
                rc_before = ctrl.refs;
                ULONG el_rc_before = probe_rc((IUnknown *)obj_el);
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                ctrl.ro_on_wrap_rel = page;
                hr = IHTMLObjectElement_QueryInterface(obj_el, &kIID_P136Wrap, (void **)page);
                CHECK(FAILED(hr), "H18F-9 query_wrapped_iface post-AppCall RO expected failure got 0x%lx", (unsigned long)hr);
                CHECK(ctrl.refs == rc_before, "H18F-9 query_wrapped_iface RO leaked inner ref (%ld -> %ld)",
                      (long)rc_before, (long)ctrl.refs);
                CHECK(probe_rc((IUnknown *)obj_el) == el_rc_before, "H18F-9 query_wrapped_iface RO leaked outer ref (%lu -> %lu)",
                      (unsigned long)el_rc_before, (unsigned long)probe_rc((IUnknown *)obj_el));

                /* 1e: forward_get_dispid SEH unwind + post-AppCall RO out_id */
                DISPID did = -1;
                ctx.out = &did;
                ctrl.seh_on_getids = 1;
                caught = seh_call(call_get_dispid, &ctx, &sn);
                CHECK(caught == 1, "H18F-9 forward_get_dispid SEH caught=%d", caught);

                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                ctrl.ro_on_getids = page;
                LPOLESTR nm = (LPOLESTR)L"p136method";
                hr = IDispatch_GetIDsOfNames(disp_el, &IID_NULL, &nm, 1, 0, (DISPID *)page);
                CHECK(hr == E_POINTER, "H18F-9 forward_get_dispid post-AppCall RO expected E_POINTER got 0x%lx", (unsigned long)hr);

                VirtualFree(page, 0, MEM_RELEASE);
            }
        }
        if (disp_el) IDispatch_Release(disp_el);
        if (obj_el) IHTMLObjectElement_Release(obj_el);
        IHTMLDocument2_Release(doc);
    }
    CoRevokeClassObject(ck);
    /* If any SEH unwind leaked std::shared_ptr<AxComState>, ctrl.refs stays > 1! */
    CHECK(ctrl.refs == 1, "H18F-9 AxComState leaked across SEH unwind (ctrl.refs=%ld want 1)", (long)ctrl.refs);
    g_ax_ctrl = NULL;
}

/* ==================================================================
 * SECTION 2: H18F-12 + caps msctf.cpp
 * ================================================================== */
static const IID kIID_ITextStoreACP2_t = { 0xF86AD89F, 0x5FE4, 0x4B8D, { 0xBB, 0x9F, 0xEF, 0x37, 0x97, 0xA8, 0x4F, 0x1F } };

typedef struct {
    const void *vtbl;
    LONG refs;
    int qi_acp_guest;
    int qi_acp2_guest;
    int qi_ctx_guest;
    int qi_racp_guest;
    int accept_acp;
    int advise_riid_guest;
    ITfDocumentMgr *dm;
    ULONG dm_rc_in_qi;
} MockCtfUnk;

static HRESULT WINAPI mctf_qi(IUnknown *s, REFIID iid, void **out)
{
    MockCtfUnk *m = (MockCtfUnk *)s;
    *out = NULL;
    if (IsEqualIID(iid, &IID_ITextStoreACP)) {
        m->qi_acp_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(out);
        if (m->dm) m->dm_rc_in_qi = probe_rc((IUnknown *)m->dm);
        if (m->accept_acp) { InterlockedIncrement(&m->refs); *out = s; return S_OK; }
        return E_NOINTERFACE;
    }
    if (IsEqualIID(iid, &kIID_ITextStoreACP2_t)) {
        m->qi_acp2_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(out);
        return E_NOINTERFACE;
    }
    if (IsEqualIID(iid, &IID_ITfContext)) {
        m->qi_ctx_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(out);
        return E_NOINTERFACE;
    }
    if (IsEqualIID(iid, &IID_ITfRangeACP)) {
        m->qi_racp_guest = is_guest_mem_ptr(iid) && is_guest_mem_ptr(out);
        return E_NOINTERFACE;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mctf_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockCtfUnk *)s)->refs); }
static ULONG WINAPI mctf_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockCtfUnk *)s)->refs); }
static HRESULT WINAPI mctf_advise(void *s, REFIID riid, IUnknown *punk, DWORD mask)
{
    MockCtfUnk *m = (MockCtfUnk *)s;
    (void)punk; (void)mask;
    m->advise_riid_guest = is_guest_mem_ptr(riid);
    return E_FAIL;
}
static HRESULT WINAPI mctf_stub(void *s) { (void)s; return S_OK; }
static const void *g_mctf_vtbl[] = {
    (void *)mctf_qi, (void *)mctf_ar, (void *)mctf_rl,
    (void *)mctf_advise, (void *)mctf_stub, (void *)mctf_stub, (void *)mctf_stub,
    (void *)mctf_stub, (void *)mctf_stub, (void *)mctf_stub, (void *)mctf_stub
};

/* Guest IStream for ITfContext::Unserialize guest-mem Read buffer + >1 MiB cap test */
typedef struct {
    const IStreamVtbl *vtbl;
    LONG refs;
    int read_calls;
    int read_buf_guest;
    size_t pos;
    size_t total;
    BYTE *data;
} CtfMockStream;

static HRESULT WINAPI cstm_qi(IStream *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_ISequentialStream) || IsEqualIID(i, &IID_IStream)) {
        *o = s; IStream_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cstm_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((CtfMockStream *)s)->refs); }
static ULONG WINAPI cstm_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((CtfMockStream *)s)->refs); }
static HRESULT WINAPI cstm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    CtfMockStream *m = (CtfMockStream *)s;
    m->read_calls++;
    if (!is_guest_mem_ptr(pv)) m->read_buf_guest = 0;
    size_t rem = m->pos < m->total ? m->total - m->pos : 0;
    ULONG take = (ULONG)(cb < rem ? cb : rem);
    if (take) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI cstm_write(IStream *s, const void *pv, ULONG cb, ULONG *pw) { (void)s; (void)pv; (void)cb; if (pw) *pw = 0; return E_NOTIMPL; }
static HRESULT WINAPI cstm_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI cstm_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI cstm_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI cstm_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI cstm_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI cstm_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI cstm_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI cstm_stat(IStream *s, STATSTG *p, DWORD f) { (void)s; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI cstm_clone(IStream *s, IStream **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_cstm_vtbl = {
    cstm_qi, cstm_ar, cstm_rl, cstm_read, cstm_write, cstm_seek,
    cstm_setsize, cstm_copyto, cstm_commit, cstm_revert, cstm_lock, cstm_unlock, cstm_stat, cstm_clone
};

static void test_msctf_h18f12_and_caps(void)
{
    ITfThreadMgr *tm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TF_ThreadMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfThreadMgr, (void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "CoCreateInstance ITfThreadMgr hr=0x%lx", (unsigned long)hr);
    if (tm) {
        TfClientId tid = 0;
        ITfThreadMgr_Activate(tm, &tid);
        ITfDocumentMgr *dm = NULL;
        hr = ITfThreadMgr_CreateDocumentMgr(tm, &dm);
        CHECK(hr == S_OK && dm != NULL, "CreateDocumentMgr hr=0x%lx", (unsigned long)hr);
        if (dm) {
            /* 2a: CreateContext QI IID_ITextStoreACP & IID_ITextStoreACP2 must be guest memory + SelfPin */
            MockCtfUnk mu = { g_mctf_vtbl, 1, 0, 0, 0, 0, 0, 0, dm, 0 };
            ULONG dm_base = probe_rc((IUnknown *)dm);
            ITfContext *ctx = NULL;
            TfEditCookie ec = 0;
            hr = ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&mu, &ctx, &ec);
            CHECK(hr == S_OK && ctx != NULL, "CreateContext hr=0x%lx", (unsigned long)hr);
            CHECK(mu.qi_acp_guest == 1 && mu.qi_acp2_guest == 1,
                  "H18F-12 CreateContext QI riid/ppv must be guest mem (acp=%d acp2=%d)",
                  mu.qi_acp_guest, mu.qi_acp2_guest);
            CHECK(mu.dm_rc_in_qi > dm_base,
                  "msctf CreateContext missing SelfPin (base=%lu in_qi=%lu)",
                  (unsigned long)dm_base, (unsigned long)mu.dm_rc_in_qi);

            /* 2a2: AdviseSink(IID_ITextStoreACPSink) riid must be guest memory */
            MockCtfUnk macp = { g_mctf_vtbl, 1, 0, 0, 0, 0, 1, 0, NULL, 0 };
            ITfContext *ctx_acp = NULL;
            TfEditCookie ec_acp = 0;
            hr = ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&macp, &ctx_acp, &ec_acp);
            if (ctx_acp) {
                ITfDocumentMgr_Push(dm, ctx_acp);
                ITfDocumentMgr_Pop(dm, 0);
                ITfContext_Release(ctx_acp);
            }
            CHECK(macp.advise_riid_guest == 1,
                  "H18F-12 msctf AdviseSink IID_ITextStoreACPSink must be guest mem (guest=%d)",
                  macp.advise_riid_guest);

            /* 2b: DocumentMgr::Push QI IID_ITfContext must be guest memory */
            MockCtfUnk mctx = { g_mctf_vtbl, 1, 0, 0, 0, 0, 0, 0, NULL, 0 };
            hr = ITfDocumentMgr_Push(dm, (ITfContext *)&mctx);
            CHECK(hr == E_INVALIDARG && mctx.qi_ctx_guest == 1,
                  "H18F-12 DocumentMgr::Push QI riid/ppv must be guest mem (hr=0x%lx guest=%d)",
                  (unsigned long)hr, mctx.qi_ctx_guest);

            /* 2c: range_get_acp_bounds (via ITfContext::Serialize) QI IID_ITfRangeACP must be guest mem */
            if (ctx) {
                ITfProperty *prop = NULL;
                ITfContextOwnerServices *cos = NULL;
                GUID g_prop = { 0x13602001, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
                if (SUCCEEDED(ITfContext_QueryInterface(ctx, &IID_ITfContextOwnerServices, (void **)&cos)) && cos &&
                    SUCCEEDED(ITfContext_GetProperty(ctx, &g_prop, &prop)) && prop) {
                    MockCtfUnk mrng = { g_mctf_vtbl, 1, 0, 0, 0, 0, 0, 0, NULL, 0 };
                    TF_PERSISTENT_PROPERTY_HEADER_ACP hdr;
                    memset(&hdr, 0, sizeof hdr);
                    CtfMockStream stm = { &g_cstm_vtbl, 1, 0, 1, 0, 0, NULL };
                    hr = ITfContextOwnerServices_Serialize(cos, prop, (ITfRange *)&mrng, &hdr, (IStream *)&stm);
                    CHECK(mrng.qi_racp_guest == 1,
                          "H18F-12 range_get_acp_bounds QI IID_ITfRangeACP must be guest mem (guest=%d hr=0x%lx)",
                          mrng.qi_racp_guest, (unsigned long)hr);

                    /* 2d: ITfContextOwnerServices::Unserialize guest-mem Read buffer + >1 MiB cap lifted */
                    size_t wire_sz = (1u << 20) + 64u;
                    BYTE *wire = (BYTE *)calloc(1, wire_sz);
                    CHECK(wire != NULL, "calloc 1MiB+64 wire");
                    if (wire) {
                        wire[0] = (BYTE)(VT_I4 & 0xFF);
                        wire[1] = (BYTE)(VT_I4 >> 8);
                        wire[2] = 0x78; wire[3] = 0x56; wire[4] = 0x34; wire[5] = 0x12;
                        stm.read_calls = 0; stm.read_buf_guest = 1; stm.pos = 0; stm.total = wire_sz; stm.data = wire;
                        hdr.guidType = g_prop; hdr.ichStart = 0; hdr.cch = 1; hdr.cb = (ULONG)wire_sz;
                        hr = ITfContextOwnerServices_Unserialize(cos, prop, &hdr, (IStream *)&stm, NULL);
                        CHECK(hr == S_OK && stm.read_calls > 0 && stm.read_buf_guest == 1,
                              "msctf Unserialize >1MiB + guest-mem Read buf (hr=0x%lx calls=%d guest=%d)",
                              (unsigned long)hr, stm.read_calls, stm.read_buf_guest);
                        free(wire);
                    }
                    ITfProperty_Release(prop);
                }
                if (cos) ITfContextOwnerServices_Release(cos);
                ITfContext_Release(ctx);
            }
            ITfDocumentMgr_Release(dm);
        }

        /* 2e: PreserveKey cchDesc > 1024 */
        ITfKeystrokeMgr *km = NULL;
        if (SUCCEEDED(ITfThreadMgr_QueryInterface(tm, &IID_ITfKeystrokeMgr, (void **)&km)) && km) {
            WCHAR desc[2049];
            for (int i = 0; i < 2048; i++) desc[i] = L'K';
            desc[2048] = 0;
            GUID gpk = { 0x13602002, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            TF_PRESERVEDKEY pk = { 0x41, 1 };
            hr = ITfKeystrokeMgr_PreserveKey(km, tid, &gpk, &pk, desc, 2048);
            CHECK(hr == S_OK, "msctf PreserveKey(2048) hr=0x%lx", (unsigned long)hr);
            ITfKeystrokeMgr_UnpreserveKey(km, &gpk, &pk);
            ITfKeystrokeMgr_Release(km);
        }
        ITfThreadMgr_Deactivate(tm);
        ITfThreadMgr_Release(tm);
    }

    /* 2f: CategoryMgr RegisterGUIDDescription > 4096 & FindClosestCategory > 65536 */
    ITfCategoryMgr *cm = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_TF_CategoryMgr, NULL, CLSCTX_INPROC_SERVER, &IID_ITfCategoryMgr, (void **)&cm)) && cm) {
        GUID clsid = { 0x13602003, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
        GUID item  = { 0x13602004, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
        WCHAR *long_desc = (WCHAR *)malloc(8193 * sizeof(WCHAR));
        if (long_desc) {
            for (int i = 0; i < 8192; i++) long_desc[i] = L'D';
            long_desc[8192] = 0;
            hr = ITfCategoryMgr_RegisterGUIDDescription(cm, &clsid, &item, long_desc, 8192);
            CHECK(hr == S_OK, "msctf RegisterGUIDDescription(8192) hr=0x%lx", (unsigned long)hr);
            ITfCategoryMgr_UnregisterGUIDDescription(cm, &clsid, &item);
            free(long_desc);
        }
        const ULONG n_cats = 70000u;
        const GUID **arr = (const GUID **)malloc(n_cats * sizeof(const GUID *));
        if (arr) {
            GUID cat_in = { 0x13602005, 0x1111, 0x2222, { 9,8,7,6,5,4,3,2 } };
            GUID cat_out = { 0 };
            for (ULONG i = 0; i < n_cats; i++) arr[i] = &cat_in;
            ITfCategoryMgr_RegisterCategory(cm, &clsid, &cat_in, &item);
            hr = ITfCategoryMgr_FindClosestCategory(cm, &item, &cat_out, arr, n_cats);
            CHECK(hr == S_OK && IsEqualGUID(&cat_out, &cat_in),
                  "msctf FindClosestCategory(70000) hr=0x%lx", (unsigned long)hr);
            ITfCategoryMgr_UnregisterCategory(cm, &clsid, &cat_in, &item);
            free(arr);
        }
        ITfCategoryMgr_Release(cm);
    }

    /* 2g: SetInputScopeXML > 65536 chars */
    HMODULE hctf = LoadLibraryA("msctf.dll");
    if (hctf) {
        typedef HRESULT (WINAPI *FnSetXML)(HWND, WCHAR *);
        FnSetXML pSetXML = (FnSetXML)(void *)GetProcAddress(hctf, "SetInputScopeXML");
        HWND hw = CreateWindowExW(0, L"STATIC", L"ctf_xml", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (pSetXML && hw) {
            WCHAR *xml = (WCHAR *)malloc(70001 * sizeof(WCHAR));
            if (xml) {
                for (int i = 0; i < 70000; i++) xml[i] = L'X';
                xml[70000] = 0;
                hr = pSetXML(hw, xml);
                CHECK(hr == S_OK, "msctf SetInputScopeXML(70000) hr=0x%lx", (unsigned long)hr);
                free(xml);
            }
        }
        /* 2h: H19D-8 + H19D-9 SetInputScopes > 1024 phrases */
        typedef HRESULT (WINAPI *FnSetScopes)(HWND, const DWORD *, UINT, WCHAR **, UINT, WCHAR *, WCHAR *);
        FnSetScopes pSetScopes = (FnSetScopes)(void *)GetProcAddress(hctf, "SetInputScopes");
        if (pSetScopes && hw) {
            const UINT nphr = 1200;
            WCHAR **phrs = (WCHAR **)malloc(nphr * sizeof(WCHAR *));
            if (phrs) {
                for (UINT i = 0; i < nphr; i++) phrs[i] = (WCHAR *)L"p";
                DWORD sc = 0;
                hr = pSetScopes(hw, &sc, 1, phrs, nphr, NULL, NULL);
                CHECK(hr == S_OK, "H19D-8/9 msctf SetInputScopes(1200 phrases) hr=0x%lx", (unsigned long)hr);
                free(phrs);
            }
        }
        if (hw) DestroyWindow(hw);
    }
}

/* ==================================================================
 * SECTION 3: H18F-12 + caps uiautomation.cpp
 * ================================================================== */
static const CLSID kCLSID_CUIAutomation_t = { 0xFF48DBA4, 0x60EF, 0x4201, { 0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E } };
static const IID   kIID_IUIAutomation_t   = { 0x30CBE57D, 0xD9D0, 0x452A, { 0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE } };
static const IID   kIID_IUIA_Cond_t       = { 0x352FFBA8, 0x0973, 0x437C, { 0xA6, 0x1F, 0xF6, 0x4C, 0xAF, 0xD8, 0x1D, 0xF9 } };
static const IID   kIID_IUIA_ProxyFac_t   = { 0xDC5BB542, 0x7C9E, 0x4E68, { 0x99, 0xA9, 0xB8, 0x91, 0x47, 0xCA, 0xB3, 0xD1 } };
static const IID   kIID_IRawProvSimple_t  = { 0xD6DD68D1, 0x86FD, 0x4332, { 0x86, 0x66, 0x9A, 0xBE, 0xDE, 0xA2, 0xD2, 0x4C } };
static const IID   kIID_IRawProvFrag_t    = { 0xF7063DA8, 0x8359, 0x439C, { 0x92, 0x97, 0xBB, 0xC5, 0x29, 0x9A, 0x7D, 0x87 } };

typedef struct {
    const void *vtbl;
    LONG refs;
    int qi_calls;
    int all_qi_guest;
} MockUiaObj;

static HRESULT WINAPI muia_qi(IUnknown *s, REFIID iid, void **out)
{
    MockUiaObj *m = (MockUiaObj *)s;
    m->qi_calls++;
    if (!is_guest_mem_ptr(iid) || !is_guest_mem_ptr(out)) m->all_qi_guest = 0;
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI muia_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockUiaObj *)s)->refs); }
static ULONG WINAPI muia_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockUiaObj *)s)->refs); }
static HRESULT WINAPI muia_get_opts(void *s, int *p) { (void)s; *p = 0; return S_OK; }
static HRESULT WINAPI muia_get_pat(void *s, int id, IUnknown **p) { (void)s; (void)id; *p = NULL; return S_OK; }
static HRESULT WINAPI muia_get_prop(void *s, int id, VARIANT *v) { (void)s; (void)id; VariantInit(v); return S_OK; }
static HRESULT WINAPI muia_get_host(void *s, void **p) { (void)s; *p = NULL; return S_OK; }
static const void *g_muia_vtbl[] = {
    (void *)muia_qi, (void *)muia_ar, (void *)muia_rl,
    (void *)muia_get_opts, (void *)muia_get_pat, (void *)muia_get_prop, (void *)muia_get_host
};

/* Flat 300-child provider tree to verify UiaFind > 256 cap removed */
typedef struct FlatProv {
    const void *simple_vtbl;
    const void *frag_vtbl;
    LONG refs;
    int idx; /* -1 = root, 0..299 = children */
} FlatProv;
static FlatProv g_flat_root;
static FlatProv g_flat_kids[300];

static HRESULT WINAPI fp_qi(IUnknown *s, REFIID iid, void **out)
{
    FlatProv *p = (FlatProv *)s;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_IRawProvSimple_t)) {
        InterlockedIncrement(&p->refs); *out = &p->simple_vtbl; return S_OK;
    }
    if (IsEqualIID(iid, &kIID_IRawProvFrag_t)) {
        InterlockedIncrement(&p->refs); *out = &p->frag_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fp_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((FlatProv *)s)->refs); }
static ULONG WINAPI fp_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((FlatProv *)s)->refs); }
static const void *g_fp_simple_vtbl[] = {
    (void *)fp_qi, (void *)fp_ar, (void *)fp_rl,
    (void *)muia_get_opts, (void *)muia_get_pat, (void *)muia_get_prop, (void *)muia_get_host
};
static FlatProv *f_to_fp(void *s) { return (FlatProv *)((char *)s - offsetof(FlatProv, frag_vtbl)); }
static HRESULT WINAPI fpf_qi(IUnknown *s, REFIID i, void **o) { return fp_qi((IUnknown *)f_to_fp(s), i, o); }
static ULONG WINAPI fpf_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&f_to_fp(s)->refs); }
static ULONG WINAPI fpf_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&f_to_fp(s)->refs); }
static HRESULT WINAPI fpf_nav(void *s, int dir, void **out)
{
    FlatProv *p = f_to_fp(s);
    *out = NULL;
    FlatProv *t = NULL;
    if (dir == 0 /* Parent */ && p->idx >= 0) t = &g_flat_root;
    else if (dir == 1 /* NextSibling */ && p->idx >= 0 && p->idx + 1 < 300) t = &g_flat_kids[p->idx + 1];
    else if (dir == 2 /* PreviousSibling */ && p->idx > 0) t = &g_flat_kids[p->idx - 1];
    else if (dir == 3 /* FirstChild */ && p->idx < 0) t = &g_flat_kids[0];
    else if (dir == 4 /* LastChild */ && p->idx < 0) t = &g_flat_kids[299];
    if (t) { InterlockedIncrement(&t->refs); *out = &t->frag_vtbl; }
    return S_OK;
}
static HRESULT WINAPI fpf_rtid(void *s, SAFEARRAY **out) { (void)s; *out = NULL; return S_OK; }
static HRESULT WINAPI fpf_rect(void *s, void *r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI fpf_emb(void *s, SAFEARRAY **out) { (void)s; *out = NULL; return S_OK; }
static HRESULT WINAPI fpf_focus(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fpf_root(void *s, void **out) { (void)s; *out = NULL; return S_OK; }
static const void *g_fp_frag_vtbl[] = {
    (void *)fpf_qi, (void *)fpf_ar, (void *)fpf_rl,
    (void *)fpf_nav, (void *)fpf_rtid, (void *)fpf_rect, (void *)fpf_emb, (void *)fpf_focus, (void *)fpf_root
};

typedef struct {
    int MaxDepth;
    BOOL FindFirst;
    BOOL ExcludeRoot;
    void *pFindCondition;
} UiaFindParams_t;
typedef struct {
    void *pViewCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
} UiaCacheRequest_t;

/* Minimal IAccessible mock to verify H19D-5 UiaIAccessibleProvider / LegacyAccTearOff / AccFragment* SelfPin */
static const IID kIID_IAcc_t     = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const IID kIID_LegAcc_t   = { 0xE44C3566, 0x915D, 0x4070, { 0x99, 0xC6, 0x04, 0x7B, 0xFF, 0x5A, 0x08, 0xF5 } };
static const IID kIID_FragRoot_t = { 0x620CE2A5, 0xAB8F, 0x40A9, { 0x86, 0xCB, 0xDE, 0x3C, 0x75, 0x59, 0x9B, 0x58 } };
typedef struct {
    const void *vtbl;
    LONG refs;
    IUnknown *prov_to_check;
    ULONG prov_rc_in_name;
    ULONG prov_rc_in_nav;
    ULONG prov_rc_in_rect;
    ULONG prov_rc_in_focus_set;
    ULONG prov_rc_in_froot;
    ULONG prov_rc_in_hit;
    ULONG prov_rc_in_getfocus;
} MockAcc;
static HRESULT WINAPI macc_qi(IUnknown *s, REFIID i, void **o)
{
    MockAcc *m = (MockAcc *)s;
    if (IsEqualIID(i, &IID_IOleWindow) && m->prov_to_check)
        m->prov_rc_in_froot = probe_rc(m->prov_to_check);
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IDispatch) || IsEqualIID(i, &kIID_IAcc_t)) {
        InterlockedIncrement(&m->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI macc_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockAcc *)s)->refs); }
static ULONG WINAPI macc_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockAcc *)s)->refs); }
static HRESULT WINAPI macc_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI macc_get_parent(void *s, IDispatch **pp)
{
    MockAcc *m = (MockAcc *)s;
    if (m->prov_to_check) m->prov_rc_in_nav = probe_rc(m->prov_to_check);
    *pp = NULL;
    return S_FALSE;
}
static HRESULT WINAPI macc_get_name(void *s, VARIANT vc, BSTR *out)
{
    MockAcc *m = (MockAcc *)s;
    (void)vc;
    if (m->prov_to_check) m->prov_rc_in_name = probe_rc(m->prov_to_check);
    *out = SysAllocString(L"acc-name");
    return S_OK;
}
static HRESULT WINAPI macc_get_state(void *s, VARIANT vc, VARIANT *out)
{
    MockAcc *m = (MockAcc *)s;
    (void)vc;
    if (m->prov_to_check) m->prov_rc_in_rect = probe_rc(m->prov_to_check);
    out->vt = VT_I4; out->lVal = 0;
    return S_OK;
}
static HRESULT WINAPI macc_get_focus(void *s, VARIANT *out)
{
    MockAcc *m = (MockAcc *)s;
    if (m->prov_to_check) m->prov_rc_in_getfocus = probe_rc(m->prov_to_check);
    VariantInit(out);
    return S_FALSE;
}
static HRESULT WINAPI macc_select(void *s, LONG flags, VARIANT vc)
{
    MockAcc *m = (MockAcc *)s;
    (void)flags; (void)vc;
    if (m->prov_to_check) m->prov_rc_in_focus_set = probe_rc(m->prov_to_check);
    return S_OK;
}
static HRESULT WINAPI macc_hittest(void *s, LONG x, LONG y, VARIANT *out)
{
    MockAcc *m = (MockAcc *)s;
    (void)x; (void)y;
    if (m->prov_to_check) m->prov_rc_in_hit = probe_rc(m->prov_to_check);
    VariantInit(out);
    return S_FALSE;
}
static const void *g_macc_vtbl[28] = {
    (void *)macc_qi, (void *)macc_ar, (void *)macc_rl,
    (void *)macc_stub, (void *)macc_stub, (void *)macc_stub, (void *)macc_stub,
    (void *)macc_get_parent, (void *)macc_stub, (void *)macc_stub, (void *)macc_get_name,
    (void *)macc_stub, (void *)macc_stub, (void *)macc_stub, (void *)macc_get_state,
    (void *)macc_stub, (void *)macc_stub, (void *)macc_stub, (void *)macc_get_focus,
    (void *)macc_stub, (void *)macc_stub, (void *)macc_select, (void *)macc_stub,
    (void *)macc_stub, (void *)macc_hittest, (void *)macc_stub, (void *)macc_stub, (void *)macc_stub
};

static void test_uia_h18f12_and_caps(void)
{
    /* 3a: CUIAutomation QI calls (CreateAndCondition, CreateOrCondition, CreateNotCondition, CreateProxyFactoryEntry) */
    IUnknown *uia_u = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation_t, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation_t, (void **)&uia_u);
    CHECK(hr == S_OK && uia_u != NULL, "CoCreateInstance CUIAutomation hr=0x%lx", (unsigned long)hr);
    if (uia_u) {
        void **vt = *(void ***)uia_u;
        /* IUIAutomation vtable slots:
         * 25 = CreateAndCondition, 28 = CreateOrCondition, 31 = CreateNotCondition,
         * 42 = IntNativeArrayToSafeArray, 43 = IntSafeArrayToNativeArray,
         * 47 = CreateProxyFactoryEntry */
        typedef HRESULT (WINAPI *FnAndOr)(void *, void *, void *, void **);
        typedef HRESULT (WINAPI *FnNot)(void *, void *, void **);
        typedef HRESULT (WINAPI *FnPfe)(void *, void *, void **);
        typedef HRESULT (WINAPI *FnArrToSa)(void *, int *, int, SAFEARRAY **);
        typedef HRESULT (WINAPI *FnSaToArr)(void *, SAFEARRAY *, int **, int *);
        MockUiaObj mc = { g_muia_vtbl, 1, 0, 1 };
        void *out = NULL;
        ((FnAndOr)vt[25])(uia_u, &mc, &mc, &out);
        ((FnAndOr)vt[28])(uia_u, &mc, &mc, &out);
        ((FnNot)vt[31])(uia_u, &mc, &out);
        ((FnPfe)vt[47])(uia_u, &mc, &out);
        CHECK(mc.qi_calls >= 4 && mc.all_qi_guest == 1,
              "H18F-12 CUIAutomation QI riid/ppv must be guest mem (calls=%d guest=%d)",
              mc.qi_calls, mc.all_qi_guest);

        /* 3b: IntNativeArrayToSafeArray & IntSafeArrayToNativeArray > 65536 */
        const int big_n = 70000;
        int *in_arr = (int *)malloc((size_t)big_n * sizeof(int));
        if (in_arr) {
            for (int i = 0; i < big_n; i++) in_arr[i] = i * 3 + 1;
            SAFEARRAY *sa = NULL;
            hr = ((FnArrToSa)vt[42])(uia_u, in_arr, big_n, &sa);
            CHECK(hr == S_OK && sa != NULL, "uia IntNativeArrayToSafeArray(70000) hr=0x%lx", (unsigned long)hr);
            if (sa) {
                int *out_arr = NULL;
                int out_cnt = 0;
                hr = ((FnSaToArr)vt[43])(uia_u, sa, &out_arr, &out_cnt);
                CHECK(hr == S_OK && out_cnt == big_n && out_arr != NULL &&
                      out_arr[0] == 1 && out_arr[big_n - 1] == (big_n - 1) * 3 + 1,
                      "uia IntSafeArrayToNativeArray(70000) hr=0x%lx cnt=%d", (unsigned long)hr, out_cnt);
                if (out_arr) CoTaskMemFree(out_arr);
                SafeArrayDestroy(sa);
            }
            free(in_arr);
        }
        IUnknown_Release(uia_u);
    }

    /* 3c: UIA flat APIs: UiaNodeFromProvider + UiaNavigate (guest QI), RaiseStructureChangedEvent >1024, RaiseChangesEvent >1024, UiaFind >256 */
    HMODULE hu = LoadLibraryA("uiautomationcore.dll");
    if (hu) {
        typedef HRESULT (WINAPI *FnNodeFromProv)(void *, void **);
        typedef HRESULT (WINAPI *FnNodeRel)(void *);
        typedef HRESULT (WINAPI *FnNav)(void *, int, void *, void *, SAFEARRAY **, BSTR *);
        typedef HRESULT (WINAPI *FnRaiseStruct)(void *, int, int *, int);
        typedef HRESULT (WINAPI *FnRaiseChanges)(void *, int, void *);
        typedef HRESULT (WINAPI *FnFind)(void *, UiaFindParams_t *, UiaCacheRequest_t *, SAFEARRAY **, SAFEARRAY **, SAFEARRAY **);
        FnNodeFromProv pNfp = (FnNodeFromProv)(void *)GetProcAddress(hu, "UiaNodeFromProvider");
        FnNodeRel pNrel = (FnNodeRel)(void *)GetProcAddress(hu, "UiaNodeRelease");
        FnNav pNav = (FnNav)(void *)GetProcAddress(hu, "UiaNavigate");
        FnRaiseStruct pRsc = (FnRaiseStruct)(void *)GetProcAddress(hu, "UiaRaiseStructureChangedEvent");
        FnRaiseChanges pRch = (FnRaiseChanges)(void *)GetProcAddress(hu, "UiaRaiseChangesEvent");
        FnFind pFind = (FnFind)(void *)GetProcAddress(hu, "UiaFind");

        if (pNfp && pNrel && pNav) {
            MockUiaObj mp = { g_muia_vtbl, 1, 0, 1 };
            void *hn = NULL;
            if (SUCCEEDED(pNfp(&mp, &hn)) && hn) {
                SAFEARRAY *res = NULL;
                BSTR ts = NULL;
                UiaCacheRequest_t cr;
                memset(&cr, 0, sizeof cr);
                pNav(hn, 3 /* FirstChild */, NULL, &cr, &res, &ts);
                if (res) SafeArrayDestroy(res);
                if (ts) SysFreeString(ts);
                pNrel(hn);
            }
            CHECK(mp.qi_calls >= 1 && mp.all_qi_guest == 1,
                  "H18F-12 UiaNavigate prov QI riid/ppv must be guest mem (calls=%d guest=%d)",
                  mp.qi_calls, mp.all_qi_guest);
        }
        if (pRsc) {
            MockUiaObj mp = { g_muia_vtbl, 1, 0, 1 };
            int rtid[2000];
            for (int i = 0; i < 2000; i++) rtid[i] = i;
            hr = pRsc(&mp, 0, rtid, 2000);
            CHECK(hr == S_OK, "uia UiaRaiseStructureChangedEvent(2000) hr=0x%lx", (unsigned long)hr);
        }
        if (pRch) {
            MockUiaObj mp = { g_muia_vtbl, 1, 0, 1 };
            /* UiaChangeInfo is { int uiaId; VARIANT payload; VARIANT extraInfo; } */
            struct { int id; VARIANT p1; VARIANT p2; } *cis = calloc(2000, sizeof(*cis));
            if (cis) {
                hr = pRch(&mp, 2000, cis);
                CHECK(hr == S_OK, "uia UiaRaiseChangesEvent(2000) hr=0x%lx", (unsigned long)hr);
                free(cis);
            }
        }
        if (pNfp && pNrel && pFind) {
            g_flat_root.simple_vtbl = g_fp_simple_vtbl;
            g_flat_root.frag_vtbl = g_fp_frag_vtbl;
            g_flat_root.refs = 1;
            g_flat_root.idx = -1;
            for (int i = 0; i < 300; i++) {
                g_flat_kids[i].simple_vtbl = g_fp_simple_vtbl;
                g_flat_kids[i].frag_vtbl = g_fp_frag_vtbl;
                g_flat_kids[i].refs = 1;
                g_flat_kids[i].idx = i;
            }
            void *hn = NULL;
            if (SUCCEEDED(pNfp(&g_flat_root, &hn)) && hn) {
                UiaFindParams_t fp = { -1, FALSE, TRUE /* ExcludeRoot */, NULL };
                UiaCacheRequest_t cr;
                memset(&cr, 0, sizeof cr);
                SAFEARRAY *sa_res = NULL, *sa_props = NULL, *sa_ts = NULL;
                hr = pFind(hn, &fp, &cr, &sa_res, &sa_props, &sa_ts);
                LONG lb = 0, ub = -1;
                if (sa_res) { SafeArrayGetLBound(sa_res, 1, &lb); SafeArrayGetUBound(sa_res, 1, &ub); }
                CHECK(hr == S_OK && sa_res != NULL && (ub - lb + 1) == 300,
                      "uia UiaFind(300 kids) expected 300 got hr=0x%lx cnt=%ld",
                      (unsigned long)hr, (long)(ub - lb + 1));
                if (sa_res) SafeArrayDestroy(sa_res);
                if (sa_props) SafeArrayDestroy(sa_props);
                if (sa_ts) SafeArrayDestroy(sa_ts);
                pNrel(hn);
            }
        }
        /* 3d: H19D-5 UiaIAccessibleProvider / LegacyAccTearOff SelfPin */
        {
            typedef HRESULT (WINAPI *FnProvFromAcc)(void *, LONG, DWORD, IUnknown **);
            FnProvFromAcc pFromAcc = (FnProvFromAcc)(void *)GetProcAddress(hu, "UiaProviderFromIAccessible");
            if (pFromAcc) {
                MockAcc ma;
                memset(&ma, 0, sizeof ma);
                ma.vtbl = g_macc_vtbl;
                ma.refs = 1;
                IUnknown *prov = NULL;
                hr = pFromAcc(&ma, 0, 0, &prov);
                CHECK(hr == S_OK && prov != NULL, "H19D-5 UiaProviderFromIAccessible hr=0x%lx", (unsigned long)hr);
                if (prov) {
                    ma.prov_to_check = prov;
                    IUnknown *leg = NULL;
                    hr = IUnknown_QueryInterface(prov, &kIID_LegAcc_t, (void **)&leg);
                    CHECK(hr == S_OK && leg != NULL, "H19D-5 QI ILegacyIAccessibleProvider hr=0x%lx", (unsigned long)hr);
                    if (leg) {
                        ULONG base_rc = probe_rc(prov);
                        void **lvt = *(void ***)leg;
                        typedef HRESULT (WINAPI *FnGetName)(void *, BSTR *);
                        BSTR nm = NULL;
                        hr = ((FnGetName)lvt[8])(leg, &nm);
                        CHECK(hr == S_OK && ma.prov_rc_in_name > base_rc,
                              "H19D-5 LegacyAccTearOff::get_Name missing SelfPin (hr=0x%lx base=%lu in=%lu)",
                              (unsigned long)hr, (unsigned long)base_rc, (unsigned long)ma.prov_rc_in_name);
                        if (nm) SysFreeString(nm);
                        IUnknown_Release(leg);
                    }
                    IUnknown *frag = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(prov, &kIID_IRawProvFrag_t, (void **)&frag)) && frag) {
                        ULONG base_rc = probe_rc(prov);
                        void **fvt = *(void ***)frag;
                        typedef HRESULT (WINAPI *FnFNav)(void *, int, IUnknown **);
                        typedef HRESULT (WINAPI *FnFRect)(void *, double *);
                        typedef HRESULT (WINAPI *FnFFocus)(void *);
                        typedef HRESULT (WINAPI *FnFRoot)(void *, IUnknown **);
                        IUnknown *out_u = NULL;
                        double rc4[4] = { 0 };
                        ((FnFNav)fvt[3])(frag, 0 /* Parent */, &out_u);
                        if (out_u) { IUnknown_Release(out_u); out_u = NULL; }
                        ((FnFRect)fvt[5])(frag, rc4);
                        ((FnFFocus)fvt[7])(frag);
                        ((FnFRoot)fvt[8])(frag, &out_u);
                        if (out_u) { IUnknown_Release(out_u); out_u = NULL; }
                        CHECK(ma.prov_rc_in_nav > base_rc && ma.prov_rc_in_rect > base_rc &&
                              ma.prov_rc_in_focus_set > base_rc && ma.prov_rc_in_froot > base_rc,
                              "H19D-5 AccFragmentTearOff missing SelfPin (base=%lu nav=%lu rect=%lu focus=%lu froot=%lu)",
                              (unsigned long)base_rc, (unsigned long)ma.prov_rc_in_nav,
                              (unsigned long)ma.prov_rc_in_rect, (unsigned long)ma.prov_rc_in_focus_set,
                              (unsigned long)ma.prov_rc_in_froot);
                        IUnknown_Release(frag);
                    }
                    IUnknown *froot = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(prov, &kIID_FragRoot_t, (void **)&froot)) && froot) {
                        ULONG base_rc = probe_rc(prov);
                        void **rvt = *(void ***)froot;
                        typedef HRESULT (WINAPI *FnFromPt)(void *, double, double, IUnknown **);
                        typedef HRESULT (WINAPI *FnGetFoc)(void *, IUnknown **);
                        IUnknown *out_u = NULL;
                        ((FnFromPt)rvt[3])(froot, 1.0, 2.0, &out_u);
                        if (out_u) { IUnknown_Release(out_u); out_u = NULL; }
                        ((FnGetFoc)rvt[4])(froot, &out_u);
                        if (out_u) { IUnknown_Release(out_u); out_u = NULL; }
                        CHECK(ma.prov_rc_in_hit > base_rc && ma.prov_rc_in_getfocus > base_rc,
                              "H19D-5 AccFragmentRootTearOff missing SelfPin (base=%lu hit=%lu focus=%lu)",
                              (unsigned long)base_rc, (unsigned long)ma.prov_rc_in_hit,
                              (unsigned long)ma.prov_rc_in_getfocus);
                        IUnknown_Release(froot);
                    }
                    IUnknown_Release(prov);
                }
                CHECK(ma.refs == 1, "H19D-5 MockAcc leaked ref (refs=%ld)", (long)ma.refs);
            }
        }
    }
}

/* ==================================================================
 * SECTION 4: H18F-3 + H18F-14 urlmon.cpp
 * ================================================================== */
typedef struct {
    const IBindStatusCallbackVtbl *bsc_vtbl;
    const IHttpNegotiate2Vtbl *hn2_vtbl;
    const IServiceProviderVtbl *sp_vtbl;
    LONG refs;
    int all_qi_guest;
    int qi_calls;
    int seh_on_start;
    int seh_on_data;
    int seh_on_begin_tx;
    int bt_calls;
    void *ro_on_stop;
    DWORD bindf_ret;
    int obj_avail_calls;
    int obj_avail_riid_guest;
    IMoniker *mk_to_check;
    ULONG mk_rc_in_cb;
    IInternetProtocol *custom_proto;
} P136Bsc;

static P136Bsc *hn2_to_bsc(void *s) { return (P136Bsc *)((char *)s - offsetof(P136Bsc, hn2_vtbl)); }
static P136Bsc *sp_to_bsc(void *s)  { return (P136Bsc *)((char *)s - offsetof(P136Bsc, sp_vtbl)); }

static HRESULT WINAPI pbsc_qi(IBindStatusCallback *s, REFIID iid, void **out)
{
    P136Bsc *b = (P136Bsc *)s;
    b->qi_calls++;
    if (!is_guest_mem_ptr(iid) || !is_guest_mem_ptr(out)) b->all_qi_guest = 0;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IBindStatusCallback)) {
        InterlockedIncrement(&b->refs); *out = &b->bsc_vtbl; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IHttpNegotiate) || IsEqualIID(iid, &IID_IHttpNegotiate2)) {
        InterlockedIncrement(&b->refs); *out = &b->hn2_vtbl; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IServiceProvider)) {
        InterlockedIncrement(&b->refs); *out = &b->sp_vtbl; return S_OK;
    }
    if (b->custom_proto && IsEqualIID(iid, &IID_IInternetProtocol)) {
        IInternetProtocol_AddRef(b->custom_proto);
        *out = b->custom_proto;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pbsc_ar(IBindStatusCallback *s) { return (ULONG)InterlockedIncrement(&((P136Bsc *)s)->refs); }
static ULONG WINAPI pbsc_rl(IBindStatusCallback *s) { return (ULONG)InterlockedDecrement(&((P136Bsc *)s)->refs); }
static HRESULT WINAPI pbsc_start(IBindStatusCallback *s, DWORD r, IBinding *pb)
{
    P136Bsc *b = (P136Bsc *)s;
    (void)r; (void)pb;
    if (b->mk_to_check) b->mk_rc_in_cb = probe_rc((IUnknown *)b->mk_to_check);
    if (b->seh_on_start) { b->seh_on_start = 0; RaiseException(0xE0136440u, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI pbsc_prio(IBindStatusCallback *s, LONG *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI pbsc_low(IBindStatusCallback *s, DWORD r) { (void)s; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI pbsc_prog(IBindStatusCallback *s, ULONG p, ULONG m, ULONG c, LPCWSTR t) { (void)s; (void)p; (void)m; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI pbsc_stop(IBindStatusCallback *s, HRESULT hr, LPCWSTR err)
{
    P136Bsc *b = (P136Bsc *)s;
    (void)hr; (void)err;
    if (b->ro_on_stop) {
        DWORD oldp = 0;
        void *pg = b->ro_on_stop;
        b->ro_on_stop = NULL;
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static HRESULT WINAPI pbsc_gbi(IBindStatusCallback *s, DWORD *grf, BINDINFO *bi)
{
    P136Bsc *b = (P136Bsc *)s;
    if (b->mk_to_check) b->mk_rc_in_cb = probe_rc((IUnknown *)b->mk_to_check);
    if (grf) *grf = b->bindf_ret;
    (void)bi;
    return S_OK;
}
static HRESULT WINAPI pbsc_data(IBindStatusCallback *s, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *stg)
{
    P136Bsc *b = (P136Bsc *)s;
    (void)f; (void)sz; (void)fe; (void)stg;
    if (b->seh_on_data) { b->seh_on_data = 0; RaiseException(0xE0136440u, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI pbsc_obj(IBindStatusCallback *s, REFIID r, IUnknown *u)
{
    P136Bsc *b = (P136Bsc *)s;
    (void)u;
    b->obj_avail_calls++;
    b->obj_avail_riid_guest = is_guest_mem_ptr(r);
    return S_OK;
}
static const IBindStatusCallbackVtbl g_pbsc_vtbl = {
    pbsc_qi, pbsc_ar, pbsc_rl, pbsc_start, pbsc_prio, pbsc_low, pbsc_prog, pbsc_stop, pbsc_gbi, pbsc_data, pbsc_obj
};

static HRESULT WINAPI phn_qi(IHttpNegotiate2 *s, REFIID i, void **o) { return pbsc_qi((IBindStatusCallback *)hn2_to_bsc(s), i, o); }
static ULONG WINAPI phn_ar(IHttpNegotiate2 *s) { return (ULONG)InterlockedIncrement(&hn2_to_bsc(s)->refs); }
static ULONG WINAPI phn_rl(IHttpNegotiate2 *s) { return (ULONG)InterlockedDecrement(&hn2_to_bsc(s)->refs); }
static HRESULT WINAPI phn_bt(IHttpNegotiate2 *s, LPCWSTR url, LPCWSTR hdr, DWORD res, LPWSTR *add)
{
    P136Bsc *b = hn2_to_bsc(s);
    (void)url; (void)hdr; (void)res;
    b->bt_calls++;
    if (b->seh_on_begin_tx) { b->seh_on_begin_tx = 0; RaiseException(0xE0136440u, 0, 0, NULL); }
    if (add) {
        WCHAR *h = (WCHAR *)CoTaskMemAlloc(16);
        if (h) wcscpy(h, L"X-T: 1\r\n");
        *add = h;
    }
    return S_OK;
}
static HRESULT WINAPI phn_resp(IHttpNegotiate2 *s, DWORD c, LPCWSTR rh, LPCWSTR qh, LPWSTR *add)
{
    (void)s; (void)c; (void)rh; (void)qh;
    if (add) *add = NULL;
    return S_OK;
}
static HRESULT WINAPI phn_secid(IHttpNegotiate2 *s, BYTE *pb, DWORD *pcb, DWORD_PTR r)
{
    (void)s; (void)pb; (void)r;
    if (pcb) *pcb = 0;
    return S_OK;
}
static const IHttpNegotiate2Vtbl g_phn2_vtbl = { phn_qi, phn_ar, phn_rl, phn_bt, phn_resp, phn_secid };

static HRESULT WINAPI psp_qi(IServiceProvider *s, REFIID i, void **o) { return pbsc_qi((IBindStatusCallback *)sp_to_bsc(s), i, o); }
static ULONG WINAPI psp_ar(IServiceProvider *s) { return (ULONG)InterlockedIncrement(&sp_to_bsc(s)->refs); }
static ULONG WINAPI psp_rl(IServiceProvider *s) { return (ULONG)InterlockedDecrement(&sp_to_bsc(s)->refs); }
static HRESULT WINAPI psp_qs(IServiceProvider *s, REFGUID gsvc, REFIID riid, void **ppv)
{
    P136Bsc *b = sp_to_bsc(s);
    b->qi_calls++;
    if (!is_guest_mem_ptr(gsvc) || !is_guest_mem_ptr(riid) || !is_guest_mem_ptr(ppv)) b->all_qi_guest = 0;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static const IServiceProviderVtbl g_psp_vtbl = { psp_qi, psp_ar, psp_rl, psp_qs };

/* Custom IPersistMoniker class + IInternetProtocol to test BindToObject obj_created path + OnObjectAvailable riid */
static const CLSID kCLSID_P136Pm = { 0x13606001, 0x1440, 0x4158, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x60, 0x01 } };
typedef struct { const IPersistMonikerVtbl *vtbl; LONG refs; } P136PmObj;
static P136PmObj *g_pm_obj = NULL;
static HRESULT WINAPI ppm_qi(IPersistMoniker *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IPersistMoniker)) {
        InterlockedIncrement(&((P136PmObj *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ppm_ar(IPersistMoniker *s) { return (ULONG)InterlockedIncrement(&((P136PmObj *)s)->refs); }
static ULONG WINAPI ppm_rl(IPersistMoniker *s) { return (ULONG)InterlockedDecrement(&((P136PmObj *)s)->refs); }
static HRESULT WINAPI ppm_gcid(IPersistMoniker *s, CLSID *c) { (void)s; *c = kCLSID_P136Pm; return S_OK; }
static HRESULT WINAPI ppm_dirty(IPersistMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ppm_load(IPersistMoniker *s, BOOL f, IMoniker *m, LPBC bc, DWORD g) { (void)s; (void)f; (void)m; (void)bc; (void)g; return S_OK; }
static HRESULT WINAPI ppm_save(IPersistMoniker *s, IMoniker *m, LPBC bc, BOOL r) { (void)s; (void)m; (void)bc; (void)r; return S_OK; }
static HRESULT WINAPI ppm_savec(IPersistMoniker *s, IMoniker *m, LPBC bc) { (void)s; (void)m; (void)bc; return S_OK; }
static HRESULT WINAPI ppm_cur(IPersistMoniker *s, IMoniker **m) { (void)s; *m = NULL; return E_NOTIMPL; }
static const IPersistMonikerVtbl g_ppm_vtbl = { ppm_qi, ppm_ar, ppm_rl, ppm_gcid, ppm_dirty, ppm_load, ppm_save, ppm_savec, ppm_cur };

typedef struct { const IClassFactoryVtbl *vtbl; LONG refs; } P136PmCf;
static HRESULT WINAPI pmcf_qi(IClassFactory *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = s; IClassFactory_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pmcf_ar(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((P136PmCf *)s)->refs); }
static ULONG WINAPI pmcf_rl(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((P136PmCf *)s)->refs); }
static HRESULT WINAPI pmcf_ci(IClassFactory *s, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!g_pm_obj) return E_FAIL;
    return ppm_qi((IPersistMoniker *)g_pm_obj, riid, ppv);
}
static HRESULT WINAPI pmcf_ls(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const IClassFactoryVtbl g_pmcf_vtbl = { pmcf_qi, pmcf_ar, pmcf_rl, pmcf_ci, pmcf_ls };

typedef struct {
    const IInternetProtocolVtbl *vtbl;
    LONG refs;
    int sp_ok;
    int hn_bt_ro_ok;
    int hn_seh_caught;
    int sent;
    int report_clsid;
} P136Proto;

typedef struct { IHttpNegotiate2 *hn2; void *out; HRESULT hr; } HnCallCtx;
static void call_hn_bt(void *p) { HnCallCtx *c = (HnCallCtx *)p; c->hr = IHttpNegotiate2_BeginningTransaction(c->hn2, L"http://x/", L"", 0, (LPWSTR *)c->out); }

static HRESULT WINAPI ppr_qi(IInternetProtocol *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IInternetProtocolRoot) || IsEqualIID(i, &IID_IInternetProtocol)) {
        *o = s; IInternetProtocol_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ppr_ar(IInternetProtocol *s) { return (ULONG)InterlockedIncrement(&((P136Proto *)s)->refs); }
static ULONG WINAPI ppr_rl(IInternetProtocol *s) { return (ULONG)InterlockedDecrement(&((P136Proto *)s)->refs); }
static HRESULT WINAPI ppr_start(IInternetProtocol *s, LPCWSTR url, IInternetProtocolSink *sink, IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    P136Proto *pr = (P136Proto *)s;
    (void)url; (void)bi; (void)grf; (void)res;
    IServiceProvider *sp = NULL;
    if (SUCCEEDED(IInternetProtocolSink_QueryInterface(sink, &IID_IServiceProvider, (void **)&sp)) && sp) {
        IHttpNegotiate2 *hn2 = NULL;
        if (SUCCEEDED(IServiceProvider_QueryService(sp, &IID_IHttpNegotiate2, &IID_IHttpNegotiate2, (void **)&hn2)) && hn2) {
            pr->sp_ok = 1;
            /* Test HttpNegTO::BeginningTransaction with unwritable out pointer */
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                HRESULT bhr = IHttpNegotiate2_BeginningTransaction(hn2, L"http://x/", L"", 0, (LPWSTR *)ro);
                if (bhr == E_POINTER) pr->hn_bt_ro_ok = 1;
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            /* Test GetRootSecurityId forwarding */
            BYTE sid[32] = { 0 }; DWORD sid_cb = sizeof sid;
            IHttpNegotiate2_GetRootSecurityId(hn2, sid, &sid_cb, 0);
            /* Test QueryService forwarding to guest bsc */
            void *dummy = NULL;
            GUID g_other = { 0x13603001, 1, 2, { 1,2,3,4,5,6,7,8 } };
            IServiceProvider_QueryService(sp, &g_other, &g_other, &dummy);
            IHttpNegotiate2_Release(hn2);
        }
        IServiceProvider_Release(sp);
    }
    if (pr->report_clsid)
        IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_CLASSIDAVAILABLE, L"{13606001-1440-4158-8122-334455666001}");
    IInternetProtocolSink_ReportData(sink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION | BSCF_DATAFULLYAVAILABLE, 4, 4);
    IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ppr_cont(IInternetProtocol *s, PROTOCOLDATA *pd) { (void)s; (void)pd; return S_OK; }
static HRESULT WINAPI ppr_abort(IInternetProtocol *s, HRESULT hr, DWORD o) { (void)s; (void)hr; (void)o; return S_OK; }
static HRESULT WINAPI ppr_term(IInternetProtocol *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI ppr_susp(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ppr_res(IInternetProtocol *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ppr_read(IInternetProtocol *s, void *pv, ULONG cb, ULONG *pr)
{
    P136Proto *p = (P136Proto *)s;
    if (p->sent) { *pr = 0; return S_FALSE; }
    ULONG n = cb < 4 ? cb : 4;
    memcpy(pv, "DATA", n);
    *pr = n;
    p->sent = 1;
    return S_OK;
}
static HRESULT WINAPI ppr_seek(IInternetProtocol *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ppr_lock(IInternetProtocol *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI ppr_unlock(IInternetProtocol *s) { (void)s; return S_OK; }
static const IInternetProtocolVtbl g_ppr_vtbl = {
    ppr_qi, ppr_ar, ppr_rl, ppr_start, ppr_cont, ppr_abort, ppr_term, ppr_susp, ppr_res, ppr_read, ppr_seek, ppr_lock, ppr_unlock
};

/* BindProtocolObj::handle_sink_switch SelfPin + SEH unwind test */
typedef struct {
    const IInternetProtocolSinkVtbl *vtbl;
    LONG refs;
    IUnknown *bp_to_check;
    ULONG bp_rc_in_switch;
    int seh_in_switch;
} SwitchSink;
static HRESULT WINAPI sws_qi(IInternetProtocolSink *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IInternetProtocolSink)) { *o = s; IInternetProtocolSink_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sws_ar(IInternetProtocolSink *s) { return (ULONG)InterlockedIncrement(&((SwitchSink *)s)->refs); }
static ULONG WINAPI sws_rl(IInternetProtocolSink *s) { return (ULONG)InterlockedDecrement(&((SwitchSink *)s)->refs); }
static HRESULT WINAPI sws_switch(IInternetProtocolSink *s, PROTOCOLDATA *pd)
{
    SwitchSink *ss = (SwitchSink *)s;
    (void)pd;
    if (ss->bp_to_check) ss->bp_rc_in_switch = probe_rc(ss->bp_to_check);
    if (ss->seh_in_switch) { ss->seh_in_switch = 0; RaiseException(0xE0136440u, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI sws_prog(IInternetProtocolSink *s, ULONG c, LPCWSTR t) { (void)s; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI sws_data(IInternetProtocolSink *s, DWORD f, ULONG p, ULONG m) { (void)s; (void)f; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI sws_res(IInternetProtocolSink *s, HRESULT hr, DWORD e, LPCWSTR r) { (void)s; (void)hr; (void)e; (void)r; return S_OK; }
static const IInternetProtocolSinkVtbl g_sws_vtbl = { sws_qi, sws_ar, sws_rl, sws_switch, sws_prog, sws_data, sws_res };

typedef struct { const IInternetBindInfoVtbl *vtbl; LONG refs; } SwitchBi;
static HRESULT WINAPI sbi_qi(IInternetBindInfo *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IInternetBindInfo)) { *o = s; IInternetBindInfo_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sbi_ar(IInternetBindInfo *s) { return (ULONG)InterlockedIncrement(&((SwitchBi *)s)->refs); }
static ULONG WINAPI sbi_rl(IInternetBindInfo *s) { return (ULONG)InterlockedDecrement(&((SwitchBi *)s)->refs); }
static HRESULT WINAPI sbi_gbi(IInternetBindInfo *s, DWORD *grf, BINDINFO *bi) { (void)s; if (grf) *grf = 0; (void)bi; return S_OK; }
static HRESULT WINAPI sbi_gbs(IInternetBindInfo *s, ULONG t, LPOLESTR *p, ULONG c, ULONG *pc) { (void)s; (void)t; (void)p; (void)c; if (pc) *pc = 0; return INET_E_USE_DEFAULT_PROTOCOLHANDLER; }
static const IInternetBindInfoVtbl g_sbi_vtbl = { sbi_qi, sbi_ar, sbi_rl, sbi_gbi, sbi_gbs };

typedef struct { IInternetProtocolSink *sink; PROTOCOLDATA *pd; } SwCallCtx;
static void call_switch(void *p) { SwCallCtx *c = (SwCallCtx *)p; IInternetProtocolSink_Switch(c->sink, c->pd); }

typedef struct { IMoniker *mk; IBindCtx *bc; void **out; HRESULT hr; } MkCallCtx;
static void call_bts(void *p) { MkCallCtx *c = (MkCallCtx *)p; c->hr = IMoniker_BindToStorage(c->mk, c->bc, NULL, &IID_IStream, c->out); }

static void test_urlmon_h18f3_and_caps(void)
{
    HMODULE hum = LoadLibraryA("urlmon.dll");
    CHECK(hum != NULL, "LoadLibraryA urlmon.dll");
    if (!hum) return;
    typedef HRESULT (WINAPI *FnGetSess)(DWORD, IInternetSession **, DWORD);
    typedef HRESULT (WINAPI *FnMkEx)(IMoniker *, LPCWSTR, IMoniker **, DWORD);
    typedef HRESULT (WINAPI *FnRegBsc)(IBindCtx *, IBindStatusCallback *, IBindStatusCallback **, DWORD);
    typedef HRESULT (WINAPI *FnRevBsc)(IBindCtx *, IBindStatusCallback *);
    typedef HRESULT (WINAPI *FnZoneMgr)(IServiceProvider *, IInternetZoneManager **, DWORD);
    typedef HRESULT (WINAPI *FnCreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
    FnGetSess pGetSess = (FnGetSess)(void *)GetProcAddress(hum, "CoInternetGetSession");
    FnMkEx pMkEx = (FnMkEx)(void *)GetProcAddress(hum, "CreateURLMonikerEx");
    FnRegBsc pRegBsc = (FnRegBsc)(void *)GetProcAddress(hum, "RegisterBindStatusCallback");
    FnRevBsc pRevBsc = (FnRevBsc)(void *)GetProcAddress(hum, "RevokeBindStatusCallback");
    FnZoneMgr pZoneMgr = (FnZoneMgr)(void *)GetProcAddress(hum, "CoInternetCreateZoneManager");
    FnCreateUri pCreateUri = (FnCreateUri)(void *)GetProcAddress(hum, "CreateUri");
    CHECK(pGetSess && pMkEx && pRegBsc && pRevBsc && pZoneMgr && pCreateUri, "urlmon GetProcAddress");
    if (!pGetSess || !pMkEx || !pRegBsc || !pRevBsc || !pZoneMgr || !pCreateUri) return;

    /* 4a: BindProtocolObj::handle_sink_switch SelfPin + SEH unwind */
    IInternetSession *sess = NULL;
    HRESULT hr = pGetSess(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=0x%lx", (unsigned long)hr);
    if (sess) {
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, L"about:blank", NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding hr=0x%lx", (unsigned long)hr);
        if (bp) {
            IInternetProtocolSink *bp_sink = NULL;
            hr = IInternetProtocol_QueryInterface(bp, &IID_IInternetProtocolSink, (void **)&bp_sink);
            if (SUCCEEDED(hr) && bp_sink) {
                SwitchSink ss = { &g_sws_vtbl, 1, (IUnknown *)bp, 0, 0 };
                SwitchBi sbi = { &g_sbi_vtbl, 1 };
                IInternetProtocol_Start(bp, L"about:blank", (IInternetProtocolSink *)&ss, (IInternetBindInfo *)&sbi, 0, 0);

                ULONG bp_base = probe_rc((IUnknown *)bp);
                char payload[8] = "SWITCH!";
                PROTOCOLDATA pd = { 0, 1, payload, sizeof payload };
                IInternetProtocolSink_Switch(bp_sink, &pd);
                CHECK(ss.bp_rc_in_switch > bp_base,
                      "H18F-3 handle_sink_switch missing SelfPin (base=%lu in=%lu)",
                      (unsigned long)bp_base, (unsigned long)ss.bp_rc_in_switch);

                LONG ss_rc_before = ss.refs;
                ss.seh_in_switch = 1;
                SwCallCtx sctx = { bp_sink, &pd };
                SehNote sn;
                int caught = seh_call(call_switch, &sctx, &sn);
                CHECK(caught == 1 && ss.refs == ss_rc_before,
                      "H18F-3 handle_sink_switch SEH leaked sink ref (caught=%d before=%ld after=%ld)",
                      caught, (long)ss_rc_before, (long)ss.refs);

                IInternetProtocol_Terminate(bp, 0);
                IInternetProtocolSink_Release(bp_sink);
            }
            IInternetProtocol_Release(bp);
        }
        IInternetSession_Release(sess);
    }

    /* 4b: UrlMoniker::BindToStorage + NsBindSink SpTO/HttpNegTO/finish_storage */
    IMoniker *mk = NULL;
    hr = pMkEx(NULL, L"about:blank", &mk, URL_MK_UNIFORM);
    CHECK(hr == S_OK && mk != NULL, "CreateURLMonikerEx about:blank hr=0x%lx", (unsigned long)hr);
    if (mk) {
        /* Custom protocol via BSC::QI(IID_IInternetProtocol) -> exercises NsBindSink SpTO/HttpNegTO + finish_storage */
        P136Proto proto = { &g_ppr_vtbl, 1, 0, 0, 0, 0, 0 };
        P136Bsc bsc;
        memset(&bsc, 0, sizeof bsc);
        bsc.bsc_vtbl = &g_pbsc_vtbl;
        bsc.hn2_vtbl = &g_phn2_vtbl;
        bsc.sp_vtbl  = &g_psp_vtbl;
        bsc.refs = 1;
        bsc.all_qi_guest = 1;
        bsc.mk_to_check = mk;
        bsc.custom_proto = (IInternetProtocol *)&proto;

        IBindCtx *bc = NULL;
        hr = CreateBindCtx(0, &bc);
        CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
        if (bc) {
            pRegBsc(bc, (IBindStatusCallback *)&bsc, NULL, 0);
            ULONG mk_base = probe_rc((IUnknown *)mk);
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc ppv page");
            if (page) {
                /* Post-AppCall VirtualProtect(ppvObj, PAGE_READONLY) in OnStopBinding */
                bsc.ro_on_stop = page;
                hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)page);
                CHECK(hr == E_POINTER,
                      "H18F-3 BindToStorage/finish_storage post-AppCall RO expected E_POINTER got 0x%lx", (unsigned long)hr);
                CHECK(bsc.all_qi_guest == 1 && bsc.qi_calls >= 3,
                      "H18F-3 urlmon QI/QS riid/ppv must be guest mem (calls=%d guest=%d)",
                      bsc.qi_calls, bsc.all_qi_guest);
                CHECK(bsc.mk_rc_in_cb > mk_base,
                      "H18F-3 BindToStorage missing SelfPin on UrlMoniker (base=%lu in=%lu)",
                      (unsigned long)mk_base, (unsigned long)bsc.mk_rc_in_cb);
                CHECK(proto.sp_ok == 1 && proto.hn_bt_ro_ok == 1,
                      "H18F-3 NsBindSink SpTO/HttpNegTO failed (sp=%d hn_ro=%d)", proto.sp_ok, proto.hn_bt_ro_ok);

                /* Now test about:blank direct BindToStorage path: SEH unwind in OnStartBinding + post-AppCall RO */
                bsc.custom_proto = NULL;
                bsc.qi_calls = 0; bsc.all_qi_guest = 1;
                LONG bsc_rc_before = bsc.refs;
                ULONG mk_rc_before = probe_rc((IUnknown *)mk);
                bsc.seh_on_start = 1;
                void *stm_out = NULL;
                MkCallCtx mctx = { mk, bc, &stm_out, S_OK };
                SehNote sn;
                int caught = seh_call(call_bts, &mctx, &sn);
                CHECK(caught == 1, "H18F-3 BindToStorage SEH in OnStartBinding caught=%d", caught);
                CHECK(bsc.refs == bsc_rc_before && probe_rc((IUnknown *)mk) == mk_rc_before,
                      "H18F-3 BindToStorage SEH leaked refs (bsc %ld->%ld, mk %lu->%lu)",
                      (long)bsc_rc_before, (long)bsc.refs, (unsigned long)mk_rc_before, (unsigned long)probe_rc((IUnknown *)mk));
                CHECK(bsc.all_qi_guest == 1 && bsc.qi_calls >= 2,
                      "H18F-3 BindToStorage direct path QI/QS guest mem (calls=%d guest=%d)",
                      bsc.qi_calls, bsc.all_qi_guest);

                DWORD oldp = 0;
                VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                bsc.ro_on_stop = page;
                hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)page);
                CHECK(hr == E_POINTER,
                      "H18F-3 BindToStorage direct about: post-AppCall RO expected E_POINTER got 0x%lx", (unsigned long)hr);

                /* 4b2: bind_object_via_protocol obj_created path: post-AppCall RO + async OnObjectAvailable guest riid */
                P136PmObj pm_obj = { &g_ppm_vtbl, 1 };
                P136PmCf pm_cf = { &g_pmcf_vtbl, 1 };
                DWORD pm_ck = 0;
                g_pm_obj = &pm_obj;
                if (SUCCEEDED(CoRegisterClassObject(&kCLSID_P136Pm, (IUnknown *)&pm_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &pm_ck))) {
                    proto.report_clsid = 1;
                    proto.sent = 0;
                    bsc.custom_proto = (IInternetProtocol *)&proto;
                    bsc.bindf_ret = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    bsc.ro_on_stop = page;
                    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)page);
                    CHECK(hr == E_POINTER && pm_obj.refs == 1,
                          "H18F-3 BindToObject obj_created sync RO expected E_POINTER & refs=1 got hr=0x%lx refs=%ld",
                          (unsigned long)hr, (long)pm_obj.refs);

                    proto.sent = 0;
                    bsc.bindf_ret = BINDF_ASYNCHRONOUS;
                    bsc.obj_avail_calls = 0;
                    bsc.obj_avail_riid_guest = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
                    bsc.ro_on_stop = page;
                    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)page);
                    CHECK(hr == E_POINTER && bsc.obj_avail_calls == 1 && bsc.obj_avail_riid_guest == 1 && pm_obj.refs == 1,
                          "H18F-3 BindToObject obj_created async OnObjectAvailable guest riid + RO (hr=0x%lx calls=%d guest=%d refs=%ld)",
                          (unsigned long)hr, bsc.obj_avail_calls, bsc.obj_avail_riid_guest, (long)pm_obj.refs);

                    bsc.bindf_ret = 0;
                    bsc.custom_proto = NULL;
                    proto.report_clsid = 0;
                    CoRevokeClassObject(pm_ck);
                }
                g_pm_obj = NULL;

                VirtualFree(page, 0, MEM_RELEASE);
            }
            pRevBsc(bc, (IBindStatusCallback *)&bsc);
            IBindCtx_Release(bc);
        }
        CHECK(bsc.refs == 1, "H18F-3 bsc final refcount=%ld want 1", (long)bsc.refs);
        CHECK(proto.refs == 1, "H18F-3 proto final refcount=%ld want 1", (long)proto.refs);
        IMoniker_Release(mk);
    }

    /* 4c: H18F-14 SetZoneCustomPolicy > 16 MiB (17 MiB) succeeds + round-trips */
    IInternetZoneManager *zm = NULL;
    if (SUCCEEDED(pZoneMgr(NULL, &zm, 0)) && zm) {
        static const GUID kPol = { 0x13604001, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
        const DWORD big_sz = (17u << 20);
        BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(big != NULL, "VirtualAlloc 17 MiB policy");
        if (big) {
            big[0] = 0x5A;
            big[big_sz - 1] = 0xA5;
            hr = IInternetZoneManager_SetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, big, big_sz, 0);
            CHECK(hr == S_OK, "H18F-14 SetZoneCustomPolicy(17 MiB) expected S_OK got 0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                BYTE *got = NULL;
                DWORD got_sz = 0;
                hr = IInternetZoneManager_GetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, &got, &got_sz, 0);
                CHECK(hr == S_OK && got != NULL && got_sz == big_sz && got[0] == 0x5A && got[big_sz - 1] == 0xA5,
                      "H18F-14 GetZoneCustomPolicy(17 MiB) round-trip hr=0x%lx sz=%lu", (unsigned long)hr, (unsigned long)got_sz);
                if (got) CoTaskMemFree(got);
                /* Reset small so we don't hold 17 MiB in process global map */
                BYTE tiny = 1;
                IInternetZoneManager_SetZoneCustomPolicy(zm, URLZONE_INTERNET, &kPol, &tiny, 1, 0);
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
        IInternetZoneManager_Release(zm);
    }

    /* 4d: H18F-14 CreateUri > MAX_URL_LEN (140000 chars > 0x20000) */
    {
        size_t n = 140000;
        WCHAR *long_url = (WCHAR *)malloc((n + 32) * sizeof(WCHAR));
        if (long_url) {
            wcscpy(long_url, L"http://example.com/");
            size_t pref = wcslen(long_url);
            for (size_t i = 0; i < n; i++) long_url[pref + i] = L'a';
            long_url[pref + n] = 0;
            IUri *uri = NULL;
            hr = pCreateUri(long_url, Uri_CREATE_CANONICALIZE, 0, &uri);
            CHECK(hr == S_OK && uri != NULL, "H18F-14 CreateUri(140K) hr=0x%lx", (unsigned long)hr);
            if (uri) IUri_Release(uri);
            free(long_url);
        }
    }

    /* 4e: H18F-14 RegisterMediaTypeClass > 1024 entries without silent eviction */
    {
        typedef HRESULT (WINAPI *FnRegMtc)(IBindCtx *, UINT, const LPCSTR *, const GUID *, DWORD);
        typedef HRESULT (WINAPI *FnFindMtc)(IBindCtx *, LPCSTR, GUID *, DWORD);
        FnRegMtc pReg = (FnRegMtc)(void *)GetProcAddress(hum, "RegisterMediaTypeClass");
        FnFindMtc pFind = (FnFindMtc)(void *)GetProcAddress(hum, "FindMediaTypeClass");
        IBindCtx *bc = NULL;
        if (pReg && pFind && SUCCEEDED(CreateBindCtx(0, &bc)) && bc) {
            const UINT cnt = 1100;
            char (*names)[48] = calloc(cnt, 48);
            const char **ptrs = calloc(cnt, sizeof(const char *));
            GUID *clsids = calloc(cnt, sizeof(GUID));
            if (names && ptrs && clsids) {
                for (UINT i = 0; i < cnt; i++) {
                    snprintf(names[i], 48, "application/x-p136-mt-%u", i);
                    ptrs[i] = names[i];
                    clsids[i].Data1 = 0x13605000u + i;
                    clsids[i].Data2 = 0x1440;
                }
                hr = pReg(bc, cnt, ptrs, clsids, 0);
                CHECK(hr == S_OK, "H18F-14 RegisterMediaTypeClass(1100) hr=0x%lx", (unsigned long)hr);
                GUID out0 = { 0 }, outLast = { 0 };
                HRESULT hr0 = pFind(bc, names[0], &out0, 0);
                HRESULT hrL = pFind(bc, names[cnt - 1], &outLast, 0);
                CHECK(hr0 == S_OK && IsEqualGUID(&out0, &clsids[0]) &&
                      hrL == S_OK && IsEqualGUID(&outLast, &clsids[cnt - 1]),
                      "H18F-14 FindMediaTypeClass(1100) evicted entry 0 (hr0=0x%lx hrL=0x%lx)",
                      (unsigned long)hr0, (unsigned long)hrL);
            }
            free(names); free(ptrs); free(clsids);
            IBindCtx_Release(bc);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_mshtml_activex_h18f9();
    test_msctf_h18f12_and_caps();
    test_uia_h18f12_and_caps();
    test_urlmon_h18f3_and_caps();
    CoUninitialize();
    if (g_fails == 0) {
        puts("TEST_P136_URLUIA_1440 OK");
        return 0;
    }
    fprintf(stderr, "TEST_P136_URLUIA_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
