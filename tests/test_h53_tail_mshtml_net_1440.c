/*
 * Regression test for Hunt 53 Disjoint Tail (mshtml + netapi32):
 *   1. H53-COM-05 (src/mshtml_doc.cpp): tt::SelfPin<T> in SegmentObj::GetElement
 *      and SelectionServicesObj::{SetSelectionType, AddElementSegment,
 *      GetSelectionServicesListener} — re-entrant last-ref drop & SEH unwind.
 *   2. H53-PRF-08 (src/mshtml_events.cpp, src/mshtml_style.cpp, src/mshtml_internal.h):
 *      WINAPI event helpers (put_on/get_on/attach/detach/add_listener/remove_listener)
 *      and style helpers (core_*_tdec_bool/pixel/pos/attribute, disp_invoke_common,
 *      cur_get_bool) — functional parity & x64 XMM6-15 non-volatile preservation.
 *   3. H53-PRF-08 (src/netapi32_internal.h, src/netapi32.cpp):
 *      WINAPI check_local_server / inline is_local_server, server_enum_ex, dc_ctx_valid
 *      across netapi32.cpp and netapi32_ext.cpp — NULL/empty/local/bad-ptr/invalid-name/
 *      remote (RPC_S_SERVER_UNAVAILABLE vs ERROR_BAD_NETPATH) & x64 XMM6-15 preservation.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <servprov.h>
#include <mshtml.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_EXC 0xE0005340u

/* ---- Portable SEH wrapper (x64 & i386 mingw-gcc) ---- */
struct seh_node { volatile DWORD code; };

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}

/* Verify XMM6..XMM15 survive a callback untouched (x64 Windows ABI invariant) */
typedef void (*xmm_fn_t)(void *);
static __attribute__((noinline)) int run_check_xmm6_15(xmm_fn_t fn, void *arg)
{
    uint64_t pre[20], post[20];
    for (int i = 0; i < 20; i++) pre[i] = 0x5348000011223344ULL ^ ((uint64_t)i * 0x9E3779B97F4A7C15ULL);
    int diff = 0;
    __asm__ __volatile__(
        "movdqu 0x00(%[pre]), %%xmm6\n\t"
        "movdqu 0x10(%[pre]), %%xmm7\n\t"
        "movdqu 0x20(%[pre]), %%xmm8\n\t"
        "movdqu 0x30(%[pre]), %%xmm9\n\t"
        "movdqu 0x40(%[pre]), %%xmm10\n\t"
        "movdqu 0x50(%[pre]), %%xmm11\n\t"
        "movdqu 0x60(%[pre]), %%xmm12\n\t"
        "movdqu 0x70(%[pre]), %%xmm13\n\t"
        "movdqu 0x80(%[pre]), %%xmm14\n\t"
        "movdqu 0x90(%[pre]), %%xmm15\n\t"
        "subq $32, %%rsp\n\t"
        "movq %[arg], %%rcx\n\t"
        "call *%[fn]\n\t"
        "addq $32, %%rsp\n\t"
        "movdqu %%xmm6,  0x00(%[post])\n\t"
        "movdqu %%xmm7,  0x10(%[post])\n\t"
        "movdqu %%xmm8,  0x20(%[post])\n\t"
        "movdqu %%xmm9,  0x30(%[post])\n\t"
        "movdqu %%xmm10, 0x40(%[post])\n\t"
        "movdqu %%xmm11, 0x50(%[post])\n\t"
        "movdqu %%xmm12, 0x60(%[post])\n\t"
        "movdqu %%xmm13, 0x70(%[post])\n\t"
        "movdqu %%xmm14, 0x80(%[post])\n\t"
        "movdqu %%xmm15, 0x90(%[post])\n\t"
        :
        : [pre] "r"(pre), [post] "r"(post), [fn] "r"(fn), [arg] "r"(arg)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    for (int i = 0; i < 20; i++) if (pre[i] != post[i]) diff++;
    return diff == 0;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = (void *)seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
typedef void (*xmm_fn_t)(void *);
static int run_check_xmm6_15(xmm_fn_t fn, void *arg) { fn(arg); return 1; }
#endif

/* =========================================================================
 * Part 1: H53-COM-05 — mshtml_doc SelfPin (re-entrant drop + SEH unwind)
 * ========================================================================= */
typedef struct IEditSvc IEditSvc;
typedef struct ISelSvc ISelSvc;
typedef struct IElemSeg IElemSeg;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEditSvc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEditSvc *);
    ULONG   (WINAPI *Release)(IEditSvc *);
    HRESULT (WINAPI *AddDesigner)(IEditSvc *, void *);
    HRESULT (WINAPI *RemoveDesigner)(IEditSvc *, void *);
    HRESULT (WINAPI *GetSelectionServices)(IEditSvc *, void *, void **);
} IEditSvcVtbl;
struct IEditSvc { IEditSvcVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISelSvc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISelSvc *);
    ULONG   (WINAPI *Release)(ISelSvc *);
    HRESULT (WINAPI *SetSelectionType)(ISelSvc *, DWORD, void *);
    HRESULT (WINAPI *GetMarkupContainer)(ISelSvc *, void **);
    HRESULT (WINAPI *AddSegment)(ISelSvc *, void *, void *, void **);
    HRESULT (WINAPI *AddElementSegment)(ISelSvc *, void *, void **);
    HRESULT (WINAPI *RemoveSegment)(ISelSvc *, void *);
    HRESULT (WINAPI *GetSelectionServicesListener)(ISelSvc *, void **);
} ISelSvcVtbl;
struct ISelSvc { ISelSvcVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IElemSeg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IElemSeg *);
    ULONG   (WINAPI *Release)(IElemSeg *);
    HRESULT (WINAPI *GetPointers)(IElemSeg *, void *, void *);
    HRESULT (WINAPI *GetElement)(IElemSeg *, void **);
} IElemSegVtbl;
struct IElemSeg { IElemSegVtbl *lpVtbl; };

typedef struct {
    IUnknown iface;
    LONG refs;
    IUnknown *drop_target;
    int throw_on_addref;
    int fired;
} HookUnk;

static HRESULT WINAPI HU_QI(IUnknown *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(i); *o = i; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI HU_AddRef(IUnknown *i)
{
    HookUnk *u = (HookUnk *)i;
    if (u->drop_target) {
        IUnknown *t = u->drop_target;
        u->drop_target = NULL;
        u->fired = 1;
        IUnknown_Release(t);
    }
    if (u->throw_on_addref) RaiseException(TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI HU_Release(IUnknown *i)
{
    return (ULONG)InterlockedDecrement(&((HookUnk *)i)->refs);
}
static IUnknownVtbl g_hu_vtbl = { HU_QI, HU_AddRef, HU_Release };

typedef struct { ISelSvc *ss; IElemSeg *seg; HookUnk *hu; } SelCallArg;
static void call_set_sel_type(void *p) { SelCallArg *a = (SelCallArg *)p; a->ss->lpVtbl->SetSelectionType(a->ss, 2, &a->hu->iface); }
static void call_add_elem_seg(void *p) { SelCallArg *a = (SelCallArg *)p; void *out = NULL; a->ss->lpVtbl->AddElementSegment(a->ss, &a->hu->iface, &out); }
static void call_get_elem(void *p) { SelCallArg *a = (SelCallArg *)p; void *out = NULL; a->seg->lpVtbl->GetElement(a->seg, &out); }
static void call_get_listener(void *p) { SelCallArg *a = (SelCallArg *)p; void *out = NULL; a->ss->lpVtbl->GetSelectionServicesListener(a->ss, &out); }

static void test_mshtml_doc_selfpin(void)
{
    static const CLSID clsid_html = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
    static const GUID sid_edit = { 0x3050F7F9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
    static const GUID iid_edit = { 0x3050F663, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

    IServiceProvider *sp = NULL;
    HRESULT hr = CoCreateInstance(&clsid_html, NULL, CLSCTX_INPROC_SERVER, &IID_IServiceProvider, (void **)&sp);
    CHECK(hr == S_OK && sp != NULL, "CoCreateInstance(HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!sp) return;

    IEditSvc *es = NULL;
    hr = IServiceProvider_QueryService(sp, &sid_edit, &iid_edit, (void **)&es);
    CHECK(hr == S_OK && es != NULL, "QueryService(SID_SHTMLEditServices) hr=0x%08lx", (unsigned long)hr);
    if (!es) { IServiceProvider_Release(sp); return; }

    /* 1a. Re-entrant last-ref drop during SetSelectionType */
    {
        ISelSvc *ss = NULL;
        hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
        CHECK(hr == S_OK && ss != NULL, "GetSelectionServices(1a)");
        if (ss) {
            HookUnk hu = { { &g_hu_vtbl }, 1, (IUnknown *)ss, 0, 0 };
            hr = ss->lpVtbl->SetSelectionType(ss, 1, &hu.iface);
            CHECK(hr == S_OK && hu.fired == 1 && hu.refs == 1,
                  "SetSelectionType reentrant drop hr=0x%08lx fired=%d refs=%ld",
                  (unsigned long)hr, hu.fired, (long)hu.refs);
        }
    }

    /* 1b. Re-entrant last-ref drop during AddElementSegment */
    {
        ISelSvc *ss = NULL;
        hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
        CHECK(hr == S_OK && ss != NULL, "GetSelectionServices(1b)");
        if (ss) {
            HookUnk hu = { { &g_hu_vtbl }, 1, (IUnknown *)ss, 0, 0 };
            IElemSeg *seg = NULL;
            hr = ss->lpVtbl->AddElementSegment(ss, &hu.iface, (void **)&seg);
            CHECK(hr == S_OK && seg != NULL && hu.fired == 1 && hu.refs == 2,
                  "AddElementSegment reentrant drop hr=0x%08lx seg=%p fired=%d refs=%ld",
                  (unsigned long)hr, (void *)seg, hu.fired, (long)hu.refs);
            if (seg) {
                /* 1c. Re-entrant last-ref drop during SegmentObj::GetElement */
                hu.drop_target = (IUnknown *)seg;
                hu.fired = 0;
                void *out = NULL;
                hr = seg->lpVtbl->GetElement(seg, &out);
                CHECK(hr == S_OK && out == &hu.iface && hu.fired == 1 && hu.refs == 2,
                      "GetElement reentrant drop hr=0x%08lx out=%p fired=%d refs=%ld",
                      (unsigned long)hr, out, hu.fired, (long)hu.refs);
                if (out) IUnknown_Release((IUnknown *)out);
                CHECK(hu.refs == 1, "GetElement post-release refs=%ld", (long)hu.refs);
            }
        }
    }

    /* 1d. Re-entrant last-ref drop during GetSelectionServicesListener */
    {
        ISelSvc *ss = NULL;
        hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
        CHECK(hr == S_OK && ss != NULL, "GetSelectionServices(1d)");
        if (ss) {
            HookUnk hu = { { &g_hu_vtbl }, 1, NULL, 0, 0 };
            hr = ss->lpVtbl->SetSelectionType(ss, 1, &hu.iface);
            CHECK(hr == S_OK && hu.refs == 2, "SetSelectionType setup(1d)");
            hu.drop_target = (IUnknown *)ss;
            void *out = NULL;
            hr = ss->lpVtbl->GetSelectionServicesListener(ss, &out);
            CHECK(hr == S_OK && out == &hu.iface && hu.fired == 1 && hu.refs == 2,
                  "GetListener reentrant drop hr=0x%08lx fired=%d refs=%ld",
                  (unsigned long)hr, hu.fired, (long)hu.refs);
            if (out) IUnknown_Release((IUnknown *)out);
            CHECK(hu.refs == 1, "GetListener post-release refs=%ld", (long)hu.refs);
        }
    }

    /* 1e. SEH unwind + re-entrant last-ref drop across all 4 SelfPin methods */
    {
        ISelSvc *ss = NULL;
        hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
        CHECK(hr == S_OK && ss != NULL, "GetSelectionServices(1e-set)");
        if (ss) {
            HookUnk hu = { { &g_hu_vtbl }, 1, (IUnknown *)ss, 1, 0 };
            SelCallArg a = { ss, NULL, &hu };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_set_sel_type, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC && hu.fired == 1 && hu.refs == 1,
                  "SetSelectionType SEH+drop caught=%d code=0x%08lx refs=%ld",
                  caught, (unsigned long)sn.code, (long)hu.refs);
        }

        ss = NULL;
        hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
        CHECK(hr == S_OK && ss != NULL, "GetSelectionServices(1e-add)");
        if (ss) {
            HookUnk hu = { { &g_hu_vtbl }, 1, (IUnknown *)ss, 1, 0 };
            SelCallArg a = { ss, NULL, &hu };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_add_elem_seg, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC && hu.fired == 1 && hu.refs == 1,
                  "AddElementSegment SEH+drop caught=%d code=0x%08lx refs=%ld",
                  caught, (unsigned long)sn.code, (long)hu.refs);
        }

        ss = NULL;
        hr = es->lpVtbl->GetSelectionServices(es, NULL, (void **)&ss);
        CHECK(hr == S_OK && ss != NULL, "GetSelectionServices(1e-get)");
        if (ss) {
            HookUnk hu = { { &g_hu_vtbl }, 1, NULL, 0, 0 };
            IElemSeg *seg = NULL;
            CHECK(ss->lpVtbl->SetSelectionType(ss, 1, &hu.iface) == S_OK, "1e setup listener");
            CHECK(ss->lpVtbl->AddElementSegment(ss, &hu.iface, (void **)&seg) == S_OK && seg != NULL, "1e setup seg");
            if (seg) {
                hu.drop_target = (IUnknown *)seg;
                hu.throw_on_addref = 1;
                SelCallArg a = { ss, seg, &hu };
                struct seh_node sn = { 0 };
                int caught = seh_call(call_get_elem, &a, &sn);
                CHECK(caught && sn.code == TEST_EXC && hu.fired == 1 && hu.refs == 2,
                      "GetElement SEH+drop caught=%d code=0x%08lx refs=%ld",
                      caught, (unsigned long)sn.code, (long)hu.refs);
            }
            hu.drop_target = (IUnknown *)ss;
            hu.fired = 0;
            hu.throw_on_addref = 1;
            SelCallArg a = { ss, NULL, &hu };
            struct seh_node sn = { 0 };
            int caught = seh_call(call_get_listener, &a, &sn);
            CHECK(caught && sn.code == TEST_EXC && hu.fired == 1 && hu.refs == 1,
                  "GetListener SEH+drop caught=%d code=0x%08lx refs=%ld",
                  caught, (unsigned long)sn.code, (long)hu.refs);
        }
    }

    es->lpVtbl->Release(es);
    IServiceProvider_Release(sp);
}

/* =========================================================================
 * Part 2: H53-PRF-08 — MSHTML Style & Events WINAPI helpers + XMM6-15
 * ========================================================================= */
typedef struct {
    IDispatch iface;
    LONG refs;
} DummyDisp;

static HRESULT WINAPI DD_QI(IDispatch *i, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { IDispatch_AddRef(i); *o = i; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI DD_AddRef(IDispatch *i) { return (ULONG)InterlockedIncrement(&((DummyDisp *)i)->refs); }
static ULONG WINAPI DD_Release(IDispatch *i) { return (ULONG)InterlockedDecrement(&((DummyDisp *)i)->refs); }
static HRESULT WINAPI DD_GetTypeInfoCount(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI DD_GetTypeInfo(IDispatch *i, UINT idx, LCID l, ITypeInfo **t) { (void)i;(void)idx;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI DD_GetIDsOfNames(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI DD_Invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{ (void)i;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)ae; return S_OK; }
static IDispatchVtbl g_dd_vtbl = { DD_QI, DD_AddRef, DD_Release, DD_GetTypeInfoCount, DD_GetTypeInfo, DD_GetIDsOfNames, DD_Invoke };

typedef struct {
    IHTMLStyle *st;
    IHTMLCurrentStyle2 *cs2;
    IHTMLElement *el;
    IHTMLElement2 *el2;
    IEventTarget *et;
    IDispatch *cb;
} MshtmlXmmCtx;

static void exercise_mshtml_helpers(void *arg)
{
    MshtmlXmmCtx *c = (MshtmlXmmCtx *)arg;

    /* Style: core_{put,get}_tdec_bool, core_{put,get}_pixel, core_{put,get}_pos */
    VARIANT_BOOL vb = VARIANT_FALSE;
    CHECK(IHTMLStyle_put_textDecorationUnderline(c->st, VARIANT_TRUE) == S_OK, "put_textDecorationUnderline");
    CHECK(IHTMLStyle_get_textDecorationUnderline(c->st, &vb) == S_OK && vb == VARIANT_TRUE, "get_textDecorationUnderline");
    CHECK(IHTMLStyle_put_textDecorationNone(c->st, VARIANT_TRUE) == S_OK, "put_textDecorationNone");
    CHECK(IHTMLStyle_get_textDecorationUnderline(c->st, &vb) == S_OK && vb == VARIANT_FALSE, "underline cleared by none");

    LONG px = 0;
    CHECK(IHTMLStyle_put_pixelWidth(c->st, 123) == S_OK, "put_pixelWidth");
    CHECK(IHTMLStyle_get_pixelWidth(c->st, &px) == S_OK && px == 123, "get_pixelWidth=%ld", (long)px);

    float pos = 0.0f;
    CHECK(IHTMLStyle_put_posLeft(c->st, 42.5f) == S_OK, "put_posLeft");
    CHECK(IHTMLStyle_get_posLeft(c->st, &pos) == S_OK && pos > 42.0f && pos < 43.0f, "get_posLeft=%f", pos);

    /* Style: core_{set,get,remove}_attribute & disp_invoke_common */
    BSTR attr = SysAllocString(L"color");
    VARIANT vin, vout;
    VariantInit(&vin); VariantInit(&vout);
    vin.vt = VT_BSTR; vin.bstrVal = SysAllocString(L"red");
    CHECK(IHTMLStyle_setAttribute(c->st, attr, vin, 0) == S_OK, "style setAttribute");
    CHECK(IHTMLStyle_getAttribute(c->st, attr, 0, &vout) == S_OK && vout.vt == VT_BSTR && vout.bstrVal && wcscmp(vout.bstrVal, L"red") == 0,
          "style getAttribute");
    VariantClear(&vout);

    static const GUID kNullGuid = { 0 };
    DISPID did = DISPID_UNKNOWN;
    LPOLESTR nm = attr;
    CHECK(IHTMLStyle_GetIDsOfNames(c->st, &kNullGuid, &nm, 1, 0, &did) == S_OK && did != DISPID_UNKNOWN, "style GetIDsOfNames");
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    CHECK(IHTMLStyle_Invoke(c->st, did, &kNullGuid, 0, DISPATCH_PROPERTYGET, &dp, &vout, NULL, NULL) == S_OK &&
          vout.vt == VT_BSTR && vout.bstrVal && wcscmp(vout.bstrVal, L"red") == 0,
          "style disp_invoke_common GET");
    VariantClear(&vout);
    VARIANT_BOOL rm = VARIANT_FALSE;
    CHECK(IHTMLStyle_removeAttribute(c->st, attr, 0, &rm) == S_OK && rm == VARIANT_TRUE, "style removeAttribute");
    VariantClear(&vin);
    SysFreeString(attr);

    if (c->cs2) {
        VARIANT_BOOL blk = VARIANT_FALSE, lay = VARIANT_FALSE;
        CHECK(IHTMLCurrentStyle2_get_isBlock(c->cs2, &blk) == S_OK, "cur_get_bool isBlock");
        CHECK(IHTMLCurrentStyle2_get_hasLayout(c->cs2, &lay) == S_OK, "cur_get_bool hasLayout");
    }

    /* Events: tt_mshtml_ev_{put_on,get_on,attach,detach,add_listener,remove_listener} */
    VARIANT vh, vgot;
    VariantInit(&vh); VariantInit(&vgot);
    vh.vt = VT_DISPATCH; vh.pdispVal = c->cb;
    CHECK(IHTMLElement_put_onclick(c->el, vh) == S_OK, "put_onclick");
    CHECK(IHTMLElement_get_onclick(c->el, &vgot) == S_OK && vgot.vt == VT_DISPATCH && vgot.pdispVal == c->cb, "get_onclick");
    VariantClear(&vgot);
    vh.vt = VT_NULL; vh.pdispVal = NULL;
    CHECK(IHTMLElement_put_onclick(c->el, vh) == S_OK, "put_onclick(VT_NULL)");
    CHECK(IHTMLElement_get_onclick(c->el, &vgot) == S_OK && vgot.vt == VT_NULL, "get_onclick cleared");
    VariantClear(&vgot);

    BSTR ev_on = SysAllocString(L"onclick");
    BSTR ev_cl = SysAllocString(L"click");
    if (c->el2) {
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IHTMLElement2_attachEvent(c->el2, ev_on, c->cb, &ok) == S_OK && ok == VARIANT_TRUE, "attachEvent");
        CHECK(IHTMLElement2_detachEvent(c->el2, ev_on, c->cb) == S_OK, "detachEvent");
    }
    if (c->et) {
        CHECK(IEventTarget_addEventListener(c->et, ev_cl, c->cb, VARIANT_FALSE) == S_OK, "addEventListener");
        CHECK(IEventTarget_removeEventListener(c->et, ev_cl, c->cb, VARIANT_FALSE) == S_OK, "removeEventListener");
    }
    SysFreeString(ev_on);
    SysFreeString(ev_cl);
}

static void test_mshtml_style_and_events(void)
{
    static const CLSID clsid_html = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&clsid_html, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(IHTMLDocument2) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    BSTR tag = SysAllocString(L"div");
    IHTMLElement *el = NULL;
    hr = IHTMLDocument2_createElement(doc, tag, &el);
    SysFreeString(tag);
    CHECK(hr == S_OK && el != NULL, "createElement(div) hr=0x%08lx", (unsigned long)hr);
    if (el) {
        IHTMLStyle *st = NULL;
        IHTMLElement2 *el2 = NULL;
        IHTMLCurrentStyle *cs = NULL;
        IHTMLCurrentStyle2 *cs2 = NULL;
        IEventTarget *et = NULL;
        CHECK(IHTMLElement_get_style(el, &st) == S_OK && st != NULL, "get_style");
        IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&el2);
        if (el2 && IHTMLElement2_get_currentStyle(el2, &cs) == S_OK && cs) {
            IHTMLCurrentStyle_QueryInterface(cs, &IID_IHTMLCurrentStyle2, (void **)&cs2);
            IHTMLCurrentStyle_Release(cs);
        }
        IHTMLElement_QueryInterface(el, &IID_IEventTarget, (void **)&et);

        DummyDisp cb = { { &g_dd_vtbl }, 1 };
        MshtmlXmmCtx ctx = { st, cs2, el, el2, et, &cb.iface };
        if (st) CHECK(run_check_xmm6_15(exercise_mshtml_helpers, &ctx), "mshtml style+events preserved XMM6-15");
        CHECK(cb.refs == 1, "DummyDisp refs balanced=%ld", (long)cb.refs);

        if (et) IEventTarget_Release(et);
        if (cs2) IHTMLCurrentStyle2_Release(cs2);
        if (el2) IHTMLElement2_Release(el2);
        if (st) IHTMLStyle_Release(st);
        IHTMLElement_Release(el);
    }
    IHTMLDocument2_Release(doc);
}

/* =========================================================================
 * Part 3: H53-PRF-08 — NetAPI32 is_local_server / server_enum_ex / dc_ctx_valid
 * ========================================================================= */
typedef DWORD (WINAPI *pNetApiBufferFree)(LPVOID);
typedef DWORD (WINAPI *pNetUserEnum)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pNetShareEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef DWORD (WINAPI *pI_BrowserResetStatistics)(LPCWSTR);
typedef DWORD (WINAPI *pNetReplExportDirDel)(LPCWSTR, LPCWSTR);
typedef DWORD (WINAPI *pI_BrowserServerEnum)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, DWORD, LPCWSTR, LPDWORD);
typedef DWORD (WINAPI *pDsGetDcNextW)(HANDLE, PULONG, void **, LPWSTR *);

typedef struct {
    pNetApiBufferFree free_buf;
    pNetUserEnum user_enum;
    pNetShareEnum share_enum;
    pI_BrowserResetStatistics br_reset;
    pNetReplExportDirDel repl_del;
    pI_BrowserServerEnum br_enum;
    pDsGetDcNextW dc_next;
} NetApiFns;

static void exercise_netapi_helpers(void *arg)
{
    NetApiFns *f = (NetApiFns *)arg;
    LPBYTE buf = NULL;
    DWORD er = 0, te = 0, r;
    LPCWSTR bad_ptr = (LPCWSTR)(uintptr_t)0x1000;
    WCHAR comp[256] = { 0 };
    DWORD csz = 256;
    GetComputerNameW(comp, &csz);

    /* netapi32.cpp static is_local_server (bad_netpath=false & bad_netpath=true) */
    if (f->user_enum) {
        r = f->user_enum(NULL, 0, 0, &buf, (DWORD)-1, &er, &te, NULL);
        CHECK(r == 0, "NetUserEnum(NULL) r=%lu", (unsigned long)r);
        if (buf && f->free_buf) { f->free_buf(buf); buf = NULL; }

        r = f->user_enum(L"", 0, 0, &buf, (DWORD)-1, &er, &te, NULL);
        CHECK(r == 0, "NetUserEnum(empty) r=%lu", (unsigned long)r);
        if (buf && f->free_buf) { f->free_buf(buf); buf = NULL; }

        r = f->user_enum(L"\\\\localhost", 0, 0, &buf, (DWORD)-1, &er, &te, NULL);
        CHECK(r == 0, "NetUserEnum(\\\\localhost) r=%lu", (unsigned long)r);
        if (buf && f->free_buf) { f->free_buf(buf); buf = NULL; }

        if (comp[0]) {
            r = f->user_enum(comp, 0, 0, &buf, (DWORD)-1, &er, &te, NULL);
            CHECK(r == 0, "NetUserEnum(local comp) r=%lu", (unsigned long)r);
            if (buf && f->free_buf) { f->free_buf(buf); buf = NULL; }
        }

        CHECK(f->user_enum(bad_ptr, 0, 0, &buf, (DWORD)-1, &er, &te, NULL) == ERROR_NOACCESS, "NetUserEnum(bad_ptr)");
        CHECK(f->user_enum(L"\\bad", 0, 0, &buf, (DWORD)-1, &er, &te, NULL) == ERROR_INVALID_NAME, "NetUserEnum(\\bad)");
        CHECK(f->user_enum(L"\\\\a\\b", 0, 0, &buf, (DWORD)-1, &er, &te, NULL) == ERROR_INVALID_NAME, "NetUserEnum(\\\\a\\b)");
        CHECK(f->user_enum(L"\\\\no-such-remote-1440", 0, 0, &buf, (DWORD)-1, &er, &te, NULL) == RPC_S_SERVER_UNAVAILABLE,
              "NetUserEnum(remote)");
    }

    if (f->share_enum) {
        r = f->share_enum(L"\\\\no-such-remote-1440", 0, &buf, (DWORD)-1, &er, &te, NULL);
        CHECK(r == ERROR_BAD_NETPATH, "NetShareEnum(remote) bad_netpath r=%lu", (unsigned long)r);
        r = f->share_enum(NULL, 0, &buf, (DWORD)-1, &er, &te, NULL);
        CHECK(r == 0, "NetShareEnum(NULL) r=%lu", (unsigned long)r);
        if (buf && f->free_buf) { f->free_buf(buf); buf = NULL; }
    }

    /* netapi32_ext.cpp tt_netapi::{is_local_server, server_enum_ex, dc_ctx_valid} */
    if (f->br_reset) {
        CHECK(f->br_reset(NULL) == 0, "I_BrowserResetStatistics(NULL)");
        CHECK(f->br_reset(L"\\\\localhost") == 0, "I_BrowserResetStatistics(\\\\localhost)");
        CHECK(f->br_reset(bad_ptr) == ERROR_NOACCESS, "I_BrowserResetStatistics(bad_ptr)");
        CHECK(f->br_reset(L"\\x") == ERROR_INVALID_NAME, "I_BrowserResetStatistics(\\x)");
        CHECK(f->br_reset(L"\\\\no-such-remote-1440") == RPC_S_SERVER_UNAVAILABLE, "I_BrowserResetStatistics(remote)");
    }
    if (f->repl_del) {
        CHECK(f->repl_del(NULL, L"dir") == 2184u /* NERR_ServiceNotInstalled */, "NetReplExportDirDel(NULL)");
        CHECK(f->repl_del(L"\\\\no-such-remote-1440", L"dir") == RPC_S_SERVER_UNAVAILABLE, "NetReplExportDirDel(remote)");
    }
    if (f->br_enum) {
        r = f->br_enum(NULL, NULL, NULL, 100, &buf, (DWORD)-1, &er, &te, 0xFFFFFFFFu, NULL, NULL);
        CHECK(r == 0, "I_BrowserServerEnum(NULL) r=%lu", (unsigned long)r);
        if (buf && f->free_buf) { f->free_buf(buf); buf = NULL; }
        r = f->br_enum(L"\\\\no-such-remote-1440", NULL, NULL, 100, &buf, (DWORD)-1, &er, &te, 0xFFFFFFFFu, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "I_BrowserServerEnum(non-null) r=%lu", (unsigned long)r);
    }
    if (f->dc_next) {
        LPWSTR dns = NULL;
        r = f->dc_next((HANDLE)(uintptr_t)0xDEAD, NULL, NULL, &dns);
        CHECK(r == ERROR_INVALID_HANDLE, "DsGetDcNextW(invalid) r=%lu", (unsigned long)r);
    }
}

static void test_netapi32(void)
{
    HMODULE m = LoadLibraryA("netapi32.dll");
    CHECK(m != NULL, "LoadLibraryA(netapi32.dll)");
    if (!m) return;
    NetApiFns f = {
        (pNetApiBufferFree)(void *)GetProcAddress(m, "NetApiBufferFree"),
        (pNetUserEnum)(void *)GetProcAddress(m, "NetUserEnum"),
        (pNetShareEnum)(void *)GetProcAddress(m, "NetShareEnum"),
        (pI_BrowserResetStatistics)(void *)GetProcAddress(m, "I_BrowserResetStatistics"),
        (pNetReplExportDirDel)(void *)GetProcAddress(m, "NetReplExportDirDel"),
        (pI_BrowserServerEnum)(void *)GetProcAddress(m, "I_BrowserServerEnum"),
        (pDsGetDcNextW)(void *)GetProcAddress(m, "DsGetDcNextW"),
    };
    CHECK(f.free_buf && f.user_enum && f.share_enum && f.br_reset && f.repl_del && f.br_enum && f.dc_next,
          "all netapi32 exports resolved");
    CHECK(run_check_xmm6_15(exercise_netapi_helpers, &f), "netapi32 helpers preserved XMM6-15");
    FreeLibrary(m);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    test_mshtml_doc_selfpin();
    test_mshtml_style_and_events();
    test_netapi32();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H53_TAIL_MSHTML_NET_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H53_TAIL_MSHTML_NET_1440 OK (%d checks)\n", g_pass);
    return 0;
}
