/*
 * Bug Hunt 90 P1+P2 SEH-Unwind Leak Batch 2 regression test:
 *   - H90-DLK-05: MSHTML event dispatch (mshtml_dom, mshtml_doc, mshtml_location)
 *                 boxed EventChainNode vectors + scoped ChainGuard nodes + u16string_view
 *                 across element/doc/window dispatchEvent, fireEvent, and click() SEH unwind
 *   - H90-DLK-06: urlmon combine_uris_impl (13+ stack u16strings boxed in CombineUriStrings
 *                 across guest IUri GetPropertyBSTR / HasProperty / GetPort AppCalls)
 *   - H90-DLK-07: p2_web_ext ShowHTMLDialog (scoped opts before GetDisplayName, boxed url)
 *                 & RunHTMLApplication (scoped cmd/path, boxed wpath) SEH unwind
 *   - H90-DLK-08: richedit TxSendMessage WM_SETTEXT (>SSO RTF buf scoped before TxViewChange)
 *   - H90-DLK-11: odbc32 SQLConfigDataSource{W,A} (boxed drv/attrs) &
 *                 wintrust WintrustLoadDefUsageCallData (scoped path, boxed oid/fn, >512B OID)
 *   + x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <mshtml.h>
#include <wintrust.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;
static volatile const char *g_stage = "init";

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d [%s]: %s: " fmt "\n", __LINE__, g_stage, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static DWORD WINAPI watchdog_thread(void *arg)
{
    (void)arg;
    Sleep(15000);
    fprintf(stderr, "WATCHDOG TIMEOUT at stage=%s (pass=%ld fail=%ld)\n",
            g_stage, (long)g_pass, (long)g_fail);
    fflush(stderr);
    ExitProcess(99);
}

/* ---- x64 XMM6-15 preservation guard ---- */
#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

/* ---- Dual-arch real SEH helper (RtlUnwindEx / RtlUnwind) ---- */
#define H90_SEH_CODE 0xE0009002u

struct seh_ctx {
    volatile DWORD code;
};

#ifdef __x86_64__
extern int h90_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char h90_seh_call_land[];
__asm__(
    ".text\n.globl h90_seh_call\n.def h90_seh_call; .scl 2; .type 32; .endef\n.seh_proc h90_seh_call\nh90_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h90_seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h90_seh_call_land\nh90_seh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h90_seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, h90_seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h90_seh_frame32 {
    struct h90_seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h90_seh_call_handler(
    EXCEPTION_RECORD *r, struct h90_seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h90_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct h90_seh_frame32 f;
    int caught = 0;
    f.handler = (void *)h90_seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

/* ================================================================ 1. H90-DLK-05 (MSHTML event dispatch) */

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IDocumentEvent = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IEventTarget   = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDocument4 = { 0x3050F69A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLElement3  = { 0x3050F673, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct {
    IDispatch disp;
    LONG refs;
    int throw_now;
    int calls;
} EvDisp;

static HRESULT WINAPI evd_QI(IDispatch *s, const IID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&((EvDisp *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI evd_AddRef(IDispatch *s) { return (ULONG)InterlockedIncrement(&((EvDisp *)s)->refs); }
static ULONG WINAPI evd_Release(IDispatch *s) { return (ULONG)InterlockedDecrement(&((EvDisp *)s)->refs); }
static HRESULT WINAPI evd_GetTypeInfoCount(IDispatch *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI evd_GetTypeInfo(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI evd_GetIDsOfNames(IDispatch *s, const IID *r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{
    (void)s;(void)r;(void)n;(void)c;(void)l;(void)d;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI evd_Invoke(IDispatch *s, DISPID id, const IID *r, LCID l, WORD f,
                                 DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)id;(void)r;(void)l;(void)f;(void)dp;(void)ei;(void)ae;
    EvDisp *e = (EvDisp *)s;
    e->calls++;
    if (vr) VariantInit(vr);
    if (e->throw_now) RaiseException(H90_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static IDispatchVtbl g_evd_vtbl = {
    evd_QI, evd_AddRef, evd_Release, evd_GetTypeInfoCount, evd_GetTypeInfo, evd_GetIDsOfNames, evd_Invoke
};

static IHTMLDocument2 *make_doc(const wchar_t *html)
{
    IHTMLDocument2 *doc = NULL;
    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    IPersistStreamInit *psi = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
        IPersistStreamInit_InitNew(psi);
        IPersistStreamInit_Release(psi);
    }
    SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
    if (sa) {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(html);
        LONG idx = 0;
        SafeArrayPutElement(sa, &idx, &v);
        VariantClear(&v);
        IHTMLDocument2_write(doc, sa);
        IHTMLDocument2_close(doc);
        SafeArrayDestroy(sa);
    }
    return doc;
}

struct mshtml_et_arg { IEventTarget *et; IDOMEvent *ev; VARIANT_BOOL res; };
static void call_et_dispatch(void *p) { struct mshtml_et_arg *a = (struct mshtml_et_arg *)p; IEventTarget_dispatchEvent(a->et, a->ev, &a->res); }

struct mshtml_fe_elem_arg { IHTMLElement3 *e3; BSTR name; VARIANT_BOOL res; };
static void call_elem_fire(void *p) { struct mshtml_fe_elem_arg *a = (struct mshtml_fe_elem_arg *)p; IHTMLElement3_fireEvent(a->e3, a->name, NULL, &a->res); }

struct mshtml_fe_doc_arg { IHTMLDocument4 *d4; BSTR name; VARIANT_BOOL res; };
static void call_doc_fire(void *p) { struct mshtml_fe_doc_arg *a = (struct mshtml_fe_doc_arg *)p; IHTMLDocument4_fireEvent(a->d4, a->name, NULL, &a->res); }

static void call_elem_click(void *p) { IHTMLElement_click((IHTMLElement *)p); }

static void test_h90_dlk05_mshtml(void)
{
    g_stage = "H90-DLK-05 mshtml";
    IHTMLDocument2 *doc = make_doc(L"<!DOCTYPE html><html><body><div id=\"outer\"><div id=\"inner\">x</div></div></body></html>");
    CHECK(doc != NULL, "make_doc");
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    IHTMLDocument4 *doc4 = NULL;
    IHTMLWindow2 *win = NULL;
    IDocumentEvent *de = NULL;
    IEventTarget *doc_et = NULL, *win_et = NULL, *inner_et = NULL;
    IHTMLElement *inner = NULL;
    IHTMLElement2 *inner2 = NULL;
    IHTMLElement3 *inner3 = NULL;

    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
    IHTMLDocument2_QueryInterface(doc, &kIID_IHTMLDocument4, (void **)&doc4);
    IHTMLDocument2_get_parentWindow(doc, &win);
    IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent, (void **)&de);
    IHTMLDocument2_QueryInterface(doc, &kIID_IEventTarget, (void **)&doc_et);
    if (win) IHTMLWindow2_QueryInterface(win, &kIID_IEventTarget, (void **)&win_et);
    if (doc3) {
        BSTR bid = SysAllocString(L"inner");
        IHTMLDocument3_getElementById(doc3, bid, &inner);
        SysFreeString(bid);
    }
    if (inner) {
        IHTMLElement_QueryInterface(inner, &kIID_IEventTarget, (void **)&inner_et);
        IHTMLElement_QueryInterface(inner, &IID_IHTMLElement2, (void **)&inner2);
        IHTMLElement_QueryInterface(inner, &kIID_IHTMLElement3, (void **)&inner3);
    }
    CHECK(doc4 && win && de && doc_et && win_et && inner && inner_et && inner2 && inner3,
          "mshtml interfaces ready");

    if (doc4 && win && de && doc_et && win_et && inner && inner_et && inner2 && inner3) {
        EvDisp h = { { &g_evd_vtbl }, 1, 1, 0 };
        BSTR bclick = SysAllocString(L"click");
        BSTR bonclick = SysAllocString(L"onclick");
        BSTR bev = SysAllocString(L"Event");
        IDOMEvent *ev = NULL;
        CHECK(IDocumentEvent_createEvent(de, bev, &ev) == S_OK && ev != NULL, "createEvent");

        if (ev) {
            IDOMEvent_initEvent(ev, bclick, VARIANT_TRUE, VARIANT_TRUE);

            /* 1. Element IEventTarget::dispatchEvent (mshtml_dom.cpp) */
            IEventTarget_addEventListener(inner_et, bclick, &h.disp, VARIANT_FALSE);
            struct mshtml_et_arg ea = { inner_et, ev, VARIANT_FALSE };
            struct seh_ctx sc = { 0 };
            for (int iter = 0; iter < 8; iter++) {
                sc.code = 0;
                int c = h90_seh_call(call_et_dispatch, &ea, &sc);
                CHECK(c == 1 && sc.code == H90_SEH_CODE, "elem dispatchEvent SEH iter=%d", iter);
            }

            /* 2. Element IHTMLElement::click -> dispatch_simple_event (mshtml_dom.cpp) */
            for (int iter = 0; iter < 4; iter++) {
                sc.code = 0;
                int c = h90_seh_call(call_elem_click, inner, &sc);
                CHECK(c == 1 && sc.code == H90_SEH_CODE, "elem click SEH iter=%d", iter);
            }

            /* 3. Element IHTMLElement3::fireEvent (mshtml_dom.cpp; legacy attachEvent) */
            IEventTarget_removeEventListener(inner_et, bclick, &h.disp, VARIANT_FALSE);
            VARIANT_BOOL attached = VARIANT_FALSE;
            CHECK(IHTMLElement2_attachEvent(inner2, bonclick, &h.disp, &attached) == S_OK && attached == VARIANT_TRUE,
                  "inner attachEvent onclick");
            struct mshtml_fe_elem_arg fea = { inner3, bonclick, VARIANT_FALSE };
            for (int iter = 0; iter < 4; iter++) {
                sc.code = 0;
                int c = h90_seh_call(call_elem_fire, &fea, &sc);
                CHECK(c == 1 && sc.code == H90_SEH_CODE, "elem fireEvent SEH iter=%d", iter);
            }
            IHTMLElement2_detachEvent(inner2, bonclick, &h.disp);
            CHECK(h.refs == 1, "elem handler refs balanced (%ld)", (long)h.refs);

            /* 4. Document IEventTarget::dispatchEvent & IHTMLDocument4::fireEvent (mshtml_doc.cpp) */
            IEventTarget_addEventListener(doc_et, bclick, &h.disp, VARIANT_FALSE);
            ea.et = doc_et;
            for (int iter = 0; iter < 4; iter++) {
                sc.code = 0;
                int c = h90_seh_call(call_et_dispatch, &ea, &sc);
                CHECK(c == 1 && sc.code == H90_SEH_CODE, "doc dispatchEvent SEH iter=%d", iter);
            }
            IEventTarget_removeEventListener(doc_et, bclick, &h.disp, VARIANT_FALSE);
            attached = VARIANT_FALSE;
            CHECK(IHTMLDocument3_attachEvent(doc3, bonclick, &h.disp, &attached) == S_OK && attached == VARIANT_TRUE,
                  "doc attachEvent onclick");
            struct mshtml_fe_doc_arg fda = { doc4, bonclick, VARIANT_FALSE };
            for (int iter = 0; iter < 4; iter++) {
                sc.code = 0;
                int c = h90_seh_call(call_doc_fire, &fda, &sc);
                CHECK(c == 1 && sc.code == H90_SEH_CODE, "doc fireEvent SEH iter=%d", iter);
            }
            IHTMLDocument3_detachEvent(doc3, bonclick, &h.disp);
            CHECK(h.refs == 1, "doc handler refs balanced (%ld)", (long)h.refs);

            /* 5. Window IEventTarget::dispatchEvent (mshtml_location.cpp) */
            IEventTarget_addEventListener(win_et, bclick, &h.disp, VARIANT_FALSE);
            ea.et = win_et;
            for (int iter = 0; iter < 4; iter++) {
                sc.code = 0;
                int c = h90_seh_call(call_et_dispatch, &ea, &sc);
                CHECK(c == 1 && sc.code == H90_SEH_CODE, "win dispatchEvent SEH iter=%d", iter);
            }

            /* Normal non-throwing dispatch + XMM6-15 preservation */
            h.throw_now = 0;
            h.calls = 0;
            VARIANT_BOOL ok = VARIANT_FALSE;
            HRESULT hr = E_FAIL;
            XMM_GUARD_BEGIN();
            hr = IEventTarget_dispatchEvent(win_et, ev, &ok);
            XMM_GUARD_END("win dispatchEvent");
            CHECK(hr == S_OK && ok == VARIANT_TRUE && h.calls == 1,
                  "win post-unwind dispatch hr=0x%lx calls=%d", (unsigned long)hr, h.calls);
            IEventTarget_removeEventListener(win_et, bclick, &h.disp, VARIANT_FALSE);
            CHECK(h.refs == 1, "win handler refs balanced (%ld)", (long)h.refs);

            IHTMLEventObj *after = (IHTMLEventObj *)(uintptr_t)1;
            CHECK(IHTMLWindow2_get_event(win, &after) == S_OK && after == NULL, "window.event popped");
            IDOMEvent_Release(ev);
        }
        SysFreeString(bclick);
        SysFreeString(bonclick);
        SysFreeString(bev);
    }

    if (inner3) IHTMLElement3_Release(inner3);
    if (inner2) IHTMLElement2_Release(inner2);
    if (inner_et) IEventTarget_Release(inner_et);
    if (inner) IHTMLElement_Release(inner);
    if (win_et) IEventTarget_Release(win_et);
    if (doc_et) IEventTarget_Release(doc_et);
    if (de) IDocumentEvent_Release(de);
    if (win) IHTMLWindow2_Release(win);
    if (doc4) IHTMLDocument4_Release(doc4);
    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

/* ================================================================ 2. H90-DLK-06 (urlmon combine_uris_impl) */

typedef struct {
    IUri uri;
    LONG refs;
    int is_rel;
    int throw_on_has_port;
    int throw_on_prop; /* Uri_PROPERTY or -1 */
    int has_scheme;
} FakeUri;

static HRESULT WINAPI fu_QI(IUri *s, const IID *r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IUri)) {
        InterlockedIncrement(&((FakeUri *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fu_AddRef(IUri *s) { return (ULONG)InterlockedIncrement(&((FakeUri *)s)->refs); }
static ULONG WINAPI fu_Release(IUri *s) { return (ULONG)InterlockedDecrement(&((FakeUri *)s)->refs); }

static BSTR make_long_bstr(const wchar_t *prefix)
{
    wchar_t buf[160];
    size_t n = wcslen(prefix);
    memcpy(buf, prefix, n * sizeof(wchar_t));
    for (size_t i = n; i < 120; i++) buf[i] = L'a' + (wchar_t)(i % 26);
    buf[120] = 0;
    return SysAllocString(buf);
}

static HRESULT WINAPI fu_GetPropertyBSTR(IUri *s, Uri_PROPERTY prop, BSTR *pbstr, DWORD flags)
{
    (void)flags;
    FakeUri *u = (FakeUri *)s;
    if (!pbstr) return E_POINTER;
    *pbstr = NULL;
    if (u->throw_on_prop == (int)prop) RaiseException(H90_SEH_CODE, 0, 0, NULL);
    switch (prop) {
    case Uri_PROPERTY_SCHEME_NAME:
        if (!u->has_scheme) return S_FALSE;
        *pbstr = SysAllocString(L"https");
        return S_OK;
    case Uri_PROPERTY_HOST:
        if (u->is_rel && !u->has_scheme) return S_FALSE;
        *pbstr = make_long_bstr(L"host-");
        return S_OK;
    case Uri_PROPERTY_USER_NAME:
        *pbstr = make_long_bstr(L"user-");
        return S_OK;
    case Uri_PROPERTY_PASSWORD:
        *pbstr = make_long_bstr(L"pass-");
        return S_OK;
    case Uri_PROPERTY_PATH:
        *pbstr = make_long_bstr(u->is_rel ? L"relpath/" : L"/basepath/");
        return S_OK;
    case Uri_PROPERTY_QUERY:
        *pbstr = make_long_bstr(L"?q=");
        return S_OK;
    case Uri_PROPERTY_FRAGMENT:
        *pbstr = make_long_bstr(L"#f=");
        return S_OK;
    case Uri_PROPERTY_ABSOLUTE_URI:
    case Uri_PROPERTY_DISPLAY_URI:
    case Uri_PROPERTY_RAW_URI:
        *pbstr = make_long_bstr(L"https://example.com/");
        return S_OK;
    default:
        return S_FALSE;
    }
}
static HRESULT WINAPI fu_GetPropertyLength(IUri *s, Uri_PROPERTY p, DWORD *l, DWORD f) { (void)s;(void)p;(void)f; if (l) *l = 0; return S_FALSE; }
static HRESULT WINAPI fu_GetPropertyDWORD(IUri *s, Uri_PROPERTY p, DWORD *v, DWORD f) { (void)s;(void)p;(void)f; if (v) *v = 0; return S_FALSE; }
static HRESULT WINAPI fu_HasProperty(IUri *s, Uri_PROPERTY prop, BOOL *pf)
{
    FakeUri *u = (FakeUri *)s;
    if (pf) *pf = FALSE;
    if (prop == Uri_PROPERTY_PORT && u->throw_on_has_port) RaiseException(H90_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fu_GetBstrStub(IUri *s, BSTR *b) { (void)s; if (b) *b = NULL; return S_FALSE; }
static HRESULT WINAPI fu_GetDwordStub(IUri *s, DWORD *d) { (void)s; if (d) *d = 0; return S_FALSE; }
static HRESULT WINAPI fu_IsEqual(IUri *s, IUri *o, BOOL *eq) { (void)s;(void)o; if (eq) *eq = FALSE; return S_OK; }

static IUriVtbl g_fu_vtbl = {
    fu_QI, fu_AddRef, fu_Release,
    fu_GetPropertyBSTR, fu_GetPropertyLength, fu_GetPropertyDWORD, fu_HasProperty,
    fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub,
    fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub,
    fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub, fu_GetBstrStub,
    fu_GetDwordStub, fu_GetDwordStub, fu_GetDwordStub, fu_GetDwordStub, fu_GetDwordStub,
    fu_IsEqual
};

typedef HRESULT (WINAPI *pfn_CoInternetCombineIUri)(IUri *, IUri *, DWORD, IUri **, DWORD_PTR);
typedef HRESULT (WINAPI *pfn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);

struct comb_arg {
    pfn_CoInternetCombineIUri fn;
    IUri *base;
    IUri *rel;
    IUri *out;
};
static void call_combine_iuri(void *p)
{
    struct comb_arg *a = (struct comb_arg *)p;
    a->fn(a->base, a->rel, 0, &a->out, 0);
}

static void test_h90_dlk06_urlmon(void)
{
    g_stage = "H90-DLK-06 urlmon";
    HMODULE hm = LoadLibraryA("urlmon.dll");
    CHECK(hm != NULL, "LoadLibrary urlmon.dll");
    if (!hm) return;
    pfn_CoInternetCombineIUri pCombine = (pfn_CoInternetCombineIUri)GetProcAddress(hm, "CoInternetCombineIUri");
    pfn_CreateUri pCreateUri = (pfn_CreateUri)GetProcAddress(hm, "CreateUri");
    CHECK(pCombine && pCreateUri, "urlmon exports resolved");
    if (!pCombine || !pCreateUri) return;

    FakeUri base = { { &g_fu_vtbl }, 1, 0, 0, -1, 1 };
    FakeUri rel  = { { &g_fu_vtbl }, 1, 1, 1, -1, 0 };
    struct comb_arg ca = { pCombine, &base.uri, &rel.uri, NULL };
    struct seh_ctx sc = { 0 };

    /* 1. SEH in rel->HasProperty(PORT) after all r_* and b_scheme (>SSO) populated */
    for (int i = 0; i < 6; i++) {
        sc.code = 0;
        CHECK(h90_seh_call(call_combine_iuri, &ca, &sc) == 1 && sc.code == H90_SEH_CODE,
              "combine_uris SEH on rel->HasProperty iter=%d", i);
    }

    /* 2. SEH in base->HasProperty(PORT) after all b_* and r_* (>SSO) populated */
    rel.throw_on_has_port = 0;
    base.throw_on_has_port = 1;
    sc.code = 0;
    CHECK(h90_seh_call(call_combine_iuri, &ca, &sc) == 1 && sc.code == H90_SEH_CODE,
          "combine_uris SEH on base->HasProperty");

    /* 3. SEH in base->GetPropertyBSTR(ABSOLUTE_URI) during b_has_slashes check */
    base.throw_on_has_port = 0;
    base.throw_on_prop = Uri_PROPERTY_ABSOLUTE_URI;
    sc.code = 0;
    CHECK(h90_seh_call(call_combine_iuri, &ca, &sc) == 1 && sc.code == H90_SEH_CODE,
          "combine_uris SEH on base b_has_slashes");

    /* 4. SEH in rel->GetPropertyBSTR(RAW_URI) on r_has_scheme path */
    base.throw_on_prop = -1;
    rel.has_scheme = 1;
    rel.throw_on_prop = Uri_PROPERTY_RAW_URI;
    sc.code = 0;
    CHECK(h90_seh_call(call_combine_iuri, &ca, &sc) == 1 && sc.code == H90_SEH_CODE,
          "combine_uris SEH on rel r_has_scheme RAW_URI");

    /* 5. Normal combine + XMM6-15 preservation */
    IUri *ub = NULL, *ur = NULL, *uc = NULL;
    CHECK(pCreateUri(L"https://example.com/a/b/page.html", 0, 0, &ub) == S_OK && ub, "CreateUri base");
    CHECK(pCreateUri(L"../c/target.json?x=1#top", Uri_CREATE_ALLOW_RELATIVE, 0, &ur) == S_OK && ur, "CreateUri rel");
    if (ub && ur) {
        HRESULT hr = E_FAIL;
        XMM_GUARD_BEGIN();
        hr = pCombine(ub, ur, 0, &uc, 0);
        XMM_GUARD_END("CoInternetCombineIUri");
        CHECK(hr == S_OK && uc != NULL, "CoInternetCombineIUri normal hr=0x%lx", (unsigned long)hr);
        if (uc) {
            BSTR abs = NULL;
            CHECK(IUri_GetAbsoluteUri(uc, &abs) == S_OK && abs &&
                  wcscmp(abs, L"https://example.com/a/c/target.json?x=1#top") == 0,
                  "combined URI mismatch");
            if (abs) SysFreeString(abs);
            IUri_Release(uc);
        }
    }
    if (ub) IUri_Release(ub);
    if (ur) IUri_Release(ur);
    CHECK(base.refs == 1 && rel.refs == 1, "FakeUri refs balanced");
}

/* ================================================================ 3. H90-DLK-07 (p2_web_ext) */

typedef struct {
    IMoniker mk;
    LONG refs;
    int throw_on_gdn;
} FakeMoniker;

static HRESULT WINAPI fm_QI(IMoniker *s, const IID *r, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMoniker)) {
        InterlockedIncrement(&((FakeMoniker *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fm_AddRef(IMoniker *s) { return (ULONG)InterlockedIncrement(&((FakeMoniker *)s)->refs); }
static ULONG WINAPI fm_Release(IMoniker *s) { return (ULONG)InterlockedDecrement(&((FakeMoniker *)s)->refs); }
static HRESULT WINAPI fm_NotImpl0(IMoniker *s, void *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl1(IMoniker *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl2(IMoniker *s, void *a, int b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl3(IMoniker *s, IBindCtx *a, IMoniker *b, const IID *c, void **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl4(IMoniker *s, IBindCtx *a, DWORD b, IMoniker **c, IMoniker **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl5(IMoniker *s, IMoniker *a, BOOL b, IMoniker **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl6(IMoniker *s, BOOL a, IEnumMoniker **b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl7(IMoniker *s, IMoniker *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl8(IMoniker *s, IMoniker *a, IMoniker **b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl9(IMoniker *s, IBindCtx *a, IMoniker *b, FILETIME *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl10(IMoniker *s, IBindCtx *a, IMoniker *b, IMoniker *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fm_NotImpl11(IMoniker *s, IBindCtx *a, IMoniker *b, LPOLESTR c, ULONG *d, IMoniker **e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI fm_GetDisplayName(IMoniker *s, IBindCtx *bc, IMoniker *left, LPOLESTR *out)
{
    (void)bc;(void)left;
    FakeMoniker *m = (FakeMoniker *)s;
    if (m->throw_on_gdn) RaiseException(H90_SEH_CODE, 0, 0, NULL);
    const wchar_t *u = L"file:///C:/nonexistent_h90_dlk07_long_directory_name/test_dialog_document_page.html";
    size_t cb = (wcslen(u) + 1) * sizeof(wchar_t);
    LPOLESTR p = (LPOLESTR)CoTaskMemAlloc(cb);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, u, cb);
    *out = p;
    return S_OK;
}

static IMonikerVtbl g_fm_vtbl = {
    fm_QI, fm_AddRef, fm_Release,
    (HRESULT (WINAPI *)(IMoniker *, CLSID *))fm_NotImpl0,
    fm_NotImpl1,
    (HRESULT (WINAPI *)(IMoniker *, IStream *))fm_NotImpl0,
    (HRESULT (WINAPI *)(IMoniker *, IStream *, BOOL))fm_NotImpl2,
    (HRESULT (WINAPI *)(IMoniker *, ULARGE_INTEGER *))fm_NotImpl0,
    fm_NotImpl3, fm_NotImpl3, fm_NotImpl4, fm_NotImpl5, fm_NotImpl6, fm_NotImpl7,
    (HRESULT (WINAPI *)(IMoniker *, DWORD *))fm_NotImpl0,
    fm_NotImpl10, fm_NotImpl9,
    (HRESULT (WINAPI *)(IMoniker *, IMoniker **))fm_NotImpl0,
    fm_NotImpl8, fm_NotImpl8,
    fm_GetDisplayName,
    fm_NotImpl11,
    (HRESULT (WINAPI *)(IMoniker *, DWORD *))fm_NotImpl0
};

typedef HRESULT (WINAPI *pfn_ShowHTMLDialog)(HWND, IMoniker *, VARIANT *, WCHAR *, VARIANT *);
typedef HRESULT (WINAPI *pfn_RunHTMLApplication)(HINSTANCE, HINSTANCE, LPSTR, INT);

struct shd_arg { pfn_ShowHTMLDialog fn; IMoniker *mk; WCHAR *opts; };
static void call_show_html_dialog(void *p)
{
    struct shd_arg *a = (struct shd_arg *)p;
    a->fn(NULL, a->mk, NULL, a->opts, NULL);
}

static void test_h90_dlk07_web_ext(void)
{
    g_stage = "H90-DLK-07 p2_web_ext";
    HMODULE hm = LoadLibraryA("mshtml.dll");
    CHECK(hm != NULL, "LoadLibrary mshtml.dll");
    if (!hm) return;
    pfn_ShowHTMLDialog pSHD = (pfn_ShowHTMLDialog)GetProcAddress(hm, "ShowHTMLDialog");
    pfn_RunHTMLApplication pRHA = (pfn_RunHTMLApplication)GetProcAddress(hm, "RunHTMLApplication");
    CHECK(pSHD && pRHA, "ShowHTMLDialog & RunHTMLApplication resolved");
    if (!pSHD || !pRHA) return;

    WCHAR long_opts[] = L"dialogWidth:720px;dialogHeight:540px;center:yes;resizable:yes;scroll:yes;status:no;edge:raised;";
    FakeMoniker mk = { { &g_fm_vtbl }, 1, 1 };
    struct shd_arg sa = { pSHD, &mk.mk, long_opts };
    struct seh_ctx sc = { 0 };
    for (int i = 0; i < 6; i++) {
        sc.code = 0;
        CHECK(h90_seh_call(call_show_html_dialog, &sa, &sc) == 1 && sc.code == H90_SEH_CODE,
              "ShowHTMLDialog SEH in GetDisplayName iter=%d", i);
    }

    mk.throw_on_gdn = 0;
    HRESULT hr = E_FAIL;
    XMM_GUARD_BEGIN();
    hr = pSHD(NULL, &mk.mk, NULL, long_opts, NULL);
    XMM_GUARD_END("ShowHTMLDialog headless");
    CHECK(hr == E_NOTIMPL, "ShowHTMLDialog headless NULL parent -> E_NOTIMPL (got 0x%lx)", (unsigned long)hr);
    CHECK(mk.refs == 1, "FakeMoniker refs balanced (%ld)", (long)mk.refs);

    char long_cmd[] = "  \"C:\\nonexistent_h90_dlk07_directory_for_hta_test\\missing_application_payload.hta\" --arg";
    HRESULT hr2 = E_FAIL;
    XMM_GUARD_BEGIN();
    hr2 = pRHA(NULL, NULL, long_cmd, SW_HIDE);
    XMM_GUARD_END("RunHTMLApplication missing");
    CHECK(hr2 == (HRESULT)0x80070002u, "RunHTMLApplication missing file -> 0x80070002 (got 0x%lx)", (unsigned long)hr2);
}

/* ================================================================ 4. H90-DLK-08 (richedit WM_SETTEXT) */

#ifdef __x86_64__
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

typedef struct H90TextHost H90TextHost;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H90TextHost *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H90TextHost *);
    ULONG (WINAPI *Release)(H90TextHost *);
    HDC (RE_TC *TxGetDC)(H90TextHost *);
    INT (RE_TC *TxReleaseDC)(H90TextHost *, HDC);
    BOOL (RE_TC *TxShowScrollBar)(H90TextHost *, INT, BOOL);
    BOOL (RE_TC *TxEnableScrollBar)(H90TextHost *, INT, INT);
    BOOL (RE_TC *TxSetScrollRange)(H90TextHost *, INT, LONG, INT, BOOL);
    BOOL (RE_TC *TxSetScrollPos)(H90TextHost *, INT, INT, BOOL);
    void (RE_TC *TxInvalidateRect)(H90TextHost *, const RECT *, BOOL);
    void (RE_TC *TxViewChange)(H90TextHost *, BOOL);
    BOOL (RE_TC *TxCreateCaret)(H90TextHost *, HBITMAP, INT, INT);
    BOOL (RE_TC *TxShowCaret)(H90TextHost *, BOOL);
    BOOL (RE_TC *TxSetCaretPos)(H90TextHost *, INT, INT);
    BOOL (RE_TC *TxSetTimer)(H90TextHost *, UINT, UINT);
    void (RE_TC *TxKillTimer)(H90TextHost *, UINT);
    void (RE_TC *TxScrollWindowEx)(H90TextHost *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void (RE_TC *TxSetCapture)(H90TextHost *, BOOL);
    void (RE_TC *TxSetFocus)(H90TextHost *);
    void (RE_TC *TxSetCursor)(H90TextHost *, HCURSOR, BOOL);
    BOOL (RE_TC *TxScreenToClient)(H90TextHost *, POINT *);
    BOOL (RE_TC *TxClientToScreen)(H90TextHost *, POINT *);
    HRESULT (RE_TC *TxActivate)(H90TextHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(H90TextHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(H90TextHost *, RECT *);
    HRESULT (RE_TC *TxGetViewInset)(H90TextHost *, RECT *);
    HRESULT (RE_TC *TxGetCharFormat)(H90TextHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(H90TextHost *, const void **);
    COLORREF (RE_TC *TxGetSysColor)(H90TextHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(H90TextHost *, int *);
    HRESULT (RE_TC *TxGetMaxLength)(H90TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(H90TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(H90TextHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(H90TextHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(H90TextHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(H90TextHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(H90TextHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(H90TextHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(H90TextHost *, DWORD, void *);
    HANDLE (RE_TC *TxImmGetContext)(H90TextHost *);
    void (RE_TC *TxImmReleaseContext)(H90TextHost *, HANDLE);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(H90TextHost *, LONG *);
} H90TextHostVtbl;

struct H90TextHost {
    const H90TextHostVtbl *lpVtbl;
    LONG ref;
    int throw_on_view_change;
    int view_changes;
    RECT rc;
};

static HRESULT WINAPI th_QI(H90TextHost *s, const IID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) { s->ref++; *out = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI th_AddRef(H90TextHost *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI th_Release(H90TextHost *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HDC RE_TC th_GetDC(H90TextHost *s) { (void)s; return GetDC(NULL); }
static INT RE_TC th_ReleaseDC(H90TextHost *s, HDC dc) { (void)s; return ReleaseDC(NULL, dc); }
static BOOL RE_TC th_ShowSB(H90TextHost *s, INT b, BOOL f) { (void)s;(void)b;(void)f; return TRUE; }
static BOOL RE_TC th_EnableSB(H90TextHost *s, INT a, INT b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL RE_TC th_SetSR(H90TextHost *s, INT a, LONG b, INT c, BOOL d) { (void)s;(void)a;(void)b;(void)c;(void)d; return TRUE; }
static BOOL RE_TC th_SetSP(H90TextHost *s, INT a, INT b, BOOL c) { (void)s;(void)a;(void)b;(void)c; return TRUE; }
static void RE_TC th_Inval(H90TextHost *s, const RECT *r, BOOL f) { (void)s;(void)r;(void)f; }
static void RE_TC th_ViewChange(H90TextHost *s, BOOL u)
{
    (void)u;
    s->view_changes++;
    if (s->throw_on_view_change) RaiseException(H90_SEH_CODE, 0, 0, NULL);
}
static BOOL RE_TC th_CreateCaret(H90TextHost *s, HBITMAP b, INT w, INT h) { (void)s;(void)b;(void)w;(void)h; return TRUE; }
static BOOL RE_TC th_ShowCaret(H90TextHost *s, BOOL f) { (void)s;(void)f; return TRUE; }
static BOOL RE_TC th_SetCaretPos(H90TextHost *s, INT x, INT y) { (void)s;(void)x;(void)y; return TRUE; }
static BOOL RE_TC th_SetTimer(H90TextHost *s, UINT i, UINT t) { (void)s;(void)i;(void)t; return TRUE; }
static void RE_TC th_KillTimer(H90TextHost *s, UINT i) { (void)s;(void)i; }
static void RE_TC th_Scroll(H90TextHost *s, INT a, INT b, const RECT *c, const RECT *d, HRGN e, RECT *f, UINT g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; }
static void RE_TC th_SetCap(H90TextHost *s, BOOL f) { (void)s;(void)f; }
static void RE_TC th_SetFocus(H90TextHost *s) { (void)s; }
static void RE_TC th_SetCur(H90TextHost *s, HCURSOR c, BOOL f) { (void)s;(void)c;(void)f; }
static BOOL RE_TC th_S2C(H90TextHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static BOOL RE_TC th_C2S(H90TextHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static HRESULT RE_TC th_Act(H90TextHost *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT RE_TC th_Deact(H90TextHost *s, LONG n) { (void)s;(void)n; return S_OK; }
static HRESULT RE_TC th_GetClientRect(H90TextHost *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC th_GetInset(H90TextHost *s, RECT *r) { memset(r, 0, sizeof *r); return S_OK; }
static HRESULT RE_TC th_GetCF(H90TextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC th_GetPF(H90TextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC th_GetSysCol(H90TextHost *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT RE_TC th_GetBack(H90TextHost *s, int *p) { (void)s; *p = 1; return S_OK; }
static HRESULT RE_TC th_GetMax(H90TextHost *s, DWORD *p) { (void)s; *p = 32767; return S_OK; }
static HRESULT RE_TC th_GetSB(H90TextHost *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC th_GetPwd(H90TextHost *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT RE_TC th_GetAcc(H90TextHost *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT RE_TC th_GetExt(H90TextHost *s, SIZEL *p) { (void)s; p->cx = 2000; p->cy = 1000; return S_OK; }
static HRESULT RE_TC th_OnCF(H90TextHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC th_OnPF(H90TextHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC th_GetPropBits(H90TextHost *s, DWORD m, DWORD *b) { (void)s; *b = m & 3u; return S_OK; }
static HRESULT RE_TC th_Notify(H90TextHost *s, DWORD n, void *p) { (void)s;(void)n;(void)p; return S_OK; }
static HANDLE RE_TC th_ImmGet(H90TextHost *s) { (void)s; return NULL; }
static void RE_TC th_ImmRel(H90TextHost *s, HANDLE h) { (void)s;(void)h; }
static HRESULT RE_TC th_SelBar(H90TextHost *s, LONG *w) { (void)s; *w = 0; return S_OK; }

static const H90TextHostVtbl g_th_vtbl = {
    th_QI, th_AddRef, th_Release, th_GetDC, th_ReleaseDC, th_ShowSB, th_EnableSB, th_SetSR, th_SetSP,
    th_Inval, th_ViewChange, th_CreateCaret, th_ShowCaret, th_SetCaretPos, th_SetTimer, th_KillTimer,
    th_Scroll, th_SetCap, th_SetFocus, th_SetCur, th_S2C, th_C2S, th_Act, th_Deact, th_GetClientRect,
    th_GetInset, th_GetCF, th_GetPF, th_GetSysCol, th_GetBack, th_GetMax, th_GetSB, th_GetPwd,
    th_GetAcc, th_GetExt, th_OnCF, th_OnPF, th_GetPropBits, th_Notify, th_ImmGet, th_ImmRel, th_SelBar
};

typedef struct H90TextSrv H90TextSrv;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H90TextSrv *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H90TextSrv *);
    ULONG (WINAPI *Release)(H90TextSrv *);
    HRESULT (RE_TC *TxSendMessage)(H90TextSrv *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(H90TextSrv *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(H90TextSrv *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(H90TextSrv *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(H90TextSrv *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(H90TextSrv *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(H90TextSrv *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(H90TextSrv *);
    HRESULT (RE_TC *OnTxUIActivate)(H90TextSrv *);
    HRESULT (RE_TC *OnTxUIDeactivate)(H90TextSrv *);
    HRESULT (RE_TC *TxGetText)(H90TextSrv *, BSTR *);
    HRESULT (RE_TC *TxSetText)(H90TextSrv *, LPCWSTR);
} H90TextSrvVtbl;
struct H90TextSrv { const H90TextSrvVtbl *lpVtbl; };

struct re_settext_arg { H90TextSrv *ts; const char *rtf; LRESULT lr; };
static void call_re_settext(void *p)
{
    struct re_settext_arg *a = (struct re_settext_arg *)p;
    a->ts->lpVtbl->TxSendMessage(a->ts, WM_SETTEXT, 0, (LPARAM)a->rtf, &a->lr);
}

static void test_h90_dlk08_richedit(void)
{
    g_stage = "H90-DLK-08 richedit";
    HMODULE m = LoadLibraryA("msftedit.dll");
    CHECK(m != NULL, "LoadLibrary msftedit.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *cts_t)(IUnknown *, void *, IUnknown **);
    cts_t pCTS = (cts_t)GetProcAddress(m, "CreateTextServices");
    const IID *pTS = (const IID *)GetProcAddress(m, "IID_ITextServices");
    CHECK(pCTS && pTS, "CreateTextServices & IID_ITextServices");
    if (!pCTS || !pTS) return;

    H90TextHost host = { &g_th_vtbl, 1, 0, 0, { 0, 0, 300, 100 } };
    IUnknown *unk = NULL;
    CHECK(pCTS(NULL, &host, &unk) == S_OK && unk != NULL, "CreateTextServices");
    if (!unk) return;

    H90TextSrv *ts = NULL;
    CHECK(unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts) == S_OK && ts != NULL, "QI ITextServices");
    if (ts) {
        ts->lpVtbl->OnTxInPlaceActivate(ts, &host.rc);

        /* Large (>256B, well past SSO) valid RTF payload */
        char rtf[512];
        int n = snprintf(rtf, sizeof(rtf), "{\\rtf1\\ansi ");
        for (int i = 0; i < 300; i++) rtf[n++] = (char)('A' + (i % 26));
        rtf[n++] = '}';
        rtf[n] = '\0';

        host.throw_on_view_change = 1;
        host.view_changes = 0;
        struct re_settext_arg ra = { ts, rtf, 0 };
        struct seh_ctx sc = { 0 };
        for (int i = 0; i < 8; i++) {
            sc.code = 0;
            CHECK(h90_seh_call(call_re_settext, &ra, &sc) == 1 && sc.code == H90_SEH_CODE,
                  "TxSendMessage WM_SETTEXT RTF SEH iter=%d", i);
        }
        CHECK(host.view_changes == 8, "TxViewChange called 8 times (%d)", host.view_changes);

        /* Verify document text was actually loaded & normal call + XMM6-15 work */
        host.throw_on_view_change = 0;
        BSTR b = NULL;
        CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b && wcslen(b) >= 300, "TxGetText after SEH");
        if (b) SysFreeString(b);

        LRESULT lr = 0;
        HRESULT hr = E_FAIL;
        XMM_GUARD_BEGIN();
        hr = ts->lpVtbl->TxSendMessage(ts, WM_SETTEXT, 0, (LPARAM)rtf, &lr);
        XMM_GUARD_END("TxSendMessage WM_SETTEXT RTF");
        CHECK(hr == S_OK && lr == 1, "WM_SETTEXT normal hr=0x%lx lr=%ld", (unsigned long)hr, (long)lr);
        ts->lpVtbl->Release(ts);
    }
    unk->lpVtbl->Release(unk);
    CHECK(host.ref == 1, "TextHost ref balanced (%ld)", (long)host.ref);
}

/* ================================================================ 5. H90-DLK-11 (odbc32 & wintrust_cat) */

typedef BOOL (WINAPI *pfn_SQLConfigDataSourceW)(HWND, WORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pfn_SQLConfigDataSourceA)(HWND, WORD, LPCSTR, LPCSTR);
typedef BOOL (WINAPI *pfn_WintrustGetDefaultForUsage)(DWORD, const char *, CRYPT_PROVIDER_DEFUSAGE *);

static void test_h90_dlk11_odbc_wintrust(void)
{
    g_stage = "H90-DLK-11 odbc+wintrust";
    HMODULE ho = LoadLibraryA("odbccp32.dll");
    CHECK(ho != NULL, "LoadLibrary odbccp32.dll");
    if (ho) {
        pfn_SQLConfigDataSourceW pW = (pfn_SQLConfigDataSourceW)GetProcAddress(ho, "SQLConfigDataSourceW");
        pfn_SQLConfigDataSourceA pA = (pfn_SQLConfigDataSourceA)GetProcAddress(ho, "SQLConfigDataSource");
        CHECK(pW && pA, "SQLConfigDataSourceW & A resolved");
        if (pW && pA) {
            const WCHAR long_drv[] = L"Nonexistent_H90_DLK11_ODBC_Driver_With_Very_Long_Name_Exceeding_SSO";
            const WCHAR long_attrs[] = L"DSN=H90TestDsnLongNameExceedingSSO\0SERVER=localhost.example.invalid\0";
            BOOL r1 = FALSE;
            XMM_GUARD_BEGIN();
            r1 = pW(NULL, 1 /* ODBC_ADD_DSN */, long_drv, long_attrs);
            XMM_GUARD_END("SQLConfigDataSourceW");
            CHECK(!r1, "SQLConfigDataSourceW unknown driver returns FALSE");

            const char long_drva[] = "Nonexistent_H90_DLK11_ODBC_Driver_ANSI_With_Very_Long_Name_Exceeding_SSO";
            const char long_attrsa[] = "DSN=H90TestDsnLongNameExceedingSSO\0SERVER=localhost.example.invalid\0";
            BOOL r2 = FALSE;
            XMM_GUARD_BEGIN();
            r2 = pA(NULL, 1 /* ODBC_ADD_DSN */, long_drva, long_attrsa);
            XMM_GUARD_END("SQLConfigDataSourceA");
            CHECK(!r2, "SQLConfigDataSourceA unknown driver returns FALSE");
        }
    }

    HMODULE hw = LoadLibraryA("wintrust.dll");
    CHECK(hw != NULL, "LoadLibrary wintrust.dll");
    if (hw) {
        pfn_WintrustGetDefaultForUsage pDef =
            (pfn_WintrustGetDefaultForUsage)GetProcAddress(hw, "WintrustGetDefaultForUsage");
        CHECK(pDef != NULL, "WintrustGetDefaultForUsage resolved");
        if (pDef) {
            /* Builtin OID roundtrip + XMM6-15 */
            CRYPT_PROVIDER_DEFUSAGE du;
            memset(&du, 0, sizeof(du));
            du.cbStruct = sizeof(du);
            BOOL ok1 = FALSE;
            XMM_GUARD_BEGIN();
            ok1 = pDef(DWACTION_ALLOCANDFILL, "1.3.6.1.5.5.7.3.3", &du);
            XMM_GUARD_END("WintrustGetDefaultForUsage ALLOCANDFILL");
            CHECK(ok1, "WintrustGetDefaultForUsage builtin code-signing OID");
            if (ok1) CHECK(pDef(DWACTION_FREE, "1.3.6.1.5.5.7.3.3", &du), "WintrustGetDefaultForUsage FREE");

            /* >600-byte OID (exceeds old 512B stack cap!) must fail cleanly with ERROR_FILE_NOT_FOUND */
            char long_oid[640];
            memset(long_oid, '1', sizeof(long_oid) - 1);
            for (size_t i = 3; i < sizeof(long_oid) - 2; i += 4) long_oid[i] = '.';
            long_oid[sizeof(long_oid) - 1] = '\0';
            memset(&du, 0, sizeof(du));
            du.cbStruct = sizeof(du);
            SetLastError(0);
            BOOL ok2 = FALSE;
            XMM_GUARD_BEGIN();
            ok2 = pDef(DWACTION_ALLOCANDFILL, long_oid, &du);
            XMM_GUARD_END("WintrustGetDefaultForUsage >512B OID");
            CHECK(!ok2 && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "long >512B OID -> FALSE + ERROR_FILE_NOT_FOUND (ok=%d gle=%lu)",
                  ok2, (unsigned long)GetLastError());
        }
    }
}

int main(void)
{
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    if (wd) CloseHandle(wd);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h90_dlk05_mshtml();
    test_h90_dlk06_urlmon();
    test_h90_dlk07_web_ext();
    test_h90_dlk08_richedit();
    test_h90_dlk11_odbc_wintrust();

    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H90_P1_DLK2_1440 FAILED (pass=%ld fail=%ld)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H90_P1_DLK2_1440 OK (pass=%ld)\n", (long)g_pass);
    return 0;
}
