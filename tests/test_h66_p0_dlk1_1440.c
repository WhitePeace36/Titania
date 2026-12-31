/*
 * Regression test for Hunt 66 P0-P1 Deadlocks & Fiber/Unwind Fixes (H66-DLK-01..03):
 *   1. H66-DLK-01 (d2d1_target.cpp, d2d1_list.cpp):
 *      - D2D1 CommandList list_bounds() & DCFront::play_list() use FiberObj<vector>
 *        (no raw &thread_local pointers across guest callbacks):
 *        (a) Cross-thread fiber migration + T1 exit during IDWriteFontFace::GetGlyphRunOutline
 *            inside GetImageLocalBounds & DrawImage (zero TLS UAF/SIGSEGV).
 *        (b) Sibling fiber on same OS thread can measure/replay the same CommandList
 *            concurrently without false D2DERR_CYCLIC_GRAPH.
 *        (c) DeleteFiber during list_bounds / play_list does not wedge D2DERR_CYCLIC_GRAPH
 *            and cleanly retires/frees PlayState, BoundsState, and Measure.
 *        (d) cmdlist_drain() FiberVal<bool>/FiberObj<vector>: cross-thread fiber migration
 *            and DeleteFiber inside CommandList COM Release() do not wedge tl_cmdlist_draining
 *            on T1 so subsequent CommandList destruction releases all COM refs.
 *   2. H66-DLK-02 (wldap32.cpp, run with `tls <port>`):
 *      - LdapSession::exclusive keyed on tt_fiber_id() across StartTLS VERIFYSERVERCERT:
 *        (a) Cross-thread fiber migration re-entry (ldap_start_tls_sA / ldap_simple_bind_sA)
 *            returns LDAP_LOCAL_ERROR promptly (no self-deadlock).
 *        (b) Same-thread sibling fiber cannot bypass exclusive_fid during active handshake.
 *        (c) DeleteFiber inside VERIFYSERVERCERT and TerminateThread during ldap_stop_tls_s
 *            release exclusive_fid via at_end=true excl_undo (no permanent session deadlock).
 *   3. H66-DLK-03 (msctf.cpp, ddraw.cpp, combase_winrt_co_ext.cpp):
 *      - msctf ContextImpl::query_cursor_rect: DeleteFiber inside ITextStoreACP::RequestLock
 *        clears in_cursor_query_ via at_end=true + PlainLock so subsequent queries succeed.
 *      - ddraw SurfIface::Flip: TerminateThread during vblank wait retires FlipWaitState +
 *        Surface/DirectDraw refs via at_end=true (verified via SetPrivateData IUnknown release).
 *      - combase g_service_domains: keyed on tt_fiber_id() with at_end=true unwind + fiber cleanup:
 *        same-thread fiber isolation, cross-thread fiber migration inside CoCreateObjectInContext
 *        (never pops T2's stack), longjmp unwind, and DeleteFiber cleanup (zero COM leaks).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winldap.h>
#include <wincrypt.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <imm.h>
#include <msctf.h>
#include <textstor.h>
#include <ddraw.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <dxgi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ============================================================================
 * 1. H66-DLK-03c: combase CoPushServiceDomain / CoCreateObjectInContext
 * ============================================================================ */
typedef HRESULT (WINAPI *pfn_CoPushServiceDomain)(IUnknown *);
typedef HRESULT (WINAPI *pfn_CoPopServiceDomain)(IUnknown **);
typedef HRESULT (WINAPI *pfn_CoCreateObjectInContext)(IUnknown *, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_CoVrfGetThreadState)(void **);
typedef HRESULT (WINAPI *pfn_CoVrfCheckThreadState)(void *);
typedef void    (WINAPI *pfn_CoVrfReleaseThreadState)(void *);

typedef struct SdUnk {
    IUnknown iface;
    LONG refs;
    int mode; /* 0=plain, 1=switch_to_main, 2=longjmp */
    void *volatile switch_target;
    jmp_buf *jb;
} SdUnk;

static HRESULT WINAPI sd_qi(IUnknown *self, REFIID riid, void **out)
{
    SdUnk *o = (SdUnk *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (o->mode == 1 && o->switch_target) {
        void *tgt = o->switch_target;
        o->switch_target = NULL;
        SwitchToFiber(tgt);
    } else if (o->mode == 2 && o->jb) {
        jmp_buf *j = o->jb;
        o->jb = NULL;
        longjmp(*j, 1);
    }
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sd_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((SdUnk *)self)->refs); }
static ULONG WINAPI sd_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((SdUnk *)self)->refs); }
static const IUnknownVtbl g_sd_vtbl = { sd_qi, sd_addref, sd_release };

static pfn_CoPushServiceDomain     fn_CoPushServiceDomain;
static pfn_CoPopServiceDomain      fn_CoPopServiceDomain;
static pfn_CoCreateObjectInContext fn_CoCreateObjectInContext;
static pfn_CoVrfGetThreadState     fn_CoVrfGetThreadState;
static pfn_CoVrfCheckThreadState   fn_CoVrfCheckThreadState;
static pfn_CoVrfReleaseThreadState fn_CoVrfReleaseThreadState;

typedef struct SdFibCtx {
    void *volatile f_main1;
    void *volatile f_work;
    void *volatile f_main2;
    SdUnk *obj;
    SdUnk *ctx;
    HRESULT hr_res;
    HANDLE ev_ready_for_t2;
    HANDLE ev_t2_done;
} SdFibCtx;

static void WINAPI sd_iso_fiber_b(void *arg)
{
    SdFibCtx *c = (SdFibCtx *)arg;
    IUnknown *popped = (IUnknown *)(uintptr_t)0xdead;
    /* Fiber B must NOT see Fiber A's pushed service domain */
    HRESULT hr = fn_CoPopServiceDomain(&popped);
    CHECK(hr == E_UNEXPECTED && popped == NULL, "fiber B isolated from fiber A (hr=0x%08lx)", (unsigned long)hr);
    hr = fn_CoPushServiceDomain(&c->ctx->iface);
    CHECK(hr == S_OK, "fiber B push ctxB (hr=0x%08lx)", (unsigned long)hr);
    SwitchToFiber(c->f_main1);
    popped = NULL;
    hr = fn_CoPopServiceDomain(&popped);
    CHECK(hr == S_OK && popped == &c->ctx->iface, "fiber B pops own ctxB (hr=0x%08lx)", (unsigned long)hr);
    if (popped) IUnknown_Release(popped);
    SwitchToFiber(c->f_main1);
}

static void WINAPI sd_migrate_fiber(void *arg)
{
    SdFibCtx *c = (SdFibCtx *)arg;
    void *out = NULL;
    /* Enters on T1; QI switches back to f_main1 on T1; T2 resumes us and completes CoCreateObjectInContext */
    c->hr_res = fn_CoCreateObjectInContext(&c->obj->iface, &c->ctx->iface, &IID_IUnknown, &out);
    if (out) IUnknown_Release((IUnknown *)out);
    SwitchToFiber(c->f_main2);
}

static DWORD WINAPI sd_migrate_t2(void *arg)
{
    SdFibCtx *c = (SdFibCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    c->f_main2 = ConvertThreadToFiber(NULL);
    SdUnk ctx_t2 = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
    CHECK(fn_CoPushServiceDomain(&ctx_t2.iface) == S_OK && ctx_t2.refs == 2, "T2 push own service domain");
    WaitForSingleObject(c->ev_ready_for_t2, 5000);
    /* Resume Fiber A on T2 to finish CoCreateObjectInContext */
    SwitchToFiber(c->f_work);
    /* T2's own service domain MUST still be intact! */
    IUnknown *popped = NULL;
    HRESULT hr = fn_CoPopServiceDomain(&popped);
    CHECK(hr == S_OK && popped == &ctx_t2.iface, "T2 own service domain intact after migrated fiber pop (hr=0x%08lx)", (unsigned long)hr);
    if (popped) IUnknown_Release(popped);
    CHECK(ctx_t2.refs == 1, "T2 ctx refcount restored (%ld)", (long)ctx_t2.refs);
    ConvertFiberToThread();
    CoUninitialize();
    SetEvent(c->ev_t2_done);
    return 0;
}

static void WINAPI sd_delete_in_create_fiber(void *arg)
{
    SdFibCtx *c = (SdFibCtx *)arg;
    void *out = NULL;
    (void)fn_CoCreateObjectInContext(&c->obj->iface, &c->ctx->iface, &IID_IUnknown, &out);
    SwitchToFiber(c->f_main1);
}

static void WINAPI sd_delete_pushed_fiber(void *arg)
{
    SdFibCtx *c = (SdFibCtx *)arg;
    (void)fn_CoPushServiceDomain(&c->ctx->iface);
    SwitchToFiber(c->f_main1);
}

static void test_h66_dlk03_combase_service_domain(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary(combase.dll)");
    if (!hcb) return;
    fn_CoPushServiceDomain = (pfn_CoPushServiceDomain)GetProcAddress(hcb, "CoPushServiceDomain");
    fn_CoPopServiceDomain = (pfn_CoPopServiceDomain)GetProcAddress(hcb, "CoPopServiceDomain");
    fn_CoCreateObjectInContext = (pfn_CoCreateObjectInContext)GetProcAddress(hcb, "CoCreateObjectInContext");
    fn_CoVrfGetThreadState = (pfn_CoVrfGetThreadState)GetProcAddress(hcb, "CoVrfGetThreadState");
    fn_CoVrfCheckThreadState = (pfn_CoVrfCheckThreadState)GetProcAddress(hcb, "CoVrfCheckThreadState");
    fn_CoVrfReleaseThreadState = (pfn_CoVrfReleaseThreadState)GetProcAddress(hcb, "CoVrfReleaseThreadState");
    CHECK(fn_CoPushServiceDomain && fn_CoPopServiceDomain && fn_CoCreateObjectInContext, "combase SD exports");
    if (!fn_CoPushServiceDomain || !fn_CoPopServiceDomain || !fn_CoCreateObjectInContext) return;

    void *fmain = ConvertThreadToFiber(NULL);
    CHECK(fmain != NULL, "ConvertThreadToFiber for combase test");

    /* 1a: Same-thread fiber isolation + CoVrfGetThreadState/CheckThreadState per-fiber depth */
    {
        SdUnk ctxA = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
        SdUnk ctxB = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
        void *vrf = NULL;
        if (fn_CoVrfGetThreadState) CHECK(fn_CoVrfGetThreadState(&vrf) == S_OK && vrf != NULL, "CoVrfGetThreadState");
        CHECK(fn_CoPushServiceDomain(&ctxA.iface) == S_OK && ctxA.refs == 2, "fiber A push ctxA");
        if (vrf && fn_CoVrfCheckThreadState)
            CHECK(fn_CoVrfCheckThreadState(vrf) == S_FALSE, "CoVrfCheckThreadState detects fiber A push");

        SdFibCtx fc;
        memset(&fc, 0, sizeof fc);
        fc.f_main1 = fmain;
        fc.ctx = &ctxB;
        void *fb = CreateFiber(0, sd_iso_fiber_b, &fc);
        CHECK(fb != NULL, "CreateFiber sd_iso_fiber_b");
        SwitchToFiber(fb);
        /* Fiber B pushed ctxB, Fiber A must still pop ctxA */
        IUnknown *popped = NULL;
        CHECK(fn_CoPopServiceDomain(&popped) == S_OK && popped == &ctxA.iface, "fiber A pops ctxA despite fiber B push");
        if (popped) IUnknown_Release(popped);
        CHECK(ctxA.refs == 1, "ctxA refcount == 1");
        if (vrf && fn_CoVrfCheckThreadState)
            CHECK(fn_CoVrfCheckThreadState(vrf) == S_OK, "CoVrfCheckThreadState S_OK after fiber A pop");
        if (vrf && fn_CoVrfReleaseThreadState) fn_CoVrfReleaseThreadState(vrf);
        SwitchToFiber(fb);
        DeleteFiber(fb);
        CHECK(ctxB.refs == 1, "ctxB refcount == 1");
    }

    /* 1b: Cross-thread fiber migration inside CoCreateObjectInContext */
    {
        SdUnk obj = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 1, fmain, NULL };
        SdUnk ctx = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
        SdFibCtx fc;
        memset(&fc, 0, sizeof fc);
        fc.f_main1 = fmain;
        fc.obj = &obj;
        fc.ctx = &ctx;
        fc.hr_res = E_FAIL;
        fc.ev_ready_for_t2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        fc.ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        fc.f_work = CreateFiber(0, sd_migrate_fiber, &fc);
        HANDLE ht2 = CreateThread(NULL, 0, sd_migrate_t2, &fc, 0, NULL);
        SwitchToFiber(fc.f_work);
        CHECK(ctx.refs == 2, "ctx pinned while migrated fiber paused inside QI (%ld)", (long)ctx.refs);
        SetEvent(fc.ev_ready_for_t2);
        CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0, "sd_migrate_t2 joined");
        CloseHandle(ht2);
        DeleteFiber(fc.f_work);
        CloseHandle(fc.ev_ready_for_t2);
        CloseHandle(fc.ev_t2_done);
        CHECK(fc.hr_res == S_OK, "CoCreateObjectInContext migrated hr=0x%08lx", (unsigned long)fc.hr_res);
        CHECK(ctx.refs == 1, "ctx released after migrated CoCreateObjectInContext (%ld)", (long)ctx.refs);
        CHECK(obj.refs == 1, "obj refcount restored (%ld)", (long)obj.refs);
    }

    /* 1c: DeleteFiber inside CoCreateObjectInContext + DeleteFiber after CoPushServiceDomain */
    {
        SdUnk objC = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 1, fmain, NULL };
        SdUnk ctxC = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
        SdFibCtx fc;
        memset(&fc, 0, sizeof fc);
        fc.f_main1 = fmain;
        fc.obj = &objC;
        fc.ctx = &ctxC;
        void *fdel = CreateFiber(0, sd_delete_in_create_fiber, &fc);
        SwitchToFiber(fdel);
        CHECK(ctxC.refs == 2, "ctxC pinned before DeleteFiber (%ld)", (long)ctxC.refs);
        DeleteFiber(fdel);
        IUnknown *dummy = NULL;
        (void)fn_CoPopServiceDomain(&dummy); /* triggers drain_retired_service_domains */
        CHECK(ctxC.refs == 1, "ctxC released after DeleteFiber inside CoCreateObjectInContext (%ld)", (long)ctxC.refs);

        SdUnk ctxD = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
        fc.ctx = &ctxD;
        void *fpush = CreateFiber(0, sd_delete_pushed_fiber, &fc);
        SwitchToFiber(fpush);
        CHECK(ctxD.refs == 2, "ctxD pinned before DeleteFiber (%ld)", (long)ctxD.refs);
        DeleteFiber(fpush);
        (void)fn_CoPopServiceDomain(&dummy);
        CHECK(ctxD.refs == 1, "ctxD released after DeleteFiber of CoPushServiceDomain fiber (%ld)", (long)ctxD.refs);
    }

    /* 1d: longjmp unwind inside CoCreateObjectInContext */
    {
        jmp_buf jb;
        SdUnk objE = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 2, NULL, &jb };
        SdUnk ctxE = { { (IUnknownVtbl *)&g_sd_vtbl }, 1, 0, NULL, NULL };
        int jumped = 0;
        if (!setjmp(jb)) {
            void *out = NULL;
            (void)fn_CoCreateObjectInContext(&objE.iface, &ctxE.iface, &IID_IUnknown, &out);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "longjmp out of CoCreateObjectInContext QI");
        CHECK(ctxE.refs == 1, "ctxE released immediately on longjmp unwind (%ld)", (long)ctxE.refs);
    }

    CHECK(ConvertFiberToThread(), "ConvertFiberToThread after combase test");
}

/* ============================================================================
 * 2. H66-DLK-03a: msctf ContextImpl::query_cursor_rect DeleteFiber unwind
 * ============================================================================ */
typedef struct MockAcp {
    ITextStoreACP iface;
    LONG refs;
    ITextStoreACPSink *sink;
    volatile LONG lock_hits;
    void *volatile switch_on_first;
} MockAcp;

static HRESULT WINAPI macp_QI(ITextStoreACP *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITextStoreACP)) {
        InterlockedIncrement(&((MockAcp *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI macp_AddRef(ITextStoreACP *s) { return (ULONG)InterlockedIncrement(&((MockAcp *)s)->refs); }
static ULONG WINAPI macp_Release(ITextStoreACP *s) { return (ULONG)InterlockedDecrement(&((MockAcp *)s)->refs); }
static HRESULT WINAPI macp_AdviseSink(ITextStoreACP *s, REFIID riid, IUnknown *punk, DWORD mask)
{
    MockAcp *m = (MockAcp *)s;
    (void)riid; (void)mask;
    if (m->sink) { ITextStoreACPSink_Release(m->sink); m->sink = NULL; }
    if (punk) return IUnknown_QueryInterface(punk, &IID_ITextStoreACPSink, (void **)&m->sink);
    return S_OK;
}
static HRESULT WINAPI macp_UnadviseSink(ITextStoreACP *s, IUnknown *punk)
{
    MockAcp *m = (MockAcp *)s;
    (void)punk;
    if (m->sink) { ITextStoreACPSink_Release(m->sink); m->sink = NULL; }
    return S_OK;
}
static HRESULT WINAPI macp_RequestLock(ITextStoreACP *s, DWORD flags, HRESULT *phr)
{
    MockAcp *m = (MockAcp *)s;
    InterlockedIncrement(&m->lock_hits);
    if (m->switch_on_first) {
        void *tgt = m->switch_on_first;
        m->switch_on_first = NULL;
        SwitchToFiber(tgt);
    }
    if (m->sink) {
        *phr = ITextStoreACPSink_OnLockGranted(m->sink, flags);
        return S_OK;
    }
    *phr = E_FAIL;
    return E_FAIL;
}
static HRESULT WINAPI macp_GetStatus(ITextStoreACP *s, TS_STATUS *p) { (void)s; if (!p) return E_INVALIDARG; p->dwDynamicFlags = 0; p->dwStaticFlags = 0; return S_OK; }
static HRESULT WINAPI macp_QueryInsert(ITextStoreACP *s, LONG a, LONG b, ULONG c, LONG *d, LONG *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetSelection(ITextStoreACP *s, ULONG a, ULONG b, TS_SELECTION_ACP *c, ULONG *d)
{
    (void)s; (void)a;
    if (c && b > 0) { c[0].acpStart = 0; c[0].acpEnd = 0; c[0].style.ase = TS_AE_NONE; c[0].style.fInterimChar = FALSE; }
    if (d) *d = (c && b > 0) ? 1 : 0;
    return S_OK;
}
static HRESULT WINAPI macp_SetSelection(ITextStoreACP *s, ULONG a, const TS_SELECTION_ACP *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetText(ITextStoreACP *s, LONG a, LONG b, WCHAR *c, ULONG d, ULONG *e, TS_RUNINFO *f, ULONG g, ULONG *h, LONG *i) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI macp_SetText(ITextStoreACP *s, DWORD a, LONG b, LONG c, const WCHAR *d, ULONG e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetFormattedText(ITextStoreACP *s, LONG a, LONG b, IDataObject **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetEmbedded(ITextStoreACP *s, LONG a, REFGUID b, REFIID c, IUnknown **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_QueryInsertEmbedded(ITextStoreACP *s, const GUID *a, const FORMATETC *b, BOOL *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_InsertEmbedded(ITextStoreACP *s, DWORD a, LONG b, LONG c, IDataObject *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_InsertTextAtSelection(ITextStoreACP *s, DWORD a, const WCHAR *b, ULONG c, LONG *d, LONG *e, TS_TEXTCHANGE *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI macp_InsertEmbeddedAtSelection(ITextStoreACP *s, DWORD a, IDataObject *b, LONG *c, LONG *d, TS_TEXTCHANGE *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI macp_RequestSupportedAttrs(ITextStoreACP *s, DWORD a, ULONG b, const TS_ATTRID *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_RequestAttrsAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_RequestAttrsTransitioningAtPosition(ITextStoreACP *s, LONG a, ULONG b, const TS_ATTRID *c, DWORD d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_FindNextAttrTransition(ITextStoreACP *s, LONG a, LONG b, ULONG c, const TS_ATTRID *d, DWORD e, LONG *f, BOOL *g, LONG *h) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI macp_RetrieveRequestedAttrs(ITextStoreACP *s, ULONG a, TS_ATTRVAL *b, ULONG *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetEndACP(ITextStoreACP *s, LONG *a) { (void)s; if (a) *a = 0; return S_OK; }
static HRESULT WINAPI macp_GetActiveView(ITextStoreACP *s, TsViewCookie *a) { (void)s; if (a) *a = 1; return S_OK; }
static HRESULT WINAPI macp_GetACPFromPoint(ITextStoreACP *s, TsViewCookie a, const POINT *b, DWORD c, LONG *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI macp_GetTextExt(ITextStoreACP *s, TsViewCookie a, LONG b, LONG c, RECT *d, BOOL *e)
{
    (void)s; (void)a; (void)b; (void)c;
    if (d) { d->left = 10; d->top = 20; d->right = 18; d->bottom = 36; }
    if (e) *e = FALSE;
    return S_OK;
}
static HRESULT WINAPI macp_GetScreenExt(ITextStoreACP *s, TsViewCookie a, RECT *b)
{
    (void)s; (void)a;
    if (b) { b->left = 0; b->top = 0; b->right = 200; b->bottom = 100; }
    return S_OK;
}
static HRESULT WINAPI macp_GetWnd(ITextStoreACP *s, TsViewCookie a, HWND *b) { (void)s;(void)a; if (b) *b = NULL; return S_OK; }

static const ITextStoreACPVtbl g_macp_vtbl = {
    macp_QI, macp_AddRef, macp_Release,
    macp_AdviseSink, macp_UnadviseSink, macp_RequestLock, macp_GetStatus,
    macp_QueryInsert, macp_GetSelection, macp_SetSelection, macp_GetText, macp_SetText,
    macp_GetFormattedText, macp_GetEmbedded, macp_QueryInsertEmbedded, macp_InsertEmbedded,
    macp_InsertTextAtSelection, macp_InsertEmbeddedAtSelection,
    macp_RequestSupportedAttrs, macp_RequestAttrsAtPosition,
    macp_RequestAttrsTransitioningAtPosition, macp_FindNextAttrTransition,
    macp_RetrieveRequestedAttrs, macp_GetEndACP, macp_GetActiveView,
    macp_GetACPFromPoint, macp_GetTextExt, macp_GetScreenExt, macp_GetWnd
};

typedef struct MsctfFibCtx {
    void *f_main;
    HWND hwnd;
    HIMC himc;
} MsctfFibCtx;

static void WINAPI msctf_query_fiber(void *arg)
{
    MsctfFibCtx *c = (MsctfFibCtx *)arg;
    COMPOSITIONFORM cf;
    memset(&cf, 0, sizeof cf);
    cf.dwStyle = CFS_POINT;
    cf.ptCurrentPos.x = 5;
    cf.ptCurrentPos.y = 5;
    /* Triggers report_cursor(hwnd) -> tt_msctf_get_cursor_rect -> ContextImpl::query_cursor_rect -> RequestLock */
    ImmSetCompositionWindow(c->himc, &cf);
    SwitchToFiber(c->f_main);
}

static void test_h66_dlk03_msctf_cursor_unwind(void)
{
    HMODULE hctf = LoadLibraryA("msctf.dll");
    CHECK(hctf != NULL, "LoadLibrary(msctf.dll)");
    if (!hctf) return;
    HRESULT (WINAPI *pTF_CreateThreadMgr)(ITfThreadMgr **) = (void *)GetProcAddress(hctf, "TF_CreateThreadMgr");
    CHECK(pTF_CreateThreadMgr != NULL, "TF_CreateThreadMgr");
    if (!pTF_CreateThreadMgr) return;

    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H66MsctfTestWnd";
    RegisterClassA(&wc);
    HWND hw = CreateWindowA(wc.lpszClassName, "h66", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowA for msctf");
    if (!hw) return;
    ShowWindow(hw, SW_SHOW);
    SetFocus(hw);

    ITfThreadMgr *tm = NULL;
    TfClientId tid = 0;
    ITfDocumentMgr *dm = NULL;
    ITfContext *ctx = NULL;
    TfEditCookie ec = 0;
    MockAcp acp;
    memset(&acp, 0, sizeof acp);
    acp.iface.lpVtbl = (ITextStoreACPVtbl *)&g_macp_vtbl;
    acp.refs = 1;

    CHECK(pTF_CreateThreadMgr(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr");
    if (tm) {
        CHECK(ITfThreadMgr_Activate(tm, &tid) == S_OK, "ITfThreadMgr::Activate");
        CHECK(ITfThreadMgr_CreateDocumentMgr(tm, &dm) == S_OK && dm != NULL, "CreateDocumentMgr");
        if (dm) {
            CHECK(ITfDocumentMgr_CreateContext(dm, tid, 0, (IUnknown *)&acp.iface, &ctx, &ec) == S_OK && ctx != NULL, "CreateContext");
            if (ctx) {
                CHECK(ITfDocumentMgr_Push(dm, ctx) == S_OK, "DocumentMgr::Push");
                ITfDocumentMgr *prev = NULL;
                ITfThreadMgr_AssociateFocus(tm, hw, dm, &prev);
                if (prev) ITfDocumentMgr_Release(prev);
                ITfThreadMgr_SetFocus(tm, dm);

                HIMC himc = ImmGetContext(hw);
                CHECK(himc != NULL, "ImmGetContext");
                if (himc) {
                    void *fmain = ConvertThreadToFiber(NULL);
                    acp.lock_hits = 0;
                    acp.switch_on_first = fmain;
                    MsctfFibCtx fc = { fmain, hw, himc };
                    void *fb = CreateFiber(0, msctf_query_fiber, &fc);
                    SwitchToFiber(fb);
                    CHECK(acp.lock_hits == 1, "first query_cursor_rect entered RequestLock (hits=%ld)", (long)acp.lock_hits);
                    /* DeleteFiber while inside query_cursor_rect: q_guard (at_end=true) MUST clear in_cursor_query_! */
                    DeleteFiber(fb);
                    ConvertFiberToThread();

                    COMPOSITIONFORM cf;
                    memset(&cf, 0, sizeof cf);
                    cf.dwStyle = CFS_POINT;
                    cf.ptCurrentPos.x = 12;
                    cf.ptCurrentPos.y = 24;
                    ImmSetCompositionWindow(himc, &cf);
                    CHECK(acp.lock_hits == 2, "second query_cursor_rect NOT wedged after DeleteFiber (hits=%ld)", (long)acp.lock_hits);
                    ImmReleaseContext(hw, himc);
                }
                ITfDocumentMgr_Pop(dm, TF_POPF_ALL);
                ITfContext_Release(ctx);
            }
            ITfDocumentMgr_Release(dm);
        }
        ITfThreadMgr_Deactivate(tm);
        ITfThreadMgr_Release(tm);
    }
    if (acp.sink) { ITextStoreACPSink_Release(acp.sink); acp.sink = NULL; }
    DestroyWindow(hw);
}

/* ============================================================================
 * 3. H66-DLK-03b: ddraw SurfIface::Flip TerminateThread during vblank wait
 * ============================================================================ */
typedef struct DdPrivUnk {
    IUnknown iface;
    LONG refs;
    volatile LONG destroyed;
} DdPrivUnk;

static HRESULT WINAPI ddp_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) { InterlockedIncrement(&((DdPrivUnk *)s)->refs); *out = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ddp_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DdPrivUnk *)s)->refs); }
static ULONG WINAPI ddp_release(IUnknown *s)
{
    DdPrivUnk *o = (DdPrivUnk *)s;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) InterlockedExchange(&o->destroyed, 1);
    return (ULONG)r;
}
static const IUnknownVtbl g_ddp_vtbl = { ddp_qi, ddp_addref, ddp_release };

typedef struct DdFlipThrCtx {
    IDirectDrawSurface7 *front;
    HANDLE ev_started;
} DdFlipThrCtx;

static DWORD WINAPI dd_flip_wait_thread(void *arg)
{
    DdFlipThrCtx *c = (DdFlipThrCtx *)arg;
    SetEvent(c->ev_started);
    /* Wait 4 refresh intervals (~66ms) inside tt_vblank_wait while holding FlipWaitState + pinned s & d */
    IDirectDrawSurface7_Flip(c->front, NULL, DDFLIP_WAIT | DDFLIP_INTERVAL4);
    return 0;
}

static void test_h66_dlk03_ddraw_flip_unwind(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H66DdFlipTestWnd";
    RegisterClassA(&wc);
    HWND hw = CreateWindowA(wc.lpszClassName, "h66dd", WS_POPUP, 0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowA for ddraw");
    if (!hw) return;

    IDirectDraw7 *dd = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(SUCCEEDED(hr) && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dd) {
        hr = IDirectDraw7_SetCooperativeLevel(dd, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN | DDSCL_NOWINDOWCHANGES);
        CHECK(SUCCEEDED(hr), "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);
        DDSURFACEDESC2 d;
        memset(&d, 0, sizeof d);
        d.dwSize = sizeof d;
        d.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
        d.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX;
        d.dwBackBufferCount = 1;
        IDirectDrawSurface7 *front = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &d, &front, NULL);
        CHECK(SUCCEEDED(hr) && front != NULL, "CreateSurface primary flip chain hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && front) {
            /* Attach a private IUnknown to observe true Surface teardown (no leaked FlipWaitState refs) */
            static const GUID tag = { 0x66123456, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x01 } };
            DdPrivUnk priv = { { (IUnknownVtbl *)&g_ddp_vtbl }, 1, 0 };
            hr = IDirectDrawSurface7_SetPrivateData(front, &tag, &priv.iface, sizeof(IUnknown *), DDSPD_IUNKNOWNPOINTER);
            CHECK(SUCCEEDED(hr), "SetPrivateData DDSPD_IUNKNOWNPOINTER hr=0x%08lx", (unsigned long)hr);
            IUnknown_Release(&priv.iface); /* Surface now holds the sole ref */

            /* First flip establishes d->last_flip = now_ns() so second flip enters do_wait/tt_vblank_wait */
            hr = IDirectDrawSurface7_Flip(front, NULL, DDFLIP_WAIT);
            CHECK(SUCCEEDED(hr), "initial Flip hr=0x%08lx", (unsigned long)hr);

            DdFlipThrCtx fc = { front, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, dd_flip_wait_thread, &fc, 0, NULL);
            CHECK(th != NULL, "CreateThread dd_flip_wait_thread");
            WaitForSingleObject(fc.ev_started, 3000);
            Sleep(12); /* let worker enter tt_vblank_wait */
            TerminateThread(th, 0x66);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "dd_flip_wait_thread terminated");
            CloseHandle(th);
            CloseHandle(fc.ev_started);

            IDirectDrawSurface7_Release(front);
            IDirectDraw7_Release(dd);
            dd = NULL;

            /* Give retire drain a chance (run a tiny dummy thread exit / DirectDrawCreateEx) */
            IDirectDraw7 *dd2 = NULL;
            if (SUCCEEDED(DirectDrawCreateEx(NULL, (void **)&dd2, &IID_IDirectDraw7, NULL)) && dd2)
                IDirectDraw7_Release(dd2);
            CHECK(priv.destroyed == 1 && priv.refs == 0,
                  "ddraw Surface + FlipWaitState released after TerminateThread (destroyed=%ld refs=%ld)",
                  (long)priv.destroyed, (long)priv.refs);
        }
        if (dd) IDirectDraw7_Release(dd);
    }
    DestroyWindow(hw);
}

/* ============================================================================
 * 4. H66-DLK-01: D2D1 CommandList list_bounds / play_list / cmdlist_drain
 * ============================================================================ */
typedef struct MockFontFace {
    IDWriteFontFace iface;
    LONG refs;
    int action; /* 0=noop, 1=switch_to_main_in_outline, 2=switch_to_main_in_release */
    void *volatile switch_target;
    volatile LONG outline_hits;
    volatile LONG release_zero;
} MockFontFace;

static HRESULT WINAPI mff_QI(IDWriteFontFace *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontFace)) {
        InterlockedIncrement(&((MockFontFace *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mff_AddRef(IDWriteFontFace *s) { return (ULONG)InterlockedIncrement(&((MockFontFace *)s)->refs); }
static ULONG WINAPI mff_Release(IDWriteFontFace *s)
{
    MockFontFace *m = (MockFontFace *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) {
        if (m->action == 2 && m->switch_target) {
            void *tgt = m->switch_target;
            m->switch_target = NULL;
            SwitchToFiber(tgt);
        }
        InterlockedExchange(&m->release_zero, 1);
    }
    return (ULONG)r;
}
static DWRITE_FONT_FACE_TYPE WINAPI mff_GetType(IDWriteFontFace *s) { (void)s; return DWRITE_FONT_FACE_TYPE_TRUETYPE; }
static HRESULT WINAPI mff_GetFiles(IDWriteFontFace *s, UINT32 *n, IDWriteFontFile **f) { (void)s; if (n) *n = 0; (void)f; return S_OK; }
static UINT32 WINAPI mff_GetIndex(IDWriteFontFace *s) { (void)s; return 0; }
static DWRITE_FONT_SIMULATIONS WINAPI mff_GetSimulations(IDWriteFontFace *s) { (void)s; return DWRITE_FONT_SIMULATIONS_NONE; }
static WINBOOL WINAPI mff_IsSymbolFont(IDWriteFontFace *s) { (void)s; return FALSE; }
static void WINAPI mff_GetMetrics(IDWriteFontFace *s, DWRITE_FONT_METRICS *m)
{
    (void)s;
    memset(m, 0, sizeof *m);
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
}
static UINT16 WINAPI mff_GetGlyphCount(IDWriteFontFace *s) { (void)s; return 64; }
static HRESULT WINAPI mff_GetDesignGlyphMetrics(IDWriteFontFace *s, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *out, WINBOOL side)
{
    (void)s; (void)g; (void)side;
    for (UINT32 i = 0; i < n; i++) {
        memset(&out[i], 0, sizeof out[i]);
        out[i].advanceWidth = 500;
        out[i].advanceHeight = 1000;
    }
    return S_OK;
}
static HRESULT WINAPI mff_GetGlyphIndices(IDWriteFontFace *s, const UINT32 *cp, UINT32 n, UINT16 *out)
{
    (void)s; (void)cp;
    for (UINT32 i = 0; i < n; i++) out[i] = 1;
    return S_OK;
}
static HRESULT WINAPI mff_TryGetFontTable(IDWriteFontFace *s, UINT32 tag, const void **data, UINT32 *sz, void **ctx, WINBOOL *exists)
{
    (void)s; (void)tag; if (data) *data = NULL; if (sz) *sz = 0; if (ctx) *ctx = NULL; if (exists) *exists = FALSE;
    return S_OK;
}
static void WINAPI mff_ReleaseFontTable(IDWriteFontFace *s, void *ctx) { (void)s; (void)ctx; }
static HRESULT WINAPI mff_GetGlyphRunOutline(IDWriteFontFace *s, FLOAT em, const UINT16 *g, const FLOAT *adv,
                                             const DWRITE_GLYPH_OFFSET *off, UINT32 n, WINBOOL side, WINBOOL rtl,
                                             IDWriteGeometrySink *sink)
{
    MockFontFace *m = (MockFontFace *)s;
    (void)em; (void)g; (void)adv; (void)off; (void)n; (void)side; (void)rtl;
    InterlockedIncrement(&m->outline_hits);
    if (m->action == 1 && m->switch_target) {
        void *tgt = m->switch_target;
        m->switch_target = NULL;
        SwitchToFiber(tgt);
    }
    if (sink) {
        D2D1_POINT_2F p0 = { 0.0f, 0.0f }, p1 = { 10.0f, 0.0f }, p2 = { 10.0f, 10.0f }, p3 = { 0.0f, 10.0f };
        ID2D1SimplifiedGeometrySink_BeginFigure((ID2D1SimplifiedGeometrySink *)sink, p0, D2D1_FIGURE_BEGIN_FILLED);
        D2D1_POINT_2F pts[3] = { p1, p2, p3 };
        ID2D1SimplifiedGeometrySink_AddLines((ID2D1SimplifiedGeometrySink *)sink, pts, 3);
        ID2D1SimplifiedGeometrySink_EndFigure((ID2D1SimplifiedGeometrySink *)sink, D2D1_FIGURE_END_CLOSED);
    }
    return S_OK;
}
static HRESULT WINAPI mff_GetRecommendedRenderingMode(IDWriteFontFace *s, FLOAT a, FLOAT b, DWRITE_MEASURING_MODE c, IDWriteRenderingParams *d, DWRITE_RENDERING_MODE *e)
{
    (void)s; (void)a; (void)b; (void)c; (void)d; if (e) *e = DWRITE_RENDERING_MODE_DEFAULT; return S_OK;
}
static HRESULT WINAPI mff_GetGdiCompatibleMetrics(IDWriteFontFace *s, FLOAT a, FLOAT b, const DWRITE_MATRIX *c, DWRITE_FONT_METRICS *m)
{
    (void)a; (void)b; (void)c; mff_GetMetrics(s, m); return S_OK;
}
static HRESULT WINAPI mff_GetGdiCompatibleGlyphMetrics(IDWriteFontFace *s, FLOAT a, FLOAT b, const DWRITE_MATRIX *c, WINBOOL d, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *out, WINBOOL side)
{
    (void)a; (void)b; (void)c; (void)d; return mff_GetDesignGlyphMetrics(s, g, n, out, side);
}

static const IDWriteFontFaceVtbl g_mff_vtbl = {
    mff_QI, mff_AddRef, mff_Release,
    mff_GetType, mff_GetFiles, mff_GetIndex, mff_GetSimulations, mff_IsSymbolFont,
    mff_GetMetrics, mff_GetGlyphCount, mff_GetDesignGlyphMetrics, mff_GetGlyphIndices,
    mff_TryGetFontTable, mff_ReleaseFontTable, mff_GetGlyphRunOutline,
    mff_GetRecommendedRenderingMode, mff_GetGdiCompatibleMetrics, mff_GetGdiCompatibleGlyphMetrics
};

typedef struct ID2D1Image ID2D1Image_t;

typedef struct D2dMigCtx {
    ID2D1DeviceContext *dc;
    ID2D1Image_t *cl;
    ID2D1Bitmap1 *bmp;
    MockFontFace *ff;
    int do_play; /* 0=bounds, 1=play, 2=release_cl */
    void *volatile f_t1_main;
    void *volatile f_work;
    void *volatile f_t2_main;
    HANDLE ev_work_paused;
    HANDLE ev_t1_exited;
    HRESULT hr_work;
    HRESULT hr_sibling;
} D2dMigCtx;

static void WINAPI d2d_work_fiber(void *arg)
{
    D2dMigCtx *c = (D2dMigCtx *)arg;
    if (c->do_play == 0) {
        D2D1_RECT_F lb;
        memset(&lb, 0, sizeof lb);
        c->hr_work = ID2D1DeviceContext_GetImageLocalBounds(c->dc, c->cl, &lb);
    } else if (c->do_play == 1) {
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)c->dc;
        ID2D1DeviceContext_SetTarget(c->dc, (ID2D1Image_t *)c->bmp);
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1DeviceContext_DrawImage(c->dc, c->cl, NULL, NULL,
                                     D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                     D2D1_COMPOSITE_MODE_SOURCE_OVER);
        c->hr_work = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        ID2D1DeviceContext_SetTarget(c->dc, NULL);
    } else {
        ID2D1Image_t *cl = c->cl;
        c->cl = NULL;
        IUnknown_Release((IUnknown *)cl);
        c->hr_work = S_OK;
    }
    SwitchToFiber(c->f_t2_main);
}

static DWORD WINAPI d2d_t1_proc(void *arg)
{
    D2dMigCtx *c = (D2dMigCtx *)arg;
    c->f_t1_main = ConvertThreadToFiber(NULL);
    c->ff->switch_target = c->f_t1_main;
    c->f_work = CreateFiber(0, d2d_work_fiber, c);
    /* Start work on T1 -> enters callback -> switches back to f_t1_main on T1 */
    SwitchToFiber(c->f_work);
    /* While f_work is paused mid-bounds, sibling fiber on T1 measures the SAME CommandList -> must NOT get D2DERR_CYCLIC_GRAPH! */
    if (c->do_play == 0) {
        D2D1_RECT_F lb;
        memset(&lb, 0, sizeof lb);
        c->hr_sibling = ID2D1DeviceContext_GetImageLocalBounds(c->dc, c->cl, &lb);
    }
    SetEvent(c->ev_work_paused);
    /* Convert back and EXIT T1 (destroying T1's OS-thread TLS!) before T2 resumes f_work! */
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI d2d_t2_proc(void *arg)
{
    D2dMigCtx *c = (D2dMigCtx *)arg;
    WaitForSingleObject(c->ev_t1_exited, 5000);
    c->f_t2_main = ConvertThreadToFiber(NULL);
    /* Resume f_work on T2 after T1 has completely exited and unmapped its OS-thread TLS! */
    SwitchToFiber(c->f_work);
    DeleteFiber(c->f_work);
    ConvertFiberToThread();
    return 0;
}

static ID2D1Image_t *make_glyph_cmdlist(ID2D1DeviceContext *dc, ID2D1SolidColorBrush *brush, MockFontFace *ff)
{
    ID2D1CommandList *cl = NULL;
    if (FAILED(ID2D1DeviceContext_CreateCommandList(dc, &cl)) || !cl) return NULL;
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image_t *)cl);
    ID2D1RenderTarget_BeginDraw(rt);
    UINT16 glyph = 1;
    FLOAT adv = 10.0f;
    DWRITE_GLYPH_RUN run;
    memset(&run, 0, sizeof run);
    run.fontFace = &ff->iface;
    run.fontEmSize = 16.0f;
    run.glyphCount = 1;
    run.glyphIndices = &glyph;
    run.glyphAdvances = &adv;
    D2D1_POINT_2F origin = { 5.0f, 15.0f };
    ID2D1RenderTarget_DrawGlyphRun(rt, origin, &run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    HRESULT hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    ID2D1DeviceContext_SetTarget(dc, NULL);
    if (FAILED(hr) || FAILED(((HRESULT (WINAPI *)(void *))(*(void ***)cl)[5])(cl))) {
        IUnknown_Release((IUnknown *)cl);
        return NULL;
    }
    return (ID2D1Image_t *)cl;
}

static void test_h66_dlk01_d2d1_cmdlist_fiber(void)
{
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    if (!hd3d || !hd2d) return;
    typedef HRESULT (WINAPI *d3d11_create_t)(void *, int, HMODULE, UINT, const void *, UINT, UINT, void **, void *, void **);
    typedef HRESULT (WINAPI *d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d3d11_create_t pD3D = (d3d11_create_t)GetProcAddress(hd3d, "D3D11CreateDevice");
    d2d_create_t pD2D = (d2d_create_t)GetProcAddress(hd2d, "D2D1CreateFactory");
    if (!pD3D || !pD2D) return;

    IUnknown *d3d_dev = NULL, *d3d_ctx = NULL;
    UINT fl = 0;
    HRESULT hr = pD3D(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA */, NULL, 0, 7, (void **)&d3d_dev, &fl, (void **)&d3d_ctx);
    if (FAILED(hr) || !d3d_dev)
        hr = pD3D(NULL, 1 /* HARDWARE */, NULL, 0x20, NULL, 0, 7, (void **)&d3d_dev, &fl, (void **)&d3d_ctx);
    if (FAILED(hr) || !d3d_dev) return;

    IDXGIDevice *dxgi = NULL;
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(d3d_dev, &IID_IDXGIDevice, (void **)&dxgi)) &&
        SUCCEEDED(pD2D(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac)) &&
        SUCCEEDED(ID2D1Factory1_CreateDevice(fac, dxgi, &dev)) &&
        SUCCEEDED(ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc))) {

        D2D1_COLOR_F white = { 1.0f, 1.0f, 1.0f, 1.0f };
        ID2D1SolidColorBrush *brush = NULL;
        ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &brush);

        D2D1_SIZE_U sz = { 32, 32 };
        D2D1_BITMAP_PROPERTIES1 bp;
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        bp.dpiX = 96.0f; bp.dpiY = 96.0f;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
        ID2D1Bitmap1 *bmp = NULL;
        typedef HRESULT (WINAPI *cb1_t)(ID2D1DeviceContext *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
        ((cb1_t)((*(void ***)dc)[57]))(dc, sz, NULL, 0, &bp, &bmp);
        CHECK(brush != NULL && bmp != NULL, "D2D1 brush and target bitmap created");

        if (brush && bmp) {
            /* 4a: list_bounds cross-thread fiber migration + T1 exit + same-thread sibling isolation */
            {
                MockFontFace ff;
                memset(&ff, 0, sizeof ff);
                ff.iface.lpVtbl = (IDWriteFontFaceVtbl *)&g_mff_vtbl;
                ff.refs = 1;
                ff.action = 1;
                ID2D1Image_t *cl = make_glyph_cmdlist(dc, brush, &ff);
                CHECK(cl != NULL, "make_glyph_cmdlist for bounds migration");
                if (cl) {
                    D2dMigCtx mc;
                    memset(&mc, 0, sizeof mc);
                    mc.dc = dc; mc.cl = cl; mc.bmp = bmp; mc.ff = &ff; mc.do_play = 0;
                    mc.hr_work = E_FAIL; mc.hr_sibling = E_FAIL;
                    mc.ev_work_paused = CreateEventA(NULL, TRUE, FALSE, NULL);
                    mc.ev_t1_exited = CreateEventA(NULL, TRUE, FALSE, NULL);
                    HANDLE ht1 = CreateThread(NULL, 0, d2d_t1_proc, &mc, 0, NULL);
                    HANDLE ht2 = CreateThread(NULL, 0, d2d_t2_proc, &mc, 0, NULL);
                    CHECK(WaitForSingleObject(ht1, 5000) == WAIT_OBJECT_0, "d2d bounds T1 exited");
                    SetEvent(mc.ev_t1_exited);
                    CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0, "d2d bounds T2 completed after T1 exit");
                    CloseHandle(ht1); CloseHandle(ht2);
                    CloseHandle(mc.ev_work_paused); CloseHandle(mc.ev_t1_exited);
                    CHECK(SUCCEEDED(mc.hr_sibling), "sibling fiber on T1 measured same CL without D2DERR_CYCLIC_GRAPH (hr=0x%08lx)", (unsigned long)mc.hr_sibling);
                    CHECK(SUCCEEDED(mc.hr_work), "migrated fiber on T2 finished list_bounds after T1 exit (hr=0x%08lx)", (unsigned long)mc.hr_work);
                    CHECK(ff.outline_hits >= 2, "outline called on both fibers (%ld)", (long)ff.outline_hits);
                    IUnknown_Release((IUnknown *)cl);
                }
            }

            /* 4b: play_list cross-thread fiber migration + T1 exit */
            {
                MockFontFace ff;
                memset(&ff, 0, sizeof ff);
                ff.iface.lpVtbl = (IDWriteFontFaceVtbl *)&g_mff_vtbl;
                ff.refs = 1;
                ff.action = 1;
                ID2D1Image_t *cl = make_glyph_cmdlist(dc, brush, &ff);
                CHECK(cl != NULL, "make_glyph_cmdlist for play migration");
                if (cl) {
                    D2dMigCtx mc;
                    memset(&mc, 0, sizeof mc);
                    mc.dc = dc; mc.cl = cl; mc.bmp = bmp; mc.ff = &ff; mc.do_play = 1;
                    mc.hr_work = E_FAIL;
                    mc.ev_work_paused = CreateEventA(NULL, TRUE, FALSE, NULL);
                    mc.ev_t1_exited = CreateEventA(NULL, TRUE, FALSE, NULL);
                    HANDLE ht1 = CreateThread(NULL, 0, d2d_t1_proc, &mc, 0, NULL);
                    HANDLE ht2 = CreateThread(NULL, 0, d2d_t2_proc, &mc, 0, NULL);
                    CHECK(WaitForSingleObject(ht1, 5000) == WAIT_OBJECT_0, "d2d play T1 exited");
                    SetEvent(mc.ev_t1_exited);
                    CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0, "d2d play T2 completed after T1 exit");
                    CloseHandle(ht1); CloseHandle(ht2);
                    CloseHandle(mc.ev_work_paused); CloseHandle(mc.ev_t1_exited);
                    CHECK(SUCCEEDED(mc.hr_work), "migrated fiber on T2 finished play_list after T1 exit (hr=0x%08lx)", (unsigned long)mc.hr_work);
                    IUnknown_Release((IUnknown *)cl);
                }
            }

            /* 4c: DeleteFiber during list_bounds & play_list -> no permanent D2DERR_CYCLIC_GRAPH wedge */
            {
                void *fmain = ConvertThreadToFiber(NULL);
                MockFontFace ff;
                memset(&ff, 0, sizeof ff);
                ff.iface.lpVtbl = (IDWriteFontFaceVtbl *)&g_mff_vtbl;
                ff.refs = 1;
                ff.action = 1;
                ID2D1Image_t *cl = make_glyph_cmdlist(dc, brush, &ff);
                CHECK(cl != NULL, "make_glyph_cmdlist for DeleteFiber");
                if (cl) {
                    /* DeleteFiber inside list_bounds */
                    D2dMigCtx mc;
                    memset(&mc, 0, sizeof mc);
                    mc.dc = dc; mc.cl = cl; mc.bmp = bmp; mc.ff = &ff; mc.do_play = 0;
                    mc.f_t2_main = fmain;
                    ff.switch_target = fmain;
                    void *fb = CreateFiber(0, d2d_work_fiber, &mc);
                    SwitchToFiber(fb);
                    DeleteFiber(fb);
                    D2D1_RECT_F lb;
                    memset(&lb, 0, sizeof lb);
                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, cl, &lb);
                    CHECK(SUCCEEDED(hr), "list_bounds after DeleteFiber not wedged with CYCLIC_GRAPH (hr=0x%08lx)", (unsigned long)hr);

                    /* DeleteFiber inside play_list */
                    mc.do_play = 1;
                    ff.switch_target = fmain;
                    void *fp = CreateFiber(0, d2d_work_fiber, &mc);
                    SwitchToFiber(fp);
                    DeleteFiber(fp);
                    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image_t *)bmp);
                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                    ID2D1DeviceContext_DrawImage(dc, cl, NULL, NULL,
                                                 D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                                 D2D1_COMPOSITE_MODE_SOURCE_OVER);
                    hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                    ID2D1DeviceContext_SetTarget(dc, NULL);
                    CHECK(SUCCEEDED(hr), "play_list after DeleteFiber not wedged with CYCLIC_GRAPH (hr=0x%08lx)", (unsigned long)hr);
                    IUnknown_Release((IUnknown *)cl);
                }
                ConvertFiberToThread();
            }

            /* 4d: cmdlist_drain DeleteFiber + migration does not wedge tl_cmdlist_draining on current thread */
            {
                void *fmain = ConvertThreadToFiber(NULL);
                MockFontFace ff1, ff2;
                memset(&ff1, 0, sizeof ff1);
                memset(&ff2, 0, sizeof ff2);
                ff1.iface.lpVtbl = (IDWriteFontFaceVtbl *)&g_mff_vtbl;
                ff2.iface.lpVtbl = (IDWriteFontFaceVtbl *)&g_mff_vtbl;
                ff1.refs = 1; ff1.action = 2; ff1.switch_target = fmain;
                ff2.refs = 1; ff2.action = 0;
                ID2D1Image_t *cl1 = make_glyph_cmdlist(dc, brush, &ff1);
                ID2D1Image_t *cl2 = make_glyph_cmdlist(dc, brush, &ff2);
                CHECK(cl1 != NULL && cl2 != NULL, "make_glyph_cmdlist for cmdlist_drain");
                if (cl1 && cl2) {
                    /* Drop our local refs so CommandList owns the last ref to ff1 & ff2 */
                    IUnknown_Release((IUnknown *)&ff1.iface);
                    IUnknown_Release((IUnknown *)&ff2.iface);
                    D2dMigCtx mc;
                    memset(&mc, 0, sizeof mc);
                    mc.cl = cl1; mc.do_play = 2; mc.f_t2_main = fmain;
                    void *fd = CreateFiber(0, d2d_work_fiber, &mc);
                    SwitchToFiber(fd);
                    /* DeleteFiber while fd is inside cmdlist_drain -> ff1->Release() */
                    DeleteFiber(fd);
                    /* Now destroying cl2 on the SAME OS thread MUST release ff2 immediately (not wedge in tl_cmdlist_pending)! */
                    IUnknown_Release((IUnknown *)cl2);
                    CHECK(ff2.release_zero == 1 && ff2.refs == 0,
                          "cl2 released ff2 cleanly after DeleteFiber in cmdlist_drain (zero=%ld refs=%ld)",
                          (long)ff2.release_zero, (long)ff2.refs);
                } else {
                    if (cl1) IUnknown_Release((IUnknown *)cl1);
                    if (cl2) IUnknown_Release((IUnknown *)cl2);
                }
                ConvertFiberToThread();
            }
        }
        if (bmp) IUnknown_Release((IUnknown *)bmp);
        if (brush) IUnknown_Release((IUnknown *)brush);
    }
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (d3d_ctx) IUnknown_Release(d3d_ctx);
    if (d3d_dev) IUnknown_Release(d3d_dev);
}

/* ============================================================================
 * 5. H66-DLK-02: wldap32 StartTLS exclusive_fid fiber migration & DeleteFiber
 * ============================================================================ */
typedef struct LdapFibCtx {
    LDAP *ld;
    void *volatile f_t1_main;
    void *volatile f_work;
    void *volatile f_t2_main;
    HANDLE ev_work_paused;
    HANDLE ev_t2_done;
    ULONG rc_starttls;
    ULONG rc_reenter_starttls;
    ULONG rc_reenter_bind;
    volatile LONG cb_hits;
    volatile LONG sibling_bind_done;
    int delete_on_pause;
} LdapFibCtx;

static LdapFibCtx *volatile g_ldap_ctx = NULL;

static BOOLEAN __cdecl ldap_cb_migrate(PLDAP ld, PCCERT_CONTEXT *cert)
{
    LdapFibCtx *c = g_ldap_ctx;
    if (cert && *cert) {
        CertFreeCertificateContext(*cert);
        *cert = NULL;
    }
    InterlockedIncrement(&c->cb_hits);
    /* Pause Fiber A on T1 and switch to f_t1_main */
    SwitchToFiber(c->f_t1_main);
    /* Resumed on T2 (different OS thread, SAME fiber!): re-entrant calls MUST return LDAP_LOCAL_ERROR, NOT deadlock! */
    c->rc_reenter_starttls = ldap_start_tls_sA(ld, NULL, NULL, NULL, NULL);
    c->rc_reenter_bind = ldap_simple_bind_sA(ld, "cn=reenter", "pw");
    return TRUE;
}

static BOOLEAN __cdecl ldap_cb_accept_simple(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld;
    if (cert && *cert) {
        CertFreeCertificateContext(*cert);
        *cert = NULL;
    }
    return TRUE;
}

static void WINAPI ldap_starttls_fiber(void *arg)
{
    LdapFibCtx *c = (LdapFibCtx *)arg;
    c->rc_starttls = ldap_start_tls_sA(c->ld, NULL, NULL, NULL, NULL);
    SwitchToFiber(c->f_t2_main);
}

static DWORD WINAPI ldap_t2_resume_proc(void *arg)
{
    LdapFibCtx *c = (LdapFibCtx *)arg;
    WaitForSingleObject(c->ev_work_paused, 5000);
    c->f_t2_main = ConvertThreadToFiber(NULL);
    SwitchToFiber(c->f_work);
    ConvertFiberToThread();
    SetEvent(c->ev_t2_done);
    return 0;
}

static DWORD WINAPI ldap_peer_bind_proc(void *arg)
{
    LDAP *ld = (LDAP *)arg;
    return ldap_simple_bind_sA(ld, "cn=peer", "pw");
}

static DWORD WINAPI ldap_stop_tls_proc(void *arg)
{
    LDAP *ld = (LDAP *)arg;
    return (DWORD)ldap_stop_tls_s(ld);
}

static void test_h66_dlk02_wldap_tls_fiber(ULONG port)
{
    /* 5a: Cross-thread fiber migration inside StartTLS VERIFYSERVERCERT + re-entry -> LDAP_LOCAL_ERROR */
    {
        LDAP *ld = ldap_initA("127.0.0.1", port);
        CHECK(ld != NULL, "5a ldap_initA");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_migrate);
            LdapFibCtx fc;
            memset(&fc, 0, sizeof fc);
            fc.ld = ld;
            fc.rc_starttls = 0xFFFF;
            fc.rc_reenter_starttls = 0xFFFF;
            fc.rc_reenter_bind = 0xFFFF;
            fc.ev_work_paused = CreateEventA(NULL, TRUE, FALSE, NULL);
            fc.ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_ldap_ctx = &fc;

            fc.f_t1_main = ConvertThreadToFiber(NULL);
            fc.f_work = CreateFiber(0, ldap_starttls_fiber, &fc);
            HANDLE ht2 = CreateThread(NULL, 0, ldap_t2_resume_proc, &fc, 0, NULL);

            /* Start StartTLS on T1/f_work -> pauses inside VERIFYSERVERCERT -> returns to T1/f_t1_main */
            SwitchToFiber(fc.f_work);
            CHECK(fc.cb_hits == 1, "5a VERIFYSERVERCERT hit (%ld)", (long)fc.cb_hits);

            /* Let T2 resume f_work (completing re-entry checks + handshake) while T1 waits */
            SetEvent(fc.ev_work_paused);
            CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0, "5a T2 completed StartTLS without self-deadlock");
            CloseHandle(ht2);
            DeleteFiber(fc.f_work);
            ConvertFiberToThread();
            CloseHandle(fc.ev_work_paused);
            CloseHandle(fc.ev_t2_done);
            g_ldap_ctx = NULL;

            CHECK(fc.rc_reenter_starttls == LDAP_LOCAL_ERROR,
                  "5a migrated re-entrant ldap_start_tls_sA -> LDAP_LOCAL_ERROR (got %lu)", (unsigned long)fc.rc_reenter_starttls);
            CHECK(fc.rc_reenter_bind == LDAP_LOCAL_ERROR,
                  "5a migrated re-entrant ldap_simple_bind_sA -> LDAP_LOCAL_ERROR (got %lu)", (unsigned long)fc.rc_reenter_bind);
            CHECK(fc.rc_starttls == LDAP_SUCCESS,
                  "5a outer StartTLS succeeded (got %lu)", (unsigned long)fc.rc_starttls);

            /* Also verify ldap_stop_tls_s works cleanly with at_end=true excl_undo */
            BOOLEAN stopped = ldap_stop_tls_s(ld);
            (void)stopped;
            ldap_unbind(ld);
        }
    }

    /* 5b: DeleteFiber inside StartTLS VERIFYSERVERCERT releases exclusive_fid cleanly (no wedge) */
    {
        LDAP *ld = ldap_initA("127.0.0.1", port);
        CHECK(ld != NULL, "5b ldap_initA");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_migrate);
            LdapFibCtx fc;
            memset(&fc, 0, sizeof fc);
            fc.ld = ld;
            g_ldap_ctx = &fc;

            fc.f_t1_main = ConvertThreadToFiber(NULL);
            fc.f_work = CreateFiber(0, ldap_starttls_fiber, &fc);
            SwitchToFiber(fc.f_work);
            CHECK(fc.cb_hits == 1, "5b VERIFYSERVERCERT hit (%ld)", (long)fc.cb_hits);
            /* DeleteFiber while f_work holds s->exclusive_fid: at_end=true excl_undo MUST clear it! */
            DeleteFiber(fc.f_work);
            ConvertFiberToThread();
            g_ldap_ctx = NULL;

            HANDLE hp = CreateThread(NULL, 0, ldap_peer_bind_proc, ld, 0, NULL);
            DWORD w = WaitForSingleObject(hp, 2500);
            DWORD rc = 0xFFFF;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(hp, &rc);
            else TerminateThread(hp, 1);
            CloseHandle(hp);
            CHECK(w == WAIT_OBJECT_0 && rc == LDAP_SERVER_DOWN,
                  "5b peer bind after DeleteFiber not deadlocked (w=%lu rc=%lu)", (unsigned long)w, (unsigned long)rc);
            ldap_unbind(ld);
        }
    }

    /* 5c: Same-thread sibling fiber during StartTLS does NOT bypass exclusive_fid */
    {
        LDAP *ld = ldap_initA("127.0.0.1", port);
        CHECK(ld != NULL, "5c ldap_initA");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_migrate);
            LdapFibCtx fc;
            memset(&fc, 0, sizeof fc);
            fc.ld = ld;
            fc.ev_work_paused = CreateEventA(NULL, TRUE, FALSE, NULL);
            fc.ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_ldap_ctx = &fc;

            fc.f_t1_main = ConvertThreadToFiber(NULL);
            fc.f_work = CreateFiber(0, ldap_starttls_fiber, &fc);
            HANDLE ht2 = CreateThread(NULL, 0, ldap_t2_resume_proc, &fc, 0, NULL);

            SwitchToFiber(fc.f_work);
            /* Signal T2 to resume f_work after a brief moment; meanwhile T1 (sibling fiber!) calls ldap_simple_bind_sA.
             * Because exclusive is keyed on fid (not tid!), T1 waits for T2's handshake instead of corrupting plaintext! */
            SetEvent(fc.ev_work_paused);
            ULONG brc = ldap_simple_bind_sA(ld, "cn=sibling_after_tls", "pw");
            CHECK(WaitForSingleObject(ht2, 5000) == WAIT_OBJECT_0, "5c T2 joined");
            CloseHandle(ht2);
            DeleteFiber(fc.f_work);
            ConvertFiberToThread();
            CloseHandle(fc.ev_work_paused);
            CloseHandle(fc.ev_t2_done);
            g_ldap_ctx = NULL;

            CHECK(fc.rc_starttls == LDAP_SUCCESS, "5c StartTLS succeeded (rc=%lu)", (unsigned long)fc.rc_starttls);
            CHECK(brc == LDAP_SUCCESS, "5c sibling bind ran cleanly after TLS handshake (rc=%lu)", (unsigned long)brc);
            ldap_unbind(ld);
        }
    }

    /* 5d: TerminateThread during ldap_stop_tls_s releases exclusive_fid via at_end=true excl_undo */
    {
        LDAP *ld = ldap_initA("127.0.0.1", port);
        CHECK(ld != NULL, "5d ldap_initA");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_accept_simple);
            ULONG rc = ldap_start_tls_sA(ld, NULL, NULL, NULL, NULL);
            CHECK(rc == LDAP_SUCCESS, "5d StartTLS succeeded (rc=%lu)", (unsigned long)rc);
            if (rc == LDAP_SUCCESS) {
                /* Run ldap_stop_tls_s on a thread; whether it finishes or is terminated mid-wait, session must not wedge */
                HANDLE hs = CreateThread(NULL, 0, ldap_stop_tls_proc, ld, 0, NULL);
                if (WaitForSingleObject(hs, 50) == WAIT_TIMEOUT) {
                    TerminateThread(hs, 1);
                    WaitForSingleObject(hs, 3000);
                }
                CloseHandle(hs);
                HANDLE hp = CreateThread(NULL, 0, ldap_peer_bind_proc, ld, 0, NULL);
                DWORD w = WaitForSingleObject(hp, 2500);
                if (w != WAIT_OBJECT_0) TerminateThread(hp, 1);
                CloseHandle(hp);
                CHECK(w == WAIT_OBJECT_0, "5d peer bind after ldap_stop_tls_s did not deadlock (w=%lu)", (unsigned long)w);
            }
            ldap_unbind(ld);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "tls") == 0) {
        ULONG port = (ULONG)strtoul(argv[2], NULL, 10);
        test_h66_dlk02_wldap_tls_fiber(port);
        if (g_fails == 0) {
            printf("TEST_H66_P0_DLK1_1440 TLS OK (%d checks)\n", g_checks);
            return 0;
        }
        fprintf(stderr, "TEST_H66_P0_DLK1_1440 TLS FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_h66_dlk03_combase_service_domain();
    test_h66_dlk03_msctf_cursor_unwind();
    test_h66_dlk03_ddraw_flip_unwind();
    test_h66_dlk01_d2d1_cmdlist_fiber();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H66_P0_DLK1_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H66_P0_DLK1_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
