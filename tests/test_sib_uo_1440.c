/* Regression tests for Sibling Scan Undo-Order (SIB-UO-1..SIB-UO-8):
 *   1. Class U1 (SIB-UO-1/2/3/4/5): same-frame UnwindUndo + CallRefs/tt_unwind_entry exact LIFO order
 *      - U-outer + L-inner (coremessaging DispatcherQueueImpl::perform_shutdown_on_thread:
 *        fin_undo vs srefs -> GetDeferral() must still succeed in ShutdownStarting::Release()).
 *      - L-outer + U-inner (ieframe WebBrowserImpl::start_navigate:
 *        refs holding IOleInPlaceFrame vs modeless_undo -> EnableModeless(TRUE) must run before Release()).
 *   2. Class U2 (SIB-UO-6): netprofm ConnSnapEnum::Next stack-UAF on unreported __builtin_longjmp out of AddRef.
 *   3. Class U2 (SIB-UO-7): dshow_base OutputPin::try_connect stack-UAF on unreported __builtin_longjmp
 *      out of SetOutputType (mt_local) and receiver->ReceiveConnection (mt_arg).
 *   4. Class U2 (SIB-UO-8): dshow_base InputPin::ReceiveConnection stack-UAF on unreported __builtin_longjmp
 *      out of DmoInPin::check_type -> IMediaObject::SetInputType (mt_local).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ocidl.h>
#include <oleidl.h>
#include <exdisp.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fails++; \
    } \
} while (0)

/* ==== Dual-arch SEH helper (same pattern as tests/callback_exceptions_1440.c) ==== */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
    void (*finally_fn)(struct seh_node *);
    volatile DWORD code;
};

#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) {
        if (n->finally_fn && !(r->ExceptionFlags & 0x20)) n->finally_fn(n);
        return ExceptionContinueSearch;
    }
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) {
        if (f->n->finally_fn) f->n->finally_fn(f->n);
        return ExceptionContinueSearch;
    }
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int filter_custom(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return (r->ExceptionCode & 0xFFFF0000u) == 0xE0000000u;
}

static void raise_custom(void *arg)
{
    RaiseException((DWORD)(ULONG_PTR)arg, 0, 0, NULL);
}

static __attribute__((noinline)) void smash_stack(unsigned char fill)
{
    volatile unsigned char pad[8192];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = fill;
    (void)pad[0];
}

static void *g_jb[5];

/* ============================================================================
 * Test 1a (Class U1, U-outer + L-inner): coremessaging DispatcherQueueImpl
 * perform_shutdown_on_thread() declares UnwindUndo fin_undo outer to CallRefs srefs.
 * On SEH unwind out of ShutdownStarting::Invoke, srefs must release the handler
 * BEFORE fin_undo clears starting_dispatching_, so args->GetDeferral() inside
 * ShutdownStarting::Release() must succeed (S_OK).
 * ============================================================================ */
typedef struct { INT64 value; } CmToken;

typedef struct CmDeferral CmDeferral;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CmDeferral *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CmDeferral *);
    ULONG   (WINAPI *Release)(CmDeferral *);
    HRESULT (WINAPI *GetIids)(CmDeferral *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(CmDeferral *, void **);
    HRESULT (WINAPI *GetTrustLevel)(CmDeferral *, int *);
    HRESULT (WINAPI *Complete)(CmDeferral *);
} CmDeferralVtbl;
struct CmDeferral { const CmDeferralVtbl *lpVtbl; };

typedef struct CmStartArgs CmStartArgs;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CmStartArgs *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CmStartArgs *);
    ULONG   (WINAPI *Release)(CmStartArgs *);
    HRESULT (WINAPI *GetIids)(CmStartArgs *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(CmStartArgs *, void **);
    HRESULT (WINAPI *GetTrustLevel)(CmStartArgs *, int *);
    HRESULT (WINAPI *GetDeferral)(CmStartArgs *, CmDeferral **);
} CmStartArgsVtbl;
struct CmStartArgs { const CmStartArgsVtbl *lpVtbl; };

typedef struct CmQueue CmQueue;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CmQueue *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CmQueue *);
    ULONG   (WINAPI *Release)(CmQueue *);
    HRESULT (WINAPI *GetIids)(CmQueue *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(CmQueue *, void **);
    HRESULT (WINAPI *GetTrustLevel)(CmQueue *, int *);
    HRESULT (WINAPI *CreateTimer)(CmQueue *, void **);
    HRESULT (WINAPI *TryEnqueue)(CmQueue *, void *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(CmQueue *, int, void *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(CmQueue *, void *, CmToken *);
    HRESULT (WINAPI *remove_ShutdownStarting)(CmQueue *, CmToken);
    HRESULT (WINAPI *add_ShutdownCompleted)(CmQueue *, void *, CmToken *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(CmQueue *, CmToken);
} CmQueueVtbl;
struct CmQueue { const CmQueueVtbl *lpVtbl; };

typedef struct CmCtrl CmCtrl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CmCtrl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CmCtrl *);
    ULONG   (WINAPI *Release)(CmCtrl *);
    HRESULT (WINAPI *GetIids)(CmCtrl *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(CmCtrl *, void **);
    HRESULT (WINAPI *GetTrustLevel)(CmCtrl *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(CmCtrl *, CmQueue **);
    HRESULT (WINAPI *ShutdownQueueAsync)(CmCtrl *, void **);
} CmCtrlVtbl;
struct CmCtrl { const CmCtrlVtbl *lpVtbl; };

typedef struct CmStartHandler CmStartHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CmStartHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CmStartHandler *);
    ULONG   (WINAPI *Release)(CmStartHandler *);
    HRESULT (WINAPI *Invoke)(CmStartHandler *, CmQueue *, CmStartArgs *);
} CmStartHandlerVtbl;
struct CmStartHandler {
    const CmStartHandlerVtbl *lpVtbl;
    LONG refs;
    CmToken tok;
    CmQueue *dq_ext;
    CmStartArgs *saved_args;
    int rel_zero;
    HRESULT deferral_hr;
};

static HRESULT WINAPI cm_sh_qi(CmStartHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cm_sh_addref(CmStartHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cm_sh_release(CmStartHandler *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        s->rel_zero++;
        if (s->saved_args) {
            CmDeferral *def = NULL;
            s->deferral_hr = s->saved_args->lpVtbl->GetDeferral(s->saved_args, &def);
            if (SUCCEEDED(s->deferral_hr) && def) {
                def->lpVtbl->Complete(def);
                def->lpVtbl->Release(def);
            }
            s->saved_args->lpVtbl->Release(s->saved_args);
            s->saved_args = NULL;
        }
    }
    return (ULONG)r;
}
static HRESULT WINAPI cm_sh_invoke(CmStartHandler *s, CmQueue *sender, CmStartArgs *args)
{
    s->saved_args = args;
    if (args) args->lpVtbl->AddRef(args);
    sender->lpVtbl->remove_ShutdownStarting(sender, s->tok);
    if (s->dq_ext) {
        s->dq_ext->lpVtbl->Release(s->dq_ext);
        s->dq_ext = NULL;
    }
    RaiseException(0xE0001441u, 0, 0, NULL);
    return S_OK;
}
static const CmStartHandlerVtbl k_cm_sh_vtbl = { cm_sh_qi, cm_sh_addref, cm_sh_release, cm_sh_invoke };

typedef struct CmCompHandler CmCompHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CmCompHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CmCompHandler *);
    ULONG   (WINAPI *Release)(CmCompHandler *);
    HRESULT (WINAPI *Invoke)(CmCompHandler *, CmQueue *, IUnknown *);
} CmCompHandlerVtbl;
struct CmCompHandler {
    const CmCompHandlerVtbl *lpVtbl;
    LONG refs;
    int called;
};
static HRESULT WINAPI cm_ch_qi(CmCompHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cm_ch_addref(CmCompHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cm_ch_release(CmCompHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cm_ch_invoke(CmCompHandler *s, CmQueue *q, IUnknown *a) { (void)q; (void)a; s->called++; return S_OK; }
static const CmCompHandlerVtbl k_cm_ch_vtbl = { cm_ch_qi, cm_ch_addref, cm_ch_release, cm_ch_invoke };

static void call_cm_ctrl_release(void *p)
{
    CmCtrl *ctrl = (CmCtrl *)p;
    ctrl->lpVtbl->Release(ctrl);
}

static void test_u1_coremessaging(void)
{
    HMODULE hcm = LoadLibraryW(L"coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    typedef HRESULT (WINAPI *create_cur_fn)(CmCtrl **);
    create_cur_fn pCreateCur = (create_cur_fn)(void *)GetProcAddress(hcm, "CreateDispatcherQueueForCurrentThread");
    CHECK(pCreateCur != NULL, "GetProcAddress CreateDispatcherQueueForCurrentThread");
    if (!pCreateCur) return;

    CmCtrl *ctrl = NULL;
    HRESULT hr = pCreateCur(&ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "CreateDispatcherQueueForCurrentThread");
    if (FAILED(hr) || !ctrl) return;

    CmQueue *dq = NULL;
    hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
    CHECK(SUCCEEDED(hr) && dq != NULL, "get_DispatcherQueue");
    if (FAILED(hr) || !dq) { ctrl->lpVtbl->Release(ctrl); return; }

    CmStartHandler sh = { &k_cm_sh_vtbl, 0, { 0 }, dq, NULL, 0, E_UNEXPECTED };
    CmCompHandler ch = { &k_cm_ch_vtbl, 1, 0 };
    CmToken comp_tok = { 0 };
    CHECK(SUCCEEDED(dq->lpVtbl->add_ShutdownStarting(dq, &sh, &sh.tok)), "add_ShutdownStarting");
    CHECK(SUCCEEDED(dq->lpVtbl->add_ShutdownCompleted(dq, &ch, &comp_tok)), "add_ShutdownCompleted");

    struct seh_node n = { filter_custom, NULL, 0 };
    int caught = seh_call(call_cm_ctrl_release, ctrl, &n);
    CHECK(caught == 1 && n.code == 0xE0001441u, "U1 coremessaging caught 0xE0001441");
    CHECK(sh.rel_zero == 1, "U1 coremessaging ShutdownStarting handler released");
    CHECK(sh.deferral_hr == S_OK, "U1 coremessaging srefs ran BEFORE fin_undo (GetDeferral == S_OK)");

    MSG msg;
    for (int i = 0; i < 32 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CHECK(ch.called == 1, "U1 coremessaging ShutdownCompleted still ran via fin_undo");
    CHECK(ch.refs == 1, "U1 coremessaging ShutdownCompleted handler ref balanced");
}

/* ============================================================================
 * Test 1b (Class U1, L-outer + U-inner preservation): ieframe WebBrowserImpl
 * start_navigate() declares CallRefs refs (holding IOleInPlaceFrame) outer to
 * UnwindUndo modeless_undo (calling EnableModeless(TRUE)).
 * On SEH unwind out of SetStatusText, EnableModeless(TRUE) MUST run BEFORE
 * refs calls IOleInPlaceFrame::Release().
 * ============================================================================ */
enum { EV_MODELESS_TRUE = 1, EV_FRAME_RELEASE = 2 };
static int g_wb_order[8];
static int g_wb_order_n = 0;
static int g_wb_arm = 0;
static IOleObject *g_wb_ole = NULL;

typedef struct TestIpFrame {
    const IOleInPlaceFrameVtbl *lpVtbl;
    LONG refs;
    HWND hwnd;
} TestIpFrame;

static HRESULT WINAPI ipf_qi(IOleInPlaceFrame *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleWindow) ||
        IsEqualIID(r, &IID_IOleInPlaceUIWindow) || IsEqualIID(r, &IID_IOleInPlaceFrame)) {
        *o = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ipf_addref(IOleInPlaceFrame *s) { return (ULONG)InterlockedIncrement(&((TestIpFrame *)s)->refs); }
static ULONG WINAPI ipf_release(IOleInPlaceFrame *s)
{
    if (g_wb_arm && g_wb_order_n < 8) g_wb_order[g_wb_order_n++] = EV_FRAME_RELEASE;
    return (ULONG)InterlockedDecrement(&((TestIpFrame *)s)->refs);
}
static HRESULT WINAPI ipf_getwindow(IOleInPlaceFrame *s, HWND *h) { *h = ((TestIpFrame *)s)->hwnd; return S_OK; }
static HRESULT WINAPI ipf_ctxhelp(IOleInPlaceFrame *s, BOOL b) { (void)s; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ipf_getborder(IOleInPlaceFrame *s, LPRECT r) { (void)s; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI ipf_reqborder(IOleInPlaceFrame *s, LPCBORDERWIDTHS w) { (void)s; (void)w; return S_OK; }
static HRESULT WINAPI ipf_setborder(IOleInPlaceFrame *s, LPCBORDERWIDTHS w) { (void)s; (void)w; return S_OK; }
static HRESULT WINAPI ipf_setactive(IOleInPlaceFrame *s, IOleInPlaceActiveObject *o, LPCOLESTR n) { (void)s; (void)o; (void)n; return S_OK; }
static HRESULT WINAPI ipf_insmenus(IOleInPlaceFrame *s, HMENU m, LPOLEMENUGROUPWIDTHS w) { (void)s; (void)m; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ipf_setmenu(IOleInPlaceFrame *s, HMENU m, HOLEMENU hm, HWND hw) { (void)s; (void)m; (void)hm; (void)hw; return S_OK; }
static HRESULT WINAPI ipf_remmenus(IOleInPlaceFrame *s, HMENU m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI ipf_setstatus(IOleInPlaceFrame *s, LPCOLESTR txt)
{
    (void)s; (void)txt;
    if (g_wb_arm) {
        if (g_wb_ole) {
            IOleObject *o = g_wb_ole;
            g_wb_ole = NULL;
            o->lpVtbl->SetClientSite(o, NULL);
        }
        g_wb_order_n = 0;
        RaiseException(0xE0001442u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI ipf_modeless(IOleInPlaceFrame *s, BOOL fEnable)
{
    (void)s;
    if (g_wb_arm && fEnable && g_wb_order_n < 8) g_wb_order[g_wb_order_n++] = EV_MODELESS_TRUE;
    return S_OK;
}
static HRESULT WINAPI ipf_transaccel(IOleInPlaceFrame *s, LPMSG m, WORD id) { (void)s; (void)m; (void)id; return S_FALSE; }

static const IOleInPlaceFrameVtbl k_ipf_vtbl = {
    ipf_qi, ipf_addref, ipf_release,
    ipf_getwindow, ipf_ctxhelp,
    ipf_getborder, ipf_reqborder, ipf_setborder, ipf_setactive,
    ipf_insmenus, ipf_setmenu, ipf_remmenus, ipf_setstatus, ipf_modeless, ipf_transaccel
};

typedef struct TestSite {
    const IOleClientSiteVtbl *cs_vtbl;
    const IOleInPlaceSiteVtbl *ips_vtbl;
    LONG refs;
    HWND hwnd;
    TestIpFrame *frame;
} TestSite;

static HRESULT WINAPI cs_qi(IOleClientSite *s, REFIID r, void **o)
{
    TestSite *ts = (TestSite *)s;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleClientSite)) {
        *o = &ts->cs_vtbl; InterlockedIncrement(&ts->refs); return S_OK;
    }
    if (IsEqualIID(r, &IID_IOleWindow) || IsEqualIID(r, &IID_IOleInPlaceSite)) {
        *o = &ts->ips_vtbl; InterlockedIncrement(&ts->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cs_addref(IOleClientSite *s) { return (ULONG)InterlockedIncrement(&((TestSite *)s)->refs); }
static ULONG WINAPI cs_release(IOleClientSite *s) { return (ULONG)InterlockedDecrement(&((TestSite *)s)->refs); }
static HRESULT WINAPI cs_save(IOleClientSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI cs_getmon(IOleClientSite *s, DWORD a, DWORD b, IMoniker **m) { (void)s; (void)a; (void)b; *m = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cs_getcont(IOleClientSite *s, IOleContainer **c) { (void)s; *c = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI cs_show(IOleClientSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI cs_onshow(IOleClientSite *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI cs_reqnew(IOleClientSite *s) { (void)s; return E_NOTIMPL; }
static const IOleClientSiteVtbl k_cs_vtbl = {
    cs_qi, cs_addref, cs_release, cs_save, cs_getmon, cs_getcont, cs_show, cs_onshow, cs_reqnew
};

static TestSite *site_from_ips(IOleInPlaceSite *s)
{
    return (TestSite *)((char *)s - offsetof(TestSite, ips_vtbl));
}
static HRESULT WINAPI ips_qi(IOleInPlaceSite *s, REFIID r, void **o) { return cs_qi((IOleClientSite *)site_from_ips(s), r, o); }
static ULONG WINAPI ips_addref(IOleInPlaceSite *s) { return cs_addref((IOleClientSite *)site_from_ips(s)); }
static ULONG WINAPI ips_release(IOleInPlaceSite *s) { return cs_release((IOleClientSite *)site_from_ips(s)); }
static HRESULT WINAPI ips_getwindow(IOleInPlaceSite *s, HWND *h) { *h = site_from_ips(s)->hwnd; return S_OK; }
static HRESULT WINAPI ips_ctxhelp(IOleInPlaceSite *s, BOOL b) { (void)s; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ips_canact(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ips_onact(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ips_onuiact(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ips_getwinctx(IOleInPlaceSite *s, IOleInPlaceFrame **ppFrame, IOleInPlaceUIWindow **ppDoc,
                                    LPRECT lprcPos, LPRECT lprcClip, LPOLEINPLACEFRAMEINFO lpInfo)
{
    TestSite *ts = site_from_ips(s);
    if (ppFrame) { *ppFrame = (IOleInPlaceFrame *)ts->frame; (*ppFrame)->lpVtbl->AddRef(*ppFrame); }
    if (ppDoc) *ppDoc = NULL;
    if (lprcPos) SetRect(lprcPos, 0, 0, 100, 100);
    if (lprcClip) SetRect(lprcClip, 0, 0, 100, 100);
    if (lpInfo) { lpInfo->cb = sizeof(*lpInfo); lpInfo->fMDIApp = FALSE; lpInfo->hwndFrame = ts->hwnd; lpInfo->haccel = NULL; lpInfo->cAccelEntries = 0; }
    return S_OK;
}
static HRESULT WINAPI ips_scroll(IOleInPlaceSite *s, SIZE sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI ips_onuideact(IOleInPlaceSite *s, BOOL u) { (void)s; (void)u; return S_OK; }
static HRESULT WINAPI ips_ondeact(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ips_discard(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ips_deactundo(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ips_poschg(IOleInPlaceSite *s, LPCRECT r) { (void)s; (void)r; return S_OK; }
static const IOleInPlaceSiteVtbl k_ips_vtbl = {
    ips_qi, ips_addref, ips_release,
    ips_getwindow, ips_ctxhelp,
    ips_canact, ips_onact, ips_onuiact, ips_getwinctx,
    ips_scroll, ips_onuideact, ips_ondeact, ips_discard, ips_deactundo, ips_poschg
};

struct wb_nav_ctx { IWebBrowser2 *wb2; BSTR url; };
static void call_wb_navigate(void *p)
{
    struct wb_nav_ctx *c = (struct wb_nav_ctx *)p;
    VARIANT empty;
    VariantInit(&empty);
    c->wb2->lpVtbl->Navigate(c->wb2, c->url, &empty, &empty, &empty, &empty);
}

static void test_u1_webbrowser_l_outer(void)
{
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
    CHECK(SUCCEEDED(hr) && ole != NULL, "CoCreateInstance CLSID_WebBrowser");
    if (FAILED(hr) || !ole) return;

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 100, 100, HWND_MESSAGE, NULL, NULL, NULL);
    TestIpFrame frame = { &k_ipf_vtbl, 1, hwnd };
    TestSite site = { &k_cs_vtbl, &k_ips_vtbl, 1, hwnd, &frame };

    hr = ole->lpVtbl->SetClientSite(ole, (IOleClientSite *)&site);
    CHECK(SUCCEEDED(hr), "WebBrowser SetClientSite");
    RECT rc = { 0, 0, 100, 100 };
    hr = ole->lpVtbl->DoVerb(ole, OLEIVERB_INPLACEACTIVATE, NULL, (IOleClientSite *)&site, 0, hwnd, &rc);
    CHECK(SUCCEEDED(hr), "WebBrowser DoVerb INPLACEACTIVATE");

    IWebBrowser2 *wb2 = NULL;
    hr = ole->lpVtbl->QueryInterface(ole, &IID_IWebBrowser2, (void **)&wb2);
    CHECK(SUCCEEDED(hr) && wb2 != NULL, "WebBrowser QI IWebBrowser2");
    if (SUCCEEDED(hr) && wb2) {
        BSTR url = SysAllocString(L"about:blank");
        g_wb_order_n = 0;
        g_wb_ole = ole;
        g_wb_arm = 1;
        struct wb_nav_ctx ctx = { wb2, url };
        struct seh_node n = { filter_custom, NULL, 0 };
        int caught = seh_call(call_wb_navigate, &ctx, &n);
        g_wb_arm = 0;
        g_wb_ole = NULL;
        SysFreeString(url);

        CHECK(caught == 1 && n.code == 0xE0001442u, "U1 WebBrowser caught 0xE0001442");
        CHECK(g_wb_order_n >= 2 && g_wb_order[0] == EV_MODELESS_TRUE && g_wb_order[1] == EV_FRAME_RELEASE,
              "U1 WebBrowser L-outer + U-inner: EnableModeless(TRUE) ran BEFORE CallRefs Release()");
        wb2->lpVtbl->Release(wb2);
    }

    ole->lpVtbl->SetClientSite(ole, NULL);
    ole->lpVtbl->Release(ole);
    if (hwnd) DestroyWindow(hwnd);
}

/* ============================================================================
 * Test 2 (Class U2, SIB-UO-6): netprofm ConnSnapEnum::Next stack-UAF on
 * unreported __builtin_longjmp out of guest IUnknown::AddRef().
 * ============================================================================ */
static const CLSID CLSID_NetworkListManager_t      = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const IID   IID_INetworkListManager_t       = { 0xdcb00000, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const IID   IID_INetworkListManagerEvents_t = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };

typedef struct NlmSink {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int jump_on_addref;
} NlmSink;

static HRESULT WINAPI nlm_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_INetworkListManagerEvents_t)) {
        *o = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI nlm_addref(IUnknown *s)
{
    NlmSink *ns = (NlmSink *)s;
    if (ns->jump_on_addref) {
        ns->jump_on_addref = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return (ULONG)InterlockedIncrement(&ns->refs);
}
static ULONG WINAPI nlm_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((NlmSink *)s)->refs); }
static const IUnknownVtbl k_nlm_vtbl = { nlm_qi, nlm_addref, nlm_release };

static __attribute__((noinline)) HRESULT call_nlm_next(IEnumConnections *ec)
{
    volatile unsigned char pad[512];
    pad[0] = 0;
    CONNECTDATA cd[2];
    ULONG got = 0;
    HRESULT hr = ec->lpVtbl->Next(ec, 1, cd, &got);
    pad[0] = 1;
    (void)pad[0];
    return hr;
}

static void test_u2_netprofm(void)
{
    IUnknown *nlm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetworkListManager_t, NULL, CLSCTX_INPROC_SERVER, &IID_INetworkListManager_t, (void **)&nlm);
    CHECK(SUCCEEDED(hr) && nlm != NULL, "CoCreateInstance NetworkListManager");
    if (FAILED(hr) || !nlm) return;

    IConnectionPointContainer *cpc = NULL;
    hr = nlm->lpVtbl->QueryInterface(nlm, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "NLM QI IConnectionPointContainer");
    if (FAILED(hr) || !cpc) { nlm->lpVtbl->Release(nlm); return; }

    IConnectionPoint *cp = NULL;
    hr = cpc->lpVtbl->FindConnectionPoint(cpc, &IID_INetworkListManagerEvents_t, &cp);
    CHECK(SUCCEEDED(hr) && cp != NULL, "NLM FindConnectionPoint");
    if (FAILED(hr) || !cp) { cpc->lpVtbl->Release(cpc); nlm->lpVtbl->Release(nlm); return; }

    NlmSink sink = { &k_nlm_vtbl, 1, 0 };
    DWORD cookie = 0;
    hr = cp->lpVtbl->Advise(cp, (IUnknown *)&sink, &cookie);
    CHECK(SUCCEEDED(hr), "NLM cp->Advise");

    IEnumConnections *ec = NULL;
    hr = cp->lpVtbl->EnumConnections(cp, &ec);
    CHECK(SUCCEEDED(hr) && ec != NULL, "NLM cp->EnumConnections");
    if (SUCCEEDED(hr) && ec) {
        sink.jump_on_addref = 1;
        if (__builtin_setjmp(g_jb) == 0) {
            call_nlm_next(ec);
            CHECK(0, "SIB-UO-6: expected __builtin_longjmp out of AddRef");
        }
        /* Overwrite ConnSnapEnum::Next's dead stack frame, then trigger SEH unwind to run stale UnwindUndo */
        smash_stack(0xCC);
        struct seh_node n = { filter_custom, NULL, 0 };
        int caught = seh_call(raise_custom, (void *)(ULONG_PTR)0xE0001443u, &n);
        CHECK(caught == 1 && n.code == 0xE0001443u, "SIB-UO-6: stale UnwindUndo survived smashed stack");

        /* EnumConnections object must still be healthy and release cleanly */
        ec->lpVtbl->Release(ec);
    }

    cp->lpVtbl->Unadvise(cp, cookie);
    CHECK(sink.refs == 1, "SIB-UO-6: NLM sink refcount balanced");
    cp->lpVtbl->Release(cp);
    cpc->lpVtbl->Release(cpc);
    nlm->lpVtbl->Release(nlm);
}

/* ============================================================================
 * Tests 3 & 4 (Class U2, SIB-UO-7 & SIB-UO-8): dshow_base
 *   - OutputPin::try_connect (&mt_local across SetOutputType, &mt_arg across ReceiveConnection)
 *   - InputPin::ReceiveConnection (&mt_local across DmoInPin::check_type -> SetInputType)
 * ============================================================================ */
static const CLSID CLSID_DMOWrapperFilter_t = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } };
static const IID   IID_IDMOWrapperFilter_t  = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2 } };
static const IID   IID_IMediaObject_t       = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const IID   IID_IBaseFilter_t        = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const IID   IID_IPin_t               = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const CLSID CLSID_TestDmo_t          = { 0x144051b0, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
static const GUID  MEDIATYPE_Test_t         = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID  FORMAT_Test_t            = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

typedef struct AmMediaType {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AmMediaType;

typedef struct DsPin DsPin;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DsPin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DsPin *);
    ULONG   (WINAPI *Release)(DsPin *);
    HRESULT (WINAPI *Connect)(DsPin *, DsPin *, const AmMediaType *);
    HRESULT (WINAPI *ReceiveConnection)(DsPin *, DsPin *, const AmMediaType *);
    HRESULT (WINAPI *Disconnect)(DsPin *);
    HRESULT (WINAPI *ConnectedTo)(DsPin *, DsPin **);
    HRESULT (WINAPI *ConnectionMediaType)(DsPin *, AmMediaType *);
    HRESULT (WINAPI *QueryPinInfo)(DsPin *, void *);
    HRESULT (WINAPI *QueryDirection)(DsPin *, int *);
    HRESULT (WINAPI *QueryId)(DsPin *, WCHAR **);
    HRESULT (WINAPI *QueryAccept)(DsPin *, const AmMediaType *);
    HRESULT (WINAPI *EnumMediaTypes)(DsPin *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(DsPin *, DsPin **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(DsPin *);
    HRESULT (WINAPI *BeginFlush)(DsPin *);
    HRESULT (WINAPI *EndFlush)(DsPin *);
    HRESULT (WINAPI *NewSegment)(DsPin *, LONGLONG, LONGLONG, double);
} DsPinVtbl;
struct DsPin { const DsPinVtbl *lpVtbl; };

typedef struct DsFilter DsFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DsFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DsFilter *);
    ULONG   (WINAPI *Release)(DsFilter *);
    HRESULT (WINAPI *GetClassID)(DsFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(DsFilter *);
    HRESULT (WINAPI *Pause)(DsFilter *);
    HRESULT (WINAPI *Run)(DsFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(DsFilter *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(DsFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(DsFilter *, void **);
    HRESULT (WINAPI *EnumPins)(DsFilter *, void **);
    HRESULT (WINAPI *FindPin)(DsFilter *, const WCHAR *, DsPin **);
} DsFilterVtbl;
struct DsFilter { const DsFilterVtbl *lpVtbl; };

typedef struct DsDmoWrap DsDmoWrap;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DsDmoWrap *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DsDmoWrap *);
    ULONG   (WINAPI *Release)(DsDmoWrap *);
    HRESULT (WINAPI *Init)(DsDmoWrap *, REFCLSID, REFCLSID);
} DsDmoWrapVtbl;
struct DsDmoWrap { const DsDmoWrapVtbl *lpVtbl; };

typedef struct TestDmo TestDmo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestDmo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestDmo *);
    ULONG   (WINAPI *Release)(TestDmo *);
    HRESULT (WINAPI *GetStreamCount)(TestDmo *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(TestDmo *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(TestDmo *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(TestDmo *, DWORD, DWORD, AmMediaType *);
    HRESULT (WINAPI *GetOutputType)(TestDmo *, DWORD, DWORD, AmMediaType *);
    HRESULT (WINAPI *SetInputType)(TestDmo *, DWORD, const AmMediaType *, DWORD);
    HRESULT (WINAPI *SetOutputType)(TestDmo *, DWORD, const AmMediaType *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(TestDmo *, DWORD, AmMediaType *);
    HRESULT (WINAPI *GetOutputCurrentType)(TestDmo *, DWORD, AmMediaType *);
    HRESULT (WINAPI *GetInputSizeInfo)(TestDmo *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(TestDmo *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(TestDmo *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(TestDmo *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(TestDmo *);
    HRESULT (WINAPI *Discontinuity)(TestDmo *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(TestDmo *);
    HRESULT (WINAPI *FreeStreamingResources)(TestDmo *);
    HRESULT (WINAPI *GetInputStatus)(TestDmo *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(TestDmo *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(TestDmo *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(TestDmo *, LONG);
} TestDmoVtbl;
struct TestDmo {
    const TestDmoVtbl *lpVtbl;
    LONG refs;
};

static volatile int g_dmo_jump_out = 0;
static volatile int g_dmo_jump_in = 0;

static HRESULT WINAPI dmo_qi(TestDmo *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaObject_t)) {
        *o = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmo_addref(TestDmo *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dmo_release(TestDmo *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dmo_getsc(TestDmo *s, DWORD *ni, DWORD *no) { (void)s; *ni = 1; *no = 1; return S_OK; }
static HRESULT WINAPI dmo_info(TestDmo *s, DWORD i, DWORD *f) { (void)s; (void)i; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_gettype(TestDmo *s, DWORD i, DWORD t, AmMediaType *m) { (void)s; (void)i; (void)t; (void)m; return E_FAIL; }
static HRESULT WINAPI dmo_setin(TestDmo *s, DWORD i, const AmMediaType *m, DWORD f)
{
    (void)s; (void)i; (void)m; (void)f;
    if (g_dmo_jump_in) {
        g_dmo_jump_in = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return S_OK;
}
static HRESULT WINAPI dmo_setout(TestDmo *s, DWORD i, const AmMediaType *m, DWORD f)
{
    (void)s; (void)i; (void)m; (void)f;
    if (g_dmo_jump_out) {
        g_dmo_jump_out = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return S_OK;
}
static HRESULT WINAPI dmo_getcur(TestDmo *s, DWORD i, AmMediaType *m) { (void)s; (void)i; (void)m; return E_FAIL; }
static HRESULT WINAPI dmo_insz(TestDmo *s, DWORD i, DWORD *a, DWORD *b, DWORD *c) { (void)s; (void)i; *a = 64; *b = 0; *c = 1; return S_OK; }
static HRESULT WINAPI dmo_outsz(TestDmo *s, DWORD i, DWORD *a, DWORD *b) { (void)s; (void)i; *a = 64; *b = 1; return S_OK; }
static HRESULT WINAPI dmo_getlat(TestDmo *s, DWORD i, LONGLONG *l) { (void)s; (void)i; *l = 0; return S_OK; }
static HRESULT WINAPI dmo_setlat(TestDmo *s, DWORD i, LONGLONG l) { (void)s; (void)i; (void)l; return S_OK; }
static HRESULT WINAPI dmo_void(TestDmo *s) { (void)s; return S_OK; }
static HRESULT WINAPI dmo_disc(TestDmo *s, DWORD i) { (void)s; (void)i; return S_OK; }
static HRESULT WINAPI dmo_instat(TestDmo *s, DWORD i, DWORD *f) { (void)s; (void)i; *f = 0; return S_OK; }
static HRESULT WINAPI dmo_procin(TestDmo *s, DWORD i, void *b, DWORD f, LONGLONG t, LONGLONG l) { (void)s; (void)i; (void)b; (void)f; (void)t; (void)l; return S_OK; }
static HRESULT WINAPI dmo_procout(TestDmo *s, DWORD f, DWORD c, void *b, DWORD *st) { (void)s; (void)f; (void)c; (void)b; *st = 0; return S_OK; }
static HRESULT WINAPI dmo_lock(TestDmo *s, LONG l) { (void)s; (void)l; return S_OK; }

static const TestDmoVtbl k_dmo_vtbl = {
    dmo_qi, dmo_addref, dmo_release,
    dmo_getsc, dmo_info, dmo_info, dmo_gettype, dmo_gettype,
    dmo_setin, dmo_setout, dmo_getcur, dmo_getcur,
    dmo_insz, dmo_outsz, dmo_getlat, dmo_setlat,
    dmo_void, dmo_disc, dmo_void, dmo_void, dmo_instat, dmo_procin, dmo_procout, dmo_lock
};
static TestDmo g_dmo = { &k_dmo_vtbl, 1 };

typedef struct DmoCF {
    const IClassFactoryVtbl *lpVtbl;
    LONG refs;
} DmoCF;
static HRESULT WINAPI dcf_qi(IClassFactory *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) {
        *o = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcf_addref(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((DmoCF *)s)->refs); }
static ULONG WINAPI dcf_release(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((DmoCF *)s)->refs); }
static HRESULT WINAPI dcf_create(IClassFactory *s, IUnknown *outer, REFIID r, void **o)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return dmo_qi(&g_dmo, r, o);
}
static HRESULT WINAPI dcf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const IClassFactoryVtbl k_dcf_vtbl = { dcf_qi, dcf_addref, dcf_release, dcf_create, dcf_lock };

/* Counted IUnknown placed in AM_MEDIA_TYPE::pUnk to verify mt_free runs cleanly without UAF */
typedef struct MtUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG releases;
} MtUnk;
static HRESULT WINAPI mtu_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mtu_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MtUnk *)s)->refs); }
static ULONG WINAPI mtu_release(IUnknown *s)
{
    InterlockedIncrement(&((MtUnk *)s)->releases);
    return (ULONG)InterlockedDecrement(&((MtUnk *)s)->refs);
}
static const IUnknownVtbl k_mtu_vtbl = { mtu_qi, mtu_addref, mtu_release };

/* Fake guest IPin for both OutputPin::Connect receiver and InputPin::ReceiveConnection connector */
typedef struct FakePin {
    const DsPinVtbl *lpVtbl;
    LONG refs;
    int dir; /* 0 = PINDIR_INPUT, 1 = PINDIR_OUTPUT */
    int jump_on_rc;
} FakePin;
static HRESULT WINAPI fp_qi(DsPin *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin_t)) {
        *o = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fp_addref(DsPin *s) { return (ULONG)InterlockedIncrement(&((FakePin *)s)->refs); }
static ULONG WINAPI fp_release(DsPin *s) { return (ULONG)InterlockedDecrement(&((FakePin *)s)->refs); }
static HRESULT WINAPI fp_connect(DsPin *s, DsPin *r, const AmMediaType *m) { (void)s; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fp_rc(DsPin *s, DsPin *c, const AmMediaType *m)
{
    (void)c; (void)m;
    FakePin *fp = (FakePin *)s;
    if (fp->jump_on_rc) {
        fp->jump_on_rc = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return E_FAIL;
}
static HRESULT WINAPI fp_disc(DsPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_connto(DsPin *s, DsPin **p) { (void)s; *p = NULL; return E_FAIL; }
static HRESULT WINAPI fp_cmt(DsPin *s, AmMediaType *m) { (void)s; (void)m; return E_FAIL; }
static HRESULT WINAPI fp_qinfo(DsPin *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fp_qdir(DsPin *s, int *d) { *d = ((FakePin *)s)->dir; return S_OK; }
static HRESULT WINAPI fp_qid(DsPin *s, WCHAR **id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qacc(DsPin *s, const AmMediaType *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI fp_enum(DsPin *s, void **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qic(DsPin *s, DsPin **p, ULONG *n) { (void)s; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fp_eos(DsPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_bf(DsPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ef(DsPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ns(DsPin *s, LONGLONG a, LONGLONG b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static const DsPinVtbl k_fp_vtbl = {
    fp_qi, fp_addref, fp_release,
    fp_connect, fp_rc, fp_disc, fp_connto, fp_cmt, fp_qinfo, fp_qdir,
    fp_qid, fp_qacc, fp_enum, fp_qic, fp_eos, fp_bf, fp_ef, fp_ns
};

static __attribute__((noinline)) HRESULT call_out_connect(DsPin *out_pin, DsPin *recv_pin, const AmMediaType *mt)
{
    volatile unsigned char pad[512];
    pad[0] = 0;
    HRESULT hr = out_pin->lpVtbl->Connect(out_pin, recv_pin, mt);
    pad[0] = 1;
    (void)pad[0];
    return hr;
}

static __attribute__((noinline)) HRESULT call_in_rc(DsPin *in_pin, DsPin *conn_pin, const AmMediaType *mt)
{
    volatile unsigned char pad[512];
    pad[0] = 0;
    HRESULT hr = in_pin->lpVtbl->ReceiveConnection(in_pin, conn_pin, mt);
    pad[0] = 1;
    (void)pad[0];
    return hr;
}

static void test_u2_dshow(void)
{
    DmoCF cf = { &k_dcf_vtbl, 1 };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_TestDmo_t, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject TestDmo");
    if (FAILED(hr)) return;

    DsDmoWrap *wrap = NULL;
    hr = CoCreateInstance(&CLSID_DMOWrapperFilter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDMOWrapperFilter_t, (void **)&wrap);
    CHECK(SUCCEEDED(hr) && wrap != NULL, "CoCreateInstance DMOWrapperFilter");
    if (FAILED(hr) || !wrap) { CoRevokeClassObject(reg); return; }

    hr = wrap->lpVtbl->Init(wrap, &CLSID_TestDmo_t, &GUID_NULL);
    CHECK(SUCCEEDED(hr), "IDMOWrapperFilter::Init");

    DsFilter *flt = NULL;
    hr = wrap->lpVtbl->QueryInterface(wrap, &IID_IBaseFilter_t, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "DMOWrapperFilter QI IBaseFilter");

    DsPin *out_pin = NULL, *in_pin = NULL;
    if (SUCCEEDED(hr) && flt) {
        CHECK(SUCCEEDED(flt->lpVtbl->FindPin(flt, L"out0", &out_pin)) && out_pin != NULL, "FindPin out0");
        CHECK(SUCCEEDED(flt->lpVtbl->FindPin(flt, L"in0", &in_pin)) && in_pin != NULL, "FindPin in0");
    }

    BYTE fmt_buf[16];
    memset(fmt_buf, 0x5A, sizeof(fmt_buf));
    MtUnk mt_unk = { &k_mtu_vtbl, 1, 0 };
    AmMediaType mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Test_t;
    mt.formattype = FORMAT_Test_t;
    mt.cbFormat = sizeof(fmt_buf);
    mt.pbFormat = fmt_buf;
    mt.pUnk = (IUnknown *)&mt_unk;

    /* SIB-UO-7a: OutputPin::try_connect &mt_local jump out of DmoOutPin::check_type -> SetOutputType */
    if (out_pin) {
        FakePin fake_in = { &k_fp_vtbl, 1, 0 /* PINDIR_INPUT */, 0 };
        mt_unk.releases = 0;
        g_dmo_jump_out = 1;
        if (__builtin_setjmp(g_jb) == 0) {
            call_out_connect(out_pin, (DsPin *)&fake_in, &mt);
            CHECK(0, "SIB-UO-7a: expected __builtin_longjmp out of SetOutputType");
        }
        smash_stack(0xCC);
        struct seh_node n = { filter_custom, NULL, 0 };
        int caught = seh_call(raise_custom, (void *)(ULONG_PTR)0xE0001444u, &n);
        CHECK(caught == 1 && n.code == 0xE0001444u, "SIB-UO-7a: mt_local unwind survived smashed stack");
        CHECK(mt_unk.refs == 1 && mt_unk.releases >= 1, "SIB-UO-7a: mt_local pUnk released cleanly");
        CHECK(fake_in.refs == 1, "SIB-UO-7a: fake_in refcount balanced");

        /* SIB-UO-7b: OutputPin::try_connect &mt_arg jump out of receiver->ReceiveConnection */
        mt_unk.releases = 0;
        fake_in.jump_on_rc = 1;
        if (__builtin_setjmp(g_jb) == 0) {
            call_out_connect(out_pin, (DsPin *)&fake_in, &mt);
            CHECK(0, "SIB-UO-7b: expected __builtin_longjmp out of ReceiveConnection");
        }
        smash_stack(0xCC);
        n.code = 0;
        caught = seh_call(raise_custom, (void *)(ULONG_PTR)0xE0001445u, &n);
        CHECK(caught == 1 && n.code == 0xE0001445u, "SIB-UO-7b: mt_arg unwind survived smashed stack");
        CHECK(mt_unk.refs == 1 && mt_unk.releases >= 2, "SIB-UO-7b: mt_arg + mt_ pUnk released cleanly");
        CHECK(fake_in.refs == 1, "SIB-UO-7b: fake_in refcount balanced");
        DsPin *peer = NULL;
        CHECK(FAILED(out_pin->lpVtbl->ConnectedTo(out_pin, &peer)) && peer == NULL, "SIB-UO-7b: out_pin disconnected after unwind");
        out_pin->lpVtbl->Release(out_pin);
    }

    /* SIB-UO-8: InputPin::ReceiveConnection &mt_local jump out of DmoInPin::check_type -> SetInputType */
    if (in_pin) {
        FakePin fake_out = { &k_fp_vtbl, 1, 1 /* PINDIR_OUTPUT */, 0 };
        mt_unk.releases = 0;
        g_dmo_jump_in = 1;
        if (__builtin_setjmp(g_jb) == 0) {
            call_in_rc(in_pin, (DsPin *)&fake_out, &mt);
            CHECK(0, "SIB-UO-8: expected __builtin_longjmp out of SetInputType");
        }
        smash_stack(0xCC);
        struct seh_node n = { filter_custom, NULL, 0 };
        int caught = seh_call(raise_custom, (void *)(ULONG_PTR)0xE0001446u, &n);
        CHECK(caught == 1 && n.code == 0xE0001446u, "SIB-UO-8: mt_local unwind survived smashed stack");
        CHECK(mt_unk.refs == 1 && mt_unk.releases >= 1, "SIB-UO-8: mt_local pUnk released cleanly");
        CHECK(fake_out.refs == 1, "SIB-UO-8: fake_out refcount balanced");
        DsPin *peer = NULL;
        CHECK(FAILED(in_pin->lpVtbl->ConnectedTo(in_pin, &peer)) && peer == NULL, "SIB-UO-8: in_pin unlocked & disconnected after unwind");
        in_pin->lpVtbl->Release(in_pin);
    }

    if (flt) flt->lpVtbl->Release(flt);
    wrap->lpVtbl->Release(wrap);
    CoRevokeClassObject(reg);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    if (!only || strcmp(only, "u1") == 0) {
        test_u1_coremessaging();
        test_u1_webbrowser_l_outer();
    }
    if (!only || strcmp(only, "nlm") == 0) test_u2_netprofm();
    if (!only || strcmp(only, "dshow") == 0) test_u2_dshow();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_SIB_UO_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_UO_1440 OK\n");
    return 0;
}
