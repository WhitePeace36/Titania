/*
 * Regression tests for Hunt-12 Wave 2C (UI Automation):
 *   H12G-8:  uia_win_event_proc() must guard thread-local in_hook, subs refs, and
 *            COM provider refs with tt::UnwindUndo so guest SEH unwinds never
 *            permanently disable WinEvent delivery or leak subscriptions/providers.
 *   H12G-12: UiaHwndHostProvider::QueryInterface must use tt_refiid_ptr(iid);
 *            all guest COM call sites in src/uiautomation.cpp must probe exact
 *            vtable slots via tt_probe_com_slots + tt::AppCall + tt::com_release_safe
 *            (while remaining compatible with sparse C mocks).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
static LONG g_pass = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnVoid)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutPtr)(void *, void **);

static HRESULT com_qi(void *o, const GUID *iid, void **out) { return VT(o, 0, FnQI)(o, iid, out); }
static ULONG   com_rel(void *o) { return VT(o, 2, FnRelease)(o); }

/* ---- GUIDs ---- */
static const GUID kIID_IUnknown   = { 0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IOleWindow = { 0x00000114,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IAccessible = { 0x618736e0,0x3c3d,0x11cf,{0x81,0x0c,0x00,0xaa,0x00,0x38,0x9b,0x71} };

static const GUID kCLSID_CUIAutomation8 = { 0xe22ad333,0xb25f,0x460c,{0x83,0xd0,0x05,0x81,0x10,0x73,0x95,0xc9} };
static const GUID kIID_IUIAutomation    = { 0x30cbe57d,0xd9d0,0x452a,{0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee} };
static const GUID kIID_IUIAutomationElement3 = { 0x8471df34,0xaee0,0x4a01,{0xa7,0xde,0x7d,0xb9,0xaf,0x12,0xc2,0x96} };
static const GUID kIID_IUIAutomationElement7 = { 0x204e8572,0xcfc3,0x4c11,{0xb0,0xc8,0x7d,0xa7,0x42,0x07,0x50,0xb7} };
static const GUID kIID_IUIAutomationCondition = { 0x352ffba8,0x0973,0x437c,{0xa6,0x1f,0xf6,0x4c,0xaf,0xd8,0x1d,0xf9} };
static const GUID kIID_IUIAutomationBoolCondition = { 0x1b4e1f2e,0x75eb,0x4d0b,{0x89,0x52,0x5a,0x69,0x98,0x8e,0x23,0x07} };

static const GUID kIID_IRawElementProviderSimple       = { 0xd6dd68d1,0x86fd,0x4332,{0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c} };
static const GUID kIID_IRawElementProviderSimple2      = { 0xa0a839a9,0x8da1,0x4a82,{0x80,0x6a,0x8e,0x0d,0x44,0xe7,0x9f,0x56} };
static const GUID kIID_IRawElementProviderSimple3      = { 0xfcf5d820,0xd7ec,0x4613,{0xbd,0xf6,0x42,0xa8,0x4c,0xe7,0xda,0xaf} };
static const GUID kIID_IRawElementProviderFragment     = { 0xf7063da8,0x8359,0x439c,{0x92,0x97,0xbb,0xc5,0x29,0x9a,0x7d,0x87} };
static const GUID kIID_IRawElementProviderFragmentRoot = { 0x620ce2a5,0xab8f,0x40a9,{0x86,0xcb,0xde,0x3c,0x75,0x59,0x9b,0x58} };
static const GUID kIID_IProxyProviderWinEventHandler   = { 0x89592ad4,0xf4e0,0x43d5,{0xa3,0xb6,0xba,0xd7,0xe1,0x11,0xb4,0x35} };

#define UIA_E_NOTSUPPORTED_ ((HRESULT)0x80040204)

/* ---- Dynamic uiautomationcore.dll APIs ---- */
typedef LRESULT (WINAPI *FnUiaReturnRawElementProvider)(HWND, WPARAM, LPARAM, void *);
typedef HRESULT (WINAPI *FnUiaHostProviderFromHwnd)(HWND, void **);
typedef HRESULT (WINAPI *FnUiaProviderFromIAccessible)(void *, LONG, DWORD, void **);
typedef HRESULT (WINAPI *FnUiaNodeFromProvider)(void *, void **);
typedef BOOL    (WINAPI *FnUiaNodeRelease)(void *);
typedef HRESULT (WINAPI *FnUiaDisconnectProvider)(void *);
typedef HRESULT (WINAPI *FnUiaGetRuntimeId)(void *, SAFEARRAY **);
typedef HRESULT (WINAPI *FnUiaGetPropertyValue)(void *, int, VARIANT *);
typedef HRESULT (WINAPI *FnUiaGetPatternProvider)(void *, int, void **);
typedef HRESULT (WINAPI *FnUiaSetFocus)(void *);
typedef SAFEARRAY *(WINAPI *FnUiaProviderCallback)(HWND, int);
typedef void    (WINAPI *FnUiaRegisterProviderCallback)(FnUiaProviderCallback);
typedef HRESULT (WINAPI *FnUiaRaiseAutomationEvent)(void *, int);
typedef void    (WINAPI *FnIgnoreLeaks)(void);
typedef BOOL    (WINAPI *FnPostTestCheckForLeaks)(void);

static FnUiaReturnRawElementProvider pUiaReturnRawElementProvider;
static FnUiaHostProviderFromHwnd pUiaHostProviderFromHwnd;
static FnUiaProviderFromIAccessible pUiaProviderFromIAccessible;
static FnUiaNodeFromProvider pUiaNodeFromProvider;
static FnUiaNodeRelease pUiaNodeRelease;
static FnUiaDisconnectProvider pUiaDisconnectProvider;
static FnUiaGetRuntimeId pUiaGetRuntimeId;
static FnUiaGetPropertyValue pUiaGetPropertyValue;
static FnUiaGetPatternProvider pUiaGetPatternProvider;
static FnUiaSetFocus pUiaSetFocus;
static FnUiaRegisterProviderCallback pUiaRegisterProviderCallback;
static FnUiaRaiseAutomationEvent pUiaRaiseAutomationEvent;
static FnIgnoreLeaks pIgnoreLeaks;
static FnPostTestCheckForLeaks pPostTestCheckForLeaks;

/* ================================================================== H12G-8: uia_win_event_proc SEH unwind */

typedef struct { const void **vtbl; LONG refs; } MockBase;
static ULONG STDMETHODCALLTYPE base_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockBase *)s)->refs); }
static ULONG STDMETHODCALLTYPE base_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockBase *)s)->refs); }

static volatile int g_longjmp_in_getfocus = 0;
static volatile int g_longjmp_in_handler = 0;
static volatile int g_focus_events = 0;
static volatile int g_getfocus_calls = 0;
static jmp_buf g_h8_jb;

static MockBase g_h8_froot;
static MockBase g_h8_prov;

static HRESULT STDMETHODCALLTYPE h8_froot_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderFragmentRoot)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE h8_froot_from_pt(void *s, double x, double y, void **ret)
{
    (void)s; (void)x; (void)y; *ret = NULL; return S_OK;
}
static HRESULT STDMETHODCALLTYPE h8_froot_get_focus(void *s, void **ret)
{
    (void)s; *ret = NULL;
    g_getfocus_calls++;
    if (g_longjmp_in_getfocus) {
        g_longjmp_in_getfocus = 0;
        longjmp(g_h8_jb, 108);
    }
    return S_OK;
}
static const void *g_h8_froot_vtbl[] = {
    (void *)h8_froot_qi, (void *)base_addref, (void *)base_rel,
    (void *)h8_froot_from_pt, (void *)h8_froot_get_focus
};

static HRESULT STDMETHODCALLTYPE h8_prov_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple)) {
        base_addref(s); *out = s; return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IRawElementProviderFragmentRoot)) {
        base_addref(&g_h8_froot); *out = &g_h8_froot; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE h8_prov_opts(void *s, int *ret) { (void)s; *ret = 2 /* ServerSideProvider */; return S_OK; }
static HRESULT STDMETHODCALLTYPE h8_prov_pat(void *s, int pid, void **ret) { (void)s; (void)pid; *ret = NULL; return S_OK; }
static HWND g_h8_native_hwnd = NULL;
static HRESULT STDMETHODCALLTYPE h8_prov_prop(void *s, int pid, VARIANT *ret)
{
    (void)s; VariantInit(ret);
    if (pid == 30008 /* HasKeyboardFocus */) { ret->vt = VT_BOOL; ret->boolVal = VARIANT_TRUE; }
    else if (pid == 30020 /* NativeWindowHandle */ && g_h8_native_hwnd) {
        ret->vt = VT_I4; ret->lVal = (LONG)(intptr_t)g_h8_native_hwnd;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE h8_prov_host(void *s, void **ret) { (void)s; *ret = NULL; return S_OK; }
static const void *g_h8_prov_vtbl[] = {
    (void *)h8_prov_qi, (void *)base_addref, (void *)base_rel,
    (void *)h8_prov_opts, (void *)h8_prov_pat, (void *)h8_prov_prop, (void *)h8_prov_host
};

static HRESULT STDMETHODCALLTYPE h8_fh_qi(void *s, const GUID *iid, void **out)
{
    (void)iid; base_addref(s); *out = s; return S_OK;
}
static HRESULT STDMETHODCALLTYPE h8_fh_handle(void *s, void *sender)
{
    (void)s; (void)sender;
    if (g_longjmp_in_handler) {
        g_longjmp_in_handler = 0;
        longjmp(g_h8_jb, 109);
    }
    g_focus_events++;
    return S_OK;
}
static const void *g_h8_fh_vtbl[] = {
    (void *)h8_fh_qi, (void *)base_addref, (void *)base_rel,
    (void *)h8_fh_handle
};
static MockBase g_h8_fh = { g_h8_fh_vtbl, 1 };

static void *g_wnd_provider = NULL;
static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && g_wnd_provider) {
        return pUiaReturnRawElementProvider(hwnd, wp, lp, g_wnd_provider);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump_messages(void *arg)
{
    (void)arg;
    MSG msg;
    for (int i = 0; i < 64 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void test_h12g_8_winevent_unwind(void *uia, HWND hwnd)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnAddFocus)(void *, void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *FnRemFocus)(void *, void *);

    g_h8_froot.vtbl = g_h8_froot_vtbl; g_h8_froot.refs = 1;
    g_h8_prov.vtbl  = g_h8_prov_vtbl;  g_h8_prov.refs  = 1;
    g_h8_fh.refs    = 1;
    g_wnd_provider  = &g_h8_prov;
    g_focus_events  = 0;
    g_getfocus_calls = 0;

    /* IUIAutomation::AddFocusChangedEventHandler = slot 39, RemoveFocusChangedEventHandler = slot 40 */
    HRESULT hr = VT(uia, 39, FnAddFocus)(uia, NULL, &g_h8_fh);
    CHECK(hr == S_OK, "AddFocusChangedEventHandler hr=0x%lx", (unsigned long)hr);
    CHECK(g_h8_fh.refs == 2, "handler refs after add = %ld (expected 2)", g_h8_fh.refs);

    /* 1A: longjmp unwind from IRawElementProviderFragmentRoot::GetFocus inside uia_win_event_proc */
    g_longjmp_in_getfocus = 1;
    g_longjmp_in_handler = 0;
    NotifyWinEvent(0x8005u /* EVENT_OBJECT_FOCUS */, hwnd, -4 /* OBJID_CLIENT */, 0);
    int jrc = setjmp(g_h8_jb);
    if (jrc == 0) pump_messages(NULL);
    CHECK(jrc == 108, "1A: expected longjmp 108 from GetFocus, got %d", jrc);
    CHECK(g_getfocus_calls == 1, "1A: GetFocus calls = %d", g_getfocus_calls);

    /* Subsequent WinEvent MUST still be delivered (in_hook must have been reset by UnwindUndo!) */
    NotifyWinEvent(0x8005u, hwnd, -4, 0);
    pump_messages(NULL);
    CHECK(g_focus_events == 1, "1A: focus event after GetFocus longjmp = %d (expected 1; 0 means in_hook stuck!)", g_focus_events);

    /* 1B: longjmp unwind from HandleFocusChangedEvent inside dispatch_uia_event called from uia_win_event_proc */
    g_longjmp_in_handler = 1;
    NotifyWinEvent(0x8005u, hwnd, -4, 0);
    jrc = setjmp(g_h8_jb);
    if (jrc == 0) pump_messages(NULL);
    CHECK(jrc == 109, "1B: expected longjmp 109 from handler, got %d", jrc);

    /* Subsequent WinEvent MUST still be delivered */
    NotifyWinEvent(0x8005u, hwnd, -4, 0);
    pump_messages(NULL);
    CHECK(g_focus_events == 2, "1B: focus event after handler longjmp = %d (expected 2)", g_focus_events);

    /* 1C: Removing handler & disconnecting provider must leave zero leaked refs */
    hr = VT(uia, 40, FnRemFocus)(uia, &g_h8_fh);
    CHECK(hr == S_OK, "RemoveFocusChangedEventHandler hr=0x%lx", (unsigned long)hr);
    pUiaDisconnectProvider(&g_h8_prov);
    CHECK(g_h8_fh.refs == 1, "1C: handler refcount after remove = %ld (expected 1; >1 means subs leaked!)", g_h8_fh.refs);
    CHECK(g_h8_froot.refs == 1, "1C: froot refcount after unwind = %ld (expected 1)", g_h8_froot.refs);
    CHECK(g_h8_prov.refs == 1, "1C: prov refcount after unwind = %ld (expected 1)", g_h8_prov.refs);

    g_wnd_provider = NULL;
}

/* Review-1 regression: nc_p->Release() unwinding after UiaNode creation in dispatch_uia_event
 * (and during sa_destroy in invoke_provider_callback) must not leak UiaNode or provider refs */
static volatile int g_raise_on_nc_rel_num = 0;
static volatile int g_nc_rel_seen = 0;
static MockBase g_nc_prov;
static ULONG STDMETHODCALLTYPE nc_prov_rel(void *s)
{
    LONG r = InterlockedDecrement(&((MockBase *)s)->refs);
    int n = ++g_nc_rel_seen;
    if (g_raise_on_nc_rel_num > 0 && n == g_raise_on_nc_rel_num) {
        g_raise_on_nc_rel_num = 0;
        RaiseException(0xE000120Au, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE nc_prov_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static const void *g_nc_prov_vtbl[7] = {
    (void *)nc_prov_qi, (void *)base_addref, (void *)nc_prov_rel,
    (void *)h8_prov_opts, (void *)h8_prov_pat, (void *)h8_prov_prop, (void *)h8_prov_host
};
static SAFEARRAY *WINAPI nc_provider_cb(HWND hwnd, int ptype)
{
    (void)hwnd;
    if (ptype != 2 /* ProviderType_NonClientArea */) return NULL;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
    if (!sa) return NULL;
    LONG idx = 0;
    SafeArrayPutElement(sa, &idx, &g_nc_prov);
    return sa;
}
static void call_raise_ev(void *arg)
{
    pUiaRaiseAutomationEvent(arg, 20005 /* EVT_AutomationFocusChanged */);
}

static void test_h12g_8_dispatch_nc_release_unwind(void *uia, HWND hwnd)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnAddFocus)(void *, void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *FnRemFocus)(void *, void *);

    g_nc_prov.vtbl = g_nc_prov_vtbl; g_nc_prov.refs = 1;
    g_h8_prov.vtbl = g_h8_prov_vtbl; g_h8_prov.refs = 1;
    g_h8_fh.refs   = 1;
    g_h8_native_hwnd = hwnd;

    pIgnoreLeaks();
    HRESULT hr = VT(uia, 39, FnAddFocus)(uia, NULL, &g_h8_fh);
    CHECK(hr == S_OK, "1D: AddFocusChangedEventHandler hr=0x%lx", (unsigned long)hr);

    pUiaRegisterProviderCallback(nc_provider_cb);

    /* 1D-a: 3rd Release() is dispatch_uia_event's post-UiaNode com_release_safe(nc_p) */
    g_nc_rel_seen = 0;
    g_raise_on_nc_rel_num = 3;
    struct seh_ctx sc = { 0 };
    int caught = seh_call(call_raise_ev, &g_h8_prov, &sc);
    CHECK(caught == 1 && sc.code == 0xE000120Au,
          "1D-a: expected SEH 0xE000120A from post-UiaNode nc_p->Release(), got caught=%d code=0x%lx", caught, (unsigned long)sc.code);
    CHECK(g_nc_prov.refs == 1, "1D-a: nc_prov refs after unwind = %ld (expected 1; >1 means UiaNode leaked!)", g_nc_prov.refs);
    CHECK(g_h8_prov.refs == 1, "1D-a: prov refs after unwind = %ld (expected 1)", g_h8_prov.refs);

    /* 1D-b: 2nd Release() is invoke_provider_callback's sa_destroy(sa) */
    g_nc_rel_seen = 0;
    g_raise_on_nc_rel_num = 2;
    sc.code = 0;
    caught = seh_call(call_raise_ev, &g_h8_prov, &sc);
    CHECK(caught == 1 && sc.code == 0xE000120Au,
          "1D-b: expected SEH 0xE000120A from sa_destroy Release(), got caught=%d code=0x%lx", caught, (unsigned long)sc.code);
    CHECK(g_nc_prov.refs == 1, "1D-b: nc_prov refs after sa_destroy unwind = %ld (expected 1)", g_nc_prov.refs);
    CHECK(g_h8_prov.refs == 1, "1D-b: prov refs after sa_destroy unwind = %ld (expected 1)", g_h8_prov.refs);

    pUiaRegisterProviderCallback(NULL);
    g_h8_native_hwnd = NULL;

    hr = VT(uia, 40, FnRemFocus)(uia, &g_h8_fh);
    CHECK(hr == S_OK, "1D: RemoveFocusChangedEventHandler hr=0x%lx", (unsigned long)hr);
    CHECK(g_h8_fh.refs == 1, "1D: focus handler refs after unwind = %ld (expected 1)", g_h8_fh.refs);
    CHECK(pPostTestCheckForLeaks() == TRUE, "1D: PostTestCheckForLeaks() detected leaked UiaNode!");
}

/* ================================================================== H12G-12: QueryInterface, COM slot probes, sparse mocks */

static const void *g_null_slot0_vtbl[8] = { NULL, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, NULL };
static MockBase g_bogus_vtbl_obj = { (const void **)0x1000, 1 };
static MockBase g_null_qi_obj    = { g_null_slot0_vtbl, 1 };

/* Bad BoolCondition with NULL slot 3 (get_BooleanValue) */
static HRESULT STDMETHODCALLTYPE bad_bc_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IUIAutomationCondition) ||
        IsEqualGUID(iid, &kIID_IUIAutomationBoolCondition)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static const void *g_bad_bc_vtbl[4] = { (void *)bad_bc_qi, (void *)base_addref, (void *)base_rel, NULL };
static MockBase g_bad_bc = { g_bad_bc_vtbl, 1 };

/* Sparse & bad Fragment / Simple2 / Simple3 / Simple mocks */
static int g_sparse_setfocus_hits = 0;
static int g_sparse_setfocus_raise = 0;
static int g_sparse_ctxmenu_hits = 0;
static int g_sparse_meta_hits = 0;
static int g_sparse_rtid_hits = 0;

static HRESULT STDMETHODCALLTYPE sp_frag_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderFragment)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sp_frag_setfocus(void *s)
{
    (void)s;
    g_sparse_setfocus_hits++;
    if (g_sparse_setfocus_raise) {
        g_sparse_setfocus_raise = 0;
        RaiseException(0xE0001212u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sp_frag_rtid(void *s, SAFEARRAY **out)
{
    (void)s;
    g_sparse_rtid_hits++;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 2);
    if (!sa) return E_OUTOFMEMORY;
    LONG *d = NULL;
    if (SafeArrayAccessData(sa, (void **)&d) == S_OK) { d[0] = 42; d[1] = 1440; SafeArrayUnaccessData(sa); }
    *out = sa;
    return S_OK;
}
/* Fragment slots: 0=QI,1=AddRef,2=Rel, 3=Navigate, 4=GetRuntimeId, 5=BBox, 6=EmbRoots, 7=SetFocus, 8=FragRoot */
static const void *g_bad_frag_vtbl[9]         = { (void *)sp_frag_qi, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, NULL, NULL };
static const void *g_sparse_focus_vtbl[9]     = { (void *)sp_frag_qi, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, (void *)sp_frag_setfocus, NULL };
static const void *g_sparse_rtid_vtbl[9]      = { (void *)sp_frag_qi, (void *)base_addref, (void *)base_rel, NULL, (void *)sp_frag_rtid, NULL, NULL, NULL, NULL };
static MockBase g_bad_frag          = { g_bad_frag_vtbl, 1 };
static MockBase g_sparse_focus_frag = { g_sparse_focus_vtbl, 1 };
static MockBase g_sparse_rtid_frag  = { g_sparse_rtid_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE sp_s2_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple2)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sp_s2_ctxmenu(void *s) { (void)s; g_sparse_ctxmenu_hits++; return S_OK; }
/* Simple2 slots: 0..2 IUnknown, 3..6 Simple, 7=ShowContextMenu */
static const void *g_bad_s2_vtbl[8]    = { (void *)sp_s2_qi, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, NULL };
static const void *g_sparse_s2_vtbl[8] = { (void *)sp_s2_qi, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, (void *)sp_s2_ctxmenu };
static MockBase g_bad_s2    = { g_bad_s2_vtbl, 1 };
static MockBase g_sparse_s2 = { g_sparse_s2_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE sp_s3_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple3)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sp_s3_meta(void *s, int tid, int mid, VARIANT *out)
{
    (void)s; (void)tid; (void)mid;
    g_sparse_meta_hits++;
    VariantInit(out);
    out->vt = VT_I4;
    out->lVal = 9001;
    return S_OK;
}
/* Simple3 slots: 0..2 IUnknown, 3..6 Simple, 7=ShowContextMenu, 8=GetMetadataValue */
static const void *g_bad_s3_vtbl[9]    = { (void *)sp_s3_qi, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, NULL, NULL };
static const void *g_sparse_s3_vtbl[9] = { (void *)sp_s3_qi, (void *)base_addref, (void *)base_rel, NULL, NULL, NULL, NULL, NULL, (void *)sp_s3_meta };
static MockBase g_bad_s3    = { g_bad_s3_vtbl, 1 };
static MockBase g_sparse_s3 = { g_sparse_s3_vtbl, 1 };

/* Configurable Simple provider */
static void *g_cfg_frag = NULL;
static void *g_cfg_s2 = NULL;
static void *g_cfg_s3 = NULL;
static HRESULT STDMETHODCALLTYPE cfg_prov_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple)) {
        base_addref(s); *out = s; return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IRawElementProviderFragment) && g_cfg_frag) {
        base_addref(g_cfg_frag); *out = g_cfg_frag; return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IRawElementProviderSimple2) && g_cfg_s2) {
        base_addref(g_cfg_s2); *out = g_cfg_s2; return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IRawElementProviderSimple3) && g_cfg_s3) {
        base_addref(g_cfg_s3); *out = g_cfg_s3; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static const void *g_cfg_prov_vtbl[7] = {
    (void *)cfg_prov_qi, (void *)base_addref, (void *)base_rel,
    (void *)h8_prov_opts, (void *)h8_prov_pat, (void *)h8_prov_prop, (void *)h8_prov_host
};
static MockBase g_cfg_prov = { g_cfg_prov_vtbl, 1 };

/* Bad IOleWindow with NULL slot 3 (GetWindow) + valid 28-slot IAccessible returning it */
static HRESULT STDMETHODCALLTYPE bad_ow_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IOleWindow)) {
        base_addref(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static const void *g_bad_ow_vtbl[5] = { (void *)bad_ow_qi, (void *)base_addref, (void *)base_rel, NULL, NULL };
static MockBase g_bad_ow = { g_bad_ow_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE mock_acc_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IAccessible)) {
        base_addref(s); *out = s; return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IOleWindow)) {
        base_addref(&g_bad_ow); *out = &g_bad_ow; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mock_acc_stub(void *s) { (void)s; return E_NOTIMPL; }
static const void *g_mock_acc_vtbl[28] = {
    (void *)mock_acc_qi, (void *)base_addref, (void *)base_rel,
    (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub,
    (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub,
    (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub,
    (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub,
    (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub,
    (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub, (void *)mock_acc_stub,
    (void *)mock_acc_stub
};
static MockBase g_mock_acc = { g_mock_acc_vtbl, 1 };

/* Wrap a COM call in SEH so a pre-fix crash turns into a clean CHECK failure rather than aborting early */
struct call_arg {
    HRESULT (*fn)(void *);
    void *ctx;
    HRESULT hr;
};
static void seh_tramp(void *p)
{
    struct call_arg *a = (struct call_arg *)p;
    a->hr = a->fn(a->ctx);
}
static int run_guarded(HRESULT (*fn)(void *), void *ctx, HRESULT *out_hr, DWORD *out_code)
{
    struct call_arg a = { fn, ctx, E_UNEXPECTED };
    struct seh_ctx sc = { 0 };
    int caught = seh_call(seh_tramp, &a, &sc);
    if (out_hr) *out_hr = a.hr;
    if (out_code) *out_code = sc.code;
    return caught;
}

static HRESULT fn_host_qi_null(void *ctx)
{
    void *out = (void *)0x1234;
    HRESULT hr = com_qi(ctx, NULL, &out);
    if (out != NULL) return E_UNEXPECTED;
    return hr;
}
static HRESULT fn_host_qi_bad(void *ctx)
{
    void *out = (void *)0x1234;
    HRESULT hr = com_qi(ctx, (const GUID *)0x1000, &out);
    if (out != NULL) return E_UNEXPECTED;
    return hr;
}
static HRESULT fn_put_treefilter_bogus(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnPutTF)(void *, void *);
    /* IUIAutomationCacheRequest::put_TreeFilter = slot 9 */
    return VT(ctx, 9, FnPutTF)(ctx, &g_bogus_vtbl_obj);
}
static HRESULT fn_put_treefilter_nullqi(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnPutTF)(void *, void *);
    return VT(ctx, 9, FnPutTF)(ctx, &g_null_qi_obj);
}
static HRESULT fn_findfirst_bad_bc(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnFindFirst)(void *, int, void *, void **);
    void *found = (void *)0x1234;
    /* IUIAutomationElement::FindFirst = slot 5 */
    HRESULT hr = VT(ctx, 5, FnFindFirst)(ctx, 1 /* Scope_Element */, &g_bad_bc, &found);
    if (found != NULL) return E_UNEXPECTED;
    return hr;
}
static HRESULT fn_el_setfocus(void *ctx) { return VT(ctx, 3, FnVoid)(ctx); }
static HRESULT fn_uia_setfocus(void *ctx) { return pUiaSetFocus(ctx); }
static HRESULT fn_el_showctx(void *ctx)
{
    /* IUIAutomationElement3::ShowContextMenu: Element(85) + Element2(6) = slot 91 */
    return VT(ctx, 91, FnVoid)(ctx);
}
static HRESULT fn_el_meta(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnMeta)(void *, int, int, VARIANT *);
    VARIANT v;
    VariantInit(&v);
    /* Element(85)+El2(6)+El3(3)+El4(10)+El5(4)+El6(2)+El7(FindFirst/AllWithOptions[BuildCache]=4) -> slot 114 */
    HRESULT hr = VT(ctx, 114, FnMeta)(ctx, 30005, 100000, &v);
    if (hr == S_OK && v.vt == VT_I4 && v.lVal == 9001) { VariantClear(&v); return S_OK; }
    VariantClear(&v);
    return hr == S_OK ? E_UNEXPECTED : hr;
}
static HRESULT fn_uia_rtid(void *ctx)
{
    SAFEARRAY *sa = NULL;
    HRESULT hr = pUiaGetRuntimeId(ctx, &sa);
    if (sa) SafeArrayDestroy(sa);
    return hr;
}
static HRESULT fn_uia_pat(void *ctx)
{
    void *hpat = NULL;
    HRESULT hr = pUiaGetPatternProvider(ctx, 10000, &hpat);
    return hr;
}
static HRESULT fn_el_pat(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnGetPat)(void *, int, void **);
    void *pat = NULL;
    /* IUIAutomationElement::GetCurrentPattern = slot 16 */
    HRESULT hr = VT(ctx, 16, FnGetPat)(ctx, 10000, &pat);
    if (pat) com_rel(pat);
    return hr;
}
static HRESULT fn_acc_hostprov(void *ctx)
{
    void *host = (void *)0x1234;
    /* IRawElementProviderSimple::get_HostRawElementProvider = slot 6 */
    HRESULT hr = VT(ctx, 6, FnOutPtr)(ctx, &host);
    if (host != NULL) return E_UNEXPECTED;
    return hr;
}
struct winev_ctx { void *handler; HWND hwnd; };
static HRESULT fn_acc_respond_bad_sink(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnResp)(void *, DWORD, HWND, LONG, LONG, void *);
    struct winev_ctx *w = (struct winev_ctx *)ctx;
    /* IProxyProviderWinEventHandler::RespondToWinEvent = slot 3 */
    return VT(w->handler, 3, FnResp)(w->handler, 0x0002u /* EVENT_SYSTEM_ALERT */, w->hwnd, 0, 0, &g_bogus_vtbl_obj);
}
static HRESULT fn_create_tw_bogus(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnCreateTW)(void *, void *, void **);
    void *tw = NULL;
    /* IUIAutomation::CreateTreeWalker = slot 13 */
    HRESULT hr = VT(ctx, 13, FnCreateTW)(ctx, &g_bogus_vtbl_obj, &tw);
    if (tw) com_rel(tw);
    return hr;
}
static HRESULT fn_tw_norm_bogus(void *ctx)
{
    typedef HRESULT (STDMETHODCALLTYPE *FnNorm)(void *, void *, void **);
    void *out = NULL;
    /* IUIAutomationTreeWalker::NormalizeElement = slot 8 */
    HRESULT hr = VT(ctx, 8, FnNorm)(ctx, &g_bogus_vtbl_obj, &out);
    if (out) com_rel(out);
    return hr;
}

static void test_h12g_12_probes_and_sparse(void *uia, HWND hwnd)
{
    HRESULT hr = E_FAIL;
    DWORD code = 0;
    int caught = 0;

    /* 2A: UiaHwndHostProvider::QueryInterface + HwndFragmentTearOff::QueryInterface NULL/bad REFIID */
    void *hp = NULL;
    CHECK(pUiaHostProviderFromHwnd(hwnd, &hp) == S_OK && hp != NULL, "UiaHostProviderFromHwnd failed");
    if (hp) {
        caught = run_guarded(fn_host_qi_null, hp, &hr, &code);
        CHECK(!caught && hr == E_INVALIDARG, "2A: HostProv QI(NULL) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        caught = run_guarded(fn_host_qi_bad, hp, &hr, &code);
        CHECK(!caught && hr == E_INVALIDARG, "2A: HostProv QI(0x1000) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        void *hf = NULL;
        CHECK(com_qi(hp, &kIID_IRawElementProviderFragment, &hf) == S_OK && hf != NULL, "2A: HostProv QI(Fragment)");
        if (hf) {
            caught = run_guarded(fn_host_qi_null, hf, &hr, &code);
            CHECK(!caught && hr == E_INVALIDARG, "2A: HostFrag QI(NULL) caught=%d hr=0x%lx", caught, (unsigned long)hr);
            com_rel(hf);
        }
        com_rel(hp);
    }

    /* 2B: ComCacheRequest::put_TreeFilter with bogus COM objects */
    void *cr = NULL;
    /* IUIAutomation::CreateCacheRequest = slot 20 */
    CHECK(VT(uia, 20, FnOutPtr)(uia, &cr) == S_OK && cr != NULL, "2B: CreateCacheRequest failed");
    if (cr) {
        caught = run_guarded(fn_put_treefilter_bogus, cr, &hr, &code);
        CHECK(!caught && FAILED(hr), "2B: put_TreeFilter(bogus) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        caught = run_guarded(fn_put_treefilter_nullqi, cr, &hr, &code);
        CHECK(!caught && FAILED(hr), "2B: put_TreeFilter(nullqi) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        com_rel(cr);
    }

    /* Build Element from hwnd backed by g_cfg_prov */
    g_wnd_provider = &g_cfg_prov;
    g_cfg_frag = &g_bad_frag;
    g_cfg_s2   = &g_bad_s2;
    g_cfg_s3   = &g_bad_s3;

    typedef HRESULT (STDMETHODCALLTYPE *FnElFromHwnd)(void *, void *, void **);
    void *el = NULL;
    /* IUIAutomation::ElementFromHandle = slot 6 */
    CHECK(VT(uia, 6, FnElFromHwnd)(uia, hwnd, &el) == S_OK && el != NULL, "ElementFromHandle failed");

    void *hnode = NULL;
    CHECK(pUiaNodeFromProvider(&g_cfg_prov, &hnode) == S_OK && hnode != NULL, "UiaNodeFromProvider failed");

    if (el) {
        /* 2C: eval_com_condition with bogus BoolCondition slot 3 */
        caught = run_guarded(fn_findfirst_bad_bc, el, &hr, &code);
        CHECK(!caught && hr == S_OK, "2C: FindFirst(bad BoolCondition) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);

        /* 2D: ComElement::SetFocus & UiaSetFocus with bogus slot 7, then sparse slot 7 */
        caught = run_guarded(fn_el_setfocus, el, &hr, &code);
        CHECK(!caught && FAILED(hr), "2D: ComElement::SetFocus(bad frag) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        caught = run_guarded(fn_uia_setfocus, hnode, &hr, &code);
        CHECK(!caught && FAILED(hr), "2D: UiaSetFocus(bad frag) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);

        g_cfg_frag = &g_sparse_focus_frag;
        g_sparse_setfocus_hits = 0;
        caught = run_guarded(fn_el_setfocus, el, &hr, &code);
        CHECK(!caught && hr == S_OK && g_sparse_setfocus_hits == 1,
              "2D: ComElement::SetFocus(sparse frag) caught=%d hr=0x%lx hits=%d", caught, (unsigned long)hr, g_sparse_setfocus_hits);
        caught = run_guarded(fn_uia_setfocus, hnode, &hr, &code);
        CHECK(!caught && hr == S_OK && g_sparse_setfocus_hits == 2,
              "2D: UiaSetFocus(sparse frag) caught=%d hr=0x%lx hits=%d", caught, (unsigned long)hr, g_sparse_setfocus_hits);
        LONG prov_refs_before = g_cfg_prov.refs;
        LONG frag_refs_before = g_sparse_focus_frag.refs;
        g_sparse_setfocus_raise = 1;
        caught = run_guarded(fn_el_setfocus, el, &hr, &code);
        CHECK(caught == 1 && code == 0xE0001212u,
              "2D: ComElement::SetFocus SEH via AppCall caught=%d code=0x%lx", caught, (unsigned long)code);
        CHECK(g_cfg_prov.refs == prov_refs_before && g_sparse_focus_frag.refs == frag_refs_before,
              "2D: SetFocus SEH unwind refcounts prov=%ld(was %ld) frag=%ld(was %ld)",
              g_cfg_prov.refs, prov_refs_before, g_sparse_focus_frag.refs, frag_refs_before);

        /* 2E: ComElement::ShowContextMenu & GetCurrentMetadataValue with bogus then sparse mocks */
        void *el3 = NULL, *el7 = NULL;
        CHECK(com_qi(el, &kIID_IUIAutomationElement3, &el3) == S_OK && el3 != NULL, "2E: QI Element3");
        CHECK(com_qi(el, &kIID_IUIAutomationElement7, &el7) == S_OK && el7 != NULL, "2E: QI Element7");
        if (el3) {
            caught = run_guarded(fn_el_showctx, el3, &hr, &code);
            CHECK(!caught && hr == UIA_E_NOTSUPPORTED_, "2E: ShowContextMenu(bad s2) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
            g_cfg_s2 = &g_sparse_s2;
            g_sparse_ctxmenu_hits = 0;
            caught = run_guarded(fn_el_showctx, el3, &hr, &code);
            CHECK(!caught && hr == S_OK && g_sparse_ctxmenu_hits == 1,
                  "2E: ShowContextMenu(sparse s2) caught=%d hr=0x%lx hits=%d", caught, (unsigned long)hr, g_sparse_ctxmenu_hits);
            com_rel(el3);
        }
        if (el7) {
            caught = run_guarded(fn_el_meta, el7, &hr, &code);
            CHECK(!caught && hr == UIA_E_NOTSUPPORTED_, "2E: GetCurrentMetadataValue(bad s3) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
            g_cfg_s3 = &g_sparse_s3;
            g_sparse_meta_hits = 0;
            caught = run_guarded(fn_el_meta, el7, &hr, &code);
            CHECK(!caught && hr == S_OK && g_sparse_meta_hits == 1,
                  "2E: GetCurrentMetadataValue(sparse s3) caught=%d hr=0x%lx hits=%d", caught, (unsigned long)hr, g_sparse_meta_hits);
            com_rel(el7);
        }

        /* 2F: UiaGetRuntimeId with bad slot 4 then sparse slot 4 */
        g_cfg_frag = &g_bad_frag;
        caught = run_guarded(fn_uia_rtid, hnode, &hr, &code);
        CHECK(!caught && hr == S_OK, "2F: UiaGetRuntimeId(bad frag) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        g_cfg_frag = &g_sparse_rtid_frag;
        g_sparse_rtid_hits = 0;
        SAFEARRAY *rt = NULL;
        hr = pUiaGetRuntimeId(hnode, &rt);
        CHECK(hr == S_OK && rt != NULL && g_sparse_rtid_hits == 1,
              "2F: UiaGetRuntimeId(sparse frag) hr=0x%lx rt=%p hits=%d", (unsigned long)hr, (void *)rt, g_sparse_rtid_hits);
        if (rt) SafeArrayDestroy(rt);

        /* 2H: Mutate provider slot 4 (GetPatternProvider) to NULL -> UiaGetPatternProvider & GetCurrentPattern must not crash */
        const void *saved_pat = g_cfg_prov_vtbl[4];
        g_cfg_prov_vtbl[4] = NULL;
        caught = run_guarded(fn_uia_pat, hnode, &hr, &code);
        CHECK(!caught && FAILED(hr), "2H: UiaGetPatternProvider(null slot 4) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        caught = run_guarded(fn_el_pat, el, &hr, &code);
        CHECK(!caught && FAILED(hr), "2H: ComElement::GetCurrentPattern(null slot 4) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        g_cfg_prov_vtbl[4] = saved_pat;

        com_rel(el);
    }
    if (hnode) pUiaNodeRelease(hnode);
    pUiaDisconnectProvider(&g_cfg_prov);
    g_wnd_provider = NULL;

    /* 2G: UiaProviderFromIAccessible -> get_HostRawElementProvider (bad IOleWindow) + RespondToWinEvent (bad pSink) */
    void *acc_prov = NULL;
    CHECK(pUiaProviderFromIAccessible(&g_mock_acc, 0, 0, &acc_prov) == S_OK && acc_prov != NULL, "2G: UiaProviderFromIAccessible failed");
    if (acc_prov) {
        caught = run_guarded(fn_acc_hostprov, acc_prov, &hr, &code);
        CHECK(!caught && hr == S_OK, "2G: get_HostRawElementProvider(bad IOleWindow) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        void *weh = NULL;
        CHECK(com_qi(acc_prov, &kIID_IProxyProviderWinEventHandler, &weh) == S_OK && weh != NULL, "2G: QI WinEventHandler");
        if (weh) {
            struct winev_ctx wc = { weh, hwnd };
            caught = run_guarded(fn_acc_respond_bad_sink, &wc, &hr, &code);
            CHECK(!caught && hr == E_INVALIDARG, "2G: RespondToWinEvent(bad pSink) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
            com_rel(weh);
        }
        com_rel(acc_prov);
    }

    /* 2I: CreateTreeWalker & NormalizeElement with bogus COM pointers */
    caught = run_guarded(fn_create_tw_bogus, uia, &hr, &code);
    CHECK(!caught && hr == E_INVALIDARG, "2I: CreateTreeWalker(bogus) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
    void *tw = NULL;
    /* IUIAutomation::get_RawViewWalker = slot 16 */
    CHECK(VT(uia, 16, FnOutPtr)(uia, &tw) == S_OK && tw != NULL, "2I: get_RawViewWalker failed");
    if (tw) {
        caught = run_guarded(fn_tw_norm_bogus, tw, &hr, &code);
        CHECK(!caught && hr == E_INVALIDARG, "2I: NormalizeElement(bogus) caught=%d code=0x%lx hr=0x%lx", caught, (unsigned long)code, (unsigned long)hr);
        com_rel(tw);
    }
}

int main(void)
{
    HMODULE hUia = LoadLibraryW(L"uiautomationcore.dll");
    CHECK(hUia != NULL, "LoadLibrary(uiautomationcore.dll) failed gle=%lu", GetLastError());
    if (!hUia) return 1;

    pUiaReturnRawElementProvider = (FnUiaReturnRawElementProvider)GetProcAddress(hUia, "UiaReturnRawElementProvider");
    pUiaHostProviderFromHwnd     = (FnUiaHostProviderFromHwnd)GetProcAddress(hUia, "UiaHostProviderFromHwnd");
    pUiaProviderFromIAccessible  = (FnUiaProviderFromIAccessible)GetProcAddress(hUia, "UiaProviderFromIAccessible");
    pUiaNodeFromProvider         = (FnUiaNodeFromProvider)GetProcAddress(hUia, "UiaNodeFromProvider");
    pUiaNodeRelease              = (FnUiaNodeRelease)GetProcAddress(hUia, "UiaNodeRelease");
    pUiaDisconnectProvider       = (FnUiaDisconnectProvider)GetProcAddress(hUia, "UiaDisconnectProvider");
    pUiaGetRuntimeId             = (FnUiaGetRuntimeId)GetProcAddress(hUia, "UiaGetRuntimeId");
    pUiaGetPropertyValue         = (FnUiaGetPropertyValue)GetProcAddress(hUia, "UiaGetPropertyValue");
    pUiaGetPatternProvider       = (FnUiaGetPatternProvider)GetProcAddress(hUia, "UiaGetPatternProvider");
    pUiaSetFocus                 = (FnUiaSetFocus)GetProcAddress(hUia, "UiaSetFocus");
    pUiaRegisterProviderCallback = (FnUiaRegisterProviderCallback)GetProcAddress(hUia, "UiaRegisterProviderCallback");
    pUiaRaiseAutomationEvent     = (FnUiaRaiseAutomationEvent)GetProcAddress(hUia, "UiaRaiseAutomationEvent");
    pIgnoreLeaks                 = (FnIgnoreLeaks)GetProcAddress(hUia, "IgnoreLeaksInCurrentlyTrackedMemory");
    pPostTestCheckForLeaks       = (FnPostTestCheckForLeaks)GetProcAddress(hUia, "PostTestCheckForLeaks");
    CHECK(pUiaReturnRawElementProvider && pUiaHostProviderFromHwnd && pUiaProviderFromIAccessible &&
          pUiaNodeFromProvider && pUiaNodeRelease && pUiaDisconnectProvider &&
          pUiaGetRuntimeId && pUiaGetPropertyValue && pUiaGetPatternProvider && pUiaSetFocus &&
          pUiaRegisterProviderCallback && pUiaRaiseAutomationEvent && pIgnoreLeaks && pPostTestCheckForLeaks,
          "Missing uiautomationcore exports");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    void *uia = NULL;
    hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance(CUIAutomation8) hr=0x%lx", (unsigned long)hr);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtH12W2cUiaWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"H12W2c", WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");

    if (uia && hwnd) {
        test_h12g_8_winevent_unwind(uia, hwnd);
        test_h12g_8_dispatch_nc_release_unwind(uia, hwnd);
        test_h12g_12_probes_and_sparse(uia, hwnd);
    }

    if (hwnd) DestroyWindow(hwnd);
    if (uia) com_rel(uia);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H12_W2C_UIA_1440 OK (%ld checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H12_W2C_UIA_1440 FAILED (%ld failures, %ld passed)\n", g_fails, g_pass);
    return 1;
}
