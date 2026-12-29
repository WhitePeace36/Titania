/*
 * Regression test for Hunt 38/40/41/42 P0 + P1 findings across uiautomation.cpp,
 * rtworkq.cpp, and p2_web_script_classes.cpp:
 *   1. rtworkq.cpp (H40-UNW-01): unref_queue disarms UnwindUndo before destroying q
 *   2. uiautomation.cpp (H38-UI-03): UiaSelfPin across Add/RemoveEventHandlerGroup
 *   3. uiautomation.cpp (H40-UI-01): UiaSelfPin + post-AppCall uia_poke in
 *      UiaProviderIAccessible::{get_bstr_prop,get_accRole,get_accState,get_accFocus,accLocation}
 *      and UiaIAccessibleFromProvider
 *   4. uiautomation.cpp (H42-COM-08): ComMultiCondition::GetChildrenAsNativeArray
 *      stages host copies & pokes cnt before arr (no guest buf[i] re-read / RW->RO clobber)
 *   5. uiautomation.cpp (H42-COM-09, H42-COM-14): UiaGetUpdatedCache single-node & scoped
 *      cache RO out-param protection (no RW->RO clobber) & SEH unwind cleanup of sa/nodes
 *   6. p2_web_script_classes.cpp (H40-UNW-02): LiveEnum::Next & VariantEnum::Next host-staged
 *      output publishing + rollback on RO target / failing copy (no guest rgVar re-read)
 *   7. p2_web_script_classes.cpp (H41-SAT-03, H41-MEM-07): SelfPinS + post-AppCall poke
 *      across DictionaryObj::Invoke, FileSystemObjectObj::Invoke, WshCollectionObj::Item,
 *      WshShellObj::Invoke, WshNetworkObj::Invoke, SubMatchesObj::Invoke,
 *      MatchCollectionObj::Invoke, RegExpObj::{Invoke,Replace},
 *      ScriptModuleCollectionObj::get_Item, and ScriptDispatchObj::GetDispID
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

#define EXC_TEST_UNWIND 0xE0004240u
static jmp_buf g_jb;
static volatile LONG g_veh_armed = 0;

static LONG CALLBACK unwind_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_TEST_UNWIND &&
        InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void raise_unwind(void)
{
    RaiseException(EXC_TEST_UNWIND, 0, 0, NULL);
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

/* =========================================================================
 * 1. rtworkq.cpp (H40-UNW-01)
 * ========================================================================= */
typedef HRESULT (WINAPI *FnRtwqStartup)(void);
typedef HRESULT (WINAPI *FnRtwqShutdown)(void);
typedef HRESULT (WINAPI *FnRtwqAllocateWorkQueue)(DWORD, DWORD *);
typedef HRESULT (WINAPI *FnRtwqUnlockWorkQueue)(DWORD);
typedef HRESULT (WINAPI *FnRtwqCreateAsyncResult)(IUnknown *, IUnknown *, IUnknown *, IUnknown **);
typedef HRESULT (WINAPI *FnRtwqPutWorkItem)(DWORD, LONG, IUnknown *);

typedef struct RtwqCb RtwqCb;
typedef struct RtwqCbVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(RtwqCb *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(RtwqCb *);
    ULONG   (STDMETHODCALLTYPE *Release)(RtwqCb *);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(RtwqCb *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(RtwqCb *, IUnknown *);
} RtwqCbVtbl;
struct RtwqCb {
    const RtwqCbVtbl *lpVtbl;
    volatile LONG refs;
    HANDLE invoked_ev;
};

static HRESULT STDMETHODCALLTYPE rcb_qi(RtwqCb *s, REFIID r, void **o)
{ (void)r; if (!o) return E_POINTER; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG STDMETHODCALLTYPE rcb_add(RtwqCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE rcb_rel(RtwqCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE rcb_gp(RtwqCb *s, DWORD *f, DWORD *q)
{ (void)s; if (f) *f = 0; if (q) *q = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE rcb_inv(RtwqCb *s, IUnknown *ar)
{ (void)ar; if (s->invoked_ev) SetEvent(s->invoked_ev); return S_OK; }
static const RtwqCbVtbl g_rcb_vtbl = { rcb_qi, rcb_add, rcb_rel, rcb_gp, rcb_inv };

static void test_rtworkq_unref_queue(void)
{
    HMODULE h = LoadLibraryA("rtworkq.dll");
    CHECK(h != NULL, "load rtworkq.dll");
    if (!h) return;
    FnRtwqStartup fnStart = (FnRtwqStartup)GetProcAddress(h, "RtwqStartup");
    FnRtwqShutdown fnShut = (FnRtwqShutdown)GetProcAddress(h, "RtwqShutdown");
    FnRtwqAllocateWorkQueue fnAlloc = (FnRtwqAllocateWorkQueue)GetProcAddress(h, "RtwqAllocateWorkQueue");
    FnRtwqUnlockWorkQueue fnUnlock = (FnRtwqUnlockWorkQueue)GetProcAddress(h, "RtwqUnlockWorkQueue");
    FnRtwqCreateAsyncResult fnCar = (FnRtwqCreateAsyncResult)GetProcAddress(h, "RtwqCreateAsyncResult");
    FnRtwqPutWorkItem fnPut = (FnRtwqPutWorkItem)GetProcAddress(h, "RtwqPutWorkItem");
    CHECK(fnStart && fnShut && fnAlloc && fnUnlock && fnCar && fnPut, "resolve rtworkq exports");
    if (!fnStart || !fnShut || !fnAlloc || !fnUnlock || !fnCar || !fnPut) return;

    CHECK(fnStart() == S_OK, "RtwqStartup");
    for (int iter = 0; iter < 16; iter++) {
        DWORD qid = 0;
        HRESULT hr = fnAlloc(1 /* RTWQ_STANDARD_WORKQUEUE */, &qid);
        CHECK(hr == S_OK && qid != 0, "RtwqAllocateWorkQueue iter=%d hr=0x%08lx", iter, (unsigned long)hr);
        RtwqCb cb = { &g_rcb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
        IUnknown *ar = NULL;
        hr = fnCar(NULL, (IUnknown *)&cb, NULL, &ar);
        CHECK(hr == S_OK && ar != NULL, "RtwqCreateAsyncResult hr=0x%08lx", (unsigned long)hr);
        if (ar) {
            hr = fnPut(qid, 0, ar);
            CHECK(hr == S_OK, "RtwqPutWorkItem hr=0x%08lx", (unsigned long)hr);
            if (cb.invoked_ev) WaitForSingleObject(cb.invoked_ev, 5000);
            ar->lpVtbl->Release(ar);
        }
        hr = fnUnlock(qid);
        CHECK(hr == S_OK, "RtwqUnlockWorkQueue hr=0x%08lx", (unsigned long)hr);
        if (cb.invoked_ev) CloseHandle(cb.invoked_ev);
    }
    CHECK(fnShut() == S_OK, "RtwqShutdown");
}

/* =========================================================================
 * 2-5. uiautomation.cpp (H38-UI-03, H40-UI-01, H42-COM-08, H42-COM-09, H42-COM-14)
 * ========================================================================= */
static const GUID kCLSID_CUIAutomation8 =
    { 0xe22ad333, 0xb25f, 0x460c, { 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9 } };
static const GUID kIID_IUIAutomation6 =
    { 0xaae072da, 0x29e3, 0x413d, { 0x87, 0xa7, 0x19, 0x2d, 0xbf, 0x81, 0xed, 0x10 } };
static const GUID kIID_IUIAutomationCondition =
    { 0x352ffba8, 0x0973, 0x437c, { 0xa6, 0x1f, 0xf6, 0x4c, 0xaf, 0xd8, 0x1d, 0xf9 } };
static const GUID kIID_IUIAutomationAndCondition =
    { 0xa7d0af36, 0xb912, 0x45fe, { 0x98, 0x55, 0x09, 0x1d, 0xdc, 0x17, 0x4a, 0xec } };
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID kIID_IRawElementProviderFragment =
    { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };

typedef struct {
    void *pViewCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
} UiaCacheReq;

typedef struct { double left, top, width, height; } UiaRectT;

typedef HRESULT (WINAPI *FnUiaNodeFromProvider)(void *, void **);
typedef BOOL    (WINAPI *FnUiaNodeRelease)(void *);
typedef HRESULT (WINAPI *FnUiaGetUpdatedCache)(void *, UiaCacheReq *, int, void *, SAFEARRAY **, BSTR *);
typedef HRESULT (WINAPI *FnUiaIAccessibleFromProvider)(void *, DWORD, void **, VARIANT *);

/* Mock IUIAutomationCondition for H42-COM-08 */
typedef struct MockCond MockCond;
typedef struct MockCondVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockCond *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockCond *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockCond *);
} MockCondVtbl;
struct MockCond {
    const MockCondVtbl *lpVtbl;
    volatile LONG refs;
    void *ro_page;
    int ro_on_addref_n;
    volatile LONG addrefs;
};

static HRESULT STDMETHODCALLTYPE mcond_qi(MockCond *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IUIAutomationCondition)) {
        *o = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mcond_add(MockCond *s)
{
    LONG n = InterlockedIncrement(&s->addrefs);
    if (s->ro_page && s->ro_on_addref_n > 0 && n == s->ro_on_addref_n)
        protect_ro(s->ro_page);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG STDMETHODCALLTYPE mcond_rel(MockCond *s)
{
    return (ULONG)InterlockedDecrement(&s->refs);
}
static const MockCondVtbl g_mcond_vtbl = { mcond_qi, mcond_add, mcond_rel };

/* Mock EventHandler for H38-UI-03 */
typedef struct MockEvHandler MockEvHandler;
typedef struct MockEvHandlerVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockEvHandler *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockEvHandler *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockEvHandler *);
    HRESULT (STDMETHODCALLTYPE *Handle)(MockEvHandler *, void *, int);
} MockEvHandlerVtbl;
struct MockEvHandler {
    const MockEvHandlerVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *drop_target;
    int drop_on_addref;
    int drop_on_release;
    int unwind_on_addref;
};

static HRESULT STDMETHODCALLTYPE meh_qi(MockEvHandler *s, REFIID r, void **o)
{ (void)r; if (!o) return E_POINTER; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG STDMETHODCALLTYPE meh_add(MockEvHandler *s)
{
    if (s->unwind_on_addref) {
        s->unwind_on_addref = 0;
        raise_unwind();
    }
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    if (s->drop_on_addref && s->drop_target) {
        IUnknown *t = s->drop_target;
        s->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE meh_rel(MockEvHandler *s)
{
    if (s->drop_on_release && s->drop_target) {
        IUnknown *t = s->drop_target;
        s->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT STDMETHODCALLTYPE meh_handle(MockEvHandler *s, void *el, int eid)
{ (void)s; (void)el; (void)eid; return S_OK; }
static const MockEvHandlerVtbl g_meh_vtbl = { meh_qi, meh_add, meh_rel, meh_handle };

/* Mock IRawElementProviderSimple + IRawElementProviderFragment for H40-UI-01 / H42-COM-09 / H42-COM-14 */
typedef struct MockProv MockProv;
typedef struct MockProvSimpleVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockProv *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockProv *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockProv *);
    HRESULT (STDMETHODCALLTYPE *get_ProviderOptions)(MockProv *, int *);
    HRESULT (STDMETHODCALLTYPE *GetPatternProvider)(MockProv *, int, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetPropertyValue)(MockProv *, int, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *get_HostRawElementProvider)(MockProv *, void **);
} MockProvSimpleVtbl;

typedef struct MockProvFrag MockProvFrag;
typedef struct MockProvFragVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockProvFrag *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockProvFrag *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockProvFrag *);
    HRESULT (STDMETHODCALLTYPE *Navigate)(MockProvFrag *, int, MockProvFrag **);
    HRESULT (STDMETHODCALLTYPE *GetRuntimeId)(MockProvFrag *, SAFEARRAY **);
    HRESULT (STDMETHODCALLTYPE *get_BoundingRectangle)(MockProvFrag *, UiaRectT *);
    HRESULT (STDMETHODCALLTYPE *GetEmbeddedFragmentRoots)(MockProvFrag *, SAFEARRAY **);
    HRESULT (STDMETHODCALLTYPE *SetFocus)(MockProvFrag *);
    HRESULT (STDMETHODCALLTYPE *get_FragmentRoot)(MockProvFrag *, void **);
} MockProvFragVtbl;

struct MockProvFrag {
    const MockProvFragVtbl *lpVtbl;
    MockProv *owner;
};

struct MockProv {
    const MockProvSimpleVtbl *lpVtbl;
    MockProvFrag frag;
    volatile LONG refs;
    MockProv *first_child;
    IUnknown *drop_target;
    void *ro_page;
    int ro_on_prop;
    int ro_on_rect;
    int ro_on_host;
    int unwind_on_prop;
    int prop_calls;
};

static HRESULT STDMETHODCALLTYPE mprov_qi(MockProv *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IRawElementProviderSimple)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    if (IsEqualGUID(r, &kIID_IRawElementProviderFragment)) {
        *o = &s->frag; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mprov_add(MockProv *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mprov_rel(MockProv *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE mprov_opts(MockProv *s, int *o) { (void)s; if (o) *o = 2; return S_OK; }
static HRESULT STDMETHODCALLTYPE mprov_pat(MockProv *s, int pid, IUnknown **o)
{ (void)s; (void)pid; if (o) *o = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mprov_prop(MockProv *s, int pid, VARIANT *v)
{
    s->prop_calls++;
    if (s->drop_target) {
        IUnknown *t = s->drop_target;
        s->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (s->ro_page && s->ro_on_prop) {
        protect_ro(s->ro_page);
    }
    if (s->unwind_on_prop && s->prop_calls >= s->unwind_on_prop) {
        s->unwind_on_prop = 0;
        raise_unwind();
    }
    VariantInit(v);
    if (pid == 30005 /* Name */) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"TestName");
        return S_OK;
    }
    if (pid == 30003 /* ControlType */) {
        v->vt = VT_I4;
        v->lVal = 50000; /* Button */
        return S_OK;
    }
    if (pid == 30008 /* HasKeyboardFocus */ || pid == 30009 /* IsKeyboardFocusable */) {
        v->vt = VT_BOOL;
        v->boolVal = VARIANT_TRUE;
        return S_OK;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mprov_host(MockProv *s, void **o)
{
    if (s->ro_page && s->ro_on_host) protect_ro(s->ro_page);
    if (o) *o = NULL;
    return S_OK;
}
static const MockProvSimpleVtbl g_mprov_vtbl = {
    mprov_qi, mprov_add, mprov_rel, mprov_opts, mprov_pat, mprov_prop, mprov_host
};

static HRESULT STDMETHODCALLTYPE mfrag_qi(MockProvFrag *f, REFIID r, void **o) { return mprov_qi(f->owner, r, o); }
static ULONG STDMETHODCALLTYPE mfrag_add(MockProvFrag *f) { return mprov_add(f->owner); }
static ULONG STDMETHODCALLTYPE mfrag_rel(MockProvFrag *f) { return mprov_rel(f->owner); }
static HRESULT STDMETHODCALLTYPE mfrag_nav(MockProvFrag *f, int dir, MockProvFrag **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (dir == 3 /* FirstChild */ && f->owner->first_child) {
        *out = &f->owner->first_child->frag;
        InterlockedIncrement(&f->owner->first_child->refs);
        return S_OK;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mfrag_rid(MockProvFrag *f, SAFEARRAY **o) { (void)f; if (o) *o = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mfrag_rect(MockProvFrag *f, UiaRectT *rc)
{
    if (f->owner->ro_page && f->owner->ro_on_rect) protect_ro(f->owner->ro_page);
    rc->left = 10.0; rc->top = 20.0; rc->width = 30.0; rc->height = 40.0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mfrag_emb(MockProvFrag *f, SAFEARRAY **o) { (void)f; if (o) *o = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mfrag_focus(MockProvFrag *f) { (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mfrag_root(MockProvFrag *f, void **o)
{ if (o) { *o = &f->owner->frag; InterlockedIncrement(&f->owner->refs); } return S_OK; }
static const MockProvFragVtbl g_mfrag_vtbl = {
    mfrag_qi, mfrag_add, mfrag_rel, mfrag_nav, mfrag_rid, mfrag_rect, mfrag_emb, mfrag_focus, mfrag_root
};

typedef HRESULT (STDMETHODCALLTYPE *FnGetRootEl)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnCreateAndNative)(void *, void **, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnCreateGroup)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnAddRemoveGroup)(void *, void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnGroupAddEv)(void *, int, int, void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnGetChildrenNative)(void *, void ***, int *);

static void test_uiautomation(void)
{
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL, "load uiautomationcore.dll");
    if (!hUia) return;
    FnUiaNodeFromProvider fnNfp = (FnUiaNodeFromProvider)GetProcAddress(hUia, "UiaNodeFromProvider");
    FnUiaNodeRelease fnNrel = (FnUiaNodeRelease)GetProcAddress(hUia, "UiaNodeRelease");
    FnUiaGetUpdatedCache fnCache = (FnUiaGetUpdatedCache)GetProcAddress(hUia, "UiaGetUpdatedCache");
    FnUiaIAccessibleFromProvider fnIafp = (FnUiaIAccessibleFromProvider)GetProcAddress(hUia, "UiaIAccessibleFromProvider");
    CHECK(fnNfp && fnNrel && fnCache && fnIafp, "resolve UIA C exports");
    if (!fnNfp || !fnNrel || !fnCache || !fnIafp) return;

    /* --- H38-UI-03: AddEventHandlerGroup / RemoveEventHandlerGroup UiaSelfPin + SEH unwind --- */
    {
        IUnknown *uia6 = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation6, (void **)&uia6);
        CHECK(hr == S_OK && uia6 != NULL, "CoCreateInstance CUIAutomation8/IUIAutomation6 hr=0x%08lx", (unsigned long)hr);
        if (uia6) {
            void **vt = *(void ***)uia6;
            IUnknown *root = NULL;
            hr = ((FnGetRootEl)vt[5])(uia6, (void **)&root);
            CHECK(hr == S_OK && root != NULL, "GetRootElement hr=0x%08lx", (unsigned long)hr);
            IUnknown *grp = NULL;
            hr = ((FnCreateGroup)vt[70])(uia6, (void **)&grp);
            CHECK(hr == S_OK && grp != NULL, "CreateEventHandlerGroup hr=0x%08lx", (unsigned long)hr);
            if (root && grp) {
                void **gvt = *(void ***)grp;
                MockEvHandler h1 = { &g_meh_vtbl, 1, NULL, 0, 0, 0 };
                MockEvHandler h2 = { &g_meh_vtbl, 1, NULL, 0, 0, 0 };
                /* Add 2 handlers to group (slot 4 = AddAutomationEventHandler) */
                hr = ((FnGroupAddEv)gvt[4])(grp, 20000, 1, NULL, &h1);
                CHECK(hr == S_OK, "Group::AddAutomationEventHandler h1");
                hr = ((FnGroupAddEv)gvt[4])(grp, 20001, 1, NULL, &h2);
                CHECK(hr == S_OK, "Group::AddAutomationEventHandler h2");
                /* Re-entrantly drop last ref to uia6 inside AddEventHandlerGroup (on h1->AddRef) */
                h1.drop_target = uia6;
                h1.drop_on_addref = 1;
                hr = ((FnAddRemoveGroup)vt[71])(uia6, root, grp);
                CHECK(hr == S_OK, "AddEventHandlerGroup survived re-entrant Release(this) hr=0x%08lx", (unsigned long)hr);
                CHECK(h1.drop_target == NULL, "h1 actually released uia6");
                uia6 = NULL; /* already released by h1 */

                /* Fresh uia6 for RemoveEventHandlerGroup re-entrant self-release */
                hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation6, (void **)&uia6);
                CHECK(hr == S_OK && uia6 != NULL, "CoCreateInstance #2");
                if (uia6) {
                    vt = *(void ***)uia6;
                    h1.drop_target = uia6;
                    h1.drop_on_addref = 0;
                    h1.drop_on_release = 1;
                    hr = ((FnAddRemoveGroup)vt[72])(uia6, root, grp);
                    CHECK(hr == S_OK, "RemoveEventHandlerGroup survived re-entrant Release(this) hr=0x%08lx", (unsigned long)hr);
                    CHECK(h1.drop_target == NULL, "h1 actually released uia6 in RemoveEventHandlerGroup");
                    uia6 = NULL;
                }

                /* SEH unwind mid-AddEventHandlerGroup must release ComEventHandlerGroup & earlier subs cleanly */
                hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation6, (void **)&uia6);
                if (uia6) {
                    vt = *(void ***)uia6;
                    h1.drop_on_release = 0;
                    h2.unwind_on_addref = 1;
                    InterlockedExchange(&g_veh_armed, 1);
                    if (setjmp(g_jb) == 0) {
                        ((FnAddRemoveGroup)vt[71])(uia6, root, grp);
                        CHECK(0, "expected SEH unwind in AddEventHandlerGroup");
                    }
                    InterlockedExchange(&g_veh_armed, 0);
                    /* Clean up h1 subscription that succeeded before h2 unwound */
                    ((FnAddRemoveGroup)vt[72])(uia6, root, grp);
                    uia6->lpVtbl->Release(uia6);
                    uia6 = NULL;
                }
                grp->lpVtbl->Release(grp);
                CHECK(h1.refs == 1 && h2.refs == 1, "handler refs clean after group teardown (h1=%ld h2=%ld)", h1.refs, h2.refs);
            }
            if (root) root->lpVtbl->Release(root);
            if (uia6) uia6->lpVtbl->Release(uia6);
        }
    }

    /* --- H42-COM-08: ComMultiCondition::GetChildrenAsNativeArray --- */
    {
        IUnknown *uia6 = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation6, (void **)&uia6);
        CHECK(hr == S_OK && uia6 != NULL, "CoCreateInstance for H42-COM-08");
        void *page_arr = alloc_page();
        void *page_cnt = alloc_page();
        if (uia6 && page_arr && page_cnt) {
            void **vt = *(void ***)uia6;
            MockCond c1 = { &g_mcond_vtbl, 1, NULL, 0, 0 };
            MockCond c2 = { &g_mcond_vtbl, 1, NULL, 0, 0 };
            void *carr[2] = { &c1, &c2 };
            IUnknown *andc = NULL;
            hr = ((FnCreateAndNative)vt[27])(uia6, carr, 2, (void **)&andc);
            CHECK(hr == S_OK && andc != NULL, "CreateAndConditionFromNativeArray hr=0x%08lx", (unsigned long)hr);
            if (andc) {
                IUnknown *ac = NULL;
                hr = andc->lpVtbl->QueryInterface(andc, &kIID_IUIAutomationAndCondition, (void **)&ac);
                CHECK(hr == S_OK && ac != NULL, "QI IUIAutomationAndCondition");
                if (ac) {
                    void **avt = *(void ***)ac;
                    /* Make cnt page RO during c2->AddRef: arr MUST stay NULL (no freed buf published!), c1/c2 released */
                    void **out_arr_slot = (void **)page_arr;
                    int *out_cnt_slot = (int *)page_cnt;
                    *out_arr_slot = (void *)(uintptr_t)0x1111;
                    *out_cnt_slot = 77;
                    c2.ro_page = page_cnt;
                    c2.ro_on_addref_n = (int)c2.addrefs + 1;
                    LONG r1_before = c1.refs, r2_before = c2.refs;
                    hr = ((FnGetChildrenNative)avt[4])(ac, (void ***)out_arr_slot, out_cnt_slot);
                    CHECK(hr == E_POINTER, "GetChildrenAsNativeArray with RO cnt returned 0x%08lx", (unsigned long)hr);
                    CHECK(*out_arr_slot == NULL, "out_arr_slot must remain NULL on RO cnt failure (got %p)", *out_arr_slot);
                    CHECK(c1.refs == r1_before && c2.refs == r2_before,
                          "c1/c2 refs restored after RO cnt failure (%ld==%ld, %ld==%ld)", c1.refs, r1_before, c2.refs, r2_before);
                    protect_rw(page_cnt);

                    /* Make arr page RO during c2->AddRef: cnt MUST be rolled back to 0 and c1/c2 released */
                    *out_arr_slot = (void *)(uintptr_t)0x2222;
                    *out_cnt_slot = 88;
                    c2.ro_page = page_arr;
                    c2.ro_on_addref_n = (int)c2.addrefs + 1;
                    hr = ((FnGetChildrenNative)avt[4])(ac, (void ***)out_arr_slot, out_cnt_slot);
                    CHECK(hr == E_POINTER, "GetChildrenAsNativeArray with RO arr returned 0x%08lx", (unsigned long)hr);
                    CHECK(*out_cnt_slot == 0, "out_cnt_slot must be 0 after RO arr failure (got %d)", *out_cnt_slot);
                    CHECK(c1.refs == r1_before && c2.refs == r2_before,
                          "c1/c2 refs restored after RO arr failure");
                    protect_rw(page_arr);
                    ac->lpVtbl->Release(ac);
                }
                andc->lpVtbl->Release(andc);
            }
            CHECK(c1.refs == 1 && c2.refs == 1, "c1/c2 final refs == 1");
            uia6->lpVtbl->Release(uia6);
        }
        if (page_arr) VirtualFree(page_arr, 0, MEM_RELEASE);
        if (page_cnt) VirtualFree(page_cnt, 0, MEM_RELEASE);
    }

    /* --- H40-UI-01: UiaProviderIAccessible UiaSelfPin & post-AppCall poke + UiaIAccessibleFromProvider --- */
    {
        void *page_out = alloc_page();
        void *page_var = alloc_page();
        if (page_out && page_var) {
            MockProv prov = { &g_mprov_vtbl, { &g_mfrag_vtbl, NULL }, 1, NULL, NULL, NULL, 0, 0, 0, 0, 0 };
            prov.frag.owner = &prov;
            /* 1) UiaIAccessibleFromProvider: provider makes pacc RO during get_HostRawElementProvider */
            prov.ro_page = page_out;
            prov.ro_on_host = 1;
            *(void **)page_out = (void *)(uintptr_t)0x3333;
            VARIANT *vchild = (VARIANT *)page_var;
            VariantInit(vchild);
            HRESULT hr = fnIafp(&prov, 0, (void **)page_out, vchild);
            CHECK(hr == E_INVALIDARG, "UiaIAccessibleFromProvider RO pacc returned 0x%08lx", (unsigned long)hr);
            CHECK(vchild->vt == VT_EMPTY, "pvarChild stays VT_EMPTY on RO pacc");
            protect_rw(page_out);
            prov.ro_on_host = 0;
            prov.ro_page = NULL;

            /* 2) UiaProviderIAccessible: re-entrant Release(this) inside get_accName, get_accRole, get_accState */
            for (int mode = 0; mode < 3; mode++) {
                IUnknown *acc = NULL;
                VARIANT vc; VariantInit(&vc);
                hr = fnIafp(&prov, 0, (void **)&acc, &vc);
                CHECK(hr == S_OK && acc != NULL, "UiaIAccessibleFromProvider mode=%d", mode);
                if (acc) {
                    void **avt = *(void ***)acc;
                    VARIANT self_v; VariantInit(&self_v); self_v.vt = VT_I4; self_v.lVal = 0;
                    prov.drop_target = acc;
                    if (mode == 0) {
                        BSTR name = NULL;
                        typedef HRESULT (STDMETHODCALLTYPE *FnGetAccStr)(void *, VARIANT, BSTR *);
                        hr = ((FnGetAccStr)avt[10])(acc, self_v, &name);
                        CHECK(hr == S_OK && name != NULL, "get_accName survived re-entrant self-Release");
                        if (name) SysFreeString(name);
                    } else if (mode == 1) {
                        VARIANT role; VariantInit(&role);
                        typedef HRESULT (STDMETHODCALLTYPE *FnGetAccVar)(void *, VARIANT, VARIANT *);
                        hr = ((FnGetAccVar)avt[13])(acc, self_v, &role);
                        CHECK(hr == S_OK && role.vt == VT_I4, "get_accRole survived re-entrant self-Release");
                        VariantClear(&role);
                    } else {
                        VARIANT st; VariantInit(&st);
                        typedef HRESULT (STDMETHODCALLTYPE *FnGetAccVar)(void *, VARIANT, VARIANT *);
                        hr = ((FnGetAccVar)avt[14])(acc, self_v, &st);
                        CHECK(hr == S_OK && st.vt == VT_I4, "get_accState survived re-entrant self-Release");
                        VariantClear(&st);
                    }
                    CHECK(prov.drop_target == NULL, "provider dropped UiaProviderIAccessible ref mode=%d", mode);
                }
            }

            /* 3) UiaProviderIAccessible post-AppCall RO out-pointer tests (get_accName, get_accRole, get_accState, get_accFocus, accLocation) */
            {
                IUnknown *acc = NULL;
                VARIANT vc; VariantInit(&vc);
                hr = fnIafp(&prov, 0, (void **)&acc, &vc);
                if (acc) {
                    void **avt = *(void ***)acc;
                    VARIANT self_v; VariantInit(&self_v); self_v.vt = VT_I4; self_v.lVal = 0;

                    prov.ro_page = page_out; prov.ro_on_prop = 1;
                    typedef HRESULT (STDMETHODCALLTYPE *FnGetAccStr)(void *, VARIANT, BSTR *);
                    hr = ((FnGetAccStr)avt[10])(acc, self_v, (BSTR *)page_out);
                    CHECK(hr == E_INVALIDARG, "get_accName RO out returned 0x%08lx", (unsigned long)hr);
                    protect_rw(page_out);

                    typedef HRESULT (STDMETHODCALLTYPE *FnGetAccVar)(void *, VARIANT, VARIANT *);
                    hr = ((FnGetAccVar)avt[13])(acc, self_v, (VARIANT *)page_out);
                    CHECK(hr == E_INVALIDARG, "get_accRole RO out returned 0x%08lx", (unsigned long)hr);
                    protect_rw(page_out);

                    hr = ((FnGetAccVar)avt[14])(acc, self_v, (VARIANT *)page_out);
                    CHECK(hr == E_INVALIDARG, "get_accState RO out returned 0x%08lx", (unsigned long)hr);
                    protect_rw(page_out);

                    typedef HRESULT (STDMETHODCALLTYPE *FnGetAccFocus)(void *, VARIANT *);
                    hr = ((FnGetAccFocus)avt[18])(acc, (VARIANT *)page_out);
                    CHECK(hr == E_INVALIDARG, "get_accFocus RO out returned 0x%08lx", (unsigned long)hr);
                    protect_rw(page_out);
                    prov.ro_on_prop = 0;

                    prov.ro_on_rect = 1;
                    LONG y = 0, w = 0, h = 0;
                    typedef HRESULT (STDMETHODCALLTYPE *FnAccLoc)(void *, LONG *, LONG *, LONG *, LONG *, VARIANT);
                    hr = ((FnAccLoc)avt[22])(acc, (LONG *)page_out, &y, &w, &h, self_v);
                    CHECK(hr == E_INVALIDARG, "accLocation RO out returned 0x%08lx", (unsigned long)hr);
                    protect_rw(page_out);
                    prov.ro_on_rect = 0;
                    prov.ro_page = NULL;
                    acc->lpVtbl->Release(acc);
                }
            }
            CHECK(prov.refs == 1, "MockProv refs clean after H40-UI-01 (refs=%ld)", prov.refs);
        }
        if (page_out) VirtualFree(page_out, 0, MEM_RELEASE);
        if (page_var) VirtualFree(page_var, 0, MEM_RELEASE);
    }

    /* --- H42-COM-09 & H42-COM-14: build_single_node_cache & build_scoped_cache --- */
    {
        void *page_sa = alloc_page();
        void *page_ts = alloc_page();
        if (page_sa && page_ts) {
            MockProv child = { &g_mprov_vtbl, { &g_mfrag_vtbl, NULL }, 1, NULL, NULL, NULL, 0, 0, 0, 0, 0 };
            child.frag.owner = &child;
            MockProv root = { &g_mprov_vtbl, { &g_mfrag_vtbl, NULL }, 1, &child, NULL, NULL, 0, 0, 0, 0, 0 };
            root.frag.owner = &root;
            void *hnode = NULL;
            HRESULT hr = fnNfp(&root, &hnode);
            CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider for cache tests");
            if (hnode) {
                int props[1] = { 30005 /* Name */ };
                UiaCacheReq req = { NULL, 1 /* Scope_Element */, props, 1, NULL, 0, 1 };

                /* H42-COM-09 single-node: tree_struct becomes RO during GetPropertyValue -> out_req must NOT be clobbered */
                SAFEARRAY **sa_slot = (SAFEARRAY **)page_sa;
                BSTR *ts_slot = (BSTR *)page_ts;
                *sa_slot = (SAFEARRAY *)(uintptr_t)0xCAFE;
                *ts_slot = (BSTR)(uintptr_t)0xBEEF;
                root.ro_page = page_ts; root.ro_on_prop = 1;
                hr = fnCache(hnode, &req, 0, NULL, sa_slot, ts_slot);
                CHECK(hr == E_POINTER, "UiaGetUpdatedCache single-node RO ts returned 0x%08lx", (unsigned long)hr);
                CHECK(*sa_slot == NULL, "single-node out_req stays NULL (not dangling sa), got %p", (void *)*sa_slot);
                protect_rw(page_ts);

                /* H42-COM-09 scoped (Scope_Subtree = 7): tree_struct becomes RO -> out_req must NOT be clobbered */
                req.Scope = 7;
                *sa_slot = (SAFEARRAY *)(uintptr_t)0xCAFE;
                *ts_slot = (BSTR)(uintptr_t)0xBEEF;
                hr = fnCache(hnode, &req, 0, NULL, sa_slot, ts_slot);
                CHECK(hr == E_POINTER, "UiaGetUpdatedCache scoped RO ts returned 0x%08lx", (unsigned long)hr);
                CHECK(*sa_slot == NULL, "scoped out_req stays NULL (not dangling sa), got %p", (void *)*sa_slot);
                protect_rw(page_ts);
                root.ro_on_prop = 0; root.ro_page = NULL;

                /* H42-COM-14 single-node SEH unwind during GetPropertyValue */
                LONG root_refs_before = root.refs, child_refs_before = child.refs;
                req.Scope = 1;
                root.prop_calls = 0; root.unwind_on_prop = 1;
                InterlockedExchange(&g_veh_armed, 1);
                if (setjmp(g_jb) == 0) {
                    fnCache(hnode, &req, 0, NULL, sa_slot, ts_slot);
                    CHECK(0, "expected SEH unwind in build_single_node_cache");
                }
                InterlockedExchange(&g_veh_armed, 0);
                CHECK(root.refs == root_refs_before, "single-node SEH unwind released sa/node refs (%ld==%ld)", root.refs, root_refs_before);

                /* H42-COM-14 scoped SEH unwind during child GetPropertyValue */
                req.Scope = 7;
                child.prop_calls = 0; child.unwind_on_prop = 1;
                InterlockedExchange(&g_veh_armed, 1);
                if (setjmp(g_jb) == 0) {
                    fnCache(hnode, &req, 0, NULL, sa_slot, ts_slot);
                    CHECK(0, "expected SEH unwind in build_scoped_cache");
                }
                InterlockedExchange(&g_veh_armed, 0);
                CHECK(root.refs == root_refs_before && child.refs == child_refs_before,
                      "scoped SEH unwind released sa & UiaNode refs (root %ld==%ld, child %ld==%ld)",
                      root.refs, root_refs_before, child.refs, child_refs_before);

                fnNrel(hnode);
            }
            CHECK(root.refs == 1 && child.refs == 1, "cache test providers refs back to 1 (%ld, %ld)", root.refs, child.refs);
        }
        if (page_sa) VirtualFree(page_sa, 0, MEM_RELEASE);
        if (page_ts) VirtualFree(page_ts, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 6-7. p2_web_script_classes.cpp (H40-UNW-02, H41-SAT-03, H41-MEM-07)
 * ========================================================================= */
static const GUID kCLSID_Dictionary =
    { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
static const GUID kCLSID_FileSystemObject =
    { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
static const GUID kCLSID_WshShell =
    { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A, 0x42, 0x98, 0x42, 0x4B, 0x88, 0xAF, 0xB8 } };
static const GUID kCLSID_WshNetwork =
    { 0x093FF999, 0x1EA0, 0x4079, { 0x95, 0x25, 0x96, 0x14, 0xC3, 0x50, 0x4B, 0x74 } };
static const GUID kCLSID_VBScriptRegExp =
    { 0x3F4DACA4, 0x160D, 0x11D2, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };
static const GUID kCLSID_ScriptControl =
    { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID kIID_IScriptControl =
    { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID kCLSID_JScript =
    { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID kIID_IActiveScript =
    { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse =
    { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID kIID_IActiveScriptParse =
    { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID kIID_IActiveScriptSite =
    { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID kIID_IDispatchEx =
    { 0xA6EF9860, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };

typedef struct MockSite MockSite;
typedef struct MockSiteVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockSite *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockSite *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockSite *);
    HRESULT (STDMETHODCALLTYPE *GetLCID)(MockSite *, LCID *);
    HRESULT (STDMETHODCALLTYPE *GetItemInfo)(MockSite *, LPCOLESTR, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetDocVersionString)(MockSite *, BSTR *);
    HRESULT (STDMETHODCALLTYPE *OnScriptTerminate)(MockSite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (STDMETHODCALLTYPE *OnStateChange)(MockSite *, DWORD);
    HRESULT (STDMETHODCALLTYPE *OnScriptError)(MockSite *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *OnEnterScript)(MockSite *);
    HRESULT (STDMETHODCALLTYPE *OnLeaveScript)(MockSite *);
} MockSiteVtbl;
struct MockSite {
    const MockSiteVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *host_obj;
};
static HRESULT STDMETHODCALLTYPE ms_qi(MockSite *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IActiveScriptSite)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_add(MockSite *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE ms_rel(MockSite *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE ms_lcid(MockSite *s, LCID *l) { (void)s; if (l) *l = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_item(MockSite *s, LPCOLESTR nm, DWORD mask, IUnknown **ppu, ITypeInfo **ppt)
{
    (void)nm;
    if (ppt) *ppt = NULL;
    if ((mask & 1) && ppu && s->host_obj) {
        *ppu = s->host_obj;
        s->host_obj->lpVtbl->AddRef(s->host_obj);
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT STDMETHODCALLTYPE ms_ver(MockSite *s, BSTR *b) { (void)s; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_term(MockSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_state(MockSite *s, DWORD st) { (void)s; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_err(MockSite *s, IUnknown *e) { (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_enter(MockSite *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_leave(MockSite *s) { (void)s; return S_OK; }
static const MockSiteVtbl g_ms_vtbl = { ms_qi, ms_add, ms_rel, ms_lcid, ms_item, ms_ver, ms_term, ms_state, ms_err, ms_enter, ms_leave };

/* Evil IDispatch that can drop a target COM object, protect a page RO, or return a value on DISPID_VALUE */
typedef struct EvilDisp EvilDisp;
typedef struct EvilDispVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(EvilDisp *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(EvilDisp *);
    ULONG   (STDMETHODCALLTYPE *Release)(EvilDisp *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(EvilDisp *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(EvilDisp *, UINT, LCID, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(EvilDisp *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(EvilDisp *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} EvilDispVtbl;

struct EvilDisp {
    const EvilDispVtbl *lpVtbl;
    volatile LONG refs;
    IUnknown *drop_target;
    int drop_on_invoke;
    int drop_on_addref;
    void *ro_page;
    int ro_on_invoke;
    int ro_on_addref_n;
    volatile LONG addrefs;
    int ret_is_str;
    LONG ret_i4;
    const WCHAR *ret_str;
};

static HRESULT STDMETHODCALLTYPE ed_qi(EvilDisp *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        *o = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ed_add(EvilDisp *s)
{
    LONG n = InterlockedIncrement(&s->addrefs);
    if (s->drop_on_addref && s->drop_target) {
        IUnknown *t = s->drop_target;
        s->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (s->ro_page && s->ro_on_addref_n > 0 && n == s->ro_on_addref_n)
        protect_ro(s->ro_page);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG STDMETHODCALLTYPE ed_rel(EvilDisp *s)
{ return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE ed_gtic(EvilDisp *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ed_gti(EvilDisp *s, UINT i, LCID l, ITypeInfo **t)
{ (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ed_gion(EvilDisp *s, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *ids)
{ (void)s; (void)r; (void)nm; (void)c; (void)l; (void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT STDMETHODCALLTYPE ed_inv(EvilDisp *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *ex, UINT *ae)
{
    (void)r; (void)l; (void)f; (void)p; (void)ex; (void)ae;
    if (id != DISPID_VALUE) return DISP_E_MEMBERNOTFOUND;
    if (s->drop_on_invoke && s->drop_target) {
        IUnknown *t = s->drop_target;
        s->drop_target = NULL;
        t->lpVtbl->Release(t);
    }
    if (s->ro_page && s->ro_on_invoke) protect_ro(s->ro_page);
    if (res) {
        VariantInit(res);
        if (s->ret_is_str) {
            res->vt = VT_BSTR;
            res->bstrVal = SysAllocString(s->ret_str ? s->ret_str : L"");
        } else {
            res->vt = VT_I4;
            res->lVal = s->ret_i4;
        }
    }
    return S_OK;
}
static const EvilDispVtbl g_ed_vtbl = { ed_qi, ed_add, ed_rel, ed_gtic, ed_gti, ed_gion, ed_inv };

static HRESULT disp_invoke_simple(IDispatch *d, DISPID id, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    static const GUID kNullGuid = { 0 };
    DISPPARAMS dp = { args, NULL, nargs, 0 };
    DISPID putid = DISPID_PROPERTYPUT;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        dp.rgdispidNamedArgs = &putid;
        dp.cNamedArgs = 1;
    }
    return d->lpVtbl->Invoke(d, id, &kNullGuid, 0, flags, &dp, res, NULL, NULL);
}

static void test_p2ws(void)
{
    void *page_out = alloc_page();
    CHECK(page_out != NULL, "alloc page_out for p2ws");
    if (!page_out) return;

    /* --- H40-UNW-02: LiveEnum::Next (Dictionary _NewEnum) RO rgVar rollback & no guest re-read --- */
    {
        IDispatch *dict = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&dict);
        CHECK(hr == S_OK && dict != NULL, "CoCreateInstance Dictionary");
        if (dict) {
            EvilDisp k1 = { &g_ed_vtbl, 1, NULL, 0, 0, NULL, 0, 0, 0, 0, 0, NULL };
            EvilDisp k2 = { &g_ed_vtbl, 1, NULL, 0, 0, NULL, 0, 0, 0, 0, 0, NULL };
            VARIANT add_args[2];
            VariantInit(&add_args[0]); VariantInit(&add_args[1]);
            add_args[0].vt = VT_I4; add_args[0].lVal = 10;
            add_args[1].vt = VT_DISPATCH; add_args[1].pdispVal = (IDispatch *)&k1;
            hr = disp_invoke_simple(dict, 1 /* Add */, DISPATCH_METHOD, add_args, 2, NULL);
            CHECK(hr == S_OK, "Dict::Add k1 hr=0x%08lx", (unsigned long)hr);
            add_args[0].lVal = 20;
            add_args[1].pdispVal = (IDispatch *)&k2;
            hr = disp_invoke_simple(dict, 1 /* Add */, DISPATCH_METHOD, add_args, 2, NULL);
            CHECK(hr == S_OK, "Dict::Add k2 hr=0x%08lx", (unsigned long)hr);

            VARIANT ev; VariantInit(&ev);
            hr = disp_invoke_simple(dict, -4 /* _NewEnum */, DISPATCH_PROPERTYGET | DISPATCH_METHOD, NULL, 0, &ev);
            CHECK(hr == S_OK && ev.vt == VT_UNKNOWN && ev.punkVal != NULL, "Dict::_NewEnum");
            if (hr == S_OK && ev.vt == VT_UNKNOWN && ev.punkVal) {
                IEnumVARIANT *en = NULL;
                hr = ev.punkVal->lpVtbl->QueryInterface(ev.punkVal, &IID_IEnumVARIANT, (void **)&en);
                CHECK(hr == S_OK && en != NULL, "QI IEnumVARIANT");
                if (en) {
                    /* Make rgVar page RO during k2->AddRef: Next must return E_POINTER, fetched=0, cursor rolled back, k1/k2 released */
                    VARIANT *rg = (VARIANT *)page_out;
                    ULONG fetched = 99;
                    LONG r1_before = k1.refs, r2_before = k2.refs;
                    k2.ro_page = page_out;
                    k2.ro_on_addref_n = (int)k2.addrefs + 1;
                    hr = en->lpVtbl->Next(en, 2, rg, &fetched);
                    CHECK(hr == E_POINTER, "LiveEnum::Next RO rgVar returned 0x%08lx", (unsigned long)hr);
                    CHECK(fetched == 0, "LiveEnum::Next RO rgVar rolled back fetched=%lu", (unsigned long)fetched);
                    CHECK(k1.refs == r1_before && k2.refs == r2_before,
                          "LiveEnum::Next released staged COM refs (%ld==%ld, %ld==%ld)", k1.refs, r1_before, k2.refs, r2_before);
                    protect_rw(page_out);
                    k2.ro_page = NULL;

                    /* Now Next succeeds from rolled-back cursor and yields both keys */
                    hr = en->lpVtbl->Next(en, 2, rg, &fetched);
                    CHECK(hr == S_OK && fetched == 2, "LiveEnum::Next after rollback yielded 2 (hr=0x%08lx, fetched=%lu)", (unsigned long)hr, (unsigned long)fetched);
                    for (ULONG i = 0; i < fetched; i++) VariantClear(&rg[i]);
                    en->lpVtbl->Release(en);
                }
            }
            VariantClear(&ev);
            dict->lpVtbl->Release(dict);
            CHECK(k1.refs == 1 && k2.refs == 1, "Dict key refs back to 1 (%ld, %ld)", k1.refs, k2.refs);
        }
    }

    /* --- H41-SAT-03 #1: DictionaryObj::Invoke(9 put_CompareMode) + post-AppCall RO out on get_Item/Keys/Items/HashVal/Exists --- */
    {
        IDispatch *dict = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&dict);
        if (hr == S_OK && dict) {
            EvilDisp k = { &g_ed_vtbl, 1, NULL, 0, 0, NULL, 0, 0, 0, 0, 0, NULL };
            EvilDisp v = { &g_ed_vtbl, 1, NULL, 0, 0, NULL, 0, 0, 0, 0, 0, NULL };
            VARIANT add_args[2];
            VariantInit(&add_args[0]); VariantInit(&add_args[1]);
            add_args[0].vt = VT_DISPATCH; add_args[0].pdispVal = (IDispatch *)&v;
            add_args[1].vt = VT_DISPATCH; add_args[1].pdispVal = (IDispatch *)&k;
            hr = disp_invoke_simple(dict, 1 /* Add */, DISPATCH_METHOD, add_args, 2, NULL);
            CHECK(hr == S_OK, "Dict::Add for RO out tests");

            /* Keys -> RO pKeysArray during k->AddRef */
            LONG kr = k.refs;
            k.ro_page = page_out; k.ro_on_addref_n = (int)k.addrefs + 1;
            hr = disp_invoke_simple(dict, 6 /* Keys */, DISPATCH_METHOD, NULL, 0, (VARIANT *)page_out);
            CHECK(hr == E_POINTER, "Dict::Keys RO out returned 0x%08lx", (unsigned long)hr);
            CHECK(k.refs == kr, "Dict::Keys released SAFEARRAY ref on RO out (%ld==%ld)", k.refs, kr);
            protect_rw(page_out); k.ro_page = NULL;

            /* Items -> RO pItemsArray during v->AddRef */
            LONG vr = v.refs;
            v.ro_page = page_out; v.ro_on_addref_n = (int)v.addrefs + 1;
            hr = disp_invoke_simple(dict, 4 /* Items */, DISPATCH_METHOD, NULL, 0, (VARIANT *)page_out);
            CHECK(hr == E_POINTER, "Dict::Items RO out returned 0x%08lx", (unsigned long)hr);
            CHECK(v.refs == vr, "Dict::Items released SAFEARRAY ref on RO out (%ld==%ld)", v.refs, vr);
            protect_rw(page_out); v.ro_page = NULL;

            /* get_Item -> RO pRetItem during v->AddRef */
            VARIANT karg; VariantInit(&karg); karg.vt = VT_DISPATCH; karg.pdispVal = (IDispatch *)&k;
            v.ro_page = page_out; v.ro_on_addref_n = (int)v.addrefs + 1;
            hr = disp_invoke_simple(dict, 0 /* Item */, DISPATCH_PROPERTYGET, &karg, 1, (VARIANT *)page_out);
            CHECK(hr == E_POINTER, "Dict::get_Item RO out returned 0x%08lx", (unsigned long)hr);
            CHECK(v.refs == vr, "Dict::get_Item released copied ref on RO out (%ld==%ld)", v.refs, vr);
            protect_rw(page_out); v.ro_page = NULL;
            dict->lpVtbl->Release(dict);
            CHECK(k.refs == 1 && v.refs == 1, "Dict RO out test refs clean (%ld, %ld)", k.refs, v.refs);
        }

        dict = NULL;
        hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&dict);
        if (hr == S_OK && dict) {
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)dict, 1, 0, NULL, 0, 0, 0, 0, 1, NULL };
            VARIANT arg; VariantInit(&arg); arg.vt = VT_DISPATCH; arg.pdispVal = (IDispatch *)&ed;
            hr = disp_invoke_simple(dict, 9 /* CompareMode */, DISPATCH_PROPERTYPUT, &arg, 1, NULL);
            CHECK(hr == S_OK, "DictionaryObj::Invoke(put_CompareMode) survived self-Release hr=0x%08lx", (unsigned long)hr);
            CHECK(ed.drop_target == NULL, "DictionaryObj released inside Invoke");
        }
    }

    /* --- H41-SAT-03 #2: FileSystemObjectObj::Invoke(BuildPath) re-entrant self-Release + RO res --- */
    {
        IDispatch *fso = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso);
        if (hr == S_OK && fso) {
            EvilDisp ed1 = { &g_ed_vtbl, 1, (IUnknown *)fso, 1, 0, page_out, 1, 0, 0, 1, 0, L"C:\\a" };
            VARIANT args[2];
            VariantInit(&args[0]); VariantInit(&args[1]);
            args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"b.txt");
            args[1].vt = VT_DISPATCH; args[1].pdispVal = (IDispatch *)&ed1;
            hr = disp_invoke_simple(fso, 0x2710 /* BuildPath */, DISPATCH_METHOD, args, 2, (VARIANT *)page_out);
            CHECK(hr == E_POINTER, "FSO::Invoke(BuildPath) RO res returned 0x%08lx", (unsigned long)hr);
            CHECK(ed1.drop_target == NULL, "FSO released inside Invoke");
            protect_rw(page_out);
            VariantClear(&args[0]);
        }
    }

    /* --- H41-SAT-03 #3 & #4: WshShellObj::Invoke & WshCollectionObj::Item --- */
    {
        IDispatch *sh = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_WshShell, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sh);
        if (hr == S_OK && sh) {
            /* Get SpecialFolders (WshCollectionObj) first */
            VARIANT sf; VariantInit(&sf);
            hr = disp_invoke_simple(sh, 0x64 /* SpecialFolders */, DISPATCH_PROPERTYGET, NULL, 0, &sf);
            CHECK(hr == S_OK && sf.vt == VT_DISPATCH && sf.pdispVal != NULL, "WshShell.SpecialFolders");
            if (hr == S_OK && sf.vt == VT_DISPATCH && sf.pdispVal) {
                IDispatch *col = sf.pdispVal;
                void **cvt = *(void ***)col;
                typedef HRESULT (STDMETHODCALLTYPE *FnWshColItem)(void *, VARIANT *, VARIANT *);
                EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)col, 1, 0, page_out, 1, 0, 0, 0, 0, NULL };
                VARIANT idx; VariantInit(&idx); idx.vt = VT_DISPATCH; idx.pdispVal = (IDispatch *)&ed;
                hr = ((FnWshColItem)cvt[7])(col, &idx, (VARIANT *)page_out);
                CHECK(hr == E_POINTER, "WshCollectionObj::Item RO out returned 0x%08lx", (unsigned long)hr);
                CHECK(ed.drop_target == NULL, "WshCollectionObj released inside Item");
                protect_rw(page_out);
                sf.pdispVal = NULL; sf.vt = VT_EMPTY;
            }
            /* WshShellObj::Invoke(ExpandEnvironmentStrings) self-Release + RO res */
            EvilDisp ed2 = { &g_ed_vtbl, 1, (IUnknown *)sh, 1, 0, page_out, 1, 0, 0, 1, 0, L"hello" };
            VARIANT arg; VariantInit(&arg); arg.vt = VT_DISPATCH; arg.pdispVal = (IDispatch *)&ed2;
            hr = disp_invoke_simple(sh, 0x3ee /* ExpandEnvironmentStrings */, DISPATCH_METHOD, &arg, 1, (VARIANT *)page_out);
            CHECK(hr == E_POINTER, "WshShell::Invoke RO res returned 0x%08lx", (unsigned long)hr);
            CHECK(ed2.drop_target == NULL, "WshShell released inside Invoke");
            protect_rw(page_out);
        }
    }

    /* --- H41-SAT-03 #5: WshNetworkObj::Invoke --- */
    {
        IDispatch *net = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_WshNetwork, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&net);
        if (hr == S_OK && net) {
            EvilDisp ed = { &g_ed_vtbl, 1, (IUnknown *)net, 1, 0, NULL, 0, 0, 0, 1, 0, L"DummyPrinter" };
            VARIANT arg; VariantInit(&arg); arg.vt = VT_DISPATCH; arg.pdispVal = (IDispatch *)&ed;
            hr = disp_invoke_simple(net, 0x7d3 /* SetDefaultPrinter */, DISPATCH_METHOD, &arg, 1, NULL);
            CHECK(ed.drop_target == NULL, "WshNetwork released inside Invoke (hr=0x%08lx)", (unsigned long)hr);
        }
    }

    /* --- H41-SAT-03 #6, #7, #8, #9: RegExpObj::{Invoke,Replace}, MatchCollectionObj::Invoke, SubMatchesObj::Invoke --- */
    {
        IDispatch *re = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_VBScriptRegExp, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&re);
        CHECK(hr == S_OK && re != NULL, "CoCreateInstance VBScriptRegExp");
        if (hr == S_OK && re) {
            VARIANT pat; VariantInit(&pat); pat.vt = VT_BSTR; pat.bstrVal = SysAllocString(L"(a)(b)");
            hr = disp_invoke_simple(re, 10001 /* Pattern */, DISPATCH_PROPERTYPUT, &pat, 1, NULL);
            VariantClear(&pat);
            CHECK(hr == S_OK, "RegExp::put_Pattern");

            /* Execute("ab") -> MatchCollection -> SubMatches */
            VARIANT src; VariantInit(&src); src.vt = VT_BSTR; src.bstrVal = SysAllocString(L"ab");
            VARIANT mc_v; VariantInit(&mc_v);
            hr = disp_invoke_simple(re, 10004 /* Execute */, DISPATCH_METHOD, &src, 1, &mc_v);
            CHECK(hr == S_OK && mc_v.vt == VT_DISPATCH && mc_v.pdispVal != NULL, "RegExp::Execute");
            if (hr == S_OK && mc_v.vt == VT_DISPATCH && mc_v.pdispVal) {
                /* Get Match[0] -> SubMatches first before self-releasing mc */
                VARIANT idx0; VariantInit(&idx0); idx0.vt = VT_I4; idx0.lVal = 0;
                VARIANT m_v; VariantInit(&m_v);
                hr = disp_invoke_simple(mc_v.pdispVal, 0 /* Item */, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &idx0, 1, &m_v);
                CHECK(hr == S_OK && m_v.vt == VT_DISPATCH && m_v.pdispVal != NULL, "MatchCollection[0]");
                if (hr == S_OK && m_v.vt == VT_DISPATCH && m_v.pdispVal) {
                    VARIANT sm_v; VariantInit(&sm_v);
                    hr = disp_invoke_simple(m_v.pdispVal, 10003 /* SubMatches */, DISPATCH_PROPERTYGET, NULL, 0, &sm_v);
                    CHECK(hr == S_OK && sm_v.vt == VT_DISPATCH && sm_v.pdispVal != NULL, "Match.SubMatches");
                    if (hr == S_OK && sm_v.vt == VT_DISPATCH && sm_v.pdispVal) {
                        /* SubMatchesObj::Invoke(0) re-entrant self-Release + RO pvarRes */
                        EvilDisp ed_sm = { &g_ed_vtbl, 1, (IUnknown *)sm_v.pdispVal, 1, 0, page_out, 1, 0, 0, 0, 0, NULL };
                        VARIANT a; VariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&ed_sm;
                        hr = disp_invoke_simple(sm_v.pdispVal, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &a, 1, (VARIANT *)page_out);
                        CHECK(hr == E_POINTER, "SubMatchesObj::Invoke RO pvarRes returned 0x%08lx", (unsigned long)hr);
                        CHECK(ed_sm.drop_target == NULL, "SubMatchesObj released inside Invoke");
                        protect_rw(page_out);
                        sm_v.pdispVal = NULL; sm_v.vt = VT_EMPTY;
                    }
                    VariantClear(&m_v);
                }
                /* MatchCollectionObj::Invoke(0) re-entrant self-Release + RO pvarRes */
                EvilDisp ed_mc = { &g_ed_vtbl, 1, (IUnknown *)mc_v.pdispVal, 1, 0, page_out, 1, 0, 0, 0, 0, NULL };
                VARIANT a; VariantInit(&a); a.vt = VT_DISPATCH; a.pdispVal = (IDispatch *)&ed_mc;
                hr = disp_invoke_simple(mc_v.pdispVal, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &a, 1, (VARIANT *)page_out);
                CHECK(hr == E_POINTER, "MatchCollectionObj::Invoke RO pvarRes returned 0x%08lx", (unsigned long)hr);
                CHECK(ed_mc.drop_target == NULL, "MatchCollectionObj released inside Invoke");
                protect_rw(page_out);
                mc_v.pdispVal = NULL; mc_v.vt = VT_EMPTY;
            }
            VariantClear(&src);

            /* RegExpObj::Replace direct vtable (slot 17) re-entrant self-Release + RO pDestString */
            {
                void **rvt = *(void ***)re;
                typedef HRESULT (STDMETHODCALLTYPE *FnReplace)(void *, BSTR, VARIANT, BSTR *);
                re->lpVtbl->AddRef(re); /* keep extra ref for Invoke test below */
                EvilDisp ed_r = { &g_ed_vtbl, 1, (IUnknown *)re, 1, 0, page_out, 1, 0, 0, 1, 0, L"X" };
                VARIANT rep; VariantInit(&rep); rep.vt = VT_DISPATCH; rep.pdispVal = (IDispatch *)&ed_r;
                BSTR s = SysAllocString(L"ab");
                hr = ((FnReplace)rvt[17])(re, s, rep, (BSTR *)page_out);
                SysFreeString(s);
                CHECK(hr == E_POINTER, "RegExpObj::Replace RO out returned 0x%08lx", (unsigned long)hr);
                CHECK(ed_r.drop_target == NULL, "RegExpObj released inside Replace");
                protect_rw(page_out);
            }

            /* RegExpObj::Invoke(10006 Replace) re-entrant self-Release + RO res */
            {
                EvilDisp ed_i = { &g_ed_vtbl, 1, (IUnknown *)re, 1, 0, page_out, 1, 0, 0, 1, 0, L"Y" };
                VARIANT args[2];
                VariantInit(&args[0]); VariantInit(&args[1]);
                args[0].vt = VT_DISPATCH; args[0].pdispVal = (IDispatch *)&ed_i;
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"ab");
                hr = disp_invoke_simple(re, 10006 /* Replace */, DISPATCH_METHOD, args, 2, (VARIANT *)page_out);
                CHECK(hr == E_POINTER, "RegExpObj::Invoke(Replace) RO res returned 0x%08lx", (unsigned long)hr);
                CHECK(ed_i.drop_target == NULL, "RegExpObj released inside Invoke");
                protect_rw(page_out);
                VariantClear(&args[1]);
            }
        }
    }

    /* --- H41-SAT-03 #10: ScriptModuleCollectionObj::get_Item (msscript.ocx is 32-bit WOW64-only) --- */
#ifndef _WIN64
    {
        IUnknown *sc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
        CHECK(hr == S_OK && sc != NULL, "CoCreateInstance ScriptControl");
        if (hr == S_OK && sc) {
            void **svt = *(void ***)sc;
            typedef HRESULT (STDMETHODCALLTYPE *FnPutLang)(void *, BSTR);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetMods)(void *, IUnknown **);
            BSTR lang = SysAllocString(L"JScript");
            hr = ((FnPutLang)svt[8])(sc, lang);
            SysFreeString(lang);
            CHECK(hr == S_OK, "ScriptControl::put_Language(JScript) hr=0x%08lx", (unsigned long)hr);

            IUnknown *mods = NULL;
            hr = ((FnGetMods)svt[19])(sc, &mods);
            CHECK(hr == S_OK && mods != NULL, "ScriptControl::get_Modules");
            if (mods) {
                void **mvt = *(void ***)mods;
                typedef HRESULT (STDMETHODCALLTYPE *FnModItem)(void *, VARIANT, void **);
                EvilDisp ed = { &g_ed_vtbl, 1, mods, 1, 0, page_out, 1, 0, 0, 0, 1, NULL };
                VARIANT idx; VariantInit(&idx); idx.vt = VT_DISPATCH; idx.pdispVal = (IDispatch *)&ed;
                hr = ((FnModItem)mvt[8])(mods, idx, (void **)page_out);
                CHECK(hr == E_POINTER, "ScriptModuleCollectionObj::get_Item RO ppmod returned 0x%08lx", (unsigned long)hr);
                CHECK(ed.drop_target == NULL, "ScriptModuleCollectionObj released inside get_Item");
                protect_rw(page_out);
            }
            sc->lpVtbl->Release(sc);
        }
    }
#endif

    /* --- H41-MEM-07: ScriptDispatchObj::GetDispID (dual-arch via JScript ActiveScript) --- */
    {
        IUnknown *as = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&as);
        CHECK(hr == S_OK && as != NULL, "CoCreateInstance JScript hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && as) {
            IUnknown *asp = NULL;
            hr = as->lpVtbl->QueryInterface(as, &kIID_IActiveScriptParse, (void **)&asp);
            CHECK(hr == S_OK && asp != NULL, "QI IActiveScriptParse");
            if (asp) {
                void **asvt = *(void ***)as;
                void **apvt = *(void ***)asp;
                typedef HRESULT (STDMETHODCALLTYPE *FnSetSite)(void *, void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnSetState)(void *, DWORD);
                typedef HRESULT (STDMETHODCALLTYPE *FnClose)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnAddItem)(void *, LPCOLESTR, DWORD);
                typedef HRESULT (STDMETHODCALLTYPE *FnInitNew)(void *);
                typedef HRESULT (STDMETHODCALLTYPE *FnParse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);

                EvilDisp proto_val = { &g_ed_vtbl, 1, NULL, 0, 0, NULL, 0, 0, 0, 0, 0, NULL };
                MockSite site = { &g_ms_vtbl, 1, (IUnknown *)&proto_val };
                CHECK(((FnSetSite)asvt[3])(as, &site) == S_OK, "SetScriptSite");
                CHECK(((FnInitNew)apvt[3])(asp) == S_OK, "InitNew");
                CHECK(((FnAddItem)asvt[8])(as, L"hostObj", 2 /* SCRIPTITEM_ISVISIBLE */) == S_OK, "AddNamedItem");
                CHECK(((FnSetState)asvt[5])(as, 1 /* SCRIPTSTATE_STARTED */) == S_OK, "SetScriptState");

                VARIANT child_v; VariantInit(&child_v);
                hr = ((FnParse)apvt[5])(asp,
                    L"(function(){ function P(){} P.prototype.inh = hostObj; return new P(); })()",
                    NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &child_v, NULL);
                CHECK(hr == S_OK && child_v.vt == VT_DISPATCH && child_v.pdispVal != NULL,
                      "JScript child object with inherited hostObj hr=0x%08lx vt=%u", (unsigned long)hr, child_v.vt);
                if (hr == S_OK && child_v.vt == VT_DISPATCH && child_v.pdispVal) {
                    IUnknown *dex = NULL;
                    hr = child_v.pdispVal->lpVtbl->QueryInterface(child_v.pdispVal, &kIID_IDispatchEx, (void **)&dex);
                    CHECK(hr == S_OK && dex != NULL, "QI IDispatchEx on ScriptDispatchObj");
                    VariantClear(&child_v); /* dex holds the only guest ref on child ScriptDispatchObj */
                    if (dex) {
                        void **dvt = *(void ***)dex;
                        typedef HRESULT (STDMETHODCALLTYPE *FnGetDispID)(void *, BSTR, DWORD, DISPID *);
                        proto_val.drop_target = dex;
                        proto_val.drop_on_addref = 1;
                        proto_val.ro_page = page_out;
                        proto_val.ro_on_addref_n = (int)proto_val.addrefs + 1;
                        BSTR pname = SysAllocString(L"inh");
                        hr = ((FnGetDispID)dvt[7])(dex, pname, 0, (DISPID *)page_out);
                        SysFreeString(pname);
                        CHECK(hr == E_POINTER, "ScriptDispatchObj::GetDispID RO pid returned 0x%08lx", (unsigned long)hr);
                        CHECK(proto_val.drop_target == NULL, "ScriptDispatchObj released inside GetDispID");
                        protect_rw(page_out);
                    }
                }
                ((FnClose)asvt[7])(as);
                asp->lpVtbl->Release(asp);
            }
            as->lpVtbl->Release(as);
        }
    }

    VirtualFree(page_out, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, unwind_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_rtworkq_unref_queue();
    test_uiautomation();
    test_p2ws();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        printf("TEST_H42_P0_UIA_RTWQ_P2WS_1440 FAILED (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H42_P0_UIA_RTWQ_P2WS_1440 OK\n");
    return 0;
}
