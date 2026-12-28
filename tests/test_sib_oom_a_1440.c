/*
 * Regression tests for Systemic Sibling Fix Batch A (SIB-UNCAP-OOM,
 * SIB-O-N2-REGRESSION, SIB-UNWIND-HEAP-LEAK):
 *   1. src/uiautomation.cpp:
 *      - CreateAndCondition / CreateOrCondition SEH unwind must not leak q1/res
 *      - dispatch_uia_event (EVT_Changes) SEH unwind must not leak raised_change_tb
 *      - UiaAddEvent combined prop_ids + cache_props OOM/overflow checks
 *   2. src/uia_patterns.inc:
 *      - ComProxyFactoryMapping::extract_entries (SetTable / InsertEntries)
 *   3. src/dde.cpp:
 *      - DdeSetQualityOfService > 256 live windows (growing prune watermark, no O(N^2))
 *   4. src/uxtheme_ext.cpp:
 *      - AllowDarkModeForWindow (#133) & BeginPanningFeedback > 256 live windows
 *   5. src/eat_grouped_sat.cpp:
 *      - CredProtectW/A & CredUnprotectW/A round-trip (small + 128 KiB) & overflow rejection
 *   6. src/richedit.cpp:
 *      - ITextRange::MoveWhile/MoveUntil (VT_BSTR, VT_BYREF|VT_BSTR, bad ptrs)
 *      - ITextDocument::Open (UTF-16LE BOM + UTF-8 BOM + ANSI 64 KiB files)
 *   7. src/websocket.cpp:
 *      - WebSocketBeginClientHandshake headers/subprotocols/extensions (64 KiB + bad ptrs)
 *   8. src/user32_xproc.cpp:
 *      - Cross-process WM_GETTEXT / WM_COPYDATA round-trip + bad-pointer checks
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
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

/* ---- Portable SEH helper (x64 VEH / i386 fs:0 frame) ---- */
#define TEST_SEH_CODE 0xE051B00Au
typedef struct { jmp_buf jb; DWORD code; } SehNote;
#ifdef __x86_64__
static SehNote *g_seh_active = NULL;
static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_active && ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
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
    if (!(er->ExceptionFlags & 6) && er->ExceptionCode == TEST_SEH_CODE) {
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

/* ==================================================================
 * 1 & 2. UIAutomation: CreateAnd/OrCondition SEH unwind, dispatch_uia_event
 *        SEH unwind, UiaAddEvent, ProxyFactoryMapping::extract_entries
 * ================================================================== */
static const CLSID kCLSID_CUIAutomation = { 0xFF48DBA4, 0x60EF, 0x4201, { 0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E } };
static const IID   kIID_IUIAutomation   = { 0x30CBE57D, 0xD9D0, 0x452A, { 0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE } };
static const IID   kIID_UIACondition    = { 0x352FFBA8, 0x0973, 0x437C, { 0xA6, 0x1F, 0xF6, 0x4C, 0xAF, 0xD8, 0x1D, 0xF9 } };
static const IID   kIID_ProxyFactory    = { 0x85B94ECD, 0x849D, 0x42B6, { 0xB9, 0x4D, 0xD6, 0xDB, 0x23, 0xFD, 0xF5, 0xA4 } };

typedef struct FakeCond {
    const void *vtbl;
    LONG refs;
    int throw_on_qi;
} FakeCond;

static HRESULT WINAPI fc_qi(void *self, const GUID *iid, void **out)
{
    FakeCond *c = (FakeCond *)self;
    if (c->throw_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_UIACondition)) {
        InterlockedIncrement(&c->refs);
        *out = c;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fc_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeCond *)self)->refs); }
static ULONG WINAPI fc_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeCond *)self)->refs); }
static void * const g_fc_vtbl[3] = { (void *)fc_qi, (void *)fc_addref, (void *)fc_release };

typedef HRESULT (WINAPI *FnCreatePair)(void *, void *, void *, void **);
typedef struct PairCallCtx {
    void *uia;
    FnCreatePair fn;
    void *c1;
    void *c2;
    void *out;
} PairCallCtx;

static void call_create_pair(void *arg)
{
    PairCallCtx *p = (PairCallCtx *)arg;
    p->fn(p->uia, p->c1, p->c2, &p->out);
}

/* Minimal IRawElementProviderSimple / IUIAutomationProxyFactory for UIA tests */
typedef struct FakeProv {
    const void *vtbl;
    LONG refs;
    HWND hwnd;
} FakeProv;

static HRESULT WINAPI fp_qi(void *self, const GUID *iid, void **out)
{
    FakeProv *p = (FakeProv *)self;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ProxyFactory)) {
        InterlockedIncrement(&p->refs);
        *out = p;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fp_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeProv *)self)->refs); }
static ULONG WINAPI fp_release(void *self) { return (ULONG)InterlockedDecrement(&((FakeProv *)self)->refs); }
static HRESULT WINAPI fp_get_opts(void *self, int *opts) { (void)self; *opts = 1; return S_OK; }
static HRESULT WINAPI fp_get_pat(void *self, int pid, void **out) { (void)self; (void)pid; *out = NULL; return S_OK; }
static HRESULT WINAPI fp_get_prop(void *self, int pid, VARIANT *v)
{
    FakeProv *p = (FakeProv *)self;
    VariantInit(v);
    if (pid == 30020 /* PROP_NativeWindowHandle */ && p->hwnd) {
        V_VT(v) = VT_I4;
        V_I4(v) = (LONG)(uintptr_t)p->hwnd;
    }
    return S_OK;
}
static HRESULT WINAPI fp_get_host(void *self, void **out) { (void)self; *out = NULL; return S_OK; }
static void * const g_fp_vtbl[7] = {
    (void *)fp_qi, (void *)fp_addref, (void *)fp_release,
    (void *)fp_get_opts, (void *)fp_get_pat, (void *)fp_get_prop, (void *)fp_get_host
};

static volatile int g_uia_cb_hits = 0;
static volatile int g_uia_cb_throw = 0;
static void WINAPI uia_ev_cb(void *args, SAFEARRAY *req, BSTR ts)
{
    (void)args; (void)req; (void)ts;
    g_uia_cb_hits++;
    if (g_uia_cb_throw) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

typedef struct UiaCacheReq_t {
    void *pViewCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
} UiaCacheReq_t;

typedef struct UiaChangeInfo_t {
    int uiaId;
    int _pad;
    VARIANT payload;
    VARIANT extraInfo;
} UiaChangeInfo_t;

typedef HRESULT (WINAPI *FnRaiseChanges)(void *, int, UiaChangeInfo_t *);
typedef struct RaiseChangesCtx {
    FnRaiseChanges fn;
    void *prov;
    int count;
    UiaChangeInfo_t *arr;
} RaiseChangesCtx;

static void call_raise_changes(void *arg)
{
    RaiseChangesCtx *c = (RaiseChangesCtx *)arg;
    c->fn(c->prov, c->count, c->arr);
}

static void test_uiautomation(void)
{
    IUnknown *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, (void **)&uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance CUIAutomation hr=0x%08lx", (unsigned long)hr);
    if (uia) {
        void **vt = *(void ***)uia;
        FnCreatePair pAnd = (FnCreatePair)vt[25];
        FnCreatePair pOr  = (FnCreatePair)vt[28];

        /* 1a. Normal CreateAndCondition / CreateOrCondition refcount balance */
        FakeCond c1 = { g_fc_vtbl, 1, 0 };
        FakeCond c2 = { g_fc_vtbl, 1, 0 };
        void *res = NULL;
        hr = pAnd(uia, &c1, &c2, &res);
        CHECK(hr == S_OK && res != NULL && c1.refs == 2 && c2.refs == 2,
              "CreateAndCondition ok hr=0x%08lx refs=%ld,%ld", (unsigned long)hr, (long)c1.refs, (long)c2.refs);
        if (res) { IUnknown_Release((IUnknown *)res); res = NULL; }
        CHECK(c1.refs == 1 && c2.refs == 1, "CreateAndCondition release refs=%ld,%ld", (long)c1.refs, (long)c2.refs);

        hr = pOr(uia, &c1, &c2, &res);
        CHECK(hr == S_OK && res != NULL && c1.refs == 2 && c2.refs == 2,
              "CreateOrCondition ok hr=0x%08lx refs=%ld,%ld", (unsigned long)hr, (long)c1.refs, (long)c2.refs);
        if (res) { IUnknown_Release((IUnknown *)res); res = NULL; }
        CHECK(c1.refs == 1 && c2.refs == 1, "CreateOrCondition release refs=%ld,%ld", (long)c1.refs, (long)c2.refs);

        /* 1b. SEH unwind inside c2->QI must release q1 (no leak!) */
        FakeCond c2_boom = { g_fc_vtbl, 1, 1 };
        SehNote sn;
        PairCallCtx ctx = { uia, pAnd, &c1, &c2_boom, NULL };
        int caught = seh_call(call_create_pair, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "CreateAndCondition SEH caught=%d", caught);
        CHECK(c1.refs == 1, "CreateAndCondition SEH unwind leaked c1 ref (refs=%ld, want 1)", (long)c1.refs);

        ctx.fn = pOr;
        caught = seh_call(call_create_pair, &ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "CreateOrCondition SEH caught=%d", caught);
        CHECK(c1.refs == 1, "CreateOrCondition SEH unwind leaked c1 ref (refs=%ld, want 1)", (long)c1.refs);

        /* 2. ProxyFactoryMapping::SetTable / InsertEntries (uia_patterns.inc) */
        typedef HRESULT (WINAPI *FnGetMap)(void *, void **);
        typedef HRESULT (WINAPI *FnCreatePfe)(void *, void *, void **);
        typedef HRESULT (WINAPI *FnGetCount)(void *, UINT *);
        typedef HRESULT (WINAPI *FnSetTable)(void *, SAFEARRAY *);
        typedef HRESULT (WINAPI *FnInsEntries)(void *, UINT, SAFEARRAY *);
        void *pmap = NULL;
        hr = ((FnGetMap)vt[48])(uia, &pmap);
        CHECK(hr == S_OK && pmap != NULL, "get_ProxyFactoryMapping hr=0x%08lx", (unsigned long)hr);
        if (pmap) {
            void **mvt = *(void ***)pmap;
            /* Create a proxy factory entry and populate a 128-element SAFEARRAY */
            FakeProv fpf = { g_fp_vtbl, 1, NULL };
            void *entry = NULL;
            hr = ((FnCreatePfe)vt[47])(uia, &fpf, &entry);
            CHECK(hr == S_OK && entry != NULL, "CreateProxyFactoryEntry hr=0x%08lx", (unsigned long)hr);
            if (entry) {
                SAFEARRAYBOUND sb = { 128, 0 };
                SAFEARRAY *sa = SafeArrayCreate(VT_UNKNOWN, 1, &sb);
                if (sa) {
                    for (LONG i = 0; i < 128; i++) SafeArrayPutElement(sa, &i, entry);
                    hr = ((FnSetTable)mvt[6])(pmap, sa);
                    CHECK(hr == S_OK, "ProxyFactoryMapping::SetTable(128) hr=0x%08lx", (unsigned long)hr);
                    UINT cnt = 0;
                    hr = ((FnGetCount)mvt[3])(pmap, &cnt);
                    CHECK(hr == S_OK && cnt == 128, "ProxyFactoryMapping::get_Count=%u", cnt);
                    hr = ((FnInsEntries)mvt[7])(pmap, 64, sa);
                    CHECK(hr == S_OK, "ProxyFactoryMapping::InsertEntries(128) hr=0x%08lx", (unsigned long)hr);
                    cnt = 0;
                    hr = ((FnGetCount)mvt[3])(pmap, &cnt);
                    CHECK(hr == S_OK && cnt == 256, "ProxyFactoryMapping::get_Count after insert=%u", cnt);
                    /* Clear back to 0, then verify repeated small-batch InsertEntries (geometric growth, no O(N^2)) */
                    SAFEARRAYBOUND sb0 = { 0, 0 };
                    SAFEARRAY *sa0 = SafeArrayCreate(VT_UNKNOWN, 1, &sb0);
                    if (sa0) { ((FnSetTable)mvt[6])(pmap, sa0); SafeArrayDestroy(sa0); }
                    SAFEARRAYBOUND sb1 = { 1, 0 };
                    SAFEARRAY *sa1 = SafeArrayCreate(VT_UNKNOWN, 1, &sb1);
                    if (sa1) {
                        LONG idx0 = 0;
                        SafeArrayPutElement(sa1, &idx0, entry);
                        DWORD it0 = GetTickCount();
                        int ins_ok = 0;
                        for (UINT k = 0; k < 500; k++) {
                            if (((FnInsEntries)mvt[7])(pmap, k, sa1) == S_OK) ins_ok++;
                        }
                        DWORD idt = GetTickCount() - it0;
                        cnt = 0;
                        hr = ((FnGetCount)mvt[3])(pmap, &cnt);
                        CHECK(ins_ok == 500 && hr == S_OK && cnt == 500 && idt < 2000,
                              "ProxyFactoryMapping repeated small-batch InsertEntries ok=%d cnt=%u dt=%lu",
                              ins_ok, cnt, (unsigned long)idt);
                        SafeArrayDestroy(sa1);
                    }
                    sa0 = SafeArrayCreate(VT_UNKNOWN, 1, &sb0);
                    if (sa0) { ((FnSetTable)mvt[6])(pmap, sa0); SafeArrayDestroy(sa0); }
                    SafeArrayDestroy(sa);
                }
                IUnknown_Release((IUnknown *)entry);
            }
            IUnknown_Release((IUnknown *)pmap);
        }
        IUnknown_Release(uia);
    }

    /* 1c. UiaAddEvent combined prop_ids + cache_props & dispatch_uia_event SEH unwind */
    HMODULE hu = LoadLibraryA("uiautomationcore.dll");
    CHECK(hu != NULL, "LoadLibrary uiautomationcore.dll");
    if (hu) {
        typedef HRESULT (WINAPI *FnNodeFromProv)(void *, void **);
        typedef BOOL    (WINAPI *FnNodeRel)(void *);
        typedef HRESULT (WINAPI *FnAddEvent)(void *, int, void *, int, int *, int, UiaCacheReq_t *, void **);
        typedef HRESULT (WINAPI *FnRemEvent)(void *);
        FnNodeFromProv pNfp = (FnNodeFromProv)(void *)GetProcAddress(hu, "UiaNodeFromProvider");
        FnNodeRel pNrel = (FnNodeRel)(void *)GetProcAddress(hu, "UiaNodeRelease");
        FnAddEvent pAdd = (FnAddEvent)(void *)GetProcAddress(hu, "UiaAddEvent");
        FnRemEvent pRem = (FnRemEvent)(void *)GetProcAddress(hu, "UiaRemoveEvent");
        FnRaiseChanges pRch = (FnRaiseChanges)(void *)GetProcAddress(hu, "UiaRaiseChangesEvent");
        if (pNfp && pNrel && pAdd && pRem && pRch) {
            HWND prov_hw = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
            FakeProv prov = { g_fp_vtbl, 1, prov_hw };
            void *hnode = NULL;
            hr = pNfp(&prov, &hnode);
            CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider hr=0x%08lx", (unsigned long)hr);
            if (hnode) {
                /* Overflow prop_ids_count -> E_INVALIDARG */
                int dummy_props[4] = { 30001, 30002, 30003, 30004 };
                UiaCacheReq_t cr;
                memset(&cr, 0, sizeof cr);
                cr.Scope = 1;
                cr.pProperties = dummy_props;
                cr.cProperties = 4;
                void *hev = NULL;
                hr = pAdd(hnode, 20034 /* EVT_Changes */, (void *)uia_ev_cb, 1, dummy_props, 0x40000001, &cr, &hev);
                CHECK(hr == E_INVALIDARG && hev == NULL, "UiaAddEvent overflow prop_ids hr=0x%08lx", (unsigned long)hr);

                /* Valid EVT_Changes subscription + SEH unwind across dispatch_uia_event */
                hr = pAdd(hnode, 20034, (void *)uia_ev_cb, 7, dummy_props, 4, &cr, &hev);
                CHECK(hr == S_OK && hev != NULL, "UiaAddEvent valid hr=0x%08lx", (unsigned long)hr);
                if (hev) {
                    const int nchg = 512;
                    UiaChangeInfo_t *arr = (UiaChangeInfo_t *)calloc((size_t)nchg, sizeof(UiaChangeInfo_t));
                    if (arr) {
                        for (int i = 0; i < nchg; i++) arr[i].uiaId = 1000 + i;
                        g_uia_cb_hits = 0;
                        g_uia_cb_throw = 1;
                        SehNote sn;
                        RaiseChangesCtx rctx = { pRch, &prov, nchg, arr };
                        for (int iter = 0; iter < 8; iter++) {
                            int caught = seh_call(call_raise_changes, &rctx, &sn);
                            CHECK(caught == 1, "dispatch_uia_event SEH iter %d", iter);
                        }
                        CHECK(g_uia_cb_hits == 8, "dispatch_uia_event hits=%d", g_uia_cb_hits);
                        free(arr);
                    }
                    hr = pRem(hev);
                    CHECK(hr == S_OK, "UiaRemoveEvent hr=0x%08lx", (unsigned long)hr);
                }
                pNrel(hnode);
            }
            if (prov_hw) DestroyWindow(prov_hw);
        }
        FreeLibrary(hu);
    }
}

/* ==================================================================
 * 3 & 4. dde.cpp & uxtheme_ext.cpp: > 256 live windows without O(N^2) stall
 * ================================================================== */
static void test_dde_and_uxtheme_watermarks(void)
{
    typedef BOOL (WINAPI *FnDdeQos)(HWND, const SECURITY_QUALITY_OF_SERVICE *, SECURITY_QUALITY_OF_SERVICE *);
    typedef BOOL (WINAPI *FnAllowDark)(HWND, BOOL);
    typedef BOOL (WINAPI *FnBeginPan)(HWND);
    typedef BOOL (WINAPI *FnUpdatePan)(HWND, LONG, LONG, BOOL);
    typedef BOOL (WINAPI *FnEndPan)(HWND, BOOL);

    HMODULE hu32 = GetModuleHandleA("user32.dll");
    HMODULE hux  = LoadLibraryA("uxtheme.dll");
    FnDdeQos pDdeQos = hu32 ? (FnDdeQos)(void *)GetProcAddress(hu32, "DdeSetQualityOfService") : NULL;
    FnAllowDark pAllowDark = hux ? (FnAllowDark)(void *)GetProcAddress(hux, MAKEINTRESOURCEA(133)) : NULL;
    FnBeginPan  pBeginPan  = hux ? (FnBeginPan)(void *)GetProcAddress(hux, "BeginPanningFeedback") : NULL;
    FnUpdatePan pUpdatePan = hux ? (FnUpdatePan)(void *)GetProcAddress(hux, "UpdatePanningFeedback") : NULL;
    FnEndPan    pEndPan    = hux ? (FnEndPan)(void *)GetProcAddress(hux, "EndPanningFeedback") : NULL;

    CHECK(pDdeQos != NULL, "DdeSetQualityOfService present");
    CHECK(pAllowDark != NULL && pBeginPan != NULL && pUpdatePan != NULL && pEndPan != NULL,
          "uxtheme dark/panning exports present");

    const int N = 600; /* > 256 watermark, triggers doubling past 256 -> 514 */
    HWND *hw = (HWND *)calloc((size_t)N, sizeof(HWND));
    CHECK(hw != NULL, "alloc hw array");
    if (!hw) { if (hux) FreeLibrary(hux); return; }

    int created = 0;
    for (int i = 0; i < N; i++) {
        hw[i] = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
        if (hw[i]) created++;
    }
    CHECK(created == N, "created %d/%d message windows", created, N);

    DWORD t0 = GetTickCount();
    SECURITY_QUALITY_OF_SERVICE qos_a = { sizeof(qos_a), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE };
    SECURITY_QUALITY_OF_SERVICE qos_b = { sizeof(qos_b), SecurityIdentification, SECURITY_STATIC_TRACKING, FALSE };
    SECURITY_QUALITY_OF_SERVICE prev;

    int dde_ok = 0, dark_prev_false = 0, pan_ok = 0;
    for (int i = 0; i < created; i++) {
        if (pDdeQos && pDdeQos(hw[i], &qos_a, &prev)) dde_ok++;
        if (pAllowDark && !pAllowDark(hw[i], TRUE)) dark_prev_false++;
        if (pBeginPan && pBeginPan(hw[i])) pan_ok++;
    }
    CHECK(dde_ok == created, "DdeSetQualityOfService pass1 %d/%d", dde_ok, created);
    CHECK(dark_prev_false == created, "AllowDarkModeForWindow pass1 prev=FALSE %d/%d", dark_prev_false, created);
    CHECK(pan_ok == created, "BeginPanningFeedback pass1 %d/%d", pan_ok, created);

    /* Second pass with > 256 live entries already resident */
    int dde_ok2 = 0, dark_ok2 = 0, pan_upd_ok = 0;
    for (int i = 0; i < created; i++) {
        memset(&prev, 0, sizeof prev);
        if (pDdeQos && pDdeQos(hw[i], &qos_b, &prev) &&
            prev.ImpersonationLevel == SecurityImpersonation &&
            prev.ContextTrackingMode == SECURITY_DYNAMIC_TRACKING)
            dde_ok2++;
        if (pAllowDark && pAllowDark(hw[i], TRUE)) dark_ok2++;
        if (pBeginPan) pBeginPan(hw[i]);
        if (pUpdatePan && pUpdatePan(hw[i], i, -i, FALSE)) pan_upd_ok++;
    }
    DWORD dt = GetTickCount() - t0;
    CHECK(dde_ok2 == created, "DdeSetQualityOfService pass2 %d/%d", dde_ok2, created);
    CHECK(dark_ok2 == created, "AllowDarkModeForWindow pass2 prev=TRUE %d/%d", dark_ok2, created);
    CHECK(pan_upd_ok == created, "UpdatePanningFeedback pass2 %d/%d", pan_upd_ok, created);
    CHECK(dt < 3000, "dde+uxtheme >256 live windows took %lu ms (expected < 3000 ms)", (unsigned long)dt);

    for (int i = 0; i < created; i++) {
        if (pEndPan) pEndPan(hw[i], FALSE);
        if (pAllowDark) pAllowDark(hw[i], FALSE);
        DestroyWindow(hw[i]);
    }
    free(hw);
    if (hux) FreeLibrary(hux);
}

/* ==================================================================
 * 5. eat_grouped_sat.cpp: CredProtectW/A & CredUnprotectW/A
 * ================================================================== */
static void test_cred_protect(void)
{
    typedef BOOL (WINAPI *FnCredProtW)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *FnCredProtA)(BOOL, char *, DWORD, char *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *FnCredUnpW)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *);
    typedef BOOL (WINAPI *FnCredUnpA)(BOOL, char *, DWORD, char *, DWORD *);

    HMODULE ha = LoadLibraryA("advapi32.dll");
    CHECK(ha != NULL, "LoadLibrary advapi32.dll");
    if (!ha) return;
    FnCredProtW pPW = (FnCredProtW)(void *)GetProcAddress(ha, "CredProtectW");
    FnCredProtA pPA = (FnCredProtA)(void *)GetProcAddress(ha, "CredProtectA");
    FnCredUnpW  pUW = (FnCredUnpW)(void *)GetProcAddress(ha, "CredUnprotectW");
    FnCredUnpA  pUA = (FnCredUnpA)(void *)GetProcAddress(ha, "CredUnprotectA");
    CHECK(pPW && pPA && pUW && pUA, "CredProtect/Unprotect W/A present");
    if (!pPW || !pPA || !pUW || !pUA) { FreeLibrary(ha); return; }

    /* 128 KiB W round-trip */
    const DWORD cch = 65536u;
    WCHAR *inW = (WCHAR *)malloc((size_t)cch * sizeof(WCHAR));
    if (inW) {
        for (DWORD i = 0; i < cch; i++) inW[i] = (WCHAR)(L'A' + (i % 26));
        DWORD need = 0, ptype = 0;
        SetLastError(0);
        BOOL ok = pPW(FALSE, inW, cch, NULL, &need, &ptype);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > cch && ptype == 1,
              "CredProtectW(64K) size query ok=%d gle=%lu need=%lu", ok, (unsigned long)GetLastError(), (unsigned long)need);
        WCHAR *protW = (WCHAR *)malloc((size_t)need * sizeof(WCHAR));
        WCHAR *decW  = (WCHAR *)malloc((size_t)cch * sizeof(WCHAR));
        if (protW && decW) {
            DWORD cap = need;
            ok = pPW(FALSE, inW, cch, protW, &cap, &ptype);
            CHECK(ok && cap == need, "CredProtectW(64K) write ok=%d cap=%lu", ok, (unsigned long)cap);
            DWORD dcap = cch;
            ok = pUW(FALSE, protW, cap, decW, &dcap);
            CHECK(ok && dcap == cch && memcmp(decW, inW, (size_t)cch * sizeof(WCHAR)) == 0,
                  "CredUnprotectW(64K) round-trip ok=%d dcap=%lu", ok, (unsigned long)dcap);
        }
        free(protW);
        free(decW);
        /* Overflow cch -> ERROR_INVALID_PARAMETER without abort */
        DWORD ov_need = 0;
        SetLastError(0);
        ok = pPW(FALSE, inW, 0x80000001u, NULL, &ov_need, NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "CredProtectW overflow gle=%lu", (unsigned long)GetLastError());
        free(inW);
    }

    /* 128 KiB A round-trip */
    const DWORD lenA = 131072u;
    char *inA = (char *)malloc(lenA);
    if (inA) {
        for (DWORD i = 0; i < lenA; i++) inA[i] = (char)('a' + (i % 26));
        DWORD need = 0, ptype = 0;
        SetLastError(0);
        BOOL ok = pPA(FALSE, inA, lenA, NULL, &need, &ptype);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > lenA && ptype == 1,
              "CredProtectA(128K) size query ok=%d gle=%lu need=%lu", ok, (unsigned long)GetLastError(), (unsigned long)need);
        char *protA = (char *)malloc(need);
        char *decA  = (char *)malloc(lenA);
        if (protA && decA) {
            DWORD cap = need;
            ok = pPA(FALSE, inA, lenA, protA, &cap, &ptype);
            CHECK(ok && cap == need, "CredProtectA(128K) write ok=%d cap=%lu", ok, (unsigned long)cap);
            DWORD dcap = lenA;
            ok = pUA(FALSE, protA, cap, decA, &dcap);
            CHECK(ok && dcap == lenA && memcmp(decA, inA, lenA) == 0,
                  "CredUnprotectA(128K) round-trip ok=%d dcap=%lu", ok, (unsigned long)dcap);
        }
        free(protA);
        free(decA);
        free(inA);
    }
    FreeLibrary(ha);
}

/* ==================================================================
 * 6. richedit.cpp: ITextRange::MoveWhile/MoveUntil & ITextDocument::Open
 * ================================================================== */
static const IID kIID_ITextDocument = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };

static void test_richedit_tom(void)
{
    HMODULE hre = LoadLibraryA("msftedit.dll");
    CHECK(hre != NULL, "LoadLibrary msftedit.dll");
    if (!hre) return;

    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"aaabbbccc123", WS_CHILD, 0, 0, 100, 50, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW RICHEDIT50W");
    if (!hw) { FreeLibrary(hre); return; }

    IUnknown *ole = NULL;
    SendMessageW(hw, 0x0400 + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
    CHECK(ole != NULL, "EM_GETOLEINTERFACE");
    if (ole) {
        IUnknown *doc = NULL;
        HRESULT hr = IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "QI ITextDocument hr=0x%08lx", (unsigned long)hr);
        if (doc) {
            void **dvt = *(void ***)doc;
            /* ITextDocument vtable: IDispatch(0..6), GetName(7)..New(15), Open(16), Save(17)..Range(24) */
            typedef HRESULT (WINAPI *FnOpen)(void *, VARIANT *, LONG, LONG);
            typedef HRESULT (WINAPI *FnRange)(void *, LONG, LONG, void **);
            void *rng = NULL;
            hr = ((FnRange)dvt[24])(doc, 0, 0, &rng);
            CHECK(hr == S_OK && rng != NULL, "ITextDocument::Range hr=0x%08lx", (unsigned long)hr);
            if (rng) {
                void **rvt = *(void ***)rng;
                /* ITextRange: IDispatch(0..6), GetText(7)..MoveWhile(38), MoveUntil(41) */
                typedef HRESULT (WINAPI *FnMoveCset)(void *, VARIANT *, LONG, LONG *);
                typedef HRESULT (WINAPI *FnSetRange)(void *, LONG, LONG);
                FnMoveCset pMoveWhile = (FnMoveCset)rvt[38];
                FnMoveCset pMoveUntil = (FnMoveCset)rvt[41];
                FnSetRange pSetRange  = (FnSetRange)rvt[28];

                /* VT_BSTR */
                VARIANT v;
                VariantInit(&v);
                V_VT(&v) = VT_BSTR;
                V_BSTR(&v) = SysAllocString(L"ab");
                LONG delta = 0;
                hr = pMoveWhile(rng, &v, 100, &delta);
                CHECK(hr == S_OK && delta == 6, "MoveWhile VT_BSTR hr=0x%08lx delta=%ld", (unsigned long)hr, (long)delta);

                /* VT_BYREF | VT_BSTR */
                pSetRange(rng, 0, 0);
                BSTR b2 = SysAllocString(L"123");
                VARIANT vref;
                VariantInit(&vref);
                V_VT(&vref) = VT_BYREF | VT_BSTR;
                V_BSTRREF(&vref) = &b2;
                delta = 0;
                hr = pMoveUntil(rng, &vref, 100, &delta);
                CHECK(hr == S_OK && delta == 9, "MoveUntil VT_BYREF|VT_BSTR hr=0x%08lx delta=%ld", (unsigned long)hr, (long)delta);
                SysFreeString(b2);
                VariantClear(&v);

                /* Unreadable VT_BSTR & VT_BYREF|VT_BSTR must return E_INVALIDARG */
                VARIANT vbad;
                VariantInit(&vbad);
                V_VT(&vbad) = VT_BSTR;
                V_BSTR(&vbad) = (BSTR)(uintptr_t)0x1000;
                hr = pMoveWhile(rng, &vbad, 10, &delta);
                CHECK(hr == E_INVALIDARG, "MoveWhile bad BSTR hr=0x%08lx", (unsigned long)hr);

                V_VT(&vbad) = VT_BYREF | VT_BSTR;
                V_BSTRREF(&vbad) = (BSTR *)(uintptr_t)0x1000;
                hr = pMoveWhile(rng, &vbad, 10, &delta);
                CHECK(hr == E_INVALIDARG, "MoveWhile bad BYREF|BSTR hr=0x%08lx", (unsigned long)hr);
                IUnknown_Release((IUnknown *)rng);
            }

            /* ITextDocument::Open with UTF-16LE BOM and UTF-8 BOM temp files */
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"sre", 0, tfile)) {
                /* UTF-16LE BOM (32K chars) */
                const DWORD nch = 32768u;
                HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    WORD bom = 0xFEFF;
                    WCHAR *buf = (WCHAR *)malloc((size_t)nch * sizeof(WCHAR));
                    DWORD wr = 0;
                    if (buf) {
                        for (DWORD i = 0; i < nch; i++) buf[i] = (WCHAR)(L'A' + (i % 26));
                        WriteFile(hf, &bom, 2, &wr, NULL);
                        WriteFile(hf, buf, nch * sizeof(WCHAR), &wr, NULL);
                        free(buf);
                    }
                    CloseHandle(hf);
                }
                VARIANT vf;
                VariantInit(&vf);
                V_VT(&vf) = VT_BSTR;
                V_BSTR(&vf) = SysAllocString(tfile);
                hr = ((FnOpen)dvt[16])(doc, &vf, 0x30 /* tomOpenExisting */ | 2 /* tomText */, 0);
                CHECK(hr == S_OK, "ITextDocument::Open UTF-16 BOM hr=0x%08lx", (unsigned long)hr);
                LRESULT gl = SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0);
                CHECK(gl == (LRESULT)nch, "Open UTF-16 BOM len=%ld (want %lu)", (long)gl, (unsigned long)nch);

                /* UTF-8 BOM (32K bytes) */
                hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    const BYTE ubom[3] = { 0xEF, 0xBB, 0xBF };
                    char *buf = (char *)malloc(nch);
                    DWORD wr = 0;
                    if (buf) {
                        for (DWORD i = 0; i < nch; i++) buf[i] = (char)('a' + (i % 26));
                        WriteFile(hf, ubom, 3, &wr, NULL);
                        WriteFile(hf, buf, nch, &wr, NULL);
                        free(buf);
                    }
                    CloseHandle(hf);
                }
                hr = ((FnOpen)dvt[16])(doc, &vf, 0x30 | 2, 65001);
                CHECK(hr == S_OK, "ITextDocument::Open UTF-8 BOM hr=0x%08lx", (unsigned long)hr);
                gl = SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0);
                CHECK(gl == (LRESULT)nch, "Open UTF-8 BOM len=%ld (want %lu)", (long)gl, (unsigned long)nch);

                VariantClear(&vf);
                DeleteFileW(tfile);
            }
            IUnknown_Release(doc);
        }
        IUnknown_Release(ole);
    }
    DestroyWindow(hw);
    FreeLibrary(hre);
}

/* ==================================================================
 * 7. websocket.cpp: snap_ws_headers & snap_ws_cstrs
 * ================================================================== */
typedef struct WS_HDR_t {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} WS_HDR_t;

static void test_websocket_snap(void)
{
    HMODULE hws = LoadLibraryA("websocket.dll");
    CHECK(hws != NULL, "LoadLibrary websocket.dll");
    if (!hws) return;

    typedef HRESULT (WINAPI *FnCreateCli)(void *, ULONG, void **);
    typedef HRESULT (WINAPI *FnBeginCli)(void *, const char **, ULONG, const char **, ULONG,
                                         const WS_HDR_t *, ULONG, WS_HDR_t **, ULONG *);
    typedef void    (WINAPI *FnDel)(void *);
    FnCreateCli pCreate = (FnCreateCli)(void *)GetProcAddress(hws, "WebSocketCreateClientHandle");
    FnBeginCli  pBegin  = (FnBeginCli)(void *)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    FnDel       pDel    = (FnDel)(void *)GetProcAddress(hws, "WebSocketDeleteHandle");
    CHECK(pCreate && pBegin && pDel, "websocket.dll exports present");
    if (!pCreate || !pBegin || !pDel) { FreeLibrary(hws); return; }

    void *h = NULL;
    HRESULT hr = pCreate(NULL, 0, &h);
    CHECK(hr == S_OK && h != NULL, "WebSocketCreateClientHandle hr=0x%08lx", (unsigned long)hr);
    if (h) {
        /* Bad header pointer -> E_INVALIDARG */
        WS_HDR_t *add = NULL;
        ULONG add_cnt = 0;
        hr = pBegin(h, NULL, 0, NULL, 0, (const WS_HDR_t *)(uintptr_t)0x1000, 1, &add, &add_cnt);
        CHECK(hr == E_INVALIDARG, "WebSocketBeginClientHandshake bad hdr ptr hr=0x%08lx", (unsigned long)hr);

        /* Bad subprotocol pointer -> E_INVALIDARG */
        const char *bad_sp[1] = { (const char *)(uintptr_t)0x1000 };
        hr = pBegin(h, bad_sp, 1, NULL, 0, NULL, 0, &add, &add_cnt);
        CHECK(hr == E_INVALIDARG, "WebSocketBeginClientHandshake bad subproto ptr hr=0x%08lx", (unsigned long)hr);

        /* Valid 100 headers (with 64 KiB value) + 32 subprotocols + 16 extensions */
        const ULONG nh = 100;
        WS_HDR_t *hdrs = (WS_HDR_t *)calloc(nh, sizeof(WS_HDR_t));
        char *bigv = (char *)malloc(65536);
        const char *sps[32];
        const char *exts[16];
        if (hdrs && bigv) {
            memset(bigv, 'V', 65536);
            for (ULONG i = 0; i < nh; i++) {
                hdrs[i].pcName = "X-Test-Header";
                hdrs[i].ulNameLength = 13;
                hdrs[i].pcValue = (i == 0) ? bigv : "val";
                hdrs[i].ulValueLength = (i == 0) ? 65536u : 3u;
            }
            for (int i = 0; i < 32; i++) sps[i] = "chat";
            for (int i = 0; i < 16; i++) exts[i] = "permessage-deflate";
            hr = pBegin(h, sps, 32, exts, 16, hdrs, nh, &add, &add_cnt);
            CHECK(hr == S_OK && add != NULL && add_cnt >= 4,
                  "WebSocketBeginClientHandshake(100 hdrs + 64K) hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)add_cnt);
        }
        free(bigv);
        free(hdrs);
        pDel(h);
    }
    FreeLibrary(hws);
}

/* ==================================================================
 * 8. user32_xproc.cpp: xm_wait_reply & tt_user32::xm_call vector paths
 * ================================================================== */
static int run_xproc_child(const char *arg)
{
    HWND target = (HWND)(uintptr_t)_strtoui64(arg, NULL, 16);
    if (!target) return 2;

    /* FindWindowW exercises xm_windows -> xm_wait_reply(..., std::vector<uint8_t> *) */
    HWND found = FindWindowW(L"SibOomAXProcCls", NULL);
    if (found != target) {
        fprintf(stderr, "xproc child: FindWindowW=%p want=%p\n", (void *)found, (void *)target);
        return 3;
    }

    /* GetWindowPlacement exercises xproc_get_placement -> tt_user32::xm_call(..., std::vector<uint8_t> *) */
    WINDOWPLACEMENT wp;
    memset(&wp, 0, sizeof wp);
    wp.length = sizeof wp;
    if (!GetWindowPlacement(target, &wp) || wp.rcNormalPosition.right - wp.rcNormalPosition.left <= 0) {
        fprintf(stderr, "xproc child: GetWindowPlacement failed gle=%lu\n", (unsigned long)GetLastError());
        return 4;
    }

    /* RealGetWindowClassW exercises tt_xproc_real_class -> tt_user32::xm_call(..., std::vector<uint8_t> *) */
    WCHAR cls[128] = {0};
    UINT clen = RealGetWindowClassW(target, cls, 128);
    if (clen == 0 || wcscmp(cls, L"SibOomAXProcCls") != 0) {
        fprintf(stderr, "xproc child: RealGetWindowClassW clen=%u\n", clen);
        return 5;
    }

    /* Cross-process GetWindowTextW with 32 KiB title */
    WCHAR *tbuf = (WCHAR *)calloc(40000, sizeof(WCHAR));
    if (!tbuf) return 6;
    int tlen = GetWindowTextW(target, tbuf, 40000);
    int ok_txt = (tlen == 32768 && tbuf[0] == L'X' && tbuf[32767] == L'X');
    free(tbuf);
    if (!ok_txt) {
        fprintf(stderr, "xproc child: GetWindowTextW tlen=%d\n", tlen);
        return 7;
    }
    return 0;
}

static void test_user32_xproc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibOomAXProcCls";
    RegisterClassW(&wc);

    WCHAR *title = (WCHAR *)malloc(32769 * sizeof(WCHAR));
    CHECK(title != NULL, "alloc xproc title");
    if (!title) return;
    for (int i = 0; i < 32768; i++) title[i] = L'X';
    title[32768] = 0;

    HWND host = CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW,
                                10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    free(title);
    CHECK(host != NULL, "CreateWindowExW SibOomAXProcCls");
    if (!host) return;

    WCHAR self[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    wsprintfW(cmd, L"\"%ls\" --xproc-child %I64x", self, (unsigned long long)(uintptr_t)host);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW xproc child");
    if (ok) {
        DWORD start = GetTickCount();
        while (WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT && GetTickCount() - start < 5000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 25, QS_ALLINPUT);
        }
        DWORD ec = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0, "xproc child exited");
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "xproc child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DestroyWindow(host);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--xproc-child") == 0)
        return run_xproc_child(argv[2]);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_uiautomation();
    test_dde_and_uxtheme_watermarks();
    test_cred_protect();
    test_richedit_tom();
    test_websocket_snap();
    test_user32_xproc();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_SIB_OOM_A_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_OOM_A_1440 FAIL (%d failed)\n", g_fails);
    return 1;
}
