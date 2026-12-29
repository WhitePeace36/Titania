/* Dual-arch regression test for Hunt 46 P1 (H46-COM-04 & H46-COM-05):
 *   1. src/marshal.cpp (H46-COM-04):
 *      - DispExMarshalProxy::InvokeEx ArgsCopyState ac_undo chained-SEH re-arming,
 *        back-to-front drain across rgvarg + pvarRes tt_VariantClear/Release(),
 *        normal path + bad_callee path without leaking VARIANT COM refs or slabs.
 *   2. src/dcomp_animator.inc & src/dcomp.cpp (H46-COM-05):
 *      - animator_drop_due_seh chained-SEH re-arming, boxed TargetJunk, del-before-release,
 *        and due_end clearing (TitaniaDcompTest(15)).
 *      - drop_item_vec_free & drop_item_vec chained-SEH re-arming back-to-front drain
 *        (TitaniaDcompTest(16)) + H25 compose_with longjmp check (TitaniaDcompTest(12)).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static const GUID IID_IUnknown_t    = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDispatch_t   = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDispatchEx_t = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };

/* =========================================================================
 * 1. H46-COM-04: DispExMarshalProxy::InvokeEx chained-SEH unwind test
 * ========================================================================= */

#define SEH_CODE_1 0xE0460001u
#define SEH_CODE_2 0xE0460002u
#define SEH_CODE_3 0xE0460003u

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_count = 0;

static LONG CALLBACK h46_veh(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !g_seh_armed) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == SEH_CODE_1 || code == SEH_CODE_2 || code == SEH_CODE_3) {
        LONG step = InterlockedIncrement(&g_seh_count);
        longjmp(g_seh_jmp, (int)step);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static volatile LONG g_rel_order[16];
static volatile LONG g_rel_order_n = 0;

typedef struct {
    void *const *vtbl;
    LONG refs;
    int id;
    DWORD seh_code; /* non-zero: raise once when Release() runs */
} MockUnk;

static HRESULT WINAPI munk_qi(void *self, REFIID iid, void **out)
{
    MockUnk *o = (MockUnk *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown_t)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI munk_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((MockUnk *)self)->refs);
}
static ULONG WINAPI munk_release(void *self)
{
    MockUnk *o = (MockUnk *)self;
    LONG r = InterlockedDecrement(&o->refs);
    LONG pos = InterlockedIncrement(&g_rel_order_n) - 1;
    if (pos >= 0 && pos < 16) g_rel_order[pos] = o->id;
    DWORD code = o->seh_code;
    if (code) {
        o->seh_code = 0;
        RaiseException(code, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void *const g_munk_vtbl[3] = {
    (void *)munk_qi, (void *)munk_addref, (void *)munk_release
};

/* Minimal IDispatchEx interface & mock server running on STA thread */
typedef struct IDispEx_t IDispEx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispEx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispEx_t *);
    ULONG   (WINAPI *Release)(IDispEx_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispEx_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispEx_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispEx_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispEx_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispEx_t *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispEx_t *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IUnknown *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispEx_t *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispEx_t *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispEx_t *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispEx_t *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispEx_t *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispEx_t *, IUnknown **);
} IDispExV_t;
struct IDispEx_t { const IDispExV_t *vtbl; };

typedef struct {
    const IDispExV_t *vtbl;
    LONG refs;
    MockUnk *res_unk;
    int corrupt_arg0_vt;
} MockDispEx;

static HRESULT WINAPI mdex_qi(IDispEx_t *self, REFIID iid, void **out)
{
    MockDispEx *o = (MockDispEx *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown_t) || IsEqualGUID(iid, &IID_IDispatch_t) || IsEqualGUID(iid, &IID_IDispatchEx_t)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdex_addref(IDispEx_t *self) { return (ULONG)InterlockedIncrement(&((MockDispEx *)self)->refs); }
static ULONG WINAPI mdex_release(IDispEx_t *self) { return (ULONG)InterlockedDecrement(&((MockDispEx *)self)->refs); }
static HRESULT WINAPI mdex_gtic(IDispEx_t *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mdex_gti(IDispEx_t *s, UINT i, LCID l, void **t) { (void)s;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gids(IDispEx_t *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mdex_inv(IDispEx_t *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) {
    (void)s;(void)id;(void)r;(void)l;(void)f;(void)p;(void)res;(void)e;(void)a; return S_OK;
}
static HRESULT WINAPI mdex_gdi(IDispEx_t *s, BSTR n, DWORD f, DISPID *id) { (void)s;(void)n;(void)f; if (id) *id = 1; return S_OK; }
static HRESULT WINAPI mdex_invex(IDispEx_t *self, DISPID id, LCID lcid, WORD flags,
                                 DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, IUnknown *psp)
{
    MockDispEx *o = (MockDispEx *)self;
    (void)id; (void)lcid; (void)flags; (void)pei; (void)psp;
    if (pvarRes && o->res_unk) {
        VariantInit(pvarRes);
        V_VT(pvarRes) = VT_UNKNOWN;
        V_UNKNOWN(pvarRes) = (IUnknown *)o->res_unk;
        munk_addref(o->res_unk);
    }
    if (o->corrupt_arg0_vt && pdp && pdp->cArgs > 0 && pdp->rgvarg) {
        /* Mutate rgvarg[0].vt without releasing so proxy triggers DISP_E_BADCALLEE drain. */
        V_VT(&pdp->rgvarg[0]) = VT_I4;
        V_I4(&pdp->rgvarg[0]) = 12345;
    }
    return S_OK;
}
static HRESULT WINAPI mdex_dmbn(IDispEx_t *s, BSTR n, DWORD f) { (void)s;(void)n;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mdex_dmbd(IDispEx_t *s, DISPID d) { (void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gmp(IDispEx_t *s, DISPID d, DWORD f, DWORD *o) { (void)s;(void)d;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gmn(IDispEx_t *s, DISPID d, BSTR *o) { (void)s;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gndi(IDispEx_t *s, DWORD f, DISPID d, DISPID *o) { (void)s;(void)f;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gnsp(IDispEx_t *s, IUnknown **o) { (void)s;(void)o; return E_NOTIMPL; }

static const IDispExV_t g_mdex_vtbl = {
    mdex_qi, mdex_addref, mdex_release,
    mdex_gtic, mdex_gti, mdex_gids, mdex_inv,
    mdex_gdi, mdex_invex, mdex_dmbn, mdex_dmbd, mdex_gmp, mdex_gmn, mdex_gndi, mdex_gnsp
};

typedef struct {
    MockDispEx *server;
    IStream *stm;
    HRESULT marshal_hr;
    HANDLE ev_ready;
    DWORD sta_tid;
} StaCtx;

static DWORD WINAPI sta_thread_proc(void *arg)
{
    StaCtx *c = (StaCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->sta_tid = GetCurrentThreadId();
    c->marshal_hr = CoMarshalInterThreadInterfaceInStream(&IID_IDispatchEx_t, (IUnknown *)c->server, &c->stm);
    SetEvent(c->ev_ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CoUninitialize();
    return 0;
}

static void test_h46_com04_dispex_marshal(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx(MTA) hr=0x%lx", (unsigned long)hr);

    MockUnk r0 = { g_munk_vtbl, 1, 99, 0 };
    MockDispEx server = { &g_mdex_vtbl, 1, &r0, 0 };
    StaCtx sc;
    memset(&sc, 0, sizeof(sc));
    sc.server = &server;
    sc.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hth = CreateThread(NULL, 0, sta_thread_proc, &sc, 0, NULL);
    CHECK(hth != NULL && sc.ev_ready != NULL, "STA thread create failed");
    if (!hth || !sc.ev_ready) return;

    WaitForSingleObject(sc.ev_ready, 5000);
    CHECK(SUCCEEDED(sc.marshal_hr) && sc.stm != NULL, "CoMarshalInterThreadInterfaceInStream hr=0x%lx", (unsigned long)sc.marshal_hr);
    if (FAILED(sc.marshal_hr) || !sc.stm) goto done;

    IDispEx_t *proxy = NULL;
    hr = CoGetInterfaceAndReleaseStream(sc.stm, &IID_IDispatchEx_t, (void **)&proxy);
    CHECK(SUCCEEDED(hr) && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !proxy) goto done;

    PVOID veh = AddVectoredExceptionHandler(1, h46_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    /* 1A: Normal InvokeEx sanity + back-to-front arg release order */
    {
        MockUnk a0 = { g_munk_vtbl, 1, 0, 0 };
        MockUnk a1 = { g_munk_vtbl, 1, 1, 0 };
        MockUnk a2 = { g_munk_vtbl, 1, 2, 0 };
        VARIANT args[3];
        for (int i = 0; i < 3; i++) VariantInit(&args[i]);
        V_VT(&args[0]) = VT_UNKNOWN; V_UNKNOWN(&args[0]) = (IUnknown *)&a0;
        V_VT(&args[1]) = VT_UNKNOWN; V_UNKNOWN(&args[1]) = (IUnknown *)&a1;
        V_VT(&args[2]) = VT_UNKNOWN; V_UNKNOWN(&args[2]) = (IUnknown *)&a2;
        DISPPARAMS dp = { args, NULL, 3, 0 };
        VARIANT res;
        VariantInit(&res);
        g_rel_order_n = 0;
        hr = proxy->vtbl->InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK, "1A normal InvokeEx hr=0x%lx", (unsigned long)hr);
        CHECK(a0.refs == 1 && a1.refs == 1 && a2.refs == 1, "1A arg refs=%ld,%ld,%ld", (long)a0.refs, (long)a1.refs, (long)a2.refs);
        CHECK(g_rel_order_n == 3 && g_rel_order[0] == 2 && g_rel_order[1] == 1 && g_rel_order[2] == 0,
              "1A back-to-front order n=%ld [%ld,%ld,%ld]", (long)g_rel_order_n, (long)g_rel_order[0], (long)g_rel_order[1], (long)g_rel_order[2]);
        CHECK(V_VT(&res) == VT_UNKNOWN && V_UNKNOWN(&res) == (IUnknown *)&r0 && r0.refs == 2,
              "1A res vt=%u refs=%ld", (unsigned)V_VT(&res), (long)r0.refs);
        VariantClear(&res);
        CHECK(r0.refs == 1, "1A r0 refs after VariantClear=%ld", (long)r0.refs);
    }

    /* 1B: 3-deep chained SEH across ArgsCopyState clear_args() + ac_undo + guest_res clear:
     *   - a2->Release() raises SEH_CODE_1 inside clear_args() (while ac_undo is armed)
     *   - ac_undo runs unwind_clear() -> re-arms retry -> a1->Release() raises SEH_CODE_2 (chained SEH #2)
     *   - retry runs unwind_clear() -> re-arms retry -> a0->Release() succeeds, then r0->Release() raises SEH_CODE_3 (chained SEH #3)
     *   - retry runs unwind_clear() -> sees all cleared, frees guest_res & deletes ArgsCopyState cleanly.
     */
    {
        MockUnk a0 = { g_munk_vtbl, 1, 0, 0 };
        MockUnk a1 = { g_munk_vtbl, 1, 1, SEH_CODE_2 };
        MockUnk a2 = { g_munk_vtbl, 1, 2, SEH_CODE_1 };
        r0.seh_code = SEH_CODE_3;
        VARIANT args[3];
        for (int i = 0; i < 3; i++) VariantInit(&args[i]);
        V_VT(&args[0]) = VT_UNKNOWN; V_UNKNOWN(&args[0]) = (IUnknown *)&a0;
        V_VT(&args[1]) = VT_UNKNOWN; V_UNKNOWN(&args[1]) = (IUnknown *)&a1;
        V_VT(&args[2]) = VT_UNKNOWN; V_UNKNOWN(&args[2]) = (IUnknown *)&a2;
        DISPPARAMS dp = { args, NULL, 3, 0 };
        VARIANT res;
        VariantInit(&res);

        g_rel_order_n = 0;
        g_seh_count = 0;
        g_seh_armed = 1;
        int jmp_rc = setjmp(g_seh_jmp);
        if (jmp_rc == 0) {
            (void)proxy->vtbl->InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        }
        g_seh_armed = 0;

        CHECK(jmp_rc == 3 && g_seh_count == 3, "1B chained SEH count jmp_rc=%d seh=%ld", jmp_rc, (long)g_seh_count);
        CHECK(a0.refs == 1 && a1.refs == 1 && a2.refs == 1 && r0.refs == 1,
              "1B leak/double-release check refs: a0=%ld a1=%ld a2=%ld r0=%ld",
              (long)a0.refs, (long)a1.refs, (long)a2.refs, (long)r0.refs);
        CHECK(g_rel_order_n == 4 && g_rel_order[0] == 2 && g_rel_order[1] == 1 &&
              g_rel_order[2] == 0 && g_rel_order[3] == 99,
              "1B release order n=%ld [%ld,%ld,%ld,%ld]", (long)g_rel_order_n,
              (long)g_rel_order[0], (long)g_rel_order[1], (long)g_rel_order[2], (long)g_rel_order[3]);
    }

    /* 1C: Chained SEH on DISP_E_BADCALLEE rollback path (zero disarm-before-drain) */
    {
        MockUnk a0 = { g_munk_vtbl, 1, 0, 0 };
        MockUnk a1 = { g_munk_vtbl, 1, 1, SEH_CODE_2 };
        MockUnk a2 = { g_munk_vtbl, 1, 2, SEH_CODE_1 };
        r0.seh_code = 0;
        server.corrupt_arg0_vt = 1;
        VARIANT args[3];
        for (int i = 0; i < 3; i++) VariantInit(&args[i]);
        V_VT(&args[0]) = VT_UNKNOWN; V_UNKNOWN(&args[0]) = (IUnknown *)&a0;
        V_VT(&args[1]) = VT_UNKNOWN; V_UNKNOWN(&args[1]) = (IUnknown *)&a1;
        V_VT(&args[2]) = VT_UNKNOWN; V_UNKNOWN(&args[2]) = (IUnknown *)&a2;
        DISPPARAMS dp = { args, NULL, 3, 0 };
        VARIANT res;
        VariantInit(&res);

        g_rel_order_n = 0;
        g_seh_count = 0;
        g_seh_armed = 1;
        int jmp_rc = setjmp(g_seh_jmp);
        if (jmp_rc == 0) {
            (void)proxy->vtbl->InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        }
        g_seh_armed = 0;
        server.corrupt_arg0_vt = 0;

        CHECK(jmp_rc == 2 && g_seh_count == 2, "1C bad_callee chained SEH jmp_rc=%d seh=%ld", jmp_rc, (long)g_seh_count);
        /* Note: arg0 was mutated to VT_I4 by bad callee, so VariantClear on arg0 is a no-op (a0 stays at 2),
         * while a2, a1, and r0 must all be released cleanly back to 1! */
        CHECK(a2.refs == 1 && a1.refs == 1 && r0.refs == 1,
              "1C bad_callee refs: a2=%ld a1=%ld r0=%ld", (long)a2.refs, (long)a1.refs, (long)r0.refs);
        CHECK(g_rel_order_n == 3 && g_rel_order[0] == 2 && g_rel_order[1] == 1 && g_rel_order[2] == 99,
              "1C bad_callee order n=%ld [%ld,%ld,%ld]", (long)g_rel_order_n,
              (long)g_rel_order[0], (long)g_rel_order[1], (long)g_rel_order[2]);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    proxy->vtbl->Release(proxy);

done:
    if (sc.sta_tid) PostThreadMessageW(sc.sta_tid, WM_QUIT, 0, 0);
    WaitForSingleObject(hth, 5000);
    CloseHandle(hth);
    CloseHandle(sc.ev_ready);
    CoUninitialize();
}

/* =========================================================================
 * 2. H46-COM-05: DComp animator_drop_due_seh & drop_item_vec chained SEH
 * ========================================================================= */

static void test_h46_com05_dcomp_seh(void)
{
    HMODULE hdcomp = LoadLibraryA("dcomp.dll");
    CHECK(hdcomp != NULL, "LoadLibrary(dcomp.dll) failed");
    if (!hdcomp) return;

    typedef int64_t (WINAPI *fn_dcomp_test_t)(int);
    fn_dcomp_test_t pTest = (fn_dcomp_test_t)(void *)GetProcAddress(hdcomp, "TitaniaDcompTest");
    CHECK(pTest != NULL, "dcomp!TitaniaDcompTest missing");
    if (!pTest) return;

    int64_t r15 = pTest(15);
    CHECK(r15 == 1, "TitaniaDcompTest(15) animator_drop_due_seh chained SEH returned %lld (need TITANIA_TEST_HOOKS=1)", (long long)r15);

    int64_t r16 = pTest(16);
    CHECK(r16 == 1, "TitaniaDcompTest(16) drop_item_vec[_free] chained SEH returned %lld", (long long)r16);

    int64_t r12 = pTest(12);
    CHECK(r12 == 1, "TitaniaDcompTest(12) H25 compose_with longjmp check returned %lld", (long long)r12);
}

int main(void)
{
    test_h46_com04_dispex_marshal();
    test_h46_com05_dcomp_seh();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H46_P1_COM_DCOMP_MAR_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H46_P1_COM_DCOMP_MAR_1440 OK (%d checks)\n", g_checks);
    return 0;
}
