/*
 * Phase 2 Wave 2U regression test (w1440-p2-winrt-uwp-edge):
 * Exercises deep WinRT / CoreMessaging / WinRT Net / GameBar / Windows.Storage /
 * Combase Ro* / AppModel edge cases, bad-pointer/NULL probing, re-entrant COM
 * callbacks, IAsyncInfo::Close() lifecycles, and real ANSI AppModel APIs.
 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [line %d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_av_jmp;
static volatile DWORD g_av_exc;
static LONG CALLBACK p2_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD call_cfs_expect_av(HRESULT (WINAPI *fn)(void *, void *, void **), void *self, void *stream, void **out)
{
    g_av_exc = 0;
    void *vh = AddVectoredExceptionHandler(1, p2_av_veh);
    if (!setjmp(g_av_jmp)) (void)fn(self, stream, out);
    RemoveVectoredExceptionHandler(vh);
    return g_av_exc;
}

typedef struct HSTRING__ *HSTRING_;
typedef struct { INT64 value; } EventRegistrationToken_;

static const GUID IID_IUnknown_t          = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IInspectable_t      = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID IID_IActivationFactory_t= { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IAgileObject_t      = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };
static const GUID IID_IAsyncInfo_t        = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IDQ_t               = { 0x603E88E4, 0xA338, 0x4FFE, { 0xA4,0x57,0xA5,0xCF,0xB9,0xCE,0xB8,0x99 } };
static const GUID IID_IDQ2_t              = { 0xC822C647, 0x30EF, 0x506E, { 0xBD,0x1E,0xA6,0x47,0xAE,0x66,0x75,0xFF } };
static const GUID IID_IGameBarStatics_t   = { 0x1DB9A292, 0xCC78, 0x4173, { 0xBE,0x45,0xB6,0x1E,0x67,0x28,0x3E,0xA7 } };
static const GUID IID_IEventHandler_Insp_t= { 0xC50898F6, 0xC536, 0x5F47, { 0x85,0x83,0x8B,0x2C,0x24,0x38,0xA1,0x3B } };
static const GUID IID_IHostNameFactory_t  = { 0x458C23ED, 0x712F, 0x4576, { 0xAD,0xF1,0xC2,0x0B,0x2C,0x64,0x35,0x58 } };
static const GUID IID_IEndpointPairFac_t  = { 0xB609D971, 0x64E0, 0x442B, { 0xAA,0x6F,0xCC,0x8C,0x8F,0x18,0x1F,0x78 } };
static const GUID IID_INetInfoStatics_t   = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };
static const GUID IID_IRasRefStatics_t    = { 0x857309DC, 0x3FBF, 0x4E7D, { 0x98,0x6F,0xEF,0x3B,0x1A,0x07,0xA9,0x64 } };
static const GUID IID_IRas_t              = { 0x905A0FE1, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID IID_IClosable_t         = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E } };
static const GUID IID_IContentTypeProv_t  = { 0x97D098A5, 0x3B99, 0x4DE9, { 0x88,0xA5,0xE1,0x1D,0x2F,0x50,0xC7,0x95 } };
static const GUID IID_IStorageItem_t      = { 0x4207A996, 0xCA2F, 0x42F7, { 0xBD,0xE8,0x8B,0x10,0x45,0x7A,0x7F,0x30 } };
static const GUID IID_IStorageFolder_t    = { 0x72D1CB78, 0xB3EF, 0x4F75, { 0xA8,0x0B,0x6F,0xD9,0xDA,0xE2,0x94,0x4B } };
static const GUID IID_IAccessList_t       = { 0x2CAFF6AD, 0xDE90, 0x47F5, { 0xB2,0xC3,0xDD,0x36,0xC9,0xFD,0xD4,0x53 } };
static const GUID IID_IVector_PIID_t      = { 0x913337E9, 0x11A1, 0x4345, { 0xA3,0xA2,0x4E,0x7F,0x95,0x6E,0x22,0x2D } };

#define E_ILLEGAL_METHOD_CALL_t        ((HRESULT)0x8000000E)
#define E_ILLEGAL_DELEGATE_ASSIGN_t    ((HRESULT)0x80000018)
#define E_BOUNDS_t                     ((HRESULT)0x8000000B)
#define CO_E_OBJISREG_t                ((HRESULT)0x800401FC)
#define APPMODEL_ERROR_NO_PACKAGE_t    15700L
#define APPMODEL_ERROR_NO_APP_t        15703L

static void *g_noaccess = NULL;

/* ---- Combase WinRT function pointers ---- */
static HRESULT (WINAPI *pWinCreateStr)(const WCHAR *, UINT32, HSTRING_ *);
static HRESULT (WINAPI *pWinDelStr)(HSTRING_);
static const WCHAR *(WINAPI *pWinGetRaw)(HSTRING_, UINT32 *);
static HRESULT (WINAPI *pWinHasNull)(HSTRING_, BOOL *);
static HRESULT (WINAPI *pRoGetAF)(HSTRING_, const GUID *, void **);
static HRESULT (WINAPI *pRoActInst)(HSTRING_, void **);
static HRESULT (WINAPI *pRoRegAF)(HSTRING_ *, void **, UINT32, void **);
static void    (WINAPI *pRoRevAF)(void *);
static BOOL    (WINAPI *pRoOrigErrW)(HRESULT, UINT32, const WCHAR *);
static HRESULT (WINAPI *pSetREI)(void *);
static HRESULT (WINAPI *pGetREI)(void **);
static HRESULT (WINAPI *pRoGetAptId)(UINT64 *);
static HRESULT (WINAPI *pRoRegShut)(void *, UINT64 *, void **);
static HRESULT (WINAPI *pRoUnregShut)(void *);
static HRESULT (WINAPI *pRoGetParamIID)(UINT32, const WCHAR **, const void *, GUID *, HANDLE *);
static void    (WINAPI *pRoFreeParamExtra)(HANDLE);
static const char *(WINAPI *pRoParamSig)(HANDLE);
static HRESULT (WINAPI *pCoCIModPkg)(const GUID *, IUnknown *, DWORD, const WCHAR *, const GUID *, void **);
static HRESULT (WINAPI *pCoGCOFromPkg)(const GUID *, DWORD, void *, const WCHAR *, const GUID *, void **);

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    pWinCreateStr(s, (UINT32)wcslen(s), &h);
    return h;
}

/* ---- Generic IInspectable / IActivationFactory / IAsyncInfo / IAsyncOp ---- */
typedef struct IInsp_t IInsp_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInsp_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInsp_t *);
    ULONG   (WINAPI *Release)(IInsp_t *);
    HRESULT (WINAPI *GetIids)(IInsp_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInsp_t *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IInsp_t *, INT32 *);
} IInspVtbl_t;
struct IInsp_t { const IInspVtbl_t *lpVtbl; };

typedef struct IAF_t IAF_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *ActivateInstance)(IAF_t *, IInsp_t **);
} IAFVtbl_t;
struct IAF_t { const IAFVtbl_t *lpVtbl; };

typedef struct IAsyncInfo_t IAsyncInfo_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *get_Id)(IAsyncInfo_t *, UINT32 *);
    HRESULT (WINAPI *get_Status)(IAsyncInfo_t *, INT32 *);
    HRESULT (WINAPI *get_ErrorCode)(IAsyncInfo_t *, HRESULT *);
    HRESULT (WINAPI *Cancel)(IAsyncInfo_t *);
    HRESULT (WINAPI *Close)(IAsyncInfo_t *);
} IAsyncInfoVtbl_t;
struct IAsyncInfo_t { const IAsyncInfoVtbl_t *lpVtbl; };

typedef struct IAsyncOp_t IAsyncOp_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *put_Completed)(IAsyncOp_t *, void *);
    HRESULT (WINAPI *get_Completed)(IAsyncOp_t *, void **);
    HRESULT (WINAPI *GetResults)(IAsyncOp_t *, void **);
} IAsyncOpVtbl_t;
struct IAsyncOp_t { const IAsyncOpVtbl_t *lpVtbl; };

typedef struct IAsyncAct_t IAsyncAct_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *put_Completed)(IAsyncAct_t *, void *);
    HRESULT (WINAPI *get_Completed)(IAsyncAct_t *, void **);
    HRESULT (WINAPI *GetResults)(IAsyncAct_t *);
} IAsyncActVtbl_t;
struct IAsyncAct_t { const IAsyncActVtbl_t *lpVtbl; };

/* ---- Reusable 4-slot WinRT delegate mock ---- */
typedef struct TestDelegate TestDelegate;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestDelegate *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestDelegate *);
    ULONG   (WINAPI *Release)(TestDelegate *);
    HRESULT (WINAPI *Invoke)(TestDelegate *, void *, intptr_t);
} TestDelegateVtbl;
struct TestDelegate {
    const TestDelegateVtbl *lpVtbl;
    LONG refs;
    LONG calls;
    intptr_t last_arg;
    void (*on_invoke)(TestDelegate *, void *, intptr_t);
};

static HRESULT WINAPI td_qi(TestDelegate *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown_t) || IsEqualGUID(r, &IID_IEventHandler_Insp_t)) { s->lpVtbl->AddRef(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(TestDelegate *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI td_release(TestDelegate *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI td_invoke(TestDelegate *s, void *a, intptr_t b)
{
    InterlockedIncrement(&s->calls);
    s->last_arg = b;
    if (s->on_invoke) s->on_invoke(s, a, b);
    return S_OK;
}
static const TestDelegateVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_invoke };

/* 3-slot only COM object (missing slot 3 Invoke) */
typedef struct { const void *vtbl; } ThreeSlotObj;
static HRESULT WINAPI ts_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ts_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI ts_rel(void *s) { (void)s; return 1; }
static void *const g_3slot_vtbl[4] = { (void *)ts_qi, (void *)ts_ar, (void *)ts_rel, NULL };

/* ---- Guest activation factory for RoRegisterActivationFactories ---- */
static LONG g_custom_inst_count = 0;
typedef struct { const IInspVtbl_t *lpVtbl; LONG refs; } CustomInst;
static HRESULT WINAPI ci_qi(IInsp_t *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown_t) || IsEqualGUID(r, &IID_IInspectable_t)) { s->lpVtbl->AddRef(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ci_ar(IInsp_t *s) { return (ULONG)InterlockedIncrement(&((CustomInst *)s)->refs); }
static ULONG WINAPI ci_rel(IInsp_t *s)
{
    LONG r = InterlockedDecrement(&((CustomInst *)s)->refs);
    if (!r) HeapFree(GetProcessHeap(), 0, s);
    return (ULONG)r;
}
static HRESULT WINAPI ci_iids(IInsp_t *s, ULONG *c, GUID **g) { (void)s; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI ci_cls(IInsp_t *s, HSTRING_ *n) { (void)s; *n = mk_hstr(L"Titania.Custom1440"); return S_OK; }
static HRESULT WINAPI ci_tl(IInsp_t *s, INT32 *l) { (void)s; *l = 0; return S_OK; }
static const IInspVtbl_t g_ci_vtbl = { ci_qi, ci_ar, ci_rel, ci_iids, ci_cls, ci_tl };

static HRESULT WINAPI cf_qi(IInsp_t *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown_t) || IsEqualGUID(r, &IID_IInspectable_t) || IsEqualGUID(r, &IID_IActivationFactory_t)) {
        *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_ar(IInsp_t *s) { (void)s; return 2; }
static ULONG WINAPI cf_rel(IInsp_t *s) { (void)s; return 1; }
static HRESULT WINAPI cf_act(IAF_t *s, IInsp_t **out)
{
    (void)s;
    CustomInst *inst = (CustomInst *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*inst));
    if (!inst) return E_OUTOFMEMORY;
    inst->lpVtbl = &g_ci_vtbl;
    inst->refs = 1;
    InterlockedIncrement(&g_custom_inst_count);
    *out = (IInsp_t *)inst;
    return S_OK;
}
static const IAFVtbl_t g_cf_vtbl = { { cf_qi, cf_ar, cf_rel, ci_iids, ci_cls, ci_tl }, cf_act };
static IAF_t g_custom_factory = { &g_cf_vtbl };

static HRESULT WINAPI get_custom_factory_cb(HSTRING_ cls, IAF_t **out)
{
    (void)cls;
    *out = &g_custom_factory;
    return S_OK;
}

/* ---- RoGetParameterizedTypeInstanceIID locator ---- */
typedef struct RoBuilder_t RoBuilder_t;
typedef struct {
    HRESULT (WINAPI *SetWinRtInterface)(RoBuilder_t *, GUID);
    HRESULT (WINAPI *SetDelegate)(RoBuilder_t *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(RoBuilder_t *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(RoBuilder_t *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(RoBuilder_t *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(RoBuilder_t *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetStruct)(RoBuilder_t *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetEnum)(RoBuilder_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetParameterizedInterface)(RoBuilder_t *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(RoBuilder_t *, GUID, UINT32);
} RoBuilderVtbl_t;
struct RoBuilder_t { const RoBuilderVtbl_t *vt; };

typedef struct RoLoc_t RoLoc_t;
typedef struct { HRESULT (WINAPI *Locate)(const RoLoc_t *, const WCHAR *, RoBuilder_t *); } RoLocVtbl_t;
struct RoLoc_t { const RoLocVtbl_t *vt; };

static HRESULT WINAPI test_locate(const RoLoc_t *loc, const WCHAR *name, RoBuilder_t *b)
{
    (void)loc;
    if (wcscmp(name, L"Windows.Foundation.Collections.IVector`1") == 0)
        return b->vt->SetParameterizedInterface(b, IID_IVector_PIID_t, 1);
    return E_FAIL;
}
static const RoLocVtbl_t g_loc_vtbl = { test_locate };
static const RoLoc_t g_loc = { &g_loc_vtbl };

static HRESULT g_hostile_null_self_hr = S_OK;
static HRESULT g_hostile_bad_struct_hr = S_OK;
static HRESULT WINAPI hostile_locate(const RoLoc_t *loc, const WCHAR *name, RoBuilder_t *b)
{
    (void)loc;
    if (wcscmp(name, L"Windows.Foundation.Collections.IVector`1") == 0)
        return b->vt->SetParameterizedInterface(b, IID_IVector_PIID_t, 1);
    /* Passing NULL self must fail cleanly with E_INVALIDARG (no crash) */
    g_hostile_null_self_hr = b->vt->SetWinRtInterface(NULL, IID_IUnknown_t);
    /* Passing bad field pointer to SetStruct must fail and leave b->set == false */
    const WCHAR *bad_fields[1] = { (const WCHAR *)g_noaccess };
    g_hostile_bad_struct_hr = b->vt->SetStruct(b, L"Hostile.BadStruct", 1, bad_fields);
    /* Ignore failure and return S_OK -> caller must reject with E_UNEXPECTED */
    return S_OK;
}
static const RoLocVtbl_t g_hostile_loc_vtbl = { hostile_locate };
static const RoLoc_t g_hostile_loc = { &g_hostile_loc_vtbl };

typedef struct {
    UINT32 flags;
    UINT32 len;
    UINT32 reserved[2];
    const WCHAR *buf;
} ForgedHstr_t;

/* ================================================================ 1. WinRT Core + Combase */
static void test_winrt_core_and_combase(void)
{
    /* Bad pointers on RoGetActivationFactory / RoActivateInstance */
    HSTRING_ bad_hstr = (HSTRING_)g_noaccess;
    void *p = (void *)(uintptr_t)0x1234;
    CHECK(pRoGetAF(bad_hstr, &IID_IActivationFactory_t, &p) == E_INVALIDARG && p == NULL, "RoGetAF bad HSTRING");
    CHECK(pRoGetAF(mk_hstr(L"Windows.Gaming.UI.GameBar"), (const GUID *)g_noaccess, &p) == E_INVALIDARG, "RoGetAF bad iid");
    HSTRING_ gb_name = mk_hstr(L"Windows.Gaming.UI.GameBar");
    CHECK(pRoGetAF(gb_name, &IID_IActivationFactory_t, (void **)g_noaccess) == E_POINTER, "RoGetAF bad out");
    CHECK(pRoActInst(gb_name, (void **)g_noaccess) == E_POINTER, "RoActInst bad out");
    CHECK(pRoActInst(bad_hstr, &p) == E_INVALIDARG && p == NULL, "RoActInst bad HSTRING");

    /* IInspectable bad-pointer probes on factory (tt_winrt_iids / tt_hstring_create) */
    IAF_t *af = NULL;
    CHECK(SUCCEEDED(pRoGetAF(gb_name, &IID_IActivationFactory_t, (void **)&af)) && af != NULL, "RoGetAF GameBar");
    if (af) {
        ULONG cnt = 99; GUID *iids = NULL; HSTRING_ cn = (HSTRING_)(uintptr_t)1; INT32 tl = -1;
        CHECK(af->lpVtbl->base.GetIids((IInsp_t *)af, (ULONG *)g_noaccess, &iids) == E_POINTER, "GetIids bad count");
        CHECK(af->lpVtbl->base.GetIids((IInsp_t *)af, &cnt, (GUID **)g_noaccess) == E_POINTER, "GetIids bad out");
        CHECK(SUCCEEDED(af->lpVtbl->base.GetIids((IInsp_t *)af, &cnt, &iids)) && cnt >= 2 && iids != NULL, "GetIids ok");
        if (iids) CoTaskMemFree(iids);
        CHECK(af->lpVtbl->base.GetRuntimeClassName((IInsp_t *)af, (HSTRING_ *)g_noaccess) == E_POINTER, "GetRuntimeClassName bad out");
        CHECK(af->lpVtbl->base.GetRuntimeClassName((IInsp_t *)af, &cn) == E_ILLEGAL_METHOD_CALL_t && cn == NULL, "Factory GetRuntimeClassName E_ILLEGAL_METHOD_CALL");
        CHECK(af->lpVtbl->base.GetTrustLevel((IInsp_t *)af, (INT32 *)g_noaccess) == E_POINTER, "GetTrustLevel bad out");
        CHECK(SUCCEEDED(af->lpVtbl->base.GetTrustLevel((IInsp_t *)af, &tl)) && tl == 0, "GetTrustLevel BaseTrust");
        af->lpVtbl->base.Release((IInsp_t *)af);
    }
    pWinDelStr(gb_name);

    /* RoRegisterActivationFactories: batch duplicate rejection + bad fn + valid AppCall activation */
    HSTRING_ cname = mk_hstr(L"Titania.Custom1440");
    HSTRING_ dup_ids[2] = { cname, cname };
    void *dup_fns[2] = { (void *)get_custom_factory_cb, (void *)get_custom_factory_cb };
    void *bad_fns[1] = { g_noaccess };
    void *cookie = (void *)(uintptr_t)1;
    CHECK(pRoRegAF(dup_ids, dup_fns, 2, &cookie) == CO_E_OBJISREG_t && cookie == NULL, "RoRegAF batch dup");
    CHECK(pRoRegAF(&cname, bad_fns, 1, &cookie) == E_INVALIDARG && cookie == NULL, "RoRegAF bad fn ptr");
    CHECK(SUCCEEDED(pRoRegAF(&cname, dup_fns, 1, &cookie)) && cookie != NULL, "RoRegAF valid");
    IInsp_t *cinst = NULL;
    CHECK(SUCCEEDED(pRoActInst(cname, (void **)&cinst)) && cinst != NULL && g_custom_inst_count == 1, "RoActInst custom factory");
    if (cinst) cinst->lpVtbl->Release(cinst);
    pRoRevAF(cookie);
    CHECK(pRoActInst(cname, (void **)&cinst) == REGDB_E_CLASSNOTREG, "RoActInst after revoke");
    pWinDelStr(cname);

    /* RoOriginateErrorW / SetRestrictedErrorInfo / GetRestrictedErrorInfo / WindowsStringHasEmbeddedNull */
    CHECK(pRoOrigErrW(S_OK, 10, (const WCHAR *)g_noaccess) == FALSE, "RoOrigErrW S_OK bad msg");
    CHECK(pRoOrigErrW(E_FAIL, 10, (const WCHAR *)g_noaccess) == FALSE, "RoOrigErrW E_FAIL bad msg");
    CHECK(pRoOrigErrW(E_ACCESSDENIED, 0, L"edge-err-1440") == TRUE, "RoOrigErrW valid");
    CHECK(pSetREI(g_noaccess) == E_INVALIDARG, "SetREI bad ptr");
    CHECK(pGetREI((void **)g_noaccess) == E_POINTER, "GetREI bad out");
    void *rei = NULL;
    CHECK(pGetREI(&rei) == S_OK && rei != NULL, "GetREI valid");
    if (rei) ((IUnknown *)rei)->lpVtbl->Release((IUnknown *)rei);

    WCHAR nul_w[4] = { 'a', 0, 'b', 0 };
    HSTRING_ hnul = NULL;
    pWinCreateStr(nul_w, 3, &hnul);
    BOOL has_nul = FALSE;
    CHECK(pWinHasNull(hnul, &has_nul) == S_OK && has_nul == TRUE, "WinHasNull true");
    CHECK(pWinHasNull(bad_hstr, &has_nul) == E_INVALIDARG, "WinHasNull bad hstr");
    CHECK(pWinHasNull(hnul, (BOOL *)g_noaccess) == E_INVALIDARG, "WinHasNull bad out");
    pWinDelStr(hnul);

    /* Forged HSTRINGs: (a) len==0 with unreadable buf; (b) page-end non-NUL-terminated buffer */
    {
        ForgedHstr_t fzero = { 1, 0, { 0, 0 }, (const WCHAR *)g_noaccess };
        void *af_out = (void *)(uintptr_t)1;
        CHECK(pRoGetAF((HSTRING_)&fzero, &IID_IActivationFactory_t, &af_out) == E_INVALIDARG && af_out == NULL,
              "Forged HSTRING len==0 bad buf RoGetAF");
        has_nul = TRUE;
        CHECK(pWinHasNull((HSTRING_)&fzero, &has_nul) == S_OK && has_nul == FALSE,
              "Forged HSTRING len==0 bad buf WinHasNull");

        BYTE *twopg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(twopg != NULL, "VirtualAlloc 2 pages for forged HSTRING");
        if (twopg) {
            DWORD oldp = 0;
            VirtualProtect(twopg + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *edge = (WCHAR *)(twopg + 4096 - 4 * sizeof(WCHAR));
            edge[0] = 'A'; edge[1] = 'B'; edge[2] = 'C'; edge[3] = 'D'; /* no NUL before PAGE_NOACCESS */
            ForgedHstr_t fedge = { 1, 4, { 0, 0 }, edge };
            af_out = (void *)(uintptr_t)1;
            CHECK(pRoGetAF((HSTRING_)&fedge, &IID_IActivationFactory_t, &af_out) == E_INVALIDARG && af_out == NULL,
                  "Forged page-end non-NUL HSTRING RoGetAF");
            CHECK(pWinHasNull((HSTRING_)&fedge, &has_nul) == E_INVALIDARG,
                  "Forged page-end non-NUL HSTRING WinHasNull");
            VirtualFree(twopg, 0, MEM_RELEASE);
        }
    }

    /* RoGetApartmentIdentifier / RoRegisterForApartmentShutdown */
    UINT64 aid = 0;
    CHECK(pRoGetAptId((UINT64 *)g_noaccess) == E_POINTER, "RoGetAptId bad out");
    CHECK(pRoGetAptId(&aid) == S_OK && aid != 0, "RoGetAptId ok");
    CHECK(pRoRegShut(g_noaccess, &aid, &cookie) == E_INVALIDARG && aid == 0 && cookie == NULL, "RoRegShut bad cb");
    TestDelegate shut_cb = { &g_td_vtbl, 1, 0, 0, NULL };
    CHECK(pRoRegShut(&shut_cb, &aid, &cookie) == S_OK && cookie != NULL && shut_cb.refs == 2, "RoRegShut ok");
    CHECK(pRoUnregShut(cookie) == S_OK && shut_cb.refs == 1, "RoUnregShut ok");

    /* RoGetParameterizedTypeInstanceIID: bad probes + valid IVector<Int32> */
    GUID piid = { 0 };
    HANDLE extra = NULL;
    const WCHAR *els[2] = { L"Windows.Foundation.Collections.IVector`1", L"Int32" };
    CHECK(pRoGetParamIID(2, (const WCHAR **)g_noaccess, &g_loc, &piid, &extra) == E_INVALIDARG, "RoGetParamIID bad el");
    CHECK(pRoGetParamIID(2, els, g_noaccess, &piid, &extra) == E_INVALIDARG, "RoGetParamIID bad loc");
    CHECK(pRoGetParamIID(2, els, &g_loc, (GUID *)g_noaccess, &extra) == E_POINTER, "RoGetParamIID bad iid");
    CHECK(pRoGetParamIID(2, els, &g_loc, &piid, &extra) == S_OK && extra != NULL, "RoGetParamIID IVector<Int32>");
    if (extra) {
        const char *sig = pRoParamSig(extra);
        CHECK(sig != NULL && strstr(sig, "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};i4)") != NULL,
              "RoParamSig got %s", sig ? sig : "(null)");
        pRoFreeParamExtra(extra);
    }

    /* Hostile RoLocator: NULL self to builder + failed SetStruct ignored -> E_UNEXPECTED */
    {
        const WCHAR *hels[2] = { L"Windows.Foundation.Collections.IVector`1", L"Hostile.BadStruct" };
        GUID hpiid = { 0 };
        HANDLE hextra = (HANDLE)(uintptr_t)1;
        g_hostile_null_self_hr = S_OK;
        g_hostile_bad_struct_hr = S_OK;
        CHECK(pRoGetParamIID(2, hels, &g_hostile_loc, &hpiid, &hextra) == E_UNEXPECTED && hextra == NULL,
              "Hostile RoLocator returns E_UNEXPECTED");
        CHECK(g_hostile_null_self_hr == E_INVALIDARG, "Builder NULL self hr=0x%lx", (unsigned long)g_hostile_null_self_hr);
        CHECK(g_hostile_bad_struct_hr == E_INVALIDARG, "Builder bad SetStruct hr=0x%lx", (unsigned long)g_hostile_bad_struct_hr);
    }

    /* CoCreateInstanceFromPackage / CoGetClassObjectFromPackage pointer probes */
    if (pCoCIModPkg && pCoGCOFromPkg) {
        void *outp = (void *)(uintptr_t)1;
        CHECK(pCoCIModPkg((const GUID *)g_noaccess, NULL, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown_t, &outp) == E_INVALIDARG && outp == NULL,
              "CoCreateInstanceFromPackage bad clsid");
        CHECK(pCoCIModPkg(&IID_IUnknown_t, NULL, CLSCTX_INPROC_SERVER, (const WCHAR *)g_noaccess, &IID_IUnknown_t, &outp) == E_INVALIDARG,
              "CoCreateInstanceFromPackage bad pkg");
        CHECK(pCoGCOFromPkg(&IID_IUnknown_t, CLSCTX_INPROC_SERVER, NULL, (const WCHAR *)g_noaccess, &IID_IUnknown_t, &outp) == E_INVALIDARG,
              "CoGetClassObjectFromPackage bad pkg");
    }
}

/* ================================================================ 2. CoreMessaging */
typedef struct { DWORD dwSize; INT32 threadType; INT32 apartmentType; } DQOpts_t;
typedef struct IDQTimer_t IDQTimer_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *get_Interval)(IDQTimer_t *, INT64 *);
    HRESULT (WINAPI *put_Interval)(IDQTimer_t *, INT64);
    HRESULT (WINAPI *get_IsRunning)(IDQTimer_t *, BYTE *);
    HRESULT (WINAPI *get_IsRepeating)(IDQTimer_t *, BYTE *);
    HRESULT (WINAPI *put_IsRepeating)(IDQTimer_t *, BYTE);
    HRESULT (WINAPI *Start)(IDQTimer_t *);
    HRESULT (WINAPI *Stop)(IDQTimer_t *);
    HRESULT (WINAPI *add_Tick)(IDQTimer_t *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_Tick)(IDQTimer_t *, EventRegistrationToken_);
} IDQTimerVtbl_t;
struct IDQTimer_t { const IDQTimerVtbl_t *lpVtbl; };

typedef struct IDQ_t IDQ_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *CreateTimer)(IDQ_t *, IDQTimer_t **);
    HRESULT (WINAPI *TryEnqueue)(IDQ_t *, void *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(IDQ_t *, INT32, void *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(IDQ_t *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_ShutdownStarting)(IDQ_t *, EventRegistrationToken_);
    HRESULT (WINAPI *add_ShutdownCompleted)(IDQ_t *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(IDQ_t *, EventRegistrationToken_);
} IDQVtbl_t;
struct IDQ_t { const IDQVtbl_t *lpVtbl; };

typedef struct IDQ2_t IDQ2_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *get_HasThreadAccess)(IDQ2_t *, BYTE *);
} IDQ2Vtbl_t;
struct IDQ2_t { const IDQ2Vtbl_t *lpVtbl; };

typedef struct IDQC_t IDQC_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *get_DispatcherQueue)(IDQC_t *, IDQ_t **);
    HRESULT (WINAPI *ShutdownQueueAsync)(IDQC_t *, IAsyncAct_t **);
} IDQCVtbl_t;
struct IDQC_t { const IDQCVtbl_t *lpVtbl; };

static HANDLE g_dq_done_ev = NULL;
static IDQ_t *g_reent_dq = NULL;
static TestDelegate *g_reent_second = NULL;
static void dq_reent_cb(TestDelegate *s, void *a, intptr_t b)
{
    (void)s; (void)a; (void)b;
    if (g_reent_dq && g_reent_second) {
        BYTE ok = 0;
        g_reent_dq->lpVtbl->TryEnqueue(g_reent_dq, g_reent_second, &ok);
    }
}
static void dq_signal_cb(TestDelegate *s, void *a, intptr_t b)
{
    (void)s; (void)a; (void)b;
    if (g_dq_done_ev) SetEvent(g_dq_done_ev);
}

static void test_coremessaging(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;

    /* Factory ActivateInstance bad pointer -> E_POINTER, valid -> E_NOTIMPL */
    HSTRING_ dq_cls = mk_hstr(L"Windows.System.DispatcherQueue");
    IAF_t *dqaf = NULL;
    CHECK(SUCCEEDED(pRoGetAF(dq_cls, &IID_IActivationFactory_t, (void **)&dqaf)) && dqaf != NULL, "DQ factory");
    if (dqaf) {
        IInsp_t *inst = (IInsp_t *)(uintptr_t)1;
        CHECK(dqaf->lpVtbl->ActivateInstance(dqaf, (IInsp_t **)g_noaccess) == E_POINTER, "DQ ActivateInstance bad out");
        CHECK(dqaf->lpVtbl->ActivateInstance(dqaf, &inst) == E_NOTIMPL && inst == NULL, "DQ ActivateInstance E_NOTIMPL");
        dqaf->lpVtbl->base.Release((IInsp_t *)dqaf);
    }
    pWinDelStr(dq_cls);

    HRESULT (WINAPI *pCreateDQC)(DQOpts_t, IDQC_t **) =
        (HRESULT (WINAPI *)(DQOpts_t, IDQC_t **))GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreateDQC != NULL, "CreateDispatcherQueueController export");
    if (!pCreateDQC) return;

    DQOpts_t opts = { sizeof(opts), 1 /* DEDICATED */, 2 /* STA */ };
    IDQC_t *ctrl = NULL;
    CHECK(pCreateDQC(opts, (IDQC_t **)g_noaccess) == E_POINTER, "CreateDQC bad out");
    CHECK(SUCCEEDED(pCreateDQC(opts, &ctrl)) && ctrl != NULL, "CreateDQC dedicated");
    if (!ctrl) return;

    IDQ_t *dq = NULL;
    CHECK(ctrl->lpVtbl->get_DispatcherQueue(ctrl, (IDQ_t **)g_noaccess) == E_POINTER, "get_DQ bad out");
    CHECK(SUCCEEDED(ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq)) && dq != NULL, "get_DQ ok");
    if (dq) {
        BYTE ok = 1;
        ThreeSlotObj bad3 = { g_3slot_vtbl };
        CHECK(dq->lpVtbl->TryEnqueue(dq, g_noaccess, &ok) == E_INVALIDARG && ok == 0, "TryEnqueue bad cb");
        CHECK(dq->lpVtbl->TryEnqueue(dq, &bad3, &ok) == E_INVALIDARG && ok == 0, "TryEnqueue 3-slot cb");
        CHECK(dq->lpVtbl->TryEnqueue(dq, &bad3, (BYTE *)g_noaccess) == E_POINTER, "TryEnqueue bad out");

        IDQ2_t *dq2 = NULL;
        CHECK(SUCCEEDED(dq->lpVtbl->base.QueryInterface((IInsp_t *)dq, &IID_IDQ2_t, (void **)&dq2)) && dq2 != NULL, "QI IDQ2");
        if (dq2) {
            BYTE has = 1;
            CHECK(dq2->lpVtbl->get_HasThreadAccess(dq2, (BYTE *)g_noaccess) == E_POINTER, "HasThreadAccess bad out");
            CHECK(SUCCEEDED(dq2->lpVtbl->get_HasThreadAccess(dq2, &has)) && has == 0, "HasThreadAccess dedicated=0");
            dq2->lpVtbl->base.Release((IInsp_t *)dq2);
        }

        /* Re-entrant work item enqueue */
        g_dq_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        TestDelegate second = { &g_td_vtbl, 1, 0, 0, dq_signal_cb };
        TestDelegate first  = { &g_td_vtbl, 1, 0, 0, dq_reent_cb };
        g_reent_dq = dq; g_reent_second = &second;
        CHECK(SUCCEEDED(dq->lpVtbl->TryEnqueue(dq, &first, &ok)) && ok == 1, "TryEnqueue reentrant");
        CHECK(WaitForSingleObject(g_dq_done_ev, 5000) == WAIT_OBJECT_0, "reentrant work completed");
        CHECK(first.calls == 1 && second.calls == 1, "reentrant calls %ld %ld", (long)first.calls, (long)second.calls);
        CloseHandle(g_dq_done_ev); g_dq_done_ev = NULL;
        g_reent_dq = NULL; g_reent_second = NULL;

        /* Timer probes */
        IDQTimer_t *tmr = NULL;
        CHECK(dq->lpVtbl->CreateTimer(dq, (IDQTimer_t **)g_noaccess) == E_POINTER, "CreateTimer bad out");
        CHECK(SUCCEEDED(dq->lpVtbl->CreateTimer(dq, &tmr)) && tmr != NULL, "CreateTimer ok");
        if (tmr) {
            EventRegistrationToken_ tok = { 0 };
            CHECK(tmr->lpVtbl->get_Interval(tmr, (INT64 *)g_noaccess) == E_POINTER, "Timer get_Interval bad out");
            CHECK(tmr->lpVtbl->put_Interval(tmr, -1) == E_INVALIDARG, "Timer negative interval");
            CHECK(tmr->lpVtbl->add_Tick(tmr, g_noaccess, &tok) == E_INVALIDARG, "Timer add_Tick bad handler");
            CHECK(tmr->lpVtbl->add_Tick(tmr, &first, (EventRegistrationToken_ *)g_noaccess) == E_POINTER, "Timer add_Tick bad tok");
            tmr->lpVtbl->base.Release((IInsp_t *)tmr);
        }

        /* ShutdownQueueAsync + put_Completed/get_Completed retention + Close() */
        IAsyncAct_t *act = NULL;
        CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (IAsyncAct_t **)g_noaccess) == E_POINTER, "ShutdownQueueAsync bad out");
        CHECK(SUCCEEDED(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act)) && act != NULL, "ShutdownQueueAsync ok");
        if (act) {
            g_dq_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            TestDelegate comp = { &g_td_vtbl, 1, 0, 0, dq_signal_cb };
            CHECK(act->lpVtbl->put_Completed(act, g_noaccess) == E_INVALIDARG, "ShutdownAction put_Completed bad");
            CHECK(SUCCEEDED(act->lpVtbl->put_Completed(act, &comp)), "ShutdownAction put_Completed ok");
            CHECK(WaitForSingleObject(g_dq_done_ev, 5000) == WAIT_OBJECT_0 && comp.calls == 1, "ShutdownAction completed");
            CloseHandle(g_dq_done_ev); g_dq_done_ev = NULL;

            /* get_Completed still returns handler after completion until Close() */
            void *got_h = NULL;
            CHECK(SUCCEEDED(act->lpVtbl->get_Completed(act, &got_h)) && got_h == &comp, "ShutdownAction get_Completed retained");
            if (got_h) ((IUnknown *)got_h)->lpVtbl->Release((IUnknown *)got_h);
            CHECK(act->lpVtbl->put_Completed(act, &comp) == E_ILLEGAL_DELEGATE_ASSIGN_t, "ShutdownAction double put_Completed");

            IAsyncInfo_t *ai = NULL;
            CHECK(SUCCEEDED(act->lpVtbl->base.QueryInterface((IInsp_t *)act, &IID_IAsyncInfo_t, (void **)&ai)) && ai != NULL, "ShutdownAction QI IAsyncInfo");
            if (ai) {
                INT32 st = -1;
                CHECK(SUCCEEDED(ai->lpVtbl->get_Status(ai, &st)) && st == 1, "ShutdownAction status=Completed");
                CHECK(SUCCEEDED(ai->lpVtbl->Close(ai)), "ShutdownAction Close");
                CHECK(ai->lpVtbl->get_Status(ai, &st) == E_ILLEGAL_METHOD_CALL_t, "ShutdownAction status after Close");
                CHECK(act->lpVtbl->get_Completed(act, &got_h) == E_ILLEGAL_METHOD_CALL_t && got_h == NULL, "ShutdownAction get_Completed after Close");
                CHECK(act->lpVtbl->GetResults(act) == E_ILLEGAL_METHOD_CALL_t, "ShutdownAction GetResults after Close");
                ai->lpVtbl->base.Release((IInsp_t *)ai);
            }
            /* Wait for worker thread to return from Invoke() -> to_invoke->release() while act is still alive */
            for (int w = 0; w < 200 && InterlockedCompareExchange(&comp.refs, 0, 0) > 1; w++) Sleep(5);
            CHECK(comp.refs == 1, "ShutdownAction handler released on Close (refs=%ld)", (long)comp.refs);
            act->lpVtbl->base.Release((IInsp_t *)act);
        }
        dq->lpVtbl->base.Release((IInsp_t *)dq);
    }
    ctrl->lpVtbl->base.Release((IInsp_t *)ctrl);
}

/* ================================================================ 3. WinRT Net + GameBar */
typedef struct IHostNameFac_t IHostNameFac_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *CreateHostName)(IHostNameFac_t *, HSTRING_, void **);
} IHostNameFacVtbl_t;
struct IHostNameFac_t { const IHostNameFacVtbl_t *lpVtbl; };

typedef struct IEndpointPairFac_t IEndpointPairFac_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *CreateEndpointPair)(IEndpointPairFac_t *, void *, HSTRING_, void *, HSTRING_, void **);
} IEndpointPairFacVtbl_t;
struct IEndpointPairFac_t { const IEndpointPairFacVtbl_t *lpVtbl; };

typedef struct INetInfoStatics_t INetInfoStatics_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *GetConnectionProfiles)(INetInfoStatics_t *, void **);
    HRESULT (WINAPI *GetInternetConnectionProfile)(INetInfoStatics_t *, void **);
    HRESULT (WINAPI *GetLanIdentifiers)(INetInfoStatics_t *, void **);
    HRESULT (WINAPI *GetHostNames)(INetInfoStatics_t *, void **);
    HRESULT (WINAPI *GetProxyConfigurationAsync)(INetInfoStatics_t *, void *, IAsyncOp_t **);
} INetInfoStaticsVtbl_t;
struct INetInfoStatics_t { const INetInfoStaticsVtbl_t *lpVtbl; };

typedef struct IGameBarStatics_t IGameBarStatics_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *add_VisibilityChanged)(IGameBarStatics_t *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_VisibilityChanged)(IGameBarStatics_t *, EventRegistrationToken_);
    HRESULT (WINAPI *add_IsInputRedirectedChanged)(IGameBarStatics_t *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_IsInputRedirectedChanged)(IGameBarStatics_t *, EventRegistrationToken_);
    HRESULT (WINAPI *get_Visible)(IGameBarStatics_t *, BYTE *);
    HRESULT (WINAPI *get_IsInputRedirected)(IGameBarStatics_t *, BYTE *);
} IGameBarStaticsVtbl_t;
struct IGameBarStatics_t { const IGameBarStaticsVtbl_t *lpVtbl; };

static void test_winrt_net_and_gamebar(void)
{
    /* HostName ActivateInstance + .invalid rejection + bad HSTRING */
    HSTRING_ hn_cls = mk_hstr(L"Windows.Networking.HostName");
    IAF_t *hnaf = NULL;
    CHECK(SUCCEEDED(pRoGetAF(hn_cls, &IID_IActivationFactory_t, (void **)&hnaf)) && hnaf != NULL, "HostName AF");
    if (hnaf) {
        IInsp_t *inst = (IInsp_t *)(uintptr_t)1;
        CHECK(hnaf->lpVtbl->ActivateInstance(hnaf, (IInsp_t **)g_noaccess) == E_POINTER, "HostName ActivateInstance bad out");
        CHECK(hnaf->lpVtbl->ActivateInstance(hnaf, &inst) == E_NOTIMPL && inst == NULL, "HostName ActivateInstance E_NOTIMPL");
        IHostNameFac_t *hnf = NULL;
        CHECK(SUCCEEDED(hnaf->lpVtbl->base.QueryInterface((IInsp_t *)hnaf, &IID_IHostNameFactory_t, (void **)&hnf)) && hnf != NULL, "QI IHostNameFactory");
        if (hnf) {
            void *hn = NULL;
            HSTRING_ inv = mk_hstr(L"foo.invalid");
            CHECK(hnf->lpVtbl->CreateHostName(hnf, inv, &hn) == E_INVALIDARG && hn == NULL, "HostName .invalid rejected");
            CHECK(hnf->lpVtbl->CreateHostName(hnf, (HSTRING_)g_noaccess, &hn) == E_INVALIDARG, "HostName bad HSTRING");
            pWinDelStr(inv);
            hnf->lpVtbl->base.Release((IInsp_t *)hnf);
        }
        hnaf->lpVtbl->base.Release((IInsp_t *)hnaf);
    }
    pWinDelStr(hn_cls);

    /* EndpointPair bad COM pointer -> E_INVALIDARG */
    HSTRING_ ep_cls = mk_hstr(L"Windows.Networking.EndpointPair");
    IEndpointPairFac_t *epf = NULL;
    CHECK(SUCCEEDED(pRoGetAF(ep_cls, &IID_IEndpointPairFac_t, (void **)&epf)) && epf != NULL, "EndpointPair factory");
    if (epf) {
        void *ep = (void *)(uintptr_t)1;
        CHECK(epf->lpVtbl->CreateEndpointPair(epf, g_noaccess, NULL, NULL, NULL, &ep) == E_INVALIDARG && ep == NULL,
              "CreateEndpointPair bad localHost");
        epf->lpVtbl->base.Release((IInsp_t *)epf);
    }
    pWinDelStr(ep_cls);

    /* NetworkInformation: GetProxyConfigurationAsync bad uri + IAsyncInfo::Close() drops handler */
    HSTRING_ ni_cls = mk_hstr(L"Windows.Networking.Connectivity.NetworkInformation");
    INetInfoStatics_t *nis = NULL;
    CHECK(SUCCEEDED(pRoGetAF(ni_cls, &IID_INetInfoStatics_t, (void **)&nis)) && nis != NULL, "NetInfo statics");
    if (nis) {
        IAsyncOp_t *op = NULL;
        CHECK(nis->lpVtbl->GetProxyConfigurationAsync(nis, g_noaccess, &op) == E_INVALIDARG && op == NULL, "ProxyCfg bad uri");
        TestDelegate fake_uri = { &g_td_vtbl, 1, 0, 0, NULL };
        CHECK(SUCCEEDED(nis->lpVtbl->GetProxyConfigurationAsync(nis, &fake_uri, &op)) && op != NULL, "ProxyCfg valid");
        if (op) {
            TestDelegate comp = { &g_td_vtbl, 1, 0, 0, NULL };
            CHECK(SUCCEEDED(op->lpVtbl->put_Completed(op, &comp)) && comp.calls == 1 && comp.refs == 2, "ProxyCfg put_Completed");
            IAsyncInfo_t *ai = NULL;
            CHECK(SUCCEEDED(op->lpVtbl->base.QueryInterface((IInsp_t *)op, &IID_IAsyncInfo_t, (void **)&ai)) && ai != NULL, "ProxyCfg QI IAsyncInfo");
            if (ai) {
                INT32 st = 0;
                CHECK(SUCCEEDED(ai->lpVtbl->Close(ai)), "ProxyCfg Close");
                CHECK(comp.refs == 1, "ProxyCfg Close released handler (refs=%ld)", (long)comp.refs);
                CHECK(ai->lpVtbl->get_Status(ai, &st) == E_ILLEGAL_METHOD_CALL_t && st == 4, "ProxyCfg status after Close");
                void *res = (void *)(uintptr_t)1;
                CHECK(op->lpVtbl->GetResults(op, &res) == E_ILLEGAL_METHOD_CALL_t && res == NULL, "ProxyCfg GetResults after Close");
                ai->lpVtbl->base.Release((IInsp_t *)ai);
            }
            op->lpVtbl->base.Release((IInsp_t *)op);
        }
        nis->lpVtbl->base.Release((IInsp_t *)nis);
    }
    pWinDelStr(ni_cls);

    /* GameBar: 4-slot probe + visibility/input-redirected + token lifecycle */
    HSTRING_ gb_cls = mk_hstr(L"Windows.Gaming.UI.GameBar");
    IGameBarStatics_t *gbs = NULL;
    CHECK(SUCCEEDED(pRoGetAF(gb_cls, &IID_IGameBarStatics_t, (void **)&gbs)) && gbs != NULL, "GameBar statics");
    if (gbs) {
        BYTE vis = 7, redir = 7;
        CHECK(gbs->lpVtbl->get_Visible(gbs, (BYTE *)g_noaccess) == E_POINTER, "GameBar get_Visible bad");
        CHECK(SUCCEEDED(gbs->lpVtbl->get_Visible(gbs, &vis)) && vis == 0, "GameBar Visible==0");
        CHECK(SUCCEEDED(gbs->lpVtbl->get_IsInputRedirected(gbs, &redir)) && redir == 0, "GameBar IsInputRedirected==0");
        ThreeSlotObj bad3 = { g_3slot_vtbl };
        EventRegistrationToken_ t1 = { 0 }, t2 = { 0 };
        CHECK(gbs->lpVtbl->add_VisibilityChanged(gbs, &bad3, &t1) == E_NOINTERFACE && t1.value == 0, "GameBar rejects 3-slot handler");
        TestDelegate h = { &g_td_vtbl, 1, 0, 0, NULL };
        CHECK(SUCCEEDED(gbs->lpVtbl->add_VisibilityChanged(gbs, &h, &t1)) && t1.value != 0 && h.refs == 2, "GameBar add_Vis");
        CHECK(SUCCEEDED(gbs->lpVtbl->add_IsInputRedirectedChanged(gbs, &h, &t2)) && t2.value != 0 && t2.value != t1.value && h.refs == 3, "GameBar add_Input");
        CHECK(SUCCEEDED(gbs->lpVtbl->remove_VisibilityChanged(gbs, t1)) && h.refs == 2, "GameBar remove_Vis");
        CHECK(SUCCEEDED(gbs->lpVtbl->remove_IsInputRedirectedChanged(gbs, t2)) && h.refs == 1, "GameBar remove_Input");
        gbs->lpVtbl->base.Release((IInsp_t *)gbs);
    }
    pWinDelStr(gb_cls);
}

/* ================================================================ 4. Windows.Storage */
typedef struct IRasRefStatics_t IRasRefStatics_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *CreateFromFile)(IRasRefStatics_t *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(IRasRefStatics_t *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(IRasRefStatics_t *, void *, void **);
} IRasRefStaticsVtbl_t;
struct IRasRefStatics_t { const IRasRefStaticsVtbl_t *lpVtbl; };

typedef struct IRasRef_t IRasRef_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *OpenReadAsync)(IRasRef_t *, IAsyncOp_t **);
} IRasRefVtbl_t;
struct IRasRef_t { const IRasRefVtbl_t *lpVtbl; };

typedef struct IVecView_t IVecView_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *GetAt)(IVecView_t *, UINT32, void **);
    HRESULT (WINAPI *get_Size)(IVecView_t *, UINT32 *);
    HRESULT (WINAPI *IndexOf)(IVecView_t *, void *, UINT32 *, BYTE *);
    HRESULT (WINAPI *GetMany)(IVecView_t *, UINT32, UINT32, void **, UINT32 *);
} IVecViewVtbl_t;
struct IVecView_t { const IVecViewVtbl_t *lpVtbl; };

typedef struct IStorageFolder_t IStorageFolder_t;
typedef struct {
    IInspVtbl_t base;
    HRESULT (WINAPI *CreateFileDef)(IStorageFolder_t *, HSTRING_, IAsyncOp_t **);
    HRESULT (WINAPI *CreateFileOpt)(IStorageFolder_t *, HSTRING_, INT32, IAsyncOp_t **);
    HRESULT (WINAPI *CreateFolderDef)(IStorageFolder_t *, HSTRING_, IAsyncOp_t **);
    HRESULT (WINAPI *CreateFolderOpt)(IStorageFolder_t *, HSTRING_, INT32, IAsyncOp_t **);
    HRESULT (WINAPI *GetFileAsync)(IStorageFolder_t *, HSTRING_, IAsyncOp_t **);
    HRESULT (WINAPI *GetFolderAsync)(IStorageFolder_t *, HSTRING_, IAsyncOp_t **);
    HRESULT (WINAPI *GetItemAsync)(IStorageFolder_t *, HSTRING_, IAsyncOp_t **);
    HRESULT (WINAPI *GetFilesAsync)(IStorageFolder_t *, IAsyncOp_t **);
} IStorageFolderVtbl_t;
struct IStorageFolder_t { const IStorageFolderVtbl_t *lpVtbl; };

static void test_windows_storage(void)
{
    /* InMemoryRandomAccessStream factory is not agile (Windows 11 26100: the mask 0x07 in wave_860.c, test_winrt_19) */
    HSTRING_ im_cls = mk_hstr(L"Windows.Storage.Streams.InMemoryRandomAccessStream");
    void *agile = NULL;
    CHECK(pRoGetAF(im_cls, &IID_IAgileObject_t, &agile) == E_NOINTERFACE && agile == NULL, "InMemoryRasFactory IAgileObject");

    IInsp_t *ras = NULL;
    CHECK(SUCCEEDED(pRoActInst(im_cls, (void **)&ras)) && ras != NULL, "Activate InMemoryRandomAccessStream");
    pWinDelStr(im_cls);

    /* RandomAccessStreamReference::CreateFromStream bad pointer + OpenReadAsync Close() lifecycle */
    HSTRING_ rr_cls = mk_hstr(L"Windows.Storage.Streams.RandomAccessStreamReference");
    IRasRefStatics_t *rrs = NULL;
    CHECK(SUCCEEDED(pRoGetAF(rr_cls, &IID_IRasRefStatics_t, (void **)&rrs)) && rrs != NULL, "RasRefStatics");
    pWinDelStr(rr_cls);
    if (rrs) {
        void *ref = (void *)(uintptr_t)1;
        ThreeSlotObj bad3 = { g_3slot_vtbl };
        /* Win11 26100 (run18/p27_sweep269:58-63, W19-82): NULL -> E_POINTER, unreadable -> C0000005 (*out=NULL),
         * 3-slot non-IRandomAccessStream -> E_NOINTERFACE, NULL out -> C0000005 */
        CHECK(rrs->lpVtbl->CreateFromStream(rrs, NULL, &ref) == E_POINTER && ref == NULL, "CreateFromStream NULL");
        ref = (void *)(uintptr_t)1;
        CHECK(call_cfs_expect_av((HRESULT (WINAPI *)(void *, void *, void **))(void *)rrs->lpVtbl->CreateFromStream, rrs, g_noaccess, &ref) == EXCEPTION_ACCESS_VIOLATION && ref == NULL,
              "CreateFromStream noaccess -> C0000005");
        ref = (void *)(uintptr_t)1;
        CHECK(rrs->lpVtbl->CreateFromStream(rrs, &bad3, &ref) == E_NOINTERFACE && ref == NULL, "CreateFromStream 3-slot -> E_NOINTERFACE");
        if (ras) {
            CHECK(call_cfs_expect_av((HRESULT (WINAPI *)(void *, void *, void **))(void *)rrs->lpVtbl->CreateFromStream, rrs, ras, NULL) == EXCEPTION_ACCESS_VIOLATION,
                  "CreateFromStream NULL out -> C0000005");
            IRasRef_t *sref = NULL;
            CHECK(SUCCEEDED(rrs->lpVtbl->CreateFromStream(rrs, ras, (void **)&sref)) && sref != NULL, "CreateFromStream ok");
            if (sref) {
                IAsyncOp_t *op = NULL;
                CHECK(SUCCEEDED(sref->lpVtbl->OpenReadAsync(sref, &op)) && op != NULL, "OpenReadAsync ok");
                if (op) {
                    TestDelegate comp = { &g_td_vtbl, 1, 0, 0, NULL };
                    CHECK(SUCCEEDED(op->lpVtbl->put_Completed(op, &comp)) && comp.calls == 1 && comp.refs == 2, "OpenReadAsync put_Completed");
                    void *got_h = NULL;
                    CHECK(SUCCEEDED(op->lpVtbl->get_Completed(op, &got_h)) && got_h == &comp, "OpenReadAsync get_Completed");
                    if (got_h) ((IUnknown *)got_h)->lpVtbl->Release((IUnknown *)got_h);
                    void *res = NULL;
                    CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res != NULL, "OpenReadAsync GetResults");
                    if (res) {
                        void *ctp = NULL;
                        CHECK(SUCCEEDED(((IUnknown *)res)->lpVtbl->QueryInterface((IUnknown *)res, &IID_IContentTypeProv_t, &ctp)) && ctp != NULL, "QI IContentTypeProvider");
                        if (ctp) ((IUnknown *)ctp)->lpVtbl->Release((IUnknown *)ctp);
                        ((IUnknown *)res)->lpVtbl->Release((IUnknown *)res);
                    }
                    IAsyncInfo_t *ai = NULL;
                    CHECK(SUCCEEDED(op->lpVtbl->base.QueryInterface((IInsp_t *)op, &IID_IAsyncInfo_t, (void **)&ai)) && ai != NULL, "OpenReadAsync QI IAsyncInfo");
                    if (ai) {
                        INT32 st = 0;
                        CHECK(SUCCEEDED(ai->lpVtbl->Close(ai)), "OpenReadAsync Close");
                        CHECK(comp.refs == 1, "OpenReadAsync Close released handler (refs=%ld)", (long)comp.refs);
                        CHECK(ai->lpVtbl->get_Status(ai, &st) == E_ILLEGAL_METHOD_CALL_t && st == 4, "OpenReadAsync status after Close");
                        CHECK(op->lpVtbl->GetResults(op, &res) == E_ILLEGAL_METHOD_CALL_t && res == NULL, "OpenReadAsync GetResults after Close");
                        CHECK(op->lpVtbl->get_Completed(op, &got_h) == E_ILLEGAL_METHOD_CALL_t && got_h == NULL, "OpenReadAsync get_Completed after Close");
                        ai->lpVtbl->base.Release((IInsp_t *)ai);
                    }
                    op->lpVtbl->base.Release((IInsp_t *)op);
                }
                sref->lpVtbl->base.Release((IInsp_t *)sref);
            }
        }
        rrs->lpVtbl->base.Release((IInsp_t *)rrs);
    }
    if (ras) ras->lpVtbl->Release(ras);

    /* StorageFolder::GetFilesAsync -> IVectorView::GetMany start > size returns E_BOUNDS */
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    if (hws) {
        HRESULT (WINAPI *pCreateFromPath)(const WCHAR *, DWORD, REFIID, void **) =
            (HRESULT (WINAPI *)(const WCHAR *, DWORD, REFIID, void **))GetProcAddress(hws, "CreateStorageItemFromPath_FullTrustCaller");
        if (pCreateFromPath) {
            WCHAR tmp[MAX_PATH], dir[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            _snwprintf(dir, MAX_PATH, L"%stt_p2_uwp_edge_%lu", tmp, (unsigned long)GetCurrentProcessId());
            CreateDirectoryW(dir, NULL);
            IStorageFolder_t *fld = NULL;
            if (SUCCEEDED(pCreateFromPath(dir, 0, &IID_IStorageFolder_t, (void **)&fld)) && fld) {
                IAsyncOp_t *fop = NULL;
                CHECK(SUCCEEDED(fld->lpVtbl->GetFilesAsync(fld, &fop)) && fop != NULL, "GetFilesAsync ok");
                if (fop) {
                    IVecView_t *vv = NULL;
                    CHECK(SUCCEEDED(fop->lpVtbl->GetResults(fop, (void **)&vv)) && vv != NULL, "GetFilesAsync GetResults");
                    if (vv) {
                        void *buf[2] = { NULL, NULL };
                        UINT32 actual = 99;
                        CHECK(vv->lpVtbl->GetMany(vv, 5, 2, buf, &actual) == E_BOUNDS_t && actual == 0, "VecView GetMany start>size E_BOUNDS");
                        CHECK(vv->lpVtbl->GetMany(vv, 0, 2, buf, &actual) == S_OK && actual == 0, "VecView GetMany start==size S_OK");
                        vv->lpVtbl->base.Release((IInsp_t *)vv);
                    }
                    fop->lpVtbl->base.Release((IInsp_t *)fop);
                }
                fld->lpVtbl->base.Release((IInsp_t *)fld);
            }
            RemoveDirectoryW(dir);
        }
    }
}

/* ================================================================ 5. AppModel + ANSI APIs */
#pragma pack(push, 4)
typedef struct { USHORT Revision, Build, Minor, Major; } PKG_VER_t;
typedef struct {
    UINT32 reserved, processorArchitecture;
    PKG_VER_t version;
    WCHAR *name, *publisher, *resourceId, *publisherId;
} PKG_ID_W_t;
typedef struct {
    UINT32 reserved, processorArchitecture;
    PKG_VER_t version;
    char *name, *publisher, *resourceId, *publisherId;
} PKG_ID_A_t;
#pragma pack(pop)

static void test_appmodel(void)
{
    HMODULE hkb = LoadLibraryA("kernelbase.dll");
    CHECK(hkb != NULL, "LoadLibrary kernelbase.dll");
    if (!hkb) return;

    LONG (WINAPI *pCurFull)(UINT32 *, WCHAR *) = (LONG (WINAPI *)(UINT32 *, WCHAR *))GetProcAddress(hkb, "GetCurrentPackageFullName");
    LONG (WINAPI *pCurPath2)(DWORD, UINT32 *, WCHAR *) = (LONG (WINAPI *)(DWORD, UINT32 *, WCHAR *))GetProcAddress(hkb, "GetCurrentPackagePath2");
    LONG (WINAPI *pCurInfo2)(UINT32, DWORD, UINT32 *, BYTE *, UINT32 *) =
        (LONG (WINAPI *)(UINT32, DWORD, UINT32 *, BYTE *, UINT32 *))GetProcAddress(hkb, "GetCurrentPackageInfo2");
    LONG (WINAPI *pIdFromFullW)(const WCHAR *, UINT32, UINT32 *, BYTE *) =
        (LONG (WINAPI *)(const WCHAR *, UINT32, UINT32 *, BYTE *))GetProcAddress(hkb, "PackageIdFromFullName");
    LONG (WINAPI *pFullFromIdW)(const PKG_ID_W_t *, UINT32 *, WCHAR *) =
        (LONG (WINAPI *)(const PKG_ID_W_t *, UINT32 *, WCHAR *))GetProcAddress(hkb, "PackageFullNameFromId");

    LONG (WINAPI *pVerFullA)(const char *) = (LONG (WINAPI *)(const char *))GetProcAddress(hkb, "VerifyPackageFullNameA");
    LONG (WINAPI *pVerIdA)(const PKG_ID_A_t *) = (LONG (WINAPI *)(const PKG_ID_A_t *))GetProcAddress(hkb, "VerifyPackageIdA");
    LONG (WINAPI *pIdFromFullA)(const char *, UINT32, UINT32 *, BYTE *) =
        (LONG (WINAPI *)(const char *, UINT32, UINT32 *, BYTE *))GetProcAddress(hkb, "PackageIdFromFullNameA");
    LONG (WINAPI *pFullFromIdA)(const PKG_ID_A_t *, UINT32 *, char *) =
        (LONG (WINAPI *)(const PKG_ID_A_t *, UINT32 *, char *))GetProcAddress(hkb, "PackageFullNameFromIdA");
    LONG (WINAPI *pFamFromIdA)(const PKG_ID_A_t *, UINT32 *, char *) =
        (LONG (WINAPI *)(const PKG_ID_A_t *, UINT32 *, char *))GetProcAddress(hkb, "PackageFamilyNameFromIdA");
    LONG (WINAPI *pUpdStatSid)(const void *, const WCHAR *, UINT32) =
        (LONG (WINAPI *)(const void *, const WCHAR *, UINT32))GetProcAddress(hkb, "UpdatePackageStatusForUserSid");
    LONG (WINAPI *pGetStatSid)(const void *, const WCHAR *, UINT32 *) =
        (LONG (WINAPI *)(const void *, const WCHAR *, UINT32 *))GetProcAddress(hkb, "GetPackageStatusForUserSid");

    CHECK(pCurFull && pCurPath2 && pCurInfo2 && pIdFromFullW && pFullFromIdW, "W AppModel exports");
    CHECK(pVerFullA && pVerIdA && pIdFromFullA && pFullFromIdA && pFamFromIdA, "A AppModel exports");
    CHECK(pUpdStatSid && pGetStatSid, "StatusForUserSid exports");

    /* Unpackaged probes & bad pointers */
    UINT32 len = 10; WCHAR wbuf[64];
    CHECK(pCurFull((UINT32 *)g_noaccess, wbuf) == ERROR_NOACCESS, "GetCurrentPackageFullName bad len");
    CHECK(pCurPath2(0, NULL, wbuf) == ERROR_INVALID_PARAMETER, "GetCurrentPackagePath2 NULL len");
    CHECK(pCurPath2(0, (UINT32 *)g_noaccess, wbuf) == ERROR_NOACCESS, "GetCurrentPackagePath2 bad len");
    CHECK(pCurPath2(0, &len, NULL) == ERROR_INVALID_PARAMETER, "GetCurrentPackagePath2 NULL buf len>0");
    CHECK(pCurPath2(99, &len, wbuf) == ERROR_INVALID_PARAMETER, "GetCurrentPackagePath2 bad pathType");
    CHECK(pCurPath2(0, &len, wbuf) == APPMODEL_ERROR_NO_PACKAGE_t, "GetCurrentPackagePath2 NO_PACKAGE");
    CHECK(pCurInfo2(0, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "GetCurrentPackageInfo2 NULL len");
    CHECK(pCurInfo2(0, 0, &len, NULL, NULL) == ERROR_INVALID_PARAMETER, "GetCurrentPackageInfo2 NULL buf len>0");
    len = 0;
    CHECK(pCurInfo2(0, 0, &len, NULL, NULL) == APPMODEL_ERROR_NO_PACKAGE_t, "GetCurrentPackageInfo2 NO_PACKAGE");

    /* Crockford base32 rejection + bad pointer safety on W functions */
    BYTE idbuf[512]; UINT32 blen = sizeof(idbuf);
    CHECK(pIdFromFullW(L"MyPkg_1.0.0.0_x64__8wekyb3d8bbwi", 0, &blen, idbuf) == ERROR_INVALID_PARAMETER,
          "PackageIdFromFullName rejects 'i' in Crockford base32");
    CHECK(pIdFromFullW((const WCHAR *)g_noaccess, 0, &blen, idbuf) == ERROR_INVALID_PARAMETER,
          "PackageIdFromFullName bad string");
    CHECK(pFullFromIdW((const PKG_ID_W_t *)g_noaccess, &blen, wbuf) == ERROR_INVALID_PARAMETER,
          "PackageFullNameFromId bad id");

    /* Real ANSI AppModel round-trip */
    CHECK(pVerFullA("Contoso.App_1.2.3.4_x64_en-us_8wekyb3d8bbwe") == ERROR_SUCCESS, "VerifyPackageFullNameA valid");
    CHECK(pVerFullA("Contoso.App_1.2.3_x64__8wekyb3d8bbwe") == ERROR_INVALID_PARAMETER, "VerifyPackageFullNameA 3-part ver");
    CHECK(pVerFullA("Contoso.App_1.2.3.4_x64__8wekyb3d8bbwi") == ERROR_INVALID_PARAMETER, "VerifyPackageFullNameA bad Crockford");

    blen = 0;
    CHECK(pIdFromFullA("Contoso.App_1.2.3.4_x64_res1_8wekyb3d8bbwe", 0, &blen, NULL) == ERROR_INSUFFICIENT_BUFFER && blen > sizeof(PKG_ID_A_t),
          "PackageIdFromFullNameA size query");
    CHECK(pIdFromFullA("Contoso.App_1.2.3.4_x64_res1_8wekyb3d8bbwe", 0, &blen, idbuf) == ERROR_SUCCESS,
          "PackageIdFromFullNameA fill");
    PKG_ID_A_t *pa = (PKG_ID_A_t *)idbuf;
    CHECK(pa->processorArchitecture == 9 && pa->version.Major == 1 && pa->version.Minor == 2 &&
          pa->version.Build == 3 && pa->version.Revision == 4, "PackageIdFromFullNameA fields");
    CHECK(pa->name && strcmp(pa->name, "Contoso.App") == 0 &&
          pa->resourceId && strcmp(pa->resourceId, "res1") == 0 &&
          pa->publisherId && strcmp(pa->publisherId, "8wekyb3d8bbwe") == 0, "PackageIdFromFullNameA strings");
    CHECK(pVerIdA(pa) == ERROR_SUCCESS, "VerifyPackageIdA valid");
    {
        PKG_ID_A_t bad = *pa; bad.processorArchitecture = 99;
        CHECK(pVerIdA(&bad) == ERROR_INVALID_PARAMETER, "VerifyPackageIdA bad arch");
        /* Over-length readable strings must return ERROR_INVALID_PARAMETER (NOT ERROR_NOACCESS) */
        bad = *pa; bad.publisherId = (char *)"8wekyb3d8bbwee"; /* 14 chars */
        CHECK(pVerIdA(&bad) == ERROR_INVALID_PARAMETER, "VerifyPackageIdA 14-char pubId -> INVALID_PARAMETER");
        bad = *pa; bad.name = (char *)"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; /* 51 chars */
        CHECK(pVerIdA(&bad) == ERROR_INVALID_PARAMETER, "VerifyPackageIdA 51-char name -> INVALID_PARAMETER");
        bad = *pa; bad.resourceId = (char *)"RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR"; /* 31 chars */
        CHECK(pVerIdA(&bad) == ERROR_INVALID_PARAMETER, "VerifyPackageIdA 31-char resId -> INVALID_PARAMETER");
        /* Unreadable non-NULL strings must return ERROR_NOACCESS */
        bad = *pa; bad.name = (char *)g_noaccess;
        CHECK(pVerIdA(&bad) == ERROR_NOACCESS, "VerifyPackageIdA noaccess name -> NOACCESS");
        bad = *pa; bad.publisherId = (char *)g_noaccess;
        CHECK(pVerIdA(&bad) == ERROR_NOACCESS, "VerifyPackageIdA noaccess pubId -> NOACCESS");
        bad = *pa; bad.resourceId = (char *)g_noaccess;
        CHECK(pVerIdA(&bad) == ERROR_NOACCESS, "VerifyPackageIdA noaccess resId -> NOACCESS");
    }

    char abuf[256]; UINT32 alen = sizeof(abuf);
    CHECK(pFullFromIdA(pa, &alen, abuf) == ERROR_SUCCESS && strcmp(abuf, "Contoso.App_1.2.3.4_x64_res1_8wekyb3d8bbwe") == 0,
          "PackageFullNameFromIdA roundtrip got=%s", abuf);
    alen = sizeof(abuf);
    CHECK(pFamFromIdA(pa, &alen, abuf) == ERROR_SUCCESS && strcmp(abuf, "Contoso.App_8wekyb3d8bbwe") == 0,
          "PackageFamilyNameFromIdA roundtrip got=%s", abuf);

    /* Publisher -> SHA-256 PublisherId derivation in ANSI path */
    PKG_ID_A_t pub_id = { 0, 9, { 0, 0, 0, 10 }, (char *)"Microsoft.WindowsCalculator",
                          (char *)"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                          NULL, NULL };
    alen = sizeof(abuf);
    CHECK(pFullFromIdA(&pub_id, &alen, abuf) == ERROR_SUCCESS &&
          strcmp(abuf, "Microsoft.WindowsCalculator_10.0.0.0_x64__8wekyb3d8bbwe") == 0,
          "PackageFullNameFromIdA SHA-256 publisherId got=%s", abuf);

    /* StatusForUserSid persistence */
    const WCHAR *spkg = L"Titania.EdgePkg_1.0.0.0_x64__8wekyb3d8bbwe";
    UINT32 st_val = 0;
    CHECK(pUpdStatSid(NULL, spkg, 0x10u) == ERROR_SUCCESS, "UpdatePackageStatusForUserSid");
    CHECK(pGetStatSid(NULL, spkg, &st_val) == ERROR_SUCCESS && st_val == 0x10u, "GetPackageStatusForUserSid persisted=0x%x", st_val);
    CHECK(pUpdStatSid(NULL, spkg, 0u) == ERROR_SUCCESS, "UpdatePackageStatusForUserSid reset");
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase.dll");
    if (!hcb) return 1;

    HRESULT (WINAPI *pRoInit)(INT32) = (HRESULT (WINAPI *)(INT32))GetProcAddress(hcb, "RoInitialize");
    void    (WINAPI *pRoUninit)(void) = (void (WINAPI *)(void))GetProcAddress(hcb, "RoUninitialize");
    pWinCreateStr    = (HRESULT (WINAPI *)(const WCHAR *, UINT32, HSTRING_ *))GetProcAddress(hcb, "WindowsCreateString");
    pWinDelStr       = (HRESULT (WINAPI *)(HSTRING_))GetProcAddress(hcb, "WindowsDeleteString");
    pWinGetRaw       = (const WCHAR *(WINAPI *)(HSTRING_, UINT32 *))GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    pWinHasNull      = (HRESULT (WINAPI *)(HSTRING_, BOOL *))GetProcAddress(hcb, "WindowsStringHasEmbeddedNull");
    pRoGetAF         = (HRESULT (WINAPI *)(HSTRING_, const GUID *, void **))GetProcAddress(hcb, "RoGetActivationFactory");
    pRoActInst       = (HRESULT (WINAPI *)(HSTRING_, void **))GetProcAddress(hcb, "RoActivateInstance");
    pRoRegAF         = (HRESULT (WINAPI *)(HSTRING_ *, void **, UINT32, void **))GetProcAddress(hcb, "RoRegisterActivationFactories");
    pRoRevAF         = (void (WINAPI *)(void *))GetProcAddress(hcb, "RoRevokeActivationFactories");
    pRoOrigErrW      = (BOOL (WINAPI *)(HRESULT, UINT32, const WCHAR *))GetProcAddress(hcb, "RoOriginateErrorW");
    pSetREI          = (HRESULT (WINAPI *)(void *))GetProcAddress(hcb, "SetRestrictedErrorInfo");
    pGetREI          = (HRESULT (WINAPI *)(void **))GetProcAddress(hcb, "GetRestrictedErrorInfo");
    pRoGetAptId      = (HRESULT (WINAPI *)(UINT64 *))GetProcAddress(hcb, "RoGetApartmentIdentifier");
    pRoRegShut       = (HRESULT (WINAPI *)(void *, UINT64 *, void **))GetProcAddress(hcb, "RoRegisterForApartmentShutdown");
    pRoUnregShut     = (HRESULT (WINAPI *)(void *))GetProcAddress(hcb, "RoUnregisterForApartmentShutdown");
    pRoGetParamIID   = (HRESULT (WINAPI *)(UINT32, const WCHAR **, const void *, GUID *, HANDLE *))GetProcAddress(hcb, "RoGetParameterizedTypeInstanceIID");
    pRoFreeParamExtra= (void (WINAPI *)(HANDLE))GetProcAddress(hcb, "RoFreeParameterizedTypeExtra");
    pRoParamSig      = (const char *(WINAPI *)(HANDLE))GetProcAddress(hcb, "RoParameterizedTypeExtraGetTypeSignature");
    pCoCIModPkg      = (HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const WCHAR *, const GUID *, void **))GetProcAddress(hcb, "CoCreateInstanceFromPackage");
    pCoGCOFromPkg    = (HRESULT (WINAPI *)(const GUID *, DWORD, void *, const WCHAR *, const GUID *, void **))GetProcAddress(hcb, "CoGetClassObjectFromPackage");

    CHECK(pRoInit && pRoUninit && pWinCreateStr && pWinDelStr && pWinGetRaw && pWinHasNull &&
          pRoGetAF && pRoActInst && pRoRegAF && pRoRevAF && pRoOrigErrW && pSetREI && pGetREI &&
          pRoGetAptId && pRoRegShut && pRoUnregShut && pRoGetParamIID && pRoFreeParamExtra && pRoParamSig,
          "combase WinRT exports");
    if (g_fails) return 1;

    CHECK(SUCCEEDED(pRoInit(1 /* RO_INIT_MULTITHREADED */)), "RoInitialize MTA");
    test_winrt_core_and_combase();
    test_coremessaging();
    test_winrt_net_and_gamebar();
    test_windows_storage();
    test_appmodel();
    pRoUninit();

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (!g_fails) printf("TEST_P2_WINRT_UWP_EDGE_1440 OK\n");
    else printf("TEST_P2_WINRT_UWP_EDGE_1440 FAILED (%d)\n", g_fails);
    return g_fails ? 1 : 0;
}
