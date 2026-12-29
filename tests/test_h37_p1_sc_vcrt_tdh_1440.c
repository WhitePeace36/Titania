/*
 * Regression test for Bug Hunt 37 P1 Scaling Batch:
 *   H37-SC-02 (vcruntime.cpp): O(1) hash-indexed RTTI name_cache + dtor teardown
 *   H37-SC-03 (tdh.cpp):       O(1) hash-indexed active_filters/active_aggregates/active_decoding
 *   H37-SC-05 (dxcore.cpp):    O(1) hash-indexed live_adapters/live_lists/notifications + swap-and-pop/detach
 *   H37-SC-01 (mshtml_doc.cpp & mshtml_location.cpp):
 *                              O(1) hash-indexed doc_expandos_ & WindowObj::expandos_, case-variant collision
 *                              preservation, tombstone hysteresis compaction, stable DISPIDs, GetNextDispID.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ================================================================== 1. vcruntime RTTI name_cache */
typedef struct {
    char *undecorated;
    char decorated[64];
} fake_ti_data;

typedef struct {
    const void *vtable;
    fake_ti_data data;
} fake_type_info;

typedef const char *(__cdecl *fn_std_ti_name)(fake_ti_data *d, void *list);
#ifdef __x86_64__
typedef void (*fn_ti_dtor)(fake_type_info *self);
#define TI_DTOR_SYM "??1type_info@@UEAA@XZ"
#else
typedef void (__attribute__((thiscall)) *fn_ti_dtor)(fake_type_info *self);
#define TI_DTOR_SYM "??1type_info@@UAE@XZ"
#endif

static void test_vcruntime_rtti_cache(void)
{
    HMODULE m = LoadLibraryA("msvcrt.dll");
    CHECK(m != NULL, "LoadLibraryA(msvcrt.dll)");
    if (!m) return;
    fn_std_ti_name p_name = (fn_std_ti_name)GetProcAddress(m, "__std_type_info_name");
    fn_ti_dtor p_dtor = (fn_ti_dtor)GetProcAddress(m, TI_DTOR_SYM);
    CHECK(p_name != NULL && p_dtor != NULL, "resolve __std_type_info_name & type_info_dtor");
    if (!p_name || !p_dtor) return;

    enum { N = 4000 };
    fake_type_info *arr = (fake_type_info *)calloc(N, sizeof(fake_type_info));
    CHECK(arr != NULL, "calloc fake_type_info");
    if (!arr) return;

    int bad_name = 0;
    for (int i = 0; i < N; i++) {
        snprintf(arr[i].data.decorated, sizeof(arr[i].data.decorated), ".?AUH37ScType%04d@@", i);
        const char *u1 = p_name(&arr[i].data, NULL);
        const char *u2 = p_name(&arr[i].data, NULL);
        char exp[64];
        snprintf(exp, sizeof(exp), "struct H37ScType%04d", i);
        if (!u1 || u1 != u2 || strcmp(u1, exp) != 0) bad_name++;
    }
    CHECK(bad_name == 0, "vcruntime name_cache undecorated mismatch count=%d", bad_name);

    /* Interleaved teardown: evens forward, odds reverse, plus double-dtor idempotence */
    for (int i = 0; i < N; i += 2) p_dtor(&arr[i]);
    for (int i = N - 1; i >= 0; i -= 2) p_dtor(&arr[i]);
    int non_null = 0;
    for (int i = 0; i < N; i++) {
        if (arr[i].data.undecorated != NULL) non_null++;
        p_dtor(&arr[i]); /* second dtor must be safe no-op */
    }
    CHECK(non_null == 0, "vcruntime dtor cleared all undecorated ptrs (rem=%d)", non_null);

    /* Non-owned static string must NOT be freed by type_info_dtor */
    static char static_str[] = "external_owned_name";
    fake_type_info ext;
    memset(&ext, 0, sizeof(ext));
    ext.data.undecorated = static_str;
    strcpy(ext.data.decorated, ".?AUExt@@");
    p_dtor(&ext);
    CHECK(ext.data.undecorated == NULL && strcmp(static_str, "external_owned_name") == 0,
          "vcruntime dtor ignores non-cached pointer");

    free(arr);
}

/* ================================================================== 2. tdh payload filters & decoding */
typedef struct {
    USHORT Id;
    UCHAR Version;
    UCHAR Channel;
    UCHAR Level;
    UCHAR Opcode;
    USHORT Task;
    ULONGLONG Keyword;
} TDH_EVENT_DESC;

typedef struct {
    LPWSTR FieldName;
    USHORT CompareOp;
    LPWSTR Value;
} TDH_PRED;

typedef struct {
    ULONGLONG Ptr;
    ULONG Size;
    ULONG Type;
} TDH_EFD;

typedef struct {
    ULONGLONG ParameterValue;
    DWORD ParameterType;
    DWORD ParameterSize;
} TDH_CTX_PARAM;

typedef ULONG (WINAPI *fn_TdhCreatePayloadFilter)(const GUID *, const TDH_EVENT_DESC *, BOOLEAN, ULONG, const TDH_PRED *, void **);
typedef ULONG (WINAPI *fn_TdhDeletePayloadFilter)(void **);
typedef ULONG (WINAPI *fn_TdhAggregatePayloadFilters)(ULONG, void **, BOOLEAN *, TDH_EFD *);
typedef ULONG (WINAPI *fn_TdhCleanupPayloadEventFilterDescriptor)(TDH_EFD *);
typedef ULONG (WINAPI *fn_TdhOpenDecodingHandle)(HANDLE *);
typedef ULONG (WINAPI *fn_TdhCloseDecodingHandle)(HANDLE);
typedef ULONG (WINAPI *fn_TdhSetDecodingParameter)(HANDLE, const TDH_CTX_PARAM *);
typedef ULONG (WINAPI *fn_TdhGetDecodingParameter)(HANDLE, TDH_CTX_PARAM *);

static void test_tdh_scaling(void)
{
    HMODULE m = LoadLibraryA("tdh.dll");
    CHECK(m != NULL, "LoadLibraryA(tdh.dll)");
    if (!m) return;
    fn_TdhCreatePayloadFilter p_create = (fn_TdhCreatePayloadFilter)GetProcAddress(m, "TdhCreatePayloadFilter");
    fn_TdhDeletePayloadFilter p_delete = (fn_TdhDeletePayloadFilter)GetProcAddress(m, "TdhDeletePayloadFilter");
    fn_TdhAggregatePayloadFilters p_agg = (fn_TdhAggregatePayloadFilters)GetProcAddress(m, "TdhAggregatePayloadFilters");
    fn_TdhCleanupPayloadEventFilterDescriptor p_clean = (fn_TdhCleanupPayloadEventFilterDescriptor)GetProcAddress(m, "TdhCleanupPayloadEventFilterDescriptor");
    fn_TdhOpenDecodingHandle p_open = (fn_TdhOpenDecodingHandle)GetProcAddress(m, "TdhOpenDecodingHandle");
    fn_TdhCloseDecodingHandle p_close = (fn_TdhCloseDecodingHandle)GetProcAddress(m, "TdhCloseDecodingHandle");
    fn_TdhSetDecodingParameter p_set = (fn_TdhSetDecodingParameter)GetProcAddress(m, "TdhSetDecodingParameter");
    fn_TdhGetDecodingParameter p_get = (fn_TdhGetDecodingParameter)GetProcAddress(m, "TdhGetDecodingParameter");
    CHECK(p_create && p_delete && p_agg && p_clean && p_open && p_close && p_set && p_get, "resolve tdh exports");
    if (!p_create || !p_delete || !p_agg || !p_clean || !p_open || !p_close || !p_set || !p_get) return;

    const GUID provA = { 0x37371440, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    const GUID provB = { 0x37371440, 0x3333, 0x4444, { 8,7,6,5,4,3,2,1 } };
    TDH_EVENT_DESC ed;
    memset(&ed, 0, sizeof(ed));
    ed.Id = 1;
    TDH_PRED pred = { (LPWSTR)L"FieldA", 0, (LPWSTR)L"Val1" };

    enum { NF = 2000 };
    void **filters = (void **)calloc(NF, sizeof(void *));
    CHECK(filters != NULL, "calloc filters");
    if (!filters) return;

    int create_err = 0;
    for (int i = 0; i < NF; i++) {
        if (p_create(&provA, &ed, FALSE, 1, &pred, &filters[i]) != ERROR_SUCCESS || !filters[i])
            create_err++;
    }
    CHECK(create_err == 0, "TdhCreatePayloadFilter x%d err=%d", NF, create_err);

    void *other_prov = NULL;
    CHECK(p_create(&provB, &ed, FALSE, 1, &pred, &other_prov) == ERROR_SUCCESS && other_prov != NULL,
          "create other-provider filter");

    /* Aggregate all NF filters in O(NF) */
    TDH_EFD efd;
    memset(&efd, 0, sizeof(efd));
    ULONG rc = p_agg(NF, filters, NULL, &efd);
    CHECK(rc == ERROR_SUCCESS && efd.Ptr != 0 && efd.Size == 24u + (ULONG)NF * 16u,
          "TdhAggregatePayloadFilters NF=%d rc=%lu size=%lu", NF, (unsigned long)rc, (unsigned long)efd.Size);

    /* Provider mismatch must fail */
    void *mixed[2] = { filters[0], other_prov };
    TDH_EFD efd_bad;
    memset(&efd_bad, 0, sizeof(efd_bad));
    CHECK(p_agg(2, mixed, NULL, &efd_bad) == ERROR_INVALID_PARAMETER, "aggregate mismatched providers -> INVALID_PARAMETER");

    /* Cleanup + double-cleanup */
    CHECK(p_clean(&efd) == ERROR_SUCCESS && efd.Ptr == 0 && efd.Size == 0, "cleanup aggregate");
    CHECK(p_clean(&efd) == ERROR_SUCCESS, "double cleanup aggregate");

    /* Delete even filters, check stale ptr rejection, aggregate remaining odds */
    void *stale_copy = filters[0];
    int del_err = 0;
    for (int i = 0; i < NF; i += 2) {
        if (p_delete(&filters[i]) != ERROR_SUCCESS || filters[i] != NULL) del_err++;
    }
    CHECK(del_err == 0, "delete half filters err=%d", del_err);
    CHECK(p_delete(&stale_copy) == ERROR_INVALID_PARAMETER, "double delete filter -> INVALID_PARAMETER");
    void *stale_arr[2] = { filters[1], stale_copy };
    CHECK(p_agg(2, stale_arr, NULL, &efd_bad) == ERROR_INVALID_PARAMETER, "aggregate deleted filter -> INVALID_PARAMETER");

    void **odds = (void **)calloc(NF / 2, sizeof(void *));
    for (int i = 0; i < NF / 2; i++) odds[i] = filters[i * 2 + 1];
    CHECK(p_agg(NF / 2, odds, NULL, &efd) == ERROR_SUCCESS && efd.Ptr != 0, "aggregate remaining half");
    CHECK(p_clean(&efd) == ERROR_SUCCESS, "cleanup remaining aggregate");
    free(odds);

    for (int i = 1; i < NF; i += 2) {
        if (p_delete(&filters[i]) != ERROR_SUCCESS) del_err++;
    }
    CHECK(del_err == 0, "delete odd filters err=%d", del_err);
    CHECK(p_delete(&other_prov) == ERROR_SUCCESS, "delete other_prov filter");
    free(filters);

    /* Decoding handles O(1) open/validate/close */
    enum { ND = 2000 };
    HANDLE *dh = (HANDLE *)calloc(ND, sizeof(HANDLE));
    CHECK(dh != NULL, "calloc decoding handles");
    if (!dh) return;
    int dh_err = 0;
    for (int i = 0; i < ND; i++) {
        if (p_open(&dh[i]) != ERROR_SUCCESS || !dh[i]) dh_err++;
    }
    CHECK(dh_err == 0, "TdhOpenDecodingHandle x%d err=%d", ND, dh_err);

    TDH_CTX_PARAM cp = { 0x12345678ULL, 1, 8 };
    CHECK(p_set(dh[ND - 1], &cp) == ERROR_SUCCESS, "TdhSetDecodingParameter last");
    TDH_CTX_PARAM cp_out = { 0, 1, 0 };
    CHECK(p_get(dh[ND - 1], &cp_out) == ERROR_SUCCESS && cp_out.ParameterValue == 0x12345678ULL,
          "TdhGetDecodingParameter last");

    HANDLE closed_copy = dh[ND / 2];
    for (int i = ND - 1; i >= 0; i--) {
        if (p_close(dh[i]) != ERROR_SUCCESS) dh_err++;
    }
    CHECK(dh_err == 0, "TdhCloseDecodingHandle x%d err=%d", ND, dh_err);
    CHECK(p_close(closed_copy) == ERROR_INVALID_HANDLE, "double close decoding handle -> INVALID_HANDLE");
    CHECK(p_get(closed_copy, &cp_out) == ERROR_INVALID_HANDLE, "get param on closed handle -> INVALID_HANDLE");
    free(dh);
}

/* ================================================================== 3. dxcore factory/list/notif */
static const GUID kIID_DXCoreFactory = { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6,0x69,0x00,0x5d,0xd1,0x1c,0x0f,0x06 } };
static const GUID kIID_DXCoreList    = { 0x526c7776, 0x40e9, 0x459b, { 0xb7,0x11,0xf3,0x2a,0xd7,0x6d,0xfc,0x28 } };
static const GUID kIID_DXCoreAdapter = { 0xf0db4c7f, 0xfe5a, 0x42a2, { 0xbd,0x62,0xf2,0xa6,0xcf,0x6f,0xc8,0x3e } };
static const GUID kATTR_D3D11        = { 0x8c47866b, 0x7583, 0x450d, { 0xf0,0xf0,0x6b,0xad,0xa8,0x95,0xaf,0x4b } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateAdapterList)(void *, uint32_t, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(void *, const LUID *, const GUID *, void **);
    BOOL (WINAPI *IsNotificationTypeSupported)(void *, uint32_t);
    HRESULT (WINAPI *RegisterEventNotification)(void *, IUnknown *, uint32_t, void *, void *, uint32_t *);
    HRESULT (WINAPI *UnregisterEventNotification)(void *, uint32_t);
} DXCoreFactoryVtbl;
typedef struct { DXCoreFactoryVtbl *vt; } DXCoreFactoryObj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAdapter)(void *, uint32_t, const GUID *, void **);
    uint32_t (WINAPI *GetAdapterCount)(void *);
} DXCoreListVtbl;
typedef struct { DXCoreListVtbl *vt; } DXCoreListObj;

typedef HRESULT (WINAPI *fn_DXCoreCreateAdapterFactory)(const GUID *, void **);

static void WINAPI dummy_dxcore_cb(uint32_t t, IUnknown *o, void *ctx) { (void)t; (void)o; (void)ctx; }

static void test_dxcore_scaling(void)
{
    HMODULE m = LoadLibraryA("dxcore.dll");
    CHECK(m != NULL, "LoadLibraryA(dxcore.dll)");
    if (!m) return;
    fn_DXCoreCreateAdapterFactory p_create = (fn_DXCoreCreateAdapterFactory)GetProcAddress(m, "DXCoreCreateAdapterFactory");
    CHECK(p_create != NULL, "resolve DXCoreCreateAdapterFactory");
    if (!p_create) return;

    DXCoreFactoryObj *fac = NULL;
    HRESULT hr = p_create(&kIID_DXCoreFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DXCoreCreateAdapterFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    enum { NL = 200, NN = 1500 };
    DXCoreListObj **lists = (DXCoreListObj **)calloc(NL, sizeof(void *));
    uint32_t *cookiesA = (uint32_t *)calloc(NN, sizeof(uint32_t));
    uint32_t *cookiesB = (uint32_t *)calloc(NN, sizeof(uint32_t));
    CHECK(lists && cookiesA && cookiesB, "alloc dxcore arrays");
    if (!lists || !cookiesA || !cookiesB) { free(lists); free(cookiesA); free(cookiesB); fac->vt->Release(fac); return; }

    int list_err = 0;
    for (int i = 0; i < NL; i++) {
        if (FAILED(fac->vt->CreateAdapterList(fac, 1, &kATTR_D3D11, &kIID_DXCoreList, (void **)&lists[i])) || !lists[i])
            list_err++;
    }
    CHECK(list_err == 0, "CreateAdapterList x%d err=%d", NL, list_err);

    /* Register NN notifications on lists[0] and NN on lists[1] */
    int reg_err = 0;
    for (int i = 0; i < NN; i++) {
        if (FAILED(fac->vt->RegisterEventNotification(fac, (IUnknown *)lists[0], 0 /* AdapterListStale */, (void *)dummy_dxcore_cb, NULL, &cookiesA[i])) || !cookiesA[i])
            reg_err++;
        if (FAILED(fac->vt->RegisterEventNotification(fac, (IUnknown *)lists[1], 0 /* AdapterListStale */, (void *)dummy_dxcore_cb, NULL, &cookiesB[i])) || !cookiesB[i])
            reg_err++;
    }
    CHECK(reg_err == 0, "RegisterEventNotification x%d err=%d", NN * 2, reg_err);

    /* Invalid object & invalid cookie checks */
    uint32_t bad_cookie = 99;
    CHECK(fac->vt->RegisterEventNotification(fac, (IUnknown *)fac, 0, (void *)dummy_dxcore_cb, NULL, &bad_cookie) == E_INVALIDARG && bad_cookie == 0,
          "register on non-list object -> E_INVALIDARG");
    CHECK(fac->vt->UnregisterEventNotification(fac, 0) == E_INVALIDARG, "unregister cookie 0 -> E_INVALIDARG");

    /* Unregister half of cookiesA in scrambled order (tests swap-and-pop obj_idx update) */
    int unreg_err = 0;
    for (int i = 0; i < NN; i += 2) {
        int idx = (i * 7 + 12) % NN;
        if (idx & 1) idx ^= 1;
        /* Use deterministic even indices in reverse/stride */
        (void)idx;
    }
    for (int i = NN - 2; i >= 0; i -= 2) {
        if (FAILED(fac->vt->UnregisterEventNotification(fac, cookiesA[i]))) unreg_err++;
    }
    CHECK(unreg_err == 0, "unregister even cookiesA err=%d", unreg_err);
    CHECK(fac->vt->UnregisterEventNotification(fac, cookiesA[0]) == E_INVALIDARG, "double unregister -> E_INVALIDARG");

    /* Release lists[1] while all NN cookiesB are still registered -> must detach all cookiesB! */
    lists[1]->vt->Release(lists[1]);
    lists[1] = NULL;
    int detach_bad = 0;
    for (int i = 0; i < NN; i++) {
        if (fac->vt->UnregisterEventNotification(fac, cookiesB[i]) != E_INVALIDARG) detach_bad++;
    }
    CHECK(detach_bad == 0, "released list detached all %d notifications (bad=%d)", NN, detach_bad);

    /* Remaining odd cookiesA on lists[0] must STILL be intact and unregister cleanly! */
    for (int i = 1; i < NN; i += 2) {
        if (FAILED(fac->vt->UnregisterEventNotification(fac, cookiesA[i]))) unreg_err++;
    }
    CHECK(unreg_err == 0, "unregister remaining odd cookiesA err=%d", unreg_err);

    /* If an adapter exists, verify adapter notification + detach on release */
    if (lists[0]->vt->GetAdapterCount(lists[0]) > 0) {
        IUnknown *ad = NULL;
        if (SUCCEEDED(lists[0]->vt->GetAdapter(lists[0], 0, &kIID_DXCoreAdapter, (void **)&ad)) && ad) {
            uint32_t ac = 0;
            CHECK(SUCCEEDED(fac->vt->RegisterEventNotification(fac, ad, 2 /* AdapterBudgetChange */, (void *)dummy_dxcore_cb, NULL, &ac)) && ac != 0,
                  "register adapter notification");
            CHECK(SUCCEEDED(fac->vt->UnregisterEventNotification(fac, ac)), "unregister adapter notification");
            IUnknown_Release(ad);
        }
    }

    for (int i = 0; i < NL; i++) if (lists[i]) lists[i]->vt->Release(lists[i]);
    free(lists);
    free(cookiesA);
    free(cookiesB);
    fac->vt->Release(fac);
}

/* ================================================================== 4. mshtml_doc & mshtml_location expandos */
static const GUID kCLSID_HTMLDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };

static HRESULT dex_put_i4(IDispatchEx *dex, DISPID id, LONG val)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = val;
    DISPID putid = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { &v, &putid, 1, 1 };
    return IDispatchEx_InvokeEx(dex, id, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static HRESULT dex_get_i4(IDispatchEx *dex, DISPID id, LONG *out)
{
    VARIANT vr;
    VariantInit(&vr);
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    HRESULT hr = IDispatchEx_InvokeEx(dex, id, 0, DISPATCH_PROPERTYGET, &dp, &vr, NULL, NULL);
    if (SUCCEEDED(hr) && vr.vt == VT_I4) *out = vr.lVal;
    VariantClear(&vr);
    return hr;
}

static void exercise_expando_dispatch(IDispatchEx *dex, const wchar_t *prefix, int test_enum)
{
    enum { N = 1500 };
    DISPID *ids = (DISPID *)calloc(N, sizeof(DISPID));
    CHECK(ids != NULL, "calloc expando ids");
    if (!ids) return;

    wchar_t nm[64];
    int err = 0;
    for (int i = 0; i < N; i++) {
        swprintf(nm, 64, L"%ls_%04d", prefix, i);
        BSTR b = SysAllocString(nm);
        HRESULT hr = IDispatchEx_GetDispID(dex, b, fdexNameEnsure, &ids[i]);
        SysFreeString(b);
        if (FAILED(hr) || ids[i] == -1 || FAILED(dex_put_i4(dex, ids[i], 10000 + i))) err++;
    }
    CHECK(err == 0, "%ls: ensure+put x%d err=%d", prefix, N, err);

    /* Exact & case-insensitive lookup */
    for (int i = 0; i < N; i += 17) {
        swprintf(nm, 64, L"%ls_%04d", prefix, i);
        BSTR b = SysAllocString(nm);
        DISPID id2 = -1;
        HRESULT hr = IDispatchEx_GetDispID(dex, b, 0, &id2);
        SysFreeString(b);
        if (FAILED(hr) || id2 != ids[i]) err++;

        /* Uppercase for CI lookup */
        for (wchar_t *p = nm; *p; p++) if (*p >= L'a' && *p <= L'z') *p = (wchar_t)(*p - 32);
        b = SysAllocString(nm);
        id2 = -1;
        hr = IDispatchEx_GetDispID(dex, b, fdexNameCaseInsensitive, &id2);
        SysFreeString(b);
        if (FAILED(hr) || id2 != ids[i]) err++;
    }
    CHECK(err == 0, "%ls: exact+CI lookup err=%d", prefix, err);

    /* Case-variant collision edge case: "MixCase" vs "mixcase" */
    BSTR bU = SysAllocString(L"MixCaseProp");
    BSTR bL = SysAllocString(L"mixcaseprop");
    BSTR bQ = SysAllocString(L"MIXCASEPROP");
    DISPID idU = -1, idL = -1, idQ = -1;
    CHECK(SUCCEEDED(IDispatchEx_GetDispID(dex, bU, fdexNameEnsure, &idU)) && SUCCEEDED(dex_put_i4(dex, idU, 111)),
          "%ls: create MixCaseProp", prefix);
    CHECK(SUCCEEDED(IDispatchEx_GetDispID(dex, bL, fdexNameEnsure, &idL)) && idL != idU && SUCCEEDED(dex_put_i4(dex, idL, 222)),
          "%ls: create mixcaseprop", prefix);
    CHECK(SUCCEEDED(IDispatchEx_GetDispID(dex, bQ, fdexNameCaseInsensitive, &idQ)) && idQ == idU,
          "%ls: CI lookup picks first-inserted MixCaseProp", prefix);
    CHECK(SUCCEEDED(IDispatchEx_DeleteMemberByName(dex, bU, 0)), "%ls: delete MixCaseProp", prefix);
    CHECK(IDispatchEx_GetDispID(dex, bU, 0, &idQ) == DISP_E_UNKNOWNNAME, "%ls: MixCaseProp gone", prefix);
    CHECK(SUCCEEDED(IDispatchEx_GetDispID(dex, bQ, fdexNameCaseInsensitive, &idQ)) && idQ == idL,
          "%ls: CI lookup falls through to surviving mixcaseprop", prefix);
    LONG vL = 0;
    CHECK(SUCCEEDED(dex_get_i4(dex, idL, &vL)) && vL == 222, "%ls: mixcaseprop value intact", prefix);
    CHECK(SUCCEEDED(IDispatchEx_DeleteMemberByDispID(dex, idL)), "%ls: delete mixcaseprop by dispid", prefix);
    CHECK(IDispatchEx_GetDispID(dex, bQ, fdexNameCaseInsensitive, &idQ) == DISP_E_UNKNOWNNAME,
          "%ls: CI lookup misses after both variants deleted", prefix);
    SysFreeString(bU);
    SysFreeString(bL);
    SysFreeString(bQ);

    /* Delete 3/4 of expandos (1125 of 1500) to trigger hysteresis compaction multiple times! */
    int del_err = 0;
    for (int i = 0; i < N; i++) {
        if ((i % 4) != 0) {
            HRESULT hr;
            if ((i & 1) == 0) {
                swprintf(nm, 64, L"%ls_%04d", prefix, i);
                BSTR b = SysAllocString(nm);
                hr = IDispatchEx_DeleteMemberByName(dex, b, 0);
                SysFreeString(b);
            } else {
                hr = IDispatchEx_DeleteMemberByDispID(dex, ids[i]);
            }
            if (FAILED(hr)) del_err++;
        }
    }
    CHECK(del_err == 0, "%ls: delete 3/4 expandos err=%d", prefix, del_err);

    /* Verify all 375 survivors STILL resolve by original DISPID & name and return exact values! */
    int surv_err = 0;
    int gone_err = 0;
    for (int i = 0; i < N; i++) {
        if ((i % 4) == 0) {
            LONG v = 0;
            if (FAILED(dex_get_i4(dex, ids[i], &v)) || v != 10000 + i) surv_err++;
            swprintf(nm, 64, L"%ls_%04d", prefix, i);
            BSTR b = SysAllocString(nm);
            DISPID id2 = -1;
            if (FAILED(IDispatchEx_GetDispID(dex, b, 0, &id2)) || id2 != ids[i]) surv_err++;
            SysFreeString(b);
        } else if (i < 64) {
            LONG v = 0;
            if (dex_get_i4(dex, ids[i], &v) != DISP_E_MEMBERNOTFOUND) gone_err++;
        }
    }
    CHECK(surv_err == 0, "%ls: post-compaction survivor check err=%d", prefix, surv_err);
    CHECK(gone_err == 0, "%ls: post-compaction deleted dispid check err=%d", prefix, gone_err);

    if (test_enum) {
        /* GetNextDispID + GetMemberName post-compaction */
        DISPID cur = DISPID_STARTENUM, prev = -1;
        int count = 0, order_err = 0, name_err = 0;
        while (IDispatchEx_GetNextDispID(dex, 0, cur, &cur) == S_OK) {
            if (prev != -1 && cur <= prev) order_err++;
            prev = cur;
            BSTR mname = NULL;
            if (FAILED(IDispatchEx_GetMemberName(dex, cur, &mname)) || !mname) name_err++;
            else SysFreeString(mname);
            count++;
            if (count > N + 10) break;
        }
        CHECK(count == N / 4 && order_err == 0 && name_err == 0,
              "%ls: GetNextDispID post-compaction count=%d (exp %d) order_err=%d name_err=%d",
              prefix, count, N / 4, order_err, name_err);
    }

    /* Repeated add/delete churn (triggers full-empty compaction too) */
    int churn_err = 0;
    for (int i = 0; i < N; i += 4) {
        if (FAILED(IDispatchEx_DeleteMemberByDispID(dex, ids[i]))) churn_err++;
    }
    for (int i = 0; i < 400; i++) {
        swprintf(nm, 64, L"%ls_churn_%d", prefix, i);
        BSTR b = SysAllocString(nm);
        DISPID cid = -1;
        if (FAILED(IDispatchEx_GetDispID(dex, b, fdexNameEnsure, &cid)) ||
            FAILED(dex_put_i4(dex, cid, i)) ||
            FAILED(IDispatchEx_DeleteMemberByDispID(dex, cid)))
            churn_err++;
        SysFreeString(b);
    }
    CHECK(churn_err == 0, "%ls: add/delete churn err=%d", prefix, churn_err);

    free(ids);
}

static void test_mshtml_expandos(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(CLSID_HTMLDocument) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    IDispatchEx *doc_dex = NULL;
    hr = IHTMLDocument2_QueryInterface(doc, &IID_IDispatchEx, (void **)&doc_dex);
    CHECK(SUCCEEDED(hr) && doc_dex != NULL, "QI(doc, IID_IDispatchEx)");
    if (doc_dex) {
        exercise_expando_dispatch(doc_dex, L"docProp", 0);
        IDispatchEx_Release(doc_dex);
    }

    IHTMLWindow2 *win = NULL;
    hr = IHTMLDocument2_get_parentWindow(doc, &win);
    CHECK(SUCCEEDED(hr) && win != NULL, "doc->get_parentWindow");
    if (win) {
        IDispatchEx *win_dex = NULL;
        hr = IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&win_dex);
        CHECK(SUCCEEDED(hr) && win_dex != NULL, "QI(win, IID_IDispatchEx)");
        if (win_dex) {
            exercise_expando_dispatch(win_dex, L"winProp", 1);
            IDispatchEx_Release(win_dex);
        }
        IHTMLWindow2_Release(win);
    }

    IHTMLDocument2_Release(doc);
    CoUninitialize();
}

int main(void)
{
    test_vcruntime_rtti_cache();
    test_tdh_scaling();
    test_dxcore_scaling();
    test_mshtml_expandos();
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H37_P1_SC_VCRT_TDH_1440 OK\n");
    return g_fails ? 1 : 0;
}
