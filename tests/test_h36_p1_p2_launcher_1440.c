/*
 * Regression test for Bug Hunt 34/35/36 P1/P2 Launcher UI & ADSI fixes:
 *   1. src/p2_launcher_ui_classes.cpp:
 *      - H35-SC-01: UIAnimationManagerImpl::prune_dead dynamic hysteresis (O(1) amortized)
 *      - H36-SC-08: CreateAnimationVectorVariable & vector bounds >65536 dimensions
 *      - H35-UNIFY-03: MinimalTypeInfoImpl hardened probes, GetDocumentation & GetIDsOfNames
 *      - H36-SC-09: IShellDispatch2::NameSpace(CSIDL) via SHGetKnownFolderPath
 *      - H36-UNIFY-07: WinRT tear-offs (AnalyticsInfo) via WinrtTearOffBase
 *   2. src/p3_adsldpc.cpp:
 *      - H35-UNIFY-04: unbounded fault-safe read_wstr (>4096 chars + bad pointers)
 *      - H34-UNIFY-07: BerEncodingQuotaControl BER length encoding & poke rollback
 *      - H36-SC-08: uncapped Component (>4096), BuildADsParentPathFromObjectInfo2 (>4096),
 *                   ADSISetSearchPreference (>4096), FindSearchTableIndex (>4096)
 *      - H35-AV-07: post-commit global-table poke + rollback on RO/racing out-pointers
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shldisp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- UIAnimation GUIDs & minimal COM vtables ---- */
DEFINE_GUID(T_CLSID_UIAnimationManager,   0x4c1fc63a, 0x695c, 0x47e8, 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8);
DEFINE_GUID(T_IID_IUIAnimationManager,    0x9169896c, 0xac8d, 0x4e7d, 0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8);
DEFINE_GUID(T_IID_IUIAnimationManager2,   0xd8b6f7d4, 0x4109, 0x4d3f, 0xac, 0xee, 0x87, 0x99, 0x26, 0x96, 0x8c, 0xb1);

typedef struct T_IUIAnimationVariable2 T_IUIAnimationVariable2;
typedef struct T_IUIAnimationManager2  T_IUIAnimationManager2;

typedef struct T_IUIAnimationVariable2Vtbl {
    HRESULT (WINAPI *QueryInterface)(T_IUIAnimationVariable2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IUIAnimationVariable2 *);
    ULONG   (WINAPI *Release)(T_IUIAnimationVariable2 *);
    HRESULT (WINAPI *GetDimension)(T_IUIAnimationVariable2 *, UINT *);
    HRESULT (WINAPI *GetValue)(T_IUIAnimationVariable2 *, double *);
    HRESULT (WINAPI *GetVectorValue)(T_IUIAnimationVariable2 *, double *, UINT);
    HRESULT (WINAPI *GetCurve)(T_IUIAnimationVariable2 *, void *);
    HRESULT (WINAPI *GetVectorCurve)(T_IUIAnimationVariable2 *, void **, UINT);
    HRESULT (WINAPI *GetFinalValue)(T_IUIAnimationVariable2 *, double *);
    HRESULT (WINAPI *GetFinalVectorValue)(T_IUIAnimationVariable2 *, double *, UINT);
    HRESULT (WINAPI *GetPreviousValue)(T_IUIAnimationVariable2 *, double *);
    HRESULT (WINAPI *GetPreviousVectorValue)(T_IUIAnimationVariable2 *, double *, UINT);
    HRESULT (WINAPI *GetIntegerValue)(T_IUIAnimationVariable2 *, INT32 *);
    HRESULT (WINAPI *GetIntegerVectorValue)(T_IUIAnimationVariable2 *, INT32 *, UINT);
    HRESULT (WINAPI *GetFinalIntegerValue)(T_IUIAnimationVariable2 *, INT32 *);
    HRESULT (WINAPI *GetFinalIntegerVectorValue)(T_IUIAnimationVariable2 *, INT32 *, UINT);
    HRESULT (WINAPI *GetPreviousIntegerValue)(T_IUIAnimationVariable2 *, INT32 *);
    HRESULT (WINAPI *GetPreviousIntegerVectorValue)(T_IUIAnimationVariable2 *, INT32 *, UINT);
    HRESULT (WINAPI *GetCurrentStoryboard)(T_IUIAnimationVariable2 *, void **);
    HRESULT (WINAPI *SetLowerBound)(T_IUIAnimationVariable2 *, double);
    HRESULT (WINAPI *SetLowerBoundVector)(T_IUIAnimationVariable2 *, const double *, UINT);
    HRESULT (WINAPI *SetUpperBound)(T_IUIAnimationVariable2 *, double);
    HRESULT (WINAPI *SetUpperBoundVector)(T_IUIAnimationVariable2 *, const double *, UINT);
} T_IUIAnimationVariable2Vtbl;
struct T_IUIAnimationVariable2 { const T_IUIAnimationVariable2Vtbl *lpVtbl; };

typedef struct T_IUIAnimationManager2Vtbl {
    HRESULT (WINAPI *QueryInterface)(T_IUIAnimationManager2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IUIAnimationManager2 *);
    ULONG   (WINAPI *Release)(T_IUIAnimationManager2 *);
    HRESULT (WINAPI *CreateAnimationVectorVariable)(T_IUIAnimationManager2 *, double *, UINT, T_IUIAnimationVariable2 **);
    HRESULT (WINAPI *CreateAnimationVariable)(T_IUIAnimationManager2 *, double, T_IUIAnimationVariable2 **);
    HRESULT (WINAPI *ScheduleTransition)(T_IUIAnimationManager2 *, T_IUIAnimationVariable2 *, void *, double);
    HRESULT (WINAPI *CreateStoryboard)(T_IUIAnimationManager2 *, IUnknown **);
    HRESULT (WINAPI *FinishAllStoryboards)(T_IUIAnimationManager2 *, double);
    HRESULT (WINAPI *AbandonAllStoryboards)(T_IUIAnimationManager2 *);
    HRESULT (WINAPI *Update)(T_IUIAnimationManager2 *, double, INT32 *);
    HRESULT (WINAPI *GetVariableFromTag)(T_IUIAnimationManager2 *, IUnknown *, UINT32, T_IUIAnimationVariable2 **);
    HRESULT (WINAPI *GetStoryboardFromTag)(T_IUIAnimationManager2 *, IUnknown *, UINT, IUnknown **);
    HRESULT (WINAPI *EstimateNextEventTime)(T_IUIAnimationManager2 *, double *);
    HRESULT (WINAPI *GetStatus)(T_IUIAnimationManager2 *, INT32 *);
    HRESULT (WINAPI *SetAnimationMode)(T_IUIAnimationManager2 *, INT32);
    HRESULT (WINAPI *Pause)(T_IUIAnimationManager2 *);
    HRESULT (WINAPI *Resume)(T_IUIAnimationManager2 *);
    HRESULT (WINAPI *SetManagerEventHandler)(T_IUIAnimationManager2 *, IUnknown *, LONG);
    HRESULT (WINAPI *SetCancelPriorityComparison)(T_IUIAnimationManager2 *, IUnknown *);
    HRESULT (WINAPI *SetTrimPriorityComparison)(T_IUIAnimationManager2 *, IUnknown *);
    HRESULT (WINAPI *SetCompressPriorityComparison)(T_IUIAnimationManager2 *, IUnknown *);
    HRESULT (WINAPI *SetConcludePriorityComparison)(T_IUIAnimationManager2 *, IUnknown *);
    HRESULT (WINAPI *SetDefaultLongestAcceptableDelay)(T_IUIAnimationManager2 *, double);
    HRESULT (WINAPI *Shutdown)(T_IUIAnimationManager2 *);
} T_IUIAnimationManager2Vtbl;
struct T_IUIAnimationManager2 { const T_IUIAnimationManager2Vtbl *lpVtbl; };

/* ---- WinRT AnalyticsInfo minimal vtables ---- */
DEFINE_GUID(T_IID_IAnalyticsInfoStatics, 0x1d5ee066, 0x188d, 0x5ba9, 0x43, 0x87, 0xac, 0xae, 0xb0, 0xe7, 0xe3, 0x05);
typedef void *T_HSTRING;
typedef struct T_IAnalyticsVersionInfo T_IAnalyticsVersionInfo;
typedef struct T_IAnalyticsVersionInfoVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IAnalyticsVersionInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAnalyticsVersionInfo *);
    ULONG   (WINAPI *Release)(T_IAnalyticsVersionInfo *);
    HRESULT (WINAPI *GetIids)(T_IAnalyticsVersionInfo *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IAnalyticsVersionInfo *, T_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(T_IAnalyticsVersionInfo *, INT32 *);
    HRESULT (WINAPI *get_DeviceFamily)(T_IAnalyticsVersionInfo *, T_HSTRING *);
    HRESULT (WINAPI *get_DeviceFamilyVersion)(T_IAnalyticsVersionInfo *, T_HSTRING *);
} T_IAnalyticsVersionInfoVtbl;
struct T_IAnalyticsVersionInfo { const T_IAnalyticsVersionInfoVtbl *lpVtbl; };

typedef struct T_IAnalyticsInfoStatics T_IAnalyticsInfoStatics;
typedef struct T_IAnalyticsInfoStaticsVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IAnalyticsInfoStatics *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAnalyticsInfoStatics *);
    ULONG   (WINAPI *Release)(T_IAnalyticsInfoStatics *);
    HRESULT (WINAPI *GetIids)(T_IAnalyticsInfoStatics *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IAnalyticsInfoStatics *, T_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(T_IAnalyticsInfoStatics *, INT32 *);
    HRESULT (WINAPI *get_VersionInfo)(T_IAnalyticsInfoStatics *, T_IAnalyticsVersionInfo **);
    HRESULT (WINAPI *get_DeviceForm)(T_IAnalyticsInfoStatics *, T_HSTRING *);
} T_IAnalyticsInfoStaticsVtbl;
struct T_IAnalyticsInfoStatics { const T_IAnalyticsInfoStaticsVtbl *lpVtbl; };

/* ---- ADSI / adsldpc structs ---- */
typedef struct { ULONG bv_len; char *bv_val; } T_BERVAL;
typedef struct { WCHAR *szComponent; WCHAR *szValue; } T_ADS_OBJECT_COMPONENT;
typedef struct {
    WCHAR *ProviderName;
    WCHAR *TreeName;
    WCHAR *DisplayTreeName;
    DWORD dwPathType;
    DWORD NumComponents;
    DWORD MaxComponents;
    DWORD PortNumber;
    T_ADS_OBJECT_COMPONENT *ComponentArray;
    T_ADS_OBJECT_COMPONENT *DisplayComponentArray;
    WCHAR *NamespaceName;
} T_ADS_OBJECTINFO;

typedef struct {
    DWORD dwType;
    DWORD pad_;
    union {
        LONG Integer;
        DWORD Boolean;
        INT64 LargeInteger;
        WCHAR *CaseIgnoreString;
        BYTE pad_u[16];
    };
} T_ADSVALUE;

typedef struct {
    DWORD dwSearchPref;
    DWORD pad_;
    T_ADSVALUE vValue;
    DWORD dwStatus;
    DWORD pad2_;
} T_ADS_SEARCHPREF_INFO;
_Static_assert(sizeof(T_ADSVALUE) == 24, "T_ADSVALUE ABI size");
_Static_assert(sizeof(T_ADS_SEARCHPREF_INFO) == 40, "T_ADS_SEARCHPREF_INFO ABI size");

typedef struct {
    WCHAR *pszKey;
    void  *pValue;
} T_SEARCH_TABLE_ENTRY;

typedef struct {
    void *raw[8];
} T_CLEXER;

typedef struct {
    DWORD raw[23];
} T_ADS_EXEC_PREFS;

/* ---- Test 1: UIAnimationManager2 uncapped vector variable & prune_dead scaling ---- */
static void test_uianimation(void)
{
    T_IUIAnimationManager2 *mgr2 = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IUIAnimationManager2, (void **)&mgr2);
    CHECK(hr == S_OK && mgr2 != NULL, "CoCreateInstance UIAnimationManager2 hr=%#lx", (unsigned long)hr);
    if (!mgr2) return;

    /* H36-SC-08: dim = 66000 (> 65536 artificial cap) */
    const UINT big_dim = 66000u;
    double *init = (double *)calloc(big_dim, sizeof(double));
    double *out  = (double *)calloc(big_dim, sizeof(double));
    double *hi   = (double *)calloc(big_dim, sizeof(double));
    CHECK(init && out && hi, "alloc big vector");
    if (init && out && hi) {
        init[0] = 1.5;
        init[32768] = 42.25;
        init[big_dim - 1] = 99.75;
        for (UINT i = 0; i < big_dim; i++) hi[i] = 50.0;

        T_IUIAnimationVariable2 *v2 = NULL;
        hr = mgr2->lpVtbl->CreateAnimationVectorVariable(mgr2, init, big_dim, &v2);
        CHECK(hr == S_OK && v2 != NULL, "CreateAnimationVectorVariable(66000) hr=%#lx", (unsigned long)hr);
        if (v2) {
            hr = v2->lpVtbl->GetVectorValue(v2, out, big_dim);
            CHECK(hr == S_OK && out[0] == 1.5 && out[32768] == 42.25 && out[big_dim - 1] == 99.75,
                  "GetVectorValue(66000) hr=%#lx vals=%.2f/%.2f/%.2f",
                  (unsigned long)hr, out[0], out[32768], out[big_dim - 1]);
            hr = v2->lpVtbl->SetUpperBoundVector(v2, hi, big_dim);
            CHECK(hr == S_OK, "SetUpperBoundVector(66000) hr=%#lx", (unsigned long)hr);
            hr = v2->lpVtbl->GetVectorValue(v2, out, big_dim);
            CHECK(hr == S_OK && out[0] == 1.5 && out[32768] == 42.25 && out[big_dim - 1] == 50.0,
                  "GetVectorValue clamped(66000) hr=%#lx last=%.2f", (unsigned long)hr, out[big_dim - 1]);
            v2->lpVtbl->Release(v2);
        }
        /* dim == 0 and bad init pointer still rejected */
        T_IUIAnimationVariable2 *badv = (T_IUIAnimationVariable2 *)(uintptr_t)0xdead;
        CHECK(mgr2->lpVtbl->CreateAnimationVectorVariable(mgr2, init, 0, &badv) == E_INVALIDARG && badv == NULL,
              "CreateAnimationVectorVariable(0)");
        CHECK(mgr2->lpVtbl->CreateAnimationVectorVariable(mgr2, (double *)(uintptr_t)0x10, 4, &badv) == E_INVALIDARG && badv == NULL,
              "CreateAnimationVectorVariable(bad ptr)");
    }
    free(init);
    free(out);
    free(hi);

    /* H35-SC-01: create 1500 live vars & 1500 storyboards + Update loop (must be O(N), fast) */
    const int N = 1500;
    T_IUIAnimationVariable2 **vars = (T_IUIAnimationVariable2 **)calloc(N, sizeof(*vars));
    IUnknown **sbs = (IUnknown **)calloc(N, sizeof(*sbs));
    CHECK(vars && sbs, "alloc scaling arrays");
    if (vars && sbs) {
        ULONGLONG t0 = GetTickCount64();
        int ok_v = 0, ok_s = 0;
        for (int i = 0; i < N; i++) {
            if (mgr2->lpVtbl->CreateAnimationVariable(mgr2, (double)i, &vars[i]) == S_OK && vars[i]) ok_v++;
            if (mgr2->lpVtbl->CreateStoryboard(mgr2, &sbs[i]) == S_OK && sbs[i]) ok_s++;
        }
        for (int u = 0; u < 20; u++) {
            INT32 ur = 0;
            mgr2->lpVtbl->Update(mgr2, (double)u * 0.016, &ur);
        }
        ULONGLONG elapsed = GetTickCount64() - t0;
        CHECK(ok_v == N && ok_s == N, "created %d vars, %d sbs", ok_v, ok_s);
        CHECK(elapsed < 10000, "H35-SC-01 UIAnimation scaling took %llu ms", (unsigned long long)elapsed);
        for (int i = 0; i < N; i++) {
            if (vars[i]) vars[i]->lpVtbl->Release(vars[i]);
            if (sbs[i]) IUnknown_Release(sbs[i]);
        }
        /* Trigger hysteresis prune sweeps on dead items */
        for (int i = 0; i < 128; i++) {
            T_IUIAnimationVariable2 *tv = NULL;
            if (mgr2->lpVtbl->CreateAnimationVariable(mgr2, 1.0, &tv) == S_OK && tv) tv->lpVtbl->Release(tv);
        }
        INT32 ur = 0;
        CHECK(mgr2->lpVtbl->Update(mgr2, 1.0, &ur) == S_OK, "Update after prune");
    }
    free(vars);
    free(sbs);

    CHECK(mgr2->lpVtbl->Shutdown(mgr2) == S_OK, "UIAnimationManager2 Shutdown");
    mgr2->lpVtbl->Release(mgr2);
}

/* ---- Test 2 & 3: MinimalTypeInfoImpl hardening + IShellDispatch2::NameSpace(CSIDL) ---- */
static void test_shell_dispatch_and_typeinfo(void *ro_page)
{
    IShellDispatch2 *sd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Shell, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IShellDispatch2, (void **)&sd);
    CHECK(hr == S_OK && sd != NULL, "CoCreateInstance CLSID_Shell hr=%#lx", (unsigned long)hr);
    if (!sd) return;

    /* H35-UNIFY-03: GetTypeInfo + MinimalTypeInfoImpl probes, GetDocumentation, GetIDsOfNames */
    CHECK(IShellDispatch2_GetTypeInfo(sd, 0, 0, (ITypeInfo **)ro_page) == E_POINTER,
          "GetTypeInfo(ro_page) == E_POINTER");

    ITypeInfo *ti = NULL;
    hr = IShellDispatch2_GetTypeInfo(sd, 0, 0, &ti);
    CHECK(hr == S_OK && ti != NULL, "IShellDispatch2::GetTypeInfo(0) hr=%#lx", (unsigned long)hr);
    if (ti) {
        TYPEATTR *ta = NULL;
        CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)ro_page) == E_POINTER, "GetTypeAttr(ro_page)");
        CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL && IsEqualGUID(&ta->guid, &IID_IShellDispatch2),
              "GetTypeAttr ok");
        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);

        BSTR doc_name = NULL;
        CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, (BSTR *)ro_page, NULL, NULL, NULL) == E_POINTER,
              "GetDocumentation(ro_page)");
        hr = ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &doc_name, NULL, NULL, NULL);
        CHECK(hr == S_OK && doc_name != NULL && wcscmp(doc_name, L"IShellDispatch") == 0,
              "GetDocumentation name hr=%#lx", (unsigned long)hr);
        if (doc_name) SysFreeString(doc_name);

        LPOLESTR nm_ok = (LPOLESTR)L"NameSpace";
        MEMBERID mid = -1;
        hr = ITypeInfo_GetIDsOfNames(ti, &nm_ok, 1, &mid);
        CHECK(hr == S_OK && mid != -1, "ITypeInfo::GetIDsOfNames(NameSpace) hr=%#lx mid=%ld",
              (unsigned long)hr, (long)mid);

        LPOLESTR nm_bad = (LPOLESTR)L"DefinitelyNotAMember";
        mid = 123;
        hr = ITypeInfo_GetIDsOfNames(ti, &nm_bad, 1, &mid);
        CHECK(hr == DISP_E_UNKNOWNNAME && mid == -1, "ITypeInfo::GetIDsOfNames(unknown) hr=%#lx", (unsigned long)hr);

        CHECK(ITypeInfo_GetIDsOfNames(ti, &nm_ok, 1, (MEMBERID *)ro_page) == E_POINTER,
              "ITypeInfo::GetIDsOfNames(ro_page)");

        ITypeComp *tc = NULL;
        CHECK(ITypeInfo_GetTypeComp(ti, (ITypeComp **)ro_page) == E_POINTER, "GetTypeComp(ro_page)");
        CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc != NULL, "GetTypeComp ok");
        if (tc) ITypeComp_Release(tc);

        ITypeInfo_Release(ti);
    }

    /* H36-SC-09: IShellDispatch2::NameSpace(CSIDL) via SHGetKnownFolderPath */
    VARIANT v;
    VariantInit(&v);
    V_VT(&v) = VT_I4;
    V_I4(&v) = 0x05; /* CSIDL_PERSONAL */
    Folder *fld = NULL;
    hr = IShellDispatch2_NameSpace(sd, v, &fld);
    CHECK(hr == S_OK && fld != NULL, "NameSpace(CSIDL_PERSONAL) hr=%#lx", (unsigned long)hr);
    if (fld) {
        Folder2 *f2 = NULL;
        if (Folder_QueryInterface(fld, &IID_Folder2, (void **)&f2) == S_OK && f2) {
            FolderItem *self_it = NULL;
            if (Folder2_get_Self(f2, &self_it) == S_OK && self_it) {
                BSTR p = NULL;
                CHECK(FolderItem_get_Path(self_it, &p) == S_OK && p && wcslen(p) >= 3,
                      "NameSpace(CSIDL_PERSONAL) Self.Path non-empty");
                if (p) SysFreeString(p);
                FolderItem_Release(self_it);
            }
            Folder2_Release(f2);
        }
        Folder_Release(fld);
    }

    /* CSIDL -1 must NOT match kKnownFolders sentinel csidl == -1 */
    V_VT(&v) = VT_I4;
    V_I4(&v) = -1;
    fld = (Folder *)(uintptr_t)0xdead;
    CHECK(IShellDispatch2_NameSpace(sd, v, &fld) == S_FALSE && fld == NULL,
          "NameSpace(-1) == S_FALSE && fld == NULL");

    IShellDispatch2_Release(sd);
}

/* ---- Test 4: WinRT AnalyticsInfo tear-offs (H36-UNIFY-07) ---- */
static void test_winrt_tearoffs(void *ro_page)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;

    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, T_HSTRING *);
    typedef HRESULT (WINAPI *wds_t)(T_HSTRING);
    typedef const WCHAR *(WINAPI *wgrb_t)(T_HSTRING, UINT32 *);
    typedef HRESULT (WINAPI *rgaf_t)(T_HSTRING, REFIID, void **);
    wcs_t  pWcs  = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t  pWds  = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    wgrb_t pWgrb = (wgrb_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    rgaf_t pRgaf = (rgaf_t)GetProcAddress(cb, "RoGetActivationFactory");
    if (!pWcs || !pWds || !pWgrb || !pRgaf) return;

    const WCHAR *cls = L"Windows.System.Profile.AnalyticsInfo";
    T_HSTRING hcls = NULL;
    CHECK(pWcs(cls, (UINT32)wcslen(cls), &hcls) == S_OK && hcls != NULL, "WindowsCreateString AnalyticsInfo");
    if (!hcls) return;

    T_IAnalyticsInfoStatics *st = NULL;
    HRESULT hr = pRgaf(hcls, &T_IID_IAnalyticsInfoStatics, (void **)&st);
    pWds(hcls);
    CHECK(hr == S_OK && st != NULL, "RoGetActivationFactory AnalyticsInfo hr=%#lx", (unsigned long)hr);
    if (!st) return;

    INT32 trust = -1;
    CHECK(st->lpVtbl->GetTrustLevel(st, (INT32 *)ro_page) == E_POINTER, "AnalyticsInfo GetTrustLevel(ro_page)");
    CHECK(st->lpVtbl->GetTrustLevel(st, &trust) == S_OK && trust == 0, "AnalyticsInfo GetTrustLevel == 0");

    ULONG iid_cnt = 0;
    GUID *iids = NULL;
    CHECK(st->lpVtbl->GetIids(st, &iid_cnt, &iids) == S_OK && iid_cnt >= 2 && iids != NULL,
          "AnalyticsInfo GetIids cnt=%lu", (unsigned long)iid_cnt);
    if (iids) CoTaskMemFree(iids);

    T_HSTRING df = NULL;
    CHECK(st->lpVtbl->get_DeviceForm(st, &df) == S_OK && df != NULL, "AnalyticsInfo get_DeviceForm");
    if (df) {
        UINT32 len = 0;
        const WCHAR *raw = pWgrb(df, &len);
        CHECK(raw && wcscmp(raw, L"Desktop") == 0, "DeviceForm == Desktop");
        pWds(df);
    }

    T_IAnalyticsVersionInfo *vi = NULL;
    CHECK(st->lpVtbl->get_VersionInfo(st, &vi) == S_OK && vi != NULL, "AnalyticsInfo get_VersionInfo");
    if (vi) {
        T_HSTRING fam = NULL;
        CHECK(vi->lpVtbl->get_DeviceFamily(vi, &fam) == S_OK && fam != NULL, "get_DeviceFamily");
        if (fam) {
            UINT32 len = 0;
            const WCHAR *raw = pWgrb(fam, &len);
            CHECK(raw && wcscmp(raw, L"Windows.Desktop") == 0, "DeviceFamily == Windows.Desktop");
            pWds(fam);
        }
        vi->lpVtbl->Release(vi);
    }
    st->lpVtbl->Release(st);
}

/* ---- Test 5-8: adsldpc.dll fixes ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} RaceCtx;

static DWORD WINAPI protect_race_thread(void *arg)
{
    RaceCtx *rc = (RaceCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        VirtualProtect(rc->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(rc->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(rc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_adsldpc(void *ro_page)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "LoadLibrary adsldpc.dll");
    if (!h) return;

    typedef BOOL    (WINAPI *free_mem_t)(void *);
    typedef BOOL    (WINAPI *free_str_t)(WCHAR *);
    typedef HRESULT (WINAPI *build_ads_t)(const WCHAR *, const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *build_ldap_t)(const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *init_oi_t)(const WCHAR *, T_ADS_OBJECTINFO *);
    typedef void    (WINAPI *free_oi_t)(T_ADS_OBJECTINFO *);
    typedef HRESULT (WINAPI *comp_t)(T_CLEXER *, T_ADS_OBJECTINFO *);
    typedef HRESULT (WINAPI *parent_oi2_t)(T_ADS_OBJECTINFO *, WCHAR **, WCHAR **);
    typedef HRESULT (WINAPI *ber_quota_t)(const BYTE *, DWORD, T_BERVAL **);
    typedef void    (WINAPI *ber_free_t)(T_BERVAL *);
    typedef HRESULT (WINAPI *ldap_open2_t)(const WCHAR *, const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void    (WINAPI *ldap_close_t)(void *);
    typedef HRESULT (WINAPI *ldap_search_ext_t)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **, void **, void *, ULONG, void **);
    typedef HRESULT (WINAPI *ldap_init_page_t)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **, void **, ULONG, ULONG, void *, void **);
    typedef HRESULT (WINAPI *ldap_next_page_t)(void *, void *, void *, ULONG, ULONG *, void **);
    typedef HRESULT (WINAPI *ldap_abandon_page_t)(void *, void *);
    typedef HRESULT (WINAPI *ldap_first_ent_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *ldap_next_ent_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *ldap_first_attr_t)(void *, void *, void **, WCHAR **);
    typedef void    (WINAPI *ldap_msg_free_t)(void *);
    typedef HRESULT (WINAPI *schema_open_t)(const WCHAR *, void **, void *, DWORD);
    typedef HRESULT (WINAPI *schema_close_t)(void *);
    typedef HRESULT (WINAPI *adsi_open_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *adsi_close_t)(void *);
    typedef HRESULT (WINAPI *adsi_set_pref_t)(void *, T_ADS_SEARCHPREF_INFO *, DWORD);
    typedef HRESULT (WINAPI *adsi_exec_t)(void *, const WCHAR *, WCHAR **, DWORD, void **);
    typedef HRESULT (WINAPI *ads_exec_t)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR **, DWORD, T_ADS_EXEC_PREFS, void **);
    typedef HRESULT (WINAPI *ads_close_search_t)(void *);
    typedef HRESULT (WINAPI *find_tbl_idx_t)(const WCHAR *, const T_SEARCH_TABLE_ENTRY *, DWORD *);
    typedef HRESULT (WINAPI *find_tbl_ent_t)(const WCHAR *, const T_SEARCH_TABLE_ENTRY *, void **);

    free_mem_t         pFreeMem        = (free_mem_t)GetProcAddress(h, "FreeADsMem");
    free_str_t         pFreeStr        = (free_str_t)GetProcAddress(h, "FreeADsStr");
    build_ads_t        pBuildADs       = (build_ads_t)GetProcAddress(h, "BuildADsPathFromLDAPPath");
    build_ldap_t       pBuildLdap      = (build_ldap_t)GetProcAddress(h, "BuildLDAPPathFromADsPath");
    init_oi_t          pInitOI         = (init_oi_t)GetProcAddress(h, "InitObjectInfo");
    free_oi_t          pFreeOI         = (free_oi_t)GetProcAddress(h, "FreeObjectInfo");
    comp_t             pComp           = (comp_t)GetProcAddress(h, "Component");
    parent_oi2_t       pParentOI2      = (parent_oi2_t)GetProcAddress(h, "BuildADsParentPathFromObjectInfo2");
    ber_quota_t        pBerQuota       = (ber_quota_t)GetProcAddress(h, "BerEncodingQuotaControl");
    ber_free_t         pBerFree        = (ber_free_t)GetProcAddress(h, "BerBvFree");
    ldap_open2_t       pLdapOpen2      = (ldap_open2_t)GetProcAddress(h, "LdapOpenObject2");
    ldap_close_t       pLdapClose      = (ldap_close_t)GetProcAddress(h, "LdapCloseObject");
    ldap_search_ext_t  pLdapSearchExt  = (ldap_search_ext_t)GetProcAddress(h, "LdapSearchExtS");
    ldap_init_page_t   pLdapInitPage   = (ldap_init_page_t)GetProcAddress(h, "LdapSearchInitPage");
    ldap_next_page_t   pLdapNextPage   = (ldap_next_page_t)GetProcAddress(h, "LdapGetNextPageS");
    ldap_abandon_page_t pLdapAbandonPg = (ldap_abandon_page_t)GetProcAddress(h, "LdapSearchAbandonPage");
    ldap_first_ent_t   pLdapFirstEnt   = (ldap_first_ent_t)GetProcAddress(h, "LdapFirstEntry");
    ldap_next_ent_t    pLdapNextEnt    = (ldap_next_ent_t)GetProcAddress(h, "LdapNextEntry");
    ldap_first_attr_t  pLdapFirstAttr  = (ldap_first_attr_t)GetProcAddress(h, "LdapFirstAttribute");
    ldap_msg_free_t    pLdapMsgFree    = (ldap_msg_free_t)GetProcAddress(h, "LdapMsgFree");
    schema_open_t      pSchemaOpen     = (schema_open_t)GetProcAddress(h, "SchemaOpen");
    schema_close_t     pSchemaClose    = (schema_close_t)GetProcAddress(h, "SchemaClose");
    adsi_open_t        pAdsiOpen       = (adsi_open_t)GetProcAddress(h, "ADSIOpenDSObject");
    adsi_close_t       pAdsiClose      = (adsi_close_t)GetProcAddress(h, "ADSICloseDSObject");
    adsi_set_pref_t    pAdsiSetPref    = (adsi_set_pref_t)GetProcAddress(h, "ADSISetSearchPreference");
    adsi_exec_t        pAdsiExec       = (adsi_exec_t)GetProcAddress(h, "ADSIExecuteSearch");
    ads_exec_t         pAdsExec        = (ads_exec_t)GetProcAddress(h, "ADsExecuteSearch");
    ads_close_search_t pAdsCloseSearch = (ads_close_search_t)GetProcAddress(h, "ADsCloseSearchHandle");
    find_tbl_idx_t     pFindIdx        = (find_tbl_idx_t)GetProcAddress(h, "FindSearchTableIndex");
    find_tbl_ent_t     pFindEnt        = (find_tbl_ent_t)GetProcAddress(h, "FindEntryInSearchTable");

    CHECK(pFreeMem && pFreeStr && pBuildADs && pBuildLdap && pInitOI && pFreeOI && pComp && pParentOI2 &&
          pBerQuota && pBerFree && pLdapOpen2 && pLdapClose && pLdapSearchExt && pLdapInitPage &&
          pLdapNextPage && pLdapAbandonPg && pLdapFirstEnt && pLdapNextEnt && pLdapFirstAttr &&
          pLdapMsgFree && pSchemaOpen && pSchemaClose && pAdsiOpen && pAdsiClose && pAdsiSetPref &&
          pAdsiExec && pAdsExec && pAdsCloseSearch && pFindIdx && pFindEnt,
          "adsldpc exports lookup");
    if (!pFreeMem || !pFreeStr || !pBuildADs || !pBuildLdap || !pParentOI2 || !pBerQuota ||
        !pLdapOpen2 || !pSchemaOpen || !pAdsiOpen || !pAdsiSetPref || !pFindIdx || !pFindEnt)
        return;

    /* T5 (H35-UNIFY-04): read_wstr > 4096 chars (e.g. 20000 WCHAR DN) & bad pointer */
    {
        const size_t long_n = 20000;
        WCHAR *long_dn = (WCHAR *)calloc(long_n + 32, sizeof(WCHAR));
        CHECK(long_dn != NULL, "alloc long_dn");
        if (long_dn) {
            wcscpy(long_dn, L"CN=");
            for (size_t i = 0; i < long_n; i++) long_dn[3 + i] = L'x';
            wcscpy(long_dn + 3 + long_n, L",DC=corp");
            WCHAR *ads_path = NULL;
            HRESULT hr = pBuildADs(L"srv.local", long_dn, &ads_path);
            CHECK(hr == S_OK && ads_path != NULL && wcslen(ads_path) > long_n,
                  "BuildADsPathFromLDAPPath(>20000 chars) hr=%#lx len=%lu",
                  (unsigned long)hr, ads_path ? (unsigned long)wcslen(ads_path) : 0ul);
            if (ads_path) {
                WCHAR *dn_out = NULL;
                hr = pBuildLdap(ads_path, &dn_out);
                CHECK(hr == S_OK && dn_out != NULL && wcscmp(dn_out, long_dn) == 0,
                      "BuildLDAPPathFromADsPath roundtrip (>20000 chars) hr=%#lx", (unsigned long)hr);
                if (dn_out) pFreeStr(dn_out);
                pFreeStr(ads_path);
            }
            free(long_dn);
        }
        WCHAR *bad_out = NULL;
        CHECK(pBuildLdap((const WCHAR *)(uintptr_t)0x10, &bad_out) == (HRESULT)0x80005000 && bad_out == NULL,
              "BuildLDAPPathFromADsPath(bad ptr) fault-safe");
    }

    /* T6 (H34-UNIFY-07): BerEncodingQuotaControl BER encoding & RO out-pointer */
    {
        BYTE blob[300];
        memset(blob, 0x5A, sizeof(blob));
        T_BERVAL *bv = NULL;
        HRESULT hr = pBerQuota(blob, 300, &bv);
        CHECK(hr == S_OK && bv != NULL && bv->bv_len == 308 &&
              (BYTE)bv->bv_val[0] == 0x30 && (BYTE)bv->bv_val[1] == 0x82 &&
              (BYTE)bv->bv_val[4] == 0x04 && (BYTE)bv->bv_val[5] == 0x82 &&
              (BYTE)bv->bv_val[6] == 0x01 && (BYTE)bv->bv_val[7] == 0x2C,
              "BerEncodingQuotaControl(300) BER 2-byte len hr=%#lx len=%lu",
              (unsigned long)hr, bv ? (unsigned long)bv->bv_len : 0ul);
        if (bv) pBerFree(bv);

        CHECK(pBerQuota(blob, 300, (T_BERVAL **)ro_page) == E_POINTER,
              "BerEncodingQuotaControl(ro_page) == E_POINTER");
        bv = NULL;
        CHECK(pBerQuota(blob, 70000, &bv) == E_INVALIDARG && bv == NULL,
              "BerEncodingQuotaControl(70000) keeps H13Z-65 E_INVALIDARG");
    }

    /* T7 (H36-SC-08): uncapped BuildADsParentPathFromObjectInfo2, Component, ADSISetSearchPreference, FindSearchTableIndex */
    {
        const DWORD cnt = 4150;
        T_ADS_OBJECT_COMPONENT *comps = (T_ADS_OBJECT_COMPONENT *)calloc(cnt, sizeof(*comps));
        CHECK(comps != NULL, "alloc 4150 components");
        if (comps) {
            for (DWORD i = 0; i < cnt; i++) {
                comps[i].szComponent = (WCHAR *)L"OU";
                comps[i].szValue = (WCHAR *)(i == 0 ? L"leaf" : L"n");
            }
            T_ADS_OBJECTINFO oi;
            memset(&oi, 0, sizeof(oi));
            oi.ProviderName = (WCHAR *)L"LDAP";
            oi.NumComponents = cnt;
            oi.MaxComponents = cnt;
            oi.ComponentArray = comps;
            WCHAR *par = NULL, *cn = NULL;
            HRESULT hr = pParentOI2(&oi, &par, &cn);
            CHECK(hr == S_OK && par != NULL && cn != NULL && wcscmp(cn, L"OU=leaf") == 0,
                  "BuildADsParentPathFromObjectInfo2(4150) hr=%#lx", (unsigned long)hr);
            if (par) pFreeStr(par);
            if (cn) pFreeStr(cn);
            free(comps);
        }

        /* Component beyond 4096 */
#ifdef __x86_64__
        typedef T_CLEXER *(WINAPI *lex_ctor_t)(T_CLEXER *);
        typedef void      (WINAPI *lex_dtor_t)(T_CLEXER *);
        typedef HRESULT   (WINAPI *lex_init_t)(T_CLEXER *, WCHAR *);
        lex_ctor_t pLexCtor = (lex_ctor_t)GetProcAddress(h, "??0CLexer@@QEAA@XZ");
        lex_dtor_t pLexDtor = (lex_dtor_t)GetProcAddress(h, "??1CLexer@@QEAA@XZ");
        lex_init_t pLexInit = (lex_init_t)GetProcAddress(h, "?InitializePath@CLexer@@QEAAJPEAG@Z");
#else
        typedef T_CLEXER *(__thiscall *lex_ctor_t)(T_CLEXER *);
        typedef void      (__thiscall *lex_dtor_t)(T_CLEXER *);
        typedef HRESULT   (__thiscall *lex_init_t)(T_CLEXER *, WCHAR *);
        lex_ctor_t pLexCtor = (lex_ctor_t)GetProcAddress(h, "??0CLexer@@QAE@XZ");
        lex_dtor_t pLexDtor = (lex_dtor_t)GetProcAddress(h, "??1CLexer@@QAE@XZ");
        lex_init_t pLexInit = (lex_init_t)GetProcAddress(h, "?InitializePath@CLexer@@QAEJPAG@Z");
#endif
        if (pLexCtor && pLexDtor && pLexInit) {
            /* Build a 4096-component DN and InitObjectInfo, then append component #4097 via Component() */
            const DWORD n4096 = 4096;
            size_t plen = 7 + n4096 * 5 + 16;
            WCHAR *pbuf = (WCHAR *)calloc(plen, sizeof(WCHAR));
            if (pbuf) {
                WCHAR *w = pbuf;
                wcscpy(w, L"LDAP://"); w += 7;
                for (DWORD i = 0; i < n4096; i++) {
                    if (i) *w++ = L',';
                    *w++ = L'O'; *w++ = L'U'; *w++ = L'='; *w++ = L'a';
                }
                *w = 0;
                T_ADS_OBJECTINFO oi;
                memset(&oi, 0, sizeof(oi));
                HRESULT hr = pInitOI(pbuf, &oi);
                CHECK(hr == S_OK && oi.NumComponents == n4096, "InitObjectInfo(4096) hr=%#lx n=%lu",
                      (unsigned long)hr, (unsigned long)oi.NumComponents);
                if (hr == S_OK) {
                    T_CLEXER lex;
                    memset(&lex, 0, sizeof(lex));
                    pLexCtor(&lex);
                    pLexInit(&lex, (WCHAR *)L"CN=extra");
                    hr = pComp(&lex, &oi);
                    CHECK(hr == S_OK && oi.NumComponents == n4096 + 1 &&
                          oi.ComponentArray[n4096].szValue &&
                          wcscmp(oi.ComponentArray[n4096].szValue, L"extra") == 0,
                          "Component(4096->4097) hr=%#lx n=%lu",
                          (unsigned long)hr, (unsigned long)oi.NumComponents);
                    pLexDtor(&lex);
                    pFreeOI(&oi);
                }
                free(pbuf);
            }
        }

        /* ADSISetSearchPreference with 4150 preferences (> 4096) */
        void *ds_obj = NULL;
        HRESULT hr = pAdsiOpen(L"LDAP://DC=corp,DC=local", NULL, NULL, 0, &ds_obj);
        CHECK(hr == S_OK && ds_obj != NULL, "ADSIOpenDSObject hr=%#lx", (unsigned long)hr);
        if (ds_obj) {
            const DWORD np = 4150;
            T_ADS_SEARCHPREF_INFO *prefs = (T_ADS_SEARCHPREF_INFO *)calloc(np, sizeof(*prefs));
            CHECK(prefs != NULL, "alloc 4150 search prefs");
            if (prefs) {
                for (DWORD i = 0; i < np; i++) {
                    prefs[i].dwSearchPref = 2; /* SIZE_LIMIT */
                    prefs[i].vValue.dwType = 7; /* INTEGER */
                    prefs[i].vValue.Integer = (LONG)(i + 1);
                    prefs[i].dwStatus = 99;
                }
                hr = pAdsiSetPref(ds_obj, prefs, np);
                CHECK(hr == S_OK && prefs[0].dwStatus == 0 && prefs[np - 1].dwStatus == 0,
                      "ADSISetSearchPreference(4150) hr=%#lx s0=%lu slast=%lu",
                      (unsigned long)hr, (unsigned long)prefs[0].dwStatus, (unsigned long)prefs[np - 1].dwStatus);
                free(prefs);
            }
            pAdsiClose(ds_obj);
        }

        /* FindSearchTableIndex / FindEntryInSearchTable > 4096 */
        const DWORD nt = 4150;
        T_SEARCH_TABLE_ENTRY *tbl = (T_SEARCH_TABLE_ENTRY *)calloc(nt + 1, sizeof(*tbl));
        CHECK(tbl != NULL, "alloc 4150 search table entries");
        if (tbl) {
            for (DWORD i = 0; i < nt; i++) {
                tbl[i].pszKey = (WCHAR *)(i == nt - 1 ? L"target_4149" : L"other");
                tbl[i].pValue = (void *)(uintptr_t)(0x1000u + i);
            }
            DWORD idx = 0;
            hr = pFindIdx(L"target_4149", tbl, &idx);
            CHECK(hr == S_OK && idx == nt - 1, "FindSearchTableIndex(4149) hr=%#lx idx=%lu",
                  (unsigned long)hr, (unsigned long)idx);
            void *val = NULL;
            hr = pFindEnt(L"target_4149", tbl, &val);
            CHECK(hr == S_OK && val == (void *)(uintptr_t)(0x1000u + nt - 1),
                  "FindEntryInSearchTable(4149) hr=%#lx val=%p", (unsigned long)hr, val);
            free(tbl);
        }
    }

    /* T8 (H35-AV-07): RO out-pointers + concurrent VirtualProtect race on global-table writebacks */
    {
        CHECK(pLdapOpen2(L"dom", L"srv", NULL, (void **)ro_page, NULL, 389) == E_POINTER,
              "LdapOpenObject2(ro_page)");
        CHECK(pSchemaOpen(L"srv", (void **)ro_page, NULL, 389) == E_POINTER,
              "SchemaOpen(ro_page)");
        CHECK(pAdsiOpen(L"LDAP://DC=corp", NULL, NULL, 0, (void **)ro_page) == E_POINTER,
              "ADSIOpenDSObject(ro_page)");

        void *ld = NULL;
        CHECK(pLdapOpen2(L"dom", L"srv", NULL, &ld, NULL, 389) == S_OK && ld != NULL, "LdapOpenObject2 ok");
        if (ld) {
            CHECK(pLdapSearchExt(ld, L"", 2, L"(objectClass=*)", NULL, 0, NULL, NULL, NULL, 0, (void **)ro_page) == E_POINTER,
                  "LdapSearchExtS(ro_page)");
            CHECK(pLdapInitPage(ld, L"", 2, L"(objectClass=*)", NULL, 0, NULL, NULL, 0, 0, NULL, (void **)ro_page) == E_POINTER,
                  "LdapSearchInitPage(ro_page)");
            T_ADS_EXEC_PREFS ep;
            memset(&ep, 0, sizeof(ep));
            CHECK(pAdsExec(ld, L"LDAP://DC=corp", L"srv", L"", L"(objectClass=*)", NULL, (DWORD)-1, ep, (void **)ro_page) == E_POINTER,
                  "ADsExecuteSearch(ro_page)");

            void *pg = NULL;
            CHECK(pLdapInitPage(ld, L"", 2, L"(objectClass=*)", NULL, 0, NULL, NULL, 0, 0, NULL, &pg) == S_OK && pg,
                  "LdapSearchInitPage ok");
            if (pg) {
                CHECK(pLdapNextPage(ld, pg, NULL, 10, NULL, (void **)ro_page) == E_POINTER,
                      "LdapGetNextPageS(ro_page)");
                pLdapAbandonPg(ld, pg);
            }

            void *msg = NULL;
            CHECK(pLdapSearchExt(ld, L"", 2, L"(objectClass=*)", NULL, 0, NULL, NULL, NULL, 0, &msg) == S_OK && msg,
                  "LdapSearchExtS ok");
            if (msg) {
                CHECK(pLdapFirstEnt(ld, msg, (void **)ro_page) == E_POINTER, "LdapFirstEntry(ro_page)");
                CHECK(pLdapFirstAttr(ld, msg, NULL, (WCHAR **)ro_page) == E_POINTER, "LdapFirstAttribute(ro_page)");
                pLdapMsgFree(msg);
            }
            pLdapClose(ld);
        }

        void *ds = NULL;
        CHECK(pAdsiOpen(L"LDAP://DC=corp", NULL, NULL, 0, &ds) == S_OK && ds, "ADSIOpenDSObject ok");
        if (ds) {
            CHECK(pAdsiExec(ds, L"(objectClass=*)", NULL, (DWORD)-1, (void **)ro_page) == E_POINTER,
                  "ADSIExecuteSearch(ro_page)");
            pAdsiClose(ds);
        }

        /* Concurrent VirtualProtect RO<->RW race exercising post-commit poke + rollback */
        void *rpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(rpage != NULL, "VirtualAlloc race page");
        if (rpage) {
            RaceCtx rc = { rpage, 0 };
            HANDLE th = CreateThread(NULL, 0, protect_race_thread, &rc, 0, NULL);
            CHECK(th != NULL, "CreateThread race");
            if (th) {
                for (int i = 0; i < 400; i++) {
                    void **slot = (void **)rpage;
                    HRESULT hr = pLdapOpen2(L"dom", L"srv", NULL, slot, NULL, 389);
                    if (hr == S_OK) {
                        void *got = *slot;
                        if (got) pLdapClose(got);
                    }
                    hr = pSchemaOpen(L"racesrv", slot, NULL, 389);
                    if (hr == S_OK) {
                        void *got = *slot;
                        if (got) pSchemaClose(got);
                    }
                    hr = pAdsiOpen(L"LDAP://DC=race", NULL, NULL, 0, slot);
                    if (hr == S_OK) {
                        void *got = *slot;
                        if (got) pAdsiClose(got);
                    }
                }
                InterlockedExchange(&rc.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
            }
            VirtualFree(rpage, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro_page) return 1;

    test_uianimation();
    test_shell_dispatch_and_typeinfo(ro_page);
    test_winrt_tearoffs(ro_page);
    test_adsldpc(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H36_P1_P2_LAUNCHER_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H36_P1_P2_LAUNCHER_1440 OK\n");
    return 0;
}
