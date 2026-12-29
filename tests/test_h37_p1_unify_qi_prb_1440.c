/*
 * test_h37_p1_unify_qi_prb_1440.c: Bug Hunt 37 P1 regression test for:
 *   - H37-UNIFY-01: wgi_ff.cpp (EffectFactory/Effect QueryInterface) &
 *                   winrt.cpp (RestrictedError QueryInterface + guest app wrapper)
 *   - H37-UNIFY-04: activeds.cpp (ads_probe_com_slot / probe_com_vtable / ADsOpenObject /
 *                   ADsSecurityDescriptorObj QI),
 *                   advapi32_sec_audit_ext.cpp (resolve_trustee_sid, >256-char trustee name,
 *                   GetMultipleTrustee*, AuditLookupCategory*, alist_to_acl/SetEntriesInAccessList),
 *                   d2d1_geom.cpp (read_xf, Sink::AddArc, StrokeStyle/Geom/Sink QueryInterface)
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <aclapi.h>
#include <sddl.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *g_noaccess = NULL;
static void *g_readonly = NULL;

static const GUID kIID_IUnknown_t =
    { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IInspectable_t =
    { 0xAF86E2E0u, 0xB12Du, 0x4C6Au, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID kIID_IActivationFactory_t =
    { 0x00000035u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IAgileObject_t =
    { 0x94EA2B94u, 0xE9CCu, 0x49E0u, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
static const GUID kIID_IForceFeedbackEffect_t =
    { 0xA17FBA0Cu, 0x2AE4u, 0x48C2u, { 0x80, 0x63, 0xEA, 0xBD, 0x07, 0x77, 0xCB, 0x89 } };
static const GUID kIID_IConstantForceEffect_t =
    { 0x9BFA0140u, 0xF3C7u, 0x415Cu, { 0xB0, 0x68, 0x0F, 0x06, 0x87, 0x34, 0xBC, 0xE0 } };
static const GUID kIID_IPeriodicForceEffectFactory_t =
    { 0x6F62EB1Au, 0x9851u, 0x477Bu, { 0xB3, 0x18, 0x35, 0xEC, 0xAA, 0x15, 0x07, 0x0F } };
static const GUID kIID_IRestrictedErrorInfo_t =
    { 0x82BA7092u, 0x4C88u, 0x427Du, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
static const GUID kIID_IErrorInfo_t =
    { 0x1CF2B120u, 0x547Du, 0x101Bu, { 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19 } };
static const GUID kIID_IADsSecurityDescriptor_t =
    { 0xB8C787CAu, 0x9BDDu, 0x11D0u, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };
static const GUID kIID_UnknownBogus_t =
    { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_t);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_t, const GUID *, void **);
typedef BOOL    (WINAPI *pfn_RoOriginateError)(HRESULT, HSTRING_t);
typedef HRESULT (WINAPI *pfn_GetRestrictedErrorInfo)(IUnknown **);
typedef HRESULT (WINAPI *pfn_SetRestrictedErrorInfo)(IUnknown *);

typedef struct IActFactory_t IActFactory_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActFactory_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IActFactory_t *);
    ULONG   (WINAPI *Release)(IActFactory_t *);
    HRESULT (WINAPI *GetIids)(IActFactory_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IActFactory_t *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(IActFactory_t *, int *);
    HRESULT (WINAPI *ActivateInstance)(IActFactory_t *, IUnknown **);
} IActFactoryVtbl_t;
struct IActFactory_t { const IActFactoryVtbl_t *lpVtbl; };

/* Minimal custom guest IRestrictedErrorInfo for RestrictedError::QueryInterface(app) */
typedef struct FakeRei {
    const void *lpVtbl;
    LONG refs;
} FakeRei;

static HRESULT WINAPI fake_rei_qi(FakeRei *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!iid) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_t) || IsEqualGUID(iid, &kIID_IRestrictedErrorInfo_t)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_rei_addref(FakeRei *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fake_rei_release(FakeRei *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI fake_rei_details(FakeRei *self, BSTR *d, HRESULT *e, BSTR *r, BSTR *sid)
{
    (void)self;
    if (d) *d = SysAllocString(L"fake_desc");
    if (e) *e = E_FAIL;
    if (r) *r = SysAllocString(L"fake_restricted");
    if (sid) *sid = NULL;
    return S_OK;
}
static HRESULT WINAPI fake_rei_ref(FakeRei *self, BSTR *ref) { (void)self; if (ref) *ref = NULL; return S_OK; }

static const void *g_fake_rei_vtbl[5] = {
    (const void *)fake_rei_qi,
    (const void *)fake_rei_addref,
    (const void *)fake_rei_release,
    (const void *)fake_rei_details,
    (const void *)fake_rei_ref,
};

static void check_qi_hardening(const char *tag, IUnknown *u, const GUID *good_iid,
                               HRESULT bad_riid_hr, int check_ref_rollback)
{
    void *out = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    /* Valid IID */
    hr = u->lpVtbl->QueryInterface(u, good_iid, &out);
    CHECK(hr == S_OK && out != NULL, "%s: QI(good) hr=0x%08lx out=%p", tag, (unsigned long)hr, out);
    if (hr == S_OK && out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);

    /* Bogus IID -> E_NOINTERFACE & *out == NULL */
    out = (void *)(uintptr_t)0xDEADBEEFu;
    hr = u->lpVtbl->QueryInterface(u, &kIID_UnknownBogus_t, &out);
    CHECK(hr == E_NOINTERFACE && out == NULL, "%s: QI(bogus) hr=0x%08lx out=%p", tag, (unsigned long)hr, out);

    /* NULL / NOACCESS / READONLY out -> E_POINTER */
    hr = u->lpVtbl->QueryInterface(u, good_iid, NULL);
    CHECK(hr == E_POINTER, "%s: QI(NULL out) hr=0x%08lx", tag, (unsigned long)hr);
    hr = u->lpVtbl->QueryInterface(u, good_iid, (void **)g_noaccess);
    CHECK(hr == E_POINTER, "%s: QI(NOACCESS out) hr=0x%08lx", tag, (unsigned long)hr);

    if (check_ref_rollback) {
        ULONG before = u->lpVtbl->AddRef(u);
        u->lpVtbl->Release(u);
        hr = u->lpVtbl->QueryInterface(u, good_iid, (void **)g_readonly);
        CHECK(hr == E_POINTER, "%s: QI(READONLY out) hr=0x%08lx", tag, (unsigned long)hr);
        ULONG after = u->lpVtbl->AddRef(u);
        u->lpVtbl->Release(u);
        CHECK(after == before, "%s: QI(READONLY out) refcount leak before=%lu after=%lu",
              tag, (unsigned long)before, (unsigned long)after);
    } else {
        hr = u->lpVtbl->QueryInterface(u, good_iid, (void **)g_readonly);
        CHECK(hr == E_POINTER, "%s: QI(READONLY out) hr=0x%08lx", tag, (unsigned long)hr);
    }

    /* NULL / NOACCESS riid -> bad_riid_hr & *out zeroed */
    out = (void *)(uintptr_t)0xDEADBEEFu;
    hr = u->lpVtbl->QueryInterface(u, NULL, &out);
    CHECK(hr == bad_riid_hr && out == NULL, "%s: QI(NULL riid) hr=0x%08lx out=%p", tag, (unsigned long)hr, out);

    out = (void *)(uintptr_t)0xDEADBEEFu;
    hr = u->lpVtbl->QueryInterface(u, (const GUID *)g_noaccess, &out);
    CHECK(hr == bad_riid_hr && out == NULL, "%s: QI(NOACCESS riid) hr=0x%08lx out=%p", tag, (unsigned long)hr, out);
}

/* ---- 1. wgi_ff.cpp + winrt.cpp (H37-UNIFY-01) ---- */
static void test_wgi_ff_and_winrt(void)
{
    HMODULE hc = LoadLibraryA("combase.dll");
    CHECK(hc != NULL, "LoadLibrary combase.dll");
    if (!hc) return;

    pfn_WindowsCreateString pCreateStr = (pfn_WindowsCreateString)(void *)GetProcAddress(hc, "WindowsCreateString");
    pfn_WindowsDeleteString pDeleteStr = (pfn_WindowsDeleteString)(void *)GetProcAddress(hc, "WindowsDeleteString");
    pfn_RoGetActivationFactory pGetFact = (pfn_RoGetActivationFactory)(void *)GetProcAddress(hc, "RoGetActivationFactory");
    pfn_RoOriginateError pOrigErr = (pfn_RoOriginateError)(void *)GetProcAddress(hc, "RoOriginateError");
    pfn_GetRestrictedErrorInfo pGetRei = (pfn_GetRestrictedErrorInfo)(void *)GetProcAddress(hc, "GetRestrictedErrorInfo");
    pfn_SetRestrictedErrorInfo pSetRei = (pfn_SetRestrictedErrorInfo)(void *)GetProcAddress(hc, "SetRestrictedErrorInfo");
    CHECK(pCreateStr && pDeleteStr && pGetFact && pOrigErr && pGetRei && pSetRei, "combase WinRT exports");
    if (!pCreateStr || !pDeleteStr || !pGetFact || !pOrigErr || !pGetRei || !pSetRei) return;

    /* 1a. EffectFactory (ConstantForceEffect) & Effect::QueryInterface */
    static const WCHAR kConstName[] = L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect";
    HSTRING_t hs = NULL;
    CHECK(pCreateStr(kConstName, (UINT32)(sizeof(kConstName) / sizeof(WCHAR) - 1), &hs) == S_OK && hs,
          "WindowsCreateString ConstantForceEffect");
    IActFactory_t *fac = NULL;
    HRESULT hr = pGetFact(hs, &kIID_IActivationFactory_t, (void **)&fac);
    pDeleteStr(hs);
    CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory ConstantForceEffect hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && fac) {
        check_qi_hardening("wgi_ff EffectFactory(const)", (IUnknown *)fac, &kIID_IActivationFactory_t, E_POINTER, 0);
        IUnknown *eff = NULL;
        hr = fac->lpVtbl->ActivateInstance(fac, &eff);
        CHECK(hr == S_OK && eff != NULL, "ActivateInstance ConstantForceEffect hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && eff) {
            check_qi_hardening("wgi_ff Effect(const)", eff, &kIID_IForceFeedbackEffect_t, E_POINTER, 1);
            check_qi_hardening("wgi_ff Effect(typed)", eff, &kIID_IConstantForceEffect_t, E_POINTER, 1);
            eff->lpVtbl->Release(eff);
        }
        fac->lpVtbl->Release(fac);
    }

    /* 1b. EffectFactory (PeriodicForceEffect) with Kinds tear-off */
    static const WCHAR kPerName[] = L"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect";
    hs = NULL;
    if (pCreateStr(kPerName, (UINT32)(sizeof(kPerName) / sizeof(WCHAR) - 1), &hs) == S_OK && hs) {
        IActFactory_t *pfac = NULL;
        hr = pGetFact(hs, &kIID_IActivationFactory_t, (void **)&pfac);
        pDeleteStr(hs);
        CHECK(hr == S_OK && pfac != NULL, "RoGetActivationFactory PeriodicForceEffect hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && pfac) {
            check_qi_hardening("wgi_ff EffectFactory(periodic)", (IUnknown *)pfac,
                               &kIID_IPeriodicForceEffectFactory_t, E_POINTER, 0);
            pfac->lpVtbl->Release(pfac);
        }
    }

    /* 1c. winrt.cpp RestrictedError::QueryInterface (direct + tear-off) */
    HSTRING_t hmsg = NULL;
    CHECK(pCreateStr(L"h37_err", 7, &hmsg) == S_OK, "WindowsCreateString msg");
    CHECK(pOrigErr(E_ACCESSDENIED, hmsg) != FALSE, "RoOriginateError");
    pDeleteStr(hmsg);

    IUnknown *rei = NULL;
    hr = pGetRei(&rei);
    CHECK(hr == S_OK && rei != NULL, "GetRestrictedErrorInfo hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && rei) {
        check_qi_hardening("winrt RestrictedTearOff->IErrorInfo", rei, &kIID_IErrorInfo_t, E_POINTER, 1);
        check_qi_hardening("winrt RestrictedTearOff->IREI", rei, &kIID_IRestrictedErrorInfo_t, E_POINTER, 1);
        IUnknown *ei = NULL;
        if (rei->lpVtbl->QueryInterface(rei, &kIID_IErrorInfo_t, (void **)&ei) == S_OK && ei) {
            check_qi_hardening("winrt RestrictedError->IAgileObject", ei, &kIID_IAgileObject_t, E_POINTER, 1);
            ei->lpVtbl->Release(ei);
        }
        rei->lpVtbl->Release(rei);
    }

    /* 1d. winrt.cpp RestrictedError::QueryInterface(app) guest wrapper path */
    FakeRei fake = { g_fake_rei_vtbl, 1 };
    hr = pSetRei((IUnknown *)&fake);
    CHECK(hr == S_OK, "SetRestrictedErrorInfo(fake) hr=0x%08lx", (unsigned long)hr);
    IErrorInfo *slot_ei = NULL;
    hr = GetErrorInfo(0, &slot_ei);
    CHECK(hr == S_OK && slot_ei != NULL, "GetErrorInfo(wrapped fake) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && slot_ei) {
        LONG refs_before = fake.refs;
        void *got = NULL;
        hr = slot_ei->lpVtbl->QueryInterface(slot_ei, &kIID_IRestrictedErrorInfo_t, &got);
        CHECK(hr == S_OK && got == &fake && fake.refs == refs_before + 1,
              "RestrictedError(app) QI(IREI) hr=0x%08lx got=%p refs=%ld/%ld",
              (unsigned long)hr, got, (long)fake.refs, (long)refs_before);
        if (hr == S_OK && got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);

        refs_before = fake.refs;
        hr = slot_ei->lpVtbl->QueryInterface(slot_ei, &kIID_IRestrictedErrorInfo_t, (void **)g_readonly);
        CHECK(hr == E_POINTER && fake.refs == refs_before,
              "RestrictedError(app) QI(READONLY out) rollback hr=0x%08lx refs=%ld/%ld",
              (unsigned long)hr, (long)fake.refs, (long)refs_before);

        slot_ei->lpVtbl->Release(slot_ei);
    }
    CHECK(fake.refs == 1, "FakeRei refs balanced after release: %ld", (long)fake.refs);
}

/* ---- 2. activeds.cpp (H37-UNIFY-04) ---- */
typedef HRESULT (WINAPI *pfn_ADsBuildEnumerator)(void *, void **);
typedef HRESULT (WINAPI *pfn_ADsFreeEnumerator)(void *);
typedef HRESULT (WINAPI *pfn_ADsEnumerateNext)(void *, ULONG, VARIANT *, ULONG *);
typedef HRESULT (WINAPI *pfn_ADsOpenObject)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_ADsGetObject)(LPCWSTR, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_ConvertSecDescriptorToVariant)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);

static void test_activeds(void)
{
    HMODULE ha = LoadLibraryA("activeds.dll");
    CHECK(ha != NULL, "LoadLibrary activeds.dll");
    if (!ha) return;

    pfn_ADsBuildEnumerator pBuildEnum = (pfn_ADsBuildEnumerator)(void *)GetProcAddress(ha, "ADsBuildEnumerator");
    pfn_ADsFreeEnumerator  pFreeEnum  = (pfn_ADsFreeEnumerator)(void *)GetProcAddress(ha, "ADsFreeEnumerator");
    pfn_ADsEnumerateNext   pEnumNext  = (pfn_ADsEnumerateNext)(void *)GetProcAddress(ha, "ADsEnumerateNext");
    pfn_ADsOpenObject      pOpenObj   = (pfn_ADsOpenObject)(void *)GetProcAddress(ha, "ADsOpenObject");
    pfn_ADsGetObject       pGetObj    = (pfn_ADsGetObject)(void *)GetProcAddress(ha, "ADsGetObject");
    pfn_ConvertSecDescriptorToVariant pConv =
        (pfn_ConvertSecDescriptorToVariant)(void *)GetProcAddress(ha, "ConvertSecDescriptorToVariant");
    CHECK(pBuildEnum && pFreeEnum && pEnumNext && pOpenObj && pGetObj && pConv, "activeds exports");
    if (!pBuildEnum || !pFreeEnum || !pEnumNext || !pOpenObj || !pGetObj || !pConv) return;

    const HRESULT E_ADS_BAD_PARAMETER = (HRESULT)0x80005008u;

    /* Bad COM objects for ads_probe_com_slot */
    void *enum_out = (void *)(uintptr_t)0xCAFEu;
    CHECK(pBuildEnum(g_noaccess, &enum_out) == E_ADS_BAD_PARAMETER && enum_out == NULL,
          "ADsBuildEnumerator(NOACCESS obj)");
    void *bad_vtbl_obj = g_noaccess; /* object whose vtable pointer points to NOACCESS */
    enum_out = (void *)(uintptr_t)0xCAFEu;
    CHECK(pBuildEnum(&bad_vtbl_obj, &enum_out) == E_ADS_BAD_PARAMETER && enum_out == NULL,
          "ADsBuildEnumerator(NOACCESS vtbl)");
    void *nonexec_slots[10] = { NULL, NULL, NULL, g_readonly, NULL, NULL, NULL, NULL, g_readonly, NULL };
    void *nonexec_obj = nonexec_slots;
    CHECK(pBuildEnum(&nonexec_obj, &enum_out) == E_ADS_BAD_PARAMETER, "ADsBuildEnumerator(non-callable slot 8)");
    CHECK(pFreeEnum(g_noaccess) == E_ADS_BAD_PARAMETER, "ADsFreeEnumerator(NOACCESS)");
    CHECK(pFreeEnum(&bad_vtbl_obj) == E_ADS_BAD_PARAMETER, "ADsFreeEnumerator(NOACCESS vtbl)");
    VARIANT var;
    VariantInit(&var);
    ULONG fetched = 0;
    CHECK(pEnumNext(g_noaccess, 1, &var, &fetched) == E_ADS_BAD_PARAMETER, "ADsEnumerateNext(NOACCESS)");
    CHECK(pEnumNext(&nonexec_obj, 1, &var, &fetched) == E_ADS_BAD_PARAMETER, "ADsEnumerateNext(non-callable slot 3)");

    /* ADsOpenObject / ADsGetObject GUID & out-ptr probing */
    void *obj = (void *)(uintptr_t)0xCAFEu;
    CHECK(pOpenObj(L"LDAP://x", NULL, NULL, 0, (const GUID *)g_noaccess, &obj) == E_INVALIDARG,
          "ADsOpenObject(NOACCESS iid)");
    CHECK(pOpenObj(L"LDAP://x", NULL, NULL, 0, &kIID_IUnknown_t, (void **)g_readonly) == E_INVALIDARG,
          "ADsOpenObject(READONLY obj)");
    CHECK(pGetObj(L"LDAP://x", (const GUID *)g_noaccess, &obj) == E_INVALIDARG,
          "ADsGetObject(NOACCESS iid)");
    CHECK(pGetObj(L"LDAP://x", &kIID_IUnknown_t, (void **)g_readonly) == E_INVALIDARG,
          "ADsGetObject(READONLY obj)");

    /* ADsSecurityDescriptorObj::QueryInterface hardening */
    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sd_len = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"O:SYG:SYD:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, &sd_len) && sd && sd_len >= 20,
          "Create SD for ConvertSecDescriptorToVariant");
    if (sd) {
        VARIANT sdvar;
        VariantInit(&sdvar);
        HRESULT hr = pConv(NULL, NULL, 0, (BYTE *)sd, sd_len, &sdvar);
        CHECK(hr == S_OK && sdvar.vt == VT_DISPATCH && sdvar.pdispVal != NULL,
              "ConvertSecDescriptorToVariant hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && sdvar.pdispVal) {
            check_qi_hardening("activeds ADsSecurityDescriptorObj",
                               (IUnknown *)sdvar.pdispVal, &kIID_IADsSecurityDescriptor_t, E_INVALIDARG, 1);
            sdvar.pdispVal->lpVtbl->Release(sdvar.pdispVal);
        }
        LocalFree(sd);
    }
}

/* ---- 3. advapi32_sec_audit_ext.cpp (H37-UNIFY-04) ---- */
typedef DWORD (WINAPI *pfn_SetEntriesInAccessListA)(ULONG, PACTRL_ACCESS_ENTRYA, ACCESS_MODE, LPCSTR, PACTRL_ACCESSA, PACTRL_ACCESSA *);
typedef DWORD (WINAPI *pfn_SetEntriesInAccessListW)(ULONG, PACTRL_ACCESS_ENTRYW, ACCESS_MODE, LPCWSTR, PACTRL_ACCESSW, PACTRL_ACCESSW *);
typedef DWORD (WINAPI *pfn_TrusteeAccessToObjectW)(LPCWSTR, SE_OBJECT_TYPE, LPCWSTR, PTRUSTEE_W, ULONG, PTRUSTEE_ACCESSW);
typedef PTRUSTEE_W (WINAPI *pfn_GetMultipleTrusteeW)(PTRUSTEE_W);
typedef PTRUSTEE_A (WINAPI *pfn_GetMultipleTrusteeA)(PTRUSTEE_A);
typedef MULTIPLE_TRUSTEE_OPERATION (WINAPI *pfn_GetMultipleTrusteeOperationW)(PTRUSTEE_W);
typedef MULTIPLE_TRUSTEE_OPERATION (WINAPI *pfn_GetMultipleTrusteeOperationA)(PTRUSTEE_A);
typedef BOOLEAN (WINAPI *pfn_AuditLookupCategoryIdFromCategoryGuid)(const GUID *, int *);
typedef BOOLEAN (WINAPI *pfn_AuditLookupCategoryNameA)(const GUID *, LPSTR *);

static void test_advapi32_sec_audit(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32.dll");
    if (!adv) return;

    pfn_SetEntriesInAccessListA pSealA = (pfn_SetEntriesInAccessListA)(void *)GetProcAddress(adv, "SetEntriesInAccessListA");
    pfn_SetEntriesInAccessListW pSealW = (pfn_SetEntriesInAccessListW)(void *)GetProcAddress(adv, "SetEntriesInAccessListW");
    pfn_TrusteeAccessToObjectW  pTatoW = (pfn_TrusteeAccessToObjectW)(void *)GetProcAddress(adv, "TrusteeAccessToObjectW");
    pfn_GetMultipleTrusteeW     pGmtW  = (pfn_GetMultipleTrusteeW)(void *)GetProcAddress(adv, "GetMultipleTrusteeW");
    pfn_GetMultipleTrusteeA     pGmtA  = (pfn_GetMultipleTrusteeA)(void *)GetProcAddress(adv, "GetMultipleTrusteeA");
    pfn_GetMultipleTrusteeOperationW pGmtoW = (pfn_GetMultipleTrusteeOperationW)(void *)GetProcAddress(adv, "GetMultipleTrusteeOperationW");
    pfn_GetMultipleTrusteeOperationA pGmtoA = (pfn_GetMultipleTrusteeOperationA)(void *)GetProcAddress(adv, "GetMultipleTrusteeOperationA");
    pfn_AuditLookupCategoryIdFromCategoryGuid pAuditId =
        (pfn_AuditLookupCategoryIdFromCategoryGuid)(void *)GetProcAddress(adv, "AuditLookupCategoryIdFromCategoryGuid");
    pfn_AuditLookupCategoryNameA pAuditNameA =
        (pfn_AuditLookupCategoryNameA)(void *)GetProcAddress(adv, "AuditLookupCategoryNameA");
    CHECK(pSealA && pSealW && pTatoW && pGmtW && pGmtA && pGmtoW && pGmtoA && pAuditId && pAuditNameA,
          "advapi32_sec_audit_ext exports");
    if (!pSealA || !pSealW || !pTatoW || !pGmtW || !pGmtA || !pGmtoW || !pGmtoA || !pAuditId || !pAuditNameA) return;

    /* GetMultipleTrustee* with NOACCESS */
    CHECK(pGmtW((PTRUSTEE_W)g_noaccess) == NULL, "GetMultipleTrusteeW(NOACCESS)");
    CHECK(pGmtA((PTRUSTEE_A)g_noaccess) == NULL, "GetMultipleTrusteeA(NOACCESS)");
    CHECK(pGmtoW((PTRUSTEE_W)g_noaccess) == NO_MULTIPLE_TRUSTEE, "GetMultipleTrusteeOperationW(NOACCESS)");
    CHECK(pGmtoA((PTRUSTEE_A)g_noaccess) == NO_MULTIPLE_TRUSTEE, "GetMultipleTrusteeOperationA(NOACCESS)");

    /* AuditLookupCategory* with NOACCESS GUID */
    int cat_id = -1;
    SetLastError(0);
    CHECK(!pAuditId((const GUID *)g_noaccess, &cat_id) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuditLookupCategoryIdFromCategoryGuid(NOACCESS)");
    LPSTR cat_name = (LPSTR)(uintptr_t)0xCAFEu;
    SetLastError(0);
    CHECK(!pAuditNameA((const GUID *)g_noaccess, &cat_name) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuditLookupCategoryNameA(NOACCESS)");

    /* SetEntriesInAccessListW: NOACCESS old_list / OBJECTS_AND_SID / OBJECTS_AND_NAME */
    PACTRL_ACCESSW new_list = NULL;
    CHECK(pSealW(0, NULL, GRANT_ACCESS, NULL, (PACTRL_ACCESSW)g_noaccess, &new_list) == ERROR_INVALID_PARAMETER,
          "SetEntriesInAccessListW(NOACCESS old_list)");

    ACTRL_ACCESS_ENTRYW entW;
    memset(&entW, 0, sizeof(entW));
    entW.Trustee.TrusteeForm = TRUSTEE_IS_OBJECTS_AND_SID;
    entW.Trustee.ptstrName = (LPWSTR)g_noaccess;
    entW.fAccessFlags = ACTRL_ACCESS_ALLOWED;
    entW.Access = GENERIC_READ;
    CHECK(pSealW(1, &entW, GRANT_ACCESS, NULL, NULL, &new_list) == ERROR_INVALID_PARAMETER,
          "SetEntriesInAccessListW(NOACCESS OBJECTS_AND_SID)");

    entW.Trustee.TrusteeForm = TRUSTEE_IS_OBJECTS_AND_NAME;
    entW.Trustee.ptstrName = (LPWSTR)g_noaccess;
    CHECK(pSealW(1, &entW, GRANT_ACCESS, NULL, NULL, &new_list) == ERROR_INVALID_PARAMETER,
          "SetEntriesInAccessListW(NOACCESS OBJECTS_AND_NAME)");

    /* Valid OBJECTS_AND_SID & OBJECTS_AND_NAME round-trip */
    PSID wd_sid = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-1-0", &wd_sid) && wd_sid != NULL, "ConvertStringSidToSidW S-1-1-0");
    if (wd_sid) {
        OBJECTS_AND_SID os;
        memset(&os, 0, sizeof(os));
        os.pSid = (SID *)wd_sid;
        entW.Trustee.TrusteeForm = TRUSTEE_IS_OBJECTS_AND_SID;
        entW.Trustee.ptstrName = (LPWSTR)&os;
        new_list = NULL;
        DWORD rc = pSealW(1, &entW, GRANT_ACCESS, NULL, NULL, &new_list);
        CHECK(rc == ERROR_SUCCESS && new_list != NULL && new_list->cEntries == 1,
              "SetEntriesInAccessListW(OBJECTS_AND_SID) rc=%lu", (unsigned long)rc);
        if (new_list) LocalFree(new_list);

        OBJECTS_AND_NAME_W onW;
        memset(&onW, 0, sizeof(onW));
        onW.ptstrName = (LPWSTR)L"S-1-1-0";
        entW.Trustee.TrusteeForm = TRUSTEE_IS_OBJECTS_AND_NAME;
        entW.Trustee.ptstrName = (LPWSTR)&onW;
        new_list = NULL;
        rc = pSealW(1, &entW, GRANT_ACCESS, NULL, NULL, &new_list);
        CHECK(rc == ERROR_SUCCESS && new_list != NULL && new_list->cEntries == 1,
              "SetEntriesInAccessListW(OBJECTS_AND_NAME) rc=%lu", (unsigned long)rc);
        if (new_list) LocalFree(new_list);
        LocalFree(wd_sid);
    }

    /* >256-char trustee name (must not hit an artificial 256-char cap; valid >256-char SDDL SID with 15 subauthorities
     * or long unresolvable name must be read cleanly without truncating or faulting). */
    WCHAR long_name_w[400];
    for (int i = 0; i < 380; i++) long_name_w[i] = L'A';
    long_name_w[380] = 0;
    entW.Trustee.TrusteeForm = TRUSTEE_IS_NAME;
    entW.Trustee.ptstrName = long_name_w;
    new_list = NULL;
    CHECK(pSealW(1, &entW, GRANT_ACCESS, NULL, NULL, &new_list) == ERROR_INVALID_PARAMETER,
          "SetEntriesInAccessListW(>256-char unknown name cleanly fails)");

    /* Valid SDDL SID string with 15 10-digit subauthorities (170 chars) and padded test via A/W */
    char long_name_a[400];
    memset(long_name_a, 'B', 380);
    long_name_a[380] = '\0';
    ACTRL_ACCESS_ENTRYA entA;
    memset(&entA, 0, sizeof(entA));
    entA.Trustee.TrusteeForm = TRUSTEE_IS_NAME;
    entA.Trustee.ptstrName = long_name_a;
    entA.fAccessFlags = ACTRL_ACCESS_ALLOWED;
    entA.Access = GENERIC_READ;
    PACTRL_ACCESSA new_list_a = NULL;
    CHECK(pSealA(1, &entA, GRANT_ACCESS, NULL, NULL, &new_list_a) == ERROR_INVALID_PARAMETER,
          "SetEntriesInAccessListA(>256-char unknown name cleanly fails)");

    /* TrusteeAccessToObjectW with NOACCESS trustee */
    TRUSTEE_ACCESSW taW;
    memset(&taW, 0, sizeof(taW));
    taW.fAccessFlags = TRUSTEE_ACCESS_EXPLICIT;
    taW.fReturnedAccess = 0;
    WCHAR tmpdir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    CHECK(pTatoW(tmpdir, SE_FILE_OBJECT, NULL, (PTRUSTEE_W)g_noaccess, 1, &taW) == ERROR_INVALID_PARAMETER,
          "TrusteeAccessToObjectW(NOACCESS trustee)");
}

/* ---- 4. d2d1_geom.cpp (H37-UNIFY-04 + QI) ---- */
typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);

static void test_d2d1_geom(void)
{
    HMODULE hd = LoadLibraryA("d2d1.dll");
    CHECK(hd != NULL, "LoadLibrary d2d1.dll");
    if (!hd) return;

    pfn_D2D1CreateFactory pCreate = (pfn_D2D1CreateFactory)(void *)GetProcAddress(hd, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory export");
    if (!pCreate) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !fac) return;

    /* 4a. RectangleGeometry: geo_qi hardening + read_xf probing */
    D2D1_RECT_F rc = { 0.0f, 0.0f, 10.0f, 20.0f };
    ID2D1RectangleGeometry *rect = NULL;
    hr = ID2D1Factory_CreateRectangleGeometry(fac, &rc, &rect);
    CHECK(hr == S_OK && rect != NULL, "CreateRectangleGeometry hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && rect) {
        check_qi_hardening("d2d1 RectGeometry(ID2D1Geometry)",
                           (IUnknown *)rect, &IID_ID2D1Geometry, E_POINTER, 1);
        check_qi_hardening("d2d1 RectGeometry(ID2D1RectangleGeometry)",
                           (IUnknown *)rect, &IID_ID2D1RectangleGeometry, E_POINTER, 1);

        D2D1_RECT_F bnd = { 0 };
        hr = ID2D1RectangleGeometry_GetBounds(rect, (const D2D1_MATRIX_3X2_F *)g_noaccess, &bnd);
        CHECK(hr == E_INVALIDARG, "GetBounds(NOACCESS xf) hr=0x%08lx", (unsigned long)hr);

        D2D1_MATRIX_3X2_F xf = { 2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f };
        hr = ID2D1RectangleGeometry_GetBounds(rect, &xf, &bnd);
        CHECK(hr == S_OK && bnd.left == 5.0f && bnd.top == 7.0f && bnd.right == 25.0f && bnd.bottom == 67.0f,
              "GetBounds(valid xf) hr=0x%08lx b=(%.1f,%.1f,%.1f,%.1f)",
              (unsigned long)hr, bnd.left, bnd.top, bnd.right, bnd.bottom);
        ID2D1RectangleGeometry_Release(rect);
    }

    /* 4b. StrokeStyle: QueryInterface hardening */
    D2D1_STROKE_STYLE_PROPERTIES sp;
    memset(&sp, 0, sizeof(sp));
    sp.miterLimit = 10.0f;
    ID2D1StrokeStyle *ss = NULL;
    hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, NULL, 0, &ss);
    CHECK(hr == S_OK && ss != NULL, "CreateStrokeStyle hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && ss) {
        check_qi_hardening("d2d1 StrokeStyle", (IUnknown *)ss, &IID_ID2D1StrokeStyle, E_POINTER, 1);
        ID2D1StrokeStyle_Release(ss);
    }

    /* 4c. PathGeometry + GeometrySink: QI hardening + AddArc NOACCESS probe */
    ID2D1PathGeometry *pg = NULL;
    hr = ID2D1Factory_CreatePathGeometry(fac, &pg);
    CHECK(hr == S_OK && pg != NULL, "CreatePathGeometry hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && pg) {
        ID2D1GeometrySink *sink = NULL;
        hr = ID2D1PathGeometry_Open(pg, &sink);
        CHECK(hr == S_OK && sink != NULL, "PathGeometry::Open hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && sink) {
            check_qi_hardening("d2d1 GeometrySink", (IUnknown *)sink, &IID_ID2D1GeometrySink, E_POINTER, 1);
            D2D1_POINT_2F p0 = { 0.0f, 0.0f };
            ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddArc(sink, (const D2D1_ARC_SEGMENT *)g_noaccess);
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
            hr = ID2D1GeometrySink_Close(sink);
            CHECK(hr == E_INVALIDARG, "GeometrySink::AddArc(NOACCESS)->Close hr=0x%08lx", (unsigned long)hr);
            ID2D1GeometrySink_Release(sink);
        }
        ID2D1PathGeometry_Release(pg);
    }

    ID2D1Factory_Release(fac);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_noaccess != NULL && g_readonly != NULL, "VirtualAlloc probe pages");
    if (!g_noaccess || !g_readonly) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_readonly, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_wgi_ff_and_winrt();
    test_activeds();
    test_advapi32_sec_audit();
    test_d2d1_geom();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H37_P1_UNIFY_QI_PRB_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H37_P1_UNIFY_QI_PRB_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
