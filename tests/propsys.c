/* propsys.dll: PSCreateMemoryPropertyStore, InitPropVariantFrom*, VariantCompare,
 * PropVariantCompareEx, PSGetPropertyKeyFromName / PSGetNameFromPropertyKey,
 * PSStringFromPropertyKey / PSPropertyKeyFromString, PropVariantTo* helpers. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <ole2.h>
#include <propsys.h>
#include <propvarutil.h>
#include <propkey.h>
#include <strsafe.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static HMODULE hpropsys;
static ULONG (WINAPI *pPropVariantGetElementCount)(REFPROPVARIANT);
static HRESULT (WINAPI *pPropVariantToStringVectorAlloc)(REFPROPVARIANT, PWSTR **, ULONG *);
static HRESULT (WINAPI *pPropVariantToStringVector)(REFPROPVARIANT, PWSTR *, ULONG, ULONG *);
static INT (WINAPI *pVariantCompare)(REFVARIANT, REFVARIANT);

static int fail = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fail++; } } while (0)

/* Pin Windows ABI sizes on both x64 and i386 */
_Static_assert(sizeof(PROPVARIANT) == (sizeof(void *) == 8 ? 24 : 16), "PROPVARIANT size");
_Static_assert(sizeof(VARIANT) == (sizeof(void *) == 8 ? 24 : 16), "VARIANT size");
_Static_assert(sizeof(PROPERTYKEY) == 20, "PROPERTYKEY size");

static const GUID k_guid1 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
static const GUID k_guid2 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02 } };

static void test_init_and_convert(void)
{
    /* InitPropVariantFromCLSID */
    PROPVARIANT pv;
    memset(&pv, 0xCC, sizeof pv);
    CHECK(InitPropVariantFromCLSID(&k_guid1, NULL) == E_POINTER);
    CHECK(InitPropVariantFromCLSID(NULL, &pv) == E_INVALIDARG && pv.vt == VT_EMPTY);
    CHECK(InitPropVariantFromCLSID(&k_guid1, &pv) == S_OK);
    CHECK(pv.vt == VT_CLSID && pv.puuid != NULL && IsEqualGUID(pv.puuid, &k_guid1));
    GUID outg = { 0 };
    CHECK(PropVariantToGUID(&pv, &outg) == S_OK && IsEqualGUID(&outg, &k_guid1));
    CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);

    /* InitPropVariantFromGUIDAsString + PropVariantToGUID round-trip */
    CHECK(InitPropVariantFromGUIDAsString(NULL, &pv) == E_FAIL && pv.vt == VT_EMPTY);
    CHECK(InitPropVariantFromGUIDAsString(&k_guid1, &pv) == S_OK && pv.vt == VT_LPWSTR && pv.pwszVal);
    CHECK(!wcscmp(pv.pwszVal, L"{11223344-5566-7788-99AA-BBCCDDEEFF01}"));
    memset(&outg, 0, sizeof outg);
    CHECK(PropVariantToGUID(&pv, &outg) == S_OK && IsEqualGUID(&outg, &k_guid1));
    CHECK(PropVariantClear(&pv) == S_OK);

    /* InitVariantFromGUIDAsString */
    VARIANT var;
    VariantInit(&var);
    CHECK(InitVariantFromGUIDAsString(&k_guid2, &var) == S_OK && var.vt == VT_BSTR && var.bstrVal);
    CHECK(!wcscmp(var.bstrVal, L"{11223344-5566-7788-99AA-BBCCDDEEFF02}"));
    CHECK(VariantClear(&var) == S_OK);

    /* InitPropVariantFromStringVector */
    const WCHAR *strs[3] = { L"alpha", NULL, L"gamma" };
    CHECK(InitPropVariantFromStringVector(strs, 3, NULL) == E_POINTER);
    CHECK(InitPropVariantFromStringVector(NULL, 2, &pv) == E_INVALIDARG && pv.vt == VT_EMPTY);
    CHECK(InitPropVariantFromStringVector(NULL, 0, &pv) == S_OK && pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 0);
    CHECK(pPropVariantGetElementCount(&pv) == 0);
    CHECK(PropVariantClear(&pv) == S_OK);

    CHECK(InitPropVariantFromStringVector(strs, 3, &pv) == S_OK);
    CHECK(pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 3 && pv.calpwstr.pElems != NULL);
    CHECK(!wcscmp(pv.calpwstr.pElems[0], L"alpha"));
    CHECK(!wcscmp(pv.calpwstr.pElems[1], L""));
    CHECK(!wcscmp(pv.calpwstr.pElems[2], L"gamma"));
    CHECK(pPropVariantGetElementCount(&pv) == 3);

    WCHAR *elem = NULL;
    CHECK(PropVariantGetStringElem(&pv, 2, &elem) == S_OK && elem && !wcscmp(elem, L"gamma"));
    CoTaskMemFree(elem);
    CHECK(PropVariantGetStringElem(&pv, 3, &elem) == E_INVALIDARG && elem == NULL);

    WCHAR **vec = NULL;
    ULONG nvec = 0;
    CHECK(pPropVariantToStringVectorAlloc(&pv, &vec, &nvec) == S_OK && nvec == 3 && vec != NULL);
    CHECK(!wcscmp(vec[0], L"alpha") && !wcscmp(vec[2], L"gamma"));
    for (ULONG i = 0; i < nvec; i++) CoTaskMemFree(vec[i]);
    CoTaskMemFree(vec);

    WCHAR *out_arr[2] = { NULL, NULL };
    ULONG got = 0;
    CHECK(pPropVariantToStringVector(&pv, out_arr, 2, &got) == S_OK && got == 2);
    CHECK(!wcscmp(out_arr[0], L"alpha") && !wcscmp(out_arr[1], L""));
    CoTaskMemFree(out_arr[0]); CoTaskMemFree(out_arr[1]);
    CHECK(PropVariantClear(&pv) == S_OK && pv.vt == VT_EMPTY);

    /* InitPropVariantFromBuffer + PropVariantToBuffer */
    const BYTE bytes[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    CHECK(InitPropVariantFromBuffer(NULL, 4, &pv) == E_INVALIDARG);
    CHECK(InitPropVariantFromBuffer(bytes, 4, &pv) == S_OK && pv.vt == (VT_VECTOR | VT_UI1) && pv.caub.cElems == 4);
    BYTE outb[4] = { 0 };
    CHECK(PropVariantToBuffer(&pv, outb, 4) == S_OK && !memcmp(outb, bytes, 4));
    CHECK(PropVariantToBuffer(&pv, outb, 5) == E_FAIL);
    CHECK(PropVariantClear(&pv) == S_OK);

    /* PropVariantToString / Alloc / WithDefault / Int16 / UInt16 / UInt32WithDefault / FileTime */
    PROPVARIANT vi = { 0 };
    vi.vt = VT_I4; vi.lVal = 12345;
    WCHAR sbuf[16];
    CHECK(PropVariantToString(&vi, sbuf, 0) == E_INVALIDARG);
    CHECK(PropVariantToString(&vi, sbuf, 16) == S_OK && !wcscmp(sbuf, L"12345"));
    CHECK(PropVariantToString(&vi, sbuf, 4) == STRSAFE_E_INSUFFICIENT_BUFFER && !wcscmp(sbuf, L"123"));
    WCHAR *allocs = NULL;
    CHECK(PropVariantToStringAlloc(&vi, &allocs) == S_OK && allocs && !wcscmp(allocs, L"12345"));
    CoTaskMemFree(allocs);
    CHECK(!wcscmp(PropVariantToStringWithDefault(&vi, L"def"), L"def"));
    SHORT i16 = 0; USHORT u16 = 0;
    CHECK(PropVariantToInt16(&vi, &i16) == S_OK && i16 == 12345);
    CHECK(PropVariantToUInt16(&vi, &u16) == S_OK && u16 == 12345);
    CHECK(PropVariantToUInt32WithDefault(&vi, 99) == 12345);
    PROPVARIANT ve = { 0 };
    CHECK(PropVariantToUInt32WithDefault(&ve, 99) == 99);
    CHECK(PropVariantToString(&ve, sbuf, 16) == S_OK && sbuf[0] == 0);
    vi.lVal = 40000;
    CHECK(PropVariantToInt16(&vi, &i16) == HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));

    PROPVARIANT vft = { 0 };
    vft.vt = VT_FILETIME;
    vft.filetime.dwLowDateTime = 0x11223344;
    vft.filetime.dwHighDateTime = 0x01D00000;
    FILETIME ft = { 0 };
    CHECK(PropVariantToFileTime(&vft, PSTF_UTC, &ft) == S_OK &&
          ft.dwLowDateTime == 0x11223344 && ft.dwHighDateTime == 0x01D00000);
    CHECK(PropVariantToFileTime(&vi, PSTF_UTC, &ft) == DISP_E_TYPEMISMATCH);
}

static void test_compare(void)
{
    /* VariantCompare */
    VARIANT e = { 0 }, n = { 0 }, a = { 0 }, b = { 0 };
    n.vt = VT_NULL;
    CHECK(pVariantCompare(&e, &e) == 0);
    CHECK(pVariantCompare(&e, &n) == 0);
    a.vt = VT_I4; a.lVal = -5;
    b.vt = VT_UI4; b.ulVal = 5;
    CHECK(pVariantCompare(&e, &a) == -1);
    CHECK(pVariantCompare(&a, &e) == 1);
    CHECK(pVariantCompare(&a, &b) == -1);
    CHECK(pVariantCompare(&b, &a) == 1);
    a.lVal = 5;
    CHECK(pVariantCompare(&a, &b) == 0);

    a.vt = VT_UI8; a.ullVal = 0xFFFFFFFFFFFFFFFFULL;
    b.vt = VT_I8; b.llVal = 1;
    CHECK(pVariantCompare(&a, &b) == 1);
    b.llVal = -1;
    CHECK(pVariantCompare(&a, &b) == 1);

    a.vt = VT_R4; a.fltVal = 2.5f;
    b.vt = VT_R8; b.dblVal = 2.5;
    CHECK(pVariantCompare(&a, &b) == 0);
    b.dblVal = 3.0;
    CHECK(pVariantCompare(&a, &b) == -1);

    a.vt = VT_BSTR; a.bstrVal = SysAllocString(L"abc");
    b.vt = VT_BSTR; b.bstrVal = SysAllocString(L"abd");
    CHECK(pVariantCompare(&a, &b) < 0);
    CHECK(pVariantCompare(&b, &a) > 0);
    CHECK(pVariantCompare(&a, &a) == 0);
    VariantClear(&a); VariantClear(&b);

    /* PropVariantCompareEx */
    PROPVARIANT p1 = { 0 }, p2 = { 0 };
    p1.vt = VT_EMPTY;
    p2.vt = VT_I4; p2.lVal = 0;
    CHECK(PropVariantCompareEx(&p1, &p2, PVCU_DEFAULT, PVCF_DEFAULT) == -1);
    CHECK(PropVariantCompareEx(&p1, &p2, PVCU_DEFAULT, PVCF_TREATEMPTYASGREATERTHAN) == 1);

    /* CLSID including NULL puuid and string rhs */
    PROPVARIANT cnull = { 0 }, c1 = { 0 }, c2 = { 0 }, cstr = { 0 };
    cnull.vt = VT_CLSID; cnull.puuid = NULL;
    CHECK(InitPropVariantFromCLSID(&k_guid1, &c1) == S_OK);
    CHECK(InitPropVariantFromCLSID(&k_guid2, &c2) == S_OK);
    CHECK(InitPropVariantFromGUIDAsString(&k_guid1, &cstr) == S_OK);
    CHECK(PropVariantCompareEx(&cnull, &c1, PVCU_DEFAULT, PVCF_DEFAULT) == -1);
    CHECK(PropVariantCompareEx(&cnull, &c1, PVCU_DEFAULT, PVCF_TREATEMPTYASGREATERTHAN) == 1);
    CHECK(PropVariantCompareEx(&c1, &c1, PVCU_DEFAULT, PVCF_DEFAULT) == 0);
    CHECK(PropVariantCompareEx(&c1, &c2, PVCU_DEFAULT, PVCF_DEFAULT) == -1);
    CHECK(PropVariantCompareEx(&c2, &c1, PVCU_DEFAULT, PVCF_DEFAULT) == 1);
    CHECK(PropVariantCompareEx(&c1, &cstr, PVCU_DEFAULT, PVCF_DEFAULT) == 0);
    PropVariantClear(&c1); PropVariantClear(&c2); PropVariantClear(&cstr);

    /* Cross-type int vs string, R4 vs R8, string flags */
    PROPVARIANT pi = { 0 }, ps = { 0 };
    pi.vt = VT_I2; pi.iVal = 2;
    ps.vt = VT_LPWSTR; ps.pwszVal = L"02";
    CHECK(PropVariantCompareEx(&pi, &ps, PVCU_DEFAULT, PVCF_DEFAULT) == 0);
    CHECK(PropVariantCompareEx(&ps, &pi, PVCU_DEFAULT, PVCF_DEFAULT) == -1);

    PROPVARIANT r4 = { 0 }, r8 = { 0 };
    r4.vt = VT_R4; r4.fltVal = 0.0f;
    r8.vt = VT_R8; r8.dblVal = 0.0;
    CHECK(PropVariantCompareEx(&r4, &r8, PVCU_DEFAULT, PVCF_DEFAULT) == 0);

    PROPVARIANT sa = { 0 }, sb = { 0 };
    sa.vt = VT_LPWSTR; sa.pwszVal = L"Hello";
    sb.vt = VT_LPWSTR; sb.pwszVal = L"hello";
    CHECK(PropVariantCompareEx(&sa, &sb, PVCU_DEFAULT, PVCF_USESTRCMPI) == 0);
    CHECK(PropVariantCompareEx(&sa, &sb, PVCU_DEFAULT, PVCF_USESTRCMP) < 0);

    /* Byte vectors */
    BYTE bv1[2] = { 1, 2 }, bv2[1] = { 2 };
    PROPVARIANT pb1 = { 0 }, pb2 = { 0 };
    CHECK(InitPropVariantFromBuffer(bv1, 2, &pb1) == S_OK);
    CHECK(InitPropVariantFromBuffer(bv2, 1, &pb2) == S_OK);
    CHECK(PropVariantCompareEx(&pb1, &pb2, PVCU_DEFAULT, PVCF_DEFAULT) == -1);
    CHECK(PropVariantCompareEx(&pb2, &pb1, PVCU_DEFAULT, PVCF_DEFAULT) == 1);
    PropVariantClear(&pb1); PropVariantClear(&pb2);
}

static void test_property_keys(void)
{
    PROPERTYKEY pk = { 0 };
    CHECK(PSGetPropertyKeyFromName(NULL, &pk) == E_POINTER);
    CHECK(PSGetPropertyKeyFromName(L"System.AppUserModel.ID", NULL) == E_POINTER);
    CHECK(PSGetPropertyKeyFromName(L"System.NoSuch.Property", &pk) == TYPE_E_ELEMENTNOTFOUND);

    /* Case-insensitive lookup + reverse lookup */
    CHECK(PSGetPropertyKeyFromName(L"system.appusermodel.id", &pk) == S_OK);
    CHECK(IsEqualPropertyKey(pk, PKEY_AppUserModel_ID));
    WCHAR *name = NULL;
    CHECK(PSGetNameFromPropertyKey(&pk, &name) == S_OK && name && !wcscmp(name, L"System.AppUserModel.ID"));
    CoTaskMemFree(name);

    CHECK(PSGetPropertyKeyFromName(L"System.Devices.ContainerId", &pk) == S_OK);
    CHECK(IsEqualPropertyKey(pk, PKEY_Devices_ContainerId));

    CHECK(PSGetPropertyKeyFromName(L"System.Title", &pk) == S_OK);
    CHECK(IsEqualPropertyKey(pk, PKEY_Title));

    /* PSStringFromPropertyKey + PSPropertyKeyFromString */
    WCHAR str[PKEYSTR_MAX];
    CHECK(PSStringFromPropertyKey(&PKEY_AppUserModel_ID, NULL, PKEYSTR_MAX) == E_POINTER);
    CHECK(PSStringFromPropertyKey(&PKEY_AppUserModel_ID, str, 10) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && str[0] == 0);
    CHECK(PSStringFromPropertyKey(&PKEY_AppUserModel_ID, str, PKEYSTR_MAX) == S_OK);
    CHECK(!wcscmp(str, L"{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3} 5"));

    PROPERTYKEY parsed = { 0 };
    CHECK(PSPropertyKeyFromString(NULL, &parsed) == E_POINTER);
    CHECK(PSPropertyKeyFromString(L"not-a-guid 5", &parsed) == E_INVALIDARG);
    CHECK(PSPropertyKeyFromString(str, &parsed) == S_OK && IsEqualPropertyKey(parsed, PKEY_AppUserModel_ID));
    CHECK(PSPropertyKeyFromString(L"{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, 26", &parsed) == S_OK && parsed.pid == 26);
}

static void test_memory_store(void)
{
    CHECK(PSCreateMemoryPropertyStore(&IID_IPropertyStore, NULL) == E_POINTER);
    void *bad = (void *)0x1;
    CHECK(PSCreateMemoryPropertyStore(&IID_IStream, &bad) == E_NOINTERFACE && bad == NULL);

    IPropertyStore *ps = NULL;
    CHECK(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&ps) == S_OK && ps != NULL);

    DWORD count = 99;
    CHECK(IPropertyStore_GetCount(ps, NULL) == E_POINTER);
    CHECK(IPropertyStore_GetCount(ps, &count) == S_OK && count == 0);

    PROPERTYKEY outk = { 0 };
    CHECK(IPropertyStore_GetAt(ps, 0, &outk) == E_INVALIDARG);

    /* Absent key returns S_OK + VT_EMPTY */
    PROPVARIANT pv = { 0 };
    pv.vt = VT_I4; pv.lVal = 42;
    CHECK(IPropertyStore_GetValue(ps, &PKEY_AppUserModel_ID, &pv) == S_OK && pv.vt == VT_EMPTY);

    /* Store CLSID and string vector and read back */
    PROPVARIANT clsid_v = { 0 }, sv = { 0 };
    const WCHAR *tags[2] = { L"one", L"two" };
    CHECK(InitPropVariantFromCLSID(&k_guid1, &clsid_v) == S_OK);
    CHECK(InitPropVariantFromStringVector(tags, 2, &sv) == S_OK);
    CHECK(IPropertyStore_SetValue(ps, &PKEY_AppUserModel_ToastActivatorCLSID, &clsid_v) == S_OK);
    CHECK(IPropertyStore_SetValue(ps, &PKEY_Keywords, &sv) == S_OK);
    PropVariantClear(&clsid_v);
    PropVariantClear(&sv);

    CHECK(IPropertyStore_GetCount(ps, &count) == S_OK && count == 2);
    CHECK(IPropertyStore_GetAt(ps, 0, &outk) == S_OK && IsEqualPropertyKey(outk, PKEY_AppUserModel_ToastActivatorCLSID));
    CHECK(IPropertyStore_GetAt(ps, 1, &outk) == S_OK && IsEqualPropertyKey(outk, PKEY_Keywords));
    CHECK(IPropertyStore_GetAt(ps, 2, &outk) == E_INVALIDARG);

    CHECK(IPropertyStore_GetValue(ps, &PKEY_AppUserModel_ToastActivatorCLSID, &pv) == S_OK);
    CHECK(pv.vt == VT_CLSID && pv.puuid && IsEqualGUID(pv.puuid, &k_guid1));
    PropVariantClear(&pv);

    CHECK(IPropertyStore_GetValue(ps, &PKEY_Keywords, &pv) == S_OK);
    CHECK(pv.vt == (VT_VECTOR | VT_LPWSTR) && pv.calpwstr.cElems == 2 && !wcscmp(pv.calpwstr.pElems[1], L"two"));
    PropVariantClear(&pv);
    CHECK(IPropertyStore_Commit(ps) == S_OK);

    /* IPropertyStoreCache */
    IPropertyStoreCache *psc = NULL;
    CHECK(IPropertyStore_QueryInterface(ps, &IID_IPropertyStoreCache, (void **)&psc) == S_OK && psc != NULL);
    PSC_STATE st = PSC_DIRTY;
    CHECK(IPropertyStoreCache_GetState(psc, &PKEY_Title, &st) == TYPE_E_ELEMENTNOTFOUND && st == PSC_NORMAL);
    CHECK(IPropertyStoreCache_SetState(psc, &PKEY_Title, PSC_DIRTY) == TYPE_E_ELEMENTNOTFOUND);
    CHECK(IPropertyStoreCache_GetState(psc, &PKEY_Keywords, &st) == S_OK && st == PSC_NORMAL);
    CHECK(IPropertyStoreCache_SetState(psc, &PKEY_Keywords, PSC_DIRTY) == S_OK);
    CHECK(IPropertyStoreCache_GetValueAndState(psc, &PKEY_Keywords, &pv, &st) == S_OK && st == PSC_DIRTY && pv.vt == (VT_VECTOR | VT_LPWSTR));
    PropVariantClear(&pv);
    PROPVARIANT vt = { 0 };
    vt.vt = VT_UI4; vt.ulVal = 77;
    CHECK(IPropertyStoreCache_SetValueAndState(psc, &PKEY_Size, &vt, PSC_NOTINSOURCE) == S_OK);
    CHECK(IPropertyStoreCache_GetValueAndState(psc, &PKEY_Size, &pv, &st) == S_OK && st == PSC_NOTINSOURCE && pv.ulVal == 77);
    PropVariantClear(&pv);
    IPropertyStoreCache_Release(psc);

    /* INamedPropertyStore + COM identity */
    INamedPropertyStore *nps = NULL;
    CHECK(IPropertyStore_QueryInterface(ps, &IID_INamedPropertyStore, (void **)&nps) == S_OK && nps != NULL);
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(IPropertyStore_QueryInterface(ps, &IID_IUnknown, (void **)&u1) == S_OK);
    CHECK(INamedPropertyStore_QueryInterface(nps, &IID_IUnknown, (void **)&u2) == S_OK);
    CHECK(u1 == u2);
    IUnknown_Release(u1); IUnknown_Release(u2);

    PROPVARIANT nv = { 0 };
    nv.vt = VT_UI4; nv.ulVal = 999;
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"MyProp", &nv) == S_OK);
    CHECK(INamedPropertyStore_GetNameCount(nps, &count) == S_OK && count == 1);
    BSTR bname = NULL;
    CHECK(INamedPropertyStore_GetNameAt(nps, 0, &bname) == S_OK && bname && !wcscmp(bname, L"MyProp"));
    SysFreeString(bname);
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"myprop", &pv) == S_OK && pv.vt == VT_UI4 && pv.ulVal == 999);
    PropVariantClear(&pv);
    /* Removing via VT_EMPTY */
    PROPVARIANT emp = { 0 };
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"MYPROP", &emp) == S_OK);
    CHECK(INamedPropertyStore_GetNameCount(nps, &count) == S_OK && count == 0);
    INamedPropertyStore_Release(nps);
    IPropertyStore_Release(ps);

    /* DllGetClassObject + CoCreateInstance for CLSID_InMemoryPropertyStore (L1) */
    HMODULE mod = LoadLibraryA("propsys.dll");
    CHECK(mod != NULL);
    if (mod) {
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        gco_t gco = (gco_t)GetProcAddress(mod, "DllGetClassObject");
        CHECK(gco != NULL);
        IClassFactory *cf = NULL;
        CHECK(gco && gco(&CLSID_InMemoryPropertyStore, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
        if (cf) {
            IPropertyStore *ps2 = NULL;
            CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IPropertyStore, (void **)&ps2) == S_OK && ps2 != NULL);
            if (ps2) IPropertyStore_Release(ps2);
            IClassFactory_Release(cf);
        }
        FreeLibrary(mod);
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    {
        IPropertyStore *ps3 = NULL;
        CHECK(CoCreateInstance(&CLSID_InMemoryPropertyStore, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore, (void **)&ps3) == S_OK && ps3 != NULL);
        if (ps3) IPropertyStore_Release(ps3);
    }
    CoUninitialize();
}

/* M4 regression: COM Release() re-entering MemoryPropertyStore must not deadlock */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IPropertyStore *store;
    INamedPropertyStore *named;
    int reentered;
} ReentrantUnk;
static HRESULT WINAPI ru_qi(IUnknown *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { *o = u; u->lpVtbl->AddRef(u); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ru_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((ReentrantUnk *)u)->refs); }
static ULONG WINAPI ru_release(IUnknown *u)
{
    ReentrantUnk *r = (ReentrantUnk *)u;
    LONG n = InterlockedDecrement(&r->refs);
    if (n == 1) {
        /* Displaced from the store (only caller's ref remains): re-enter store under what used to hold lock_ */
        DWORD c = 99;
        if (r->store && IPropertyStore_GetCount(r->store, &c) == S_OK) r->reentered++;
        if (r->named && INamedPropertyStore_GetNameCount(r->named, &c) == S_OK) r->reentered++;
    }
    return (ULONG)n;
}
static const IUnknownVtbl reentrant_unk_vtbl = { ru_qi, ru_addref, ru_release };

static void test_review_regressions(void)
{
    /* H3 + Nit: overflow guard in PropVariantToStringVectorAlloc and NULL pElems in PropVariantToStringVector */
    {
        PROPVARIANT bad = { 0 };
        bad.vt = VT_VECTOR | VT_LPWSTR;
        bad.calpwstr.cElems = 2;
        bad.calpwstr.pElems = NULL;
        LPWSTR *arr = (LPWSTR *)1; ULONG cnt = 9;
        CHECK(pPropVariantToStringVectorAlloc(&bad, &arr, &cnt) == E_INVALIDARG && !arr && cnt == 0);
        LPWSTR out[2] = { NULL, NULL };
        CHECK(pPropVariantToStringVector(&bad, out, 2, &cnt) == E_INVALIDARG && cnt == 0);
        if (sizeof(void *) == 4) {
            WCHAR *dummy = L"x";
            bad.calpwstr.cElems = 0x40000001u;
            bad.calpwstr.pElems = &dummy;
            arr = (LPWSTR *)1; cnt = 9;
            CHECK(pPropVariantToStringVectorAlloc(&bad, &arr, &cnt) == E_OUTOFMEMORY && !arr && cnt == 0);
        }
    }

    /* L3: VariantCompare on unsupported types returns nonzero (-1), not 0 (equal) */
    {
        VARIANT v1, v2;
        VariantInit(&v1); VariantInit(&v2);
        v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)1;
        v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)2;
        CHECK(pVariantCompare(&v1, &v2) != 0);
    }

    /* M4: re-entrant Release() during SetValue / SetValueAndState / SetNamedValue */
    {
        IPropertyStore *ps = NULL;
        IPropertyStoreCache *psc = NULL;
        INamedPropertyStore *nps = NULL;
        CHECK(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&ps) == S_OK && ps);
        CHECK(IPropertyStore_QueryInterface(ps, &IID_IPropertyStoreCache, (void **)&psc) == S_OK && psc);
        CHECK(IPropertyStore_QueryInterface(ps, &IID_INamedPropertyStore, (void **)&nps) == S_OK && nps);

        ReentrantUnk obj = { &reentrant_unk_vtbl, 1, ps, nps, 0 };
        PROPVARIANT pv = { 0 }, emp = { 0 };
        pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)&obj;

        CHECK(IPropertyStore_SetValue(ps, &PKEY_Title, &pv) == S_OK && obj.refs == 2);
        CHECK(IPropertyStore_SetValue(ps, &PKEY_Title, &emp) == S_OK && obj.refs == 1 && obj.reentered == 2);

        obj.reentered = 0;
        CHECK(IPropertyStoreCache_SetValueAndState(psc, &PKEY_Title, &pv, PSC_DIRTY) == S_OK && obj.refs == 2);
        CHECK(IPropertyStoreCache_SetValueAndState(psc, &PKEY_Title, &emp, PSC_NORMAL) == S_OK && obj.refs == 1 && obj.reentered == 2);

        obj.reentered = 0;
        CHECK(INamedPropertyStore_SetNamedValue(nps, L"reent", &pv) == S_OK && obj.refs == 2);
        CHECK(INamedPropertyStore_SetNamedValue(nps, L"reent", &emp) == S_OK && obj.refs == 1 && obj.reentered == 2);

        INamedPropertyStore_Release(nps);
        IPropertyStoreCache_Release(psc);
        IPropertyStore_Release(ps);
    }
}

int main(void)
{
    hpropsys = LoadLibraryA("propsys.dll");
    CHECK(hpropsys != NULL);
    if (!hpropsys) return 1;
    pPropVariantGetElementCount = (void *)GetProcAddress(hpropsys, "PropVariantGetElementCount");
    pPropVariantToStringVectorAlloc = (void *)GetProcAddress(hpropsys, "PropVariantToStringVectorAlloc");
    pPropVariantToStringVector = (void *)GetProcAddress(hpropsys, "PropVariantToStringVector");
    pVariantCompare = (void *)GetProcAddress(hpropsys, "VariantCompare");
    CHECK(pPropVariantGetElementCount && pPropVariantToStringVectorAlloc && pPropVariantToStringVector && pVariantCompare);
    if (!pPropVariantGetElementCount || !pPropVariantToStringVectorAlloc || !pPropVariantToStringVector || !pVariantCompare) return 1;
    test_init_and_convert();
    test_compare();
    test_property_keys();
    test_memory_store();
    test_review_regressions();
    FreeLibrary(hpropsys);
    if (fail) { fprintf(stderr, "PROPSYS FAIL (%d)\n", fail); return 1; }
    printf("PROPSYS OK\n");
    return 0;
}
