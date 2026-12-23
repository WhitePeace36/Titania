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
#include <oleacc.h>
#include <uiautomation.h>
#include <interactioncontext.h>
#include <windows.system.h>
#include <strsafe.h>
#include <float.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#ifndef STATE_SYSTEM_NORMAL
#define STATE_SYSTEM_NORMAL 0
#endif

typedef enum {
    DQTAT_COM_NONE_T = 0,
    DQTAT_COM_ASTA_T = 1,
    DQTAT_COM_STA_T  = 2
} DQ_APT_T;

typedef enum {
    DQTYPE_THREAD_DEDICATED_T = 1,
    DQTYPE_THREAD_CURRENT_T   = 2
} DQ_TYPE_T;

typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQ_OPTIONS_T;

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
_Static_assert(sizeof(DQ_OPTIONS_T) == 12, "DispatcherQueueOptions size");
_Static_assert(sizeof(POINTER_INFO) == (sizeof(void *) == 8 ? 96 : 88), "POINTER_INFO size");
_Static_assert(sizeof(INTERACTION_CONTEXT_OUTPUT) == 80, "INTERACTION_CONTEXT_OUTPUT size");
_Static_assert(sizeof(INTERACTION_CONTEXT_CONFIGURATION) == 8, "INTERACTION_CONTEXT_CONFIGURATION size");
_Static_assert(sizeof(CROSS_SLIDE_PARAMETER) == 8, "CROSS_SLIDE_PARAMETER size");
_Static_assert(sizeof(struct UiaPropertyCondition) == (sizeof(void *) == 8 ? 40 : 32), "UiaPropertyCondition size");
_Static_assert(sizeof(struct UiaPropertyChangedEventArgs) == (sizeof(void *) == 8 ? 64 : 48), "UiaPropertyChangedEventArgs size");
_Static_assert(sizeof(struct UiaAsyncContentLoadedEventArgs) == 24, "UiaAsyncContentLoadedEventArgs size");
_Static_assert(sizeof(struct UiaChangeInfo) == (sizeof(void *) == 8 ? 56 : 40), "UiaChangeInfo size");
_Static_assert(sizeof(struct UiaCacheRequest) == (sizeof(void *) == 8 ? 48 : 28), "UiaCacheRequest size");
_Static_assert(sizeof(struct UiaFindParams) == (sizeof(void *) == 8 ? 24 : 16), "UiaFindParams size");

static int check_pe_eat_has(HMODULE mod, const char *name)
{
    if (!mod) return 0;
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress || !dir->Size) return 0;
    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(base + dir->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + exp->AddressOfNames);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *s = (const char *)(base + names[i]);
        if (!strcmp(s, name)) return 1;
    }
    return 0;
}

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
    CHECK(PropVariantCompareEx(&sa, &sb, PVCU_DEFAULT, PVCF_USESTRCMP) == 1);   /* locale order, "h" before "H" (Windows 11, propsys:263) */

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
    CHECK(PSGetPropertyKeyFromName(NULL, &pk) == CO_E_NOTINITIALIZED);   /* Windows 11, propsys:278 */
    CHECK(PSGetPropertyKeyFromName(L"System.AppUserModel.ID", NULL) == E_POINTER);
    CHECK(PSGetPropertyKeyFromName(L"System.Title", &pk) == CO_E_NOTINITIALIZED);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(PSGetPropertyKeyFromName(L"System.NoSuch.Property", &pk) == TYPE_E_ELEMENTNOTFOUND);

    /* Case-sensitive lookup (Win11: a wrong case is not found) + reverse lookup */
    CHECK(PSGetPropertyKeyFromName(L"system.appusermodel.id", &pk) == TYPE_E_ELEMENTNOTFOUND);
    CHECK(PSGetPropertyKeyFromName(L"System.AppUserModel.ID", &pk) == S_OK);
    CHECK(IsEqualPropertyKey(pk, PKEY_AppUserModel_ID));
    WCHAR *name = NULL;
    CHECK(PSGetNameFromPropertyKey(&pk, &name) == S_OK && name && !wcscmp(name, L"System.AppUserModel.ID"));
    CoTaskMemFree(name);

    CHECK(PSGetPropertyKeyFromName(L"System.Devices.ContainerId", &pk) == S_OK);
    CHECK(IsEqualPropertyKey(pk, PKEY_Devices_ContainerId));

    CHECK(PSGetPropertyKeyFromName(L"System.Title", &pk) == S_OK);
    CHECK(IsEqualPropertyKey(pk, PKEY_Title));
    CoUninitialize();

    /* PSStringFromPropertyKey + PSPropertyKeyFromString */
    WCHAR str[PKEYSTR_MAX];
    CHECK(PSStringFromPropertyKey(&PKEY_AppUserModel_ID, NULL, PKEYSTR_MAX) == E_POINTER);
    str[0] = L'X';
    CHECK(PSStringFromPropertyKey(&PKEY_AppUserModel_ID, str, 10) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && str[0] == L'X');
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

    /* Windows/Wine propsys.c:1024-1027: VariantCompare on unsupported types returns 0 */
    {
        VARIANT v1, v2;
        VariantInit(&v1); VariantInit(&v2);
        v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)1;
        v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)2;
        CHECK(pVariantCompare(&v1, &v2) == 0);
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

/* ---- Topic 408: remaining propsys exports & PropertySystem / PropertyDescription COM */

static const GUID k_CLSID_PropertySystem = { 0xB8967F85, 0x58AE, 0x4F46, { 0x9F, 0xB2, 0x5D, 0x79, 0x04, 0x79, 0x8F, 0x4B } };
static const GUID k_IID_IPropertyDescription2 = { 0x57D2EDED, 0x5062, 0x400E, { 0xB1, 0x07, 0x5D, 0xAE, 0x79, 0xFE, 0x57, 0xA6 } };

static void test_propsys_topic408(void)
{
    static const char *const required_exports[] = {
        "InitVariantFromBuffer", "InitVariantFromFileTime",
        "PSCreatePropertyStoreFromObject", "PSCreatePropertyStoreFromPropertySetStorage",
        "PSGetPropertySystem", "PSGetPropertyDescription",
        "PSGetPropertyDescriptionByName", "PSGetPropertyDescriptionListFromString",
        "PSRegisterPropertySchema", "PSUnregisterPropertySchema", "PSRefreshPropertySchema",
        "PropVariantChangeType", "PropVariantToBSTR", "PropVariantToUInt32Vector",
        "PropVariantToVariant", "VariantToGUID", "VariantToPropVariant",
        "VariantToString", "VariantToStringWithDefault"
    };
    for (size_t i = 0; i < sizeof required_exports / sizeof required_exports[0]; i++) {
        CHECK(check_pe_eat_has(hpropsys, required_exports[i]));
        CHECK(GetProcAddress(hpropsys, required_exports[i]) != NULL);
    }

    HRESULT (WINAPI *pInitVarBuf)(const void *, UINT, VARIANT *) = (void *)GetProcAddress(hpropsys, "InitVariantFromBuffer");
    HRESULT (WINAPI *pInitVarFT)(const FILETIME *, VARIANT *) = (void *)GetProcAddress(hpropsys, "InitVariantFromFileTime");
    HRESULT (WINAPI *pPVToBSTR)(REFPROPVARIANT, BSTR *) = (void *)GetProcAddress(hpropsys, "PropVariantToBSTR");
    HRESULT (WINAPI *pPVToU32Vec)(REFPROPVARIANT, ULONG *, ULONG, ULONG *) = (void *)GetProcAddress(hpropsys, "PropVariantToUInt32Vector");
    HRESULT (WINAPI *pPVToVar)(const PROPVARIANT *, VARIANT *) = (void *)GetProcAddress(hpropsys, "PropVariantToVariant");
    HRESULT (WINAPI *pVarToPV)(const VARIANT *, PROPVARIANT *) = (void *)GetProcAddress(hpropsys, "VariantToPropVariant");
    HRESULT (WINAPI *pPVChangeType)(PROPVARIANT *, REFPROPVARIANT, PROPVAR_CHANGE_FLAGS, VARTYPE) = (void *)GetProcAddress(hpropsys, "PropVariantChangeType");
    HRESULT (WINAPI *pVarToGUID)(REFVARIANT, GUID *) = (void *)GetProcAddress(hpropsys, "VariantToGUID");
    HRESULT (WINAPI *pVarToStr)(REFVARIANT, PWSTR, UINT) = (void *)GetProcAddress(hpropsys, "VariantToString");
    PCWSTR (WINAPI *pVarToStrDef)(REFVARIANT, PCWSTR) = (void *)GetProcAddress(hpropsys, "VariantToStringWithDefault");
    HRESULT (WINAPI *pCreateFromObj)(IUnknown *, DWORD, REFIID, void **) = (void *)GetProcAddress(hpropsys, "PSCreatePropertyStoreFromObject");
    HRESULT (WINAPI *pCreateFromPss)(IPropertySetStorage *, DWORD, REFIID, void **) = (void *)GetProcAddress(hpropsys, "PSCreatePropertyStoreFromPropertySetStorage");
    HRESULT (WINAPI *pGetPropSys)(REFIID, void **) = (void *)GetProcAddress(hpropsys, "PSGetPropertySystem");
    HRESULT (WINAPI *pGetPropDesc)(REFPROPERTYKEY, REFIID, void **) = (void *)GetProcAddress(hpropsys, "PSGetPropertyDescription");
    HRESULT (WINAPI *pGetPropDescByName)(LPCWSTR, REFIID, void **) = (void *)GetProcAddress(hpropsys, "PSGetPropertyDescriptionByName");
    HRESULT (WINAPI *pGetPropDescList)(LPCWSTR, REFIID, void **) = (void *)GetProcAddress(hpropsys, "PSGetPropertyDescriptionListFromString");
    HRESULT (WINAPI *pRegSchema)(LPCWSTR) = (void *)GetProcAddress(hpropsys, "PSRegisterPropertySchema");
    HRESULT (WINAPI *pUnregSchema)(LPCWSTR) = (void *)GetProcAddress(hpropsys, "PSUnregisterPropertySchema");
    HRESULT (WINAPI *pRefreshSchema)(void) = (void *)GetProcAddress(hpropsys, "PSRefreshPropertySchema");

    /* InitVariantFromBuffer + VariantToGUID */
    VARIANT v;
    VariantInit(&v);
    CHECK(pInitVarBuf(&k_guid1, sizeof k_guid1, NULL) == E_POINTER);
    CHECK(pInitVarBuf(NULL, 4, &v) == E_INVALIDARG && v.vt == VT_EMPTY);
    CHECK(pInitVarBuf(NULL, 0, &v) == S_OK && v.vt == (VT_ARRAY | VT_UI1));
    CHECK(VariantClear(&v) == S_OK);
    CHECK(pInitVarBuf(&k_guid1, sizeof k_guid1, &v) == S_OK && v.vt == (VT_ARRAY | VT_UI1));
    GUID g = { 0 };
    CHECK(pVarToGUID(&v, &g) == S_OK && IsEqualGUID(&g, &k_guid1));
    CHECK(VariantClear(&v) == S_OK);

    /* InitVariantFromFileTime */
    SYSTEMTIME st = { 2025, 3, 0, 15, 14, 30, 0, 0 };
    FILETIME ft = { 0 };
    CHECK(SystemTimeToFileTime(&st, &ft));
    CHECK(pInitVarFT(&ft, NULL) == E_POINTER);
    CHECK(pInitVarFT(NULL, &v) == E_INVALIDARG && v.vt == VT_EMPTY);
    CHECK(pInitVarFT(&ft, &v) == S_OK && v.vt == VT_DATE);
    SYSTEMTIME st2 = { 0 };
    CHECK(VariantTimeToSystemTime(v.dblVal, &st2) && st2.wYear == 2025 && st2.wMonth == 3 && st2.wDay == 15 && st2.wHour == 14 && st2.wMinute == 30);
    CHECK(VariantClear(&v) == S_OK);

    /* PropVariantToBSTR */
    PROPVARIANT pv = { 0 };
    BSTR b = NULL;
    CHECK(pPVToBSTR(&pv, NULL) == E_POINTER);
    CHECK(pPVToBSTR(&pv, &b) == S_OK && b && b[0] == 0);
    SysFreeString(b); b = NULL;
    const WCHAR *tags[2] = { L"foo", L"bar" };
    CHECK(InitPropVariantFromStringVector(tags, 2, &pv) == S_OK);
    CHECK(pPVToBSTR(&pv, &b) == S_OK && b && !wcscmp(b, L"foo; bar"));
    SysFreeString(b); b = NULL;
    PropVariantClear(&pv);

    /* PropVariantToUInt32Vector */
    ULONG src_u32[3] = { 10, 20, 30 };
    PROPVARIANT pvu = { 0 };
    pvu.vt = VT_VECTOR | VT_UI4;
    pvu.caul.cElems = 3;
    pvu.caul.pElems = src_u32;
    ULONG out_u32[4] = { 0 };
    ULONG got = 99;
    CHECK(pPVToU32Vec(&pvu, out_u32, 4, NULL) == E_POINTER);
    CHECK(pPVToU32Vec(&pvu, out_u32, 2, &got) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && got == 0);
    CHECK(pPVToU32Vec(&pvu, out_u32, 4, &got) == S_OK && got == 3 && out_u32[0] == 10 && out_u32[1] == 20 && out_u32[2] == 30);
    PROPVARIANT empty_pv = { 0 };
    CHECK(pPVToU32Vec(&empty_pv, out_u32, 4, &got) == E_INVALIDARG && got == 0);

    /* PropVariantToVariant + VariantToPropVariant round-trips */
    CHECK(pPVToVar(&pvu, &v) == S_OK && v.vt == (VT_ARRAY | VT_UI4));
    PROPVARIANT pv_back = { 0 };
    CHECK(pVarToPV(&v, &pv_back) == S_OK && pv_back.vt == (VT_VECTOR | VT_UI4) && pv_back.caul.cElems == 3 && pv_back.caul.pElems[2] == 30);
    PropVariantClear(&pv_back);
    /* Also test PropVariantToUInt32Vector on VT_ARRAY|VT_UI4 */
    PROPVARIANT pv_arr = { 0 };
    pv_arr.vt = VT_ARRAY | VT_UI4;
    pv_arr.parray = v.parray;
    memset(out_u32, 0, sizeof out_u32);
    CHECK(pPVToU32Vec(&pv_arr, out_u32, 4, &got) == S_OK && got == 3 && out_u32[1] == 20);
    VariantClear(&v);

    /* VariantToString & VariantToStringWithDefault & VariantToGUID */
    CHECK(InitVariantFromGUIDAsString(&k_guid2, &v) == S_OK);
    memset(&g, 0, sizeof g);
    CHECK(pVarToGUID(&v, &g) == S_OK && IsEqualGUID(&g, &k_guid2));
    CHECK(!wcscmp(pVarToStrDef(&v, L"fallback"), L"{11223344-5566-7788-99AA-BBCCDDEEFF02}"));
    WCHAR sbuf[64];
    CHECK(pVarToStr(&v, sbuf, 64) == S_OK && !wcscmp(sbuf, L"{11223344-5566-7788-99AA-BBCCDDEEFF02}"));
    CHECK(pVarToStr(&v, sbuf, 5) == STRSAFE_E_INSUFFICIENT_BUFFER && !wcscmp(sbuf, L"{112"));
    VariantClear(&v);
    v.vt = VT_I4; v.lVal = -77;
    CHECK(!wcscmp(pVarToStrDef(&v, L"fallback"), L"fallback"));
    CHECK(pVarToStr(&v, sbuf, 64) == S_OK && !wcscmp(sbuf, L"-77"));

    /* PropVariantChangeType (including L1 aliased dest == src) */
    PROPVARIANT src_i4 = { 0 }, dst_pv = { 0 };
    src_i4.vt = VT_I4; src_i4.lVal = 42;
    CHECK(pPVChangeType(&dst_pv, &src_i4, 0, VT_LPWSTR) == S_OK && dst_pv.vt == VT_LPWSTR && !wcscmp(dst_pv.pwszVal, L"42"));
    CHECK(pPVChangeType(&dst_pv, &dst_pv, 0, VT_BSTR) == S_OK && dst_pv.vt == VT_BSTR && !wcscmp(dst_pv.bstrVal, L"42"));
    PropVariantClear(&dst_pv);
    CHECK(pPVChangeType(&dst_pv, &src_i4, 0, VT_UI8) == S_OK && dst_pv.vt == VT_UI8 && dst_pv.uhVal.QuadPart == 42);
    PropVariantClear(&dst_pv);
    src_i4.lVal = 70000;
    CHECK(pPVChangeType(&dst_pv, &src_i4, 0, VT_UI2) == HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));

    /* H4: reject VT_ARRAY|VT_BYREF, VT_ARRAY|VT_VECTOR, and mismatched SafeArray elem sizes */
    {
        SAFEARRAY *sa_u1 = SafeArrayCreateVector(VT_UI1, 0, 16);
        CHECK(sa_u1 != NULL);
        if (sa_u1) {
            PROPVARIANT bad_byref = { 0 }, bad_vec = { 0 };
            VARIANT vout;
            VariantInit(&vout);
            bad_byref.vt = VT_ARRAY | VT_BYREF | VT_UI1;
            bad_byref.parray = (SAFEARRAY *)&sa_u1;
            CHECK(pPVToVar(&bad_byref, &vout) == E_INVALIDARG && vout.vt == VT_EMPTY);
            bad_vec.vt = VT_ARRAY | VT_VECTOR | VT_UI1;
            bad_vec.caub.cElems = 4;
            CHECK(pPVToVar(&bad_vec, &vout) == E_INVALIDARG && vout.vt == VT_EMPTY);

            /* Mismatched elem size: VT_ARRAY|VT_I8 wrapping 1-byte SafeArray */
            VARIANT vmismatch;
            VariantInit(&vmismatch);
            vmismatch.vt = VT_ARRAY | VT_I8;
            vmismatch.parray = sa_u1;
            PROPVARIANT pv_out = { 0 };
            CHECK(pVarToPV(&vmismatch, &pv_out) == E_INVALIDARG && pv_out.vt == VT_EMPTY);

            /* Mismatched elem size in PropVariantToUInt32Vector */
            PROPVARIANT pv_u4_bad = { 0 };
            pv_u4_bad.vt = VT_ARRAY | VT_UI4;
            pv_u4_bad.parray = sa_u1;
            ULONG tmp_u4[4] = { 0 }, got_u4 = 9;
            CHECK(pPVToU32Vec(&pv_u4_bad, tmp_u4, 4, &got_u4) == E_INVALIDARG && got_u4 == 0);

            SafeArrayDestroy(sa_u1);
        }
        /* Mismatched elem size in VariantToGUID: VT_ARRAY|VT_UI1 wrapping 4-byte SafeArray */
        SAFEARRAY *sa_u4 = SafeArrayCreateVector(VT_UI4, 0, 16);
        CHECK(sa_u4 != NULL);
        if (sa_u4) {
            VARIANT vguid_bad;
            VariantInit(&vguid_bad);
            vguid_bad.vt = VT_ARRAY | VT_UI1;
            vguid_bad.parray = sa_u4;
            GUID gout = { 0 };
            CHECK(pVarToGUID(&vguid_bad, &gout) == E_INVALIDARG);
            SafeArrayDestroy(sa_u4);
        }
    }

    /* M4: VariantToPropVariant(VT_ARRAY|VT_BSTR) -> VT_VECTOR|VT_LPWSTR compatible with string vector helpers */
    {
        SAFEARRAY *sa_bstr = SafeArrayCreateVector(VT_BSTR, 0, 2);
        CHECK(sa_bstr != NULL);
        if (sa_bstr) {
            BSTR *elems = NULL;
            CHECK(SafeArrayAccessData(sa_bstr, (void **)&elems) == S_OK);
            elems[0] = SysAllocString(L"first");
            elems[1] = SysAllocString(L"second");
            SafeArrayUnaccessData(sa_bstr);
            VARIANT vb;
            VariantInit(&vb);
            vb.vt = VT_ARRAY | VT_BSTR;
            vb.parray = sa_bstr;
            PROPVARIANT pv_str = { 0 };
            CHECK(pVarToPV(&vb, &pv_str) == S_OK && pv_str.vt == (VT_VECTOR | VT_LPWSTR) && pv_str.calpwstr.cElems == 2);
            WCHAR *e1 = NULL;
            CHECK(PropVariantGetStringElem(&pv_str, 1, &e1) == S_OK && e1 && !wcscmp(e1, L"second"));
            CoTaskMemFree(e1);
            PropVariantClear(&pv_str);
            VariantClear(&vb);
        }
    }

    /* PSCreatePropertyStoreFromObject (memory store + real IPropertySetStorage) */
    IPropertyStore *mem = NULL, *from_obj = NULL;
    CHECK(PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&mem) == S_OK && mem);
    CHECK(pCreateFromObj((IUnknown *)mem, STGM_READWRITE, &IID_IPropertyStore, NULL) == E_POINTER);
    CHECK(pCreateFromObj(NULL, STGM_READWRITE, &IID_IPropertyStore, (void **)&from_obj) == E_POINTER);
    CHECK(pCreateFromObj((IUnknown *)mem, STGM_READWRITE, &IID_IPropertyStore, (void **)&from_obj) == S_OK && from_obj == mem);
    IPropertyStore_Release(from_obj);
    IPropertyStore_Release(mem);

    /* Wrap real IPropertySetStorage on an in-memory compound file */
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb) {
        if (StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg) {
            IPropertyStore *pss_store = NULL;
            CHECK(pCreateFromObj((IUnknown *)stg, STGM_READWRITE, &IID_IPropertyStore, (void **)&pss_store) == S_OK && pss_store);
            if (pss_store) {
                PROPVARIANT tv = { 0 }, outv = { 0 };
                tv.vt = VT_LPWSTR; tv.pwszVal = L"CompoundTitle";
                CHECK(IPropertyStore_SetValue(pss_store, &PKEY_Title, &tv) == S_OK);
                CHECK(IPropertyStore_GetValue(pss_store, &PKEY_Title, &outv) == S_OK && outv.vt == VT_LPWSTR && !wcscmp(outv.pwszVal, L"CompoundTitle"));
                PropVariantClear(&outv);
                DWORD cnt = 0;
                CHECK(IPropertyStore_GetCount(pss_store, &cnt) == S_OK && cnt == 1);
                IPropertyStore_Release(pss_store);
            }
            /* M3: PSCreatePropertyStoreFromObject(stg, ..., IID_IUnknown) wraps in PropSetStoreAdapter */
            {
                IUnknown *unk_store = NULL;
                CHECK(pCreateFromObj((IUnknown *)stg, STGM_READWRITE, &IID_IUnknown, (void **)&unk_store) == S_OK && unk_store);
                if (unk_store) {
                    IPropertyStore *qi_ps = NULL;
                    CHECK(IUnknown_QueryInterface(unk_store, &IID_IPropertyStore, (void **)&qi_ps) == S_OK && qi_ps);
                    if (qi_ps) IPropertyStore_Release(qi_ps);
                    IUnknown_Release(unk_store);
                }
            }
            IPropertySetStorage *pss = NULL;
            if (IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss) == S_OK && pss) {
                IPropertyStore *ro_store = NULL;
                CHECK(pCreateFromPss(pss, STGM_READ, &IID_IPropertyStore, (void **)&ro_store) == S_OK && ro_store);
                if (ro_store) {
                    PROPVARIANT tv = { 0 };
                    tv.vt = VT_LPWSTR; tv.pwszVal = L"Denied";
                    CHECK(IPropertyStore_SetValue(ro_store, &PKEY_Title, &tv) == STG_E_ACCESSDENIED);
                    IPropertyStore_Release(ro_store);
                }
                IPropertySetStorage_Release(pss);
            }
            IStorage_Release(stg);
        }
        ILockBytes_Release(lb);
    }

    /* PSGetPropertySystem / PSGetPropertyDescription / ByName / ListFromString / Schema */
    IPropertySystem *sys = NULL;
    CHECK(pGetPropSys(&IID_IPropertySystem, NULL) == E_POINTER);
    CHECK(pGetPropSys(&IID_IPropertySystem, (void **)&sys) == CO_E_NOTINITIALIZED);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(pGetPropSys(&IID_IPropertySystem, (void **)&sys) == S_OK && sys);
    if (sys) {
        IPropertyDescription *pd = NULL;
        CHECK(IPropertySystem_GetPropertyDescription(sys, &PKEY_Title, &IID_IPropertyDescription, (void **)&pd) == S_OK && pd);
        if (pd) {
            PROPERTYKEY k = { 0 };
            LPWSTR cname = NULL, dname = NULL, fmt = NULL;
            VARTYPE vt = VT_EMPTY;
            CHECK(IPropertyDescription_GetPropertyKey(pd, &k) == S_OK && IsEqualPropertyKey(k, PKEY_Title));
            CHECK(IPropertyDescription_GetCanonicalName(pd, &cname) == S_OK && cname && !wcscmp(cname, L"System.Title"));
            CHECK(IPropertyDescription_GetDisplayName(pd, &dname) == S_OK && dname && !wcscmp(dname, L"Title"));
            CHECK(IPropertyDescription_GetPropertyType(pd, &vt) == S_OK && vt == VT_LPWSTR);
            CoTaskMemFree(cname); CoTaskMemFree(dname);
            PROPVARIANT cv = { 0 };
            cv.vt = VT_I4; cv.lVal = 99;
            CHECK(IPropertyDescription_IsValueCanonical(pd, &cv) == S_FALSE);
            CHECK(IPropertyDescription_CoerceToCanonicalValue(pd, &cv) == S_OK && cv.vt == VT_LPWSTR && !wcscmp(cv.pwszVal, L"99"));
            CHECK(IPropertyDescription_IsValueCanonical(pd, &cv) == S_OK);
            CHECK(IPropertyDescription_FormatForDisplay(pd, &cv, PDFF_DEFAULT, &fmt) == S_OK && fmt && !wcscmp(fmt, L"99"));
            CoTaskMemFree(fmt);
            PropVariantClear(&cv);
            IUnknown *pd2 = NULL;
            CHECK(IPropertyDescription_QueryInterface(pd, &k_IID_IPropertyDescription2, (void **)&pd2) == S_OK && pd2);
            if (pd2) IUnknown_Release(pd2);
            IPropertyDescription_Release(pd);
        }
        IPropertyDescription *pd_by_name = NULL;
        CHECK(pGetPropDescByName(L"system.size", &IID_IPropertyDescription, (void **)&pd_by_name) == S_OK && pd_by_name);
        if (pd_by_name) {
            VARTYPE vt = VT_EMPTY;
            CHECK(IPropertyDescription_GetPropertyType(pd_by_name, &vt) == S_OK && vt == VT_UI8);
            IPropertyDescription_Release(pd_by_name);
        }
        CHECK(pGetPropDesc(&PKEY_AppUserModel_ID, &IID_IPropertyDescription, (void **)&pd) == S_OK && pd);
        if (pd) IPropertyDescription_Release(pd);
        CHECK(pGetPropDescByName(L"System.NoSuchProp", &IID_IPropertyDescription, (void **)&pd) == TYPE_E_ELEMENTNOTFOUND);

        IPropertyDescriptionList *pdl = NULL;
        CHECK(pGetPropDescList(L"prop:System.Title;*System.Author;-System.Size", &IID_IPropertyDescriptionList, (void **)&pdl) == S_OK && pdl);
        if (pdl) {
            UINT cnt = 0;
            CHECK(IPropertyDescriptionList_GetCount(pdl, &cnt) == S_OK && cnt == 3);
            IPropertyDescription *e0 = NULL, *e2 = NULL;
            CHECK(IPropertyDescriptionList_GetAt(pdl, 0, &IID_IPropertyDescription, (void **)&e0) == S_OK && e0);
            CHECK(IPropertyDescriptionList_GetAt(pdl, 2, &IID_IPropertyDescription, (void **)&e2) == S_OK && e2);
            CHECK(IPropertyDescriptionList_GetAt(pdl, 3, &IID_IPropertyDescription, (void **)&e0) == E_INVALIDARG);
            if (e0) {
                PROPERTYKEY k = { 0 };
                CHECK(IPropertyDescription_GetPropertyKey(e0, &k) == S_OK && IsEqualPropertyKey(k, PKEY_Title));
                IPropertyDescription_Release(e0);
            }
            if (e2) {
                PROPERTYKEY k = { 0 };
                CHECK(IPropertyDescription_GetPropertyKey(e2, &k) == S_OK && IsEqualPropertyKey(k, PKEY_Size));
                IPropertyDescription_Release(e2);
            }
            IPropertyDescriptionList_Release(pdl);
        }
        CHECK(pGetPropDescList(L"prop:System.DoesNotExist", &IID_IPropertyDescriptionList, (void **)&pdl) == TYPE_E_ELEMENTNOTFOUND);
        CHECK(pGetPropDescList(L"prop:", &IID_IPropertyDescriptionList, (void **)&pdl) == S_OK && pdl);
        if (pdl) {
            UINT cnt = 99;
            CHECK(IPropertyDescriptionList_GetCount(pdl, &cnt) == S_OK && cnt == 0);
            IPropertyDescriptionList_Release(pdl);
        }

        /* EnumeratePropertyDescriptions */
        IPropertyDescriptionList *all = NULL;
        CHECK(IPropertySystem_EnumeratePropertyDescriptions(sys, PDEF_ALL, &IID_IPropertyDescriptionList, (void **)&all) == S_OK && all);
        if (all) {
            UINT cnt = 0;
            CHECK(IPropertyDescriptionList_GetCount(all, &cnt) == S_OK && cnt >= 30);
            IPropertyDescriptionList_Release(all);
        }

        IPropertySystem_Release(sys);
    }

    /* CoCreateInstance(CLSID_PropertySystem) */
    {
        IPropertySystem *sys2 = NULL;
        CHECK(CoCreateInstance(&k_CLSID_PropertySystem, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertySystem, (void **)&sys2) == S_OK && sys2);
        if (sys2) IPropertySystem_Release(sys2);
    }

    /* Schema registration APIs */
    CHECK(pRegSchema(NULL) == E_INVALIDARG);
    CHECK(pRegSchema(L"") == E_INVALIDARG);
    CHECK(pRegSchema(L"C:\\test.propdesc") == S_OK);
    CHECK(pUnregSchema(NULL) == E_INVALIDARG);
    CHECK(pUnregSchema(L"C:\\test.propdesc") == S_OK);
    CoUninitialize();
    CHECK(pRegSchema(NULL) == CO_E_NOTINITIALIZED);
    CHECK(pUnregSchema(NULL) == CO_E_NOTINITIALIZED);
    CHECK(pRefreshSchema() == CO_E_NOTINITIALIZED);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(pRefreshSchema() == S_OK);
    CoUninitialize();
}

/* ---- Topic 408: oleacc.dll tests */

typedef struct {
    const IAccessibleVtbl *lpVtbl;
    LONG refs;
    int hit_called;
} MockAccessible;

static HRESULT WINAPI ma_qi(IAccessible *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IAccessible)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ma_addref(IAccessible *self) { return (ULONG)InterlockedIncrement(&((MockAccessible *)self)->refs); }
static ULONG WINAPI ma_release(IAccessible *self) { return (ULONG)InterlockedDecrement(&((MockAccessible *)self)->refs); }
static HRESULT WINAPI ma_gtic(IAccessible *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI ma_gti(IAccessible *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ma_gion(IAccessible *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ma_inv(IAccessible *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI ma_parent(IAccessible *s, IDispatch **p) { (void)s; *p = NULL; return S_FALSE; }
static HRESULT WINAPI ma_ccnt(IAccessible *s, LONG *c) { (void)s; *c = 1; return S_OK; }
static HRESULT WINAPI ma_child(IAccessible *s, VARIANT id, IDispatch **c)
{
    (void)s;
    *c = NULL;
    if (id.vt == VT_I4 && id.lVal == 1) return S_FALSE; /* simple element child */
    return E_INVALIDARG;
}
static HRESULT WINAPI ma_name(IAccessible *s, VARIANT id, BSTR *n) { (void)s; (void)id; *n = SysAllocString(L"MockAcc"); return S_OK; }
static HRESULT WINAPI ma_val(IAccessible *s, VARIANT id, BSTR *v) { (void)s; (void)id; *v = NULL; return S_FALSE; }
static HRESULT WINAPI ma_desc(IAccessible *s, VARIANT id, BSTR *v) { (void)s; (void)id; *v = NULL; return S_FALSE; }
static HRESULT WINAPI ma_role(IAccessible *s, VARIANT id, VARIANT *v) { (void)s; (void)id; v->vt = VT_I4; v->lVal = ROLE_SYSTEM_PUSHBUTTON; return S_OK; }
static HRESULT WINAPI ma_state(IAccessible *s, VARIANT id, VARIANT *v) { (void)s; (void)id; v->vt = VT_I4; v->lVal = STATE_SYSTEM_FOCUSABLE; return S_OK; }
static HRESULT WINAPI ma_help(IAccessible *s, VARIANT id, BSTR *v) { (void)s; (void)id; *v = NULL; return S_FALSE; }
static HRESULT WINAPI ma_htopic(IAccessible *s, BSTR *f, VARIANT id, LONG *t) { (void)s; (void)id; if (f) *f = NULL; if (t) *t = 0; return S_FALSE; }
static HRESULT WINAPI ma_kbd(IAccessible *s, VARIANT id, BSTR *v) { (void)s; (void)id; *v = NULL; return S_FALSE; }
static HRESULT WINAPI ma_focus(IAccessible *s, VARIANT *v) { (void)s; v->vt = VT_EMPTY; return S_FALSE; }
static HRESULT WINAPI ma_sel(IAccessible *s, VARIANT *v) { (void)s; v->vt = VT_EMPTY; return S_FALSE; }
static HRESULT WINAPI ma_defact(IAccessible *s, VARIANT id, BSTR *v) { (void)s; (void)id; *v = NULL; return S_FALSE; }
static HRESULT WINAPI ma_select(IAccessible *s, LONG f, VARIANT id) { (void)s; (void)f; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI ma_loc(IAccessible *s, LONG *x, LONG *y, LONG *w, LONG *h, VARIANT id) { (void)s; (void)id; *x = 10; *y = 20; *w = 100; *h = 50; return S_OK; }
static HRESULT WINAPI ma_nav(IAccessible *s, LONG d, VARIANT st, VARIANT *en) { (void)s; (void)d; (void)st; en->vt = VT_EMPTY; return S_FALSE; }
static HRESULT WINAPI ma_hit(IAccessible *s, LONG x, LONG y, VARIANT *v)
{
    (void)x; (void)y;
    ((MockAccessible *)s)->hit_called++;
    v->vt = VT_I4;
    v->lVal = CHILDID_SELF;
    return S_OK;
}
static HRESULT WINAPI ma_doact(IAccessible *s, VARIANT id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI ma_putname(IAccessible *s, VARIANT id, BSTR n) { (void)s; (void)id; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ma_putval(IAccessible *s, VARIANT id, BSTR n) { (void)s; (void)id; (void)n; return E_NOTIMPL; }

static const IAccessibleVtbl k_mock_acc_vtbl = {
    ma_qi, ma_addref, ma_release,
    ma_gtic, ma_gti, ma_gion, ma_inv,
    ma_parent, ma_ccnt, ma_child, ma_name, ma_val, ma_desc, ma_role, ma_state,
    ma_help, ma_htopic, ma_kbd, ma_focus, ma_sel, ma_defact, ma_select,
    ma_loc, ma_nav, ma_hit, ma_doact, ma_putname, ma_putval
};

static MockAccessible g_wm_acc = { &k_mock_acc_vtbl, 1, 0 };
static LRESULT (WINAPI *g_pLresultFromObject)(REFIID, WPARAM, LPUNKNOWN);

/* M5: IEnumVARIANT-backed IAccessible container for AccessibleChildren test */
typedef struct {
    const IEnumVARIANTVtbl *lpVtbl;
    LONG refs;
    ULONG pos;
} MockEnumVar;

static HRESULT WINAPI mev_qi(IEnumVARIANT *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumVARIANT)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mev_addref(IEnumVARIANT *s) { return (ULONG)InterlockedIncrement(&((MockEnumVar *)s)->refs); }
static ULONG WINAPI mev_release(IEnumVARIANT *s) { return (ULONG)InterlockedDecrement(&((MockEnumVar *)s)->refs); }
static HRESULT WINAPI mev_next(IEnumVARIANT *s, ULONG celt, VARIANT *rg, ULONG *fetched)
{
    MockEnumVar *e = (MockEnumVar *)s;
    ULONG n = 0;
    while (n < celt && e->pos < 3) {
        VariantInit(&rg[n]);
        rg[n].vt = VT_I4;
        rg[n].lVal = (LONG)(100 + e->pos);
        e->pos++;
        n++;
    }
    if (fetched) *fetched = n;
    return n == celt ? S_OK : S_FALSE;
}
static HRESULT WINAPI mev_skip(IEnumVARIANT *s, ULONG celt)
{
    MockEnumVar *e = (MockEnumVar *)s;
    if (e->pos + celt > 3) { e->pos = 3; return S_FALSE; }
    e->pos += celt;
    return S_OK;
}
static HRESULT WINAPI mev_reset(IEnumVARIANT *s) { ((MockEnumVar *)s)->pos = 0; return S_OK; }
static HRESULT WINAPI mev_clone(IEnumVARIANT *s, IEnumVARIANT **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }
static const IEnumVARIANTVtbl k_mev_vtbl = { mev_qi, mev_addref, mev_release, mev_next, mev_skip, mev_reset, mev_clone };

typedef struct {
    const IAccessibleVtbl *lpVtbl;
    LONG refs;
    MockEnumVar *ev;
} EnumAccessible;

static HRESULT WINAPI ea_qi(IAccessible *s, REFIID r, void **o)
{
    EnumAccessible *ea = (EnumAccessible *)s;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IEnumVARIANT) && ea->ev) {
        *o = ea->ev;
        ea->ev->lpVtbl->AddRef((IEnumVARIANT *)ea->ev);
        return S_OK;
    }
    return ma_qi(s, r, o);
}
static const IAccessibleVtbl k_enum_acc_vtbl = {
    ea_qi, ma_addref, ma_release,
    ma_gtic, ma_gti, ma_gion, ma_inv,
    ma_parent, ma_ccnt, ma_child, ma_name, ma_val, ma_desc, ma_role, ma_state,
    ma_help, ma_htopic, ma_kbd, ma_focus, ma_sel, ma_defact, ma_select,
    ma_loc, ma_nav, ma_hit, ma_doact, ma_putname, ma_putval
};

static LRESULT CALLBACK acc_test_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (DWORD)lp == (DWORD)OBJID_CLIENT && g_pLresultFromObject) {
        return g_pLresultFromObject(&IID_IAccessible, wp, (IUnknown *)&g_wm_acc);
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_oleacc(void)
{
    HMODULE mod = LoadLibraryA("oleacc.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    static const char *const required_exports[] = {
        "GetOleaccVersionInfo", "GetRoleTextA", "GetRoleTextW",
        "GetStateTextA", "GetStateTextW", "LresultFromObject", "ObjectFromLresult",
        "AccessibleObjectFromWindow", "AccessibleObjectFromEvent", "AccessibleObjectFromPoint",
        "CreateStdAccessibleObject", "AccessibleChildren", "WindowFromAccessibleObject",
        "GetProcessHandleFromHwnd"
    };
    for (size_t i = 0; i < sizeof required_exports / sizeof required_exports[0]; i++) {
        CHECK(check_pe_eat_has(mod, required_exports[i]));
        CHECK(GetProcAddress(mod, required_exports[i]) != NULL);
    }

    void (WINAPI *pGetVer)(DWORD *, DWORD *) = (void *)GetProcAddress(mod, "GetOleaccVersionInfo");
    UINT (WINAPI *pRoleA)(DWORD, LPSTR, UINT) = (void *)GetProcAddress(mod, "GetRoleTextA");
    UINT (WINAPI *pRoleW)(DWORD, LPWSTR, UINT) = (void *)GetProcAddress(mod, "GetRoleTextW");
    UINT (WINAPI *pStateA)(DWORD, LPSTR, UINT) = (void *)GetProcAddress(mod, "GetStateTextA");
    UINT (WINAPI *pStateW)(DWORD, LPWSTR, UINT) = (void *)GetProcAddress(mod, "GetStateTextW");
    LRESULT (WINAPI *pLresFromObj)(REFIID, WPARAM, LPUNKNOWN) = (void *)GetProcAddress(mod, "LresultFromObject");
    HRESULT (WINAPI *pObjFromLres)(LRESULT, REFIID, WPARAM, void **) = (void *)GetProcAddress(mod, "ObjectFromLresult");
    HRESULT (WINAPI *pAccFromWnd)(HWND, DWORD, REFIID, void **) = (void *)GetProcAddress(mod, "AccessibleObjectFromWindow");
    HRESULT (WINAPI *pAccFromEvent)(HWND, DWORD, DWORD, IAccessible **, VARIANT *) = (void *)GetProcAddress(mod, "AccessibleObjectFromEvent");
    HRESULT (WINAPI *pAccFromPoint)(POINT, IAccessible **, VARIANT *) = (void *)GetProcAddress(mod, "AccessibleObjectFromPoint");
    HRESULT (WINAPI *pAccChildren)(IAccessible *, LONG, LONG, VARIANT *, LONG *) = (void *)GetProcAddress(mod, "AccessibleChildren");
    HRESULT (WINAPI *pWndFromAcc)(IAccessible *, HWND *) = (void *)GetProcAddress(mod, "WindowFromAccessibleObject");
    HANDLE (WINAPI *pProcFromHwnd)(HWND) = (void *)GetProcAddress(mod, "GetProcessHandleFromHwnd");
    g_pLresultFromObject = pLresFromObj;

    /* GetOleaccVersionInfo */
    DWORD ver = 0, build = 99;
    pGetVer(&ver, &build);
    CHECK(ver == 0x00070002u && build == 0);
    pGetVer(NULL, &build);
    pGetVer(&ver, NULL);
    pGetVer(NULL, NULL);

    /* GetRoleTextA / W */
    CHECK(pRoleA(ROLE_SYSTEM_PUSHBUTTON, NULL, 0) == 11);
    CHECK(pRoleW(ROLE_SYSTEM_PUSHBUTTON, NULL, 0) == 11);
    char ra[32] = "XXXX";
    WCHAR rw[32] = L"XXXX";
    CHECK(pRoleA(ROLE_SYSTEM_PUSHBUTTON, ra, sizeof ra) == 11 && !strcmp(ra, "push button"));
    CHECK(pRoleW(ROLE_SYSTEM_PUSHBUTTON, rw, 32) == 11 && !wcscmp(rw, L"push button"));
    CHECK(pRoleA(ROLE_SYSTEM_PUSHBUTTON, ra, 5) == 4 && !strcmp(ra, "push"));
    CHECK(pRoleW(ROLE_SYSTEM_PUSHBUTTON, rw, 5) == 4 && !wcscmp(rw, L"push"));
    CHECK(pRoleA(ROLE_SYSTEM_PUSHBUTTON, ra, 0) == 0);
    CHECK(pRoleA(0, ra, sizeof ra) == 14 && !strcmp(ra, "unknown object"));
    CHECK(pRoleW(65, rw, 32) == 0 && rw[0] == 0);

    /* GetStateTextA / W */
    CHECK(pStateA(STATE_SYSTEM_NORMAL, NULL, 0) == 6);
    CHECK(pStateA(STATE_SYSTEM_NORMAL, ra, sizeof ra) == 6 && !strcmp(ra, "normal"));
    CHECK(pStateW(STATE_SYSTEM_FOCUSED, rw, 32) == 7 && !wcscmp(rw, L"focused"));
    CHECK(pStateA(STATE_SYSTEM_HASPOPUP, ra, sizeof ra) == 9 && !strcmp(ra, "has popup"));
    CHECK(pStateA(STATE_SYSTEM_HASPOPUP, ra, 4) == 3 && !strcmp(ra, "has"));
    CHECK(pStateA(STATE_SYSTEM_UNAVAILABLE | STATE_SYSTEM_SELECTED, ra, sizeof ra) == 8 && !strcmp(ra, "selected"));
    CHECK(pStateW(0x80000000u, rw, 32) == 0 && rw[0] == 0);

    /* LresultFromObject <-> ObjectFromLresult round-trip & refcounting */
    MockAccessible mock = { &k_mock_acc_vtbl, 1, 0 };
    CHECK(pLresFromObj(NULL, 0, (IUnknown *)&mock) == (LRESULT)E_INVALIDARG);
    CHECK(pLresFromObj(&IID_IAccessible, 0, NULL) == (LRESULT)E_INVALIDARG);
    CHECK(pLresFromObj(&IID_IStream, 0, (IUnknown *)&mock) == (LRESULT)E_NOINTERFACE && mock.refs == 1);
    LRESULT tok = pLresFromObj(&IID_IAccessible, 0, (IUnknown *)&mock);
    CHECK(tok > 0 && mock.refs > 1);
    IAccessible *unm = NULL;
    CHECK(pObjFromLres(tok, &IID_IAccessible, 0, (void **)&unm) == S_OK && unm == (IAccessible *)&mock && mock.refs == 2);
    /* Token consumed: second lookup must fail; L4: negative LRESULT propagates HRESULT */
    IAccessible *unm2 = (IAccessible *)1;
    CHECK(pObjFromLres(tok, &IID_IAccessible, 0, (void **)&unm2) == E_FAIL && unm2 == NULL);
    CHECK(pObjFromLres(0, &IID_IAccessible, 0, (void **)&unm2) == E_FAIL);
    CHECK(pObjFromLres((LRESULT)E_NOINTERFACE, &IID_IAccessible, 0, (void **)&unm2) == E_NOINTERFACE);
    IAccessible_Release(unm);
    CHECK(mock.refs == 1);

    /* M5: AccessibleChildren (Win11 26100: NULL rgvarChildren -> E_INVALIDARG leaving pcObtained untouched; valid array + cChildren == 0 -> S_OK, fallback & IEnumVARIANT) */
    {
        VARIANT kids[3];
        LONG obtained = -1;
        CHECK(pAccChildren((IAccessible *)&mock, 0, 0, NULL, &obtained) == E_INVALIDARG && obtained == -1);
        obtained = 99;
        CHECK(pAccChildren((IAccessible *)&mock, 0, 0, kids, &obtained) == S_OK && obtained == 0);
        CHECK(pAccChildren((IAccessible *)&mock, 0, 2, kids, &obtained) == S_FALSE && obtained == 1 && kids[0].vt == VT_I4 && kids[0].lVal == 1);

        MockEnumVar mev = { &k_mev_vtbl, 1, 0 };
        EnumAccessible ea = { &k_enum_acc_vtbl, 1, &mev };
        CHECK(pAccChildren((IAccessible *)&ea, 1, 2, kids, &obtained) == S_OK && obtained == 2);
        CHECK(kids[0].vt == VT_I4 && kids[0].lVal == 101 && kids[1].vt == VT_I4 && kids[1].lVal == 102);
        CHECK(mev.refs == 1);
    }

    /* AccessibleObjectFromWindow / Event / Point / WindowFromAccessibleObject */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"AccStdTestCls";
    RegisterClassW(&wc);
    HWND hstd = CreateWindowExW(0, L"AccStdTestCls", L"AccTestTitle", WS_OVERLAPPEDWINDOW, 10, 10, 200, 120, NULL, NULL, NULL, NULL);
    CHECK(hstd != NULL);
    if (hstd) {
        IAccessible *acc = NULL;
        CHECK(pAccFromWnd(hstd, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK && acc);
        if (acc) {
            VARIANT self = { 0 }, role = { 0 };
            self.vt = VT_I4; self.lVal = CHILDID_SELF;
            BSTR name = NULL;
            CHECK(IAccessible_get_accName(acc, self, &name) == S_OK && name && !wcscmp(name, L"AccTestTitle"));
            SysFreeString(name);
            CHECK(IAccessible_get_accRole(acc, self, &role) == S_OK && role.vt == VT_I4 && role.lVal == ROLE_SYSTEM_CLIENT);
            /* L5: OBJID_CLIENT accLocation returns client rect in screen coordinates */
            LONG ax = 0, ay = 0, aw = 0, ah = 0;
            RECT crc = { 0 };
            POINT ctl = { 0, 0 };
            CHECK(GetClientRect(hstd, &crc) && ClientToScreen(hstd, &ctl));
            CHECK(IAccessible_accLocation(acc, &ax, &ay, &aw, &ah, self) == S_OK &&
                  ax == ctl.x && ay == ctl.y && aw == (crc.right - crc.left) && ah == (crc.bottom - crc.top));
            HWND wout = NULL;
            CHECK(pWndFromAcc(acc, &wout) == S_OK && wout == hstd);
            IAccessible_Release(acc);
        }
        IAccessible *ev_acc = NULL;
        VARIANT ev_child;
        VariantInit(&ev_child);
        /* L6: NULL pvarChild rejected */
        CHECK(pAccFromEvent(hstd, OBJID_WINDOW, CHILDID_SELF, &ev_acc, NULL) == E_INVALIDARG);
        CHECK(pAccFromEvent(hstd, OBJID_WINDOW, CHILDID_SELF, &ev_acc, &ev_child) == S_OK && ev_acc && ev_child.vt == VT_I4 && ev_child.lVal == CHILDID_SELF);
        if (ev_acc) IAccessible_Release(ev_acc);

        HANDLE hp = pProcFromHwnd(hstd);
        CHECK(hp != NULL && GetProcessId(hp) == GetCurrentProcessId());
        if (hp) CloseHandle(hp);
        DestroyWindow(hstd);
    }

    /* Custom WM_GETOBJECT roundtrip through AccessibleObjectFromWindow & AccessibleObjectFromEvent */
    WNDCLASSW wc2 = { 0 };
    wc2.lpfnWndProc = acc_test_wndproc;
    wc2.lpszClassName = L"AccCustomTestCls";
    RegisterClassW(&wc2);
    HWND hcust = CreateWindowExW(0, L"AccCustomTestCls", L"Custom", WS_OVERLAPPEDWINDOW, 20, 20, 200, 120, NULL, NULL, NULL, NULL);
    CHECK(hcust != NULL);
    if (hcust) {
        g_wm_acc.refs = 1;
        IAccessible *acc = NULL;
        CHECK(pAccFromWnd(hcust, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK && acc == (IAccessible *)&g_wm_acc && g_wm_acc.refs == 2);
        if (acc) IAccessible_Release(acc);
        CHECK(g_wm_acc.refs == 1);

        IAccessible *ev_acc = NULL;
        VARIANT ev_v;
        VariantInit(&ev_v);
        /* Win11 26100 wraps non-CHILDID_SELF AccessibleObjectFromEvent results in the Dynamic Annotation wrapper,
         * unwrappable via IServiceProvider::QueryService(SID_AccFromDAWrapper, &IID_IAccessible). */
        CHECK(pAccFromEvent(hcust, OBJID_CLIENT, 1, &ev_acc, &ev_v) == S_OK && ev_acc != NULL &&
              ev_acc != (IAccessible *)&g_wm_acc && ev_v.vt == VT_I4 && ev_v.lVal == 1);
        if (ev_acc) {
            static const GUID k_IID_ISvcProv = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA } };
            static const GUID k_SID_AccDA    = { 0x33F139EE, 0xE509, 0x47F7, { 0xBF, 0x39, 0x83, 0x76, 0x44, 0xF7, 0x45, 0x76 } };
            IServiceProvider *sp = NULL;
            CHECK(IAccessible_QueryInterface(ev_acc, &k_IID_ISvcProv, (void **)&sp) == S_OK && sp != NULL);
            if (sp) {
                IAccessible *inner = NULL;
                CHECK(IServiceProvider_QueryService(sp, &k_SID_AccDA, &IID_IAccessible, (void **)&inner) == S_OK &&
                      inner == (IAccessible *)&g_wm_acc);
                if (inner) IAccessible_Release(inner);
                IServiceProvider_Release(sp);
            }
            IAccessible_Release(ev_acc);
        }
        CHECK(g_wm_acc.refs == 1);

        /* AccessibleObjectFromPoint arg validation */
        POINT pt = { 50, 50 };
        CHECK(pAccFromPoint(pt, NULL, &ev_v) == E_INVALIDARG);
        CHECK(pAccFromPoint(pt, &ev_acc, NULL) == E_INVALIDARG);
        DestroyWindow(hcust);
    }

    if (SUCCEEDED(hr_co)) CoUninitialize();
    FreeLibrary(mod);
}

/* ---- Topic 408: coremessaging.dll & twinapi.appcore.dll tests */

static const GUID k_IID_IInspectable = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID k_IID_IAgileObject = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
static const GUID k_IID_IAsyncInfo = { 0x00000036, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID k_IID_IDispatcherQueue2 = { 0xC822C647, 0x30EF, 0x506E, { 0xBD, 0x1E, 0xA6, 0x47, 0xAE, 0x66, 0x75, 0xFF } };
static const GUID k_IID_IDispatcherQueueHandler = { 0xDFA2DC9C, 0x1A2D, 0x4917, { 0x98, 0xF2, 0x93, 0x9A, 0xF1, 0xD6, 0xE0, 0xC8 } };

typedef struct {
    const __x_ABI_CWindows_CSystem_CIDispatcherQueueHandlerVtbl *lpVtbl;
    LONG refs;
    DWORD ran_tid;
    int ran_count;
    boolean had_access;
    __x_ABI_CWindows_CSystem_CIDispatcherQueue2 *dq2;
    HANDLE done_ev;
} TestDqHandler;

static HRESULT WINAPI dqh_qi(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &k_IID_IDispatcherQueueHandler)) {
        *out = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dqh_addref(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s) { return (ULONG)InterlockedIncrement(&((TestDqHandler *)s)->refs); }
static ULONG WINAPI dqh_release(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s) { return (ULONG)InterlockedDecrement(&((TestDqHandler *)s)->refs); }
static HRESULT WINAPI dqh_invoke(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s)
{
    TestDqHandler *h = (TestDqHandler *)s;
    h->ran_tid = GetCurrentThreadId();
    h->ran_count++;
    if (h->dq2) h->dq2->lpVtbl->get_HasThreadAccess(h->dq2, &h->had_access);
    if (h->done_ev) SetEvent(h->done_ev);
    return S_OK;
}
static const __x_ABI_CWindows_CSystem_CIDispatcherQueueHandlerVtbl k_dqh_vtbl = { dqh_qi, dqh_addref, dqh_release, dqh_invoke };

typedef struct {
    const __x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandlerVtbl *lpVtbl;
    LONG refs;
    int invoked;
    AsyncStatus status;
    HANDLE done_ev;
} TestShutdownHandler;

static HRESULT WINAPI sh_qi(__x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandler *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = s; s->lpVtbl->AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sh_addref(__x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandler *s) { return (ULONG)InterlockedIncrement(&((TestShutdownHandler *)s)->refs); }
static ULONG WINAPI sh_release(__x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandler *s) { return (ULONG)InterlockedDecrement(&((TestShutdownHandler *)s)->refs); }
static HRESULT WINAPI sh_invoke(__x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandler *s, __x_ABI_CWindows_CFoundation_CIAsyncAction *act, AsyncStatus st)
{
    (void)act;
    TestShutdownHandler *h = (TestShutdownHandler *)s;
    h->invoked++;
    h->status = st;
    if (h->done_ev) SetEvent(h->done_ev);
    return S_OK;
}
static const __x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandlerVtbl k_sh_vtbl = { sh_qi, sh_addref, sh_release, sh_invoke };

typedef struct {
    const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectableVtbl *lpVtbl;
    LONG refs;
    int ticks;
    DWORD tick_tid;
    HANDLE done_ev;
} TestTimerHandler;

static HRESULT WINAPI th_qi(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = s; s->lpVtbl->AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI th_addref(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s) { return (ULONG)InterlockedIncrement(&((TestTimerHandler *)s)->refs); }
static ULONG WINAPI th_release(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s) { return (ULONG)InterlockedDecrement(&((TestTimerHandler *)s)->refs); }
static HRESULT WINAPI th_invoke(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *s, __x_ABI_CWindows_CSystem_CIDispatcherQueueTimer *sender, IInspectable *args)
{
    (void)sender; (void)args;
    TestTimerHandler *h = (TestTimerHandler *)s;
    h->ticks++;
    h->tick_tid = GetCurrentThreadId();
    if (h->done_ev) SetEvent(h->done_ev);
    return S_OK;
}
static const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectableVtbl k_th_vtbl = { th_qi, th_addref, th_release, th_invoke };

static void __cdecl dummy_appstate_cb(BOOLEAN quiesced, void *ctx) { (void)quiesced; (void)ctx; }

/* H1/H2/M1: ShutdownStarting handler that enqueues work, re-enters ShutdownQueueAsync, and drops last ctrl ref */
typedef struct {
    const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgsVtbl *lpVtbl;
    LONG refs;
    int called;
    __x_ABI_CWindows_CSystem_CIDispatcherQueueController **pctrl;
    TestDqHandler *cleanup_cb;
    boolean cleanup_enq;
    __x_ABI_CWindows_CFoundation_CIAsyncAction *reent_act;
} ReentShutdownStartingHandler;

static HRESULT WINAPI rss_qi(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgs *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rss_addref(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgs *s)
{
    return (ULONG)InterlockedIncrement(&((ReentShutdownStartingHandler *)s)->refs);
}
static ULONG WINAPI rss_release(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgs *s)
{
    return (ULONG)InterlockedDecrement(&((ReentShutdownStartingHandler *)s)->refs);
}
static HRESULT WINAPI rss_invoke(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgs *s,
                                 __x_ABI_CWindows_CSystem_CIDispatcherQueue *sender,
                                 __x_ABI_CWindows_CSystem_CIDispatcherQueueShutdownStartingEventArgs *args)
{
    (void)args;
    ReentShutdownStartingHandler *h = (ReentShutdownStartingHandler *)s;
    h->called++;
    /* M1: TryEnqueue during ShutdownStarting must succeed and run before shutdown completes */
    if (h->cleanup_cb) {
        sender->lpVtbl->TryEnqueue(sender, (__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *)h->cleanup_cb, &h->cleanup_enq);
    }
    /* H2 + H1: re-entrant ShutdownQueueAsync + releasing last ctrl reference inside ShutdownStarting */
    if (h->pctrl && *h->pctrl) {
        __x_ABI_CWindows_CSystem_CIDispatcherQueueController *c = *h->pctrl;
        *h->pctrl = NULL;
        c->lpVtbl->ShutdownQueueAsync(c, &h->reent_act);
        c->lpVtbl->Release(c);
    }
    return S_OK;
}
static const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgsVtbl k_rss_vtbl = {
    rss_qi, rss_addref, rss_release, rss_invoke
};

typedef struct {
    const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectableVtbl *lpVtbl;
    LONG refs;
    int called;
} ShutdownCompHandler;

static HRESULT WINAPI sc_qi(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectable *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sc_addref(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectable *s) { return (ULONG)InterlockedIncrement(&((ShutdownCompHandler *)s)->refs); }
static ULONG WINAPI sc_release(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectable *s) { return (ULONG)InterlockedDecrement(&((ShutdownCompHandler *)s)->refs); }
static HRESULT WINAPI sc_invoke(__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectable *s, __x_ABI_CWindows_CSystem_CIDispatcherQueue *sender, IInspectable *args)
{
    (void)sender; (void)args;
    ((ShutdownCompHandler *)s)->called++;
    return S_OK;
}
static const __FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectableVtbl k_sc_vtbl = { sc_qi, sc_addref, sc_release, sc_invoke };

/* H2 item 3 + L2: handler that calls ShutdownQueueAsync from inside Invoke() */
typedef struct {
    const __x_ABI_CWindows_CSystem_CIDispatcherQueueHandlerVtbl *lpVtbl;
    LONG refs;
    __x_ABI_CWindows_CSystem_CIDispatcherQueueController *ctrl;
    __x_ABI_CWindows_CFoundation_CIAsyncAction *act;
    HRESULT early_results_hr;
} ShutdownInInvokeHandler;

static HRESULT WINAPI si_qi(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI si_addref(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s) { return (ULONG)InterlockedIncrement(&((ShutdownInInvokeHandler *)s)->refs); }
static ULONG WINAPI si_release(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s) { return (ULONG)InterlockedDecrement(&((ShutdownInInvokeHandler *)s)->refs); }
static HRESULT WINAPI si_invoke(__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *s)
{
    ShutdownInInvokeHandler *h = (ShutdownInInvokeHandler *)s;
    h->ctrl->lpVtbl->ShutdownQueueAsync(h->ctrl, &h->act);
    if (h->act) h->early_results_hr = h->act->lpVtbl->GetResults(h->act);
    return S_OK;
}
static const __x_ABI_CWindows_CSystem_CIDispatcherQueueHandlerVtbl k_si_vtbl = { si_qi, si_addref, si_release, si_invoke };

/* H3: cross-thread Release() of DQTYPE_THREAD_CURRENT controller */
static DWORD WINAPI release_ctrl_thread(void *arg)
{
    __x_ABI_CWindows_CSystem_CIDispatcherQueueController *c = arg;
    c->lpVtbl->Release(c);
    return 0;
}

static void test_coremessaging_and_twinapi(void)
{
    /* coremessaging.dll */
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL);
    if (hcm) {
        CHECK(check_pe_eat_has(hcm, "CreateDispatcherQueueController"));
        CHECK(check_pe_eat_has(hcm, "DllCanUnloadNow"));
        CHECK(check_pe_eat_has(hcm, "DllGetActivationFactory"));
        HRESULT (WINAPI *pCreateDQC)(DQ_OPTIONS_T, __x_ABI_CWindows_CSystem_CIDispatcherQueueController **) =
            (void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
        CHECK(pCreateDQC != NULL);
        if (pCreateDQC) {
            __x_ABI_CWindows_CSystem_CIDispatcherQueueController *ctrl = NULL;
            DQ_OPTIONS_T bad = { 0, DQTYPE_THREAD_DEDICATED_T, DQTAT_COM_STA_T };
            CHECK(pCreateDQC(bad, NULL) == E_POINTER);
            CHECK(pCreateDQC(bad, &ctrl) == E_INVALIDARG && !ctrl);
            bad.dwSize = sizeof bad;
            bad.threadType = 99;
            CHECK(pCreateDQC(bad, &ctrl) == E_INVALIDARG && !ctrl);
            bad.threadType = DQTYPE_THREAD_DEDICATED_T;
            bad.apartmentType = 99;
            CHECK(pCreateDQC(bad, &ctrl) == E_INVALIDARG && !ctrl);

            /* 1. DQTYPE_THREAD_DEDICATED: real worker thread, TryEnqueue, Timer, ShutdownQueueAsync */
            DQ_OPTIONS_T opt = { sizeof opt, DQTYPE_THREAD_DEDICATED_T, DQTAT_COM_STA_T };
            CHECK(pCreateDQC(opt, &ctrl) == S_OK && ctrl != NULL);
            if (ctrl) {
                IUnknown *insp = NULL, *agile = NULL;
                CHECK(ctrl->lpVtbl->QueryInterface(ctrl, &k_IID_IInspectable, (void **)&insp) == S_OK && insp);
                CHECK(ctrl->lpVtbl->QueryInterface(ctrl, &k_IID_IAgileObject, (void **)&agile) == S_OK && agile);
                if (insp) IUnknown_Release(insp);
                if (agile) IUnknown_Release(agile);

                __x_ABI_CWindows_CSystem_CIDispatcherQueue *dq = NULL;
                CHECK(ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq) == S_OK && dq != NULL);
                if (dq) {
                    __x_ABI_CWindows_CSystem_CIDispatcherQueue2 *dq2 = NULL;
                    CHECK(dq->lpVtbl->QueryInterface(dq, &k_IID_IDispatcherQueue2, (void **)&dq2) == S_OK && dq2);
                    boolean has_access = 1;
                    if (dq2) CHECK(dq2->lpVtbl->get_HasThreadAccess(dq2, &has_access) == S_OK && has_access == 0);

                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    TestDqHandler h1 = { &k_dqh_vtbl, 1, 0, 0, 0, dq2, ev };
                    boolean enq = 0;
                    CHECK(dq->lpVtbl->TryEnqueue(dq, (__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *)&h1, &enq) == S_OK && enq == 1);
                    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
                    CHECK(h1.ran_count == 1 && h1.ran_tid != 0 && h1.ran_tid != GetCurrentThreadId() && h1.had_access == 1);
                    for (int _w = 0; _w < 5000 && InterlockedCompareExchange(&h1.refs, 0, 0) != 1; _w++) Sleep(1);
                    DWORD worker_tid = h1.ran_tid;
                    CloseHandle(ev);

                    /* One-shot DispatcherQueueTimer on dedicated thread */
                    __x_ABI_CWindows_CSystem_CIDispatcherQueueTimer *timer = NULL;
                    CHECK(dq->lpVtbl->CreateTimer(dq, &timer) == S_OK && timer);
                    if (timer) {
                        HANDLE tev = CreateEventW(NULL, TRUE, FALSE, NULL);
                        TestTimerHandler th = { &k_th_vtbl, 1, 0, 0, tev };
                        EventRegistrationToken tok = { 0 };
                        struct __x_ABI_CWindows_CFoundation_CTimeSpan ts = { 150000LL }; /* 15 ms */
                        CHECK(timer->lpVtbl->put_Interval(timer, ts) == S_OK);
                        CHECK(timer->lpVtbl->put_IsRepeating(timer, 0) == S_OK);
                        CHECK(timer->lpVtbl->add_Tick(timer, (__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueueTimer_IInspectable *)&th, &tok) == S_OK && tok.value != 0);
                        CHECK(timer->lpVtbl->Start(timer) == S_OK);
                        CHECK(WaitForSingleObject(tev, 5000) == WAIT_OBJECT_0);
                        CHECK(th.ticks == 1 && th.tick_tid == worker_tid);
                        CHECK(timer->lpVtbl->remove_Tick(timer, tok) == S_OK);
                        /* worker thread drops its transient Invoke ref after SetEvent(tev) */
                        for (int _w = 0; _w < 5000 && InterlockedCompareExchange(&th.refs, 0, 0) != 1; _w++) Sleep(1);
                        CHECK(th.refs == 1);
                        CloseHandle(tev);
                        timer->lpVtbl->Release(timer);
                    }

                    /* ShutdownQueueAsync */
                    __x_ABI_CWindows_CFoundation_CIAsyncAction *act = NULL;
                    CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act) == S_OK && act);
                    if (act) {
                        HANDLE sev = CreateEventW(NULL, TRUE, FALSE, NULL);
                        TestShutdownHandler sh = { &k_sh_vtbl, 1, 0, Started, sev };
                        CHECK(act->lpVtbl->put_Completed(act, (__x_ABI_CWindows_CFoundation_CIAsyncActionCompletedHandler *)&sh) == S_OK);
                        CHECK(WaitForSingleObject(sev, 5000) == WAIT_OBJECT_0);
                        CHECK(sh.invoked == 1 && sh.status == Completed);
                        IAsyncInfo *info = NULL;
                        CHECK(act->lpVtbl->QueryInterface(act, &k_IID_IAsyncInfo, (void **)&info) == S_OK && info);
                        if (info) {
                            AsyncStatus st = Started;
                            CHECK(info->lpVtbl->get_Status(info, &st) == S_OK && st == Completed);
                            info->lpVtbl->Release(info);
                        }
                        CHECK(act->lpVtbl->GetResults(act) == S_OK);
                        CloseHandle(sev);
                        act->lpVtbl->Release(act);
                        /* worker thread drops its transient Invoke ref after SetEvent(sev) */
                        for (int _w = 0; _w < 5000 && InterlockedCompareExchange(&sh.refs, 0, 0) != 1; _w++) Sleep(1);
                        CHECK(sh.refs == 1);
                    }

                    /* M2: Start() on shut-down queue must not report running; INT64_MAX interval safe */
                    {
                        __x_ABI_CWindows_CSystem_CIDispatcherQueueTimer *t2 = NULL;
                        CHECK(dq->lpVtbl->CreateTimer(dq, &t2) == S_OK && t2);
                        if (t2) {
                            struct __x_ABI_CWindows_CFoundation_CTimeSpan huge = { 0x7FFFFFFFFFFFFFFFLL };
                            CHECK(t2->lpVtbl->put_Interval(t2, huge) == S_OK);
                            CHECK(t2->lpVtbl->Start(t2) == S_OK);
                            boolean running = 1;
                            CHECK(t2->lpVtbl->get_IsRunning(t2, &running) == S_OK && running == 0);
                            t2->lpVtbl->Release(t2);
                        }
                    }

                    /* TryEnqueue after shutdown returns S_OK with *result == 0 */
                    TestDqHandler h_after = { &k_dqh_vtbl, 1, 0, 0, 0, NULL, NULL };
                    enq = 1;
                    CHECK(dq->lpVtbl->TryEnqueue(dq, (__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *)&h_after, &enq) == S_OK && enq == 0 && h_after.ran_count == 0 && h_after.refs == 1);

                    if (dq2) dq2->lpVtbl->Release(dq2);
                    dq->lpVtbl->Release(dq);
                }
                ctrl->lpVtbl->Release(ctrl);
            }

            /* 2. DQTYPE_THREAD_CURRENT: runs on calling thread's Win32 message loop */
            DQ_OPTIONS_T cur_opt = { sizeof cur_opt, DQTYPE_THREAD_CURRENT_T, DQTAT_COM_NONE_T };
            CHECK(pCreateDQC(cur_opt, &ctrl) == S_OK && ctrl != NULL);
            if (ctrl) {
                /* Win11 26100 (sweep102 fuzz.s102_p1p2_remaining_tail.022): duplicate on same thread -> RPC_E_WRONG_THREAD */
                __x_ABI_CWindows_CSystem_CIDispatcherQueueController *dup = NULL;
                CHECK(pCreateDQC(cur_opt, &dup) == (HRESULT)0x8001010E && !dup);

                __x_ABI_CWindows_CSystem_CIDispatcherQueue *dq = NULL;
                CHECK(ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq) == S_OK && dq);
                if (dq) {
                    __x_ABI_CWindows_CSystem_CIDispatcherQueue2 *dq2 = NULL;
                    CHECK(dq->lpVtbl->QueryInterface(dq, &k_IID_IDispatcherQueue2, (void **)&dq2) == S_OK && dq2);
                    boolean has_access = 0;
                    if (dq2) CHECK(dq2->lpVtbl->get_HasThreadAccess(dq2, &has_access) == S_OK && has_access == 1);

                    TestDqHandler hc = { &k_dqh_vtbl, 1, 0, 0, 0, dq2, NULL };
                    boolean enq = 0;
                    CHECK(dq->lpVtbl->TryEnqueueWithPriority(dq, DispatcherQueuePriority_High, (__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *)&hc, &enq) == S_OK && enq == 1);
                    MSG msg;
                    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    CHECK(hc.ran_count == 1 && hc.ran_tid == GetCurrentThreadId() && hc.had_access == 1 && hc.refs == 1);

                    if (dq2) dq2->lpVtbl->Release(dq2);
                    dq->lpVtbl->Release(dq);
                }
                __x_ABI_CWindows_CFoundation_CIAsyncAction *act = NULL;
                CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act) == S_OK && act);
                if (act) {
                    IAsyncInfo *info = NULL;
                    CHECK(act->lpVtbl->QueryInterface(act, &k_IID_IAsyncInfo, (void **)&info) == S_OK && info);
                    if (info) {
                        /* Win11 26100: DQTYPE_THREAD_CURRENT shutdown completes asynchronously on the message loop */
                        AsyncStatus st = Completed;
                        CHECK(info->lpVtbl->get_Status(info, &st) == S_OK && st == Started);
                        MSG sm;
                        while (PeekMessageW(&sm, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&sm);
                        CHECK(info->lpVtbl->get_Status(info, &st) == S_OK && st == Completed);
                        info->lpVtbl->Release(info);
                    }
                    act->lpVtbl->Release(act);
                }
                ctrl->lpVtbl->Release(ctrl);

                /* Re-creating after shutdown on same thread succeeds; release with pending item cleans up */
                CHECK(pCreateDQC(cur_opt, &ctrl) == S_OK && ctrl != NULL);
                if (ctrl) {
                    __x_ABI_CWindows_CSystem_CIDispatcherQueue *dq3 = NULL;
                    CHECK(ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq3) == S_OK && dq3);
                    TestDqHandler hpend = { &k_dqh_vtbl, 1, 0, 0, 0, NULL, NULL };
                    boolean enq3 = 0;
                    if (dq3) {
                        CHECK(dq3->lpVtbl->TryEnqueue(dq3, (__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *)&hpend, &enq3) == S_OK && enq3 == 1);
                        dq3->lpVtbl->Release(dq3);
                    }
                    ctrl->lpVtbl->Release(ctrl);
                    /* Pending item's ref released cleanly on controller teardown */
                    CHECK(hpend.refs == 1);
                    MSG drain_m;
                    while (PeekMessageW(&drain_m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&drain_m);
                }

                /* H1 + H2 + M1: ShutdownStarting re-enters ShutdownQueueAsync, drops last ctrl ref, and enqueues cleanup work */
                {
                    __x_ABI_CWindows_CSystem_CIDispatcherQueueController *c2 = NULL;
                    CHECK(pCreateDQC(cur_opt, &c2) == S_OK && c2);
                    if (c2) {
                        __x_ABI_CWindows_CSystem_CIDispatcherQueue *q2 = NULL;
                        CHECK(c2->lpVtbl->get_DispatcherQueue(c2, &q2) == S_OK && q2);
                        TestDqHandler cleanup = { &k_dqh_vtbl, 1, 0, 0, 0, NULL, NULL };
                        ReentShutdownStartingHandler rss = { &k_rss_vtbl, 1, 0, &c2, &cleanup, 0, NULL };
                        ShutdownCompHandler sc = { &k_sc_vtbl, 1, 0 };
                        EventRegistrationToken t1 = { 0 }, t2 = { 0 };
                        CHECK(q2->lpVtbl->add_ShutdownStarting(q2, (__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_Windows__CSystem__CDispatcherQueueShutdownStartingEventArgs *)&rss, &t1) == S_OK);
                        CHECK(q2->lpVtbl->add_ShutdownCompleted(q2, (__FITypedEventHandler_2_Windows__CSystem__CDispatcherQueue_IInspectable *)&sc, &t2) == S_OK);
                        /* Release local q2 so c2 holds the sole external ref to DispatcherQueueImpl */
                        q2->lpVtbl->Release(q2);

                        __x_ABI_CWindows_CFoundation_CIAsyncAction *act = NULL;
                        CHECK(c2->lpVtbl->ShutdownQueueAsync(c2, &act) == S_OK && act);
                        MSG rm;
                        while (PeekMessageW(&rm, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&rm);
                        /* c2 was released inside rss_invoke; verify single ShutdownStarting, cleanup ran, ShutdownCompleted ran, both actions completed */
                        CHECK(c2 == NULL);
                        CHECK(rss.called == 1);
                        CHECK(rss.cleanup_enq == 1 && cleanup.ran_count == 1 && cleanup.refs == 1);
                        CHECK(sc.called == 1);
                        CHECK(rss.reent_act != NULL && rss.reent_act->lpVtbl->GetResults(rss.reent_act) == S_OK);
                        CHECK(act->lpVtbl->GetResults(act) == S_OK);
                        if (rss.reent_act) rss.reent_act->lpVtbl->Release(rss.reent_act);
                        if (act) act->lpVtbl->Release(act);
                        CHECK(rss.refs == 1 && sc.refs == 1);
                    }
                }

                /* H2 item 3 + L2: ShutdownQueueAsync inside Invoke() defers until pump; GetResults while Started -> E_ILLEGAL_METHOD_CALL */
                {
                    __x_ABI_CWindows_CSystem_CIDispatcherQueueController *c3 = NULL;
                    CHECK(pCreateDQC(cur_opt, &c3) == S_OK && c3);
                    if (c3) {
                        __x_ABI_CWindows_CSystem_CIDispatcherQueue *q3 = NULL;
                        CHECK(c3->lpVtbl->get_DispatcherQueue(c3, &q3) == S_OK && q3);
                        ShutdownInInvokeHandler sih = { &k_si_vtbl, 1, c3, NULL, S_OK };
                        boolean enq_s = 0;
                        CHECK(q3->lpVtbl->TryEnqueue(q3, (__x_ABI_CWindows_CSystem_CIDispatcherQueueHandler *)&sih, &enq_s) == S_OK && enq_s == 1);
                        MSG m;
                        /* Pump until Invoke() runs and posts deferred WM_DQ_SHUTDOWN_ (does not complete synchronously!) */
                        while (!sih.act && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
                        CHECK(sih.act != NULL && sih.early_results_hr == (HRESULT)0x8000000E);
                        /* Pump remaining message(s) so deferred WM_DQ_SHUTDOWN_ completes */
                        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
                        if (sih.act) {
                            CHECK(sih.act->lpVtbl->GetResults(sih.act) == S_OK);
                            sih.act->lpVtbl->Release(sih.act);
                        }
                        q3->lpVtbl->Release(q3);
                        c3->lpVtbl->Release(c3);
                    }
                }

                /* H3: cross-thread Release() on DQTYPE_THREAD_CURRENT destroys HWND_MESSAGE cleanly when owner pumps */
                {
                    __x_ABI_CWindows_CSystem_CIDispatcherQueueController *c4 = NULL;
                    CHECK(pCreateDQC(cur_opt, &c4) == S_OK && c4);
                    if (c4) {
                        HANDLE th = CreateThread(NULL, 0, release_ctrl_thread, c4, 0, NULL);
                        CHECK(th != NULL);
                        if (th) {
                            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
                            CloseHandle(th);
                        }
                        MSG m;
                        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
                        /* Re-creation on same thread succeeds cleanly */
                        CHECK(pCreateDQC(cur_opt, &c4) == S_OK && c4);
                        if (c4) c4->lpVtbl->Release(c4);
                    }
                }
            }
        }
        FreeLibrary(hcm);
    }

    /* twinapi.appcore.dll */
    HMODULE hta = LoadLibraryA("twinapi.appcore.dll");
    CHECK(hta != NULL);
    if (hta) {
        CHECK(check_pe_eat_has(hta, "RegisterAppStateChangeNotification"));
        CHECK(check_pe_eat_has(hta, "UnregisterAppStateChangeNotification"));
        CHECK(check_pe_eat_has(hta, "RegisterAppConstrainedChangeNotification"));
        CHECK(check_pe_eat_has(hta, "UnregisterAppConstrainedChangeNotification"));
        CHECK(check_pe_eat_has(hta, "DllCanUnloadNow"));
        CHECK(check_pe_eat_has(hta, "DllGetActivationFactory"));
        CHECK(check_pe_eat_has(hta, "DllGetClassObject"));
        ULONG (WINAPI *pReg)(void *, void *, void **) = (void *)GetProcAddress(hta, "RegisterAppStateChangeNotification");
        void (WINAPI *pUnreg)(void *) = (void *)GetProcAddress(hta, "UnregisterAppStateChangeNotification");
        ULONG (WINAPI *pRegC)(void *, void *, void **) = (void *)GetProcAddress(hta, "RegisterAppConstrainedChangeNotification");
        void (WINAPI *pUnregC)(void *) = (void *)GetProcAddress(hta, "UnregisterAppConstrainedChangeNotification");
        CHECK(pReg && pUnreg && pRegC && pUnregC);
        if (pReg && pUnreg) {
            void *r1 = (void *)1, *r2 = NULL;
            CHECK(pReg((void *)dummy_appstate_cb, NULL, NULL) == ERROR_INVALID_PARAMETER);
            CHECK(pReg(NULL, NULL, &r1) == ERROR_INVALID_PARAMETER && r1 == NULL);
            CHECK(pReg((void *)dummy_appstate_cb, (void *)0x1234, &r1) == ERROR_SUCCESS && r1 != NULL);
            CHECK(pReg((void *)dummy_appstate_cb, NULL, &r2) == ERROR_SUCCESS && r2 != NULL && r2 != r1);
            pUnreg(r1);
            pUnreg(r1); /* double-unregister safe */
            pUnreg(r2);
            pUnreg(NULL);
        }
        if (pRegC && pUnregC) {
            void *rc = NULL;
            CHECK(pRegC(NULL, NULL, &rc) == ERROR_INVALID_PARAMETER && rc == NULL);
            CHECK(pRegC((void *)dummy_appstate_cb, NULL, &rc) == ERROR_SUCCESS && rc != NULL);
            pUnregC(rc);
            pUnregC(NULL);
        }
        FreeLibrary(hta);
    }
}

/* ======================== ninput.dll tests (Topic 411) ======================== */

typedef struct {
    HINTERACTIONCONTEXT ctx;
    HRESULT (WINAPI *pGetState)(HINTERACTIONCONTEXT, const POINTER_INFO *, INTERACTION_STATE *);
    int total_events;
    int tap_events;
    UINT32 last_tap_count;
    int manip_events;
    int inertia_events;
    int cancel_events;
    int reentrant_ok;
    float last_cum_x;
    float last_cum_y;
    float last_scale;
    float last_expansion;
    INTERACTION_FLAGS last_flags;
} NinputCbState;

static void CALLBACK test_ninput_cb(void *clientData, const INTERACTION_CONTEXT_OUTPUT *out)
{
    NinputCbState *st = (NinputCbState *)clientData;
    if (!st || !out) return;
    st->total_events++;
    st->last_flags = out->interactionFlags;
    if (st->pGetState && st->ctx) {
        /* Calling back into the context proves callbacks are invoked OUTSIDE all locks */
        INTERACTION_STATE cur = INTERACTION_STATE_IDLE;
        if (st->pGetState(st->ctx, NULL, &cur) == S_OK)
            st->reentrant_ok++;
    }
    if (out->interactionId == INTERACTION_ID_TAP) {
        st->tap_events++;
        st->last_tap_count = out->arguments.tap.count;
    } else if (out->interactionId == INTERACTION_ID_MANIPULATION) {
        st->manip_events++;
        if (out->interactionFlags & INTERACTION_FLAG_INERTIA) st->inertia_events++;
        if (out->interactionFlags & INTERACTION_FLAG_CANCEL) st->cancel_events++;
        st->last_cum_x = out->arguments.manipulation.cumulative.translationX;
        st->last_cum_y = out->arguments.manipulation.cumulative.translationY;
        st->last_scale = out->arguments.manipulation.cumulative.scale;
        st->last_expansion = out->arguments.manipulation.cumulative.expansion;
    }
}

static void test_ninput(void)
{
    HMODULE hni = LoadLibraryA("ninput.dll");
    CHECK(hni != NULL);
    if (!hni) return;

    static const char *const k_exports[] = {
        "CreateInteractionContext", "DestroyInteractionContext",
        "SetInteractionConfigurationInteractionContext", "GetInteractionConfigurationInteractionContext",
        "SetPropertyInteractionContext", "GetPropertyInteractionContext",
        "GetStateInteractionContext", "RegisterOutputCallbackInteractionContext",
        "AddPointerInteractionContext", "RemovePointerInteractionContext",
        "BufferPointerPacketsInteractionContext", "ProcessBufferedPacketsInteractionContext",
        "ProcessPointerFramesInteractionContext", "ProcessInertiaInteractionContext",
        "SetInertiaParameterInteractionContext", "GetInertiaParameterInteractionContext",
        "SetCrossSlideParametersInteractionContext", "GetCrossSlideParameterInteractionContext",
        "SetMouseWheelParameterInteractionContext", "GetMouseWheelParameterInteractionContext",
        "SetPivotInteractionContext", "ResetInteractionContext", "StopInteractionContext"
    };
    for (size_t i = 0; i < sizeof(k_exports) / sizeof(k_exports[0]); i++)
        CHECK(check_pe_eat_has(hni, k_exports[i]));

    HRESULT (WINAPI *pCreate)(HINTERACTIONCONTEXT *) = (void *)GetProcAddress(hni, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(HINTERACTIONCONTEXT) = (void *)GetProcAddress(hni, "DestroyInteractionContext");
    HRESULT (WINAPI *pSetCfg)(HINTERACTIONCONTEXT, UINT32, const INTERACTION_CONTEXT_CONFIGURATION *) = (void *)GetProcAddress(hni, "SetInteractionConfigurationInteractionContext");
    HRESULT (WINAPI *pGetCfg)(HINTERACTIONCONTEXT, UINT32, INTERACTION_CONTEXT_CONFIGURATION *) = (void *)GetProcAddress(hni, "GetInteractionConfigurationInteractionContext");
    HRESULT (WINAPI *pSetProp)(HINTERACTIONCONTEXT, INTERACTION_CONTEXT_PROPERTY, UINT32) = (void *)GetProcAddress(hni, "SetPropertyInteractionContext");
    HRESULT (WINAPI *pGetProp)(HINTERACTIONCONTEXT, INTERACTION_CONTEXT_PROPERTY, UINT32 *) = (void *)GetProcAddress(hni, "GetPropertyInteractionContext");
    HRESULT (WINAPI *pGetState)(HINTERACTIONCONTEXT, const POINTER_INFO *, INTERACTION_STATE *) = (void *)GetProcAddress(hni, "GetStateInteractionContext");
    HRESULT (WINAPI *pRegCb)(HINTERACTIONCONTEXT, INTERACTION_CONTEXT_OUTPUT_CALLBACK, void *) = (void *)GetProcAddress(hni, "RegisterOutputCallbackInteractionContext");
    HRESULT (WINAPI *pAddPtr)(HINTERACTIONCONTEXT, UINT32) = (void *)GetProcAddress(hni, "AddPointerInteractionContext");
    HRESULT (WINAPI *pRemPtr)(HINTERACTIONCONTEXT, UINT32) = (void *)GetProcAddress(hni, "RemovePointerInteractionContext");
    HRESULT (WINAPI *pBufPkt)(HINTERACTIONCONTEXT, UINT32, const POINTER_INFO *) = (void *)GetProcAddress(hni, "BufferPointerPacketsInteractionContext");
    HRESULT (WINAPI *pProcBuf)(HINTERACTIONCONTEXT) = (void *)GetProcAddress(hni, "ProcessBufferedPacketsInteractionContext");
    HRESULT (WINAPI *pProcFrm)(HINTERACTIONCONTEXT, UINT32, UINT32, const POINTER_INFO *) = (void *)GetProcAddress(hni, "ProcessPointerFramesInteractionContext");
    HRESULT (WINAPI *pProcInert)(HINTERACTIONCONTEXT) = (void *)GetProcAddress(hni, "ProcessInertiaInteractionContext");
    HRESULT (WINAPI *pSetInert)(HINTERACTIONCONTEXT, INERTIA_PARAMETER, float) = (void *)GetProcAddress(hni, "SetInertiaParameterInteractionContext");
    HRESULT (WINAPI *pGetInert)(HINTERACTIONCONTEXT, INERTIA_PARAMETER, float *) = (void *)GetProcAddress(hni, "GetInertiaParameterInteractionContext");
    HRESULT (WINAPI *pSetCS)(HINTERACTIONCONTEXT, UINT32, CROSS_SLIDE_PARAMETER *) = (void *)GetProcAddress(hni, "SetCrossSlideParametersInteractionContext");
    HRESULT (WINAPI *pGetCS)(HINTERACTIONCONTEXT, CROSS_SLIDE_THRESHOLD, float *) = (void *)GetProcAddress(hni, "GetCrossSlideParameterInteractionContext");
    HRESULT (WINAPI *pSetWheel)(HINTERACTIONCONTEXT, MOUSE_WHEEL_PARAMETER, float) = (void *)GetProcAddress(hni, "SetMouseWheelParameterInteractionContext");
    HRESULT (WINAPI *pGetWheel)(HINTERACTIONCONTEXT, MOUSE_WHEEL_PARAMETER, float *) = (void *)GetProcAddress(hni, "GetMouseWheelParameterInteractionContext");
    HRESULT (WINAPI *pSetPivot)(HINTERACTIONCONTEXT, float, float, float) = (void *)GetProcAddress(hni, "SetPivotInteractionContext");
    HRESULT (WINAPI *pReset)(HINTERACTIONCONTEXT) = (void *)GetProcAddress(hni, "ResetInteractionContext");
    HRESULT (WINAPI *pStop)(HINTERACTIONCONTEXT) = (void *)GetProcAddress(hni, "StopInteractionContext");
    CHECK(pCreate && pDestroy && pSetCfg && pGetCfg && pSetProp && pGetProp && pGetState && pRegCb &&
          pAddPtr && pRemPtr && pBufPkt && pProcBuf && pProcFrm && pProcInert && pSetInert && pGetInert &&
          pSetCS && pGetCS && pSetWheel && pGetWheel && pSetPivot && pReset && pStop);
    if (!pCreate || !pDestroy) { FreeLibrary(hni); return; }

    /* Handle validation & lifecycle */
    CHECK(pCreate(NULL) == E_POINTER);
    CHECK(pDestroy(NULL) == E_HANDLE);
    CHECK(pDestroy((HINTERACTIONCONTEXT)(ULONG_PTR)0xDEADBEEF) == E_HANDLE);

    HINTERACTIONCONTEXT ctx = NULL;
    CHECK(pCreate(&ctx) == S_OK && ctx != NULL);

    /* Properties */
    UINT32 pv = 99;
    CHECK(pGetProp(NULL, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, &pv) == E_HANDLE);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, NULL) == E_POINTER);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, &pv) == S_OK && pv == 1);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_INTERACTION_UI_FEEDBACK, &pv) == S_OK && pv == 1);
    /* Win11 26100 (sweep104 fuzz.s104_p3_ui_gdi_text.004): default MEASUREMENT_UNITS is 1 */
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_MEASUREMENT_UNITS, &pv) == S_OK && pv == 1);
    CHECK(pSetProp(ctx, INTERACTION_CONTEXT_PROPERTY_MEASUREMENT_UNITS, 0) == S_OK);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_MEASUREMENT_UNITS, &pv) == S_OK && pv == 0);
    CHECK(pSetProp(ctx, INTERACTION_CONTEXT_PROPERTY_MEASUREMENT_UNITS, 1) == S_OK);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_MEASUREMENT_UNITS, &pv) == S_OK && pv == 1);
    CHECK(pSetProp(ctx, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, 0) == S_OK);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, &pv) == S_OK && pv == 0);
    CHECK(pSetProp(ctx, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, 2) == E_INVALIDARG);
    CHECK(pSetProp(ctx, (INTERACTION_CONTEXT_PROPERTY)999, 1) == E_INVALIDARG);

    /* Configuration validation & transactional safety */
    INTERACTION_CONTEXT_CONFIGURATION cfgs[2] = {
        { INTERACTION_ID_TAP, INTERACTION_CONFIGURATION_FLAG_TAP | INTERACTION_CONFIGURATION_FLAG_TAP_DOUBLE },
        { INTERACTION_ID_MANIPULATION, INTERACTION_CONFIGURATION_FLAG_MANIPULATION |
          INTERACTION_CONFIGURATION_FLAG_MANIPULATION_TRANSLATION_X |
          INTERACTION_CONFIGURATION_FLAG_MANIPULATION_TRANSLATION_Y |
          INTERACTION_CONFIGURATION_FLAG_MANIPULATION_SCALING |
          INTERACTION_CONFIGURATION_FLAG_MANIPULATION_TRANSLATION_INERTIA }
    };
    CHECK(pSetCfg(ctx, 0, NULL) == E_INVALIDARG);
    CHECK(pSetCfg(ctx, 0, cfgs) == E_INVALIDARG);
    CHECK(pSetCfg(ctx, 2, NULL) == E_POINTER);
    /* INTERACTION_CONFIGURATION_FLAG_MAX (0xFFFFFFFF) accepted and round-trips (M2) */
    INTERACTION_CONTEXT_CONFIGURATION max_cfg = { INTERACTION_ID_HOLD, INTERACTION_CONFIGURATION_FLAG_MAX };
    CHECK(pSetCfg(ctx, 1, &max_cfg) == S_OK);
    INTERACTION_CONTEXT_CONFIGURATION max_got = { INTERACTION_ID_HOLD, 0 };
    CHECK(pGetCfg(ctx, 1, &max_got) == S_OK && max_got.enable == INTERACTION_CONFIGURATION_FLAG_MAX);
    max_cfg.enable = INTERACTION_CONFIGURATION_FLAG_NONE;
    CHECK(pSetCfg(ctx, 1, &max_cfg) == S_OK);
    CHECK(pSetCfg(ctx, 2, cfgs) == S_OK);
    INTERACTION_CONTEXT_CONFIGURATION bad_cfgs[2] = {
        { INTERACTION_ID_TAP, INTERACTION_CONFIGURATION_FLAG_NONE },
        { INTERACTION_ID_NONE, INTERACTION_CONFIGURATION_FLAG_NONE }
    };
    CHECK(pSetCfg(ctx, 2, bad_cfgs) == E_INVALIDARG);
    INTERACTION_CONTEXT_CONFIGURATION got_cfgs[2] = {
        { INTERACTION_ID_TAP, 0 }, { INTERACTION_ID_MANIPULATION, 0 }
    };
    CHECK(pGetCfg(ctx, 0, NULL) == S_OK);
    CHECK(pGetCfg(ctx, 2, got_cfgs) == S_OK);
    CHECK(got_cfgs[0].enable == cfgs[0].enable && got_cfgs[1].enable == cfgs[1].enable);

    /* Inertia parameters & paired overrides */
    float fv = 0.0f;
    CHECK(pSetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DECELERATION, -1.0f) == E_INVALIDARG);
    CHECK(pSetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DECELERATION, 0.05f) == S_OK);
    CHECK(pGetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DECELERATION, &fv) == S_OK && fv > 0.049f && fv < 0.051f);
    CHECK(pSetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DISPLACEMENT, 200.0f) == S_OK);
    CHECK(pGetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DISPLACEMENT, &fv) == S_OK && fv > 199.9f && fv < 200.1f);
    CHECK(pGetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DECELERATION, &fv) == S_OK && fv == INERTIA_PARAMETER_INVALID_VALUE);
    /* Restore deceleration for inertia test */
    CHECK(pSetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DECELERATION, 0.05f) == S_OK);

    /* Cross-slide parameters: Win11 requires CROSS_SLIDE configured for GetCrossSlideParameter */
    CHECK(pGetCS(ctx, CROSS_SLIDE_THRESHOLD_SELECT_START, &fv) == (HRESULT)0x8000000Eu);
    INTERACTION_CONTEXT_CONFIGURATION cs_cfg = { INTERACTION_ID_CROSS_SLIDE, INTERACTION_CONFIGURATION_FLAG_CROSS_SLIDE };
    CHECK(pSetCfg(ctx, 1, &cs_cfg) == S_OK);
    CROSS_SLIDE_PARAMETER cs_ok[2] = {
        { CROSS_SLIDE_THRESHOLD_SELECT_START, 100.0f },
        { CROSS_SLIDE_THRESHOLD_SPEED_BUMP_START, 300.0f }
    };
    CHECK(pSetCS(ctx, 2, cs_ok) == S_OK);
    CHECK(pGetCS(ctx, CROSS_SLIDE_THRESHOLD_SELECT_START, &fv) == S_OK && fv > 99.5f && fv < 100.5f);
    cs_cfg.enable = INTERACTION_CONFIGURATION_FLAG_NONE;
    CHECK(pSetCfg(ctx, 1, &cs_cfg) == S_OK);
    CROSS_SLIDE_PARAMETER cs_bad[2] = {
        { CROSS_SLIDE_THRESHOLD_SELECT_START, 600.0f },
        { CROSS_SLIDE_THRESHOLD_SPEED_BUMP_START, 300.0f }
    };
    CHECK(pSetCS(ctx, 2, cs_bad) == E_INVALIDARG);

    /* Mouse wheel & pivot */
    CHECK(pSetWheel(ctx, MOUSE_WHEEL_PARAMETER_CHAR_TRANSLATION_Y, 48.0f) == S_OK);
    CHECK(pGetWheel(ctx, MOUSE_WHEEL_PARAMETER_CHAR_TRANSLATION_Y, &fv) == S_OK && fv > 47.5f && fv < 48.5f);
    CHECK(pSetWheel(ctx, (MOUSE_WHEEL_PARAMETER)99, 1.0f) == E_INVALIDARG);
    CHECK(pSetPivot(ctx, 50.0f, 60.0f, 25.0f) == S_OK);
    CHECK(pSetPivot(ctx, 50.0f, 60.0f, -1.0f) == E_INVALIDARG);

    /* Register callback & test tap + double-tap + re-entrancy outside locks */
    NinputCbState st;
    memset(&st, 0, sizeof st);
    st.ctx = ctx;
    st.pGetState = pGetState;
    CHECK(pRegCb(ctx, test_ninput_cb, &st) == S_OK);

    INTERACTION_STATE ist = INTERACTION_STATE_MAX;
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_IDLE);

    POINTER_INFO tap1[2];
    memset(tap1, 0, sizeof tap1);
    /* Frames are newest-first: [0]=UP, [1]=DOWN */
    tap1[1].pointerType = PT_TOUCH; tap1[1].pointerId = 1; tap1[1].pointerFlags = POINTER_FLAG_DOWN;
    tap1[1].sourceDevice = (HANDLE)(ULONG_PTR)1;
    tap1[1].ptPixelLocation.x = 100; tap1[1].ptPixelLocation.y = 100; tap1[1].dwTime = 1000;
    tap1[0].pointerType = PT_TOUCH; tap1[0].pointerId = 1; tap1[0].pointerFlags = POINTER_FLAG_UP;
    tap1[0].sourceDevice = (HANDLE)(ULONG_PTR)1;
    tap1[0].ptPixelLocation.x = 101; tap1[0].ptPixelLocation.y = 100; tap1[0].dwTime = 1050;
    CHECK(pProcFrm(ctx, 2, 1, tap1) == S_OK);
    CHECK(st.tap_events == 1 && st.last_tap_count == 1 && st.reentrant_ok >= 1);
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_POSSIBLE_DOUBLE_TAP);

    /* Second tap within 500ms -> double-tap (count == 2) */
    tap1[1].dwTime = 1150; tap1[0].dwTime = 1200;
    CHECK(pProcFrm(ctx, 2, 1, tap1) == S_OK);
    CHECK(st.tap_events == 2 && st.last_tap_count == 2);
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_IDLE);

    /* Buffered manipulation + inertia */
    CHECK(pAddPtr(ctx, 7) == S_OK);
    CHECK(pAddPtr(ctx, 7) == E_INVALIDARG); /* duplicate */
    POINTER_INFO pan[3];
    memset(pan, 0, sizeof pan);
    /* BufferPointerPackets takes newest-first: [2]=DOWN, [1]=UPDATE, [0]=UP */
    pan[2].pointerType = PT_TOUCH; pan[2].pointerId = 7; pan[2].pointerFlags = POINTER_FLAG_DOWN;
    pan[2].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pan[2].ptPixelLocation.x = 10; pan[2].ptPixelLocation.y = 20; pan[2].dwTime = 2000;
    pan[1].pointerType = PT_TOUCH; pan[1].pointerId = 7; pan[1].pointerFlags = POINTER_FLAG_UPDATE;
    pan[1].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pan[1].ptPixelLocation.x = 60; pan[1].ptPixelLocation.y = 20; pan[1].dwTime = 2020;
    pan[0].pointerType = PT_TOUCH; pan[0].pointerId = 7; pan[0].pointerFlags = POINTER_FLAG_UP;
    pan[0].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pan[0].ptPixelLocation.x = 60; pan[0].ptPixelLocation.y = 20; pan[0].dwTime = 2030;
    CHECK(pBufPkt(ctx, 3, pan) == S_OK);
    CHECK(pProcBuf(ctx) == S_OK);
    CHECK(st.manip_events >= 1 && st.last_cum_x > 49.0f);
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_IN_INTERACTION);
    for (int step = 0; step < 64; step++) {
        CHECK(pProcInert(ctx) == S_OK);
        CHECK(pGetState(ctx, NULL, &ist) == S_OK);
        if (ist == INTERACTION_STATE_IDLE) break;
    }
    CHECK(ist == INTERACTION_STATE_IDLE && st.inertia_events >= 1 && (st.last_flags & INTERACTION_FLAG_END));
    CHECK(pRemPtr(ctx, 7) == S_OK);

    /* Multi-finger pinch zoom */
    POINTER_INFO pinch[4];
    memset(pinch, 0, sizeof pinch);
    /* Frame 1 (oldest, indices 2,3): fingers at (100,100) and (200,100) -> span 100 */
    pinch[2].pointerType = PT_TOUCH; pinch[2].pointerId = 10; pinch[2].pointerFlags = POINTER_FLAG_DOWN;
    pinch[2].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pinch[2].ptPixelLocation.x = 100; pinch[2].ptPixelLocation.y = 100; pinch[2].dwTime = 3000;
    pinch[3].pointerType = PT_TOUCH; pinch[3].pointerId = 11; pinch[3].pointerFlags = POINTER_FLAG_DOWN;
    pinch[3].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pinch[3].ptPixelLocation.x = 200; pinch[3].ptPixelLocation.y = 100; pinch[3].dwTime = 3000;
    /* Frame 0 (newest, indices 0,1): fingers at (50,100) and (250,100) -> span 200 (scale 2.0) */
    pinch[0].pointerType = PT_TOUCH; pinch[0].pointerId = 10; pinch[0].pointerFlags = POINTER_FLAG_UPDATE;
    pinch[0].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pinch[0].ptPixelLocation.x = 50; pinch[0].ptPixelLocation.y = 100; pinch[0].dwTime = 3020;
    pinch[1].pointerType = PT_TOUCH; pinch[1].pointerId = 11; pinch[1].pointerFlags = POINTER_FLAG_UPDATE;
    pinch[1].sourceDevice = (HANDLE)(ULONG_PTR)1;
    pinch[1].ptPixelLocation.x = 250; pinch[1].ptPixelLocation.y = 100; pinch[1].dwTime = 3020;
    CHECK(pProcFrm(ctx, 2, 2, pinch) == S_OK);
    CHECK(st.last_scale > 1.9f && st.last_expansion > 90.0f);

    /* Overflow check in ProcessPointerFramesInteractionContext returns E_INVALIDARG (L2) */
    CHECK(pProcFrm(ctx, 0x10000u, 0x10000u, pinch) == E_INVALIDARG);

    /* Stop cancels in-progress manipulation */
    CHECK(pStop(ctx) == S_OK);
    CHECK(st.cancel_events >= 1);
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_IDLE);

    /* Start another manipulation, then call ResetInteractionContext (M1):
       must NOT emit cancel callback, must reset state + config + properties + parameters */
    CHECK(pProcFrm(ctx, 2, 2, pinch) == S_OK);
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_IN_INTERACTION);
    int cancel_before_reset = st.cancel_events;
    int manip_before_reset = st.manip_events;
    CHECK(pReset(ctx) == S_OK);
    CHECK(st.cancel_events == cancel_before_reset && st.manip_events == manip_before_reset);
    CHECK(pGetState(ctx, NULL, &ist) == S_OK && ist == INTERACTION_STATE_IDLE);
    got_cfgs[0].enable = 0x1234; got_cfgs[1].enable = 0x5678;
    CHECK(pGetCfg(ctx, 2, got_cfgs) == S_OK &&
          got_cfgs[0].enable == INTERACTION_CONFIGURATION_FLAG_NONE &&
          got_cfgs[1].enable == INTERACTION_CONFIGURATION_FLAG_NONE);
    pv = 99;
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_MEASUREMENT_UNITS, &pv) == S_OK && pv == 1);
    CHECK(pGetProp(ctx, INTERACTION_CONTEXT_PROPERTY_FILTER_POINTERS, &pv) == S_OK && pv == 1);
    fv = 99.0f;
    CHECK(pGetInert(ctx, INERTIA_PARAMETER_TRANSLATION_DECELERATION, &fv) == (HRESULT)0x8000000Eu);
    CHECK(pGetCS(ctx, CROSS_SLIDE_THRESHOLD_SELECT_START, &fv) == (HRESULT)0x8000000Eu);
    CHECK(pGetWheel(ctx, MOUSE_WHEEL_PARAMETER_CHAR_TRANSLATION_Y, &fv) == S_OK && fv > 0.99f && fv < 1.01f);

    CHECK(pDestroy(ctx) == S_OK);
    CHECK(pDestroy(ctx) == E_HANDLE); /* double destroy rejected */
    FreeLibrary(hni);
}

/* ======================== uiautomationcore.dll tests (Topic 411) ======================== */

typedef struct {
    IRawElementProviderSimple iface;
    LONG refs;
    HWND hwnd;
    const WCHAR *name;
    int control_type;
} TestUiaProv;

static HRESULT STDMETHODCALLTYPE tup_QI(IRawElementProviderSimple *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRawElementProviderSimple)) {
        This->lpVtbl->AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tup_AddRef(IRawElementProviderSimple *This)
{
    TestUiaProv *p = (TestUiaProv *)This;
    return (ULONG)InterlockedIncrement(&p->refs);
}
static ULONG STDMETHODCALLTYPE tup_Release(IRawElementProviderSimple *This)
{
    TestUiaProv *p = (TestUiaProv *)This;
    return (ULONG)InterlockedDecrement(&p->refs);
}
static HRESULT STDMETHODCALLTYPE tup_Opts(IRawElementProviderSimple *This, enum ProviderOptions *out)
{
    (void)This;
    if (!out) return E_POINTER;
    *out = ProviderOptions_ServerSideProvider;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tup_Pat(IRawElementProviderSimple *This, PATTERNID id, IUnknown **out)
{
    (void)This; (void)id;
    if (!out) return E_POINTER;
    *out = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tup_Prop(IRawElementProviderSimple *This, PROPERTYID id, VARIANT *out)
{
    TestUiaProv *p = (TestUiaProv *)This;
    if (!out) return E_POINTER;
    VariantInit(out);
    if (id == UIA_NamePropertyId && p->name) {
        out->vt = VT_BSTR;
        out->bstrVal = SysAllocString(p->name);
    } else if (id == UIA_ControlTypePropertyId) {
        out->vt = VT_I4;
        out->lVal = p->control_type;
    } else if (id == UIA_NativeWindowHandlePropertyId) {
        out->vt = VT_I4;
        out->lVal = (LONG)(INT_PTR)p->hwnd;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tup_Host(IRawElementProviderSimple *This, IRawElementProviderSimple **out)
{
    (void)This;
    if (!out) return E_POINTER;
    *out = NULL;
    return S_OK;
}
static IRawElementProviderSimpleVtbl k_tup_vtbl = {
    tup_QI, tup_AddRef, tup_Release, tup_Opts, tup_Pat, tup_Prop, tup_Host
};

static LRESULT (WINAPI *g_pUiaReturnRaw)(HWND, WPARAM, LPARAM, IRawElementProviderSimple *);
static TestUiaProv g_test_prov;

static LRESULT CALLBACK uia_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && lp == (LPARAM)UiaRootObjectId && g_pUiaReturnRaw && g_test_prov.hwnd == hwnd)
        return g_pUiaReturnRaw(hwnd, wp, lp, &g_test_prov.iface);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int g_uia_ev_simple = 0;
static int g_uia_ev_prop = 0;
static int g_uia_ev_struct = 0;
static int g_uia_ev_async = 0;
static int g_uia_ev_textedit = 0;
static int g_uia_ev_notif = 0;
static int g_uia_ev_changes = 0;
static int g_uia_cb_reentrant = 0;
static BOOL (WINAPI *g_pUiaListening)(void);

static void WINAPI test_uia_ev_cb(struct UiaEventArgs *args, SAFEARRAY *req, BSTR ts)
{
    (void)req; (void)ts;
    if (!args) return;
    if (g_pUiaListening && g_pUiaListening()) g_uia_cb_reentrant++;
    switch (args->Type) {
    case EventArgsType_Simple: g_uia_ev_simple++; break;
    case EventArgsType_PropertyChanged: g_uia_ev_prop++; break;
    case EventArgsType_StructureChanged: g_uia_ev_struct++; break;
    case EventArgsType_AsyncContentLoaded: g_uia_ev_async++; break;
    case EventArgsType_TextEditTextChanged: g_uia_ev_textedit++; break;
    case EventArgsType_Notification: g_uia_ev_notif++; break;
    case EventArgsType_Changes: g_uia_ev_changes++; break;
    default: break;
    }
}

typedef struct {
    IUIAutomationEventHandler iface;
    LONG refs;
    int fired;
} TestComEvHandler;

static HRESULT STDMETHODCALLTYPE tceh_QI(IUIAutomationEventHandler *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IUIAutomationEventHandler)) {
        This->lpVtbl->AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tceh_AddRef(IUIAutomationEventHandler *This) { return (ULONG)InterlockedIncrement(&((TestComEvHandler *)This)->refs); }
static ULONG STDMETHODCALLTYPE tceh_Release(IUIAutomationEventHandler *This) { return (ULONG)InterlockedDecrement(&((TestComEvHandler *)This)->refs); }
static HRESULT STDMETHODCALLTYPE tceh_Handle(IUIAutomationEventHandler *This, IUIAutomationElement *sender, EVENTID id)
{
    (void)sender;
    if (id == UIA_Invoke_InvokedEventId) ((TestComEvHandler *)This)->fired++;
    return S_OK;
}
static IUIAutomationEventHandlerVtbl k_tceh_vtbl = { tceh_QI, tceh_AddRef, tceh_Release, tceh_Handle };

static void test_uiautomation(void)
{
    HMODULE huia = LoadLibraryA("uiautomationcore.dll");
    CHECK(huia != NULL);
    if (!huia) return;

    static const char *const k_uia_exports[] = {
        "DllCanUnloadNow", "DllGetClassObject",
        "UiaClientsAreListening", "UiaLookupId", "UiaReturnRawElementProvider",
        "UiaHostProviderFromHwnd", "UiaProviderFromIAccessible", "UiaHasServerSideProvider",
        "UiaRaiseAutomationEvent", "UiaRaiseAutomationPropertyChangedEvent",
        "UiaRaiseStructureChangedEvent", "UiaRaiseAsyncContentLoadedEvent",
        "UiaRaiseTextEditTextChangedEvent", "UiaRaiseNotificationEvent", "UiaRaiseChangesEvent",
        "UiaDisconnectProvider", "UiaDisconnectAllProviders",
        "UiaGetReservedMixedAttributeValue", "UiaGetReservedNotSupportedValue",
        "UiaRegisterProviderCallback", "UiaAddEvent", "UiaRemoveEvent",
        "UiaEventAddWindow", "UiaEventRemoveWindow",
        "UiaGetRootNode", "UiaNodeFromHandle", "UiaNodeFromProvider", "UiaNodeFromFocus",
        "UiaNodeRelease", "UiaHUiaNodeFromVariant", "UiaGetPropertyValue",
        "UiaGetRuntimeId", "UiaGetUpdatedCache", "UiaNavigate", "UiaFind"
    };
    for (size_t i = 0; i < sizeof(k_uia_exports) / sizeof(k_uia_exports[0]); i++)
        CHECK(check_pe_eat_has(huia, k_uia_exports[i]));

    BOOL (WINAPI *pListening)(void) = (void *)GetProcAddress(huia, "UiaClientsAreListening");
    int (WINAPI *pLookup)(enum AutomationIdentifierType, const GUID *) = (void *)GetProcAddress(huia, "UiaLookupId");
    LRESULT (WINAPI *pReturnRaw)(HWND, WPARAM, LPARAM, IRawElementProviderSimple *) = (void *)GetProcAddress(huia, "UiaReturnRawElementProvider");
    HRESULT (WINAPI *pHostFromHwnd)(HWND, IRawElementProviderSimple **) = (void *)GetProcAddress(huia, "UiaHostProviderFromHwnd");
    HRESULT (WINAPI *pProvFromAcc)(IAccessible *, LONG, DWORD, IRawElementProviderSimple **) = (void *)GetProcAddress(huia, "UiaProviderFromIAccessible");
    BOOL (WINAPI *pHasSrv)(HWND) = (void *)GetProcAddress(huia, "UiaHasServerSideProvider");
    HRESULT (WINAPI *pRaiseEv)(IRawElementProviderSimple *, EVENTID) = (void *)GetProcAddress(huia, "UiaRaiseAutomationEvent");
    HRESULT (WINAPI *pRaiseProp)(IRawElementProviderSimple *, PROPERTYID, VARIANT, VARIANT) = (void *)GetProcAddress(huia, "UiaRaiseAutomationPropertyChangedEvent");
    HRESULT (WINAPI *pRaiseStruct)(IRawElementProviderSimple *, enum StructureChangeType, int *, int) = (void *)GetProcAddress(huia, "UiaRaiseStructureChangedEvent");
    HRESULT (WINAPI *pRaiseAsync)(IRawElementProviderSimple *, enum AsyncContentLoadedState, double) = (void *)GetProcAddress(huia, "UiaRaiseAsyncContentLoadedEvent");
    HRESULT (WINAPI *pRaiseTextEdit)(IRawElementProviderSimple *, enum TextEditChangeType, SAFEARRAY *) = (void *)GetProcAddress(huia, "UiaRaiseTextEditTextChangedEvent");
    HRESULT (WINAPI *pRaiseNotif)(IRawElementProviderSimple *, enum NotificationKind, enum NotificationProcessing, BSTR, BSTR) = (void *)GetProcAddress(huia, "UiaRaiseNotificationEvent");
    HRESULT (WINAPI *pRaiseChanges)(IRawElementProviderSimple *, int, struct UiaChangeInfo *) = (void *)GetProcAddress(huia, "UiaRaiseChangesEvent");
    HRESULT (WINAPI *pDisc)(IRawElementProviderSimple *) = (void *)GetProcAddress(huia, "UiaDisconnectProvider");
    HRESULT (WINAPI *pDiscAll)(void) = (void *)GetProcAddress(huia, "UiaDisconnectAllProviders");
    HRESULT (WINAPI *pMixed)(IUnknown **) = (void *)GetProcAddress(huia, "UiaGetReservedMixedAttributeValue");
    HRESULT (WINAPI *pNotSup)(IUnknown **) = (void *)GetProcAddress(huia, "UiaGetReservedNotSupportedValue");
    void (WINAPI *pRegProvCb)(UiaProviderCallback *) = (void *)GetProcAddress(huia, "UiaRegisterProviderCallback");
    HRESULT (WINAPI *pAddEv)(HUIANODE, EVENTID, UiaEventCallback *, enum TreeScope, PROPERTYID *, int, struct UiaCacheRequest *, HUIAEVENT *) = (void *)GetProcAddress(huia, "UiaAddEvent");
    HRESULT (WINAPI *pRemEv)(HUIAEVENT) = (void *)GetProcAddress(huia, "UiaRemoveEvent");
    HRESULT (WINAPI *pEvAddWin)(HUIAEVENT, HWND) = (void *)GetProcAddress(huia, "UiaEventAddWindow");
    HRESULT (WINAPI *pEvRemWin)(HUIAEVENT, HWND) = (void *)GetProcAddress(huia, "UiaEventRemoveWindow");
    HRESULT (WINAPI *pRootNode)(HUIANODE *) = (void *)GetProcAddress(huia, "UiaGetRootNode");
    HRESULT (WINAPI *pNodeFromHwnd)(HWND, HUIANODE *) = (void *)GetProcAddress(huia, "UiaNodeFromHandle");
    HRESULT (WINAPI *pNodeFromProv)(IRawElementProviderSimple *, HUIANODE *) = (void *)GetProcAddress(huia, "UiaNodeFromProvider");
    HRESULT (WINAPI *pNodeFromFocus)(struct UiaCacheRequest *, SAFEARRAY **, BSTR *) = (void *)GetProcAddress(huia, "UiaNodeFromFocus");
    BOOL (WINAPI *pNodeRel)(HUIANODE) = (void *)GetProcAddress(huia, "UiaNodeRelease");
    HRESULT (WINAPI *pNodeFromVar)(VARIANT *, HUIANODE *) = (void *)GetProcAddress(huia, "UiaHUiaNodeFromVariant");
    HRESULT (WINAPI *pGetPropVal)(HUIANODE, PROPERTYID, VARIANT *) = (void *)GetProcAddress(huia, "UiaGetPropertyValue");
    HRESULT (WINAPI *pGetRtId)(HUIANODE, SAFEARRAY **) = (void *)GetProcAddress(huia, "UiaGetRuntimeId");
    HRESULT (WINAPI *pGetCache)(HUIANODE, struct UiaCacheRequest *, enum NormalizeState, struct UiaCondition *, SAFEARRAY **, BSTR *) = (void *)GetProcAddress(huia, "UiaGetUpdatedCache");
    HRESULT (WINAPI *pNavigate)(HUIANODE, enum NavigateDirection, struct UiaCondition *, struct UiaCacheRequest *, SAFEARRAY **, BSTR *) = (void *)GetProcAddress(huia, "UiaNavigate");
    HRESULT (WINAPI *pFind)(HUIANODE, struct UiaFindParams *, struct UiaCacheRequest *, SAFEARRAY **, SAFEARRAY **, SAFEARRAY **) = (void *)GetProcAddress(huia, "UiaFind");

    CHECK(pListening && pLookup && pReturnRaw && pHostFromHwnd && pProvFromAcc && pHasSrv &&
          pRaiseEv && pRaiseProp && pRaiseStruct && pRaiseAsync && pRaiseTextEdit && pRaiseNotif && pRaiseChanges &&
          pDisc && pDiscAll && pMixed && pNotSup && pRegProvCb && pAddEv && pRemEv && pEvAddWin && pEvRemWin &&
          pRootNode && pNodeFromHwnd && pNodeFromProv && pNodeFromFocus && pNodeRel && pNodeFromVar &&
          pGetPropVal && pGetRtId && pGetCache && pNavigate && pFind);
    if (!pListening || !pHostFromHwnd || !pAddEv) { FreeLibrary(huia); return; }

    g_pUiaReturnRaw = pReturnRaw;
    g_pUiaListening = pListening;

    /* Initially no clients listening (Chromium/WebView2 fast-path) */
    CHECK(pListening() == FALSE);

    /* UiaLookupId across all 5 categories including official SDK TextAttribute GUIDs (H1) */
    CHECK(pLookup(AutomationIdentifierType_Property, &Name_Property_GUID) == UIA_NamePropertyId);
    CHECK(pLookup(AutomationIdentifierType_Property, &NewNativeWindowHandle_Property_GUID) == UIA_NativeWindowHandlePropertyId);
    CHECK(pLookup(AutomationIdentifierType_Pattern, &Text_Pattern2_GUID) == UIA_TextPattern2Id);
    CHECK(pLookup(AutomationIdentifierType_Event, &Invoke_Invoked_Event_GUID) == UIA_Invoke_InvokedEventId);
    CHECK(pLookup(AutomationIdentifierType_ControlType, &Window_Control_GUID) == UIA_WindowControlTypeId);
    static const GUID k_ta_anim  = { 0x628209f0, 0x7c9a, 0x4d57, { 0xbe,0x64,0x1f,0x18,0x36,0x57,0x1f,0xf5 } };
    static const GUID k_ta_bg    = { 0xfdc49a07, 0x583d, 0x4f17, { 0xad,0x27,0x77,0xfc,0x83,0x2a,0x3c,0x0b } };
    static const GUID k_ta_fname = { 0x64e63ba8, 0xf2e5, 0x476e, { 0xa4,0x77,0x17,0x34,0xfe,0xaa,0xf7,0x26 } };
    static const GUID k_ta_fsize = { 0xdc5eeeff, 0x0506, 0x4673, { 0x93,0xf2,0x37,0x7e,0x4a,0x8e,0x01,0xf1 } };
    static const GUID k_ta_fwt   = { 0x6fc02359, 0xb316, 0x4f5f, { 0xb4,0x01,0xf1,0xce,0x55,0x74,0x18,0x53 } };
    static const GUID k_ta_fg    = { 0x72d1c95d, 0x5e60, 0x471a, { 0x96,0xb1,0x6c,0x1b,0x3b,0x77,0xa4,0x36 } };
    static const GUID k_ta_ital  = { 0xfce12a56, 0x1336, 0x4a34, { 0x96,0x63,0x1b,0xab,0x47,0x23,0x93,0x20 } };
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_anim)  == 40000);
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_bg)    == 40001);
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_fname) == 40005);
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_fsize) == 40006);
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_fwt)   == 40007);
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_fg)    == 40008);
    CHECK(pLookup(AutomationIdentifierType_TextAttribute, &k_ta_ital)  == 40014);
    CHECK(pLookup(AutomationIdentifierType_Property, NULL) == 0);

    /* Sentinels */
    IUnknown *mx = NULL, *ns = NULL;
    CHECK(pMixed(NULL) == E_INVALIDARG && pNotSup(NULL) == E_INVALIDARG);
    CHECK(pMixed(&mx) == S_OK && mx && pNotSup(&ns) == S_OK && ns && mx != ns);

    /* Create real parent + child windows */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = uia_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaUiaTestClass411";
    RegisterClassW(&wc);

    HWND hparent = CreateWindowExW(0, wc.lpszClassName, L"UiaParentTitle", WS_OVERLAPPEDWINDOW,
                                   20, 30, 300, 200, NULL, NULL, wc.hInstance, NULL);
    HWND hchild = CreateWindowExW(0, wc.lpszClassName, L"UiaChildButton", WS_CHILD | WS_VISIBLE,
                                  10, 10, 80, 30, hparent, NULL, wc.hInstance, NULL);
    CHECK(hparent != NULL && hchild != NULL);

    /* UiaHostProviderFromHwnd + properties */
    IRawElementProviderSimple *host = NULL;
    CHECK(pHostFromHwnd(NULL, &host) == E_INVALIDARG);
    CHECK(pHostFromHwnd(hparent, NULL) == E_INVALIDARG);
    CHECK(pHostFromHwnd(hparent, &host) == S_OK && host != NULL);
    if (host) {
        VARIANT v; VariantInit(&v);
        CHECK(host->lpVtbl->GetPropertyValue(host, UIA_NamePropertyId, &v) == S_OK &&
              v.vt == VT_BSTR && v.bstrVal && !wcscmp(v.bstrVal, L"UiaParentTitle"));
        VariantClear(&v);
        CHECK(host->lpVtbl->GetPropertyValue(host, UIA_NativeWindowHandlePropertyId, &v) == S_OK &&
              v.vt == VT_I4 && v.lVal == (LONG)(INT_PTR)hparent);
        VariantClear(&v);
        CHECK(host->lpVtbl->GetPropertyValue(host, UIA_FrameworkIdPropertyId, &v) == S_OK &&
              v.vt == VT_BSTR && v.bstrVal && !wcscmp(v.bstrVal, L"Win32"));
        VariantClear(&v);
        host->lpVtbl->Release(host);
    }

    /* UiaHasServerSideProvider: FALSE before attaching WM_GETOBJECT provider, TRUE after */
    CHECK(pHasSrv(hparent) == FALSE);
    g_test_prov.iface.lpVtbl = &k_tup_vtbl;
    g_test_prov.refs = 1;
    g_test_prov.hwnd = hparent;
    g_test_prov.name = L"CustomServerProvider";
    g_test_prov.control_type = UIA_ButtonControlTypeId;
    CHECK(pHasSrv(hparent) == TRUE);

    /* UiaNodeFromHandle picks up the server-side provider via WM_GETOBJECT */
    HUIANODE nparent = NULL, nchild = NULL, nroot = NULL;
    CHECK(pNodeFromHwnd(hparent, &nparent) == S_OK && nparent != NULL);
    CHECK(pNodeFromHwnd(hchild, &nchild) == S_OK && nchild != NULL);
    CHECK(pRootNode(&nroot) == S_OK && nroot != NULL);

    VARIANT pv; VariantInit(&pv);
    CHECK(pGetPropVal(nparent, UIA_NamePropertyId, &pv) == S_OK &&
          pv.vt == VT_BSTR && pv.bstrVal && !wcscmp(pv.bstrVal, L"CustomServerProvider"));
    VariantClear(&pv);
    CHECK(pGetPropVal(nparent, UIA_ControlTypePropertyId, &pv) == S_OK &&
          pv.vt == VT_I4 && pv.lVal == UIA_ButtonControlTypeId);
    VariantClear(&pv);

    /* UiaGetRuntimeId */
    SAFEARRAY *rt = NULL;
    CHECK(pGetRtId(nparent, &rt) == S_OK && rt != NULL);
    if (rt) SafeArrayDestroy(rt);

    /* UiaGetUpdatedCache + UiaHUiaNodeFromVariant */
    PROPERTYID req_props[1] = { UIA_NamePropertyId };
    struct UiaCacheRequest creq;
    memset(&creq, 0, sizeof creq);
    creq.Scope = TreeScope_Element;
    creq.pProperties = req_props;
    creq.cProperties = 1;
    creq.automationElementMode = AutomationElementMode_Full;

    SAFEARRAY *cache_sa = NULL;
    BSTR cache_ts = NULL;
    CHECK(pGetCache(nparent, &creq, NormalizeState_None, NULL, &cache_sa, &cache_ts) == S_OK);
    CHECK(cache_sa != NULL && cache_ts != NULL && !wcscmp(cache_ts, L"P)"));
    if (cache_sa) {
        VARIANT elv; VariantInit(&elv);
        LONG idx[2] = { 0, 0 };
        CHECK(SafeArrayGetElement(cache_sa, idx, &elv) == S_OK);
        HUIANODE extracted = NULL;
        CHECK(pNodeFromVar(&elv, &extracted) == S_OK && extracted != NULL);
        if (extracted) CHECK(pNodeRel(extracted) == TRUE);
        VariantClear(&elv);

        VARIANT nmv; VariantInit(&nmv);
        idx[1] = 1;
        CHECK(SafeArrayGetElement(cache_sa, idx, &nmv) == S_OK &&
              nmv.vt == VT_BSTR && nmv.bstrVal && !wcscmp(nmv.bstrVal, L"CustomServerProvider"));
        VariantClear(&nmv);
        SafeArrayDestroy(cache_sa);
    }
    if (cache_ts) SysFreeString(cache_ts);

    /* UiaNavigate: parent -> FirstChild finds hchild */
    SAFEARRAY *nav_sa = NULL;
    BSTR nav_ts = NULL;
    CHECK(pNavigate(nparent, NavigateDirection_FirstChild, NULL, &creq, &nav_sa, &nav_ts) == S_OK);
    CHECK(nav_sa != NULL && nav_ts != NULL && !wcscmp(nav_ts, L"P)"));
    if (nav_sa) {
        VARIANT nmv; VariantInit(&nmv);
        LONG idx[2] = { 0, 1 };
        CHECK(SafeArrayGetElement(nav_sa, idx, &nmv) == S_OK &&
              nmv.vt == VT_BSTR && nmv.bstrVal && !wcscmp(nmv.bstrVal, L"UiaChildButton"));
        VariantClear(&nmv);
        SafeArrayDestroy(nav_sa);
    }
    if (nav_ts) SysFreeString(nav_ts);

    /* UiaFind: find child by case-insensitive substring of Name */
    struct UiaPropertyCondition fcond;
    memset(&fcond, 0, sizeof fcond);
    fcond.ConditionType = ConditionType_Property;
    fcond.PropertyId = UIA_NamePropertyId;
    fcond.Value.vt = VT_BSTR;
    fcond.Value.bstrVal = SysAllocString(L"childbutton");
    fcond.Flags = PropertyConditionFlags_IgnoreCase | 0x2 /* PropertyConditionFlags_MatchSubstring */;
    struct UiaFindParams fparams;
    memset(&fparams, 0, sizeof fparams);
    fparams.MaxDepth = 4;
    fparams.FindFirst = TRUE;
    fparams.ExcludeRoot = TRUE;
    fparams.pFindCondition = (struct UiaCondition *)&fcond;
    SAFEARRAY *f_req = NULL, *f_off = NULL, *f_ts = NULL;
    CHECK(pFind(nparent, &fparams, &creq, &f_req, &f_off, &f_ts) == S_OK);
    CHECK(f_req != NULL && f_off != NULL && f_ts != NULL);
    if (f_req) SafeArrayDestroy(f_req);
    if (f_off) SafeArrayDestroy(f_off);
    if (f_ts) SafeArrayDestroy(f_ts);
    VariantClear(&fcond.Value);

    /* UiaNodeFromFocus */
    SAFEARRAY *foc_sa = NULL;
    BSTR foc_ts = NULL;
    CHECK(pNodeFromFocus(&creq, &foc_sa, &foc_ts) == S_OK && foc_sa != NULL && foc_ts != NULL);
    if (foc_sa) SafeArrayDestroy(foc_sa);
    if (foc_ts) SysFreeString(foc_ts);

    /* UiaProviderFromIAccessible */
    HMODULE holeacc = LoadLibraryA("oleacc.dll");
    if (holeacc) {
        HRESULT (WINAPI *pCreateStdAcc)(HWND, LONG, REFIID, void **) = (void *)GetProcAddress(holeacc, "CreateStdAccessibleObject");
        if (pCreateStdAcc) {
            IAccessible *acc = NULL;
            if (pCreateStdAcc(hchild, OBJID_CLIENT, &IID_IAccessible, (void **)&acc) == S_OK && acc) {
                IRawElementProviderSimple *acc_prov = NULL;
                CHECK(pProvFromAcc(acc, CHILDID_SELF, UIA_PFIA_DEFAULT, &acc_prov) == S_OK && acc_prov != NULL);
                if (acc_prov) {
                    VARIANT av; VariantInit(&av);
                    CHECK(acc_prov->lpVtbl->GetPropertyValue(acc_prov, UIA_NamePropertyId, &av) == S_OK &&
                          av.vt == VT_BSTR && av.bstrVal && !wcscmp(av.bstrVal, L"UiaChildButton"));
                    VariantClear(&av);
                    IRawElementProviderSimple *acc_host = NULL;
                    CHECK(acc_prov->lpVtbl->get_HostRawElementProvider(acc_prov, &acc_host) == S_OK && acc_host != NULL);
                    if (acc_host) acc_host->lpVtbl->Release(acc_host);
                    acc_prov->lpVtbl->Release(acc_prov);
                }
                acc->lpVtbl->Release(acc);
            }
        }
        FreeLibrary(holeacc);
    }

    /* Event subscription & real dispatch across all 7 UiaRaise*Event APIs */
    g_uia_ev_simple = g_uia_ev_prop = g_uia_ev_struct = g_uia_ev_async = 0;
    g_uia_ev_textedit = g_uia_ev_notif = g_uia_ev_changes = g_uia_cb_reentrant = 0;

    HUIAEVENT hev1 = NULL, hev2 = NULL, hev3 = NULL, hev4 = NULL, hev5 = NULL, hev6 = NULL, hev7 = NULL;
    PROPERTYID watch_prop = UIA_NamePropertyId;
    CHECK(pAddEv(nparent, UIA_Invoke_InvokedEventId, test_uia_ev_cb, TreeScope_Element, NULL, 0, &creq, &hev1) == S_OK && hev1);
    CHECK(pListening() == TRUE);
    CHECK(pEvAddWin(hev1, hparent) == S_OK);
    CHECK(pAddEv(nparent, UIA_AutomationPropertyChangedEventId, test_uia_ev_cb, TreeScope_Element, &watch_prop, 1, &creq, &hev2) == S_OK && hev2);
    CHECK(pAddEv(nparent, UIA_StructureChangedEventId, test_uia_ev_cb, TreeScope_Subtree, NULL, 0, &creq, &hev3) == S_OK && hev3);
    CHECK(pAddEv(nparent, UIA_AsyncContentLoadedEventId, test_uia_ev_cb, TreeScope_Element, NULL, 0, &creq, &hev4) == S_OK && hev4);
    CHECK(pAddEv(nparent, UIA_TextEdit_TextChangedEventId, test_uia_ev_cb, TreeScope_Element, NULL, 0, &creq, &hev5) == S_OK && hev5);
    CHECK(pAddEv(nparent, UIA_NotificationEventId, test_uia_ev_cb, TreeScope_Element, NULL, 0, &creq, &hev6) == S_OK && hev6);
    CHECK(pAddEv(nparent, UIA_ChangesEventId, test_uia_ev_cb, TreeScope_Element, NULL, 0, &creq, &hev7) == S_OK && hev7);

    CHECK(pRaiseEv(&g_test_prov.iface, UIA_Invoke_InvokedEventId) == S_OK);
    /* Windowless provider must NOT bypass active UiaEventAddWindow filter (M3) */
    TestUiaProv winless_prov = { { &k_tup_vtbl }, 1, NULL, L"Windowless", UIA_CustomControlTypeId };
    int simple_before_winless = g_uia_ev_simple;
    CHECK(pRaiseEv(&winless_prov.iface, UIA_Invoke_InvokedEventId) == S_OK);
    CHECK(g_uia_ev_simple == simple_before_winless);
    /* Verify UiaAddEvent rejects NULL node with E_INVALIDARG (Win10/11 parity), and node + UiaEventAddWindow rejects windowless providers */
    HUIAEVENT hev_winonly = NULL;
    CHECK(pAddEv(NULL, UIA_Invoke_InvokedEventId, test_uia_ev_cb, TreeScope_Subtree, NULL, 0, &creq, &hev_winonly) == E_INVALIDARG && !hev_winonly);
    CHECK(pAddEv(nroot, UIA_Invoke_InvokedEventId, test_uia_ev_cb, TreeScope_Subtree, NULL, 0, &creq, &hev_winonly) == S_OK && hev_winonly);
    CHECK(pEvAddWin(hev_winonly, hparent) == S_OK);
    CHECK(pRaiseEv(&winless_prov.iface, UIA_Invoke_InvokedEventId) == S_OK);
    CHECK(g_uia_ev_simple == simple_before_winless);
    CHECK(pRemEv(hev_winonly) == S_OK);
    VARIANT vo, vn; VariantInit(&vo); VariantInit(&vn);
    vo.vt = VT_I4; vo.lVal = 1; vn.vt = VT_I4; vn.lVal = 2;
    /* Filtered-out property does NOT fire hev2 */
    CHECK(pRaiseProp(&g_test_prov.iface, UIA_IsEnabledPropertyId, vo, vn) == S_OK && g_uia_ev_prop == 0);
    /* Watched property fires hev2 */
    CHECK(pRaiseProp(&g_test_prov.iface, UIA_NamePropertyId, vo, vn) == S_OK && g_uia_ev_prop == 1);
    int rt_ids[2] = { 42, 123 };
    CHECK(pRaiseStruct(&g_test_prov.iface, StructureChangeType_ChildAdded, rt_ids, 2) == S_OK);
    CHECK(pRaiseAsync(&g_test_prov.iface, AsyncContentLoadedState_Completed, 100.0) == S_OK);
    CHECK(pRaiseTextEdit(&g_test_prov.iface, TextEditChangeType_AutoComplete, NULL) == S_OK);
    BSTR ndisp = SysAllocString(L"Saved");
    BSTR nact  = SysAllocString(L"save-1");
    CHECK(pRaiseNotif(&g_test_prov.iface, NotificationKind_ActionCompleted, NotificationProcessing_All, ndisp, nact) == S_OK);
    SysFreeString(ndisp); SysFreeString(nact);
    struct UiaChangeInfo cinfo;
    memset(&cinfo, 0, sizeof cinfo);
    cinfo.uiaId = 1;
    CHECK(pRaiseChanges(&g_test_prov.iface, 1, &cinfo) == S_OK);

    CHECK(g_uia_ev_simple == 1 && g_uia_ev_prop == 1 && g_uia_ev_struct == 1 &&
          g_uia_ev_async == 1 && g_uia_ev_textedit == 1 && g_uia_ev_notif == 1 &&
          g_uia_ev_changes == 1 && g_uia_cb_reentrant == 7);

    CHECK(pEvRemWin(hev1, hparent) == S_OK);
    CHECK(pRemEv(hev1) == S_OK && pRemEv(hev1) == E_INVALIDARG);
    CHECK(pRemEv(hev2) == S_OK && pRemEv(hev3) == S_OK && pRemEv(hev4) == S_OK &&
          pRemEv(hev5) == S_OK && pRemEv(hev6) == S_OK && pRemEv(hev7) == S_OK);
    CHECK(pListening() == FALSE);

    /* UiaRegisterProviderCallback */
    pRegProvCb(NULL);

    /* COM CUIAutomation / CUIAutomation8 */
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) >= 0);
    IUIAutomation *uia = NULL;
    CHECK(CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation, (void **)&uia) == S_OK && uia != NULL);
    if (uia) {
        IUIAutomationElement *el_p = NULL, *el_c = NULL, *el_found = NULL;
        CHECK(uia->lpVtbl->ElementFromHandle(uia, hparent, &el_p) == S_OK && el_p != NULL);
        CHECK(uia->lpVtbl->ElementFromHandle(uia, hchild, &el_c) == S_OK && el_c != NULL);
        if (el_p && el_c) {
            BSTR nm = NULL;
            CHECK(el_p->lpVtbl->get_CurrentName(el_p, &nm) == S_OK && nm && !wcscmp(nm, L"CustomServerProvider"));
            if (nm) SysFreeString(nm);

            BOOL same = TRUE;
            CHECK(uia->lpVtbl->CompareElements(uia, el_p, el_c, &same) == S_OK && same == FALSE);
            CHECK(uia->lpVtbl->CompareElements(uia, el_p, el_p, &same) == S_OK && same == TRUE);

            IUIAutomationCondition *cond = NULL;
            VARIANT cv; VariantInit(&cv); cv.vt = VT_BSTR; cv.bstrVal = SysAllocString(L"UiaChildButton");
            CHECK(uia->lpVtbl->CreatePropertyCondition(uia, UIA_NamePropertyId, cv, &cond) == S_OK && cond != NULL);
            VariantClear(&cv);
            if (cond) {
                CHECK(el_p->lpVtbl->FindFirst(el_p, TreeScope_Children, cond, &el_found) == S_OK && el_found != NULL);
                if (el_found) {
                    CHECK(uia->lpVtbl->CompareElements(uia, el_found, el_c, &same) == S_OK && same == TRUE);
                    el_found->lpVtbl->Release(el_found);
                }
                cond->lpVtbl->Release(cond);
            }

            /* COM Event handler -> UiaClientsAreListening() TRUE -> UiaRaiseAutomationEvent fires it */
            TestComEvHandler com_h = { { &k_tceh_vtbl }, 1, 0 };
            CHECK(uia->lpVtbl->AddAutomationEventHandler(uia, UIA_Invoke_InvokedEventId, el_p, TreeScope_Element, NULL, &com_h.iface) == S_OK);
            CHECK(pListening() == TRUE);
            CHECK(pRaiseEv(&g_test_prov.iface, UIA_Invoke_InvokedEventId) == S_OK);
    /* Windowless provider must NOT bypass active UiaEventAddWindow filter (M3) */
    TestUiaProv winless_prov = { { &k_tup_vtbl }, 1, NULL, L"Windowless", UIA_CustomControlTypeId };
    int simple_before_winless = g_uia_ev_simple;
    CHECK(pRaiseEv(&winless_prov.iface, UIA_Invoke_InvokedEventId) == S_OK);
    CHECK(g_uia_ev_simple == simple_before_winless);
    /* Verify UiaAddEvent rejects NULL node with E_INVALIDARG (Win10/11 parity), and node + UiaEventAddWindow rejects windowless providers */
    HUIAEVENT hev_winonly = NULL;
    CHECK(pAddEv(NULL, UIA_Invoke_InvokedEventId, test_uia_ev_cb, TreeScope_Subtree, NULL, 0, &creq, &hev_winonly) == E_INVALIDARG && !hev_winonly);
    CHECK(pAddEv(nroot, UIA_Invoke_InvokedEventId, test_uia_ev_cb, TreeScope_Subtree, NULL, 0, &creq, &hev_winonly) == S_OK && hev_winonly);
    CHECK(pEvAddWin(hev_winonly, hparent) == S_OK);
    CHECK(pRaiseEv(&winless_prov.iface, UIA_Invoke_InvokedEventId) == S_OK);
    CHECK(g_uia_ev_simple == simple_before_winless);
    CHECK(pRemEv(hev_winonly) == S_OK);
            CHECK(com_h.fired == 1);
            CHECK(uia->lpVtbl->RemoveAllEventHandlers(uia) == S_OK);
            CHECK(pListening() == FALSE);
            CHECK(com_h.refs == 1);

            /* Helpers: IntNativeArrayToSafeArray / IntSafeArrayToNativeArray / RectToVariant / CheckNotSupported */
            int in_a[3] = { 10, 20, 30 };
            SAFEARRAY *isa = NULL;
            int *out_a = NULL, out_cnt = 0;
            CHECK(uia->lpVtbl->IntNativeArrayToSafeArray(uia, in_a, 3, &isa) == S_OK && isa != NULL);
            CHECK(uia->lpVtbl->IntSafeArrayToNativeArray(uia, isa, &out_a, &out_cnt) == S_OK &&
                  out_cnt == 3 && out_a && out_a[0] == 10 && out_a[2] == 30);
            if (out_a) CoTaskMemFree(out_a);
            if (isa) SafeArrayDestroy(isa);

            RECT r_in = { 10, 20, 110, 80 }, r_out = { 0 };
            VARIANT rv; VariantInit(&rv);
            CHECK(uia->lpVtbl->RectToVariant(uia, r_in, &rv) == S_OK);
            CHECK(uia->lpVtbl->VariantToRect(uia, rv, &r_out) == S_OK &&
                  r_out.left == 10 && r_out.top == 20 && r_out.right == 110 && r_out.bottom == 80);
            VariantClear(&rv);

            /* Malformed SAFEARRAY rejection (H2) */
            SAFEARRAY *bad_i4 = SafeArrayCreateVector(VT_I4, 0, 2);
            SAFEARRAY *bad_u1 = SafeArrayCreateVector(VT_UI1, 0, 8);
            SAFEARRAY *bad_r8_2 = SafeArrayCreateVector(VT_R8, 0, 2);
            SAFEARRAY *bad_r8_3 = SafeArrayCreateVector(VT_R8, 0, 3);
            if (bad_i4 && bad_u1 && bad_r8_2 && bad_r8_3) {
                IUIAutomationCondition *bad_cond = NULL;
                CHECK(uia->lpVtbl->CreateAndConditionFromArray(uia, bad_i4, &bad_cond) == E_INVALIDARG && bad_cond == NULL);
                CHECK(uia->lpVtbl->CreateOrConditionFromArray(uia, bad_i4, &bad_cond) == E_INVALIDARG && bad_cond == NULL);

                int *bad_ints = NULL, bad_icnt = 0;
                CHECK(uia->lpVtbl->IntSafeArrayToNativeArray(uia, bad_u1, &bad_ints, &bad_icnt) == E_INVALIDARG);

                VARIANT bad_rv; VariantInit(&bad_rv);
                bad_rv.vt = VT_ARRAY | VT_R8; bad_rv.parray = bad_r8_2;
                RECT bad_rc = { 0 };
                CHECK(uia->lpVtbl->VariantToRect(uia, bad_rv, &bad_rc) == E_INVALIDARG);

                RECT *bad_rcs = NULL; int bad_rcnt = 0;
                CHECK(uia->lpVtbl->SafeArrayToRectNativeArray(uia, bad_u1, &bad_rcs, &bad_rcnt) == E_INVALIDARG);
                CHECK(uia->lpVtbl->SafeArrayToRectNativeArray(uia, bad_r8_3, &bad_rcs, &bad_rcnt) == E_INVALIDARG);
            }
            if (bad_i4) SafeArrayDestroy(bad_i4);
            if (bad_u1) SafeArrayDestroy(bad_u1);
            if (bad_r8_2) SafeArrayDestroy(bad_r8_2);
            if (bad_r8_3) SafeArrayDestroy(bad_r8_3);

            /* Null out-pointer checks return E_POINTER (L3) */
            CHECK(el_p->lpVtbl->GetCachedParent(el_p, NULL) == E_POINTER);
            CHECK(el_p->lpVtbl->GetCachedChildren(el_p, NULL) == E_POINTER);
            CHECK(el_p->lpVtbl->get_CurrentLabeledBy(el_p, NULL) == E_POINTER);
            CHECK(el_p->lpVtbl->get_CurrentControllerFor(el_p, NULL) == E_POINTER);
            CHECK(el_p->lpVtbl->get_CurrentDescribedBy(el_p, NULL) == E_POINTER);
            CHECK(el_p->lpVtbl->get_CurrentFlowsTo(el_p, NULL) == E_POINTER);

            IUnknown *rns = NULL;
            CHECK(uia->lpVtbl->get_ReservedNotSupportedValue(uia, &rns) == S_OK && rns == ns);
            VARIANT nsv; VariantInit(&nsv); nsv.vt = VT_UNKNOWN; nsv.punkVal = rns;
            BOOL is_ns = FALSE;
            CHECK(uia->lpVtbl->CheckNotSupported(uia, nsv, &is_ns) == S_OK && is_ns == TRUE);
        }
        /* CLSID_CUIAutomation (v1) must NOT expose IID_IUIAutomation2 (H3) */
        IUIAutomation2 *no_v2 = NULL;
        CHECK(uia->lpVtbl->QueryInterface(uia, &IID_IUIAutomation2, (void **)&no_v2) == E_NOINTERFACE && no_v2 == NULL);
        if (el_p) el_p->lpVtbl->Release(el_p);
        if (el_c) el_c->lpVtbl->Release(el_c);
        uia->lpVtbl->Release(uia);
    }
    /* CLSID_CUIAutomation8 exposes IID_IUIAutomation2 + AutoSetFocus/ConnectionTimeout/TransactionTimeout (H3) */
    IUIAutomation2 *uia2 = NULL;
    CHECK(CoCreateInstance(&CLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation2, (void **)&uia2) == S_OK && uia2 != NULL);
    if (uia2) {
        BOOL asf = FALSE;
        DWORD ct = 0, tt = 0;
        CHECK(uia2->lpVtbl->get_AutoSetFocus(uia2, NULL) == E_POINTER);
        CHECK(uia2->lpVtbl->get_ConnectionTimeout(uia2, NULL) == E_POINTER);
        CHECK(uia2->lpVtbl->get_TransactionTimeout(uia2, NULL) == E_POINTER);
        CHECK(uia2->lpVtbl->get_AutoSetFocus(uia2, &asf) == S_OK && asf == TRUE);
        CHECK(uia2->lpVtbl->put_AutoSetFocus(uia2, FALSE) == S_OK);
        CHECK(uia2->lpVtbl->get_AutoSetFocus(uia2, &asf) == S_OK && asf == FALSE);
        CHECK(uia2->lpVtbl->get_ConnectionTimeout(uia2, &ct) == S_OK && ct == 2000);
        CHECK(uia2->lpVtbl->put_ConnectionTimeout(uia2, 4500) == S_OK);
        CHECK(uia2->lpVtbl->get_ConnectionTimeout(uia2, &ct) == S_OK && ct == 4500);
        CHECK(uia2->lpVtbl->get_TransactionTimeout(uia2, &tt) == S_OK && tt == 20000);
        CHECK(uia2->lpVtbl->put_TransactionTimeout(uia2, 12345) == S_OK);
        CHECK(uia2->lpVtbl->get_TransactionTimeout(uia2, &tt) == S_OK && tt == 12345);
        IUIAutomation *uia8_base = NULL;
        CHECK(uia2->lpVtbl->QueryInterface(uia2, &IID_IUIAutomation, (void **)&uia8_base) == S_OK && uia8_base != NULL);
        if (uia8_base) uia8_base->lpVtbl->Release(uia8_base);
        uia2->lpVtbl->Release(uia2);
    }
    CoUninitialize();

    /* UiaDisconnectProvider releases tracked references cleanly & invalidates nodes */
    CHECK(pDisc(&g_test_prov.iface) == S_OK);
    CHECK(g_test_prov.refs == 1);
    CHECK(pGetPropVal(nparent, UIA_NamePropertyId, &pv) == (HRESULT)UIA_E_ELEMENTNOTAVAILABLE);
    CHECK(pDiscAll() == S_OK);

    CHECK(pNodeRel(nparent) == TRUE);
    CHECK(pNodeRel(nchild) == TRUE);
    CHECK(pNodeRel(nroot) == TRUE);
    CHECK(pNodeRel((HUIANODE)(ULONG_PTR)0x1234) == FALSE);

    g_test_prov.hwnd = NULL;
    DestroyWindow(hchild);
    DestroyWindow(hparent);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    FreeLibrary(huia);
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
    test_propsys_topic408();
    test_oleacc();
    test_coremessaging_and_twinapi();
    test_ninput();
    test_uiautomation();
    FreeLibrary(hpropsys);
    if (fail) { fprintf(stderr, "PROPSYS FAIL (%d)\n", fail); return 1; }
    printf("PROPSYS OK\n");
    return 0;
}
