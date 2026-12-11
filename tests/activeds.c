/* activeds.dll (src/activeds.cpp): the ADSI helpers. Its ordinals (WiX's util custom action DLL imports ADsGetObject
 * by ordinal 3: without activeds the .NET 10 runtime's packages failed to install, review N3), memory and string
 * helpers, the per-thread last error, binary encoding, variant arrays, enumerators over a container, and path opening
 * with no provider registered. Prints ACTIVEDS OK. */
#define COBJMACROS
#include <windows.h>
#include <activeds.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- a container of three items for the enumerator helpers (IADsContainer: get__NewEnum is slot 8) */
static LONG enum_refs, cont_refs;
static ULONG enum_pos;
static HRESULT WINAPI en_qi(IEnumVARIANT *t, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumVARIANT)) { *o = t; InterlockedIncrement(&enum_refs); return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI en_addref(IEnumVARIANT *t) { return (ULONG)InterlockedIncrement(&enum_refs); }
static ULONG WINAPI en_release(IEnumVARIANT *t) { return (ULONG)InterlockedDecrement(&enum_refs); }
static HRESULT WINAPI en_next(IEnumVARIANT *t, ULONG n, VARIANT *v, ULONG *got)
{
    ULONG i = 0;
    for (; i < n && enum_pos < 3; i++, enum_pos++) { VariantInit(&v[i]); V_VT(&v[i]) = VT_I4; V_I4(&v[i]) = 10 + (LONG)enum_pos; }
    if (got) *got = i;
    return i == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI en_skip(IEnumVARIANT *t, ULONG n) { return E_NOTIMPL; }
static HRESULT WINAPI en_reset(IEnumVARIANT *t) { enum_pos = 0; return S_OK; }
static HRESULT WINAPI en_clone(IEnumVARIANT *t, IEnumVARIANT **o) { return E_NOTIMPL; }
static IEnumVARIANTVtbl en_vtbl = { en_qi, en_addref, en_release, en_next, en_skip, en_reset, en_clone };
static IEnumVARIANT the_enum = { &en_vtbl };

static HRESULT new_enum_hr = S_OK;
static HRESULT WINAPI ct_qi(void *t, REFIID iid, void **o) { *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ct_addref(void *t) { return (ULONG)InterlockedIncrement(&cont_refs); }
static ULONG WINAPI ct_release(void *t) { return (ULONG)InterlockedDecrement(&cont_refs); }
static HRESULT WINAPI ct_notimpl(void *t) { return E_NOTIMPL; }
static HRESULT WINAPI ct_count(void *t, LONG *n) { *n = 3; return S_OK; }
static HRESULT WINAPI ct_newenum(void *t, IUnknown **out)
{
    if (new_enum_hr != S_OK) { *out = NULL; return new_enum_hr; }
    InterlockedIncrement(&enum_refs);
    *out = (IUnknown *)&the_enum;
    return S_OK;
}
static void *ct_vtbl[] = { ct_qi, ct_addref, ct_release, ct_notimpl, ct_notimpl, ct_notimpl, ct_notimpl, ct_count, ct_newenum };
static struct { void **vtbl; } the_container = { ct_vtbl };

static DWORD WINAPI other_thread(void *p)
{
    DWORD err = 1;
    WCHAR text[16] = L"x", prov[16] = L"x";
    HRESULT hr = ADsGetLastError(&err, text, 16, prov, 16);
    return hr == S_OK && err == 0 && !text[0] && !prov[0];
}

int main(void)
{
    HMODULE h = LoadLibraryA("activeds.dll");
    CHECK(h != NULL);
    /* the ordinals programs import (WiX: #3) */
    CHECK(GetProcAddress(h, (LPCSTR)3) == GetProcAddress(h, "ADsGetObject") && GetProcAddress(h, "ADsGetObject"));
    CHECK(GetProcAddress(h, (LPCSTR)9) == GetProcAddress(h, "ADsOpenObject"));
    CHECK(GetProcAddress(h, (LPCSTR)14) == GetProcAddress(h, "AllocADsMem"));
    CHECK(GetProcAddress(h, (LPCSTR)20) == GetProcAddress(h, "ADsEncodeBinaryData"));

    /* AllocADsMem / FreeADsMem / ReallocADsMem: zeroed LocalAlloc memory */
    BYTE *m = AllocADsMem(16);
    CHECK(m != NULL);
    int zero = 1;
    for (int i = 0; m && i < 16; i++) zero &= m[i] == 0;
    CHECK(zero);
    CHECK(m && LocalSize(m) >= 16);
    if (m) memcpy(m, "0123456789abcdef", 16);
    BYTE *g = ReallocADsMem(m, 16, 32);
    CHECK(g && !memcmp(g, "0123456789abcdef", 16) && g[16] == 0 && g[31] == 0);
    BYTE *s = ReallocADsMem(g, 32, 4);
    CHECK(s && !memcmp(s, "0123", 4));
    CHECK(FreeADsMem(s));
    void *z = AllocADsMem(0);
    CHECK(z != NULL);
    CHECK(FreeADsMem(z));
    CHECK(FreeADsMem(NULL));
    void *fresh = ReallocADsMem(NULL, 0, 8);   /* no old block */
    CHECK(fresh != NULL);
    FreeADsMem(fresh);

    /* AllocADsStr / FreeADsStr / ReallocADsStr */
    CHECK(AllocADsStr(NULL) == NULL);
    WCHAR *str = AllocADsStr((LPWSTR)L"hello");
    CHECK(str && !wcscmp(str, L"hello"));
    CHECK(ReallocADsStr(&str, (LPWSTR)L"a longer string"));
    CHECK(str && !wcscmp(str, L"a longer string"));
    CHECK(ReallocADsStr(&str, NULL) && str == NULL);   /* NULL: no string */
    CHECK(!ReallocADsStr(NULL, (LPWSTR)L"x"));
    CHECK(FreeADsStr(AllocADsStr((LPWSTR)L"")));

    /* ADsSetLastError / ADsGetLastError: per thread, truncated to the buffers */
    DWORD err = 99;
    WCHAR text[64], prov[8];
    CHECK(ADsGetLastError(&err, text, 64, prov, 8) == S_OK && err == 0 && !text[0] && !prov[0]);   /* nothing set yet */
    ADsSetLastError(ERROR_ACCESS_DENIED, (LPWSTR)L"no access here", (LPWSTR)L"LDAP provider");
    CHECK(ADsGetLastError(&err, text, 64, prov, 8) == S_OK && err == ERROR_ACCESS_DENIED && !wcscmp(text, L"no access here") && !wcscmp(prov, L"LDAP pr"));
    CHECK(ADsGetLastError(&err, text, 3, NULL, 0) == S_OK && !wcscmp(text, L"no"));
    CHECK(ADsGetLastError(NULL, text, 64, prov, 8) == E_ADS_BAD_PARAMETER);
    CHECK(ADsGetLastError(&err, NULL, 64, prov, 8) == E_ADS_BAD_PARAMETER);
    HANDLE th = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    DWORD tr = 0;
    WaitForSingleObject(th, INFINITE); GetExitCodeThread(th, &tr); CloseHandle(th);
    CHECK(tr == 1);   /* another thread does not see this thread's error */
    ADsSetLastError(0, NULL, NULL);
    CHECK(ADsGetLastError(&err, text, 64, prov, 8) == S_OK && err == 0 && !text[0] && !prov[0]);

    /* ADsEncodeBinaryData: "\xx" per byte */
    BYTE bin[3] = { 0x00, 0xAB, 0x7F };
    LPWSTR enc = NULL;
    CHECK(ADsEncodeBinaryData(bin, 3, &enc) == S_OK && enc && !wcscmp(enc, L"\\00\\ab\\7f"));
    FreeADsMem(enc);
    enc = (LPWSTR)1;
    CHECK(ADsEncodeBinaryData(bin, 0, &enc) == S_OK && enc && !enc[0]);
    FreeADsMem(enc);
    CHECK(ADsEncodeBinaryData(bin, 3, NULL) == E_ADS_BAD_PARAMETER);
    CHECK(ADsEncodeBinaryData(NULL, 3, &enc) == E_ADS_BAD_PARAMETER);

    /* ADsBuildVarArrayStr / ADsBuildVarArrayInt */
    VARIANT v;
    CHECK(ADsBuildVarArrayStr(NULL, 0, NULL) == E_ADS_BAD_PARAMETER);
    CHECK(ADsBuildVarArrayInt(NULL, 0, NULL) == E_ADS_BAD_PARAMETER);
    CHECK(ADsBuildVarArrayStr(NULL, 2, &v) == E_ADS_BAD_PARAMETER);
    CHECK(ADsBuildVarArrayStr(NULL, 0, &v) == S_OK && V_VT(&v) == (VT_ARRAY | VT_VARIANT));
    LONG lb = 1, ub = 1;
    CHECK(SafeArrayGetLBound(V_ARRAY(&v), 1, &lb) == S_OK && lb == 0 && SafeArrayGetUBound(V_ARRAY(&v), 1, &ub) == S_OK && ub == -1);
    VariantClear(&v);
    LPWSTR strs[2] = { (LPWSTR)L"one", (LPWSTR)L"two" };
    CHECK(ADsBuildVarArrayStr(strs, 2, &v) == S_OK && V_VT(&v) == (VT_ARRAY | VT_VARIANT));
    VARIANT item;
    LONG i1 = 1;
    VariantInit(&item);
    CHECK(SafeArrayGetElement(V_ARRAY(&v), &i1, &item) == S_OK && V_VT(&item) == VT_BSTR && !wcscmp(V_BSTR(&item), L"two"));
    VariantClear(&item);
    VariantClear(&v);
    DWORD ints[3] = { 5, 0xFFFFFFFF, 7 };
    CHECK(ADsBuildVarArrayInt(ints, 3, &v) == S_OK);
    LONG i2 = 1;
    CHECK(SafeArrayGetElement(V_ARRAY(&v), &i2, &item) == S_OK && V_VT(&item) == VT_I4 && V_I4(&item) == -1);
    VariantClear(&v);

    /* ADsBuildEnumerator / ADsEnumerateNext / ADsFreeEnumerator over the container */
    IEnumVARIANT *en = (IEnumVARIANT *)1;
    CHECK(ADsBuildEnumerator((IADsContainer *)&the_container, &en) == S_OK && en == &the_enum && enum_refs == 1);
    VARIANT vs[2];
    ULONG got = 0;
    CHECK(ADsEnumerateNext(en, 2, vs, &got) == S_OK && got == 2 && V_I4(&vs[0]) == 10 && V_I4(&vs[1]) == 11);
    CHECK(ADsEnumerateNext(en, 2, vs, &got) == S_FALSE && got == 1 && V_I4(&vs[0]) == 12);
    CHECK(ADsEnumerateNext(en, 1, NULL, &got) == E_ADS_BAD_PARAMETER);
    CHECK(ADsFreeEnumerator(en) == S_OK && enum_refs == 0);
    CHECK(ADsFreeEnumerator(NULL) == E_ADS_BAD_PARAMETER);
    CHECK(ADsBuildEnumerator(NULL, &en) == E_ADS_BAD_PARAMETER);
    CHECK(ADsBuildEnumerator((IADsContainer *)&the_container, NULL) == E_ADS_BAD_PARAMETER);
    new_enum_hr = E_ACCESSDENIED;
    en = (IEnumVARIANT *)1;
    CHECK(ADsBuildEnumerator((IADsContainer *)&the_container, &en) == E_ACCESSDENIED && en == NULL);   /* the container's error */
    CHECK(cont_refs == 0);

    /* ADsOpenObject / ADsGetObject: unregistered provider vs built-in LDAPNamespace & syntax errors */
    void *obj = (void *)1;
    CHECK(ADsGetObject(L"TTUNREG://CN=Users,DC=example,DC=com", &IID_IADs, &obj) == E_ADS_BAD_PATHNAME && obj == NULL);
    obj = (void *)1;
    CHECK(ADsOpenObject(L"WinNT://localhost", L"user", L"pw", ADS_SECURE_AUTHENTICATION, &IID_IADs, &obj) == E_ADS_BAD_PATHNAME && obj == NULL);
    CHECK(ADsOpenObject(L"no colon", NULL, NULL, 0, &IID_IADs, &obj) == MK_E_SYNTAX);
    CHECK(ADsOpenObject(L":nothing", NULL, NULL, 0, &IID_IADs, &obj) == E_ADS_BAD_PATHNAME);
    CHECK(ADsOpenObject(NULL, NULL, NULL, 0, &IID_IADs, &obj) == E_INVALIDARG);
    CHECK(ADsOpenObject(L"LDAP://x", NULL, NULL, 0, NULL, &obj) == E_INVALIDARG);
    CHECK(ADsOpenObject(L"LDAP://x", NULL, NULL, 0, &IID_IADs, NULL) == E_INVALIDARG);
    CHECK(ADsGetObject(NULL, &IID_IADs, &obj) == E_INVALIDARG);
    /* a provider registered under a ProgID that is not: E_FAIL, as Wine (Windows documents no value) */
    HKEY k;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\ADs\\Providers\\TTNOPROG", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS) {
        CHECK(RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)"TitaniaTest.NoSuchProvider", 27) == ERROR_SUCCESS);
        RegCloseKey(k);
        obj = (void *)1;
        CHECK(ADsOpenObject(L"TTNOPROG://x", NULL, NULL, 0, &IID_IADs, &obj) == E_FAIL && obj == NULL);
        RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\ADs\\Providers\\TTNOPROG");
    } else CHECK(!"cannot create the provider key");

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("ACTIVEDS OK\n");
    return 0;
}
