/*
 * Dual-arch regression tests for Bug Hunt 71 Domain-2 Part A:
 *   - H71-AV-03: StdMarshal (GetUnmarshalClass, GetMarshalSizeMax),
 *     Registrar (AddReplacement, StringRegister, StringUnregister, FileRegister)
 *   - H71-AV-04: GetFontResourceInfoW (RO/unmapped size & buffer, valid queries)
 *   - H71-AV-05: Post-alloc RO output faults (NetApiBufferAllocate, AuditQuerySystemPolicy,
 *     LsaLookupNames/2, LogonUserExW, CredUIReadSSOCredW/A,
 *     IApplicationAssociationRegistration::QueryCurrentDefault,
 *     IUIAutomation::IntSafeArrayToNativeArray) & TOCTOU-free guest strings
 *     (FindActCtxSectionStringW/A, LookupPrivilegeValueW/A, cabinet Extract,
 *     LoadImageW/LoadIconW)
 *   - H71-LIM-01: Unbounded long strings (>32768 chars) in FindActCtxSectionStringW/A
 *     and cabinet Extract
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <uiautomationclient.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_unmapped = NULL;
static BYTE *g_ro_page = NULL;

/* Minimal IUnknown implementation for CoGetStandardMarshal */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT STDMETHODCALLTYPE dummy_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dummy_addref(IUnknown *This)
{
    return (ULONG)InterlockedIncrement(&((DummyUnk *)This)->refs);
}
static ULONG STDMETHODCALLTYPE dummy_release(IUnknown *This)
{
    return (ULONG)InterlockedDecrement(&((DummyUnk *)This)->refs);
}
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* IRegistrar vtable matching atl.cpp */
static const CLSID CLSID_Registrar_T = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
static const IID   IID_IRegistrar_T  = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };

typedef struct IRegistrar_T IRegistrar_T;
typedef struct IRegistrarVtbl_T {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IRegistrar_T *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IRegistrar_T *);
    ULONG   (STDMETHODCALLTYPE *Release)(IRegistrar_T *);
    HRESULT (STDMETHODCALLTYPE *AddReplacement)(IRegistrar_T *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *ClearReplacements)(IRegistrar_T *);
    HRESULT (STDMETHODCALLTYPE *ResourceRegisterSz)(IRegistrar_T *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *ResourceUnregisterSz)(IRegistrar_T *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *FileRegister)(IRegistrar_T *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *FileUnregister)(IRegistrar_T *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *StringRegister)(IRegistrar_T *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *StringUnregister)(IRegistrar_T *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *ResourceRegister)(IRegistrar_T *, LPCWSTR, UINT, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *ResourceUnregister)(IRegistrar_T *, LPCWSTR, UINT, LPCWSTR);
} IRegistrarVtbl_T;
struct IRegistrar_T { const IRegistrarVtbl_T *lpVtbl; };

/* IApplicationAssociationRegistration vtable matching shell_ext.cpp */
static const CLSID CLSID_AAR_T = { 0x591209C7, 0x767B, 0x42B2, { 0x9F, 0xBA, 0x44, 0xEE, 0x46, 0x15, 0xF2, 0xC7 } };
static const IID   IID_AAR_T   = { 0x4E530B0A, 0xE611, 0x4C77, { 0xA3, 0xAC, 0x90, 0x31, 0xD0, 0x22, 0x28, 0x1B } };

typedef struct IAAR_T IAAR_T;
typedef struct IAARVtbl_T {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAAR_T *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IAAR_T *);
    ULONG   (STDMETHODCALLTYPE *Release)(IAAR_T *);
    HRESULT (STDMETHODCALLTYPE *QueryCurrentDefault)(IAAR_T *, LPCWSTR, int, int, LPWSTR *);
} IAARVtbl_T;
struct IAAR_T { const IAARVtbl_T *lpVtbl; };

static void test_stdmarshal(void)
{
    DummyUnk unk = { &g_dummy_vtbl, 1 };
    IMarshal *pm = NULL;
    HRESULT hr = CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &pm);
    CHECK(hr == S_OK && pm != NULL, "CoGetStandardMarshal hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !pm) return;

    hr = IMarshal_GetUnmarshalClass(pm, &IID_IUnknown, &unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_ro_page);
    CHECK(hr == E_POINTER, "StdMarshal::GetUnmarshalClass(RO) hr=%#lx", (unsigned long)hr);
    hr = IMarshal_GetUnmarshalClass(pm, &IID_IUnknown, &unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_unmapped);
    CHECK(hr == E_POINTER, "StdMarshal::GetUnmarshalClass(unmapped) hr=%#lx", (unsigned long)hr);

    CLSID cid;
    memset(&cid, 0, sizeof(cid));
    hr = IMarshal_GetUnmarshalClass(pm, &IID_IUnknown, &unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &cid);
    CHECK(hr == S_OK, "StdMarshal::GetUnmarshalClass(valid) hr=%#lx", (unsigned long)hr);

    hr = IMarshal_GetMarshalSizeMax(pm, &IID_IUnknown, &unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_ro_page);
    CHECK(hr == E_POINTER, "StdMarshal::GetMarshalSizeMax(RO) hr=%#lx", (unsigned long)hr);
    hr = IMarshal_GetMarshalSizeMax(pm, &IID_IUnknown, &unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_unmapped);
    CHECK(hr == E_POINTER, "StdMarshal::GetMarshalSizeMax(unmapped) hr=%#lx", (unsigned long)hr);

    DWORD sz = 0;
    hr = IMarshal_GetMarshalSizeMax(pm, &IID_IUnknown, &unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sz);
    CHECK(hr == S_OK && sz == 216u, "StdMarshal::GetMarshalSizeMax(valid) hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    IMarshal_Release(pm);
}

static void test_registrar(void)
{
    IRegistrar_T *reg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Registrar_T, NULL, CLSCTX_ALL, &IID_IRegistrar_T, (void **)&reg);
    CHECK(hr == S_OK && reg != NULL, "CoCreateInstance Registrar hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !reg) return;

    hr = reg->lpVtbl->AddReplacement(reg, (LPCWSTR)g_unmapped, L"val");
    CHECK(hr == E_POINTER, "Registrar::AddReplacement(unmapped key) hr=%#lx", (unsigned long)hr);
    hr = reg->lpVtbl->AddReplacement(reg, L"key", (LPCWSTR)g_unmapped);
    CHECK(hr == E_POINTER, "Registrar::AddReplacement(unmapped val) hr=%#lx", (unsigned long)hr);
    hr = reg->lpVtbl->StringRegister(reg, (LPCWSTR)g_unmapped);
    CHECK(hr == E_POINTER, "Registrar::StringRegister(unmapped) hr=%#lx", (unsigned long)hr);
    hr = reg->lpVtbl->StringUnregister(reg, (LPCWSTR)g_unmapped);
    CHECK(hr == E_POINTER, "Registrar::StringUnregister(unmapped) hr=%#lx", (unsigned long)hr);
    hr = reg->lpVtbl->FileRegister(reg, (LPCWSTR)g_unmapped);
    CHECK(hr == E_POINTER, "Registrar::FileRegister(unmapped) hr=%#lx", (unsigned long)hr);

    hr = reg->lpVtbl->AddReplacement(reg, L"H71KEY", L"H71VAL");
    CHECK(hr == S_OK, "Registrar::AddReplacement(valid) hr=%#lx", (unsigned long)hr);
    hr = reg->lpVtbl->ClearReplacements(reg);
    CHECK(hr == S_OK, "Registrar::ClearReplacements hr=%#lx", (unsigned long)hr);

    reg->lpVtbl->Release(reg);
}

static void test_get_font_resource_info(void)
{
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *pfn_gfri)(LPCWSTR, DWORD *, LPVOID, DWORD);
    pfn_gfri gfri = hgdi ? (pfn_gfri)GetProcAddress(hgdi, "GetFontResourceInfoW") : NULL;
    CHECK(gfri != NULL, "GetFontResourceInfoW exported");
    if (!gfri) return;

    SetLastError(0);
    CHECK(!gfri(L"TestFont", (DWORD *)g_ro_page, NULL, 1), "GetFontResourceInfoW(RO size)");
    SetLastError(0);
    CHECK(!gfri(L"TestFont", (DWORD *)g_unmapped, NULL, 1), "GetFontResourceInfoW(unmapped size)");

    DWORD sz = 64;
    SetLastError(0);
    CHECK(!gfri((LPCWSTR)g_unmapped, &sz, NULL, 1) && GetLastError() == ERROR_NOACCESS,
          "GetFontResourceInfoW(unmapped name) gle=%lu", (unsigned long)GetLastError());

    /* RO buffer on types 1, 2, 3, 4 must fail cleanly with ERROR_NOACCESS */
    for (DWORD t = 1; t <= 4; t++) {
        sz = 256;
        SetLastError(0);
        BOOL r = gfri(L"TestFont", &sz, g_ro_page, t);
        CHECK(!r && GetLastError() == ERROR_NOACCESS,
              "GetFontResourceInfoW(RO buf, type=%lu) r=%d gle=%lu", (unsigned long)t, (int)r, (unsigned long)GetLastError());
    }

    /* Valid queries */
    WCHAR desc[32] = { 0 };
    sz = sizeof(desc);
    CHECK(gfri(L"TestFont", &sz, desc, 1) && wcscmp(desc, L"TestFont") == 0, "GetFontResourceInfoW(type=1 valid)");
    BOOL is_tt = FALSE;
    sz = sizeof(is_tt);
    CHECK(gfri(L"TestFont", &sz, &is_tt, 3) && is_tt == TRUE, "GetFontResourceInfoW(type=3 valid)");
}

static void test_post_alloc_ro_outputs(void)
{
    /* 1. netapi32: NetApiBufferAllocate */
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "LoadLibrary netapi32");
    if (hnet) {
        typedef DWORD (WINAPI *pfn_nba)(DWORD, LPVOID *);
        typedef DWORD (WINAPI *pfn_nbf)(LPVOID);
        pfn_nba nba = (pfn_nba)GetProcAddress(hnet, "NetApiBufferAllocate");
        pfn_nbf nbf = (pfn_nbf)GetProcAddress(hnet, "NetApiBufferFree");
        CHECK(nba != NULL && nbf != NULL, "NetApiBufferAllocate/Free");
        if (nba && nbf) {
            CHECK(nba(64, (LPVOID *)g_ro_page) == ERROR_NOACCESS, "NetApiBufferAllocate(RO)");
            CHECK(nba(64, (LPVOID *)g_unmapped) == ERROR_NOACCESS, "NetApiBufferAllocate(unmapped)");
            LPVOID p = NULL;
            CHECK(nba(64, &p) == 0 && p != NULL, "NetApiBufferAllocate(valid)");
            if (p) CHECK(nbf(p) == 0, "NetApiBufferFree");
        }
    }

    /* 2. advapi32: AuditQuerySystemPolicy & LogonUserExW */
    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    if (hadv) {
        typedef BOOL (WINAPI *pfn_aqsp)(const GUID *, ULONG, void **);
        pfn_aqsp aqsp = (pfn_aqsp)GetProcAddress(hadv, "AuditQuerySystemPolicy");
        if (aqsp) {
            GUID sub = { 0x0CCE9215, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
            CHECK(!aqsp(&sub, 1, (void **)g_ro_page), "AuditQuerySystemPolicy(RO out)");
            void *pol = NULL;
            if (aqsp(&sub, 1, &pol) && pol) {
                typedef void (WINAPI *pfn_af)(void *);
                pfn_af af = (pfn_af)GetProcAddress(hadv, "AuditFree");
                if (af) af(pol);
            }
        }

        typedef BOOL (WINAPI *pfn_luex)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, HANDLE *, void **, void **, DWORD *, void *);
        pfn_luex luex = (pfn_luex)GetProcAddress(hadv, "LogonUserExW");
        if (luex) {
            HANDLE tok = NULL;
            DWORD plen = 0;
            CHECK(!luex(L"user", L".", L"pass", 2, 0, &tok, (void **)g_ro_page, NULL, NULL, NULL),
                  "LogonUserExW(RO ppLogonSid)");
            CHECK(!luex(L"user", L".", L"pass", 2, 0, &tok, NULL, (void **)g_ro_page, &plen, NULL),
                  "LogonUserExW(RO ppProfileBuffer)");
        }
    }

    /* 3. credui: CredUIStoreSSOCredW + CredUIReadSSOCredW/A */
    HMODULE hcred = LoadLibraryA("credui.dll");
    CHECK(hcred != NULL, "LoadLibrary credui");
    if (hcred) {
        typedef DWORD (WINAPI *pfn_store)(LPCWSTR, LPCWSTR, LPCWSTR, BOOL);
        typedef DWORD (WINAPI *pfn_readw)(LPCWSTR, LPWSTR *);
        typedef DWORD (WINAPI *pfn_reada)(LPCSTR, LPSTR *);
        pfn_store st = (pfn_store)GetProcAddress(hcred, "CredUIStoreSSOCredW");
        pfn_readw rw = (pfn_readw)GetProcAddress(hcred, "CredUIReadSSOCredW");
        pfn_reada ra = (pfn_reada)GetProcAddress(hcred, "CredUIReadSSOCredA");
        if (st && rw && ra) {
            CHECK(st(L"h71realm", L"h71user", L"h71pass", TRUE) == ERROR_SUCCESS, "CredUIStoreSSOCredW");
            CHECK(rw(L"h71realm", (LPWSTR *)g_ro_page) != ERROR_SUCCESS, "CredUIReadSSOCredW(RO)");
            CHECK(ra("h71realm", (LPSTR *)g_ro_page) != ERROR_SUCCESS, "CredUIReadSSOCredA(RO)");
            LPWSTR uw = NULL;
            CHECK(rw(L"h71realm", &uw) == ERROR_SUCCESS && uw && wcscmp(uw, L"h71user") == 0, "CredUIReadSSOCredW(valid)");
            if (uw) LocalFree(uw);
            LPSTR ua = NULL;
            CHECK(ra("h71realm", &ua) == ERROR_SUCCESS && ua && strcmp(ua, "h71user") == 0, "CredUIReadSSOCredA(valid)");
            if (ua) LocalFree(ua);
        }
    }

    /* 4. shell32: IApplicationAssociationRegistration::QueryCurrentDefault */
    IAAR_T *aar = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AAR_T, NULL, CLSCTX_ALL, &IID_AAR_T, (void **)&aar);
    if (hr == S_OK && aar) {
        hr = aar->lpVtbl->QueryCurrentDefault(aar, L".txt", 0, 1, (LPWSTR *)g_ro_page);
        CHECK(hr == E_POINTER, "IAAR::QueryCurrentDefault(RO) hr=%#lx", (unsigned long)hr);
        aar->lpVtbl->Release(aar);
    }

    /* 5. uiautomationcore: IUIAutomation::IntSafeArrayToNativeArray */
    IUIAutomation *uia = NULL;
    hr = CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_ALL, &IID_IUIAutomation, (void **)&uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance CUIAutomation hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && uia) {
        int vals[3] = { 10, 20, 30 };
        SAFEARRAY *sa = NULL;
        hr = uia->lpVtbl->IntNativeArrayToSafeArray(uia, vals, 3, &sa);
        CHECK(hr == S_OK && sa != NULL, "IntNativeArrayToSafeArray hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && sa) {
            int cnt = 0;
            int *arr = NULL;
            CHECK(uia->lpVtbl->IntSafeArrayToNativeArray(uia, sa, (int **)g_ro_page, &cnt) == E_POINTER,
                  "IntSafeArrayToNativeArray(RO arr)");
            CHECK(uia->lpVtbl->IntSafeArrayToNativeArray(uia, sa, &arr, (int *)g_ro_page) == E_POINTER,
                  "IntSafeArrayToNativeArray(RO cnt)");
            hr = uia->lpVtbl->IntSafeArrayToNativeArray(uia, sa, &arr, &cnt);
            CHECK(hr == S_OK && cnt == 3 && arr != NULL && arr[0] == 10 && arr[2] == 30,
                  "IntSafeArrayToNativeArray(valid) hr=%#lx cnt=%d", (unsigned long)hr, cnt);
            if (arr) CoTaskMemFree(arr);
            SafeArrayDestroy(sa);
        }
        uia->lpVtbl->Release(uia);
    }
}

static void test_toctou_and_long_strings(void)
{
    /* 1. actctx: FindActCtxSectionStringW/A (unmapped + >32768 chars) */
    ACTCTX_SECTION_KEYED_DATA kd;
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);

    SetLastError(0);
    CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, (LPCWSTR)g_unmapped, &kd) &&
          GetLastError() == ERROR_NOACCESS,
          "FindActCtxSectionStringW(unmapped) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, (LPCSTR)g_unmapped, &kd) &&
          GetLastError() == ERROR_NOACCESS,
          "FindActCtxSectionStringA(unmapped) gle=%lu", (unsigned long)GetLastError());

    /* >32768-char string: must NOT fail with ERROR_NOACCESS from the old 32768 cap */
    const size_t big_n = 40000;
    WCHAR *big_w = (WCHAR *)malloc((big_n + 1) * sizeof(WCHAR));
    char *big_a = (char *)malloc(big_n + 1);
    CHECK(big_w != NULL && big_a != NULL, "alloc big strings");
    if (big_w && big_a) {
        for (size_t i = 0; i < big_n; i++) { big_w[i] = L'x'; big_a[i] = 'x'; }
        big_w[big_n] = 0;
        big_a[big_n] = 0;

        SetLastError(0);
        CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, big_w, &kd),
              "FindActCtxSectionStringW(long)");
        CHECK(GetLastError() != ERROR_NOACCESS,
              "FindActCtxSectionStringW(long) rejected by cap gle=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(!FindActCtxSectionStringA(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, big_a, &kd),
              "FindActCtxSectionStringA(long)");
        CHECK(GetLastError() != ERROR_NOACCESS,
              "FindActCtxSectionStringA(long) rejected by cap gle=%lu", (unsigned long)GetLastError());

        /* 2. cabinet: Extract (unmapped + >32768 chars) */
        HMODULE hcab = LoadLibraryA("cabinet.dll");
        if (hcab) {
            typedef HRESULT (WINAPI *pfn_extract)(void *, LPCSTR);
            pfn_extract pext = (pfn_extract)GetProcAddress(hcab, "Extract");
            if (pext) {
                BYTE sess[1024];
                memset(sess, 0, sizeof(sess));
                CHECK(pext(sess, (LPCSTR)g_unmapped) == E_INVALIDARG, "cabinet Extract(unmapped)");
                HRESULT hr_big = pext(sess, big_a);
                CHECK(hr_big != E_INVALIDARG, "cabinet Extract(long) hit old 32768 cap hr=%#lx", (unsigned long)hr_big);
            }
        }
    }
    free(big_w);
    free(big_a);

    /* 3. security: LookupPrivilegeValueW/A */
    LUID luid;
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW((LPCWSTR)g_unmapped, L"SeDebugPrivilege", &luid) &&
          GetLastError() == ERROR_NOACCESS,
          "LookupPrivilegeValueW(unmapped sys) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW(NULL, (LPCWSTR)g_unmapped, &luid) &&
          GetLastError() == ERROR_NOACCESS,
          "LookupPrivilegeValueW(unmapped name) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueA((LPCSTR)g_unmapped, "SeDebugPrivilege", &luid) &&
          GetLastError() == ERROR_NOACCESS,
          "LookupPrivilegeValueA(unmapped sys) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueA(NULL, (LPCSTR)g_unmapped, &luid) &&
          GetLastError() == ERROR_NOACCESS,
          "LookupPrivilegeValueA(unmapped name) gle=%lu", (unsigned long)GetLastError());

    luid.LowPart = 0; luid.HighPart = 0;
    CHECK(LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid) && luid.LowPart != 0,
          "LookupPrivilegeValueW(valid)");
    luid.LowPart = 0; luid.HighPart = 0;
    CHECK(LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid) && luid.LowPart != 0,
          "LookupPrivilegeValueA(valid)");

    /* 4. cursoricon / user32_input: LoadIconW / LoadImageW with unmapped name */
    SetLastError(0);
    CHECK(LoadIconW(GetModuleHandleW(NULL), (LPCWSTR)g_unmapped) == NULL &&
          GetLastError() == ERROR_NOACCESS,
          "LoadIconW(unmapped) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(LoadImageW(NULL, (LPCWSTR)g_unmapped, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE) == NULL &&
          GetLastError() == ERROR_NOACCESS,
          "LoadImageW(LR_LOADFROMFILE unmapped) gle=%lu", (unsigned long)GetLastError());
}

int main(void)
{
    g_unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_unmapped != NULL && g_ro_page != NULL, "VirtualAlloc fixtures");
    if (!g_unmapped || !g_ro_page) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_stdmarshal();
    test_registrar();
    test_get_font_resource_info();
    test_post_alloc_ro_outputs();
    test_toctou_and_long_strings();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_unmapped, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H71_P0_AV_PROBE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H71_P0_AV_PROBE_1440 OK\n");
    return 0;
}
