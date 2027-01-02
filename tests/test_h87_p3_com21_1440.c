/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 COM21 (H84-AV-12 Part 21):
 * Fault-safe COM/export out-pointer & caller-buffer handling, BSTR/CoTaskMem/COM/handle
 * rollback on fault, multi-out non-clobber, SysvScopedLock sweep, and x64 XMM6-15
 * preservation across src/p4_com_classes.cpp, src/rpcrt4_ext.cpp, and src/p3_kernel_sat.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdbool.h>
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
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *g_ro = NULL;
static void *g_na = NULL;

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* ================================================================== Part 1: p4_com_classes */

DEF_GUID(CLSID_DxDiagProvider_,         0xA65B8071, 0x3BFE, 0x4213, 0x9A, 0x5B, 0x49, 0x1D, 0xA4, 0x46, 0x1C, 0xA7);
DEF_GUID(IID_IDxDiagProvider_,          0x9C6B4CB0, 0x23F8, 0x49CC, 0xA3, 0xED, 0x45, 0xA5, 0x50, 0x00, 0xA6, 0xD2);
DEF_GUID(CLSID_SystemInformation_,      0xC01B9BA0, 0xBEA7, 0x41BA, 0xB6, 0x04, 0xD0, 0xA3, 0x6F, 0x46, 0x91, 0x33);
DEF_GUID(IID_ISystemInformation_,       0xADE87BF7, 0x7B56, 0x4275, 0x8F, 0xAB, 0xB9, 0xB0, 0xE5, 0x91, 0x84, 0x4B);
DEF_GUID(CLSID_WindowsUpdateAgentInfo_, 0xC2E88C2F, 0x6F5B, 0x4AAA, 0x89, 0x4B, 0x55, 0xC8, 0x47, 0xAD, 0x3A, 0x2D);
DEF_GUID(IID_IWindowsUpdateAgentInfo_,  0x85713FA1, 0x7796, 0x4FA2, 0xBE, 0x3B, 0xE2, 0xD6, 0x12, 0x4D, 0xD3, 0x73);
DEF_GUID(CLSID_UpdateSession_,          0x4CB43D7F, 0x7EEE, 0x4906, 0x86, 0x98, 0x60, 0xDA, 0x1C, 0x38, 0xF2, 0xFE);
DEF_GUID(IID_IUpdateSession_,           0x816858A4, 0x260D, 0x4260, 0x93, 0x3A, 0x25, 0x85, 0xF1, 0xAB, 0xC7, 0x6B);
DEF_GUID(CLSID_OLEDB_CONVERSIONLIB_,    0xC8B522D1, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IDataConvert_,             0x0C733A8D, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(CLSID_CColorControlDmo_,         0x798059F0, 0x89CA, 0x4160, 0xB3, 0x25, 0xAE, 0xB4, 0x8E, 0xFE, 0x4F, 0x9A);
DEF_GUID(CLSID_CWMAudioAEC_,              0x745057C7, 0xF353, 0x4F2D, 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E);
DEF_GUID(IID_IMFTransform_,               0xBF94C121, 0x5B05, 0x4E6F, 0x80, 0x00, 0xBA, 0x59, 0x89, 0x61, 0x41, 0x4D);
DEF_GUID(IID_IPropertyStore_,             0x886D8EEB, 0x8CF2, 0x4446, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99);
DEF_GUID(CLSID_SpDataKey_,                0xD9F6EE60, 0x58C9, 0x458B, 0x88, 0xE1, 0x2F, 0x90, 0x8F, 0xD7, 0xF8, 0x7C);
DEF_GUID(IID_ISpDataKey_,                 0x14056581, 0xE16C, 0x11D2, 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
DEF_GUID(IID_ISpRegDataKey_,              0x92A66E2B, 0xC830, 0x4149, 0x83, 0xDF, 0x6F, 0xC2, 0xBA, 0x1E, 0x7A, 0x5B);
DEF_GUID(CLSID_SpVoice_,                0x96749377, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(IID_ISpVoice_,                 0x6C44DF74, 0x72B9, 0x4992, 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4);
DEF_GUID(CLSID_DirectX8_,               0xE7FF1300, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);
DEF_GUID(IID_IDirectX8_,                0xE7FF1301, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);

typedef struct { DWORD dwSize; DWORD dwVer; BOOL bWHQL; void *pRes; } T_DXDIAG_INIT;
typedef struct T_IDxDiagContainer T_IDxDiagContainer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDxDiagContainer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDxDiagContainer *);
    ULONG   (WINAPI *Release)(T_IDxDiagContainer *);
    HRESULT (WINAPI *GetNumberOfChildContainers)(T_IDxDiagContainer *, DWORD *);
    HRESULT (WINAPI *EnumChildContainerNames)(T_IDxDiagContainer *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetChildContainer)(T_IDxDiagContainer *, const WCHAR *, T_IDxDiagContainer **);
    HRESULT (WINAPI *GetNumberOfProps)(T_IDxDiagContainer *, DWORD *);
    HRESULT (WINAPI *EnumPropNames)(T_IDxDiagContainer *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetProp)(T_IDxDiagContainer *, const WCHAR *, VARIANT *);
} T_IDxDiagContainerVtbl;
struct T_IDxDiagContainer { const T_IDxDiagContainerVtbl *lpVtbl; };

typedef struct T_IDxDiagProvider T_IDxDiagProvider;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDxDiagProvider *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDxDiagProvider *);
    ULONG   (WINAPI *Release)(T_IDxDiagProvider *);
    HRESULT (WINAPI *Initialize)(T_IDxDiagProvider *, T_DXDIAG_INIT *);
    HRESULT (WINAPI *GetRootContainer)(T_IDxDiagProvider *, T_IDxDiagContainer **);
} T_IDxDiagProviderVtbl;
struct T_IDxDiagProvider { const T_IDxDiagProviderVtbl *lpVtbl; };

typedef struct T_IDataConvert T_IDataConvert;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDataConvert *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDataConvert *);
    ULONG   (WINAPI *Release)(T_IDataConvert *);
    HRESULT (WINAPI *DataConvert)(T_IDataConvert *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
    HRESULT (WINAPI *CanConvert)(T_IDataConvert *, WORD, WORD);
    HRESULT (WINAPI *GetConversionSize)(T_IDataConvert *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
} T_IDataConvertVtbl;
struct T_IDataConvert { const T_IDataConvertVtbl *lpVtbl; };

typedef struct T_IWindowsUpdateAgentInfo T_IWindowsUpdateAgentInfo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWindowsUpdateAgentInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWindowsUpdateAgentInfo *);
    ULONG   (WINAPI *Release)(T_IWindowsUpdateAgentInfo *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IWindowsUpdateAgentInfo *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IWindowsUpdateAgentInfo *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IWindowsUpdateAgentInfo *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IWindowsUpdateAgentInfo *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetInfo)(T_IWindowsUpdateAgentInfo *, VARIANT, VARIANT *);
} T_IWindowsUpdateAgentInfoVtbl;
struct T_IWindowsUpdateAgentInfo { const T_IWindowsUpdateAgentInfoVtbl *lpVtbl; };

typedef struct T_ISpDataKey T_ISpDataKey;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpDataKey *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpDataKey *);
    ULONG   (WINAPI *Release)(T_ISpDataKey *);
    HRESULT (WINAPI *SetData)(T_ISpDataKey *, const WCHAR *, ULONG, const BYTE *);
    HRESULT (WINAPI *GetData)(T_ISpDataKey *, const WCHAR *, ULONG *, BYTE *);
} T_ISpDataKeyVtbl;
struct T_ISpDataKey { const T_ISpDataKeyVtbl *lpVtbl; };

typedef struct T_IMFTransform T_IMFTransform;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFTransform *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFTransform *);
    ULONG   (WINAPI *Release)(T_IMFTransform *);
    HRESULT (WINAPI *GetStreamLimits)(T_IMFTransform *, DWORD *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamCount)(T_IMFTransform *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetStreamIDs)(T_IMFTransform *, DWORD, DWORD *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(T_IMFTransform *, DWORD, void *);
    HRESULT (WINAPI *GetOutputStreamInfo)(T_IMFTransform *, DWORD, void *);
} T_IMFTransformVtbl;
struct T_IMFTransform { const T_IMFTransformVtbl *lpVtbl; };

typedef struct {
    DWORD cbStruct; HWND hwndOwner; const WCHAR *pszCaption; const WCHAR *pszTitle;
    const WCHAR *pszRoot; WCHAR *pszPath; ULONG cchPath; DWORD dwFlags;
    void *pfnCallback; LPARAM lParam; DWORD dwReturnFormat;
    const WCHAR *pUserName; const WCHAR *pPassword; WCHAR *pszObjectClass; ULONG cchObjectClass;
} T_DSBROWSEINFOW;

static void test_p4_com_classes(void)
{
    /* 1. dxdiagn DllGetClassObject + IDxDiagProvider / IDxDiagContainer */
    HMODULE mdx = LoadLibraryA("dxdiagn.dll");
    CHECK(mdx != NULL, "load dxdiagn.dll");
    if (mdx) {
        typedef HRESULT (WINAPI *pDGCO)(REFCLSID, REFIID, void **);
        pDGCO fDGCO = (pDGCO)GetProcAddress(mdx, "DllGetClassObject");
        CHECK(fDGCO != NULL, "dxdiagn DllGetClassObject");
        if (fDGCO) {
            void *p = (void *)(uintptr_t)0xCAFEu;
            CHECK(fDGCO(&CLSID_DxDiagProvider_, &IID_IClassFactory, NULL) == E_POINTER, "DGCO NULL out");
            CHECK(fDGCO(&CLSID_DxDiagProvider_, &IID_IClassFactory, (void **)g_ro) == E_POINTER, "DGCO RO out");
            CHECK(fDGCO((const CLSID *)g_na, &IID_IClassFactory, &p) == E_INVALIDARG && p == NULL, "DGCO NA clsid");
            CHECK(fDGCO(&CLSID_DxDiagProvider_, (const IID *)g_na, &p) == E_INVALIDARG && p == NULL, "DGCO NA iid");
        }
    }

    T_IDxDiagProvider *dxp = NULL;
    CHECK(CoCreateInstance(&CLSID_DxDiagProvider_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IDxDiagProvider_, (void **)&dxp) == S_OK && dxp, "CoCreate DxDiagProvider");
    if (dxp) {
        T_DXDIAG_INIT ini = { sizeof(ini), 111, FALSE, NULL };
        CHECK(dxp->lpVtbl->Initialize(dxp, &ini) == S_OK, "DxDiag Initialize");
        T_IDxDiagContainer *root = NULL;
        CHECK(dxp->lpVtbl->GetRootContainer(dxp, &root) == S_OK && root, "DxDiag GetRootContainer");
        if (root) {
            DWORD cnt = 0;
            CHECK(root->lpVtbl->GetNumberOfChildContainers(root, NULL) == E_INVALIDARG, "DxDiag cnt NULL");
            CHECK(root->lpVtbl->GetNumberOfChildContainers(root, (DWORD *)g_ro) == E_INVALIDARG, "DxDiag cnt RO");
            CHECK(root->lpVtbl->GetNumberOfChildContainers(root, &cnt) == S_OK && cnt > 0, "DxDiag cnt ok");
            CHECK(root->lpVtbl->EnumChildContainerNames(root, 9999, (WCHAR *)g_ro, 16) == E_INVALIDARG, "DxDiag enum oob RO");
            T_IDxDiagContainer *sys = NULL;
            CHECK(root->lpVtbl->GetChildContainer(root, L"DxDiag_SystemInfo", &sys) == S_OK && sys, "DxDiag SystemInfo");
            if (sys) {
                CHECK(sys->lpVtbl->GetNumberOfProps(sys, (DWORD *)g_ro) == E_INVALIDARG, "DxDiag nprops RO");
                CHECK(sys->lpVtbl->GetProp(sys, L"szMachineNameEnglish", (VARIANT *)g_ro) == E_INVALIDARG, "DxDiag GetProp RO");
                CHECK(sys->lpVtbl->GetProp(sys, L"szMachineNameEnglish", (VARIANT *)g_na) == E_INVALIDARG, "DxDiag GetProp NA");
                VARIANT v; VariantInit(&v);
                CHECK(sys->lpVtbl->GetProp(sys, L"szMachineNameEnglish", &v) == S_OK && v.vt == VT_BSTR && v.bstrVal, "DxDiag GetProp valid");
                VariantClear(&v);
                sys->lpVtbl->Release(sys);
            }
            root->lpVtbl->Release(root);
        }
        dxp->lpVtbl->Release(dxp);
    }

    /* 2. wuapi WindowsUpdateAgentInfo + SystemInformation + UpdateSession */
    T_IWindowsUpdateAgentInfo *wua = NULL;
    CHECK(CoCreateInstance(&CLSID_WindowsUpdateAgentInfo_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IWindowsUpdateAgentInfo_, (void **)&wua) == S_OK && wua, "CoCreate WUA");
    if (wua) {
        UINT tic = 99;
        CHECK(wua->lpVtbl->GetTypeInfoCount(wua, (UINT *)g_ro) == E_POINTER, "WUA GetTypeInfoCount RO");
        CHECK(wua->lpVtbl->GetTypeInfoCount(wua, &tic) == S_OK && tic == 0, "WUA GetTypeInfoCount ok");
        WCHAR *nm = (WCHAR *)L"GetInfo";
        DISPID id = 0;
        CHECK(wua->lpVtbl->GetIDsOfNames(wua, &IID_NULL, &nm, 1, 0, (DISPID *)g_ro) == E_POINTER, "WUA GetIDs RO");
        CHECK(wua->lpVtbl->GetIDsOfNames(wua, &IID_NULL, (WCHAR **)g_na, 1, 0, &id) == E_POINTER, "WUA GetIDs NA names");
        CHECK(wua->lpVtbl->GetIDsOfNames(wua, &IID_NULL, &nm, 1, 0, &id) == S_OK && id == 0x60020001, "WUA GetIDs ok");

        VARIANT arg; VariantInit(&arg);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"ProductVersionString");
        CHECK(wua->lpVtbl->GetInfo(wua, arg, (VARIANT *)g_ro) == E_POINTER, "WUA GetInfo RO");
        CHECK(wua->lpVtbl->GetInfo(wua, arg, (VARIANT *)g_na) == E_POINTER, "WUA GetInfo NA");
        VARIANT out; VariantInit(&out);
        CHECK(wua->lpVtbl->GetInfo(wua, arg, &out) == S_OK && out.vt == VT_BSTR && out.bstrVal, "WUA GetInfo ok");
        VariantClear(&out);

        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        CHECK(wua->lpVtbl->Invoke(wua, id, &IID_NULL, 0, DISPATCH_METHOD, (DISPPARAMS *)g_na, &out, NULL, NULL) == DISP_E_BADPARAMCOUNT, "WUA Invoke NA dp");
        CHECK(wua->lpVtbl->Invoke(wua, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, (VARIANT *)g_ro, NULL, NULL) == E_POINTER, "WUA Invoke RO res");
        CHECK(wua->lpVtbl->Invoke(wua, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &out, NULL, NULL) == S_OK && out.vt == VT_BSTR, "WUA Invoke ok");
        VariantClear(&out);
        VariantClear(&arg);
        wua->lpVtbl->Release(wua);
    }

    IDispatch *us = NULL;
    CHECK(CoCreateInstance(&CLSID_UpdateSession_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IDispatch, (void **)&us) == S_OK && us, "CoCreate UpdateSession");
    if (us) {
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT out; VariantInit(&out);
        CHECK(IDispatch_Invoke(us, 3, &IID_NULL, 0, DISPATCH_METHOD, &dp, (VARIANT *)g_ro, NULL, NULL) == E_POINTER, "UpdateSession Invoke RO");
        CHECK(IDispatch_Invoke(us, 3, &IID_NULL, 0, DISPATCH_METHOD, &dp, &out, NULL, NULL) == S_OK && out.vt == VT_DISPATCH && out.pdispVal, "UpdateSession Invoke ok");
        VariantClear(&out);
        IDispatch_Release(us);
    }

    /* 3. OLEDB IDataConvert: BYREF CoTaskMemAlloc + BSTR + GUID rollback & happy path */
    T_IDataConvert *dc = NULL;
    CHECK(CoCreateInstance(&CLSID_OLEDB_CONVERSIONLIB_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IDataConvert_, (void **)&dc) == S_OK && dc, "CoCreate IDataConvert");
    if (dc) {
        const WCHAR *wsrc = L"Hello1440";
        SIZE_T dlen = 0;
        DWORD dstat = 99;
        WCHAR *wout = NULL;
        CHECK(dc->lpVtbl->DataConvert(dc, 130, 0x4000 | 130, 18, &dlen, (void *)wsrc, g_ro, sizeof(WCHAR *), 0, &dstat, 0, 0, 0) == E_INVALIDARG, "DC BYREF|WSTR RO pDst");
        CHECK(dc->lpVtbl->DataConvert(dc, 130, 0x4000 | 130, 18, (SIZE_T *)g_ro, (void *)wsrc, &wout, sizeof(WCHAR *), 0, &dstat, 0, 0, 0) == E_INVALIDARG, "DC BYREF|WSTR RO pcb");
        CHECK(dc->lpVtbl->DataConvert(dc, 130, 0x4000 | 130, 18, &dlen, (void *)wsrc, &wout, sizeof(WCHAR *), 0, (DWORD *)g_ro, 0, 0, 0) == E_INVALIDARG, "DC BYREF|WSTR RO stat");
        CHECK(dc->lpVtbl->DataConvert(dc, 130, 0x4000 | 130, 18, &dlen, (void *)wsrc, &wout, sizeof(WCHAR *), 0, &dstat, 0, 0, 0) == S_OK && wout && wcscmp(wout, L"Hello1440") == 0, "DC BYREF|WSTR ok");
        CoTaskMemFree(wout);

        const char *asrc = "Ascii42";
        char *aout = NULL;
        CHECK(dc->lpVtbl->DataConvert(dc, 129, 0x4000 | 129, 7, &dlen, g_na, &aout, sizeof(char *), 0, &dstat, 0, 0, 0) == E_INVALIDARG, "DC BYREF|STR NA src");
        CHECK(dc->lpVtbl->DataConvert(dc, 129, 0x4000 | 129, 7, &dlen, (void *)asrc, g_ro, sizeof(char *), 0, &dstat, 0, 0, 0) == E_INVALIDARG, "DC BYREF|STR RO dst");
        CHECK(dc->lpVtbl->DataConvert(dc, 129, 0x4000 | 129, 7, &dlen, (void *)asrc, &aout, sizeof(char *), 0, &dstat, 0, 0, 0) == S_OK && aout && strcmp(aout, "Ascii42") == 0, "DC BYREF|STR ok");
        CoTaskMemFree(aout);

        BYTE bsrc[4] = { 1, 2, 3, 4 };
        BYTE *bout = NULL;
        CHECK(dc->lpVtbl->DataConvert(dc, 128, 0x4000 | 128, 4, &dlen, bsrc, g_ro, sizeof(BYTE *), 0, &dstat, 0, 0, 0) == E_INVALIDARG, "DC BYREF|BYTES RO dst");
        CHECK(dc->lpVtbl->DataConvert(dc, 128, 0x4000 | 128, 4, &dlen, bsrc, &bout, sizeof(BYTE *), 0, &dstat, 0, 0, 0) == S_OK && bout && memcmp(bout, bsrc, 4) == 0, "DC BYREF|BYTES ok");
        CoTaskMemFree(bout);

        LONG iv = 12345;
        BSTR bstr = NULL;
        CHECK(dc->lpVtbl->DataConvert(dc, 3, 8, 4, &dlen, &iv, g_ro, sizeof(BSTR), 0, &dstat, 0, 0, 0) == E_INVALIDARG, "DC BSTR RO dst");
        CHECK(dc->lpVtbl->DataConvert(dc, 3, 8, 4, &dlen, &iv, &bstr, sizeof(BSTR), 0, &dstat, 0, 0, 0) == S_OK && bstr && wcscmp(bstr, L"12345") == 0, "DC BSTR ok");
        SysFreeString(bstr);

        /* Non-clobber of *pcbDstLength when pDst is RO for WSTR / STR / BYTES */
        dlen = 0x5555u;
        CHECK(dc->lpVtbl->DataConvert(dc, 130, 130, 18, &dlen, (void *)wsrc, g_ro, 32, 0, &dstat, 0, 0, 0) == E_INVALIDARG && dlen == 0x5555u, "DC WSTR RO pDst non-clobber pcb");
        CHECK(dc->lpVtbl->DataConvert(dc, 129, 129, 7, &dlen, (void *)asrc, g_ro, 32, 0, &dstat, 0, 0, 0) == E_INVALIDARG && dlen == 0x5555u, "DC STR RO pDst non-clobber pcb");
        CHECK(dc->lpVtbl->DataConvert(dc, 128, 128, 4, &dlen, bsrc, g_ro, 16, 0, &dstat, 0, 0, 0) == E_INVALIDARG && dlen == 0x5555u, "DC BYTES RO pDst non-clobber pcb");
        dc->lpVtbl->Release(dc);
    }

    /* 4. CWMAudioAEC (0 in, 1 out) + CColorControlDmo (1 in, 1 out) IMFTransform */
    T_IMFTransform *mft = NULL;
    CHECK(CoCreateInstance(&CLSID_CWMAudioAEC_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IMFTransform_, (void **)&mft) == S_OK && mft, "CoCreate CWMAudioAEC");
    if (mft) {
        DWORD a = 0, b = 0, c = 0, d = 0;
        BYTE info[32];
        CHECK(mft->lpVtbl->GetStreamLimits(mft, &a, &b, &c, (DWORD *)g_ro) == E_POINTER, "MFT limits RO");
        CHECK(mft->lpVtbl->GetStreamLimits(mft, &a, &b, &c, &d) == S_OK && a == 0 && c == 1, "MFT limits ok");
        CHECK(mft->lpVtbl->GetOutputStreamInfo(mft, 0, g_ro) == E_POINTER, "MFT out info RO");
        CHECK(mft->lpVtbl->GetOutputStreamInfo(mft, 0, info) == (HRESULT)0xC00D6D60 /* MF_E_TRANSFORM_TYPE_NOT_SET */, "MFT out info type not set");
        mft->lpVtbl->Release(mft);
    }
    T_IMFTransform *ccmft = NULL;
    CHECK(CoCreateInstance(&CLSID_CColorControlDmo_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IMFTransform_, (void **)&ccmft) == S_OK && ccmft, "CoCreate CColorControlDmo");
    if (ccmft) {
        BYTE info[32];
        CHECK(ccmft->lpVtbl->GetInputStreamInfo(ccmft, 0, g_ro) == E_POINTER, "ColorCtrl MFT in info RO");
        CHECK(ccmft->lpVtbl->GetInputStreamInfo(ccmft, 0, info) == S_OK, "ColorCtrl MFT in info ok");
        CHECK(ccmft->lpVtbl->GetOutputStreamInfo(ccmft, 0, info) == S_OK, "ColorCtrl MFT out info ok");
        ccmft->lpVtbl->Release(ccmft);
    }

    /* 5. SAPI SpDataKey + SpVoice (lock_until_idle + XMM6-15!) */
    T_ISpDataKey *dk = NULL;
    CHECK(CoCreateInstance(&CLSID_SpDataKey_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_ISpRegDataKey_, (void **)&dk) == S_OK && dk, "CoCreate SpDataKey");
    if (dk) {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H87_Com21", 0, NULL,
                            0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
            typedef HRESULT (WINAPI *pSetKey)(void *, HANDLE, BOOL);
            void **dvt = *(void ***)dk;
            CHECK(((pSetKey)dvt[15])(dk, (HANDLE)hk, FALSE) == S_OK, "SpDataKey SetKey");
            const BYTE val[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            BYTE out[4] = { 0 };
            ULONG cb = sizeof(out);
            CHECK(dk->lpVtbl->SetData(dk, L"Bin", sizeof(val), val) == S_OK, "SpDataKey SetData");
            CHECK(dk->lpVtbl->GetData(dk, L"Bin", (ULONG *)g_ro, out) == E_POINTER, "SpDataKey GetData RO pcb");
            CHECK(dk->lpVtbl->GetData(dk, L"Bin", &cb, (BYTE *)g_ro) == E_POINTER, "SpDataKey GetData RO buf");
            cb = sizeof(out);
            CHECK(dk->lpVtbl->GetData(dk, L"Bin", &cb, out) == S_OK && cb == 4 && memcmp(out, val, 4) == 0, "SpDataKey GetData ok");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H87_Com21");
        }
        dk->lpVtbl->Release(dk);
    }

    IUnknown *voice = NULL;
    CHECK(CoCreateInstance(&CLSID_SpVoice_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_ISpVoice_, (void **)&voice) == S_OK && voice, "CoCreate SpVoice");
    if (voice) {
        /* ISpVoice vtable: QI(0),AddRef(1),Rel(2), SetNotifySink(3)..GetInfo(12),
         * SetOutput(13), GetOutputObjectToken(14), GetOutputStream(15), Pause(16), Resume(17),
         * SetVoice(18), GetVoice(19), Speak(20), SpeakStream(21), GetStatus(22) */
        typedef HRESULT (WINAPI *pSpeak)(void *, const WCHAR *, DWORD, ULONG *);
        typedef HRESULT (WINAPI *pGetStatus)(void *, void *, WCHAR **);
        void **vt = *(void ***)voice;
        BYTE st[64];
        CHECK(((pGetStatus)vt[22])(voice, g_ro, NULL) == E_POINTER, "SpVoice GetStatus RO");
        CHECK(((pGetStatus)vt[22])(voice, st, NULL) == S_OK, "SpVoice GetStatus ok");
        HRESULT shr = E_FAIL;
        XMM_GUARD_BEGIN();
        shr = ((pSpeak)vt[20])(voice, NULL, 2u /* SPF_PURGEBEFORESPEAK */, NULL);
        XMM_GUARD_END("SpVoice::Speak(PURGE)");
        CHECK(shr == S_OK, "SpVoice Speak(PURGE) hr=0x%08lx", (unsigned long)shr);
        voice->lpVtbl->Release(voice);
    }

    /* 6. DirectX8::CreateEvent */
    IUnknown *dx8 = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectX8_, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IDirectX8_, (void **)&dx8) == S_OK && dx8, "CoCreate DirectX8");
    if (dx8) {
        typedef HRESULT (WINAPI *pCreateEv)(void *, IUnknown *, LONG *);
        void **vt = *(void ***)dx8;
        LONG ev = 0;
        CHECK(((pCreateEv)vt[11])(dx8, NULL, (LONG *)g_ro) == E_POINTER, "DirectX8 CreateEvent RO");
        CHECK(((pCreateEv)vt[11])(dx8, NULL, &ev) == S_OK && ev > 0, "DirectX8 CreateEvent ok");
        dx8->lpVtbl->Release(dx8);
    }

    /* 7. dsuiext DsBrowseForContainerW */
    HMODULE mdsu = LoadLibraryA("dsuiext.dll");
    CHECK(mdsu != NULL, "load dsuiext.dll");
    if (mdsu) {
        typedef int (WINAPI *pDsBrowseW)(T_DSBROWSEINFOW *);
        pDsBrowseW fBW = (pDsBrowseW)GetProcAddress(mdsu, "DsBrowseForContainerW");
        CHECK(fBW != NULL, "DsBrowseForContainerW proc");
        if (fBW) {
            CHECK(fBW(NULL) == -1, "DsBrowseW NULL");
            CHECK(fBW((T_DSBROWSEINFOW *)g_na) == -1, "DsBrowseW NA");
            WCHAR path[32] = { 0 };
            T_DSBROWSEINFOW bi;
            memset(&bi, 0, sizeof(bi));
            bi.cbStruct = sizeof(bi);
            bi.pszPath = (WCHAR *)g_ro;
            bi.cchPath = 16;
            CHECK(fBW(&bi) == -1, "DsBrowseW RO pszPath");
            bi.pszPath = path;
            bi.cchPath = 32;
            CHECK(fBW(&bi) == 2 /* IDCANCEL */, "DsBrowseW valid");
        }
    }
}

/* ================================================================== Part 2: rpcrt4_ext */

typedef struct {
    unsigned int Size;
    unsigned long Signature;
    long Lock;
    unsigned long Flags;
    void *StubInfo;
    void *UserInfo;
    void *RuntimeInfo;
    int Event;
    int NotificationType;
    struct { void *a, *b, *c, *d; } u;
    LONG_PTR Reserved[4];
} T_RPC_ASYNC_STATE;

typedef struct {
    ULONG Version;
    ULONG Flags;
    ULONG ProtocolSequence;
    void *NetworkAddress;
    void *StringEndpoint;
    union { void *Reserved; } u1;
    UUID ObjectUuid;
} T_RPC_BINDING_HANDLE_TEMPLATE_V1;

static void test_rpcrt4_ext(void)
{
    HMODULE mrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(mrpc != NULL, "load rpcrt4.dll");
    if (!mrpc) return;

    typedef LONG (WINAPI *pAsyncInit)(void *, unsigned int);
    typedef LONG (WINAPI *pAsyncStat)(void *);
    typedef LONG (WINAPI *pAsyncComp)(void *, void *);
    typedef LONG (WINAPI *pAsyncAbort)(void *, unsigned long);
    typedef LONG (WINAPI *pAsyncCancel)(void *, BOOL);
    typedef LONG (WINAPI *pBindCreateA)(void *, void *, void *, void **);
    typedef LONG (WINAPI *pBindFree)(void **);
    typedef LONG (WINAPI *pBindSetAuthA)(void *, const char *, ULONG, ULONG, void *, ULONG);
    typedef LONG (WINAPI *pBindInqAuthExA)(void *, char **, ULONG *, ULONG *, void **, ULONG *, ULONG, void *);
    typedef LONG (WINAPI *pRpcStrFreeA)(char **);
    typedef LONG (WINAPI *pObjSetType)(UUID *, UUID *);
    typedef LONG (WINAPI *pObjInqType)(UUID *, UUID *);
    typedef LONG (WINAPI *pErrNum)(void *, int *);
    typedef LONG (WINAPI *pErrReset)(void *);
    typedef LONG (WINAPI *pDgAlloc)(void *, BYTE **, UINT *, void **);
    typedef void (WINAPI *pRpcFree)(void *);
    typedef void (WINAPI *pNdrCopy)(void *, void *, unsigned int);
    typedef LONG (WINAPI *pInqTransType)(void *, unsigned int *);

    pAsyncInit fAsyncInit = (pAsyncInit)GetProcAddress(mrpc, "RpcAsyncInitializeHandle");
    pAsyncStat fAsyncStat = (pAsyncStat)GetProcAddress(mrpc, "RpcAsyncGetCallStatus");
    pAsyncComp fAsyncComp = (pAsyncComp)GetProcAddress(mrpc, "RpcAsyncCompleteCall");
    pAsyncAbort fAsyncAbort = (pAsyncAbort)GetProcAddress(mrpc, "RpcAsyncAbortCall");
    pAsyncCancel fAsyncCancel = (pAsyncCancel)GetProcAddress(mrpc, "RpcAsyncCancelCall");
    pBindCreateA fBindCreateA = (pBindCreateA)GetProcAddress(mrpc, "RpcBindingCreateA");
    pBindFree fBindFree = (pBindFree)GetProcAddress(mrpc, "RpcBindingFree");
    pBindSetAuthA fBindSetAuthA = (pBindSetAuthA)GetProcAddress(mrpc, "RpcBindingSetAuthInfoA");
    pBindInqAuthExA fBindInqAuthExA = (pBindInqAuthExA)GetProcAddress(mrpc, "RpcBindingInqAuthInfoExA");
    pRpcStrFreeA fRpcStrFreeA = (pRpcStrFreeA)GetProcAddress(mrpc, "RpcStringFreeA");
    pObjSetType fObjSetType = (pObjSetType)GetProcAddress(mrpc, "RpcObjectSetType");
    pObjInqType fObjInqType = (pObjInqType)GetProcAddress(mrpc, "RpcObjectInqType");
    pErrNum fErrNum = (pErrNum)GetProcAddress(mrpc, "RpcErrorGetNumberOfRecords");
    pErrReset fErrReset = (pErrReset)GetProcAddress(mrpc, "RpcErrorResetEnumeration");
    pDgAlloc fDgAlloc = (pDgAlloc)GetProcAddress(mrpc, "I_RpcTransDatagramAllocate");
    pRpcFree fRpcFree = (pRpcFree)GetProcAddress(mrpc, "I_RpcFree");
    pNdrCopy fNdrCopy = (pNdrCopy)GetProcAddress(mrpc, "NDRcopy");
    pInqTransType fInqTransType = (pInqTransType)GetProcAddress(mrpc, "I_RpcBindingInqTransportType");

    /* 1. RpcAsync* fault safety + happy path */
    if (fAsyncInit && fAsyncStat && fAsyncComp && fAsyncAbort && fAsyncCancel) {
        CHECK(fAsyncComp(g_na, NULL) == 1914 /* RPC_S_INVALID_ASYNC_HANDLE */, "RpcAsyncCompleteCall NA");
        CHECK(fAsyncAbort(g_ro, 1) == 1914, "RpcAsyncAbortCall RO");
        CHECK(fAsyncCancel(g_na, TRUE) == 1914, "RpcAsyncCancelCall NA");
        T_RPC_ASYNC_STATE st;
        memset(&st, 0, sizeof(st));
        CHECK(fAsyncInit(&st, sizeof(st)) == 0, "RpcAsyncInitializeHandle ok");
        CHECK(fAsyncStat(&st) == 1702 /* RPC_S_INVALID_BINDING */, "RpcAsyncGetCallStatus unstarted");
        CHECK(fAsyncComp(&st, g_ro) == 1915 /* RPC_S_INVALID_ASYNC_CALL */, "RpcAsyncCompleteCall unstarted RO reply");
        /* Synthesize completed legacy async handle to exercise reply write & RO fault */
        st.RuntimeInfo = (void *)(uintptr_t)1;
        st.Reserved[1] = 0;
        CHECK(fAsyncComp(&st, g_ro) == ERROR_INVALID_PARAMETER, "RpcAsyncCompleteCall RO reply");
        LONG reply = 0x1234;
        CHECK(fAsyncComp(&st, &reply) == 0 && reply == 0, "RpcAsyncCompleteCall ok");
    }

    /* 2. RpcBindingCreateA + RpcBindingInqAuthInfoExA multi-out rollback & happy path + I_RpcBindingInqTransportType */
    if (fBindCreateA && fBindFree && fBindSetAuthA && fBindInqAuthExA && fRpcStrFreeA) {
        T_RPC_BINDING_HANDLE_TEMPLATE_V1 tmpl;
        memset(&tmpl, 0, sizeof(tmpl));
        tmpl.Version = 1;
        tmpl.ProtocolSequence = 3; /* RPC_PROTSEQ_LRPC */
        tmpl.StringEndpoint = (void *)"ep1440";
        void *bh = NULL;
        CHECK(fBindCreateA(&tmpl, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RpcBindingCreateA NULL out");
        CHECK(fBindCreateA(&tmpl, NULL, NULL, (void **)g_ro) == ERROR_INVALID_PARAMETER, "RpcBindingCreateA RO out");
        CHECK(fBindCreateA(g_na, NULL, NULL, &bh) == ERROR_INVALID_PARAMETER, "RpcBindingCreateA NA tmpl");
        CHECK(fBindCreateA(&tmpl, NULL, NULL, &bh) == 0 && bh != NULL, "RpcBindingCreateA ok");
        if (bh) {
            if (fInqTransType) {
                unsigned int tt = 0;
                CHECK(fInqTransType(bh, (unsigned int *)g_ro) == ERROR_INVALID_PARAMETER, "I_RpcBindingInqTransportType RO");
                CHECK(fInqTransType(bh, &tt) == 0 && tt == 4 /* TRANSPORT_TYPE_LPC */, "I_RpcBindingInqTransportType ok");
            }
            CHECK(fBindSetAuthA(bh, "host/test1440", 6, 10, NULL, 0) == 0, "RpcBindingSetAuthInfoA ok");
            char *princ = (char *)(uintptr_t)0xCAFEu;
            ULONG lvl = 0, svc = 0, authz = 0;
            /* Partial-bad multi-out: good princ + RO lvl -> must NOT publish/leak princ! */
            CHECK(fBindInqAuthExA(bh, &princ, (ULONG *)g_ro, &svc, NULL, &authz, 0, NULL) == ERROR_INVALID_PARAMETER,
                  "RpcBindingInqAuthInfoExA RO lvl");
            CHECK(princ == (char *)(uintptr_t)0xCAFEu, "RpcBindingInqAuthInfoExA princ not clobbered on fault");
            princ = NULL;
            CHECK(fBindInqAuthExA(bh, &princ, &lvl, &svc, NULL, &authz, 0, NULL) == 0 &&
                  princ && strcmp(princ, "host/test1440") == 0 && lvl == 6 && svc == 10,
                  "RpcBindingInqAuthInfoExA ok");
            if (princ) fRpcStrFreeA(&princ);
            fBindFree(&bh);
        }
    }

    /* 3. RpcObjectSetType / RpcObjectInqType */
    if (fObjSetType && fObjInqType) {
        UUID obj = { 0x14400001, 1, 2, { 3,4,5,6,7,8,9,10 } };
        UUID typ = { 0x14400002, 1, 2, { 3,4,5,6,7,8,9,10 } };
        UUID got;
        memset(&got, 0, sizeof(got));
        CHECK(fObjSetType((UUID *)g_na, &typ) == 1900 /* RPC_S_INVALID_OBJECT */, "RpcObjectSetType NA");
        CHECK(fObjSetType(&obj, &typ) == 0, "RpcObjectSetType ok");
        CHECK(fObjInqType(&obj, (UUID *)g_ro) == ERROR_INVALID_PARAMETER, "RpcObjectInqType RO");
        CHECK(fObjInqType(&obj, &got) == 0 && memcmp(&got, &typ, sizeof(UUID)) == 0, "RpcObjectInqType ok");
        CHECK(fObjSetType(&obj, NULL) == 0, "RpcObjectSetType clear");
    }

    /* 4. RpcError* + I_RpcTransDatagramAllocate + NDRcopy */
    if (fErrNum && fErrReset) {
        int dummy = 0;
        CHECK(fErrNum(&dummy, (int *)g_ro) == ERROR_INVALID_PARAMETER, "RpcErrorGetNumberOfRecords RO");
        CHECK(fErrReset(g_ro) == ERROR_INVALID_PARAMETER, "RpcErrorResetEnumeration RO");
    }
    if (fDgAlloc && fRpcFree) {
        BYTE *buf = NULL;
        UINT len = 32;
        CHECK(fDgAlloc(NULL, &buf, &len, (void **)g_ro) == ERROR_INVALID_PARAMETER, "I_RpcTransDatagramAllocate RO addr");
        CHECK(fDgAlloc(NULL, (BYTE **)g_ro, &len, NULL) == ERROR_INVALID_PARAMETER, "I_RpcTransDatagramAllocate RO buf");
        CHECK(fDgAlloc(NULL, &buf, &len, NULL) == 0 && buf != NULL, "I_RpcTransDatagramAllocate ok");
        if (buf) fRpcFree(buf);
    }
    if (fNdrCopy) {
        BYTE src[8] = { 1,2,3,4,5,6,7,8 }, dst[8] = { 0 };
        fNdrCopy(g_ro, src, 8);
        fNdrCopy(dst, g_na, 8);
        fNdrCopy(dst, src, 8);
        CHECK(memcmp(dst, src, 8) == 0, "NDRcopy ok");
    }
}

/* ================================================================== Part 3: p3_kernel_sat */

typedef struct T_IVssAsync T_IVssAsync;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVssAsync *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVssAsync *);
    ULONG   (WINAPI *Release)(T_IVssAsync *);
    HRESULT (WINAPI *Cancel)(T_IVssAsync *);
    HRESULT (WINAPI *Wait)(T_IVssAsync *, DWORD);
    HRESULT (WINAPI *QueryStatus)(T_IVssAsync *, HRESULT *, INT *);
} T_IVssAsyncVtbl;
struct T_IVssAsync { const T_IVssAsyncVtbl *lpVtbl; };

typedef struct T_IVssExamineWriterMetadata T_IVssExamineWriterMetadata;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVssExamineWriterMetadata *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVssExamineWriterMetadata *);
    ULONG   (WINAPI *Release)(T_IVssExamineWriterMetadata *);
    HRESULT (WINAPI *GetIdentity)(T_IVssExamineWriterMetadata *, GUID *, GUID *, BSTR *, int *, int *);
    HRESULT (WINAPI *GetFileCounts)(T_IVssExamineWriterMetadata *, UINT *, UINT *, UINT *);
    HRESULT (WINAPI *GetIncludeFile)(T_IVssExamineWriterMetadata *, UINT, void **);
    HRESULT (WINAPI *GetExcludeFile)(T_IVssExamineWriterMetadata *, UINT, void **);
    HRESULT (WINAPI *GetComponent)(T_IVssExamineWriterMetadata *, UINT, void **);
    HRESULT (WINAPI *GetRestoreMethod)(T_IVssExamineWriterMetadata *, int *, BSTR *, BSTR *, int *, BOOLEAN *, UINT *);
    HRESULT (WINAPI *GetAlternateLocationMapping)(T_IVssExamineWriterMetadata *, UINT, void **);
    HRESULT (WINAPI *GetBackupSchema)(T_IVssExamineWriterMetadata *, DWORD *);
    HRESULT (WINAPI *GetDocument)(T_IVssExamineWriterMetadata *, void **);
    HRESULT (WINAPI *SaveAsXML)(T_IVssExamineWriterMetadata *, BSTR *);
    HRESULT (WINAPI *LoadFromXML)(T_IVssExamineWriterMetadata *, BSTR);
} T_IVssExamineWriterMetadataVtbl;
struct T_IVssExamineWriterMetadata { const T_IVssExamineWriterMetadataVtbl *lpVtbl; };

static void test_p3_kernel_sat(void)
{
    /* 1. winsta: fast/slow server validation + out-ptr fault-safety */
    HMODULE mws = LoadLibraryA("winsta.dll");
    CHECK(mws != NULL, "load winsta.dll");
    if (mws) {
        typedef HANDLE (WINAPI *pOpenW)(const WCHAR *);
        typedef BOOL (WINAPI *pClose)(HANDLE);
        typedef BOOLEAN (WINAPI *pEnumProc)(HANDLE, void **);
        typedef BOOLEAN (WINAPI *pQueryW)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
        typedef BOOLEAN (WINAPI *pCounters)(HANDLE, ULONG, void *);
        pOpenW fOpen = (pOpenW)GetProcAddress(mws, "WinStationOpenServerW");
        pClose fClose = (pClose)GetProcAddress(mws, "WinStationCloseServer");
        pEnumProc fEnumP = (pEnumProc)GetProcAddress(mws, "WinStationEnumerateProcesses");
        pQueryW fQueryW = (pQueryW)GetProcAddress(mws, "WinStationQueryInformationW");
        pCounters fCnt = (pCounters)GetProcAddress(mws, "WinStationGetTermSrvCountersValue");
        if (fOpen && fClose && fEnumP && fQueryW && fCnt) {
            HANDLE hs = NULL;
            XMM_GUARD_BEGIN();
            hs = fOpen(NULL);
            XMM_GUARD_END("WinStationOpenServerW(NULL)");
            CHECK(hs != NULL, "WinStationOpenServerW(NULL) ok");
            CHECK(!fEnumP(hs, (void **)g_ro), "WinStationEnumerateProcesses RO");
            void *procs = NULL;
            CHECK(fEnumP(hs, &procs) && procs != NULL, "WinStationEnumerateProcesses ok");
            if (procs) LocalFree(procs);
            BYTE qbuf[1536];
            ULONG retlen = 0x5555u;
            CHECK(!fQueryW(hs, (ULONG)-1, 8, qbuf, sizeof(qbuf), (ULONG *)g_ro), "WinStationQueryInformationW RO retlen");
            CHECK(!fQueryW(hs, (ULONG)-1, 8, g_ro, sizeof(qbuf), &retlen) && retlen == 0x5555u, "WinStationQueryInformationW RO buf non-clobber");
            CHECK(fQueryW(hs, (ULONG)-1, 8, qbuf, sizeof(qbuf), &retlen) && retlen > 0, "WinStationQueryInformationW ok");
            CHECK(!fCnt(hs, 1, g_ro), "WinStationGetTermSrvCountersValue RO");
            fClose(hs);
        }
    }

    /* 2. vssapi: factories, IVssAsync partial non-clobber, IVssBackupComponents, IVssExamineWriterMetadata */
    HMODULE mvss = LoadLibraryA("vssapi.dll");
    CHECK(mvss != NULL, "load vssapi.dll");
    if (mvss) {
        typedef HRESULT (WINAPI *pCreateBak)(void **);
        typedef HRESULT (WINAPI *pCreateMeta)(BSTR, void **);
        typedef HRESULT (WINAPI *pCreateExpr)(void **);
        typedef void (WINAPI *pFreeProp)(void *);
        pCreateBak fBak = (pCreateBak)GetProcAddress(mvss, "CreateVssBackupComponentsInternal");
        pCreateMeta fMeta = (pCreateMeta)GetProcAddress(mvss, "CreateVssExamineWriterMetadataInternal");
        pCreateExpr fExpr = (pCreateExpr)GetProcAddress(mvss, "CreateVssExpressWriterInternal");
        pFreeProp fFreeProp = (pFreeProp)GetProcAddress(mvss, "VssFreeSnapshotPropertiesInternal");
        if (fBak) {
            CHECK(fBak(NULL) == E_POINTER, "CreateVssBackupComponents NULL");
            CHECK(fBak((void **)g_ro) == E_POINTER, "CreateVssBackupComponents RO");
            IUnknown *bak = NULL;
            CHECK(fBak((void **)&bak) == S_OK && bak != NULL, "CreateVssBackupComponents ok");
            if (bak) {
                void **vt = *(void ***)bak;
                typedef HRESULT (WINAPI *pInitBak)(void *, WCHAR *);
                typedef HRESULT (WINAPI *pGather)(void *, void **);
                typedef HRESULT (WINAPI *pSaveXml)(void *, BSTR *);
                typedef HRESULT (WINAPI *pStartSet)(void *, GUID *);
                typedef HRESULT (WINAPI *pAddSnap)(void *, WCHAR *, GUID, GUID *);
                typedef HRESULT (WINAPI *pDoSnap)(void *, void **);
                typedef HRESULT (WINAPI *pGetProp)(void *, GUID, void *);
                typedef HRESULT (WINAPI *pQuery)(void *, GUID, int, int, void **);
                /* IVssBackupComponents slots: InitializeForBackup=5, GatherWriterMetadata=9,
                 * SaveAsXML=26, StartSnapshotSet=36, AddToSnapshotSet=37, DoSnapshotSet=38,
                 * GetSnapshotProperties=42, Query=43 */
                CHECK(((pInitBak)vt[5])(bak, NULL) == S_OK, "VSS InitializeForBackup");
                CHECK(((pGather)vt[9])(bak, (void **)g_ro) == E_INVALIDARG, "VSS GatherWriterMetadata RO");
                T_IVssAsync *async = NULL;
                CHECK(((pGather)vt[9])(bak, (void **)&async) == S_OK && async != NULL, "VSS GatherWriterMetadata ok");
                if (async) {
                    HRESULT qs_hr = (HRESULT)0x12345678;
                    CHECK(async->lpVtbl->QueryStatus(async, &qs_hr, (INT *)g_ro) == E_INVALIDARG, "IVssAsync QueryStatus RO pReserved");
                    CHECK(qs_hr == (HRESULT)0x12345678, "IVssAsync QueryStatus non-clobber on bad pReserved");
                    INT resv = 99;
                    CHECK(async->lpVtbl->QueryStatus(async, &qs_hr, &resv) == S_OK && qs_hr == (HRESULT)0x0004230A && resv == 0, "IVssAsync QueryStatus ok");
                    async->lpVtbl->Release(async);
                }
                CHECK(((pSaveXml)vt[26])(bak, (BSTR *)g_ro) == E_INVALIDARG, "VSS SaveAsXML RO");
                BSTR xml = NULL;
                CHECK(((pSaveXml)vt[26])(bak, &xml) == S_OK && xml != NULL, "VSS SaveAsXML ok");
                SysFreeString(xml);

                GUID set_id, snap_id;
                memset(&set_id, 0, sizeof(set_id));
                memset(&snap_id, 0, sizeof(snap_id));
                CHECK(((pStartSet)vt[36])(bak, (GUID *)g_ro) == E_INVALIDARG, "VSS StartSnapshotSet RO");
                CHECK(((pStartSet)vt[36])(bak, &set_id) == S_OK, "VSS StartSnapshotSet ok");
                CHECK(((pAddSnap)vt[37])(bak, (WCHAR *)L"C:\\", GUID_NULL, (GUID *)g_ro) == E_INVALIDARG, "VSS AddToSnapshotSet RO");
                CHECK(((pAddSnap)vt[37])(bak, (WCHAR *)L"C:\\", GUID_NULL, &snap_id) == S_OK, "VSS AddToSnapshotSet ok");
                T_IVssAsync *do_a = NULL;
                CHECK(((pDoSnap)vt[38])(bak, (void **)&do_a) == S_OK && do_a, "VSS DoSnapshotSet ok");
                if (do_a) do_a->lpVtbl->Release(do_a);

                BYTE prop_buf[144];
                memset(prop_buf, 0, sizeof(prop_buf));
                CHECK(((pGetProp)vt[42])(bak, snap_id, g_ro) == E_INVALIDARG, "VSS GetSnapshotProperties RO");
                CHECK(((pGetProp)vt[42])(bak, snap_id, prop_buf) == S_OK, "VSS GetSnapshotProperties ok");
                if (fFreeProp) {
                    fFreeProp(g_na);
                    fFreeProp(prop_buf);
                }

                IUnknown *en = NULL;
                CHECK(((pQuery)vt[43])(bak, GUID_NULL, 1, 3, (void **)g_ro) == E_INVALIDARG, "VSS Query RO");
                CHECK(((pQuery)vt[43])(bak, GUID_NULL, 1, 3, (void **)&en) == S_OK && en, "VSS Query ok");
                if (en) {
                    typedef HRESULT (WINAPI *pNext)(void *, ULONG, void *, ULONG *);
                    typedef HRESULT (WINAPI *pClone)(void *, void **);
                    void **evt = *(void ***)en;
                    ULONG fetched = 77;
                    CHECK(((pNext)evt[3])(en, 1, g_ro, &fetched) == E_INVALIDARG, "IVssEnumObject Next RO rgelt");
                    CHECK(((pClone)evt[6])(en, (void **)g_ro) == E_INVALIDARG, "IVssEnumObject Clone RO");
                    en->lpVtbl->Release(en);
                }
                bak->lpVtbl->Release(bak);
            }
        }
        if (fMeta) {
            T_IVssExamineWriterMetadata *meta = NULL;
            CHECK(fMeta((BSTR)L"<W/>", (void **)g_ro) == E_POINTER, "CreateVssExamineWriterMetadata RO");
            CHECK(fMeta((BSTR)L"<W/>", (void **)&meta) == S_OK && meta, "CreateVssExamineWriterMetadata ok");
            if (meta) {
                GUID id1, id2;
                memset(&id1, 0xAA, sizeof(id1));
                memset(&id2, 0xBB, sizeof(id2));
                BSTR wn = (BSTR)(uintptr_t)0xCAFEu;
                int u = 9, s = 9;
                CHECK(meta->lpVtbl->GetIdentity(meta, &id1, (GUID *)g_ro, &wn, &u, &s) == E_INVALIDARG, "VssMeta GetIdentity RO id2");
                CHECK(wn == (BSTR)(uintptr_t)0xCAFEu, "VssMeta GetIdentity non-clobber on bad id2");
                wn = NULL;
                CHECK(meta->lpVtbl->GetIdentity(meta, &id1, &id2, &wn, &u, &s) == S_OK && wn != NULL, "VssMeta GetIdentity ok");
                SysFreeString(wn);
                CHECK(meta->lpVtbl->SaveAsXML(meta, (BSTR *)g_ro) == E_INVALIDARG, "VssMeta SaveAsXML RO");
                meta->lpVtbl->Release(meta);
            }
        }
        if (fExpr) {
            CHECK(fExpr((void **)g_ro) == E_POINTER, "CreateVssExpressWriter RO");
        }
    }

    /* 3. tbs */
    HMODULE mtbs = LoadLibraryA("tbs.dll");
    if (mtbs) {
        typedef UINT32 (WINAPI *pTbsInfo)(UINT32, void *);
        typedef UINT32 (WINAPI *pTbsFilt)(const BYTE *, UINT32, UINT32, BYTE *, UINT32 *, UINT32);
        pTbsInfo fInfo = (pTbsInfo)GetProcAddress(mtbs, "Tbsi_GetDeviceInfo");
        pTbsFilt fFilt = (pTbsFilt)GetProcAddress(mtbs, "Tbsi_FilterLog");
        if (fInfo) CHECK(fInfo(16, g_ro) != 0, "Tbsi_GetDeviceInfo RO");
        if (fFilt) {
            const BYTE src[4] = { 1,2,3,4 };
            BYTE dst[4] = { 0 };
            UINT32 out_sz = 4;
            CHECK(fFilt(src, 4, 0, (BYTE *)g_ro, &out_sz, 0) != 0, "Tbsi_FilterLog RO dst");
            out_sz = 4;
            CHECK(fFilt(src, 4, 0, dst, &out_sz, 0) == 0 && out_sz == 4 && memcmp(dst, src, 4) == 0, "Tbsi_FilterLog ok");
        }
    }

    /* 4. virtdisk */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"c21", 0, tmpfile);
    HMODULE mvd = LoadLibraryA("virtdisk.dll");
    if (mvd) {
        typedef DWORD (WINAPI *pDep)(HANDLE, DWORD, ULONG, void *, ULONG *);
        typedef DWORD (WINAPI *pProg)(HANDLE, void *, void *);
        pDep fDep = (pDep)GetProcAddress(mvd, "GetStorageDependencyInformation");
        pProg fProg = (pProg)GetProcAddress(mvd, "GetVirtualDiskOperationProgress");
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        if (fDep && hf != INVALID_HANDLE_VALUE) {
            CHECK(fDep(NULL, 0, 16, g_ro, (ULONG *)g_ro) == ERROR_INVALID_HANDLE, "GetStorageDependencyInformation NULL handle");
            CHECK(fDep(hf, 0, 16, g_ro, (ULONG *)g_ro) == ERROR_INVALID_PARAMETER, "GetStorageDependencyInformation RO");
        }
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (fProg) CHECK(fProg(NULL, NULL, g_ro) == ERROR_INVALID_HANDLE, "GetVirtualDiskOperationProgress NULL handle");
    }

    /* 5. cldapi */
    HMODULE mcf = LoadLibraryA("cldapi.dll");
    if (mcf) {
        typedef HRESULT (WINAPI *pPlat)(void *);
        typedef HRESULT (WINAPI *pOpenOp)(const WCHAR *, ULONG, HANDLE *);
        typedef void (WINAPI *pCloseOp)(HANDLE);
        pPlat fPlat = (pPlat)GetProcAddress(mcf, "CfGetPlatformInfo");
        pOpenOp fOpenOp = (pOpenOp)GetProcAddress(mcf, "CfOpenFileWithOplock");
        pCloseOp fCloseOp = (pCloseOp)GetProcAddress(mcf, "CfCloseHandle");
        if (fPlat) {
            BYTE pinfo[32];
            CHECK(fPlat(g_ro) == E_INVALIDARG, "CfGetPlatformInfo RO");
            CHECK(fPlat(pinfo) == S_OK, "CfGetPlatformInfo ok");
        }
        if (fOpenOp && fCloseOp) {
            CHECK(fOpenOp(tmpfile, 0, (HANDLE *)g_ro) == E_INVALIDARG, "CfOpenFileWithOplock RO");
            HANDLE h = NULL;
            CHECK(fOpenOp(tmpfile, 0, &h) == S_OK && h && h != INVALID_HANDLE_VALUE, "CfOpenFileWithOplock ok");
            if (h && h != INVALID_HANDLE_VALUE) fCloseOp(h);
        }
    }

    /* 6. srclient */
    HMODULE msr = LoadLibraryA("srclient.dll");
    if (msr) {
        typedef BOOL (WINAPI *pSRSetW)(const void *, void *);
        pSRSetW fSR = (pSRSetW)GetProcAddress(msr, "SRSetRestorePointW");
        if (fSR) {
            CHECK(!fSR(g_na, g_ro), "SRSetRestorePointW NA/RO");
#pragma pack(push, 1)
            struct { DWORD ev; DWORD typ; INT64 seq; WCHAR desc[256]; } rp;
            struct { DWORD status; INT64 seq; } st;
#pragma pack(pop)
            memset(&rp, 0, sizeof(rp));
            rp.ev = 100; rp.typ = 0; wcscpy(rp.desc, L"Test1440");
            CHECK(!fSR(&rp, g_ro), "SRSetRestorePointW RO status rollback");
            memset(&st, 0, sizeof(st));
            CHECK(fSR(&rp, &st) && st.status == 0 && st.seq > 0, "SRSetRestorePointW ok");
        }
    }

    /* 7. wofutil */
    HMODULE mwof = LoadLibraryA("wofutil.dll");
    if (mwof) {
        typedef HRESULT (WINAPI *pWofExt)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
        pWofExt fWof = (pWofExt)GetProcAddress(mwof, "WofIsExternalFile");
        if (fWof) {
            BOOL is_ext = 99;
            ULONG prov = 99, blen = 16;
            CHECK(fWof(tmpfile, &is_ext, (ULONG *)g_ro, NULL, &blen) == E_POINTER, "WofIsExternalFile RO provider");
            CHECK(is_ext == 99, "WofIsExternalFile non-clobber on bad provider");
            CHECK(fWof(tmpfile, &is_ext, &prov, NULL, NULL) == S_OK && is_ext == FALSE && prov == 0, "WofIsExternalFile ok");
        }
    }
    DeleteFileW(tmpfile);
}

int main(void)
{
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    if (g_ro) VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    CHECK(g_ro != NULL && g_na != NULL, "VirtualAlloc guard pages");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_p4_com_classes();
    test_rpcrt4_ext();
    test_p3_kernel_sat();
    CoUninitialize();

    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_na) VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_COM21_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P3_COM21_1440 OK (%d checks)\n", g_checks);
    return 0;
}
