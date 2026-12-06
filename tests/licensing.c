/* Regression tests for Licensing & System Integrity builtins (topic 312):
 *   - slc.dll & sppc.dll (SLOpen, SLClose, SLGetWindowsInformation*, SLGetPolicyInformation*,
 *     SLGetLicensingStatusInformation, SLGetApplicationInformation, SLGetProductSkuInformation,
 *     SLGetSLIDList, SLPersistApplicationPolicies)
 *   - amsi.dll (AmsiInitialize, AmsiUninitialize, AmsiOpenSession, AmsiCloseSession,
 *     AmsiScanBuffer, AmsiScanString, AmsiNotifyOperation, multithreaded handle tracking)
 *   - wldp.dll (WldpQueryWindowsLockdownMode, WldpGetLockdownPolicy, WldpIsDynamicCodePolicyEnabled,
 *     WldpQueryDynamicCodeTrust, WldpSetDynamicCodeTrust, WldpIsClassInApprovedList)
 *   - apphelp.dll (ApphelpCheckShellObject, SdbInitDatabase, SdbReleaseDatabase, SdbGetMatchingExe,
 *     SdbReleaseMatchingExe, SdbGetAppPatchDir, ApphelpCheckRunAppEx, ApphelpCheck*Package)
 *
 * Covers success, failure, NULL/bad/unaligned pointers, invalid/closed handles,
 * unknown SL policy names, LocalFree allocation rules, and x64 + i386 ABI layouts.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); fails++; } \
} while (0)

/* ---- ABI structs & constants ---- */

typedef GUID SLID;
typedef PVOID HSLC;

enum {
    SL_DATA_NONE_     = 0,
    SL_DATA_SZ_       = 1,
    SL_DATA_BINARY_   = 3,
    SL_DATA_DWORD_    = 4,
    SL_DATA_MULTI_SZ_ = 7,
};

enum {
    SL_ID_APPLICATION_ = 0,
    SL_ID_PRODUCT_SKU_ = 1,
    SL_ID_LICENSE_FILE_= 2,
    SL_ID_LICENSE_     = 3,
    SL_ID_PKEY_        = 4,
    SL_ID_LAST_        = 8,
};

enum {
    SL_LICENSING_STATUS_UNLICENSED_ = 0,
    SL_LICENSING_STATUS_LICENSED_   = 1,
};

typedef struct {
    SLID    SkuId;
    DWORD   eStatus;
    DWORD   dwGraceTime;
    DWORD   dwTotalGraceDays;
    HRESULT hrReason;
    UINT64  qwValidityExpiration;
} SL_LICENSING_STATUS_;

_Static_assert(sizeof(SL_LICENSING_STATUS_) == 40, "SL_LICENSING_STATUS size");
_Static_assert(offsetof(SL_LICENSING_STATUS_, SkuId) == 0, "SkuId offset");
_Static_assert(offsetof(SL_LICENSING_STATUS_, eStatus) == 16, "eStatus offset");
_Static_assert(offsetof(SL_LICENSING_STATUS_, dwGraceTime) == 20, "dwGraceTime offset");
_Static_assert(offsetof(SL_LICENSING_STATUS_, dwTotalGraceDays) == 24, "dwTotalGraceDays offset");
_Static_assert(offsetof(SL_LICENSING_STATUS_, hrReason) == 28, "hrReason offset");
_Static_assert(offsetof(SL_LICENSING_STATUS_, qwValidityExpiration) == 32, "qwValidityExpiration offset");

#define SL_E_VALUE_NOT_FOUND_      ((HRESULT)0xC004F012)
#define SL_E_RIGHT_NOT_GRANTED_    ((HRESULT)0xC004F013)
#define SL_E_DATATYPE_MISMATCHED_  ((HRESULT)0xC004F01E)

static const GUID WINDOWS_APP_ID_     = { 0x55c92734, 0xd682, 0x4d71, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
static const GUID WINDOWS_PRO_SKU_ID_ = { 0x4de7cb65, 0xcdf1, 0x4de9, { 0x8a, 0xe8, 0xe3, 0xcc, 0xe2, 0x7b, 0x9f, 0x2c } };
static const GUID UNKNOWN_GUID_       = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef PVOID HAMSICONTEXT_;
typedef PVOID HAMSISESSION_;
typedef DWORD AMSI_RESULT_;
#define AMSI_RESULT_CLEAN_        0u
#define AMSI_RESULT_NOT_DETECTED_ 1u
#define AMSI_RESULT_DETECTED_     0x8000u

#define WLDP_LOCKDOWN_DEFINED_FLAG_         0x80000000u
#define WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED_ 0u
#define WLDP_HOST_ID_GLOBAL_                 1u
#define WLDP_HOST_ID_POWERSHELL_             4u
#define WLDP_HOST_ID_MAX_                    8u
#define HRESULT_FROM_NT_SUCCESS_             ((HRESULT)0x10000000)
#define HRESULT_INVALID_HANDLE_              ((HRESULT)0x80070006)

typedef struct {
    DWORD        dwRevision;
    DWORD        dwHostId;
    const WCHAR *szSource;
    HANDLE       hSource;
} WLDP_HOST_INFORMATION_;

#ifdef _WIN64
_Static_assert(sizeof(WLDP_HOST_INFORMATION_) == 24, "WLDP_HOST_INFORMATION x64 size");
_Static_assert(offsetof(WLDP_HOST_INFORMATION_, hSource) == 16, "hSource x64 offset");
#else
_Static_assert(sizeof(WLDP_HOST_INFORMATION_) == 16, "WLDP_HOST_INFORMATION i386 size");
_Static_assert(offsetof(WLDP_HOST_INFORMATION_, hSource) == 12, "hSource i386 offset");
#endif

typedef PVOID HSDB_;
typedef DWORD TAGREF_;

typedef struct {
    TAGREF_ atrExes[16];
    DWORD   adwExeFlags[16];
    TAGREF_ atrLayers[8];
    DWORD   dwLayerFlags;
    TAGREF_ trApphelp;
    DWORD   dwExeCount;
    DWORD   dwLayerCount;
    GUID    guidID;
    DWORD   dwFlags;
    DWORD   dwCustomSDBMap;
    GUID    rgGuidDB[16];
} SDBQUERYRESULT_;

_Static_assert(sizeof(SDBQUERYRESULT_) == 456, "SDBQUERYRESULT size");
_Static_assert(offsetof(SDBQUERYRESULT_, rgGuidDB) == 200, "rgGuidDB offset");

/* Helper: allocate a PAGE_NOACCESS guard page so we can safely test bad/unmapped pointers */
static void *bad_ptr_alloc(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ==================================================================
 *  slc.dll & sppc.dll tests
 * ================================================================== */
static void test_slc_sppc(void *bad)
{
    HMODULE hslc = LoadLibraryA("slc.dll");
    HMODULE hsppc = LoadLibraryA("sppc.dll");
    CHECK(hslc != NULL);
    CHECK(hsppc != NULL);
    if (!hslc || !hsppc) return;

    HRESULT (WINAPI *pSLOpen)(HSLC *) = (void *)GetProcAddress(hslc, "SLOpen");
    HRESULT (WINAPI *pSLClose)(HSLC) = (void *)GetProcAddress(hslc, "SLClose");
    HRESULT (WINAPI *pSLGetWinInfo)(LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetWindowsInformation");
    HRESULT (WINAPI *pSLGetWinInfoDW)(LPCWSTR, DWORD *) = (void *)GetProcAddress(hslc, "SLGetWindowsInformationDWORD");
    HRESULT (WINAPI *pSLGetPolInfo)(HSLC, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetPolicyInformation");
    HRESULT (WINAPI *pSLGetPolInfoDW)(HSLC, LPCWSTR, DWORD *) = (void *)GetProcAddress(hslc, "SLGetPolicyInformationDWORD");
    HRESULT (WINAPI *pSLGetLicStatus)(HSLC, const SLID *, const SLID *, LPCWSTR, UINT *, SL_LICENSING_STATUS_ **) = (void *)GetProcAddress(hslc, "SLGetLicensingStatusInformation");
    HRESULT (WINAPI *pSLGetAppInfo)(HSLC, const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetApplicationInformation");
    HRESULT (WINAPI *pSLGetSkuInfo)(HSLC, const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetProductSkuInformation");
    HRESULT (WINAPI *pSLGetSLIDList)(HSLC, DWORD, const SLID *, DWORD, UINT *, SLID **) = (void *)GetProcAddress(hslc, "SLGetSLIDList");

    HRESULT (WINAPI *pSppcOpen)(HSLC *) = (void *)GetProcAddress(hsppc, "SLOpen");
    HRESULT (WINAPI *pSppcClose)(HSLC) = (void *)GetProcAddress(hsppc, "SLClose");
    HRESULT (WINAPI *pSppcLicStatus)(HSLC, const SLID *, const SLID *, LPCWSTR, UINT *, SL_LICENSING_STATUS_ **) = (void *)GetProcAddress(hsppc, "SLGetLicensingStatusInformation");
    HRESULT (WINAPI *pSppcPersist)(const SLID *, const SLID *, DWORD) = (void *)GetProcAddress(hsppc, "SLPersistApplicationPolicies");

    CHECK(pSLOpen && pSLClose && pSLGetWinInfo && pSLGetWinInfoDW && pSLGetPolInfo && pSLGetPolInfoDW);
    CHECK(pSLGetLicStatus && pSLGetAppInfo && pSLGetSkuInfo && pSLGetSLIDList);
    CHECK(pSppcOpen && pSppcClose && pSppcLicStatus && pSppcPersist);
    if (!pSLOpen || !pSLClose || !pSLGetWinInfo || !pSLGetWinInfoDW || !pSLGetPolInfo || !pSLGetPolInfoDW ||
        !pSLGetLicStatus || !pSLGetAppInfo || !pSLGetSkuInfo || !pSLGetSLIDList ||
        !pSppcOpen || !pSppcClose || !pSppcLicStatus || !pSppcPersist)
        return;

    /* Handle open/close & validation (including cross-DLL sppc!SLOpen -> slc!SLClose) */
    CHECK(pSLOpen(NULL) == E_INVALIDARG);
    CHECK(pSLOpen((HSLC *)bad) == E_POINTER);
    CHECK(pSLClose(NULL) == E_INVALIDARG);
    CHECK(pSLClose((HSLC)(uintptr_t)0xdeadbeef) == E_INVALIDARG);

    HSLC h1 = NULL, h2 = NULL, h3 = NULL;
    CHECK(pSLOpen(&h1) == S_OK && h1 != NULL);
    CHECK(pSLOpen(&h2) == S_OK && h2 != NULL && h2 != h1);
    CHECK(pSppcOpen(&h3) == S_OK && h3 != NULL && h3 != h1 && h3 != h2);
    CHECK(pSLClose(h3) == S_OK);
    CHECK(pSppcClose(h3) == E_INVALIDARG); /* double close across DLLs */
    CHECK(pSLClose(h2) == S_OK);
    CHECK(pSLClose(h2) == E_INVALIDARG); /* double close */

    /* SLGetWindowsInformationDWORD: known, case-insensitive, unknown, empty, type mismatch, NULL, bad, unaligned */
    DWORD dw = 0xdeadbeef;
    CHECK(pSLGetWinInfoDW(L"Kernel-WindowsMaxMemAllowedx64", &dw) == S_OK && dw == 2097152u);
    CHECK(pSLGetWinInfoDW(L"Kernel-WindowsMaxMemAllowedx86", &dw) == S_OK && dw == 4096u);
    CHECK(pSLGetWinInfoDW(L"Kernel-ProductInfo", &dw) == S_OK && dw == 0x30u);
    CHECK(pSLGetWinInfoDW(L"kernel-productinfo", &dw) == S_OK && dw == 0x30u);
    CHECK(pSLGetWinInfoDW(L"Kernel-MUI-Number-Allowed", &dw) == S_OK && dw == 1000u);
    CHECK(pSLGetWinInfoDW(L"Shell-InBoxGames-FreeCell-EnableGame", &dw) == S_OK && dw == 1u);
    CHECK(pSLGetWinInfoDW(L"Security-SPP-GenuineLocalStatus", &dw) == S_OK && dw == 1u);

    dw = 0xdeadbeef;
    CHECK(pSLGetWinInfoDW(L"Nonexistent-License-Value", &dw) == SL_E_VALUE_NOT_FOUND_ && dw == 0xdeadbeef);
    CHECK(pSLGetWinInfoDW(L"", &dw) == SL_E_RIGHT_NOT_GRANTED_ && dw == 0xdeadbeef);
    CHECK(pSLGetWinInfoDW(L"Kernel-MUI-Language-Allowed", &dw) == SL_E_DATATYPE_MISMATCHED_ && dw == 0xdeadbeef);
    CHECK(pSLGetWinInfoDW(NULL, &dw) == E_INVALIDARG);
    CHECK(pSLGetWinInfoDW(L"Kernel-ProductInfo", NULL) == E_INVALIDARG);
    CHECK(pSLGetWinInfoDW((LPCWSTR)bad, &dw) == E_POINTER);
    CHECK(pSLGetWinInfoDW(L"Kernel-ProductInfo", (DWORD *)bad) == E_POINTER);

    /* Unaligned input string and unaligned output DWORD */
    BYTE unaligned_buf[128];
    const WCHAR kname[] = L"Kernel-ProductInfo";
    memcpy(unaligned_buf + 1, kname, sizeof(kname));
    BYTE unaligned_dw[8] = {0};
    CHECK(pSLGetWinInfoDW((LPCWSTR)(unaligned_buf + 1), (DWORD *)(unaligned_dw + 1)) == S_OK);
    DWORD got_unaligned = 0;
    memcpy(&got_unaligned, unaligned_dw + 1, sizeof(DWORD));
    CHECK(got_unaligned == 0x30u);

    /* SLGetWindowsInformation: DWORD, SZ, optional type=NULL, LocalFree, errors */
    DWORD dtype = 99;
    UINT cb = 0;
    BYTE *pb = NULL;
    CHECK(pSLGetWinInfo(L"Kernel-ProductInfo", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) {
        DWORD v = 0;
        memcpy(&v, pb, 4);
        CHECK(v == 0x30u);
        CHECK(LocalFree(pb) == NULL);
    }

    pb = NULL; cb = 0; dtype = 99;
    CHECK(pSLGetWinInfo(L"Kernel-MUI-Language-Allowed", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_SZ_ && cb == (UINT)(6 * sizeof(WCHAR)) && pb != NULL);
    if (pb) {
        CHECK(wcscmp((const WCHAR *)pb, L"EMPTY") == 0);
        CHECK(LocalFree(pb) == NULL);
    }

    pb = NULL; cb = 0;
    CHECK(pSLGetWinInfo(L"Kernel-BrandingInfo", NULL, &cb, &pb) == S_OK && pb != NULL && cb >= 2);
    if (pb) CHECK(LocalFree(pb) == NULL);

    CHECK(pSLGetWinInfo(L"No-Such-Policy-XYZ", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetWinInfo(L"", &dtype, &cb, &pb) == SL_E_RIGHT_NOT_GRANTED_);
    CHECK(pSLGetWinInfo(NULL, &dtype, &cb, &pb) == E_INVALIDARG);
    CHECK(pSLGetWinInfo(L"Kernel-ProductInfo", &dtype, NULL, &pb) == E_INVALIDARG);
    CHECK(pSLGetWinInfo(L"Kernel-ProductInfo", &dtype, &cb, NULL) == E_INVALIDARG);
    CHECK(pSLGetWinInfo(L"Kernel-ProductInfo", (DWORD *)bad, &cb, &pb) == E_POINTER);
    CHECK(pSLGetWinInfo(L"Kernel-ProductInfo", &dtype, (UINT *)bad, &pb) == E_POINTER);
    CHECK(pSLGetWinInfo(L"Kernel-ProductInfo", &dtype, &cb, (BYTE **)bad) == E_POINTER);

    /* NtQueryLicenseValue (ProductPolicy registry blob) delegation takes precedence over defaults */
    {
        BYTE blob[512] = { 0 };
        size_t o = 20;
        DWORD custom_dw = 0x12345678u, override_dw = 0x42u;
        const WCHAR custom_sz[] = L"CustomPolicy";
        struct { const WCHAR *name; ULONG type; const void *data; USHORT size; } ents[3] = {
            { L"Titania-Test-Override-DW", REG_DWORD, &custom_dw, 4 },
            { L"Titania-Test-Override-SZ", REG_SZ, custom_sz, (USHORT)sizeof(custom_sz) },
            { L"Kernel-ProductInfo",       REG_DWORD, &override_dw, 4 },
        };
        for (int i = 0; i < 3; i++) {
            USHORT cbn = (USHORT)(wcslen(ents[i].name) * 2);
            USHORT rec = (USHORT)((16 + cbn + ents[i].size + 3) & ~3);
            memcpy(blob + o, &rec, 2);
            memcpy(blob + o + 2, &cbn, 2);
            memcpy(blob + o + 4, &ents[i].type, 2);
            memcpy(blob + o + 6, &ents[i].size, 2);
            memcpy(blob + o + 16, ents[i].name, cbn);
            memcpy(blob + o + 16 + cbn, ents[i].data, ents[i].size);
            o += rec;
        }
        DWORD values = (DWORD)(o - 20), total = (DWORD)o + 4, endsz = 4;
        memcpy(blob, &total, 4);
        memcpy(blob + 4, &values, 4);
        memcpy(blob + 8, &endsz, 4);
        memcpy(blob + o, "\x45\x45\x45\x45", 4);

        HKEY hk = NULL;
        CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\ProductOptions",
                              0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS);
        if (hk) {
            BYTE saved[4096];
            DWORD saved_sz = sizeof(saved), saved_type = 0;
            BOOL had = (RegQueryValueExA(hk, "ProductPolicy", NULL, &saved_type, saved, &saved_sz) == ERROR_SUCCESS);
            CHECK(RegSetValueExA(hk, "ProductPolicy", 0, REG_BINARY, blob, total) == ERROR_SUCCESS);

            dw = 0;
            CHECK(pSLGetWinInfoDW(L"Titania-Test-Override-DW", &dw) == S_OK && dw == 0x12345678u);
            dw = 0;
            CHECK(pSLGetWinInfoDW(L"Kernel-ProductInfo", &dw) == S_OK && dw == 0x42u);
            pb = NULL; cb = 0; dtype = 0;
            CHECK(pSLGetWinInfo(L"Titania-Test-Override-SZ", &dtype, &cb, &pb) == S_OK);
            CHECK(dtype == SL_DATA_SZ_ && cb == sizeof(custom_sz) && pb != NULL && wcscmp((const WCHAR *)pb, custom_sz) == 0);
            if (pb) CHECK(LocalFree(pb) == NULL);

            if (had) RegSetValueExA(hk, "ProductPolicy", 0, saved_type, saved, saved_sz);
            else     RegDeleteValueA(hk, "ProductPolicy");
            RegCloseKey(hk);

            /* Confirm default table applies again after restoring ProductPolicy */
            dw = 0;
            CHECK(pSLGetWinInfoDW(L"Kernel-ProductInfo", &dw) == S_OK && dw == 0x30u);
        }
    }

    /* SLGetPolicyInformation / SLGetPolicyInformationDWORD handle checks */
    CHECK(pSLGetPolInfoDW(h1, L"Kernel-ProductInfo", &dw) == S_OK && dw == 0x30u);
    CHECK(pSLGetPolInfoDW(h2, L"Kernel-ProductInfo", &dw) == E_INVALIDARG);
    CHECK(pSLGetPolInfoDW(NULL, L"Kernel-ProductInfo", &dw) == E_INVALIDARG);
    pb = NULL; cb = 0;
    CHECK(pSLGetPolInfo(h1, L"Kernel-MUI-Language-Allowed", &dtype, &cb, &pb) == S_OK && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);
    CHECK(pSLGetPolInfo(h2, L"Kernel-MUI-Language-Allowed", &dtype, &cb, &pb) == E_INVALIDARG);

    /* SLGetLicensingStatusInformation (cross-DLL via sppc using handle from slc) */
    UINT count = 0;
    SL_LICENSING_STATUS_ *st = NULL;
    CHECK(pSppcLicStatus(h1, NULL, NULL, NULL, &count, &st) == S_OK);
    CHECK(count == 1 && st != NULL);
    if (st) {
        CHECK(memcmp(&st->SkuId, &WINDOWS_PRO_SKU_ID_, sizeof(GUID)) == 0);
        CHECK(st->eStatus == SL_LICENSING_STATUS_LICENSED_);
        CHECK(st->hrReason == S_OK);
        CHECK(st->dwGraceTime == 0 && st->dwTotalGraceDays == 0 && st->qwValidityExpiration == 0);
        CHECK(LocalFree(st) == NULL);
    }

    st = NULL; count = 0;
    CHECK(pSLGetLicStatus(h1, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, NULL, &count, &st) == S_OK && count == 1 && st != NULL);
    if (st) CHECK(LocalFree(st) == NULL);

    /* Unaligned SLID input & output pointers */
    BYTE unaligned_guid[32];
    memcpy(unaligned_guid + 1, &WINDOWS_APP_ID_, sizeof(GUID));
    BYTE unaligned_cnt[8], unaligned_st[16];
    CHECK(pSLGetLicStatus(h1, (const SLID *)(unaligned_guid + 1), NULL, NULL,
                          (UINT *)(unaligned_cnt + 1), (SL_LICENSING_STATUS_ **)(unaligned_st + 1)) == S_OK);
    UINT ucnt = 0;
    SL_LICENSING_STATUS_ *ust = NULL;
    memcpy(&ucnt, unaligned_cnt + 1, sizeof(UINT));
    memcpy(&ust, unaligned_st + 1, sizeof(void *));
    CHECK(ucnt == 1 && ust != NULL);
    if (ust) CHECK(LocalFree(ust) == NULL);

    CHECK(pSLGetLicStatus(h1, &UNKNOWN_GUID_, NULL, NULL, &count, &st) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetLicStatus(h1, NULL, &UNKNOWN_GUID_, NULL, &count, &st) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetLicStatus(h2, NULL, NULL, NULL, &count, &st) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(NULL, NULL, NULL, NULL, &count, &st) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, NULL, &st) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, &count, NULL) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(h1, (const SLID *)bad, NULL, NULL, &count, &st) == E_POINTER);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, (LPCWSTR)bad, &count, &st) == E_POINTER);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, (UINT *)bad, &st) == E_POINTER);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, &count, (SL_LICENSING_STATUS_ **)bad) == E_POINTER);

    /* SLGetApplicationInformation */
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pSLGetAppInfo(h1, &WINDOWS_APP_ID_, L"Name", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_SZ_ && pb != NULL && wcscmp((const WCHAR *)pb, L"Windows") == 0);
    if (pb) CHECK(LocalFree(pb) == NULL);

    pb = NULL; cb = 0; dtype = 0;
    CHECK(pSLGetAppInfo(h1, &WINDOWS_APP_ID_, L"RemainingRearmCount", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);

    CHECK(pSLGetAppInfo(h1, &WINDOWS_APP_ID_, L"UnknownProp", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetAppInfo(h1, &UNKNOWN_GUID_, L"Name", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetAppInfo(h2, &WINDOWS_APP_ID_, L"Name", &dtype, &cb, &pb) == E_INVALIDARG);
    CHECK(pSLGetAppInfo(h1, NULL, L"Name", &dtype, &cb, &pb) == E_INVALIDARG);
    CHECK(pSLGetAppInfo(h1, &WINDOWS_APP_ID_, L"", &dtype, &cb, &pb) == E_INVALIDARG);
    CHECK(pSLGetAppInfo(h1, (const SLID *)bad, L"Name", &dtype, &cb, &pb) == E_POINTER);

    /* SLGetProductSkuInformation */
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pSLGetSkuInfo(h1, &WINDOWS_PRO_SKU_ID_, L"Author", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_SZ_ && pb != NULL && wcscmp((const WCHAR *)pb, L"Microsoft Corporation") == 0);
    if (pb) CHECK(LocalFree(pb) == NULL);

    pb = NULL; cb = 0; dtype = 0;
    CHECK(pSLGetSkuInfo(h1, &WINDOWS_PRO_SKU_ID_, L"LicenseStatus", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) {
        DWORD ls = 0;
        memcpy(&ls, pb, 4);
        CHECK(ls == SL_LICENSING_STATUS_LICENSED_);
        CHECK(LocalFree(pb) == NULL);
    }

    CHECK(pSLGetSkuInfo(h1, &WINDOWS_PRO_SKU_ID_, L"NoSuchKey", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetSkuInfo(h1, &UNKNOWN_GUID_, L"Name", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetSkuInfo(h2, &WINDOWS_PRO_SKU_ID_, L"Name", &dtype, &cb, &pb) == E_INVALIDARG);
    CHECK(pSLGetSkuInfo(h1, NULL, L"Name", &dtype, &cb, &pb) == E_INVALIDARG);
    CHECK(pSLGetSkuInfo(h1, (const SLID *)bad, L"Name", &dtype, &cb, &pb) == E_POINTER);

    /* SLGetSLIDList */
    SLID *ids = NULL;
    UINT nids = 0;
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, NULL, SL_ID_APPLICATION_, &nids, &ids) == S_OK);
    CHECK(nids == 1 && ids != NULL && memcmp(ids, &WINDOWS_APP_ID_, sizeof(GUID)) == 0);
    if (ids) CHECK(LocalFree(ids) == NULL);

    ids = NULL; nids = 0;
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, &WINDOWS_APP_ID_, SL_ID_PRODUCT_SKU_, &nids, &ids) == S_OK);
    CHECK(nids == 1 && ids != NULL && memcmp(ids, &WINDOWS_PRO_SKU_ID_, sizeof(GUID)) == 0);
    if (ids) CHECK(LocalFree(ids) == NULL);

    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, &UNKNOWN_GUID_, SL_ID_PRODUCT_SKU_, &nids, &ids) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, NULL, SL_ID_LICENSE_FILE_, &nids, &ids) == SL_E_VALUE_NOT_FOUND_);
    /* Unsupported eQueryIdType must not match even when pQueryId is NULL or GUID_NULL */
    const GUID null_guid = { 0 };
    CHECK(pSLGetSLIDList(h1, SL_ID_PKEY_, NULL, SL_ID_APPLICATION_, &nids, &ids) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetSLIDList(h1, SL_ID_PKEY_, &null_guid, SL_ID_PRODUCT_SKU_, &nids, &ids) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pSLGetSLIDList(h1, SL_ID_LAST_, NULL, SL_ID_APPLICATION_, &nids, &ids) == E_INVALIDARG);
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, NULL, SL_ID_LAST_, &nids, &ids) == E_INVALIDARG);
    CHECK(pSLGetSLIDList(h2, SL_ID_APPLICATION_, NULL, SL_ID_APPLICATION_, &nids, &ids) == E_INVALIDARG);
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, NULL, SL_ID_APPLICATION_, NULL, &ids) == E_INVALIDARG);
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, (const SLID *)bad, SL_ID_APPLICATION_, &nids, &ids) == E_POINTER);
    CHECK(pSLGetSLIDList(h1, SL_ID_APPLICATION_, NULL, SL_ID_APPLICATION_, (UINT *)bad, &ids) == E_POINTER);

    /* SLPersistApplicationPolicies */
    CHECK(pSppcPersist(&WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, 0) == S_OK);
    CHECK(pSppcPersist(&WINDOWS_APP_ID_, NULL, 0) == S_OK);
    CHECK(pSppcPersist(NULL, NULL, 0) == E_INVALIDARG);
    CHECK(pSppcPersist((const SLID *)bad, NULL, 0) == E_POINTER);
    CHECK(pSppcPersist(&WINDOWS_APP_ID_, (const SLID *)bad, 0) == E_POINTER);

    /* Close h1 via sppc */
    CHECK(pSppcClose(h1) == S_OK);
    CHECK(pSLClose(h1) == E_INVALIDARG);

    FreeLibrary(hsppc);
    FreeLibrary(hslc);
}

/* ==================================================================
 *  amsi.dll tests
 * ================================================================== */
struct amsi_thread_arg {
    HRESULT (WINAPI *init)(LPCWSTR, HAMSICONTEXT_ *);
    void    (WINAPI *uninit)(HAMSICONTEXT_);
    HRESULT (WINAPI *open)(HAMSICONTEXT_, HAMSISESSION_ *);
    void    (WINAPI *close)(HAMSICONTEXT_, HAMSISESSION_);
    HRESULT (WINAPI *scan_buf)(HAMSICONTEXT_, PVOID, ULONG, LPCWSTR, HAMSISESSION_, AMSI_RESULT_ *);
    HRESULT (WINAPI *scan_str)(HAMSICONTEXT_, LPCWSTR, LPCWSTR, HAMSISESSION_, AMSI_RESULT_ *);
    HRESULT (WINAPI *notify)(HAMSICONTEXT_, PVOID, ULONG, LPCWSTR, AMSI_RESULT_ *);
    int err;
};

static DWORD WINAPI amsi_worker(LPVOID p)
{
    struct amsi_thread_arg *a = (struct amsi_thread_arg *)p;
    char data[32] = "benign payload data";
    for (int i = 0; i < 32; i++) {
        HAMSICONTEXT_ ctx = NULL;
        HAMSISESSION_ sess = NULL;
        AMSI_RESULT_ res = 0xdeadbeef;
        if (a->init(L"TitaniaMTTest", &ctx) != S_OK || !ctx) { a->err++; break; }
        if (a->open(ctx, &sess) != S_OK || !sess) { a->err++; a->uninit(ctx); break; }
        if (a->scan_buf(ctx, data, sizeof(data), L"buf", sess, &res) != S_OK || res != AMSI_RESULT_NOT_DETECTED_) a->err++;
        res = 0xdeadbeef;
        if (a->scan_str(ctx, L"hello world", L"str", sess, &res) != S_OK || res != AMSI_RESULT_NOT_DETECTED_) a->err++;
        res = 0xdeadbeef;
        if (a->notify(ctx, data, sizeof(data), L"op", &res) != S_OK || res != AMSI_RESULT_NOT_DETECTED_) a->err++;
        a->close(ctx, sess);
        if (a->scan_buf(ctx, data, sizeof(data), NULL, sess, &res) != E_INVALIDARG) a->err++;
        a->uninit(ctx);
    }
    return 0;
}

static void test_amsi(void *bad)
{
    HMODULE hamsi = LoadLibraryA("amsi.dll");
    CHECK(hamsi != NULL);
    if (!hamsi) return;

    struct amsi_thread_arg api = {
        .init     = (void *)GetProcAddress(hamsi, "AmsiInitialize"),
        .uninit   = (void *)GetProcAddress(hamsi, "AmsiUninitialize"),
        .open     = (void *)GetProcAddress(hamsi, "AmsiOpenSession"),
        .close    = (void *)GetProcAddress(hamsi, "AmsiCloseSession"),
        .scan_buf = (void *)GetProcAddress(hamsi, "AmsiScanBuffer"),
        .scan_str = (void *)GetProcAddress(hamsi, "AmsiScanString"),
        .notify   = (void *)GetProcAddress(hamsi, "AmsiNotifyOperation"),
        .err      = 0,
    };
    CHECK(api.init && api.uninit && api.open && api.close && api.scan_buf && api.scan_str && api.notify);
    if (!api.init || !api.uninit || !api.open || !api.close || !api.scan_buf || !api.scan_str || !api.notify)
        return;

    /* Invalid init args */
    HAMSICONTEXT_ c1 = NULL, c2 = NULL;
    CHECK(api.init(NULL, &c1) == E_INVALIDARG);
    CHECK(api.init(L"", &c1) == E_INVALIDARG);
    CHECK(api.init(L"App", NULL) == E_INVALIDARG);
    CHECK(api.init((LPCWSTR)bad, &c1) == E_POINTER);
    CHECK(api.init(L"App", (HAMSICONTEXT_ *)bad) == E_POINTER);

    CHECK(api.init(L"TitaniaTest1", &c1) == S_OK && c1 != NULL);
    CHECK(api.init(L"TitaniaTest2", &c2) == S_OK && c2 != NULL && c2 != c1);

    /* Session open/close & cross-context rejection */
    HAMSISESSION_ s1 = NULL, s2 = NULL;
    CHECK(api.open(NULL, &s1) == E_INVALIDARG);
    CHECK(api.open((HAMSICONTEXT_)(uintptr_t)0xbadc0de, &s1) == E_INVALIDARG);
    CHECK(api.open(c1, NULL) == E_INVALIDARG);
    CHECK(api.open(c1, (HAMSISESSION_ *)bad) == E_POINTER);
    CHECK(api.open(c1, &s1) == S_OK && s1 != NULL);
    CHECK(api.open(c2, &s2) == S_OK && s2 != NULL && s2 != s1);

    char payload[] = "sample scan buffer";
    AMSI_RESULT_ res = 0xdeadbeef;

    /* Valid scans with open session and NULL session */
    CHECK(api.scan_buf(c1, payload, sizeof(payload), L"test.bin", s1, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
    res = 0xdeadbeef;
    CHECK(api.scan_buf(c1, payload, sizeof(payload), NULL, NULL, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
    res = 0xdeadbeef;
    CHECK(api.scan_str(c1, L"Write-Host 'hi'", L"script.ps1", s1, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
    res = 0xdeadbeef;
    CHECK(api.scan_str(c1, L"", NULL, NULL, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
    res = 0xdeadbeef;
    CHECK(api.notify(c1, payload, sizeof(payload), L"op.bin", &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
    res = 0xdeadbeef;
    CHECK(api.notify(c1, payload, sizeof(payload), NULL, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);

    /* Unaligned AMSI_RESULT and unaligned string */
    BYTE ures[8] = {0};
    BYTE ustr[64];
    const WCHAR wtext[] = L"unaligned scan string";
    memcpy(ustr + 1, wtext, sizeof(wtext));
    CHECK(api.scan_str(c1, (LPCWSTR)(ustr + 1), (LPCWSTR)(ustr + 1), s1, (AMSI_RESULT_ *)(ures + 1)) == S_OK);
    AMSI_RESULT_ got_r = 0;
    memcpy(&got_r, ures + 1, sizeof(AMSI_RESULT_));
    CHECK(got_r == AMSI_RESULT_NOT_DETECTED_);

    /* Large script > 32 KB (> 20,000 WCHARs) must succeed without hitting a 16K cap (H2) */
    {
        const size_t nchars = 24000;
        WCHAR *big_str = (WCHAR *)VirtualAlloc(NULL, (nchars + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big_str != NULL);
        if (big_str) {
            for (size_t i = 0; i < nchars; i++) big_str[i] = L'A';
            big_str[nchars] = 0;
            res = 0xdeadbeef;
            CHECK(api.scan_str(c1, big_str, L"large.ps1", s1, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
            VirtualFree(big_str, 0, MEM_RELEASE);
        }
    }

    /* Odd-aligned string spanning into a PAGE_NOACCESS guard page must fail safely with E_POINTER */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
            /* Unterminated string ending with a 2-byte WCHAR split across offset 4095 / 4096 */
            memset(pages + 4080, 'X', 16);
            CHECK(api.scan_str(c1, (LPCWSTR)(pages + 4081), NULL, s1, &res) == E_POINTER);
            /* Terminated odd-aligned string fitting entirely before offset 4096 succeeds */
            pages[4093] = 0;
            pages[4094] = 0;
            res = 0xdeadbeef;
            CHECK(api.scan_str(c1, (LPCWSTR)(pages + 4081), NULL, s1, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* Large buffer (2 MB) & address wrap-around safety (M3) */
    {
        const ULONG big_len = 2u * 1024u * 1024u;
        void *big_buf = VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(big_buf != NULL);
        if (big_buf) {
            res = 0xdeadbeef;
            CHECK(api.scan_buf(c1, big_buf, big_len, L"big.bin", s1, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);
            VirtualFree(big_buf, 0, MEM_RELEASE);
        }
        CHECK(IsBadReadPtr((const void *)(uintptr_t)-4, 8) == TRUE);
        CHECK(api.scan_buf(c1, (void *)(uintptr_t)-4, 8, NULL, s1, &res) == E_POINTER);
    }

    /* Cross-context session mismatch must fail; closing s2 on c1 must leave s2 open on c2 */
    CHECK(api.scan_buf(c1, payload, sizeof(payload), NULL, s2, &res) == E_INVALIDARG);
    CHECK(api.scan_str(c2, L"x", NULL, s1, &res) == E_INVALIDARG);
    api.close(c1, s2);
    res = 0xdeadbeef;
    CHECK(api.scan_buf(c2, payload, sizeof(payload), NULL, s2, &res) == S_OK && res == AMSI_RESULT_NOT_DETECTED_);

    /* Invalid/NULL/bad args on scan & notify */
    CHECK(api.scan_buf(NULL, payload, sizeof(payload), NULL, NULL, &res) == E_INVALIDARG);
    CHECK(api.scan_buf(c1, NULL, sizeof(payload), NULL, NULL, &res) == E_INVALIDARG);
    CHECK(api.scan_buf(c1, payload, 0, NULL, NULL, &res) == E_INVALIDARG);
    CHECK(api.scan_buf(c1, payload, sizeof(payload), NULL, NULL, NULL) == E_INVALIDARG);
    CHECK(api.scan_buf(c1, bad, 16, NULL, NULL, &res) == E_POINTER);
    CHECK(api.scan_buf(c1, payload, sizeof(payload), (LPCWSTR)bad, NULL, &res) == E_POINTER);
    CHECK(api.scan_buf(c1, payload, sizeof(payload), NULL, NULL, (AMSI_RESULT_ *)bad) == E_POINTER);

    CHECK(api.scan_str(NULL, L"a", NULL, NULL, &res) == E_INVALIDARG);
    CHECK(api.scan_str(c1, NULL, NULL, NULL, &res) == E_INVALIDARG);
    CHECK(api.scan_str(c1, L"a", NULL, NULL, NULL) == E_INVALIDARG);
    CHECK(api.scan_str(c1, (LPCWSTR)bad, NULL, NULL, &res) == E_POINTER);
    CHECK(api.scan_str(c1, L"a", (LPCWSTR)bad, NULL, &res) == E_POINTER);
    CHECK(api.scan_str(c1, L"a", NULL, NULL, (AMSI_RESULT_ *)bad) == E_POINTER);

    CHECK(api.notify(NULL, payload, sizeof(payload), NULL, &res) == E_INVALIDARG);
    CHECK(api.notify(c1, NULL, sizeof(payload), NULL, &res) == E_INVALIDARG);
    CHECK(api.notify(c1, payload, 0, NULL, &res) == E_INVALIDARG);
    CHECK(api.notify(c1, payload, sizeof(payload), NULL, NULL) == E_INVALIDARG);
    CHECK(api.notify(c1, bad, 16, NULL, &res) == E_POINTER);
    CHECK(api.notify(c1, payload, sizeof(payload), (LPCWSTR)bad, &res) == E_POINTER);
    CHECK(api.notify(c1, payload, sizeof(payload), NULL, (AMSI_RESULT_ *)bad) == E_POINTER);

    /* Close session -> subsequent scans with closed session fail */
    api.close(c1, s1);
    CHECK(api.scan_buf(c1, payload, sizeof(payload), NULL, s1, &res) == E_INVALIDARG);
    CHECK(api.scan_str(c1, L"x", NULL, s1, &res) == E_INVALIDARG);

    /* Uninitialize -> subsequent calls with uninitialized context fail */
    api.uninit(c1);
    CHECK(api.open(c1, &s1) == E_INVALIDARG);
    CHECK(api.scan_buf(c1, payload, sizeof(payload), NULL, NULL, &res) == E_INVALIDARG);
    CHECK(api.notify(c1, payload, sizeof(payload), NULL, &res) == E_INVALIDARG);

    /* Uninitializing c2 also invalidates its open session s2 */
    api.uninit(c2);
    CHECK(api.scan_buf(c2, payload, sizeof(payload), NULL, s2, &res) == E_INVALIDARG);

    /* Safe no-ops on NULL / bogus handles */
    api.close(NULL, NULL);
    api.close(c1, s1);
    api.uninit(NULL);
    api.uninit((HAMSICONTEXT_)(uintptr_t)0xdeadbeef);

    /* Multithreaded stress test */
    HANDLE threads[4];
    struct amsi_thread_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i] = api;
        threads[i] = CreateThread(NULL, 0, amsi_worker, &args[i], 0, NULL);
        CHECK(threads[i] != NULL);
    }
    for (int i = 0; i < 4; i++) {
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 10000) == WAIT_OBJECT_0);
            CloseHandle(threads[i]);
            CHECK(args[i].err == 0);
        }
    }

    FreeLibrary(hamsi);
}

/* ==================================================================
 *  wldp.dll tests
 * ================================================================== */
static void test_wldp(void *bad)
{
    HMODULE hwldp = LoadLibraryA("wldp.dll");
    CHECK(hwldp != NULL);
    if (!hwldp) return;

    HRESULT (WINAPI *pQueryMode)(DWORD *) = (void *)GetProcAddress(hwldp, "WldpQueryWindowsLockdownMode");
    HRESULT (WINAPI *pGetPolicy)(const WLDP_HOST_INFORMATION_ *, DWORD *, DWORD) = (void *)GetProcAddress(hwldp, "WldpGetLockdownPolicy");
    HRESULT (WINAPI *pIsDynEnabled)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpIsDynamicCodePolicyEnabled");
    HRESULT (WINAPI *pQueryTrust)(HANDLE, PVOID, ULONG) = (void *)GetProcAddress(hwldp, "WldpQueryDynamicCodeTrust");
    HRESULT (WINAPI *pSetTrust)(HANDLE) = (void *)GetProcAddress(hwldp, "WldpSetDynamicCodeTrust");
    HRESULT (WINAPI *pIsApproved)(const GUID *, const WLDP_HOST_INFORMATION_ *, BOOL *, ULONG) = (void *)GetProcAddress(hwldp, "WldpIsClassInApprovedList");

    CHECK(pQueryMode && pGetPolicy && pIsDynEnabled && pQueryTrust && pSetTrust && pIsApproved);
    if (!pQueryMode || !pGetPolicy || !pIsDynEnabled || !pQueryTrust || !pSetTrust || !pIsApproved)
        return;

    /* WldpQueryWindowsLockdownMode */
    DWORD mode = 0xdeadbeef;
    CHECK(pQueryMode(&mode) == S_OK && mode == WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED_);
    CHECK(pQueryMode(NULL) == E_INVALIDARG);
    CHECK(pQueryMode((DWORD *)bad) == E_POINTER);
    BYTE umode[8];
    memset(umode, 0xaa, sizeof(umode));
    CHECK(pQueryMode((DWORD *)(umode + 1)) == S_OK);
    memcpy(&mode, umode + 1, sizeof(DWORD));
    CHECK(mode == WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED_);

    /* WldpIsDynamicCodePolicyEnabled */
    BOOL enabled = TRUE;
    CHECK(pIsDynEnabled(&enabled) == S_OK && enabled == FALSE);
    CHECK(pIsDynEnabled(NULL) == E_INVALIDARG);
    CHECK(pIsDynEnabled((BOOL *)bad) == E_POINTER);

    /* WldpGetLockdownPolicy */
    DWORD state = 0xdeadbeef;
    CHECK(pGetPolicy(NULL, &state, 0) == HRESULT_FROM_NT_SUCCESS_ && state == WLDP_LOCKDOWN_DEFINED_FLAG_);

    WLDP_HOST_INFORMATION_ info = { 1, WLDP_HOST_ID_GLOBAL_, L"script.ps1", NULL };
    state = 0xdeadbeef;
    CHECK(pGetPolicy(&info, &state, 0) == S_OK && state == WLDP_LOCKDOWN_DEFINED_FLAG_);

    /* Unaligned host info & state */
    BYTE uinfo[64], ustate[8];
    memcpy(uinfo + 1, &info, sizeof(info));
    CHECK(pGetPolicy((const WLDP_HOST_INFORMATION_ *)(uinfo + 1), (DWORD *)(ustate + 1), 0) == S_OK);
    memcpy(&state, ustate + 1, sizeof(DWORD));
    CHECK(state == WLDP_LOCKDOWN_DEFINED_FLAG_);

    /* Invalid revision, hostId, flags, pointers */
    WLDP_HOST_INFORMATION_ bad_rev = { 2, WLDP_HOST_ID_GLOBAL_, NULL, NULL };
    WLDP_HOST_INFORMATION_ bad_host = { 1, WLDP_HOST_ID_MAX_, NULL, NULL };
    WLDP_HOST_INFORMATION_ bad_src = { 1, WLDP_HOST_ID_POWERSHELL_, (const WCHAR *)bad, NULL };
    CHECK(pGetPolicy(&bad_rev, &state, 0) == E_INVALIDARG);
    CHECK(pGetPolicy(&bad_host, &state, 0) == E_INVALIDARG);
    CHECK(pGetPolicy(&bad_src, &state, 0) == E_POINTER);
    CHECK(pGetPolicy(&info, &state, 1) == E_INVALIDARG);
    CHECK(pGetPolicy(&info, NULL, 0) == E_INVALIDARG);
    CHECK(pGetPolicy((const WLDP_HOST_INFORMATION_ *)bad, &state, 0) == E_POINTER);
    CHECK(pGetPolicy(&info, (DWORD *)bad, 0) == E_POINTER);

    /* WldpQueryDynamicCodeTrust & WldpSetDynamicCodeTrust */
    BYTE code_img[64] = { 'M', 'Z', 0 };
    CHECK(pQueryTrust(NULL, code_img, sizeof(code_img)) == S_OK);
    CHECK(pQueryTrust(NULL, NULL, 0) == E_INVALIDARG);
    CHECK(pQueryTrust(NULL, code_img, 0) == E_INVALIDARG);
    CHECK(pQueryTrust(NULL, bad, 64) == E_POINTER);
    CHECK(pQueryTrust(NULL, (PVOID)(uintptr_t)-4, 8) == E_POINTER);
    CHECK(pQueryTrust(INVALID_HANDLE_VALUE, NULL, 0) == E_INVALIDARG);
    CHECK(pQueryTrust((HANDLE)(uintptr_t)0xbad1234, NULL, 0) == HRESULT_INVALID_HANDLE_);

    CHECK(pSetTrust(NULL) == E_INVALIDARG);
    CHECK(pSetTrust(INVALID_HANDLE_VALUE) == E_INVALIDARG);
    CHECK(pSetTrust((HANDLE)(uintptr_t)0xbad1234) == HRESULT_INVALID_HANDLE_);

    /* Non-file kernel handle (event) must be rejected with HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hev != NULL);
    if (hev) {
        CHECK(pQueryTrust(hev, NULL, 0) == HRESULT_INVALID_HANDLE_);
        CHECK(pSetTrust(hev) == HRESULT_INVALID_HANDLE_);
        CloseHandle(hev);
    }

    /* Open a real temp file handle to validate file-handle trust checks */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && GetTempFileNameW(tmp_dir, L"wld", 0, tmp_file) != 0);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(pQueryTrust(hf, NULL, 0) == S_OK);
        CHECK(pQueryTrust(hf, code_img, sizeof(code_img)) == E_INVALIDARG); /* both set */
        CHECK(pSetTrust(hf) == S_OK);
        CloseHandle(hf);
        CHECK(pQueryTrust(hf, NULL, 0) == HRESULT_INVALID_HANDLE_); /* closed handle */
        CHECK(pSetTrust(hf) == HRESULT_INVALID_HANDLE_);
    }

    /* WldpIsClassInApprovedList */
    BOOL approved = FALSE;
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &info, &approved, 0) == S_OK && approved == TRUE);

    /* Unaligned CLSID, hostInfo, approved */
    BYTE uguid[32], uapp[8];
    memcpy(uguid + 1, &WINDOWS_APP_ID_, sizeof(GUID));
    memset(uapp, 0, sizeof(uapp));
    CHECK(pIsApproved((const GUID *)(uguid + 1), (const WLDP_HOST_INFORMATION_ *)(uinfo + 1), (BOOL *)(uapp + 1), 0) == S_OK);
    memcpy(&approved, uapp + 1, sizeof(BOOL));
    CHECK(approved == TRUE);

    CHECK(pIsApproved(NULL, &info, &approved, 0) == E_INVALIDARG);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, NULL, &approved, 0) == E_INVALIDARG);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &info, NULL, 0) == E_INVALIDARG);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &info, &approved, 1) == E_INVALIDARG);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &bad_rev, &approved, 0) == E_INVALIDARG);
    CHECK(pIsApproved((const GUID *)bad, &info, &approved, 0) == E_POINTER);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, (const WLDP_HOST_INFORMATION_ *)bad, &approved, 0) == E_POINTER);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &info, (BOOL *)bad, 0) == E_POINTER);

    FreeLibrary(hwldp);
}

/* ==================================================================
 *  apphelp.dll tests
 * ================================================================== */
static void test_apphelp(void *bad)
{
    HMODULE happ = LoadLibraryA("apphelp.dll");
    CHECK(happ != NULL);
    if (!happ) return;

    BOOL  (WINAPI *pCheckShell)(const GUID *, BOOL, ULONGLONG *) = (void *)GetProcAddress(happ, "ApphelpCheckShellObject");
    HSDB_ (WINAPI *pSdbInit)(DWORD, LPCWSTR) = (void *)GetProcAddress(happ, "SdbInitDatabase");
    void  (WINAPI *pSdbRelease)(HSDB_) = (void *)GetProcAddress(happ, "SdbReleaseDatabase");
    BOOL  (WINAPI *pSdbMatch)(HSDB_, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, SDBQUERYRESULT_ *) = (void *)GetProcAddress(happ, "SdbGetMatchingExe");
    void  (WINAPI *pSdbRelMatch)(HSDB_, TAGREF_) = (void *)GetProcAddress(happ, "SdbReleaseMatchingExe");
    void  (WINAPI *pSdbPatchDir)(HSDB_, WCHAR *, DWORD) = (void *)GetProcAddress(happ, "SdbGetAppPatchDir");
    BOOL  (WINAPI *pCheckRunAppEx)(HANDLE, PVOID, PVOID, LPCWSTR, PVOID, USHORT, ULONG *, PVOID *, ULONG *, PVOID *, ULONG *, ULONG *, ULONG64 *, ULONG *)
        = (void *)GetProcAddress(happ, "ApphelpCheckRunAppEx");
    BOOL  (WINAPI *pCheckIS)(PVOID, LPCWSTR) = (void *)GetProcAddress(happ, "ApphelpCheckInstallShieldPackage");
    BOOL  (WINAPI *pCheckMsi)(PVOID, LPCWSTR) = (void *)GetProcAddress(happ, "ApphelpCheckMsiPackage");

    CHECK(pCheckShell && pSdbInit && pSdbRelease && pSdbMatch && pSdbRelMatch && pSdbPatchDir && pCheckRunAppEx && pCheckIS && pCheckMsi);
    if (!pCheckShell || !pSdbInit || !pSdbRelease || !pSdbMatch || !pSdbRelMatch || !pSdbPatchDir || !pCheckRunAppEx)
        return;

    /* ApphelpCheckShellObject */
    ULONGLONG flags = 0xdeadbeefcafebabeULL;
    SetLastError(0x1234);
    CHECK(pCheckShell(&WINDOWS_APP_ID_, FALSE, &flags) == TRUE && flags == 0 && GetLastError() == 0x1234);
    flags = 0xdeadbeefcafebabeULL;
    CHECK(pCheckShell(&WINDOWS_APP_ID_, TRUE, &flags) == TRUE && flags == 0);
    CHECK(pCheckShell(&WINDOWS_APP_ID_, FALSE, NULL) == TRUE);

    /* Unaligned CLSID & flags */
    BYTE uclsid[32], uflags[16];
    memcpy(uclsid + 1, &WINDOWS_APP_ID_, sizeof(GUID));
    memset(uflags, 0x55, sizeof(uflags));
    CHECK(pCheckShell((const GUID *)(uclsid + 1), FALSE, (ULONGLONG *)(uflags + 1)) == TRUE);
    memcpy(&flags, uflags + 1, sizeof(ULONGLONG));
    CHECK(flags == 0);

    SetLastError(0);
    CHECK(pCheckShell(NULL, FALSE, &flags) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pCheckShell((const GUID *)bad, FALSE, &flags) == FALSE && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(pCheckShell(&WINDOWS_APP_ID_, FALSE, (ULONGLONG *)bad) == FALSE && GetLastError() == ERROR_NOACCESS);

    /* SdbInitDatabase / SdbReleaseDatabase (M1: HID_DATABASE_FULLPATH = 0x2) */
    HSDB_ db1 = pSdbInit(0x80030000u /* SDB_DATABASE_MAIN_SHIM */, NULL);
    HSDB_ db2 = pSdbInit(0x00000002u /* HID_DATABASE_FULLPATH */, L"C:\\Windows\\AppPatch\\sysmain.sdb");
    HSDB_ db3 = pSdbInit(0x10000000u /* high database-type bit, not FULLPATH */, NULL);
    CHECK(db1 != NULL && db2 != NULL && db3 != NULL && db1 != db2 && db1 != db3);
    pSdbRelease(db3);

    SetLastError(0);
    CHECK(pSdbInit(0x00000002u /* HID_DATABASE_FULLPATH */, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pSdbInit(0, L"") == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pSdbInit(0, (LPCWSTR)bad) == NULL && GetLastError() == ERROR_NOACCESS);

    /* SdbGetMatchingExe: clean zeroed result on valid args, errors on invalid/bad args */
    SDBQUERYRESULT_ qr;
    memset(&qr, 0xAB, sizeof(qr));
    CHECK(pSdbMatch(db1, L"C:\\Windows\\System32\\notepad.exe", NULL, NULL, 0, &qr) == FALSE);
    CHECK(qr.dwExeCount == 0 && qr.dwLayerCount == 0 && qr.dwFlags == 0 && qr.rgGuidDB[15].Data1 == 0);

    /* NULL hsdb uses default DB */
    memset(&qr, 0xCD, sizeof(qr));
    CHECK(pSdbMatch(NULL, L"C:\\test.exe", L"test.exe", L"FOO=BAR\0", 0, &qr) == FALSE);
    CHECK(qr.dwExeCount == 0 && qr.dwLayerCount == 0);

    /* Unaligned SDBQUERYRESULT buffer */
    BYTE uqr[sizeof(SDBQUERYRESULT_) + 8];
    memset(uqr, 0xEE, sizeof(uqr));
    CHECK(pSdbMatch(db1, L"C:\\test.exe", NULL, NULL, 0, (SDBQUERYRESULT_ *)(uqr + 1)) == FALSE);
    int all_zero = 1;
    for (size_t i = 0; i < sizeof(SDBQUERYRESULT_); i++) if (uqr[1 + i] != 0) { all_zero = 0; break; }
    CHECK(all_zero);

    pSdbRelMatch(db1, 0);

    /* Invalid/released handle & bad pointers */
    pSdbRelease(db2);
    SetLastError(0);
    CHECK(pSdbMatch(db2, L"C:\\test.exe", NULL, NULL, 0, &qr) == FALSE && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(pSdbMatch(db1, NULL, NULL, NULL, 0, &qr) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pSdbMatch(db1, L"", NULL, NULL, 0, &qr) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pSdbMatch(db1, L"C:\\test.exe", NULL, NULL, 0, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pSdbMatch(db1, (LPCWSTR)bad, NULL, NULL, 0, &qr) == FALSE && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(pSdbMatch(db1, L"C:\\test.exe", (LPCWSTR)bad, NULL, 0, &qr) == FALSE && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(pSdbMatch(db1, L"C:\\test.exe", NULL, (LPCWSTR)bad, 0, &qr) == FALSE && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(pSdbMatch(db1, L"C:\\test.exe", NULL, NULL, 0, (SDBQUERYRESULT_ *)bad) == FALSE && GetLastError() == ERROR_NOACCESS);

    /* SdbGetAppPatchDir (H1 + L1 + L4 edge cases) */
    WCHAR patch_dir[64];
    memset(patch_dir, 0xAA, sizeof(patch_dir));
    pSdbPatchDir(db1, patch_dir, 64);
    CHECK(wcscmp(patch_dir, L"C:\\Windows\\AppPatch") == 0);

    /* Exact fit (20 WCHARs = 19 chars + NUL) */
    WCHAR exact_dir[20];
    memset(exact_dir, 0xAA, sizeof(exact_dir));
    pSdbPatchDir(NULL, exact_dir, 20);
    CHECK(wcscmp(exact_dir, L"C:\\Windows\\AppPatch") == 0);

    /* Short buffers (size <= 19) write empty string per MSDN/ReactOS */
    WCHAR tiny[20];
    memset(tiny, 0xAA, sizeof(tiny));
    pSdbPatchDir(NULL, tiny, 5);
    CHECK(tiny[0] == 0);
    memset(tiny, 0xAA, sizeof(tiny));
    pSdbPatchDir(NULL, tiny, 19);
    CHECK(tiny[0] == 0);
    memset(tiny, 0xAA, sizeof(tiny));
    pSdbPatchDir(NULL, tiny, 1);
    CHECK(tiny[0] == 0 && tiny[1] == 0xAAAA);

    /* size == 0 and invalid hsdb leave buffer untouched */
    memset(tiny, 0x55, sizeof(tiny));
    pSdbPatchDir(NULL, tiny, 0);
    CHECK(tiny[0] == 0x5555);
    pSdbPatchDir(db2 /* released */, tiny, 20);
    CHECK(tiny[0] == 0x5555);

    /* i386 overflow & over-probing regression (H1): size = 0x80000000u / 0x80000001u */
    pSdbPatchDir(NULL, (WCHAR *)bad, 16);
    pSdbPatchDir(NULL, (WCHAR *)bad, 0x80000000u);
    pSdbPatchDir(NULL, (WCHAR *)bad, 0x80000001u);
    memset(patch_dir, 0xAA, sizeof(patch_dir));
    pSdbPatchDir(NULL, patch_dir, 0x80000000u);
    CHECK(wcscmp(patch_dir, L"C:\\Windows\\AppPatch") == 0);

    /* Unaligned path pointer */
    BYTE upatch[64];
    memset(upatch, 0xAA, sizeof(upatch));
    pSdbPatchDir(NULL, (WCHAR *)(upatch + 1), 24);
    WCHAR aligned_copy[24];
    memcpy(aligned_copy, upatch + 1, sizeof(aligned_copy));
    CHECK(wcscmp(aligned_copy, L"C:\\Windows\\AppPatch") == 0);

    pSdbRelease(db1);
    pSdbRelease(NULL);
    pSdbRelease(db1); /* double release safe */

    /* ApphelpCheckRunAppEx */
    ULONG reason = 0x99, ac_size = 0x99, sxs_size = 0x99, fusion = 0x99, f2 = 0x99;
    ULONG64 f1 = 0x9999;
    PVOID ac_data = (PVOID)(uintptr_t)0x1234, sxs_data = (PVOID)(uintptr_t)0x5678;
    CHECK(pCheckRunAppEx(NULL, NULL, NULL, L"C:\\Windows\\System32\\cmd.exe", NULL, 0,
                         &reason, &ac_data, &ac_size, &sxs_data, &sxs_size, &fusion, &f1, &f2) == TRUE);
    CHECK(reason == 0 && ac_data == NULL && ac_size == 0 && sxs_data == NULL &&
          sxs_size == 0 && fusion == 0 && f1 == 0 && f2 == 0);

    /* All optional out pointers NULL */
    CHECK(pCheckRunAppEx(NULL, NULL, NULL, L"C:\\app.exe", NULL, 0,
                         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == TRUE);

    /* Unaligned out pointers */
    BYTE u_reason[8], u_f1[16];
    memset(u_reason, 0xFF, sizeof(u_reason));
    memset(u_f1, 0xFF, sizeof(u_f1));
    CHECK(pCheckRunAppEx(NULL, NULL, NULL, L"C:\\app.exe", NULL, 0,
                         (ULONG *)(u_reason + 1), NULL, NULL, NULL, NULL, NULL, (ULONG64 *)(u_f1 + 1), NULL) == TRUE);
    memcpy(&reason, u_reason + 1, sizeof(ULONG));
    memcpy(&f1, u_f1 + 1, sizeof(ULONG64));
    CHECK(reason == 0 && f1 == 0);

    /* M2: INVALID_HANDLE_VALUE is the normal sentinel for "no file handle, evaluate by ApplicationName" */
    reason = 0x99;
    CHECK(pCheckRunAppEx(INVALID_HANDLE_VALUE, NULL, NULL, L"C:\\app.exe", NULL, 0,
                         &reason, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == TRUE && reason == 0);

    /* Real open FileHandle (with NULL ApplicationName, with path, with bad path, and after CloseHandle) */
    {
        WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
        DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
        CHECK(n > 0 && GetTempFileNameW(tmp_dir, L"aph", 0, tmp_file) != 0);
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            reason = 0x99;
            CHECK(pCheckRunAppEx(hf, NULL, NULL, NULL, NULL, 0,
                                 &reason, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == TRUE && reason == 0);
            reason = 0x99;
            CHECK(pCheckRunAppEx(hf, NULL, NULL, L"C:\\app.exe", NULL, 0,
                                 &reason, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == TRUE && reason == 0);
            SetLastError(0);
            CHECK(pCheckRunAppEx(hf, NULL, NULL, (LPCWSTR)bad, NULL, 0,
                                 NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
                  GetLastError() == ERROR_NOACCESS);
            CloseHandle(hf);
            SetLastError(0);
            CHECK(pCheckRunAppEx(hf, NULL, NULL, NULL, NULL, 0,
                                 NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
                  GetLastError() == ERROR_INVALID_HANDLE);
        }
    }

    /* Error cases for ApphelpCheckRunAppEx */
    SetLastError(0);
    CHECK(pCheckRunAppEx(NULL, NULL, NULL, NULL, NULL, 0,
                         &reason, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pCheckRunAppEx(INVALID_HANDLE_VALUE, NULL, NULL, NULL, NULL, 0,
                         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pCheckRunAppEx(INVALID_HANDLE_VALUE, NULL, NULL, L"", NULL, 0,
                         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pCheckRunAppEx((HANDLE)(uintptr_t)0xbad1234, NULL, NULL, NULL, NULL, 0,
                         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
          GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(pCheckRunAppEx(NULL, NULL, NULL, (LPCWSTR)bad, NULL, 0,
                         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE &&
          GetLastError() == ERROR_NOACCESS);
    /* Atomic output validation: bad SomeFlag2 must not clobber Reason */
    reason = 0x7777;
    SetLastError(0);
    CHECK(pCheckRunAppEx(NULL, NULL, NULL, L"C:\\app.exe", NULL, 0,
                         &reason, NULL, NULL, NULL, NULL, NULL, NULL, (ULONG *)bad) == FALSE &&
          GetLastError() == ERROR_NOACCESS && reason == 0x7777);

    /* Package checks */
    CHECK(pCheckIS(NULL, L"C:\\setup.exe") == TRUE);
    CHECK(pCheckIS(NULL, NULL) == TRUE);
    CHECK(pCheckIS(NULL, (LPCWSTR)bad) == FALSE && GetLastError() == ERROR_NOACCESS);
    CHECK(pCheckMsi(NULL, L"C:\\pkg.msi") == TRUE);
    CHECK(pCheckMsi(NULL, (LPCWSTR)bad) == FALSE && GetLastError() == ERROR_NOACCESS);

    /* Topic 391: SdbOpenDatabase, SdbCreateDatabase, SdbCloseDatabase, SdbGetFirstChild,
     * SdbGetPermLayerKeys, SdbSetPermLayerKeys, SetPermLayerState, ShimFlushCache */
    {
        typedef void *PDB_;
        typedef DWORD TAGID_;
        typedef PDB_ (WINAPI *SdbOpenDatabase_t)(LPCWSTR, DWORD);
        typedef PDB_ (WINAPI *SdbCreateDatabase_t)(LPCWSTR, DWORD);
        typedef void (WINAPI *SdbCloseDatabase_t)(PDB_);
        typedef TAGID_ (WINAPI *SdbGetFirstChild_t)(PDB_, TAGID_);
        typedef BOOL (WINAPI *SdbGetPermLayerKeys_t)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        typedef BOOL (WINAPI *SdbSetPermLayerKeys_t)(LPCWSTR, LPCWSTR, BOOL);
        typedef BOOL (WINAPI *SetPermLayerState_t)(LPCWSTR, LPCWSTR, DWORD, BOOL, BOOL);
        typedef BOOL (WINAPI *ShimFlushCache_t)(HWND, HINSTANCE, LPCSTR, int);

        SdbOpenDatabase_t pOpenDb = (SdbOpenDatabase_t)GetProcAddress(happ, "SdbOpenDatabase");
        SdbCreateDatabase_t pCreateDb = (SdbCreateDatabase_t)GetProcAddress(happ, "SdbCreateDatabase");
        SdbCloseDatabase_t pCloseDb = (SdbCloseDatabase_t)GetProcAddress(happ, "SdbCloseDatabase");
        SdbGetFirstChild_t pFirstChild = (SdbGetFirstChild_t)GetProcAddress(happ, "SdbGetFirstChild");
        SdbGetPermLayerKeys_t pGetLayers = (SdbGetPermLayerKeys_t)GetProcAddress(happ, "SdbGetPermLayerKeys");
        SdbSetPermLayerKeys_t pSetLayers = (SdbSetPermLayerKeys_t)GetProcAddress(happ, "SdbSetPermLayerKeys");
        SetPermLayerState_t pSetState = (SetPermLayerState_t)GetProcAddress(happ, "SetPermLayerState");
        ShimFlushCache_t pFlush = (ShimFlushCache_t)GetProcAddress(happ, "ShimFlushCache");
        CHECK(pOpenDb && pCreateDb && pCloseDb && pFirstChild && pGetLayers && pSetLayers && pSetState && pFlush);

        if (pOpenDb && pCreateDb && pCloseDb && pFirstChild && pGetLayers && pSetLayers && pSetState && pFlush) {
            WCHAR tmp_dir[MAX_PATH], sdb_path[MAX_PATH], nt_path[MAX_PATH + 8], bad_sdb[MAX_PATH];
            DWORD dn = GetTempPathW(MAX_PATH, tmp_dir);
            CHECK(dn > 0 && dn < MAX_PATH - 40);
            swprintf(sdb_path, MAX_PATH, L"%lstt_test_391_%lu.sdb", tmp_dir, (unsigned long)GetCurrentProcessId());
            swprintf(nt_path, MAX_PATH + 8, L"\\??\\%ls", sdb_path);
            swprintf(bad_sdb, MAX_PATH, L"%lstt_bad_391_%lu.sdb", tmp_dir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(sdb_path);
            DeleteFileW(bad_sdb);

            /* Nonexistent SDB fails with ERROR_FILE_NOT_FOUND */
            SetLastError(0);
            CHECK(pOpenDb(sdb_path, 0 /* DOS_PATH */) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
            SetLastError(0);
            CHECK(pOpenDb(NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(pOpenDb(sdb_path, 2 /* invalid PATH_TYPE */) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(pOpenDb((LPCWSTR)bad, 0) == NULL && GetLastError() == ERROR_NOACCESS);

            /* Create clean SDB on disk and verify header + empty SdbGetFirstChild */
            PDB_ pdb = pCreateDb(sdb_path, 0 /* DOS_PATH */);
            CHECK(pdb != NULL);
            CHECK(pFirstChild(pdb, 0) == 0);
            pCloseDb(pdb);
            pCloseDb(pdb); /* double close safe */
            pCloseDb(NULL);
            CHECK(pFirstChild(pdb, 0) == 0); /* closed handle */
            CHECK(pFirstChild(NULL, 0) == 0);

            /* Re-open via DOS_PATH, NT_PATH (\??\ and L6 \DosDevices\) */
            WCHAR dosdev_path[MAX_PATH + 16];
            swprintf(dosdev_path, MAX_PATH + 16, L"\\DosDevices\\%ls", sdb_path);
            PDB_ pdb2 = pOpenDb(sdb_path, 0);
            PDB_ pdb3 = pOpenDb(nt_path, 1 /* NT_PATH */);
            PDB_ pdb4 = pOpenDb(dosdev_path, 1 /* NT_PATH */);
            CHECK(pdb2 != NULL && pdb3 != NULL && pdb4 != NULL && pdb2 != pdb3 && pdb3 != pdb4);
            CHECK(pFirstChild(pdb2, 0) == 0 && pFirstChild(pdb3, 0) == 0 && pFirstChild(pdb4, 0) == 0);
            pCloseDb(pdb2);
            pCloseDb(pdb3);
            pCloseDb(pdb4);

            /* Write real SDB binary with header + TAG_TYPE_LIST (0x7001, size 10) -> DWORD (0x4001) + WORD (0x3002) */
            BYTE sdb_bytes[28];
            DWORD hdr[3] = { 2u, 1u, 0x66626473u }; /* 'sdbf' */
            memcpy(sdb_bytes, hdr, 12);
            WORD list_tag = 0x7001u;
            DWORD list_sz = 10u; /* 6-byte DWORD tag + 4-byte WORD tag */
            WORD dw_tag = 0x4001u;
            DWORD dw_val = 0x12345678u;
            WORD w_tag = 0x3002u;
            WORD w_val = 0xABCDu;
            memcpy(sdb_bytes + 12, &list_tag, 2);
            memcpy(sdb_bytes + 14, &list_sz, 4);
            memcpy(sdb_bytes + 18, &dw_tag, 2);
            memcpy(sdb_bytes + 20, &dw_val, 4);
            memcpy(sdb_bytes + 24, &w_tag, 2);
            memcpy(sdb_bytes + 26, &w_val, 2);
            HANDLE hf = CreateFileW(sdb_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, sdb_bytes, sizeof(sdb_bytes), &wr, NULL);
                CloseHandle(hf);
            }
            PDB_ pdb_tags = pOpenDb(sdb_path, 0);
            CHECK(pdb_tags != NULL);
            if (pdb_tags) {
                CHECK(pFirstChild(pdb_tags, 0) == 12);  /* root -> LIST tag at offset 12 */
                CHECK(pFirstChild(pdb_tags, 12) == 18); /* LIST -> DWORD child at offset 18 */
                CHECK(pFirstChild(pdb_tags, 18) == 0);  /* DWORD has no children */
                CHECK(pFirstChild(pdb_tags, 999) == 0); /* OOB parent */
                pCloseDb(pdb_tags);
            }

            /* Corrupted SDB with overflowing list length must fail safely */
            DWORD bad_sz = 0xFFFFFFFFu;
            memcpy(sdb_bytes + 14, &bad_sz, 4);
            hf = CreateFileW(sdb_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, sdb_bytes, sizeof(sdb_bytes), &wr, NULL);
                CloseHandle(hf);
            }
            PDB_ pdb_corrupt = pOpenDb(sdb_path, 0);
            CHECK(pdb_corrupt != NULL);
            if (pdb_corrupt) {
                CHECK(pFirstChild(pdb_corrupt, 0) == 0);
                CHECK(pFirstChild(pdb_corrupt, 12) == 0);
                pCloseDb(pdb_corrupt);
            }

            /* Bad magic SDB rejected */
            hf = CreateFileW(bad_sdb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                const char *junk = "not-a-valid-sdb-file";
                DWORD wr = 0;
                WriteFile(hf, junk, (DWORD)strlen(junk), &wr, NULL);
                CloseHandle(hf);
            }
            SetLastError(0);
            CHECK(pOpenDb(bad_sdb, 0) == NULL && GetLastError() == ERROR_INVALID_DATA);

            DeleteFileW(sdb_path);
            DeleteFileW(bad_sdb);

            /* SdbSetPermLayerKeys / SdbGetPermLayerKeys / SetPermLayerState roundtrip */
            WCHAR test_exe[128];
            swprintf(test_exe, 128, L"C:\\TitaniaTest391_%lu\\game.exe", (unsigned long)GetCurrentProcessId());
            pSetLayers(test_exe, NULL, FALSE);
            pSetLayers(test_exe, NULL, TRUE);

            WCHAR lbuf[256];
            DWORD lsz = sizeof(lbuf);
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 1 /* GPLK_USER */) &&
                  GetLastError() == ERROR_FILE_NOT_FOUND && lsz == 0);

            CHECK(pSetLayers(test_exe, L"WINXPSP3 256COLOR", FALSE) == TRUE);

            /* Verify real registry backing under HKCU */
            {
                HKEY hk = NULL;
                CHECK(RegOpenKeyExW(HKEY_CURRENT_USER,
                                    L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers",
                                    0, KEY_READ, &hk) == ERROR_SUCCESS && hk != NULL);
                if (hk) {
                    WCHAR rbuf[256] = { 0 };
                    DWORD rtype = 0, rcb = sizeof(rbuf);
                    CHECK(RegQueryValueExW(hk, test_exe, NULL, &rtype, (BYTE *)rbuf, &rcb) == ERROR_SUCCESS &&
                          rtype == REG_SZ && wcscmp(rbuf, L"WINXPSP3 256COLOR") == 0);
                    RegCloseKey(hk);
                }
            }

            /* Size query & ERROR_INSUFFICIENT_BUFFER */
            DWORD need = 0;
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, NULL, &need, 1) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == sizeof(L"WINXPSP3 256COLOR"));
            DWORD small = need - 2;
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &small, 1) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER && small == need);
            lsz = need;
            memset(lbuf, 0, sizeof(lbuf));
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 1) == TRUE &&
                  lsz == need && wcscmp(lbuf, L"WINXPSP3 256COLOR") == 0);

            /* L5: SdbGetPermLayerKeys must NOT clobber *size when layers is unwritable */
            {
                DWORD sentinel = sizeof(lbuf);
                SetLastError(0);
                CHECK(!pGetLayers(test_exe, (LPWSTR)bad, &sentinel, 1) &&
                      GetLastError() == ERROR_NOACCESS && sentinel == sizeof(lbuf));
            }

            /* M6: SetPermLayerState dwFlags signifiers ('~' = 0x4) & invalid flag rejection */
            SetLastError(0);
            CHECK(!pSetState(test_exe, L"RUNASADMIN", 0x8u, FALSE, TRUE) &&
                  GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!pSetState(test_exe, NULL, 0, FALSE, TRUE) &&
                  GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(pSetState(test_exe, NULL, 0x4u /* '~' */, FALSE, TRUE) == TRUE);
            lsz = sizeof(lbuf);
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 1) == TRUE &&
                  wcscmp(lbuf, L"~ WINXPSP3 256COLOR") == 0);
            CHECK(pSetState(test_exe, NULL, 0x4u /* '~' */, FALSE, FALSE) == TRUE);
            lsz = sizeof(lbuf);
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 1) == TRUE &&
                  wcscmp(lbuf, L"WINXPSP3 256COLOR") == 0);

            /* SetPermLayerState add, case-insensitive dedup, remove */
            CHECK(pSetState(test_exe, L"RUNASADMIN", 0, FALSE, TRUE) == TRUE);
            CHECK(pSetState(test_exe, L"winxpsp3", 0, FALSE, TRUE) == TRUE); /* dedup */
            lsz = sizeof(lbuf);
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 1) == TRUE &&
                  wcscmp(lbuf, L"WINXPSP3 256COLOR RUNASADMIN") == 0);

            CHECK(pSetState(test_exe, L"256color", 0, FALSE, FALSE) == TRUE);
            lsz = sizeof(lbuf);
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 1) == TRUE &&
                  wcscmp(lbuf, L"WINXPSP3 RUNASADMIN") == 0);

            /* Machine hive + combined GPLK_USER | GPLK_MACHINE */
            CHECK(pSetState(test_exe, L"HIGHDPIAWARE", 0, TRUE, TRUE) == TRUE);
            lsz = sizeof(lbuf);
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 2 /* GPLK_MACHINE */) == TRUE &&
                  wcscmp(lbuf, L"HIGHDPIAWARE") == 0);
            lsz = sizeof(lbuf);
            CHECK(pGetLayers(test_exe, lbuf, &lsz, 3 /* GPLK_USER | GPLK_MACHINE */) == TRUE &&
                  wcscmp(lbuf, L"HIGHDPIAWARE WINXPSP3 RUNASADMIN") == 0);

            /* Remove all layers -> registry values deleted */
            CHECK(pSetState(test_exe, L"WINXPSP3", 0, FALSE, FALSE) == TRUE);
            CHECK(pSetState(test_exe, L"RUNASADMIN", 0, FALSE, FALSE) == TRUE);
            CHECK(pSetLayers(test_exe, L"", TRUE) == TRUE);
            lsz = sizeof(lbuf);
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 3) && GetLastError() == ERROR_FILE_NOT_FOUND && lsz == 0);

            /* Error validation */
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 0x10) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!pGetLayers((LPCWSTR)bad, lbuf, &lsz, 1) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, (DWORD *)bad, 1) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(!pSetLayers(NULL, L"WINXPSP3", FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!pSetState(test_exe, L"BAD LAYER", 0, FALSE, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!pSetState(test_exe, (LPCWSTR)bad, 0, FALSE, TRUE) && GetLastError() == ERROR_NOACCESS);

            /* ShimFlushCache & SdbReleaseMatchingExe */
            CHECK(pFlush(NULL, NULL, NULL, 0) == TRUE);
            pSdbRelMatch(NULL, 0);
            pSdbRelMatch(db1, 0x1234u);
        }
    }

    FreeLibrary(happ);
}

/* M4: Verify on-disk System32 stub PE images exist for all 5 DLLs */
static void test_system32_stubs(void)
{
    WCHAR sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysdir, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH - 32);
    if (!n || n >= MAX_PATH - 32) return;

    static const WCHAR *const dlls[] = { L"slc.dll", L"sppc.dll", L"amsi.dll", L"wldp.dll", L"apphelp.dll" };
    for (size_t i = 0; i < sizeof(dlls) / sizeof(dlls[0]); i++) {
        WCHAR full[MAX_PATH];
        wcscpy(full, sysdir);
        wcscat(full, L"\\");
        wcscat(full, dlls[i]);
        DWORD attr = GetFileAttributesW(full);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
        HANDLE hf = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE hdr[2] = { 0, 0 };
            DWORD rd = 0;
            CHECK(ReadFile(hf, hdr, 2, &rd, NULL) && rd == 2 && hdr[0] == 'M' && hdr[1] == 'Z');
            CloseHandle(hf);
        }
    }
}

int main(void)
{
    void *bad = bad_ptr_alloc();
    CHECK(bad != NULL);
    if (!bad) return 1;

    test_slc_sppc(bad);
    test_amsi(bad);
    test_wldp(bad);
    test_apphelp(bad);
    test_system32_stubs();

    VirtualFree(bad, 0, MEM_RELEASE);

    if (fails) {
        printf("LICENSING FAIL: %d failures\n", fails);
        return 1;
    }
    printf("LICENSING OK\n");
    return 0;
}
