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
#include <setjmp.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static jmp_buf g_av_jb;
static LONG CALLBACK lic_av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#define EXPECT_AV(expr) do { \
    PVOID vh_ = AddVectoredExceptionHandler(1, lic_av_veh); \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; (void)(expr); g_av_armed = 0; } \
    RemoveVectoredExceptionHandler(vh_); \
    CHECK(g_av_code == STATUS_ACCESS_VIOLATION); \
} while (0)

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); fails++; } \
} while (0)

static jmp_buf g_lic_jmp;
static volatile int g_lic_armed = 0;
static volatile DWORD g_lic_exc = 0;
static LONG CALLBACK lic_veh(EXCEPTION_POINTERS *ep)
{
    if (g_lic_armed) {
        g_lic_exc = ep->ExceptionRecord->ExceptionCode;
        g_lic_armed = 0;
        longjmp(g_lic_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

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

#define SL_E_LICENSE_FILE_NOT_INSTALLED_ ((HRESULT)0xC004F011)
#define SL_E_VALUE_NOT_FOUND_            ((HRESULT)0xC004F012)
#define SL_E_RIGHT_NOT_GRANTED_          ((HRESULT)0xC004F013)
#define SL_E_PKEY_NOT_INSTALLED_         ((HRESULT)0xC004F014)
#define SL_E_PRODUCT_SKU_NOT_INSTALLED_  ((HRESULT)0xC004F015)
#define SL_E_NOT_SUPPORTED_              ((HRESULT)0xC004F016)
#define SL_E_DATATYPE_MISMATCHED_        ((HRESULT)0xC004F01E)

typedef PVOID HSLP_;

enum {
    SL_GEN_STATE_IS_GENUINE_      = 0,
    SL_GEN_STATE_INVALID_LICENSE_ = 1,
    SL_GEN_STATE_TAMPERED_        = 2,
};

typedef struct {
    DWORD cbSize;
    DWORD type;
} SL_ACTIVATION_INFO_HEADER_;
_Static_assert(sizeof(SL_ACTIVATION_INFO_HEADER_) == 8, "SL_ACTIVATION_INFO_HEADER size");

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
    CHECK(pSLClose(NULL) == S_OK); /* Win11 26100: SLClose(NULL) is a no-op returning S_OK */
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
    CHECK(pSLGetWinInfoDW(L"", &dw) == (HRESULT)0xD000000Du && dw == 0xdeadbeef);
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
    CHECK(pSLGetWinInfo(L"", &dtype, &cb, &pb) == (HRESULT)0xD000000Du);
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

    /* SLGetPolicyInformation / SLGetPolicyInformationDWORD handle checks (Win11 26100: requires SLConsumeRight) */
    CHECK(pSLGetPolInfoDW(h1, L"Kernel-ProductInfo", &dw) == SL_E_RIGHT_NOT_GRANTED_);
    CHECK(pSLGetPolInfo(h1, L"Kernel-MUI-Language-Allowed", &dtype, &cb, &pb) == SL_E_RIGHT_NOT_GRANTED_);
    {
        HRESULT (WINAPI *pConsume)(HSLC, const SLID *, const SLID *, LPCWSTR, PVOID) = (void *)GetProcAddress(hslc, "SLConsumeRight");
        CHECK(pConsume && pConsume(h1, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, NULL, NULL) == S_OK);
    }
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

    CHECK(pSLGetLicStatus(h1, &UNKNOWN_GUID_, NULL, NULL, &count, &st) == SL_E_PRODUCT_SKU_NOT_INSTALLED_);
    CHECK(pSLGetLicStatus(h1, NULL, &UNKNOWN_GUID_, NULL, &count, &st) == SL_E_PRODUCT_SKU_NOT_INSTALLED_);
    CHECK(pSLGetLicStatus(h2, NULL, NULL, NULL, &count, &st) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(NULL, NULL, NULL, NULL, &count, &st) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, NULL, &st) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, &count, NULL) == E_INVALIDARG);
    CHECK(pSLGetLicStatus(h1, (const SLID *)bad, NULL, NULL, &count, &st) == E_POINTER);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, (LPCWSTR)bad, &count, &st) == E_POINTER);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, (UINT *)bad, &st) == E_POINTER);
    CHECK(pSLGetLicStatus(h1, NULL, NULL, NULL, &count, (SL_LICENSING_STATUS_ **)bad) == E_POINTER);

    /* SLGetApplicationInformation (Win11 26100: "Name" is not an Application property) */
    CHECK(pSLGetAppInfo(h1, &WINDOWS_APP_ID_, L"Name", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pSLGetAppInfo(h1, &WINDOWS_APP_ID_, L"Description", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_SZ_ && pb != NULL);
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

    /* WldpQueryWindowsLockdownMode (Win11 26100: NULL raises AV) */
    DWORD mode = 0xdeadbeef;
    CHECK(pQueryMode(&mode) == S_OK && mode == WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED_);
    EXPECT_AV(pQueryMode(NULL));
    CHECK(pQueryMode((DWORD *)bad) == E_POINTER);
    BYTE umode[8];
    memset(umode, 0xaa, sizeof(umode));
    CHECK(pQueryMode((DWORD *)(umode + 1)) == S_OK);
    memcpy(&mode, umode + 1, sizeof(DWORD));
    CHECK(mode == WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED_);

    /* WldpIsDynamicCodePolicyEnabled (Win11 26100: NULL raises AV) */
    BOOL enabled = TRUE;
    CHECK(pIsDynEnabled(&enabled) == S_OK && enabled == FALSE);
    EXPECT_AV(pIsDynEnabled(NULL));
    CHECK(pIsDynEnabled((BOOL *)bad) == E_POINTER);

    /* WldpGetLockdownPolicy */
    DWORD state = 0xdeadbeef;
    CHECK(pGetPolicy(NULL, &state, 0) == S_OK && state == WLDP_LOCKDOWN_DEFINED_FLAG_);   /* Win11 26100 (older: 0x10000000) */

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
#ifdef _WIN64
    CHECK(pQueryTrust(NULL, code_img, sizeof(code_img)) == S_OK);
#else
    CHECK(pQueryTrust(NULL, code_img, sizeof(code_img)) == (HRESULT)0xD0000003u);
#endif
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
    EXPECT_AV(pIsApproved(&WINDOWS_APP_ID_, &info, NULL, 0));
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &info, &approved, 1) == E_INVALIDARG);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &bad_rev, &approved, 0) == E_INVALIDARG);
    CHECK(pIsApproved((const GUID *)bad, &info, &approved, 0) == E_POINTER);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, (const WLDP_HOST_INFORMATION_ *)bad, &approved, 0) == E_POINTER);
    CHECK(pIsApproved(&WINDOWS_APP_ID_, &info, (BOOL *)bad, 0) == E_POINTER);

    /* Topic 431: remaining wldp.spec + Win10/11 WLDP policy/execution APIs */
    {
        typedef struct { DWORD UnlockIdSize; BYTE *UnlockId; DWORD ManufacturerIDLength; WCHAR *ManufacturerID; } WLDP_DEVSEC_INFO_;
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } WLDP_USTR_;
        HRESULT (WINAPI *pIsProd)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpIsProductionConfiguration");
        HRESULT (WINAPI *pIsWcosProd)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpIsWcosProductionConfiguration");
        HRESULT (WINAPI *pIsProdInProc)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpIsProductionConfigurationInProc");
        HRESULT (WINAPI *pResetProd)(void) = (void *)GetProcAddress(hwldp, "WldpResetProductionConfiguration");
        HRESULT (WINAPI *pResetWcos)(void) = (void *)GetProcAddress(hwldp, "WldpResetWcosProductionConfiguration");
        HRESULT (WINAPI *pQueryPol)(DWORD, BOOL *) = (void *)GetProcAddress(hwldp, "WldpQueryPolicySettingEnabled");
        HRESULT (WINAPI *pQueryPol2)(LPCWSTR, BOOL *) = (void *)GetProcAddress(hwldp, "WldpQueryPolicySettingEnabled2");
        HRESULT (WINAPI *pQueryPolInt)(DWORD, BOOL *) = (void *)GetProcAddress(hwldp, "WldpQueryPolicySettingEnabledInternal");
        HRESULT (WINAPI *pQueryRestr)(DWORD *) = (void *)GetProcAddress(hwldp, "WldpQueryWindowsLockdownRestriction");
        HRESULT (WINAPI *pSetRestr)(DWORD) = (void *)GetProcAddress(hwldp, "WldpSetWindowsLockdownRestriction");
        HRESULT (WINAPI *pQueryDevSec)(WLDP_DEVSEC_INFO_ *, DWORD, DWORD *) = (void *)GetProcAddress(hwldp, "WldpQueryDeviceSecurityInformation");
        HRESULT (WINAPI *pQuerySecPol)(const WLDP_USTR_ *, const WLDP_USTR_ *, const WLDP_USTR_ *, DWORD *, void *, DWORD *) = (void *)GetProcAddress(hwldp, "WldpQuerySecurityPolicy");
        HRESULT (WINAPI *pCanExecBuf)(const GUID *, DWORD, const BYTE *, ULONG, LPCWSTR, DWORD *) = (void *)GetProcAddress(hwldp, "WldpCanExecuteBuffer");
        HRESULT (WINAPI *pCanExecFile)(const GUID *, DWORD, HANDLE, LPCWSTR, DWORD *) = (void *)GetProcAddress(hwldp, "WldpCanExecuteFile");
        HRESULT (WINAPI *pCanExecStream)(const GUID *, DWORD, void *, LPCWSTR, DWORD *) = (void *)GetProcAddress(hwldp, "WldpCanExecuteStream");
        HRESULT (WINAPI *pAppBool)(LPCWSTR, LPCWSTR, BOOL *) = (void *)GetProcAddress(hwldp, "WldpGetApplicationSettingBoolean");
        HRESULT (WINAPI *pAppList)(LPCWSTR, LPCWSTR, SIZE_T, SIZE_T *, WCHAR *) = (void *)GetProcAddress(hwldp, "WldpGetApplicationSettingStringList");
        HRESULT (WINAPI *pAppSet)(LPCWSTR, LPCWSTR, SIZE_T, SIZE_T *, WCHAR *) = (void *)GetProcAddress(hwldp, "WldpGetApplicationSettingStringSet");
        HRESULT (WINAPI *pIsAppApp)(LPCWSTR, ULONGLONG) = (void *)GetProcAddress(hwldp, "WldpIsAppApprovedByPolicy");
        HRESULT (WINAPI *pIsEntry)(const GUID *, LPCWSTR, BOOL *) = (void *)GetProcAddress(hwldp, "WldpIsAllowedEntryPoint");
        HRESULT (WINAPI *pIsDbg)(const GUID *, BOOL *) = (void *)GetProcAddress(hwldp, "WldpIsDebugAllowed");
        HRESULT (WINAPI *pEnDev)(void) = (void *)GetProcAddress(hwldp, "WldpEnableDeveloperMode");
        HRESULT (WINAPI *pDisDev)(void) = (void *)GetProcAddress(hwldp, "WldpDisableDeveloperMode");
        HRESULT (WINAPI *pAddCert)(const BYTE *, DWORD) = (void *)GetProcAddress(hwldp, "WldpAddDeveloperCertificateForDynamicCodeTrust");
        HRESULT (WINAPI *pSetTrust2)(HANDLE, const BYTE *, DWORD) = (void *)GetProcAddress(hwldp, "WldpSetDynamicCodeTrust2");
        HRESULT (WINAPI *pResetHvci)(void) = (void *)GetProcAddress(hwldp, "WldpResetHvciAuditStatus");
        HRESULT (WINAPI *pCheckRetail)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpCheckRetailConfiguration");
        HRESULT (WINAPI *pCheckEnc)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpCheckDeviceEncryptionNotStarted");
        HRESULT (WINAPI *pCheckWcosEnc)(BOOL *) = (void *)GetProcAddress(hwldp, "WldpCheckWcosDeviceEncryptionSecure");
        HRESULT (WINAPI *pTrace)(void) = (void *)GetProcAddress(hwldp, "WldpTraceLoggingWDACBlockDialogShown");

        CHECK(pIsProd && pIsWcosProd && pIsProdInProc && pResetProd && pResetWcos &&
              pQueryPol && pQueryPol2 && pQueryPolInt && pQueryRestr && pSetRestr &&
              pQueryDevSec && pQuerySecPol && pCanExecBuf && pCanExecFile && pCanExecStream &&
              pAppBool && pAppList && pAppSet && pIsAppApp && pIsEntry && pIsDbg &&
              pEnDev && pDisDev && pAddCert && pSetTrust2 && pResetHvci &&
              pCheckRetail && pCheckEnc && pCheckWcosEnc && pTrace);
        if (pIsProd && pQueryRestr && pSetRestr && pQueryDevSec && pQuerySecPol && pCanExecBuf && pAppBool && pAppList) {
            BOOL b = FALSE;
            CHECK(pIsProd(&b) == S_OK && b == TRUE);
            CHECK(pIsProd(NULL) == E_INVALIDARG);
            CHECK(pIsProd((BOOL *)bad) == E_POINTER);
            b = FALSE; CHECK(pIsWcosProd(&b) == S_OK && b == TRUE);
            CHECK(pIsWcosProd(NULL) == E_INVALIDARG);
            b = FALSE; CHECK(pIsProdInProc(&b) == S_OK && b == TRUE);
            CHECK(pResetProd() == S_OK && pResetWcos() == S_OK && pResetHvci() == S_OK && pTrace() == S_OK);
            CHECK(pEnDev() == S_OK && pDisDev() == S_OK);

            b = TRUE; CHECK(pQueryPol(1000, &b) == S_OK && b == FALSE);
            b = TRUE; CHECK(pQueryPol2(L"AVPerfMode", &b) == S_OK && b == FALSE);
            CHECK(pQueryPol2(L"", &b) == E_INVALIDARG);
            CHECK(pQueryPol2((LPCWSTR)bad, &b) == E_POINTER);
            b = TRUE; CHECK(pQueryPolInt(1000, &b) == S_OK && b == FALSE);

            DWORD restr = 99;
            CHECK(pQueryRestr(&restr) == S_OK && restr == 0);
            CHECK(pSetRestr(1) == S_OK);
            CHECK(pQueryRestr(&restr) == S_OK && restr == 1);
            CHECK(pSetRestr(99) == E_INVALIDARG);
            CHECK(pSetRestr(0) == S_OK);

            WLDP_DEVSEC_INFO_ dsi;
            memset(&dsi, 0xCC, sizeof(dsi));
            DWORD ret_len = 99;
            CHECK(pQueryDevSec(NULL, 0, &ret_len) == S_OK && ret_len == 0);
            ret_len = 99;
            CHECK(pQueryDevSec(&dsi, sizeof(dsi), &ret_len) == S_OK && ret_len == 0 &&
                  dsi.UnlockIdSize == 0 && dsi.UnlockId == NULL &&
                  dsi.ManufacturerIDLength == 0 && dsi.ManufacturerID == NULL);

            WCHAR pstr[] = L"Provider", kstr[] = L"Key", vstr[] = L"Val";
            WLDP_USTR_ up = { sizeof(pstr) - 2, sizeof(pstr), pstr };
            WLDP_USTR_ uk = { sizeof(kstr) - 2, sizeof(kstr), kstr };
            WLDP_USTR_ uv = { sizeof(vstr) - 2, sizeof(vstr), vstr };
            DWORD vt = 9, vsz = 0;
            CHECK(pQuerySecPol(&up, &uk, &uv, &vt, NULL, &vsz) == (HRESULT)0xD000000D);
            CHECK(pQuerySecPol(NULL, &uk, &uv, &vt, NULL, &vsz) == E_INVALIDARG);

            static const GUID WLDP_HOST_PS_ = { 0x8e9aaa7c, 0x198b, 0x4879, { 0xae, 0x41, 0xa5, 0x0d, 0x47, 0xad, 0x64, 0x58 } };
            DWORD exec_pol = 0;
            BYTE script[] = "Write-Host ok";
            CHECK(pCanExecBuf(&WLDP_HOST_PS_, 0, script, sizeof(script), L"test.ps1", &exec_pol) == S_OK && exec_pol == 1);
            CHECK(pCanExecBuf(&WINDOWS_APP_ID_, 0, script, sizeof(script), L"test.ps1", &exec_pol) == E_INVALIDARG);
            CHECK(pCanExecBuf(&WLDP_HOST_PS_, 0, (const BYTE *)bad, 16, NULL, &exec_pol) == E_POINTER);
            void *dummy_stream = (void *)&exec_pol;
            exec_pol = 0;
            CHECK(pCanExecStream(&WLDP_HOST_PS_, 0, dummy_stream, NULL, &exec_pol) == S_OK && exec_pol == 1);

            b = TRUE; CHECK(pAppBool(L"App1", L"Setting1", &b) == (HRESULT)0x80070490 && b == FALSE);
            SIZE_T req = 99;
            WCHAR list_buf[16] = { L'X', 0 };
            CHECK(pAppList(L"App1", L"List1", 16, &req, list_buf) == (HRESULT)0x80070490 && req == 0 && list_buf[0] == 0);
            req = 99;
            CHECK(pAppSet(L"App1", L"Set1", 16, &req, list_buf) == (HRESULT)0x80070490 && req == 0);

            CHECK(pIsAppApp(L"Microsoft.App_8wekyb3d8bbwe", 0x0001000200030004ULL) == S_OK);
            CHECK(pIsAppApp(NULL, 1) == E_INVALIDARG);
            CHECK(pIsAppApp((LPCWSTR)bad, 1) == E_POINTER);
            b = FALSE; CHECK(pIsEntry(&WINDOWS_APP_ID_, L"Main", &b) == S_OK && b == TRUE);
            b = FALSE; CHECK(pIsDbg(&WINDOWS_APP_ID_, &b) == S_OK && b == TRUE);
            b = FALSE; CHECK(pCheckRetail(&b) == S_OK && b == TRUE);
            b = FALSE; CHECK(pCheckEnc(&b) == S_OK && b == TRUE);
            b = TRUE;  CHECK(pCheckWcosEnc(&b) == S_OK && b == FALSE);
            BYTE cert[8] = { 0x30, 0x06, 1, 2, 3, 4, 5, 6 };
            CHECK(pAddCert(cert, sizeof(cert)) == S_OK);
            CHECK(pAddCert((const BYTE *)bad, 8) == E_POINTER);
            CHECK(pSetTrust2(NULL, cert, sizeof(cert)) == E_INVALIDARG);
            CHECK(pCanExecFile(&WINDOWS_APP_ID_, 0, INVALID_HANDLE_VALUE, NULL, &exec_pol) == E_INVALIDARG);
        }
    }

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
    BOOL  (WINAPI *pCheckMsi)(PVOID, LPCWSTR, DWORD, BOOL) = (void *)GetProcAddress(happ, "ApphelpCheckMsiPackage");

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

    /* Win11 26100: ApphelpCheckShellObject(NULL, ...) dereferences clsid -> AV (0xC0000005) */
    {
        PVOID veh = AddVectoredExceptionHandler(1, lic_veh);
        g_lic_exc = 0;
        if (setjmp(g_lic_jmp) == 0) {
            g_lic_armed = 1;
            volatile BOOL r = pCheckShell(NULL, FALSE, &flags);
            (void)r;
            g_lic_armed = 0;
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        CHECK(g_lic_exc == 0xC0000005u);
    }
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
    CHECK(pSdbInit(0x00000002u /* HID_DATABASE_FULLPATH */, NULL) == NULL);
    SetLastError(0);
    HSDB_ db_empty = pSdbInit(0, L"");
    CHECK(db_empty != NULL);
    if (db_empty) pSdbRelease(db_empty);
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
    CHECK(pCheckMsi(NULL, L"C:\\pkg.msi", 0, FALSE) == TRUE);
    CHECK(pCheckMsi(NULL, (LPCWSTR)bad, 0, FALSE) == FALSE && GetLastError() == ERROR_NOACCESS);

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

            /* Win11 26100: nonexistent SDB preserves GLE and unknown PATH_TYPE falls back to DOS_PATH */
            SetLastError(0x55AA1234u);
            CHECK(pOpenDb(sdb_path, 0 /* DOS_PATH */) == NULL && GetLastError() == 0x55AA1234u);
            SetLastError(0);
            CHECK(pOpenDb(NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0x55AA1234u);
            CHECK(pOpenDb(sdb_path, 2 /* unknown PATH_TYPE -> DOS_PATH */) == NULL && GetLastError() == 0x55AA1234u);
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
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 1 /* GPLK_USER */) && lsz == 0);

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
            CHECK(!pSetState(test_exe, L"RUNASADMIN", 0x8u, FALSE, TRUE));
            SetLastError(0);
            CHECK(!pSetState(test_exe, NULL, 0, FALSE, TRUE));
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
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 3) && lsz == 0);

            /* Error validation */
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 0));
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, &lsz, 0x10));
            SetLastError(0);
            CHECK(!pGetLayers((LPCWSTR)bad, lbuf, &lsz, 1));
            SetLastError(0);
            CHECK(!pGetLayers(test_exe, lbuf, (DWORD *)bad, 1));
            SetLastError(0);
            CHECK(!pSetLayers(NULL, L"WINXPSP3", FALSE));
            SetLastError(0);
            CHECK(!pSetState(test_exe, L"BAD LAYER", 0, FALSE, TRUE));
            SetLastError(0);
            CHECK(!pSetState(test_exe, (LPCWSTR)bad, 0, FALSE, TRUE));

            /* ShimFlushCache & SdbReleaseMatchingExe */
            CHECK(pFlush(NULL, NULL, NULL, 0) == TRUE);
            pSdbRelMatch(NULL, 0);
            pSdbRelMatch(db1, 0x1234u);
        }
    }

    /* Topic 431: Full SDB write/index/read/query/match/pack/attrs/GUID/SE round-trip */
    {
        typedef void *PDB_;
        typedef DWORD TAGID_;
        typedef WORD  TAG_;
        typedef DWORD INDEXID_;
        typedef struct {
            TAGID_ tiIndex, tiCurrent, tiEndIndex;
            BOOL bUnindexed;
            DWORD dwIndexRec, dwFlags;
            ULONGLONG ullKey;
            union { LPCWSTR szName; DWORD dwName; GUID *pguidName; } u;
        } FIND_INFO_T;
        typedef struct {
            TAG_ tAttrID;
            DWORD dwFlags;
            union { ULONGLONG ullAttr; DWORD dwAttr; LPWSTR lpAttr; } u;
        } ATTRINFO_T;

        typedef struct {
            DWORD   dwFlags;
            DWORD   dwMajor;
            DWORD   dwMinor;
            LPWSTR  pszDescription;
            GUID    guidDB;
            DWORD   dwRuntimePlatform;
            DWORD   dwOSPlatform;
            ULONGLONG qwTimeStamp;
        } DB_INFORMATION_T;
        typedef struct {
            DWORD  dwFlags;
            DWORD  dwSeverity;
            DWORD  dwHTMLHelpID;
            LPWSTR szAppName;
            TAGREF_ trExe;
            LPWSTR szURL;
            LPWSTR szLink;
            LPWSTR szAppTitle;
            LPWSTR szContact;
            LPWSTR szDetails;
            DWORD  dwData;
            BOOL   bSPEntry;
        } APPHELP_DATA_T;

        PDB_ (WINAPI *pCreateDb)(LPCWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbCreateDatabase");
        PDB_ (WINAPI *pOpenDb)(LPCWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbOpenDatabase");
        void (WINAPI *pCloseDb)(PDB_) = (void *)GetProcAddress(happ, "SdbCloseDatabase");
        void (WINAPI *pCloseWrite)(PDB_) = (void *)GetProcAddress(happ, "SdbCloseDatabaseWrite");
        BOOL (WINAPI *pDeclIdx)(PDB_, TAG_, TAG_, DWORD, BOOL, INDEXID_ *) = (void *)GetProcAddress(happ, "SdbDeclareIndex");
        BOOL (WINAPI *pStartIdx)(PDB_, INDEXID_) = (void *)GetProcAddress(happ, "SdbStartIndexing");
        BOOL (WINAPI *pStopIdx)(PDB_, INDEXID_) = (void *)GetProcAddress(happ, "SdbStopIndexing");
        BOOL (WINAPI *pCommitIdx)(PDB_) = (void *)GetProcAddress(happ, "SdbCommitIndexes");
        TAGID_ (WINAPI *pBeginList)(PDB_, TAG_) = (void *)GetProcAddress(happ, "SdbBeginWriteListTag");
        BOOL (WINAPI *pEndList)(PDB_, TAGID_) = (void *)GetProcAddress(happ, "SdbEndWriteListTag");
        BOOL (WINAPI *pWrNull)(PDB_, TAG_) = (void *)GetProcAddress(happ, "SdbWriteNULLTag");
        BOOL (WINAPI *pWrByte)(PDB_, TAG_, BYTE) = (void *)GetProcAddress(happ, "SdbWriteBYTETag");
        BOOL (WINAPI *pWrWord)(PDB_, TAG_, WORD) = (void *)GetProcAddress(happ, "SdbWriteWORDTag");
        BOOL (WINAPI *pWrDword)(PDB_, TAG_, DWORD) = (void *)GetProcAddress(happ, "SdbWriteDWORDTag");
        BOOL (WINAPI *pWrQword)(PDB_, TAG_, ULONGLONG) = (void *)GetProcAddress(happ, "SdbWriteQWORDTag");
        BOOL (WINAPI *pWrStr)(PDB_, TAG_, LPCWSTR) = (void *)GetProcAddress(happ, "SdbWriteStringTag");
        BOOL (WINAPI *pWrStrDirect)(PDB_, TAG_, LPCWSTR) = (void *)GetProcAddress(happ, "SdbWriteStringTagDirect");
        BOOL (WINAPI *pWrBin)(PDB_, TAG_, const BYTE *, DWORD) = (void *)GetProcAddress(happ, "SdbWriteBinaryTag");
        TAGID_ (WINAPI *pFirstChild)(PDB_, TAGID_) = (void *)GetProcAddress(happ, "SdbGetFirstChild");
        TAGID_ (WINAPI *pNextChild)(PDB_, TAGID_, TAGID_) = (void *)GetProcAddress(happ, "SdbGetNextChild");
        TAGID_ (WINAPI *pFindFirst)(PDB_, TAGID_, TAG_) = (void *)GetProcAddress(happ, "SdbFindFirstTag");
        TAGID_ (WINAPI *pFindNext)(PDB_, TAGID_, TAGID_) = (void *)GetProcAddress(happ, "SdbFindNextTag");
        TAGID_ (WINAPI *pFindNamed)(PDB_, TAGID_, TAG_, TAG_, LPCWSTR) = (void *)GetProcAddress(happ, "SdbFindFirstNamedTag");
        TAG_   (WINAPI *pGetTag)(PDB_, TAGID_) = (void *)GetProcAddress(happ, "SdbGetTagFromTagID");
        DWORD  (WINAPI *pGetSize)(PDB_, TAGID_) = (void *)GetProcAddress(happ, "SdbGetTagDataSize");
        BYTE   (WINAPI *pRdByte)(PDB_, TAGID_, BYTE) = (void *)GetProcAddress(happ, "SdbReadBYTETag");
        WORD   (WINAPI *pRdWord)(PDB_, TAGID_, WORD) = (void *)GetProcAddress(happ, "SdbReadWORDTag");
        DWORD  (WINAPI *pRdDword)(PDB_, TAGID_, DWORD) = (void *)GetProcAddress(happ, "SdbReadDWORDTag");
        ULONGLONG (WINAPI *pRdQword)(PDB_, TAGID_, ULONGLONG) = (void *)GetProcAddress(happ, "SdbReadQWORDTag");
        BOOL   (WINAPI *pRdStr)(PDB_, TAGID_, LPWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbReadStringTag");
        LPWSTR (WINAPI *pGetStrPtr)(PDB_, TAGID_) = (void *)GetProcAddress(happ, "SdbGetStringTagPtr");
        BOOL   (WINAPI *pRdBin)(PDB_, TAGID_, BYTE *, DWORD) = (void *)GetProcAddress(happ, "SdbReadBinaryTag");
        void * (WINAPI *pGetBinPtr)(PDB_, TAGID_) = (void *)GetProcAddress(happ, "SdbGetBinaryTagData");
        TAGID_ (WINAPI *pFindStrIdx)(PDB_, TAG_, TAG_, LPCWSTR, FIND_INFO_T *) = (void *)GetProcAddress(happ, "SdbFindFirstStringIndexedTag");
        TAGID_ (WINAPI *pFindNextStrIdx)(PDB_, FIND_INFO_T *) = (void *)GetProcAddress(happ, "SdbFindNextStringIndexedTag");
        ULONGLONG (WINAPI *pMakeKey)(LPCWSTR) = (void *)GetProcAddress(happ, "SdbMakeIndexKeyFromString");
        LPCWSTR (WINAPI *pTagToStr)(TAG_) = (void *)GetProcAddress(happ, "SdbTagToString");
        BOOL (WINAPI *pGuidToStr)(const GUID *, LPWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbGUIDToString");
        BOOL (WINAPI *pGuidFromStr)(LPCWSTR, GUID *) = (void *)GetProcAddress(happ, "SdbGUIDFromString");
        BOOL (WINAPI *pIsNullGuid)(const GUID *) = (void *)GetProcAddress(happ, "SdbIsNullGUID");
        BOOL (WINAPI *pTagRefToId)(HSDB_, TAGREF_, PDB_ *, TAGID_ *) = (void *)GetProcAddress(happ, "SdbTagRefToTagID");
        BOOL (WINAPI *pTagIdToRef)(HSDB_, PDB_, TAGID_, TAGREF_ *) = (void *)GetProcAddress(happ, "SdbTagIDToTagRef");
        BOOL (WINAPI *pIsMain)(TAGREF_) = (void *)GetProcAddress(happ, "SdbIsTagrefFromMainDB");
        DWORD (WINAPI *pQueryData)(HSDB_, TAGREF_, LPCWSTR, DWORD *, void *, DWORD *) = (void *)GetProcAddress(happ, "SdbQueryData");
        BOOL (WINAPI *pPack)(HSDB_, SDBQUERYRESULT_ *, void **, DWORD *) = (void *)GetProcAddress(happ, "SdbPackAppCompatData");
        BOOL (WINAPI *pUnpack)(HSDB_, LPCWSTR, void *, SDBQUERYRESULT_ *) = (void *)GetProcAddress(happ, "SdbUnpackAppCompatData");
        DWORD (WINAPI *pPackSz)(void *) = (void *)GetProcAddress(happ, "SdbGetAppCompatDataSize");
        BOOL (WINAPI *pGetAttrs)(LPCWSTR, ATTRINFO_T **, DWORD *) = (void *)GetProcAddress(happ, "SdbGetFileAttributes");
        BOOL (WINAPI *pFreeAttrs)(ATTRINFO_T *) = (void *)GetProcAddress(happ, "SdbFreeFileAttributes");
        BOOL (WINAPI *pFmtAttr)(const ATTRINFO_T *, LPWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbFormatAttribute");
        DWORD (WINAPI *pMaxShim)(void) = (void *)GetProcAddress(happ, "SE_GetMaxShimCount");
        DWORD (WINAPI *pShimCnt)(void) = (void *)GetProcAddress(happ, "SE_GetShimCount");
        BOOL (WINAPI *pGetDbInfo)(PDB_, DB_INFORMATION_T *) = (void *)GetProcAddress(happ, "SdbGetDatabaseInformation");
        BOOL (WINAPI *pGetDbInfoByName)(LPCWSTR, DB_INFORMATION_T *) = (void *)GetProcAddress(happ, "SdbGetDatabaseInformationByName");
        void (WINAPI *pFreeDbInfo)(DB_INFORMATION_T *) = (void *)GetProcAddress(happ, "SdbFreeDatabaseInformation");
        BOOL (WINAPI *pReadApphelp)(HSDB_, TAGREF_, APPHELP_DATA_T *) = (void *)GetProcAddress(happ, "SdbReadApphelpData");
        BOOL (WINAPI *pReadApphelpDetails)(PDB_, APPHELP_DATA_T *) = (void *)GetProcAddress(happ, "SdbReadApphelpDetailsData");
        BOOL (WINAPI *pStrRep)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbStringReplace");
        BOOL (WINAPI *pStrRepArr)(LPCWSTR, const LPCWSTR *, const LPCWSTR *, DWORD, LPWSTR, DWORD) = (void *)GetProcAddress(happ, "SdbStringReplaceArray");

        CHECK(pCreateDb && pOpenDb && pCloseDb && pCloseWrite && pDeclIdx && pStartIdx && pStopIdx &&
              pCommitIdx && pBeginList && pEndList && pWrNull && pWrByte && pWrWord && pWrDword &&
              pWrQword && pWrStr && pWrStrDirect && pWrBin && pFirstChild && pNextChild && pFindFirst && pFindNext &&
              pFindNamed && pGetTag && pGetSize && pRdByte && pRdWord && pRdDword && pRdQword &&
              pRdStr && pGetStrPtr && pRdBin && pGetBinPtr && pFindStrIdx && pFindNextStrIdx &&
              pMakeKey && pTagToStr && pGuidToStr && pGuidFromStr && pIsNullGuid && pTagRefToId &&
              pTagIdToRef && pIsMain && pQueryData && pPack && pUnpack && pPackSz && pGetAttrs &&
              pFreeAttrs && pFmtAttr && pMaxShim && pShimCnt && pGetDbInfo && pGetDbInfoByName &&
              pFreeDbInfo && pReadApphelp && pReadApphelpDetails && pStrRep && pStrRepArr);

        CHECK(sizeof(APPHELP_DATA_T) == (sizeof(void *) == 8 ? 80 : 48));
        CHECK(offsetof(APPHELP_DATA_T, trExe) == (sizeof(void *) == 8 ? 24 : 16));

        if (pCreateDb && pCloseWrite && pOpenDb && pCloseDb && pDeclIdx && pStartIdx && pBeginList && pEndList) {
            WCHAR tmp_dir[MAX_PATH], sdb_file[MAX_PATH];
            CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0 && GetTempFileNameW(tmp_dir, L"sdb", 0, sdb_file) != 0);

            PDB_ wdb = pCreateDb(sdb_file, 0 /* DOS_PATH */);
            CHECK(wdb != NULL);
            if (wdb) {
                INDEXID_ ix_exe = 0;
                CHECK(pDeclIdx(wdb, 0x7007 /* TAG_EXE */, 0x6001 /* TAG_NAME */, 16, FALSE, &ix_exe) && ix_exe != 0);
                CHECK(pStartIdx(wdb, ix_exe));

                TAGID_ ti_db = pBeginList(wdb, 0x7001 /* TAG_DATABASE */);
                CHECK(ti_db != 0);
                /* M2: Late SdbDeclareIndex after writing tags/lists must fail */
                INDEXID_ ix_late = 0;
                CHECK(pDeclIdx(wdb, 0x7007, 0x6001, 4, FALSE, &ix_late) == FALSE);
                /* H3: SdbWriteStringTagDirect rejects TAG_TYPE_STRINGREF (0x6001) */
                CHECK(pWrStrDirect(wdb, 0x6001, L"MustReject") == FALSE);
                /* L1: SdbWriteBinaryTag rejects oversized length before probing memory */
                CHECK(pWrBin(wdb, 0x9001, (const BYTE *)bad, 0x10000000u) == FALSE);

                CHECK(pWrStr(wdb, 0x6001 /* TAG_NAME */, L"TitaniaTestDB"));
                CHECK(pWrBin(wdb, 0x9007 /* TAG_DATABASE_ID */, (const BYTE *)&WINDOWS_APP_ID_, sizeof(GUID)));
                CHECK(pWrQword(wdb, 0x5001 /* TAG_TIME */, 0x01D9000012345678ULL));

                /* EXE #1 */
                TAGID_ ti_exe1 = pBeginList(wdb, 0x7007 /* TAG_EXE */);
                CHECK(ti_exe1 != 0);
                CHECK(pWrStr(wdb, 0x6001 /* TAG_NAME */, L"game_demo.exe"));
                CHECK(pWrNull(wdb, 0x1002 /* TAG_GENERAL */));
                CHECK(pWrByte(wdb, 0x2001, 0x5Au));
                /* M1 + H3: 3-byte TAG_TYPE_BYTE makes the next tag lie at an odd byte offset! */
                CHECK(pWrStrDirect(wdb, 0x8801 /* TAG_TYPE_STRING */, L"OddAlignedDirect431") == TRUE);
                CHECK(pWrWord(wdb, 0x3001 /* TAG_MATCH_MODE */, 0x1234u));
                CHECK(pWrDword(wdb, 0x4001 /* TAG_SIZE */, 0xCAFEBABEu));
                CHECK(pWrDword(wdb, 0x4011 /* TAG_HTMLHELPID */, 43101u));
                CHECK(pWrDword(wdb, 0x4010 /* TAG_PROBLEMSEVERITY */, 2u));
                TAGID_ ti_data = pBeginList(wdb, 0x700F /* TAG_DATA */);
                CHECK(pWrStr(wdb, 0x6001 /* TAG_NAME */, L"CompatParam"));
                CHECK(pWrDword(wdb, 0x4021 /* TAG_DATA_VALUETYPE */, 4 /* REG_DWORD */));
                CHECK(pWrDword(wdb, 0x4022 /* TAG_DATA_DWORD */, 0x1337u));
                CHECK(pEndList(wdb, ti_data));
                CHECK(pEndList(wdb, ti_exe1));

                /* APPHELP entry for SdbReadApphelpDetailsData (C1) */
                TAGID_ ti_ah = pBeginList(wdb, 0x700D /* TAG_APPHELP */);
                CHECK(ti_ah != 0);
                CHECK(pWrDword(wdb, 0x4011 /* TAG_HTMLHELPID */, 43101u));
                CHECK(pWrDword(wdb, 0x4010 /* TAG_PROBLEMSEVERITY */, 3u));
                CHECK(pEndList(wdb, ti_ah));

                /* EXE #2 (same name for FindNextStringIndexedTag!) */
                TAGID_ ti_exe2 = pBeginList(wdb, 0x7007 /* TAG_EXE */);
                CHECK(pWrStr(wdb, 0x6001 /* TAG_NAME */, L"GAME_DEMO.EXE"));
                CHECK(pWrDword(wdb, 0x4001 /* TAG_SIZE */, 0x2222u));
                CHECK(pEndList(wdb, ti_exe2));

                CHECK(pEndList(wdb, ti_db));
                CHECK(pStopIdx(wdb, ix_exe));
                CHECK(pCommitIdx(wdb));
                pCloseWrite(wdb);
            }

            /* Reopen and verify every tag, string table, and index! */
            PDB_ rdb = pOpenDb(sdb_file, 0);
            CHECK(rdb != NULL);
            if (rdb) {
                TAGID_ rdb_root = pFindFirst(rdb, 0, 0x7001 /* TAG_DATABASE */);
                CHECK(rdb_root != 0 && pGetTag(rdb, rdb_root) == 0x7001);
                TAGID_ rname = pFindFirst(rdb, rdb_root, 0x6001);
                WCHAR sbuf[64] = { 0 };
                CHECK(rname != 0 && pRdStr(rdb, rname, sbuf, 64) && wcscmp(sbuf, L"TitaniaTestDB") == 0);
                LPWSTR sptr = pGetStrPtr(rdb, rname);
                CHECK(sptr != NULL && wcscmp(sptr, L"TitaniaTestDB") == 0);
                TAGID_ rtime = pFindFirst(rdb, rdb_root, 0x5001);
                CHECK(rtime != 0 && pRdQword(rdb, rtime, 0) == 0x01D9000012345678ULL);
                TAGID_ rguid = pFindFirst(rdb, rdb_root, 0x9007);
                GUID got_g = { 0 };
                CHECK(rguid != 0 && pGetSize(rdb, rguid) == sizeof(GUID) &&
                      pRdBin(rdb, rguid, (BYTE *)&got_g, sizeof(GUID)) &&
                      memcmp(&got_g, &WINDOWS_APP_ID_, sizeof(GUID)) == 0);
                CHECK(pGetBinPtr(rdb, rguid) != NULL);

                TAGID_ rexe = pFindNamed(rdb, rdb_root, 0x7007, 0x6001, L"GAME_DEMO.EXE");
                CHECK(rexe != 0);
                CHECK(pRdByte(rdb, pFindFirst(rdb, rexe, 0x2001), 0) == 0x5Au);
                /* M1 + H3: Read back odd-offset direct string tag cleanly */
                TAGID_ rdirect = pFindFirst(rdb, rexe, 0x8801);
                WCHAR dbuf[64] = { 0 };
                CHECK(rdirect != 0 && pRdStr(rdb, rdirect, dbuf, 64) && wcscmp(dbuf, L"OddAlignedDirect431") == 0);
                CHECK(pGetStrPtr(rdb, rdirect) != NULL);
                CHECK(pRdWord(rdb, pFindFirst(rdb, rexe, 0x3001), 0) == 0x1234u);
                CHECK(pRdDword(rdb, pFindFirst(rdb, rexe, 0x4001), 0) == 0xCAFEBABEu);
                CHECK(pFindNext(rdb, rdb_root, rexe) != 0);

                /* H2: SdbGetDatabaseInformation / ByName / FreeDatabaseInformation with stack-allocated struct */
                {
                    DB_INFORMATION_T dbi;
                    memset(&dbi, 0xCC, sizeof(dbi));
                    CHECK(pGetDbInfo(rdb, &dbi) == TRUE);
                    CHECK(dbi.dwMajor == 3 && dbi.dwMinor == 0);
                    CHECK(memcmp(&dbi.guidDB, &WINDOWS_APP_ID_, sizeof(GUID)) == 0);
                    CHECK(dbi.pszDescription != NULL && wcscmp(dbi.pszDescription, L"TitaniaTestDB") == 0);
                    pFreeDbInfo(&dbi);
                    CHECK(dbi.pszDescription == NULL);

                    memset(&dbi, 0xDD, sizeof(dbi));
                    CHECK(pGetDbInfoByName(sdb_file, &dbi) == TRUE);
                    CHECK(dbi.dwMajor == 3 && dbi.dwMinor == 0 && dbi.pszDescription != NULL &&
                          wcscmp(dbi.pszDescription, L"TitaniaTestDB") == 0);
                    pFreeDbInfo(&dbi);
                    CHECK(dbi.pszDescription == NULL);
                }

                /* C1: SdbReadApphelpDetailsData exact struct size without tail overflow */
                {
                    struct { APPHELP_DATA_T d; BYTE canary[32]; } ahw;
                    memset(&ahw, 0xA5, sizeof(ahw));
                    memset(&ahw.d, 0, sizeof(ahw.d));
                    ahw.d.dwHTMLHelpID = 43101u;
                    CHECK(pReadApphelpDetails(rdb, &ahw.d) == TRUE && ahw.d.dwSeverity == 3u);
                    int canary_ok = 1;
                    for (int ci = 0; ci < 32; ci++) if (ahw.canary[ci] != 0xA5) canary_ok = 0;
                    CHECK(canary_ok);
                }

                /* Indexed lookup */
                CHECK(pMakeKey(L"game_demo.exe") == pMakeKey(L"GAME_DEM"));
                FIND_INFO_T fi;
                memset(&fi, 0, sizeof(fi));
                TAGID_ ix1 = pFindStrIdx(rdb, 0x7007, 0x6001, L"game_demo.exe", &fi);
                CHECK(ix1 != 0 && fi.bUnindexed == FALSE);
                TAGID_ ix2 = pFindNextStrIdx(rdb, &fi);
                CHECK(ix2 != 0 && ix2 != ix1);
                CHECK(pFindNextStrIdx(rdb, &fi) == 0);
                pCloseDb(rdb);
            }

            /* SdbInitDatabase + SdbGetMatchingExe + TagRef + SdbQueryData + Pack/Unpack + SdbReadApphelpData (C1) */
            HSDB_ hcustom = pSdbInit(0x00000002u /* HID_DATABASE_FULLPATH */, sdb_file);
            CHECK(hcustom != NULL);
            if (hcustom) {
                SDBQUERYRESULT_ qr;
                memset(&qr, 0, sizeof(qr));
                CHECK(pSdbMatch(hcustom, L"C:\\Games\\game_demo.exe", NULL, NULL, 0, &qr) == TRUE);
                CHECK(qr.dwExeCount == 2 && qr.atrExes[0] != 0 && pIsMain(qr.atrExes[0]) == TRUE);
                PDB_ mpdb = NULL; TAGID_ mti = 0; TAGREF_ mtr = 0;
                CHECK(pTagRefToId(hcustom, qr.atrExes[0], &mpdb, &mti) && mpdb != NULL && mti != 0);
                CHECK(pTagIdToRef(hcustom, mpdb, mti, &mtr) && mtr == qr.atrExes[0]);

                /* C1: SdbReadApphelpData populates dwHTMLHelpID, dwSeverity, trExe without overflowing 80B/48B struct */
                {
                    struct { APPHELP_DATA_T d; BYTE canary[32]; } ahw;
                    memset(&ahw, 0x5A, sizeof(ahw));
                    CHECK(pReadApphelp(hcustom, qr.atrExes[0], &ahw.d) == TRUE);
                    CHECK(ahw.d.trExe == qr.atrExes[0] && ahw.d.dwHTMLHelpID == 43101u && ahw.d.dwSeverity == 2u);
                    int canary_ok = 1;
                    for (int ci = 0; ci < 32; ci++) if (ahw.canary[ci] != 0x5A) canary_ok = 0;
                    CHECK(canary_ok);
                }

                DWORD dtype = 0, dval = 0, dsz = sizeof(dval);
                CHECK(pQueryData(hcustom, qr.atrExes[0], L"CompatParam", &dtype, &dval, &dsz) == 0 &&
                      dtype == 4 && dval == 0x1337u && dsz == 4);

                void *packed = NULL; DWORD psz = 0;
                CHECK(pPack(hcustom, &qr, &packed, &psz) && packed != NULL && psz == pPackSz(packed));
                SDBQUERYRESULT_ qr2;
                memset(&qr2, 0, sizeof(qr2));
                CHECK(pUnpack(hcustom, L"game_demo.exe", packed, &qr2) && qr2.dwExeCount == 2 && qr2.atrExes[0] == qr.atrExes[0]);
                HeapFree(GetProcessHeap(), 0, packed);
                pSdbRelease(hcustom);
            }

            /* H1: SdbStringReplace / SdbStringReplaceArray bounded growth & exponential-expansion rejection */
            {
                WCHAR rep_out[64] = { 0 };
                CHECK(pStrRep(L"foo bar foo", L"foo", L"quux", rep_out, 64) == TRUE &&
                      wcscmp(rep_out, L"quux bar quux") == 0);
                CHECK(pStrRep(L"foo bar foo", L"foo", L"quux", rep_out, 5) == FALSE);

                LPCWSTR olds[30], news[30];
                for (int ri = 0; ri < 30; ri++) { olds[ri] = L"a"; news[ri] = L"aa"; }
                CHECK(pStrRepArr(L"a", olds, news, 30, rep_out, 64) == FALSE);
                CHECK(pStrRepArr(L"a", olds, news, 257, rep_out, 64) == FALSE);
            }

            /* L4: SdbGetFileAttributes on malformed PE with SizeOfOptionalHeader < 68 / bogus Magic */
            {
                WCHAR bad_pe_path[MAX_PATH];
                swprintf(bad_pe_path, MAX_PATH, L"%lstt_badpe_431_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
                BYTE bad_pe[160];
                memset(bad_pe, 0, sizeof(bad_pe));
                bad_pe[0] = 'M'; bad_pe[1] = 'Z';
                DWORD lfanew = 0x40;
                memcpy(bad_pe + 0x3C, &lfanew, 4);
                memcpy(bad_pe + 0x40, "PE\0\0", 4);
                WORD small_opt = 16;
                memcpy(bad_pe + 0x40 + 20, &small_opt, 2);
                WORD bad_magic = 0x9999;
                memcpy(bad_pe + 0x40 + 24, &bad_magic, 2);
                HANDLE hbp = CreateFileW(bad_pe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hbp != INVALID_HANDLE_VALUE) {
                    DWORD wr = 0;
                    WriteFile(hbp, bad_pe, sizeof(bad_pe), &wr, NULL);
                    CloseHandle(hbp);
                    ATTRINFO_T *battrs = NULL; DWORD bcnt = 0;
                    CHECK(pGetAttrs(bad_pe_path, &battrs, &bcnt) == TRUE && battrs != NULL && bcnt >= 1);
                    if (battrs) {
                        /* Must NOT have marked PE optional-header PE_CHECKSUM / LINKER_VERSION as AVAILABLE */
                        int pe_opt_avail = 0;
                        for (DWORD ai = 0; ai < bcnt; ai++) {
                            if ((battrs[ai].tAttrID == 0x400B /* TAG_PE_CHECKSUM */ ||
                                 battrs[ai].tAttrID == 0x401A /* TAG_LINKER_VERSION */) &&
                                (battrs[ai].dwFlags & 1 /* ATTRIBUTE_AVAILABLE */)) {
                                pe_opt_avail = 1;
                            }
                        }
                        CHECK(!pe_opt_avail);
                        CHECK(pFreeAttrs(battrs) == TRUE);
                    }
                    DeleteFileW(bad_pe_path);
                }
            }

            /* SdbGetFileAttributes + Format + Free on our own exe */
            WCHAR self_exe[MAX_PATH];
            if (GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0) {
                ATTRINFO_T *attrs = NULL; DWORD acnt = 0;
                CHECK(pGetAttrs(self_exe, &attrs, &acnt) && attrs != NULL && acnt >= 3);
                if (attrs) {
                    WCHAR fmt[128] = { 0 };
                    CHECK(pFmtAttr(&attrs[0], fmt, 128) && wcsstr(fmt, L"SIZE=") != NULL);
                    CHECK(pFreeAttrs(attrs) == TRUE);
                }
            }

            /* GUID & Tag helpers & SE_* */
            WCHAR gstr[48] = { 0 };
            GUID gback = { 0 };
            CHECK(pGuidToStr(&WINDOWS_APP_ID_, gstr, 48) && pGuidFromStr(gstr, &gback) &&
                  memcmp(&gback, &WINDOWS_APP_ID_, sizeof(GUID)) == 0);
            GUID zguid = { 0 };
            CHECK(pIsNullGuid(&zguid) == TRUE && pIsNullGuid(&WINDOWS_APP_ID_) == FALSE);
            CHECK(wcscmp(pTagToStr(0x7001), L"DATABASE") == 0);
            CHECK(pMaxShim() > 0 && pShimCnt() == 0);

            DeleteFileW(sdb_file);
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

    static const WCHAR *const dlls[] = { L"slc.dll", L"sppc.dll", L"amsi.dll", L"wldp.dll", L"apphelp.dll", L"opencl.dll" };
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

/* ==================================================================
 *  Extended slc.dll & sppc.dll tests (Topic 425)
 * ================================================================== */
static void test_slc_sppc_extended(void *bad)
{
    HMODULE hslc = LoadLibraryA("slc.dll");
    HMODULE hsppc = LoadLibraryA("sppc.dll");
    CHECK(hslc != NULL && hsppc != NULL);
    if (!hslc || !hsppc) return;

    HRESULT (WINAPI *pSLOpen)(HSLC *) = (void *)GetProcAddress(hsppc, "SLOpen");
    HRESULT (WINAPI *pSLClose)(HSLC) = (void *)GetProcAddress(hsppc, "SLClose");
    HRESULT (WINAPI *pInstallLic)(HSLC, UINT, const BYTE *, SLID *) = (void *)GetProcAddress(hslc, "SLInstallLicense");
    HRESULT (WINAPI *pUninstallLic)(HSLC, const SLID *) = (void *)GetProcAddress(hslc, "SLUninstallLicense");
    HRESULT (WINAPI *pGetLic)(HSLC, const SLID *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetLicense");
    HRESULT (WINAPI *pGetLicFileId)(HSLC, UINT, const BYTE *, SLID *) = (void *)GetProcAddress(hslc, "SLGetLicenseFileId");
    HRESULT (WINAPI *pGetLicInfo)(HSLC, const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetLicenseInformation");
    HRESULT (WINAPI *pGetSLIDList)(HSLC, DWORD, const SLID *, DWORD, UINT *, SLID **) = (void *)GetProcAddress(hsppc, "SLGetSLIDList");

    HRESULT (WINAPI *pInstallPKey)(HSLC, LPCWSTR, LPCWSTR, UINT, const BYTE *, SLID *) = (void *)GetProcAddress(hslc, "SLInstallProofOfPurchase");
    HRESULT (WINAPI *pInstallPKeyEx)(HSLC, const SLID *, const SLID *, LPCWSTR, LPCWSTR, UINT, const BYTE *, SLID *) = (void *)GetProcAddress(hsppc, "SLInstallProofOfPurchaseEx");
    HRESULT (WINAPI *pUninstallPKey)(HSLC, const SLID *) = (void *)GetProcAddress(hslc, "SLUninstallProofOfPurchase");
    HRESULT (WINAPI *pGetPKeyId)(HSLC, LPCWSTR, LPCWSTR, UINT, const BYTE *, SLID *) = (void *)GetProcAddress(hslc, "SLGetPKeyId");
    HRESULT (WINAPI *pGetPKeyInfo)(HSLC, const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetPKeyInformation");
    HRESULT (WINAPI *pGetInstalledPKeys)(HSLC, const SLID *, UINT *, SLID **) = (void *)GetProcAddress(hsppc, "SLGetInstalledProductKeyIds");
    HRESULT (WINAPI *pSetCurPKey)(HSLC, const SLID *, const SLID *) = (void *)GetProcAddress(hsppc, "SLSetCurrentProductKey");
    HRESULT (WINAPI *pGetSkuInfo)(HSLC, const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetProductSkuInformation");
    HRESULT (WINAPI *pGetAppInfo)(HSLC, const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetApplicationInformation");

    HRESULT (WINAPI *pConsumeRight)(HSLC, const SLID *, const SLID *, LPCWSTR, PVOID) = (void *)GetProcAddress(hslc, "SLConsumeRight");
    HRESULT (WINAPI *pConsumeWinRight)(DWORD) = (void *)GetProcAddress(hslc, "SLConsumeWindowsRight");
    HRESULT (WINAPI *pGetSvcInfo)(HSLC, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hslc, "SLGetServiceInformation");
    HRESULT (WINAPI *pLoadAppPol)(const SLID *, const SLID *, DWORD, HSLP_ *) = (void *)GetProcAddress(hsppc, "SLLoadApplicationPolicies");
    HRESULT (WINAPI *pGetAppPol)(HSLP_, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetApplicationPolicy");
    HRESULT (WINAPI *pUnloadAppPol)(HSLP_, DWORD) = (void *)GetProcAddress(hsppc, "SLUnloadApplicationPolicies");
    HRESULT (WINAPI *pPersistRTS)(HSLC, const SLID *, const SLID *, BYTE *, DWORD) = (void *)GetProcAddress(hsppc, "SLPersistRTSPayloadOverride");

    HRESULT (WINAPI *pGenIID)(HSLC, const SLID *, LPWSTR *) = (void *)GetProcAddress(hslc, "SLGenerateOfflineInstallationId");
    HRESULT (WINAPI *pGenIIDEx)(HSLC, const SLID *, const SL_ACTIVATION_INFO_HEADER_ *, LPWSTR *) = (void *)GetProcAddress(hsppc, "SLGenerateOfflineInstallationIdEx");
    HRESULT (WINAPI *pDepCID)(HSLC, const SLID *, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hslc, "SLDepositOfflineConfirmationId");
    HRESULT (WINAPI *pDepCIDEx)(HSLC, const SLID *, const SL_ACTIVATION_INFO_HEADER_ *, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hsppc, "SLDepositOfflineConfirmationIdEx");
    HRESULT (WINAPI *pGatherMig)(BOOL, LPCWSTR, HANDLE) = (void *)GetProcAddress(hsppc, "SLGatherMigrationBlob");
    HRESULT (WINAPI *pGatherMigEx)(DWORD, LPCWSTR, HANDLE) = (void *)GetProcAddress(hsppc, "SLGatherMigrationBlobEx");
    HRESULT (WINAPI *pDepMig)(HANDLE) = (void *)GetProcAddress(hsppc, "SLDepositMigrationBlob");
    HRESULT (WINAPI *pDepToken)(HSLC, UINT, const BYTE *) = (void *)GetProcAddress(hsppc, "SLDepositStoreToken");

    HRESULT (WINAPI *pRegEvent)(HSLC, LPCWSTR, const SLID *, HANDLE) = (void *)GetProcAddress(hslc, "SLRegisterEvent");
    HRESULT (WINAPI *pUnregEvent)(HSLC, LPCWSTR, const SLID *, HANDLE) = (void *)GetProcAddress(hslc, "SLUnregisterEvent");
    HRESULT (WINAPI *pFireEvent)(HSLC, LPCWSTR, const SLID *) = (void *)GetProcAddress(hslc, "SLFireEvent");
    HRESULT (WINAPI *pRegWinEvent)(HSLC, LPCWSTR, HANDLE) = (void *)GetProcAddress(hslc, "SLRegisterWindowsEvent");
    HRESULT (WINAPI *pUnregWinEvent)(HSLC, LPCWSTR, HANDLE) = (void *)GetProcAddress(hslc, "SLUnregisterWindowsEvent");

    HRESULT (WINAPI *pGetGenInfo)(const SLID *, LPCWSTR, DWORD *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetGenuineInformation");
    HRESULT (WINAPI *pSetGenInfo)(const SLID *, LPCWSTR, DWORD, UINT, const BYTE *) = (void *)GetProcAddress(hsppc, "SLSetGenuineInformation");
    HRESULT (WINAPI *pIsGenEx)(const SLID *, const SLID *, DWORD *) = (void *)GetProcAddress(hsppc, "SLIsGenuineLocalEx");
    HRESULT (WINAPI *pGetAuthRes)(HSLC, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetAuthenticationResult");
    HRESULT (WINAPI *pSetAuthData)(HSLC, UINT, const BYTE *) = (void *)GetProcAddress(hsppc, "SLSetAuthenticationData");
    HRESULT (WINAPI *pReArm)(HSLC, const SLID *, const SLID *, DWORD) = (void *)GetProcAddress(hsppc, "SLReArm");
    HRESULT (WINAPI *pReArmWin)(void) = (void *)GetProcAddress(hslc, "SLReArmWindows");
    HRESULT (WINAPI *pGetActLic)(HSLC, const SLID *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetActiveLicenseInfo");
    HRESULT (WINAPI *pGetEncPID)(HSLC, const SLID *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLGetEncryptedPIDEx");
    HRESULT (WINAPI *pRegPlugin)(HSLC, LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(hsppc, "SLRegisterPlugin");
    HRESULT (WINAPI *pUnregPlugin)(HSLC, LPCWSTR) = (void *)GetProcAddress(hsppc, "SLUnregisterPlugin");
    HRESULT (WINAPI *pCallServer)(HSLC, DWORD, UINT, const BYTE *, UINT *, BYTE **) = (void *)GetProcAddress(hsppc, "SLCallServer");

    CHECK(pSLOpen && pSLClose && pInstallLic && pUninstallLic && pGetLic && pGetLicFileId && pGetLicInfo && pGetSLIDList);
    CHECK(pInstallPKey && pInstallPKeyEx && pUninstallPKey && pGetPKeyId && pGetPKeyInfo && pGetInstalledPKeys && pSetCurPKey);
    CHECK(pConsumeRight && pConsumeWinRight && pGetSvcInfo && pLoadAppPol && pGetAppPol && pUnloadAppPol && pPersistRTS);
    CHECK(pGenIID && pGenIIDEx && pDepCID && pDepCIDEx && pGatherMig && pGatherMigEx && pDepMig && pDepToken);
    CHECK(pRegEvent && pUnregEvent && pFireEvent && pRegWinEvent && pUnregWinEvent);
    CHECK(pGetGenInfo && pSetGenInfo && pIsGenEx && pGetAuthRes && pSetAuthData && pReArm && pReArmWin);
    CHECK(pGetActLic && pGetEncPID && pRegPlugin && pUnregPlugin && pCallServer);
    if (!pSLOpen || !pSLClose || !pInstallLic || !pUninstallLic || !pGetLic || !pGetLicFileId || !pGetLicInfo ||
        !pInstallPKey || !pInstallPKeyEx || !pUninstallPKey || !pGetPKeyId || !pGetPKeyInfo || !pGetInstalledPKeys ||
        !pSetCurPKey || !pConsumeRight || !pConsumeWinRight || !pGetSvcInfo || !pLoadAppPol || !pGetAppPol ||
        !pUnloadAppPol || !pPersistRTS || !pGenIID || !pGenIIDEx || !pDepCID || !pDepCIDEx || !pGatherMig ||
        !pGatherMigEx || !pDepMig || !pDepToken || !pRegEvent || !pUnregEvent || !pFireEvent || !pRegWinEvent ||
        !pUnregWinEvent || !pGetGenInfo || !pSetGenInfo || !pIsGenEx || !pGetAuthRes || !pSetAuthData ||
        !pReArm || !pReArmWin || !pGetActLic || !pGetEncPID || !pRegPlugin || !pUnregPlugin || !pCallServer)
        return;

    /* Verify sppc also exports shared functions */
    CHECK(GetProcAddress(hsppc, "SLInstallLicense") != NULL);
    CHECK(GetProcAddress(hsppc, "SLUninstallLicense") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGetLicense") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGetLicenseFileId") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGetLicenseInformation") != NULL);
    CHECK(GetProcAddress(hsppc, "SLInstallProofOfPurchase") != NULL);
    CHECK(GetProcAddress(hsppc, "SLUninstallProofOfPurchase") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGetPKeyId") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGetPKeyInformation") != NULL);
    CHECK(GetProcAddress(hsppc, "SLConsumeRight") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGetServiceInformation") != NULL);
    CHECK(GetProcAddress(hsppc, "SLGenerateOfflineInstallationId") != NULL);
    CHECK(GetProcAddress(hsppc, "SLDepositOfflineConfirmationId") != NULL);
    CHECK(GetProcAddress(hsppc, "SLRegisterEvent") != NULL);
    CHECK(GetProcAddress(hsppc, "SLUnregisterEvent") != NULL);
    CHECK(GetProcAddress(hsppc, "SLFireEvent") != NULL);

    HSLC h = NULL;
    CHECK(pSLOpen(&h) == S_OK && h != NULL);

    /* 1. License install / get / file-id / info / uninstall */
    const char lic_xml[] = "<r:license><r:title>TitaniaTestLicense</r:title></r:license>";
    SLID lic_id = {0}, lic_id2 = {0};
    CHECK(pGetLicFileId(h, (UINT)sizeof(lic_xml), (const BYTE *)lic_xml, &lic_id) == SL_E_LICENSE_FILE_NOT_INSTALLED_);
    CHECK(pInstallLic(h, (UINT)sizeof(lic_xml), (const BYTE *)lic_xml, &lic_id) == S_OK);
    CHECK(pGetLicFileId(h, (UINT)sizeof(lic_xml), (const BYTE *)lic_xml, &lic_id2) == S_OK);
    CHECK(memcmp(&lic_id, &lic_id2, sizeof(SLID)) == 0);

    UINT cb = 0;
    BYTE *pb = NULL;
    CHECK(pGetLic(h, &lic_id, &cb, &pb) == S_OK && cb == sizeof(lic_xml) && pb != NULL);
    if (pb) {
        CHECK(memcmp(pb, lic_xml, sizeof(lic_xml)) == 0);
        CHECK(LocalFree(pb) == NULL);
    }

    DWORD dtype = 0;
    pb = NULL; cb = 0;
    CHECK(pGetLicInfo(h, &lic_id, L"Name", &dtype, &cb, &pb) == S_OK && dtype == SL_DATA_SZ_ && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);

    pb = NULL; cb = 0;
    CHECK(pGetLicInfo(h, &lic_id, L"Size", &dtype, &cb, &pb) == S_OK && dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) {
        DWORD sz = 0;
        memcpy(&sz, pb, 4);
        CHECK(sz == sizeof(lic_xml));
        CHECK(LocalFree(pb) == NULL);
    }
    CHECK(pGetLicInfo(h, &lic_id, L"NoSuchProp", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);

    SLID *lids = NULL;
    UINT nlids = 0;
    CHECK(pGetSLIDList(h, SL_ID_APPLICATION_, &WINDOWS_APP_ID_, SL_ID_LICENSE_FILE_, &nlids, &lids) == S_OK);
    CHECK(nlids == 1 && lids != NULL && memcmp(lids, &lic_id, sizeof(SLID)) == 0);
    if (lids) CHECK(LocalFree(lids) == NULL);

    CHECK(pUninstallLic(h, &lic_id) == S_OK);
    CHECK(pUninstallLic(h, &lic_id) == SL_E_LICENSE_FILE_NOT_INSTALLED_);
    CHECK(pGetLic(h, &lic_id, &cb, &pb) == SL_E_LICENSE_FILE_NOT_INSTALLED_);

    /* Invalid/bad pointers on license APIs */
    CHECK(pInstallLic(NULL, 4, (const BYTE *)"abcd", &lic_id) == E_INVALIDARG);
    CHECK(pInstallLic(h, 0, (const BYTE *)"abcd", &lic_id) == E_INVALIDARG);
    CHECK(pInstallLic(h, 16, (const BYTE *)bad, &lic_id) == E_POINTER);
    CHECK(pInstallLic(h, 4, (const BYTE *)"abcd", (SLID *)bad) == E_POINTER);
    CHECK(pUninstallLic(h, (const SLID *)bad) == E_POINTER);

    /* 2. Product Key (Proof of Purchase) install / list / get / set-current / uninstall */
    UINT npk = 0;
    SLID *pks = NULL;
    CHECK(pGetInstalledPKeys(h, &WINDOWS_PRO_SKU_ID_, &npk, &pks) == S_OK && npk >= 1 && pks != NULL);
    SLID default_pk = {0};
    if (pks) {
        default_pk = pks[0];
        CHECK(LocalFree(pks) == NULL);
    }
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetPKeyInfo(h, &default_pk, L"PartialProductKey", &dtype, &cb, &pb) == S_OK && pb != NULL);
    if (pb) {
        CHECK(dtype == SL_DATA_SZ_ && wcscmp((const WCHAR *)pb, L"3V66T") == 0);
        CHECK(LocalFree(pb) == NULL);
    }

    SLID new_pk = {0}, found_pk = {0};
    const BYTE pkey_extra[4] = { 1, 2, 3, 4 };
    CHECK(pInstallPKey(h, L"msft:rm/algorithm/pkey/2009", L"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
                       sizeof(pkey_extra), pkey_extra, &new_pk) == S_OK);
    CHECK(pGetPKeyId(h, L"msft:rm/algorithm/pkey/2009", L"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
                     sizeof(pkey_extra), pkey_extra, &found_pk) == S_OK);
    CHECK(memcmp(&new_pk, &found_pk, sizeof(SLID)) == 0);
    CHECK(pGetPKeyId(h, L"msft:rm/algorithm/pkey/2009", L"XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
                     0, NULL, &found_pk) == SL_E_PKEY_NOT_INSTALLED_);

    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetPKeyInfo(h, &new_pk, L"PartialProductKey", &dtype, &cb, &pb) == S_OK && pb != NULL);
    if (pb) {
        CHECK(wcscmp((const WCHAR *)pb, L"EEEEE") == 0);
        CHECK(LocalFree(pb) == NULL);
    }

    CHECK(pSetCurPKey(h, &WINDOWS_PRO_SKU_ID_, &new_pk) == S_OK);
    CHECK(pSetCurPKey(h, &WINDOWS_PRO_SKU_ID_, &UNKNOWN_GUID_) == SL_E_PKEY_NOT_INSTALLED_);
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetSkuInfo(h, &WINDOWS_PRO_SKU_ID_, L"PartialProductKey", &dtype, &cb, &pb) == S_OK && pb != NULL);
    if (pb) {
        CHECK(wcscmp((const WCHAR *)pb, L"EEEEE") == 0);
        CHECK(LocalFree(pb) == NULL);
    }

    pb = NULL; cb = 0;
    CHECK(pGetEncPID(h, &new_pk, &cb, &pb) == S_OK && cb == 32 && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);
    CHECK(pGetEncPID(h, &UNKNOWN_GUID_, &cb, &pb) == SL_E_PKEY_NOT_INSTALLED_);

    SLID new_pk2 = {0};
    CHECK(pInstallPKeyEx(h, NULL, &WINDOWS_PRO_SKU_ID_,
                         L"msft:rm/algorithm/pkey/2009", L"11111-22222-33333-44444-55555",
                         0, NULL, &new_pk2) == E_INVALIDARG);
    CHECK(pInstallPKeyEx(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_,
                         L"msft:rm/algorithm/pkey/2009", L"11111-22222-33333-44444-55555",
                         0, NULL, &new_pk2) == S_OK);
    pks = NULL; npk = 0;
    CHECK(pGetInstalledPKeys(h, &WINDOWS_PRO_SKU_ID_, &npk, &pks) == S_OK && npk >= 3 && pks != NULL);
    if (pks) CHECK(LocalFree(pks) == NULL);

    CHECK(pUninstallPKey(h, &new_pk) == S_OK);
    CHECK(pUninstallPKey(h, &new_pk) == SL_E_PKEY_NOT_INSTALLED_);
    CHECK(pUninstallPKey(h, &new_pk2) == S_OK);
    CHECK(pSetCurPKey(h, &WINDOWS_PRO_SKU_ID_, &default_pk) == S_OK);

    /* 3. Application Policies load / query / unload & RTS payload override */
    HSLP_ hpol = NULL;
    CHECK(pLoadAppPol(&WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, 0, &hpol) == S_OK && hpol != NULL);
    CHECK(pLoadAppPol(&UNKNOWN_GUID_, NULL, 0, &hpol) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pLoadAppPol(NULL, NULL, 0, &hpol) == E_INVALIDARG);
    CHECK(pLoadAppPol(&WINDOWS_APP_ID_, NULL, 0, (HSLP_ *)bad) == E_POINTER);

    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetAppPol(hpol, L"Kernel-ProductInfo", &dtype, &cb, &pb) == S_OK && dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) {
        DWORD v = 0;
        memcpy(&v, pb, 4);
        CHECK(v == 0x30u);
        CHECK(LocalFree(pb) == NULL);
    }
    CHECK(pUnloadAppPol(hpol, 0) == S_OK);
    CHECK(pUnloadAppPol(hpol, 0) == E_INVALIDARG);
    CHECK(pGetAppPol(hpol, L"Kernel-ProductInfo", &dtype, &cb, &pb) == E_INVALIDARG);

    BYTE rts_ok[3] = { 0x0Fu, 0xAAu, 0x55u };
    BYTE rts_bad[3] = { 0x10u, 0x00u, 0x00u };
    CHECK(pPersistRTS(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, rts_ok, 3) == S_OK);
    CHECK(pPersistRTS(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, rts_bad, 3) == E_INVALIDARG);
    CHECK(pPersistRTS(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, rts_ok, 2) == E_INVALIDARG);
    CHECK(pPersistRTS(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, (BYTE *)bad, 3) == E_POINTER);

    /* 4. Event registration / firing / unregistration */
    HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hev != NULL);
    if (hev) {
        CHECK(pRegEvent(h, L"msft:sl/event/test-notify", &WINDOWS_APP_ID_, hev) == S_OK);
        CHECK(WaitForSingleObject(hev, 0) == WAIT_TIMEOUT);
        CHECK(pFireEvent(h, L"MSFT:SL/EVENT/TEST-NOTIFY", &WINDOWS_APP_ID_) == S_OK);
        CHECK(WaitForSingleObject(hev, 0) == WAIT_OBJECT_0);
        ResetEvent(hev);
        CHECK(pUnregEvent(h, L"msft:sl/event/test-notify", &WINDOWS_APP_ID_, hev) == S_OK);
        CHECK(pUnregEvent(h, L"msft:sl/event/test-notify", &WINDOWS_APP_ID_, hev) == SL_E_VALUE_NOT_FOUND_);
        CHECK(pFireEvent(h, L"msft:sl/event/test-notify", &WINDOWS_APP_ID_) == S_OK);
        CHECK(WaitForSingleObject(hev, 0) == WAIT_TIMEOUT);

        /* Windows event shortcuts */
        CHECK(pRegWinEvent(h, L"msft:sl/event/win-notify", hev) == S_OK);
        CHECK(pFireEvent(h, L"msft:sl/event/win-notify", &WINDOWS_APP_ID_) == S_OK);
        CHECK(WaitForSingleObject(hev, 0) == WAIT_OBJECT_0);
        ResetEvent(hev);
        CHECK(pUnregWinEvent(h, L"msft:sl/event/win-notify", hev) == S_OK);

        /* Invalid handle & bad pointer checks */
        CHECK(pRegEvent(h, L"x", &WINDOWS_APP_ID_, NULL) == E_INVALIDARG);
        CHECK(pRegEvent(h, L"x", &WINDOWS_APP_ID_, (HANDLE)(uintptr_t)0xbad1234) == HRESULT_INVALID_HANDLE_);
        CHECK(pRegEvent(h, (LPCWSTR)bad, &WINDOWS_APP_ID_, hev) == E_POINTER);
        CloseHandle(hev);
    }

    /* M2 regression: DuplicateHandle isolates event registry from closed/recycled guest handles,
     * and SLClose automatically unregisters & closes duplicated handles owned by that HSLC. */
    {
        HSLC h_ev = NULL;
        CHECK(pSLOpen(&h_ev) == S_OK && h_ev != NULL);
        HANDLE hev_orig = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(hev_orig != NULL);
        if (h_ev && hev_orig) {
            CHECK(pRegEvent(h_ev, L"msft:sl/event/dup-recycle", &WINDOWS_APP_ID_, hev_orig) == S_OK);
            CloseHandle(hev_orig); /* close guest handle without unregistering */
            HANDLE hev_new = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(hev_new != NULL);
            if (hev_new) {
                /* Firing the event must signal the duplicated original kernel object, NOT hev_new */
                CHECK(pFireEvent(h, L"msft:sl/event/dup-recycle", &WINDOWS_APP_ID_) == S_OK);
                CHECK(WaitForSingleObject(hev_new, 0) == WAIT_TIMEOUT);
                CloseHandle(hev_new);
            }
            /* Closing h_ev cleans up its event registrations */
            HANDLE hev_owned = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(hev_owned != NULL);
            if (hev_owned) {
                CHECK(pRegEvent(h_ev, L"msft:sl/event/slclose-drop", &WINDOWS_APP_ID_, hev_owned) == S_OK);
                CHECK(pSLClose(h_ev) == S_OK);
                CHECK(pFireEvent(h, L"msft:sl/event/slclose-drop", &WINDOWS_APP_ID_) == S_OK);
                CHECK(WaitForSingleObject(hev_owned, 0) == WAIT_TIMEOUT);
                CloseHandle(hev_owned);
            } else {
                pSLClose(h_ev);
            }
        }
    }

    /* 5. Offline installation ID, confirmation ID, migration blobs, store token */
    LPWSTR iid = NULL;
    CHECK(pGenIID(h, &WINDOWS_PRO_SKU_ID_, &iid) == S_OK && iid != NULL && wcslen(iid) == 63);
    if (iid) {
        CHECK(pDepCID(h, &WINDOWS_PRO_SKU_ID_, iid, L"123456-123456-123456-123456-123456-123456-123456-123456") == S_OK);
        CHECK(LocalFree(iid) == NULL);
    }
    SL_ACTIVATION_INFO_HEADER_ aih = { sizeof(SL_ACTIVATION_INFO_HEADER_), 0 };
    iid = NULL;
    CHECK(pGenIIDEx(h, &WINDOWS_PRO_SKU_ID_, &aih, &iid) == S_OK && iid != NULL && wcslen(iid) == 63);
    if (iid) {
        CHECK(pDepCIDEx(h, &WINDOWS_PRO_SKU_ID_, &aih, iid, L"654321-654321-654321") == S_OK);
        CHECK(LocalFree(iid) == NULL);
    }
    CHECK(pGenIID(h, &UNKNOWN_GUID_, &iid) == SL_E_VALUE_NOT_FOUND_);
    CHECK(pGenIID(h, NULL, (LPWSTR *)bad) == E_POINTER);

    /* Migration blob roundtrip on real temp file */
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"slm", 0, tfile)) {
        HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(pGatherMig(TRUE, NULL, hf) == S_OK);
            CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0);
            CHECK(pDepMig(hf) == S_OK);

            CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0);
            CHECK(pGatherMigEx(0, L"msft:sl/encryptor", hf) == S_OK);
            CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0);
            CHECK(pDepMig(hf) == S_OK);
            CloseHandle(hf);
        }
    }
    CHECK(pGatherMig(TRUE, NULL, NULL) == E_INVALIDARG);
    CHECK(pDepMig((HANDLE)(uintptr_t)0xbad1234) == HRESULT_INVALID_HANDLE_);

    const BYTE tok[8] = { 'S', 'T', 'O', 'R', 'E', 'T', 'O', 'K' };
    CHECK(pDepToken(h, sizeof(tok), tok) == S_OK);
    CHECK(pDepToken(h, 0, tok) == E_INVALIDARG);
    CHECK(pDepToken(h, 8, (const BYTE *)bad) == E_POINTER);

    /* 6. Genuine info, SLIsGenuineLocalEx, auth data, rights, service info, ReArm, plugins, CallServer */
    DWORD gstate = 99;
    CHECK(pIsGenEx(&WINDOWS_APP_ID_, NULL, &gstate) == S_OK && gstate == SL_GEN_STATE_IS_GENUINE_);
    CHECK(pIsGenEx(&WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, &gstate) == S_OK && gstate == SL_GEN_STATE_IS_GENUINE_);
    CHECK(pIsGenEx(&UNKNOWN_GUID_, NULL, &gstate) == SL_E_PRODUCT_SKU_NOT_INSTALLED_ && gstate == SL_GEN_STATE_INVALID_LICENSE_);
    CHECK(pIsGenEx(NULL, NULL, &gstate) == E_INVALIDARG);
    CHECK(pIsGenEx(&WINDOWS_APP_ID_, NULL, (DWORD *)bad) == E_POINTER);

    const DWORD gval = 0xCAFEBABEu;
    CHECK(pSetGenInfo(&WINDOWS_APP_ID_, L"Titania-Genuine-Tag", SL_DATA_DWORD_, sizeof(gval), (const BYTE *)&gval) == S_OK);
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetGenInfo(&WINDOWS_APP_ID_, L"titania-genuine-tag", &dtype, &cb, &pb) == S_OK);
    CHECK(dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) {
        DWORD got = 0;
        memcpy(&got, pb, 4);
        CHECK(got == gval);
        CHECK(LocalFree(pb) == NULL);
    }

    const BYTE auth_in[6] = { 10, 20, 30, 40, 50, 60 };
    CHECK(pSetAuthData(NULL, sizeof(auth_in), auth_in) == E_INVALIDARG);
    CHECK(pSetAuthData(h, sizeof(auth_in), auth_in) == S_OK);
    pb = NULL; cb = 0;
    CHECK(pGetAuthRes(h, &cb, &pb) == S_OK && cb == sizeof(auth_in) && pb != NULL);
    if (pb) {
        CHECK(memcmp(pb, auth_in, sizeof(auth_in)) == 0);
        CHECK(LocalFree(pb) == NULL);
    }

    CHECK(pConsumeRight(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, L"msft:sl/right/run", NULL) == S_OK);
    CHECK(pConsumeRight(h, &WINDOWS_APP_ID_, NULL, NULL, (PVOID)1) == E_INVALIDARG);
    CHECK(pConsumeRight(h, &UNKNOWN_GUID_, NULL, NULL, NULL) == SL_E_PRODUCT_SKU_NOT_INSTALLED_);
    CHECK(pConsumeWinRight(0) == S_OK);
    CHECK(pConsumeWinRight(1) == E_INVALIDARG);

    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetSvcInfo(h, L"ServiceVersion", &dtype, &cb, &pb) == S_OK && dtype == SL_DATA_SZ_ && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);
    pb = NULL; cb = 0; dtype = 0;
    CHECK(pGetSvcInfo(h, L"VLActivationInterval", &dtype, &cb, &pb) == S_OK && dtype == SL_DATA_DWORD_ && cb == 4 && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);
    CHECK(pGetSvcInfo(h, L"NoSuchServiceProp", &dtype, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);

    /* ReArm decrements RemainingRearmCount */
    DWORD rearm_before = 0, rearm_after = 0;
    pb = NULL; cb = 0;
    CHECK(pGetAppInfo(h, &WINDOWS_APP_ID_, L"RemainingRearmCount", &dtype, &cb, &pb) == S_OK && cb == 4 && pb != NULL);
    if (pb) { memcpy(&rearm_before, pb, 4); CHECK(LocalFree(pb) == NULL); }
    CHECK(pReArm(h, &WINDOWS_APP_ID_, &WINDOWS_PRO_SKU_ID_, 0) == S_OK);
    CHECK(pReArmWin() == S_OK);
    pb = NULL; cb = 0;
    CHECK(pGetAppInfo(h, &WINDOWS_APP_ID_, L"RemainingRearmCount", &dtype, &cb, &pb) == S_OK && cb == 4 && pb != NULL);
    if (pb) { memcpy(&rearm_after, pb, 4); CHECK(LocalFree(pb) == NULL); }
    CHECK(rearm_before >= 2 && rearm_after == rearm_before - 2);
    CHECK(pReArm(h, &WINDOWS_APP_ID_, NULL, 99) == E_INVALIDARG);

    pb = NULL; cb = 0;
    CHECK(pGetActLic(h, &WINDOWS_APP_ID_, &cb, &pb) == S_OK && cb > 4 && pb != NULL);
    if (pb) CHECK(LocalFree(pb) == NULL);
    CHECK(pGetActLic(h, &UNKNOWN_GUID_, &cb, &pb) == SL_E_VALUE_NOT_FOUND_);

    CHECK(pRegPlugin(h, L"TitaniaPlugin", L"C:\\Windows\\System32\\sppc.dll", 0) == S_OK);
    CHECK(pUnregPlugin(h, L"titaniaplugin") == S_OK);
    CHECK(pUnregPlugin(h, L"TitaniaPlugin") == SL_E_VALUE_NOT_FOUND_);

    UINT rcb = 99;
    BYTE *rpb = (BYTE *)(uintptr_t)0x1234;
    CHECK(pCallServer(h, 0, 0, NULL, &rcb, &rpb) == E_NOTIMPL && rcb == 0 && rpb == NULL);
    CHECK(pCallServer(h, 0, 8, (const BYTE *)bad, &rcb, &rpb) == E_POINTER);

    CHECK(pSLClose(h) == S_OK);
    FreeLibrary(hsppc);
    FreeLibrary(hslc);
}

/* ==================================================================
 *  opencl.dll tests (Topic 425)
 * ================================================================== */
typedef int32_t  cl_int_;
typedef uint32_t cl_uint_;
typedef uint64_t cl_ulong_;
typedef cl_ulong_ cl_bitfield_;
typedef intptr_t cl_context_properties_;
typedef void *cl_platform_id_;
typedef void *cl_device_id_;
typedef void *cl_context_;
typedef void *cl_command_queue_;
typedef void *cl_mem_;
typedef void *cl_program_;
typedef void *cl_kernel_;
typedef void *cl_event_;
typedef void *cl_sampler_;

#define CL_SUCCESS_                  0
#define CL_DEVICE_NOT_FOUND_         (-1)
#define CL_INVALID_VALUE_            (-30)
#define CL_INVALID_PLATFORM_         (-32)
#define CL_INVALID_DEVICE_           (-33)
#define CL_INVALID_CONTEXT_          (-34)
#define CL_INVALID_COMMAND_QUEUE_    (-36)
#define CL_INVALID_MEM_OBJECT_       (-38)
#define CL_INVALID_SAMPLER_          (-41)
#define CL_INVALID_PROGRAM_          (-44)
#define CL_INVALID_KERNEL_           (-48)
#define CL_INVALID_EVENT_            (-58)
#define CL_INVALID_PROPERTY_         (-64)
#define CL_PLATFORM_NOT_FOUND_KHR_   (-1001)
#define CL_PLATFORM_NAME_            0x0902u
#define CL_PLATFORM_VENDOR_          0x0903u
#define CL_PLATFORM_VERSION_         0x0901u
#define CL_DEVICE_TYPE_ALL_          0xFFFFFFFFULL

static volatile int cl_ctx_cb_calls;
static void WINAPI test_cl_ctx_notify(const char *errinfo, const void *priv, size_t cb, void *user_data)
{
    (void)errinfo; (void)priv; (void)cb; (void)user_data;
    cl_ctx_cb_calls++;
}

static void test_opencl(void *bad)
{
    HMODULE hcl = LoadLibraryA("opencl.dll");
    CHECK(hcl != NULL);
    if (!hcl) return;

    /* Verify all 98 Wine OpenCL 1.2 + key OpenCL 2.0-3.0 exports are present */
    static const char *const required_exports[] = {
        "clBuildProgram", "clCompileProgram", "clCreateBuffer", "clCreateCommandQueue",
        "clCreateContext", "clCreateContextFromType", "clCreateFromGLBuffer",
        "clCreateFromGLRenderbuffer", "clCreateFromGLTexture", "clCreateFromGLTexture2D",
        "clCreateFromGLTexture3D", "clCreateImage", "clCreateImage2D", "clCreateImage3D",
        "clCreateKernel", "clCreateKernelsInProgram", "clCreateProgramWithBinary",
        "clCreateProgramWithBuiltInKernels", "clCreateProgramWithSource", "clCreateSampler",
        "clCreateSubBuffer", "clCreateSubDevices", "clCreateUserEvent",
        "clEnqueueAcquireGLObjects", "clEnqueueBarrier", "clEnqueueBarrierWithWaitList",
        "clEnqueueCopyBuffer", "clEnqueueCopyBufferRect", "clEnqueueCopyBufferToImage",
        "clEnqueueCopyImage", "clEnqueueCopyImageToBuffer", "clEnqueueFillBuffer",
        "clEnqueueFillImage", "clEnqueueMapBuffer", "clEnqueueMapImage", "clEnqueueMarker",
        "clEnqueueMarkerWithWaitList", "clEnqueueMigrateMemObjects", "clEnqueueNDRangeKernel",
        "clEnqueueNativeKernel", "clEnqueueReadBuffer", "clEnqueueReadBufferRect",
        "clEnqueueReadImage", "clEnqueueReleaseGLObjects", "clEnqueueTask",
        "clEnqueueUnmapMemObject", "clEnqueueWaitForEvents", "clEnqueueWriteBuffer",
        "clEnqueueWriteBufferRect", "clEnqueueWriteImage", "clFinish", "clFlush",
        "clGetCommandQueueInfo", "clGetContextInfo", "clGetDeviceIDs", "clGetDeviceInfo",
        "clGetEventInfo", "clGetEventProfilingInfo", "clGetExtensionFunctionAddress",
        "clGetExtensionFunctionAddressForPlatform", "clGetGLObjectInfo", "clGetGLTextureInfo",
        "clGetImageInfo", "clGetKernelArgInfo", "clGetKernelInfo", "clGetKernelWorkGroupInfo",
        "clGetMemObjectInfo", "clGetPlatformIDs", "clGetPlatformInfo", "clGetProgramBuildInfo",
        "clGetProgramInfo", "clGetSamplerInfo", "clGetSupportedImageFormats", "clLinkProgram",
        "clReleaseCommandQueue", "clReleaseContext", "clReleaseDevice", "clReleaseEvent",
        "clReleaseKernel", "clReleaseMemObject", "clReleaseProgram", "clReleaseSampler",
        "clRetainCommandQueue", "clRetainContext", "clRetainDevice", "clRetainEvent",
        "clRetainKernel", "clRetainMemObject", "clRetainProgram", "clRetainSampler",
        "clSetCommandQueueProperty", "clSetEventCallback", "clSetKernelArg",
        "clSetMemObjectDestructorCallback", "clSetUserEventStatus", "clUnloadCompiler",
        "clUnloadPlatformCompiler", "clWaitForEvents",
        /* OpenCL 2.0-3.0 */
        "clCreateCommandQueueWithProperties", "clCreateBufferWithProperties",
        "clCreateImageWithProperties", "clSetContextDestructorCallback",
        "clSVMAlloc", "clSVMFree", "clEnqueueSVMFree", "clCreateProgramWithIL",
    };
    for (size_t i = 0; i < sizeof(required_exports) / sizeof(required_exports[0]); i++) {
        void *p = (void *)GetProcAddress(hcl, required_exports[i]);
        CHECK(p != NULL);
    }

    cl_int_ (WINAPI *pGetPlatformIDs)(cl_uint_, cl_platform_id_ *, cl_uint_ *) = (void *)GetProcAddress(hcl, "clGetPlatformIDs");
    cl_int_ (WINAPI *pGetPlatformInfo)(cl_platform_id_, cl_uint_, size_t, void *, size_t *) = (void *)GetProcAddress(hcl, "clGetPlatformInfo");
    cl_int_ (WINAPI *pGetDeviceIDs)(cl_platform_id_, cl_bitfield_, cl_uint_, cl_device_id_ *, cl_uint_ *) = (void *)GetProcAddress(hcl, "clGetDeviceIDs");
    cl_int_ (WINAPI *pGetDeviceInfo)(cl_device_id_, cl_uint_, size_t, void *, size_t *) = (void *)GetProcAddress(hcl, "clGetDeviceInfo");
    cl_context_ (WINAPI *pCreateContext)(const cl_context_properties_ *, cl_uint_, const cl_device_id_ *,
                                         void (WINAPI *)(const char *, const void *, size_t, void *), void *, cl_int_ *) = (void *)GetProcAddress(hcl, "clCreateContext");
    cl_context_ (WINAPI *pCreateContextFromType)(const cl_context_properties_ *, cl_bitfield_,
                                                 void (WINAPI *)(const char *, const void *, size_t, void *), void *, cl_int_ *) = (void *)GetProcAddress(hcl, "clCreateContextFromType");
    cl_int_ (WINAPI *pReleaseContext)(cl_context_) = (void *)GetProcAddress(hcl, "clReleaseContext");
    cl_int_ (WINAPI *pReleaseQueue)(cl_command_queue_) = (void *)GetProcAddress(hcl, "clReleaseCommandQueue");
    cl_int_ (WINAPI *pReleaseMem)(cl_mem_) = (void *)GetProcAddress(hcl, "clReleaseMemObject");
    cl_int_ (WINAPI *pReleaseProgram)(cl_program_) = (void *)GetProcAddress(hcl, "clReleaseProgram");
    cl_int_ (WINAPI *pReleaseKernel)(cl_kernel_) = (void *)GetProcAddress(hcl, "clReleaseKernel");
    cl_int_ (WINAPI *pReleaseEvent)(cl_event_) = (void *)GetProcAddress(hcl, "clReleaseEvent");
    cl_int_ (WINAPI *pReleaseSampler)(cl_sampler_) = (void *)GetProcAddress(hcl, "clReleaseSampler");
    cl_mem_ (WINAPI *pCreateBuffer)(cl_context_, cl_bitfield_, size_t, void *, cl_int_ *) = (void *)GetProcAddress(hcl, "clCreateBuffer");
    cl_int_ (WINAPI *pSetEventCb)(cl_event_, cl_int_, void *, void *) = (void *)GetProcAddress(hcl, "clSetEventCallback");
    cl_int_ (WINAPI *pSetMemDtor)(cl_mem_, void *, void *) = (void *)GetProcAddress(hcl, "clSetMemObjectDestructorCallback");
    cl_int_ (WINAPI *pSetCtxDtor)(cl_context_, void *, void *) = (void *)GetProcAddress(hcl, "clSetContextDestructorCallback");
    cl_int_ (WINAPI *pWaitEvents)(cl_uint_, const cl_event_ *) = (void *)GetProcAddress(hcl, "clWaitForEvents");
    cl_int_ (WINAPI *pUnloadCompiler)(void) = (void *)GetProcAddress(hcl, "clUnloadCompiler");
    cl_int_ (WINAPI *pUnloadPlatCompiler)(cl_platform_id_) = (void *)GetProcAddress(hcl, "clUnloadPlatformCompiler");
    void *(WINAPI *pGetExtFn)(const char *) = (void *)GetProcAddress(hcl, "clGetExtensionFunctionAddress");
    void *(WINAPI *pGetExtFnPlat)(cl_platform_id_, const char *) = (void *)GetProcAddress(hcl, "clGetExtensionFunctionAddressForPlatform");

    if (!pGetPlatformIDs || !pGetPlatformInfo || !pGetDeviceIDs || !pGetDeviceInfo || !pCreateContext ||
        !pCreateContextFromType || !pReleaseContext || !pReleaseQueue || !pReleaseMem || !pReleaseProgram ||
        !pReleaseKernel || !pReleaseEvent || !pReleaseSampler || !pCreateBuffer || !pSetEventCb ||
        !pSetMemDtor || !pSetCtxDtor || !pWaitEvents || !pUnloadCompiler || !pUnloadPlatCompiler ||
        !pGetExtFn || !pGetExtFnPlat) {
        FreeLibrary(hcl);
        return;
    }

    /* clGetPlatformIDs invalid/bad argument validation */
    cl_uint_ nplat = 0xdeadbeef;
    cl_platform_id_ dummy_plat = NULL;
    CHECK(pGetPlatformIDs(0, &dummy_plat, &nplat) == CL_INVALID_VALUE_);
    CHECK(pGetPlatformIDs(0, NULL, NULL) == CL_INVALID_VALUE_);
    CHECK(pGetPlatformIDs(1, (cl_platform_id_ *)bad, &nplat) == CL_INVALID_VALUE_);
    CHECK(pGetPlatformIDs(0, NULL, (cl_uint_ *)bad) == CL_INVALID_VALUE_);

    /* Valid platform enumeration (works cleanly both with 0 ICDs / missing libOpenCL.so.1 and with real ICDs) */
    nplat = 0xdeadbeef;
    cl_int_ r = pGetPlatformIDs(0, NULL, &nplat);
    CHECK(r == CL_SUCCESS_ || r == CL_PLATFORM_NOT_FOUND_KHR_);
    if (r == CL_PLATFORM_NOT_FOUND_KHR_) {
        CHECK(nplat == 0);
    } else if (r == CL_SUCCESS_ && nplat > 0) {
        cl_platform_id_ plats[8] = {0};
        cl_uint_ got = 0;
        cl_uint_ req = nplat > 8 ? 8 : nplat;
        CHECK(pGetPlatformIDs(req, plats, &got) == CL_SUCCESS_ && got == nplat && plats[0] != NULL);

        char name[256] = {0};
        size_t sz = 0;
        CHECK(pGetPlatformInfo(plats[0], CL_PLATFORM_NAME_, sizeof(name), name, &sz) == CL_SUCCESS_ && sz > 1);
        CHECK(pGetPlatformInfo(plats[0], CL_PLATFORM_VENDOR_, 0, NULL, &sz) == CL_SUCCESS_ && sz > 1);
        CHECK(pGetPlatformInfo(plats[0], CL_PLATFORM_VERSION_, 0, NULL, &sz) == CL_SUCCESS_ && sz > 1);

        /* M1 regression: CL_PLATFORM_EXTENSIONS filters unbridged GL/EGL/D3D/ICD extensions */
        size_t ext_sz = 0;
        CHECK(pGetPlatformInfo(plats[0], 0x0904u /* CL_PLATFORM_EXTENSIONS */, 0, NULL, &ext_sz) == CL_SUCCESS_ && ext_sz >= 1);
        if (ext_sz > 1) {
            char tiny[1] = {0};
            CHECK(pGetPlatformInfo(plats[0], 0x0904u, sizeof(tiny), tiny, NULL) == CL_INVALID_VALUE_);
        }
        char exts[4096] = {0};
        if (ext_sz <= sizeof(exts)) {
            CHECK(pGetPlatformInfo(plats[0], 0x0904u, sizeof(exts), exts, &ext_sz) == CL_SUCCESS_);
            CHECK(strstr(exts, "cl_khr_gl_sharing") == NULL);
            CHECK(strstr(exts, "cl_khr_egl_image") == NULL);
            CHECK(strstr(exts, "cl_khr_icd") == NULL);
            CHECK(strstr(exts, "cl_khr_d3d11_sharing") == NULL);
        }

        cl_uint_ ndev = 0;
        cl_int_ dr = pGetDeviceIDs(plats[0], CL_DEVICE_TYPE_ALL_, 0, NULL, &ndev);
        CHECK(dr == CL_SUCCESS_ || dr == CL_DEVICE_NOT_FOUND_);
        if (dr == CL_SUCCESS_ && ndev > 0) {
            cl_device_id_ dev = NULL;
            CHECK(pGetDeviceIDs(plats[0], CL_DEVICE_TYPE_ALL_, 1, &dev, NULL) == CL_SUCCESS_ && dev != NULL);
            cl_int_ cerr = -999;
            int user_cookie = 42;
            cl_context_ ctx = pCreateContext(NULL, 1, &dev, test_cl_ctx_notify, &user_cookie, &cerr);
            if (ctx) {
                CHECK(cerr == CL_SUCCESS_);
                CHECK(pReleaseContext(ctx) == CL_SUCCESS_);
            }
        }
    }

    /* Invalid/NULL/bogus handle & bad pointer safety */
    size_t sz_ret = 0;
    CHECK(pGetPlatformInfo(NULL, CL_PLATFORM_NAME_, 0, NULL, &sz_ret) == CL_INVALID_PLATFORM_);
    CHECK(pGetPlatformInfo((cl_platform_id_)bad, CL_PLATFORM_NAME_, 0, NULL, &sz_ret) == CL_INVALID_PLATFORM_);
    CHECK(pGetPlatformInfo((cl_platform_id_)(uintptr_t)0xdeadbeef, CL_PLATFORM_NAME_, 0, NULL, &sz_ret) == CL_INVALID_PLATFORM_);
    CHECK(pGetPlatformInfo(NULL, CL_PLATFORM_NAME_, 0, NULL, (size_t *)bad) == CL_INVALID_VALUE_);

    cl_uint_ ndev = 0;
    CHECK(pGetDeviceIDs((cl_platform_id_)bad, CL_DEVICE_TYPE_ALL_, 0, NULL, &ndev) == CL_INVALID_PLATFORM_);
    CHECK(pGetDeviceIDs(NULL, CL_DEVICE_TYPE_ALL_, 0, NULL, NULL) == CL_INVALID_VALUE_);
    CHECK(pGetDeviceInfo(NULL, 0x1000u, 0, NULL, &sz_ret) == CL_INVALID_DEVICE_);
    CHECK(pGetDeviceInfo((cl_device_id_)bad, 0x1000u, 0, NULL, &sz_ret) == CL_INVALID_DEVICE_);

    cl_int_ err = 0;
    cl_device_id_ null_dev = NULL;
    int cookie = 7;
    CHECK(pCreateContext(NULL, 0, NULL, NULL, NULL, &err) == NULL && err == CL_INVALID_VALUE_);
    CHECK(pCreateContext(NULL, 1, &null_dev, NULL, &cookie, &err) == NULL && err == CL_INVALID_VALUE_);
    CHECK(pCreateContext(NULL, 1, &null_dev, NULL, NULL, &err) == NULL && err == CL_INVALID_DEVICE_);
    CHECK(pCreateContext((const cl_context_properties_ *)bad, 1, &null_dev, NULL, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);
    CHECK(pCreateContextFromType(NULL, CL_DEVICE_TYPE_ALL_, NULL, &cookie, &err) == NULL && err == CL_INVALID_VALUE_);
    CHECK(pCreateContextFromType((const cl_context_properties_ *)bad, CL_DEVICE_TYPE_ALL_, NULL, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);

    /* M1 regression: raw WGL/GL/D3D/DX9 sharing context properties & external-memory buffer properties rejected */
    {
        const cl_context_properties_ wgl_props[] = { 0x2008 /* CL_GL_CONTEXT_KHR */, 0x1234, 0x200B /* CL_WGL_HDC_KHR */, 0x5678, 0 };
        const cl_context_properties_ d3d11_props[] = { 0x401D /* CL_CONTEXT_D3D11_DEVICE_KHR */, 0x1234, 0 };
        const cl_context_properties_ dx9_props[] = { 0x2023 /* CL_CONTEXT_ADAPTER_D3D9_KHR */, 0x1234, 0 };
        CHECK(pCreateContext(wgl_props, 1, &null_dev, NULL, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);
        CHECK(pCreateContextFromType(wgl_props, CL_DEVICE_TYPE_ALL_, NULL, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);
        CHECK(pCreateContextFromType(d3d11_props, CL_DEVICE_TYPE_ALL_, NULL, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);
        CHECK(pCreateContextFromType(dx9_props, CL_DEVICE_TYPE_ALL_, NULL, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);

        cl_mem_ (WINAPI *pCreateBufProps)(cl_context_, const cl_ulong_ *, cl_bitfield_, size_t, void *, cl_int_ *) =
            (void *)GetProcAddress(hcl, "clCreateBufferWithProperties");
        cl_mem_ (WINAPI *pCreatePipe)(cl_context_, cl_bitfield_, cl_uint_, cl_uint_, const intptr_t *, cl_int_ *) =
            (void *)GetProcAddress(hcl, "clCreatePipe");
        CHECK(pCreateBufProps != NULL && pCreatePipe != NULL);
        if (pCreateBufProps) {
            const cl_ulong_ ext_mem_props[] = { 0x2061ULL /* CL_EXTERNAL_MEMORY_HANDLE_OPAQUE_WIN32_KHR */, 0x44ULL, 0ULL };
            CHECK(pCreateBufProps(NULL, ext_mem_props, 1ULL, 64, NULL, &err) == NULL && err == CL_INVALID_PROPERTY_);
        }
        if (pCreatePipe) {
            const intptr_t bad_pipe_props[] = { 0x1234, 1, 0 };
            CHECK(pCreatePipe(NULL, 1ULL, 16, 4, bad_pipe_props, &err) == NULL && err == CL_INVALID_VALUE_);
        }
    }

    CHECK(pCreateBuffer(NULL, 1ULL, 64, NULL, &err) == NULL && err == CL_INVALID_CONTEXT_);
    CHECK(pReleaseContext(NULL) == CL_INVALID_CONTEXT_);
    CHECK(pReleaseQueue(NULL) == CL_INVALID_COMMAND_QUEUE_);
    CHECK(pReleaseMem(NULL) == CL_INVALID_MEM_OBJECT_);
    CHECK(pReleaseProgram(NULL) == CL_INVALID_PROGRAM_);
    CHECK(pReleaseKernel(NULL) == CL_INVALID_KERNEL_);
    CHECK(pReleaseEvent(NULL) == CL_INVALID_EVENT_);
    CHECK(pReleaseSampler(NULL) == CL_INVALID_SAMPLER_);
    CHECK(pSetEventCb(NULL, 0, NULL, NULL) == CL_INVALID_VALUE_);
    CHECK(pSetMemDtor(NULL, NULL, NULL) == CL_INVALID_VALUE_);
    CHECK(pSetCtxDtor(NULL, NULL, NULL) == CL_INVALID_VALUE_);
    CHECK(pWaitEvents(0, NULL) == CL_INVALID_VALUE_);
    CHECK(pUnloadCompiler() == CL_SUCCESS_);
    CHECK(pUnloadPlatCompiler(NULL) == CL_INVALID_PLATFORM_);

    /* clGetExtensionFunctionAddress safety: never returns raw SysV host pointers; known thunk uses WINAPI */
    CHECK(pGetExtFn(NULL) == NULL);
    CHECK(pGetExtFn((const char *)bad) == NULL);
    CHECK(pGetExtFn("") == NULL);
    CHECK(pGetExtFn("clNoSuchOpenCLExtensionXYZ") == NULL);
    CHECK(pGetExtFnPlat(NULL, "clIcdGetPlatformIDsKHR") == NULL);
    CHECK(pGetExtFnPlat((cl_platform_id_)bad, "clIcdGetPlatformIDsKHR") == NULL);
    CHECK(pGetExtFnPlat(NULL, (const char *)bad) == NULL);

    cl_int_ (WINAPI *pIcdGetPlats)(cl_uint_, cl_platform_id_ *, cl_uint_ *) = (void *)pGetExtFn("clIcdGetPlatformIDsKHR");
    CHECK(pIcdGetPlats != NULL);
    if (pIcdGetPlats) {
        cl_uint_ n2 = 0xdeadbeef;
        cl_int_ r2 = pIcdGetPlats(0, NULL, &n2);
        CHECK(r2 == CL_SUCCESS_ || r2 == CL_PLATFORM_NOT_FOUND_KHR_);
    }

    FreeLibrary(hcl);
}

int main(void)
{
    void *bad = bad_ptr_alloc();
    CHECK(bad != NULL);
    if (!bad) return 1;

    test_slc_sppc(bad);
    test_slc_sppc_extended(bad);
    test_opencl(bad);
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
