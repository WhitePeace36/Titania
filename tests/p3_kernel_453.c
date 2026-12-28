/*
 * Comprehensive tests for Topic 453 (P3-1 Core Kernel Part 2):
 * kernelbase.dll + kernel32.dll + sechost.dll 100% REAL-Wine closure.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "k32_names.h"

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    DWORD cb;
    SIZE_T cbAllocated;
    SIZE_T cbCommitted;
    SIZE_T cbReserved;
    SIZE_T cbMaxReserve;
} MY_HEAP_SUMMARY;

typedef struct {
    void *AllocationBase;
    ULONG AllocationProtect;
    ULONG Flags;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
} MY_MEM_REGION_INFO;

typedef struct {
    DWORD MaxVersion;
    DWORD MaxSubmissionQueueSize;
    DWORD MaxCompletionQueueSize;
    DWORD FeatureFlags;
} MY_IORING_CAPS;

typedef struct {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFileType;
    BYTE pChecksum[16];
    BYTE pServiceChecksum[16];
    DWORD dwLanguageNameOffset;
    DWORD dwTypeIDMainSize;
    DWORD dwTypeIDMainOffset;
    DWORD dwTypeNameMainOffset;
    DWORD dwTypeIDMUISize;
    DWORD dwTypeIDMUIOffset;
    DWORD dwTypeNameMUIOffset;
    BYTE abBuffer[8];
} MY_FILEMUIINFO;

typedef struct {
    DWORD dbch_size;
    DWORD dbch_devicetype;
    DWORD dbch_reserved;
} MY_DEV_BROADCAST_HDR;

typedef struct {
    ULONG UmsVersion;
    void *CompletionList;
    void (WINAPI *SchedulerProc)(DWORD, ULONG_PTR, void *);
    void *SchedulerParam;
} MY_UMS_STARTUP_INFO;

static int g_enum_count = 0;

static BOOL CALLBACK enum_lgrp_loc_w(DWORD lgrpid, DWORD lcid, LPWSTR str, LONG_PTR lp)
{
    (void)lgrpid; (void)lcid;
    if (str && str[0] && lp == 0x1234) g_enum_count++;
    return TRUE;
}

static BOOL CALLBACK enum_cp_w(LPWSTR cp)
{
    if (cp && cp[0]) g_enum_count++;
    return TRUE;
}

static BOOL CALLBACK enum_ui_w(LPWSTR lang, LONG_PTR lp)
{
    if (lang && lang[0] && lp == 0x5678) g_enum_count++;
    return TRUE;
}

static BOOL CALLBACK enum_res_type_w(HMODULE h, LPWSTR type, LONG_PTR lp)
{
    (void)h; (void)type;
    if (lp == 0x42) g_enum_count++;
    return TRUE;
}

static BOOL CALLBACK enum_res_name_w(HMODULE h, LPCWSTR type, LPWSTR name, LONG_PTR lp)
{
    (void)h; (void)type; (void)name;
    if (lp == 0x43) g_enum_count++;
    return TRUE;
}

static int g_progress_calls = 0;
static DWORD WINAPI move_progress_cb(LARGE_INTEGER total, LARGE_INTEGER xfer,
                                     LARGE_INTEGER stotal, LARGE_INTEGER sxfer,
                                     DWORD snum, DWORD reason, HANDLE hsrc, HANDLE hdst, void *data)
{
    (void)total; (void)xfer; (void)stotal; (void)sxfer; (void)snum; (void)reason; (void)hsrc; (void)hdst;
    g_progress_calls++;
    if (data && *(int *)data == 1) return 1 /* PROGRESS_CANCEL */;
    if (data && *(int *)data == 3) return 3 /* PROGRESS_QUIET */;
    return 0 /* PROGRESS_CONTINUE */;
}

static int g_ums_sched_ran = 0;
static void WINAPI ums_sched_proc(DWORD reason, ULONG_PTR payload, void *param)
{
    (void)payload;
    if (reason == 0 && param && *(int *)param == 77) g_ums_sched_ran++;
}

static int g_wait_cb_fired = 0;
static void CALLBACK wait_ex_cb(void *ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    if (ctx && *(int *)ctx == 99) g_wait_cb_fired++;
}

int main(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE sh = LoadLibraryA("sechost.dll");
    CHECK(k32 != NULL && kb != NULL && sh != NULL, "failed to load core modules");

    /* 1. AWE physical pages: allocation, mapping, aliasing, persistence across remap, free */
    {
        typedef BOOL (WINAPI *alloc_fn)(HANDLE, ULONG_PTR *, ULONG_PTR *);
        typedef BOOL (WINAPI *alloc_numa_fn)(HANDLE, ULONG_PTR *, ULONG_PTR *, DWORD);
        typedef BOOL (WINAPI *map_fn)(void *, ULONG_PTR, ULONG_PTR *);
        typedef BOOL (WINAPI *free_fn)(HANDLE, ULONG_PTR *, ULONG_PTR *);

        alloc_fn pAlloc = (alloc_fn)GetProcAddress(kb, "AllocateUserPhysicalPages");
        alloc_numa_fn pAllocNuma = (alloc_numa_fn)GetProcAddress(kb, "AllocateUserPhysicalPagesNuma");
        map_fn pMap = (map_fn)GetProcAddress(kb, "MapUserPhysicalPages");
        free_fn pFree = (free_fn)GetProcAddress(kb, "FreeUserPhysicalPages");
        CHECK(pAlloc && pAllocNuma && pMap && pFree, "AWE exports missing");

        ULONG_PTR npages = 2;
        ULONG_PTR pfns[2] = { 0, 0 };
        CHECK(pAllocNuma(GetCurrentProcess(), &npages, pfns, 0), "AllocateUserPhysicalPagesNuma failed");
        CHECK(npages == 2 && pfns[0] != 0 && pfns[1] != 0 && pfns[0] != pfns[1], "unexpected PFNs");

        uint8_t *va = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(va != NULL, "VirtualAlloc MEM_RESERVE|MEM_PHYSICAL failed (err=%lu)", (unsigned long)GetLastError());
        /* Negative C1 checks: reject non-MEM_PHYSICAL reservation, stack address, and duplicate PFNs */
        void *plain_res = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(plain_res != NULL, "VirtualAlloc plain reserve failed");
        CHECK(!pMap(plain_res, 2, pfns) && GetLastError() == ERROR_INVALID_ADDRESS, "MapUserPhysicalPages should reject non-MEM_PHYSICAL");
        VirtualFree(plain_res, 0, MEM_RELEASE);
        ULONG_PTR stack_page = ((ULONG_PTR)&npages) & ~(ULONG_PTR)0xFFF;
        CHECK(!pMap((void *)stack_page, 1, pfns) && GetLastError() == ERROR_INVALID_ADDRESS, "MapUserPhysicalPages should reject stack addr");
        ULONG_PTR dup_pfns[2] = { pfns[0], pfns[0] };
        CHECK(!pMap(va, 2, dup_pfns) && GetLastError() == ERROR_INVALID_PARAMETER, "MapUserPhysicalPages should reject duplicate PFNs");

        CHECK(pMap(va, 2, pfns), "MapUserPhysicalPages map failed");
        memcpy(va, "AWE-PAGE-0", 11);
        memcpy(va + 4096, "AWE-PAGE-1", 11);

        /* Remap reversed order and verify data moved with the physical pages! */
        ULONG_PTR rev[2] = { pfns[1], pfns[0] };
        CHECK(pMap(va, 2, rev), "MapUserPhysicalPages remap failed");
        CHECK(memcmp(va, "AWE-PAGE-1", 11) == 0, "AWE page 1 content lost on remap");
        CHECK(memcmp(va + 4096, "AWE-PAGE-0", 11) == 0, "AWE page 0 content lost on remap");

        /* Unmap and free */
        CHECK(pMap(va, 2, NULL), "MapUserPhysicalPages unmap failed");
        CHECK(VirtualFree(va, 0, MEM_RELEASE), "VirtualFree failed");
        CHECK(pFree(GetCurrentProcess(), &npages, pfns) && npages == 2, "FreeUserPhysicalPages failed");
    }

    /* 2. Memory / VM / Cache / Heap / CopyMemoryNonTemporal */
    {
        typedef BOOL (WINAPI *gsfc_fn)(SIZE_T *, SIZE_T *, DWORD *);
        typedef BOOL (WINAPI *ssfc_fn)(SIZE_T, SIZE_T, DWORD);
        typedef BOOL (WINAPI *hsum_fn)(HANDLE, DWORD, MY_HEAP_SUMMARY *);
        typedef void *(WINAPI *vafa_fn)(void *, SIZE_T, ULONG, ULONG);
        typedef BOOL (WINAPI *vpfa_fn)(void *, SIZE_T, ULONG, ULONG *);
        typedef HANDLE (WINAPI *ofmfa_fn)(ULONG, BOOL, LPCWSTR);
        typedef BOOL (WINAPI *uv2_fn)(HANDLE, void *, ULONG);
        typedef BOOL (WINAPI *qvmi_fn)(HANDLE, const void *, DWORD, void *, SIZE_T, SIZE_T *);
        typedef void (WINAPI *cmnt_fn)(void *, const void *, SIZE_T);

        gsfc_fn pGSFC = (gsfc_fn)GetProcAddress(kb, "GetSystemFileCacheSize");
        ssfc_fn pSSFC = (ssfc_fn)GetProcAddress(kb, "SetSystemFileCacheSize");
        hsum_fn pHSum = (hsum_fn)GetProcAddress(kb, "HeapSummary");
        vafa_fn pVAFA = (vafa_fn)GetProcAddress(kb, "VirtualAllocFromApp");
        vpfa_fn pVPFA = (vpfa_fn)GetProcAddress(kb, "VirtualProtectFromApp");
        ofmfa_fn pOFMFA = (ofmfa_fn)GetProcAddress(kb, "OpenFileMappingFromApp");
        uv2_fn pUV2 = (uv2_fn)GetProcAddress(kb, "UnmapViewOfFile2");
        qvmi_fn pQVMI = (qvmi_fn)GetProcAddress(kb, "QueryVirtualMemoryInformation");
        cmnt_fn pCMNT = (cmnt_fn)GetProcAddress(kb, "CopyMemoryNonTemporal");

        CHECK(pGSFC && pSSFC && pHSum && pVAFA && pVPFA && pOFMFA && pUV2 && pQVMI, "VM/Heap exports missing");

        SIZE_T mn = 0, mx = 0; DWORD fl = 0;
        CHECK(pSSFC(2 * 1024 * 1024, 32 * 1024 * 1024, 1 | 4), "SetSystemFileCacheSize MAX|MIN_ENABLE failed");
        CHECK(pGSFC(&mn, &mx, &fl) && mn == 2 * 1024 * 1024 && mx == 32 * 1024 * 1024 && fl == 5, "GetSystemFileCacheSize mismatch");
        CHECK(!pSSFC(2 * 1024 * 1024, 32 * 1024 * 1024, 3), "SetSystemFileCacheSize should reject MAX_ENABLE|MAX_DISABLE");
        CHECK(!pSSFC(2 * 1024 * 1024, 32 * 1024 * 1024, 0xC), "SetSystemFileCacheSize should reject MIN_ENABLE|MIN_DISABLE");

        HANDLE hp = HeapCreate(0, 4096, 0);
        void *blk = HeapAlloc(hp, 0, 1024);
        MY_HEAP_SUMMARY hs = { sizeof(hs), 0, 0, 0, 0 };
        CHECK(pHSum(hp, 0, &hs) && hs.cbAllocated >= 1024 && hs.cbCommitted >= 4096, "HeapSummary private heap failed");
        HeapFree(hp, 0, blk);
        HeapDestroy(hp);

        /* VirtualAllocFromApp rejects RWX; on Win11 10.0.26100 desktop (kernelbase:process:502-519),
         * VirtualProtectFromApp delegates to NtProtectVirtualMemory (rejects PAGE_GUARD / NULL old_prot,
         * allows PAGE_EXECUTE_READWRITE on desktop processes). */
        CHECK(pVAFA(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) == NULL, "VirtualAllocFromApp should reject RWX");
        void *app_mem = pVAFA(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(app_mem != NULL, "VirtualAllocFromApp RW failed");
        ULONG oldp = 0;
        CHECK(!pVPFA(app_mem, 4096, PAGE_GUARD, &oldp), "VirtualProtectFromApp should reject bare PAGE_GUARD");
        CHECK(!pVPFA(app_mem, 4096, PAGE_EXECUTE_READ, NULL), "VirtualProtectFromApp should reject NULL old_prot");
        CHECK(pVPFA(app_mem, 4096, PAGE_EXECUTE_READWRITE, &oldp) && oldp == PAGE_READWRITE, "VirtualProtectFromApp desktop RWX failed");
        CHECK(pVPFA(app_mem, 4096, PAGE_READONLY, &oldp) && oldp == PAGE_EXECUTE_READWRITE, "VirtualProtectFromApp RO failed");

        MY_MEM_REGION_INFO mri = {0};
        SIZE_T rsz = 0;
        CHECK(pQVMI(GetCurrentProcess(), app_mem, 0, &mri, sizeof(mri), &rsz) &&
              mri.AllocationBase == app_mem && mri.RegionSize >= 4096 && mri.CommitSize >= 4096,
              "QueryVirtualMemoryInformation failed");
        VirtualFree(app_mem, 0, MEM_RELEASE);

        HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"Local\\Titania453Map");
        CHECK(fm != NULL, "CreateFileMappingW failed");
        HANDLE fm2 = pOFMFA(FILE_MAP_ALL_ACCESS, FALSE, L"Local\\Titania453Map");
        CHECK(fm2 != NULL, "OpenFileMappingFromApp failed");
        void *view = MapViewOfFile(fm2, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        CHECK(view != NULL, "MapViewOfFile failed");
        char srcbuf[32] = "NonTemporalCopyTest453";
        if (pCMNT) {
            pCMNT(view, srcbuf, 23);
            CHECK(memcmp(view, srcbuf, 23) == 0, "CopyMemoryNonTemporal failed");
        }
        CHECK(pUV2(GetCurrentProcess(), view, 0), "UnmapViewOfFile2 failed");
        CloseHandle(fm2);
        CloseHandle(fm);
    }

    /* 3. Auxiliary counters & Time / Timezone */
    {
        typedef HRESULT (WINAPI *conv_fn)(ULONGLONG, ULONGLONG *, ULONGLONG *);
        typedef BOOL (WINAPI *ssta_fn)(DWORD, BOOL);
        typedef BOOL (WINAPI *stzi_fn)(const TIME_ZONE_INFORMATION *);
        typedef BOOL (WINAPI *tzex_fn)(const DYNAMIC_TIME_ZONE_INFORMATION *, const SYSTEMTIME *, SYSTEMTIME *);
        typedef BOOL (WINAPI *gdf_fn)(void);

        conv_fn pA2P = (conv_fn)GetProcAddress(kb, "ConvertAuxiliaryCounterToPerformanceCounter");
        conv_fn pP2A = (conv_fn)GetProcAddress(kb, "ConvertPerformanceCounterToAuxiliaryCounter");
        ssta_fn pSSTA = (ssta_fn)GetProcAddress(kb, "SetSystemTimeAdjustment");
        stzi_fn pSTZI = (stzi_fn)GetProcAddress(kb, "SetTimeZoneInformation");
        tzex_fn pS2L = (tzex_fn)GetProcAddress(kb, "SystemTimeToTzSpecificLocalTimeEx");
        tzex_fn pL2S = (tzex_fn)GetProcAddress(kb, "TzSpecificLocalTimeToSystemTimeEx");
        gdf_fn pGDF = (gdf_fn)k32_fn("GetDaylightFlag");
        CHECK(pA2P && pP2A && pSSTA && pSTZI && pS2L && pL2S && pGDF, "time/tz exports missing");

        ULONGLONG out = 77, err = 99;
        CHECK(pA2P(123456789ULL, &out, &err) == E_NOTIMPL && out == 77 && err == 99, "Aux->Perf should return E_NOTIMPL");
        CHECK(pP2A(987654321ULL, &out, &err) == E_NOTIMPL && out == 77 && err == 99, "Perf->Aux should return E_NOTIMPL");
        CHECK(pSSTA(150000, FALSE), "SetSystemTimeAdjustment enable failed");
        DWORD g_adj = 0, g_inc = 0; BOOL g_dis = TRUE;
        CHECK(GetSystemTimeAdjustment(&g_adj, &g_inc, &g_dis) && g_adj == 150000 && g_dis == FALSE,
              "GetSystemTimeAdjustment did not reflect SetSystemTimeAdjustment");
        CHECK(pSSTA(0, TRUE), "SetSystemTimeAdjustment disable failed");
        CHECK(GetSystemTimeAdjustment(&g_adj, &g_inc, &g_dis) && g_dis == TRUE,
              "GetSystemTimeAdjustment did not reflect disable");

        TIME_ZONE_INFORMATION orig_tzi, custom_tzi, got_tzi;
        memset(&orig_tzi, 0, sizeof(orig_tzi));
        GetTimeZoneInformation(&orig_tzi);
        memset(&custom_tzi, 0, sizeof(custom_tzi));
        custom_tzi.Bias = -120;
        wcscpy(custom_tzi.StandardName, L"Titania453Std");
        CHECK(pSTZI(&custom_tzi), "SetTimeZoneInformation failed");
        memset(&got_tzi, 0, sizeof(got_tzi));
        CHECK(GetTimeZoneInformation(&got_tzi) != (DWORD)-1 && got_tzi.Bias == -120 &&
              wcscmp(got_tzi.StandardName, L"Titania453Std") == 0,
              "GetTimeZoneInformation did not reflect SetTimeZoneInformation");
        pSTZI(&orig_tzi);

        DYNAMIC_TIME_ZONE_INFORMATION dtz;
        memset(&dtz, 0, sizeof(dtz));
        dtz.Bias = -60; /* UTC+1 */
        dtz.DynamicDaylightTimeDisabled = TRUE;
        SYSTEMTIME utc = { 2025, 6, 0, 15, 12, 0, 0, 0 }, loc = {0}, back = {0};
        /* Win11 26100: empty TimeZoneKeyName with DynamicDaylightTimeDisabled=TRUE fails. */
        CHECK(!pS2L(&dtz, &utc, &loc), "SystemTimeToTzSpecificLocalTimeEx should fail with empty TimeZoneKeyName");
        CHECK(!pL2S(&dtz, &utc, &back), "TzSpecificLocalTimeToSystemTimeEx should fail with empty TimeZoneKeyName");
        wcscpy(dtz.TimeZoneKeyName, L"UTC");
        dtz.Bias = 0;
        CHECK(pS2L(&dtz, &utc, &loc) && loc.wHour == 12, "SystemTimeToTzSpecificLocalTimeEx(UTC) failed (got hour=%u)", loc.wHour);
        CHECK(pL2S(&dtz, &loc, &back) && back.wHour == 12, "TzSpecificLocalTimeToSystemTimeEx(UTC) failed");
        (void)pGDF();
    }

    /* 4. DeriveCapabilitySidsFromName, Display, IoRing, Enclave, ComputerName, KernelBase internal */
    {
        typedef BOOL (WINAPI *dcs_fn)(LPCWSTR, PSID **, DWORD *, PSID **, DWORD *);
        typedef BOOL (WINAPI *scsl_fn)(PHANDLE, ULONG, ULONG, HANDLE);
        typedef BOOL (WINAPI *iets_fn)(DWORD);
        typedef HRESULT (WINAPI *gids_fn)(double *);
        typedef HRESULT (WINAPI *qirc_fn)(MY_IORING_CAPS *);
        typedef BOOL (WINAPI *dh2c_w_fn)(LPCWSTR, LPWSTR, DWORD *);
        typedef BOOL (WINAPI *dh2c_a_fn)(LPCSTR, LPSTR, DWORD *);
        typedef void *(WINAPI *kbgd_fn)(void);
        typedef BOOL (WINAPI *qie3_fn)(void *, void *);
        typedef LONG (WINAPI *dpht_fn)(HKEY);
        typedef LONG (WINAPI *rpht_fn)(HKEY, HKEY);
        typedef BOOL (WINAPI *bfac_fn)(void);
        typedef void (WINAPI *laid_fn)(void);

        dcs_fn pDCS = (dcs_fn)GetProcAddress(kb, "DeriveCapabilitySidsFromName");
        scsl_fn pSCSL = (scsl_fn)GetProcAddress(kb, "SetCachedSigningLevel");
        iets_fn pIETS = (iets_fn)GetProcAddress(kb, "IsEnclaveTypeSupported");
        gids_fn pGIDS = (gids_fn)GetProcAddress(kb, "GetIntegratedDisplaySize");
        qirc_fn pQIRC = (qirc_fn)GetProcAddress(kb, "QueryIoRingCapabilities");
        dh2c_w_fn pDHW = (dh2c_w_fn)GetProcAddress(kb, "DnsHostnameToComputerNameExW");
        dh2c_a_fn pDHA = (dh2c_a_fn)GetProcAddress(k32, "DnsHostnameToComputerNameA");
        kbgd_fn pKBGD = (kbgd_fn)GetProcAddress(kb, "KernelBaseGetGlobalData");
        qie3_fn pQIE3 = (qie3_fn)GetProcAddress(kb, "QuirkIsEnabled3");
        dpht_fn pDPHT = (dpht_fn)GetProcAddress(kb, "DisablePredefinedHandleTableInternal");
        rpht_fn pRPHT = (rpht_fn)GetProcAddress(kb, "RemapPredefinedHandleInternal");
        bfac_fn pBFAC = (bfac_fn)GetProcAddress(kb, "BaseFlushAppcompatCache");
        laid_fn pLAID = (laid_fn)GetProcAddress(kb, "LoadAppInitDlls");
        CHECK(pDCS && pSCSL && pIETS && pGIDS && pQIRC && pDHW && pDHA && pKBGD && pQIE3 && pDPHT && pRPHT && pBFAC && pLAID,
              "kernelbase misc exports missing");

        PSID *grp = NULL, *cap = NULL;
        DWORD ngrp = 0, ncap = 0;
        CHECK(pDCS(L"internetClient", &grp, &ngrp, &cap, &ncap) && ngrp == 1 && ncap == 1 && grp && cap,
              "DeriveCapabilitySidsFromName(internetClient) failed");
        CHECK(IsValidSid(grp[0]) && IsValidSid(cap[0]), "derived SIDs invalid");
        CHECK(*GetSidSubAuthorityCount(cap[0]) == 2 && *GetSidSubAuthority(cap[0], 1) == 1, "legacy internetClient SID mismatch");
        LocalFree(grp[0]); LocalFree(grp); LocalFree(cap[0]); LocalFree(cap);

        CHECK(pDCS(L"customCapability453", &grp, &ngrp, &cap, &ncap) && ngrp == 1 && ncap == 1,
              "DeriveCapabilitySidsFromName(custom) failed");
        CHECK(*GetSidSubAuthorityCount(cap[0]) == 10 && *GetSidSubAuthority(cap[0], 1) == 1024, "named capability SID mismatch");
        LocalFree(grp[0]); LocalFree(grp); LocalFree(cap[0]); LocalFree(cap);

        /* M7: non-ASCII suffix must NOT collide with legacy ASCII capability internetClient */
        CHECK(pDCS(L"internetClient\x00e9", &grp, &ngrp, &cap, &ncap) && ngrp == 1 && ncap == 1,
              "DeriveCapabilitySidsFromName(non-ASCII) failed");
        CHECK(*GetSidSubAuthorityCount(cap[0]) == 10 && *GetSidSubAuthority(cap[0], 1) == 1024,
              "non-ASCII capability falsely matched legacy internetClient");
        LocalFree(grp[0]); LocalFree(grp); LocalFree(cap[0]); LocalFree(cap);

        CHECK(pSCSL(NULL, 0, 0, NULL), "SetCachedSigningLevel failed");
        CHECK(!pIETS(1) && GetLastError() == ERROR_NOT_SUPPORTED, "IsEnclaveTypeSupported(SGX) should return NOT_SUPPORTED");

        double diag = -1.0;
        HRESULT hr = pGIDS(&diag);
        CHECK(hr == S_OK || hr == (HRESULT)0x80070490, "GetIntegratedDisplaySize unexpected hr=%#lx", (unsigned long)hr);

        MY_IORING_CAPS caps = {0};
        CHECK(pQIRC(&caps) == S_OK && caps.MaxVersion >= 1 && caps.MaxSubmissionQueueSize > 0, "QueryIoRingCapabilities failed");

        WCHAR cname[32] = {0}; DWORD csz = 32;
        /* Win11 26100: DnsHostnameToComputerNameExW uppercases up to 15 chars without truncating at '.'. */
        CHECK(pDHW(L"myhost.example.com", cname, &csz) && csz == 15 && wcscmp(cname, L"MYHOST.EXAMPLE.") == 0,
              "DnsHostnameToComputerNameExW failed");
        char cnameA[32] = {0}; DWORD cszA = 32;
        CHECK(pDHA("box123.local", cnameA, &cszA) && strcmp(cnameA, "BOX123") == 0, "DnsHostnameToComputerNameA failed");

        CHECK(pKBGD() != NULL, "KernelBaseGetGlobalData NULL");
        CHECK(!pQIE3(NULL, NULL), "QuirkIsEnabled3 should be FALSE");
        CHECK(pDPHT((HKEY)(ULONG_PTR)0x1234) != 0, "DisablePredefinedHandleTableInternal should fail on invalid HKEY");
        CHECK(pRPHT(HKEY_CURRENT_CONFIG, NULL) == 0, "RemapPredefinedHandleInternal reset failed");
        CHECK(pBFAC(), "BaseFlushAppcompatCache failed");
        pLAID();
    }

    /* 5. Resources: EnumResourceTypesEx/NamesEx + Begin/Update/EndUpdateResource round-trip */
    {
        typedef BOOL (WINAPI *ertx_w_fn)(HMODULE, ENUMRESTYPEPROCW, LONG_PTR, DWORD, WORD);
        typedef BOOL (WINAPI *ernx_w_fn)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW, LONG_PTR, DWORD, WORD);
        typedef HANDLE (WINAPI *bur_w_fn)(LPCWSTR, BOOL);
        typedef BOOL (WINAPI *ur_w_fn)(HANDLE, LPCWSTR, LPCWSTR, WORD, void *, DWORD);
        typedef BOOL (WINAPI *eur_w_fn)(HANDLE, BOOL);

        ertx_w_fn pERTX = (ertx_w_fn)GetProcAddress(kb, "EnumResourceTypesExW");
        ernx_w_fn pERNX = (ernx_w_fn)GetProcAddress(kb, "EnumResourceNamesExW");
        bur_w_fn pBUR = (bur_w_fn)GetProcAddress(k32, "BeginUpdateResourceW");
        ur_w_fn pUR = (ur_w_fn)GetProcAddress(k32, "UpdateResourceW");
        eur_w_fn pEUR = (eur_w_fn)GetProcAddress(k32, "EndUpdateResourceW");
        CHECK(pERTX && pERNX && pBUR && pUR && pEUR, "resource exports missing");

        WCHAR self_path[MAX_PATH] = {0}, tmp_dir[MAX_PATH] = {0}, copy_path[MAX_PATH] = {0};
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp_dir);
        swprintf(copy_path, MAX_PATH, L"%s\\p3_453_rsrc_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        CHECK(CopyFileW(self_path, copy_path, FALSE), "CopyFileW for resource update failed");

        HANDLE hupd = pBUR(copy_path, TRUE);
        CHECK(hupd != NULL, "BeginUpdateResourceW failed (err=%lu)", (unsigned long)GetLastError());
        const char payload[] = "TITANIA_P3_453_RSRC_PAYLOAD";
        CHECK(pUR(hupd, L"CUSTOM453", MAKEINTRESOURCEW(77), 0x0409, (void *)payload, (DWORD)sizeof(payload)), "UpdateResourceW failed");
        CHECK(pEUR(hupd, FALSE), "EndUpdateResourceW commit failed");

        HMODULE mod = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(mod != NULL, "LoadLibraryExW(DATAFILE) on updated PE failed");
        if (mod) {
            g_enum_count = 0;
            CHECK(pERTX(mod, enum_res_type_w, 0x42, 1 /* RESOURCE_ENUM_LN */, 0) && g_enum_count >= 1, "EnumResourceTypesExW failed");
            g_enum_count = 0;
            CHECK(pERNX(mod, L"CUSTOM453", enum_res_name_w, 0x43, 1, 0x0409) && g_enum_count == 1, "EnumResourceNamesExW failed");
            HRSRC hr = FindResourceExW(mod, L"CUSTOM453", MAKEINTRESOURCEW(77), 0x0409);
            CHECK(hr != NULL, "FindResourceExW failed on newly added resource");
            if (hr) {
                HGLOBAL hg = LoadResource(mod, hr);
                void *ptr = LockResource(hg);
                DWORD sz = SizeofResource(mod, hr);
                CHECK(ptr && sz == sizeof(payload) && memcmp(ptr, payload, sizeof(payload)) == 0, "updated resource payload mismatch");
            }
            FreeLibrary(mod);
        }
        /* C2: corrupt PE with wrapping e_lfanew=0xFFFFFFF0 must be rejected cleanly */
        WCHAR bad_pe[MAX_PATH] = {0};
        swprintf(bad_pe, MAX_PATH, L"%s\\p3_453_badpe_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        {
            HANDLE hbad = CreateFileW(bad_pe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            BYTE raw_bad[64];
            memset(raw_bad, 0, sizeof(raw_bad));
            raw_bad[0] = 'M'; raw_bad[1] = 'Z';
            DWORD wrap_off = 0xFFFFFFF0u;
            memcpy(raw_bad + 60, &wrap_off, 4);
            DWORD bw = 0;
            WriteFile(hbad, raw_bad, sizeof(raw_bad), &bw, NULL);
            CloseHandle(hbad);
            CHECK(pBUR(bad_pe, FALSE) == NULL, "BeginUpdateResourceW should reject wrapping e_lfanew");
            DeleteFileW(bad_pe);
        }

        /* L3: replacing lowercase resource name updates in-place without duplicate */
        {
            HANDLE hupd2 = pBUR(copy_path, FALSE);
            CHECK(hupd2 != NULL, "BeginUpdateResourceW(FALSE) failed");
            const char payload2[] = "UPDATED_PAYLOAD_453";
            CHECK(pUR(hupd2, L"custom453", MAKEINTRESOURCEW(77), 0x0409, (void *)payload2, (DWORD)sizeof(payload2)),
                  "UpdateResourceW lowercase replace failed");
            CHECK(pEUR(hupd2, FALSE), "EndUpdateResourceW replace commit failed");
            HMODULE mod2 = LoadLibraryExW(copy_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
            CHECK(mod2 != NULL, "LoadLibraryExW(DATAFILE) after replace failed");
            if (mod2) {
                g_enum_count = 0;
                CHECK(pERNX(mod2, L"CUSTOM453", enum_res_name_w, 0x43, 1, 0x0409) && g_enum_count == 1,
                      "lowercase UpdateResourceW created duplicate entry (count=%d)", g_enum_count);
                HRSRC hr2 = FindResourceExW(mod2, L"CUSTOM453", MAKEINTRESOURCEW(77), 0x0409);
                CHECK(hr2 != NULL && SizeofResource(mod2, hr2) == sizeof(payload2), "replaced resource size mismatch");
                FreeLibrary(mod2);
            }
        }
        DeleteFileW(copy_path);
    }

    /* 6. NLS / Locale / MUI / Internal_Enum* */
    {
        typedef BOOL (WINAPI *elgl_w_fn)(void *, DWORD, DWORD, LONG_PTR);
        typedef BOOL (WINAPI *escp_w_fn)(void *, DWORD);
        typedef BOOL (WINAPI *euil_w_fn)(void *, DWORD, LONG_PTR);
        typedef const void *(WINAPI *nvl_fn)(DWORD *, ULONG);
        typedef BOOL (WINAPI *gfmi_fn)(DWORD, LPCWSTR, MY_FILEMUIINFO *, DWORD *);
        typedef BOOL (WINAPI *gfmp_fn)(DWORD, LPCWSTR, LPWSTR, ULONG *, LPWSTR, ULONG *, ULONGLONG *);

        elgl_w_fn pELGL = (elgl_w_fn)GetProcAddress(kb, "EnumLanguageGroupLocalesW");
        escp_w_fn pESCP = (escp_w_fn)GetProcAddress(kb, "EnumSystemCodePagesW");
        euil_w_fn pEUIL = (euil_w_fn)GetProcAddress(kb, "EnumUILanguagesW");
        nvl_fn pNVL = (nvl_fn)GetProcAddress(kb, "NlsValidateLocale");
        gfmi_fn pGFMI = (gfmi_fn)GetProcAddress(kb, "GetFileMUIInfo");
        gfmp_fn pGFMP = (gfmp_fn)GetProcAddress(kb, "GetFileMUIPath");
        CHECK(pELGL && pESCP && pEUIL && pNVL && pGFMI && pGFMP, "NLS/MUI exports missing");

        g_enum_count = 0;
        CHECK(pELGL((void *)enum_lgrp_loc_w, 1, 0, 0x1234) && g_enum_count >= 1, "EnumLanguageGroupLocalesW failed");
        g_enum_count = 0;
        CHECK(pESCP((void *)enum_cp_w, 1 /* CP_INSTALLED */) && g_enum_count >= 10, "EnumSystemCodePagesW failed");
        g_enum_count = 0;
        CHECK(pEUIL((void *)enum_ui_w, 0x8 /* MUI_LANGUAGE_NAME */, 0x5678) && g_enum_count >= 1, "EnumUILanguagesW failed");

        DWORD lcid = LOCALE_USER_DEFAULT;
        CHECK(pNVL(&lcid, 0) != NULL && lcid != LOCALE_USER_DEFAULT, "NlsValidateLocale failed");

        WCHAR self_path[MAX_PATH] = {0};
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        MY_FILEMUIINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.dwSize = sizeof(mi);
        mi.dwVersion = 1;
        DWORD msz = sizeof(mi);
        CHECK(pGFMI(0, self_path, &mi, &msz) && mi.dwFileType == 1, "GetFileMUIInfo failed");
        /* M7: small buffer reports required size with ERROR_INSUFFICIENT_BUFFER */
        DWORD small_sz = 4;
        CHECK(!pGFMI(0, self_path, &mi, &small_sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small_sz >= sizeof(mi),
              "GetFileMUIInfo small buffer failed (err=%lu sz=%lu)", (unsigned long)GetLastError(), (unsigned long)small_sz);

        ULONGLONG enum_ctx = 0;
        CHECK(!pGFMP(0, self_path, NULL, NULL, NULL, NULL, &enum_ctx) && GetLastError() == ERROR_NO_MORE_FILES, "GetFileMUIPath expected NO_MORE_FILES");
        /* H2: bad pointer probe on GetFileMUIPath */
        CHECK(!pGFMP(0, (LPCWSTR)(uintptr_t)0x1000, NULL, NULL, NULL, NULL, &enum_ctx) && GetLastError() == ERROR_NOACCESS,
              "GetFileMUIPath should reject bad path with ERROR_NOACCESS");
    }

    /* 7. Process / StdHandle / Timers / Strings / RtlIsEcCode */
    {
        typedef DWORD (WINAPI *gpv_fn)(DWORD);
        typedef BOOL (WINAPI *sshe_fn)(DWORD, HANDLE, HANDLE *);
        typedef HANDLE (WINAPI *rwex_fn)(HANDLE, WAITORTIMERCALLBACK, void *, ULONG, ULONG);
        typedef BOOL (WINAPI *spau_fn)(HANDLE, DWORD);
        typedef int (WINAPI *lstrlen_fn)(LPCSTR);
        typedef LPSTR (WINAPI *lstrcpyn_fn)(LPSTR, LPCSTR, int);

        gpv_fn pGPV = (gpv_fn)GetProcAddress(kb, "GetProcessVersion");
        sshe_fn pSSHE = (sshe_fn)GetProcAddress(kb, "SetStdHandleEx");
        rwex_fn pRWEx = (rwex_fn)GetProcAddress(kb, "RegisterWaitForSingleObjectEx");
        spau_fn pSPAU = (spau_fn)GetProcAddress(kb, "SetProcessAffinityUpdateMode");
        lstrlen_fn pLS = (lstrlen_fn)GetProcAddress(kb, "lstrlen");
        lstrcpyn_fn pLCN = (lstrcpyn_fn)GetProcAddress(kb, "lstrcpyn");
        CHECK(pGPV && pSSHE && pRWEx && pSPAU && pLS && pLCN, "process/string exports missing");

        CHECK(pGPV(0) != 0, "GetProcessVersion(0) returned 0");
        CHECK(pSPAU(GetCurrentProcess(), 1), "SetProcessAffinityUpdateMode failed");

        HANDLE orig_out = GetStdHandle(STD_OUTPUT_HANDLE), prev = NULL;
        CHECK(pSSHE(STD_OUTPUT_HANDLE, orig_out, &prev) && prev == orig_out, "SetStdHandleEx failed");

        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        int ctx = 99;
        HANDLE wh = pRWEx(ev, wait_ex_cb, &ctx, 5000, WT_EXECUTEONLYONCE);
        CHECK(wh != NULL, "RegisterWaitForSingleObjectEx failed");
        for (int i = 0; i < 50 && !g_wait_cb_fired; i++) Sleep(10);
        CHECK(g_wait_cb_fired == 1, "RegisterWaitForSingleObjectEx callback did not fire");
        UnregisterWaitEx(wh, INVALID_HANDLE_VALUE);
        CloseHandle(ev);

        char sb[16] = {0};
        pLCN(sb, "hello-world", 6);
        CHECK(strcmp(sb, "hello") == 0 && pLS(sb) == 5, "lstrcpyn/lstrlen failed");

#ifdef _WIN64
        typedef BOOLEAN (WINAPI *ec_fn)(ULONG_PTR);
        ec_fn pEC = (ec_fn)GetProcAddress(k32, "RtlIsEcCode");
        CHECK(pEC != NULL && pEC((ULONG_PTR)main) == 0, "RtlIsEcCode failed on x64");
#endif
    }

    /* 8. DOS Devices, Mount Points, MoveFileWithProgress, 8.3 names, Transacted, Backup, Mailslots */
    {
        typedef BOOL (WINAPI *ddd_w_fn)(DWORD, LPCWSTR, LPCWSTR);
        typedef BOOL (WINAPI *svmp_w_fn)(LPCWSTR, LPCWSTR);
        typedef BOOL (WINAPI *dvmp_w_fn)(LPCWSTR);
        typedef BOOL (WINAPI *mfw_fn)(LPCWSTR, LPCWSTR, void *, void *, DWORD);
        typedef BOOL (WINAPI *dos83_fn)(LPCWSTR, char *, DWORD, BOOL *, BOOL *);
        typedef HANDLE (WINAPI *cm_w_fn)(LPCWSTR, DWORD, DWORD, void *);
        typedef BOOL (WINAPI *gmi_fn)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *smi_fn)(HANDLE, DWORD);
        typedef BOOL (WINAPI *br_fn)(HANDLE, BYTE *, DWORD, DWORD *, BOOL, BOOL, void **);
        typedef BOOL (WINAPI *bs_fn)(HANDLE, DWORD, DWORD, DWORD *, DWORD *, void **);
        typedef BOOL (WINAPI *bw_fn)(HANDLE, BYTE *, DWORD, DWORD *, BOOL, BOOL, void **);

        ddd_w_fn pDDD = (ddd_w_fn)GetProcAddress(kb, "DefineDosDeviceW");
        svmp_w_fn pSVMP = (svmp_w_fn)GetProcAddress(k32, "SetVolumeMountPointW");
        dvmp_w_fn pDVMP = (dvmp_w_fn)GetProcAddress(kb, "DeleteVolumeMountPointW");
        mfw_fn pMFW = (mfw_fn)GetProcAddress(kb, "MoveFileWithProgressW");
        dos83_fn p83 = (dos83_fn)GetProcAddress(k32, "CheckNameLegalDOS8Dot3W");
        cm_w_fn pCM = (cm_w_fn)GetProcAddress(k32, "CreateMailslotW");
        gmi_fn pGMI = (gmi_fn)GetProcAddress(k32, "GetMailslotInfo");
        smi_fn pSMI = (smi_fn)GetProcAddress(k32, "SetMailslotInfo");
        br_fn pBR = (br_fn)GetProcAddress(k32, "BackupRead");
        bs_fn pBS = (bs_fn)GetProcAddress(k32, "BackupSeek");
        bw_fn pBW = (bw_fn)GetProcAddress(k32, "BackupWrite");
        CHECK(pDDD && pSVMP && pDVMP && pMFW && p83 && pCM && pGMI && pSMI && pBR && pBS && pBW, "volume/file/mailslot/backup exports missing");

        CHECK(pDDD(0, L"TITANIA453DEV", L"C:\\Windows"), "DefineDosDeviceW add failed");
        /* M1: QueryDosDeviceW must see DefineDosDeviceW entries */
        WCHAR qbuf[128] = {0};
        CHECK(QueryDosDeviceW(L"TITANIA453DEV", qbuf, 128) > 0 && _wcsicmp(qbuf, L"\\??\\C:\\Windows") == 0,
              "QueryDosDeviceW did not reflect DefineDosDeviceW");
        /* M2: exact-match non-raw removal must match normalized \??\ target */
        CHECK(pDDD(DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, L"TITANIA453DEV", L"C:\\Windows"),
              "DefineDosDeviceW exact-match non-raw remove failed");
        CHECK(QueryDosDeviceW(L"TITANIA453DEV", qbuf, 128) == 0, "DefineDosDeviceW entry still present after remove");
        /* H2: bad pointer probe on DefineDosDeviceW */
        CHECK(!pDDD(0, (LPCWSTR)(uintptr_t)0x1000, L"C:\\Windows") && GetLastError() == ERROR_NOACCESS,
              "DefineDosDeviceW should reject bad dev_name with ERROR_NOACCESS");
        /* M1: SetVolumeLabelW -> GetVolumeInformationW round-trip */
        {
            typedef BOOL (WINAPI *svl_w_fn)(LPCWSTR, LPCWSTR);
            svl_w_fn pSVL = (svl_w_fn)GetProcAddress(k32, "SetVolumeLabelW");
            WCHAR vname[64] = {0};
            CHECK(pSVL && pSVL(L"C:\\", L"TITANIA453"), "SetVolumeLabelW failed");
            CHECK(GetVolumeInformationW(L"C:\\", vname, 64, NULL, NULL, NULL, NULL, 0) &&
                  wcscmp(vname, L"TITANIA453") == 0, "GetVolumeInformationW did not reflect SetVolumeLabelW");
            pSVL(L"C:\\", L"");
        }
        /* H1: FindVolumeMountPointClose must NOT collide with SCM handle */
        {
            typedef BOOL (WINAPI *fvmpc_fn)(HANDLE);
            fvmpc_fn pFVMPC = (fvmpc_fn)GetProcAddress(k32, "FindVolumeMountPointClose");
            HMODULE adv = LoadLibraryA("advapi32.dll");
            if (pFVMPC && adv) {
                typedef HANDLE (WINAPI *oscm_fn)(LPCSTR, LPCSTR, DWORD);
                typedef BOOL (WINAPI *csh_fn)(HANDLE);
                oscm_fn pOSCM = (oscm_fn)GetProcAddress(adv, "OpenSCManagerA");
                csh_fn pCSH = (csh_fn)GetProcAddress(adv, "CloseServiceHandle");
                if (pOSCM && pCSH) {
                    HANDLE hscm = pOSCM(NULL, NULL, 0x0001 /* SC_MANAGER_CONNECT */);
                    if (hscm) {
                        CHECK(!pFVMPC(hscm) && GetLastError() == ERROR_INVALID_HANDLE,
                              "FindVolumeMountPointClose accepted SCM handle!");
                        CHECK(pCSH(hscm), "CloseServiceHandle failed after FindVolumeMountPointClose check");
                    }
                }
            }
        }

        BOOL spaces = TRUE, legal = FALSE;
        CHECK(p83(L"README.TXT", NULL, 0, &spaces, &legal) && !spaces && legal, "CheckNameLegalDOS8Dot3W legal failed");
        CHECK(p83(L"very long filename.txt", NULL, 0, &spaces, &legal) && spaces && !legal, "CheckNameLegalDOS8Dot3W illegal failed");

        WCHAR tmp[MAX_PATH] = {0}, f1[MAX_PATH] = {0}, f2[MAX_PATH] = {0}, f3[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp);
        swprintf(f1, MAX_PATH, L"%s\\p3_453_a_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
        swprintf(f2, MAX_PATH, L"%s\\p3_453_b_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
        swprintf(f3, MAX_PATH, L"%s\\p3_453_c_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());

        HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD wr = 0;
        WriteFile(hf, "BACKUP-ROUNDTRIP-453!", 21, &wr, NULL);
        CloseHandle(hf);

        /* BackupRead -> BackupWrite round-trip + C3 bogus/crafted context rejection */
        HANDLE hsrc = CreateFileW(f1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        HANDLE hdst = CreateFileW(f3, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        BYTE bbuf[128] = {0}; DWORD bread = 0, bwrit = 0; void *rctx = NULL, *wctx = NULL;
        {
            DWORD fake_ctx[16] = { 0x424B5550u, 0 };
            void *bogus = (void *)(uintptr_t)0x1234;
            CHECK(!pBR(hsrc, bbuf, 16, &bread, FALSE, FALSE, &bogus) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "BackupRead should reject bogus ctx");
            CHECK(!pBR(hsrc, NULL, 0, NULL, TRUE, FALSE, &bogus) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "BackupRead(abort) should reject bogus ctx");
            void *crafted = fake_ctx;
            CHECK(!pBW(hdst, NULL, 0, NULL, TRUE, FALSE, &crafted) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "BackupWrite(abort) should reject crafted magic ctx");
        }
        CHECK(pBR(hsrc, bbuf, sizeof(bbuf), &bread, FALSE, FALSE, &rctx) && bread == 20 + 21, "BackupRead failed (got %lu)", (unsigned long)bread);
        /* Mismatched read ctx passed to BackupWrite must be rejected */
        CHECK(!pBW(hdst, bbuf, bread, &bwrit, FALSE, FALSE, &rctx) && GetLastError() == ERROR_INVALID_PARAMETER,
              "BackupWrite should reject BackupRead context");
        CHECK(pBW(hdst, bbuf, bread, &bwrit, FALSE, FALSE, &wctx) && bwrit == bread, "BackupWrite failed");
        CHECK(pBR(hsrc, NULL, 0, NULL, TRUE, FALSE, &rctx) && rctx == NULL, "BackupRead abort failed");
        CHECK(pBW(hdst, NULL, 0, NULL, TRUE, FALSE, &wctx) && wctx == NULL, "BackupWrite abort failed");
        CloseHandle(hsrc);
        CloseHandle(hdst);

        HANDLE hchk = CreateFileW(f3, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        char chkbuf[32] = {0}; DWORD crd = 0;
        ReadFile(hchk, chkbuf, sizeof(chkbuf), &crd, NULL);
        CloseHandle(hchk);
        CHECK(crd == 21 && memcmp(chkbuf, "BACKUP-ROUNDTRIP-453!", 21) == 0, "BackupRead->BackupWrite data mismatch");

        /* MoveFileWithProgress missing src (M8), cancel, PROGRESS_QUIET (M8), commit */
        {
            WCHAR nofile[MAX_PATH] = {0};
            swprintf(nofile, MAX_PATH, L"%s\\p3_453_noexist_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
            int cont_flag = 0; g_progress_calls = 0;
            CHECK(!pMFW(nofile, f2, (void *)move_progress_cb, &cont_flag, 0) && g_progress_calls == 0,
                  "MoveFileWithProgressW invoked callback for missing src (calls=%d)", g_progress_calls);
        }
        int cancel_flag = 1; g_progress_calls = 0;
        CHECK(!pMFW(f1, f2, (void *)move_progress_cb, &cancel_flag, MOVEFILE_REPLACE_EXISTING) &&
              GetLastError() == ERROR_REQUEST_ABORTED && g_progress_calls == 1, "MoveFileWithProgressW cancel failed");
        int quiet_flag = 3; g_progress_calls = 0;
        CHECK(pMFW(f1, f2, (void *)move_progress_cb, &quiet_flag, MOVEFILE_REPLACE_EXISTING) && g_progress_calls == 1,
              "MoveFileWithProgressW PROGRESS_QUIET should suppress CHUNK_FINISHED (calls=%d)", g_progress_calls);
        cancel_flag = 0; g_progress_calls = 0;
        CHECK(pMFW(f2, f1, (void *)move_progress_cb, &cancel_flag, MOVEFILE_REPLACE_EXISTING) && g_progress_calls == 2,
              "MoveFileWithProgressW commit back failed");
        CHECK(pMFW(f1, f2, (void *)move_progress_cb, &cancel_flag, MOVEFILE_REPLACE_EXISTING),
              "MoveFileWithProgressW commit failed");

        /* Transacted file API with real ktmw32 transaction (M8: reject committed tx & non-KTM 'T' Toolhelp handle) */
        HMODULE ktm = LoadLibraryA("ktmw32.dll");
        if (ktm) {
            typedef HANDLE (WINAPI *ctx_fn)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
            typedef BOOL (WINAPI *cmtx_fn)(HANDLE);
            typedef BOOL (WINAPI *dft_w_fn)(LPCWSTR, HANDLE);
            typedef HANDLE (WINAPI *snap_fn)(DWORD, DWORD);
            ctx_fn pCTx = (ctx_fn)GetProcAddress(ktm, "CreateTransaction");
            cmtx_fn pCommit = (cmtx_fn)GetProcAddress(ktm, "CommitTransaction");
            dft_w_fn pDFTx = (dft_w_fn)GetProcAddress(k32, "DeleteFileTransactedW");
            snap_fn pSnap = (snap_fn)GetProcAddress(k32, "CreateToolhelp32Snapshot");
            CHECK(pCTx && pCommit && pDFTx, "transacted exports missing");
            CHECK(!pDFTx(f2, NULL) && GetLastError() == 6700, "DeleteFileTransactedW should reject NULL tx");
            if (pSnap) {
                HANDLE hsnap = pSnap(0x2 /* TH32CS_SNAPPROCESS */, 0);
                if (hsnap != INVALID_HANDLE_VALUE) {
                    CHECK(!pDFTx(f2, hsnap) && GetLastError() == 6700, "DeleteFileTransactedW accepted Toolhelp snapshot!");
                    CloseHandle(hsnap);
                }
            }
            HANDLE tx = pCTx(NULL, NULL, 0, 0, 0, 0, NULL);
            CHECK(tx != NULL && tx != INVALID_HANDLE_VALUE, "CreateTransaction failed");
            CHECK(pDFTx(f2, tx), "DeleteFileTransactedW with valid tx failed");
            CHECK(pCommit(tx), "CommitTransaction failed");
            CHECK(!pDFTx(f2, tx) && GetLastError() == 6701, "DeleteFileTransactedW should reject committed tx");
            CloseHandle(tx);
        }
        DeleteFileW(f2);
        DeleteFileW(f3);

        /* Mailslot */
        HANDLE ms = pCM(L"\\\\.\\mailslot\\titania_453_ms", 512, 1000, NULL);
        CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotW failed");
        DWORD maxm = 0, nextm = 0, cnt = 99, to = 0;
        CHECK(pGMI(ms, &maxm, &nextm, &cnt, &to) && maxm == 512 && nextm == (DWORD)-1 && cnt == 0 && to == 1000, "GetMailslotInfo failed");
        CHECK(pSMI(ms, 2500), "SetMailslotInfo failed");
        CHECK(pGMI(ms, NULL, NULL, NULL, &to) && to == 2500, "SetMailslotInfo did not update timeout");
        HANDLE mcli = CreateFileW(L"\\\\.\\mailslot\\titania_453_ms", GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(mcli != INVALID_HANDLE_VALUE, "mailslot client open failed");
        CloseHandle(ms);
        DWORD mw = 99;   /* the reader is gone: ERROR_HANDLE_EOF (Windows 10.0.26100) */
        CHECK(!WriteFile(mcli, "x", 1, &mw, NULL) && GetLastError() == ERROR_HANDLE_EOF, "mailslot write after server close: %lu", GetLastError());
        if (mcli != INVALID_HANDLE_VALUE) CloseHandle(mcli);
        SetLastError(0);
        CHECK(pCM(L"", 0, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateMailslotW(\"\") error");
    }

    /* 9. Console aliases, input exe name, PseudoConsole, UMS, WinMM via kernel32, Legacy Thunks, sechost */
    {
        typedef BOOL (WINAPI *aca_w_fn)(LPCWSTR, LPCWSTR, LPCWSTR);
        typedef DWORD (WINAPI *gca_w_fn)(LPCWSTR, LPWSTR, DWORD, LPCWSTR);
        typedef DWORD (WINAPI *gcal_w_fn)(LPCWSTR);
        typedef BOOL (WINAPI *scie_w_fn)(LPCWSTR);
        typedef BOOL (WINAPI *gcie_w_fn)(DWORD, LPWSTR);
        typedef HRESULT (WINAPI *cpc_fn)(DWORD, HANDLE, HANDLE, DWORD, void **);
        typedef HRESULT (WINAPI *rpc_fn)(void *, DWORD);
        typedef void (WINAPI *clpc_fn)(void *);
        typedef BOOL (WINAPI *cucl_fn)(void **);
        typedef BOOL (WINAPI *ducl_fn)(void *);
        typedef BOOL (WINAPI *cutc_fn)(void **);
        typedef BOOL (WINAPI *dutc_fn)(void *);
        typedef BOOL (WINAPI *suti_fn)(void *, DWORD, void *, ULONG);
        typedef BOOL (WINAPI *quti_fn)(void *, DWORD, void *, ULONG, ULONG *);
        typedef BOOL (WINAPI *eum_fn)(MY_UMS_STARTUP_INFO *);
        typedef UINT (WINAPI *tbp_fn)(UINT);
        typedef DWORD (WINAPI *mapls_fn)(void *);
        typedef void *(WINAPI *mapsl_fn)(DWORD);
        typedef void (WINAPI *unmapls_fn)(DWORD);
        typedef BOOL (WINAPI *ducl_items_fn)(void *, DWORD, void **);
        typedef BOOL (WINAPI *sspm_fn)(DWORD);
        typedef void *(WINAPI *screg_fn)(HANDLE, MY_DEV_BROADCAST_HDR *, DWORD);
        typedef BOOL (WINAPI *scunreg_fn)(void *);

        aca_w_fn pACA = (aca_w_fn)GetProcAddress(kb, "AddConsoleAliasW");
        gca_w_fn pGCA = (gca_w_fn)GetProcAddress(kb, "GetConsoleAliasW");
        gcal_w_fn pGCAL = (gcal_w_fn)GetProcAddress(kb, "GetConsoleAliasesLengthW");
        scie_w_fn pSCIE = (scie_w_fn)GetProcAddress(kb, "SetConsoleInputExeNameW");
        gcie_w_fn pGCIE = (gcie_w_fn)GetProcAddress(kb, "GetConsoleInputExeNameW");
        cpc_fn pCPC = (cpc_fn)GetProcAddress(kb, "CreatePseudoConsole");
        rpc_fn pRPC = (rpc_fn)GetProcAddress(kb, "ResizePseudoConsole");
        clpc_fn pCLPC = (clpc_fn)GetProcAddress(kb, "ClosePseudoConsole");
        CHECK(pACA && pGCA && pGCAL && pSCIE && pGCIE && pCPC && pRPC && pCLPC, "console exports missing");

        CHECK(pACA(L"ll", L"dir /w", L"test453.exe"), "AddConsoleAliasW failed");
        WCHAR abuf[64] = {0};
        CHECK(pGCA(L"ll", abuf, sizeof(abuf), L"test453.exe") > 0 && wcscmp(abuf, L"dir /w") == 0, "GetConsoleAliasW mismatch");
        CHECK(pGCAL(L"test453.exe") > 0, "GetConsoleAliasesLengthW 0");
        CHECK(pACA(L"ll", NULL, L"test453.exe"), "AddConsoleAliasW delete failed");
        CHECK(pSCIE(L"p3_453.exe"), "SetConsoleInputExeNameW failed");
        WCHAR exe_out[64] = {0};
        CHECK(pGCIE(64, exe_out) && wcscmp(exe_out, L"p3_453.exe") == 0, "GetConsoleInputExeNameW mismatch");

        HANDLE r1 = NULL, w1 = NULL, r2 = NULL, w2 = NULL;
        CHECK(CreatePipe(&r1, &w1, NULL, 0) && CreatePipe(&r2, &w2, NULL, 0), "CreatePipe for conpty failed");
        void *hpcon = NULL;
        /* M8: CreatePseudoConsole rejects NULL/INVALID_HANDLE_VALUE pipes */
        CHECK(pCPC(80u | (25u << 16), NULL, w2, 0, &hpcon) == (HRESULT)0x80070057, "CreatePseudoConsole should reject NULL input");
        CHECK(pCPC(80u | (25u << 16), r1, INVALID_HANDLE_VALUE, 0, &hpcon) == (HRESULT)0x80070057, "CreatePseudoConsole should reject INVALID output");
        CHECK(pCPC(80u | (25u << 16), r1, w2, 0, &hpcon) == S_OK && hpcon != NULL, "CreatePseudoConsole failed");
        CHECK(pRPC(hpcon, 120u | (40u << 16)) == S_OK, "ResizePseudoConsole failed");
        pCLPC(hpcon);
        CloseHandle(r1); CloseHandle(w1); CloseHandle(r2); CloseHandle(w2);

        /* UMS + C4 crafted pointer rejection + M8 DequeueUmsCompletionListItems timeout=0/nonzero */
        cucl_fn pCUCL = (cucl_fn)k32_fn("CreateUmsCompletionList");
        ducl_fn pDUCL = (ducl_fn)k32_fn("DeleteUmsCompletionList");
        ducl_items_fn pDeq = (ducl_items_fn)k32_fn("DequeueUmsCompletionListItems");
        cutc_fn pCUTC = (cutc_fn)k32_fn("CreateUmsThreadContext");
        dutc_fn pDUTC = (dutc_fn)k32_fn("DeleteUmsThreadContext");
        suti_fn pSUTI = (suti_fn)k32_fn("SetUmsThreadInformation");
        quti_fn pQUTI = (quti_fn)k32_fn("QueryUmsThreadInformation");
        eum_fn pEUM = (eum_fn)k32_fn("EnterUmsSchedulingMode");
        CHECK(pCUCL && pDUCL && pDeq && pCUTC && pDUTC && pSUTI && pQUTI && pEUM, "UMS exports missing");
        {
            DWORD fake_ums[16] = { 0x554D534Cu, 0 };
            CHECK(!pDUCL(fake_ums) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteUmsCompletionList should reject crafted ptr");
            fake_ums[0] = 0x554D5343u;
            CHECK(!pDUTC(fake_ums) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteUmsThreadContext should reject crafted ptr");
        }
        void *ulist = NULL, *uctx = NULL;
        CHECK(pCUCL(&ulist) && pCUTC(&uctx), "CreateUms failed");
        void *deq_item = (void *)(uintptr_t)1;
        CHECK(pDeq(ulist, 0, &deq_item) && deq_item == NULL, "DequeueUmsCompletionListItems(0) should return TRUE + NULL");
        CHECK(!pDeq(ulist, 1, &deq_item) && GetLastError() == 1460 /* ERROR_TIMEOUT */,
              "DequeueUmsCompletionListItems(1) should return FALSE + ERROR_TIMEOUT");
        void *tag = (void *)(uintptr_t)0xCAFEu, *got_tag = NULL; ULONG rlen = 0;
        CHECK(pSUTI(uctx, 1, &tag, sizeof(tag)) && pQUTI(uctx, 1, &got_tag, sizeof(got_tag), &rlen) && got_tag == tag, "UMS user context roundtrip failed");
        int sched_p = 77;
        MY_UMS_STARTUP_INFO usi = { 0x0100, ulist, ums_sched_proc, &sched_p };
        CHECK(pEUM(&usi) && g_ums_sched_ran == 1, "EnterUmsSchedulingMode failed");
        CHECK(pDUTC(uctx) && pDUCL(ulist), "DeleteUms failed");
        CHECK(!pDUTC(uctx) && !pDUCL(ulist), "double DeleteUms should fail cleanly");

        /* M6: SetSearchPathMode permanent bit preservation */
        sspm_fn pSSPM = (sspm_fn)GetProcAddress(k32, "SetSearchPathMode");
        CHECK(pSSPM != NULL, "SetSearchPathMode missing");
        CHECK(pSSPM(0x8001u /* ENABLE | PERMANENT */), "SetSearchPathMode(ENABLE|PERMANENT) failed");
        CHECK(!pSSPM(0x1u /* ENABLE without PERMANENT */) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetSearchPathMode allowed ENABLE without PERMANENT after PERMANENT!");
        CHECK(pSSPM(0x8001u /* ENABLE | PERMANENT re-apply */), "SetSearchPathMode(ENABLE|PERMANENT) re-apply failed");
        CHECK(!pSSPM(0x10000u /* DISABLE */) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetSearchPathMode allowed DISABLE after PERMANENT!");

        /* M8: GetThreadSelectorEntry TEB base */
        {
            typedef BOOL (WINAPI *gtse_fn)(HANDLE, DWORD, LDT_ENTRY *);
            gtse_fn pGTSE = (gtse_fn)GetProcAddress(k32, "GetThreadSelectorEntry");
            LDT_ENTRY ldt;
            memset(&ldt, 0, sizeof(ldt));
#ifdef _WIN64   /* x86 only (Windows x64: ERROR_NOT_SUPPORTED) */
            SetLastError(0xdead);
            CHECK(pGTSE && !pGTSE(GetCurrentThread(), 0x3B, &ldt) && GetLastError() == ERROR_NOT_SUPPORTED, "GetThreadSelectorEntry on x64 should be ERROR_NOT_SUPPORTED");
#else
            CHECK(pGTSE && pGTSE(GetCurrentThread(), 0x3B, &ldt), "GetThreadSelectorEntry(0x3B) failed");
            DWORD teb_base = (DWORD)ldt.BaseLow | ((DWORD)ldt.HighWord.Bytes.BaseMid << 16) |
                             ((DWORD)ldt.HighWord.Bytes.BaseHi << 24);
            CHECK(teb_base != 0, "GetThreadSelectorEntry(0x3B) returned 0 TEB base");
#endif
        }

        /* WinMM via kernel32 */
        tbp_fn pTBP = (tbp_fn)GetProcAddress(k32, "timeBeginPeriod");
        tbp_fn pTEP = (tbp_fn)GetProcAddress(k32, "timeEndPeriod");
        CHECK(pTBP && pTEP && pTBP(1) == 0 && pTEP(1) == 0, "kernel32 timeBeginPeriod/timeEndPeriod failed");

        /* Legacy MapLS/MapSL/UnMapLS */
        mapls_fn pMLS = (mapls_fn)k32_fn("MapLS");
        mapsl_fn pMSL = (mapsl_fn)k32_fn("MapSL");
        unmapls_fn pUMLS = (unmapls_fn)k32_fn("UnMapLS");
        CHECK(pMLS && pMSL && pUMLS, "MapLS/MapSL/UnMapLS missing");
        int dummy = 42;
        DWORD sel = pMLS(&dummy);
        CHECK(sel != 0 && pMSL(sel) == &dummy, "MapLS/MapSL roundtrip failed");
        pUMLS(sel);
        CHECK(pMSL(sel) == NULL, "UnMapLS did not remove mapping");

        /* sechost I_ScRegisterDeviceNotification / Unregister + forwarded exports (M8 flags validation) */
        screg_fn pScReg = (screg_fn)GetProcAddress(sh, "I_ScRegisterDeviceNotification");
        scunreg_fn pScUnreg = (scunreg_fn)GetProcAddress(sh, "I_ScUnregisterDeviceNotification");
        CHECK(pScReg && pScUnreg, "sechost I_Sc*DeviceNotification exports missing");
        MY_DEV_BROADCAST_HDR hdr = { sizeof(hdr), 5, 0 };
        CHECK(pScReg(NULL, &hdr, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "I_ScRegisterDeviceNotification should reject NULL recipient");
        CHECK(pScReg((HANDLE)(uintptr_t)0x100, &hdr, 0xFF) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "I_ScRegisterDeviceNotification should reject invalid flags");
        void *dn = pScReg((HANDLE)(uintptr_t)0x100, &hdr, 1 /* DEVICE_NOTIFY_SERVICE_HANDLE */);
        CHECK(dn != NULL, "I_ScRegisterDeviceNotification failed");
        CHECK(pScUnreg(dn), "I_ScUnregisterDeviceNotification failed");
        CHECK(!pScUnreg(dn), "double I_ScUnregisterDeviceNotification should fail");
        CHECK(GetProcAddress(sh, "AuditQuerySystemPolicy") != NULL &&
              GetProcAddress(sh, "CredMarshalCredentialW") != NULL &&
              GetProcAddress(sh, "LsaLookupNames2") != NULL &&
              GetProcAddress(sh, "EnumDependentServicesW") != NULL,
              "sechost forwarded advapi32 exports missing");
    }

    if (g_fails) {
        fprintf(stderr, "P3_KERNEL_453 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("P3_KERNEL_453 OK\n");
    return 0;
}
