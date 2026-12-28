/*
 * Topic 542: kernelbase.dll Wave KB-1 (48 KB-1 exports + 5 Win10/11 API-set
 * exports -> 53 total) + api-ms-win-core-processthreads-l1-1-4 regression test.
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "raises.h"
#include "k32_names.h"

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (err=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
} T_CFG_TARGET;

typedef struct {
    ULONG_PTR TargetAddress;
    ULONG_PTR Flags;
} T_EH_TARGET;

typedef struct {
    ULONG_PTR BaseAddress;
    SIZE_T    Size;
    DWORD     Flags;
} T_CET_RANGE;

typedef struct {
    DWORD64 CycleTime;
} T_CPU_CYCLE;

typedef struct {
    DWORD64 Version;
    LPWSTR  Name;
} T_FQBN;

typedef struct {
    PVOID pValue;
    DWORD ValueLength;
} T_OCTET;

typedef struct {
    LPWSTR Name;
    WORD   ValueType;
    WORD   Reserved;
    DWORD  Flags;
    DWORD  ValueCount;
    union {
        LONG64  *pInt64;
        DWORD64 *pUint64;
        LPWSTR  *ppString;
        T_FQBN  *pFqbn;
        T_OCTET *pOctetString;
    } Values;
} T_CLAIM_V1;

typedef struct {
    WORD       Version;
    WORD       Reserved;
    DWORD      AttributeCount;
    T_CLAIM_V1 *pAttributeV1;
} T_CLAIM_INFO;

static void WINAPI dummy_badmem_cb(void) {}
static void WINAPI dummy_edp_cb(void *ctx) { (void)ctx; }

static DWORD WINAPI sleeper_thread(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    WaitForSingleObject(ev, 10000);
    return 0;
}

static void *get_kb(const char *name)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    return (void *)GetProcAddress(kb, name);
}

static void test_resolution_and_hygiene(void)
{
    printf("1. Export resolution, kernelbase_only hygiene & API-set l1-1-4\n");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb != NULL && k32 != NULL, "base modules missing");

    /* The 28 kernelbase-only exports in this wave (must exist on kernelbase, NOT kernel32) */
    static const char *const kb_only_names[] = {
        "CheckGroupPolicyEnabled",
        "DecodeRemotePointer",
        "DelayLoadFailureHookLookup",
        "EncodeRemotePointer",
        "GetIsEdpEnabled",
        "GetOsManufacturingMode",
        "GetOsSafeBootMode",
        "GetProcAddressForCaller",
        "GuardCheckLongJumpTarget",
        "IsDeveloperModeEnabled",
        "IsDeveloperModePolicyApplied",
        "IsSideloadingEnabled",
        "IsSideloadingPolicyApplied",
        "LoadEnclaveImageA",
        "LoadEnclaveImageW",
        "QueryOptionalDelayLoadedAPI",
        "RsopLoggingEnabledInternal",
        "SetIsDeveloperModeEnabled",
        "SetIsSideloadingEnabled",
        "SetProcessValidCallTargets",
        "SetProcessValidCallTargetsForMappedView",
        "SharedLocalIsEnabled",
        "SubscribeEdpEnabledStateChange",
        "TerminateProcessOnMemoryExhaustion",
        "UnsubscribeEdpEnabledStateChange",
        "WTSGetServiceSessionId",
        "WTSIsServerContainer",
        "Wow64SetThreadDefaultGuestMachine",
    };
    for (size_t i = 0; i < sizeof(kb_only_names) / sizeof(kb_only_names[0]); i++) {
        void *pkb  = (void *)GetProcAddress(kb,  kb_only_names[i]);
        void *pk32 = (void *)GetProcAddress(k32, kb_only_names[i]);
        CHECK(pkb != NULL, "kernelbase!%s missing", kb_only_names[i]);
        CHECK(pk32 == NULL, "kernel32!%s leaked (must be kernelbase-only)", kb_only_names[i]);
    }

    /* All 25 shared kernelbase + kernel32 exports in this wave (the first 15: recorded, q1440_exports_x64/x86.tsv) */
    static const char *const shared_names[] = {
        "AddResourceAttributeAce",
        "AddScopedPolicyIDAce",
        "CeipIsOptedIn",
        "CheckAllowDecryptedRemoteDestinationPolicy",
        "CheckTokenCapability",
        "CreateEnclave",
        "GetCachedSigningLevel",
        "GetMemoryErrorHandlingCapabilities",
        "InitializeEnclave",
        "InstallELAMCertificateInfo",
        "LoadEnclaveData",
        "RegisterBadMemoryNotification",
        "ResolveDelayLoadsFromDll",
        "SetComputerNameEx2W",
        "UnregisterBadMemoryNotification",
        "GetProcessorSystemCycleTime",
        "IsProcessCritical",
        "QueryProcessAffinityUpdateMode",
        "QueryProtectedPolicy",
        "SetFileIoOverlappedRange",
        "SetProtectedPolicy",
        "Wow64SuspendThread",
        "__misaligned_access",
        "SetProcessDynamicEHContinuationTargets",
        "SetProcessDynamicEnforcedCetCompatibleRanges",
    };
    for (size_t i = 0; i < sizeof(shared_names) / sizeof(shared_names[0]); i++) {
        void *pkb  = (void *)GetProcAddress(kb,  shared_names[i]);
        void *pk32 = (void *)GetProcAddress(k32, shared_names[i]);
        CHECK(pkb != NULL, "kernelbase!%s missing", shared_names[i]);
        CHECK((pk32 != NULL) == k32_recorded(shared_names[i]), "kernel32!%s is %p (shared export)", shared_names[i], pk32);
    }

    /* API-set verification: processthreads-l1-1-4 (all l1-1-2..4 exports), enclave-l1-1-1, memory-l1-1-7 */
    HMODULE pt4 = LoadLibraryExW(L"api-ms-win-core-processthreads-l1-1-4.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(pt4 != NULL, "api-ms-win-core-processthreads-l1-1-4 failed to load");
    if (pt4) {
        CHECK(GetProcAddress(pt4, "IsProcessCritical") != NULL, "l1-1-4 IsProcessCritical missing");
        CHECK(GetProcAddress(pt4, "QueryProtectedPolicy") != NULL, "l1-1-4 QueryProtectedPolicy missing");
        CHECK(GetProcAddress(pt4, "SetProtectedPolicy") != NULL, "l1-1-4 SetProtectedPolicy missing");
        CHECK(GetProcAddress(pt4, "SetProcessDynamicEHContinuationTargets") != NULL, "l1-1-4 EH missing");
        CHECK(GetProcAddress(pt4, "SetProcessDynamicEnforcedCetCompatibleRanges") != NULL, "l1-1-4 CET missing");
        FreeLibrary(pt4);
    }
    HMODULE enc1 = LoadLibraryExW(L"api-ms-win-core-enclave-l1-1-1.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(enc1 != NULL, "api-ms-win-core-enclave-l1-1-1 failed to load");
    if (enc1) {
        CHECK(GetProcAddress(enc1, "CreateEnclave") != NULL, "enclave CreateEnclave missing");
        CHECK(GetProcAddress(enc1, "LoadEnclaveData") != NULL, "enclave LoadEnclaveData missing");
        CHECK(GetProcAddress(enc1, "InitializeEnclave") != NULL, "enclave InitializeEnclave missing");
        CHECK(GetProcAddress(enc1, "LoadEnclaveImageA") != NULL, "enclave LoadEnclaveImageA missing");
        CHECK(GetProcAddress(enc1, "LoadEnclaveImageW") != NULL, "enclave LoadEnclaveImageW missing");
        FreeLibrary(enc1);
    }
    HMODULE mem7 = LoadLibraryExW(L"api-ms-win-core-memory-l1-1-7.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(mem7 != NULL, "api-ms-win-core-memory-l1-1-7 failed to load");
    if (mem7) {
        CHECK(GetProcAddress(mem7, "SetProcessValidCallTargets") != NULL, "mem7 SetProcessValidCallTargets missing");
        CHECK(GetProcAddress(mem7, "SetProcessValidCallTargetsForMappedView") != NULL, "mem7 MappedView missing");
        FreeLibrary(mem7);
    }
}

static void test_enclave_apis(const WCHAR *self_wpath, const char *self_apath, const WCHAR *nonpe_wpath, const char *nonpe_apath)
{
    printf("2. Enclave APIs (5)\n");
    typedef void *(WINAPI *ce_t)(HANDLE, void *, SIZE_T, SIZE_T, DWORD, const void *, DWORD, DWORD *);
    typedef BOOL  (WINAPI *led_t)(HANDLE, void *, const void *, SIZE_T, DWORD, const void *, DWORD, SIZE_T *, DWORD *);
    typedef BOOL  (WINAPI *ie_t)(HANDLE, void *, const void *, DWORD, DWORD *);
    typedef BOOL  (WINAPI *leiw_t)(void *, const WCHAR *);
    typedef BOOL  (WINAPI *leia_t)(void *, const char *);

    ce_t   pCreate = (ce_t)get_kb("CreateEnclave");
    led_t  pLoadD  = (led_t)get_kb("LoadEnclaveData");
    ie_t   pInit   = (ie_t)get_kb("InitializeEnclave");
    leiw_t pImgW   = (leiw_t)get_kb("LoadEnclaveImageW");
    leia_t pImgA   = (leia_t)get_kb("LoadEnclaveImageA");

    BYTE info[64] = {0};
    DWORD eerr = 0xDEADBEEFu;
    SetLastError(0);
    CHECK(pCreate(GetCurrentProcess(), NULL, 0x10000, 0x10000, 0x999u, info, sizeof(info), &eerr) == NULL &&
          GetLastError() == ERROR_NOT_SUPPORTED && eerr == 0, "CreateEnclave bad type");
    eerr = 0xDEADBEEFu;
    CHECK(pCreate(GetCurrentProcess(), NULL, 0x10000, 0x10000, 0x10u /* VBS */, info, sizeof(info), &eerr) == NULL &&
          GetLastError() == ERROR_NOT_SUPPORTED && eerr == 0, "CreateEnclave VBS not supported");
    CHECK(pCreate(GetCurrentProcess(), NULL, 0x10000, 0x10000, 0x10u, info, sizeof(info), (DWORD *)(uintptr_t)0x1234) == NULL &&
          GetLastError() == ERROR_NOACCESS, "CreateEnclave bad err ptr");

    SIZE_T written = 99;
    eerr = 77;
    CHECK(!pLoadD(GetCurrentProcess(), NULL, info, sizeof(info), PAGE_READWRITE, info, 16, &written, &eerr) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LoadEnclaveData NULL base");
    CHECK(!pLoadD(GetCurrentProcess(), (void *)(uintptr_t)0x10000, info, sizeof(info), PAGE_READWRITE, info, 16, &written, &eerr) &&
          GetLastError() == ERROR_NOT_SUPPORTED && written == 0 && eerr == 0, "LoadEnclaveData not supported");

    eerr = 55;
    CHECK(!pInit(GetCurrentProcess(), NULL, info, 16, &eerr) && GetLastError() == ERROR_INVALID_PARAMETER, "InitEnclave NULL base");
    CHECK(!pInit(GetCurrentProcess(), (void *)(uintptr_t)0x10000, info, 16, &eerr) &&
          GetLastError() == ERROR_NOT_SUPPORTED && eerr == 0, "InitEnclave not supported");

    /* LoadEnclaveImageW & LoadEnclaveImageA: validation, missing file, non-PE, real PE */
    CHECK(!pImgW(NULL, self_wpath) && GetLastError() == ERROR_INVALID_PARAMETER, "LoadEnclaveImageW NULL base");
    CHECK(!pImgW((void *)(uintptr_t)0x10000, (const WCHAR *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "LoadEnclaveImageW bad ptr");
    CHECK(!pImgW((void *)(uintptr_t)0x10000, L"C:\\no_such_enclave_image_542.dll") &&
          (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND), "LoadEnclaveImageW missing");
    CHECK(!pImgW((void *)(uintptr_t)0x10000, nonpe_wpath) && GetLastError() == ERROR_BAD_EXE_FORMAT, "LoadEnclaveImageW non-PE");
    CHECK(!pImgW((void *)(uintptr_t)0x10000, self_wpath) && GetLastError() == ERROR_NOT_SUPPORTED, "LoadEnclaveImageW valid PE");

    CHECK(!pImgA(NULL, self_apath) && GetLastError() == ERROR_INVALID_PARAMETER, "LoadEnclaveImageA NULL base");
    CHECK(!pImgA((void *)(uintptr_t)0x10000, (const char *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "LoadEnclaveImageA bad ptr");
    CHECK(!pImgA((void *)(uintptr_t)0x10000, nonpe_apath) && GetLastError() == ERROR_BAD_EXE_FORMAT, "LoadEnclaveImageA non-PE");
    CHECK(!pImgA((void *)(uintptr_t)0x10000, self_apath) && GetLastError() == ERROR_NOT_SUPPORTED, "LoadEnclaveImageA valid PE");
}

static void test_cfg_cet_signing(const WCHAR *self_wpath)
{
    printf("3. CFG / CET / LongJump / GetCachedSigningLevel (6)\n");
    typedef BOOL (WINAPI *spvct_t)(HANDLE, void *, SIZE_T, ULONG, T_CFG_TARGET *);
    typedef BOOL (WINAPI *spvctm_t)(HANDLE, void *, SIZE_T, ULONG, T_CFG_TARGET *, HANDLE, ULONG64);
    typedef BOOL (WINAPI *sdeh_t)(HANDLE, USHORT, T_EH_TARGET *);
    typedef BOOL (WINAPI *scet_t)(HANDLE, USHORT, T_CET_RANGE *);
    typedef BOOL (WINAPI *gclj_t)(void *, DWORD);
    typedef BOOL (WINAPI *gcsl_t)(HANDLE, ULONG *, ULONG *, BYTE *, ULONG *, ULONG *);

    spvct_t  pCFG    = (spvct_t)get_kb("SetProcessValidCallTargets");
    spvctm_t pCFGM   = (spvctm_t)get_kb("SetProcessValidCallTargetsForMappedView");
    sdeh_t   pEH     = (sdeh_t)get_kb("SetProcessDynamicEHContinuationTargets");
    scet_t   pCET    = (scet_t)get_kb("SetProcessDynamicEnforcedCetCompatibleRanges");
    gclj_t   pLongJ  = (gclj_t)get_kb("GuardCheckLongJumpTarget");
    gcsl_t   pSign   = (gcsl_t)get_kb("GetCachedSigningLevel");

    void *mem = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc failed");
    if (mem) {
        T_CFG_TARGET tgts[2] = { { 0x100, 0x1 /* VALID */ }, { 0x2000, 0x1 } };
        CHECK(pCFG(GetCurrentProcess(), mem, 0x10000, 2, tgts), "SetProcessValidCallTargets ok");
        CHECK((tgts[0].Flags & 0x2) && (tgts[1].Flags & 0x2), "CFG_CALL_TARGET_PROCESSED set");

        T_CFG_TARGET bad_off = { 0x20000, 0x1 };
        CHECK(!pCFG(GetCurrentProcess(), mem, 0x10000, 1, &bad_off) && GetLastError() == ERROR_INVALID_PARAMETER, "CFG out-of-range offset");
        T_CFG_TARGET bad_flg = { 0x100, 0x8000u };
        CHECK(!pCFG(GetCurrentProcess(), mem, 0x10000, 1, &bad_flg) && GetLastError() == ERROR_INVALID_PARAMETER, "CFG bad flags");
        CHECK(!pCFG(GetCurrentProcess(), mem, 0x10000, 1, (T_CFG_TARGET *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "CFG bad ptr");
        CHECK(!pCFG((HANDLE)(uintptr_t)0xDEAD, mem, 0x10000, 1, tgts) && GetLastError() == ERROR_INVALID_HANDLE, "CFG bad handle");
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* Mapped view CFG + 64-bit arg i386 stack check */
    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    CHECK(hMap != NULL, "CreateFileMappingW");
    if (hMap) {
        void *view = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 0x10000);
        CHECK(view != NULL, "MapViewOfFile");
        if (view) {
            T_CFG_TARGET mt = { 0x40, 0x1 };
            CHECK(pCFGM(GetCurrentProcess(), view, 0x10000, 1, &mt, hMap, 0x100000000ULL), "MappedView 64-bit offset ok");
            CHECK((mt.Flags & 0x2) != 0, "MappedView PROCESSED set");
            CHECK(!pCFGM(GetCurrentProcess(), view, 0x10000, 1, &mt, hMap, 1ULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "MappedView unaligned offset");
            CHECK(!pCFGM(GetCurrentProcess(), view, 0x10000, 1, &mt, NULL, 0ULL) &&
                  GetLastError() == ERROR_INVALID_HANDLE, "MappedView NULL section");
            UnmapViewOfFile(view);
        }
        CloseHandle(hMap);
    }

    /* Dynamic EH continuation targets */
    T_EH_TARGET eh[2] = { { (ULONG_PTR)(void *)&test_cfg_cet_signing, 0x1 /* ADD */ }, { (ULONG_PTR)(void *)&dummy_badmem_cb, 0x1 } };
    CHECK(pEH(GetCurrentProcess(), 2, eh), "SetProcessDynamicEHContinuationTargets add");
    CHECK((eh[0].Flags & 0x2) && (eh[1].Flags & 0x2), "EH PROCESSED set");
    eh[0].Flags = 0; /* remove */
    CHECK(pEH(GetCurrentProcess(), 1, eh) && (eh[0].Flags & 0x2), "EH remove");
    T_EH_TARGET eh_bad = { 0, 0x1 };
    CHECK(!pEH(GetCurrentProcess(), 1, &eh_bad) && GetLastError() == ERROR_INVALID_PARAMETER, "EH zero addr");
    CHECK(!pEH(GetCurrentProcess(), 1, (T_EH_TARGET *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "EH bad ptr");

    /* Dynamic Enforced CET compatible ranges */
    T_CET_RANGE cr = { (ULONG_PTR)(void *)&test_cfg_cet_signing, 0x1000, 0x1 /* ADD */ };
    CHECK(pCET(GetCurrentProcess(), 1, &cr) && (cr.Flags & 0x2), "CET add");
    cr.Flags = 0;
    CHECK(pCET(GetCurrentProcess(), 1, &cr) && (cr.Flags & 0x2), "CET remove");
    T_CET_RANGE cr_bad = { (ULONG_PTR)(void *)&test_cfg_cet_signing, 0, 0x1 };
    CHECK(!pCET(GetCurrentProcess(), 1, &cr_bad) && GetLastError() == ERROR_INVALID_PARAMETER, "CET zero size");
    CHECK(!pCET(GetCurrentProcess(), 1, (T_CET_RANGE *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "CET bad ptr");

    /* GuardCheckLongJumpTarget */
    CHECK(pLongJ((void *)&test_cfg_cet_signing, 0), "GuardCheckLongJumpTarget valid code");
    CHECK(pLongJ((void *)&test_cfg_cet_signing, 1), "GuardCheckLongJumpTarget non-fatal");
    CHECK(!pLongJ(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "GuardCheckLongJumpTarget NULL");
    CHECK(!pLongJ((void *)&test_cfg_cet_signing, 0xFF) && GetLastError() == ERROR_INVALID_PARAMETER, "GuardCheckLongJumpTarget bad flags");
    CHECK(!pLongJ((void *)(uintptr_t)0x1234, 1) && GetLastError() == ERROR_INVALID_ADDRESS, "GuardCheckLongJumpTarget unmapped");

    /* GetCachedSigningLevel */
    HANDLE hf = CreateFileW(self_wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self for signing level");
    if (hf != INVALID_HANDLE_VALUE) {
        ULONG fl = 0x55, sl = 0x66, tsz = 0, talg = 0;
        CHECK(!pSign(hf, &fl, &sl, NULL, &tsz, &talg) && GetLastError() == ERROR_NOT_FOUND, "GetCachedSigningLevel valid file -> NOT_FOUND");
        CHECK(!pSign(hf, NULL, &sl, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCachedSigningLevel NULL flags");
        CHECK(!pSign(hf, (ULONG *)(uintptr_t)0x1234, &sl, NULL, NULL, NULL) && GetLastError() == ERROR_NOACCESS, "GetCachedSigningLevel bad ptr");
        CHECK(!pSign((HANDLE)(uintptr_t)0xDEAD, &fl, &sl, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "GetCachedSigningLevel bad handle");
        CloseHandle(hf);
    }
}

static void test_ace_tokencap_elam(const WCHAR *self_wpath, const WCHAR *nonpe_wpath)
{
    printf("4. ACE / TokenCapability / ELAM (4)\n");
    typedef BOOL (WINAPI *aspi_t)(PACL, DWORD, DWORD, DWORD, PSID);
    typedef BOOL (WINAPI *araa_t)(PACL, DWORD, DWORD, DWORD, PSID, const T_CLAIM_INFO *, PDWORD);
    typedef BOOL (WINAPI *ctc_t)(HANDLE, PSID, PBOOL);
    typedef BOOL (WINAPI *elam_t)(HANDLE);

    aspi_t pScoped = (aspi_t)get_kb("AddScopedPolicyIDAce");
    araa_t pResAce = (araa_t)get_kb("AddResourceAttributeAce");
    ctc_t  pCap    = (ctc_t)get_kb("CheckTokenCapability");
    elam_t pElam   = (elam_t)get_kb("InstallELAMCertificateInfo");

    /* Everyone SID (S-1-1-0) */
    BYTE wd_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    /* Capability SID (S-1-15-3-1) */
    BYTE cap_sid[16] = { 1, 2, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 1, 0, 0, 0 };

    /* Scoped Policy ID SID (S-1-17-1) */
    BYTE scoped_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 17, 1, 0, 0, 0 };

    /* AddScopedPolicyIDAce */
    BYTE acl_buf[512];
    PACL acl = (PACL)acl_buf;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
    CHECK(pScoped(acl, ACL_REVISION, 0, 0, scoped_sid), "AddScopedPolicyIDAce ok");
    ACE_HEADER *ace = NULL;
    CHECK(GetAce(acl, 0, (void **)&ace) && ace != NULL && ace->AceType == 0x13 && ace->AceSize == 20, "ScopedPolicyID ACE header");
    CHECK(!pScoped(acl, 99, 0, 0, scoped_sid) && GetLastError() == 1306 /* ERROR_REVISION_MISMATCH */, "ScopedPolicyID bad rev");
    CHECK(!pScoped(acl, ACL_REVISION, 0x80, 0, scoped_sid) && GetLastError() == ERROR_INVALID_PARAMETER, "ScopedPolicyID bad flags");
    BYTE tiny_acl[16];
    CHECK(InitializeAcl((PACL)tiny_acl, sizeof(tiny_acl), ACL_REVISION), "tiny acl");
    CHECK(!pScoped((PACL)tiny_acl, ACL_REVISION, 0, 0, scoped_sid) && GetLastError() == 1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */, "ScopedPolicyID tiny");

    /* AddResourceAttributeAce (STRING + UINT64 + size-query) */
    WCHAR cname[] = L"AppAttr";
    WCHAR sval[]  = L"Confidential";
    LPWSTR sarr[1] = { sval };
    T_CLAIM_V1 cv1;
    memset(&cv1, 0, sizeof(cv1));
    cv1.Name = cname;
    cv1.ValueType = 3; /* STRING */
    cv1.Flags = 0x1;   /* NON_INHERITABLE */
    cv1.ValueCount = 1;
    cv1.Values.ppString = sarr;
    T_CLAIM_INFO ci = { 1, 0, 1, &cv1 };

    /* M1 two-call exact-size regression: probe 8-byte ACL -> allocate exact rlen -> succeeds */
    BYTE min_acl[8];
    CHECK(InitializeAcl((PACL)min_acl, sizeof(min_acl), ACL_REVISION), "min acl");
    DWORD rlen = 0;
    CHECK(!pResAce((PACL)min_acl, ACL_REVISION, 0, 0, wd_sid, &ci, &rlen) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && rlen >= 48, "AddResourceAttributeAce size query rlen=%lu", (unsigned long)rlen);
    BYTE *exact_acl_buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, rlen);
    CHECK(exact_acl_buf != NULL, "HeapAlloc exact_acl_buf");
    if (exact_acl_buf) {
        DWORD rlen_exact = 0;
        CHECK(InitializeAcl((PACL)exact_acl_buf, rlen, ACL_REVISION), "InitializeAcl exact");
        CHECK(pResAce((PACL)exact_acl_buf, ACL_REVISION, 0, 0, wd_sid, &ci, &rlen_exact) && rlen_exact == rlen,
              "M1 two-call AddResourceAttributeAce exact rlen=%lu got=%lu", (unsigned long)rlen, (unsigned long)rlen_exact);
        ace = NULL;
        CHECK(GetAce((PACL)exact_acl_buf, 0, (void **)&ace) && ace != NULL && ace->AceType == 0x12 && ace->AceSize == (WORD)(rlen - 8),
              "M1 exact ACE size=%u want=%lu", ace ? ace->AceSize : 0, (unsigned long)(rlen - 8));
        HeapFree(GetProcessHeap(), 0, exact_acl_buf);
    }

    /* M2: unaligned AclSize rejected with ERROR_INVALID_ACL */
    BYTE unaligned_acl[32];
    memset(unaligned_acl, 0, sizeof(unaligned_acl));
    unaligned_acl[0] = ACL_REVISION;
    *(WORD *)(unaligned_acl + 2) = 22; /* not 4-byte aligned */
    CHECK(!pScoped((PACL)unaligned_acl, ACL_REVISION, 0, 0, scoped_sid) && GetLastError() == 1336 /* ERROR_INVALID_ACL */,
          "M2 unaligned AclSize rejected");

    DWORD rlen2 = 0;
    CHECK(pResAce(acl, ACL_REVISION, 0, 0, wd_sid, &ci, &rlen2) && rlen2 == (DWORD)(8 + 20 + (rlen - 8)), "AddResourceAttributeAce STRING ok");
    ace = NULL;
    CHECK(GetAce(acl, 1, (void **)&ace) && ace != NULL && ace->AceType == 0x12 && ace->AceSize == (WORD)(rlen - 8), "ResourceAttribute ACE header");

    /* Minor #10: FQBN relative format { DWORD64 Version; DWORD NameOffset; } */
    WCHAR fqbn_name[] = L"O=CONTOSO";
    T_FQBN fqbn = { 0x0001000200030004ULL, fqbn_name };
    cv1.ValueType = 4; /* FQBN */
    cv1.Values.pFqbn = &fqbn;
    DWORD rlen_fqbn = 0;
    CHECK(pResAce(acl, ACL_REVISION, 0, 0, wd_sid, &ci, &rlen_fqbn), "AddResourceAttributeAce FQBN ok");
    ace = NULL;
    if (GetAce(acl, 2, (void **)&ace) && ace) {
        const BYTE *rel = (const BYTE *)ace + 8 + sizeof(wd_sid);
        DWORD val_off = *(const DWORD *)(rel + 16);
        DWORD64 ver = *(const DWORD64 *)(rel + val_off);
        DWORD nm_off = *(const DWORD *)(rel + val_off + 8);
        CHECK(ver == 0x0001000200030004ULL && nm_off > val_off && wcscmp((const WCHAR *)(rel + nm_off), L"O=CONTOSO") == 0,
              "FQBN relative Version+NameOffset layout");
    }

    DWORD64 uval = 0x1122334455667788ULL;
    cv1.ValueType = 2; /* UINT64 */
    cv1.Values.pUint64 = &uval;
    CHECK(pResAce(acl, ACL_REVISION, 0, 0, wd_sid, &ci, &rlen2) && rlen2 >= 40, "AddResourceAttributeAce UINT64 ok");
    CHECK(!pResAce(acl, ACL_REVISION, 0, 0, wd_sid, (const T_CLAIM_INFO *)(uintptr_t)0x1234, &rlen2) &&
          GetLastError() == ERROR_NOACCESS, "AddResourceAttributeAce bad info ptr");

    /* CheckTokenCapability */
    BOOL has_cap = FALSE;
    CHECK(pCap(NULL, cap_sid, &has_cap) && has_cap == TRUE, "CheckTokenCapability NULL token");
    has_cap = TRUE;
    CHECK(!pCap(NULL, wd_sid, &has_cap) && has_cap == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "CheckTokenCapability non-cap SID");
    CHECK(!pCap(NULL, cap_sid, (BOOL *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "CheckTokenCapability bad out ptr");

    HANDLE ptok = NULL, itok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &ptok)) {
        CHECK(!pCap(ptok, cap_sid, &has_cap) && GetLastError() == 1309 /* ERROR_NO_IMPERSONATION_TOKEN */, "CheckTokenCapability primary token rejected");
        if (DuplicateToken(ptok, SecurityImpersonation, &itok)) {
            has_cap = FALSE;
            CHECK(pCap(itok, cap_sid, &has_cap) && has_cap == TRUE, "CheckTokenCapability imp token ok");
            CloseHandle(itok);
        }
        CloseHandle(ptok);
    }

    /* InstallELAMCertificateInfo */
    CHECK(!pElam(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "ELAM NULL");
    HANDLE hNonPe = CreateFileW(nonpe_wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hNonPe != INVALID_HANDLE_VALUE) {
        CHECK(!pElam(hNonPe) && GetLastError() == ERROR_BAD_EXE_FORMAT, "ELAM non-PE");
        CloseHandle(hNonPe);
    }
    HANDLE hSelf = CreateFileW(self_wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hSelf != INVALID_HANDLE_VALUE) {
        SetFilePointer(hSelf, 16, NULL, FILE_BEGIN);
        CHECK(!pElam(hSelf) && GetLastError() == 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */, "ELAM valid PE");
        CHECK(SetFilePointer(hSelf, 0, NULL, FILE_CURRENT) == 16, "ELAM preserved file offset");
        CloseHandle(hSelf);
    }
}

static void test_policy_and_badmem(void)
{
    printf("5. ProtectedPolicy & BadMemoryNotification (5)\n");
    typedef BOOL  (WINAPI *spp_t)(const GUID *, ULONG_PTR, ULONG_PTR *);
    typedef BOOL  (WINAPI *qpp_t)(const GUID *, ULONG_PTR *);
    typedef BOOL  (WINAPI *gmec_t)(ULONG *);
    typedef void *(WINAPI *rbmn_t)(void *);
    typedef BOOL  (WINAPI *ubmn_t)(void *);

    spp_t  pSetP   = (spp_t)get_kb("SetProtectedPolicy");
    qpp_t  pQryP   = (qpp_t)get_kb("QueryProtectedPolicy");
    gmec_t pMemCap = (gmec_t)get_kb("GetMemoryErrorHandlingCapabilities");
    rbmn_t pRegBM  = (rbmn_t)get_kb("RegisterBadMemoryNotification");
    ubmn_t pUnrBM  = (ubmn_t)get_kb("UnregisterBadMemoryNotification");

    GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    ULONG_PTR val = 0x999, oldv = 0x888;
    CHECK(!pQryP(&g, &val) && GetLastError() == ERROR_NOT_FOUND && val == 0, "QueryProtectedPolicy unset");
    CHECK(pSetP(&g, (ULONG_PTR)0xCAFEBABEu, &oldv) && oldv == 0, "SetProtectedPolicy first");
    CHECK(pQryP(&g, &val) && val == (ULONG_PTR)0xCAFEBABEu, "QueryProtectedPolicy set");
    CHECK(pSetP(&g, (ULONG_PTR)0x12345678u, &oldv) && oldv == (ULONG_PTR)0xCAFEBABEu, "SetProtectedPolicy overwrite");
    CHECK(!pQryP((const GUID *)(uintptr_t)0x1234, &val) && GetLastError() == ERROR_NOACCESS, "QueryProtectedPolicy bad guid");
    CHECK(!pSetP(&g, 1, (ULONG_PTR *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "SetProtectedPolicy bad old ptr");

    ULONG caps = 0xDEADBEEFu;
    CHECK(pMemCap(&caps) && caps == 0, "GetMemoryErrorHandlingCapabilities");
    CHECK(!pMemCap(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetMemoryErrorHandlingCapabilities NULL");
    CHECK(!pMemCap((ULONG *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "GetMemoryErrorHandlingCapabilities bad ptr");

    CHECK(pRegBM(NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "RegBadMem NULL");
    CHECK(pRegBM((void *)(uintptr_t)0x1234) == NULL && GetLastError() == ERROR_NOACCESS, "RegBadMem bad ptr");
    void *reg = pRegBM((void *)&dummy_badmem_cb);
    CHECK(reg != NULL, "RegBadMem ok");
    CHECK(pUnrBM(reg), "UnregBadMem ok");
    CHECK(!pUnrBM(reg) && GetLastError() == ERROR_INVALID_HANDLE, "UnregBadMem double-unreg");
    CHECK(!pUnrBM(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "UnregBadMem NULL");
}

static void test_delayload_and_loader(void)
{
    printf("6. DelayLoad & Loader APIs (4)\n");
    typedef FARPROC (WINAPI *gpafc_t)(HMODULE, LPCSTR, void *);
    typedef BOOL    (WINAPI *qodl_t)(HMODULE, LPCSTR, LPCSTR, DWORD);
    typedef LONG    (WINAPI *rdlfd_t)(void *, LPCSTR, ULONG);
    typedef void   *(WINAPI *dlfhl_t)(LPCSTR, LPCSTR, void *);

    gpafc_t pGPAFC = (gpafc_t)get_kb("GetProcAddressForCaller");
    qodl_t  pQOpt  = (qodl_t)get_kb("QueryOptionalDelayLoadedAPI");
    rdlfd_t pResDL = (rdlfd_t)get_kb("ResolveDelayLoadsFromDll");
    dlfhl_t pFailL = (dlfhl_t)get_kb("DelayLoadFailureHookLookup");

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    FARPROC p1 = pGPAFC(k32, "GetCurrentProcessId", (void *)&test_delayload_and_loader);
    FARPROC p2 = GetProcAddress(k32, "GetCurrentProcessId");
    CHECK(p1 != NULL && p1 == p2, "GetProcAddressForCaller match");
    {
        void *bad_proc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_proc != NULL && (uintptr_t)bad_proc > 0xFFFF, "VirtualAlloc bad_proc");
        if (bad_proc) {
            CHECK(pGPAFC(k32, (LPCSTR)bad_proc, NULL) == NULL && GetLastError() == ERROR_NOACCESS, "GetProcAddressForCaller bad ptr");
            VirtualFree(bad_proc, 0, MEM_RELEASE);
        }
    }
    /* M4: gated wglWine* caller gate must NOT be bypassed by GetProcAddressForCaller */
    HMODULE ogl = LoadLibraryA("opengl32.dll");
    SetLastError(0);
    CHECK(ogl && pGPAFC(ogl, "wglWineExportDmaBufWINE", (void *)&test_delayload_and_loader) == NULL && GetLastError() == ERROR_PROC_NOT_FOUND,
          "M4 GetProcAddressForCaller wglWine* gated");
    CHECK(ogl && pGPAFC(ogl, "wglWineExportDmaBufWINE", NULL) == NULL && GetLastError() == ERROR_PROC_NOT_FOUND,
          "M4 GetProcAddressForCaller wglWine* gated (NULL caller)");
    CHECK(pGPAFC(ntd, "__wine_get_unix_env", (void *)&test_delayload_and_loader) != NULL,
          "GetProcAddressForCaller public __wine_get_unix_env");

    HMODULE self = GetModuleHandleA(NULL);
    CHECK(pQOpt(self, "kernel32.dll", "GetCurrentProcessId", 0), "QueryOptionalDelayLoadedAPI present");
    CHECK(!pQOpt(self, "opengl32.dll", "wglWineExportDmaBufWINE", 0) && GetLastError() == ERROR_PROC_NOT_FOUND,
          "Minor #6 QueryOptionalDelayLoadedAPI wglWine* gated");
    if (ogl) FreeLibrary(ogl);
    /* Minor #6 + R2 C1: querying an unloaded builtin (by name & by integer ordinal) must NOT crash or load it */
    if (GetModuleHandleA("version.dll") == NULL) {
        CHECK(pQOpt(self, "version.dll", "GetFileVersionInfoSizeW", 0), "Minor #6 unloaded builtin query ok");
        (void)pQOpt(self, "version.dll", (LPCSTR)(uintptr_t)1, 0); /* R2 C1: integer ordinal must not SIGSEGV */
        CHECK(GetModuleHandleA("version.dll") == NULL, "Minor #6 unloaded builtin was not loaded");
    }
    if (GetModuleHandleA("shlwapi.dll") == NULL) {
        (void)pQOpt(self, "shlwapi.dll", (LPCSTR)(uintptr_t)1, 0); /* R2 C1: ordinal lookup on unloaded shlwapi */
        CHECK(GetModuleHandleA("shlwapi.dll") == NULL, "shlwapi not loaded by ordinal query");
    }
    CHECK(!pQOpt(self, "kernel32.dll", "NoSuchFunc542", 0) && GetLastError() == ERROR_PROC_NOT_FOUND, "QueryOptionalDelayLoadedAPI missing proc");
    CHECK(!pQOpt(self, "no_such_dll_542.dll", "Foo", 0) && GetLastError() == ERROR_MOD_NOT_FOUND, "QueryOptionalDelayLoadedAPI missing dll");
    CHECK(!pQOpt(self, "kernel32.dll", "GetCurrentProcessId", 1) && GetLastError() == ERROR_INVALID_PARAMETER, "QueryOptionalDelayLoadedAPI reserved");

    SetLastError(0x12345678u);
    CHECK(pResDL(self, "kernel32.dll", 0) == 0, "ResolveDelayLoadsFromDll self ok");
    CHECK(GetLastError() == 0x12345678u, "ResolveDelayLoadsFromDll preserved LastError");
    CHECK(pResDL(self, "kernel32.dll", 1) == (LONG)0xC000000D, "ResolveDelayLoadsFromDll bad flags");
    CHECK(pResDL(self, (LPCSTR)(uintptr_t)0x1234, 0) == (LONG)0xC0000005, "ResolveDelayLoadsFromDll bad str");
    BYTE junk[64] = {0};
    CHECK(pResDL(junk, "kernel32.dll", 0) == (LONG)0xC000007B, "ResolveDelayLoadsFromDll non-PE");

    /* C1 + Minor #7: crafted in-memory PE tests (wrong-arch magic, bogus ModuleHandleRVA, bogus INT name RVA, "*" wildcard, missing DLL) */
    BYTE *pe = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    BYTE *pe_rw = pe ? (BYTE *)VirtualAlloc(pe, 0x1000, MEM_COMMIT, PAGE_READWRITE) : NULL;
    CHECK(pe != NULL && pe_rw == pe, "VirtualAlloc crafted PE");
    if (pe_rw == pe && pe != NULL) {
        memset(pe, 0, 0x1000);
        pe[0] = 'M'; pe[1] = 'Z';
        *(DWORD *)(pe + 60) = 0x80;
        pe[0x80] = 'P'; pe[0x81] = 'E';
        /* Wrong-arch magic must fail with STATUS_INVALID_IMAGE_FORMAT (0xC000007B) */
        *(WORD *)(pe + 0x80 + 24) = (sizeof(void *) == 8) ? 0x010Bu : 0x020Bu;
        CHECK(pResDL(pe, "kernel32.dll", 0) == (LONG)0xC000007B, "C1 wrong-arch PE magic rejected");

        /* Native-arch magic + delay-import directory at RVA 0x400 */
        *(WORD *)(pe + 0x80 + 24) = (sizeof(void *) == 8) ? 0x020Bu : 0x010Bu;
        size_t dd_off = (sizeof(void *) == 8) ? (0x80 + 24 + 108) : (0x80 + 24 + 92);
        *(DWORD *)(pe + dd_off) = 16; /* NumberOfRvaAndSizes */
        *(DWORD *)(pe + dd_off + 4 + 13 * 8) = 0x400; /* DelayImport RVA */
        *(DWORD *)(pe + dd_off + 4 + 13 * 8 + 4) = 64; /* DelayImport Size */
        /* Layout: 0x500="kernel32.dll", 0x540=ModuleHandle slot, 0x580=IAT, 0x5C0=INT, 0x600=IMAGE_IMPORT_BY_NAME */
        memcpy(pe + 0x500, "kernel32.dll", 13);
        *(WORD *)(pe + 0x600) = 0;
        memcpy(pe + 0x602, "GetCurrentProcessId", 20);
        *(ULONG_PTR *)(pe + 0x5C0) = 0x600;
        *(ULONG_PTR *)(pe + 0x5C0 + sizeof(ULONG_PTR)) = 0;

        /* 1) Unmapped ModuleHandleRVA (reserved 2nd page at RVA 0x1000) -> STATUS_ACCESS_VIOLATION (no SIGSEGV) */
        DWORD *desc = (DWORD *)(pe + 0x400);
        desc[0] = 1; desc[1] = 0x500; desc[2] = 0x1000u; desc[3] = 0x580; desc[4] = 0x5C0;
        CHECK(pResDL(pe, "kernel32.dll", 0) == (LONG)0xC0000005, "C1 unmapped ModuleHandleRVA -> ACCESS_VIOLATION");

        /* 2) Valid ModuleHandleRVA, unmapped IMAGE_IMPORT_BY_NAME RVA -> STATUS_ACCESS_VIOLATION */
        desc[2] = 0x540;
        *(ULONG_PTR *)(pe + 0x5C0) = 0x1000u;
        CHECK(pResDL(pe, "kernel32.dll", 0) == (LONG)0xC0000005, "C1 unmapped IMAGE_IMPORT_BY_NAME -> ACCESS_VIOLATION");

        /* 3) Valid descriptor resolved via "*" wildcard -> STATUS_SUCCESS & IAT populated */
        *(ULONG_PTR *)(pe + 0x5C0) = 0x600;
        *(void **)(pe + 0x580) = NULL;
        *(HMODULE *)(pe + 0x540) = NULL;
        CHECK(pResDL(pe, "*", 0) == 0, "Minor #7 wildcard '*' resolve ok");
        CHECK(*(void **)(pe + 0x580) == (void *)GetProcAddress(k32, "GetCurrentProcessId"), "wildcard populated IAT");

        /* 4) Missing DLL -> STATUS_DLL_NOT_FOUND (0xC0000135) */
        memcpy(pe + 0x500, "no_such_delay_542.dll", 22);
        *(HMODULE *)(pe + 0x540) = NULL;
        *(void **)(pe + 0x580) = NULL;
        CHECK(pResDL(pe, "no_such_delay_542.dll", 0) == (LONG)0xC0000135, "Minor #7 missing DLL -> STATUS_DLL_NOT_FOUND");
    }
    if (pe) VirtualFree(pe, 0, MEM_RELEASE);
    CHECK(GetLastError() == 0x12345678u, "ResolveDelayLoadsFromDll preserved LastError on all paths");

    CHECK(pFailL(NULL, "Foo", NULL) == NULL, "DelayLoadFailureHookLookup NULL dll");
    void *fstub = pFailL("fake542.dll", "FakeProc", NULL);
    CHECK(fstub != NULL, "DelayLoadFailureHookLookup returns callable stub");
    if (fstub) {
        typedef LONG_PTR (WINAPI *stub_fn_t)(void);
        SetLastError(0);
        CHECK(((stub_fn_t)fstub)() == 0 && GetLastError() == ERROR_PROC_NOT_FOUND, "DelayLoadFailureHook stub behavior");
    }
}

static void test_proc_wow64_fileio_sys(const WCHAR *self_wpath, const WCHAR *nonpe_wpath)
{
    printf("7. Process / Thread / Wow64 / FileIO / SysInfo (8)\n");
    typedef BOOL   (WINAPI *ipc_t)(HANDLE, BOOL *);
    typedef BOOL   (WINAPI *qpaum_t)(HANDLE, DWORD *);
    typedef BOOL   (WINAPI *spaum_t)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *gpsct_t)(USHORT, T_CPU_CYCLE *, DWORD *);
    typedef BOOL   (WINAPI *sfior_t)(HANDLE, BYTE *, ULONG);
    typedef DWORD  (WINAPI *w64st_t)(HANDLE);
    typedef USHORT (WINAPI *w64gm_t)(USHORT);
    typedef BOOL   (WINAPI *scn2_t)(int, DWORD, const WCHAR *);

    ipc_t   pCrit   = (ipc_t)get_kb("IsProcessCritical");
    qpaum_t pQAff   = (qpaum_t)get_kb("QueryProcessAffinityUpdateMode");
    spaum_t pSAff   = (spaum_t)get_kb("SetProcessAffinityUpdateMode");
    gpsct_t pCycle  = (gpsct_t)get_kb("GetProcessorSystemCycleTime");
    sfior_t pOvRng  = (sfior_t)get_kb("SetFileIoOverlappedRange");
    w64st_t pW64Sus = (w64st_t)get_kb("Wow64SuspendThread");
    w64gm_t pW64GM  = (w64gm_t)get_kb("Wow64SetThreadDefaultGuestMachine");
    scn2_t  pSCN2   = (scn2_t)get_kb("SetComputerNameEx2W");

    /* IsProcessCritical */
    BOOL crit = TRUE;
    CHECK(pCrit(GetCurrentProcess(), &crit) && crit == FALSE, "IsProcessCritical self");
    CHECK(!pCrit((HANDLE)(uintptr_t)0xDEAD, &crit) && GetLastError() == ERROR_INVALID_HANDLE, "IsProcessCritical bad handle");
    CHECK(!pCrit(GetCurrentProcess(), (BOOL *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "IsProcessCritical bad ptr");

    /* QueryProcessAffinityUpdateMode round-trip with SetProcessAffinityUpdateMode */
    DWORD af = 0xDEADBEEFu;
    CHECK(pQAff(GetCurrentProcess(), &af) && af == 0, "QueryProcessAffinityUpdateMode initial 0");
    if (pSAff) {
        CHECK(pSAff(GetCurrentProcess(), 1), "SetProcessAffinityUpdateMode(1)");
        CHECK(pQAff(GetCurrentProcess(), &af) && af == 1, "QueryProcessAffinityUpdateMode readback 1");
        CHECK(pSAff(GetCurrentProcess(), 0), "SetProcessAffinityUpdateMode(0)");
        CHECK(pQAff(GetCurrentProcess(), &af) && af == 0, "QueryProcessAffinityUpdateMode readback 0");
    }
    CHECK(!pQAff((HANDLE)(uintptr_t)0xDEAD, &af) && GetLastError() == ERROR_INVALID_HANDLE, "QueryProcessAffinityUpdateMode bad handle");

    /* GetProcessorSystemCycleTime */
    DWORD rlen = 0;
    CHECK(!pCycle(0, NULL, &rlen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rlen >= 8 && (rlen % 8) == 0,
          "GetProcessorSystemCycleTime size query rlen=%lu", (unsigned long)rlen);
    T_CPU_CYCLE *cbuf = (T_CPU_CYCLE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, rlen);
    if (cbuf) {
        DWORD cap = rlen;
        CHECK(pCycle(0, cbuf, &cap) && cap == rlen, "GetProcessorSystemCycleTime read");
        HeapFree(GetProcessHeap(), 0, cbuf);
    }
    CHECK(!pCycle(1, NULL, &rlen) && GetLastError() == ERROR_INVALID_PARAMETER, "GetProcessorSystemCycleTime group 1");
    CHECK(!pCycle(0, NULL, (DWORD *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "GetProcessorSystemCycleTime bad ptr");

    /* SetFileIoOverlappedRange */
    BYTE ov_buf[256] = {0};
    HANDLE hOv = CreateFileW(nonpe_wpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hOv != INVALID_HANDLE_VALUE, "open overlapped file");
    if (hOv != INVALID_HANDLE_VALUE) {
        CHECK(pOvRng(hOv, ov_buf, sizeof(ov_buf)), "SetFileIoOverlappedRange valid");
        CHECK(!pOvRng(hOv, (BYTE *)(uintptr_t)0x1234, 64) && GetLastError() == ERROR_NOACCESS, "SetFileIoOverlappedRange bad buf");
        CHECK(!pOvRng(hOv, ov_buf, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetFileIoOverlappedRange zero len");
        CloseHandle(hOv);
    }
    HANDLE hSync = CreateFileW(nonpe_wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hSync != INVALID_HANDLE_VALUE) {
        CHECK(!pOvRng(hSync, ov_buf, sizeof(ov_buf)) && GetLastError() == ERROR_INVALID_PARAMETER, "SetFileIoOverlappedRange non-overlapped rejected");
        CloseHandle(hSync);
    }
    WCHAR tmp_dir2[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir2);
    HANDLE hDir = CreateFileW(tmp_dir2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (hDir != INVALID_HANDLE_VALUE) {
        CHECK(!pOvRng(hDir, ov_buf, sizeof(ov_buf)) && GetLastError() == ERROR_INVALID_HANDLE, "SetFileIoOverlappedRange dir handle rejected");
        CloseHandle(hDir);
    }
    CHECK(!pOvRng(NULL, ov_buf, 64) && GetLastError() == ERROR_INVALID_HANDLE, "SetFileIoOverlappedRange NULL handle");

    /* Wow64SuspendThread */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sleeper_thread, ev, 0, NULL);
    CHECK(th != NULL, "CreateThread for Wow64SuspendThread");
    if (th) {
        DWORD prev = pW64Sus(th);
        CHECK(prev == 0, "Wow64SuspendThread prev=%lu", (unsigned long)prev);
        DWORD r = ResumeThread(th);
        CHECK(r == 1, "ResumeThread after Wow64SuspendThread r=%lu", (unsigned long)r);
        SetEvent(ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (ev) CloseHandle(ev);
    CHECK(pW64Sus((HANDLE)(uintptr_t)0xDEAD) == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE, "Wow64SuspendThread bad handle");

    /* Wow64SetThreadDefaultGuestMachine */
    USHORT m0 = pW64GM(0x014Cu /* I386 */);
    CHECK(m0 == 0x8664u || m0 == 0x014Cu, "Wow64SetThreadDefaultGuestMachine initial=%#x", m0);
    USHORT m1 = pW64GM(0x8664u /* AMD64 */);
    CHECK(m1 == 0x014Cu, "Wow64SetThreadDefaultGuestMachine swap=%#x", m1);
    CHECK(pW64GM(0x1234u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "Wow64SetThreadDefaultGuestMachine invalid");
    pW64GM(m0); /* restore */

    /* SetComputerNameEx2W */
    CHECK(!pSCN2(4, 1, L"VALIDNAME") && GetLastError() == ERROR_INVALID_PARAMETER, "SetComputerNameEx2W nonzero flags");
    CHECK(!pSCN2(0, 0, L"VALIDNAME") && GetLastError() == ERROR_INVALID_PARAMETER, "SetComputerNameEx2W invalid type");
    CHECK(!pSCN2(4, 0, (const WCHAR *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "SetComputerNameEx2W bad ptr");

    /* TerminateProcessOnMemoryExhaustion via child subprocess */
    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --oom-child", self_wpath);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (CreateProcessW(self_wpath, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "oom child wait");
        DWORD code = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0xC000012Du,
              "TerminateProcessOnMemoryExhaustion exit=%#lx", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "CreateProcessW --oom-child failed");
    }
}

static void test_remote_ptr_and_misc_policies(void)
{
    printf("8. RemotePointer / OS Info / DevMode / Sideloading / EDP / GP (19)\n");
    typedef HRESULT (WINAPI *erp_t)(HANDLE, void *, void **);
    typedef BOOL    (WINAPI *ceip_t)(void);
    typedef BOOL    (WINAPI *sb_t)(DWORD *);
    typedef BOOL    (WINAPI *mfg_t)(BOOL *);
    typedef DWORD   (WINAPI *wtss_t)(void);
    typedef BOOLEAN (WINAPI *wtsc_t)(void);
    typedef void    (WINAPI *mis_t)(void);
    typedef HRESULT (WINAPI *hbool_t)(BOOL *);
    typedef HRESULT (WINAPI *shbool_t)(BOOL);
    typedef BOOL    (WINAPI *vbool_t)(void);
    typedef LONG    (WINAPI *sedp_t)(void *, void *, void **);
    typedef LONG    (WINAPI *uedp_t)(void *);

    erp_t    pEnc   = (erp_t)get_kb("EncodeRemotePointer");
    erp_t    pDec   = (erp_t)get_kb("DecodeRemotePointer");
    ceip_t   pCeip  = (ceip_t)get_kb("CeipIsOptedIn");
    sb_t     pSafeB = (sb_t)get_kb("GetOsSafeBootMode");
    mfg_t    pMfg   = (mfg_t)get_kb("GetOsManufacturingMode");
    wtss_t   pWtsS  = (wtss_t)get_kb("WTSGetServiceSessionId");
    wtsc_t   pWtsC  = (wtsc_t)get_kb("WTSIsServerContainer");
    mis_t    pMis   = (mis_t)get_kb("__misaligned_access");

    hbool_t  pIsDev   = (hbool_t)get_kb("IsDeveloperModeEnabled");
    hbool_t  pIsDevP  = (hbool_t)get_kb("IsDeveloperModePolicyApplied");
    shbool_t pSetDev  = (shbool_t)get_kb("SetIsDeveloperModeEnabled");
    hbool_t  pIsSide  = (hbool_t)get_kb("IsSideloadingEnabled");
    hbool_t  pIsSideP = (hbool_t)get_kb("IsSideloadingPolicyApplied");
    shbool_t pSetSide = (shbool_t)get_kb("SetIsSideloadingEnabled");
    hbool_t  pSharedL = (hbool_t)get_kb("SharedLocalIsEnabled");

    vbool_t  pIsEdp   = (vbool_t)get_kb("GetIsEdpEnabled");
    sedp_t   pSubEdp  = (sedp_t)get_kb("SubscribeEdpEnabledStateChange");
    uedp_t   pUnsEdp  = (uedp_t)get_kb("UnsubscribeEdpEnabledStateChange");
    typedef BOOL (WINAPI *chkgp_t)(const WCHAR *, void *);
    chkgp_t  pChkGP   = (chkgp_t)get_kb("CheckGroupPolicyEnabled");
    vbool_t  pRsop    = (vbool_t)get_kb("RsopLoggingEnabledInternal");
    vbool_t  pDecrRD  = (vbool_t)get_kb("CheckAllowDecryptedRemoteDestinationPolicy");

    /* EncodeRemotePointer / DecodeRemotePointer (matches EncodePointer/DecodePointer on self + LastError preservation) */
    SetLastError(0x13572468u);
    void *orig = (void *)(uintptr_t)0x12345670u, *enc = NULL, *dec = NULL;
    CHECK(pEnc(GetCurrentProcess(), orig, &enc) == S_OK && DecodePointer(enc) == orig, "EncodeRemotePointer matches DecodePointer");
    CHECK(pDec(GetCurrentProcess(), EncodePointer(orig), &dec) == S_OK && dec == orig, "DecodeRemotePointer matches EncodePointer");
    HANDLE hSelf = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    if (hSelf) {
        void *dec2 = NULL;
        CHECK(pDec(hSelf, enc, &dec2) == S_OK && dec2 == orig, "DecodeRemotePointer cross-handle same PID");
        CloseHandle(hSelf);
    }
    CHECK(RAISES_AV(pEnc(GetCurrentProcess(), orig, NULL)), "EncodeRemotePointer NULL out");
    CHECK(pDec((HANDLE)(uintptr_t)0xDEAD, enc, &dec) == (HRESULT)0xD0000008, "DecodeRemotePointer bad handle");
    CHECK(GetLastError() == 0x13572468u, "RemotePointer preserved LastError");

    /* OS info */
    CHECK(pCeip() == FALSE, "CeipIsOptedIn FALSE");
    CHECK(GetLastError() == 0x13572468u, "CeipIsOptedIn preserved LastError");
    DWORD sb = 99;
    CHECK(pSafeB(&sb) && sb == 0, "GetOsSafeBootMode 0");
    CHECK(!pSafeB(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetOsSafeBootMode NULL");
    CHECK(!pSafeB((DWORD *)(uintptr_t)0x1234) && GetLastError() == ERROR_NOACCESS, "GetOsSafeBootMode bad ptr");
    BOOL mfg = TRUE;
    CHECK(pMfg(&mfg) && mfg == FALSE, "GetOsManufacturingMode FALSE");
    CHECK(!pMfg(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetOsManufacturingMode NULL");
    CHECK(pWtsS() == 0, "WTSGetServiceSessionId 0");
    CHECK(pWtsC() == 0, "WTSIsServerContainer 0");
    pMis();

    /* DeveloperMode / Sideloading / SharedLocal (all preserve LastError) */
    SetLastError(0x24681357u);
    BOOL b = TRUE;
    CHECK(pIsDev(&b) == S_OK && b == FALSE, "IsDeveloperModeEnabled initial FALSE");
    CHECK(pSetDev(TRUE) == S_OK, "SetIsDeveloperModeEnabled(TRUE)");
    CHECK(pIsDev(&b) == S_OK && b == TRUE, "IsDeveloperModeEnabled TRUE");
    CHECK(pSetDev(FALSE) == S_OK, "SetIsDeveloperModeEnabled(FALSE)");
    CHECK(pIsDevP(&b) == S_OK && b == FALSE, "IsDeveloperModePolicyApplied FALSE");
    CHECK(pIsDev(NULL) == E_INVALIDARG, "IsDeveloperModeEnabled NULL");
    CHECK(pIsDev((BOOL *)(uintptr_t)0x1234) == E_POINTER, "IsDeveloperModeEnabled bad ptr");

    b = FALSE;
    CHECK(pIsSide(&b) == S_OK && b == TRUE, "IsSideloadingEnabled initial TRUE");
    CHECK(pSetSide(FALSE) == S_OK, "SetIsSideloadingEnabled(FALSE)");
    CHECK(pIsSide(&b) == S_OK && b == FALSE, "IsSideloadingEnabled FALSE");
    CHECK(pSetSide(TRUE) == S_OK, "SetIsSideloadingEnabled(TRUE)");
    CHECK(pIsSideP(&b) == S_OK && b == FALSE, "IsSideloadingPolicyApplied FALSE");
    CHECK(pSharedL(&b) == S_OK && b == FALSE, "SharedLocalIsEnabled FALSE");
    CHECK(pSharedL((BOOL *)(uintptr_t)0x1234) == E_POINTER, "SharedLocalIsEnabled bad ptr");
    CHECK(GetLastError() == 0x24681357u, "DevMode/Sideloading/SharedLocal preserved LastError");

    /* EDP / GP / RSoP / DecryptedRemoteDest */
    CHECK(pIsEdp() == FALSE, "GetIsEdpEnabled FALSE");
    void *sub = NULL;
    CHECK(pSubEdp((void *)&dummy_edp_cb, NULL, &sub) == ERROR_SUCCESS && sub != NULL, "SubscribeEdpEnabledStateChange ok");
    CHECK(pUnsEdp(sub) == ERROR_SUCCESS, "UnsubscribeEdpEnabledStateChange ok");
    CHECK(pUnsEdp(sub) == ERROR_INVALID_HANDLE, "UnsubscribeEdpEnabledStateChange double-unsub");
    CHECK(pSubEdp(NULL, NULL, &sub) == ERROR_INVALID_PARAMETER, "SubscribeEdp NULL cb");
    CHECK(pSubEdp((void *)&dummy_edp_cb, NULL, (void **)(uintptr_t)0x1234) == ERROR_NOACCESS, "SubscribeEdp bad out");
    CHECK(pChkGP(NULL, NULL) == FALSE, "CheckGroupPolicyEnabled FALSE");
    CHECK(pRsop() == FALSE, "RsopLoggingEnabledInternal FALSE");
    CHECK(pDecrRD() == FALSE, "CheckAllowDecryptedRemoteDestinationPolicy FALSE");
    CHECK(GetLastError() == 0x24681357u, "EDP/GP/RSoP preserved LastError");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--oom-child") == 0) {
        typedef void (WINAPI *tpome_t)(SIZE_T);
        tpome_t fn = (tpome_t)get_kb("TerminateProcessOnMemoryExhaustion");
        if (fn) fn(65536);
        return 2;
    }

    WCHAR self_w[MAX_PATH] = {0};
    char  self_a[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self_w, MAX_PATH);
    GetModuleFileNameA(NULL, self_a, MAX_PATH);

    WCHAR tmp_dir[MAX_PATH] = {0}, nonpe_w[MAX_PATH] = {0};
    char  nonpe_a[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    _snwprintf(nonpe_w, MAX_PATH, L"%lskb1_542_nonpe_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, nonpe_w, -1, nonpe_a, MAX_PATH, NULL, NULL);
    HANDLE hf = CreateFileW(nonpe_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char msg[] = "NOT_A_PE_IMAGE_542_PADDING_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        WriteFile(hf, msg, (DWORD)sizeof(msg), &wr, NULL);
        CloseHandle(hf);
    }

    test_resolution_and_hygiene();
    test_enclave_apis(self_w, self_a, nonpe_w, nonpe_a);
    test_cfg_cet_signing(self_w);
    test_ace_tokencap_elam(self_w, nonpe_w);
    test_policy_and_badmem();
    test_delayload_and_loader();
    test_proc_wow64_fileio_sys(self_w, nonpe_w);
    test_remote_ptr_and_misc_policies();

    DeleteFileW(nonpe_w);

    if (fails) {
        printf("KERNELBASE_W1_542 FAILED (%d)\n", fails);
        return 1;
    }
    printf("KERNELBASE_W1_542 OK\n");
    return 0;
}
