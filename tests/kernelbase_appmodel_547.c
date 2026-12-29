/*
 * Topic 547: kernelbase.dll Wave KB-2 — 108 kernelbase-only AppModel,
 * Packaging, AppContainer, AppX & PSM exports regression test.
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (le=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

#define APPMODEL_ERROR_NO_PACKAGE_     15700L
#define APPMODEL_ERROR_NO_APPLICATION_ 15703L
#define ST_SUCCESS_                    ((LONG)0x00000000L)
#define ST_INVALID_HANDLE_             ((LONG)0xC0000008L)
#define ST_INVALID_PARAM_              ((LONG)0xC000000DL)
#define ST_BUFFER_TOO_SMALL_           ((LONG)0xC0000023L)
#define ST_NOT_FOUND_                  ((LONG)0xC0000225L)
#define HR_FROM_W32(e)                 ((HRESULT)((e) ? (((DWORD)(e) & 0xFFFFu) | 0x80070000u) : 0u))

#define REPO_KEY L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages"
#define MS_PUB   L"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"

#pragma pack(push, 4)
typedef struct {
    union {
        UINT64 Version;
        struct { USHORT Revision, Build, Minor, Major; };
    };
} T_PKG_VERSION;

typedef struct {
    UINT32 reserved;
    UINT32 processorArchitecture;
    T_PKG_VERSION version;
    WCHAR *name;
    WCHAR *publisher;
    WCHAR *resourceId;
    WCHAR *publisherId;
} T_PKG_ID;

typedef struct {
    UINT32 reserved;
    UINT32 flags;
    WCHAR *path;
    WCHAR *packageFullName;
    WCHAR *packageFamilyName;
    T_PKG_ID packageId;
} T_PKG_INFO;
#pragma pack(pop)

typedef struct {
    void *AppContainerSid;
    void *Capabilities;
    DWORD CapabilityCount;
    DWORD Reserved;
} T_SEC_CAPS;

static void *get_kb(const char *name)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    return kb ? (void *)GetProcAddress(kb, name) : NULL;
}

static const char *const kAll108[] = {
    /* Documented (23) */
    "ClosePackageInfo", "FindPackagesByPackageFamily", "FormatApplicationUserModelId",
    "GetAppContainerAce", "GetAppContainerNamedObjectPath", "GetApplicationUserModelId",
    "GetApplicationUserModelIdFromToken", "GetPackageApplicationIds", "GetPackageFamilyNameFromToken",
    "GetPackageFullNameFromToken", "GetPackageId", "GetPackageInfo", "GetStagedPackageOrigin",
    "GetStagedPackagePathByFullName", "OpenPackageInfoByFullName", "PackageFamilyNameFromFullName",
    "PackageNameAndPublisherIdFromFamilyName", "ParseApplicationUserModelId", "VerifyApplicationUserModelId",
    "VerifyPackageFamilyName", "VerifyPackageFullName", "VerifyPackageId", "VerifyPackageRelativeApplicationId",
    /* AppContainer (7) */
    "AppContainerDeriveSidFromMoniker", "AppContainerFreeMemory", "AppContainerLookupDisplayNameMrtReference",
    "AppContainerLookupMoniker", "AppContainerRegisterSid", "AppContainerUnregisterSid", "CreateAppContainerToken",
    /* AppX (13) */
    "AppXFreeMemory", "AppXGetApplicationData", "AppXGetDevelopmentMode", "AppXGetOSMaxVersionTested",
    "AppXGetOSMinVersion", "AppXGetPackageCapabilities", "AppXGetPackageSid", "AppXLookupDisplayName",
    "AppXLookupMoniker", "AppXPostSuccessExtension", "AppXPreCreationExtension", "AppXReleaseAppXContext",
    "AppXUpdatePackageCapabilities",
    /* PSM (11) */
    "PsmCreateKey", "PsmCreateKeyWithDynamicId", "PsmEqualApplication", "PsmEqualPackage",
    "PsmGetApplicationNameFromKey", "PsmGetKeyFromProcess", "PsmGetKeyFromToken", "PsmGetPackageFullNameFromKey",
    "PsmIsChildKey", "PsmIsDynamicKey", "PsmIsValidKey",
    /* Package Context / Status / Folder / ProductId (54) */
    "ApplicationUserModelIdFromProductId", "CouldMultiUserAppsBehaviorBePossibleForPackage",
    "GetAlternatePackageRoots", "GetAppDataFolder", "GetAppModelVersion",
    "GetCurrentPackageApplicationContext", "GetCurrentPackageApplicationResourcesContext",
    "GetCurrentPackageContext", "GetCurrentPackageResourcesContext", "GetCurrentPackageSecurityContext",
    "GetCurrentTargetPlatformContext", "GetEffectivePackageStatusForUser",
    "GetPackageApplicationContext", "GetPackageApplicationProperty", "GetPackageApplicationPropertyString",
    "GetPackageApplicationResourcesContext", "GetPackageContext", "GetPackageInstallTime",
    "GetPackageOSMaxVersionTested", "GetPackagePathOnVolume", "GetPackageProperty",
    "GetPackagePropertyString", "GetPackageResourcesContext", "GetPackageResourcesProperty",
    "GetPackageSecurityContext", "GetPackageSecurityProperty", "GetPackageStatus",
    "GetPackageStatusForUser", "GetPackageTargetPlatformProperty", "GetPackageVolumeSisPath",
    "GetPublisherCacheFolder", "GetPublisherRootFolder", "GetSharedLocalFolder",
    "GetSystemAppDataFolder", "GetSystemAppDataKey", "GetSystemMetadataPath",
    "GetSystemMetadataPathForPackage", "GetSystemMetadataPathForPackageFamily",
    "GetTargetPlatformContext", "IncrementPackageStatusVersion", "InvalidateAppModelVersionCache",
    "OpenPackageInfoByFullNameForUser", "PackageFamilyNameFromProductId", "PackageFullNameFromProductId",
    "PackageIdFromProductId", "PackageRelativeApplicationIdFromProductId", "PackageSidFromFamilyName",
    "PackageSidFromProductId", "ProductIdFromPackageFamilyName", "RemovePackageStatus",
    "RemovePackageStatusForUser", "SaveAlternatePackageRootPath", "UpdatePackageStatus",
    "UpdatePackageStatusForUser",
};

/* recorded on 26100 (q1440_exports_x64/x86.tsv): kernel32 exports these 16 too, and none of the others */
static BOOL in_kernel32(const char *name)
{
    static const char *const shared[16] = {
        "AppXGetOSMaxVersionTested", "ClosePackageInfo", "FindPackagesByPackageFamily", "FormatApplicationUserModelId",
        "GetAppContainerAce", "GetAppContainerNamedObjectPath", "GetApplicationUserModelId", "GetPackageApplicationIds",
        "GetPackageId", "GetPackageInfo", "GetStagedPackagePathByFullName", "GetSystemAppDataKey",
        "OpenPackageInfoByFullName", "PackageFamilyNameFromFullName", "PackageNameAndPublisherIdFromFamilyName",
        "ParseApplicationUserModelId",
    };
    for (int i = 0; i < 16; i++) if (!strcmp(name, shared[i])) return TRUE;
    return FALSE;
}

static void test_resolution_and_hygiene(void)
{
    printf("1. All 108 KB-2 exports present on kernelbase.dll, 16 of them & no others on kernel32.dll\n");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb != NULL && k32 != NULL, "module handles");
    size_t n = sizeof(kAll108) / sizeof(kAll108[0]);
    CHECK(n == 108, "expected 108 exports, got %u", (unsigned)n);
    for (size_t i = 0; i < n; i++) {
        void *p_kb  = (void *)GetProcAddress(kb, kAll108[i]);
        void *p_k32 = (void *)GetProcAddress(k32, kAll108[i]);
        CHECK(p_kb != NULL, "missing kernelbase!%s", kAll108[i]);
        if (in_kernel32(kAll108[i])) CHECK(p_k32 != NULL, "missing kernel32!%s", kAll108[i]);
        else CHECK(p_k32 == NULL, "leaked into kernel32!%s", kAll108[i]);
    }
}

static void test_identity_verify_parse_format(void)
{
    printf("2. AppModel verify / parse / format / round-trips + LastError preservation\n");
    typedef LONG (WINAPI *verify_str_t)(const WCHAR *);
    typedef LONG (WINAPI *verify_id_t)(const T_PKG_ID *);
    typedef LONG (WINAPI *fam_from_full_t)(const WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *name_pub_from_fam_t)(const WCHAR *, UINT32 *, WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *fmt_aumid_t)(const WCHAR *, const WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *parse_aumid_t)(const WCHAR *, UINT32 *, WCHAR *, UINT32 *, WCHAR *);

    verify_str_t pVerifyFull  = (verify_str_t)get_kb("VerifyPackageFullName");
    verify_str_t pVerifyFam   = (verify_str_t)get_kb("VerifyPackageFamilyName");
    verify_id_t  pVerifyId    = (verify_id_t)get_kb("VerifyPackageId");
    verify_str_t pVerifyPraid = (verify_str_t)get_kb("VerifyPackageRelativeApplicationId");
    verify_str_t pVerifyAumid = (verify_str_t)get_kb("VerifyApplicationUserModelId");
    fam_from_full_t pFamFromFull = (fam_from_full_t)get_kb("PackageFamilyNameFromFullName");
    name_pub_from_fam_t pSplitFam = (name_pub_from_fam_t)get_kb("PackageNameAndPublisherIdFromFamilyName");
    fmt_aumid_t pFmtAumid     = (fmt_aumid_t)get_kb("FormatApplicationUserModelId");
    parse_aumid_t pParseAumid = (parse_aumid_t)get_kb("ParseApplicationUserModelId");

    const WCHAR *valid_full = L"Microsoft.WindowsCalculator_10.0.19045.0_x64__8wekyb3d8bbwe";
    const WCHAR *valid_fam  = L"Microsoft.WindowsCalculator_8wekyb3d8bbwe";
    const WCHAR *valid_aumid = L"Microsoft.WindowsCalculator_8wekyb3d8bbwe!App.Main-1";

    SetLastError(0x13579u);
    CHECK(pVerifyFull(valid_full) == ERROR_SUCCESS, "VerifyPackageFullName valid");
    CHECK(pVerifyFull(L"Titania.App_1.2.3.4_arm64_scale-100_8wekyb3d8bbwe") == ERROR_SUCCESS, "VerifyPackageFullName arm64+res");
    CHECK(pVerifyFull(NULL) == ERROR_INVALID_PARAMETER, "VerifyPackageFullName NULL");
    CHECK(pVerifyFull((const WCHAR *)(uintptr_t)0x1234) == ERROR_NOACCESS, "VerifyPackageFullName bad ptr");
    CHECK(pVerifyFull(L"CON_1.0.0.0_x64__8wekyb3d8bbwe") == ERROR_INVALID_PARAMETER, "VerifyPackageFullName reserved DOS name");
    CHECK(pVerifyFull(L"Pkg.Name_01.0.0.0_x64__8wekyb3d8bbwe") == ERROR_INVALID_PARAMETER, "VerifyPackageFullName leading zero ver");
    CHECK(pVerifyFull(L"Pkg.Name_1.0.0.0_x64__8wekyb3d8bbwi") == ERROR_INVALID_PARAMETER, "VerifyPackageFullName invalid base32 'i'");
    CHECK(pVerifyFull(L"Pkg.Name_1.0.0.0_mips__8wekyb3d8bbwe") == ERROR_INVALID_PARAMETER, "VerifyPackageFullName bad arch");
    CHECK(GetLastError() == 0x13579u, "VerifyPackageFullName preserved LastError");

    CHECK(pVerifyFam(valid_fam) == ERROR_SUCCESS, "VerifyPackageFamilyName valid");
    CHECK(pVerifyFam(L"ab_8wekyb3d8bbwe") == ERROR_INVALID_PARAMETER, "VerifyPackageFamilyName short name");
    CHECK(pVerifyFam(L"Valid.Name_8wekyb3d8bbwo") == ERROR_INVALID_PARAMETER, "VerifyPackageFamilyName invalid base32 'o'");
    CHECK(pVerifyFam(L"Valid.Name_too_many_8wekyb3d8bbwe") == ERROR_INVALID_PARAMETER, "VerifyPackageFamilyName extra underscore");
    CHECK(GetLastError() == 0x13579u, "VerifyPackageFamilyName preserved LastError");

    T_PKG_ID id;
    memset(&id, 0, sizeof(id));
    id.processorArchitecture = 9;
    id.version.Major = 10;
    id.name = (WCHAR *)L"Microsoft.WindowsCalculator";
    id.publisher = (WCHAR *)MS_PUB;
    id.publisherId = (WCHAR *)L"8wekyb3d8bbwe";
    CHECK(pVerifyId(&id) == ERROR_SUCCESS, "VerifyPackageId matching pub+pubId");
    id.publisherId = (WCHAR *)L"0000000000000";
    CHECK(pVerifyId(&id) == ERROR_INVALID_PARAMETER, "VerifyPackageId mismatched pub+pubId");
    id.publisher = NULL;
    id.publisherId = (WCHAR *)L"8wekyb3d8bbwe";
    CHECK(pVerifyId(&id) == ERROR_SUCCESS, "VerifyPackageId pubId only");
    id.publisherId = NULL;
    CHECK(pVerifyId(&id) == ERROR_INVALID_PARAMETER, "VerifyPackageId neither pub nor pubId");
    CHECK(pVerifyId(NULL) == ERROR_INVALID_PARAMETER, "VerifyPackageId NULL");
    CHECK(GetLastError() == 0x13579u, "VerifyPackageId preserved LastError");

    CHECK(pVerifyPraid(L"App.Main_1-2") == ERROR_SUCCESS, "VerifyPRAID valid");
    CHECK(pVerifyPraid(L"") == ERROR_INVALID_PARAMETER, "VerifyPRAID empty");
    CHECK(pVerifyPraid(L"Bad!App") == ERROR_INVALID_PARAMETER, "VerifyPRAID bang");
    CHECK(pVerifyAumid(valid_aumid) == ERROR_SUCCESS, "VerifyAUMID valid");
    CHECK(pVerifyAumid(L"NoBangHere") == ERROR_INVALID_PARAMETER, "VerifyAUMID no bang");
    CHECK(pVerifyAumid(L"Microsoft.WindowsCalculator_8wekyb3d8bbwe!App!Extra") == ERROR_INVALID_PARAMETER, "VerifyAUMID two bangs");

    /* PackageFamilyNameFromFullName */
    WCHAR buf[256];
    UINT32 len = 0;
    CHECK(pFamFromFull(valid_full, &len, NULL) == ERROR_INSUFFICIENT_BUFFER && len == (UINT32)wcslen(valid_fam) + 1,
          "PackageFamilyNameFromFullName size query");
    CHECK(pFamFromFull(valid_full, &len, buf) == ERROR_SUCCESS && wcscmp(buf, valid_fam) == 0,
          "PackageFamilyNameFromFullName copy");
    len = 5;
    CHECK(pFamFromFull(valid_full, &len, NULL) == ERROR_INVALID_PARAMETER, "NULL buf with nonzero len");

    /* PackageNameAndPublisherIdFromFamilyName */
    WCHAR nbuf[128], pbuf[32];
    UINT32 nlen = 0, plen = 0;
    CHECK(pSplitFam(valid_fam, &nlen, NULL, &plen, NULL) == ERROR_INSUFFICIENT_BUFFER &&
          nlen == (UINT32)wcslen(L"Microsoft.WindowsCalculator") + 1 && plen == 14,
          "PackageNameAndPublisherIdFromFamilyName size");
    CHECK(pSplitFam(valid_fam, &nlen, nbuf, &plen, pbuf) == ERROR_SUCCESS &&
          wcscmp(nbuf, L"Microsoft.WindowsCalculator") == 0 && wcscmp(pbuf, L"8wekyb3d8bbwe") == 0,
          "PackageNameAndPublisherIdFromFamilyName copy");

    /* FormatApplicationUserModelId + ParseApplicationUserModelId */
    len = 0;
    CHECK(pFmtAumid(valid_fam, L"App.Main-1", &len, NULL) == ERROR_INSUFFICIENT_BUFFER &&
          len == (UINT32)wcslen(valid_aumid) + 1, "FormatAUMID size");
    CHECK(pFmtAumid(valid_fam, L"App.Main-1", &len, buf) == ERROR_SUCCESS &&
          wcscmp(buf, valid_aumid) == 0, "FormatAUMID copy");

    WCHAR pfn_out[128], praid_out[128];
    UINT32 pfn_len = 0, praid_len = 0;
    CHECK(pParseAumid(buf, &pfn_len, NULL, &praid_len, NULL) == ERROR_INSUFFICIENT_BUFFER &&
          pfn_len == (UINT32)wcslen(valid_fam) + 1 && praid_len == (UINT32)wcslen(L"App.Main-1") + 1,
          "ParseAUMID size");
    CHECK(pParseAumid(buf, &pfn_len, pfn_out, &praid_len, praid_out) == ERROR_SUCCESS &&
          wcscmp(pfn_out, valid_fam) == 0 && wcscmp(praid_out, L"App.Main-1") == 0,
          "ParseAUMID copy");
    CHECK(GetLastError() == 0x13579u, "Identity APIs preserved LastError");
}

static void test_unpackaged_proc_and_token(void)
{
    printf("3. Unpackaged process/token AppModel queries\n");
    typedef LONG (WINAPI *get_pid_t)(HANDLE, UINT32 *, BYTE *);
    typedef LONG (WINAPI *get_str_t)(HANDLE, UINT32 *, WCHAR *);
    get_pid_t pGetPkgId   = (get_pid_t)get_kb("GetPackageId");
    get_str_t pGetAumid   = (get_str_t)get_kb("GetApplicationUserModelId");
    get_str_t pAumidTok   = (get_str_t)get_kb("GetApplicationUserModelIdFromToken");
    get_str_t pFamTok     = (get_str_t)get_kb("GetPackageFamilyNameFromToken");
    get_str_t pFullTok    = (get_str_t)get_kb("GetPackageFullNameFromToken");

    BYTE buf[64];
    WCHAR wbuf[64];
    UINT32 len = sizeof(buf);
    SetLastError(0x2468Au);

    CHECK(pGetPkgId(GetCurrentProcess(), &len, buf) == APPMODEL_ERROR_NO_PACKAGE_, "GetPackageId current");
    CHECK(pGetPkgId((HANDLE)(ULONG_PTR)0xdead0, &len, buf) == ERROR_INVALID_HANDLE, "GetPackageId bad handle");
    CHECK(pGetPkgId(GetCurrentProcess(), NULL, buf) == ERROR_INVALID_PARAMETER, "GetPackageId NULL len");

    len = 64;
    CHECK(pGetAumid(GetCurrentProcess(), &len, wbuf) == APPMODEL_ERROR_NO_APPLICATION_, "GetApplicationUserModelId current");
    CHECK(pGetAumid((HANDLE)(ULONG_PTR)0xdead0, &len, wbuf) == ERROR_INVALID_HANDLE, "GetApplicationUserModelId bad handle");

    HANDLE tok = (HANDLE)(LONG_PTR)-4; /* GetCurrentProcessToken */
    CHECK(pAumidTok(tok, &len, wbuf) == APPMODEL_ERROR_NO_APPLICATION_, "GetAUMIDFromToken pseudo -4");
    CHECK(pFamTok(tok, &len, wbuf) == APPMODEL_ERROR_NO_PACKAGE_, "GetPackageFamilyNameFromToken pseudo -4");
    CHECK(pFullTok(tok, &len, wbuf) == APPMODEL_ERROR_NO_PACKAGE_, "GetPackageFullNameFromToken pseudo -4");
    CHECK(pAumidTok((HANDLE)(ULONG_PTR)0xdead0, &len, wbuf) == ERROR_INVALID_HANDLE, "GetAUMIDFromToken bad handle");
    CHECK(pFamTok((HANDLE)(ULONG_PTR)0xdead0, &len, wbuf) == ERROR_INVALID_HANDLE, "GetPackageFamilyNameFromToken bad handle");
    CHECK(pFullTok((HANDLE)(ULONG_PTR)0xdead0, &len, wbuf) == ERROR_INVALID_HANDLE, "GetPackageFullNameFromToken bad handle");
    CHECK(GetLastError() == 0x2468Au, "Unpackaged proc/token queries preserved LastError");
}

static void test_package_info_and_contexts(void)
{
    printf("4. OpenPackageInfo / GetPackageInfo / AppIds / FindPackages / Contexts & Properties\n");
    typedef LONG (WINAPI *open_t)(const WCHAR *, UINT32, void **);
    typedef LONG (WINAPI *open_user_t)(void *, const WCHAR *, UINT32, void **);
    typedef LONG (WINAPI *close_t)(void *);
    typedef LONG (WINAPI *get_info_t)(void *, UINT32, UINT32 *, BYTE *, UINT32 *);
    typedef LONG (WINAPI *get_appids_t)(void *, UINT32 *, BYTE *, UINT32 *);
    typedef LONG (WINAPI *find_fam_t)(const WCHAR *, UINT32, UINT32 *, WCHAR **, UINT32 *, WCHAR *, UINT32 *);
    typedef LONG (WINAPI *origin_t)(const WCHAR *, INT32 *);
    typedef LONG (WINAPI *staged_path_t)(const WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *cur_ctx_t)(UINT32, void *, void **);
    typedef LONG (WINAPI *cur_ctx2_t)(void *, void **);
    typedef LONG (WINAPI *pkg_ctx_t)(void *, UINT32, void *, void **);
    typedef LONG (WINAPI *pkg_ctx3_t)(void *, void *, void **);
    typedef LONG (WINAPI *pkg_prop_t)(void *, UINT32, UINT32 *, void *);
    typedef LONG (WINAPI *pkg_res_prop_t)(void *, UINT32, UINT32 *, void *, void *);
    typedef LONG (WINAPI *pkg_props_t)(void *, UINT32, UINT32 *, WCHAR *);

    open_t       pOpen      = (open_t)get_kb("OpenPackageInfoByFullName");
    open_user_t  pOpenUser  = (open_user_t)get_kb("OpenPackageInfoByFullNameForUser");
    close_t      pClose     = (close_t)get_kb("ClosePackageInfo");
    get_info_t   pGetInfo   = (get_info_t)get_kb("GetPackageInfo");
    get_appids_t pGetApps   = (get_appids_t)get_kb("GetPackageApplicationIds");
    find_fam_t   pFindFam   = (find_fam_t)get_kb("FindPackagesByPackageFamily");
    origin_t     pOrigin    = (origin_t)get_kb("GetStagedPackageOrigin");
    staged_path_t pStaged   = (staged_path_t)get_kb("GetStagedPackagePathByFullName");
    cur_ctx_t    pCurPkg    = (cur_ctx_t)get_kb("GetCurrentPackageContext");
    cur_ctx_t    pCurApp    = (cur_ctx_t)get_kb("GetCurrentPackageApplicationContext");
    cur_ctx_t    pCurAppRes = (cur_ctx_t)get_kb("GetCurrentPackageApplicationResourcesContext");
    cur_ctx_t    pCurRes    = (cur_ctx_t)get_kb("GetCurrentPackageResourcesContext");
    cur_ctx2_t   pCurSec    = (cur_ctx2_t)get_kb("GetCurrentPackageSecurityContext");
    cur_ctx2_t   pCurTp     = (cur_ctx2_t)get_kb("GetCurrentTargetPlatformContext");
    pkg_ctx_t    pGetPkgCtx = (pkg_ctx_t)get_kb("GetPackageContext");
    pkg_ctx_t    pGetAppCtx = (pkg_ctx_t)get_kb("GetPackageApplicationContext");
    pkg_ctx_t    pGetAppRC  = (pkg_ctx_t)get_kb("GetPackageApplicationResourcesContext");
    pkg_ctx_t    pGetResCtx = (pkg_ctx_t)get_kb("GetPackageResourcesContext");
    pkg_ctx3_t   pGetSecCtx = (pkg_ctx3_t)get_kb("GetPackageSecurityContext");
    pkg_ctx3_t   pGetTpCtx  = (pkg_ctx3_t)get_kb("GetTargetPlatformContext");
    pkg_prop_t   pPkgProp   = (pkg_prop_t)get_kb("GetPackageProperty");
    pkg_props_t  pPkgPropS  = (pkg_props_t)get_kb("GetPackagePropertyString");
    pkg_prop_t   pAppProp   = (pkg_prop_t)get_kb("GetPackageApplicationProperty");
    pkg_props_t  pAppPropS  = (pkg_props_t)get_kb("GetPackageApplicationPropertyString");
    pkg_res_prop_t pResProp = (pkg_res_prop_t)get_kb("GetPackageResourcesProperty");
    pkg_prop_t   pSecProp   = (pkg_prop_t)get_kb("GetPackageSecurityProperty");
    pkg_prop_t   pTpProp    = (pkg_prop_t)get_kb("GetPackageTargetPlatformProperty");

    /* Current process contexts all return APPMODEL_ERROR_NO_PACKAGE */
    void *ctx = (void *)(uintptr_t)0x1;
    SetLastError(0x3579Bu);
    CHECK(pCurPkg(0, NULL, &ctx) == APPMODEL_ERROR_NO_PACKAGE_ && ctx == NULL, "GetCurrentPackageContext");
    CHECK(pCurApp(0, NULL, &ctx) == APPMODEL_ERROR_NO_PACKAGE_, "GetCurrentPackageApplicationContext");
    CHECK(pCurAppRes(0, NULL, &ctx) == APPMODEL_ERROR_NO_PACKAGE_, "GetCurrentPackageApplicationResourcesContext");
    CHECK(pCurRes(0, NULL, &ctx) == APPMODEL_ERROR_NO_PACKAGE_, "GetCurrentPackageResourcesContext");
    CHECK(pCurSec(NULL, &ctx) == APPMODEL_ERROR_NO_PACKAGE_, "GetCurrentPackageSecurityContext");
    CHECK(pCurTp(NULL, &ctx) == APPMODEL_ERROR_NO_PACKAGE_, "GetCurrentTargetPlatformContext");
    CHECK(pCurPkg(0, (void *)1, &ctx) == ERROR_INVALID_PARAMETER, "GetCurrentPackageContext reserved!=0");

    /* Register a temporary test package in HKLM */
    const WCHAR *full = L"Titania.Kb2Test_2.3.4.5_x64_res1_8wekyb3d8bbwe";
    const WCHAR *fam  = L"Titania.Kb2Test_8wekyb3d8bbwe";
    const WCHAR *dir  = L"C:\\Program Files\\WindowsApps\\Titania.Kb2Test";
    WCHAR key[600], appkey[640];
    swprintf(key, 600, L"%ls\\%ls", REPO_KEY, full);
    swprintf(appkey, 640, L"%ls\\Applications\\MainApp", key);
    HKEY hk = NULL, hak = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create pkg key");
    CHECK(RegSetValueExW(hk, L"Path", 0, REG_SZ, (const BYTE *)dir, (DWORD)(wcslen(dir) + 1) * 2) == ERROR_SUCCESS, "set Path");
    DWORD orig_val = 3; /* PackageOrigin_Store */
    CHECK(RegSetValueExW(hk, L"Origin", 0, REG_DWORD, (const BYTE *)&orig_val, sizeof(orig_val)) == ERROR_SUCCESS, "set Origin");
    RegCloseKey(hk);
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, appkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hak, NULL) == ERROR_SUCCESS, "create app key");
    RegCloseKey(hak);

    SetLastError(0x3579Bu);
    void *ref = NULL;
    CHECK(pOpen(L"Titania.Missing_1.0.0.0_x64__8wekyb3d8bbwe", 0, &ref) == ERROR_NOT_FOUND && ref == NULL, "OpenPackageInfo missing");
    CHECK(pOpen(full, 1, &ref) == ERROR_INVALID_PARAMETER, "OpenPackageInfo reserved!=0");
    CHECK(pOpen(full, 0, &ref) == ERROR_SUCCESS && ref != NULL, "OpenPackageInfo installed");
    /* Verify opaque handle is not a host heap pointer (high nibble 0xA, fits in 32-bit) */
    CHECK((((uintptr_t)ref) >> 28) == 0xAu, "opaque handle tag");

    BYTE ibuf[1024];
    UINT32 blen = 0, cnt = 0;
    CHECK(pGetInfo(ref, 0, &blen, NULL, &cnt) == ERROR_INSUFFICIENT_BUFFER && blen >= sizeof(T_PKG_INFO), "GetPackageInfo size");
    CHECK(blen <= sizeof(ibuf), "GetPackageInfo fits");
    CHECK(pGetInfo(ref, 0, &blen, ibuf, &cnt) == ERROR_SUCCESS && cnt == 1, "GetPackageInfo read");
    T_PKG_INFO *pi = (T_PKG_INFO *)ibuf;
    CHECK(wcscmp(pi->path, dir) == 0, "PACKAGE_INFO.path");
    CHECK(wcscmp(pi->packageFullName, full) == 0, "PACKAGE_INFO.packageFullName");
    CHECK(wcscmp(pi->packageFamilyName, fam) == 0, "PACKAGE_INFO.packageFamilyName");
    CHECK(pi->packageId.processorArchitecture == 9, "PACKAGE_INFO.arch");
    CHECK(pi->packageId.version.Major == 2 && pi->packageId.version.Minor == 3 &&
          pi->packageId.version.Build == 4 && pi->packageId.version.Revision == 5, "PACKAGE_INFO.version");
    CHECK(wcscmp(pi->packageId.name, L"Titania.Kb2Test") == 0, "PACKAGE_INFO.name");
    CHECK(wcscmp(pi->packageId.resourceId, L"res1") == 0, "PACKAGE_INFO.resourceId");
    CHECK(wcscmp(pi->packageId.publisherId, L"8wekyb3d8bbwe") == 0, "PACKAGE_INFO.publisherId");

    /* GetPackageApplicationIds */
    blen = 0; cnt = 0;
    CHECK(pGetApps(ref, &blen, NULL, &cnt) == ERROR_INSUFFICIENT_BUFFER && cnt == 1, "GetPackageApplicationIds size");
    CHECK(pGetApps(ref, &blen, ibuf, &cnt) == ERROR_SUCCESS && cnt == 1, "GetPackageApplicationIds read");
    WCHAR **aumids = (WCHAR **)ibuf;
    CHECK(wcscmp(aumids[0], L"Titania.Kb2Test_8wekyb3d8bbwe!MainApp") == 0, "GetPackageApplicationIds value");

    /* Contexts & Properties from open ref */
    void *pctx = NULL, *actx = NULL, *arctx = NULL, *rctx = NULL, *sctx = NULL, *tctx = NULL;
    CHECK(pGetPkgCtx(ref, 0, NULL, &pctx) == ERROR_SUCCESS && pctx != NULL, "GetPackageContext");
    CHECK(pGetPkgCtx(ref, 1, NULL, &ctx) == ERROR_NO_MORE_ITEMS, "GetPackageContext index=1");
    CHECK(pGetAppCtx(ref, 0, NULL, &actx) == ERROR_SUCCESS && actx != NULL, "GetPackageApplicationContext");
    CHECK(pGetAppRC(ref, 0, NULL, &arctx) == ERROR_SUCCESS && arctx != NULL, "GetPackageApplicationResourcesContext");
    CHECK(pGetResCtx(ref, 0, NULL, &rctx) == ERROR_SUCCESS && rctx != NULL, "GetPackageResourcesContext");
    CHECK(pGetSecCtx(ref, NULL, &sctx) == ERROR_SUCCESS && sctx != NULL, "GetPackageSecurityContext");
    CHECK(pGetTpCtx(ref, NULL, &tctx) == ERROR_SUCCESS && tctx != NULL, "GetTargetPlatformContext");

    WCHAR pstr[256];
    UINT32 plen = 256;
    CHECK(pPkgPropS(pctx, 8, &plen, pstr) == ERROR_SUCCESS && wcscmp(pstr, full) == 0, "GetPackagePropertyString full");
    UINT32 arch = 0, alen = sizeof(arch);
    CHECK(pPkgProp(pctx, 3, &alen, &arch) == ERROR_SUCCESS && arch == 9, "GetPackageProperty arch");
    plen = 256;
    CHECK(pAppPropS(actx, 1, &plen, pstr) == ERROR_SUCCESS &&
          wcscmp(pstr, L"Titania.Kb2Test_8wekyb3d8bbwe!MainApp") == 0,
          "GetPackageApplicationPropertyString uses registered app AUMID");
    /* Minor #1: bad output length pointer rejected even for unknown propertyId */
    CHECK(pPkgProp(pctx, 999, (UINT32 *)(uintptr_t)0x1234, NULL) == ERROR_NOACCESS,
          "GetPackageProperty bad len ptr before ERROR_NOT_FOUND");
    blen = sizeof(ibuf);
    CHECK(pAppProp(actx, 1, &blen, ibuf) == ERROR_SUCCESS, "GetPackageApplicationProperty");
    blen = sizeof(ibuf);
    CHECK(pResProp(rctx, 1, &blen, ibuf, NULL) == ERROR_NOT_FOUND, "GetPackageResourcesProperty");
    BYTE psid[68];
    blen = sizeof(psid);
    CHECK(pSecProp(sctx, 1, &blen, psid) == ERROR_SUCCESS && blen == 40 && IsValidSid(psid), "GetPackageSecurityProperty SID");
    UINT64 tpver = 0;
    blen = sizeof(tpver);
    CHECK(pTpProp(tctx, 1, &blen, &tpver) == ERROR_SUCCESS && tpver != 0, "GetPackageTargetPlatformProperty");

    /* Close & verify stale rejection */
    CHECK(pClose(ref) == ERROR_SUCCESS, "ClosePackageInfo");
    CHECK(pClose(ref) == ERROR_INVALID_PARAMETER, "ClosePackageInfo double-close");
    plen = 256;
    CHECK(pPkgPropS(pctx, 8, &plen, pstr) == ERROR_INVALID_PARAMETER, "stale context rejected after close");

    /* OpenPackageInfoByFullNameForUser */
    void *ref2 = NULL;
    CHECK(pOpenUser(NULL, full, 0, &ref2) == ERROR_SUCCESS && ref2 != NULL, "OpenPackageInfoByFullNameForUser NULL sid");
    CHECK(pClose(ref2) == ERROR_SUCCESS, "ClosePackageInfo ref2");

    /* FindPackagesByPackageFamily */
    UINT32 fcnt = 0, fchars = 0;
    WCHAR *fnames[4], fbuf[512];
    UINT32 fprops[4];
    CHECK(pFindFam(fam, 0, &fcnt, NULL, &fchars, NULL, NULL) == ERROR_INSUFFICIENT_BUFFER && fcnt == 1, "FindPackages size");
    CHECK(pFindFam(fam, 0, &fcnt, fnames, &fchars, fbuf, fprops) == ERROR_SUCCESS && fcnt == 1 &&
          wcscmp(fnames[0], full) == 0 && fprops[0] == 0, "FindPackages read");

    /* GetStagedPackageOrigin + GetStagedPackagePathByFullName */
    INT32 orig = 0;
    CHECK(pOrigin(full, &orig) == ERROR_SUCCESS && orig == 3, "GetStagedPackageOrigin");
    plen = 0;
    CHECK(pStaged(full, &plen, NULL) == ERROR_INSUFFICIENT_BUFFER && plen == (UINT32)wcslen(dir) + 1, "GetStagedPackagePath size");
    CHECK(pStaged(full, &plen, pstr) == ERROR_SUCCESS && wcscmp(pstr, dir) == 0, "GetStagedPackagePath read");
    /* Minor #1: bad output pointer / NULL+nonzero-len rejected before ERROR_NOT_FOUND */
    CHECK(pStaged(L"Titania.Missing_1.0.0.0_x64__8wekyb3d8bbwe", (UINT32 *)(uintptr_t)0x1234, NULL) == ERROR_NOACCESS,
          "GetStagedPackagePath bad len ptr before ERROR_NOT_FOUND");
    plen = 16;
    CHECK(pStaged(L"Titania.Missing_1.0.0.0_x64__8wekyb3d8bbwe", &plen, NULL) == ERROR_INVALID_PARAMETER,
          "GetStagedPackagePath NULL buf + nonzero len before ERROR_NOT_FOUND");
    CHECK(GetLastError() == 0x3579Bu, "PackageInfo APIs preserved LastError");

    /* Cleanup temp keys */
    WCHAR apps_root[640];
    swprintf(apps_root, 640, L"%ls\\Applications", key);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, appkey);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, apps_root);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, key);
}

static void test_appcontainer_and_acl_and_appx(void)
{
    printf("5. AppContainer (7), GetAppContainerAce, GetAppContainerNamedObjectPath & AppX (13)\n");
    typedef HRESULT (WINAPI *derive_t)(const WCHAR *, void **);
    typedef BOOL    (WINAPI *ac_free_t)(void *);
    typedef HRESULT (WINAPI *reg_sid_t)(void *, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *unreg_sid_t)(void *);
    typedef HRESULT (WINAPI *lookup_t)(void *, WCHAR **);
    typedef BOOL    (WINAPI *create_ac_tok_t)(HANDLE, T_SEC_CAPS *, HANDLE *);
    typedef BOOL    (WINAPI *get_ac_ace_t)(void *, DWORD, void **, DWORD *);
    typedef BOOL    (WINAPI *get_ac_path_t)(HANDLE, void *, ULONG, WCHAR *, ULONG *);
    typedef void    (WINAPI *appx_free_t)(void *);
    typedef HRESULT (WINAPI *appx_ver_t)(const WCHAR *, UINT64 *);
    typedef HRESULT (WINAPI *appx_dev_t)(const WCHAR *, DWORD *);
    typedef HRESULT (WINAPI *appx_data_t)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR **, void *, void *, void *, void *);
    typedef HRESULT (WINAPI *appx_caps_t)(const WCHAR *, UINT32 *, void **, void *);
    typedef HRESULT (WINAPI *appx_updcaps_t)(const WCHAR *, UINT32, void *, DWORD);
    typedef HRESULT (WINAPI *appx_pre_t)(void *, const WCHAR *, void *, void *, void **, void *, void *);
    typedef HRESULT (WINAPI *appx_post_t)(void *, void *);
    typedef void    (WINAPI *appx_rel_t)(void *);
    typedef LONG    (WINAPI *pkg_sid_fam_t)(const WCHAR *, void **);

    derive_t        pDerive      = (derive_t)get_kb("AppContainerDeriveSidFromMoniker");
    ac_free_t       pAcFree      = (ac_free_t)get_kb("AppContainerFreeMemory");
    reg_sid_t       pRegSid      = (reg_sid_t)get_kb("AppContainerRegisterSid");
    unreg_sid_t     pUnregSid    = (unreg_sid_t)get_kb("AppContainerUnregisterSid");
    lookup_t        pLookupMon   = (lookup_t)get_kb("AppContainerLookupMoniker");
    lookup_t        pLookupDisp  = (lookup_t)get_kb("AppContainerLookupDisplayNameMrtReference");
    create_ac_tok_t pCreateAcTok = (create_ac_tok_t)get_kb("CreateAppContainerToken");
    get_ac_ace_t    pGetAcAce    = (get_ac_ace_t)get_kb("GetAppContainerAce");
    get_ac_path_t   pGetAcPath   = (get_ac_path_t)get_kb("GetAppContainerNamedObjectPath");
    appx_free_t     pAppxFree    = (appx_free_t)get_kb("AppXFreeMemory");
    derive_t        pAppxSid     = (derive_t)get_kb("AppXGetPackageSid");
    lookup_t        pAppxMon     = (lookup_t)get_kb("AppXLookupMoniker");
    lookup_t        pAppxDisp    = (lookup_t)get_kb("AppXLookupDisplayName");
    appx_ver_t      pAppxMax     = (appx_ver_t)get_kb("AppXGetOSMaxVersionTested");
    appx_ver_t      pAppxMin     = (appx_ver_t)get_kb("AppXGetOSMinVersion");
    appx_dev_t      pAppxDev     = (appx_dev_t)get_kb("AppXGetDevelopmentMode");
    appx_data_t     pAppxData    = (appx_data_t)get_kb("AppXGetApplicationData");
    appx_caps_t     pAppxCaps    = (appx_caps_t)get_kb("AppXGetPackageCapabilities");
    appx_updcaps_t  pAppxUpdCaps = (appx_updcaps_t)get_kb("AppXUpdatePackageCapabilities");
    appx_pre_t      pAppxPre     = (appx_pre_t)get_kb("AppXPreCreationExtension");
    appx_post_t     pAppxPost    = (appx_post_t)get_kb("AppXPostSuccessExtension");
    appx_rel_t      pAppxRel     = (appx_rel_t)get_kb("AppXReleaseAppXContext");
    pkg_sid_fam_t   pPkgSidFam   = (pkg_sid_fam_t)get_kb("PackageSidFromFamilyName");

    SetLastError(0x468ACu);
    void *sid1 = NULL, *sid2 = NULL, *sid_appx = NULL;
    CHECK(pDerive(L"Titania.Container_8wekyb3d8bbwe", &sid1) == S_OK && sid1 != NULL, "DeriveSid 1");
    CHECK(pDerive(L"TITANIA.CONTAINER_8WEKYB3D8BBWE", &sid2) == S_OK && sid2 != NULL, "DeriveSid case-insensitive");
    CHECK(IsValidSid(sid1) && GetLengthSid(sid1) == 40 && EqualSid(sid1, sid2), "Derived SIDs equal & 40B");
    CHECK(pAppxSid(L"Titania.Container_1.0.0.0_x64__8wekyb3d8bbwe", &sid_appx) == S_OK && EqualSid(sid1, sid_appx),
          "AppXGetPackageSid matches family SID");

    /* PackageSidFromFamilyName matches byte-for-byte */
    void *sid_fam = NULL;
    CHECK(pPkgSidFam(L"Titania.Container_8wekyb3d8bbwe", &sid_fam) == ERROR_SUCCESS && sid_fam != NULL && EqualSid(sid1, sid_fam),
          "PackageSidFromFamilyName matches");
    if (sid_fam) pAcFree(sid_fam);

    /* Register / Lookup (both AppContainer* and AppX*) / Unregister */
    SetLastError(0x468ACu);
    CHECK(pRegSid(sid1, L"Titania.Container_8wekyb3d8bbwe", L"Titania Container Display") == S_OK, "AppContainerRegisterSid");
    CHECK(pRegSid(sid1, L"Titania.Container_8wekyb3d8bbwe", L"Dup") == HR_FROM_W32(ERROR_ALREADY_EXISTS), "RegisterSid dup");
    WCHAR *mon = NULL, *disp = NULL, *amon = NULL, *adisp = NULL;
    CHECK(pLookupMon(sid1, &mon) == S_OK && mon && wcscmp(mon, L"Titania.Container_8wekyb3d8bbwe") == 0, "LookupMoniker");
    CHECK(pLookupDisp(sid1, &disp) == S_OK && disp && wcscmp(disp, L"Titania Container Display") == 0, "LookupDisplayName");
    CHECK(pAppxMon(sid1, &amon) == S_OK && amon && wcscmp(amon, L"Titania.Container_8wekyb3d8bbwe") == 0, "AppXLookupMoniker");
    CHECK(pAppxDisp(sid1, &adisp) == S_OK && adisp && wcscmp(adisp, L"Titania Container Display") == 0, "AppXLookupDisplayName");
    CHECK(pAcFree(mon) && pAcFree(disp) && pAcFree(NULL), "AppContainerFreeMemory");
    pAppxFree(amon); pAppxFree(adisp); pAppxFree(NULL);
    CHECK(pUnregSid(sid1) == S_OK, "AppContainerUnregisterSid");
    CHECK(pUnregSid(sid1) == HR_FROM_W32(ERROR_NOT_FOUND), "UnregisterSid second time");
    CHECK(GetLastError() == 0x468ACu, "AppContainer/AppX HRESULT APIs preserved LastError");

    /* GetAppContainerAce: build ACL with Everyone + AppContainer SID */
    BYTE acl_mem[256];
    PACL acl = (PACL)acl_mem;
    CHECK(InitializeAcl(acl, sizeof(acl_mem), ACL_REVISION), "InitializeAcl");
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &world_sid), "alloc world sid");
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, world_sid), "add world ACE");
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid1), "add AC ACE");

    void *ace = NULL;
    DWORD ace_idx = 99;
    CHECK(pGetAcAce(acl, 0, &ace, &ace_idx) == TRUE && ace != NULL && ace_idx == 1, "GetAppContainerAce found idx=1");
    CHECK(pGetAcAce(acl, 2, &ace, &ace_idx) == FALSE && GetLastError() == ERROR_NOT_FOUND, "GetAppContainerAce past end");
    CHECK(pGetAcAce(NULL, 0, &ace, &ace_idx) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "GetAppContainerAce NULL");
    /* M2 regression: unaligned AclSize / AceSize rejected with ERROR_INVALID_ACL */
    {
        BYTE bad_acl[32];
        memset(bad_acl, 0, sizeof(bad_acl));
        bad_acl[0] = 2; /* ACL_REVISION */
        *(WORD *)(bad_acl + 2) = 18; /* non-DWORD-aligned AclSize */
        *(WORD *)(bad_acl + 4) = 0;
        CHECK(pGetAcAce(bad_acl, 0, &ace, &ace_idx) == FALSE && GetLastError() == ERROR_INVALID_ACL,
              "GetAppContainerAce unaligned AclSize rejected");
        *(WORD *)(bad_acl + 2) = 24;
        *(WORD *)(bad_acl + 4) = 1;
        bad_acl[8] = 0; /* ACCESS_ALLOWED_ACE_TYPE */
        *(WORD *)(bad_acl + 10) = 10; /* non-DWORD-aligned AceSize */
        CHECK(pGetAcAce(bad_acl, 0, &ace, &ace_idx) == FALSE && GetLastError() == ERROR_INVALID_ACL,
              "GetAppContainerAce unaligned AceSize rejected");
    }
    FreeSid(world_sid);

    /* GetAppContainerNamedObjectPath + CreateAppContainerToken */
    WCHAR obj_path[256];
    ULONG rlen = 0;
    CHECK(pGetAcPath(NULL, sid1, 0, NULL, &rlen) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rlen > 30,
          "GetAppContainerNamedObjectPath size");
    CHECK(pGetAcPath(NULL, sid1, 256, obj_path, &rlen) == TRUE &&
          wcsncmp(obj_path, L"AppContainerNamedObjects\\S-1-15-2-", 34) == 0, "GetAppContainerNamedObjectPath SID");
    CHECK(pGetAcPath((HANDLE)(LONG_PTR)-4, sid1, 256, obj_path, &rlen) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetAppContainerNamedObjectPath mutually exclusive");
    CHECK(pGetAcPath((HANDLE)(LONG_PTR)-4, NULL, 256, obj_path, &rlen) == FALSE &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetAppContainerNamedObjectPath non-AC token");

    T_SEC_CAPS caps;
    memset(&caps, 0, sizeof(caps));
    caps.AppContainerSid = sid1;
    HANDLE ac_tok = NULL;
    CHECK(pCreateAcTok(NULL, &caps, &ac_tok) == TRUE && ac_tok != NULL, "CreateAppContainerToken");
    WCHAR obj_path2[256];
    ULONG rlen2 = 0;
    CHECK(pGetAcPath(ac_tok, NULL, 256, obj_path2, &rlen2) == TRUE && wcscmp(obj_path, obj_path2) == 0,
          "GetAppContainerNamedObjectPath from CreateAppContainerToken");
    CloseHandle(ac_tok);

    /* Remaining AppX APIs */
    SetLastError(0x579BDu);
    UINT64 ver64 = 0; DWORD devm = 0; WCHAR *val = NULL;
    UINT32 cc = 0; void *cs = NULL, *appx_ctx = (void *)1;
    CHECK(pAppxMax(NULL, &ver64) == HR_FROM_W32(APPMODEL_ERROR_NO_PACKAGE_), "AppXGetOSMaxVersionTested NULL");
    CHECK(pAppxMin(NULL, &ver64) == HR_FROM_W32(APPMODEL_ERROR_NO_PACKAGE_), "AppXGetOSMinVersion NULL");
    CHECK(pAppxDev(NULL, &devm) == HR_FROM_W32(APPMODEL_ERROR_NO_PACKAGE_), "AppXGetDevelopmentMode NULL");
    CHECK(pAppxData(L"Titania.NoPkg_1.0.0.0_x64__8wekyb3d8bbwe", L"App", L"Prop", &val, NULL, NULL, NULL, NULL) == HR_FROM_W32(ERROR_NOT_FOUND), "AppXGetApplicationData");
    CHECK(pAppxCaps(L"Titania.NoPkg_1.0.0.0_x64__8wekyb3d8bbwe", &cc, &cs, NULL) == HR_FROM_W32(ERROR_NOT_FOUND), "AppXGetPackageCapabilities");
    CHECK(pAppxUpdCaps(L"Titania.NoPkg_1.0.0.0_x64__8wekyb3d8bbwe", 0, NULL, 0) == HR_FROM_W32(ERROR_NOT_FOUND), "AppXUpdatePackageCapabilities");
    CHECK(pAppxUpdCaps(L"Titania.NoPkg_1.0.0.0_x64__8wekyb3d8bbwe", 1, (void *)(uintptr_t)0x1234, 0) == HR_FROM_W32(ERROR_NOACCESS),
          "AppXUpdatePackageCapabilities bad capSids ptr probed");
    CHECK(pAppxPre(NULL, L"C:\\app.exe", NULL, NULL, &appx_ctx, NULL, NULL) == S_OK && appx_ctx == NULL, "AppXPreCreationExtension");
    CHECK(pAppxPost(GetCurrentProcess(), NULL) == S_OK, "AppXPostSuccessExtension");
    pAppxRel(NULL);
    CHECK(GetLastError() == 0x579BDu, "AppX APIs preserved LastError");

    pAcFree(sid1);
    pAcFree(sid2);
    pAppxFree(sid_appx);
}

static void test_psm(void)
{
    printf("6. PSM (11 exports) key creation, parsing, predicates & NTSTATUS LastError discipline\n");
    typedef LONG    (WINAPI *psm_create_t)(const WCHAR *, const WCHAR *, WCHAR *, ULONG *);
    typedef LONG    (WINAPI *psm_create_dyn_t)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, ULONG *);
    typedef BOOLEAN (WINAPI *psm_pred1_t)(const WCHAR *);
    typedef BOOLEAN (WINAPI *psm_pred2_t)(const WCHAR *, const WCHAR *);
    typedef LONG    (WINAPI *psm_extract_t)(const WCHAR *, WCHAR *, ULONG *);
    typedef LONG    (WINAPI *psm_from_h_t)(HANDLE, WCHAR *, ULONG *, void *);

    psm_create_t     pCreate    = (psm_create_t)get_kb("PsmCreateKey");
    psm_create_dyn_t pCreateDyn = (psm_create_dyn_t)get_kb("PsmCreateKeyWithDynamicId");
    psm_pred1_t      pIsValid   = (psm_pred1_t)get_kb("PsmIsValidKey");
    psm_pred1_t      pIsDyn     = (psm_pred1_t)get_kb("PsmIsDynamicKey");
    psm_pred2_t      pIsChild   = (psm_pred2_t)get_kb("PsmIsChildKey");
    psm_pred2_t      pEqApp     = (psm_pred2_t)get_kb("PsmEqualApplication");
    psm_pred2_t      pEqPkg     = (psm_pred2_t)get_kb("PsmEqualPackage");
    psm_extract_t    pGetPkg    = (psm_extract_t)get_kb("PsmGetPackageFullNameFromKey");
    psm_extract_t    pGetApp    = (psm_extract_t)get_kb("PsmGetApplicationNameFromKey");
    psm_from_h_t     pFromProc  = (psm_from_h_t)get_kb("PsmGetKeyFromProcess");
    psm_from_h_t     pFromTok   = (psm_from_h_t)get_kb("PsmGetKeyFromToken");

    const WCHAR *full = L"Titania.PsmPkg_1.0.0.0_x64__8wekyb3d8bbwe";
    WCHAR k1[256], k2[256], k3[256], out[256];
    ULONG len = 0;

    SetLastError(0x68ACEu);
    CHECK(pCreate(full, L"App1", NULL, &len) == ST_BUFFER_TOO_SMALL_ && len == (ULONG)wcslen(full) + 1 + 4 + 1, "PsmCreateKey size");
    CHECK(pCreate(full, L"App1", k1, &len) == ST_SUCCESS_ && wcscmp(k1, L"Titania.PsmPkg_1.0.0.0_x64__8wekyb3d8bbwe+App1") == 0, "PsmCreateKey");

    len = 0;
    CHECK(pCreateDyn(full, L"App1", L"dyn42", NULL, &len) == ST_BUFFER_TOO_SMALL_, "PsmCreateKeyWithDynamicId size");
    CHECK(pCreateDyn(full, L"App1", L"dyn42", k2, &len) == ST_SUCCESS_ &&
          wcscmp(k2, L"Titania.PsmPkg_1.0.0.0_x64__8wekyb3d8bbwe+App1+dyn42") == 0, "PsmCreateKeyWithDynamicId");

    len = 256;
    CHECK(pCreate(full, L"App2", k3, &len) == ST_SUCCESS_, "PsmCreateKey App2");

    CHECK(pIsValid(k1) && pIsValid(k2) && !pIsValid(L"badkey") && !pIsValid(NULL), "PsmIsValidKey");
    CHECK(!pIsDyn(k1) && pIsDyn(k2), "PsmIsDynamicKey");
    CHECK(pIsChild(k1, k2) && !pIsChild(k2, k1) && !pIsChild(k3, k2), "PsmIsChildKey");
    CHECK(pEqApp(k1, k2) && !pEqApp(k1, k3), "PsmEqualApplication");
    CHECK(pEqPkg(k1, k3) && pEqPkg(k1, k2), "PsmEqualPackage");

    len = 0;
    CHECK(pGetPkg(k2, NULL, &len) == ST_BUFFER_TOO_SMALL_ && len == (ULONG)wcslen(full) + 1, "PsmGetPackageFullNameFromKey size");
    CHECK(pGetPkg(k2, out, &len) == ST_SUCCESS_ && wcscmp(out, full) == 0, "PsmGetPackageFullNameFromKey");

    len = 0;
    CHECK(pGetApp(k2, NULL, &len) == ST_BUFFER_TOO_SMALL_ && len == 5, "PsmGetApplicationNameFromKey size");
    CHECK(pGetApp(k2, out, &len) == ST_SUCCESS_ && wcscmp(out, L"App1") == 0, "PsmGetApplicationNameFromKey");

    len = 256;
    CHECK(pFromProc(GetCurrentProcess(), out, &len, NULL) == ST_NOT_FOUND_, "PsmGetKeyFromProcess unpackaged");
    CHECK(pFromProc((HANDLE)(ULONG_PTR)0xdead0, out, &len, NULL) == ST_INVALID_HANDLE_, "PsmGetKeyFromProcess bad handle");
    CHECK(pFromTok((HANDLE)(LONG_PTR)-4, out, &len, NULL) == ST_NOT_FOUND_, "PsmGetKeyFromToken unpackaged");
    CHECK(pFromTok((HANDLE)(ULONG_PTR)0xdead0, out, &len, NULL) == ST_INVALID_HANDLE_, "PsmGetKeyFromToken bad handle");
    CHECK(GetLastError() == 0x68ACEu, "PSM APIs preserved LastError");
}

static void test_status_folders_metadata_productid(void)
{
    printf("7. Status, Version, Volume/Roots, Folders, Metadata & ProductId (remaining Group 5)\n");
    typedef LONG (WINAPI *get_st_t)(const WCHAR *, UINT32 *);
    typedef LONG (WINAPI *get_stu_t)(void *, const WCHAR *, UINT32 *);
    typedef LONG (WINAPI *upd_st_t)(const WCHAR *, UINT32, UINT32);
    typedef LONG (WINAPI *upd_stu_t)(void *, const WCHAR *, UINT32, UINT32);
    typedef LONG (WINAPI *rem_st_t)(const WCHAR *);
    typedef LONG (WINAPI *rem_stu_t)(void *, const WCHAR *);
    typedef LONG (WINAPI *void_l_t)(void);
    typedef LONG (WINAPI *ver_u32_t)(UINT32 *);
    typedef LONG (WINAPI *pkg_u64_t)(const WCHAR *, UINT64 *);
    typedef LONG (WINAPI *pkg_bool_t)(const WCHAR *, BOOL *);
    typedef LONG (WINAPI *vol_path_t)(const WCHAR *, UINT32, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *sis_path_t)(UINT32, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *save_root_t)(const WCHAR *);
    typedef LONG (WINAPI *get_str2_t)(UINT32 *, WCHAR *);
    typedef LONG (WINAPI *get_str3_t)(const WCHAR *, UINT32 *, WCHAR *);
    typedef LONG (WINAPI *prod_from_fam_t)(const WCHAR *, void *);
    typedef LONG (WINAPI *full_from_prod_t)(const WCHAR *, UINT32 *, WCHAR *, void *, void *);
    typedef LONG (WINAPI *folder3_t)(HANDLE, WCHAR *, UINT32 *);
    typedef LONG (WINAPI *folder4_t)(HANDLE, const WCHAR *, WCHAR *, UINT32 *);
    typedef LONG (WINAPI *syskey_t)(HANDLE, HKEY *, void *, void *);
    typedef LONG (WINAPI *pid_id_t)(const WCHAR *, UINT32, UINT32 *, BYTE *, void *, void *);
    typedef LONG (WINAPI *pid_sid_t)(const WCHAR *, void **);

    get_st_t   pGetSt    = (get_st_t)get_kb("GetPackageStatus");
    get_stu_t  pGetStU   = (get_stu_t)get_kb("GetPackageStatusForUser");
    get_stu_t  pGetEff   = (get_stu_t)get_kb("GetEffectivePackageStatusForUser");
    upd_st_t   pUpdSt    = (upd_st_t)get_kb("UpdatePackageStatus");
    upd_stu_t  pUpdStU   = (upd_stu_t)get_kb("UpdatePackageStatusForUser");
    rem_st_t   pRemSt    = (rem_st_t)get_kb("RemovePackageStatus");
    rem_stu_t  pRemStU   = (rem_stu_t)get_kb("RemovePackageStatusForUser");
    void_l_t   pIncVer   = (void_l_t)get_kb("IncrementPackageStatusVersion");
    ver_u32_t  pAmVer    = (ver_u32_t)get_kb("GetAppModelVersion");
    void_l_t   pInvAm    = (void_l_t)get_kb("InvalidateAppModelVersionCache");
    pkg_u64_t  pInstTime = (pkg_u64_t)get_kb("GetPackageInstallTime");
    pkg_u64_t  pOsMax    = (pkg_u64_t)get_kb("GetPackageOSMaxVersionTested");
    pkg_bool_t pMultiU   = (pkg_bool_t)get_kb("CouldMultiUserAppsBehaviorBePossibleForPackage");
    vol_path_t pVolPath  = (vol_path_t)get_kb("GetPackagePathOnVolume");
    sis_path_t pSisPath  = (sis_path_t)get_kb("GetPackageVolumeSisPath");
    save_root_t pSaveRt  = (save_root_t)get_kb("SaveAlternatePackageRootPath");
    get_str2_t pGetRts   = (get_str2_t)get_kb("GetAlternatePackageRoots");
    folder3_t  pAppData  = (folder3_t)get_kb("GetAppDataFolder");
    folder3_t  pPubRoot  = (folder3_t)get_kb("GetPublisherRootFolder");
    folder4_t  pPubCache = (folder4_t)get_kb("GetPublisherCacheFolder");
    folder3_t  pShared   = (folder3_t)get_kb("GetSharedLocalFolder");
    folder3_t  pSysData  = (folder3_t)get_kb("GetSystemAppDataFolder");
    syskey_t   pSysKey   = (syskey_t)get_kb("GetSystemAppDataKey");
    get_str2_t pMeta     = (get_str2_t)get_kb("GetSystemMetadataPath");
    get_str3_t pMetaPkg  = (get_str3_t)get_kb("GetSystemMetadataPathForPackage");
    get_str3_t pMetaFam  = (get_str3_t)get_kb("GetSystemMetadataPathForPackageFamily");
    prod_from_fam_t pProdFromFam = (prod_from_fam_t)get_kb("ProductIdFromPackageFamilyName");
    get_str3_t pFamFromProd = (get_str3_t)get_kb("PackageFamilyNameFromProductId");
    full_from_prod_t pFullFromProd = (full_from_prod_t)get_kb("PackageFullNameFromProductId");
    get_str3_t pPraidFromProd = (get_str3_t)get_kb("PackageRelativeApplicationIdFromProductId");
    get_str3_t pAumidFromProd = (get_str3_t)get_kb("ApplicationUserModelIdFromProductId");
    pid_id_t   pIdFromProd  = (pid_id_t)get_kb("PackageIdFromProductId");
    pid_sid_t  pSidFromProd = (pid_sid_t)get_kb("PackageSidFromProductId");

    const WCHAR *full = L"Titania.StatusPkg_1.0.0.0_x64__8wekyb3d8bbwe";
    const WCHAR *fam  = L"Titania.StatusPkg_8wekyb3d8bbwe";
    UINT32 st = 99;
    SetLastError(0x79BDFu);

    /* Status round-trip */
    CHECK(pGetSt(full, &st) == ERROR_SUCCESS && st == 0, "GetPackageStatus default 0");
    CHECK(pUpdSt(full, 0x04, 0) == ERROR_SUCCESS, "UpdatePackageStatus");
    CHECK(pUpdStU(NULL, full, 0x10, 0) == ERROR_SUCCESS, "UpdatePackageStatusForUser");
    CHECK(pGetSt(full, &st) == ERROR_SUCCESS && st == 0x04, "GetPackageStatus machine");
    CHECK(pGetStU(NULL, full, &st) == ERROR_SUCCESS && st == 0x10, "GetPackageStatusForUser");
    CHECK(pGetEff(NULL, full, &st) == ERROR_SUCCESS && st == 0x14, "GetEffectivePackageStatusForUser OR");
    CHECK(pRemSt(full) == ERROR_SUCCESS && pRemStU(NULL, full) == ERROR_SUCCESS, "RemovePackageStatus");
    CHECK(pGetEff(NULL, full, &st) == ERROR_SUCCESS && st == 0, "GetEffectivePackageStatus cleared");
    CHECK(pIncVer() == ERROR_SUCCESS, "IncrementPackageStatusVersion");

    UINT32 v1 = 0, v2 = 0;
    CHECK(pAmVer(&v1) == ERROR_SUCCESS && v1 >= 1, "GetAppModelVersion");
    CHECK(pInvAm() == ERROR_SUCCESS, "InvalidateAppModelVersionCache");
    CHECK(pAmVer(&v2) == ERROR_SUCCESS && v2 > v1, "GetAppModelVersion incremented");

    UINT64 u64 = 0; BOOL poss = TRUE;
    CHECK(pInstTime(full, &u64) == ERROR_NOT_FOUND, "GetPackageInstallTime not installed");
    CHECK(pOsMax(full, &u64) == ERROR_NOT_FOUND, "GetPackageOSMaxVersionTested not installed");
    CHECK(pMultiU(full, &poss) == ERROR_SUCCESS && poss == FALSE, "CouldMultiUserAppsBehaviorBePossibleForPackage");

    WCHAR buf[256];
    UINT32 len = 256;
    CHECK(pVolPath(full, 1, &len, buf) == ERROR_NOT_FOUND, "GetPackagePathOnVolume not installed");
    len = 0;
    CHECK(pSisPath(1, &len, NULL) == ERROR_INSUFFICIENT_BUFFER && len > 10, "GetPackageVolumeSisPath size");
    CHECK(pSisPath(1, &len, buf) == ERROR_SUCCESS && wcsstr(buf, L"WindowsApps") != NULL, "GetPackageVolumeSisPath");
    CHECK(pSisPath(99, &len, buf) == ERROR_NOT_FOUND, "GetPackageVolumeSisPath unknown vol");
    CHECK(pSisPath(99, (UINT32 *)(uintptr_t)0x1234, NULL) == ERROR_NOACCESS, "GetPackageVolumeSisPath bad len ptr before ERROR_NOT_FOUND");
    CHECK(pVolPath(full, 1, (UINT32 *)(uintptr_t)0x1234, NULL) == ERROR_NOACCESS, "GetPackagePathOnVolume bad len ptr before ERROR_NOT_FOUND");

    CHECK(pSaveRt(L"D:\\AltApps") == ERROR_SUCCESS, "SaveAlternatePackageRootPath");
    len = 256;
    CHECK(pGetRts(&len, buf) == ERROR_SUCCESS && wcsstr(buf, L"D:\\AltApps") != NULL, "GetAlternatePackageRoots");

    /* Folders & SystemAppDataKey */
    len = 256;
    CHECK(pAppData((HANDLE)1, buf, &len) == APPMODEL_ERROR_NO_PACKAGE_, "GetAppDataFolder");
    CHECK(pPubRoot((HANDLE)1, buf, &len) == APPMODEL_ERROR_NO_PACKAGE_, "GetPublisherRootFolder");
    CHECK(pPubCache((HANDLE)1, L"sub", buf, &len) == APPMODEL_ERROR_NO_PACKAGE_, "GetPublisherCacheFolder");
    CHECK(pShared((HANDLE)1, buf, &len) == APPMODEL_ERROR_NO_PACKAGE_, "GetSharedLocalFolder");
    CHECK(pSysData((HANDLE)1, buf, &len) == APPMODEL_ERROR_NO_PACKAGE_, "GetSystemAppDataFolder");
    HKEY hk = (HKEY)1;
    CHECK(pSysKey((HANDLE)1, &hk, NULL, NULL) == APPMODEL_ERROR_NO_PACKAGE_ && hk == NULL, "GetSystemAppDataKey");
    CHECK(pSysKey(NULL, &hk, NULL, NULL) == ERROR_INVALID_HANDLE, "GetSystemAppDataKey NULL handle");

    /* SystemMetadataPath* */
    len = 256;
    CHECK(pMeta(&len, buf) == ERROR_SUCCESS && wcsstr(buf, L"AppRepository") != NULL, "GetSystemMetadataPath");
    len = 256;
    CHECK(pMetaPkg(full, &len, buf) == ERROR_SUCCESS && wcsstr(buf, full) != NULL, "GetSystemMetadataPathForPackage");
    len = 256;
    CHECK(pMetaFam(fam, &len, buf) == ERROR_SUCCESS && wcsstr(buf, fam) != NULL, "GetSystemMetadataPathForPackageFamily");

    /* ProductId conversions */
    const WCHAR *guid = L"{11111111-2222-3333-4444-555555555555}";
    BYTE raw[64];
    len = 256;
    void *sid_out = NULL;
    CHECK(pProdFromFam(fam, buf) == ERROR_NOT_FOUND, "ProductIdFromPackageFamilyName");
    CHECK(pFamFromProd(guid, &len, buf) == ERROR_NOT_FOUND, "PackageFamilyNameFromProductId");
    CHECK(pFullFromProd(guid, &len, buf, NULL, NULL) == ERROR_NOT_FOUND, "PackageFullNameFromProductId");
    CHECK(pPraidFromProd(guid, &len, buf) == ERROR_NOT_FOUND, "PackageRelativeApplicationIdFromProductId");
    CHECK(pAumidFromProd(guid, &len, buf) == ERROR_NOT_FOUND, "ApplicationUserModelIdFromProductId");
    len = 64;
    CHECK(pIdFromProd(guid, 0, &len, raw, NULL, NULL) == ERROR_NOT_FOUND, "PackageIdFromProductId");
    CHECK(pSidFromProd(guid, &sid_out) == ERROR_NOT_FOUND && sid_out == NULL, "PackageSidFromProductId");
    CHECK(GetLastError() == 0x79BDFu, "Group 5 APIs preserved LastError");
}

#ifdef __i386__
static int check_stdcall_pop(void *fn, int nargs, uintptr_t a0, uintptr_t a1, uintptr_t a2,
                             uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6)
{
    uintptr_t args[7] = { a0, a1, a2, a3, a4, a5, a6 };
    uintptr_t esp_before = 0, esp_after = 0;
    __asm__ __volatile__ (
        "movl %%esp, %0\n\t"
        "movl %3, %%ecx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "decl %%ecx\n\t"
        "pushl (%4, %%ecx, 4)\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "call *%2\n\t"
        "movl %%esp, %1\n\t"
        "movl %0, %%esp\n\t"
        : "=&m"(esp_before), "=&m"(esp_after)
        : "r"(fn), "m"(nargs), "r"(args)
        : "eax", "ecx", "edx", "cc", "memory"
    );
    return esp_before == esp_after;
}

static void test_i386_stdcall_arity(void)
{
    printf("8. i386 stdcall ESP-pop balance checks\n");
    UINT32 u1 = 0, u2 = 0;
    ULONG ul = 0;
    UINT64 u64 = 0;
    void *ptr = NULL;
    HKEY hk = NULL;
    CHECK(check_stdcall_pop(get_kb("IncrementPackageStatusVersion"), 0, 0,0,0,0,0,0,0), "IncrementPackageStatusVersion@0");
    CHECK(check_stdcall_pop(get_kb("InvalidateAppModelVersionCache"), 0, 0,0,0,0,0,0,0), "InvalidateAppModelVersionCache@0");
    CHECK(check_stdcall_pop(get_kb("VerifyPackageFullName"), 1, 0,0,0,0,0,0,0), "VerifyPackageFullName@4");
    CHECK(check_stdcall_pop(get_kb("ClosePackageInfo"), 1, 0,0,0,0,0,0,0), "ClosePackageInfo@4");
    CHECK(check_stdcall_pop(get_kb("AppContainerFreeMemory"), 1, 0,0,0,0,0,0,0), "AppContainerFreeMemory@4");
    CHECK(check_stdcall_pop(get_kb("AppXFreeMemory"), 1, 0,0,0,0,0,0,0), "AppXFreeMemory@4");
    CHECK(check_stdcall_pop(get_kb("AppXReleaseAppXContext"), 1, 0,0,0,0,0,0,0), "AppXReleaseAppXContext@4");
    CHECK(check_stdcall_pop(get_kb("PsmIsValidKey"), 1, 0,0,0,0,0,0,0), "PsmIsValidKey@4");
    CHECK(check_stdcall_pop(get_kb("GetStagedPackageOrigin"), 2, 0, (uintptr_t)&u1, 0,0,0,0,0), "GetStagedPackageOrigin@8");
    CHECK(check_stdcall_pop(get_kb("AppXGetOSMaxVersionTested"), 2, 0, (uintptr_t)&u64, 0,0,0,0,0), "AppXGetOSMaxVersionTested@8");
    CHECK(check_stdcall_pop(get_kb("OpenPackageInfoByFullName"), 3, 0, 0, (uintptr_t)&ptr, 0,0,0,0), "OpenPackageInfoByFullName@12");
    CHECK(check_stdcall_pop(get_kb("CreateAppContainerToken"), 3, 0, 0, (uintptr_t)&ptr, 0,0,0,0), "CreateAppContainerToken@12");
    CHECK(check_stdcall_pop(get_kb("FormatApplicationUserModelId"), 4, 0, 0, (uintptr_t)&u1, 0, 0,0,0), "FormatApplicationUserModelId@16");
    CHECK(check_stdcall_pop(get_kb("GetAppContainerAce"), 4, 0, 0, 0, 0, 0,0,0), "GetAppContainerAce@16");
    CHECK(check_stdcall_pop(get_kb("OpenPackageInfoByFullNameForUser"), 4, 0, 0, 0, (uintptr_t)&ptr, 0,0,0), "OpenPackageInfoByFullNameForUser@16");
    CHECK(check_stdcall_pop(get_kb("GetSystemAppDataKey"), 4, 0, (uintptr_t)&hk, 0, 0, 0,0,0), "GetSystemAppDataKey@16");
    CHECK(check_stdcall_pop(get_kb("PsmCreateKey"), 4, 0, 0, 0, (uintptr_t)&ul, 0,0,0), "PsmCreateKey@16");
    CHECK(check_stdcall_pop(get_kb("GetPackageInfo"), 5, 0, 0, (uintptr_t)&u1, 0, 0, 0,0), "GetPackageInfo@20");
    CHECK(check_stdcall_pop(get_kb("ParseApplicationUserModelId"), 5, 0, (uintptr_t)&u1, 0, (uintptr_t)&u2, 0, 0,0), "ParseApplicationUserModelId@20");
    CHECK(check_stdcall_pop(get_kb("GetAppContainerNamedObjectPath"), 5, 0, 0, 0, 0, (uintptr_t)&ul, 0,0), "GetAppContainerNamedObjectPath@20");
    CHECK(check_stdcall_pop(get_kb("PsmCreateKeyWithDynamicId"), 5, 0, 0, 0, 0, (uintptr_t)&ul, 0,0), "PsmCreateKeyWithDynamicId@20");
    CHECK(check_stdcall_pop(get_kb("FindPackagesByPackageFamily"), 7, 0, 0, (uintptr_t)&u1, 0, (uintptr_t)&u2, 0, 0), "FindPackagesByPackageFamily@28");
}
#endif

int main(void)
{
    test_resolution_and_hygiene();
    test_identity_verify_parse_format();
    test_unpackaged_proc_and_token();
    test_package_info_and_contexts();
    test_appcontainer_and_acl_and_appx();
    test_psm();
    test_status_folders_metadata_productid();
#ifdef __i386__
    test_i386_stdcall_arity();
#endif

    if (fails) {
        printf("KERNELBASE_APPMODEL_547 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("KERNELBASE_APPMODEL_547 OK\n");
    return 0;
}
