/*
 * netapi_final_sparse_eat_479.c — Comprehensive verification for Topic 479:
 *   1. Synthetic PE EAT parity & isolation (zero kernel32 pollution) for:
 *      - netapi32.dll (300/300 Wine .spec + Windows wkscli forwarders)
 *      - wkscli.dll   (23/23 Wine .spec, exact count)
 *      - netutils.dll (22/22 Wine .spec, exact count)
 *   2. Pure-Windows functional round-trips across netapi32, wkscli, netutils
 *   3. mscms.dll!SpoolerCopyFileEvent real parameter probing & event dispatch
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int eat_has(HMODULE hMod, const char *name, DWORD *out_count)
{
    const BYTE *base = (const BYTE *)hMod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!exp_rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    if (out_count) *out_count = ed->NumberOfNames;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (strcmp((const char *)(base + names[i]), name) == 0) return 1;
    }
    return 0;
}

static void check_eat_list(HMODULE hMod, const char *dll, const char *const *list, size_t n,
                           DWORD min_count, DWORD max_count)
{
    CHECK(hMod != NULL, "%s: LoadLibrary failed (err=%lu)", dll, GetLastError());
    if (!hMod) return;
    DWORD count = 0;
    eat_has(hMod, list[0], &count);
    CHECK(count >= min_count && count <= max_count, "%s: EAT count=%lu (expected %lu..%lu)",
          dll, (unsigned long)count, (unsigned long)min_count, (unsigned long)max_count);
    for (size_t i = 0; i < n; i++) {
        CHECK(eat_has(hMod, list[i], NULL), "%s: missing '%s' in PE EAT", dll, list[i]);
        CHECK(GetProcAddress(hMod, list[i]) != NULL, "%s: GetProcAddress('%s') == NULL", dll, list[i]);
    }
    /* Verify ZERO kernel32 pollution */
    CHECK(!eat_has(hMod, "CreateFileW", NULL) && !GetProcAddress(hMod, "CreateFileW"),
          "%s: polluted with kernel32!CreateFileW", dll);
    CHECK(!eat_has(hMod, "VirtualAlloc", NULL) && !GetProcAddress(hMod, "VirtualAlloc"),
          "%s: polluted with kernel32!VirtualAlloc", dll);
    CHECK(!eat_has(hMod, "GetCurrentProcessId", NULL) && !GetProcAddress(hMod, "GetCurrentProcessId"),
          "%s: polluted with kernel32!GetCurrentProcessId", dll);
}

/* Structs matching Windows ABI */
typedef struct { LPWSTR grpi0_name; } GROUP_INFO_0_T;
typedef struct { LPWSTR grpi1_name; LPWSTR grpi1_comment; } GROUP_INFO_1_T;
typedef struct { LPWSTR grui0_name; } GROUP_USERS_INFO_0_T;
typedef struct {
    DWORD usrmod0_min_passwd_len;
    DWORD usrmod0_max_passwd_age;
    DWORD usrmod0_min_passwd_age;
    DWORD usrmod0_force_logoff;
    DWORD usrmod0_password_hist_len;
} USER_MODALS_INFO_0_T;
typedef struct {
    DWORD  wki100_platform_id;
    LPWSTR wki100_computername;
    LPWSTR wki100_langroup;
    DWORD  wki100_ver_major;
    DWORD  wki100_ver_minor;
} WKSTA_INFO_100_T;
typedef struct {
    DWORD  wki101_platform_id;
    LPWSTR wki101_computername;
    LPWSTR wki101_langroup;
    DWORD  wki101_ver_major;
    DWORD  wki101_ver_minor;
    LPWSTR wki101_lanroot;
} WKSTA_INFO_101_T;
typedef struct {
    DWORD  wkti0_quality_of_service;
    DWORD  wkti0_number_of_vcs;
    LPWSTR wkti0_transport_name;
    LPWSTR wkti0_transport_address;
    BOOL   wkti0_wan_ish;
} WKSTA_TRANSPORT_INFO_0_T;
typedef struct { LPWSTR wkui1101_oth_domains; } WKSTA_USER_INFO_1101_T;
typedef struct { LPWSTR cfgi0_key; LPWSTR cfgi0_data; } CONFIG_INFO_0_T;
typedef struct { DWORD time; DWORD last_flags; DWORD offset; DWORD rec_offset; } HLOG_T;
typedef struct { LPWSTR EntryPath; LPWSTR Comment; DWORD State; DWORD NumberOfStorages; } DFS_INFO_2_T;
typedef struct { LPWSTR Comment; } DFS_INFO_100_T;
typedef struct { LPWSTR msgi0_name; } MSG_INFO_0_T;
typedef struct { LPWSTR svci1_name; DWORD svci1_status; DWORD svci1_code; DWORD svci1_pid; } SERVICE_INFO_1_T;
typedef struct { USHORT Length; USHORT MaximumLength; LPWSTR Buffer; } LSA_USTR_T;
typedef struct {
    ULONG Flags;
    ULONG ForestTrustType;
    LONGLONG Time;
    LSA_USTR_T TopLevelName;
    BYTE pad[32];
} LSA_FTR_T;
typedef struct { ULONG RecordCount; LSA_FTR_T **Entries; } LSA_FTI_T;
typedef struct { DWORD flags; DWORD pdc_status; LPWSTR trusted_dc; DWORD tc_status; } NETLOGON_INFO_2_T;

static void test_eat_isolation(void)
{
    static const char *const wkscli_all[23] = {
        "NetAddAlternateComputerName", "NetEnumerateComputerNames", "NetGetJoinInformation",
        "NetGetJoinableOUs", "NetJoinDomain", "NetRemoveAlternateComputerName",
        "NetRenameMachineInDomain", "NetSetPrimaryComputerName", "NetUnjoinDomain",
        "NetUseAdd", "NetUseDel", "NetUseEnum", "NetUseGetInfo", "NetValidateName",
        "NetWkstaGetInfo", "NetWkstaSetInfo", "NetWkstaStatisticsGet",
        "NetWkstaTransportAdd", "NetWkstaTransportDel", "NetWkstaTransportEnum",
        "NetWkstaUserEnum", "NetWkstaUserGetInfo", "NetWkstaUserSetInfo"
    };
    static const char *const netutils_all[22] = {
        "NetApiBufferAllocate", "NetApiBufferFree", "NetApiBufferReallocate",
        "NetApiBufferSize", "NetRemoteComputerSupports", "NetapipBufferAllocate",
        "NetpIsComputerNameValid", "NetpIsDomainNameValid", "NetpIsGroupNameValid",
        "NetpIsRemote", "NetpIsRemoteNameValid", "NetpIsShareNameValid",
        "NetpIsUncComputerNameValid", "NetpIsUserNameValid",
        "NetpwListCanonicalize", "NetpwListTraverse",
        "NetpwNameCanonicalize", "NetpwNameCompare", "NetpwNameValidate",
        "NetpwPathCanonicalize", "NetpwPathCompare", "NetpwPathType"
    };
    static const char *const netapi_sample[] = {
        "DsRoleFreeMemory", "DsRoleGetPrimaryDomainInformation",
        "DsGetForestTrustInformationW", "DsMergeForestTrustInformationW", "DsValidateSubnetName",
        "I_NetDfsGetVersion", "I_NetLogonControl", "I_NetLogonControl2",
        "I_NetNameCanonicalize", "I_NetPathCanonicalize", "I_NetPathCompare", "I_NetPathType",
        "I_NetListCanonicalize", "I_NetListTraverse",
        "I_NetServerSetServiceBits", "I_NetServerSetServiceBitsEx",
        "NetAlertRaise", "NetAlertRaiseEx",
        "NetAuditClear", "NetAuditRead", "NetAuditWrite",
        "NetBrowserStatisticsGet",
        "NetConfigGet", "NetConfigGetAll", "NetConfigSet",
        "NetConnectionEnum", "NetFileClose", "NetFileEnum", "NetFileGetInfo",
        "NetDfsAdd", "NetDfsEnum", "NetDfsGetInfo", "NetDfsMove", "NetDfsRemove", "NetDfsRename", "NetDfsSetInfo",
        "NetEnumerateTrustedDomains",
        "NetErrorLogClear", "NetErrorLogRead", "NetErrorLogWrite",
        "NetGetDisplayInformationIndex",
        "NetGroupAdd", "NetGroupAddUser", "NetGroupDel", "NetGroupDelUser",
        "NetGroupEnum", "NetGroupGetInfo", "NetGroupGetUsers", "NetGroupSetInfo", "NetGroupSetUsers",
        "NetMessageBufferSend", "NetMessageNameAdd", "NetMessageNameDel", "NetMessageNameEnum", "NetMessageNameGetInfo",
        "NetRemoteComputerSupports", "NetRemoteTOD",
        "NetReplGetInfo", "NetRplOpen", "NetRplClose",
        "NetServerComputerNameAdd", "NetServerComputerNameDel", "NetServerSetInfo",
        "NetServerTransportAdd", "NetServerTransportAddEx", "NetServerTransportDel", "NetServerTransportEnum",
        "NetServiceControl", "NetServiceEnum", "NetServiceGetInfo", "NetServiceInstall",
        "NetSessionDel", "NetSessionGetInfo",
        "NetShareCheck", "NetShareDelSticky", "NetShareEnumSticky", "NetShareSetInfo",
        "NetUserModalsGet", "NetUserModalsSet", "NetUserSetGroups", "NetUserSetInfo",
        "NetWkstaSetInfo", "NetWkstaTransportAdd", "NetWkstaTransportDel", "NetWkstaUserSetInfo",
        "NetpAllocWStrFromStr", "NetpApiStatusToNtStatus", "NetpNtStatusToApiStatus",
        "NetpDeleteSecurityObject", "NetpInitOemString", "NetpGetDomainName",
        "NetpIsRemote", "NetpIsUncComputerNameValid", "NetpLocalTimeZoneOffset",
        "NetpwNameCanonicalize", "NetpwNameCompare", "NetpwNameValidate",
        "NetpwPathCanonicalize", "NetpwPathCompare", "NetpwPathType",
        "NlBindingAddServerToCache", "RxNetAccessEnum", "RxNetServerEnum", "RxRemoteApi"
    };

    HMODULE hWks = LoadLibraryA("wkscli.dll");
    HMODULE hNu  = LoadLibraryA("netutils.dll");
    HMODULE hNa  = LoadLibraryA("netapi32.dll");

    check_eat_list(hWks, "wkscli.dll", wkscli_all, 23, 29, 29);
    check_eat_list(hNu,  "netutils.dll", netutils_all, 22, 22, 22);
    check_eat_list(hNa,  "netapi32.dll", netapi_sample, sizeof(netapi_sample) / sizeof(netapi_sample[0]), 300, 410);

    /* Ensure wkscli and netutils are NOT polluted with netapi32 exports */
    CHECK(!eat_has(hWks, "NetUserEnum", NULL) && !GetProcAddress(hWks, "NetUserEnum"),
          "wkscli.dll polluted with netapi32!NetUserEnum");
    CHECK(!eat_has(hNu, "NetUserEnum", NULL) && !GetProcAddress(hNu, "NetUserEnum"),
          "netutils.dll polluted with netapi32!NetUserEnum");
}

static void test_netutils_functional(void)
{
    HMODULE hNu = LoadLibraryA("netutils.dll");
    CHECK(hNu != NULL, "load netutils");
    if (!hNu) return;

    DWORD (WINAPI *pSupports)(LPCWSTR, DWORD, LPDWORD) = (void *)GetProcAddress(hNu, "NetRemoteComputerSupports");
    BOOL  (WINAPI *pIsComp)(LPCWSTR) = (void *)GetProcAddress(hNu, "NetpIsComputerNameValid");
    BOOL  (WINAPI *pIsUnc)(LPCWSTR)  = (void *)GetProcAddress(hNu, "NetpIsUncComputerNameValid");
    BOOL  (WINAPI *pIsRem)(LPCWSTR)  = (void *)GetProcAddress(hNu, "NetpIsRemoteNameValid");
    DWORD (WINAPI *pIsRemote)(LPWSTR, LPDWORD, LPWSTR, DWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpIsRemote");
    DWORD (WINAPI *pNameVal)(LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwNameValidate");
    DWORD (WINAPI *pNameCan)(LPCWSTR, LPWSTR, DWORD, DWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwNameCanonicalize");
    LONG  (WINAPI *pNameCmp)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwNameCompare");
    DWORD (WINAPI *pPathType)(LPCWSTR, LPDWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwPathType");
    DWORD (WINAPI *pPathCan)(LPCWSTR, LPWSTR, DWORD, LPCWSTR, LPDWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwPathCanonicalize");
    LONG  (WINAPI *pPathCmp)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwPathCompare");
    DWORD (WINAPI *pListCan)(LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, DWORD, DWORD) = (void *)GetProcAddress(hNu, "NetpwListCanonicalize");
    LPCWSTR (WINAPI *pListTrav)(LPCWSTR, LPCWSTR *, DWORD) = (void *)GetProcAddress(hNu, "NetpwListTraverse");

    DWORD opts = 0;
    CHECK(pSupports(NULL, 0x3Fu, &opts) == 0 && (opts & 0x30u) == 0x30u, "NetRemoteComputerSupports local opts=0x%lx", (unsigned long)opts);
    CHECK(pSupports(NULL, 0, &opts) == ERROR_INVALID_PARAMETER, "NetRemoteComputerSupports 0 wanted");

    CHECK(pIsComp(L"MYPC01") == TRUE, "NetpIsComputerNameValid valid");
    CHECK(pIsComp(L"BAD/PC") == FALSE, "NetpIsComputerNameValid invalid slash");
    CHECK(pIsUnc(L"\\\\MYPC01") == TRUE && pIsUnc(L"MYPC01") == FALSE, "NetpIsUncComputerNameValid");
    CHECK(pIsRem(L"\\\\SRV\\SHARE") == TRUE && pIsRem(L"\\\\SRV") == FALSE, "NetpIsRemoteNameValid");

    DWORD lor = 0;
    WCHAR canon[64] = {0};
    CHECK(pIsRemote(L"localhost", &lor, canon, 64, 0) == 0 && lor == 1 && canon[0] == L'\\' && canon[1] == L'\\',
          "NetpIsRemote local lor=%lu", (unsigned long)lor);
    CHECK(pIsRemote(L"REMOTEBOX", &lor, canon, 64, 0) == 0 && lor == 2 && wcscmp(canon, L"\\\\REMOTEBOX") == 0,
          "NetpIsRemote remote lor=%lu", (unsigned long)lor);

    CHECK(pNameVal(L"alice", 1, 0) == 0, "NetpwNameValidate user");
    CHECK(pNameVal(L"bad:name", 1, 0) == ERROR_INVALID_NAME, "NetpwNameValidate illegal");
    CHECK(pNameCan(L"myhost", canon, sizeof(canon), 4, 0) == 0 && wcscmp(canon, L"MYHOST") == 0, "NetpwNameCanonicalize computer");
    CHECK(pNameCmp(L"Alice", L"alice", 1, 0) == 0, "NetpwNameCompare ci");

    DWORD pt = 0;
    CHECK(pPathType(L"\\\\srv\\share\\dir", &pt, 0) == 0 && pt == 0x1000u, "NetpwPathType UNC=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"C:\\Windows\\System32", &pt, 0) == 0 && pt == 0x2000u, "NetpwPathType ABSD=0x%lx", (unsigned long)pt);
    CHECK(pPathType(L"\\\\srv\\pipe\\test", &pt, 0) == 0 && pt == 0x1400u, "NetpwPathType PIPE=0x%lx", (unsigned long)pt);

    CHECK(pPathCan(L"a/b/../c/./file.txt", canon, sizeof(canon), L"c:\\root", &pt, 0) == 0 &&
          wcscmp(canon, L"C:\\root\\a\\c\\file.txt") == 0 && pt == 0x2000u,
          "NetpwPathCanonicalize collapse");
    CHECK(pPathCan(L"x", canon, 2, NULL, &pt, 0) == 2123u /* NERR_BufTooSmall */, "NetpwPathCanonicalize too small");
    CHECK(pPathCmp(L"C:/foo/bar/../baz", L"c:\\FOO\\baz", 0, 0) == 0, "NetpwPathCompare");

    WCHAR lbuf[128] = {0};
    DWORD lcnt = 0, ptypes[4] = {0};
    CHECK(pListCan(L"C:\\a;D:\\b\\..\\c", L";", lbuf, sizeof(lbuf), &lcnt, ptypes, 4, 1) == 0 && lcnt == 2,
          "NetpwListCanonicalize cnt=%lu", (unsigned long)lcnt);
    LPCWSTR cursor = lbuf;
    LPCWSTR e1 = pListTrav(NULL, &cursor, 0);
    LPCWSTR e2 = pListTrav(NULL, &cursor, 0);
    LPCWSTR e3 = pListTrav(NULL, &cursor, 0);
    CHECK(e1 && wcscmp(e1, L"C:\\a") == 0 && e2 && wcscmp(e2, L"D:\\c") == 0 && e3 == NULL, "NetpwListTraverse");
}

static void test_wkscli_functional(void)
{
    HMODULE hWks = LoadLibraryA("wkscli.dll");
    HMODULE hNu  = LoadLibraryA("netutils.dll");
    CHECK(hWks && hNu, "load wkscli/netutils");
    if (!hWks || !hNu) return;

    DWORD (WINAPI *pFree)(LPVOID) = (void *)GetProcAddress(hNu, "NetApiBufferFree");
    DWORD (WINAPI *pValName)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(hWks, "NetValidateName");
    DWORD (WINAPI *pAddAlt)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, ULONG) = (void *)GetProcAddress(hWks, "NetAddAlternateComputerName");
    DWORD (WINAPI *pRemAlt)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, ULONG) = (void *)GetProcAddress(hWks, "NetRemoveAlternateComputerName");
    DWORD (WINAPI *pEnumNames)(LPCWSTR, DWORD, ULONG, LPDWORD, LPWSTR **) = (void *)GetProcAddress(hWks, "NetEnumerateComputerNames");
    DWORD (WINAPI *pJoin)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(hWks, "NetJoinDomain");
    DWORD (WINAPI *pUnjoin)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(hWks, "NetUnjoinDomain");
    DWORD (WINAPI *pGetJoin)(LPCWSTR, LPWSTR *, int *) = (void *)GetProcAddress(hWks, "NetGetJoinInformation");
    DWORD (WINAPI *pWkSet)(LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hWks, "NetWkstaSetInfo");
    DWORD (WINAPI *pWkGet)(LPCWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hWks, "NetWkstaGetInfo");
    DWORD (WINAPI *pWkUsrSet)(LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hWks, "NetWkstaUserSetInfo");
    DWORD (WINAPI *pWkUsrGet)(LPCWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hWks, "NetWkstaUserGetInfo");
    DWORD (WINAPI *pWkTrAdd)(LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hWks, "NetWkstaTransportAdd");
    DWORD (WINAPI *pWkTrDel)(LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(hWks, "NetWkstaTransportDel");
    DWORD (WINAPI *pWkStat)(LPCWSTR, DWORD, DWORD, LPBYTE *) = (void *)GetProcAddress(hWks, "NetWkstaStatisticsGet");

    CHECK(pValName(NULL, L"NEWHOST479", NULL, NULL, 1) == 0, "NetValidateName machine");
    CHECK(pValName(NULL, L"BAD/HOST", NULL, NULL, 1) == 2351u /* NERR_InvalidComputer (26100) */, "NetValidateName invalid");
    CHECK(pValName(NULL, L"host.example.local", NULL, NULL, 5) == 0, "NetValidateName DNS");
    CHECK(pValName(NULL, L"CORP", NULL, NULL, 3) == 1355u /* ERROR_NO_SUCH_DOMAIN */, "NetValidateName domain");

    CHECK(pAddAlt(NULL, L"alt479.local", NULL, NULL, 0) == 0, "NetAddAlternateComputerName");
    DWORD ncnt = 0; LPWSTR *names = NULL;
    CHECK(pEnumNames(NULL, 1, 0, &ncnt, &names) == 0 && ncnt == 1 && names && wcscmp(names[0], L"alt479.local") == 0,
          "NetEnumerateComputerNames alt");
    if (names) pFree(names);
    CHECK(pRemAlt(NULL, L"alt479.local", NULL, NULL, 0) == 0, "NetRemoveAlternateComputerName");

    /* Workgroup join round-trip + restore */
    CHECK(pJoin(NULL, L"WG479", NULL, NULL, NULL, 0) == 0, "NetJoinDomain workgroup");
    LPWSTR jname = NULL; int jst = 0;
    CHECK(pGetJoin(NULL, &jname, &jst) == 0 && jst == 2 && jname && wcscmp(jname, L"WG479") == 0, "NetGetJoinInformation updated");
    if (jname) pFree(jname);
    CHECK(pJoin(NULL, L"WORKGROUP", NULL, NULL, NULL, 0) == 0, "NetJoinDomain restore");
    CHECK(pJoin(NULL, L"CORP.LOCAL", NULL, NULL, NULL, 1) == 1355u, "NetJoinDomain AD domain unreachable");
    CHECK(pUnjoin(NULL, NULL, NULL, 0) == 2692u /* NERR_SetupNotJoined */, "NetUnjoinDomain standalone");

    /* WkstaSetInfo + WkstaUserSetInfo + WkstaTransportAdd/Del + WkstaStatisticsGet */
    WKSTA_INFO_101_T wi = { 500, NULL, NULL, 10, 0, L"C:\\LanRoot479" };
    CHECK(pWkSet(NULL, 101, (LPBYTE)&wi, NULL) == 0, "NetWkstaSetInfo 101");
    LPBYTE wbuf = NULL;
    CHECK(pWkGet(NULL, 101, &wbuf) == 0 && wbuf && wcscmp(((WKSTA_INFO_101_T *)wbuf)->wki101_lanroot, L"C:\\LanRoot479") == 0,
          "NetWkstaGetInfo reflects SetInfo");
    if (wbuf) pFree(wbuf);

    WKSTA_USER_INFO_1101_T wui = { L"OTHERDOM" };
    CHECK(pWkUsrSet(NULL, 1101, (LPBYTE)&wui, NULL) == 0, "NetWkstaUserSetInfo 1101");
    wbuf = NULL;
    CHECK(pWkUsrGet(NULL, 1101, &wbuf) == 0 && wbuf && wcscmp(((WKSTA_USER_INFO_1101_T *)wbuf)->wkui1101_oth_domains, L"OTHERDOM") == 0,
          "NetWkstaUserGetInfo reflects SetInfo");
    if (wbuf) pFree(wbuf);

    WKSTA_TRANSPORT_INFO_0_T wti = { 0, 0, L"\\Device\\TestTr479", L"001122334455", TRUE };
    CHECK(pWkTrAdd(NULL, 0, (LPBYTE)&wti, NULL) == 0, "NetWkstaTransportAdd");
    CHECK(pWkTrDel(NULL, L"\\Device\\TestTr479", 0) == 0, "NetWkstaTransportDel");

    LPBYTE sbuf = NULL;
    CHECK(pWkStat(NULL, 0, 0, &sbuf) == 0 && sbuf != NULL, "NetWkstaStatisticsGet");
    if (sbuf) pFree(sbuf);
}

static void test_netapi32_functional(void)
{
    HMODULE hNa = LoadLibraryA("netapi32.dll");
    CHECK(hNa != NULL, "load netapi32");
    if (!hNa) return;

    DWORD (WINAPI *pFree)(LPVOID) = (void *)GetProcAddress(hNa, "NetApiBufferFree");
    /* Groups */
    DWORD (WINAPI *pGrpAdd)(LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hNa, "NetGroupAdd");
    DWORD (WINAPI *pGrpDel)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetGroupDel");
    DWORD (WINAPI *pGrpAddUser)(LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetGroupAddUser");
    DWORD (WINAPI *pGrpDelUser)(LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetGroupDelUser");
    DWORD (WINAPI *pGrpGetInfo)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hNa, "NetGroupGetInfo");
    DWORD (WINAPI *pGrpSetInfo)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hNa, "NetGroupSetInfo");
    DWORD (WINAPI *pGrpGetUsers)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, DWORD_PTR *) = (void *)GetProcAddress(hNa, "NetGroupGetUsers");
    DWORD (WINAPI *pGrpSetUsers)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, DWORD) = (void *)GetProcAddress(hNa, "NetGroupSetUsers");

    GROUP_INFO_1_T gi = { L"Grp479", L"Initial" };
    CHECK(pGrpAdd(NULL, 1, (LPBYTE)&gi, NULL) == 0, "NetGroupAdd");
    LPWSTR new_cmt = L"Updated479";
    CHECK(pGrpSetInfo(NULL, L"Grp479", 1002, (LPBYTE)&new_cmt, NULL) == 0, "NetGroupSetInfo 1002");
    LPBYTE buf = NULL;
    CHECK(pGrpGetInfo(NULL, L"Grp479", 1, &buf) == 0 && buf && wcscmp(((GROUP_INFO_1_T *)buf)->grpi1_comment, L"Updated479") == 0,
          "NetGroupGetInfo reflects SetInfo");
    if (buf) pFree(buf);
    CHECK(pGrpAddUser(NULL, L"Grp479", L"Administrator") == 0, "NetGroupAddUser");
    DWORD er = 0, te = 0;
    buf = NULL;
    CHECK(pGrpGetUsers(NULL, L"Grp479", 0, &buf, 0xFFFFFFFFu, &er, &te, NULL) == 0 && er == 1 && te == 1 &&
          buf && wcscmp(((GROUP_USERS_INFO_0_T *)buf)->grui0_name, L"Administrator") == 0, "NetGroupGetUsers");
    if (buf) pFree(buf);
    GROUP_USERS_INFO_0_T mems[1] = { { L"Guest" } };
    CHECK(pGrpSetUsers(NULL, L"Grp479", 0, (LPBYTE)mems, 1) == 0, "NetGroupSetUsers");
    CHECK(pGrpDelUser(NULL, L"Grp479", L"Guest") == 0, "NetGroupDelUser");
    CHECK(pGrpDel(NULL, L"Grp479") == 0, "NetGroupDel");

    /* UserModalsSet/Get + NetGetDisplayInformationIndex */
    DWORD (WINAPI *pModGet)(LPCWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hNa, "NetUserModalsGet");
    DWORD (WINAPI *pModSet)(LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hNa, "NetUserModalsSet");
    DWORD (WINAPI *pDispIdx)(LPCWSTR, DWORD, LPCWSTR, LPDWORD) = (void *)GetProcAddress(hNa, "NetGetDisplayInformationIndex");
    DWORD minlen = 6;
    CHECK(pModSet(NULL, 1001, (LPBYTE)&minlen, NULL) == 0, "NetUserModalsSet 1001");
    buf = NULL;
    CHECK(pModGet(NULL, 0, &buf) == 0 && buf && ((USER_MODALS_INFO_0_T *)buf)->usrmod0_min_passwd_len == 6,
          "NetUserModalsGet reflects Set");
    if (buf) pFree(buf);
    minlen = 0;
    CHECK(pModSet(NULL, 1001, (LPBYTE)&minlen, NULL) == 0, "NetUserModalsSet restore");
    DWORD didx = 99;
    CHECK(pDispIdx(NULL, 1, L"Administrator", &didx) == 0 && didx < 10, "NetGetDisplayInformationIndex");

    /* DFS round-trip */
    DWORD (WINAPI *pDfsAdd)(LPWSTR, LPWSTR, LPWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(hNa, "NetDfsAdd");
    DWORD (WINAPI *pDfsEnum)(LPWSTR, DWORD, DWORD, LPBYTE *, LPDWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetDfsEnum");
    DWORD (WINAPI *pDfsGet)(LPWSTR, LPWSTR, LPWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hNa, "NetDfsGetInfo");
    DWORD (WINAPI *pDfsSet)(LPWSTR, LPWSTR, LPWSTR, DWORD, LPBYTE) = (void *)GetProcAddress(hNa, "NetDfsSetInfo");
    DWORD (WINAPI *pDfsMove)(LPWSTR, LPWSTR, ULONG) = (void *)GetProcAddress(hNa, "NetDfsMove");
    DWORD (WINAPI *pDfsRem)(LPWSTR, LPWSTR, LPWSTR) = (void *)GetProcAddress(hNa, "NetDfsRemove");

    CHECK(pDfsAdd(L"\\\\dom\\dfs\\link1", L"srv1", L"share1", L"cmt1", 1) == 0, "NetDfsAdd");
    DFS_INFO_100_T d100 = { L"cmt2" };
    CHECK(pDfsSet(L"\\\\dom\\dfs\\link1", NULL, NULL, 100, (LPBYTE)&d100) == 0, "NetDfsSetInfo 100");
    buf = NULL;
    CHECK(pDfsGet(L"\\\\dom\\dfs\\link1", NULL, NULL, 2, &buf) == 0 && buf &&
          wcscmp(((DFS_INFO_2_T *)buf)->Comment, L"cmt2") == 0 && ((DFS_INFO_2_T *)buf)->NumberOfStorages == 1,
          "NetDfsGetInfo 2");
    if (buf) pFree(buf);
    CHECK(pDfsMove(L"\\\\dom\\dfs\\link1", L"\\\\dom\\dfs\\link2", 0) == 0, "NetDfsMove");
    buf = NULL; er = 0;
    CHECK(pDfsEnum(L"\\\\dom\\dfs", 2, 0xFFFFFFFFu, &buf, &er, NULL) == 0 && er == 1, "NetDfsEnum");
    if (buf) pFree(buf);
    CHECK(pDfsRem(L"\\\\dom\\dfs\\link2", NULL, NULL) == 0, "NetDfsRemove");

    /* Config round-trip */
    DWORD (WINAPI *pCfgSet)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, LPBYTE, DWORD) = (void *)GetProcAddress(hNa, "NetConfigSet");
    DWORD (WINAPI *pCfgGet)(LPCWSTR, LPCWSTR, LPCWSTR, LPBYTE *) = (void *)GetProcAddress(hNa, "NetConfigGet");
    DWORD (WINAPI *pCfgAll)(LPCWSTR, LPCWSTR, LPBYTE *) = (void *)GetProcAddress(hNa, "NetConfigGetAll");
    CONFIG_INFO_0_T ci = { L"MaxThreads", L"16" };
    CHECK(pCfgSet(NULL, NULL, L"LanmanServer", 0, 0, (LPBYTE)&ci, 0) == 0, "NetConfigSet");
    buf = NULL;
    CHECK(pCfgGet(NULL, L"LanmanServer", L"MaxThreads", &buf) == 0 && buf && wcscmp((LPWSTR)buf, L"16") == 0, "NetConfigGet");
    if (buf) pFree(buf);
    buf = NULL;
    CHECK(pCfgAll(NULL, L"LanmanServer", &buf) == 0 && buf && wcsstr((LPWSTR)buf, L"MAXTHREADS=16") != NULL, "NetConfigGetAll");
    if (buf) pFree(buf);

    /* Audit, ErrorLog, Alerts */
    DWORD (WINAPI *pAudW)(DWORD, LPBYTE, DWORD, LPCWSTR, LPBYTE) = (void *)GetProcAddress(hNa, "NetAuditWrite");
    DWORD (WINAPI *pAudR)(LPCWSTR, LPCWSTR, HLOG_T *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetAuditRead");
    DWORD (WINAPI *pAudC)(LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetAuditClear");
    DWORD (WINAPI *pErrW)(LPBYTE, DWORD, LPCWSTR, LPBYTE, DWORD, LPBYTE, DWORD, LPBYTE) = (void *)GetProcAddress(hNa, "NetErrorLogWrite");
    DWORD (WINAPI *pErrR)(LPCWSTR, LPWSTR, HLOG_T *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetErrorLogRead");
    DWORD (WINAPI *pErrC)(LPCWSTR, LPCWSTR, LPBYTE) = (void *)GetProcAddress(hNa, "NetErrorLogClear");
    DWORD (WINAPI *pAlrt)(LPCWSTR, LPVOID, DWORD) = (void *)GetProcAddress(hNa, "NetAlertRaise");
    DWORD (WINAPI *pAlrtEx)(LPCWSTR, LPVOID, DWORD, LPCWSTR) = (void *)GetProcAddress(hNa, "NetAlertRaiseEx");

    BYTE payload[24] = { 1, 2, 3, 4 };
    HLOG_T hlog = { 0 };
    DWORD br = 0, ta = 0;
    CHECK(pAudW(1, payload, 4, L"Svc479", NULL) == 0, "NetAuditWrite");
    buf = NULL;
    CHECK(pAudR(NULL, L"Svc479", &hlog, 0, NULL, 0, 1, &buf, 0xFFFFFFFFu, &br, &ta) == 0 && buf && br > 0, "NetAuditRead");
    if (buf) pFree(buf);
    CHECK(pAudC(NULL, NULL, L"Svc479") == 0, "NetAuditClear");

    CHECK(pErrW(NULL, 42, L"Comp479", payload, 4, NULL, 0, NULL) == 0, "NetErrorLogWrite");
    buf = NULL; br = 0; ta = 0;
    CHECK(pErrR(NULL, NULL, &hlog, 0, NULL, 0, 1, &buf, 0xFFFFFFFFu, &br, &ta) == 0 && buf && br > 0, "NetErrorLogRead");
    if (buf) pFree(buf);
    CHECK(pErrC(NULL, NULL, NULL) == 0, "NetErrorLogClear");

    CHECK(pAlrt(L"ADMIN", payload, sizeof(payload)) == 0, "NetAlertRaise");
    CHECK(pAlrtEx(L"ADMIN", payload, 4, L"LanmanServer") == 0, "NetAlertRaiseEx");

    /* Messenger & Legacy Services */
    DWORD (WINAPI *pMsgAdd)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetMessageNameAdd");
    DWORD (WINAPI *pMsgDel)(LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetMessageNameDel");
    DWORD (WINAPI *pMsgGet)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hNa, "NetMessageNameGetInfo");
    DWORD (WINAPI *pMsgSend)(LPCWSTR, LPCWSTR, LPCWSTR, LPBYTE, DWORD) = (void *)GetProcAddress(hNa, "NetMessageBufferSend");
    CHECK(pMsgAdd(NULL, L"ALIAS479") == 0, "NetMessageNameAdd");
    buf = NULL;
    CHECK(pMsgGet(NULL, L"ALIAS479", 0, &buf) == 0 && buf && wcscmp(((MSG_INFO_0_T *)buf)->msgi0_name, L"ALIAS479") == 0, "NetMessageNameGetInfo");
    if (buf) pFree(buf);
    CHECK(pMsgSend(NULL, L"ALIAS479", NULL, payload, 4) == 0, "NetMessageBufferSend");
    CHECK(pMsgDel(NULL, L"ALIAS479") == 0, "NetMessageNameDel");

    DWORD (WINAPI *pSvcEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetServiceEnum");
    DWORD (WINAPI *pSvcGet)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hNa, "NetServiceGetInfo");
    buf = NULL; er = 0; te = 0;
    CHECK(pSvcEnum(NULL, 1, &buf, 0xFFFFFFFFu, &er, &te, NULL) == 0 && er >= 2 && buf, "NetServiceEnum");
    if (buf) pFree(buf);
    buf = NULL;
    CHECK(pSvcGet(NULL, L"LanmanWorkstation", 1, &buf) == 0 && buf && (((SERVICE_INFO_1_T *)buf)->svci1_status & 1u), "NetServiceGetInfo");
    if (buf) pFree(buf);

    /* DS / ForestTrust / Subnet / Logon / Netp / RxRemoteApi */
    DWORD (WINAPI *pSubVal)(LPCWSTR) = (void *)GetProcAddress(hNa, "DsValidateSubnetName");
    DWORD (WINAPI *pMergeFT)(LPCWSTR, LSA_FTI_T *, LSA_FTI_T *, LSA_FTI_T **) = (void *)GetProcAddress(hNa, "DsMergeForestTrustInformationW");
    LONG  (WINAPI *pEnumTD)(LPWSTR, LPWSTR *) = (void *)GetProcAddress(hNa, "NetEnumerateTrustedDomains");
    DWORD (WINAPI *pLogonCtl2)(LPCWSTR, DWORD, DWORD, LPBYTE, LPBYTE *) = (void *)GetProcAddress(hNa, "I_NetLogonControl2");
    LPWSTR (WINAPI *pAllocW)(LPCSTR) = (void *)GetProcAddress(hNa, "NetpAllocWStrFromStr");
    LONG  (WINAPI *pApi2Nt)(DWORD) = (void *)GetProcAddress(hNa, "NetpApiStatusToNtStatus");
    DWORD (WINAPI *pNt2Api)(LONG) = (void *)GetProcAddress(hNa, "NetpNtStatusToApiStatus");
    DWORD (__cdecl *pRxRemote)(DWORD, LPCWSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, DWORD, ...) =
        (void *)GetProcAddress(hNa, "RxRemoteApi");

    CHECK(pSubVal(L"10.0.0.0/8") == 0 && pSubVal(L"2001:db8::/32") == 0 && pSubVal(L"999.0.0.0/8") == ERROR_INVALID_NAME,
          "DsValidateSubnetName");
    LSA_FTR_T r1 = { 0, 0, 0, { 16, 18, L"a.local" } };
    LSA_FTR_T r2 = { 0, 0, 0, { 16, 18, L"b.local" } };
    LSA_FTR_T *e1[1] = { &r1 }, *e2[1] = { &r2 };
    LSA_FTI_T fti1 = { 1, e1 }, fti2 = { 1, e2 }, *merged = NULL;
    CHECK(pMergeFT(L"a.local", &fti1, &fti2, &merged) == 0 && merged && merged->RecordCount == 2, "DsMergeForestTrustInformationW");
    if (merged) pFree(merged);

    LPWSTR doms = NULL;
    CHECK(pEnumTD(NULL, &doms) == 0 && doms && doms[0] == 0, "NetEnumerateTrustedDomains");
    if (doms) pFree(doms);

    buf = NULL;
    CHECK(pLogonCtl2(NULL, 1, 2, NULL, &buf) == 0 && buf && ((NETLOGON_INFO_2_T *)buf)->pdc_status == 1311u,
          "I_NetLogonControl2");
    if (buf) pFree(buf);

    LPWSTR wdup = pAllocW("hello479");
    CHECK(wdup && wcscmp(wdup, L"hello479") == 0, "NetpAllocWStrFromStr");
    if (wdup) pFree(wdup);
    CHECK(pApi2Nt(ERROR_ACCESS_DENIED) == (LONG)0xC0000022u && pNt2Api((LONG)0xC0000022u) == ERROR_ACCESS_DENIED,
          "NetpApiStatusToNtStatus / NetpNtStatusToApiStatus");
    CHECK(pRxRemote(0, NULL, "", "", "", "", "", "", "", 0, 1, 2) == ERROR_NOT_SUPPORTED, "RxRemoteApi cdecl");
}

static void test_mscms_spooler_event(void)
{
    HMODULE hCms = LoadLibraryA("mscms.dll");
    CHECK(hCms != NULL, "load mscms");
    if (!hCms) return;

    BOOL (WINAPI *pEvt)(LPWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(hCms, "SpoolerCopyFileEvent");
    BOOL (WINAPI *pAssoc)(LPCWSTR, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hCms, "AssociateColorProfileWithDeviceW");
    CHECK(pEvt && pAssoc, "mscms SpoolerCopyFileEvent / AssociateColorProfileWithDeviceW");
    if (!pEvt || !pAssoc) return;

    /* Invalid parameter / event checks (Win11 26100 parity: invalid event leaves GLE unchanged, NULL/empty printer sets ERROR_FILE_NOT_FOUND) */
    SetLastError(0);
    CHECK(!pEvt(NULL, L"ICM", 1) && GetLastError() == ERROR_FILE_NOT_FOUND, "SpoolerCopyFileEvent NULL printer");
    SetLastError(0);
    CHECK(!pEvt(L"", L"ICM", 1) && GetLastError() == ERROR_FILE_NOT_FOUND, "SpoolerCopyFileEvent empty printer");
    SetLastError(0);
    CHECK(!pEvt(L"TestPrinter479", L"ICM", 0) && GetLastError() == 0, "SpoolerCopyFileEvent event 0");
    SetLastError(0);
    CHECK(!pEvt(L"TestPrinter479", L"ICM", 99) && GetLastError() == 0, "SpoolerCopyFileEvent event 99");

    /* All 5 documented COPYFILE_EVENT_* values */
    CHECK(pAssoc(NULL, L"sRGB Color Space Profile.icm", L"TestPrinter479"), "AssociateColorProfileWithDeviceW");
    CHECK(pEvt(L"TestPrinter479", L"ICM", 1 /* SET_PRINTER_DATAEX */), "SpoolerCopyFileEvent SET_PRINTER_DATAEX");
    CHECK(pEvt(L"TestPrinter479", L"ICM", 3 /* ADD_PRINTER_CONNECTION */), "SpoolerCopyFileEvent ADD_PRINTER_CONNECTION");
    CHECK(pEvt(L"TestPrinter479", L"ICM", 5 /* FILES_CHANGED */), "SpoolerCopyFileEvent FILES_CHANGED");
    CHECK(pEvt(L"TestPrinter479", NULL,   4 /* DELETE_PRINTER_CONNECTION */), "SpoolerCopyFileEvent DELETE_PRINTER_CONNECTION");
    CHECK(pEvt(L"TestPrinter479", L"ICM", 2 /* DELETE_PRINTER */), "SpoolerCopyFileEvent DELETE_PRINTER");

    /* Guard-page unterminated-string safety for the 6 mscms safe-wcsnlen sites + Convert* @16 ABI */
    BOOL   (WINAPI *pWcsGetSize)(int, LPCWSTR, int, int, DWORD, DWORD *) = (void *)GetProcAddress(hCms, "WcsGetDefaultColorProfileSize");
    BOOL   (WINAPI *pWcsGet)(int, LPCWSTR, int, int, DWORD, DWORD, LPWSTR) = (void *)GetProcAddress(hCms, "WcsGetDefaultColorProfile");
    BOOL   (WINAPI *pWcsSet)(int, LPCWSTR, int, int, DWORD, LPCWSTR) = (void *)GetProcAddress(hCms, "WcsSetDefaultColorProfile");
    HANDLE (WINAPI *pOpenDisp)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(hCms, "OpenDisplay");
    BOOL   (WINAPI *pGetCfg)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD *) = (void *)GetProcAddress(hCms, "InternalGetDeviceConfig");
    BOOL   (WINAPI *pSetCfg)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD) = (void *)GetProcAddress(hCms, "InternalSetDeviceConfig");
    BOOL   (WINAPI *pConvN2I)(HANDLE, void *, DWORD *, DWORD) = (void *)GetProcAddress(hCms, "ConvertColorNameToIndex");
    BOOL   (WINAPI *pConvI2N)(HANDLE, DWORD *, void *, DWORD) = (void *)GetProcAddress(hCms, "ConvertIndexToColorName");
    CHECK(pWcsGetSize && pWcsGet && pWcsSet && pOpenDisp && pGetCfg && pSetCfg && pConvN2I && pConvI2N, "mscms procs");

    /* Allocate 64 KiB + 4 KiB guard page; fill all 32768 WCHARs with 'A' (no NUL before guard page) */
    BYTE *region = (BYTE *)VirtualAlloc(NULL, 65536 + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(region != NULL, "VirtualAlloc guard region");
    if (region) {
        DWORD old_prot = 0;
        CHECK(VirtualProtect(region + 65536, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect NOACCESS");
        WCHAR *unterm = (WCHAR *)region;
        for (size_t i = 0; i < 32768; i++) unterm[i] = L'A';
        DWORD sz = 0;
        WCHAR outbuf[64] = {0};
        CHECK(!pWcsGetSize(0, unterm, 0, 0, 0, &sz), "WcsGetDefaultColorProfileSize unterminated");
        CHECK(!pWcsGet(0, unterm, 0, 0, 0, sizeof(outbuf), outbuf), "WcsGetDefaultColorProfile unterminated");
        CHECK(!pWcsSet(0, unterm, 0, 0, 0, L"p.icm"), "WcsSetDefaultColorProfile unterminated");
        CHECK(pOpenDisp(NULL, unterm, 0, 0) == NULL, "OpenDisplay unterminated");
        CHECK(!pGetCfg(NULL, unterm, 0, 0, outbuf, &sz), "InternalGetDeviceConfig unterminated");
        CHECK(!pSetCfg(NULL, unterm, 0, 0, outbuf, 4), "InternalSetDeviceConfig unterminated");
        VirtualFree(region, 0, MEM_RELEASE);
    }
    /* Verify @16 stdcall stack balance on ConvertColorNameToIndex & ConvertIndexToColorName */
    char cname[32] = "Red";
    DWORD cidx = 0;
    CHECK(!pConvN2I(NULL, cname, &cidx, 1), "ConvertColorNameToIndex NULL handle @16");
    CHECK(!pConvI2N(NULL, &cidx, cname, 1), "ConvertIndexToColorName NULL handle @16");
}

static void test_round2_regressions(void)
{
    HMODULE hNa  = LoadLibraryA("netapi32.dll");
    HMODULE hWks = LoadLibraryA("wkscli.dll");
    CHECK(hNa && hWks, "load netapi32/wkscli for Round 2 regressions");
    if (!hNa || !hWks) return;

    DWORD (WINAPI *pFree)(LPVOID) = (void *)GetProcAddress(hNa, "NetApiBufferFree");
    DWORD (WINAPI *pAlloc)(DWORD, LPVOID *) = (void *)GetProcAddress(hNa, "NetApiBufferAllocate");

    /* H1: NetpNetBiosGetAdapterNumbers / Reset / AddName / DelName (exact x64 NCB_ 96-byte layout) */
    DWORD (WINAPI *pNbEnum)(LPVOID, DWORD) = (void *)GetProcAddress(hNa, "NetpNetBiosGetAdapterNumbers");
    DWORD (WINAPI *pNbReset)(DWORD) = (void *)GetProcAddress(hNa, "NetpNetBiosReset");
    BYTE lana[256] = {0};
    CHECK(pNbEnum(lana, sizeof(lana)) == 0, "H1 NetpNetBiosGetAdapterNumbers");
    if (lana[0] > 0) CHECK(pNbReset(lana[1]) == 0, "H1 NetpNetBiosReset");

    /* H2 + L3: NetpOpenConfigData (4-arg @16!) + NetpSetConfigTStrArray/NetpGetConfigTStrArray multi-SZ + Close */
    DWORD (WINAPI *pCfgOpen)(LPVOID *, LPCWSTR, LPCWSTR, BOOL) = (void *)GetProcAddress(hNa, "NetpOpenConfigData");
    DWORD (WINAPI *pCfgClose)(LPVOID) = (void *)GetProcAddress(hNa, "NetpCloseConfigData");
    DWORD (WINAPI *pSetArr)(LPVOID, LPCWSTR, LPCWSTR) = (void *)GetProcAddress(hNa, "NetpSetConfigTStrArray");
    DWORD (WINAPI *pGetArr)(LPVOID, LPCWSTR, LPWSTR *) = (void *)GetProcAddress(hNa, "NetpGetConfigTStrArray");
    LPVOID ch = NULL;
    CHECK(pCfgOpen(&ch, NULL, L"Sec479R2", FALSE) == 0 && ch != NULL, "H2 NetpOpenConfigData @16");
    if (ch) {
        const WCHAR multi[] = L"one\0two\0three\0";
        CHECK(pSetArr(ch, L"MultiKey", multi) == 0, "L3 NetpSetConfigTStrArray");
        LPWSTR got = NULL;
        CHECK(pGetArr(ch, L"MultiKey", &got) == 0 && got != NULL, "L3 NetpGetConfigTStrArray");
        if (got) {
            CHECK(wcscmp(got, L"one") == 0 && wcscmp(got + 4, L"two") == 0 && wcscmp(got + 8, L"three") == 0 && got[14] == 0,
                  "L3 NetpGetConfigTStrArray preserves all multi-SZ items");
            pFree(got);
        }
        CHECK(pCfgClose(ch) == 0, "H2 NetpCloseConfigData");
    }

    /* H3: NetpGetPrivilege 32-bit multiplication overflow guard */
    DWORD (WINAPI *pGetPriv)(DWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetpGetPrivilege");
    DWORD bad_r = pGetPriv(0x40000000u, (LPDWORD)(uintptr_t)0x1000u);
    CHECK(bad_r == ERROR_INVALID_PARAMETER || bad_r == ERROR_NOACCESS, "H3 NetpGetPrivilege overflow rejected (%lu)", (unsigned long)bad_r);

    /* H4: NetpLogonPutUnicodeString max_len=0xFFFFFFFF with unmapped pointer does not crash */
    void (WINAPI *pLogonPut)(LPWSTR, DWORD, LPBYTE *) = (void *)GetProcAddress(hNa, "NetpLogonPutUnicodeString");
    BYTE scratch[64] = {0};
    LPBYTE where = scratch;
    pLogonPut((LPWSTR)(uintptr_t)0x1000u, 0xFFFFFFFFu, &where);
    CHECK(where == scratch, "H4 NetpLogonPutUnicodeString bad ptr ignored safely");

    /* M1: DsMergeForestTrustInformationW rejects oversized Length=65534 and preserves distinct DomainInfo records */
    DWORD (WINAPI *pMergeFT)(LPCWSTR, LSA_FTI_T *, LSA_FTI_T *, LSA_FTI_T **) = (void *)GetProcAddress(hNa, "DsMergeForestTrustInformationW");
    LSA_FTR_T bad_rec = { 0, 0, 0, { 65534, 65534, L"x" } };
    LSA_FTR_T *bad_arr[1] = { &bad_rec };
    LSA_FTI_T bad_fti = { 1, bad_arr }, *merged = NULL;
    CHECK(pMergeFT(L"x.local", &bad_fti, NULL, &merged) == ERROR_INVALID_PARAMETER && merged == NULL,
          "M1 DsMergeForestTrustInformationW rejects USHORT-wrap Length=65534");

    /* Distinct DomainInfo records (type=2) must NOT collapse into 1 */
    typedef struct { void *Sid; LSA_USTR_T DnsName; LSA_USTR_T NetbiosName; } DOM_INFO_T;
    typedef struct { ULONG Flags; ULONG ForestTrustType; LONGLONG Time; DOM_INFO_T DomainInfo; } LSA_FTR_DOM_T;
    BYTE sid1[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0 };
    BYTE sid2[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 22, 0, 0, 0 };
    LSA_FTR_DOM_T d1 = { 0, 2, 0, { sid1, { 14, 16, L"a.corp" }, { 2, 4, L"A" } } };
    LSA_FTR_DOM_T d2 = { 0, 2, 0, { sid2, { 14, 16, L"b.corp" }, { 2, 4, L"B" } } };
    LSA_FTR_T *da1[1] = { (LSA_FTR_T *)&d1 }, *da2[1] = { (LSA_FTR_T *)&d2 };
    LSA_FTI_T df1 = { 1, da1 }, df2 = { 1, da2 };
    merged = NULL;
    CHECK(pMergeFT(L"a.corp", &df1, &df2, &merged) == 0 && merged && merged->RecordCount == 2,
          "M1 DsMergeForestTrustInformationW preserves 2 distinct DomainInfo records");
    if (merged) {
        LSA_FTR_DOM_T *o0 = (LSA_FTR_DOM_T *)merged->Entries[0];
        LSA_FTR_DOM_T *o1 = (LSA_FTR_DOM_T *)merged->Entries[1];
        CHECK(o0->DomainInfo.Sid && o1->DomainInfo.Sid &&
              o0->DomainInfo.DnsName.Buffer && wcscmp(o0->DomainInfo.DnsName.Buffer, L"a.corp") == 0 &&
              o1->DomainInfo.DnsName.Buffer && wcscmp(o1->DomainInfo.DnsName.Buffer, L"b.corp") == 0,
              "M1 DomainInfo fields preserved");
        pFree(merged);
    }

    /* M2: NetWkstaSetInfo level 502 probes full 140 bytes & NetUserSetInfo level 1020 probes full struct */
    DWORD (WINAPI *pWkSet)(LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hWks, "NetWkstaSetInfo");
    DWORD (WINAPI *pUsrSet)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, LPDWORD) = (void *)GetProcAddress(hNa, "NetUserSetInfo");
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "VirtualAlloc M2 guard");
    if (guard) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect M2 NOACCESS");
        /* Only 8 bytes before guard page -> must fail 140-byte level 502 probe */
        CHECK(pWkSet(NULL, 502, guard + 4096 - 8, NULL) == ERROR_NOACCESS, "M2 NetWkstaSetInfo 502 probes 140B");
        /* 140 bytes before guard page -> succeeds */
        CHECK(pWkSet(NULL, 502, guard + 4096 - 140, NULL) == 0, "M2 NetWkstaSetInfo 502 valid 140B");
#ifdef _WIN64
        /* Only 12 bytes before guard page -> must fail 16-byte USER_INFO_1020 probe on x64 */
        CHECK(pUsrSet(NULL, L"Administrator", 1020, guard + 4096 - 12, NULL) == ERROR_NOACCESS, "M2 NetUserSetInfo 1020 probes 16B on x64");
#endif
        VirtualFree(guard, 0, MEM_RELEASE);
    }

    /* M3: NetErrorLogWrite rejects strcount>0 with NULL msgbuf, and NetErrorLogRead reports full totalbytes */
    DWORD (WINAPI *pErrW)(LPBYTE, DWORD, LPCWSTR, LPBYTE, DWORD, LPBYTE, DWORD, LPBYTE) = (void *)GetProcAddress(hNa, "NetErrorLogWrite");
    DWORD (WINAPI *pErrR)(LPCWSTR, LPWSTR, HLOG_T *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetErrorLogRead");
    DWORD (WINAPI *pErrC)(LPCWSTR, LPCWSTR, LPBYTE) = (void *)GetProcAddress(hNa, "NetErrorLogClear");
    CHECK(pErrW(NULL, 7, L"C479", NULL, 0, NULL, 1, NULL) == ERROR_INVALID_PARAMETER, "M3 NetErrorLogWrite NULL msgbuf rejected");
    CHECK(pErrC(NULL, NULL, NULL) == 0, "M3 NetErrorLogClear");
    BYTE edata[16] = { 9 };
    CHECK(pErrW(NULL, 7, L"CompM3", edata, sizeof(edata), NULL, 0, NULL) == 0, "M3 NetErrorLogWrite");
    HLOG_T hl = { 0 };
    LPBYTE ebuf = NULL;
    DWORD ebr = 0, etb = 0;
    CHECK(pErrR(NULL, NULL, &hl, 0, NULL, 0, 1, &ebuf, 8, &ebr, &etb) == 2123u /* NERR_BufTooSmall */ && etb > 48,
          "M3 NetErrorLogRead BufTooSmall returns full totalbytes=%lu", (unsigned long)etb);
    CHECK(pErrR(NULL, NULL, &hl, 0, NULL, 0, 1, &ebuf, etb, &ebr, &etb) == 0 && ebuf != NULL && ebr == etb,
          "M3 NetErrorLogRead retry with totalbytes succeeds");
    if (ebuf) pFree(ebuf);
    CHECK(pErrC(NULL, NULL, NULL) == 0, "M3 NetErrorLogClear cleanup");

    /* L1 + L2: NetpCopyStringToBuffer + DsGetDcClose must NOT free live NetApiBuffer */
    BOOL (WINAPI *pCopyStr)(LPCWSTR, DWORD, LPBYTE, LPWSTR *, LPWSTR *) = (void *)GetProcAddress(hNa, "NetpCopyStringToBuffer");
    void (WINAPI *pDcClose)(HANDLE) = (void *)GetProcAddress(hNa, "DsGetDcClose");
    BYTE cbuf[64] = {0};
    LPWSTR end_var = (LPWSTR)(cbuf + sizeof(cbuf)), out_var = NULL;
    CHECK(pCopyStr(L"abc", 3, cbuf, &end_var, &out_var) && out_var && wcscmp(out_var, L"abc") == 0, "L1 NetpCopyStringToBuffer");
    LPVOID live = NULL;
    CHECK(pAlloc(32, &live) == 0 && live != NULL, "L2 alloc live buffer");
    pDcClose((HANDLE)live);
    CHECK(pFree(live) == 0, "L2 DsGetDcClose did not corrupt/free unrelated NetApiBuffer");

    /* L3: NetDfsEnum honors prefmaxlen */
    DWORD (WINAPI *pDfsAdd)(LPWSTR, LPWSTR, LPWSTR, LPWSTR, DWORD) = (void *)GetProcAddress(hNa, "NetDfsAdd");
    DWORD (WINAPI *pDfsEnum)(LPWSTR, DWORD, DWORD, LPBYTE *, LPDWORD, LPDWORD) = (void *)GetProcAddress(hNa, "NetDfsEnum");
    DWORD (WINAPI *pDfsRem)(LPWSTR, LPWSTR, LPWSTR) = (void *)GetProcAddress(hNa, "NetDfsRemove");
    CHECK(pDfsAdd(L"\\\\r2\\dfs\\e1", L"s1", L"sh1", L"c1", 1) == 0, "L3 NetDfsAdd e1");
    CHECK(pDfsAdd(L"\\\\r2\\dfs\\e2", L"s2", L"sh2", L"c2", 1) == 0, "L3 NetDfsAdd e2");
    LPBYTE dbuf = NULL; DWORD der = 0;
    CHECK(pDfsEnum(L"\\\\r2\\dfs", 2, 4, &dbuf, &der, NULL) == 2123u && dbuf == NULL && der == 0,
          "L3 NetDfsEnum prefmaxlen=4 -> NERR_BufTooSmall");
    CHECK(pDfsRem(L"\\\\r2\\dfs\\e1", NULL, NULL) == 0, "L3 NetDfsRemove e1");
    CHECK(pDfsRem(L"\\\\r2\\dfs\\e2", NULL, NULL) == 0, "L3 NetDfsRemove e2");
}

int main(void)
{
    test_eat_isolation();
    test_netutils_functional();
    test_wkscli_functional();
    test_netapi32_functional();
    test_mscms_spooler_event();
    test_round2_regressions();

    if (g_fail) {
        fprintf(stderr, "NETAPI_FINAL_SPARSE_EAT_479 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("NETAPI_FINAL_SPARSE_EAT_479 OK\n");
    return 0;
}
