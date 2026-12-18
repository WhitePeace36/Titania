/*
 * Wave 1174 regression test: P3 security & identity DLLs
 *   - samlib.dll (65 exports)
 *   - winbio.dll (74 exports + ordinals 1, 2)
 *   - pstorec.dll (GetPStoreProvider, PStoreEnumProviders + IEnumPStoreProviders)
 *   - ntdsapi.dll (DsFreeSchemaGuidMapA/W, DsReplicaFreeInfo tracked free safety)
 *   - activeds.dll (ConvertSecDescriptorToVariant / ConvertSecurityDescriptorToSecDes round-trip)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <sddl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_T;

typedef struct {
    ULONG RelativeId;
    USTR_T Name;
} SAM_RID_ENUM_T;

typedef struct {
    ULONG RelativeId;
    ULONG Attributes;
} GROUP_MEM_T;

typedef struct {
    USHORT MinPasswordLength;
    USHORT PasswordHistoryLength;
    ULONG  PasswordProperties;
    LONGLONG MaxPasswordAge;
    LONGLONG MinPasswordAge;
} DOM_PWD_INFO_T;

#define GET_FN(h, name, type) ((type)(void *)GetProcAddress((h), (name)))

static void init_ustr(USTR_T *u, WCHAR *s)
{
    size_t len = s ? wcslen(s) : 0;
    u->Length = (USHORT)(len * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void test_samlib(void)
{
    static const char *const sam_exports[65] = {
        "SamAddMemberToAlias", "SamAddMemberToGroup", "SamAddMultipleMembersToAlias",
        "SamChangePasswordUser", "SamChangePasswordUser2", "SamChangePasswordUser3",
        "SamCloseHandle", "SamConnect", "SamConnectWithCreds",
        "SamCreateAliasInDomain", "SamCreateGroupInDomain",
        "SamCreateUser2InDomain", "SamCreateUserInDomain",
        "SamDeleteAlias", "SamDeleteGroup", "SamDeleteUser",
        "SamEnumerateAliasesInDomain", "SamEnumerateDomainsInSamServer",
        "SamEnumerateGroupsInDomain", "SamEnumerateUsersInDomain",
        "SamFreeMemory", "SamGetAliasMembership", "SamGetCompatibilityMode",
        "SamGetDisplayEnumerationIndex", "SamGetGroupsForUser",
        "SamGetMembersInAlias", "SamGetMembersInGroup",
        "SamLookupDomainInSamServer", "SamLookupIdsInDomain", "SamLookupNamesInDomain",
        "SamOpenAlias", "SamOpenDomain", "SamOpenGroup", "SamOpenUser",
        "SamQueryDisplayInformation", "SamQueryInformationAlias",
        "SamQueryInformationDomain", "SamQueryInformationGroup", "SamQueryInformationUser",
        "SamQuerySecurityObject", "SamRemoveMemberFromAlias",
        "SamRemoveMemberFromForeignDomain", "SamRemoveMemberFromGroup",
        "SamRemoveMultipleMembersFromAlias", "SamRidToSid",
        "SamSetInformationAlias", "SamSetInformationDomain",
        "SamSetInformationGroup", "SamSetInformationUser",
        "SamSetMemberAttributesOfGroup", "SamSetSecurityObject",
        "SamShutdownSamServer", "SamTestPrivateFunctionsDomain", "SamTestPrivateFunctionsUser",
        "SamiChangeKeys", "SamiChangePasswordUser", "SamiChangePasswordUser2",
        "SamiChangePasswordUser3", "SamiEncryptPasswords",
        "SamiGetBootKeyInformation", "SamiLmChangePasswordUser",
        "SamiOemChangePasswordUser2", "SamiSetBootKeyInformation",
        "SamiSetDSRMPassword", "SamiSetDSRMPasswordOWF"
    };

    HMODULE h = LoadLibraryW(L"samlib.dll");
    CHECK(h != NULL, "LoadLibraryW(samlib.dll)");
    if (!h) return;

    for (size_t i = 0; i < sizeof(sam_exports) / sizeof(sam_exports[0]); i++) {
        FARPROC fp = GetProcAddress(h, sam_exports[i]);
        if (!fp) {
            fprintf(stderr, "FAIL: samlib missing export %s\n", sam_exports[i]);
            g_fail++;
        }
    }

    typedef NTSTATUS_T (WINAPI *pSamConnect)(USTR_T *, HANDLE *, DWORD, void *);
    typedef NTSTATUS_T (WINAPI *pSamCloseHandle)(HANDLE);
    typedef NTSTATUS_T (WINAPI *pSamFreeMemory)(void *);
    typedef NTSTATUS_T (WINAPI *pSamEnumDomains)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamLookupDomain)(HANDLE, USTR_T *, void **);
    typedef NTSTATUS_T (WINAPI *pSamOpenDomain)(HANDLE, DWORD, void *, HANDLE *);
    typedef NTSTATUS_T (WINAPI *pSamCreateUser)(HANDLE, USTR_T *, DWORD, HANDLE *, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamOpenUser)(HANDLE, DWORD, ULONG, HANDLE *);
    typedef NTSTATUS_T (WINAPI *pSamDeleteUser)(HANDLE);
    typedef NTSTATUS_T (WINAPI *pSamCreateGroup)(HANDLE, USTR_T *, DWORD, HANDLE *, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamAddMemGrp)(HANDLE, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pSamGetMemGrp)(HANDLE, ULONG **, ULONG **, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamGetGrpUser)(HANDLE, GROUP_MEM_T **, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamRemMemGrp)(HANDLE, ULONG);
    typedef NTSTATUS_T (WINAPI *pSamDelGrp)(HANDLE);
    typedef NTSTATUS_T (WINAPI *pSamCreateAlias)(HANDLE, USTR_T *, DWORD, HANDLE *, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamAddMemAlias)(HANDLE, void *);
    typedef NTSTATUS_T (WINAPI *pSamGetMemAlias)(HANDLE, void ***, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamGetAliasMem)(HANDLE, ULONG, void **, ULONG *, ULONG **);
    typedef NTSTATUS_T (WINAPI *pSamRemMemAlias)(HANDLE, void *);
    typedef NTSTATUS_T (WINAPI *pSamDelAlias)(HANDLE);
    typedef NTSTATUS_T (WINAPI *pSamRidToSid)(HANDLE, ULONG, void **);
    typedef NTSTATUS_T (WINAPI *pSamLookupNames)(HANDLE, ULONG, USTR_T *, ULONG **, ULONG **);
    typedef NTSTATUS_T (WINAPI *pSamLookupIds)(HANDLE, ULONG, ULONG *, USTR_T **, ULONG **);
    typedef NTSTATUS_T (WINAPI *pSamQueryDom)(HANDLE, ULONG, void **);
    typedef NTSTATUS_T (WINAPI *pSamSetDom)(HANDLE, ULONG, void *);
    typedef NTSTATUS_T (WINAPI *pSamQuerySec)(HANDLE, DWORD, void **);
    typedef NTSTATUS_T (WINAPI *pSamSetSec)(HANDLE, DWORD, void *);
    typedef NTSTATUS_T (WINAPI *pSamChangePwd)(HANDLE, USTR_T *, USTR_T *);
    typedef NTSTATUS_T (WINAPI *pSamGetCompat)(HANDLE, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamShutdown)(HANDLE);
    typedef NTSTATUS_T (WINAPI *pSamTestPriv)(HANDLE);
    typedef NTSTATUS_T (WINAPI *pSamiGetBoot)(HANDLE, ULONG *);
    typedef NTSTATUS_T (WINAPI *pSamiSetBoot)(HANDLE, ULONG, void *, void *);
    typedef NTSTATUS_T (WINAPI *pSamiEnc)(void *, void *, ULONG);

    pSamConnect fnConnect = GET_FN(h, "SamConnect", pSamConnect);
    pSamCloseHandle fnClose = GET_FN(h, "SamCloseHandle", pSamCloseHandle);
    pSamFreeMemory fnFree = GET_FN(h, "SamFreeMemory", pSamFreeMemory);
    pSamEnumDomains fnEnumDom = GET_FN(h, "SamEnumerateDomainsInSamServer", pSamEnumDomains);
    pSamLookupDomain fnLookupDom = GET_FN(h, "SamLookupDomainInSamServer", pSamLookupDomain);
    pSamOpenDomain fnOpenDom = GET_FN(h, "SamOpenDomain", pSamOpenDomain);
    pSamCreateUser fnCreateUser = GET_FN(h, "SamCreateUserInDomain", pSamCreateUser);
    pSamOpenUser fnOpenUser = GET_FN(h, "SamOpenUser", pSamOpenUser);
    pSamDeleteUser fnDeleteUser = GET_FN(h, "SamDeleteUser", pSamDeleteUser);
    pSamCreateGroup fnCreateGroup = GET_FN(h, "SamCreateGroupInDomain", pSamCreateGroup);
    pSamAddMemGrp fnAddMemGrp = GET_FN(h, "SamAddMemberToGroup", pSamAddMemGrp);
    pSamGetMemGrp fnGetMemGrp = GET_FN(h, "SamGetMembersInGroup", pSamGetMemGrp);
    pSamGetGrpUser fnGetGrpUser = GET_FN(h, "SamGetGroupsForUser", pSamGetGrpUser);
    pSamRemMemGrp fnRemMemGrp = GET_FN(h, "SamRemoveMemberFromGroup", pSamRemMemGrp);
    pSamDelGrp fnDelGrp = GET_FN(h, "SamDeleteGroup", pSamDelGrp);
    pSamCreateAlias fnCreateAlias = GET_FN(h, "SamCreateAliasInDomain", pSamCreateAlias);
    pSamAddMemAlias fnAddMemAlias = GET_FN(h, "SamAddMemberToAlias", pSamAddMemAlias);
    pSamGetMemAlias fnGetMemAlias = GET_FN(h, "SamGetMembersInAlias", pSamGetMemAlias);
    pSamGetAliasMem fnGetAliasMem = GET_FN(h, "SamGetAliasMembership", pSamGetAliasMem);
    pSamRemMemAlias fnRemMemAlias = GET_FN(h, "SamRemoveMemberFromAlias", pSamRemMemAlias);
    pSamDelAlias fnDelAlias = GET_FN(h, "SamDeleteAlias", pSamDelAlias);
    pSamRidToSid fnRidToSid = GET_FN(h, "SamRidToSid", pSamRidToSid);
    pSamLookupNames fnLookupNames = GET_FN(h, "SamLookupNamesInDomain", pSamLookupNames);
    pSamLookupIds fnLookupIds = GET_FN(h, "SamLookupIdsInDomain", pSamLookupIds);
    pSamQueryDom fnQueryDom = GET_FN(h, "SamQueryInformationDomain", pSamQueryDom);
    pSamSetDom fnSetDom = GET_FN(h, "SamSetInformationDomain", pSamSetDom);
    pSamQuerySec fnQuerySec = GET_FN(h, "SamQuerySecurityObject", pSamQuerySec);
    pSamSetSec fnSetSec = GET_FN(h, "SamSetSecurityObject", pSamSetSec);
    pSamChangePwd fnChangePwd = GET_FN(h, "SamChangePasswordUser", pSamChangePwd);
    pSamGetCompat fnGetCompat = GET_FN(h, "SamGetCompatibilityMode", pSamGetCompat);
    pSamShutdown fnShutdown = GET_FN(h, "SamShutdownSamServer", pSamShutdown);
    pSamTestPriv fnTestDom = GET_FN(h, "SamTestPrivateFunctionsDomain", pSamTestPriv);
    pSamiGetBoot fnGetBoot = GET_FN(h, "SamiGetBootKeyInformation", pSamiGetBoot);
    pSamiSetBoot fnSetBoot = GET_FN(h, "SamiSetBootKeyInformation", pSamiSetBoot);
    pSamiEnc fnEnc = GET_FN(h, "SamiEncryptPasswords", pSamiEnc);

    /* Negative tests */
    CHECK(fnConnect(NULL, NULL, 0, NULL) == (NTSTATUS_T)0xC000000D, "SamConnect NULL out -> INVALID_PARAMETER");
    CHECK(fnClose(NULL) == (NTSTATUS_T)0xC0000008, "SamCloseHandle(NULL) -> INVALID_HANDLE");
    CHECK(fnFree(NULL) == 0, "SamFreeMemory(NULL) -> STATUS_SUCCESS");

    HANDLE hSrv = NULL;
    CHECK(fnConnect(NULL, &hSrv, 0x000F003F, NULL) == 0 && hSrv != NULL, "SamConnect local");

    ULONG compat = 99;
    CHECK(fnGetCompat(hSrv, &compat) == 0 && compat == 0, "SamGetCompatibilityMode");
    CHECK(fnShutdown(hSrv) == (NTSTATUS_T)0xC0000022, "SamShutdownSamServer -> ACCESS_DENIED");

    /* Boot key round-trip */
    ULONG bkt = 0;
    CHECK(fnGetBoot(hSrv, &bkt) == 0 && bkt == 1, "SamiGetBootKeyInformation default");
    CHECK(fnSetBoot(hSrv, 2, NULL, NULL) == 0, "SamiSetBootKeyInformation");
    CHECK(fnGetBoot(hSrv, &bkt) == 0 && bkt == 2, "SamiGetBootKeyInformation updated");

    /* SamiEncryptPasswords XOR round-trip */
    BYTE key16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    BYTE buf16[16] = "TitaniaSamTest!";
    BYTE orig16[16];
    memcpy(orig16, buf16, 16);
    CHECK(fnEnc(key16, buf16, 16) == 0 && memcmp(buf16, orig16, 16) != 0, "SamiEncryptPasswords encrypt");
    CHECK(fnEnc(key16, buf16, 16) == 0 && memcmp(buf16, orig16, 16) == 0, "SamiEncryptPasswords round-trip");

    /* Enumerate domains */
    ULONG ctx = 0, cnt = 0;
    void *domBuf = NULL;
    CHECK(fnEnumDom(hSrv, &ctx, &domBuf, 0xFFFFFFFF, &cnt) == 0 && cnt == 2 && domBuf != NULL, "SamEnumerateDomainsInSamServer");
    SAM_RID_ENUM_T *doms = (SAM_RID_ENUM_T *)domBuf;
    USTR_T acctDomName = doms[0].Name;

    void *domSid = NULL;
    CHECK(fnLookupDom(hSrv, &acctDomName, &domSid) == 0 && domSid != NULL, "SamLookupDomainInSamServer local");
    HANDLE hDom = NULL;
    CHECK(fnOpenDom(hSrv, 0x000F07FF, domSid, &hDom) == 0 && hDom != NULL, "SamOpenDomain local");
    fnFree(domSid);
    fnFree(domBuf);

    /* Domain query & set */
    void *pwdInfo = NULL;
    CHECK(fnQueryDom(hDom, 99, &pwdInfo) == (NTSTATUS_T)0xC0000003, "SamQueryInformationDomain bad class");
    CHECK(fnQueryDom(hDom, 1, &pwdInfo) == 0 && pwdInfo != NULL, "SamQueryInformationDomain password");
    ((DOM_PWD_INFO_T *)pwdInfo)->MinPasswordLength = 4;
    CHECK(fnSetDom(hDom, 1, pwdInfo) == 0, "SamSetInformationDomain password");
    fnFree(pwdInfo);
    CHECK(fnQueryDom(hDom, 1, &pwdInfo) == 0 && ((DOM_PWD_INFO_T *)pwdInfo)->MinPasswordLength == 4, "Domain MinPasswordLength persisted");
    ((DOM_PWD_INFO_T *)pwdInfo)->MinPasswordLength = 0;
    fnSetDom(hDom, 1, pwdInfo);
    fnFree(pwdInfo);

    CHECK(fnTestDom(hDom) == (NTSTATUS_T)0xC0000002, "SamTestPrivateFunctionsDomain -> NOT_IMPLEMENTED");

    /* User + Group + Alias lifecycle */
    WCHAR unameBuf[] = L"Wave1174User";
    USTR_T uName;
    init_ustr(&uName, unameBuf);
    HANDLE hUser = NULL;
    ULONG userRid = 0;
    CHECK(fnCreateUser(hDom, &uName, 0x000F07FF, &hUser, &userRid) == 0 && hUser != NULL && userRid >= 1001, "SamCreateUserInDomain");
    HANDLE hDup = NULL;
    ULONG dupRid = 0;
    CHECK(fnCreateUser(hDom, &uName, 0x000F07FF, &hDup, &dupRid) == (NTSTATUS_T)0xC0000063, "SamCreateUserInDomain duplicate -> USER_EXISTS");

    /* LookupNames / LookupIds / RidToSid */
    ULONG *rids = NULL, *uses = NULL;
    CHECK(fnLookupNames(hDom, 1, &uName, &rids, &uses) == 0 && rids && rids[0] == userRid && uses[0] == 1, "SamLookupNamesInDomain");
    fnFree(rids);
    fnFree(uses);
    USTR_T *lNames = NULL;
    CHECK(fnLookupIds(hDom, 1, &userRid, &lNames, &uses) == 0 && lNames && uses && uses[0] == 1, "SamLookupIdsInDomain");
    fnFree(lNames);
    fnFree(uses);

    void *userSid = NULL;
    CHECK(fnRidToSid(hDom, userRid, &userSid) == 0 && userSid != NULL && IsValidSid(userSid), "SamRidToSid");

    /* Password change */
    WCHAR emptyW[] = L"";
    WCHAR pw1W[] = L"Secret1!";
    WCHAR badW[] = L"Wrong!";
    WCHAR pw2W[] = L"Secret2!";
    USTR_T uEmpty, uPw1, uBad, uPw2;
    init_ustr(&uEmpty, emptyW);
    init_ustr(&uPw1, pw1W);
    init_ustr(&uBad, badW);
    init_ustr(&uPw2, pw2W);
    CHECK(fnChangePwd(hUser, &uEmpty, &uPw1) == 0, "SamChangePasswordUser set initial");
    CHECK(fnChangePwd(hUser, &uBad, &uPw2) == (NTSTATUS_T)0xC000006A, "SamChangePasswordUser wrong old -> WRONG_PASSWORD");
    CHECK(fnChangePwd(hUser, &uPw1, &uPw2) == 0, "SamChangePasswordUser update");

    /* Group membership */
    WCHAR gnameBuf[] = L"Wave1174Group";
    USTR_T gName;
    init_ustr(&gName, gnameBuf);
    HANDLE hGrp = NULL;
    ULONG grpRid = 0;
    CHECK(fnCreateGroup(hDom, &gName, 0x000F001F, &hGrp, &grpRid) == 0 && hGrp != NULL, "SamCreateGroupInDomain");
    CHECK(fnAddMemGrp(hGrp, userRid, 7) == 0, "SamAddMemberToGroup");
    ULONG *mids = NULL, *mattrs = NULL, mcnt = 0;
    CHECK(fnGetMemGrp(hGrp, &mids, &mattrs, &mcnt) == 0 && mcnt == 1 && mids[0] == userRid, "SamGetMembersInGroup");
    fnFree(mids);
    fnFree(mattrs);
    GROUP_MEM_T *ug = NULL;
    ULONG ugcnt = 0;
    CHECK(fnGetGrpUser(hUser, &ug, &ugcnt) == 0 && ugcnt == 1 && ug[0].RelativeId == grpRid, "SamGetGroupsForUser");
    fnFree(ug);
    CHECK(fnRemMemGrp(hGrp, userRid) == 0, "SamRemoveMemberFromGroup");
    CHECK(fnDelGrp(hGrp) == 0, "SamDeleteGroup");

    /* Alias membership */
    WCHAR anameBuf[] = L"Wave1174Alias";
    USTR_T aName;
    init_ustr(&aName, anameBuf);
    HANDLE hAlias = NULL;
    ULONG aliasRid = 0;
    CHECK(fnCreateAlias(hDom, &aName, 0x000F001F, &hAlias, &aliasRid) == 0 && hAlias != NULL, "SamCreateAliasInDomain");
    CHECK(fnAddMemAlias(hAlias, userSid) == 0, "SamAddMemberToAlias");
    void **amems = NULL;
    ULONG acnt = 0;
    CHECK(fnGetMemAlias(hAlias, &amems, &acnt) == 0 && acnt == 1 && amems != NULL, "SamGetMembersInAlias");
    fnFree(amems);
    ULONG *aRids = NULL, aMemCnt = 0;
    CHECK(fnGetAliasMem(hDom, 1, &userSid, &aMemCnt, &aRids) == 0 && aMemCnt == 1 && aRids[0] == aliasRid, "SamGetAliasMembership");
    fnFree(aRids);
    CHECK(fnRemMemAlias(hAlias, userSid) == 0, "SamRemoveMemberFromAlias");
    CHECK(fnDelAlias(hAlias) == 0, "SamDeleteAlias");
    fnFree(userSid);

    /* Security object query/set */
    void *sdBuf = NULL;
    CHECK(fnQuerySec(hUser, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sdBuf) == 0 &&
          sdBuf != NULL && IsValidSecurityDescriptor(sdBuf), "SamQuerySecurityObject");
    CHECK(fnSetSec(hUser, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sdBuf) == 0, "SamSetSecurityObject");
    fnFree(sdBuf);

    /* Open + Delete user */
    HANDLE hUser2 = NULL;
    CHECK(fnOpenUser(hDom, 0x000F07FF, userRid, &hUser2) == 0 && hUser2 != NULL, "SamOpenUser");
    CHECK(fnClose(hUser2) == 0, "SamCloseHandle user2");
    CHECK(fnDeleteUser(hUser) == 0, "SamDeleteUser");
    CHECK(fnClose(hUser) == (NTSTATUS_T)0xC0000008, "SamCloseHandle after delete -> INVALID_HANDLE");
    CHECK(fnClose(hDom) == 0, "SamCloseHandle domain");
    CHECK(fnClose(hSrv) == 0, "SamCloseHandle server");
    FreeLibrary(h);
}

typedef struct {
    ULONG Type;
    union {
        ULONG Null;
        ULONG Wildcard;
        GUID  TemplateGuid;
        struct {
            ULONG Size;
            BYTE  Data[68];
        } AccountSid;
    } Value;
} WB_ID_T;

typedef struct {
    ULONG Action;
    ULONG Source;
} WB_ANTISPOOF_T;

typedef struct {
    ULONG SessionHandle;
    ULONG Operation;
    ULONGLONG SequenceNumber;
    LONGLONG TimeStamp;
    HRESULT ApiStatus;
    ULONG UnitId;
    void *UserData;
    union {
        struct {
            SIZE_T BspCount;
            void  *BspSchemaArray;
        } EnumServiceProviders;
        ULONGLONG Align8;
        BYTE Raw[128];
    } Parameters;
} WB_ASYNC_RES_T;

_Static_assert(offsetof(WB_ASYNC_RES_T, UserData) == 32, "WB_ASYNC_RES_T UserData offset");
_Static_assert(offsetof(WB_ASYNC_RES_T, Parameters) == 40, "WB_ASYNC_RES_T Parameters offset");

static volatile LONG g_wb_cb_hits = 0;
static volatile LONG g_wb_bsp_cb_ok = 0;
static void *const kWbUserDataSentinel = (void *)(uintptr_t)0x1174ABCDu;
static HRESULT (WINAPI *g_pWinBioFree)(void *) = NULL;

static void WINAPI test_wb_async_cb(WB_ASYNC_RES_T *res)
{
    if (res && res->ApiStatus == S_OK && res->UserData == kWbUserDataSentinel) {
        InterlockedIncrement(&g_wb_cb_hits);
        if (res->Operation == 20 /* EnumServiceProviders */ &&
            res->Parameters.EnumServiceProviders.BspCount == 1 &&
            res->Parameters.EnumServiceProviders.BspSchemaArray != NULL) {
            if (g_pWinBioFree && g_pWinBioFree(res->Parameters.EnumServiceProviders.BspSchemaArray) == S_OK) {
                InterlockedIncrement(&g_wb_bsp_cb_ok);
            }
        }
    }
    if (res && g_pWinBioFree) {
        g_pWinBioFree(res);
    }
}

static void WINAPI test_wb_dummy_cb(void) {}

static void test_winbio(void)
{
    static const char *const wb_exports[74] = {
        "WinBioAcquireFocus", "WinBioAsyncEnumBiometricUnits", "WinBioAsyncEnumDatabases",
        "WinBioAsyncEnumServiceProviders", "WinBioAsyncMonitorFrameworkChanges",
        "WinBioAsyncOpenFramework", "WinBioAsyncOpenSession", "WinBioCancel",
        "WinBioCaptureSample", "WinBioCaptureSampleWithCallback",
        "WinBioCloseFramework", "WinBioCloseSession",
        "WinBioControlUnit", "WinBioControlUnitPrivileged",
        "WinBioDeleteTemplate", "WinBioDiscardTicket",
        "WinBioEnrollAuthorize", "WinBioEnrollBegin", "WinBioEnrollCapture",
        "WinBioEnrollCaptureWithCallback", "WinBioEnrollCommit", "WinBioEnrollDiscard",
        "WinBioEnrollRevoke", "WinBioEnrollSelect",
        "WinBioEnumBiometricUnits", "WinBioEnumDatabases", "WinBioEnumEnrollments",
        "WinBioEnumServiceProviders", "WinBioFree",
        "WinBioGetCredentialState", "WinBioGetCredentialWithTicket",
        "WinBioGetDomainLogonSetting", "WinBioGetEnabledSetting",
        "WinBioGetEnrolledFactors", "WinBioGetGestureMetadata", "WinBioGetLastBioUseTime",
        "WinBioGetLogonSetting", "WinBioGetPolicyProtectionSupport",
        "WinBioGetProperty", "WinBioGetProtectionPolicy",
        "WinBioIdentify", "WinBioIdentifyAndReleaseTicket", "WinBioIdentifyWithCallback",
        "WinBioLocateSensor", "WinBioLocateSensorWithCallback",
        "WinBioLockUnit", "WinBioLogonIdentifiedUser", "WinBioMonitorPresence",
        "WinBioNgcAuthorizeEnrollment", "WinBioNgcCloseAuthorizationSession",
        "WinBioNgcGetAuthorizationWithTicket", "WinBioNgcOpenAuthorizationSession",
        "WinBioNotifyPasswordChange", "WinBioOpenSession",
        "WinBioProtectData", "WinBioProtectDataWithPolicy",
        "WinBioRegisterEventMonitor", "WinBioRegisterServiceMonitor",
        "WinBioReleaseFocus", "WinBioRemoveAllCredentials",
        "WinBioRemoveAllDomainCredentials", "WinBioRemoveCredential",
        "WinBioSetCredential", "WinBioSetMSACredential", "WinBioSetProperty",
        "WinBioUnlockUnit", "WinBioUnprotectData",
        "WinBioUnregisterEventMonitor", "WinBioUnregisterServiceMonitor",
        "WinBioVerify", "WinBioVerifyAndReleaseTicket", "WinBioVerifyWithCallback",
        "WinBioWait", "_BioLogonIdentifiedUser"
    };

    HMODULE h = LoadLibraryW(L"winbio.dll");
    CHECK(h != NULL, "LoadLibraryW(winbio.dll)");
    if (!h) return;

    for (size_t i = 0; i < sizeof(wb_exports) / sizeof(wb_exports[0]); i++) {
        FARPROC fp = GetProcAddress(h, wb_exports[i]);
        if (!fp) {
            fprintf(stderr, "FAIL: winbio missing export %s\n", wb_exports[i]);
            g_fail++;
        }
    }
    /* Check ordinals 1 and 2 */
    CHECK(GetProcAddress(h, MAKEINTRESOURCEA(1)) == GetProcAddress(h, "WinBioNotifyPasswordChange"), "winbio ordinal 1");
    CHECK(GetProcAddress(h, MAKEINTRESOURCEA(2)) == GetProcAddress(h, "_BioLogonIdentifiedUser"), "winbio ordinal 2");

    typedef HRESULT (WINAPI *pWinBioFree)(void *);
    typedef HRESULT (WINAPI *pWinBioGetSet)(BOOLEAN *, ULONG *);
    typedef HRESULT (WINAPI *pWinBioEnum)(ULONG, void **, SIZE_T *);
    typedef HRESULT (WINAPI *pWinBioAsyncOpenFw)(ULONG, HWND, UINT, void *, void *, BOOL, ULONG *);
    typedef HRESULT (WINAPI *pWinBioCloseH)(ULONG);
    typedef HRESULT (WINAPI *pWinBioAsyncEnum)(ULONG, ULONG);
    typedef HRESULT (WINAPI *pWinBioOpenSess)(ULONG, ULONG, ULONG, ULONG *, SIZE_T, GUID *, ULONG *);
    typedef HRESULT (WINAPI *pWinBioGetProp)(ULONG, ULONG, ULONG, ULONG, WB_ID_T *, BYTE, void **, SIZE_T *);
    typedef HRESULT (WINAPI *pWinBioSetProp)(ULONG, ULONG, ULONG, ULONG, WB_ID_T *, BYTE, void *, SIZE_T);
    typedef HRESULT (WINAPI *pWinBioRegEv)(ULONG, ULONG, void *, void *);
    typedef HRESULT (WINAPI *pWinBioSetCred)(ULONG, BYTE *, SIZE_T, ULONG);
    typedef HRESULT (WINAPI *pWinBioGetCred)(WB_ID_T, ULONG, ULONG *);
    typedef HRESULT (WINAPI *pWinBioRemCred)(WB_ID_T, ULONG);
    typedef HRESULT (WINAPI *pWinBioNgcOpen)(HANDLE *);
    typedef HRESULT (WINAPI *pWinBioNgcClose)(HANDLE);
    typedef HRESULT (WINAPI *pWinBioRegSvc)(void *, void *, void **);
    typedef HRESULT (WINAPI *pWinBioUnregSvc)(void *);
    typedef HRESULT (WINAPI *pWinBioProt)(WB_ID_T *, BYTE *, SIZE_T, BYTE **, SIZE_T *);

    g_pWinBioFree = GET_FN(h, "WinBioFree", pWinBioFree);
    pWinBioGetSet fnGetEn = GET_FN(h, "WinBioGetEnabledSetting", pWinBioGetSet);
    pWinBioEnum fnEnumBsp = GET_FN(h, "WinBioEnumServiceProviders", pWinBioEnum);
    pWinBioEnum fnEnumUnits = GET_FN(h, "WinBioEnumBiometricUnits", pWinBioEnum);
    pWinBioAsyncOpenFw fnOpenFw = GET_FN(h, "WinBioAsyncOpenFramework", pWinBioAsyncOpenFw);
    pWinBioCloseH fnCloseFw = GET_FN(h, "WinBioCloseFramework", pWinBioCloseH);
    pWinBioAsyncEnum fnAsyncEnumBsp = GET_FN(h, "WinBioAsyncEnumServiceProviders", pWinBioAsyncEnum);
    pWinBioAsyncEnum fnAsyncEnumUnits = GET_FN(h, "WinBioAsyncEnumBiometricUnits", pWinBioAsyncEnum);
    pWinBioOpenSess fnOpenSess = GET_FN(h, "WinBioOpenSession", pWinBioOpenSess);
    pWinBioCloseH fnCloseSess = GET_FN(h, "WinBioCloseSession", pWinBioCloseH);
    pWinBioGetProp fnGetProp = GET_FN(h, "WinBioGetProperty", pWinBioGetProp);
    pWinBioSetProp fnSetProp = GET_FN(h, "WinBioSetProperty", pWinBioSetProp);
    pWinBioRegEv fnRegEv = GET_FN(h, "WinBioRegisterEventMonitor", pWinBioRegEv);
    pWinBioCloseH fnUnregEv = GET_FN(h, "WinBioUnregisterEventMonitor", pWinBioCloseH);
    pWinBioSetCred fnSetCred = GET_FN(h, "WinBioSetCredential", pWinBioSetCred);
    pWinBioGetCred fnGetCred = GET_FN(h, "WinBioGetCredentialState", pWinBioGetCred);
    pWinBioRemCred fnRemCred = GET_FN(h, "WinBioRemoveCredential", pWinBioRemCred);
    pWinBioNgcOpen fnNgcOpen = GET_FN(h, "WinBioNgcOpenAuthorizationSession", pWinBioNgcOpen);
    pWinBioNgcClose fnNgcClose = GET_FN(h, "WinBioNgcCloseAuthorizationSession", pWinBioNgcClose);
    pWinBioRegSvc fnRegSvc = GET_FN(h, "WinBioRegisterServiceMonitor", pWinBioRegSvc);
    pWinBioUnregSvc fnUnregSvc = GET_FN(h, "WinBioUnregisterServiceMonitor", pWinBioUnregSvc);
    pWinBioProt fnProt = GET_FN(h, "WinBioProtectData", pWinBioProt);

    /* Settings & Free */
    BOOLEAN en = FALSE;
    ULONG src = 0;
    CHECK(fnGetEn(NULL, &src) == E_POINTER, "WinBioGetEnabledSetting NULL -> E_POINTER");
    CHECK(fnGetEn(&en, &src) == S_OK && en == TRUE && src == 1, "WinBioGetEnabledSetting");
    CHECK(g_pWinBioFree(NULL) == S_OK, "WinBioFree(NULL)");
    CHECK(g_pWinBioFree((void *)&en) == E_INVALIDARG, "WinBioFree(stack) -> E_INVALIDARG");

    /* Enum service providers & units */
    void *arr = NULL;
    SIZE_T cnt = 0;
    CHECK(fnEnumBsp(0, &arr, &cnt) == E_INVALIDARG, "WinBioEnumServiceProviders(0) -> E_INVALIDARG");
    CHECK(fnEnumBsp(0x80000000u, &arr, &cnt) == (HRESULT)0x80098001, "WinBioEnumServiceProviders(bad) -> UNSUPPORTED_FACTOR");
    CHECK(fnEnumBsp(0x8, &arr, &cnt) == S_OK && cnt == 1 && arr != NULL, "WinBioEnumServiceProviders fingerprint");
    CHECK(g_pWinBioFree(arr) == S_OK, "WinBioFree(bsp)");
    CHECK(fnEnumUnits(0x8, &arr, &cnt) == S_OK && cnt == 0 && arr == NULL, "WinBioEnumBiometricUnits");

    /* Async framework callback (verifies UserData offset 32 & Parameters offset 40 on x64+i386) */
    ULONG fw = 0;
    g_wb_cb_hits = 0;
    g_wb_bsp_cb_ok = 0;
    CHECK(fnOpenFw(1, NULL, 0, (void *)test_wb_async_cb, kWbUserDataSentinel, TRUE, &fw) == S_OK && fw != 0, "WinBioAsyncOpenFramework");
    CHECK(fnAsyncEnumBsp(fw, 0x8) == S_OK, "WinBioAsyncEnumServiceProviders");
    CHECK(fnAsyncEnumUnits(fw, 0x8) == S_OK, "WinBioAsyncEnumBiometricUnits");
    CHECK(g_wb_cb_hits == 3 && g_wb_bsp_cb_ok == 1, "WinBio async callbacks + UserData + BspSchemaArray delivered");
    CHECK(fnCloseFw(fw) == S_OK, "WinBioCloseFramework");
    CHECK(fnCloseFw(fw) == (HRESULT)0x80070006, "WinBioCloseFramework double-close -> E_HANDLE");

    /* Session + Property + EventMonitor */
    ULONG sh = 0;
    CHECK(fnOpenSess(0x8, 1, 0, NULL, 0, NULL, &sh) == S_OK && sh != 0, "WinBioOpenSession");
    WB_ANTISPOOF_T asp = { 2, 3 };
    CHECK(fnSetProp(sh, 1, 6, 0, NULL, 0, &asp, sizeof(asp)) == S_OK, "WinBioSetProperty anti-spoof");
    void *pbuf = NULL;
    SIZE_T psz = 0;
    CHECK(fnGetProp(sh, 1, 6, 0, NULL, 0, &pbuf, &psz) == S_OK && pbuf && psz == sizeof(WB_ANTISPOOF_T) &&
          ((WB_ANTISPOOF_T *)pbuf)->Action == 2, "WinBioGetProperty anti-spoof round-trip");
    CHECK(g_pWinBioFree(pbuf) == S_OK, "WinBioFree(prop)");
    CHECK(fnGetProp(sh, 99, 1, 0, NULL, 0, &pbuf, &psz) == (HRESULT)0x8009803A, "WinBioGetProperty bad type");
    CHECK(fnRegEv(sh, 1, (void *)test_wb_dummy_cb, NULL) == S_OK, "WinBioRegisterEventMonitor");
    CHECK(fnRegEv(sh, 1, (void *)test_wb_dummy_cb, NULL) == (HRESULT)0x80098039, "WinBioRegisterEventMonitor dup");
    CHECK(fnUnregEv(sh) == S_OK, "WinBioUnregisterEventMonitor");
    CHECK(fnCloseSess(sh) == S_OK, "WinBioCloseSession");

    /* Credential store (WINBIO_IDENTITY by value!) */
    WB_ID_T wid;
    memset(&wid, 0, sizeof(wid));
    wid.Type = 1; /* WILDCARD */
    ULONG cstate = 0;
    BYTE secret[8] = { 1,2,3,4,5,6,7,8 };
    CHECK(fnGetCred(wid, 1, &cstate) == S_OK && cstate == 2, "WinBioGetCredentialState initially NOT_SET");
    CHECK(fnSetCred(1, secret, sizeof(secret), 1) == S_OK, "WinBioSetCredential");
    CHECK(fnGetCred(wid, 1, &cstate) == S_OK && cstate == 1, "WinBioGetCredentialState SET");
    CHECK(fnRemCred(wid, 1) == S_OK, "WinBioRemoveCredential");
    CHECK(fnRemCred(wid, 1) == (HRESULT)0x80098031, "WinBioRemoveCredential missing -> NO_CREDENTIAL");

    /* NGC session + Service monitor + ProtectData */
    HANDLE hNgc = NULL;
    CHECK(fnNgcOpen(&hNgc) == S_OK && hNgc != NULL, "WinBioNgcOpenAuthorizationSession");
    CHECK(fnNgcClose(hNgc) == S_OK, "WinBioNgcCloseAuthorizationSession");
    CHECK(fnNgcClose(hNgc) == (HRESULT)0x80070006, "WinBioNgcCloseAuthorizationSession dup -> E_HANDLE");

    void *mon = NULL;
    CHECK(fnRegSvc((void *)test_wb_dummy_cb, NULL, &mon) == S_OK && mon != NULL, "WinBioRegisterServiceMonitor");
    CHECK(g_pWinBioFree(mon) == E_INVALIDARG, "WinBioFree(monitorToken) -> E_INVALIDARG");
    CHECK(fnUnregSvc(mon) == S_OK, "WinBioUnregisterServiceMonitor");
    CHECK(fnUnregSvc(mon) == E_INVALIDARG, "WinBioUnregisterServiceMonitor dup -> E_INVALIDARG");

    BYTE *prot = NULL;
    SIZE_T protSz = 0;
    CHECK(fnProt(NULL, secret, sizeof(secret), &prot, &protSz) == (HRESULT)0x80098046, "WinBioProtectData -> DATA_PROTECTION_FAILURE");

    FreeLibrary(h);
}

typedef struct {
    DWORD cbSize;
    GUID  ID;
    DWORD Capabilities;
    LPWSTR szProviderName;
} PST_PROVINFO_T;

struct IEnumPStoreProviders_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IEnumPStoreProviders_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct IEnumPStoreProviders_C *);
    ULONG   (WINAPI *Release)(struct IEnumPStoreProviders_C *);
    HRESULT (WINAPI *Next)(struct IEnumPStoreProviders_C *, DWORD, PST_PROVINFO_T **, DWORD *);
    HRESULT (WINAPI *Skip)(struct IEnumPStoreProviders_C *, DWORD);
    HRESULT (WINAPI *Reset)(struct IEnumPStoreProviders_C *);
    HRESULT (WINAPI *Clone)(struct IEnumPStoreProviders_C *, struct IEnumPStoreProviders_C **);
} IEnumPStoreProvidersVtbl_C;

struct IEnumPStoreProviders_C {
    IEnumPStoreProvidersVtbl_C *lpVtbl;
};

static void test_pstorec(void)
{
    HMODULE h = LoadLibraryW(L"pstorec.dll");
    CHECK(h != NULL, "LoadLibraryW(pstorec.dll)");
    if (!h) return;

    static const char *const ps_exports[7] = {
        "DllCanUnloadNow", "DllGetClassObject", "DllRegisterServer", "DllUnregisterServer",
        "GetPStoreProvider", "PStoreCreateInstance", "PStoreEnumProviders"
    };
    for (size_t i = 0; i < 7; i++) {
        CHECK(GetProcAddress(h, ps_exports[i]) != NULL, ps_exports[i]);
    }

    typedef HRESULT (WINAPI *pEnumProv)(DWORD, struct IEnumPStoreProviders_C **);
    typedef HRESULT (WINAPI *pGetProv)(const GUID *, void *, DWORD, IUnknown **);
    pEnumProv fnEnum = GET_FN(h, "PStoreEnumProviders", pEnumProv);
    pGetProv fnGet = GET_FN(h, "GetPStoreProvider", pGetProv);

    CHECK(fnEnum(0, NULL) == E_POINTER, "PStoreEnumProviders(NULL) -> E_POINTER");
    struct IEnumPStoreProviders_C *en = NULL;
    CHECK(fnEnum(1, &en) == E_INVALIDARG && en == NULL, "PStoreEnumProviders(bad flags) -> E_INVALIDARG");
    CHECK(fnEnum(0, &en) == S_OK && en != NULL, "PStoreEnumProviders");
    if (en) {
        PST_PROVINFO_T *info = NULL;
        DWORD fetched = 0;
        CHECK(en->lpVtbl->Next(en, 1, &info, &fetched) == S_OK && fetched == 1 && info != NULL, "IEnumPStoreProviders::Next(1)");
        if (info) {
            CHECK(info->cbSize == sizeof(PST_PROVINFO_T) && info->szProviderName != NULL, "PST_PROVIDERINFO valid");
            CoTaskMemFree(info);
        }
        info = NULL;
        fetched = 99;
        CHECK(en->lpVtbl->Next(en, 1, &info, &fetched) == S_FALSE && fetched == 0, "IEnumPStoreProviders::Next EOF");
        CHECK(en->lpVtbl->Reset(en) == S_OK, "IEnumPStoreProviders::Reset");
        struct IEnumPStoreProviders_C *cl = NULL;
        CHECK(en->lpVtbl->Clone(en, &cl) == S_OK && cl != NULL, "IEnumPStoreProviders::Clone");
        if (cl) {
            CHECK(cl->lpVtbl->Skip(cl, 1) == S_OK, "IEnumPStoreProviders::Skip(1)");
            cl->lpVtbl->Release(cl);
        }
        en->lpVtbl->Release(en);
    }

    IUnknown *prov = NULL;
    CHECK(fnGet(NULL, NULL, 0, NULL) == E_POINTER, "GetPStoreProvider(NULL out)");
    CHECK(fnGet(NULL, (void *)1, 0, &prov) == E_INVALIDARG, "GetPStoreProvider(reserved)");
    CHECK(fnGet(NULL, NULL, 0, &prov) == S_OK && prov != NULL, "GetPStoreProvider");
    if (prov) prov->lpVtbl->Release(prov);
    FreeLibrary(h);
}

static void test_ntdsapi(void)
{
    HMODULE h = LoadLibraryW(L"ntdsapi.dll");
    CHECK(h != NULL, "LoadLibraryW(ntdsapi.dll)");
    if (!h) return;

    typedef void (WINAPI *pFreeMap)(void *);
    typedef void (WINAPI *pFreeRep)(DWORD, void *);
    pFreeMap fnMapW = GET_FN(h, "DsFreeSchemaGuidMapW", pFreeMap);
    pFreeMap fnMapA = GET_FN(h, "DsFreeSchemaGuidMapA", pFreeMap);
    pFreeRep fnRep = GET_FN(h, "DsReplicaFreeInfo", pFreeRep);
    CHECK(fnMapW && fnMapA && fnRep, "ntdsapi free exports present");

    int dummy = 42;
    if (fnMapW) { fnMapW(NULL); fnMapW(&dummy); }
    if (fnMapA) { fnMapA(NULL); fnMapA(&dummy); }
    if (fnRep)  { fnRep(0, NULL); fnRep(0, &dummy); fnRep(99, &dummy); }
    FreeLibrary(h);
}

struct IADsSD_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct IADsSD_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct IADsSD_C *);
    ULONG   (WINAPI *Release)(struct IADsSD_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(struct IADsSD_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(struct IADsSD_C *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(struct IADsSD_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(struct IADsSD_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Revision)(struct IADsSD_C *, LONG *);
    HRESULT (WINAPI *put_Revision)(struct IADsSD_C *, LONG);
    HRESULT (WINAPI *get_Control)(struct IADsSD_C *, LONG *);
    HRESULT (WINAPI *put_Control)(struct IADsSD_C *, LONG);
    HRESULT (WINAPI *get_Owner)(struct IADsSD_C *, BSTR *);
    HRESULT (WINAPI *put_Owner)(struct IADsSD_C *, BSTR);
} IADsSDVtbl_C;

struct IADsSD_C {
    IADsSDVtbl_C *lpVtbl;
};

static const GUID kIID_IADsSD = { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };

static void test_activeds(void)
{
    HMODULE h = LoadLibraryW(L"activeds.dll");
    CHECK(h != NULL, "LoadLibraryW(activeds.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pSdToVar)(const WCHAR *, void *, DWORD, BYTE *, DWORD, VARIANT *);
    typedef HRESULT (WINAPI *pVarToSd)(const WCHAR *, void *, DWORD, void *, BYTE **, DWORD *, DWORD);
    typedef BOOL    (WINAPI *pFreeADsMem)(void *);
    pSdToVar fnToVar = GET_FN(h, "ConvertSecDescriptorToVariant", pSdToVar);
    pVarToSd fnToSd  = GET_FN(h, "ConvertSecurityDescriptorToSecDes", pVarToSd);
    pFreeADsMem fnFreeMem = GET_FN(h, "FreeADsMem", pFreeADsMem);
    CHECK(fnToVar && fnToSd && fnFreeMem, "activeds SD exports present");

    VARIANT v;
    VariantInit(&v);
    CHECK(fnToVar(NULL, NULL, 0, NULL, 0, &v) == (HRESULT)0x80005008, "ConvertSecDescriptorToVariant NULL -> E_ADS_BAD_PARAMETER");

    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sdLen = 0;
    BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:(A;;GA;;;BA)", SDDL_REVISION_1, &sd, &sdLen);
    CHECK(ok && sd != NULL && sdLen >= 20, "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    if (ok && sd) {
        HRESULT hr = fnToVar(NULL, NULL, 0, (BYTE *)sd, sdLen, &v);
        CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "ConvertSecDescriptorToVariant");
        if (hr == S_OK && v.pdispVal) {
            struct IADsSD_C *isd = NULL;
            CHECK(v.pdispVal->lpVtbl->QueryInterface(v.pdispVal, &kIID_IADsSD, (void **)&isd) == S_OK && isd != NULL, "QI IADsSecurityDescriptor");
            if (isd) {
                LONG rev = 0, ctrl = 0;
                BSTR ow = NULL;
                CHECK(isd->lpVtbl->get_Revision(isd, &rev) == S_OK && rev == 1, "IADsSD::get_Revision");
                CHECK(isd->lpVtbl->get_Control(isd, &ctrl) == S_OK && (ctrl & 0x8000) != 0, "IADsSD::get_Control");
                CHECK(isd->lpVtbl->get_Owner(isd, &ow) == S_OK && ow != NULL && wcscmp(ow, L"S-1-5-32-544") == 0, "IADsSD::get_Owner");
                if (ow) SysFreeString(ow);
                isd->lpVtbl->Release(isd);
            }
            BYTE *outSd = NULL;
            DWORD outLen = 0;
            hr = fnToSd(NULL, NULL, 0, v.pdispVal, &outSd, &outLen,
                        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
            CHECK(hr == S_OK && outSd != NULL && outLen >= 20 && IsValidSecurityDescriptor(outSd), "ConvertSecurityDescriptorToSecDes round-trip");
            if (outSd) fnFreeMem(outSd);
        }
        VariantClear(&v);
        LocalFree(sd);
    }

    BYTE *badSd = NULL;
    DWORD badLen = 0;
    CHECK(fnToSd(NULL, NULL, 0, NULL, &badSd, &badLen, 0) == (HRESULT)0x80005008, "ConvertSecurityDescriptorToSecDes NULL");
    FreeLibrary(h);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_samlib();
    test_winbio();
    test_pstorec();
    test_ntdsapi();
    test_activeds();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1174 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1174 OK\n");
    return 0;
}
