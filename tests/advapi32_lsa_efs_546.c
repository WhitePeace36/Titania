/*
 * tests/advapi32_lsa_efs_546.c: Wave ADV-3 (Topic 546) — comprehensive test covering
 * ALL 75 final advapi32-only exports (LSA Account/TrustedDomain/DomainPolicy/CAP/Security,
 * LogonUserEx/CredRename/MSChap, Safer/CodeAuthz SRP, EFS, AppMgmt).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincred.h>
#include <winsafer.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s (err=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); } \
} while (0)

typedef struct {
    WORD   Length;
    WORD   MaximumLength;
    PWSTR  Buffer;
} TEST_LSA_US;

typedef struct {
    ULONG Length;
    PVOID RootDirectory;
    PVOID ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TEST_LSA_OA;

typedef struct {
    TEST_LSA_US Name;
    PSID        Sid;
} TEST_LSA_TRUST_INFO;

typedef struct {
    TEST_LSA_US Name;
    LUID        LocalValue;
} TEST_POLICY_PRIV_DEF;

typedef struct {
    ULONG InfoLength;
    BYTE *EfsBlob;
} TEST_POLICY_DOMAIN_EFS;

typedef struct {
    ULONG         AuthenticationOptions;
    LARGE_INTEGER MaxServiceTicketAge;
    LARGE_INTEGER MaxTicketAge;
    LARGE_INTEGER MaxRenewAge;
    LARGE_INTEGER MaxClockSkew;
    LARGE_INTEGER Reserved;
} TEST_POLICY_DOMAIN_KERB;

typedef struct {
    PSID        Sid;
    TEST_LSA_US DnsName;
    TEST_LSA_US NetbiosName;
} TEST_FT_DOMAIN_INFO;

typedef struct {
    ULONG Length;
    BYTE *Buffer;
} TEST_FT_BINARY_DATA;

typedef struct {
    ULONG         Flags;
    ULONG         ForestTrustType;
    LARGE_INTEGER Time;
    union {
        TEST_LSA_US         TopLevelName;
        TEST_FT_DOMAIN_INFO DomainInfo;
        TEST_FT_BINARY_DATA Data;
    } ForestTrustData;
} TEST_FT_RECORD;

typedef struct {
    ULONG            RecordCount;
    TEST_FT_RECORD **Entries;
} TEST_FT_INFO;

typedef struct {
    PSID        CAPID;
    TEST_LSA_US Name;
    TEST_LSA_US Description;
    TEST_LSA_US ChangeId;
    ULONG       Flags;
    ULONG       CAPECount;
    PVOID      *CAPEs;
} TEST_CAP;

typedef struct {
    TEST_LSA_US DomainName;
    TEST_LSA_US AccountName;
    PSID        Sid;
    ULONG       Flags;
} TEST_SID_MAP_ADD;

typedef struct {
    TEST_LSA_US DomainName;
    TEST_LSA_US AccountName;
} TEST_SID_MAP_RM;

typedef struct {
    ULONG             NumberOfMappings;
    TEST_SID_MAP_ADD *Mappings;
} TEST_SID_MAP_ADDMULTI;

typedef struct {
    DWORD ErrorCode;
} TEST_SID_MAP_OUT;

typedef struct {
    DWORD dwCertEncodingType;
    DWORD cbData;
    BYTE *pbData;
} TEST_EFS_CERT_BLOB;

typedef struct {
    DWORD               cbTotalLength;
    PSID                pUserSid;
    TEST_EFS_CERT_BLOB *pCertBlob;
} TEST_EFS_CERT;

typedef struct {
    DWORD           nUsers;
    TEST_EFS_CERT **pUsers;
} TEST_EFS_CERT_LIST;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} TEST_EFS_HASH_BLOB;

typedef struct {
    DWORD               cbTotalLength;
    PSID                pUserSid;
    TEST_EFS_HASH_BLOB *pHash;
    LPWSTR              lpDisplayInformation;
} TEST_EFS_CERT_HASH;

typedef struct {
    DWORD                nCert_Hash;
    TEST_EFS_CERT_HASH **pUsers;
} TEST_EFS_CERT_HASH_LIST;

typedef struct {
    DWORD  Locale;
    LPWSTR pszDescription;
    GUID   AppCategoryId;
} TEST_APPCATEGORYINFO;

typedef struct {
    DWORD                 cCategory;
    TEST_APPCATEGORYINFO *pCategoryInfo;
} TEST_APPCATEGORYINFOLIST;

typedef struct {
    DWORD Type;
    union {
        struct {
            WCHAR *Name;
            GUID   GPOId;
        } AppName;
        WCHAR *FileExt;
        WCHAR *ProgId;
        struct {
            GUID  Clsid;
            DWORD ClsCtx;
        } COMClass;
    } Spec;
} TEST_INSTALLDATA;

static void init_lsa_us(TEST_LSA_US *u, const WCHAR *s)
{
    size_t len = wcslen(s);
    u->Length = (WORD)(len * sizeof(WCHAR));
    u->MaximumLength = (WORD)((len + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static const char *const kAll75Exports[75] = {
    /* 1. LSA (27) */
    "LsaAddPrivilegesToAccount", "LsaCreateAccount", "LsaCreateTrustedDomain",
    "LsaEnumeratePrivileges", "LsaEnumeratePrivilegesOfAccount", "LsaGetAppliedCAPIDs",
    "LsaGetQuotasForAccount", "LsaGetRemoteUserName", "LsaGetSystemAccessAccount",
    "LsaLookupPrivilegeValue", "LsaManageSidNameMapping", "LsaOpenAccount",
    "LsaOpenPolicySce", "LsaOpenTrustedDomain", "LsaQueryCAPs",
    "LsaQueryDomainInformationPolicy", "LsaQueryForestTrustInformation",
    "LsaQueryInfoTrustedDomain", "LsaQuerySecurityObject",
    "LsaRemovePrivilegesFromAccount", "LsaSetCAPs", "LsaSetDomainInformationPolicy",
    "LsaSetForestTrustInformation", "LsaSetInformationTrustedDomain",
    "LsaSetQuotasForAccount", "LsaSetSecurityObject", "LsaSetSystemAccessAccount",
    /* 2. Logon / Cred / MSChap (6) */
    "LogonUserExA", "LogonUserExW", "CredRenameA", "CredRenameW",
    "MSChapSrvChangePassword", "MSChapSrvChangePassword2",
    /* 3. Safer / CodeAuthz SRP (18) */
    "SaferGetLevelInformation", "SaferRecordEventLogEntry", "SaferSetPolicyInformation",
    "CloseCodeAuthzLevel", "ComputeAccessTokenFromCodeAuthzLevel", "CreateCodeAuthzLevel",
    "GetInformationCodeAuthzLevelW", "GetInformationCodeAuthzPolicyW",
    "IdentifyCodeAuthzLevelW", "SaferiChangeRegistryScope", "SaferiCompareTokenLevels",
    "SaferiIsDllAllowed", "SaferiPopulateDefaultsInRegistry", "SaferiRecordEventLogEntry",
    "SaferiReplaceProcessThreadTokens", "SaferiSearchMatchingHashRules",
    "SetInformationCodeAuthzLevelW", "SetInformationCodeAuthzPolicyW",
    /* 4. EFS (18) */
    "AddUsersToEncryptedFile", "AddUsersToEncryptedFileEx", "DuplicateEncryptionInfoFile",
    "EncryptedFileKeyInfo", "EncryptionDisable", "FlushEfsCache",
    "FreeEncryptedFileKeyInfo", "FreeEncryptedFileMetadata",
    "FreeEncryptionCertificateHashList", "GetEncryptedFileMetadata",
    "QueryRecoveryAgentsOnEncryptedFile", "QueryUsersOnEncryptedFile",
    "RemoveUsersFromEncryptedFile", "SetEncryptedFileMetadata",
    "SetUserFileEncryptionKey", "SetUserFileEncryptionKeyEx",
    "UsePinForEncryptedFilesA", "UsePinForEncryptedFilesW",
    /* 5. AppMgmt (6) */
    "GetLocalManagedApplicationData", "GetLocalManagedApplications",
    "GetManagedApplicationCategories", "GetManagedApplications",
    "InstallApplication", "UninstallApplication",
};

static void test_lsa(HMODULE adv)
{
    typedef LONG (WINAPI *pLsaOpenPolicySce)(TEST_LSA_US *, TEST_LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaClose)(HANDLE);
    typedef LONG (WINAPI *pLsaFreeMemory)(PVOID);
    typedef LONG (WINAPI *pLsaCreateAccount)(HANDLE, PSID, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaOpenAccount)(HANDLE, PSID, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaAddPrivs)(HANDLE, PPRIVILEGE_SET);
    typedef LONG (WINAPI *pLsaRemPrivs)(HANDLE, BOOLEAN, PPRIVILEGE_SET);
    typedef LONG (WINAPI *pLsaEnumAcctPrivs)(HANDLE, PPRIVILEGE_SET *);
    typedef LONG (WINAPI *pLsaEnumPrivs)(HANDLE, ULONG *, PVOID *, ULONG, ULONG *);
    typedef LONG (WINAPI *pLsaLookupPrivVal)(HANDLE, TEST_LSA_US *, PLUID);
    typedef LONG (WINAPI *pLsaGetQuotas)(HANDLE, PQUOTA_LIMITS);
    typedef LONG (WINAPI *pLsaSetQuotas)(HANDLE, PQUOTA_LIMITS);
    typedef LONG (WINAPI *pLsaGetSysAcc)(HANDLE, PULONG);
    typedef LONG (WINAPI *pLsaSetSysAcc)(HANDLE, ULONG);
    typedef LONG (WINAPI *pLsaCreateTD)(HANDLE, TEST_LSA_TRUST_INFO *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaOpenTD)(HANDLE, PSID, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaQueryTD)(HANDLE, int, PVOID *);
    typedef LONG (WINAPI *pLsaSetTD)(HANDLE, int, PVOID);
    typedef LONG (WINAPI *pLsaDeleteTD)(HANDLE, PSID);
    typedef LONG (WINAPI *pLsaQuerySec)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
    typedef LONG (WINAPI *pLsaSetSec)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    typedef LONG (WINAPI *pLsaQueryDomPol)(HANDLE, int, PVOID *);
    typedef LONG (WINAPI *pLsaSetDomPol)(HANDLE, int, PVOID);
    typedef LONG (WINAPI *pLsaQueryFT)(HANDLE, TEST_LSA_US *, TEST_FT_INFO **);
    typedef LONG (WINAPI *pLsaSetFT)(HANDLE, TEST_LSA_US *, TEST_FT_INFO *, BOOLEAN, PVOID *);
    typedef LONG (WINAPI *pLsaSetCAPs)(TEST_LSA_US *, ULONG, ULONG);
    typedef LONG (WINAPI *pLsaGetAppliedCAPIDs)(TEST_LSA_US *, PSID **, ULONG *);
    typedef LONG (WINAPI *pLsaQueryCAPs)(PSID *, ULONG, TEST_CAP **, ULONG *);
    typedef LONG (WINAPI *pLsaGetRemoteUser)(TEST_LSA_US *, TEST_LSA_US **, TEST_LSA_US **);
    typedef LONG (WINAPI *pLsaManageSidMap)(ULONG, PVOID, PVOID *);

    pLsaOpenPolicySce    fOpenSce   = (pLsaOpenPolicySce)GetProcAddress(adv, "LsaOpenPolicySce");
    pLsaClose            fClose     = (pLsaClose)GetProcAddress(adv, "LsaClose");
    pLsaFreeMemory       fFree      = (pLsaFreeMemory)GetProcAddress(adv, "LsaFreeMemory");
    pLsaCreateAccount    fCreateAct = (pLsaCreateAccount)GetProcAddress(adv, "LsaCreateAccount");
    pLsaOpenAccount      fOpenAct   = (pLsaOpenAccount)GetProcAddress(adv, "LsaOpenAccount");
    pLsaAddPrivs         fAddPriv   = (pLsaAddPrivs)GetProcAddress(adv, "LsaAddPrivilegesToAccount");
    pLsaRemPrivs         fRemPriv   = (pLsaRemPrivs)GetProcAddress(adv, "LsaRemovePrivilegesFromAccount");
    pLsaEnumAcctPrivs    fEnumAPriv = (pLsaEnumAcctPrivs)GetProcAddress(adv, "LsaEnumeratePrivilegesOfAccount");
    pLsaEnumPrivs        fEnumPriv  = (pLsaEnumPrivs)GetProcAddress(adv, "LsaEnumeratePrivileges");
    pLsaLookupPrivVal    fLookupPV  = (pLsaLookupPrivVal)GetProcAddress(adv, "LsaLookupPrivilegeValue");
    pLsaGetQuotas        fGetQuo    = (pLsaGetQuotas)GetProcAddress(adv, "LsaGetQuotasForAccount");
    pLsaSetQuotas        fSetQuo    = (pLsaSetQuotas)GetProcAddress(adv, "LsaSetQuotasForAccount");
    pLsaGetSysAcc        fGetSys    = (pLsaGetSysAcc)GetProcAddress(adv, "LsaGetSystemAccessAccount");
    pLsaSetSysAcc        fSetSys    = (pLsaSetSysAcc)GetProcAddress(adv, "LsaSetSystemAccessAccount");
    pLsaCreateTD         fCreateTD  = (pLsaCreateTD)GetProcAddress(adv, "LsaCreateTrustedDomain");
    pLsaOpenTD           fOpenTD    = (pLsaOpenTD)GetProcAddress(adv, "LsaOpenTrustedDomain");
    pLsaQueryTD          fQueryTD   = (pLsaQueryTD)GetProcAddress(adv, "LsaQueryInfoTrustedDomain");
    pLsaSetTD            fSetTD     = (pLsaSetTD)GetProcAddress(adv, "LsaSetInformationTrustedDomain");
    pLsaDeleteTD         fDelTD     = (pLsaDeleteTD)GetProcAddress(adv, "LsaDeleteTrustedDomain");
    pLsaQuerySec         fQuerySec  = (pLsaQuerySec)GetProcAddress(adv, "LsaQuerySecurityObject");
    pLsaSetSec           fSetSec    = (pLsaSetSec)GetProcAddress(adv, "LsaSetSecurityObject");
    pLsaQueryDomPol      fQueryDom  = (pLsaQueryDomPol)GetProcAddress(adv, "LsaQueryDomainInformationPolicy");
    pLsaSetDomPol        fSetDom    = (pLsaSetDomPol)GetProcAddress(adv, "LsaSetDomainInformationPolicy");
    pLsaQueryFT          fQueryFT   = (pLsaQueryFT)GetProcAddress(adv, "LsaQueryForestTrustInformation");
    pLsaSetFT            fSetFT     = (pLsaSetFT)GetProcAddress(adv, "LsaSetForestTrustInformation");
    pLsaSetCAPs          fSetCAPs   = (pLsaSetCAPs)GetProcAddress(adv, "LsaSetCAPs");
    pLsaGetAppliedCAPIDs fGetCAPs   = (pLsaGetAppliedCAPIDs)GetProcAddress(adv, "LsaGetAppliedCAPIDs");
    pLsaQueryCAPs        fQueryCAPs = (pLsaQueryCAPs)GetProcAddress(adv, "LsaQueryCAPs");
    pLsaGetRemoteUser    fGetRemU   = (pLsaGetRemoteUser)GetProcAddress(adv, "LsaGetRemoteUserName");
    pLsaManageSidMap     fSidMap    = (pLsaManageSidMap)GetProcAddress(adv, "LsaManageSidNameMapping");

    const DWORD SENTINEL = 0x13572468u;
    SetLastError(SENTINEL);

    TEST_LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE pol = NULL;
    CHECK(fOpenSce(NULL, NULL, 0x000F0FFF, &pol) == (LONG)0xC000000D, "LsaOpenPolicySce NULL oa fails");
    CHECK(fOpenSce(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol) == (LONG)0xC0000061 && pol == NULL,
          "LsaOpenPolicySce requires SeSecurityPrivilege");
    HANDLE ptok = NULL;
    LUID sec_luid = { 0, 0 };
    BOOL sec_priv_on = FALSE;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &ptok) &&
        LookupPrivilegeValueW(NULL, L"SeSecurityPrivilege", &sec_luid)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = sec_luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        sec_priv_on = AdjustTokenPrivileges(ptok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CHECK(sec_priv_on, "enable SeSecurityPrivilege for LsaOpenPolicySce");
    SetLastError(SENTINEL);
    CHECK(fOpenSce(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol) == 0 && pol != NULL, "LsaOpenPolicySce succeeds with SeSecurityPrivilege");
    CHECK(GetLastError() == SENTINEL, "LsaOpenPolicySce preserves LastError");
    if (ptok) {
        if (sec_priv_on) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = sec_luid;
            tp.Privileges[0].Attributes = 0;
            AdjustTokenPrivileges(ptok, FALSE, &tp, 0, NULL, NULL);
        }
        CloseHandle(ptok);
    }

    /* Account lifecycle: create, collision, open, privileges, quotas, system access */
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID acct_sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 54601, 0, 0, 0, 0, 0, 0, &acct_sid), "alloc acct sid");
    SetLastError(SENTINEL);

    HANDLE acct = NULL;
    CHECK(fOpenAct(pol, acct_sid, 0x000F000F, &acct) == (LONG)0xC0000034, "LsaOpenAccount missing -> NOT_FOUND");
    CHECK(fCreateAct(pol, acct_sid, 0x000F000F, &acct) == 0 && acct != NULL, "LsaCreateAccount succeeds");
    HANDLE acct_dup = NULL;
    CHECK(fCreateAct(pol, acct_sid, 0x000F000F, &acct_dup) == (LONG)0xC0000035, "LsaCreateAccount collision");
    HANDLE acct2 = NULL;
    CHECK(fOpenAct(pol, acct_sid, 0x000F000F, &acct2) == 0 && acct2 != NULL, "LsaOpenAccount succeeds");

    /* Add / Enumerate / Remove privileges */
    struct { DWORD PrivilegeCount; DWORD Control; LUID_AND_ATTRIBUTES Privilege[2]; } pset;
    pset.PrivilegeCount = 2;
    pset.Control = 0;
    pset.Privilege[0].Luid.LowPart = 20; pset.Privilege[0].Luid.HighPart = 0; pset.Privilege[0].Attributes = SE_PRIVILEGE_ENABLED;
    pset.Privilege[1].Luid.LowPart = 17; pset.Privilege[1].Luid.HighPart = 0; pset.Privilege[1].Attributes = 0;
    CHECK(fAddPriv(acct, (PPRIVILEGE_SET)&pset) == 0, "LsaAddPrivilegesToAccount");

    PPRIVILEGE_SET out_ps = NULL;
    CHECK(fEnumAPriv(acct2, &out_ps) == 0 && out_ps != NULL && out_ps->PrivilegeCount == 2, "LsaEnumeratePrivilegesOfAccount count=2");
    if (out_ps) fFree(out_ps);

    PRIVILEGE_SET rm1;
    rm1.PrivilegeCount = 1;
    rm1.Control = 0;
    rm1.Privilege[0].Luid.LowPart = 20; rm1.Privilege[0].Luid.HighPart = 0; rm1.Privilege[0].Attributes = 0;
    CHECK(fRemPriv(acct, TRUE, &rm1) == (LONG)0xC000000D, "LsaRemovePrivilegesFromAccount all+nonnull invalid");
    CHECK(fRemPriv(acct, FALSE, &rm1) == 0, "LsaRemovePrivilegesFromAccount single");
    out_ps = NULL;
    CHECK(fEnumAPriv(acct, &out_ps) == 0 && out_ps != NULL && out_ps->PrivilegeCount == 1 && out_ps->Privilege[0].Luid.LowPart == 17,
          "LsaEnumeratePrivilegesOfAccount after remove");
    if (out_ps) fFree(out_ps);
    CHECK(fRemPriv(acct, TRUE, NULL) == 0, "LsaRemovePrivilegesFromAccount all");
    out_ps = NULL;
    CHECK(fEnumAPriv(acct, &out_ps) == 0 && out_ps != NULL && out_ps->PrivilegeCount == 0, "LsaEnumeratePrivilegesOfAccount empty");
    if (out_ps) fFree(out_ps);

    /* Quotas & SystemAccess */
    QUOTA_LIMITS q;
    memset(&q, 0, sizeof(q));
    CHECK(fGetQuo(acct, &q) == 0 && q.MaximumWorkingSetSize > 0, "LsaGetQuotasForAccount default");
    q.MinimumWorkingSetSize = 409600;
    q.MaximumWorkingSetSize = 2097152;
    q.PagedPoolLimit = 65536;
    CHECK(fSetQuo(acct, &q) == 0, "LsaSetQuotasForAccount");
    QUOTA_LIMITS q2;
    memset(&q2, 0, sizeof(q2));
    CHECK(fGetQuo(acct2, &q2) == 0 && q2.PagedPoolLimit == 65536 && q2.MinimumWorkingSetSize == 409600, "LsaGetQuotasForAccount roundtrip");
    q2.MinimumWorkingSetSize = 9999999; q2.MaximumWorkingSetSize = 1000;
    CHECK(fSetQuo(acct, &q2) == (LONG)0xC000000D, "LsaSetQuotasForAccount min>max fails");

    ULONG sa = 0;
    CHECK(fSetSys(acct, 0x00000011u) == 0, "LsaSetSystemAccessAccount");
    CHECK(fGetSys(acct2, &sa) == 0 && sa == 0x00000011u, "LsaGetSystemAccessAccount roundtrip");

    /* LsaEnumeratePrivileges & LsaLookupPrivilegeValue */
    ULONG pctx = 0, pcnt = 0;
    PVOID pbuf = NULL;
    CHECK(fEnumPriv(pol, &pctx, &pbuf, 0xFFFFFFFFu, &pcnt) == 0 && pbuf != NULL && pcnt >= 25, "LsaEnumeratePrivileges");
    if (pbuf) {
        TEST_POLICY_PRIV_DEF *defs = (TEST_POLICY_PRIV_DEF *)pbuf;
        CHECK(defs[0].Name.Buffer != NULL && defs[0].LocalValue.LowPart == 2, "LsaEnumeratePrivileges entry 0");
        fFree(pbuf);
    }
    pbuf = NULL; pcnt = 0;
    CHECK(fEnumPriv(pol, &pctx, &pbuf, 0xFFFFFFFFu, &pcnt) == (LONG)0x8000001A, "LsaEnumeratePrivileges NO_MORE_ENTRIES");

    TEST_LSA_US pnm;
    LUID luid = { 0, 0 };
    init_lsa_us(&pnm, L"SeDebugPrivilege");
    CHECK(fLookupPV(pol, &pnm, &luid) == 0 && luid.LowPart == 20 && luid.HighPart == 0, "LsaLookupPrivilegeValue SeDebugPrivilege");
    init_lsa_us(&pnm, L"SeNoSuchPriv546");
    CHECK(fLookupPV(pol, &pnm, &luid) == (LONG)0xC0000060, "LsaLookupPrivilegeValue unknown -> NO_SUCH_PRIVILEGE");
    /* Minor 6: embedded NUL must not match */
    WCHAR emb_nul[] = L"SeDebugPrivilege\0garbage";
    pnm.Buffer = emb_nul;
    pnm.Length = (WORD)((sizeof(emb_nul) - sizeof(WCHAR)));
    pnm.MaximumLength = (WORD)sizeof(emb_nul);
    CHECK(fLookupPV(pol, &pnm, &luid) == (LONG)0xC0000060, "LsaLookupPrivilegeValue embedded NUL rejected");

    /* M3: Zero-access policy handle rejected on LsaQuerySecurityObject/LsaSetSecurityObject; ACCESS_SYSTEM_SECURITY preserved */
    HANDLE pol_zero = NULL, pol_sacl = NULL;
    PSECURITY_DESCRIPTOR qsd = NULL;
    /* Win11 26100: LsaOpenPolicySce requires SeSecurityPrivilege */
    CHECK(fOpenSce(NULL, &oa, ACCESS_SYSTEM_SECURITY, &pol_sacl) == (LONG)0xC0000061 && pol_sacl == NULL,
          "LsaOpenPolicySce ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege -> PRIVILEGE_NOT_HELD");
    {
        HANDLE ptok_s = NULL;
        LUID sec_luid = { 0, 0 };
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &ptok_s) &&
            LookupPrivilegeValueW(NULL, L"SeSecurityPrivilege", &sec_luid)) {
            TOKEN_PRIVILEGES tp_s;
            tp_s.PrivilegeCount = 1;
            tp_s.Privileges[0].Luid = sec_luid;
            tp_s.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(ptok_s, FALSE, &tp_s, 0, NULL, NULL);
            CHECK(fOpenSce(NULL, &oa, 0, &pol_zero) == 0 && pol_zero != NULL, "LsaOpenPolicySce zero-access");
            CHECK(fQuerySec(pol_zero, DACL_SECURITY_INFORMATION, &qsd) == (LONG)0xC0000022 && qsd == NULL,
                  "LsaQuerySecurityObject zero-access -> ACCESS_DENIED");
            CHECK(fOpenSce(NULL, &oa, ACCESS_SYSTEM_SECURITY, &pol_sacl) == 0 && pol_sacl != NULL,
                  "LsaOpenPolicySce ACCESS_SYSTEM_SECURITY with SeSecurityPrivilege");
            CHECK(fQuerySec(pol_sacl, SACL_SECURITY_INFORMATION, &qsd) == 0 && qsd != NULL && IsValidSecurityDescriptor(qsd),
                  "LsaQuerySecurityObject SACL with ACCESS_SYSTEM_SECURITY");
            tp_s.Privileges[0].Attributes = 0;
            AdjustTokenPrivileges(ptok_s, FALSE, &tp_s, 0, NULL, NULL);
            CloseHandle(ptok_s);
        } else {
            CHECK(0, "enable SeSecurityPrivilege for LsaOpenPolicySce");
        }
    }
    if (qsd) {
        CHECK(fSetSec(pol_zero, DACL_SECURITY_INFORMATION, qsd) == (LONG)0xC0000022,
              "LsaSetSecurityObject zero-access -> ACCESS_DENIED");
        fFree(qsd);
    }
    CHECK(fClose(pol_zero) == 0, "LsaClose pol_zero");
    CHECK(fClose(pol_sacl) == 0, "LsaClose pol_sacl");

    /* Security Object query & set on Policy and Account */
    qsd = NULL;
    CHECK(fQuerySec(pol, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &qsd) == 0 && qsd != NULL && IsValidSecurityDescriptor(qsd),
          "LsaQuerySecurityObject policy");
    if (qsd) fFree(qsd);
    qsd = NULL;
    CHECK(fQuerySec(acct, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &qsd) == 0 && qsd != NULL && IsValidSecurityDescriptor(qsd),
          "LsaQuerySecurityObject account");
    if (qsd) {
        CHECK(fSetSec(acct, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, qsd) == 0, "LsaSetSecurityObject account");
        fFree(qsd);
    }
    HANDLE acct_ro = NULL;
    CHECK(fOpenAct(pol, acct_sid, 0x1 /* ACCOUNT_VIEW only */, &acct_ro) == 0 && acct_ro != NULL, "LsaOpenAccount view-only");
    qsd = NULL;
    CHECK(fQuerySec(acct_ro, DACL_SECURITY_INFORMATION, &qsd) == (LONG)0xC0000022, "LsaQuerySecurityObject without READ_CONTROL -> ACCESS_DENIED");
    CHECK(fClose(acct_ro) == 0, "LsaClose acct_ro");
    CHECK(fClose(acct2) == 0, "LsaClose acct2");
    CHECK(fClose(acct) == 0, "LsaClose acct");
    FreeSid(acct_sid);
    SetLastError(SENTINEL);

    /* TrustedDomain basic create, open by SID, query, set, forest trust */
    PSID td_sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 54602, 0, 0, 0, 0, 0, 0, &td_sid), "alloc td sid");
    SetLastError(SENTINEL);
    TEST_LSA_TRUST_INFO tdi;
    init_lsa_us(&tdi.Name, L"corp546.local");
    tdi.Sid = td_sid;
    HANDLE tdh = NULL, tdh2 = NULL, tdh_zero = NULL;
    CHECK(fCreateTD(pol, &tdi, 0x000F007F, &tdh) == 0 && tdh != NULL, "LsaCreateTrustedDomain");
    CHECK(fOpenTD(pol, td_sid, 0x000F007F, &tdh2) == 0 && tdh2 != NULL, "LsaOpenTrustedDomain");
    CHECK(fOpenTD(pol, td_sid, 0, &tdh_zero) == 0 && tdh_zero != NULL, "LsaOpenTrustedDomain zero-access");

    ULONG new_posix = 0x00010000u;
    CHECK(fSetTD(tdh_zero, 3, &new_posix) == (LONG)0xC0000022, "LsaSetInformationTrustedDomain zero-access -> ACCESS_DENIED");
    ULONG *q_posix = NULL;
    CHECK(fQueryTD(tdh_zero, 3, (PVOID *)&q_posix) == (LONG)0xC0000022 && q_posix == NULL,
          "LsaQueryInfoTrustedDomain zero-access -> ACCESS_DENIED");
    CHECK(fClose(tdh_zero) == 0, "LsaClose tdh_zero");
    CHECK(fSetTD(tdh, 3 /* TrustedPosixOffsetInformation */, &new_posix) == 0, "LsaSetInformationTrustedDomain posix");
    CHECK(fQueryTD(tdh2, 3, (PVOID *)&q_posix) == 0 && q_posix != NULL && *q_posix == 0x00010000u, "LsaQueryInfoTrustedDomain posix");
    if (q_posix) fFree(q_posix);

    TEST_LSA_US *q_tdname = NULL;
    CHECK(fQueryTD(tdh2, 1 /* TrustedDomainNameInformation */, (PVOID *)&q_tdname) == 0 && q_tdname != NULL &&
          q_tdname->Buffer && wcscmp(q_tdname->Buffer, L"corp546.local") == 0, "LsaQueryInfoTrustedDomain name");
    if (q_tdname) fFree(q_tdname);

    /* Forest Trust Information */
    TEST_LSA_US td_us;
    init_lsa_us(&td_us, L"corp546.local");
    TEST_FT_INFO *ft_out = NULL;
    CHECK(fQueryFT(pol, &td_us, &ft_out) == (LONG)0xC0000225, "LsaQueryForestTrustInformation before set -> NOT_FOUND");
    TEST_FT_RECORD rec0;
    memset(&rec0, 0, sizeof(rec0));
    rec0.Flags = 0;
    rec0.ForestTrustType = 0; /* ForestTrustTopLevelName */
    init_lsa_us(&rec0.ForestTrustData.TopLevelName, L"corp546.local");
    TEST_FT_RECORD *recs[1] = { &rec0 };
    TEST_FT_INFO ft_in = { 1, recs };
    PVOID coll = NULL;
    CHECK(fSetFT(pol, &td_us, &ft_in, TRUE /* CheckOnly */, &coll) == 0 && coll == NULL, "LsaSetForestTrustInformation check_only");
    CHECK(fQueryFT(pol, &td_us, &ft_out) == (LONG)0xC0000225, "LsaQueryForestTrustInformation still NOT_FOUND after check_only");
    CHECK(fSetFT(pol, &td_us, &ft_in, FALSE, &coll) == 0 && coll == NULL, "LsaSetForestTrustInformation store");
    CHECK(fQueryFT(pol, &td_us, &ft_out) == 0 && ft_out != NULL && ft_out->RecordCount == 1 &&
          ft_out->Entries[0]->ForestTrustData.TopLevelName.Buffer &&
          wcscmp(ft_out->Entries[0]->ForestTrustData.TopLevelName.Buffer, L"corp546.local") == 0,
          "LsaQueryForestTrustInformation roundtrip");
    if (ft_out) fFree(ft_out);

    CHECK(fClose(tdh2) == 0, "LsaClose tdh2");
    CHECK(fClose(tdh) == 0, "LsaClose tdh");
    CHECK(fDelTD(pol, td_sid) == 0, "LsaDeleteTrustedDomain cleanup");
    FreeSid(td_sid);
    SetLastError(SENTINEL);

    /* Domain Information Policy (EFS + Kerberos) */
    PVOID dp_buf = NULL;
    CHECK(fQueryDom(pol, 2 /* PolicyDomainEfsInformation */, &dp_buf) == (LONG)0xC0000034, "LsaQueryDomainInformationPolicy EFS empty");
    BYTE efs_raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    TEST_POLICY_DOMAIN_EFS efs_in = { 4, efs_raw };
    CHECK(fSetDom(pol, 2, &efs_in) == 0, "LsaSetDomainInformationPolicy EFS set");
    CHECK(fQueryDom(pol, 2, &dp_buf) == 0 && dp_buf != NULL &&
          ((TEST_POLICY_DOMAIN_EFS *)dp_buf)->InfoLength == 4 &&
          memcmp(((TEST_POLICY_DOMAIN_EFS *)dp_buf)->EfsBlob, efs_raw, 4) == 0,
          "LsaQueryDomainInformationPolicy EFS roundtrip");
    if (dp_buf) fFree(dp_buf);
    CHECK(fSetDom(pol, 2, NULL) == 0, "LsaSetDomainInformationPolicy EFS clear");

    dp_buf = NULL;
    CHECK(fQueryDom(pol, 3 /* PolicyDomainKerberosTicketInformation */, &dp_buf) == 0 && dp_buf != NULL &&
          ((TEST_POLICY_DOMAIN_KERB *)dp_buf)->AuthenticationOptions == 0x80u,
          "LsaQueryDomainInformationPolicy Kerb default");
    if (dp_buf) {
        TEST_POLICY_DOMAIN_KERB k = *(TEST_POLICY_DOMAIN_KERB *)dp_buf;
        fFree(dp_buf);
        k.AuthenticationOptions = 0x81u;
        CHECK(fSetDom(pol, 3, &k) == 0, "LsaSetDomainInformationPolicy Kerb set");
        dp_buf = NULL;
        CHECK(fQueryDom(pol, 3, &dp_buf) == 0 && dp_buf != NULL &&
              ((TEST_POLICY_DOMAIN_KERB *)dp_buf)->AuthenticationOptions == 0x81u,
              "LsaQueryDomainInformationPolicy Kerb roundtrip");
        if (dp_buf) fFree(dp_buf);
    }

    /* CAPs */
    PSID *cap_ids = NULL;
    ULONG cap_cnt = 99;
    CHECK(fGetCAPs(NULL, &cap_ids, &cap_cnt) == 0 && cap_cnt == 0 && cap_ids == NULL, "LsaGetAppliedCAPIDs empty");
    TEST_LSA_US cap_dns[2];
    init_lsa_us(&cap_dns[0], L"CN=CAP1,CN=Central Access Policies");
    init_lsa_us(&cap_dns[1], L"CN=CAP2,CN=Central Access Policies");
    CHECK(fSetCAPs(cap_dns, 2, 0) == 0, "LsaSetCAPs 2");
    CHECK(fGetCAPs(NULL, &cap_ids, &cap_cnt) == 0 && cap_cnt == 2 && cap_ids != NULL && IsValidSid(cap_ids[0]),
          "LsaGetAppliedCAPIDs 2");
    TEST_CAP *caps = NULL;
    ULONG qcap_cnt = 0;
    CHECK(fQueryCAPs(cap_ids, 1, &caps, &qcap_cnt) == 0 && qcap_cnt == 1 && caps != NULL &&
          caps[0].Name.Buffer && wcscmp(caps[0].Name.Buffer, L"CN=CAP1,CN=Central Access Policies") == 0,
          "LsaQueryCAPs filtered");
    if (caps) fFree(caps);
    if (cap_ids) fFree(cap_ids);
    CHECK(fSetCAPs(NULL, 0, 0) == 0, "LsaSetCAPs clear");

    /* LsaGetRemoteUserName */
    TEST_LSA_US *ru = NULL, *rd = NULL;
    CHECK(fGetRemU(NULL, &ru, &rd) == 0 && ru != NULL && ru->Length > 0 && rd != NULL && rd->Length > 0,
          "LsaGetRemoteUserName");
    if (ru) fFree(ru);
    if (rd) fFree(rd);

    /* LsaManageSidNameMapping (incl. NameCollision=2, SidCollision=3, MappingNotFound=6) */
    PSID map_sid = NULL, map_sid2 = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 54603, 0, 0, 0, 0, 0, 0, &map_sid), "alloc map sid");
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, 21, 54604, 0, 0, 0, 0, 0, 0, &map_sid2), "alloc map sid2");
    SetLastError(SENTINEL);
    TEST_SID_MAP_ADD madd;
    init_lsa_us(&madd.DomainName, L"DOM546");
    init_lsa_us(&madd.AccountName, L"ACCT546");
    madd.Sid = map_sid;
    madd.Flags = 0;
    TEST_SID_MAP_OUT *mout = NULL;
    CHECK(fSidMap(0 /* Add */, &madd, (PVOID *)&mout) == 0 && mout != NULL && mout->ErrorCode == 0, "LsaManageSidNameMapping Add");
    if (mout) fFree(mout);
    mout = NULL;
    CHECK(fSidMap(0 /* Add dup name */, &madd, (PVOID *)&mout) == 0 && mout != NULL && mout->ErrorCode == 2, "LsaManageSidNameMapping NameCollision=2");
    if (mout) fFree(mout);
    TEST_SID_MAP_ADD madd_sidcol = madd;
    init_lsa_us(&madd_sidcol.AccountName, L"ACCT546_OTHER");
    mout = NULL;
    CHECK(fSidMap(0 /* Add dup sid */, &madd_sidcol, (PVOID *)&mout) == 0 && mout != NULL && mout->ErrorCode == 3, "LsaManageSidNameMapping SidCollision=3");
    if (mout) fFree(mout);
    TEST_SID_MAP_RM mrm;
    mrm.DomainName = madd.DomainName;
    mrm.AccountName = madd.AccountName;
    mout = NULL;
    CHECK(fSidMap(1 /* Remove */, &mrm, (PVOID *)&mout) == 0 && mout != NULL && mout->ErrorCode == 0, "LsaManageSidNameMapping Remove");
    if (mout) fFree(mout);
    mout = NULL;
    CHECK(fSidMap(1 /* Remove missing */, &mrm, (PVOID *)&mout) == 0 && mout != NULL && mout->ErrorCode == 6, "LsaManageSidNameMapping MappingNotFound=6");
    if (mout) fFree(mout);
    TEST_SID_MAP_ADDMULTI mmulti = { 1, &madd };
    mout = NULL;
    CHECK(fSidMap(2 /* AddMultiple */, &mmulti, (PVOID *)&mout) == 0 && mout != NULL && mout->ErrorCode == 0, "LsaManageSidNameMapping AddMultiple");
    if (mout) fFree(mout);
    mout = NULL;
    CHECK(fSidMap(1 /* Remove cleanup */, &mrm, (PVOID *)&mout) == 0, "LsaManageSidNameMapping cleanup");
    if (mout) fFree(mout);
    CHECK(fSidMap(99, &madd, (PVOID *)&mout) == (LONG)0xC000000D, "LsaManageSidNameMapping invalid op");
    FreeSid(map_sid);
    FreeSid(map_sid2);
    SetLastError(SENTINEL);

    CHECK(fClose(pol) == 0, "LsaClose pol");
    CHECK(GetLastError() == SENTINEL, "All 27 LSA calls preserved LastError");
}

static void test_logon_cred_mschap(HMODULE adv)
{
    typedef BOOL (WINAPI *pLogonUserExW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, PHANDLE, PSID *, PVOID *, LPDWORD, PQUOTA_LIMITS);
    typedef BOOL (WINAPI *pLogonUserExA)(LPCSTR, LPCSTR, LPCSTR, DWORD, DWORD, PHANDLE, PSID *, PVOID *, LPDWORD, PQUOTA_LIMITS);
    typedef BOOL (WINAPI *pCredRenameW)(LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *pCredRenameA)(LPCSTR, LPCSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pMSChap1)(LPWSTR, LPWSTR, BOOLEAN, PVOID, PVOID, PVOID, PVOID);
    typedef DWORD (WINAPI *pMSChap2)(LPWSTR, LPWSTR, PVOID, PVOID, BOOLEAN, PVOID, PVOID);

    pLogonUserExW fLogonW = (pLogonUserExW)GetProcAddress(adv, "LogonUserExW");
    pLogonUserExA fLogonA = (pLogonUserExA)GetProcAddress(adv, "LogonUserExA");
    pCredRenameW  fCredW  = (pCredRenameW)GetProcAddress(adv, "CredRenameW");
    pCredRenameA  fCredA  = (pCredRenameA)GetProcAddress(adv, "CredRenameA");
    pMSChap1      fChap1  = (pMSChap1)GetProcAddress(adv, "MSChapSrvChangePassword");
    pMSChap2      fChap2  = (pMSChap2)GetProcAddress(adv, "MSChapSrvChangePassword2");

    WCHAR uname_w[256] = { 0 };
    DWORD ulen_w = 256;
    CHECK(GetUserNameW(uname_w, &ulen_w), "GetUserNameW");
    char uname_a[256] = { 0 };
    DWORD ulen_a = 256;
    CHECK(GetUserNameA(uname_a, &ulen_a), "GetUserNameA");

    HANDLE tok = NULL;
    PSID lsid = NULL;
    PVOID prof = NULL;
    DWORD plen = 0;
    QUOTA_LIMITS ql;
    memset(&ql, 0, sizeof(ql));
    CHECK(fLogonW(uname_w, L".", L"pw", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
                  &tok, &lsid, &prof, &plen, &ql) &&
          tok != NULL && lsid != NULL && IsValidSid(lsid) && prof != NULL && plen > 0 && ql.MaximumWorkingSetSize > 0,
          "LogonUserExW full outputs");
    if (tok) CloseHandle(tok);
    if (lsid) LocalFree(lsid);
    if (prof) LocalFree(prof);

    tok = NULL; lsid = NULL; prof = NULL; plen = 0;
    CHECK(fLogonA(uname_a, ".", "pw", LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT,
                  &tok, &lsid, &prof, &plen, &ql) &&
          tok != NULL && lsid != NULL && IsValidSid(lsid) && prof != NULL && plen > 0,
          "LogonUserExA full outputs");
    if (tok) CloseHandle(tok);
    if (lsid) LocalFree(lsid);
    if (prof) LocalFree(prof);

    CHECK(!fLogonW(L"no_such_user_546", L".", L"pw", LOGON32_LOGON_INTERACTIVE, 0, &tok, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_LOGON_FAILURE, "LogonUserExW unknown user");
    CHECK(!fLogonW(uname_w, L".", L"pw", LOGON32_LOGON_INTERACTIVE, 0, &tok, NULL, &prof, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LogonUserExW profile without length fails");

    /* CredRenameW & CredRenameA */
    const WCHAR *t1 = L"Titania546_Old";
    const WCHAR *t2 = L"Titania546_Mid";
    const char  *t2a = "Titania546_Mid";
    const char  *t3a = "Titania546_New";
    const WCHAR *t3w = L"Titania546_New";
    CredDeleteW(t1, CRED_TYPE_GENERIC, 0);
    CredDeleteW(t2, CRED_TYPE_GENERIC, 0);
    CredDeleteW(t3w, CRED_TYPE_GENERIC, 0);

    CREDENTIALW cw;
    memset(&cw, 0, sizeof(cw));
    cw.Type = CRED_TYPE_GENERIC;
    cw.TargetName = (LPWSTR)t1;
    cw.Persist = CRED_PERSIST_SESSION;
    BYTE secret[6] = { 's', 'e', 'c', '5', '4', '6' };
    cw.CredentialBlob = secret;
    cw.CredentialBlobSize = sizeof(secret);
    cw.UserName = (LPWSTR)L"user546";
    CHECK(CredWriteW(&cw, 0), "CredWriteW setup");
    CHECK(fCredW(t1, t2, CRED_TYPE_GENERIC, 0), "CredRenameW");
    PCREDENTIALW readc = NULL;
    CHECK(!CredReadW(t1, CRED_TYPE_GENERIC, 0, &readc), "old cred gone after CredRenameW");
    CHECK(CredReadW(t2, CRED_TYPE_GENERIC, 0, &readc) && readc != NULL &&
          readc->CredentialBlobSize == sizeof(secret) && memcmp(readc->CredentialBlob, secret, sizeof(secret)) == 0,
          "new cred matches after CredRenameW");
    if (readc) CredFree(readc);

    CHECK(fCredA(t2a, t3a, CRED_TYPE_GENERIC, 0), "CredRenameA");
    readc = NULL;
    CHECK(CredReadW(t3w, CRED_TYPE_GENERIC, 0, &readc) && readc != NULL &&
          readc->CredentialBlobSize == sizeof(secret), "CredReadW after CredRenameA");
    if (readc) CredFree(readc);
    CHECK(!fCredW(L"NoSuchCred546", t3w, CRED_TYPE_GENERIC, 0) && GetLastError() == ERROR_NOT_FOUND, "CredRenameW missing -> NOT_FOUND");
    CHECK(!fCredW(t3w, t1, CRED_TYPE_GENERIC, 1) && GetLastError() == ERROR_INVALID_FLAGS, "CredRenameW bad flags");
    CredDeleteW(t3w, CRED_TYPE_GENERIC, 0);

    /* MSChapSrvChangePassword & 2 (preserve LastError) */
    const DWORD SENTINEL = 0x24681357u;
    SetLastError(SENTINEL);
    BYTE owf[16] = { 1 }, enc[516] = { 2 };
    CHECK(fChap1(NULL, NULL, FALSE, NULL, NULL, owf, owf) == ERROR_INVALID_PARAMETER, "MSChap1 NULL user");
    CHECK(fChap1(NULL, (LPWSTR)L"no_such_user_546", FALSE, NULL, NULL, owf, owf) == ERROR_NO_SUCH_USER, "MSChap1 no such user");
    CHECK(fChap1(NULL, uname_w, TRUE, owf, owf, owf, owf) == ERROR_WRONG_PASSWORD, "MSChap1 local user");
    CHECK(fChap2(NULL, (LPWSTR)L"no_such_user_546", enc, owf, FALSE, NULL, NULL) == ERROR_NO_SUCH_USER, "MSChap2 no such user");
    CHECK(fChap2(NULL, uname_w, enc, owf, TRUE, enc, owf) == ERROR_WRONG_PASSWORD, "MSChap2 local user");
    CHECK(GetLastError() == SENTINEL, "MSChap1/2 preserve LastError");
}

static void test_safer_codeauthz(HMODULE adv)
{
    typedef BOOL (WINAPI *pSaferCreate)(DWORD, DWORD, DWORD, PVOID *, PVOID);
    typedef BOOL (WINAPI *pSaferClose)(PVOID);
    typedef BOOL (WINAPI *pSaferCompute)(PVOID, HANDLE, PHANDLE, DWORD, PVOID);
    typedef BOOL (WINAPI *pSaferIdentify)(DWORD, PVOID, PVOID *, PVOID);
    typedef BOOL (WINAPI *pSaferGetLvl)(PVOID, DWORD, PVOID, DWORD, PDWORD);
    typedef BOOL (WINAPI *pSaferSetLvl)(PVOID, DWORD, PVOID, DWORD);
    typedef BOOL (WINAPI *pSaferGetPol)(DWORD, DWORD, DWORD, PVOID, PDWORD, PVOID);
    typedef BOOL (WINAPI *pSaferSetPol)(DWORD, DWORD, DWORD, PVOID, PVOID);
    typedef BOOL (WINAPI *pSaferRecEvt)(PVOID, LPCWSTR, PVOID);
    typedef BOOL (WINAPI *pSaferiChgReg)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pSaferiCmpTok)(HANDLE, HANDLE, PDWORD);
    typedef LONG (WINAPI *pSaferiDll)(HANDLE, TEST_LSA_US *);
    typedef BOOL (WINAPI *pSaferiPopReg)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pSaferiReplTok)(HANDLE, HANDLE, HANDLE);
    typedef BOOL (WINAPI *pSaferiHash)(DWORD, PBYTE, DWORD, DWORD, PDWORD, PDWORD);

    pSaferGetLvl   fGetLvl   = (pSaferGetLvl)GetProcAddress(adv, "SaferGetLevelInformation");
    pSaferSetPol   fSetPol   = (pSaferSetPol)GetProcAddress(adv, "SaferSetPolicyInformation");
    pSaferRecEvt   fRecEvt   = (pSaferRecEvt)GetProcAddress(adv, "SaferRecordEventLogEntry");
    pSaferCreate   fCreateC  = (pSaferCreate)GetProcAddress(adv, "CreateCodeAuthzLevel");
    pSaferClose    fCloseC   = (pSaferClose)GetProcAddress(adv, "CloseCodeAuthzLevel");
    pSaferCompute  fCompC    = (pSaferCompute)GetProcAddress(adv, "ComputeAccessTokenFromCodeAuthzLevel");
    pSaferIdentify fIdentC   = (pSaferIdentify)GetProcAddress(adv, "IdentifyCodeAuthzLevelW");
    pSaferGetLvl   fGetLvlC  = (pSaferGetLvl)GetProcAddress(adv, "GetInformationCodeAuthzLevelW");
    pSaferSetLvl   fSetLvlC  = (pSaferSetLvl)GetProcAddress(adv, "SetInformationCodeAuthzLevelW");
    pSaferGetPol   fGetPolC  = (pSaferGetPol)GetProcAddress(adv, "GetInformationCodeAuthzPolicyW");
    pSaferSetPol   fSetPolC  = (pSaferSetPol)GetProcAddress(adv, "SetInformationCodeAuthzPolicyW");
    pSaferRecEvt   fRecEvtI  = (pSaferRecEvt)GetProcAddress(adv, "SaferiRecordEventLogEntry");
    pSaferiChgReg  fChgReg   = (pSaferiChgReg)GetProcAddress(adv, "SaferiChangeRegistryScope");
    pSaferiCmpTok  fCmpTok   = (pSaferiCmpTok)GetProcAddress(adv, "SaferiCompareTokenLevels");
    pSaferiDll     fDllAllow = (pSaferiDll)GetProcAddress(adv, "SaferiIsDllAllowed");
    pSaferiPopReg  fPopReg   = (pSaferiPopReg)GetProcAddress(adv, "SaferiPopulateDefaultsInRegistry");
    pSaferiReplTok fReplTok  = (pSaferiReplTok)GetProcAddress(adv, "SaferiReplaceProcessThreadTokens");
    pSaferiHash    fHash     = (pSaferiHash)GetProcAddress(adv, "SaferiSearchMatchingHashRules");

    /* Policy get/set via Safer* and CodeAuthz* */
    DWORD val = 0x20000, out_v = 0, req = 0;
    CHECK(fSetPol(2 /* USER */, 3 /* DefaultLevel */, sizeof(val), &val, NULL), "SaferSetPolicyInformation DefaultLevel");
    CHECK(fGetPolC(2, 3, sizeof(out_v), &out_v, &req, NULL) && out_v == 0x20000, "GetInformationCodeAuthzPolicyW reads back");
    val = 0x40000;
    CHECK(fSetPolC(2, 3, sizeof(val), &val, NULL), "SetInformationCodeAuthzPolicyW restore");
    CHECK(!fSetPol(1, 1 /* LevelList */, sizeof(val), &val, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
          "SaferSetPolicyInformation LevelList read-only");

    /* Level create/set/get/compute/record/close via CodeAuthz + Safer interop */
    PVOID lvl = NULL;
    CHECK(fCreateC(1, 0x20000, 1, &lvl, NULL) && lvl != NULL, "CreateCodeAuthzLevel");
    DWORD lvl_id = 0, scope_id = 0, dis_max = 0;
    CHECK(fGetLvl(lvl, 1, &lvl_id, sizeof(lvl_id), &req) && lvl_id == 0x20000, "SaferGetLevelInformation LevelId");
    CHECK(fGetLvlC(lvl, 2, &scope_id, sizeof(scope_id), &req) && scope_id == 1, "GetInformationCodeAuthzLevelW ScopeId");
    CHECK(fGetLvl(lvl, 7, &dis_max, sizeof(dis_max), &req) && dis_max == 1, "SaferGetLevelInformation DisableMaxPriv");

    WCHAR custom_name[] = L"CustomLevel546";
    CHECK(fSetLvlC(lvl, 3, custom_name, sizeof(custom_name)), "SetInformationCodeAuthzLevelW FriendlyName");
    WCHAR qname[64] = { 0 };
    CHECK(fGetLvl(lvl, 3, qname, sizeof(qname), &req) && wcscmp(qname, L"CustomLevel546") == 0,
          "SaferGetLevelInformation FriendlyName roundtrip");
    CHECK(fRecEvt(lvl, L"C:\\test\\app546.exe", NULL), "SaferRecordEventLogEntry");
    CHECK(fRecEvtI(lvl, L"C:\\test\\app546.exe", NULL), "SaferiRecordEventLogEntry");

    HANDLE rtok = NULL;
    CHECK(fCompC(lvl, NULL, &rtok, 0, NULL) && rtok != NULL, "ComputeAccessTokenFromCodeAuthzLevel");
    CHECK(fCloseC(lvl), "CloseCodeAuthzLevel");

    PVOID id_lvl = NULL;
    CHECK(!fIdentC(0, NULL, &id_lvl, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && id_lvl == NULL,
          "IdentifyCodeAuthzLevelW(0, NULL) rejected");
    SAFER_CODE_PROPERTIES scp;
    memset(&scp, 0, sizeof(scp));
    scp.cbSize = sizeof(scp);
    scp.dwCheckFlags = SAFER_CRITERIA_URLZONE;
    CHECK(fIdentC(1, &scp, &id_lvl, NULL) && id_lvl != NULL, "IdentifyCodeAuthzLevelW");
    CHECK(fCloseC(id_lvl), "CloseCodeAuthzLevel identified");

    /* Saferi* helpers */
    CHECK(fChgReg(HKEY_CURRENT_USER, 0), "SaferiChangeRegistryScope");
    CHECK(!fChgReg(HKEY_CURRENT_USER, 1), "SaferiChangeRegistryScope bad flags");
    CHECK(fChgReg(NULL, 0), "SaferiChangeRegistryScope reset");
    CHECK(fPopReg(HKEY_LOCAL_MACHINE, 0), "SaferiPopulateDefaultsInRegistry");
    CHECK(!fPopReg(NULL, 0), "SaferiPopulateDefaultsInRegistry NULL");

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) && ptok != NULL, "OpenProcessToken");
    DWORD cmp = 99;
    CHECK(fCmpTok(ptok, ptok, &cmp) && cmp == 0, "SaferiCompareTokenLevels equal");
    CHECK(fCmpTok(ptok, rtok, &cmp) && cmp == 1, "SaferiCompareTokenLevels primary > restricted");
    CHECK(fCmpTok(rtok, ptok, &cmp) && cmp == (DWORD)-1, "SaferiCompareTokenLevels restricted < primary");
    CHECK(fReplTok(ptok, GetCurrentProcess(), GetCurrentThread()), "SaferiReplaceProcessThreadTokens");
    CHECK(!fReplTok((HANDLE)(INT_PTR)0xDEAD, GetCurrentProcess(), GetCurrentThread()), "SaferiReplaceProcessThreadTokens bad tok");
    if (ptok) CloseHandle(ptok);
    if (rtok) CloseHandle(rtok);

    const DWORD SENTINEL = 0x76543210u;
    SetLastError(SENTINEL);
    TEST_LSA_US dname;
    init_lsa_us(&dname, L"C:\\Windows\\System32\\kernel32.dll");
    CHECK(fDllAllow(NULL, &dname) == 0, "SaferiIsDllAllowed allowed");
    CHECK(fDllAllow((HANDLE)(INT_PTR)0xDEAD, &dname) == (LONG)0xC0000008, "SaferiIsDllAllowed bad handle");
    CHECK(GetLastError() == SENTINEL, "SaferiIsDllAllowed preserves LastError");

    BYTE hash[32] = { 0xAB };
    DWORD flvl = 1, sflags = 1;
    CHECK(!fHash(0x800C, hash, sizeof(hash), 4096, &flvl, &sflags) && GetLastError() == ERROR_NOT_FOUND && flvl == 0,
          "SaferiSearchMatchingHashRules not found");
}

static void test_efs_and_appmgmt(HMODULE adv)
{
    typedef DWORD (WINAPI *pAddUsers)(LPCWSTR, TEST_EFS_CERT_LIST *);
    typedef DWORD (WINAPI *pAddUsersEx)(LPCWSTR, TEST_EFS_CERT_LIST *, DWORD, PVOID);
    typedef DWORD (WINAPI *pDupEnc)(LPCWSTR, LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
    typedef DWORD (WINAPI *pKeyInfo)(LPCWSTR, DWORD, PVOID *);
    typedef BOOL  (WINAPI *pEncDisable)(LPCWSTR, BOOL);
    typedef DWORD (WINAPI *pFlushCache)(LPCWSTR);
    typedef VOID  (WINAPI *pFreePtr)(PVOID);
    typedef DWORD (WINAPI *pGetMeta)(LPCWSTR, PDWORD, PBYTE *);
    typedef DWORD (WINAPI *pQueryList)(LPCWSTR, TEST_EFS_CERT_HASH_LIST **);
    typedef DWORD (WINAPI *pRemUsers)(LPCWSTR, TEST_EFS_CERT_HASH_LIST *);
    typedef DWORD (WINAPI *pSetMeta)(LPCWSTR, PBYTE, PBYTE, PVOID, DWORD, PVOID);
    typedef DWORD (WINAPI *pSetKey)(TEST_EFS_CERT *);
    typedef DWORD (WINAPI *pSetKeyEx)(TEST_EFS_CERT *, DWORD, DWORD, PVOID);
    typedef DWORD (WINAPI *pUsePinW)(HANDLE, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *pUsePinA)(HANDLE, LPCSTR, DWORD);

    typedef VOID  (WINAPI *pGetLocalData)(WCHAR *, LPWSTR *, LPWSTR *);
    typedef DWORD (WINAPI *pGetLocalApps)(BOOL, LPDWORD, PVOID *);
    typedef DWORD (WINAPI *pGetCats)(DWORD, TEST_APPCATEGORYINFOLIST *);
    typedef DWORD (WINAPI *pGetApps)(GUID *, DWORD, DWORD, LPDWORD, PVOID *);
    typedef DWORD (WINAPI *pInstallApp)(TEST_INSTALLDATA *);
    typedef DWORD (WINAPI *pUninstallApp)(WCHAR *, DWORD);

    pAddUsers     fAddU    = (pAddUsers)GetProcAddress(adv, "AddUsersToEncryptedFile");
    pAddUsersEx   fAddUEx  = (pAddUsersEx)GetProcAddress(adv, "AddUsersToEncryptedFileEx");
    pDupEnc       fDup     = (pDupEnc)GetProcAddress(adv, "DuplicateEncryptionInfoFile");
    pKeyInfo      fKeyInfo = (pKeyInfo)GetProcAddress(adv, "EncryptedFileKeyInfo");
    pEncDisable   fDis     = (pEncDisable)GetProcAddress(adv, "EncryptionDisable");
    pFlushCache   fFlush   = (pFlushCache)GetProcAddress(adv, "FlushEfsCache");
    pFreePtr      fFreeKI  = (pFreePtr)GetProcAddress(adv, "FreeEncryptedFileKeyInfo");
    pFreePtr      fFreeMt  = (pFreePtr)GetProcAddress(adv, "FreeEncryptedFileMetadata");
    pFreePtr      fFreeHL  = (pFreePtr)GetProcAddress(adv, "FreeEncryptionCertificateHashList");
    pGetMeta      fGetMt   = (pGetMeta)GetProcAddress(adv, "GetEncryptedFileMetadata");
    pQueryList    fQRec    = (pQueryList)GetProcAddress(adv, "QueryRecoveryAgentsOnEncryptedFile");
    pQueryList    fQUsr    = (pQueryList)GetProcAddress(adv, "QueryUsersOnEncryptedFile");
    pRemUsers     fRemU    = (pRemUsers)GetProcAddress(adv, "RemoveUsersFromEncryptedFile");
    pSetMeta      fSetMt   = (pSetMeta)GetProcAddress(adv, "SetEncryptedFileMetadata");
    pSetKey       fSetKey  = (pSetKey)GetProcAddress(adv, "SetUserFileEncryptionKey");
    pSetKeyEx     fSetKeyE = (pSetKeyEx)GetProcAddress(adv, "SetUserFileEncryptionKeyEx");
    pUsePinW      fPinW    = (pUsePinW)GetProcAddress(adv, "UsePinForEncryptedFilesW");
    pUsePinA      fPinA    = (pUsePinA)GetProcAddress(adv, "UsePinForEncryptedFilesA");

    pGetLocalData fAppData = (pGetLocalData)GetProcAddress(adv, "GetLocalManagedApplicationData");
    pGetLocalApps fLocApps = (pGetLocalApps)GetProcAddress(adv, "GetLocalManagedApplications");
    pGetCats      fAppCats = (pGetCats)GetProcAddress(adv, "GetManagedApplicationCategories");
    pGetApps      fManApps = (pGetApps)GetProcAddress(adv, "GetManagedApplications");
    pInstallApp   fInstApp = (pInstallApp)GetProcAddress(adv, "InstallApplication");
    pUninstallApp fUninApp = (pUninstallApp)GetProcAddress(adv, "UninstallApplication");

    /* Create temp dir and temp file */
    WCHAR tmp_root[MAX_PATH] = { 0 };
    CHECK(GetTempPathW(MAX_PATH, tmp_root) > 0, "GetTempPathW");
    WCHAR dir_path[MAX_PATH], file_path[MAX_PATH], ini_path[MAX_PATH], missing_path[MAX_PATH];
    wsprintfW(dir_path, L"%stitania_efs_546_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir_path, NULL);
    wsprintfW(file_path, L"%s\\plain.txt", dir_path);
    wsprintfW(ini_path, L"%s\\desktop.ini", dir_path);
    wsprintfW(missing_path, L"%s\\missing_546.txt", dir_path);
    HANDLE hf = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* M4: EncryptionDisable (BOOL API) preserves unrelated desktop.ini sections */
    {
        HANDLE hini = CreateFileW(ini_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        const char *seed = "[.ShellClassInfo]\r\nIconResource=test546.ico\r\n";
        DWORD nw = 0;
        CHECK(hini != INVALID_HANDLE_VALUE && WriteFile(hini, seed, (DWORD)strlen(seed), &nw, NULL), "seed desktop.ini");
        if (hini != INVALID_HANDLE_VALUE) CloseHandle(hini);
    }
    CHECK(fDis(dir_path, TRUE), "EncryptionDisable TRUE");
    {
        char buf[512] = { 0 };
        DWORD nr = 0;
        HANDLE hini = CreateFileW(ini_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hini != INVALID_HANDLE_VALUE && ReadFile(hini, buf, sizeof(buf) - 1, &nr, NULL), "read desktop.ini after TRUE");
        if (hini != INVALID_HANDLE_VALUE) CloseHandle(hini);
        CHECK(strstr(buf, "[.ShellClassInfo]") != NULL && strstr(buf, "IconResource=test546.ico") != NULL &&
              strstr(buf, "[Encryption]") != NULL && strstr(buf, "Disable=1") != NULL,
              "EncryptionDisable TRUE preserves [.ShellClassInfo] and sets Disable=1");
    }
    CHECK(fDis(dir_path, FALSE), "EncryptionDisable FALSE");
    {
        char buf[512] = { 0 };
        DWORD nr = 0;
        HANDLE hini = CreateFileW(ini_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hini != INVALID_HANDLE_VALUE && ReadFile(hini, buf, sizeof(buf) - 1, &nr, NULL), "read desktop.ini after FALSE");
        if (hini != INVALID_HANDLE_VALUE) CloseHandle(hini);
        CHECK(strstr(buf, "IconResource=test546.ico") != NULL && strstr(buf, "Disable=0") != NULL &&
              strstr(buf, "Disable=1") == NULL,
              "EncryptionDisable FALSE preserves [.ShellClassInfo] and flips Disable=0");
    }
    CHECK(!fDis(file_path, TRUE) && GetLastError() == ERROR_DIRECTORY, "EncryptionDisable on file -> ERROR_DIRECTORY");
    CHECK(!fDis(missing_path, TRUE) && GetLastError() == ERROR_PATH_NOT_FOUND, "EncryptionDisable missing -> PATH_NOT_FOUND");

    /* Direct-return EFS APIs must preserve LastError */
    const DWORD SENTINEL = 0x55AA1234u;
    SetLastError(SENTINEL);

    BYTE cert_bytes[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    TEST_EFS_CERT_BLOB cblob = { 1, sizeof(cert_bytes), cert_bytes };
    TEST_EFS_CERT cert = { sizeof(TEST_EFS_CERT), NULL, &cblob };
    TEST_EFS_CERT *cert_ptrs[1] = { &cert };
    TEST_EFS_CERT_LIST clist = { 1, cert_ptrs };

    BYTE hash_bytes[20] = { 9 };
    TEST_EFS_HASH_BLOB hblob = { sizeof(hash_bytes), hash_bytes };
    TEST_EFS_CERT_HASH chash = { sizeof(TEST_EFS_CERT_HASH), NULL, &hblob, NULL };
    TEST_EFS_CERT_HASH *hash_ptrs[1] = { &chash };
    TEST_EFS_CERT_HASH_LIST hlist = { 1, hash_ptrs };

    CHECK(fSetKey(NULL) == ERROR_SUCCESS, "SetUserFileEncryptionKey NULL");
    CHECK(fSetKey(&cert) == ERROR_SUCCESS, "SetUserFileEncryptionKey cert");
    CHECK(fSetKeyE(&cert, 0, 0, NULL) == ERROR_SUCCESS, "SetUserFileEncryptionKeyEx");
    CHECK(fSetKeyE(&cert, 0, 0, (PVOID)1) == ERROR_INVALID_PARAMETER, "SetUserFileEncryptionKeyEx bad reserved");
    CHECK(fFlush(NULL) == ERROR_SUCCESS, "FlushEfsCache NULL");
    CHECK(fFlush(L"localhost") == ERROR_SUCCESS, "FlushEfsCache localhost");

    CHECK(fAddU(missing_path, &clist) == ERROR_FILE_NOT_FOUND, "AddUsers missing");
    CHECK(fAddU(file_path, &clist) == 6007 /* ERROR_FILE_NOT_ENCRYPTED */, "AddUsers plain file");
    CHECK(fAddUEx(file_path, &clist, 0, NULL) == 6007, "AddUsersEx plain file");
    CHECK(fAddUEx(file_path, &clist, 0, (PVOID)1) == ERROR_INVALID_PARAMETER, "AddUsersEx bad reserved");
    CHECK(fDup(missing_path, file_path, CREATE_ALWAYS, 0, NULL) == ERROR_FILE_NOT_FOUND, "DupEnc missing");
    CHECK(fDup(file_path, missing_path, CREATE_ALWAYS, 0, NULL) == 6007, "DupEnc plain");

    PVOID ki = (PVOID)1;
    CHECK(fKeyInfo(file_path, 1, &ki) == 6007 && ki == NULL, "EncryptedFileKeyInfo plain");
    DWORD msz = 99; PBYTE mptr = (PBYTE)1;
    CHECK(fGetMt(file_path, &msz, &mptr) == 6007 && msz == 0 && mptr == NULL, "GetEncryptedFileMetadata plain");
    BYTE fake_meta[8] = { 0 };
    CHECK(fSetMt(file_path, NULL, fake_meta, NULL, 0, NULL) == 6007, "SetEncryptedFileMetadata plain");
    /* M2: param 6 (pCertificatesAdded) is ENCRYPTION_CERTIFICATE_HASH_LIST */
    CHECK(fSetMt(file_path, NULL, fake_meta, NULL, 0, &hlist) == 6007, "SetEncryptedFileMetadata with ENCRYPTION_CERTIFICATE_HASH_LIST");

    TEST_EFS_CERT_HASH_LIST *qlist = (TEST_EFS_CERT_HASH_LIST *)1;
    CHECK(fQUsr(file_path, &qlist) == 6007 && qlist == NULL, "QueryUsersOnEncryptedFile plain");
    qlist = (TEST_EFS_CERT_HASH_LIST *)1;
    CHECK(fQRec(file_path, &qlist) == 6007 && qlist == NULL, "QueryRecoveryAgentsOnEncryptedFile plain");
    CHECK(fRemU(file_path, &hlist) == 6007, "RemoveUsersFromEncryptedFile plain");

    /* Free* helpers on NULL and real guest-heap blocks */
    fFreeKI(NULL);
    fFreeMt(NULL);
    fFreeHL(NULL);
    fFreeKI(LocalAlloc(LPTR, 32));
    fFreeMt(LocalAlloc(LPTR, 32));
    fFreeHL(LocalAlloc(LPTR, 32));

    CHECK(fPinW(NULL, L"1234", 0) == ERROR_NOT_SUPPORTED, "UsePinForEncryptedFilesW");
    CHECK(fPinA(NULL, "1234", 0) == ERROR_NOT_SUPPORTED, "UsePinForEncryptedFilesA");
    CHECK(GetLastError() == SENTINEL, "All direct-return EFS APIs preserved LastError");

    /* AppMgmt (6) — all preserve LastError */
    LPWSTR disp = (LPWSTR)1, sup = (LPWSTR)1;
    fAppData((WCHAR *)L"{00000000-0000-0000-0000-000000000000}", &disp, &sup);
    CHECK(disp == NULL && sup == NULL, "GetLocalManagedApplicationData");

    DWORD n_apps = 99;
    PVOID p_apps = (PVOID)1;
    CHECK(fLocApps(TRUE, &n_apps, &p_apps) == ERROR_SUCCESS && n_apps == 0 && p_apps == NULL, "GetLocalManagedApplications");
    CHECK(fLocApps(TRUE, NULL, &p_apps) == ERROR_INVALID_PARAMETER, "GetLocalManagedApplications NULL");

    TEST_APPCATEGORYINFOLIST cats;
    cats.cCategory = 99;
    cats.pCategoryInfo = (TEST_APPCATEGORYINFO *)1;
    CHECK(fAppCats(0, &cats) == ERROR_SUCCESS && cats.cCategory == 0 && cats.pCategoryInfo == NULL, "GetManagedApplicationCategories");
    CHECK(fAppCats(1, &cats) == ERROR_INVALID_PARAMETER, "GetManagedApplicationCategories nonzero reserved");

    n_apps = 99; p_apps = (PVOID)1;
    CHECK(fManApps(NULL, 1 /* USERAPPLICATIONS */, 0x10000, &n_apps, &p_apps) == ERROR_SUCCESS && n_apps == 0 && p_apps == NULL,
          "GetManagedApplications user");
    CHECK(fManApps(NULL, 2 /* FROMCATEGORY without GUID */, 0x10000, &n_apps, &p_apps) == ERROR_INVALID_PARAMETER,
          "GetManagedApplications FROMCATEGORY NULL guid");
    CHECK(fManApps(NULL, 1, 1, &n_apps, &p_apps) == ERROR_INVALID_PARAMETER, "GetManagedApplications bad infolevel");

    TEST_INSTALLDATA idata;
    memset(&idata, 0, sizeof(idata));
    idata.Type = 2; /* FILEEXT */
    idata.Spec.FileExt = (WCHAR *)L".xyz";
    CHECK(fInstApp(&idata) == ERROR_INSTALL_SOURCE_ABSENT, "InstallApplication FILEEXT");
    idata.Type = 99;
    CHECK(fInstApp(&idata) == ERROR_INVALID_PARAMETER, "InstallApplication bad type");

    CHECK(fUninApp((WCHAR *)L"{11111111-1111-1111-1111-111111111111}", 0) == ERROR_UNKNOWN_PRODUCT, "UninstallApplication");
    CHECK(fUninApp(NULL, 0) == ERROR_INVALID_PARAMETER, "UninstallApplication NULL");
    CHECK(GetLastError() == SENTINEL, "All AppMgmt APIs preserved LastError");

    /* Cleanup temp files */
    DeleteFileW(ini_path);
    DeleteFileW(file_path);
    RemoveDirectoryW(dir_path);
}

int main(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!adv) return 1;

    int resolved = 0;
    for (int i = 0; i < 75; i++) {
        FARPROC p = GetProcAddress(adv, kAll75Exports[i]);
        if (p) resolved++;
        else printf("MISSING EXPORT: %s\n", kAll75Exports[i]);
    }
    CHECK(resolved == 75, "All 75 ADV-3 exports resolved on advapi32.dll");

    test_lsa(adv);
    test_logon_cred_mschap(adv);
    test_safer_codeauthz(adv);
    test_efs_and_appmgmt(adv);

    printf("advapi32_lsa_efs_546: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("ADVAPI32_LSA_EFS_546 OK\n");
        return 0;
    }
    return 1;
}
