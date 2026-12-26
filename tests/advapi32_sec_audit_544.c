/*
 * advapi32_sec_audit_544.c: Wave ADV-1 (Topic 544) — comprehensive test for all 64
 * advapi32 security, ACL, SD, Audit, Inheritance & Trustee exports (including all 11
 * shared kernelbase ∩ advapi32 exports).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define SENTINEL_ERR 0x13572468u

/* Function pointer typedefs matching exact Win32 ABI / i386 stdcall arities */
typedef BOOL (WINAPI *pfn_AccessCheckByTypeAndAuditAlarmA)(
    LPCSTR, LPVOID, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD,
    AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING,
    BOOL, LPDWORD, LPBOOL, LPBOOL);
typedef BOOL (WINAPI *pfn_AccessCheckByTypeAndAuditAlarmW)(
    LPCWSTR, LPVOID, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, PSID, DWORD,
    AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING,
    BOOL, LPDWORD, LPBOOL, LPBOOL);
typedef BOOL (WINAPI *pfn_AccessCheckByTypeResultListAndAuditAlarmA)(
    LPCSTR, LPVOID, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD,
    AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING,
    BOOL, LPDWORD, LPDWORD, LPBOOL);
typedef BOOL (WINAPI *pfn_AccessCheckByTypeResultListAndAuditAlarmW)(
    LPCWSTR, LPVOID, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, PSID, DWORD,
    AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING,
    BOOL, LPDWORD, LPDWORD, LPBOOL);
typedef BOOL (WINAPI *pfn_AccessCheckByTypeResultListAndAuditAlarmByHandleA)(
    LPCSTR, LPVOID, HANDLE, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR, PSID, DWORD,
    AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING,
    BOOL, LPDWORD, LPDWORD, LPBOOL);
typedef BOOL (WINAPI *pfn_AccessCheckByTypeResultListAndAuditAlarmByHandleW)(
    LPCWSTR, LPVOID, HANDLE, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR, PSID, DWORD,
    AUDIT_EVENT_TYPE, DWORD, POBJECT_TYPE_LIST, DWORD, PGENERIC_MAPPING,
    BOOL, LPDWORD, LPDWORD, LPBOOL);

typedef BOOLEAN (WINAPI *pfn_AuditComputeEffectivePolicyByToken)(HANDLE, const GUID *, ULONG, PAUDIT_POLICY_INFORMATION *);
typedef BOOLEAN (WINAPI *pfn_AuditLookupCategoryGuidFromCategoryId)(POLICY_AUDIT_EVENT_TYPE, GUID *);
typedef BOOLEAN (WINAPI *pfn_AuditLookupCategoryIdFromCategoryGuid)(const GUID *, PPOLICY_AUDIT_EVENT_TYPE);
typedef BOOLEAN (WINAPI *pfn_AuditLookupCategoryNameA)(const GUID *, LPSTR *);
typedef BOOLEAN (WINAPI *pfn_AuditLookupSubCategoryNameA)(const GUID *, LPSTR *);
typedef BOOLEAN (WINAPI *pfn_AuditQueryGlobalSaclA)(LPCSTR, PACL *);
typedef BOOLEAN (WINAPI *pfn_AuditSetGlobalSaclA)(LPCSTR, PACL);
typedef VOID    (WINAPI *pfn_AuditFree)(PVOID);

typedef DWORD (WINAPI *pfn_GetSecurityDescriptorRMControl)(PSECURITY_DESCRIPTOR, PUCHAR);
typedef DWORD (WINAPI *pfn_SetSecurityDescriptorRMControl)(PSECURITY_DESCRIPTOR, PUCHAR);
typedef BOOL  (WINAPI *pfn_IsValidRelativeSecurityDescriptor)(PSECURITY_DESCRIPTOR, ULONG, SECURITY_INFORMATION);
typedef BOOL  (WINAPI *pfn_MakeAbsoluteSD2)(PSECURITY_DESCRIPTOR, LPDWORD);
typedef VOID  (WINAPI *pfn_QuerySecurityAccessMask)(SECURITY_INFORMATION, LPDWORD);
typedef VOID  (WINAPI *pfn_SetSecurityAccessMask)(SECURITY_INFORMATION, LPDWORD);
typedef BOOL  (WINAPI *pfn_GetStringConditionFromBinary)(const BYTE *, DWORD, DWORD, LPWSTR *);
typedef BOOL  (WINAPI *pfn_ConvertSDToStringSDDomainW)(PSID, PSID, PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPWSTR *, PULONG);
typedef BOOL  (WINAPI *pfn_ConvertSDToStringSDRootDomainA)(PSID, PSECURITY_DESCRIPTOR, DWORD, SECURITY_INFORMATION, LPSTR *, PULONG);
typedef BOOL  (WINAPI *pfn_ConvertStringSDToSDRootDomainA)(PSID, LPCSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);

typedef DWORD (WINAPI *pfn_GetInheritanceSourceA)(LPSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, BOOL, GUID **, DWORD, PACL, PFN_OBJECT_MGR_FUNCTS, PGENERIC_MAPPING, PINHERITED_FROMA);
typedef DWORD (WINAPI *pfn_GetInheritanceSourceW)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, BOOL, GUID **, DWORD, PACL, PFN_OBJECT_MGR_FUNCTS, PGENERIC_MAPPING, PINHERITED_FROMW);
typedef DWORD (WINAPI *pfn_FreeInheritedFromArray)(PINHERITED_FROMW, USHORT, PFN_OBJECT_MGR_FUNCTS);
typedef VOID  (WINAPI *TEST_FN_PROGRESS)(LPWSTR, DWORD, PPROG_INVOKE_SETTING, PVOID, BOOL);
typedef DWORD (WINAPI *pfn_TreeResetNamedSecurityInfoA)(LPSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, BOOL, TEST_FN_PROGRESS, PROG_INVOKE_SETTING, PVOID);
typedef DWORD (WINAPI *pfn_TreeSetNamedSecurityInfoA)(LPSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, DWORD, TEST_FN_PROGRESS, PROG_INVOKE_SETTING, PVOID);

typedef VOID  (WINAPI *pfn_BuildImpersonateExplicitAccessWithNameA)(PEXPLICIT_ACCESS_A, LPSTR, PTRUSTEE_A, DWORD, ACCESS_MODE, DWORD);
typedef VOID  (WINAPI *pfn_BuildImpersonateExplicitAccessWithNameW)(PEXPLICIT_ACCESS_W, LPWSTR, PTRUSTEE_W, DWORD, ACCESS_MODE, DWORD);
typedef VOID  (WINAPI *pfn_BuildImpersonateTrusteeA)(PTRUSTEE_A, PTRUSTEE_A);
typedef VOID  (WINAPI *pfn_BuildImpersonateTrusteeW)(PTRUSTEE_W, PTRUSTEE_W);
typedef PTRUSTEE_A (WINAPI *pfn_GetMultipleTrusteeA)(PTRUSTEE_A);
typedef PTRUSTEE_W (WINAPI *pfn_GetMultipleTrusteeW)(PTRUSTEE_W);
typedef MULTIPLE_TRUSTEE_OPERATION (WINAPI *pfn_GetMultipleTrusteeOperationA)(PTRUSTEE_A);
typedef MULTIPLE_TRUSTEE_OPERATION (WINAPI *pfn_GetMultipleTrusteeOperationW)(PTRUSTEE_W);

typedef DWORD (WINAPI *pfn_ConvertAccessToSecurityDescriptorA)(PACTRL_ACCESSA, PACTRL_AUDITA, LPCSTR, LPCSTR, PSECURITY_DESCRIPTOR *);
typedef DWORD (WINAPI *pfn_ConvertAccessToSecurityDescriptorW)(PACTRL_ACCESSW, PACTRL_AUDITW, LPCWSTR, LPCWSTR, PSECURITY_DESCRIPTOR *);
typedef DWORD (WINAPI *pfn_ConvertSecurityDescriptorToAccessA)(HANDLE, SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PACTRL_ACCESSA *, PACTRL_AUDITA *, LPSTR *, LPSTR *);
typedef DWORD (WINAPI *pfn_ConvertSecurityDescriptorToAccessW)(HANDLE, SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PACTRL_ACCESSW *, PACTRL_AUDITW *, LPWSTR *, LPWSTR *);
typedef DWORD (WINAPI *pfn_ConvertSecurityDescriptorToAccessNamedA)(LPCSTR, SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PACTRL_ACCESSA *, PACTRL_AUDITA *, LPSTR *, LPSTR *);
typedef DWORD (WINAPI *pfn_ConvertSecurityDescriptorToAccessNamedW)(LPCWSTR, SE_OBJECT_TYPE, PSECURITY_DESCRIPTOR, PACTRL_ACCESSW *, PACTRL_AUDITW *, LPWSTR *, LPWSTR *);
typedef DWORD (WINAPI *pfn_GetAccessPermissionsForObjectA)(LPCSTR, SE_OBJECT_TYPE, LPCSTR, LPCSTR, PULONG, PACTRL_ACCESS_INFOA *, PULONG, PACTRL_CONTROL_INFOA *, LPDWORD);
typedef DWORD (WINAPI *pfn_GetAccessPermissionsForObjectW)(LPCWSTR, SE_OBJECT_TYPE, LPCWSTR, LPCWSTR, PULONG, PACTRL_ACCESS_INFOW *, PULONG, PACTRL_CONTROL_INFOW *, LPDWORD);
typedef DWORD (WINAPI *pfn_SetEntriesInAccessListA)(ULONG, PACTRL_ACCESS_ENTRYA, ACCESS_MODE, LPCSTR, PACTRL_ACCESSA, PACTRL_ACCESSA *);
typedef DWORD (WINAPI *pfn_SetEntriesInAccessListW)(ULONG, PACTRL_ACCESS_ENTRYW, ACCESS_MODE, LPCWSTR, PACTRL_ACCESSW, PACTRL_ACCESSW *);
typedef DWORD (WINAPI *pfn_SetEntriesInAuditListA)(ULONG, PACTRL_ACCESS_ENTRYA, ACCESS_MODE, LPCSTR, PACTRL_AUDITA, PACTRL_AUDITA *);
typedef DWORD (WINAPI *pfn_SetEntriesInAuditListW)(ULONG, PACTRL_ACCESS_ENTRYW, ACCESS_MODE, LPCWSTR, PACTRL_AUDITW, PACTRL_AUDITW *);
typedef DWORD (WINAPI *pfn_SetNamedSecurityInfoExA)(LPCSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, LPCSTR, PACTRL_ACCESSA, PACTRL_AUDITA, LPCSTR, LPCSTR, PACTRL_OVERLAPPED);
typedef DWORD (WINAPI *pfn_SetNamedSecurityInfoExW)(LPCWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, LPCWSTR, PACTRL_ACCESSW, PACTRL_AUDITW, LPCWSTR, LPCWSTR, PACTRL_OVERLAPPED);
typedef DWORD (WINAPI *pfn_SetSecurityInfoExA)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, LPCSTR, PACTRL_ACCESSA, PACTRL_AUDITA, LPCSTR, LPCSTR, PACTRL_OVERLAPPED);
typedef DWORD (WINAPI *pfn_SetSecurityInfoExW)(HANDLE, SE_OBJECT_TYPE, SECURITY_INFORMATION, LPCWSTR, PACTRL_ACCESSW, PACTRL_AUDITW, LPCWSTR, LPCWSTR, PACTRL_OVERLAPPED);
typedef DWORD (WINAPI *pfn_TrusteeAccessToObjectA)(LPCSTR, SE_OBJECT_TYPE, LPCSTR, PTRUSTEE_A, ULONG, PTRUSTEE_ACCESSA);
typedef DWORD (WINAPI *pfn_TrusteeAccessToObjectW)(LPCWSTR, SE_OBJECT_TYPE, LPCWSTR, PTRUSTEE_W, ULONG, PTRUSTEE_ACCESSW);
typedef DWORD (WINAPI *pfn_CancelOverlappedAccess)(PACTRL_OVERLAPPED);
typedef DWORD (WINAPI *pfn_GetOverlappedAccessResults)(PACTRL_OVERLAPPED, BOOL, PDWORD, PULONG);

typedef LONG  (WINAPI *pfn_CveEventWrite)(LPCWSTR, LPCWSTR);
typedef LONG  (WINAPI *pfn_RegDisablePredefinedCacheEx)(VOID);
typedef BOOL  (WINAPI *pfn_ObjectDeleteAuditAlarmA)(LPCSTR, LPVOID, BOOL);
typedef DWORD (WINAPI *pfn_GetMangledSiteSid)(PSID, ULONG, LPWSTR);
typedef PSID  (WINAPI *pfn_GetSiteSidFromToken)(HANDLE);
typedef BOOL  (WINAPI *pfn_IsProcessRestricted)(VOID);
typedef BOOL  (WINAPI *pfn_IsTokenUntrusted)(HANDLE);
typedef NTSTATUS (WINAPI *pfn_LsaClearAuditLog)(LSA_HANDLE);

static int g_progress_hits = 0;
static VOID WINAPI test_tree_progress(LPWSTR obj_name, DWORD status, PPROG_INVOKE_SETTING invoke, PVOID args, BOOL sec_set)
{
    (void)obj_name; (void)status; (void)invoke; (void)sec_set;
    if (args) (*(int *)args)++;
    g_progress_hits++;
}

int main(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(adv != NULL && kb != NULL && k32 != NULL, "load advapi32/kernelbase/kernel32");
    if (!adv || !kb || !k32) return 1;

    /* 1. Verify all 64 exports resolve on advapi32.dll */
    static const char *const all_64[64] = {
        "AccessCheckByTypeAndAuditAlarmA", "AccessCheckByTypeAndAuditAlarmW",
        "AccessCheckByTypeResultListAndAuditAlarmA", "AccessCheckByTypeResultListAndAuditAlarmW",
        "AccessCheckByTypeResultListAndAuditAlarmByHandleA", "AccessCheckByTypeResultListAndAuditAlarmByHandleW",
        "AuditComputeEffectivePolicyByToken", "AuditLookupCategoryGuidFromCategoryId",
        "AuditLookupCategoryIdFromCategoryGuid", "AuditLookupCategoryNameA",
        "AuditLookupSubCategoryNameA", "AuditQueryGlobalSaclA", "AuditSetGlobalSaclA",
        "GetSecurityDescriptorRMControl", "SetSecurityDescriptorRMControl",
        "IsValidRelativeSecurityDescriptor", "MakeAbsoluteSD2",
        "QuerySecurityAccessMask", "SetSecurityAccessMask",
        "GetStringConditionFromBinary", "ConvertSDToStringSDDomainW",
        "ConvertSDToStringSDRootDomainA", "ConvertStringSDToSDRootDomainA",
        "GetInheritanceSourceA", "GetInheritanceSourceW", "FreeInheritedFromArray",
        "TreeResetNamedSecurityInfoA", "TreeSetNamedSecurityInfoA",
        "BuildImpersonateExplicitAccessWithNameA", "BuildImpersonateExplicitAccessWithNameW",
        "BuildImpersonateTrusteeA", "BuildImpersonateTrusteeW",
        "GetMultipleTrusteeA", "GetMultipleTrusteeW",
        "GetMultipleTrusteeOperationA", "GetMultipleTrusteeOperationW",
        "ConvertAccessToSecurityDescriptorA", "ConvertAccessToSecurityDescriptorW",
        "ConvertSecurityDescriptorToAccessA", "ConvertSecurityDescriptorToAccessW",
        "ConvertSecurityDescriptorToAccessNamedA", "ConvertSecurityDescriptorToAccessNamedW",
        "GetAccessPermissionsForObjectA", "GetAccessPermissionsForObjectW",
        "SetEntriesInAccessListA", "SetEntriesInAccessListW",
        "SetEntriesInAuditListA", "SetEntriesInAuditListW",
        "SetNamedSecurityInfoExA", "SetNamedSecurityInfoExW",
        "SetSecurityInfoExA", "SetSecurityInfoExW",
        "TrusteeAccessToObjectA", "TrusteeAccessToObjectW",
        "CancelOverlappedAccess", "GetOverlappedAccessResults",
        "CveEventWrite", "RegDisablePredefinedCacheEx", "ObjectDeleteAuditAlarmA",
        "GetMangledSiteSid", "GetSiteSidFromToken",
        "IsProcessRestricted", "IsTokenUntrusted", "LsaClearAuditLog",
    };
    for (int i = 0; i < 64; i++) {
        FARPROC fp = GetProcAddress(adv, all_64[i]);
        CHECK(fp != NULL, "advapi32!%s must resolve", all_64[i]);
    }

    /* All 11 shared kernelbase ∩ advapi32 exports resolve on kernelbase. In kernel32 Windows 11 26100 has one of them,
     * RegDisablePredefinedCacheEx (recorded export lists: ordinal 1210 on x64, 1207 on x86), and none of the other ten */
    static const char *const shared_11[11] = {
        "AccessCheckByTypeAndAuditAlarmW",
        "AccessCheckByTypeResultListAndAuditAlarmW",
        "AccessCheckByTypeResultListAndAuditAlarmByHandleW",
        "CveEventWrite",
        "GetSecurityDescriptorRMControl",
        "SetSecurityDescriptorRMControl",
        "IsValidRelativeSecurityDescriptor",
        "MakeAbsoluteSD2",
        "QuerySecurityAccessMask",
        "SetSecurityAccessMask",
        "RegDisablePredefinedCacheEx",
    };
    for (int i = 0; i < 11; i++) {
        CHECK(GetProcAddress(kb, shared_11[i]) != NULL, "kernelbase!%s must resolve", shared_11[i]);
        if (i < 10) CHECK(GetProcAddress(k32, shared_11[i]) == NULL, "kernel32!%s must NOT leak", shared_11[i]);
        else CHECK(GetProcAddress(k32, shared_11[i]) != NULL, "kernel32!%s must resolve", shared_11[i]);
    }

    void *bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "alloc PAGE_NOACCESS");

    /* 2. Group 1: AccessCheckByType*AuditAlarm* (6) */
    {
        pfn_AccessCheckByTypeAndAuditAlarmA pAcA = (pfn_AccessCheckByTypeAndAuditAlarmA)GetProcAddress(adv, "AccessCheckByTypeAndAuditAlarmA");
        pfn_AccessCheckByTypeAndAuditAlarmW pAcW = (pfn_AccessCheckByTypeAndAuditAlarmW)GetProcAddress(kb, "AccessCheckByTypeAndAuditAlarmW");
        pfn_AccessCheckByTypeResultListAndAuditAlarmA pRlA = (pfn_AccessCheckByTypeResultListAndAuditAlarmA)GetProcAddress(adv, "AccessCheckByTypeResultListAndAuditAlarmA");
        pfn_AccessCheckByTypeResultListAndAuditAlarmW pRlW = (pfn_AccessCheckByTypeResultListAndAuditAlarmW)GetProcAddress(kb, "AccessCheckByTypeResultListAndAuditAlarmW");
        pfn_AccessCheckByTypeResultListAndAuditAlarmByHandleA pRlhA = (pfn_AccessCheckByTypeResultListAndAuditAlarmByHandleA)GetProcAddress(adv, "AccessCheckByTypeResultListAndAuditAlarmByHandleA");
        pfn_AccessCheckByTypeResultListAndAuditAlarmByHandleW pRlhW = (pfn_AccessCheckByTypeResultListAndAuditAlarmByHandleW)GetProcAddress(kb, "AccessCheckByTypeResultListAndAuditAlarmByHandleW");

        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:(A;;0x00120089;;;WD)", SDDL_REVISION_1, &sd, NULL), "build SD for access check");
        GENERIC_MAPPING gm = { 0x00120089, 0x00120116, 0x001200A0, 0x001F01FF };
        GUID g0 = { 0x11111111, 0x2222, 0x3333, {1,2,3,4,5,6,7,8} };
        GUID g1 = { 0x44444444, 0x5555, 0x6666, {8,7,6,5,4,3,2,1} };
        OBJECT_TYPE_LIST otl[2] = { { 0, 0, &g0 }, { 1, 0, &g1 } };
        DWORD granted = 0, granted_arr[2] = {0, 0}, status_arr[2] = {99, 99};
        BOOL access_st = FALSE, gen_close = TRUE;

        /* Without thread impersonation: ERROR_NO_TOKEN (1008) */
        SetLastError(0);
        CHECK(!pAcW(L"Sub", NULL, L"ObjType", L"ObjName", sd, NULL, 0x00020000, AuditEventObjectAccess, 0, otl, 2, &gm, FALSE, &granted, &access_st, &gen_close),
              "AcW without impersonation fails");
        CHECK(GetLastError() == ERROR_NO_TOKEN, "AcW no-token error=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pRlA("Sub", NULL, "ObjType", "ObjName", sd, NULL, 0x00020000, AuditEventObjectAccess, 0, otl, 2, &gm, FALSE, granted_arr, status_arr, &gen_close),
              "RlA without impersonation fails");
        CHECK(GetLastError() == ERROR_NO_TOKEN, "RlA no-token error=%lu", GetLastError());

        /* Bad pointer probes */
        CHECK(!pAcW((LPCWSTR)bad_page, NULL, NULL, NULL, sd, NULL, 0x00020000, AuditEventObjectAccess, 0, NULL, 0, &gm, FALSE, &granted, &access_st, &gen_close), "AcW bad subsys");
        CHECK(!pAcA("Sub", NULL, NULL, NULL, (PSECURITY_DESCRIPTOR)bad_page, NULL, 0x00020000, AuditEventObjectAccess, 0, NULL, 0, &gm, FALSE, &granted, &access_st, &gen_close), "AcA bad sd");

        /* With impersonation: Win11 26100 (own-tests/classified.tsv:498-510) requires SeAuditPrivilege unless AUDIT_ALLOW_NO_PRIVILEGE (0x1) */
        CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");
        SetLastError(0);
        CHECK(!pAcW(L"Sub", (LPVOID)1, L"File", L"C:\\test", sd, NULL, 0x00020000, AuditEventObjectAccess, 0, otl, 2, &gm, FALSE, &granted, &access_st, &gen_close) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "AcW flags=0 without SeAuditPrivilege -> 1314");

        gen_close = TRUE; granted = 0; access_st = FALSE;
        CHECK(pAcW(L"Sub", (LPVOID)1, L"File", L"C:\\test", sd, NULL, 0x00020000, AuditEventObjectAccess, 1 /* AUDIT_ALLOW_NO_PRIVILEGE */, otl, 2, &gm, FALSE, &granted, &access_st, &gen_close), "AcW granted");
        CHECK(access_st == TRUE && granted == 0x00020000 && gen_close == FALSE, "AcW result g=0x%lx st=%d gc=%d", granted, access_st, gen_close);

        gen_close = TRUE; granted = 99; access_st = TRUE;
        CHECK(pAcA("Sub", (LPVOID)1, "File", "C:\\test", sd, NULL, 0x00040000, AuditEventObjectAccess, 1, NULL, 0, &gm, FALSE, &granted, &access_st, &gen_close), "AcA denied call succeeds");
        CHECK(access_st == FALSE && granted == 0 && gen_close == FALSE, "AcA denied result g=0x%lx st=%d", granted, access_st);

        gen_close = TRUE;
        CHECK(pRlW(L"Sub", NULL, NULL, NULL, sd, NULL, 0x00020000, AuditEventObjectAccess, 1, otl, 2, &gm, FALSE, granted_arr, status_arr, &gen_close), "RlW granted");
        CHECK(granted_arr[0] == 0x00020000 && status_arr[0] == 0 && granted_arr[1] == 0x00020000 && status_arr[1] == 0 && gen_close == FALSE,
              "RlW results g=%lx/%lx st=%lu/%lu", granted_arr[0], granted_arr[1], status_arr[0], status_arr[1]);

        gen_close = TRUE;
        CHECK(pRlA("Sub", NULL, NULL, NULL, sd, NULL, 0x00040000, AuditEventObjectAccess, 1, otl, 2, &gm, FALSE, granted_arr, status_arr, &gen_close), "RlA denied");
        CHECK(status_arr[0] == ERROR_ACCESS_DENIED && status_arr[1] == ERROR_ACCESS_DENIED && gen_close == FALSE, "RlA denied statuses");

        HANDLE hImpTok = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hImpTok), "OpenThreadToken");
        CHECK(RevertToSelf(), "RevertToSelf");

        /* ByHandle works even after RevertToSelf with explicit impersonation token */
        gen_close = TRUE;
        CHECK(pRlhW(L"Sub", NULL, hImpTok, L"Obj", L"Name", sd, NULL, 0x00020000, AuditEventObjectAccess, 1, otl, 2, &gm, FALSE, granted_arr, status_arr, &gen_close), "RlhW granted");
        CHECK(granted_arr[0] == 0x00020000 && status_arr[0] == 0 && gen_close == FALSE, "RlhW results");

        gen_close = TRUE;
        CHECK(pRlhA("Sub", NULL, hImpTok, "Obj", "Name", sd, NULL, 0x00020000, AuditEventObjectAccess, 1, otl, 2, &gm, FALSE, granted_arr, status_arr, &gen_close), "RlhA granted");
        CHECK(granted_arr[1] == 0x00020000 && status_arr[1] == 0 && gen_close == FALSE, "RlhA results");

        /* Primary token must fail with ERROR_NO_IMPERSONATION_TOKEN (with AUDIT_ALLOW_NO_PRIVILEGE; flags=0 fails 1314 first per Win11) */
        HANDLE hPrimTok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hPrimTok), "OpenProcessToken");
        SetLastError(0);
        CHECK(!pRlhW(L"Sub", NULL, hPrimTok, NULL, NULL, sd, NULL, 0x00020000, AuditEventObjectAccess, 1, otl, 2, &gm, FALSE, granted_arr, status_arr, &gen_close), "RlhW primary token fails");
        CHECK(GetLastError() == ERROR_NO_IMPERSONATION_TOKEN, "RlhW primary err=%lu", GetLastError());
        CloseHandle(hPrimTok);
        CloseHandle(hImpTok);
        LocalFree(sd);
    }

    /* 3. Group 2: Audit* (7) */
    {
        pfn_AuditComputeEffectivePolicyByToken pCompute = (pfn_AuditComputeEffectivePolicyByToken)GetProcAddress(adv, "AuditComputeEffectivePolicyByToken");
        pfn_AuditLookupCategoryGuidFromCategoryId pId2G = (pfn_AuditLookupCategoryGuidFromCategoryId)GetProcAddress(adv, "AuditLookupCategoryGuidFromCategoryId");
        pfn_AuditLookupCategoryIdFromCategoryGuid pG2Id = (pfn_AuditLookupCategoryIdFromCategoryGuid)GetProcAddress(adv, "AuditLookupCategoryIdFromCategoryGuid");
        pfn_AuditLookupCategoryNameA pCatNameA = (pfn_AuditLookupCategoryNameA)GetProcAddress(adv, "AuditLookupCategoryNameA");
        pfn_AuditLookupSubCategoryNameA pSubNameA = (pfn_AuditLookupSubCategoryNameA)GetProcAddress(adv, "AuditLookupSubCategoryNameA");
        pfn_AuditQueryGlobalSaclA pQuerySaclA = (pfn_AuditQueryGlobalSaclA)GetProcAddress(adv, "AuditQueryGlobalSaclA");
        pfn_AuditSetGlobalSaclA pSetSaclA = (pfn_AuditSetGlobalSaclA)GetProcAddress(adv, "AuditSetGlobalSaclA");
        pfn_AuditFree pAuditFree = (pfn_AuditFree)GetProcAddress(adv, "AuditFree");

        for (int id = 0; id < 9; id++) {
            GUID g = {0};
            POLICY_AUDIT_EVENT_TYPE back = (POLICY_AUDIT_EVENT_TYPE)-1;
            CHECK(pId2G((POLICY_AUDIT_EVENT_TYPE)id, &g), "AuditLookupCategoryGuidFromCategoryId(%d)", id);
            CHECK(pG2Id(&g, &back) && (int)back == id, "AuditLookupCategoryIdFromCategoryGuid(%d -> %d)", id, (int)back);
            LPSTR name = NULL;
            CHECK(pCatNameA(&g, &name) && name != NULL && name[0] != '\0', "AuditLookupCategoryNameA(%d) = %s", id, name ? name : "null");
            if (name) pAuditFree(name);
        }
        GUID badg = { 0xDEADBEEF, 0, 0, {0} };
        POLICY_AUDIT_EVENT_TYPE out_id = (POLICY_AUDIT_EVENT_TYPE)0;
        CHECK(!pId2G((POLICY_AUDIT_EVENT_TYPE)9, &badg) && GetLastError() == ERROR_INVALID_PARAMETER, "cat id 9 fails");
        CHECK(!pG2Id(&badg, &out_id) && GetLastError() == ERROR_INVALID_PARAMETER, "unknown cat guid fails");

        /* Subcategory: Logon {0CCE9215-69AE-11D9-BED3-505054503030} */
        GUID sub_logon = { 0x0CCE9215, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
        LPSTR subname = NULL;
        CHECK(pSubNameA(&sub_logon, &subname) && subname != NULL && strcmp(subname, "Logon") == 0,
              "AuditLookupSubCategoryNameA = %s", subname ? subname : "null");
        if (subname) pAuditFree(subname);

        HANDLE hTok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok), "OpenProcessToken for AuditCompute");
        PAUDIT_POLICY_INFORMATION pol = NULL;
        CHECK(pCompute(hTok, &sub_logon, 1, &pol) && pol != NULL, "AuditComputeEffectivePolicyByToken");
        if (pol) {
            CHECK(memcmp(&pol[0].AuditSubCategoryGuid, &sub_logon, sizeof(GUID)) == 0, "AuditCompute subguid matches");
            pAuditFree(pol);
        }
        CHECK(!pCompute((HANDLE)(ULONG_PTR)0x123456, &sub_logon, 1, &pol), "AuditCompute bad handle fails");
        CloseHandle(hTok);

        PACL sacl_out = (PACL)(ULONG_PTR)1;
        CHECK(pQuerySaclA("File", &sacl_out) && sacl_out == NULL, "AuditQueryGlobalSaclA");
        CHECK(!pQuerySaclA("", &sacl_out), "AuditQueryGlobalSaclA empty fails");
        BYTE acl_buf[64];
        CHECK(InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
        CHECK(pSetSaclA("File", (PACL)acl_buf), "AuditSetGlobalSaclA valid acl");
        CHECK(pSetSaclA("File", NULL), "AuditSetGlobalSaclA NULL acl");
        CHECK(!pSetSaclA("File", (PACL)bad_page), "AuditSetGlobalSaclA bad acl fails");
    }

    /* 4. Group 3: SD / RMControl / AccessMask / Condition / Relative SD / Domain SDDL (10) */
    {
        pfn_GetSecurityDescriptorRMControl pGetRM = (pfn_GetSecurityDescriptorRMControl)GetProcAddress(kb, "GetSecurityDescriptorRMControl");
        pfn_SetSecurityDescriptorRMControl pSetRM = (pfn_SetSecurityDescriptorRMControl)GetProcAddress(kb, "SetSecurityDescriptorRMControl");
        pfn_IsValidRelativeSecurityDescriptor pValidRel = (pfn_IsValidRelativeSecurityDescriptor)GetProcAddress(kb, "IsValidRelativeSecurityDescriptor");
        pfn_MakeAbsoluteSD2 pMakeAbs2 = (pfn_MakeAbsoluteSD2)GetProcAddress(kb, "MakeAbsoluteSD2");
        pfn_QuerySecurityAccessMask pQMask = (pfn_QuerySecurityAccessMask)GetProcAddress(kb, "QuerySecurityAccessMask");
        pfn_SetSecurityAccessMask pSMask = (pfn_SetSecurityAccessMask)GetProcAddress(kb, "SetSecurityAccessMask");
        pfn_GetStringConditionFromBinary pCondStr = (pfn_GetStringConditionFromBinary)GetProcAddress(adv, "GetStringConditionFromBinary");
        pfn_ConvertSDToStringSDDomainW pSd2StrDomW = (pfn_ConvertSDToStringSDDomainW)GetProcAddress(adv, "ConvertSDToStringSDDomainW");
        pfn_ConvertSDToStringSDRootDomainA pSd2StrRootA = (pfn_ConvertSDToStringSDRootDomainA)GetProcAddress(adv, "ConvertSDToStringSDRootDomainA");
        pfn_ConvertStringSDToSDRootDomainA pStr2SdRootA = (pfn_ConvertStringSDToSDRootDomainA)GetProcAddress(adv, "ConvertStringSDToSDRootDomainA");

        SECURITY_DESCRIPTOR abs_sd;
        CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
        UCHAR rm = 0;
        SetLastError(SENTINEL_ERR);
        CHECK(pGetRM(&abs_sd, &rm) == ERROR_INVALID_DATA, "GetRMControl before set -> ERROR_INVALID_DATA");
        CHECK(GetLastError() == SENTINEL_ERR, "GetRMControl preserves LastError");

        UCHAR rm_in = 0x5A;
        SetLastError(SENTINEL_ERR);
        CHECK(pSetRM(&abs_sd, &rm_in) == ERROR_SUCCESS, "SetRMControl 0x5A");
        CHECK(GetLastError() == SENTINEL_ERR, "SetRMControl preserves LastError");
        rm = 0;
        CHECK(pGetRM(&abs_sd, &rm) == ERROR_SUCCESS && rm == 0x5A, "GetRMControl == 0x5A (got 0x%x)", rm);
        CHECK(pSetRM(&abs_sd, NULL) == ERROR_SUCCESS, "SetRMControl NULL clears");
        CHECK(pGetRM(&abs_sd, &rm) == ERROR_INVALID_DATA, "GetRMControl after clear -> ERROR_INVALID_DATA");
        CHECK(pSetRM((PSECURITY_DESCRIPTOR)bad_page, &rm_in) != ERROR_SUCCESS, "SetRMControl bad ptr");

        /* IsValidRelativeSecurityDescriptor + MakeAbsoluteSD2 */
        PSECURITY_DESCRIPTOR rel_sd = NULL;
        ULONG rel_len = 0;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WDG:WDD:(A;;GA;;;WD)", SDDL_REVISION_1, &rel_sd, &rel_len), "build rel_sd");
        CHECK(pValidRel(rel_sd, rel_len, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), "IsValidRelativeSD valid");
        CHECK(!pValidRel(rel_sd, 10, 0) && GetLastError() == ERROR_INVALID_SECURITY_DESCR, "IsValidRelativeSD truncated fails");
        CHECK(!pValidRel(&abs_sd, sizeof(abs_sd), 0) && GetLastError() == ERROR_INVALID_SECURITY_DESCR, "IsValidRelativeSD absolute fails");

        BYTE sd_buf[512];
        memset(sd_buf, 0, sizeof(sd_buf));
        memcpy(sd_buf, rel_sd, rel_len);
        DWORD sz = 16; /* deliberately too small */
        SetLastError(0);
        CHECK(!pMakeAbs2(sd_buf, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz >= sizeof(SECURITY_DESCRIPTOR),
              "MakeAbsoluteSD2 too small: err=%lu need=%lu", GetLastError(), sz);
        DWORD cap = sizeof(sd_buf);
        CHECK(pMakeAbs2(sd_buf, &cap), "MakeAbsoluteSD2 in-place succeeded");
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(sd_buf, &ctrl, &rev) && !(ctrl & SE_SELF_RELATIVE), "MakeAbsoluteSD2 cleared SE_SELF_RELATIVE");
        PSID ow = NULL; BOOL def = FALSE;
        CHECK(GetSecurityDescriptorOwner(sd_buf, &ow, &def) && ow != NULL && IsValidSid(ow), "MakeAbsoluteSD2 owner valid");
        SetLastError(0);
        CHECK(!pMakeAbs2(sd_buf, &cap) && GetLastError() == ERROR_BAD_DESCRIPTOR_FORMAT, "MakeAbsoluteSD2 on already-absolute fails");

        /* QuerySecurityAccessMask & SetSecurityAccessMask + LastError preservation */
        DWORD mask = 0xDEADBEEF;
        SetLastError(SENTINEL_ERR);
        pQMask(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mask);
        CHECK(mask == READ_CONTROL && GetLastError() == SENTINEL_ERR, "QuerySecurityAccessMask DACL=0x%lx", mask);
        pQMask(SACL_SECURITY_INFORMATION, &mask);
        CHECK(mask == ACCESS_SYSTEM_SECURITY, "QuerySecurityAccessMask SACL=0x%lx", mask);
        pQMask(OWNER_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, &mask);
        CHECK(mask == (READ_CONTROL | ACCESS_SYSTEM_SECURITY), "QuerySecurityAccessMask both=0x%lx", mask);
        pQMask(0, NULL); /* NULL safe */

        SetLastError(SENTINEL_ERR);
        pSMask(OWNER_SECURITY_INFORMATION, &mask);
        CHECK(mask == WRITE_OWNER && GetLastError() == SENTINEL_ERR, "SetSecurityAccessMask OWNER=0x%lx", mask);
        pSMask(DACL_SECURITY_INFORMATION, &mask);
        CHECK(mask == WRITE_DAC, "SetSecurityAccessMask DACL=0x%lx", mask);
        pSMask(SACL_SECURITY_INFORMATION, &mask);
        CHECK(mask == ACCESS_SYSTEM_SECURITY, "SetSecurityAccessMask SACL=0x%lx", mask);
        pSMask(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, &mask);
        CHECK(mask == (WRITE_OWNER | WRITE_DAC | ACCESS_SYSTEM_SECURITY), "SetSecurityAccessMask all=0x%lx", mask);

        /* GetStringConditionFromBinary: compile via SDDL conditional ACE, extract binary condition, decompile */
        PSECURITY_DESCRIPTOR cond_sd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(XA;;GA;;;WD;(WIN://SYSAPPID == \"test\"))", SDDL_REVISION_1, &cond_sd, NULL),
              "build conditional ACE SD");
        if (cond_sd) {
            BOOL dacl_present = FALSE, dacl_def = FALSE;
            PACL dacl = NULL;
            CHECK(GetSecurityDescriptorDacl(cond_sd, &dacl_present, &dacl, &dacl_def) && dacl_present && dacl != NULL, "get conditional DACL");
            ACE_HEADER *ace = NULL;
            CHECK(GetAce(dacl, 0, (LPVOID *)&ace) && ace != NULL && ace->AceType == 9 /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */, "get callback ACE");
            if (ace) {
                const BYTE *p = (const BYTE *)ace;
                const BYTE *sid_p = p + 8;
                DWORD sl = GetLengthSid((PSID)sid_p);
                const BYTE *cond_bin = sid_p + sl;
                DWORD cond_len = ace->AceSize - (8 + sl);
                LPWSTR cond_w = NULL;
                CHECK(pCondStr(cond_bin, cond_len, 0, &cond_w) && cond_w != NULL && wcsstr(cond_w, L"SYSAPPID") != NULL,
                      "GetStringConditionFromBinary roundtrip");
                if (cond_w) LocalFree(cond_w);
            }
            LocalFree(cond_sd);
        }
        LPWSTR bad_cond = NULL;
        BYTE bogus_bin[8] = { 'N', 'O', 'P', 'E', 1, 2, 3, 4 };
        CHECK(!pCondStr(bogus_bin, sizeof(bogus_bin), 0, &bad_cond) && bad_cond == NULL, "GetStringConditionFromBinary rejects bad magic");

        /* ConvertSDToStringSDDomainW, ConvertSDToStringSDRootDomainA, ConvertStringSDToSDRootDomainA */
        LPWSTR sddl_w = NULL; ULONG slen = 0;
        CHECK(pSd2StrDomW(NULL, NULL, rel_sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl_w, &slen) && sddl_w != NULL && slen > 0,
              "ConvertSDToStringSDDomainW");
        if (sddl_w) LocalFree(sddl_w);

        LPSTR sddl_a = NULL; slen = 0;
        CHECK(pSd2StrRootA(NULL, rel_sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sddl_a, &slen) && sddl_a != NULL,
              "ConvertSDToStringSDRootDomainA");
        if (sddl_a) {
            PSECURITY_DESCRIPTOR rt_sd = NULL; ULONG rt_len = 0;
            CHECK(pStr2SdRootA(NULL, sddl_a, SDDL_REVISION_1, &rt_sd, &rt_len) && rt_sd != NULL && rt_len >= 20,
                  "ConvertStringSDToSDRootDomainA roundtrip");
            if (rt_sd) LocalFree(rt_sd);
            LocalFree(sddl_a);
        }
        BYTE bad_sid[8] = { 99, 1, 0, 0, 0, 0, 0, 1 };
        CHECK(!pSd2StrDomW(bad_sid, NULL, rel_sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl_w, NULL) && GetLastError() == ERROR_INVALID_SID,
              "ConvertSDToStringSDDomainW bad dom sid");
        LocalFree(rel_sd);
    }

    /* 5. Group 4: Inheritance / Tree / Trustee / ExplicitAccess / MARTA / Overlapped (33) */
    {
        pfn_BuildImpersonateTrusteeA pBitA = (pfn_BuildImpersonateTrusteeA)GetProcAddress(adv, "BuildImpersonateTrusteeA");
        pfn_BuildImpersonateTrusteeW pBitW = (pfn_BuildImpersonateTrusteeW)GetProcAddress(adv, "BuildImpersonateTrusteeW");
        pfn_BuildImpersonateExplicitAccessWithNameA pBieaA = (pfn_BuildImpersonateExplicitAccessWithNameA)GetProcAddress(adv, "BuildImpersonateExplicitAccessWithNameA");
        pfn_BuildImpersonateExplicitAccessWithNameW pBieaW = (pfn_BuildImpersonateExplicitAccessWithNameW)GetProcAddress(adv, "BuildImpersonateExplicitAccessWithNameW");
        pfn_GetMultipleTrusteeA pGmtA = (pfn_GetMultipleTrusteeA)GetProcAddress(adv, "GetMultipleTrusteeA");
        pfn_GetMultipleTrusteeW pGmtW = (pfn_GetMultipleTrusteeW)GetProcAddress(adv, "GetMultipleTrusteeW");
        pfn_GetMultipleTrusteeOperationA pGmtoA = (pfn_GetMultipleTrusteeOperationA)GetProcAddress(adv, "GetMultipleTrusteeOperationA");
        pfn_GetMultipleTrusteeOperationW pGmtoW = (pfn_GetMultipleTrusteeOperationW)GetProcAddress(adv, "GetMultipleTrusteeOperationW");

        TRUSTEE_A impA = {0}, trA = {0};
        TRUSTEE_W impW = {0}, trW = {0};
        EXPLICIT_ACCESS_A eaA = {0};
        EXPLICIT_ACCESS_W eaW = {0};

        SetLastError(SENTINEL_ERR);
        pBitA(&trA, &impA);
        CHECK(pGmtA(&trA) == &impA && pGmtoA(&trA) == TRUSTEE_IS_IMPERSONATE && GetLastError() == SENTINEL_ERR, "BuildImpersonateTrusteeA/GetMultiple*A");
        pBitW(&trW, &impW);
        CHECK(pGmtW(&trW) == &impW && pGmtoW(&trW) == TRUSTEE_IS_IMPERSONATE && GetLastError() == SENTINEL_ERR, "BuildImpersonateTrusteeW/GetMultiple*W");
        pBieaA(&eaA, (LPSTR)"Everyone", &impA, GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
        CHECK(eaA.grfAccessPermissions == GENERIC_READ && eaA.grfAccessMode == GRANT_ACCESS &&
              pGmtA(&eaA.Trustee) == &impA && pGmtoA(&eaA.Trustee) == TRUSTEE_IS_IMPERSONATE, "BuildImpersonateExplicitAccessWithNameA");
        pBieaW(&eaW, (LPWSTR)L"Everyone", &impW, GENERIC_WRITE, SET_ACCESS, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
        CHECK(eaW.grfAccessPermissions == GENERIC_WRITE && eaW.grfAccessMode == SET_ACCESS &&
              pGmtW(&eaW.Trustee) == &impW && pGmtoW(&eaW.Trustee) == TRUSTEE_IS_IMPERSONATE, "BuildImpersonateExplicitAccessWithNameW");
        CHECK(pGmtA(NULL) == NULL && pGmtoW(NULL) == NO_MULTIPLE_TRUSTEE, "GetMultiple* NULL safe");

        /* Temp dir & file for Inheritance, Tree, SetNamedSecurityInfoEx, TrusteeAccessToObject */
        char tmp_dir[MAX_PATH], sub_dir[MAX_PATH], child_file[MAX_PATH];
        WCHAR sub_dir_w[MAX_PATH], child_file_w[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp_dir);
        snprintf(sub_dir, sizeof(sub_dir), "%sadv1_544_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
        snprintf(child_file, sizeof(child_file), "%s\\child.txt", sub_dir);
        CreateDirectoryA(sub_dir, NULL);
        HANDLE hf = CreateFileA(child_file, GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create temp child file");
        MultiByteToWideChar(CP_ACP, 0, sub_dir, -1, sub_dir_w, MAX_PATH);
        MultiByteToWideChar(CP_ACP, 0, child_file, -1, child_file_w, MAX_PATH);

        /* GetInheritanceSourceA/W & FreeInheritedFromArray */
        pfn_GetInheritanceSourceA pGisA = (pfn_GetInheritanceSourceA)GetProcAddress(adv, "GetInheritanceSourceA");
        pfn_GetInheritanceSourceW pGisW = (pfn_GetInheritanceSourceW)GetProcAddress(adv, "GetInheritanceSourceW");
        pfn_FreeInheritedFromArray pFreeInh = (pfn_FreeInheritedFromArray)GetProcAddress(adv, "FreeInheritedFromArray");

        BYTE ev_sid[SECURITY_MAX_SID_SIZE];
        DWORD ev_sz = sizeof(ev_sid);
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, ev_sid, &ev_sz), "CreateWellKnownSid Everyone");
        BYTE acl_inh_buf[256];
        PACL inh_acl = (PACL)acl_inh_buf;
        CHECK(InitializeAcl(inh_acl, sizeof(acl_inh_buf), ACL_REVISION), "Init inh_acl");
        CHECK(AddAccessAllowedAceEx(inh_acl, ACL_REVISION, 0, FILE_GENERIC_READ, ev_sid), "add explicit ACE");
        CHECK(AddAccessAllowedAceEx(inh_acl, ACL_REVISION, INHERITED_ACE, FILE_GENERIC_WRITE, ev_sid), "add inherited ACE");

        GENERIC_MAPPING file_gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        INHERITED_FROMW inhW[2] = {{0}};
        SetLastError(SENTINEL_ERR);
        CHECK(pGisW(child_file_w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, FALSE, NULL, 0, inh_acl, NULL, &file_gm, inhW) == ERROR_SUCCESS, "GetInheritanceSourceW");
        CHECK(GetLastError() == SENTINEL_ERR, "GetInheritanceSourceW preserves LastError");
        CHECK(inhW[0].GenerationGap == 0 && inhW[0].AncestorName == NULL, "explicit ACE gap=0");
        CHECK(inhW[1].GenerationGap >= 1 && inhW[1].AncestorName != NULL, "inherited ACE gap=%ld", inhW[1].GenerationGap);
        CHECK(pFreeInh(inhW, 2, NULL) == ERROR_SUCCESS && inhW[1].AncestorName == NULL && GetLastError() == SENTINEL_ERR, "FreeInheritedFromArray W");

        INHERITED_FROMA inhA[2] = {{0}};
        CHECK(pGisA(child_file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, FALSE, NULL, 0, inh_acl, NULL, &file_gm, inhA) == ERROR_SUCCESS, "GetInheritanceSourceA");
        CHECK(inhA[0].GenerationGap == 0 && inhA[1].GenerationGap >= 1 && inhA[1].AncestorName != NULL, "GetInheritanceSourceA results");
        CHECK(pFreeInh((PINHERITED_FROMW)inhA, 2, NULL) == ERROR_SUCCESS, "FreeInheritedFromArray A");

        /* TreeResetNamedSecurityInfoA & TreeSetNamedSecurityInfoA */
        pfn_TreeResetNamedSecurityInfoA pTreeResetA = (pfn_TreeResetNamedSecurityInfoA)GetProcAddress(adv, "TreeResetNamedSecurityInfoA");
        pfn_TreeSetNamedSecurityInfoA pTreeSetA = (pfn_TreeSetNamedSecurityInfoA)GetProcAddress(adv, "TreeSetNamedSecurityInfoA");
        int cb_cnt = 0;
        SetLastError(SENTINEL_ERR);
        CHECK(pTreeSetA(sub_dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, inh_acl, NULL,
                        TREE_SEC_INFO_SET, test_tree_progress, ProgressInvokeEveryObject, &cb_cnt) == ERROR_SUCCESS, "TreeSetNamedSecurityInfoA");
        CHECK(cb_cnt >= 2 && GetLastError() == SENTINEL_ERR, "TreeSetA callbacks=%d LastError preserved", cb_cnt);
        cb_cnt = 0;
        CHECK(pTreeResetA(sub_dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, inh_acl, NULL,
                          TRUE, test_tree_progress, ProgressInvokeEveryObject, &cb_cnt) == ERROR_SUCCESS, "TreeResetNamedSecurityInfoA");
        CHECK(cb_cnt >= 2 && GetLastError() == SENTINEL_ERR, "TreeResetA callbacks=%d", cb_cnt);
        CHECK(pTreeSetA(sub_dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, inh_acl, NULL,
                        99, NULL, ProgressInvokeNever, NULL) == ERROR_INVALID_PARAMETER, "TreeSetA invalid action");

        /* SetEntriesInAccessListA/W & SetEntriesInAuditListA/W */
        pfn_SetEntriesInAccessListA pSealA = (pfn_SetEntriesInAccessListA)GetProcAddress(adv, "SetEntriesInAccessListA");
        pfn_SetEntriesInAccessListW pSealW = (pfn_SetEntriesInAccessListW)GetProcAddress(adv, "SetEntriesInAccessListW");
        pfn_SetEntriesInAuditListA pSeaudA = (pfn_SetEntriesInAuditListA)GetProcAddress(adv, "SetEntriesInAuditListA");
        pfn_SetEntriesInAuditListW pSeaudW = (pfn_SetEntriesInAuditListW)GetProcAddress(adv, "SetEntriesInAuditListW");

        ACTRL_ACCESS_ENTRYW entW = {0};
        entW.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entW.Trustee.ptstrName = (LPWSTR)ev_sid;
        entW.fAccessFlags = ACTRL_ACCESS_ALLOWED;
        entW.Access = FILE_GENERIC_READ | FILE_GENERIC_WRITE;

        PACTRL_ACCESSW accW1 = NULL, accW2 = NULL, accW3 = NULL;
        SetLastError(SENTINEL_ERR);
        CHECK(pSealW(1, &entW, GRANT_ACCESS, NULL, NULL, &accW1) == ERROR_SUCCESS && accW1 != NULL &&
              accW1->cEntries == 1 && accW1->pPropertyAccessList[0].pAccessEntryList->cEntries == 1, "SetEntriesInAccessListW create");
        CHECK(GetLastError() == SENTINEL_ERR, "SetEntriesInAccessListW preserves LastError");

        CHECK(pSealW(1, &entW, DENY_ACCESS, NULL, accW1, &accW2) == ERROR_SUCCESS && accW2 != NULL &&
              accW2->pPropertyAccessList[0].pAccessEntryList->cEntries == 2, "SetEntriesInAccessListW merge deny");
        CHECK(pSealW(1, &entW, REVOKE_ACCESS, NULL, accW2, &accW3) == ERROR_SUCCESS && accW3 != NULL &&
              accW3->pPropertyAccessList[0].pAccessEntryList->cEntries == 0, "SetEntriesInAccessListW revoke");

        /* R1 Minor 3 regression: SET_ACCESS with 2 same-SID entries in one batch keeps both & replaces old */
        ACTRL_ACCESS_ENTRYW batchW[2] = { entW, entW };
        batchW[0].Access = FILE_GENERIC_READ;
        batchW[1].Access = FILE_GENERIC_EXECUTE;
        PACTRL_ACCESSW accBatch = NULL;
        CHECK(pSealW(2, batchW, SET_ACCESS, NULL, accW1, &accBatch) == ERROR_SUCCESS && accBatch != NULL &&
              accBatch->pPropertyAccessList[0].pAccessEntryList->cEntries == 2 &&
              accBatch->pPropertyAccessList[0].pAccessEntryList->pAccessList[0].Access == FILE_GENERIC_READ &&
              accBatch->pPropertyAccessList[0].pAccessEntryList->pAccessList[1].Access == FILE_GENERIC_EXECUTE,
              "SetEntriesInAccessListW SET_ACCESS same-SID batch preserves both entries");
        if (accBatch) LocalFree(accBatch);

        ACTRL_ACCESS_ENTRYA entA = {0};
        entA.Trustee.TrusteeForm = TRUSTEE_IS_NAME;
        entA.Trustee.ptstrName = (LPSTR)"Everyone";
        entA.fAccessFlags = ACTRL_ACCESS_ALLOWED;
        entA.Access = FILE_GENERIC_READ;
        PACTRL_ACCESSA accA = NULL;
        CHECK(pSealA(1, &entA, GRANT_ACCESS, NULL, NULL, &accA) == ERROR_SUCCESS && accA != NULL &&
              accA->pPropertyAccessList[0].pAccessEntryList->cEntries == 1, "SetEntriesInAccessListA");

        PACTRL_AUDITW audW = NULL;
        PACTRL_AUDITA audA = NULL;
        CHECK(pSeaudW(1, &entW, SET_AUDIT_SUCCESS, NULL, NULL, &audW) == ERROR_SUCCESS && audW != NULL &&
              audW->pPropertyAccessList[0].pAccessEntryList->pAccessList[0].fAccessFlags == ACTRL_AUDIT_SUCCESS, "SetEntriesInAuditListW");
        CHECK(pSeaudA(1, &entA, SET_AUDIT_FAILURE, NULL, NULL, &audA) == ERROR_SUCCESS && audA != NULL &&
              audA->pPropertyAccessList[0].pAccessEntryList->pAccessList[0].fAccessFlags == ACTRL_AUDIT_FAILURE, "SetEntriesInAuditListA");

        /* ConvertAccessToSecurityDescriptorA/W & ConvertSecurityDescriptorToAccess(Named)A/W round-trip */
        pfn_ConvertAccessToSecurityDescriptorA pCa2SdA = (pfn_ConvertAccessToSecurityDescriptorA)GetProcAddress(adv, "ConvertAccessToSecurityDescriptorA");
        pfn_ConvertAccessToSecurityDescriptorW pCa2SdW = (pfn_ConvertAccessToSecurityDescriptorW)GetProcAddress(adv, "ConvertAccessToSecurityDescriptorW");
        pfn_ConvertSecurityDescriptorToAccessA pSd2AccA = (pfn_ConvertSecurityDescriptorToAccessA)GetProcAddress(adv, "ConvertSecurityDescriptorToAccessA");
        pfn_ConvertSecurityDescriptorToAccessW pSd2AccW = (pfn_ConvertSecurityDescriptorToAccessW)GetProcAddress(adv, "ConvertSecurityDescriptorToAccessW");
        pfn_ConvertSecurityDescriptorToAccessNamedA pSd2AccNA = (pfn_ConvertSecurityDescriptorToAccessNamedA)GetProcAddress(adv, "ConvertSecurityDescriptorToAccessNamedA");
        pfn_ConvertSecurityDescriptorToAccessNamedW pSd2AccNW = (pfn_ConvertSecurityDescriptorToAccessNamedW)GetProcAddress(adv, "ConvertSecurityDescriptorToAccessNamedW");

        PSECURITY_DESCRIPTOR msdW = NULL, msdA = NULL;
        SetLastError(SENTINEL_ERR);
        CHECK(pCa2SdW(accW1, audW, L"Everyone", L"Everyone", &msdW) == ERROR_SUCCESS && msdW != NULL && IsValidSecurityDescriptor(msdW),
              "ConvertAccessToSecurityDescriptorW");
        CHECK(GetLastError() == SENTINEL_ERR, "ConvertAccessToSDW preserves LastError");
        CHECK(pCa2SdA(accA, audA, "Everyone", "Everyone", &msdA) == ERROR_SUCCESS && msdA != NULL && IsValidSecurityDescriptor(msdA),
              "ConvertAccessToSecurityDescriptorA");

        PACTRL_ACCESSW rtAccW = NULL; PACTRL_AUDITW rtAudW = NULL; LPWSTR rtOwW = NULL, rtGrW = NULL;
        CHECK(pSd2AccW(hf, SE_FILE_OBJECT, msdW, &rtAccW, &rtAudW, &rtOwW, &rtGrW) == ERROR_SUCCESS &&
              rtAccW && rtAudW && rtOwW && rtGrW && wcscmp(rtOwW, L"S-1-1-0") == 0,
              "ConvertSecurityDescriptorToAccessW");
        if (rtAccW) LocalFree(rtAccW);
        if (rtAudW) LocalFree(rtAudW);
        if (rtOwW) LocalFree(rtOwW);
        if (rtGrW) LocalFree(rtGrW);

        PACTRL_ACCESSA rtAccA = NULL; PACTRL_AUDITA rtAudA = NULL; LPSTR rtOwA = NULL, rtGrA = NULL;
        CHECK(pSd2AccA(hf, SE_FILE_OBJECT, msdA, &rtAccA, &rtAudA, &rtOwA, &rtGrA) == ERROR_SUCCESS &&
              rtAccA && rtOwA && strcmp(rtOwA, "S-1-1-0") == 0, "ConvertSecurityDescriptorToAccessA");
        if (rtAccA) LocalFree(rtAccA);
        if (rtAudA) LocalFree(rtAudA);
        if (rtOwA) LocalFree(rtOwA);
        if (rtGrA) LocalFree(rtGrA);

        CHECK(pSd2AccNW(child_file_w, SE_FILE_OBJECT, msdW, &rtAccW, NULL, &rtOwW, NULL) == ERROR_SUCCESS && rtAccW && rtOwW,
              "ConvertSecurityDescriptorToAccessNamedW");
        if (rtAccW) LocalFree(rtAccW);
        if (rtOwW) LocalFree(rtOwW);

        CHECK(pSd2AccNA(child_file, SE_FILE_OBJECT, msdA, &rtAccA, NULL, &rtOwA, NULL) == ERROR_SUCCESS && rtAccA && rtOwA,
              "ConvertSecurityDescriptorToAccessNamedA");
        if (rtAccA) LocalFree(rtAccA);
        if (rtOwA) LocalFree(rtOwA);

        /* R1 M1 regression: >64 KiB ACL in ConvertAccessToSecurityDescriptorW fails cleanly without poisoning later ops */
        {
            const ULONG big_n = 3500;
            ACTRL_ACCESS_ENTRYW *big_ent = (ACTRL_ACCESS_ENTRYW *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, big_n * sizeof(ACTRL_ACCESS_ENTRYW));
            CHECK(big_ent != NULL, "alloc big_ent");
            if (big_ent) {
                for (ULONG bi = 0; bi < big_n; bi++) big_ent[bi] = entW;
                ACTRL_ACCESS_ENTRY_LISTW big_el = { big_n, big_ent };
                ACTRL_PROPERTY_ENTRYW big_pe = { NULL, &big_el, 0 };
                ACTRL_ACCESSW big_al = { 1, &big_pe };
                PSECURITY_DESCRIPTOR big_sd = (PSECURITY_DESCRIPTOR)(ULONG_PTR)1;
                SetLastError(SENTINEL_ERR);
                CHECK(pCa2SdW(&big_al, NULL, NULL, NULL, &big_sd) == ERROR_INVALID_ACL && big_sd == NULL &&
                      GetLastError() == SENTINEL_ERR, "M1 >64KiB alist_to_acl fails cleanly with ERROR_INVALID_ACL");
                HeapFree(GetProcessHeap(), 0, big_ent);
            }
            /* Verify subsequent SD operation on same thread is NOT poisoned by acl_overflow */
            PSECURITY_DESCRIPTOR ok_sd = NULL;
            CHECK(pCa2SdW(accW1, NULL, L"Everyone", NULL, &ok_sd) == ERROR_SUCCESS && ok_sd != NULL && IsValidSecurityDescriptor(ok_sd),
                  "M1 post-overflow ConvertAccessToSecurityDescriptorW still succeeds");
            if (ok_sd) LocalFree(ok_sd);
        }

        LocalFree(msdW);
        LocalFree(msdA);

        /* GetAccessPermissionsForObjectA/W */
        pfn_GetAccessPermissionsForObjectA pGapA = (pfn_GetAccessPermissionsForObjectA)GetProcAddress(adv, "GetAccessPermissionsForObjectA");
        pfn_GetAccessPermissionsForObjectW pGapW = (pfn_GetAccessPermissionsForObjectW)GetProcAddress(adv, "GetAccessPermissionsForObjectW");
        ULONG nPerms = 0, nCtrl = 0; DWORD aFlags = 99;
        PACTRL_ACCESS_INFOW pInfoW = NULL; PACTRL_CONTROL_INFOW pCtrlW = NULL;
        SetLastError(SENTINEL_ERR);
        CHECK(pGapW(child_file_w, SE_FILE_OBJECT, NULL, NULL, &nPerms, &pInfoW, &nCtrl, &pCtrlW, &aFlags) == ERROR_SUCCESS &&
              nPerms > 0 && pInfoW != NULL && pInfoW[0].lpAccessPermissionName != NULL && aFlags == 0,
              "GetAccessPermissionsForObjectW");
        CHECK(GetLastError() == SENTINEL_ERR, "GetAccessPermissionsW preserves LastError");
        if (pInfoW) LocalFree(pInfoW);
        PACTRL_ACCESS_INFOA pInfoA = NULL; PACTRL_CONTROL_INFOA pCtrlA = NULL;
        CHECK(pGapA("CURRENT_USER\\Software", SE_REGISTRY_KEY, NULL, "Windows NT Access Provider",
                    &nPerms, &pInfoA, &nCtrl, &pCtrlA, &aFlags) == ERROR_SUCCESS && nPerms > 0 && pInfoA != NULL,
              "GetAccessPermissionsForObjectA");
        if (pInfoA) LocalFree(pInfoA);
        CHECK(pGapA(child_file, SE_FILE_OBJECT, NULL, "Bogus Provider", &nPerms, &pInfoA, &nCtrl, &pCtrlA, &aFlags) == ERROR_BAD_PROVIDER,
              "GetAccessPermissionsA bad provider");

        /* SetNamedSecurityInfoExA/W, SetSecurityInfoExA/W, Overlapped, TrusteeAccessToObjectA/W */
        pfn_SetNamedSecurityInfoExA pSnsieA = (pfn_SetNamedSecurityInfoExA)GetProcAddress(adv, "SetNamedSecurityInfoExA");
        pfn_SetNamedSecurityInfoExW pSnsieW = (pfn_SetNamedSecurityInfoExW)GetProcAddress(adv, "SetNamedSecurityInfoExW");
        pfn_SetSecurityInfoExA pSsieA = (pfn_SetSecurityInfoExA)GetProcAddress(adv, "SetSecurityInfoExA");
        pfn_SetSecurityInfoExW pSsieW = (pfn_SetSecurityInfoExW)GetProcAddress(adv, "SetSecurityInfoExW");
        pfn_TrusteeAccessToObjectA pTatoA = (pfn_TrusteeAccessToObjectA)GetProcAddress(adv, "TrusteeAccessToObjectA");
        pfn_TrusteeAccessToObjectW pTatoW = (pfn_TrusteeAccessToObjectW)GetProcAddress(adv, "TrusteeAccessToObjectW");
        pfn_CancelOverlappedAccess pCancelOv = (pfn_CancelOverlappedAccess)GetProcAddress(adv, "CancelOverlappedAccess");
        pfn_GetOverlappedAccessResults pGetOv = (pfn_GetOverlappedAccessResults)GetProcAddress(adv, "GetOverlappedAccessResults");

        HANDLE hEv = CreateEventA(NULL, TRUE, FALSE, NULL);
        ACTRL_OVERLAPPED ov = {0};
        ov.hEvent = hEv;
        SetLastError(SENTINEL_ERR);
        CHECK(pSnsieW(child_file_w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, accW1, NULL, NULL, NULL, &ov) == ERROR_SUCCESS,
              "SetNamedSecurityInfoExW");
        CHECK(GetLastError() == SENTINEL_ERR, "SetNamedSecurityInfoExW preserves LastError");
        CHECK(WaitForSingleObject(hEv, 0) == WAIT_OBJECT_0, "SetNamedSecurityInfoExW signaled overlapped event");

        DWORD ov_res = 999; ULONG ov_items = 0;
        SetLastError(SENTINEL_ERR);
        CHECK(pGetOv(&ov, FALSE, &ov_res, &ov_items) == ERROR_SUCCESS && ov_res == ERROR_SUCCESS && ov_items == 1,
              "GetOverlappedAccessResults res=%lu items=%lu", ov_res, ov_items);
        CHECK(GetLastError() == SENTINEL_ERR, "GetOverlappedAccessResults preserves LastError");
        CHECK(pCancelOv(&ov) == ERROR_SUCCESS && GetLastError() == SENTINEL_ERR, "CancelOverlappedAccess");
        CHECK(pCancelOv(NULL) == ERROR_INVALID_PARAMETER, "CancelOverlappedAccess NULL");

        CHECK(pSnsieA(child_file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, accA, NULL, NULL, NULL, NULL) == ERROR_SUCCESS,
              "SetNamedSecurityInfoExA");
        CHECK(pSsieW(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, accW1, NULL, NULL, NULL, NULL) == ERROR_SUCCESS,
              "SetSecurityInfoExW");
        CHECK(pSsieA(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, accA, NULL, NULL, NULL, NULL) == ERROR_SUCCESS,
              "SetSecurityInfoExA");
        CHECK(pSsieA(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, "BadProv", accA, NULL, NULL, NULL, NULL) == ERROR_BAD_PROVIDER,
              "SetSecurityInfoExA bad provider");

        /* TrusteeAccessToObjectA/W: accA granted FILE_GENERIC_READ to Everyone */
        TRUSTEE_A evTrA = { NULL, NO_MULTIPLE_TRUSTEE, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, (LPSTR)ev_sid };
        TRUSTEE_W evTrW = { NULL, NO_MULTIPLE_TRUSTEE, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, (LPWSTR)ev_sid };
        TRUSTEE_ACCESSA taA[2] = {
            { NULL, FILE_GENERIC_READ, 0, 0 },
            { NULL, DELETE, 0, 0 },
        };
        SetLastError(SENTINEL_ERR);
        CHECK(pTatoA(child_file, SE_FILE_OBJECT, NULL, &evTrA, 2, taA) == ERROR_SUCCESS &&
              taA[0].fReturnedAccess == TRUSTEE_ACCESS_ALLOWED && taA[1].fReturnedAccess == 0,
              "TrusteeAccessToObjectA read=%lu del=%lu", taA[0].fReturnedAccess, taA[1].fReturnedAccess);
        CHECK(GetLastError() == SENTINEL_ERR, "TrusteeAccessToObjectA preserves LastError");

        TRUSTEE_ACCESSW taW[1] = { { NULL, FILE_GENERIC_READ, 0, 0 } };
        CHECK(pTatoW(child_file_w, SE_FILE_OBJECT, NULL, &evTrW, 1, taW) == ERROR_SUCCESS &&
              taW[0].fReturnedAccess == TRUSTEE_ACCESS_ALLOWED, "TrusteeAccessToObjectW");

        CloseHandle(hEv);
        LocalFree(accW1); LocalFree(accW2); LocalFree(accW3); LocalFree(accA);
        LocalFree(audW); LocalFree(audA);
        CloseHandle(hf);
        DeleteFileA(child_file);
        RemoveDirectoryA(sub_dir);
    }

    /* 6. Group 5: Misc Security / Reg / Audit (8) */
    {
        pfn_CveEventWrite pCve = (pfn_CveEventWrite)GetProcAddress(kb, "CveEventWrite");
        pfn_RegDisablePredefinedCacheEx pRegDis = (pfn_RegDisablePredefinedCacheEx)GetProcAddress(kb, "RegDisablePredefinedCacheEx");
        pfn_ObjectDeleteAuditAlarmA pObjDelA = (pfn_ObjectDeleteAuditAlarmA)GetProcAddress(adv, "ObjectDeleteAuditAlarmA");
        pfn_GetMangledSiteSid pMangled = (pfn_GetMangledSiteSid)GetProcAddress(adv, "GetMangledSiteSid");
        pfn_GetSiteSidFromToken pSiteTok = (pfn_GetSiteSidFromToken)GetProcAddress(adv, "GetSiteSidFromToken");
        pfn_IsProcessRestricted pIsProcRest = (pfn_IsProcessRestricted)GetProcAddress(adv, "IsProcessRestricted");
        pfn_IsTokenUntrusted pIsUntrust = (pfn_IsTokenUntrusted)GetProcAddress(adv, "IsTokenUntrusted");
        pfn_LsaClearAuditLog pLsaClear = (pfn_LsaClearAuditLog)GetProcAddress(adv, "LsaClearAuditLog");

        SetLastError(SENTINEL_ERR);
        CHECK(pCve(L"CVE-2026-0001", L"unit test") == ERROR_SUCCESS && GetLastError() == SENTINEL_ERR, "CveEventWrite valid");
        CHECK(pCve(L"", NULL) == ERROR_INVALID_PARAMETER && GetLastError() == SENTINEL_ERR, "CveEventWrite empty fails");
        CHECK(pCve(NULL, NULL) == ERROR_INVALID_PARAMETER, "CveEventWrite NULL fails");

        SetLastError(SENTINEL_ERR);
        CHECK(pRegDis() == ERROR_SUCCESS && GetLastError() == SENTINEL_ERR, "RegDisablePredefinedCacheEx");
        pfn_RegDisablePredefinedCacheEx pRegDis32 = (pfn_RegDisablePredefinedCacheEx)GetProcAddress(k32, "RegDisablePredefinedCacheEx");
        CHECK(pRegDis32 && pRegDis32() == ERROR_SUCCESS && GetLastError() == SENTINEL_ERR, "kernel32!RegDisablePredefinedCacheEx");

        CHECK(pObjDelA("Security", (LPVOID)1, FALSE) == TRUE, "ObjectDeleteAuditAlarmA valid");
        CHECK(!pObjDelA(NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "ObjectDeleteAuditAlarmA NULL fails");
        CHECK(!pObjDelA((LPCSTR)bad_page, NULL, FALSE), "ObjectDeleteAuditAlarmA bad ptr fails");

        /* GetMangledSiteSid */
        BYTE ev_sid[SECURITY_MAX_SID_SIZE]; DWORD ev_sz = sizeof(ev_sid);
        CreateWellKnownSid(WinWorldSid, NULL, ev_sid, &ev_sz);
        WCHAR mangled[64] = {0};
        SetLastError(SENTINEL_ERR);
        CHECK(pMangled(ev_sid, 64, mangled) == ERROR_SUCCESS && wcscmp(mangled, L"S_1_1_0") == 0 && GetLastError() == SENTINEL_ERR,
              "GetMangledSiteSid");
        CHECK(pMangled(ev_sid, 4, mangled) == ERROR_INSUFFICIENT_BUFFER, "GetMangledSiteSid small buf");

        /* GetSiteSidFromToken + IsProcessRestricted + IsTokenUntrusted */
        CHECK(pIsProcRest() == FALSE, "IsProcessRestricted normal process == FALSE");
        HANDLE hTok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hTok), "OpenProcessToken");
        CHECK(pIsUntrust(hTok) == FALSE, "IsTokenUntrusted normal == FALSE");
        CHECK(pSiteTok(hTok) == NULL && GetLastError() == ERROR_NOT_FOUND, "GetSiteSidFromToken normal -> NULL/NOT_FOUND");
        CHECK(pSiteTok((HANDLE)(ULONG_PTR)0xDEAD) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "GetSiteSidFromToken bad handle");

        /* Create restricted token containing an Internet Site SID (S-1-7-42) */
        SID_IDENTIFIER_AUTHORITY site_auth = { { 0, 0, 0, 0, 0, 7 } };
        PSID site_sid = NULL;
        CHECK(AllocateAndInitializeSid(&site_auth, 1, 42, 0, 0, 0, 0, 0, 0, 0, &site_sid), "alloc site sid");
        SID_AND_ATTRIBUTES rest_sids[1] = { { site_sid, 0 } };
        HANDLE hRestTok = NULL;
        CHECK(CreateRestrictedToken(hTok, 0, 0, NULL, 0, NULL, 1, rest_sids, &hRestTok), "CreateRestrictedToken with site SID");
        if (hRestTok) {
            PSID got_site = pSiteTok(hRestTok);
            CHECK(got_site != NULL && IsValidSid(got_site) && EqualSid(got_site, site_sid), "GetSiteSidFromToken returned matching site SID");
            if (got_site) LocalFree(got_site);
            CloseHandle(hRestTok);
        }
        FreeSid(site_sid);

        /* Anonymous token -> IsTokenUntrusted == TRUE */
        if (ImpersonateAnonymousToken(GetCurrentThread())) {
            HANDLE hAnon = NULL;
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hAnon)) {
                CHECK(pIsUntrust(hAnon) == TRUE, "IsTokenUntrusted anonymous == TRUE");
                CloseHandle(hAnon);
            }
            RevertToSelf();
        }
        CHECK(!pIsUntrust((HANDLE)(ULONG_PTR)0xDEAD) && GetLastError() == ERROR_INVALID_HANDLE, "IsTokenUntrusted bad handle");
        CloseHandle(hTok);

        /* LsaClearAuditLog */
        LSA_OBJECT_ATTRIBUTES oa = {0};
        LSA_HANDLE pol_admin = NULL, pol_view = NULL;
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_AUDIT_LOG_ADMIN, &pol_admin) == 0 && pol_admin != NULL, "LsaOpenPolicy admin");
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &pol_view) == 0 && pol_view != NULL, "LsaOpenPolicy view");
        SetLastError(SENTINEL_ERR);
        CHECK(pLsaClear(pol_admin) == 0 && GetLastError() == SENTINEL_ERR, "LsaClearAuditLog admin succeeds & preserves LastError");
        CHECK((ULONG)pLsaClear(pol_view) == 0xC0000022u /* STATUS_ACCESS_DENIED */, "LsaClearAuditLog without right denied");
        CHECK((ULONG)pLsaClear((LSA_HANDLE)(ULONG_PTR)0xDEAD) == 0xC0000008u /* STATUS_INVALID_HANDLE */, "LsaClearAuditLog bad handle");
        LsaClose(pol_admin);
        LsaClose(pol_view);
    }

    VirtualFree(bad_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "ADVAPI32_SEC_AUDIT_544 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("ADVAPI32_SEC_AUDIT_544 OK (%d checks)\n", g_checks);
    return 0;
}
