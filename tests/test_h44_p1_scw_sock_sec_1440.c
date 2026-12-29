/*
 * Regression tests for Bug Hunt 44 P1/P2 (H44-SCW-01, H44-SCW-03/04/07/08):
 *   1. ntdll_sec_syscalls:
 *      - RtlImpersonateSelfEx reverts thread impersonation when NtOpenThreadToken fails
 *      - RO output safety (tt_poke/tt_poke_copy) across RtlQueryProtectedPolicy,
 *        RtlSetProtectedPolicy, RtlCheckTokenMembershipEx, RtlCheckTokenCapability,
 *        RtlCapabilityCheck, RtlCheckSandboxedToken, RtlQueryElevationFlags,
 *        RtlQueryTokenHostIdAsUlong64, RtlQueryPackageClaims, RtlQueryPackageIdentityEx,
 *        RtlAppxIsFileOwnedByTrustedInstaller, and RtlRemovePrivileges peek safety
 *   2. advapi32_lsa_efs_safer:
 *      - LsaCreateAccount/LsaOpenAccount RO output safety & zero leaked account/handle
 *      - LsaAddPrivilegesToAccount / LsaRemovePrivilegesFromAccount (in-place compaction) /
 *        LsaEnumeratePrivilegesOfAccount RO output safety
 *      - LsaSetCAPs / LsaGetAppliedCAPIDs / LsaQueryCAPs / LsaGetRemoteUserName /
 *        LsaManageSidNameMapping / LsaEnableUserArso / LsaDisableUserArso / LsaIsUserArsoAllowed
 *        RO output safety and round-trip behavior
 *      - EncryptionDisable KeepErrno (preserves CRT errno on non-existent path)
 *   3. ws2_32_sock:
 *      - closesocket preserves CRT errno (KeepErrno around sock_teardown/close_sock_fd)
 *      - Blocking SO_LINGER closesocket does not stall SuspendThread for the linger timeout
 *      - accept / WSAAccept (CF_DEFER / CF_REJECT / CF_ACCEPT) with armed UnwindUndo
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#define ST_ACCESS_VIOLATION       ((LONG)0xC0000005L)
#define ST_INVALID_PARAMETER      ((LONG)0xC000000DL)
#define ST_OBJECT_NAME_NOT_FOUND  ((LONG)0xC0000034L)
#define ST_NO_TOKEN               ((LONG)0xC000007CL)
#define ST_NOT_FOUND              ((LONG)0xC0000225L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} US_T;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_T *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_T;

typedef struct {
    US_T DomainName;
    US_T AccountName;
    PVOID Sid;
    ULONG Flags;
} LSA_MAP_ADD_T;

typedef struct {
    US_T DomainName;
    US_T AccountName;
} LSA_MAP_REM_T;

typedef struct {
    ULONG NumberOfMappings;
    LSA_MAP_ADD_T *Mappings;
} LSA_MAP_ADDMULTI_T;

typedef struct {
    DWORD ErrorCode;
} LSA_MAP_OUT_T;

static US_T make_us(WCHAR *s)
{
    US_T u;
    size_t n = wcslen(s);
    u.Length = (USHORT)(n * sizeof(WCHAR));
    u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u.Buffer = s;
    return u;
}

/* ============================================================================
 * 1. ntdll_sec_syscalls
 * ============================================================================ */

static void test_ntdll_sec(void *ro_page)
{
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    CHECK(hNt != NULL, "GetModuleHandleW(ntdll.dll)");
    if (!hNt) return;

    typedef LONG (WINAPI *pRtlImpersonateSelfEx_t)(ULONG, DWORD, HANDLE *);
    typedef LONG (WINAPI *pNtOpenThreadToken_t)(HANDLE, DWORD, BOOLEAN, HANDLE *);
    typedef LONG (WINAPI *pRtlQueryProtectedPolicy_t)(const GUID *, ULONG_PTR *);
    typedef LONG (WINAPI *pRtlSetProtectedPolicy_t)(const GUID *, ULONG_PTR, ULONG_PTR *);
    typedef LONG (WINAPI *pRtlCheckTokenMembershipEx_t)(HANDLE, const void *, ULONG, BOOLEAN *);
    typedef LONG (WINAPI *pRtlCheckTokenCapability_t)(HANDLE, const void *, BOOLEAN *);
    typedef LONG (WINAPI *pRtlCapabilityCheck_t)(HANDLE, const US_T *, BOOLEAN *);
    typedef LONG (WINAPI *pRtlCheckSandboxedToken_t)(HANDLE, BOOLEAN *);
    typedef LONG (WINAPI *pRtlRemovePrivileges_t)(HANDLE, const ULONG *, ULONG);
    typedef LONG (WINAPI *pRtlQueryElevationFlags_t)(ULONG *);
    typedef LONG (WINAPI *pRtlQueryTokenHostIdAsUlong64_t)(HANDLE, ULONG64 *);
    typedef LONG (WINAPI *pRtlQueryPackageClaims_t)(HANDLE, WCHAR *, SIZE_T *, WCHAR *, SIZE_T *, ULONG64 *, void *, void *);
    typedef LONG (WINAPI *pRtlQueryPackageIdentityEx_t)(HANDLE, WCHAR *, SIZE_T *, WCHAR *, SIZE_T *, void *, ULONG *);
    typedef LONG (WINAPI *pRtlAppxIsFileOwnedByTrustedInstaller_t)(HANDLE, BOOLEAN *);

    pRtlImpersonateSelfEx_t pImpEx = (pRtlImpersonateSelfEx_t)(void *)GetProcAddress(hNt, "RtlImpersonateSelfEx");
    pNtOpenThreadToken_t pOtt = (pNtOpenThreadToken_t)(void *)GetProcAddress(hNt, "NtOpenThreadToken");
    pRtlQueryProtectedPolicy_t pQpp = (pRtlQueryProtectedPolicy_t)(void *)GetProcAddress(hNt, "RtlQueryProtectedPolicy");
    pRtlSetProtectedPolicy_t pSpp = (pRtlSetProtectedPolicy_t)(void *)GetProcAddress(hNt, "RtlSetProtectedPolicy");
    pRtlCheckTokenMembershipEx_t pCtme = (pRtlCheckTokenMembershipEx_t)(void *)GetProcAddress(hNt, "RtlCheckTokenMembershipEx");
    pRtlCheckTokenCapability_t pCtc = (pRtlCheckTokenCapability_t)(void *)GetProcAddress(hNt, "RtlCheckTokenCapability");
    pRtlCapabilityCheck_t pCc = (pRtlCapabilityCheck_t)(void *)GetProcAddress(hNt, "RtlCapabilityCheck");
    pRtlCheckSandboxedToken_t pCst = (pRtlCheckSandboxedToken_t)(void *)GetProcAddress(hNt, "RtlCheckSandboxedToken");
    pRtlRemovePrivileges_t pRp = (pRtlRemovePrivileges_t)(void *)GetProcAddress(hNt, "RtlRemovePrivileges");
    pRtlQueryElevationFlags_t pQef = (pRtlQueryElevationFlags_t)(void *)GetProcAddress(hNt, "RtlQueryElevationFlags");
    pRtlQueryTokenHostIdAsUlong64_t pQhid = (pRtlQueryTokenHostIdAsUlong64_t)(void *)GetProcAddress(hNt, "RtlQueryTokenHostIdAsUlong64");
    pRtlQueryPackageClaims_t pQpc = (pRtlQueryPackageClaims_t)(void *)GetProcAddress(hNt, "RtlQueryPackageClaims");
    pRtlQueryPackageIdentityEx_t pQpi = (pRtlQueryPackageIdentityEx_t)(void *)GetProcAddress(hNt, "RtlQueryPackageIdentityEx");
    pRtlAppxIsFileOwnedByTrustedInstaller_t pAppx = (pRtlAppxIsFileOwnedByTrustedInstaller_t)(void *)GetProcAddress(hNt, "RtlAppxIsFileOwnedByTrustedInstaller");

    CHECK(pImpEx && pOtt && pQpp && pSpp && pCtme && pCtc && pCc && pCst && pRp && pQef && pQhid && pQpc && pQpi && pAppx,
          "ntdll security exports present");

    /* 1a. RtlImpersonateSelfEx revert on NtOpenThreadToken failure */
    RevertToSelf();
    HANDLE tok = (HANDLE)(intptr_t)0x1234;
    LONG st = pOtt((HANDLE)(intptr_t)-2, TOKEN_QUERY, TRUE, &tok);
    CHECK(st == ST_NO_TOKEN, "baseline no thread token: st=0x%08lx", (unsigned long)st);

    /* RO output pointer -> STATUS_ACCESS_VIOLATION, thread still has no impersonation token */
    st = pImpEx(SecurityImpersonation, TOKEN_QUERY, (HANDLE *)ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlImpersonateSelfEx RO thr_tok: st=0x%08lx", (unsigned long)st);
    st = pOtt((HANDLE)(intptr_t)-2, TOKEN_QUERY, TRUE, &tok);
    CHECK(st == ST_NO_TOKEN, "after RO thr_tok still no token: st=0x%08lx", (unsigned long)st);

    /* ACCESS_SYSTEM_SECURITY (0x01000000) without SeSecurityPrivilege fails in NtOpenThreadToken ->
     * must revert impersonation instead of leaving thread impersonating */
    tok = (HANDLE)(intptr_t)0x5678;
    st = pImpEx(SecurityImpersonation, ACCESS_SYSTEM_SECURITY, &tok);
    CHECK(st != STATUS_SUCCESS, "RtlImpersonateSelfEx ACCESS_SYSTEM_SECURITY must fail: st=0x%08lx", (unsigned long)st);
    HANDLE check_tok = NULL;
    LONG st_after = pOtt((HANDLE)(intptr_t)-2, TOKEN_QUERY, TRUE, &check_tok);
    if (check_tok) CloseHandle(check_tok);
    CHECK(st_after == ST_NO_TOKEN, "RtlImpersonateSelfEx reverted impersonation after NtOpenThreadToken failure: st=0x%08lx",
          (unsigned long)st_after);

    /* Pre-existing impersonation token must be preserved (NOT cleared to nullptr/process token)
     * when RtlImpersonateSelfEx fails in NtOpenThreadToken! */
    HANDLE ptok_pre = NULL, pre_imp = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &ptok_pre)) {
        if (DuplicateTokenEx(ptok_pre, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL,
                             SecurityIdentification, TokenImpersonation, &pre_imp)) {
            CHECK(SetThreadToken(NULL, pre_imp), "SetThreadToken(SecurityIdentification)");
            tok = (HANDLE)(intptr_t)0x9999;
            st = pImpEx(SecurityImpersonation, ACCESS_SYSTEM_SECURITY, &tok);
            CHECK(st != STATUS_SUCCESS, "RtlImpersonateSelfEx failing while impersonating: st=0x%08lx", (unsigned long)st);
            HANDLE preserved = NULL;
            LONG st_pres = pOtt((HANDLE)(intptr_t)-2, TOKEN_QUERY, TRUE, &preserved);
            CHECK(st_pres == STATUS_SUCCESS && preserved != NULL,
                  "pre-existing impersonation preserved after failed RtlImpersonateSelfEx: st=0x%08lx", (unsigned long)st_pres);
            if (preserved) {
                SECURITY_IMPERSONATION_LEVEL lvl = SecurityDelegation;
                DWORD rl = 0;
                BOOL ok_lvl = GetTokenInformation(preserved, TokenImpersonationLevel, &lvl, sizeof(lvl), &rl);
                CHECK(ok_lvl && lvl == SecurityIdentification,
                      "pre-existing SecurityIdentification level preserved (ok=%d lvl=%d)", ok_lvl, (int)lvl);
                CloseHandle(preserved);
            }
            RevertToSelf();
            CloseHandle(pre_imp);
        }
        CloseHandle(ptok_pre);
    }

    /* Success path */
    tok = NULL;
    st = pImpEx(SecurityImpersonation, TOKEN_QUERY, &tok);
    CHECK(st == STATUS_SUCCESS && tok != NULL, "RtlImpersonateSelfEx success: st=0x%08lx tok=%p", (unsigned long)st, tok);
    if (tok) CloseHandle(tok);
    RevertToSelf();

    /* 1b. ProtectedPolicy + RO outputs across ntdll_sec_syscalls */
    GUID g = { 0x44441440, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
    st = pQpp(&g, (ULONG_PTR *)ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQueryProtectedPolicy RO val: st=0x%08lx", (unsigned long)st);
    st = pSpp(&g, (ULONG_PTR)0xCAFE, (ULONG_PTR *)ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlSetProtectedPolicy RO old_val: st=0x%08lx", (unsigned long)st);

    ULONG_PTR old_v = 99, cur_v = 0;
    st = pSpp(&g, (ULONG_PTR)0xBEEF, &old_v);
    CHECK(st == STATUS_SUCCESS && old_v == 0, "RtlSetProtectedPolicy set: st=0x%08lx old=%lu", (unsigned long)st, (unsigned long)old_v);
    st = pQpp(&g, &cur_v);
    CHECK(st == STATUS_SUCCESS && cur_v == (ULONG_PTR)0xBEEF, "RtlQueryProtectedPolicy get: st=0x%08lx cur=0x%lx",
          (unsigned long)st, (unsigned long)cur_v);

    /* World SID S-1-1-0 */
    BYTE world_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    WCHAR cap_buf[] = L"internetClient";
    US_T cap_us = make_us(cap_buf);
    CHECK(pCtme(NULL, world_sid, 0, (BOOLEAN *)ro_page) == ST_ACCESS_VIOLATION, "RtlCheckTokenMembershipEx RO");
    CHECK(pCtc(NULL, world_sid, (BOOLEAN *)ro_page) == ST_ACCESS_VIOLATION, "RtlCheckTokenCapability RO");
    CHECK(pCc(NULL, &cap_us, (BOOLEAN *)ro_page) == ST_ACCESS_VIOLATION, "RtlCapabilityCheck RO");
    CHECK(pCst(NULL, (BOOLEAN *)ro_page) == ST_ACCESS_VIOLATION, "RtlCheckSandboxedToken RO");
    CHECK(pQef((ULONG *)ro_page) == ST_ACCESS_VIOLATION, "RtlQueryElevationFlags RO");
    CHECK(pQhid(NULL, (ULONG64 *)ro_page) == ST_ACCESS_VIOLATION, "RtlQueryTokenHostIdAsUlong64 RO");
    CHECK(pQpc(NULL, NULL, (SIZE_T *)ro_page, NULL, NULL, NULL, NULL, NULL) == ST_ACCESS_VIOLATION, "RtlQueryPackageClaims RO pkg_len");
    CHECK(pQpc(NULL, NULL, NULL, NULL, (SIZE_T *)ro_page, NULL, NULL, NULL) == ST_ACCESS_VIOLATION, "RtlQueryPackageClaims RO app_len");
    CHECK(pQpi(NULL, NULL, (SIZE_T *)ro_page, NULL, NULL, NULL, NULL) == ST_ACCESS_VIOLATION, "RtlQueryPackageIdentityEx RO pkg_len");
    CHECK(pQpi(NULL, NULL, NULL, NULL, (SIZE_T *)ro_page, NULL, NULL) == ST_ACCESS_VIOLATION, "RtlQueryPackageIdentityEx RO app_len");
    CHECK(pAppx(NULL, (BOOLEAN *)ro_page) == ST_ACCESS_VIOLATION, "RtlAppxIsFileOwnedByTrustedInstaller RO");

    ULONG ef = 0xDEAD;
    ULONG64 hid = 0xDEAD;
    BOOLEAN sb = 0x77, ti = 0x77;
    SIZE_T pl = 99, al = 99;
    CHECK(pQef(&ef) == STATUS_SUCCESS && ef == 0, "RtlQueryElevationFlags ok");
    CHECK(pQhid(NULL, &hid) == STATUS_SUCCESS && hid == 0, "RtlQueryTokenHostIdAsUlong64 ok");
    CHECK(pCst(NULL, &sb) == STATUS_SUCCESS && (sb == 0 || sb == 1), "RtlCheckSandboxedToken ok");
    CHECK(pAppx(NULL, &ti) == STATUS_SUCCESS && ti == FALSE, "RtlAppxIsFileOwnedByTrustedInstaller ok");
    CHECK(pQpc(NULL, NULL, &pl, NULL, &al, NULL, NULL, NULL) == ST_NOT_FOUND && pl == 0 && al == 0, "RtlQueryPackageClaims ok");
    pl = 88; al = 88;
    CHECK(pQpi(NULL, NULL, &pl, NULL, &al, NULL, NULL) == ST_NOT_FOUND && pl == 0 && al == 0, "RtlQueryPackageIdentityEx ok");

    /* RtlRemovePrivileges peek + adjust on duplicated token */
    HANDLE ptok = NULL, dtok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &ptok)) {
        if (DuplicateTokenEx(ptok, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, NULL, SecurityImpersonation, TokenPrimary, &dtok)) {
            ULONG keep_id = 23; /* SeChangeNotifyPrivilege */
            CHECK(pRp(dtok, &keep_id, 1) == STATUS_SUCCESS, "RtlRemovePrivileges ok");
            CHECK(pRp(dtok, (const ULONG *)(uintptr_t)0x1000, 1) == ST_ACCESS_VIOLATION, "RtlRemovePrivileges bad ptr");
            CloseHandle(dtok);
        }
        CloseHandle(ptok);
    }
}

/* ============================================================================
 * 2. advapi32_lsa_efs_safer
 * ============================================================================ */

static void test_advapi32_lsa_efs(void *ro_page)
{
    HMODULE hAdv = LoadLibraryW(L"advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibraryW(advapi32.dll)");
    if (!hAdv) return;

    typedef LONG (WINAPI *pLsaOpenPolicy_t)(US_T *, OA_T *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaCreateAccount_t)(HANDLE, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaOpenAccount_t)(HANDLE, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pLsaAddPrivilegesToAccount_t)(HANDLE, void *);
    typedef LONG (WINAPI *pLsaRemovePrivilegesFromAccount_t)(HANDLE, BOOLEAN, void *);
    typedef LONG (WINAPI *pLsaEnumeratePrivilegesOfAccount_t)(HANDLE, void **);
    typedef LONG (WINAPI *pLsaSetCAPs_t)(US_T *, ULONG, ULONG);
    typedef LONG (WINAPI *pLsaGetAppliedCAPIDs_t)(US_T *, void ***, ULONG *);
    typedef LONG (WINAPI *pLsaQueryCAPs_t)(void **, ULONG, void **, ULONG *);
    typedef LONG (WINAPI *pLsaGetRemoteUserName_t)(US_T *, US_T **, US_T **);
    typedef LONG (WINAPI *pLsaManageSidNameMapping_t)(ULONG, void *, void **);
    typedef LONG (WINAPI *pLsaEnableUserArso_t)(const void *);
    typedef LONG (WINAPI *pLsaDisableUserArso_t)(const void *);
    typedef LONG (WINAPI *pLsaIsUserArsoAllowed_t)(BOOLEAN *);
    typedef LONG (WINAPI *pLsaClose_t)(HANDLE);
    typedef LONG (WINAPI *pLsaFreeMemory_t)(void *);
    typedef BOOL (WINAPI *pEncryptionDisable_t)(LPCWSTR, BOOL);

    pLsaOpenPolicy_t pOpenPol = (pLsaOpenPolicy_t)(void *)GetProcAddress(hAdv, "LsaOpenPolicy");
    pLsaCreateAccount_t pCreateAcct = (pLsaCreateAccount_t)(void *)GetProcAddress(hAdv, "LsaCreateAccount");
    pLsaOpenAccount_t pOpenAcct = (pLsaOpenAccount_t)(void *)GetProcAddress(hAdv, "LsaOpenAccount");
    pLsaAddPrivilegesToAccount_t pAddPriv = (pLsaAddPrivilegesToAccount_t)(void *)GetProcAddress(hAdv, "LsaAddPrivilegesToAccount");
    pLsaRemovePrivilegesFromAccount_t pRemPriv = (pLsaRemovePrivilegesFromAccount_t)(void *)GetProcAddress(hAdv, "LsaRemovePrivilegesFromAccount");
    pLsaEnumeratePrivilegesOfAccount_t pEnumPriv = (pLsaEnumeratePrivilegesOfAccount_t)(void *)GetProcAddress(hAdv, "LsaEnumeratePrivilegesOfAccount");
    pLsaSetCAPs_t pSetCaps = (pLsaSetCAPs_t)(void *)GetProcAddress(hAdv, "LsaSetCAPs");
    pLsaGetAppliedCAPIDs_t pGetCapIds = (pLsaGetAppliedCAPIDs_t)(void *)GetProcAddress(hAdv, "LsaGetAppliedCAPIDs");
    pLsaQueryCAPs_t pQueryCaps = (pLsaQueryCAPs_t)(void *)GetProcAddress(hAdv, "LsaQueryCAPs");
    pLsaGetRemoteUserName_t pGetRemUser = (pLsaGetRemoteUserName_t)(void *)GetProcAddress(hAdv, "LsaGetRemoteUserName");
    pLsaManageSidNameMapping_t pManageMap = (pLsaManageSidNameMapping_t)(void *)GetProcAddress(hAdv, "LsaManageSidNameMapping");
    pLsaEnableUserArso_t pEnArso = (pLsaEnableUserArso_t)(void *)GetProcAddress(hAdv, "LsaEnableUserArso");
    pLsaDisableUserArso_t pDisArso = (pLsaDisableUserArso_t)(void *)GetProcAddress(hAdv, "LsaDisableUserArso");
    pLsaIsUserArsoAllowed_t pArsoAllowed = (pLsaIsUserArsoAllowed_t)(void *)GetProcAddress(hAdv, "LsaIsUserArsoAllowed");
    pLsaClose_t pLsaClose = (pLsaClose_t)(void *)GetProcAddress(hAdv, "LsaClose");
    pLsaFreeMemory_t pLsaFree = (pLsaFreeMemory_t)(void *)GetProcAddress(hAdv, "LsaFreeMemory");
    pEncryptionDisable_t pEncDis = (pEncryptionDisable_t)(void *)GetProcAddress(hAdv, "EncryptionDisable");

    CHECK(pOpenPol && pCreateAcct && pOpenAcct && pAddPriv && pRemPriv && pEnumPriv &&
          pSetCaps && pGetCapIds && pQueryCaps && pGetRemUser && pManageMap &&
          pEnArso && pDisArso && pArsoAllowed && pLsaClose && pLsaFree && pEncDis,
          "advapi32 LSA/EFS exports present");

    OA_T oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE pol = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x000F0FFF /* POLICY_ALL_ACCESS */, &pol);
    CHECK(st == STATUS_SUCCESS && pol != NULL, "LsaOpenPolicy: st=0x%08lx", (unsigned long)st);

    /* Custom test SID S-1-5-21-4444-1440 */
    BYTE acct_sid[20] = { 1, 3, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0x5C, 0x11, 0, 0, 0xA0, 0x05, 0, 0 };

    /* LsaCreateAccount RO acct_out -> ACCESS_VIOLATION, account NOT created */
    st = pCreateAcct(pol, acct_sid, 0x000F000Fu, (HANDLE *)ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "LsaCreateAccount RO out: st=0x%08lx", (unsigned long)st);
    HANDLE acct = NULL;
    st = pOpenAcct(pol, acct_sid, 0x000F000Fu, &acct);
    CHECK(st == ST_OBJECT_NAME_NOT_FOUND && acct == NULL, "LsaOpenAccount after failed RO create: st=0x%08lx", (unsigned long)st);

    /* Create account validly */
    st = pCreateAcct(pol, acct_sid, 0x000F000Fu, &acct);
    CHECK(st == STATUS_SUCCESS && acct != NULL, "LsaCreateAccount ok: st=0x%08lx", (unsigned long)st);

    /* LsaOpenAccount RO acct_out -> ACCESS_VIOLATION */
    st = pOpenAcct(pol, acct_sid, 0x000F000Fu, (HANDLE *)ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "LsaOpenAccount RO out: st=0x%08lx", (unsigned long)st);

    /* Add 3 privileges, remove middle in-place, verify 2 remain */
    struct {
        DWORD PrivilegeCount;
        DWORD Control;
        LUID_AND_ATTRIBUTES Privilege[3];
    } pset;
    memset(&pset, 0, sizeof(pset));
    pset.PrivilegeCount = 3;
    pset.Privilege[0].Luid.LowPart = 10; pset.Privilege[0].Attributes = 1;
    pset.Privilege[1].Luid.LowPart = 20; pset.Privilege[1].Attributes = 2;
    pset.Privilege[2].Luid.LowPart = 30; pset.Privilege[2].Attributes = 3;
    CHECK(pAddPriv(acct, &pset) == STATUS_SUCCESS, "LsaAddPrivilegesToAccount ok");

    struct {
        DWORD PrivilegeCount;
        DWORD Control;
        LUID_AND_ATTRIBUTES Privilege[1];
    } rset;
    memset(&rset, 0, sizeof(rset));
    rset.PrivilegeCount = 1;
    rset.Privilege[0].Luid.LowPart = 20;
    CHECK(pRemPriv(acct, FALSE, &rset) == STATUS_SUCCESS, "LsaRemovePrivilegesFromAccount middle ok");

    CHECK(pEnumPriv(acct, (void **)ro_page) == ST_ACCESS_VIOLATION, "LsaEnumeratePrivilegesOfAccount RO");
    void *enum_blk = NULL;
    CHECK(pEnumPriv(acct, &enum_blk) == STATUS_SUCCESS && enum_blk != NULL, "LsaEnumeratePrivilegesOfAccount ok");
    if (enum_blk) {
        PRIVILEGE_SET *ps = (PRIVILEGE_SET *)enum_blk;
        CHECK(ps->PrivilegeCount == 2 &&
              ps->Privilege[0].Luid.LowPart == 10 &&
              ps->Privilege[1].Luid.LowPart == 30,
              "in-place privilege removal preserved {10,30}, got count=%lu", (unsigned long)ps->PrivilegeCount);
        pLsaFree(enum_blk);
    }
    CHECK(pRemPriv(acct, TRUE, NULL) == STATUS_SUCCESS, "LsaRemovePrivilegesFromAccount all ok");
    pLsaClose(acct);
    pLsaClose(pol);

    /* CAPs + RO outputs */
    WCHAR cap_dn[] = L"CN=H44Cap,CN=Central Access Policies";
    US_T cap_dns[1] = { make_us(cap_dn) };
    CHECK(pSetCaps(cap_dns, 1, 0) == STATUS_SUCCESS, "LsaSetCAPs ok");

    void **cap_ids = NULL;
    ULONG cap_cnt = 0;
    CHECK(pGetCapIds(NULL, (void ***)ro_page, &cap_cnt) == ST_ACCESS_VIOLATION, "LsaGetAppliedCAPIDs RO ids");
    CHECK(pGetCapIds(NULL, &cap_ids, (ULONG *)ro_page) == ST_ACCESS_VIOLATION, "LsaGetAppliedCAPIDs RO cnt");
    CHECK(pGetCapIds(NULL, &cap_ids, &cap_cnt) == STATUS_SUCCESS && cap_cnt == 1 && cap_ids != NULL,
          "LsaGetAppliedCAPIDs ok: cnt=%lu", (unsigned long)cap_cnt);

    void *caps_buf = NULL;
    ULONG qcnt = 0;
    CHECK(pQueryCaps(cap_ids, cap_cnt, (void **)ro_page, &qcnt) == ST_ACCESS_VIOLATION, "LsaQueryCAPs RO caps");
    CHECK(pQueryCaps(cap_ids, cap_cnt, &caps_buf, (ULONG *)ro_page) == ST_ACCESS_VIOLATION, "LsaQueryCAPs RO cnt");
    CHECK(pQueryCaps(cap_ids, cap_cnt, &caps_buf, &qcnt) == STATUS_SUCCESS && qcnt == 1 && caps_buf != NULL,
          "LsaQueryCAPs ok: qcnt=%lu", (unsigned long)qcnt);
    if (caps_buf) pLsaFree(caps_buf);
    if (cap_ids) pLsaFree(cap_ids);
    CHECK(pSetCaps(NULL, 0, 0) == STATUS_SUCCESS, "LsaSetCAPs clear");

    /* LsaGetRemoteUserName RO + valid */
    US_T *uout = (US_T *)(intptr_t)0x1, *dout = NULL;
    CHECK(pGetRemUser(NULL, (US_T **)ro_page, NULL) == ST_ACCESS_VIOLATION, "LsaGetRemoteUserName RO user");
    CHECK(pGetRemUser(NULL, &uout, (US_T **)ro_page) == ST_ACCESS_VIOLATION && uout == (US_T *)(intptr_t)0x1,
          "LsaGetRemoteUserName RO domain does not clobber user_out");
    uout = NULL; dout = NULL;
    CHECK(pGetRemUser(NULL, &uout, &dout) == STATUS_SUCCESS && uout != NULL && dout != NULL, "LsaGetRemoteUserName ok");
    if (uout) pLsaFree(uout);
    if (dout) pLsaFree(dout);

    /* LsaManageSidNameMapping RO + Add/Remove */
    WCHAR dom_w[] = L"H44DOM", acct_w[] = L"H44USER";
    LSA_MAP_ADD_T add_in;
    add_in.DomainName = make_us(dom_w);
    add_in.AccountName = make_us(acct_w);
    add_in.Sid = acct_sid;
    add_in.Flags = 0;
    CHECK(pManageMap(0, &add_in, (void **)ro_page) == ST_ACCESS_VIOLATION, "LsaManageSidNameMapping RO out");
    void *map_out = NULL;
    CHECK(pManageMap(0, &add_in, &map_out) == STATUS_SUCCESS && map_out != NULL && ((LSA_MAP_OUT_T *)map_out)->ErrorCode == 0,
          "LsaManageSidNameMapping Add ok");
    if (map_out) pLsaFree(map_out);
    LSA_MAP_REM_T rem_in;
    rem_in.DomainName = make_us(dom_w);
    rem_in.AccountName = make_us(acct_w);
    map_out = NULL;
    CHECK(pManageMap(1, &rem_in, &map_out) == STATUS_SUCCESS && map_out != NULL && ((LSA_MAP_OUT_T *)map_out)->ErrorCode == 0,
          "LsaManageSidNameMapping Remove ok");
    if (map_out) pLsaFree(map_out);

    /* ARSO map + RO allowed */
    CHECK(pEnArso(acct_sid) == STATUS_SUCCESS, "LsaEnableUserArso ok");
    CHECK(pDisArso(acct_sid) == STATUS_SUCCESS, "LsaDisableUserArso ok");
    CHECK(pArsoAllowed((BOOLEAN *)ro_page) == ST_ACCESS_VIOLATION, "LsaIsUserArsoAllowed RO");
    BOOLEAN allowed = FALSE;
    CHECK(pArsoAllowed(&allowed) == STATUS_SUCCESS && allowed == TRUE, "LsaIsUserArsoAllowed ok");

    /* Sibling LSA RO/peek-poke/OOM-guarded endpoints */
    typedef LONG (WINAPI *pLsaEnumPrivs_t)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pLsaLookupPrivVal_t)(HANDLE, US_T *, LUID *);
    typedef LONG (WINAPI *pLsaQuerySecObj_t)(HANDLE, DWORD, void **);
    typedef LONG (WINAPI *pLsaQueryDomInfo_t)(HANDLE, int, void **);
    typedef LONG (WINAPI *pLsaGetDevReg_t)(void **);
    typedef LONG (WINAPI *pLsaSetLocalSys_t)(const void *, ULONG);
    typedef LONG (WINAPI *pLsaQueryLocalSysAll_t)(ULONG *, void **);
    pLsaEnumPrivs_t pEnumAllPriv = (pLsaEnumPrivs_t)(void *)GetProcAddress(hAdv, "LsaEnumeratePrivileges");
    pLsaLookupPrivVal_t pLookupPriv = (pLsaLookupPrivVal_t)(void *)GetProcAddress(hAdv, "LsaLookupPrivilegeValue");
    pLsaQuerySecObj_t pQuerySec = (pLsaQuerySecObj_t)(void *)GetProcAddress(hAdv, "LsaQuerySecurityObject");
    pLsaQueryDomInfo_t pQueryDom = (pLsaQueryDomInfo_t)(void *)GetProcAddress(hAdv, "LsaQueryDomainInformationPolicy");
    pLsaGetDevReg_t pGetDevReg = (pLsaGetDevReg_t)(void *)GetProcAddress(hAdv, "LsaGetDeviceRegistrationInfo");
    pLsaSetLocalSys_t pSetLocalSys = (pLsaSetLocalSys_t)(void *)GetProcAddress(hAdv, "LsaSetLocalSystemAccess");
    pLsaQueryLocalSysAll_t pQueryLocalSysAll = (pLsaQueryLocalSysAll_t)(void *)GetProcAddress(hAdv, "LsaQueryLocalSystemAccessAll");
    CHECK(pEnumAllPriv && pLookupPriv && pQuerySec && pQueryDom && pGetDevReg && pSetLocalSys && pQueryLocalSysAll,
          "sibling LSA exports present");
    if (pEnumAllPriv && pLookupPriv && pQuerySec && pQueryDom && pGetDevReg && pSetLocalSys && pQueryLocalSysAll) {
        HANDLE pol2 = NULL;
        CHECK(pOpenPol(NULL, &oa, 0x000F0FFF, &pol2) == STATUS_SUCCESS && pol2 != NULL, "LsaOpenPolicy(pol2)");
        ULONG ectx = 0, ecnt = 0;
        void *ebuf = NULL;
        CHECK(pEnumAllPriv(pol2, (ULONG *)ro_page, &ebuf, 4096, &ecnt) == ST_ACCESS_VIOLATION, "LsaEnumeratePrivileges RO ctx");
        CHECK(pEnumAllPriv(pol2, &ectx, (void **)ro_page, 4096, &ecnt) == ST_ACCESS_VIOLATION, "LsaEnumeratePrivileges RO buf");
        CHECK(pEnumAllPriv(pol2, &ectx, &ebuf, 4096, (ULONG *)ro_page) == ST_ACCESS_VIOLATION, "LsaEnumeratePrivileges RO cnt");
        CHECK(pEnumAllPriv(pol2, &ectx, &ebuf, 4096, &ecnt) == STATUS_SUCCESS && ebuf != NULL && ecnt > 0, "LsaEnumeratePrivileges ok");
        if (ebuf) pLsaFree(ebuf);

        WCHAR priv_w[] = L"SeChangeNotifyPrivilege";
        US_T priv_us = make_us(priv_w);
        LUID pluid = { 0, 0 };
        CHECK(pLookupPriv(pol2, &priv_us, (LUID *)ro_page) == ST_ACCESS_VIOLATION, "LsaLookupPrivilegeValue RO");
        CHECK(pLookupPriv(pol2, &priv_us, &pluid) == STATUS_SUCCESS && pluid.LowPart == 23, "LsaLookupPrivilegeValue ok");
        CHECK(pQuerySec(pol2, OWNER_SECURITY_INFORMATION, (void **)ro_page) == ST_ACCESS_VIOLATION, "LsaQuerySecurityObject RO");
        CHECK(pQueryDom(pol2, 3, (void **)ro_page) == ST_ACCESS_VIOLATION, "LsaQueryDomainInformationPolicy RO");
        CHECK(pGetDevReg((void **)ro_page) == ST_ACCESS_VIOLATION, "LsaGetDeviceRegistrationInfo RO");
        pLsaClose(pol2);

        CHECK(pSetLocalSys(acct_sid, 7) == STATUS_SUCCESS, "LsaSetLocalSystemAccess ok");
        ULONG lcnt = 0; void *lents = NULL;
        CHECK(pQueryLocalSysAll((ULONG *)ro_page, &lents) == ST_ACCESS_VIOLATION, "LsaQueryLocalSystemAccessAll RO cnt");
        CHECK(pQueryLocalSysAll(&lcnt, (void **)ro_page) == ST_ACCESS_VIOLATION, "LsaQueryLocalSystemAccessAll RO ents");
        CHECK(pQueryLocalSysAll(&lcnt, &lents) == STATUS_SUCCESS && lcnt >= 1 && lents != NULL, "LsaQueryLocalSystemAccessAll ok");
        if (lents) pLsaFree(lents);
        CHECK(pSetLocalSys(acct_sid, 0) == STATUS_SUCCESS, "LsaSetLocalSystemAccess clear");
    }

    /* EncryptionDisable KeepErrno */
    errno = 42;
    BOOL ed = pEncDis(L"C:\\nonexistent_h44_dir_1440_xyz", TRUE);
    int after_errno = errno;
    CHECK(!ed, "EncryptionDisable nonexistent fails");
    CHECK(after_errno == 42, "EncryptionDisable preserves CRT errno (expected 42, got %d)", after_errno);
}

/* ============================================================================
 * 3. ws2_32_sock
 * ============================================================================ */

struct linger_ctx {
    SOCKET s;
    volatile LONG started;
    volatile LONG done;
    int rc;
};

static DWORD WINAPI linger_close_thread(LPVOID arg)
{
    struct linger_ctx *c = (struct linger_ctx *)arg;
    InterlockedExchange(&c->started, 1);
    c->rc = closesocket(c->s);
    InterlockedExchange(&c->done, 1);
    return 0;
}

static int CALLBACK test_accept_cond(LPWSABUF caller_id, LPWSABUF caller_data, LPQOS sqos, LPQOS gqos,
                                     LPWSABUF callee_id, LPWSABUF callee_data, GROUP *g, DWORD_PTR data)
{
    (void)caller_id; (void)caller_data; (void)sqos; (void)gqos; (void)callee_id; (void)callee_data; (void)g;
    return (int)data;
}

static void test_ws2_sock(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* 3a. closesocket preserves CRT errno */
    errno = 42;
    CHECK(closesocket(INVALID_SOCKET) == SOCKET_ERROR, "closesocket(INVALID_SOCKET)");
    CHECK(errno == 42, "closesocket(INVALID_SOCKET) preserves errno (got %d)", errno);

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind loopback");
    int salen = sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "getsockname");
    CHECK(listen(ls, 8) == 0, "listen");

    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c1, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect c1");
    SOCKET s1 = accept(ls, NULL, NULL);
    CHECK(s1 != INVALID_SOCKET, "accept s1");

    errno = 42;
    CHECK(closesocket(c1) == 0, "closesocket(c1)");
    CHECK(errno == 42, "closesocket(connected) preserves CRT errno (expected 42, got %d)", errno);
    errno = 42;
    CHECK(closesocket(s1) == 0, "closesocket(s1)");
    CHECK(errno == 42, "closesocket(peer) preserves CRT errno (expected 42, got %d)", errno);

    /* 3b. Blocking SO_LINGER closesocket must not stall SuspendThread */
    SOCKET ls2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int small_buf = 4096;
    setsockopt(ls2, SOL_SOCKET, SO_RCVBUF, (const char *)&small_buf, sizeof(small_buf));
    struct sockaddr_in sa2;
    memset(&sa2, 0, sizeof(sa2));
    sa2.sin_family = AF_INET;
    sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa2.sin_port = 0;
    CHECK(bind(ls2, (struct sockaddr *)&sa2, sizeof(sa2)) == 0, "bind ls2");
    int sa2len = sizeof(sa2);
    CHECK(getsockname(ls2, (struct sockaddr *)&sa2, &sa2len) == 0, "getsockname ls2");
    CHECK(listen(ls2, 4) == 0, "listen ls2");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    setsockopt(cli, SOL_SOCKET, SO_SNDBUF, (const char *)&small_buf, sizeof(small_buf));
    CHECK(connect(cli, (struct sockaddr *)&sa2, sizeof(sa2)) == 0, "connect linger cli");
    SOCKET srv = accept(ls2, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "accept linger srv");
    closesocket(ls2);

    /* Fill kernel send buffer with 1-byte non-blocking sends: total==1 can never partially split
     * into Titania's async s->snd_buf, so kernel close(fd) actually lingers on SO_LINGER {1, 3}. */
    u_long nb = 1;
    ioctlsocket(cli, FIONBIO, &nb);
    char one = 'A';
    int sent_total = 0, hit_full = 0;
    for (int i = 0; i < 2000000; i++) {
        int n = send(cli, &one, 1, 0);
        if (n <= 0) { hit_full = 1; break; }
        sent_total += n;
    }
    nb = 0;
    ioctlsocket(cli, FIONBIO, &nb);
    CHECK(sent_total > 0 && hit_full, "filled tcp send buffer (sent=%d hit_full=%d)", sent_total, hit_full);

    struct linger lg;
    lg.l_onoff = 1;
    lg.l_linger = 3; /* 3 seconds */
    CHECK(setsockopt(cli, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg)) == 0, "setsockopt SO_LINGER");

    struct linger_ctx lctx;
    memset(&lctx, 0, sizeof(lctx));
    lctx.s = cli;
    HANDLE th = CreateThread(NULL, 0, linger_close_thread, &lctx, 0, NULL);
    CHECK(th != NULL, "CreateThread linger_close_thread");
    if (th) {
        for (int i = 0; i < 200 && !InterlockedCompareExchange(&lctx.started, 0, 0); i++) Sleep(1);
        Sleep(80); /* let worker enter kernel blocking close(fd) */
        CHECK(InterlockedCompareExchange(&lctx.done, 0, 0) == 0, "worker is still blocked in SO_LINGER close");
        ULONGLONG t0 = GetTickCount64();
        DWORD sc = SuspendThread(th);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(sc != (DWORD)-1, "SuspendThread during SO_LINGER close succeeded (sc=%lu gle=%lu)",
              (unsigned long)sc, (unsigned long)GetLastError());
        CHECK(dt < 1200, "SuspendThread during 3s SO_LINGER close did not stall (took %llu ms)", (unsigned long long)dt);
        if (sc != (DWORD)-1) ResumeThread(th);
        /* Close peer with reset so linger finishes promptly instead of waiting 3s */
        struct linger rst = { 1, 0 };
        setsockopt(srv, SOL_SOCKET, SO_LINGER, (const char *)&rst, sizeof(rst));
        closesocket(srv);
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0 && lctx.rc == 0, "linger close thread finished cleanly (w=%lu rc=%d)",
              (unsigned long)w, lctx.rc);
        CloseHandle(th);
    } else {
        closesocket(cli);
        closesocket(srv);
    }

    /* 3c. WSAAccept CF_DEFER -> CF_ACCEPT & CF_REJECT paths */
    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c2, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect c2");
    SOCKET s_def = WSAAccept(ls, NULL, NULL, test_accept_cond, CF_DEFER);
    CHECK(s_def == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN, "WSAAccept CF_DEFER");
    SOCKET s_acc = WSAAccept(ls, NULL, NULL, test_accept_cond, CF_ACCEPT);
    CHECK(s_acc != INVALID_SOCKET, "WSAAccept CF_ACCEPT after defer");
    closesocket(s_acc);
    closesocket(c2);

    SOCKET c3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c3, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect c3");
    SOCKET s_rej = WSAAccept(ls, NULL, NULL, test_accept_cond, CF_REJECT);
    CHECK(s_rej == INVALID_SOCKET && WSAGetLastError() == WSAECONNREFUSED, "WSAAccept CF_REJECT");
    closesocket(c3);

    closesocket(ls);
    WSACleanup();
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        memset(ro_page, 0x5A, 4096);
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");
    }

    test_ntdll_sec(ro_page);
    test_advapi32_lsa_efs(ro_page);
    test_ws2_sock();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H44_P1_SCW_SOCK_SEC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H44_P1_SCW_SOCK_SEC_1440 OK\n");
    return 0;
}
