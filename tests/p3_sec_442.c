/*
 * p3_sec_442.c: Win32 tests for Topic 442 (P3-5 advapi32 + crypt32 REAL-Wine closure
 * and CryptFreeOIDFunctionAddress stub burn-down).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wincred.h>
#include <aclapi.h>
#include <ntsecapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct { ULONG Unknown[6]; ULONG State[5]; ULONG Count[2]; BYTE Buffer[64]; } A_SHA_CTX_T;
typedef struct { ULONG i[2]; ULONG buf[4]; BYTE in[64]; BYTE digest[16]; } MD4_CTX_T;

typedef void (WINAPI *pA_SHAInit)(A_SHA_CTX_T *);
typedef void (WINAPI *pA_SHAUpdate)(A_SHA_CTX_T *, const BYTE *, UINT);
typedef void (WINAPI *pA_SHAFinal)(A_SHA_CTX_T *, BYTE *);
typedef void (WINAPI *pMD4Init)(MD4_CTX_T *);
typedef void (WINAPI *pMD4Update)(MD4_CTX_T *, const BYTE *, UINT);
typedef void (WINAPI *pMD4Final)(MD4_CTX_T *);

static void test_sha_md4(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    CHECK(adv && ntd, "modules loaded");

    const char *dlls[2] = { "advapi32", "ntdll" };
    HMODULE mods[2] = { adv, ntd };
    const BYTE exp_sha1[20] = {
        0xa9,0x99,0x3e,0x36, 0x47,0x06,0x81,0x6a, 0xba,0x3e,0x25,0x71,
        0x78,0x50,0xc2,0x6c, 0x9c,0xd0,0xd8,0x9d
    };
    const BYTE exp_md4[16] = {
        0xa4,0x48,0x01,0x7a, 0xaf,0x21,0xd8,0x52, 0x5f,0xc1,0x0a,0xe8,
        0x7a,0xa6,0x72,0x9d
    };
    for (int m = 0; m < 2; m++) {
        pA_SHAInit si = (pA_SHAInit)GetProcAddress(mods[m], "A_SHAInit");
        pA_SHAUpdate su = (pA_SHAUpdate)GetProcAddress(mods[m], "A_SHAUpdate");
        pA_SHAFinal sf = (pA_SHAFinal)GetProcAddress(mods[m], "A_SHAFinal");
        CHECK(si && su && sf, dlls[m]);
        if (si && su && sf) {
            A_SHA_CTX_T ctx;
            BYTE dig[20] = {0};
            si(&ctx);
            su(&ctx, (const BYTE *)"abc", 3);
            sf(&ctx, dig);
            CHECK(memcmp(dig, exp_sha1, 20) == 0, "A_SHA1(\"abc\") matches RFC 3174");
        }
        pMD4Init mi = (pMD4Init)GetProcAddress(mods[m], "MD4Init");
        pMD4Update mu = (pMD4Update)GetProcAddress(mods[m], "MD4Update");
        pMD4Final mf = (pMD4Final)GetProcAddress(mods[m], "MD4Final");
        CHECK(mi && mu && mf, dlls[m]);
        if (mi && mu && mf) {
            MD4_CTX_T ctx;
            mi(&ctx);
            mu(&ctx, (const BYTE *)"abc", 3);
            mf(&ctx);
            CHECK(memcmp(ctx.digest, exp_md4, 16) == 0, "MD4(\"abc\") matches RFC 1320");
        }
    }
}

static void test_eventlog(void)
{
    HANDLE h = OpenEventLogW(NULL, L"Application");
    CHECK(h != NULL, "OpenEventLogW");
    if (!h) return;

    HANDLE evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(evt != NULL, "CreateEventW");
    CHECK(NotifyChangeEventLog(h, evt), "NotifyChangeEventLog");
    CHECK(WaitForSingleObject(evt, 0) == WAIT_TIMEOUT, "event initially unsignaled");

    const WCHAR *msg = L"Topic442Event";
    CHECK(ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 442, NULL, 1, 0, &msg, NULL), "ReportEventW");
    CHECK(WaitForSingleObject(evt, 0) == WAIT_OBJECT_0, "NotifyChangeEventLog signaled on ReportEventW");
    CloseHandle(evt);

    DWORD info = 99, needed = 0;
    CHECK(!GetEventLogInformation(h, 99, &info, sizeof(info), &needed) && GetLastError() == ERROR_INVALID_LEVEL,
          "GetEventLogInformation invalid level");
    CHECK(!GetEventLogInformation(h, EVENTLOG_FULL_INFO, &info, 2, &needed) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && needed == sizeof(DWORD),
          "GetEventLogInformation insufficient buffer");
    CHECK(GetEventLogInformation(h, EVENTLOG_FULL_INFO, &info, sizeof(info), &needed) && info == 0,
          "GetEventLogInformation ok");

    WCHAR tmpdir[MAX_PATH], bpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(bpath, L"%sp3_sec_442_%lu.evt", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(bpath);
    CHECK(BackupEventLogW(h, bpath), "BackupEventLogW");
    CHECK(!BackupEventLogW(h, bpath) && GetLastError() == ERROR_ALREADY_EXISTS, "BackupEventLogW existing fails");

    HANDLE bh = OpenBackupEventLogW(NULL, bpath);
    CHECK(bh != NULL, "OpenBackupEventLogW");
    if (bh) {
        DWORD cnt = 0;
        CHECK(GetNumberOfEventLogRecords(bh, &cnt) && cnt >= 1, "backup log has records");
        CloseEventLog(bh);
    }
    DeleteFileW(bpath);
    CloseEventLog(h);
}

static volatile int g_svc_notified = 0;
static VOID CALLBACK svc_notify_cb(PVOID pParam)
{
    SERVICE_NOTIFYW *sn = (SERVICE_NOTIFYW *)pParam;
    if (sn && sn->dwNotificationStatus == ERROR_SUCCESS &&
        (sn->dwNotificationTriggered & SERVICE_NOTIFY_RUNNING))
        g_svc_notified = 1;
}

static void test_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;

    BYTE qbuf[512];
    DWORD need = 0;
    QUERY_SERVICE_LOCK_STATUSW *ql = (QUERY_SERVICE_LOCK_STATUSW *)qbuf;
    CHECK(QueryServiceLockStatusW(scm, ql, sizeof(qbuf), &need) && !ql->fIsLocked, "initially unlocked");

    SC_LOCK lk = LockServiceDatabase(scm);
    CHECK(lk != NULL, "LockServiceDatabase");
    CHECK(LockServiceDatabase(scm) == NULL && GetLastError() == ERROR_SERVICE_DATABASE_LOCKED, "double lock fails");
    CHECK(QueryServiceLockStatusW(scm, ql, sizeof(qbuf), &need) && ql->fIsLocked && ql->lpLockOwner && ql->lpLockOwner[0],
          "QueryServiceLockStatusW locked");
    CHECK(UnlockServiceDatabase(lk), "UnlockServiceDatabase");
    CHECK(!UnlockServiceDatabase(lk) && GetLastError() == ERROR_INVALID_SERVICE_LOCK, "double unlock fails");

    SC_HANDLE svc = OpenServiceW(scm, L"RpcSs", SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS);
    CHECK(svc != NULL, "OpenServiceW RpcSs");
    if (svc) {
        DWORD dneed = 0, dcnt = 0;
        CHECK(EnumDependentServicesW(svc, SERVICE_STATE_ALL, NULL, 0, &dneed, &dcnt), "EnumDependentServicesW");
        CHECK(EnumDependentServicesA(svc, SERVICE_STATE_ALL, NULL, 0, &dneed, &dcnt), "EnumDependentServicesA");

        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof(sn));
        sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = svc_notify_cb;
        DWORD rc = NotifyServiceStatusChangeW(svc, SERVICE_NOTIFY_RUNNING, &sn);
        CHECK(rc == ERROR_SUCCESS, "NotifyServiceStatusChangeW");
        SleepEx(10, TRUE);
        CHECK(g_svc_notified == 1, "NotifyServiceStatusChangeW APC fired");
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

static void test_credman(void)
{
    CERT_CREDENTIAL_INFO cci;
    cci.cbSize = sizeof(cci);
    for (int i = 0; i < CERT_HASH_LENGTH; i++) cci.rgbHashOfCert[i] = (BYTE)(0xA0 + i);
    LPWSTR mw = NULL;
    CHECK(CredMarshalCredentialW(CertCredential, &cci, &mw) && mw != NULL, "CredMarshalCredentialW cert");
    if (mw) {
        CHECK(CredIsMarshaledCredentialW(mw), "CredIsMarshaledCredentialW cert true");
        CHECK(!CredIsMarshaledCredentialW(L"PlainUser"), "CredIsMarshaledCredentialW plain false");
        CRED_MARSHAL_TYPE mt = 0;
        PVOID out = NULL;
        CHECK(CredUnmarshalCredentialW(mw, &mt, &out) && mt == CertCredential && out != NULL, "CredUnmarshalCredentialW cert");
        if (out) {
            CERT_CREDENTIAL_INFO *u = (CERT_CREDENTIAL_INFO *)out;
            CHECK(u->cbSize == sizeof(*u) && memcmp(u->rgbHashOfCert, cci.rgbHashOfCert, CERT_HASH_LENGTH) == 0,
                  "cert hash round-trip");
            CredFree(out);
        }
        CredFree(mw);
    }

    USERNAME_TARGET_CREDENTIAL_INFO uti;
    uti.UserName = (LPWSTR)L"Domain\\Alice442";
    LPSTR ma = NULL;
    CHECK(CredMarshalCredentialA(UsernameTargetCredential, &uti, &ma) && ma != NULL, "CredMarshalCredentialA user");
    if (ma) {
        CHECK(CredIsMarshaledCredentialA(ma), "CredIsMarshaledCredentialA user true");
        /* M3 regression: corrupt payload char -> CredIsMarshaledCredentialA must return FALSE */
        size_t mlen = strlen(ma);
        if (mlen > 10) {
            char saved = ma[mlen - 1];
            ma[mlen - 1] = '!';
            CHECK(!CredIsMarshaledCredentialA(ma), "CredIsMarshaledCredentialA rejects bad b64 payload");
            CRED_MARSHAL_TYPE mt_bad = (CRED_MARSHAL_TYPE)99;
            PVOID out_bad = NULL;
            CHECK(!CredUnmarshalCredentialA(ma, &mt_bad, &out_bad) && mt_bad == UsernameTargetCredential && out_bad == NULL,
                  "CredUnmarshalCredentialA reports parsed type and NULL out on decode failure");
            ma[mlen - 1] = saved;
        }
        CRED_MARSHAL_TYPE mt = 0;
        PVOID out = NULL;
        CHECK(CredUnmarshalCredentialA(ma, &mt, &out) && mt == UsernameTargetCredential && out != NULL, "CredUnmarshalCredentialA user");
        if (out) {
            USERNAME_TARGET_CREDENTIAL_INFO *u = (USERNAME_TARGET_CREDENTIAL_INFO *)out;
            CHECK(wcscmp(u->UserName, L"Domain\\Alice442") == 0, "username target round-trip");
            CredFree(out);
        }
        CredFree(ma);
    }

    /* CredReadDomainCredentialsW round-trip */
    CREDENTIALW cw;
    memset(&cw, 0, sizeof(cw));
    cw.Type = CRED_TYPE_DOMAIN_VISIBLE_PASSWORD;
    cw.TargetName = (LPWSTR)L"server442.test.local";
    cw.UserName = (LPWSTR)L"alice442";
    cw.CredentialBlob = (LPBYTE)L"secret442";
    cw.CredentialBlobSize = 18;
    cw.Persist = CRED_PERSIST_SESSION;
    if (CredWriteW(&cw, 0)) {
        CREDENTIAL_TARGET_INFORMATIONW ti;
        memset(&ti, 0, sizeof(ti));
        ti.TargetName = (LPWSTR)L"server442.test.local";
        DWORD cnt = 0;
        PCREDENTIALW *creds = NULL;
        CHECK(CredReadDomainCredentialsW(&ti, 0, &cnt, &creds) && cnt >= 1 && creds != NULL,
              "CredReadDomainCredentialsW found");
        if (creds) CredFree(creds);
        CredDeleteW(L"server442.test.local", CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, 0);
    }

    /* L1 regression: leading wildcard *.wild442.local matches app.wild442.local */
    cw.TargetName = (LPWSTR)L"*.wild442.local";
    if (CredWriteW(&cw, 0)) {
        CREDENTIAL_TARGET_INFORMATIONW ti;
        memset(&ti, 0, sizeof(ti));
        ti.TargetName = (LPWSTR)L"app.wild442.local";
        DWORD cnt = 0;
        PCREDENTIALW *creds = NULL;
        CHECK(CredReadDomainCredentialsW(&ti, 0, &cnt, &creds) && cnt >= 1 && creds != NULL,
              "CredReadDomainCredentialsW leading wildcard match");
        if (creds) CredFree(creds);
        CredDeleteW(L"*.wild442.local", CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, 0);
    }
}

static void test_acl_security_safer_efs_wct(void)
{
    CHECK(AreAllAccessesGranted(0x0F, 0x05) && !AreAllAccessesGranted(0x05, 0x0F), "AreAllAccessesGranted");
    CHECK(AreAnyAccessesGranted(0x05, 0x04) && !AreAnyAccessesGranted(0x05, 0x08), "AreAnyAccessesGranted");

    BYTE sid_buf[SECURITY_MAX_SID_SIZE];
    DWORD sid_sz = sizeof(sid_buf);
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz), "CreateWellKnownSid Everyone");

    BYTE acl_mem[512];
    PACL acl = (PACL)acl_mem;
    CHECK(InitializeAcl(acl, sizeof(acl_mem), ACL_REVISION), "InitializeAcl");
    void *free_ace = NULL;
    CHECK(FindFirstFreeAce(acl, &free_ace) && free_ace == (void *)(acl + 1), "FindFirstFreeAce empty");

    ACL_REVISION_INFORMATION ari = { ACL_REVISION_DS };
    CHECK(SetAclInformation(acl, &ari, sizeof(ari), AclRevisionInformation), "SetAclInformation");

    GUID g1 = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} };
    /* H6 regressions: reject rev != ACL_REVISION_DS, non-DS ACL, invalid flags */
    {
        BYTE acl2_mem[128];
        PACL acl2 = (PACL)acl2_mem;
        CHECK(InitializeAcl(acl2, sizeof(acl2_mem), ACL_REVISION), "InitializeAcl rev 2");
        CHECK(!AddAccessAllowedObjectAce(acl2, ACL_REVISION_DS, 0, GENERIC_READ, &g1, NULL, sid_buf) &&
              GetLastError() == ERROR_REVISION_MISMATCH, "AddAccessAllowedObjectAce rejects rev-2 ACL");
    }
    CHECK(!AddAccessAllowedObjectAce(acl, ACL_REVISION, 0, GENERIC_READ, &g1, NULL, sid_buf) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "AddAccessAllowedObjectAce rejects rev != 4");
    CHECK(!AddAccessAllowedObjectAce(acl, ACL_REVISION_DS, 0x80, GENERIC_READ, &g1, NULL, sid_buf) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "AddAccessAllowedObjectAce rejects invalid flags");
    CHECK(AddAccessAllowedObjectAce(acl, ACL_REVISION_DS, 0, GENERIC_READ, &g1, NULL, sid_buf), "AddAccessAllowedObjectAce");
    CHECK(AddAccessDeniedObjectAce(acl, ACL_REVISION_DS, 0, GENERIC_WRITE, NULL, &g1, sid_buf), "AddAccessDeniedObjectAce");

    BYTE sacl_mem[512];
    PACL sacl = (PACL)sacl_mem;
    CHECK(InitializeAcl(sacl, sizeof(sacl_mem), ACL_REVISION_DS), "InitializeAcl SACL");
    CHECK(AddAuditAccessObjectAce(sacl, ACL_REVISION_DS, 0, FILE_READ_DATA, &g1, NULL, sid_buf, TRUE, FALSE), "AddAuditAccessObjectAce");

    TRUSTEE_W tw;
    OBJECTS_AND_SID os;
    BuildTrusteeWithObjectsAndSidW(&tw, &os, &g1, NULL, sid_buf);
    CHECK(tw.TrusteeForm == TRUSTEE_IS_OBJECTS_AND_SID && (void *)os.pSid == (void *)sid_buf, "BuildTrusteeWithObjectsAndSidW");

    ACCESS_MASK asucc = 0, afail = 0;
    CHECK(GetAuditedPermissionsFromAclW(sacl, &tw, &asucc, &afail) == ERROR_SUCCESS &&
          (asucc & FILE_READ_DATA) && afail == 0, "GetAuditedPermissionsFromAclW");

    OBJECTS_AND_NAME_W onw;
    BuildTrusteeWithObjectsAndNameW(&tw, &onw, SE_FILE_OBJECT, (LPWSTR)L"Obj", NULL, (LPWSTR)L"Everyone");
    CHECK(tw.TrusteeForm == TRUSTEE_IS_OBJECTS_AND_NAME && (onw.ObjectsPresent & ACE_OBJECT_TYPE_PRESENT),
          "BuildTrusteeWithObjectsAndNameW");

    /* LookupPrivilegeDisplayNameW/A & LookupAccountSidLocalW/A */
    WCHAR pdisp[128] = {0};
    DWORD pdlen = 128, lang = 0;
    CHECK(LookupPrivilegeDisplayNameW(NULL, L"SeDebugPrivilege", pdisp, &pdlen, &lang) &&
          wcscmp(pdisp, L"Debug programs") == 0 && lang == 0x0409, "LookupPrivilegeDisplayNameW");
    char pdispa[128] = {0};
    pdlen = 128;
    CHECK(LookupPrivilegeDisplayNameA(NULL, "SeShutdownPrivilege", pdispa, &pdlen, &lang) &&
          strcmp(pdispa, "Shut down the system") == 0, "LookupPrivilegeDisplayNameA");
    /* M10 regression: reject remote server name */
    pdlen = 128;
    CHECK(!LookupPrivilegeDisplayNameW(L"\\\\NONEXISTENT_HOST_442", L"SeDebugPrivilege", pdisp, &pdlen, &lang) &&
          GetLastError() == RPC_S_SERVER_UNAVAILABLE, "LookupPrivilegeDisplayNameW rejects remote server");

    WCHAR aname[128] = {0}, adom[128] = {0};
    DWORD alen = 128, dlen = 128;
    SID_NAME_USE use = 0;
    typedef BOOL (WINAPI *pLASLW)(PSID, LPWSTR, LPDWORD, LPWSTR, LPDWORD, PSID_NAME_USE);
    pLASLW laslw = (pLASLW)GetProcAddress(GetModuleHandleA("advapi32.dll"), "LookupAccountSidLocalW");
    CHECK(laslw && laslw(sid_buf, aname, &alen, adom, &dlen, &use), "LookupAccountSidLocalW");

    /* EqualDomainSid */
    BYTE b1[SECURITY_MAX_SID_SIZE], b2[SECURITY_MAX_SID_SIZE];
    DWORD s1 = sizeof(b1), s2 = sizeof(b2);
    CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, b1, &s1);
    CreateWellKnownSid(WinBuiltinUsersSid, NULL, b2, &s2);
    BOOL eq = FALSE;
    CHECK(EqualDomainSid(b1, b2, &eq) && eq == TRUE, "EqualDomainSid BUILTIN match");
    CHECK(!EqualDomainSid(sid_buf, b1, &eq) && GetLastError() == ERROR_NON_DOMAIN_SID, "EqualDomainSid non-domain");

    /* IsTokenRestricted */
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &ptok), "OpenProcessToken");
    if (ptok) {
        CHECK(!IsTokenRestricted(ptok), "process token not restricted");
        CloseHandle(ptok);
    }

    /* ConvertToAutoInheritPrivateObjectSecurity & LookupSecurityDescriptorPartsW */
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&sd, sid_buf, FALSE);
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    PSECURITY_DESCRIPTOR auto_sd = NULL;
    CHECK(ConvertToAutoInheritPrivateObjectSecurity(NULL, &sd, &auto_sd, NULL, FALSE, &gm) && auto_sd != NULL,
          "ConvertToAutoInheritPrivateObjectSecurity");
    if (auto_sd) {
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(auto_sd, &ctrl, &rev) &&
              (ctrl & SE_DACL_AUTO_INHERITED) && !(ctrl & SE_SACL_AUTO_INHERITED),
              "SE_DACL_AUTO_INHERITED set and SE_SACL_AUTO_INHERITED absent when no SACL");
        PTRUSTEE_W pown = NULL;
        CHECK(LookupSecurityDescriptorPartsW(&pown, NULL, NULL, NULL, NULL, NULL, auto_sd) == ERROR_SUCCESS && pown != NULL,
              "LookupSecurityDescriptorPartsW");
        if (pown) LocalFree(pown);
        DestroyPrivateObjectSecurity(&auto_sd);
    }

    /* AccessCheckAndAuditAlarmW + Object*AuditAlarmW */
    DWORD granted = 0x5A5A;
    BOOL acc_st = 0x5A, gen_close = TRUE;
    /* no client token: refused (recorded on Windows 11 26100: sweep164, q1440.check.AccessCheckAndAuditAlarmW.no_impersonation.*) */
    SetLastError(0);
    CHECK(!AccessCheckAndAuditAlarmW(L"Sub442", NULL, NULL, NULL, &sd, FILE_GENERIC_READ, &gm, FALSE, &granted, &acc_st, &gen_close) &&
          GetLastError() == ERROR_NO_IMPERSONATION_TOKEN && granted == 0x5A5A && acc_st == 0x5A && !gen_close,
          "AccessCheckAndAuditAlarmW");
    gen_close = TRUE;
    CHECK(ObjectOpenAuditAlarmW(L"Sub442", NULL, NULL, NULL, &sd, NULL, 0, 0, NULL, FALSE, TRUE, &gen_close) && !gen_close,
          "ObjectOpenAuditAlarmW");
    CHECK(ObjectCloseAuditAlarmW(L"Sub442", NULL, FALSE), "ObjectCloseAuditAlarmW");
    CHECK(ObjectDeleteAuditAlarmW(L"Sub442", NULL, FALSE), "ObjectDeleteAuditAlarmW");
    CHECK(ObjectPrivilegeAuditAlarmW(L"Sub442", NULL, NULL, 0, NULL, TRUE), "ObjectPrivilegeAuditAlarmW");
    CHECK(PrivilegedServiceAuditAlarmW(L"Sub442", L"Svc", NULL, NULL, TRUE), "PrivilegedServiceAuditAlarmW");

    /* SAFER */
    typedef BOOL (WINAPI *pSaferCreateLevel)(DWORD, DWORD, DWORD, void **, void *);
    typedef BOOL (WINAPI *pSaferCloseLevel)(void *);
    typedef BOOL (WINAPI *pSaferComputeToken)(void *, HANDLE, HANDLE *, DWORD, void *);
    typedef BOOL (WINAPI *pSaferGetPolicy)(DWORD, DWORD, DWORD, void *, DWORD *, void *);
    typedef BOOL (WINAPI *pSaferiIsExec)(LPCWSTR, BOOLEAN);
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pSaferCreateLevel scl = (pSaferCreateLevel)GetProcAddress(adv, "SaferCreateLevel");
    pSaferCloseLevel sclose = (pSaferCloseLevel)GetProcAddress(adv, "SaferCloseLevel");
    pSaferComputeToken sct = (pSaferComputeToken)GetProcAddress(adv, "SaferComputeTokenFromLevel");
    pSaferGetPolicy sgp = (pSaferGetPolicy)GetProcAddress(adv, "SaferGetPolicyInformation");
    pSaferiIsExec sie = (pSaferiIsExec)GetProcAddress(adv, "SaferiIsExecutableFileType");
    CHECK(scl && sclose && sct && sgp && sie, "SAFER exports resolved");
    if (scl && sclose && sct && sgp && sie) {
        void *lvl = NULL;
        CHECK(scl(1, 0x40000, 1, &lvl, NULL) && lvl != NULL, "SaferCreateLevel");
        HANDLE tok = (HANDLE)(INT_PTR)-1;
        CHECK(sct(lvl, NULL, &tok, 1 /* SAFER_TOKEN_NULL_IF_EQUAL */, NULL) && tok == NULL, "SaferComputeTokenFromLevel null-if-equal");
        CHECK(sct(lvl, NULL, &tok, 0, NULL) && tok != NULL, "SaferComputeTokenFromLevel token");
        if (tok) CloseHandle(tok);
        CHECK(sclose(lvl), "SaferCloseLevel");
        CHECK(!sclose(lvl), "SaferCloseLevel double close fails");

        DWORD def_lvl = 0, req = 0;
        CHECK(sgp(1, 3 /* DefaultLevel */, sizeof(def_lvl), &def_lvl, &req, NULL) && def_lvl == 0x40000, "SaferGetPolicyInformation");
        CHECK(sie(L"C:\\test\\app.exe", FALSE) && !sie(L"C:\\test\\readme.txt", FALSE), "SaferiIsExecutableFileType");
    }

    /* WCT & AuditFree (M9, L4) */
    typedef void *(WINAPI *pOpenWct)(DWORD, void *);
    typedef void (WINAPI *pCloseWct)(void *);
    typedef BOOL (WINAPI *pGetWct)(void *, ULONG_PTR, DWORD, DWORD, DWORD *, void *, BOOL *);
    typedef BOOLEAN (WINAPI *pAuditQuery)(const GUID *, ULONG, void **);
    typedef void (WINAPI *pAuditFree)(void *);
    pOpenWct owct = (pOpenWct)GetProcAddress(adv, "OpenThreadWaitChainSession");
    pCloseWct cwct = (pCloseWct)GetProcAddress(adv, "CloseThreadWaitChainSession");
    pGetWct gwct = (pGetWct)GetProcAddress(adv, "GetThreadWaitChain");
    pAuditQuery aqsp = (pAuditQuery)GetProcAddress(adv, "AuditQuerySystemPolicy");
    pAuditFree afree = (pAuditFree)GetProcAddress(adv, "AuditFree");
    CHECK(owct && cwct && gwct && aqsp && afree, "WCT and Audit exports resolved");
    if (owct && cwct && gwct) {
        void *wct = owct(0, NULL);
        CHECK(wct != NULL, "OpenThreadWaitChainSession");
        BYTE node_buf[280 * 2];
        DWORD ncnt = 0;
        BOOL cyc = TRUE;
        CHECK(!gwct(wct, 0, 0, GetCurrentThreadId(), &ncnt, node_buf, &cyc) &&
              GetLastError() == ERROR_MORE_DATA && ncnt == 1,
              "GetThreadWaitChain zero count returns ERROR_MORE_DATA");
        ncnt = 2;
        CHECK(gwct(wct, 0, 0, GetCurrentThreadId(), &ncnt, node_buf, &cyc) && ncnt == 1 && cyc == FALSE,
              "GetThreadWaitChain current thread");
        cwct(wct);
    }
    if (aqsp && afree) {
        void *polbuf = NULL;
        CHECK(aqsp(&g1, 1, &polbuf) && polbuf != NULL, "AuditQuerySystemPolicy");
        if (polbuf) afree(polbuf);
    }

    /* H4 & M10 regressions: CommandLineFromMsiDescriptor & CreateProcessWithLogonW */
    typedef DWORD (WINAPI *pCmdMsi)(LPWSTR, LPWSTR, LPDWORD);
    pCmdMsi cmsi = (pCmdMsi)GetProcAddress(adv, "CommandLineFromMsiDescriptor");
    CHECK(cmsi != NULL, "CommandLineFromMsiDescriptor resolved");
    if (cmsi) {
        WCHAR mcmd[64] = {0};
        DWORD mcch = 64;
        DWORD mr = cmsi((LPWSTR)L"short-bad", mcmd, &mcch);
        CHECK(mr == ERROR_INVALID_PARAMETER, "CommandLineFromMsiDescriptor rejects malformed descriptor");
    }
    {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        CHECK(!CreateProcessWithLogonW(L"user", NULL, L"pw", 0xFF00, NULL, (LPWSTR)L"cmd", 0, NULL, NULL, &si, &pi) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "CreateProcessWithLogonW rejects invalid logon_flags");
    }

    /* EncryptedFileRaw round-trip & M7 direction/flag checks */
    WCHAR tmpdir[MAX_PATH], epath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(epath, L"%sp3_efs_442_%lu.dat", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(epath);
    CHECK(!EncryptFileW(epath) && GetLastError() == ERROR_FILE_NOT_FOUND, "EncryptFileW missing file");
    HANDLE ef = CreateFileW(epath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ef != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(ef, "HelloEFS442", 11, &wr, NULL);
        CloseHandle(ef);
        CHECK(!EncryptFileW(epath) && GetLastError() == ERROR_NOT_SUPPORTED, "EncryptFileW existing file");
        PVOID rawctx = NULL;
        CHECK(OpenEncryptedFileRawW(epath, 0x80, &rawctx) == ERROR_INVALID_PARAMETER,
              "OpenEncryptedFileRawW rejects unknown flags");
        CHECK(OpenEncryptedFileRawW(epath, 0, &rawctx) == ERROR_SUCCESS && rawctx != NULL, "OpenEncryptedFileRawW");
        if (rawctx) {
            CHECK(WriteEncryptedFileRaw((PFE_IMPORT_FUNC)(void *)test_sha_md4, NULL, rawctx) == ERROR_INVALID_PARAMETER,
                  "WriteEncryptedFileRaw rejects export context");
            CloseEncryptedFileRaw(rawctx);
        }
        DeleteFileW(epath);
    }
}

static void test_lsa(void)
{
    LSA_OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof(oa));
    LSA_HANDLE pol = NULL;
    CHECK(LsaOpenPolicy(NULL, &oa, POLICY_ALL_ACCESS, &pol) == 0 && pol != NULL, "LsaOpenPolicy");
    if (!pol) return;

    PVOID info = NULL;
    CHECK(LsaQueryInformationPolicy(pol, PolicyPrimaryDomainInformation, &info) == 0 && info != NULL, "PolicyPrimaryDomainInformation");
    if (info) LsaFreeMemory(info);
    info = NULL;
    CHECK(LsaQueryInformationPolicy(pol, PolicyAccountDomainInformation, &info) == 0 && info != NULL, "PolicyAccountDomainInformation");
    if (info) {
        POLICY_ACCOUNT_DOMAIN_INFO *adi = (POLICY_ACCOUNT_DOMAIN_INFO *)info;
        CHECK(adi->DomainSid != NULL && IsValidSid(adi->DomainSid), "AccountDomain SID valid");
        LsaFreeMemory(info);
    }

    /* LsaStorePrivateData / LsaRetrievePrivateData */
    LSA_UNICODE_STRING key, val;
    key.Buffer = (PWSTR)L"L$Topic442Secret";
    key.Length = (USHORT)(wcslen(key.Buffer) * 2);
    key.MaximumLength = key.Length + 2;
    val.Buffer = (PWSTR)L"TopSecret442";
    val.Length = (USHORT)(wcslen(val.Buffer) * 2);
    val.MaximumLength = val.Length + 2;
    CHECK(LsaStorePrivateData(pol, &key, &val) == 0, "LsaStorePrivateData");
    PLSA_UNICODE_STRING got = NULL;
    CHECK(LsaRetrievePrivateData(pol, &key, &got) == 0 && got != NULL &&
          got->Length == val.Length && memcmp(got->Buffer, val.Buffer, val.Length) == 0,
          "LsaRetrievePrivateData round-trip");
    if (got) LsaFreeMemory(got);
    CHECK(LsaStorePrivateData(pol, &key, NULL) == 0, "LsaStorePrivateData delete");
    got = NULL;
    CHECK(LsaRetrievePrivateData(pol, &key, &got) != 0, "LsaRetrievePrivateData after delete fails");

    /* LsaLookupNames2 / LsaLookupSids */
    LSA_UNICODE_STRING nm;
    nm.Buffer = (PWSTR)L"Everyone";
    nm.Length = 16;
    nm.MaximumLength = 18;
    PLSA_REFERENCED_DOMAIN_LIST rdl = NULL;
    PLSA_TRANSLATED_SID2 ts2 = NULL;
    CHECK(LsaLookupNames2(pol, 0, 1, &nm, &rdl, &ts2) == 0 && rdl != NULL && ts2 != NULL && ts2[0].Sid != NULL,
          "LsaLookupNames2 Everyone");
    if (ts2 && ts2[0].Sid) {
        PSID sarr[1] = { ts2[0].Sid };
        PLSA_REFERENCED_DOMAIN_LIST rdl2 = NULL;
        PLSA_TRANSLATED_NAME tnm = NULL;
        CHECK(LsaLookupSids(pol, 1, sarr, &rdl2, &tnm) == 0 && tnm != NULL && tnm[0].Name.Length > 0,
              "LsaLookupSids Everyone");
        if (rdl2) LsaFreeMemory(rdl2);
        if (tnm) LsaFreeMemory(tnm);
    }
    if (rdl) LsaFreeMemory(rdl);
    if (ts2) LsaFreeMemory(ts2);

    /* Trusted domain CRUD */
    BYTE tsid_buf[SECURITY_MAX_SID_SIZE];
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID tsid = NULL;
    AllocateAndInitializeSid(&nt_auth, 4, 21, 111, 222, 333, 0, 0, 0, 0, &tsid);
    TRUSTED_DOMAIN_INFORMATION_EX tdex;
    memset(&tdex, 0, sizeof(tdex));
    tdex.Name.Buffer = (PWSTR)L"trust442.local";
    tdex.Name.Length = 28; tdex.Name.MaximumLength = 30;
    tdex.FlatName.Buffer = (PWSTR)L"TRUST442";
    tdex.FlatName.Length = 16; tdex.FlatName.MaximumLength = 18;
    tdex.Sid = tsid;
    tdex.TrustDirection = 3;
    tdex.TrustType = 2;
    LSA_HANDLE tdh = NULL;
    CHECK(LsaCreateTrustedDomainEx(pol, &tdex, NULL, 0x000F007F, &tdh) == 0 && tdh != NULL, "LsaCreateTrustedDomainEx");
    if (tdh) LsaClose(tdh);
    LSA_ENUMERATION_HANDLE ectx = 0;
    PVOID ebuf = NULL;
    ULONG ecnt = 0;
    CHECK(LsaEnumerateTrustedDomainsEx(pol, &ectx, &ebuf, 65536, &ecnt) == 0 && ecnt >= 1 && ebuf != NULL,
          "LsaEnumerateTrustedDomainsEx");
    if (ebuf) LsaFreeMemory(ebuf);
    CHECK(LsaDeleteTrustedDomain(pol, tsid) == 0, "LsaDeleteTrustedDomain");
    FreeSid(tsid);

    /* H7 regression: LsaSetSecret rejects non-secret policy handle */
    typedef LONG (WINAPI *pLsaSetSecret)(LSA_HANDLE, PLSA_UNICODE_STRING, PLSA_UNICODE_STRING);
    pLsaSetSecret lss = (pLsaSetSecret)GetProcAddress(GetModuleHandleA("advapi32.dll"), "LsaSetSecret");
    CHECK(lss && lss(pol, &val, NULL) == (LONG)0xC0000008, "LsaSetSecret rejects policy handle");

    LsaClose(pol);
}

static int WINAPI dummy_oid_fn(void) { return 442; }

static BOOL WINAPI enum_oid_cb(PCCRYPT_OID_INFO pInfo, void *pvArg)
{
    int *found = (int *)pvArg;
    if (pInfo && pInfo->pszOID && strcmp(pInfo->pszOID, "1.2.840.113549.1.1.11") == 0) *found = 1;
    return TRUE;
}

static BOOL WINAPI enum_phys_cb_t(const void *pvSys, DWORD dwFlags, LPCWSTR pwszStore,
                                  PCERT_PHYSICAL_STORE_INFO pInfo, void *pvReserved, void *pvArg)
{
    (void)pvSys; (void)dwFlags; (void)pInfo; (void)pvReserved;
    int *saw_def = (int *)pvArg;
    if (pwszStore && _wcsicmp(pwszStore, L".Default") == 0) *saw_def = 1;
    return TRUE;
}

static void test_crypt32(void)
{
    /* OID Function Set + real CryptFreeOIDFunctionAddress lifecycle */
    HCRYPTOIDFUNCSET fset = CryptInitOIDFunctionSet("TestSet442", 0);
    CHECK(fset != NULL, "CryptInitOIDFunctionSet");
    CRYPT_OID_FUNC_ENTRY ent = { "1.2.3.442", (void *)dummy_oid_fn };
    CHECK(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "TestSet442", 1, &ent, 0),
          "CryptInstallOIDFunctionAddress");
    void *fn = NULL;
    HCRYPTOIDFUNCADDR haddr = NULL;
    /* C1 regression: NULL phFuncAddr must fail with E_INVALIDARG */
    CHECK(!CryptGetOIDFunctionAddress(fset, X509_ASN_ENCODING, "1.2.3.442", 0, &fn, NULL) &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptGetOIDFunctionAddress rejects NULL hfunc");
    CHECK(CryptGetOIDFunctionAddress(fset, X509_ASN_ENCODING, "1.2.3.442", 0, &fn, &haddr) &&
          fn == (void *)dummy_oid_fn && haddr != NULL && haddr != (HCRYPTOIDFUNCADDR)fset,
          "CryptGetOIDFunctionAddress returns distinct handle");
    CHECK(CryptFreeOIDFunctionAddress(haddr, 0), "CryptFreeOIDFunctionAddress");
    /* H3 regression: double-free must fail with E_INVALIDARG */
    CHECK(!CryptFreeOIDFunctionAddress(haddr, 0) && GetLastError() == (DWORD)E_INVALIDARG,
          "CryptFreeOIDFunctionAddress rejects double free");
    CHECK(CryptFreeOIDFunctionAddress(NULL, 0), "CryptFreeOIDFunctionAddress NULL");

    /* OID function registry values */
    CHECK(CryptRegisterOIDFunction(X509_ASN_ENCODING, "TestSet442", "1.2.3.442", L"test442.dll", "Fn442"),
          "CryptRegisterOIDFunction");
    DWORD vval = 0x12345678, vtype = 0, vout = 0, vcb = sizeof(vout);
    CHECK(CryptSetOIDFunctionValue(X509_ASN_ENCODING, "TestSet442", "1.2.3.442", L"Val442", REG_DWORD,
                                   (const BYTE *)&vval, sizeof(vval)), "CryptSetOIDFunctionValue");
    CHECK(CryptGetOIDFunctionValue(X509_ASN_ENCODING, "TestSet442", "1.2.3.442", L"Val442", &vtype,
                                   (BYTE *)&vout, &vcb) && vtype == REG_DWORD && vout == vval,
          "CryptGetOIDFunctionValue round-trip");
    CHECK(CryptUnregisterOIDFunction(X509_ASN_ENCODING, "TestSet442", "1.2.3.442"), "CryptUnregisterOIDFunction");

    /* Default OID function registration + DLL list */
    CHECK(CryptRegisterDefaultOIDFunction(X509_ASN_ENCODING, "TestDef442", 0, L"nonexistent442.dll"),
          "CryptRegisterDefaultOIDFunction");
    HCRYPTOIDFUNCSET dset = CryptInitOIDFunctionSet("TestDef442", 0);
    WCHAR dlls[256] = {0};
    DWORD dlen = 256;
    CHECK(CryptGetDefaultOIDDllList(dset, X509_ASN_ENCODING, dlls, &dlen) &&
          wcscmp(dlls, L"nonexistent442.dll") == 0, "CryptGetDefaultOIDDllList sees registered DLL");
    CHECK(CryptUnregisterDefaultOIDFunction(X509_ASN_ENCODING, "TestDef442", L"nonexistent442.dll"),
          "CryptUnregisterDefaultOIDFunction");

    /* CryptRegisterOIDInfo / CryptFindOIDInfo / CryptEnumOIDInfo / CryptUnregisterOIDInfo */
    int found_sha256rsa = 0;
    CHECK(CryptEnumOIDInfo(CRYPT_SIGN_ALG_OID_GROUP_ID, 0, &found_sha256rsa, enum_oid_cb) && found_sha256rsa,
          "CryptEnumOIDInfo");
    CRYPT_OID_INFO custom_oid;
    memset(&custom_oid, 0, sizeof(custom_oid));
    custom_oid.cbSize = sizeof(custom_oid);
    custom_oid.pszOID = "1.3.6.1.4.1.99999.442";
    custom_oid.pwszName = L"Custom442OID";
    custom_oid.dwGroupId = CRYPT_HASH_ALG_OID_GROUP_ID;
    custom_oid.Algid = CALG_SHA_256;
    CHECK(CryptRegisterOIDInfo(&custom_oid, 0), "CryptRegisterOIDInfo");
    PCCRYPT_OID_INFO oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"1.3.6.1.4.1.99999.442", CRYPT_HASH_ALG_OID_GROUP_ID);
    CHECK(oi == NULL, "CryptFindOIDInfo does not read newly registered OID without reload (Windows parity)");
    CHECK(CryptUnregisterOIDInfo(&custom_oid), "CryptUnregisterOIDInfo");
    CHECK(CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"1.3.6.1.4.1.99999.442", CRYPT_HASH_ALG_OID_GROUP_ID) == NULL,
          "CryptFindOIDInfo gone after unregister");

    /* CryptFindLocalizedName */
    LPCWSTR ln = CryptFindLocalizedName(L"ROOT");
    CHECK(ln != NULL && wcslen(ln) > 0, "CryptFindLocalizedName ROOT");
    CHECK(CryptFindLocalizedName(L"NoSuchStore442") == NULL, "CryptFindLocalizedName unknown NULL");

    /* System & Physical store registration + enumeration (M4) */
    CHECK(CertRegisterSystemStore(L"TestSys442", CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL), "CertRegisterSystemStore");
    {
        CERT_PHYSICAL_STORE_INFO psi;
        memset(&psi, 0, sizeof(psi));
        psi.cbSize = sizeof(psi);
        psi.pszOpenStoreProvider = (LPSTR)"SystemRegistry";
        psi.dwOpenEncodingType = X509_ASN_ENCODING;
        psi.dwOpenFlags = 0;
        psi.OpenParameters.pbData = (BYTE *)L"Param442";
        psi.OpenParameters.cbData = 18;
        psi.dwPriority = 1;
        CHECK(CertRegisterPhysicalStore(L"TestSys442", CERT_SYSTEM_STORE_CURRENT_USER, L"Phys442", &psi, NULL),
              "CertRegisterPhysicalStore");
        CHECK(CertUnregisterPhysicalStore(L"TestSys442", CERT_SYSTEM_STORE_CURRENT_USER, L"Phys442"),
              "CertUnregisterPhysicalStore");
    }
    int saw_def = 0;
    CHECK(CertEnumPhysicalStore(L"TestSys442", CERT_SYSTEM_STORE_CURRENT_USER, &saw_def, enum_phys_cb_t) && saw_def,
          "CertEnumPhysicalStore");
    CHECK(CertUnregisterSystemStore(L"TestSys442", CERT_SYSTEM_STORE_CURRENT_USER), "CertUnregisterSystemStore");

    /* H2 regression: CryptSetKeyIdentifierProperty with CERT_KEY_PROV_INFO_PROP_ID */
    {
        BYTE kid_bytes[16] = { 0x44, 0x22, 0x11, 0x33, 1,2,3,4,5,6,7,8,9,10,11,12 };
        CRYPT_HASH_BLOB kid = { sizeof(kid_bytes), kid_bytes };
        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof(kpi));
        kpi.pwszContainerName = (LPWSTR)L"Cont442";
        kpi.pwszProvName = (LPWSTR)L"Prov442";
        kpi.dwProvType = PROV_RSA_AES;
        kpi.dwKeySpec = AT_KEYEXCHANGE;
        CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, &kpi),
              "CryptSetKeyIdentifierProperty KEY_PROV_INFO");
        HKEY hk = NULL;
        const WCHAR *kpath = L"Software\\Microsoft\\SystemCertificates\\Keys\\442211330102030405060708090A0B0C";
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, kpath, 0, KEY_READ, &hk) == ERROR_SUCCESS && hk != NULL,
              "CryptSetKeyIdentifierProperty created registry key");
        if (hk) {
            BYTE rbuf[512];
            DWORD rtype = 0, rcb = sizeof(rbuf);
            CHECK(RegQueryValueExW(hk, L"Prop_2", NULL, &rtype, rbuf, &rcb) == ERROR_SUCCESS &&
                  rtype == REG_BINARY && rcb > sizeof(DWORD) * 4,
                  "CryptSetKeyIdentifierProperty persisted serialized KEY_PROV_INFO");
            RegCloseKey(hk);
        }
        CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, NULL),
              "CryptSetKeyIdentifierProperty delete");
        /* R2-1 regression: CERT_ACCESS_STATE_PROP_ID (14, DWORD), CERT_DATE_STAMP_PROP_ID (27, FILETIME),
           and CERT_SUBJECT_NAME_MD5_HASH_PROP_ID (29, CRYPT_DATA_BLOB) */
        DWORD acc_state = 0x12345678;
        FILETIME ft_stamp = { 0x11112222, 0x33334444 };
        BYTE md5_hash[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        CRYPT_DATA_BLOB md5_blob = { sizeof(md5_hash), md5_hash };
        CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_ACCESS_STATE_PROP_ID, 0, NULL, NULL, &acc_state),
              "CryptSetKeyIdentifierProperty ACCESS_STATE (14)");
        CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_DATE_STAMP_PROP_ID, 0, NULL, NULL, &ft_stamp),
              "CryptSetKeyIdentifierProperty DATE_STAMP (27)");
        CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_SUBJECT_NAME_MD5_HASH_PROP_ID, 0, NULL, NULL, &md5_blob),
              "CryptSetKeyIdentifierProperty SUBJECT_NAME_MD5_HASH (29 BLOB)");
        hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kpath, 0, KEY_READ, &hk) == ERROR_SUCCESS && hk != NULL) {
            DWORD rtype = 0, rcb = 0;
            CHECK(RegQueryValueExW(hk, L"Prop_2", NULL, &rtype, NULL, &rcb) != ERROR_SUCCESS,
                  "CryptSetKeyIdentifierProperty deleted value");
            DWORD got_acc = 0; rcb = sizeof(got_acc);
            CHECK(RegQueryValueExW(hk, L"Prop_14", NULL, &rtype, (BYTE *)&got_acc, &rcb) == ERROR_SUCCESS &&
                  rcb == sizeof(DWORD) && got_acc == acc_state, "Prop_14 DWORD persisted");
            FILETIME got_ft = {0, 0}; rcb = sizeof(got_ft);
            CHECK(RegQueryValueExW(hk, L"Prop_27", NULL, &rtype, (BYTE *)&got_ft, &rcb) == ERROR_SUCCESS &&
                  rcb == sizeof(FILETIME) && got_ft.dwLowDateTime == ft_stamp.dwLowDateTime &&
                  got_ft.dwHighDateTime == ft_stamp.dwHighDateTime, "Prop_27 FILETIME persisted");
            BYTE got_md5[32] = {0}; rcb = sizeof(got_md5);
            CHECK(RegQueryValueExW(hk, L"Prop_29", NULL, &rtype, got_md5, &rcb) == ERROR_SUCCESS &&
                  rcb == sizeof(md5_hash) && memcmp(got_md5, md5_hash, sizeof(md5_hash)) == 0,
                  "Prop_29 BLOB persisted intact");
            RegCloseKey(hk);
        }
        CryptSetKeyIdentifierProperty(&kid, CERT_ACCESS_STATE_PROP_ID, 0, NULL, NULL, NULL);
        CryptSetKeyIdentifierProperty(&kid, CERT_DATE_STAMP_PROP_ID, 0, NULL, NULL, NULL);
        CryptSetKeyIdentifierProperty(&kid, CERT_SUBJECT_NAME_MD5_HASH_PROP_ID, 0, NULL, NULL, NULL);
    }

    /* M2 regression: CertVerifyCTLUsage with NULL pVerifyPara does not crash */
    {
        CTL_USAGE usage = { 0, NULL };
        CTL_VERIFY_USAGE_STATUS st;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        CHECK(!CertVerifyCTLUsage(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, NULL, &usage, 0, NULL, &st),
              "CertVerifyCTLUsage with NULL para fails cleanly");
    }

    /* I_Crypt TLS & LRU & DefaultCryptProv */
    HMODULE c32 = GetModuleHandleA("crypt32.dll");
    typedef DWORD (WINAPI *pAllocTls)(void);
    typedef BOOL (WINAPI *pSetTls)(DWORD, void *);
    typedef void *(WINAPI *pGetTls)(DWORD);
    typedef void *(WINAPI *pDetachTls)(DWORD);
    typedef BOOL (WINAPI *pFreeTls)(DWORD, DWORD);
    pAllocTls atls = (pAllocTls)GetProcAddress(c32, "I_CryptAllocTls");
    pSetTls stls = (pSetTls)GetProcAddress(c32, "I_CryptSetTls");
    pGetTls gtls = (pGetTls)GetProcAddress(c32, "I_CryptGetTls");
    pDetachTls dtls = (pDetachTls)GetProcAddress(c32, "I_CryptDetachTls");
    pFreeTls ftls = (pFreeTls)GetProcAddress(c32, "I_CryptFreeTls");
    CHECK(atls && stls && gtls && dtls && ftls, "I_Crypt*Tls resolved");
    if (atls && stls && gtls && dtls && ftls) {
        DWORD idx = atls();
        CHECK(idx != TLS_OUT_OF_INDEXES, "I_CryptAllocTls");
        CHECK(stls(idx, (void *)(INT_PTR)0x442), "I_CryptSetTls");
        CHECK(gtls(idx) == (void *)(INT_PTR)0x442, "I_CryptGetTls");
        CHECK(dtls(idx) == (void *)(INT_PTR)0x442 && gtls(idx) == NULL, "I_CryptDetachTls");
        CHECK(ftls(idx, 0), "I_CryptFreeTls");
    }

    typedef BOOL (WINAPI *pCreateLru)(void *, void **);
    typedef BOOL (WINAPI *pCreateEntry)(void *, const CRYPT_DATA_BLOB *, void *, void **);
    typedef BOOL (WINAPI *pInsertEntry)(void *, void *);
    typedef void (WINAPI *pReleaseEntry)(void *);
    typedef void *(WINAPI *pFindData)(void *, const CRYPT_DATA_BLOB *, void **);
    typedef DWORD (WINAPI *pFlushLru)(void *, DWORD, void *);
    typedef void *(WINAPI *pFreeLru)(void *, DWORD, void *);
    pCreateLru clru = (pCreateLru)GetProcAddress(c32, "I_CryptCreateLruCache");
    pCreateEntry cent = (pCreateEntry)GetProcAddress(c32, "I_CryptCreateLruEntry");
    pInsertEntry ient = (pInsertEntry)GetProcAddress(c32, "I_CryptInsertLruEntry");
    pReleaseEntry rent = (pReleaseEntry)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    pFindData fdat = (pFindData)GetProcAddress(c32, "I_CryptFindLruEntryData");
    pFlushLru flru = (pFlushLru)GetProcAddress(c32, "I_CryptFlushLruCache");
    pFreeLru frlru = (pFreeLru)GetProcAddress(c32, "I_CryptFreeLruCache");
    CHECK(clru && cent && ient && rent && fdat && flru && frlru, "I_Crypt*Lru resolved");
    if (clru && cent && ient && rent && fdat && flru && frlru) {
        DWORD cfg[8] = {0};
        void *cache = NULL;
        CHECK(clru(cfg, &cache) && cache != NULL, "I_CryptCreateLruCache");
        CRYPT_DATA_BLOB k = { 4, (BYTE *)"k442" };
        void *created_ent = NULL;
        CHECK(cent(cache, &k, (void *)(ULONG_PTR)0x4420, &created_ent) && created_ent != NULL, "I_CryptCreateLruEntry");
        CHECK(ient(created_ent, NULL), "I_CryptInsertLruEntry");
        rent(created_ent);
        void *ent_ptr = NULL;
        CHECK(fdat(cache, &k, &ent_ptr) == (void *)(ULONG_PTR)0x4420 && ent_ptr != NULL,
              "I_CryptFindLruEntryData");
        rent(ent_ptr);
        flru(cache, 0, NULL);
        CHECK(fdat(cache, &k, NULL) == NULL, "I_CryptFlushLruCache cleared");
        frlru(cache, 0, NULL);
    }

    typedef HCRYPTPROV (WINAPI *pGetDefProv)(ALG_ID);
    pGetDefProv gdp = (pGetDefProv)GetProcAddress(c32, "I_CryptGetDefaultCryptProv");
    CHECK(gdp != NULL, "I_CryptGetDefaultCryptProv resolved");
    if (gdp) {
        HCRYPTPROV hp = gdp(0);
        CHECK(hp != 0, "I_CryptGetDefaultCryptProv returns valid provider");
        if (hp) CryptReleaseContext(hp, 0);
    }
}

int main(void)
{
    test_sha_md4();
    test_eventlog();
    test_services();
    test_credman();
    test_acl_security_safer_efs_wct();
    test_lsa();
    test_crypt32();

    if (fails) {
        printf("P3_SEC_442 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("P3_SEC_442 OK\n");
    return 0;
}
