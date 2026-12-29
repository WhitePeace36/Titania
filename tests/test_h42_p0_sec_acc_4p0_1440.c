/*
 * test_h42_p0_sec_acc_4p0_1440.c — Security/Sandbox/Crypto regression tests:
 *   1. H41-SCB-01: CreateRestrictedToken source-handle access inheritance, flags validation, RO *out.
 *   2. H42-SEC-05: NtCreateLowBoxToken / CreateAppContainerToken AppContainer package/capability forgery prevention.
 *   3. H42-SEC-04: LogonUserW/A NT AUTHORITY\{System,LocalService,NetworkService} privilege gate.
 *   4. H43-SNI-02: LsaOpenPolicy / LsaAddAccountRights / LsaRemoveAccountRights admin/IL/sandbox gate & RO *out.
 *   5. H43-SNI-11: NtDuplicateToken / NtCreateToken RO *out fault handling without handle leak.
 *   6. H42-SEC-06: SeImpersonatePrivilege / SecurityIdentification downgrade on cross-IL/cross-account/sandbox impersonation.
 *   7. H42-SEC-11 + H42-SEC-07: CertGetCertificateChain empty/malformed CA KeyUsage, Subject CN dNSName NC, unsupported NC fail-closed.
 *   8. H42-SEC-10: CryptProtectData / CryptUnprotectData chunked guest snapshots & post-GCM-auth desc TOCTOU immunity.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <ntsecapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    PSID AppContainerSid;
    PSID_AND_ATTRIBUTES Capabilities;
    DWORD CapabilityCount;
    DWORD Reserved;
} TEST_SEC_CAPS;

typedef NTSTATUS (WINAPI *pNtCreateLowBoxToken)(HANDLE *, HANDLE, ACCESS_MASK, void *, const void *, ULONG, const void *, ULONG, const HANDLE *);
typedef NTSTATUS (WINAPI *pNtDuplicateToken)(HANDLE, ACCESS_MASK, void *, BOOLEAN, TOKEN_TYPE, HANDLE *);
typedef NTSTATUS (WINAPI *pNtCreateToken)(HANDLE *, ACCESS_MASK, void *, TOKEN_TYPE, void *, void *, void *, void *, void *, void *, void *, void *, void *);
typedef BOOL (WINAPI *pCreateAppContainerToken)(HANDLE, TEST_SEC_CAPS *, HANDLE *);

static DWORD query_tok_dword(HANDLE tok, TOKEN_INFORMATION_CLASS cls)
{
    DWORD val = 0xdeadbeef, len = 0;
    if (!GetTokenInformation(tok, cls, &val, sizeof val, &len)) return 0xdeadbeef;
    return val;
}

static HANDLE make_low_il_imp(HANDLE proc)
{
    HANDLE dup = NULL;
    if (!DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup))
        return NULL;
    SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID low_sid = NULL;
    if (!AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low_sid)) {
        CloseHandle(dup);
        return NULL;
    }
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = low_sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(dup, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(low_sid));
    FreeSid(low_sid);
    if (!ok) { CloseHandle(dup); return NULL; }
    return dup;
}

/* Child mode for H42-SEC-06: runs with a Low-IL DISABLE_MAX_PRIVILEGE primary token, creates a named pipe,
 * signals parent, accepts High-IL parent client, calls ImpersonateNamedPipeClient, verifies downgrade to
 * SecurityIdentification (1), and verifies same-IL same-user impersonation preserves SecurityImpersonation (2). */
static int run_imp_child(const char *pipe_name, const char *ev_name)
{
    HANDLE srv = CreateNamedPipeA(pipe_name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 256, 256, 5000, NULL);
    if (srv == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "child: CreateNamedPipe failed gle=%lu\n", (unsigned long)GetLastError());
        return 11;
    }
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (!ev) {
        fprintf(stderr, "child: OpenEvent failed gle=%lu\n", (unsigned long)GetLastError());
        CloseHandle(srv);
        return 12;
    }
    SetEvent(ev);
    CloseHandle(ev);

    if (!ConnectNamedPipe(srv, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        fprintf(stderr, "child: ConnectNamedPipe failed gle=%lu\n", (unsigned long)GetLastError());
        CloseHandle(srv);
        return 13;
    }
    BYTE b = 0;
    DWORD rd = 0;
    if (!ReadFile(srv, &b, 1, &rd, NULL) || rd != 1) {
        fprintf(stderr, "child: ReadFile failed gle=%lu\n", (unsigned long)GetLastError());
        CloseHandle(srv);
        return 14;
    }
    if (!ImpersonateNamedPipeClient(srv)) {
        fprintf(stderr, "child: ImpersonateNamedPipeClient failed gle=%lu\n", (unsigned long)GetLastError());
        CloseHandle(srv);
        return 15;
    }
    HANDLE tt = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
        fprintf(stderr, "child: OpenThreadToken failed gle=%lu\n", (unsigned long)GetLastError());
        RevertToSelf();
        CloseHandle(srv);
        return 16;
    }
    DWORD lvl = query_tok_dword(tt, TokenImpersonationLevel);
    CloseHandle(tt);
    RevertToSelf();
    CloseHandle(srv);
    if (lvl != SecurityIdentification) {
        fprintf(stderr, "child: pipe impersonation level=%lu expected SecurityIdentification(1)\n", (unsigned long)lvl);
        return 17;
    }

    /* Same-user same-IL impersonation must still preserve SecurityImpersonation (PCP-6) */
    HANDLE self_tok = NULL, self_imp = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &self_tok)) return 18;
    if (!DuplicateTokenEx(self_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &self_imp)) {
        CloseHandle(self_tok);
        return 19;
    }
    BOOL sok = SetThreadToken(NULL, self_imp);
    DWORD self_lvl = 0xdeadbeef;
    if (sok) {
        HANDLE tt2 = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt2)) {
            self_lvl = query_tok_dword(tt2, TokenImpersonationLevel);
            CloseHandle(tt2);
        }
        RevertToSelf();
    }
    CloseHandle(self_imp);
    CloseHandle(self_tok);
    if (!sok || self_lvl != SecurityImpersonation) {
        fprintf(stderr, "child: same-IL impersonation ok=%d lvl=%lu expected 2\n", sok, (unsigned long)self_lvl);
        return 20;
    }
    return 0;
}

static void test_h41_scb_01_restricted_token(void)
{
    HANDLE dup_only = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &dup_only) && dup_only,
          "OpenProcessToken(TOKEN_DUPLICATE) gle=%lu", (unsigned long)GetLastError());
    if (!dup_only) return;

    /* Must NOT escalate TOKEN_DUPLICATE-only handle to TOKEN_ALL_ACCESS */
    HANDLE rt = NULL;
    CHECK(CreateRestrictedToken(dup_only, 0, 0, NULL, 0, NULL, 0, NULL, &rt) && rt,
          "CreateRestrictedToken(dup_only) gle=%lu", (unsigned long)GetLastError());
    if (rt) {
        DWORD val = 0, len = 0;
        SetLastError(0);
        BOOL qok = GetTokenInformation(rt, TokenType, &val, sizeof val, &len);
        CHECK(!qok && GetLastError() == ERROR_ACCESS_DENIED,
              "restricted token from dup_only must deny TOKEN_QUERY (ok=%d gle=%lu)", qok, (unsigned long)GetLastError());
        /* Must still keep TOKEN_DUPLICATE */
        HANDLE rt2 = NULL;
        CHECK(CreateRestrictedToken(rt, 0, 0, NULL, 0, NULL, 0, NULL, &rt2) && rt2,
              "restricted token keeps TOKEN_DUPLICATE gle=%lu", (unsigned long)GetLastError());
        if (rt2) CloseHandle(rt2);
        CloseHandle(rt);
    }

    /* Invalid flags rejected */
    HANDLE bad = NULL;
    SetLastError(0);
    CHECK(!CreateRestrictedToken(dup_only, 0x10u, 0, NULL, 0, NULL, 0, NULL, &bad) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateRestrictedToken(flags=0x10) gle=%lu", (unsigned long)GetLastError());

    /* Read-only *out returns ERROR_NOACCESS without crashing */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        SetLastError(0);
        CHECK(!CreateRestrictedToken(dup_only, 0, 0, NULL, 0, NULL, 0, NULL, (HANDLE *)ro) &&
              GetLastError() == ERROR_NOACCESS,
              "CreateRestrictedToken(RO out) gle=%lu", (unsigned long)GetLastError());
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    CloseHandle(dup_only);
}

static void test_h42_sec_05_lowbox(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pNtCreateLowBoxToken fnLowBox = nt ? (pNtCreateLowBoxToken)(void *)GetProcAddress(nt, "NtCreateLowBoxToken") : NULL;
    pCreateAppContainerToken fnCreateAC = kb ? (pCreateAppContainerToken)(void *)GetProcAddress(kb, "CreateAppContainerToken") : NULL;
    CHECK(fnLowBox != NULL && fnCreateAC != NULL, "resolve NtCreateLowBoxToken & CreateAppContainerToken");
    if (!fnLowBox || !fnCreateAC) return;

    PSID pkg1 = NULL, pkg2 = NULL, pkg_child = NULL, cap1 = NULL, cap2 = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1440-1-2-3-4-5-6", &pkg1), "pkg1");
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-9999-1-2-3-4-5-6", &pkg2), "pkg2");
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1440-1-2-3-4-5-6-10-11-12-13", &pkg_child), "pkg_child");
    CHECK(ConvertStringSidToSidW(L"S-1-15-3-1", &cap1), "cap1");
    CHECK(ConvertStringSidToSidW(L"S-1-15-3-2", &cap2), "cap2");

    HANDLE proc = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc) && proc, "OpenProcessToken");
    if (!proc) return;

    SID_AND_ATTRIBUTES sa1 = { cap1, SE_GROUP_ENABLED };
    SID_AND_ATTRIBUTES sa2 = { cap2, SE_GROUP_ENABLED };
    HANDLE ac1 = NULL;
    NTSTATUS st = fnLowBox(&ac1, proc, TOKEN_ALL_ACCESS, NULL, pkg1, 1, &sa1, 0, NULL);
    CHECK(st == 0 && ac1 != NULL, "root ac1 st=%#lx", (unsigned long)st);

    if (ac1) {
        /* Forging another root AppContainer package SID from ac1 -> STATUS_ACCESS_DENIED */
        HANDLE forged = NULL;
        st = fnLowBox(&forged, ac1, TOKEN_ALL_ACCESS, NULL, pkg2, 1, &sa1, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000022 && forged == NULL, "forge other pkg st=%#lx", (unsigned long)st);
        if (forged) CloseHandle(forged);

        /* Forging via CreateAppContainerToken(ac1, pkg2) -> ERROR_ACCESS_DENIED */
        TEST_SEC_CAPS sc_forge = { pkg2, &sa1, 1, 0 };
        SetLastError(0);
        BOOL cok = fnCreateAC(ac1, &sc_forge, &forged);
        CHECK(!cok && GetLastError() == ERROR_ACCESS_DENIED && forged == NULL,
              "CreateAppContainerToken forge ok=%d gle=%lu", cok, (unsigned long)GetLastError());
        if (forged) CloseHandle(forged);

        /* Adding unheld capability cap2 to same package -> STATUS_ACCESS_DENIED */
        SID_AND_ATTRIBUTES both[2] = { sa1, sa2 };
        st = fnLowBox(&forged, ac1, TOKEN_ALL_ACCESS, NULL, pkg1, 2, both, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000022 && forged == NULL, "forge extra cap same pkg st=%#lx", (unsigned long)st);
        if (forged) CloseHandle(forged);

        /* Child AC with unheld capability cap2 -> STATUS_ACCESS_DENIED */
        st = fnLowBox(&forged, ac1, TOKEN_ALL_ACCESS, NULL, pkg_child, 1, &sa2, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000022 && forged == NULL, "child AC unheld cap st=%#lx", (unsigned long)st);
        if (forged) CloseHandle(forged);

        /* Valid child AC with subset capability cap1 -> SUCCEEDS */
        HANDLE child_ac = NULL;
        st = fnLowBox(&child_ac, ac1, TOKEN_ALL_ACCESS, NULL, pkg_child, 1, &sa1, 0, NULL);
        CHECK(st == 0 && child_ac != NULL, "valid child AC st=%#lx", (unsigned long)st);
        if (child_ac) {
            /* Child AC (12 subauths) cannot derive another AC */
            HANDLE grand = NULL;
            st = fnLowBox(&grand, child_ac, TOKEN_ALL_ACCESS, NULL, pkg_child, 0, NULL, 0, NULL);
            CHECK(st == (NTSTATUS)0xC0000022 && grand == NULL, "grandchild AC denied st=%#lx", (unsigned long)st);
            if (grand) CloseHandle(grand);
            CloseHandle(child_ac);
        }
        CloseHandle(ac1);
    }

    /* RO *out -> STATUS_ACCESS_VIOLATION */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        st = fnLowBox((HANDLE *)ro, proc, TOKEN_ALL_ACCESS, NULL, pkg1, 0, NULL, 0, NULL);
        CHECK(st == (NTSTATUS)0xC0000005, "NtCreateLowBoxToken RO out st=%#lx", (unsigned long)st);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    CloseHandle(proc);
    LocalFree(pkg1); LocalFree(pkg2); LocalFree(pkg_child); LocalFree(cap1); LocalFree(cap2);
}

static void test_h42_sec_04_and_h43_sni_02(void)
{
    HANDLE proc = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc) && proc, "OpenProcessToken");
    if (!proc) return;

    /* Create an LSA account while elevated so we can test LsaAdd/RemoveAccountRights on an EXISTING account while sandboxed */
    LSA_OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    LSA_HANDLE pol_admin = NULL;
    CHECK(LsaOpenPolicy(NULL, &oa, POLICY_ALL_ACCESS, &pol_admin) == 0 && pol_admin, "admin LsaOpenPolicy");
    PSID test_sid = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-5-21-1440-42-42-9001", &test_sid), "test_sid");
    WCHAR r_init[] = L"SeBatchLogonRight";
    WCHAR r_tcb[]  = L"SeTcbPrivilege";
    LSA_UNICODE_STRING u_init = { (USHORT)(wcslen(r_init) * 2), (USHORT)((wcslen(r_init) + 1) * 2), r_init };
    LSA_UNICODE_STRING u_tcb  = { (USHORT)(wcslen(r_tcb) * 2),  (USHORT)((wcslen(r_tcb) + 1) * 2),  r_tcb  };
    if (pol_admin && test_sid) {
        LsaRemoveAccountRights(pol_admin, test_sid, TRUE, NULL, 0);
        CHECK(LsaAddAccountRights(pol_admin, test_sid, &u_init, 1) == 0, "seed test_sid account right");
    }

    /* Prepare 4 sandboxed / non-admin impersonation tokens: Low-IL, Restricted, AppContainer, Identification */
    HANDLE low_imp = make_low_il_imp(proc);
    HANDLE res_prim = NULL, res_imp = NULL;
    CreateRestrictedToken(proc, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &res_prim);
    if (res_prim) DuplicateTokenEx(res_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &res_imp);

    HANDLE ac_prim = NULL, ac_imp = NULL;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateLowBoxToken fnLowBox = nt ? (pNtCreateLowBoxToken)(void *)GetProcAddress(nt, "NtCreateLowBoxToken") : NULL;
    PSID pkg = NULL;
    ConvertStringSidToSidW(L"S-1-15-2-1440-42-1-2-3-4-5", &pkg);
    if (fnLowBox && pkg && fnLowBox(&ac_prim, proc, TOKEN_ALL_ACCESS, NULL, pkg, 0, NULL, 0, NULL) == 0 && ac_prim)
        DuplicateTokenEx(ac_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &ac_imp);

    HANDLE ident_imp = NULL;
    DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &ident_imp);

    HANDLE ls_tok = NULL;
    CHECK(LogonUserW(L"LocalService", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &ls_tok) && ls_tok,
          "elevated LogonUser LocalService");

    HANDLE sandbox_toks[5] = { low_imp, res_imp, ac_imp, ident_imp, ls_tok };
    const char *names[5] = { "low_il", "restricted", "appcontainer", "identification", "localservice" };

    for (int i = 0; i < 5; i++) {
        CHECK(sandbox_toks[i] != NULL, "setup token %s", names[i]);
        if (!sandbox_toks[i]) continue;
        CHECK(ImpersonateLoggedOnUser(sandbox_toks[i]), "impersonate %s", names[i]);

        /* H42-SEC-04: LogonUser("System"/"LocalService"/"NetworkService") MUST fail with ERROR_PRIVILEGE_NOT_HELD */
        HANDLE hsys = (HANDLE)(uintptr_t)0x1234;
        SetLastError(0);
        BOOL ok = LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &hsys);
        CHECK(!ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && hsys == NULL,
              "%s LogonUserW(System) ok=%d gle=%lu h=%p", names[i], ok, (unsigned long)GetLastError(), hsys);
        if (hsys) CloseHandle(hsys);

        SetLastError(0);
        ok = LogonUserA("NetworkService", "NT AUTHORITY", "", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &hsys);
        CHECK(!ok && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && hsys == NULL,
              "%s LogonUserA(NetworkService) ok=%d gle=%lu", names[i], ok, (unsigned long)GetLastError());
        if (hsys) CloseHandle(hsys);

        /* H43-SNI-02: LsaOpenPolicy admin rights MUST return STATUS_ACCESS_DENIED */
        LSA_HANDLE p = (LSA_HANDLE)(uintptr_t)0x1234;
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_ALL_ACCESS, &p) == (NTSTATUS)0xC0000022 && p == NULL,
              "%s LsaOpenPolicy(ALL) denied", names[i]);
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_CREATE_ACCOUNT, &p) == (NTSTATUS)0xC0000022 && p == NULL,
              "%s LsaOpenPolicy(CREATE_ACCOUNT) denied", names[i]);
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_CREATE_SECRET, &p) == (NTSTATUS)0xC0000022 && p == NULL,
              "%s LsaOpenPolicy(CREATE_SECRET) denied", names[i]);
        CHECK(LsaOpenPolicy(NULL, &oa, GENERIC_ALL, &p) == (NTSTATUS)0xC0000022 && p == NULL,
              "%s LsaOpenPolicy(GENERIC_ALL) denied", names[i]);

        /* MAXIMUM_ALLOWED capped to non-admin read/lookup: cannot Add or Remove even on existing account */
        p = NULL;
        CHECK(LsaOpenPolicy(NULL, &oa, MAXIMUM_ALLOWED, &p) == 0 && p != NULL,
              "%s LsaOpenPolicy(MAXIMUM_ALLOWED) succeeds with capped rights", names[i]);
        if (p) {
            CHECK(LsaAddAccountRights(p, test_sid, &u_tcb, 1) == (NTSTATUS)0xC0000022,
                  "%s LsaAddAccountRights(MAX_ALLOWED) denied", names[i]);
            CHECK(LsaRemoveAccountRights(p, test_sid, TRUE, NULL, 0) == (NTSTATUS)0xC0000022,
                  "%s LsaRemoveAccountRights(MAX_ALLOWED) denied", names[i]);
            LsaClose(p);
        }

        /* Even explicit POLICY_LOOKUP_NAMES cannot mutate existing HKLM AccountRights */
        p = NULL;
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_LOOKUP_NAMES, &p) == 0 && p != NULL,
              "%s LsaOpenPolicy(LOOKUP_NAMES)", names[i]);
        if (p) {
            CHECK(LsaAddAccountRights(p, test_sid, &u_tcb, 1) == (NTSTATUS)0xC0000022,
                  "%s LsaAddAccountRights(LOOKUP) denied", names[i]);
            CHECK(LsaRemoveAccountRights(p, test_sid, TRUE, NULL, 0) == (NTSTATUS)0xC0000022,
                  "%s LsaRemoveAccountRights(LOOKUP) denied", names[i]);
            LsaClose(p);
        }

        CHECK(RevertToSelf(), "RevertToSelf %s", names[i]);
    }

    /* Clean up LSA account and verify RO output fault handling in LsaOpenPolicy/LsaEnumerateAccountRights */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro && pol_admin && test_sid) {
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, (LSA_HANDLE *)ro) == (NTSTATUS)0xC0000005,
              "LsaOpenPolicy RO out -> STATUS_ACCESS_VIOLATION");
        ULONG cnt = 0;
        PLSA_UNICODE_STRING rptr = NULL;
        CHECK(LsaEnumerateAccountRights(pol_admin, test_sid, (PLSA_UNICODE_STRING *)ro, &cnt) == (NTSTATUS)0xC0000005,
              "LsaEnumerateAccountRights RO rights -> STATUS_ACCESS_VIOLATION");
        CHECK(LsaEnumerateAccountRights(pol_admin, test_sid, &rptr, (ULONG *)ro) == (NTSTATUS)0xC0000005,
              "LsaEnumerateAccountRights RO count -> STATUS_ACCESS_VIOLATION");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    if (pol_admin && test_sid) {
        LsaRemoveAccountRights(pol_admin, test_sid, TRUE, NULL, 0);
        LsaClose(pol_admin);
    }
    if (test_sid) LocalFree(test_sid);
    if (pkg) LocalFree(pkg);
    if (ls_tok) CloseHandle(ls_tok);
    if (ident_imp) CloseHandle(ident_imp);
    if (ac_imp) CloseHandle(ac_imp);
    if (ac_prim) CloseHandle(ac_prim);
    if (res_imp) CloseHandle(res_imp);
    if (res_prim) CloseHandle(res_prim);
    if (low_imp) CloseHandle(low_imp);
    CloseHandle(proc);
}

static void test_h43_sni_11_nt_token_ro_out(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtDuplicateToken fnDup = nt ? (pNtDuplicateToken)(void *)GetProcAddress(nt, "NtDuplicateToken") : NULL;
    pNtCreateToken fnCreate = nt ? (pNtCreateToken)(void *)GetProcAddress(nt, "NtCreateToken") : NULL;
    CHECK(fnDup && fnCreate, "resolve NtDuplicateToken & NtCreateToken");
    if (!fnDup || !fnCreate) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "alloc RO page");
    if (!ro) return;

    NTSTATUS st = fnDup((HANDLE)(LONG_PTR)-4, TOKEN_ALL_ACCESS, NULL, FALSE, TokenPrimary, (HANDLE *)ro);
    CHECK(st == (NTSTATUS)0xC0000005, "NtDuplicateToken RO out st=%#lx", (unsigned long)st);

    st = fnCreate((HANDLE *)ro, TOKEN_ALL_ACCESS, NULL, TokenPrimary, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == (NTSTATUS)0xC0000005, "NtCreateToken RO out st=%#lx", (unsigned long)st);

    VirtualFree(ro, 0, MEM_RELEASE);
}

static void test_h42_sec_06_impersonation_downgrade(void)
{
    /* Part A: Spawn Low-IL + DISABLE_MAX_PRIVILEGE child, connect as High-IL parent to child's pipe */
    HANDLE proc = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc) && proc, "OpenProcessToken");
    if (!proc) return;

    HANDLE low_prim = NULL;
    CHECK(CreateRestrictedToken(proc, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &low_prim) && low_prim,
          "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)");
    if (low_prim) {
        SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
        PSID low_sid = NULL;
        if (AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low_sid)) {
            TOKEN_MANDATORY_LABEL tml = { { low_sid, SE_GROUP_INTEGRITY } };
            CHECK(SetTokenInformation(low_prim, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(low_sid)),
                  "set child Low IL");
            FreeSid(low_sid);
        }

        char pipe_name[128], ev_name[128];
        DWORD pid = GetCurrentProcessId();
        snprintf(pipe_name, sizeof pipe_name, "\\\\.\\pipe\\h42_sec06_%lu", (unsigned long)pid);
        snprintf(ev_name, sizeof ev_name, "Local\\h42_sec06_ev_%lu", (unsigned long)pid);

        /* Allow Low-IL child to open the readiness event */
        PSECURITY_DESCRIPTOR esd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", SDDL_REVISION_1, &esd, NULL),
              "event SD");
        SECURITY_ATTRIBUTES esa = { sizeof esa, esd, FALSE };
        HANDLE ev = CreateEventA(&esa, TRUE, FALSE, ev_name);
        if (esd) LocalFree(esd);
        CHECK(ev != NULL, "CreateEvent gle=%lu", (unsigned long)GetLastError());

        WCHAR exe[MAX_PATH], cmd[512];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, 512, L"\"%ls\" --imp-child %hs %hs", exe, pipe_name, ev_name);

        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL spawned = CreateProcessAsUserW(low_prim, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(spawned, "CreateProcessAsUserW Low-IL child gle=%lu", (unsigned long)GetLastError());
        if (spawned) {
            DWORD w = WaitForSingleObject(ev, 5000);
            CHECK(w == WAIT_OBJECT_0, "wait child pipe ready w=%lu", (unsigned long)w);
            if (w == WAIT_OBJECT_0) {
                HANDLE cli = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                         SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, NULL);
                CHECK(cli != INVALID_HANDLE_VALUE, "parent connect child pipe gle=%lu", (unsigned long)GetLastError());
                if (cli != INVALID_HANDLE_VALUE) {
                    BYTE one = 0x42;
                    DWORD wr = 0;
                    CHECK(WriteFile(cli, &one, 1, &wr, NULL) && wr == 1, "parent WriteFile");
                    FlushFileBuffers(cli);
                    CloseHandle(cli);
                }
            }
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wait child exit");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "Low-IL child impersonation downgrade check exit=%lu", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (ev) CloseHandle(ev);
        CloseHandle(low_prim);
    }

    /* Part B: Medium-IL restricted child (nrestrict>0) impersonating Medium-IL deny-only-only client (nrestrict==0)
     * MUST still be downgraded to SecurityIdentification (1) (rev #2195 Finding 1). */
    {
        BYTE bu[SECURITY_MAX_SID_SIZE], wd[SECURITY_MAX_SID_SIZE];
        DWORD bu_sz = sizeof bu, wd_sz = sizeof wd;
        CHECK(CreateWellKnownSid(WinBuiltinUsersSid, NULL, bu, &bu_sz), "BU sid");
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &wd_sz), "WD sid");
        SID_AND_ATTRIBUTES res_sa = { bu, 0 };
        HANDLE res_prim = NULL;
        CHECK(CreateRestrictedToken(proc, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, &res_sa, &res_prim) && res_prim,
              "CreateRestrictedToken(nrestrict=1)");
        HANDLE deny_imp = NULL;
        SID_AND_ATTRIBUTES dis_sa = { wd, 0 };
        HANDLE deny_prim = NULL;
        CHECK(CreateRestrictedToken(proc, DISABLE_MAX_PRIVILEGE, 1, &dis_sa, 0, NULL, 0, NULL, &deny_prim) && deny_prim,
              "CreateRestrictedToken(deny_only)");
        if (res_prim && deny_prim) {
            SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
            PSID med_sid = NULL;
            if (AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_MEDIUM_RID, 0, 0, 0, 0, 0, 0, 0, &med_sid)) {
                TOKEN_MANDATORY_LABEL tml = { { med_sid, SE_GROUP_INTEGRITY } };
                SetTokenInformation(res_prim, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(med_sid));
                SetTokenInformation(deny_prim, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(med_sid));
                FreeSid(med_sid);
            }
            DuplicateTokenEx(deny_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &deny_imp);

            char pipe_name[128], ev_name[128];
            DWORD pid = GetCurrentProcessId();
            snprintf(pipe_name, sizeof pipe_name, "\\\\.\\pipe\\h42_sec06_res_%lu", (unsigned long)pid);
            snprintf(ev_name, sizeof ev_name, "Local\\h42_sec06_res_ev_%lu", (unsigned long)pid);
            PSECURITY_DESCRIPTOR esd = NULL;
            ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)(A;;GA;;;BU)S:(ML;;NW;;;ME)", SDDL_REVISION_1, &esd, NULL);
            SECURITY_ATTRIBUTES esa = { sizeof esa, esd, FALSE };
            HANDLE ev = CreateEventA(&esa, TRUE, FALSE, ev_name);
            if (esd) LocalFree(esd);

            WCHAR exe[MAX_PATH], cmd[512];
            GetModuleFileNameW(NULL, exe, MAX_PATH);
            swprintf(cmd, 512, L"\"%ls\" --imp-child %hs %hs", exe, pipe_name, ev_name);
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si);
            memset(&pi, 0, sizeof pi);
            si.cb = sizeof si;
            BOOL spawned = CreateProcessAsUserW(res_prim, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(spawned, "CreateProcessAsUserW Medium-IL restricted child gle=%lu", (unsigned long)GetLastError());
            if (spawned) {
                DWORD w = WaitForSingleObject(ev, 5000);
                CHECK(w == WAIT_OBJECT_0, "wait restricted child pipe ready");
                if (w == WAIT_OBJECT_0 && deny_imp && ImpersonateLoggedOnUser(deny_imp)) {
                    HANDLE cli = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                             SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, NULL);
                    CHECK(cli != INVALID_HANDLE_VALUE, "deny-only client connect restricted child pipe gle=%lu", (unsigned long)GetLastError());
                    if (cli != INVALID_HANDLE_VALUE) {
                        BYTE one = 0x43;
                        DWORD wr = 0;
                        WriteFile(cli, &one, 1, &wr, NULL);
                        FlushFileBuffers(cli);
                        CloseHandle(cli);
                    }
                    RevertToSelf();
                }
                CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wait restricted child exit");
                DWORD code = 99;
                GetExitCodeProcess(pi.hProcess, &code);
                CHECK(code == 0, "Medium-IL restricted child vs deny-only client downgrade exit=%lu", (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (ev) CloseHandle(ev);
        }
        if (deny_imp) CloseHandle(deny_imp);
        if (deny_prim) CloseHandle(deny_prim);
        if (res_prim) CloseHandle(res_prim);
    }

    /* Part C: Disabling SeImpersonatePrivilege on current process downgrades cross-account SYSTEM impersonation */
    HANDLE t_sys = NULL;
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_sys) && t_sys,
          "LogonUserW System for SeImpersonate test");
    if (t_sys) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid.LowPart = 29; /* SeImpersonatePrivilege */
        tp.Privileges[0].Luid.HighPart = 0;
        tp.Privileges[0].Attributes = 0; /* disable */
        CHECK(AdjustTokenPrivileges(proc, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
              "disable SeImpersonatePrivilege");

        CHECK(ImpersonateLoggedOnUser(t_sys), "ImpersonateLoggedOnUser(System) without SeImpersonatePrivilege");
        HANDLE tt = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && tt, "OpenThreadToken");
        if (tt) {
            DWORD lvl = query_tok_dword(tt, TokenImpersonationLevel);
            CHECK(lvl == SecurityIdentification,
                  "cross-account System impersonation without SeImpersonatePrivilege lvl=%lu (want 1)", (unsigned long)lvl);
            CloseHandle(tt);
        }
        RevertToSelf();

        /* Re-enable SeImpersonatePrivilege -> full SecurityImpersonation restored */
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        CHECK(AdjustTokenPrivileges(proc, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
              "re-enable SeImpersonatePrivilege");
        CHECK(ImpersonateLoggedOnUser(t_sys), "ImpersonateLoggedOnUser(System) with SeImpersonatePrivilege");
        tt = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && tt, "OpenThreadToken 2");
        if (tt) {
            DWORD lvl = query_tok_dword(tt, TokenImpersonationLevel);
            CHECK(lvl == SecurityImpersonation,
                  "cross-account System impersonation with SeImpersonatePrivilege lvl=%lu (want 2)", (unsigned long)lvl);
            CloseHandle(tt);
        }
        RevertToSelf();
        CloseHandle(t_sys);
    }
    CloseHandle(proc);
}

static PCCERT_CONTEXT make_test_cert(HCRYPTPROV prov, const CERT_PUBLIC_KEY_INFO *pub,
                                     LPCWSTR iss_str, LPCWSTR subj_str, BYTE ser,
                                     CERT_EXTENSION *exts, DWORD nexts)
{
    BYTE iss_b[256], sub_b[256];
    DWORD iss_l = sizeof iss_b, sub_l = sizeof sub_b;
    if (!CertStrToNameW(X509_ASN_ENCODING, iss_str, CERT_X500_NAME_STR, NULL, iss_b, &iss_l, NULL)) return NULL;
    if (!CertStrToNameW(X509_ASN_ENCODING, subj_str, CERT_X500_NAME_STR, NULL, sub_b, &sub_l, NULL)) return NULL;

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u = { .LowPart = ft.dwLowDateTime, .HighPart = ft.dwHighDateTime };
    ULARGE_INTEGER nb = { .QuadPart = u.QuadPart - 864000000000ULL };
    ULARGE_INTEGER na = { .QuadPart = u.QuadPart + 864000000000ULL * 30ULL };

    BYTE sn[4] = { ser, 0x42, 0x11, 0x14 };
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof sn;
    ci.SerialNumber.pbData = sn;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer.cbData = iss_l;
    ci.Issuer.pbData = iss_b;
    ci.Subject.cbData = sub_l;
    ci.Subject.pbData = sub_b;
    ci.NotBefore.dwLowDateTime = nb.LowPart;
    ci.NotBefore.dwHighDateTime = nb.HighPart;
    ci.NotAfter.dwLowDateTime = na.LowPart;
    ci.NotAfter.dwHighDateTime = na.HighPart;
    ci.SubjectPublicKeyInfo = *pub;
    ci.cExtension = nexts;
    ci.rgExtension = nexts ? exts : NULL;

    CRYPT_ALGORITHM_IDENTIFIER alg;
    memset(&alg, 0, sizeof alg);
    alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    DWORD dl = 0;
    if (!CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                       X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, NULL, &dl) || !dl)
        return NULL;
    BYTE *der = (BYTE *)malloc(dl);
    if (!der) return NULL;
    PCCERT_CONTEXT ctx = NULL;
    if (CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                      X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &dl)) {
        ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der, dl);
    }
    free(der);
    return ctx;
}

static void test_h42_sec_11_x509_chain(void)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CHECK(CryptAcquireContextA(&prov, NULL, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CAC");
    if (!prov) return;
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "CryptGenKey");
    DWORD pub_l = 0;
    CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &pub_l);
    CERT_PUBLIC_KEY_INFO *pub = pub_l ? (CERT_PUBLIC_KEY_INFO *)malloc(pub_l) : NULL;
    CHECK(pub && CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, pub, &pub_l), "ExportPub");
    if (!pub) { if (key) CryptDestroyKey(key); CryptReleaseContext(prov, 0); return; }

    BYTE bc_der[64];
    DWORD bc_len = sizeof bc_der;
    CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, FALSE, 0 };
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, bc_der, &bc_len), "enc BC");

    CERT_CHAIN_PARA cp;
    memset(&cp, 0, sizeof cp);
    cp.cbSize = sizeof cp;

    /* 1. CA with empty KeyUsage BIT STRING (03 01 00) must fail CERT_TRUST_IS_NOT_VALID_FOR_USAGE */
    static const BYTE empty_ku[] = { 0x03, 0x01, 0x00 };
    CERT_EXTENSION ca_empty_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_KEY_USAGE, FALSE, { sizeof empty_ku, (BYTE *)empty_ku } },
    };
    PCCERT_CONTEXT ca_empty = make_test_cert(prov, pub, L"CN=EmptyKU CA", L"CN=EmptyKU CA", 1, ca_empty_exts, 2);
    PCCERT_CONTEXT leaf_empty = make_test_cert(prov, pub, L"CN=EmptyKU CA", L"CN=leaf1.test", 2, NULL, 0);
    CHECK(ca_empty && leaf_empty, "build empty-KU chain certs");
    if (ca_empty && leaf_empty) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(st, ca_empty, CERT_STORE_ADD_ALWAYS, NULL);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(CertGetCertificateChain(NULL, leaf_empty, NULL, st, &cp, 0, NULL, &ch) && ch, "chain empty KU");
        if (ch) {
            CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE) != 0,
                  "empty CA KeyUsage flagged NOT_VALID_FOR_USAGE (err=%#lx)", (unsigned long)ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch);
        }
        CertCloseStore(st, 0);
    }
    if (ca_empty) CertFreeCertificateContext(ca_empty);
    if (leaf_empty) CertFreeCertificateContext(leaf_empty);

    /* 2. CA with malformed KeyUsage DER (FF FF) must fail CERT_TRUST_IS_NOT_VALID_FOR_USAGE | INVALID_EXTENSION */
    static const BYTE bad_ku[] = { 0xFF, 0xFF };
    CERT_EXTENSION ca_bad_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_KEY_USAGE, FALSE, { sizeof bad_ku, (BYTE *)bad_ku } },
    };
    PCCERT_CONTEXT ca_bad = make_test_cert(prov, pub, L"CN=BadKU CA", L"CN=BadKU CA", 3, ca_bad_exts, 2);
    PCCERT_CONTEXT leaf_bad = make_test_cert(prov, pub, L"CN=BadKU CA", L"CN=leaf2.test", 4, NULL, 0);
    CHECK(ca_bad && leaf_bad, "build bad-KU chain certs");
    if (ca_bad && leaf_bad) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(st, ca_bad, CERT_STORE_ADD_ALWAYS, NULL);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(CertGetCertificateChain(NULL, leaf_bad, NULL, st, &cp, 0, NULL, &ch) && ch, "chain bad KU");
        if (ch) {
            CHECK((ch->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_NOT_VALID_FOR_USAGE | CERT_TRUST_INVALID_EXTENSION)) ==
                  (CERT_TRUST_IS_NOT_VALID_FOR_USAGE | CERT_TRUST_INVALID_EXTENSION),
                  "malformed CA KeyUsage err=%#lx", (unsigned long)ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch);
        }
        CertCloseStore(st, 0);
    }
    if (ca_bad) CertFreeCertificateContext(ca_bad);
    if (leaf_bad) CertFreeCertificateContext(leaf_bad);

    /* 3. Subject CN checked against dNSName Name Constraints when SAN lacks dNSName */
    /* Permitted: dNSName = example.org */
    static const BYTE nc_dns[] = {
        0x30, 0x11, 0xa0, 0x0f,
        0x30, 0x0d, 0x82, 0x0b, 'e','x','a','m','p','l','e','.','o','r','g'
    };
    CERT_EXTENSION ca_nc_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_NAME_CONSTRAINTS, TRUE, { sizeof nc_dns, (BYTE *)nc_dns } },
    };
    PCCERT_CONTEXT ca_nc = make_test_cert(prov, pub, L"CN=NC DNS CA", L"CN=NC DNS CA", 5, ca_nc_exts, 2);
    PCCERT_CONTEXT leaf_cn_evil = make_test_cert(prov, pub, L"CN=NC DNS CA", L"CN=evil.com", 6, NULL, 0);
    PCCERT_CONTEXT leaf_cn_good = make_test_cert(prov, pub, L"CN=NC DNS CA", L"CN=sub.example.org", 7, NULL, 0);
    CHECK(ca_nc && leaf_cn_evil && leaf_cn_good, "build CN-NC certs");
    if (ca_nc && leaf_cn_evil && leaf_cn_good) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(st, ca_nc, CERT_STORE_ADD_ALWAYS, NULL);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(CertGetCertificateChain(NULL, leaf_cn_evil, NULL, st, &cp, 0, NULL, &ch) && ch, "chain CN evil");
        if (ch) {
            CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT) != 0,
                  "Subject CN=evil.com without SAN must fail NOT_PERMITTED (err=%#lx)",
                  (unsigned long)ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch);
        }
        ch = NULL;
        CHECK(CertGetCertificateChain(NULL, leaf_cn_good, NULL, st, &cp, 0, NULL, &ch) && ch, "chain CN good");
        if (ch) {
            CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_NOT_PERMITTED_NAME_CONSTRAINT) == 0 &&
                  (ch->TrustStatus.dwInfoStatus & CERT_TRUST_HAS_VALID_NAME_CONSTRAINTS) != 0,
                  "Subject CN=sub.example.org without SAN allowed (err=%#lx info=%#lx)",
                  (unsigned long)ch->TrustStatus.dwErrorStatus, (unsigned long)ch->TrustStatus.dwInfoStatus);
            CertFreeCertificateChain(ch);
        }
        CertCloseStore(st, 0);
    }
    if (ca_nc) CertFreeCertificateContext(ca_nc);
    if (leaf_cn_evil) CertFreeCertificateContext(leaf_cn_evil);
    if (leaf_cn_good) CertFreeCertificateContext(leaf_cn_good);

    /* 4. Unsupported Name Constraint choice (OTHER_NAME, choice 1) in excludedSubtrees fails closed */
    /* Excluded: OtherName { OID 1.3.6.1.4.1.311.20.2.3 (UPN), [0] UTF8String "a@b" } */
    static const BYTE nc_excl_other[] = {
        0x30, 0x1a, 0xa1, 0x18,
        0x30, 0x16,
        0xa0, 0x14,
        0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        0xa0, 0x06, 0x0c, 0x04, 'a','@','b','c'
    };
    static const BYTE san_other[] = {
        0x30, 0x16,
        0xa0, 0x14,
        0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        0xa0, 0x06, 0x0c, 0x04, 'a','@','b','c'
    };
    CERT_EXTENSION ca_oth_exts[2] = {
        { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } },
        { (LPSTR)szOID_NAME_CONSTRAINTS, TRUE, { sizeof nc_excl_other, (BYTE *)nc_excl_other } },
    };
    CERT_EXTENSION leaf_oth_ext = { (LPSTR)szOID_SUBJECT_ALT_NAME2, FALSE, { sizeof san_other, (BYTE *)san_other } };
    PCCERT_CONTEXT ca_oth = make_test_cert(prov, pub, L"CN=NC Other CA", L"CN=NC Other CA", 8, ca_oth_exts, 2);
    PCCERT_CONTEXT leaf_oth = make_test_cert(prov, pub, L"CN=NC Other CA", L"CN=other.test", 9, &leaf_oth_ext, 1);
    CHECK(ca_oth && leaf_oth, "build OTHER_NAME NC certs");
    if (ca_oth && leaf_oth) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(st, ca_oth, CERT_STORE_ADD_ALWAYS, NULL);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(CertGetCertificateChain(NULL, leaf_oth, NULL, st, &cp, 0, NULL, &ch) && ch, "chain OTHER_NAME NC");
        if (ch) {
            CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_HAS_EXCLUDED_NAME_CONSTRAINT) != 0,
                  "excluded OTHER_NAME must fail closed (err=%#lx)", (unsigned long)ch->TrustStatus.dwErrorStatus);
            CertFreeCertificateChain(ch);
        }
        CertCloseStore(st, 0);
    }
    if (ca_oth) CertFreeCertificateContext(ca_oth);
    if (leaf_oth) CertFreeCertificateContext(leaf_oth);

    /* 5. Leaf WITHOUT BasicConstraints carrying malformed KeyUsage (FF FF) or keyCertSign (03 02 02 04) (rev #2195 Finding 4) */
    {
        CERT_EXTENSION ca_ok_ext = { (LPSTR)szOID_BASIC_CONSTRAINTS2, TRUE, { bc_len, bc_der } };
        PCCERT_CONTEXT ca_ok = make_test_cert(prov, pub, L"CN=LeafKU CA", L"CN=LeafKU CA", 10, &ca_ok_ext, 1);
        CERT_EXTENSION leaf_bad_ku_ext = { (LPSTR)szOID_KEY_USAGE, FALSE, { sizeof bad_ku, (BYTE *)bad_ku } };
        static const BYTE kcs_ku[] = { 0x03, 0x02, 0x02, 0x04 }; /* keyCertSign bit */
        CERT_EXTENSION leaf_kcs_ext = { (LPSTR)szOID_KEY_USAGE, FALSE, { sizeof kcs_ku, (BYTE *)kcs_ku } };
        PCCERT_CONTEXT leaf_mal_ku = make_test_cert(prov, pub, L"CN=LeafKU CA", L"CN=leaf-malku.test", 11, &leaf_bad_ku_ext, 1);
        PCCERT_CONTEXT leaf_kcs = make_test_cert(prov, pub, L"CN=LeafKU CA", L"CN=leaf-kcs.test", 12, &leaf_kcs_ext, 1);
        CHECK(ca_ok && leaf_mal_ku && leaf_kcs, "build leaf-without-BC KeyUsage certs");
        if (ca_ok && leaf_mal_ku && leaf_kcs) {
            HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            CertAddCertificateContextToStore(st, ca_ok, CERT_STORE_ADD_ALWAYS, NULL);
            PCCERT_CHAIN_CONTEXT ch = NULL;
            CHECK(CertGetCertificateChain(NULL, leaf_mal_ku, NULL, st, &cp, 0, NULL, &ch) && ch, "chain leaf mal KU no BC");
            if (ch) {
                CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_INVALID_EXTENSION) != 0,
                      "leaf without BC + malformed KeyUsage flagged INVALID_EXTENSION (err=%#lx)",
                      (unsigned long)ch->TrustStatus.dwErrorStatus);
                CertFreeCertificateChain(ch);
            }
            ch = NULL;
            CHECK(CertGetCertificateChain(NULL, leaf_kcs, NULL, st, &cp, 0, NULL, &ch) && ch, "chain leaf keyCertSign no BC");
            if (ch) {
                CHECK((ch->TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_VALID_FOR_USAGE) != 0,
                      "leaf without BC + keyCertSign flagged NOT_VALID_FOR_USAGE (err=%#lx)",
                      (unsigned long)ch->TrustStatus.dwErrorStatus);
                CertFreeCertificateChain(ch);
            }
            CertCloseStore(st, 0);
        }
        if (ca_ok) CertFreeCertificateContext(ca_ok);
        if (leaf_mal_ku) CertFreeCertificateContext(leaf_mal_ku);
        if (leaf_kcs) CertFreeCertificateContext(leaf_kcs);
    }

    free(pub);
    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
}

typedef struct {
    BYTE *desc_pos;
    volatile LONG stop;
} DpapiRaceCtx;

static DWORD WINAPI dpapi_flip_worker(LPVOID arg)
{
    DpapiRaceCtx *ctx = (DpapiRaceCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->desc_pos[0] = 'X';
        ctx->desc_pos[0] = 'A';
    }
    return 0;
}

static void test_h42_sec_10_dpapi(void)
{
    /* 1. Multi-chunk (>16 KiB) round-trip with description and entropy */
    const DWORD big_sz = 20000;
    BYTE *plain = (BYTE *)malloc(big_sz);
    CHECK(plain != NULL, "alloc plain");
    if (!plain) return;
    for (DWORD i = 0; i < big_sz; i++) plain[i] = (BYTE)((i * 37u + 11u) & 0xFFu);

    BYTE ent_bytes[9000];
    for (size_t i = 0; i < sizeof ent_bytes; i++) ent_bytes[i] = (BYTE)((i * 13u + 5u) & 0xFFu);

    DATA_BLOB in_b = { big_sz, plain };
    DATA_BLOB ent_b = { (DWORD)sizeof ent_bytes, ent_bytes };
    DATA_BLOB enc = { 0, NULL }, dec = { 0, NULL };
    WCHAR *desc_out = NULL;
    CHECK(CryptProtectData(&in_b, L"AuthDesc1440", &ent_b, NULL, NULL, 0, &enc) && enc.pbData,
          "CryptProtectData 20KB gle=%lu", (unsigned long)GetLastError());
    if (enc.pbData) {
        CHECK(CryptUnprotectData(&enc, &desc_out, &ent_b, NULL, NULL, 0, &dec) &&
              dec.cbData == big_sz && memcmp(dec.pbData, plain, big_sz) == 0 &&
              desc_out && wcscmp(desc_out, L"AuthDesc1440") == 0,
              "CryptUnprotectData 20KB gle=%lu", (unsigned long)GetLastError());
        if (desc_out) LocalFree(desc_out);
        if (dec.pbData) LocalFree(dec.pbData);

        /* Tampered desc byte fails GCM auth */
        enc.pbData[28] ^= 1;
        desc_out = NULL;
        dec.pbData = NULL; dec.cbData = 0;
        SetLastError(0);
        CHECK(!CryptUnprotectData(&enc, &desc_out, &ent_b, NULL, NULL, 0, &dec) &&
              GetLastError() == ERROR_INVALID_DATA,
              "CryptUnprotectData tampered desc gle=%lu", (unsigned long)GetLastError());
        enc.pbData[28] ^= 1;

        /* RO *out / *desc returns ERROR_NOACCESS cleanly */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            SetLastError(0);
            CHECK(!CryptUnprotectData(&enc, NULL, &ent_b, NULL, NULL, 0, (DATA_BLOB *)ro) &&
                  GetLastError() == ERROR_NOACCESS, "CryptUnprotectData RO out");
            SetLastError(0);
            CHECK(!CryptUnprotectData(&enc, (WCHAR **)ro, &ent_b, NULL, NULL, 0, &dec) &&
                  GetLastError() == ERROR_NOACCESS, "CryptUnprotectData RO desc");
            SetLastError(0);
            CHECK(!CryptProtectData(&in_b, L"x", NULL, NULL, NULL, 0, (DATA_BLOB *)ro) &&
                  GetLastError() == ERROR_NOACCESS, "CryptProtectData RO out");
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* 2. Concurrent desc-mutation race: if UnprotectData succeeds, *desc MUST NEVER be spoofed */
        DpapiRaceCtx rctx = { enc.pbData + 28, 0 };
        HANDLE th = CreateThread(NULL, 0, dpapi_flip_worker, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread dpapi race");
        int spoofed = 0, succeeded = 0;
        for (int iter = 0; iter < 400; iter++) {
            WCHAR *rd = NULL;
            DATA_BLOB d = { 0, NULL };
            if (CryptUnprotectData(&enc, &rd, &ent_b, NULL, NULL, 0, &d)) {
                succeeded++;
                if (!rd || wcscmp(rd, L"AuthDesc1440") != 0) spoofed++;
                if (rd) LocalFree(rd);
                if (d.pbData) LocalFree(d.pbData);
            }
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(spoofed == 0, "DPAPI post-GCM desc race spoofed=%d (succeeded=%d)", spoofed, succeeded);

        LocalFree(enc.pbData);
    }
    free(plain);
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--imp-child") == 0)
        return run_imp_child(argv[2], argv[3]);

    test_h41_scb_01_restricted_token();
    test_h42_sec_05_lowbox();
    test_h42_sec_04_and_h43_sni_02();
    test_h43_sni_11_nt_token_ro_out();
    test_h42_sec_06_impersonation_downgrade();
    test_h42_sec_11_x509_chain();
    test_h42_sec_10_dpapi();

    if (g_fail) {
        fprintf(stderr, "TEST_H42_P0_SEC_ACC_4P0_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H42_P0_SEC_ACC_4P0_1440 OK\n");
    return 0;
}
