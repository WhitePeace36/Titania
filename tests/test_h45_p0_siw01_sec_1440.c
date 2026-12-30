/*
 * test_h45_p0_siw01_sec_1440.c — Hunt 45/46 P0/P1 Security Regression Tests:
 *   1. H45-SIW-01 (P0): MIC NO_WRITE_UP blocks WRITE_DAC/WRITE_OWNER/DELETE/ACCESS_SYSTEM_SECURITY
 *      on unlabeled & labeled Medium-IL files, kernel objects, registry keys, and processes.
 *   2. H46-ABI-01 (P0): SecurityIdentification / SecurityAnonymous impersonation tokens are
 *      rejected by file, registry, kernel object, SCM, admin, and privilege checks.
 *   3. H46-ABI-02 (P0): NtSetInformationProcess(ProcessAccessToken) enforces
 *      SeAssignPrimaryTokenPrivilege (LUID 3) or strict token subset and rejects < 2 impersonation.
 *   4. H46-SIB-03 / TKS-5 (P1): NtCreateLowBoxToken sets Low IL (4096) even from Untrusted base (Win11 26100 RUN30 KZ); explicit SetTokenInformation(Untrusted) lowers it to 0.
 *   5. H46-SIB-04 (P1): impersonation_needs_downgrade enforces AppContainer capability subset on
 *      matching package SID and does not falsely downgrade write_restricted -> full-restricted.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d] (gle=%lu): " fmt "\n", __FILE__, __LINE__, (unsigned long)GetLastError(), ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct {
    HANDLE Token;
    HANDLE Thread;
} TEST_PROCESS_ACCESS_TOKEN;

typedef LONG (WINAPI *pNtSetInformationProcess)(HANDLE, ULONG, PVOID, ULONG);
typedef LONG (WINAPI *pNtCreateLowBoxToken)(HANDLE *, HANDLE, ACCESS_MASK, void *, const void *, ULONG, const void *, ULONG, const HANDLE *);
typedef BOOL (WINAPI *pIsUserAnAdmin)(void);

static DWORD query_tok_dword(HANDLE tok, TOKEN_INFORMATION_CLASS cls)
{
    DWORD v = 0xdeadbeef, len = 0;
    if (!GetTokenInformation(tok, cls, &v, sizeof v, &len)) return 0xdeadbeef;
    return v;
}

static DWORD query_tok_il(HANDLE tok)
{
    BYTE buf[128];
    DWORD len = 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof buf, &len)) return 0xdeadbeef;
    TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)buf;
    if (!tml->Label.Sid || !IsValidSid(tml->Label.Sid)) return 0xdeadbeef;
    UCHAR cnt = *GetSidSubAuthorityCount(tml->Label.Sid);
    if (!cnt) return 0xdeadbeef;
    return *GetSidSubAuthority(tml->Label.Sid, cnt - 1);
}

static BOOL set_tok_il(HANDLE tok, DWORD rid)
{
    SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&ml, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(sid));
    DWORD e = GetLastError();
    FreeSid(sid);
    SetLastError(e);
    return ok;
}

static BOOL set_tok_priv(HANDLE tok, DWORD luid_lo, BOOL enable)
{
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = luid_lo;
    tp.Privileges[0].Luid.HighPart = 0;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    SetLastError(0);
    return AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
}

/* ================================================================== Child helpers */
static int run_child_sleep(void)
{
    Sleep(30000);
    return 0;
}

/* Child for H46-SIB-04 Part A: runs as AppContainer (pkg1, cap1 only, no SeImpersonatePrivilege).
 * Accepts two named-pipe clients:
 *   1) same pkg1 + { cap1, cap2 } -> MUST downgrade to SecurityIdentification (1)
 *   2) same pkg1 + { cap1 }       -> MUST preserve SecurityImpersonation (2) */
static int run_ac_cap_child(const char *pipe_name, const char *ev_name)
{
    PSECURITY_DESCRIPTOR psd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)",
                                                              SDDL_REVISION_1, &psd, NULL))
        return 10;
    SECURITY_ATTRIBUTES psa = { sizeof psa, psd, FALSE };
    HANDLE srv = CreateNamedPipeA(pipe_name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 256, 256, 5000, &psa);
    LocalFree(psd);
    if (srv == INVALID_HANDLE_VALUE) return 11;

    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (!ev) { CloseHandle(srv); return 12; }
    SetEvent(ev);
    CloseHandle(ev);

    DWORD lvls[2] = { 99, 99 };
    for (int i = 0; i < 2; i++) {
        if (!ConnectNamedPipe(srv, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(srv);
            return 20 + i;
        }
        BYTE b = 0;
        DWORD rd = 0;
        if (!ReadFile(srv, &b, 1, &rd, NULL) || rd != 1) {
            DisconnectNamedPipe(srv);
            CloseHandle(srv);
            return 30 + i;
        }
        if (!ImpersonateNamedPipeClient(srv)) {
            DisconnectNamedPipe(srv);
            CloseHandle(srv);
            return 40 + i;
        }
        HANDLE tt = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
            lvls[i] = query_tok_dword(tt, TokenImpersonationLevel);
            CloseHandle(tt);
        }
        RevertToSelf();
        DisconnectNamedPipe(srv);
    }
    CloseHandle(srv);
    if (lvls[0] != SecurityIdentification) {
        fprintf(stderr, "ac-cap-child: extra cap lvl=%lu expected 1\n", (unsigned long)lvls[0]);
        return 50;
    }
    if (lvls[1] != SecurityImpersonation) {
        fprintf(stderr, "ac-cap-child: subset cap lvl=%lu expected 2\n", (unsigned long)lvls[1]);
        return 51;
    }
    return 0;
}

/* Child for H46-SIB-04 Part B: runs as WRITE_RESTRICTED Medium-IL (restrict_sids={BU,WD}, no SeImpersonatePrivilege).
 * Accepts two named-pipe clients:
 *   1) full-restricted Medium-IL (nrestrict=1, !write_restricted, restrict_sids={BU}) -> MUST keep SecurityImpersonation (2)
 *   2) unrestricted Medium-IL (nrestrict=0, !write_restricted)                        -> MUST downgrade to SecurityIdentification (1) */
static int run_wr_child(const char *pipe_name, const char *ev_name)
{
    PSECURITY_DESCRIPTOR psd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)(A;;GA;;;BU)S:(ML;;NW;;;ME)",
                                                              SDDL_REVISION_1, &psd, NULL))
        return 60;
    SECURITY_ATTRIBUTES psa = { sizeof psa, psd, FALSE };
    HANDLE srv = CreateNamedPipeA(pipe_name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 256, 256, 5000, &psa);
    LocalFree(psd);
    if (srv == INVALID_HANDLE_VALUE) return 61;

    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (!ev) { CloseHandle(srv); return 62; }
    SetEvent(ev);
    CloseHandle(ev);

    DWORD lvls[2] = { 99, 99 };
    for (int i = 0; i < 2; i++) {
        if (!ConnectNamedPipe(srv, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(srv);
            return 70 + i;
        }
        BYTE b = 0;
        DWORD rd = 0;
        if (!ReadFile(srv, &b, 1, &rd, NULL) || rd != 1) {
            DisconnectNamedPipe(srv);
            CloseHandle(srv);
            return 80 + i;
        }
        if (!ImpersonateNamedPipeClient(srv)) {
            DisconnectNamedPipe(srv);
            CloseHandle(srv);
            return 90 + i;
        }
        HANDLE tt = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
            lvls[i] = query_tok_dword(tt, TokenImpersonationLevel);
            CloseHandle(tt);
        }
        RevertToSelf();
        DisconnectNamedPipe(srv);
    }
    CloseHandle(srv);
    if (lvls[0] != SecurityImpersonation) {
        fprintf(stderr, "wr-child: full-restricted target lvl=%lu expected 2\n", (unsigned long)lvls[0]);
        return 95;
    }
    if (lvls[1] != SecurityIdentification) {
        fprintf(stderr, "wr-child: unrestricted target lvl=%lu expected 1\n", (unsigned long)lvls[1]);
        return 96;
    }
    return 0;
}

/* ================================================================== 1. H45-SIW-01 */
static void test_h45_siw01_mic_no_write_up(HANDLE proc_tok, const WCHAR *dir, DWORD child_pid)
{
    /* Unlabeled file (ENODATA -> default Medium IL) & labeled Medium-IL file */
    WCHAR f_unlab[MAX_PATH], f_med[MAX_PATH];
    wsprintfW(f_unlab, L"%sh45_siw01_unlab_%lu.txt", dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(f_med,   L"%sh45_siw01_med_%lu.txt",   dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(f_unlab);
    DeleteFileW(f_med);

    HANDLE hf = CreateFileW(f_unlab, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create unlabeled file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "med", 3, &wr, NULL);
        CloseHandle(hf);
    }

    PSECURITY_DESCRIPTOR sd_med = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)S:(ML;;NW;;;ME)",
                                                               SDDL_REVISION_1, &sd_med, NULL), "parse sd_med");
    SECURITY_ATTRIBUTES sa_med = { sizeof sa_med, sd_med, FALSE };
    hf = CreateFileW(f_med, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                     &sa_med, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create labeled med file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* Unlabeled & labeled Medium-IL named events */
    WCHAR ev_unlab_name[128], ev_med_name[128];
    wsprintfW(ev_unlab_name, L"Local\\h45_siw01_unlab_ev_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(ev_med_name,   L"Local\\h45_siw01_med_ev_%lu",   (unsigned long)GetCurrentProcessId());
    HANDLE h_ev_unlab = CreateEventW(NULL, TRUE, FALSE, ev_unlab_name);
    PSECURITY_DESCRIPTOR ev_sd = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;GA;;;WD)S:(ML;;NW;;;ME)",
                                                         SDDL_REVISION_1, &ev_sd, NULL);
    SECURITY_ATTRIBUTES ev_sa = { sizeof ev_sa, ev_sd, FALSE };
    HANDLE h_ev_med = CreateEventW(&ev_sa, TRUE, FALSE, ev_med_name);
    CHECK(h_ev_unlab != NULL && h_ev_med != NULL, "create test events");

    /* Registry key (default Medium IL) */
    WCHAR reg_sub[128];
    wsprintfW(reg_sub, L"Software\\TitaniaH45Siw01_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk_init = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, reg_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_init, NULL) == ERROR_SUCCESS,
          "create test reg key");
    if (hk_init) RegCloseKey(hk_init);

    /* Prepare Low-IL SecurityImpersonation token */
    HANDLE low_imp = NULL;
    CHECK(DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low_imp) && low_imp,
          "dup low_imp");
    CHECK(low_imp && set_tok_il(low_imp, SECURITY_MANDATORY_LOW_RID), "set low_imp Low IL");
    CHECK(low_imp && SetThreadToken(NULL, low_imp), "impersonate low_imp");

    if (low_imp) {
        /* Unlabeled Medium-IL file: read allowed; write/WRITE_DAC/WRITE_OWNER/DELETE/ACCESS_SYSTEM_SECURITY denied */
        HANDLE h = CreateFileW(f_unlab, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "Low-IL read unlabeled file must succeed");
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        const DWORD bad_masks[] = { GENERIC_WRITE, WRITE_DAC, WRITE_OWNER, DELETE, ACCESS_SYSTEM_SECURITY };
        for (size_t i = 0; i < sizeof(bad_masks) / sizeof(bad_masks[0]); i++) {
            SetLastError(0);
            h = CreateFileW(f_unlab, bad_masks[i], FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
            CHECK(h == INVALID_HANDLE_VALUE && (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_PRIVILEGE_NOT_HELD),
                  "Low-IL unlabeled file mask=%#lx denied (h=%p gle=%lu)", (unsigned long)bad_masks[i], h, (unsigned long)GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

            SetLastError(0);
            h = CreateFileW(f_med, bad_masks[i], FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
            CHECK(h == INVALID_HANDLE_VALUE && (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_PRIVILEGE_NOT_HELD),
                  "Low-IL labeled med file mask=%#lx denied (h=%p gle=%lu)", (unsigned long)bad_masks[i], h, (unsigned long)GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }

        /* MAXIMUM_ALLOWED on unlabeled file must strip write/WRITE_DAC/WRITE_OWNER */
        h = CreateFileW(f_unlab, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "Low-IL MAXIMUM_ALLOWED unlabeled file opens read-only");
        if (h != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            CHECK(!WriteFile(h, "x", 1, &wr, NULL), "Low-IL MAXIMUM_ALLOWED handle must not allow WriteFile");
            CloseHandle(h);
        }

        /* Unlabeled & labeled Medium-IL kernel events */
        HANDLE eh = OpenEventW(SYNCHRONIZE | READ_CONTROL, FALSE, ev_unlab_name);
        CHECK(eh != NULL, "Low-IL SYNCHRONIZE|READ_CONTROL on unlabeled event succeeds");
        if (eh) CloseHandle(eh);

        const DWORD ev_bad[] = { EVENT_MODIFY_STATE, WRITE_DAC, WRITE_OWNER, DELETE };
        for (size_t i = 0; i < sizeof(ev_bad) / sizeof(ev_bad[0]); i++) {
            SetLastError(0);
            eh = OpenEventW(ev_bad[i], FALSE, ev_unlab_name);
            CHECK(eh == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                  "Low-IL unlabeled event mask=%#lx denied (eh=%p gle=%lu)", (unsigned long)ev_bad[i], eh, (unsigned long)GetLastError());
            if (eh) CloseHandle(eh);

            SetLastError(0);
            eh = OpenEventW(ev_bad[i], FALSE, ev_med_name);
            CHECK(eh == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                  "Low-IL labeled med event mask=%#lx denied (eh=%p gle=%lu)", (unsigned long)ev_bad[i], eh, (unsigned long)GetLastError());
            if (eh) CloseHandle(eh);
        }

        /* Registry key: KEY_READ allowed; WRITE_DAC / WRITE_OWNER / DELETE / KEY_SET_VALUE denied */
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, reg_sub, 0, KEY_READ, &hk) == ERROR_SUCCESS && hk,
              "Low-IL KEY_READ on Medium-IL reg key succeeds");
        if (hk) RegCloseKey(hk);
        const REGSAM reg_bad[] = { WRITE_DAC, WRITE_OWNER, DELETE, KEY_SET_VALUE };
        for (size_t i = 0; i < sizeof(reg_bad) / sizeof(reg_bad[0]); i++) {
            hk = NULL;
            LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, reg_sub, 0, reg_bad[i], &hk);
            CHECK(rc == ERROR_ACCESS_DENIED && hk == NULL,
                  "Low-IL reg key mask=%#lx denied (rc=%ld)", (unsigned long)reg_bad[i], rc);
            if (hk) RegCloseKey(hk);
        }

        /* Process MIC: Low-IL opening High-IL child with WRITE_DAC/WRITE_OWNER/DELETE/MAXIMUM_ALLOWED|WRITE_DAC denied */
        if (child_pid) {
            HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, child_pid);
            CHECK(ph != NULL, "Low-IL PROCESS_QUERY_LIMITED_INFORMATION succeeds");
            if (ph) CloseHandle(ph);

            const DWORD proc_bad[] = { WRITE_DAC, WRITE_OWNER, DELETE, MAXIMUM_ALLOWED | WRITE_DAC };
            for (size_t i = 0; i < sizeof(proc_bad) / sizeof(proc_bad[0]); i++) {
                SetLastError(0);
                ph = OpenProcess(proc_bad[i], FALSE, child_pid);
                CHECK(ph == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                      "Low-IL OpenProcess mask=%#lx denied (ph=%p gle=%lu)", (unsigned long)proc_bad[i], ph, (unsigned long)GetLastError());
                if (ph) CloseHandle(ph);
            }
        }

        RevertToSelf();
        CloseHandle(low_imp);
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, reg_sub);
    if (h_ev_unlab) CloseHandle(h_ev_unlab);
    if (h_ev_med) CloseHandle(h_ev_med);
    if (ev_sd) LocalFree(ev_sd);
    if (sd_med) LocalFree(sd_med);
    DeleteFileW(f_unlab);
    DeleteFileW(f_med);
}

/* ================================================================== 2. H46-ABI-01 */
static void test_h46_abi01_identification_bypass(HANDLE proc_tok, const WCHAR *dir, DWORD child_pid)
{
    WCHAR f_unlab[MAX_PATH], f_lab[MAX_PATH];
    wsprintfW(f_unlab, L"%sh46_abi01_unlab_%lu.txt", dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(f_lab,   L"%sh46_abi01_lab_%lu.txt",   dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(f_unlab);
    DeleteFileW(f_lab);

    HANDLE hf = CreateFileW(f_unlab, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    PSECURITY_DESCRIPTOR sd_all = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd_all, NULL);
    SECURITY_ATTRIBUTES sa_all = { sizeof sa_all, sd_all, FALSE };
    hf = CreateFileW(f_lab, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                     &sa_all, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    WCHAR ev_unlab_name[128], ev_lab_name[128];
    wsprintfW(ev_unlab_name, L"Local\\h46_abi01_unlab_ev_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(ev_lab_name,   L"Local\\h46_abi01_lab_ev_%lu",   (unsigned long)GetCurrentProcessId());
    HANDLE h_ev_unlab = CreateEventW(NULL, TRUE, FALSE, ev_unlab_name);
    PSECURITY_DESCRIPTOR ev_sd = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;GA;;;WD)", SDDL_REVISION_1, &ev_sd, NULL);
    SECURITY_ATTRIBUTES ev_sa = { sizeof ev_sa, ev_sd, FALSE };
    HANDLE h_ev_lab = CreateEventW(&ev_sa, TRUE, FALSE, ev_lab_name);

    /* Low-IL token to verify SeTcbPrivilege cannot be abused via SecurityIdentification SYSTEM token */
    HANDLE low_tok = NULL;
    CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &low_tok);
    if (low_tok) set_tok_il(low_tok, SECURITY_MANDATORY_LOW_RID);

    /* Build SecurityIdentification SYSTEM token with SeTcbPrivilege + SeDebugPrivilege + SeSecurityPrivilege enabled */
    HANDLE sys_prim = NULL, sys_ident = NULL;
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &sys_prim) && sys_prim,
          "LogonUserW System");
    if (sys_prim) {
        CHECK(DuplicateTokenEx(sys_prim, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &sys_ident) && sys_ident,
              "dup System SecurityIdentification");
        if (sys_ident) {
            set_tok_priv(sys_ident, 7 /* SeTcbPrivilege */, TRUE);
            set_tok_priv(sys_ident, 8 /* SeSecurityPrivilege */, TRUE);
            set_tok_priv(sys_ident, 20 /* SeDebugPrivilege */, TRUE);
        }
    }

    HMODULE sh32 = LoadLibraryA("shell32.dll");
    pIsUserAnAdmin fnIsAdmin = sh32 ? (pIsUserAnAdmin)(void *)GetProcAddress(sh32, "IsUserAnAdmin") : NULL;
    CHECK(fnIsAdmin != NULL && fnIsAdmin(), "baseline elevated IsUserAnAdmin()==TRUE");

    if (sys_ident) {
        CHECK(SetThreadToken(NULL, sys_ident), "SetThreadToken(System SecurityIdentification)");

        /* File opens (unlabeled and labeled) must fail */
        HANDLE h = CreateFileW(f_unlab, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && (GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL || GetLastError() == ERROR_ACCESS_DENIED),
              "SecurityIdentification unlabeled file denied (h=%p gle=%lu)", h, (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        h = CreateFileW(f_lab, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && (GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL || GetLastError() == ERROR_ACCESS_DENIED),
              "SecurityIdentification labeled file denied (h=%p gle=%lu)", h, (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        /* Registry open must fail */
        HKEY hk = NULL;
        LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hk);
        CHECK((rc == ERROR_BAD_IMPERSONATION_LEVEL || rc == ERROR_ACCESS_DENIED) && hk == NULL,
              "SecurityIdentification RegOpenKeyExW denied (rc=%ld)", rc);
        if (hk) RegCloseKey(hk);

        /* Kernel object opens (unlabeled and labeled) must fail */
        HANDLE eh = OpenEventW(SYNCHRONIZE, FALSE, ev_unlab_name);
        CHECK(eh == NULL && (GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL || GetLastError() == ERROR_ACCESS_DENIED),
              "SecurityIdentification unlabeled event denied (eh=%p gle=%lu)", eh, (unsigned long)GetLastError());
        if (eh) CloseHandle(eh);

        eh = OpenEventW(SYNCHRONIZE, FALSE, ev_lab_name);
        CHECK(eh == NULL && (GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL || GetLastError() == ERROR_ACCESS_DENIED),
              "SecurityIdentification labeled event denied (eh=%p gle=%lu)", eh, (unsigned long)GetLastError());
        if (eh) CloseHandle(eh);

        /* SCM check (tt_access_check_host + tt_caller_rights) must fail */
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
        CHECK(scm == NULL && (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL),
              "SecurityIdentification OpenSCManager(CREATE_SERVICE) denied (scm=%p gle=%lu)", scm, (unsigned long)GetLastError());
        if (scm) CloseServiceHandle(scm);

        /* IsUserAnAdmin (tt_admin_enabled) must return FALSE */
        CHECK(fnIsAdmin && !fnIsAdmin(), "SecurityIdentification IsUserAnAdmin()==FALSE");

        /* SeDebugPrivilege on SecurityIdentification token must NOT allow OpenProcess(PROCESS_ALL_ACCESS) */
        if (child_pid) {
            HANDLE ph = OpenProcess(PROCESS_ALL_ACCESS, FALSE, child_pid);
            CHECK(ph == NULL, "SecurityIdentification OpenProcess denied (ph=%p gle=%lu)", ph, (unsigned long)GetLastError());
            if (ph) CloseHandle(ph);
        }

        /* SeTcbPrivilege on SecurityIdentification SYSTEM token must NOT raise low_tok's IL */
        if (low_tok) {
            SetLastError(0);
            CHECK(!set_tok_il(low_tok, SECURITY_MANDATORY_MEDIUM_RID) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
                  "SecurityIdentification SeTcbPrivilege cannot raise IL (gle=%lu)", (unsigned long)GetLastError());
        }

        RevertToSelf();
        CloseHandle(sys_ident);
    }

    /* SecurityAnonymous (level 0) via ImpersonateSelf(SecurityAnonymous) */
    CHECK(ImpersonateSelf(SecurityAnonymous), "ImpersonateSelf(SecurityAnonymous)");
    {
        HANDLE h = CreateFileW(f_lab, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE, "SecurityAnonymous file open denied (gle=%lu)", (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        CHECK(fnIsAdmin && !fnIsAdmin(), "SecurityAnonymous IsUserAnAdmin()==FALSE");
    }
    RevertToSelf();

    if (low_tok) CloseHandle(low_tok);
    if (sys_prim) CloseHandle(sys_prim);
    if (h_ev_unlab) CloseHandle(h_ev_unlab);
    if (h_ev_lab) CloseHandle(h_ev_lab);
    if (ev_sd) LocalFree(ev_sd);
    if (sd_all) LocalFree(sd_all);
    DeleteFileW(f_unlab);
    DeleteFileW(f_lab);
}

/* ================================================================== 3. H46-ABI-02 */
static void test_h46_abi02_process_access_token(HANDLE proc_tok)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtSetInformationProcess fnSetInfo = nt ? (pNtSetInformationProcess)(void *)GetProcAddress(nt, "NtSetInformationProcess") : NULL;
    CHECK(fnSetInfo != NULL, "resolve NtSetInformationProcess");
    if (!fnSetInfo) return;

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --sleep", exe);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi1, pi2;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi1, 0, sizeof pi1);
    memset(&pi2, 0, sizeof pi2);

    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi1), "spawn suspended child 1");
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi2), "spawn suspended child 2");

    HANDLE sys_tok = NULL, sys_imp = NULL, sys_ident = NULL;
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &sys_tok) && sys_tok,
          "LogonUserW System for PAT");

    if (pi1.hProcess && sys_tok) {
        TEST_PROCESS_ACCESS_TOKEN pat = { sys_tok, NULL };

        /* A. Normal elevated admin lacks SeAssignPrimaryTokenPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
        LONG st = fnSetInfo(pi1.hProcess, 9 /* ProcessAccessToken */, &pat, sizeof pat);
        CHECK((ULONG)st == 0xC0000061u, "PAT(System) without LUID 3 -> STATUS_PRIVILEGE_NOT_HELD (got %#lx)", (unsigned long)st);

        /* B. SecurityIdentification SYSTEM token with LUID 3 enabled -> STATUS_BAD_IMPERSONATION_LEVEL */
        if (DuplicateTokenEx(sys_tok, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &sys_ident)) {
            set_tok_priv(sys_ident, 3 /* SeAssignPrimaryTokenPrivilege */, TRUE);
            CHECK(SetThreadToken(NULL, sys_ident), "impersonate System SecurityIdentification");
            st = fnSetInfo(pi1.hProcess, 9, &pat, sizeof pat);
            CHECK((ULONG)st == 0xC00000A5u, "PAT(System) under SecurityIdentification -> STATUS_BAD_IMPERSONATION_LEVEL (got %#lx)", (unsigned long)st);
            RevertToSelf();
            CloseHandle(sys_ident);
        }

        /* C. Low-IL caller trying to assign High-IL primary duplicate -> STATUS_PRIVILEGE_NOT_HELD */
        HANDLE high_dup = NULL, low_imp = NULL;
        DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &high_dup);
        DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low_imp);
        if (high_dup && low_imp && set_tok_il(low_imp, SECURITY_MANDATORY_LOW_RID)) {
            CHECK(SetThreadToken(NULL, low_imp), "impersonate low_imp for PAT");
            TEST_PROCESS_ACCESS_TOKEN pat_hi = { high_dup, NULL };
            st = fnSetInfo(pi1.hProcess, 9, &pat_hi, sizeof pat_hi);
            CHECK((ULONG)st == 0xC0000061u, "Low-IL PAT(High-IL) -> STATUS_PRIVILEGE_NOT_HELD (got %#lx)", (unsigned long)st);
            RevertToSelf();
        }
        if (low_imp) CloseHandle(low_imp);
        if (high_dup) CloseHandle(high_dup);

        /* D. SecurityImpersonation SYSTEM token with LUID 3 enabled -> STATUS_SUCCESS */
        if (DuplicateTokenEx(sys_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &sys_imp)) {
            CHECK(set_tok_priv(sys_imp, 3 /* SeAssignPrimaryTokenPrivilege */, TRUE), "enable LUID 3 on sys_imp");
            CHECK(SetThreadToken(NULL, sys_imp), "impersonate System SecurityImpersonation");
            st = fnSetInfo(pi1.hProcess, 9, &pat, sizeof pat);
            CHECK(st == 0, "PAT(System) with LUID 3 enabled -> STATUS_SUCCESS (got %#lx)", (unsigned long)st);
            RevertToSelf();
            CloseHandle(sys_imp);
        }
    }

    /* E. Strict restricted subset token assigned without LUID 3 -> STATUS_SUCCESS */
    if (pi2.hProcess) {
        HANDLE rtok = NULL;
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rtok) && rtok, "make restricted subset");
        if (rtok) {
            set_tok_il(rtok, SECURITY_MANDATORY_LOW_RID);
            TEST_PROCESS_ACCESS_TOKEN pat = { rtok, NULL };
            LONG st = fnSetInfo(pi2.hProcess, 9, &pat, sizeof pat);
            CHECK(st == 0, "PAT(restricted subset) without LUID 3 -> STATUS_SUCCESS (got %#lx)", (unsigned long)st);
            CloseHandle(rtok);
        }
    }

    if (sys_tok) CloseHandle(sys_tok);
    if (pi1.hProcess) { TerminateProcess(pi1.hProcess, 0); WaitForSingleObject(pi1.hProcess, 5000); CloseHandle(pi1.hThread); CloseHandle(pi1.hProcess); }
    if (pi2.hProcess) { TerminateProcess(pi2.hProcess, 0); WaitForSingleObject(pi2.hProcess, 5000); CloseHandle(pi2.hThread); CloseHandle(pi2.hProcess); }
}

/* ================================================================== 4. H46-SIB-03 */
static void test_h46_sib03_untrusted_lowbox(HANDLE proc_tok)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateLowBoxToken fnLowBox = nt ? (pNtCreateLowBoxToken)(void *)GetProcAddress(nt, "NtCreateLowBoxToken") : NULL;
    CHECK(fnLowBox != NULL, "resolve NtCreateLowBoxToken");
    if (!fnLowBox) return;

    PSID pkg = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1440-9-8-7-6-5-4", &pkg) && pkg, "pkg sid");
    if (!pkg) return;

    /* TKS-5 + RUN30 KZ (Win11 26100): Untrusted IL (0) base token -> LowBox token has Low IL (4096);
     * explicitly lowering the LowBox token afterwards via SetTokenInformation(Untrusted) yields IL 0. */
    HANDLE untrusted = NULL;
    CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &untrusted) && untrusted,
          "create base restricted token");
    if (untrusted) {
        CHECK(set_tok_il(untrusted, SECURITY_MANDATORY_UNTRUSTED_RID), "set Untrusted IL (0)");
        CHECK(query_tok_il(untrusted) == SECURITY_MANDATORY_UNTRUSTED_RID, "confirm base Untrusted IL");

        HANDLE lb_untrusted = NULL;
        LONG st = fnLowBox(&lb_untrusted, untrusted, TOKEN_ALL_ACCESS, NULL, pkg, 0, NULL, 0, NULL);
        CHECK(st == 0 && lb_untrusted != NULL, "NtCreateLowBoxToken(Untrusted) st=%#lx", (unsigned long)st);
        if (lb_untrusted) {
            DWORD il = query_tok_il(lb_untrusted);
            CHECK(il == SECURITY_MANDATORY_LOW_RID, "LowBox from Untrusted base got IL=%lu (want 4096 per RUN30 KZ)", (unsigned long)il);
            CHECK(set_tok_il(lb_untrusted, SECURITY_MANDATORY_UNTRUSTED_RID) &&
                  query_tok_il(lb_untrusted) == SECURITY_MANDATORY_UNTRUSTED_RID,
                  "explicitly lowering LowBox to Untrusted IL (0)");
            CloseHandle(lb_untrusted);
        }
        CloseHandle(untrusted);
    }

    /* Normal High-IL base token -> LowBox token still lowered to Low IL (4096) */
    HANDLE lb_low = NULL;
    LONG st = fnLowBox(&lb_low, proc_tok, TOKEN_ALL_ACCESS, NULL, pkg, 0, NULL, 0, NULL);
    CHECK(st == 0 && lb_low != NULL, "NtCreateLowBoxToken(High) st=%#lx", (unsigned long)st);
    if (lb_low) {
        DWORD il = query_tok_il(lb_low);
        CHECK(il == SECURITY_MANDATORY_LOW_RID, "LowBox from High base got IL=%lu (want 4096)", (unsigned long)il);
        CloseHandle(lb_low);
    }

    LocalFree(pkg);
}

/* ================================================================== 5. H46-SIB-04 */
static void connect_and_poke_pipe(const char *pipe_name, HANDLE imp_tok)
{
    if (imp_tok && !SetThreadToken(NULL, imp_tok)) {
        CHECK(FALSE, "SetThreadToken for pipe client gle=%lu", (unsigned long)GetLastError());
        return;
    }
    HANDLE cli = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 50; tries++) {
        cli = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                          SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, NULL);
        if (cli != INVALID_HANDLE_VALUE) break;
        Sleep(20);
    }
    CHECK(cli != INVALID_HANDLE_VALUE, "connect pipe %s gle=%lu", pipe_name, (unsigned long)GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        BYTE b = 0x5A;
        DWORD wr = 0;
        WriteFile(cli, &b, 1, &wr, NULL);
        FlushFileBuffers(cli);
        CloseHandle(cli);
    }
    if (imp_tok) RevertToSelf();
}

static void test_h46_sib04_downgrade_edges(HANDLE proc_tok)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateLowBoxToken fnLowBox = nt ? (pNtCreateLowBoxToken)(void *)GetProcAddress(nt, "NtCreateLowBoxToken") : NULL;
    CHECK(fnLowBox != NULL, "resolve NtCreateLowBoxToken for SIB-04");

    WCHAR exe[MAX_PATH], cmd[512];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    DWORD pid = GetCurrentProcessId();

    /* Part A: AppContainer same pkg_sid, extra cap -> downgrade; subset cap -> keep SecurityImpersonation */
    if (fnLowBox) {
        PSID pkg1 = NULL, cap1 = NULL, cap2 = NULL;
        ConvertStringSidToSidW(L"S-1-15-2-1440-77-1-2-3-4-5", &pkg1);
        ConvertStringSidToSidW(L"S-1-15-3-101", &cap1);
        ConvertStringSidToSidW(L"S-1-15-3-102", &cap2);
        SID_AND_ATTRIBUTES sa1 = { cap1, SE_GROUP_ENABLED };
        SID_AND_ATTRIBUTES sa12[2] = { { cap1, SE_GROUP_ENABLED }, { cap2, SE_GROUP_ENABLED } };

        HANDLE ac_child = NULL, ac_extra = NULL, ac_same = NULL;
        HANDLE ac_extra_imp = NULL, ac_same_imp = NULL;
        CHECK(fnLowBox(&ac_child, proc_tok, TOKEN_ALL_ACCESS, NULL, pkg1, 1, &sa1, 0, NULL) == 0 && ac_child, "ac_child");
        CHECK(fnLowBox(&ac_extra, proc_tok, TOKEN_ALL_ACCESS, NULL, pkg1, 2, sa12, 0, NULL) == 0 && ac_extra, "ac_extra");
        CHECK(fnLowBox(&ac_same,  proc_tok, TOKEN_ALL_ACCESS, NULL, pkg1, 1, &sa1, 0, NULL) == 0 && ac_same,  "ac_same");
        if (ac_extra) DuplicateTokenEx(ac_extra, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &ac_extra_imp);
        if (ac_same)  DuplicateTokenEx(ac_same,  TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &ac_same_imp);

        char pipe_name[128], ev_name[128];
        snprintf(pipe_name, sizeof pipe_name, "\\\\.\\pipe\\h46_sib04_ac_%lu", (unsigned long)pid);
        snprintf(ev_name,   sizeof ev_name,   "Local\\h46_sib04_ac_ev_%lu",   (unsigned long)pid);
        PSECURITY_DESCRIPTOR esd = NULL;
        ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)",
                                                             SDDL_REVISION_1, &esd, NULL);
        SECURITY_ATTRIBUTES esa = { sizeof esa, esd, FALSE };
        HANDLE ev = CreateEventA(&esa, TRUE, FALSE, ev_name);
        if (esd) LocalFree(esd);

        swprintf(cmd, 512, L"\"%ls\" --ac-cap-child %hs %hs", exe, pipe_name, ev_name);
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        if (ac_child && ac_extra_imp && ac_same_imp &&
            CreateProcessAsUserW(ac_child, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "ac-cap-child ready");
            connect_and_poke_pipe(pipe_name, ac_extra_imp);
            connect_and_poke_pipe(pipe_name, ac_same_imp);
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "ac-cap-child exit");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "ac-cap-child exit=%lu (want 0)", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            CHECK(FALSE, "spawn ac-cap-child gle=%lu", (unsigned long)GetLastError());
        }
        if (ev) CloseHandle(ev);
        if (ac_extra_imp) CloseHandle(ac_extra_imp);
        if (ac_same_imp)  CloseHandle(ac_same_imp);
        if (ac_child) CloseHandle(ac_child);
        if (ac_extra) CloseHandle(ac_extra);
        if (ac_same)  CloseHandle(ac_same);
        if (pkg1) LocalFree(pkg1);
        if (cap1) LocalFree(cap1);
        if (cap2) LocalFree(cap2);
    }

    /* Part B: write_restricted caller -> full-restricted target keeps SecurityImpersonation (2);
     * unrestricted target downgrades to SecurityIdentification (1). */
    {
        BYTE bu[SECURITY_MAX_SID_SIZE], wd[SECURITY_MAX_SID_SIZE];
        DWORD bu_sz = sizeof bu, wd_sz = sizeof wd;
        CreateWellKnownSid(WinBuiltinUsersSid, NULL, bu, &bu_sz);
        CreateWellKnownSid(WinWorldSid, NULL, wd, &wd_sz);
        SID_AND_ATTRIBUTES both[2] = { { bu, 0 }, { wd, 0 } };
        SID_AND_ATTRIBUTES one[1]  = { { bu, 0 } };

        HANDLE wr_prim = NULL, full_prim = NULL, unres_prim = NULL;
        HANDLE full_imp = NULL, unres_imp = NULL;
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED, 0, NULL, 0, NULL, 2, both, &wr_prim) && wr_prim,
              "create wr_prim");
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, one, &full_prim) && full_prim,
              "create full_prim");
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &unres_prim) && unres_prim,
              "create unres_prim");

        if (wr_prim && full_prim && unres_prim) {
            set_tok_il(wr_prim,    SECURITY_MANDATORY_MEDIUM_RID);
            set_tok_il(full_prim,  SECURITY_MANDATORY_MEDIUM_RID);
            set_tok_il(unres_prim, SECURITY_MANDATORY_MEDIUM_RID);
            DuplicateTokenEx(full_prim,  TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &full_imp);
            DuplicateTokenEx(unres_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &unres_imp);

            char pipe_name[128], ev_name[128];
            snprintf(pipe_name, sizeof pipe_name, "\\\\.\\pipe\\h46_sib04_wr_%lu", (unsigned long)pid);
            snprintf(ev_name,   sizeof ev_name,   "Local\\h46_sib04_wr_ev_%lu",   (unsigned long)pid);
            PSECURITY_DESCRIPTOR esd = NULL;
            ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)(A;;GA;;;BU)S:(ML;;NW;;;ME)",
                                                                 SDDL_REVISION_1, &esd, NULL);
            SECURITY_ATTRIBUTES esa = { sizeof esa, esd, FALSE };
            HANDLE ev = CreateEventA(&esa, TRUE, FALSE, ev_name);
            if (esd) LocalFree(esd);

            swprintf(cmd, 512, L"\"%ls\" --wr-child %hs %hs", exe, pipe_name, ev_name);
            STARTUPINFOW si; PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            if (full_imp && unres_imp &&
                CreateProcessAsUserW(wr_prim, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "wr-child ready");
                connect_and_poke_pipe(pipe_name, full_imp);
                connect_and_poke_pipe(pipe_name, unres_imp);
                CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wr-child exit");
                DWORD code = 99;
                GetExitCodeProcess(pi.hProcess, &code);
                CHECK(code == 0, "wr-child exit=%lu (want 0)", (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                CHECK(FALSE, "spawn wr-child gle=%lu", (unsigned long)GetLastError());
            }
            if (ev) CloseHandle(ev);
        }
        if (full_imp)   CloseHandle(full_imp);
        if (unres_imp)  CloseHandle(unres_imp);
        if (wr_prim)    CloseHandle(wr_prim);
        if (full_prim)  CloseHandle(full_prim);
        if (unres_prim) CloseHandle(unres_prim);
    }
}

/* ================================================================== 6. Review #2665 follow-up checks */
typedef LONG (WINAPI *pNtGetNextProcess)(HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
typedef LONG (WINAPI *pNtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);

/* Child for Finding 4: runs as (WRITE_RESTRICTED=1, nrestrict=0) Medium-IL.
 * Client 1: (WR=1, nrestrict=1 {WD}) -> MUST downgrade to SecurityIdentification (1)
 * Client 2: (WR=0, nrestrict=1 {WD}) -> MUST downgrade to SecurityIdentification (1)
 * Client 3: (WR=1, nrestrict=0)      -> MUST preserve SecurityImpersonation (2) */
static int run_wr0_child(const char *pipe_name, const char *ev_name)
{
    PSECURITY_DESCRIPTOR psd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)S:(ML;;NW;;;ME)",
                                                              SDDL_REVISION_1, &psd, NULL))
        return 100;
    SECURITY_ATTRIBUTES psa = { sizeof psa, psd, FALSE };
    HANDLE srv = CreateNamedPipeA(pipe_name, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  3, 256, 256, 5000, &psa);
    LocalFree(psd);
    if (srv == INVALID_HANDLE_VALUE) return 101;

    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (!ev) { CloseHandle(srv); return 102; }
    SetEvent(ev);
    CloseHandle(ev);

    DWORD lvls[3] = { 99, 99, 99 };
    for (int i = 0; i < 3; i++) {
        if (!ConnectNamedPipe(srv, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(srv);
            return 110 + i;
        }
        BYTE b = 0; DWORD rd = 0;
        if (!ReadFile(srv, &b, 1, &rd, NULL) || rd != 1) {
            DisconnectNamedPipe(srv); CloseHandle(srv); return 120 + i;
        }
        if (!ImpersonateNamedPipeClient(srv)) {
            DisconnectNamedPipe(srv); CloseHandle(srv); return 130 + i;
        }
        HANDLE tt = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
            lvls[i] = query_tok_dword(tt, TokenImpersonationLevel);
            CloseHandle(tt);
        }
        RevertToSelf();
        DisconnectNamedPipe(srv);
    }
    CloseHandle(srv);
    if (lvls[0] != SecurityIdentification) { fprintf(stderr, "wr0-child: wr1+n1 lvl=%lu want 1\n", (unsigned long)lvls[0]); return 140; }
    if (lvls[1] != SecurityIdentification) { fprintf(stderr, "wr0-child: wr0+n1 lvl=%lu want 1\n", (unsigned long)lvls[1]); return 141; }
    if (lvls[2] != SecurityImpersonation)  { fprintf(stderr, "wr0-child: wr1+n0 lvl=%lu want 2\n", (unsigned long)lvls[2]); return 142; }
    return 0;
}

static void test_review_2665_fixes(HANDLE proc_tok, const WCHAR *dir, HANDLE hi_child_proc, DWORD hi_child_pid, DWORD hi_child_tid)
{
    WCHAR exe[MAX_PATH], cmd[512];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    DWORD pid = GetCurrentProcessId();

    /* --- Finding 1: default_obj_il for remote Low-IL process/thread & Low-IL token DuplicateHandle widening --- */
    {
        HANDLE low_prim = NULL, low_imp = NULL;
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &low_prim) && low_prim, "F1 low_prim");
        if (low_prim) set_tok_il(low_prim, SECURITY_MANDATORY_LOW_RID);
        CHECK(DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low_imp) && low_imp, "F1 low_imp");
        if (low_imp) set_tok_il(low_imp, SECURITY_MANDATORY_LOW_RID);

        swprintf(cmd, 512, L"\"%ls\" --sleep", exe);
        STARTUPINFOW si; PROCESS_INFORMATION lpi;
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&lpi, 0, sizeof lpi);
        if (low_prim && low_imp && CreateProcessAsUserW(low_prim, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &lpi)) {
            HANDLE low_ro = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), low_prim, GetCurrentProcess(), &low_ro, TOKEN_QUERY, FALSE, 0) && low_ro, "F1 low_ro");
            CHECK(SetThreadToken(NULL, low_imp), "F1 impersonate low_imp");

            /* Low-IL caller opening its unlabeled Low-IL remote child process & thread must SUCCEED */
            HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, lpi.dwProcessId);
            CHECK(hp != NULL, "F1 Low-IL OpenProcess(Low-IL child) succeeds");
            if (hp) CloseHandle(hp);
            HANDLE ht = OpenThread(THREAD_ALL_ACCESS, FALSE, lpi.dwThreadId);
            CHECK(ht != NULL, "F1 Low-IL OpenThread(Low-IL child) succeeds");
            if (ht) CloseHandle(ht);

            /* Low-IL caller widening a TOKEN_QUERY handle to a Low-IL token via DuplicateHandle must SUCCEED */
            if (low_ro) {
                HANDLE widened = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), low_ro, GetCurrentProcess(), &widened, TOKEN_ALL_ACCESS, FALSE, 0) && widened,
                      "F1 Low-IL DuplicateHandle widen Low-IL token succeeds");
                if (widened) CloseHandle(widened);
            }

            RevertToSelf();
            if (low_ro) CloseHandle(low_ro);
            TerminateProcess(lpi.hProcess, 0);
            WaitForSingleObject(lpi.hProcess, 5000);
            CloseHandle(lpi.hThread);
            CloseHandle(lpi.hProcess);
        } else {
            CHECK(FALSE, "F1 spawn Low-IL child");
        }
        if (low_imp) CloseHandle(low_imp);
        if (low_prim) CloseHandle(low_prim);
    }

    /* --- Finding 2: no_xattr filesystem (tmpfs /dev/shm) must still enforce Low-IL NO_WRITE_UP & SecurityIdentification on 2nd+ opens --- */
    {
        WCHAR nox_path[MAX_PATH];
        wsprintfW(nox_path, L"Z:\\dev\\shm\\h45_siw01_noxattr_%lu.txt", (unsigned long)pid);
        HANDLE hf = CreateFileW(nox_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            CloseHandle(hf);
            /* 1st open while elevated marks /dev/shm dev as no_xattr */
            hf = CreateFileW(nox_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

            /* 2nd open while Low-IL: GENERIC_WRITE & WRITE_DAC must STILL be denied */
            HANDLE low_imp = NULL;
            if (DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low_imp) &&
                set_tok_il(low_imp, SECURITY_MANDATORY_LOW_RID) && SetThreadToken(NULL, low_imp)) {
                HANDLE h2 = CreateFileW(nox_path, WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                      "F2 no_xattr 2nd open WRITE_DAC denied under Low-IL (h=%p gle=%lu)", h2, (unsigned long)GetLastError());
                if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
                RevertToSelf();
            }
            if (low_imp) CloseHandle(low_imp);

            /* 3rd open while SecurityIdentification: GENERIC_READ must STILL be denied */
            HANDLE id_imp = NULL;
            if (DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &id_imp) &&
                SetThreadToken(NULL, id_imp)) {
                HANDLE h3 = CreateFileW(nox_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(h3 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                      "F2 no_xattr 3rd open denied under SecurityIdentification (h=%p gle=%lu)", h3, (unsigned long)GetLastError());
                if (h3 != INVALID_HANDLE_VALUE) CloseHandle(h3);
                RevertToSelf();
            }
            if (id_imp) CloseHandle(id_imp);
            DeleteFileW(nox_path);
        }
    }

    /* --- Finding 3: OpenThread & NtGetNextThread/NtGetNextProcess ACCESS_SYSTEM_SECURITY / explicit_rights MIC --- */
    if (hi_child_pid && hi_child_tid) {
        HANDLE med_imp = NULL;
        CHECK(DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &med_imp) && med_imp, "F3 med_imp");
        if (med_imp) {
            CHECK(set_tok_il(med_imp, SECURITY_MANDATORY_MEDIUM_RID), "F3 set med_imp Medium IL");
            CHECK(set_tok_priv(med_imp, 8 /* SeSecurityPrivilege */, TRUE), "F3 enable SeSecurityPrivilege on med_imp");
            CHECK(SetThreadToken(NULL, med_imp), "F3 impersonate med_imp");

            const DWORD thr_bad[] = {
                ACCESS_SYSTEM_SECURITY | THREAD_QUERY_LIMITED_INFORMATION,
                MAXIMUM_ALLOWED | WRITE_DAC,
                MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY
            };
            for (size_t i = 0; i < sizeof(thr_bad) / sizeof(thr_bad[0]); i++) {
                SetLastError(0);
                HANDLE ht = OpenThread(thr_bad[i], FALSE, hi_child_tid);
                CHECK(ht == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                      "F3 Medium-IL OpenThread(mask=%#lx) on High-IL thread denied (ht=%p gle=%lu)",
                      (unsigned long)thr_bad[i], ht, (unsigned long)GetLastError());
                if (ht) CloseHandle(ht);
            }

            HMODULE nt = GetModuleHandleA("ntdll.dll");
            pNtGetNextProcess fnNextP = nt ? (pNtGetNextProcess)(void *)GetProcAddress(nt, "NtGetNextProcess") : NULL;
            pNtGetNextThread  fnNextT = nt ? (pNtGetNextThread)(void *)GetProcAddress(nt, "NtGetNextThread") : NULL;
            if (fnNextP) {
                HANDLE cur = NULL, nxt = NULL;
                BOOL saw_hi = FALSE;
                for (int it = 0; it < 256 && fnNextP(cur, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY, 0, 0, &nxt) == 0; it++) {
                    if (cur) CloseHandle(cur);
                    cur = nxt;
                    if (GetProcessId(cur) == hi_child_pid) saw_hi = TRUE;
                }
                if (cur) CloseHandle(cur);
                CHECK(!saw_hi, "F3 NtGetNextProcess(MAXIMUM_ALLOWED|ACCESS_SYSTEM_SECURITY) must skip High-IL child");
            }
            if (fnNextT && hi_child_proc) {
                HANDLE th = NULL;
                LONG st = fnNextT(hi_child_proc, NULL, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY, 0, 0, &th);
                CHECK(st != 0 && th == NULL, "F3 NtGetNextThread(MAXIMUM_ALLOWED|ACCESS_SYSTEM_SECURITY) denied on High-IL child (st=%#lx)", (unsigned long)st);
                if (th) CloseHandle(th);
            }

            RevertToSelf();
            CloseHandle(med_imp);
        }
    }

    /* --- Finding 4: (write_restricted=1, nrestrict=0) cannot escalate to (nrestrict>0) in PAT or impersonation --- */
    {
        BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD wd_sz = sizeof wd;
        CreateWellKnownSid(WinWorldSid, NULL, wd, &wd_sz);
        SID_AND_ATTRIBUTES one[1] = { { wd, 0 } };

        HANDLE wr0_prim = NULL, wr1_n1_prim = NULL, wr0_n1_prim = NULL;
        HANDLE wr0_imp = NULL, wr1_n1_imp = NULL, wr0_n1_imp = NULL;
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED, 0, NULL, 0, NULL, 0, NULL, &wr0_prim) && wr0_prim, "F4 wr0_prim");
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED, 0, NULL, 0, NULL, 1, one, &wr1_n1_prim) && wr1_n1_prim, "F4 wr1_n1_prim");
        CHECK(CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, one, &wr0_n1_prim) && wr0_n1_prim, "F4 wr0_n1_prim");

        if (wr0_prim && wr1_n1_prim && wr0_n1_prim) {
            set_tok_il(wr0_prim,    SECURITY_MANDATORY_MEDIUM_RID);
            set_tok_il(wr1_n1_prim, SECURITY_MANDATORY_MEDIUM_RID);
            set_tok_il(wr0_n1_prim, SECURITY_MANDATORY_MEDIUM_RID);
            DuplicateTokenEx(wr0_prim,    TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &wr0_imp);
            DuplicateTokenEx(wr1_n1_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &wr1_n1_imp);
            DuplicateTokenEx(wr0_n1_prim, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &wr0_n1_imp);

            /* PAT check: impersonating wr0_imp must NOT assign wr1_n1_prim or wr0_n1_prim without LUID 3 */
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            pNtSetInformationProcess fnSetInfo = nt ? (pNtSetInformationProcess)(void *)GetProcAddress(nt, "NtSetInformationProcess") : NULL;
            if (fnSetInfo && wr0_imp && SetThreadToken(NULL, wr0_imp)) {
                TEST_PROCESS_ACCESS_TOKEN p1 = { wr1_n1_prim, NULL };
                TEST_PROCESS_ACCESS_TOKEN p2 = { wr0_n1_prim, NULL };
                CHECK((ULONG)fnSetInfo(GetCurrentProcess(), 9, &p1, sizeof p1) == 0xC0000061u, "F4 PAT (WR=1,n=0)->(WR=1,n=1) denied");
                CHECK((ULONG)fnSetInfo(GetCurrentProcess(), 9, &p2, sizeof p2) == 0xC0000061u, "F4 PAT (WR=1,n=0)->(WR=0,n=1) denied");
                RevertToSelf();
            }

            /* Impersonation downgrade check in child running as wr0_prim */
            char pipe_name[128], ev_name[128];
            snprintf(pipe_name, sizeof pipe_name, "\\\\.\\pipe\\h46_f4_wr0_%lu", (unsigned long)pid);
            snprintf(ev_name,   sizeof ev_name,   "Local\\h46_f4_wr0_ev_%lu",   (unsigned long)pid);
            PSECURITY_DESCRIPTOR esd = NULL;
            ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)S:(ML;;NW;;;ME)", SDDL_REVISION_1, &esd, NULL);
            SECURITY_ATTRIBUTES esa = { sizeof esa, esd, FALSE };
            HANDLE ev = CreateEventA(&esa, TRUE, FALSE, ev_name);
            if (esd) LocalFree(esd);

            swprintf(cmd, 512, L"\"%ls\" --wr0-child %hs %hs", exe, pipe_name, ev_name);
            STARTUPINFOW si; PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            memset(&pi, 0, sizeof pi);
            if (wr0_imp && wr1_n1_imp && wr0_n1_imp &&
                CreateProcessAsUserW(wr0_prim, exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "F4 wr0-child ready");
                connect_and_poke_pipe(pipe_name, wr1_n1_imp);
                connect_and_poke_pipe(pipe_name, wr0_n1_imp);
                connect_and_poke_pipe(pipe_name, wr0_imp);
                CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "F4 wr0-child exit");
                DWORD code = 99;
                GetExitCodeProcess(pi.hProcess, &code);
                CHECK(code == 0, "F4 wr0-child exit=%lu (want 0)", (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                CHECK(FALSE, "F4 spawn wr0-child gle=%lu", (unsigned long)GetLastError());
            }
            if (ev) CloseHandle(ev);
        }
        if (wr0_imp) CloseHandle(wr0_imp);
        if (wr1_n1_imp) CloseHandle(wr1_n1_imp);
        if (wr0_n1_imp) CloseHandle(wr0_n1_imp);
        if (wr0_prim) CloseHandle(wr0_prim);
        if (wr1_n1_prim) CloseHandle(wr1_n1_prim);
        if (wr0_n1_prim) CloseHandle(wr0_n1_prim);
    }

    /* --- Finding 5: Untrusted-IL (0) AppContainer token MUST NOT be promoted to Medium IL --- */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        pNtCreateLowBoxToken fnLowBox = nt ? (pNtCreateLowBoxToken)(void *)GetProcAddress(nt, "NtCreateLowBoxToken") : NULL;
        PSID pkg = NULL;
        ConvertStringSidToSidW(L"S-1-15-2-1440-9-8-7-6-5-9", &pkg);

        WCHAR f_low_ac[MAX_PATH];
        wsprintfW(f_low_ac, L"%sh46_f5_low_ac_%lu.txt", dir, (unsigned long)pid);
        DeleteFileW(f_low_ac);
        PSECURITY_DESCRIPTOR sd_low_ac = NULL;
        ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)(A;;FA;;;AC)S:(ML;;NW;;;LW)",
                                                             SDDL_REVISION_1, &sd_low_ac, NULL);
        SECURITY_ATTRIBUTES sa_low_ac = { sizeof sa_low_ac, sd_low_ac, FALSE };
        HANDLE hf = CreateFileW(f_low_ac, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                &sa_low_ac, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        HANDLE unt = NULL, lb_unt = NULL, lb_unt_imp = NULL;
        if (fnLowBox && pkg && CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &unt) &&
            fnLowBox(&lb_unt, unt, TOKEN_ALL_ACCESS, NULL, pkg, 0, NULL, 0, NULL) == 0 && lb_unt &&
            set_tok_il(lb_unt, SECURITY_MANDATORY_UNTRUSTED_RID) &&
            DuplicateTokenEx(lb_unt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &lb_unt_imp) &&
            SetThreadToken(NULL, lb_unt_imp)) {
            /* Read allowed (Low label has NO_WRITE_UP only), but write & WRITE_DAC & SetFileSecurity MUST be DENIED */
            HANDLE hr = CreateFileW(f_low_ac, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hr != INVALID_HANDLE_VALUE, "F5 Untrusted AC read Low-IL AC file succeeds");
            if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);

            HANDLE hw = CreateFileW(f_low_ac, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "F5 Untrusted AC GENERIC_WRITE on Low-IL AC file denied (hw=%p gle=%lu)", hw, (unsigned long)GetLastError());
            if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);

            HANDLE hwd = CreateFileW(f_low_ac, WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hwd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "F5 Untrusted AC WRITE_DAC on Low-IL AC file denied (hwd=%p gle=%lu)", hwd, (unsigned long)GetLastError());
            if (hwd != INVALID_HANDLE_VALUE) CloseHandle(hwd);

            SetLastError(0);
            CHECK(!SetFileSecurityW(f_low_ac, DACL_SECURITY_INFORMATION, sd_low_ac) && GetLastError() == ERROR_ACCESS_DENIED,
                  "F5 Untrusted AC SetFileSecurityW on Low-IL AC file denied (gle=%lu)", (unsigned long)GetLastError());

            RevertToSelf();
        } else {
            CHECK(FALSE, "F5 setup Untrusted AC token");
        }
        if (lb_unt_imp) CloseHandle(lb_unt_imp);
        if (lb_unt) CloseHandle(lb_unt);
        if (unt) CloseHandle(unt);
        if (sd_low_ac) LocalFree(sd_low_ac);
        if (pkg) LocalFree(pkg);
        DeleteFileW(f_low_ac);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--sleep") == 0)
        return run_child_sleep();
    if (argc >= 4 && strcmp(argv[1], "--ac-cap-child") == 0)
        return run_ac_cap_child(argv[2], argv[3]);
    if (argc >= 4 && strcmp(argv[1], "--wr-child") == 0)
        return run_wr_child(argv[2], argv[3]);
    if (argc >= 4 && strcmp(argv[1], "--wr0-child") == 0)
        return run_wr0_child(argv[2], argv[3]);

    HANDLE proc_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok) && proc_tok, "OpenProcessToken");
    if (!proc_tok) return 1;

    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);

    /* Spawn a High-IL sleeper child for cross-process OpenProcess MIC & SecurityIdentification tests */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --sleep", exe);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    DWORD child_pid = 0, child_tid = 0;
    if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        child_pid = pi.dwProcessId;
        child_tid = pi.dwThreadId;
    }
    CHECK(child_pid != 0, "spawn High-IL target child");

    test_h45_siw01_mic_no_write_up(proc_tok, dir, child_pid);
    test_h46_abi01_identification_bypass(proc_tok, dir, child_pid);
    test_h46_abi02_process_access_token(proc_tok);
    test_h46_sib03_untrusted_lowbox(proc_tok);
    test_h46_sib04_downgrade_edges(proc_tok);
    test_review_2665_fixes(proc_tok, dir, pi.hProcess, child_pid, child_tid);

    if (pi.hProcess) {
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(proc_tok);

    printf("test_h45_p0_siw01_sec_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail) {
        fprintf(stderr, "TEST_H45_P0_SIW01_SEC_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H45_P0_SIW01_SEC_1440 OK\n");
    return 0;
}
