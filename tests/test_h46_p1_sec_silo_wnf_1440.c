/*
 * Regression tests for Bug Hunt 46 P0/P1:
 *   1. H46-ABI-02 (P0): SaferiReplaceProcessThreadTokens enforces SeAssignPrimaryTokenPrivilege
 *      (LUID 3) or strict token subset validation (blocking Low-IL/restricted self-escalation and
 *      unprivileged cross-account swaps) and applies SeImpersonatePrivilege SecurityIdentification
 *      downgrade on both local thread and remote child thread token installation.
 *   2. H46-ABI-04 (P1): CreateAppSiloToken probes & validates appSiloSid (S-1-15-2-*, rejecting
 *      NULL/bad/non-AppSilo/S-1-15-2-1/RO/unmapped) and constructs a Low-IL restricted AppContainer
 *      token bound to appSiloSid (preventing AppSilo-to-AppSilo SID forging).
 *   3. H46-ABI-05 (P1): NtCreateWnfStateName persists self-relative SDs (DACL/SACL/MIC + defaults)
 *      and enforces DACL/MIC across NtQueryWnfStateData, NtQueryWnfStateNameInformation,
 *      NtUpdateWnfStateData, NtDeleteWnfStateData, NtDeleteWnfStateName, and NtSubscribeWnfStateChange.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <winsafer.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL[%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef BOOL (WINAPI *pSaferiReplaceProcessThreadTokens)(HANDLE, HANDLE, HANDLE);
typedef BOOL (WINAPI *pCreateAppSiloToken)(HANDLE, const void *, HANDLE *);
typedef NTSTATUS_ (WINAPI *pNtCreateWnfStateName)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
typedef NTSTATUS_ (WINAPI *pNtQueryWnfStateData)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtQueryWnfStateNameInformation)(const uint64_t *, ULONG, const void *, void *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtUpdateWnfStateData)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtDeleteWnfStateData)(const uint64_t *, const void *);
typedef NTSTATUS_ (WINAPI *pNtDeleteWnfStateName)(const uint64_t *);
typedef NTSTATUS_ (WINAPI *pNtSubscribeWnfStateChange)(const uint64_t *, ULONG, ULONG, uint64_t *);
typedef NTSTATUS_ (WINAPI *pNtUnsubscribeWnfStateChange)(const uint64_t *);
typedef NTSTATUS_ (WINAPI *pRtlTestAndPublishWnfStateData)(uint64_t, const void *, const void *, ULONG, const void *, ULONG);

static DWORD query_tok_dword(HANDLE tok, TOKEN_INFORMATION_CLASS cls)
{
    DWORD val = 0, need = 0;
    if (!GetTokenInformation(tok, cls, &val, sizeof(val), &need))
        return 0xDEADBEEFu;
    return val;
}

static BYTE query_tok_bool(HANDLE tok, TOKEN_INFORMATION_CLASS cls)
{
    BYTE val = 0xFF;
    DWORD need = 0;
    if (!GetTokenInformation(tok, cls, &val, sizeof(val), &need))
        return 0xFF;
    return val;
}

static DWORD query_tok_il(HANDLE tok)
{
    BYTE buf[256];
    DWORD need = 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &need))
        return 0xFFFFFFFFu;
    TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)buf;
    if (!tml->Label.Sid || !IsValidSid(tml->Label.Sid)) return 0xFFFFFFFFu;
    UCHAR cnt = *GetSidSubAuthorityCount(tml->Label.Sid);
    if (cnt < 1) return 0xFFFFFFFFu;
    return *GetSidSubAuthority(tml->Label.Sid, cnt - 1);
}

static DWORD query_tok_priv_count(HANDLE tok)
{
    BYTE buf[4096];
    DWORD need = 0;
    if (!GetTokenInformation(tok, TokenPrivileges, buf, sizeof(buf), &need))
        return 0xFFFFFFFFu;
    return ((TOKEN_PRIVILEGES *)buf)->PrivilegeCount;
}

static void build_app_silo_sid(BYTE out[40], DWORD r1, DWORD r2)
{
    /* S-1-15-2-r1-r2-3003-4004-5005-6006-7007 (8 subauths) */
    static const DWORD tail[5] = { 3003u, 4004u, 5005u, 6006u, 7007u };
    memset(out, 0, 40);
    out[0] = 1;  /* Revision */
    out[1] = 8;  /* SubAuthorityCount */
    out[7] = 15; /* SECURITY_APP_PACKAGE_AUTHORITY */
    DWORD subs[8] = { 2u, r1, r2, tail[0], tail[1], tail[2], tail[3], tail[4] };
    memcpy(out + 8, subs, sizeof(subs));
}

static int run_child_mode(const WCHAR *mode)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", exe, mode);
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessW %ls gle=%lu", mode, (unsigned long)GetLastError());
        return 1;
    }
    CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "Wait child %ls", mode);
    DWORD rc = 99;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(rc == 0, "child %ls exit=%lu", mode, (unsigned long)rc);
    return (int)rc;
}

static int child_safer_escalate(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pSaferiReplaceProcessThreadTokens fn_repl =
        (pSaferiReplaceProcessThreadTokens)GetProcAddress(adv, "SaferiReplaceProcessThreadTokens");
    CHECK(fn_repl != NULL, "child SaferiReplaceProcessThreadTokens");
    if (!fn_repl) return 1;

    HANDLE cur_pt = NULL, orig_dup = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &cur_pt) && cur_pt, "OpenProcessToken");
    CHECK(DuplicateTokenEx(cur_pt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &orig_dup) && orig_dup,
          "DuplicateTokenEx orig");

    SAFER_LEVEL_HANDLE hCons = NULL, hUntr = NULL;
    HANDLE tCons = NULL, tUntr = NULL;
    CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_CONSTRAINED, SAFER_LEVEL_OPEN, &hCons, NULL), "SaferCreate CONSTRAINED");
    CHECK(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_UNTRUSTED, SAFER_LEVEL_OPEN, &hUntr, NULL), "SaferCreate UNTRUSTED");
    CHECK(SaferComputeTokenFromLevel(hCons, cur_pt, &tCons, 0, NULL) && tCons, "SaferCompute CONSTRAINED");
    CHECK(SaferComputeTokenFromLevel(hUntr, cur_pt, &tUntr, 0, NULL) && tUntr, "SaferCompute UNTRUSTED");

    /* Legitimate down-scope to CONSTRAINED (Low IL) must succeed without SeAssignPrimaryTokenPrivilege */
    CHECK(fn_repl(tCons, GetCurrentProcess(), GetCurrentThread()), "down-scope self to CONSTRAINED gle=%lu", (unsigned long)GetLastError());

    HANDLE after_low = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &after_low) && after_low, "OpenProcessToken after low");
    CHECK(query_tok_il(after_low) == 0x1000u, "after low IL=0x%lx", (unsigned long)query_tok_il(after_low));
    CloseHandle(after_low);

    /* H46-ABI-02: attempting to adopt saved unrestricted orig_dup must fail with ERROR_PRIVILEGE_NOT_HELD */
    SetLastError(0);
    CHECK(!fn_repl(orig_dup, GetCurrentProcess(), GetCurrentThread()) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "self-escalation to orig_dup blocked gle=%lu", (unsigned long)GetLastError());

    /* Verify process primary token remained Low IL */
    after_low = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &after_low) && after_low, "OpenProcessToken still low");
    CHECK(query_tok_il(after_low) == 0x1000u, "still low IL=0x%lx", (unsigned long)query_tok_il(after_low));
    CloseHandle(after_low);

    /* Suspended grandchild: Low-IL caller cannot assign higher-IL orig_dup to child either */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child_noop", exe);
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        SetLastError(0);
        CHECK(!fn_repl(orig_dup, pi.hProcess, pi.hThread) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "remote escalation to orig_dup blocked gle=%lu", (unsigned long)GetLastError());
        /* Further down-scoping child from Low -> Untrusted must still work */
        CHECK(fn_repl(tUntr, pi.hProcess, pi.hThread), "remote down-scope Low->Untrusted gle=%lu", (unsigned long)GetLastError());
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "CreateProcessW suspended grandchild gle=%lu", (unsigned long)GetLastError());
    }

    /* Further down-scoping self Low -> Untrusted must still work */
    CHECK(fn_repl(tUntr, GetCurrentProcess(), GetCurrentThread()), "self down-scope Low->Untrusted gle=%lu", (unsigned long)GetLastError());

    CloseHandle(tUntr);
    CloseHandle(tCons);
    SaferCloseLevel(hUntr);
    SaferCloseLevel(hCons);
    CloseHandle(orig_dup);
    CloseHandle(cur_pt);
    return g_fails ? 1 : 0;
}

static int child_safer_imp_downgrade(void)
{
    /* Started under SYSTEM token: holds SeAssignPrimaryTokenPrivilege (3) and SeImpersonatePrivilege (29). */
    /* Also verify LocalSystem/SYSTEM token (IL 16384) can create & delete a System-IL WNF state (review #2). */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        pNtCreateWnfStateName fnCr = (pNtCreateWnfStateName)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
        pNtDeleteWnfStateName fnDn = (pNtDeleteWnfStateName)(void *)GetProcAddress(nt, "NtDeleteWnfStateName");
        PSECURITY_DESCRIPTOR sd_si = NULL;
        if (fnCr && fnDn && ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GA;;;SY)S:(ML;;NW;;;SI)", SDDL_REVISION_1, &sd_si, NULL) && sd_si) {
            uint64_t sn = 0;
            CHECK(fnCr(&sn, 3, 0, FALSE, NULL, 256, sd_si) == 0 && sn != 0, "SYSTEM create SI-labeled WNF");
            if (sn) CHECK(fnDn(&sn) == 0, "SYSTEM delete SI-labeled WNF");
            LocalFree(sd_si);
        }
    }
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pSaferiReplaceProcessThreadTokens fn_repl =
        (pSaferiReplaceProcessThreadTokens)GetProcAddress(adv, "SaferiReplaceProcessThreadTokens");
    CHECK(fn_repl != NULL, "sys child SaferiReplaceProcessThreadTokens");
    if (!fn_repl) return 1;

    HANDLE pt = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &pt) && pt,
          "sys child OpenProcessToken");

    /* Enable SeAssignPrimaryTokenPrivilege (3), disable SeImpersonatePrivilege (29). */
    struct { DWORD cnt; LUID_AND_ATTRIBUTES p[2]; } tp;
    tp.cnt = 2;
    tp.p[0].Luid.LowPart = 3;  tp.p[0].Luid.HighPart = 0; tp.p[0].Attributes = SE_PRIVILEGE_ENABLED;
    tp.p[1].Luid.LowPart = 29; tp.p[1].Luid.HighPart = 0; tp.p[1].Attributes = 0;
    CHECK(AdjustTokenPrivileges(pt, FALSE, (PTOKEN_PRIVILEGES)&tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
          "sys child AdjustTokenPrivileges gle=%lu", (unsigned long)GetLastError());

    HANDLE t_ls = NULL;
    CHECK(LogonUserW(L"LocalService", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_ls) && t_ls,
          "sys child LogonUserW LocalService gle=%lu", (unsigned long)GetLastError());
    if (t_ls) {
        /* 1. Remote suspended child: primary replace allowed (LUID 3 enabled), thread imp MUST downgrade to SecurityIdentification (1) because LUID 29 is disabled and accounts differ! */
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child_noop", exe);
        STARTUPINFOW si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
              "sys child CreateProcessW suspended gle=%lu", (unsigned long)GetLastError());
        if (pi.hProcess) {
            CHECK(fn_repl(t_ls, pi.hProcess, pi.hThread), "sys child SaferiReplace remote gle=%lu", (unsigned long)GetLastError());
            HANDLE ctt = NULL;
            CHECK(OpenThreadToken(pi.hThread, TOKEN_QUERY, TRUE, &ctt) && ctt, "sys child OpenThreadToken remote");
            if (ctt) {
                DWORD lvl = query_tok_dword(ctt, TokenImpersonationLevel);
                CHECK(lvl == SecurityIdentification,
                      "H46-ABI-02 remote thread imp downgraded without SeImpersonate: lvl=%lu (want 1)", (unsigned long)lvl);
                CloseHandle(ctt);
            }
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        /* 2. Self process while impersonating: LUID 3 enabled on process token (also keep thread impersonation matching LUID 3 / no LUID 29). */
        CHECK(ImpersonateSelf(SecurityImpersonation), "sys child ImpersonateSelf");
        CHECK(fn_repl(t_ls, GetCurrentProcess(), GetCurrentThread()), "sys child SaferiReplace self gle=%lu", (unsigned long)GetLastError());
        HANDLE stt = NULL;
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &stt) && stt, "sys child OpenThreadToken self");
        if (stt) {
            DWORD lvl = query_tok_dword(stt, TokenImpersonationLevel);
            CHECK(lvl == SecurityIdentification,
                  "H46-ABI-02 self thread imp downgraded without SeImpersonate: lvl=%lu (want 1)", (unsigned long)lvl);
            CloseHandle(stt);
        }
        RevertToSelf();
        CloseHandle(t_ls);
    }
    CloseHandle(pt);
    return g_fails ? 1 : 0;
}

/* ---- 1. H46-ABI-02: SaferiReplaceProcessThreadTokens ---- */
static void test_safer_replace(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pSaferiReplaceProcessThreadTokens fn_repl =
        (pSaferiReplaceProcessThreadTokens)GetProcAddress(adv, "SaferiReplaceProcessThreadTokens");
    CHECK(fn_repl != NULL, "SaferiReplaceProcessThreadTokens export");
    if (!fn_repl) return;

    /* Unprivileged cross-account replace (Admin without SeAssignPrimaryTokenPrivilege -> SYSTEM) must fail */
    HANDLE t_sys = NULL;
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_sys) && t_sys,
          "LogonUserW System gle=%lu", (unsigned long)GetLastError());
    if (t_sys) {
        SetLastError(0);
        CHECK(!fn_repl(t_sys, GetCurrentProcess(), GetCurrentThread()) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "unprivileged cross-account SYSTEM replace blocked gle=%lu", (unsigned long)GetLastError());

        /* Spawn SYSTEM child to test LUID 3 enabled + LUID 29 disabled impersonation downgrade */
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child_safer_imp_downgrade", exe);
        STARTUPINFOW si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessAsUserW(t_sys, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "CreateProcessAsUserW System child gle=%lu", (unsigned long)GetLastError());
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait sys child");
            DWORD rc = 99;
            GetExitCodeProcess(pi.hProcess, &rc);
            CHECK(rc == 0, "child_safer_imp_downgrade exit=%lu", (unsigned long)rc);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(t_sys);
    }

    /* Isolated child: Low-IL self/remote escalation blocked */
    run_child_mode(L"child_safer_escalate");
}

/* ---- 2. H46-ABI-04: CreateAppSiloToken ---- */
static void test_app_silo_token(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pCreateAppSiloToken fn_silo = kb ? (pCreateAppSiloToken)(void *)GetProcAddress(kb, "CreateAppSiloToken") : NULL;
    CHECK(fn_silo != NULL, "CreateAppSiloToken export");
    if (!fn_silo) return;

    BYTE silo_sid1[40], silo_sid2[40];
    build_app_silo_sid(silo_sid1, 1001u, 2002u);
    build_app_silo_sid(silo_sid2, 9001u, 9002u);
    BYTE everyone_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };            /* S-1-1-0 */
    BYTE all_pkg_sid[16]  = { 1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0 }; /* S-1-15-2-1 */
    BYTE all_rpkg_sid[16] = { 1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 2, 0, 0, 0 }; /* S-1-15-2-2 */
    BYTE bad_rev_sid[16]  = { 2, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 99, 0, 0, 0 };

    HANDLE base_tok = NULL, ro_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &base_tok) && base_tok, "OpenProcessToken dup");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ro_tok) && ro_tok, "OpenProcessToken query-only");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc RO/NA");

    HANDLE out = (HANDLE)(INT_PTR)0x1234;
    SetLastError(0);
    CHECK(!fn_silo(base_tok, silo_sid1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL out");
    SetLastError(0);
    CHECK(!fn_silo(base_tok, silo_sid1, (HANDLE *)ro_page) && GetLastError() == ERROR_NOACCESS, "RO out gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(base_tok, NULL, &out) && out == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "NULL sid gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(base_tok, na_page, &out) && out == NULL && GetLastError() == ERROR_NOACCESS, "NA sid gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(base_tok, bad_rev_sid, &out) && out == NULL && GetLastError() == ERROR_INVALID_SID, "bad rev sid gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(base_tok, everyone_sid, &out) && out == NULL && GetLastError() == ERROR_INVALID_SID, "Everyone sid rejected gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(base_tok, all_pkg_sid, &out) && out == NULL && GetLastError() == ERROR_INVALID_SID, "S-1-15-2-1 rejected gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(base_tok, all_rpkg_sid, &out) && out == NULL && GetLastError() == ERROR_INVALID_SID, "S-1-15-2-2 rejected gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(NULL, silo_sid1, &out) && out == NULL && GetLastError() == ERROR_INVALID_HANDLE, "NULL base token gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fn_silo(ro_tok, silo_sid1, &out) && out == NULL && GetLastError() == ERROR_ACCESS_DENIED, "query-only base token gle=%lu", (unsigned long)GetLastError());

    /* Valid CreateAppSiloToken must return a Low-IL restricted AppContainer primary token bound to silo_sid1 */
    HANDLE hSilo = NULL;
    CHECK(fn_silo(base_tok, silo_sid1, &hSilo) && hSilo != NULL, "CreateAppSiloToken valid gle=%lu", (unsigned long)GetLastError());
    if (hSilo) {
        CHECK(query_tok_dword(hSilo, TokenType) == TokenPrimary, "AppSilo TokenType=%lu", (unsigned long)query_tok_dword(hSilo, TokenType));
        CHECK(query_tok_dword(hSilo, TokenIsAppContainer) == 1u, "AppSilo IsAppContainer=%lu", (unsigned long)query_tok_dword(hSilo, TokenIsAppContainer));
        CHECK(query_tok_bool(hSilo, TokenHasRestrictions) == 1u, "AppSilo HasRestrictions=%u", (unsigned)query_tok_bool(hSilo, TokenHasRestrictions));
        CHECK(query_tok_dword(hSilo, TokenElevation) == 0u, "AppSilo Elevation=%lu", (unsigned long)query_tok_dword(hSilo, TokenElevation));
        CHECK(query_tok_il(hSilo) == 0x1000u, "AppSilo IL=0x%lx (want 0x1000)", (unsigned long)query_tok_il(hSilo));
        CHECK(query_tok_priv_count(hSilo) == 0u, "AppSilo privs=%lu (want 0)", (unsigned long)query_tok_priv_count(hSilo));

        BYTE acbuf[256];
        DWORD need = 0;
        CHECK(GetTokenInformation(hSilo, TokenAppContainerSid, acbuf, sizeof(acbuf), &need), "GetTokenInformation AppContainerSid");
        TOKEN_APPCONTAINER_INFORMATION *tai = (TOKEN_APPCONTAINER_INFORMATION *)acbuf;
        CHECK(tai->TokenAppContainer != NULL && EqualSid(tai->TokenAppContainer, silo_sid1), "AppSilo SID matches silo_sid1");

        /* AppSilo token cannot forge a different AppSilo SID */
        HANDLE hForge = NULL;
        SetLastError(0);
        CHECK(!fn_silo(hSilo, silo_sid2, &hForge) && hForge == NULL && GetLastError() == ERROR_ACCESS_DENIED,
              "AppSilo cannot forge unrelated silo_sid2 gle=%lu", (unsigned long)GetLastError());
        CloseHandle(hSilo);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    CloseHandle(ro_tok);
    CloseHandle(base_tok);
}

/* ---- 3. H46-ABI-05: WNF SD persistence & DACL/MIC enforcement ---- */
static void test_wnf_sd_mic(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pNtCreateWnfStateName fnCr = (pNtCreateWnfStateName)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
    pNtQueryWnfStateData fnQr = (pNtQueryWnfStateData)(void *)GetProcAddress(nt, "NtQueryWnfStateData");
    pNtQueryWnfStateNameInformation fnQi = (pNtQueryWnfStateNameInformation)(void *)GetProcAddress(nt, "NtQueryWnfStateNameInformation");
    pNtUpdateWnfStateData fnUp = (pNtUpdateWnfStateData)(void *)GetProcAddress(nt, "NtUpdateWnfStateData");
    pNtDeleteWnfStateData fnDd = (pNtDeleteWnfStateData)(void *)GetProcAddress(nt, "NtDeleteWnfStateData");
    pNtDeleteWnfStateName fnDn = (pNtDeleteWnfStateName)(void *)GetProcAddress(nt, "NtDeleteWnfStateName");
    pNtSubscribeWnfStateChange fnSub = (pNtSubscribeWnfStateChange)(void *)GetProcAddress(nt, "NtSubscribeWnfStateChange");
    pNtUnsubscribeWnfStateChange fnUnsub = (pNtUnsubscribeWnfStateChange)(void *)GetProcAddress(nt, "NtUnsubscribeWnfStateChange");
    pRtlTestAndPublishWnfStateData fnTestPub = (pRtlTestAndPublishWnfStateData)(void *)GetProcAddress(nt, "RtlTestAndPublishWnfStateData");
    pCreateAppSiloToken fnSilo = kb ? (pCreateAppSiloToken)(void *)GetProcAddress(kb, "CreateAppSiloToken") : NULL;
    CHECK(fnCr && fnQr && fnQi && fnUp && fnDd && fnDn && fnSub && fnUnsub && fnTestPub && fnSilo, "WNF/AppSilo exports");
    if (!fnCr || !fnQr || !fnQi || !fnUp || !fnDd || !fnDn || !fnSub || !fnUnsub || !fnTestPub || !fnSilo) return;

    const NTSTATUS_ ST_DENIED = (NTSTATUS_)0xC0000022u;
    const NTSTATUS_ ST_PRIV = (NTSTATUS_)0xC0000061u;

    /* 3a. Read-only DACL: D:(A;;GR;;;WD) -> Query/QueryInfo/Subscribe succeed; Update/DeleteData/DeleteName denied */
    PSECURITY_DESCRIPTOR sd_ro = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GR;;;WD)", SDDL_REVISION_1, &sd_ro, NULL) && sd_ro, "SDDL RO");
    if (sd_ro) {
        uint64_t sn = 0;
        CHECK(fnCr(&sn, 3, 0, FALSE, NULL, 256, sd_ro) == 0 && sn != 0, "Create WNF RO");
        ULONG stamp = 0, sz = 32, info = 0;
        BYTE qbuf[32] = { 0 };
        uint64_t sub_id = 0;
        CHECK(fnQr(&sn, NULL, NULL, &stamp, qbuf, &sz) == 0, "WNF RO Query allowed");
        CHECK(fnQi(&sn, 0, NULL, &info, sizeof(info)) == 0 && info == 1u, "WNF RO QueryInfo allowed");
        CHECK(fnSub(&sn, 0, 1, &sub_id) == 0, "WNF RO Subscribe allowed");
        fnUnsub(&sn);
        const char p[] = "nope";
        CHECK(fnUp(&sn, p, sizeof(p), NULL, NULL, 0, 0) == ST_DENIED, "WNF RO Update denied");
        CHECK(fnDd(&sn, NULL) == ST_DENIED, "WNF RO DeleteData denied");
        CHECK(fnDn(&sn) == ST_DENIED, "WNF RO DeleteName denied");
        LocalFree(sd_ro);
    }

    /* 3b. Deny-all DACL: D:(D;;GA;;;WD) -> all operations denied */
    PSECURITY_DESCRIPTOR sd_deny = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(D;;GA;;;WD)", SDDL_REVISION_1, &sd_deny, NULL) && sd_deny, "SDDL deny");
    if (sd_deny) {
        uint64_t sn = 0;
        CHECK(fnCr(&sn, 3, 0, FALSE, NULL, 256, sd_deny) == 0 && sn != 0, "Create WNF deny");
        ULONG stamp = 0, sz = 32, info = 0;
        BYTE qbuf[32] = { 0 };
        uint64_t sub_id = 0;
        const char p[] = "nope";
        CHECK(fnQr(&sn, NULL, NULL, &stamp, qbuf, &sz) == ST_DENIED, "WNF deny Query denied");
        CHECK(fnQi(&sn, 0, NULL, &info, sizeof(info)) == ST_DENIED, "WNF deny QueryInfo denied");
        CHECK(fnSub(&sn, 0, 1, &sub_id) == ST_DENIED, "WNF deny Subscribe denied");
        CHECK(fnUp(&sn, p, sizeof(p), NULL, NULL, 0, 0) == ST_DENIED, "WNF deny Update denied");
        CHECK(fnDd(&sn, NULL) == ST_DENIED, "WNF deny DeleteData denied");
        CHECK(fnDn(&sn) == ST_DENIED, "WNF deny DeleteName denied");
        LocalFree(sd_deny);
    }

    /* Build a pure Low-IL token (no restricting SIDs) so MIC policy (NW vs NWNR) is tested cleanly */
    HANDLE cur_pt = NULL, tLow = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &cur_pt) && cur_pt, "OpenProcessToken for Low-IL");
    if (cur_pt) {
        CHECK(DuplicateTokenEx(cur_pt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &tLow) && tLow, "DuplicateTokenEx Low-IL");
        if (tLow) {
            BYTE low_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0x00, 0x00 }; /* S-1-16-4096 (Low IL) */
            TOKEN_MANDATORY_LABEL tml;
            tml.Label.Sid = low_sid;
            tml.Label.Attributes = SE_GROUP_INTEGRITY;
            CHECK(SetTokenInformation(tLow, TokenIntegrityLevel, &tml, sizeof(tml) + sizeof(low_sid)),
                  "SetTokenInformation Low-IL gle=%lu", (unsigned long)GetLastError());
        }
        CloseHandle(cur_pt);
    }

    /* 3c. MIC NO_WRITE_UP (High IL): Low-IL caller can read/subscribe, cannot update/delete-data/delete-name */
    PSECURITY_DESCRIPTOR sd_hi_nw = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)S:(ML;;NW;;;HI)", SDDL_REVISION_1, &sd_hi_nw, NULL) && sd_hi_nw, "SDDL HI NW");
    if (sd_hi_nw && tLow) {
        uint64_t sn = 0;
        CHECK(fnCr(&sn, 3, 0, FALSE, NULL, 256, sd_hi_nw) == 0 && sn != 0, "Create WNF HI NW");
        const char orig[] = "high_il_secret";
        CHECK(fnUp(&sn, orig, sizeof(orig), NULL, NULL, 0, 0) == 0, "High-IL Update ok");

        CHECK(ImpersonateLoggedOnUser(tLow), "Impersonate Low-IL");
        ULONG stamp = 0, sz = 32;
        BYTE qbuf[32] = { 0 };
        uint64_t sub_id = 0;
        CHECK(fnQr(&sn, NULL, NULL, &stamp, qbuf, &sz) == 0 && sz == sizeof(orig) && memcmp(qbuf, orig, sizeof(orig)) == 0,
              "Low-IL Query on NW-only HI WNF allowed");
        CHECK(fnSub(&sn, 0, 1, &sub_id) == 0, "Low-IL Subscribe on NW-only HI WNF allowed");
        fnUnsub(&sn);
        const char evil[] = "pwned";
        CHECK(fnUp(&sn, evil, sizeof(evil), NULL, NULL, 0, 0) == ST_DENIED, "Low-IL Update on HI NW denied");
        /* RtlTestAndPublishWnfStateData must check access BEFORE stamp (preventing stamp-disclosure oracle) */
        CHECK(fnTestPub(sn, NULL, evil, sizeof(evil), NULL, 9999u) == ST_DENIED,
              "Low-IL RtlTestAndPublish mismatch stamp returns ACCESS_DENIED (no stamp oracle)");
        CHECK(fnTestPub(sn, NULL, evil, sizeof(evil), NULL, stamp) == ST_DENIED,
              "Low-IL RtlTestAndPublish matching stamp returns ACCESS_DENIED");
        CHECK(fnDd(&sn, NULL) == ST_DENIED, "Low-IL DeleteData on HI NW denied");
        CHECK(fnDn(&sn) == ST_DENIED, "Low-IL DeleteName on HI NW denied");

        /* Low-IL caller also cannot stamp a High-IL label on a new WNF state without SeRelabelPrivilege */
        uint64_t sn_bad = 0;
        CHECK(fnCr(&sn_bad, 3, 0, FALSE, NULL, 256, sd_hi_nw) == ST_PRIV, "Low-IL create HI label -> PRIVILEGE_NOT_HELD");
        RevertToSelf();

        /* High-IL caller confirms data intact and deletes */
        sz = sizeof(qbuf);
        memset(qbuf, 0, sizeof(qbuf));
        CHECK(fnQr(&sn, NULL, NULL, &stamp, qbuf, &sz) == 0 && sz == sizeof(orig) && memcmp(qbuf, orig, sizeof(orig)) == 0,
              "High-IL data intact");
        CHECK(fnDn(&sn) == 0, "High-IL DeleteName ok");
        LocalFree(sd_hi_nw);
    }

    /* 3d. MIC NO_WRITE_UP | NO_READ_UP (High IL): Low-IL caller denied read, query-info, subscribe, update, delete */
    PSECURITY_DESCRIPTOR sd_hi_nwnr = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)S:(ML;;NWNR;;;HI)", SDDL_REVISION_1, &sd_hi_nwnr, NULL) && sd_hi_nwnr, "SDDL HI NWNR");
    if (sd_hi_nwnr && tLow) {
        uint64_t sn = 0;
        CHECK(fnCr(&sn, 3, 0, FALSE, NULL, 256, sd_hi_nwnr) == 0 && sn != 0, "Create WNF HI NWNR");
        const char orig[] = "top_secret";
        CHECK(fnUp(&sn, orig, sizeof(orig), NULL, NULL, 0, 0) == 0, "High-IL Update NWNR ok");

        CHECK(ImpersonateLoggedOnUser(tLow), "Impersonate Low-IL NWNR");
        ULONG stamp = 0, sz = 32, info = 0;
        BYTE qbuf[32] = { 0 };
        uint64_t sub_id = 0;
        CHECK(fnQr(&sn, NULL, NULL, &stamp, qbuf, &sz) == ST_DENIED, "Low-IL Query on HI NWNR denied");
        CHECK(fnQi(&sn, 0, NULL, &info, sizeof(info)) == ST_DENIED, "Low-IL QueryInfo on HI NWNR denied");
        CHECK(fnSub(&sn, 0, 1, &sub_id) == ST_DENIED, "Low-IL Subscribe on HI NWNR denied");
        CHECK(fnUp(&sn, orig, sizeof(orig), NULL, NULL, 0, 0) == ST_DENIED, "Low-IL Update on HI NWNR denied");
        CHECK(fnDd(&sn, NULL) == ST_DENIED, "Low-IL DeleteData on HI NWNR denied");
        CHECK(fnDn(&sn) == ST_DENIED, "Low-IL DeleteName on HI NWNR denied");
        RevertToSelf();

        CHECK(fnDn(&sn) == 0, "High-IL DeleteName NWNR ok");
        LocalFree(sd_hi_nwnr);
    }

    /* 3e. AppSilo/AppContainer isolation: default SD blocks AppSilo; explicit package SID grants only that AppSilo */
    HANDLE base_tok = NULL, hSilo1 = NULL, hSilo2 = NULL;
    BYTE silo_sid1[40], silo_sid2[40];
    build_app_silo_sid(silo_sid1, 1111u, 2222u);
    build_app_silo_sid(silo_sid2, 3333u, 4444u);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &base_tok) && base_tok, "OpenProcessToken for WNF AC");
    CHECK(fnSilo(base_tok, silo_sid1, &hSilo1) && hSilo1, "CreateAppSiloToken 1");
    CHECK(fnSilo(base_tok, silo_sid2, &hSilo2) && hSilo2, "CreateAppSiloToken 2");
    if (hSilo1 && hSilo2) {
        /* Default SD (InitializeSecurityDescriptor, no DACL) blocks AppSilo */
        SECURITY_DESCRIPTOR sd_def;
        CHECK(InitializeSecurityDescriptor(&sd_def, SECURITY_DESCRIPTOR_REVISION), "InitSD default");
        uint64_t sn_def = 0;
        CHECK(fnCr(&sn_def, 3, 0, FALSE, NULL, 256, &sd_def) == 0 && sn_def != 0, "Create WNF default SD");
        const char msg[] = "host_only";
        CHECK(fnUp(&sn_def, msg, sizeof(msg), NULL, NULL, 0, 0) == 0, "Host Update default SD ok");

        CHECK(ImpersonateLoggedOnUser(hSilo1), "Impersonate AppSilo 1");
        ULONG stamp = 0, sz = 32, info = 0;
        BYTE qbuf[32] = { 0 };
        uint64_t sub_id = 0;
        CHECK(fnQr(&sn_def, NULL, NULL, &stamp, qbuf, &sz) == ST_DENIED, "AppSilo1 Query default SD denied");
        CHECK(fnQi(&sn_def, 0, NULL, &info, sizeof(info)) == ST_DENIED, "AppSilo1 QueryInfo default SD denied");
        CHECK(fnSub(&sn_def, 0, 1, &sub_id) == ST_DENIED, "AppSilo1 Subscribe default SD denied");
        CHECK(fnUp(&sn_def, msg, sizeof(msg), NULL, NULL, 0, 0) == ST_DENIED, "AppSilo1 Update default SD denied");
        CHECK(fnDd(&sn_def, NULL) == ST_DENIED, "AppSilo1 DeleteData default SD denied");
        CHECK(fnDn(&sn_def) == ST_DENIED, "AppSilo1 DeleteName default SD denied");
        RevertToSelf();
        CHECK(fnDn(&sn_def) == 0, "Host DeleteName default SD ok");

        /* Explicit package SID grants AppSilo1, denies AppSilo2 */
        PSECURITY_DESCRIPTOR sd_silo1 = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  L"D:(A;;GA;;;WD)(A;;GA;;;S-1-15-2-1111-2222-3003-4004-5005-6006-7007)S:(ML;;NW;;;LW)",
                  SDDL_REVISION_1, &sd_silo1, NULL) && sd_silo1, "SDDL AppSilo1");
        if (sd_silo1) {
            uint64_t sn_ac = 0;
            CHECK(fnCr(&sn_ac, 3, 0, FALSE, NULL, 256, sd_silo1) == 0 && sn_ac != 0, "Create WNF AppSilo1 SD");

            CHECK(ImpersonateLoggedOnUser(hSilo2), "Impersonate AppSilo 2");
            CHECK(fnQr(&sn_ac, NULL, NULL, &stamp, qbuf, &sz) == ST_DENIED, "AppSilo2 Query denied");
            CHECK(fnUp(&sn_ac, msg, sizeof(msg), NULL, NULL, 0, 0) == ST_DENIED, "AppSilo2 Update denied");
            CHECK(fnDn(&sn_ac) == ST_DENIED, "AppSilo2 DeleteName denied");
            RevertToSelf();

            CHECK(ImpersonateLoggedOnUser(hSilo1), "Impersonate AppSilo 1 allowed");
            CHECK(fnUp(&sn_ac, msg, sizeof(msg), NULL, NULL, 0, 0) == 0, "AppSilo1 Update allowed");
            sz = sizeof(qbuf);
            CHECK(fnQr(&sn_ac, NULL, NULL, &stamp, qbuf, &sz) == 0 && sz == sizeof(msg), "AppSilo1 Query allowed");
            CHECK(fnSub(&sn_ac, 0, 1, &sub_id) == 0, "AppSilo1 Subscribe allowed");
            fnUnsub(&sn_ac);
            CHECK(fnDd(&sn_ac, NULL) == 0, "AppSilo1 DeleteData allowed");
            CHECK(fnDn(&sn_ac) == 0, "AppSilo1 DeleteName allowed");
            RevertToSelf();
            LocalFree(sd_silo1);
        }
    }

    if (hSilo2) CloseHandle(hSilo2);
    if (hSilo1) CloseHandle(hSilo1);
    if (base_tok) CloseHandle(base_tok);
    if (tLow) CloseHandle(tLow);
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (strcmp(argv[1], "child_noop") == 0) return 0;
        if (strcmp(argv[1], "child_safer_escalate") == 0) return child_safer_escalate();
        if (strcmp(argv[1], "child_safer_imp_downgrade") == 0) return child_safer_imp_downgrade();
    }

    test_safer_replace();
    test_app_silo_token();
    test_wnf_sd_mic();

    if (g_fails) {
        printf("TEST_H46_P1_SEC_SILO_WNF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H46_P1_SEC_SILO_WNF_1440 OK\n");
    return 0;
}
