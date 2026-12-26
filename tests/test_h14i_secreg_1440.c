/*
 * Regression test for Hunt-14 P4C Security & Registry batch (w1440-h14i-secreg):
 *   1. H14I-4  (security_access.cpp): UnwindUndo on TLS spawn_token + TokRef + tt_acp2w buffers
 *              in CreateProcessAsUserW/A and CreateProcessWithTokenW.
 *   2. H14I-11 / LT-C2-07-ADVA (advapi32_sec_audit_ext.cpp): tt_code_callable check on
 *              TreeResetNamedSecurityInfoA / TreeSetNamedSecurityInfoA progress callback +
 *              AppCall on stack-buffer branch.
 *   3. H14I-25 (security_aclapi.cpp, security_sd.cpp, advapi32_sec_audit_ext.cpp):
 *              UTF-8 <-> UTF-16 / ACP conversion in conditional ACE SDDL converters and
 *              GetStringConditionFromBinary.
 *   4. H14I-26 (advapi32_lsa_efs_safer.cpp): LogonUserExW/A returns logon SID matching token's
 *              TokenLogonSid (S-1-5-5-0-0x10000).
 *   5. H14I-27 (security.cpp): SetThreadToken remote-thread token_blob retry loop under
 *              concurrent TokenDefaultDacl growth/shrink.
 *   6. H14I-28 (security_access.cpp, advapi32_lsa_efs_safer.cpp): SeSecurityPrivilege required
 *              for ACCESS_SYSTEM_SECURITY in LsaOpenPolicy / LsaOpenPolicySce / LsaCreateAccount /
 *              LsaOpenAccount; LsaQuerySecurityObject(sec_info==0) does not leak SD parts.
 *   7. H14I-30 (advapi32_sec_audit_ext.cpp): AuditSetGlobalSaclA / Tree*A / ConvertSD*Domain
 *              snapshot ACLs/SIDs safely via acl_copy/sid_copy.
 *   8. H14I-34 (registry.cpp): RegConnectRegistryW/A snapshot & validate machine name cleanly.
 *   9. H14I-36 (security_sd.cpp): AddAce rejects rev < 2 and rev > 4 without corrupting AclRevision.
 */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static BOOL set_priv(const WCHAR *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    LUID luid;
    BOOL ok = LookupPrivilegeValueW(NULL, name, &luid);
    if (ok) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

/* ==================================================================
 * 1. H14I-4: CreateProcessAsUserW/A & CreateProcessWithTokenW SEH unwind
 * ================================================================== */
typedef BOOL (WINAPI *pCPWTW_t)(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
static pCPWTW_t g_pCPWTW;

struct cp_fault_ctx {
    HANDLE tok;
    const char *exe_a;
    int mode; /* 0 = CPAUW, 1 = CPWTW, 2 = CPAUA */
};

static void call_cp_fault(void *arg)
{
    struct cp_fault_ctx *c = (struct cp_fault_ctx *)arg;
    STARTUPINFOW siw;
    STARTUPINFOA sia;
    PROCESS_INFORMATION pi;
    memset(&siw, 0, sizeof(siw)); siw.cb = sizeof(siw);
    memset(&sia, 0, sizeof(sia)); sia.cb = sizeof(sia);
    memset(&pi, 0, sizeof(pi));
    if (c->mode == 0) {
        CreateProcessAsUserW(c->tok, (LPCWSTR)(uintptr_t)0x1000, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &siw, &pi);
    } else if (c->mode == 1) {
        g_pCPWTW(c->tok, 0, (LPCWSTR)(uintptr_t)0x1000, NULL, 0, NULL, NULL, &siw, &pi);
    } else {
        /* Valid app/cmd/dir so tt_acp2w allocates all 3 buffers, then CreateProcessW faults reading env */
        char cmd_buf[32] = "dummy";
        CreateProcessAsUserA(c->tok, c->exe_a, cmd_buf, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT,
                             (void *)(uintptr_t)0x1000, ".", &sia, &pi);
    }
}

static DWORD spawn_check_token(const WCHAR *self_exe)
{
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --check-token", self_exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "spawn_check_token CreateProcessW failed err=%lu", (unsigned long)GetLastError());
        return 99;
    }
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 98;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static void test_h14i_4_spawn_token_unwind(const WCHAR *self_exe)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    g_pCPWTW = (pCPWTW_t)(void *)GetProcAddress(adv, "CreateProcessWithTokenW");
    CHECK(g_pCPWTW != NULL, "missing CreateProcessWithTokenW");

    HANDLE ptok = NULL, rtok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) && ptok, "OpenProcessToken");
    if (!ptok) return;
    CHECK(!IsTokenRestricted(ptok), "parent token unexpectedly restricted");

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "world sid");
    SID_AND_ATTRIBUTES rsid = { world_sid, 0 };
    CHECK(CreateRestrictedToken(ptok, 0, 0, NULL, 0, NULL, 1, &rsid, &rtok) && rtok,
          "CreateRestrictedToken failed err=%lu", (unsigned long)GetLastError());
    FreeSid(world_sid);
    CloseHandle(ptok);
    if (!rtok) return;
    CHECK(IsTokenRestricted(rtok), "restricted token must report restricted");

    char exe_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, self_exe, -1, exe_a, sizeof(exe_a), NULL, NULL);

    /* Mode 0: CreateProcessAsUserW SEH unwind */
    struct cp_fault_ctx ctx = { rtok, exe_a, 0 };
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(call_cp_fault, &ctx, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION,
          "H14I-4 CPAUW expected AV got code=0x%08lx", (unsigned long)sn.code);
    DWORD ec0 = spawn_check_token(self_exe);
    CHECK(ec0 == 0, "H14I-4 CPAUW left spawn_token stuck! child exit=%lu (2=restricted)", (unsigned long)ec0);

    /* Mode 1: CreateProcessWithTokenW SEH unwind */
    if (g_pCPWTW) {
        ctx.mode = 1;
        memset(&sn, 0, sizeof(sn));
        CHECK(seh_call(call_cp_fault, &ctx, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION,
              "H14I-4 CPWTW expected AV got code=0x%08lx", (unsigned long)sn.code);
        DWORD ec1 = spawn_check_token(self_exe);
        CHECK(ec1 == 0, "H14I-4 CPWTW left spawn_token stuck! child exit=%lu (2=restricted)", (unsigned long)ec1);
    }

    /* Mode 2: CreateProcessAsUserA SEH unwind */
    ctx.mode = 2;
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(call_cp_fault, &ctx, &sn) == 1 && sn.code == STATUS_ACCESS_VIOLATION,
          "H14I-4 CPAUA expected AV got code=0x%08lx", (unsigned long)sn.code);
    DWORD ec2 = spawn_check_token(self_exe);
    CHECK(ec2 == 0, "H14I-4 CPAUA left spawn_token stuck! child exit=%lu (2=restricted)", (unsigned long)ec2);

    CloseHandle(rtok);
}

/* ==================================================================
 * 2. H14I-11 / LT-C2-07-ADVA & H14I-30: TreeReset/SetNamedSecurityInfoA
 *    + AuditSetGlobalSaclA + ConvertSD*Domain
 * ================================================================== */
typedef void (WINAPI *pTreeProgA_t)(char *, DWORD, int *, void *, BOOL);
typedef DWORD (WINAPI *pTreeResetA_t)(char *, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, BOOL, pTreeProgA_t, PROG_INVOKE_SETTING, PVOID);
typedef DWORD (WINAPI *pTreeSetA_t)(char *, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, DWORD, pTreeProgA_t, PROG_INVOKE_SETTING, PVOID);
typedef BOOLEAN (WINAPI *pAuditSetGlobalSaclA_t)(LPCSTR, PACL);

static int g_tree_cb_hits = 0;
static void WINAPI test_tree_prog_a(char *name, DWORD status, int *pis, void *args, BOOL sec_set)
{
    (void)status; (void)pis; (void)sec_set;
    if (name && name[0] && args == (void *)(uintptr_t)0x1234) g_tree_cb_hits++;
}

static void test_h14i_11_30_tree_and_audit(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pTreeResetA_t fResetA = (pTreeResetA_t)(void *)GetProcAddress(adv, "TreeResetNamedSecurityInfoA");
    pTreeSetA_t   fSetA   = (pTreeSetA_t)(void *)GetProcAddress(adv, "TreeSetNamedSecurityInfoA");
    pAuditSetGlobalSaclA_t fAuditSaclA = (pAuditSetGlobalSaclA_t)(void *)GetProcAddress(adv, "AuditSetGlobalSaclA");
    CHECK(fResetA && fSetA && fAuditSaclA, "missing Tree*A / AuditSetGlobalSaclA exports");
    if (!fResetA || !fSetA || !fAuditSaclA) return;

    char tmpdir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathA");
    char sub[MAX_PATH];
    snprintf(sub, sizeof(sub), "%sh14i_tree_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(sub, NULL);

    BYTE acl_buf[64];
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");

    /* H14I-11 / LT-C2-07-ADVA: non-executable (PAGE_READWRITE) progress callback must return ERROR_INVALID_PARAMETER, not NX crash */
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc RW");
    if (nx_page) {
        memset(nx_page, 0xC3, 16);
        DWORD r1 = fResetA(sub, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL,
                           FALSE, (pTreeProgA_t)nx_page, ProgressInvokeEveryObject, NULL);
        CHECK(r1 == ERROR_INVALID_PARAMETER, "H14I-11 TreeResetNamedSecurityInfoA NX cb returned %lu (expected 87)", (unsigned long)r1);
        DWORD r2 = fSetA(sub, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL,
                         1 /* TREE_SEC_INFO_SET */, (pTreeProgA_t)nx_page, ProgressInvokeEveryObject, NULL);
        CHECK(r2 == ERROR_INVALID_PARAMETER, "H14I-11 TreeSetNamedSecurityInfoA NX cb returned %lu (expected 87)", (unsigned long)r2);
        VirtualFree(nx_page, 0, MEM_RELEASE);
    }

    /* Valid executable ANSI progress callback (stack-buffer AppCall branch) */
    g_tree_cb_hits = 0;
    DWORD r_ok = fSetA(sub, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL,
                       1 /* TREE_SEC_INFO_SET */, test_tree_prog_a, ProgressInvokeEveryObject, (void *)(uintptr_t)0x1234);
    CHECK(r_ok == ERROR_SUCCESS && g_tree_cb_hits >= 1,
          "TreeSetNamedSecurityInfoA valid cb err=%lu hits=%d", (unsigned long)r_ok, g_tree_cb_hits);

    /* H14I-30: Malformed ACL rejected cleanly via acl_copy in AuditSetGlobalSaclA & Tree*A */
    BYTE bad_acl_buf[16];
    memset(bad_acl_buf, 0, sizeof(bad_acl_buf));
    ACL *bad_acl = (ACL *)bad_acl_buf;
    bad_acl->AclRevision = ACL_REVISION;
    bad_acl->AclSize = sizeof(bad_acl_buf);
    bad_acl->AceCount = 1;
    /* Corrupted ACE size = 0xFF00 (> AclSize) */
    bad_acl_buf[8] = 0; bad_acl_buf[9] = 0; bad_acl_buf[10] = 0x00; bad_acl_buf[11] = 0xFF;

    SetLastError(0);
    CHECK(!fAuditSaclA("File", bad_acl) && GetLastError() == ERROR_INVALID_ACL,
          "H14I-30 AuditSetGlobalSaclA malformed ACL gle=%lu", (unsigned long)GetLastError());
    CHECK(fAuditSaclA("File", dacl), "AuditSetGlobalSaclA valid ACL gle=%lu", (unsigned long)GetLastError());

    DWORD r_bad = fResetA(sub, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, bad_acl, NULL,
                          FALSE, NULL, ProgressInvokeNever, NULL);
    CHECK(r_bad == ERROR_INVALID_ACL, "H14I-30 TreeResetNamedSecurityInfoA bad ACL=%lu", (unsigned long)r_bad);

    RemoveDirectoryA(sub);
}

/* ==================================================================
 * 3. H14I-25: UTF-8 vs Latin-1/ACP in SDDL conditional ACEs &
 *    GetStringConditionFromBinary
 * ================================================================== */
typedef BOOL (WINAPI *pGetStrCond_t)(const BYTE *, DWORD, DWORD, LPWSTR *);

static void test_h14i_25_sddl_cond_encoding(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pGetStrCond_t fGetStrCond = (pGetStrCond_t)(void *)GetProcAddress(adv, "GetStringConditionFromBinary");
    CHECK(fGetStrCond != NULL, "missing GetStringConditionFromBinary");

    /* U+00E9 ('é'): UTF-8 is 0xC3 0xA9, CP1252 is 0xE9 */
    const WCHAR *sddl_w = L"D:(XA;;FR;;;WD;(Title == \"caf\x00e9\"))";
    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sd_len = 0;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w, SDDL_REVISION_1, &sd, &sd_len) && sd != NULL,
          "H14I-25 ConvertStringSDToSDW failed gle=%lu", (unsigned long)GetLastError());
    if (!sd) return;

    /* 3a. ConvertSecurityDescriptorToStringSecurityDescriptorW must decode UTF-8 -> UTF-16 (not Latin-1 widening) */
    LPWSTR out_w = NULL;
    ULONG out_w_len = 0;
    CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &out_w, &out_w_len) && out_w,
          "H14I-25 ConvertSDToStringSDW failed gle=%lu", (unsigned long)GetLastError());
    if (out_w) {
        CHECK(wcsstr(out_w, L"\"caf\x00e9\"") != NULL,
              "H14I-25 ConvertSDToStringSDW mojibake! got=%ls", out_w);
        LocalFree(out_w);
    }

    /* 3b. ConvertSecurityDescriptorToStringSecurityDescriptorA must emit ACP (CP1252 0xE9 under CP1252, not raw UTF-8) */
    LPSTR out_a = NULL;
    ULONG out_a_len = 0;
    CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &out_a, &out_a_len) && out_a,
          "H14I-25 ConvertSDToStringSDA failed gle=%lu", (unsigned long)GetLastError());
    if (out_a) {
        if (GetACP() == 1252) {
            CHECK(strstr(out_a, "\"caf\xe9\"") != NULL && strstr(out_a, "\"caf\xc3\xa9\"") == NULL,
                  "H14I-25 ConvertSDToStringSDA emitted UTF-8 instead of CP1252");
        }
        /* 3c. ConvertStringSecurityDescriptorToSecurityDescriptorA must decode ACP -> UTF-8 */
        PSECURITY_DESCRIPTOR sd2 = NULL;
        ULONG sd2_len = 0;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(out_a, SDDL_REVISION_1, &sd2, &sd2_len) && sd2 != NULL,
              "H14I-25 ConvertStringSDToSDA failed gle=%lu", (unsigned long)GetLastError());
        if (sd2) {
            LPWSTR out_w2 = NULL;
            CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd2, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &out_w2, NULL) && out_w2,
                  "H14I-25 round-trip SD2 -> W failed");
            if (out_w2) {
                CHECK(wcsstr(out_w2, L"\"caf\x00e9\"") != NULL,
                      "H14I-25 ConvertStringSDToSDA corrupted ACP non-ASCII! got=%ls", out_w2);
                LocalFree(out_w2);
            }
            LocalFree(sd2);
        }
        LocalFree(out_a);
    }

    /* 3d. GetStringConditionFromBinary must decode UTF-8 -> UTF-16 (not ACP -> UTF-16) */
    if (fGetStrCond) {
        BOOL dacl_present = FALSE, dacl_def = FALSE;
        PACL dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_def) && dacl_present && dacl, "get dacl");
        if (dacl) {
            LPVOID ace_ptr = NULL;
            CHECK(GetAce(dacl, 0, &ace_ptr) && ace_ptr, "get ace 0");
            if (ace_ptr) {
                const BYTE *ab = (const BYTE *)ace_ptr;
                WORD ace_sz = *(const WORD *)(ab + 2);
                const BYTE *sid_p = ab + 8;
                DWORD slen = GetLengthSid((PSID)sid_p);
                const BYTE *cond_p = sid_p + slen;
                DWORD cond_len = (DWORD)(ace_sz - 8 - slen);
                CHECK(cond_len >= 4 && memcmp(cond_p, "artx", 4) == 0, "found artx condition blob len=%lu", (unsigned long)cond_len);
                LPWSTR cstr = NULL;
                CHECK(fGetStrCond(cond_p, cond_len, 0, &cstr) && cstr != NULL,
                      "H14I-25 GetStringConditionFromBinary failed gle=%lu", (unsigned long)GetLastError());
                if (cstr) {
                    CHECK(wcsstr(cstr, L"\"caf\x00e9\"") != NULL,
                          "H14I-25 GetStringConditionFromBinary mojibake! got=%ls", cstr);
                    LocalFree(cstr);
                }
            }
        }
    }

    LocalFree(sd);
}

/* ==================================================================
 * 4. H14I-26: LogonUserExW / LogonUserExA logon SID matches token
 * ================================================================== */
typedef BOOL (WINAPI *pLogonUserExW_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, PHANDLE, PSID *, PVOID *, LPDWORD, PQUOTA_LIMITS);
typedef BOOL (WINAPI *pLogonUserExA_t)(LPCSTR, LPCSTR, LPCSTR, DWORD, DWORD, PHANDLE, PSID *, PVOID *, LPDWORD, PQUOTA_LIMITS);

static void check_logon_sid_matches_token(HANDLE tok, PSID lsid, const char *tag)
{
    DWORD need = 0;
    GetTokenInformation(tok, TokenLogonSid, NULL, 0, &need);
    CHECK(need >= sizeof(TOKEN_GROUPS), "%s TokenLogonSid size=%lu", tag, (unsigned long)need);
    if (need < sizeof(TOKEN_GROUPS)) return;
    TOKEN_GROUPS *tg = (TOKEN_GROUPS *)malloc(need);
    CHECK(tg && GetTokenInformation(tok, TokenLogonSid, tg, need, &need) && tg->GroupCount >= 1,
          "%s GetTokenInformation(TokenLogonSid) failed gle=%lu", tag, (unsigned long)GetLastError());
    if (tg && tg->GroupCount >= 1) {
        CHECK(EqualSid(lsid, tg->Groups[0].Sid),
              "H14I-26 %s *ppLogonSid does NOT match token's TokenLogonSid!", tag);
    }
    free(tg);
}

static void test_h14i_26_logon_user_ex_sid(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pLogonUserExW_t fExW = (pLogonUserExW_t)(void *)GetProcAddress(adv, "LogonUserExW");
    pLogonUserExA_t fExA = (pLogonUserExA_t)(void *)GetProcAddress(adv, "LogonUserExA");
    CHECK(fExW && fExA, "missing LogonUserExW/A");
    if (!fExW || !fExA) return;

    WCHAR user_w[256];
    DWORD ulen = 256;
    CHECK(GetUserNameW(user_w, &ulen) && ulen > 1, "GetUserNameW");
    char user_a[256];
    WideCharToMultiByte(CP_ACP, 0, user_w, -1, user_a, sizeof(user_a), NULL, NULL);

    HANDLE tok = NULL;
    PSID lsid = NULL;
    CHECK(fExW(user_w, L".", L"", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok, &lsid, NULL, NULL, NULL) && tok && lsid,
          "LogonUserExW failed gle=%lu", (unsigned long)GetLastError());
    if (tok && lsid) check_logon_sid_matches_token(tok, lsid, "LogonUserExW");
    if (lsid) LocalFree(lsid);
    if (tok) CloseHandle(tok);

    tok = NULL; lsid = NULL;
    CHECK(fExA(user_a, ".", "", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok, &lsid, NULL, NULL, NULL) && tok && lsid,
          "LogonUserExA failed gle=%lu", (unsigned long)GetLastError());
    if (tok && lsid) check_logon_sid_matches_token(tok, lsid, "LogonUserExA");
    if (lsid) LocalFree(lsid);
    if (tok) CloseHandle(tok);
}

/* ==================================================================
 * 5. H14I-27: SetThreadToken remote-thread token_blob race
 * ================================================================== */
struct dacl_race_ctx {
    HANDLE tok;
    volatile LONG stop;
};

static DWORD WINAPI dacl_mutator_thread(LPVOID arg)
{
    struct dacl_race_ctx *c = (struct dacl_race_ctx *)arg;
    BYTE small_buf[32], big_buf[8192];
    PACL small_acl = (PACL)small_buf, big_acl = (PACL)big_buf;
    InitializeAcl(small_acl, sizeof(small_buf), ACL_REVISION);
    InitializeAcl(big_acl, sizeof(big_buf), ACL_REVISION);
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid);
    if (world_sid) AddAccessAllowedAce(big_acl, ACL_REVISION, GENERIC_ALL, world_sid);
    TOKEN_DEFAULT_DACL d_small = { small_acl };
    TOKEN_DEFAULT_DACL d_big   = { big_acl };
    int toggle = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        SetTokenInformation(c->tok, TokenDefaultDacl, (toggle++ & 1) ? &d_big : &d_small, sizeof(TOKEN_DEFAULT_DACL));
    }
    if (world_sid) FreeSid(world_sid);
    return 0;
}

static void test_h14i_27_remote_set_thread_token(const WCHAR *self_exe)
{
    HANDLE ptok = NULL, itok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) && ptok, "OpenProcessToken");
    if (!ptok) return;
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &itok) && itok,
          "DuplicateTokenEx failed gle=%lu", (unsigned long)GetLastError());
    CloseHandle(ptok);
    if (!itok) return;

    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --check-imp", self_exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcessW suspended failed gle=%lu", (unsigned long)GetLastError());
    if (!pi.hProcess) { CloseHandle(itok); return; }

    struct dacl_race_ctx rctx = { itok, 0 };
    HANDLE th = CreateThread(NULL, 0, dacl_mutator_thread, &rctx, 0, NULL);
    for (int i = 0; i < 200; i++) {
        CHECK(SetThreadToken(&pi.hThread, itok), "SetThreadToken remote iter %d failed gle=%lu", i, (unsigned long)GetLastError());
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "H14I-27 child did not receive valid remote thread token! exit=%lu", (unsigned long)ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(itok);
}

/* ==================================================================
 * 6. H14I-28: SeSecurityPrivilege on LSA open/create APIs +
 *    LsaQuerySecurityObject(sec_info == 0)
 * ================================================================== */
typedef struct { WORD Length, MaximumLength; WCHAR *Buffer; } TEST_LSA_US;
typedef struct { ULONG Length; HANDLE RootDirectory; TEST_LSA_US *ObjectName; ULONG Attributes; PVOID SD; PVOID SQOS; } TEST_LSA_OA;

typedef LONG (WINAPI *pLsaOpenPolicy_t)(TEST_LSA_US *, TEST_LSA_OA *, DWORD, HANDLE *);
typedef LONG (WINAPI *pLsaCreateAccount_t)(HANDLE, PSID, DWORD, HANDLE *);
typedef LONG (WINAPI *pLsaOpenAccount_t)(HANDLE, PSID, DWORD, HANDLE *);
typedef LONG (WINAPI *pLsaQuerySec_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR *);
typedef LONG (WINAPI *pLsaClose_t)(HANDLE);
typedef LONG (WINAPI *pLsaFreeMemory_t)(PVOID);

static void test_h14i_28_lsa_sec_priv(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    pLsaOpenPolicy_t   fOpenPol = (pLsaOpenPolicy_t)(void *)GetProcAddress(adv, "LsaOpenPolicy");
    pLsaOpenPolicy_t   fOpenSce = (pLsaOpenPolicy_t)(void *)GetProcAddress(adv, "LsaOpenPolicySce");
    pLsaCreateAccount_t fCreateA = (pLsaCreateAccount_t)(void *)GetProcAddress(adv, "LsaCreateAccount");
    pLsaOpenAccount_t  fOpenA   = (pLsaOpenAccount_t)(void *)GetProcAddress(adv, "LsaOpenAccount");
    pLsaQuerySec_t     fQueryS  = (pLsaQuerySec_t)(void *)GetProcAddress(adv, "LsaQuerySecurityObject");
    pLsaClose_t        fClose   = (pLsaClose_t)(void *)GetProcAddress(adv, "LsaClose");
    pLsaFreeMemory_t   fFree    = (pLsaFreeMemory_t)(void *)GetProcAddress(adv, "LsaFreeMemory");
    CHECK(fOpenPol && fOpenSce && fCreateA && fOpenA && fQueryS && fClose && fFree, "missing LSA exports");
    if (!fOpenPol || !fOpenSce || !fCreateA || !fOpenA || !fQueryS || !fClose || !fFree) return;

    /* Ensure SeSecurityPrivilege is disabled */
    set_priv(L"SeSecurityPrivilege", FALSE);

    TEST_LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);

    HANDLE h = NULL;
    LONG st;
    st = fOpenPol(NULL, &oa, ACCESS_SYSTEM_SECURITY, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL,
          "H14I-28 LsaOpenPolicy(ACCESS_SYSTEM_SECURITY) without priv returned 0x%08lx (expected 0xC0000061)", (unsigned long)st);
    if (h) { fClose(h); h = NULL; }

    st = fOpenSce(NULL, &oa, ACCESS_SYSTEM_SECURITY, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL,
          "H14I-28 LsaOpenPolicySce(ACCESS_SYSTEM_SECURITY) without priv returned 0x%08lx (expected 0xC0000061)", (unsigned long)st);
    if (h) { fClose(h); h = NULL; }

    /* Open normal policy handle to test LsaCreateAccount / LsaOpenAccount */
    HANDLE pol = NULL;
    CHECK(fOpenPol(NULL, &oa, 0x000F0FFFu /* POLICY_ALL_ACCESS */, &pol) == 0 && pol != NULL, "LsaOpenPolicy normal");
    if (!pol) return;

    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid1 = NULL, sid2 = NULL;
    AllocateAndInitializeSid(&nt_auth, 2, 21, 1440281, 0, 0, 0, 0, 0, 0, &sid1);
    AllocateAndInitializeSid(&nt_auth, 2, 21, 1440282, 0, 0, 0, 0, 0, 0, &sid2);

    st = fCreateA(pol, sid1, ACCESS_SYSTEM_SECURITY, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL,
          "H14I-28 LsaCreateAccount(ACCESS_SYSTEM_SECURITY) without priv returned 0x%08lx", (unsigned long)st);
    if (h) { fClose(h); h = NULL; }

    HANDLE acct = NULL;
    CHECK(fCreateA(pol, sid2, 0x000F000Fu, &acct) == 0 && acct != NULL, "LsaCreateAccount normal");
    st = fOpenA(pol, sid2, ACCESS_SYSTEM_SECURITY, &h);
    CHECK(st == (LONG)0xC0000061 && h == NULL,
          "H14I-28 LsaOpenAccount(ACCESS_SYSTEM_SECURITY) without priv returned 0x%08lx", (unsigned long)st);
    if (h) { fClose(h); h = NULL; }

    /* With SeSecurityPrivilege enabled, all 4 succeed */
    if (set_priv(L"SeSecurityPrivilege", TRUE)) {
        CHECK(fOpenPol(NULL, &oa, ACCESS_SYSTEM_SECURITY, &h) == 0 && h != NULL, "LsaOpenPolicy with priv");
        if (h) { fClose(h); h = NULL; }
        CHECK(fOpenSce(NULL, &oa, ACCESS_SYSTEM_SECURITY, &h) == 0 && h != NULL, "LsaOpenPolicySce with priv");
        if (h) { fClose(h); h = NULL; }
        CHECK(fCreateA(pol, sid1, ACCESS_SYSTEM_SECURITY, &h) == 0 && h != NULL, "LsaCreateAccount with priv");
        if (h) { fClose(h); h = NULL; }
        CHECK(fOpenA(pol, sid2, ACCESS_SYSTEM_SECURITY, &h) == 0 && h != NULL, "LsaOpenAccount with priv");
        if (h) { fClose(h); h = NULL; }
        set_priv(L"SeSecurityPrivilege", FALSE);
    }

    /* H14I-28b: LsaQuerySecurityObject(zero_access_handle, 0, &sd) must NOT leak OWNER/GROUP/DACL */
    HANDLE pol0 = NULL;
    CHECK(fOpenPol(NULL, &oa, 0, &pol0) == 0 && pol0 != NULL, "LsaOpenPolicy(0)");
    if (pol0) {
        PSECURITY_DESCRIPTOR qsd = NULL;
        st = fQueryS(pol0, 0, &qsd);
        if (st == 0 && qsd) {
            PSID own = NULL, grp = NULL;
            BOOL def = FALSE, dacl_pres = FALSE;
            PACL dacl = NULL;
            GetSecurityDescriptorOwner(qsd, &own, &def);
            GetSecurityDescriptorGroup(qsd, &grp, &def);
            GetSecurityDescriptorDacl(qsd, &dacl_pres, &dacl, &def);
            DWORD sdlen = GetSecurityDescriptorLength(qsd);
            CHECK(own == NULL && grp == NULL && !dacl_pres && sdlen == 20,
                  "H14I-28 LsaQuerySecurityObject(0) leaked SD parts! own=%p grp=%p dacl_pres=%d len=%lu",
                  own, grp, (int)dacl_pres, (unsigned long)sdlen);
            fFree(qsd);
        } else {
            CHECK(st == (LONG)0xC0000022, "H14I-28 LsaQuerySecurityObject(0) unexpected st=0x%08lx", (unsigned long)st);
        }
        fClose(pol0);
    }

    if (acct) fClose(acct);
    if (sid1) FreeSid(sid1);
    if (sid2) FreeSid(sid2);
    fClose(pol);
}

/* ==================================================================
 * 7. H14I-34: RegConnectRegistryW/A
 * ================================================================== */
static void test_h14i_34_reg_connect(void)
{
    WCHAR comp_w[64]; DWORD n = 64;
    CHECK(GetComputerNameW(comp_w, &n) && n > 0, "GetComputerNameW");
    char comp_a[64];
    WideCharToMultiByte(CP_ACP, 0, comp_w, -1, comp_a, sizeof(comp_a), NULL, NULL);

    HKEY hk = NULL;
    CHECK(RegConnectRegistryW(comp_w, HKEY_LOCAL_MACHINE, &hk) == ERROR_SUCCESS && hk == HKEY_LOCAL_MACHINE,
          "RegConnectRegistryW local computer");
    hk = NULL;
    CHECK(RegConnectRegistryA(comp_a, HKEY_LOCAL_MACHINE, &hk) == ERROR_SUCCESS && hk == HKEY_LOCAL_MACHINE,
          "RegConnectRegistryA local computer");
    CHECK(RegConnectRegistryW((LPCWSTR)(uintptr_t)0x1000, HKEY_LOCAL_MACHINE, &hk) == ERROR_NOACCESS,
          "RegConnectRegistryW bad machine ptr");
    CHECK(RegConnectRegistryA((LPCSTR)(uintptr_t)0x1000, HKEY_LOCAL_MACHINE, &hk) == ERROR_NOACCESS,
          "RegConnectRegistryA bad machine ptr");
}

/* ==================================================================
 * 8. H14I-36: AddAce rejects rev < 2 and rev > 4 without corrupting AclRevision
 * ================================================================== */
static void test_h14i_36_add_ace_revision(void)
{
    BYTE acl_buf[128];
    PACL acl = (PACL)acl_buf;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");

    BYTE tmp_buf[128];
    PACL tmp = (PACL)tmp_buf;
    CHECK(InitializeAcl(tmp, sizeof(tmp_buf), ACL_REVISION), "InitializeAcl tmp");
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "world sid");
    CHECK(AddAccessAllowedAce(tmp, ACL_REVISION, GENERIC_READ, world_sid), "AddAccessAllowedAce");
    LPVOID ace = NULL;
    CHECK(GetAce(tmp, 0, &ace) && ace != NULL, "GetAce");
    DWORD ace_len = ((ACE_HEADER *)ace)->AceSize;

    DWORD bad_revs[] = { 0, 1, 5, 6, 0xFF, 0x100 };
    for (size_t i = 0; i < sizeof(bad_revs) / sizeof(bad_revs[0]); i++) {
        SetLastError(0);
        BOOL ok = AddAce(acl, bad_revs[i], MAXDWORD, ace, ace_len);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "H14I-36 AddAce(rev=%lu) should fail with 87 (ok=%d gle=%lu)",
              (unsigned long)bad_revs[i], (int)ok, (unsigned long)GetLastError());
        CHECK(acl->AclRevision == ACL_REVISION && acl->AceCount == 0 && IsValidAcl(acl),
              "H14I-36 AddAce(rev=%lu) corrupted ACL! rev=%u count=%u valid=%d",
              (unsigned long)bad_revs[i], (unsigned)acl->AclRevision, (unsigned)acl->AceCount, (int)IsValidAcl(acl));
    }

    /* Valid revision 2 and 4 still work */
    CHECK(AddAce(acl, ACL_REVISION, MAXDWORD, ace, ace_len) && acl->AceCount == 1 && acl->AclRevision == ACL_REVISION,
          "AddAce(rev=2) valid");
    CHECK(AddAce(acl, ACL_REVISION_DS, MAXDWORD, ace, 0) && acl->AclRevision == ACL_REVISION_DS && IsValidAcl(acl),
          "AddAce(rev=4) raises revision");

    FreeSid(world_sid);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--check-token") == 0) {
        HANDLE tok = NULL;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 3;
        BOOL r = IsTokenRestricted(tok);
        CloseHandle(tok);
        return r ? 2 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--check-imp") == 0) {
        HANDLE tok = NULL;
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) return 4;
        TOKEN_TYPE tt = 0;
        DWORD n = 0;
        BOOL ok = GetTokenInformation(tok, TokenType, &tt, sizeof(tt), &n) && tt == TokenImpersonation;
        CloseHandle(tok);
        return ok ? 0 : 5;
    }

    WCHAR self_exe[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0, "GetModuleFileNameW");

    test_h14i_4_spawn_token_unwind(self_exe);
    test_h14i_11_30_tree_and_audit();
    test_h14i_25_sddl_cond_encoding();
    test_h14i_26_logon_user_ex_sid();
    test_h14i_27_remote_set_thread_token(self_exe);
    test_h14i_28_lsa_sec_priv();
    test_h14i_34_reg_connect();
    test_h14i_36_add_ace_revision();

    if (g_fails == 0) printf("TEST_H14I_SECREG_1440 OK\n");
    return g_fails ? 1 : 0;
}
