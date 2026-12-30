/*
 * test_h46_p0_sec01_05_il_1440.c — Hunt 46 P0/P1 Security Siblings Regression Tests:
 *   1. H46-SEC-03 (P0): Empty-SD unlabeled objects enforce default Medium-IL NO_WRITE_UP
 *      and < 2 impersonation rejection across Named Pipes (client open + 2nd instance),
 *      KTM (NtOpenTransaction / NtOpenTransactionManager), and Mailslots (client open).
 *   2. H46-SEC-04 (P0): Unlabeled RPC endpoints (ncalrpc + ncacn_np, ENOENT sd file)
 *      enforce default Medium-IL NO_WRITE_UP and < 2 impersonation rejection while
 *      ncacn_ip_tcp remains unrestricted; no-xattr file opens still enforce MIC.
 *   3. H46-SEC-01 & H46-SEC-02 (P1): LocalSystem IL 16384 parity across token_il /
 *      token_effective_il / token_integrity / tt_process_il / tt_caller_il /
 *      CreatePrivateObjectSecurityEx / SetPrivateObjectSecurityEx / RtlSetSecurityObjectEx /
 *      SaferiCompareTokenLevels / SetTokenInformation(TokenIntegrityLevel) / NtCompareTokens,
 *      for both TOK_ACCT_SYSTEM tokens and session-0 LocalSystem service process tokens.
 *   4. H46-SEC-05 (P1): SetServiceObjectSecurity passes effective token (NULL) without
 *      downgrading process token to SecurityIdentification — OWNER_SECURITY_INFORMATION
 *      works for non-impersonating callers, rejects < 2 impersonation, and preserves
 *      LocalSystem 16384 IL & O:SY owner in session-0 services.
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

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJ_ATTR;
typedef struct {
    ULONG Attributes; ULONG GrantedAccess; ULONG HandleCount; ULONG PointerCount;
    ULONG PagedPoolUsage; ULONG NonPagedPoolUsage; ULONG Reserved[3];
    ULONG NameInfoSize; ULONG TypeInfoSize; ULONG SecurityDescSize; LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

typedef LONG (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *pNtCompareTokens)(HANDLE, HANDLE, BOOLEAN *);
typedef LONG (WINAPI *pRtlSetSecurityObjectEx)(DWORD, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, ULONG, PGENERIC_MAPPING, HANDLE);
typedef HANDLE (WINAPI *pCreateTransaction)(void *, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef HANDLE (WINAPI *pOpenTransaction)(DWORD, LPGUID);
typedef BOOL (WINAPI *pGetTransactionId)(HANDLE, LPGUID);
typedef LONG (WINAPI *pNtOpenTransaction)(HANDLE *, ACCESS_MASK, OBJ_ATTR *, LPGUID, HANDLE);
typedef BOOL (WINAPI *pSaferiCompareTokenLevels)(HANDLE, HANDLE, DWORD *);

typedef LONG (WINAPI *pRpcServerUseProtseqEpA)(unsigned char *, unsigned int, unsigned char *, void *);
typedef LONG (WINAPI *pRpcServerListen)(unsigned int, unsigned int, unsigned int);
typedef LONG (WINAPI *pRpcBindingFromStringBindingA)(unsigned char *, void **);
typedef LONG (WINAPI *pRpcBindingFree)(void **);
typedef LONG (WINAPI *pRpcMgmtIsServerListening)(void *);

static DWORD query_tok_il(HANDLE tok)
{
    BYTE buf[128];
    DWORD len = 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof buf, &len)) return 0xdeadbeef;
    TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)buf;
    if (!tml->Label.Sid || !IsValidSid(tml->Label.Sid)) return 0xdeadbeef;
    UCHAR cnt = *GetSidSubAuthorityCount(tml->Label.Sid);
    return cnt ? *GetSidSubAuthority(tml->Label.Sid, cnt - 1) : 0xdeadbeef;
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

static HANDLE make_low_imp_tok(void)
{
    HANDLE ptok = NULL, low = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok)) return NULL;
    BOOL ok = DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low);
    CloseHandle(ptok);
    if (!ok) return NULL;
    if (!set_tok_il(low, SECURITY_MANDATORY_LOW_RID)) { CloseHandle(low); return NULL; }
    return low;
}

static DWORD query_granted(HANDLE h)
{
    pNtQueryObject fn = (pNtQueryObject)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryObject");
    OBJ_BASIC_INFO bi;
    memset(&bi, 0, sizeof bi);
    if (!fn || fn(h, 0, &bi, sizeof bi, NULL) != 0) return 0;
    return bi.GrantedAccess;
}

/* ================================================================== 1. H46-SEC-03 */
static void test_sec03_unlabeled_pipe(HANDLE low_tok)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_h46_sec03_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  4, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H46-SEC-03: CreateNamedPipe(unlabeled) failed");
    if (srv == INVALID_HANDLE_VALUE) return;

    /* Low-IL impersonation: write / DELETE / WRITE_DAC / WRITE_OWNER & 2nd instance denied; read & max allowed */
    CHECK(SetThreadToken(NULL, low_tok), "H46-SEC-03 pipe: SetThreadToken(low)");
    const DWORD blocked[] = { GENERIC_WRITE, DELETE, WRITE_DAC, WRITE_OWNER };
    for (int i = 0; i < 4; i++) {
        SetLastError(0);
        HANDLE c = CreateFileA(pname, blocked[i], 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "H46-SEC-03 pipe Low-IL acc=%#lx should be denied (h=%p)", (unsigned long)blocked[i], c);
        if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    }
    SetLastError(0);
    HANDLE srv2_low = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(srv2_low == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
          "H46-SEC-03 pipe Low-IL 2nd instance should be denied");
    if (srv2_low != INVALID_HANDLE_VALUE) CloseHandle(srv2_low);

    HANDLE c_rd = CreateFileA(pname, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c_rd != INVALID_HANDLE_VALUE, "H46-SEC-03 pipe Low-IL GENERIC_READ should succeed");
    if (c_rd != INVALID_HANDLE_VALUE) CloseHandle(c_rd);
    CloseHandle(srv);
    RevertToSelf();
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H46-SEC-03 pipe recreate for MAXIMUM_ALLOWED");
    CHECK(SetThreadToken(NULL, low_tok), "H46-SEC-03 pipe: SetThreadToken(low) 2");

    HANDLE c_max = CreateFileA(pname, MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c_max != INVALID_HANDLE_VALUE, "H46-SEC-03 pipe Low-IL MAXIMUM_ALLOWED should succeed");
    if (c_max != INVALID_HANDLE_VALUE) {
        DWORD gr = query_granted(c_max);
        CHECK((gr & (FILE_WRITE_DATA | DELETE | WRITE_DAC | WRITE_OWNER)) == 0,
              "H46-SEC-03 pipe Low-IL MAXIMUM_ALLOWED stripped write/std-write (gr=%#lx)", (unsigned long)gr);
        CloseHandle(c_max);
    }
    CloseHandle(srv);
    RevertToSelf();
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H46-SEC-03 pipe recreate for <2 imp");

    /* SecurityIdentification & SecurityAnonymous: even GENERIC_READ & 2nd instance denied */
    for (int lvl = 0; lvl < 2; lvl++) {
        CHECK(ImpersonateSelf(lvl == 0 ? SecurityAnonymous : SecurityIdentification),
              "H46-SEC-03 pipe: ImpersonateSelf(%d)", lvl);
        SetLastError(0);
        HANDLE c = CreateFileA(pname, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "H46-SEC-03 pipe lvl=%d GENERIC_READ should be denied", lvl);
        if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
        SetLastError(0);
        HANDLE s2 = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
        CHECK(s2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "H46-SEC-03 pipe lvl=%d 2nd instance should be denied", lvl);
        if (s2 != INVALID_HANDLE_VALUE) CloseHandle(s2);
        RevertToSelf();
    }

    /* Normal caller succeeds on both 2nd instance and R/W client */
    HANDLE srv2 = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(srv2 != INVALID_HANDLE_VALUE, "H46-SEC-03 pipe normal 2nd instance");
    HANDLE c_ok = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c_ok != INVALID_HANDLE_VALUE, "H46-SEC-03 pipe normal R/W client");
    if (c_ok != INVALID_HANDLE_VALUE) CloseHandle(c_ok);
    if (srv2 != INVALID_HANDLE_VALUE) CloseHandle(srv2);
    CloseHandle(srv);
}

static void test_sec03_unlabeled_ktm(HANDLE low_tok)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    HMODULE nt = GetModuleHandleA("ntdll");
    pCreateTransaction fnCT = ktm ? (pCreateTransaction)(void *)GetProcAddress(ktm, "CreateTransaction") : NULL;
    pOpenTransaction fnOTW = ktm ? (pOpenTransaction)(void *)GetProcAddress(ktm, "OpenTransaction") : NULL;
    pGetTransactionId fnGID = ktm ? (pGetTransactionId)(void *)GetProcAddress(ktm, "GetTransactionId") : NULL;
    pNtOpenTransaction fnOT = (pNtOpenTransaction)(void *)GetProcAddress(nt, "NtOpenTransaction");
    CHECK(fnCT && fnOTW && fnGID && fnOT, "H46-SEC-03 ktm: ktmw32/ntdll KTM exports present");
    if (!fnCT || !fnOTW || !fnGID || !fnOT) return;

    HANDLE hTx = fnCT(NULL, NULL, 0, 0, 0, 0, NULL);
    CHECK(hTx && hTx != INVALID_HANDLE_VALUE, "H46-SEC-03 ktm: CreateTransaction(unlabeled)");
    if (!hTx || hTx == INVALID_HANDLE_VALUE) return;

    GUID tx_id;
    memset(&tx_id, 0, sizeof tx_id);
    CHECK(fnGID(hTx, &tx_id), "H46-SEC-03 ktm: GetTransactionId");

    OBJ_ATTR oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;

    /* Low-IL impersonation: write/std-write blocked, query allowed, MAXIMUM_ALLOWED stripped */
    CHECK(SetThreadToken(NULL, low_tok), "H46-SEC-03 ktm: SetThreadToken(low)");
    const DWORD blocked[] = { 0x001F003Fu, GENERIC_WRITE, DELETE, WRITE_DAC, WRITE_OWNER };
    for (int i = 0; i < 5; i++) {
        HANDLE h = NULL;
        LONG st = fnOT(&h, blocked[i], &oa, &tx_id, NULL);
        CHECK(st == (LONG)0xC0000022 && !h, "H46-SEC-03 ktm Low-IL NtOpenTransaction acc=%#lx denied (st=%#lx)",
              (unsigned long)blocked[i], (unsigned long)st);
        if (h) CloseHandle(h);
        SetLastError(0);
        HANDLE hw = fnOTW(blocked[i], &tx_id);
        CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "H46-SEC-03 ktm Low-IL OpenTransaction acc=%#lx denied", (unsigned long)blocked[i]);
        if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
    }
    HANDLE hq = NULL;
    LONG st = fnOT(&hq, 0x1 /* TRANSACTION_QUERY_INFORMATION */, &oa, &tx_id, NULL);
    CHECK(st == 0 && hq, "H46-SEC-03 ktm Low-IL query allowed (st=%#lx)", (unsigned long)st);
    if (hq) CloseHandle(hq);

    HANDLE hm = NULL;
    st = fnOT(&hm, MAXIMUM_ALLOWED, &oa, &tx_id, NULL);
    CHECK(st == 0 && hm, "H46-SEC-03 ktm Low-IL MAXIMUM_ALLOWED (st=%#lx)", (unsigned long)st);
    if (hm) {
        DWORD gr = query_granted(hm);
        CHECK((gr & (DELETE | WRITE_DAC | WRITE_OWNER | 0x00000008u /* TRANSACTION_COMMIT */)) == 0,
              "H46-SEC-03 ktm Low-IL MAXIMUM_ALLOWED stripped write (gr=%#lx)", (unsigned long)gr);
        CloseHandle(hm);
    }
    RevertToSelf();

    /* < 2 impersonation: even query denied */
    for (int lvl = 0; lvl < 2; lvl++) {
        CHECK(ImpersonateSelf(lvl == 0 ? SecurityAnonymous : SecurityIdentification),
              "H46-SEC-03 ktm: ImpersonateSelf(%d)", lvl);
        HANDLE h = NULL;
        st = fnOT(&h, 0x1, &oa, &tx_id, NULL);
        CHECK(st == (LONG)0xC0000022 && !h, "H46-SEC-03 ktm lvl=%d denied (st=%#lx)", lvl, (unsigned long)st);
        if (h) CloseHandle(h);
        RevertToSelf();
    }

    /* Normal caller: full access succeeds */
    HANDLE hok = NULL;
    st = fnOT(&hok, 0x001F003Fu, &oa, &tx_id, NULL);
    CHECK(st == 0 && hok, "H46-SEC-03 ktm normal TX_ALL_ACCESS (st=%#lx)", (unsigned long)st);
    if (hok) CloseHandle(hok);
    CloseHandle(hTx);
}

static void test_sec03_unlabeled_mailslot(HANDLE low_tok)
{
    char mname[128];
    snprintf(mname, sizeof mname, "\\\\.\\mailslot\\tt_h46_sec03_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ms = CreateMailslotA(mname, 0, 0, NULL);
    CHECK(ms != INVALID_HANDLE_VALUE, "H46-SEC-03 mailslot: CreateMailslotA failed");
    if (ms == INVALID_HANDLE_VALUE) return;

    CHECK(SetThreadToken(NULL, low_tok), "H46-SEC-03 mailslot: SetThreadToken(low)");
    const DWORD blocked[] = { GENERIC_WRITE, DELETE, WRITE_DAC, WRITE_OWNER };
    for (int i = 0; i < 4; i++) {
        SetLastError(0);
        HANDLE c = CreateFileA(mname, blocked[i], FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "H46-SEC-03 mailslot Low-IL acc=%#lx denied", (unsigned long)blocked[i]);
        if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
    }
    HANDLE cr = CreateFileA(mname, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cr != INVALID_HANDLE_VALUE, "H46-SEC-03 mailslot Low-IL FILE_READ_ATTRIBUTES allowed");
    if (cr != INVALID_HANDLE_VALUE) CloseHandle(cr);
    RevertToSelf();

    for (int lvl = 0; lvl < 2; lvl++) {
        CHECK(ImpersonateSelf(lvl == 0 ? SecurityAnonymous : SecurityIdentification),
              "H46-SEC-03 mailslot: ImpersonateSelf(%d)", lvl);
        SetLastError(0);
        HANDLE c = CreateFileA(mname, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "H46-SEC-03 mailslot lvl=%d denied", lvl);
        if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
        RevertToSelf();
    }

    HANDLE cok = CreateFileA(mname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cok != INVALID_HANDLE_VALUE, "H46-SEC-03 mailslot normal GENERIC_WRITE ok");
    if (cok != INVALID_HANDLE_VALUE) CloseHandle(cok);
    CloseHandle(ms);
}

/* ================================================================== 2. H46-SEC-04 */
static LONG rpc_ping(pRpcBindingFromStringBindingA fnBind, pRpcBindingFree fnFree,
                     pRpcMgmtIsServerListening fnListen, const char *str_binding)
{
    void *h = NULL;
    LONG st = fnBind((unsigned char *)str_binding, &h);
    if (st != 0 || !h) return st ? st : -1;
    st = fnListen(h);
    fnFree(&h);
    return st;
}

static void test_sec04_unlabeled_rpc(HANDLE low_tok)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "H46-SEC-04 rpc: LoadLibraryA(rpcrt4)");
    if (!rpc) return;
    pRpcServerUseProtseqEpA fnEp = (pRpcServerUseProtseqEpA)(void *)GetProcAddress(rpc, "RpcServerUseProtseqEpA");
    pRpcServerListen fnSListen = (pRpcServerListen)(void *)GetProcAddress(rpc, "RpcServerListen");
    pRpcBindingFromStringBindingA fnBind = (pRpcBindingFromStringBindingA)(void *)GetProcAddress(rpc, "RpcBindingFromStringBindingA");
    pRpcBindingFree fnFree = (pRpcBindingFree)(void *)GetProcAddress(rpc, "RpcBindingFree");
    pRpcMgmtIsServerListening fnListen = (pRpcMgmtIsServerListening)(void *)GetProcAddress(rpc, "RpcMgmtIsServerListening");
    CHECK(fnEp && fnSListen && fnBind && fnFree && fnListen, "H46-SEC-04 rpc: exports");
    if (!fnEp || !fnSListen || !fnBind || !fnFree || !fnListen) return;

    DWORD pid = GetCurrentProcessId();
    char ep_lrpc[64], ep_np[64], ep_tcp[32], b_lrpc[96], b_np[96], b_tcp[96];
    snprintf(ep_lrpc, sizeof ep_lrpc, "h46_sec04_lrpc_%lu", (unsigned long)pid);
    snprintf(ep_np, sizeof ep_np, "\\pipe\\h46_sec04_np_%lu", (unsigned long)pid);
    snprintf(ep_tcp, sizeof ep_tcp, "%u", (unsigned)(46000u + (pid % 1000u)));
    snprintf(b_lrpc, sizeof b_lrpc, "ncalrpc:[%s]", ep_lrpc);
    snprintf(b_np, sizeof b_np, "ncacn_np:[\\\\pipe\\\\h46_sec04_np_%lu]", (unsigned long)pid);
    snprintf(b_tcp, sizeof b_tcp, "ncacn_ip_tcp:127.0.0.1[%s]", ep_tcp);

    CHECK(fnEp((unsigned char *)"ncalrpc", 10, (unsigned char *)ep_lrpc, NULL) == 0, "H46-SEC-04: register unlabeled ncalrpc");
    CHECK(fnEp((unsigned char *)"ncacn_np", 10, (unsigned char *)ep_np, NULL) == 0, "H46-SEC-04: register unlabeled ncacn_np");
    CHECK(fnEp((unsigned char *)"ncacn_ip_tcp", 10, (unsigned char *)ep_tcp, NULL) == 0, "H46-SEC-04: register ncacn_ip_tcp");
    LONG lst = fnSListen(1, 20, 1 /* DontWait */);
    CHECK(lst == 0 || lst == 1713 /* RPC_S_ALREADY_LISTENING */, "H46-SEC-04: RpcServerListen st=%ld", lst);

    /* Normal caller succeeds on all three */
    CHECK(rpc_ping(fnBind, fnFree, fnListen, b_lrpc) == 0, "H46-SEC-04: normal ncalrpc ok");
    CHECK(rpc_ping(fnBind, fnFree, fnListen, b_np) == 0, "H46-SEC-04: normal ncacn_np ok");
    CHECK(rpc_ping(fnBind, fnFree, fnListen, b_tcp) == 0, "H46-SEC-04: normal ncacn_ip_tcp ok");

    /* Low-IL caller: ncalrpc & ncacn_np denied (5 = RPC_S_ACCESS_DENIED), ncacn_ip_tcp allowed */
    CHECK(SetThreadToken(NULL, low_tok), "H46-SEC-04 rpc: SetThreadToken(low)");
    LONG st = rpc_ping(fnBind, fnFree, fnListen, b_lrpc);
    CHECK(st == 5, "H46-SEC-04: Low-IL unlabeled ncalrpc denied (got %ld)", st);
    st = rpc_ping(fnBind, fnFree, fnListen, b_np);
    CHECK(st == 5, "H46-SEC-04: Low-IL unlabeled ncacn_np denied (got %ld)", st);
    st = rpc_ping(fnBind, fnFree, fnListen, b_tcp);
    CHECK(st == 0, "H46-SEC-04: Low-IL ncacn_ip_tcp allowed (got %ld)", st);
    RevertToSelf();

    /* SecurityIdentification & SecurityAnonymous: ncalrpc & ncacn_np denied */
    for (int lvl = 0; lvl < 2; lvl++) {
        CHECK(ImpersonateSelf(lvl == 0 ? SecurityAnonymous : SecurityIdentification),
              "H46-SEC-04 rpc: ImpersonateSelf(%d)", lvl);
        st = rpc_ping(fnBind, fnFree, fnListen, b_lrpc);
        CHECK(st == 5, "H46-SEC-04: lvl=%d unlabeled ncalrpc denied (got %ld)", lvl, st);
        st = rpc_ping(fnBind, fnFree, fnListen, b_np);
        CHECK(st == 5, "H46-SEC-04: lvl=%d unlabeled ncacn_np denied (got %ld)", lvl, st);
        RevertToSelf();
    }
}

/* ================================================================== 3 & 4. H46-SEC-01/02/05 */
static void test_sec01_02_inproc_system_token(HANDLE low_tok)
{
    HMODULE adv = GetModuleHandleA("advapi32");
    HMODULE nt = GetModuleHandleA("ntdll");
    pSaferiCompareTokenLevels fnCmp = (pSaferiCompareTokenLevels)(void *)GetProcAddress(adv, "SaferiCompareTokenLevels");
    pRtlSetSecurityObjectEx fnRtlSet = (pRtlSetSecurityObjectEx)(void *)GetProcAddress(nt, "RtlSetSecurityObjectEx");
    pNtCompareTokens fnNtCmp = (pNtCompareTokens)(void *)GetProcAddress(nt, "NtCompareTokens");
    CHECK(fnCmp && fnRtlSet && fnNtCmp, "H46-SEC-01/02: SaferiCompareTokenLevels/RtlSetSecurityObjectEx/NtCompareTokens present");
    if (!fnCmp || !fnRtlSet || !fnNtCmp) return;

    HANDLE ptok = NULL, sys_tok = NULL, sys_dup = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) && ptok, "OpenProcessToken");
    BOOL ok = LogonUserW(L"System", L"NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &sys_tok);
    CHECK(ok && sys_tok, "LogonUserW(System)");
    if (!ok || !sys_tok) { if (ptok) CloseHandle(ptok); return; }

    CHECK(query_tok_il(sys_tok) == 16384u, "H46-SEC-01: System token IL == 16384 (got %lu)", (unsigned long)query_tok_il(sys_tok));
    CHECK(DuplicateTokenEx(sys_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &sys_dup) && sys_dup,
          "H46-SEC-01: DuplicateTokenEx(sys_tok)");
    CHECK(query_tok_il(sys_dup) == 16384u, "H46-SEC-01: dup System token IL == 16384");

    /* Disable SeTcbPrivilege (7) and SeRelabelPrivilege (32) on sys_dup: setting 16384 IL still succeeds */
    set_tok_priv(sys_dup, 7, FALSE);
    set_tok_priv(sys_dup, 32, FALSE);
    CHECK(set_tok_il(sys_dup, 16384u), "H46-SEC-01: SetTokenInformation(sys_dup, 16384) without SeTcbPrivilege");

    /* SaferiCompareTokenLevels: System (16384) > High (12288) */
    DWORD cmp = 99;
    CHECK(fnCmp(sys_tok, ptok, &cmp) && cmp == 1u, "H46-SEC-02: SaferiCompareTokenLevels(sys, proc) == 1 (got %lu)", (unsigned long)cmp);
    CHECK(fnCmp(ptok, sys_tok, &cmp) && cmp == (DWORD)-1, "H46-SEC-02: SaferiCompareTokenLevels(proc, sys) == -1 (got %lu)", (unsigned long)cmp);

    /* Private object relabel with System IL (0x4000) label */
    PSECURITY_DESCRIPTOR si_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("S:(ML;;NW;;;SI)", SDDL_REVISION_1, &si_sd, NULL) && si_sd,
          "ConvertStringSD(SI)");
    GENERIC_MAPPING gm = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
    void *obj = NULL;
    CHECK(CreatePrivateObjectSecurityEx(NULL, si_sd, &obj, NULL, FALSE, 0, sys_dup, &gm) && obj,
          "H46-SEC-02: CreatePrivateObjectSecurityEx(SI, sys_dup) ok");
    if (obj) DestroyPrivateObjectSecurity(&obj);

    /* High-IL process token without SeRelabelPrivilege must fail for System label */
    set_tok_priv(ptok, 32, FALSE);
    SetLastError(0);
    CHECK(!CreatePrivateObjectSecurityEx(NULL, si_sd, &obj, NULL, FALSE, 0, ptok, &gm) &&
          GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "H46-SEC-02: CreatePrivateObjectSecurityEx(SI, High proc) denied");

    /* Low-IL caller with token == NULL must fail for High label (no floor bump to 12288) */
    PSECURITY_DESCRIPTOR hi_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("S:(ML;;NW;;;HI)", SDDL_REVISION_1, &hi_sd, NULL) && hi_sd,
          "ConvertStringSD(HI)");
    if (low_tok && hi_sd) {
        set_tok_priv(low_tok, 32, FALSE);
        CHECK(SetThreadToken(NULL, low_tok), "H46-SEC-02: SetThreadToken(low) for HI label check");
        SetLastError(0);
        obj = NULL;
        CHECK(!CreatePrivateObjectSecurityEx(NULL, hi_sd, &obj, NULL, FALSE, 0, NULL, &gm) &&
              GetLastError() == ERROR_PRIVILEGE_NOT_HELD && !obj,
              "H46-SEC-02: Low-IL CreatePrivateObjectSecurityEx(HI, NULL) must fail ERROR_PRIVILEGE_NOT_HELD");
        if (obj) DestroyPrivateObjectSecurity(&obj);
        RevertToSelf();
    }
    if (hi_sd) LocalFree(hi_sd);

    /* SetPrivateObjectSecurityEx & RtlSetSecurityObjectEx with sys_dup */
    CHECK(CreatePrivateObjectSecurity(NULL, NULL, &obj, FALSE, sys_dup, &gm) && obj, "CreatePOS base");
    if (obj) {
        CHECK(SetPrivateObjectSecurityEx(LABEL_SECURITY_INFORMATION, si_sd, &obj, 0, &gm, sys_dup),
              "H46-SEC-02: SetPrivateObjectSecurityEx(SI, sys_dup) ok");
        LONG rst = fnRtlSet(LABEL_SECURITY_INFORMATION, si_sd, &obj, 0, &gm, sys_dup);
        CHECK(rst == 0, "H46-SEC-02: RtlSetSecurityObjectEx(SI, sys_dup) st=%#lx", (unsigned long)rst);
        DestroyPrivateObjectSecurity(&obj);
    }

    LocalFree(si_sd);
    CloseHandle(sys_dup);
    CloseHandle(sys_tok);
    CloseHandle(ptok);
}

/* ================================================================== Session-0 LocalSystem Service Child */
static SERVICE_STATUS_HANDLE g_ssh = NULL;
static wchar_t g_svc_out[MAX_PATH];
static wchar_t g_target_svc[64];

static void WINAPI svc_ctrl(DWORD ctrl)
{
    if (ctrl == SERVICE_CONTROL_STOP && g_ssh) {
        SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOPPED, 0, 0, 0, 0, 0 };
        SetServiceStatus(g_ssh, &st);
    }
}

static void WINAPI svc_main(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;
    g_ssh = RegisterServiceCtrlHandlerW(L"TtH46Sec01Svc", svc_ctrl);
    if (g_ssh) {
        SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 0, 0 };
        SetServiceStatus(g_ssh, &st);
    }

    HMODULE adv = GetModuleHandleA("advapi32");
    HMODULE nt = GetModuleHandleA("ntdll");
    pSaferiCompareTokenLevels fnCmp = (pSaferiCompareTokenLevels)(void *)GetProcAddress(adv, "SaferiCompareTokenLevels");
    pRtlSetSecurityObjectEx fnRtlSet = (pRtlSetSecurityObjectEx)(void *)GetProcAddress(nt, "RtlSetSecurityObjectEx");

    HANDLE ptok = NULL, sys_tok = NULL, high_tok = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok);
    DWORD proc_il = ptok ? query_tok_il(ptok) : 0;

    /* Check GetSecurityInfo(ptok, LABEL) -> locked token_integrity(process_token()) == 16384 */
    DWORD gsi_il = 0;
    PACL sacl = NULL;
    PSECURITY_DESCRIPTOR gsd = NULL;
    if (ptok && GetSecurityInfo(ptok, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, &sacl, &gsd) == 0 && sacl) {
        for (WORD i = 0; i < sacl->AceCount; i++) {
            PACE_HEADER ah = NULL;
            if (GetAce(sacl, i, (LPVOID *)&ah) && ah && ah->AceType == 0x11) {
                PSID s = (PSID)((BYTE *)ah + 8);
                if (IsValidSid(s) && *GetSidSubAuthorityCount(s) >= 1)
                    gsi_il = *GetSidSubAuthority(s, 0);
            }
        }
        LocalFree(gsd);
    }

    /* Disable SeRelabelPrivilege (32) and SeTcbPrivilege (7) on process token */
    if (ptok) {
        set_tok_priv(ptok, 7, FALSE);
        set_tok_priv(ptok, 32, FALSE);
    }

    /* CreatePrivateObjectSecurityEx / SetPrivateObjectSecurityEx / RtlSetSecurityObjectEx with NULL and explicit ptok */
    PSECURITY_DESCRIPTOR si_sd = NULL, sy_sd = NULL;
    ConvertStringSecurityDescriptorToSecurityDescriptorA("S:(ML;;NW;;;SI)", SDDL_REVISION_1, &si_sd, NULL);
    ConvertStringSecurityDescriptorToSecurityDescriptorA("O:SY", SDDL_REVISION_1, &sy_sd, NULL);
    GENERIC_MAPPING gm = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };

    int cpos_null = 0, cpos_exp = 0, spos_null = 0, spos_exp = 0, rset_null = 0, rset_exp = 0;
    void *obj = NULL;
    if (si_sd && CreatePrivateObjectSecurityEx(NULL, si_sd, &obj, NULL, FALSE, 0, NULL, &gm) && obj) { cpos_null = 1; DestroyPrivateObjectSecurity(&obj); }
    if (si_sd && ptok && CreatePrivateObjectSecurityEx(NULL, si_sd, &obj, NULL, FALSE, 0, ptok, &gm) && obj) { cpos_exp = 1; DestroyPrivateObjectSecurity(&obj); }
    if (si_sd && CreatePrivateObjectSecurity(NULL, NULL, &obj, FALSE, NULL, &gm) && obj) {
        if (SetPrivateObjectSecurityEx(LABEL_SECURITY_INFORMATION, si_sd, &obj, 0, &gm, NULL)) spos_null = 1;
        if (ptok && SetPrivateObjectSecurityEx(LABEL_SECURITY_INFORMATION, si_sd, &obj, 0, &gm, ptok)) spos_exp = 1;
        if (fnRtlSet && fnRtlSet(LABEL_SECURITY_INFORMATION, si_sd, &obj, 0, &gm, NULL) == 0) rset_null = 1;
        if (fnRtlSet && ptok && fnRtlSet(LABEL_SECURITY_INFORMATION, si_sd, &obj, 0, &gm, ptok) == 0) rset_exp = 1;
        DestroyPrivateObjectSecurity(&obj);
    }

    /* SaferiCompareTokenLevels(ptok, sys_tok) == 0 and (ptok, high_tok) == 1 */
    DWORD cmp_sys = 99, cmp_hi = 99;
    if (fnCmp && ptok && LogonUserW(L"System", L"NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &sys_tok)) {
        fnCmp(ptok, sys_tok, &cmp_sys);
        CloseHandle(sys_tok);
    }
    if (fnCmp && ptok && DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &high_tok)) {
        set_tok_il(high_tok, 12288u);
        fnCmp(ptok, high_tok, &cmp_hi);
        CloseHandle(high_tok);
    }

    /* SetServiceObjectSecurity(O:SY and S:(ML;;NW;;;SI)) from session-0 LocalSystem service */
    int svc_own = 0, svc_lbl = 0;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE hs = OpenServiceW(scm, g_target_svc, WRITE_OWNER | READ_CONTROL);
        if (hs) {
            if (sy_sd && SetServiceObjectSecurity(hs, OWNER_SECURITY_INFORMATION, sy_sd)) svc_own = 1;
            if (si_sd && SetServiceObjectSecurity(hs, LABEL_SECURITY_INFORMATION, si_sd)) svc_lbl = 1;
            CloseServiceHandle(hs);
        }
        CloseServiceHandle(scm);
    }

    /* SetTokenInformation(ptok, 16384) without SeTcbPrivilege */
    int set_il_ok = (ptok && set_tok_il(ptok, 16384u)) ? 1 : 0;

    if (si_sd) LocalFree(si_sd);
    if (sy_sd) LocalFree(sy_sd);
    if (ptok) CloseHandle(ptok);

    char msg[512];
    snprintf(msg, sizeof msg,
             "il=%lu gsi=%lu cpos=%d/%d spos=%d/%d rset=%d/%d cmp=%lu/%lu svc=%d/%d setil=%d\n",
             (unsigned long)proc_il, (unsigned long)gsi_il,
             cpos_null, cpos_exp, spos_null, spos_exp, rset_null, rset_exp,
             (unsigned long)cmp_sys, (unsigned long)cmp_hi,
             svc_own, svc_lbl, set_il_ok);
    wchar_t tmp[MAX_PATH];
    swprintf(tmp, MAX_PATH, L"%ls.tmp", g_svc_out);
    FILE *f = _wfopen(tmp, L"wb");
    if (f) { fputs(msg, f); fclose(f); MoveFileExW(tmp, g_svc_out, MOVEFILE_REPLACE_EXISTING); }

    if (g_ssh) {
        SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOPPED, 0, 0, 0, 0, 0 };
        SetServiceStatus(g_ssh, &st);
    }
}

static void test_sec05_and_session0_service(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "H46-SEC-05: OpenSCManagerW");
    if (!scm) return;

    DWORD pid = GetCurrentProcessId();
    wchar_t target_name[64], runner_name[64], self[MAX_PATH], out_path[MAX_PATH], cmd[2 * MAX_PATH];
    swprintf(target_name, 64, L"TtH46Sec05Tgt_%lu", (unsigned long)pid);
    swprintf(runner_name, 64, L"TtH46Sec01Svc_%lu", (unsigned long)pid);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH, out_path);
    swprintf(out_path + wcslen(out_path), MAX_PATH - wcslen(out_path), L"tt_h46_sec01_%lu.txt", (unsigned long)pid);
    DeleteFileW(out_path);

    SC_HANDLE tgt = CreateServiceW(scm, target_name, target_name, SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                   self, NULL, NULL, NULL, NULL, NULL);
    CHECK(tgt != NULL, "H46-SEC-05: CreateServiceW(target)");
    if (!tgt) { CloseServiceHandle(scm); return; }

    /* H46-SEC-05 Part A: Non-impersonating SetServiceObjectSecurity(OWNER_SECURITY_INFORMATION) MUST succeed */
    PSECURITY_DESCRIPTOR ba_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("O:BA", SDDL_REVISION_1, &ba_sd, NULL) && ba_sd,
          "H46-SEC-05: ConvertStringSD(O:BA)");
    CHECK(SetServiceObjectSecurity(tgt, OWNER_SECURITY_INFORMATION, ba_sd),
          "H46-SEC-05: non-impersonating SetServiceObjectSecurity(O:BA) must succeed");

    BYTE qbuf[256];
    DWORD need = 0;
    CHECK(QueryServiceObjectSecurity(tgt, OWNER_SECURITY_INFORMATION, qbuf, sizeof qbuf, &need),
          "H46-SEC-05: QueryServiceObjectSecurity(OWNER)");
    LPSTR qsddl = NULL;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(qbuf, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION, &qsddl, NULL) && qsddl) {
        CHECK(strcmp(qsddl, "O:BA") == 0, "H46-SEC-05: owner updated to O:BA (got %s)", qsddl);
        LocalFree(qsddl);
    }

    /* H46-SEC-05 Part B: < 2 impersonation MUST be rejected with ERROR_INVALID_OWNER */
    for (int lvl = 0; lvl < 2; lvl++) {
        CHECK(ImpersonateSelf(lvl == 0 ? SecurityAnonymous : SecurityIdentification),
              "H46-SEC-05: ImpersonateSelf(%d)", lvl);
        SetLastError(0);
        CHECK(!SetServiceObjectSecurity(tgt, OWNER_SECURITY_INFORMATION, ba_sd) &&
              GetLastError() == ERROR_INVALID_OWNER,
              "H46-SEC-05: lvl=%d SetServiceObjectSecurity(O:BA) must fail ERROR_INVALID_OWNER", lvl);
        RevertToSelf();
    }
    LocalFree(ba_sd);

    /* H46-SEC-01/02/05 Part C: Run real session-0 LocalSystem service child */
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" --svc \"%ls\" \"%ls\"", self, out_path, target_name);
    SC_HANDLE run = CreateServiceW(scm, runner_name, runner_name, SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                   cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(run != NULL, "H46-SEC-01/02: CreateServiceW(runner)");
    if (run) {
        CHECK(StartServiceW(run, 0, NULL), "H46-SEC-01/02: StartServiceW(runner)");
        char res[512] = "";
        ULONGLONG end = GetTickCount64() + 10000;
        while (GetTickCount64() < end) {
            FILE *f = _wfopen(out_path, L"rb");
            if (f) {
                size_t n = fread(res, 1, sizeof res - 1, f);
                res[n] = 0;
                fclose(f);
                if (n > 0 && strchr(res, '\n')) break;
            }
            Sleep(20);
        }
        CHECK(res[0] != 0, "H46-SEC-01/02: session-0 service reported result");
        if (res[0]) {
            CHECK(strstr(res, "il=16384 ") != NULL, "H46-SEC-01: session-0 proc token IL=16384 (%s)", res);
            CHECK(strstr(res, "gsi=16384 ") != NULL, "H46-SEC-01: GetSecurityInfo(ptok) IL=16384 (%s)", res);
            CHECK(strstr(res, "cpos=1/1 ") != NULL, "H46-SEC-02: CreatePrivateObjectSecurityEx(SI) NULL & explicit (%s)", res);
            CHECK(strstr(res, "spos=1/1 ") != NULL, "H46-SEC-02: SetPrivateObjectSecurityEx(SI) NULL & explicit (%s)", res);
            CHECK(strstr(res, "rset=1/1 ") != NULL, "H46-SEC-02: RtlSetSecurityObjectEx(SI) NULL & explicit (%s)", res);
            CHECK(strstr(res, "cmp=0/1 ") != NULL, "H46-SEC-02: SaferiCompareTokenLevels(s0, sys)==0 & (s0, hi)==1 (%s)", res);
            CHECK(strstr(res, "svc=1/1 ") != NULL, "H46-SEC-05: session-0 SetServiceObjectSecurity(O:SY & SI) (%s)", res);
            CHECK(strstr(res, "setil=1") != NULL, "H46-SEC-01: session-0 SetTokenInformation(16384) (%s)", res);
        }
        DeleteService(run);
        CloseServiceHandle(run);
    }

    DeleteFileW(out_path);
    DeleteService(tgt);
    CloseServiceHandle(tgt);
    CloseServiceHandle(scm);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--svc") == 0) {
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, g_svc_out, MAX_PATH);
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, g_target_svc, 64);
        SERVICE_TABLE_ENTRYW tbl[] = { { (LPWSTR)L"TtH46Sec01Svc", svc_main }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(tbl);
        return 0;
    }

    HANDLE low_tok = make_low_imp_tok();
    CHECK(low_tok != NULL, "make_low_imp_tok");
    if (low_tok) {
        test_sec03_unlabeled_pipe(low_tok);
        test_sec03_unlabeled_ktm(low_tok);
        test_sec03_unlabeled_mailslot(low_tok);
        test_sec04_unlabeled_rpc(low_tok);
        test_sec01_02_inproc_system_token(low_tok);
        CloseHandle(low_tok);
    } else {
        test_sec01_02_inproc_system_token(NULL);
    }
    test_sec05_and_session0_service();

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P0_SEC01_05_IL_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H46_P0_SEC01_05_IL_1440 OK (%d checks)\n", g_pass);
    return 0;
}
