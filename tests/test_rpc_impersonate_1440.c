/*
 * Regression tests for B32B-RPC-ASYNC-IMPERSONATE:
 *   - RPCS-1: RpcServerUseProtseqIf(Ex)A/W and RpcServerUseAllProtseqsIf(Ex) use interface endpoints
 *   - RPCS-2: Cross-process client token transfer for RpcImpersonateClient & RpcServerRegisterIf3 SD
 *   - RCM-12: [context_handle_noserialize] (0x04), RpcSsDontSerializeContext, RpcSsContextLock*, concurrent Close safety
 *   - RCM-22: Inline (/Os) server stubs release [in] context handles after return
 *   - SCM-13: Non-blocking NdrAsyncClientCall / Ndr64AsyncClientCall, RpcAsyncCancelCall, Event/IOCP/APC notifications
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <sddl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static jmp_buf g_exc_jmp;
static volatile DWORD g_exc_code;
static volatile LONG g_exc_catch;
static LONG CALLBACK rpc_veh(PEXCEPTION_POINTERS ep)
{
    if (InterlockedCompareExchange(&g_exc_catch, 0, 1) == 1) {
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_exc_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define IS(call, want) do { LONG got_ = (LONG)(call), want_ = (want); CHECK(got_ == want_, "%s = %ld, not %ld", #call, got_, want_); } while (0)

#ifdef _WIN64
#define P_SZ 8
#else
#define P_SZ 4
#endif
#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)

static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
};

void *__RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
void __RPC_USER MIDL_user_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static void *sd_of(const char *sddl)
{
    void *sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL),
          "ConvertStringSecurityDescriptor(%s) err=%lu", sddl, GetLastError());
    return sd;
}

static HANDLE make_restricted_token(void)
{
    HANDLE cur = NULL, res = NULL;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID users = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &cur), "OpenProcessToken err=%lu", GetLastError());
    CHECK(AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &users),
          "AllocateAndInitializeSid err=%lu", GetLastError());
    SID_AND_ATTRIBUTES deny = { users, 0 };
    CHECK(CreateRestrictedToken(cur, 0, 1, &deny, 0, NULL, 0, NULL, &res), "CreateRestrictedToken err=%lu", GetLastError());
    FreeSid(users);
    CloseHandle(cur);
    return res;
}

/* ================================================================== Interfaces & Stubs */

/* Shared GUIDs */
static const GUID kIfPlain   = { 0x1440A001, 0x1111, 0x4222, { 0x80, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const GUID kIfSdUsers = { 0x1440A002, 0x1111, 0x4222, { 0x80, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 } };
static const GUID kIfSdLs    = { 0x1440A003, 0x1111, 0x4222, { 0x80, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 } };
static const GUID kIfImp     = { 0x1440A004, 0x1111, 0x4222, { 0x80, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04 } };
static const GUID kIfCtxOif  = { 0x1440A005, 0x1111, 0x4222, { 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05 } };
static const GUID kIfCtxOs   = { 0x1440A006, 0x1111, 0x4222, { 0x80, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06 } };
static const GUID kIfAsync   = { 0x1440A007, 0x1111, 0x4222, { 0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07 } };

static void __RPC_STUB stub_quick(PRPC_MESSAGE m)
{
    m->BufferLength = 4;
    if (!I_RpcGetBuffer(m)) *(DWORD *)m->Buffer = 0x1440u;
}

/* Impersonation probe stub: returns bitmask of what RpcImpersonateClient observes:
 *   bit 0 (1): RpcImpersonateClient succeeded
 *   bit 1 (2): OpenThreadToken succeeded
 *   bit 2 (4): CheckTokenMembership(BUILTIN\Users) == TRUE
 *   bit 3 (8): TokenUser == LocalService (S-1-5-19)
 *   bit 4 (16): RpcRevertToSelf succeeded
 *   bits 8..11: (impersonation_level + 1) when OpenThreadToken succeeded
 *   bits 16..31: RpcImpersonateClient status code (when failed) */
static void __RPC_STUB stub_imp_probe(PRPC_MESSAGE m)
{
    DWORD mask = 0;
    RPC_STATUS ist = RpcImpersonateClient(m->Handle);
    if (ist == RPC_S_OK) {
        mask |= 1u;
        HANDLE tok = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok)) {
            mask |= 2u;
            SECURITY_IMPERSONATION_LEVEL il = SecurityAnonymous;
            DWORD il_need = 0;
            if (GetTokenInformation(tok, TokenImpersonationLevel, &il, sizeof il, &il_need))
                mask |= (((DWORD)il + 1u) & 0xFu) << 8;
            SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
            PSID users = NULL, ls = NULL;
            if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &users)) {
                BOOL member = FALSE;
                if (CheckTokenMembership(tok, users, &member) && member) mask |= 4u;
                FreeSid(users);
            }
            if (AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SERVICE_RID, 0, 0, 0, 0, 0, 0, 0, &ls)) {
                BYTE buf[128];
                DWORD need = 0;
                if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &need)) {
                    TOKEN_USER *tu = (TOKEN_USER *)buf;
                    if (EqualSid(tu->User.Sid, ls)) mask |= 8u;
                }
                FreeSid(ls);
            }
            CloseHandle(tok);
        }
        if (RpcRevertToSelf() == RPC_S_OK) mask |= 16u;
    } else {
        mask |= ((DWORD)ist & 0xFFFFu) << 16;
    }
    m->BufferLength = 4;
    if (!I_RpcGetBuffer(m)) *(DWORD *)m->Buffer = mask;
}

static RPC_STATUS raw_call(const char *sb, const GUID *itf_id, DWORD *out_val)
{
    RPC_CLIENT_INTERFACE ci = { 0 };
    ci.Length = sizeof ci;
    ci.InterfaceId.SyntaxGUID = *itf_id;
    ci.InterfaceId.SyntaxVersion.MajorVersion = 1;
    ci.TransferSyntax = kNdr20;
    RPC_BINDING_HANDLE h = NULL;
    RPC_STATUS st = RpcBindingFromStringBindingA((RPC_CSTR)sb, &h);
    if (st) return st;
    RPC_MESSAGE m = { 0 };
    m.Handle = h;
    m.RpcInterfaceInformation = &ci;
    m.BufferLength = 4;
    st = I_RpcGetBuffer(&m);
    if (!st) {
        *(DWORD *)m.Buffer = 0;
        st = I_RpcSendReceive(&m);
        if (!st && out_val && m.BufferLength >= 4) *out_val = *(DWORD *)m.Buffer;
        if (!st) I_RpcFreeBuffer(&m);
    }
    RpcBindingFree(&h);
    return st;
}

static RPC_STATUS raw_call_on_binding(RPC_BINDING_HANDLE h, const GUID *itf_id, DWORD *out_val)
{
    RPC_CLIENT_INTERFACE ci = { 0 };
    ci.Length = sizeof ci;
    ci.InterfaceId.SyntaxGUID = *itf_id;
    ci.InterfaceId.SyntaxVersion.MajorVersion = 1;
    ci.TransferSyntax = kNdr20;
    RPC_MESSAGE m = { 0 };
    m.Handle = h;
    m.RpcInterfaceInformation = &ci;
    m.BufferLength = 4;
    RPC_STATUS st = I_RpcGetBuffer(&m);
    if (!st) {
        *(DWORD *)m.Buffer = 0;
        st = I_RpcSendReceive(&m);
        if (!st && out_val && m.BufferLength >= 4) *out_val = *(DWORD *)m.Buffer;
        if (!st) I_RpcFreeBuffer(&m);
    }
    return st;
}

static BOOL binding_list_contains(const char *substr)
{
    RPC_BINDING_VECTOR *v = NULL;
    if (RpcServerInqBindings(&v) != RPC_S_OK || !v) return FALSE;
    BOOL found = FALSE;
    for (ULONG i = 0; i < v->Count; i++) {
        RPC_CSTR s = NULL;
        if (RpcBindingToStringBindingA(v->BindingH[i], &s) == RPC_S_OK && s) {
            if (strstr((const char *)s, substr)) found = TRUE;
            RpcStringFreeA(&s);
        }
    }
    RpcBindingVectorFree(&v);
    return found;
}

/* ================================================================== RPCS-1 */

static int child_all_protseqs_if(int use_ex)
{
    static RPC_DISPATCH_FUNCTION fns[] = { stub_quick };
    static RPC_DISPATCH_TABLE dt = { 1, fns, 0 };
    char ep_name[64];
    sprintf(ep_name, "rpc1440_allif_%lu", GetCurrentProcessId());
    RPC_PROTSEQ_ENDPOINT eps[2];
    /* Include an unsupported protseq first to verify UseAllProtseqsIf skips it and uses ncalrpc */
    eps[0].RpcProtocolSequence = (unsigned char *)"ncadg_ip_udp";
    eps[0].Endpoint = (unsigned char *)"9999";
    eps[1].RpcProtocolSequence = (unsigned char *)"ncalrpc";
    eps[1].Endpoint = (unsigned char *)ep_name;
    RPC_SERVER_INTERFACE srv = { 0 };
    srv.Length = sizeof srv;
    srv.InterfaceId.SyntaxGUID = kIfPlain;
    srv.InterfaceId.SyntaxVersion.MajorVersion = 1;
    srv.TransferSyntax = kNdr20;
    srv.DispatchTable = &dt;
    srv.RpcProtseqEndpointCount = 2;
    srv.RpcProtseqEndpoint = eps;
    RPC_POLICY pol = { sizeof pol, 0, 0 };
    if (use_ex) {
        RPC_POLICY bad = { 0, 0, 0 };
        IS(RpcServerUseAllProtseqsIfEx(10, &srv, NULL, &bad), RPC_S_INVALID_BOUND);
        IS(RpcServerUseAllProtseqsIfEx(10, &srv, NULL, &pol), RPC_S_OK);
    } else {
        IS(RpcServerUseAllProtseqsIf(10, &srv, NULL), RPC_S_OK);
    }
    CHECK(binding_list_contains(ep_name), "UseAllProtseqsIf(%d) did not register interface endpoint '%s'", use_ex, ep_name);
    IS(RpcServerRegisterIf(&srv, NULL, NULL), RPC_S_OK);
    IS(RpcServerListen(1, 10, TRUE), RPC_S_OK);
    char sb[96];
    sprintf(sb, "ncalrpc:[%s]", ep_name);
    DWORD val = 0;
    IS(raw_call(sb, &kIfPlain, &val), RPC_S_OK);
    CHECK(val == 0x1440u, "UseAllProtseqsIf(%d) call val=0x%lx", use_ex, val);
    /* Empty interface endpoints -> 1703 */
    RPC_SERVER_INTERFACE empty = srv;
    empty.RpcProtseqEndpointCount = 0;
    empty.RpcProtseqEndpoint = NULL;
    IS(RpcServerUseAllProtseqsIf(10, &empty, NULL), RPC_S_PROTSEQ_NOT_SUPPORTED);
    IS(RpcMgmtStopServerListening(NULL), RPC_S_OK);
    IS(RpcMgmtWaitServerListen(), RPC_S_OK);
    return fails;
}

static void test_rpcs1(void)
{
    static RPC_DISPATCH_FUNCTION fns[] = { stub_quick };
    static RPC_DISPATCH_TABLE dt = { 1, fns, 0 };
    char ep_lrpc[64], ep_np[64], ep_ex_lrpc[64], ep_ex_np[64];
    DWORD pid = GetCurrentProcessId();
    sprintf(ep_lrpc, "rpc1440_if_lrpc_%lu", pid);
    sprintf(ep_np, "\\pipe\\rpc1440_if_np_%lu", pid);
    sprintf(ep_ex_lrpc, "rpc1440_ifex_lrpc_%lu", pid);
    sprintf(ep_ex_np, "\\pipe\\rpc1440_ifex_np_%lu", pid);

    RPC_PROTSEQ_ENDPOINT eps1[2] = {
        { (unsigned char *)"ncalrpc", (unsigned char *)ep_lrpc },
        { (unsigned char *)"ncacn_np", (unsigned char *)ep_np }
    };
    RPC_PROTSEQ_ENDPOINT eps2[2] = {
        { (unsigned char *)"ncalrpc", (unsigned char *)ep_ex_lrpc },
        { (unsigned char *)"ncacn_np", (unsigned char *)ep_ex_np }
    };
    RPC_SERVER_INTERFACE srv1 = { 0 }, srv2 = { 0 }, srv_empty = { 0 };
    srv1.Length = sizeof srv1; srv1.InterfaceId.SyntaxGUID = kIfPlain; srv1.InterfaceId.SyntaxVersion.MajorVersion = 1;
    srv1.TransferSyntax = kNdr20; srv1.DispatchTable = &dt;
    srv1.RpcProtseqEndpointCount = 2; srv1.RpcProtseqEndpoint = eps1;
    srv2 = srv1; srv2.RpcProtseqEndpoint = eps2;
    srv_empty = srv1; srv_empty.RpcProtseqEndpointCount = 0; srv_empty.RpcProtseqEndpoint = NULL;

    /* Missing protseq / empty endpoint table -> 1703 */
    RPC_POLICY pol = { sizeof pol, 0, 0 }, bad_pol = { 0, 0, 0 };
    IS(RpcServerUseProtseqIfA((RPC_CSTR)"ncacn_ip_tcp", 10, &srv1, NULL), RPC_S_PROTSEQ_NOT_SUPPORTED);
    IS(RpcServerUseProtseqIfW((RPC_WSTR)L"ncacn_ip_tcp", 10, &srv1, NULL), RPC_S_PROTSEQ_NOT_SUPPORTED);
    IS(RpcServerUseProtseqIfA((RPC_CSTR)"ncalrpc", 10, &srv_empty, NULL), RPC_S_PROTSEQ_NOT_SUPPORTED);
    IS(RpcServerUseProtseqIfExA((RPC_CSTR)"ncalrpc", 10, &srv_empty, NULL, &pol), RPC_S_PROTSEQ_NOT_SUPPORTED);
    IS(RpcServerUseProtseqIfExW((RPC_WSTR)L"ncalrpc", 10, &srv_empty, NULL, &pol), RPC_S_PROTSEQ_NOT_SUPPORTED);
    IS(RpcServerUseProtseqIfExA((RPC_CSTR)"ncalrpc", 10, &srv1, NULL, &bad_pol), RPC_S_INVALID_BOUND);
    IS(RpcServerUseProtseqIfExW((RPC_WSTR)L"ncalrpc", 10, &srv1, NULL, &bad_pol), RPC_S_INVALID_BOUND);

    /* Review #4: unterminated 4096-WCHAR protseq ending at guard page must return RPC_S_INVALID_ARG, not SIGSEGV */
    {
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 12288, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc 3 pages failed");
        if (pg) {
            DWORD oldp = 0;
            VirtualProtect(pg + 8192, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *wp = (WCHAR *)pg;
            for (int i = 0; i < 4096; i++) wp[i] = L'a';
            IS(RpcServerUseProtseqIfW((RPC_WSTR)wp, 10, &srv1, NULL), RPC_S_INVALID_ARG);
            IS(RpcServerUseProtseqIfExW((RPC_WSTR)wp, 10, &srv1, NULL, &pol), RPC_S_INVALID_ARG);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* Register via UseProtseqIfA/W and UseProtseqIfExA/W */
    IS(RpcServerUseProtseqIfA((RPC_CSTR)"ncalrpc", 10, &srv1, NULL), RPC_S_OK);
    IS(RpcServerUseProtseqIfW((RPC_WSTR)L"ncacn_np", 10, &srv1, NULL), RPC_S_OK);
    IS(RpcServerUseProtseqIfExW((RPC_WSTR)L"ncalrpc", 10, &srv2, NULL, &pol), RPC_S_OK);
    IS(RpcServerUseProtseqIfExA((RPC_CSTR)"ncacn_np", 10, &srv2, NULL, &pol), RPC_S_OK);

    CHECK(binding_list_contains(ep_lrpc), "UseProtseqIfA did not register '%s'", ep_lrpc);
    CHECK(binding_list_contains("rpc1440_if_np_"), "UseProtseqIfW did not register '%s'", ep_np);
    CHECK(binding_list_contains(ep_ex_lrpc), "UseProtseqIfExW did not register '%s'", ep_ex_lrpc);
    CHECK(binding_list_contains("rpc1440_ifex_np_"), "UseProtseqIfExA did not register '%s'", ep_ex_np);

    IS(RpcServerRegisterIf(&srv1, NULL, NULL), RPC_S_OK);
    IS(RpcServerListen(1, 10, TRUE), RPC_S_OK);

    /* Client connecting to each interface-named endpoint (including partial binding via RpcEpResolveBinding) */
    char sb[128];
    DWORD val = 0;
    sprintf(sb, "ncalrpc:[%s]", ep_lrpc);
    IS(raw_call(sb, &kIfPlain, &val), RPC_S_OK);
    CHECK(val == 0x1440u, "UseProtseqIfA call failed val=0x%lx", val);

    sprintf(sb, "ncalrpc:[%s]", ep_ex_lrpc);
    val = 0;
    IS(raw_call(sb, &kIfPlain, &val), RPC_S_OK);
    CHECK(val == 0x1440u, "UseProtseqIfExW call failed val=0x%lx", val);

    /* Partial binding resolved from interface's RpcProtseqEndpoint */
    RPC_BINDING_HANDLE ph = NULL;
    IS(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:", &ph), RPC_S_OK);
    IS(RpcEpResolveBinding(ph, &srv1), RPC_S_OK);
    val = 0;
    IS(raw_call_on_binding(ph, &kIfPlain, &val), RPC_S_OK);
    CHECK(val == 0x1440u, "partial binding via interface endpoint failed val=0x%lx", val);
    RpcBindingFree(&ph);

    /* Spawn child processes for RpcServerUseAllProtseqsIf and RpcServerUseAllProtseqsIfEx */
    for (int ex = 0; ex <= 1; ex++) {
        char self[MAX_PATH], cmd[MAX_PATH + 32];
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        GetModuleFileNameA(NULL, self, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" allif %d", self, ex);
        CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn allif %d", ex);
        DWORD code = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0,
              "child allif(%d) exit=%lu", ex, code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ================================================================== RPCS-2 */

static int child_rpcs2_client(const char *sb, const char *mode)
{
    DWORD mask = 0, val = 0;
    RPC_STATUS st_imp = raw_call(sb, &kIfImp, &mask);
    RPC_STATUS st_u   = raw_call(sb, &kIfSdUsers, &val);
    RPC_STATUS st_ls  = raw_call(sb, &kIfSdLs, &val);
    IS(st_imp, RPC_S_OK);
    if (!strcmp(mode, "normal")) {
        CHECK((mask & (1u | 2u | 4u | 16u)) == (1u | 2u | 4u | 16u) && !(mask & 8u),
              "normal client imp mask=0x%lx (expected Users=1, LS=0)", mask);
        IS(st_u, RPC_S_OK);
        IS(st_ls, RPC_S_ACCESS_DENIED);
    } else if (!strcmp(mode, "restricted")) {
        CHECK((mask & (1u | 2u | 16u)) == (1u | 2u | 16u) && !(mask & 4u) && !(mask & 8u),
              "restricted client imp mask=0x%lx (expected Users=0, LS=0)", mask);
        IS(st_u, RPC_S_ACCESS_DENIED);
        IS(st_ls, RPC_S_ACCESS_DENIED);
    } else if (!strcmp(mode, "localservice")) {
        CHECK((mask & (1u | 2u | 4u | 8u | 16u)) == (1u | 2u | 4u | 8u | 16u),
              "LocalService client imp mask=0x%lx (expected Users=1, LS=1)", mask);
        IS(st_u, RPC_S_ACCESS_DENIED);
        IS(st_ls, RPC_S_OK);
    }
    return fails;
}

static void run_rpcs2_child(HANDLE tok, const char *sb, const char *mode)
{
    char self[MAX_PATH], cmd[MAX_PATH + 128];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" rpcs2 \"%s\" %s", self, sb, mode);
    BOOL ok = tok ? CreateProcessAsUserA(tok, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)
                  : CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn rpcs2(%s) err=%lu", mode, GetLastError());
    if (!ok) return;
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0,
          "rpcs2 child(%s) exit=%lu", mode, code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_rpcs2(const char *sb)
{
    static RPC_DISPATCH_FUNCTION fq[] = { stub_quick }, fi[] = { stub_imp_probe };
    static RPC_DISPATCH_TABLE dtq = { 1, fq, 0 }, dti = { 1, fi, 0 };
    static RPC_SERVER_INTERFACE srv_u = { 0 }, srv_ls = { 0 }, srv_imp = { 0 };
    srv_u.Length = sizeof srv_u; srv_u.InterfaceId.SyntaxGUID = kIfSdUsers; srv_u.InterfaceId.SyntaxVersion.MajorVersion = 1;
    srv_u.TransferSyntax = kNdr20; srv_u.DispatchTable = &dtq;
    srv_ls = srv_u; srv_ls.InterfaceId.SyntaxGUID = kIfSdLs;
    srv_imp = srv_u; srv_imp.InterfaceId.SyntaxGUID = kIfImp; srv_imp.DispatchTable = &dti;

    RPC_STATUS (WINAPI *pRegIf3)(RPC_IF_HANDLE, UUID *, RPC_MGR_EPV *, unsigned, unsigned, unsigned, void *, void *) =
        (void *)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), "RpcServerRegisterIf3");
    CHECK(pRegIf3 != NULL, "RpcServerRegisterIf3 missing");

    void *sd_u  = sd_of("D:(D;;GA;;;LS)(A;;GA;;;BU)");
    void *sd_ls = sd_of("D:(A;;0x1;;;SY)(A;;0x1;;;LS)");
    IS(pRegIf3(&srv_u,  NULL, NULL, 0, 10, (unsigned)-1, NULL, sd_u),  RPC_S_OK);
    IS(pRegIf3(&srv_ls, NULL, NULL, 0, 10, (unsigned)-1, NULL, sd_ls), RPC_S_OK);
    IS(RpcServerRegisterIf(&srv_imp, NULL, NULL), RPC_S_OK);
    LocalFree(sd_u);
    LocalFree(sd_ls);

    /* Cross-process clients: normal, restricted (BU deny-only), LocalService */
    run_rpcs2_child(NULL, sb, "normal");

    HANDLE res_tok = make_restricted_token();
    run_rpcs2_child(res_tok, sb, "restricted");

    HANDLE ls_tok = NULL;
    CHECK(LogonUserA("LocalService", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &ls_tok),
          "LogonUserA(LocalService) err=%lu", GetLastError());
    if (ls_tok) {
        run_rpcs2_child(ls_tok, sb, "localservice");
        CloseHandle(ls_tok);
    }

    /* Reused binding handle must track thread token changes dynamically */
    RPC_BINDING_HANDLE h = NULL;
    IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &h), RPC_S_OK);
    DWORD mask = 0;
    IS(raw_call_on_binding(h, &kIfImp, &mask), RPC_S_OK);
    CHECK((mask & 4u) != 0, "reused binding call 1 (normal) expected Users=1, mask=0x%lx", mask);
    IS(raw_call_on_binding(h, &kIfSdUsers, &mask), RPC_S_OK);

    CHECK(ImpersonateLoggedOnUser(res_tok), "ImpersonateLoggedOnUser(res) err=%lu", GetLastError());
    mask = 0;
    IS(raw_call_on_binding(h, &kIfImp, &mask), RPC_S_OK);
    CHECK((mask & 4u) == 0, "reused binding call 2 (impersonating restricted) expected Users=0, mask=0x%lx", mask);
    IS(raw_call_on_binding(h, &kIfSdUsers, &mask), RPC_S_ACCESS_DENIED);
    RevertToSelf();

    mask = 0;
    IS(raw_call_on_binding(h, &kIfImp, &mask), RPC_S_OK);
    CHECK((mask & 4u) != 0, "reused binding call 3 (reverted) expected Users=1, mask=0x%lx", mask);
    RpcBindingFree(&h);

    /* Review #6: QoS ImpersonationType (ANONYMOUS & IDENTIFY) honored even with RPC_C_AUTHN_LEVEL_NONE */
    {
        RPC_BINDING_HANDLE qa = NULL, qi = NULL;
        RPC_SECURITY_QOS qos = { RPC_C_SECURITY_QOS_VERSION, RPC_C_QOS_CAPABILITIES_DEFAULT, RPC_C_QOS_IDENTITY_DYNAMIC, RPC_C_IMP_LEVEL_ANONYMOUS };
        IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &qa), RPC_S_OK);
        IS(RpcBindingSetAuthInfoExA(qa, NULL, RPC_C_AUTHN_LEVEL_NONE, RPC_C_AUTHN_WINNT, NULL, 0, &qos), RPC_S_OK);
        mask = 0;
        IS(raw_call_on_binding(qa, &kIfImp, &mask), RPC_S_OK);
        CHECK(!(mask & 1u) && (mask >> 16) == RPC_S_ACCESS_DENIED,
              "ANONYMOUS QoS expected RpcImpersonateClient=5, mask=0x%lx", mask);
        IS(raw_call_on_binding(qa, &kIfSdUsers, &mask), RPC_S_ACCESS_DENIED);
        RpcBindingFree(&qa);

        qos.ImpersonationType = RPC_C_IMP_LEVEL_IDENTIFY;
        IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &qi), RPC_S_OK);
        IS(RpcBindingSetAuthInfoExA(qi, NULL, RPC_C_AUTHN_LEVEL_NONE, RPC_C_AUTHN_WINNT, NULL, 0, &qos), RPC_S_OK);
        mask = 0;
        IS(raw_call_on_binding(qi, &kIfImp, &mask), RPC_S_OK);
        CHECK((mask & 3u) == 3u && ((mask >> 8) & 0xFu) == ((DWORD)SecurityIdentification + 1u),
              "IDENTIFY QoS expected SecurityIdentification(1), mask=0x%lx", mask);
        RpcBindingFree(&qi);
    }
    CloseHandle(res_tok);
}

/* ================================================================== RCM-12: [context_handle_noserialize] & RpcSsDontSerializeContext */

static HANDLE g_ctx_entered, g_ctx_unblock;
static volatile LONG g_ctx_rundowns;

static void __RPC_USER ctx12_rundown(void *c)
{
    InterlockedIncrement(&g_ctx_rundowns);
    HeapFree(GetProcessHeap(), 0, c);
}

/* Manager routines for kIfCtxOif (procs 0..5):
 *   0: LONG OpenCtx(handle_t h, void **ctx)
 *   1: LONG WaitNoSer(void *ctx)      -- [context_handle_noserialize] (0x04)
 *   2: LONG SignalNoSer(void *ctx)    -- [context_handle_noserialize] (0x04)
 *   3: LONG WaitPlain(void *ctx)      -- plain context handle (serialized unless RpcSsDontSerializeContext)
 *   4: LONG SignalPlain(void *ctx)    -- plain context handle
 *   5: LONG CloseCtx(void **ctx)      -- closes context handle */
static LONG __cdecl srv_open_ctx(handle_t h, void **ctx)
{
    (void)h;
    DWORD *p = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DWORD));
    *p = 0xCAFEu;
    *ctx = p;
    return 1;
}
static LONG __cdecl srv_wait_noser(void *ctx)
{
    if (!ctx || *(DWORD *)ctx != 0xCAFEu) return -1;
    SetEvent(g_ctx_entered);
    return WaitForSingleObject(g_ctx_unblock, 1500) == WAIT_OBJECT_0 ? 77 : -2;
}
static LONG __cdecl srv_signal_noser(void *ctx)
{
    if (!ctx || *(DWORD *)ctx != 0xCAFEu) return -1;
    SetEvent(g_ctx_unblock);
    return 88;
}
static LONG __cdecl srv_wait_plain(void *ctx)
{
    if (!ctx || *(DWORD *)ctx != 0xCAFEu) return -1;
    SetEvent(g_ctx_entered);
    return WaitForSingleObject(g_ctx_unblock, 1500) == WAIT_OBJECT_0 ? 77 : -2;
}
static LONG __cdecl srv_signal_plain(void *ctx)
{
    if (!ctx || *(DWORD *)ctx != 0xCAFEu) return -1;
    SetEvent(g_ctx_unblock);
    return 88;
}
static LONG __cdecl srv_close_ctx(void **ctx)
{
    if (ctx && *ctx) {
        HeapFree(GetProcessHeap(), 0, *ctx);
        *ctx = NULL;
    }
    return 99;
}
/* Review #7: safe concurrent-close wait (does not touch freed userContext after unblock) */
static LONG __cdecl srv_wait_noser_safe(void *ctx)
{
    if (!ctx) return -1;
    SetEvent(g_ctx_entered);
    return WaitForSingleObject(g_ctx_unblock, 1500) == WAIT_OBJECT_0 ? 78 : -2;
}
/* Review #3/#7: RpcSsContextLockExclusive / LockShared on a 2-param duplicate non-serialized context handle */
static HANDLE g_lock_entered, g_lock_release;
static volatile LONG g_lock_excl_active;
static LONG __cdecl srv_lock_excl_dup(void *c1, void *c2)
{
    if (!c1 || c1 != c2) return -1;
    RPC_STATUS st = RpcSsContextLockExclusive(NULL, c1);
    if (st) return -(LONG)st;
    InterlockedExchange(&g_lock_excl_active, 1);
    SetEvent(g_lock_entered);
    WaitForSingleObject(g_lock_release, 1500);
    InterlockedExchange(&g_lock_excl_active, 0);
    st = RpcSsContextLockShared(NULL, c1);
    if (st) return -(LONG)st;
    return 55;
}
static LONG __cdecl srv_check_not_excl(void *ctx)
{
    if (!ctx) return -1;
    return InterlockedCompareExchange(&g_lock_excl_active, 0, 0) ? -99 : 66;
}

static const unsigned char kCtxTypeFmt[] = {
    0x00, 0x00,
    /* off 2: [out] ctx_t* */          0x30, 0xA0, 0x00, 0x00,
    /* off 6: [in] ctx_t noserialize */ 0x30, 0x44, 0x00, 0x00,
    /* off 10: [in] ctx_t plain */      0x30, 0x40, 0x00, 0x00,
    /* off 14: [in,out] ctx_t* noser */ 0x30, 0xE4, 0x00, 0x00,
};

static const unsigned char kCtxProcFmt[] = {
    /* proc 0 (off 0): LONG OpenCtx([in] handle_t h, [out] ctx_t *c) -- 28 bytes */
    0x00, 0x00, U16(0), U16(2 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0110), U16(P_SZ),     U16(2),      /* [out, simpleref] ctx_t* */
    U16(0x0070), U16(2 * P_SZ), 0x08, 0x00,  /* return LONG */

    /* proc 1 (off 28): LONG WaitNoSer([in] ctx_t c) -- 30 bytes */
    0x00, 0x00, U16(1), U16(1 * P_SZ),
    0x30, 0x44, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0008), U16(0),        U16(6),      /* [in] ctx_t (0x44 = IN | NOSERIALIZE) */
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,

    /* proc 2 (off 58): LONG SignalNoSer([in] ctx_t c) -- 30 bytes */
    0x00, 0x00, U16(2), U16(1 * P_SZ),
    0x30, 0x44, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0008), U16(0),        U16(6),
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,

    /* proc 3 (off 88): LONG WaitPlain([in] ctx_t c) -- 30 bytes */
    0x00, 0x00, U16(3), U16(1 * P_SZ),
    0x30, 0x40, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0008), U16(0),        U16(10),
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,

    /* proc 4 (off 118): LONG SignalPlain([in] ctx_t c) -- 30 bytes */
    0x00, 0x00, U16(4), U16(1 * P_SZ),
    0x30, 0x40, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0008), U16(0),        U16(10),
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,

    /* proc 5 (off 148): LONG CloseCtx([in, out] ctx_t *c) -- 30 bytes */
    0x00, 0x00, U16(5), U16(1 * P_SZ),
    0x30, 0xE4, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0118), U16(0),        U16(14),
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,

    /* proc 6 (off 178): LONG WaitNoSerSafe([in] ctx_t c) -- 30 bytes */
    0x00, 0x00, U16(6), U16(1 * P_SZ),
    0x30, 0x44, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0008), U16(0),        U16(6),
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,

    /* proc 7 (off 208): LONG LockExclDup([in] ctx_t c1, [in] ctx_t c2) -- 36 bytes */
    0x00, 0x00, U16(7), U16(2 * P_SZ),
    0x30, 0x44, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x03,
    U16(0x0008), U16(0),        U16(6),
    U16(0x0008), U16(1 * P_SZ), U16(6),
    U16(0x0070), U16(2 * P_SZ), 0x08, 0x00,

    /* proc 8 (off 244): LONG CheckNotExcl([in] ctx_t c) -- 30 bytes */
    0x00, 0x00, U16(8), U16(1 * P_SZ),
    0x30, 0x44, U16(0), 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x02,
    U16(0x0008), U16(0),        U16(6),
    U16(0x0070), U16(1 * P_SZ), 0x08, 0x00,
};
static const unsigned short kCtxOffsets[] = { 0, 28, 58, 88, 118, 148, 178, 208, 244 };
static const NDR_RUNDOWN kCtxRundowns[] = { ctx12_rundown };
static const SERVER_ROUTINE kCtxRoutines[] = {
    (SERVER_ROUTINE)srv_open_ctx,
    (SERVER_ROUTINE)srv_wait_noser,
    (SERVER_ROUTINE)srv_signal_noser,
    (SERVER_ROUTINE)srv_wait_plain,
    (SERVER_ROUTINE)srv_signal_plain,
    (SERVER_ROUTINE)srv_close_ctx,
    (SERVER_ROUTINE)srv_wait_noser_safe,
    (SERVER_ROUTINE)srv_lock_excl_dup,
    (SERVER_ROUTINE)srv_check_not_excl,
};
static RPC_DISPATCH_FUNCTION kCtxDispatchFns[] = {
    NdrServerCall2, NdrServerCall2, NdrServerCall2, NdrServerCall2, NdrServerCall2, NdrServerCall2,
    NdrServerCall2, NdrServerCall2, NdrServerCall2
};
static RPC_DISPATCH_TABLE kCtxDispatch = { 9, kCtxDispatchFns, 0 };
static RPC_SERVER_INTERFACE kCtxSrvIf;
static RPC_CLIENT_INTERFACE kCtxCliIf;
static MIDL_STUB_DESC kCtxSrvDesc, kCtxCliDesc;
static MIDL_SERVER_INFO kCtxSrvInfo;

static void init_ctx_oif(void)
{
    kCtxSrvIf.Length = sizeof kCtxSrvIf;
    kCtxSrvIf.InterfaceId.SyntaxGUID = kIfCtxOif;
    kCtxSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kCtxSrvIf.TransferSyntax = kNdr20;
    kCtxSrvIf.DispatchTable = &kCtxDispatch;
    kCtxSrvIf.InterpreterInfo = &kCtxSrvInfo;

    kCtxCliIf.Length = sizeof kCtxCliIf;
    kCtxCliIf.InterfaceId = kCtxSrvIf.InterfaceId;
    kCtxCliIf.TransferSyntax = kNdr20;

    kCtxSrvDesc.RpcInterfaceInformation = &kCtxSrvIf;
    kCtxSrvDesc.pfnAllocate = MIDL_user_allocate;
    kCtxSrvDesc.pfnFree = MIDL_user_free;
    kCtxSrvDesc.apfnNdrRundownRoutines = kCtxRundowns;
    kCtxSrvDesc.pFormatTypes = kCtxTypeFmt;
    kCtxSrvDesc.Version = 0x50002;
    kCtxSrvDesc.MIDLVersion = 0x8000253;

    kCtxCliDesc = kCtxSrvDesc;
    kCtxCliDesc.RpcInterfaceInformation = &kCtxCliIf;

    kCtxSrvInfo.pStubDesc = &kCtxSrvDesc;
    kCtxSrvInfo.DispatchTable = kCtxRoutines;
    kCtxSrvInfo.ProcString = kCtxProcFmt;
    kCtxSrvInfo.FmtStringOffset = kCtxOffsets;
}

static LONG cli_open_ctx(handle_t h, void **ctx)
{
#ifdef _WIN64
    return (LONG)NdrClientCall2(&kCtxCliDesc, &kCtxProcFmt[0], h, ctx).Simple;
#else
    void *frame[2] = { h, ctx };
    return (LONG)NdrClientCall2(&kCtxCliDesc, &kCtxProcFmt[0], frame).Simple;
#endif
}
static LONG cli_ctx_call(int proc, void *arg)
{
#ifdef _WIN64
    return (LONG)NdrClientCall2(&kCtxCliDesc, &kCtxProcFmt[kCtxOffsets[proc]], arg).Simple;
#else
    void *frame[1] = { arg };
    return (LONG)NdrClientCall2(&kCtxCliDesc, &kCtxProcFmt[kCtxOffsets[proc]], frame).Simple;
#endif
}

static LONG cli_ctx_call2(int proc, void *a1, void *a2)
{
#ifdef _WIN64
    return (LONG)NdrClientCall2(&kCtxCliDesc, &kCtxProcFmt[kCtxOffsets[proc]], a1, a2).Simple;
#else
    void *frame[2] = { a1, a2 };
    return (LONG)NdrClientCall2(&kCtxCliDesc, &kCtxProcFmt[kCtxOffsets[proc]], frame).Simple;
#endif
}

struct ctx_wait_arg { int proc; void *ctx; void *ctx2; LONG res; };
static DWORD WINAPI ctx_wait_thr(void *p)
{
    struct ctx_wait_arg *a = (struct ctx_wait_arg *)p;
    a->res = a->ctx2 ? cli_ctx_call2(a->proc, a->ctx, a->ctx2) : cli_ctx_call(a->proc, a->ctx);
    return 0;
}

static void test_rcm12(const char *sb)
{
    init_ctx_oif();
    g_ctx_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_ctx_unblock = CreateEventA(NULL, TRUE, FALSE, NULL);
    IS(RpcServerRegisterIf(&kCtxSrvIf, NULL, NULL), RPC_S_OK);

    RPC_BINDING_HANDLE h = NULL;
    IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &h), RPC_S_OK);
    void *ctx = NULL;
    IS(cli_open_ctx(h, &ctx), 1);
    CHECK(ctx != NULL, "OpenCtx returned NULL");

    /* 1. [context_handle_noserialize] (0x04): SignalNoSer unblocks WaitNoSer concurrently */
    ResetEvent(g_ctx_entered);
    ResetEvent(g_ctx_unblock);
    struct ctx_wait_arg wa = { 1, ctx, NULL, 0 };
    HANDLE t = CreateThread(NULL, 0, ctx_wait_thr, &wa, 0, NULL);
    CHECK(WaitForSingleObject(g_ctx_entered, 2000) == WAIT_OBJECT_0, "WaitNoSer did not enter");
    DWORD t0 = GetTickCount();
    IS(cli_ctx_call(2, ctx), 88);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "WaitNoSer thread did not finish");
    DWORD elapsed = GetTickCount() - t0;
    CHECK(wa.res == 77, "WaitNoSer res=%ld (expected 77 — serialized deadlock if -2!)", wa.res);
    CHECK(elapsed < 1000, "WaitNoSer/SignalNoSer took %lu ms (serialized!)", elapsed);
    CloseHandle(t);

    /* 1b. Review #3/#7: RpcSsContextLockExclusive on duplicate 2-param noserialize handle must not self-deadlock
     * and must exclude a concurrent non-serialized call until LockShared/return */
    g_lock_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_lock_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_lock_excl_active = 0;
    struct ctx_wait_arg la = { 7, ctx, ctx, 0 };
    HANDLE tl = CreateThread(NULL, 0, ctx_wait_thr, &la, 0, NULL);
    CHECK(WaitForSingleObject(g_lock_entered, 2000) == WAIT_OBJECT_0,
          "Review #3: LockExclDup deadlocked or did not enter!");
    struct ctx_wait_arg ca = { 8, ctx, NULL, 0 };
    HANDLE tc = CreateThread(NULL, 0, ctx_wait_thr, &ca, 0, NULL);
    CHECK(WaitForSingleObject(tc, 40) == WAIT_TIMEOUT, "CheckNotExcl bypassed LockExclusive!");
    SetEvent(g_lock_release);
    CHECK(WaitForSingleObject(tl, 2000) == WAIT_OBJECT_0 && la.res == 55, "LockExclDup res=%ld", la.res);
    CHECK(WaitForSingleObject(tc, 2000) == WAIT_OBJECT_0 && ca.res == 66, "CheckNotExcl res=%ld", ca.res);
    CloseHandle(tl);
    CloseHandle(tc);

    /* 2. Review #7: TRUE concurrent CloseCtx while WaitNoSerSafe is STILL active on the server */
    ResetEvent(g_ctx_entered);
    ResetEvent(g_ctx_unblock);
    wa.proc = 6; wa.ctx = ctx; wa.ctx2 = NULL; wa.res = 0;
    t = CreateThread(NULL, 0, ctx_wait_thr, &wa, 0, NULL);
    CHECK(WaitForSingleObject(g_ctx_entered, 2000) == WAIT_OBJECT_0, "WaitNoSerSafe did not enter");
    /* CloseCtx runs WHILE WaitNoSerSafe is blocked inside the server! */
    void *ctx_to_close = ctx;
    IS(cli_ctx_call(5, &ctx_to_close), 99);
    CHECK(ctx_to_close == NULL, "CloseCtx did not clear client handle");
    /* Now unblock WaitNoSerSafe — SCtx must still be alive until WaitNoSerSafe finishes (zero UAF)! */
    SetEvent(g_ctx_unblock);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && wa.res == 78, "WaitNoSerSafe res=%ld", wa.res);
    CloseHandle(t);
    RpcBindingFree(&h);

    /* 3. RpcSsDontSerializeContext in a child process (so global switch doesn't affect other tests) */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" dontser", self);
    CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn dontser");
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0,
          "dontser child exit=%lu", code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static int child_dont_serialize(void)
{
    init_ctx_oif();
    g_ctx_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_ctx_unblock = CreateEventA(NULL, TRUE, FALSE, NULL);
    RpcSsDontSerializeContext();
    char ep[64], sb[96];
    sprintf(ep, "rpc1440_dontser_%lu", GetCurrentProcessId());
    sprintf(sb, "ncalrpc:[%s]", ep);
    IS(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL), RPC_S_OK);
    IS(RpcServerRegisterIf(&kCtxSrvIf, NULL, NULL), RPC_S_OK);
    IS(RpcServerListen(1, 10, TRUE), RPC_S_OK);

    RPC_BINDING_HANDLE h = NULL;
    IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &h), RPC_S_OK);
    void *ctx = NULL;
    IS(cli_open_ctx(h, &ctx), 1);
    /* WaitPlain / SignalPlain have flag 0x40 (NOT 0x04), relying on RpcSsDontSerializeContext() */
    struct ctx_wait_arg wa = { 3, ctx, NULL, 0 };
    HANDLE t = CreateThread(NULL, 0, ctx_wait_thr, &wa, 0, NULL);
    CHECK(WaitForSingleObject(g_ctx_entered, 2000) == WAIT_OBJECT_0, "WaitPlain did not enter");
    DWORD t0 = GetTickCount();
    IS(cli_ctx_call(4, ctx), 88);
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0, "WaitPlain did not finish");
    DWORD elapsed = GetTickCount() - t0;
    CHECK(wa.res == 77, "WaitPlain with RpcSsDontSerializeContext res=%ld (expected 77)", wa.res);
    CHECK(elapsed < 1000, "WaitPlain/SignalPlain took %lu ms", elapsed);
    CloseHandle(t);
    IS(cli_ctx_call(5, &ctx), 99);
    RpcBindingFree(&h);
    IS(RpcMgmtStopServerListening(NULL), RPC_S_OK);
    IS(RpcMgmtWaitServerListen(), RPC_S_OK);
    return fails;
}

/* ================================================================== RCM-22: Inline (/Os) [in] context handle */

static HANDLE g_os_hold_in, g_os_hold_go;
static RPC_SERVER_INTERFACE kOsSrvIf;
static MIDL_STUB_DESC kOsDesc;

static void __RPC_STUB os_stub_open(PRPC_MESSAGE m)
{
    MIDL_STUB_MESSAGE sm;
    NdrServerInitializeNew(m, &sm, &kOsDesc);
    NDR_SCONTEXT s = NdrContextHandleInitialize(&sm, NULL);
    *NDRSContextValue(s) = (void *)(uintptr_t)0x55AAu;
    sm.BufferLength = 24;
    m->BufferLength = 24;
    I_RpcGetBuffer(m);
    sm.Buffer = (unsigned char *)m->Buffer;
    NdrServerContextNewMarshall(&sm, s, NULL, &kCtxTypeFmt[2]);
    m->BufferLength = (unsigned int)(sm.Buffer - (unsigned char *)m->Buffer);
}

/* Inline /Os [in] context handle stub: calls NdrServerContextNewUnmarshall, NEVER marshals back */
static void __RPC_STUB os_stub_use(PRPC_MESSAGE m)
{
    MIDL_STUB_MESSAGE sm;
    NdrServerInitializeNew(m, &sm, &kOsDesc);
    NDR_SCONTEXT s = NdrServerContextNewUnmarshall(&sm, &kCtxTypeFmt[10]);
    DWORD ok = (*NDRSContextValue(s) == (void *)(uintptr_t)0x55AAu) ? 123u : 0u;
    sm.BufferLength = 4;
    m->BufferLength = 4;
    I_RpcGetBuffer(m);
    *(DWORD *)m->Buffer = ok;
}

/* Inline /Os slow dummy call on same binding to occupy connection 1 while thread 2 uses connection 2 */
static void __RPC_STUB os_stub_hold(PRPC_MESSAGE m)
{
    SetEvent(g_os_hold_in);
    WaitForSingleObject(g_os_hold_go, 5000);
    m->BufferLength = 4;
    if (!I_RpcGetBuffer(m)) *(DWORD *)m->Buffer = 1;
}

static void __RPC_STUB os_stub_close(PRPC_MESSAGE m)
{
    MIDL_STUB_MESSAGE sm;
    NdrServerInitializeNew(m, &sm, &kOsDesc);
    NDR_SCONTEXT s = NdrServerContextNewUnmarshall(&sm, &kCtxTypeFmt[14]);
    *NDRSContextValue(s) = NULL;
    sm.BufferLength = 24;
    m->BufferLength = 24;
    I_RpcGetBuffer(m);
    sm.Buffer = (unsigned char *)m->Buffer;
    NdrServerContextNewMarshall(&sm, s, NULL, &kCtxTypeFmt[14]);
    m->BufferLength = (unsigned int)(sm.Buffer - (unsigned char *)m->Buffer);
}
/* Review #2: double NDRSContextMarshall in one call must not underflow SCtx::users */
static void __RPC_STUB os_stub_dbl_marshal(PRPC_MESSAGE m)
{
    MIDL_STUB_MESSAGE sm;
    NdrServerInitializeNew(m, &sm, &kOsDesc);
    NDR_SCONTEXT s = NdrServerContextNewUnmarshall(&sm, &kCtxTypeFmt[6]);
    BYTE wire1[20], wire2[20];
    NDRSContextMarshall(s, wire1, NULL);
    NDRSContextMarshall(s, wire2, NULL);   /* second marshal on already-released entry must be a no-op */
    m->BufferLength = 4;
    if (!I_RpcGetBuffer(m)) *(DWORD *)m->Buffer = 777u;
}

static RPC_CLIENT_INTERFACE kOsCliIf;

static RPC_STATUS os_cli_open(RPC_BINDING_HANDLE h, void **ctx_out)
{
    RPC_MESSAGE m = { 0 };
    m.Handle = h; m.RpcInterfaceInformation = &kOsCliIf; m.ProcNum = 0; m.BufferLength = 0;
    RPC_STATUS st = I_RpcGetBuffer(&m);
    if (!st) st = I_RpcSendReceive(&m);
    if (!st) {
        NDRCContextUnmarshall(ctx_out, h, m.Buffer, m.DataRepresentation);
        I_RpcFreeBuffer(&m);
    }
    return st;
}
static RPC_STATUS os_cli_use(void *ctx, DWORD *out)
{
    RPC_BINDING_HANDLE h = NDRCContextBinding(ctx);
    RPC_MESSAGE m = { 0 };
    m.Handle = h; m.RpcInterfaceInformation = &kOsCliIf; m.ProcNum = 1; m.BufferLength = 20;
    RPC_STATUS st = I_RpcGetBuffer(&m);
    if (!st) {
        NDRCContextMarshall(ctx, m.Buffer);
        st = I_RpcSendReceive(&m);
        if (!st && out && m.BufferLength >= 4) *out = *(DWORD *)m.Buffer;
        if (!st) I_RpcFreeBuffer(&m);
    }
    return st;
}
static RPC_STATUS os_cli_close(void **ctx)
{
    RPC_BINDING_HANDLE h = NDRCContextBinding(*ctx);
    RPC_MESSAGE m = { 0 };
    m.Handle = h; m.RpcInterfaceInformation = &kOsCliIf; m.ProcNum = 3; m.BufferLength = 20;
    RPC_STATUS st = I_RpcGetBuffer(&m);
    if (!st) {
        NDRCContextMarshall(*ctx, m.Buffer);
        st = I_RpcSendReceive(&m);
        if (!st) {
            NDRCContextUnmarshall(ctx, h, m.Buffer, m.DataRepresentation);
            I_RpcFreeBuffer(&m);
        }
    }
    return st;
}
static DWORD WINAPI os_hold_thr(void *p)
{
    RPC_BINDING_HANDLE h = (RPC_BINDING_HANDLE)p;
    RPC_MESSAGE m = { 0 };
    m.Handle = h; m.RpcInterfaceInformation = &kOsCliIf; m.ProcNum = 2; m.BufferLength = 0;
    if (!I_RpcGetBuffer(&m) && !I_RpcSendReceive(&m)) I_RpcFreeBuffer(&m);
    return 0;
}
struct os_use_arg { void *ctx; DWORD val; RPC_STATUS st; };
static DWORD WINAPI os_use_thr(void *p)
{
    struct os_use_arg *a = (struct os_use_arg *)p;
    a->st = os_cli_use(a->ctx, &a->val);
    return 0;
}

static void test_rcm22(const char *sb)
{
    static RPC_DISPATCH_FUNCTION fns[] = { os_stub_open, os_stub_use, os_stub_hold, os_stub_close, os_stub_dbl_marshal };
    static RPC_DISPATCH_TABLE dt = { 5, fns, 0 };
    kOsSrvIf.Length = sizeof kOsSrvIf;
    kOsSrvIf.InterfaceId.SyntaxGUID = kIfCtxOs;
    kOsSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kOsSrvIf.TransferSyntax = kNdr20;
    kOsSrvIf.DispatchTable = &dt;
    kOsCliIf.Length = sizeof kOsCliIf;
    kOsCliIf.InterfaceId = kOsSrvIf.InterfaceId;
    kOsCliIf.TransferSyntax = kNdr20;
    kOsDesc.RpcInterfaceInformation = &kOsSrvIf;
    kOsDesc.pfnAllocate = MIDL_user_allocate;
    kOsDesc.pfnFree = MIDL_user_free;
    kOsDesc.pFormatTypes = kCtxTypeFmt;

    g_os_hold_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_os_hold_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    IS(RpcServerRegisterIf(&kOsSrvIf, NULL, NULL), RPC_S_OK);

    RPC_BINDING_HANDLE h = NULL;
    IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &h), RPC_S_OK);
    void *ctx = NULL;
    IS(os_cli_open(h, &ctx), RPC_S_OK);
    CHECK(ctx != NULL, "os_cli_open returned NULL");

    /* Call 1 on connection 1 (leaves busy=1 forever if RCM-22 is unfixed!) */
    DWORD val = 0;
    IS(os_cli_use(ctx, &val), RPC_S_OK);
    CHECK(val == 123u, "os_cli_use(1) val=%lu", val);

    /* Occupy connection 1 so call 2 MUST open connection 2 (different server thread!) */
    HANDLE th = CreateThread(NULL, 0, os_hold_thr, h, 0, NULL);
    CHECK(WaitForSingleObject(g_os_hold_in, 2000) == WAIT_OBJECT_0, "os_hold did not enter");

    /* Call 2 on connection 2 MUST complete promptly, NOT hang forever! */
    struct os_use_arg ua = { ctx, 0, 999 };
    HANDLE tu = CreateThread(NULL, 0, os_use_thr, &ua, 0, NULL);
    DWORD wr = WaitForSingleObject(tu, 2000);
    CHECK(wr == WAIT_OBJECT_0, "RCM-22 HANG: /Os [in] context handle stayed locked for second connection!");
    if (wr == WAIT_OBJECT_0) {
        CHECK(ua.st == RPC_S_OK && ua.val == 123u, "os_cli_use(2) st=%ld val=%lu", ua.st, ua.val);
        CloseHandle(tu);
        /* Review #2: double NDRSContextMarshall must not corrupt SCtx refcount before close */
        {
            RPC_BINDING_HANDLE hb = NDRCContextBinding(ctx);
            RPC_MESSAGE m = { 0 };
            m.Handle = hb; m.RpcInterfaceInformation = &kOsCliIf; m.ProcNum = 4; m.BufferLength = 20;
            IS(I_RpcGetBuffer(&m), RPC_S_OK);
            NDRCContextMarshall(ctx, m.Buffer);
            IS(I_RpcSendReceive(&m), RPC_S_OK);
            CHECK(m.BufferLength >= 4 && *(DWORD *)m.Buffer == 777u, "os_stub_dbl_marshal failed");
            I_RpcFreeBuffer(&m);
        }
        /* Close on connection 2 while connection 1 is still held */
        IS(os_cli_close(&ctx), RPC_S_OK);
        CHECK(ctx == NULL, "os_cli_close did not null ctx");
    } else {
        /* Unblock and leak thread handle so process can exit without hanging */
        TerminateThread(tu, 1);
        CloseHandle(tu);
    }
    SetEvent(g_os_hold_go);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    RpcBindingFree(&h);
}

/* ================================================================== SCM-13: Async RPC Client */

static HANDLE g_async_srv_in, g_async_srv_go;

static LONG __cdecl srv_slow_add(handle_t h, LONG a, LONG b, LONG *sum)
{
    (void)h;
    SetEvent(g_async_srv_in);
    WaitForSingleObject(g_async_srv_go, 5000);
    *sum = a + b;
    return a + b + 100;
}

static const unsigned char kAsyncTypeFmt[] = { 0x00, 0x00 };

/* Server proc format: LONG SlowAdd([in] handle_t h, [in] LONG a, [in] LONG b, [out] LONG *sum) */
static const unsigned char kAsyncSrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
/* Client async proc format: void SlowAdd(PRPC_ASYNC_STATE pAsync, [in] handle_t h, [in] LONG a, [in] LONG b, [out] LONG *sum)
 * Offset 0 is pAsync, explicit handle is at P_SZ, a at 2*P_SZ, b at 3*P_SZ, sum at 4*P_SZ, return at 5*P_SZ. */
static const unsigned char kAsyncCliProcFmt[] = {
    0x00, 0x00, U16(0), U16(5 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x04,      /* 0x84 = HasAsyncHandle | HasReturn */
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(4 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(5 * P_SZ), 0x08, 0x00,
};
static const unsigned short kAsyncOffsets[] = { 0 };
static const SERVER_ROUTINE kAsyncRoutines[] = { (SERVER_ROUTINE)srv_slow_add };
static RPC_DISPATCH_FUNCTION kAsyncDispatchFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kAsyncDispatch = { 1, kAsyncDispatchFns, 0 };
static RPC_SERVER_INTERFACE kAsyncSrvIf;
static RPC_CLIENT_INTERFACE kAsyncCliIf;
static MIDL_STUB_DESC kAsyncSrvDesc, kAsyncCliDesc;
static MIDL_SERVER_INFO kAsyncSrvInfo;
#ifdef _WIN64
static MIDL_STUBLESS_PROXY_INFO kAsyncProxyInfo;
#endif

static void init_async_if(void)
{
    kAsyncSrvIf.Length = sizeof kAsyncSrvIf;
    kAsyncSrvIf.InterfaceId.SyntaxGUID = kIfAsync;
    kAsyncSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kAsyncSrvIf.TransferSyntax = kNdr20;
    kAsyncSrvIf.DispatchTable = &kAsyncDispatch;
    kAsyncSrvIf.InterpreterInfo = &kAsyncSrvInfo;

    kAsyncCliIf.Length = sizeof kAsyncCliIf;
    kAsyncCliIf.InterfaceId = kAsyncSrvIf.InterfaceId;
    kAsyncCliIf.TransferSyntax = kNdr20;

    kAsyncSrvDesc.RpcInterfaceInformation = &kAsyncSrvIf;
    kAsyncSrvDesc.pfnAllocate = MIDL_user_allocate;
    kAsyncSrvDesc.pfnFree = MIDL_user_free;
    kAsyncSrvDesc.pFormatTypes = kAsyncTypeFmt;
    kAsyncSrvDesc.Version = 0x50002;
    kAsyncSrvDesc.MIDLVersion = 0x8000253;

    kAsyncCliDesc = kAsyncSrvDesc;
    kAsyncCliDesc.RpcInterfaceInformation = &kAsyncCliIf;

    kAsyncSrvInfo.pStubDesc = &kAsyncSrvDesc;
    kAsyncSrvInfo.DispatchTable = kAsyncRoutines;
    kAsyncSrvInfo.ProcString = kAsyncSrvProcFmt;
    kAsyncSrvInfo.FmtStringOffset = kAsyncOffsets;

#ifdef _WIN64
    kAsyncProxyInfo.pStubDesc = &kAsyncCliDesc;
    kAsyncProxyInfo.ProcFormatString = kAsyncCliProcFmt;
    kAsyncProxyInfo.FormatStringOffset = kAsyncOffsets;
#endif
}

static void cli_async_slow_add(PRPC_ASYNC_STATE as, handle_t h, LONG a, LONG b, LONG *sum)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kAsyncCliDesc, kAsyncCliProcFmt, as, h, a, b, sum);
#else
    void *frame[5] = { as, h, (void *)(intptr_t)a, (void *)(intptr_t)b, sum };
    NdrAsyncClientCall(&kAsyncCliDesc, kAsyncCliProcFmt, frame);
#endif
}

static volatile LONG g_apc_hits;
static PRPC_ASYNC_STATE g_apc_as;
static RPC_ASYNC_EVENT g_apc_ev;
static void WINAPI async_apc_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)ctx;
    g_apc_as = as;
    g_apc_ev = ev;
    InterlockedIncrement(&g_apc_hits);
}
static HANDLE g_cb_done;
static LONG g_cb_status, g_cb_ret;
static void WINAPI async_direct_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)ctx;
    (void)ev;
    g_cb_status = RpcAsyncCompleteCall(as, &g_cb_ret);
    SetEvent(g_cb_done);
}

static void test_scm13(const char *sb)
{
    init_async_if();
    g_async_srv_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_async_srv_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    IS(RpcServerRegisterIf(&kAsyncSrvIf, NULL, NULL), RPC_S_OK);

    RPC_BINDING_HANDLE h = NULL;
    IS(RpcBindingFromStringBindingA((RPC_CSTR)sb, &h), RPC_S_OK);

    /* 5a: Non-blocking dispatch + Event notification + same-thread server unblock + post-complete Cancel */
    {
        RPC_ASYNC_STATE as;
        IS(RpcAsyncInitializeHandle(&as, sizeof as), RPC_S_OK);
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);

        ResetEvent(g_async_srv_in);
        ResetEvent(g_async_srv_go);
        LONG out_sum = -1;
        DWORD t0 = GetTickCount();
        cli_async_slow_add(&as, h, 17, 25, &out_sum);
        DWORD start_ms = GetTickCount() - t0;
        CHECK(start_ms < 500, "SCM-13: NdrAsyncClientCall blocked for %lu ms!", start_ms);

        /* Must still be pending before server is released */
        CHECK(WaitForSingleObject(g_async_srv_in, 2000) == WAIT_OBJECT_0, "async server did not receive call");
        IS(RpcAsyncGetCallStatus(&as), RPC_S_ASYNC_CALL_PENDING);
        struct { LONG ret; DWORD canary; } rbox = { 0, 0xA5A55A5Au };
        IS(RpcAsyncCompleteCall(&as, &rbox.ret), RPC_S_ASYNC_CALL_PENDING);

        /* Review #5: double-dispatch on an already-active RPC_ASYNC_STATE must raise RPC_S_INVALID_ASYNC_HANDLE (1914) */
        {
            PVOID veh = AddVectoredExceptionHandler(1, rpc_veh);
            DWORD exc = 0;
            LONG dup_sum = 0;
            g_exc_code = 0;
            if (setjmp(g_exc_jmp) == 0) {
                InterlockedExchange(&g_exc_catch, 1);
                cli_async_slow_add(&as, h, 1, 1, &dup_sum);
                InterlockedExchange(&g_exc_catch, 0);
            } else {
                exc = g_exc_code;
            }
            RemoveVectoredExceptionHandler(veh);
            CHECK(exc == RPC_S_INVALID_ASYNC_HANDLE, "Review #5: double-dispatch exc=%lu (expected 1914)", exc);
        }

        /* Unblock server FROM THE SAME THREAD that started the async call! */
        SetEvent(g_async_srv_go);
        CHECK(WaitForSingleObject(as.u.hEvent, 2000) == WAIT_OBJECT_0, "async Event notification did not fire");
        IS(RpcAsyncGetCallStatus(&as), RPC_S_OK);

        /* Cancel after completion MUST NOT overwrite result with 1818 */
        IS(RpcAsyncCancelCall(&as, TRUE), RPC_S_OK);
        IS(RpcAsyncGetCallStatus(&as), RPC_S_OK);

        IS(RpcAsyncCompleteCall(&as, &rbox.ret), RPC_S_OK);
        CHECK(rbox.ret == 142 && out_sum == 42 && rbox.canary == 0xA5A55A5Au,
              "async Event result ret=%ld out_sum=%ld canary=0x%lx", rbox.ret, out_sum, rbox.canary);
        CloseHandle(as.u.hEvent);
    }

    /* 5b: RpcAsyncCancelCall(as, TRUE) cancels a stuck call immediately */
    {
        RPC_ASYNC_STATE as;
        IS(RpcAsyncInitializeHandle(&as, sizeof as), RPC_S_OK);
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);

        ResetEvent(g_async_srv_in);
        ResetEvent(g_async_srv_go);
        LONG out_sum = 0x7777;
        cli_async_slow_add(&as, h, 1, 2, &out_sum);
        CHECK(WaitForSingleObject(g_async_srv_in, 2000) == WAIT_OBJECT_0, "cancel test server did not enter");
        IS(RpcAsyncGetCallStatus(&as), RPC_S_ASYNC_CALL_PENDING);

        DWORD t0 = GetTickCount();
        IS(RpcAsyncCancelCall(&as, TRUE), RPC_S_OK);
        /* Review #6: RpcAsyncGetCallStatus immediately after abortive cancel must report CANCELLED, not PENDING */
        IS(RpcAsyncGetCallStatus(&as), RPC_S_CALL_CANCELLED);
        CHECK(WaitForSingleObject(as.u.hEvent, 2000) == WAIT_OBJECT_0, "cancel did not signal event");
        DWORD cancel_ms = GetTickCount() - t0;
        CHECK(cancel_ms < 1000, "RpcAsyncCancelCall took %lu ms (waited for server!)", cancel_ms);
        IS(RpcAsyncGetCallStatus(&as), RPC_S_CALL_CANCELLED);
        LONG ret = 999;
        IS(RpcAsyncCompleteCall(&as, &ret), RPC_S_CALL_CANCELLED);

        /* Release server thread cleanly */
        SetEvent(g_async_srv_go);
        CloseHandle(as.u.hEvent);
    }

    /* 5c: RpcNotificationTypeIoc (IOCP notification) */
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort err=%lu", GetLastError());
        RPC_ASYNC_STATE as;
        IS(RpcAsyncInitializeHandle(&as, sizeof as), RPC_S_OK);
        as.NotificationType = RpcNotificationTypeIoc;
        as.u.IOC.hIOPort = iocp;
        as.u.IOC.dwNumberOfBytesTransferred = 0x1234;
        as.u.IOC.dwCompletionKey = 0x5678;
        OVERLAPPED ov = { 0 };
        as.u.IOC.lpOverlapped = &ov;

        ResetEvent(g_async_srv_in);
        ResetEvent(g_async_srv_go);
        LONG out_sum = 0;
        cli_async_slow_add(&as, h, 10, 20, &out_sum);
        CHECK(WaitForSingleObject(g_async_srv_in, 2000) == WAIT_OBJECT_0, "IOCP server did not enter");
        SetEvent(g_async_srv_go);

        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED got_ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &got_ov, 2000), "GetQueuedCompletionStatus failed");
        CHECK(bytes == 0x1234 && key == 0x5678 && got_ov == &ov, "IOCP values bytes=0x%lx key=0x%Ix ov=%p", bytes, key, got_ov);
        LONG ret = 0;
        IS(RpcAsyncCompleteCall(&as, &ret), RPC_S_OK);
        CHECK(ret == 130 && out_sum == 30, "IOCP result ret=%ld sum=%ld", ret, out_sum);
        CloseHandle(iocp);
    }

    /* 5d: RpcNotificationTypeApc (APC notification with hThread == NULL -> calling thread) */
    {
        RPC_ASYNC_STATE as;
        IS(RpcAsyncInitializeHandle(&as, sizeof as), RPC_S_OK);
        as.NotificationType = RpcNotificationTypeApc;
        as.u.APC.NotificationRoutine = async_apc_cb;
        as.u.APC.hThread = NULL;
        g_apc_hits = 0; g_apc_as = NULL; g_apc_ev = (RPC_ASYNC_EVENT)99;

        ResetEvent(g_async_srv_in);
        ResetEvent(g_async_srv_go);
        LONG out_sum = 0;
        cli_async_slow_add(&as, h, 3, 4, &out_sum);
        CHECK(WaitForSingleObject(g_async_srv_in, 2000) == WAIT_OBJECT_0, "APC server did not enter");
        SetEvent(g_async_srv_go);

        DWORD sr = SleepEx(2000, TRUE);
        CHECK(sr == WAIT_IO_COMPLETION, "SleepEx returned %lu (expected WAIT_IO_COMPLETION)", sr);
        CHECK(g_apc_hits == 1 && g_apc_as == &as && g_apc_ev == RpcCallComplete,
              "APC callback hits=%ld as=%p ev=%d", g_apc_hits, g_apc_as, (int)g_apc_ev);
        LONG ret = 0;
        IS(RpcAsyncCompleteCall(&as, &ret), RPC_S_OK);
        CHECK(ret == 107 && out_sum == 7, "APC result ret=%ld sum=%ld", ret, out_sum);
    }

    /* 5d2: RpcNotificationTypeCallback completing inside the callback itself (must not deadlock) */
    {
        g_cb_done = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_cb_status = -1; g_cb_ret = 0;
        RPC_ASYNC_STATE as;
        IS(RpcAsyncInitializeHandle(&as, sizeof as), RPC_S_OK);
        as.NotificationType = RpcNotificationTypeCallback;
        as.u.NotificationRoutine = async_direct_cb;
        ResetEvent(g_async_srv_in);
        ResetEvent(g_async_srv_go);
        LONG out_sum = 0;
        cli_async_slow_add(&as, h, 8, 9, &out_sum);
        CHECK(WaitForSingleObject(g_async_srv_in, 2000) == WAIT_OBJECT_0, "Callback server did not enter");
        SetEvent(g_async_srv_go);
        CHECK(WaitForSingleObject(g_cb_done, 2000) == WAIT_OBJECT_0, "Callback notification did not fire");
        CHECK(g_cb_status == RPC_S_OK && g_cb_ret == 117 && out_sum == 17,
              "Callback result st=%ld ret=%ld sum=%ld", g_cb_status, g_cb_ret, out_sum);
        CloseHandle(g_cb_done);
    }

#ifdef _WIN64
    /* 5e: Ndr64AsyncClientCall non-blocking dispatch on x64 */
    {
        typedef CLIENT_CALL_RETURN (WINAPI *ndr64_async_t)(PMIDL_STUBLESS_PROXY_INFO, ULONG, void *, ...);
        ndr64_async_t pNdr64Async = (ndr64_async_t)GetProcAddress(GetModuleHandleA("rpcrt4.dll"), "Ndr64AsyncClientCall");
        CHECK(pNdr64Async != NULL, "Ndr64AsyncClientCall missing");
        if (pNdr64Async) {
            RPC_ASYNC_STATE as;
            IS(RpcAsyncInitializeHandle(&as, sizeof as), RPC_S_OK);
            as.NotificationType = RpcNotificationTypeEvent;
            as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
            ResetEvent(g_async_srv_in);
            ResetEvent(g_async_srv_go);
            LONG out_sum = 0;
            DWORD t0 = GetTickCount();
            pNdr64Async(&kAsyncProxyInfo, 0, NULL, &as, h, 50, 60, &out_sum);
            CHECK(GetTickCount() - t0 < 500, "Ndr64AsyncClientCall blocked!");
            CHECK(WaitForSingleObject(g_async_srv_in, 2000) == WAIT_OBJECT_0, "Ndr64Async server did not enter");
            IS(RpcAsyncGetCallStatus(&as), RPC_S_ASYNC_CALL_PENDING);
            SetEvent(g_async_srv_go);
            CHECK(WaitForSingleObject(as.u.hEvent, 2000) == WAIT_OBJECT_0, "Ndr64Async event did not fire");
            LONG ret = 0;
            IS(RpcAsyncCompleteCall(&as, &ret), RPC_S_OK);
            CHECK(ret == 210 && out_sum == 110, "Ndr64Async result ret=%ld sum=%ld", ret, out_sum);
            CloseHandle(as.u.hEvent);
        }
    }
#endif

    RpcBindingFree(&h);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "allif")) return child_all_protseqs_if(atoi(argv[2]));
    if (argc > 3 && !strcmp(argv[1], "rpcs2")) return child_rpcs2_client(argv[2], argv[3]);
    if (argc > 1 && !strcmp(argv[1], "dontser")) return child_dont_serialize();

    test_rpcs1();

    char ep[64], sb[96];
    sprintf(ep, "rpc1440_main_%lu", GetCurrentProcessId());
    sprintf(sb, "ncalrpc:[%s]", ep);
    IS(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL), RPC_S_OK);

    test_rpcs2(sb);
    test_rcm12(sb);
    test_rcm22(sb);
    test_scm13(sb);

    IS(RpcMgmtStopServerListening(NULL), RPC_S_OK);
    IS(RpcMgmtWaitServerListen(), RPC_S_OK);

    if (!fails) printf("TEST_RPC_IMPERSONATE_1440 OK\n");
    return fails != 0;
}
