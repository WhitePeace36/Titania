/*
 * Bug Hunt 24 Networking & Security regression test (test_h24_net_1440), dual-arch:
 *   1.  P1 p2_security_ext.cpp      Authz >256 dynamic groups & restricted SIDs + fail-closed unreadable array
 *   2.  P1 rpc_rt.cpp               RPC endpoint creation & mapper lookup (EINTR/EINPROGRESS live check)
 *   3.  P1 rpc_rt.cpp + rpcrt4_ext  RpcEpResolveBinding off-lock SEH AV parity & TowerExplode probes + TOCTOU
 *   4.  P1 iphlpapi.cpp             SendARP & put_table (GetExtendedTcpTable/UdpTable/TcpTable/UdpTable) probes
 *   5.  P1 kernelbase_win10_sec.cpp CFG/CET fallible alloc + >65536 EH targets & >16384 CET ranges
 *   6.  P1 urlmon.cpp               CopyBindInfo SEH unwind across COM AppCall + self-aliasing round-trip
 *   7.  P2 advapi32_sec_audit_ext   >1024 ACTRL_OVERLAPPED entries retained + CancelOverlappedAccess honored
 *   8.  P2 iphlpapi.cpp             IPv6 dwLocalScopeId / dwRemoteScopeId in diag_dump & tcp6/udp6 tables
 *   9.  P2 snmp_net_ext.cpp         SNMP, WinSNMP, WSD, ClusApi, MPRAPI & Traffic Control caps removed
 *   10. P2 msxml_http.cpp           HttpRequest password overwrite/dtor + SiteTearOff::SetSite SEH unwind
 *   11. P2 crypto_cng_props.inc     BCryptSetProperty >16 MiB salt buffer + fallible alloc + wipe
 */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0002401u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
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

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* ================================================================== 1. Authz >256 dynamic groups & restricted SIDs */
typedef BOOL (WINAPI *PFN_COMPUTE_DYN)(HANDLE, void *, SID_AND_ATTRIBUTES **, DWORD *, SID_AND_ATTRIBUTES **, DWORD *);
typedef void (WINAPI *PFN_FREE_DYN)(SID_AND_ATTRIBUTES *);
typedef struct {
    ACCESS_MASK DesiredAccess;
    PSID PrincipalSelfSid;
    void *ObjectTypeList;
    DWORD ObjectTypeListLength;
    void *OptionalArguments;
} AUTHZ_REQ_T;
typedef struct {
    DWORD ResultListLength;
    ACCESS_MASK *GrantedAccessMask;
    DWORD *SaclEvaluationResults;
    DWORD *Error;
} AUTHZ_REP_T;

typedef struct {
    int mode; /* 0 = 300 dyn groups, 1 = 300 restricted SIDs, 2 = unreadable array */
    SID_AND_ATTRIBUTES *arr;
    BYTE (*sids)[12];
    DWORD count;
} AuthzDynArg;

static void make_subauth_sid(BYTE out[12], DWORD rid)
{
    memset(out, 0, 12);
    out[0] = 1; out[1] = 1; out[7] = 5;
    memcpy(out + 8, &rid, 4);
}

static BOOL WINAPI test_compute_dyn(HANDLE hctx, void *arg, SID_AND_ATTRIBUTES **gsa, DWORD *gcnt,
                                    SID_AND_ATTRIBUTES **rsa, DWORD *rcnt)
{
    (void)hctx;
    AuthzDynArg *a = (AuthzDynArg *)arg;
    *gsa = NULL; *gcnt = 0; *rsa = NULL; *rcnt = 0;
    if (a->mode == 0) {
        *gsa = a->arr; *gcnt = a->count;
    } else if (a->mode == 1) {
        *rsa = a->arr; *rcnt = a->count;
    } else if (a->mode == 2) {
        *gsa = (SID_AND_ATTRIBUTES *)(uintptr_t)0x1000;
        *gcnt = 8;
    }
    return TRUE;
}

static void test_1_authz(void)
{
    HMODULE mod = LoadLibraryA("authz.dll");
    CHECK(mod != NULL, "LoadLibrary authz.dll");
    if (!mod) return;
    typedef BOOL (WINAPI *init_rm_t)(DWORD, void *, PFN_COMPUTE_DYN, PFN_FREE_DYN, const WCHAR *, HANDLE *);
    typedef BOOL (WINAPI *free_rm_t)(HANDLE);
    typedef BOOL (WINAPI *init_sid_t)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *free_ctx_t)(HANDLE);
    typedef BOOL (WINAPI *check_t)(DWORD, HANDLE, AUTHZ_REQ_T *, HANDLE, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, DWORD, AUTHZ_REP_T *, HANDLE *);
    init_rm_t pInitRm = (init_rm_t)GetProcAddress(mod, "AuthzInitializeResourceManager");
    free_rm_t pFreeRm = (free_rm_t)GetProcAddress(mod, "AuthzFreeResourceManager");
    init_sid_t pInitSid = (init_sid_t)GetProcAddress(mod, "AuthzInitializeContextFromSid");
    free_ctx_t pFreeCtx = (free_ctx_t)GetProcAddress(mod, "AuthzFreeContext");
    check_t pCheck = (check_t)GetProcAddress(mod, "AuthzAccessCheck");
    CHECK(pInitRm && pFreeRm && pInitSid && pFreeCtx && pCheck, "authz exports");
    if (!pInitRm || !pFreeRm || !pInitSid || !pFreeCtx || !pCheck) return;

    HANDLE rm = NULL;
    CHECK(pInitRm(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, test_compute_dyn, NULL, L"h24", &rm) && rm, "AuthzInitializeResourceManager");
    if (!rm) return;

    BYTE user_sid[12];
    make_subauth_sid(user_sid, 1001);
    const DWORD N = 300;
    SID_AND_ATTRIBUTES *arr = (SID_AND_ATTRIBUTES *)calloc(N, sizeof(*arr));
    BYTE (*sids)[12] = (BYTE (*)[12])calloc(N, 12);
    for (DWORD i = 0; i < N; i++) {
        make_subauth_sid(sids[i], 5000 + i);
        arr[i].Sid = sids[i];
        arr[i].Attributes = SE_GROUP_ENABLED;
    }

    /* Mode 0: 300 dynamic groups; DACL grants READ only to group #299 (beyond old 256 cap) */
    BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    BYTE acl_buf[256];
    InitializeSecurityDescriptor(sd_buf, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION);
    AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, FILE_READ_DATA, sids[N - 1]);
    SetSecurityDescriptorOwner(sd_buf, user_sid, FALSE);
    SetSecurityDescriptorGroup(sd_buf, user_sid, FALSE);
    SetSecurityDescriptorDacl(sd_buf, TRUE, (PACL)acl_buf, FALSE);

    AuthzDynArg a0 = { 0, arr, sids, N };
    LUID luid = { 1, 0 };
    HANDLE ctx0 = NULL;
    CHECK(pInitSid(0, user_sid, rm, NULL, luid, &a0, &ctx0) && ctx0, "AuthzInitSid >256 dyn groups");
    if (ctx0) {
        AUTHZ_REQ_T req = { FILE_READ_DATA, NULL, NULL, 0, NULL };
        ACCESS_MASK gm = 0; DWORD err = 999;
        AUTHZ_REP_T rep = { 1, &gm, NULL, &err };
        CHECK(pCheck(0, ctx0, &req, NULL, sd_buf, NULL, 0, &rep, NULL), "AuthzAccessCheck >256 dyn groups");
        CHECK(gm == FILE_READ_DATA && err == ERROR_SUCCESS, "dyn group #299 granted access gm=%#lx err=%lu", (unsigned long)gm, (unsigned long)err);
        pFreeCtx(ctx0);
    }

    /* Mode 1: 300 restricted SIDs none matching user_sid; DACL grants READ to user_sid -> MUST BE DENIED (not fail-open!) */
    BYTE sd2_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    BYTE acl2_buf[256];
    InitializeSecurityDescriptor(sd2_buf, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl((PACL)acl2_buf, sizeof(acl2_buf), ACL_REVISION);
    AddAccessAllowedAce((PACL)acl2_buf, ACL_REVISION, FILE_READ_DATA, user_sid);
    SetSecurityDescriptorOwner(sd2_buf, user_sid, FALSE);
    SetSecurityDescriptorGroup(sd2_buf, user_sid, FALSE);
    SetSecurityDescriptorDacl(sd2_buf, TRUE, (PACL)acl2_buf, FALSE);

    AuthzDynArg a1 = { 1, arr, sids, N };
    HANDLE ctx1 = NULL;
    CHECK(pInitSid(0, user_sid, rm, NULL, luid, &a1, &ctx1) && ctx1, "AuthzInitSid >256 restricted SIDs");
    if (ctx1) {
        AUTHZ_REQ_T req = { FILE_READ_DATA, NULL, NULL, 0, NULL };
        ACCESS_MASK gm = 0xFFFFFFFFu; DWORD err = 0;
        AUTHZ_REP_T rep = { 1, &gm, NULL, &err };
        CHECK(pCheck(0, ctx1, &req, NULL, sd2_buf, NULL, 0, &rep, NULL), "AuthzAccessCheck >256 restricted");
        CHECK(gm == 0 && err == ERROR_ACCESS_DENIED, "restricted SIDs >256 enforced (not fail-open) gm=%#lx err=%lu", (unsigned long)gm, (unsigned long)err);
        pFreeCtx(ctx1);
    }

    /* Mode 2: unreadable dynamic group array -> MUST FAIL CLOSED */
    AuthzDynArg a2 = { 2, NULL, NULL, 0 };
    HANDLE ctx2 = (HANDLE)(uintptr_t)0xDEAD;
    SetLastError(0);
    CHECK(!pInitSid(0, user_sid, rm, NULL, luid, &a2, &ctx2) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuthzInitSid unreadable dyn array fails closed gle=%lu", (unsigned long)GetLastError());

    free(arr);
    free(sids);
    pFreeRm(rm);
}

/* ================================================================== 2 & 3. RPC endpoints, RpcEpResolveBinding, TowerExplode */
typedef struct { GUID guid; unsigned short maj, min; } RPC_SYN_ID_T;
typedef struct { unsigned char *ps, *ep; } RPC_PE_T;
typedef struct {
    unsigned Length;
    RPC_SYN_ID_T IfId, XferSyn;
    void *DispatchTable;
    unsigned ProtseqEpCount;
    RPC_PE_T *ProtseqEp;
    void *MgrEpv;
    const void *InterpInfo;
    unsigned Flags;
} RPC_IF_T;
typedef struct { ULONG len; BYTE data[1]; } TWR_T;

typedef struct {
    LONG (WINAPI *pExplode)(const TWR_T *, RPC_SYN_ID_T *, RPC_SYN_ID_T *, char **, char **, char **);
    TWR_T *twr;
    volatile LONG stop;
} TwrRaceArg;

static DWORD WINAPI twr_mutator(void *p)
{
    TwrRaceArg *a = (TwrRaceArg *)p;
    BYTE orig[64];
    ULONG n = a->twr->len < sizeof(orig) ? a->twr->len : (ULONG)sizeof(orig);
    memcpy(orig, a->twr->data, n);
    unsigned x = 1;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->twr->data[0] = (BYTE)((x++) & 0x3F);
        a->twr->data[2] = (BYTE)(x * 7);
        memcpy(a->twr->data, orig, n);
    }
    return 0;
}

typedef struct {
    LONG (WINAPI *pResolve)(void *, void *);
    void *bh;
    void *itf;
} ResolveArg;

static void call_resolve(void *p)
{
    ResolveArg *a = (ResolveArg *)p;
    (void)a->pResolve(a->bh, a->itf);
}

static int faults_av(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXCEPTION_ACCESS_VIOLATION;
}

static void test_2_3_rpc(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4.dll");
    if (!rpc) return;
    typedef LONG (WINAPI *use_ep_t)(const char *, unsigned, const char *, void *);
    typedef LONG (WINAPI *comp_t)(const char *, const char *, const char *, const char *, const char *, char **);
    typedef LONG (WINAPI *from_sb_t)(const char *, void **);
    typedef LONG (WINAPI *free_b_t)(void **);
    typedef LONG (WINAPI *free_s_t)(char **);
    typedef LONG (WINAPI *resolve_t)(void *, void *);
    typedef LONG (WINAPI *tcons_t)(const RPC_SYN_ID_T *, const RPC_SYN_ID_T *, const char *, const char *, const char *, TWR_T **);
    typedef LONG (WINAPI *texp_t)(const TWR_T *, RPC_SYN_ID_T *, RPC_SYN_ID_T *, char **, char **, char **);
    typedef void (WINAPI *irfree_t)(void *);

    use_ep_t pUseEp = (use_ep_t)GetProcAddress(rpc, "RpcServerUseProtseqEpA");
    comp_t pComp = (comp_t)GetProcAddress(rpc, "RpcStringBindingComposeA");
    from_sb_t pFromSb = (from_sb_t)GetProcAddress(rpc, "RpcBindingFromStringBindingA");
    free_b_t pFreeB = (free_b_t)GetProcAddress(rpc, "RpcBindingFree");
    free_s_t pFreeS = (free_s_t)GetProcAddress(rpc, "RpcStringFreeA");
    resolve_t pResolve = (resolve_t)GetProcAddress(rpc, "RpcEpResolveBinding");
    tcons_t pCons = (tcons_t)GetProcAddress(rpc, "TowerConstruct");
    texp_t pExp = (texp_t)GetProcAddress(rpc, "TowerExplode");
    irfree_t pIrFree = (irfree_t)GetProcAddress(rpc, "I_RpcFree");
    CHECK(pUseEp && pComp && pFromSb && pFreeB && pFreeS && pResolve && pCons && pExp && pIrFree, "rpcrt4 exports");
    if (!pUseEp || !pComp || !pFromSb || !pFreeB || !pFreeS || !pResolve || !pCons || !pExp || !pIrFree) return;

    /* Bug 2: live endpoint creation works cleanly */
    char ep_name[64];
    snprintf(ep_name, sizeof(ep_name), "h24_rpc_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(pUseEp("ncalrpc", 10, ep_name, NULL) == 0, "RpcServerUseProtseqEpA");
    CHECK(pUseEp("ncalrpc", 10, ep_name, NULL) == 0, "RpcServerUseProtseqEpA idempotent same proc");

    /* Bug 3a: RpcEpResolveBinding raises Win11 SEH STATUS_ACCESS_VIOLATION off-lock without leaking b->lock */
    char *sb = NULL;
    void *bh = NULL;
    CHECK(pComp(NULL, "ncalrpc", NULL, NULL, NULL, &sb) == 0 && sb, "RpcStringBindingComposeA");
    CHECK(pFromSb(sb, &bh) == 0 && bh, "RpcBindingFromStringBindingA");
    pFreeS(&sb);
    if (bh) {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
        CHECK(pResolve(bh, NULL) == 1753 /* EPT_S_NOT_REGISTERED */, "RpcEpResolveBinding NULL itf");
        if (noacc) {
            ResolveArg ra = { pResolve, bh, noacc };
            CHECK(faults_av(call_resolve, &ra), "RpcEpResolveBinding bad itf ptr SEH AV");

            RPC_IF_T bad1;
            memset(&bad1, 0, sizeof(bad1));
            bad1.Length = sizeof(bad1);
            bad1.ProtseqEpCount = 1;
            bad1.ProtseqEp = (RPC_PE_T *)noacc;
            ra.itf = &bad1;
            CHECK(faults_av(call_resolve, &ra), "RpcEpResolveBinding bad ProtseqEp ptr SEH AV");

            RPC_PE_T pe_bad = { (unsigned char *)noacc, (unsigned char *)"ep" };
            bad1.ProtseqEp = &pe_bad;
            CHECK(faults_av(call_resolve, &ra), "RpcEpResolveBinding bad protseq str SEH AV");

            RPC_PE_T pe_good = { (unsigned char *)"ncalrpc", (unsigned char *)ep_name };
            bad1.ProtseqEp = &pe_good;
            CHECK(pResolve(bh, &bad1) == 0, "RpcEpResolveBinding valid well-known ep after SEH faults");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
        void *saved_bh = bh;
        CHECK(pFreeB(&bh) == 0 && bh == NULL, "RpcBindingFree after SEH faults");
        CHECK(pResolve(saved_bh, NULL) == 1702 /* RPC_S_INVALID_BINDING */,
              "RpcEpResolveBinding freed handle invalid (no BindingRef leak)");
    }

    /* Bug 3b: TowerExplode probes all 5 output pointers + TOCTOU snapshot */
    RPC_SYN_ID_T obj = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, 1, 0 };
    RPC_SYN_ID_T syn = { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f,0xe8,0x08,0x00,0x2b,0x10,0x48,0x60 } }, 2, 0 };
    TWR_T *twr = NULL;
    CHECK(pCons(&obj, &syn, "ncalrpc", ep_name, "", &twr) == 0 && twr, "TowerConstruct");
    if (twr) {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        CHECK(pExp(twr, (RPC_SYN_ID_T *)ro, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "TowerExplode ro object");
        CHECK(pExp(twr, NULL, (RPC_SYN_ID_T *)ro, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "TowerExplode ro syntax");
        CHECK(pExp(twr, NULL, NULL, (char **)ro, NULL, NULL) == ERROR_INVALID_PARAMETER, "TowerExplode ro protseq");
        CHECK(pExp(twr, NULL, NULL, NULL, (char **)ro, NULL) == ERROR_INVALID_PARAMETER, "TowerExplode ro endpoint");
        CHECK(pExp(twr, NULL, NULL, NULL, NULL, (char **)ro) == ERROR_INVALID_PARAMETER, "TowerExplode ro address");
        VirtualFree(ro, 0, MEM_RELEASE);

        RPC_SYN_ID_T o2 = {0}, s2 = {0};
        char *ps = NULL, *ep = NULL, *ad = NULL;
        CHECK(pExp(twr, &o2, &s2, &ps, &ep, &ad) == 0 && ps && ep && strcmp(ps, "ncalrpc") == 0 && strcmp(ep, ep_name) == 0,
              "TowerExplode valid");
        if (ps) pIrFree(ps);
        if (ep) pIrFree(ep);
        if (ad) pIrFree(ad);

        /* TOCTOU race on tower_octet_string */
        TwrRaceArg ra = { pExp, twr, 0 };
        HANDLE th = CreateThread(NULL, 0, twr_mutator, &ra, 0, NULL);
        for (int i = 0; i < 200; i++) {
            char *rps = NULL, *rep = NULL, *rad = NULL;
            RPC_SYN_ID_T ro2, rs2;
            LONG r = pExp(twr, &ro2, &rs2, &rps, &rep, &rad);
            if (r == 0) {
                if (rps) pIrFree(rps);
                if (rep) pIrFree(rep);
                if (rad) pIrFree(rad);
            }
        }
        InterlockedExchange(&ra.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        pIrFree(twr);
    }
}

/* ================================================================== 4 & 8. iphlpapi SendARP/put_table probes & IPv6 scope IDs */
typedef struct {
    BYTE LocalAddr[16];
    DWORD LocalScopeId;
    DWORD LocalPort;
    BYTE RemoteAddr[16];
    DWORD RemoteScopeId;
    DWORD RemotePort;
    DWORD State;
    DWORD OwningPid;
} MIB_TCP6ROW_PID_T;

typedef struct {
    BYTE LocalAddr[16];
    DWORD LocalScopeId;
    DWORD LocalPort;
    DWORD OwningPid;
} MIB_UDP6ROW_PID_T;

static void test_4_8_iphlpapi(void)
{
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary iphlpapi.dll");
    if (!iph) return;
    typedef DWORD (WINAPI *sendarp_t)(DWORD, DWORD, void *, ULONG *);
    typedef DWORD (WINAPI *gettcp_ex_t)(void *, DWORD *, BOOL, ULONG, int, ULONG);
    typedef DWORD (WINAPI *getudp_ex_t)(void *, DWORD *, BOOL, ULONG, int, ULONG);
    typedef DWORD (WINAPI *gettcp_t)(void *, DWORD *, BOOL);

    sendarp_t pArp = (sendarp_t)GetProcAddress(iph, "SendARP");
    gettcp_ex_t pTcpEx = (gettcp_ex_t)GetProcAddress(iph, "GetExtendedTcpTable");
    getudp_ex_t pUdpEx = (getudp_ex_t)GetProcAddress(iph, "GetExtendedUdpTable");
    gettcp_t pTcp4 = (gettcp_t)GetProcAddress(iph, "GetTcpTable");
    gettcp_t pTcp6 = (gettcp_t)GetProcAddress(iph, "GetTcp6Table");
    gettcp_t pTcp6_2 = (gettcp_t)GetProcAddress(iph, "GetTcp6Table2");
    gettcp_t pUdp4 = (gettcp_t)GetProcAddress(iph, "GetUdpTable");
    CHECK(pArp && pTcpEx && pUdpEx && pTcp4 && pTcp6 && pTcp6_2 && pUdp4, "iphlpapi exports");
    if (!pArp || !pTcpEx || !pUdpEx || !pTcp4 || !pTcp6 || !pTcp6_2 || !pUdp4) return;

    void *ro = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    *(DWORD *)ro = 65536;
    VirtualProtect(ro, 65536, PAGE_READONLY, &oldp);

    BYTE mac[8] = {0};
    ULONG alen = 6;
    CHECK(pArp(0x0100007Fu, 0, ro, &alen) == ERROR_INVALID_PARAMETER, "SendARP ro mac");
    CHECK(pArp(0x0100007Fu, 0, mac, (ULONG *)ro) == ERROR_INVALID_PARAMETER, "SendARP ro len");
    CHECK(pArp(0x0100007Fu, 0, mac, (ULONG *)(uintptr_t)0x1000) == ERROR_INVALID_PARAMETER, "SendARP bad len");

    DWORD huge = 65536;
    CHECK(pTcpEx(NULL, (DWORD *)ro, FALSE, AF_INET, 5, 0) == ERROR_INVALID_PARAMETER, "GetExtendedTcpTable ro size");
    CHECK(pTcpEx(ro, &huge, FALSE, AF_INET, 5, 0) == ERROR_INVALID_PARAMETER, "GetExtendedTcpTable ro buf");
    CHECK(pUdpEx(ro, &huge, FALSE, AF_INET, 1, 0) == ERROR_INVALID_PARAMETER, "GetExtendedUdpTable ro buf");
    CHECK(pTcp4(ro, &huge, FALSE) == ERROR_INVALID_PARAMETER, "GetTcpTable ro buf");
    CHECK(pUdp4(ro, &huge, FALSE) == ERROR_INVALID_PARAMETER, "GetUdpTable ro buf");
    CHECK(pTcp6(ro, &huge, FALSE) == ERROR_INVALID_PARAMETER, "GetTcp6Table ro buf");
    CHECK(pTcp6_2(ro, &huge, FALSE) == ERROR_INVALID_PARAMETER, "GetTcp6Table2 ro buf");
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Bug 8: IPv6 scope IDs */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        /* Always verify ::1 listener gets scope 0 */
        SOCKET s_lo = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (s_lo != INVALID_SOCKET) {
            struct sockaddr_in6 a6;
            memset(&a6, 0, sizeof(a6));
            a6.sin6_family = AF_INET6;
            a6.sin6_addr.s6_addr[15] = 1;
            if (bind(s_lo, (struct sockaddr *)&a6, sizeof(a6)) == 0 && listen(s_lo, 4) == 0) {
                int slen = sizeof(a6);
                if (getsockname(s_lo, (struct sockaddr *)&a6, &slen) == 0) {
                    DWORD tsz = 0;
                    pTcpEx(NULL, &tsz, FALSE, AF_INET6, 3 /* TCP_TABLE_OWNER_PID_LISTENER */, 0);
                    BYTE *tbuf = tsz ? (BYTE *)malloc(tsz) : NULL;
                    if (tbuf && pTcpEx(tbuf, &tsz, FALSE, AF_INET6, 3, 0) == NO_ERROR) {
                        DWORD cnt = *(DWORD *)tbuf;
                        MIB_TCP6ROW_PID_T *rows = (MIB_TCP6ROW_PID_T *)(tbuf + 4);
                        int found = 0;
                        for (DWORD i = 0; i < cnt; i++) {
                            if (rows[i].LocalPort == a6.sin6_port && rows[i].OwningPid == GetCurrentProcessId()) {
                                CHECK(rows[i].LocalScopeId == 0 && rows[i].RemoteScopeId == 0,
                                      "::1 listener scope must be 0 got l=%lu r=%lu",
                                      (unsigned long)rows[i].LocalScopeId, (unsigned long)rows[i].RemoteScopeId);
                                found = 1;
                                break;
                            }
                        }
                        CHECK(found, "found ::1 TCP6 listener in GetExtendedTcpTable");
                    }
                    free(tbuf);
                }
            }
            closesocket(s_lo);
        }

        /* Probe for any fe80:: link-local address via GetAdaptersAddresses to test non-zero scope ID */
        typedef ULONG (WINAPI *gaa_t)(ULONG, ULONG, void *, void *, ULONG *);
        gaa_t pGaa = (gaa_t)GetProcAddress(iph, "GetAdaptersAddresses");
        if (pGaa) {
            ULONG asz = 0;
            pGaa(AF_INET6, 0, NULL, NULL, &asz);
            BYTE *abuf = asz ? (BYTE *)malloc(asz) : NULL;
            if (abuf && pGaa(AF_INET6, 0, NULL, abuf, &asz) == NO_ERROR) {
                /* Walk IP_ADAPTER_ADDRESSES_LH -> FirstUnicastAddress */
                typedef struct UA_T { ULONG Len; DWORD Flags; struct UA_T *Next; struct { SOCKADDR *lpSockaddr; INT iSockaddrLength; } Addr; } UA_T;
                typedef struct AA_T {
                    ULONG Len; DWORD IfIdx; struct AA_T *Next; char *Name; UA_T *FirstUni;
                } AA_T;
                for (AA_T *aa = (AA_T *)abuf; aa; aa = aa->Next) {
                    for (UA_T *ua = aa->FirstUni; ua; ua = ua->Next) {
                        if (!ua->Addr.lpSockaddr || ua->Addr.iSockaddrLength < (int)sizeof(struct sockaddr_in6)) continue;
                        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ua->Addr.lpSockaddr;
                        if (s6->sin6_family == AF_INET6 && s6->sin6_addr.s6_addr[0] == 0xFE &&
                            (s6->sin6_addr.s6_addr[1] & 0xC0) == 0x80 && s6->sin6_scope_id != 0) {
                            SOCKET sl = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
                            if (sl != INVALID_SOCKET) {
                                struct sockaddr_in6 b6 = *s6;
                                b6.sin6_port = 0;
                                if (bind(sl, (struct sockaddr *)&b6, sizeof(b6)) == 0 && listen(sl, 4) == 0) {
                                    int blen = sizeof(b6);
                                    if (getsockname(sl, (struct sockaddr *)&b6, &blen) == 0) {
                                        DWORD tsz = 0;
                                        pTcpEx(NULL, &tsz, FALSE, AF_INET6, 3, 0);
                                        BYTE *tbuf = tsz ? (BYTE *)malloc(tsz) : NULL;
                                        if (tbuf && pTcpEx(tbuf, &tsz, FALSE, AF_INET6, 3, 0) == NO_ERROR) {
                                            DWORD cnt = *(DWORD *)tbuf;
                                            MIB_TCP6ROW_PID_T *rows = (MIB_TCP6ROW_PID_T *)(tbuf + 4);
                                            for (DWORD i = 0; i < cnt; i++) {
                                                if (rows[i].LocalPort == b6.sin6_port && rows[i].OwningPid == GetCurrentProcessId()) {
                                                    CHECK(rows[i].LocalScopeId == htonl(s6->sin6_scope_id),
                                                          "fe80 TCP6 LocalScopeId expected %#lx got %#lx",
                                                          (unsigned long)htonl(s6->sin6_scope_id), (unsigned long)rows[i].LocalScopeId);
                                                    break;
                                                }
                                            }
                                        }
                                        free(tbuf);
                                    }
                                }
                                closesocket(sl);
                            }
                            goto done_ll;
                        }
                    }
                }
            }
        done_ll:
            free(abuf);
        }
        WSACleanup();
    }
}

/* ================================================================== 5. CFG / CET fallible alloc & uncapped sets */
typedef struct { ULONG_PTR Offset; ULONG_PTR Flags; } CFG_CTI_T;
typedef struct { ULONG_PTR TargetAddress; ULONG_PTR Flags; } EH_TGT_T;
typedef struct { ULONG_PTR BaseAddress; SIZE_T Size; ULONG_PTR Flags; } CET_RNG_T;

static void test_5_cfg_cet(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "LoadLibrary kernelbase.dll");
    if (!kb) return;
    typedef BOOL (WINAPI *set_cfg_t)(HANDLE, void *, SIZE_T, ULONG, CFG_CTI_T *);
    typedef BOOL (WINAPI *set_eh_t)(HANDLE, USHORT, EH_TGT_T *);
    typedef BOOL (WINAPI *set_cet_t)(HANDLE, USHORT, CET_RNG_T *);
    set_cfg_t pCfg = (set_cfg_t)GetProcAddress(kb, "SetProcessValidCallTargets");
    set_eh_t pEh = (set_eh_t)GetProcAddress(kb, "SetProcessDynamicEHContinuationTargets");
    set_cet_t pCet = (set_cet_t)GetProcAddress(kb, "SetProcessDynamicEnforcedCetCompatibleRanges");
    CHECK(pCfg && pEh && pCet, "CFG/CET exports");
    if (!pCfg || !pEh || !pCet) return;

    void *mem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CFG_CTI_T cti = { 16, 1 };
    CHECK(pCfg(GetCurrentProcess(), mem, 4096, 1, &cti) && (cti.Flags & 2), "SetProcessValidCallTargets valid");
    /* Huge count with unreadable tail must return FALSE (no std::terminate) */
    SetLastError(0);
    CHECK(!pCfg(GetCurrentProcess(), mem, 4096, 0x10000000u, &cti), "SetProcessValidCallTargets huge fails cleanly");
    VirtualFree(mem, 0, MEM_RELEASE);

    /* >65536 EH continuation targets */
    const USHORT B_EH = 32800;
    EH_TGT_T *eh = (EH_TGT_T *)calloc(B_EH, sizeof(*eh));
    CHECK(eh != NULL, "alloc eh");
    if (eh) {
        for (USHORT b = 0; b < 2; b++) {
            for (USHORT i = 0; i < B_EH; i++) {
                eh[i].TargetAddress = (ULONG_PTR)0x100000u + (ULONG_PTR)b * B_EH * 16u + (ULONG_PTR)i * 16u;
                eh[i].Flags = 1; /* ADD */
            }
            CHECK(pEh(GetCurrentProcess(), B_EH, eh), "SetProcessDynamicEHContinuationTargets add batch %u", (unsigned)b);
            CHECK((eh[B_EH - 1].Flags & 2) != 0, "EH target %u processed", (unsigned)((b + 1) * B_EH));
        }
        /* Clean up */
        for (USHORT b = 0; b < 2; b++) {
            for (USHORT i = 0; i < B_EH; i++) {
                eh[i].TargetAddress = (ULONG_PTR)0x100000u + (ULONG_PTR)b * B_EH * 16u + (ULONG_PTR)i * 16u;
                eh[i].Flags = 0; /* REMOVE */
            }
            CHECK(pEh(GetCurrentProcess(), B_EH, eh), "SetProcessDynamicEHContinuationTargets remove batch %u", (unsigned)b);
        }
        free(eh);
    }

    /* >16384 CET enforced ranges */
    const USHORT B_CET = 16500;
    CET_RNG_T *cr = (CET_RNG_T *)calloc(B_CET, sizeof(*cr));
    CHECK(cr != NULL, "alloc cet");
    if (cr) {
        for (USHORT i = 0; i < B_CET; i++) {
            cr[i].BaseAddress = (ULONG_PTR)0x200000u + (ULONG_PTR)i * 4096u;
            cr[i].Size = 4096u;
            cr[i].Flags = 1; /* ADD */
        }
        CHECK(pCet(GetCurrentProcess(), B_CET, cr), "SetProcessDynamicEnforcedCetCompatibleRanges >16384 add");
        CHECK((cr[B_CET - 1].Flags & 2) != 0, "CET range #16500 processed");
        for (USHORT i = 0; i < B_CET; i++) cr[i].Flags = 0;
        CHECK(pCet(GetCurrentProcess(), B_CET, cr), "SetProcessDynamicEnforcedCetCompatibleRanges remove");
        free(cr);
    }
}

/* ================================================================== 6. urlmon CopyBindInfo SEH unwind */
typedef struct {
    ULONG cbSize;
    LPWSTR szExtraInfo;
    STGMEDIUM stgmedData;
    DWORD grfBindInfoF;
    DWORD dwBindVerb;
    LPWSTR szCustomVerb;
    DWORD cbstgmedData;
    DWORD dwOptions;
    DWORD dwOptionsFlags;
    DWORD dwCodePage;
    SECURITY_ATTRIBUTES securityAttributes;
    IID iid;
    IUnknown *pUnk;
    DWORD dwReserved;
} BINDINFO_T;

typedef struct { void **vt; volatile LONG refs; int raise_addref; } ThrowUnk;
static HRESULT WINAPI tu_qi(ThrowUnk *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tu_ar(ThrowUnk *o)
{
    if (o->raise_addref) raise_it();
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI tu_rel(ThrowUnk *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static void *g_tu_vt[3] = { (void *)tu_qi, (void *)tu_ar, (void *)tu_rel };

typedef struct {
    HRESULT (WINAPI *pCopy)(const BINDINFO_T *, BINDINFO_T *);
    BINDINFO_T *src, *dst;
} CopyBiArg;
static void call_copy_bi(void *p)
{
    CopyBiArg *a = (CopyBiArg *)p;
    a->pCopy(a->src, a->dst);
}

static void test_6_urlmon(void)
{
    HMODULE um = LoadLibraryA("urlmon.dll");
    CHECK(um != NULL, "LoadLibrary urlmon.dll");
    if (!um) return;
    typedef HRESULT (WINAPI *copy_bi_t)(const BINDINFO_T *, BINDINFO_T *);
    typedef void (WINAPI *rel_bi_t)(BINDINFO_T *);
    copy_bi_t pCopy = (copy_bi_t)GetProcAddress(um, "CopyBindInfo");
    rel_bi_t pRel = (rel_bi_t)GetProcAddress(um, "ReleaseBindInfo");
    CHECK(pCopy && pRel, "urlmon exports");
    if (!pCopy || !pRel) return;

    ThrowUnk tu = { g_tu_vt, 1, 1 };
    BINDINFO_T src, dst;
    memset(&src, 0, sizeof(src));
    src.cbSize = sizeof(src);
    src.szExtraInfo = (LPWSTR)L"extra_info_h24";
    src.szCustomVerb = (LPWSTR)L"PATCH";
    src.pUnk = (IUnknown *)&tu;

    for (int i = 0; i < 32; i++) {
        memset(&dst, 0xCC, sizeof(dst));
        dst.cbSize = sizeof(dst);
        CopyBiArg arg = { pCopy, &src, &dst };
        CHECK(unwinds(call_copy_bi, &arg), "CopyBindInfo SEH unwind iter %d", i);
    }
    CHECK(tu.refs == 1, "ThrowUnk refs intact after SEH unwinds (%ld)", (long)tu.refs);

    /* Normal + self-aliasing round-trip */
    tu.raise_addref = 0;
    memset(&dst, 0, sizeof(dst));
    dst.cbSize = sizeof(dst);
    CHECK(pCopy(&src, &dst) == S_OK && dst.szExtraInfo && wcscmp(dst.szExtraInfo, L"extra_info_h24") == 0 &&
          dst.szCustomVerb && wcscmp(dst.szCustomVerb, L"PATCH") == 0 && dst.pUnk == (IUnknown *)&tu && tu.refs == 2,
          "CopyBindInfo normal copy");
    pRel(&dst);
    CHECK(tu.refs == 1, "ReleaseBindInfo released pUnk (%ld)", (long)tu.refs);
}

/* ================================================================== 7. advapi32 >1024 ACTRL_OVERLAPPED & CancelOverlappedAccess */
typedef struct {
    void *Provider;
    ULONG Reserved2;
    HANDLE hEvent;
} ACTRL_OV_T;

static void test_7_advapi32_ov(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32.dll");
    if (!adv) return;
    typedef DWORD (WINAPI *snsie_t)(const WCHAR *, int, DWORD, const WCHAR *, void *, void *, const WCHAR *, const WCHAR *, ACTRL_OV_T *);
    typedef DWORD (WINAPI *cancel_t)(ACTRL_OV_T *);
    typedef DWORD (WINAPI *getres_t)(ACTRL_OV_T *, BOOL, DWORD *, ULONG *);
    snsie_t pSet = (snsie_t)GetProcAddress(adv, "SetNamedSecurityInfoExW");
    cancel_t pCancel = (cancel_t)GetProcAddress(adv, "CancelOverlappedAccess");
    getres_t pGet = (getres_t)GetProcAddress(adv, "GetOverlappedAccessResults");
    CHECK(pSet && pCancel && pGet, "advapi32 overlapped exports");
    if (!pSet || !pCancel || !pGet) return;

    const int N = 1100;
    ACTRL_OV_T *ovs = (ACTRL_OV_T *)calloc((size_t)N, sizeof(*ovs));
    CHECK(ovs != NULL, "alloc ovs");
    if (!ovs) return;
    for (int i = 0; i < N; i++) {
        /* Non-existent file with NULL provider returns ERROR_FILE_NOT_FOUND and records it in g_ov_map */
        DWORD rc = pSet(L"C:\\h24_nonexistent_1440", 1 /* SE_FILE_OBJECT */, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, NULL, &ovs[i]);
        (void)rc;
    }
    /* Entry #0 MUST still hold its real non-zero error (not cleared at 1024!) */
    DWORD res0 = 0; ULONG items0 = 99;
    CHECK(pGet(&ovs[0], FALSE, &res0, &items0) == ERROR_SUCCESS && res0 != ERROR_SUCCESS && items0 == 1,
          "ov[0] survived >1024 inserts: res0=%lu items0=%lu", (unsigned long)res0, (unsigned long)items0);
    for (int i = 1; i < N; i++) {
        DWORD r = 0; ULONG it = 0;
        CHECK(pGet(&ovs[i], FALSE, &r, &it) == ERROR_SUCCESS && r == res0, "ov[%d] retained", i);
    }
    free(ovs);

    /* CancelOverlappedAccess before GetOverlappedAccessResults reports ERROR_OPERATION_ABORTED */
    ACTRL_OV_T cov = {0};
    pSet(L"C:\\h24_nonexistent_1440", 1, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, NULL, &cov);
    CHECK(pCancel(&cov) == ERROR_SUCCESS, "CancelOverlappedAccess");
    DWORD cres = 0; ULONG citems = 77;
    CHECK(pGet(&cov, FALSE, &cres, &citems) == ERROR_SUCCESS && cres == ERROR_OPERATION_ABORTED && citems == 0,
          "cancelled ov reported ERROR_OPERATION_ABORTED got res=%lu items=%lu", (unsigned long)cres, (unsigned long)citems);
}

/* ================================================================== 9. snmp_net_ext caps removed (SNMP, WinSNMP, WSD, ClusApi, MPRAPI, Traffic) */
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } ASN_OCT_T;
typedef struct { UINT idLength; UINT *ids; } ASN_OID_T;
typedef struct {
    ASN_OCT_T dstParty, srcParty, context;
    BYTE pduType, pad[3];
    int32_t reqId, errStatus, errIndex;
    struct { void *list; UINT len; } vbl;
} SNMP_MGMT_T;
typedef struct { uint32_t len; BYTE *ptr; } SMI_OCT_T;
typedef struct { uint32_t len; uint32_t *ptr; } SMI_OID_T;
typedef struct {
    uint32_t syntax;
    union { int32_t sNumber; uint32_t uNumber; SMI_OCT_T string; SMI_OID_T oid; } value;
} SMI_VAL_T;
typedef struct WSD_NODE_T { int Type; struct WSD_ELEM_T *Parent; struct WSD_NODE_T *Next; } WSD_NODE_T;
typedef struct WSD_NS_T { const WCHAR *Uri; const WCHAR *PreferredPrefix; WORD Encoding; } WSD_NS_T;
typedef struct WSD_NAME_T { WSD_NS_T *Space; WCHAR *LocalName; } WSD_NAME_T;
typedef struct WSD_ELEM_T { WSD_NODE_T Node; WSD_NAME_T *Name; void *FirstAttribute; WSD_NODE_T *FirstChild; void *PrefixMappings; } WSD_ELEM_T;
typedef struct WSD_TEXT_T { WSD_NODE_T Node; WCHAR *Text; } WSD_TEXT_T;
typedef struct { USHORT AddressType; ULONG PatternSize; void *Pattern; void *Mask; } TC_FLT_T;

static void test_9_snmp_wsd_mpr_tc(void)
{
    /* 9a. snmpapi: SnmpUtilOctetsCpy (>4 MiB) + SnmpSvcEncodeMessage/DecodeMessage (>4 KiB context) */
    HMODULE snmp = LoadLibraryA("snmpapi.dll");
    if (snmp) {
        typedef INT (WINAPI *ocpy_t)(ASN_OCT_T *, const ASN_OCT_T *);
        typedef void (WINAPI *ofree_t)(ASN_OCT_T *);
        typedef void (WINAPI *mfree_t)(void *);
        typedef DWORD (WINAPI *enc_t)(DWORD, void *, BYTE **, UINT *);
        typedef DWORD (WINAPI *dec_t)(DWORD *, void *, BYTE *, UINT, BOOL);
        ocpy_t pOCpy = (ocpy_t)GetProcAddress(snmp, "SnmpUtilOctetsCpy");
        ofree_t pOFree = (ofree_t)GetProcAddress(snmp, "SnmpUtilOctetsFree");
        mfree_t pMFree = (mfree_t)GetProcAddress(snmp, "SnmpUtilMemFree");
        enc_t pEnc = (enc_t)GetProcAddress(snmp, "SnmpSvcEncodeMessage");
        dec_t pDec = (dec_t)GetProcAddress(snmp, "SnmpSvcDecodeMessage");
        CHECK(pOCpy && pOFree && pMFree && pEnc && pDec, "snmpapi exports");
        if (pOCpy && pOFree && pMFree && pEnc && pDec) {
            UINT big4 = (1u << 22) + 4096u;
            BYTE *b4 = (BYTE *)malloc(big4);
            if (b4) {
                memset(b4, 0x5A, big4);
                ASN_OCT_T s = { b4, big4, FALSE }, d = {0};
                CHECK(pOCpy(&d, &s) == 1 && d.length == big4 && d.stream[big4 - 1] == 0x5A, "SnmpUtilOctetsCpy >4 MiB");
                pOFree(&d);
                free(b4);
            }
            BYTE ctx_b[5000];
            memset(ctx_b, 'C', sizeof(ctx_b));
            SNMP_MGMT_T m = {0};
            m.context.stream = ctx_b; m.context.length = sizeof(ctx_b);
            m.pduType = 0xA0; m.reqId = 42;
            BYTE *pkt = NULL; UINT plen = 0;
            CHECK(pEnc(1, &m, &pkt, &plen) == 0 && pkt && plen > sizeof(ctx_b), "SnmpSvcEncodeMessage >4 KiB context");
            if (pkt) {
                DWORD auth = 99; SNMP_MGMT_T m2 = {0};
                CHECK(pDec(&auth, &m2, pkt, plen, FALSE) == 0 && m2.context.length == sizeof(ctx_b) &&
                      memcmp(m2.context.stream, ctx_b, sizeof(ctx_b)) == 0,
                      "SnmpSvcDecodeMessage preserved 5000B context len=%u", m2.context.length);
                pOFree(&m2.context);
                pMFree(pkt);
            }
        }
    }

    /* 9b. wsnmp32: >64 KiB context, >1 MiB octets & decode, >1 MiB OID copy & str */
    HMODULE ws = LoadLibraryA("wsnmp32.dll");
    if (ws) {
        typedef DWORD (WINAPI *start_t)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD (WINAPI *clean_t)(void);
        typedef HANDLE (WINAPI *csess_t)(HWND, UINT, void *, void *);
        typedef DWORD (WINAPI *cl_t)(HANDLE);
        typedef HANDLE (WINAPI *s2c_t)(HANDLE, const SMI_OCT_T *);
        typedef DWORD (WINAPI *c2s_t)(HANDLE, SMI_OCT_T *);
        typedef HANDLE (WINAPI *cvbl_t)(HANDLE, const SMI_OID_T *, const SMI_VAL_T *);
        typedef HANDLE (WINAPI *cpdu_t)(HANDLE, INT, INT, INT, INT, HANDLE);
        typedef DWORD (WINAPI *encm_t)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE, SMI_OCT_T *);
        typedef DWORD (WINAPI *decm_t)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *, const SMI_OCT_T *);
        typedef DWORD (WINAPI *ocpy_t)(const SMI_OID_T *, SMI_OID_T *);
        typedef DWORD (WINAPI *o2s_t)(const SMI_OID_T *, DWORD, char *);
        typedef DWORD (WINAPI *fd_t)(DWORD, void *);
        start_t pSt = (start_t)GetProcAddress(ws, "SnmpStartup");
        clean_t pCln = (clean_t)GetProcAddress(ws, "SnmpCleanup");
        csess_t pCS = (csess_t)GetProcAddress(ws, "SnmpCreateSession");
        cl_t pClose = (cl_t)GetProcAddress(ws, "SnmpClose");
        s2c_t pS2C = (s2c_t)GetProcAddress(ws, "SnmpStrToContext");
        c2s_t pC2S = (c2s_t)GetProcAddress(ws, "SnmpContextToStr");
        cl_t pFC = (cl_t)GetProcAddress(ws, "SnmpFreeContext");
        cvbl_t pCVbl = (cvbl_t)GetProcAddress(ws, "SnmpCreateVbl");
        cl_t pFVbl = (cl_t)GetProcAddress(ws, "SnmpFreeVbl");
        cpdu_t pCPdu = (cpdu_t)GetProcAddress(ws, "SnmpCreatePdu");
        cl_t pFPdu = (cl_t)GetProcAddress(ws, "SnmpFreePdu");
        encm_t pEncM = (encm_t)GetProcAddress(ws, "SnmpEncodeMsg");
        decm_t pDecM = (decm_t)GetProcAddress(ws, "SnmpDecodeMsg");
        ocpy_t pOidCpy = (ocpy_t)GetProcAddress(ws, "SnmpOidCopy");
        o2s_t pOidStr = (o2s_t)GetProcAddress(ws, "SnmpOidToStr");
        fd_t pFD = (fd_t)GetProcAddress(ws, "SnmpFreeDescriptor");
        if (pSt && pCln && pCS && pClose && pS2C && pC2S && pFC && pCVbl && pFVbl && pCPdu && pFPdu && pEncM && pDecM && pOidCpy && pOidStr && pFD) {
            DWORD a, b, c, d, e;
            pSt(&a, &b, &c, &d, &e);
            HANDLE sess = pCS(NULL, 0, NULL, NULL);
            CHECK(sess != NULL, "SnmpCreateSession");
            if (sess) {
                /* >64 KiB context */
                uint32_t clen = 70000;
                BYTE *cb = (BYTE *)malloc(clen);
                memset(cb, 'X', clen);
                SMI_OCT_T co = { clen, cb }, co2 = {0};
                HANDLE hctx = pS2C(sess, &co);
                CHECK(hctx != NULL, "SnmpStrToContext >64 KiB");
                if (hctx) {
                    CHECK(pC2S(hctx, &co2) != 0 && co2.len == clen && co2.ptr[clen - 1] == 'X', "SnmpContextToStr >64 KiB");
                    pFD(0x04, &co2);
                }

                /* >1 MiB octet string in VBL + SnmpEncodeMsg + SnmpDecodeMsg >1 MiB */
                uint32_t big1 = (1u << 20) + 4096u;
                BYTE *b1 = (BYTE *)malloc(big1);
                memset(b1, 0x33, big1);
                uint32_t oid_ids[4] = { 1, 3, 6, 1 };
                SMI_OID_T onm = { 4, oid_ids };
                SMI_VAL_T val = {0};
                val.syntax = 0x04;
                val.value.string.len = big1;
                val.value.string.ptr = b1;
                HANDLE hvbl = pCVbl(sess, &onm, &val);
                CHECK(hvbl != NULL, "SnmpCreateVbl >1 MiB octets");
                if (hvbl && hctx) {
                    HANDLE hpdu = pCPdu(sess, 0xA0, 1, 0, 0, hvbl);
                    SMI_OCT_T msg = {0};
                    if (hpdu && pEncM(sess, NULL, NULL, hctx, hpdu, &msg) != 0 && msg.len > big1) {
                        HANDLE dctx = NULL, dpdu = NULL;
                        CHECK(pDecM(sess, NULL, NULL, &dctx, &dpdu, &msg) != 0 && dctx && dpdu,
                              "SnmpDecodeMsg >1 MiB msg len=%u", msg.len);
                        if (dctx) pFC(dctx);
                        if (dpdu) pFPdu(dpdu);
                        pFD(0x04, &msg);
                    }
                    if (hpdu) pFPdu(hpdu);
                    pFVbl(hvbl);
                }
                if (hctx) pFC(hctx);
                free(b1);
                free(cb);

                /* >1 MiB OID (262200 sub-IDs = 1,048,800 bytes) */
                uint32_t ocnt = 262200u;
                uint32_t *big_oid = (uint32_t *)calloc(ocnt, sizeof(uint32_t));
                for (uint32_t i = 0; i < ocnt; i++) big_oid[i] = 1;
                SMI_OID_T so = { ocnt, big_oid }, doid = {0};
                CHECK(pOidCpy(&so, &doid) == ocnt && doid.len == ocnt && doid.ptr, "SnmpOidCopy >1 MiB");
                if (doid.ptr) pFD(0x06, &doid);
                char *sbuf = (char *)malloc((size_t)ocnt * 2 + 16);
                CHECK(pOidStr(&so, (DWORD)(ocnt * 2 + 16), sbuf) == ocnt * 2, "SnmpOidToStr >1 MiB");
                free(sbuf);
                free(big_oid);
                pClose(sess);
            }
            pCln();
        }
    }

    /* 9c. wsdapi: >8192 WCHAR WSDUriEncode/Decode + >65536 node WSDXMLAddChild/AddSibling/GetValueFromAny */
    HMODULE wsd = LoadLibraryA("wsdapi.dll");
    if (wsd) {
        typedef HRESULT (WINAPI *uenc_t)(const WCHAR *, DWORD, WCHAR **, DWORD *);
        typedef HRESULT (WINAPI *udec_t)(const WCHAR *, DWORD, WCHAR **, DWORD *);
        typedef void (WINAPI *wfree_t)(void *);
        typedef HRESULT (WINAPI *addc_t)(WSD_ELEM_T *, WSD_ELEM_T *);
        typedef HRESULT (WINAPI *adds_t)(WSD_ELEM_T *, WSD_ELEM_T *);
        typedef HRESULT (WINAPI *getv_t)(const WCHAR *, const WCHAR *, WSD_ELEM_T *, const WCHAR **);
        uenc_t pUE = (uenc_t)GetProcAddress(wsd, "WSDUriEncode");
        udec_t pUD = (udec_t)GetProcAddress(wsd, "WSDUriDecode");
        wfree_t pWF = (wfree_t)GetProcAddress(wsd, "WSDFreeLinkedMemory");
        addc_t pAC = (addc_t)GetProcAddress(wsd, "WSDXMLAddChild");
        adds_t pAS = (adds_t)GetProcAddress(wsd, "WSDXMLAddSibling");
        getv_t pGV = (getv_t)GetProcAddress(wsd, "WSDXMLGetValueFromAny");
        if (pUE && pUD && pWF && pAC && pAS && pGV) {
            const DWORD NCH = 10000;
            WCHAR *ws_in = (WCHAR *)malloc((NCH + 1) * sizeof(WCHAR));
            for (DWORD i = 0; i < NCH; i++) ws_in[i] = (i % 100 == 0) ? L' ' : L'a';
            ws_in[NCH] = 0;
            WCHAR *enc = NULL, *dec = NULL; DWORD elen = 0, dlen = 0;
            CHECK(pUE(ws_in, 0, &enc, &elen) == S_OK && enc && elen == NCH + 200, "WSDUriEncode >8192 NUL-term");
            if (enc) {
                CHECK(pUD(enc, elen, &dec, &dlen) == S_OK && dec && dlen == NCH && wcscmp(dec, ws_in) == 0, "WSDUriDecode >8192");
                if (dec) pWF(dec);
                pWF(enc);
            }
            free(ws_in);

            /* 66,000 linked sibling nodes (>65536 old cap) + cycle check */
            const DWORD NN = 66000;
            WSD_ELEM_T parent = {0};
            WSD_ELEM_T *nodes = (WSD_ELEM_T *)calloc(NN, sizeof(*nodes));
            WSD_NS_T ns = { L"urn:h24", L"p", 0 };
            WSD_NAME_T nm_hit = { &ns, (WCHAR *)L"target" };
            WSD_TEXT_T txt_hit = { { 1, &nodes[NN - 1], NULL }, (WCHAR *)L"found_66k" };
            for (DWORD i = 0; i < NN - 2; i++) {
                nodes[i].Node.Parent = &parent;
                nodes[i].Node.Next = &nodes[i + 1].Node;
            }
            nodes[NN - 2].Node.Parent = &parent;
            nodes[NN - 2].Node.Next = NULL;
            parent.FirstChild = &nodes[0].Node;
            nodes[NN - 1].Name = &nm_hit;
            nodes[NN - 1].FirstChild = &txt_hit.Node;
            CHECK(pAC(&parent, &nodes[NN - 1]) == S_OK, "WSDXMLAddChild >65536");
            WSD_ELEM_T extra = {0};
            CHECK(pAS(&nodes[0], &extra) == S_OK, "WSDXMLAddSibling >65536");
            const WCHAR *val = NULL;
            CHECK(pGV(L"urn:h24", L"target", &nodes[0], &val) == S_OK && val && wcscmp(val, L"found_66k") == 0,
                  "WSDXMLGetValueFromAny >65536");
            /* Verify cycle detection still rejects cycles */
            extra.Node.Next = &nodes[0].Node;
            WSD_ELEM_T extra2 = {0};
            CHECK(pAS(&nodes[0], &extra2) == E_INVALIDARG, "WSDXMLAddSibling rejects cycle");
            free(nodes);
        }
    }

    /* 9d. clusapi: ClusterRegSetValue >1 MiB */
    HMODULE clus = LoadLibraryA("clusapi.dll");
    if (clus) {
        typedef HANDLE (WINAPI *oc_t)(const WCHAR *);
        typedef BOOL (WINAPI *cc_t)(HANDLE);
        typedef HANDLE (WINAPI *gck_t)(HANDLE, DWORD);
        typedef LONG (WINAPI *crck_t)(HANDLE);
        typedef LONG (WINAPI *crsv_t)(HANDLE, const WCHAR *, DWORD, const BYTE *, DWORD);
        typedef LONG (WINAPI *crqv_t)(HANDLE, const WCHAR *, DWORD *, BYTE *, DWORD *);
        oc_t pOC = (oc_t)GetProcAddress(clus, "OpenCluster");
        cc_t pCC = (cc_t)GetProcAddress(clus, "CloseCluster");
        gck_t pGK = (gck_t)GetProcAddress(clus, "GetClusterKey");
        crck_t pCK = (crck_t)GetProcAddress(clus, "ClusterRegCloseKey");
        crsv_t pSV = (crsv_t)GetProcAddress(clus, "ClusterRegSetValue");
        crqv_t pQV = (crqv_t)GetProcAddress(clus, "ClusterRegQueryValue");
        if (pOC && pCC && pGK && pCK && pSV && pQV) {
            HANDLE hc = pOC(NULL);
            HANDLE hk = hc ? pGK(hc, KEY_ALL_ACCESS) : NULL;
            if (hk) {
                DWORD sz = (1u << 20) + 4096u;
                BYTE *b = (BYTE *)malloc(sz);
                memset(b, 0xAB, sz);
                CHECK(pSV(hk, L"h24big", REG_BINARY, b, sz) == ERROR_SUCCESS, "ClusterRegSetValue >1 MiB");
                DWORD qsz = 0, qt = 0;
                CHECK(pQV(hk, L"h24big", &qt, NULL, &qsz) == ERROR_SUCCESS && qsz == sz, "ClusterRegQueryValue >1 MiB sz=%lu", (unsigned long)qsz);
                free(b);
                pCK(hk);
            }
            if (hc) pCC(hc);
        }
    }

    /* 9e. mprapi: >1 MiB transport / interface-transport / MIB blobs */
    HMODULE mpr = LoadLibraryA("mprapi.dll");
    if (mpr) {
        typedef DWORD (WINAPI *conn_t)(const WCHAR *, HANDLE *);
        typedef void (WINAPI *disc_t)(HANDLE);
        typedef DWORD (WINAPI *tcr_t)(HANDLE, DWORD, const WCHAR *, const BYTE *, DWORD, const BYTE *, DWORD, const WCHAR *, HANDLE *);
        typedef DWORD (WINAPI *tsi_t)(HANDLE, HANDLE, const BYTE *, DWORD, const BYTE *, DWORD, const WCHAR *);
        typedef DWORD (WINAPI *icr_t)(HANDLE, DWORD, const BYTE *, HANDLE *);
        typedef DWORD (WINAPI *ita_t)(HANDLE, HANDLE, DWORD, const WCHAR *, const BYTE *, DWORD, HANDLE *);
        typedef DWORD (WINAPI *itsi_t)(HANDLE, HANDLE, HANDLE, const BYTE *, DWORD);
        typedef DWORD (WINAPI *mib_t)(HANDLE, DWORD, DWORD, const void *, DWORD);
        conn_t pConn = (conn_t)GetProcAddress(mpr, "MprConfigServerConnect");
        disc_t pDisc = (disc_t)GetProcAddress(mpr, "MprConfigServerDisconnect");
        tcr_t pTCr = (tcr_t)GetProcAddress(mpr, "MprConfigTransportCreate");
        tsi_t pTSi = (tsi_t)GetProcAddress(mpr, "MprConfigTransportSetInfo");
        icr_t pICr = (icr_t)GetProcAddress(mpr, "MprConfigInterfaceCreate");
        ita_t pITA = (ita_t)GetProcAddress(mpr, "MprConfigInterfaceTransportAdd");
        itsi_t pITSi = (itsi_t)GetProcAddress(mpr, "MprConfigInterfaceTransportSetInfo");
        mib_t pMibCr = (mib_t)GetProcAddress(mpr, "MprAdminMIBEntryCreate");
        mib_t pMibSet = (mib_t)GetProcAddress(mpr, "MprAdminMIBEntrySet");
        if (pConn && pDisc && pTCr && pTSi && pICr && pITA && pITSi && pMibCr && pMibSet) {
            HANDLE hs = NULL;
            if (pConn(NULL, &hs) == ERROR_SUCCESS && hs) {
                DWORD sz = (1u << 20) + 2048u;
                BYTE *b = (BYTE *)malloc(sz);
                memset(b, 0x77, sz);
                HANDLE ht = NULL, hi = NULL, hit = NULL;
                CHECK(pTCr(hs, 0x2401, L"h24t", b, sz, b, sz, L"d.dll", &ht) == ERROR_SUCCESS && ht, "MprConfigTransportCreate >1 MiB");
                if (ht) CHECK(pTSi(hs, ht, b, sz, b, sz, NULL) == ERROR_SUCCESS, "MprConfigTransportSetInfo >1 MiB");
                /* MPR_INTERFACE_0: WCHAR wszInterfaceName[257] + ... */
                BYTE if0[600];
                memset(if0, 0, sizeof(if0));
                wcscpy((WCHAR *)if0, L"h24if");
                if (pICr(hs, 0, if0, &hi) == ERROR_SUCCESS && hi) {
                    CHECK(pITA(hs, hi, 0x2401, L"h24it", b, sz, &hit) == ERROR_SUCCESS && hit, "MprConfigInterfaceTransportAdd >1 MiB");
                    if (hit) CHECK(pITSi(hs, hi, hit, b, sz) == ERROR_SUCCESS, "MprConfigInterfaceTransportSetInfo >1 MiB");
                }
                CHECK(pMibCr(hs, 1, 2401, b, sz) == ERROR_SUCCESS, "MprAdminMIBEntryCreate >1 MiB");
                CHECK(pMibSet(hs, 1, 2401, b, sz) == ERROR_SUCCESS, "MprAdminMIBEntrySet >1 MiB");
                free(b);
                pDisc(hs);
            }
        }
    }

    /* 9f. traffic.dll: >64 KiB TcAddFlow/TcModifyFlow/TcAddFilter/TcSetFlowW/TcSetInterface */
    HMODULE tc = LoadLibraryA("traffic.dll");
    if (tc) {
        typedef ULONG (WINAPI *reg_t)(ULONG, HANDLE, void *, HANDLE *);
        typedef ULONG (WINAPI *dereg_t)(HANDLE);
        typedef ULONG (WINAPI *openi_t)(const WCHAR *, HANDLE, HANDLE, HANDLE *);
        typedef ULONG (WINAPI *closei_t)(HANDLE);
        typedef ULONG (WINAPI *addf_t)(HANDLE, HANDLE, ULONG, void *, HANDLE *);
        typedef ULONG (WINAPI *modf_t)(HANDLE, void *);
        typedef ULONG (WINAPI *delf_t)(HANDLE);
        typedef ULONG (WINAPI *addfl_t)(HANDLE, const TC_FLT_T *, HANDLE *);
        typedef ULONG (WINAPI *delfl_t)(HANDLE);
        typedef ULONG (WINAPI *getfn_t)(HANDLE, ULONG, WCHAR *);
        typedef ULONG (WINAPI *setf_t)(const WCHAR *, const void *, ULONG, const void *);
        typedef ULONG (WINAPI *seti_t)(HANDLE, const void *, ULONG, const void *);
        reg_t pReg = (reg_t)GetProcAddress(tc, "TcRegisterClient");
        dereg_t pDereg = (dereg_t)GetProcAddress(tc, "TcDeregisterClient");
        openi_t pOpen = (openi_t)GetProcAddress(tc, "TcOpenInterfaceW");
        closei_t pClose = (closei_t)GetProcAddress(tc, "TcCloseInterface");
        addf_t pAddF = (addf_t)GetProcAddress(tc, "TcAddFlow");
        modf_t pModF = (modf_t)GetProcAddress(tc, "TcModifyFlow");
        delf_t pDelF = (delf_t)GetProcAddress(tc, "TcDeleteFlow");
        addfl_t pAddFl = (addfl_t)GetProcAddress(tc, "TcAddFilter");
        delfl_t pDelFl = (delfl_t)GetProcAddress(tc, "TcDeleteFilter");
        getfn_t pGetFn = (getfn_t)GetProcAddress(tc, "TcGetFlowNameW");
        setf_t pSetF = (setf_t)GetProcAddress(tc, "TcSetFlowW");
        seti_t pSetI = (seti_t)GetProcAddress(tc, "TcSetInterface");
        if (pReg && pDereg && pOpen && pClose && pAddF && pModF && pDelF && pAddFl && pDelFl && pGetFn && pSetF && pSetI) {
            void *handlers[4] = {0};
            HANDLE hcl = NULL, hif = NULL;
            if (pReg(2, NULL, handlers, &hcl) == ERROR_SUCCESS && hcl) {
                if (pOpen(L"loopback", hcl, NULL, &hif) == ERROR_SUCCESS && hif) {
                    ULONG big64 = 70000u;
                    BYTE *flow = (BYTE *)calloc(1, 68u + big64);
                    memcpy(flow + 64, &big64, 4);
                    HANDLE hf = NULL;
                    CHECK(pAddF(hif, NULL, 0, flow, &hf) == ERROR_SUCCESS && hf, "TcAddFlow >64 KiB");
                    if (hf) {
                        CHECK(pModF(hf, flow) == ERROR_SUCCESS, "TcModifyFlow >64 KiB");
                        BYTE *pat = (BYTE *)calloc(1, big64);
                        BYTE *msk = (BYTE *)calloc(1, big64);
                        TC_FLT_T flt = { 2, big64, pat, msk };
                        HANDLE hflt = NULL;
                        CHECK(pAddFl(hf, &flt, &hflt) == ERROR_SUCCESS && hflt, "TcAddFilter >64 KiB");
                        if (hflt) pDelFl(hflt);
                        WCHAR fn[256] = {0};
                        GUID g = { 0x12345678, 1, 2, { 3,4,5,6,7,8,9,10 } };
                        if (pGetFn(hf, 256, fn) == ERROR_SUCCESS)
                            CHECK(pSetF(fn, &g, big64, pat) == ERROR_SUCCESS, "TcSetFlowW >64 KiB");
                        CHECK(pSetI(hif, &g, big64, pat) == ERROR_SUCCESS, "TcSetInterface >64 KiB");
                        free(pat); free(msk);
                        pDelF(hf);
                    }
                    free(flow);
                    pClose(hif);
                }
                pDereg(hcl);
            }
        }
    }
}

/* ================================================================== 10. msxml_http password wipe + SetSite SEH unwind */
static const GUID CLSID_SXH60 = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_SXH2 = { 0x2e01311b, 0xc322, 0x4b0a, { 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7 } };
static const GUID IID_IOWS = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };
static const GUID IID_ISP = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID IID_IHSM = { 0x3af280b6, 0xcb3f, 0x11d0, { 0x89, 0x1e, 0x00, 0xc0, 0x4f, 0xb6, 0xbf, 0xc4 } };

typedef struct { void **vt; volatile LONG refs; } ThrowHsm;
static HRESULT WINAPI hsm_qi(ThrowHsm *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hsm_ar(ThrowHsm *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI hsm_rel(ThrowHsm *o)
{
    InterlockedDecrement(&o->refs);
    raise_it();
    return 0;
}
static HRESULT WINAPI hsm_get_sid(ThrowHsm *o, BYTE *buf, DWORD *cb, DWORD_PTR res)
{
    (void)o; (void)res;
    static const char sid[] = "http:example.com\0\0\0\0";
    DWORD n = sizeof(sid) - 1;
    if (*cb < n) return E_FAIL;
    memcpy(buf, sid, n);
    *cb = n;
    return S_OK;
}
static void *g_hsm_vt[4] = { (void *)hsm_qi, (void *)hsm_ar, (void *)hsm_rel, (void *)hsm_get_sid };

typedef struct { void **vt; volatile LONG refs; ThrowHsm *hsm; } TestSite;
static HRESULT WINAPI ts_qi(TestSite *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ISP)) {
        InterlockedIncrement(&o->refs);
        *p = o;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_ar(TestSite *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI ts_rel(TestSite *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI ts_qs(TestSite *o, REFGUID sid, REFIID iid, void **out)
{
    (void)sid;
    if (IsEqualGUID(iid, &IID_IHSM)) {
        InterlockedIncrement(&o->hsm->refs);
        *out = o->hsm;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static void *g_ts_vt[4] = { (void *)ts_qi, (void *)ts_ar, (void *)ts_rel, (void *)ts_qs };

typedef struct { void *ows; void *site; } SetSiteArg;
static void call_set_site(void *p)
{
    SetSiteArg *a = (SetSiteArg *)p;
    typedef HRESULT (WINAPI *ss_t)(void *, void *);
    void **vt = *(void ***)a->ows;
    ((ss_t)vt[3])(a->ows, a->site);
}

static void test_10_msxml(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int uninit = SUCCEEDED(hr);
    void *sxh = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_SXH60, NULL, CLSCTX_INPROC_SERVER, &IID_SXH2, &sxh)) && sxh) {
        void **vt = *(void ***)sxh;
        /* IServerXMLHTTPRequest2: open is slot 7, setProxyCredentials is slot 26 */
        typedef HRESULT (WINAPI *open_t)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
        typedef HRESULT (WINAPI *spc_t)(void *, BSTR, BSTR);
        typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
        typedef ULONG (WINAPI *rel_t)(void *);

        BSTR m = SysAllocString(L"GET");
        BSTR u = SysAllocString(L"http://127.0.0.1:1/");
        VARIANT va, vu, vp1, vp2;
        VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
        VariantInit(&vu); vu.vt = VT_BSTR; vu.bstrVal = SysAllocString(L"alice");
        VariantInit(&vp1); vp1.vt = VT_BSTR; vp1.bstrVal = SysAllocString(L"s3cr3t_pass_one");
        VariantInit(&vp2); vp2.vt = VT_BSTR; vp2.bstrVal = SysAllocString(L"s3cr3t_pass_two");
        CHECK(((open_t)vt[7])(sxh, m, u, va, vu, vp1) == S_OK, "SXH open #1");
        CHECK(((open_t)vt[7])(sxh, m, u, va, vu, vp2) == S_OK, "SXH open #2 overwrite pass");
        CHECK(((spc_t)vt[26])(sxh, vu.bstrVal, vp1.bstrVal) == S_OK, "SXH setProxyCredentials #1");
        CHECK(((spc_t)vt[26])(sxh, vu.bstrVal, vp2.bstrVal) == S_OK, "SXH setProxyCredentials #2");
        SysFreeString(m); SysFreeString(u);
        VariantClear(&vu); VariantClear(&vp1); VariantClear(&vp2);

        void *ows = NULL;
        if (SUCCEEDED(((qi_t)vt[0])(sxh, &IID_IOWS, &ows)) && ows) {
            ThrowHsm hsm = { g_hsm_vt, 1 };
            TestSite site = { g_ts_vt, 1, &hsm };
            for (int i = 0; i < 16; i++) {
                SetSiteArg a = { ows, &site };
                CHECK(unwinds(call_set_site, &a), "SetSite SEH unwind across sm->Release iter %d", i);
            }
            /* Detach site cleanly */
            typedef HRESULT (WINAPI *ss_t)(void *, void *);
            void **ovt = *(void ***)ows;
            CHECK(((ss_t)ovt[3])(ows, NULL) == S_OK, "SetSite(NULL) cleanup");
            CHECK(site.refs == 1 && hsm.refs == 1, "site/hsm refcounts clean (%ld/%ld)", (long)site.refs, (long)hsm.refs);
            ((rel_t)ovt[2])(ows);
        }
        ((rel_t)vt[2])(sxh);
    } else {
        CHECK(0, "CoCreateInstance ServerXMLHTTP60");
    }
    if (uninit) CoUninitialize();
}

/* ================================================================== 11. BCryptSetProperty >16 MiB salt */
static void test_11_bcrypt(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary bcrypt.dll");
    if (!bc) return;
    typedef LONG (WINAPI *open_t)(void **, const WCHAR *, const WCHAR *, ULONG);
    typedef LONG (WINAPI *close_t)(void *, ULONG);
    typedef LONG (WINAPI *gen_t)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef LONG (WINAPI *dest_t)(void *);
    typedef LONG (WINAPI *setp_t)(void *, const WCHAR *, BYTE *, ULONG, ULONG);
    open_t pOpen = (open_t)GetProcAddress(bc, "BCryptOpenAlgorithmProvider");
    close_t pClose = (close_t)GetProcAddress(bc, "BCryptCloseAlgorithmProvider");
    gen_t pGen = (gen_t)GetProcAddress(bc, "BCryptGenerateSymmetricKey");
    dest_t pDest = (dest_t)GetProcAddress(bc, "BCryptDestroyKey");
    setp_t pSet = (setp_t)GetProcAddress(bc, "BCryptSetProperty");
    CHECK(pOpen && pClose && pGen && pDest && pSet, "bcrypt exports");
    if (!pOpen || !pClose || !pGen || !pDest || !pSet) return;

    void *alg = NULL, *key = NULL;
    CHECK(pOpen(&alg, L"HKDF", NULL, 0) == 0 && alg, "BCryptOpenAlgorithmProvider HKDF");
    if (alg) {
        BYTE ikm[32];
        memset(ikm, 0x42, sizeof(ikm));
        CHECK(pGen(alg, &key, NULL, 0, ikm, sizeof(ikm), 0) == 0 && key, "BCryptGenerateSymmetricKey HKDF");
        if (key) {
            static const WCHAR sha256[] = L"SHA256";
            CHECK(pSet(key, L"HkdfHashAlgorithm", (BYTE *)sha256, sizeof(sha256), 0) == 0, "set HkdfHashAlgorithm");
            ULONG big = (1u << 24) + 4096u; /* >16 MiB */
            BYTE *salt = (BYTE *)VirtualAlloc(NULL, big, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(salt != NULL, "VirtualAlloc 16MiB+4KiB");
            if (salt) {
                memset(salt, 0x55, 4096);
                memset(salt + big - 4096, 0xAA, 4096);
                LONG st = pSet(key, L"HkdfSaltAndFinalize", salt, big, 0);
                CHECK(st == 0, "BCryptSetProperty >16 MiB salt st=%#lx", (unsigned long)st);
                VirtualFree(salt, 0, MEM_RELEASE);
            }
            /* Unreadable pointer still returns STATUS_INVALID_PARAMETER (0xC000000D) */
            CHECK(pSet(key, L"HkdfSaltAndFinalize", (BYTE *)(uintptr_t)0x1000, 32, 0) == (LONG)0xC000000Du,
                  "BCryptSetProperty invalid ptr");
            pDest(key);
        }
        pClose(alg, 0);
    }
}

int main(void)
{
    test_1_authz();
    test_2_3_rpc();
    test_4_8_iphlpapi();
    test_5_cfg_cet();
    test_6_urlmon();
    test_7_advapi32_ov();
    test_9_snmp_wsd_mpr_tc();
    test_10_msxml();
    test_11_bcrypt();

    if (g_fails) {
        fprintf(stderr, "TEST_H24_NET_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_NET_1440 OK\n");
    return 0;
}
