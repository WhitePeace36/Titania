/*
 * Regression tests for Bug Hunt 34 P2 (ABI, Contention, Unification):
 *   1. H34-ABI-03   (src/ntdll_sysadmin_syscalls.cpp): NtOpenCpuPartition evaluates live
 *                   tt_object::sd updated via NtSetSecurityObject, shares the same tt_object
 *                   (NtCompareObjects == STATUS_SUCCESS, NtQuerySecurityObject sees updates),
 *                   and unlinks on last handle close.
 *   2. H34-CONT-07  (src/rpc_rt.cpp): sharded binding/cctx registry, fast-skip g_srv_drain_lock,
 *                   GUID-indexed itf_map under rwlock with atomic call counters & gated srv_cond
 *                   broadcasts under concurrent multi-threaded RPC calls + stop/unregister drain.
 *   3. H34-UNIFY-06 (src/avifil32.cpp): decode_rle8 / decode_rle4 delta/absolute/run decoding,
 *                   truncated delta rejection, and huge-dimension can_alloc_hw guard (no OOM-kill).
 *   4. H34-UNIFY-07 (src/snmp_net_ext.cpp): SnmpSvcEncode/DecodeMessage & SnmpEncode/DecodeMsg
 *                   negative BER integers (0 signed-shift UB) & multi-byte BER lengths.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <sddl.h>
#include <vfw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ================================================================== 1. H34-ABI-03: NtOpenCpuPartition live SD & shared tt_object */

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

#ifdef _WIN64
typedef NTSTATUS (WINAPI *pNtCreateCpuPartition_t)(HANDLE *, DWORD, const void *, ULONG);
#else
typedef NTSTATUS (WINAPI *pNtCreateCpuPartition_t)(HANDLE *, DWORD, const void *, ULONG, ULONG);
#endif
typedef NTSTATUS (WINAPI *pNtOpenCpuPartition_t)(HANDLE *, DWORD, const void *);
typedef NTSTATUS (WINAPI *pNtQueryInformationCpuPartition_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetInformationCpuPartition_t)(HANDLE, ULONG, void *, ULONG, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtSetSecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef NTSTATUS (WINAPI *pNtQuerySecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtCompareObjects_t)(HANDLE, HANDLE);

static void test_h34_abi_03_cpu_partition_sd(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateCpuPartition_t pCreate = (pNtCreateCpuPartition_t)(void *)GetProcAddress(nt, "NtCreateCpuPartition");
    pNtOpenCpuPartition_t pOpen = (pNtOpenCpuPartition_t)(void *)GetProcAddress(nt, "NtOpenCpuPartition");
    pNtQueryInformationCpuPartition_t pQuery = (pNtQueryInformationCpuPartition_t)(void *)GetProcAddress(nt, "NtQueryInformationCpuPartition");
    pNtSetInformationCpuPartition_t pSet = (pNtSetInformationCpuPartition_t)(void *)GetProcAddress(nt, "NtSetInformationCpuPartition");
    pNtSetSecurityObject_t pSetSec = (pNtSetSecurityObject_t)(void *)GetProcAddress(nt, "NtSetSecurityObject");
    pNtQuerySecurityObject_t pQuerySec = (pNtQuerySecurityObject_t)(void *)GetProcAddress(nt, "NtQuerySecurityObject");
    pNtCompareObjects_t pCmp = (pNtCompareObjects_t)(void *)GetProcAddress(nt, "NtCompareObjects");
    CHECK(pCreate && pOpen && pQuery && pSet && pSetSec && pQuerySec && pCmp, "ntdll CPU partition/sec exports missing");
    if (!pCreate || !pOpen || !pQuery || !pSet || !pSetSec || !pQuerySec || !pCmp) return;

    WCHAR name_buf[128];
    _snwprintf(name_buf, 128, L"\\BaseNamedObjects\\H34CpuPart_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING_ us;
    us.Length = (USHORT)(wcslen(name_buf) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    us.Buffer = name_buf;

    OBJECT_ATTRIBUTES_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */

    HANDLE h1 = NULL;
#ifdef _WIN64
    NTSTATUS st = pCreate(&h1, 0x001F0003u, &oa, 0);
#else
    NTSTATUS st = pCreate(&h1, 0x001F0003u, &oa, 0, 0);
#endif
    CHECK(st == 0 && h1 != NULL, "NtCreateCpuPartition failed: 0x%08lx", (unsigned long)st);
    if (st != 0 || !h1) return;

    /* Opening before SD modification succeeds and shares the exact same tt_object */
    HANDLE h_pre = NULL;
    st = pOpen(&h_pre, 0x0003u, &oa);
    CHECK(st == 0 && h_pre != NULL, "NtOpenCpuPartition (pre-SD) failed: 0x%08lx", (unsigned long)st);
    if (h_pre) {
        CHECK(pCmp(h1, h_pre) == 0, "NtCompareObjects(h1, h_pre) should be STATUS_SUCCESS");
        CloseHandle(h_pre);
    }

    /* Apply deny-all empty DACL via NtSetSecurityObject */
    BYTE deny_sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    BYTE empty_acl_buf[64];
    PSECURITY_DESCRIPTOR deny_sd = (PSECURITY_DESCRIPTOR)deny_sd_buf;
    PACL empty_acl = (PACL)empty_acl_buf;
    CHECK(InitializeSecurityDescriptor(deny_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD deny");
    CHECK(InitializeAcl(empty_acl, sizeof empty_acl_buf, ACL_REVISION), "InitAcl empty");
    CHECK(SetSecurityDescriptorDacl(deny_sd, TRUE, empty_acl, FALSE), "SetSDDacl deny");
    st = pSetSec(h1, DACL_SECURITY_INFORMATION, deny_sd);
    CHECK(st == 0, "NtSetSecurityObject(deny) failed: 0x%08lx", (unsigned long)st);

    /* NtOpenCpuPartition for QUERY|SET or QUERY MUST now fail with STATUS_ACCESS_DENIED (0xC0000022) */
    HANDLE h_denied = NULL;
    st = pOpen(&h_denied, 0x0003u, &oa);
    CHECK((DWORD)st == 0xC0000022u && h_denied == NULL, "NtOpenCpuPartition(0x3) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
    if (h_denied) { CloseHandle(h_denied); h_denied = NULL; }

    st = pOpen(&h_denied, 0x0001u, &oa);
    CHECK((DWORD)st == 0xC0000022u && h_denied == NULL, "NtOpenCpuPartition(0x1) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
    if (h_denied) { CloseHandle(h_denied); h_denied = NULL; }

    /* MAXIMUM_ALLOWED on empty DACL: owner gets only standard READ_CONTROL|WRITE_DAC (no QUERY/SET) */
    HANDLE h_own = NULL;
    st = pOpen(&h_own, MAXIMUM_ALLOWED, &oa);
    CHECK(st == 0 && h_own != NULL, "NtOpenCpuPartition(MAXIMUM_ALLOWED owner) failed: 0x%08lx", (unsigned long)st);
    if (h_own) {
        ULONG64 aff_tmp = 0; ULONG rl_tmp = 0;
        CHECK((DWORD)pQuery(h_own, 0, &aff_tmp, sizeof aff_tmp, &rl_tmp) == 0xC0000022u,
              "empty-DACL MAXIMUM_ALLOWED handle must not grant CPU_PARTITION_QUERY");
        CloseHandle(h_own);
    }

    /* Apply query-only DACL allowing Everyone (S-1-1-0) CPU_PARTITION_QUERY | READ_CONTROL (0x00020001) */
    PSECURITY_DESCRIPTOR qonly_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x00020001;;;WD)", SDDL_REVISION_1, &qonly_sd, NULL) && qonly_sd,
          "ConvertStringSD query-only failed: %lu", GetLastError());
    if (qonly_sd) {
        st = pSetSec(h1, DACL_SECURITY_INFORMATION, qonly_sd);
        CHECK(st == 0, "NtSetSecurityObject(query-only) failed: 0x%08lx", (unsigned long)st);
        LocalFree(qonly_sd);
    }

    /* Requesting QUERY|SET (0x3) must still fail */
    st = pOpen(&h_denied, 0x0003u, &oa);
    CHECK((DWORD)st == 0xC0000022u && h_denied == NULL, "NtOpenCpuPartition(0x3 vs query-only) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);
    if (h_denied) CloseHandle(h_denied);

    /* Requesting MAXIMUM_ALLOWED succeeds with query-only rights on the SAME tt_object */
    HANDLE h2 = NULL;
    st = pOpen(&h2, MAXIMUM_ALLOWED, &oa);
    CHECK(st == 0 && h2 != NULL, "NtOpenCpuPartition(MAXIMUM_ALLOWED vs query-only) failed: 0x%08lx", (unsigned long)st);
    if (h2) {
        CHECK(pCmp(h1, h2) == 0, "NtCompareObjects(h1, h2) must return STATUS_SUCCESS");

        ULONG64 aff = 0;
        ULONG ret_len = 0;
        st = pQuery(h2, 0, &aff, sizeof aff, &ret_len);
        CHECK(st == 0 && ret_len == sizeof aff && aff != 0, "NtQueryInformationCpuPartition(h2) failed: 0x%08lx", (unsigned long)st);

        ULONG64 new_aff = 1;
        st = pSet(h2, 0, &new_aff, sizeof new_aff, NULL, 0, 0);
        CHECK((DWORD)st == 0xC0000022u, "NtSetInformationCpuPartition(h2) expected ACCESS_DENIED, got 0x%08lx", (unsigned long)st);

        /* NtQuerySecurityObject on h2 must see the updated DACL */
        BYTE qbuf[512];
        ULONG qneed = 0;
        st = pQuerySec(h2, DACL_SECURITY_INFORMATION, qbuf, sizeof qbuf, &qneed);
        CHECK(st == 0 && qneed >= 20, "NtQuerySecurityObject(h2) failed: 0x%08lx", (unsigned long)st);
        BOOL present = FALSE, defaulted = FALSE;
        PACL dacl = NULL;
        CHECK(st == 0 && GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)qbuf, &present, &dacl, &defaulted) && present && dacl && dacl->AceCount == 1,
              "h2 DACL mismatch (present=%d aces=%u)", present, dacl ? dacl->AceCount : 0u);

        /* Closing h1 leaves partition alive via h2; closing h2 unlinks name cleanly */
        CloseHandle(h1);
        h1 = NULL;
        st = pQuery(h2, 0, &aff, sizeof aff, &ret_len);
        CHECK(st == 0, "NtQueryInformationCpuPartition(h2 after h1 close) failed: 0x%08lx", (unsigned long)st);
        CloseHandle(h2);
    }
    if (h1) CloseHandle(h1);

    /* After last handle close, name must be gone and re-creatable */
    HANDLE h_gone = NULL;
    st = pOpen(&h_gone, 0x0001u, &oa);
    CHECK((DWORD)st == 0xC000003Au && h_gone == NULL, "NtOpenCpuPartition after last close expected 0xC000003A, got 0x%08lx", (unsigned long)st);
    if (h_gone) CloseHandle(h_gone);

    HANDLE h_re = NULL;
#ifdef _WIN64
    st = pCreate(&h_re, 0x001F0003u, &oa, 0);
#else
    st = pCreate(&h_re, 0x001F0003u, &oa, 0, 0);
#endif
    CHECK(st == 0 && h_re != NULL, "NtCreateCpuPartition recreate failed: 0x%08lx", (unsigned long)st);
    if (h_re) CloseHandle(h_re);
}

/* ================================================================== 2. H34-CONT-07: RPC concurrent dispatch + drain */

static const RPC_SYNTAX_IDENTIFIER g_ndr = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

static RPC_SYNTAX_IDENTIFIER rpc_if_id(BYTE tag)
{
    RPC_SYNTAX_IDENTIFIER s = {
        { 0x34C07000u, 0x1440, 0x4C07, { 0xAA, 0x55, 0x10, 0x20, 0x30, 0x40, 0x50, tag } },
        { 1, 0 }
    };
    return s;
}

static volatile LONG g_rpc_srv_calls = 0;
static HANDLE g_rpc_slow_entered = NULL;
static HANDLE g_rpc_slow_release = NULL;

static void __RPC_STUB rpc_echo_stub(PRPC_MESSAGE m)
{
    DWORD val = 0;
    if (m->Buffer && m->BufferLength >= 4) memcpy(&val, m->Buffer, 4);
    InterlockedIncrement(&g_rpc_srv_calls);
    m->BufferLength = 4;
    if (I_RpcGetBuffer(m) == 0) {
        DWORD out = val ^ 0x5A5A1234u;
        memcpy(m->Buffer, &out, 4);
    }
}

static void __RPC_STUB rpc_slow_stub(PRPC_MESSAGE m)
{
    SetEvent(g_rpc_slow_entered);
    WaitForSingleObject(g_rpc_slow_release, 5000);
    rpc_echo_stub(m);
}

typedef struct {
    const char *sb;
    BYTE if_tag;
    DWORD tid_seed;
    int iters;
    int ok_count;
} RpcWorkerArg;

static RPC_STATUS do_rpc_echo(const char *sb, BYTE if_tag, DWORD in_val, DWORD *out_val)
{
    RPC_CLIENT_INTERFACE ci;
    memset(&ci, 0, sizeof ci);
    ci.Length = sizeof ci;
    ci.InterfaceId = rpc_if_id(if_tag);
    ci.TransferSyntax = g_ndr;

    RPC_BINDING_HANDLE h = NULL;
    RPC_STATUS st = RpcBindingFromStringBindingA((RPC_CSTR)sb, &h);
    if (st) return st;

    RPC_MESSAGE m;
    memset(&m, 0, sizeof m);
    m.Handle = h;
    m.RpcInterfaceInformation = &ci;
    m.BufferLength = 4;
    st = I_RpcGetBuffer(&m);
    if (!st) {
        memcpy(m.Buffer, &in_val, 4);
        st = I_RpcSendReceive(&m);
        if (!st) {
            if (out_val && m.Buffer && m.BufferLength >= 4) memcpy(out_val, m.Buffer, 4);
            I_RpcFreeBuffer(&m);
        }
    }
    RpcBindingFree(&h);
    return st;
}

static DWORD WINAPI rpc_worker_fn(void *arg)
{
    RpcWorkerArg *w = (RpcWorkerArg *)arg;
    w->ok_count = 0;
    for (int i = 0; i < w->iters; i++) {
        DWORD in_v = (w->tid_seed << 16) | (DWORD)i;
        DWORD out_v = 0;
        RPC_STATUS st = do_rpc_echo(w->sb, w->if_tag, in_v, &out_v);
        if (st == 0 && out_v == (in_v ^ 0x5A5A1234u)) w->ok_count++;
    }
    return 0;
}

typedef struct {
    const char *sb;
    RPC_STATUS st;
    DWORD out_val;
} SlowCallArg;

static DWORD WINAPI rpc_slow_caller_fn(void *arg)
{
    SlowCallArg *a = (SlowCallArg *)arg;
    a->st = do_rpc_echo(a->sb, 2, 0xCAFEBABEu, &a->out_val);
    return 0;
}

static void test_h34_cont_07_rpc_sharded(void)
{
    static RPC_DISPATCH_FUNCTION f_echo[] = { rpc_echo_stub };
    static RPC_DISPATCH_FUNCTION f_slow[] = { rpc_slow_stub };
    static RPC_DISPATCH_TABLE t_echo = { 1, f_echo, 0 };
    static RPC_DISPATCH_TABLE t_slow = { 1, f_slow, 0 };
    static RPC_SERVER_INTERFACE if0, if1, if_slow;

    memset(&if0, 0, sizeof if0);
    if0.Length = sizeof if0; if0.InterfaceId = rpc_if_id(0); if0.TransferSyntax = g_ndr; if0.DispatchTable = &t_echo;
    memset(&if1, 0, sizeof if1);
    if1.Length = sizeof if1; if1.InterfaceId = rpc_if_id(1); if1.TransferSyntax = g_ndr; if1.DispatchTable = &t_echo;
    memset(&if_slow, 0, sizeof if_slow);
    if_slow.Length = sizeof if_slow; if_slow.InterfaceId = rpc_if_id(2); if_slow.TransferSyntax = g_ndr; if_slow.DispatchTable = &t_slow;

    char ep[64], sb[128];
    snprintf(ep, sizeof ep, "h34_rpc_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(sb, sizeof sb, "ncalrpc:[%s]", ep);

    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 20, (RPC_CSTR)ep, NULL) == 0, "RpcServerUseProtseqEpA failed");
    CHECK(RpcServerRegisterIf(&if0, NULL, NULL) == 0, "RpcServerRegisterIf(0) failed");
    CHECK(RpcServerRegisterIf(&if1, NULL, NULL) == 0, "RpcServerRegisterIf(1) failed");
    CHECK(RpcServerRegisterIf(&if_slow, NULL, NULL) == 0, "RpcServerRegisterIf(slow) failed");

    /* Verify RpcMgmtInqIfIds enumerates all 3 interfaces from the GUID-indexed map */
    RPC_IF_ID_VECTOR *ifv = NULL;
    CHECK(RpcMgmtInqIfIds(NULL, &ifv) == 0 && ifv && ifv->Count >= 3, "RpcMgmtInqIfIds failed (count=%lu)", ifv ? ifv->Count : 0ul);
    if (ifv) RpcIfIdVectorFree(&ifv);

    CHECK(RpcServerListen(1, 20, TRUE) == 0, "RpcServerListen failed");
    CHECK(RpcMgmtIsServerListening(NULL) == 0, "RpcMgmtIsServerListening(NULL) should be 0");

    /* 4 concurrent client threads hitting two distinct interfaces */
    HANDLE ths[4];
    RpcWorkerArg args[4];
    for (int t = 0; t < 4; t++) {
        args[t].sb = sb;
        args[t].if_tag = (BYTE)(t & 1);
        args[t].tid_seed = (DWORD)(t + 1);
        args[t].iters = 25;
        args[t].ok_count = 0;
        ths[t] = CreateThread(NULL, 0, rpc_worker_fn, &args[t], 0, NULL);
        CHECK(ths[t] != NULL, "CreateThread worker %d failed", t);
    }
    WaitForMultipleObjects(4, ths, TRUE, 30000);
    for (int t = 0; t < 4; t++) {
        CloseHandle(ths[t]);
        CHECK(args[t].ok_count == 25, "RPC worker %d ok_count=%d, expected 25", t, args[t].ok_count);
    }
    CHECK(g_rpc_srv_calls == 100, "g_rpc_srv_calls=%ld, expected 100", g_rpc_srv_calls);

    /* Test RpcServerUnregisterIf(wait=1) + RpcMgmtStopServerListening + RpcMgmtWaitServerListen drain */
    g_rpc_slow_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_slow_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    SlowCallArg sca = { sb, (RPC_STATUS)-1, 0 };
    HANDLE h_slow = CreateThread(NULL, 0, rpc_slow_caller_fn, &sca, 0, NULL);
    CHECK(WaitForSingleObject(g_rpc_slow_entered, 5000) == WAIT_OBJECT_0, "slow RPC did not enter server stub");

    /* Stop listening while slow call is in flight; release it shortly after from another thread */
    CHECK(RpcMgmtStopServerListening(NULL) == 0, "RpcMgmtStopServerListening failed");
    CHECK(RpcMgmtIsServerListening(NULL) == RPC_S_NOT_LISTENING, "expected RPC_S_NOT_LISTENING after stop");

    /* New call after stop must fail with RPC_S_SERVER_TOO_BUSY */
    DWORD dummy = 0;
    RPC_STATUS post_stop = do_rpc_echo(sb, 0, 1, &dummy);
    CHECK(post_stop == RPC_S_SERVER_TOO_BUSY, "post-stop call expected SERVER_TOO_BUSY(1723), got %ld", (long)post_stop);

    /* Release the in-flight slow call and ensure RpcMgmtWaitServerListen drains cleanly */
    SetEvent(g_rpc_slow_release);
    CHECK(RpcMgmtWaitServerListen() == 0, "RpcMgmtWaitServerListen failed");
    WaitForSingleObject(h_slow, 5000);
    CloseHandle(h_slow);
    CHECK(sca.st == 0 && sca.out_val == (0xCAFEBABEu ^ 0x5A5A1234u), "slow call reply mismatch (st=%ld out=0x%lx)", (long)sca.st, (unsigned long)sca.out_val);

    CHECK(RpcServerUnregisterIf(&if_slow, NULL, 1) == 0, "RpcServerUnregisterIf(slow, wait=1) failed");
    CHECK(RpcServerUnregisterIf(&if1, NULL, 1) == 0, "RpcServerUnregisterIf(1, wait=1) failed");
    CHECK(RpcServerUnregisterIf(&if0, NULL, 1) == 0, "RpcServerUnregisterIf(0, wait=1) failed");
    CloseHandle(g_rpc_slow_entered);
    CloseHandle(g_rpc_slow_release);
}

/* ================================================================== 3. H34-UNIFY-06: avifil32 RLE8/RLE4 hardening */

typedef void (WINAPI *pAVIFileInit_t)(void);
typedef void (WINAPI *pAVIFileExit_t)(void);
typedef HRESULT (WINAPI *pAVIFileOpenW_t)(PAVIFILE *, LPCWSTR, UINT, LPCLSID);
typedef ULONG (WINAPI *pAVIFileRelease_t)(PAVIFILE);
typedef HRESULT (WINAPI *pAVIFileCreateStreamW_t)(PAVIFILE, PAVISTREAM *, AVISTREAMINFOW *);
typedef HRESULT (WINAPI *pAVIFileGetStream_t)(PAVIFILE, PAVISTREAM *, DWORD, LONG);
typedef HRESULT (WINAPI *pAVIStreamSetFormat_t)(PAVISTREAM, LONG, LPVOID, LONG);
typedef HRESULT (WINAPI *pAVIStreamWrite_t)(PAVISTREAM, LONG, LONG, LPVOID, LONG, DWORD, LONG *, LONG *);
typedef ULONG (WINAPI *pAVIStreamRelease_t)(PAVISTREAM);
typedef PGETFRAME (WINAPI *pAVIStreamGetFrameOpen_t)(PAVISTREAM, LPBITMAPINFOHEADER);
typedef LPVOID (WINAPI *pAVIStreamGetFrame_t)(PGETFRAME, LONG);
typedef HRESULT (WINAPI *pAVIStreamGetFrameClose_t)(PGETFRAME);

static void test_h34_unify_06_avifil32_rle(void)
{
    HMODULE mod = LoadLibraryA("avifil32.dll");
    CHECK(mod != NULL, "LoadLibrary(avifil32.dll) failed");
    if (!mod) return;

    pAVIFileInit_t fnInit = (pAVIFileInit_t)(void *)GetProcAddress(mod, "AVIFileInit");
    pAVIFileExit_t fnExit = (pAVIFileExit_t)(void *)GetProcAddress(mod, "AVIFileExit");
    pAVIFileOpenW_t fnOpenW = (pAVIFileOpenW_t)(void *)GetProcAddress(mod, "AVIFileOpenW");
    pAVIFileRelease_t fnFileRel = (pAVIFileRelease_t)(void *)GetProcAddress(mod, "AVIFileRelease");
    pAVIFileCreateStreamW_t fnCreateStm = (pAVIFileCreateStreamW_t)(void *)GetProcAddress(mod, "AVIFileCreateStreamW");
    pAVIFileGetStream_t fnGetStm = (pAVIFileGetStream_t)(void *)GetProcAddress(mod, "AVIFileGetStream");
    pAVIStreamSetFormat_t fnSetFmt = (pAVIStreamSetFormat_t)(void *)GetProcAddress(mod, "AVIStreamSetFormat");
    pAVIStreamWrite_t fnWrite = (pAVIStreamWrite_t)(void *)GetProcAddress(mod, "AVIStreamWrite");
    pAVIStreamRelease_t fnStmRel = (pAVIStreamRelease_t)(void *)GetProcAddress(mod, "AVIStreamRelease");
    pAVIStreamGetFrameOpen_t fnGFOpen = (pAVIStreamGetFrameOpen_t)(void *)GetProcAddress(mod, "AVIStreamGetFrameOpen");
    pAVIStreamGetFrame_t fnGF = (pAVIStreamGetFrame_t)(void *)GetProcAddress(mod, "AVIStreamGetFrame");
    pAVIStreamGetFrameClose_t fnGFClose = (pAVIStreamGetFrameClose_t)(void *)GetProcAddress(mod, "AVIStreamGetFrameClose");
    CHECK(fnInit && fnExit && fnOpenW && fnFileRel && fnCreateStm && fnGetStm && fnSetFmt && fnWrite && fnStmRel && fnGFOpen && fnGF && fnGFClose,
          "avifil32 exports missing");
    if (!fnInit || !fnOpenW || !fnGFOpen || !fnGF) return;

    fnInit();
    WCHAR tmp[MAX_PATH], path8[MAX_PATH], path4[MAX_PATH], path_trunc[MAX_PATH];
    GetTempPathW(MAX_PATH - 48, tmp);
    _snwprintf(path8, MAX_PATH, L"%lsh34_rle8_%lu.avi", tmp, (unsigned long)GetCurrentProcessId());
    _snwprintf(path4, MAX_PATH, L"%lsh34_rle4_%lu.avi", tmp, (unsigned long)GetCurrentProcessId());
    _snwprintf(path_trunc, MAX_PATH, L"%lsh34_rle_trunc_%lu.avi", tmp, (unsigned long)GetCurrentProcessId());

    /* (a) BI_RLE8: Run + Delta + Absolute + EOB */
    {
        PAVIFILE pf = NULL;
        CHECK(fnOpenW(&pf, path8, OF_CREATE | OF_WRITE, NULL) == AVIERR_OK && pf, "RLE8 create failed");
        if (pf) {
            AVISTREAMINFOW vsi;
            memset(&vsi, 0, sizeof vsi);
            vsi.fccType = streamtypeVIDEO; vsi.dwScale = 1; vsi.dwRate = 10;
            vsi.rcFrame.right = 4; vsi.rcFrame.bottom = 2;
            PAVISTREAM vstm = NULL;
            CHECK(fnCreateStm(pf, &vstm, &vsi) == AVIERR_OK && vstm, "RLE8 CreateStream failed");
            struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } fmt;
            memset(&fmt, 0, sizeof fmt);
            fmt.h.biSize = sizeof(BITMAPINFOHEADER); fmt.h.biWidth = 4; fmt.h.biHeight = 2;
            fmt.h.biPlanes = 1; fmt.h.biBitCount = 8; fmt.h.biCompression = BI_RLE8; fmt.h.biClrUsed = 4;
            fmt.pal[1].rgbRed = 0xAA; fmt.pal[1].rgbGreen = 0x22; fmt.pal[1].rgbBlue = 0x11;
            fmt.pal[2].rgbRed = 0x33; fmt.pal[2].rgbGreen = 0xBB; fmt.pal[2].rgbBlue = 0x44;
            fmt.pal[3].rgbRed = 0x55; fmt.pal[3].rgbGreen = 0x66; fmt.pal[3].rgbBlue = 0xCC;
            CHECK(fnSetFmt(vstm, 0, &fmt, sizeof fmt) == AVIERR_OK, "RLE8 SetFormat");
            /* Row 0: run(2, idx1), delta(+1, +1) -> (x=3, y=1), absolute(3: idx2,idx3,idx1 + pad) -> writes pixel(3,1)=idx2; EOB */
            BYTE rle[] = { 2, 1, 0, 2, 1, 1, 0, 3, 2, 3, 1, 0, 0, 1 };
            CHECK(fnWrite(vstm, 0, 1, rle, sizeof rle, AVIIF_KEYFRAME, NULL, NULL) == AVIERR_OK, "RLE8 Write");
            fnStmRel(vstm); fnFileRel(pf);
        }
        CHECK(fnOpenW(&pf, path8, OF_READ, NULL) == AVIERR_OK && pf, "RLE8 reopen");
        if (pf) {
            PAVISTREAM vstm = NULL;
            CHECK(fnGetStm(pf, &vstm, streamtypeVIDEO, 0) == AVIERR_OK && vstm, "RLE8 GetStream");
            if (vstm) {
                BITMAPINFOHEADER want24 = { sizeof want24, 4, 2, 1, 24, BI_RGB, 0, 0, 0, 0, 0 };
                PGETFRAME pgf = fnGFOpen(vstm, &want24);
                CHECK(pgf != NULL, "RLE8 GetFrameOpen");
                if (pgf) {
                    BITMAPINFOHEADER *dib = (BITMAPINFOHEADER *)fnGF(pgf, 0);
                    CHECK(dib && dib->biBitCount == 24, "RLE8 GetFrame");
                    if (dib) {
                        const BYTE *pix = (const BYTE *)dib + dib->biSize;
                        /* (0,0) = pal[1], (1,0) = pal[1], (3,1) = pal[2] (row stride 12) */
                        CHECK(pix[0] == 0x11 && pix[1] == 0x22 && pix[2] == 0xAA, "RLE8 (0,0) mismatch");
                        CHECK(pix[3] == 0x11 && pix[4] == 0x22 && pix[5] == 0xAA, "RLE8 (1,0) mismatch");
                        CHECK(pix[12 + 9] == 0x44 && pix[12 + 10] == 0xBB && pix[12 + 11] == 0x33, "RLE8 (3,1) delta+abs mismatch");
                    }
                    fnGFClose(pgf);
                }
                fnStmRel(vstm);
            }
            fnFileRel(pf);
        }
    }

    /* (b) BI_RLE4: Run + Delta + Absolute + EOB */
    {
        PAVIFILE pf = NULL;
        CHECK(fnOpenW(&pf, path4, OF_CREATE | OF_WRITE, NULL) == AVIERR_OK && pf, "RLE4 create failed");
        if (pf) {
            AVISTREAMINFOW vsi;
            memset(&vsi, 0, sizeof vsi);
            vsi.fccType = streamtypeVIDEO; vsi.dwScale = 1; vsi.dwRate = 10;
            vsi.rcFrame.right = 4; vsi.rcFrame.bottom = 2;
            PAVISTREAM vstm = NULL;
            CHECK(fnCreateStm(pf, &vstm, &vsi) == AVIERR_OK && vstm, "RLE4 CreateStream failed");
            struct { BITMAPINFOHEADER h; RGBQUAD pal[16]; } fmt;
            memset(&fmt, 0, sizeof fmt);
            fmt.h.biSize = sizeof(BITMAPINFOHEADER); fmt.h.biWidth = 4; fmt.h.biHeight = 2;
            fmt.h.biPlanes = 1; fmt.h.biBitCount = 4; fmt.h.biCompression = BI_RLE4; fmt.h.biClrUsed = 16;
            fmt.pal[1].rgbRed = 0xF0; fmt.pal[1].rgbGreen = 0x10; fmt.pal[1].rgbBlue = 0x01;
            fmt.pal[2].rgbRed = 0x02; fmt.pal[2].rgbGreen = 0xE0; fmt.pal[2].rgbBlue = 0x20;
            fmt.pal[3].rgbRed = 0x30; fmt.pal[3].rgbGreen = 0x03; fmt.pal[3].rgbBlue = 0xD0;
            CHECK(fnSetFmt(vstm, 0, &fmt, sizeof fmt) == AVIERR_OK, "RLE4 SetFormat");
            /* Row 0: run(2, hi=1 lo=2) -> (0,0)=1, (1,0)=2; delta(dx=0, dy=1) -> (2,1); run(2, hi=3 lo=1) -> (2,1)=3, (3,1)=1; EOB */
            BYTE rle4[] = { 2, 0x12, 0, 2, 0, 1, 2, 0x31, 0, 1 };
            CHECK(fnWrite(vstm, 0, 1, rle4, sizeof rle4, AVIIF_KEYFRAME, NULL, NULL) == AVIERR_OK, "RLE4 Write");
            fnStmRel(vstm); fnFileRel(pf);
        }
        CHECK(fnOpenW(&pf, path4, OF_READ, NULL) == AVIERR_OK && pf, "RLE4 reopen");
        if (pf) {
            PAVISTREAM vstm = NULL;
            CHECK(fnGetStm(pf, &vstm, streamtypeVIDEO, 0) == AVIERR_OK && vstm, "RLE4 GetStream");
            if (vstm) {
                BITMAPINFOHEADER want24 = { sizeof want24, 4, 2, 1, 24, BI_RGB, 0, 0, 0, 0, 0 };
                PGETFRAME pgf = fnGFOpen(vstm, &want24);
                CHECK(pgf != NULL, "RLE4 GetFrameOpen");
                if (pgf) {
                    BITMAPINFOHEADER *dib = (BITMAPINFOHEADER *)fnGF(pgf, 0);
                    CHECK(dib && dib->biBitCount == 24, "RLE4 GetFrame");
                    if (dib) {
                        const BYTE *pix = (const BYTE *)dib + dib->biSize;
                        CHECK(pix[0] == 0x01 && pix[1] == 0x10 && pix[2] == 0xF0, "RLE4 (0,0) mismatch");
                        CHECK(pix[3] == 0x20 && pix[4] == 0xE0 && pix[5] == 0x02, "RLE4 (1,0) mismatch");
                        CHECK(pix[12 + 6] == 0xD0 && pix[12 + 7] == 0x03 && pix[12 + 8] == 0x30, "RLE4 (2,1) delta mismatch");
                        CHECK(pix[12 + 9] == 0x01 && pix[12 + 10] == 0x10 && pix[12 + 11] == 0xF0, "RLE4 (3,1) mismatch");
                    }
                    fnGFClose(pgf);
                }
                fnStmRel(vstm);
            }
            fnFileRel(pf);
        }
    }

    /* (c) Truncated Delta in RLE8 must fail decode cleanly (NULL) without OOB read */
    {
        PAVIFILE pf = NULL;
        CHECK(fnOpenW(&pf, path_trunc, OF_CREATE | OF_WRITE, NULL) == AVIERR_OK && pf, "RLE trunc create");
        if (pf) {
            AVISTREAMINFOW vsi;
            memset(&vsi, 0, sizeof vsi);
            vsi.fccType = streamtypeVIDEO; vsi.dwScale = 1; vsi.dwRate = 10;
            vsi.rcFrame.right = 4; vsi.rcFrame.bottom = 2;
            PAVISTREAM vstm = NULL;
            if (fnCreateStm(pf, &vstm, &vsi) == AVIERR_OK && vstm) {
                struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } fmt;
                memset(&fmt, 0, sizeof fmt);
                fmt.h.biSize = sizeof(BITMAPINFOHEADER); fmt.h.biWidth = 4; fmt.h.biHeight = 2;
                fmt.h.biPlanes = 1; fmt.h.biBitCount = 8; fmt.h.biCompression = BI_RLE8; fmt.h.biClrUsed = 4;
                fnSetFmt(vstm, 0, &fmt, sizeof fmt);
                BYTE bad[] = { 0, 2, 1 }; /* delta missing dy byte */
                fnWrite(vstm, 0, 1, bad, sizeof bad, AVIIF_KEYFRAME, NULL, NULL);
                fnStmRel(vstm);
            }
            fnFileRel(pf);
        }
        if (fnOpenW(&pf, path_trunc, OF_READ, NULL) == AVIERR_OK && pf) {
            PAVISTREAM vstm = NULL;
            if (fnGetStm(pf, &vstm, streamtypeVIDEO, 0) == AVIERR_OK && vstm) {
                BITMAPINFOHEADER want24 = { sizeof want24, 4, 2, 1, 24, BI_RGB, 0, 0, 0, 0, 0 };
                PGETFRAME pgf = fnGFOpen(vstm, &want24);
                if (pgf) {
                    CHECK(fnGF(pgf, 0) == NULL, "truncated RLE8 delta must return NULL");
                    fnGFClose(pgf);
                }
                fnStmRel(vstm);
            }
            fnFileRel(pf);
        }
    }

    DeleteFileW(path8);
    DeleteFileW(path4);
    DeleteFileW(path_trunc);
    fnExit();
}

/* ================================================================== 4. H34-UNIFY-07: snmpapi / wsnmp32 BER negative ints & lengths */

#pragma pack(push, 4)
typedef struct { BYTE *stream; UINT length; BOOL dynamic; } AsnOctetString_;
typedef struct { UINT idLength; UINT *ids; } AsnObjectIdentifier_;
typedef struct {
    BYTE asnType;
    union {
        int32_t number;
        uint32_t unsigned32;
        struct { uint32_t LowPart; uint32_t HighPart; } counter64;
        AsnOctetString_ string;
        AsnObjectIdentifier_ object;
    } asnValue;
} AsnAny_;
typedef struct { AsnObjectIdentifier_ name; AsnAny_ value; } SnmpVarBind_;
typedef struct { SnmpVarBind_ *list; UINT len; } SnmpVarBindList_;
#pragma pack(pop)
typedef struct {
    AsnOctetString_ dstParty;
    AsnOctetString_ srcParty;
    AsnOctetString_ context;
    BYTE pduType;
    BYTE pad[3];
    int32_t reqId;
    int32_t errStatus;
    int32_t errIndex;
    SnmpVarBindList_ vbl;
} SnmpMgmtCom_;

typedef struct { uint32_t len; BYTE *ptr; } smiOCTETS_;
typedef struct { uint32_t len; uint32_t *ptr; } smiOID_;
typedef struct { uint32_t hipart; uint32_t lopart; } smiCNTR64_;
typedef struct {
    uint32_t syntax;
    union {
        int32_t sNumber;
        uint32_t uNumber;
        smiCNTR64_ hNumber;
        smiOCTETS_ string;
        smiOID_ oid;
        BYTE empty;
    } value;
} smiVALUE_;

static void test_h34_unify_07_snmp_ber(void)
{
    /* (a) snmpapi: SnmpSvcEncodeMessage / SnmpSvcDecodeMessage with negative BER ints & multi-byte length */
    HMODULE snmpapi = LoadLibraryA("snmpapi.dll");
    CHECK(snmpapi != NULL, "LoadLibrary(snmpapi.dll) failed");
    if (snmpapi) {
        typedef DWORD (WINAPI *pEnc_t)(DWORD, void *, BYTE **, UINT *);
        typedef DWORD (WINAPI *pDec_t)(DWORD *, void *, BYTE *, UINT, BOOL);
        typedef void  (WINAPI *pRel_t)(void *);
        typedef void  (WINAPI *pFree_t)(void *);
        pEnc_t fnEnc = (pEnc_t)(void *)GetProcAddress(snmpapi, "SnmpSvcEncodeMessage");
        pDec_t fnDec = (pDec_t)(void *)GetProcAddress(snmpapi, "SnmpSvcDecodeMessage");
        pRel_t fnRel = (pRel_t)(void *)GetProcAddress(snmpapi, "SnmpSvcReleaseMessage");
        pFree_t fnFree = (pFree_t)(void *)GetProcAddress(snmpapi, "SnmpUtilMemFree");
        CHECK(fnEnc && fnDec && fnRel && fnFree, "snmpapi exports missing");
        if (fnEnc && fnDec && fnRel && fnFree) {
            BYTE comm[300];
            memset(comm, 'C', sizeof comm);
            UINT oid_ids[4] = { 1, 3, 6, 1 };
            SnmpVarBind_ vb;
            memset(&vb, 0, sizeof vb);
            vb.name.idLength = 4; vb.name.ids = oid_ids;
            vb.value.asnType = 0x02; /* ASN_INTEGER */
            vb.value.asnValue.number = -129;

            SnmpMgmtCom_ in_msg;
            memset(&in_msg, 0, sizeof in_msg);
            in_msg.context.stream = comm;
            in_msg.context.length = sizeof comm; /* forces 2-byte BER length 0x82 0x01 0x2C */
            in_msg.pduType = 0xA0;
            in_msg.reqId = -2147483647 - 1; /* INT32_MIN */
            in_msg.errStatus = -129;
            in_msg.errIndex = -1;
            in_msg.vbl.list = &vb;
            in_msg.vbl.len = 1;

            BYTE *buf = NULL;
            UINT len = 0;
            DWORD st = fnEnc(1, &in_msg, &buf, &len);
            CHECK(st == 0 && buf != NULL && len > sizeof comm, "SnmpSvcEncodeMessage failed: %lu", st);
            if (st == 0 && buf) {
                DWORD auth = 99;
                SnmpMgmtCom_ out_msg;
                memset(&out_msg, 0, sizeof out_msg);
                st = fnDec(&auth, &out_msg, buf, len, TRUE);
                CHECK(st == 0 && auth == 1, "SnmpSvcDecodeMessage failed: %lu (auth=%lu)", st, auth);
                CHECK(out_msg.context.length == sizeof comm && out_msg.context.stream && memcmp(out_msg.context.stream, comm, sizeof comm) == 0,
                      "SnmpSvcDecodeMessage context mismatch (len=%u)", out_msg.context.length);
                CHECK(out_msg.reqId == (-2147483647 - 1), "reqId=%d expected INT32_MIN", out_msg.reqId);
                CHECK(out_msg.errStatus == -129, "errStatus=%d expected -129", out_msg.errStatus);
                CHECK(out_msg.errIndex == -1, "errIndex=%d expected -1", out_msg.errIndex);
                fnRel(&out_msg);
                fnFree(buf);
            }
        }
    }

    /* (b) wsnmp32: SnmpEncodeMsg / SnmpDecodeMsg with negative varbinds & 300-byte octet string */
    HMODULE wsnmp = LoadLibraryA("wsnmp32.dll");
    CHECK(wsnmp != NULL, "LoadLibrary(wsnmp32.dll) failed");
    if (wsnmp) {
        typedef DWORD (WINAPI *pStartup_t)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef DWORD (WINAPI *pCleanup_t)(void);
        typedef HANDLE (WINAPI *pOpen_t)(HWND, UINT);
        typedef DWORD (WINAPI *pClose_t)(HANDLE);
        typedef HANDLE (WINAPI *pStrToCtx_t)(HANDLE, const smiOCTETS_ *);
        typedef HANDLE (WINAPI *pCreateVbl_t)(HANDLE, const smiOID_ *, const smiVALUE_ *);
        typedef DWORD (WINAPI *pSetVb_t)(HANDLE, DWORD, const smiOID_ *, const smiVALUE_ *);
        typedef DWORD (WINAPI *pGetVb_t)(HANDLE, DWORD, smiOID_ *, smiVALUE_ *);
        typedef HANDLE (WINAPI *pCreatePdu_t)(HANDLE, int32_t, int32_t, int32_t, int32_t, HANDLE);
        typedef DWORD (WINAPI *pGetPduData_t)(HANDLE, int32_t *, int32_t *, int32_t *, int32_t *, HANDLE *);
        typedef DWORD (WINAPI *pEncodeMsg_t)(HANDLE, HANDLE, HANDLE, HANDLE, HANDLE, smiOCTETS_ *);
        typedef DWORD (WINAPI *pDecodeMsg_t)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *, const smiOCTETS_ *);
        typedef DWORD (WINAPI *pFreeDesc_t)(uint32_t, void *);
        typedef DWORD (WINAPI *pFreePdu_t)(HANDLE);
        typedef DWORD (WINAPI *pFreeVbl_t)(HANDLE);
        typedef DWORD (WINAPI *pFreeCtx_t)(HANDLE);

        pStartup_t fnStart = (pStartup_t)(void *)GetProcAddress(wsnmp, "SnmpStartup");
        pCleanup_t fnClean = (pCleanup_t)(void *)GetProcAddress(wsnmp, "SnmpCleanup");
        pOpen_t fnOpen = (pOpen_t)(void *)GetProcAddress(wsnmp, "SnmpOpen");
        pClose_t fnClose = (pClose_t)(void *)GetProcAddress(wsnmp, "SnmpClose");
        pStrToCtx_t fnCtx = (pStrToCtx_t)(void *)GetProcAddress(wsnmp, "SnmpStrToContext");
        pCreateVbl_t fnVbl = (pCreateVbl_t)(void *)GetProcAddress(wsnmp, "SnmpCreateVbl");
        pSetVb_t fnSetVb = (pSetVb_t)(void *)GetProcAddress(wsnmp, "SnmpSetVb");
        pGetVb_t fnGetVb = (pGetVb_t)(void *)GetProcAddress(wsnmp, "SnmpGetVb");
        pCreatePdu_t fnPdu = (pCreatePdu_t)(void *)GetProcAddress(wsnmp, "SnmpCreatePdu");
        pGetPduData_t fnGetPdu = (pGetPduData_t)(void *)GetProcAddress(wsnmp, "SnmpGetPduData");
        pEncodeMsg_t fnEnc = (pEncodeMsg_t)(void *)GetProcAddress(wsnmp, "SnmpEncodeMsg");
        pDecodeMsg_t fnDec = (pDecodeMsg_t)(void *)GetProcAddress(wsnmp, "SnmpDecodeMsg");
        pFreeDesc_t fnFreeDesc = (pFreeDesc_t)(void *)GetProcAddress(wsnmp, "SnmpFreeDescriptor");
        pFreePdu_t fnFreePdu = (pFreePdu_t)(void *)GetProcAddress(wsnmp, "SnmpFreePdu");
        pFreeVbl_t fnFreeVbl = (pFreeVbl_t)(void *)GetProcAddress(wsnmp, "SnmpFreeVbl");
        pFreeCtx_t fnFreeCtx = (pFreeCtx_t)(void *)GetProcAddress(wsnmp, "SnmpFreeContext");
        CHECK(fnStart && fnOpen && fnCtx && fnVbl && fnSetVb && fnGetVb && fnPdu && fnGetPdu && fnEnc && fnDec,
              "wsnmp32 exports missing");
        if (fnStart && fnOpen && fnCtx && fnVbl && fnSetVb && fnGetVb && fnPdu && fnGetPdu && fnEnc && fnDec) {
            DWORD mj = 0, mn = 0, lv = 0, tr = 0, rt = 0;
            CHECK(fnStart(&mj, &mn, &lv, &tr, &rt) == 1, "SnmpStartup failed");
            HANDLE sess = fnOpen(NULL, 0);
            CHECK(sess != NULL, "SnmpOpen failed");
            if (sess) {
                BYTE comm[] = "public";
                smiOCTETS_ co = { 6, comm };
                HANDLE ctx = fnCtx(sess, &co);
                uint32_t oid1[4] = { 1, 3, 6, 1 };
                smiOID_ o1 = { 4, oid1 };
                smiVALUE_ v1;
                memset(&v1, 0, sizeof v1);
                v1.syntax = 0x02; /* SNMP_SYNTAX_INT */
                v1.value.sNumber = -32769;
                HANDLE vbl = fnVbl(sess, &o1, &v1);

                BYTE big[300];
                for (size_t i = 0; i < sizeof big; i++) big[i] = (BYTE)(i & 0xFF);
                smiVALUE_ v2;
                memset(&v2, 0, sizeof v2);
                v2.syntax = 0x04; /* SNMP_SYNTAX_OCTETS */
                v2.value.string.len = sizeof big;
                v2.value.string.ptr = big;
                CHECK(fnSetVb(vbl, 0, &o1, &v2) == 2, "SnmpSetVb(2) failed");

                HANDLE pdu = fnPdu(sess, 0xA0, -987654, -128, -1, vbl);
                smiOCTETS_ wire = { 0, NULL };
                DWORD elen = fnEnc(sess, NULL, NULL, ctx, pdu, &wire);
                CHECK(elen > sizeof big && wire.ptr != NULL && wire.len == elen, "SnmpEncodeMsg failed: %lu", elen);
                if (elen && wire.ptr) {
                    HANDLE dctx = NULL, dpdu = NULL;
                    DWORD dlen = fnDec(sess, NULL, NULL, &dctx, &dpdu, &wire);
                    CHECK(dlen == elen && dpdu != NULL, "SnmpDecodeMsg failed: %lu", dlen);
                    if (dpdu) {
                        int32_t pt = 0, rid = 0, es = 0, ei = 0;
                        HANDLE dvbl = NULL;
                        CHECK(fnGetPdu(dpdu, &pt, &rid, &es, &ei, &dvbl) == 1, "SnmpGetPduData failed");
                        CHECK(rid == -987654 && es == -128 && ei == -1, "decoded PDU ints mismatch (%d,%d,%d)", rid, es, ei);
                        if (dvbl) {
                            smiOID_ ro = { 0, NULL };
                            smiVALUE_ rv;
                            memset(&rv, 0, sizeof rv);
                            CHECK(fnGetVb(dvbl, 1, &ro, &rv) == 1 && rv.syntax == 0x02 && rv.value.sNumber == -32769,
                                  "decoded VB1 mismatch (syn=0x%x val=%d)", rv.syntax, rv.value.sNumber);
                            if (ro.ptr && fnFreeDesc) fnFreeDesc(0x06, &ro);

                            memset(&ro, 0, sizeof ro);
                            memset(&rv, 0, sizeof rv);
                            CHECK(fnGetVb(dvbl, 2, &ro, &rv) == 1 && rv.syntax == 0x04 &&
                                  rv.value.string.len == sizeof big && memcmp(rv.value.string.ptr, big, sizeof big) == 0,
                                  "decoded VB2 big octets mismatch (len=%u)", rv.value.string.len);
                            if (ro.ptr && fnFreeDesc) fnFreeDesc(0x06, &ro);
                            if (rv.value.string.ptr && fnFreeDesc) fnFreeDesc(0x04, &rv.value.string);
                            if (fnFreeVbl) fnFreeVbl(dvbl);
                        }
                        if (fnFreePdu) fnFreePdu(dpdu);
                    }
                    if (dctx && fnFreeCtx) fnFreeCtx(dctx);
                    if (fnFreeDesc) fnFreeDesc(0x04, &wire);
                }
                if (fnFreePdu) fnFreePdu(pdu);
                if (fnFreeVbl) fnFreeVbl(vbl);
                if (fnFreeCtx) fnFreeCtx(ctx);
                fnClose(sess);
            }
            if (fnClean) fnClean();
        }
    }
}

int main(void)
{
    test_h34_abi_03_cpu_partition_sd();
    test_h34_cont_07_rpc_sharded();
    test_h34_unify_06_avifil32_rle();
    test_h34_unify_07_snmp_ber();
    if (g_fails) {
        printf("TEST_H34_P2_ABI_CONT_RPC_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H34_P2_ABI_CONT_RPC_1440 OK (%d checks)\n", g_checks);
    return 0;
}
