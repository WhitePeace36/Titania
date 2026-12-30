/*
 * Regression test for Bug Hunt 46 P1/P2 fixes on ntdll_obj & ntdll_syscalls_ext:
 *   - H46-ABI-03: PORT_CONNECT access checks across all 12 LPC/ALPC syscalls +
 *                 Nt{,Alpc}ImpersonateClientOfPort client token/SQOS parity (no ImpersonateSelf escape)
 *   - H45-SIB-06: NtSetInformationObject(ObjectHandleFlagInformation) atomic flag update + LastError preservation
 *   - H46-AV-07:  ntdll_obj dyn_ns_lock OOM-safe paths & fault-safe probe/peek/poke TOCTOU guards
 *   - H46-RMW-07: NtSignalAndWaitForSingleObject single-ref + sub-ms timeout precision
 *   - H46-RMW-08: NtQuery{Event,Semaphore,Mutant,Timer} lock-free local query parity
 *   - H46-RMW-11: Nt{Wait,Release}ForKeyedEvent timeout==0 empty-bucket fast path + alertable/match parity
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_;

#define ST_SUCCESS               ((NTSTATUS_)0x00000000)
#define ST_USER_APC              ((NTSTATUS_)0x000000C0)
#define ST_TIMEOUT               ((NTSTATUS_)0x00000102)
#define ST_INVALID_INFO_CLASS    ((NTSTATUS_)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH  ((NTSTATUS_)0xC0000004)
#define ST_ACCESS_VIOLATION      ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE        ((NTSTATUS_)0xC0000008)
#define ST_ACCESS_DENIED         ((NTSTATUS_)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH  ((NTSTATUS_)0xC0000024)
#define ST_MUTANT_NOT_OWNED      ((NTSTATUS_)0xC0000046)
#define ST_SEMAPHORE_LIMIT       ((NTSTATUS_)0xC0000047)
#define ST_REPLY_MSG_MISMATCH    ((NTSTATUS_)0xC000021F)
#define ST_INVALID_MESSAGE       ((NTSTATUS_)0xC0000702)

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD; void *SQOS; } OA_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CID_;
typedef struct {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    CID_ ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} PORT_MSG_;
typedef struct { PORT_MSG_ hdr; BYTE body[64]; } PORT_BUF_;
typedef struct {
    ULONG Flags;
    ULONG QosLength;
    ULONG QosImpersonationLevel;
    BYTE QosContextTrackingMode;
    BYTE QosEffectiveOnly;
    WORD QosPad;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_ATTR_;

typedef NTSTATUS_ (WINAPI *fn_NtCreatePort)(HANDLE *, const OA_ *, ULONG, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtConnectPort)(HANDLE *, const US_ *, void *, void *, void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtListenPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAcceptConnectPort)(HANDLE *, ULONG_PTR, PORT_MSG_ *, BOOLEAN, void *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtCompleteConnectPort)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtRequestWaitReplyPort)(HANDLE, PORT_MSG_ *, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyWaitReceivePortEx)(HANDLE, ULONG_PTR *, PORT_MSG_ *, PORT_MSG_ *, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtImpersonateClientOfPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReadRequestData)(HANDLE, PORT_MSG_ *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtWriteRequestData)(HANDLE, PORT_MSG_ *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtRegisterThreadTerminatePort)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcCreatePort)(HANDLE *, const OA_ *, const ALPC_ATTR_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcConnectPort)(HANDLE *, const US_ *, const OA_ *, const ALPC_ATTR_ *, DWORD, void *, PORT_MSG_ *, SIZE_T *, void *, void *, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcAcceptConnectPort)(HANDLE *, HANDLE, DWORD, const OA_ *, const ALPC_ATTR_ *, void *, PORT_MSG_ *, void *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcDisconnectPort)(HANDLE, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcSendWaitReceivePort)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtAlpcImpersonateClientOfPort)(HANDLE, PORT_MSG_ *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtSetInformationObject)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtSignalAndWaitForSingleObject)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtQueryEvent)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtQuerySemaphore)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtQueryMutant)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtQueryTimer)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtReleaseKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtQueryDirectoryObject)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const OA_ *, const US_ *);
typedef NTSTATUS_ (WINAPI *fn_NtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtQuerySymbolicLinkObject)(HANDLE, US_ *, ULONG *);

static fn_NtCreatePort pNtCreatePort;
static fn_NtConnectPort pNtConnectPort;
static fn_NtListenPort pNtListenPort;
static fn_NtAcceptConnectPort pNtAcceptConnectPort;
static fn_NtCompleteConnectPort pNtCompleteConnectPort;
static fn_NtRequestWaitReplyPort pNtRequestWaitReplyPort;
static fn_NtReplyPort pNtReplyPort;
static fn_NtReplyWaitReceivePortEx pNtReplyWaitReceivePortEx;
static fn_NtImpersonateClientOfPort pNtImpersonateClientOfPort;
static fn_NtReadRequestData pNtReadRequestData;
static fn_NtWriteRequestData pNtWriteRequestData;
static fn_NtRegisterThreadTerminatePort pNtRegisterThreadTerminatePort;
static fn_NtAlpcCreatePort pNtAlpcCreatePort;
static fn_NtAlpcConnectPort pNtAlpcConnectPort;
static fn_NtAlpcAcceptConnectPort pNtAlpcAcceptConnectPort;
static fn_NtAlpcDisconnectPort pNtAlpcDisconnectPort;
static fn_NtAlpcSendWaitReceivePort pNtAlpcSendWaitReceivePort;
static fn_NtAlpcImpersonateClientOfPort pNtAlpcImpersonateClientOfPort;
static fn_NtSetInformationObject pNtSetInformationObject;
static fn_NtSignalAndWaitForSingleObject pNtSignalAndWaitForSingleObject;
static fn_NtQueryEvent pNtQueryEvent;
static fn_NtQuerySemaphore pNtQuerySemaphore;
static fn_NtQueryMutant pNtQueryMutant;
static fn_NtQueryTimer pNtQueryTimer;
static fn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static fn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static fn_NtReleaseKeyedEvent pNtReleaseKeyedEvent;
static fn_NtCreateDirectoryObject pNtCreateDirectoryObject;
static fn_NtOpenDirectoryObject pNtOpenDirectoryObject;
static fn_NtQueryDirectoryObject pNtQueryDirectoryObject;
static fn_NtCreateSymbolicLinkObject pNtCreateSymbolicLinkObject;
static fn_NtOpenSymbolicLinkObject pNtOpenSymbolicLinkObject;
static fn_NtQuerySymbolicLinkObject pNtQuerySymbolicLinkObject;

static void init_us(US_ *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static DWORD get_token_il(HANDLE tok)
{
    BYTE buf[128];
    DWORD len = 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof buf, &len)) return 0xFFFFFFFFu;
    TOKEN_MANDATORY_LABEL *tml = (TOKEN_MANDATORY_LABEL *)buf;
    if (!tml->Label.Sid) return 0xFFFFFFFFu;
    UCHAR cnt = *GetSidSubAuthorityCount(tml->Label.Sid);
    if (!cnt) return 0xFFFFFFFFu;
    return *GetSidSubAuthority(tml->Label.Sid, cnt - 1);
}

static HANDLE make_low_il_imp_token(void)
{
    HANDLE proc_tok = NULL, imp = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok)) return NULL;
    if (!DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp)) {
        CloseHandle(proc_tok);
        return NULL;
    }
    CloseHandle(proc_tok);
    SID_IDENTIFIER_AUTHORITY ml_auth = { { 0, 0, 0, 0, 0, 16 } };
    PSID low_sid = NULL;
    if (!AllocateAndInitializeSid(&ml_auth, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low_sid)) {
        CloseHandle(imp);
        return NULL;
    }
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = low_sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(imp, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(low_sid));
    FreeSid(low_sid);
    if (!ok) { CloseHandle(imp); return NULL; }
    return imp;
}

/* ================================================================== H46-ABI-03 */

typedef struct {
    HANDLE srv_port;
    HANDLE ready_ev;
    int is_alpc;
    int mode; /* 0 = SecurityIdentification, 1 = SecurityAnonymous, 2 = Low-IL client, 3 = Static Low-IL */
    DWORD observed_level;
    DWORD observed_il;
    DWORD observed_open_err;
    NTSTATUS_ imp_st;
    NTSTATUS_ bogus_st;
    NTSTATUS_ zero_cid_st;
    NTSTATUS_ stale_conn_st;
    NTSTATUS_ noconn_imp_st;
} port_imp_ctx;

static DWORD WINAPI imp_server_thread(void *p)
{
    port_imp_ctx *c = (port_imp_ctx *)p;
    SetEvent(c->ready_ev);
    PORT_BUF_ req, conn_hdr;
    memset(&req, 0, sizeof req);
    memset(&conn_hdr, 0, sizeof conn_hdr);
    HANDLE comm = NULL;
    if (c->is_alpc) {
        SIZE_T sz = sizeof req;
        if (pNtAlpcSendWaitReceivePort(c->srv_port, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL) != ST_SUCCESS) return 1;
        conn_hdr = req;
        if (pNtAlpcAcceptConnectPort(&comm, c->srv_port, 0, NULL, NULL, (void *)0x11, &req.hdr, NULL, TRUE) != ST_SUCCESS) return 2;
        /* Connect-request token must be erased after NtAlpcAcceptConnectPort */
        c->stale_conn_st = pNtAlpcImpersonateClientOfPort(c->srv_port, &conn_hdr.hdr, NULL);
        memset(&req, 0, sizeof req);
        sz = sizeof req;
        if (pNtAlpcSendWaitReceivePort(c->srv_port, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL) != ST_SUCCESS) {
            CloseHandle(comm);
            return 3;
        }
        /* Bogus message must be rejected and NOT escalate thread token */
        PORT_MSG_ bogus;
        memset(&bogus, 0, sizeof bogus);
        bogus.MessageId = 0x7FFFFFFEu;
        c->bogus_st = pNtAlpcImpersonateClientOfPort(c->srv_port, &bogus, NULL);
        /* Valid MessageId with zeroed {0, 0} ClientId must be rejected */
        PORT_MSG_ zcid = req.hdr;
        zcid.ClientId.UniqueProcess = NULL;
        zcid.ClientId.UniqueThread = NULL;
        c->zero_cid_st = pNtAlpcImpersonateClientOfPort(c->srv_port, &zcid, NULL);
        /* No-PORT_CONNECT duplicate must fail with ACCESS_DENIED */
        HANDLE ro_port = NULL;
        if (DuplicateHandle(GetCurrentProcess(), c->srv_port, GetCurrentProcess(), &ro_port, READ_CONTROL, FALSE, 0)) {
            c->noconn_imp_st = pNtAlpcImpersonateClientOfPort(ro_port, &req.hdr, NULL);
            CloseHandle(ro_port);
        }
        c->imp_st = pNtAlpcImpersonateClientOfPort(c->srv_port, &req.hdr, NULL);
    } else {
        if (pNtListenPort(c->srv_port, &req.hdr) != ST_SUCCESS) return 1;
        conn_hdr = req;
        if (pNtAcceptConnectPort(&comm, 0x22, &req.hdr, TRUE, NULL, NULL) != ST_SUCCESS) return 2;
        c->stale_conn_st = pNtImpersonateClientOfPort(c->srv_port, &conn_hdr.hdr);
        if (pNtCompleteConnectPort(comm) != ST_SUCCESS) { CloseHandle(comm); return 3; }
        ULONG_PTR pctx = 0;
        memset(&req, 0, sizeof req);
        if (pNtReplyWaitReceivePortEx(c->srv_port, &pctx, NULL, &req.hdr, NULL) != ST_SUCCESS) {
            CloseHandle(comm);
            return 4;
        }
        PORT_MSG_ bogus;
        memset(&bogus, 0, sizeof bogus);
        bogus.MessageId = 0x7FFFFFFDu;
        c->bogus_st = pNtImpersonateClientOfPort(c->srv_port, &bogus);
        PORT_MSG_ zcid = req.hdr;
        zcid.ClientId.UniqueProcess = NULL;
        zcid.ClientId.UniqueThread = NULL;
        c->zero_cid_st = pNtImpersonateClientOfPort(c->srv_port, &zcid);
        HANDLE ro_port = NULL;
        if (DuplicateHandle(GetCurrentProcess(), c->srv_port, GetCurrentProcess(), &ro_port, READ_CONTROL, FALSE, 0)) {
            c->noconn_imp_st = pNtImpersonateClientOfPort(ro_port, &req.hdr);
            CloseHandle(ro_port);
        }
        c->imp_st = pNtImpersonateClientOfPort(c->srv_port, &req.hdr);
    }

    HANDLE th_tok = NULL;
    SetLastError(0);
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &th_tok)) {
        DWORD lv = 99, rl = 0;
        if (GetTokenInformation(th_tok, TokenImpersonationLevel, &lv, sizeof lv, &rl))
            c->observed_level = lv;
        c->observed_il = get_token_il(th_tok);
        CloseHandle(th_tok);
    } else {
        c->observed_open_err = GetLastError();
    }
    RevertToSelf();

    if (c->is_alpc) {
        pNtAlpcSendWaitReceivePort(c->srv_port, 0, &req.hdr, NULL, NULL, NULL, NULL, NULL);
    } else {
        pNtReplyPort(c->srv_port, &req.hdr);
    }
    CloseHandle(comm);
    return 0;
}

static void run_port_imp_case(int is_alpc, int mode, const char *label)
{
    WCHAR pname[96];
    swprintf(pname, 96, L"\\RPC Control\\H46Port_%lu_%d_%d", (unsigned long)GetCurrentProcessId(), is_alpc, mode);
    US_ us;
    init_us(&us, pname);
    PSECURITY_DESCRIPTOR low_sd = NULL;
    if (mode == 2 || mode == 3)
        ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", SDDL_REVISION_1, &low_sd, NULL);
    OA_ oa = { sizeof oa, NULL, &us, 0x40, low_sd, NULL };

    HANDLE srv = NULL;
    NTSTATUS_ st = is_alpc ? pNtAlpcCreatePort(&srv, &oa, NULL) : pNtCreatePort(&srv, &oa, 64, 128, NULL);
    if (low_sd) LocalFree(low_sd);
    CHECK(st == ST_SUCCESS && srv != NULL, "%s: create port st=0x%lx", label, (unsigned long)st);
    if (!srv) return;

    port_imp_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.srv_port = srv;
    ctx.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.is_alpc = is_alpc;
    ctx.mode = mode;
    ctx.observed_level = 99;
    ctx.observed_il = 0xFFFFFFFFu;
    HANDLE th = CreateThread(NULL, 0, imp_server_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 5000);

    HANDLE low_tok = NULL;
    if (mode == 2 || mode == 3) {
        low_tok = make_low_il_imp_token();
        CHECK(low_tok != NULL && SetThreadToken(NULL, low_tok), "%s: set Low-IL thread token", label);
    }

    HANDLE cli = NULL;
    if (is_alpc) {
        ALPC_ATTR_ attr;
        memset(&attr, 0, sizeof attr);
        attr.MaxMessageLength = 128;
        attr.QosLength = 12;
        attr.QosImpersonationLevel = (mode == 0) ? SecurityIdentification : (mode == 1) ? SecurityAnonymous : SecurityImpersonation;
        attr.QosContextTrackingMode = (mode == 3) ? SECURITY_STATIC_TRACKING : SECURITY_DYNAMIC_TRACKING;
        attr.QosEffectiveOnly = FALSE;
        st = pNtAlpcConnectPort(&cli, &us, NULL, &attr, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    } else {
        SECURITY_QUALITY_OF_SERVICE qos;
        qos.Length = sizeof qos;
        qos.ImpersonationLevel = (mode == 0) ? SecurityIdentification : (mode == 1) ? SecurityAnonymous : SecurityImpersonation;
        qos.ContextTrackingMode = (mode == 3) ? SECURITY_STATIC_TRACKING : SECURITY_DYNAMIC_TRACKING;
        qos.EffectiveOnly = FALSE;
        ULONG max_m = 0;
        st = pNtConnectPort(&cli, &us, &qos, NULL, NULL, &max_m, NULL, NULL);
    }
    CHECK(st == ST_SUCCESS && cli != NULL, "%s: connect st=0x%lx", label, (unsigned long)st);

    if (mode == 3) {
        /* Static tracking: revert before sending; server must STILL see connect-time Low-IL token! */
        RevertToSelf();
    }

    if (cli) {
        PORT_BUF_ sb, rb;
        memset(&sb, 0, sizeof sb);
        memset(&rb, 0, sizeof rb);
        memcpy(sb.body, "hi", 2);
        sb.hdr.u1.s1.DataLength = 2;
        sb.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 2);
        if (is_alpc) {
            SIZE_T rsz = sizeof rb;
            st = pNtAlpcSendWaitReceivePort(cli, 0x20000 /* SYNC_REQUEST */, &sb.hdr, NULL, &rb.hdr, &rsz, NULL, NULL);
        } else {
            st = pNtRequestWaitReplyPort(cli, &sb.hdr, &rb.hdr);
        }
        CHECK(st == ST_SUCCESS, "%s: roundtrip st=0x%lx", label, (unsigned long)st);
        CloseHandle(cli);
    }
    if (low_tok) { RevertToSelf(); CloseHandle(low_tok); }

    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    CloseHandle(srv);

    CHECK(ctx.bogus_st == (is_alpc ? ST_INVALID_MESSAGE : ST_REPLY_MSG_MISMATCH),
          "%s: bogus msg rejected st=0x%lx", label, (unsigned long)ctx.bogus_st);
    CHECK(ctx.zero_cid_st == (is_alpc ? ST_INVALID_MESSAGE : ST_REPLY_MSG_MISMATCH),
          "%s: zero {0,0} ClientId rejected st=0x%lx", label, (unsigned long)ctx.zero_cid_st);
    CHECK(ctx.stale_conn_st == (is_alpc ? ST_INVALID_MESSAGE : ST_REPLY_MSG_MISMATCH),
          "%s: conn_req token cleaned after accept st=0x%lx", label, (unsigned long)ctx.stale_conn_st);
    CHECK(ctx.noconn_imp_st == ST_ACCESS_DENIED,
          "%s: no PORT_CONNECT imp denied st=0x%lx", label, (unsigned long)ctx.noconn_imp_st);
    CHECK(ctx.imp_st == ST_SUCCESS, "%s: imp st=0x%lx", label, (unsigned long)ctx.imp_st);
    if (mode == 0) {
        CHECK(ctx.observed_level == SecurityIdentification, "%s: SecurityIdentification got=%lu", label, (unsigned long)ctx.observed_level);
    } else if (mode == 1) {
        CHECK(ctx.observed_open_err == ERROR_CANT_OPEN_ANONYMOUS, "%s: SecurityAnonymous open_err=%lu", label, (unsigned long)ctx.observed_open_err);
    } else {
        CHECK(ctx.observed_il == SECURITY_MANDATORY_LOW_RID, "%s: Low-IL preserved got=0x%lx", label, (unsigned long)ctx.observed_il);
    }
}

typedef struct {
    HANDLE srv;
    HANDLE ready;
    HANDLE comm_out;
    int is_alpc;
} connect_helper_ctx;

static DWORD WINAPI connect_accept_helper(void *p)
{
    connect_helper_ctx *c = (connect_helper_ctx *)p;
    SetEvent(c->ready);
    PORT_BUF_ req;
    memset(&req, 0, sizeof req);
    if (c->is_alpc) {
        SIZE_T sz = sizeof req;
        if (pNtAlpcSendWaitReceivePort(c->srv, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL) == ST_SUCCESS)
            pNtAlpcAcceptConnectPort(&c->comm_out, c->srv, 0, NULL, NULL, NULL, &req.hdr, NULL, TRUE);
    } else {
        if (pNtListenPort(c->srv, &req.hdr) == ST_SUCCESS) {
            if (pNtAcceptConnectPort(&c->comm_out, 0, &req.hdr, TRUE, NULL, NULL) == ST_SUCCESS)
                pNtCompleteConnectPort(c->comm_out);
        }
    }
    return 0;
}

static void test_h46_abi03_port_connect_rights(void)
{
    /* Verify PORT_CONNECT enforcement across all 12 syscalls in ntdll_syscalls_ext.cpp */
    WCHAR aname[96], lname[96];
    swprintf(aname, 96, L"\\RPC Control\\H46RightsA_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(lname, 96, L"\\RPC Control\\H46RightsL_%lu", (unsigned long)GetCurrentProcessId());
    US_ aus, lus;
    init_us(&aus, aname);
    init_us(&lus, lname);
    OA_ aoa = { sizeof aoa, NULL, &aus, 0x40, NULL, NULL };
    OA_ loa = { sizeof loa, NULL, &lus, 0x40, NULL, NULL };

    HANDLE asrv = NULL, lsrv = NULL;
    CHECK(pNtAlpcCreatePort(&asrv, &aoa, NULL) == ST_SUCCESS && asrv, "create ALPC port");
    CHECK(pNtCreatePort(&lsrv, &loa, 64, 128, NULL) == ST_SUCCESS && lsrv, "create LPC port");

    /* Establish one connected LPC comm port so we can test comm-only syscalls too */
    connect_helper_ctx hc = { lsrv, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, connect_accept_helper, &hc, 0, NULL);
    WaitForSingleObject(hc.ready, 5000);
    HANDLE lcli = NULL;
    SECURITY_QUALITY_OF_SERVICE qos = { sizeof qos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    CHECK(pNtConnectPort(&lcli, &lus, &qos, NULL, NULL, NULL, NULL, NULL) == ST_SUCCESS && lcli, "connect LPC");
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(hc.ready);

    HANDLE asrv_ro = NULL, lsrv_ro = NULL, lcli_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), asrv, GetCurrentProcess(), &asrv_ro, READ_CONTROL, FALSE, 0), "dup asrv READ_CONTROL");
    CHECK(DuplicateHandle(GetCurrentProcess(), lsrv, GetCurrentProcess(), &lsrv_ro, READ_CONTROL, FALSE, 0), "dup lsrv READ_CONTROL");
    CHECK(DuplicateHandle(GetCurrentProcess(), lcli, GetCurrentProcess(), &lcli_ro, 0, FALSE, 0), "dup lcli 0 rights");

    PORT_BUF_ msg, out;
    memset(&msg, 0, sizeof msg);
    memset(&out, 0, sizeof out);
    msg.hdr.u1.s1.TotalLength = sizeof(PORT_MSG_);
    HANDLE dummy_out = NULL;
    SIZE_T rsz = sizeof out;
    ULONG ret_len = 0;
    BYTE buf[16];
    LARGE_INTEGER zto;
    zto.QuadPart = 0;

    CHECK(pNtListenPort(lsrv_ro, &out.hdr) == ST_ACCESS_DENIED, "NtListenPort requires PORT_CONNECT");
    CHECK(pNtCompleteConnectPort(lcli_ro) == ST_ACCESS_DENIED, "NtCompleteConnectPort requires PORT_CONNECT");
    CHECK(pNtRequestWaitReplyPort(lcli_ro, &msg.hdr, &out.hdr) == ST_ACCESS_DENIED, "NtRequestWaitReplyPort requires PORT_CONNECT");
    CHECK(pNtReplyPort(lsrv_ro, &msg.hdr) == ST_ACCESS_DENIED, "NtReplyPort requires PORT_CONNECT");
    CHECK(pNtReplyWaitReceivePortEx(lsrv_ro, NULL, NULL, &out.hdr, &zto) == ST_ACCESS_DENIED, "NtReplyWaitReceivePortEx requires PORT_CONNECT");
    CHECK(pNtImpersonateClientOfPort(lsrv_ro, &msg.hdr) == ST_ACCESS_DENIED, "NtImpersonateClientOfPort requires PORT_CONNECT");
    CHECK(pNtReadRequestData(lsrv_ro, &msg.hdr, 0, buf, sizeof buf, &ret_len) == ST_ACCESS_DENIED, "NtReadRequestData requires PORT_CONNECT");
    CHECK(pNtWriteRequestData(lsrv_ro, &msg.hdr, 0, buf, sizeof buf, &ret_len) == ST_ACCESS_DENIED, "NtWriteRequestData requires PORT_CONNECT");
    CHECK(pNtRegisterThreadTerminatePort(lcli_ro) == ST_ACCESS_DENIED, "NtRegisterThreadTerminatePort requires PORT_CONNECT");
    CHECK(pNtAlpcAcceptConnectPort(&dummy_out, asrv_ro, 0, NULL, NULL, NULL, &msg.hdr, NULL, TRUE) == ST_ACCESS_DENIED, "NtAlpcAcceptConnectPort requires PORT_CONNECT");
    CHECK(pNtAlpcDisconnectPort(asrv_ro, 0) == ST_ACCESS_DENIED, "NtAlpcDisconnectPort requires PORT_CONNECT");
    CHECK(pNtAlpcSendWaitReceivePort(asrv_ro, 0, NULL, NULL, &out.hdr, &rsz, NULL, &zto) == ST_ACCESS_DENIED, "NtAlpcSendWaitReceivePort requires PORT_CONNECT");
    CHECK(pNtAlpcImpersonateClientOfPort(asrv_ro, &msg.hdr, NULL) == ST_ACCESS_DENIED, "NtAlpcImpersonateClientOfPort requires PORT_CONNECT");

    CloseHandle(asrv_ro);
    CloseHandle(lsrv_ro);
    CloseHandle(lcli_ro);
    CloseHandle(lcli);
    if (hc.comm_out) CloseHandle(hc.comm_out);
    CloseHandle(asrv);
    CloseHandle(lsrv);

    /* Impersonation SQOS & sandbox-escape checks for both ALPC and LPC */
    run_port_imp_case(1, 0, "ALPC Identification");
    run_port_imp_case(1, 1, "ALPC Anonymous");
    run_port_imp_case(1, 2, "ALPC Low-IL Dynamic");
    run_port_imp_case(1, 3, "ALPC Low-IL Static");
    run_port_imp_case(0, 0, "LPC Identification");
    run_port_imp_case(0, 1, "LPC Anonymous");
    run_port_imp_case(0, 2, "LPC Low-IL Dynamic");
    run_port_imp_case(0, 3, "LPC Low-IL Static");

    /* Verify ALPC datagram token cleanup (last_dgram_mid evicted on next receive) & sync-request timeout cleanup */
    {
        WCHAR dname[96];
        swprintf(dname, 96, L"\\RPC Control\\H46Dgram_%lu", (unsigned long)GetCurrentProcessId());
        US_ dus;
        init_us(&dus, dname);
        OA_ doa = { sizeof doa, NULL, &dus, 0x40, NULL, NULL };
        HANDLE dsrv = NULL;
        CHECK(pNtAlpcCreatePort(&dsrv, &doa, NULL) == ST_SUCCESS && dsrv, "create ALPC dgram port");
        connect_helper_ctx dhc = { dsrv, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 1 };
        HANDLE dth = CreateThread(NULL, 0, connect_accept_helper, &dhc, 0, NULL);
        WaitForSingleObject(dhc.ready, 5000);
        HANDLE dcli = NULL;
        CHECK(pNtAlpcConnectPort(&dcli, &dus, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL) == ST_SUCCESS && dcli, "connect ALPC dgram");
        WaitForSingleObject(dth, 5000);
        CloseHandle(dth);
        CloseHandle(dhc.ready);

        PORT_BUF_ s1, s2, r1, r2;
        memset(&s1, 0, sizeof s1); memset(&s2, 0, sizeof s2);
        memset(&r1, 0, sizeof r1); memset(&r2, 0, sizeof r2);
        s1.hdr.u1.s1.DataLength = 2; s1.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 2);
        s2.hdr.u1.s1.DataLength = 2; s2.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 2);
        CHECK(pNtAlpcSendWaitReceivePort(dcli, 0, &s1.hdr, NULL, NULL, NULL, NULL, NULL) == ST_SUCCESS, "send dgram 1");
        CHECK(pNtAlpcSendWaitReceivePort(dcli, 0, &s2.hdr, NULL, NULL, NULL, NULL, NULL) == ST_SUCCESS, "send dgram 2");
        SIZE_T sz1 = sizeof r1, sz2 = sizeof r2;
        CHECK(pNtAlpcSendWaitReceivePort(dsrv, 0, NULL, NULL, &r1.hdr, &sz1, NULL, NULL) == ST_SUCCESS, "recv dgram 1");
        CHECK(pNtAlpcImpersonateClientOfPort(dsrv, &r1.hdr, NULL) == ST_SUCCESS, "imp dgram 1 ok");
        RevertToSelf();
        CHECK(pNtAlpcSendWaitReceivePort(dsrv, 0, NULL, NULL, &r2.hdr, &sz2, NULL, NULL) == ST_SUCCESS, "recv dgram 2");
        CHECK(pNtAlpcImpersonateClientOfPort(dsrv, &r2.hdr, NULL) == ST_SUCCESS, "imp dgram 2 ok");
        RevertToSelf();
        CHECK(pNtAlpcImpersonateClientOfPort(dsrv, &r1.hdr, NULL) == ST_INVALID_MESSAGE, "dgram 1 evicted after recv 2");

        /* Timed-out sync request must clean up its token from g_port_sec */
        PORT_BUF_ st_req, st_rep, st_srv;
        memset(&st_req, 0, sizeof st_req); memset(&st_rep, 0, sizeof st_rep); memset(&st_srv, 0, sizeof st_srv);
        st_req.hdr.u1.s1.DataLength = 2; st_req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 2);
        SIZE_T rsz2 = sizeof st_rep, ssz = sizeof st_srv;
        LARGE_INTEGER short_to;
        short_to.QuadPart = -100000LL; /* 10 ms */
        CHECK(pNtAlpcSendWaitReceivePort(dcli, 0x20000, &st_req.hdr, NULL, &st_rep.hdr, &rsz2, NULL, &short_to) == ST_TIMEOUT, "sync req times out");
        CHECK(pNtAlpcSendWaitReceivePort(dsrv, 0, NULL, NULL, &st_srv.hdr, &ssz, NULL, NULL) == ST_SUCCESS, "srv receives timed-out req");
        CHECK(pNtAlpcImpersonateClientOfPort(dsrv, &st_srv.hdr, NULL) == ST_INVALID_MESSAGE, "timed-out sync req token erased");

        CloseHandle(dcli);
        if (dhc.comm_out) CloseHandle(dhc.comm_out);
        CloseHandle(dsrv);
    }
}

/* ================================================================== H45-SIB-06 */

static void test_h45_sib06_set_info_obj(void)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA for SetInfoObj");
    BYTE hf[2] = { 1, 1 };
    DWORD fl = 0;

    SetLastError(0x13572468u);
    CHECK(pNtSetInformationObject(ev, 4, hf, 2) == ST_SUCCESS, "NtSetInformationObject set {1,1}");
    CHECK(GetLastError() == 0x13572468u, "NtSetInformationObject preserves LastError on success");
    CHECK(GetHandleInformation(ev, &fl) && fl == 3, "GetHandleInformation == 3");

    hf[0] = 0; hf[1] = 0;
    CHECK(pNtSetInformationObject(ev, 4, hf, 2) == ST_SUCCESS, "NtSetInformationObject clear {0,0}");
    CHECK(GetHandleInformation(ev, &fl) && fl == 0, "GetHandleInformation == 0");

    SetLastError(0x24681357u);
    CHECK(pNtSetInformationObject((HANDLE)(uintptr_t)0xBEE0, 4, hf, 2) == ST_ACCESS_DENIED, "bad handle -> ACCESS_DENIED");
    CHECK(GetLastError() == 0x24681357u, "NtSetInformationObject preserves LastError on failure");

    CHECK(pNtSetInformationObject((HANDLE)(LONG_PTR)-1, 4, hf, 2) == ST_OBJECT_TYPE_MISMATCH, "pseudo -1 -> TYPE_MISMATCH");
    CHECK(pNtSetInformationObject((HANDLE)(LONG_PTR)-2, 4, hf, 2) == ST_OBJECT_TYPE_MISMATCH, "pseudo -2 -> TYPE_MISMATCH");
    CHECK(pNtSetInformationObject(ev, 99, hf, 2) == ST_INVALID_INFO_CLASS, "bad class");
    CHECK(pNtSetInformationObject(ev, 4, hf, 1) == ST_INFO_LENGTH_MISMATCH, "bad len");
    CHECK(pNtSetInformationObject(ev, 4, (void *)(uintptr_t)0x100, 2) == ST_ACCESS_VIOLATION, "bad info ptr");
    CloseHandle(ev);
}

/* ================================================================== H46-AV-07 */

static void test_h46_av07_obj_toctou(void)
{
    void *ro = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro) return;

    WCHAR dname[96], sname[96];
    swprintf(dname, 96, L"\\BaseNamedObjects\\H46Dir_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(sname, 96, L"\\BaseNamedObjects\\H46Dir_%lu\\Link1", (unsigned long)GetCurrentProcessId());
    US_ dus, sus, tus;
    init_us(&dus, dname);
    init_us(&sus, sname);
    init_us(&tus, L"\\BaseNamedObjects");
    OA_ doa = { sizeof doa, NULL, &dus, 0x40, NULL, NULL };
    OA_ soa = { sizeof soa, NULL, &sus, 0x40, NULL, NULL };

    HANDLE dir = NULL, link = NULL;
    CHECK(pNtCreateDirectoryObject(&dir, 0xF000F, &doa) == ST_SUCCESS && dir, "NtCreateDirectoryObject");
    CHECK(pNtCreateSymbolicLinkObject(&link, 0xF0003, &soa, &tus) == ST_SUCCESS && link, "NtCreateSymbolicLinkObject");

    /* Query directory with valid buffer & read-only buffer */
    BYTE dbuf[512];
    ULONG ctx = 0, rl = 0;
    CHECK(pNtQueryDirectoryObject(dir, dbuf, sizeof dbuf, TRUE, TRUE, &ctx, &rl) == ST_SUCCESS && rl > 0, "NtQueryDirectoryObject valid");
    CHECK(pNtQueryDirectoryObject(dir, ro, 512, TRUE, TRUE, &ctx, &rl) == ST_ACCESS_VIOLATION, "NtQueryDirectoryObject ro buf -> AV");
    CHECK(pNtQueryDirectoryObject(dir, dbuf, sizeof dbuf, TRUE, TRUE, (ULONG *)ro, &rl) == ST_ACCESS_VIOLATION, "NtQueryDirectoryObject ro ctx -> AV");

    /* Query symlink with valid buffer & read-only buffer */
    WCHAR tbuf[128];
    US_ qtarget = { 0, sizeof tbuf, tbuf };
    CHECK(pNtQuerySymbolicLinkObject(link, &qtarget, &rl) == ST_SUCCESS && qtarget.Length > 0, "NtQuerySymbolicLinkObject valid");
    US_ bad_target = { 0, 64, (WCHAR *)ro };
    CHECK(pNtQuerySymbolicLinkObject(link, &bad_target, &rl) == ST_ACCESS_VIOLATION, "NtQuerySymbolicLinkObject ro buf -> AV");

    /* Open/Create with ro out pointer */
    CHECK(pNtOpenDirectoryObject((HANDLE *)ro, 1, &doa) == ST_ACCESS_VIOLATION, "NtOpenDirectoryObject ro out -> AV");
    CHECK(pNtOpenSymbolicLinkObject((HANDLE *)ro, 1, &soa) == ST_ACCESS_VIOLATION, "NtOpenSymbolicLinkObject ro out -> AV");

    CloseHandle(link);
    CloseHandle(dir);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================== H46-RMW-07 */

typedef struct { HANDLE sig; HANDLE wait; HANDLE ready; int iters; } pulse_saw_ctx;
static DWORD WINAPI pulse_saw_worker(void *p)
{
    pulse_saw_ctx *c = (pulse_saw_ctx *)p;
    SetEvent(c->ready);
    for (int i = 0; i < c->iters; i++) {
        if (WaitForSingleObject(c->sig, 5000) != WAIT_OBJECT_0) return 1;
        PulseEvent(c->wait);
    }
    return 0;
}

static void test_h46_rmw07_signal_and_wait(void)
{
    HANDLE e1 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE e2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE mut = CreateMutexA(NULL, FALSE, NULL);
    HANDLE sem = CreateSemaphoreA(NULL, 1, 1, NULL);
    CHECK(e1 && e2 && mut && sem, "create sync objects");

    /* Bad timeout probe before handle/signal */
    CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, (const LARGE_INTEGER *)(uintptr_t)0x100) == ST_ACCESS_VIOLATION, "bad timeout -> AV");
    CHECK(WaitForSingleObject(e1, 0) == WAIT_TIMEOUT, "bad timeout did not signal e1");

    /* Sub-ms timeout (-3000 = 300 us): signals e1 and times out promptly */
    LARGE_INTEGER subms;
    subms.QuadPart = -3000LL;
    SetLastError(0x55667788u);
    DWORD t0 = GetTickCount();
    NTSTATUS_ st = pNtSignalAndWaitForSingleObject(e1, e2, FALSE, &subms);
    DWORD dt = GetTickCount() - t0;
    CHECK(st == ST_TIMEOUT, "sub-ms timeout st=0x%lx", (unsigned long)st);
    CHECK(WaitForSingleObject(e1, 0) == WAIT_OBJECT_0, "sub-ms signaled e1");
    CHECK(GetLastError() == 0x55667788u, "sub-ms preserved LastError");
    CHECK(dt < 200, "sub-ms finished promptly dt=%lu", (unsigned long)dt);

    /* Non-integer ms timeout (-15000 = 1.5 ms) */
    ResetEvent(e1);
    LARGE_INTEGER ms15;
    ms15.QuadPart = -15000LL;
    CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, &ms15) == ST_TIMEOUT, "1.5ms timeout");
    CHECK(WaitForSingleObject(e1, 0) == WAIT_OBJECT_0, "1.5ms signaled e1");

    /* Already-signaled wait returns ST_SUCCESS immediately */
    ResetEvent(e1);
    SetEvent(e2);
    CHECK(pNtSignalAndWaitForSingleObject(e1, e2, FALSE, &subms) == ST_SUCCESS, "signaled wait -> ST_SUCCESS");
    CHECK(WaitForSingleObject(e1, 0) == WAIT_OBJECT_0, "signaled e1 on immediate wait");

    /* Fractional sub-ms timeout atomicity with PulseEvent (single wait_core, no gap!) */
    {
        HANDLE psig = CreateEventA(NULL, FALSE, FALSE, NULL);
        HANDLE pwait = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE pready = CreateEventA(NULL, TRUE, FALSE, NULL);
        pulse_saw_ctx pc = { psig, pwait, pready, 10 };
        HANDLE pth = CreateThread(NULL, 0, pulse_saw_worker, &pc, 0, NULL);
        WaitForSingleObject(pready, 5000);
        LARGE_INTEGER frac_to;
        frac_to.QuadPart = -50000500LL; /* 5000.05 ms (fractional sub-ms remainder) */
        int caught = 0;
        for (int i = 0; i < pc.iters; i++) {
            if (pNtSignalAndWaitForSingleObject(psig, pwait, FALSE, &frac_to) == ST_SUCCESS)
                caught++;
        }
        CHECK(caught == pc.iters, "fractional sub-ms PulseEvent atomicity caught=%d/%d", caught, pc.iters);
        WaitForSingleObject(pth, 5000);
        CloseHandle(pth);
        CloseHandle(pready);
        CloseHandle(pwait);
        CloseHandle(psig);
    }

    /* Error mapping parity */
    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(pNtSignalAndWaitForSingleObject(mut, e2, FALSE, &z) == ST_MUTANT_NOT_OWNED, "unowned mutant");
    CHECK(pNtSignalAndWaitForSingleObject(sem, e2, FALSE, &z) == ST_SEMAPHORE_LIMIT, "semaphore limit");
    CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(LONG_PTR)-1, e2, FALSE, &z) == ST_OBJECT_TYPE_MISMATCH, "sig -1 -> TYPE_MISMATCH");
    CHECK(pNtSignalAndWaitForSingleObject((HANDLE)(uintptr_t)0xDEAD0, e2, FALSE, &z) == ST_INVALID_HANDLE, "bad sig -> INVALID_HANDLE");
    HANDLE e1_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), e1, GetCurrentProcess(), &e1_ro, SYNCHRONIZE, FALSE, 0), "dup e1 SYNCHRONIZE only");
    CHECK(pNtSignalAndWaitForSingleObject(e1_ro, e2, FALSE, &z) == ST_ACCESS_DENIED, "sig without MODIFY_STATE -> DENIED");
    CloseHandle(e1_ro);

    CloseHandle(sem);
    CloseHandle(mut);
    CloseHandle(e2);
    CloseHandle(e1);
}

/* ================================================================== H46-RMW-08 */

typedef struct { HANDLE mut; HANDLE held_ev; HANDLE done_ev; DWORD tid; } mut_holder_ctx;
static DWORD WINAPI mut_holder_thread(void *p)
{
    mut_holder_ctx *c = (mut_holder_ctx *)p;
    c->tid = GetCurrentThreadId();
    WaitForSingleObject(c->mut, 5000);
    SetEvent(c->held_ev);
    WaitForSingleObject(c->done_ev, 5000);
    ReleaseMutex(c->mut);
    return 0;
}

static void test_h46_rmw08_local_queries(void)
{
    /* NtQueryEvent */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    LONG ebuf[2] = { -1, -1 };
    ULONG rl = 0;
    CHECK(pNtQueryEvent(ev, 0, ebuf, 8, &rl) == ST_SUCCESS && rl == 8 && ebuf[0] == 0 && ebuf[1] == 0, "NtQueryEvent manual unsignaled");
    SetEvent(ev);
    CHECK(pNtQueryEvent(ev, 0, ebuf, 8, &rl) == ST_SUCCESS && ebuf[0] == 0 && ebuf[1] == 1, "NtQueryEvent manual signaled");
    CloseHandle(ev);

    /* NtQuerySemaphore */
    HANDLE sem = CreateSemaphoreA(NULL, 2, 5, NULL);
    LONG sbuf[2] = { -1, -1 };
    CHECK(pNtQuerySemaphore(sem, 0, sbuf, 8, &rl) == ST_SUCCESS && rl == 8 && sbuf[0] == 2 && sbuf[1] == 5, "NtQuerySemaphore initial");
    WaitForSingleObject(sem, 0);
    CHECK(pNtQuerySemaphore(sem, 0, sbuf, 8, &rl) == ST_SUCCESS && sbuf[0] == 1 && sbuf[1] == 5, "NtQuerySemaphore after wait");
    CloseHandle(sem);

    /* NtQueryMutant (cls 0 + cls 1: unowned, self-owned recursive, other-thread owned) */
    HANDLE mut = CreateMutexA(NULL, FALSE, NULL);
    BYTE mbuf[8];
    memset(mbuf, 0xA5, sizeof mbuf);
    CHECK(pNtQueryMutant(mut, 0, mbuf, 8, &rl) == ST_SUCCESS && rl == 8, "NtQueryMutant unowned");
    LONG mcnt = 0;
    memcpy(&mcnt, mbuf, 4);
    CHECK(mcnt == 1 && mbuf[4] == 0 && mbuf[5] == 0 && mbuf[6] == 0xA5 && mbuf[7] == 0xA5,
          "NtQueryMutant unowned values & padding preserved");
    CID_ cid = { (HANDLE)1, (HANDLE)1 };
    CHECK(pNtQueryMutant(mut, 1, &cid, sizeof cid, &rl) == ST_SUCCESS && cid.UniqueProcess == NULL && cid.UniqueThread == NULL,
          "NtQueryMutant cls=1 unowned");

    WaitForSingleObject(mut, 0);
    WaitForSingleObject(mut, 0);
    CHECK(pNtQueryMutant(mut, 0, mbuf, 8, &rl) == ST_SUCCESS, "NtQueryMutant self-owned x2");
    memcpy(&mcnt, mbuf, 4);
    CHECK(mcnt == -1 && mbuf[4] == 1 && mbuf[5] == 0, "NtQueryMutant self-owned x2 values cnt=%ld", (long)mcnt);
    CHECK(pNtQueryMutant(mut, 1, &cid, sizeof cid, &rl) == ST_SUCCESS &&
          (DWORD)(ULONG_PTR)cid.UniqueProcess == GetCurrentProcessId() &&
          (DWORD)(ULONG_PTR)cid.UniqueThread == GetCurrentThreadId(), "NtQueryMutant cls=1 self-owned");
    ReleaseMutex(mut);
    ReleaseMutex(mut);

    mut_holder_ctx mc = { mut, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE mth = CreateThread(NULL, 0, mut_holder_thread, &mc, 0, NULL);
    WaitForSingleObject(mc.held_ev, 5000);
    CHECK(pNtQueryMutant(mut, 0, mbuf, 8, &rl) == ST_SUCCESS, "NtQueryMutant other-owned");
    memcpy(&mcnt, mbuf, 4);
    CHECK(mcnt == 0 && mbuf[4] == 0 && mbuf[5] == 0, "NtQueryMutant other-owned values");
    CHECK(pNtQueryMutant(mut, 1, &cid, sizeof cid, &rl) == ST_SUCCESS &&
          (DWORD)(ULONG_PTR)cid.UniqueThread == mc.tid, "NtQueryMutant cls=1 other-owned");
    SetEvent(mc.done_ev);
    WaitForSingleObject(mth, 5000);
    CloseHandle(mth);
    CloseHandle(mc.held_ev);
    CloseHandle(mc.done_ev);
    CloseHandle(mut);

    /* NtQueryTimer (unarmed -> armed -> cancelled) */
    HANDLE tm = CreateWaitableTimerA(NULL, TRUE, NULL);
    BYTE tbuf[16];
    memset(tbuf, 0x5A, sizeof tbuf);
    CHECK(pNtQueryTimer(tm, 0, tbuf, 16, &rl) == ST_SUCCESS && rl == 16, "NtQueryTimer unarmed");
    LONGLONG rem = 0;
    memcpy(&rem, tbuf, 8);
    CHECK(rem < 0 && tbuf[8] == 0 && tbuf[9] == 0x5A, "NtQueryTimer unarmed rem<0 state=0 pad intact");

    LARGE_INTEGER due;
    due.QuadPart = -50000000LL; /* 5s */
    CHECK(SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer 5s");
    CHECK(pNtQueryTimer(tm, 0, tbuf, 16, &rl) == ST_SUCCESS, "NtQueryTimer armed");
    memcpy(&rem, tbuf, 8);
    CHECK(rem > 0 && tbuf[8] == 0, "NtQueryTimer armed rem>0 state=0");

    CancelWaitableTimer(tm);
    CHECK(pNtQueryTimer(tm, 0, tbuf, 16, &rl) == ST_SUCCESS, "NtQueryTimer cancelled");
    memcpy(&rem, tbuf, 8);
    CHECK(rem < 0 && tbuf[8] == 0, "NtQueryTimer cancelled rem<0");
    CloseHandle(tm);
}

/* ================================================================== H46-RMW-11 */

static volatile LONG g_apc_ran = 0;
static void WINAPI test_apc_cb(ULONG_PTR arg)
{
    InterlockedExchange(&g_apc_ran, (LONG)arg);
}

typedef struct { HANDLE ke; const void *key; HANDLE ready; NTSTATUS_ st; } keyed_peer_ctx;
static DWORD WINAPI keyed_waiter_thread(void *p)
{
    keyed_peer_ctx *c = (keyed_peer_ctx *)p;
    SetEvent(c->ready);
    c->st = pNtWaitForKeyedEvent(c->ke, c->key, FALSE, NULL);
    return 0;
}

static void test_h46_rmw11_keyed_event_fast(void)
{
    LARGE_INTEGER z = { { 0, 0 } };
    void *key = (void *)(uintptr_t)0x14400u;

    /* Global keyed event (NULL handle), empty bucket -> immediate timeout */
    CHECK(pNtWaitForKeyedEvent(NULL, key, FALSE, &z) == ST_TIMEOUT, "global Wait keyed timeout==0");
    CHECK(pNtReleaseKeyedEvent(NULL, key, FALSE, &z) == ST_TIMEOUT, "global Release keyed timeout==0");

    /* Explicit keyed event handle, empty bucket -> immediate timeout */
    HANDLE ke = NULL;
    CHECK(pNtCreateKeyedEvent(&ke, 0xF0003, NULL, 0) == ST_SUCCESS && ke, "NtCreateKeyedEvent");
    CHECK(pNtWaitForKeyedEvent(ke, key, FALSE, &z) == ST_TIMEOUT, "explicit Wait keyed timeout==0");
    CHECK(pNtReleaseKeyedEvent(ke, key, FALSE, &z) == ST_TIMEOUT, "explicit Release keyed timeout==0");

    /* Alertable timeout==0 with pending APC must still deliver APC (not fast-return TIMEOUT!) */
    g_apc_ran = 0;
    CHECK(QueueUserAPC(test_apc_cb, GetCurrentThread(), 42) != 0, "QueueUserAPC");
    CHECK(pNtWaitForKeyedEvent(ke, key, TRUE, &z) == ST_USER_APC && g_apc_ran == 42, "alertable keyed timeout==0 delivers APC");

    /* Non-empty bucket match with timeout==0 */
    keyed_peer_ctx kc = { ke, key, CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
    HANDLE kth = CreateThread(NULL, 0, keyed_waiter_thread, &kc, 0, NULL);
    WaitForSingleObject(kc.ready, 5000);
    NTSTATUS_ rst = ST_TIMEOUT;
    for (int i = 0; i < 200; i++) {
        rst = pNtReleaseKeyedEvent(ke, key, FALSE, &z);
        if (rst == ST_SUCCESS) break;
        Sleep(1);
    }
    CHECK(rst == ST_SUCCESS, "Release keyed timeout==0 matched waiting peer st=0x%lx", (unsigned long)rst);
    WaitForSingleObject(kth, 5000);
    CHECK(kc.st == ST_SUCCESS, "keyed waiter woke st=0x%lx", (unsigned long)kc.st);
    CloseHandle(kth);
    CloseHandle(kc.ready);
    CloseHandle(ke);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
#define LOAD(n) p##n = (fn_##n)(void *)GetProcAddress(nt, #n); CHECK(p##n != NULL, "load " #n)
    LOAD(NtCreatePort);
    LOAD(NtConnectPort);
    LOAD(NtListenPort);
    LOAD(NtAcceptConnectPort);
    LOAD(NtCompleteConnectPort);
    LOAD(NtRequestWaitReplyPort);
    LOAD(NtReplyPort);
    LOAD(NtReplyWaitReceivePortEx);
    LOAD(NtImpersonateClientOfPort);
    LOAD(NtReadRequestData);
    LOAD(NtWriteRequestData);
    LOAD(NtRegisterThreadTerminatePort);
    LOAD(NtAlpcCreatePort);
    LOAD(NtAlpcConnectPort);
    LOAD(NtAlpcAcceptConnectPort);
    LOAD(NtAlpcDisconnectPort);
    LOAD(NtAlpcSendWaitReceivePort);
    LOAD(NtAlpcImpersonateClientOfPort);
    LOAD(NtSetInformationObject);
    LOAD(NtSignalAndWaitForSingleObject);
    LOAD(NtQueryEvent);
    LOAD(NtQuerySemaphore);
    LOAD(NtQueryMutant);
    LOAD(NtQueryTimer);
    LOAD(NtCreateKeyedEvent);
    LOAD(NtWaitForKeyedEvent);
    LOAD(NtReleaseKeyedEvent);
    LOAD(NtCreateDirectoryObject);
    LOAD(NtOpenDirectoryObject);
    LOAD(NtQueryDirectoryObject);
    LOAD(NtCreateSymbolicLinkObject);
    LOAD(NtOpenSymbolicLinkObject);
    LOAD(NtQuerySymbolicLinkObject);
#undef LOAD

    if (g_fail == 0) {
        test_h46_abi03_port_connect_rights();
        test_h45_sib06_set_info_obj();
        test_h46_av07_obj_toctou();
        test_h46_rmw07_signal_and_wait();
        test_h46_rmw08_local_queries();
        test_h46_rmw11_keyed_event_fast();
    }

    printf("test_h46_p1_ntobj_alpc_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H46_P1_NTOBJ_ALPC_1440 OK\n");
        return 0;
    }
    return 1;
}
