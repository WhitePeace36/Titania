/*
 * Regression test for Bug Hunt 46 P1 fixes:
 *   - H46-APC-09: g_retired_wf_waits drained on TerminateThread/ExitThread (no wf/iocp/thread ref leak)
 *   - H46-APC-10: keyed_retired_head, g_port_retire_head, retired_sync_watches drained at thread end
 *   - H46-APC-11: thread_let_go(THREAD_PARKS) runs tt_undo_thread_ended before tt_io_thread_exit and drains retired lists
 *   - H46-SIB-27: NtRequestPort records client token for NtImpersonateClientOfPort;
 *                 NtReplyWaitReplyPort erases msg_toks on reply
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_;

#define ST_SUCCESS               ((NTSTATUS_)0x00000000)
#define ST_TIMEOUT               ((NTSTATUS_)0x00000102)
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
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG Pad[10];
} OBJ_BASIC_INFO_;

typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    ULONG_PTR KeyContext;
    ULONG_PTR ApcContext;
    IOSB_ IoStatusBlock;
} FIOCI_;

typedef struct {
    int64_t Timeout;
    int64_t RetryTimeout;
    int64_t IdleTimeout;
    BOOLEAN Paused;
    BOOLEAN TimerSet;
    BOOLEAN QueuedToExWorker;
    BOOLEAN MayCreate;
    BOOLEAN CreateInProgress;
    BOOLEAN InsertedIntoQueue;
    BOOLEAN Shutdown;
    ULONG BindingCount;
    ULONG ThreadMinimum;
    ULONG ThreadMaximum;
    ULONG PendingWorkerCount;
    ULONG WaitingWorkerCount;
    ULONG TotalWorkerCount;
    ULONG ReleaseCount;
    int64_t InfiniteWaitGoal;
    void *StartRoutine;
    void *StartParameter;
    HANDLE ProcessId;
    SIZE_T StackReserve;
    SIZE_T StackCommit;
    NTSTATUS_ LastThreadCreationStatus;
} WF_BASIC_INFO_;

typedef NTSTATUS_ (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateWorkerFactory)(HANDLE *, DWORD, const OA_ *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS_ (WINAPI *fn_NtQueryInformationWorkerFactory)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForWorkViaWorkerFactory)(HANDLE, void *, ULONG, ULONG *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtReleaseKeyedEvent)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtCreatePort)(HANDLE *, const OA_ *, ULONG, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtConnectPort)(HANDLE *, const US_ *, void *, void *, void *, ULONG *, void *, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtListenPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtAcceptConnectPort)(HANDLE *, ULONG_PTR, PORT_MSG_ *, BOOLEAN, void *, void *);
typedef NTSTATUS_ (WINAPI *fn_NtCompleteConnectPort)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtRequestPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtRequestWaitReplyPort)(HANDLE, PORT_MSG_ *, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyWaitReplyPort)(HANDLE, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtReplyWaitReceivePort)(HANDLE, ULONG_PTR *, PORT_MSG_ *, PORT_MSG_ *);
typedef NTSTATUS_ (WINAPI *fn_NtImpersonateClientOfPort)(HANDLE, PORT_MSG_ *);

static fn_NtQueryObject pNtQueryObject;
static fn_NtCreateWorkerFactory pNtCreateWorkerFactory;
static fn_NtQueryInformationWorkerFactory pNtQueryInformationWorkerFactory;
static fn_NtWaitForWorkViaWorkerFactory pNtWaitForWorkViaWorkerFactory;
static fn_NtCreateKeyedEvent pNtCreateKeyedEvent;
static fn_NtWaitForKeyedEvent pNtWaitForKeyedEvent;
static fn_NtReleaseKeyedEvent pNtReleaseKeyedEvent;
static fn_NtCreatePort pNtCreatePort;
static fn_NtConnectPort pNtConnectPort;
static fn_NtListenPort pNtListenPort;
static fn_NtAcceptConnectPort pNtAcceptConnectPort;
static fn_NtCompleteConnectPort pNtCompleteConnectPort;
static fn_NtRequestPort pNtRequestPort;
static fn_NtRequestWaitReplyPort pNtRequestWaitReplyPort;
static fn_NtReplyPort pNtReplyPort;
static fn_NtReplyWaitReplyPort pNtReplyWaitReplyPort;
static fn_NtReplyWaitReceivePort pNtReplyWaitReceivePort;
static fn_NtImpersonateClientOfPort pNtImpersonateClientOfPort;

static void init_us(US_ *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static ULONG query_obj_refs(HANDLE h)
{
    OBJ_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof bi);
    if (pNtQueryObject(h, 0, &bi, sizeof bi, NULL) != ST_SUCCESS) return 0xFFFFFFFFu;
    return bi.PointerCount;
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

/* ================================================================== 1. H46-APC-09: WorkerFactory */

typedef struct {
    HANDLE wf;
    HANDLE ready_ev;
} wf_wait_ctx;

static void WINAPI wf_dummy_start(void *p) { (void)p; }

static DWORD WINAPI wf_waiter_thread(void *p)
{
    wf_wait_ctx *c = (wf_wait_ctx *)p;
    FIOCI_ pkts[4];
    ULONG got = 0;
    SetEvent(c->ready_ev);
    pNtWaitForWorkViaWorkerFactory(c->wf, pkts, 4, &got, NULL);
    return 0;
}

static void test_wf_terminate(void)
{
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed");
    HANDLE wf = NULL;
    NTSTATUS_ st = pNtCreateWorkerFactory(&wf, 0xF00FFu, NULL, iocp, GetCurrentProcess(),
                                          (void *)wf_dummy_start, NULL, 4, 0, 0);
    CHECK(st == ST_SUCCESS && wf != NULL, "NtCreateWorkerFactory failed st=0x%08x", (unsigned)st);
    if (!wf) { if (iocp) CloseHandle(iocp); return; }

    ULONG base_refs = query_obj_refs(wf);
    CHECK(base_refs >= 1 && base_refs != 0xFFFFFFFFu, "wf base refs=%u", (unsigned)base_refs);

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 6; i++) {
        wf_wait_ctx ctx = { wf, ready };
        HANDLE th = CreateThread(NULL, 0, wf_waiter_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "wf CreateThread %d failed", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "wf ready %d", i);
        /* Wait until waiter actually acquires guard->obj ref (refs > base_refs) */
        for (int spin = 0; spin < 100 && query_obj_refs(wf) == base_refs; spin++) Sleep(5);
        CHECK(query_obj_refs(wf) == base_refs + 1, "wf active refs=%u want %u (iter %d)",
              (unsigned)query_obj_refs(wf), (unsigned)(base_refs + 1), i);

        CHECK(TerminateThread(th, 0x1111u), "wf TerminateThread %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wf thread join %d", i);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(th, &ec) && ec == 0x1111u, "wf exit code=0x%x", (unsigned)ec);
        CloseHandle(th);

        /* Must drop guard->obj ref IMMEDIATELY without calling any worker-factory syscall! */
        ULONG after_refs = query_obj_refs(wf);
        CHECK(after_refs == base_refs, "wf refs after TerminateThread=%u want %u (iter %d)",
              (unsigned)after_refs, (unsigned)base_refs, i);
    }

    WF_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof bi);
    ULONG rlen = 0;
    st = pNtQueryInformationWorkerFactory(wf, 7, &bi, sizeof bi, &rlen);
    CHECK(st == ST_SUCCESS && bi.WaitingWorkerCount == 0,
          "wf WaitingWorkerCount=%u st=0x%08x", (unsigned)bi.WaitingWorkerCount, (unsigned)st);

    CloseHandle(ready);
    CloseHandle(wf);
    CloseHandle(iocp);
}

/* ================================================================== 2. H46-APC-10: KeyedEvent */

typedef struct {
    HANDLE ke;
    const void *key;
    HANDLE ready_ev;
    BOOLEAN alertable;
} keyed_ctx;

static DWORD WINAPI keyed_waiter_thread(void *p)
{
    keyed_ctx *c = (keyed_ctx *)p;
    SetEvent(c->ready_ev);
    pNtWaitForKeyedEvent(c->ke, c->key, c->alertable, NULL);
    return 0;
}

static void CALLBACK apc_exit_thread(ULONG_PTR param)
{
    ExitThread((DWORD)param);
}

static void WINAPI keyed_park_fiber(void *p)
{
    keyed_ctx *c = (keyed_ctx *)p;
    SetEvent(c->ready_ev);
    pNtWaitForKeyedEvent(c->ke, c->key, TRUE, NULL);
    ExitThread(0x5556u);
}

static DWORD WINAPI keyed_park_fiber_thread(void *p)
{
    void *main_fib = ConvertThreadToFiber(NULL);
    if (!main_fib) return 1;
    void *sub_fib = CreateFiber(0, keyed_park_fiber, p);
    if (!sub_fib) {
        ConvertFiberToThread();
        return 2;
    }
    SwitchToFiber(sub_fib);
    DeleteFiber(sub_fib);
    ConvertFiberToThread();
    return 0;
}

static void test_keyed_terminate_and_park(void)
{
    HANDLE ke = NULL;
    NTSTATUS_ st = pNtCreateKeyedEvent(&ke, 0xF0003u, NULL, 0);
    CHECK(st == ST_SUCCESS && ke != NULL, "NtCreateKeyedEvent st=0x%08x", (unsigned)st);
    if (!ke) return;

    const void *key = (const void *)(uintptr_t)0x120;
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    ULONG base_refs = query_obj_refs(ke);

    for (int i = 0; i < 6; i++) {
        keyed_ctx ctx = { ke, key, ready, FALSE };
        HANDLE th = CreateThread(NULL, 0, keyed_waiter_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "keyed CreateThread %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "keyed ready %d", i);
        for (int spin = 0; spin < 100 && query_obj_refs(ke) == base_refs; spin++) Sleep(5);
        CHECK(TerminateThread(th, 0x2222u), "keyed TerminateThread %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "keyed join %d", i);
        CloseHandle(th);
        CHECK(query_obj_refs(ke) == base_refs, "keyed refs after term=%u want %u (iter %d)",
              (unsigned)query_obj_refs(ke), (unsigned)base_refs, i);
    }

    /* Exercise THREAD_PARKS directly: ExitThread from APC on a CreateFiber stack -> off_stack_exit -> thread_let_go(THREAD_PARKS) */
    {
        keyed_ctx ctx = { ke, key, ready, TRUE };
        HANDLE th = CreateThread(NULL, 0, keyed_park_fiber_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "keyed park CreateThread");
        if (th) {
            CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "keyed park ready");
            for (int spin = 0; spin < 100 && query_obj_refs(ke) == base_refs; spin++) Sleep(5);
            CHECK(QueueUserAPC(apc_exit_thread, th, 0x5555u) != 0, "QueueUserAPC");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "keyed park join");
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == 0x5555u, "keyed park exit=0x%x", (unsigned)ec);
            CloseHandle(th);
            CHECK(query_obj_refs(ke) == base_refs, "keyed refs after park=%u want %u",
                  (unsigned)query_obj_refs(ke), (unsigned)base_refs);
        }
    }

    /* Verify no stale waiter remains in bucket */
    LARGE_INTEGER z = { { 0, 0 } };
    st = pNtReleaseKeyedEvent(ke, key, FALSE, &z);
    CHECK(st == ST_TIMEOUT, "NtReleaseKeyedEvent after term/park st=0x%08x want TIMEOUT", (unsigned)st);

    /* Close handle while waiter is still blocked so keyed_undo hits r==1 deferred-last-ref path */
    {
        HANDLE ke2 = NULL;
        st = pNtCreateKeyedEvent(&ke2, 0xF0003u, NULL, 0);
        CHECK(st == ST_SUCCESS && ke2 != NULL, "ke2 create");
        if (ke2) {
            ULONG b2 = query_obj_refs(ke2);
            keyed_ctx ctx = { ke2, key, ready, FALSE };
            HANDLE th = CreateThread(NULL, 0, keyed_waiter_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "ke2 CreateThread");
            if (th) {
                CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "ke2 ready");
                for (int spin = 0; spin < 100 && query_obj_refs(ke2) == b2; spin++) Sleep(5);
                CloseHandle(ke2);
                CHECK(TerminateThread(th, 0x2223u), "ke2 TerminateThread");
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ke2 join");
                CloseHandle(th);
            } else {
                CloseHandle(ke2);
            }
        }
    }

    CloseHandle(ready);
    CloseHandle(ke);
}

/* ================================================================== 3. H46-APC-10: Port Terminate */

typedef struct {
    HANDLE port;
    HANDLE ready_ev;
} port_recv_ctx;

static DWORD WINAPI port_recv_thread(void *p)
{
    port_recv_ctx *c = (port_recv_ctx *)p;
    PORT_BUF_ msg;
    memset(&msg, 0, sizeof msg);
    ULONG_PTR pctx = 0;
    SetEvent(c->ready_ev);
    pNtReplyWaitReceivePort(c->port, &pctx, NULL, &msg.hdr);
    return 0;
}

typedef struct {
    HANDLE cli;
    HANDLE ready_ev;
} port_req_ctx;

static DWORD WINAPI port_req_thread(void *p)
{
    port_req_ctx *c = (port_req_ctx *)p;
    PORT_BUF_ req, rep;
    memset(&req, 0, sizeof req);
    memset(&rep, 0, sizeof rep);
    req.hdr.u1.s1.DataLength = 4;
    req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(req.body, "PING", 4);
    SetEvent(c->ready_ev);
    pNtRequestWaitReplyPort(c->cli, &req.hdr, &rep.hdr);
    return 0;
}

typedef struct {
    const WCHAR *name;
    HANDLE ready_ev;
    HANDLE cli_out;
    NTSTATUS_ conn_st;
} lpc_conn_ctx;

static DWORD WINAPI lpc_connect_thread(void *p)
{
    lpc_conn_ctx *c = (lpc_conn_ctx *)p;
    US_ us;
    init_us(&us, c->name);
    SECURITY_QUALITY_OF_SERVICE sqos;
    sqos.Length = sizeof sqos;
    sqos.ImpersonationLevel = SecurityImpersonation;
    sqos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    sqos.EffectiveOnly = FALSE;
    SetEvent(c->ready_ev);
    c->conn_st = pNtConnectPort(&c->cli_out, &us, &sqos, NULL, NULL, NULL, NULL, NULL);
    return 0;
}

static void test_port_terminate(void)
{
    static const WCHAR kPortName[] = L"\\RPC Control\\TitaniaH46Apc10TermPort";
    US_ us;
    init_us(&us, kPortName);
    OA_ oa = { sizeof oa, NULL, &us, 0, NULL, NULL };
    HANDLE srv = NULL;
    NTSTATUS_ st = pNtCreatePort(&srv, &oa, 64, 128, NULL);
    CHECK(st == ST_SUCCESS && srv != NULL, "NtCreatePort st=0x%08x", (unsigned)st);
    if (!srv) return;

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);

    /* (a) Terminate server thread blocked in NtReplyWaitReceivePort */
    for (int i = 0; i < 4; i++) {
        port_recv_ctx rctx = { srv, ready };
        HANDLE th = CreateThread(NULL, 0, port_recv_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "port recv CreateThread %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "port recv ready %d", i);
        Sleep(25);
        CHECK(TerminateThread(th, 0x3333u), "port recv TerminateThread %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "port recv join %d", i);
        CloseHandle(th);
    }

    /* (b) Connect a client, have it block in NtRequestWaitReplyPort, receive on server,
     * terminate the client, and verify port_drain_retired() IMMEDIATELY ran at TerminateThread
     * (erasing msg_toks so NtImpersonateClientOfPort fails without any intervening port syscall!). */
    lpc_conn_ctx cctx = { kPortName, ready, NULL, -1 };
    HANDLE cth = CreateThread(NULL, 0, lpc_connect_thread, &cctx, 0, NULL);
    CHECK(cth != NULL, "port conn CreateThread");
    if (cth) {
        PORT_BUF_ creq;
        memset(&creq, 0, sizeof creq);
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "port conn ready");
        st = pNtListenPort(srv, &creq.hdr);
        CHECK(st == ST_SUCCESS, "NtListenPort st=0x%08x", (unsigned)st);
        HANDLE comm = NULL;
        st = pNtAcceptConnectPort(&comm, 0x77, &creq.hdr, TRUE, NULL, NULL);
        CHECK(st == ST_SUCCESS && comm != NULL, "NtAcceptConnectPort st=0x%08x", (unsigned)st);
        st = pNtCompleteConnectPort(comm);
        CHECK(st == ST_SUCCESS, "NtCompleteConnectPort st=0x%08x", (unsigned)st);
        CHECK(WaitForSingleObject(cth, 5000) == WAIT_OBJECT_0 && cctx.conn_st == ST_SUCCESS && cctx.cli_out != NULL,
              "NtConnectPort st=0x%08x", (unsigned)cctx.conn_st);
        CloseHandle(cth);

        if (cctx.cli_out) {
            port_req_ctx qctx = { cctx.cli_out, ready };
            HANDLE qth = CreateThread(NULL, 0, port_req_thread, &qctx, 0, NULL);
            CHECK(qth != NULL, "port req CreateThread");
            if (qth) {
                CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "port req ready");
                PORT_BUF_ rmsg;
                memset(&rmsg, 0, sizeof rmsg);
                ULONG_PTR pctx = 0;
                st = pNtReplyWaitReceivePort(srv, &pctx, NULL, &rmsg.hdr);
                CHECK(st == ST_SUCCESS, "srv recv req st=0x%08x", (unsigned)st);

                /* Before terminating client, impersonation must succeed */
                st = pNtImpersonateClientOfPort(srv, &rmsg.hdr);
                CHECK(st == ST_SUCCESS, "imp before client term st=0x%08x", (unsigned)st);
                if (st == ST_SUCCESS) RevertToSelf();

                /* Terminate client while blocked in NtRequestWaitReplyPort */
                CHECK(TerminateThread(qth, 0x3334u), "client req TerminateThread");
                CHECK(WaitForSingleObject(qth, 5000) == WAIT_OBJECT_0, "client req join");
                CloseHandle(qth);

                /* Directly call NtImpersonateClientOfPort (does NOT call port_drain_retired!)
                 * to prove tt_retire_obj_drain() already ran port_drain_retired() on TerminateThread! */
                st = pNtImpersonateClientOfPort(srv, &rmsg.hdr);
                CHECK(st != ST_SUCCESS, "imp after client term must fail (got 0x%08x)", (unsigned)st);
                if (st == ST_SUCCESS) RevertToSelf();
            }
            CloseHandle(cctx.cli_out);
        }
        if (comm) CloseHandle(comm);
    }

    CloseHandle(ready);
    CloseHandle(srv);
}

/* ================================================================== 4. H46-APC-10: RegNotifyChangeKeyValue */

typedef struct {
    HKEY key;
    HANDLE ready_ev;
} reg_wait_ctx;

static DWORD WINAPI reg_wait_thread(void *p)
{
    reg_wait_ctx *c = (reg_wait_ctx *)p;
    SetEvent(c->ready_ev);
    RegNotifyChangeKeyValue(c->key, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, FALSE);
    Sleep(INFINITE);
    return 0;
}

static void test_reg_notify_terminate(void)
{
    static const WCHAR kSubKey[] = L"Software\\TitaniaTest_H46_APC09_11";
    HKEY hkey = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kSubKey, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_ALL_ACCESS, NULL, &hkey, NULL);
    CHECK(rc == ERROR_SUCCESS && hkey != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (!hkey) return;

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    ULONG base_refs = query_obj_refs((HANDLE)hkey);

    /* (a) TerminateThread while synchronously blocked in RegNotifyChangeKeyValue */
    for (int i = 0; i < 4; i++) {
        reg_wait_ctx ctx = { hkey, ready };
        HANDLE th = CreateThread(NULL, 0, reg_wait_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "reg CreateThread %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "reg ready %d", i);
        Sleep(25);
        CHECK(TerminateThread(th, 0x4444u), "reg TerminateThread %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "reg join %d", i);
        CloseHandle(th);
        CHECK(query_obj_refs((HANDLE)hkey) == base_refs, "reg key refs after term=%u want %u (iter %d)",
              (unsigned)query_obj_refs((HANDLE)hkey), (unsigned)base_refs, i);
    }

    /* (b) Close watched key right before TerminateThread (t->reg_watches == 0 path) */
    for (int i = 0; i < 4; i++) {
        HKEY hdup = NULL;
        rc = RegOpenKeyExW(HKEY_CURRENT_USER, kSubKey, 0, KEY_NOTIFY, &hdup);
        CHECK(rc == ERROR_SUCCESS && hdup != NULL, "reg open dup %d rc=%ld", i, rc);
        if (!hdup) break;
        reg_wait_ctx ctx = { hdup, ready };
        HANDLE th = CreateThread(NULL, 0, reg_wait_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "reg dup CreateThread %d", i);
        if (!th) { RegCloseKey(hdup); break; }
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "reg dup ready %d", i);
        Sleep(25);
        RegCloseKey(hdup);
        CHECK(TerminateThread(th, 0x4445u), "reg dup TerminateThread %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "reg dup join %d", i);
        CloseHandle(th);
    }

    CloseHandle(ready);
    RegCloseKey(hkey);
    RegDeleteKeyW(HKEY_CURRENT_USER, kSubKey);
}

/* ================================================================== 5. H46-SIB-27: NtRequestPort + NtReplyWaitReplyPort */

typedef struct {
    const WCHAR *name;
    HANDLE ready_ev;
    HANDLE step2_ev;
    HANDLE done_ev;
    NTSTATUS_ dgram_st;
    NTSTATUS_ req_st;
    NTSTATUS_ rep2_st;
} sib27_client_ctx;

static DWORD WINAPI sib27_client_thread(void *p)
{
    sib27_client_ctx *c = (sib27_client_ctx *)p;
    US_ us;
    init_us(&us, c->name);
    SECURITY_QUALITY_OF_SERVICE sqos;
    sqos.Length = sizeof sqos;
    sqos.ImpersonationLevel = SecurityImpersonation;
    sqos.ContextTrackingMode = SECURITY_DYNAMIC_TRACKING;
    sqos.EffectiveOnly = FALSE;

    HANDLE cli = NULL;
    SetEvent(c->ready_ev);
    if (pNtConnectPort(&cli, &us, &sqos, NULL, NULL, NULL, NULL, NULL) != ST_SUCCESS || !cli)
        return 1;

    /* Part A: send LPC_DATAGRAM via NtRequestPort while impersonating a Low-IL token */
    HANDLE low_tok = make_low_il_imp_token();
    BOOL imp_ok = low_tok ? SetThreadToken(NULL, low_tok) : FALSE;
    PORT_BUF_ dg;
    memset(&dg, 0, sizeof dg);
    dg.hdr.u1.s1.DataLength = 5;
    dg.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 5);
    memcpy(dg.body, "DGRAM", 5);
    c->dgram_st = imp_ok ? pNtRequestPort(cli, &dg.hdr) : (NTSTATUS_)0xC0000001;
    if (imp_ok) RevertToSelf();
    if (low_tok) CloseHandle(low_tok);

    /* Wait until server has verified datagram impersonation */
    WaitForSingleObject(c->step2_ev, 5000);

    /* Part B: send LPC_REQUEST via NtRequestWaitReplyPort; server responds with NtReplyWaitReplyPort */
    PORT_BUF_ req, rep;
    memset(&req, 0, sizeof req);
    memset(&rep, 0, sizeof rep);
    req.hdr.u1.s1.DataLength = 4;
    req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    memcpy(req.body, "REQ1", 4);
    c->req_st = pNtRequestWaitReplyPort(cli, &req.hdr, &rep.hdr);

    /* Now send second reply back to unblock server's NtReplyWaitReplyPort */
    PORT_BUF_ rep2;
    memset(&rep2, 0, sizeof rep2);
    rep2.hdr.u1.s1.DataLength = 4;
    rep2.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
    rep2.hdr.MessageId = rep.hdr.MessageId;
    rep2.hdr.ClientId = rep.hdr.ClientId;
    memcpy(rep2.body, "ACK2", 4);
    c->rep2_st = pNtReplyPort(cli, &rep2.hdr);

    WaitForSingleObject(c->done_ev, 5000);
    CloseHandle(cli);
    return 0;
}

static void test_h46_sib_27(void)
{
    static const WCHAR kPortName[] = L"\\RPC Control\\TitaniaH46Sib27Port";
    US_ us;
    init_us(&us, kPortName);
    OA_ oa = { sizeof oa, NULL, &us, 0, NULL, NULL };
    HANDLE srv = NULL;
    NTSTATUS_ st = pNtCreatePort(&srv, &oa, 64, 128, NULL);
    CHECK(st == ST_SUCCESS && srv != NULL, "sib27 NtCreatePort st=0x%08x", (unsigned)st);
    if (!srv) return;

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE step2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    sib27_client_ctx cctx = { kPortName, ready, step2, done, -1, -1, -1 };

    HANDLE cth = CreateThread(NULL, 0, sib27_client_thread, &cctx, 0, NULL);
    CHECK(cth != NULL, "sib27 client CreateThread");
    if (cth) {
        DWORD w_ready = WaitForSingleObject(ready, 5000);
        CHECK(w_ready == WAIT_OBJECT_0, "sib27 ready");
        HANDLE comm = NULL;
        if (w_ready == WAIT_OBJECT_0) {
            PORT_BUF_ creq;
            memset(&creq, 0, sizeof creq);
            st = pNtListenPort(srv, &creq.hdr);
            CHECK(st == ST_SUCCESS, "sib27 NtListenPort st=0x%08x", (unsigned)st);
            st = pNtAcceptConnectPort(&comm, 0x88, &creq.hdr, TRUE, NULL, NULL);
            CHECK(st == ST_SUCCESS && comm != NULL, "sib27 NtAcceptConnectPort st=0x%08x", (unsigned)st);
            st = pNtCompleteConnectPort(comm);
            CHECK(st == ST_SUCCESS, "sib27 NtCompleteConnectPort st=0x%08x", (unsigned)st);

            /* Receive LPC_DATAGRAM from NtRequestPort */
            PORT_BUF_ dg;
            memset(&dg, 0, sizeof dg);
            ULONG_PTR pctx = 0;
            st = pNtReplyWaitReceivePort(srv, &pctx, NULL, &dg.hdr);
            CHECK(st == ST_SUCCESS, "sib27 recv dgram st=0x%08x", (unsigned)st);
            CHECK(dg.hdr.u2.s2.Type == 3 /* LPC_DATAGRAM */, "sib27 dgram type=%u", (unsigned)dg.hdr.u2.s2.Type);
            CHECK(dg.hdr.u1.s1.DataLength == 5 && memcmp(dg.body, "DGRAM", 5) == 0, "sib27 dgram body");

            /* Impersonate client of datagram: must succeed and carry Low-IL! */
            st = pNtImpersonateClientOfPort(srv, &dg.hdr);
            CHECK(st == ST_SUCCESS, "sib27 NtImpersonateClientOfPort(dgram) st=0x%08x", (unsigned)st);
            if (st == ST_SUCCESS) {
                HANDLE ttok = NULL;
                BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &ttok);
                CHECK(opened && ttok != NULL, "sib27 OpenThreadToken(dgram)");
                if (ttok) {
                    DWORD il = get_token_il(ttok);
                    CHECK(il == SECURITY_MANDATORY_LOW_RID, "sib27 dgram token IL=0x%x want 0x1000", (unsigned)il);
                    CloseHandle(ttok);
                }
                RevertToSelf();
            }

            /* Trigger Part B */
            SetEvent(step2);

            /* Receive client's LPC_REQUEST */
            PORT_BUF_ req;
            memset(&req, 0, sizeof req);
            st = pNtReplyWaitReceivePort(srv, &pctx, NULL, &req.hdr);
            CHECK(st == ST_SUCCESS, "sib27 recv req st=0x%08x", (unsigned)st);

            /* Previous datagram token must have been cleaned up on next receive */
            st = pNtImpersonateClientOfPort(srv, &dg.hdr);
            CHECK(st != ST_SUCCESS, "sib27 stale dgram imp must fail (got 0x%08x)", (unsigned)st);
            if (st == ST_SUCCESS) RevertToSelf();

            /* Current request token must work before NtReplyWaitReplyPort */
            st = pNtImpersonateClientOfPort(srv, &req.hdr);
            CHECK(st == ST_SUCCESS, "sib27 pre-reply imp st=0x%08x", (unsigned)st);
            if (st == ST_SUCCESS) RevertToSelf();

            /* Reply via NtReplyWaitReplyPort (on comm port so both comm and srv msg_toks erasure are exercised!) */
            PORT_BUF_ rep;
            memset(&rep, 0, sizeof rep);
            rep.hdr.u1.s1.DataLength = 4;
            rep.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 4);
            rep.hdr.MessageId = req.hdr.MessageId;
            rep.hdr.ClientId = req.hdr.ClientId;
            memcpy(rep.body, "REP1", 4);
            st = pNtReplyWaitReplyPort(comm, &rep.hdr);
            CHECK(st == ST_SUCCESS, "sib27 NtReplyWaitReplyPort st=0x%08x", (unsigned)st);
            CHECK(rep.hdr.u1.s1.DataLength == 4 && memcmp(rep.body, "ACK2", 4) == 0, "sib27 rep2 body");

            /* After NtReplyWaitReplyPort, msg_toks for req.hdr.MessageId MUST be erased! */
            st = pNtImpersonateClientOfPort(srv, &req.hdr);
            CHECK(st != ST_SUCCESS, "sib27 post-NtReplyWaitReplyPort imp(srv) must fail (got 0x%08x)", (unsigned)st);
            if (st == ST_SUCCESS) RevertToSelf();
            st = pNtImpersonateClientOfPort(comm, &req.hdr);
            CHECK(st != ST_SUCCESS, "sib27 post-NtReplyWaitReplyPort imp(comm) must fail (got 0x%08x)", (unsigned)st);
            if (st == ST_SUCCESS) RevertToSelf();

            SetEvent(done);
            CHECK(WaitForSingleObject(cth, 5000) == WAIT_OBJECT_0, "sib27 client join");
            CHECK(cctx.dgram_st == ST_SUCCESS, "sib27 NtRequestPort st=0x%08x", (unsigned)cctx.dgram_st);
            CHECK(cctx.req_st == ST_SUCCESS, "sib27 NtRequestWaitReplyPort st=0x%08x", (unsigned)cctx.req_st);
            CHECK(cctx.rep2_st == ST_SUCCESS, "sib27 client NtReplyPort st=0x%08x", (unsigned)cctx.rep2_st);
        } else {
            TerminateThread(cth, 1);
            WaitForSingleObject(cth, 5000);
        }
        CloseHandle(cth);
        if (comm) CloseHandle(comm);
    }

    CloseHandle(done);
    CloseHandle(step2);
    CloseHandle(ready);
    CloseHandle(srv);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQueryObject = (fn_NtQueryObject)GetProcAddress(nt, "NtQueryObject");
    pNtCreateWorkerFactory = (fn_NtCreateWorkerFactory)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtQueryInformationWorkerFactory = (fn_NtQueryInformationWorkerFactory)GetProcAddress(nt, "NtQueryInformationWorkerFactory");
    pNtWaitForWorkViaWorkerFactory = (fn_NtWaitForWorkViaWorkerFactory)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    pNtCreateKeyedEvent = (fn_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent = (fn_NtWaitForKeyedEvent)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent = (fn_NtReleaseKeyedEvent)GetProcAddress(nt, "NtReleaseKeyedEvent");
    pNtCreatePort = (fn_NtCreatePort)GetProcAddress(nt, "NtCreatePort");
    pNtConnectPort = (fn_NtConnectPort)GetProcAddress(nt, "NtConnectPort");
    pNtListenPort = (fn_NtListenPort)GetProcAddress(nt, "NtListenPort");
    pNtAcceptConnectPort = (fn_NtAcceptConnectPort)GetProcAddress(nt, "NtAcceptConnectPort");
    pNtCompleteConnectPort = (fn_NtCompleteConnectPort)GetProcAddress(nt, "NtCompleteConnectPort");
    pNtRequestPort = (fn_NtRequestPort)GetProcAddress(nt, "NtRequestPort");
    pNtRequestWaitReplyPort = (fn_NtRequestWaitReplyPort)GetProcAddress(nt, "NtRequestWaitReplyPort");
    pNtReplyPort = (fn_NtReplyPort)GetProcAddress(nt, "NtReplyPort");
    pNtReplyWaitReplyPort = (fn_NtReplyWaitReplyPort)GetProcAddress(nt, "NtReplyWaitReplyPort");
    pNtReplyWaitReceivePort = (fn_NtReplyWaitReceivePort)GetProcAddress(nt, "NtReplyWaitReceivePort");
    pNtImpersonateClientOfPort = (fn_NtImpersonateClientOfPort)GetProcAddress(nt, "NtImpersonateClientOfPort");

    CHECK(pNtQueryObject && pNtCreateWorkerFactory && pNtWaitForWorkViaWorkerFactory &&
          pNtCreateKeyedEvent && pNtWaitForKeyedEvent && pNtReleaseKeyedEvent &&
          pNtCreatePort && pNtConnectPort && pNtRequestPort && pNtReplyWaitReplyPort &&
          pNtImpersonateClientOfPort, "resolve ntdll exports");

    if (!g_fail) {
        test_wf_terminate();
        test_keyed_terminate_and_park();
        test_port_terminate();
        test_reg_notify_terminate();
        test_h46_sib_27();
    }

    printf("passed=%d failed=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H46_P1_APC09_11_RET_1440 OK\n");
    return g_fail ? 1 : 0;
}
