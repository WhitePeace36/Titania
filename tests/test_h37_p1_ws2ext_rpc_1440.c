/*
 * Regression tests for Hunt 37 P1 WS2_32_ext + RPCRT4_ext batch:
 *  - H37-ABI-01: ProcessSocketNotifications requires IO_COMPLETION_MODIFY_STATE (0x0002) on IOCP handle
 *  - H37-ABI-06: ws2_32_ext.cpp internal POSIX syscalls preserve guest CRT errno (tt::KeepErrno)
 *  - H37-NET-04: ws2_32_ext.cpp overlapped submit paths roll back / avoid stuck STATUS_PENDING
 *  - H37-NET-02: rpcrt4_ext.cpp async_recv_worker arms at_end=true UnwindUndo before tt_rpc_async_recv
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <tlhelp32.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    SOCKET socket;
    PVOID completionKey;
    UINT16 eventFilter;
    UINT8 operation;
    UINT8 triggerFlags;
    DWORD registrationResult;
} SOCK_NOTIFY_REG_;

typedef DWORD (WINAPI *pfn_ProcessSocketNotifications)(
    HANDLE iocp, UINT32 regCount, SOCK_NOTIFY_REG_ *regs,
    UINT32 timeoutMs, ULONG compCount, OVERLAPPED_ENTRY *entries, UINT32 *gotCount);

#define SN_IN_         0x01u
#define SN_OUT_        0x02u
#define SN_REMOVE_     0x80u
#define SN_OP_ENABLE_  0x01u
#define SN_OP_REMOVE_  0x04u
#define SN_ONESHOT_    0x01u
#define SN_PERSISTENT_ 0x02u
#define SN_LEVEL_      0x04u
#define SN_EDGE_       0x08u

#define IO_COMPLETION_MODIFY_STATE_ 0x0002u

static int make_tcp_pair(SOCKET *srv_out, SOCKET *cli_out)
{
    SOCKET ls = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = sizeof sa;
    if (bind(ls, (struct sockaddr *)&sa, slen) != 0 ||
        getsockname(ls, (struct sockaddr *)&sa, &slen) != 0 ||
        listen(ls, 4) != 0) {
        closesocket(ls);
        return 0;
    }
    SOCKET cli = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (cli == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(cli, (struct sockaddr *)&sa, slen) != 0) {
        closesocket(cli);
        closesocket(ls);
        return 0;
    }
    SOCKET srv = accept(ls, NULL, NULL);
    closesocket(ls);
    if (srv == INVALID_SOCKET) { closesocket(cli); return 0; }
    *srv_out = srv;
    *cli_out = cli;
    return 1;
}

/* ---- 1. H37-ABI-01: ProcessSocketNotifications IO_COMPLETION_MODIFY_STATE access check ---- */
static void test_psn_access_check(void)
{
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    pfn_ProcessSocketNotifications pPSN = ws2 ? (pfn_ProcessSocketNotifications)(void *)GetProcAddress(ws2, "ProcessSocketNotifications") : NULL;
    CHECK(pPSN != NULL, "ProcessSocketNotifications export missing");
    if (!pPSN) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed");
    if (!iocp) return;

    HANDLE iocp_ro = NULL, iocp_rw = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &iocp_ro,
                          READ_CONTROL, FALSE, 0), "DuplicateHandle READ_CONTROL failed");
    CHECK(DuplicateHandle(GetCurrentProcess(), iocp, GetCurrentProcess(), &iocp_rw,
                          IO_COMPLETION_MODIFY_STATE_, FALSE, 0), "DuplicateHandle MODIFY_STATE failed");

    SOCKET srv = INVALID_SOCKET, cli = INVALID_SOCKET;
    CHECK(make_tcp_pair(&srv, &cli), "make_tcp_pair for PSN");
    if (srv == INVALID_SOCKET) {
        if (iocp_ro) CloseHandle(iocp_ro);
        if (iocp_rw) CloseHandle(iocp_rw);
        CloseHandle(iocp);
        return;
    }

    /* 1a: reg_cnt > 0, comp_cnt == 0 with READ_CONTROL-only IOCP must fail ERROR_ACCESS_DENIED */
    SOCK_NOTIFY_REG_ reg;
    memset(&reg, 0, sizeof reg);
    reg.socket = cli;
    reg.completionKey = (PVOID)(uintptr_t)0x1122;
    reg.eventFilter = SN_IN_ | SN_OUT_;
    reg.operation = SN_OP_ENABLE_;
    reg.triggerFlags = SN_PERSISTENT_ | SN_LEVEL_;
    reg.registrationResult = 0xDEAD1234u;

    DWORD rc = pPSN(iocp_ro, 1, &reg, 0, 0, NULL, NULL);
    CHECK(rc == ERROR_ACCESS_DENIED, "PSN reg-only on READ_CONTROL iocp returned %lu (want %u)",
          (unsigned long)rc, (unsigned)ERROR_ACCESS_DENIED);
    CHECK(reg.registrationResult == 0xDEAD1234u, "PSN mutated registrationResult on access denied: 0x%lx",
          (unsigned long)reg.registrationResult);

    /* 1b: reg_cnt > 0, comp_cnt > 0 with READ_CONTROL-only IOCP must fail ERROR_ACCESS_DENIED without registering */
    OVERLAPPED_ENTRY ent;
    memset(&ent, 0, sizeof ent);
    UINT32 got = 0x7777u;
    rc = pPSN(iocp_ro, 1, &reg, 0, 1, &ent, &got);
    CHECK(rc == ERROR_ACCESS_DENIED, "PSN reg+comp on READ_CONTROL iocp returned %lu (want %u)",
          (unsigned long)rc, (unsigned)ERROR_ACCESS_DENIED);
    CHECK(reg.registrationResult == 0xDEAD1234u, "PSN reg+comp mutated registrationResult: 0x%lx",
          (unsigned long)reg.registrationResult);

    /* 1c: reg_cnt == 0, comp_cnt > 0 with READ_CONTROL-only IOCP must fail ERROR_ACCESS_DENIED */
    rc = pPSN(iocp_ro, 0, NULL, 0, 1, &ent, &got);
    CHECK(rc == ERROR_ACCESS_DENIED, "PSN comp-only on READ_CONTROL iocp returned %lu (want %u)",
          (unsigned long)rc, (unsigned)ERROR_ACCESS_DENIED);

    /* Verify no registration leaked onto the underlying IOCP from 1a/1b */
    got = 99;
    rc = pPSN(iocp, 0, NULL, 0, 1, &ent, &got);
    CHECK(rc == WAIT_TIMEOUT && got == 0, "unexpected queued notification after denied PSN: rc=%lu got=%u",
          (unsigned long)rc, (unsigned)got);

    /* 1d: Handle with IO_COMPLETION_MODIFY_STATE succeeds */
#ifdef _WIN64
    reg.registrationResult = 0xDEAD1234u;
    rc = pPSN(iocp_rw, 1, &reg, 0, 0, NULL, NULL);
    CHECK(rc == 0 && reg.registrationResult == 0, "PSN ENABLE on MODIFY_STATE iocp failed: rc=%lu res=%lu",
          (unsigned long)rc, (unsigned long)reg.registrationResult);
    got = 0;
    rc = pPSN(iocp_rw, 0, NULL, 1000, 1, &ent, &got);
    CHECK(rc == 0 && got == 1 && ent.lpCompletionKey == (ULONG_PTR)0x1122 && (ent.dwNumberOfBytesTransferred & SN_OUT_),
          "PSN dequeue on MODIFY_STATE iocp failed: rc=%lu got=%u key=0x%Ix ev=0x%lx",
          (unsigned long)rc, (unsigned)got, (size_t)ent.lpCompletionKey, (unsigned long)ent.dwNumberOfBytesTransferred);

    /* Exercise notify_on_recv + notify_register + notify_eval_locked errno preservation (H37-ABI-06) */
    const char msg[] = "ping";
    CHECK(send(srv, msg, 4, 0) == 4, "send ping");
    got = 0;
    errno = 42;
    rc = pPSN(iocp_rw, 0, NULL, 1000, 1, &ent, &got);
    CHECK(errno == 42, "PSN dequeue clobbered errno: %d (want 42)", errno);
    CHECK(rc == 0 && got == 1, "PSN dequeue IN failed: rc=%lu got=%u", (unsigned long)rc, (unsigned)got);

    char rbuf[8] = {0};
    errno = 42;
    int rn = recv(cli, rbuf, sizeof rbuf, 0);
    CHECK(rn == 4, "recv ping got %d", rn);
    CHECK(errno == 42, "recv with PSN active clobbered errno: %d (want 42)", errno);

    /* Edge-triggered ENABLE exercises ioctl(FIONREAD) in notify_register (:1401) */
    reg.triggerFlags = SN_PERSISTENT_ | SN_EDGE_;
    reg.registrationResult = 0xDEAD1234u;
    errno = 42;
    rc = pPSN(iocp_rw, 1, &reg, 0, 0, NULL, NULL);
    CHECK(errno == 42, "PSN edge ENABLE clobbered errno: %d (want 42)", errno);
    CHECK(rc == 0 && reg.registrationResult == 0, "PSN edge ENABLE failed: rc=%lu res=%lu",
          (unsigned long)rc, (unsigned long)reg.registrationResult);
#else
    /* Win11 WoW64: ENABLE returns WSAEINVAL in registrationResult; REMOVE queues SN_REMOVE */
    reg.registrationResult = 0xDEAD1234u;
    errno = 42;
    rc = pPSN(iocp_rw, 1, &reg, 0, 0, NULL, NULL);
    CHECK(errno == 42, "PSN x86 ENABLE clobbered errno: %d (want 42)", errno);
    CHECK(rc == 0 && reg.registrationResult == WSAEINVAL, "PSN x86 ENABLE unexpected: rc=%lu res=%lu",
          (unsigned long)rc, (unsigned long)reg.registrationResult);
#endif

    reg.operation = SN_OP_REMOVE_;
    reg.registrationResult = 0xDEAD1234u;
    errno = 42;
    rc = pPSN(iocp_rw, 1, &reg, 0, 0, NULL, NULL);
    CHECK(errno == 42, "PSN REMOVE clobbered errno: %d (want 42)", errno);
    CHECK(rc == 0 && reg.registrationResult == 0, "PSN REMOVE failed: rc=%lu res=%lu",
          (unsigned long)rc, (unsigned long)reg.registrationResult);

    closesocket(cli);
    closesocket(srv);
    CloseHandle(iocp_ro);
    CloseHandle(iocp_rw);
    CloseHandle(iocp);
}

/* ---- 2. H37-ABI-06 + H37-NET-04: ws2_32_ext errno preservation & overlapped submit hygiene ---- */
static void test_ws2_ext_errno_and_ov(void)
{
    SOCKET srv = INVALID_SOCKET, cli = INVALID_SOCKET;
    CHECK(make_tcp_pair(&srv, &cli), "make_tcp_pair for ext");
    if (srv == INVALID_SOCKET) return;

    LPFN_CONNECTEX pConnectEx = NULL;
    LPFN_DISCONNECTEX pDisconnectEx = NULL;
    LPFN_TRANSMITFILE pTransmitFile = NULL;
    GUID g_conn = WSAID_CONNECTEX;
    GUID g_disc = WSAID_DISCONNECTEX;
    GUID g_xmit = WSAID_TRANSMITFILE;
    DWORD br = 0;

    errno = 37;
    CHECK(WSAIoctl(cli, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_conn, sizeof g_conn, &pConnectEx, sizeof pConnectEx, &br, NULL, NULL) == 0, "get ConnectEx");
    CHECK(WSAIoctl(cli, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_disc, sizeof g_disc, &pDisconnectEx, sizeof pDisconnectEx, &br, NULL, NULL) == 0, "get DisconnectEx");
    CHECK(WSAIoctl(cli, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_xmit, sizeof g_xmit, &pTransmitFile, sizeof pTransmitFile, &br, NULL, NULL) == 0, "get TransmitFile");
    CHECK(errno == 37, "WSAIoctl ext lookup clobbered errno: %d", errno);

    /* WSAEventSelect on connected socket with empty recv queue (recv MSG_PEEK EAGAIN) */
    WSAEVENT ev = WSACreateEvent();
    CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent");
    errno = 37;
    CHECK(WSAEventSelect(cli, ev, FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAEventSelect");
    CHECK(errno == 37, "WSAEventSelect clobbered errno: %d (want 37)", errno);
    WSAEventSelect(cli, NULL, 0);
    WSACloseEvent(ev);

    /* SIO_KEEPALIVE_VALS & SIO_IDEAL_SEND_BACKLOG_QUERY preserve errno */
    struct tcp_keepalive ka = { 1, 5000, 1000 };
    errno = 37;
    CHECK(WSAIoctl(cli, SIO_KEEPALIVE_VALS, &ka, sizeof ka, NULL, 0, &br, NULL, NULL) == 0, "SIO_KEEPALIVE_VALS");
    CHECK(errno == 37, "SIO_KEEPALIVE_VALS clobbered errno: %d", errno);

    ULONG isb = 0;
    errno = 37;
    CHECK(WSAIoctl(cli, 0x4004747Bu /* SIO_IDEAL_SEND_BACKLOG_QUERY */, NULL, 0, &isb, sizeof isb, &br, NULL, NULL) == 0, "SIO_IDEAL_SEND_BACKLOG_QUERY");
    CHECK(errno == 37, "SIO_IDEAL_SEND_BACKLOG_QUERY clobbered errno: %d", errno);

    /* Faulted (read-only) OVERLAPPED passed to SIO_IDEAL_SEND_BACKLOG_CHANGE & SIO_ADDRESS_LIST_CHANGE
     * must fail WSAEFAULT cleanly and not corrupt notes queue. */
    OVERLAPPED *ro_ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_ov != NULL, "VirtualAlloc ro_ov");
    if (ro_ov) {
        DWORD oldp = 0;
        VirtualProtect(ro_ov, 4096, PAGE_READONLY, &oldp);
        errno = 37;
        int rc1 = WSAIoctl(cli, 0x2000747Au /* SIO_IDEAL_SEND_BACKLOG_CHANGE */, NULL, 0, NULL, 0, &br, ro_ov, NULL);
        CHECK(rc1 == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "ISBC ro_ov rc=%d err=%d", rc1, WSAGetLastError());
        CHECK(errno == 37, "ISBC ro_ov clobbered errno: %d", errno);

        errno = 37;
        int rc2 = WSAIoctl(cli, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &br, ro_ov, NULL);
        CHECK(rc2 == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "ALC ro_ov rc=%d err=%d", rc2, WSAGetLastError());
        CHECK(errno == 37, "ALC ro_ov clobbered errno: %d", errno);

        VirtualFree(ro_ov, 0, MEM_RELEASE);
    }

    /* Valid overlapped SIO_IDEAL_SEND_BACKLOG_CHANGE + CancelIoEx works cleanly */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    errno = 37;
    int rc = WSAIoctl(cli, 0x2000747Au, NULL, 0, NULL, 0, &br, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "ISBC ov rc=%d err=%d", rc, WSAGetLastError());
    CHECK(errno == 37, "ISBC ov clobbered errno: %d", errno);
    CHECK(CancelIoEx((HANDLE)cli, &ov), "CancelIoEx ISBC");
    DWORD xfer = 0, fl = 0;
    CHECK(!WSAGetOverlappedResult(cli, &ov, &xfer, TRUE, &fl) && WSAGetLastError() == WSA_OPERATION_ABORTED,
          "ISBC cancelled err=%d", WSAGetLastError());

    /* Overlapped TransmitFile (head buffer only) + DisconnectEx preserve errno & complete */
    if (pTransmitFile && pDisconnectEx) {
        TRANSMIT_FILE_BUFFERS tfb;
        char hdr[] = "hello-tf";
        memset(&tfb, 0, sizeof tfb);
        tfb.Head = hdr;
        tfb.HeadLength = 8;
        ResetEvent(ov.hEvent);
        errno = 37;
        BOOL ok = pTransmitFile(cli, NULL, 0, 0, &ov, &tfb, 0);
        CHECK(errno == 37, "TransmitFile clobbered errno: %d", errno);
        CHECK(ok || WSAGetLastError() == WSA_IO_PENDING, "TransmitFile ok=%d err=%d", ok, WSAGetLastError());
        CHECK(WSAGetOverlappedResult(cli, &ov, &xfer, TRUE, &fl) && xfer == 8, "TransmitFile xfer=%lu", (unsigned long)xfer);

        char got_hdr[16] = {0};
        CHECK(recv(srv, got_hdr, 8, 0) == 8 && memcmp(got_hdr, "hello-tf", 8) == 0, "TransmitFile payload mismatch");

        ResetEvent(ov.hEvent);
        errno = 37;
        ok = pDisconnectEx(cli, &ov, 0, 0);
        CHECK(errno == 37, "DisconnectEx clobbered errno: %d", errno);
        CHECK(ok || WSAGetLastError() == WSA_IO_PENDING, "DisconnectEx ok=%d err=%d", ok, WSAGetLastError());
        CHECK(WSAGetOverlappedResult(cli, &ov, &xfer, TRUE, &fl), "DisconnectEx complete");
    }

    CloseHandle(ov.hEvent);
    closesocket(cli);
    closesocket(srv);
}

/* ---- 3. H37-NET-02: RPC async_recv_worker UnwindUndo before tt_rpc_async_recv ---- */

#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)
#ifdef _WIN64
#define P_SZ 8
#else
#define P_SZ 4
#endif

static const GUID kIfH37Async = { 0x37371440, 0xabcd, 0x4ef0, { 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

void *__RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
void __RPC_USER MIDL_user_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static HANDLE g_srv_entered = NULL;
static HANDLE g_srv_release = NULL;
static volatile LONG g_srv_tid = 0;

static LONG __stdcall srv_block_add(handle_t h, LONG a, LONG b, LONG *sum)
{
    (void)h;
    InterlockedExchange(&g_srv_tid, (LONG)GetCurrentThreadId());
    SetEvent(g_srv_entered);
    WaitForSingleObject(g_srv_release, 5000);
    *sum = a + b;
    return a + b + 100;
}

static const unsigned char kTypeFmt[] = { 0x00, 0x00 };
static const unsigned char kSrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned char kCliProcFmt[] = {
    0x00, 0x00, U16(0), U16(5 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x04,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(4 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(5 * P_SZ), 0x08, 0x00,
};
static const unsigned short kOffsets[] = { 0 };
static const SERVER_ROUTINE kRoutines[] = { (SERVER_ROUTINE)srv_block_add };
static RPC_DISPATCH_FUNCTION kDispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kDisp = { 1, kDispFns, 0 };
static RPC_SERVER_INTERFACE kSrvIf;
static RPC_CLIENT_INTERFACE kCliIf;
static MIDL_STUB_DESC kSrvDesc, kCliDesc;
static MIDL_SERVER_INFO kSrvInfo;

static void init_rpc_if(void)
{
    kSrvIf.Length = sizeof kSrvIf;
    kSrvIf.InterfaceId.SyntaxGUID = kIfH37Async;
    kSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kSrvIf.TransferSyntax = kNdr20;
    kSrvIf.DispatchTable = &kDisp;
    kSrvIf.InterpreterInfo = &kSrvInfo;
    kCliIf.Length = sizeof kCliIf;
    kCliIf.InterfaceId = kSrvIf.InterfaceId;
    kCliIf.TransferSyntax = kNdr20;
    kSrvDesc.RpcInterfaceInformation = &kSrvIf;
    kSrvDesc.pfnAllocate = MIDL_user_allocate;
    kSrvDesc.pfnFree = MIDL_user_free;
    kSrvDesc.pFormatTypes = kTypeFmt;
    kSrvDesc.Version = 0x50002;
    kSrvDesc.MIDLVersion = 0x8000253;
    kCliDesc = kSrvDesc;
    kCliDesc.RpcInterfaceInformation = &kCliIf;
    kSrvInfo.pStubDesc = &kSrvDesc;
    kSrvInfo.DispatchTable = kRoutines;
    kSrvInfo.ProcString = kSrvProcFmt;
    kSrvInfo.FmtStringOffset = kOffsets;
}

static void call_async_add(PRPC_ASYNC_STATE as, handle_t h, LONG a, LONG b, LONG *sum)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kCliDesc, kCliProcFmt, as, h, a, b, sum);
#else
    void *frame[5] = { as, h, (void *)(intptr_t)a, (void *)(intptr_t)b, sum };
    NdrAsyncClientCall(&kCliDesc, kCliProcFmt, frame);
#endif
}

static int snapshot_tids(DWORD *out, int cap)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD pid = GetCurrentProcessId();
    THREADENTRY32 te;
    te.dwSize = sizeof te;
    int n = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && n < cap)
                out[n++] = te.th32ThreadID;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return n;
}

static int tid_in(DWORD tid, const DWORD *list, int n)
{
    for (int i = 0; i < n; i++) if (list[i] == tid) return 1;
    return 0;
}

static HANDLE g_cb_hit = NULL;
static void WINAPI exit_in_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    SetEvent(g_cb_hit);
    ExitThread(0);
}

static void test_rpc_async_worker_terminate(void)
{
    init_rpc_if();
    g_srv_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_srv_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_cb_hit = CreateEventA(NULL, FALSE, FALSE, NULL);

    char ep[64];
    snprintf(ep, sizeof ep, "h37_async_ep_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIf(&kSrvIf, NULL, NULL) == RPC_S_OK, "RpcServerRegisterIf");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "RpcServerListen");

    RPC_CSTR sb = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "Compose");
    RPC_BINDING_HANDLE h = NULL;
    CHECK(RpcBindingFromStringBindingA(sb, &h) == RPC_S_OK, "FromStringBinding");
    RpcStringFreeA(&sb);
    if (!h) return;

    /* Snapshot TIDs before the first async RPC call so we can locate the pooled Win32 completion worker */
    DWORD pre_warm[128], post_warm[128];
    int npre = snapshot_tids(pre_warm, 128);
    DWORD warm_srv_tid = 0;

    /* Warm up the server connection/thread pool and the shared async-RPC completion worker */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "Init warmup");
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        InterlockedExchange(&g_srv_tid, 0);
        SetEvent(g_srv_release);
        LONG out_sum = 0;
        call_async_add(&as, h, 2, 3, &out_sum);
        CHECK(WaitForSingleObject(as.u.hEvent, 3000) == WAIT_OBJECT_0, "warmup event");
        warm_srv_tid = (DWORD)InterlockedCompareExchange(&g_srv_tid, 0, 0);
        LONG ret = 0;
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && ret == 105 && out_sum == 5, "warmup complete");
        CloseHandle(as.u.hEvent);
        Sleep(30);
    }

    int npost = snapshot_tids(post_warm, 128);
    DWORD pooled_worker_tid = 0;
    for (int i = 0; i < npost; i++) {
        if (post_warm[i] != warm_srv_tid && post_warm[i] != GetCurrentThreadId() && !tid_in(post_warm[i], pre_warm, npre)) {
            pooled_worker_tid = post_warm[i];
            break;
        }
    }

    /* 3a: TerminateThread kills the pooled Win32 async-RPC completion worker while an async call
     * is in-flight on the shared epoll reactor: RpcAsyncAbortCall + RpcAsyncCompleteCall must
     * complete cleanly (auto-respawning a replacement worker) with zero hang. */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "Init 3a");
        as.NotificationType = RpcNotificationTypeNone;
        ResetEvent(g_srv_entered);
        ResetEvent(g_srv_release);
        InterlockedExchange(&g_srv_tid, 0);

        LONG out_sum = -1;
        call_async_add(&as, h, 10, 20, &out_sum);
        CHECK(WaitForSingleObject(g_srv_entered, 3000) == WAIT_OBJECT_0, "3a server entered");
        DWORD srv_tid = (DWORD)InterlockedCompareExchange(&g_srv_tid, 0, 0);
        Sleep(20);

        DWORD worker_tid = pooled_worker_tid;
        if (worker_tid == 0 || worker_tid == srv_tid) {
            DWORD after[128];
            int na = snapshot_tids(after, 128);
            for (int i = 0; i < na; i++) {
                if (after[i] != srv_tid && after[i] != GetCurrentThreadId() && !tid_in(after[i], pre_warm, npre)) {
                    worker_tid = after[i];
                    break;
                }
            }
        }
        CHECK(worker_tid != 0, "3a failed to locate async-RPC worker tid (npre=%d npost=%d srv=%lu)",
              npre, npost, (unsigned long)srv_tid);
        if (worker_tid != 0) {
            HANDLE wth = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, worker_tid);
            CHECK(wth != NULL, "3a OpenThread(%lu) failed gle=%lu", (unsigned long)worker_tid, (unsigned long)GetLastError());
            if (wth) {
                CHECK(TerminateThread(wth, 1), "3a TerminateThread failed gle=%lu", (unsigned long)GetLastError());
                CHECK(WaitForSingleObject(wth, 3000) == WAIT_OBJECT_0, "3a worker did not exit");
                CloseHandle(wth);
            }
            /* Call is still pending on the epoll reactor; RpcAsyncAbortCall + RpcAsyncCompleteCall must return immediately without hanging */
            RPC_STATUS gst = RpcAsyncGetCallStatus(&as);
            CHECK(gst == RPC_S_ASYNC_CALL_PENDING, "3a RpcAsyncGetCallStatus=%ld (want %ld)",
                  (long)gst, (long)RPC_S_ASYNC_CALL_PENDING);
            CHECK(RpcAsyncAbortCall(&as, RPC_S_CALL_CANCELLED) == RPC_S_OK, "3a RpcAsyncAbortCall");
            LONG ret = 0;
            RPC_STATUS cst = RpcAsyncCompleteCall(&as, &ret);
            CHECK(cst == RPC_S_CALL_CANCELLED, "3a RpcAsyncCompleteCall=%ld (want %ld)",
                  (long)cst, (long)RPC_S_CALL_CANCELLED);
        }
        SetEvent(g_srv_release);
        Sleep(50);
    }

    /* 3b: Callback calls ExitThread -> unwind clears notifying & retires AsyncCall safely */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "Init 3b");
        as.NotificationType = RpcNotificationTypeCallback;
        as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)exit_in_cb;
        ResetEvent(g_cb_hit);
        SetEvent(g_srv_release);
        LONG out_sum = 0;
        call_async_add(&as, h, 30, 12, &out_sum);
        CHECK(WaitForSingleObject(g_cb_hit, 3000) == WAIT_OBJECT_0, "3b callback hit");
        LONG ret = 0;
        RPC_STATUS cst = RpcAsyncCompleteCall(&as, &ret);
        CHECK(cst == RPC_S_OK && ret == 142 && out_sum == 42,
              "3b CompleteCall st=%ld ret=%ld sum=%ld", (long)cst, (long)ret, (long)out_sum);
    }

    /* 3c: Follow-up normal async call succeeds and drains any retired AsyncCall */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "Init 3c");
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        SetEvent(g_srv_release);
        LONG out_sum = 0;
        call_async_add(&as, h, 7, 8, &out_sum);
        CHECK(WaitForSingleObject(as.u.hEvent, 3000) == WAIT_OBJECT_0, "3c event");
        LONG ret = 0;
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && ret == 115 && out_sum == 15, "3c complete");
        CloseHandle(as.u.hEvent);
    }

    RpcBindingFree(&h);
    RpcMgmtStopServerListening(NULL);
    RpcServerUnregisterIf(&kSrvIf, NULL, TRUE);
    CloseHandle(g_srv_entered);
    CloseHandle(g_srv_release);
    CloseHandle(g_cb_hit);
}

/* ---- 4. H38-COM-06: I_RpcTransConnectionReallocPacket & RpcIfIdVectorFree snapshot/TOCTOU safety ---- */
typedef void *(WINAPI *pfn_IRpcAlloc)(unsigned int);
typedef void (WINAPI *pfn_IRpcFree)(void *);
typedef LONG (WINAPI *pfn_IRpcReallocPkt)(void *, void **, unsigned int, unsigned int);
typedef LONG (WINAPI *pfn_RpcIfIdVectorFree)(void **);

static void test_rpc_realloc_and_vec_free(void)
{
    HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
    if (!rpc) rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "rpcrt4.dll loaded");
    if (!rpc) return;

    pfn_IRpcAlloc pAlloc = (pfn_IRpcAlloc)(void *)GetProcAddress(rpc, "I_RpcAllocate");
    pfn_IRpcFree pFree = (pfn_IRpcFree)(void *)GetProcAddress(rpc, "I_RpcFree");
    pfn_IRpcReallocPkt pRealloc = (pfn_IRpcReallocPkt)(void *)GetProcAddress(rpc, "I_RpcTransConnectionReallocPacket");
    pfn_RpcIfIdVectorFree pVecFree = (pfn_RpcIfIdVectorFree)(void *)GetProcAddress(rpc, "RpcIfIdVectorFree");
    CHECK(pAlloc && pFree && pRealloc && pVecFree, "rpcrt4 H38-COM-06 exports missing");
    if (!pAlloc || !pFree || !pRealloc || !pVecFree) return;

    /* 4a: I_RpcTransConnectionReallocPacket NULL -> alloc -> grow -> shrink */
    void *pkt = NULL;
    CHECK(pRealloc(NULL, &pkt, 0, 32) == RPC_S_OK && pkt != NULL, "ReallocPacket NULL->32");
    if (pkt) {
        memcpy(pkt, "0123456789abcdef0123456789ABCDEF", 32);
        CHECK(pRealloc(NULL, &pkt, 32, 64) == RPC_S_OK && pkt != NULL, "ReallocPacket 32->64");
        CHECK(memcmp(pkt, "0123456789abcdef0123456789ABCDEF", 32) == 0, "ReallocPacket grow data");
        CHECK(pRealloc(NULL, &pkt, 64, 16) == RPC_S_OK && pkt != NULL, "ReallocPacket 64->16");
        CHECK(memcmp(pkt, "0123456789abcdef", 16) == 0, "ReallocPacket shrink data");
    }

    /* 4b: Read-only pkt slot fails RPC_S_INVALID_ARG without freeing original packet */
    void **ro_slot = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_slot != NULL, "VirtualAlloc ro_slot");
    if (ro_slot && pkt) {
        *ro_slot = pkt;
        DWORD oldp = 0;
        VirtualProtect(ro_slot, 4096, PAGE_READONLY, &oldp);
        CHECK(pRealloc(NULL, ro_slot, 16, 48) == RPC_S_INVALID_ARG, "ReallocPacket RO slot");
        CHECK(pVecFree(ro_slot) == RPC_S_INVALID_ARG, "RpcIfIdVectorFree RO slot");
        VirtualProtect(ro_slot, 4096, PAGE_READWRITE, &oldp);
        /* Original packet must still be alive & intact */
        CHECK(*ro_slot == pkt && memcmp(pkt, "0123456789abcdef", 16) == 0, "RO failure corrupted/freed pkt");

        /* Unreadable *pkt pointer fails RPC_S_INVALID_ARG without crashing */
        void *bad = (void *)(uintptr_t)0x1000;
        CHECK(pRealloc(NULL, &bad, 32, 64) == RPC_S_INVALID_ARG && bad == (void *)(uintptr_t)0x1000,
              "ReallocPacket bogus *pkt");

        /* Normal RpcIfIdVectorFree on valid buffer & NULL slot */
        CHECK(pVecFree(ro_slot) == RPC_S_OK && *ro_slot == NULL, "RpcIfIdVectorFree valid");
        CHECK(pVecFree(ro_slot) == RPC_S_OK && *ro_slot == NULL, "RpcIfIdVectorFree NULL *vec");
        CHECK(pVecFree(NULL) == RPC_S_INVALID_ARG, "RpcIfIdVectorFree NULL vec");
        VirtualFree(ro_slot, 0, MEM_RELEASE);
    } else if (pkt) {
        pFree(pkt);
    }
}

static volatile LONG g_apc_ran = 0;
static void CALLBACK set_errno_apc(ULONG_PTR p)
{
    errno = (int)p;
    InterlockedExchange(&g_apc_ran, 1);
}
static DWORD WINAPI delayed_send_thread(void *p)
{
    SOCKET s = (SOCKET)(uintptr_t)p;
    Sleep(40);
    send(s, "Z", 1, 0);
    return 0;
}
static void test_wsarecvex_apc_errno(void)
{
    HMODULE msw = LoadLibraryA("mswsock.dll");
    typedef int (WINAPI *pfn_WSARecvEx)(SOCKET, char *, int, int *);
    pfn_WSARecvEx pRecvEx = msw ? (pfn_WSARecvEx)(void *)GetProcAddress(msw, "WSARecvEx") : NULL;
    CHECK(pRecvEx != NULL, "WSARecvEx export missing");
    if (!pRecvEx) return;
    SOCKET srv = INVALID_SOCKET, cli = INVALID_SOCKET;
    CHECK(make_tcp_pair(&srv, &cli), "make_tcp_pair for WSARecvEx APC");
    if (srv == INVALID_SOCKET) return;
    InterlockedExchange(&g_apc_ran, 0);
    CHECK(QueueUserAPC(set_errno_apc, GetCurrentThread(), 99) != 0, "QueueUserAPC");
    HANDLE th = CreateThread(NULL, 0, delayed_send_thread, (void *)(uintptr_t)srv, 0, NULL);
    char ch = 0;
    int fl = 0;
    errno = 37;
    int n = pRecvEx(cli, &ch, 1, &fl);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    CHECK(n == 1 && ch == 'Z', "WSARecvEx got n=%d ch=%c", n, ch);
    CHECK(InterlockedCompareExchange(&g_apc_ran, 0, 0) == 1, "WSARecvEx APC did not run");
    CHECK(errno == 99, "WSARecvEx clobbered APC errno: got %d (want 99)", errno);
    closesocket(cli);
    closesocket(srv);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    test_psn_access_check();
    test_ws2_ext_errno_and_ov();
    test_wsarecvex_apc_errno();
    test_rpc_async_worker_terminate();
    test_rpc_realloc_and_vec_free();
    WSACleanup();
    if (g_fail) {
        printf("TEST_H37_P1_WS2EXT_RPC_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H37_P1_WS2EXT_RPC_1440 OK\n");
    return 0;
}
