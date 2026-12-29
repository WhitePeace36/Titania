/* Regression test for Bug Hunt 46 P1 IOCP spin backoff & delivery-time APC guards:
 *  - H46-SPN-02 (src/iocp.cpp): port_remove_wait adaptive miss decay (gradual decay on hit,
 *    n>>1 / n>>2 / 15-of-16 skip with n>>2 probe) — verify GQCS timeouts, ping-pong
 *    completions, and alertable GQCSEx wakeup.
 *  - H46-SIB-14 (src/iocp.cpp): ex_apc_thunk delivery-time tt_code_callable guard when
 *    ReadFileEx completion stub page is VirtualFree'd, PAGE_NOACCESS, or PAGE_READWRITE
 *    before alertable wait (overlapped named pipe + overlapped regular file).
 *  - H46-APC-01 (src/ws2_32.cpp): tt_ws2::apc_tramp delivery-time tt_code_callable guard
 *    for WSARecv, WSASend, and socket ReadFileEx (c.file_ex branch).
 *  - H46-APC-03 (src/registry.cpp): key_apc delivery-time tt_code_callable guard on
 *    NtNotifyChangeKey while still running complete_watch (IOSB + event signaled).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu wsa=%d)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError(), WSAGetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_PENDING
#define STATUS_PENDING 0x00000103UL
#endif
#ifndef STATUS_NOTIFY_ENUM_DIR
#define STATUS_NOTIFY_ENUM_DIR 0x0000010CL
#endif

typedef struct {
    union {
        LONG Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef LONG (WINAPI *pfn_NtNotifyChangeKey)(
    HANDLE KeyHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
    IO_STATUS_BLOCK_T *IoStatusBlock, ULONG CompletionFilter,
    BOOLEAN WatchTree, PVOID Buffer, ULONG BufferSize, BOOLEAN Asynchronous);

static void *alloc_apc_stub(int n_stdcall_args)
{
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) return NULL;
#if defined(__x86_64__) || defined(_M_X64)
    (void)n_stdcall_args;
    p[0] = 0xC3; /* ret */
#else
    p[0] = 0xC2; /* ret imm16 */
    p[1] = (unsigned char)(n_stdcall_args * 4);
    p[2] = 0x00;
#endif
    FlushInstructionCache(GetCurrentProcess(), p, 16);
    return p;
}

static void wait_ov_done(const volatile OVERLAPPED *ov)
{
    for (int i = 0; i < 2000 && (DWORD)ov->Internal == STATUS_PENDING; i++)
        Sleep(1);
    Sleep(5); /* allow tt_apc_let_go to finish queueing after tt_ov_store */
}

/* ---------------- 1. H46-SPN-02: IOCP GQCS / GQCSEx ---------------- */

struct iocp_poster_args {
    HANDLE port;
    HANDLE go;
    int rounds;
};

static DWORD WINAPI iocp_poster_thread(LPVOID param)
{
    struct iocp_poster_args *a = (struct iocp_poster_args *)param;
    WaitForSingleObject(a->go, 5000);
    for (int i = 0; i < a->rounds; i++) {
        if ((i & 7) == 3) Sleep(1);
        PostQueuedCompletionStatus(a->port, (DWORD)(100 + i), (ULONG_PTR)(0xA000u + (unsigned)i),
                                   (LPOVERLAPPED)(ULONG_PTR)(0x1000u + (unsigned)i * 16u));
    }
    return 0;
}

static volatile LONG g_user_apc_hits = 0;
static void CALLBACK user_apc_cb(ULONG_PTR p)
{
    if (p == 0x4602u) InterlockedIncrement(&g_user_apc_hits);
}

static void test_iocp_gqcs_spin_backoff(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "CreateIoCompletionPort");
    if (!port) return;

    /* 20 short timeouts drive spin_misses past 3 -> 15/16 skip + n>>2 probe */
    for (int i = 0; i < 20; i++) {
        DWORD bytes = 0xdeadbeef;
        ULONG_PTR key = 0xdeadbeef;
        LPOVERLAPPED ov = (LPOVERLAPPED)(ULONG_PTR)0xdeadbeef;
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 1);
        CHECK(!ok && GetLastError() == WAIT_TIMEOUT && ov == NULL,
              "GQCS timeout[%d] ok=%d ov=%p", i, ok, (void *)ov);
    }

    /* Ping-pong completions after spin backoff (gradual decay on hits) */
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct iocp_poster_args args = { port, go, 32 };
    HANDLE th = CreateThread(NULL, 0, iocp_poster_thread, &args, 0, NULL);
    CHECK(go != NULL && th != NULL, "poster setup");
    if (go && th) {
        SetEvent(go);
        for (int i = 0; i < args.rounds; i++) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ov = NULL;
            BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 2000);
            CHECK(ok && bytes == (DWORD)(100 + i) &&
                  key == (ULONG_PTR)(0xA000u + (unsigned)i) &&
                  ov == (LPOVERLAPPED)(ULONG_PTR)(0x1000u + (unsigned)i * 16u),
                  "GQCS round %d ok=%d bytes=%lu key=%lx ov=%p",
                  i, ok, (unsigned long)bytes, (unsigned long)key, (void *)ov);
        }
        WaitForSingleObject(th, 5000);
    }
    if (th) CloseHandle(th);
    if (go) CloseHandle(go);

    /* Alertable GQCSEx wakes with WAIT_IO_COMPLETION on APC */
    g_user_apc_hits = 0;
    CHECK(QueueUserAPC(user_apc_cb, GetCurrentThread(), 0x4602u) != 0, "QueueUserAPC");
    OVERLAPPED_ENTRY entries[4];
    ULONG removed = 99;
    SetLastError(0);
    BOOL ex_ok = GetQueuedCompletionStatusEx(port, entries, 4, &removed, 200, TRUE);
    CHECK(!ex_ok && GetLastError() == WAIT_IO_COMPLETION && g_user_apc_hits == 1,
          "GQCSEx alertable ok=%d hits=%ld", ex_ok, (long)g_user_apc_hits);

    /* Batch dequeue 4 packets */
    for (int i = 0; i < 4; i++)
        CHECK(PostQueuedCompletionStatus(port, (DWORD)(i + 1), (ULONG_PTR)(0xB0u + (unsigned)i), NULL), "post batch %d", i);
    removed = 0;
    ex_ok = GetQueuedCompletionStatusEx(port, entries, 4, &removed, 1000, FALSE);
    CHECK(ex_ok && removed == 4, "GQCSEx batch ok=%d removed=%lu", ex_ok, (unsigned long)removed);

    CloseHandle(port);
}

/* ---------------- 2. H46-SIB-14: ReadFileEx / iocp.cpp ex_apc_thunk ---------------- */

static volatile LONG g_file_apc_calls = 0;
static volatile DWORD g_file_apc_err = 0xdeadbeef;
static volatile DWORD g_file_apc_bytes = 0xdeadbeef;

static VOID WINAPI valid_file_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    InterlockedIncrement(&g_file_apc_calls);
    g_file_apc_err = err;
    g_file_apc_bytes = bytes;
}

static void test_readfileex_iocp_apc_guard(void)
{
    /* (A) Overlapped named pipe -> pending ReadFileEx through tt_async_io -> iocp.cpp ex_apc_thunk */
    WCHAR pname[128];
    char tmp[128];
    snprintf(tmp, sizeof tmp, "\\\\.\\pipe\\titania_h46_spn_apc_%lu", (unsigned long)GetCurrentProcessId());
    MultiByteToWideChar(CP_ACP, 0, tmp, -1, pname, 128);

    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov;
    memset(&cov, 0, sizeof cov);
    cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL cok = ConnectNamedPipe(srv, &cov);
    CHECK(cok || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe");

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                             FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
    if (cli != INVALID_HANDLE_VALUE) {
        if (!cok && GetLastError() != ERROR_PIPE_CONNECTED)
            WaitForSingleObject(cov.hEvent, 2000);

        /* Positive control */
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        char rbuf[16] = { 0 };
        g_file_apc_calls = 0;
        CHECK(ReadFileEx(srv, rbuf, 8, &ov, valid_file_apc), "pipe ReadFileEx valid");
        OVERLAPPED wov;
        memset(&wov, 0, sizeof wov);
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wr = 0;
        BOOL wok = WriteFile(cli, "12345678", 8, &wr, &wov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(cli, &wov, &wr, TRUE);
        wait_ov_done(&ov);
        DWORD sl = SleepEx(50, TRUE);
        CHECK(sl == WAIT_IO_COMPLETION && g_file_apc_calls == 1 && g_file_apc_err == 0 &&
              g_file_apc_bytes == 8 && memcmp(rbuf, "12345678", 8) == 0,
              "pipe ReadFileEx valid APC sl=%lu calls=%ld err=%lu bytes=%lu",
              (unsigned long)sl, (long)g_file_apc_calls, (unsigned long)g_file_apc_err, (unsigned long)g_file_apc_bytes);

        /* Negative cases: 0 = VirtualFree, 1 = PAGE_NOACCESS, 2 = PAGE_READWRITE */
        for (int mode = 0; mode < 3; mode++) {
            void *stub = alloc_apc_stub(3);
            CHECK(stub != NULL, "alloc_apc_stub pipe mode=%d", mode);
            if (!stub) continue;
            memset(&ov, 0, sizeof ov);
            memset(rbuf, 0, sizeof rbuf);
            CHECK(ReadFileEx(srv, rbuf, 8, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub),
                  "pipe ReadFileEx stub mode=%d", mode);
            ResetEvent(wov.hEvent);
            wok = WriteFile(cli, "ABCDEFGH", 8, &wr, &wov);
            if (!wok && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(cli, &wov, &wr, TRUE);
            wait_ov_done(&ov);

            DWORD oldp = 0;
            if (mode == 0) {
                CHECK(VirtualFree(stub, 0, MEM_RELEASE), "VirtualFree pipe stub");
            } else if (mode == 1) {
                CHECK(VirtualProtect(stub, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS pipe stub");
            } else {
                CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW pipe stub");
            }
            /* Must NOT crash when delivering APC with unmapped/non-exec callback */
            DWORD r = SleepEx(50, TRUE);
            CHECK(r == WAIT_IO_COMPLETION, "pipe ReadFileEx guarded mode=%d SleepEx=%lu", mode, (unsigned long)r);
            if (mode != 0) VirtualFree(stub, 0, MEM_RELEASE);
        }

        CloseHandle(wov.hEvent);
        CloseHandle(cli);
    }
    CloseHandle(cov.hEvent);
    CloseHandle(srv);

    /* (B) Overlapped regular file -> ReadFileEx (io_uring -> tt_complete_io_apc -> iocp.cpp ex_apc_thunk) */
    WCHAR dir[MAX_PATH], fpath[MAX_PATH];
    if (GetTempPathW(MAX_PATH, dir) && GetTempFileNameW(dir, L"h46", 0, fpath)) {
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS,
                                FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW overlapped temp");
        if (hf != INVALID_HANDLE_VALUE) {
            OVERLAPPED wov;
            memset(&wov, 0, sizeof wov);
            wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD wr = 0;
            if (!WriteFile(hf, "0123456789abcdef", 16, &wr, &wov) && GetLastError() == ERROR_IO_PENDING)
                GetOverlappedResult(hf, &wov, &wr, TRUE);
            CloseHandle(wov.hEvent);

            void *stub = alloc_apc_stub(3);
            CHECK(stub != NULL, "alloc_apc_stub file");
            if (stub) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof ov);
                char fbuf[16] = { 0 };
                CHECK(ReadFileEx(hf, fbuf, 16, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub), "file ReadFileEx stub");
                wait_ov_done(&ov);
                CHECK(VirtualFree(stub, 0, MEM_RELEASE), "VirtualFree file stub");
                DWORD r = SleepEx(50, TRUE);
                CHECK(r == WAIT_IO_COMPLETION, "file ReadFileEx guarded SleepEx=%lu", (unsigned long)r);
            }
            CloseHandle(hf);
        }
    }
}

/* ---------------- 3. H46-APC-01: Winsock tt_ws2::apc_tramp ---------------- */

static volatile LONG g_wsa_apc_calls = 0;
static volatile DWORD g_wsa_apc_err = 0xdeadbeef;
static volatile DWORD g_wsa_apc_bytes = 0xdeadbeef;

static void CALLBACK valid_wsa_apc(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)ov; (void)flags;
    InterlockedIncrement(&g_wsa_apc_calls);
    g_wsa_apc_err = err;
    g_wsa_apc_bytes = bytes;
}

static void test_winsock_apc_guard(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET lst = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET cli = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(lst != INVALID_SOCKET && cli != INVALID_SOCKET, "WSASocketW");
    if (lst == INVALID_SOCKET || cli == INVALID_SOCKET) {
        if (lst != INVALID_SOCKET) closesocket(lst);
        if (cli != INVALID_SOCKET) closesocket(cli);
        WSACleanup();
        return;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int salen = (int)sizeof sa;
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &salen) == 0, "getsockname");
    CHECK(listen(lst, 1) == 0, "listen");
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect");
    SOCKET srv = accept(lst, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "accept");

    if (srv != INVALID_SOCKET) {
        /* Positive control: WSARecv completion routine */
        char buf[16] = { 0 };
        WSABUF wb = { 4, buf };
        DWORD got = 0, flags = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        g_wsa_apc_calls = 0;
        CHECK(send(srv, "ping", 4, 0) == 4, "send ping");
        int rc = WSARecv(cli, &wb, 1, &got, &flags, &ov, valid_wsa_apc);
        CHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSARecv valid rc=%d", rc);
        wait_ov_done(&ov);
        DWORD sl = SleepEx(50, TRUE);
        CHECK(sl == WAIT_IO_COMPLETION && g_wsa_apc_calls == 1 && g_wsa_apc_err == 0 &&
              g_wsa_apc_bytes == 4 && memcmp(buf, "ping", 4) == 0,
              "WSARecv valid APC sl=%lu calls=%ld err=%lu bytes=%lu",
              (unsigned long)sl, (long)g_wsa_apc_calls, (unsigned long)g_wsa_apc_err, (unsigned long)g_wsa_apc_bytes);

        /* Case 1: Pending WSARecv + VirtualFree(stub) before alertable wait */
        void *stub1 = alloc_apc_stub(4);
        CHECK(stub1 != NULL, "alloc_apc_stub wsarecv");
        if (stub1) {
            memset(&ov, 0, sizeof ov);
            memset(buf, 0, sizeof buf);
            flags = 0; got = 0;
            rc = WSARecv(cli, &wb, 1, &got, &flags, &ov, (LPWSAOVERLAPPED_COMPLETION_ROUTINE)stub1);
            CHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSARecv pending rc=%d", rc);
            CHECK(send(srv, "abcd", 4, 0) == 4, "send abcd");
            wait_ov_done(&ov);
            CHECK(VirtualFree(stub1, 0, MEM_RELEASE), "VirtualFree wsarecv stub");
            DWORD r = SleepEx(50, TRUE);
            CHECK(r == WAIT_IO_COMPLETION, "WSARecv guarded VirtualFree SleepEx=%lu", (unsigned long)r);
        }

        /* Case 2: Immediate WSASend + PAGE_NOACCESS before alertable wait */
        void *stub2 = alloc_apc_stub(4);
        CHECK(stub2 != NULL, "alloc_apc_stub wsasend");
        if (stub2) {
            char sbuf[4] = { 'w', 's', 'a', '!' };
            WSABUF swb = { 4, sbuf };
            DWORD sent = 0, oldp = 0;
            memset(&ov, 0, sizeof ov);
            rc = WSASend(cli, &swb, 1, &sent, 0, &ov, (LPWSAOVERLAPPED_COMPLETION_ROUTINE)stub2);
            CHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSASend rc=%d", rc);
            wait_ov_done(&ov);
            CHECK(VirtualProtect(stub2, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS wsasend stub");
            DWORD r = SleepEx(50, TRUE);
            CHECK(r == WAIT_IO_COMPLETION, "WSASend guarded PAGE_NOACCESS SleepEx=%lu", (unsigned long)r);
            VirtualFree(stub2, 0, MEM_RELEASE);
            char drain[8];
            CHECK(recv(srv, drain, 4, 0) == 4, "drain wsasend");
        }

        /* Case 3: Socket ReadFileEx (c.file_ex == true branch of tt_ws2::apc_tramp) + PAGE_READWRITE */
        void *stub3 = alloc_apc_stub(3);
        CHECK(stub3 != NULL, "alloc_apc_stub sock ReadFileEx");
        if (stub3) {
            DWORD oldp = 0;
            memset(&ov, 0, sizeof ov);
            memset(buf, 0, sizeof buf);
            CHECK(send(srv, "xyzw", 4, 0) == 4, "send xyzw");
            CHECK(ReadFileEx((HANDLE)cli, buf, 4, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)stub3), "sock ReadFileEx");
            wait_ov_done(&ov);
            CHECK(VirtualProtect(stub3, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW sock ReadFileEx stub");
            DWORD r = SleepEx(50, TRUE);
            CHECK(r == WAIT_IO_COMPLETION, "sock ReadFileEx guarded PAGE_READWRITE SleepEx=%lu", (unsigned long)r);
            VirtualFree(stub3, 0, MEM_RELEASE);
        }

        closesocket(srv);
    }

    closesocket(cli);
    closesocket(lst);
    WSACleanup();
}

/* ---------------- 4. H46-APC-03: NtNotifyChangeKey / registry.cpp key_apc ---------------- */

static volatile LONG g_reg_apc_calls = 0;
static void * volatile g_reg_apc_ctx = NULL;

static void WINAPI valid_reg_apc(void *ctx, IO_STATUS_BLOCK_T *io, ULONG reserved)
{
    (void)io; (void)reserved;
    g_reg_apc_ctx = ctx;
    InterlockedIncrement(&g_reg_apc_calls);
}

static void test_reg_notify_apc_guard(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtNotifyChangeKey pNtNotify = (pfn_NtNotifyChangeKey)(void *)GetProcAddress(nt, "NtNotifyChangeKey");
    CHECK(pNtNotify != NULL, "NtNotifyChangeKey export");
    if (!pNtNotify) return;

    char subkey[128];
    snprintf(subkey, sizeof subkey, "Software\\TitaniaTest_H46_APC_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG err = RegCreateKeyExA(HKEY_CURRENT_USER, subkey, 0, NULL, REG_OPTION_VOLATILE,
                               KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(err == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExA err=%ld", err);
    if (err != ERROR_SUCCESS || !hk) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW reg");
    if (ev) {
        /* Positive control */
        IO_STATUS_BLOCK_T iosb;
        memset(&iosb, 0, sizeof iosb);
        iosb.Status = (LONG)STATUS_PENDING;
        g_reg_apc_calls = 0;
        g_reg_apc_ctx = NULL;
        ResetEvent(ev);

        LONG st = pNtNotify(hk, ev, (PVOID)(void *)valid_reg_apc, (PVOID)(ULONG_PTR)0x55AAu,
                            &iosb, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE);
        CHECK(st == (LONG)STATUS_PENDING, "NtNotifyChangeKey valid st=%#lx", (unsigned long)st);
        DWORD val = 1;
        CHECK(RegSetValueExA(hk, "v", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == ERROR_SUCCESS, "RegSetValueExA 1");
        DWORD sl = SleepEx(50, TRUE);
        CHECK(sl == WAIT_IO_COMPLETION && g_reg_apc_calls == 1 &&
              g_reg_apc_ctx == (void *)(ULONG_PTR)0x55AAu &&
              iosb.Status == STATUS_NOTIFY_ENUM_DIR &&
              WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
              "NtNotifyChangeKey valid APC sl=%lu calls=%ld st=%#lx ev=%lu",
              (unsigned long)sl, (long)g_reg_apc_calls, (unsigned long)iosb.Status,
              (unsigned long)WaitForSingleObject(ev, 0));

        /* Negative cases: 0 = VirtualFree, 1 = PAGE_NOACCESS, 2 = PAGE_READWRITE */
        for (int mode = 0; mode < 3; mode++) {
            void *stub = alloc_apc_stub(3);
            CHECK(stub != NULL, "alloc_apc_stub reg mode=%d", mode);
            if (!stub) continue;

            memset(&iosb, 0, sizeof iosb);
            iosb.Status = (LONG)STATUS_PENDING;
            ResetEvent(ev);
            st = pNtNotify(hk, ev, stub, (PVOID)(ULONG_PTR)(0x7000u + (unsigned)mode),
                           &iosb, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE);
            CHECK(st == (LONG)STATUS_PENDING, "NtNotifyChangeKey stub mode=%d st=%#lx", mode, (unsigned long)st);

            val = (DWORD)(10 + mode);
            CHECK(RegSetValueExA(hk, "v", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == ERROR_SUCCESS,
                  "RegSetValueExA mode=%d", mode);

            DWORD oldp = 0;
            if (mode == 0) {
                CHECK(VirtualFree(stub, 0, MEM_RELEASE), "VirtualFree reg stub");
            } else if (mode == 1) {
                CHECK(VirtualProtect(stub, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS reg stub");
            } else {
                CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp), "VirtualProtect RW reg stub");
            }

            /* Delivery must NOT crash, AND complete_watch must still write iosb + signal ev */
            DWORD r = SleepEx(50, TRUE);
            CHECK(r == WAIT_IO_COMPLETION && iosb.Status == STATUS_NOTIFY_ENUM_DIR &&
                  WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                  "NtNotifyChangeKey guarded mode=%d SleepEx=%lu iosb=%#lx ev=%lu",
                  mode, (unsigned long)r, (unsigned long)iosb.Status,
                  (unsigned long)WaitForSingleObject(ev, 0));
            if (mode != 0) VirtualFree(stub, 0, MEM_RELEASE);
        }

        CloseHandle(ev);
    }

    RegCloseKey(hk);
    RegDeleteKeyA(HKEY_CURRENT_USER, subkey);
}

int main(void)
{
    test_iocp_gqcs_spin_backoff();
    test_readfileex_iocp_apc_guard();
    test_winsock_apc_guard();
    test_reg_notify_apc_guard();

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P1_IOCP_SPN_APC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_IOCP_SPN_APC_1440 OK\n");
    return 0;
}
