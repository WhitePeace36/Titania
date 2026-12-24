/*
 * Wave 1349: Regression hunt fixes & File/Pipe/Net/DShow sibling regression test
 * Covers:
 *  1. pipe.cpp [P0 REG1-2]:
 *     (a) Sync ReadFile on in-process pipe_conn drains dq.writes (both pre-queued and late oversized writes)
 *     (b) ReadFileEx / WriteFileEx APC paths participate in pipe_conn dq.reads/dq.writes cleanly
 *         (including opaque ov.hEvent preservation and message-mode ERROR_MORE_DATA APC)
 *     (c) Sync message-mode WriteFile preserves strict FIFO with queued async dq.writes & never deadlocks
 *  2. pipe.cpp [SIB-IPC2 + SIB3-C4]:
 *     - Inherited connected server pipe handle supports ConnectNamedPipe (ERROR_PIPE_CONNECTED) and
 *       DisconnectNamedPipe -> ConnectNamedPipe to accept a new client
 *     - MAXIMUM_ALLOWED on PIPE_ACCESS_INBOUND / PIPE_ACCESS_OUTBOUND grants only supported direction
 *  3. ws2_32_sock.cpp [P1 REG3-1] & ws2_32.cpp [SIB3-A9]:
 *     - Cross-process TCP bind()/listen() exclusivity for default and SO_EXCLUSIVEADDRUSE sockets
 *     - op_clear_busy ordering: WaitForSingleObject(sock, 0) == WAIT_OBJECT_0 right after IOCP completion
 *  4. urlmon.cpp [P1 REG3-2]:
 *     - ProcessUrlAction & GetZoneActionPolicyEx Win11 defaults across standard URLACTION_* & URLZONEREG_HKLM
 *  5. dshow_render.cpp [HIGH REG4-1]:
 *     - VMR-9 Renderless direct upload for NV12, YV12, YUY2, RGB24, RGB565 + NV12->X8R8G8B8 override
 *  6. file.cpp [SIB3-C2 + SIB3-A6 + SIB-IO5 + SIB3-A7]:
 *     - MAXIMUM_ALLOWED opens writable file R/W and read-only file R/O (not ACCESS_DENIED)
 *     - FILE_APPEND_DATA + FILE_FLAG_NO_BUFFERING + ReadFileEx/WriteFileEx
 *     - NUL EOF with OVERLAPPED does not report STATUS_PIPE_BROKEN
 *     - fd <= 2 (stdout redirected to pipe) honors CancelSynchronousIo
 *  7. httpapi.cpp [SIB3-A4] & ntdll_sysinfo.cpp [SIB3-B8]:
 *     - CancelSynchronousIo cancels blocking HttpReceiveHttpRequest
 *     - SetThreadSelectedCpuSets / GetThreadSelectedCpuSets keyed by thread serial
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <urlmon.h>
#include <dshow.h>
#include <d3d9.h>
#include <vmr9.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef SO_EXCLUSIVEADDRUSE
#define SO_EXCLUSIVEADDRUSE ((int)(~SO_REUSEADDR))
#endif

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d] %s:%d: " fmt "\n", g_fails, __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ================================================================== Child helpers */

static int run_child_pipe(const char *hex_h, const char *pipe_name)
{
    HANDLE h = (HANDLE)(uintptr_t)_strtoui64(hex_h, NULL, 16);
    if (!h || h == INVALID_HANDLE_VALUE) return 2;

    /* Connected server pipe: ConnectNamedPipe must return FALSE / ERROR_PIPE_CONNECTED (not ERROR_INVALID_FUNCTION) */
    SetLastError(0);
    BOOL c1 = ConnectNamedPipe(h, NULL);
    DWORD e1 = GetLastError();
    if (c1 || e1 != ERROR_PIPE_CONNECTED) {
        fprintf(stderr, "child-pipe: ConnectNamedPipe(connected) c1=%d err=%lu\n", c1, (unsigned long)e1);
        return 3;
    }

    char buf[64] = { 0 };
    DWORD rd = 0, wr = 0;
    if (!ReadFile(h, buf, sizeof(buf) - 1, &rd, NULL) || rd != 5 || memcmp(buf, "PING1", 5) != 0) {
        fprintf(stderr, "child-pipe: ReadFile1 failed rd=%lu err=%lu\n", (unsigned long)rd, (unsigned long)GetLastError());
        return 4;
    }
    if (!WriteFile(h, "PONG1", 5, &wr, NULL) || wr != 5) {
        fprintf(stderr, "child-pipe: WriteFile1 failed\n");
        return 5;
    }
    FlushFileBuffers(h);
    if (!DisconnectNamedPipe(h)) {
        fprintf(stderr, "child-pipe: DisconnectNamedPipe failed err=%lu\n", (unsigned long)GetLastError());
        return 6;
    }

    /* Re-listen and accept a second client on the inherited server handle */
    BOOL c2 = ConnectNamedPipe(h, NULL);
    if (!c2 && GetLastError() != ERROR_PIPE_CONNECTED) {
        fprintf(stderr, "child-pipe: ConnectNamedPipe2 failed err=%lu (pipe=%s)\n", (unsigned long)GetLastError(), pipe_name);
        return 7;
    }
    memset(buf, 0, sizeof(buf));
    rd = 0;
    if (!ReadFile(h, buf, sizeof(buf) - 1, &rd, NULL) || rd != 5 || memcmp(buf, "PING2", 5) != 0) {
        fprintf(stderr, "child-pipe: ReadFile2 failed rd=%lu err=%lu\n", (unsigned long)rd, (unsigned long)GetLastError());
        return 8;
    }
    if (!WriteFile(h, "PONG2", 5, &wr, NULL) || wr != 5) return 9;
    FlushFileBuffers(h);
    DisconnectNamedPipe(h);
    CloseHandle(h);
    return 0;
}

static int run_child_tcp(int port)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 2;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)port);

    /* 1. Default socket must fail with WSAEADDRINUSE */
    SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (bind(s1, (struct sockaddr *)&a, sizeof(a)) != SOCKET_ERROR) {
        fprintf(stderr, "child-tcp: default bind unexpectedly succeeded on port %d\n", port);
        closesocket(s1);
        return 3;
    }
    int e1 = WSAGetLastError();
    closesocket(s1);
    if (e1 != WSAEADDRINUSE) {
        fprintf(stderr, "child-tcp: default bind err=%d (want WSAEADDRINUSE)\n", e1);
        return 4;
    }

    /* 2. SO_REUSEADDR socket must fail with WSAEACCES */
    SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    if (bind(s2, (struct sockaddr *)&a, sizeof(a)) != SOCKET_ERROR) {
        fprintf(stderr, "child-tcp: SO_REUSEADDR bind unexpectedly succeeded on port %d\n", port);
        closesocket(s2);
        return 5;
    }
    int e2 = WSAGetLastError();
    closesocket(s2);
    if (e2 != WSAEACCES) {
        fprintf(stderr, "child-tcp: SO_REUSEADDR bind err=%d (want WSAEACCES)\n", e2);
        return 6;
    }

    /* 3. SO_EXCLUSIVEADDRUSE socket must fail with WSAEADDRINUSE */
    SOCKET s3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    setsockopt(s3, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
    if (bind(s3, (struct sockaddr *)&a, sizeof(a)) != SOCKET_ERROR) {
        fprintf(stderr, "child-tcp: SO_EXCLUSIVEADDRUSE bind unexpectedly succeeded on port %d\n", port);
        closesocket(s3);
        return 7;
    }
    int e3 = WSAGetLastError();
    closesocket(s3);
    if (e3 != WSAEADDRINUSE) {
        fprintf(stderr, "child-tcp: SO_EXCLUSIVEADDRUSE bind err=%d (want WSAEADDRINUSE)\n", e3);
        return 8;
    }

    WSACleanup();
    return 0;
}

typedef struct {
    HANDLE hOut;
    volatile LONG entered;
    DWORD err;
    BOOL ok;
} StdoutWriterCtx;

static DWORD WINAPI stdout_writer_thread(void *arg)
{
    StdoutWriterCtx *ctx = (StdoutWriterCtx *)arg;
    static char big[256 * 1024];
    memset(big, 'Z', sizeof(big));
    DWORD wr = 0;
    InterlockedExchange(&ctx->entered, 1);
    /* Write in chunks until the kernel pipe fills and blocks inside SyncIo */
    for (;;) {
        wr = 0;
        ctx->ok = WriteFile(ctx->hOut, big, sizeof(big), &wr, NULL);
        if (!ctx->ok) {
            ctx->err = GetLastError();
            return 0;
        }
    }
}

static int run_child_stdout_cancel(void)
{
    StdoutWriterCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE th = CreateThread(NULL, 0, stdout_writer_thread, &ctx, 0, NULL);
    if (!th) return 2;
    while (!InterlockedCompareExchange(&ctx.entered, 0, 0)) Sleep(5);
    Sleep(80); /* let writer fill the anonymous pipe buffer and block */
    BOOL cancelled = CancelSynchronousIo(th);
    DWORD wr = WaitForSingleObject(th, 3000);
    CloseHandle(th);
    if (!cancelled || wr != WAIT_OBJECT_0 || ctx.ok || ctx.err != ERROR_OPERATION_ABORTED) {
        fprintf(stderr, "child-stdout-cancel: cancelled=%d wr=%lu ok=%d err=%lu\n",
                cancelled, (unsigned long)wr, ctx.ok, (unsigned long)ctx.err);
        return 3;
    }
    return 0;
}

/* ================================================================== 1. Pipe [P0 REG1-2] */

typedef struct {
    HANDLE hPipe;
    char *buf;
    DWORD len;
    DWORD got;
    BOOL ok;
    DWORD err;
} SyncReadCtx;

static DWORD WINAPI sync_read_thread(void *arg)
{
    SyncReadCtx *c = (SyncReadCtx *)arg;
    c->got = 0;
    while (c->got < c->len) {
        DWORD n = 0;
        c->ok = ReadFile(c->hPipe, c->buf + c->got, c->len - c->got, &n, NULL);
        if (!c->ok) {
            c->err = GetLastError();
            return 0;
        }
        c->got += n;
    }
    return 0;
}

typedef struct {
    HANDLE hPipe;
    const char *buf;
    DWORD len;
    DWORD wrote;
    BOOL ok;
    DWORD err;
} SyncWriteCtx;

static DWORD WINAPI sync_write_thread(void *arg)
{
    SyncWriteCtx *c = (SyncWriteCtx *)arg;
    c->wrote = 0;
    c->ok = WriteFile(c->hPipe, c->buf, c->len, &c->wrote, NULL);
    c->err = c->ok ? 0 : GetLastError();
    return 0;
}

typedef struct {
    OVERLAPPED ov;
    int fired;
    DWORD err;
    DWORD bytes;
} ExCtx;

static void WINAPI pipe_ex_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    ExCtx *c = (ExCtx *)ov;
    c->fired++;
    c->err = err;
    c->bytes = bytes;
}

static void test_pipe_reg1_2(void)
{
    char pname[128];
    DWORD pid = GetCurrentProcessId();

    /* (a) Sync ReadFile on in-process pipe_conn drains dq.writes (both pre-queued & late oversized write) */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1349_sync_rd_%lu", (unsigned long)pid);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 512, 512, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "create sync_rd pipe");
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "open sync_rd client");

    /* Case a1: async oversized 4 KiB write queued in dq.writes FIRST, then sync ReadFile reads it */
    char wbuf[4096], rbuf[4096];
    for (int i = 0; i < 4096; i++) wbuf[i] = (char)('A' + (i % 26));
    OVERLAPPED wov;
    memset(&wov, 0, sizeof(wov));
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD wn = 0;
    BOOL wok = WriteFile(srv, wbuf, sizeof(wbuf), &wn, &wov);
    CHECK(!wok && GetLastError() == ERROR_IO_PENDING, "oversized write pends in dq.writes wok=%d err=%lu", wok, (unsigned long)GetLastError());

    SyncReadCtx rctx = { cli, rbuf, sizeof(rbuf), 0, FALSE, 0 };
    HANDLE rth = CreateThread(NULL, 0, sync_read_thread, &rctx, 0, NULL);
    CHECK(WaitForSingleObject(rth, 3000) == WAIT_OBJECT_0, "sync ReadFile drains pre-queued dq.writes without hang");
    CloseHandle(rth);
    CHECK(rctx.ok && rctx.got == sizeof(rbuf) && memcmp(rbuf, wbuf, sizeof(rbuf)) == 0,
          "sync ReadFile pre-queued data exact ok=%d got=%lu", rctx.ok, (unsigned long)rctx.got);
    DWORD ov_wn = 0;
    CHECK(GetOverlappedResult(srv, &wov, &ov_wn, TRUE) && ov_wn == sizeof(wbuf), "writer ov completed wn=%lu", (unsigned long)ov_wn);

    /* Case a2: sync ReadFile blocks FIRST on empty pipe, then async oversized 4 KiB write arrives in dq.writes */
    memset(rbuf, 0, sizeof(rbuf));
    for (int i = 0; i < 4096; i++) wbuf[i] = (char)('a' + (i % 26));
    SyncReadCtx rctx2 = { cli, rbuf, sizeof(rbuf), 0, FALSE, 0 };
    rth = CreateThread(NULL, 0, sync_read_thread, &rctx2, 0, NULL);
    Sleep(40); /* ensure sync reader is parked waiting */
    ResetEvent(wov.hEvent);
    wn = 0;
    wok = WriteFile(srv, wbuf, sizeof(wbuf), &wn, &wov);
    CHECK(wok || GetLastError() == ERROR_IO_PENDING, "late oversized write started");
    CHECK(WaitForSingleObject(rth, 3000) == WAIT_OBJECT_0, "blocked sync ReadFile wakes on late dq.writes push");
    CloseHandle(rth);
    CHECK(rctx2.ok && rctx2.got == sizeof(rbuf) && memcmp(rbuf, wbuf, sizeof(rbuf)) == 0,
          "late sync ReadFile data exact ok=%d got=%lu", rctx2.ok, (unsigned long)rctx2.got);
    if (!wok) {
        ov_wn = 0;
        CHECK(GetOverlappedResult(srv, &wov, &ov_wn, TRUE) && ov_wn == sizeof(wbuf), "late writer ov completed");
    }
    CloseHandle(wov.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);

    /* (b) ReadFileEx / WriteFileEx APC paths on in-process pipe_conn */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1349_ex_%lu", (unsigned long)pid);
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                           PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                           1, 512, 512, 0, NULL);
    cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    DWORD rmode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &rmode, NULL, NULL), "client msg mode");

    /* b1: oversized WriteFileEx queued in dq.writes -> 2x ReadFileEx reads it with STATUS_BUFFER_OVERFLOW then 0 */
    char ex_msg[1024];
    for (int i = 0; i < 1024; i++) ex_msg[i] = (char)(0x30 + (i % 40));
    ExCtx wex, rex1, rex2;
    memset(&wex, 0, sizeof(wex));
    memset(&rex1, 0, sizeof(rex1));
    memset(&rex2, 0, sizeof(rex2));
    wex.ov.hEvent = (HANDLE)(uintptr_t)0x1234;
    rex1.ov.hEvent = (HANDLE)(uintptr_t)0x5678;
    rex2.ov.hEvent = (HANDLE)(uintptr_t)0x9ABC;

    CHECK(WriteFileEx(srv, ex_msg, sizeof(ex_msg), &wex.ov, pipe_ex_cb), "WriteFileEx oversized queued err=%lu", (unsigned long)GetLastError());
    char ex_r1[512], ex_r2[512];
    memset(ex_r1, 0, sizeof(ex_r1));
    memset(ex_r2, 0, sizeof(ex_r2));
    CHECK(ReadFileEx(cli, ex_r1, sizeof(ex_r1), &rex1.ov, pipe_ex_cb), "ReadFileEx chunk 1 err=%lu", (unsigned long)GetLastError());
    CHECK(ReadFileEx(cli, ex_r2, sizeof(ex_r2), &rex2.ov, pipe_ex_cb), "ReadFileEx chunk 2 err=%lu", (unsigned long)GetLastError());
    for (int i = 0; i < 10 && (wex.fired < 1 || rex1.fired < 1 || rex2.fired < 1); i++) SleepEx(100, TRUE);
    CHECK(wex.fired == 1 && wex.err == 0 && wex.bytes == 1024 && wex.ov.hEvent == (HANDLE)(uintptr_t)0x1234,
          "WriteFileEx APC fired=%d err=%lu bytes=%lu", wex.fired, (unsigned long)wex.err, (unsigned long)wex.bytes);
    /* a warning is no error for the routine (10.0.26100, own-tests of this line: fired=1 err=0 bytes=512); Internal has it */
    CHECK(rex1.fired == 1 && rex1.err == 0 && (DWORD)rex1.ov.Internal == 0x80000005 && rex1.bytes == 512 && rex1.ov.hEvent == (HANDLE)(uintptr_t)0x5678,
          "ReadFileEx1 APC fired=%d err=%lu bytes=%lu", rex1.fired, (unsigned long)rex1.err, (unsigned long)rex1.bytes);
    CHECK(rex2.fired == 1 && rex2.err == 0 && rex2.bytes == 512 && rex2.ov.hEvent == (HANDLE)(uintptr_t)0x9ABC,
          "ReadFileEx2 APC fired=%d err=%lu bytes=%lu", rex2.fired, (unsigned long)rex2.err, (unsigned long)rex2.bytes);
    CHECK(memcmp(ex_r1, ex_msg, 512) == 0 && memcmp(ex_r2, ex_msg + 512, 512) == 0, "ReadFileEx message chunks exact");

    /* b2: pending ReadFileEx first, then WriteFileEx satisfies dq.reads directly */
    ExCtx rex3, wex3;
    memset(&rex3, 0, sizeof(rex3));
    memset(&wex3, 0, sizeof(wex3));
    char ex_r3[64] = { 0 };
    CHECK(ReadFileEx(cli, ex_r3, sizeof(ex_r3), &rex3.ov, pipe_ex_cb), "ReadFileEx pend first");
    CHECK(WriteFileEx(srv, "HELLO_EX", 8, &wex3.ov, pipe_ex_cb), "WriteFileEx satisfies dq.reads");
    for (int i = 0; i < 10 && (rex3.fired < 1 || wex3.fired < 1); i++) SleepEx(100, TRUE);
    CHECK(rex3.fired == 1 && rex3.err == 0 && rex3.bytes == 8 && memcmp(ex_r3, "HELLO_EX", 8) == 0,
          "ReadFileEx pending-first APC fired=%d bytes=%lu", rex3.fired, (unsigned long)rex3.bytes);
    CHECK(wex3.fired == 1 && wex3.err == 0 && wex3.bytes == 8, "WriteFileEx direct APC fired=%d", wex3.fired);
    CloseHandle(cli);
    CloseHandle(srv);

    /* (c) Sync message-mode WriteFile strict FIFO with queued async dq.writes & zero deadlock */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1349_msg_fifo_%lu", (unsigned long)pid);
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                           PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                           1, 512, 512, 0, NULL);
    cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    rmode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &rmode, NULL, NULL), "fifo client msg mode");

    /* Queue async 2 KiB message M1 (goes into dq.writes because 2048 > 512) */
    char m1[2048], m2[2048];
    memset(m1, '1', sizeof(m1));
    memset(m2, '2', sizeof(m2));
    OVERLAPPED mov;
    memset(&mov, 0, sizeof(mov));
    mov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    wn = 0;
    wok = WriteFile(srv, m1, sizeof(m1), &wn, &mov);
    CHECK(!wok && GetLastError() == ERROR_IO_PENDING, "M1 pended in dq.writes");

    /* Start sync 2 KiB message M2 on a worker thread (using sync client->server? No, same server->client direction via sync write!) */
    /* Use a second handle? Same handle with ov==NULL on overlapped? No: open a sync server, or test client->server with sync client! */
    /* Actually, open srv2 as sync? Even cleaner: test on client->server where cli is SYNC and srv is OVERLAPPED, or two writers on srv (one ov, one sync via DuplicateHandle? No: overlapped flag is on object).
     * Wait: on an overlapped handle, WriteFile with NULL ov on pipe IS a synchronous write! Let's test BOTH:
     * (1) WriteFile(srv, m2, 2048, &wrote, NULL) behind async WriteFile(srv, m1, 2048, &wn, &mov) on the SAME pipe direction!
     * (2) Oversized sync message WriteFile(cli, m2, 2048, &wrote, NULL) on a synchronous client handle read in 512B chunks! */
    SyncWriteCtx wctx = { srv, m2, sizeof(m2), 0, FALSE, 0 };
    HANDLE wth = CreateThread(NULL, 0, sync_write_thread, &wctx, 0, NULL);
    Sleep(40); /* ensure M2 is queued behind M1 in dq.writes and did NOT overtake M1 into AF_UNIX */

    /* Read M1 in 4 x 512B chunks, then M2 in 4 x 512B chunks */
    char got_m1[2048], got_m2[2048];
    memset(got_m1, 0, sizeof(got_m1));
    memset(got_m2, 0, sizeof(got_m2));
    for (int i = 0; i < 4; i++) {
        DWORD g = 0;
        BOOL ok = ReadFile(cli, got_m1 + i * 512, 512, &g, NULL);
        if (i < 3) CHECK(!ok && GetLastError() == ERROR_MORE_DATA && g == 512, "M1 chunk %d MORE_DATA ok=%d err=%lu g=%lu", i, ok, (unsigned long)GetLastError(), (unsigned long)g);
        else CHECK(ok && g == 512, "M1 final chunk ok=%d g=%lu", ok, (unsigned long)g);
    }
    for (int i = 0; i < 4; i++) {
        DWORD g = 0;
        BOOL ok = ReadFile(cli, got_m2 + i * 512, 512, &g, NULL);
        if (i < 3) CHECK(!ok && GetLastError() == ERROR_MORE_DATA && g == 512, "M2 chunk %d MORE_DATA ok=%d err=%lu g=%lu", i, ok, (unsigned long)GetLastError(), (unsigned long)g);
        else CHECK(ok && g == 512, "M2 final chunk ok=%d g=%lu", ok, (unsigned long)g);
    }
    CHECK(WaitForSingleObject(wth, 3000) == WAIT_OBJECT_0 && wctx.ok && wctx.wrote == sizeof(m2),
          "sync M2 write completed without deadlock ok=%d wrote=%lu err=%lu", wctx.ok, (unsigned long)wctx.wrote, (unsigned long)wctx.err);
    CloseHandle(wth);
    DWORD m1_wn = 0;
    CHECK(GetOverlappedResult(srv, &mov, &m1_wn, TRUE) && m1_wn == sizeof(m1), "async M1 ov completed");
    CHECK(memcmp(got_m1, m1, sizeof(m1)) == 0 && memcmp(got_m2, m2, sizeof(m2)) == 0,
          "strict FIFO: M1 arrived completely before M2 (got_m1[0]=%c got_m2[0]=%c)", got_m1[0], got_m2[0]);

    /* Also verify oversized sync message write on a pure synchronous handle (client -> server) */
    SyncWriteCtx wctx2 = { cli, m2, sizeof(m2), 0, FALSE, 0 };
    wth = CreateThread(NULL, 0, sync_write_thread, &wctx2, 0, NULL);
    memset(got_m2, 0, sizeof(got_m2));
    for (int i = 0; i < 4; i++) {
        OVERLAPPED rov;
        memset(&rov, 0, sizeof(rov));
        rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD g = 0;
        BOOL ok = ReadFile(srv, got_m2 + i * 512, 512, &g, &rov);
        if (!ok && (GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_MORE_DATA))
            ok = GetOverlappedResult(srv, &rov, &g, TRUE);
        if (i < 3) CHECK(!ok && GetLastError() == ERROR_MORE_DATA && g == 512, "sync-cli M2 chunk %d MORE_DATA ok=%d err=%lu g=%lu", i, ok, (unsigned long)GetLastError(), (unsigned long)g);
        else CHECK(ok && g == 512, "sync-cli M2 final chunk");
        CloseHandle(rov.hEvent);
    }
    CHECK(WaitForSingleObject(wth, 3000) == WAIT_OBJECT_0 && wctx2.ok && wctx2.wrote == sizeof(m2),
          "pure sync client oversized msg write completed");
    CloseHandle(wth);
    CHECK(memcmp(got_m2, m2, sizeof(m2)) == 0, "pure sync client oversized msg data exact");

    CloseHandle(mov.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ================================================================== 2. Pipe [SIB-IPC2 + SIB3-C4] */

static void test_pipe_siblings(const char *self_exe)
{
    char pname[128];
    DWORD pid = GetCurrentProcessId();

    /* [SIB3-C4] MAXIMUM_ALLOWED on PIPE_ACCESS_INBOUND (client writes only) */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1349_in_%lu", (unsigned long)pid);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 2, 1024, 1024, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "create INBOUND pipe");
    /* Explicit GENERIC_READ | MAXIMUM_ALLOWED must still fail ACCESS_DENIED */
    HANDLE bad = CreateFileA(pname, GENERIC_READ | MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(bad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
          "INBOUND explicit GENERIC_READ|MAXIMUM_ALLOWED -> ACCESS_DENIED err=%lu", (unsigned long)GetLastError());
    /* Plain MAXIMUM_ALLOWED succeeds and grants write-only */
    HANDLE cli = CreateFileA(pname, MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "INBOUND MAXIMUM_ALLOWED open succeeded err=%lu", (unsigned long)GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        char b[8] = "INOK";
        CHECK(WriteFile(cli, b, 4, &n, NULL) && n == 4, "INBOUND MAXIMUM_ALLOWED WriteFile succeeds");
        CHECK(!ReadFile(cli, b, 4, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "INBOUND MAXIMUM_ALLOWED ReadFile -> ACCESS_DENIED err=%lu", (unsigned long)GetLastError());
        /* [SIB5D-6] Immediate pipe validation failure must not clobber ov.Internal with STATUS_PENDING */
        OVERLAPPED fail_ov;
        memset(&fail_ov, 0, sizeof(fail_ov));
        fail_ov.Internal = 0x777;
        CHECK(!ReadFile(cli, b, 4, &n, &fail_ov) && GetLastError() == ERROR_ACCESS_DENIED && fail_ov.Internal == 0x777,
              "SIB5D-6 pipe immediate fail leaves ov.Internal untouched (0x%lx)", (unsigned long)fail_ov.Internal);
        char rb[8] = { 0 };
        CHECK(ReadFile(srv, rb, 4, &n, NULL) && n == 4 && memcmp(rb, "INOK", 4) == 0, "server read INOK");
        CloseHandle(cli);
    }
    CloseHandle(srv);

    /* [SIB3-C4] MAXIMUM_ALLOWED on PIPE_ACCESS_OUTBOUND (client reads only) */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1349_out_%lu", (unsigned long)pid);
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_OUTBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "create OUTBOUND pipe");
    cli = CreateFileA(pname, MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "OUTBOUND MAXIMUM_ALLOWED open succeeded err=%lu", (unsigned long)GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        char b[8] = "OUT!";
        CHECK(WriteFile(srv, b, 4, &n, NULL) && n == 4, "server wrote OUT!");
        char rb[8] = { 0 };
        CHECK(ReadFile(cli, rb, 4, &n, NULL) && n == 4 && memcmp(rb, "OUT!", 4) == 0, "OUTBOUND MAXIMUM_ALLOWED ReadFile succeeds");
        CHECK(!WriteFile(cli, b, 4, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "OUTBOUND MAXIMUM_ALLOWED WriteFile -> ACCESS_DENIED err=%lu", (unsigned long)GetLastError());
        CloseHandle(cli);
    }
    CloseHandle(srv);

    /* [SIB-IPC2] Inherited connected server pipe handle: ConnectNamedPipe + DisconnectNamedPipe + re-ConnectNamedPipe */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1349_inh_%lu", (unsigned long)pid);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, &sa);
    CHECK(srv != INVALID_HANDLE_VALUE, "create inheritable server pipe");
    cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "connect first client before spawn");

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-pipe %llx %s", self_exe, (unsigned long long)(uintptr_t)srv, pname);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "spawn child-pipe err=%lu", (unsigned long)GetLastError());
    CloseHandle(srv); /* child now owns the server instance */

    if (spawned) {
        DWORD n = 0;
        char buf[16] = { 0 };
        CHECK(WriteFile(cli, "PING1", 5, &n, NULL) && n == 5, "parent sent PING1");
        CHECK(ReadFile(cli, buf, 5, &n, NULL) && n == 5 && memcmp(buf, "PONG1", 5) == 0, "parent got PONG1");
        CloseHandle(cli);

        /* Wait until child disconnects and re-listens, then connect client 2! */
        HANDLE cli2 = INVALID_HANDLE_VALUE;
        for (int tries = 0; tries < 60; tries++) {
            WaitNamedPipeA(pname, 50);
            cli2 = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (cli2 != INVALID_HANDLE_VALUE) break;
            Sleep(25);
        }
        CHECK(cli2 != INVALID_HANDLE_VALUE, "client 2 connected to inherited server after DisconnectNamedPipe err=%lu", (unsigned long)GetLastError());
        if (cli2 != INVALID_HANDLE_VALUE) {
            memset(buf, 0, sizeof(buf));
            CHECK(WriteFile(cli2, "PING2", 5, &n, NULL) && n == 5, "parent sent PING2");
            CHECK(ReadFile(cli2, buf, 5, &n, NULL) && n == 5 && memcmp(buf, "PONG2", 5) == 0, "parent got PONG2");
            CloseHandle(cli2);
        }
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child-pipe exited cleanly");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "child-pipe exit code == 0 (got %lu)", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CloseHandle(cli);
    }
}

/* ================================================================== 3. ws2_32 [P1 REG3-1 + SIB3-A9] */

typedef struct {
    SOCKET s;
    const char *p1;
    const char *p2;
} WaitAllSendCtx;

static DWORD WINAPI waitall_send_thread(void *arg)
{
    WaitAllSendCtx *c = (WaitAllSendCtx *)arg;
    send(c->s, c->p1, 16, 0);
    Sleep(30);
    send(c->s, c->p2, 16, 0);
    return 0;
}

typedef struct {
    SOCKET s;
    char buf[8];
    int rc;
} Rev3RecvCtx;

static DWORD WINAPI rev3_recv_thread(void *arg)
{
    Rev3RecvCtx *c = (Rev3RecvCtx *)arg;
    c->rc = recv(c->s, c->buf, 4, 0);
    return 0;
}

static void test_ws2_reg3_1_and_sib3_a9(const char *self_exe)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* Cross-process TCP exclusivity for BOTH default and SO_EXCLUSIVEADDRUSE sockets */
    for (int mode = 0; mode < 2; mode++) {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(srv != INVALID_SOCKET, "ws2 srv socket mode=%d", mode);
        if (mode == 1) {
            int one = 1;
            CHECK(setsockopt(srv, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one)) == 0,
                  "set SO_EXCLUSIVEADDRUSE");
        }
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(srv, (struct sockaddr *)&a, sizeof(a)) == 0, "parent bind mode=%d", mode);
        int alen = sizeof(a);
        CHECK(getsockname(srv, (struct sockaddr *)&a, &alen) == 0, "parent getsockname");
        CHECK(listen(srv, 4) == 0, "parent listen mode=%d", mode);
        int port = ntohs(a.sin_port);

        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-tcp %d", self_exe, port);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(spawned, "spawn child-tcp mode=%d", mode);
        if (spawned) {
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child-tcp exited mode=%d", mode);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "child-tcp cross-process exclusivity mode=%d exit=%lu", mode, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        closesocket(srv);
    }

    /* [SIB3-A9] op_clear_busy ordering: WaitForSingleObject(sock, 0) immediately after GQCS == WAIT_OBJECT_0 */
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lst, (struct sockaddr *)&a, sizeof(a)) == 0, "a9 bind");
    int alen = sizeof(a);
    getsockname(lst, (struct sockaddr *)&a, &alen);
    CHECK(listen(lst, 4) == 0, "a9 listen");
    SOCKET cli = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(connect(cli, (struct sockaddr *)&a, sizeof(a)) == 0, "a9 connect");
    SOCKET acc = accept(lst, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "a9 accept");
    HANDLE iocp = CreateIoCompletionPort((HANDLE)cli, NULL, 0xCAFE, 1);
    CHECK(iocp != NULL, "a9 CreateIoCompletionPort");

    int race_fails = 0;
    for (int iter = 0; iter < 50; iter++) {
        char rb[16] = { 0 };
        WSABUF wb = { sizeof(rb), rb };
        DWORD flags = 0, got = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov)); /* hEvent == NULL -> op_mark_busy sets nt_busy */
        int rc = WSARecv(cli, &wb, 1, &got, &flags, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "a9 WSARecv pend iter=%d", iter);
        CHECK(send(acc, "X", 1, 0) == 1, "a9 send iter=%d", iter);
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED out_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &out_ov, 3000);
        if (!gq || bytes != 1 || out_ov != &ov) { race_fails++; break; }
        /* Immediately after GQCS returns, nt_busy MUST already be 0 so WaitForSingleObject(cli, 0) succeeds! */
        if (WaitForSingleObject((HANDLE)cli, 0) != WAIT_OBJECT_0) race_fails++;
    }
    CHECK(race_fails == 0, "SIB3-A9 op_clear_busy visible immediately at GQCS (race_fails=%d)", race_fails);

    /* [SIB5D-6] SIO_KEEPALIVE_VALS invalid input must not leave ov.Internal == STATUS_PENDING */
    {
        WSAOVERLAPPED kov;
        memset(&kov, 0, sizeof(kov));
        kov.Internal = 0x777;
        DWORD br = 0;
        int kr = WSAIoctl(cli, 0x98000004 /* SIO_KEEPALIVE_VALS */, NULL, 0, NULL, 0, &br, &kov, NULL);
        CHECK(kr == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && kov.Internal == 0x777,
              "SIB5D-6 SIO_KEEPALIVE_VALS fail keeps ov.Internal=0x%lx err=%d", (unsigned long)kov.Internal, WSAGetLastError());
    }

    /* [SIB5D-3] Non-blocking sync recv behind pending overlapped WSARecv does not steal its bytes */
    {
        char ovb[8] = { 0 }, synb[8] = { 0 };
        WSABUF wb = { 4, ovb };
        DWORD fl = 0, got = 0;
        WSAOVERLAPPED rov;
        memset(&rov, 0, sizeof(rov));
        rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        int rc = WSARecv(cli, &wb, 1, &got, &fl, &rov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "SIB5D-3 WSARecv queued");
        u_long nb = 1;
        ioctlsocket(cli, FIONBIO, &nb);
        int sr = recv(cli, synb, 4, 0);
        CHECK(sr == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK,
              "SIB5D-3 nonblock recv yields to queued WSARecv sr=%d err=%d", sr, WSAGetLastError());
        nb = 0;
        ioctlsocket(cli, FIONBIO, &nb);
        CHECK(send(acc, "ABCD", 4, 0) == 4, "SIB5D-3 send ABCD");
        DWORD ovgot = 0;
        CHECK(GetOverlappedResult((HANDLE)cli, &rov, &ovgot, TRUE) && ovgot == 4 && memcmp(ovb, "ABCD", 4) == 0,
              "SIB5D-3 queued WSARecv received ABCD intact");
        CloseHandle(rov.hEvent);

        /* Review #3: CancelIoEx on queued WSARecv wakes blocked sync recv (rq_len futex wake) */
        memset(&rov, 0, sizeof(rov));
        rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        fl = 0; got = 0;
        CHECK(WSARecv(cli, &wb, 1, &got, &fl, &rov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "rev3 WSARecv queued");
        Rev3RecvCtx srctx = { cli, { 0 }, -99 };
        HANDLE rth = CreateThread(NULL, 0, rev3_recv_thread, &srctx, 0, NULL);
        Sleep(30); /* let worker block on rq_len futex */
        CHECK(CancelIoEx((HANDLE)cli, &rov), "rev3 CancelIoEx queued WSARecv");
        CHECK(!GetOverlappedResult((HANDLE)cli, &rov, &ovgot, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "rev3 canceled WSARecv");
        CHECK(send(acc, "WXYZ", 4, 0) == 4, "rev3 send WXYZ");
        CHECK(WaitForSingleObject(rth, 3000) == WAIT_OBJECT_0 && srctx.rc == 4 && memcmp(srctx.buf, "WXYZ", 4) == 0,
              "rev3 blocked sync recv woke on CancelIoEx and got WXYZ rc=%d", srctx.rc);
        CloseHandle(rth);
        CloseHandle(rov.hEvent);
    }

    /* [SIB5D-8] MSG_WAITALL loop on sync recvfrom and sync WSARecvFrom on blocking SOCK_STREAM */
    {
        char got1[32] = { 0 }, got2[32] = { 0 };
        /* Test 1: recvfrom(..., MSG_WAITALL) receives 2 staggered 16-byte sends as 32 bytes */
        WaitAllSendCtx wc1 = { acc, "0123456789ABCDEF", "fedcba9876543210" };
        HANDLE th1 = CreateThread(NULL, 0, waitall_send_thread, &wc1, 0, NULL);
        int r1 = recvfrom(cli, got1, 32, MSG_WAITALL, NULL, NULL);
        WaitForSingleObject(th1, 3000);
        CloseHandle(th1);
        CHECK(r1 == 32 && memcmp(got1, "0123456789ABCDEFfedcba9876543210", 32) == 0,
              "SIB5D-8 recvfrom(MSG_WAITALL) r1=%d err=%d", r1, WSAGetLastError());

        /* Test 2: sync WSARecvFrom(..., MSG_WAITALL, NULL, NULL) receives 2 staggered 16-byte sends as 32 bytes */
        WaitAllSendCtx wc2 = { acc, "ABCDEFGHIJKLMNOP", "0123456789abcdef" };
        HANDLE th2 = CreateThread(NULL, 0, waitall_send_thread, &wc2, 0, NULL);
        WSABUF wb2 = { 32, got2 };
        DWORD got2_n = 0, fl2 = MSG_WAITALL;
        int r2 = WSARecvFrom(cli, &wb2, 1, &got2_n, &fl2, NULL, NULL, NULL, NULL);
        WaitForSingleObject(th2, 3000);
        CloseHandle(th2);
        CHECK(r2 == 0 && got2_n == 32 && memcmp(got2, "ABCDEFGHIJKLMNOP0123456789abcdef", 32) == 0,
              "SIB5D-8 sync WSARecvFrom(MSG_WAITALL) r2=%d got=%lu err=%d", r2, (unsigned long)got2_n, WSAGetLastError());

        /* Review #4: MSG_WAITALL | MSG_PEEK must NOT loop and duplicate/corrupt buffer */
        CHECK(send(acc, "PEEK", 4, 0) == 4, "rev4 send PEEK");
        char pk[16] = { 0 };
        int pr1 = recvfrom(cli, pk, 16, MSG_WAITALL | MSG_PEEK, NULL, NULL);
        CHECK(pr1 == 4 && memcmp(pk, "PEEK", 4) == 0, "rev4 recvfrom(MSG_WAITALL|MSG_PEEK) pr1=%d", pr1);
        memset(pk, 0, sizeof(pk));
        WSABUF pwb = { 16, pk };
        DWORD pgot = 0, pfl = MSG_WAITALL | MSG_PEEK;
        int pr2 = WSARecvFrom(cli, &pwb, 1, &pgot, &pfl, NULL, NULL, NULL, NULL);
        CHECK(pr2 == 0 && pgot == 4 && memcmp(pk, "PEEK", 4) == 0, "rev4 WSARecvFrom(MSG_WAITALL|MSG_PEEK) pr2=%d pgot=%lu", pr2, (unsigned long)pgot);
        CHECK(recv(cli, pk, 4, 0) == 4 && memcmp(pk, "PEEK", 4) == 0, "rev4 drain PEEK");
    }

    /* [SIB5D-7] UDP excl_binds: default 0.0.0.0:P + 127.0.0.1:P succeeds; SO_EXCLUSIVEADDRUSE blocks with WSAEACCES */
    {
        SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in ua, us;
        memset(&ua, 0, sizeof(ua));
        ua.sin_family = AF_INET;
        ua.sin_addr.s_addr = htonl(INADDR_ANY);
        CHECK(bind(u1, (struct sockaddr *)&ua, sizeof(ua)) == 0, "SIB5D-7 UDP wild bind");
        int ulen = sizeof(ua);
        getsockname(u1, (struct sockaddr *)&ua, &ulen);
        us = ua; us.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(u2, (struct sockaddr *)&us, sizeof(us)) == 0, "SIB5D-7 UDP wild+specific default bind err=%d", WSAGetLastError());
        closesocket(u2);
        closesocket(u1);

        u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        int one = 1;
        CHECK(setsockopt(u1, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one)) == 0, "SIB5D-7 UDP set excl");
        ua.sin_port = 0;
        CHECK(bind(u1, (struct sockaddr *)&ua, sizeof(ua)) == 0, "SIB5D-7 UDP excl wild bind");
        ulen = sizeof(ua);
        getsockname(u1, (struct sockaddr *)&ua, &ulen);
        us = ua; us.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(u2, (struct sockaddr *)&us, sizeof(us)) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES,
              "SIB5D-7 UDP excl blocks specific bind with WSAEACCES err=%d", WSAGetLastError());
        closesocket(u2);
        closesocket(u1);
    }

    CloseHandle(iocp);
    closesocket(acc);
    closesocket(cli);
    closesocket(lst);
    WSACleanup();
}

/* ================================================================== 4. urlmon [P1 REG3-2] */

static void test_urlmon_reg3_2(void)
{
    IInternetSecurityManager *sm = NULL;
    IInternetZoneManager *zm = NULL;
    CHECK(CoInternetCreateSecurityManager(NULL, &sm, 0) == S_OK && sm != NULL, "CoInternetCreateSecurityManager");
    CHECK(CoInternetCreateZoneManager(NULL, &zm, 0) == S_OK && zm != NULL, "CoInternetCreateZoneManager");

    static const DWORD std_actions[] = {
        0x1001, 0x1004, 0x1200, 0x1201, 0x1203, 0x1400, 0x1401, 0x1405, 0x1406,
        0x1601, 0x1604, 0x1607, 0x1609, 0x1803, 0x1806, 0x1809, 0x180B,
        0x1A00, 0x1A02, 0x1C00, 0x1E05, 0x2000, 0x2100, 0x2101, 0x2200,
        0x2300, 0x2400, 0x2500, 0x2701, 0x270C
    };
    if (sm && zm) {
        int bad_pua = 0, bad_hklm = 0, bad_hkcu = 0;
        for (size_t i = 0; i < sizeof(std_actions) / sizeof(std_actions[0]); i++) {
            DWORD pol = 0xdeadbeef;
            HRESULT hr = IInternetSecurityManager_ProcessUrlAction(
                sm, L"https://example.com/", std_actions[i], (BYTE *)&pol, sizeof(pol), NULL, 0, 0, 0);
            if (FAILED(hr)) bad_pua++;

            pol = 0xdeadbeef;
            hr = IInternetZoneManager_GetZoneActionPolicy(
                zm, URLZONE_INTERNET, std_actions[i], (BYTE *)&pol, sizeof(pol), URLZONEREG_HKLM);
            if (hr != S_OK) bad_hklm++;

            pol = 0xdeadbeef;
            hr = IInternetZoneManager_GetZoneActionPolicy(
                zm, URLZONE_LOCAL_MACHINE, std_actions[i], (BYTE *)&pol, sizeof(pol), URLZONEREG_HKCU);
            if (hr != S_OK) bad_hkcu++;
        }
        CHECK(bad_pua == 0, "ProcessUrlAction succeeded for all %zu std URLACTION_* (bad=%d)",
              sizeof(std_actions) / sizeof(std_actions[0]), bad_pua);
        CHECK(bad_hklm == 0, "GetZoneActionPolicy(URLZONEREG_HKLM) succeeded for all std URLACTION_* (bad=%d)", bad_hklm);
        CHECK(bad_hkcu == 0, "GetZoneActionPolicy(URLZONEREG_HKCU) succeeded for all std URLACTION_* (bad=%d)", bad_hkcu);

        /* Spot-check exact Win11 policy values */
        DWORD pol = 0xdeadbeef;
        CHECK(IInternetZoneManager_GetZoneActionPolicy(zm, URLZONE_INTERNET, 0x1406 /* CROSS_DOMAIN_DATA */, (BYTE *)&pol, sizeof(pol), URLZONEREG_HKLM) == S_OK && pol == URLPOLICY_DISALLOW,
              "Win11 HKLM Internet CROSS_DOMAIN_DATA == DISALLOW (pol=%lu)", (unsigned long)pol);
        pol = 0xdeadbeef;
        CHECK(IInternetZoneManager_GetZoneActionPolicy(zm, URLZONE_LOCAL_MACHINE, 0x1406, (BYTE *)&pol, sizeof(pol), URLZONEREG_HKLM) == S_OK && pol == URLPOLICY_ALLOW,
              "Win11 HKLM LocalMachine CROSS_DOMAIN_DATA == ALLOW (pol=%lu)", (unsigned long)pol);
        pol = 0xdeadbeef;
        CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://example.com/", 0x1601 /* SUBMIT_FORMS */, (BYTE *)&pol, sizeof(pol), NULL, 0, 0, 0) == S_OK && pol == URLPOLICY_ALLOW,
              "Win11 Internet SUBMIT_FORMS == ALLOW (pol=%lu)", (unsigned long)pol);
        pol = 0xdeadbeef;
        CHECK(IInternetSecurityManager_ProcessUrlAction(sm, L"https://example.com/", 0xdeadbeef, (BYTE *)&pol, sizeof(pol), NULL, 0, 0, 0) == E_FAIL,
              "unknown URLACTION still returns E_FAIL");
        CHECK(IInternetZoneManager_GetZoneActionPolicy(zm, URLZONE_INTERNET, 0xdeadbeef, (BYTE *)&pol, sizeof(pol), URLZONEREG_HKLM) == E_FAIL,
              "unknown URLACTION HKLM still returns E_FAIL");
    }
    if (zm) IInternetZoneManager_Release(zm);
    if (sm) IInternetSecurityManager_Release(sm);
}

/* ================================================================== 5. dshow_render [HIGH REG4-1] */

typedef struct MockSurf {
    IDirect3DSurface9 iface;
    LONG refs;
    D3DSURFACE_DESC desc;
    INT pitch;
    BYTE *bits;
    size_t bits_size;
    int lock_count;
} MockSurf;

static const GUID k_IID_IDirect3DSurface9 = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b } };
static HRESULT WINAPI ms_qi(IDirect3DSurface9 *T, REFIID iid, void **out) {
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &k_IID_IDirect3DSurface9)) { *out = T; IDirect3DSurface9_AddRef(T); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_add(IDirect3DSurface9 *T) { return InterlockedIncrement(&((MockSurf *)T)->refs); }
static ULONG WINAPI ms_rel(IDirect3DSurface9 *T) {
    MockSurf *m = (MockSurf *)T;
    ULONG r = InterlockedDecrement(&m->refs);
    if (!r) { free(m->bits); free(m); }
    return r;
}
static HRESULT WINAPI ms_stub_dev(IDirect3DSurface9 *T, IDirect3DDevice9 **d) { (void)T; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_set_pd(IDirect3DSurface9 *T, REFGUID g, const void *d, DWORD s, DWORD f) { (void)T;(void)g;(void)d;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ms_get_pd(IDirect3DSurface9 *T, REFGUID g, void *d, DWORD *s) { (void)T;(void)g;(void)d;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_free_pd(IDirect3DSurface9 *T, REFGUID g) { (void)T;(void)g; return E_NOTIMPL; }
static DWORD WINAPI ms_set_pri(IDirect3DSurface9 *T, DWORD p) { (void)T; return p; }
static DWORD WINAPI ms_get_pri(IDirect3DSurface9 *T) { (void)T; return 0; }
static void WINAPI ms_preload(IDirect3DSurface9 *T) { (void)T; }
static D3DRESOURCETYPE WINAPI ms_type(IDirect3DSurface9 *T) { (void)T; return D3DRTYPE_SURFACE; }
static HRESULT WINAPI ms_get_cont(IDirect3DSurface9 *T, REFIID r, void **c) { (void)T;(void)r;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_get_desc(IDirect3DSurface9 *T, D3DSURFACE_DESC *d) { *d = ((MockSurf *)T)->desc; return S_OK; }
static HRESULT WINAPI ms_lock(IDirect3DSurface9 *T, D3DLOCKED_RECT *lr, const RECT *rc, DWORD fl) {
    (void)rc; (void)fl;
    MockSurf *m = (MockSurf *)T;
    m->lock_count++;
    lr->Pitch = m->pitch;
    lr->pBits = m->bits;
    return S_OK;
}
static HRESULT WINAPI ms_unlock(IDirect3DSurface9 *T) { (void)T; return S_OK; }
static HRESULT WINAPI ms_getdc(IDirect3DSurface9 *T, HDC *h) { (void)T;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI ms_reldc(IDirect3DSurface9 *T, HDC h) { (void)T;(void)h; return E_NOTIMPL; }

static IDirect3DSurface9Vtbl g_mock_surf_vtbl = {
    ms_qi, ms_add, ms_rel, ms_stub_dev, ms_set_pd, ms_get_pd, ms_free_pd,
    ms_set_pri, ms_get_pri, ms_preload, ms_type, ms_get_cont, ms_get_desc,
    ms_lock, ms_unlock, ms_getdc, ms_reldc
};

static MockSurf *mock_surf_new(UINT w, UINT h, D3DFORMAT fmt)
{
    MockSurf *m = (MockSurf *)calloc(1, sizeof(*m));
    m->iface.lpVtbl = &g_mock_surf_vtbl;
    m->refs = 1;
    m->desc.Format = fmt;
    m->desc.Type = D3DRTYPE_SURFACE;
    m->desc.Pool = D3DPOOL_SYSTEMMEM; /* lockable directly in upload() */
    m->desc.Width = w;
    m->desc.Height = h;
    if (fmt == MAKEFOURCC('N','V','1','2') || fmt == MAKEFOURCC('Y','V','1','2')) {
        m->pitch = (INT)w;
        m->bits_size = (size_t)w * ((size_t)h + ((size_t)h + 1u) / 2u);
    } else if (fmt == MAKEFOURCC('Y','U','Y','2') || fmt == MAKEFOURCC('U','Y','V','Y') || fmt == D3DFMT_R5G6B5) {
        m->pitch = (INT)(w * 2);
        m->bits_size = (size_t)m->pitch * (size_t)h;
    } else if (fmt == D3DFMT_R8G8B8) {
        m->pitch = (INT)((w * 3 + 3) & ~3u);
        m->bits_size = (size_t)m->pitch * (size_t)h;
    } else {
        m->pitch = (INT)(w * 4);
        m->bits_size = (size_t)m->pitch * (size_t)h;
    }
    m->bits = (BYTE *)calloc(1, m->bits_size);
    return m;
}

/* Minimal mock IDirect3DDevice9 up through GetCreationParameters (slot 9) */
typedef struct { const void *vtbl; LONG refs; } MockDev;
static HRESULT WINAPI md_qi(IUnknown *T, REFIID iid, void **out) { *out = T; IUnknown_AddRef(T); (void)iid; return S_OK; }
static ULONG WINAPI md_add(IUnknown *T) { return InterlockedIncrement(&((MockDev *)T)->refs); }
static ULONG WINAPI md_rel(IUnknown *T) { return InterlockedDecrement(&((MockDev *)T)->refs); }
static HRESULT WINAPI md_stub0(void *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI md_stub1(void *T, void *a) { (void)T; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI md_stub2(void *T, UINT a, void *b) { (void)T; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI md_get_cp(void *T, D3DDEVICE_CREATION_PARAMETERS *cp) {
    (void)T;
    if (cp) { memset(cp, 0, sizeof(*cp)); cp->BehaviorFlags = D3DCREATE_MULTITHREADED; }
    return S_OK;
}
static const void *g_mock_dev_vtbl[10] = {
    (const void *)md_qi, (const void *)md_add, (const void *)md_rel,
    (const void *)md_stub0, (const void *)md_stub0, (const void *)md_stub0,
    (const void *)md_stub1, (const void *)md_stub1, (const void *)md_stub2,
    (const void *)md_get_cp
};

typedef struct MockAP {
    IVMRSurfaceAllocator9 alloc;
    IVMRImagePresenter9 pres;
    LONG refs;
    D3DFORMAT override_fmt; /* 0 = use info->Format */
    MockSurf *surf;
    int presented;
} MockAP;
#define MAP_OF(p, m) ((MockAP *)((char *)(p) - offsetof(MockAP, m)))
static HRESULT map_qi(MockAP *ap, REFIID iid, void **out) {
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IVMRSurfaceAllocator9)) *out = &ap->alloc;
    else if (IsEqualGUID(iid, &IID_IVMRImagePresenter9)) *out = &ap->pres;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&ap->refs);
    return S_OK;
}
static HRESULT WINAPI ma_qi(IVMRSurfaceAllocator9 *T, REFIID i, void **o) { return map_qi(MAP_OF(T, alloc), i, o); }
static ULONG WINAPI ma_add(IVMRSurfaceAllocator9 *T) { return InterlockedIncrement(&MAP_OF(T, alloc)->refs); }
static ULONG WINAPI ma_rel(IVMRSurfaceAllocator9 *T) { return InterlockedDecrement(&MAP_OF(T, alloc)->refs); }
static HRESULT WINAPI ma_init(IVMRSurfaceAllocator9 *T, DWORD_PTR id, VMR9AllocationInfo *info, DWORD *n) {
    (void)id;
    MockAP *ap = MAP_OF(T, alloc);
    if (ap->surf) { IDirect3DSurface9_Release(&ap->surf->iface); ap->surf = NULL; }
    D3DFORMAT f = ap->override_fmt ? ap->override_fmt : info->Format;
    ap->surf = mock_surf_new(info->dwWidth, info->dwHeight, f);
    *n = 1;
    return S_OK;
}
static HRESULT WINAPI ma_term(IVMRSurfaceAllocator9 *T, DWORD_PTR id) {
    (void)id;
    MockAP *ap = MAP_OF(T, alloc);
    if (ap->surf) { IDirect3DSurface9_Release(&ap->surf->iface); ap->surf = NULL; }
    return S_OK;
}
static HRESULT WINAPI ma_get(IVMRSurfaceAllocator9 *T, DWORD_PTR id, DWORD idx, DWORD fl, IDirect3DSurface9 **s) {
    (void)id; (void)idx; (void)fl;
    MockAP *ap = MAP_OF(T, alloc);
    if (!ap->surf) return E_FAIL;
    *s = &ap->surf->iface;
    IDirect3DSurface9_AddRef(*s);
    return S_OK;
}
static HRESULT WINAPI ma_adv(IVMRSurfaceAllocator9 *T, IVMRSurfaceAllocatorNotify9 *n) { (void)T; (void)n; return S_OK; }
static IVMRSurfaceAllocator9Vtbl g_ma_vtbl = { ma_qi, ma_add, ma_rel, ma_init, ma_term, ma_get, ma_adv };

static HRESULT WINAPI mp_qi(IVMRImagePresenter9 *T, REFIID i, void **o) { return map_qi(MAP_OF(T, pres), i, o); }
static ULONG WINAPI mp_add(IVMRImagePresenter9 *T) { return InterlockedIncrement(&MAP_OF(T, pres)->refs); }
static ULONG WINAPI mp_rel(IVMRImagePresenter9 *T) { return InterlockedDecrement(&MAP_OF(T, pres)->refs); }
static HRESULT WINAPI mp_start(IVMRImagePresenter9 *T, DWORD_PTR id) { (void)T; (void)id; return S_OK; }
static HRESULT WINAPI mp_stop(IVMRImagePresenter9 *T, DWORD_PTR id) { (void)T; (void)id; return S_OK; }
static HRESULT WINAPI mp_pres(IVMRImagePresenter9 *T, DWORD_PTR id, VMR9PresentationInfo *pi) {
    (void)id; (void)pi;
    MAP_OF(T, pres)->presented++;
    return S_OK;
}
static IVMRImagePresenter9Vtbl g_mp_vtbl = { mp_qi, mp_add, mp_rel, mp_start, mp_stop, mp_pres };

/* Minimal mock upstream IPin for ReceiveConnection */
typedef struct { IPin iface; LONG refs; } MockPin;
static HRESULT WINAPI mpin_qi(IPin *T, REFIID i, void **o) { if (IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &IID_IPin)) { *o = T; IPin_AddRef(T); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mpin_add(IPin *T) { return InterlockedIncrement(&((MockPin *)T)->refs); }
static ULONG WINAPI mpin_rel(IPin *T) { return InterlockedDecrement(&((MockPin *)T)->refs); }
static HRESULT WINAPI mpin_conn(IPin *T, IPin *p, const AM_MEDIA_TYPE *m) { (void)T;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mpin_rconn(IPin *T, IPin *p, const AM_MEDIA_TYPE *m) { (void)T;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mpin_disc(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI mpin_ct(IPin *T, IPin **p) { (void)T; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mpin_cmt(IPin *T, AM_MEDIA_TYPE *m) { (void)T;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mpin_qpi(IPin *T, PIN_INFO *pi) { (void)T; memset(pi, 0, sizeof(*pi)); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mpin_qdir(IPin *T, PIN_DIRECTION *d) { (void)T; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mpin_qid(IPin *T, LPWSTR *id) { (void)T; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qa(IPin *T, const AM_MEDIA_TYPE *m) { (void)T;(void)m; return S_OK; }
static HRESULT WINAPI mpin_emt(IPin *T, IEnumMediaTypes **e) { (void)T; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mpin_qic(IPin *T, IPin **p, ULONG *n) { (void)T;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI mpin_eos(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI mpin_bf(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI mpin_ef(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI mpin_ns(IPin *T, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)T;(void)a;(void)b;(void)r; return S_OK; }
static IPinVtbl g_mpin_vtbl = { mpin_qi, mpin_add, mpin_rel, mpin_conn, mpin_rconn, mpin_disc, mpin_ct, mpin_cmt, mpin_qpi, mpin_qdir, mpin_qid, mpin_qa, mpin_emt, mpin_qic, mpin_eos, mpin_bf, mpin_ef, mpin_ns };

static void run_vmr9_format_case(const char *label, const GUID *subtype, WORD bpp, LONG height,
                                 const BYTE *sample_bytes, LONG sample_len, D3DFORMAT override_fmt,
                                 BYTE *out_surf_bytes, size_t *out_surf_len, D3DFORMAT *out_surf_fmt)
{
    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr);
    CHECK(hr == S_OK && vmr, "VMR9 create (%s)", label);
    if (!vmr) return;

    IVMRFilterConfig9 *cfg = NULL;
    IVMRSurfaceAllocatorNotify9 *an = NULL;
    CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg) == S_OK, "cfg (%s)", label);
    CHECK(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Renderless) == S_OK, "renderless (%s)", label);
    CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRSurfaceAllocatorNotify9, (void **)&an) == S_OK, "an (%s)", label);

    MockDev dev = { g_mock_dev_vtbl, 1 };
    MockAP ap;
    memset(&ap, 0, sizeof(ap));
    ap.alloc.lpVtbl = &g_ma_vtbl;
    ap.pres.lpVtbl = &g_mp_vtbl;
    ap.refs = 1;
    ap.override_fmt = override_fmt;

    CHECK(IVMRSurfaceAllocatorNotify9_AdviseSurfaceAllocator(an, 1, &ap.alloc) == S_OK, "AdviseSA (%s)", label);
    CHECK(IVMRSurfaceAllocatorNotify9_SetD3DDevice(an, (IDirect3DDevice9 *)&dev, (HMONITOR)(uintptr_t)1) == S_OK, "SetD3DDevice (%s)", label);

    IEnumPins *ep = NULL;
    IPin *pin = NULL;
    ULONG fetched = 0;
    CHECK(IBaseFilter_EnumPins(vmr, &ep) == S_OK && IEnumPins_Next(ep, 1, &pin, &fetched) == S_OK && pin, "get VMR9 pin (%s)", label);
    IEnumPins_Release(ep);

    VIDEOINFOHEADER vih;
    memset(&vih, 0, sizeof(vih));
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = 4;
    vih.bmiHeader.biHeight = height;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = bpp;
    vih.bmiHeader.biSizeImage = (DWORD)sample_len;

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = *subtype;
    mt.formattype = FORMAT_VideoInfo;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = (ULONG)sample_len;
    mt.cbFormat = sizeof(vih);
    mt.pbFormat = (BYTE *)&vih;

    MockPin up = { { &g_mpin_vtbl }, 1 };
    CHECK(IPin_ReceiveConnection(pin, &up.iface, &mt) == S_OK, "ReceiveConnection (%s)", label);

    IMemInputPin *mip = NULL;
    IMemAllocator *alloc = NULL;
    CHECK(IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mip) == S_OK, "QI IMemInputPin (%s)", label);
    CHECK(IMemInputPin_GetAllocator(mip, &alloc) == S_OK && alloc, "GetAllocator (%s)", label);
    ALLOCATOR_PROPERTIES req = { 1, sample_len, 1, 0 }, act = { 0 };
    CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK, "SetProperties (%s)", label);
    CHECK(IMemInputPin_NotifyAllocator(mip, alloc, FALSE) == S_OK, "NotifyAllocator (%s)", label);
    CHECK(IMemAllocator_Commit(alloc) == S_OK, "Commit (%s)", label);
    CHECK(IBaseFilter_Run(vmr, 0) == S_OK, "Run (%s)", label);

    IMediaSample *samp = NULL;
    CHECK(IMemAllocator_GetBuffer(alloc, &samp, NULL, NULL, 0) == S_OK && samp, "GetBuffer (%s)", label);
    BYTE *ptr = NULL;
    CHECK(IMediaSample_GetPointer(samp, &ptr) == S_OK && ptr, "GetPointer (%s)", label);
    memcpy(ptr, sample_bytes, (size_t)sample_len);
    IMediaSample_SetActualDataLength(samp, sample_len);
    CHECK(IMemInputPin_Receive(mip, samp) == S_OK, "Receive (%s)", label);
    IMediaSample_Release(samp);

    CHECK(ap.presented >= 1 && ap.surf != NULL && ap.surf->lock_count >= 1,
          "VMR9 (%s) presented=%d lock_count=%d", label, ap.presented, ap.surf ? ap.surf->lock_count : -1);
    if (ap.surf) {
        size_t copy_n = ap.surf->bits_size < *out_surf_len ? ap.surf->bits_size : *out_surf_len;
        memcpy(out_surf_bytes, ap.surf->bits, copy_n);
        *out_surf_len = copy_n;
        *out_surf_fmt = ap.surf->desc.Format;
    }

    IBaseFilter_Stop(vmr);
    IMemAllocator_Decommit(alloc);
    IMemAllocator_Release(alloc);
    IMemInputPin_Release(mip);
    IPin_Disconnect(pin);
    IPin_Release(pin);
    IVMRSurfaceAllocatorNotify9_Release(an);
    IVMRFilterConfig9_Release(cfg);
    IBaseFilter_Release(vmr);
}

/* Minimal VMR-7 Renderless mock (DD7 surface + IVMRSurfaceAllocator + IVMRImagePresenter) [SIB5B-1] */
typedef struct { DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask; } DDPF7_;
typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } DDSCAPS2_7_;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ddck1[2], ddck2[2], ddck3[2], ddck4[2];
    DDPF7_ ddpfPixelFormat;
    DDSCAPS2_7_ ddsCaps;
    DWORD dwTextureStage;
} DDSD2_7_;

typedef struct MockDD7Surf {
    const void *vtbl;
    LONG refs;
    DWORD w, h, fourcc;
    LONG pitch;
    BYTE bits[64];
    int locked;
    int unlocked;
    int null_surface;
} MockDD7Surf;

static HRESULT WINAPI dd7_qi(void *T, REFIID i, void **o) { (void)i; *o = T; InterlockedIncrement(&((MockDD7Surf *)T)->refs); return S_OK; }
static ULONG WINAPI dd7_add(void *T) { return InterlockedIncrement(&((MockDD7Surf *)T)->refs); }
static ULONG WINAPI dd7_rel(void *T) { return InterlockedDecrement(&((MockDD7Surf *)T)->refs); }
static HRESULT WINAPI dd7_stub(void *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI dd7_lock(void *T, RECT *rc, DDSD2_7_ *sd, DWORD fl, HANDLE ev) {
    (void)rc; (void)fl; (void)ev;
    MockDD7Surf *s = (MockDD7Surf *)T;
    s->locked++;
    sd->dwWidth = s->w;
    sd->dwHeight = s->h;
    sd->lPitch = s->pitch;
    sd->lpSurface = s->null_surface ? NULL : s->bits;
    sd->ddpfPixelFormat.dwSize = sizeof(sd->ddpfPixelFormat);
    sd->ddpfPixelFormat.dwFlags = 0x00000004u; /* DDPF_FOURCC */
    sd->ddpfPixelFormat.dwFourCC = s->fourcc;
    return S_OK;
}
static HRESULT WINAPI dd7_unlock(void *T, RECT *rc) { (void)rc; ((MockDD7Surf *)T)->unlocked++; return S_OK; }

static const void *g_dd7_vtbl[33] = {
    (const void *)dd7_qi, (const void *)dd7_add, (const void *)dd7_rel,
    (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub,
    (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub,
    (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub,
    (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub,
    (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_lock, (const void *)dd7_stub, (const void *)dd7_stub,
    (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_stub, (const void *)dd7_unlock
};

static const GUID k_IID_IVMRFilterConfig7 = { 0x9e5530c5, 0x7034, 0x48b4, { 0xbb,0x46,0x0b,0x8a,0x6e,0xfc,0x8e,0x36 } };
static const GUID k_IID_IVMRSurfaceAllocatorNotify7 = { 0xaada05a8, 0x5a4e, 0x4729, { 0xaf,0x0b,0xce,0xa2,0x7a,0xed,0x51,0xe2 } };
static const GUID k_IID_IVMRImagePresenter7 = { 0xce704fe7, 0xe71e, 0x41fb, { 0xba,0xa2,0xc4,0x40,0x3e,0x11,0x82,0xf5 } };

typedef struct MockAP7 {
    const void *alloc_vtbl;
    const void *pres_vtbl;
    LONG refs;
    MockDD7Surf surf;
    int presented;
} MockAP7;

static HRESULT ap7_qi(MockAP7 *a, REFIID iid, void **o) {
    if (IsEqualGUID(iid, &IID_IUnknown)) *o = &a->alloc_vtbl;
    else if (IsEqualGUID(iid, &k_IID_IVMRImagePresenter7)) *o = &a->pres_vtbl;
    else { *o = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&a->refs);
    return S_OK;
}
static HRESULT WINAPI a7_qi(void *T, REFIID i, void **o) { return ap7_qi((MockAP7 *)T, i, o); }
static ULONG WINAPI a7_add(void *T) { return InterlockedIncrement(&((MockAP7 *)T)->refs); }
static ULONG WINAPI a7_rel(void *T) { return InterlockedDecrement(&((MockAP7 *)T)->refs); }
static HRESULT WINAPI a7_alloc(void *T, DWORD_PTR id, void *info, DWORD *n, void **s) {
    (void)id; (void)info;
    MockAP7 *a = (MockAP7 *)T;
    *n = 1;
    *s = &a->surf;
    InterlockedIncrement(&a->surf.refs);
    return S_OK;
}
static HRESULT WINAPI a7_free(void *T, DWORD_PTR id) { (void)T; (void)id; return S_OK; }
static HRESULT WINAPI a7_prep(void *T, DWORD_PTR id, void *s, DWORD fl) { (void)T; (void)id; (void)s; (void)fl; return S_OK; }
static HRESULT WINAPI a7_adv(void *T, void *n) { (void)T; (void)n; return S_OK; }
static const void *g_a7_vtbl[] = { (const void *)a7_qi, (const void *)a7_add, (const void *)a7_rel, (const void *)a7_alloc, (const void *)a7_free, (const void *)a7_prep, (const void *)a7_adv };

static MockAP7 *ap7_from_pres(void *T) { return (MockAP7 *)((char *)T - offsetof(MockAP7, pres_vtbl)); }
static HRESULT WINAPI p7_qi(void *T, REFIID i, void **o) { return ap7_qi(ap7_from_pres(T), i, o); }
static ULONG WINAPI p7_add(void *T) { return InterlockedIncrement(&ap7_from_pres(T)->refs); }
static ULONG WINAPI p7_rel(void *T) { return InterlockedDecrement(&ap7_from_pres(T)->refs); }
static HRESULT WINAPI p7_start(void *T, DWORD_PTR id) { (void)T; (void)id; return S_OK; }
static HRESULT WINAPI p7_stop(void *T, DWORD_PTR id) { (void)T; (void)id; return S_OK; }
static HRESULT WINAPI p7_pres(void *T, DWORD_PTR id, void *pi) { (void)id; (void)pi; ap7_from_pres(T)->presented++; return S_OK; }
static const void *g_p7_vtbl[] = { (const void *)p7_qi, (const void *)p7_add, (const void *)p7_rel, (const void *)p7_start, (const void *)p7_stop, (const void *)p7_pres };

typedef HRESULT (WINAPI *pVmr7SetMode_t)(void *, DWORD);
typedef HRESULT (WINAPI *pVmr7AdviseSA_t)(void *, DWORD_PTR, void *);

static void test_vmr7_renderless_sib5b_1(void)
{
    static const GUID sub_yuy2 = { 0x32595559, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
    IBaseFilter *vmr7 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoMixingRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr7);
    CHECK(hr == S_OK && vmr7, "SIB5B-1 create VMR-7");
    if (!vmr7) return;

    IUnknown *cfg = NULL, *an = NULL;
    CHECK(IBaseFilter_QueryInterface(vmr7, &k_IID_IVMRFilterConfig7, (void **)&cfg) == S_OK && cfg, "SIB5B-1 QI IVMRFilterConfig");
    if (cfg) {
        /* IVMRFilterConfig::SetRenderingMode is vtable slot 8 (after QI,AddRef,Release,SetImageCompositor,SetNumberOfStreams,GetNumberOfStreams,SetRenderingPrefs,GetRenderingPrefs) */
        void **vt = *(void ***)cfg;
        CHECK(((pVmr7SetMode_t)vt[8])(cfg, 4 /* VMRMode_Renderless */) == S_OK, "SIB5B-1 VMR7 SetRenderingMode(Renderless)");
    }
    CHECK(IBaseFilter_QueryInterface(vmr7, &k_IID_IVMRSurfaceAllocatorNotify7, (void **)&an) == S_OK && an, "SIB5B-1 QI IVMRSurfaceAllocatorNotify");

    MockAP7 ap;
    memset(&ap, 0, sizeof(ap));
    ap.alloc_vtbl = g_a7_vtbl;
    ap.pres_vtbl = g_p7_vtbl;
    ap.refs = 1;
    ap.surf.vtbl = g_dd7_vtbl;
    ap.surf.refs = 1;
    ap.surf.w = 4; ap.surf.h = 4; ap.surf.pitch = 8;
    ap.surf.fourcc = MAKEFOURCC('Y','U','Y','2');

    if (an) {
        void **vt = *(void ***)an;
        /* IVMRSurfaceAllocatorNotify::AdviseSurfaceAllocator is vtable slot 3 */
        CHECK(((pVmr7AdviseSA_t)vt[3])(an, 1, &ap.alloc_vtbl) == S_OK, "SIB5B-1 VMR7 AdviseSurfaceAllocator");
    }

    IEnumPins *ep = NULL; IPin *pin = NULL; ULONG fetched = 0;
    CHECK(IBaseFilter_EnumPins(vmr7, &ep) == S_OK && IEnumPins_Next(ep, 1, &pin, &fetched) == S_OK && pin, "SIB5B-1 VMR7 pin");
    if (ep) IEnumPins_Release(ep);
    if (pin) {
        BYTE yuy2[32];
        for (int i = 0; i < 32; i++) yuy2[i] = (BYTE)(0x33 + i);
        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 4;
        vih.bmiHeader.biHeight = 4;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 16;
        vih.bmiHeader.biCompression = MAKEFOURCC('Y','U','Y','2');
        vih.bmiHeader.biSizeImage = sizeof(yuy2);
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = sub_yuy2;
        mt.formattype = FORMAT_VideoInfo;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = sizeof(yuy2);
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;

        MockPin up = { { &g_mpin_vtbl }, 1 };
        CHECK(IPin_ReceiveConnection(pin, &up.iface, &mt) == S_OK, "SIB5B-1 VMR7 ReceiveConnection YUY2");
        IMemInputPin *mip = NULL; IMemAllocator *alloc = NULL;
        CHECK(IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mip) == S_OK, "SIB5B-1 VMR7 IMemInputPin");
        CHECK(IMemInputPin_GetAllocator(mip, &alloc) == S_OK && alloc, "SIB5B-1 VMR7 GetAllocator");
        ALLOCATOR_PROPERTIES req = { 1, sizeof(yuy2), 1, 0 }, act = { 0 };
        CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK, "SIB5B-1 VMR7 SetProperties");
        CHECK(IMemInputPin_NotifyAllocator(mip, alloc, FALSE) == S_OK, "SIB5B-1 VMR7 NotifyAllocator");
        CHECK(IMemAllocator_Commit(alloc) == S_OK, "SIB5B-1 VMR7 Commit");
        CHECK(IBaseFilter_Run(vmr7, 0) == S_OK, "SIB5B-1 VMR7 Run");

        IMediaSample *samp = NULL; BYTE *ptr = NULL;
        CHECK(IMemAllocator_GetBuffer(alloc, &samp, NULL, NULL, 0) == S_OK && samp, "SIB5B-1 VMR7 GetBuffer");
        CHECK(IMediaSample_GetPointer(samp, &ptr) == S_OK && ptr, "SIB5B-1 VMR7 GetPointer");
        memcpy(ptr, yuy2, sizeof(yuy2));
        IMediaSample_SetActualDataLength(samp, sizeof(yuy2));
        CHECK(IMemInputPin_Receive(mip, samp) == S_OK, "SIB5B-1 VMR7 Receive");
        IMediaSample_Release(samp);

        CHECK(ap.presented >= 1 && ap.surf.locked >= 1 && ap.surf.unlocked >= 1 && memcmp(ap.surf.bits, yuy2, 32) == 0,
              "SIB5B-1 VMR7 present7 DD7 Lock/Unlock uploaded YUY2 exact (pres=%d lock=%d unl=%d b0=0x%02x)",
              ap.presented, ap.surf.locked, ap.surf.unlocked, ap.surf.bits[0]);

        /* Review #5: Lock returning S_OK with lpSurface == NULL must still call Unlock */
        ap.surf.null_surface = 1;
        CHECK(IMemAllocator_GetBuffer(alloc, &samp, NULL, NULL, 0) == S_OK && samp, "rev5 VMR7 GetBuffer 2");
        CHECK(IMediaSample_GetPointer(samp, &ptr) == S_OK && ptr, "rev5 VMR7 GetPointer 2");
        memcpy(ptr, yuy2, sizeof(yuy2));
        IMediaSample_SetActualDataLength(samp, sizeof(yuy2));
        CHECK(IMemInputPin_Receive(mip, samp) == S_OK, "rev5 VMR7 Receive 2");
        IMediaSample_Release(samp);
        CHECK(ap.surf.locked == ap.surf.unlocked && ap.surf.unlocked >= 2,
              "rev5 VMR7 present7 calls Unlock even when lpSurface==NULL (lock=%d unl=%d)", ap.surf.locked, ap.surf.unlocked);

        IBaseFilter_Stop(vmr7);
        IMemAllocator_Decommit(alloc);
        IMemAllocator_Release(alloc);
        IMemInputPin_Release(mip);
        IPin_Disconnect(pin);
        IPin_Release(pin);
    }
    if (an) IUnknown_Release(an);
    if (cfg) IUnknown_Release(cfg);
    IBaseFilter_Release(vmr7);
}

static void test_dshow_vmr9_reg4_1(void)
{
    static const GUID sub_nv12 = { 0x3231564E, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
    static const GUID sub_yv12 = { 0x32315659, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
    static const GUID sub_yuy2 = { 0x32595559, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

    BYTE out[128];
    size_t out_len;
    D3DFORMAT fmt;

    /* 1. NV12 4x4 direct upload (16B Y + 8B UV = 24B) */
    BYTE nv12[24];
    for (int i = 0; i < 16; i++) nv12[i] = (BYTE)(0xA0 + i);
    for (int i = 0; i < 8; i++) nv12[16 + i] = (BYTE)(0x40 + i);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("NV12", &sub_nv12, 12, 4, nv12, sizeof(nv12), 0, out, &out_len, &fmt);
    CHECK(fmt == MAKEFOURCC('N','V','1','2') && out_len == 24 && memcmp(out, nv12, 24) == 0,
          "VMR9 NV12 direct upload exact fmt=0x%x out[0]=0x%02x out[16]=0x%02x", (unsigned)fmt, out[0], out[16]);

    /* 2. YV12 4x4 direct upload (16B Y + 4B V + 4B U = 24B) + odd-height 4x3 (12B Y + 4B V + 4B U = 20B, no V/U overlap) */
    BYTE yv12[24];
    for (int i = 0; i < 16; i++) yv12[i] = (BYTE)(0xB0 + i);
    for (int i = 0; i < 4; i++) yv12[16 + i] = (BYTE)(0x50 + i);
    for (int i = 0; i < 4; i++) yv12[20 + i] = (BYTE)(0x60 + i);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("YV12", &sub_yv12, 12, 4, yv12, sizeof(yv12), 0, out, &out_len, &fmt);
    CHECK(fmt == MAKEFOURCC('Y','V','1','2') && out_len == 24 && memcmp(out, yv12, 24) == 0,
          "VMR9 YV12 direct upload exact");

    BYTE yv12_odd[20];
    for (int i = 0; i < 12; i++) yv12_odd[i] = (BYTE)(0xC0 + i);
    for (int i = 0; i < 4; i++) yv12_odd[12 + i] = (BYTE)(0x70 + i);
    for (int i = 0; i < 4; i++) yv12_odd[16 + i] = (BYTE)(0x80 + i);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("YV12-odd4x3", &sub_yv12, 12, 3, yv12_odd, sizeof(yv12_odd), 0, out, &out_len, &fmt);
    CHECK(fmt == MAKEFOURCC('Y','V','1','2') && out_len == 20 && memcmp(out, yv12_odd, 20) == 0,
          "VMR9 YV12 odd-height 4x3 V/U planes exact (v2=0x%02x u0=0x%02x)", out[14], out[16]);

    /* 3. YUY2 4x4 direct upload (32B) */
    BYTE yuy2[32];
    for (int i = 0; i < 32; i++) yuy2[i] = (BYTE)(0x21 + i);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("YUY2", &sub_yuy2, 16, 4, yuy2, sizeof(yuy2), 0, out, &out_len, &fmt);
    CHECK(fmt == MAKEFOURCC('Y','U','Y','2') && out_len == 32 && memcmp(out, yuy2, 32) == 0,
          "VMR9 YUY2 direct upload exact");

    /* 4. RGB24 4x4 bottom-up DIB -> top-down D3DFMT_R8G8B8 upload (48B) */
    BYTE rgb24[48];
    for (int y = 0; y < 4; y++)
        for (int x = 0; x < 12; x++)
            rgb24[y * 12 + x] = (BYTE)(0x10 + y * 0x20 + x);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("RGB24", &MEDIASUBTYPE_RGB24, 24, 4, rgb24, sizeof(rgb24), 0, out, &out_len, &fmt);
    /* Top row in surface (y=0) must be bottom row of DIB (y=3 -> 0x70..) */
    CHECK(fmt == D3DFMT_R8G8B8 && out[0] == 0x70 && out[36] == 0x10,
          "VMR9 RGB24 bottom-up->top-down exact out[0]=0x%02x out[36]=0x%02x", out[0], out[36]);

    /* 5. RGB565 4x4 top-down (biHeight=-4) -> D3DFMT_R5G6B5 upload (32B) */
    BYTE rgb565[32];
    for (int i = 0; i < 32; i++) rgb565[i] = (BYTE)(0x42 + i);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("RGB565", &MEDIASUBTYPE_RGB565, 16, -4, rgb565, sizeof(rgb565), 0, out, &out_len, &fmt);
    CHECK(fmt == D3DFMT_R5G6B5 && out_len == 32 && memcmp(out, rgb565, 32) == 0,
          "VMR9 RGB565 direct upload exact");

    /* 6. NV12 -> custom allocator override to D3DFMT_X8R8G8B8 (YUV->BGRA conversion, white Y=235, U=128, V=128) */
    BYTE nv12_white[24];
    memset(nv12_white, 235, 16);
    memset(nv12_white + 16, 128, 8);
    memset(out, 0, sizeof(out)); out_len = sizeof(out); fmt = 0;
    run_vmr9_format_case("NV12->X8R8G8B8", &sub_nv12, 12, 4, nv12_white, sizeof(nv12_white), D3DFMT_X8R8G8B8, out, &out_len, &fmt);
    CHECK(fmt == D3DFMT_X8R8G8B8 && out[0] >= 250 && out[1] >= 250 && out[2] >= 250 && out[3] == 0xFF,
          "VMR9 NV12->X8R8G8B8 YUV->BGRA non-black white BGRA=(%u,%u,%u,%u)", out[0], out[1], out[2], out[3]);

    /* [SIB5B-2] VMR-7 must reject compressed MJPG even with biBitCount=24 or 0 */
    {
        static const GUID sub_mjpg = { 0x47504A4D, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
        IBaseFilter *vmr7 = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_VideoMixingRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr7);
        CHECK(hr == S_OK && vmr7, "SIB5B-2 create VMR-7");
        if (vmr7) {
            IEnumPins *ep = NULL; IPin *pin = NULL; ULONG f = 0;
            CHECK(IBaseFilter_EnumPins(vmr7, &ep) == S_OK && IEnumPins_Next(ep, 1, &pin, &f) == S_OK && pin, "SIB5B-2 VMR-7 pin");
            if (ep) IEnumPins_Release(ep);
            if (pin) {
                VIDEOINFOHEADER vih;
                memset(&vih, 0, sizeof(vih));
                vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                vih.bmiHeader.biWidth = 64;
                vih.bmiHeader.biHeight = 64;
                vih.bmiHeader.biPlanes = 1;
                vih.bmiHeader.biBitCount = 24;
                vih.bmiHeader.biCompression = MAKEFOURCC('M','J','P','G');
                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof(mt));
                mt.majortype = MEDIATYPE_Video;
                mt.subtype = sub_mjpg;
                mt.formattype = FORMAT_VideoInfo;
                mt.cbFormat = sizeof(vih);
                mt.pbFormat = (BYTE *)&vih;
                CHECK(IPin_QueryAccept(pin, &mt) != S_OK, "SIB5B-2 VMR-7 rejects MJPG bpp=24");
                vih.bmiHeader.biBitCount = 0;
                CHECK(IPin_QueryAccept(pin, &mt) != S_OK, "SIB5B-2 VMR-7 rejects MJPG bpp=0");
                IPin_Release(pin);
            }
            IBaseFilter_Release(vmr7);
        }
    }

    /* [SIB5B-1] VMR-7 Renderless present7() uploads pixels via DD7 Lock/Unlock */
    test_vmr7_renderless_sib5b_1();

    /* [SIB5B-3] AudioRenderer (CLSID_DSoundRender) accepts 6-ch WAVE_FORMAT_EXTENSIBLE PCM */
    {
        static const GUID k_sub_pcm = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
        typedef struct {
            WAVEFORMATEX Format;
            WORD wValidBitsPerSample;
            DWORD dwChannelMask;
            GUID SubFormat;
        } WFE_;
        IBaseFilter *aud = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&aud);
        CHECK(hr == S_OK && aud, "SIB5B-3 create CLSID_DSoundRender");
        if (aud) {
            IEnumPins *ep = NULL; IPin *pin = NULL; ULONG f = 0;
            CHECK(IBaseFilter_EnumPins(aud, &ep) == S_OK && IEnumPins_Next(ep, 1, &pin, &f) == S_OK && pin, "SIB5B-3 audio pin");
            if (ep) IEnumPins_Release(ep);
            if (pin) {
                WFE_ wfe;
                memset(&wfe, 0, sizeof(wfe));
                wfe.Format.wFormatTag = 0xFFFE; /* WAVE_FORMAT_EXTENSIBLE */
                wfe.Format.nChannels = 6;
                wfe.Format.nSamplesPerSec = 48000;
                wfe.Format.wBitsPerSample = 16;
                wfe.Format.nBlockAlign = 12;
                wfe.Format.nAvgBytesPerSec = 48000 * 12;
                wfe.Format.cbSize = 22;
                wfe.wValidBitsPerSample = 16;
                wfe.dwChannelMask = 0x3F; /* 5.1 */
                wfe.SubFormat = k_sub_pcm;
                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof(mt));
                mt.majortype = MEDIATYPE_Audio;
                mt.subtype = MEDIASUBTYPE_PCM;
                mt.formattype = FORMAT_WaveFormatEx;
                mt.bFixedSizeSamples = TRUE;
                mt.lSampleSize = 12;
                mt.cbFormat = sizeof(wfe);
                mt.pbFormat = (BYTE *)&wfe;
                CHECK(IPin_QueryAccept(pin, &mt) == S_OK, "SIB5B-3 DSoundRender QueryAccept 6ch WAVE_FORMAT_EXTENSIBLE");
                MockPin up = { { &g_mpin_vtbl }, 1 };
                CHECK(IPin_ReceiveConnection(pin, &up.iface, &mt) == S_OK, "SIB5B-3 DSoundRender ReceiveConnection 6ch WAVE_FORMAT_EXTENSIBLE");
                IPin_Disconnect(pin);
                IPin_Release(pin);
            }
            IBaseFilter_Release(aud);
        }
    }
}

/* ================================================================== 6. file.cpp siblings */

static void test_file_siblings(const char *self_exe)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    DWORD pid = GetCurrentProcessId();

    /* [SIB3-C2] MAXIMUM_ALLOWED on existing writable and read-only files */
    snprintf(path, sizeof(path), "%sw1349_maxallow_%lu.bin", dir, (unsigned long)pid);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create maxallow file");
    DWORD n = 0;
    WriteFile(f, "INIT", 4, &n, NULL);
    CloseHandle(f);

    /* Writable file + MAXIMUM_ALLOWED -> both ReadFile and WriteFile succeed */
    f = CreateFileA(path, MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "MAXIMUM_ALLOWED writable open");
    if (f != INVALID_HANDLE_VALUE) {
        char rb[8] = { 0 };
        CHECK(ReadFile(f, rb, 4, &n, NULL) && n == 4 && memcmp(rb, "INIT", 4) == 0, "MAXIMUM_ALLOWED read");
        CHECK(WriteFile(f, "TAIL", 4, &n, NULL) && n == 4, "MAXIMUM_ALLOWED write on writable file err=%lu", (unsigned long)GetLastError());
        CloseHandle(f);
    }

    /* Read-only file + MAXIMUM_ALLOWED -> open succeeds, ReadFile succeeds, WriteFile fails ACCESS_DENIED */
    CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_READONLY), "set READONLY");
    f = CreateFileA(path, MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "MAXIMUM_ALLOWED readonly open succeeds err=%lu", (unsigned long)GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        char rb[16] = { 0 };
        CHECK(ReadFile(f, rb, 8, &n, NULL) && n == 8 && memcmp(rb, "INITTAIL", 8) == 0, "MAXIMUM_ALLOWED readonly read");
        CHECK(!WriteFile(f, "NO", 2, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "MAXIMUM_ALLOWED readonly write -> ACCESS_DENIED err=%lu", (unsigned long)GetLastError());
        CloseHandle(f);
    }
    /* Read-only file + MAXIMUM_ALLOWED + OPEN_ALWAYS also falls back to O_RDONLY with ERROR_ALREADY_EXISTS */
    f = CreateFileA(path, MAXIMUM_ALLOWED, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS,
          "MAXIMUM_ALLOWED OPEN_ALWAYS readonly open succeeds err=%lu", (unsigned long)GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        char rb[16] = { 0 };
        CHECK(ReadFile(f, rb, 8, &n, NULL) && n == 8 && memcmp(rb, "INITTAIL", 8) == 0, "MAXIMUM_ALLOWED OPEN_ALWAYS readonly read");
        CHECK(!WriteFile(f, "NO", 2, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "MAXIMUM_ALLOWED OPEN_ALWAYS readonly write -> ACCESS_DENIED err=%lu", (unsigned long)GetLastError());
        CloseHandle(f);
    }
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(path);

    /* [SIB3-A6] FILE_APPEND_DATA + FILE_FLAG_NO_BUFFERING + ReadFileEx/WriteFileEx */
    snprintf(path, sizeof(path), "%sw1349_append_nb_%lu.bin", dir, (unsigned long)pid);
    f = CreateFileA(path, FILE_READ_DATA | FILE_APPEND_DATA, 0, NULL, CREATE_ALWAYS,
                    FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create append+nobuf file");
    if (f != INVALID_HANDLE_VALUE) {
        BYTE sec[512], sec2[512], rsec[512];
        memset(sec, 'A', sizeof(sec));
        memset(sec2, 'B', sizeof(sec2));
        memset(rsec, 0, sizeof(rsec));

        /* Misaligned length (100 bytes) must fail ERROR_INVALID_PARAMETER */
        ExCtx badw;
        memset(&badw, 0, sizeof(badw));
        CHECK(!WriteFileEx(f, sec, 100, &badw.ov, pipe_ex_cb) && GetLastError() == ERROR_INVALID_PARAMETER,
              "append+nobuf misaligned len -> INVALID_PARAMETER err=%lu", (unsigned long)GetLastError());

        /* Aligned 512B WriteFileEx even with unaligned ov.Offset=7 succeeds (FILE_APPEND_DATA appends at EOF=0) */
        ExCtx w1, w2, r1;
        memset(&w1, 0, sizeof(w1)); w1.ov.Offset = 7;
        CHECK(WriteFileEx(f, sec, 512, &w1.ov, pipe_ex_cb), "append+nobuf WriteFileEx 1 err=%lu", (unsigned long)GetLastError());
        for (int i = 0; i < 10 && !w1.fired; i++) SleepEx(50, TRUE);
        CHECK(w1.fired == 1 && w1.err == 0 && w1.bytes == 512, "append+nobuf WriteFileEx 1 APC");

        memset(&w2, 0, sizeof(w2)); w2.ov.Offset = 13;
        CHECK(WriteFileEx(f, sec2, 512, &w2.ov, pipe_ex_cb), "append+nobuf WriteFileEx 2 err=%lu", (unsigned long)GetLastError());
        for (int i = 0; i < 10 && !w2.fired; i++) SleepEx(50, TRUE);
        CHECK(w2.fired == 1 && w2.err == 0 && w2.bytes == 512, "append+nobuf WriteFileEx 2 APC");

        /* ReadFileEx at Offset=512 reads second sector ('B') and honors ov.Offset */
        memset(&r1, 0, sizeof(r1)); r1.ov.Offset = 512;
        CHECK(ReadFileEx(f, rsec, 512, &r1.ov, pipe_ex_cb), "append+nobuf ReadFileEx at 512 err=%lu", (unsigned long)GetLastError());
        for (int i = 0; i < 10 && !r1.fired; i++) SleepEx(50, TRUE);
        CHECK(r1.fired == 1 && r1.err == 0 && r1.bytes == 512 && rsec[0] == 'B' && rsec[511] == 'B',
              "append+nobuf ReadFileEx offset=512 got 'B' (fired=%d bytes=%lu b0=%c)", r1.fired, (unsigned long)r1.bytes, rsec[0]);
        CloseHandle(f);
    }
    DeleteFileA(path);

    /* [SIB-IO5] NUL EOF with OVERLAPPED does NOT set STATUS_PIPE_BROKEN (0xC000014B) */
    HANDLE nul = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(nul != INVALID_HANDLE_VALUE, "open NUL");
    if (nul != INVALID_HANDLE_VALUE) {
        OVERLAPPED nov;
        memset(&nov, 0, sizeof(nov));
        nov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        char b[8];
        DWORD rd = 99;
        BOOL ok = ReadFile(nul, b, sizeof(b), &rd, &nov);
        CHECK(nov.Internal != (ULONG_PTR)0xC000014Bu,
              "NUL EOF must not complete with STATUS_PIPE_BROKEN (ok=%d Internal=0x%lx)", ok, (unsigned long)nov.Internal);
        CloseHandle(nov.hEvent);
        CloseHandle(nul);
    }

    /* [SIB3-A7] fd <= 2 (stdout redirected to anonymous pipe) honors CancelSynchronousIo */
    HANDLE pr = NULL, pw = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    CHECK(CreatePipe(&pr, &pw, &sa, 4096), "CreatePipe for stdout cancel");
    SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = pw;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-stdout-cancel", self_exe);
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(pw);
    CHECK(spawned, "spawn child-stdout-cancel");
    if (spawned) {
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child-stdout-cancel exited");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "SIB3-A7 stdout pipe CancelSynchronousIo exit=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(pr);
}

/* ================================================================== 7. httpapi [SIB3-A4] & ntdll_sysinfo [SIB3-B8] */

typedef struct {
    USHORT MajorVersion;
    USHORT MinorVersion;
} HTTPAPI_VER_;

typedef ULONG (WINAPI *pHttpInitialize_t)(HTTPAPI_VER_, ULONG, void *);
typedef ULONG (WINAPI *pHttpTerminate_t)(ULONG, void *);
typedef ULONG (WINAPI *pHttpCreateHttpHandle_t)(HANDLE *, ULONG);
typedef ULONG (WINAPI *pHttpReceiveHttpRequest_t)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, LPOVERLAPPED);

typedef struct {
    pHttpReceiveHttpRequest_t fn;
    HANDLE q;
    volatile LONG entered;
    ULONG rc;
} HttpCancelCtx;

static DWORD WINAPI http_recv_thread(void *arg)
{
    HttpCancelCtx *c = (HttpCancelCtx *)arg;
    BYTE buf[4096];
    ULONG got = 0;
    InterlockedExchange(&c->entered, 1);
    c->rc = c->fn(c->q, 0, 0, buf, sizeof(buf), &got, NULL);
    return 0;
}

static DWORD WINAPI cpuset_dummy_thread(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 2000);
    return 0;
}

static void test_httpapi_and_cpusets(void)
{
    /* [SIB3-A4] CancelSynchronousIo wakes blocking HttpReceiveHttpRequest */
    HMODULE hHttp = LoadLibraryA("httpapi.dll");
    CHECK(hHttp != NULL, "LoadLibrary(httpapi.dll)");
    if (hHttp) {
        pHttpInitialize_t pInit = (pHttpInitialize_t)GetProcAddress(hHttp, "HttpInitialize");
        pHttpTerminate_t pTerm = (pHttpTerminate_t)GetProcAddress(hHttp, "HttpTerminate");
        pHttpCreateHttpHandle_t pCreate = (pHttpCreateHttpHandle_t)GetProcAddress(hHttp, "HttpCreateHttpHandle");
        pHttpReceiveHttpRequest_t pRecv = (pHttpReceiveHttpRequest_t)GetProcAddress(hHttp, "HttpReceiveHttpRequest");
        CHECK(pInit && pTerm && pCreate && pRecv, "httpapi exports");
        if (pInit && pTerm && pCreate && pRecv) {
            HTTPAPI_VER_ ver = { 1, 0 };
            CHECK(pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpInitialize");
            HANDLE q = NULL;
            CHECK(pCreate(&q, 0) == NO_ERROR && q, "HttpCreateHttpHandle");
            if (q) {
                HttpCancelCtx hctx = { pRecv, q, 0, 0xDEADBEEF };
                HANDLE th = CreateThread(NULL, 0, http_recv_thread, &hctx, 0, NULL);
                while (!InterlockedCompareExchange(&hctx.entered, 0, 0)) Sleep(5);
                Sleep(40);
                CHECK(CancelSynchronousIo(th), "CancelSynchronousIo(http_recv_thread) err=%lu", (unsigned long)GetLastError());
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "HttpReceiveHttpRequest unblocked on CancelSynchronousIo");
                CHECK(hctx.rc == ERROR_OPERATION_ABORTED, "HttpReceiveHttpRequest rc=%lu (want ERROR_OPERATION_ABORTED)", (unsigned long)hctx.rc);
                CloseHandle(th);
                CloseHandle(q);
            }
            pTerm(1, NULL);
        }
        FreeLibrary(hHttp);
    }

    /* [SIB3-B8] SetThreadSelectedCpuSets / GetThreadSelectedCpuSets keyed by serial */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *pSetCpu_t)(HANDLE, const ULONG *, ULONG);
    typedef BOOL (WINAPI *pGetCpu_t)(HANDLE, ULONG *, ULONG, ULONG *);
    pSetCpu_t pSetCpu = (pSetCpu_t)GetProcAddress(hk32, "SetThreadSelectedCpuSets");
    pGetCpu_t pGetCpu = (pGetCpu_t)GetProcAddress(hk32, "GetThreadSelectedCpuSets");
    CHECK(pSetCpu && pGetCpu, "Set/GetThreadSelectedCpuSets exports");
    if (pSetCpu && pGetCpu) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE t1 = CreateThread(NULL, 0, cpuset_dummy_thread, ev, 0, NULL);
        ULONG id = 0x100, out[4] = { 0 }, req = 99;
        CHECK(pSetCpu(t1, &id, 1), "SetThreadSelectedCpuSets t1");
        CHECK(pGetCpu(t1, out, 4, &req) && req == 1 && out[0] == 0x100, "GetThreadSelectedCpuSets t1 == 0x100");
        SetEvent(ev);
        WaitForSingleObject(t1, 2000);
        CloseHandle(t1);

        ResetEvent(ev);
        HANDLE t2 = CreateThread(NULL, 0, cpuset_dummy_thread, ev, 0, NULL);
        req = 99;
        CHECK(pGetCpu(t2, out, 4, &req) && req == 0, "fresh thread t2 has empty CpuSets (req=%lu)", (unsigned long)req);
        SetEvent(ev);
        WaitForSingleObject(t2, 2000);
        CloseHandle(t2);
        CloseHandle(ev);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--child-pipe") == 0)
        return run_child_pipe(argv[2], argv[3]);
    if (argc >= 3 && strcmp(argv[1], "--child-tcp") == 0)
        return run_child_tcp(atoi(argv[2]));
    if (argc >= 2 && strcmp(argv[1], "--child-stdout-cancel") == 0)
        return run_child_stdout_cancel();

    char self_exe[MAX_PATH];
    GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_pipe_reg1_2();
    test_pipe_siblings(self_exe);
    test_ws2_reg3_1_and_sib3_a9(self_exe);
    test_urlmon_reg3_2();
    test_dshow_vmr9_reg4_1();
    test_file_siblings(self_exe);
    test_httpapi_and_cpusets();

    CoUninitialize();

    if (g_fails == 0) {
        printf("WAVE_1349_REG_PIPE_NET_DSHOW OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "WAVE_1349_REG_PIPE_NET_DSHOW FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
