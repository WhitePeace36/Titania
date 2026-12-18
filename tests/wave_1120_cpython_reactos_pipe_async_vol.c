/* Wave 1120: Live Win11 26100 ReactOS (ws2_32:WSAAsync, kernel32:Pipes) + CPython 3.13
 * (test_asyncio pipe_overlapped/stdin_broken_pipe/sendfile_close_peer, multiprocessing 16 MiB
 * message pipe, test_os Win32ListdriveTests fsutil.exe volume list). */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static void make_pipe_name(WCHAR *out, const WCHAR *tag)
{
    swprintf(out, 96, L"\\\\.\\pipe\\tt_wave1120_%lu_%ls", (unsigned long)GetCurrentProcessId(), tag);
}

/* 1. ReactOS ws2_32:WSAAsync: bind() without SO_REUSEADDR over prior connection's TIME_WAIT */
static void test_timewait_rebind(void)
{
    SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s1 != INVALID_SOCKET, "s1 socket");
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s1, (struct sockaddr *)&sa, sizeof sa) == 0, "s1 bind err=%d", WSAGetLastError());
    int al = sizeof sa;
    CHECK(getsockname(s1, (struct sockaddr *)&sa, &al) == 0, "s1 getsockname");
    CHECK(listen(s1, 1) == 0, "s1 listen");

    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(c1 != INVALID_SOCKET && connect(c1, (struct sockaddr *)&sa, sizeof sa) == 0, "c1 connect err=%d", WSAGetLastError());
    SOCKET a1 = accept(s1, NULL, NULL);
    CHECK(a1 != INVALID_SOCKET, "a1 accept err=%d", WSAGetLastError());

    /* Active close on accepted server socket puts local port into TIME_WAIT on Linux. */
    closesocket(a1);
    closesocket(s1);
    closesocket(c1);

    /* Re-bind the exact same address:port WITHOUT SO_REUSEADDR (Windows allows this). */
    SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s2 != INVALID_SOCKET, "s2 socket");
    CHECK(bind(s2, (struct sockaddr *)&sa, sizeof sa) == 0, "s2 rebind over TIME_WAIT err=%d", WSAGetLastError());
    int ru = -1, rl = sizeof ru;
    CHECK(getsockopt(s2, SOL_SOCKET, SO_REUSEADDR, (char *)&ru, &rl) == 0 && ru == 0, "s2 SO_REUSEADDR stayed 0 (got %d)", ru);
    CHECK(listen(s2, 1) == 0, "s2 listen err=%d", WSAGetLastError());

    /* Live socket conflict must still fail with WSAEADDRINUSE. */
    SOCKET s3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(s3, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRINUSE,
          "s3 live conflict expected WSAEADDRINUSE got %d", WSAGetLastError());
    closesocket(s3);

    /* Closing a duplicated listening TCP or UDP socket must NOT mutate SO_REUSEADDR on the live dup. */
    WSAPROTOCOL_INFOW pi;
    if (WSADuplicateSocketW(s2, GetCurrentProcessId(), &pi) == 0) {
        SOCKET s2_dup = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED);
        closesocket(s2);
        s2 = INVALID_SOCKET;
        if (s2_dup != INVALID_SOCKET) {
            int ru2 = -1, rl2 = sizeof ru2;
            CHECK(getsockopt(s2_dup, SOL_SOCKET, SO_REUSEADDR, (char *)&ru2, &rl2) == 0 && ru2 == 0,
                  "duplicated listener SO_REUSEADDR must stay 0 after peer close (got %d)", ru2);
            closesocket(s2_dup);
        }
    }
    if (s2 != INVALID_SOCKET) closesocket(s2);
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (u1 != INVALID_SOCKET && WSADuplicateSocketW(u1, GetCurrentProcessId(), &pi) == 0) {
        SOCKET u2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED);
        closesocket(u1);
        u1 = INVALID_SOCKET;
        if (u2 != INVALID_SOCKET) {
            int ru3 = -1, rl3 = sizeof ru3;
            CHECK(getsockopt(u2, SOL_SOCKET, SO_REUSEADDR, (char *)&ru3, &rl3) == 0 && ru3 == 0,
                  "duplicated UDP SO_REUSEADDR must stay 0 after peer close (got %d)", ru3);
            closesocket(u2);
        }
    }
    if (u1 != INVALID_SOCKET) closesocket(u1);
}

/* 2. CPython test_pipe_overlapped: write satisfies in-process peer's pending overlapped ReadFile */
static void test_pipe_overlapped_sync(void)
{
    WCHAR name[96]; make_pipe_name(name, L"ov_sync");
    HANDLE h1 = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 4096, 4096, 0, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE, "CreateNamedPipeW ov_sync err=%lu", GetLastError());
    HANDLE h2 = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "CreateFileW ov_sync err=%lu", GetLastError());
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) {
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        return;
    }

    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int iter = 0; iter < 10; iter++) {
        OVERLAPPED ov1, ov2;
        memset(&ov1, 0, sizeof ov1); ov1.hEvent = ev1;
        memset(&ov2, 0, sizeof ov2); ov2.hEvent = ev2;
        char rbuf[64] = { 0 };
        DWORD nr = 0, nw = 0;

        BOOL r1 = ReadFile(h1, rbuf, sizeof rbuf, &nr, &ov1);
        CHECK(!r1 && GetLastError() == ERROR_IO_PENDING, "iter %d ReadFile pending err=%lu", iter, GetLastError());
        CHECK(!HasOverlappedIoCompleted(&ov1), "iter %d ov1 still pending", iter);

        BOOL r2 = WriteFile(h2, "hello", 5, &nw, &ov2);
        DWORD e2 = r2 ? 0 : GetLastError();
        CHECK(r2 || e2 == ERROR_IO_PENDING, "iter %d WriteFile err=%lu", iter, e2);
        CHECK(WaitForSingleObject(ev2, 1000) == WAIT_OBJECT_0, "iter %d wait ov2", iter);

        /* Must already be completed without waiting on ov1.hEvent (CPython test_pipe_overlapped). */
        CHECK(HasOverlappedIoCompleted(&ov1), "iter %d ov1 must not still be pending after ov2 completed", iter);
        CHECK(GetOverlappedResult(h1, &ov1, &nr, FALSE) && nr == 5 && memcmp(rbuf, "hello", 5) == 0,
              "iter %d ov1 result nr=%lu err=%lu", iter, nr, GetLastError());
    }
    CloseHandle(ev1); CloseHandle(ev2);
    CloseHandle(h2); CloseHandle(h1);

    /* Multi-chunk (>64 KiB) in-process message pipe write must also complete peer ov1 before returning. */
    make_pipe_name(name, L"ov_sync_100k");
    HANDLE m1 = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 131072, 131072, 0, NULL);
    HANDLE m2 = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (m1 != INVALID_HANDLE_VALUE && m2 != INVALID_HANDLE_VALUE) {
        const DWORD ksz = 100 * 1024;
        char *tx = (char *)malloc(ksz), *rx = (char *)malloc(ksz);
        HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, NULL), e2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (tx && rx && e1 && e2) {
            memset(tx, 'M', ksz); memset(rx, 0, ksz);
            OVERLAPPED o1, o2;
            memset(&o1, 0, sizeof o1); o1.hEvent = e1;
            memset(&o2, 0, sizeof o2); o2.hEvent = e2;
            DWORD nr = 0, nw = 0;
            BOOL r1 = ReadFile(m1, rx, ksz, &nr, &o1);
            CHECK(!r1 && GetLastError() == ERROR_IO_PENDING, "100K msg ReadFile pending");
            BOOL r2 = WriteFile(m2, tx, ksz, &nw, &o2);
            CHECK(r2 || GetLastError() == ERROR_IO_PENDING, "100K msg WriteFile");
            CHECK(WaitForSingleObject(e2, 2000) == WAIT_OBJECT_0, "100K msg wait o2");
            CHECK(HasOverlappedIoCompleted(&o1), "100K msg o1 must be completed when o2 finished");
            CHECK(GetOverlappedResult(m1, &o1, &nr, FALSE) && nr == ksz && memcmp(tx, rx, ksz) == 0,
                  "100K msg o1 result nr=%lu err=%lu", nr, GetLastError());
        }
        if (e1) CloseHandle(e1);
        if (e2) CloseHandle(e2);
        free(tx); free(rx);
    }
    if (m2 != INVALID_HANDLE_VALUE) CloseHandle(m2);
    if (m1 != INVALID_HANDLE_VALUE) CloseHandle(m1);
}

/* 3. CPython test_stdin_broken_pipe: 4 MiB overlapped byte-mode pipe write must pend, not partial-succeed */
static void test_pipe_large_broken_write(void)
{
    WCHAR name[96]; make_pipe_name(name, L"broken4m");
    HANDLE hW = CreateNamedPipeW(name, PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 8192, 8192, 0, NULL);
    HANDLE hR = CreateFileW(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hW != INVALID_HANDLE_VALUE && hR != INVALID_HANDLE_VALUE, "broken4m open err=%lu", GetLastError());
    if (hW == INVALID_HANDLE_VALUE || hR == INVALID_HANDLE_VALUE) {
        if (hW != INVALID_HANDLE_VALUE) CloseHandle(hW);
        if (hR != INVALID_HANDLE_VALUE) CloseHandle(hR);
        return;
    }

    const DWORD sz = 4 * 1024 * 1024 + 1;
    char *big = (char *)malloc(sz);
    CHECK(big != NULL, "malloc 4 MiB");
    if (big) {
        memset(big, 'x', sz);
        OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD nw = 0;
        BOOL ok = WriteFile(hW, big, sz, &nw, &ov);
        DWORD err = ok ? 0 : GetLastError();
        CHECK(!ok && err == ERROR_IO_PENDING, "4 MiB pipe WriteFile must pend (ok=%d err=%lu nw=%lu)", ok, err, nw);
        CloseHandle(hR);
        hR = INVALID_HANDLE_VALUE;
        ok = GetOverlappedResult(hW, &ov, &nw, TRUE);
        err = ok ? 0 : GetLastError();
        CHECK(!ok && (err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE),
              "4 MiB write after reader close expected ERROR_NO_DATA/BROKEN_PIPE got ok=%d err=%lu", ok, err);
        CloseHandle(ov.hEvent);
        free(big);
    }
    if (hR != INVALID_HANDLE_VALUE) CloseHandle(hR);
    CloseHandle(hW);
}

/* 4. CPython multiprocessing test_connection: 16 MiB message-mode pipe write/peek/read + 0-byte message */
struct big_writer_arg { HANDLE h; const unsigned char *buf; DWORD len; BOOL ok; DWORD written; DWORD err; };
static DWORD WINAPI big_msg_writer(void *p)
{
    struct big_writer_arg *a = (struct big_writer_arg *)p;
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    a->written = 0; a->err = 0;
    BOOL r = WriteFile(a->h, a->buf, a->len, &a->written, &ov);
    if (!r && GetLastError() == ERROR_IO_PENDING) {
        a->ok = GetOverlappedResult(a->h, &ov, &a->written, TRUE);
        if (!a->ok) a->err = GetLastError();
    } else {
        a->ok = r;
        if (!r) a->err = GetLastError();
    }
    CloseHandle(ov.hEvent);
    return 0;
}

static void test_message_pipe_16mb(void)
{
    WCHAR name[96]; make_pipe_name(name, L"msg16m");
    HANDLE hS = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 8192, 8192, 0, NULL);
    HANDLE hC = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(hS != INVALID_HANDLE_VALUE && hC != INVALID_HANDLE_VALUE, "msg16m open");
    if (hS == INVALID_HANDLE_VALUE || hC == INVALID_HANDLE_VALUE) {
        if (hS != INVALID_HANDLE_VALUE) CloseHandle(hS);
        if (hC != INVALID_HANDLE_VALUE) CloseHandle(hC);
        return;
    }
    CHECK(SetNamedPipeHandleState(hC, &mode, NULL, NULL), "SetNamedPipeHandleState MESSAGE");

    /* Zero-byte message round-trip */
    {
        OVERLAPPED ovw, ovr;
        memset(&ovw, 0, sizeof ovw); ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(&ovr, 0, sizeof ovr); ovr.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD nw = 99, nr = 99;
        BOOL rw = WriteFile(hC, "", 0, &nw, &ovw);
        CHECK(rw || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResult(hC, &ovw, &nw, TRUE)), "0-byte write");
        CHECK(nw == 0, "0-byte write count=%lu", nw);
        char tmp[4];
        BOOL rr = ReadFile(hS, tmp, sizeof tmp, &nr, &ovr);
        CHECK(rr || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResult(hS, &ovr, &nr, TRUE)), "0-byte read");
        CHECK(nr == 0, "0-byte read count=%lu", nr);
        CloseHandle(ovw.hEvent); CloseHandle(ovr.hEvent);
    }

    /* 16 MiB message write + 128-byte partial read (ERROR_MORE_DATA) + PeekNamedPipe(left) + rest read */
    const DWORD big_sz = 16 * 1024 * 1024;
    unsigned char *tx = (unsigned char *)malloc(big_sz);
    unsigned char *rx = (unsigned char *)malloc(big_sz);
    CHECK(tx && rx, "malloc 16 MiB buffers");
    if (tx && rx) {
        for (DWORD i = 0; i < big_sz; i++) tx[i] = (unsigned char)((i * 37u + 13u) & 0xFFu);
        struct big_writer_arg wa = { hC, tx, big_sz, FALSE, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, big_msg_writer, &wa, 0, NULL);
        CHECK(th != NULL, "spawn big_msg_writer");

        OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD got1 = 0;
        BOOL r1 = ReadFile(hS, rx, 128, &got1, &ov);
        DWORD e1 = r1 ? 0 : GetLastError();
        if (!r1 && e1 == ERROR_IO_PENDING) {
            r1 = GetOverlappedResult(hS, &ov, &got1, TRUE);
            e1 = r1 ? 0 : GetLastError();
        }
        CHECK(!r1 && e1 == ERROR_MORE_DATA && got1 == 128,
              "16 MiB first 128B read: ok=%d err=%lu got=%lu", r1, e1, got1);

        DWORD avail = 0, left = 0;
        CHECK(PeekNamedPipe(hS, NULL, 0, NULL, &avail, &left), "PeekNamedPipe 16 MiB err=%lu", GetLastError());
        CHECK(left == big_sz - 128, "PeekNamedPipe left expected %lu got %lu", (unsigned long)(big_sz - 128), (unsigned long)left);

        ResetEvent(ov.hEvent);
        DWORD got2 = 0;
        BOOL r2 = ReadFile(hS, rx + 128, left, &got2, &ov);
        DWORD e2 = r2 ? 0 : GetLastError();
        if (!r2 && e2 == ERROR_IO_PENDING) {
            r2 = GetOverlappedResult(hS, &ov, &got2, TRUE);
            e2 = r2 ? 0 : GetLastError();
        }
        CHECK(r2 && got2 == big_sz - 128, "16 MiB rest read: ok=%d err=%lu got=%lu", r2, e2, got2);
        CHECK(memcmp(tx, rx, big_sz) == 0, "16 MiB payload mismatch");

        if (th) {
            CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "join big_msg_writer");
            CloseHandle(th);
        }
        CHECK(wa.ok && wa.written == big_sz, "writer ok=%d written=%lu err=%lu", wa.ok, wa.written, wa.err);
        CloseHandle(ov.hEvent);
    }
    free(tx); free(rx);
    CloseHandle(hC); CloseHandle(hS);

    /* PIPE_TYPE_MESSAGE | PIPE_NOWAIT oversized write (>64 KiB, >socket buffer) must return 0 bytes
     * without emitting a dangling 4-byte framing header that corrupts the next message. */
    make_pipe_name(name, L"msg_nowait");
    HANDLE ns = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT,
                                 1, 0, 0, 0, NULL);
    HANDLE nc = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (ns != INVALID_HANDLE_VALUE && nc != INVALID_HANDLE_VALUE) {
        DWORD m = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
        CHECK(SetNamedPipeHandleState(nc, &m, NULL, NULL), "nowait SetNamedPipeHandleState");
        const DWORD huge = 32 * 1024 * 1024;
        char *hbuf = (char *)malloc(huge);
        if (hbuf) {
            memset(hbuf, 'Z', huge);
            DWORD nw = 99;
            BOOL ok = WriteFile(nc, hbuf, huge, &nw, NULL);
            CHECK(ok && nw == 0, "nowait 32 MiB message write expected TRUE/0B got ok=%d nw=%lu err=%lu", ok, nw, GetLastError());
            free(hbuf);
        }
        DWORD nw2 = 0, nr2 = 0; char rb[16] = { 0 };
        CHECK(WriteFile(nc, "ok", 2, &nw2, NULL) && nw2 == 2, "nowait follow-up write");
        CHECK(ReadFile(ns, rb, sizeof rb, &nr2, NULL) && nr2 == 2 && memcmp(rb, "ok", 2) == 0,
              "nowait follow-up read expected 'ok' got nr=%lu err=%lu", nr2, GetLastError());
    }
    if (nc != INVALID_HANDLE_VALUE) CloseHandle(nc);
    if (ns != INVALID_HANDLE_VALUE) CloseHandle(ns);
}

/* 5. CPython test_sendfile_close_peer_in_the_middle_of_receiving: TransmitFile fails when peer closes */
static void test_sendfile_close_peer(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"sf", 0, tmp_file) > 0, "GetTempFileNameW");
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "temp file create");
    if (hf == INVALID_HANDLE_VALUE) return;

    const DWORD data_sz = 1024 * 17 * 64 + 1; /* 1,114,113 bytes (same as CPython test_sendfile) */
    char *data = (char *)malloc(data_sz);
    CHECK(data != NULL, "malloc sendfile data");
    if (data) {
        memset(data, 'S', data_sz);
        DWORD nw = 0;
        CHECK(WriteFile(hf, data, data_sz, &nw, NULL) && nw == data_sz, "write temp file");
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        free(data);
    }

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(srv, 1) == 0, "sf srv listen");
    int al = sizeof sa; getsockname(srv, (struct sockaddr *)&sa, &al);
    int bsz = 4096, bl = sizeof bsz;
    CHECK(setsockopt(srv, SOL_SOCKET, SO_RCVBUF, (const char *)&bsz, sizeof bsz) == 0, "srv SO_RCVBUF=4096");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "sf cli connect");
    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "sf accept");
    CHECK(setsockopt(cli, SOL_SOCKET, SO_SNDBUF, (const char *)&bsz, sizeof bsz) == 0, "cli SO_SNDBUF=4096");
    int got_sb = 0;
    CHECK(getsockopt(cli, SOL_SOCKET, SO_SNDBUF, (char *)&got_sb, &bl) == 0 && got_sb == 4096, "cli getsockopt SO_SNDBUF=%d", got_sb);

    GUID g_tf = WSAID_TRANSMITFILE;
    LPFN_TRANSMITFILE pTransmitFile = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(cli, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_tf, sizeof g_tf, &pTransmitFile, sizeof pTransmitFile, &cb, NULL, NULL) == 0 && pTransmitFile,
          "get TransmitFile");
    if (pTransmitFile) {
        OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL ok = pTransmitFile(cli, hf, data_sz, 0, &ov, NULL, 0);
        CHECK(!ok && WSAGetLastError() == WSA_IO_PENDING, "TransmitFile must pend (ok=%d err=%d)", ok, WSAGetLastError());

        /* Receive 1024 bytes on peer and close mid-transfer */
        char rbuf[1024]; int got = 0;
        while (got < 1024) {
            int k = recv(acc, rbuf + got, 1024 - got, 0);
            if (k <= 0) break;
            got += k;
        }
        CHECK(got == 1024, "peer read 1024 bytes got=%d", got);
        closesocket(acc);
        acc = INVALID_SOCKET;

        DWORD sent = 0, fl = 0;
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "TransmitFile completion wait");
        BOOL res = WSAGetOverlappedResult(cli, &ov, &sent, FALSE, &fl);
        int werr = res ? 0 : WSAGetLastError();
        CHECK(!res && (werr == WSAECONNRESET || werr == WSAECONNABORTED || werr == ERROR_NETNAME_DELETED),
              "TransmitFile after peer close expected connection error got res=%d err=%d sent=%lu", res, werr, sent);
        CloseHandle(ov.hEvent);
    }

    if (acc != INVALID_SOCKET) closesocket(acc);
    closesocket(cli);
    closesocket(srv);
    CloseHandle(hf);
}

/* 6. ReactOS kernel32:Pipes pattern: message pipe partial read ERROR_MORE_DATA + CreateThread(..., NULL) */
static DWORD g_ros_rsize;
static DWORD WINAPI ros_server_thread(void *p)
{
    HANDLE hPipe = (HANDLE)p;
    char buf[256]; DWORD cbRead = 0;
    BOOL ret = ReadFile(hPipe, buf, g_ros_rsize, &cbRead, NULL);
    if (g_ros_rsize == 1) {
        CHECK(!ret && cbRead == 1 && GetLastError() == ERROR_MORE_DATA,
              "ros Pipes size=1: ret=%d cb=%lu err=%lu", ret, cbRead, GetLastError());
    } else {
        CHECK(ret && cbRead == 4 && memcmp(buf, "Test", 4) == 0,
              "ros Pipes size=255: ret=%d cb=%lu err=%lu", ret, cbRead, GetLastError());
    }
    return 0;
}
static DWORD WINAPI ros_client_thread(void *p)
{
    HANDLE hPipe = (HANDLE)p;
    DWORD cbWritten = 0;
    BOOL ret = WriteFile(hPipe, "Test", 4, &cbWritten, NULL);
    CHECK(ret && cbWritten == 4, "ros Pipes WriteFile ret=%d cb=%lu err=%lu", ret, cbWritten, GetLastError());
    return 0;
}
static void test_reactos_pipes(void)
{
    DWORD sizes[2] = { 1, 255 };
    for (int i = 0; i < 2; i++) {
        WCHAR name[96]; make_pipe_name(name, i == 0 ? L"ros1" : L"ros255");
        g_ros_rsize = sizes[i];
        HANDLE hS = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                     1, 255, 255, 0, NULL);
        CHECK(hS != INVALID_HANDLE_VALUE, "ros CreateNamedPipeW %d", i);
        HANDLE hC = CreateFileW(name, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hC != INVALID_HANDLE_VALUE, "ros CreateFileW %d", i);
        HANDLE tS = CreateThread(NULL, 0, ros_server_thread, hS, 0, NULL);
        HANDLE tC = CreateThread(NULL, 0, ros_client_thread, hC, 0, NULL);
        CHECK(tS && tC, "ros CreateThread %d", i);
        if (tC) { WaitForSingleObject(tC, 5000); CloseHandle(tC); }
        CloseHandle(hC);
        if (tS) { WaitForSingleObject(tS, 5000); CloseHandle(tS); }
        CloseHandle(hS);
    }
}

/* 7. CPython Win32ListdriveTests: fsutil.exe volume list output matches Win32 volume/drive APIs */
static void test_fsutil_volume_list(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hRd = NULL, hWr = NULL;
    CHECK(CreatePipe(&hRd, &hWr, &sa, 0), "fsutil pipe");
    SetHandleInformation(hRd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si; memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWr;
    si.hStdError = hWr;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    WCHAR cmd[] = L"fsutil.exe volume list";
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hWr);
    CHECK(ok, "CreateProcessW(fsutil.exe volume list) err=%lu", GetLastError());
    if (ok) {
        char out[4096]; DWORD total = 0, n = 0;
        while (total + 1 < sizeof out && ReadFile(hRd, out + total, (DWORD)(sizeof out - 1 - total), &n, NULL) && n > 0)
            total += n;
        out[total] = 0;
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "fsutil wait");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "fsutil volume list exit=%lu out=%s", ec, out);
        CHECK(strstr(out, "\\\\?\\Volume{") != NULL, "fsutil output missing volume GUID: %s", out);
        CHECK(strstr(out, "C:\\") != NULL, "fsutil output missing C:\\: %s", out);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    CloseHandle(hRd);

    /* Unknown subcommand returns exit code 1 */
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    WCHAR bad_cmd[] = L"fsutil.exe bogus_cmd";
    if (CreateProcessW(NULL, bad_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 0; GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 1, "fsutil bogus_cmd expected exit 1 got %lu", ec);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

int main(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { fprintf(stderr, "WSAStartup failed\n"); return 1; }
    test_timewait_rebind();
    test_pipe_overlapped_sync();
    test_pipe_large_broken_write();
    test_message_pipe_16mb();
    test_sendfile_close_peer();
    test_reactos_pipes();
    test_fsutil_volume_list();
    WSACleanup();
    if (g_fail) { fprintf(stderr, "WAVE_1120 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1120 OK\n");
    return 0;
}
