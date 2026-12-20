/*
 * Wave 1356: Hunt-1 Pipe, Winsock, WinHTTP, Registry, Crypto & Services Perf/Locks/Safety
 * Pins:
 *   H1B-1  (ws2_32): Dekker-paired rq_waiters/wq_waiters for rq_len/wq_len futex wakes
 *   H1A-12 (ws2_32): OP_ACCEPT releases previous accept_listener outside both socket locks
 *   H1B-2 / H1A-3 / H1A-7 (pipe): Dekker flush_waiters/read_waiters + guard/F_OFD_SETLKW suspend safety
 *   H1A-4  (winhttp): condvar/flag WebSocket send serializer (never holds send_mu across poll) + close cancel
 *   H1B-15 / H1A-3 (registry): pthread_rwlock_t concurrent readers + RegGetValue single-lock/stack-buf + flock suspend safety
 *   H1A-11 (services): EINTR retry on blocking flock in tt_service_demand_start
 *   H1B-12 (crypto): 64-shard rwlock tables for CNG and CryptoAPI handle lookups
 *   H1D-14 / H1C-7 (crypt_keys): PFX cbData cap/probes, guest pointer probes, ft_of_st date validation
 *   H1A-13 (msxml_http): release mu before tt_http_stop/delete on worker spawn error
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=0x%lx wsa=%d)\n", GetLastError(), WSAGetLastError()); \
    } \
} while (0)

/* ---- 1. Winsock Dekker rq_len/wq_len + AcceptEx listener release outside locks ---- */
struct ws2_sync_arg {
    SOCKET s;
    HANDLE go;
    int rc;
    int wsa;
    char buf[64];
};
static DWORD WINAPI ws2_sync_recv_thr(void *p)
{
    struct ws2_sync_arg *a = (struct ws2_sync_arg *)p;
    SetEvent(a->go);
    a->rc = recv(a->s, a->buf, (int)sizeof(a->buf), 0);
    a->wsa = WSAGetLastError();
    return 0;
}
static DWORD WINAPI ws2_sync_send_thr(void *p)
{
    struct ws2_sync_arg *a = (struct ws2_sync_arg *)p;
    SetEvent(a->go);
    a->rc = send(a->s, "TAIL", 4, 0);
    a->wsa = WSAGetLastError();
    return 0;
}
static void test_ws2_dekker_and_accept_listener(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "ws2 listen sock");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "ws2 bind");
    int sal = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &sal) == 0, "ws2 getsockname");
    CHECK(listen(ls, 8) == 0, "ws2 listen");

    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(c != INVALID_SOCKET, "ws2 client sock");
    CHECK(connect(c, (struct sockaddr *)&sa, sizeof sa) == 0, "ws2 connect");
    SOCKET s = accept(ls, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "ws2 accept");

    /* H1B-1 recv side: queue overlapped WSARecv, block sync recv behind rq_len, then deliver both chunks */
    char ovbuf[5] = {0};
    WSABUF wb = { 5, ovbuf };
    DWORD rflags = 0, rbytes = 0;
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    int rc = WSARecv(c, &wb, 1, &rbytes, &rflags, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "overlapped WSARecv pending rc=%d", rc);

    struct ws2_sync_arg ra;
    memset(&ra, 0, sizeof ra);
    ra.s = c;
    ra.go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE rt = CreateThread(NULL, 0, ws2_sync_recv_thr, &ra, 0, NULL);
    WaitForSingleObject(ra.go, 2000);
    Sleep(30); /* let sync recv enter rq_len Dekker futex wait */

    CHECK(send(s, "FIRSTSECOND", 11, 0) == 11, "send FIRSTSECOND");
    DWORD got = 0, gf = 0;
    CHECK(WSAGetOverlappedResult(c, &ov, &got, TRUE, &gf) && got == 5 && memcmp(ovbuf, "FIRST", 5) == 0,
          "ov WSARecv got=%lu data=%.5s", got, ovbuf);
    CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "sync recv woke from Dekker rq_len wait");
    CHECK(ra.rc == 6 && memcmp(ra.buf, "SECOND", 6) == 0, "sync recv got=%d data=%.6s", ra.rc, ra.buf);
    CloseHandle(rt);
    CloseHandle(ra.go);
    CloseHandle(ov.hEvent);

    /* H1B-1 send side: fill socket send buffer with overlapped WSASend, block sync send on wq_len, then drain */
    int sndsz = 16384;
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, (const char *)&sndsz, sizeof sndsz);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&sndsz, sizeof sndsz);
    DWORD big_len = 2 * 1024 * 1024;
    char *big = (char *)calloc(1, big_len);
    CHECK(big != NULL, "alloc 2MB");
    if (big) {
        memset(big, 'A', big_len);
        WSABUF swb = { big_len, big };
        WSAOVERLAPPED sov;
        memset(&sov, 0, sizeof sov);
        sov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD sbytes = 0;
        int src = WSASend(c, &swb, 1, &sbytes, 0, &sov, NULL);
        if (src == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            struct ws2_sync_arg sarg;
            memset(&sarg, 0, sizeof sarg);
            sarg.s = c;
            sarg.go = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE st = CreateThread(NULL, 0, ws2_sync_send_thr, &sarg, 0, NULL);
            WaitForSingleObject(sarg.go, 2000);
            Sleep(30); /* let sync send enter wq_len Dekker futex wait */
            char *drain = (char *)malloc(65536);
            DWORD tot = 0;
            while (tot < big_len + 4) {
                int k = recv(s, drain, 65536, 0);
                if (k <= 0) break;
                tot += (DWORD)k;
            }
            free(drain);
            DWORD sgot = 0, sgf = 0;
            CHECK(WSAGetOverlappedResult(c, &sov, &sgot, TRUE, &sgf) && sgot == big_len, "ov WSASend sgot=%lu", sgot);
            CHECK(WaitForSingleObject(st, 3000) == WAIT_OBJECT_0 && sarg.rc == 4, "sync send woke rc=%d", sarg.rc);
            CHECK(tot == big_len + 4, "total drained=%lu", tot);
            CloseHandle(st);
            CloseHandle(sarg.go);
        }
        CloseHandle(sov.hEvent);
        free(big);
    }
    closesocket(s);
    closesocket(c);

    /* H1A-12: AcceptEx replacing an existing accept_listener releases old_ls outside both socket locks */
    LPFN_ACCEPTEX pAcceptEx = NULL;
    GUID g_aex = WSAID_ACCEPTEX;
    DWORD cb = 0;
    CHECK(WSAIoctl(ls, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_aex, sizeof g_aex, &pAcceptEx, sizeof pAcceptEx, &cb, NULL, NULL) == 0 && pAcceptEx,
          "get AcceptEx");
    if (pAcceptEx) {
        SOCKET ls2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa2;
        memset(&sa2, 0, sizeof sa2);
        sa2.sin_family = AF_INET;
        sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(ls2, (struct sockaddr *)&sa2, sizeof sa2) == 0 && listen(ls2, 4) == 0, "ls2 listen");
        int sa2l = sizeof sa2;
        getsockname(ls2, (struct sockaddr *)&sa2, &sa2l);

        SOCKET as = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        char abuf[128];
        DWORD ab = 0;
        WSAOVERLAPPED aov1, aov2;
        memset(&aov1, 0, sizeof aov1);
        memset(&aov2, 0, sizeof aov2);
        aov1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        aov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

        BOOL ar1 = pAcceptEx(ls, as, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &ab, &aov1);
        CHECK(!ar1 && WSAGetLastError() == ERROR_IO_PENDING, "AcceptEx 1 pending");
        /* Cancel on ls and close ls so as->accept_listener holds the ONLY remaining reference to ls! */
        CancelIo((HANDLE)ls);
        DWORD g1 = 0, f1 = 0;
        WSAGetOverlappedResult(ls, &aov1, &g1, TRUE, &f1);
        closesocket(ls);
        ls = INVALID_SOCKET;

        /* Re-target as onto ls2: releases old_ls (last ref -> tt_sock_destroy) outside both as->m and ls2->m */
        BOOL ar2 = pAcceptEx(ls2, as, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &ab, &aov2);
        CHECK(!ar2 && WSAGetLastError() == ERROR_IO_PENDING, "AcceptEx 2 pending");
        SOCKET cli2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(cli2, (struct sockaddr *)&sa2, sizeof sa2) == 0, "connect ls2");
        DWORD g2 = 0, f2 = 0;
        CHECK(WSAGetOverlappedResult(ls2, &aov2, &g2, TRUE, &f2), "AcceptEx 2 completed");
        closesocket(cli2);
        closesocket(as);
        closesocket(ls2);
        CloseHandle(aov1.hEvent);
        CloseHandle(aov2.hEvent);
    }
    if (ls != INVALID_SOCKET) closesocket(ls);
}

/* ---- 2. Named pipe Dekker flush_waiters/read_waiters + guard/F_OFD_SETLKW suspend safety ---- */
struct pipe_arg {
    HANDLE hp;
    WCHAR name[128];
    volatile LONG stop;
};
static DWORD WINAPI pipe_reader_thr(void *p)
{
    struct pipe_arg *a = (struct pipe_arg *)p;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    unsigned char buf[4096];
    DWORD total = 0;
    while (total < 128 * 1024) {
        DWORD got = 0;
        ResetEvent(ov.hEvent);
        BOOL ok = ReadFile(a->hp, buf, sizeof buf, &got, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            if (!GetOverlappedResult(a->hp, &ov, &got, TRUE)) break;
        } else if (!ok) break;
        for (DWORD i = 0; i < got; i++) {
            if (buf[i] != (unsigned char)((total + i) & 0xFF)) {
                CHECK(0, "pipe data mismatch at %lu", total + i);
                CloseHandle(ov.hEvent);
                return 1;
            }
        }
        total += got;
    }
    CHECK(total == 128 * 1024, "pipe reader total=%lu", total);
    CloseHandle(ov.hEvent);
    return 0;
}
static DWORD WINAPI pipe_enum_thr(void *p)
{
    struct pipe_arg *a = (struct pipe_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        WIN32_FIND_DATAW fd;
        HANDLE fh = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
        if (fh != INVALID_HANDLE_VALUE) {
            int n = 0;
            while (n++ < 8 && FindNextFileW(fh, &fd)) {}
            FindClose(fh);
        }
        HANDLE s = CreateNamedPipeW(a->name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT,
                                    PIPE_UNLIMITED_INSTANCES, 1024, 1024, 0, NULL);
        if (s != INVALID_HANDLE_VALUE) CloseHandle(s);
    }
    return 0;
}
static void test_pipe_dekker_and_suspend(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\w1356_pipe_%lu", GetCurrentProcessId());
    /* Small 2 KiB buffer forces sync writer into Dekker flush_seq/flush_waiters wait while reader drains */
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  4, 2048, 2048, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe");

    struct pipe_arg pa;
    memset(&pa, 0, sizeof pa);
    pa.hp = srv;
    HANDLE rt = CreateThread(NULL, 0, pipe_reader_thr, &pa, 0, NULL);
    unsigned char chunk[4096];
    DWORD sent = 0;
    while (sent < 128 * 1024) {
        for (DWORD i = 0; i < sizeof chunk; i++) chunk[i] = (unsigned char)((sent + i) & 0xFF);
        DWORD w = 0;
        BOOL ok = WriteFile(cli, chunk, sizeof chunk, &w, NULL);
        CHECK(ok && w == sizeof chunk, "pipe WriteFile ok=%d w=%lu", ok, w);
        if (!ok) break;
        sent += w;
    }
    CHECK(WaitForSingleObject(rt, 5000) == WAIT_OBJECT_0, "pipe reader finished");
    CloseHandle(rt);
    CloseHandle(cli);
    CloseHandle(srv);

    /* Suspend/Resume hammer while thread holds/contends pipe guard + pipe enum F_OFD_SETLKW */
    struct pipe_arg ea;
    memset(&ea, 0, sizeof ea);
    swprintf(ea.name, 128, L"\\\\.\\pipe\\w1356_enum_%lu", GetCurrentProcessId());
    HANDLE et = CreateThread(NULL, 0, pipe_enum_thr, &ea, 0, NULL);
    for (int i = 0; i < 12; i++) {
        Sleep(5);
        DWORD sc = SuspendThread(et);
        CHECK(sc != (DWORD)-1, "SuspendThread pipe worker iter=%d", i);
        Sleep(2);
        CHECK(ResumeThread(et) != (DWORD)-1, "ResumeThread pipe worker iter=%d", i);
    }
    InterlockedExchange(&ea.stop, 1);
    CHECK(WaitForSingleObject(et, 5000) == WAIT_OBJECT_0, "pipe enum worker exit");
    CloseHandle(et);
}

/* ---- 3. WinHTTP WebSocket send serializer suspend-safety + close cancellation ---- */
static void sha1_ws(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = (unsigned char *)calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++) w[i] = (unsigned)b[off + 4 * i] << 24 | (unsigned)b[off + 4 * i + 1] << 16 | (unsigned)b[off + 4 * i + 2] << 8 | b[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) { unsigned x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = x << 1 | x >> 31; }
        unsigned a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            unsigned f, k;
            if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999; }
            else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
            unsigned t = (a << 5 | a >> 27) + f + e + k + w[i];
            e = d; d = c; c = bb << 30 | bb >> 2; bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (unsigned char)(h[i] >> (24 - 8 * j));
    free(b);
}
static void b64_ws(const unsigned char *p, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '='; out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
}
struct ws_srv_arg { SOCKET ls; volatile LONG stop; };
static DWORD WINAPI ws_stall_srv(void *p)
{
    struct ws_srv_arg *a = (struct ws_srv_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        SOCKET c = accept(a->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        int rcv = 8192;
        setsockopt(c, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv, sizeof rcv);
        char req[2048]; int got = 0;
        while (got < (int)sizeof req - 1) {
            int k = recv(c, req + got, sizeof req - 1 - got, 0);
            if (k <= 0) break;
            got += k; req[got] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        char *k = strstr(req, "Sec-WebSocket-Key: ");
        if (!k) k = strstr(req, "sec-websocket-key: ");
        char key[128] = "";
        if (k) { k += 19; int i = 0; while (k[i] && k[i] != '\r' && i < 80) { key[i] = k[i]; i++; } key[i] = 0; }
        strcat(key, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        unsigned char dg[20]; char acc[64];
        sha1_ws((unsigned char *)key, strlen(key), dg);
        b64_ws(dg, 20, acc);
        char resp[512];
        snprintf(resp, sizeof resp,
                 "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc);
        send(c, resp, (int)strlen(resp), 0);
        /* Stall without reading so client's large WinHttpWebSocketSend blocks in poll(POLLOUT) until cancelled */
        for (int i = 0; i < 60 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) Sleep(50);
        closesocket(c);
    }
    return 0;
}
struct ws_send_arg { HINTERNET ws; char *buf; DWORD len; HANDLE go; DWORD ret; };
static DWORD WINAPI ws_big_sender(void *p)
{
    struct ws_send_arg *a = (struct ws_send_arg *)p;
    SetEvent(a->go);
    a->ret = WinHttpWebSocketSend(a->ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, a->buf, a->len);
    return 0;
}
static DWORD WINAPI ws_second_sender(void *p)
{
    struct ws_send_arg *a = (struct ws_send_arg *)p;
    SetEvent(a->go);
    a->ret = WinHttpWebSocketSend(a->ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1);
    return 0;
}
static void test_winhttp_ws_send_suspend_and_cancel(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "ws srv listen");
    int sal = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &sal);
    USHORT port = ntohs(sa.sin_port);

    struct ws_srv_arg srv = { ls, 0 };
    HANDLE st = CreateThread(NULL, 0, ws_stall_srv, &srv, 0, NULL);

    HINTERNET sess = WinHttpOpen(L"W1356/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET conn = WinHttpConnect(sess, L"127.0.0.1", port, 0);
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", L"/stall", NULL, NULL, NULL, 0);
    CHECK(sess && conn && req, "winhttp handles");
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "ws upgrade opt");
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "ws send req");
    CHECK(WinHttpReceiveResponse(req, NULL), "ws recv resp");
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(req, 0);
    CHECK(ws != NULL, "ws complete upgrade");
    WinHttpCloseHandle(req);

    if (ws) {
        DWORD bigl = 8 * 1024 * 1024;
        char *big = (char *)calloc(1, bigl);
        struct ws_send_arg a1 = { ws, big, bigl, CreateEventW(NULL, TRUE, FALSE, NULL), 0xdead };
        struct ws_send_arg a2 = { ws, NULL, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 0xdead };
        HANDLE t1 = CreateThread(NULL, 0, ws_big_sender, &a1, 0, NULL);
        WaitForSingleObject(a1.go, 2000);
        Sleep(100); /* t1 is now blocked inside tt_ws_send_all -> poll(POLLOUT) */

        /* H1A-4: t1 must NOT hold send_mu (tt_nosuspend) across poll(), so SuspendThread succeeds immediately! */
        DWORD t0 = GetTickCount();
        DWORD sc = SuspendThread(t1);
        DWORD dt = GetTickCount() - t0;
        CHECK(sc != (DWORD)-1 && dt < 1500, "SuspendThread on blocked WinHttpWebSocketSend sc=%lu dt=%lu ms", sc, dt);
        if (sc != (DWORD)-1) CHECK(ResumeThread(t1) != (DWORD)-1, "ResumeThread ws sender");

        /* Queue a second sender waiting on send_cv, then cancel via WinHttpCloseHandle */
        HANDLE t2 = CreateThread(NULL, 0, ws_second_sender, &a2, 0, NULL);
        WaitForSingleObject(a2.go, 2000);
        Sleep(50);

        CHECK(WinHttpCloseHandle(ws), "WinHttpCloseHandle cancels stalled ws sends");
        CHECK(WaitForSingleObject(t1, 4000) == WAIT_OBJECT_0, "t1 exited on close");
        CHECK(WaitForSingleObject(t2, 4000) == WAIT_OBJECT_0, "t2 exited on close");
        CHECK(a1.ret != 0 && a2.ret != 0, "cancelled sends returned errors a1=%lu a2=%lu", a1.ret, a2.ret);
        CloseHandle(t1);
        CloseHandle(t2);
        CloseHandle(a1.go);
        CloseHandle(a2.go);
        free(big);
    }
    InterlockedExchange(&srv.stop, 1);
    closesocket(ls);
    WaitForSingleObject(st, 3000);
    CloseHandle(st);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(sess);
}

/* ---- 4. Registry rwlock concurrency + RegGetValue single-lock/stack-buffer ---- */
struct reg_stress_arg {
    WCHAR sub[128];
    volatile LONG stop;
    volatile LONG iters;
    int id;
};
static DWORD WINAPI reg_reader_thr(void *p)
{
    struct reg_stress_arg *a = (struct reg_stress_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        DWORD val = 0, ty = 0, cb = sizeof val;
        LONG r = RegGetValueW(HKEY_CURRENT_USER, a->sub, L"DwordVal", RRF_RT_REG_DWORD, &ty, &val, &cb);
        if (r != ERROR_SUCCESS || ty != REG_DWORD || cb != 4 || (val != 0x11223344u && val != 0x55667788u)) {
            CHECK(0, "reg_reader_thr DwordVal r=%ld ty=%lu val=0x%lx", r, ty, val);
            break;
        }
        WCHAR sbuf[64];
        cb = sizeof sbuf;
        r = RegGetValueW(HKEY_CURRENT_USER, a->sub, L"SmallStr", RRF_RT_REG_SZ, &ty, sbuf, &cb);
        if (r != ERROR_SUCCESS || ty != REG_SZ || wcscmp(sbuf, L"hello-stack-buf") != 0) {
            CHECK(0, "reg_reader_thr SmallStr r=%ld", r);
            break;
        }
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, a->sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD nsub = 0, nval = 0;
            RegQueryInfoKeyW(hk, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
            WCHAR vn[64]; DWORD vnl = 64;
            RegEnumValueW(hk, 0, vn, &vnl, NULL, NULL, NULL, NULL);
            RegCloseKey(hk);
        }
        InterlockedIncrement(&a->iters);
    }
    return 0;
}
static DWORD WINAPI reg_writer_thr(void *p)
{
    struct reg_stress_arg *a = (struct reg_stress_arg *)p;
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, a->sub, 0, KEY_READ | KEY_WRITE, &hk) != ERROR_SUCCESS) return 1;
    int i = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        DWORD v = (i++ & 1) ? 0x55667788u : 0x11223344u;
        RegSetValueExW(hk, L"DwordVal", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
        InterlockedIncrement(&a->iters);
    }
    RegCloseKey(hk);
    return 0;
}
static void test_registry_rwlock_and_reggetvalue(void)
{
    WCHAR sub[128];
    swprintf(sub, 128, L"Software\\TitaniaTestW1356_%lu", GetCurrentProcessId());
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create reg key");

    DWORD dw = 0x11223344u;
    CHECK(RegSetValueExW(hk, L"DwordVal", 0, REG_DWORD, (const BYTE *)&dw, sizeof dw) == ERROR_SUCCESS, "set DwordVal");
    const WCHAR *small_s = L"hello-stack-buf";
    CHECK(RegSetValueExW(hk, L"SmallStr", 0, REG_SZ, (const BYTE *)small_s, (DWORD)(wcslen(small_s) + 1) * 2) == ERROR_SUCCESS, "set SmallStr");
    /* Unterminated REG_SZ (direct raw bytes without NUL) */
    const WCHAR raw_no_nul[4] = { L'T', L'E', L'S', L'T' };
    CHECK(RegSetValueExW(hk, L"NoNulStr", 0, REG_SZ, (const BYTE *)raw_no_nul, sizeof raw_no_nul) == ERROR_SUCCESS, "set NoNulStr");
    /* Large (> 512 B) value for heap fallback */
    WCHAR big_s[600];
    for (int i = 0; i < 599; i++) big_s[i] = (WCHAR)(L'A' + (i % 26));
    big_s[599] = 0;
    CHECK(RegSetValueExW(hk, L"BigStr", 0, REG_SZ, (const BYTE *)big_s, sizeof big_s) == ERROR_SUCCESS, "set BigStr");
    /* REG_EXPAND_SZ */
    SetEnvironmentVariableW(L"W1356_ENV", L"EXPANDED_OK");
    const WCHAR *exp_s = L"%W1356_ENV%_tail";
    CHECK(RegSetValueExW(hk, L"ExpStr", 0, REG_EXPAND_SZ, (const BYTE *)exp_s, (DWORD)(wcslen(exp_s) + 1) * 2) == ERROR_SUCCESS, "set ExpStr");

    /* Exact RegGetValueW checks (single-lock + stack buffer + heap fallback + error semantics) */
    DWORD ty = 0xdead, cb = 0;
    WCHAR wbuf[64];
    cb = sizeof wbuf;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, sub, L"NoNulStr", RRF_RT_REG_SZ, &ty, wbuf, &cb) == ERROR_SUCCESS &&
          ty == REG_SZ && cb == 10 && wcscmp(wbuf, L"TEST") == 0, "NoNulStr W ty=%lu cb=%lu", ty, cb);

    char abuf[64];
    cb = sizeof abuf;
    char sub_a[128];
    WideCharToMultiByte(CP_ACP, 0, sub, -1, sub_a, sizeof sub_a, NULL, NULL);
    CHECK(RegGetValueA(HKEY_CURRENT_USER, sub_a, "SmallStr", RRF_RT_REG_SZ, &ty, abuf, &cb) == ERROR_SUCCESS &&
          ty == REG_SZ && strcmp(abuf, "hello-stack-buf") == 0, "SmallStr A");

    WCHAR big_out[600];
    cb = sizeof big_out;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, sub, L"BigStr", RRF_RT_REG_SZ, &ty, big_out, &cb) == ERROR_SUCCESS &&
          cb == sizeof big_s && wcscmp(big_out, big_s) == 0, "BigStr W heap fallback cb=%lu", cb);

    cb = sizeof wbuf;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, sub, L"ExpStr", RRF_RT_REG_SZ, &ty, wbuf, &cb) == ERROR_SUCCESS &&
          ty == REG_SZ && wcscmp(wbuf, L"EXPANDED_OK_tail") == 0, "ExpStr expanded");
    cb = sizeof wbuf;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, sub, L"ExpStr", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &ty, wbuf, &cb) == ERROR_SUCCESS &&
          ty == REG_EXPAND_SZ && wcscmp(wbuf, exp_s) == 0, "ExpStr NOEXPAND");

    /* Missing subkey vs missing value: Win11 leaves *type/*len untouched on missing subkey, zeros on missing value */
    ty = 0x1234; cb = 0x5678;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, L"Software\\NoSuchSubW1356", L"X", RRF_RT_ANY, &ty, NULL, &cb) == ERROR_FILE_NOT_FOUND &&
          ty == 0x1234 && cb == 0x5678, "missing subkey preserves type/len ty=%lx cb=%lx", ty, cb);
    ty = 0x1234; cb = 0x5678;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, sub, L"NoSuchVal", RRF_RT_ANY, &ty, NULL, &cb) == ERROR_FILE_NOT_FOUND &&
          ty == 0 && cb == 0, "missing value zeros type/len ty=%lx cb=%lx", ty, cb);
    /* Leading backslash on HKCU -> ERROR_BAD_PATHNAME */
    CHECK(RegGetValueW(HKEY_CURRENT_USER, L"\\Software", L"X", RRF_RT_ANY, NULL, NULL, NULL) == ERROR_BAD_PATHNAME, "leading backslash");
    /* RRF_ZEROONFAILURE clears buffer on missing subkey */
    DWORD zbuf = 0xCAFEBABEu; cb = sizeof zbuf;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, L"Software\\NoSuchSubW1356", L"X", RRF_RT_ANY | RRF_ZEROONFAILURE, NULL, &zbuf, &cb) == ERROR_FILE_NOT_FOUND &&
          zbuf == 0, "RRF_ZEROONFAILURE on missing subkey zbuf=%lx", zbuf);

    /* Multi-threaded rdlock/wrlock + watch + SuspendThread stress */
    HANDLE wev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_LAST_SET, wev, TRUE) == ERROR_SUCCESS, "RegNotifyChangeKeyValue");

    struct reg_stress_arg args[6];
    HANDLE thrs[6];
    for (int i = 0; i < 6; i++) {
        memset(&args[i], 0, sizeof args[i]);
        wcscpy(args[i].sub, sub);
        args[i].id = i;
        thrs[i] = CreateThread(NULL, 0, i < 4 ? reg_reader_thr : reg_writer_thr, &args[i], 0, NULL);
    }
    for (int i = 0; i < 6; i++) {
        Sleep(5);
        DWORD sc = SuspendThread(thrs[i]);
        CHECK(sc != (DWORD)-1, "SuspendThread reg worker %d", i);
        if (sc != (DWORD)-1) CHECK(ResumeThread(thrs[i]) != (DWORD)-1, "ResumeThread reg worker %d", i);
    }
    Sleep(30);
    for (int i = 0; i < 6; i++) InterlockedExchange(&args[i].stop, 1);
    CHECK(WaitForMultipleObjects(6, thrs, TRUE, 10000) == WAIT_OBJECT_0, "reg stress threads finished");
    for (int i = 0; i < 6; i++) {
        CHECK(args[i].iters > 0, "reg worker %d ran %ld iters", i, args[i].iters);
        CloseHandle(thrs[i]);
    }
    CHECK(WaitForSingleObject(wev, 2000) == WAIT_OBJECT_0, "registry watch fired");
    CloseHandle(wev);

    RegCloseKey(hk);
    RegDeleteTreeW(HKEY_CURRENT_USER, sub);
}

/* ---- 5. 64-shard rwlock CNG & CryptoAPI concurrency ---- */
struct crypto_arg {
    BCRYPT_ALG_HANDLE shared_alg;
    int id;
};
static const unsigned char SHA256_ABC[32] = {
    0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
    0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
};
static DWORD WINAPI crypto_stress_thr(void *p)
{
    struct crypto_arg *a = (struct crypto_arg *)p;
    HCRYPTPROV hp = 0;
    if (!CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        CHECK(0, "CryptAcquireContextW thr %d", a->id);
        return 1;
    }
    for (int i = 0; i < 150; i++) {
        /* CNG: shared alg handle + fresh hash handle */
        BCRYPT_HASH_HANDLE bh = NULL;
        unsigned char dig[32] = {0};
        NTSTATUS st = BCryptCreateHash(a->shared_alg, &bh, NULL, 0, NULL, 0, 0);
        if (st != 0 || BCryptHashData(bh, (PUCHAR)"abc", 3, 0) != 0 ||
            BCryptFinishHash(bh, dig, sizeof dig, 0) != 0 || memcmp(dig, SHA256_ABC, 32) != 0) {
            CHECK(0, "CNG hash mismatch thr=%d i=%d st=0x%lx", a->id, i, st);
            if (bh) BCryptDestroyHash(bh);
            break;
        }
        BCryptDestroyHash(bh);

        /* CryptoAPI: AddRef + hash + release */
        HCRYPTHASH ch = 0;
        DWORD dl = sizeof dig;
        memset(dig, 0, sizeof dig);
        if (!CryptContextAddRef(hp, NULL, 0) ||
            !CryptCreateHash(hp, CALG_SHA_256, 0, 0, &ch) ||
            !CryptHashData(ch, (const BYTE *)"abc", 3, 0) ||
            !CryptGetHashParam(ch, HP_HASHVAL, dig, &dl, 0) ||
            memcmp(dig, SHA256_ABC, 32) != 0) {
            CHECK(0, "CAPI hash mismatch thr=%d i=%d", a->id, i);
            if (ch) CryptDestroyHash(ch);
            break;
        }
        CryptDestroyHash(ch);
        CryptReleaseContext(hp, 0);
    }
    /* Leave one hash open on final release to exercise cross-shard hash sweep in capi_release_prov */
    HCRYPTHASH orphan = 0;
    CryptCreateHash(hp, CALG_SHA_256, 0, 0, &orphan);
    CHECK(CryptReleaseContext(hp, 0), "final CryptReleaseContext thr %d", a->id);
    return 0;
}
static void test_crypto_sharded_rwlock(void)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 && alg, "BCryptOpenAlgorithmProvider");
    struct crypto_arg args[8];
    HANDLE thrs[8];
    for (int i = 0; i < 8; i++) {
        args[i].shared_alg = alg;
        args[i].id = i;
        thrs[i] = CreateThread(NULL, 0, crypto_stress_thr, &args[i], 0, NULL);
    }
    CHECK(WaitForMultipleObjects(8, thrs, TRUE, 15000) == WAIT_OBJECT_0, "crypto stress threads done");
    for (int i = 0; i < 8; i++) CloseHandle(thrs[i]);
    CHECK(BCryptCloseAlgorithmProvider(alg, 0) == 0, "BCryptCloseAlgorithmProvider");
}

/* ---- 6. crypt_keys hardening: PFX cbData cap/probes, guest ptr probes, ft_of_st bounds ---- */
static void test_crypt_keys_hardening(void)
{
    /* H1D-14: PFX cbData cap (catches i386 negative sign-flip >= 0x80000000 and > 64 MiB) + bad pointers */
    BYTE dummy[8] = { 0x30, 0x06, 0x02, 0x01, 0x03, 0x30, 0x01, 0x00 };
    CRYPT_DATA_BLOB b_neg = { 0x80000010u, dummy };
    CHECK(!PFXIsPFXBlob(&b_neg), "PFXIsPFXBlob rejects 0x80000010");
    CHECK(!PFXVerifyPassword(&b_neg, L"", 0), "PFXVerifyPassword rejects 0x80000010");
    CHECK(PFXImportCertStore(&b_neg, L"", 0) == NULL, "PFXImportCertStore rejects 0x80000010");

    CRYPT_DATA_BLOB b_big = { (64u << 20) + 1u, dummy };
    CHECK(!PFXIsPFXBlob(&b_big), "PFXIsPFXBlob rejects >64MiB");

    CRYPT_DATA_BLOB b_badptr = { 16, (BYTE *)(uintptr_t)0x1000 };
    CHECK(!PFXIsPFXBlob(&b_badptr), "PFXIsPFXBlob rejects bad pbData");
    CHECK(!PFXIsPFXBlob((CRYPT_DATA_BLOB *)(uintptr_t)0x1000), "PFXIsPFXBlob rejects bad BLOB*");
    CHECK(!PFXVerifyPassword(&b_badptr, (LPCWSTR)(uintptr_t)0x1000, 0), "PFXVerifyPassword rejects bad pw");

    HCERTSTORE memst = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(memst != NULL, "CertOpenStore memory");
    if (memst) {
        CHECK(!PFXExportCertStoreEx(memst, (CRYPT_DATA_BLOB *)(uintptr_t)0x1000, L"", NULL, 0),
              "PFXExportCertStoreEx rejects bad out*");
        CRYPT_DATA_BLOB out_bad = { 4096, (BYTE *)(uintptr_t)0x1000 };
        CHECK(!PFXExportCertStoreEx(memst, &out_bad, L"", NULL, 0),
              "PFXExportCertStoreEx rejects bad out->pbData");
        CHECK(!PFXExportCertStoreEx(memst, &out_bad, (LPCWSTR)(uintptr_t)0x1000, NULL, 0),
              "PFXExportCertStoreEx rejects bad pw");
        CertCloseStore(memst, 0);
    }

    /* CryptAcquireCertificatePrivateKey bad pointers */
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh = 0;
    DWORD ks = 0; BOOL cf = FALSE;
    CHECK(!CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)(uintptr_t)0x1000, 0, NULL, &kh, &ks, &cf),
          "CryptAcquireCertificatePrivateKey rejects bad cert*");
    CHECK(!CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)dummy, 0, NULL, (HCRYPTPROV_OR_NCRYPT_KEY_HANDLE *)(uintptr_t)0x1000, &ks, &cf),
          "CryptAcquireCertificatePrivateKey rejects bad out*");
    CHECK(!CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)dummy, 0, NULL, &kh, (DWORD *)(uintptr_t)0x1000, &cf),
          "CryptAcquireCertificatePrivateKey rejects bad spec_out*");
    CHECK(!CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)dummy, 0, NULL, &kh, &ks, (BOOL *)(uintptr_t)0x1000),
          "CryptAcquireCertificatePrivateKey rejects bad caller_free*");

    /* CryptExportPublicKeyInfoEx & CryptSignCertificate bad pointers */
    CHECK(!CryptExportPublicKeyInfoEx(1, AT_SIGNATURE, X509_ASN_ENCODING, NULL, 0, NULL, NULL, (DWORD *)(uintptr_t)0x1000),
          "CryptExportPublicKeyInfoEx rejects bad len*");
    CRYPT_ALGORITHM_IDENTIFIER bad_alg = { (LPSTR)(uintptr_t)0x1000, { 0, NULL } };
    DWORD slen = 0;
    CHECK(!CryptSignCertificate(0, 0, X509_ASN_ENCODING, dummy, sizeof dummy, &bad_alg, NULL, NULL, &slen),
          "CryptSignCertificate rejects bad alg->pszObjId");
    char unterm_oid[512];
    memset(unterm_oid, '1', sizeof unterm_oid);
    CRYPT_ALGORITHM_IDENTIFIER unterm_alg = { unterm_oid, { 0, NULL } };
    CHECK(!CryptSignCertificate(0, 0, X509_ASN_ENCODING, dummy, sizeof dummy, &unterm_alg, NULL, NULL, &slen),
          "CryptSignCertificate rejects unterminated alg->pszObjId");
    CHECK(!CryptSignCertificate(0, 0, X509_ASN_ENCODING, dummy, sizeof dummy, (CRYPT_ALGORITHM_IDENTIFIER *)(uintptr_t)0x1000, NULL, NULL, &slen),
          "CryptSignCertificate rejects bad alg*");

    /* H1C-7: CertCreateSelfSignCertificate ft_of_st bounds validation & bad pointers */
    BYTE subj_buf[128]; DWORD subj_len = sizeof subj_buf;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=W1356Test", CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj = { subj_len, subj_buf };

    HCRYPTPROV hprov = 0;
    HCRYPTKEY hkey = 0;
    CHECK(CryptAcquireContextW(&hprov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "selfsign prov");
    CHECK(CryptGenKey(hprov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hkey), "selfsign key");

    SYSTEMTIME bad_dates[] = {
        { 1600, 12, 0, 31, 0, 0, 0, 0 },   /* pre-1601: must NOT wrap to ~60000 */
        { 0,    1,  0, 1,  0, 0, 0, 0 },   /* year 0 */
        { 2024, 0,  0, 1,  0, 0, 0, 0 },   /* month 0 */
        { 2024, 13, 0, 1,  0, 0, 0, 0 },   /* month 13 */
        { 2024, 1,  0, 0,  0, 0, 0, 0 },   /* day 0 */
        { 2023, 2,  0, 29, 0, 0, 0, 0 },   /* non-leap Feb 29 */
        { 2024, 2,  0, 30, 0, 0, 0, 0 },   /* leap Feb 30 */
        { 2024, 4,  0, 31, 0, 0, 0, 0 },   /* Apr 31 */
        { 2024, 1,  0, 1,  24, 0, 0, 0 },  /* hour 24 */
    };
    for (size_t i = 0; i < sizeof(bad_dates) / sizeof(bad_dates[0]); i++) {
        SetLastError(0);
        PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(hprov, &subj, CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                                          NULL, NULL, &bad_dates[i], NULL, NULL);
        CHECK(cc == NULL && GetLastError() == (DWORD)E_INVALIDARG,
              "bad start date[%zu] y=%u m=%u d=%u cc=%p", i, bad_dates[i].wYear, bad_dates[i].wMonth, bad_dates[i].wDay, cc);
        if (cc) CertFreeCertificateContext(cc);

        SetLastError(0);
        cc = CertCreateSelfSignCertificate(hprov, &subj, CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                           NULL, NULL, NULL, &bad_dates[i], NULL);
        CHECK(cc == NULL && GetLastError() == (DWORD)E_INVALIDARG,
              "bad end date[%zu] cc=%p", i, cc);
        if (cc) CertFreeCertificateContext(cc);
    }

    /* Bad guest pointers on CertCreateSelfSignCertificate */
    CHECK(CertCreateSelfSignCertificate(hprov, (CERT_NAME_BLOB *)(uintptr_t)0x1000, CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                        NULL, NULL, NULL, NULL, NULL) == NULL, "bad subject*");
    CHECK(CertCreateSelfSignCertificate(hprov, &subj, CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                        NULL, NULL, (SYSTEMTIME *)(uintptr_t)0x1000, NULL, NULL) == NULL, "bad start*");
    CHECK(CertCreateSelfSignCertificate(hprov, &subj, CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                        NULL, NULL, NULL, NULL, (PCERT_EXTENSIONS)(uintptr_t)0x1000) == NULL, "bad exts*");

    /* Valid leap day 2024-02-29 -> 2025-02-28 succeeds and preserves exact NotBefore/NotAfter */
    SYSTEMTIME ok_start = { 2024, 2, 0, 29, 12, 34, 56, 0 };
    SYSTEMTIME ok_end   = { 2025, 2, 0, 28, 12, 34, 56, 0 };
    PCCERT_CONTEXT good = CertCreateSelfSignCertificate(hprov, &subj, CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                                                        NULL, NULL, &ok_start, &ok_end, NULL);
    CHECK(good != NULL, "valid leap-day self-sign cert");
    if (good) {
        SYSTEMTIME st_nb = {0}, st_na = {0};
        FileTimeToSystemTime(&good->pCertInfo->NotBefore, &st_nb);
        FileTimeToSystemTime(&good->pCertInfo->NotAfter, &st_na);
        CHECK(st_nb.wYear == 2024 && st_nb.wMonth == 2 && st_nb.wDay == 29 && st_nb.wHour == 12,
              "NotBefore %u-%u-%u %u:%u:%u", st_nb.wYear, st_nb.wMonth, st_nb.wDay, st_nb.wHour, st_nb.wMinute, st_nb.wSecond);
        CHECK(st_na.wYear == 2025 && st_na.wMonth == 2 && st_na.wDay == 28 && st_na.wHour == 12,
              "NotAfter %u-%u-%u", st_na.wYear, st_na.wMonth, st_na.wDay);
        CertFreeCertificateContext(good);
    }
    if (hkey) CryptDestroyKey(hkey);
    if (hprov) CryptReleaseContext(hprov, 0);
}

/* ---- 7. Services & MSXML smoke ---- */
static void test_services_and_msxml_smoke(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (scm) {
        DWORD need = 0, cnt = 0, resume = 0;
        EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                              NULL, 0, &need, &cnt, &resume, NULL);
        CHECK(need > 0 || GetLastError() == ERROR_MORE_DATA || GetLastError() == ERROR_SUCCESS, "EnumServicesStatusExW");
        CloseServiceHandle(scm);
    }
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    CLSID clsid;
    if (SUCCEEDED(CLSIDFromProgID(L"MSXML2.XMLHTTP.6.0", &clsid))) {
        IUnknown *unk = NULL;
        HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "CoCreateInstance MSXML2.XMLHTTP.6.0 hr=0x%lx", hr);
        if (unk) unk->lpVtbl->Release(unk);
    }
    CoUninitialize();
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_ws2_dekker_and_accept_listener();
    test_pipe_dekker_and_suspend();
    test_winhttp_ws_send_suspend_and_cancel();
    test_registry_rwlock_and_reggetvalue();
    test_crypto_sharded_rwlock();
    test_crypt_keys_hardening();
    test_services_and_msxml_smoke();

    WSACleanup();
    if (!g_fails) printf("WAVE_1356_HUNT1_NET_PIPE_REG OK\n");
    else printf("WAVE_1356_HUNT1_NET_PIPE_REG FAILED (%ld failures)\n", g_fails);
    return (int)g_fails;
}
