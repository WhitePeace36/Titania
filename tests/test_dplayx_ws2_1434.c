/*
 * Wave 1434: Win11 10.0.26100 dplayx & ws2_32 conformance regression test:
 *   1. TCP bind() + listen() over prior TIME_WAIT socket without SO_REUSEADDR
 *      (dplayx:dplayx repeated joinSession port reuse regression; preserves SO_REUSEADDR=0
 *       and SO_EXCLUSIVEADDRUSE conflict semantics).
 *   2. Win11 MEM_WRITE_WATCH no-trigger on socket receives (overlapped WSARecv,
 *      synchronous recv/recvfrom, overlapped WSARecvFrom, pre-dirty page preservation,
 *      and UFFD write-watch re-arming for subsequent user writes).
 *   3. Win11 offline DNS error parity (GetAddrInfoW / getaddrinfo on unresolvable host).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static void make_tcp_pair(SOCKET *s_out, SOCKET *c_out)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = {0};
    int al = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0, "pair bind err=%d", WSAGetLastError());
    CHECK(listen(l, 4) == 0, "pair listen err=%d", WSAGetLastError());
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0, "pair getsockname err=%d", WSAGetLastError());

    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof(a)) == 0, "pair connect err=%d", WSAGetLastError());
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "pair accept err=%d", WSAGetLastError());
    closesocket(l);
    *s_out = s;
    *c_out = c;
}

static void test_timewait_relisten(void)
{
    struct sockaddr_in a = {0};
    int al = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = 0;

    SOCKET l1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(l1 != INVALID_SOCKET, "l1 socket err=%d", WSAGetLastError());
    CHECK(bind(l1, (struct sockaddr *)&a, sizeof(a)) == 0, "l1 bind err=%d", WSAGetLastError());
    CHECK(listen(l1, SOMAXCONN) == 0, "l1 listen err=%d", WSAGetLastError());
    CHECK(getsockname(l1, (struct sockaddr *)&a, &al) == 0, "l1 getsockname err=%d", WSAGetLastError());
    unsigned short port = a.sin_port;
    CHECK(port != 0, "ephemeral port is 0");

    /* Repeatedly close accepted server socket first (producing TIME_WAIT on port), then
     * re-bind and re-listen on the exact same port WITHOUT SO_REUSEADDR (like dplayx). */
    for (int round = 0; round < 3; round++) {
        SOCKET l = (round == 0) ? l1 : socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (round > 0) {
            struct sockaddr_in ba = {0};
            ba.sin_family = AF_INET;
            ba.sin_addr.s_addr = htonl(INADDR_ANY);
            ba.sin_port = port;
            int ru = -1, rul = sizeof(ru);
            CHECK(bind(l, (struct sockaddr *)&ba, sizeof(ba)) == 0,
                  "round %d bind over TIME_WAIT err=%d", round, WSAGetLastError());
            CHECK(listen(l, SOMAXCONN) == 0,
                  "round %d listen over TIME_WAIT err=%d", round, WSAGetLastError());
            CHECK(getsockopt(l, SOL_SOCKET, SO_REUSEADDR, (char *)&ru, &rul) == 0 && ru == 0,
                  "round %d SO_REUSEADDR should remain 0 (got %d)", round, ru);
        }

        struct sockaddr_in ca = {0};
        ca.sin_family = AF_INET;
        ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ca.sin_port = port;
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(c, (struct sockaddr *)&ca, sizeof(ca)) == 0,
              "round %d connect err=%d", round, WSAGetLastError());
        SOCKET acc = accept(l, NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "round %d accept err=%d", round, WSAGetLastError());

        char msg[8] = {0};
        CHECK(send(c, "ping", 4, 0) == 4, "round %d send", round);
        CHECK(recv(acc, msg, 4, 0) == 4 && memcmp(msg, "ping", 4) == 0, "round %d recv", round);
        CHECK(send(acc, "pong", 4, 0) == 4, "round %d send reply", round);
        CHECK(recv(c, msg, 4, 0) == 4 && memcmp(msg, "pong", 4) == 0, "round %d recv reply", round);

        /* Close server side first so local port enters TIME_WAIT on Linux. */
        closesocket(acc);
        closesocket(c);
        closesocket(l);
    }

    /* Verify active listener without SO_REUSEADDR still rejects duplicate bind on same port. */
    SOCKET act = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in ba = {0};
    ba.sin_family = AF_INET;
    ba.sin_addr.s_addr = htonl(INADDR_ANY);
    ba.sin_port = port;
    CHECK(bind(act, (struct sockaddr *)&ba, sizeof(ba)) == 0, "act bind err=%d", WSAGetLastError());
    CHECK(listen(act, SOMAXCONN) == 0, "act listen err=%d", WSAGetLastError());

    SOCKET dup = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(dup, (struct sockaddr *)&ba, sizeof(ba)) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEADDRINUSE,
          "dup bind should fail WSAEADDRINUSE, got err=%d", WSAGetLastError());
    closesocket(dup);
    closesocket(act);
}

static void test_write_watch_recv(void)
{
    const SIZE_T sz = 0x10000;
    char *base = (char *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!base) {
        CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc(MEM_WRITE_WATCH) err=%lu", GetLastError());
        return;
    }

    void *pages[64];
    ULONG_PTR cnt = 64;
    ULONG gran = 0;

    memset(base, 0, sz);
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0 && cnt == 16,
          "initial reset cnt=%Iu", cnt);

    SOCKET src = INVALID_SOCKET, dst = INVALID_SOCKET;
    make_tcp_pair(&dst, &src);

    /* 1. Overlapped WSARecv into page 0 and page 4 while user writes page 1. */
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    WSABUF bufs[2];
    bufs[0].buf = base;
    bufs[0].len = 5;
    bufs[1].buf = base + 0x4000;
    bufs[1].len = 0x4000;
    DWORD flags = 0, got = 0;
    int rc = WSARecv(dst, bufs, 2, NULL, &flags, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
          "WSARecv pending rc=%d err=%d", rc, WSAGetLastError());

    base[0x1000] = 0x5A;
    CHECK(send(src, "test message", 13, 0) == 13, "send 13");
    CHECK(GetOverlappedResult((HANDLE)dst, &ov, &got, TRUE) && got == 13,
          "GetOverlappedResult got=%lu err=%lu", got, GetLastError());
    CHECK(memcmp(base, "test ", 5) == 0, "buf0 data mismatch");
    CHECK(memcmp(base + 0x4000, "message", 8) == 0, "buf1 data mismatch");

    cnt = 64;
    CHECK(GetWriteWatch(0, base, sz, pages, &cnt, &gran) == 0, "GetWriteWatch after WSARecv");
    CHECK(cnt == 1 && pages[0] == base + 0x1000,
          "expected only user page 1 dirty, got cnt=%Iu page0=%p (base=%p)", cnt, pages[0], base);

    base[0x2000] = 0x7B;
    cnt = 64;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0, "GetWriteWatch reset");
    CHECK(cnt == 2 && pages[0] == base + 0x1000 && pages[1] == base + 0x2000,
          "expected pages 1+2 dirty, got cnt=%Iu", cnt);

    /* 2. Pre-dirty page 0 must stay dirty after WSARecv, while clean page 4 stays clean. */
    CloseHandle(ov.hEvent);
    base[0x100] = 0x33;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    flags = 0;
    rc = WSARecv(dst, bufs, 2, NULL, &flags, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv 2 pending");
    CHECK(send(src, "abcde12345", 10, 0) == 10, "send 10");
    CHECK(GetOverlappedResult((HANDLE)dst, &ov, &got, TRUE) && got == 10, "GetOverlappedResult 2");
    CHECK(memcmp(base, "abcde", 5) == 0 && memcmp(base + 0x4000, "12345", 5) == 0, "buf data 2");
    cnt = 64;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0, "GetWriteWatch pre-dirty");
    CHECK(cnt == 1 && pages[0] == base, "expected only pre-dirty page 0, got cnt=%Iu", cnt);
    CloseHandle(ov.hEvent);

    /* 3. Synchronous recv() and recvfrom() into clean page 0 must not trigger write watch. */
    CHECK(send(src, "sync1", 5, 0) == 5, "send sync1");
    CHECK(recv(dst, base, 5, 0) == 5 && memcmp(base, "sync1", 5) == 0, "sync recv");
    cnt = 64;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0 && cnt == 0,
          "sync recv dirty cnt=%Iu", cnt);

    CHECK(send(src, "sync2", 5, 0) == 5, "send sync2");
    CHECK(recvfrom(dst, base + 0x3000, 5, 0, NULL, NULL) == 5 && memcmp(base + 0x3000, "sync2", 5) == 0, "sync recvfrom");
    cnt = 64;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0 && cnt == 0,
          "sync recvfrom dirty cnt=%Iu", cnt);

    /* 4. Subsequent user write to page 0 MUST still trigger write watch (WP re-armed). */
    base[0] = 'Z';
    cnt = 64;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0 &&
          cnt == 1 && pages[0] == base,
          "post-recv user write cnt=%Iu", cnt);

    /* 5. Overlapped WSARecvFrom on UDP into scattered watched pages. */
    SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET uc = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in ua = {0};
    int ual = sizeof(ua);
    ua.sin_family = AF_INET;
    ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(us, (struct sockaddr *)&ua, sizeof(ua)) == 0, "udp bind");
    CHECK(getsockname(us, (struct sockaddr *)&ua, &ual) == 0, "udp getsockname");

    WSAOVERLAPPED uov;
    memset(&uov, 0, sizeof(uov));
    uov.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    WSABUF ubufs[2];
    ubufs[0].buf = base;
    ubufs[0].len = 4;
    ubufs[1].buf = base + 0x2000;
    ubufs[1].len = 0x1000;
    flags = 0;
    struct sockaddr_in from = {0};
    int fromlen = sizeof(from);
    rc = WSARecvFrom(us, ubufs, 2, NULL, &flags, (struct sockaddr *)&from, &fromlen, &uov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecvFrom pending");
    CHECK(sendto(uc, "udppayload", 10, 0, (struct sockaddr *)&ua, sizeof(ua)) == 10, "udp sendto");
    CHECK(GetOverlappedResult((HANDLE)us, &uov, &got, TRUE) && got == 10, "udp GetOverlappedResult");
    CHECK(memcmp(base, "udpp", 4) == 0 && memcmp(base + 0x2000, "ayload", 6) == 0, "udp data");
    cnt = 64;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, sz, pages, &cnt, &gran) == 0 && cnt == 0,
          "WSARecvFrom dirty cnt=%Iu", cnt);

    CloseHandle(uov.hEvent);
    closesocket(us);
    closesocket(uc);
    closesocket(src);
    closesocket(dst);
    VirtualFree(base, 0, MEM_FREE);
}

static void test_dns_unresolvable(void)
{
    ADDRINFOW *resW = (ADDRINFOW *)(uintptr_t)0xdeadbeef;
    WSASetLastError(0xdeadbeef);
    int r = GetAddrInfoW(L"nonexistent.invalid", NULL, NULL, &resW);
    CHECK(r == WSAHOST_NOT_FOUND, "GetAddrInfoW(invalid) expected %d got %d", WSAHOST_NOT_FOUND, r);
    CHECK(WSAGetLastError() == WSAHOST_NOT_FOUND, "WSAGetLastError expected %d got %d", WSAHOST_NOT_FOUND, WSAGetLastError());
    CHECK(resW == NULL, "resW should be NULL");

    struct addrinfo *resA = (struct addrinfo *)(uintptr_t)0xdeadbeef;
    WSASetLastError(0xdeadbeef);
    r = getaddrinfo("nonexistent.invalid", NULL, NULL, &resA);
    CHECK(r == WSAHOST_NOT_FOUND, "getaddrinfo(invalid) expected %d got %d", WSAHOST_NOT_FOUND, r);
    CHECK(WSAGetLastError() == WSAHOST_NOT_FOUND, "WSAGetLastError expected %d got %d", WSAHOST_NOT_FOUND, WSAGetLastError());
    CHECK(resA == NULL, "resA should be NULL");
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        printf("WSAStartup failed\n");
        return 1;
    }
    test_timewait_relisten();
    test_write_watch_recv();
    test_dns_unresolvable();
    WSACleanup();
    printf("test_dplayx_ws2_1434: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_DPLAYX_WS2_1434 OK\n");
    return g_fail ? 1 : 0;
}
