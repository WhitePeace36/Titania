/*
 * Regression tests for B26-SOCKETS-WINSOCK-HTTP:
 *   fionread (NETST-1): UDP FIONREAD sum of all waiting datagrams, empty datagrams, 300 datagrams, concurrent threads
 *   psn      (WSK-4):   ProcessSocketNotifications persistent level re-notify, edge empty-only, closesocket quiet,
 *                       validation, x86 ENABLE -> WSAEINVAL (Win11 26100 sweep373/382)
 *   send     (NETST-17, NETST-14): blocking 4 MB send/WSASend with SO_SNDTIMEO taken whole + next send times out;
 *                       ConnectEx after DisconnectEx(TF_REUSE_SOCKET) with delayed peer close
 *   w11      (W11-10, NETST-11): UDP 0.0.0.0/127.255.255.255, multicast bind & IP_ADD/DROP_MEMBERSHIP, AF_UNIX bind/connect/ConnectEx
 *   http     (NAMESRV-1, SNU-16): WinHTTP send timeout, WinINet send/data-send/data-recv timeouts & MAX_CONNS_PER_SERVER
 *   resolve  (NAMESRV-1, under tests/name_server.sh): WinHttpSetTimeouts resolve_ms with long/infinite connect_ms
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fail;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#ifndef AF_UNIX
#define AF_UNIX 1
#endif
typedef struct { USHORT sun_family; char sun_path[108]; } MY_SOCKADDR_UN;

static void tcp_pair(SOCKET *c, SOCKET *s)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    int al = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(ls, (struct sockaddr *)&a, sizeof a) && !getsockname(ls, (struct sockaddr *)&a, &al) && !listen(ls, 4), "tcp_pair listen");
    *c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!connect(*c, (struct sockaddr *)&a, sizeof a), "tcp_pair connect");
    *s = accept(ls, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "tcp_pair accept");
    closesocket(ls);
}

static u_long fionread(SOCKET s)
{
    u_long n = 0xdeadbeefu;
    CHECK(ioctlsocket(s, FIONREAD, &n) == 0, "FIONREAD err=%d", WSAGetLastError());
    return n;
}

/* ---- NETST-1: UDP FIONREAD ---- */
typedef struct { SOCKET s; volatile LONG stop; volatile LONG bad; volatile LONG calls; } fion_ctx;
static DWORD WINAPI fion_reader(void *p)
{
    fion_ctx *c = (fion_ctx *)p;
    for (int i = 0; i < 1500 && !c->stop; i++) {
        u_long n = 0;
        if (ioctlsocket(c->s, FIONREAD, &n) != 0 || n != 500) InterlockedIncrement(&c->bad);
        InterlockedIncrement(&c->calls);
    }
    return 0;
}
static DWORD WINAPI fion_peeker(void *p)
{
    fion_ctx *c = (fion_ctx *)p;
    char buf[128];
    for (int i = 0; i < 1500 && !c->stop; i++) {
        int r = recv(c->s, buf, sizeof buf, MSG_PEEK);
        if (r != 100) InterlockedIncrement(&c->bad);
        InterlockedIncrement(&c->calls);
    }
    return 0;
}

static void part_fionread(void)
{
    SOCKET r = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { 0 };
    int al = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(r, (struct sockaddr *)&a, sizeof a) && !getsockname(r, (struct sockaddr *)&a, &al), "udp bind");
    CHECK(fionread(r) == 0, "empty queue");

    /* 3 + 5 + 7 = 15, then drain one by one */
    CHECK(sendto(s, "aaa", 3, 0, (struct sockaddr *)&a, al) == 3, "send 3");
    CHECK(sendto(s, "bbbbb", 5, 0, (struct sockaddr *)&a, al) == 5, "send 5");
    CHECK(sendto(s, "ccccccc", 7, 0, (struct sockaddr *)&a, al) == 7, "send 7");
    Sleep(10);
    CHECK(fionread(r) == 15, "3+5+7=%lu want 15", fionread(r));
    char buf[64];
    CHECK(recv(r, buf, sizeof buf, 0) == 3, "recv 3");
    CHECK(fionread(r) == 12, "5+7=%lu want 12", fionread(r));
    CHECK(recv(r, buf, sizeof buf, 0) == 5, "recv 5");
    CHECK(fionread(r) == 7, "7=%lu want 7", fionread(r));
    CHECK(recv(r, buf, sizeof buf, 0) == 7, "recv 7");
    CHECK(fionread(r) == 0, "drained=%lu want 0", fionread(r));

    /* Empty datagrams: lone [0] repeated FIONREAD + MSG_PEEK -> 1; [0,0] -> 1; [0,3] -> 3 (Win11 SOCK-Q1) */
    CHECK(sendto(s, "", 0, 0, (struct sockaddr *)&a, al) == 0, "send 0solo");
    Sleep(10);
    CHECK(fionread(r) == 1 && fionread(r) == 1, "repeated [0]=%lu want 1", fionread(r));
    CHECK(recv(r, buf, sizeof buf, MSG_PEEK) == 0 && fionread(r) == 1, "peek [0] then fionread=%lu", fionread(r));
    CHECK(recv(r, buf, sizeof buf, 0) == 0 && fionread(r) == 0, "drain [0]");
    CHECK(sendto(s, "", 0, 0, (struct sockaddr *)&a, al) == 0, "send 0a");
    CHECK(sendto(s, "", 0, 0, (struct sockaddr *)&a, al) == 0, "send 0b");
    Sleep(10);
    CHECK(fionread(r) == 1 && fionread(r) == 1, "[0,0]=%lu want 1", fionread(r));
    CHECK(recv(r, buf, sizeof buf, 0) == 0 && recv(r, buf, sizeof buf, 0) == 0, "drain 0s");
    CHECK(sendto(s, "", 0, 0, (struct sockaddr *)&a, al) == 0, "send 0c");
    CHECK(sendto(s, "xyz", 3, 0, (struct sockaddr *)&a, al) == 3, "send xyz");
    Sleep(10);
    CHECK(fionread(r) == 3 && fionread(r) == 3, "[0,3]=%lu want 3", fionread(r));
    CHECK(recv(r, buf, sizeof buf, 0) == 0 && recv(r, buf, sizeof buf, 0) == 3, "drain [0,3]");

    /* Truncated recv followed by FIONREAD of next datagram */
    CHECK(sendto(s, "12345", 5, 0, (struct sockaddr *)&a, al) == 5, "send 5t");
    Sleep(5);
    CHECK(fionread(r) == 5, "single 5=%lu", fionread(r));
    CHECK(sendto(s, "abcdef", 6, 0, (struct sockaddr *)&a, al) == 6, "send 6t");
    Sleep(5);
    int tr = recv(r, buf, 2, 0);
    CHECK(tr == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE, "trunc recv=%d err=%d", tr, WSAGetLastError());
    CHECK(fionread(r) == 6, "after trunc=%lu want 6", fionread(r));
    CHECK(recv(r, buf, sizeof buf, 0) == 6, "drain 6t");

    /* 1-datagram drain loop (verifies 1-pkt fast path keeps offset synced) */
    for (int i = 0; i < 50; i++) {
        char m[8] = "1234567";
        int len = (i % 7) + 1;
        CHECK(sendto(s, m, len, 0, (struct sockaddr *)&a, al) == len, "loop send %d", i);
        for (int w = 0; w < 20 && fionread(r) == 0; w++) Sleep(1);
        CHECK(fionread(r) == (u_long)len, "loop %d fionread=%lu want %d", i, fionread(r), len);
        CHECK(recv(r, buf, sizeof buf, 0) == len, "loop recv %d", i);
    }

    /* 300 x 1 byte -> 300 (Win11 SOCK-Q1); large 20000 + 20000 -> 40000 */
    int big_rb = 1 << 20;
    setsockopt(r, SOL_SOCKET, SO_RCVBUF, (char *)&big_rb, sizeof big_rb);
    for (int i = 0; i < 300; i++) CHECK(sendto(s, "x", 1, 0, (struct sockaddr *)&a, al) == 1, "send300 %d", i);
    Sleep(15);
    CHECK(fionread(r) == 300, "300x1=%lu want 300", fionread(r));
    for (int i = 0; i < 300; i++) CHECK(recv(r, buf, sizeof buf, 0) == 1, "recv300 %d", i);
    static char b20[20000];
    CHECK(sendto(s, b20, 20000, 0, (struct sockaddr *)&a, al) == 20000, "send 20k a");
    CHECK(sendto(s, b20, 20000, 0, (struct sockaddr *)&a, al) == 20000, "send 20k b");
    Sleep(10);
    CHECK(fionread(r) == 40000, "20k+20k=%lu want 40000", fionread(r));
    CHECK(recv(r, b20, 20000, 0) == 20000 && recv(r, b20, 20000, 0) == 20000, "drain 40k");

    /* Concurrent FIONREAD + MSG_PEEK on 5 x 100B datagrams (NETST-1b race check) */
    char p100[100];
    memset(p100, 'P', sizeof p100);
    for (int i = 0; i < 5; i++) CHECK(sendto(s, p100, 100, 0, (struct sockaddr *)&a, al) == 100, "send100 %d", i);
    Sleep(10);
    fion_ctx fc1 = { r, 0, 0, 0 }, fc2 = { r, 0, 0, 0 }, fc3 = { r, 0, 0, 0 };
    HANDLE th[3];
    th[0] = CreateThread(NULL, 0, fion_reader, &fc1, 0, NULL);
    th[1] = CreateThread(NULL, 0, fion_reader, &fc2, 0, NULL);
    th[2] = CreateThread(NULL, 0, fion_peeker, &fc3, 0, NULL);
    CHECK(WaitForMultipleObjects(3, th, TRUE, 5000) == WAIT_OBJECT_0, "concurrent fionread join");
    for (int i = 0; i < 3; i++) CloseHandle(th[i]);
    CHECK(fc1.bad == 0 && fc2.bad == 0 && fc3.bad == 0, "concurrent bad: r1=%ld r2=%ld peek=%ld", fc1.bad, fc2.bad, fc3.bad);
    closesocket(r);
    closesocket(s);
}

/* ---- WSK-4: ProcessSocketNotifications ---- */
typedef struct {
    SOCKET socket;
    void *completion_key;
    uint16_t event_filter;
    uint8_t operation;
    uint8_t trigger_flags;
    DWORD registration_result;
} MY_PSN_REG;
typedef DWORD (WINAPI *pfn_PSN)(HANDLE, UINT32, MY_PSN_REG *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);
static pfn_PSN g_psn;

static DWORD psn_op(HANDLE port, SOCKET s, void *key, uint16_t filter, uint8_t op, uint8_t trig, DWORD *out_res)
{
    MY_PSN_REG r = { s, key, filter, op, trig, 0x77777777u };
    DWORD rc = g_psn(port, 1, &r, 0, 0, NULL, NULL);
    if (out_res) *out_res = r.registration_result;
    return rc;
}

static DWORD psn_deq(HANDLE port, DWORD ms, ULONG_PTR *key, DWORD *ev, UINT32 *got_out)
{
    OVERLAPPED_ENTRY e[4];
    UINT32 got = 85;
    DWORD rc = g_psn(port, 0, NULL, ms, 4, e, &got);
    if (got_out) *got_out = got;
    if (rc == 0 && got >= 1) {
        if (key) *key = e[0].lpCompletionKey;
        if (ev) *ev = e[0].dwNumberOfBytesTransferred;
    } else {
        if (key) *key = 0;
        if (ev) *ev = 0;
    }
    return rc;
}

static void part_psn(void)
{
    g_psn = (pfn_PSN)(void *)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "ProcessSocketNotifications");
    CHECK(g_psn != NULL, "ProcessSocketNotifications export");
    if (!g_psn) return;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    SOCKET c, s;
    tcp_pair(&c, &s);

    /* Whole-call validation (both arches, sweep373) */
    CHECK(g_psn(port, 0, NULL, 0, 0, NULL, NULL) == ERROR_INVALID_PARAMETER, "nothing to do -> 87");
    {
        MY_PSN_REG r = { s, (void *)0x1440, 1, 1, 0x06, 119 };
        UINT32 cnt = 85;
        CHECK(g_psn(port, 1, &r, 0, 0, NULL, &cnt) == WSAEINVAL && r.registration_result == 119 && cnt == 85, "0 entries + count -> 10022");
        CHECK(g_psn(port, 1, &r, 50, 0, NULL, NULL) == WSAEINVAL && r.registration_result == 119, "0 entries + time -> 10022");
        OVERLAPPED_ENTRY e[2];
        CHECK(g_psn(port, 1, &r, 0, 2, e, NULL) == WSAEINVAL && r.registration_result == 119, "entries without count -> 10022");
        MY_PSN_REG bad = { (SOCKET)0xdead, (void *)0x1440, 1, 1, 0x06, 119 };
        CHECK(g_psn(port, 1, &bad, 0, 0, NULL, NULL) == WSAENOTSOCK && bad.registration_result == 119, "bad socket -> 10038");
    }

    /* Per-entry invalid ops/filters/triggers -> 0, registrationResult 10022 */
    DWORD res = 0;
    CHECK(psn_op(port, s, (void *)1, 1, 0, 0x06, &res) == 0 && res == WSAEINVAL, "op 0 -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 1, 3, 0x06, &res) == 0 && res == WSAEINVAL, "op 3 -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 0, 1, 0x06, &res) == 0 && res == WSAEINVAL, "filter 0 -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 0x40, 1, 0x06, &res) == 0 && res == WSAEINVAL, "filter 0x40 -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 1, 1, 0x00, &res) == 0 && res == WSAEINVAL, "trig 0 -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 1, 1, 0x01, &res) == 0 && res == WSAEINVAL, "trig oneshot-only -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 1, 1, 0x08, &res) == 0 && res == WSAEINVAL, "trig edge-only -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)1, 1, 1, 0x0C, &res) == 0 && res == WSAEINVAL, "trig level|edge -> 10022 got %lu", res);

#ifndef _WIN64
    /* WoW64 / i386 (Win11 26100 sweep373 & sweep382): every ENABLE gets registrationResult 10022; DISABLE/REMOVE get 0 */
    CHECK(psn_op(port, s, (void *)0x1440, 1, 1, 0x06, &res) == 0 && res == WSAEINVAL, "x86 enable level_pers -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)0x1440, 1, 1, 0x05, &res) == 0 && res == WSAEINVAL, "x86 enable level_one -> 10022 got %lu", res);
    CHECK(psn_op(port, s, (void *)0x1440, 1, 2, 0, &res) == 0 && res == 0, "x86 disable -> 0 got %lu", res);
    CHECK(psn_op(port, s, (void *)0x1440, 0, 4, 0, &res) == 0 && res == 0, "x86 remove -> 0 got %lu", res);
    ULONG_PTR k = 0; DWORD ev = 0; UINT32 got = 0;
    CHECK(psn_deq(port, 500, &k, &ev, &got) == 0 && got == 1 && k == 0x1440 && ev == 0x80, "x86 remove event: got=%u k=%Ix ev=%#lx", got, k, ev);
#else
    /* x64: persistent level IN re-notifies while bytes remain unread (7 of 10 unread) */
    ULONG_PTR k = 0; DWORD ev = 0; UINT32 got = 0;
    CHECK(psn_op(port, s, (void *)0x1440, 0x01 /* IN */, 1, 0x06 /* PERSISTENT|LEVEL */, &res) == 0 && res == 0, "enable level_pers IN");
    CHECK(psn_deq(port, 50, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "empty timeout");
    CHECK(send(c, "0123456789", 10, 0) == 10, "send 10");
    CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "10 unread first: ev=%#lx", ev);
    CHECK(psn_deq(port, 200, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "10 unread again: ev=%#lx", ev);
    char b[16];
    CHECK(recv(s, b, 3, 0) == 3, "read 3 of 10");
    CHECK(psn_deq(port, 200, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "7 unread first: ev=%#lx", ev);
    CHECK(psn_deq(port, 200, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "7 unread again: ev=%#lx", ev);
    CHECK(recv(s, b, 7, 0) == 7, "read remaining 7");
    CHECK(psn_deq(port, 60, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "all read -> timeout");

    /* Register + dequeue with timeout 0 on already-ready OUT socket returns immediately */
    {
        MY_PSN_REG r = { s, (void *)0x2222, 0x02 /* OUT */, 1, 0x06, 119 };
        OVERLAPPED_ENTRY e[4]; got = 0;
        DWORD rc = g_psn(port, 1, &r, 0, 4, e, &got);
        CHECK(rc == 0 && r.registration_result == 0 && got == 1 && e[0].dwNumberOfBytesTransferred == 0x02,
              "immediate time_0 OUT rc=%lu res=%lu got=%u ev=%#lx", rc, r.registration_result, got, got ? e[0].dwNumberOfBytesTransferred : 0ul);
        CHECK(psn_deq(port, 200, &k, &ev, &got) == 0 && got == 1 && ev == 0x02, "persistent OUT again");
    }

    /* Edge persistent: never reports already-writable OUT or unread second byte */
    CHECK(psn_op(port, s, (void *)0x3333, 0x07 /* IN|OUT|HANGUP */, 1, 0x0A /* PERSISTENT|EDGE */, &res) == 0 && res == 0, "enable edge_pers");
    CHECK(psn_deq(port, 60, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "edge quiet on already-OUT");
    CHECK(send(c, "a", 1, 0) == 1, "edge send a");
    CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "edge first byte -> {1} got %#lx", ev);
    CHECK(send(c, "b", 1, 0) == 1, "edge send b while a unread");
    CHECK(psn_deq(port, 80, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "edge quiet on 2nd byte while unread (ev=%#lx)", ev);
    CHECK(recv(s, b, 2, 0) == 2, "drain ab");
    CHECK(send(c, "c", 1, 0) == 1, "edge send c into empty buf");
    CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "edge after drain -> {1} got %#lx", ev);
    CHECK(recv(s, b, 1, 0) == 1, "drain c");

    /* Peer graceful close: edge IN|OUT|HANGUP -> {4} alone; edge IN alone -> quiet */
    SOCKET c2, s2;
    tcp_pair(&c2, &s2);
    CHECK(psn_op(port, s2, (void *)0x4444, 0x01, 1, 0x0A, &res) == 0 && res == 0, "edge IN s2");
    shutdown(c2, SD_SEND);
    CHECK(psn_deq(port, 80, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "edge IN alone quiet on peer FIN (ev=%#lx)", ev);
    closesocket(c2); closesocket(s2);

    shutdown(c, SD_SEND);
    CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && ev == 0x04, "edge IN|OUT|HANGUP peer FIN -> {4} got %#lx", ev);

    /* Peer reset -> {0x40} alone */
    SOCKET c3, s3;
    tcp_pair(&c3, &s3);
    CHECK(psn_op(port, s3, (void *)0x5555, 0x07, 1, 0x0A, &res) == 0 && res == 0, "edge s3");
    struct linger lg = { 1, 0 };
    setsockopt(c3, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg);
    closesocket(c3);
    CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && ev == 0x40, "peer reset -> {0x40} alone got %#lx", ev);

    /* closesocket queues NOTHING and wakes nobody (Win11 sweep382) */
    closesocket(s3);
    CHECK(psn_deq(port, 80, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "closesocket quiet (got=%u ev=%#lx)", got, ev);

    /* REMOVE queues {0x80} */
    CHECK(psn_op(port, s, (void *)0x3333, 0, 4, 0, &res) == 0 && res == 0, "REMOVE s");
    CHECK(psn_deq(port, 500, &k, &ev, &got) == 0 && got == 1 && k == 0x3333 && ev == 0x80, "REMOVE -> {0x80} got %#lx", ev);

    /* Review #1 (P0 self-deadlock): overlapped WSARecv draining to FIONREAD==0 on PSN-registered TCP socket must not deadlock */
    {
        SOCKET oc, os; tcp_pair(&oc, &os);
        CHECK(psn_op(port, os, (void *)0x6601, 0x01, 1, 0x0A /* PERSISTENT|EDGE */, &res) == 0 && res == 0, "ov edge reg");
        CHECK(send(oc, "wxyz", 4, 0) == 4, "ov send 4");
        CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && ev == 0x01, "ov first notify");
        char ob[8] = { 0 }; WSABUF wb = { 4, ob }; DWORD gotb = 0, fl = 0;
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        int rc = WSARecv(os, &wb, 1, &gotb, &fl, &ov, NULL);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(os, &ov, &gotb, FALSE, &fl), "ov WSARecv wait");
            rc = 0;
        }
        CHECK(rc == 0 && gotb == 4 && !memcmp(ob, "wxyz", 4), "ov WSARecv rc=%d got=%lu", rc, gotb);
        /* Buffer drained via inline overlapped WSARecv -> next send into empty buffer must re-notify */
        CHECK(send(oc, "q", 1, 0) == 1, "ov send q");
        CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && k == 0x6601 && ev == 0x01, "ov re-notify after drain: ev=%#lx", ev);
        CHECK(recv(os, ob, 1, 0) == 1 && ob[0] == 'q', "ov drain q");
        /* Queued overlapped WSARecv (completed on reactor via attempt() with s->m held -> tests P0 self-deadlock) */
        ResetEvent(ov.hEvent);
        wb.len = 4; gotb = 0; fl = 0;
        rc = WSARecv(os, &wb, 1, &gotb, &fl, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "queued ov WSARecv pending rc=%d err=%d", rc, WSAGetLastError());
        CHECK(send(oc, "1234", 4, 0) == 4, "queued ov send 1234");
        CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(os, &ov, &gotb, FALSE, &fl) && gotb == 4 && !memcmp(ob, "1234", 4),
              "queued ov WSARecv complete (no deadlock): got=%lu", gotb);
        CloseHandle(ov.hEvent);
        /* Drain any pending notify from the queued send, then verify fresh send still notifies */
        psn_deq(port, 30, &k, &ev, &got);
        CHECK(send(oc, "z", 1, 0) == 1, "queued ov send z");
        CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && k == 0x6601 && ev == 0x01, "queued ov re-notify: ev=%#lx", ev);
        closesocket(oc); closesocket(os);
    }

    /* Review #2 (Win11 p52_sweep382:61,63): LEVEL|ONESHOT IN alone stays quiet on peer FIN with empty buffer */
    {
        SOCKET fc, fs; tcp_pair(&fc, &fs);
        CHECK(psn_op(port, fs, (void *)0x6602, 0x01, 1, 0x05 /* ONESHOT|LEVEL */, &res) == 0 && res == 0, "level_oneshot IN reg");
        shutdown(fc, SD_SEND);
        CHECK(psn_deq(port, 80, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "level_oneshot IN quiet on peer FIN (ev=%#lx)", ev);
        closesocket(fc); closesocket(fs);
    }

    /* Review #3a: EDGE|ONESHOT must NOT be permanently disarmed by a non-delivering wakeup (2nd unread byte) */
    {
        SOCKET ec, es; tcp_pair(&ec, &es);
        CHECK(send(ec, "a", 1, 0) == 1, "eo send a");
        Sleep(10);
        CHECK(psn_op(port, es, (void *)0x6603, 0x01, 1, 0x09 /* ONESHOT|EDGE */, &res) == 0 && res == 0, "edge_oneshot reg");
        CHECK(send(ec, "b", 1, 0) == 1, "eo send b while a unread");
        CHECK(psn_deq(port, 60, &k, &ev, &got) == WAIT_TIMEOUT && got == 0, "eo quiet on 2nd unread byte");
        CHECK(recv(es, b, 2, 0) == 2, "eo drain ab");
        CHECK(send(ec, "c", 1, 0) == 1, "eo send c after drain");
        CHECK(psn_deq(port, 1000, &k, &ev, &got) == 0 && got == 1 && k == 0x6603 && ev == 0x01, "eo still armed after non-delivering wakeup: ev=%#lx", ev);
        closesocket(ec); closesocket(es);
    }

    /* Review #3b: two LEVEL|PERSISTENT sockets sharing NULL completion_key + GQCS wakeup after drain */
    {
        HANDLE p2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        SOCKET c1, s1, c2k, s2k; tcp_pair(&c1, &s1); tcp_pair(&c2k, &s2k);
        CHECK(psn_op(p2, s1, NULL, 0x01, 1, 0x06, &res) == 0 && res == 0, "nullkey s1");
        CHECK(psn_op(p2, s2k, NULL, 0x01, 1, 0x06, &res) == 0 && res == 0, "nullkey s2");
        CHECK(send(c1, "1", 1, 0) == 1 && send(c2k, "2", 1, 0) == 1, "nullkey send both");
        Sleep(20);
        OVERLAPPED_ENTRY e1[1]; got = 0;
        CHECK(g_psn(p2, 0, NULL, 500, 1, e1, &got) == 0 && got == 1 && e1[0].lpCompletionKey == 0 && e1[0].dwNumberOfBytesTransferred == 0x01, "nullkey deq 1");
        CHECK(recv(s1, b, 1, 0) == 1 && recv(s2k, b, 1, 0) == 1, "nullkey drain both");
        /* Second queued packet still present, then after draining both, no duplicate third packet */
        got = 0;
        CHECK(g_psn(p2, 0, NULL, 500, 1, e1, &got) == 0 && got == 1 && e1[0].dwNumberOfBytesTransferred == 0x01, "nullkey deq 2");
        got = 0;
        CHECK(g_psn(p2, 0, NULL, 60, 1, e1, &got) == WAIT_TIMEOUT && got == 0, "nullkey no extra dup packet (got=%u)", got);
        /* Plain GetQueuedCompletionStatus must still wake when new data arrives on s1 */
        CHECK(send(c1, "3", 1, 0) == 1, "nullkey send 3 for GQCS");
        DWORD tr = 0; ULONG_PTR gkey = 99; LPOVERLAPPED gov = (LPOVERLAPPED)1;
        CHECK(GetQueuedCompletionStatus(p2, &tr, &gkey, &gov, 1000) && gkey == 0 && gov == NULL && tr == 0x01, "GQCS wakes after level drain");
        closesocket(c1); closesocket(s1); closesocket(c2k); closesocket(s2k);
        CloseHandle(p2);
    }
#endif
    closesocket(c);
    closesocket(s);
    CloseHandle(port);
}

/* ---- NETST-17 (blocking 4 MB send/WSASend SO_SNDTIMEO) & NETST-14 (ConnectEx reuse race) ---- */
typedef struct { SOCKET s; DWORD delay_ms; } close_arg;
static DWORD WINAPI delayed_close(void *p)
{
    close_arg *a = (close_arg *)p;
    Sleep(a->delay_ms);
    closesocket(a->s);
    return 0;
}

static void part_send(void)
{
    /* NETST-17: 4 MB blocking send and WSASend with SO_SNDTIMEO=200 and nobody reading */
    enum { BIG = 4 << 20 };
    static char buf[BIG], rx[65536];
    for (int i = 0; i < BIG; i++) buf[i] = (char)(i * 31u + 7u);
    for (int use_wsa = 0; use_wsa < 2; use_wsa++) {
        SOCKET c, s;
        tcp_pair(&c, &s);
        int room = 64 << 10;
        DWORD ms = 200;
        setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&room, sizeof room);
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&room, sizeof room);
        CHECK(!setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&ms, sizeof ms), "SO_SNDTIMEO");

        ULONGLONG t0 = GetTickCount64();
        int n = 0;
        if (!use_wsa) {
            n = send(c, buf, BIG, 0);
        } else {
            WSABUF wb = { BIG, buf };
            DWORD sent = 0;
            int rc = WSASend(c, &wb, 1, &sent, 0, NULL, NULL);
            n = rc == 0 ? (int)sent : SOCKET_ERROR;
        }
        ULONGLONG dt1 = GetTickCount64() - t0;
        CHECK(n == BIG && dt1 < 150, "NETST-17 %s 1st 4MB: n=%d (want %d) in %llu ms (err=%d)",
              use_wsa ? "WSASend" : "send", n, (int)BIG, dt1, WSAGetLastError());

        /* Next send (1 byte) must wait SO_SNDTIMEO and fail with WSAETIMEDOUT (10060) */
        t0 = GetTickCount64();
        int n2 = send(c, "Z", 1, 0);
        int e2 = WSAGetLastError();
        ULONGLONG dt2 = GetTickCount64() - t0;
        CHECK(n2 == SOCKET_ERROR && e2 == WSAETIMEDOUT && dt2 >= 150,
              "NETST-17 %s 2nd 1B: n2=%d err=%d in %llu ms", use_wsa ? "WSASend" : "send", n2, e2, dt2);

        /* Close sender, then reader drains all 4 MB cleanly */
        closesocket(c);
        DWORD rcv_ms = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&rcv_ms, sizeof rcv_ms);
        int got = 0, r;
        int bad_byte = 0;
        while ((r = recv(s, rx, sizeof rx, 0)) > 0) {
            for (int i = 0; i < r && got + i < BIG; i++)
                if (rx[i] != buf[got + i]) { bad_byte = 1; break; }
            got += r;
        }
        CHECK(got >= BIG && !bad_byte, "NETST-17 %s drained %d/%d bad=%d", use_wsa ? "WSASend" : "send", got, (int)BIG, bad_byte);
        closesocket(s);
    }

    /* NETST-14: ConnectEx -> accept -> DisconnectEx(TF_REUSE_SOCKET) while peer closes 20 ms later -> ConnectEx succeeds */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in lsa = { 0 }, bsa = { 0 };
    int lsal = sizeof lsa;
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(ls, (struct sockaddr *)&lsa, sizeof lsa) && !getsockname(ls, (struct sockaddr *)&lsa, &lsal) && !listen(ls, 8), "NETST-14 listen");
    SOCKET rs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bsa.sin_family = AF_INET;
    bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(rs, (struct sockaddr *)&bsa, sizeof bsa), "NETST-14 bind");
    int bsal = sizeof bsa;
    CHECK(!getsockname(rs, (struct sockaddr *)&bsa, &bsal), "NETST-14 getsockname");
    USHORT orig_port = bsa.sin_port;

    GUID g_cex = WSAID_CONNECTEX, g_dex = WSAID_DISCONNECTEX;
    LPFN_CONNECTEX fn_cex = NULL;
    LPFN_DISCONNECTEX fn_dex = NULL;
    DWORD cb = 0;
    CHECK(!WSAIoctl(rs, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_cex, sizeof g_cex, &fn_cex, sizeof fn_cex, &cb, NULL, NULL) && fn_cex, "load ConnectEx");
    CHECK(!WSAIoctl(rs, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_dex, sizeof g_dex, &fn_dex, sizeof fn_dex, &cb, NULL, NULL) && fn_dex, "load DisconnectEx");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    close_arg ca[15];
    HANDLE ths[15];
    int nth = 0;
    for (int i = 0; i < 15 && fn_cex && fn_dex; i++) {
        OVERLAPPED ov = { 0 };
        ov.hEvent = ev;
        ResetEvent(ev);
        DWORD sent = 0;
        BOOL ok = fn_cex(rs, (struct sockaddr *)&lsa, lsal, NULL, 0, &sent, &ov);
        int ce = ok ? 0 : WSAGetLastError();
        CHECK(ok || ce == WSA_IO_PENDING, "NETST-14 ConnectEx iter %d err=%d", i, ce);
        if (!ok && ce != WSA_IO_PENDING) break;
        if (!ok) {
            DWORD tr = 0, fl = 0;
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(rs, &ov, &tr, FALSE, &fl),
                  "NETST-14 ConnectEx result iter %d err=%d", i, WSAGetLastError());
        }
        SOCKET acc = accept(ls, NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "NETST-14 accept iter %d", i);
        struct sockaddr_in cur = { 0 }; int curl = sizeof cur;
        CHECK(!getsockname(rs, (struct sockaddr *)&cur, &curl) && cur.sin_port == orig_port,
              "NETST-14 same local port iter %d: %u vs %u", i, ntohs(cur.sin_port), ntohs(orig_port));
        /* Close peer 20 ms later on a background thread while DisconnectEx(TF_REUSE_SOCKET) runs now */
        ca[nth].s = acc; ca[nth].delay_ms = 20;
        ths[nth] = CreateThread(NULL, 0, delayed_close, &ca[nth], 0, NULL);
        nth++;
        CHECK(fn_dex(rs, NULL, TF_REUSE_SOCKET, 0), "NETST-14 DisconnectEx iter %d err=%d", i, WSAGetLastError());
    }
    if (nth) {
        WaitForMultipleObjects((DWORD)nth, ths, TRUE, 3000);
        for (int i = 0; i < nth; i++) CloseHandle(ths[i]);
    }
    CloseHandle(ev);
    closesocket(rs);
    closesocket(ls);
}

/* ---- W11-10 & NETST-11: UDP 0.0.0.0/127.255.255.255, multicast, AF_UNIX ---- */
static void part_w11(void)
{
    /* 1. Datagrams: 0.0.0.0 -> 10049; 127.255.255.255 without SO_BROADCAST -> succeeds; 255.255.255.255 without -> 10013 */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in dst = { 0 };
    dst.sin_family = AF_INET;
    dst.sin_port = htons(54321);
    dst.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(sendto(u, "test", 4, 0, (struct sockaddr *)&dst, sizeof dst) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
          "sendto 0.0.0.0 err=%d want 10049", WSAGetLastError());
    dst.sin_addr.s_addr = htonl(0x7FFFFFFFu);
    CHECK(sendto(u, "test", 4, 0, (struct sockaddr *)&dst, sizeof dst) == 4,
          "sendto 127.255.255.255 unbound plain err=%d", WSAGetLastError());
    CHECK(connect(u, (struct sockaddr *)&dst, sizeof dst) == 0, "connect 127.255.255.255 err=%d", WSAGetLastError());
    CHECK(send(u, "test", 4, 0) == 4, "send connected 127.255.255.255 err=%d", WSAGetLastError());
    CHECK(sendto(u, "test", 4, 0, (struct sockaddr *)&dst, sizeof dst) == 4, "sendto connected 127.255.255.255 err=%d", WSAGetLastError());
    closesocket(u);

    u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    int rbc = sendto(u, "test", 4, 0, (struct sockaddr *)&dst, sizeof dst);
    int ebc = WSAGetLastError();
    CHECK(rbc == SOCKET_ERROR && (ebc == WSAEACCES || ebc == WSAENETUNREACH), "sendto 255.255.255.255 plain r=%d err=%d", rbc, ebc);
    closesocket(u);

    /* 2. bind to 224.0.0.1 and 127.255.255.255 -> 10049; 127.0.0.2 -> 0 (Win11 sweep114) */
    uint32_t bad_addrs[] = { 0xE0000001u, 0x7FFFFFFFu, 0xFFFFFFFFu };
    for (int i = 0; i < 3; i++) {
        for (int ty = 0; ty < 2; ty++) {
            SOCKET s = socket(AF_INET, ty ? SOCK_DGRAM : SOCK_STREAM, 0);
            struct sockaddr_in ba = { 0 };
            ba.sin_family = AF_INET;
            ba.sin_addr.s_addr = htonl(bad_addrs[i]);
            CHECK(bind(s, (struct sockaddr *)&ba, sizeof ba) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
                  "bind %#x ty=%d err=%d want 10049", bad_addrs[i], ty, WSAGetLastError());
            closesocket(s);
        }
    }
    {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in ba = { 0 };
        ba.sin_family = AF_INET; ba.sin_addr.s_addr = htonl(0x7F000002u);
        CHECK(bind(s, (struct sockaddr *)&ba, sizeof ba) == 0, "bind 127.0.0.2 err=%d", WSAGetLastError());
        closesocket(s);
    }

    /* 3. Multicast IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP (Win11 sweep114) */
    {
        SOCKET m = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct ip_mreq mr;
        /* Non-multicast group -> 10049 */
        mr.imr_multiaddr.s_addr = htonl(INADDR_LOOPBACK);
        mr.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
              "mcast not_multicast ADD err=%d want 10049", WSAGetLastError());
        CHECK(setsockopt(m, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&mr, sizeof mr) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
              "mcast not_multicast DROP err=%d want 10049", WSAGetLastError());
        /* Foreign interface -> 10049 */
        mr.imr_multiaddr.s_addr = htonl(0xEFC00102u); /* 239.192.1.2 */
        mr.imr_interface.s_addr = htonl(0xC0000201u); /* 192.0.2.1 */
        CHECK(setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
              "mcast foreign ADD err=%d want 10049", WSAGetLastError());
        /* Unknown interface index 9999 -> 10049 */
        mr.imr_interface.s_addr = htonl(9999u);
        CHECK(setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
              "mcast index 9999 ADD err=%d want 10049", WSAGetLastError());
        /* Loopback interface: ADD 0, ADD again 10022, DROP 0, DROP again 10049 */
        mr.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr) == 0, "mcast lo ADD err=%d", WSAGetLastError());
        CHECK(setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&mr, sizeof mr) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "mcast lo ADD again err=%d want 10022", WSAGetLastError());
        CHECK(setsockopt(m, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&mr, sizeof mr) == 0, "mcast lo DROP err=%d", WSAGetLastError());
        CHECK(setsockopt(m, IPPROTO_IP, IP_DROP_MEMBERSHIP, (char *)&mr, sizeof mr) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL,
              "mcast lo DROP again err=%d want 10049", WSAGetLastError());
        closesocket(m);
    }

    /* 4. AF_UNIX bind/connect/ConnectEx error codes (Win11 sweep114) */
    {
        char tmp[MAX_PATH], dir[MAX_PATH], regfile[MAX_PATH], missing[MAX_PATH], nofolder[MAX_PATH];
        CHECK(GetTempPathA(sizeof tmp, tmp) > 0, "GetTempPath");
        snprintf(dir, sizeof dir, "%stns_unix_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(dir, NULL);
        snprintf(regfile, sizeof regfile, "%s\\plain.txt", dir);
        HANDLE hf = CreateFileA(regfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        snprintf(missing, sizeof missing, "%s\\no_such.sock", dir);
        snprintf(nofolder, sizeof nofolder, "%s\\no_dir\\x.sock", dir);

        /* bind: missing folder -> 10050; directory -> 10022; existing file -> 10048 */
        struct { const char *path; int want; const char *lbl; } bcases[] = {
            { nofolder, WSAENETDOWN, "bind missing_folder" },
            { dir,      WSAEINVAL,   "bind directory" },
            { regfile,  WSAEADDRINUSE, "bind existing file" },
        };
        for (int i = 0; i < 3; i++) {
            SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
            MY_SOCKADDR_UN ua = { 0 };
            ua.sun_family = AF_UNIX;
            strncpy(ua.sun_path, bcases[i].path, sizeof ua.sun_path - 1);
            CHECK(bind(s, (struct sockaddr *)&ua, sizeof ua) == SOCKET_ERROR && WSAGetLastError() == bcases[i].want,
                  "AF_UNIX %s err=%d want %d", bcases[i].lbl, WSAGetLastError(), bcases[i].want);
            closesocket(s);
        }

        /* connect & ConnectEx: missing_path -> 10061, missing_folder -> 10050, directory -> 10022, empty_path -> 10022, file -> 10061 */
        struct { const char *path; int want; const char *lbl; } ccases[] = {
            { missing,  WSAECONNREFUSED, "missing_path" },
            { nofolder, WSAENETDOWN,     "missing_folder" },
            { dir,      WSAEINVAL,       "directory" },
            { "",       WSAEINVAL,       "empty_path" },
            { regfile,  WSAECONNREFUSED, "regular_file" },
        };
        GUID g_cex = WSAID_CONNECTEX;
        for (int i = 0; i < 5; i++) {
            SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
            MY_SOCKADDR_UN ua = { 0 };
            ua.sun_family = AF_UNIX;
            strncpy(ua.sun_path, ccases[i].path, sizeof ua.sun_path - 1);
            CHECK(connect(s, (struct sockaddr *)&ua, sizeof ua) == SOCKET_ERROR && WSAGetLastError() == ccases[i].want,
                  "AF_UNIX connect %s err=%d want %d", ccases[i].lbl, WSAGetLastError(), ccases[i].want);
            closesocket(s);

            /* ConnectEx must fail synchronously with the exact same code and Internal == STATUS_PENDING (0x103) */
            SOCKET s2 = socket(AF_UNIX, SOCK_STREAM, 0);
            MY_SOCKADDR_UN ba = { 0 }; ba.sun_family = AF_UNIX;
            CHECK(bind(s2, (struct sockaddr *)&ba, sizeof ba) == 0, "AF_UNIX ConnectEx bind %s", ccases[i].lbl);
            LPFN_CONNECTEX fn_cex = NULL; DWORD cb = 0;
            WSAIoctl(s2, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_cex, sizeof g_cex, &fn_cex, sizeof fn_cex, &cb, NULL, NULL);
            OVERLAPPED ov = { 0 };
            DWORD sent = 0;
            BOOL ok = fn_cex ? fn_cex(s2, (struct sockaddr *)&ua, sizeof ua, NULL, 0, &sent, &ov) : TRUE;
            int e = WSAGetLastError();
            CHECK(!ok && e == ccases[i].want && ov.Internal == 0x103,
                  "AF_UNIX ConnectEx %s ok=%d err=%d want %d Internal=%#Ix", ccases[i].lbl, ok, e, ccases[i].want, ov.Internal);
            closesocket(s2);
        }
        DeleteFileA(regfile);
        RemoveDirectoryA(dir);
    }
}

/* ---- NAMESRV-1 & SNU-16: HTTP timeouts & MAX_CONNS_PER_SERVER ---- */
typedef void *WINAPI inet_open_t(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
typedef void *WINAPI inet_conn_t(void *, const WCHAR *, WORD, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR);
typedef void *WINAPI inet_req_t(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD, DWORD_PTR);
typedef BOOL WINAPI inet_opt_t(void *, DWORD, void *, DWORD);
typedef BOOL WINAPI inet_qopt_t(void *, DWORD, void *, DWORD *);
typedef BOOL WINAPI inet_send_t(void *, const WCHAR *, DWORD, void *, DWORD);
typedef BOOL WINAPI inet_read_t(void *, void *, DWORD, DWORD *);
typedef BOOL WINAPI inet_close_t(void *);

static inet_open_t *pInetOpen;
static inet_conn_t *pInetConn;
static inet_req_t *pInetReq;
static inet_opt_t *pInetSetOpt;
static inet_qopt_t *pInetQueryOpt;
static inet_send_t *pInetSend;
static inet_read_t *pInetRead;
static inet_close_t *pInetClose;

static HANDLE g_srv_stop;
static volatile LONG g_active_conns, g_max_active_conns;

static DWORD WINAPI http_conn_worker(void *p)
{
    SOCKET s = (SOCKET)p;
    char hdr[4096];
    int n = 0, r;
    while (n < (int)sizeof hdr - 1 && (r = recv(s, hdr + n, 1, 0)) > 0) {
        n += r; hdr[n] = 0;
        if (strstr(hdr, "\r\n\r\n")) break;
    }
    if (strstr(hdr, " /stuck_up")) {
        /* Never read request body; wait until test finishes */
        WaitForSingleObject(g_srv_stop, 8000);
    } else if (strstr(hdr, " /stall_body")) {
        /* Send full headers immediately, then stall body */
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
        send(s, resp, (int)strlen(resp), 0);
        WaitForSingleObject(g_srv_stop, 8000);
    } else if (strstr(hdr, " /stuck_med")) {
        int rcv = 4096;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&rcv, sizeof rcv);
        WaitForSingleObject(g_srv_stop, 8000);
    } else if (strstr(hdr, " /hold_long")) {
        InterlockedIncrement(&g_active_conns);
        WaitForSingleObject(g_srv_stop, 800);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        send(s, resp, (int)strlen(resp), 0);
        InterlockedDecrement(&g_active_conns);
    } else if (strstr(hdr, " /hold")) {
        LONG cur = InterlockedIncrement(&g_active_conns);
        for (;;) {
            LONG prev = g_max_active_conns;
            if (cur <= prev || InterlockedCompareExchange(&g_max_active_conns, cur, prev) == prev) break;
        }
        Sleep(200);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        send(s, resp, (int)strlen(resp), 0);
        InterlockedDecrement(&g_active_conns);
    }
    closesocket(s);
    return 0;
}

static DWORD WINAPI http_srv_accept(void *p)
{
    SOCKET ls = (SOCKET)p, c;
    while ((c = accept(ls, NULL, NULL)) != INVALID_SOCKET)
        CloseHandle(CreateThread(NULL, 0, http_conn_worker, (void *)c, 0, NULL));
    return 0;
}

typedef struct { int port; int ok; const WCHAR *path; } hold_arg;
static DWORD WINAPI wininet_hold_worker(void *p)
{
    hold_arg *a = (hold_arg *)p;
    void *s = pInetOpen(L"test", 1, NULL, NULL, 0);
    void *c = pInetConn(s, L"127.0.0.1", (WORD)a->port, NULL, NULL, 3, 0, 0);
    void *r = pInetReq(c, L"GET", a->path ? a->path : L"/hold", NULL, NULL, NULL, 0x84000000u, 0);
    char b[16]; DWORD got = 0;
    BOOL ok = pInetSend(r, NULL, 0, NULL, 0) && pInetRead(r, b, sizeof b, &got) && got == 2;
    a->ok = ok ? 1 : 0;
    pInetClose(r); pInetClose(c); pInetClose(s);
    return 0;
}

static void part_http(void)
{
    HMODULE m = LoadLibraryW(L"wininet.dll");
    pInetOpen = (inet_open_t *)(void *)GetProcAddress(m, "InternetOpenW");
    pInetConn = (inet_conn_t *)(void *)GetProcAddress(m, "InternetConnectW");
    pInetReq = (inet_req_t *)(void *)GetProcAddress(m, "HttpOpenRequestW");
    pInetSetOpt = (inet_opt_t *)(void *)GetProcAddress(m, "InternetSetOptionW");
    pInetQueryOpt = (inet_qopt_t *)(void *)GetProcAddress(m, "InternetQueryOptionW");
    pInetSend = (inet_send_t *)(void *)GetProcAddress(m, "HttpSendRequestW");
    pInetRead = (inet_read_t *)(void *)GetProcAddress(m, "InternetReadFile");
    pInetClose = (inet_close_t *)(void *)GetProcAddress(m, "InternetCloseHandle");

    g_srv_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 }; int sal = sizeof sa;
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(ls, (struct sockaddr *)&sa, sizeof sa) && !getsockname(ls, (struct sockaddr *)&sa, &sal) && !listen(ls, 16), "http listen");
    int port = ntohs(sa.sin_port);
    HANDLE sth = CreateThread(NULL, 0, http_srv_accept, (void *)ls, 0, NULL);

    static char up[6 << 20];
    memset(up, 'U', sizeof up);

    /* 1. NAMESRV-1: WinHttpSetTimeouts send_ms=300 (with recv_ms=60000!) cuts off stuck upload */
    {
        HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        CHECK(WinHttpSetTimeouts(s, 0, 60000, 300, 60000), "WinHttpSetTimeouts");
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", (INTERNET_PORT)port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"POST", L"/stuck_up", NULL, NULL, NULL, 0);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = WinHttpSendRequest(r, NULL, 0, up, sizeof up, sizeof up, 0) && WinHttpReceiveResponse(r, NULL);
        DWORD e = GetLastError();
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(!ok && e == ERROR_WINHTTP_TIMEOUT && dt < 2000,
              "WinHTTP send_ms=300 (recv=60000): ok=%d err=%lu dt=%llu ms", ok, e, dt);
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    }

    /* 2. SNU-16: WinINet INTERNET_OPTION_SEND_TIMEOUT (5) = 300 ms cuts off stuck upload */
    {
        DWORD sm = 300, rm = 60000;
        void *s = pInetOpen(L"t", 1, NULL, NULL, 0);
        CHECK(pInetSetOpt(s, 5 /* SEND_TIMEOUT */, &sm, 4) && pInetSetOpt(s, 6 /* RECEIVE_TIMEOUT */, &rm, 4), "inet set send_ms");
        void *c = pInetConn(s, L"127.0.0.1", (WORD)port, NULL, NULL, 3, 0, 0);
        void *r = pInetReq(c, L"POST", L"/stuck_up", NULL, NULL, NULL, 0x84000000u, 0);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = pInetSend(r, NULL, 0, up, sizeof up);
        DWORD e = GetLastError();
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(!ok && e == 12002 && dt < 2000, "WinINet SEND_TIMEOUT=300: ok=%d err=%lu dt=%llu ms", ok, e, dt);
        pInetClose(r); pInetClose(c); pInetClose(s);
    }

    /* 3. SNU-16: WinINet INTERNET_OPTION_DATA_SEND_TIMEOUT (7) = 300 ms cuts off stuck upload */
    {
        DWORD dsm = 300, rm = 60000;
        void *s = pInetOpen(L"t", 1, NULL, NULL, 0);
        CHECK(pInetSetOpt(s, 7 /* DATA_SEND_TIMEOUT */, &dsm, 4) && pInetSetOpt(s, 6, &rm, 4), "inet set data_send_ms");
        void *c = pInetConn(s, L"127.0.0.1", (WORD)port, NULL, NULL, 3, 0, 0);
        void *r = pInetReq(c, L"POST", L"/stuck_up", NULL, NULL, NULL, 0x84000000u, 0);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = pInetSend(r, NULL, 0, up, sizeof up);
        DWORD e = GetLastError();
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(!ok && e == 12002 && dt < 2000, "WinINet DATA_SEND_TIMEOUT=300: ok=%d err=%lu dt=%llu ms", ok, e, dt);
        pInetClose(r); pInetClose(c); pInetClose(s);
    }

    /* 4. SNU-16: WinINet INTERNET_OPTION_DATA_RECEIVE_TIMEOUT (8) = 300 ms (with RECEIVE_TIMEOUT=10000) cuts off stalled body */
    {
        DWORD drm = 300, rm = 10000;
        void *s = pInetOpen(L"t", 1, NULL, NULL, 0);
        CHECK(pInetSetOpt(s, 6, &rm, 4) && pInetSetOpt(s, 8 /* DATA_RECEIVE_TIMEOUT */, &drm, 4), "inet set data_recv_ms");
        void *c = pInetConn(s, L"127.0.0.1", (WORD)port, NULL, NULL, 3, 0, 0);
        void *r = pInetReq(c, L"GET", L"/stall_body", NULL, NULL, NULL, 0x84000000u, 0);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = pInetSend(r, NULL, 0, NULL, 0);
        char b[64]; DWORD got = 0;
        if (ok) ok = pInetRead(r, b, sizeof b, &got);
        DWORD e = GetLastError();
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(!ok && e == 12002 && dt < 2000, "WinINet DATA_RECEIVE_TIMEOUT=300: ok=%d err=%lu dt=%llu ms", ok, e, dt);
        pInetClose(r); pInetClose(c); pInetClose(s);
    }

    /* 5. SNU-16: WinINet INTERNET_OPTION_MAX_CONNS_PER_SERVER (73) = 2 limits concurrent connections per server */
    {
        DWORD old = 0, len = 4, two = 2;
        pInetQueryOpt(NULL, 73, &old, &len);
        CHECK(pInetSetOpt(NULL, 73, &two, 4), "set MAX_CONNS_PER_SERVER=2");
        g_active_conns = 0; g_max_active_conns = 0;
        hold_arg ha[4] = { { port, 0, L"/hold" }, { port, 0, L"/hold" }, { port, 0, L"/hold" }, { port, 0, L"/hold" } };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, wininet_hold_worker, &ha[i], 0, NULL);
        CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) == WAIT_OBJECT_0, "max_conns join");
        for (int i = 0; i < 4; i++) { CloseHandle(th[i]); CHECK(ha[i].ok, "max_conns req %d ok", i); }
        CHECK(g_max_active_conns <= 2 && g_max_active_conns >= 1, "max_conns peak=%ld want <=2", g_max_active_conns);

        /* Review #6 (SNU-16): 3rd request waiting for full HostSlots must obey connect_ms timeout instead of hanging */
        g_active_conns = 0;
        hold_arg hb[2] = { { port, 0, L"/hold_long" }, { port, 0, L"/hold_long" } };
        HANDLE th2[2];
        for (int i = 0; i < 2; i++) th2[i] = CreateThread(NULL, 0, wininet_hold_worker, &hb[i], 0, NULL);
        for (int w = 0; w < 50 && g_active_conns < 2; w++) Sleep(10);
        {
            DWORD cm = 250;
            void *s = pInetOpen(L"t", 1, NULL, NULL, 0);
            CHECK(pInetSetOpt(s, 2 /* CONNECT_TIMEOUT */, &cm, 4), "set connect_ms=250");
            void *c = pInetConn(s, L"127.0.0.1", (WORD)port, NULL, NULL, 3, 0, 0);
            void *r = pInetReq(c, L"GET", L"/hold", NULL, NULL, NULL, 0x84000000u, 0);
            ULONGLONG t0 = GetTickCount64();
            BOOL ok = pInetSend(r, NULL, 0, NULL, 0);
            DWORD e = GetLastError();
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(!ok && e == 12002 && dt >= 200 && dt < 750, "HostSlots timeout: ok=%d err=%lu dt=%llu ms", ok, e, dt);
            pInetClose(r); pInetClose(c); pInetClose(s);
        }
        CHECK(WaitForMultipleObjects(2, th2, TRUE, 3000) == WAIT_OBJECT_0, "hold_long join");
        for (int i = 0; i < 2; i++) CloseHandle(th2[i]);

        /* Review #7b (NAMESRV-1): medium upload buffered in kernel SO_SNDBUF (TIOCOUTQ>0) obeys send_ms */
        {
            HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            CHECK(WinHttpSetTimeouts(s, 0, 60000, 300, 60000), "med send_ms=300");
            HINTERNET c = WinHttpConnect(s, L"127.0.0.1", (INTERNET_PORT)port, 0);
            HINTERNET r = WinHttpOpenRequest(c, L"POST", L"/stuck_med", NULL, NULL, NULL, 0);
            DWORD msz = 512 << 10;
            ULONGLONG t0 = GetTickCount64();
            BOOL ok = WinHttpSendRequest(r, NULL, 0, up, msz, msz, 0) && WinHttpReceiveResponse(r, NULL);
            DWORD e = GetLastError();
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(!ok && e == ERROR_WINHTTP_TIMEOUT && dt < 1500,
                  "WinHTTP 512KB TIOCOUTQ send_ms=300: ok=%d err=%lu dt=%llu ms", ok, e, dt);
            WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
        }
        if (old) pInetSetOpt(NULL, 73, &old, 4);
    }

    SetEvent(g_srv_stop);
    closesocket(ls);
    WaitForSingleObject(sth, 2000);
    CloseHandle(sth);
    CloseHandle(g_srv_stop);
}

/* ---- NAMESRV-1: WinHttpSetTimeouts resolve_ms (run under tests/name_server.sh) ---- */
static DWORD WINAPI redir_srv_worker(void *p)
{
    SOCKET a = accept((SOCKET)p, NULL, NULL);
    if (a != INVALID_SOCKET) {
        char buf[512]; recv(a, buf, sizeof buf, 0);
        const char *rep = "HTTP/1.1 302 Found\r\nLocation: http://redir-dead.titania.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send(a, rep, (int)strlen(rep), 0);
        closesocket(a);
    }
    return 0;
}

static void part_resolve(void)
{
    int cases[2][2] = { { 300, 60000 }, { 300, 0 } };
    for (int i = 0; i < 2; i++) {
        HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        CHECK(WinHttpSetTimeouts(s, cases[i][0], cases[i][1], 60000, 60000), "set resolve=%d connect=%d", cases[i][0], cases[i][1]);
        HINTERNET c = WinHttpConnect(s, i == 0 ? L"res1.titania.test" : L"res2.titania.test", 80, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0);
        DWORD e = GetLastError();
        ULONGLONG dt = GetTickCount64() - t0;
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
        ULONGLONG all = GetTickCount64() - t0;
        CHECK(!ok && e == ERROR_WINHTTP_TIMEOUT && all < 1500,
              "NAMESRV-1 resolve=%d connect=%d: ok=%d err=%lu dt=%llu ms all=%llu ms", cases[i][0], cases[i][1], ok, e, dt, all);
    }

    /* Review #7a (NAMESRV-1): 302 redirect to a silent-DNS host must reset and obey resolve_ms */
    {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa = { 0 }; int sal = sizeof sa;
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(!bind(ls, (struct sockaddr *)&sa, sizeof sa) && !getsockname(ls, (struct sockaddr *)&sa, &sal) && !listen(ls, 2), "redir listen");
        HANDLE rth = CreateThread(NULL, 0, redir_srv_worker, (void *)ls, 0, NULL);
        HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        CHECK(WinHttpSetTimeouts(s, 300, 60000, 60000, 60000), "redir set resolve=300");
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", ntohs(sa.sin_port), 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
        DWORD e = GetLastError();
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
        ULONGLONG all = GetTickCount64() - t0;
        CHECK(!ok && e == ERROR_WINHTTP_TIMEOUT && all < 1500, "NAMESRV-1 redirect resolve=300: ok=%d err=%lu all=%llu ms", ok, e, all);
        closesocket(ls);
        WaitForSingleObject(rth, 2000); CloseHandle(rth);
    }
}

int main(int argc, char **argv)
{
    WSADATA wd;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wd), "WSAStartup");
    const char *only = argc > 1 ? argv[1] : NULL;
    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "fionread", part_fionread },
        { "psn",      part_psn },
        { "send",     part_send },
        { "w11",      part_w11 },
        { "http",     part_http },
        { "resolve",  part_resolve },
    };
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (only ? strcmp(only, parts[i].name) != 0 : strcmp(parts[i].name, "resolve") == 0) continue;
        LONG before = g_fail;
        ULONGLONG t0 = GetTickCount64();
        parts[i].fn();
        printf("%s: %s (%llu ms)\n", parts[i].name, g_fail == before ? "ok" : "FAILED", GetTickCount64() - t0);
        fflush(stdout);
    }
    WSACleanup();
    if (!g_fail) printf("TEST_NET_SOCKETS_1440 %s OK\n", only ? only : "ALL");
    else printf("TEST_NET_SOCKETS_1440 %s FAILED %ld\n", only ? only : "ALL", g_fail);
    fflush(stdout);
    return g_fail != 0;
}
