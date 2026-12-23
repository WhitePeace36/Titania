/*
 * Wave 879 regression test:
 *  1. UDP bound_fd cache: unbound recv/recvfrom/WSARecv/WSARecvFrom/WSARecvMsg/WSARecvEx -> WSAEINVAL,
 *     bound + autobound (sendto / WSASendTo) loops, AF_UNSPEC unbind, DisconnectEx(TF_REUSE_SOCKET) reset.
 *  2. io_uring single-lock CQE reap: high-volume concurrent overlapped ReadFile/WriteFile, short reads, EOF.
 *  3. TrackMouseEvent lock-free track_motion fast path + hover/leave arm/cancel & motion behavior.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *get_ext_fn(SOCKET s, GUID guid)
{
    void *fn = NULL;
    DWORD bytes = 0;
    if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof guid, &fn, sizeof fn, &bytes, NULL, NULL) != 0)
        return NULL;
    return fn;
}

static void test_udp_bound_cache(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u != INVALID_SOCKET, "socket(UDP)");

    GUID g_recvmsg = WSAID_WSARECVMSG;
    LPFN_WSARECVMSG pWSARecvMsg = (LPFN_WSARECVMSG)get_ext_fn(u, g_recvmsg);
    CHECK(pWSARecvMsg != NULL, "WSARecvMsg ptr");

    /* 1. Unbound UDP receives must fail with WSAEINVAL (10022). */
    char buf[64];
    struct sockaddr_in from;
    int fromlen = sizeof from;
    WSABUF wb = { sizeof buf, buf };
    DWORD recvd = 0, flags = 0;
    int exflags = 0;

    CHECK(recv(u, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "unbound recv err=%d", WSAGetLastError());
    CHECK(recvfrom(u, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "unbound recvfrom err=%d", WSAGetLastError());
    CHECK(WSARecv(u, &wb, 1, &recvd, &flags, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "unbound WSARecv err=%d", WSAGetLastError());
    fromlen = sizeof from;
    CHECK(WSARecvFrom(u, &wb, 1, &recvd, &flags, (struct sockaddr *)&from, &fromlen, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "unbound WSARecvFrom err=%d", WSAGetLastError());
    if (pWSARecvMsg) {
        WSAMSG msg;
        memset(&msg, 0, sizeof msg);
        msg.name = (LPSOCKADDR)&from;
        msg.namelen = sizeof from;
        msg.lpBuffers = &wb;
        msg.dwBufferCount = 1;
        CHECK(pWSARecvMsg(u, &msg, &recvd, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "unbound WSARecvMsg err=%d", WSAGetLastError());
    }
    CHECK(WSARecvEx(u, buf, sizeof buf, &exflags) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "unbound WSARecvEx err=%d", WSAGetLastError());

    /* 2. Explicitly bound server + autobound client (sendto/WSASendTo). */
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(u, (struct sockaddr *)&sa, sizeof sa) == 0, "bind(u) err=%d", WSAGetLastError());
    int slen = sizeof sa;
    CHECK(getsockname(u, (struct sockaddr *)&sa, &slen) == 0 && sa.sin_port != 0, "getsockname(u)");

    SOCKET c = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(c != INVALID_SOCKET, "socket(c)");
    /* Client starts unbound */
    fromlen = sizeof from;
    CHECK(recvfrom(c, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "client unbound recvfrom err=%d", WSAGetLastError());

    /* 200-packet ping-pong: first sendto autobinds c; subsequent recvfrom/WSARecvFrom/WSARecvMsg/WSARecvEx use cached bound_fd. */
    for (int i = 0; i < 200; i++) {
        uint32_t seq = (uint32_t)i;
        CHECK(sendto(c, (const char *)&seq, sizeof seq, 0, (struct sockaddr *)&sa, sizeof sa) == (int)sizeof seq,
              "sendto %d err=%d", i, WSAGetLastError());

        uint32_t got = 0;
        fromlen = sizeof from;
        if (i % 4 == 0) {
            CHECK(recvfrom(u, (char *)&got, sizeof got, 0, (struct sockaddr *)&from, &fromlen) == (int)sizeof got,
                  "srv recvfrom %d err=%d", i, WSAGetLastError());
        } else if (i % 4 == 1) {
            WSABUF rb = { sizeof got, (char *)&got };
            flags = 0; recvd = 0;
            CHECK(WSARecvFrom(u, &rb, 1, &recvd, &flags, (struct sockaddr *)&from, &fromlen, NULL, NULL) == 0 && recvd == sizeof got,
                  "srv WSARecvFrom %d err=%d", i, WSAGetLastError());
        } else if (i % 4 == 2 && pWSARecvMsg) {
            WSABUF rb = { sizeof got, (char *)&got };
            WSAMSG msg;
            memset(&msg, 0, sizeof msg);
            msg.name = (LPSOCKADDR)&from;
            msg.namelen = sizeof from;
            msg.lpBuffers = &rb;
            msg.dwBufferCount = 1;
            recvd = 0;
            CHECK(pWSARecvMsg(u, &msg, &recvd, NULL, NULL) == 0 && recvd == sizeof got,
                  "srv WSARecvMsg %d err=%d", i, WSAGetLastError());
        } else {
            CHECK(recvfrom(u, (char *)&got, sizeof got, 0, (struct sockaddr *)&from, &fromlen) == (int)sizeof got,
                  "srv recvfrom-b %d err=%d", i, WSAGetLastError());
        }
        CHECK(got == seq, "srv seq %u != %u", got, seq);

        /* Echo back to autobound client */
        got ^= 0x5A5A5A5Au;
        CHECK(sendto(u, (const char *)&got, sizeof got, 0, (struct sockaddr *)&from, fromlen) == (int)sizeof got,
              "srv echo %d err=%d", i, WSAGetLastError());

        uint32_t back = 0;
        if (i % 3 == 0) {
            exflags = 0;
            CHECK(WSARecvEx(c, (char *)&back, sizeof back, &exflags) == (int)sizeof back,
                  "cli WSARecvEx %d err=%d", i, WSAGetLastError());
        } else {
            struct sockaddr_in from2;
            int fl2 = sizeof from2;
            CHECK(recvfrom(c, (char *)&back, sizeof back, 0, (struct sockaddr *)&from2, &fl2) == (int)sizeof back,
                  "cli recvfrom %d err=%d", i, WSAGetLastError());
        }
        CHECK(back == (seq ^ 0x5A5A5A5Au), "cli echo mismatch %d", i);
    }

    /* 3. Overlapped WSASendTo autobind on a fresh UDP socket */
    SOCKET c2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(c2 != INVALID_SOCKET, "socket(c2)");
    uint32_t tag = 0xCAFEBABEu;
    WSABUF sb = { sizeof tag, (char *)&tag };
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD sent = 0;
    int rc = WSASendTo(c2, &sb, 1, &sent, 0, (struct sockaddr *)&sa, sizeof sa, &ov, NULL);
    CHECK(rc == 0 || (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING), "WSASendTo c2 err=%d", WSAGetLastError());
    if (rc == SOCKET_ERROR) {
        DWORD fl = 0;
        CHECK(WSAGetOverlappedResult(c2, &ov, &sent, TRUE, &fl), "WSASendTo c2 ov result");
    }
    CloseHandle(ov.hEvent);
    uint32_t got2 = 0;
    fromlen = sizeof from;
    CHECK(recvfrom(u, (char *)&got2, sizeof got2, 0, (struct sockaddr *)&from, &fromlen) == (int)sizeof got2 && got2 == tag,
          "srv recv c2");
    CHECK(sendto(u, (const char *)&got2, sizeof got2, 0, (struct sockaddr *)&from, fromlen) == (int)sizeof got2, "srv echo c2");
    uint32_t back2 = 0;
    CHECK(recv(c2, (char *)&back2, sizeof back2, 0) == (int)sizeof back2 && back2 == tag, "c2 recv after ov autobind");
    closesocket(c2);

    /* 4. connect(AF_UNSPEC) resets cached bound_fd; the socket stays bound, also when only connect() had bound it
     *    (Win11 26100 x64 and x86: the recvfrom of c3 in this test waited there, it did not fail). */
    u_long nb = 1;
    SOCKET c3 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(c3 != INVALID_SOCKET, "socket(c3)");
    CHECK(connect(c3, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(c3)");
    struct sockaddr_in unspec;
    memset(&unspec, 0, sizeof unspec);
    unspec.sin_family = AF_UNSPEC;
    CHECK(connect(c3, (struct sockaddr *)&unspec, sizeof unspec) == 0, "connect(c3, AF_UNSPEC)");
    fromlen = sizeof from;
    CHECK(ioctlsocket(c3, FIONBIO, &nb) == 0, "c3 FIONBIO");
    CHECK(recvfrom(c3, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK,
          "c3 still bound after AF_UNSPEC err=%d", WSAGetLastError());
    CHECK((nb = 0, ioctlsocket(c3, FIONBIO, &nb)) == 0, "c3 blocking again");
    /* After AF_UNSPEC (-2 sentinel), sendto() re-autobinds c3 and recvfrom() succeeds via getsockname() fallback */
    CHECK(sendto(c3, "r1", 2, 0, (struct sockaddr *)&sa, sizeof sa) == 2, "c3 sendto after AF_UNSPEC err=%d", WSAGetLastError());
    fromlen = sizeof from;
    CHECK(recvfrom(u, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "r1", 2) == 0,
          "u recv c3 after AF_UNSPEC");
    CHECK(sendto(u, "r2", 2, 0, (struct sockaddr *)&from, fromlen) == 2, "u echo c3");
    fromlen = sizeof from;
    CHECK(recvfrom(c3, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "r2", 2) == 0,
          "c3 recvfrom after AF_UNSPEC+sendto err=%d", WSAGetLastError());
    closesocket(c3);

    /* A socket that only connect() bound keeps its port after AF_UNSPEC and gives up its address: bind() is refused, the name is
     * 0.0.0.0, to which nothing can be sent, and the port still receives (Win11 26100 x64 and x86: sweep209 udplines.wave_879.*
     * for these lines, udp.autobound_by_connect.AF_UNSPEC.*, sweep111 bcast.sendto.*.0.0.0.0) */
    SOCKET c4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(c4 != INVALID_SOCKET, "socket(c4)");
    DWORD limit = 1000;   /* a call below that fails must not wait for ever */
    CHECK(setsockopt(c4, SOL_SOCKET, SO_RCVTIMEO, (char *)&limit, sizeof limit) == 0, "SO_RCVTIMEO(c4)");
    CHECK(connect(c4, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(c4)");
    CHECK(connect(c4, (struct sockaddr *)&unspec, sizeof unspec) == 0, "connect(c4, AF_UNSPEC)");
    fromlen = sizeof from;
    CHECK(recvfrom(c4, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT,   /* run 18 sweep216 line206.wave_879.line_206.recvfrom, x64 (x86: only that WSAEINVAL is wrong) */
          "c4 receives after AF_UNSPEC err=%d", WSAGetLastError());
    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof sa4);
    sa4.sin_family = AF_INET;
    sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(c4, (struct sockaddr *)&sa4, sizeof sa4) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "bind(c4) after AF_UNSPEC err=%d", WSAGetLastError());
    int slen4 = sizeof sa4;
    CHECK(getsockname(c4, (struct sockaddr *)&sa4, &slen4) == 0 && sa4.sin_port != 0, "getsockname(c4)");
    CHECK(sa4.sin_addr.s_addr == 0, "c4 is at %#lx", (unsigned long)sa4.sin_addr.s_addr);
    CHECK(sendto(c, "b4", 2, 0, (struct sockaddr *)&sa4, sizeof sa4) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL, "sendto the any address err=%d", WSAGetLastError());
    sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(sendto(c, "b4", 2, 0, (struct sockaddr *)&sa4, sizeof sa4) == 2, "sendto c4");
    fromlen = sizeof from;
    CHECK(recvfrom(c4, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "b4", 2) == 0,
          "c4 recvfrom after AF_UNSPEC err=%d", WSAGetLastError());
    closesocket(c4);

    /* Explicitly bound to a non-zero port: connect then AF_UNSPEC stays bound */
    SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u2 != INVALID_SOCKET, "socket(u2)");
    struct sockaddr_in sa2;
    memset(&sa2, 0, sizeof sa2);
    sa2.sin_family = AF_INET;
    sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int bound_explicit = 0;
    for (int p = 49200; p < 49300; p++) {
        sa2.sin_port = htons((uint16_t)p);
        if (bind(u2, (struct sockaddr *)&sa2, sizeof sa2) == 0) { bound_explicit = 1; break; }
    }
    CHECK(bound_explicit, "explicit port bind(u2)");
    CHECK(connect(u2, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(u2, u)");
    CHECK(connect(u2, (struct sockaddr *)&unspec, sizeof unspec) == 0, "connect(u2, AF_UNSPEC)");
    CHECK(sendto(c, "ok", 2, 0, (struct sockaddr *)&sa2, sizeof sa2) == 2, "sendto after u2 AF_UNSPEC");
    fromlen = sizeof from;
    CHECK(recvfrom(u2, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen) == 2 && memcmp(buf, "ok", 2) == 0,
          "u2 still bound after AF_UNSPEC err=%d", WSAGetLastError());
    closesocket(u2);

    closesocket(c);
    closesocket(u);

    /* 5. DisconnectEx(TF_REUSE_SOCKET) clears bound_fd on fd replacement. */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket(ls)");
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "bind/listen ls");
    slen = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname ls");

    GUID g_disconn = WSAID_DISCONNECTEX;
    GUID g_connex = WSAID_CONNECTEX;
    LPFN_DISCONNECTEX pDisconnectEx = (LPFN_DISCONNECTEX)get_ext_fn(ls, g_disconn);
    LPFN_CONNECTEX pConnectEx = (LPFN_CONNECTEX)get_ext_fn(ls, g_connex);
    CHECK(pDisconnectEx && pConnectEx, "DisconnectEx/ConnectEx ptrs");

    if (pDisconnectEx && pConnectEx) {
        SOCKET ts = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in bsa;
        memset(&bsa, 0, sizeof bsa);
        bsa.sin_family = AF_INET;
        bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(ts, (struct sockaddr *)&bsa, sizeof bsa) == 0, "bind(ts)");
        CHECK(connect(ts, (struct sockaddr *)&sa, sizeof sa) == 0, "connect(ts)");
        SOCKET acc = accept(ls, NULL, NULL);
        CHECK(acc != INVALID_SOCKET, "accept(ls)");

        CHECK(pDisconnectEx(ts, NULL, TF_REUSE_SOCKET, 0), "DisconnectEx(TF_REUSE_SOCKET) err=%d", WSAGetLastError());
        closesocket(acc);

        /* After TF_REUSE_SOCKET, ts has a fresh unbound fd -> ConnectEx MUST fail WSAEINVAL! */
        OVERLAPPED cov;
        memset(&cov, 0, sizeof cov);
        cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD sent2 = 0;
        CHECK(!pConnectEx(ts, (struct sockaddr *)&sa, sizeof sa, NULL, 0, &sent2, &cov) && WSAGetLastError() == WSAEINVAL,
              "ConnectEx after TF_REUSE_SOCKET without re-bind err=%d", WSAGetLastError());

        /* Re-bind ts -> ConnectEx now succeeds! */
        CHECK(bind(ts, (struct sockaddr *)&bsa, sizeof bsa) == 0, "re-bind(ts)");
        ResetEvent(cov.hEvent);
        BOOL ok = pConnectEx(ts, (struct sockaddr *)&sa, sizeof sa, NULL, 0, &sent2, &cov);
        CHECK(ok || WSAGetLastError() == WSA_IO_PENDING, "ConnectEx after re-bind err=%d", WSAGetLastError());
        if (!ok) {
            DWORD fl = 0;
            CHECK(WSAGetOverlappedResult(ts, &cov, &sent2, TRUE, &fl), "ConnectEx ov result");
        }
        SOCKET acc2 = accept(ls, NULL, NULL);
        CHECK(acc2 != INVALID_SOCKET, "accept2(ls)");
        CloseHandle(cov.hEvent);
        closesocket(acc2);
        closesocket(ts);
    }
    closesocket(ls);
    WSACleanup();
}

static void test_uring_concurrent_io(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, tmpdir) > 0, "GetTempPathA");
    CHECK(GetTempFileNameA(tmpdir, "w879", 0, path) != 0, "GetTempFileNameA");

    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileA err=%lu", (unsigned long)GetLastError());

    HANDLE iocp = CreateIoCompletionPort(f, NULL, 0x879, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    /* 128 KiB + 777 bytes (non-page-aligned tail to test short reads inside a page + EOF) */
    const DWORD FILE_SZ = 128 * 1024 + 777;
    unsigned char *expected = (unsigned char *)malloc(FILE_SZ);
    CHECK(expected != NULL, "malloc expected");
    for (DWORD i = 0; i < FILE_SZ; i++)
        expected[i] = (unsigned char)((i * 37u + 13u) ^ (i >> 8));

    /* Write in 32 concurrent overlapped chunks of 4096 + 1 tail chunk of 777 */
    enum { NWR = 33 };
    OVERLAPPED wov[NWR];
    memset(wov, 0, sizeof wov);
    int pending_wr = 0;
    for (int i = 0; i < NWR; i++) {
        DWORD off = (DWORD)i * 4096;
        DWORD len = (i == NWR - 1) ? 777 : 4096;
        wov[i].Offset = off;
        DWORD nw = 0;
        BOOL ok = WriteFile(f, expected + off, len, &nw, &wov[i]);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "WriteFile %d err=%lu", i, (unsigned long)GetLastError());
        pending_wr++;
    }
    int seen_wr[NWR];
    memset(seen_wr, 0, sizeof seen_wr);
    for (int i = 0; i < pending_wr; i++) {
        DWORD got = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &got, &key, &pov, 5000), "GQCS wr %d err=%lu", i, (unsigned long)GetLastError());
        CHECK(key == 0x879 && pov >= wov && pov < wov + NWR, "GQCS wr key/ov");
        int idx = (int)(pov - wov);
        DWORD want = (idx == NWR - 1) ? 777 : 4096;
        CHECK(got == want && !seen_wr[idx], "GQCS wr idx=%d got=%lu want=%lu", idx, (unsigned long)got, (unsigned long)want);
        seen_wr[idx] = 1;
    }

    /* Issue 66 concurrent overlapped reads:
     *  - 0..31: 4096-byte page-aligned reads
     *  - 32..63: 2048-byte unaligned mid-page reads
     *  - 64: read straddling EOF (starts at 128 KiB, requests 4096 -> short read of 777 bytes inside page!)
     *  - 65: read starting at exact EOF (requests 4096 -> ERROR_HANDLE_EOF, 0 bytes) */
    enum { NRD = 66 };
    OVERLAPPED rov[NRD];
    memset(rov, 0, sizeof rov);
    unsigned char *rbufs[NRD];
    DWORD roffs[NRD], rreqs[NRD], rwants[NRD];
    for (int i = 0; i < NRD; i++) {
        if (i < 32) {
            roffs[i] = (DWORD)i * 4096;
            rreqs[i] = 4096;
            rwants[i] = 4096;
        } else if (i < 64) {
            roffs[i] = (DWORD)(i - 32) * 4096 + 513;
            rreqs[i] = 2048;
            rwants[i] = 2048;
        } else if (i == 64) {
            roffs[i] = 128 * 1024;
            rreqs[i] = 4096;
            rwants[i] = 777;
        } else {
            roffs[i] = FILE_SZ;
            rreqs[i] = 4096;
            rwants[i] = 0;
        }
        rbufs[i] = (unsigned char *)calloc(1, rreqs[i]);
        rov[i].Offset = roffs[i];
        DWORD nr = 0;
        BOOL ok = ReadFile(f, rbufs[i], rreqs[i], &nr, &rov[i]);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING, "ReadFile %d err=%lu", i, (unsigned long)GetLastError());
    }

    int seen_rd[NRD];
    memset(seen_rd, 0, sizeof seen_rd);
    for (int i = 0; i < NRD; i++) {
        DWORD got = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        BOOL ok = GetQueuedCompletionStatus(iocp, &got, &key, &pov, 5000);
        CHECK(pov >= rov && pov < rov + NRD, "GQCS rd %d pov=%p err=%lu", i, (void *)pov, (unsigned long)GetLastError());
        int idx = (int)(pov - rov);
        CHECK(!seen_rd[idx], "duplicate rd completion idx=%d", idx);
        seen_rd[idx] = 1;
        if (idx == 65) {
            CHECK(!ok && GetLastError() == ERROR_HANDLE_EOF && got == 0,
                  "EOF read ok=%d err=%lu got=%lu", ok, (unsigned long)GetLastError(), (unsigned long)got);
        } else {
            CHECK(ok && got == rwants[idx],
                  "rd idx=%d ok=%d got=%lu want=%lu err=%lu", idx, ok, (unsigned long)got, (unsigned long)rwants[idx], (unsigned long)GetLastError());
            CHECK(memcmp(rbufs[idx], expected + roffs[idx], rwants[idx]) == 0, "rd data mismatch idx=%d", idx);
        }
    }

    for (int i = 0; i < NRD; i++) free(rbufs[i]);
    free(expected);
    CloseHandle(iocp);
    CloseHandle(f);
    DeleteFileA(path);
}

static int g_leave_cnt, g_hover_cnt;
static LRESULT CALLBACK tme_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_MOUSELEAVE) g_leave_cnt++;
    if (m == WM_MOUSEHOVER) g_hover_cnt++;
    return DefWindowProcA(h, m, w, l);
}

static void pump_until(int *counter, int target, DWORD ms)
{
    DWORD start = GetTickCount();
    MSG msg;
    for (;;) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        if (*counter >= target) return;
        if (GetTickCount() - start >= ms) return;
        Sleep(5);
    }
}

static void test_track_mouse_event(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = tme_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave879TME";
    CHECK(RegisterClassA(&wc) != 0, "RegisterClassA");

    HWND w = CreateWindowExA(0, wc.lpszClassName, "w879", WS_POPUP | WS_VISIBLE,
                             100, 100, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindowExA");

    /* 1. Untracked high-frequency mouse motion (lock-free track_motion fast path) */
    for (int i = 0; i < 500; i++)
        SetCursorPos(120 + (i % 60), 120 + (i % 60));

    TRACKMOUSEEVENT q = { sizeof q, TME_QUERY, NULL, 0 };
    CHECK(TrackMouseEvent(&q) && q.dwFlags == 0, "initial TME_QUERY flags=%#lx", (unsigned long)q.dwFlags);

    /* 2. Arm TME_LEAVE while inside, move inside -> no leave, move outside -> WM_MOUSELEAVE */
    SetCursorPos(150, 150);
    g_leave_cnt = 0;
    TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, w, 0 };
    CHECK(TrackMouseEvent(&t), "arm TME_LEAVE");
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwFlags == TME_LEAVE && q.hwndTrack == w, "query armed TME_LEAVE");

    SetCursorPos(160, 160);
    pump_until(&g_leave_cnt, 1, 80);
    CHECK(g_leave_cnt == 0, "no WM_MOUSELEAVE while inside");

    SetCursorPos(10, 10);
    pump_until(&g_leave_cnt, 1, 500);
    CHECK(g_leave_cnt == 1, "WM_MOUSELEAVE received (%d)", g_leave_cnt);
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwFlags == 0, "flags cleared after leave");

    /* 3. Arm TME_HOVER, wait for WM_MOUSEHOVER, then arm & cancel TME_HOVER */
    SetCursorPos(150, 150);
    g_hover_cnt = 0;
    TRACKMOUSEEVENT h = { sizeof h, TME_HOVER, w, 40 };
    CHECK(TrackMouseEvent(&h), "arm TME_HOVER");
    pump_until(&g_hover_cnt, 1, 1000);
    CHECK(g_hover_cnt == 1, "WM_MOUSEHOVER received (%d)", g_hover_cnt);

    g_hover_cnt = 0;
    h.dwHoverTime = 250;
    CHECK(TrackMouseEvent(&h), "re-arm TME_HOVER");
    TRACKMOUSEEVENT c = { sizeof c, TME_HOVER | TME_CANCEL, w, 0 };
    CHECK(TrackMouseEvent(&c), "cancel TME_HOVER");
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwFlags == 0, "flags cleared after cancel");
    pump_until(&g_hover_cnt, 1, 400);
    CHECK(g_hover_cnt == 0, "no WM_MOUSEHOVER after cancel (%d)", g_hover_cnt);

    /* 4. Arm TME_LEAVE | TME_HOVER, cancel only TME_HOVER -> TME_LEAVE remains active */
    SetCursorPos(150, 150);
    g_leave_cnt = 0;
    TRACKMOUSEEVENT both = { sizeof both, TME_LEAVE | TME_HOVER, w, 250 };
    CHECK(TrackMouseEvent(&both), "arm both");
    CHECK(TrackMouseEvent(&c), "cancel hover only");
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwFlags == TME_LEAVE && q.hwndTrack == w, "TME_LEAVE kept after hover cancel");
    SetCursorPos(10, 10);
    pump_until(&g_leave_cnt, 1, 500);
    CHECK(g_leave_cnt == 1, "WM_MOUSELEAVE after partial cancel");

    DestroyWindow(w);
}

int main(void)
{
    test_udp_bound_cache();
    test_uring_concurrent_io();
    test_track_mouse_event();
    if (g_fails) {
        fprintf(stderr, "WAVE_879 FAIL (%d)\n", g_fails);
        return 1;
    }
    puts("WAVE_879 OK");
    return 0;
}
