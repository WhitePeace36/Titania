/* Regression test for Hunt 47 P1/P2 perf fixes + H46-SEC-04 registry load_app_key:
 * - H47-PRF-01 (ws2_32_sock.cpp): TCP send/WSASend, UDP IPv4/IPv6 sendto/recvfrom/WSASend/WSARecv,
 *   WSAEventSelect TCP/UDP recv fast paths, partial TCP send, truncation, error & probe parity
 * - H47-PRF-06 (registry.cpp): RegQueryValueExA REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ fast ASCII path
 *   (short, >512B chunked, empty, non-NUL-terminated, ERROR_MORE_DATA, non-ASCII fallback)
 * - H46-SEC-04 (registry.cpp): RegLoadAppKeyW rejects <2 impersonation before creating hive file
 * - H47-PRF-07 (msvcrt_io.cpp): fgetc/fputc/_fgetc_nolock/_fputc_nolock/getc/putc & bulk fread_s/_fread_nolock_s */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H47-PRF-01: Winsock TCP/UDP fast paths ---- */
static void test_ws2_tcp(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "tcp listen socket");
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "tcp bind");
    int sal = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &sal) == 0, "tcp getsockname");
    CHECK(listen(ls, 4) == 0, "tcp listen");

    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cs != INVALID_SOCKET, "tcp client socket");
    CHECK(connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0, "tcp connect");
    SOCKET as = accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "tcp accept");

    /* Warm tt_vm_last + exercise TCP send/recv & WSASend/WSARecv fast paths */
    char sbuf[1024], rbuf[1024];
    for (int i = 0; i < 32; i++) {
        memset(sbuf, 'A' + (i % 26), sizeof sbuf);
        int n = send(cs, sbuf, sizeof sbuf, 0);
        CHECK(n == (int)sizeof sbuf, "tcp send[%d]=%d err=%d", i, n, WSAGetLastError());
        int got = 0;
        while (got < (int)sizeof rbuf) {
            int k = recv(as, rbuf + got, (int)sizeof rbuf - got, 0);
            CHECK(k > 0, "tcp recv[%d]=%d err=%d", i, k, WSAGetLastError());
            if (k <= 0) break;
            got += k;
        }
        CHECK(got == (int)sizeof sbuf && memcmp(sbuf, rbuf, sizeof sbuf) == 0, "tcp payload[%d]", i);
    }

    /* WSASend / WSARecv single-buf fast path + sendto/recvfrom on TCP */
    for (int i = 0; i < 16; i++) {
        memset(sbuf, 'a' + (i % 26), 256);
        WSABUF sb = { 256, sbuf };
        DWORD sent = 0;
        CHECK(WSASend(cs, &sb, 1, &sent, 0, NULL, NULL) == 0 && sent == 256, "tcp WSASend[%d] sent=%lu", i, (unsigned long)sent);
        WSABUF rb = { 256, rbuf };
        DWORD recvd = 0, flags = 0;
        CHECK(WSARecv(as, &rb, 1, &recvd, &flags, NULL, NULL) == 0 && recvd == 256 && flags == 0,
              "tcp WSARecv[%d] recvd=%lu flags=%lu", i, (unsigned long)recvd, (unsigned long)flags);
        CHECK(memcmp(sbuf, rbuf, 256) == 0, "tcp WSA payload[%d]", i);
    }

    /* TCP sendto(NULL,0) / recvfrom(invalid fromlen ignored for stream) */
    {
        const char msg[] = "stream-sendto";
        CHECK(sendto(cs, msg, (int)sizeof msg, 0, NULL, 0) == (int)sizeof msg, "tcp sendto");
        int bad_len = 0;
        char tmp[64] = {0};
        int k = recvfrom(as, tmp, sizeof tmp, 0, NULL, &bad_len);
        CHECK(k == (int)sizeof msg && memcmp(tmp, msg, sizeof msg) == 0, "tcp recvfrom=%d", k);
    }

    /* WSAEventSelect on TCP: burst drain via fast path + re-fire after EAGAIN */
    WSAEVENT ev = WSACreateEvent();
    CHECK(ev != WSA_INVALID_EVENT, "tcp WSACreateEvent");
    CHECK(WSAEventSelect(as, ev, FD_READ | FD_CLOSE) == 0, "tcp WSAEventSelect");
    for (int i = 0; i < 16; i++) {
        char b[64];
        memset(b, (char)(0x30 + i), sizeof b);
        CHECK(send(cs, b, sizeof b, 0) == (int)sizeof b, "tcp ev send[%d]", i);
    }
    CHECK(WSAWaitForMultipleEvents(1, &ev, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0, "tcp wait1");
    WSANETWORKEVENTS ne = {0};
    CHECK(WSAEnumNetworkEvents(as, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ),
          "tcp enum1 ev=0x%lx", (unsigned long)ne.lNetworkEvents);
    int total = 0;
    for (;;) {
        char b[64];
        int k = recv(as, b, sizeof b, 0);
        if (k > 0) { total += k; continue; }
        CHECK(k == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "tcp drain end=%d err=%d", k, WSAGetLastError());
        break;
    }
    CHECK(total == 16 * 64, "tcp burst total=%d", total);

    /* Clear any stale manual-reset event signal raised mid-drain before testing refire */
    WSAEnumNetworkEvents(as, ev, &ne);
    /* Send one more packet after EAGAIN to confirm deferred re-enable flushed properly */
    const char ping[] = "refire!";
    CHECK(send(cs, ping, (int)sizeof ping, 0) == (int)sizeof ping, "tcp refire send");
    CHECK(WSAWaitForMultipleEvents(1, &ev, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0, "tcp wait2 refire");
    memset(&ne, 0, sizeof ne);
    CHECK(WSAEnumNetworkEvents(as, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ),
          "tcp enum2 ev=0x%lx", (unsigned long)ne.lNetworkEvents);
    {
        char b[32] = {0};
        CHECK(recv(as, b, sizeof b, 0) == (int)sizeof ping && memcmp(b, ping, sizeof ping) == 0, "tcp refire recv");
    }
    CHECK(WSAEventSelect(as, NULL, 0) == 0, "tcp cancel WSAEventSelect");
    WSACloseEvent(ev);

    /* WSAEventSelect(NULL,0) leaves recorded/enabled state; fast-path recv must still clear/re-enable */
    {
        WSAEVENT ev1 = WSACreateEvent(), ev2 = WSACreateEvent();
        CHECK(ev1 != WSA_INVALID_EVENT && ev2 != WSA_INVALID_EVENT, "tcp reselect events");
        CHECK(WSAEventSelect(as, ev1, FD_READ) == 0, "tcp reselect ev1");
        CHECK(send(cs, "pre!", 4, 0) == 4, "tcp reselect send1");
        CHECK(WSAWaitForMultipleEvents(1, &ev1, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0, "tcp reselect wait1");
        /* Cancel without calling WSAEnumNetworkEvents or recv first (leaves recorded=FD_READ, enabled&=~FD_READ) */
        CHECK(WSAEventSelect(as, NULL, 0) == 0, "tcp reselect cancel");
        char b[16] = {0};
        CHECK(recv(as, b, sizeof b, 0) == 4 && memcmp(b, "pre!", 4) == 0, "tcp reselect fast recv");
        /* Re-arm with ev2: must NOT spuriously fire for already-consumed data, and MUST fire on new data */
        CHECK(WSAEventSelect(as, ev2, FD_READ) == 0, "tcp reselect ev2");
        CHECK(WSAWaitForMultipleEvents(1, &ev2, FALSE, 50, FALSE) == WSA_WAIT_TIMEOUT, "tcp reselect no spurious FD_READ");
        CHECK(send(cs, "new!", 4, 0) == 4, "tcp reselect send2");
        CHECK(WSAWaitForMultipleEvents(1, &ev2, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0, "tcp reselect wait2");
        WSANETWORKEVENTS ne2 = {0};
        CHECK(WSAEnumNetworkEvents(as, ev2, &ne2) == 0 && (ne2.lNetworkEvents & FD_READ), "tcp reselect enum2");
        CHECK(recv(as, b, sizeof b, 0) == 4 && memcmp(b, "new!", 4) == 0, "tcp reselect recv2");
        CHECK(WSAEventSelect(as, NULL, 0) == 0, "tcp reselect final cancel");
        WSACloseEvent(ev1);
        WSACloseEvent(ev2);
    }

    /* Large non-blocking send to exercise partial TCP send (stream_send_partial_slow / snd_buf) */
    {
        u_long nb = 1;
        CHECK(ioctlsocket(cs, FIONBIO, &nb) == 0, "tcp nb cs");
        nb = 0;
        CHECK(ioctlsocket(as, FIONBIO, &nb) == 0, "tcp blk as");
        const int big_sz = 2 * 1024 * 1024;
        unsigned char *big_tx = (unsigned char *)malloc((size_t)big_sz);
        unsigned char *big_rx = (unsigned char *)malloc((size_t)big_sz);
        CHECK(big_tx && big_rx, "tcp big alloc");
        for (int i = 0; i < big_sz; i++) big_tx[i] = (unsigned char)((i * 31 + 7) & 0xFF);
        int sent_n = send(cs, (const char *)big_tx, big_sz, 0);
        CHECK(sent_n > 0 && sent_n <= big_sz, "tcp big nb send=%d err=%d", sent_n, WSAGetLastError());
        int got = 0;
        while (got < sent_n) {
            int k = recv(as, (char *)big_rx + got, sent_n - got, 0);
            CHECK(k > 0, "tcp big recv=%d err=%d", k, WSAGetLastError());
            if (k <= 0) break;
            got += k;
        }
        CHECK(got == sent_n && memcmp(big_tx, big_rx, (size_t)sent_n) == 0, "tcp big payload match (%d/%d)", got, sent_n);
        free(big_tx);
        free(big_rx);
    }

    /* shutdown(SD_SEND) -> WSAESHUTDOWN on send, EOF (0) on peer recv */
    CHECK(shutdown(cs, SD_SEND) == 0, "tcp shutdown SD_SEND");
    CHECK(send(cs, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN, "tcp send after SD_SEND err=%d", WSAGetLastError());
    {
        char c;
        CHECK(recv(as, &c, 1, 0) == 0, "tcp recv EOF");
    }

    closesocket(as);
    closesocket(cs);
    closesocket(ls);
}

static void test_ws2_udp_v4(void)
{
    SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s1 != INVALID_SOCKET && s2 != INVALID_SOCKET, "udp4 sockets");

    /* Unbound UDP recv must fail with WSAEINVAL */
    {
        char b[16];
        CHECK(recv(s1, b, sizeof b, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "udp4 unbound recv err=%d", WSAGetLastError());
    }

    struct sockaddr_in a1 = {0}, a2 = {0};
    a1.sin_family = AF_INET; a1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a2.sin_family = AF_INET; a2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s1, (struct sockaddr *)&a1, sizeof a1) == 0, "udp4 bind s1");
    CHECK(bind(s2, (struct sockaddr *)&a2, sizeof a2) == 0, "udp4 bind s2");
    int l1 = sizeof a1, l2 = sizeof a2;
    CHECK(getsockname(s1, (struct sockaddr *)&a1, &l1) == 0, "udp4 getsockname s1");
    CHECK(getsockname(s2, (struct sockaddr *)&a2, &l2) == 0, "udp4 getsockname s2");

    /* sendto / recvfrom & WSASendTo / WSARecvFrom fast paths */
    char sbuf[512], rbuf[512];
    for (int i = 0; i < 32; i++) {
        int len = 16 + (i * 11);
        memset(sbuf, '0' + (i % 10), (size_t)len);
        CHECK(sendto(s1, sbuf, len, 0, (struct sockaddr *)&a2, sizeof a2) == len, "udp4 sendto[%d]", i);
        struct sockaddr_in from = {0};
        int flen = sizeof from;
        int k = recvfrom(s2, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from, &flen);
        CHECK(k == len && flen == (int)sizeof from && from.sin_family == AF_INET &&
              from.sin_port == a1.sin_port && from.sin_addr.s_addr == a1.sin_addr.s_addr &&
              memcmp(sbuf, rbuf, (size_t)len) == 0,
              "udp4 recvfrom[%d] k=%d flen=%d fam=%d", i, k, flen, from.sin_family);
    }

    for (int i = 0; i < 16; i++) {
        memset(sbuf, 'G' + (i % 16), 128);
        WSABUF sb = { 128, sbuf };
        DWORD sent = 0;
        CHECK(WSASendTo(s1, &sb, 1, &sent, 0, (struct sockaddr *)&a2, sizeof a2, NULL, NULL) == 0 && sent == 128,
              "udp4 WSASendTo[%d]", i);
        WSABUF rb = { sizeof rbuf, rbuf };
        DWORD recvd = 0, flags = 0;
        struct sockaddr_in from = {0};
        int flen = sizeof from;
        CHECK(WSARecvFrom(s2, &rb, 1, &recvd, &flags, (struct sockaddr *)&from, &flen, NULL, NULL) == 0 &&
              recvd == 128 && flags == 0 && flen == (int)sizeof from && from.sin_port == a1.sin_port &&
              memcmp(sbuf, rbuf, 128) == 0,
              "udp4 WSARecvFrom[%d] recvd=%lu flags=%lu", i, (unsigned long)recvd, (unsigned long)flags);
    }

    /* Bad fromlen must fail WSAEFAULT WITHOUT losing the queued datagram */
    {
        const char msg[] = "keep-me-safe";
        CHECK(sendto(s1, msg, (int)sizeof msg, 0, (struct sockaddr *)&a2, sizeof a2) == (int)sizeof msg, "udp4 badfrom send");
        struct sockaddr_in from = {0};
        int flen = 4;
        CHECK(recvfrom(s2, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from, &flen) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEFAULT, "udp4 bad fromlen err=%d", WSAGetLastError());
        flen = sizeof from;
        int k = recvfrom(s2, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from, &flen);
        CHECK(k == (int)sizeof msg && memcmp(rbuf, msg, sizeof msg) == 0, "udp4 datagram preserved after bad fromlen");
    }

    /* 0-byte UDP datagram */
    {
        CHECK(sendto(s1, "", 0, 0, (struct sockaddr *)&a2, sizeof a2) == 0, "udp4 0-byte sendto");
        struct sockaddr_in from = {0};
        int flen = sizeof from;
        CHECK(recvfrom(s2, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from, &flen) == 0 &&
              from.sin_port == a1.sin_port, "udp4 0-byte recvfrom");
    }

    /* Truncated UDP datagram -> WSAEMSGSIZE on recvfrom and MSG_PARTIAL+WSAEMSGSIZE on WSARecvFrom */
    {
        char big[64];
        memset(big, 'T', sizeof big);
        CHECK(sendto(s1, big, sizeof big, 0, (struct sockaddr *)&a2, sizeof a2) == (int)sizeof big, "udp4 trunc send1");
        char small[16] = {0};
        struct sockaddr_in from = {0};
        int flen = sizeof from;
        CHECK(recvfrom(s2, small, sizeof small, 0, (struct sockaddr *)&from, &flen) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEMSGSIZE && memcmp(small, big, sizeof small) == 0 &&
              from.sin_port == a1.sin_port, "udp4 trunc recvfrom err=%d", WSAGetLastError());

        CHECK(sendto(s1, big, sizeof big, 0, (struct sockaddr *)&a2, sizeof a2) == (int)sizeof big, "udp4 trunc send2");
        memset(small, 0, sizeof small);
        WSABUF rb = { sizeof small, small };
        DWORD recvd = 0, flags = 0;
        flen = sizeof from;
        memset(&from, 0, sizeof from);
        CHECK(WSARecvFrom(s2, &rb, 1, &recvd, &flags, (struct sockaddr *)&from, &flen, NULL, NULL) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEMSGSIZE && recvd == sizeof small && (flags & 0x8000u) &&
              memcmp(small, big, sizeof small) == 0 && from.sin_port == a1.sin_port,
              "udp4 trunc WSARecvFrom err=%d recvd=%lu flags=0x%lx", WSAGetLastError(), (unsigned long)recvd, (unsigned long)flags);
    }

    /* Connected UDP send/recv + WSASend/WSARecv + WSAEventSelect burst */
    CHECK(connect(s1, (struct sockaddr *)&a2, sizeof a2) == 0, "udp4 connect s1");
    CHECK(connect(s2, (struct sockaddr *)&a1, sizeof a1) == 0, "udp4 connect s2");
    WSAEVENT ev = WSACreateEvent();
    CHECK(WSAEventSelect(s2, ev, FD_READ) == 0, "udp4 WSAEventSelect");
    for (int i = 0; i < 8; i++) {
        char m[32];
        memset(m, 'U' + i, sizeof m);
        CHECK(send(s1, m, sizeof m, 0) == (int)sizeof m, "udp4 conn send[%d]", i);
    }
    CHECK(WSAWaitForMultipleEvents(1, &ev, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0, "udp4 wait1");
    WSANETWORKEVENTS ne = {0};
    CHECK(WSAEnumNetworkEvents(s2, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "udp4 enum1");
    int pkts = 0;
    for (;;) {
        char m[64];
        WSABUF rb = { sizeof m, m };
        DWORD recvd = 0, flags = 0;
        int rc = WSARecv(s2, &rb, 1, &recvd, &flags, NULL, NULL);
        if (rc == 0) { CHECK(recvd == 32, "udp4 conn WSARecv len=%lu", (unsigned long)recvd); pkts++; continue; }
        CHECK(WSAGetLastError() == WSAEWOULDBLOCK, "udp4 drain err=%d", WSAGetLastError());
        break;
    }
    CHECK(pkts == 8, "udp4 burst pkts=%d", pkts);
    WSAEnumNetworkEvents(s2, ev, &ne);
    CHECK(send(s1, "again", 5, 0) == 5, "udp4 refire send");
    CHECK(WSAWaitForMultipleEvents(1, &ev, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0, "udp4 wait2 refire");
    WSACloseEvent(ev);
    closesocket(s1);
    closesocket(s2);
}

static void test_ws2_udp_v6(void)
{
    SOCKET s1 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET s2 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s1 == INVALID_SOCKET || s2 == INVALID_SOCKET) {
        if (s1 != INVALID_SOCKET) closesocket(s1);
        if (s2 != INVALID_SOCKET) closesocket(s2);
        return;
    }
    struct sockaddr_in6 a1 = {0}, a2 = {0};
    a1.sin6_family = AF_INET6; a1.sin6_addr = in6addr_loopback;
    a2.sin6_family = AF_INET6; a2.sin6_addr = in6addr_loopback;
    if (bind(s1, (struct sockaddr *)&a1, sizeof a1) != 0 || bind(s2, (struct sockaddr *)&a2, sizeof a2) != 0) {
        closesocket(s1); closesocket(s2);
        return; /* host sandbox without IPv6 loopback */
    }
    int l1 = sizeof a1, l2 = sizeof a2;
    CHECK(getsockname(s1, (struct sockaddr *)&a1, &l1) == 0, "udp6 getsockname s1");
    CHECK(getsockname(s2, (struct sockaddr *)&a2, &l2) == 0, "udp6 getsockname s2");

    char sbuf[256], rbuf[256];
    for (int i = 0; i < 16; i++) {
        memset(sbuf, '6' + (i % 10), 100);
        CHECK(sendto(s1, sbuf, 100, 0, (struct sockaddr *)&a2, sizeof a2) == 100, "udp6 sendto[%d] err=%d", i, WSAGetLastError());
        struct sockaddr_in6 from = {0};
        int flen = sizeof from;
        int k = recvfrom(s2, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from, &flen);
        CHECK(k == 100 && flen == (int)sizeof from && from.sin6_family == AF_INET6 &&
              from.sin6_port == a1.sin6_port && memcmp(&from.sin6_addr, &in6addr_loopback, 16) == 0 &&
              memcmp(sbuf, rbuf, 100) == 0,
              "udp6 recvfrom[%d] k=%d flen=%d fam=%d", i, k, flen, from.sin6_family);
    }

    /* WSASendTo / WSARecvFrom over IPv6 */
    {
        WSABUF sb = { 64, sbuf }, rb = { sizeof rbuf, rbuf };
        DWORD sent = 0, recvd = 0, flags = 0;
        memset(sbuf, 'V', 64);
        CHECK(WSASendTo(s1, &sb, 1, &sent, 0, (struct sockaddr *)&a2, sizeof a2, NULL, NULL) == 0 && sent == 64, "udp6 WSASendTo");
        struct sockaddr_in6 from = {0};
        int flen = sizeof from;
        CHECK(WSARecvFrom(s2, &rb, 1, &recvd, &flags, (struct sockaddr *)&from, &flen, NULL, NULL) == 0 &&
              recvd == 64 && flags == 0 && from.sin6_family == AF_INET6 && from.sin6_port == a1.sin6_port &&
              memcmp(sbuf, rbuf, 64) == 0, "udp6 WSARecvFrom");
    }

    /* IPv6 sendto to unspecified [::] must fail with WSAEADDRNOTAVAIL */
    {
        struct sockaddr_in6 unspec = {0};
        unspec.sin6_family = AF_INET6;
        unspec.sin6_port = htons(12345);
        CHECK(sendto(s1, "x", 1, 0, (struct sockaddr *)&unspec, sizeof unspec) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEADDRNOTAVAIL, "udp6 unspec sendto err=%d", WSAGetLastError());
    }

    closesocket(s1);
    closesocket(s2);
}

/* ---- 2. H47-PRF-06: RegQueryValueExA ASCII fast path + non-ASCII fallback ---- */
static void test_registry_query_a(void)
{
    const char *sub = "Software\\TitaniaTest_h47_p1_prf_1440";
    HKEY hk = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, sub, 0, NULL, REG_OPTION_VOLATILE,
                          KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "RegCreateKeyExA");
    if (!hk) return;

    /* REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ */
    const char sz[] = "HelloFastPath123";
    const char esz[] = "%SystemRoot%\\System32";
    const char msz[] = "alpha\0beta\0gamma\0";
    CHECK(RegSetValueExA(hk, "sz", 0, REG_SZ, (const BYTE *)sz, sizeof sz) == ERROR_SUCCESS, "set sz");
    CHECK(RegSetValueExA(hk, "esz", 0, REG_EXPAND_SZ, (const BYTE *)esz, sizeof esz) == ERROR_SUCCESS, "set esz");
    CHECK(RegSetValueExA(hk, "msz", 0, REG_MULTI_SZ, (const BYTE *)msz, sizeof msz) == ERROR_SUCCESS, "set msz");

    /* Large pure-ASCII REG_SZ (> 512-byte stack chunk) */
    char big[4097];
    for (int i = 0; i < 4096; i++) big[i] = (char)('A' + (i % 26));
    big[4096] = '\0';
    CHECK(RegSetValueExA(hk, "big", 0, REG_SZ, (const BYTE *)big, sizeof big) == ERROR_SUCCESS, "set big");

    /* Non-NUL-terminated REG_SZ (non-zero sentinel byte after len so RegSetValueExW doesn't auto-include a stack NUL) and empty REG_SZ */
    const WCHAR nonul[4] = { L'X', L'Y', L'Z', L'!' };
    CHECK(RegSetValueExW(hk, L"nonul", 0, REG_SZ, (const BYTE *)nonul, 3 * sizeof(WCHAR)) == ERROR_SUCCESS, "set nonul");
    CHECK(RegSetValueExW(hk, L"empty", 0, REG_SZ, (const BYTE *)L"", 0) == ERROR_SUCCESS, "set empty");

    /* Non-ASCII REG_SZ (UTF-16 with Latin-1 U+00E9) */
    const WCHAR nonascii[] = { L'c', L'a', L'f', 0x00E9, 0 };
    CHECK(RegSetValueExW(hk, L"nonascii", 0, REG_SZ, (const BYTE *)nonascii, sizeof nonascii) == ERROR_SUCCESS, "set nonascii");

    /* Query REG_SZ: size query, ERROR_MORE_DATA, exact fit, over-sized */
    DWORD type = 0, len = 0;
    CHECK(RegQueryValueExA(hk, "sz", NULL, &type, NULL, &len) == ERROR_SUCCESS &&
          type == REG_SZ && len == sizeof sz, "sz size=%lu type=%lu", (unsigned long)len, (unsigned long)type);
    char buf[64];
    memset(buf, 0xCC, sizeof buf);
    len = 5;
    CHECK(RegQueryValueExA(hk, "sz", NULL, &type, (BYTE *)buf, &len) == ERROR_MORE_DATA &&
          type == REG_SZ && len == sizeof sz && (unsigned char)buf[0] == 0xCC, "sz more_data");
    len = sizeof buf;
    CHECK(RegQueryValueExA(hk, "sz", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          type == REG_SZ && len == sizeof sz && memcmp(buf, sz, sizeof sz) == 0, "sz full");
    CHECK(RegQueryValueExA(hk, "sz", NULL, &type, (BYTE *)buf, NULL) == ERROR_INVALID_PARAMETER, "sz null len");
    type = 0;
    CHECK(RegQueryValueExA(hk, "sz", NULL, &type, NULL, NULL) == ERROR_SUCCESS && type == REG_SZ, "sz type only");

    /* REG_EXPAND_SZ & REG_MULTI_SZ */
    len = sizeof buf;
    CHECK(RegQueryValueExA(hk, "esz", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          type == REG_EXPAND_SZ && len == sizeof esz && memcmp(buf, esz, sizeof esz) == 0, "esz full");
    len = sizeof buf;
    CHECK(RegQueryValueExA(hk, "msz", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          type == REG_MULTI_SZ && len == sizeof msz && memcmp(buf, msz, sizeof msz) == 0, "msz full");

    /* Large (>512B) REG_SZ: ERROR_MORE_DATA + full chunked copy */
    char big_out[4200];
    len = 4000;
    CHECK(RegQueryValueExA(hk, "big", NULL, &type, (BYTE *)big_out, &len) == ERROR_MORE_DATA &&
          len == sizeof big, "big more_data len=%lu", (unsigned long)len);
    len = sizeof big_out;
    CHECK(RegQueryValueExA(hk, "big", NULL, &type, (BYTE *)big_out, &len) == ERROR_SUCCESS &&
          type == REG_SZ && len == sizeof big && memcmp(big_out, big, sizeof big) == 0, "big full");

    /* Non-NUL-terminated REG_SZ: exact room vs room+1 trailing NUL */
    memset(buf, 0xAA, sizeof buf);
    len = 3;
    CHECK(RegQueryValueExA(hk, "nonul", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          len == 3 && memcmp(buf, "XYZ", 3) == 0 && (unsigned char)buf[3] == 0xAA, "nonul exact");
    memset(buf, 0xAA, sizeof buf);
    len = 4;
    CHECK(RegQueryValueExA(hk, "nonul", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          len == 3 && memcmp(buf, "XYZ\0", 4) == 0, "nonul padded nul");

    /* Empty 0-byte REG_SZ: room>=1 writes NUL, len=0 */
    memset(buf, 0xAA, sizeof buf);
    len = 4;
    CHECK(RegQueryValueExA(hk, "empty", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          len == 0 && buf[0] == '\0', "empty nul");

    /* Non-ASCII fallback */
    char exp[16] = {0};
    int exp_n = WideCharToMultiByte(CP_ACP, 0, nonascii, -1, exp, sizeof exp, NULL, NULL);
    len = sizeof buf;
    memset(buf, 0, sizeof buf);
    CHECK(RegQueryValueExA(hk, "nonascii", NULL, &type, (BYTE *)buf, &len) == ERROR_SUCCESS &&
          type == REG_SZ && len == (DWORD)exp_n && memcmp(buf, exp, (size_t)exp_n) == 0,
          "nonascii len=%lu exp=%d", (unsigned long)len, exp_n);

    RegCloseKey(hk);
    RegDeleteKeyA(HKEY_CURRENT_USER, sub);
}

/* ---- 3. H46-SEC-04: RegLoadAppKeyW < 2 impersonation gate ---- */
typedef LONG (WINAPI *RegLoadAppKeyW_fn)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);

static void test_reg_load_app_key_imp(void)
{
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    RegLoadAppKeyW_fn pRegLoadAppKeyW = adv ? (RegLoadAppKeyW_fn)GetProcAddress(adv, "RegLoadAppKeyW") : NULL;
    CHECK(pRegLoadAppKeyW != NULL, "GetProcAddress RegLoadAppKeyW");
    if (!pRegLoadAppKeyW) return;

    WCHAR tmp_dir[MAX_PATH], hive[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    swprintf(hive, MAX_PATH, L"%ls\\tt_h46_sec04_app_%lu.hiv", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(hive);

    HANDLE ptok = NULL, id_tok = NULL, anon_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");
    CHECK(DuplicateToken(ptok, SecurityIdentification, &id_tok), "DuplicateToken Identification");
    CHECK(DuplicateToken(ptok, SecurityAnonymous, &anon_tok), "DuplicateToken Anonymous");

    /* SecurityIdentification (level 1) -> ERROR_BAD_IMPERSONATION_LEVEL (1346) & no file created */
    CHECK(SetThreadToken(NULL, id_tok), "SetThreadToken Identification");
    HKEY hk = (HKEY)(ULONG_PTR)0x1234;
    LONG r = pRegLoadAppKeyW(hive, &hk, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == ERROR_BAD_IMPERSONATION_LEVEL && hk == NULL, "RegLoadAppKeyW id r=%ld hk=%p", r, (void *)hk);
    CHECK(GetFileAttributesW(hive) == INVALID_FILE_ATTRIBUTES, "RegLoadAppKeyW id created hive file!");
    RevertToSelf();

    /* SecurityAnonymous (level 0) -> ERROR_CANT_OPEN_ANONYMOUS (1347) & no file created */
    CHECK(SetThreadToken(NULL, anon_tok), "SetThreadToken Anonymous");
    hk = (HKEY)(ULONG_PTR)0x1234;
    r = pRegLoadAppKeyW(hive, &hk, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == ERROR_CANT_OPEN_ANONYMOUS && hk == NULL, "RegLoadAppKeyW anon r=%ld hk=%p", r, (void *)hk);
    CHECK(GetFileAttributesW(hive) == INVALID_FILE_ATTRIBUTES, "RegLoadAppKeyW anon created hive file!");
    RevertToSelf();

    /* Normal (non-impersonating) caller succeeds and creates the hive */
    hk = NULL;
    r = pRegLoadAppKeyW(hive, &hk, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegLoadAppKeyW normal r=%ld hk=%p", r, (void *)hk);
    if (hk) RegCloseKey(hk);
    DeleteFileW(hive);
    CloseHandle(anon_tok);
    CloseHandle(id_tok);
    CloseHandle(ptok);
}

/* ---- 4. H47-PRF-07: msvcrt/ucrt fgetc/fputc/_nolock & bulk fread_s ---- */
typedef void *(__cdecl *crt_fopen_fn)(const char *, const char *);
typedef int (__cdecl *crt_fclose_fn)(void *);
typedef int (__cdecl *crt_fflush_fn)(void *);
typedef void (__cdecl *crt_rewind_fn)(void *);
typedef int (__cdecl *crt_fputc_fn)(int, void *);
typedef int (__cdecl *crt_fgetc_fn)(void *);
typedef size_t (__cdecl *crt_fread_s_fn)(void *, size_t, size_t, size_t, void *);
typedef int *(__cdecl *crt_errno_fn)(void);
typedef void (__cdecl *crt_inv_handler_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef crt_inv_handler_t (__cdecl *crt_set_inv_fn)(crt_inv_handler_t);

static int g_inv_hits = 0;
static void __cdecl test_inv_handler(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
    g_inv_hits++;
}

static void test_crt_dll(const char *dll_name)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "LoadLibrary %s", dll_name);
    if (!m) return;

    crt_fopen_fn p_fopen = (crt_fopen_fn)GetProcAddress(m, "fopen");
    crt_fclose_fn p_fclose = (crt_fclose_fn)GetProcAddress(m, "fclose");
    crt_fflush_fn p_fflush = (crt_fflush_fn)GetProcAddress(m, "fflush");
    crt_rewind_fn p_rewind = (crt_rewind_fn)GetProcAddress(m, "rewind");
    crt_fputc_fn p_fputc = (crt_fputc_fn)GetProcAddress(m, "fputc");
    crt_fputc_fn p_putc = (crt_fputc_fn)GetProcAddress(m, "putc");
    crt_fputc_fn p_fputc_nl = (crt_fputc_fn)GetProcAddress(m, "_fputc_nolock");
    crt_fgetc_fn p_fgetc = (crt_fgetc_fn)GetProcAddress(m, "fgetc");
    crt_fgetc_fn p_getc = (crt_fgetc_fn)GetProcAddress(m, "getc");
    crt_fgetc_fn p_fgetc_nl = (crt_fgetc_fn)GetProcAddress(m, "_fgetc_nolock");
    crt_fread_s_fn p_fread_s = (crt_fread_s_fn)GetProcAddress(m, "fread_s");
    crt_fread_s_fn p_fread_nl_s = (crt_fread_s_fn)GetProcAddress(m, "_fread_nolock_s");
    crt_errno_fn p_errno = (crt_errno_fn)GetProcAddress(m, "_errno");
    crt_set_inv_fn p_set_inv = (crt_set_inv_fn)GetProcAddress(m, "_set_invalid_parameter_handler");

    CHECK(p_fopen && p_fclose && p_fflush && p_rewind && p_fputc && p_putc && p_fputc_nl &&
          p_fgetc && p_getc && p_fgetc_nl && p_fread_s && p_fread_nl_s && p_errno,
          "%s exports", dll_name);
    if (!p_fopen || !p_fread_s || !p_fread_nl_s) { FreeLibrary(m); return; }

    crt_inv_handler_t prev_inv = p_set_inv ? p_set_inv(test_inv_handler) : NULL;

    char tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(path, sizeof path, "%s\\tt_h47_crt_%s_%lu.bin", tmp_dir, dll_name, (unsigned long)GetCurrentProcessId());

    const int N = 32768 + 137; /* spans >8 internal 4 KiB buffers */
    unsigned char *expected = (unsigned char *)malloc((size_t)N);
    unsigned char *got = (unsigned char *)malloc((size_t)N);
    CHECK(expected && got, "%s alloc", dll_name);

    void *fp = p_fopen(path, "w+b");
    CHECK(fp != NULL, "%s fopen w+b", dll_name);
    if (fp) {
        /* Write via fputc / putc / _fputc_nolock mix */
        for (int i = 0; i < N; i++) {
            unsigned char b = (unsigned char)((i * 73 + 19) & 0xFF);
            expected[i] = b;
            int rc = (i % 3 == 0) ? p_fputc(b, fp) : (i % 3 == 1) ? p_putc(b, fp) : p_fputc_nl(b, fp);
            if (rc != b) { CHECK(0, "%s write[%d]=%d exp=%d", dll_name, i, rc, b); break; }
        }
        CHECK(p_fflush(fp) == 0, "%s fflush", dll_name);

        /* Read back byte-by-byte via fgetc / getc / _fgetc_nolock mix */
        p_rewind(fp);
        for (int i = 0; i < N; i++) {
            int rc = (i % 3 == 0) ? p_fgetc(fp) : (i % 3 == 1) ? p_getc(fp) : p_fgetc_nl(fp);
            if (rc != expected[i]) { CHECK(0, "%s read[%d]=%d exp=%d", dll_name, i, rc, expected[i]); break; }
        }
        CHECK(p_fgetc(fp) == EOF, "%s fgetc EOF", dll_name);

        /* Bulk fread_s (left <= bufsize) */
        p_rewind(fp);
        memset(got, 0, (size_t)N);
        size_t rn = p_fread_s(got, (size_t)N, 1, (size_t)N, fp);
        CHECK(rn == (size_t)N && memcmp(got, expected, (size_t)N) == 0, "%s fread_s bulk rn=%zu", dll_name, rn);

        /* Buffered prefix + bulk _fread_nolock_s */
        p_rewind(fp);
        for (int i = 0; i < 7; i++) CHECK(p_fgetc(fp) == expected[i], "%s prefix[%d]", dll_name, i);
        memset(got, 0, (size_t)N);
        rn = p_fread_nl_s(got, (size_t)(N - 7), 1, (size_t)(N - 7), fp);
        CHECK(rn == (size_t)(N - 7) && memcmp(got, expected + 7, (size_t)(N - 7)) == 0, "%s _fread_nolock_s bulk rn=%zu", dll_name, rn);

        /* left > bufsize when file ends within bufsize (must succeed, NOT ERANGE) */
        p_rewind(fp);
        rn = p_fread_s(got, (size_t)N, 1, (size_t)(N - 100), fp);
        CHECK(rn == (size_t)(N - 100), "%s seek-to-tail", dll_name);
        unsigned char tail[200];
        memset(tail, 0xCC, sizeof tail);
        *p_errno() = 0;
        rn = p_fread_s(tail, sizeof tail, 1, 500, fp);
        CHECK(rn == 100 && memcmp(tail, expected + (N - 100), 100) == 0, "%s fread_s left>bufsize eof rn=%zu", dll_name, rn);

        /* left > bufsize when file has MORE than bufsize bytes -> ERANGE + zeroed buffer */
        p_rewind(fp);
        unsigned char small[64];
        memset(small, 0x5A, sizeof small);
        *p_errno() = 0;
        int inv_before = g_inv_hits;
        rn = p_fread_s(small, sizeof small, 1, 256, fp);
        int z_ok = 1;
        for (size_t i = 0; i < sizeof small; i++) if (small[i] != 0) z_ok = 0;
        CHECK(rn == 0 && z_ok && *p_errno() == ERANGE, "%s fread_s ERANGE rn=%zu z_ok=%d err=%d", dll_name, rn, z_ok, *p_errno());
        if (p_set_inv) CHECK(g_inv_hits > inv_before, "%s fread_s inv handler", dll_name);

        p_fclose(fp);
    }
    DeleteFileA(path);

    /* Small-file (<= 4 KiB) fread_s ERANGE + exact-fit + text-mode \r\n translation */
    {
        char spath[MAX_PATH], tpath[MAX_PATH];
        snprintf(spath, sizeof spath, "%s\\tt_h47_small_%s_%lu.bin", tmp_dir, dll_name, (unsigned long)GetCurrentProcessId());
        snprintf(tpath, sizeof tpath, "%s\\tt_h47_text_%s_%lu.txt", tmp_dir, dll_name, (unsigned long)GetCurrentProcessId());
        void *sfp = p_fopen(spath, "w+b");
        CHECK(sfp != NULL, "%s small fopen", dll_name);
        if (sfp) {
            unsigned char sdata[100];
            for (int i = 0; i < 100; i++) { sdata[i] = (unsigned char)(0x20 + (i % 90)); p_fputc(sdata[i], sfp); }
            p_fflush(sfp);

            /* 100B file, bufsize=64, count=256 -> MUST fail ERANGE + zero buffer (not return 64!) */
            p_rewind(sfp);
            unsigned char sbuf[64];
            memset(sbuf, 0x7E, sizeof sbuf);
            *p_errno() = 0;
            int inv_before = g_inv_hits;
            size_t srn = p_fread_s(sbuf, sizeof sbuf, 1, 256, sfp);
            int sz_ok = 1;
            for (size_t i = 0; i < sizeof sbuf; i++) if (sbuf[i] != 0) sz_ok = 0;
            CHECK(srn == 0 && sz_ok && *p_errno() == ERANGE, "%s small ERANGE rn=%zu z=%d err=%d", dll_name, srn, sz_ok, *p_errno());
            if (p_set_inv) CHECK(g_inv_hits > inv_before, "%s small inv handler", dll_name);

            /* 100B file, bufsize=128, count=256 -> succeeds returning 100 */
            p_rewind(sfp);
            unsigned char okbuf[128];
            memset(okbuf, 0, sizeof okbuf);
            srn = p_fread_s(okbuf, sizeof okbuf, 1, 256, sfp);
            CHECK(srn == 100 && memcmp(okbuf, sdata, 100) == 0, "%s small ok rn=%zu", dll_name, srn);
            p_fclose(sfp);
        }
        DeleteFileA(spath);

        /* Text-mode \r\n -> \n translation with fread_s (both small & ERANGE) */
        void *tfp = p_fopen(tpath, "w+b");
        CHECK(tfp != NULL, "%s text setup fopen", dll_name);
        if (tfp) {
            const char raw[] = "line1\r\nline2\r\nline3\r\nline4\r\nline5\r\n"; /* 35 raw -> 30 translated */
            for (size_t i = 0; i < sizeof(raw) - 1; i++) p_fputc((unsigned char)raw[i], tfp);
            p_fclose(tfp);
        }
        tfp = p_fopen(tpath, "rt");
        CHECK(tfp != NULL, "%s text rt fopen", dll_name);
        if (tfp) {
            const char exp_txt[] = "line1\nline2\nline3\nline4\nline5\n";
            char tbuf[64] = {0};
            size_t trn = p_fread_s(tbuf, sizeof tbuf, 1, 64, tfp);
            CHECK(trn == 30 && memcmp(tbuf, exp_txt, 30) == 0, "%s text fread_s rn=%zu", dll_name, trn);

            /* Text-mode ERANGE: 30 translated bytes, bufsize=16, count=64 -> ERANGE + zeroed */
            p_rewind(tfp);
            char tsmall[16];
            memset(tsmall, 0x33, sizeof tsmall);
            *p_errno() = 0;
            trn = p_fread_s(tsmall, sizeof tsmall, 1, 64, tfp);
            int tz_ok = 1;
            for (size_t i = 0; i < sizeof tsmall; i++) if (tsmall[i] != 0) tz_ok = 0;
            CHECK(trn == 0 && tz_ok && *p_errno() == ERANGE, "%s text ERANGE rn=%zu z=%d err=%d", dll_name, trn, tz_ok, *p_errno());
            p_fclose(tfp);
        }
        DeleteFileA(tpath);
    }
    free(expected);
    free(got);
    if (p_set_inv) p_set_inv(prev_inv);
    FreeLibrary(m);
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    test_ws2_tcp();
    test_ws2_udp_v4();
    test_ws2_udp_v6();
    WSACleanup();

    test_registry_query_a();
    test_reg_load_app_key_imp();

    test_crt_dll("msvcrt.dll");
    test_crt_dll("ucrtbase.dll");

    if (g_fail) {
        fprintf(stderr, "TEST_H47_P1_PRF_WS2_REG_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_PRF_WS2_REG_1440 OK\n");
    return 0;
}
