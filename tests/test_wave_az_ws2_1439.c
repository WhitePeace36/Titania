/* Wave AZ (1439) ws2_32 Win11 26100 conformance regression test:
 * 1. WSASocketA(0, 0, IPPROTO_RAW) resolves type to SOCK_RAW (never WSAEPROTONOSUPPORT).
 * 2. SOCK_RAW SO_PROTOCOL_INFOW parity (iProtocol=0, iProtocolMaxOffset=255, PFL_MATCHES_PROTOCOL_ZERO|PFL_HIDDEN).
 * 3. SOCK_RAW IPPROTO_IP / IPPROTO_IPV6 getsockopt/setsockopt parity (incl. IPV6_V6ONLY unbound vs bound, IP_RECVERR UDP-only).
 * 4. SOCK_RAW IPPROTO_ICMP / IPPROTO_ICMPV6 loopback echo filters outgoing Echo Requests (delivers only Echo Replies).
 * 5. WSAConnectByNameA/W loopback connection, oversized-length guard-page safety, and bad-pointer WSAEFAULT validation.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

#ifndef PFL_HIDDEN
#define PFL_HIDDEN 0x00000004
#endif
#ifndef PFL_MATCHES_PROTOCOL_ZERO
#define PFL_MATCHES_PROTOCOL_ZERO 0x00000008
#endif

static uint16_t icmp_chksum(const uint8_t *buf, size_t len)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) sum += (uint16_t)(buf[i] | (buf[i + 1] << 8));
    if (len & 1) sum += buf[len - 1];
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static void test_raw_socket_parity(void)
{
    /* WSASocketA(0, 0, IPPROTO_RAW) must infer SOCK_RAW (either succeeds or WSAEACCES without CAP_NET_RAW, never WSAEPROTONOSUPPORT). */
    WSASetLastError(0);
    SOCKET r0 = WSASocketA(0, 0, IPPROTO_RAW, NULL, 0, 0);
    if (r0 == INVALID_SOCKET) {
        int e = WSAGetLastError();
        CHECK(e == WSAEACCES, "WSASocketA(0,0,IPPROTO_RAW) err=%d expected WSAEACCES", e);
        printf("raw socket subtests skipped (no CAP_NET_RAW, err=%d)\n", e);
        return;
    }
    int stype = 0, slen = sizeof(stype);
    CHECK(!getsockopt(r0, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) && stype == SOCK_RAW,
          "WSASocketA(0,0,IPPROTO_RAW) SO_TYPE=%d", stype);
    closesocket(r0);

    /* SO_PROTOCOL_INFOW on IPv4 & IPv6 SOCK_RAW */
    SOCKET s4 = WSASocketA(AF_INET, SOCK_RAW, IPPROTO_ICMP, NULL, 0, 0);
    CHECK(s4 != INVALID_SOCKET, "IPv4 SOCK_RAW ICMP err=%d", WSAGetLastError());
    if (s4 != INVALID_SOCKET) {
        WSAPROTOCOL_INFOW pi;
        int pilen = sizeof(pi);
        memset(&pi, 0xcc, sizeof(pi));
        CHECK(!getsockopt(s4, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &pilen),
              "SO_PROTOCOL_INFOW v4 raw err=%d", WSAGetLastError());
        CHECK(pi.iAddressFamily == AF_INET, "v4 iAddressFamily=%d", pi.iAddressFamily);
        CHECK(pi.iSocketType == SOCK_RAW, "v4 iSocketType=%d", pi.iSocketType);
        CHECK(pi.iProtocol == 0, "v4 iProtocol=%d expected 0", pi.iProtocol);
        CHECK(pi.iProtocolMaxOffset == 255, "v4 iProtocolMaxOffset=%d expected 255", pi.iProtocolMaxOffset);
        CHECK(pi.dwProviderFlags == (PFL_MATCHES_PROTOCOL_ZERO | PFL_HIDDEN),
              "v4 dwProviderFlags=%#lx", (unsigned long)pi.dwProviderFlags);
        CHECK(pi.dwServiceFlags1 == (XP1_IFS_HANDLES | XP1_SUPPORT_BROADCAST | XP1_SUPPORT_MULTIPOINT |
                                     XP1_MESSAGE_ORIENTED | XP1_CONNECTIONLESS),
              "v4 dwServiceFlags1=%#lx", (unsigned long)pi.dwServiceFlags1);
        CHECK(pi.iMinSockAddr == 16 && pi.iMaxSockAddr == 16, "v4 sockaddrs=%d/%d", pi.iMinSockAddr, pi.iMaxSockAddr);
        closesocket(s4);
    }

    SOCKET s6 = WSASocketA(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6, NULL, 0, 0);
    CHECK(s6 != INVALID_SOCKET, "IPv6 SOCK_RAW ICMPV6 err=%d", WSAGetLastError());
    if (s6 != INVALID_SOCKET) {
        WSAPROTOCOL_INFOW pi;
        int pilen = sizeof(pi);
        memset(&pi, 0xcc, sizeof(pi));
        CHECK(!getsockopt(s6, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &pilen),
              "SO_PROTOCOL_INFOW v6 raw err=%d", WSAGetLastError());
        CHECK(pi.iAddressFamily == AF_INET6 && pi.iSocketType == SOCK_RAW, "v6 af/type=%d/%d", pi.iAddressFamily, pi.iSocketType);
        CHECK(pi.iProtocol == 0 && pi.iProtocolMaxOffset == 255, "v6 proto=%d/%d", pi.iProtocol, pi.iProtocolMaxOffset);
        CHECK(pi.dwProviderFlags == (PFL_MATCHES_PROTOCOL_ZERO | PFL_HIDDEN),
              "v6 dwProviderFlags=%#lx", (unsigned long)pi.dwProviderFlags);
        CHECK(pi.iMinSockAddr == 28 && pi.iMaxSockAddr == 28, "v6 sockaddrs=%d/%d", pi.iMinSockAddr, pi.iMaxSockAddr);
        closesocket(s6);
    }

    /* IPv4 SOCK_RAW getsockopt/setsockopt parity */
    static const int v4_raw_opts[] = { 9, 10, 11, 19, 21, 22, 24, 25, 38, 40, 47, 50, 51, 60, 70 };
    SOCKET raw4 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    CHECK(raw4 != INVALID_SOCKET, "socket(AF_INET,SOCK_RAW,IPPROTO_RAW) err=%d", WSAGetLastError());
    if (raw4 != INVALID_SOCKET) {
        for (size_t i = 0; i < sizeof(v4_raw_opts) / sizeof(*v4_raw_opts); i++) {
            char val[64];
            int len = sizeof(val);
            memset(val, 0, sizeof(val));
            WSASetLastError(0xdead);
            int rc = getsockopt(raw4, IPPROTO_IP, v4_raw_opts[i], val, &len);
            CHECK(rc == 0 && WSAGetLastError() == 0, "v4 raw getsockopt(%d) rc=%d err=%d", v4_raw_opts[i], rc, WSAGetLastError());
            if (rc == 0) {
                WSASetLastError(0xdead);
                rc = setsockopt(raw4, IPPROTO_IP, v4_raw_opts[i], val, len);
                CHECK(rc == 0 && WSAGetLastError() == 0, "v4 raw setsockopt(%d) rc=%d err=%d", v4_raw_opts[i], rc, WSAGetLastError());
            }
        }
        /* IP_RECVERR (75) stays UDP-only -> WSAEINVAL on SOCK_RAW */
        DWORD v = 0; int len = sizeof(v);
        CHECK(getsockopt(raw4, IPPROTO_IP, 75, (char *)&v, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "v4 raw IP_RECVERR err=%d", WSAGetLastError());
        closesocket(raw4);
    }

    /* IPv6 SOCK_RAW getsockopt/setsockopt parity including IPV6_V6ONLY unbound vs bound */
    static const int v6_raw_opts[] = { 9, 10, 11, 19, 21, 24, 25, 27, 38, 40, 47, 50, 51, 60, 70 };
    SOCKET raw6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    CHECK(raw6 != INVALID_SOCKET, "socket(AF_INET6,SOCK_RAW,IPPROTO_RAW) err=%d", WSAGetLastError());
    if (raw6 != INVALID_SOCKET) {
        for (size_t i = 0; i < sizeof(v6_raw_opts) / sizeof(*v6_raw_opts); i++) {
            char val[64];
            int len = sizeof(val);
            memset(val, 0, sizeof(val));
            WSASetLastError(0xdead);
            int rc = getsockopt(raw6, IPPROTO_IPV6, v6_raw_opts[i], val, &len);
            CHECK(rc == 0 && WSAGetLastError() == 0, "v6 raw getsockopt(%d) rc=%d err=%d", v6_raw_opts[i], rc, WSAGetLastError());
            if (rc == 0) {
                WSASetLastError(0xdead);
                rc = setsockopt(raw6, IPPROTO_IPV6, v6_raw_opts[i], val, len);
                CHECK(rc == 0 && WSAGetLastError() == 0, "v6 raw setsockopt(%d) rc=%d err=%d", v6_raw_opts[i], rc, WSAGetLastError());
            }
        }
        /* Default AF_INET6 SOCK_RAW has emulated IPV6_V6ONLY==1 -> IPPROTO_IP/IP_TTL get==128 and set==WSAEINVAL */
        DWORD ttl = 0; int tlen = sizeof(ttl);
        CHECK(!getsockopt(raw6, IPPROTO_IP, IP_TTL, (char *)&ttl, &tlen) && ttl == 128,
              "v6 raw default IP_TTL get=%lu err=%d", (unsigned long)ttl, WSAGetLastError());
        ttl = 64;
        CHECK(setsockopt(raw6, IPPROTO_IP, IP_TTL, (char *)&ttl, sizeof(ttl)) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "v6 raw default IP_TTL set err=%d", WSAGetLastError());
        /* IPV6_V6ONLY toggles while unbound, fails with WSAEINVAL once bound */
        BYTE b = 0; int bl = sizeof(b);
        CHECK(!setsockopt(raw6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&b, 1), "v6 raw V6ONLY=0 err=%d", WSAGetLastError());
        b = 0xff; bl = sizeof(b);
        CHECK(!getsockopt(raw6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&b, &bl) && bl == 1 && b == 0, "v6 raw V6ONLY get0=%u len=%d", b, bl);
        b = 1;
        CHECK(!setsockopt(raw6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&b, 1), "v6 raw V6ONLY=1 err=%d", WSAGetLastError());
        b = 0; bl = sizeof(b);
        CHECK(!getsockopt(raw6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&b, &bl) && bl == 1 && b == 1, "v6 raw V6ONLY get1=%u len=%d", b, bl);
        struct sockaddr_in6 ba;
        memset(&ba, 0, sizeof(ba));
        ba.sin6_family = AF_INET6;
        if (bind(raw6, (struct sockaddr *)&ba, sizeof(ba)) == 0) {
            b = 0;
            CHECK(setsockopt(raw6, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&b, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
                  "v6 raw bound V6ONLY err=%d", WSAGetLastError());
        }
        /* IPV6_RECVERR (75) stays UDP-only -> WSAEINVAL on SOCK_RAW */
        DWORD v = 0; int len = sizeof(v);
        CHECK(getsockopt(raw6, IPPROTO_IPV6, 75, (char *)&v, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "v6 raw IPV6_RECVERR err=%d", WSAGetLastError());
        closesocket(raw6);
    }

    /* AF_INET6 SOCK_RAW after connect() without bind(): setsockopt(IPV6_V6ONLY) must return WSAEINVAL */
    SOCKET raw6c = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    CHECK(raw6c != INVALID_SOCKET, "raw6c socket err=%d", WSAGetLastError());
    if (raw6c != INVALID_SOCKET) {
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr.s6_addr[15] = 1;
        CHECK(!connect(raw6c, (struct sockaddr *)&dst6, sizeof(dst6)), "raw6c connect err=%d", WSAGetLastError());
        BYTE b = 0;
        CHECK(setsockopt(raw6c, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&b, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "raw6c connected V6ONLY err=%d", WSAGetLastError());
        closesocket(raw6c);
    }

    /* TCP still rejects DGRAM/RAW-only options with WSAEINVAL */
    SOCKET tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(tcp != INVALID_SOCKET, "tcp socket");
    if (tcp != INVALID_SOCKET) {
        DWORD v = 0; int len = sizeof(v);
        CHECK(getsockopt(tcp, IPPROTO_IP, 19, (char *)&v, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "tcp IP_PKTINFO err=%d", WSAGetLastError());
        closesocket(tcp);
    }

    /* ICMPv4 loopback echo: short recv drops reply #1 (not an echoed request), next recv gets reply #2 */
    SOCKET icmp4 = WSASocketA(AF_INET, SOCK_RAW, IPPROTO_ICMP, NULL, 0, 0);
    CHECK(icmp4 != INVALID_SOCKET, "icmp4 socket err=%d", WSAGetLastError());
    if (icmp4 != INVALID_SOCKET) {
        DWORD tmo = 2000;
        setsockopt(icmp4, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
        uint8_t pkt[12];
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 8; /* ICMP_ECHO */
        uint16_t id = 0xbeaf, seq1 = 1, seq2 = 2;
        uint32_t payload = 0xdeadbeefu;
        memcpy(pkt + 4, &id, 2);
        memcpy(pkt + 6, &seq1, 2);
        memcpy(pkt + 8, &payload, 4);
        uint16_t cs = icmp_chksum(pkt, sizeof(pkt));
        memcpy(pkt + 2, &cs, 2);

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        CHECK(sendto(icmp4, (char *)pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst)) == (int)sizeof(pkt),
              "icmp4 send1 err=%d", WSAGetLastError());
        uint8_t rbuf[256];
        int r = recv(icmp4, (char *)rbuf, 20 + (int)sizeof(pkt) - 1, 0);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE, "icmp4 short recv r=%d err=%d", r, WSAGetLastError());

        memcpy(pkt + 6, &seq2, 2);
        pkt[2] = pkt[3] = 0;
        cs = icmp_chksum(pkt, sizeof(pkt));
        memcpy(pkt + 2, &cs, 2);
        CHECK(sendto(icmp4, (char *)pkt, sizeof(pkt), 0, (struct sockaddr *)&dst, sizeof(dst)) == (int)sizeof(pkt),
              "icmp4 send2 err=%d", WSAGetLastError());

        memset(rbuf, 0xcc, sizeof(rbuf));
        r = recv(icmp4, (char *)rbuf, sizeof(rbuf), 0);
        CHECK(r == 20 + (int)sizeof(pkt), "icmp4 recv2 r=%d err=%d", r, WSAGetLastError());
        if (r == 20 + (int)sizeof(pkt)) {
            uint16_t rid = 0, rseq = 0; uint32_t rpay = 0;
            memcpy(&rid, rbuf + 24, 2);
            memcpy(&rseq, rbuf + 26, 2);
            memcpy(&rpay, rbuf + 28, 4);
            CHECK(rbuf[20] == 0 && rbuf[21] == 0, "icmp4 reply type=%u code=%u", rbuf[20], rbuf[21]);
            CHECK(rid == 0xbeaf && rseq == 2 && rpay == 0xdeadbeefu, "icmp4 reply id=%#x seq=%#x pay=%#x", rid, rseq, rpay);
        }
        closesocket(icmp4);
    }

    /* ICMPv6 loopback echo: receives Echo Reply (0x81), never self-sent Echo Request (0x80) */
    SOCKET icmp6 = WSASocketA(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6, NULL, 0, 0);
    CHECK(icmp6 != INVALID_SOCKET, "icmp6 socket err=%d", WSAGetLastError());
    if (icmp6 != INVALID_SOCKET) {
        DWORD tmo = 2000;
        setsockopt(icmp6, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
        uint8_t pkt[12];
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0x80; /* ICMP6_ECHO_REQUEST */
        uint16_t id = 0xbeaf, seq = 2;
        uint32_t payload = 0xdeadbeefu;
        memcpy(pkt + 4, &id, 2);
        memcpy(pkt + 6, &seq, 2);
        memcpy(pkt + 8, &payload, 4);

        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr.s6_addr[15] = 1;

        CHECK(sendto(icmp6, (char *)pkt, sizeof(pkt), 0, (struct sockaddr *)&dst6, sizeof(dst6)) == (int)sizeof(pkt),
              "icmp6 send err=%d", WSAGetLastError());
        uint8_t rbuf[256];
        memset(rbuf, 0xcc, sizeof(rbuf));
        int r = recv(icmp6, (char *)rbuf, sizeof(rbuf), 0);
        CHECK(r == (int)sizeof(pkt), "icmp6 recv r=%d err=%d", r, WSAGetLastError());
        if (r == (int)sizeof(pkt)) {
            uint16_t rid = 0, rseq = 0; uint32_t rpay = 0;
            memcpy(&rid, rbuf + 4, 2);
            memcpy(&rseq, rbuf + 6, 2);
            memcpy(&rpay, rbuf + 8, 4);
            CHECK(rbuf[0] == 0x81 && rbuf[1] == 0, "icmp6 reply type=%#x code=%u", rbuf[0], rbuf[1]);
            CHECK(rid == 0xbeaf && rseq == 2 && rpay == 0xdeadbeefu, "icmp6 reply id=%#x seq=%#x pay=%#x", rid, rseq, rpay);
        }
        closesocket(icmp6);
    }
}

static void test_connect_by_name_loopback_and_bounds(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    struct sockaddr_in la;
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(ls, (struct sockaddr *)&la, sizeof(la)), "bind err=%d", WSAGetLastError());
    CHECK(!listen(ls, 8), "listen err=%d", WSAGetLastError());
    int lalen = sizeof(la);
    CHECK(!getsockname(ls, (struct sockaddr *)&la, &lalen), "getsockname");
    char port_a[16];
    WCHAR port_w[16];
    snprintf(port_a, sizeof(port_a), "%u", (unsigned)ntohs(la.sin_port));
    for (int i = 0; i < 16; i++) port_w[i] = (WCHAR)port_a[i];

    /* 1. Normal loopback WSAConnectByNameA + SO_UPDATE_CONNECT_CONTEXT + local port==0 */
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in lout, rout, sname, pname;
    DWORD llen = sizeof(lout), rlen = sizeof(rout);
    memset(&lout, 0xcc, sizeof(lout));
    memset(&rout, 0xcc, sizeof(rout));
    BOOL ok = WSAConnectByNameA(c, "127.0.0.1", port_a, &llen, (struct sockaddr *)&lout, &rlen, (struct sockaddr *)&rout, NULL, NULL);
    CHECK(ok, "WSAConnectByNameA loopback err=%d", WSAGetLastError());
    DWORD ctx = TRUE;
    CHECK(!setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, (char *)&ctx, sizeof(ctx)), "SO_UPDATE_CONNECT_CONTEXT err=%d", WSAGetLastError());
    int sl = sizeof(sname), pl = sizeof(pname);
    CHECK(!getsockname(c, (struct sockaddr *)&sname, &sl) && !getpeername(c, (struct sockaddr *)&pname, &pl), "names err=%d", WSAGetLastError());
    CHECK(llen == sizeof(lout) && rlen == sizeof(rout), "lens=%lu/%lu", (unsigned long)llen, (unsigned long)rlen);
    CHECK(lout.sin_port == 0 && lout.sin_addr.s_addr == sname.sin_addr.s_addr, "lout port=%u", lout.sin_port);
    CHECK(memcmp(&rout, &pname, sizeof(rout)) == 0, "rout mismatch");
    SOCKET acc = accept(ls, NULL, NULL);
    if (acc != INVALID_SOCKET) closesocket(acc);
    closesocket(c);

    /* 2. High-bit DWORD lengths (0x80000000u) at unaligned offsets succeed and populate addresses + lengths */
    {
        uint8_t raw_lens[16];
        DWORD big = 0x80000000u;
        memcpy(raw_lens + 1, &big, sizeof(big));
        memcpy(raw_lens + 7, &big, sizeof(big));
        memset(&lout, 0xcc, sizeof(lout));
        memset(&rout, 0xcc, sizeof(rout));
        c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ok = WSAConnectByNameA(c, "127.0.0.1", port_a, (DWORD *)(raw_lens + 1), (struct sockaddr *)&lout,
                               (DWORD *)(raw_lens + 7), (struct sockaddr *)&rout, NULL, NULL);
        DWORD out_l = 0, out_r = 0;
        memcpy(&out_l, raw_lens + 1, sizeof(out_l));
        memcpy(&out_r, raw_lens + 7, sizeof(out_r));
        CHECK(ok, "WSAConnectByNameA high-bit unaligned err=%d", WSAGetLastError());
        CHECK(out_l == sizeof(lout) && out_r == sizeof(rout), "high-bit unaligned A lens=%#lx/%#lx",
              (unsigned long)out_l, (unsigned long)out_r);
        CHECK(lout.sin_family == AF_INET && lout.sin_port == 0 && lout.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "high-bit unaligned A lout fam=%u port=%u", lout.sin_family, lout.sin_port);
        CHECK(rout.sin_family == AF_INET && rout.sin_port == la.sin_port && rout.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "high-bit unaligned A rout fam=%u port=%u", rout.sin_family, rout.sin_port);
        acc = accept(ls, NULL, NULL);
        if (acc != INVALID_SOCKET) closesocket(acc);
        closesocket(c);

        memcpy(raw_lens + 1, &big, sizeof(big));
        memcpy(raw_lens + 7, &big, sizeof(big));
        memset(&lout, 0xcc, sizeof(lout));
        memset(&rout, 0xcc, sizeof(rout));
        c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ok = WSAConnectByNameW(c, L"127.0.0.1", port_w, (DWORD *)(raw_lens + 1), (struct sockaddr *)&lout,
                               (DWORD *)(raw_lens + 7), (struct sockaddr *)&rout, NULL, NULL);
        memcpy(&out_l, raw_lens + 1, sizeof(out_l));
        memcpy(&out_r, raw_lens + 7, sizeof(out_r));
        CHECK(ok, "WSAConnectByNameW high-bit unaligned err=%d", WSAGetLastError());
        CHECK(out_l == sizeof(lout) && out_r == sizeof(rout), "high-bit unaligned W lens=%#lx/%#lx",
              (unsigned long)out_l, (unsigned long)out_r);
        CHECK(lout.sin_family == AF_INET && lout.sin_port == 0 && lout.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "high-bit unaligned W lout fam=%u port=%u", lout.sin_family, lout.sin_port);
        CHECK(rout.sin_family == AF_INET && rout.sin_port == la.sin_port && rout.sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "high-bit unaligned W rout fam=%u port=%u", rout.sin_family, rout.sin_port);
        acc = accept(ls, NULL, NULL);
        if (acc != INVALID_SOCKET) closesocket(acc);
        closesocket(c);
    }

    /* 3. Oversized length (50) with exact 16-byte buffer right before PAGE_NOACCESS guard page */
    char *mem = (char *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect");
        struct sockaddr_in *lguard = (struct sockaddr_in *)(mem + 0x1000 - sizeof(struct sockaddr_in));
        struct sockaddr_in *rguard = (struct sockaddr_in *)(mem + 0x1000 - 2 * sizeof(struct sockaddr_in));
        llen = 50; rlen = 50;
        c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ok = WSAConnectByNameW(c, L"127.0.0.1", port_w, &llen, (struct sockaddr *)lguard, &rlen, (struct sockaddr *)rguard, NULL, NULL);
        CHECK(ok && llen == sizeof(struct sockaddr_in) && rlen == sizeof(struct sockaddr_in),
              "WSAConnectByNameW guard ok=%d err=%d lens=%lu/%lu", ok, WSAGetLastError(), (unsigned long)llen, (unsigned long)rlen);
        acc = accept(ls, NULL, NULL);
        if (acc != INVALID_SOCKET) closesocket(acc);
        closesocket(c);

        /* 3. Bad/unmapped pointers return WSAEFAULT cleanly without crashing */
        void *bad = mem + 0x1000;
        c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(!WSAConnectByNameA(c, (LPSTR)bad, port_a, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad nodeA err=%d", WSAGetLastError());
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", (LPSTR)bad, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad svcA err=%d", WSAGetLastError());
        CHECK(!WSAConnectByNameW(c, (LPWSTR)bad, port_w, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad nodeW err=%d", WSAGetLastError());
        CHECK(!WSAConnectByNameW(c, L"127.0.0.1", (LPWSTR)bad, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad svcW err=%d", WSAGetLastError());
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", port_a, NULL, NULL, NULL, NULL, (struct timeval *)bad, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad tv err=%d", WSAGetLastError());
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", port_a, (DWORD *)bad, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad llen err=%d", WSAGetLastError());
        llen = sizeof(struct sockaddr_in);
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", port_a, &llen, (struct sockaddr *)bad, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad laddr err=%d", WSAGetLastError());
        rlen = sizeof(struct sockaddr_in);
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", port_a, NULL, NULL, &rlen, (struct sockaddr *)bad, NULL, NULL) && WSAGetLastError() == WSAEFAULT,
              "bad raddr err=%d", WSAGetLastError());
        /* Short length returns WSAEFAULT leaving len untouched */
        llen = 3; rlen = 3;
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", port_a, &llen, (struct sockaddr *)&lout, &rlen, (struct sockaddr *)&rout, NULL, NULL) &&
              WSAGetLastError() == WSAEFAULT && llen == 3 && rlen == 3,
              "short len err=%d %lu/%lu", WSAGetLastError(), (unsigned long)llen, (unsigned long)rlen);
        /* Closed socket with NULL service still returns WSAEINVAL */
        closesocket(c);
        CHECK(!WSAConnectByNameA(c, "127.0.0.1", NULL, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEINVAL,
              "closed NULL svc err=%d", WSAGetLastError());
        CHECK(!WSAConnectByNameW(c, L"127.0.0.1", NULL, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEINVAL,
              "closed NULL svcW err=%d", WSAGetLastError());
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    closesocket(ls);
}

int main(void)
{
    WSADATA wd;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wd), "WSAStartup");
    test_raw_socket_parity();
    test_connect_by_name_loopback_and_bounds();
    WSACleanup();
    if (fails) {
        fprintf(stderr, "TEST_WAVE_AZ_WS2_1439 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_AZ_WS2_1439 OK\n");
    return 0;
}
