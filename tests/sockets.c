/* Winsock: TCP over IPv4/IPv6 loopback, select, non-blocking connect, UDP, WSAPoll, getaddrinfo. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf(" (WSA %d)\n", WSAGetLastError()); } } while (0)
static SOCKET listener; static int family;
static DWORD WINAPI server(void *p) {
    SOCKET c = accept(listener, NULL, NULL);
    char buf[16] = { 0 }; int n = recv(c, buf, sizeof buf - 1, 0);
    if (n == 4 && !strcmp(buf, "ping")) send(c, "pong", 4, 0);
    closesocket(c);
    return 0;
}
static void tcp_roundtrip(int af, const char *addr) {
    family = af;
    listener = socket(af, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET && af == AF_INET6 && WSAGetLastError() == WSAEAFNOSUPPORT) {
        printf("tcp IPv6 skipped: host has no IPv6 (got the correct WSAEAFNOSUPPORT)\n");
        return;
    }
    CHECK(listener != INVALID_SOCKET, "socket af=%d", af);
    struct sockaddr_storage ss = { 0 }; int len;
    if (af == AF_INET) { struct sockaddr_in *s = (void *)&ss; s->sin_family = AF_INET; inet_pton(AF_INET, addr, &s->sin_addr); len = sizeof *s; }
    else { struct sockaddr_in6 *s = (void *)&ss; s->sin6_family = AF_INET6; inet_pton(AF_INET6, addr, &s->sin6_addr); len = sizeof *s; }
    BOOL on = TRUE; setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on);
    CHECK(bind(listener, (struct sockaddr *)&ss, len) == 0, "bind %s", addr);
    CHECK(listen(listener, SOMAXCONN) == 0, "listen");
    int sl = sizeof ss; getsockname(listener, (struct sockaddr *)&ss, &sl);
    CHECK(ss.ss_family == af, "getsockname family %d", ss.ss_family);
    HANDLE th = CreateThread(NULL, 0, server, NULL, 0, NULL);
    SOCKET c = socket(af, SOCK_STREAM, 0);
    u_long nb = 1; ioctlsocket(c, FIONBIO, &nb);
    int r = connect(c, (struct sockaddr *)&ss, sl);
    CHECK(r == 0 || WSAGetLastError() == WSAEWOULDBLOCK, "non-blocking connect r=%d", r);
    fd_set w; FD_ZERO(&w); FD_SET(c, &w); struct timeval tv = { 2, 0 };
    CHECK(select(0, NULL, &w, NULL, &tv) == 1 && FD_ISSET(c, &w), "select writable");
    int err = -1, el = sizeof err; getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
    CHECK(err == 0, "SO_ERROR %d", err);
    nb = 0; ioctlsocket(c, FIONBIO, &nb);
    BOOL nodelay = TRUE; CHECK(setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (char *)&nodelay, sizeof nodelay) == 0, "TCP_NODELAY");
    DWORD to = 2000; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    DWORD to2 = 0; int tl = sizeof to2; getsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to2, &tl);
    CHECK(to2 == 2000, "SO_RCVTIMEO roundtrip %lu", to2);
    send(c, "ping", 4, 0);
    char buf[16] = { 0 }; int n = recv(c, buf, sizeof buf - 1, 0);
    CHECK(n == 4 && !strcmp(buf, "pong"), "tcp echo af=%d got %d '%s'", af, n, buf);
    WaitForSingleObject(th, 2000);
    closesocket(c); closesocket(listener);
    printf("tcp %s ok\n", af == AF_INET ? "IPv4" : "IPv6");
}
static int cond_calls, cond_verdict; static u_short cond_port, cond_callee_port; static DWORD_PTR cond_data;
static int CALLBACK accept_cond(LPWSABUF caller, LPWSABUF caller_data, LPQOS sqos, LPQOS gqos, LPWSABUF callee, LPWSABUF callee_data, GROUP *g, DWORD_PTR data)
{
    (void)caller_data; (void)sqos; (void)gqos; (void)callee_data; (void)g;
    cond_calls++; cond_data = data ? data : cond_data;
    if (caller && caller->len >= sizeof(struct sockaddr_in)) cond_port = ((struct sockaddr_in *)caller->buf)->sin_port;
    if (callee && callee->len >= sizeof(struct sockaddr_in)) cond_callee_port = ((struct sockaddr_in *)callee->buf)->sin_port;
    return cond_verdict;
}
int main(void) {
    WSADATA wd; CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0 && wd.wVersion == 0x0202, "WSAStartup");
    tcp_roundtrip(AF_INET, "127.0.0.1");
    tcp_roundtrip(AF_INET6, "::1");
    /* UDP + WSAPoll */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { AF_INET }; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(u1, (struct sockaddr *)&a, sizeof a); int al = sizeof a; getsockname(u1, (struct sockaddr *)&a, &al);
    sendto(u2, "dgram", 5, 0, (struct sockaddr *)&a, sizeof a);
    WSAPOLLFD pfd = { u1, POLLRDNORM, 0 };
    CHECK(WSAPoll(&pfd, 1, 2000) == 1 && (pfd.revents & POLLRDNORM), "WSAPoll readable revents=%x", pfd.revents);
    char b[16] = { 0 }; struct sockaddr_in from; int fl = sizeof from;
    CHECK(recvfrom(u1, b, sizeof b, 0, (struct sockaddr *)&from, &fl) == 5 && !strcmp(b, "dgram") && from.sin_family == AF_INET, "udp recvfrom");
    closesocket(u1); closesocket(u2);
    /* H6 regression: WSAPoll stack path (<=32 sockets) and heap fallback (>32 sockets) */
    {
        SOCKET us[40]; WSAPOLLFD pfds[40]; struct sockaddr_in ua = { AF_INET }; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int ual = sizeof ua;
        for (int i = 0; i < 40; i++) {
            us[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            pfds[i].fd = us[i]; pfds[i].events = POLLRDNORM; pfds[i].revents = 0;
        }
        bind(us[39], (struct sockaddr *)&ua, sizeof ua); getsockname(us[39], (struct sockaddr *)&ua, &ual);
        CHECK(WSAPoll(pfds, 16, 1) == 0, "WSAPoll stack-path timeout");
        CHECK(WSAPoll(pfds, 40, 1) == 0, "WSAPoll heap-path timeout");
        sendto(us[0], "hi", 2, 0, (struct sockaddr *)&ua, sizeof ua);
        CHECK(WSAPoll(pfds, 40, 1000) == 1 && (pfds[39].revents & POLLRDNORM), "WSAPoll 40-socket readable");
        char db[4]; recv(us[39], db, sizeof db, 0);
        for (int i = 0; i < 40; i++) closesocket(us[i]);
    }
    /* resolver */
    struct addrinfo hints = { 0 }, *res = NULL; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_NUMERICSERV;
    CHECK(getaddrinfo("localhost", "8080", &hints, &res) == 0 && res, "getaddrinfo localhost");
    int n4 = 0, n6 = 0;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET && ((struct sockaddr_in *)p->ai_addr)->sin_port == htons(8080)) n4++;
        if (p->ai_family == AF_INET6 && ((struct sockaddr *)p->ai_addr)->sa_family == AF_INET6) n6++;
    }
    CHECK(n4 >= 1, "getaddrinfo IPv4 result with port");
    freeaddrinfo(res);
    CHECK(getaddrinfo("no-such-host.invalid", NULL, &hints, &res) == WSAHOST_NOT_FOUND, "unknown host error");
    /* topic 580 (Wine's ws2_32 conformance tests): Windows hands back the hints' socket type and protocol as given
     * (0 without hints), one entry per address, and does not check them against each other */
    {
        struct addrinfo h2 = { 0 }, *r2 = NULL;
        WSASetLastError(0xdead);
        CHECK(getaddrinfo("127.0.0.1", NULL, NULL, &r2) == 0 && r2 && !r2->ai_next && r2->ai_socktype == 0 && r2->ai_protocol == 0, "getaddrinfo without hints: one entry, type and protocol 0");
        CHECK(WSAGetLastError() == 0, "getaddrinfo success clears the last error");
        if (r2) freeaddrinfo(r2);
        h2.ai_family = AF_INET; h2.ai_socktype = SOCK_STREAM; h2.ai_protocol = IPPROTO_UDP; r2 = NULL;
        CHECK(getaddrinfo("localhost", NULL, &h2, &r2) == 0 && r2 && r2->ai_socktype == SOCK_STREAM && r2->ai_protocol == IPPROTO_UDP, "getaddrinfo keeps a mismatched type/protocol pair");
        if (r2) freeaddrinfo(r2);
        h2.ai_socktype = 0; h2.ai_protocol = IPPROTO_UDP; r2 = NULL;
        CHECK(getaddrinfo("127.0.0.1", "53", &h2, &r2) == 0 && r2 && !r2->ai_next && r2->ai_socktype == 0 && r2->ai_protocol == IPPROTO_UDP
              && ((struct sockaddr_in *)r2->ai_addr)->sin_port == htons(53), "getaddrinfo(protocol only)");
        if (r2) freeaddrinfo(r2);
        h2.ai_socktype = 999; h2.ai_protocol = 0; r2 = (void *)1;
        CHECK(getaddrinfo("localhost", NULL, &h2, &r2) == WSAESOCKTNOSUPPORT && WSAGetLastError() == WSAESOCKTNOSUPPORT && r2 == NULL, "getaddrinfo(unknown socket type)");
        /* an IPv6 literal in brackets, also with a port (failed with WSAHOST_NOT_FOUND) */
        struct addrinfo *b1 = NULL, *b2 = NULL; struct in6_addr want; inet_pton(AF_INET6, "beef::cafe", &want);
        CHECK(getaddrinfo("[beef::cafe]", NULL, NULL, &b1) == 0 && b1 && b1->ai_family == AF_INET6 && !memcmp(&((struct sockaddr_in6 *)b1->ai_addr)->sin6_addr, &want, 16), "getaddrinfo([v6])");
        CHECK(getaddrinfo("[beef::cafe]:10239", NULL, NULL, &b2) == 0 && b2 && !memcmp(&((struct sockaddr_in6 *)b2->ai_addr)->sin6_addr, &want, 16), "getaddrinfo([v6]:port)");
        if (b1) freeaddrinfo(b1);
        if (b2) freeaddrinfo(b2);
        h2.ai_socktype = 0; h2.ai_family = 0; h2.ai_flags = AI_NUMERICHOST; b1 = NULL;
        CHECK(getaddrinfo("[beef::cafe", NULL, &h2, &b1) == WSAHOST_NOT_FOUND && getaddrinfo("beef::cafe]", NULL, &h2, &b1) == WSAHOST_NOT_FOUND, "getaddrinfo(unmatched bracket)");
        h2.ai_family = AF_INET;
        CHECK(getaddrinfo("[beef::cafe]", NULL, &h2, &b1) == WSAHOST_NOT_FOUND, "getaddrinfo([v6], AF_INET)");
        /* "" is the own machine, "" as service is no service (both failed with WSAHOST_NOT_FOUND) */
        ADDRINFOW *w1 = NULL, *w2 = NULL; char own[256] = "";
        CHECK(GetAddrInfoW(L"", L"", NULL, &w1) == 0 && w1 && WSAGetLastError() == 0, "GetAddrInfoW(\"\", \"\")");
        CHECK(GetAddrInfoW(NULL, L"", NULL, &w2) == 0 && w2 && w2->ai_addr && ((struct sockaddr_in *)w2->ai_addr)->sin_port == 0, "GetAddrInfoW(NULL, \"\") is the loopback address, port 0");
        if (w2) FreeAddrInfoW(w2);
        w2 = NULL;
        gethostname(own, sizeof own);
        struct addrinfo *o1 = NULL, *o2 = NULL;
        CHECK(getaddrinfo(own, "", NULL, &o1) == 0 && getaddrinfo("", NULL, NULL, &o2) == 0 && o1 && o2 && o1->ai_family == o2->ai_family
              && o1->ai_addrlen == o2->ai_addrlen && !memcmp(o1->ai_addr, o2->ai_addr, o1->ai_addrlen), "getaddrinfo(\"\") answers like the own name");
        if (o1) freeaddrinfo(o1);
        if (o2) freeaddrinfo(o2);
        if (w1) FreeAddrInfoW(w1);
        CHECK(GetAddrInfoW(NULL, NULL, NULL, &w2) == WSAHOST_NOT_FOUND && !w2, "GetAddrInfoW(NULL, NULL)");
    }
    /* WSAAccept's condition function (it was ignored: CF_DEFER took the connection away and the next accept hung) */
    {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0), c1 = socket(AF_INET, SOCK_STREAM, 0), c2 = socket(AF_INET, SOCK_STREAM, 0), a;
        struct sockaddr_in la = { 0 }, peer = { 0 }; int ll = sizeof la, pl = sizeof peer; char b;
        la.sin_family = AF_INET; la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(!bind(ls, (struct sockaddr *)&la, sizeof la) && !listen(ls, 4) && !getsockname(ls, (struct sockaddr *)&la, &ll), "WSAAccept: listener");
        CHECK(!connect(c1, (struct sockaddr *)&la, sizeof la), "WSAAccept: connect");
        cond_calls = 0; cond_verdict = CF_DEFER; cond_port = 0;
        a = WSAAccept(ls, NULL, NULL, accept_cond, 0x580);
        int defer_err = WSAGetLastError();   /* (getsockname that works leaves 0) */
        getsockname(c1, (struct sockaddr *)&peer, &pl);
        CHECK(a == INVALID_SOCKET && defer_err == WSATRY_AGAIN && cond_calls == 1, "WSAAccept(CF_DEFER): WSATRY_AGAIN, %d calls", cond_calls);
        CHECK(cond_port == peer.sin_port && cond_callee_port == la.sin_port && cond_data == 0x580, "WSAAccept condition: caller and callee address, callback data");
        CHECK(send(c1, "d", 1, 0) == 1, "the deferred connection stays open");
        cond_verdict = CF_ACCEPT; pl = sizeof peer;
        a = WSAAccept(ls, (struct sockaddr *)&peer, &pl, accept_cond, 0);
        CHECK(a != INVALID_SOCKET && cond_calls == 2 && peer.sin_port == cond_port && recv(a, &b, 1, 0) == 1 && b == 'd', "WSAAccept(CF_ACCEPT) takes the deferred connection");
        closesocket(a);
        CHECK(!connect(c2, (struct sockaddr *)&la, sizeof la), "WSAAccept: second connect");
        cond_verdict = CF_REJECT;
        a = WSAAccept(ls, NULL, NULL, accept_cond, 0);
        CHECK(a == INVALID_SOCKET && WSAGetLastError() == WSAECONNREFUSED && cond_calls == 3, "WSAAccept(CF_REJECT): WSAECONNREFUSED");
        CHECK(recv(c2, &b, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET, "a rejected connection is reset");
        u_long nb = 1; ioctlsocket(ls, FIONBIO, &nb);
        CHECK(WSAAccept(ls, NULL, NULL, accept_cond, 0) == INVALID_SOCKET && WSAGetLastError() == WSAEWOULDBLOCK && cond_calls == 3, "WSAAccept: nothing queued, no condition call");
        CHECK(WSAAccept(INVALID_SOCKET, NULL, NULL, accept_cond, 0) == INVALID_SOCKET && WSAGetLastError() == WSAENOTSOCK, "WSAAccept(no socket)");
        /* buffer sizes read back as set (the host's clamped, halved value came back); SO_SNDBUF 0 does not make
         * a non-blocking send fail or go partial (it shrank the host buffer to its minimum) */
        SOCKET c3 = socket(AF_INET, SOCK_STREAM, 0), a3 = INVALID_SOCKET; int v = 4096, vl = sizeof v; char blk[2048] = { 0 };
        CHECK(!setsockopt(c3, SOL_SOCKET, SO_RCVBUF, (char *)&v, sizeof v) && !getsockopt(c3, SOL_SOCKET, SO_RCVBUF, (char *)&v, &vl) && v == 4096 && vl == 4, "SO_RCVBUF reads back as set: %d", v);
        v = 0; CHECK(!setsockopt(c3, SOL_SOCKET, SO_RCVBUF, (char *)&v, sizeof v) && !getsockopt(c3, SOL_SOCKET, SO_RCVBUF, (char *)&v, &vl) && v == 0, "SO_RCVBUF 0 reads back 0: %d", v);
        v = 1024; CHECK(!setsockopt(c3, SOL_SOCKET, SO_SNDBUF, (char *)&v, sizeof v) && !getsockopt(c3, SOL_SOCKET, SO_SNDBUF, (char *)&v, &vl) && v == 1024, "SO_SNDBUF reads back as set: %d", v);
        v = 0; CHECK(!setsockopt(c3, SOL_SOCKET, SO_SNDBUF, (char *)&v, sizeof v) && !getsockopt(c3, SOL_SOCKET, SO_SNDBUF, (char *)&v, &vl) && v == 0, "SO_SNDBUF 0 reads back 0: %d", v);
        ioctlsocket(ls, FIONBIO, &(u_long){ 0 });
        CHECK(!connect(c3, (struct sockaddr *)&la, sizeof la) && (a3 = accept(ls, NULL, NULL)) != INVALID_SOCKET, "SO_SNDBUF 0: connect");
        ioctlsocket(c3, FIONBIO, &nb);
        for (int i = 0; i < 3; i++) CHECK(send(c3, blk, sizeof blk, 0) == sizeof blk, "non-blocking send %d with SO_SNDBUF 0 is taken whole", i);
        CHECK(setsockopt(c3, SOL_SOCKET, SO_SNDBUF, NULL, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "setsockopt(SO_SNDBUF, NULL)");
        closesocket(a3); closesocket(c3);
        closesocket(c1); closesocket(c2); closesocket(ls);
    }
    /* socket() with type 0 takes the protocol's type, an unspecified family with a protocol is IPv4 (the host
     * refused type 0, so the socket(ai_family, ai_socktype, ai_protocol) of a getaddrinfo without hints failed);
     * the checks and their order as Windows (values: Wine's sock.c test_WSASocket) */
    {
        static const struct { int af, type, proto, err, rtype, rproto; } tri[] = {
            { AF_INET, 0, 0, 0, SOCK_STREAM, IPPROTO_TCP }, { AF_INET, 0, IPPROTO_TCP, 0, SOCK_STREAM, IPPROTO_TCP },
            { AF_INET, 0, IPPROTO_UDP, 0, SOCK_DGRAM, IPPROTO_UDP }, { AF_INET, SOCK_DGRAM, 0, 0, SOCK_DGRAM, IPPROTO_UDP },
            { AF_UNSPEC, 0, IPPROTO_UDP, 0, SOCK_DGRAM, IPPROTO_UDP }, { AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP, 0, SOCK_STREAM, IPPROTO_TCP },
            { AF_INET, 0, 0xdead, WSAEPROTONOSUPPORT }, { AF_INET, SOCK_STREAM, 0xdead, WSAEPROTONOSUPPORT }, { AF_INET, SOCK_STREAM, -1, WSAEPROTONOSUPPORT },
            { AF_INET, SOCK_STREAM, IPPROTO_UDP, WSAEPROTONOSUPPORT }, { AF_UNSPEC, 0, 0xdead, WSAEPROTONOSUPPORT },
            { AF_INET, 0xdead, 0, WSAESOCKTNOSUPPORT }, { AF_INET, -1, IPPROTO_TCP, WSAESOCKTNOSUPPORT }, { 0xdead, 0xdead, IPPROTO_TCP, WSAESOCKTNOSUPPORT },
            { AF_UNSPEC, 0xdead, IPPROTO_UDP, WSAESOCKTNOSUPPORT },
            { AF_UNSPEC, 0, 0, WSAEINVAL }, { AF_UNSPEC, SOCK_STREAM, 0, WSAEINVAL }, { AF_UNSPEC, 0xdead, 0, WSAEINVAL },
            { 0xdead, SOCK_STREAM, IPPROTO_TCP, WSAEAFNOSUPPORT }, { 0xdead, SOCK_STREAM, 0xdead, WSAEAFNOSUPPORT },
        };
        for (unsigned i = 0; i < sizeof tri / sizeof tri[0]; i++) {
            WSASetLastError(0xdeadbeef);
            SOCKET t = WSASocketA(tri[i].af, tri[i].type, tri[i].proto, NULL, 0, 0);
            int e = WSAGetLastError();
            if (tri[i].err) { CHECK(t == INVALID_SOCKET && e == tri[i].err, "socket triple %u: error %d, expected %d", i, e, tri[i].err); if (t != INVALID_SOCKET) closesocket(t); continue; }
            WSAPROTOCOL_INFOA pi = { 0 }; int ty = -1, tl2 = sizeof ty, pl2 = sizeof pi;
            CHECK(t != INVALID_SOCKET && e == 0, "socket triple %u works and leaves error 0 (%d)", i, e);
            CHECK(!getsockopt(t, SOL_SOCKET, SO_TYPE, (char *)&ty, &tl2) && ty == tri[i].rtype, "socket triple %u: SO_TYPE %d", i, ty);
            CHECK(!getsockopt(t, SOL_SOCKET, SO_PROTOCOL_INFOA, (char *)&pi, &pl2) && pi.iSocketType == tri[i].rtype && pi.iProtocol == tri[i].rproto
                  && (pi.iAddressFamily == AF_INET || (tri[i].af == AF_UNSPEC && pi.iAddressFamily == AF_INET6 /* Windows 11 */)),
                  "socket triple %u: protocol info family %d type %d protocol %d", i, pi.iAddressFamily, pi.iSocketType, pi.iProtocol);
            closesocket(t);
        }
        /* the usual client: resolve without hints, make the socket from the result, connect */
        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0), c = INVALID_SOCKET, a = INVALID_SOCKET;
        struct sockaddr_in la = { 0 }; int ll = sizeof la; char port[8], b = 0; struct addrinfo *ai = NULL;
        la.sin_family = AF_INET; la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        WSASetLastError(0xdeadbeef);
        CHECK(!bind(ls, (struct sockaddr *)&la, sizeof la) && WSAGetLastError() == 0, "bind leaves error 0");
        CHECK(!listen(ls, 4), "listen");
        WSASetLastError(0xdeadbeef);
        CHECK(!getsockname(ls, (struct sockaddr *)&la, &ll) && WSAGetLastError() == 0, "getsockname leaves error 0");
        snprintf(port, sizeof port, "%u", ntohs(la.sin_port));
        CHECK(getaddrinfo("127.0.0.1", port, NULL, &ai) == 0 && ai && ai->ai_socktype == 0, "getaddrinfo without hints: type 0");
        if (ai) {
            c = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            CHECK(c != INVALID_SOCKET, "socket() from a getaddrinfo result without hints");
            CHECK(!connect(c, ai->ai_addr, (int)ai->ai_addrlen), "connect with that socket");
            a = accept(ls, NULL, NULL);
            CHECK(a != INVALID_SOCKET && send(c, "g", 1, 0) == 1 && recv(a, &b, 1, 0) == 1 && b == 'g', "data over that connection");
            freeaddrinfo(ai);
        }
        /* calls that work leave 0 in WSAGetLastError (Windows 7 and later; the WSASend/WSARecv family and WSAPoll
         * kept the error of an earlier call) */
        WSABUF wb = { 1, &b }; DWORD n = 0, fl = 0; WSAPOLLFD pf = { a, POLLWRNORM, 0 };
        WSASetLastError(0xdeadbeef);
        CHECK(!WSASend(c, &wb, 1, &n, 0, NULL, NULL) && n == 1 && WSAGetLastError() == 0, "WSASend leaves error 0");
        WSASetLastError(0xdeadbeef);
        CHECK(!WSARecv(a, &wb, 1, &n, &fl, NULL, NULL) && n == 1 && WSAGetLastError() == 0, "WSARecv leaves error 0");
        WSASetLastError(0xdeadbeef);
        CHECK(WSAPoll(&pf, 1, 0) == 1 && (pf.revents & POLLWRNORM) && WSAGetLastError() == 0, "WSAPoll leaves error 0");
        WSASetLastError(0xdeadbeef);
        CHECK(!shutdown(c, SD_SEND) && WSAGetLastError() == 0, "shutdown leaves error 0");
        WSASetLastError(0xdeadbeef);
        CHECK(shutdown(INVALID_SOCKET, SD_SEND) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK, "shutdown(no socket)");
        closesocket(a); closesocket(c);

        /* a connection WSAAccept deferred is still there for everybody: the listener is readable, FD_ACCEPT is
         * reported again, accept takes it (it was parked where only accept/WSAAccept looked) */
        WSAEVENT ev = WSACreateEvent(); WSANETWORKEVENTS ne; struct sockaddr_in peer = { 0 }, own = { 0 }; int pl = sizeof peer, ol = sizeof own;
        SOCKET d1 = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(!WSAEventSelect(ls, ev, FD_ACCEPT), "WSAEventSelect(FD_ACCEPT)");
        CHECK(!connect(d1, (struct sockaddr *)&la, sizeof la) && !getsockname(d1, (struct sockaddr *)&own, &ol), "deferred: connect");
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && !WSAEnumNetworkEvents(ls, ev, &ne) && (ne.lNetworkEvents & FD_ACCEPT), "FD_ACCEPT for the connection");
        cond_verdict = CF_DEFER;
        CHECK(WSAAccept(ls, NULL, NULL, accept_cond, 0) == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN, "WSAAccept defers");
        memset(&ne, 0, sizeof ne);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && !WSAEnumNetworkEvents(ls, ev, &ne) && (ne.lNetworkEvents & FD_ACCEPT), "FD_ACCEPT again after CF_DEFER (events %#lx)", ne.lNetworkEvents);
        fd_set rd; FD_ZERO(&rd); FD_SET(ls, &rd); struct timeval tv0 = { 0, 0 };
        CHECK(select(0, &rd, NULL, NULL, &tv0) == 1 && FD_ISSET(ls, &rd), "select: the listener with a deferred connection is readable");
        WSAPOLLFD lp = { ls, POLLRDNORM, 0 };
        CHECK(WSAPoll(&lp, 1, 0) == 1 && (lp.revents & POLLRDNORM), "WSAPoll: the listener with a deferred connection is readable");
        a = accept(ls, (struct sockaddr *)&peer, &pl);
        CHECK(a != INVALID_SOCKET && peer.sin_port == own.sin_port, "accept takes the deferred connection");
        FD_ZERO(&rd); FD_SET(ls, &rd);
        CHECK(select(0, &rd, NULL, NULL, &tv0) == 0, "select: nothing left to accept");
        closesocket(a); closesocket(d1);
        /* closing the listener drops a deferred connection: the peer sees the end */
        d1 = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(!connect(d1, (struct sockaddr *)&la, sizeof la), "deferred, then closed: connect");
        fd_set rl; FD_ZERO(&rl); FD_SET(ls, &rl); struct timeval tv2 = { 2, 0 };
        CHECK(select(0, &rl, NULL, NULL, &tv2) == 1, "deferred, then closed: pending connection");
        CHECK(WSAAccept(ls, NULL, NULL, accept_cond, 0) == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN, "WSAAccept defers again");
        cond_verdict = CF_ACCEPT;
        closesocket(ls); WSACloseEvent(ev);
        DWORD to = 2000; setsockopt(d1, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
        int got = recv(d1, &b, 1, 0);
        CHECK(got == 0 || (got == SOCKET_ERROR && WSAGetLastError() != WSAETIMEDOUT), "the deferred connection ends with its listener (recv %d)", got);
        closesocket(d1);

        /* connect again after a refused non-blocking connect nobody asked the result of: a new attempt (the host
         * answered it with the old attempt's error) */
        SOCKET p = socket(AF_INET, SOCK_STREAM, 0), r = socket(AF_INET, SOCK_STREAM, 0); u_long nb = 1;
        struct sockaddr_in pa = { 0 }; int pal = sizeof pa; pa.sin_family = AF_INET; pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(!bind(p, (struct sockaddr *)&pa, sizeof pa) && !getsockname(p, (struct sockaddr *)&pa, &pal), "refused: a bound port nobody listens on");
        ioctlsocket(r, FIONBIO, &nb);
        CHECK(connect(r, (struct sockaddr *)&pa, sizeof pa) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "refused: connect in progress");
        fd_set ex; FD_ZERO(&ex); FD_SET(r, &ex); struct timeval tv5 = { 5, 0 };
        CHECK(select(0, NULL, NULL, &ex, &tv5) == 1, "refused: select reports the failure");
        CHECK(!listen(p, 2), "refused: now somebody listens");
        int cr = connect(r, (struct sockaddr *)&pa, sizeof pa);
        CHECK(cr == 0 || WSAGetLastError() == WSAEWOULDBLOCK, "the second connect is a new attempt (%d)", cr);
        fd_set wr; FD_ZERO(&wr); FD_SET(r, &wr); tv2.tv_sec = 2;
        CHECK(select(0, NULL, &wr, NULL, &tv2) == 1 && (a = accept(p, NULL, NULL)) != INVALID_SOCKET, "the second connect arrives");
        closesocket(a); closesocket(r); closesocket(p);

        /* a small buffer size is read back as set and does not cut what the socket takes: a non-blocking send larger
         * than SO_SNDBUF is taken whole, a datagram larger than SO_RCVBUF arrives (the host buffers shrank) */
        SOCKET u1 = socket(AF_INET, SOCK_DGRAM, 0), u2 = socket(AF_INET, SOCK_DGRAM, 0); static char big[8192]; int v = 512, vl = sizeof v;
        struct sockaddr_in ua = { 0 }; int ual = sizeof ua; ua.sin_family = AF_INET; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(!bind(u1, (struct sockaddr *)&ua, sizeof ua) && !getsockname(u1, (struct sockaddr *)&ua, &ual), "small buffers: bind");
        CHECK(!setsockopt(u1, SOL_SOCKET, SO_RCVBUF, (char *)&v, sizeof v) && !getsockopt(u1, SOL_SOCKET, SO_RCVBUF, (char *)&v, &vl) && v == 512, "SO_RCVBUF 512 reads back: %d", v);
        CHECK(!setsockopt(u2, SOL_SOCKET, SO_SNDBUF, (char *)&v, sizeof v) && !getsockopt(u2, SOL_SOCKET, SO_SNDBUF, (char *)&v, &vl) && v == 512, "SO_SNDBUF 512 reads back: %d", v);
        ioctlsocket(u2, FIONBIO, &nb);
        memset(big, 'x', sizeof big);
        for (int i = 0; i < 4; i++) CHECK(sendto(u2, big, sizeof big, 0, (struct sockaddr *)&ua, sizeof ua) == sizeof big, "datagram %d larger than SO_SNDBUF is sent", i);
        setsockopt(u1, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
        for (int i = 0; i < 4; i++) CHECK(recv(u1, big, sizeof big, 0) == sizeof big, "datagram %d larger than SO_RCVBUF arrives", i);
        v = 0; CHECK(!getsockopt(u2, SOL_SOCKET, SO_RCVBUF, (char *)&v, &vl) && v == 131072 /* Win11 26100 */, "SO_RCVBUF never set: Windows' default (%d)", v);
        v = 0; CHECK(!getsockopt(u1, SOL_SOCKET, SO_SNDBUF, (char *)&v, &vl) && v == 131072 /* Win11 26100 */, "SO_SNDBUF never set: Windows' default (%d)", v);
        closesocket(u1); closesocket(u2);

        /* a bracketed literal with a scope id; a service name only UDP has, asked for without type or protocol */
        struct addrinfo *sc = NULL, hn = { 0 };
        CHECK(getaddrinfo("[fe80::1%4]", NULL, NULL, &sc) == 0 && sc && sc->ai_family == AF_INET6 && ((struct sockaddr_in6 *)sc->ai_addr)->sin6_scope_id == 4, "getaddrinfo([v6%%scope])");
        if (sc) freeaddrinfo(sc);
        sc = NULL; hn.ai_flags = AI_NUMERICHOST;
        CHECK(getaddrinfo("[fe80::1%]", NULL, &hn, &sc) == WSAHOST_NOT_FOUND && getaddrinfo("[fe80::1%x4]", NULL, &hn, &sc) == WSAHOST_NOT_FOUND, "getaddrinfo([v6%%bad scope])");
        CHECK(getaddrinfo("127.0.0.1", "syslog", NULL, &sc) == 0 && sc && ((struct sockaddr_in *)sc->ai_addr)->sin_port == htons(514) && sc->ai_socktype == 0, "getaddrinfo(a UDP-only service name, no type)");
        if (sc) freeaddrinfo(sc);
        sc = NULL; hn.ai_flags = 0; hn.ai_socktype = SOCK_STREAM;
        CHECK(getaddrinfo("127.0.0.1", "syslog", &hn, &sc) == WSATYPE_NOT_FOUND, "getaddrinfo(a UDP-only service name, SOCK_STREAM)");
        if (sc) freeaddrinfo(sc);
        /* a global IPv6 literal is returned whatever addresses the machine has (names are answered without IPv6
         * while it has only loopback and link-local ones) */
        sc = NULL;
        CHECK(getaddrinfo("2001:db8::1", NULL, NULL, &sc) == 0 && sc && sc->ai_family == AF_INET6 && !sc->ai_next, "getaddrinfo(global IPv6 literal)");
        if (sc) freeaddrinfo(sc);
    }
    char s6[64]; struct in6_addr x; inet_pton(AF_INET6, "fe80::1", &x); inet_ntop(AF_INET6, &x, s6, sizeof s6);
    CHECK(!strcmp(s6, "fe80::1"), "inet_ntop v6");
    CHECK(inet_addr("10.1.2.3") == htonl(0x0A010203), "inet_addr");
    /* Topic 368: WS2_32.dll manual PE EAT ordinal #151 (__WSAFDIsSet) parity */
    {
        HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
        CHECK(ws2 != NULL, "ws2_32 handle");
        if (ws2) {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)ws2;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)ws2 + dos->e_lfanew);
            IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)ws2 +
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
            DWORD *funcs = (DWORD *)((BYTE *)ws2 + ed->AddressOfFunctions);
            CHECK(ed->Base == 1 && 151 - ed->Base < ed->NumberOfFunctions && funcs[151 - ed->Base] != 0,
                  "ws2_32 EAT #151 present (Base=%lu NumFuncs=%lu)", ed->Base, ed->NumberOfFunctions);
            FARPROC eat151 = (151 >= ed->Base && 151 - ed->Base < ed->NumberOfFunctions && funcs[151 - ed->Base])
                ? (FARPROC)((BYTE *)ws2 + funcs[151 - ed->Base]) : NULL;
            FARPROC gpa151 = GetProcAddress(ws2, MAKEINTRESOURCEA(151));
            FARPROC gpaname = GetProcAddress(ws2, "__WSAFDIsSet");
            CHECK(eat151 && eat151 == gpa151 && eat151 == gpaname, "ws2_32 #151 EAT == GetProcAddress");
            if (eat151) {
                typedef int (WINAPI *fdisset_t)(SOCKET, fd_set *);
                SOCKET ts = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                fd_set fds; FD_ZERO(&fds); FD_SET(ts, &fds);
                CHECK(((fdisset_t)eat151)(ts, &fds) != 0, "ws2_32 #151 __WSAFDIsSet call true");
                FD_ZERO(&fds);
                CHECK(((fdisset_t)eat151)(ts, &fds) == 0, "ws2_32 #151 __WSAFDIsSet call false");
                closesocket(ts);
            }
        }
    }
    printf("localhost: %d IPv4, %d IPv6 results\n", n4, n6);
    WSACleanup();
    printf("%s\n", ok ? "SOCKETS OK" : "SOCKETS FAIL");
    return !ok;
}
