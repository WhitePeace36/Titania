/* Wave 1109: sweep88 ws2_ext_io (live Win11 10.0.26100 rows) and CPython 3.13 asyncio UDP
 *   - a pending UDP receive a port unreachable ends completes with STATUS_PORT_UNREACHABLE: GetOverlappedResult
 *     ERROR_PORT_UNREACHABLE (CPython's proactor maps only that one to an empty datagram; bug: ERROR_NETNAME_DELETED),
 *     WSAGetOverlappedResult WSAECONNRESET
 *   - AcceptEx/ConnectEx sockets: getpeername and shutdown fail with WSAENOTCONN (before the how check) until
 *     SO_UPDATE_ACCEPT_CONTEXT / SO_UPDATE_CONNECT_CONTEXT; SO_UPDATE_ACCEPT_CONTEXT on a never-accepted socket WSAENOTCONN
 *   - DisconnectEx(TF_REUSE_SOCKET) on a ConnectEx socket keeps it bound: ConnectEx works again (bug: WSAEINVAL)
 *   - WSARecvMsg with too little control room: Control.len the length all control messages need, MSG_CTRUNC,
 *     WSAEMSGSIZE; x64 gets the stream's first bytes, WOW64 (i386) only headers that fit whole
 *   - WSARecvMsg on a stream socket WSAEINVAL; WSASendMsg MSG_OOB on UDP sends the datagram
 *   - WSAPoll: INVALID_SOCKET among valid entries gets POLLNVAL and is not counted
 *   - TCP IP_TOS reads back as set (also the ECN bits); default SO_SNDBUF TCP and UDP 0x20000 (Win11 26100, :255)
 *   - a fresh sender's IPv6 hop limit is Windows' 128
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (err %d)\n", WSAGetLastError()); } } while (0)
#define ADDRLEN ((DWORD)sizeof(struct sockaddr_in) + 16)

static LPFN_CONNECTEX pConnectEx;
static LPFN_DISCONNECTEX pDisconnectEx;
static LPFN_WSARECVMSG pRecvMsg;
static LPFN_WSASENDMSG pSendMsg;

static void *ext_fn(SOCKET s, GUID g)
{
    void *p = NULL; DWORD n = 0;
    return WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &p, sizeof p, &n, NULL, NULL) ? NULL : p;
}
static struct sockaddr_in lo4(void)
{
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
static SOCKET bound(int type, struct sockaddr_in *a)
{
    SOCKET s = WSASocketW(AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
    int l = sizeof *a;
    *a = lo4();
    if (s == INVALID_SOCKET || bind(s, (struct sockaddr *)a, sizeof *a) || getsockname(s, (struct sockaddr *)a, &l)) return INVALID_SOCKET;
    return s;
}
static void rst_close(SOCKET s)
{
    struct linger lg = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
    closesocket(s);
}
static BOOL ov_done(SOCKET s, OVERLAPPED *ov, DWORD *n)
{
    DWORD fl = 0;
    return WaitForSingleObject(ov->hEvent, 3000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(s, ov, n, FALSE, &fl);
}

/* CPython 3.13 test_sock_lowlevel test_datagram_send_to_non_listening_address_recvfrom */
static void udp_port_unreachable(void)
{
    struct sockaddr_in sa, da;
    SOCKET s = bound(SOCK_DGRAM, &sa), dead = bound(SOCK_DGRAM, &da);
    CHECK(s != INVALID_SOCKET && dead != INVALID_SOCKET, "udp sockets");
    closesocket(dead);   /* nobody listens on its port now */
    char buf[64]; WSABUF wb = { sizeof buf, buf };
    struct sockaddr_in from; int fl_len = sizeof from;
    DWORD fl = 0, n = 99;
    OVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(WSARecvFrom(s, &wb, 1, NULL, &fl, (struct sockaddr *)&from, &fl_len, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
          "pending WSARecvFrom");
    CHECK(sendto(s, "ping", 4, 0, (struct sockaddr *)&da, sizeof da) == 4, "sendto a closed port succeeds");
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "the port unreachable ends the receive");
    CHECK(ov.Internal == 0xC000023F, "Internal %#lx, want STATUS_PORT_UNREACHABLE", (unsigned long)ov.Internal);
    SetLastError(0);
    CHECK(!GetOverlappedResult((HANDLE)s, &ov, &n, FALSE) && GetLastError() == ERROR_PORT_UNREACHABLE && n == 0,
          "GetOverlappedResult %lu, want ERROR_PORT_UNREACHABLE", GetLastError());
    CHECK(!WSAGetOverlappedResult(s, &ov, &n, FALSE, &fl) && WSAGetLastError() == WSAECONNRESET, "WSAGetOverlappedResult");
    /* reported once: the socket receives again */
    CHECK(sendto(s, "self", 4, 0, (struct sockaddr *)&sa, sizeof sa) == 4, "send to itself");
    fl_len = sizeof from;
    CHECK(recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl_len) == 4 && !memcmp(buf, "self", 4), "recvfrom after the reset");
    CloseHandle(ov.hEvent);
    closesocket(s);
}

/* a ConnectEx socket c and the AcceptEx socket *a it reached through listener l */
static BOOL ex_pair(SOCKET l, const struct sockaddr_in *la, SOCKET c, SOCKET *a)
{
    char abuf[2 * ADDRLEN];
    DWORD n = 0;
    OVERLAPPED aov, cov; memset(&aov, 0, sizeof aov); memset(&cov, 0, sizeof cov);
    aov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    *a = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    BOOL ra = AcceptEx(l, *a, abuf, 0, ADDRLEN, ADDRLEN, &n, &aov);
    CHECK(ra || WSAGetLastError() == ERROR_IO_PENDING, "AcceptEx");
    BOOL rc = pConnectEx(c, (const struct sockaddr *)la, sizeof *la, NULL, 0, NULL, &cov);
    CHECK(rc || WSAGetLastError() == ERROR_IO_PENDING, "ConnectEx");
    BOOL ok = ov_done(c, &cov, &n) && ov_done(l, &aov, &n);
    CHECK(ok, "AcceptEx/ConnectEx complete");
    CloseHandle(aov.hEvent); CloseHandle(cov.hEvent);
    return ok;
}

static void ex_context(void)
{
    struct sockaddr_in la, ca, pa, na;
    SOCKET l = bound(SOCK_STREAM, &la), c = bound(SOCK_STREAM, &ca), a = INVALID_SOCKET;
    int pl;
    CHECK(l != INVALID_SOCKET && c != INVALID_SOCKET && !listen(l, 4), "listener");
    SOCKET fresh = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(setsockopt(fresh, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
          "SO_UPDATE_ACCEPT_CONTEXT on a never-accepted socket");
    CHECK(setsockopt(fresh, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "short optlen");
    CHECK(setsockopt(fresh, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "connect context, unconnected");
    closesocket(fresh);
    if (!ex_pair(l, &la, c, &a)) { closesocket(a); closesocket(c); closesocket(l); return; }

    /* before the update: no peer and no shutdown; data flows */
    pl = sizeof pa;
    CHECK(getpeername(a, (struct sockaddr *)&pa, &pl) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "accepted getpeername before update");
    pl = sizeof pa;
    CHECK(getpeername(c, (struct sockaddr *)&pa, &pl) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "connected getpeername before update");
    CHECK(shutdown(c, SD_SEND) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "shutdown before update");
    CHECK(shutdown(c, 3) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "shutdown(3) before update: WSAENOTCONN first");
    CHECK(shutdown(a, SD_BOTH) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "accepted shutdown before update");
    char buf[16];
    CHECK(send(c, "x", 1, 0) == 1 && recv(a, buf, sizeof buf, 0) == 1, "data before the update");

    /* after it */
    CHECK(!setsockopt(a, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l), "SO_UPDATE_ACCEPT_CONTEXT");
    CHECK(!setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0), "SO_UPDATE_CONNECT_CONTEXT");
    pl = sizeof pa;
    CHECK(!getpeername(a, (struct sockaddr *)&pa, &pl) && pa.sin_port == ca.sin_port, "accepted getpeername");
    pl = sizeof pa;
    CHECK(!getpeername(c, (struct sockaddr *)&pa, &pl) && pa.sin_port == la.sin_port, "connected getpeername");
    CHECK(shutdown(c, 3) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "shutdown(3) after update");

    /* TF_REUSE_SOCKET on the ConnectEx socket: it stays bound and connects again */
    CHECK(!shutdown(a, SD_SEND) && recv(c, buf, sizeof buf, 0) == 0, "peer FIN");
    CHECK(pDisconnectEx(c, NULL, TF_REUSE_SOCKET, 0), "DisconnectEx(TF_REUSE_SOCKET)");
    CHECK(recv(a, buf, sizeof buf, 0) == 0, "FIN of the disconnect");
    rst_close(a); a = INVALID_SOCKET;
    pl = sizeof na;
    CHECK(!getsockname(c, (struct sockaddr *)&na, &pl) && na.sin_port == ca.sin_port, "still bound to port %u (was %u)", ntohs(na.sin_port), ntohs(ca.sin_port));
    Sleep(50);   /* the old connection finishes closing */
    if (ex_pair(l, &la, c, &a)) {
        CHECK(!setsockopt(a, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l), "update the second accept");
        CHECK(send(a, "again", 5, 0) == 5 && recv(c, buf, sizeof buf, 0) == 5 && !memcmp(buf, "again", 5), "data on the reused socket");
    }
    if (a != INVALID_SOCKET) rst_close(a);
    rst_close(c); closesocket(l);
}

/* the received datagram's control data with IP_PKTINFO on, into a buffer of cap bytes (NULL for 0) */
static int recv_ctl(SOCKET r, SOCKET t, const struct sockaddr_in *ra, char *ctl, ULONG cap, WSAMSG *m, DWORD *n)
{
    static char data[16];
    static WSABUF db;
    static struct sockaddr_in from;
    db.len = sizeof data; db.buf = data;
    memset(m, 0, sizeof *m);
    m->name = (struct sockaddr *)&from; m->namelen = sizeof from;
    m->lpBuffers = &db; m->dwBufferCount = 1;
    m->Control.buf = ctl; m->Control.len = cap;
    if (sendto(t, "abc", 3, 0, (const struct sockaddr *)ra, sizeof *ra) != 3) return -2;
    fd_set rs; FD_ZERO(&rs); FD_SET(r, &rs);
    struct timeval tv = { 2, 0 };
    if (select(0, &rs, NULL, NULL, &tv) != 1) return -3;
    *n = 0;
    return pRecvMsg(r, m, n, NULL, NULL);
}

static void recvmsg_ctrunc(void)
{
    struct sockaddr_in ra, ta;
    SOCKET r = bound(SOCK_DGRAM, &ra), t = bound(SOCK_DGRAM, &ta);
    DWORD on = 1, n;
    WSAMSG m;
    const ULONG need = WSA_CMSG_SPACE(sizeof(IN_PKTINFO));
    CHECK(!setsockopt(r, IPPROTO_IP, IP_PKTINFO, (char *)&on, sizeof on), "IP_PKTINFO");
    /* no buffer: the length it needs */
    CHECK(recv_ctl(r, t, &ra, NULL, 0, &m, &n) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE && n == 3, "no control buffer");
    CHECK(m.dwFlags == MSG_CTRUNC && m.Control.len == need, "no buffer: flags %#lx len %lu (want %lu)", m.dwFlags, m.Control.len, need);
    /* 8 bytes: x64 has the first 8 of the stream (the cmsg_len), WOW64 writes no partial header */
    union { char c[128]; SIZE_T align; } u;
    memset(&u, 0, sizeof u);
    CHECK(recv_ctl(r, t, &ra, u.c, 8, &m, &n) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE && n == 3, "8-byte control buffer");
    CHECK(m.dwFlags == MSG_CTRUNC && m.Control.len == need, "8 bytes: flags %#lx len %lu", m.dwFlags, m.Control.len);
    SIZE_T cl = 0; memcpy(&cl, u.c, sizeof cl);
    if (sizeof(void *) == 8) CHECK(cl == WSA_CMSG_LEN(sizeof(IN_PKTINFO)), "x64 prefix: cmsg_len %lu", (unsigned long)cl);
    else CHECK(cl == 0, "WOW64: no partial header (cmsg_len %lu)", (unsigned long)cl);
    char zero[120] = { 0 };
    CHECK(!memcmp(u.c + 8, zero, sizeof zero), "nothing past the buffer");
    /* room for it */
    memset(&u, 0, sizeof u);
    CHECK(recv_ctl(r, t, &ra, u.c, sizeof u.c, &m, &n) == 0 && n == 3 && m.dwFlags == 0 && m.Control.len == need, "enough room: len %lu", m.Control.len);
    WSACMSGHDR *h = WSA_CMSG_FIRSTHDR(&m);
    CHECK(h && h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO && h->cmsg_len == WSA_CMSG_LEN(sizeof(IN_PKTINFO)), "packet info");

    /* misuse: WSARecvMsg on stream sockets */
    struct sockaddr_in la; SOCKET l = bound(SOCK_STREAM, &la);
    listen(l, 1);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!connect(c, (struct sockaddr *)&la, sizeof la), "tcp connect");
    SOCKET a = accept(l, NULL, NULL);
    u_long nb = 1; ioctlsocket(a, FIONBIO, &nb); ioctlsocket(l, FIONBIO, &nb);
    char b4[4]; WSABUF wb = { sizeof b4, b4 };
    memset(&m, 0, sizeof m); m.lpBuffers = &wb; m.dwBufferCount = 1;
    CHECK(pRecvMsg(a, &m, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSARecvMsg on a connected stream");
    CHECK(pRecvMsg(l, &m, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSARecvMsg on a listener");
    CHECK(pSendMsg(c, &m, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "WSASendMsg on a stream");
    rst_close(a); rst_close(c); closesocket(l);

    /* WSASendMsg with MSG_OOB on UDP: sent */
    WSABUF sb = { 4, "oob!" };
    memset(&m, 0, sizeof m);
    m.name = (struct sockaddr *)&ra; m.namelen = sizeof ra; m.lpBuffers = &sb; m.dwBufferCount = 1;
    n = 0;
    CHECK(pSendMsg(t, &m, MSG_OOB, &n, NULL, NULL) == 0 && n == 4, "WSASendMsg MSG_OOB on UDP");
    char got[8] = { 0 };
    DWORD tmo = 2000; setsockopt(r, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof tmo);
    CHECK(recv(r, got, sizeof got, 0) == 4 && !memcmp(got, "oob!", 4), "the MSG_OOB datagram arrives");
    closesocket(r); closesocket(t);
}

static void poll_nval(void)
{
    struct sockaddr_in la;
    SOCKET l = bound(SOCK_STREAM, &la), u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    listen(l, 1);
    WSAPOLLFD p[3];
    memset(p, 0, sizeof p);
    p[0].fd = u; p[0].events = POLLRDNORM | POLLWRNORM;
    p[1].fd = INVALID_SOCKET; p[1].events = POLLRDNORM;
    p[2].fd = l; p[2].events = POLLRDNORM | POLLWRNORM;
    CHECK(WSAPoll(p, 3, 0) == 1, "only the ready socket counts");
    CHECK(p[0].revents == POLLWRNORM && p[1].revents == POLLNVAL && p[2].revents == 0, "revents %x %x %x", p[0].revents, p[1].revents, p[2].revents);
    p[0].fd = INVALID_SOCKET; p[2].fd = INVALID_SOCKET;
    CHECK(WSAPoll(p, 3, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK && p[0].revents == POLLNVAL, "all invalid");
    closesocket(u); closesocket(l);
}

static void sockopts(void)
{
    SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP), u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int v = 0, len = sizeof v;
    CHECK(!getsockopt(t, SOL_SOCKET, SO_SNDBUF, (char *)&v, &len) && v == 0x20000 && len == 4, "TCP SO_SNDBUF default %#x", v);
    v = 0; len = sizeof v;
    CHECK(!getsockopt(u, SOL_SOCKET, SO_SNDBUF, (char *)&v, &len) && v == 0x20000, "UDP SO_SNDBUF default %#x", v);
    len = 2;
    CHECK(getsockopt(t, SOL_SOCKET, SO_SNDBUF, (char *)&v, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "short SO_SNDBUF");
    /* the live row: a one-byte IP_TOS 1 (an ECN bit, which Linux keeps to itself on TCP) reads back, into 2 bytes, as one byte 1 */
    char ob[16] = { 1 };
    CHECK(!setsockopt(t, IPPROTO_IP, IP_TOS, ob, 1), "set IP_TOS 1");
    memset(ob, 0, sizeof ob); len = 2;
    CHECK(!getsockopt(t, IPPROTO_IP, IP_TOS, ob, &len) && len == 1 && ob[0] == 1, "TCP IP_TOS reads %d (len %d)", ob[0], len);
    v = 0;
    CHECK(!setsockopt(t, IPPROTO_IP, IP_TOS, (char *)&v, sizeof v), "set IP_TOS 0");
    v = -1; len = sizeof v;
    CHECK(!getsockopt(t, IPPROTO_IP, IP_TOS, (char *)&v, &len) && (v & 0xFF) == 0, "TCP IP_TOS reads %#x after 0", v);
    closesocket(t); closesocket(u);
}

static void hop_limit(void)
{
    SOCKET r = WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0), t = WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);
    struct sockaddr_in6 a; memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6; a.sin6_addr.s6_addr[15] = 1;
    int al = sizeof a;
    if (r == INVALID_SOCKET || t == INVALID_SOCKET || bind(r, (struct sockaddr *)&a, sizeof a) || getsockname(r, (struct sockaddr *)&a, &al)) {
        printf("no IPv6 loopback: hop limit skipped\n");
        closesocket(r); closesocket(t);
        return;
    }
    DWORD on = 1, n = 0;
    CHECK(!setsockopt(r, IPPROTO_IPV6, IPV6_HOPLIMIT, (char *)&on, sizeof on), "IPV6_HOPLIMIT");
    CHECK(sendto(t, "hop", 3, 0, (struct sockaddr *)&a, sizeof a) == 3, "IPv6 sendto");
    char data[8], ctl[64]; WSABUF db = { sizeof data, data };
    struct sockaddr_in6 from;
    WSAMSG m; memset(&m, 0, sizeof m);
    m.name = (struct sockaddr *)&from; m.namelen = sizeof from; m.lpBuffers = &db; m.dwBufferCount = 1;
    m.Control.buf = ctl; m.Control.len = sizeof ctl;
    DWORD tmo = 2000; setsockopt(r, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof tmo);
    CHECK(pRecvMsg(r, &m, &n, NULL, NULL) == 0 && n == 3, "IPv6 WSARecvMsg");
    WSACMSGHDR *h = WSA_CMSG_FIRSTHDR(&m);
    INT hl = 0;
    if (h && h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_HOPLIMIT) memcpy(&hl, WSA_CMSG_DATA(h), sizeof hl);
    CHECK(hl == 128, "hop limit %d, want Windows' 128", hl);
    closesocket(r); closesocket(t);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) { printf("WSAStartup failed\n"); return 1; }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    GUID gc = WSAID_CONNECTEX, gd = WSAID_DISCONNECTEX, gr = WSAID_WSARECVMSG, gs = WSAID_WSASENDMSG;
    pConnectEx = (LPFN_CONNECTEX)ext_fn(s, gc); pDisconnectEx = (LPFN_DISCONNECTEX)ext_fn(s, gd);
    pRecvMsg = (LPFN_WSARECVMSG)ext_fn(s, gr); pSendMsg = (LPFN_WSASENDMSG)ext_fn(s, gs);
    closesocket(s);
    if (!pConnectEx || !pDisconnectEx || !pRecvMsg || !pSendMsg) { printf("no extension functions\n"); return 1; }
    udp_port_unreachable();
    ex_context();
    recvmsg_ctrunc();
    poll_nval();
    sockopts();
    hop_limit();
    WSACleanup();
    if (fails) { printf("wave_1109: %d failures\n", fails); return 1; }
    printf("WAVE_1109 OK\n");
    return 0;
}
