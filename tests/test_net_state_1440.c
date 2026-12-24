/* Wave 1440: what a socket still knows after a call that ended early, over 127.0.0.1 and ::1 only.
 *   timeout    SO_RCVTIMEO ran out on a healthy connection: WSAPoll shows no error, the peer's orderly end is 0, its reset is
 *              still a reset (LOGIC-1; Win11 26100 p9.net.tcp.shutdown_sd_send_eof)
 *   readfile   ReadFile, ReadFileEx, WriteFile, recv and WSARecv on a socket that cannot receive: file codes from the first three
 *              (F-T3, NETST-6, NETST-7; every row of sweep117 and sweep118 sockread with a socket that is shut, unbound or
 *              not connected, x64 = x86)
 *   fionread   an empty datagram at the head of the queue counts as 1 (LOGIC-7; sweep86 fuzz.ws2_udp_ov.001, 030, 092), a reset
 *              that waits is not lost
 *   idle       FIONREAD on a socket without data is one system call (tests/net_state_wakes.sh counts them)
 *   connect    AF_UNSPEC and IPv4-mapped targets, the peer and the port afterwards (LOGIC-11; sweep86 fuzz.ws2_udp_ov)
 *   waiter     a thread ended while its recv waits behind an overlapped one, or in CancelIoEx while operations finish: the socket
 *              goes on, and no later completion makes a system call for it (WT-2; tests/net_state_wakes.sh counts them)
 *   watch      GetWriteWatch names the pages recv wrote (W13-5; sweep202 buffer.write_watch.recv)
 *   badpage    a TCP receive into a page it cannot write ends the connection: 10053 from then on, 10054 for the peer, and a guard
 *              page loses its guard (sweep202 buffer.guard_page.recv; own-tests test_dplayx_ws2_1434.c:252, 257, 259, 274, 276)
 *   partly     a buffer is only looked at as far as data waits for it (F1)
 *   rules      every kind of bad page, for TCP, AF_UNIX and UDP, with data waiting and without (run 18 sweep216 badpage_*,
 *              x64 = x86)
 *   locked     the pages of a pending receive lose their rights or are freed; more than 16 buffers (NETST-20, NETST-25)
 *   waitall    MSG_WAITALL when SO_RCVTIMEO runs out, and ReadFile, which SO_RCVTIMEO does not end (run 18 sweep216 waitall.*,
 *              filesock.*, x64 = x86)
 *   null       a NULL buffer with a length is such a page (sweep162 arrays.*, arrays_overlapped.* NULL_buffer_length_5)
 *   fresh      memory that the program may write and the host not before a first touch: no receive fails, no datagram is lost, and
 *              sends take their data from it
 *   limit      SO_RCVTIMEO counts for the whole call, however often it is woken
 *   send       SO_SNDTIMEO: a send that gets on delivers everything, a send that does not ends; TransmitFile and WriteFile do not
 *              know it (push 19 sweep217 sendlimit.*, x64 = x86)
 * No argument: all parts. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <mswsock.h>
#include <windows.h>
#define PSAPI_VERSION 2   /* (QueryWorkingSetEx of kernel32) */
#include <psapi.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { int w_ = WSAGetLastError(); g_fail++; printf("FAIL line %d: %s (error %d): ", __LINE__, #c, w_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define FAILS(call, code) do { WSASetLastError(0); int r_ = (int)(call), e_ = WSAGetLastError(); if (r_ != SOCKET_ERROR || e_ != (code)) { g_fail++; printf("FAIL line %d: %s: %d, error %d, not %s\n", __LINE__, #call, r_, e_, #code); fflush(stdout); } } while (0)

static struct sockaddr_in loop4(USHORT port)
{
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = port;
    return a;
}
static USHORT port_of(SOCKET s)
{
    struct sockaddr_in6 a = { 0 }; int n = sizeof a;   /* (sin_port and sin6_port lie at the same place) */
    return getsockname(s, (struct sockaddr *)&a, &n) ? 0 : a.sin6_port;
}
static void tcp_pair_of(SOCKET *c, SOCKET *s, DWORD flags)   /* flags 0: *c is a synchronous file object */
{
    struct sockaddr_in a = loop4(0);
    int one = 1;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 4), "listener");
    a = loop4(port_of(l));
    *c = WSASocketW(AF_INET, SOCK_STREAM, 0, NULL, 0, flags);
    CHECK(!connect(*c, (struct sockaddr *)&a, sizeof a), "connect");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "accept");
    setsockopt(*c, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    setsockopt(*s, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    closesocket(l);
}
static void tcp_pair(SOCKET *c, SOCKET *s) { tcp_pair_of(c, s, WSA_FLAG_OVERLAPPED); }
static SOCKET udp4(void)
{
    struct sockaddr_in a = loop4(0);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a), "bind");
    return s;
}
static void unix_pair(SOCKET *c, SOCKET *s)
{
    struct sockaddr_un un = { AF_UNIX }; char dir[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) && snprintf(un.sun_path, sizeof un.sun_path, "%snet_state.sock", dir) > 0, "GetTempPath");
    DeleteFileA(un.sun_path);
    SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0); *c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(!bind(l, (struct sockaddr *)&un, sizeof un) && !listen(l, 1) && !connect(*c, (struct sockaddr *)&un, sizeof un), "AF_UNIX");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "accept");
    closesocket(l); DeleteFileA(un.sun_path);
}
static void udp_pair(SOCKET *c, SOCKET *s)   /* *s sends to *c */
{
    *c = udp4(); *s = udp4();
    struct sockaddr_in a = loop4(port_of(*c));
    CHECK(!connect(*s, (struct sockaddr *)&a, sizeof a), "connect");
}
static SHORT poll_now(SOCKET s, int ms, SHORT events)
{
    WSAPOLLFD p = { s, events, 0 };
    return WSAPoll(&p, 1, ms) < 0 ? -1 : p.revents;
}

static void part_timeout(void)
{
    SOCKET c, s; char b[8]; DWORD ms = 20, got, fl; WSABUF wb = { sizeof b, b };
    WSAOVERLAPPED ov = { 0 };
    for (int i = 0; i < 3; i++) {   /* the call that runs out of time: recv, recvfrom, WSARecv */
        tcp_pair(&c, &s);
        CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms), "SO_RCVTIMEO");
        if (i == 0) FAILS(recv(c, b, sizeof b, 0), WSAETIMEDOUT);
        else if (i == 1) FAILS(recvfrom(c, b, sizeof b, 0, NULL, NULL), WSAETIMEDOUT);
        else { fl = 0; FAILS(WSARecv(c, &wb, 1, &got, &fl, NULL, NULL), WSAETIMEDOUT); }
        SHORT re = poll_now(c, 0, POLLRDNORM | POLLWRNORM);
        CHECK(re == POLLWRNORM, "call %d: WSAPoll after a timeout: %#x", i, re);
        CHECK(send(s, "abc", 3, 0) == 3 && recv(c, b, sizeof b, 0) == 3 && !memcmp(b, "abc", 3), "data after a timeout");
        FAILS(recv(c, b, sizeof b, 0), WSAETIMEDOUT);
        if (i < 2) {
            CHECK(!shutdown(s, SD_SEND), "shutdown");
            re = poll_now(c, 1000, POLLRDNORM);
            CHECK(re & POLLRDNORM || re & POLLHUP, "the end does not show: %#x", re);
            CHECK(!(re & POLLERR), "call %d: WSAPoll at the peer's end: %#x", i, re);
        }
        if (i == 0) for (int k = 0; k < 2; k++) CHECK(recv(c, b, sizeof b, 0) == 0, "end of stream after a timeout");
        else if (i == 1) {
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); fl = 0; got = 9;
            int r = WSARecv(c, &wb, 1, NULL, &fl, &ov, NULL);
            CHECK(r == 0 || WSAGetLastError() == WSA_IO_PENDING, "overlapped WSARecv at the end of stream");
            CHECK(WSAGetOverlappedResult(c, &ov, &got, TRUE, &fl) && !got, "overlapped end of stream: %lu bytes", got);
            CloseHandle(ov.hEvent);
        } else {   /* what the peer does to the connection is still remembered */
            struct linger lg = { 1, 0 };
            setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg);
            closesocket(s); s = INVALID_SOCKET;
            re = poll_now(c, 1000, POLLRDNORM);
            CHECK(re & POLLERR && re & POLLHUP, "WSAPoll after a reset: %#x", re);
            FAILS(recv(c, b, sizeof b, 0), WSAECONNRESET);
            CHECK(poll_now(c, 0, POLLRDNORM) & POLLERR, "the reset is forgotten");
        }
        closesocket(c);
        if (s != INVALID_SOCKET) closesocket(s);
    }
}

static u_long avail(SOCKET s) { u_long n = 0xDEAD; CHECK(!ioctlsocket(s, FIONREAD, &n), "FIONREAD"); return n; }
static void queued(SOCKET s, u_long n)   /* waits until n bytes are there: a receive that has to wait marks nothing */
{
    for (int i = 0; i < 2000 && avail(s) < n; i++) Sleep(1);
}

static LONG afd_recv(SOCKET s)   /* IOCTL_AFD_RECV, what WSARecv is made of */
{
    typedef LONG (WINAPI *ioctl_fn)(HANDLE, HANDLE, void *, void *, void *, ULONG, void *, ULONG, void *, ULONG);
    ioctl_fn ioctl_ = (ioctl_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtDeviceIoControlFile");
    static char b[16]; WSABUF wb = { sizeof b, b }; static ULONG_PTR io[2];
    struct { WSABUF *bufs; ULONG n, afd, tdi; } p = { &wb, 1, 2, 0x20 };
    return ioctl_((HANDLE)s, NULL, NULL, NULL, io, 0x12017, &p, sizeof p, NULL, 0);
}
enum { RD, RD_OV, RD_EX, RECV, WSARECV_OV, WR, CALLS };   /* the calls of sweep117 sockread */
struct call { SOCKET s; int what, r; DWORD err, n; OVERLAPPED ov; char b[64]; };
static void CALLBACK no_routine(DWORD e, DWORD n, OVERLAPPED *o) { (void)e; (void)n; (void)o; g_fail++; printf("FAIL: a completion routine ran\n"); }
static DWORD WINAPI call_thread(void *arg)
{
    struct call *c = arg; WSABUF wb = { sizeof c->b, c->b }; DWORD fl = 0;
    SetLastError(0);
    switch (c->what) {
    case RD: c->r = ReadFile((HANDLE)c->s, c->b, sizeof c->b, &c->n, NULL); break;
    case RD_OV: c->r = ReadFile((HANDLE)c->s, c->b, sizeof c->b, &c->n, &c->ov); break;
    case RD_EX: c->r = ReadFileEx((HANDLE)c->s, c->b, sizeof c->b, &c->ov, no_routine); break;
    case RECV: c->r = recv(c->s, c->b, sizeof c->b, 0); break;
    case WSARECV_OV: c->r = WSARecv(c->s, &wb, 1, &c->n, &fl, &c->ov, NULL); break;
    case WR: c->r = WriteFile((HANDLE)c->s, c->b, 1, &c->n, NULL); break;
    }
    c->err = GetLastError();
    SleepEx(0, TRUE);
    return 0;
}
/* err 0: it succeeds. On a thread of its own: some of these calls never came back (bug) */
static void one_call(const char *kind, const char *state, SOCKET s, int what, DWORD err)
{
    static const char *const name[] = { "ReadFile", "ReadFile with OVERLAPPED", "ReadFileEx", "recv", "WSARecv with OVERLAPPED", "WriteFile" };
    struct call *c = calloc(1, sizeof *c); BOOL file = what != RECV && what != WSARECV_OV;
    c->s = s; c->what = what; c->n = 0x5555;
    HANDLE t = CreateThread(NULL, 0, call_thread, c, 0, NULL);
    if (WaitForSingleObject(t, 1000)) { g_fail++; printf("FAIL %s, %s: %s does not return\n", kind, state, name[what]); fflush(stdout); TerminateThread(t, 0); WaitForSingleObject(t, 1000); CloseHandle(t); return; }
    int r = file ? !err : err ? SOCKET_ERROR : 0; DWORD n = what == WR && !err ? 1 : what == RD || what == RD_OV || what == WR ? 0 : 0x5555;
    if (!!c->r != !!r || c->err != err || c->n != n || ((what == RD_OV || what == WSARECV_OV) && c->ov.Internal != STATUS_PENDING)) {
        g_fail++; printf("FAIL %s, %s: %s: %d, error %lu, not %lu, count %lx, Internal %lx\n", kind, state, name[what], c->r, c->err, err, c->n, (unsigned long)c->ov.Internal); fflush(stdout);
    }
    CloseHandle(t); free(c);
}
static DWORD routine_err, routine_runs;
static void CALLBACK note_err(DWORD e, DWORD n, OVERLAPPED *o) { (void)n; (void)o; routine_err = e; routine_runs++; }
static void CALLBACK note_wsa(DWORD e, DWORD n, WSAOVERLAPPED *o, DWORD fl) { (void)fl; note_err(e, n, o); }
static void part_readfile(void)
{
    static const struct { const char *name; DWORD file, sock, write; } st[] = {
        { "tcp not connected", ERROR_UNEXP_NET_ERR, WSAENOTCONN, ERROR_UNEXP_NET_ERR }, { "tcp bound", ERROR_UNEXP_NET_ERR, WSAENOTCONN, ERROR_UNEXP_NET_ERR },
        { "tcp listening", ERROR_UNEXP_NET_ERR, WSAENOTCONN, ERROR_UNEXP_NET_ERR }, { "tcp after SD_RECEIVE", ERROR_PIPE_NOT_CONNECTED, WSAESHUTDOWN, 0 },
        { "tcp after SD_RECEIVE with data waiting", ERROR_NETNAME_DELETED, WSAECONNABORTED, ERROR_NETNAME_DELETED }, { "udp unbound", ERROR_INVALID_PARAMETER, WSAEINVAL, ERROR_UNEXP_NET_ERR },
        { "udp bound after SD_RECEIVE", ERROR_PIPE_NOT_CONNECTED, WSAESHUTDOWN, ERROR_UNEXP_NET_ERR }, { "udp unbound after SD_RECEIVE", ERROR_INVALID_PARAMETER, WSAEINVAL, ERROR_UNEXP_NET_ERR } };
    struct sockaddr_in a = loop4(0);
    for (int plain = 0; plain < 2; plain++) for (int i = 0; i < 8; i++) for (int k = 0; k < CALLS; k++) {
        SOCKET c, s = INVALID_SOCKET;
        if (i == 3 || i == 4) tcp_pair_of(&c, &s, plain ? 0 : WSA_FLAG_OVERLAPPED);
        else c = WSASocketW(AF_INET, i < 5 ? SOCK_STREAM : SOCK_DGRAM, 0, NULL, 0, plain ? 0 : WSA_FLAG_OVERLAPPED);
        if (i == 1 || i == 2 || i == 6) CHECK(!bind(c, (struct sockaddr *)&a, sizeof a), "bind");
        if (i == 2) CHECK(!listen(c, 1), "listen");
        if (i == 4) { CHECK(send(s, "data", 4, 0) == 4, "send"); queued(c, 4); }
        if (i == 3 || i == 4 || i >= 6) CHECK(!shutdown(c, SD_RECEIVE), "shutdown");
        /* without an OVERLAPPED a file object made for overlapped I/O takes nothing at all */
        one_call(plain ? "plain socket" : "overlapped socket", st[i].name, c, k, !plain && (k == RD || k == WR) ? ERROR_INVALID_PARAMETER : k == WR ? st[i].write : k == RECV || k == WSARECV_OV ? st[i].sock : st[i].file);
        if (!k && i >= 3) {   /* the statuses behind the codes above */
            static const LONG afd[] = { 0xC00000B0, 0xC000013B, 0xC000000D, 0xC00000B0, 0xC000000D };
            LONG got = afd_recv(c);
            CHECK(got == afd[i - 3], "%s: IOCTL_AFD_RECV %lx, not %lx", st[i].name, got, afd[i - 3]);
        }
        closesocket(c); if (s != INVALID_SOCKET) closesocket(s);
    }
    SOCKET c, s, u = WSASocketW(AF_INET, SOCK_DGRAM, 0, NULL, 0, 0); char b[4]; DWORD n = 0;
    tcp_pair(&c, &s);
    CHECK(!shutdown(c, SD_SEND), "shutdown");
    one_call("overlapped socket", "tcp after SD_SEND", c, WR, ERROR_INVALID_PARAMETER);
    closesocket(c); closesocket(s);
    tcp_pair_of(&c, &s, 0);
    CHECK(!shutdown(c, SD_SEND), "shutdown");
    one_call("plain socket", "tcp after SD_SEND", c, WR, ERROR_PIPE_NOT_CONNECTED);
    closesocket(c); closesocket(s);
    /* bound, or open: it reads */
    CHECK(!bind(u, (struct sockaddr *)&a, sizeof a), "bind");
    a = loop4(port_of(u));
    CHECK(sendto(u, "xyz", 3, 0, (struct sockaddr *)&a, sizeof a) == 3 && ReadFile((HANDLE)u, b, sizeof b, &n, NULL) && n == 3, "ReadFile of a datagram: %lu", n);
    /* a datagram that does not fit is no success (as a message pipe; not recorded for a socket) */
    CHECK(sendto(u, "12345678", 8, 0, (struct sockaddr *)&a, sizeof a) == 8, "sendto"); SetLastError(0);
    CHECK(!ReadFile((HANDLE)u, b, sizeof b, &n, NULL) && GetLastError() == ERROR_MORE_DATA && n == 4 && !memcmp(b, "1234", 4), "ReadFile of a part of a datagram: %lu", n);
    closesocket(u);
    /* the routine of a ReadFileEx gets a code of the file calls, the one of WSARecv a Winsock code: both are pending when the
     * connection is reset */
    for (int ex = 0; ex < 2; ex++) {
        OVERLAPPED ov = { 0 }; struct linger hard = { 1, 0 }; WSABUF wb = { sizeof b, b }; DWORD fl = 0;
        tcp_pair(&c, &s); routine_runs = 0;
        CHECK(ex ? ReadFileEx((HANDLE)c, b, sizeof b, &ov, note_err) : WSARecv(c, &wb, 1, &n, &fl, &ov, note_wsa) && WSAGetLastError() == WSA_IO_PENDING, "a pending receive");
        setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&hard, sizeof hard); closesocket(s);
        SleepEx(1000, TRUE);
        CHECK(routine_runs == 1 && routine_err == (ex ? ERROR_NETNAME_DELETED : WSAECONNRESET), "the routine of a %s: %lu, error %lu", ex ? "ReadFileEx" : "WSARecv", routine_runs, routine_err);
        closesocket(c);
    }
    /* an AF_UNIX socket from socket() takes a ReadFile without an OVERLAPPED (sweep162 closesocket_during.ReadFile_unix waits) */
    unix_pair(&c, &s);
    CHECK(send(s, "unix", 4, 0) == 4 && ReadFile((HANDLE)c, b, 4, &n, NULL) && n == 4 && !memcmp(b, "unix", 4), "ReadFile of an AF_UNIX socket: %lu", n);
    closesocket(c); closesocket(s);
}

static void part_fionread(void)
{
    SOCKET u = udp4(), t = udp4();
    struct sockaddr_in a = loop4(port_of(u)); char b[8]; int reads = 0, bytes = 0;
    CHECK(avail(u) == 0, "nothing sent yet");
    CHECK(sendto(t, "", 0, 0, (struct sockaddr *)&a, sizeof a) == 0 && sendto(t, "xyz", 3, 0, (struct sockaddr *)&a, sizeof a) == 3, "sendto");
    CHECK(poll_now(u, 1000, POLLRDNORM) == POLLRDNORM, "no datagram");
    /* Win11 26100 (sweep279 SOCK-Q1): FIONREAD sums queued UDP datagrams: [0, 3] -> 3 (lone [0] -> 1 below) */
    CHECK(avail(u) == 3, "empty + 3-byte datagrams wait: %lu", avail(u));
    while (reads < 5 && avail(u)) { int n = recv(u, b, sizeof b, 0); CHECK(n >= 0, "recv"); reads++; bytes += n; }
    CHECK(reads == 2 && bytes == 3, "%d datagrams, %d bytes", reads, bytes);
    CHECK(avail(u) == 0, "all read");
    CHECK(!shutdown(u, SD_RECEIVE) && avail(u) == 0, "shut down, nothing there");
    closesocket(u); closesocket(t);
    /* nobody is at the port: the answer waits in the socket, and looking for data must not take it */
    u = udp4(); t = udp4(); a = loop4(port_of(t)); u_long nb = 1;
    closesocket(t);
    CHECK(sendto(u, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == 1, "sendto"); Sleep(20);
    CHECK(avail(u) == 0 && avail(u) == 0 && !ioctlsocket(u, FIONBIO, &nb), "a reset is no data");
    FAILS(recv(u, b, sizeof b, 0), WSAECONNRESET);
    FAILS(recv(u, b, sizeof b, 0), WSAEWOULDBLOCK);
    CHECK(sendto(u, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == 1, "sendto"); Sleep(20);
    a = loop4(port_of(u)); t = udp4();
    CHECK(sendto(t, "", 0, 0, (struct sockaddr *)&a, sizeof a) == 0, "sendto"); Sleep(20);
    CHECK(avail(u) == 1, "an empty datagram behind a reset: %lu", avail(u));
    closesocket(u); closesocket(t);
}
static void part_idle(void)
{
    SOCKET u = udp4();
    for (int i = 0; i < 1000; i++) if (avail(u)) { CHECK(0, "data"); break; }
    closesocket(u);
}

static int peer_port(SOCKET s)   /* -1: WSAENOTCONN */
{
    struct sockaddr_in6 a = { 0 }; int n = sizeof a;
    if (!getpeername(s, (struct sockaddr *)&a, &n)) return a.sin6_port;
    CHECK(WSAGetLastError() == WSAENOTCONN, "getpeername");
    return -1;
}
static void part_connect(void)
{
    struct sockaddr_in none = { 0 }, a; SOCKET c, s, u = udp4(), v = udp4(); char b[4]; USHORT port = port_of(u);
    tcp_pair(&c, &s);
    FAILS(connect(c, (struct sockaddr *)&none, sizeof none), WSAEISCONN);
    CHECK(send(c, "a", 1, 0) == 1 && recv(s, b, 1, 0) == 1, "the connection is untouched");
    closesocket(c); closesocket(s);

    FAILS(connect(u, (struct sockaddr *)&none, sizeof none), WSAEAFNOSUPPORT);
    CHECK(peer_port(u) == -1, "a peer");
    a = loop4(port_of(v));
    CHECK(!connect(u, (struct sockaddr *)&a, sizeof a) && peer_port(u) == a.sin_port, "connect");
    CHECK(!connect(u, (struct sockaddr *)&none, sizeof none) && peer_port(u) == -1, "take the peer back");
    CHECK(port && port_of(u) == port, "the port was %u and is %u", ntohs(port), ntohs(port_of(u)));
    a = loop4(port);
    CHECK(sendto(v, "hi", 2, 0, (struct sockaddr *)&a, sizeof a) == 2 && poll_now(u, 1000, POLLRDNORM) == POLLRDNORM, "a datagram to the old port");
    FAILS(connect(u, (struct sockaddr *)&none, sizeof none), WSAEAFNOSUPPORT);
    a = loop4(0);
    CHECK(!connect(u, (struct sockaddr *)&a, sizeof a) && peer_port(u) == 0, "connected to port 0: peer %d", peer_port(u));
    CHECK(!connect(u, (struct sockaddr *)&none, sizeof none) && peer_port(u) == -1 && port_of(u) == port, "port %u", ntohs(port_of(u)));
    /* the any address is nobody's (sweep111 bcast.sendto.*.0.0.0.0; sweep209 wave_879 lines 214 and 217) */
    a = loop4(port_of(v)); a.sin_addr.s_addr = 0;
    WSABUF wb = { 2, "hi" }; DWORD got; WSAOVERLAPPED ov = { 0 }; u_long nb = 1;
    for (int i = 0; i < 2; i++) {
        SOCKET x = i ? v : socket(AF_INET, SOCK_DGRAM, 0);
        FAILS(sendto(x, "hi", 2, 0, (struct sockaddr *)&a, sizeof a), WSAEADDRNOTAVAIL);
        FAILS(WSASendTo(x, &wb, 1, &got, 0, (struct sockaddr *)&a, sizeof a, NULL, NULL), WSAEADDRNOTAVAIL);
        FAILS(WSASendTo(x, &wb, 1, &got, 0, (struct sockaddr *)&a, sizeof a, &ov, NULL), WSAEADDRNOTAVAIL);
        if (!i) closesocket(x);
    }
    ioctlsocket(v, FIONBIO, &nb);
    FAILS(recv(v, b, sizeof b, 0), WSAEWOULDBLOCK);
    closesocket(u); closesocket(v);

    struct sockaddr_in6 me = { 0 }, none6 = { 0 }, mapped = { 0 };
    me.sin6_family = mapped.sin6_family = AF_INET6;
    me.sin6_addr.s6_addr[15] = 1;
    mapped.sin6_port = htons(9); mapped.sin6_addr.s6_addr[10] = mapped.sin6_addr.s6_addr[11] = 0xFF;
    mapped.sin6_addr.s6_addr[12] = 127; mapped.sin6_addr.s6_addr[15] = 1;
    u = socket(AF_INET6, SOCK_DGRAM, 0);
    if (u == INVALID_SOCKET || bind(u, (struct sockaddr *)&me, sizeof me)) { printf("(no IPv6 here)\n"); closesocket(u); return; }
    me.sin6_port = port_of(u);
    FAILS(connect(u, (struct sockaddr *)&none6, sizeof none6), WSAEAFNOSUPPORT);
    FAILS(connect(u, (struct sockaddr *)&mapped, sizeof mapped), WSAEADDRNOTAVAIL);
    CHECK(peer_port(u) == -1, "a peer");
    for (int i = 0; i < 2; i++) {
        CHECK(!connect(u, (struct sockaddr *)&me, sizeof me) && peer_port(u) == me.sin6_port, "round %d: connected to itself, peer %d", i, peer_port(u));
        FAILS(connect(u, (struct sockaddr *)&mapped, sizeof mapped), WSAEADDRNOTAVAIL);
        CHECK(peer_port(u) == me.sin6_port, "a failed connect keeps the peer");
        CHECK(!connect(u, (struct sockaddr *)&none6, sizeof none6) && peer_port(u) == -1 && port_of(u) == me.sin6_port, "port %u", ntohs(port_of(u)));
    }
    closesocket(u);
}

struct reader { SOCKET s; HANDLE in; int n; char b[2]; };
static DWORD WINAPI reader_thread(void *arg)
{
    struct reader *r = arg;
    SetEvent(r->in);
    r->n = recv(r->s, r->b, 1, 0);
    return 0;
}
static DWORD WINAPI cancel_thread(void *arg)
{
    for (;;) CancelIoEx((HANDLE)(SOCKET)arg, NULL);   /* returns only when no operation of the process is just finishing */
}
static void end_in_cancel(void)
{
    enum { N = 8000 };
    static WSAOVERLAPPED ov[N]; static char b[N]; static char src[N]; DWORD fl, got; SOCKET c, s, u = udp4();
    tcp_pair(&c, &s);
    memset(ov, 0, sizeof ov); memset(src, 'x', sizeof src);
    for (int i = 0; i < N; i++) {
        WSABUF wb = { 1, b + i }; fl = 0;
        CHECK(WSARecv(c, &wb, 1, NULL, &fl, &ov[i], NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv %d", i);
        if (g_fail) return;
    }
    HANDLE t = CreateThread(NULL, 0, cancel_thread, (void *)u, 0, NULL);
    CHECK(send(s, src, N, 0) == N, "send");   /* all of them finish in one go */
    for (ULONGLONG t0 = GetTickCount64(); *(volatile ULONG_PTR *)&ov[N / 8].Internal == STATUS_PENDING && GetTickCount64() - t0 < 2000; ) YieldProcessor();
    CHECK(TerminateThread(t, 0) && !WaitForSingleObject(t, 2000), "TerminateThread");
    CloseHandle(t);
    CHECK(WSAGetOverlappedResult(c, &ov[N - 1], &got, TRUE, &fl) && got == 1 && b[N - 1] == 'x', "the last one");
    closesocket(c); closesocket(s); closesocket(u);
}
static void part_waiter(void)
{
    end_in_cancel();
    SOCKET c, s; char b[1]; WSABUF wb = { 1, b }; DWORD fl, got; WSAOVERLAPPED ov = { 0 };
    static struct reader dead, r;
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    tcp_pair(&c, &s);
    dead.s = r.s = c; dead.in = r.in = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 300; i++) {
        fl = 0;
        CHECK(WSARecv(c, &wb, 1, NULL, &fl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "round %d: WSARecv", i);
        HANDLE t = NULL;
        if (i < 2) {   /* its recv waits until the overlapped one is done: ended there, then left to run */
            t = CreateThread(NULL, 0, reader_thread, i ? &r : &dead, 0, NULL);
            WaitForSingleObject(r.in, 2000);
            Sleep(10);
            if (i == 0) CHECK(TerminateThread(t, 0) && !WaitForSingleObject(t, 2000), "TerminateThread");
        }
        CHECK(send(s, "ab", i == 1 ? 2 : 1, 0) > 0, "send");
        CHECK(WSAGetOverlappedResult(c, &ov, &got, TRUE, &fl) && got == 1 && b[0] == 'a', "round %d: %lu bytes, %c", i, got, b[0]);
        if (i == 1) CHECK(!WaitForSingleObject(t, 2000) && r.n == 1 && r.b[0] == 'b', "the waiting recv: %d, %c", r.n, r.b[0]);
        if (t) CloseHandle(t);
        if (g_fail) break;
    }
    CloseHandle(ov.hEvent); CloseHandle(r.in);
    closesocket(c); closesocket(s);
}

static void part_watch(void)
{
    static char src[0x1800]; void *pg[16]; ULONG_PTR n; ULONG gran; SOCKET c, s, pc, ps, u = udp4(); DWORD got, fl;
    char *w = VirtualAlloc(NULL, 0x8000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!w) { CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc"); printf("(no write watch here)\n"); return; }
    tcp_pair(&c, &s); tcp_pair_of(&pc, &ps, 0);   /* (ReadFile without an OVERLAPPED) */
    struct sockaddr_in a = loop4(port_of(u));
    for (int i = 0; i < 6; i++) {
        WSABUF wb[2] = { { 0x1000, w + 0x2000 }, { 0x1000, w + 0x3000 } }; int r = 0;
        CHECK(!ResetWriteWatch(w, 0x8000), "ResetWriteWatch");
        if (i < 4) { CHECK(send(i == 3 ? ps : s, src, sizeof src, 0) == sizeof src, "send"); queued(i == 3 ? pc : c, sizeof src); }
        else { CHECK(sendto(u, src, sizeof src, 0, (struct sockaddr *)&a, sizeof a) == sizeof src, "sendto"); queued(u, sizeof src); }
        fl = 0; got = 0;
        switch (i) {
        case 0: r = recv(c, w + 0x2000, sizeof src, 0); break;
        case 1: r = recvfrom(c, w + 0x2000, sizeof src, 0, NULL, NULL); break;
        case 2: r = WSARecv(c, wb, 2, &got, &fl, NULL, NULL) ? -1 : (int)got; break;
        case 3: r = ReadFile((HANDLE)pc, w + 0x2000, sizeof src, &got, NULL) ? (int)got : -1; break;
        case 4: r = recv(u, w + 0x2000, sizeof src, 0); break;
        case 5: { WSAOVERLAPPED ov = { 0 }; r = WSARecv(u, wb, 2, &got, &fl, &ov, NULL) ? -1 : (int)got; break; }
        }
        CHECK(r == sizeof src, "call %d: %d", i, r);
        n = 16;
        CHECK(!GetWriteWatch(0, w, 0x8000, pg, &n, &gran) && n == 2 && pg[0] == w + 0x2000 && pg[1] == w + 0x3000, "call %d: %lu pages written", i, (unsigned long)n);
    }
    for (int i = 0; i < 4; i++) {   /* MSG_PEEK, and data that comes while a receive is pending, mark none (run 18 sweep216 watch.*) */
        SOCKET to = i & 1 ? u : c; WSABUF wb = { sizeof src, w + 0x2000 }; WSAOVERLAPPED ov = { 0 }; int r = 0; fl = 0; got = 0;
        CHECK(!ResetWriteWatch(w, 0x8000), "ResetWriteWatch");
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (i >= 2) CHECK(WSARecv(to, &wb, 1, &got, &fl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecv");
        CHECK((i & 1 ? sendto(u, src, sizeof src, 0, (struct sockaddr *)&a, sizeof a) : send(s, src, sizeof src, 0)) == sizeof src, "send");
        if (i >= 2) r = WSAGetOverlappedResult(to, &ov, &got, TRUE, &fl) ? (int)got : -1;
        else { queued(to, sizeof src); r = recv(to, w + 0x2000, sizeof src, MSG_PEEK); }
        n = 16;
        CHECK(r == sizeof src && !GetWriteWatch(0, w, 0x8000, pg, &n, &gran) && !n, "%s %s: %d, %lu pages written", i & 1 ? "UDP" : "TCP", i < 2 ? "MSG_PEEK" : "data later", r, (unsigned long)n);
        if (i < 2) CHECK(recv(to, src, sizeof src, 0) == sizeof src, "recv");
        CloseHandle(ov.hEvent);
    }
    closesocket(c); closesocket(s); closesocket(pc); closesocket(ps); closesocket(u);
    VirtualFree(w, 0, MEM_RELEASE);
}

static DWORD protection(void *p)
{
    MEMORY_BASIC_INFORMATION mi = { 0 };
    VirtualQuery(p, &mi, sizeof mi);
    return mi.Protect;
}
static void part_badpage(void)
{
    char good[16]; SOCKET c, s; DWORD old, fl, got; u_long nb = 1;
    for (int i = 0; i < 3; i++) {   /* a read-only page, one with a write watch, a guard page */
        char *b = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT | (i == 1 ? MEM_WRITE_WATCH : 0), PAGE_READWRITE);
        if (!b) { CHECK(i == 1 && GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc"); continue; }
        b[0] = 1;
        CHECK(VirtualProtect(b, 0x1000, i == 2 ? PAGE_READWRITE | PAGE_GUARD : PAGE_READONLY, &old), "VirtualProtect");
        tcp_pair(&c, &s);
        if (i < 2) {   /* nothing waits: nothing is written, and the connection goes on (not recorded) */
            ioctlsocket(c, FIONBIO, &nb);
            FAILS(recv(c, b, 8, 0), WSAEWOULDBLOCK);
            CHECK(send(s, "alive", 5, 0) == 5, "page %d: send", i); queued(c, 5);
            CHECK(recv(c, good, sizeof good, 0) == 5, "page %d: the connection after a receive that found nothing", i);
        }
        CHECK(send(s, "keepdata", 8, 0) == 8, "page %d: send", i); queued(c, 8);
        FAILS(recv(c, b, 8, 0), WSAECONNABORTED);
        ioctlsocket(c, FIONBIO, &nb);   /* (nothing below may wait on a connection that still lives) */
        CHECK(protection(b) == (i == 2 ? PAGE_READWRITE : PAGE_READONLY), "page %d: protection %#lx", i, protection(b));
        FAILS(recv(c, good, sizeof good, 0), WSAECONNABORTED);
        WSABUF wb = { sizeof good, good }; WSAOVERLAPPED ov = { 0 }; fl = 0;
        FAILS(WSARecv(c, &wb, 1, &got, &fl, NULL, NULL), WSAECONNABORTED);
        FAILS(WSARecv(c, &wb, 1, NULL, &fl, &ov, NULL), WSAECONNABORTED);
        FAILS(send(s, "x", 1, 0), WSAECONNRESET);
        closesocket(c); closesocket(s);
        if (i == 1) {   /* the peer has ended it and nothing waits: the end, as with any buffer (not recorded) */
            tcp_pair(&c, &s);
            closesocket(s);
            CHECK(poll_now(c, 1000, POLLRDNORM) & POLLHUP && recv(c, b, 8, 0) == 0, "the peer's end");
            closesocket(c);
        }
        VirtualFree(b, 0, MEM_RELEASE);
    }
    /* below the thread's stack Windows writes the data and moves the guard (sweep202 buffer.stack_guard_page.recv): it is never lost */
    tcp_pair(&c, &s);
    DWORD ms = 20; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    FAILS(recv(c, (char *)((NT_TIB *)NtCurrentTeb())->StackLimit - 0x1000, 8, 0), WSAETIMEDOUT);   /* (nothing waits: not recorded) */
    CHECK(send(s, "keepdata", 8, 0) == 8, "send"); queued(c, 8);
    CHECK(recv(c, (char *)((NT_TIB *)NtCurrentTeb())->StackLimit - 0x1000, 8, 0) == 8 || recv(c, good, 8, 0) == 8, "the data after a receive into the stack's guard page");
    closesocket(c); closesocket(s);
}

/* 10 bytes wait, the buffer's second page is read-only: nothing is written there */
static void part_partly(void)
{
    for (int i = 0; i < 4; i++) {   /* TCP and UDP, without and with a write watch */
        SOCKET c, s; DWORD old; char good[16]; u_long nb = 1; int r;
        char *b = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT | (i & 2 ? MEM_WRITE_WATCH : 0), PAGE_READWRITE);
        if (!b) { CHECK(i & 2 && GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc"); continue; }
        b[0] = 1;
        CHECK(VirtualProtect(b + 0x1000, 0x1000, PAGE_READONLY, &old), "VirtualProtect");
        if (i & 1) { c = udp4(); s = udp4(); struct sockaddr_in a = loop4(port_of(c)); CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect"); }
        else tcp_pair(&c, &s);
        ioctlsocket(c, FIONBIO, &nb);
        CHECK(send(s, "ten bytes.", 10, 0) == 10, "send"); queued(c, 10);
        r = recv(c, b, 0x2000, 0);
        CHECK(r == 10 && !memcmp(b, "ten bytes.", 10), "%d: recv %d", i, r);
        CHECK(send(s, "more", 4, 0) == 4, "send"); queued(c, 4);
        r = recv(c, good, sizeof good, 0);
        CHECK(r == 4 && !memcmp(good, "more", 4), "%d: afterwards %d", i, r);
        closesocket(c); closesocket(s); VirtualFree(b, 0, MEM_RELEASE);
    }
}
static void part_null(void)
{
    for (int i = 0; i < 8; i++) {
        SOCKET c, s; char good[8]; WSABUF wb = { 5, NULL }; DWORD got, fl = 0; WSAOVERLAPPED ov = { 0 }, *o = i & 1 ? &ov : NULL; int e = i & 4 ? WSAEFAULT : WSAECONNABORTED; u_long nb = 1;
        if (i & 4) { c = udp4(); s = udp4(); struct sockaddr_in a = loop4(port_of(c)); CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect"); }
        else tcp_pair(&c, &s);
        ioctlsocket(c, FIONBIO, &nb);
        CHECK(send(s, "hello", 5, 0) == 5, "send"); queued(c, 5);
        if (i & 2) FAILS(WSARecvFrom(c, &wb, 1, &got, &fl, NULL, NULL, o, NULL), e);
        else FAILS(WSARecv(c, &wb, 1, &got, &fl, o, NULL), e);
        if (!(i & 4)) { FAILS(recv(c, good, sizeof good, 0), WSAECONNABORTED); FAILS(send(s, "x", 1, 0), WSAECONNRESET); }
        closesocket(c); closesocket(s);
    }
}

/* A receive into memory that cannot be written. MSG_PEEK, and a call that would have to wait: the whole buffer counts, 10014, and
 * everything goes on. Else only the bytes that wait count: 10014 for a datagram, which stays, the end of both sides for a stream.
 * Nothing is written into the good part, and a guard page always loses its guard; a datagram arrives then. */
struct taker { SOCKET s; HANDLE in; char *b; int n, e; };
static DWORD WINAPI taker_thread(void *arg)
{
    struct taker *t = arg;
    SetEvent(t->in);
    t->n = recv(t->s, t->b, 16, 0); t->e = t->n < 0 ? WSAGetLastError() : 0;
    return 0;
}
static void CALLBACK set_event(ULONG_PTR e) { SetEvent((HANDLE)e); }
static void part_rules(void)
{
    static const char *const kn[] = { "TCP", "AF_UNIX", "UDP" }, *const mn[] = { "NOACCESS", "READONLY", "GUARD", "NULL", "4 bytes before NOACCESS", "enough room before READONLY" };
    static const char *const cn[] = { "recv", "recv MSG_PEEK", "WSARecv", "WSARecv with OVERLAPPED", "WSARecv of two buffers" };
    static const DWORD prot[] = { PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE | PAGE_GUARD, PAGE_READWRITE, PAGE_NOACCESS, PAGE_READONLY };
    for (int k = 0; k < 3; k++) for (int m = 0; m < 6; m++) for (int f = 0; f < 5; f++) for (int waits = 0; waits < 2; waits++) {
        SOCKET c, s; char first[4], good[16]; DWORD old, got = 0, fl = 0, ms = 20, len = m == 3 ? 5 : 16; u_long nb = 1; WSAOVERLAPPED ov = { 0 }; int r, e, want;
        if (f == 4 && m == 3) continue;   /* (not recorded) */
        char *pg = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *b = m == 3 ? NULL : pg + 0x1000 - (m == 4 ? 4 : m == 5 ? 10 : 0);
        memset(pg, '.', 0x1000);
        CHECK(VirtualProtect(pg + 0x1000, 0x1000, prot[m], &old), "VirtualProtect");
        if (k == 0) tcp_pair(&c, &s); else if (k == 1) unix_pair(&c, &s); else udp_pair(&c, &s);
        CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms), "setsockopt");
        if (waits) { CHECK(send(s, "0123456789", 10, 0) == 10, "send"); queued(c, 10); }
        WSABUF wb[2] = { { 4, first }, { len, b } };
        WSASetLastError(0);
        if (f < 2) r = recv(c, b, len, f ? MSG_PEEK : 0);
        else r = WSARecv(c, f == 4 ? wb : wb + 1, f == 4 ? 2 : 1, &got, &fl, f == 3 ? &ov : NULL, NULL) ? -1 : (int)got;
        e = r < 0 ? WSAGetLastError() : 0;
        if (e == WSA_IO_PENDING) { CancelIoEx((HANDLE)c, &ov); WSAGetOverlappedResult(c, &ov, &got, TRUE, &fl); }
        want = !waits || f == 1 ? WSAEFAULT : m == 5 || (k == 2 && m == 2) ? 0 : k == 2 ? WSAEFAULT : WSAECONNABORTED;
        BOOL clean = TRUE;
        if (want) for (int i = 0xF00; i < 0x1000; i++) clean &= pg[i] == '.';
        BOOL ok = e == want && (want || r == 10) && clean && (m != 2 || protection(pg + 0x1000) == PAGE_READWRITE);
        ioctlsocket(c, FIONBIO, &nb); ioctlsocket(s, FIONBIO, &nb);
        int next = 0, there = 0, back = 0;
        if (want == WSAECONNABORTED) {
            next = recv(c, good, sizeof good, 0) < 0 ? WSAGetLastError() : 0; there = send(s, "again", 5, 0) < 0 ? WSAGetLastError() : 0; back = send(c, "back", 4, 0) < 0 ? WSAGetLastError() : 0;
            ok &= next == WSAECONNABORTED && there == WSAECONNRESET && back == WSAECONNABORTED && recv(s, good, sizeof good, 0) == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET;
        } else if (want) {   /* everything is still there, or comes */
            if (!waits) there = send(s, "0123456789", 10, 0), queued(c, 10);
            next = recv(c, good, sizeof good, 0);
            ok &= next == 10 && !memcmp(good, "0123456789", 10);
        }
        if (!ok) { g_fail++; printf("FAIL %s, %s, %s, %s: %d, error %d, not %d%s, guard %d; next %d, peer %d, own send %d\n", kn[k], mn[m], cn[f], waits ? "data waits" : "nothing waits", r, e, want, clean ? "" : ", good part written", m == 2 && protection(pg + 0x1000) != PAGE_READWRITE, next, there, back); fflush(stdout); }
        closesocket(c); closesocket(s); VirtualFree(pg, 0, MEM_RELEASE);
    }
    /* a page that took data a moment ago, and a receive that cannot wait: of 20 buffers, or behind another one (not recorded so) */
    char *pg = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), good[4]; DWORD old, fl = 0, got; SOCKET c, s; WSABUF wb[20], one = { 1, good }; WSAOVERLAPPED ov = { 0 }, bad = { 0 };
    tcp_pair(&c, &s);
    CHECK(send(s, "a", 1, 0) == 1 && recv(c, pg, 8, 0) == 1, "recv");
    CHECK(VirtualProtect(pg, 0x1000, PAGE_READONLY, &old), "VirtualProtect");
    for (int i = 0; i < 20; i++) wb[i] = (WSABUF){ 1, i < 19 ? good : pg };
    FAILS(WSARecv(c, wb, 20, &got, &fl, &bad, NULL), WSAEFAULT);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    FAILS(WSARecv(c, &one, 1, &got, &fl, &ov, NULL), WSA_IO_PENDING);
    FAILS(WSARecv(c, &(WSABUF){ 8, pg }, 1, &got, &fl, &bad, NULL), WSAEFAULT);
    CHECK(send(s, "b", 1, 0) == 1 && WSAGetOverlappedResult(c, &ov, &got, TRUE, &fl) && got == 1, "the first receive");
    CHECK(send(s, "c", 1, 0) == 1, "send"); queued(c, 1);
    FAILS(recv(c, pg, 8, 0), WSAECONNABORTED);
    CloseHandle(ov.hEvent); closesocket(c); closesocket(s); VirtualFree(pg, 0, MEM_RELEASE);
    /* a page that took a datagram a moment ago is taken away and given back: the next datagram waits for it */
    pg = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    udp_pair(&c, &s);
    CHECK(send(s, "one", 3, 0) == 3 && recv(c, pg, 0x1000, 0) == 3 && send(s, "two", 3, 0) == 3, "UDP"); queued(c, 3);
    CHECK(VirtualProtect(pg, 0x1000, PAGE_NOACCESS, &old), "VirtualProtect");
    FAILS(recv(c, pg, 0x1000, 0), WSAEFAULT);
    CHECK(VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old), "VirtualProtect");
    CHECK(recv(c, pg, 0x1000, 0) == 3 && !memcmp(pg, "two", 3), "the datagram is lost, error %d", WSAGetLastError());
    VirtualFree(pg, 0, MEM_RELEASE);
    /* a datagram runs from a page of the working set into one that is not there, though the program may use it */
    static char big[0x1800]; memset(big, 'x', sizeof big);
    pg = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); pg[0] = pg[0x1000] = 1;
    CHECK(VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &old) && VirtualProtect(pg + 0x1000, 0x1000, PAGE_READWRITE, &old), "VirtualProtect");
    PSAPI_WORKING_SET_EX_INFORMATION ws[2] = { { pg }, { pg + 0x1000 } };
    CHECK(QueryWorkingSetEx(GetCurrentProcess(), ws, sizeof ws) && ws[0].VirtualAttributes.Valid && !ws[1].VirtualAttributes.Valid, "only the second page is out of the working set");
    CHECK(send(s, big, sizeof big, 0) == sizeof big && recv(c, pg, 0x2000, 0) == sizeof big && !memcmp(pg, big, sizeof big), "page not in the working set: error %d", WSAGetLastError());
    closesocket(c); closesocket(s); VirtualFree(pg, 0, MEM_RELEASE);
    /* an address where nothing is, the same rules (only NULL is recorded) */
    char *none = (char *)0x100; DWORD ms = 20;
    tcp_pair(&c, &s); setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    FAILS(recv(c, none, 8, 0), WSAEFAULT);
    CHECK(send(s, "data", 4, 0) == 4, "send"); queued(c, 4);
    FAILS(recv(c, none, 8, MSG_PEEK), WSAEFAULT);
    FAILS(recv(c, none, 8, 0), WSAECONNABORTED);
    closesocket(c); closesocket(s);
    /* The page of a receive that waits (a WSARecv with OVERLAPPED, a recv in another thread) goes away before the data comes: the
     * connection lives and no byte is lost. A pending WSARecv on TCP takes the data all the same, as Windows locks its pages (NETST-20, run20
     * sweep321 q1440.recv.waiting.*); for the others it is not recorded whether they do or end with 10014. */
    for (int way = 0; way < 2; way++) for (int k = 0; k < 3; k++) {
        char all[16] = "", what[32]; WSAEVENT ev = WSACreateEvent(); int n; u_long nb = 1; static struct taker tk; HANDLE t = NULL;
        sprintf(what, "%s %s", kn[k], way ? "recv" : "WSARecv");
        pg = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, way == 0, FALSE, NULL);
        if (k == 0) tcp_pair(&c, &s); else if (k == 1) unix_pair(&c, &s); else udp_pair(&c, &s);
        if (way) {
            tk = (struct taker){ c, ov.hEvent, pg };
            t = CreateThread(NULL, 0, taker_thread, &tk, 0, NULL);
            /* the APC runs only inside the wait of the recv; then a moment to sleep again */
            CHECK(!WaitForSingleObject(ov.hEvent, 3000) && QueueUserAPC(set_event, t, (ULONG_PTR)ov.hEvent) && !WaitForSingleObject(ov.hEvent, 3000), "%s: it waits", what);
            Sleep(10);
        } else {
            CHECK(!WSAEventSelect(c, ev, FD_READ | FD_CLOSE), "WSAEventSelect");
            FAILS(WSARecv(c, &(WSABUF){ 16, pg }, 1, NULL, &fl, &ov, NULL), WSA_IO_PENDING);
        }
        CHECK(VirtualProtect(pg, 0x1000, PAGE_NOACCESS, &old) && send(s, "0123456789", 10, 0) == 10, "%s: send", what);
        CHECK(!WaitForSingleObject(way ? t : ov.hEvent, 3000), "%s: the receive ends", what);
        BOOL took = way ? tk.n >= 0 : WSAGetOverlappedResult(c, &ov, &got, FALSE, &fl); int e = took ? 0 : way ? tk.e : WSAGetLastError();
        if (way) got = tk.n;
        VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old);
        if (took) memcpy(all, pg, n = (int)min(got, 16)); else { ioctlsocket(c, FIONBIO, &nb); n = recv(c, all, sizeof all, 0); }
        CHECK((took || ((way || k) && e == WSAEFAULT)) && n == 10 && !memcmp(all, "0123456789", 10), "%s, page gone: error %d, then %d bytes, error %d", what, e, n, WSAGetLastError());
        CHECK(send(s, "again", 5, 0) == 5, "%s: the peer sends", what); queued(c, 5);
        n = recv(c, all, sizeof all, 0); int back = k < 2 ? send(c, "back", 4, 0) : 4;
        CHECK(n == 5 && back == 4, "%s goes on: %d, own send %d, error %d", what, n, back, WSAGetLastError());
        if (t) CloseHandle(t);
        WSACloseEvent(ev); CloseHandle(ov.hEvent); closesocket(c); closesocket(s); VirtualFree(pg, 0, MEM_RELEASE);
    }
}

/* NETST-20, NETST-25: run20 sweep321 q1440.recv.waiting.*, .data_waits.WSARecv.overlapped.*, .no_data_yet.* */
static void part_locked(void)
{
    static const char *const cn[] = { "WSARecv", "WSARecv of 17 buffers", "ReadFile" }, *const gn[] = { "NOACCESS", "READONLY", "VirtualFree" };
    for (int f = 0; f < 3; f++) for (int g = 0; g < 3; g++) {
        SOCKET c, s; WSABUF wb[17]; WSAOVERLAPPED ov = { 0 }; DWORD old, got = 0, fl = 0; char b[4]; u_long nb = 1;
        char *pg = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *at = pg + 0x1000 - 4;   /* (over two pages) */
        tcp_pair(&c, &s);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 17; i++) wb[i] = f ? (WSABUF){ 1, at + i } : (WSABUF){ 17, at };
        if (f < 2) FAILS(WSARecv(c, wb, f ? 17 : 1, NULL, &fl, &ov, NULL), WSA_IO_PENDING);
        else CHECK(!ReadFile((HANDLE)c, at, 17, NULL, (OVERLAPPED *)&ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile: %lu", GetLastError());
        CHECK(g == 2 ? VirtualFree(pg, 0, MEM_RELEASE) : VirtualProtect(pg, 0x2000, g ? PAGE_READONLY : PAGE_NOACCESS, &old), "%s", gn[g]);
        CHECK(send(s, "0123456789", 10, 0) == 10 && !WaitForSingleObject(ov.hEvent, 3000), "%s, %s: it ends", cn[f], gn[g]);
        BOOL ok = WSAGetOverlappedResult(c, &ov, &got, FALSE, &fl); int e = ok ? 0 : WSAGetLastError();
        if (g < 2) VirtualProtect(pg, 0x2000, PAGE_READWRITE, &old);
        CHECK(ok && got == 10 && (g == 2 || !memcmp(at, "0123456789\0", 11)), "%s, %s: error %d, %lu bytes, %.10s", cn[f], gn[g], e, got, g < 2 ? at : "");
        ioctlsocket(c, FIONBIO, &nb);
        FAILS(recv(c, b, 4, 0), WSAEWOULDBLOCK);
        CHECK(send(s, "x", 1, 0) == 1, "send"); queued(c, 1);
        CHECK(recv(c, b, 4, 0) == 1 && *b == 'x', "%s, %s: one more byte", cn[f], gn[g]);
        CloseHandle(ov.hEvent); closesocket(c); closesocket(s); if (g < 2) VirtualFree(pg, 0, MEM_RELEASE);
    }
    /* a page that was bad before the call: 10053 with data there, 10014 without or with MSG_WAITALL or MSG_PEEK */
    for (int n = 1; n < 18; n += 16) for (int k = 0; k < 4; k++) for (int over = 0; over < 2; over++) {
        SOCKET c, s; WSABUF wb[17]; WSAOVERLAPPED ov = { 0 }; DWORD got = 0, fl = k == 2 ? MSG_WAITALL : k == 3 ? MSG_PEEK : 0; char b[16]; u_long nb = 1; int want = k == 1 ? WSAECONNABORTED : WSAEFAULT;
        char *pg = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (n == 17 && k > 1) continue;   /* (not recorded) */
        tcp_pair(&c, &s);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 17; i++) wb[i] = (WSABUF){ n == 1 ? 17 : 1, pg + i };
        if (k) { CHECK(send(s, "0123456789", 10, 0) == 10, "send"); queued(c, 10); }
        FAILS(WSARecv(c, wb, n, &got, &fl, over ? &ov : NULL, NULL), want);
        ioctlsocket(c, FIONBIO, &nb);
        if (k == 1) { FAILS(recv(c, b, 16, 0), WSAECONNABORTED); FAILS(send(s, "x", 1, 0), WSAECONNRESET); }
        else {
            if (!k) { CHECK(send(s, "0123456789", 10, 0) == 10, "send"); queued(c, 10); }
            int r = recv(c, b, 16, 0);
            CHECK(r == 10, "%d buffers, case %d, overlapped %d: then %d, error %d", n, k, over, r, WSAGetLastError());
        }
        CloseHandle(ov.hEvent); closesocket(c); closesocket(s); VirtualFree(pg, 0, MEM_RELEASE);
    }
}

struct limited { SOCKET s; int how; int r; DWORD err; char *b; int n; HANDLE file; };
enum { L_RECV, L_SEND, L_FILE, L_WRITE };
static DWORD WINAPI limited_thread(void *arg)
{
    struct limited *l = arg;
    WSASetLastError(0);
    if (l->how == L_WRITE) { DWORD n = 0; l->r = WriteFile((HANDLE)l->s, l->b, l->n, &n, NULL) && n == (DWORD)l->n; l->err = GetLastError(); return 0; }
    l->r = l->how == L_RECV ? recv(l->s, l->b, l->n, MSG_WAITALL) : l->how == L_SEND ? send(l->s, l->b, l->n, 0) : TransmitFile(l->s, l->file, 0, 0, NULL, NULL, 0);
    l->err = WSAGetLastError();
    return 0;
}
struct reading { HANDLE h; BOOL r; DWORD n, err; char b[16]; };
static DWORD WINAPI file_thread(void *arg)
{
    struct reading *f = arg;
    f->r = ReadFile(f->h, f->b, sizeof f->b, &f->n, NULL); f->err = GetLastError();
    return 0;
}
static void part_waitall(void)
{
    static const char *const cn[] = { "recv", "recvfrom", "WSARecv" }; SOCKET c, s; DWORD ms, got, fl; int r;
    for (int f = 0; f < 3; f++) for (int there = 0; there < 6; there += 5) {   /* nothing, or 5 of 10 bytes, and no more */
        char b[10]; WSABUF wb = { sizeof b, b }; u_long nb = 1;
        tcp_pair(&c, &s); ms = 40;
        CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms), "setsockopt");
        if (there) { CHECK(send(s, "01234", 5, 0) == 5, "send"); queued(c, 5); }
        memset(b, '.', sizeof b); fl = MSG_WAITALL; got = 77; WSASetLastError(0);
        r = f == 0 ? recv(c, b, sizeof b, MSG_WAITALL) : f == 1 ? recvfrom(c, b, sizeof b, MSG_WAITALL, NULL, NULL) : WSARecv(c, &wb, 1, &got, &fl, NULL, NULL);
        int e = WSAGetLastError();
        CHECK(r == (there ? 0 : -1) && e == (there ? 0 : WSAETIMEDOUT) && !memcmp(b, there ? "01234....." : "..........", 10), "%s with %d bytes: %d, error %d, %.10s", cn[f], there, r, e, b);
        if (f == 2) CHECK(got == (there ? 0u : 77u) && !fl, "WSARecv with %d bytes: count %lu, flags %lx", there, got, fl);
        ioctlsocket(c, FIONBIO, &nb);
        FAILS(recv(c, b, sizeof b, 0), WSAEWOULDBLOCK);   /* the 5 bytes are gone */
        CHECK(send(s, "again", 5, 0) == 5, "send"); queued(c, 5);
        CHECK(recv(c, b, sizeof b, 0) == 5 && !memcmp(b, "again", 5), "the connection afterwards");
        closesocket(c); closesocket(s);
    }
    /* bytes that come while it waits: then all count, and the limit does not start again */
    HANDLE t;
    for (int first = 0; first < 3; first += 2) {
        static char all[64]; u_long rest;
        tcp_pair(&c, &s); ms = 300;
        CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms) && send(s, "01", first, 0) == first, "setsockopt"); queued(c, first);
        struct limited l = { c, L_RECV, 0, 0, all, sizeof all };
        t = CreateThread(NULL, 0, limited_thread, &l, 0, NULL);
        for (int i = 0; i < 2; i++) { Sleep(10); CHECK(send(s, "01", 2, 0) == 2, "send"); }
        CHECK(!WaitForSingleObject(t, 3000), "the recv ends"); CloseHandle(t);
        rest = avail(c);
        CHECK(l.r > first && l.r + (int)rest == first + 4 && !l.err, "%d bytes and 4 later: %d, %lu left, error %lu", first, l.r, rest, l.err);
        closesocket(c); closesocket(s);
    }
    /* ReadFile on a synchronous socket does not know the limit */
    tcp_pair_of(&c, &s, 0); ms = 20;
    CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms), "setsockopt");
    struct reading f = { (HANDLE)c };
    t = CreateThread(NULL, 0, file_thread, &f, 0, NULL);
    CHECK(WaitForSingleObject(t, 120) == WAIT_TIMEOUT, "ReadFile ended: %d, error %lu", f.r, f.err);
    CHECK(send(s, "late", 4, 0) == 4 && !WaitForSingleObject(t, 2000) && f.r && f.n == 4, "ReadFile: %d, %lu bytes, error %lu", f.r, f.n, f.err);
    CloseHandle(t); closesocket(c); closesocket(s);
}

enum { MADE_READWRITE, WATCHED, OTHER_VIEW, KINDS };
static char *fresh(int kind, const char *text, int n)   /* two pages that hold text, writable, never touched as they are now (the sections stay until the end) */
{
    DWORD old;
    if (kind == OTHER_VIEW) {
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x10000, NULL);
        char *one = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0), *two = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(one && two && VirtualAlloc(one, 0x2000, MEM_COMMIT, PAGE_READWRITE), "a view");
        memcpy(one, text, n);
        return two;
    }
    char *b = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT | (kind == WATCHED ? MEM_WRITE_WATCH : 0), PAGE_READWRITE);
    if (!b) { CHECK(kind == WATCHED && GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc"); return NULL; }
    memcpy(b, text, n);
    CHECK(VirtualProtect(b, 0x2000, PAGE_NOACCESS, &old) && VirtualProtect(b, 0x2000, PAGE_READWRITE, &old), "VirtualProtect");
    return b;
}
static int begun(int r) { return r && WSAGetLastError() != WSA_IO_PENDING ? -WSAGetLastError() : 0; }
static int finished(SOCKET s, int r, WSAOVERLAPPED *ov)   /* r: of begun; bytes, or minus the error */
{
    DWORD n = 0, fl;
    if (r) return r;
    if (WaitForSingleObject(ov->hEvent, 1000)) return -1;
    return WSAGetOverlappedResult(s, ov, &n, FALSE, &fl) ? (int)n : -WSAGetLastError();
}
static void part_fresh(void)
{
    static const char *const how[] = { "recv", "recv MSG_PEEK", "recv MSG_WAITALL", "WSARecv, data waits", "WSARecv, data comes", "WSARecv MSG_WAITALL, data comes", "WSARecv MSG_PEEK, data comes", "AcceptEx, data comes" };
    static const char *const out[] = { "send", "send, not blocking", "WSASend with OVERLAPPED", "WSASend of 20 buffers with OVERLAPPED" };
    static char src[0x1800], none[0x1800]; WSAOVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < (int)sizeof src; i++) src[i] = (char)(i * 7 + 1);
    for (int kind = 0; kind < KINDS; kind++) for (int udp = 0; udp < 2; udp++) for (int k = 0; k < (udp ? 7 : 8); k++) {
        SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET, l = INVALID_SOCKET; int r = 0, n = sizeof src; char *b = fresh(kind, none, n); DWORD got, fl = k == 5 ? MSG_WAITALL : k == 6 ? MSG_PEEK : 0; WSABUF wb = { n, b }; BOOL later = k >= 4;
        if (!b) continue;
        struct sockaddr_in a = loop4(0);
        if (udp) { c = udp4(); s = udp4(); a = loop4(port_of(c)); CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect"); }
        else if (k < 7) tcp_pair(&c, &s);
        else {   /* the first data of a connection, and the two addresses behind it */
            l = socket(AF_INET, SOCK_STREAM, 0); c = socket(AF_INET, SOCK_STREAM, 0); s = socket(AF_INET, SOCK_STREAM, 0);
            CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 1), "listen"); a = loop4(port_of(l));
        }
        DWORD ms = 500; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);   /* (a lost datagram never comes) */
        if (!later) { CHECK(send(s, src, n, 0) == n, "send"); queued(c, n); }
        ResetEvent(ov.hEvent);
        if (k == 7) r = begun(!AcceptEx(l, c, b, n, 32, 32, &got, &ov));
        else if (k >= 3) r = begun(WSARecv(c, &wb, 1, &got, &fl, &ov, NULL));
        if (k == 7) CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect");
        if (later && !r) CHECK(send(s, src, n, 0) == n, "send");
        if (k >= 3) r = finished(k == 7 ? l : c, r, &ov);
        else if ((r = recv(c, b, n, k == 1 ? MSG_PEEK : k == 2 && !udp ? MSG_WAITALL : 0)) < 0) r = -WSAGetLastError();
        BOOL same = r == n && !memcmp(b, src, n);
        if (r != n || !same) { g_fail++; printf("FAIL %s, memory %d, %s: %d%s\n", udp ? "UDP" : "TCP", kind, how[k], r, r == n ? ", other bytes" : ""); fflush(stdout); }
        closesocket(c); closesocket(s); if (l != INVALID_SOCKET) closesocket(l);
        if (kind != OTHER_VIEW) VirtualFree(b, 0, MEM_RELEASE);
    }
    /* the other way */
    for (int kind = 0; kind < KINDS; kind++) for (int udp = 0; udp < 2; udp++) for (int k = 0; k < 4; k++) {
        SOCKET c, s; int r, n = sizeof src, got = 0; char *b = fresh(kind, src, n); static char in[sizeof src]; DWORD sent, ms = 500; WSABUF wb[20]; u_long nb = k == 1;
        if (!b) continue;
        if (udp) { c = udp4(); s = udp4(); struct sockaddr_in a = loop4(port_of(c)); CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect"); }
        else tcp_pair(&c, &s);
        ioctlsocket(s, FIONBIO, &nb);
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
        for (int i = 0; i < 20; i++) wb[i] = (WSABUF){ i < 19 ? 300 : n - 19 * 300, b + i * 300 };
        ResetEvent(ov.hEvent); memset(in, 0, sizeof in);
        if (k < 2) r = send(s, b, n, 0) < 0 ? -WSAGetLastError() : n;
        else r = finished(s, begun(k == 2 ? WSASend(s, &(WSABUF){ n, b }, 1, &sent, 0, &ov, NULL) : WSASend(s, wb, 20, &sent, 0, &ov, NULL)), &ov);
        if (r == n) while (got < n && (r = recv(c, in + got, n - got, 0)) > 0) got += r;
        if (got != n || memcmp(in, src, n)) { g_fail++; printf("FAIL %s, memory %d, %s: %d, %d bytes came\n", udp ? "UDP" : "TCP", kind, out[k], r, got); fflush(stdout); }
        closesocket(c); closesocket(s);
        if (kind != OTHER_VIEW) VirtualFree(b, 0, MEM_RELEASE);
    }
    CloseHandle(ov.hEvent);
}

/* A receive with a limit of 50 ms is woken every 5 ms, 100 times at most: it has to be over long before the wake-ups are. Only they
 * are counted. */
enum { LIMIT = 50, WAKES = 100 };
static void part_limit(void)
{
    static char big[WAKES + 1]; DWORD ms = LIMIT; SOCKET c, s; int i;
    tcp_pair(&c, &s);
    CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms), "setsockopt");
    struct limited l = { c, L_RECV, 0, 0, big, sizeof big };
    HANDLE t = CreateThread(NULL, 0, limited_thread, &l, 0, NULL);
    for (i = 0; i < WAKES && WaitForSingleObject(t, 5) == WAIT_TIMEOUT; i++) CHECK(send(s, "x", 1, 0) == 1, "send");
    CHECK(i < WAKES, "recv with a limit still ran after %d wake-ups", i);
    closesocket(s);   /* ends it in any case */
    CHECK(!WaitForSingleObject(t, 2000), "the thread ends");
    CloseHandle(t); closesocket(c);
}
/* The reader takes a little every 10 ms: the whole of it takes much longer than the limit, no single step does. A short count
 * without an error loses data in every program that does not look (Windows takes all of it at once: sweep217 sendlimit.send.*). */
static void part_send(void)
{
    enum { ALL = 4 << 20, STEP = 96 << 10 };
    static char big[ALL], part[STEP]; DWORD ms = 250, n; SOCKET c, s; int room = 64 << 10, one = 0; char path[MAX_PATH], dir[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) && GetTempFileNameA(dir, "net", 0, path), "a file name");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(WriteFile(f, big, ALL, &n, NULL) && n == ALL && !SetFilePointer(f, 0, NULL, FILE_BEGIN), "the file");
    for (int how = L_SEND; how <= L_FILE; how++) {
        tcp_pair(&c, &s);
        setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&room, sizeof room); setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&room, sizeof room);
        CHECK(!setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&ms, sizeof ms), "setsockopt");
        struct limited l = { c, how, 0, 0, big, ALL, f };
        ULONGLONG t0 = GetTickCount64();
        HANDLE t = CreateThread(NULL, 0, limited_thread, &l, 0, NULL);
        int got = 0, r;
        ms = 1000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms); ms = 250;
        while (got < ALL && (r = recv(s, part, sizeof part, 0)) > 0) { got += r; Sleep(10); }
        CHECK(!WaitForSingleObject(t, 5000), "the thread ends");
        CHECK(l.r == (how == L_SEND ? ALL : 1) && got == ALL, "%s: %d, error %lu, %d of %d bytes in %llu ms", how == L_SEND ? "send" : "TransmitFile", l.r, l.err, got, (int)ALL, GetTickCount64() - t0);
        CloseHandle(t); closesocket(c); closesocket(s);
    }
    /* the reader begins long after the limit (sendlimit.TransmitFile.reader_starts_after_400_ms; WriteFile is recorded only without a
     * reader, where it never comes back) */
    for (int how = L_FILE; how <= L_WRITE; how++) {
        tcp_pair_of(&c, &s, how == L_WRITE ? 0 : WSA_FLAG_OVERLAPPED); ms = 40; SetFilePointer(f, 0, NULL, FILE_BEGIN);
        setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&room, sizeof room); setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&room, sizeof room);
        CHECK(!setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&ms, sizeof ms), "setsockopt");
        struct limited l = { c, how, 0, 0, big, ALL, f };
        HANDLE t = CreateThread(NULL, 0, limited_thread, &l, 0, NULL);
        int got = 0, r;
        CHECK(WaitForSingleObject(t, 150) == WAIT_TIMEOUT, "%s ends without a reader: %d, error %lu", how == L_FILE ? "TransmitFile" : "WriteFile", l.r, l.err);
        ms = 1000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
        while (got < ALL && (r = recv(s, part, sizeof part, 0)) > 0) got += r;
        CHECK(!WaitForSingleObject(t, 5000), "the thread ends");
        CHECK(l.r == 1 && got == ALL, "%s, late reader: %d, error %lu, %d of %d bytes", how == L_FILE ? "TransmitFile" : "WriteFile", l.r, l.err, got, (int)ALL);
        CloseHandle(t); closesocket(c); closesocket(s);
    }
    CloseHandle(f);
    /* nobody reads: what fits goes, then the limit ends the call; when nothing fits any more it is an error */
    tcp_pair(&c, &s); ms = 50;
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&room, sizeof room); setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&room, sizeof room);
    CHECK(!setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&ms, sizeof ms), "setsockopt");
    for (int i = 0; i < 20 && one >= 0; i++) {
        struct limited l = { c, L_SEND, 0, 0, big, ALL };
        HANDLE t = CreateThread(NULL, 0, limited_thread, &l, 0, NULL);
        if (WaitForSingleObject(t, 3000)) { CHECK(0, "send %d does not end", i); closesocket(s); s = INVALID_SOCKET; WaitForSingleObject(t, 2000); }
        CloseHandle(t);
        one = l.r;
        if (one < 0) CHECK(l.err == WSAETIMEDOUT, "a send that wrote nothing: error %lu", l.err);
        if (s == INVALID_SOCKET) break;
    }
    CHECK(one == SOCKET_ERROR, "no send ran out of time");
    closesocket(c); if (s != INVALID_SOCKET) closesocket(s);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "timeout", part_timeout }, { "readfile", part_readfile }, { "fionread", part_fionread }, { "idle", part_idle },
        { "connect", part_connect }, { "waiter", part_waiter }, { "watch", part_watch },
        { "badpage", part_badpage }, { "partly", part_partly }, { "null", part_null }, { "rules", part_rules }, { "locked", part_locked }, { "waitall", part_waitall }, { "fresh", part_fresh },
        { "limit", part_limit }, { "send", part_send } };
    WSADATA wd;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wd), "WSAStartup");
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (argc > 1 && strcmp(argv[1], parts[i].name)) continue;
        int before = g_fail; ULONGLONG t0 = GetTickCount64();
        parts[i].fn();
        printf("%s: %s, %llu ms\n", parts[i].name, g_fail == before ? "ok" : "FAILED", GetTickCount64() - t0);
        fflush(stdout);
    }
    WSACleanup();
    printf(g_fail ? "TEST_NET_STATE_1440 FAILED %d\n" : "TEST_NET_STATE_1440 OK\n", g_fail);
    return g_fail != 0;
}
