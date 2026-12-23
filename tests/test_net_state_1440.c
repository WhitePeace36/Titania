/* Wave 1440: what a socket still knows after a call that ended early, over 127.0.0.1 and ::1 only.
 *   timeout    SO_RCVTIMEO ran out on a healthy connection: WSAPoll shows no error, the peer's orderly end is 0, its reset is
 *              still a reset (LOGIC-1; Win11 26100 p9.net.tcp.shutdown_sd_send_eof)
 *   readfile   ReadFile without OVERLAPPED after shutdown(SD_RECEIVE) and on an unbound UDP socket fails, as with one (F-T3)
 *   fionread   an empty datagram at the head of the queue counts as 1 (LOGIC-7; sweep86 fuzz.ws2_udp_ov.001, 030, 092)
 *   connect    AF_UNSPEC and IPv4-mapped targets, the peer and the port afterwards (LOGIC-11; sweep86 fuzz.ws2_udp_ov)
 *   waiter     a thread ended while its recv waits behind an overlapped one, or in CancelIoEx while operations finish: the socket
 *              goes on, and no later completion makes a system call for it (WT-2; tests/net_state_wakes.sh counts them)
 *   watch      GetWriteWatch names the pages recv wrote (W13-5; sweep202 buffer.write_watch.recv)
 *   badpage    a TCP receive into a page it cannot write ends the connection: 10053 from then on, 10054 for the peer, and a guard
 *              page loses its guard (sweep202 buffer.guard_page.recv; own-tests test_dplayx_ws2_1434.c:252, 257, 259, 274, 276)
 *   limit      SO_RCVTIMEO and SO_SNDTIMEO count for the whole call, however often it is woken
 * No argument: all parts. */
#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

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
static void tcp_pair(SOCKET *c, SOCKET *s)
{
    struct sockaddr_in a = loop4(0);
    int one = 1;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 4), "listener");
    a = loop4(port_of(l));
    *c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(*c, (struct sockaddr *)&a, sizeof a), "connect");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "accept");
    setsockopt(*c, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    setsockopt(*s, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    closesocket(l);
}
static SOCKET udp4(void)
{
    struct sockaddr_in a = loop4(0);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a), "bind");
    return s;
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

struct file_io { SOCKET s; BOOL write, ok; DWORD err, n; };
static DWORD WINAPI file_io_thread(void *arg)
{
    struct file_io *f = arg; char b[4] = "abc";
    SetLastError(0);
    f->ok = f->write ? WriteFile((HANDLE)f->s, b, 3, &f->n, NULL) : ReadFile((HANDLE)f->s, b, sizeof b, &f->n, NULL);
    f->err = GetLastError();
    return 0;
}
static void file_io(int line, SOCKET s, BOOL write, DWORD err)
{
    static struct file_io f;   /* (a call that hangs keeps it) */
    f = (struct file_io){ s, write, TRUE, 0, 9 };
    HANDLE t = CreateThread(NULL, 0, file_io_thread, &f, 0, NULL);
    if (WaitForSingleObject(t, 1000)) { g_fail++; printf("FAIL line %d: %s does not return\n", line, write ? "WriteFile" : "ReadFile"); fflush(stdout); TerminateThread(t, 0); WaitForSingleObject(t, 1000); }
    else if (f.ok || f.err != err || f.n) { g_fail++; printf("FAIL line %d: %d, error %lu, not %lu, %lu bytes\n", line, f.ok, f.err, err, f.n); }
    CloseHandle(t);
}
static void part_readfile(void)
{
    SOCKET c, s, u = socket(AF_INET, SOCK_DGRAM, 0);
    file_io(__LINE__, u, FALSE, WSAEINVAL);
    tcp_pair(&c, &s);
    CHECK(!shutdown(c, SD_RECEIVE), "shutdown");
    file_io(__LINE__, c, FALSE, WSAESHUTDOWN);
    CHECK(!shutdown(c, SD_SEND), "shutdown");
    file_io(__LINE__, c, TRUE, WSAESHUTDOWN);
    char b[4]; DWORD n = 0;   /* bound, or open: it reads */
    struct sockaddr_in a = loop4(0);
    CHECK(!bind(u, (struct sockaddr *)&a, sizeof a), "bind");
    a = loop4(port_of(u));
    CHECK(sendto(u, "xyz", 3, 0, (struct sockaddr *)&a, sizeof a) == 3 && ReadFile((HANDLE)u, b, sizeof b, &n, NULL) && n == 3, "ReadFile of a datagram: %lu", n);
    closesocket(u); closesocket(c); closesocket(s);
}

static u_long avail(SOCKET s) { u_long n = 0xDEAD; CHECK(!ioctlsocket(s, FIONREAD, &n), "FIONREAD"); return n; }
static void part_fionread(void)
{
    SOCKET u = udp4(), t = udp4();
    struct sockaddr_in a = loop4(port_of(u)); char b[8]; int reads = 0, bytes = 0;
    CHECK(avail(u) == 0, "nothing sent yet");
    CHECK(sendto(t, "", 0, 0, (struct sockaddr *)&a, sizeof a) == 0 && sendto(t, "xyz", 3, 0, (struct sockaddr *)&a, sizeof a) == 3, "sendto");
    CHECK(poll_now(u, 1000, POLLRDNORM) == POLLRDNORM, "no datagram");
    CHECK(avail(u) == 1, "an empty datagram waits: %lu", avail(u));
    while (reads < 5 && avail(u)) { int n = recv(u, b, sizeof b, 0); CHECK(n >= 0, "recv"); reads++; bytes += n; }
    CHECK(reads == 2 && bytes == 3, "%d datagrams, %d bytes", reads, bytes);
    CHECK(avail(u) == 0, "all read");
    CHECK(!shutdown(u, SD_RECEIVE) && avail(u) == 0, "shut down, nothing there");
    closesocket(u); closesocket(t);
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

static void queued(SOCKET s, u_long n)   /* waits until n bytes are there: a receive that has to wait marks nothing */
{
    for (int i = 0; i < 2000 && avail(s) < n; i++) Sleep(1);
}
static void part_watch(void)
{
    static char src[0x1800]; void *pg[16]; ULONG_PTR n; ULONG gran; SOCKET c, s, u = udp4(); DWORD got, fl;
    char *w = VirtualAlloc(NULL, 0x8000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!w) { CHECK(GetLastError() == ERROR_NOT_SUPPORTED, "VirtualAlloc"); printf("(no write watch here)\n"); return; }
    tcp_pair(&c, &s);
    struct sockaddr_in a = loop4(port_of(u));
    for (int i = 0; i < 6; i++) {
        WSABUF wb[2] = { { 0x1000, w + 0x2000 }, { 0x1000, w + 0x3000 } }; int r = 0;
        CHECK(!ResetWriteWatch(w, 0x8000), "ResetWriteWatch");
        if (i < 4) { CHECK(send(s, src, sizeof src, 0) == sizeof src, "send"); queued(c, sizeof src); }
        else { CHECK(sendto(u, src, sizeof src, 0, (struct sockaddr *)&a, sizeof a) == sizeof src, "sendto"); queued(u, sizeof src); }
        fl = 0; got = 0;
        switch (i) {
        case 0: r = recv(c, w + 0x2000, sizeof src, 0); break;
        case 1: r = recvfrom(c, w + 0x2000, sizeof src, 0, NULL, NULL); break;
        case 2: r = WSARecv(c, wb, 2, &got, &fl, NULL, NULL) ? -1 : (int)got; break;
        case 3: r = ReadFile((HANDLE)c, w + 0x2000, sizeof src, &got, NULL) ? (int)got : -1; break;
        case 4: r = recv(u, w + 0x2000, sizeof src, 0); break;
        case 5: { WSAOVERLAPPED ov = { 0 }; r = WSARecv(u, wb, 2, &got, &fl, &ov, NULL) ? -1 : (int)got; break; }
        }
        CHECK(r == sizeof src, "call %d: %d", i, r);
        n = 16;
        CHECK(!GetWriteWatch(0, w, 0x8000, pg, &n, &gran) && n == 2 && pg[0] == w + 0x2000 && pg[1] == w + 0x3000, "call %d: %lu pages written", i, (unsigned long)n);
    }
    closesocket(c); closesocket(s); closesocket(u);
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
    CHECK(send(s, "keepdata", 8, 0) == 8, "send"); queued(c, 8);
    CHECK(recv(c, (char *)((NT_TIB *)NtCurrentTeb())->StackLimit - 0x1000, 8, 0) == 8 || recv(c, good, 8, 0) == 8, "the data after a receive into the stack's guard page");
    closesocket(c); closesocket(s);
}

/* A call with a limit of 50 ms is woken every 5 ms, 100 times at most: it has to be over long before the wake-ups are. Only they
 * are counted. */
enum { LIMIT = 50, WAKES = 100 };
struct limited { SOCKET s; int send, r; char *b; int n; };
static DWORD WINAPI limited_thread(void *arg)
{
    struct limited *l = arg;
    l->r = l->send ? send(l->s, l->b, l->n, 0) : recv(l->s, l->b, l->n, MSG_WAITALL);
    return 0;
}
static void part_limit(void)
{
    static char big[32 << 20], part[256 << 10]; DWORD ms = LIMIT; SOCKET c, s; int i, room = 64 << 10;
    for (int snd = 0; snd < 2; snd++) {
        tcp_pair(&c, &s);
        CHECK(!setsockopt(c, SOL_SOCKET, snd ? SO_SNDTIMEO : SO_RCVTIMEO, (char *)&ms, sizeof ms), "setsockopt");
        /* small buffers: a sender is woken when a good part of its buffer is free */
        setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&room, sizeof room); setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&room, sizeof room);
        struct limited l = { c, snd, 0, big, snd ? sizeof big : WAKES + 1 };
        HANDLE t = CreateThread(NULL, 0, limited_thread, &l, 0, NULL);
        for (i = 0; i < WAKES && WaitForSingleObject(t, 5) == WAIT_TIMEOUT; i++) {
            if (!snd) CHECK(send(s, "x", 1, 0) == 1, "send");
            else if (avail(s)) recv(s, part, sizeof part, 0);   /* room for a little more, never for all of it */
        }
        CHECK(i < WAKES, "%s with a limit still ran after %d wake-ups", snd ? "send" : "recv", i);
        closesocket(s);   /* ends it in any case */
        CHECK(!WaitForSingleObject(t, 2000), "the thread ends");
        CloseHandle(t); closesocket(c);
    }
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "timeout", part_timeout }, { "readfile", part_readfile }, { "fionread", part_fionread },
        { "connect", part_connect }, { "waiter", part_waiter }, { "watch", part_watch },
        { "badpage", part_badpage }, { "limit", part_limit } };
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
