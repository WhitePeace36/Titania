/* Winsock robustness: malformed arguments fail with Windows' error codes instead of crashing,
 * closesocket ends blocking calls in other threads, UDP and ICMP port unreachable, listen/accept
 * state checks. Expected values follow Wine's dlls/ws2_32/tests/sock.c, which runs against Windows. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <setjmp.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
static int fails;
#define ADDR_PORT(ss) (((struct sockaddr_in *)(ss))->sin_port)   /* the same offset in sockaddr_in6 */
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (wsa %d)\n", __LINE__, #c, WSAGetLastError()); fails++; } } while (0)
static void *volatile bad_ptr = (void *)1, *volatile null_ptr;   /* volatile: keeps GCC from flagging the deliberate misuse */
#define BAD bad_ptr

static struct sockaddr_in loopback(USHORT port)
{
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons(port);
    return a;
}
static SOCKET listener(struct sockaddr_in *a)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    *a = loopback(0);
    CHECK(!bind(l, (struct sockaddr *)a, sizeof *a));
    int n = sizeof *a; getsockname(l, (struct sockaddr *)a, &n);
    CHECK(!listen(l, 4));
    return l;
}
static void tcp_pair_of(SOCKET *client, SOCKET *server, DWORD flags)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    *client = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    CHECK(connect(*client, (struct sockaddr *)&a, sizeof a) == 0);
    *server = accept(l, NULL, NULL);
    CHECK(*server != INVALID_SOCKET);
    closesocket(l);
}
static void tcp_pair(SOCKET *client, SOCKET *server) { tcp_pair_of(client, server, WSA_FLAG_OVERLAPPED); }
#define EXPECT_ERR(call, err) do { WSASetLastError(0xdeadbeef); int r_ = (int)(call); CHECK(r_ == SOCKET_ERROR); CHECK(WSAGetLastError() == (err)); } while (0)

/* ------------------------------------------------------------------ bad pointers (bug: these crashed inside ws2_32) */

static void option_pointers(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int v = 1, len = sizeof v;
    EXPECT_ERR(setsockopt(s, SOL_SOCKET, SO_DONTROUTE, BAD, 1), WSAEFAULT);
    EXPECT_ERR(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, BAD, 4), WSAEFAULT);
    EXPECT_ERR(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&v, 0), WSAEFAULT);
    EXPECT_ERR(setsockopt(s, SOL_SOCKET, SO_LINGER, BAD, sizeof(struct linger)), WSAEFAULT);
    CHECK(!setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&v, sizeof v));

    EXPECT_ERR(getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, BAD, &len), WSAEFAULT);
    EXPECT_ERR(getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&v, BAD), WSAEFAULT);
    len = -1;
    EXPECT_ERR(getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&v, &len), WSAEFAULT);
    /* the output buffer is a read-only page */
    char *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    len = 4;
    EXPECT_ERR(getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, ro, &len), WSAEFAULT);
    EXPECT_ERR(getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&v, (int *)ro), WSAEFAULT);
    /* setsockopt only reads: a read-only value is fine */
    CHECK(!setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, ro, 4));
    VirtualFree(ro, 0, MEM_RELEASE);
    v = 0xdead; len = sizeof v;
    CHECK(!getsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&v, &len) && (v & 0xff) == 1 && len == 1);
    closesocket(s);
}

static void ioctl_pointers(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long one = 1; DWORD size = 0xdeadbeef;
    EXPECT_ERR(ioctlsocket(s, FIONBIO, BAD), WSAEFAULT);
    EXPECT_ERR(ioctlsocket(s, FIONREAD, BAD), WSAEFAULT);
    EXPECT_ERR(ioctlsocket(s, SIOCATMARK, BAD), WSAEFAULT);
    EXPECT_ERR(ioctlsocket(s, FIONBIO, NULL), WSAEFAULT);
    /* a synchronous WSAIoctl needs the byte count */
    EXPECT_ERR(WSAIoctl(s, FIONBIO, &one, sizeof one, NULL, 0, NULL, NULL, NULL), WSAEFAULT);
    EXPECT_ERR(WSAIoctl(s, FIONBIO, &one, sizeof one - 1, NULL, 0, &size, NULL, NULL), WSAEFAULT);
    EXPECT_ERR(WSAIoctl(s, FIONBIO, BAD, sizeof one, NULL, 0, &size, NULL, NULL), WSAEFAULT);
    EXPECT_ERR(WSAIoctl(s, FIONBIO, &one, sizeof one, NULL, 0, BAD, NULL, NULL), WSAEFAULT);
    /* FIONBIO writes no output: an inaccessible output buffer does not matter */
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    size = 0xdeadbeef;
    CHECK(!WSAIoctl(s, FIONBIO, &one, sizeof one + 1, na, 4, &size, NULL, NULL) && size == 0);
    /* FIONREAD does */
    EXPECT_ERR(WSAIoctl(s, FIONREAD, NULL, 0, na, 4, &size, NULL, NULL), WSAEFAULT);
    VirtualFree(na, 0, MEM_RELEASE);
    GUID g = WSAID_CONNECTEX; void *fn = NULL;
    EXPECT_ERR(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, BAD, sizeof fn, &size, NULL, NULL), WSAEFAULT);
    CHECK(!WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fn, sizeof fn, &size, NULL, NULL) && fn && size == sizeof fn);
    closesocket(s);
}

static void poll_select_pointers(void)
{
    EXPECT_ERR(WSAPoll(null_ptr, 0, 0), WSAEINVAL);
    EXPECT_ERR(WSAPoll(null_ptr, 0, 1), WSAEINVAL);   /* bug: slept for the timeout and returned 0 */
    EXPECT_ERR(WSAPoll(null_ptr, 1, 0), WSAEFAULT);
    EXPECT_ERR(WSAPoll(BAD, 1, 1), WSAEFAULT);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    WSAPOLLFD p = { s, POLLWRNORM, 0 };
    CHECK(WSAPoll(&p, 1, 0) == 1 && p.revents == POLLWRNORM);
    struct timeval tv = { 0, 0 };
    EXPECT_ERR(select(0, BAD, NULL, NULL, &tv), WSAEFAULT);
    fd_set w; FD_ZERO(&w); FD_SET(s, &w);
    EXPECT_ERR(select(0, NULL, &w, NULL, BAD), WSAEFAULT);
    CHECK(select(0, NULL, &w, NULL, &tv) == 1 && w.fd_count == 1);
    closesocket(s);
}

static void address_pointers(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = loopback(0); int len;
    EXPECT_ERR(bind(s, BAD, sizeof a), WSAEFAULT);
    EXPECT_ERR(connect(s, BAD, sizeof a), WSAEFAULT);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a));
    len = sizeof a;
    EXPECT_ERR(getsockname(s, BAD, &len), WSAEFAULT);
    EXPECT_ERR(getsockname(s, (struct sockaddr *)&a, BAD), WSAEFAULT);
    len = -1;   /* bug: copied the whole address over the caller's memory */
    EXPECT_ERR(getsockname(s, (struct sockaddr *)&a, &len), WSAEFAULT);
    struct { char addr[8]; char guard[8]; } small; memset(&small, 0x55, sizeof small);
    len = 8;
    EXPECT_ERR(getsockname(s, (struct sockaddr *)&small, &len), WSAEFAULT);
    CHECK(small.guard[0] == 0x55 && small.guard[7] == 0x55 && len == 8);
    len = sizeof a;
    CHECK(!getsockname(s, (struct sockaddr *)&a, &len) && len == sizeof a && a.sin_port);
    closesocket(s);
    /* bug: an unbound datagram socket said 0.0.0.0:0; Windows fails with WSAEINVAL (Wine's sock.c test_UDP) */
    for (int v6 = 0; v6 < 2; v6++) {
        SOCKADDR_STORAGE ss; memset(&ss, 0x55, sizeof ss);
        SOCKET u = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        len = sizeof ss;
        EXPECT_ERR(getsockname(u, (struct sockaddr *)&ss, &len), WSAEINVAL);
        CHECK(len == sizeof ss && ((unsigned char *)&ss)[0] == 0x55);
        if (v6) { struct sockaddr_in6 b6 = { 0 }; b6.sin6_family = AF_INET6; b6.sin6_addr = in6addr_loopback; CHECK(!bind(u, (struct sockaddr *)&b6, sizeof b6)); }
        else { a = loopback(0); CHECK(!bind(u, (struct sockaddr *)&a, sizeof a)); }
        CHECK(!getsockname(u, (struct sockaddr *)&ss, &len) && ss.ss_family == (v6 ? AF_INET6 : AF_INET) && ADDR_PORT(&ss));
        closesocket(u);
    }

    /* accept checks the address buffer before it takes a connection */
    SOCKET l = listener(&a), c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!connect(c, (struct sockaddr *)&a, sizeof a));
    struct sockaddr_storage ss; len = 0;
    WSASetLastError(0xdeadbeef);
    CHECK(accept(l, (struct sockaddr *)&ss, &len) == INVALID_SOCKET && WSAGetLastError() == WSAEFAULT && len == 0);
    WSASetLastError(0xdeadbeef);
    CHECK(WSAAccept(l, (struct sockaddr *)&ss, &len, NULL, 0) == INVALID_SOCKET && WSAGetLastError() == WSAEFAULT);
    len = sizeof ss;
    SOCKET acc = accept(l, (struct sockaddr *)&ss, &len);
    CHECK(acc != INVALID_SOCKET && len == sizeof(struct sockaddr_in));
    len = 4;
    EXPECT_ERR(getpeername(acc, (struct sockaddr *)&ss, &len), WSAEFAULT);
    closesocket(acc); closesocket(c); closesocket(l);
}

/* ------------------------------------------------------------------ closesocket ends blocking calls */

struct blocker { SOCKET s; int recv; int ret, err; };
static DWORD WINAPI block_thread(void *p)
{
    struct blocker *b = p; char buf[8];
    b->ret = b->recv ? recv(b->s, buf, sizeof buf, 0) : (int)accept(b->s, NULL, NULL);
    b->err = WSAGetLastError();
    return 0;
}
/* bug: a thread blocked in accept/recv slept on after closesocket (exit hangs on the network thread) */
static void close_wakes_blocked(void)
{
    struct sockaddr_in a;
    for (int kind = 0; kind < 2; kind++) {
        struct blocker b = { 0 }; SOCKET c = INVALID_SOCKET, other = INVALID_SOCKET;
        if (kind) { tcp_pair(&c, &other); b.s = other; b.recv = 1; } else b.s = listener(&a);
        HANDLE t = CreateThread(NULL, 0, block_thread, &b, 0, NULL);
        CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);   /* really blocked */
        CHECK(!closesocket(b.s));
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CHECK(b.ret == SOCKET_ERROR && b.err == (kind ? WSAECONNABORTED : WSAEINTR));   /* (Win11 26100, sockrobust:191) */
        CloseHandle(t);
        if (c != INVALID_SOCKET) closesocket(c);
    }
    /* the wake-up signal stays inside the blocking call: later sleeps and waits are not cut short */
    DWORD t0 = GetTickCount(); Sleep(100);
    CHECK(GetTickCount() - t0 >= 90);
    /* a blocking call with SO_RCVTIMEO still times out with WSAETIMEDOUT */
    SOCKET c, s; tcp_pair(&c, &s);
    DWORD ms = 150; char buf[4];
    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms));
    t0 = GetTickCount();
    EXPECT_ERR(recv(s, buf, sizeof buf, 0), WSAETIMEDOUT);
    CHECK(GetTickCount() - t0 >= 100);
    closesocket(c); closesocket(s);
}

/* bug: CloseHandle((HANDLE)s) of the last handle left a blocked recv asleep (only closesocket woke it),
 * and closesocket of a duplicate ended a recv on the handle that stays open */
static void last_close_wakes_blocked(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    struct blocker b = { s, 1, 0, 0 };
    HANDLE t = CreateThread(NULL, 0, block_thread, &b, 0, NULL);
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);
    CHECK(CloseHandle((HANDLE)s));
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CHECK(b.ret == SOCKET_ERROR && b.err == WSAECONNABORTED);   /* (Win11 26100, sockrobust:218) */
    CloseHandle(t); closesocket(c);

    tcp_pair(&c, &s);
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)s, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    struct blocker b2 = { s, 1, 0, 0 };
    t = CreateThread(NULL, 0, block_thread, &b2, 0, NULL);
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);
    CHECK(!closesocket((SOCKET)dup));
    CHECK(WaitForSingleObject(t, 300) == WAIT_TIMEOUT);   /* the socket lives on: the recv keeps waiting */
    CHECK(send(c, "dup", 3, 0) == 3);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CHECK(b2.ret == 3);
    CloseHandle(t); closesocket(s); closesocket(c);
}
/* bug: a thread on its way into a blocking recv (past its socket lookup, not yet waiting) missed the
 * wake of a closesocket and then slept on the fd number, which the closer's next socket() reused */
static SOCKET race_sock; static volatile LONG race_go, race_quit; static volatile int race_ret, race_err;
static HANDLE race_done;
static DWORD WINAPI race_thread(void *p)
{
    (void)p; char buf[8];
    for (;;) {
        while (!race_go) if (race_quit) return 0;
        race_go = 0;
        race_ret = recv(race_sock, buf, sizeof buf, 0); race_err = WSAGetLastError();
        SetEvent(race_done);
    }
}
static void close_race(void)
{
    race_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, race_thread, NULL, 0, NULL);
    int hung = 0;
    for (int i = 0; i < 3000 && !hung; i++) {
        SOCKET c; tcp_pair(&c, &race_sock);
        race_go = 1;
        for (volatile int k = 0; k < i % 600; k++) { }
        closesocket(race_sock);
        SOCKET x = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);   /* takes the fd just freed */
        if (WaitForSingleObject(race_done, 3000) != WAIT_OBJECT_0) { printf("close race: recv still blocked at iteration %d\n", i); hung = 1; send(c, "x", 1, 0); }
        else CHECK(race_ret == SOCKET_ERROR && (race_err == WSAECONNABORTED || race_err == WSAENOTSOCK));
        closesocket(x); closesocket(c);
    }
    CHECK(!hung);
    race_quit = 1; WaitForSingleObject(t, 5000); CloseHandle(t); CloseHandle(race_done);
}
/* bug: the waiter record lived on the blocked thread's stack across the Winsock 1.1 blocking hook, so a
 * hook that ended the thread left it linked and the later closesocket wrote through a dead stack */
static DWORD WINAPI hook_exit(void) { ExitThread(7); return FALSE; }
static DWORD WINAPI hook_thread(void *p)
{
    SOCKET s = (SOCKET)p; char buf[4];
    CHECK(WSASetBlockingHook((FARPROC)hook_exit) != NULL);
    recv(s, buf, sizeof buf, 0);   /* the hook ends the thread */
    return 1;
}
static void hook_thread_exit(void)
{
    WSADATA d; SOCKET c, s;
    WSACleanup();
    CHECK(WSAStartup(MAKEWORD(1, 1), &d) == 0);
    tcp_pair(&c, &s);
    HANDLE t = CreateThread(NULL, 0, hook_thread, (void *)s, 0, NULL);
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7);
    CloseHandle(t);
    for (int i = 0; i < 64; i++) { HANDLE x = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)Sleep, (void *)1, 0, NULL); WaitForSingleObject(x, 1000); CloseHandle(x); }   /* reuse the stack */
    CHECK(!closesocket(s));
    closesocket(c);
    WSACleanup();
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0);
}

/* bug (topic 81 review follow-up): the last close closed the host descriptor while another thread's
 * call was between taking the socket and its system call; a socket made right then got the same
 * number and the call acted on it (here: a sendto on the old socket bound and sent from the new one).
 * Both threads share one CPU, so the closing thread runs exactly where its Sleep wakes it, which
 * often is inside the sender's window. */
static volatile SOCKET reuse_sock;
static volatile LONG reuse_sent;
static DWORD WINAPI reuse_sender(void *p)
{
    struct sockaddr_in *to = p;
    for (;;) {
        if (sendto(reuse_sock, "old", 3, 0, (struct sockaddr *)to, sizeof *to) == SOCKET_ERROR) break;
        InterlockedIncrement(&reuse_sent);
    }
    return WSAGetLastError();
}
static void close_fd_reuse(void)
{
    SOCKET rcv = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ra = loopback(0); int n = sizeof ra;
    CHECK(!bind(rcv, (struct sockaddr *)&ra, sizeof ra)); getsockname(rcv, (struct sockaddr *)&ra, &n);
    DWORD_PTR old_mask = SetThreadAffinityMask(GetCurrentThread(), 1);
    int foreign = 0, iters = 0;
    for (int i = 0; i < 300 && !foreign; i++, iters++) {
        reuse_sock = socket(AF_INET, SOCK_DGRAM, 0);
        reuse_sent = 0;
        HANDLE t = CreateThread(NULL, 0, reuse_sender, &ra, CREATE_SUSPENDED, NULL);
        SetThreadAffinityMask(t, 1);
        ResumeThread(t);
        while (!reuse_sent) Sleep(0);
        Sleep(1);   /* the timer wakes this thread anywhere in the sender's loop */
        SOCKET old = reuse_sock;
        closesocket(old);
        HANDLE keep = CreateEventW(NULL, FALSE, FALSE, NULL);   /* takes the freed handle value, so the sender's next call fails */
        SOCKET fresh = socket(AF_INET, SOCK_DGRAM, 0);           /* takes the freed descriptor number */
        DWORD code = 0;
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        GetExitCodeThread(t, &code); CloseHandle(t);
        CHECK(code == WSAENOTSOCK);
        struct sockaddr_in fa; int fl = sizeof fa;
        WSASetLastError(0);
        if (!getsockname(fresh, (struct sockaddr *)&fa, &fl)) { printf("close/reuse: iteration %d: the old socket's sendto bound the new socket (port %u)\n", i, ntohs(fa.sin_port)); foreign = 1; }
        else CHECK(WSAGetLastError() == WSAEINVAL);   /* never bound */
        closesocket(fresh); CloseHandle(keep);
    }
    CHECK(!foreign);
    SetThreadAffinityMask(GetCurrentThread(), old_mask);
    closesocket(rcv);
}
/* bug (round 2): blocking Winsock calls were not alertable; Windows runs queued user APCs while
 * accept/recv/connect/select wait and then goes on waiting (Wine sock.c test_accept, test_select) */
struct apc_accept { HANDLE go; struct sockaddr_in a; SOCKET c; LONG calls; DWORD tid; };
static void WINAPI accept_apc(ULONG_PTR p) { struct apc_accept *x = (void *)p; InterlockedIncrement(&x->calls); x->tid = GetCurrentThreadId(); SetEvent(x->go); }
static DWORD WINAPI apc_connector(void *p)
{
    struct apc_accept *x = p;
    if (WaitForSingleObject(x->go, 10000)) return 1;
    x->c = socket(AF_INET, SOCK_STREAM, 0);
    return connect(x->c, (struct sockaddr *)&x->a, sizeof x->a) != 0;
}
static HANDLE watchdog_stop;
static DWORD WINAPI close_later(void *p) { if (WaitForSingleObject(watchdog_stop, 10000)) closesocket((SOCKET)p); return 0; }
static void WINAPI count_apc(ULONG_PTR p) { InterlockedIncrement((LONG *)p); }
struct apc_recv { SOCKET s; int ret; char buf[8]; };
static DWORD WINAPI apc_receiver(void *p) { struct apc_recv *x = p; x->ret = recv(x->s, x->buf, sizeof x->buf, 0); return 0; }
static void blocking_calls_alertable(void)
{
    /* accept: the APC (queued before the call) makes the connection the accept waits for */
    struct apc_accept x = { CreateEventW(NULL, FALSE, FALSE, NULL) };
    SOCKET l = listener(&x.a);
    HANDLE t = CreateThread(NULL, 0, apc_connector, &x, 0, NULL);
    CHECK(QueueUserAPC(accept_apc, GetCurrentThread(), (ULONG_PTR)&x));
    /* without the fix the APC never runs and accept hangs: a watchdog closes the listener after 10 s */
    watchdog_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE killer = CreateThread(NULL, 0, close_later, (void *)l, 0, NULL);
    SOCKET a = accept(l, NULL, NULL);
    CHECK(a != INVALID_SOCKET && x.calls == 1 && x.tid == GetCurrentThreadId());
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    SetEvent(watchdog_stop); WaitForSingleObject(killer, 5000); CloseHandle(killer); CloseHandle(watchdog_stop);
    closesocket(a); closesocket(x.c); closesocket(l); CloseHandle(t); CloseHandle(x.go);

    /* select: an APC runs while it waits, and the full timeout still passes; not when ready at once */
    SOCKET c, srv; tcp_pair(&c, &srv);
    LONG calls = 0;
    fd_set rs; FD_ZERO(&rs); FD_SET(srv, &rs); struct timeval tv = { 0, 300000 };
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), (ULONG_PTR)&calls));
    DWORD t0 = GetTickCount();
    CHECK(select(0, &rs, NULL, NULL, &tv) == 0 && calls == 1);
    CHECK(GetTickCount() - t0 >= 250);
    calls = 0;
    fd_set ws; FD_ZERO(&ws); FD_SET(c, &ws);
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), (ULONG_PTR)&calls));
    CHECK(select(0, NULL, &ws, NULL, &tv) == 1 && calls == 0);
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && calls == 1);
    /* WSAPoll too */
    calls = 0;
    WSAPOLLFD pf = { srv, POLLRDNORM, 0 };
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), (ULONG_PTR)&calls));
    CHECK(WSAPoll(&pf, 1, 100) == 0 && calls == 1);

    /* recv already asleep: an APC queued from another thread runs in it, and the recv goes on to
       return the data that comes later */
    struct apc_recv r = { srv, -2 };
    HANDLE rt = CreateThread(NULL, 0, apc_receiver, &r, 0, NULL);
    Sleep(100);
    calls = 0;
    CHECK(QueueUserAPC(count_apc, rt, (ULONG_PTR)&calls));
    for (int i = 0; i < 100 && !calls; i++) Sleep(10);
    CHECK(calls == 1 && r.ret == -2);   /* ran, and the recv still waits */
    CHECK(send(c, "late", 4, 0) == 4);
    CHECK(WaitForSingleObject(rt, 5000) == WAIT_OBJECT_0 && r.ret == 4 && !memcmp(r.buf, "late", 4));
    CloseHandle(rt);
    /* an APC that closes the socket the recv waits on: the recv fails with WSAEINTR */
    struct apc_recv r2 = { srv, -2 };
    rt = CreateThread(NULL, 0, apc_receiver, &r2, 0, NULL);
    Sleep(100);
    CHECK(QueueUserAPC((PAPCFUNC)closesocket, rt, (ULONG_PTR)srv));
    CHECK(WaitForSingleObject(rt, 5000) == WAIT_OBJECT_0);
    CHECK(r2.ret == SOCKET_ERROR);
    CloseHandle(rt);
    closesocket(c);
}

/* ------------------------------------------------------------------ UDP and ICMP port unreachable */

static USHORT unused_udp_port(void)
{
    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = loopback(0); int n = sizeof a;
    bind(u, (struct sockaddr *)&a, sizeof a); getsockname(u, (struct sockaddr *)&a, &n);
    closesocket(u);
    return ntohs(a.sin_port);
}
/* bug: SIO_UDP_CONNRESET with a one-byte flag (.NET's "new byte[] { Convert.ToByte(false) }", in and out: BattleBit
 * Remastered) failed with WSAEFAULT; Windows takes it, and it switches the reset off and on as a BOOL does */
static void udp_connreset_byte(void)
{
    char buf[16] = "ping"; u_long one = 1;
    for (int on = 0; on <= 1; on++) {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = loopback(unused_udp_port());
        BYTE flag = (BYTE)on, out = 0x55; DWORD n = 77;
        /* Win11 26100: SIO_UDP_CONNRESET routes via WSHSetSocketInformation and leaves *lpcbBytesReturned unchanged. */
        CHECK(WSAIoctl(u, SIO_UDP_CONNRESET, &flag, 1, &out, 1, &n, NULL, NULL) == 0 && n == 77 && out == 0x55);
        CHECK(!connect(u, (struct sockaddr *)&a, sizeof a));
        CHECK(!ioctlsocket(u, FIONBIO, &one));
        for (int i = 0; i < 4; i++) { CHECK(send(u, buf, 4, 0) == 4); Sleep(5); }
        Sleep(50);
        EXPECT_ERR(recv(u, buf, sizeof buf, 0), on ? WSAECONNRESET : WSAEWOULDBLOCK);
        closesocket(u);
    }
    /* a whole BOOL is taken too; no flag at all is still a fault */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
    BOOL high = 0x100; DWORD n = 0;
    CHECK(WSAIoctl(u, SIO_UDP_CONNRESET, &high, sizeof high, NULL, 0, &n, NULL, NULL) == 0);
    BYTE flag = 0;
    EXPECT_ERR(WSAIoctl(u, SIO_UDP_CONNRESET, &flag, 0, NULL, 0, &n, NULL, NULL), WSAEFAULT);
    EXPECT_ERR(WSAIoctl(u, SIO_UDP_CONNRESET, NULL, 1, NULL, 0, &n, NULL, NULL), WSAEFAULT);
    closesocket(u);
}
/* bug: send on a connected UDP socket failed with WSAECONNREFUSED after the peer's port answered with
 * ICMP port unreachable; Windows sends, and the next receive fails once with WSAECONNRESET */
static void udp_port_unreachable(void)
{
    char buf[16] = "ping"; u_long one = 1;
    for (int connreset = 1; connreset >= 0; connreset--) {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = loopback(unused_udp_port());
        DWORD size; BOOL on = connreset;
        if (!connreset) CHECK(!WSAIoctl(u, SIO_UDP_CONNRESET, &on, sizeof on, NULL, 0, &size, NULL, NULL));
        CHECK(!connect(u, (struct sockaddr *)&a, sizeof a));
        CHECK(!ioctlsocket(u, FIONBIO, &one));
        for (int i = 0; i < 10; i++) { CHECK(send(u, buf, sizeof buf, 0) == sizeof buf); Sleep(5); }
        Sleep(50);
        if (connreset) {
            EXPECT_ERR(recv(u, buf, sizeof buf, 0), WSAECONNRESET);
        } else {
            /* the ignored port unreachable makes nothing readable (bug: select said readable and the
               blocking recv that followed slept) */
            fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs); struct timeval tv = { 0, 100000 };
            CHECK(send(u, buf, sizeof buf, 0) == sizeof buf); Sleep(50);
            CHECK(select(0, &rs, NULL, NULL, &tv) == 0 && rs.fd_count == 0);
            CHECK(send(u, buf, sizeof buf, 0) == sizeof buf); Sleep(50);
            WSAPOLLFD pf = { u, POLLRDNORM, 0 };
            CHECK(WSAPoll(&pf, 1, 100) == 0 && pf.revents == 0);
            WSAEVENT ev = WSACreateEvent();
            CHECK(!WSAEventSelect(u, ev, FD_READ));
            CHECK(send(u, buf, sizeof buf, 0) == sizeof buf);
            CHECK(WaitForSingleObject(ev, 200) == WAIT_TIMEOUT);
            WSANETWORKEVENTS ne; CHECK(!WSAEnumNetworkEvents(u, ev, &ne) && !(ne.lNetworkEvents & FD_READ));
            /* a real datagram afterwards still is: from a peer the socket connects to now */
            SOCKET peer = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in pa = loopback(0), ua; int pl = sizeof pa, ul = sizeof ua;
            bind(peer, (struct sockaddr *)&pa, sizeof pa); getsockname(peer, (struct sockaddr *)&pa, &pl);
            getsockname(u, (struct sockaddr *)&ua, &ul);
            CHECK(!connect(u, (struct sockaddr *)&pa, sizeof pa));
            CHECK(sendto(peer, "late", 4, 0, (struct sockaddr *)&ua, ul) == 4);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
            CHECK(!WSAEnumNetworkEvents(u, ev, &ne) && (ne.lNetworkEvents & FD_READ));
            CHECK(!WSAEventSelect(u, NULL, 0)); WSACloseEvent(ev);
            FD_ZERO(&rs); FD_SET(u, &rs);
            CHECK(select(0, &rs, NULL, NULL, &tv) == 1);
            CHECK(recv(u, buf, sizeof buf, 0) == 4 && !memcmp(buf, "late", 4));
            closesocket(peer);
            CHECK(!connect(u, (struct sockaddr *)&a, sizeof a));
        }
        /* no datagram arrived: then only WSAEWOULDBLOCK (one reset at a time, none with SIO_UDP_CONNRESET off) */
        for (int i = 0; i < 4; i++) { int r = recv(u, buf, sizeof buf, 0); int e = WSAGetLastError(); if (r == SOCKET_ERROR && e == WSAECONNRESET && connreset) continue; CHECK(r == SOCKET_ERROR && e == WSAEWOULDBLOCK); break; }
        /* sendto on the same socket, select still says writable */
        CHECK(send(u, buf, sizeof buf, 0) == sizeof buf);
        fd_set w; FD_ZERO(&w); FD_SET(u, &w); struct timeval tv = { 0, 0 };
        CHECK(select(0, NULL, &w, NULL, &tv) == 1);
        Sleep(50);
        /* an overlapped receive completes with the reset (or keeps waiting with SIO_UDP_CONNRESET off) */
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
        WSABUF wb = { sizeof buf, buf }; DWORD got = 0, flags = 0;
        int r = WSARecv(u, &wb, 1, &got, &flags, &ov, NULL);
        if (connreset) {
            int e = WSAGetLastError();
            if (r == SOCKET_ERROR && e == WSA_IO_PENDING) { CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0); CHECK(!WSAGetOverlappedResult(u, &ov, &got, FALSE, &flags)); e = WSAGetLastError(); }
            else CHECK(r == SOCKET_ERROR);
            CHECK(e == WSAECONNRESET);
        } else {
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
            CHECK(WaitForSingleObject(ov.hEvent, 200) == WAIT_TIMEOUT);
            CancelIo((HANDLE)u);
            WaitForSingleObject(ov.hEvent, 2000);
        }
        WSACloseEvent(ov.hEvent);
        closesocket(u);
    }
    /* a real reply is still received after a reset was reported */
    SOCKET srv = socket(AF_INET, SOCK_DGRAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = loopback(0); int n = sizeof sa;
    bind(srv, (struct sockaddr *)&sa, sizeof sa); getsockname(srv, (struct sockaddr *)&sa, &n);
    CHECK(!connect(u, (struct sockaddr *)&sa, sizeof sa));
    CHECK(send(u, buf, 4, 0) == 4);
    struct sockaddr_in from; int fl = sizeof from;
    CHECK(recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) == 4);
    CHECK(sendto(srv, "pong", 4, 0, (struct sockaddr *)&from, fl) == 4);
    CHECK(recv(u, buf, sizeof buf, 0) == 4 && !memcmp(buf, "pong", 4));
    EXPECT_ERR(WSAIoctl(u, SIO_UDP_CONNRESET, NULL, 0, NULL, 0, (DWORD *)&n, NULL, NULL), WSAEFAULT);
    closesocket(u); closesocket(srv);
}

/* bug (round 2): an unconnected UDP socket never saw ICMP port unreachable; Windows fails its next
 * receive once with WSAECONNRESET (what SIO_UDP_CONNRESET FALSE turns off: the classic UDP server
 * pitfall) */
static void udp_unconnected_unreachable(void)
{
    char buf[16]; u_long one = 1;
    for (int connreset = 1; connreset >= 0; connreset--) {
        for (int v6 = 0; v6 < 2; v6++) {
            SOCKET u = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
            SOCKADDR_STORAGE to; int tl;
            memset(&to, 0, sizeof to);
            if (v6) { struct sockaddr_in6 *a6 = (void *)&to; a6->sin6_family = AF_INET6; a6->sin6_addr = in6addr_loopback; a6->sin6_port = htons(unused_udp_port()); tl = sizeof *a6; }
            else { *(struct sockaddr_in *)&to = loopback(unused_udp_port()); tl = sizeof(struct sockaddr_in); }
            DWORD size; BOOL on = connreset;
            if (!connreset) CHECK(!WSAIoctl(u, SIO_UDP_CONNRESET, &on, sizeof on, NULL, 0, &size, NULL, NULL));
            CHECK(!ioctlsocket(u, FIONBIO, &one));
            CHECK(sendto(u, "ping", 4, 0, (struct sockaddr *)&to, tl) == 4);
            Sleep(50);
            fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs); struct timeval tv = { 0, 50000 };
            if (connreset) {
                CHECK(select(0, &rs, NULL, NULL, &tv) == 1);   /* readable: the receive reports the reset */
                SOCKADDR_STORAGE from; int fl = sizeof from;
                int r = recvfrom(u, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
                if (r != SOCKET_ERROR || WSAGetLastError() != WSAECONNRESET) printf("unconnected UDP%s: recvfrom %d error %d\n", v6 ? "v6" : "", r, WSAGetLastError());
                CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET);
            }
            /* reported once, and the socket is not readable for it any more (the host error queue drained) */
            EXPECT_ERR(recv(u, buf, sizeof buf, 0), WSAEWOULDBLOCK);
            FD_ZERO(&rs); FD_SET(u, &rs);
            CHECK(select(0, &rs, NULL, NULL, &tv) == 0);
            WSAPOLLFD pf = { u, POLLRDNORM, 0 };
            CHECK(WSAPoll(&pf, 1, 0) == 0);
            /* the next send works, and real datagrams still arrive */
            CHECK(sendto(u, "ping", 4, 0, (struct sockaddr *)&to, tl) == 4);
            Sleep(20);
            if (connreset) EXPECT_ERR(recv(u, buf, sizeof buf, 0), WSAECONNRESET);
            SOCKET peer = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
            SOCKADDR_STORAGE ua; int ul = sizeof ua;
            CHECK(!getsockname(u, (struct sockaddr *)&ua, &ul));
            if (v6) ((struct sockaddr_in6 *)&ua)->sin6_addr = in6addr_loopback; else ((struct sockaddr_in *)&ua)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(sendto(peer, "data", 4, 0, (struct sockaddr *)&ua, ul) == 4);
            Sleep(20);
            CHECK(recv(u, buf, sizeof buf, 0) == 4 && !memcmp(buf, "data", 4));
            closesocket(peer); closesocket(u);
        }
    }
    /* switching SIO_UDP_CONNRESET off keeps the reset that is queued, once (Win11 26100, sockrobust:592/593) */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = loopback(unused_udp_port()); BOOL off = FALSE; DWORD size; char b[8];
    CHECK(!ioctlsocket(u, FIONBIO, &one));
    CHECK(sendto(u, "ping", 4, 0, (struct sockaddr *)&to, sizeof to) == 4);
    Sleep(50);
    CHECK(!WSAIoctl(u, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &size, NULL, NULL));
    fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs); struct timeval tv = { 0, 50000 };
    CHECK(select(0, &rs, NULL, NULL, &tv) == 1);
    EXPECT_ERR(recv(u, b, sizeof b, 0), WSAECONNRESET);
    EXPECT_ERR(recv(u, b, sizeof b, 0), WSAEWOULDBLOCK);
    closesocket(u);
}

/* CPU time this thread used, in ms */
static DWORD thread_cpu_ms(void)
{
    FILETIME c, e, k, u; GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u);
    ULONGLONG t = ((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime);
    return (DWORD)(t / 10000);
}
/* the socket has nothing to report: select and WSAPoll say so, and a blocking recv sleeps its timeout */
static void udp_quiet(SOCKET u, int line)
{
    fd_set rs, es; FD_ZERO(&rs); FD_ZERO(&es); FD_SET(u, &rs); FD_SET(u, &es); struct timeval tv = { 0, 100000 };
    int r = select(0, &rs, NULL, &es, &tv);
    if (r) printf("line %d: select %d\n", line, r);
    CHECK(r == 0);
    WSAPOLLFD pf = { u, POLLRDNORM, 0 };
    r = WSAPoll(&pf, 1, 50);
    if (r) printf("line %d: WSAPoll %d revents %#x\n", line, r, pf.revents);
    CHECK(r == 0);
    u_long zero = 0; DWORD to = 300; char b[8];
    CHECK(!ioctlsocket(u, FIONBIO, &zero));
    CHECK(!setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to));
    DWORD t0 = GetTickCount(), c0 = thread_cpu_ms();
    r = recv(u, b, sizeof b, 0);
    DWORD el = GetTickCount() - t0, cpu = thread_cpu_ms() - c0;
    if (r != SOCKET_ERROR || WSAGetLastError() != WSAETIMEDOUT || el < 250 || cpu > 150) printf("line %d: recv %d error %d after %lu ms, cpu %lu ms\n", line, r, WSAGetLastError(), el, cpu);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT);
    CHECK(el >= 250);
    CHECK(cpu < 150);   /* slept (bug: spun on POLLERR at 100 % of a core) */
    to = 0; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
}
/* bug (round 2 review F1): IP_RECVERR queues every error on the host socket's error queue, and poll
 * reports POLLERR while that is not empty; a failed sendto of a too large datagram, or the program's
 * getsockopt(SO_ERROR) after a port unreachable, left it there: a blocking recv spun, select said
 * readable and in error on every call */
static void udp_errors_drained(void)
{
    for (int v6 = 0; v6 < 2; v6++) {
        SOCKET u = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        SOCKADDR_STORAGE to; int tl;
        memset(&to, 0, sizeof to);
        if (v6) { struct sockaddr_in6 *a6 = (void *)&to; a6->sin6_family = AF_INET6; a6->sin6_addr = in6addr_loopback; a6->sin6_port = htons(unused_udp_port()); tl = sizeof *a6; }
        else { *(struct sockaddr_in *)&to = loopback(unused_udp_port()); tl = sizeof(struct sockaddr_in); }
        static char big[65530];
        EXPECT_ERR(sendto(u, big, v6 ? 65530 : 65508, 0, (struct sockaddr *)&to, tl), WSAEMSGSIZE);
        udp_quiet(u, __LINE__);
        /* the program reads SO_ERROR after a port unreachable: the reset is still the next receive's */
        CHECK(sendto(u, "ping", 4, 0, (struct sockaddr *)&to, tl) == 4);
        Sleep(50);
        int err = 0xdead, len = sizeof err;
        CHECK(!getsockopt(u, SOL_SOCKET, SO_ERROR, (char *)&err, &len) && len == 4);
        char b[8];
        EXPECT_ERR(recv(u, b, sizeof b, 0), WSAECONNRESET);
        udp_quiet(u, __LINE__);
        /* the same with SIO_UDP_CONNRESET off: nothing at all */
        BOOL off = FALSE; DWORD size;
        CHECK(!WSAIoctl(u, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &size, NULL, NULL));
        EXPECT_ERR(sendto(u, big, v6 ? 65530 : 65508, 0, (struct sockaddr *)&to, tl), WSAEMSGSIZE);
        udp_quiet(u, __LINE__);
        closesocket(u);
    }
}

static USHORT ip_csum(const void *p, int n)
{
    const UCHAR *b = p; ULONG s = 0;
    for (int i = 0; i + 1 < n; i += 2) s += (ULONG)b[i] << 8 | b[i + 1];
    if (n & 1) s += (ULONG)b[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return htons((USHORT)~s);
}
/* an ICMP error about a datagram from port sport to dport on 127.0.0.1, as a router would send it */
static void send_icmp_error(SOCKET raw, UCHAR type, UCHAR code, USHORT sport, USHORT dport)
{
    UCHAR pkt[36] = { 0 };
    pkt[0] = type; pkt[1] = code;
    if (type == 3 && code == 4) { pkt[6] = 0x05; pkt[7] = 0xdc; }   /* next-hop MTU 1500 */
    UCHAR *ip = pkt + 8;
    ip[0] = 0x45; ip[3] = 28 + 4; ip[8] = 64; ip[9] = IPPROTO_UDP;
    ip[12] = 127; ip[15] = 1; ip[16] = 127; ip[19] = 1;
    *(USHORT *)(ip + 10) = ip_csum(ip, 20);
    UCHAR *udp = ip + 20;
    *(USHORT *)udp = htons(sport); *(USHORT *)(udp + 2) = htons(dport); udp[5] = 12;
    *(USHORT *)(pkt + 2) = ip_csum(pkt, sizeof pkt);
    struct sockaddr_in a = loopback(0);
    CHECK(sendto(raw, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&a, sizeof a) == sizeof pkt);
}
/* bug (round 2 review F2): with IP_RECVERR every ICMP error became the socket's error, so one host
 * unreachable (or TTL exceeded, fragmentation needed) failed the next sendto to another peer, or the
 * next recvfrom, with WSAEHOSTUNREACH; Windows reports only port unreachable (the reset). Needs a raw
 * socket (CAP_NET_RAW) to make the ICMP errors on loopback: skipped without one. */
static void udp_soft_icmp(void)
{
    SOCKET raw = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (raw == INVALID_SOCKET) { printf("udp_soft_icmp: no raw socket (error %d), skipped\n", WSAGetLastError()); return; }
    static const UCHAR soft[][2] = { { 3, 0 }, { 3, 1 }, { 3, 4 }, { 3, 13 }, { 11, 0 } };   /* net, host unreachable, frag needed, prohibited, TTL exceeded */
    u_long one = 1; char b[8];
    for (int connreset = 1; connreset >= 0; connreset--) {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, 0), peer = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in ua = loopback(0), pa = loopback(0); int n = sizeof ua;
        CHECK(!bind(u, (struct sockaddr *)&ua, sizeof ua)); getsockname(u, (struct sockaddr *)&ua, &n);
        n = sizeof pa; CHECK(!bind(peer, (struct sockaddr *)&pa, sizeof pa)); getsockname(peer, (struct sockaddr *)&pa, &n);
        BOOL on = connreset; DWORD size;
        if (!connreset) CHECK(!WSAIoctl(u, SIO_UDP_CONNRESET, &on, sizeof on, NULL, 0, &size, NULL, NULL));
        CHECK(!ioctlsocket(u, FIONBIO, &one));
        for (size_t i = 0; i < sizeof soft / sizeof *soft; i++) {
            send_icmp_error(raw, soft[i][0], soft[i][1], ntohs(ua.sin_port), 9);
            Sleep(30);
            /* the next sendto to another peer goes out */
            int r = sendto(u, "x", 1, 0, (struct sockaddr *)&pa, sizeof pa);
            if (r != 1) printf("ICMP %d/%d: sendto %d error %d\n", soft[i][0], soft[i][1], r, WSAGetLastError());
            CHECK(r == 1);
            CHECK(recv(peer, b, sizeof b, 0) == 1);
            send_icmp_error(raw, soft[i][0], soft[i][1], ntohs(ua.sin_port), 9);
            Sleep(30);
            /* nothing to receive: WSAEWOULDBLOCK, and nothing readable */
            r = recv(u, b, sizeof b, 0);
            if (r != SOCKET_ERROR || WSAGetLastError() != WSAEWOULDBLOCK) printf("ICMP %d/%d: recv %d error %d\n", soft[i][0], soft[i][1], r, WSAGetLastError());
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
            fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs); struct timeval tv = { 0, 50000 };
            CHECK(select(0, &rs, NULL, NULL, &tv) == 0);
            CHECK(!ioctlsocket(u, FIONBIO, &one));
        }
        /* a port unreachable is the reset (once), with SIO_UDP_CONNRESET on */
        send_icmp_error(raw, 3, 3, ntohs(ua.sin_port), 9);
        Sleep(30);
        if (connreset) EXPECT_ERR(recv(u, b, sizeof b, 0), WSAECONNRESET);
        EXPECT_ERR(recv(u, b, sizeof b, 0), WSAEWOULDBLOCK);
        closesocket(u); closesocket(peer);
    }
    closesocket(raw);
}

/* bug (round 2 review F3): a thread terminated (or ended with ExitThread from an APC) inside a
 * blocking call kept the socket's fd pinned for good: closesocket sent no FIN and a listening port
 * stayed bound until the process ended */
static DWORD WINAPI blocked_recv(void *p) { char b[4]; recv((SOCKET)p, b, sizeof b, 0); return 0; }
static DWORD WINAPI blocked_accept(void *p) { accept((SOCKET)p, NULL, NULL); return 0; }
static void WINAPI exit_apc(ULONG_PTR p) { ExitThread((DWORD)p); }
static void terminate_in_call(void)
{
    for (int how = 0; how < 2; how++) {
        SOCKET c, srv; tcp_pair(&c, &srv);
        HANDLE t = CreateThread(NULL, 0, blocked_recv, (void *)srv, 0, NULL);
        Sleep(100);
        if (how == 0) CHECK(TerminateThread(t, 7));
        else CHECK(QueueUserAPC(exit_apc, t, 7));
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
        DWORD code = 0; CHECK(GetExitCodeThread(t, &code) && code == 7);
        CloseHandle(t);
        CHECK(!closesocket(srv));
        DWORD to = 2000; char b[4];
        CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to));
        int r = recv(c, b, sizeof b, 0);
        if (r) printf("terminate_in_call %d: peer recv %d error %d\n", how, r, WSAGetLastError());
        CHECK(r == 0);   /* the FIN */
        closesocket(c);
        /* a listening socket: its port is free again after closesocket */
        struct sockaddr_in a; SOCKET l = listener(&a);
        t = CreateThread(NULL, 0, blocked_accept, (void *)l, 0, NULL);
        Sleep(100);
        if (how == 0) CHECK(TerminateThread(t, 7));
        else CHECK(QueueUserAPC(exit_apc, t, 7));
        CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
        CloseHandle(t);
        CHECK(!closesocket(l));
        SOCKET l2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        r = bind(l2, (struct sockaddr *)&a, sizeof a);
        if (r) printf("terminate_in_call %d: bind again %d error %d\n", how, r, WSAGetLastError());
        CHECK(!r && !listen(l2, 1));
        closesocket(l2);
    }
}

/* bug (round 2 review F7): a synchronous ReadFile on a socket ran queued APCs while it waited; on
 * Windows only the Winsock calls are alertable */
static DWORD WINAPI send_later(void *p) { Sleep(200); send((SOCKET)p, "r", 1, 0); return 0; }
static void readfile_not_alertable(void)
{
    SOCKET c, srv; LONG calls = 0; char b[4]; DWORD n = 9;
    /* only a socket made without WSA_FLAG_OVERLAPPED waits in a ReadFile without an OVERLAPPED (Win11 26100: 87 for the other;
     * own-tests sockrobust.c:779, sweep117 sockread) */
    tcp_pair(&c, &srv);
    CHECK(send(srv, "zz", 2, 0) == 2);   /* (so that a call which takes it comes back) */
    CHECK(!ReadFile((HANDLE)c, b, sizeof b, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && n == 0);
    closesocket(c); closesocket(srv);
    tcp_pair_of(&c, &srv, 0);
    CHECK(QueueUserAPC(count_apc, GetCurrentThread(), (ULONG_PTR)&calls));
    HANDLE t = CreateThread(NULL, 0, send_later, (void *)srv, 0, NULL);
    CHECK(ReadFile((HANDLE)c, b, sizeof b, &n, NULL) && n == 1 && b[0] == 'r');
    CHECK(calls == 0);
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && calls == 1);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    closesocket(c); closesocket(srv);
}

/* bug (round 2 re-check N1): the pins of calls in flight were linked through their stack frames; a
 * longjmp (or SEH/C++ unwind) out of a blocking recv from an APC left a dangling node (walked at the
 * thread's ExitThread) and the fd pinned: closesocket sent no FIN */
static jmp_buf jump_jb;
static void WINAPI jump_apc(ULONG_PTR p) { (void)p; longjmp(jump_jb, 1); }
static DWORD WINAPI recv_jumped(void *p)
{
    SOCKET s = (SOCKET)p; char b[4];
    if (!setjmp(jump_jb)) { recv(s, b, sizeof b, 0); return 1; }
    CHECK(!closesocket(s));   /* out of the recv by the longjmp: the fd closes now */
    ExitThread(5);
}
static void unwind_out_of_call(void)
{
    SOCKET c, srv; tcp_pair(&c, &srv);
    HANDLE t = CreateThread(NULL, 0, recv_jumped, (void *)srv, 0, NULL);
    Sleep(100);
    CHECK(QueueUserAPC(jump_apc, t, 0));
    CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0);
    DWORD code = 0; CHECK(GetExitCodeThread(t, &code) && code == 5);
    CloseHandle(t);
    DWORD to = 2000; char b[4];
    CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to));
    int r = recv(c, b, sizeof b, 0);
    if (r) printf("unwind_out_of_call: peer recv %d error %d\n", r, WSAGetLastError());
    CHECK(r == 0);   /* the FIN */
    closesocket(c);
}

/* bug (round 2 review F4): select and WSAPoll dropped their hold on the sockets before they slept, so a
 * closesocket from another thread or an APC left them polling a dead (or reused) descriptor until the
 * timeout. Windows: a socket closed during select is readable when it is in the read set, else the
 * select fails with WSAENOTSOCK; WSAPoll reports POLLNVAL (Wine sock.c test_select, test_poll). */
static DWORD WINAPI close_after(void *p) { Sleep(200); closesocket((SOCKET)p); return 0; }
static void WINAPI close_apc(ULONG_PTR p) { closesocket((SOCKET)p); }
static void select_close(void)
{
    for (int mode = 0; mode < 6; mode++) {   /* select read+except, select except, WSAPoll; closed by a thread, then by an APC */
        SOCKET c, srv; tcp_pair(&c, &srv);
        HANDLE t = NULL;
        if (mode < 3) t = CreateThread(NULL, 0, close_after, (void *)c, 0, NULL);
        else CHECK(QueueUserAPC(close_apc, GetCurrentThread(), (ULONG_PTR)c));
        DWORD t0 = GetTickCount();
        int r, kind = mode % 3;
        if (kind < 2) {
            fd_set rs, es; FD_ZERO(&rs); FD_ZERO(&es); FD_SET(c, &es);
            if (!kind) FD_SET(c, &rs);
            struct timeval tv = { 5, 0 };
            WSASetLastError(0xdeadbeef);
            r = select(0, kind ? NULL : &rs, NULL, &es, &tv);
            if (!kind) { CHECK(r == 1); CHECK(rs.fd_count == 1 && rs.fd_array[0] == c); CHECK(es.fd_count == 0); }
            else { CHECK(r == SOCKET_ERROR); CHECK(WSAGetLastError() == WSAENOTSOCK); }
        } else {
            WSAPOLLFD pf = { c, POLLRDNORM, (SHORT)0xdead };
            r = WSAPoll(&pf, 1, 5000);
            CHECK(r == 1); CHECK(pf.revents == POLLNVAL);
        }
        DWORD el = GetTickCount() - t0;
        if (el >= 2000) printf("select_close %d: %d after %lu ms\n", mode, r, el);
        CHECK(el < 2000);   /* at the close, not at the timeout */
        if (t) { WaitForSingleObject(t, 2000); CloseHandle(t); }
        closesocket(srv);
    }
}

/* ------------------------------------------------------------------ address text, host name */

static void address_text(void)
{
    /* Windows' inet_addr is RtlIpv4StringToAddressA up to a NUL or a space (bug: inet_aton rules) */
    static const struct { const char *s; ULONG a; } t[] = {
        { "1.2.3.4", 0x04030201 }, { "1 2 3 4", 0x01000000 }, { "1.2.3. 4", 0xffffffff }, { "1.2.3 .4", 0x03000201 },
        { "3.4.5.6.7", 0xffffffff }, { "3.4.5.6  7", 0x06050403 }, { " 3.4.5.6", 0xffffffff }, { "\t3.4.5.6", 0xffffffff },
        { "3.4.5.6 ", 0x06050403 }, { "1.2.3", 0x03000201 }, { ".1.2.3", 0xffffffff }, { "1.2.3.0a", 0xffffffff },
        { "1.1.1.-2", 0xffffffff }, { "203569230", 0x4e38220c }, { "0x2134", 0x34210000 }, { "1234BEEF", 0xffffffff },
        { "017700000001", 0x0100007f }, { "0777", 0xff010000 }, { "::1", 0xffffffff }, { "1.2.3.256", 0xffffffff },
        { "255.255.255.255", 0xffffffff }, { "", 0xffffffff }, { " ", 0 }, { "\t", 0xffffffff }, { "1.2.3\t", 0x03000201 },
        { "1.2.3\n9", 0x03000201 }, { "1.2.3\x01", 0xffffffff },
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        WSASetLastError(0xdeadbeef);
        ULONG a = inet_addr(t[i].s);
        if (a != t[i].a) printf("inet_addr(\"%s\") = %#lx, want %#lx\n", t[i].s, a, t[i].a);
        CHECK(a == t[i].a && WSAGetLastError() == 0xdeadbeef);
    }
    WSASetLastError(0xdeadbeef);
    CHECK(inet_addr(null_ptr) == INADDR_NONE && WSAGetLastError() == WSAEFAULT);   /* bug: crashed */

    ULONG v4 = 0xdeadbeef; char buf[64]; WCHAR wbuf[64];
    EXPECT_ERR(inet_pton(AF_INET, null_ptr, &v4), WSAEFAULT);
    EXPECT_ERR(inet_pton(AF_UNSPEC, "127.0.0.1", &v4), WSAEAFNOSUPPORT);
    EXPECT_ERR(InetPtonW(AF_INET, null_ptr, &v4), WSAEFAULT);
    WSASetLastError(0xdeadbeef);
    CHECK(inet_pton(AF_INET, "1.2.3", &v4) == 0 && v4 == 0xdeadbeef && WSAGetLastError() == 0xdeadbeef);
    CHECK(InetPtonW(AF_INET, L"1.2.3", &v4) == 0 && v4 == 0xdeadbeef && WSAGetLastError() == WSAEINVAL);
    CHECK(inet_pton(AF_INET, "1.2.3.4", &v4) == 1 && v4 == 0x04030201);
    IN6_ADDR v6;
    CHECK(inet_pton(AF_INET6, "::1", &v6) == 1 && v6.s6_bytes[15] == 1);
    /* inet_ntop: NULL or short output fails without writing (bug: a short buffer was written) */
    memset(buf, 'x', sizeof buf);
    WSASetLastError(0);
    CHECK(inet_ntop(AF_INET, &v4, buf, 7) == NULL && WSAGetLastError() == WSAEINVAL && buf[0] == 'x');
    CHECK(inet_ntop(AF_INET, &v4, null_ptr, 64) == NULL && WSAGetLastError() == WSAEINVAL);
    CHECK(inet_ntop(AF_INET, &v4, buf, 8) == buf && !strcmp(buf, "1.2.3.4"));
    CHECK(inet_ntop(12345, &v4, buf, sizeof buf) == NULL && WSAGetLastError() == WSAEAFNOSUPPORT);
    wbuf[0] = 'x';
    CHECK(InetNtopW(AF_INET, &v4, wbuf, 7) == NULL && wbuf[0] == 'x');   /* bug: the length was ignored */
    CHECK(InetNtopW(AF_INET6, &v6, wbuf, 64) == wbuf && !wcscmp(wbuf, L"::1"));

    /* gethostname: the whole name or WSAEFAULT with the buffer untouched (bug: NULL crashed, short got truncated) */
    char name[256];
    EXPECT_ERR(gethostname(null_ptr, 256), WSAEFAULT);
    CHECK(!gethostname(name, sizeof name) && name[0]);
    int len = (int)strlen(name);
    strcpy(buf, "deadbeef");
    EXPECT_ERR(gethostname(buf, len), WSAEFAULT);
    CHECK(!strcmp(buf, "deadbeef"));
    CHECK(!gethostname(buf, len + 1) && !strcmp(buf, name));
    WCHAR wname[256];
    EXPECT_ERR(GetHostNameW(null_ptr, 256), WSAEFAULT);
    EXPECT_ERR(GetHostNameW(wname, len), WSAEFAULT);
    CHECK(!GetHostNameW(wname, 256) && (int)wcslen(wname) == len);
}

/* bugs (round 2): inet_pton/inet_ntop and WSAStringToAddress/WSAAddressToString used glibc rules and
 * atoi ports; Windows builds them on RtlIpv4/RtlIpv6 (expected values from Wine's protocol.c, which
 * runs on Windows) */
static void address_text_windows(void)
{
    /* inet_pton writes the address as far as it parses, even when it returns 0 */
    DWORD v4 = 0xdeadbeef;
    WSASetLastError(0xdeadbeef);
    CHECK(inet_pton(AF_INET, "1.1.1.0a", &v4) == 0 && v4 == 0x00010101 && WSAGetLastError() == 0xdeadbeef);
    v4 = 0xdeadbeef;
    CHECK(inet_pton(AF_INET, "127.127.127.255:123", &v4) == 0 && v4 == 0xff7f7f7f);
    v4 = 0xdeadbeef;
    CHECK(inet_pton(AF_INET, "1.1.1.010", &v4) == 0 && v4 == 0xdeadbeef);   /* strict: no octal */
    USHORT w[8];
    memset(w, 0xab, sizeof w);
    CHECK(inet_pton(AF_INET6, "1111:2222:3333:4444:5555::0x88", w) == 0 && w[4] == 0x5555 && w[5] == 0 && w[7] == 0x8800);
    memset(w, 0xab, sizeof w);
    CHECK(inet_pton(AF_INET6, "1111:2222:", w) == 0 && w[0] == 0x1111 && w[1] == 0x2222 && w[2] == 0xabab);
    memset(w, 0xab, sizeof w);
    CHECK(inet_pton(AF_INET6, "1::001.2.3.4", w) == 1 && w[0] == 0x100 && w[6] == 0x201 && w[7] == 0x403);   /* glibc refused */
    memset(w, 0xab, sizeof w);
    CHECK(inet_pton(AF_INET6, "::0:a:b:c:d:e:f", w) == 1 && w[1] == 0 && w[2] == 0xa00 && w[7] == 0xf00);
    WSASetLastError(0xdeadbeef);
    CHECK(InetPtonW(AF_INET6, L"2001::FFD3::57ab", w) == 0 && WSAGetLastError() == WSAEINVAL);
    EXPECT_ERR(inet_pton(AF_INET6, "::1", null_ptr), WSAEFAULT);

    /* inet_ntop: ISATAP, IPv4-compatible and -mapped like Windows (glibc: fe80::5efe:a00:1) */
    static const struct { USHORT w[8]; const char *s; } nt[] = {
        { { 0x80fe, 0, 0, 0, 0, 0xfe5e, 0x000a, 0x0100 }, "fe80::5efe:10.0.0.1" },
        { { 0, 0, 0, 0, 0, 0, 0x0201, 0x0403 }, "::1.2.3.4" },
        { { 0, 0, 0, 0, 0, 0xffff, 0x0201, 0x0403 }, "::ffff:1.2.3.4" },
        { { 0, 0, 0, 0, 0xffff, 0, 0x0201, 0x0403 }, "::ffff:0:1.2.3.4" },
        { { 0x0100, 0, 0, 0x0200, 0, 0, 0x0300, 0x0400 }, "1::2:0:0:3:4" },
    };
    char buf[64]; WCHAR wbuf[64];
    for (int i = 0; i < (int)(sizeof nt / sizeof *nt); i++) {
        CHECK(inet_ntop(AF_INET6, (void *)nt[i].w, buf, sizeof buf) == buf && !strcmp(buf, nt[i].s));
        CHECK(InetNtopW(AF_INET6, (void *)nt[i].w, wbuf, 64) == wbuf && wbuf[0] == (WCHAR)nt[i].s[0] && wcslen(wbuf) == strlen(nt[i].s));
        if (strcmp(buf, nt[i].s)) printf("inet_ntop %d: %s, want %s\n", i, buf, nt[i].s);
    }
    CHECK(inet_ntop(AF_INET6, (void *)nt[0].w, buf, strlen(nt[0].s)) == NULL && WSAGetLastError() == WSAEINVAL);
    CHECK(inet_ntop(AF_INET6, (void *)nt[0].w, buf, strlen(nt[0].s) + 1) == buf);

    /* WSAStringToAddress: ports never 0, hex/octal allowed, the sockaddr zeroed and partly filled on failure */
    static const struct { const char *s; ULONG addr; USHORT port; int err; } st[] = {
        { "127.127.127.127:0", 0x7f7f7f7f, 0, WSAEINVAL }, { "127.127.127.127:", 0x7f7f7f7f, 0, WSAEINVAL },
        { "127.127.127.127:65537", 0x7f7f7f7f, 0, WSAEINVAL }, { "127.127.127.127:0xAbCd", 0x7f7f7f7f, 43981, 0 },
        { "127.127.127.127:010", 0x7f7f7f7f, 8, 0 }, { "1.1.1.008", 0x01010100, 0, WSAEINVAL }, { "1:1", 1, 1, 0 },
        { "0x123456789", 0x23456789, 0, 0 }, { "", 0, 0, WSAEINVAL }, { "3.4.5.6 ", 0x03040506, 0, WSAEINVAL },
    };
    for (int i = 0; i < (int)(sizeof st / sizeof *st); i++) {
        SOCKADDR_IN sa; int len = sizeof sa + 10;
        memset(&sa, 0xab, sizeof sa);
        WSASetLastError(0xdeadbeef);
        int r = WSAStringToAddressA((char *)st[i].s, AF_INET, NULL, (SOCKADDR *)&sa, &len);
        int ok = r == (st[i].err ? SOCKET_ERROR : 0) && (!st[i].err || WSAGetLastError() == st[i].err) &&
                 sa.sin_family == (st[i].err ? 0 : AF_INET) && sa.sin_addr.s_addr == htonl(st[i].addr) && sa.sin_port == htons(st[i].port) &&
                 len == (st[i].err ? (int)sizeof sa + 10 : (int)sizeof sa);
        if (!ok) { printf("WSAStringToAddressA(\"%s\") = %d (%d) family %u addr %08lx port %u len %d\n", st[i].s, r, WSAGetLastError(), sa.sin_family, sa.sin_addr.s_addr, ntohs(sa.sin_port), len); fails++; }
    }
    SOCKADDR_IN6 s6; int len6 = sizeof s6;
    memset(&s6, 0xab, sizeof s6);
    CHECK(!WSAStringToAddressW(L"[fe80::1%4]:65535", AF_INET6, NULL, (SOCKADDR *)&s6, &len6) && len6 == sizeof s6 &&
          s6.sin6_family == AF_INET6 && s6.sin6_port == 0xffff && s6.sin6_scope_id == 4 && s6.sin6_flowinfo == 0 && s6.sin6_addr.s6_bytes[0] == 0xfe);
    memset(&s6, 0xab, sizeof s6); len6 = sizeof s6;
    EXPECT_ERR(WSAStringToAddressA("::1]:65535", AF_INET6, NULL, (SOCKADDR *)&s6, &len6), WSAEINVAL);
    CHECK(s6.sin6_family == 0 && s6.sin6_port == 0 && s6.sin6_addr.s6_bytes[15] == 1);
    len6 = 4;
    EXPECT_ERR(WSAStringToAddressA("::1", AF_INET6, NULL, (SOCKADDR *)&s6, &len6), WSAEFAULT);
    CHECK(len6 == sizeof s6);
    len6 = sizeof s6;
    EXPECT_ERR(WSAStringToAddressA(null_ptr, AF_INET6, NULL, (SOCKADDR *)&s6, &len6), WSAEINVAL);
    EXPECT_ERR(WSAStringToAddressA("::1", AF_INET6, NULL, null_ptr, &len6), WSAEFAULT);
    EXPECT_ERR(WSAStringToAddressA("1.2.3.4", AF_UNIX, NULL, (SOCKADDR *)&s6, &len6), WSAEINVAL);

    /* WSAAddressToString: IPv6 with scope and port, Windows' IPv6 forms, Bluetooth */
    memset(&s6, 0, sizeof s6);
    s6.sin6_family = AF_INET6; s6.sin6_port = htons(80); s6.sin6_scope_id = 3;
    memcpy(&s6.sin6_addr, nt[0].w, 16);
    DWORD n = sizeof buf;
    CHECK(!WSAAddressToStringA((SOCKADDR *)&s6, sizeof s6, NULL, buf, &n) && !strcmp(buf, "[fe80::5efe:10.0.0.1%3]:80") && n == strlen(buf) + 1);
    n = 5;
    EXPECT_ERR(WSAAddressToStringW((SOCKADDR *)&s6, sizeof s6, NULL, wbuf, &n), WSAEFAULT);
    CHECK(n == strlen("[fe80::5efe:10.0.0.1%3]:80") + 1);
    EXPECT_ERR(WSAAddressToStringA((SOCKADDR *)&s6, sizeof s6 - 1, NULL, buf, &n), WSAEFAULT);   /* too short for its family */
#pragma pack(push, 1)
    struct { USHORT fam; ULONGLONG bt; GUID svc; ULONG port; } bth = { 32, 0xdeadbeefcafeULL, { 0 }, 200 };
#pragma pack(pop)
    n = sizeof buf;
    CHECK(!WSAAddressToStringA((SOCKADDR *)&bth, sizeof bth, NULL, buf, &n) && !strcmp(buf, "(DE:AD:BE:EF:CA:FE):200"));
    n = 64;
    CHECK(!WSAAddressToStringW((SOCKADDR *)&bth, sizeof bth, NULL, wbuf, &n) && !wcscmp(wbuf, L"(DE:AD:BE:EF:CA:FE):200") && n == 24);
    bth.fam = 99; n = sizeof buf;
    EXPECT_ERR(WSAAddressToStringA((SOCKADDR *)&bth, sizeof bth, NULL, buf, &n), WSAEINVAL);
}

/* bug (round 2): Winsock worked before WSAStartup and after the last WSACleanup, and WSACleanup
 * without WSAStartup succeeded; Windows fails with WSANOTINITIALISED (Wine sock.c test_WithoutWSAStartup,
 * protocol.c test_startup) */
static void not_initialised(void)
{
    struct sockaddr_in a = loopback(0); char buf[64]; DWORD n = sizeof buf; int len = sizeof a;
    struct addrinfo *ai = NULL; fd_set rs; FD_ZERO(&rs); struct timeval tv = { 0, 0 };
    EXPECT_ERR(WSACleanup(), WSANOTINITIALISED);
    WSASetLastError(0xdeadbeef);
    CHECK(socket(AF_INET, SOCK_STREAM, 0) == INVALID_SOCKET && WSAGetLastError() == WSANOTINITIALISED);
    WSASetLastError(0xdeadbeef);
    CHECK(WSASocketA(0, 0, 0, NULL, 0, 0) == INVALID_SOCKET && WSAGetLastError() == WSANOTINITIALISED);
    WSASetLastError(0xdeadbeef);
    CHECK(gethostbyname("localhost") == NULL && WSAGetLastError() == WSANOTINITIALISED);
    CHECK(getaddrinfo("127.0.0.1", NULL, NULL, &ai) == WSANOTINITIALISED && !ai);
    EXPECT_ERR(gethostname(buf, sizeof buf), WSANOTINITIALISED);
    EXPECT_ERR(select(0, &rs, NULL, NULL, &tv), WSANOTINITIALISED);
    EXPECT_ERR(WSAStringToAddressA("1.2.3.4", AF_INET, NULL, (SOCKADDR *)&a, &len), WSANOTINITIALISED);
    EXPECT_ERR(WSAAddressToStringA((SOCKADDR *)&a, sizeof a, NULL, buf, &n), WSANOTINITIALISED);
    WSASetLastError(0xdeadbeef);
    CHECK(getservbyname("http", "tcp") == NULL && WSAGetLastError() == WSANOTINITIALISED);
    /* the byte-order and address helpers need no WSAStartup */
    CHECK(htons(1) == 0x100 && inet_addr("1.2.3.4") == 0x04030201);
    DWORD v4; CHECK(inet_pton(AF_INET, "1.2.3.4", &v4) == 1);

    /* WSAStartup: versions, data, error order */
    static const struct { WORD ver, agreed; } vt[] = {
        { MAKEWORD(0, 0), MAKEWORD(2, 2) }, { MAKEWORD(0, 1), MAKEWORD(2, 2) }, { MAKEWORD(1, 0), MAKEWORD(1, 0) },
        { MAKEWORD(1, 2), MAKEWORD(1, 1) }, { MAKEWORD(1, 0xff), MAKEWORD(1, 1) }, { MAKEWORD(2, 1), MAKEWORD(2, 1) },
        { MAKEWORD(2, 3), MAKEWORD(2, 2) }, { MAKEWORD(3, 0), MAKEWORD(2, 2) }, { MAKEWORD(0xff, 0), MAKEWORD(2, 2) },
    };
    for (int i = 0; i < (int)(sizeof vt / sizeof *vt); i++) {
        WSADATA d; memset(&d, 0xcc, sizeof d); d.lpVendorInfo = (void *)0xdeadbeef;
        int major = LOBYTE(vt[i].ver);
        int r = WSAStartup(vt[i].ver, &d);
        CHECK(r == (major ? 0 : WSAVERNOTSUPPORTED));
        CHECK(d.wVersion == vt[i].agreed && d.wHighVersion == 0x202 && d.lpVendorInfo == (void *)0xdeadbeef);
        CHECK(!strcmp(d.szDescription, "WinSock 2.0") && !strcmp(d.szSystemStatus, "Running"));
        CHECK(d.iMaxSockets == (major == 1 ? 32767 : 0) && d.iMaxUdpDg == (major == 1 ? 65467 : 0));
        if (!r) {
            CHECK(!WSAStartup(vt[i].ver, &d));
            WSASetLastError(0xdeadbeef);
            CHECK(!WSACleanup() && WSAGetLastError() == 0);
            CHECK(!WSACleanup());
        }
        EXPECT_ERR(WSACleanup(), WSANOTINITIALISED);
        CHECK(WSAStartup(vt[i].ver, NULL) == (major ? WSAEFAULT : WSAVERNOTSUPPORTED));
    }
    /* after the last WSACleanup an open socket's calls are refused, and the socket (every handle of it)
       is gone once Winsock starts again; an inner WSACleanup leaves sockets alone */
    WSADATA d; CHECK(!WSAStartup(MAKEWORD(2, 2), &d));
    CHECK(!WSAStartup(MAKEWORD(2, 2), &d));
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0), dup = INVALID_SOCKET;
    CHECK(s != INVALID_SOCKET);
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)s, GetCurrentProcess(), (HANDLE *)&dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(!WSACleanup());
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a));   /* still started once */
    CHECK(!WSACleanup());
    EXPECT_ERR(getsockname(s, (struct sockaddr *)&a, &len), WSANOTINITIALISED);
    EXPECT_ERR(closesocket(s), WSANOTINITIALISED);
    CHECK(!WSAStartup(MAKEWORD(2, 2), &d));
    len = sizeof a;
    EXPECT_ERR(getsockname(s, (struct sockaddr *)&a, &len), WSAENOTSOCK);
    EXPECT_ERR(send(dup, "x", 1, 0), WSAENOTSOCK);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT && CloseHandle(ev));   /* other handles stay */
    CHECK(!WSACleanup());
}

/* ------------------------------------------------------------------ socket state */

static void socket_state(void)
{
    /* listen on an unbound socket (bug: Linux auto-bound it and a later accept waited forever) */
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    EXPECT_ERR(listen(s, 1), WSAEINVAL);
    struct sockaddr_in a = loopback(0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 1) && !listen(s, 5));   /* listening again is fine */
    closesocket(s);
    s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    EXPECT_ERR(listen(s, 1), WSAEINVAL);
    closesocket(s);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a));
    EXPECT_ERR(listen(s, 1), WSAEOPNOTSUPP);
    closesocket(s);

    /* SIOCATMARK is TRUE while no OOB data waits (bug: Linux's "at the mark" said FALSE without any) */
    SOCKET c, srv; tcp_pair(&c, &srv);
    u_long mark = 0xdead;
    CHECK(!ioctlsocket(srv, SIOCATMARK, &mark) && mark == 1);
    CHECK(send(c, "ab", 2, 0) == 2 && send(c, "!", 1, MSG_OOB) == 1);
    Sleep(50);
    CHECK(!ioctlsocket(srv, SIOCATMARK, &mark) && mark == 0);
    char b[8];
    CHECK(recv(srv, b, 1, MSG_OOB) == 1 && b[0] == '!');
    CHECK(!ioctlsocket(srv, SIOCATMARK, &mark) && mark == 1);
    DWORD size;
    CHECK(!WSAIoctl(srv, SIOCATMARK, NULL, 0, &mark, sizeof mark, &size, NULL, NULL) && mark == 1 && size == 4);
    closesocket(c); closesocket(srv);
}

static DWORD WINAPI pipe_writer(void *h) { DWORD n; Sleep(100); WriteFile(h, "p", 1, &n, NULL); return 0; }
/* WSAGetOverlappedResult: AFD's status -> error table (bug: success codes failed, most codes said WSAEINVAL) */
static void overlapped_result(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    WSAOVERLAPPED ov = { 0 }; DWORD size, flags;
    WSASetLastError(0xdeadbeef);
    CHECK(!WSAGetOverlappedResult((SOCKET)0xdeadbeef, &ov, &size, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK);
    static const struct { DWORD st; BOOL ret; int err; } t[] = {
        { 0, TRUE, 0xdeadbeef }, { 0x103, FALSE, WSA_IO_INCOMPLETE }, { 0x80000005, FALSE, WSAEMSGSIZE },
        { 0xC0000120, FALSE, WSA_OPERATION_ABORTED }, { 0xC000020D, FALSE, WSAECONNRESET }, { 0xC000020C, FALSE, WSAECONNRESET },
        { 0xC00000B0, FALSE, WSAESHUTDOWN }, { 0xC0000140, FALSE, WSAENOTCONN }, { 0xC0000236, FALSE, WSAECONNREFUSED },
        { 0xC000023F, FALSE, WSAECONNRESET }, { 0xC0000240, FALSE, WSAEINTR }, { 0xC0000237, FALSE, WSAEDISCON },
        { 0xC0000350, FALSE, WSAEHOSTDOWN }, { 0xC0000001, FALSE, WSAEINVAL }, { 0xC0001234, FALSE, WSAEINVAL },
        { 0xC00703E4, FALSE, WSA_IO_INCOMPLETE }, { 0x00000001, TRUE, -1 },
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        ov.Internal = t[i].st; ov.InternalHigh = 7; size = 0; flags = 0xdead;
        WSASetLastError(0xdeadbeef);
        BOOL r = WSAGetOverlappedResult(s, &ov, &size, FALSE, &flags);
        if (r != t[i].ret || (t[i].err != -1 && WSAGetLastError() != t[i].err)) printf("status %#lx: ret %d err %d\n", t[i].st, r, WSAGetLastError());
        CHECK(r == t[i].ret);
        if (t[i].err != -1) CHECK(WSAGetLastError() == t[i].err);
        if (t[i].st != 0x103) CHECK(size == 7);
    }
    ov.Internal = 0;
    WSASetLastError(0xdeadbeef);
    CHECK(!WSAGetOverlappedResult(s, &ov, BAD, FALSE, &flags) && WSAGetLastError() == WSAEFAULT);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    WSASetLastError(0xdeadbeef);
    CHECK(!WSAGetOverlappedResult((SOCKET)ev, &ov, &size, FALSE, &flags) && WSAGetLastError() == WSAENOTSOCK);
    CloseHandle(ev);
    /* a pipe handle is not taken over as a socket: it stays blocking (Titania's pipes are Unix sockets) */
    HANDLE rd, wr; CHECK(CreatePipe(&rd, &wr, NULL, 0));
    WSAGetOverlappedResult((SOCKET)rd, &ov, &size, FALSE, &flags);
    char pb; DWORD pn = 0;
    HANDLE wt = CreateThread(NULL, 0, pipe_writer, wr, 0, NULL);
    CHECK(ReadFile(rd, &pb, 1, &pn, NULL) && pn == 1 && pb == 'p');
    WaitForSingleObject(wt, 2000); CloseHandle(wt); CloseHandle(rd); CloseHandle(wr);
    /* an overlapped send after shutdown(SD_SEND) ends with WSAESHUTDOWN (bug: WSAECONNRESET) */
    SOCKET c, srv; tcp_pair(&c, &srv);
    CHECK(!shutdown(c, SD_SEND));
    WSABUF wb = { 1, "x" }; DWORD sent = 0;
    ov.hEvent = WSACreateEvent();
    int r = WSASend(c, &wb, 1, &sent, 0, &ov, NULL);
    int e = WSAGetLastError();
    if (r == SOCKET_ERROR && e == WSA_IO_PENDING) { WaitForSingleObject(ov.hEvent, 2000); CHECK(!WSAGetOverlappedResult(c, &ov, &sent, FALSE, &flags)); e = WSAGetLastError(); }
    else CHECK(r == SOCKET_ERROR);
    CHECK(e == WSAESHUTDOWN);
    WSACloseEvent(ov.hEvent);
    closesocket(c); closesocket(srv); closesocket(s);
}

/* bug: the pointer probe read the OVERLAPPED and wrote the old bytes back, so a completion the reactor
 * stored in between was lost: polling WSAGetOverlappedResult(FALSE) said WSA_IO_INCOMPLETE for ever */
static SOCKET ovr_peer; static volatile LONG ovr_go, ovr_stop;
static DWORD WINAPI ovr_sender(void *p)
{
    (void)p;
    while (!ovr_stop) if (InterlockedExchange(&ovr_go, 0)) { for (volatile int i = 0; i < 300; i++) { } send(ovr_peer, "x", 1, 0); }
    return 0;
}
static void overlapped_result_race(void)
{
    SOCKET a; tcp_pair(&ovr_peer, &a);
    BOOL one = TRUE; setsockopt(ovr_peer, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    HANDLE t = CreateThread(NULL, 0, ovr_sender, NULL, 0, NULL);
    int lost = 0;
    for (int i = 0; i < 20000 && !lost; i++) {
        char c; WSABUF wb = { 1, &c }; DWORD got = 0, fl = 0; WSAOVERLAPPED ov = { 0 };
        int r = WSARecv(a, &wb, 1, &got, &fl, &ov, NULL);
        if (r && WSAGetLastError() != WSA_IO_PENDING) { CHECK(0); break; }
        ovr_go = 1;
        DWORD t0 = GetTickCount();
        while (!WSAGetOverlappedResult(a, &ov, &got, FALSE, &fl)) {
            if (WSAGetLastError() != WSA_IO_INCOMPLETE) { CHECK(0); lost = 1; break; }
            if (GetTickCount() - t0 > 3000) { printf("completion lost at iteration %d\n", i); lost = 1; break; }
        }
        if (!lost) CHECK(got == 1 && c == 'x');
    }
    CHECK(!lost);
    ovr_stop = 1; WaitForSingleObject(t, 5000); CloseHandle(t);
    /* WSAGetOverlappedResult only reads the OVERLAPPED: a read-only one is fine */
    WSAOVERLAPPED *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ro->Internal = 0; ro->InternalHigh = 5;
    DWORD old, got = 0, fl = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &old));
    CHECK(WSAGetOverlappedResult(a, ro, &got, FALSE, &fl) && got == 5);
    WSASetLastError(0xdeadbeef);
    CHECK(!WSAGetOverlappedResult(a, ro, (DWORD *)ro, FALSE, &fl) && WSAGetLastError() == WSAEFAULT);   /* the count is written */
    VirtualFree(ro, 0, MEM_RELEASE);
    closesocket(a); closesocket(ovr_peer);
}

/* ------------------------------------------------------------------ buffer arrays and source addresses */

static void buffer_arrays(void)
{
    SOCKET srv = socket(AF_INET, SOCK_DGRAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = loopback(0); int n = sizeof sa;
    bind(srv, (struct sockaddr *)&sa, sizeof sa); getsockname(srv, (struct sockaddr *)&sa, &n);
    CHECK(!connect(u, (struct sockaddr *)&sa, sizeof sa));
    DWORD sent = 0, got = 0, flags = 0; char buf[64];
    EXPECT_ERR(WSASend(u, null_ptr, 1, &sent, 0, NULL, NULL), WSAEINVAL);   /* (Win11 26100, sockrobust:1211) */
    WSABUF one = { 4, "abcd" };
    EXPECT_ERR(WSASend(u, &one, 0x7fffffff, &sent, 0, NULL, NULL), WSAEINVAL);   /* bug: the vector allocation aborted (Win11 26100: as wave_950:66) */
    /* more buffers than the small array: one datagram, in order */
    WSABUF many[20]; char parts[20][2];
    for (int i = 0; i < 20; i++) { parts[i][0] = (char)('a' + i); many[i].buf = parts[i]; many[i].len = 1; }
    CHECK(!WSASend(u, many, 20, &sent, 0, NULL, NULL) && sent == 20);
    struct sockaddr_in from; int fl = sizeof from;
    CHECK(recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) == 20 && !memcmp(buf, "abcdefghijklmnopqrst", 20));
    /* a source buffer smaller than an address fails before the datagram is taken (bug: negative lengths overwrote memory) */
    CHECK(send(u, "data", 4, 0) == 4);
    Sleep(20);
    char tiny[32]; memset(tiny, 'A', sizeof tiny); fl = 1;
    EXPECT_ERR(recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)tiny, &fl), WSAEFAULT);
    CHECK(tiny[0] == 'A' && fl == 1);
    fl = -1;
    EXPECT_ERR(recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)tiny, &fl), WSAEFAULT);
    WSABUF wb = { sizeof buf, buf }; fl = 4;
    EXPECT_ERR(WSARecvFrom(srv, &wb, 1, &got, &flags, (struct sockaddr *)tiny, &fl, NULL, NULL), WSAEFAULT);
    CHECK(tiny[0] == 'A');
    fl = sizeof from; flags = 0;
    CHECK(!WSARecvFrom(srv, &wb, 1, &got, &flags, (struct sockaddr *)&from, &fl, NULL, NULL) && got == 4 && !memcmp(buf, "data", 4) && fl == sizeof from);
    /* an unreadable length pointer is WSAEFAULT (bug: read unprobed) */
    EXPECT_ERR(recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)&from, BAD), WSAEFAULT);
    fl = sizeof from;
    EXPECT_ERR(recvfrom(srv, buf, sizeof buf, 0, BAD, &fl), WSAEFAULT);
    /* the overlapped forms check the buffer array like the others (bug: WSASendMsg/WSARecvMsg did not) */
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
    WSAMSG msg = { 0 }; msg.lpBuffers = null_ptr; msg.dwBufferCount = 1;
    EXPECT_ERR(WSASendMsg(u, &msg, 0, &sent, &ov, NULL), WSAEINVAL);   /* Win11 26100 sweep162 arrays_overlapped.WSASendMsg.udp_bound.NULL_array_count_1 & sockrobust:1240 */
    msg.lpBuffers = BAD; msg.dwBufferCount = 1;
    EXPECT_ERR(WSASendMsg(u, &msg, 0, &sent, &ov, NULL), WSAEFAULT);
    /* > IOV_MAX WSASendMsg: unreadable tail fails cleanly with WSAEFAULT, and valid 1200-buf coalesced send succeeds */
    {
        BYTE *tail_pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(tail_pg && VirtualAlloc(tail_pg, 4096, MEM_COMMIT, PAGE_READWRITE));
        if (tail_pg) {
            msg.lpBuffers = (WSABUF *)(tail_pg + 4096 - sizeof(WSABUF)); msg.dwBufferCount = 2000;
            EXPECT_ERR(WSASendMsg(u, &msg, 0, &sent, &ov, NULL), WSAEFAULT);
            VirtualFree(tail_pg, 0, MEM_RELEASE);
        }
    }
    GUID rg = WSAID_WSARECVMSG; LPFN_WSARECVMSG precvmsg = NULL; DWORD sz;
    CHECK(!WSAIoctl(srv, SIO_GET_EXTENSION_FUNCTION_POINTER, &rg, sizeof rg, &precvmsg, sizeof precvmsg, &sz, NULL, NULL));
    if (precvmsg) {
        msg.lpBuffers = null_ptr; msg.dwBufferCount = 1;
        EXPECT_ERR(precvmsg(srv, &msg, &got, &ov, NULL), WSA_IO_PENDING);   /* Win11 26100 sweep162 arrays_overlapped.WSARecvMsg.udp_bound.NULL_array_count_1 & sockrobust:1247 */
        CHECK(CancelIoEx((HANDLE)srv, &ov));
        CHECK(!WSAGetOverlappedResult(srv, &ov, &got, TRUE, &flags) && WSAGetLastError() == WSA_OPERATION_ABORTED);
        WSAResetEvent(ov.hEvent);
        msg.lpBuffers = BAD; msg.dwBufferCount = 1;
        EXPECT_ERR(precvmsg(srv, &msg, &got, &ov, NULL), WSAEFAULT);
        /* > IOV_MAX WSARecvMsg: unreadable tail -> WSAEFAULT, and valid 1200-buf coalesced WSASendMsg + WSARecvMsg roundtrip */
        {
            BYTE *tail_pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
            CHECK(tail_pg && VirtualAlloc(tail_pg, 4096, MEM_COMMIT, PAGE_READWRITE));
            if (tail_pg) {
                msg.lpBuffers = (WSABUF *)(tail_pg + 4096 - sizeof(WSABUF)); msg.dwBufferCount = 5000;
                EXPECT_ERR(precvmsg(srv, &msg, &got, &ov, NULL), WSAEFAULT);
                VirtualFree(tail_pg, 0, MEM_RELEASE);
            }
            WSABUF *cb_tx = (WSABUF *)malloc(1200 * sizeof(WSABUF));
            WSABUF *cb_rx = (WSABUF *)malloc(1200 * sizeof(WSABUF));
            char *txd = (char *)malloc(1200), *rxd = (char *)malloc(1200);
            CHECK(cb_tx && cb_rx && txd && rxd);
            if (cb_tx && cb_rx && txd && rxd) {
                for (int i = 0; i < 1200; i++) {
                    txd[i] = (char)(0x20 + (i % 95));
                    rxd[i] = 0;
                    cb_tx[i].buf = txd + i; cb_tx[i].len = 1;
                    cb_rx[i].buf = rxd + i; cb_rx[i].len = 1;
                }
                WSAMSG sm = { 0 }, rm = { 0 };
                sm.lpBuffers = cb_tx; sm.dwBufferCount = 1200;
                rm.lpBuffers = cb_rx; rm.dwBufferCount = 1200;
                WSAResetEvent(ov.hEvent);
                int s_rc = WSASendMsg(u, &sm, 0, &sent, &ov, NULL);
                if (s_rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
                    DWORD fl2 = 0;
                    CHECK(WSAGetOverlappedResult(u, &ov, &sent, TRUE, &fl2));
                } else {
                    CHECK(s_rc == 0);
                }
                CHECK(sent == 1200);
                WSAResetEvent(ov.hEvent);
                int r_rc = precvmsg(srv, &rm, &got, &ov, NULL);
                if (r_rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
                    DWORD fl2 = 0;
                    CHECK(WSAGetOverlappedResult(srv, &ov, &got, TRUE, &fl2));
                } else {
                    CHECK(r_rc == 0);
                }
                CHECK(got == 1200 && !memcmp(txd, rxd, 1200));
            }
            free(cb_tx); free(cb_rx); free(txd); free(rxd);
        }
        /* Audit High #13: WSARecvMsg with negative namelen must fail with WSAEFAULT, not wrap & overflow */
        CHECK(send(u, "rm", 2, 0) == 2);
        Sleep(20);
        memset(tiny, 'B', sizeof tiny);
        WSAMSG rmsg = { 0 };
        rmsg.name = (LPSOCKADDR)tiny; rmsg.namelen = -1;
        rmsg.lpBuffers = &wb; rmsg.dwBufferCount = 1;
        EXPECT_ERR(precvmsg(srv, &rmsg, &got, NULL, NULL), WSAEFAULT);
        CHECK(tiny[0] == 'B' && rmsg.namelen == -1);
        EXPECT_ERR(precvmsg(srv, &rmsg, &got, &ov, NULL), WSAEFAULT);
        CHECK(tiny[0] == 'B' && rmsg.namelen == -1);
        /* Drain the queued datagram cleanly */
        fl = sizeof from;
        CHECK(recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl) == 2 && !memcmp(buf, "rm", 2));
    }
    /* Audit High #13: addr_in rejects len < 2 and unreadable pointers in sendto / WSASendTo / WSASendMsg */
    {
        char oneb = 2;
        EXPECT_ERR(sendto(u, "x", 1, 0, (const struct sockaddr *)&oneb, 1), WSAEFAULT);
        EXPECT_ERR(sendto(u, "x", 1, 0, BAD, sizeof from), WSAEFAULT);
        EXPECT_ERR(WSASendTo(u, &one, 1, &sent, 0, (const struct sockaddr *)&oneb, 1, NULL, NULL), WSAEFAULT);
        EXPECT_ERR(WSASendTo(u, &one, 1, &sent, 0, BAD, sizeof from, NULL, NULL), WSAEFAULT);
        WSAMSG sm = { 0 }; sm.lpBuffers = &one; sm.dwBufferCount = 1;
        sm.name = (LPSOCKADDR)&oneb; sm.namelen = 1;
        EXPECT_ERR(WSASendMsg(u, &sm, 0, &sent, NULL, NULL), WSAEFAULT);
        sm.name = (LPSOCKADDR)BAD; sm.namelen = sizeof from;
        EXPECT_ERR(WSASendMsg(u, &sm, 0, &sent, NULL, NULL), WSAEFAULT);
        /* Audit High #13: SIO_ADDRESS_LIST_SORT with huge iAddressCount must not wrap 32-bit size_t */
        struct { INT count; SOCKET_ADDRESS a[1]; } badlist;
        badlist.count = 0x20000001;
        badlist.a[0].lpSockaddr = NULL; badlist.a[0].iSockaddrLength = 0;
        DWORD outn = 0;
        EXPECT_ERR(WSAIoctl(u, SIO_ADDRESS_LIST_SORT, &badlist, sizeof badlist, &badlist, sizeof badlist, &outn, NULL, NULL), WSAEFAULT);
        /* Review Medium #1: SIO_ADDRESS_LIST_SORT must probe pages beyond 1024 bytes */
        char *pg = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL);
        if (pg) {
            DWORD oldp;
            CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
            /* place list 1504 bytes before unmapped page: >1024 bytes readable, but need (200 entries) crosses page 2 */
            char *p = pg + 4096 - 1504;
            *(INT *)p = 200;
            DWORD bufsz = (DWORD)(sizeof(void *) + 200 * sizeof(SOCKET_ADDRESS));
            EXPECT_ERR(WSAIoctl(u, SIO_ADDRESS_LIST_SORT, p, bufsz, p, bufsz, &outn, NULL, NULL), WSAEFAULT);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }
    WSACloseEvent(ov.hEvent);
    closesocket(u); closesocket(srv);

    /* stream sockets ignore from and fromlen, as on Windows (bug: a TCP recvfrom with fromlen 0 failed
       with WSAEFAULT; code that shares one receive helper for TCP and UDP passes such lengths) */
    SOCKET c, s; tcp_pair(&c, &s);
    CHECK(send(c, "hi", 2, 0) == 2); Sleep(20);
    memset(tiny, 'A', sizeof tiny); fl = 0;
    CHECK(recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)tiny, &fl) == 2 && !memcmp(buf, "hi", 2));
    CHECK(tiny[0] == 'A' && fl == 0);   /* untouched */
    CHECK(send(c, "yo", 2, 0) == 2); Sleep(20);
    fl = -5; flags = 0; got = 0;
    CHECK(!WSARecvFrom(s, &wb, 1, &got, &flags, (struct sockaddr *)tiny, &fl, NULL, NULL) && got == 2 && fl == -5 && tiny[0] == 'A');
    ov.hEvent = WSACreateEvent(); fl = 1; flags = 0; got = 0;
    int r = WSARecvFrom(s, &wb, 1, &got, &flags, (struct sockaddr *)tiny, &fl, &ov, NULL);
    CHECK(r == 0 || WSAGetLastError() == WSA_IO_PENDING);
    CHECK(send(c, "ov", 2, 0) == 2);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(WSAGetOverlappedResult(s, &ov, &got, FALSE, &flags) && got == 2 && fl == 1 && tiny[0] == 'A');
    /* Win11 26100: WSARecvMsg/WSASendMsg are datagram/raw only (WSAEINVAL on SOCK_STREAM, before m->name) */
    if (precvmsg) {
        WSAMSG sm = { 0 };
        sm.name = (LPSOCKADDR)BAD; sm.namelen = 16;
        sm.lpBuffers = &wb; sm.dwBufferCount = 1;
        got = 0;
        EXPECT_ERR(precvmsg(s, &sm, &got, NULL, NULL), WSAEINVAL);
        ResetEvent(ov.hEvent);
        EXPECT_ERR(precvmsg(s, &sm, &got, &ov, NULL), WSAEINVAL);
        EXPECT_ERR(WSASendMsg(c, &sm, 0, &sent, NULL, NULL), WSAEINVAL);
    }
    WSACloseEvent(ov.hEvent);
    /* SIOCATMARK with SO_OOBINLINE: FALSE while urgent data is ahead (bug: TRUE before the mark) */
    BOOL on = TRUE; u_long mark = 7;
    CHECK(!setsockopt(s, SOL_SOCKET, SO_OOBINLINE, (char *)&on, sizeof on));
    CHECK(!ioctlsocket(s, SIOCATMARK, &mark) && mark == TRUE);
    CHECK(send(c, "ab", 2, 0) == 2 && send(c, "c", 1, MSG_OOB) == 1); Sleep(50);
    CHECK(!ioctlsocket(s, SIOCATMARK, &mark) && mark == FALSE);
    char in[8]; int k = 0;
    for (int i = 0; i < 10 && k < 3; i++) { int n2 = recv(s, in + k, 3 - k, 0); if (n2 <= 0) break; k += n2; }
    CHECK(k == 3 && !memcmp(in, "abc", 3));
    CHECK(!ioctlsocket(s, SIOCATMARK, &mark) && mark == TRUE);
    closesocket(c); closesocket(s);
}

/* ------------------------------------------------------------------ connect, duplicate */

static void connect_checks(void)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    EXPECT_ERR(connect(l, (struct sockaddr *)&a, sizeof a), WSAEINVAL);   /* bug: WSAEISCONN */
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    GUID g = WSAID_CONNECTEX; LPFN_CONNECTEX cx = NULL; DWORD size, sent;
    CHECK(!WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &cx, sizeof cx, &size, NULL, NULL) && cx);
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
    WSASetLastError(0xdeadbeef);
    CHECK(!cx(l, (struct sockaddr *)&a, sizeof a, NULL, 0, &sent, &ov) && WSAGetLastError() == WSAEINVAL);
    WSASetLastError(0xdeadbeef);
    CHECK(!cx(c, (struct sockaddr *)&a, sizeof a, NULL, 0, &sent, &ov) && WSAGetLastError() == WSAEINVAL);   /* unbound */
    struct sockaddr_in any = loopback(0);
    CHECK(!bind(c, (struct sockaddr *)&any, sizeof any));
    WSASetLastError(0xdeadbeef);
    CHECK(!cx(c, (struct sockaddr *)&a, sizeof a, NULL, 0, &sent, NULL) && WSAGetLastError() == ERROR_INVALID_PARAMETER);   /* bug: WSAEFAULT */
    WSASetLastError(0xdeadbeef);
    CHECK(!cx(c, BAD, sizeof a, NULL, 0, &sent, &ov) && WSAGetLastError() == WSAEFAULT);
    BOOL r = cx(c, (struct sockaddr *)&a, sizeof a, NULL, 0, &sent, &ov);
    CHECK(r || WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0);
    SOCKET acc = accept(l, NULL, NULL);
    CHECK(acc != INVALID_SOCKET);
    WSACloseEvent(ov.hEvent);

    /* WSASocket(0, 0, 0, &info) takes a socket duplicated in this process (bug: only FROM_PROTOCOL_INFO did) */
    WSAPROTOCOL_INFOA info; memset(&info, 0, sizeof info);
    CHECK(!WSADuplicateSocketA(acc, GetCurrentProcessId(), &info));
    SOCKET d = WSASocketA(0, 0, 0, &info, 0, 0);
    CHECK(d != INVALID_SOCKET && d != acc);
    CHECK(send(d, "dup", 3, 0) == 3);
    char buf[8]; CHECK(recv(c, buf, sizeof buf, 0) == 3 && !memcmp(buf, "dup", 3));
    WSAPROTOCOL_INFOW winfo; memset(&winfo, 0, sizeof winfo);
    CHECK(!WSADuplicateSocketW(acc, GetCurrentProcessId(), &winfo));
    SOCKET d2 = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &winfo, 0, 0);
    CHECK(d2 != INVALID_SOCKET && d2 != d);
    closesocket(d2); closesocket(d);
    CHECK(send(acc, "ok", 2, 0) == 2);   /* the original handle still works */
    closesocket(acc); closesocket(c); closesocket(l);
}

/* ------------------------------------------------------------------ WSAIoctl completion, cleared errors */

static int apc_calls; static DWORD apc_err, apc_bytes; static WSAOVERLAPPED *apc_ov;
static void CALLBACK ioctl_apc(DWORD err, DWORD bytes, WSAOVERLAPPED *ov, DWORD flags) { apc_calls++; apc_err = err; apc_bytes = bytes; apc_ov = ov; }
static void ioctl_completion(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long one = 1; DWORD size; int v = 1, len = sizeof v;
    WSAOVERLAPPED ov = { 0 };
    EXPECT_ERR(WSAIoctl(s, FIONBIO, &one, sizeof one, NULL, 0, NULL, &ov, NULL), WSAEFAULT);   /* the count is needed with an OVERLAPPED too */
    EXPECT_ERR(WSAIoctl(s, FIONBIO, &one, sizeof one, NULL, 0, NULL, &ov, ioctl_apc), WSAEFAULT);
    /* bug: the completion routine of an ioctl that finished at once was never called */
    size = 0xdeadbeef; apc_calls = 0;
    CHECK(!WSAIoctl(s, FIONBIO, &one, sizeof one, NULL, 0, &size, &ov, ioctl_apc) && size == 0);
    CHECK(apc_calls == 0);   /* an APC: only in an alertable wait */
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_calls == 1 && apc_err == 0 && apc_bytes == 0 && apc_ov == &ov);
    CHECK(SleepEx(0, TRUE) == 0 && apc_calls == 1);
    /* successful calls clear the error */
    WSASetLastError(0xdeadbeef);
    CHECK(!WSAIoctl(s, FIONBIO, &one, sizeof one, NULL, 0, &size, NULL, NULL) && WSAGetLastError() == 0);
    WSASetLastError(0xdeadbeef);
    CHECK(!getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&v, &len) && WSAGetLastError() == 0);
    WSASetLastError(0xdeadbeef);
    CHECK(!setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&v, sizeof v) && WSAGetLastError() == 0);
    closesocket(s);
}

/* Audit Part 4 #16: select/__WSAFDIsSet >64 sockets, negative/overflow timeval, concurrent getservbyname/byport */
typedef struct { u_int fd_count; SOCKET fd_array[128]; } big_fd_set;
static DWORD WINAPI close_delayed(void *arg)
{
    SOCKET s = (SOCKET)(ULONG_PTR)arg;
    Sleep(40);
    closesocket(s);
    return 0;
}
static void select_large_and_timeval(void)
{
    enum { N = 80 };
    SOCKET socks[N];
    for (int i = 0; i < N; i++) {
        socks[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(socks[i] != INVALID_SOCKET);
    }
    struct sockaddr_in a = loopback(0);
    CHECK(!bind(socks[75], (struct sockaddr *)&a, sizeof a));
    int al = sizeof a;
    CHECK(!getsockname(socks[75], (struct sockaddr *)&a, &al));
    big_fd_set rs, ws;
    rs.fd_count = N;
    ws.fd_count = N;
    for (int i = 0; i < N; i++) { rs.fd_array[i] = socks[i]; ws.fd_array[i] = socks[i]; }
    /* __WSAFDIsSet must see entries beyond index 63 */
    CHECK(__WSAFDIsSet(socks[75], (fd_set *)&rs) != 0);
    CHECK(__WSAFDIsSet(socks[79], (fd_set *)&rs) != 0);
    CHECK(__WSAFDIsSet(INVALID_SOCKET, (fd_set *)&rs) == 0);
    CHECK(__WSAFDIsSet(socks[0], NULL) == 0);
    /* send to socket #75 (>64) and verify select() reports it */
    CHECK(sendto(socks[0], "z", 1, 0, (struct sockaddr *)&a, sizeof a) == 1);
    struct timeval tv = { 1, 0 };
    int r = select(0, (fd_set *)&rs, NULL, NULL, &tv);
    CHECK(r == 1 && rs.fd_count == 1 && __WSAFDIsSet(socks[75], (fd_set *)&rs) != 0 && __WSAFDIsSet(socks[0], (fd_set *)&rs) == 0);
    /* all 80 UDP sockets writable in one select() */
    tv.tv_sec = 0; tv.tv_usec = 100000;
    r = select(0, NULL, (fd_set *)&ws, NULL, &tv);
    CHECK(r == N && ws.fd_count == N && __WSAFDIsSet(socks[79], (fd_set *)&ws) != 0);
    /* a negative timeval is no infinite wait: it is over at once without an error (Win11 26100 sweep162 select.idle_socket.*) */
    static const struct timeval bad_tvs[] = {
        { -1, 0 }, { 0, -1 }, { -1, -1 }, { INT_MIN, 0 }, { 0, INT_MIN }, { -5, 500000 }
    };
    for (unsigned i = 0; i < sizeof bad_tvs / sizeof *bad_tvs; i++) {
        fd_set r1; FD_ZERO(&r1); FD_SET(socks[1], &r1);
        struct timeval btv = bad_tvs[i];
        WSASetLastError(5);
        DWORD t = GetTickCount(); CHECK(select(0, &r1, NULL, NULL, &btv) == 0 && !WSAGetLastError() && !r1.fd_count && GetTickCount() - t < 1000);
    }
    /* huge positive timeval must not overflow 32-bit ms into negative/infinite or WSAEINVAL */
    static const struct timeval big_tvs[] = {
        { 3000000, 0 }, { INT_MAX, 0 }, { 0, INT_MAX }, { INT_MAX, INT_MAX }
    };
    for (unsigned i = 0; i < sizeof big_tvs / sizeof *big_tvs; i++) {
        fd_set w1; FD_ZERO(&w1); FD_SET(socks[1], &w1);
        struct timeval btv = big_tvs[i];
        CHECK(select(0, NULL, &w1, NULL, &btv) == 1 && FD_ISSET(socks[1], &w1));
    }
    /* huge positive timeval on an unready socket wakes cleanly on closesocket */
    SOCKET w = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(!bind(w, (struct sockaddr *)&a, 0) || 1);
    fd_set r2; FD_ZERO(&r2); FD_SET(w, &r2);
    HANDLE ct = CreateThread(NULL, 0, close_delayed, (void *)(ULONG_PTR)w, 0, NULL);
    struct timeval huge = { INT_MAX, INT_MAX };
    CHECK(select(0, &r2, NULL, NULL, &huge) == 1 && FD_ISSET(w, &r2));
    if (ct) { WaitForSingleObject(ct, 5000); CloseHandle(ct); }
    for (int i = 0; i < N; i++) closesocket(socks[i]);
}
typedef struct { const char *name; const char *proto; short nport; volatile LONG bad; } serv_worker_ctx;
static DWORD WINAPI serv_worker(void *arg)
{
    serv_worker_ctx *c = (serv_worker_ctx *)arg;
    for (int i = 0; i < 300; i++) {
        struct servent *s = getservbyname(c->name, c->proto);
        if (!s || !s->s_name || !s->s_proto || strcmp(s->s_name, c->name) || strcmp(s->s_proto, c->proto) || s->s_port != c->nport) {
            InterlockedIncrement(&c->bad);
            break;
        }
        struct servent *p = getservbyport(c->nport, c->proto);
        if (!p || !p->s_name || !p->s_proto || strcmp(p->s_name, c->name) || strcmp(p->s_proto, c->proto) || p->s_port != c->nport) {
            InterlockedIncrement(&c->bad);
            break;
        }
    }
    return 0;
}
static void getserv_concurrent(void)
{
    CHECK(getservbyname(NULL, "tcp") == NULL && WSAGetLastError() == WSANO_DATA);
    static const struct { const char *name; const char *proto; } cand[] = {
        { "http", "tcp" }, { "ssh", "tcp" }, { "domain", "udp" }, { "smtp", "tcp" }, { "ftp", "tcp" }
    };
    serv_worker_ctx ctx[4];
    int n = 0;
    for (unsigned i = 0; i < sizeof cand / sizeof *cand && n < 4; i++) {
        struct servent *s = getservbyname(cand[i].name, cand[i].proto);
        if (s && s->s_name && s->s_proto && !strcmp(s->s_name, cand[i].name) && !strcmp(s->s_proto, cand[i].proto)) {
            struct servent *p = getservbyport(s->s_port, cand[i].proto);
            if (p && p->s_name && !strcmp(p->s_name, cand[i].name)) {
                ctx[n].name = cand[i].name; ctx[n].proto = cand[i].proto; ctx[n].nport = s->s_port; ctx[n].bad = 0;
                n++;
            }
        }
    }
    CHECK(n >= 2);
    HANDLE th[4] = { 0 };
    for (int i = 0; i < n; i++) th[i] = CreateThread(NULL, 0, serv_worker, &ctx[i], 0, NULL);
    for (int i = 0; i < n; i++) if (th[i]) { WaitForSingleObject(th[i], 10000); CloseHandle(th[i]); }
    for (int i = 0; i < n; i++) CHECK(ctx[i].bad == 0);
}

/* ---- Topic 448: Deadlock player-burst Winsock2/UDP regressions ---- */
typedef struct {
    SOCKET sender;
    struct sockaddr_in dst;
    int count;
} udp_burst_ctx;

static DWORD WINAPI udp_burst_sender(void *arg)
{
    udp_burst_ctx *c = (udp_burst_ctx *)arg;
    for (int i = 0; i < c->count; i++) {
        DWORD seq = (DWORD)i;
        sendto(c->sender, (const char *)&seq, sizeof seq, 0, (struct sockaddr *)&c->dst, sizeof c->dst);
        /* Occasional brief pause so receiver drains to EAGAIN and races reactor on the next burst */
        if ((i & 7) == 7) Sleep(1);
    }
    return 0;
}

typedef struct {
    SOCKET sock;
    DWORD expect;
    DWORD got;
    int bad;
} tcp_drain_ctx;

static DWORD WINAPI tcp_drain_worker(void *arg)
{
    tcp_drain_ctx *c = (tcp_drain_ctx *)arg;
    char buf[8192];
    DWORD total = 0;
    while (total < c->expect) {
        int r = recv(c->sock, buf, sizeof buf, 0);
        if (r <= 0) { c->bad = 1; break; }
        for (int i = 0; i < r; i++) {
            unsigned char want = (unsigned char)((total + (DWORD)i) & 0xFF);
            if ((unsigned char)buf[i] != want) { c->bad = 2; break; }
        }
        if (c->bad) break;
        total += (DWORD)r;
    }
    c->got = total;
    return 0;
}

static volatile LONG t448_cb_calls;
static volatile DWORD t448_cb_err, t448_cb_bytes;
static void CALLBACK t448_send_cb(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)ov; (void)flags;
    t448_cb_err = err;
    t448_cb_bytes = bytes;
    InterlockedIncrement(&t448_cb_calls);
}

static DWORD WINAPI t448_close_now(void *arg)
{
    closesocket((SOCKET)(ULONG_PTR)arg);
    return 0;
}

static void topic448_udp_burst_and_iov(void)
{
    /* 1. UDP burst WSAEventSelect drain + EAGAIN reenable race */
    {
        SOCKET r = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET t = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        int rbuf = 1 << 20;
        setsockopt(r, SOL_SOCKET, SO_RCVBUF, (char *)&rbuf, sizeof rbuf);
        struct sockaddr_in a = { 0 };
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(r, (struct sockaddr *)&a, sizeof a) == 0);
        int al = sizeof a;
        getsockname(r, (struct sockaddr *)&a, &al);
        WSAEVENT ev = WSACreateEvent();
        CHECK(ev != WSA_INVALID_EVENT);
        CHECK(WSAEventSelect(r, ev, FD_READ) == 0);
        udp_burst_ctx ctx = { t, a, 320 };
        HANDLE th = CreateThread(NULL, 0, udp_burst_sender, &ctx, 0, NULL);
        CHECK(th != NULL);
        int received = 0;
        DWORD deadline = GetTickCount() + 5000;
        while (received < ctx.count && GetTickCount() < deadline) {
            DWORD w = WSAWaitForMultipleEvents(1, &ev, FALSE, 500, FALSE);
            if (w != WSA_WAIT_EVENT_0) break;
            WSANETWORKEVENTS ne = { 0 };
            CHECK(WSAEnumNetworkEvents(r, ev, &ne) == 0);
            for (;;) {
                DWORD seq = 0;
                int k = recvfrom(r, (char *)&seq, sizeof seq, 0, NULL, NULL);
                if (k == (int)sizeof seq) received++;
                else { CHECK(k == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK); break; }
            }
        }
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(received == ctx.count);
        WSACloseEvent(ev);
        closesocket(r);
        closesocket(t);
    }

    /* 2. IP_DONTFRAGMENT = 0 -> DF=0 (getsockopt(IP_DONTFRAGMENT) == 0), IP_MTU_DISCOVER stays 0 (Win11 26100) */
    {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        int v = 1, len = sizeof v;
        CHECK(setsockopt(u, IPPROTO_IP, 14 /* IP_DONTFRAGMENT */, (char *)&v, sizeof v) == 0);
        v = 0;
        CHECK(setsockopt(u, IPPROTO_IP, 14 /* IP_DONTFRAGMENT */, (char *)&v, sizeof v) == 0);
        v = 99; len = sizeof v;
        CHECK(getsockopt(u, IPPROTO_IP, 14, (char *)&v, &len) == 0 && v == 0);
        len = sizeof v;
        CHECK(getsockopt(u, IPPROTO_IP, 71 /* IP_MTU_DISCOVER */, (char *)&v, &len) == 0 && v == 0);
        closesocket(u);
    }

    /* 3. Sub-ms select() timeout precision (no rounding 50 us up to 1 ms) */
    {
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(u, (struct sockaddr *)&a, sizeof a) == 0);
        LARGE_INTEGER freq, t0, t1;
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 40; i++) {
            fd_set rs; FD_ZERO(&rs); FD_SET(u, &rs);
            struct timeval tv = { 0, 50 };   /* 50 us */
            CHECK(select(0, &rs, NULL, NULL, &tv) == 0);
        }
        QueryPerformanceCounter(&t1);
        double elapsed_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
        /* If 50 us were rounded up to 1 ms, 40 iterations would take >= 40 ms. */
        CHECK(elapsed_ms < 35.0);
        closesocket(u);
    }

    /* 4. >64 WSABUF scatter-gather UDP send (both sync WSASendTo and overlapped WSASendTo) */
    {
        SOCKET r = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET t = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(r, (struct sockaddr *)&a, sizeof a) == 0);
        int al = sizeof a; getsockname(r, (struct sockaddr *)&a, &al);
        enum { NBUF = 80 };
        unsigned char chunks[NBUF][4];
        WSABUF wb[NBUF];
        for (int i = 0; i < NBUF; i++) {
            for (int j = 0; j < 4; j++) chunks[i][j] = (unsigned char)((i * 4 + j) & 0xFF);
            wb[i].buf = (char *)chunks[i];
            wb[i].len = 4;
        }
        DWORD sent = 0;
        CHECK(WSASendTo(t, wb, NBUF, &sent, 0, (struct sockaddr *)&a, sizeof a, NULL, NULL) == 0 && sent == NBUF * 4);
        unsigned char got[NBUF * 4];
        memset(got, 0, sizeof got);
        CHECK(recv(r, (char *)got, sizeof got, 0) == NBUF * 4);
        CHECK(memcmp(got, chunks, sizeof got) == 0);
        /* Overlapped >64 WSABUF UDP send */
        WSAOVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        sent = 0;
        int rc = WSASendTo(t, wb, NBUF, &sent, 0, (struct sockaddr *)&a, sizeof a, &ov, NULL);
        CHECK(rc == 0 || (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING));
        DWORD fl = 0;
        CHECK(WSAGetOverlappedResult(t, &ov, &sent, TRUE, &fl) && sent == NBUF * 4);
        memset(got, 0, sizeof got);
        CHECK(recv(r, (char *)got, sizeof got, 0) == NBUF * 4);
        CHECK(memcmp(got, chunks, sizeof got) == 0);
        CloseHandle(ov.hEvent);
        closesocket(r);
        closesocket(t);
    }

    /* 5. Leading zero-length WSABUF partial TCP send (sync + overlapped with completion routine) */
    {
        enum { HALF = 32768, TOTAL = HALF * 2 };
        unsigned char *payload = (unsigned char *)malloc(TOTAL);
        CHECK(payload != NULL);
        if (payload) {
            for (int i = 0; i < TOTAL; i++) payload[i] = (unsigned char)(i & 0xFF);
            char dummy = 0;
            WSABUF wb[5] = {
                { 0, NULL },
                { 0, &dummy },
                { HALF, (char *)payload },
                { 0, &dummy },
                { HALF, (char *)(payload + HALF) },
            };
            for (int mode = 0; mode < 2; mode++) {
                SOCKET c, s;
                tcp_pair(&c, &s);
                int small = 4096, nodelay = 1;
                setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&small, sizeof small);
                setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&small, sizeof small);
                setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (char *)&nodelay, sizeof nodelay);
                setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&nodelay, sizeof nodelay);
                tcp_drain_ctx dc = { s, TOTAL, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, tcp_drain_worker, &dc, 0, NULL);
                CHECK(th != NULL);
                if (mode == 0) {
                    DWORD sent = 0;
                    CHECK(WSASend(c, wb, 5, &sent, 0, NULL, NULL) == 0 && sent == TOTAL);
                } else {
                    WSAOVERLAPPED ov = { 0 };
                    t448_cb_calls = 0; t448_cb_err = 99; t448_cb_bytes = 0;
                    DWORD sent = 0;
                    int rc = WSASend(c, wb, 5, &sent, 0, &ov, t448_send_cb);
                    CHECK(rc == 0 || (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING));
                    DWORD dl = GetTickCount() + 5000;
                    while (!t448_cb_calls && GetTickCount() < dl) SleepEx(50, TRUE);
                    CHECK(t448_cb_calls == 1 && t448_cb_err == 0 && t448_cb_bytes == TOTAL);
                }
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                CHECK(dc.bad == 0 && dc.got == TOTAL);
                closesocket(c);
                closesocket(s);
            }
            free(payload);
        }
    }

    /* 6. Overlapped WSARecvMsg WMSG_CTRUNC + UDP GRO 2-byte UDP_COALESCED_INFO cmsg */
    {
        SOCKET r = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET t = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(r, (struct sockaddr *)&a, sizeof a) == 0);
        int al = sizeof a; getsockname(r, (struct sockaddr *)&a, &al);
        GUID g_rm = WSAID_WSARECVMSG, g_sm = WSAID_WSASENDMSG;
        LPFN_WSARECVMSG pRecvMsg = NULL;
        LPFN_WSASENDMSG pSendMsg = NULL;
        DWORD br = 0;
        CHECK(WSAIoctl(r, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_rm, sizeof g_rm, &pRecvMsg, sizeof pRecvMsg, &br, NULL, NULL) == 0 && pRecvMsg);
        CHECK(WSAIoctl(t, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_sm, sizeof g_sm, &pSendMsg, sizeof pSendMsg, &br, NULL, NULL) == 0 && pSendMsg);
        if (pRecvMsg && pSendMsg) {
            /* Enable UDP GRO on receiver and send 3x100-byte GSO datagram */
            DWORD gro_max = 65535;
            if (setsockopt(r, IPPROTO_UDP, 3 /* UDP_RECV_MAX_COALESCED_SIZE */, (char *)&gro_max, sizeof gro_max) == 0) {
                char sbuf[300];
                memset(sbuf, 0x5A, sizeof sbuf);
                char sc[WSA_CMSG_SPACE(sizeof(DWORD))] = { 0 };
                WSACMSGHDR *ch = (WSACMSGHDR *)sc;
                ch->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
                ch->cmsg_level = IPPROTO_UDP;
                ch->cmsg_type = 2 /* UDP_SEND_MSG_SIZE */;
                *(DWORD *)WSA_CMSG_DATA(ch) = 100;
                WSABUF sb = { sizeof sbuf, sbuf };
                WSAMSG sm = { (struct sockaddr *)&a, sizeof a, &sb, 1, { sizeof sc, sc }, 0 };
                DWORD sent = 0;
                if (pSendMsg(t, &sm, 0, &sent, NULL, NULL) == 0 && sent == sizeof sbuf) {
                    char rbuf[512], ctl[256];
                    memset(ctl, 0xCC, sizeof ctl);
                    WSABUF rb = { sizeof rbuf, rbuf };
                    WSAMSG rm = { NULL, 0, &rb, 1, { sizeof ctl, ctl }, 0 };
                    DWORD got = 0;
                    CHECK(pRecvMsg(r, &rm, &got, NULL, NULL) == 0 && got >= 100);
                    for (WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&rm); c; c = WSA_CMSG_NXTHDR(&rm, c)) {
                        if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == 3 /* UDP_COALESCED_INFO */) {
                            DWORD seg = 0xFFFFFFFFu;
                            memcpy(&seg, WSA_CMSG_DATA(c), sizeof seg);
                            /* Must be exact 100 (upper 16 bits zero, no uninitialized stack garbage) */
                            CHECK(c->cmsg_len == WSA_CMSG_LEN(sizeof(DWORD)) && seg == 100);
                        }
                    }
                }
            }
            /* Overlapped WSARecvMsg WMSG_CTRUNC -> S_BUFFER_OVERFLOW (WSAEMSGSIZE) on a fresh socket */
            {
                SOCKET r2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                struct sockaddr_in a2 = { 0 }; a2.sin_family = AF_INET; a2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                CHECK(bind(r2, (struct sockaddr *)&a2, sizeof a2) == 0);
                int a2l = sizeof a2; getsockname(r2, (struct sockaddr *)&a2, &a2l);
                DWORD on = 1;
                CHECK(setsockopt(r2, IPPROTO_IP, IP_PKTINFO, (char *)&on, sizeof on) == 0);
                char rbuf[32]; WSABUF rb = { sizeof rbuf, rbuf };
                WSAMSG rm = { NULL, 0, &rb, 1, { 0, NULL }, 0 };
                WSAOVERLAPPED ov = { 0 };
                ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                DWORD got = 0, fl = 0;
                CHECK(pRecvMsg(r2, &rm, NULL, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
                CHECK(sendto(t, "ctrunc", 6, 0, (struct sockaddr *)&a2, sizeof a2) == 6);
                CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
                CHECK(!WSAGetOverlappedResult(r2, &ov, &got, FALSE, &fl) && WSAGetLastError() == WSAEMSGSIZE && got == 6);
                CHECK((rm.dwFlags & MSG_CTRUNC) != 0);
                CloseHandle(ov.hEvent);
                closesocket(r2);
            }
        }
        closesocket(r);
        closesocket(t);
    }

    /* 7. M1 regression: MSG_PEEK must NOT wipe s->recorded FD_READ before WSAEnumNetworkEvents */
    {
        SOCKET r = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET t = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(r, (struct sockaddr *)&a, sizeof a) == 0);
        int al = sizeof a; getsockname(r, (struct sockaddr *)&a, &al);
        WSAEVENT ev = WSACreateEvent();
        CHECK(WSAEventSelect(r, ev, FD_READ) == 0);
        CHECK(sendto(t, "peek", 4, 0, (struct sockaddr *)&a, sizeof a) == 4);
        CHECK(WSAWaitForMultipleEvents(1, &ev, FALSE, 2000, FALSE) == WSA_WAIT_EVENT_0);
        char pbuf[16] = { 0 };
        /* Peek BEFORE enumerating network events: data is unconsumed so FD_READ must stay recorded */
        CHECK(recv(r, pbuf, sizeof pbuf, MSG_PEEK) == 4 && memcmp(pbuf, "peek", 4) == 0);
        WSANETWORKEVENTS ne = { 0 };
        CHECK(WSAEnumNetworkEvents(r, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ) != 0);
        memset(pbuf, 0, sizeof pbuf);
        CHECK(recv(r, pbuf, sizeof pbuf, 0) == 4 && memcmp(pbuf, "peek", 4) == 0);
        WSACloseEvent(ev);
        closesocket(r);
        closesocket(t);
    }

    /* 8. H1 regression: concurrent closesocket during lock-free UDP WSARecv must never leave ov.Internal == STATUS_PENDING */
    {
        for (int iter = 0; iter < 64; iter++) {
            SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(bind(u, (struct sockaddr *)&a, sizeof a) == 0);
            HANDLE ct = CreateThread(NULL, 0, t448_close_now, (void *)(ULONG_PTR)u, 0, NULL);
            WSAEVENT ev = WSACreateEvent();
            char rbuf[16]; WSABUF wb = { sizeof rbuf, rbuf };
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.Internal = 0x1234;
            ov.hEvent = ev;
            DWORD recvd = 0, fl = 0;
            /* Hammer WSARecv until closesocket tears down the socket */
            for (int k = 0; k < 2000; k++) {
                ov.Internal = 0x1234;
                ResetEvent(ev);
                int rc = WSARecv(u, &wb, 1, &recvd, &fl, &ov, NULL);
                if (rc == SOCKET_ERROR) {
                    int err = WSAGetLastError();
                    if (err == WSA_IO_PENDING) {
                        /* Must complete as cancelled when close_delayed closes u */
                        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
                        DWORD got = 0, rfl = 0;
                        CHECK(!WSAGetOverlappedResult(u, &ov, &got, FALSE, &rfl) || got == 0);
                        CHECK(ov.Internal != 0x103 /* STATUS_PENDING */);
                        break;
                    }
                    if (err == WSAENOTSOCK) {
                        /* H1: WSAENOTSOCK must NEVER leave ov.Internal stuck at STATUS_PENDING */
                        CHECK(ov.Internal != 0x103 /* STATUS_PENDING */);
                        break;
                    }
                }
            }
            if (ct) { WaitForSingleObject(ct, 5000); CloseHandle(ct); }
            WSACloseEvent(ev);
            closesocket(u);
        }
    }

    /* 9. M2 regression: UDP port unreachable recorded by sendto must fail subsequent overlapped WSARecv with WSAECONNRESET */
    {
        SOCKET dead = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in da = { 0 }; da.sin_family = AF_INET; da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(dead, (struct sockaddr *)&da, sizeof da) == 0);
        int dal = sizeof da; getsockname(dead, (struct sockaddr *)&da, &dal);
        closesocket(dead);   /* closed port on loopback -> ICMP Port Unreachable */
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in la = { 0 }; la.sin_family = AF_INET; la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(u, (struct sockaddr *)&la, sizeof la) == 0);
        /* Two sends: the first elicits ICMP Port Unreachable, the second drains MSG_ERRQUEUE & sets udp_reset_pending */
        CHECK(sendto(u, "ping1", 5, 0, (struct sockaddr *)&da, sizeof da) == 5);
        Sleep(20);
        CHECK(sendto(u, "ping2", 5, 0, (struct sockaddr *)&da, sizeof da) == 5);
        char rbuf[16]; WSABUF wb = { sizeof rbuf, rbuf };
        WSAOVERLAPPED ov = { 0 };
        ov.hEvent = WSACreateEvent();
        DWORD recvd = 0, fl = 0;
        int rc = WSARecv(u, &wb, 1, &recvd, &fl, &ov, NULL);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) {
            /* If ICMP arrived slightly later, reactor delivers it without stranding */
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
            DWORD got = 0, rfl = 0;
            CHECK(!WSAGetOverlappedResult(u, &ov, &got, FALSE, &rfl) && WSAGetLastError() == WSAECONNRESET);
        } else {
            CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET);
        }
        WSACloseEvent(ov.hEvent);
        closesocket(u);
    }
}

static void topic454_wsaconnectbyname_and_ov(void)
{
    /* H2: immediate overlapped send error on unconnected TCP socket must NOT leave ov.Internal stuck at STATUS_PENDING */
    {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET);
        WSAOVERLAPPED ov; memset(&ov, 0, sizeof ov);
        ov.hEvent = WSACreateEvent();
        char data[4] = "abc";
        WSABUF wb = { 4, data };
        DWORD sent = 0;
        int rc = WSASend(s, &wb, 1, &sent, 0, &ov, NULL);
        int we = WSAGetLastError();
        CHECK(rc == SOCKET_ERROR && (we == WSAENOTCONN || we == WSAECONNRESET));
        CHECK(ov.Internal != 0x103 /* STATUS_PENDING */);
        WSACloseEvent(ov.hEvent);
        closesocket(s);
    }

    /* M4: WSAConnectByNameA validates negative timeout and connects over loopback with sub-ms timeval */
    {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(ls != INVALID_SOCKET);
        struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0);
        CHECK(listen(ls, 4) == 0);
        int slen = sizeof sa;
        CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0);
        char port_s[16];
        snprintf(port_s, sizeof port_s, "%u", (unsigned)ntohs(sa.sin_port));

        SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(cs != INVALID_SOCKET);
        struct timeval bad_tv = { -1, 0 };
        CHECK(!WSAConnectByNameA(cs, "127.0.0.1", port_s, NULL, NULL, NULL, NULL, &bad_tv, NULL) &&
              WSAGetLastError() == WSAEINVAL);

        struct timeval tv = { 0, 50000 }; /* 50ms */
        struct sockaddr_storage lss, rss;
        DWORD llen = sizeof lss, rlen = sizeof rss;
        CHECK(WSAConnectByNameA(cs, "127.0.0.1", port_s, &llen, (struct sockaddr *)&lss, &rlen, (struct sockaddr *)&rss, &tv, NULL));
        SOCKET acc = accept(ls, NULL, NULL);
        if (acc != INVALID_SOCKET) closesocket(acc);
        closesocket(cs);
        closesocket(ls);
    }
}

/* Regression: Winsock event-starvation / connection-state stalls (POE2 audit):
 * (1) WSAEventSelect + overlapped WSARecv completing while FD_READ is disabled must not silence future FD_READ;
 * (2) failed non-blocking connect in select() must not report writefds, and in WSAPoll() reports POLLERR|POLLHUP|POLLWRNORM (Win11 26100);
 * (3) non-blocking connect completed via WSAPoll() must transition to ST_CONNECTED (peer FIN + getpeername);
 * (4) overlapped WSARecv(MSG_WAITALL) must wait for all requested bytes across split sends. */
static void poe2_connection_stalls(void)
{
    /* (1) WSAEventSelect + overlapped WSARecv must not spuriously quiet the socket */
    {
        SOCKET c, s; tcp_pair(&c, &s);
        WSAEVENT ev = WSACreateEvent();
        CHECK(!WSAEventSelect(c, ev, FD_READ | FD_WRITE | FD_CLOSE));
        WSANETWORKEVENTS ne;
        /* Wait for initial FD_WRITE and consume it so FD_WRITE is disabled */
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
        CHECK(!WSAEnumNetworkEvents(c, ev, &ne));
        /* Queue an overlapped WSARecv while FD_READ is still enabled; send 1st byte */
        char b1[4] = { 0 }; WSABUF wb1 = { 4, b1 }; DWORD recvd = 0, fl = 0;
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
        int rc = WSARecv(c, &wb1, 1, &recvd, &fl, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(send(s, "PING", 4, 0) == 4);
        CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
        CHECK(WSAGetOverlappedResult(c, &ov, &recvd, FALSE, &fl) && recvd == 4 && !memcmp(b1, "PING", 4));
        /* Drain any pending event & re-arm FD_READ via EWOULDBLOCK */
        WSAEnumNetworkEvents(c, ev, &ne);
        WSAResetEvent(ev);
        char tmp[4];
        CHECK(recv(c, tmp, sizeof tmp, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
        /* Trigger a second overlapped recv completing after FD_READ was already disabled */
        CHECK(send(s, "A", 1, 0) == 1);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
        CHECK(!WSAEnumNetworkEvents(c, ev, &ne) && (ne.lNetworkEvents & FD_READ));
        /* FD_READ is now disabled (not consumed yet); overlapped WSARecv drains "A" while FD_READ is disabled */
        WSAResetEvent(ev);
        WSAResetEvent(ov.hEvent);
        wb1.len = 1;
        rc = WSARecv(c, &wb1, 1, &recvd, &fl, &ov, NULL);
        if (rc == SOCKET_ERROR) {
            CHECK(WSAGetLastError() == WSA_IO_PENDING);
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
            CHECK(WSAGetOverlappedResult(c, &ov, &recvd, FALSE, &fl) && recvd == 1);
        }
        /* Re-arm FD_READ with EWOULDBLOCK, then send "PONG": WSAEventSelect MUST wake up! */
        CHECK(recv(c, tmp, sizeof tmp, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
        WSAResetEvent(ev);
        CHECK(send(s, "PONG", 4, 0) == 4);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
        CHECK(!WSAEnumNetworkEvents(c, ev, &ne) && (ne.lNetworkEvents & FD_READ));
        CHECK(recv(c, tmp, 4, 0) == 4 && !memcmp(tmp, "PONG", 4));
        WSACloseEvent(ov.hEvent);
        WSACloseEvent(ev);
        closesocket(c); closesocket(s);
    }
    /* (2) Refused non-blocking connect in select() and WSAPoll() */
    {
        SOCKET unused = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa = { AF_INET }; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = sizeof sa;
        CHECK(!bind(unused, (struct sockaddr *)&sa, sizeof sa));
        CHECK(!getsockname(unused, (struct sockaddr *)&sa, &sl));
        /* select(): refused connect -> ONLY exceptfds, never writefds or readfds */
        SOCKET c1 = socket(AF_INET, SOCK_STREAM, 0);
        u_long nb = 1; CHECK(!ioctlsocket(c1, FIONBIO, &nb));
        CHECK(connect(c1, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
        fd_set rd, wr, ex; FD_ZERO(&rd); FD_ZERO(&wr); FD_ZERO(&ex);
        FD_SET(c1, &rd); FD_SET(c1, &wr); FD_SET(c1, &ex);
        struct timeval tv = { 3, 0 };
        CHECK(select(0, &rd, &wr, &ex, &tv) == 1);
        CHECK(FD_ISSET(c1, &ex) && !FD_ISSET(c1, &wr) && !FD_ISSET(c1, &rd));
        closesocket(c1);
        /* WSAPoll(): refused connect -> POLLERR|POLLHUP|POLLWRNORM when POLLWRNORM requested (Win11 26100 & Wine sock.c) */
        SOCKET c2 = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(!ioctlsocket(c2, FIONBIO, &nb));
        CHECK(connect(c2, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
        WSAPOLLFD pf = { c2, POLLRDNORM | POLLWRNORM, 0 };
        CHECK(WSAPoll(&pf, 1, 3000) == 1);
        CHECK(pf.revents == (POLLERR | POLLHUP | POLLWRNORM));
        closesocket(c2);
        closesocket(unused);
    }
    /* (3) Non-blocking connect completed via WSAPoll() transitions to ST_CONNECTED */
    {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa = { AF_INET }; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = sizeof sa;
        CHECK(!bind(ls, (struct sockaddr *)&sa, sizeof sa) && !listen(ls, 2));
        CHECK(!getsockname(ls, (struct sockaddr *)&sa, &sl));
        SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
        u_long nb = 1; CHECK(!ioctlsocket(c, FIONBIO, &nb));
        int cr = connect(c, (struct sockaddr *)&sa, sizeof sa);
        CHECK(cr == 0 || WSAGetLastError() == WSAEWOULDBLOCK);
        WSAPOLLFD pf = { c, POLLWRNORM, 0 };
        CHECK(WSAPoll(&pf, 1, 2000) == 1 && (pf.revents & POLLWRNORM));
        SOCKET srv = accept(ls, NULL, NULL);
        CHECK(srv != INVALID_SOCKET);
        /* Peer sends FIN; WSAPoll must report POLLHUP (requires ST_CONNECTED -> POLLRDHUP) and getpeername still works */
        closesocket(srv);
        pf.events = POLLRDNORM; pf.revents = 0;
        CHECK(WSAPoll(&pf, 1, 2000) == 1 && (pf.revents & POLLHUP));
        struct sockaddr_in peer = { 0 }; int pl = sizeof peer;
        CHECK(!getpeername(c, (struct sockaddr *)&peer, &pl) && peer.sin_port == sa.sin_port);
        closesocket(c); closesocket(ls);
    }
    /* (4) Overlapped WSARecv(MSG_WAITALL) across split sends */
    {
        SOCKET c, s; tcp_pair(&c, &s);
        char buf[10] = { 0 }; WSABUF wb = { 10, buf };
        DWORD recvd = 0, fl = MSG_WAITALL;
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
        CHECK(send(s, "HELLO", 5, 0) == 5);
        Sleep(20);
        int rc = WSARecv(c, &wb, 1, &recvd, &fl, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(ov.hEvent, 40) == WAIT_TIMEOUT);
        CHECK(send(s, "WORLD", 5, 0) == 5);
        CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
        CHECK(WSAGetOverlappedResult(c, &ov, &recvd, FALSE, &fl) && recvd == 10 && !memcmp(buf, "HELLOWORLD", 10));
        WSACloseEvent(ov.hEvent);
        closesocket(c); closesocket(s);
    }
}

/* SOCKROBUST_ONLY=name runs that test alone (after the setup) */
#define RUN(f) do { if (!only || !strcmp(only, #f)) f(); } while (0)
int main(void)
{
    const char *only = getenv("SOCKROBUST_ONLY");
    setvbuf(stdout, NULL, _IONBF, 0);   /* the lines so far also when a hang is killed */
    RUN(not_initialised);
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    RUN(option_pointers);
    RUN(ioctl_pointers);
    RUN(poll_select_pointers);
    RUN(address_pointers);
    RUN(close_wakes_blocked);
    RUN(last_close_wakes_blocked);
    RUN(close_race);
    RUN(udp_port_unreachable);
    RUN(udp_connreset_byte);
    RUN(udp_unconnected_unreachable);
    RUN(close_fd_reuse);
    RUN(blocking_calls_alertable);
    RUN(udp_errors_drained);
    RUN(udp_soft_icmp);
    RUN(terminate_in_call);
    RUN(unwind_out_of_call);
    RUN(select_close);
    RUN(readfile_not_alertable);
    RUN(address_text);
    RUN(address_text_windows);
    RUN(socket_state);
    RUN(overlapped_result);
    RUN(overlapped_result_race);
    RUN(buffer_arrays);
    RUN(connect_checks);
    RUN(ioctl_completion);
    RUN(hook_thread_exit);
    RUN(select_large_and_timeval);
    RUN(getserv_concurrent);
    RUN(topic448_udp_burst_and_iov);
    RUN(topic454_wsaconnectbyname_and_ov);
    RUN(poe2_connection_stalls);
    WSACleanup();
    if (!fails) printf("SOCKROBUST OK\n");
    return fails;
}
