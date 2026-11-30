/* Message-based Winsock: WSAAsyncSelect (message sequences over loopback TCP and UDP, re-enabling,
 * cancelling, switching to WSAEventSelect), the WSAAsyncGetXByY resolvers with WSACancelAsyncRequest,
 * and wsock32.dll by ordinal. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (wsa %d, err %lu)\n", __LINE__, #c, WSAGetLastError(), GetLastError()); fails++; } } while (0)

#define WM_LISTEN (WM_USER + 1)
#define WM_CLIENT (WM_USER + 2)
#define WM_OTHER (WM_USER + 3)
#define WM_ASYNC (WM_USER + 10)

static HWND win;

static SOCKET listener(struct sockaddr_in *addr)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l, (struct sockaddr *)&a, sizeof a);
    int n = sizeof *addr; getsockname(l, (struct sockaddr *)addr, &n);
    listen(l, 8);
    return l;
}
static void pair(SOCKET *c, SOCKET *s)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    *c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    connect(*c, (struct sockaddr *)&a, sizeof a);
    *s = accept(l, NULL, NULL);
    closesocket(l);
}

/* the next message `msg` for the window within `ms`; FALSE when none came */
static BOOL get_msg(UINT msg, DWORD ms, WPARAM *wp, LPARAM *lp)
{
    MSG m;
    DWORD t0 = GetTickCount();
    for (;;) {
        if (PeekMessageA(&m, win, msg, msg, PM_REMOVE)) { *wp = m.wParam; *lp = m.lParam; return TRUE; }
        DWORD el = GetTickCount() - t0;
        if (el >= ms) return FALSE;
        MsgWaitForMultipleObjects(0, NULL, FALSE, ms - el, QS_POSTMESSAGE);
    }
}
/* exactly the events ev1 (then ev2) arrive for socket s as message msg, then nothing more */
#define expect(s, msg, ev1, ev2) expect_(__LINE__, s, msg, ev1, ev2)
static void expect_(int line, SOCKET s, UINT msg, LPARAM ev1, LPARAM ev2)
{
    WPARAM wp; LPARAM lp;
    LPARAM want[2] = { ev1, ev2 };
    for (int i = 0; i < 2; i++) {
        if (!want[i]) continue;
        if (!get_msg(msg, 2000, &wp, &lp)) { printf("FAIL line %d: no message for event %#lx\n", line, (long)want[i]); fails++; return; }
        if (wp != s || lp != want[i]) { printf("FAIL line %d: got socket %#lx event %#lx, wanted %#lx %#lx\n", line, (long)wp, (long)lp, (long)s, (long)want[i]); fails++; }
    }
    if (get_msg(msg, 50, &wp, &lp)) { printf("FAIL line %d: unexpected event %#lx for socket %#lx\n", line, (long)lp, (long)wp); fails++; }
}

static void async_select_tcp(void)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    /* listener: FD_ACCEPT once per pending connection until accept() re-enables it */
    CHECK(WSAAsyncSelect(l, win, WM_LISTEN, FD_ACCEPT | FD_READ | FD_WRITE | FD_CLOSE | FD_OOB | FD_CONNECT) == 0);
    expect(l, WM_LISTEN, 0, 0);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE | FD_OOB | FD_ACCEPT) == 0);
    expect(c, WM_CLIENT, 0, 0);   /* a fresh socket has nothing to report */
    int r = connect(c, (struct sockaddr *)&a, sizeof a);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);   /* WSAAsyncSelect made it non-blocking */
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_CONNECT, 0), WSAMAKESELECTREPLY(FD_WRITE, 0));
    expect(l, WM_LISTEN, WSAMAKESELECTREPLY(FD_ACCEPT, 0), 0);
    /* selecting again starts over: the pending connection and the writable socket are posted again,
     * FD_CONNECT is not (it is a transition) */
    CHECK(WSAAsyncSelect(l, win, WM_LISTEN, FD_ACCEPT | FD_READ | FD_WRITE | FD_CLOSE) == 0);
    expect(l, WM_LISTEN, WSAMAKESELECTREPLY(FD_ACCEPT, 0), 0);
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE | FD_OOB) == 0);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_WRITE, 0), 0);
    /* the accepted socket inherits the selection (message and mask) and reports FD_WRITE */
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET);
    expect(s, WM_LISTEN, WSAMAKESELECTREPLY(FD_WRITE, 0), 0);
    char buf[64];
    CHECK(recv(s, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);   /* inherited non-blocking mode */
    u_long blocking = 0;
    CHECK(ioctlsocket(s, FIONBIO, &blocking) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);

    /* FD_READ: posted once, re-enabled by recv while data remains */
    CHECK(send(s, "hello world", 11, 0) == 11);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_READ, 0), 0);
    CHECK(recv(c, buf, 5, 0) == 5 && !memcmp(buf, "hello", 5));
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_READ, 0), 0);
    CHECK(recv(c, buf, sizeof buf, 0) == 6);
    expect(c, WM_CLIENT, 0, 0);
    CHECK(recv(c, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    expect(c, WM_CLIENT, 0, 0);
    /* FD_OOB, re-enabled by recv(MSG_OOB) */
    CHECK(send(s, "!", 1, MSG_OOB) == 1);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_OOB, 0), 0);
    CHECK(recv(c, buf, 1, MSG_OOB) == 1 && buf[0] == '!');
    expect(c, WM_CLIENT, 0, 0);
    /* FIONBIO 0 fails while selected */
    CHECK(ioctlsocket(c, FIONBIO, &blocking) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);

    /* WSAEventSelect replaces WSAAsyncSelect: no more messages, the event fires */
    WSAEVENT ev = WSACreateEvent();
    CHECK(WSAEventSelect(c, ev, FD_READ | FD_CLOSE) == 0);
    CHECK(send(s, "abc", 3, 0) == 3);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    WSANETWORKEVENTS ne;
    CHECK(WSAEnumNetworkEvents(c, ev, &ne) == 0 && ne.lNetworkEvents == FD_READ);
    expect(c, WM_CLIENT, 0, 0);
    /* and WSAAsyncSelect replaces WSAEventSelect: the unread data and FD_WRITE are posted, the event stays quiet */
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_READ | FD_WRITE | FD_CLOSE) == 0);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_READ, 0), WSAMAKESELECTREPLY(FD_WRITE, 0));
    CHECK(WaitForSingleObject(ev, 100) == WAIT_TIMEOUT);
    CHECK(recv(c, buf, sizeof buf, 0) == 3);
    expect(c, WM_CLIENT, 0, 0);

    /* lEvent 0 cancels: nothing is posted, the socket stays non-blocking until FIONBIO 0 succeeds */
    CHECK(WSAAsyncSelect(c, win, 0, 0) == 0);
    CHECK(send(s, "x", 1, 0) == 1);
    expect(c, WM_CLIENT, 0, 0);
    Sleep(50);
    CHECK(recv(c, buf, sizeof buf, 0) == 1);
    CHECK(recv(c, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    CHECK(ioctlsocket(c, FIONBIO, &blocking) == 0);

    /* graceful close: one FD_CLOSE without an error, recv returns 0 */
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_READ | FD_CLOSE) == 0);
    closesocket(s);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_CLOSE, 0), 0);
    CHECK(recv(c, buf, sizeof buf, 0) == 0);
    expect(c, WM_CLIENT, 0, 0);
    closesocket(c);
    expect(l, WM_LISTEN, 0, 0);

    /* abortive close: FD_CLOSE with WSAECONNABORTED (bug: was WSAECONNRESET, also for WSAEventSelect) */
    pair(&c, &s);
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_READ | FD_CLOSE) == 0);
    struct linger lg = { 1, 0 };
    CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg) == 0);
    closesocket(s);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_CLOSE, WSAECONNABORTED), 0);
    closesocket(c);
    pair(&c, &s);
    CHECK(WSAEventSelect(c, ev, FD_READ | FD_CLOSE) == 0);
    CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg) == 0);
    closesocket(s);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(c, ev, &ne) == 0 && (ne.lNetworkEvents & FD_CLOSE) && ne.iErrorCode[FD_CLOSE_BIT] == WSAECONNABORTED);
    closesocket(c);
    WSACloseEvent(ev);

    /* FD_CONNECT carries the connect error */
    struct sockaddr_in dead; SOCKET d = listener(&dead); closesocket(d);   /* a port nobody listens on */
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_CONNECT | FD_WRITE | FD_READ | FD_CLOSE) == 0);
    r = connect(c, (struct sockaddr *)&dead, sizeof dead);
    CHECK(r == SOCKET_ERROR && (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAECONNREFUSED));
    if (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_CONNECT, WSAECONNREFUSED), 0);
    closesocket(c);

    /* FD_WRITE after WSAEWOULDBLOCK, once the peer drained the data */
    pair(&c, &s);
    int small = 4096;
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&small, sizeof small);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&small, sizeof small);
    CHECK(WSAAsyncSelect(c, win, WM_CLIENT, FD_WRITE) == 0);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_WRITE, 0), 0);
    static char big[65536];
    int total = 0;
    for (int i = 0; i < 1000; i++) {
        r = send(c, big, sizeof big, 0);
        if (r == SOCKET_ERROR) break;
        total += r;
    }
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    expect(c, WM_CLIENT, 0, 0);   /* not before the buffer has room */
    while (total > 0) { r = recv(s, big, sizeof big, 0); if (r <= 0) break; total -= r; }
    CHECK(total == 0);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_WRITE, 0), 0);
    closesocket(c); closesocket(s);
    closesocket(l);
}

static void async_select_udp_and_errors(void)
{
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u1, (struct sockaddr *)&a, sizeof a) == 0);
    int al = sizeof a; getsockname(u1, (struct sockaddr *)&a, &al);
    CHECK(WSAAsyncSelect(u1, win, WM_OTHER, FD_READ | FD_WRITE) == 0);
    expect(u1, WM_OTHER, WSAMAKESELECTREPLY(FD_WRITE, 0), 0);   /* datagram sockets are writable at once */
    CHECK(sendto(u2, "dgram", 5, 0, (struct sockaddr *)&a, sizeof a) == 5);
    expect(u1, WM_OTHER, WSAMAKESELECTREPLY(FD_READ, 0), 0);
    CHECK(sendto(u2, "dgram2", 6, 0, (struct sockaddr *)&a, sizeof a) == 6);
    expect(u1, WM_OTHER, 0, 0);   /* not re-enabled before recvfrom */
    char buf[16];
    CHECK(recvfrom(u1, buf, sizeof buf, 0, NULL, NULL) == 5);
    expect(u1, WM_OTHER, WSAMAKESELECTREPLY(FD_READ, 0), 0);   /* the second datagram */
    CHECK(recvfrom(u1, buf, sizeof buf, 0, NULL, NULL) == 6);
    expect(u1, WM_OTHER, 0, 0);

    /* failures */
    CHECK(WSAAsyncSelect((SOCKET)0xdead0, win, WM_OTHER, FD_READ) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    CHECK(WSAAsyncSelect(INVALID_SOCKET, win, WM_OTHER, FD_READ) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    CHECK(WSAAsyncSelect(u1, (HWND)(ULONG_PTR)0x1234560, WM_OTHER, FD_READ) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(WSAAsyncSelect(u1, NULL, WM_OTHER, FD_READ) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);

    /* a destroyed window loses its messages silently (PostMessage fails) */
    HWND w2 = CreateWindowA("tt_sockmsg", "", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(WSAAsyncSelect(u1, w2, WM_OTHER, FD_READ) == 0);
    DestroyWindow(w2);
    CHECK(sendto(u2, "lost", 4, 0, (struct sockaddr *)&a, sizeof a) == 4);
    Sleep(100);
    MSG m; CHECK(!PeekMessageA(&m, NULL, WM_OTHER, WM_OTHER, PM_REMOVE));
    CHECK(recvfrom(u1, buf, sizeof buf, 0, NULL, NULL) == 4);
    closesocket(u1); closesocket(u2);
}

/* the reply to an async request: wParam is the task handle */
static LPARAM async_reply(HANDLE h)
{
    WPARAM wp; LPARAM lp;
    if (!get_msg(WM_ASYNC, 10000, &wp, &lp)) { printf("FAIL: no reply for task %p\n", h); fails++; return (LPARAM)-1; }
    if ((HANDLE)wp != h) { printf("FAIL: reply for task %p, wanted %p\n", (void *)wp, h); fails++; }
    return lp;
}
#define INSIDE(p, buf) ((char *)(p) >= (buf) && (char *)(p) < (buf) + sizeof (buf))

static void async_resolvers(void)
{
    static char buf[MAXGETHOSTSTRUCT];
    /* host by name: the hostent and everything it points to lie in the caller's buffer */
    HANDLE h = WSAAsyncGetHostByName(win, WM_ASYNC, "127.0.0.1", buf, sizeof buf);
    CHECK(h != NULL);
    LPARAM lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == 0 && WSAGETASYNCBUFLEN(lp) > sizeof(struct hostent) && WSAGETASYNCBUFLEN(lp) <= sizeof buf);
    struct hostent *he = (struct hostent *)buf;
    CHECK(he->h_addrtype == AF_INET && he->h_length == 4);
    CHECK(INSIDE(he->h_name, buf) && !strcmp(he->h_name, "127.0.0.1"));
    CHECK(INSIDE(he->h_aliases, buf) && INSIDE(he->h_addr_list, buf) && INSIDE(he->h_addr_list[0], buf));
    CHECK(!memcmp(he->h_addr_list[0], "\x7f\0\0\1", 4) && he->h_addr_list[1] == NULL);
    h = WSAAsyncGetHostByName(win, WM_ASYNC, "localhost", buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == 0 && he->h_addr_list[0] && (unsigned char)he->h_addr_list[0][0] == 127);
    /* too small: WSAENOBUFS with the size needed, the buffer untouched */
    char small[16]; memset(small, 0x5a, sizeof small);
    h = WSAAsyncGetHostByName(win, WM_ASYNC, "127.0.0.1", small, sizeof small);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == WSAENOBUFS && WSAGETASYNCBUFLEN(lp) > sizeof small);
    CHECK(small[0] == 0x5a && small[15] == 0x5a);
    int need = WSAGETASYNCBUFLEN(lp);
    char *exact = malloc(need);
    h = WSAAsyncGetHostByName(win, WM_ASYNC, "127.0.0.1", exact, need);   /* the reported size suffices */
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == 0 && WSAGETASYNCBUFLEN(lp) == need && !strcmp(((struct hostent *)exact)->h_name, "127.0.0.1"));
    free(exact);
    /* a name that does not exist */
    h = WSAAsyncGetHostByName(win, WM_ASYNC, "no-such-host.invalid", buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == WSAHOST_NOT_FOUND || WSAGETASYNCERROR(lp) == WSATRY_AGAIN || WSAGETASYNCERROR(lp) == WSANO_DATA);
    CHECK(WSAAsyncGetHostByName(win, WM_ASYNC, NULL, buf, sizeof buf) == NULL && WSAGetLastError() == WSAEFAULT);

    /* host by address: the name from the hosts file, the address asked about */
    struct in_addr lo; lo.s_addr = htonl(INADDR_LOOPBACK);
    h = WSAAsyncGetHostByAddr(win, WM_ASYNC, (char *)&lo, 4, AF_INET, buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == 0 && he->h_addrtype == AF_INET && he->h_name[0] && !memcmp(he->h_addr_list[0], &lo, 4));
    h = WSAAsyncGetHostByAddr(win, WM_ASYNC, (char *)&lo, 4, AF_UNIX, buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == WSAEAFNOSUPPORT);

    /* services */
    h = WSAAsyncGetServByName(win, WM_ASYNC, "http", "tcp", buf, sizeof buf);
    lp = async_reply(h);
    struct servent *se = (struct servent *)buf;
    CHECK(WSAGETASYNCERROR(lp) == 0 && se->s_port == htons(80) && INSIDE(se->s_name, buf) && !strcmp(se->s_name, "http"));
    CHECK(INSIDE(se->s_proto, buf) && !strcmp(se->s_proto, "tcp") && INSIDE(se->s_aliases, buf));
    h = WSAAsyncGetServByPort(win, WM_ASYNC, htons(80), "tcp", buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == 0 && !strcmp(se->s_name, "http") && se->s_port == htons(80));
    h = WSAAsyncGetServByName(win, WM_ASYNC, "no-such-service", "tcp", buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == WSANO_DATA);
    memset(small, 0x5a, sizeof small);
    h = WSAAsyncGetServByName(win, WM_ASYNC, "http", "tcp", small, sizeof small);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == WSAENOBUFS && WSAGETASYNCBUFLEN(lp) > sizeof small && small[0] == 0x5a);

    /* protocols (Windows' own protocol table) */
    h = WSAAsyncGetProtoByName(win, WM_ASYNC, "tcp", buf, sizeof buf);
    lp = async_reply(h);
    struct protoent *pe = (struct protoent *)buf;
    CHECK(WSAGETASYNCERROR(lp) == 0 && pe->p_proto == 6 && !strcmp(pe->p_name, "tcp") && pe->p_aliases[0] && !strcmp(pe->p_aliases[0], "TCP") && !pe->p_aliases[1]);
    h = WSAAsyncGetProtoByNumber(win, WM_ASYNC, 17, buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == 0 && pe->p_proto == 17 && !strcmp(pe->p_name, "udp") && INSIDE(pe->p_name, buf));
    h = WSAAsyncGetProtoByNumber(win, WM_ASYNC, 250, buf, sizeof buf);
    lp = async_reply(h);
    CHECK(WSAGETASYNCERROR(lp) == WSANO_DATA);
    struct protoent *sp = getprotobyname("UDP");
    CHECK(sp && sp->p_proto == 17 && !strcmp(sp->p_name, "udp"));
    sp = getprotobynumber(41);
    CHECK(sp && !strcmp(sp->p_name, "ipv6"));
    WSASetLastError(0);
    CHECK(getprotobyname("no-such-proto") == NULL && WSAGetLastError() == WSANO_DATA);
    CHECK(getprotobynumber(-1) == NULL && WSAGetLastError() == WSANO_DATA);

    /* cancel: either in time (no reply, the buffer untouched) or too late (WSAEALREADY, the reply comes) */
    memset(buf, 0x5a, sizeof buf);
    h = WSAAsyncGetHostByName(win, WM_ASYNC, "localhost", buf, sizeof buf);
    int r = WSACancelAsyncRequest(h);
    if (r == 0) {
        WPARAM wp;
        CHECK(!get_msg(WM_ASYNC, 300, &wp, &lp));
        CHECK(buf[0] == 0x5a && buf[sizeof buf - 1] == 0x5a);
        CHECK(WSACancelAsyncRequest(h) == SOCKET_ERROR);   /* already cancelled */
    } else {
        CHECK(WSAGetLastError() == WSAEALREADY);
        async_reply(h);
    }
    h = WSAAsyncGetProtoByName(win, WM_ASYNC, "udp", buf, sizeof buf);
    async_reply(h);
    CHECK(WSACancelAsyncRequest(h) == SOCKET_ERROR && WSAGetLastError() == WSAEALREADY);   /* finished */
    CHECK(WSACancelAsyncRequest((HANDLE)(ULONG_PTR)0x7fff1234) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
}

int main(void)
{
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    WNDCLASSA wc = { 0 }; wc.lpfnWndProc = DefWindowProcA; wc.lpszClassName = "tt_sockmsg"; wc.hInstance = GetModuleHandleA(NULL);
    RegisterClassA(&wc);
    win = CreateWindowA("tt_sockmsg", "", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(win != NULL);
    async_select_tcp();
    async_select_udp_and_errors();
    async_resolvers();
    DestroyWindow(win);
    WSACleanup();
    if (!fails) printf("SOCKMSG OK\n");
    return fails;
}
