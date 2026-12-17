/* Message-based Winsock: WSAAsyncSelect (message sequences over loopback TCP and UDP, re-enabling,
 * cancelling, switching to WSAEventSelect), the WSAAsyncGetXByY resolvers with WSACancelAsyncRequest,
 * WSApSetPostRoutine, wsock32.dll by ordinal and mswsock's service provider entry points. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <nspapi.h>
#include <mswsock.h>
#include <ws2spi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "abi32.h"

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

/* wsock32 by ordinal: its own numbering (bug: it borrowed ws2_32's, so #10 inet_addr ran ioctlsocket) */
static void wsock32_ordinals(void)
{
    HMODULE w = LoadLibraryA("wsock32.dll"), w2 = LoadLibraryA("ws2_32.dll");
    CHECK(w != NULL && w2 != NULL);
    static const int ords[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
        51, 52, 53, 54, 55, 56, 57, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 151,
        500, 1000, 1100, 1101, 1102, 1103, 1104, 1105, 1106, 1107, 1108, 1109, 1110, 1111, 1112, 1113, 1114, 1115, 1116,
        1117, 1118, 1119, 1120, 1130, 1140, 1141, 1142 };
    for (unsigned i = 0; i < sizeof ords / sizeof *ords; i++)
        if (!GetProcAddress(w, MAKEINTRESOURCEA(ords[i]))) { printf("FAIL: wsock32 #%d missing\n", ords[i]); fails++; }
    CHECK(GetProcAddress(w, MAKEINTRESOURCEA(1001)) == NULL);
    CHECK(GetProcAddress(w, MAKEINTRESOURCEA(1099)) == NULL);
    ULONG (WINAPI *p_inet_addr)(const char *) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(10));
    char *(WINAPI *p_inet_ntoa)(struct in_addr) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(11));
    int (WINAPI *p_ioctlsocket)(SOCKET, LONG, u_long *) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(12));
    struct hostent *(WINAPI *p_gethostbyname)(const char *) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(52));
    int (WINAPI *p_WSAAsyncSelect)(SOCKET, HWND, UINT, LONG) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(101));
    int (WINAPI *p_ws2_WSAAsyncSelect)(SOCKET, HWND, UINT, LONG) = (void *)GetProcAddress(w2, MAKEINTRESOURCEA(101));
    ULONG (WINAPI *p_ws2_inet_addr)(const char *) = (void *)GetProcAddress(w2, MAKEINTRESOURCEA(11));
    int (WINAPI *p_setsockopt1)(SOCKET, int, int, const char *, int) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(21));
    int (WINAPI *p_getsockopt1)(SOCKET, int, int, char *, int *) = (void *)GetProcAddress(w, MAKEINTRESOURCEA(7));
    if (!p_inet_addr || !p_inet_ntoa || !p_ioctlsocket || !p_gethostbyname || !p_WSAAsyncSelect || !p_ws2_WSAAsyncSelect || !p_ws2_inet_addr || !p_setsockopt1 || !p_getsockopt1) return;
    CHECK(p_inet_addr("1.2.3.4") == htonl(0x01020304));
    CHECK(p_ws2_inet_addr("1.2.3.4") == htonl(0x01020304));
    struct in_addr ia; ia.s_addr = htonl(0x0a000001);
    CHECK(!strcmp(p_inet_ntoa(ia), "10.0.0.1"));
    SOCKET c, s; pair(&c, &s);
    send(s, "abc", 3, 0); Sleep(50);
    u_long n = 0;
    CHECK(p_ioctlsocket(c, FIONREAD, &n) == 0 && n == 3);
    struct hostent *he = p_gethostbyname("127.0.0.1");
    CHECK(he && he->h_length == 4 && !memcmp(he->h_addr_list[0], "\x7f\0\0\1", 4));
    CHECK(p_WSAAsyncSelect(c, win, WM_CLIENT, FD_READ) == 0);
    expect(c, WM_CLIENT, WSAMAKESELECTREPLY(FD_READ, 0), 0);
    CHECK(p_ws2_WSAAsyncSelect(c, win, 0, 0) == 0);
    closesocket(c); closesocket(s);
    /* Winsock 1.1 IPPROTO_IP option numbers: 7 is IP_TTL, 8 IP_TOS (4 and 3 in Winsock 2) */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int ttl = 33, got = 0, gl = sizeof got;
    CHECK(p_setsockopt1(u, IPPROTO_IP, 7, (char *)&ttl, sizeof ttl) == 0);
    CHECK(getsockopt(u, IPPROTO_IP, IP_TTL, (char *)&got, &gl) == 0 && got == 33);
    ttl = 44;
    CHECK(setsockopt(u, IPPROTO_IP, IP_TTL, (char *)&ttl, sizeof ttl) == 0);
    gl = sizeof got;
    CHECK(p_getsockopt1(u, IPPROTO_IP, 7, (char *)&got, &gl) == 0 && got == 44);
    closesocket(u);
}

typedef struct { DWORD dwServiceFlags; INT iAddressFamily, iMaxSockAddr, iMinSockAddr, iSocketType, iProtocol; DWORD dwMessageSize; void *lpProtocol; } PROTOINFO;
typedef struct { SOCKET_ADDRESS LocalAddr, RemoteAddr; INT iSocketType, iProtocol; } CSADDR;

/* the Winsock 1.1 extras of wsock32/mswsock and the ws2_32 calls Titania lacked */
static void winsock_extras(void)
{
    HMODULE w = LoadLibraryA("wsock32.dll"), m = LoadLibraryA("mswsock.dll");
#define FN(mod, ret, name, args) ret (WINAPI *p_##name) args = (void *)GetProcAddress(mod, #name); CHECK(p_##name != NULL)
    FN(w, ULONG, inet_network, (const char *));
    FN(w, void *, getnetbyname, (const char *));
    FN(w, void, s_perror, (const char *, int));
    FN(w, SOCKET, rresvport, (int *));
    FN(w, SOCKET, rcmd, (char **, USHORT, const char *, const char *, const char *, int *));
    FN(w, int, sethostname, (const char *, int));
    FN(w, int, dn_expand, (const unsigned char *, const unsigned char *, const unsigned char *, char *, int));
    FN(w, int, EnumProtocolsA, (int *, void *, DWORD *));
    FN(m, int, EnumProtocolsW, (int *, void *, DWORD *));
    FN(w, int, GetTypeByNameA, (const char *, GUID *));
    FN(w, int, GetNameByTypeA, (GUID *, char *, DWORD));
    FN(w, int, GetAddressByNameA, (DWORD, GUID *, char *, int *, DWORD, void *, void *, DWORD *, char *, DWORD *));
    FN(w, int, GetServiceA, (DWORD, GUID *, char *, DWORD, void *, DWORD *, void *));
    FN(w, int, SetServiceA, (DWORD, DWORD, DWORD, void *, void *, DWORD *));
    FN(w, DWORD, WsControl, (DWORD, DWORD, void *, DWORD *, void *, DWORD *));
    FN(w, int, WSARecvEx, (SOCKET, char *, int, int *));
    if (fails) return;

    CHECK(p_inet_network("1.2.3.4") == 0x01020304);   /* host byte order */
    CHECK(p_inet_network("not an address") == INADDR_NONE);
    CHECK(p_getnetbyname("loopback") == NULL && WSAGetLastError() == WSANO_DATA);
    WSASetLastError(WSAEWOULDBLOCK); p_s_perror("sockmsg s_perror test", 0);
    p_s_perror(NULL, 0);   /* no message */
#ifdef __i386__
    /* Windows wsock32!s_perror@8 is stdcall with two arguments (LPCSTR, int) = 8 bytes */
    {
        unsigned a[2] = { (unsigned)(uintptr_t)"sockmsg s_perror esp", 0 };
        CHECK(abi32_esp_drift((const void *)p_s_perror, a, 2, 0, NULL) == 0);
        a[0] = 0;
        CHECK(abi32_esp_drift((const void *)p_s_perror, a, 2, 0, NULL) == 0);
    }
#endif
    int port = 0;
    SOCKET rs = p_rresvport(&port);
    CHECK((rs != INVALID_SOCKET && port >= 512 && port < 1024) || (rs == INVALID_SOCKET && WSAGetLastError() == WSAEACCES));
    if (rs != INVALID_SOCKET) closesocket(rs);
    CHECK(p_rresvport(NULL) == INVALID_SOCKET && WSAGetLastError() == WSAEFAULT);
    char *host = "localhost";
    CHECK(p_rcmd(&host, 514, "a", "b", "ls", NULL) == INVALID_SOCKET && WSAGetLastError() == WSAEOPNOTSUPP);
    CHECK(p_sethostname("x", 1) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    /* dn_expand: "www.example.com" then "mail" + a pointer back to "example.com" */
    static const unsigned char msg[] = { 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 4, 'm', 'a', 'i', 'l', 0xC0, 4 };
    char name[256];
    CHECK(p_dn_expand(msg, msg + sizeof msg, msg + 17, name, sizeof name) == 7 && !strcmp(name, "mail.example.com"));
    CHECK(p_dn_expand(msg, msg + 10, msg, name, sizeof name) == -1);   /* runs past the end */

    /* EnumProtocols: PROTOCOL_INFO entries with the strings behind them */
    DWORD len = 0;
    CHECK(p_EnumProtocolsA(NULL, NULL, &len) == SOCKET_ERROR && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len >= 2 * sizeof(PROTOINFO));
    char *pb = malloc(len);
    int np = p_EnumProtocolsA(NULL, pb, &len);
    CHECK(np == 4);
    PROTOINFO *pi = (PROTOINFO *)pb;
    CHECK(np > 0 && pi[0].iSocketType == SOCK_STREAM && pi[0].iProtocol == IPPROTO_TCP && (pi[0].dwServiceFlags & XP_GUARANTEED_DELIVERY) && !strcmp(pi[0].lpProtocol, "MSAFD Tcpip [TCP/IP]"));
    CHECK(np > 1 && pi[1].iProtocol == IPPROTO_UDP && (pi[1].dwServiceFlags & XP_CONNECTIONLESS));
    free(pb);
    int udp_only[] = { IPPROTO_UDP, 0 };
    len = 0; p_EnumProtocolsW(udp_only, NULL, &len);
    pb = malloc(len);
    np = p_EnumProtocolsW(udp_only, pb, &len);
    pi = (PROTOINFO *)pb;
    CHECK(np == 2 && pi[0].iProtocol == IPPROTO_UDP && !wcscmp(pi[0].lpProtocol, L"MSAFD Tcpip [UDP/IP]"));
    free(pb);
    CHECK(p_EnumProtocolsA(NULL, NULL, NULL) == SOCKET_ERROR);

    /* service types: SVCID_TCP(port) */
    GUID g, tcp80 = { (0x0009 << 16) | 80, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    CHECK(p_GetTypeByNameA("http", &g) == 0 && !memcmp(&g, &tcp80, sizeof g));
    CHECK(p_GetTypeByNameA("no-such-service", &g) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    char sname[32];
    CHECK(p_GetNameByTypeA(&tcp80, sname, sizeof sname) == 0 && !strcmp(sname, "http"));
    CHECK(p_GetNameByTypeA(&tcp80, sname, 2) == SOCKET_ERROR && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    GUID bogus = { 0x12345678, 1, 2, { 0 } };
    CHECK(p_GetNameByTypeA(&bogus, sname, sizeof sname) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
    /* GetAddressByName: CSADDR_INFO for 127.0.0.1:80 over TCP */
    char abuf[512]; DWORD alen = sizeof abuf;
    CHECK(p_GetAddressByNameA(NS_DEFAULT, &tcp80, "127.0.0.1", NULL, 0, NULL, abuf, &alen, NULL, NULL) == 1);
    CSADDR *ci = (CSADDR *)abuf;
    struct sockaddr_in *ra = (struct sockaddr_in *)ci->RemoteAddr.lpSockaddr;
    CHECK(ci->iSocketType == SOCK_STREAM && ci->iProtocol == IPPROTO_TCP && ci->RemoteAddr.iSockaddrLength == sizeof(struct sockaddr_in));
    CHECK(ra->sin_family == AF_INET && ra->sin_port == htons(80) && ra->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    alen = 8;
    CHECK(p_GetAddressByNameA(NS_DEFAULT, &tcp80, "127.0.0.1", NULL, 0, NULL, abuf, &alen, NULL, NULL) == SOCKET_ERROR && GetLastError() == ERROR_INSUFFICIENT_BUFFER && alen > 8);
    alen = sizeof abuf;
    CHECK(p_GetAddressByNameA(NS_DEFAULT, &bogus, "127.0.0.1", NULL, 0, NULL, abuf, &alen, NULL, NULL) == SOCKET_ERROR);
    DWORD bl = sizeof abuf;
    CHECK(p_GetServiceA(NS_DEFAULT, &tcp80, "http", PROP_ALL, abuf, &bl, NULL) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_NOT_FOUND);
    /* SetService: registers in this process's service store, where GetService finds it */
    {
        GUID svc_type = { 0x51851851, 0x4750, 0x4000, { 0x80, 0, 1, 2, 3, 4, 5, 6 } };
        struct sockaddr_in sa = { 0 }; sa.sin_family = AF_INET; sa.sin_port = htons(5180); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        SERVICE_ADDRESSES addrs = { 1, { { AF_INET, 0, sizeof sa, 0, (BYTE *)&sa, NULL } } };
        SERVICE_INFOA si = { 0 };
        si.lpServiceType = &svc_type; si.lpServiceName = "TitaniaSockmsgSvc"; si.lpComment = "first"; si.dwVersion = 1; si.lpServiceAddress = &addrs;
        DWORD st = 0xdead;
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &si, NULL, &st) == 0 && st == 0);
        si.lpComment = "second"; si.dwVersion = 2;
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &si, NULL, NULL) == 0);   /* again: replaced, not added */
        bl = 0;
        CHECK(p_GetServiceA(NS_DEFAULT, &svc_type, "TitaniaSockmsgSvc", PROP_ALL, NULL, &bl, NULL) == SOCKET_ERROR && GetLastError() == ERROR_INSUFFICIENT_BUFFER && bl > sizeof(NS_SERVICE_INFOA));
        NS_SERVICE_INFOA *nsi = calloc(1, bl);
        CHECK(p_GetServiceA(NS_DEFAULT, &svc_type, "TitaniaSockmsgSvc", PROP_ALL, nsi, &bl, NULL) == 1);
        CHECK(nsi->ServiceInfo.lpServiceName && !strcmp(nsi->ServiceInfo.lpServiceName, "TitaniaSockmsgSvc") && nsi->ServiceInfo.dwVersion == 2);
        CHECK(nsi->ServiceInfo.lpComment && !strcmp(nsi->ServiceInfo.lpComment, "second") && nsi->ServiceInfo.lpServiceType && !memcmp(nsi->ServiceInfo.lpServiceType, &svc_type, sizeof svc_type));
        SERVICE_ADDRESSES *ga = nsi->ServiceInfo.lpServiceAddress;
        CHECK(ga && ga->dwAddressCount == 1 && ga->Addresses[0].dwAddressType == AF_INET && ga->Addresses[0].dwAddressLength == sizeof sa && !memcmp(ga->Addresses[0].lpAddress, &sa, sizeof sa));
        free(nsi);
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_DEREGISTER, 0, &si, NULL, NULL) == 0);
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_DEREGISTER, 0, &si, NULL, NULL) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_NOT_FOUND);
        bl = sizeof abuf;
        CHECK(p_GetServiceA(NS_DEFAULT, &svc_type, "TitaniaSockmsgSvc", PROP_ALL, abuf, &bl, NULL) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_NOT_FOUND);
        /* misuse: nothing is registered */
        SERVICE_INFOA bad = si; SERVICE_ASYNC_INFO async = { 0 };
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, NULL, NULL, &st) == SOCKET_ERROR && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(p_SetServiceA(NS_DEFAULT, 99, 0, &si, NULL, &st) == SOCKET_ERROR && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &si, &async, &st) == SOCKET_ERROR && GetLastError() == ERROR_INVALID_PARAMETER);
        bad.lpServiceType = NULL;
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &bad, NULL, &st) == SOCKET_ERROR && GetLastError() == ERROR_INVALID_PARAMETER);
        bad = si; bad.lpServiceName = NULL;
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &bad, NULL, &st) == SOCKET_ERROR && GetLastError() == ERROR_INVALID_PARAMETER);
        bad = si; bad.lpServiceName = (char *)8;   /* an unreadable name: WSAEFAULT */
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &bad, NULL, &st) == SOCKET_ERROR && GetLastError() == WSAEFAULT);
        CHECK(p_SetServiceA(NS_DEFAULT, SERVICE_REGISTER, 0, &si, NULL, (DWORD *)8) == SOCKET_ERROR && GetLastError() == WSAEFAULT);
        bl = sizeof abuf;
        CHECK(p_GetServiceA(NS_DEFAULT, &svc_type, "TitaniaSockmsgSvc", PROP_ALL, abuf, &bl, NULL) == SOCKET_ERROR && GetLastError() == ERROR_SERVICE_NOT_FOUND);
    }
    DWORD rl = 0;
    CHECK(p_WsControl(17, 0, abuf, &rl, abuf, &rl) == ERROR_INVALID_PARAMETER);   /* only IPPROTO_TCP */

    /* recv on a datagram that does not fit: WSAEMSGSIZE (bug: was a success); WSARecvEx: MSG_PARTIAL */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(u1, (struct sockaddr *)&a, sizeof a);
    int al = sizeof a; getsockname(u1, (struct sockaddr *)&a, &al);
    char b[4];
    sendto(u2, "123456", 6, 0, (struct sockaddr *)&a, sizeof a); Sleep(20);
    CHECK(recv(u1, b, sizeof b, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE && !memcmp(b, "1234", 4));
    sendto(u2, "abcdef", 6, 0, (struct sockaddr *)&a, sizeof a); Sleep(20);
    int fl = 0;
    CHECK(p_WSARecvEx(u1, b, sizeof b, &fl) == 4 && fl == MSG_PARTIAL && !memcmp(b, "abcd", 4));
    sendto(u2, "xy", 2, 0, (struct sockaddr *)&a, sizeof a); Sleep(20);
    fl = 0;
    CHECK(p_WSARecvEx(u1, b, sizeof b, &fl) == 2 && fl == 0);
    CHECK(p_WSARecvEx(u1, b, sizeof b, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    closesocket(u1); closesocket(u2);

    /* WSAHtonl/WSANtohl/WSAHtons: the socket and the pointer are checked (bug: WSAHtons checked neither) */
    SOCKET t = socket(AF_INET, SOCK_STREAM, 0);
    u_long l; u_short sh;
    CHECK(WSAHtonl(t, 0x01020304, &l) == 0 && l == 0x04030201);
    CHECK(WSANtohl(t, 0x01020304, &l) == 0 && l == 0x04030201);
    CHECK(WSAHtons(t, 0x0102, &sh) == 0 && sh == 0x0201);
    CHECK(WSAHtonl((SOCKET)0xdead0, 1, &l) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    CHECK(WSAHtons((SOCKET)0xdead0, 1, &sh) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    CHECK(WSANtohl(t, 1, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSANtohs(t, 1, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    /* WSAEnumProtocolsA, WSADuplicateSocketA */
    len = 0;
    CHECK(WSAEnumProtocolsA(NULL, NULL, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOBUFS && len == 4 * sizeof(WSAPROTOCOL_INFOA));
    WSAPROTOCOL_INFOA pa[4];
    CHECK(WSAEnumProtocolsA(NULL, pa, &len) == 4 && pa[2].iAddressFamily == AF_INET6 && !strcmp(pa[0].szProtocol, "MSAFD Tcpip [TCP/IP]"));
    WSAPROTOCOL_INFOA dup;
    CHECK(WSADuplicateSocketA(t, GetCurrentProcessId(), &dup) == 0 && dup.iSocketType == SOCK_STREAM && dup.iAddressFamily == AF_INET);
    SOCKET t2 = WSASocketA(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &dup, 0, 0);
    CHECK(t2 != INVALID_SOCKET);
    CHECK(WSADuplicateSocketA(t, GetCurrentProcessId(), NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    closesocket(t2);   /* (closing one duplicate still closes the shared fd: open item, see the 26-io-lifetime work) */
    closesocket(t);
    /* GetNameInfoW */
    WCHAR hw[64], sw[16];
    struct sockaddr_in sa = { 0 }; sa.sin_family = AF_INET; sa.sin_port = htons(8080); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(GetNameInfoW((struct sockaddr *)&sa, sizeof sa, hw, 64, sw, 16, NI_NUMERICHOST | NI_NUMERICSERV) == 0 && !wcscmp(hw, L"127.0.0.1") && !wcscmp(sw, L"8080"));
    CHECK(GetNameInfoW((struct sockaddr *)&sa, 0, hw, 64, sw, 16, NI_NUMERICHOST) != 0);
    /* WSAConnectByName, WSASendDisconnect, WSARecvDisconnect */
    struct sockaddr_in la; SOCKET l2 = listener(&la);
    char ps[8]; snprintf(ps, sizeof ps, "%u", ntohs(la.sin_port));
    SOCKET cc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in loc, rem; DWORD ll = sizeof loc, rml = sizeof rem;
    struct timeval tv = { 5, 0 };
    CHECK(WSAConnectByNameA(cc, "127.0.0.1", ps, &ll, (struct sockaddr *)&loc, &rml, (struct sockaddr *)&rem, &tv, NULL));
    /* the local address only: Windows reports port 0 (Wine sock.c test_WSAConnectByName) */
    CHECK(rem.sin_port == la.sin_port && rem.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && loc.sin_family == AF_INET && loc.sin_port == 0 && loc.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    SOCKET sc = accept(l2, NULL, NULL);
    CHECK(WSASendDisconnect(cc, NULL) == 0);
    CHECK(recv(sc, b, sizeof b, 0) == 0);   /* the peer sees the end of the stream */
    CHECK(WSARecvDisconnect(sc, NULL) == 0);
    CHECK(WSASendDisconnect((SOCKET)0xdead0, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    closesocket(cc); closesocket(sc);
    struct sockaddr_in dead; SOCKET dl = listener(&dead); closesocket(dl);
    snprintf(ps, sizeof ps, "%u", ntohs(dead.sin_port));
    cc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!WSAConnectByNameA(cc, "127.0.0.1", ps, NULL, NULL, NULL, NULL, &tv, NULL) && WSAGetLastError() == WSAECONNREFUSED);
    CHECK(!WSAConnectByNameA(cc, NULL, ps, NULL, NULL, NULL, NULL, &tv, NULL) && WSAGetLastError() == WSAEINVAL);
    closesocket(cc); closesocket(l2);
}

/* WSAStartup: Windows' 32/64-bit WSADATA layouts (bug: the 32-bit one was laid out like x64, so
 * szDescription came out empty) and the version it agrees on; blocking hooks for 1.1 callers */
static void startup_and_hooks(void)
{
    WSADATA d;
    memset(&d, 0xcc, sizeof d);
    CHECK(WSAStartup(MAKEWORD(2, 0), &d) == 0 && d.wVersion == MAKEWORD(2, 0) && d.wHighVersion == MAKEWORD(2, 2));
    CHECK(!strcmp(d.szDescription, "WinSock 2.0") && !strcmp(d.szSystemStatus, "Running"));
    CHECK(WSAStartup(MAKEWORD(3, 1), &d) == 0 && d.wVersion == MAKEWORD(2, 2));
    CHECK(WSAStartup(MAKEWORD(0, 9), &d) == WSAVERNOTSUPPORTED);
    WSACleanup(); WSACleanup();
    /* 2.x: the hooks are gone */
    CHECK(WSASetBlockingHook((FARPROC)startup_and_hooks) == NULL && WSAGetLastError() == WSAEOPNOTSUPP);
    CHECK(WSAUnhookBlockingHook() == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    CHECK(!WSAIsBlocking());
    /* 1.1 */
    CHECK(WSAStartup(MAKEWORD(1, 1), &d) == 0 && d.wVersion == MAKEWORD(1, 1) && d.iMaxSockets > 0);
    FARPROC def = WSASetBlockingHook((FARPROC)startup_and_hooks);
    CHECK(def != NULL);
    CHECK(WSASetBlockingHook(def) == (FARPROC)startup_and_hooks);
    CHECK(WSASetBlockingHook(NULL) == NULL && WSAGetLastError() == WSAEFAULT);
    CHECK(WSAUnhookBlockingHook() == 0);
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);   /* nothing blocking */
    WSACleanup();
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0 && d.wVersion == MAKEWORD(2, 2));
}

/* WSApSetPostRoutine sends the async notifications to the routine (WOW's WPUPostMessage) */
static HANDLE post_ev;
static volatile LONG post_n;
static struct { HWND h; UINT msg; WPARAM wp; LPARAM lp; } post_got[8];
static BOOL WINAPI post_hook(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    LONG i = InterlockedIncrement(&post_n) - 1;
    if (i < 8) { post_got[i].h = h; post_got[i].msg = msg; post_got[i].wp = wp; post_got[i].lp = lp; }
    SetEvent(post_ev);
    return TRUE;
}
/* WSApSetPostRoutine (ws2_32 and wsock32) and the catalogue writers */
static void post_routine_and_catalogue(void)
{
    HMODULE w2 = GetModuleHandleA("ws2_32.dll"), w = LoadLibraryA("wsock32.dll");
    FN(w2, int, WSApSetPostRoutine, (LPWPUPOSTMESSAGE));
    FN(w2, int, WSCUpdateProvider, (GUID *, const WCHAR *, WSAPROTOCOL_INFOW *, DWORD, int *));
    FN(w2, int, WSCWriteNameSpaceOrder, (GUID *, DWORD));
    int (WINAPI *p_WSApSetPostRoutine1)(LPWPUPOSTMESSAGE) = (void *)GetProcAddress(w, "WSApSetPostRoutine");
    CHECK(p_WSApSetPostRoutine1 != NULL);
    if (fails) return;

    /* post routine: FD_WRITE of a UDP socket and an async resolver reply go to the hook, not the window */
    post_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(p_WSApSetPostRoutine(post_hook) == 0);
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(WSAAsyncSelect(u, win, WM_OTHER, FD_WRITE) == 0);
    CHECK(WaitForSingleObject(post_ev, 5000) == WAIT_OBJECT_0);
    CHECK(post_n == 1 && post_got[0].h == win && post_got[0].msg == WM_OTHER && post_got[0].wp == (WPARAM)u && post_got[0].lp == FD_WRITE);
    WPARAM wp; LPARAM lp;
    CHECK(!get_msg(WM_OTHER, 100, &wp, &lp));
    char hb[MAXGETHOSTSTRUCT];
    HANDLE ar = WSAAsyncGetProtoByName(win, WM_ASYNC, "udp", hb, sizeof hb);
    CHECK(ar != NULL);
    CHECK(WaitForSingleObject(post_ev, 5000) == WAIT_OBJECT_0);
    CHECK(post_n == 2 && post_got[1].msg == WM_ASYNC && post_got[1].wp == (WPARAM)ar && WSAGETASYNCERROR(post_got[1].lp) == 0);
    CHECK(((struct protoent *)hb)->p_proto == IPPROTO_UDP);
    CHECK(!get_msg(WM_ASYNC, 100, &wp, &lp));
    /* NULL: PostMessage again */
    CHECK(p_WSApSetPostRoutine1(NULL) == 0);
    CHECK(WSAAsyncSelect(u, win, WM_OTHER, FD_WRITE) == 0);
    CHECK(get_msg(WM_OTHER, 2000, &wp, &lp) && wp == (WPARAM)u && lp == FD_WRITE);
    CHECK(post_n == 2);
    closesocket(u);

    /* the catalogue is fixed */
    GUID id = { 0x12345678, 1, 2, { 3 } };
    WSAPROTOCOL_INFOW pi; memset(&pi, 0, sizeof pi);
    int err = 0;
    CHECK(p_WSCUpdateProvider(&id, L"C:\\x.dll", &pi, 1, &err) == SOCKET_ERROR && err == WSAEACCES);
    CHECK(p_WSCUpdateProvider(NULL, L"C:\\x.dll", &pi, 1, &err) == SOCKET_ERROR && err == WSAEFAULT);
    CHECK(p_WSCWriteNameSpaceOrder(NULL, 0) == WSAEINVAL);
    CHECK(p_WSCWriteNameSpaceOrder(&id, 1) == WSAEACCES);

    /* the post routine needs WSAStartup */
    WSACleanup();
    CHECK(p_WSApSetPostRoutine(post_hook) == SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED);
    WSADATA d; CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0);
    CloseHandle(post_ev);
}

/* the service provider interface of mswsock (NSPStartup, WSPStartup) and its service entry points */
static void service_providers(void)
{
    HMODULE m = LoadLibraryA("mswsock.dll"), w = LoadLibraryA("wsock32.dll");
    FN(m, int, NSPStartup, (GUID *, NSP_ROUTINE *));
    FN(m, int, WSPStartup, (WORD, WSPDATA *, WSAPROTOCOL_INFOW *, WSPUPCALLTABLE, WSPPROC_TABLE *));
    FN(m, int, NPLoadNameSpaces, (DWORD *, void *, DWORD *));
    FN(m, DWORD, MigrateWinsockConfiguration, (DWORD, DWORD, DWORD));
    FN(m, void, ServiceMain, (DWORD, WCHAR **));
    FN(m, int, StartWsdpService, (void));
    FN(m, void, StopWsdpService, (void));
    FN(m, void, SvchostPushServiceGlobals, (void *));
    int (WINAPI *p_NPLoadNameSpaces1)(DWORD *, void *, DWORD *) = (void *)GetProcAddress(w, "NPLoadNameSpaces");
    CHECK(p_NPLoadNameSpaces1 != NULL);
    if (fails) return;

    /* NPLoadNameSpaces: no NT4 name-space routines */
    DWORD ver = 0, nl = 64; unsigned char nb[64]; memset(nb, 0xcc, sizeof nb);
    CHECK(p_NPLoadNameSpaces(&ver, nb, &nl) == 0 && ver == 1 && nl == 64 && nb[0] == 0xcc);
    CHECK(p_NPLoadNameSpaces1(NULL, nb, &nl) == SOCKET_ERROR && GetLastError() == ERROR_INVALID_PARAMETER);

    /* NSPStartup: the DNS provider's routines resolve 127.0.0.1 */
    GUID dns = { 0x22059d40, 0x7e9e, 0x11cf, { 0xae, 0x5a, 0x00, 0xaa, 0x00, 0xa7, 0x11, 0x2b } };
    GUID nla = { 0x6642243a, 0x3ba8, 0x4aa6, { 0xba, 0xa5, 0x2e, 0x0b, 0xd7, 0x1f, 0xdd, 0x83 } };
    GUID host = { 0x0002a803, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };   /* SVCID_INET_HOSTADDRBYNAME */
    NSP_ROUTINE nr; memset(&nr, 0, sizeof nr);
    CHECK(p_NSPStartup(&nla, &nr) == SOCKET_ERROR && WSAGetLastError() == WSAEINVALIDPROVIDER);
    CHECK(p_NSPStartup(&dns, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(p_NSPStartup(&dns, &nr) == 0 && nr.cbSize == sizeof nr && nr.dwMajorVersion == 2 && nr.NSPLookupServiceBegin && nr.NSPIoctl);
    WSAQUERYSETW q = { 0 }; q.dwSize = sizeof q; q.lpszServiceInstanceName = (LPWSTR)L"127.0.0.1"; q.lpServiceClassId = &host;
    HANDLE h = NULL;
    CHECK(nr.NSPLookupServiceBegin(&nla, &q, NULL, LUP_RETURN_ADDR, &h) == SOCKET_ERROR && WSAGetLastError() == WSAEINVALIDPROVIDER);
    CHECK(nr.NSPLookupServiceBegin(&dns, &q, NULL, LUP_RETURN_NAME | LUP_RETURN_ADDR, &h) == 0 && h);
    char rb[2048]; WSAQUERYSETW *r = (WSAQUERYSETW *)rb; DWORD rl = sizeof rb;
    CHECK(nr.NSPLookupServiceNext(h, 0, &rl, r) == 0 && r->dwNameSpace == NS_DNS && r->dwNumberOfCsAddrs >= 1);
    if (r->dwNumberOfCsAddrs >= 1) {
        struct sockaddr_in *sa = (struct sockaddr_in *)r->lpcsaBuffer[0].RemoteAddr.lpSockaddr;
        CHECK(sa->sin_family == AF_INET && sa->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    }
    rl = sizeof rb;
    CHECK(nr.NSPLookupServiceNext(h, 0, &rl, r) == SOCKET_ERROR && WSAGetLastError() == WSA_E_NO_MORE);
    CHECK(nr.NSPLookupServiceEnd(h) == 0);
    CHECK(nr.NSPLookupServiceEnd(h) == SOCKET_ERROR && WSAGetLastError() == WSA_INVALID_HANDLE);
    char cb[256]; WSASERVICECLASSINFOW *ci = (WSASERVICECLASSINFOW *)cb; ci->lpServiceClassId = &host; DWORD cl = sizeof cb;
    CHECK(nr.NSPGetServiceClassInfo(&dns, &cl, ci) == 0 && !memcmp(ci->lpServiceClassId, &host, sizeof host) && !wcscmp(ci->lpszServiceClassName, L"HostName"));
    CHECK(nr.NSPSetService(&dns, NULL, &q, RNRSERVICE_REGISTER, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    CHECK(nr.NSPCleanup(&dns) == 0);

    /* WSPStartup: the base provider's table moves datagrams over loopback, errors in *lpErrno */
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    WSAPROTOCOL_INFOW pi[16]; DWORD pl = sizeof pi; int udp[] = { IPPROTO_UDP, 0 };
    CHECK(WSAEnumProtocolsW(udp, pi, &pl) >= 1 && pi[0].iAddressFamily == AF_INET);
    WSPDATA wd; WSPPROC_TABLE t; WSPUPCALLTABLE up; memset(&up, 0, sizeof up); memset(&t, 0, sizeof t);
    CHECK(p_WSPStartup(MAKEWORD(1, 1), &wd, &pi[0], up, &t) == WSAVERNOTSUPPORTED);
    CHECK(p_WSPStartup(MAKEWORD(2, 2), &wd, &pi[0], up, NULL) == WSAEFAULT);
    WSAPROTOCOL_INFOW bogus = pi[0]; bogus.ProviderId = dns;
    CHECK(p_WSPStartup(MAKEWORD(2, 2), &wd, &bogus, up, &t) == WSAEPROVIDERFAILEDINIT);
    CHECK(p_WSPStartup(MAKEWORD(2, 2), &wd, &pi[0], up, &t) == 0 && wd.wVersion == MAKEWORD(2, 2) && t.lpWSPSocket && t.lpWSPStringToAddress);
    int err = 0;
    SOCKET s1 = t.lpWSPSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0, &err), s2 = t.lpWSPSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0, &err);
    CHECK(s1 != INVALID_SOCKET && s2 != INVALID_SOCKET);
    CHECK(t.lpWSPBind(s1, (struct sockaddr *)&a, sizeof a, &err) == 0 && t.lpWSPBind(s2, (struct sockaddr *)&a, sizeof a, &err) == 0);
    struct sockaddr_in a2; int al = sizeof a2;
    CHECK(t.lpWSPGetSockName(s2, (struct sockaddr *)&a2, &al, &err) == 0 && a2.sin_port != 0);
    char msg[] = "wsp", in[16] = { 0 };
    WSABUF wb = { 3, msg }, rbuf = { sizeof in, in };
    DWORD n = 0, fl = 0;
    CHECK(t.lpWSPSendTo(s1, &wb, 1, &n, 0, (struct sockaddr *)&a2, sizeof a2, NULL, NULL, NULL, &err) == 0 && n == 3);
    struct sockaddr_in from; int fromlen = sizeof from; n = 0;
    CHECK(t.lpWSPRecvFrom(s2, &rbuf, 1, &n, &fl, (struct sockaddr *)&from, &fromlen, NULL, NULL, NULL, &err) == 0 && n == 3 && !memcmp(in, "wsp", 3));
    err = 0;
    CHECK(t.lpWSPBind(INVALID_SOCKET, (struct sockaddr *)&a, sizeof a, &err) == SOCKET_ERROR && err == WSAENOTSOCK);
    WCHAR as[64]; DWORD asl = 64;
    CHECK(t.lpWSPAddressToString((struct sockaddr *)&from, sizeof from, &pi[0], as, &asl, &err) == 0 && !wcsncmp(as, L"127.0.0.1:", 10));
    CHECK(t.lpWSPCloseSocket(s1, &err) == 0 && t.lpWSPCloseSocket(s2, &err) == 0);
    CHECK(t.lpWSPCleanup(&err) == 0);

    /* mswsock's service entries: nothing installed, nothing to do */
    CHECK(p_MigrateWinsockConfiguration(0, 0, 0) == 0);
    p_ServiceMain(0, NULL);
    CHECK(p_StartWsdpService() == 0);
    p_StopWsdpService();
    p_SvchostPushServiceGlobals(NULL);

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
    wsock32_ordinals();
    winsock_extras();
    post_routine_and_catalogue();
    service_providers();
    startup_and_hooks();
    DestroyWindow(win);
    WSACleanup();
    if (!fails) printf("SOCKMSG OK\n");
    return fails;
}
