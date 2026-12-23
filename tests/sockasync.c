/* Asynchronous Winsock: sockets as handles, WSAEventSelect, overlapped I/O on completion ports,
 * AcceptEx/ConnectEx, cancellation, completion routines, GetAddrInfoExW. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

INT WSAAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED);   /* in the import library, missing from mingw headers */

#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED ((DWORD)0xC0000120L)
#endif
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (wsa %d, err %lu)\n", __LINE__, #c, WSAGetLastError(), GetLastError()); fails++; } } while (0)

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

static void event_select(void)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    WSAEVENT le = WSACreateEvent();
    CHECK(WSAEventSelect(l, le, FD_ACCEPT) == 0);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    WSAEVENT ce = WSACreateEvent();
    CHECK(WSAEventSelect(c, ce, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE) == 0);
    int r = connect(c, (struct sockaddr *)&a, sizeof a);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);   /* event-select sockets are non-blocking */
    CHECK(WaitForSingleObject(le, 2000) == WAIT_OBJECT_0);
    WSANETWORKEVENTS ne;
    CHECK(WSAEnumNetworkEvents(l, le, &ne) == 0 && (ne.lNetworkEvents & FD_ACCEPT) && ne.iErrorCode[FD_ACCEPT_BIT] == 0);
    CHECK(WaitForSingleObject(le, 0) == WAIT_TIMEOUT);                  /* WSAEnumNetworkEvents reset the event */
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET);
    CHECK(WaitForSingleObject(ce, 2000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && (ne.lNetworkEvents & FD_CONNECT) && ne.iErrorCode[FD_CONNECT_BIT] == 0);
    if (!(ne.lNetworkEvents & FD_WRITE)) { CHECK(WaitForSingleObject(ce, 2000) == WAIT_OBJECT_0); CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && (ne.lNetworkEvents & FD_WRITE)); }
    /* FD_READ: recorded once, re-enabled by recv while data remains */
    CHECK(send(s, "hello world", 11, 0) == 11);
    CHECK(WaitForSingleObject(ce, 2000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && ne.lNetworkEvents == FD_READ);
    CHECK(WaitForSingleObject(ce, 100) == WAIT_TIMEOUT);                /* not posted again before recv */
    char buf[64];
    CHECK(recv(c, buf, 5, 0) == 5 && !memcmp(buf, "hello", 5));
    CHECK(WaitForSingleObject(ce, 2000) == WAIT_OBJECT_0);              /* data remains: FD_READ again */
    CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && ne.lNetworkEvents == FD_READ);
    CHECK(recv(c, buf, sizeof buf, 0) == 6);
    CHECK(recv(c, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    /* graceful close: FD_CLOSE with no error, then recv returns 0 */
    closesocket(s);
    CHECK(WaitForSingleObject(ce, 2000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && (ne.lNetworkEvents & FD_CLOSE) && ne.iErrorCode[FD_CLOSE_BIT] == 0);
    CHECK(recv(c, buf, sizeof buf, 0) == 0);
    u_long blocking = 0;
    CHECK(ioctlsocket(c, FIONBIO, &blocking) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    closesocket(c); closesocket(l); WSACloseEvent(le); WSACloseEvent(ce);
}

static void completion_port(void)
{
    SOCKET c, s; pair(&c, &s);
    HANDLE port = CreateIoCompletionPort((HANDLE)s, NULL, 42, 0);
    CHECK(port != NULL);
    char buf[32]; WSABUF wb = { sizeof buf, buf }; DWORD n = 0, flags = 0;
    WSAOVERLAPPED ov = { 0 };
    int r = WSARecv(s, &wb, 1, &n, &flags, &ov, NULL);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    DWORD bytes; ULONG_PTR key; LPOVERLAPPED got;
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 50) && GetLastError() == WAIT_TIMEOUT);
    CHECK(send(c, "ping", 4, 0) == 4);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && key == 42 && got == &ov && bytes == 4 && !memcmp(buf, "ping", 4));
    CHECK(WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && n == 4);
    /* data already there: completes at once, and the packet is still queued */
    CHECK(send(c, "pong", 4, 0) == 4);
    Sleep(50);
    memset(&ov, 0, sizeof ov);
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == 0 && n == 4);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && got == &ov && bytes == 4);
    /* ReadFile/WriteFile on a socket handle */
    OVERLAPPED fo = { 0 };
    CHECK(!ReadFile((HANDLE)s, buf, sizeof buf, NULL, &fo) && GetLastError() == ERROR_IO_PENDING);
    /* without an OVERLAPPED a socket made for overlapped I/O takes nothing (Win11 26100: this line, x64 and x86; sweep117 sockread) */
    DWORD w = 9; CHECK(!WriteFile((HANDLE)c, "file", 4, &w, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && w == 0);
    OVERLAPPED wo = { 0 };
    CHECK((WriteFile((HANDLE)c, "file", 4, NULL, &wo) || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult((HANDLE)c, &wo, &w, TRUE) && w == 4);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && got == &fo && bytes == 4 && !memcmp(buf, "file", 4));
    /* cancellation */
    memset(&ov, 0, sizeof ov);
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(CancelIoEx((HANDLE)s, &ov));
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && got == &ov && GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(!WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && WSAGetLastError() == WSA_OPERATION_ABORTED);
    /* a large send completes only when everything is sent */
    static char big[4 << 20], sink[65536];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (char)(i * 7);
    WSABUF bb = { sizeof big, big };
    memset(&ov, 0, sizeof ov);
    r = WSASend(s, &bb, 1, &n, 0, &ov, NULL);
    CHECK(r == 0 || WSAGetLastError() == WSA_IO_PENDING);
    size_t total = 0; int bad = 0;
    while (total < sizeof big) {
        int k = recv(c, sink, sizeof sink, 0);
        if (k <= 0) break;
        for (int i = 0; i < k; i++) if (sink[i] != (char)((total + i) * 7)) bad = 1;
        total += (size_t)k;
    }
    CHECK(total == sizeof big && !bad);
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &got, 5000) && got == &ov && bytes == sizeof big);
    /* closesocket aborts pending connected-TCP I/O with STATUS_CONNECTION_ABORTED (Win11 26100) */
    memset(&ov, 0, sizeof ov);
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    closesocket(s);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && got == &ov && GetLastError() == ERROR_CONNECTION_ABORTED);
    closesocket(c); CloseHandle(port);
}

static void extensions(void)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    GUID ga = WSAID_ACCEPTEX, gc = WSAID_CONNECTEX, gs = WSAID_GETACCEPTEXSOCKADDRS;
    LPFN_ACCEPTEX pAcceptEx = NULL; LPFN_CONNECTEX pConnectEx = NULL; LPFN_GETACCEPTEXSOCKADDRS pSockaddrs = NULL;
    DWORD n;
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &ga, sizeof ga, &pAcceptEx, sizeof pAcceptEx, &n, NULL, NULL) == 0 && pAcceptEx);
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &gc, sizeof gc, &pConnectEx, sizeof pConnectEx, &n, NULL, NULL) == 0 && pConnectEx);
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &gs, sizeof gs, &pSockaddrs, sizeof pSockaddrs, &n, NULL, NULL) == 0 && pSockaddrs);
    if (!pAcceptEx || !pConnectEx || !pSockaddrs) return;
    HANDLE port = CreateIoCompletionPort((HANDLE)l, NULL, 1, 0);
    SOCKET as = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    char abuf[2 * (sizeof(struct sockaddr_in) + 16) + 16];
    WSAOVERLAPPED aov = { 0 };
    BOOL ok = pAcceptEx(l, as, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &aov);
    CHECK(!ok && WSAGetLastError() == ERROR_IO_PENDING);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    WSAOVERLAPPED cov = { 0 };
    CHECK(!pConnectEx(c, (struct sockaddr *)&a, sizeof a, NULL, 0, &n, &cov) && WSAGetLastError() == WSAEINVAL);   /* not bound */
    struct sockaddr_in any = { 0 }; any.sin_family = AF_INET; any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(c, (struct sockaddr *)&any, sizeof any) == 0);
    CreateIoCompletionPort((HANDLE)c, port, 2, 0);
    ok = pConnectEx(c, (struct sockaddr *)&a, sizeof a, "hi", 2, &n, &cov);
    CHECK(ok || WSAGetLastError() == ERROR_IO_PENDING);
    int seen = 0;
    for (int i = 0; i < 2; i++) {
        DWORD bytes; ULONG_PTR key; LPOVERLAPPED got;
        if (!GetQueuedCompletionStatus(port, &bytes, &key, &got, 3000)) { CHECK(!"completion"); break; }
        if (got == &aov) { CHECK(key == 1); seen |= 1; }
        if (got == &cov) { CHECK(key == 2 && bytes == 2); seen |= 2; }
    }
    CHECK(seen == 3);
    CHECK(setsockopt(as, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l) == 0);
    CHECK(setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) == 0);
    struct sockaddr *loc, *rem; int ll, rl;
    pSockaddrs(abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &loc, &ll, &rem, &rl);
    struct sockaddr_in cl; int cll = sizeof cl; getsockname(c, (struct sockaddr *)&cl, &cll);
    CHECK(ll == sizeof(struct sockaddr_in) && loc->sa_family == AF_INET && ((struct sockaddr_in *)loc)->sin_port == a.sin_port);
    CHECK(rl == sizeof(struct sockaddr_in) && ((struct sockaddr_in *)rem)->sin_port == cl.sin_port);
    {   /* topic 580: WSAEnumNetworkEvents writes the error codes of the events it reports only (all ten were zeroed) */
        SOCKET u = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in ub = { 0 }; ub.sin_family = AF_INET; ub.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        WSAEVENT ue = WSACreateEvent(); WSANETWORKEVENTS ne; memset(&ne, 0xAB, sizeof ne);
        CHECK(!bind(u, (struct sockaddr *)&ub, sizeof ub) && !WSAEventSelect(u, ue, FD_READ | FD_WRITE) && WaitForSingleObject(ue, 3000) == WAIT_OBJECT_0 && !WSAEnumNetworkEvents(u, ue, &ne));
        CHECK(ne.lNetworkEvents == FD_WRITE && ne.iErrorCode[FD_WRITE_BIT] == 0 && ne.iErrorCode[FD_READ_BIT] == (int)0xABABABAB && ne.iErrorCode[FD_CLOSE_BIT] == (int)0xABABABAB);
        CHECK(WSAEnumNetworkEvents(u, ue, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
        closesocket(u); WSACloseEvent(ue);
    }
    {   /* topic 580: Windows takes any local address size (0 too) and any remote size but 0; a block too small for an
         * address leaves GetAcceptExSockaddrs' outputs for it untouched and the other address is still found
         * (AcceptEx failed with WSAEINVAL; GetAcceptExSockaddrs zeroed everything, the remote address was lost) */
        SOCKET as5 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP), c5 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        char b5[64]; WSAOVERLAPPED o5 = { 0 }; HANDLE e5 = CreateEventA(NULL, TRUE, FALSE, NULL);
        o5.hEvent = (HANDLE)((ULONG_PTR)e5 | 1);   /* low bit: no packet for the listener's port */
        o5.Internal = 0xdead;
        CHECK(!pAcceptEx(l, as5, b5, 0, sizeof(struct sockaddr_in) + 16, 0, &n, &o5) && WSAGetLastError() == WSAEFAULT);   /* remote size 0 */
        CHECK(!pAcceptEx(l, as5, b5, 0, 0, sizeof(struct sockaddr_in) + 16, &n, &o5) && WSAGetLastError() == ERROR_IO_PENDING);
        CHECK(connect(c5, (struct sockaddr *)&a, sizeof a) == 0);
        CHECK(WaitForSingleObject(e5, 3000) == WAIT_OBJECT_0 && o5.Internal == 0);
        struct sockaddr *l5 = (void *)(ULONG_PTR)0xbeef, *r5 = NULL; int ll5 = 77, rl5 = 0;
        struct sockaddr_in c5a; int c5l = sizeof c5a; getsockname(c5, (struct sockaddr *)&c5a, &c5l);
        pSockaddrs(b5, 0, 0, sizeof(struct sockaddr_in) + 16, &l5, &ll5, &r5, &rl5);
        CHECK(l5 == (void *)(ULONG_PTR)0xbeef && ll5 == 77);
        CHECK(r5 && rl5 == sizeof(struct sockaddr_in) && !memcmp(r5, &c5a, 8));
        closesocket(c5); closesocket(as5); CloseHandle(e5);
    }
    char buf[8];
    CHECK(recv(as, buf, sizeof buf, 0) == 2 && !memcmp(buf, "hi", 2));   /* the accept socket owns the connection */
    int secs = -1, sl = sizeof secs;
    CHECK(getsockopt(c, SOL_SOCKET, SO_CONNECT_TIME, (char *)&secs, &sl) == 0 && secs >= 0 && secs < 5);
    SOCKET base = 0;
    CHECK(WSAIoctl(c, SIO_BASE_HANDLE, NULL, 0, &base, sizeof base, &n, NULL, NULL) == 0 && base == c);
    closesocket(as); closesocket(c); closesocket(l); CloseHandle(port);
}

static int routine_calls; static DWORD routine_bytes, routine_err;
/* ConnectEx to an address the system refuses on the spot (no TCP to a broadcast address): still pending first, then
 * one completion with the error on the event, the port and in the OVERLAPPED (it failed at once without a completion,
 * a client waiting on its port never heard of it). AcceptEx takes a connection WSAAccept deferred. */
static int CALLBACK defer_cond(LPWSABUF a, LPWSABUF b, LPQOS c, LPQOS d, LPWSABUF e, LPWSABUF f, GROUP *g, DWORD_PTR h)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return CF_DEFER; }
static void connectex_refused_at_once(void)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    GUID ga = WSAID_ACCEPTEX, gc = WSAID_CONNECTEX;
    LPFN_ACCEPTEX pAcceptEx = NULL; LPFN_CONNECTEX pConnectEx = NULL; DWORD n;
    WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &ga, sizeof ga, &pAcceptEx, sizeof pAcceptEx, &n, NULL, NULL);
    WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &gc, sizeof gc, &pConnectEx, sizeof pConnectEx, &n, NULL, NULL);
    CHECK(pAcceptEx && pConnectEx);
    if (!pAcceptEx || !pConnectEx) return;
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in any = { 0 }, bc = { 0 }; any.sin_family = AF_INET;
    bc.sin_family = AF_INET; bc.sin_addr.s_addr = htonl(INADDR_BROADCAST); bc.sin_port = htons(9);
    CHECK(bind(c, (struct sockaddr *)&any, sizeof any) == 0);
    HANDLE port = CreateIoCompletionPort((HANDLE)c, NULL, 7, 0);
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
    SetLastError(0xdeadbeef);
    BOOL ok = pConnectEx(c, (struct sockaddr *)&bc, sizeof bc, NULL, 0, NULL, &ov);
    CHECK(!ok && WSAGetLastError() == ERROR_IO_PENDING);
    if (!ok && WSAGetLastError() == ERROR_IO_PENDING) {
        DWORD bytes = 1, fl = 0; ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0);
        CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 5000) && got == &ov && key == 7 && GetLastError() != ERROR_SUCCESS && GetLastError() != WAIT_TIMEOUT);
        CHECK((NTSTATUS)ov.Internal != 0 && (NTSTATUS)ov.Internal != STATUS_PENDING);
        CHECK(!WSAGetOverlappedResult(c, &ov, &bytes, FALSE, &fl) && WSAGetLastError() != WSA_IO_INCOMPLETE && WSAGetLastError() != 0);
        got = NULL;
        CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 100) && !got && GetLastError() == WAIT_TIMEOUT);   /* exactly one completion */
    }
    /* the socket is still good for a real connect */
    WSAOVERLAPPED ov2 = { 0 }; ov2.hEvent = WSACreateEvent();
    ok = pConnectEx(c, (struct sockaddr *)&a, sizeof a, NULL, 0, NULL, &ov2);
    CHECK(ok || WSAGetLastError() == ERROR_IO_PENDING);
    DWORD bytes = 0, fl = 0;
    CHECK(WSAGetOverlappedResult(c, &ov2, &bytes, TRUE, &fl));
    /* that connection, deferred by a WSAAccept condition, is what the next AcceptEx gets */
    fd_set rd; FD_ZERO(&rd); FD_SET(l, &rd); struct timeval tv = { 2, 0 };
    CHECK(select(0, &rd, NULL, NULL, &tv) == 1);
    CHECK(WSAAccept(l, NULL, NULL, defer_cond, 0) == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN);
    SOCKET as = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    char abuf[2 * (sizeof(struct sockaddr_in) + 16)];
    WSAOVERLAPPED aov = { 0 }; aov.hEvent = WSACreateEvent();
    ok = pAcceptEx(l, as, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &aov);
    CHECK(ok || WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(aov.hEvent, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(l, &aov, &bytes, FALSE, &fl));
    char b = 0;
    CHECK(send(c, "d", 1, 0) == 1 && recv(as, &b, 1, 0) == 1 && b == 'd');
    WSACloseEvent(ov.hEvent); WSACloseEvent(ov2.hEvent); WSACloseEvent(aov.hEvent);
    closesocket(as); closesocket(c); closesocket(l); CloseHandle(port);
}
static void CALLBACK on_recv(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{ (void)ov; (void)flags; routine_calls++; routine_bytes = bytes; routine_err = err; }

static void routines_and_udp(void)
{
    SOCKET c, s; pair(&c, &s);
    char buf[16]; WSABUF wb = { sizeof buf, buf }; DWORD n, flags = 0;
    WSAOVERLAPPED ov = { 0 };
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, on_recv) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    send(c, "abc", 3, 0);
    DWORD t0 = GetTickCount();
    while (!routine_calls && GetTickCount() - t0 < 2000) SleepEx(100, TRUE);   /* runs as an APC in an alertable wait */
    CHECK(routine_calls == 1 && routine_bytes == 3 && routine_err == 0);
    closesocket(c); closesocket(s);

    /* UDP: overlapped WSARecvFrom with an event, the sender's address */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(u1, (struct sockaddr *)&a, sizeof a); bind(u2, (struct sockaddr *)&a, sizeof a);
    int al = sizeof a; getsockname(u1, (struct sockaddr *)&a, &al);
    struct sockaddr_in a2; int a2l = sizeof a2; getsockname(u2, (struct sockaddr *)&a2, &a2l);
    struct sockaddr_in from; int fromlen = sizeof from;
    memset(&ov, 0, sizeof ov); ov.hEvent = WSACreateEvent();
    CHECK(WSARecvFrom(u1, &wb, 1, &n, &flags, (struct sockaddr *)&from, &fromlen, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(sendto(u2, "datagram", 8, 0, (struct sockaddr *)&a, sizeof a) == 8);
    CHECK(WSAWaitForMultipleEvents(1, &ov.hEvent, TRUE, 2000, FALSE) == WSA_WAIT_EVENT_0);
    CHECK(WSAGetOverlappedResult(u1, &ov, &n, TRUE, &flags) && n == 8 && !memcmp(buf, "datagram", 8));
    CHECK(fromlen == sizeof from && from.sin_port == a2.sin_port);
    WSACloseEvent(ov.hEvent);
    /* a blocking receive times out with SO_RCVTIMEO */
    DWORD ms = 100;
    CHECK(setsockopt(u1, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms) == 0);
    DWORD got = 0; int gl = sizeof got;
    CHECK(getsockopt(u1, SOL_SOCKET, SO_RCVTIMEO, (char *)&got, &gl) == 0 && got == 100);
    t0 = GetTickCount();
    CHECK(recv(u1, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT);
    CHECK(GetTickCount() - t0 >= 80);
    closesocket(u1); closesocket(u2);
}

static void misc(void)
{
    /* GetAddrInfoExW, synchronous and overlapped */
    ADDRINFOEXW hints = { 0 }, *res = NULL;
    hints.ai_family = AF_INET; hints.ai_flags = AI_NUMERICHOST;
    CHECK(GetAddrInfoExW(L"127.0.0.1", L"80", NS_ALL, NULL, &hints, &res, NULL, NULL, NULL, NULL) == 0 && res && res->ai_family == AF_INET);
    if (res) { CHECK(((struct sockaddr_in *)res->ai_addr)->sin_port == htons(80)); FreeAddrInfoExW(res); }
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE cancel = NULL; res = NULL;
    int r = GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &hints, &res, NULL, &ov, NULL, &cancel);
    CHECK(r == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && GetAddrInfoExOverlappedResult(&ov) == 0 && res);
    if (res) FreeAddrInfoExW(res);
    CloseHandle(ov.hEvent);
    /* the provider catalogue */
    DWORD len = 0;
    CHECK(WSAEnumProtocolsW(NULL, NULL, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOBUFS && len == 5 * sizeof(WSAPROTOCOL_INFOW));
    WSAPROTOCOL_INFOW pi[5];
    CHECK(WSAEnumProtocolsW(NULL, pi, &len) == 5 && pi[0].iAddressFamily == AF_INET && pi[0].iSocketType == SOCK_STREAM);
    SOCKET t = socket(AF_INET6, SOCK_DGRAM, 0);
    WSAPROTOCOL_INFOW info; int il = sizeof info;
    CHECK(getsockopt(t, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&info, &il) == 0 && info.iAddressFamily == AF_INET6 && info.iProtocol == IPPROTO_UDP);
    closesocket(t);
    /* address strings */
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_port = htons(8080); a.sin_addr.s_addr = htonl(0x7F000001);
    WCHAR s[64]; DWORD sl = 64;
    CHECK(WSAAddressToStringW((struct sockaddr *)&a, sizeof a, NULL, s, &sl) == 0 && !wcscmp(s, L"127.0.0.1:8080"));
    struct sockaddr_in6 a6; int a6l = sizeof a6;
    CHECK(WSAStringToAddressW((LPWSTR)L"[::1]:443", AF_INET6, NULL, (struct sockaddr *)&a6, &a6l) == 0 && a6.sin6_family == AF_INET6 && a6.sin6_port == htons(443) && a6.sin6_addr.s6_addr[15] == 1);
    /* not a socket */
    CHECK(closesocket((SOCKET)GetCurrentThread()) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
}

/* connect in progress, then only FD_READ|FD_CLOSE selected (Battle.net's pattern): completion is
 * still noticed, and the reply signals FD_READ */
static void event_select_switch(void)
{
    struct sockaddr_in a; SOCKET l = listener(&a);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    WSAEVENT ce = WSACreateEvent();
    CHECK(WSAEventSelect(c, ce, FD_CONNECT | FD_WRITE | FD_CLOSE) == 0);
    int r = connect(c, (struct sockaddr *)&a, sizeof a);
    CHECK(r == 0 || WSAGetLastError() == WSAEWOULDBLOCK);
    CHECK(WSAEventSelect(c, NULL, 0) == 0);
    CHECK(WSAEventSelect(c, ce, FD_READ | FD_OOB | FD_CLOSE) == 0);
    SOCKET s = accept(l, NULL, NULL);
    CHECK(send(s, "reply", 5, 0) == 5);
    CHECK(WSAWaitForMultipleEvents(1, &ce, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0);
    WSANETWORKEVENTS ne; CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && (ne.lNetworkEvents & FD_READ));
    char buf[8]; CHECK(recv(c, buf, sizeof buf, 0) == 5);
    closesocket(s);
    CHECK(WSAWaitForMultipleEvents(1, &ce, FALSE, 3000, FALSE) == WSA_WAIT_EVENT_0);
    CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && (ne.lNetworkEvents & FD_CLOSE));
    closesocket(c); closesocket(l); WSACloseEvent(ce);
}

/* CloseHandle on the last handle of a socket cancels its pending operations and closes the
 * connection, as closesocket does (bug: the pending WSARecv and the reactor's registration kept the
 * socket alive, so the aborted packet never came and the peer never saw the connection end) */
static void close_handle_cancels(void)
{
    SOCKET c, s; pair(&c, &s);
    HANDLE port = CreateIoCompletionPort((HANDLE)s, NULL, 0x5A, 0);
    CHECK(port != NULL);
    char buf[16]; memset(buf, 0x55, sizeof buf);
    WSABUF wb = { sizeof buf, buf }; DWORD flags = 0, got = 7; WSAOVERLAPPED ov = { 0 };
    CHECK(WSARecv(s, &wb, 1, &got, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(CloseHandle((HANDLE)s));
    DWORD bytes = 99; ULONG_PTR key = 0; OVERLAPPED *o = NULL;
    SetLastError(0);
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &o, 2000) && GetLastError() == ERROR_CONNECTION_ABORTED);
    CHECK(o == (OVERLAPPED *)&ov && key == 0x5A && bytes == 0 && ov.Internal == (ULONG_PTR)0xC0000241u /* STATUS_CONNECTION_ABORTED */);
    /* the peer sees the end of the connection; its data reaches no buffer */
    send(c, "late", 4, 0);
    char r[4]; DWORD to = 2000; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    CHECK(recv(c, r, sizeof r, 0) <= 0);
    CHECK(buf[0] == 0x55);
    closesocket(c); CloseHandle(port);
}

/* CancelIo cancels only the calling thread's operations (bug: every thread's) */
static SOCKET ci_s; static WSAOVERLAPPED ci_ov; static char ci_buf[8]; static HANDLE ci_ready, ci_go;
static DWORD WINAPI ci_thread(void *p)
{
    WSABUF wb = { sizeof ci_buf, ci_buf }; DWORD flags = 0, got;
    if (WSARecv(ci_s, &wb, 1, &got, &flags, &ci_ov, NULL) != SOCKET_ERROR || WSAGetLastError() != WSA_IO_PENDING) return 1;
    SetEvent(ci_ready);
    WaitForSingleObject(ci_go, 5000);
    if (!CancelIo((HANDLE)ci_s)) return 2;
    SetEvent(ci_ready);
    return 0;
}
static void cancelio_thread(void)
{
    SOCKET c; pair(&c, &ci_s);
    ci_ready = CreateEventW(NULL, FALSE, FALSE, NULL); ci_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    memset(&ci_ov, 0, sizeof ci_ov); ci_ov.hEvent = WSACreateEvent();
    HANDLE th = CreateThread(NULL, 0, ci_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(ci_ready, 5000) == WAIT_OBJECT_0);
    CHECK(CancelIo((HANDLE)ci_s));
    CHECK(WaitForSingleObject(ci_ov.hEvent, 100) == WAIT_TIMEOUT && ci_ov.Internal == STATUS_PENDING);
    SetEvent(ci_go);
    CHECK(WaitForSingleObject(ci_ready, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(ci_ov.hEvent, 2000) == WAIT_OBJECT_0 && ci_ov.Internal == (ULONG_PTR)STATUS_CANCELLED);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    WSACloseEvent(ci_ov.hEvent); closesocket(c); closesocket(ci_s); CloseHandle(ci_ready); CloseHandle(ci_go);
}

/* Starting any overlapped socket operation resets ov->hEvent first (bug: a reused signaled manual-reset
 * event stayed signaled across pending WSARecv/WSASend/AcceptEx/ConnectEx, making ObjectWatcher fire
 * immediately and WSAGetOverlappedResult fail with WSA_IO_INCOMPLETE). */
static void overlapped_event_reset(void)
{
    SOCKET c, s; pair(&c, &s);
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);   /* manual-reset, ALREADY signaled */
    CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);

    char buf[32]; WSABUF wb = { sizeof buf, buf }; DWORD n = 0, flags = 0;
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = ev;
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);   /* reset on pending submit */
    CHECK(!WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && WSAGetLastError() == WSA_IO_INCOMPLETE);
    CHECK(send(c, "hello", 5, 0) == 5);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && n == 5 && !memcmp(buf, "hello", 5));

    /* Reuse the same OVERLAPPED with ev STILL signaled (Chromium TCPSocketWin pattern) */
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    flags = 0;
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
    CHECK(send(c, "world", 5, 0) == 5);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && n == 5 && !memcmp(buf, "world", 5));

    /* Synchronous WSASend with pre-signaled event completes and leaves event signaled */
    WSABUF sb = { 4, "sync" };
    CHECK(SetEvent(ev));
    CHECK(WSASend(c, &sb, 1, &n, 0, &ov, NULL) == 0 && n == 4);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    /* Synchronous WSARecv with unsignaled event completes and signals event */
    Sleep(30);
    CHECK(ResetEvent(ev));
    flags = 0;
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == 0 && n == 4 && !memcmp(buf, "sync", 4));
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);

    /* Completion routine: ov->hEvent is caller context and MUST NOT be reset */
    routine_calls = 0;
    CHECK(SetEvent(ev));
    memset(&ov, 0, sizeof ov); ov.hEvent = ev; flags = 0;
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, on_recv) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);   /* untouched when completion routine is given */
    CHECK(send(c, "apc", 3, 0) == 3);
    DWORD t0 = GetTickCount();
    while (!routine_calls && GetTickCount() - t0 < 2000) SleepEx(100, TRUE);
    CHECK(routine_calls == 1 && routine_bytes == 3 && routine_err == 0);

    /* Low-bit (hEvent | 1): still resets/sets event without posting to an associated IOCP */
    HANDLE port = CreateIoCompletionPort((HANDLE)s, NULL, 77, 0);
    CHECK(port != NULL);
    CHECK(SetEvent(ev));
    memset(&ov, 0, sizeof ov); ov.hEvent = (HANDLE)((ULONG_PTR)ev | 1); flags = 0;
    CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
    CHECK(send(c, "low1", 4, 0) == 4);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && n == 4 && !memcmp(buf, "low1", 4));
    DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
    CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &got, 50) && GetLastError() == WAIT_TIMEOUT);

    CloseHandle(port); CloseHandle(ev); closesocket(c); closesocket(s);

    /* AcceptEx and ConnectEx with pre-signaled manual-reset events */
    struct sockaddr_in a; SOCKET l = listener(&a);
    GUID ga = WSAID_ACCEPTEX, gc = WSAID_CONNECTEX;
    LPFN_ACCEPTEX pAcceptEx = NULL; LPFN_CONNECTEX pConnectEx = NULL;
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &ga, sizeof ga, &pAcceptEx, sizeof pAcceptEx, &n, NULL, NULL) == 0 && pAcceptEx);
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &gc, sizeof gc, &pConnectEx, sizeof pConnectEx, &n, NULL, NULL) == 0 && pConnectEx);
    if (pAcceptEx && pConnectEx) {
        HANDLE aev = CreateEventW(NULL, TRUE, TRUE, NULL), cev = CreateEventW(NULL, TRUE, TRUE, NULL);
        SOCKET as = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        char abuf[2 * (sizeof(struct sockaddr_in) + 16) + 16];
        WSAOVERLAPPED aov = { 0 }; aov.hEvent = aev;
        CHECK(!pAcceptEx(l, as, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &aov) && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(aev, 0) == WAIT_TIMEOUT);   /* pre-signaled AcceptEx event was reset */
        SOCKET cl = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in any = { 0 }; any.sin_family = AF_INET; any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(cl, (struct sockaddr *)&any, sizeof any) == 0);
        WSAOVERLAPPED cov = { 0 }; cov.hEvent = cev;
        BOOL ok = pConnectEx(cl, (struct sockaddr *)&a, sizeof a, "ok", 2, &n, &cov);
        CHECK(ok || WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(aev, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(cev, 2000) == WAIT_OBJECT_0);
        DWORD cn = 0; flags = 0;
        CHECK(WSAGetOverlappedResult(cl, &cov, &cn, FALSE, &flags) && cn == 2);
        CHECK(WSAGetOverlappedResult(l, &aov, &cn, FALSE, &flags));
        CloseHandle(aev); CloseHandle(cev); closesocket(as); closesocket(cl);
    }
    closesocket(l);

    /* Bad / read-only OVERLAPPED pointers fail with WSAEFAULT without crashing or mutating socket state */
    {
        SOCKET c2, s2; pair(&c2, &s2);
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL);
        WSAOVERLAPPED *bads[2] = { (WSAOVERLAPPED *)(ULONG_PTR)1, (WSAOVERLAPPED *)ro };
        for (int i = 0; i < 2; i++) {
            WSAOVERLAPPED *bov = bads[i];
            if (!bov) continue;
            flags = 0;
            CHECK(WSARecv(s2, &wb, 1, &n, &flags, bov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
            WSABUF sb2 = { 1, "x" };
            CHECK(WSASend(c2, &sb2, 1, &n, 0, bov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
        }
        /* ConnectEx / AcceptEx with invalid OVERLAPPED: WSAEFAULT and socket stays usable */
        struct sockaddr_in a2; SOCKET l2 = listener(&a2);
        if (pAcceptEx && pConnectEx) {
            SOCKET as2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            char abuf2[2 * (sizeof(struct sockaddr_in) + 16) + 16];
            CHECK(!pAcceptEx(l2, as2, abuf2, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, (WSAOVERLAPPED *)(ULONG_PTR)1)
                  && WSAGetLastError() == WSAEFAULT);
            SOCKET cl2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in any2 = { 0 }; any2.sin_family = AF_INET; any2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(bind(cl2, (struct sockaddr *)&any2, sizeof any2) == 0);
            CHECK(!pConnectEx(cl2, (struct sockaddr *)&a2, sizeof a2, NULL, 0, &n, (WSAOVERLAPPED *)ro) && WSAGetLastError() == WSAEFAULT);
            /* Socket was NOT transitioned to ST_CONNECTING on WSAEFAULT: a valid ConnectEx still works */
            HANDLE cev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
            WSAOVERLAPPED cov2 = { 0 }; cov2.hEvent = cev2;
            BOOL ok2 = pConnectEx(cl2, (struct sockaddr *)&a2, sizeof a2, NULL, 0, &n, &cov2);
            CHECK(ok2 || WSAGetLastError() == WSA_IO_PENDING);
            CHECK(WaitForSingleObject(cev2, 2000) == WAIT_OBJECT_0);
            CloseHandle(cev2); closesocket(cl2); closesocket(as2);

            /* Audit High #12: AcceptEx buf/overflow validation, closed accept socket, and CancelIo(listen_sock) on rlen > 0 */
            {
                struct sockaddr_in a3; SOCKET l3 = listener(&a3);
                WSAOVERLAPPED aov2 = { 0 }; aov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                SOCKET as3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                /* 1. rlen + llen + rmlen DWORD overflow -> WSAEFAULT */
                CHECK(!pAcceptEx(l3, as3, abuf2, 0xFFFFFFF0u, 32, 32, &n, &aov2) && WSAGetLastError() == WSAEFAULT);
                /* 2. Invalid/read-only buf -> WSAEFAULT */
                CHECK(!pAcceptEx(l3, as3, (void *)(ULONG_PTR)1, 0, 32, 32, &n, &aov2) && WSAGetLastError() == WSAEFAULT);
                if (ro) CHECK(!pAcceptEx(l3, as3, ro, 0, 32, 32, &n, &aov2) && WSAGetLastError() == WSAEFAULT);
                /* 3. Accept socket closed before peer connects -> immediately completes with WSA_OPERATION_ABORTED (Win11 26100) */
                CHECK(!pAcceptEx(l3, as3, abuf2, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &aov2)
                      && WSAGetLastError() == WSA_IO_PENDING);
                closesocket(as3);
                CHECK(WaitForSingleObject(aov2.hEvent, 3000) == WAIT_OBJECT_0);
                DWORD got3 = 0, fl3 = 0;
                CHECK(!WSAGetOverlappedResult(l3, &aov2, &got3, FALSE, &fl3) && WSAGetLastError() == WSA_OPERATION_ABORTED);
                /* 4. rlen > 0 waiting for first data on accepted socket: CancelIo(listen_sock) cancels it! */
                SOCKET as4 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                char rbuf4[64 + 2 * (sizeof(struct sockaddr_in) + 16)];
                ResetEvent(aov2.hEvent);
                CHECK(!pAcceptEx(l3, as4, rbuf4, 64, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &aov2)
                      && WSAGetLastError() == WSA_IO_PENDING);
                SOCKET cl4 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                CHECK(connect(cl4, (struct sockaddr *)&a3, sizeof a3) == 0);
                Sleep(80);   /* let accept4 complete and move op onto as4->rq waiting for recv */
                CHECK(CancelIo((HANDLE)l3));
                CHECK(WaitForSingleObject(aov2.hEvent, 3000) == WAIT_OBJECT_0);
                CHECK(!WSAGetOverlappedResult(l3, &aov2, &got3, FALSE, &fl3) && WSAGetLastError() == WSA_OPERATION_ABORTED);
                closesocket(cl4); closesocket(as4);
                /* 5. Review Medium #1: AcceptEx with llen=4096 where buf+rlen+llen lies in PAGE_READONLY must fail WSAEFAULT */
                char *pg2 = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (pg2) {
                    DWORD oldp;
                    CHECK(VirtualProtect(pg2 + 4096, 4096, PAGE_READONLY, &oldp));
                    SOCKET as5 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    ResetEvent(aov2.hEvent);
                    CHECK(!pAcceptEx(l3, as5, pg2, 0, 4096, sizeof(struct sockaddr_in) + 16, &n, &aov2)
                          && WSAGetLastError() == WSAEFAULT);
                    CHECK(!pAcceptEx(l3, as5, pg2, 4096, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &aov2)
                          && WSAGetLastError() == WSAEFAULT);
                    closesocket(as5);
                    VirtualFree(pg2, 0, MEM_RELEASE);
                }
                closesocket(l3);
                CloseHandle(aov2.hEvent);
            }
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        closesocket(l2); closesocket(c2); closesocket(s2);
    }
}

/* Topic 340: 0-byte overlapped TCP WSARecv (Chromium/Node.js/libuv readiness wait) must pend
 * with WSA_IO_PENDING on an idle connected socket and complete without consuming data on arrival or EOF. */
static void zero_byte_overlapped_tcp_recv(void)
{
    SOCKET c, s;
    pair(&c, &s);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    if (ev) {
        /* 1. Idle socket: 0-byte WSARecv with {0, NULL} returns WSA_IO_PENDING and stays unsignaled */
        WSAOVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        WSABUF wb = { 0, NULL };
        DWORD n = 99, flags = 0;
        CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT);

        /* 2. Peer writes data: pending 0-byte WSARecv completes with 0 bytes, data stays unread */
        CHECK(send(c, "hello", 5, 0) == 5);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
        CHECK(WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && n == 0);

        /* 3. Data already buffered: 0-byte WSARecv completes immediately with 0 bytes, still unread */
        ResetEvent(ev);
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        n = 99; flags = 0;
        CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == 0 && n == 0);
        char buf[16] = { 0 };
        CHECK(recv(s, buf, sizeof buf, 0) == 5 && !memcmp(buf, "hello", 5));

        /* 4. Idle socket + peer EOF: pending 0-byte WSARecv completes cleanly when peer closes */
        ResetEvent(ev);
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        n = 99; flags = 0;
        CHECK(WSARecv(s, &wb, 1, &n, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT);
        CHECK(shutdown(c, SD_SEND) == 0);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
        CHECK(WSAGetOverlappedResult(s, &ov, &n, FALSE, &flags) && n == 0);
        CloseHandle(ev);
    }
    closesocket(s); closesocket(c);
}

/* H6 regression: overlapped UDP/TCP immediate-completion zero-alloc fast path, >16 WSABUF fallback,
 * IOCP FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, completion-routine immediate APC, and WSAEFAULT/WSAENOTSOCK. */
static volatile LONG fp_apc_calls;
static volatile DWORD fp_apc_bytes;
static void CALLBACK fp_apc_cb(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)ov; (void)flags;
    if (err == 0) { InterlockedIncrement(&fp_apc_calls); fp_apc_bytes = bytes; }
}
static void overlapped_fastpath_stress(void)
{
    /* 1. UDP burst: 200 immediate-completion WSASendTo + WSARecvFrom packets + IOCP skip mode */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u1 != INVALID_SOCKET && u2 != INVALID_SOCKET);
    struct sockaddr_in a1 = { AF_INET }; a1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u1, (struct sockaddr *)&a1, sizeof a1) == 0);
    int al1 = sizeof a1; getsockname(u1, (struct sockaddr *)&a1, &al1);
    struct sockaddr_in a2 = { AF_INET }; a2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u2, (struct sockaddr *)&a2, sizeof a2) == 0);
    int al2 = sizeof a2; getsockname(u2, (struct sockaddr *)&a2, &al2);

    HANDLE cp = CreateIoCompletionPort((HANDLE)u1, NULL, 0xABCD, 0);
    CHECK(cp != NULL);
    CHECK(SetFileCompletionNotificationModes((HANDLE)u1, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS));
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);

    for (int i = 0; i < 200; i++) {
        char tx[16], rx[16] = { 0 };
        memcpy(tx, "pkt", 3); tx[3] = (char)(i & 0x7F);
        WSABUF sb = { 4, tx }, rb = { sizeof rx, rx };
        WSAOVERLAPPED sov = { 0 }, rov = { 0 };
        sov.hEvent = ev; rov.hEvent = ev;
        DWORD sent = 0, recvd = 0, flags = 0;
        CHECK(WSASendTo(u2, &sb, 1, &sent, 0, (struct sockaddr *)&a1, sizeof a1, &sov, NULL) == 0 && sent == 4);
        /* Wait briefly until kernel delivers loopback packet so WSARecvFrom hits immediate fast path */
        WSAPOLLFD pfd = { u1, POLLRDNORM, 0 };
        CHECK(WSAPoll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLRDNORM));
        struct sockaddr_in from = { 0 }; int fl = sizeof from;
        int rc = WSARecvFrom(u1, &rb, 1, &recvd, &flags, (struct sockaddr *)&from, &fl, &rov, NULL);
        CHECK(rc == 0 && recvd == 4 && memcmp(rx, tx, 4) == 0 && from.sin_port == a2.sin_port);
    }
    /* Because FILE_SKIP_COMPLETION_PORT_ON_SUCCESS was set, immediate completions must NOT have queued to cp */
    DWORD got = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
    CHECK(!GetQueuedCompletionStatus(cp, &got, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT);

    /* 2. Pending UDP WSARecvFrom -> async completion via IOCP */
    {
        char rx[16] = { 0 }; WSABUF rb = { sizeof rx, rx };
        WSAOVERLAPPED rov = { 0 }; DWORD recvd = 0, flags = 0;
        CHECK(WSARecvFrom(u1, &rb, 1, &recvd, &flags, NULL, NULL, &rov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(sendto(u2, "async", 5, 0, (struct sockaddr *)&a1, sizeof a1) == 5);
        CHECK(GetQueuedCompletionStatus(cp, &got, &key, &pov, 2000) && key == 0xABCD && pov == &rov && got == 5 && !memcmp(rx, "async", 5));
    }

    /* 3. Immediate completion routine (APC) on overlapped WSASendTo */
    {
        fp_apc_calls = 0; fp_apc_bytes = 0;
        char tx[8] = "apcfast"; WSABUF sb = { 7, tx };
        WSAOVERLAPPED sov = { 0 }; DWORD sent = 0;
        CHECK(WSASendTo(u2, &sb, 1, &sent, 0, (struct sockaddr *)&a1, sizeof a1, &sov, fp_apc_cb) == 0 && sent == 7);
        SleepEx(100, TRUE);
        CHECK(fp_apc_calls == 1 && fp_apc_bytes == 7);
        char drain[16]; recv(u1, drain, sizeof drain, 0);
    }

    /* 4. Error paths on fast path: invalid OVERLAPPED -> WSAEFAULT */
    {
        char tx[4] = "bad"; WSABUF sb = { 3, tx }; DWORD sent = 0, flags = 0;
        CHECK(WSASendTo(u2, &sb, 1, &sent, 0, (struct sockaddr *)&a1, sizeof a1, (WSAOVERLAPPED *)(uintptr_t)0x1000, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEFAULT);
        CHECK(WSARecvFrom(u1, &sb, 1, &sent, &flags, NULL, NULL, (WSAOVERLAPPED *)(uintptr_t)0x1000, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEFAULT);
    }

    /* 5. TCP scatter-gather: stack fast path (4 bufs) and >16 heap fallback (20 bufs) */
    {
        SOCKET c, s;
        pair(&c, &s);
        char chunks[20][4];
        WSABUF wbs[20];
        for (int i = 0; i < 20; i++) {
            memset(chunks[i], 'A' + i, 4);
            wbs[i].buf = chunks[i]; wbs[i].len = 4;
        }
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = ev; DWORD n = 0, fl = 0;
        CHECK(WSASend(c, wbs, 4, &n, 0, &ov, NULL) == 0 && n == 16);
        char rbuf[80] = { 0 }; WSABUF rwb = { 16, rbuf };
        WSAPOLLFD pfd = { s, POLLRDNORM, 0 };
        CHECK(WSAPoll(&pfd, 1, 1000) == 1);
        CHECK(WSARecv(s, &rwb, 1, &n, &fl, &ov, NULL) == 0 && n == 16 && !memcmp(rbuf, "AAAABBBBCCCCDDDD", 16));

        /* >16 buffers (20 bufs = 80 bytes) */
        ResetEvent(ev); memset(&ov, 0, sizeof ov); ov.hEvent = ev; n = 0;
        int rc = WSASend(c, wbs, 20, &n, 0, &ov, NULL);
        CHECK(rc == 0 && n == 80);
        size_t tot = 0;
        while (tot < 80) {
            int k = recv(s, rbuf + tot, (int)(80 - tot), 0);
            CHECK(k > 0);
            if (k <= 0) break;
            tot += (size_t)k;
        }
        CHECK(tot == 80 && !memcmp(rbuf + 76, "TTTT", 4));
        closesocket(c); closesocket(s);
    }

    CloseHandle(ev);
    CloseHandle(cp);
    closesocket(u1); closesocket(u2);
}

/* Blocking WSAGetOverlappedResult(..., TRUE, ...) racing against async socket completion
 * (exercises the ov_wait_buckets Dekker wait/wake protocol with zero lost wakeups). */
typedef struct {
    SOCKET tx;
    HANDLE go;
    HANDLE done;
    int count;
    int is_udp;
    struct sockaddr_in dst;
} wsa_wait_sender_ctx;

static DWORD WINAPI wsa_wait_sender(void *arg)
{
    wsa_wait_sender_ctx *ctx = (wsa_wait_sender_ctx *)arg;
    for (int i = 0; i < ctx->count; i++) {
        WaitForSingleObject(ctx->go, 5000);
        if ((i & 3) == 0) SwitchToThread();
        char msg[4] = { (char)('0' + (i % 10)), 'o', 'k', (char)i };
        if (ctx->is_udp)
            sendto(ctx->tx, msg, 4, 0, (struct sockaddr *)&ctx->dst, sizeof ctx->dst);
        else
            send(ctx->tx, msg, 4, 0);
        SetEvent(ctx->done);
    }
    return 0;
}

static void wsagetoverlapped_wait_stress(void)
{
    /* TCP: 200 tight pending WSARecv -> blocking WSAGetOverlappedResult(..., TRUE, ...) races */
    {
        SOCKET c, s;
        pair(&c, &s);
        wsa_wait_sender_ctx ctx = { 0 };
        ctx.tx = c;
        ctx.go = CreateEventW(NULL, FALSE, FALSE, NULL);
        ctx.done = CreateEventW(NULL, FALSE, FALSE, NULL);
        ctx.count = 200;
        HANDLE th = CreateThread(NULL, 0, wsa_wait_sender, &ctx, 0, NULL);
        CHECK(th != NULL);
        for (int i = 0; i < ctx.count; i++) {
            char buf[8] = { 0 };
            WSABUF wb = { 4, buf };
            WSAOVERLAPPED ov = { 0 };
            DWORD got = 0, flags = 0;
            int r = WSARecv(s, &wb, 1, &got, &flags, &ov, NULL);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
            if ((i & 7) == 0) {
                CHECK(!WSAGetOverlappedResult(s, &ov, &got, FALSE, &flags) && WSAGetLastError() == WSA_IO_INCOMPLETE);
            }
            SetEvent(ctx.go);
            got = 0; flags = 0x1234;
            CHECK(WSAGetOverlappedResult(s, &ov, &got, TRUE, &flags) && got == 4 && flags == 0);
            CHECK(buf[0] == (char)('0' + (i % 10)) && buf[1] == 'o' && buf[2] == 'k' && buf[3] == (char)i);
            WaitForSingleObject(ctx.done, 5000);
        }
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
        CloseHandle(ctx.go);
        CloseHandle(ctx.done);
        closesocket(c);
        closesocket(s);
    }
    /* UDP: 100 tight pending WSARecvFrom -> blocking WSAGetOverlappedResult(..., TRUE, ...) races */
    {
        SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a1 = { 0 };
        a1.sin_family = AF_INET;
        a1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(u1, (struct sockaddr *)&a1, sizeof a1) == 0);
        int al = sizeof a1;
        getsockname(u1, (struct sockaddr *)&a1, &al);
        wsa_wait_sender_ctx ctx = { 0 };
        ctx.tx = u2;
        ctx.go = CreateEventW(NULL, FALSE, FALSE, NULL);
        ctx.done = CreateEventW(NULL, FALSE, FALSE, NULL);
        ctx.count = 100;
        ctx.is_udp = 1;
        ctx.dst = a1;
        HANDLE th = CreateThread(NULL, 0, wsa_wait_sender, &ctx, 0, NULL);
        CHECK(th != NULL);
        for (int i = 0; i < ctx.count; i++) {
            char buf[8] = { 0 };
            WSABUF wb = { sizeof buf, buf };
            WSAOVERLAPPED ov = { 0 };
            DWORD got = 0, flags = 0;
            int r = WSARecvFrom(u1, &wb, 1, &got, &flags, NULL, NULL, &ov, NULL);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
            SetEvent(ctx.go);
            got = 0; flags = 0x5678;
            CHECK(WSAGetOverlappedResult(u1, &ov, &got, TRUE, &flags) && got == 4 && flags == 0);
            CHECK(buf[0] == (char)('0' + (i % 10)) && buf[3] == (char)i);
            WaitForSingleObject(ctx.done, 5000);
        }
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
        CloseHandle(ctx.go);
        CloseHandle(ctx.done);
        closesocket(u1);
        closesocket(u2);
    }
}

int main(void)
{
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    event_select();
    event_select_switch();
    completion_port();
    extensions();
    connectex_refused_at_once();
    routines_and_udp();
    misc();
    close_handle_cancels();
    cancelio_thread();
    overlapped_event_reset();
    zero_byte_overlapped_tcp_recv();
    overlapped_fastpath_stress();
    wsagetoverlapped_wait_stress();
    WSACleanup();
    if (!fails) printf("SOCKASYNC OK\n");
    return fails;
}
