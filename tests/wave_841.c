/* Wave 841 regression test: Combined Wine conformance pass for ws2_32 and iphlpapi (Windows 11 26100 parity). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SO_BSP_STATE
#define SO_BSP_STATE 0x1009
#endif
#ifndef SIO_ENABLE_CIRCULAR_QUEUEING
#define SIO_ENABLE_CIRCULAR_QUEUEING 0x28000002
#endif
#ifndef NET_STRING_IPV4_SERVICE
#define NET_STRING_IPV4_SERVICE 0x00000002
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (gle=%lu wsa=%d)\n", __LINE__, #c, GetLastError(), WSAGetLastError()); fails++; } } while (0)

static void tcp_pair(SOCKET *c_out, SOCKET *s_out, SOCKET *l_out)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = {0};
    int al = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0);
    CHECK(listen(l, 4) == 0);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET);
    *c_out = c; *s_out = s;
    if (l_out) *l_out = l; else closesocket(l);
}

static void *get_ext(SOCKET s, GUID g)
{
    void *fn = NULL;
    DWORD br = 0;
    CHECK(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fn, sizeof fn, &br, NULL, NULL) == 0);
    return fn;
}

static void test_wsa_last_error_unified(void)
{
    /* WSAGetLastError reads the same TEB LastError slot as GetLastError on Windows. */
    SetLastError(0x1234);
    CHECK(WSAGetLastError() == 0x1234);
    WSASetLastError(0x5678);
    CHECK(GetLastError() == 0x5678);
    CHECK(!WSASetEvent((HANDLE)(ULONG_PTR)0xdeadbeef));
    CHECK(WSAGetLastError() == ERROR_INVALID_HANDLE);
}

static void test_sockopts_and_bind(void)
{
    SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(t != INVALID_SOCKET && u != INVALID_SOCKET);

    /* SO_LINGER / SO_DONTLINGER invalid on UDP, l_onoff preserved on TCP */
    struct linger lg = { 0x100, 3 };
    CHECK(setsockopt(u, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    int dl = 1;
    CHECK(setsockopt(u, SOL_SOCKET, SO_DONTLINGER, (const char *)&dl, sizeof dl) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(t, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg) == 0);
    struct linger lg2 = {0}; int sz = sizeof lg2;
    CHECK(getsockopt(t, SOL_SOCKET, SO_LINGER, (char *)&lg2, &sz) == 0 && lg2.l_onoff == 0x100 && lg2.l_linger == 3);
    /* SO_DONTLINGER updates SO_LINGER emu cache (no stale 0x100 after toggling off/on) */
    dl = 1; CHECK(setsockopt(t, SOL_SOCKET, SO_DONTLINGER, (const char *)&dl, sizeof dl) == 0);
    dl = 0; CHECK(setsockopt(t, SOL_SOCKET, SO_DONTLINGER, (const char *)&dl, sizeof dl) == 0);
    sz = sizeof lg2;
    CHECK(getsockopt(t, SOL_SOCKET, SO_LINGER, (char *)&lg2, &sz) == 0 && lg2.l_onoff == 1 && lg2.l_linger == 3);

    /* SO_ERROR set/get, SO_TYPE error by type */
    int ev = 12345; sz = sizeof ev;
    CHECK(setsockopt(t, SOL_SOCKET, SO_ERROR, (const char *)&ev, sizeof ev) == 0);
    int got = 0;
    CHECK(getsockopt(t, SOL_SOCKET, SO_ERROR, (char *)&got, &sz) == 0 && got == 12345);
    CHECK(getsockopt(t, SOL_SOCKET, SO_ERROR, (char *)&got, &sz) == 0 && got == 12345);   /* reading does not clear it (Win11 26100, wave_841:88) */
    int st = SOCK_STREAM;
    CHECK(setsockopt(u, SOL_SOCKET, SO_TYPE, (const char *)&st, sizeof st) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(setsockopt(t, SOL_SOCKET, SO_TYPE, (const char *)&st, sizeof st) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);

    /* IP_DONTFRAGMENT defaults to 1 on TCP; IP_MTU_DISCOVER stays 0 (NOT_SET) unless set directly (Win11 26100); IP_GET_IFLIST (33) -> WSAEINVAL */
    int v = -1; sz = sizeof v;
    CHECK(getsockopt(t, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, &sz) == 0 && v == 1);
    v = -1; sz = sizeof v;
    CHECK(getsockopt(t, IPPROTO_IP, 71 /* IP_MTU_DISCOVER */, (char *)&v, &sz) == 0 && v == 0);
    v = 0;
    CHECK(setsockopt(t, IPPROTO_IP, IP_DONTFRAGMENT, (const char *)&v, sizeof v) == 0);
    v = -1; sz = sizeof v;
    CHECK(getsockopt(t, IPPROTO_IP, 71 /* IP_MTU_DISCOVER */, (char *)&v, &sz) == 0 && v == 0);
    v = 0; sz = sizeof v;
    CHECK(getsockopt(t, IPPROTO_IP, 33 /* IP_GET_IFLIST */, (char *)&v, &sz) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    int tos = 256;
    CHECK(setsockopt(t, IPPROTO_IP, IP_TOS, (const char *)&tos, sizeof tos) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);

    /* IPV6_V6ONLY emulated on AF_INET (default 1, writable before bind, WSAEINVAL after bind) */
    v = -1; sz = sizeof v;
    CHECK(getsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v, &sz) == 0 && v == 1 && sz == 4);
    v = 0;
    CHECK(setsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v, sizeof v) == 0);
    v = -1; sz = sizeof v;
    CHECK(getsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v, &sz) == 0 && v == 0);

    /* SO_PROTOCOL_INFOA does not shrink *len when larger than needed */
    char pbuf[sizeof(WSAPROTOCOL_INFOA) * 2];
    sz = (int)sizeof pbuf;
    CHECK(getsockopt(t, SOL_SOCKET, SO_PROTOCOL_INFOA, pbuf, &sz) == 0 && sz == (int)sizeof pbuf);

    /* Short bind length -> WSAEFAULT; IPv6 non-link-local scope_id -> WSAEADDRNOTAVAIL */
    struct sockaddr_in a4 = {0}; a4.sin_family = AF_INET; a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(t, (struct sockaddr *)&a4, 8) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(bind(t, (struct sockaddr *)&a4, sizeof a4) == 0);
    v = 1;
    CHECK(setsockopt(t, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v, sizeof v) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);

    SOCKET t6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (t6 != INVALID_SOCKET) {
        struct sockaddr_in6 a6 = {0}; a6.sin6_family = AF_INET6;
        a6.sin6_addr.s6_addr[15] = 1; /* ::1 */
        a6.sin6_scope_id = 1;
        CHECK(bind(t6, (struct sockaddr *)&a6, sizeof a6) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL);
        closesocket(t6);
    }

    /* SO_EXCLUSIVEADDRUSE wildcard conflict and SO_REUSEADDR against non-reuse -> WSAEACCES */
    SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    CHECK(setsockopt(s1, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one) == 0);
    struct sockaddr_in wild = {0}; wild.sin_family = AF_INET;
    CHECK(bind(s1, (struct sockaddr *)&wild, sizeof wild) == 0);
    int al = sizeof wild; CHECK(getsockname(s1, (struct sockaddr *)&wild, &al) == 0);
    struct sockaddr_in lo = wild; lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s2, (struct sockaddr *)&lo, sizeof lo) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES);
    closesocket(s1); closesocket(s2);

    s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in lo2 = {0}; lo2.sin_family = AF_INET; lo2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s1, (struct sockaddr *)&lo2, sizeof lo2) == 0);
    al = sizeof lo2; CHECK(getsockname(s1, (struct sockaddr *)&lo2, &al) == 0);
    CHECK(setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one) == 0);
    CHECK(bind(s2, (struct sockaddr *)&lo2, sizeof lo2) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES);
    closesocket(s1); closesocket(s2);

    /* Unbound UDP send -> WSAENOTCONN, recv -> WSAEINVAL, connected UDP SO_CONNECT_TIME -> ~0u */
    char tmp[8];
    CHECK(send(u, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN);
    CHECK(recv(u, tmp, sizeof tmp, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in ua = {0}; ua.sin_family = AF_INET; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u2, (struct sockaddr *)&ua, sizeof ua) == 0);
    al = sizeof ua; CHECK(getsockname(u2, (struct sockaddr *)&ua, &al) == 0);
    CHECK(connect(u, (struct sockaddr *)&ua, sizeof ua) == 0);
    DWORD ct = 0; sz = sizeof ct;
    CHECK(getsockopt(u, SOL_SOCKET, SO_CONNECT_TIME, (char *)&ct, &sz) == 0 && ct == ~0u);
    closesocket(u2);

    /* WSADuplicateSocket pid validated before NULL info */
    CHECK(WSADuplicateSocketA(t, 0, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(WSADuplicateSocketA(t, GetCurrentProcessId(), NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);

    closesocket(t);
    closesocket(u);
}

static void test_shutdown_peername_rst_and_accept(void)
{
    /* accept inherits SO_SNDBUF / SO_RCVTIMEO and accepts non-NULL addr with NULL len */
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int sb = 32768; DWORD rto = 1234;
    CHECK(setsockopt(l, SOL_SOCKET, SO_SNDBUF, (const char *)&sb, sizeof sb) == 0);
    CHECK(setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto) == 0);
    struct sockaddr_in a = {0}; int al = sizeof a;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0);
    CHECK(listen(l, 4) == 0);
    /* shutdown on listening socket fails WSAENOTCONN */
    CHECK(shutdown(l, SD_BOTH) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN);

    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
    struct sockaddr_in dummy;
    SOCKET s = accept(l, (struct sockaddr *)&dummy, NULL);
    CHECK(s != INVALID_SOCKET);
    int got_sb = 0, sz = sizeof got_sb; DWORD got_rto = 0;
    CHECK(getsockopt(s, SOL_SOCKET, SO_SNDBUF, (char *)&got_sb, &sz) == 0 && got_sb == 32768);
    sz = sizeof got_rto;
    CHECK(getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&got_rto, &sz) == 0 && got_rto == 1234);

    /* SO_BSP_STATE leaves *len untouched on success and too-small failure */
    char bsp[256]; sz = (int)sizeof bsp;
    CHECK(getsockopt(c, SOL_SOCKET, SO_BSP_STATE, bsp, &sz) == 0 && sz == (int)sizeof bsp);
    sz = 16;
    CHECK(getsockopt(c, SOL_SOCKET, SO_BSP_STATE, bsp, &sz) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && sz == 16);

    /* shutdown(SD_RECEIVE) rejects new recv with WSAESHUTDOWN while keeping getpeername valid */
    struct sockaddr_in p1 = {0}, p2 = {0}; int pl1 = sizeof p1, pl2 = sizeof p2;
    CHECK(getpeername(c, (struct sockaddr *)&p1, &pl1) == 0);
    CHECK(shutdown(c, SD_RECEIVE) == 0);
    char buf[8];
    CHECK(recv(c, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN);
    CHECK(shutdown(c, SD_BOTH) == 0);
    CHECK(send(c, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN);
    CHECK(getpeername(c, (struct sockaddr *)&p2, &pl2) == 0 && memcmp(&p1, &p2, sizeof p1) == 0);
    closesocket(c); closesocket(s); closesocket(l);

    /* TCP RST persists across subsequent WSARecv and WSAPoll */
    tcp_pair(&c, &s, NULL);
    WSAOVERLAPPED ov = {0}; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    WSABUF wb = { sizeof buf, buf }; DWORD fl = 0, br = 0;
    CHECK(WSARecv(c, &wb, 1, NULL, &fl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    struct linger rst = { 1, 0 };
    CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&rst, sizeof rst) == 0);
    closesocket(s);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult((HANDLE)c, &ov, &br, FALSE) && GetLastError() == ERROR_NETNAME_DELETED);
    CHECK(WSARecv(c, &wb, 1, &br, &fl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET);
    WSAPOLLFD pf = { c, POLLRDNORM | POLLWRNORM, 0 };
    CHECK(WSAPoll(&pf, 1, 0) == 1 && (pf.revents & (POLLERR | POLLHUP)) == (POLLERR | POLLHUP));
    CloseHandle(ov.hEvent);
    closesocket(c);

    /* WSAPoll before any recv on a freshly RST-closed socket preserves WSAECONNRESET for recv */
    tcp_pair(&c, &s, NULL);
    CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&rst, sizeof rst) == 0);
    closesocket(s);
    pf.fd = c; pf.events = POLLRDNORM; pf.revents = 0;
    CHECK(WSAPoll(&pf, 1, 1000) == 1 && (pf.revents & (POLLERR | POLLHUP)) == (POLLERR | POLLHUP));
    CHECK(recv(c, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET);
    closesocket(c);
}

static void test_overlapped_ioctl_acceptex_select(void)
{
    SOCKET c, s, l;
    tcp_pair(&c, &s, &l);

    /* WSARecv with 0 buffers -> WSAEINVAL; NULL bytes without ov -> WSAEFAULT */
    char buf[16]; WSABUF wb = { sizeof buf, buf }; DWORD fl = 0;
    WSAOVERLAPPED ov = {0}; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(WSARecv(c, &wb, 0, NULL, &fl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(WSASend(c, &wb, 1, NULL, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSARecv(c, &wb, 1, NULL, &fl, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);

    /* WSAIoctl: SIO_ENABLE_CIRCULAR_QUEUEING succeeds; SIO_KEEPALIVE_VALS zeroes *ret on sync fail */
    DWORD br = 0xdeadbeef;
    CHECK(WSAIoctl(c, SIO_ENABLE_CIRCULAR_QUEUEING, NULL, 0, NULL, 0, &br, NULL, NULL) == 0 && br == 0);
    br = 0xdeadbeef;
    CHECK(WSAIoctl(c, SIO_KEEPALIVE_VALS, &buf, 4, NULL, 0, &br, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && br == 0);
    br = 0xdeadbeef;
    CHECK(WSAIoctl(c, SIO_KEEPALIVE_VALS, &buf, 4, NULL, 0, &br, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && br == 0xdeadbeef);

    /* TransmitFile on unconnected socket checks connection before TF_REUSE_SOCKET flag */
    LPFN_TRANSMITFILE pTransmitFile = (LPFN_TRANSMITFILE)get_ext(c, (GUID)WSAID_TRANSMITFILE);
    SOCKET fresh = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!pTransmitFile(fresh, NULL, 0, 0, NULL, NULL, TF_REUSE_SOCKET) && WSAGetLastError() == WSAENOTCONN);

    /* select on fresh unconnected TCP waits for timeout and reports 0 (not immediate POLLOUT|POLLHUP); SO_OOBINLINE suppresses exceptfds */
    fd_set rf, wf, ef; struct timeval tv = { 0, 50000 };
    FD_ZERO(&rf); FD_ZERO(&wf); FD_ZERO(&ef);
    FD_SET(fresh, &rf); FD_SET(fresh, &wf); FD_SET(fresh, &ef);
    DWORD t0 = GetTickCount();
    CHECK(select(0, &rf, &wf, &ef, &tv) == 0 && GetTickCount() - t0 >= 30);

    /* ConnectEx with initial sendbuf succeeds without corrupting msg_control */
    LPFN_CONNECTEX pConnectEx = (LPFN_CONNECTEX)get_ext(c, (GUID)WSAID_CONNECTEX);
    struct sockaddr_in la = {0}, ba = {0}; int lal = sizeof la;
    CHECK(getsockname(l, (struct sockaddr *)&la, &lal) == 0);
    SOCKET cx = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ba.sin_family = AF_INET; ba.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(cx, (struct sockaddr *)&ba, sizeof ba) == 0);
    DWORD cxs = 0; ResetEvent(ov.hEvent);
    CHECK(!pConnectEx(cx, (struct sockaddr *)&la, sizeof la, "hey", 3, &cxs, &ov) && WSAGetLastError() == WSA_IO_PENDING);
    SOCKET acc = accept(l, NULL, NULL);
    CHECK(acc != INVALID_SOCKET);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult((HANDLE)cx, &ov, &cxs, FALSE) && cxs == 3);
    char got3[4] = {0};
    CHECK(recv(acc, got3, 3, 0) == 3 && memcmp(got3, "hey", 3) == 0);
    closesocket(acc); closesocket(cx);

    int one = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_OOBINLINE, (const char *)&one, sizeof one) == 0);
    CHECK(send(c, "Z", 1, MSG_OOB) == 1);
    FD_ZERO(&rf); FD_ZERO(&ef); FD_SET(s, &rf); FD_SET(s, &ef);
    tv.tv_usec = 200000;
    CHECK(select(0, &rf, NULL, &ef, &tv) == 1 && FD_ISSET(s, &rf) && !FD_ISSET(s, &ef));

    /* AcceptEx rejects NULL ov with ERROR_INVALID_PARAMETER, duplicate pending accept socket with WSAEINVAL */
    LPFN_ACCEPTEX pAcceptEx = (LPFN_ACCEPTEX)get_ext(l, (GUID)WSAID_ACCEPTEX);
    char abuf[128]; DWORD abr = 0;
    CHECK(!pAcceptEx(l, fresh, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &abr, NULL) && WSAGetLastError() == ERROR_INVALID_PARAMETER);
    ResetEvent(ov.hEvent);
    CHECK(!pAcceptEx(l, fresh, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &abr, &ov) && WSAGetLastError() == WSA_IO_PENDING);
    WSAOVERLAPPED ov2 = {0}; ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!pAcceptEx(l, fresh, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &abr, &ov2) && WSAGetLastError() == WSAEINVAL);
    CHECK(CancelIo((HANDLE)l));
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult((HANDLE)l, &ov, &abr, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CloseHandle(ov2.hEvent);
    closesocket(fresh);

    /* WSAGetOverlappedResult leaves *flags untouched on failure (STATUS_BUFFER_OVERFLOW) */
    ov.Internal = (ULONG_PTR)0x80000005u; ov.InternalHigh = 5;
    DWORD rfl = 0xdeadbeef, rbr = 0;
    CHECK(!WSAGetOverlappedResult(c, &ov, &rbr, FALSE, &rfl) && WSAGetLastError() == WSAEMSGSIZE && rbr == 5 && rfl == 0xdeadbeef);

    CloseHandle(ov.hEvent);
    closesocket(c); closesocket(s); closesocket(l);
}

static DWORD unicast_cb_tid;
static int unicast_cb_count;
static VOID WINAPI unicast_cb(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW row, MIB_NOTIFICATION_TYPE type)
{
    (void)ctx; (void)row;
    if (type == MibInitialNotification) { unicast_cb_tid = GetCurrentThreadId(); unicast_cb_count++; }
}

static void test_iphlpapi(void)
{
    /* GetIfTable2Ex / GetIfEntry2Ex invalid level -> ERROR_INVALID_PARAMETER */
    HMODULE hip = GetModuleHandleA("iphlpapi.dll");
    PMIB_IF_TABLE2 tbl = NULL;
    CHECK(GetIfTable2Ex((MIB_IF_TABLE_LEVEL)3, &tbl) == ERROR_INVALID_PARAMETER);
    MIB_IF_ROW2 row = {0}; row.InterfaceIndex = 1;
    DWORD (WINAPI *pGetIfEntry2Ex)(DWORD, PMIB_IF_ROW2) = (DWORD (WINAPI *)(DWORD, PMIB_IF_ROW2))GetProcAddress(hip, "GetIfEntry2Ex");
    CHECK(pGetIfEntry2Ex && pGetIfEntry2Ex(3, &row) == ERROR_INVALID_PARAMETER);

    /* ConvertInterface* NDIS name format + error codes + zeroing */
    NET_LUID luid = {0};
    CHECK(ConvertInterfaceIndexToLuid(1, &luid) == NO_ERROR);
    char nameA[64] = {0};
    CHECK(ConvertInterfaceLuidToNameA(&luid, nameA, sizeof nameA) == NO_ERROR && strchr(nameA, '_') != NULL);
    /* Win11 26100: a short buffer gets the truncated name (sweep 67/68, 366e262a): not nameA, which is used below */
    char shortA[2]; WCHAR shortW[2];
    CHECK(ConvertInterfaceLuidToNameA(&luid, shortA, sizeof shortA) == ERROR_NOT_ENOUGH_MEMORY && shortA[0] == nameA[0] && !shortA[1]);
    CHECK(ConvertInterfaceLuidToNameA(&luid, NULL, 0) == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(ConvertInterfaceLuidToNameW(&luid, shortW, 2) == ERROR_NOT_ENOUGH_MEMORY && shortW[0] == (WCHAR)nameA[0] && !shortW[1]);
    CHECK(ConvertInterfaceLuidToNameW(&luid, NULL, 0) == ERROR_INVALID_PARAMETER);
    NET_LUID out = {0}; out.Value = 0xdeadbeefULL;
    CHECK(ConvertInterfaceNameToLuidW(NULL, &out) == ERROR_INVALID_NAME && out.Value == 0);
    out.Value = 0xdeadbeefULL;
    CHECK(ConvertInterfaceNameToLuidA(NULL, &out) == ERROR_INVALID_NAME && out.Value == 0xdeadbeefULL);
    CHECK(if_nametoindex(nameA) == 1);
    char idxn[64] = {0};
    CHECK(if_indextoname(1, idxn) == idxn && strcmp(idxn, nameA) == 0);

    /* ConvertInterfaceLuidToGuid zeroes GUID on missing LUID */
    NET_LUID bad_luid = {0}; bad_luid.Value = 0x00060000deadULL;
    GUID g; memset(&g, 0xaa, sizeof g);
    CHECK(ConvertInterfaceLuidToGuid(&bad_luid, &g) == ERROR_FILE_NOT_FOUND);
    GUID z = {0}; CHECK(memcmp(&g, &z, sizeof g) == 0);

    /* GetIpForwardTable matches GetIpForwardTable2 count */
    PMIB_IPFORWARD_TABLE2 rt2 = NULL;
    CHECK(GetIpForwardTable2(AF_INET, &rt2) == NO_ERROR);
    ULONG sz4 = 0;
    DWORD rc = GetIpForwardTable(NULL, &sz4, FALSE);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER || rc == NO_ERROR);
    if (sz4) {
        PMIB_IPFORWARDTABLE rt4 = (PMIB_IPFORWARDTABLE)malloc(sz4);
        CHECK(GetIpForwardTable(rt4, &sz4, FALSE) == NO_ERROR && rt4->dwNumEntries == rt2->NumEntries);
        free(rt4);
    }
    FreeMibTable(rt2);

    /* GetOwnerModuleFromTcpEntry: pid 0 -> ERROR_NOT_FOUND, no such process -> ERROR_INVALID_PARAMETER, success preserves *size */
    MIB_TCPROW_OWNER_MODULE tr = {0}; DWORD msz = 512; BYTE mbuf[512];
    tr.dwOwningPid = 0;
    CHECK(GetOwnerModuleFromTcpEntry(&tr, TCPIP_OWNER_MODULE_INFO_BASIC, mbuf, &msz) == ERROR_NOT_FOUND);
    tr.dwOwningPid = 0xffff;   /* recorded on Win11 26100: Wine iphlpapi.c:2342-2344 */
    CHECK(GetOwnerModuleFromTcpEntry(&tr, TCPIP_OWNER_MODULE_INFO_BASIC, mbuf, &msz) == ERROR_INVALID_PARAMETER);
    tr.dwOwningPid = 99999999;   /* Windows Server 2025 10.0.26100.34034, sweep118_win26100_{x64,x86}.tsv 209-211 (owner.*.pid_99999999.*): 87 */
    CHECK(GetOwnerModuleFromTcpEntry(&tr, TCPIP_OWNER_MODULE_INFO_BASIC, mbuf, &msz) == ERROR_INVALID_PARAMETER);
    tr.dwOwningPid = GetCurrentProcessId(); msz = sizeof mbuf;
    CHECK(GetOwnerModuleFromTcpEntry(&tr, TCPIP_OWNER_MODULE_INFO_BASIC, mbuf, &msz) == NO_ERROR && msz == sizeof mbuf);

    /* ParseNetworkString: port 0 rejected for IPV4_SERVICE, Format zeroed on error */
    DWORD (WINAPI *pParseNetworkString)(const WCHAR *, DWORD, void *, USHORT *, BYTE *) =
        (DWORD (WINAPI *)(const WCHAR *, DWORD, void *, USHORT *, BYTE *))GetProcAddress(hip, "ParseNetworkString");
    DWORD nai[160]; memset(nai, 0x55, sizeof nai); USHORT port = 99;
    CHECK(pParseNetworkString && pParseNetworkString(L"127.0.0.1:0", NET_STRING_IPV4_SERVICE, nai, &port, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(nai[0] == 0);

    /* SetTcpEntry state validation */
    MIB_TCPROW srow = {0}; srow.dwState = MIB_TCP_STATE_ESTAB;
    CHECK(SetTcpEntry(&srow) == ERROR_INVALID_PARAMETER);
    srow.dwState = MIB_TCP_STATE_DELETE_TCB;
    CHECK(SetTcpEntry(&srow) == ERROR_MR_MID_NOT_FOUND);

    /* NotifyAddrChange sets LastError = ERROR_IO_PENDING */
    OVERLAPPED nov = {0}; nov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); HANDLE nh = NULL;
    SetLastError(0);
    CHECK(NotifyAddrChange(&nh, &nov) == ERROR_IO_PENDING && GetLastError() == ERROR_IO_PENDING);
    CancelIPChangeNotify(&nov);
    CloseHandle(nov.hEvent);

    /* NotifyUnicastIpAddressChange initial notification runs synchronously */
    HANDLE uh = NULL;
    CHECK(NotifyUnicastIpAddressChange(AF_UNSPEC, unicast_cb, NULL, TRUE, &uh) == NO_ERROR);
    CHECK(unicast_cb_count == 1 && unicast_cb_tid == GetCurrentThreadId());
    if (uh) CancelMibChangeNotify2(uh);

    /* IcmpParseReplies clears Reserved; IcmpSendEcho rejects size 0 and dst 0 */
    ICMP_ECHO_REPLY ir = {0}; ir.Reserved = 1; ir.Status = 0;
    CHECK(IcmpParseReplies(&ir, sizeof ir) == 1 && ir.Reserved == 0);
    HANDLE ih = IcmpCreateFile(); CHECK(ih != INVALID_HANDLE_VALUE);
    char rbuf[64];
    CHECK(IcmpSendEcho(ih, htonl(INADDR_LOOPBACK), "hi", 2, NULL, rbuf, 0, 100) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(IcmpSendEcho(ih, 0, "hi", 2, NULL, rbuf, sizeof rbuf, 100) == 0 && GetLastError() == ERROR_INVALID_NETNAME);
    IcmpCloseHandle(ih);

    /* GetBestRoute2 zeroes outputs on error */
    SOCKADDR_INET dst = {0}, src = {0}; dst.si_family = AF_INET; dst.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    MIB_IPFORWARD_ROW2 r2; memset(&r2, 0xaa, sizeof r2);
    SOCKADDR_INET bsrc; memset(&bsrc, 0xaa, sizeof bsrc);
    CHECK(GetBestRoute2(&bad_luid, 0, &src, &dst, 0, &r2, &bsrc) == ERROR_NOT_FOUND);
    CHECK(r2.InterfaceIndex == 0 && bsrc.si_family == 0);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    test_wsa_last_error_unified();
    test_sockopts_and_bind();
    test_shutdown_peername_rst_and_accept();
    test_overlapped_ioctl_acceptex_select();
    test_iphlpapi();
    WSACleanup();
    if (fails) { fprintf(stderr, "WAVE_841 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_841 OK\n");
    return 0;
}
