#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef SIO_ADDRESS_LIST_CHANGE
#define SIO_ADDRESS_LIST_CHANGE 0x28000017
#endif
#ifndef NORM_LINGUISTIC_CASING
#define NORM_LINGUISTIC_CASING 0x08000000
#endif
#ifndef SORT_DIGITSASNUMBERS
#define SORT_DIGITSASNUMBERS 0x00000008
#endif
#ifndef LCMAP_LINGUISTIC_CASING
#define LCMAP_LINGUISTIC_CASING 0x01000000
#endif
#ifndef LOCALE_NAME_INVARIANT
#define LOCALE_NAME_INVARIANT L""
#endif

static void make_tcp_pair(SOCKET *s_cli, SOCKET *s_srv)
{
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(lst != INVALID_SOCKET, "listen socket failed %d", WSAGetLastError());
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof sa) == 0, "bind failed %d", WSAGetLastError());
    int sl = (int)sizeof sa;
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &sl) == 0, "getsockname failed %d", WSAGetLastError());
    CHECK(listen(lst, 4) == 0, "listen failed %d", WSAGetLastError());

    u_long fion = 999;
    CHECK(ioctlsocket(lst, FIONREAD, &fion) == 0 && fion == 0,
          "listening FIONREAD=%lu err=%d", fion, WSAGetLastError());

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET, "client socket failed %d", WSAGetLastError());
    CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect failed %d", WSAGetLastError());
    SOCKET srv = accept(lst, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "accept failed %d", WSAGetLastError());
    closesocket(lst);
    *s_cli = cli;
    *s_srv = srv;
}

static void test_ws2_lazy_and_fastpaths(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    /* 1. Bulk normal sync TCP/UDP sockets exercising zero-alloc lazy deque creation & teardown */
    for (int i = 0; i < 64; i++) {
        SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(s1 != INVALID_SOCKET && s2 != INVALID_SOCKET, "bulk socket %d failed", i);
        u_long nb = 1;
        CHECK(ioctlsocket(s1, FIONBIO, &nb) == 0, "FIONBIO on failed");
        nb = 0;
        CHECK(ioctlsocket(s1, FIONBIO, &nb) == 0, "FIONBIO off failed");
        closesocket(s1);
        closesocket(s2);
    }

    /* 2. TCP fast paths: send, recv, recvfrom, WSASend, WSARecv, WSARecvFrom, ioctlsocket, WSAPoll, select */
    SOCKET cli = INVALID_SOCKET, srv = INVALID_SOCKET;
    make_tcp_pair(&cli, &srv);

    /* Non-blocking select & WSAPoll when nothing is readable yet */
    fd_set rset;
    FD_ZERO(&rset);
    FD_SET(srv, &rset);
    struct timeval tv = { 0, 0 };
    CHECK(select(0, &rset, NULL, NULL, &tv) == 0 && rset.fd_count == 0, "idle select(r) failed");

    WSAPOLLFD pfd;
    pfd.fd = srv;
    pfd.events = POLLRDNORM;
    pfd.revents = 0x1234;
    CHECK(WSAPoll(&pfd, 1, 0) == 0 && pfd.revents == 0, "idle WSAPoll failed revents=%#x", pfd.revents);

    /* Writable poll / select */
    FD_ZERO(&rset);
    FD_SET(cli, &rset);
    CHECK(select(0, NULL, &rset, NULL, &tv) == 1 && rset.fd_count == 1 && rset.fd_array[0] == cli,
          "writable select(w) failed");
    pfd.fd = cli;
    pfd.events = POLLWRNORM;
    pfd.revents = 0;
    CHECK(WSAPoll(&pfd, 1, 0) == 1 && (pfd.revents & POLLWRNORM) != 0, "writable WSAPoll failed");

    /* Send + FIONREAD + select + WSAPoll + recv/recvfrom/WSARecv/WSARecvFrom */
    const char msg1[] = "hello-fastpath-tcp-1";
    CHECK(send(cli, msg1, (int)sizeof(msg1) - 1, 0) == (int)sizeof(msg1) - 1, "send failed");

    /* Wait until readable */
    FD_ZERO(&rset);
    FD_SET(srv, &rset);
    struct timeval tv1 = { 1, 0 };
    CHECK(select(0, &rset, NULL, NULL, &tv1) == 1, "select(r, 1s) failed");

    /* Now non-blocking select/WSAPoll/FIONREAD hit the zero-spill fast path */
    FD_ZERO(&rset);
    FD_SET(srv, &rset);
    CHECK(select(0, &rset, NULL, NULL, &tv) == 1 && rset.fd_count == 1, "ready select(r, 0) failed");

    pfd.fd = srv;
    pfd.events = POLLRDNORM;
    pfd.revents = 0;
    CHECK(WSAPoll(&pfd, 1, 0) == 1 && pfd.revents == POLLRDNORM, "ready WSAPoll failed revents=%#x", pfd.revents);

    u_long avail = 0;
    CHECK(ioctlsocket(srv, FIONREAD, &avail) == 0 && avail == (u_long)(sizeof(msg1) - 1),
          "TCP FIONREAD=%lu expected=%zu", avail, sizeof(msg1) - 1);

    char rbuf[64];
    memset(rbuf, 0, sizeof rbuf);
    /* Warm tt_vm_last on rbuf via first recv, then hit fast path on subsequent recvs */
    CHECK(recv(srv, rbuf, 6, 0) == 6 && memcmp(rbuf, "hello-", 6) == 0, "recv part 1 failed");
    CHECK(recv(srv, rbuf + 6, 8, 0) == 8 && memcmp(rbuf + 6, "fastpath", 8) == 0, "recv part 2 failed");
    int fromlen = 0;
    CHECK(recvfrom(srv, rbuf + 14, 6, 0, (struct sockaddr *)0x1, &fromlen) == 6 &&
          memcmp(rbuf + 14, "-tcp-1", 6) == 0, "stream recvfrom failed");

    /* WSASend + WSARecv + WSARecvFrom */
    const char msg2[] = "wsabuf-stream-check";
    WSABUF sb = { (ULONG)(sizeof(msg2) - 1), (char *)msg2 };
    DWORD sent = 0, recvd = 0, flags = 0;
    CHECK(WSASend(cli, &sb, 1, &sent, 0, NULL, NULL) == 0 && sent == sizeof(msg2) - 1, "WSASend failed");
    memset(rbuf, 0, sizeof rbuf);
    WSABUF rb1 = { 7, rbuf };
    flags = 0;
    CHECK(WSARecv(srv, &rb1, 1, &recvd, &flags, NULL, NULL) == 0 && recvd == 7 && flags == 0 &&
          memcmp(rbuf, "wsabuf-", 7) == 0, "WSARecv failed");
    WSABUF rb2 = { (ULONG)(sizeof(msg2) - 8), rbuf + 7 };
    flags = 0;
    CHECK(WSARecvFrom(srv, &rb2, 1, &recvd, &flags, NULL, NULL, NULL, NULL) == 0 &&
          recvd == sizeof(msg2) - 8 && flags == 0 && memcmp(rbuf, msg2, sizeof(msg2) - 1) == 0,
          "WSARecvFrom failed");

    /* Faulting pointers must fail with WSAEFAULT, never crash */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    CHECK(ioctlsocket(srv, FIONBIO, (u_long *)noacc) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "ioctlsocket bad arg err=%d", WSAGetLastError());
    CHECK(WSAPoll((WSAPOLLFD *)noacc, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSAPoll bad ptr err=%d", WSAGetLastError());
    CHECK(select(0, (fd_set *)noacc, NULL, NULL, &tv) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "select bad rs err=%d", WSAGetLastError());
    CHECK(WSASend(cli, &sb, 1, (DWORD *)noacc, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSASend bad sent err=%d", WSAGetLastError());
    CHECK(WSARecv(srv, &rb1, 1, (DWORD *)noacc, &flags, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSARecv bad recvd err=%d", WSAGetLastError());

    /* 3. Lazy OOB queues (oob_q, oob_ghost_offsets) */
    const char oob_b = 'Z';
    CHECK(send(cli, &oob_b, 1, MSG_OOB) == 1, "send MSG_OOB failed %d", WSAGetLastError());
    FD_ZERO(&rset);
    FD_SET(srv, &rset);
    CHECK(select(0, NULL, NULL, &rset, &tv1) == 1, "select(except) for OOB failed");
    u_long atmark = 1;
    CHECK(ioctlsocket(srv, SIOCATMARK, &atmark) == 0 && atmark == 0, "SIOCATMARK expected 0 got %lu", atmark);
    char obuf = 0;
    CHECK(recv(srv, &obuf, 1, MSG_OOB) == 1 && obuf == 'Z', "recv MSG_OOB got '%c' err=%d", obuf, WSAGetLastError());
    CHECK(ioctlsocket(srv, SIOCATMARK, &atmark) == 0 && atmark == 1, "SIOCATMARK after drain expected 1 got %lu", atmark);

    /* 4. Lazy overlapped rq/wq allocation + CancelIo + completion */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent failed");
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    WSABUF ovb = { 16, rbuf };
    flags = 0;
    recvd = 0;
    int wrc = WSARecv(srv, &ovb, 1, &recvd, &flags, &ov, NULL);
    CHECK(wrc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
          "overlapped WSARecv expected WSA_IO_PENDING got rc=%d err=%d", wrc, WSAGetLastError());
    CHECK(CancelIo((HANDLE)srv), "CancelIo on lazy rq failed");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "cancelled WSARecv event did not signal");
    DWORD got_ov = 0, fl_ov = 0;
    CHECK(!WSAGetOverlappedResult(srv, &ov, &got_ov, FALSE, &fl_ov) && WSAGetLastError() == WSA_OPERATION_ABORTED,
          "cancelled WSARecv result err=%d", WSAGetLastError());

    /* Overlapped WSARecv normal completion after lazy rq allocation */
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    flags = 0;
    wrc = WSARecv(srv, &ovb, 1, &recvd, &flags, &ov, NULL);
    CHECK(wrc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "2nd overlapped WSARecv failed");
    CHECK(send(cli, "OVDATA", 6, 0) == 6, "send to pending WSARecv failed");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "overlapped WSARecv did not complete");
    CHECK(WSAGetOverlappedResult(srv, &ov, &got_ov, FALSE, &fl_ov) && got_ov == 6 && memcmp(rbuf, "OVDATA", 6) == 0,
          "overlapped WSARecv got=%lu", got_ov);

    /* 5. Lazy notes queue (SIO_ADDRESS_LIST_CHANGE) + cancel on closesocket */
    SOCKET ns = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(ns != INVALID_SOCKET, "notes socket failed");
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    DWORD cb_ret = 0;
    int irc = WSAIoctl(ns, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &cb_ret, &ov, NULL);
    CHECK(irc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
          "SIO_ADDRESS_LIST_CHANGE expected WSA_IO_PENDING got %d/%d", irc, WSAGetLastError());
    closesocket(ns);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "notes cancel event did not fire on closesocket");
    CloseHandle(ev);

    /* Peer close FIN -> recv returns 0 */
    shutdown(cli, SD_SEND);
    CHECK(send(cli, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN,
          "send after SD_SEND err=%d", WSAGetLastError());
    CHECK(recv(srv, rbuf, sizeof rbuf, 0) == 0, "recv FIN expected 0");
    closesocket(cli);
    closesocket(srv);

    /* Peer RST on warm fast-path recv buffer must NOT swallow sk_err ECONNRESET into EOF 0 */
    SOCKET rcli = INVALID_SOCKET, rsrv = INVALID_SOCKET;
    make_tcp_pair(&rcli, &rsrv);
    CHECK(send(rcli, "R", 1, 0) == 1 && recv(rsrv, rbuf, 1, 0) == 1 && rbuf[0] == 'R', "warm RST pair failed");
    struct linger lg = { 1, 0 };
    CHECK(setsockopt(rcli, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg) == 0, "SO_LINGER failed");
    closesocket(rcli);
    Sleep(20);
    CHECK(recv(rsrv, rbuf, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET,
          "recv after peer RST expected WSAECONNRESET got err=%d", WSAGetLastError());
    closesocket(rsrv);

    /* 6. UDP fast paths: sendto, connected send, WSASendTo, recvfrom, FIONREAD */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u1 != INVALID_SOCKET && u2 != INVALID_SOCKET, "UDP sockets failed");
    struct sockaddr_in uaddr;
    memset(&uaddr, 0, sizeof uaddr);
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uaddr.sin_port = 0;
    CHECK(bind(u2, (struct sockaddr *)&uaddr, sizeof uaddr) == 0, "UDP bind failed");
    int ulen = (int)sizeof uaddr;
    CHECK(getsockname(u2, (struct sockaddr *)&uaddr, &ulen) == 0, "UDP getsockname failed");

    const char umsg1[] = "udp-sendto-fast";
    CHECK(sendto(u1, umsg1, (int)sizeof(umsg1) - 1, 0, (struct sockaddr *)&uaddr, sizeof uaddr) == (int)sizeof(umsg1) - 1,
          "UDP sendto failed %d", WSAGetLastError());
    struct sockaddr_in from_a;
    int flen = (int)sizeof from_a;
    memset(rbuf, 0, sizeof rbuf);
    CHECK(recvfrom(u2, rbuf, sizeof rbuf, 0, (struct sockaddr *)&from_a, &flen) == (int)sizeof(umsg1) - 1 &&
          memcmp(rbuf, umsg1, sizeof(umsg1) - 1) == 0, "UDP recvfrom 1 failed");

    /* WSASendTo fast path */
    const char umsg2[] = "udp-wsasendto-fast";
    WSABUF usb = { (ULONG)(sizeof(umsg2) - 1), (char *)umsg2 };
    sent = 0;
    CHECK(WSASendTo(u1, &usb, 1, &sent, 0, (struct sockaddr *)&uaddr, sizeof uaddr, NULL, NULL) == 0 &&
          sent == sizeof(umsg2) - 1, "UDP WSASendTo failed %d", WSAGetLastError());
    /* FIONREAD on UDP (LPF-3 per-socket tracking) */
    avail = 0;
    CHECK(ioctlsocket(u2, FIONREAD, &avail) == 0 && avail == (u_long)(sizeof(umsg2) - 1),
          "UDP FIONREAD=%lu expected=%zu", avail, sizeof(umsg2) - 1);
    memset(rbuf, 0, sizeof rbuf);
    CHECK(recv(u2, rbuf, sizeof rbuf, 0) == (int)sizeof(umsg2) - 1 &&
          memcmp(rbuf, umsg2, sizeof(umsg2) - 1) == 0, "UDP recv 2 failed");

    /* Connected UDP send fast path */
    CHECK(connect(u1, (struct sockaddr *)&uaddr, sizeof uaddr) == 0, "UDP connect failed");
    const char umsg3[] = "udp-conn-send";
    CHECK(send(u1, umsg3, (int)sizeof(umsg3) - 1, 0) == (int)sizeof(umsg3) - 1, "connected UDP send failed");
    memset(rbuf, 0, sizeof rbuf);
    CHECK(recv(u2, rbuf, sizeof rbuf, 0) == (int)sizeof(umsg3) - 1 &&
          memcmp(rbuf, umsg3, sizeof(umsg3) - 1) == 0, "connected UDP recv failed");

    /* Faulting destination address on sendto + page-edge oversized alen=128 (tail unmapped) */
    CHECK(sendto(u1, umsg1, 4, 0, noacc, sizeof uaddr) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "UDP sendto bad addr err=%d", WSAGetLastError());
    char *epages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(epages != NULL, "VirtualAlloc epages failed");
    DWORD eold = 0;
    CHECK(VirtualProtect(epages + 4096, 4096, PAGE_NOACCESS, &eold), "VirtualProtect epages failed");
    memcpy(epages + 4096 - sizeof(uaddr), &uaddr, sizeof(uaddr));
    CHECK(sendto(u1, "NOPE", 4, 0, (const struct sockaddr *)(epages + 4096 - sizeof(uaddr)), 128) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "page-edge sendto(alen=128) expected WSAEFAULT err=%d", WSAGetLastError());
    /* Confirm nothing was sent by the rejected page-edge sendto */
    avail = 99;
    CHECK(ioctlsocket(u2, FIONREAD, &avail) == 0 && avail == 0, "rejected page-edge sendto leaked packet (%lu)", avail);
    VirtualFree(epages, 0, MEM_RELEASE);

    /* PAGE_GUARD output buffers must NOT be tripped on INVALID_SOCKET calls */
    char *gp = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc gp failed");
    DWORD gold = 0;
    CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &gold), "VirtualProtect PAGE_GUARD failed");
    MEMORY_BASIC_INFORMATION mbi;
    WSABUF gsb = { 4, (char *)"abcd" };
    CHECK(WSASend(INVALID_SOCKET, &gsb, 1, (DWORD *)gp, 0, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "WSASend INVALID_SOCKET err=%d", WSAGetLastError());
    CHECK(VirtualQuery(gp, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD) != 0,
          "WSASend(INVALID_SOCKET) stripped PAGE_GUARD (prot=%#lx)", mbi.Protect);
    CHECK(WSARecv(INVALID_SOCKET, &gsb, 1, (DWORD *)gp, (DWORD *)(gp + 16), NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "WSARecv INVALID_SOCKET err=%d", WSAGetLastError());
    CHECK(VirtualQuery(gp, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD) != 0,
          "WSARecv(INVALID_SOCKET) stripped PAGE_GUARD (prot=%#lx)", mbi.Protect);
    CHECK(WSARecvFrom(INVALID_SOCKET, &gsb, 1, (DWORD *)gp, (DWORD *)(gp + 16), NULL, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "WSARecvFrom INVALID_SOCKET err=%d", WSAGetLastError());
    CHECK(VirtualQuery(gp, &mbi, sizeof mbi) && (mbi.Protect & PAGE_GUARD) != 0,
          "WSARecvFrom(INVALID_SOCKET) stripped PAGE_GUARD (prot=%#lx)", mbi.Protect);
    VirtualFree(gp, 0, MEM_RELEASE);

    closesocket(u1);
    closesocket(u2);
    VirtualFree(noacc, 0, MEM_RELEASE);
    WSACleanup();

    /* Pre-WSAStartup (after final WSACleanup) calls must fail WSANOTINITIALISED without stripping PAGE_GUARD */
    char *gp2 = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp2 != NULL, "VirtualAlloc gp2 failed");
    DWORD gold2 = 0;
    CHECK(VirtualProtect(gp2, 4096, PAGE_READWRITE | PAGE_GUARD, &gold2), "VirtualProtect gp2 failed");
    MEMORY_BASIC_INFORMATION mbi2;
    struct timeval tv0 = { 0, 0 };
    CHECK(select(0, (fd_set *)gp2, NULL, NULL, &tv0) == SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED,
          "pre-WSAStartup select err=%d", WSAGetLastError());
    CHECK(VirtualQuery(gp2, &mbi2, sizeof mbi2) && (mbi2.Protect & PAGE_GUARD) != 0,
          "pre-WSAStartup select stripped PAGE_GUARD (prot=%#lx)", mbi2.Protect);
    CHECK(WSAPoll((WSAPOLLFD *)gp2, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED,
          "pre-WSAStartup WSAPoll err=%d", WSAGetLastError());
    CHECK(VirtualQuery(gp2, &mbi2, sizeof mbi2) && (mbi2.Protect & PAGE_GUARD) != 0,
          "pre-WSAStartup WSAPoll stripped PAGE_GUARD (prot=%#lx)", mbi2.Protect);
    VirtualFree(gp2, 0, MEM_RELEASE);
}

static void test_nls_fastpaths(void)
{
    /* 1. CompareStringW / CompareStringEx / CompareStringA: ASCII alnum, case, prefix, equality */
    const LCID inv = LOCALE_INVARIANT;
    const LCID en = 0x0409;

    /* Exact equality & empty */
    CHECK(CompareStringW(inv, 0, L"", -1, L"", -1) == CSTR_EQUAL, "CompareStringW empty");
    CHECK(CompareStringW(en, 0, L"Alpha123", -1, L"Alpha123", -1) == CSTR_EQUAL, "CompareStringW eq");
    CHECK(CompareStringW(en, 0, L"foo_bar.dll", -1, L"foo_bar.dll", -1) == CSTR_EQUAL, "CompareStringW punct eq");
    CHECK(CompareStringEx(LOCALE_NAME_INVARIANT, 0, L"Alpha123", -1, L"Alpha123", -1, NULL, NULL, 0) == CSTR_EQUAL, "CompareStringEx inv eq");
    CHECK(CompareStringEx(LOCALE_NAME_USER_DEFAULT, 0, L"SameKey", 7, L"SameKey", 7, NULL, NULL, 0) == CSTR_EQUAL, "CompareStringEx user eq");
    CHECK(CompareStringA(inv, 0, "Alpha123", -1, "Alpha123", -1) == CSTR_EQUAL, "CompareStringA inv eq");
    CHECK(CompareStringA(en, 0, "Alpha123", -1, "Alpha123", -1) == CSTR_EQUAL, "CompareStringA en eq");

    /* Ordering: digits < letters, lower < upper on tie, primary before case, prefix < longer */
    CHECK(CompareStringW(inv, 0, L"9", -1, L"a", -1) == CSTR_LESS_THAN, "9 < a");
    CHECK(CompareStringW(inv, 0, L"a", -1, L"A", -1) == CSTR_LESS_THAN, "a < A");
    CHECK(CompareStringW(inv, 0, L"A", -1, L"b", -1) == CSTR_LESS_THAN, "A < b");
    CHECK(CompareStringW(inv, 0, L"aa", -1, L"Ab", -1) == CSTR_LESS_THAN, "aa < Ab");
    CHECK(CompareStringW(inv, 0, L"aA", -1, L"Aa", -1) == CSTR_LESS_THAN, "aA < Aa");
    CHECK(CompareStringW(inv, 0, L"ab", -1, L"abc", -1) == CSTR_LESS_THAN, "ab < abc");
    CHECK(CompareStringW(inv, NORM_IGNORECASE, L"aA123", -1, L"Aa123", -1) == CSTR_EQUAL, "nocase eq W");
    CHECK(CompareStringEx(LOCALE_NAME_INVARIANT, NORM_IGNORECASE, L"Hello9", -1, L"hElLo9", -1, NULL, NULL, 0) == CSTR_EQUAL, "nocase eq Ex");
    CHECK(CompareStringA(inv, 0, "a", -1, "A", -1) == CSTR_LESS_THAN, "a < A (A)");
    CHECK(CompareStringA(inv, 0, "A", -1, "b", -1) == CSTR_LESS_THAN, "A < b (A)");
    CHECK(CompareStringA(inv, NORM_IGNORECASE, "Hello9", -1, "hElLo9", -1) == CSTR_EQUAL, "nocase eq A");

    /* Word sort vs string sort fallback (punctuation must exit fast path to ICU) */
    CHECK(CompareStringW(en, 0, L"a-b", -1, L"ac", -1) == CSTR_LESS_THAN, "word sort a-b < ac");
    CHECK(CompareStringW(en, 0, L"co-op", -1, L"coop", -1) == CSTR_GREATER_THAN, "word sort co-op > coop");
    CHECK(CompareStringW(en, SORT_STRINGSORT, L"co-op", -1, L"coop", -1) == CSTR_LESS_THAN, "string sort co-op < coop");
    CHECK(CompareStringA(en, 0, "co-op", -1, "coop", -1) == CSTR_GREATER_THAN, "word sort A co-op > coop");

    /* SORT_DIGITSASNUMBERS (must exit fast path; rejected in CompareStringA) */
    CHECK(CompareStringW(en, SORT_DIGITSASNUMBERS, L"file2", -1, L"file10", -1) == CSTR_LESS_THAN, "digits as numbers");
    SetLastError(0);
    CHECK(CompareStringA(en, SORT_DIGITSASNUMBERS, "file2", -1, "file10", -1) == 0 &&
          GetLastError() == ERROR_INVALID_FLAGS, "CompareStringA SORT_DIGITSASNUMBERS err=%lu", GetLastError());

    /* Non-ASCII & Turkic linguistic casing */
    CHECK(CompareStringW(en, 0, L"e\u0301", -1, L"\u00E9", -1) == CSTR_EQUAL, "combining accent eq");
    CHECK(CompareStringEx(L"tr-TR", NORM_IGNORECASE | NORM_LINGUISTIC_CASING, L"i", -1, L"I", -1, NULL, NULL, 0) != CSTR_EQUAL,
          "tr-TR linguistic i != I");

    /* Invalid args & faulting pointers */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192 failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS failed");
    void *bad = pages + 4096;

    /* la == 0 && lb == 0 with non-NULL unmapped ptr succeeds on Win11 */
    CHECK(CompareStringW(inv, 0, (const WCHAR *)bad, 0, (const WCHAR *)bad, 0) == CSTR_EQUAL,
          "CompareStringW len=0 bad ptr");
    SetLastError(0);
    CHECK(CompareStringW(inv, 0, (const WCHAR *)bad, -1, L"a", -1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "CompareStringW bad ptr err=%lu", GetLastError());
    SetLastError(0);
    CHECK(CompareStringA(inv, 0, (const char *)bad, -1, "a", -1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "CompareStringA bad ptr err=%lu", GetLastError());
    SetLastError(0);
    CHECK(CompareStringEx(LOCALE_NAME_INVARIANT, 0, L"a", -1, L"a", -1, NULL, NULL, 1) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CompareStringEx lParam!=0 err=%lu", GetLastError());
    NLSVERSIONINFO bad_ver;
    memset(&bad_ver, 0, sizeof bad_ver);
    bad_ver.dwNLSVersionInfoSize = 4;
    SetLastError(0);
    CHECK(CompareStringEx(LOCALE_NAME_INVARIANT, 0, L"a", -1, L"a", -1, &bad_ver, NULL, 0) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER, "CompareStringEx bad ver err=%lu", GetLastError());
    SetLastError(0);
    CHECK(CompareStringW(inv, 0x80000000u, L"a", -1, L"a", -1) == 0 &&
          GetLastError() == ERROR_INVALID_FLAGS, "CompareStringW bad flags err=%lu", GetLastError());

    /* Truncated page-edge CompareStringW: "a" before guard page vs "b" -> CSTR_LESS_THAN; NUL-terminated -> error */
    WCHAR *edge = (WCHAR *)(pages + 4096 - sizeof(WCHAR));
    edge[0] = L'a';
    CHECK(CompareStringW(inv, 0, edge, 4, L"bxxx", 4) == CSTR_LESS_THAN, "page-edge explicit len diff");
    SetLastError(0);
    CHECK(CompareStringW(inv, 0, edge, -1, L"b", -1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "page-edge NUL-terminated must fail err=%lu", GetLastError());

    /* 2. LCMapStringW / LCMapStringEx / LCMapStringA */
    WCHAR wout[64];
    CHECK(LCMapStringW(inv, LCMAP_LOWERCASE, L"AbC123!", -1, NULL, 0) == 8, "LCMapStringW size query");
    CHECK(LCMapStringW(inv, LCMAP_LOWERCASE, L"AbC123!", -1, wout, 64) == 8 && wcscmp(wout, L"abc123!") == 0,
          "LCMapStringW lower");
    CHECK(LCMapStringW(inv, LCMAP_UPPERCASE, L"aBc\u00E9", -1, wout, 64) == 5 && wcscmp(wout, L"ABC\u00C9") == 0,
          "LCMapStringW upper BMP");
    /* In-place mapping */
    wcscpy(wout, L"InPlace99");
    CHECK(LCMapStringW(inv, LCMAP_UPPERCASE, wout, -1, wout, 64) == 10 && wcscmp(wout, L"INPLACE99") == 0,
          "LCMapStringW in-place");
    /* Overlapping non-identical s/d */
    wcscpy(wout, L"abcde");
    CHECK(LCMapStringW(inv, LCMAP_UPPERCASE, wout, 5, wout + 1, 5) == 5 && memcmp(wout + 1, L"ABCDE", 10) == 0,
          "LCMapStringW overlap");
    /* Byte reverse & in-place rejection */
    WCHAR rev_in[2] = { 0x1234, 0xABCD };
    CHECK(LCMapStringW(inv, LCMAP_BYTEREV, rev_in, 2, wout, 64) == 2 && wout[0] == 0x3412 && wout[1] == 0xCDAB,
          "LCMapStringW byterev");
    SetLastError(0);
    CHECK(LCMapStringW(inv, LCMAP_BYTEREV, wout, 2, wout, 2) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "LCMapStringW in-place byterev err=%lu", GetLastError());
    /* Insufficient buffer */
    SetLastError(0);
    CHECK(LCMapStringW(inv, LCMAP_LOWERCASE, L"Hello", -1, wout, 3) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER, "LCMapStringW short buf err=%lu", GetLastError());
    /* Faulting input (including s == d && LCMAP_BYTEREV: probe error precedes flag error) */
    SetLastError(0);
    CHECK(LCMapStringW(inv, LCMAP_LOWERCASE, (const WCHAR *)bad, -1, wout, 64) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LCMapStringW bad src err=%lu", GetLastError());
    SetLastError(0);
    CHECK(LCMapStringW(inv, LCMAP_BYTEREV, (const WCHAR *)bad, -1, (WCHAR *)bad, 4) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LCMapStringW bad s==d byterev err=%lu", GetLastError());

    /* LCMapStringEx: invariant, user default, Turkic linguistic casing, surrogates */
    CHECK(LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, L"EX_TEST", -1, wout, 64, NULL, NULL, 0) == 8 &&
          wcscmp(wout, L"ex_test") == 0, "LCMapStringEx inv lower");
    CHECK(LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", -1, wout, 64, NULL, NULL, 0) == 2 &&
          wout[0] == 0x0130, "LCMapStringEx tr-TR upper i -> U+0130 got %#x", wout[0]);
    /* Deseret supplementary case pair U+10428 (small) -> U+10400 (capital) */
    WCHAR surr[3] = { 0xD801, 0xDC28, 0 };
    CHECK(LCMapStringW(inv, LCMAP_UPPERCASE, surr, -1, wout, 64) == 3 && wout[0] == 0xD801 && wout[1] == 0xDC00,
          "LCMapStringW surrogate upper");

    /* LCMapStringA: ASCII fast path, in-place, overlapping, sortkey fallback, bad args */
    char aout[64];
    CHECK(LCMapStringA(inv, LCMAP_LOWERCASE, "HelloA123", -1, NULL, 0) == 10, "LCMapStringA size");
    CHECK(LCMapStringA(inv, LCMAP_LOWERCASE, "HelloA123", -1, aout, sizeof aout) == 10 &&
          strcmp(aout, "helloa123") == 0, "LCMapStringA lower");
    CHECK(LCMapStringA(en, LCMAP_UPPERCASE, "helloA", 6, aout, sizeof aout) == 6 &&
          memcmp(aout, "HELLOA", 6) == 0, "LCMapStringA explicit len upper");
    strcpy(aout, "abcde");
    CHECK(LCMapStringA(inv, LCMAP_UPPERCASE, aout, 5, aout + 1, 5) == 5 &&
          memcmp(aout + 1, "ABCDE", 5) == 0, "LCMapStringA overlap");
    unsigned char sk[64];
    CHECK(LCMapStringA(inv, LCMAP_SORTKEY, "abc", -1, (char *)sk, sizeof sk) > 0, "LCMapStringA sortkey");
    SetLastError(0);
    CHECK(LCMapStringA(inv, LCMAP_LOWERCASE | LCMAP_UPPERCASE, "a", -1, aout, sizeof aout) == 0 &&
          GetLastError() == ERROR_INVALID_FLAGS, "LCMapStringA both cases err=%lu", GetLastError());
    SetLastError(0);
    CHECK(LCMapStringA(inv, LCMAP_LOWERCASE, (const char *)bad, -1, aout, sizeof aout) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LCMapStringA bad src err=%lu", GetLastError());

    VirtualFree(pages, 0, MEM_RELEASE);
}

#ifdef __x86_64__
static void check_xmm_preserved_nls(void)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0xA55A012345678900ULL + (uint64_t)i * 0x101010101ULL;
    WCHAR wbuf[16];
    char abuf[16];
    __asm__ __volatile__(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory");
    int r1 = CompareStringW(LOCALE_INVARIANT, 0, L"Alpha1", -1, L"Alpha2", -1);
    int r2 = CompareStringEx(LOCALE_NAME_INVARIANT, NORM_IGNORECASE, L"Beta", -1, L"beta", -1, NULL, NULL, 0);
    int r3 = CompareStringA(LOCALE_INVARIANT, 0, "Gamma", -1, "Gamma", -1);
    int r4 = LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, L"Delta", -1, wbuf, 16);
    int r5 = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, L"eps", -1, wbuf, 16, NULL, NULL, 0);
    int r6 = LCMapStringA(LOCALE_INVARIANT, LCMAP_UPPERCASE, "zeta", -1, abuf, 16);
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(after) : "memory");
    CHECK(r1 == CSTR_LESS_THAN && r2 == CSTR_EQUAL && r3 == CSTR_EQUAL && r4 == 6 && r5 == 4 && r6 == 5,
          "XMM test NLS results unexpected");
    CHECK(memcmp(before, after, sizeof before) == 0, "XMM6-15 clobbered across hot NLS calls");
}
#endif

int main(void)
{
    test_ws2_lazy_and_fastpaths();
    test_nls_fastpaths();
#ifdef __x86_64__
    check_xmm_preserved_nls();
#endif
    if (g_fail) {
        fprintf(stderr, "TEST_H32_PERF_WS2_NLS_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_PERF_WS2_NLS_1440 OK\n");
    return 0;
}
