/* Regression test for Hunt-14 Winsock2/AFD findings:
 *   H14F-1:  multi-reactor reactor_kicked bit leak stalling defer_release epoch reclamation
 *   H14F-2:  lock-held raw guest OVERLAPPED derefs / tt_overlapped_start / op_mark_busy under s->m
 *   H14F-10: submit_recv_ov dropping oob_inline queued bytes and never advancing oob_ghost_offsets
 *   H14F-11: ws2_32_ws1 unprobed outputs (GetNameInfoW, WSAEnumProtocolsA, WSADuplicateSocketA) + Win11 GetNameInfoW hl==0/sl==0 parity
 *   H14F-12: afd_get_events hardcoded status, missing P_RESET/other statuses, and discarded *info
 *   H14F-13: unvalidated guest callbacks (tt_code_callable + AppCall) in WSAAccept, WSASetBlockingHook, WSApSetPostRoutine, GetAddrInfoExW
 *   SIB-H14B-1: tt_default_blocking_hook GuestScratch MSG for DispatchMessageA on non-LAA i386
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " __VA_ARGS__, __LINE__); printf(" (wsa=%d err=%lu)\n", WSAGetLastError(), GetLastError()); fflush(stdout); g_fails++; } } while (0)

typedef NTSTATUS (NTAPI *pNtDeviceIoControlFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *pNtQueryObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef int (WINAPI *pWSApSetPostRoutine_t)(void *);

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

static void tcp_pair(SOCKET *a, SOCKET *b)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int sl = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&sa, sizeof(sa)) == 0, "tcp_pair bind");
    CHECK(listen(l, 4) == 0, "tcp_pair listen");
    CHECK(getsockname(l, (struct sockaddr *)&sa, &sl) == 0, "tcp_pair getsockname");
    *a = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(*a, (struct sockaddr *)&sa, sizeof(sa)) == 0, "tcp_pair connect");
    *b = accept(l, NULL, NULL);
    CHECK(*b != INVALID_SOCKET, "tcp_pair accept");
    closesocket(l);
}

/* --- H14F-1: multi-reactor reactor_kicked bit leak stalling defer_release --- */
static volatile LONG g_h14f1_stop;
static SOCKET g_h14f1_tx, g_h14f1_rx;
static struct sockaddr_in g_h14f1_rx_addr;

static DWORD WINAPI h14f1_traffic_thread(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    char buf[16];
    while (!InterlockedCompareExchange(&g_h14f1_stop, 0, 0)) {
        sendto(g_h14f1_tx, "ping", 4, 0, (struct sockaddr *)&g_h14f1_rx_addr, sizeof(g_h14f1_rx_addr));
        if (WaitForSingleObject(ev, 5) == WAIT_OBJECT_0) {
            WSANETWORKEVENTS ne;
            WSAEnumNetworkEvents(g_h14f1_rx, ev, &ne);
            while (recvfrom(g_h14f1_rx, buf, sizeof(buf), 0, NULL, NULL) > 0) {}
        }
    }
    return 0;
}

static void test_h14f1_reactor_kicked(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryObject_t pQO = (pNtQueryObject_t)GetProcAddress(nt, "NtQueryObject");
    CHECK(pQO != NULL, "H14F-1 NtQueryObject");
    if (!pQO) return;

    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "H14F-1 CreateIoCompletionPort");

    OBJ_BASIC_INFO bi;
    ULONG rlen = 0;
    memset(&bi, 0, sizeof(bi));
    CHECK(pQO(port, 0 /* ObjectBasicInformation */, &bi, sizeof(bi), &rlen) == 0, "H14F-1 baseline query");
    ULONG base_ptrs = bi.PointerCount;

    /* Start all 4 reactor threads (armed_total >= 6) with idle UDP sockets */
    SOCKET keep[8];
    HANDLE kev = WSACreateEvent();
    for (int i = 0; i < 8; i++) {
        keep[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(keep[i], (struct sockaddr *)&sa, sizeof(sa));
        WSAEventSelect(keep[i], kev, FD_READ);
    }

    /* Continuous UDP traffic so reactors frequently return n > 0 from epoll_pwait
     * concurrently with SIG_SOCKWAKE kicks from defer_release(). */
    g_h14f1_tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    g_h14f1_rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    memset(&g_h14f1_rx_addr, 0, sizeof(g_h14f1_rx_addr));
    g_h14f1_rx_addr.sin_family = AF_INET;
    g_h14f1_rx_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(g_h14f1_rx, (struct sockaddr *)&g_h14f1_rx_addr, sizeof(g_h14f1_rx_addr));
    int alen = sizeof(g_h14f1_rx_addr);
    getsockname(g_h14f1_rx, (struct sockaddr *)&g_h14f1_rx_addr, &alen);
    HANDLE tev = WSACreateEvent();
    WSAEventSelect(g_h14f1_rx, tev, FD_READ);
    InterlockedExchange(&g_h14f1_stop, 0);
    HANDLE th = CreateThread(NULL, 0, h14f1_traffic_thread, tev, 0, NULL);

    /* Burst of open -> bind IOCP -> arm in epoll -> close to race wake_sleeping_reactors against n > 0 */
    for (int i = 0; i < 120; i++) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bind(s, (struct sockaddr *)&sa, sizeof(sa));
            CreateIoCompletionPort((HANDLE)s, port, (ULONG_PTR)i, 0);
            WSAEventSelect(s, kev, FD_READ);
            closesocket(s);
        }
    }

    InterlockedExchange(&g_h14f1_stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    closesocket(g_h14f1_tx);
    closesocket(g_h14f1_rx);
    WSACloseEvent(tev);
    for (int i = 0; i < 8; i++) closesocket(keep[i]);

    /* Now all sockets are idle. Create/arm/close one final IOCP-bound socket so defer_release
     * must wake every sleeping reactor to complete its epoch and drop port->refs back to baseline. */
    Sleep(20);
    SOCKET fin = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in fsa;
    memset(&fsa, 0, sizeof(fsa));
    fsa.sin_family = AF_INET;
    fsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fin, (struct sockaddr *)&fsa, sizeof(fsa));
    CreateIoCompletionPort((HANDLE)fin, port, 999, 0);
    WSAEventSelect(fin, kev, FD_READ);
    closesocket(fin);

    DWORD deadline = GetTickCount() + 500;
    ULONG cur_ptrs = 0;
    for (;;) {
        memset(&bi, 0, sizeof(bi));
        pQO(port, 0, &bi, sizeof(bi), &rlen);
        cur_ptrs = bi.PointerCount;
        if (cur_ptrs <= base_ptrs) break;
        if ((int)(GetTickCount() - deadline) >= 0) break;
        Sleep(5);
    }
    CHECK(cur_ptrs <= base_ptrs, "H14F-1 defer_release epoch stalled: port PointerCount=%lu > baseline=%lu", cur_ptrs, base_ptrs);

    WSACloseEvent(kev);
    CloseHandle(port);
}

/* --- H14F-2: lock-held raw guest OVERLAPPED derefs under s->m --- */
static volatile LONG g_h14f2_stop;
static void *g_h14f2_page;

static DWORD WINAPI h14f2_flip_thread(void *arg)
{
    (void)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_h14f2_stop, 0, 0)) {
        VirtualProtect(g_h14f2_page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(g_h14f2_page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(g_h14f2_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h14f2_ov_under_lock(void)
{
    SOCKET a, b;
    tcp_pair(&a, &b);

    g_h14f2_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_h14f2_page != NULL, "H14F-2 VirtualAlloc");
    if (!g_h14f2_page) { closesocket(a); closesocket(b); return; }

    WSAOVERLAPPED *ov = (WSAOVERLAPPED *)g_h14f2_page;
    memset(ov, 0, sizeof(*ov));

    InterlockedExchange(&g_h14f2_stop, 0);
    HANDLE th = CreateThread(NULL, 0, h14f2_flip_thread, NULL, 0, NULL);

    char rbuf[32];
    WSABUF wb = { sizeof(rbuf), rbuf };
    DWORD bytes = 0, flags = 0;
    int got_fault = 0, got_pend = 0;

    /* Hammer WSAIoctl(SIO_IDEAL_SEND_BACKLOG_CHANGE) and WSARecv while ov page toggles PAGE_NOACCESS.
     * Both probe ov off-lock then lock s->m and init ov; without H14F-2 fix, a fault under s->m
     * kills the entire process via tt_host_fault_fatal. */
    for (int i = 0; i < 1500; i++) {
        DWORD out_bytes = 0;
        int rc;
        if ((i & 1) == 0) {
            rc = WSAIoctl(a, 0x2000747A /* SIO_IDEAL_SEND_BACKLOG_CHANGE */,
                          NULL, 0, NULL, 0, &out_bytes, ov, NULL);
        } else {
            flags = 0;
            rc = WSARecv(a, &wb, 1, &bytes, &flags, ov, NULL);
        }
        if (rc == SOCKET_ERROR) {
            int e = WSAGetLastError();
            if (e == WSA_IO_PENDING) {
                got_pend++;
                CancelIo((HANDLE)a);
            } else if (e == WSAEFAULT) {
                got_fault++;
            } else {
                CHECK(0, "H14F-2 unexpected wsa error %d", e);
                break;
            }
        }
    }

    InterlockedExchange(&g_h14f2_stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CancelIo((HANDLE)a);
    CHECK(got_fault > 0 || got_pend > 0, "H14F-2 ran iterations (fault=%d pend=%d)", got_fault, got_pend);

    VirtualFree(g_h14f2_page, 0, MEM_RELEASE);
    closesocket(a);
    closesocket(b);
}

/* --- H14F-10: submit_recv_ov oob_inline queued bytes + oob_ghost_offsets --- */
static void test_h14f10_submit_recv_ov_oob(void)
{
    /* 10a: oob_inline delivers stashed s->oob_q bytes on overlapped WSARecv (n <= 16) */
    {
        SOCKET c, s;
        tcp_pair(&c, &s);
        HANDLE ev = WSACreateEvent();
        CHECK(WSAEventSelect(s, ev, FD_OOB) == 0, "H14F-10a WSAEventSelect");

        /* Send 1 urgent byte; reactor drains it into s->oob_q and signals FD_OOB */
        CHECK(send(c, "U", 1, MSG_OOB) == 1, "H14F-10a send MSG_OOB");
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H14F-10a wait FD_OOB");
        WSANETWORKEVENTS ne;
        WSAEnumNetworkEvents(s, ev, &ne);
        WSAEventSelect(s, NULL, 0);
        WSACloseEvent(ev);

        /* Enable SO_OOBINLINE and send normal bytes "AB" */
        int on = 1;
        CHECK(setsockopt(s, SOL_SOCKET, SO_OOBINLINE, (const char *)&on, sizeof(on)) == 0, "H14F-10a SO_OOBINLINE");
        CHECK(send(c, "AB", 2, 0) == 2, "H14F-10a send normal");

        /* Overlapped WSARecv (n=1 <= 16 -> submit_recv_ov) must deliver stashed 'U' first, then "AB" */
        char got_all[16] = {0};
        int total = 0;
        for (int tries = 0; tries < 4 && total < 3; tries++) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            WSABUF wb = { (ULONG)(sizeof(got_all) - 1 - total), got_all + total };
            DWORD recvd = 0, fl = 0;
            int rc = WSARecv(s, &wb, 1, &recvd, &fl, &ov, NULL);
            if (rc == SOCKET_ERROR) {
                CHECK(WSAGetLastError() == WSA_IO_PENDING, "H14F-10a WSARecv pending");
                CHECK(WSAGetOverlappedResult(s, &ov, &recvd, TRUE, &fl), "H14F-10a WSAGetOverlappedResult");
            }
            CloseHandle(ov.hEvent);
            total += (int)recvd;
        }
        CHECK(total == 3 && memcmp(got_all, "UAB", 3) == 0, "H14F-10a oob_inline expected 'UAB' len=3, got '%.*s' len=%d", total, got_all, total);
        closesocket(c);
        closesocket(s);
    }

    /* 10b: oob_ghost_offsets skipped & advanced on overlapped WSARecv (normal and MSG_WAITALL) */
    for (int mode = 0; mode < 2; mode++) {
        SOCKET c, s;
        tcp_pair(&c, &s);
        int nodelay = 1;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

        /* First normal "aa" + urgent 'X'; drain 'X' via MSG_OOB so oob_urg_in_skb=true, oob_urg_pos=2 */
        CHECK(send(c, "aa", 2, 0) == 2, "H14F-10b send aa");
        CHECK(send(c, "X", 1, MSG_OOB) == 1, "H14F-10b send OOB X");
        char ob = 0;
        CHECK(recv(s, &ob, 1, MSG_OOB) == 1 && ob == 'X', "H14F-10b recv OOB X (got 0x%02x)", (unsigned char)ob);

        /* Second normal "bb" + urgent 'Y'; drain 'Y' via MSG_OOB so 'X' becomes a ghost byte at offset 2 */
        CHECK(send(c, "bb", 2, 0) == 2, "H14F-10b send bb");
        CHECK(send(c, "Y", 1, MSG_OOB) == 1, "H14F-10b send OOB Y");
        ob = 0;
        CHECK(recv(s, &ob, 1, MSG_OOB) == 1 && ob == 'Y', "H14F-10b recv OOB Y (got 0x%02x)", (unsigned char)ob);

        /* Now read normal bytes via overlapped WSARecv (n=1 <= 16 -> submit_recv_ov) */
        char got_all[16] = {0};
        int total = 0;
        for (int tries = 0; tries < 4 && total < 4; tries++) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            WSABUF wb = { (ULONG)(4 - total), got_all + total };
            DWORD recvd = 0, fl = mode ? MSG_WAITALL : 0;
            int rc = WSARecv(s, &wb, 1, &recvd, &fl, &ov, NULL);
            if (rc == SOCKET_ERROR) {
                CHECK(WSAGetLastError() == WSA_IO_PENDING, "H14F-10b mode=%d pending", mode);
                CHECK(WSAGetOverlappedResult(s, &ov, &recvd, TRUE, &fl), "H14F-10b mode=%d result", mode);
            }
            CloseHandle(ov.hEvent);
            total += (int)recvd;
        }
        CHECK(total == 4 && memcmp(got_all, "aabb", 4) == 0,
              "H14F-10b mode=%d ghost leak: expected 'aabb' len=4, got '%.*s' len=%d", mode, total, got_all, total);
        closesocket(c);
        closesocket(s);
    }

    /* 10c (review #1): attempt() MSG_WAITALL (n=17 > 16) with ghost OOB at op->done==0 must NOT truncate
     * op->iov_data() in place, AND ghosts created via WSAEventSelect(FD_OOB) without recv(MSG_OOB)
     * must also be skipped cleanly. */
    for (int via_fd_oob = 0; via_fd_oob < 2; via_fd_oob++) {
        SOCKET c, s;
        tcp_pair(&c, &s);
        int nodelay = 1;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

        HANDLE ev = NULL;
        if (via_fd_oob) {
            ev = WSACreateEvent();
            CHECK(WSAEventSelect(s, ev, FD_OOB) == 0, "H14F-10c WSAEventSelect FD_OOB");
        }

        CHECK(send(c, "aa", 2, 0) == 2, "H14F-10c send aa");
        CHECK(send(c, "X", 1, MSG_OOB) == 1, "H14F-10c send OOB X");
        if (via_fd_oob) {
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H14F-10c wait FD_OOB X");
            WSANETWORKEVENTS ne;
            WSAEnumNetworkEvents(s, ev, &ne);
        } else {
            char ob = 0;
            CHECK(recv(s, &ob, 1, MSG_OOB) == 1 && ob == 'X', "H14F-10c recv OOB X");
        }

        CHECK(send(c, "bb", 2, 0) == 2, "H14F-10c send bb");
        CHECK(send(c, "Y", 1, MSG_OOB) == 1, "H14F-10c send OOB Y");
        if (via_fd_oob) {
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H14F-10c wait FD_OOB Y");
            WSANETWORKEVENTS ne;
            WSAEnumNetworkEvents(s, ev, &ne);
            WSAEventSelect(s, NULL, 0);
            WSACloseEvent(ev);
        } else {
            char ob = 0;
            CHECK(recv(s, &ob, 1, MSG_OOB) == 1 && ob == 'Y', "H14F-10c recv OOB Y");
        }

        /* 17 WSABUFs (buf[0] len=4, buf[1..16] len=0) forces submit() -> attempt() MSG_WAITALL with op->done==0 */
        char got_all[8] = {0};
        WSABUF wbs[17];
        wbs[0].len = 4; wbs[0].buf = got_all;
        for (int i = 1; i < 17; i++) { wbs[i].len = 0; wbs[i].buf = got_all; }
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD recvd = 0, fl = MSG_WAITALL;
        int rc = WSARecv(s, wbs, 17, &recvd, &fl, &ov, NULL);
        if (rc == SOCKET_ERROR) {
            CHECK(WSAGetLastError() == WSA_IO_PENDING, "H14F-10c via_fd_oob=%d pending", via_fd_oob);
            CHECK(WSAGetOverlappedResult(s, &ov, &recvd, TRUE, &fl), "H14F-10c via_fd_oob=%d result", via_fd_oob);
        }
        CloseHandle(ov.hEvent);
        CHECK(recvd == 4 && memcmp(got_all, "aabb", 4) == 0,
              "H14F-10c via_fd_oob=%d attempt MSG_WAITALL ghost: expected 'aabb' len=4, got '%.*s' len=%lu",
              via_fd_oob, (int)recvd, got_all, (unsigned long)recvd);
        closesocket(c);
        closesocket(s);
    }
}

/* --- H14F-11: ws2_32_ws1 unprobed outputs + Win11 GetNameInfoW hl==0 / sl==0 parity --- */
static void test_h14f11_ws1_probes(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "H14F-11 VirtualAlloc RO");
    if (!ro) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(8080);

    /* Win11 26100 (sweep162 names): GetNameInfoW with non-NULL host and hl == 0 returns WSAEFAULT
     * leaving buffers untouched; non-NULL serv with sl == 0 returns 0 leaving serv untouched;
     * NULL host with hl > 0 ignores host and fills serv. */
    WCHAR hbuf[64] = L"UNTOUCHED";
    WCHAR sbuf[32] = L"UNTOUCHED";
    int r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), hbuf, 0, NULL, 0, NI_NUMERICHOST | NI_NUMERICSERV);
    CHECK(r == WSAEFAULT && WSAGetLastError() == WSAEFAULT && wcscmp(hbuf, L"UNTOUCHED") == 0,
          "H14F-11 GetNameInfoW host!=NULL hl==0: r=%d hbuf=%ls", r, hbuf);

    r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), hbuf, 0, sbuf, 32, NI_NUMERICHOST | NI_NUMERICSERV);
    CHECK(r == WSAEFAULT && WSAGetLastError() == WSAEFAULT && wcscmp(hbuf, L"UNTOUCHED") == 0 && wcscmp(sbuf, L"UNTOUCHED") == 0,
          "H14F-11 GetNameInfoW host!=NULL hl==0 with serv: r=%d hbuf=%ls sbuf=%ls", r, hbuf, sbuf);

    r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), NULL, 0, sbuf, 0, NI_NUMERICSERV);
    CHECK(r == 0 && WSAGetLastError() == 0 && wcscmp(sbuf, L"UNTOUCHED") == 0,
          "H14F-11 GetNameInfoW serv!=NULL sl==0: r=%d sbuf=%ls", r, sbuf);

    r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), hbuf, 64, sbuf, 0, NI_NUMERICHOST | NI_NUMERICSERV);
    CHECK(r == 0 && WSAGetLastError() == 0 && wcscmp(hbuf, L"127.0.0.1") == 0 && wcscmp(sbuf, L"UNTOUCHED") == 0,
          "H14F-11 GetNameInfoW host ok serv sl==0: r=%d hbuf=%ls sbuf=%ls", r, hbuf, sbuf);

    r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), NULL, 64, sbuf, 32, NI_NUMERICSERV);
    CHECK(r == 0 && WSAGetLastError() == 0 && wcscmp(sbuf, L"8080") == 0,
          "H14F-11 GetNameInfoW host==NULL hl>0: r=%d sbuf=%ls", r, sbuf);

    /* GetNameInfoW with read-only host or serv must return WSAEFAULT cleanly */
    r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), (WCHAR *)ro, 64, NULL, 0, NI_NUMERICHOST);
    CHECK(r == WSAEFAULT && WSAGetLastError() == WSAEFAULT, "H14F-11 GetNameInfoW RO host: r=%d", r);

    wcscpy(hbuf, L"UNTOUCHED");
    r = GetNameInfoW((const struct sockaddr *)&sa, sizeof(sa), hbuf, 64, (WCHAR *)ro, 16, NI_NUMERICHOST | NI_NUMERICSERV);
    CHECK(r == WSAEFAULT && WSAGetLastError() == WSAEFAULT && wcscmp(hbuf, L"UNTOUCHED") == 0,
          "H14F-11 GetNameInfoW RO serv: r=%d hbuf=%ls", r, hbuf);

    /* WSAEnumProtocolsA with read-only output buffer must return WSAEFAULT cleanly */
    DWORD plen = 65536;
    int pe = WSAEnumProtocolsA(NULL, (LPWSAPROTOCOL_INFOA)ro, &plen);
    CHECK(pe == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H14F-11 WSAEnumProtocolsA RO buf: rc=%d wsa=%d", pe, WSAGetLastError());

    /* WSADuplicateSocketA with read-only output must return WSAEFAULT AND not leak handles */
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &hc_before);
    int dr = WSADuplicateSocketA(s, GetCurrentProcessId(), (LPWSAPROTOCOL_INFOA)ro);
    GetProcessHandleCount(GetCurrentProcess(), &hc_after);
    CHECK(dr == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "H14F-11 WSADuplicateSocketA RO info: rc=%d wsa=%d", dr, WSAGetLastError());
    CHECK(hc_after == hc_before,
          "H14F-11 WSADuplicateSocketA leaked handle on bad info: before=%lu after=%lu", hc_before, hc_after);
    closesocket(s);

    VirtualFree(ro, 0, MEM_RELEASE);
}

/* --- H14F-12: afd_get_events status mapping & *info --- */
static void test_h14f12_afd_get_events(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtDeviceIoControlFile_t pIoctl = (pNtDeviceIoControlFile_t)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(pIoctl != NULL, "H14F-12 NtDeviceIoControlFile");
    if (!pIoctl) return;

    struct { int flags; int status[13]; } out;

    /* 12a: Peer TCP RST -> P_RESET (0x10) with status[4] != 0 and iosb.Information == sizeof(out) */
    {
        SOCKET c, s;
        tcp_pair(&c, &s);
        HANDLE ev = WSACreateEvent();
        CHECK(WSAEventSelect(s, ev, FD_READ | FD_CLOSE) == 0, "H14F-12a WSAEventSelect");

        struct linger lg = { 1, 0 };
        setsockopt(c, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg));
        closesocket(c);

        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H14F-12a wait FD_CLOSE/RST");
        IO_STATUS_BLOCK iosb;
        memset(&iosb, 0xCC, sizeof(iosb));
        memset(&out, 0xCC, sizeof(out));
        NTSTATUS st = pIoctl((HANDLE)s, NULL, NULL, NULL, &iosb, 0x1208B /* IOCTL_AFD_GET_EVENTS */,
                             ev, 0, &out, sizeof(out));
        CHECK(st == 0, "H14F-12a ioctl st=0x%08lx", (unsigned long)st);
        CHECK(iosb.Information == sizeof(out), "H14F-12a iosb.Information=%lu expected=%lu",
              (unsigned long)iosb.Information, (unsigned long)sizeof(out));
        CHECK((out.flags & 0x10 /* P_RESET */) != 0, "H14F-12a expected P_RESET in flags=0x%x", out.flags);
        CHECK(out.status[4] == (int)0xC0000241 || out.status[4] == (int)0xC000020D,
              "H14F-12a expected status[4]=ABORTED/RESET, got 0x%08x", (unsigned)out.status[4]);
        WSACloseEvent(ev);
        closesocket(s);
    }

    /* 12b: Non-refused connect error (broadcast TCP connect -> WSAEACCES -> STATUS_ACCESS_DENIED 0xC0000022)
     * must NOT report hardcoded STATUS_CONNECTION_REFUSED (0xC0000236), and must set iosb.Information. */
    {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        HANDLE ev = WSACreateEvent();
        CHECK(WSAEventSelect(s, ev, FD_CONNECT) == 0, "H14F-12b WSAEventSelect");

        struct sockaddr_in ba;
        memset(&ba, 0, sizeof(ba));
        ba.sin_family = AF_INET;
        ba.sin_addr.s_addr = INADDR_BROADCAST;
        ba.sin_port = htons(80);
        int cr = connect(s, (struct sockaddr *)&ba, sizeof(ba));
        int ce = WSAGetLastError();
        if (cr == SOCKET_ERROR && (ce == WSAEWOULDBLOCK || ce == WSAEACCES || ce == WSAENETUNREACH)) {
            if (WaitForSingleObject(ev, 200) == WAIT_OBJECT_0) {
                IO_STATUS_BLOCK iosb;
                memset(&iosb, 0xCC, sizeof(iosb));
                memset(&out, 0xCC, sizeof(out));
                NTSTATUS st = pIoctl((HANDLE)s, NULL, NULL, NULL, &iosb, 0x1208B, ev, 0, &out, sizeof(out));
                CHECK(st == 0 && iosb.Information == sizeof(out),
                      "H14F-12b ioctl st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
                if (out.flags & 0x100 /* P_CONNECT_ERR */) {
                    CHECK(out.status[8] != (int)0xC0000236 && out.status[8] != 0,
                          "H14F-12b non-refused connect error hardcoded REFUSED: status[8]=0x%08x", (unsigned)out.status[8]);
                }
            }
        }
        WSACloseEvent(ev);
        closesocket(s);
    }

    /* 12c: Refused loopback connect -> P_CONNECT_ERR with STATUS_CONNECTION_REFUSED (0xC0000236) and info == sizeof(out) */
    {
        /* Find a guaranteed-closed ephemeral port by binding and closing a TCP socket */
        SOCKET tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        int sl = sizeof(sa);
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(tmp, (struct sockaddr *)&sa, sizeof(sa));
        getsockname(tmp, (struct sockaddr *)&sa, &sl);
        closesocket(tmp);

        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        HANDLE ev = WSACreateEvent();
        CHECK(WSAEventSelect(s, ev, FD_CONNECT) == 0, "H14F-12c WSAEventSelect");
        connect(s, (struct sockaddr *)&sa, sizeof(sa));
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "H14F-12c wait FD_CONNECT");
        IO_STATUS_BLOCK iosb;
        memset(&iosb, 0xCC, sizeof(iosb));
        memset(&out, 0xCC, sizeof(out));
        NTSTATUS st = pIoctl((HANDLE)s, NULL, NULL, NULL, &iosb, 0x1208B, ev, 0, &out, sizeof(out));
        CHECK(st == 0 && iosb.Information == sizeof(out),
              "H14F-12c ioctl st=0x%08lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
        CHECK((out.flags & 0x100) && out.status[8] == (int)0xC0000236,
              "H14F-12c refused connect: flags=0x%x status[8]=0x%08x", out.flags, (unsigned)out.status[8]);
        WSACloseEvent(ev);
        closesocket(s);
    }
}

/* --- H14F-13: tt_code_callable + tt::AppCall for Winsock callbacks --- */
static int CALLBACK valid_accept_cond(LPWSABUF cid, LPWSABUF cdata, LPQOS sq, LPQOS gq,
                                      LPWSABUF lid, LPWSABUF ldata, GROUP *g, DWORD_PTR ctx)
{
    (void)cid; (void)cdata; (void)sq; (void)gq; (void)lid; (void)ldata; (void)g;
    *(int *)ctx = 1;
    return CF_ACCEPT;
}

static volatile int g_hook_calls;
static BOOL WINAPI valid_blocking_hook(void)
{
    g_hook_calls++;
    WSACancelBlockingCall();
    return FALSE;
}

static volatile int g_sib_h14b1_got;
static LRESULT CALLBACK sib_h14b1_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_USER + 42 && wp == 0x1234 && lp == 0x5678) {
        g_sib_h14b1_got++;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_h14f13_callbacks(void)
{
    /* Non-executable (PAGE_READWRITE) memory containing a RET instruction */
    unsigned char *nx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "H14F-13 VirtualAlloc NX");
    if (!nx) return;
    nx[0] = 0xC3; /* ret */

    /* 13a: WSAAccept with NX condition function must fail with WSAEFAULT without dropping client */
    {
        SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        int sl = sizeof(sa);
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(l, (struct sockaddr *)&sa, sizeof(sa));
        listen(l, 4);
        getsockname(l, (struct sockaddr *)&sa, &sl);

        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(c, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H14F-13a connect");

        SOCKET bad = WSAAccept(l, NULL, NULL, (LPCONDITIONPROC)(void *)nx, 0);
        CHECK(bad == INVALID_SOCKET && WSAGetLastError() == WSAEFAULT,
              "H14F-13a WSAAccept NX cond: s=%Iu wsa=%d", (size_t)bad, WSAGetLastError());

        /* Pending connection must still be acceptable with a valid condition function */
        int ran = 0;
        SOCKET ok = WSAAccept(l, NULL, NULL, valid_accept_cond, (DWORD_PTR)&ran);
        CHECK(ok != INVALID_SOCKET && ran == 1, "H14F-13a WSAAccept valid cond: s=%Iu ran=%d", (size_t)ok, ran);
        if (ok != INVALID_SOCKET) closesocket(ok);
        closesocket(c);
        closesocket(l);
    }

    /* 13b: WSApSetPostRoutine with NX pointer must fail with WSAEFAULT */
    {
        HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
        pWSApSetPostRoutine_t pSetPost = (pWSApSetPostRoutine_t)GetProcAddress(ws2, "WSApSetPostRoutine");
        CHECK(pSetPost != NULL, "H14F-13b GetProcAddress WSApSetPostRoutine");
        if (pSetPost) {
            int pr = pSetPost((void *)nx);
            CHECK(pr == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "H14F-13b WSApSetPostRoutine NX: rc=%d wsa=%d", pr, WSAGetLastError());
            CHECK(pSetPost(NULL) == 0, "H14F-13b WSApSetPostRoutine NULL reset");
        }
    }

    /* 13c: GetAddrInfoExW with NX completion routine must fail with WSAEFAULT */
    {
        PADDRINFOEXW res = NULL;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        int gr = GetAddrInfoExW(L"127.0.0.1", L"80", NS_DNS, NULL, NULL, &res, NULL, &ov,
                                (LPLOOKUPSERVICE_COMPLETION_ROUTINE)(void *)nx, NULL);
        CHECK(gr == WSAEFAULT && WSAGetLastError() == WSAEFAULT,
              "H14F-13c GetAddrInfoExW NX cb: r=%d wsa=%d", gr, WSAGetLastError());
    }

    /* 13d: WSASetBlockingHook with NX pointer under Winsock 1.1 must fail with WSAEFAULT;
     * valid hook runs under AppCall and cancels blocking recv cleanly. */
    {
        WSACleanup();
        WSADATA wd1;
        CHECK(WSAStartup(MAKEWORD(1, 1), &wd1) == 0, "H14F-13d WSAStartup 1.1");

        FARPROC prev = WSASetBlockingHook((FARPROC)(void *)nx);
        CHECK(prev == NULL && WSAGetLastError() == WSAEFAULT,
              "H14F-13d WSASetBlockingHook NX: prev=%p wsa=%d", (void *)prev, WSAGetLastError());

        SOCKET a, b;
        tcp_pair(&a, &b);
        FARPROC def = WSASetBlockingHook((FARPROC)valid_blocking_hook);
        CHECK(def != NULL, "H14F-13d WSASetBlockingHook valid");
        g_hook_calls = 0;
        char buf[8];
        int rr = recv(a, buf, sizeof(buf), 0);
        CHECK(rr == SOCKET_ERROR && WSAGetLastError() == WSAEINTR && g_hook_calls > 0,
              "H14F-13d blocking hook recv: rr=%d wsa=%d calls=%d", rr, WSAGetLastError(), g_hook_calls);
        CHECK(WSAUnhookBlockingHook() == 0, "H14F-13d WSAUnhookBlockingHook");
        closesocket(a);
        closesocket(b);

        /* SIB-H14B-1: default blocking hook pumps via GuestScratch<MSG> into DispatchMessageA */
        if (def) {
            WNDCLASSA wc;
            memset(&wc, 0, sizeof(wc));
            wc.lpfnWndProc = sib_h14b1_wndproc;
            wc.hInstance = GetModuleHandleA(NULL);
            wc.lpszClassName = "tt_sib_h14b1_ws1_cls";
            ATOM cls = RegisterClassA(&wc);
            CHECK(cls != 0, "SIB-H14B-1 RegisterClassA");
            if (cls) {
                HWND hw = CreateWindowExA(0, wc.lpszClassName, "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
                CHECK(hw != NULL, "SIB-H14B-1 CreateWindowExA");
                if (hw) {
                    g_sib_h14b1_got = 0;
                    CHECK(PostMessageA(hw, WM_USER + 42, 0x1234, 0x5678), "SIB-H14B-1 PostMessageA");
                    BOOL pumped = ((BOOL (WINAPI *)(void))def)();
                    CHECK(pumped && g_sib_h14b1_got == 1,
                          "SIB-H14B-1 default_blocking_hook dispatch: pumped=%d got=%d", pumped, g_sib_h14b1_got);
                    CHECK(!((BOOL (WINAPI *)(void))def)(), "SIB-H14B-1 empty queue returns FALSE");
                    DestroyWindow(hw);
                }
                UnregisterClassA(wc.lpszClassName, wc.hInstance);
            }
        }

        WSACleanup();
        WSADATA wd2;
        CHECK(WSAStartup(MAKEWORD(2, 2), &wd2) == 0, "H14F-13d restore WSAStartup 2.2");
    }

    VirtualFree(nx, 0, MEM_RELEASE);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        printf("FAIL WSAStartup\n");
        return 1;
    }

    test_h14f1_reactor_kicked();
    test_h14f2_ov_under_lock();
    test_h14f10_submit_recv_ov_oob();
    test_h14f11_ws1_probes();
    test_h14f12_afd_get_events();
    test_h14f13_callbacks();

    WSACleanup();
    if (g_fails) {
        printf("TEST_H14F_WS2_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H14F_WS2_1440 OK\n");
    return 0;
}
