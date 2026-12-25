/* Wave 987: Deep Audit #11 Part 1 — Winsock / Reactor / Async DNS / Overlapped Socket FileEx.
 * 1. accept_common concurrent close / WSACleanup stress (no UAF or dangling ev_binds)
 * 2. Native tt-sockets reactor fault-safe guest writes (WSARecvFrom, WSARecvMsg, AcceptEx, OOB)
 * 3. ReadFileEx / WriteFileEx on overlapped sockets (async APC, never sync on pending or failure)
 * 4. WSAAsyncGet* entry probing & native async_worker fault-safe copy into unmapped/RO buffers
 * 5. Full-length user_readable/user_writable probing past 1024 bytes (WSAEnumProtocolsW,
 *    ConnectEx, TransmitPackets, ProcessSocketNotifications) + OOM-safe bounds
 * 6. WSASendMsg Control.buf probing + wcm_align wrap / non-looping control parsing */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { printf("FAIL line %d: " fmt " (gle=%lu wsa=%d)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError(), WSAGetLastError()); fails++; } \
} while (0)

static struct sockaddr_in lo_addr(USHORT port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    return a;
}

static SOCKET make_listener(struct sockaddr_in *out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    *out = lo_addr(0);
    bind(s, (struct sockaddr *)out, sizeof *out);
    int n = sizeof *out;
    getsockname(s, (struct sockaddr *)out, &n);
    listen(s, 64);
    return s;
}

static void make_tcp_pair(SOCKET *c, SOCKET *s)
{
    struct sockaddr_in a;
    SOCKET l = make_listener(&a);
    *c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    connect(*c, (struct sockaddr *)&a, sizeof a);
    *s = accept(l, NULL, NULL);
    closesocket(l);
}

static void *get_ext(SOCKET s, GUID g)
{
    void *fn = NULL;
    DWORD br = 0;
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fn, sizeof fn, &br, NULL, NULL);
    return fn;
}

/* ---- 1. accept_common concurrent close / WSACleanup stress ---- */

struct accept_stress_ctx {
    struct sockaddr_in addr;
    volatile LONG stop;
    volatile LONG accepted;
};

static DWORD WINAPI stress_connector(LPVOID p)
{
    struct accept_stress_ctx *c = (struct accept_stress_ctx *)p;
    for (int i = 0; i < 64 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            connect(s, (struct sockaddr *)&c->addr, sizeof c->addr);
            closesocket(s);
        }
    }
    return 0;
}

static void test_accept_close_stress(void)
{
    WSAEVENT ev = WSACreateEvent();
    CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent");
    struct sockaddr_in a;
    SOCKET ls = make_listener(&a);
    CHECK(WSAEventSelect(ls, ev, FD_ACCEPT | FD_READ | FD_CLOSE) == 0, "WSAEventSelect listener");

    struct accept_stress_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.addr = a;
    HANDLE th = CreateThread(NULL, 0, stress_connector, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread connector");

    int got = 0;
    DWORD start = GetTickCount();
    while (got < 64 && GetTickCount() - start < 4000) {
        SOCKET ac = accept(ls, NULL, NULL);
        if (ac != INVALID_SOCKET) {
            got++;
            /* Exercise deferred re-arm flush + immediate close */
            char tmp[8];
            recv(ac, tmp, sizeof tmp, 0);
            closesocket(ac);
            WaitForSingleObject(ev, 0);
        } else {
            WaitForSingleObject(ev, 20);
            WSANETWORKEVENTS ne;
            WSAEnumNetworkEvents(ls, ev, &ne);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    closesocket(ls);
    CHECK(got >= 16, "accept stress accepted %d", got);

    /* Now stress accept with inherited WSAEventSelect while another thread triggers WSACleanup/WSAStartup */
    for (int iter = 0; iter < 12; iter++) {
        WSADATA wd;
        struct sockaddr_in la;
        SOCKET l2 = make_listener(&la);
        WSAEventSelect(l2, ev, FD_ACCEPT | FD_READ | FD_CLOSE);
        SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        connect(cli, (struct sockaddr *)&la, sizeof la);
        SOCKET ac = accept(l2, NULL, NULL);
        if (ac != INVALID_SOCKET) {
            /* Force WSACleanup while accepted socket is bound to ev */
            WSACleanup();
            WaitForSingleObject(ev, 0);
            WSAStartup(MAKEWORD(2, 2), &wd);
        } else {
            closesocket(cli);
            closesocket(l2);
        }
    }
    /* Verify ev flush after all sockets destroyed doesn't touch freed memory */
    WaitForSingleObject(ev, 0);
    WSACloseEvent(ev);
}

/* ---- 2. Native tt-sockets reactor fault-safe guest writes ---- */

static void test_reactor_bad_buffers(void)
{
    /* 2a: Overlapped UDP WSARecvFrom whose from/fromlen page becomes PAGE_NOACCESS before arrival */
    {
        SOCKET rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = lo_addr(0);
        CHECK(bind(rx, (struct sockaddr *)&a, sizeof a) == 0, "bind udp rx");
        int al = sizeof a;
        getsockname(rx, (struct sockaddr *)&a, &al);

        char *pg = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc from page");
        struct sockaddr_in *from = (struct sockaddr_in *)pg;
        int *fromlen = (int *)(pg + 64);
        *fromlen = sizeof *from;

        char rbuf[64];
        WSABUF wb = { sizeof rbuf, rbuf };
        DWORD flags = 0, got = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        int rc = WSARecvFrom(rx, &wb, 1, &got, &flags, (struct sockaddr *)from, fromlen, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecvFrom pending rc=%d", rc);

        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");

        const char *msg = "ping_from";
        CHECK(sendto(tx, msg, 9, 0, (struct sockaddr *)&a, sizeof a) == 9, "sendto rx");
        CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "WSARecvFrom completed without crash");
        DWORD tr = 0, fl = 0;
        CHECK(WSAGetOverlappedResult(rx, &ov, &tr, FALSE, &fl) && tr == 9, "WSARecvFrom result tr=%lu", (unsigned long)tr);

        VirtualFree(pg, 0, MEM_RELEASE);
        CloseHandle(ov.hEvent);
        closesocket(rx);
        closesocket(tx);
    }

    /* 2b: Overlapped UDP WSARecvMsg whose WSAMSG + Control.buf page becomes PAGE_NOACCESS before arrival */
    {
        SOCKET rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        LPFN_WSARECVMSG pWSARecvMsg = (LPFN_WSARECVMSG)get_ext(rx, (GUID)WSAID_WSARECVMSG);
        CHECK(pWSARecvMsg != NULL, "WSARecvMsg ext");
        int one = 1;
        setsockopt(rx, IPPROTO_IP, IP_PKTINFO, (const char *)&one, sizeof one);
        struct sockaddr_in a = lo_addr(0);
        CHECK(bind(rx, (struct sockaddr *)&a, sizeof a) == 0, "bind udp recvmsg");
        int al = sizeof a;
        getsockname(rx, (struct sockaddr *)&a, &al);

        char *pg = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc wsamsg page");
        WSAMSG *wm = (WSAMSG *)pg;
        char rbuf[64];
        WSABUF dbuf = { sizeof rbuf, rbuf };
        memset(wm, 0, sizeof *wm);
        wm->lpBuffers = &dbuf;
        wm->dwBufferCount = 1;
        wm->Control.buf = pg + 256;
        wm->Control.len = 256;

        DWORD got = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        int rc = pWSARecvMsg(rx, wm, &got, &ov, NULL);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSARecvMsg pending rc=%d", rc);

        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect wsamsg NOACCESS");

        CHECK(sendto(tx, "pktinfo!", 8, 0, (struct sockaddr *)&a, sizeof a) == 8, "sendto recvmsg");
        CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "WSARecvMsg completed without crash");
        DWORD tr = 0, fl = 0;
        CHECK(WSAGetOverlappedResult(rx, &ov, &tr, FALSE, &fl) && tr == 8, "WSARecvMsg result tr=%lu", (unsigned long)tr);

        VirtualFree(pg, 0, MEM_RELEASE);
        CloseHandle(ov.hEvent);
        closesocket(rx);
        closesocket(tx);
    }

    /* 2c: Overlapped AcceptEx whose output address buffer becomes PAGE_NOACCESS before connect */
    {
        struct sockaddr_in la;
        SOCKET ls = make_listener(&la);
        LPFN_ACCEPTEX pAcceptEx = (LPFN_ACCEPTEX)get_ext(ls, (GUID)WSAID_ACCEPTEX);
        CHECK(pAcceptEx != NULL, "AcceptEx ext");
        SOCKET as = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        char *pg = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc AcceptEx page");

        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD br = 0;
        BOOL ok = pAcceptEx(ls, as, pg, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &br, &ov);
        CHECK(!ok && WSAGetLastError() == WSA_IO_PENDING, "AcceptEx pending ok=%d", ok);

        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect AcceptEx NOACCESS");

        SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(cli, (struct sockaddr *)&la, sizeof la) == 0, "connect AcceptEx");
        CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "AcceptEx completed without crash");

        VirtualFree(pg, 0, MEM_RELEASE);
        CloseHandle(ov.hEvent);
        closesocket(cli);
        closesocket(as);
        closesocket(ls);
    }
}

/* ---- 3. ReadFileEx / WriteFileEx on overlapped sockets ---- */

static volatile LONG ex_cb_calls;
static DWORD ex_cb_err;
static DWORD ex_cb_bytes;
static LPOVERLAPPED ex_cb_ov;

static VOID WINAPI sock_ex_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    ex_cb_err = err;
    ex_cb_bytes = bytes;
    ex_cb_ov = ov;
    InterlockedIncrement(&ex_cb_calls);
}

static void test_readfileex_writefileex_sock(void)
{
    SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
    make_tcp_pair(&c, &s);
    CHECK(c != INVALID_SOCKET && s != INVALID_SOCKET, "tcp pair for FileEx");

    /* 3a: Pending ReadFileEx must NOT invoke callback synchronously */
    ex_cb_calls = 0; ex_cb_err = 0xdeadbeef; ex_cb_bytes = 0xdeadbeef; ex_cb_ov = NULL;
    char buf[64];
    memset(buf, 0, sizeof buf);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    SetLastError(12345);
    BOOL ok = ReadFileEx((HANDLE)s, buf, sizeof buf, &ov, sock_ex_cb);
    CHECK(ok, "ReadFileEx pending returned TRUE");
    CHECK(ex_cb_calls == 0, "ReadFileEx pending did NOT call cb synchronously (got %ld)", (long)ex_cb_calls);

    CHECK(send(c, "hello_ex", 8, 0) == 8, "send hello_ex");
    DWORD w = SleepEx(3000, TRUE);
    CHECK(w == WAIT_IO_COMPLETION, "SleepEx returned WAIT_IO_COMPLETION (%lu)", (unsigned long)w);
    CHECK(ex_cb_calls == 1, "ReadFileEx APC fired once (got %ld)", (long)ex_cb_calls);
    CHECK(ex_cb_err == 0 && ex_cb_bytes == 8 && ex_cb_ov == &ov, "ReadFileEx cb args err=%lu bytes=%lu", (unsigned long)ex_cb_err, (unsigned long)ex_cb_bytes);
    CHECK(memcmp(buf, "hello_ex", 8) == 0, "ReadFileEx data");

    /* 3b: Immediately-ready ReadFileEx still delivers via APC, never synchronously */
    CHECK(send(c, "ready", 5, 0) == 5, "send ready");
    Sleep(20);
    ex_cb_calls = 0; ex_cb_err = 0xdeadbeef; ex_cb_bytes = 0; ex_cb_ov = NULL;
    memset(buf, 0, sizeof buf);
    memset(&ov, 0, sizeof ov);
    ok = ReadFileEx((HANDLE)s, buf, sizeof buf, &ov, sock_ex_cb);
    CHECK(ok, "ReadFileEx inline returned TRUE");
    CHECK(ex_cb_calls == 0, "ReadFileEx inline did NOT call cb synchronously");
    w = SleepEx(2000, TRUE);
    CHECK(w == WAIT_IO_COMPLETION && ex_cb_calls == 1 && ex_cb_err == 0 && ex_cb_bytes == 5 && memcmp(buf, "ready", 5) == 0,
          "ReadFileEx inline APC w=%lu calls=%ld err=%lu bytes=%lu", (unsigned long)w, (long)ex_cb_calls, (unsigned long)ex_cb_err, (unsigned long)ex_cb_bytes);

    /* 3c: WriteFileEx on overlapped socket delivers via APC */
    ex_cb_calls = 0; ex_cb_err = 0xdeadbeef; ex_cb_bytes = 0; ex_cb_ov = NULL;
    OVERLAPPED wov;
    memset(&wov, 0, sizeof wov);
    ok = WriteFileEx((HANDLE)c, "world!", 6, &wov, sock_ex_cb);
    CHECK(ok, "WriteFileEx returned TRUE");
    CHECK(ex_cb_calls == 0, "WriteFileEx did NOT call cb synchronously");
    w = SleepEx(2000, TRUE);
    CHECK(w == WAIT_IO_COMPLETION && ex_cb_calls == 1 && ex_cb_err == 0 && ex_cb_bytes == 6 && ex_cb_ov == &wov,
          "WriteFileEx APC w=%lu calls=%ld err=%lu bytes=%lu", (unsigned long)w, (long)ex_cb_calls, (unsigned long)ex_cb_err, (unsigned long)ex_cb_bytes);
    char r2[16] = { 0 };
    CHECK(recv(s, r2, 6, 0) == 6 && memcmp(r2, "world!", 6) == 0, "WriteFileEx received by peer");

    /* 3d: CancelIo on pending ReadFileEx delivers ERROR_OPERATION_ABORTED via APC */
    ex_cb_calls = 0; ex_cb_err = 0; ex_cb_bytes = 99; ex_cb_ov = NULL;
    memset(&ov, 0, sizeof ov);
    CHECK(ReadFileEx((HANDLE)s, buf, sizeof buf, &ov, sock_ex_cb), "ReadFileEx for cancel");
    CHECK(ex_cb_calls == 0, "ReadFileEx cancel not sync");
    CHECK(CancelIo((HANDLE)s), "CancelIo");
    w = SleepEx(2000, TRUE);
    CHECK(w == WAIT_IO_COMPLETION && ex_cb_calls == 1 && ex_cb_err == ERROR_OPERATION_ABORTED && ex_cb_bytes == 0,
          "ReadFileEx cancelled APC w=%lu calls=%ld err=%lu bytes=%lu", (unsigned long)w, (long)ex_cb_calls, (unsigned long)ex_cb_err, (unsigned long)ex_cb_bytes);

    /* 3e: Immediate failure (unconnected TCP socket) must return FALSE and NEVER invoke callback */
    SOCKET unconn = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ex_cb_calls = 0;
    memset(&ov, 0, sizeof ov);
    ok = ReadFileEx((HANDLE)unconn, buf, sizeof buf, &ov, sock_ex_cb);
    CHECK(!ok, "ReadFileEx unconnected returns FALSE");
    CHECK(ex_cb_calls == 0, "ReadFileEx failure did NOT invoke cb synchronously");
    SleepEx(20, TRUE);
    CHECK(ex_cb_calls == 0, "ReadFileEx failure did NOT queue APC");
    closesocket(unconn);

    /* 3f: Socket bound to IOCP rejects ReadFileEx without invoking cb */
    HANDLE iocp = CreateIoCompletionPort((HANDLE)s, NULL, 1, 0);
    CHECK(iocp != NULL, "bind socket to iocp");
    ex_cb_calls = 0;
    memset(&ov, 0, sizeof ov);
    ok = ReadFileEx((HANDLE)s, buf, sizeof buf, &ov, sock_ex_cb);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "ReadFileEx on IOCP socket fails ERROR_INVALID_PARAMETER");
    CHECK(ex_cb_calls == 0, "ReadFileEx on IOCP socket never invokes cb");
    CloseHandle(iocp);

    closesocket(c);
    closesocket(s);
}

/* ---- 4. WSAAsyncGet* probing & fault-safe async_worker ---- */

static const UINT WM_DNS_DONE = WM_APP + 77;
static volatile LONG dns_got;
static WPARAM dns_wp;
static LPARAM dns_lp;

static LRESULT CALLBACK dns_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DNS_DONE) {
        dns_wp = wp;
        dns_lp = lp;
        InterlockedIncrement(&dns_got);
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static BOOL pump_dns(DWORD ms)
{
    DWORD start = GetTickCount();
    while (!InterlockedCompareExchange(&dns_got, 0, 0) && GetTickCount() - start < ms) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        if (!InterlockedCompareExchange(&dns_got, 0, 0)) Sleep(5);
    }
    return InterlockedCompareExchange(&dns_got, 0, 0) != 0;
}

static void test_wsa_async_get(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = dns_wndproc;
    wc.lpszClassName = "Wave987DnsWnd";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA("Wave987DnsWnd", "", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowA for WSAAsyncGet");

    char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO");
    char *volatile bad = (char *)1;
    DWORD ip4 = htonl(INADDR_LOOPBACK);

    /* A bad output buffer still gives a task handle (Win11 26100, wave_987:412-421: its worker then faults); here
     * every task ends with WSAEFAULT */
    int faults = 0;
    CHECK(WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "localhost", bad, 256) != NULL, "AsyncHostByName bad buf");
    CHECK(WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "localhost", ro, 256) != NULL, "AsyncHostByName RO buf");
    CHECK(WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "localhost", NULL, 256) != NULL, "AsyncHostByName NULL buf len>0");
    CHECK(WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, bad, ro, 0) == NULL && WSAGetLastError() == WSAEFAULT, "AsyncHostByName bad name");
    CHECK(WSAAsyncGetHostByAddr(hwnd, WM_DNS_DONE, (const char *)&ip4, 4, AF_INET, ro, 256) != NULL, "AsyncHostByAddr RO buf");
    CHECK(WSAAsyncGetHostByAddr(hwnd, WM_DNS_DONE, bad, 4, AF_INET, NULL, 0) == NULL && WSAGetLastError() == WSAEFAULT, "AsyncHostByAddr bad addr");
    CHECK(WSAAsyncGetServByName(hwnd, WM_DNS_DONE, "http", "tcp", ro, 256) != NULL, "AsyncServByName RO buf");
    CHECK(WSAAsyncGetServByPort(hwnd, WM_DNS_DONE, htons(80), "tcp", ro, 256) != NULL, "AsyncServByPort RO buf");
    CHECK(WSAAsyncGetProtoByName(hwnd, WM_DNS_DONE, "tcp", ro, 256) != NULL, "AsyncProtoByName RO buf");
    CHECK(WSAAsyncGetProtoByNumber(hwnd, WM_DNS_DONE, 6, ro, 256) != NULL, "AsyncProtoByNumber RO buf");
    for (int i = 0; i < 8; i++) {
        dns_got = 0;
        MSG msg;
        for (int k = 0; k < 600 && !PeekMessageA(&msg, hwnd, WM_DNS_DONE, WM_DNS_DONE, PM_REMOVE); k++) { msg.message = 0; Sleep(5); }
        faults += msg.message == WM_DNS_DONE && WSAGETASYNCERROR(msg.lParam) == WSAEFAULT;
    }
    CHECK(faults == 8, "bad buffers: %d of 8 tasks end with WSAEFAULT", faults);
    VirtualFree(ro, 0, MEM_RELEASE);

    /* NULL buf with buflen == 0 still starts async request and posts WSAENOBUFS */
    dns_got = 0;
    HANDLE ah = WSAAsyncGetProtoByName(hwnd, WM_DNS_DONE, "tcp", NULL, 0);
    CHECK(ah != NULL, "AsyncProtoByName NULL/0 starts");
    CHECK(pump_dns(3000) && dns_wp == (WPARAM)ah && WSAGETASYNCERROR(dns_lp) == WSAENOBUFS && WSAGETASYNCBUFLEN(dns_lp) > 0,
          "AsyncProtoByName NULL/0 -> WSAENOBUFS (err=%d need=%d)", WSAGETASYNCERROR(dns_lp), WSAGETASYNCBUFLEN(dns_lp));

    /* Valid buffer -> check pointers relocated inside guest buffer */
    char hbuf[MAXGETHOSTSTRUCT];
    memset(hbuf, 0, sizeof hbuf);
    dns_got = 0;
    ah = WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "127.0.0.1", hbuf, sizeof hbuf);
    CHECK(ah != NULL, "AsyncHostByName valid");
    CHECK(pump_dns(3000) && dns_wp == (WPARAM)ah && WSAGETASYNCERROR(dns_lp) == 0, "AsyncHostByName completed ok");
    struct hostent *he = (struct hostent *)hbuf;
    CHECK(he->h_name >= hbuf && he->h_name < hbuf + sizeof hbuf && strcmp(he->h_name, "127.0.0.1") == 0,
          "hostent h_name relocated correctly");
    CHECK(he->h_addr_list && he->h_addr_list[0] >= hbuf && he->h_addr_list[0] < hbuf + sizeof hbuf,
          "hostent h_addr_list relocated correctly");

    /* Buffer becomes PAGE_NOACCESS while async_worker runs -> must NOT SIGSEGV */
    for (int i = 0; i < 8; i++) {
        char *pg = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        dns_got = 0;
        ah = WSAAsyncGetHostByName(hwnd, WM_DNS_DONE, "localhost", pg, 4096);
        DWORD oldp = 0;
        VirtualProtect(pg, 4096, PAGE_NOACCESS, &oldp);
        CHECK(ah != NULL && pump_dns(3000), "AsyncHostByName race NOACCESS survived iter=%d", i);
        int aerr = WSAGETASYNCERROR(dns_lp);
        CHECK(aerr == 0 || aerr == WSAEFAULT, "AsyncHostByName race err=%d", aerr);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    DestroyWindow(hwnd);
}

/* ---- 5. Full probing past 1024 bytes & OOM-safe caps ---- */

typedef struct {
    SOCKET Socket;
    PVOID CompletionKey;
    UINT16 EventFilter;
    UINT8 Operation;
    UINT8 TriggerFlags;
    DWORD RegistrationResult;
} TT_SOCK_NOTIFY_REG;

typedef DWORD (WINAPI *pfnProcessSocketNotifications)(HANDLE, UINT32, TT_SOCK_NOTIFY_REG *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

static void test_probe_past_1024(void)
{
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc 2 pages");
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp), "guard page NOACCESS");

    /* 5a: WSAEnumProtocolsW (needs ~2512 bytes): 1500 writable bytes + guard page -> WSAEFAULT */
    {
        DWORD len = 4096;
        WSAPROTOCOL_INFOW *p = (WSAPROTOCOL_INFOW *)(mem + 4096 - 1500);
        int rc = WSAEnumProtocolsW(NULL, p, &len);
        CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "WSAEnumProtocolsW past-1024 fault rc=%d", rc);
    }

    /* 5b: ConnectEx sendbuf past 1024 bytes + huge sendlen */
    {
        struct sockaddr_in la;
        SOCKET ls = make_listener(&la);
        SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in ba = lo_addr(0);
        bind(cs, (struct sockaddr *)&ba, sizeof ba);
        LPFN_CONNECTEX pConnectEx = (LPFN_CONNECTEX)get_ext(cs, (GUID)WSAID_CONNECTEX);
        CHECK(pConnectEx != NULL, "ConnectEx ext");

        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        DWORD sent = 0;
        BOOL ok = pConnectEx(cs, (struct sockaddr *)&la, sizeof la, mem + 4096 - 1500, 2048, &sent, &ov);
        CHECK(!ok && WSAGetLastError() == WSAEFAULT, "ConnectEx sendbuf past-1024 -> WSAEFAULT");

        ok = pConnectEx(cs, (struct sockaddr *)&la, sizeof la, mem, 0x70000000u, &sent, &ov);
        CHECK(!ok && WSAGetLastError() == WSAEFAULT, "ConnectEx huge sendlen -> WSAEFAULT (no OOM abort)");

        closesocket(cs);
        closesocket(ls);
    }

    /* 5c: TransmitPackets element array past 1024 bytes + huge count */
    {
        SOCKET c, s;
        make_tcp_pair(&c, &s);
        LPFN_TRANSMITPACKETS pTP = (LPFN_TRANSMITPACKETS)get_ext(c, (GUID)WSAID_TRANSMITPACKETS);
        CHECK(pTP != NULL, "TransmitPackets ext");

        /* 64 * 24 = 1536 bytes > 1024; 1200 bytes available before guard page */
        TRANSMIT_PACKETS_ELEMENT *els = (TRANSMIT_PACKETS_ELEMENT *)(mem + 4096 - 1200);
        BOOL ok = pTP(c, els, 64, 0, NULL, 0);
        CHECK(!ok && WSAGetLastError() == WSAEFAULT, "TransmitPackets els past-1024 -> WSAEFAULT");

        ok = pTP(c, (TRANSMIT_PACKETS_ELEMENT *)mem, 1000000, 0, NULL, 0);
        CHECK(!ok && WSAGetLastError() == WSAEFAULT, "TransmitPackets huge count -> WSAEFAULT (no OOM abort)");

        /* Memory element pointing past guard page */
        TRANSMIT_PACKETS_ELEMENT bad_el;
        memset(&bad_el, 0, sizeof bad_el);
        bad_el.dwElFlags = TP_ELEMENT_MEMORY;
        bad_el.cLength = 2048;
        bad_el.pBuffer = mem + 4096 - 1500;
        ok = pTP(c, &bad_el, 1, 0, NULL, 0);
        CHECK(!ok && WSAGetLastError() == WSAEFAULT, "TransmitPackets bad pBuffer -> WSAEFAULT");

        closesocket(c);
        closesocket(s);
    }

    /* 5d: ProcessSocketNotifications regs/entries past 1024 bytes */
    {
        HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
        pfnProcessSocketNotifications pPSN = (pfnProcessSocketNotifications)(void *)GetProcAddress(ws2, "ProcessSocketNotifications");
        CHECK(pPSN != NULL, "ProcessSocketNotifications export");
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        UINT32 got = 0;

        /* Win11 26100 (run24 p50_sweep373 q1440.reg.with_count, commits 979e34f16/24232819a):
         * comp_cnt == 0 with non-NULL got_cnt returns WSAEINVAL (10022) before probing regs. */
        DWORD rc = pPSN(iocp, 100, (TT_SOCK_NOTIFY_REG *)(mem + 4096 - 1200), 0, 0, NULL, &got);
        CHECK(rc == WSAEINVAL, "ProcessSocketNotifications comp_cnt=0 got_cnt!=NULL rc=%lu", (unsigned long)rc);

        /* 100 regs * ~24 bytes > 1024; 1200 bytes before guard page (got_cnt=NULL exercises regs probe) */
        rc = pPSN(iocp, 100, (TT_SOCK_NOTIFY_REG *)(mem + 4096 - 1200), 0, 0, NULL, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "ProcessSocketNotifications regs past-1024 rc=%lu", (unsigned long)rc);

        /* 100 entries * ~32 bytes > 1024; 1200 bytes before guard page */
        rc = pPSN(iocp, 0, NULL, 0, 100, (OVERLAPPED_ENTRY *)(mem + 4096 - 1200), &got);
        CHECK(rc == ERROR_INVALID_PARAMETER, "ProcessSocketNotifications entries past-1024 rc=%lu", (unsigned long)rc);

        CloseHandle(iocp);
    }

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ---- 6. WSASendMsg Control.buf probing + wcm_align wrap ---- */

static void test_wsasendmsg_control(void)
{
    SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = lo_addr(0);
    CHECK(bind(rx, (struct sockaddr *)&a, sizeof a) == 0, "bind rx sendmsg");
    int al = sizeof a;
    getsockname(rx, (struct sockaddr *)&a, &al);

    LPFN_WSASENDMSG pWSASendMsg = (LPFN_WSASENDMSG)get_ext(tx, (GUID)WSAID_WSASENDMSG);
    CHECK(pWSASendMsg != NULL, "WSASendMsg ext");

    char payload[] = "hi";
    WSABUF dbuf = { 2, payload };
    DWORD sent = 0;

    /* 6a: Unmapped Control.buf -> WSAEFAULT (no SIGSEGV) */
    WSAMSG m;
    memset(&m, 0, sizeof m);
    m.name = (LPSOCKADDR)&a;
    m.namelen = sizeof a;
    m.lpBuffers = &dbuf;
    m.dwBufferCount = 1;
    m.Control.buf = (char *)1;
    m.Control.len = 24;
    CHECK(pWSASendMsg(tx, &m, 0, &sent, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSASendMsg bad Control.buf -> WSAEFAULT");

    /* 6b: NULL Control.buf with len > 0 -> WSAEFAULT */
    m.Control.buf = NULL;
    m.Control.len = 24;
    CHECK(pWSASendMsg(tx, &m, 0, &sent, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSASendMsg NULL Control.buf len>0 -> WSAEFAULT");

    /* 6c: Control.buf spilling past 1024 bytes into guard page -> WSAEFAULT */
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp);
    m.Control.buf = mem + 4096 - 1200;
    m.Control.len = 2048;
    CHECK(pWSASendMsg(tx, &m, 0, &sent, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSASendMsg Control.buf past-1024 -> WSAEFAULT");

    /* 6d: Control cmsg_len wrap values -> WSAEINVAL (no 32-bit wcm_align infinite loop) */
    char cbuf[64];
    memset(cbuf, 0, sizeof cbuf);
    WSACMSGHDR *ch = (WSACMSGHDR *)cbuf;
    ch->cmsg_len = ~(SIZE_T)0;   /* 0xFFFFFFFF on 32-bit, wraps wcm_align to 0 */
    ch->cmsg_level = IPPROTO_IP;
    ch->cmsg_type = 3;
    m.Control.buf = cbuf;
    m.Control.len = sizeof cbuf;
    CHECK(pWSASendMsg(tx, &m, 0, &sent, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "WSASendMsg cmsg_len=~0 -> WSAEINVAL");

    ch->cmsg_len = (~(SIZE_T)0) - 2;   /* 0xFFFFFFFD on 32-bit */
    CHECK(pWSASendMsg(tx, &m, 0, &sent, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "WSASendMsg cmsg_len=~0-2 -> WSAEINVAL");

    /* 6e: Unaligned valid IP_TOS cmsg at exact buffer end (wcm_align(cl) > end - p) -> succeeds, no overrun/loop */
    memset(cbuf, 0, sizeof cbuf);
    ch->cmsg_len = sizeof(WSACMSGHDR) + 5;
    ch->cmsg_level = IPPROTO_IP;
    ch->cmsg_type = 3;   /* IP_TOS */
    *(int *)(cbuf + sizeof(WSACMSGHDR)) = 0;
    m.Control.buf = cbuf;
    m.Control.len = (ULONG)(sizeof(WSACMSGHDR) + 5);
    CHECK(pWSASendMsg(tx, &m, 0, &sent, NULL, NULL) == 0 && sent == 2,
          "WSASendMsg valid unaligned IP_TOS cmsg succeeds (sent=%lu)", (unsigned long)sent);

    VirtualFree(mem, 0, MEM_RELEASE);
    closesocket(tx);
    closesocket(rx);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_accept_close_stress();
    test_reactor_bad_buffers();
    test_readfileex_writefileex_sock();
    test_wsa_async_get();
    test_probe_past_1024();
    test_wsasendmsg_control();

    WSACleanup();
    if (fails) {
        printf("WAVE_987 FAILED (%d)\n", fails);
        return 1;
    }
    printf("WAVE_987 OK\n");
    return 0;
}
