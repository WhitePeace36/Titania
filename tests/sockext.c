/* Winsock follow-ups: shared socket handles (WSADuplicateSocket in and across processes, last-handle
 * teardown), the network-event model of WSAEventSelect/WSAAsyncSelect (FD_CLOSE at the FIN, events
 * kept across re-selection), select() argument checks. The event sequences follow Wine's
 * dlls/ws2_32/tests/sock.c test_*_events, which run against Windows. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <nspapi.h>
#include <svcguid.h>
#include <ws2spi.h>
#include <mstcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifndef IP_RECVECN
#define IP_RECVECN 50
#endif
#ifndef SO_BSP_STATE
#define SO_BSP_STATE 0x1009
#endif
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (wsa %d, err %lu)\n", __LINE__, #c, WSAGetLastError(), GetLastError()); fails++; } } while (0)

static void tcp_pair(SOCKET *client, SOCKET *server)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l, (struct sockaddr *)&a, sizeof a);
    int n = sizeof a; getsockname(l, (struct sockaddr *)&a, &n);
    listen(l, 1);
    *client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(*client, (struct sockaddr *)&a, sizeof a) == 0);
    *server = accept(l, NULL, NULL);
    CHECK(*server != INVALID_SOCKET);
    closesocket(l);
}
static void close_with_rst(SOCKET s)
{
    struct linger l = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l);
    closesocket(s);
}
static void set_blocking(SOCKET s, BOOL blocking) { u_long v = !blocking; ioctlsocket(s, FIONBIO, &v); }
static int sync_recv(SOCKET s, char *buf, int len)
{
    WSAPOLLFD p = { s, POLLRDNORM, 0 };
    WSAPoll(&p, 1, 1000);
    return recv(s, buf, len, 0);
}

/* ------------------------------------------------------------------ shared handles */

/* closesocket of one handle leaves the socket to the others (bug: it closed the shared fd) */
static void duplicate_in_process(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    WSAPROTOCOL_INFOW info;
    CHECK(WSADuplicateSocketW(c, GetCurrentProcessId(), &info) == 0);
    CHECK(info.iAddressFamily == AF_INET && info.iSocketType == SOCK_STREAM && info.iProtocol == IPPROTO_TCP);
    SOCKET d = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, WSA_FLAG_OVERLAPPED);
    CHECK(d != INVALID_SOCKET && d != c);
    CHECK(closesocket(c) == 0);
    char buf[16];
    CHECK(send(d, "dup", 3, 0) == 3);
    CHECK(recv(s, buf, sizeof buf, 0) == 3 && !memcmp(buf, "dup", 3));
    CHECK(send(c, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);   /* that descriptor is gone */
    /* DuplicateHandle names the same socket, too */
    HANDLE h2 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)d, GetCurrentProcess(), &h2, 0, FALSE, DUPLICATE_SAME_ACCESS));
    CHECK(closesocket(d) == 0);
    CHECK(send((SOCKET)h2, "dh", 2, 0) == 2);
    CHECK(recv(s, buf, sizeof buf, 0) == 2 && !memcmp(buf, "dh", 2));
    /* the last handle ends the connection */
    CHECK(closesocket((SOCKET)h2) == 0);
    DWORD to = 2000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    CHECK(recv(s, buf, sizeof buf, 0) == 0);
    closesocket(s);
    /* failing cases */
    CHECK(WSADuplicateSocketW(s, GetCurrentProcessId(), &info) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    tcp_pair(&c, &s);
    CHECK(WSADuplicateSocketW(c, GetCurrentProcessId(), NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSADuplicateSocketW(c, 0x7FFFFFF0, &info) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    closesocket(c); closesocket(s);
}

/* the child: the WSAPROTOCOL_INFOW arrives on stdin; it sends a greeting over the shared socket */
static int child_main(void)
{
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    WSAPROTOCOL_INFOW info; DWORD got = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &info, sizeof info, &got, NULL) || got != sizeof info) return 2;
    SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
    if (s == INVALID_SOCKET) return 3;
    if (send(s, "child", 5, 0) != 5) return 4;
    closesocket(s);
    return 0;
}
static void duplicate_to_child(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    CHECK(CreatePipe(&rd, &wr, &sa, 0));
    SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0);
    char exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);
    STARTUPINFOA si = { sizeof si }; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = rd; si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE); si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    CloseHandle(rd);
    WSAPROTOCOL_INFOW info;
    CHECK(WSADuplicateSocketW(c, pi.dwProcessId, &info) == 0);
    DWORD n; CHECK(WriteFile(wr, &info, sizeof info, &n, NULL) && n == sizeof info);
    CloseHandle(wr);
    CHECK(closesocket(c) == 0);   /* the child's handle keeps the connection */
    char buf[16];
    DWORD to = 5000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    CHECK(recv(s, buf, sizeof buf, 0) == 5 && !memcmp(buf, "child", 5));
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code = 99; GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0);
    CHECK(recv(s, buf, sizeof buf, 0) == 0);   /* the child's exit closed the last handle */
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    closesocket(s);
}

/* ------------------------------------------------------------------ network events */

static HWND win; static HANDLE event; static BOOL is_message; static SOCKET cur;

static void select_events(SOCKET s, LONG events)
{
    int r = is_message ? WSAAsyncSelect(s, win, WM_USER, events) : WSAEventSelect(s, event, events);
    CHECK(r == 0);
    cur = s;
}
#define check_events(a, b, t) check_events_(__LINE__, a, b, t)
static void check_events_(int line, LONG flag1, LONG flag2, DWORD timeout)
{
    if (is_message) {
        MSG m; LONG want[2] = { flag1, flag2 };
        for (int i = 0; i < 2; i++) {
            if (!want[i]) continue;
            BOOL r = PeekMessageA(&m, win, WM_USER, WM_USER, PM_REMOVE);
            while (!r && !MsgWaitForMultipleObjects(0, NULL, FALSE, timeout, QS_POSTMESSAGE)) r = PeekMessageA(&m, win, WM_USER, WM_USER, PM_REMOVE);
            if (!r) { printf("FAIL line %d (message): no event, wanted %#lx\n", line, want[i]); fails++; return; }
            if (m.wParam != cur || m.lParam != want[i]) { printf("FAIL line %d (message): got %#lx for %#lx, wanted %#lx\n", line, (long)m.lParam, (long)m.wParam, want[i]); fails++; }
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_POSTMESSAGE);
        if (PeekMessageA(&m, win, WM_USER, WM_USER, PM_REMOVE)) { printf("FAIL line %d (message): unexpected %#lx\n", line, (long)m.lParam); fails++; }
        return;
    }
    WSANETWORKEVENTS ne;
    memset(&ne, 0xcc, sizeof ne);
    DWORD w = WaitForSingleObject(event, timeout);
    if ((flag1 | flag2) && w) { printf("FAIL line %d (event): wait timed out\n", line); fails++; }
    if (!(flag1 | flag2) && w != WAIT_TIMEOUT) { printf("FAIL line %d (event): event set\n", line); fails++; }
    if (WSAEnumNetworkEvents(cur, event, &ne)) { printf("FAIL line %d: WSAEnumNetworkEvents %d\n", line, WSAGetLastError()); fails++; return; }
    if (ne.lNetworkEvents != LOWORD(flag1 | flag2)) { printf("FAIL line %d (event): got events %#lx, wanted %#x\n", line, ne.lNetworkEvents, LOWORD(flag1 | flag2)); fails++; }
    for (int i = 0; i < FD_MAX_EVENTS; i++) {
        if ((1 << i) == LOWORD(flag1) && (ne.lNetworkEvents & LOWORD(flag1)) && ne.iErrorCode[i] != HIWORD(flag1)) { printf("FAIL line %d: error %d for event %#x\n", line, ne.iErrorCode[i], 1 << i); fails++; }
        if ((1 << i) == LOWORD(flag2) && (ne.lNetworkEvents & LOWORD(flag2)) && ne.iErrorCode[i] != HIWORD(flag2)) { printf("FAIL line %d: error %d for event %#x\n", line, ne.iErrorCode[i], 1 << i); fails++; }
    }
}

#define ALL_BUT_WRITE (FD_ACCEPT | FD_CLOSE | FD_CONNECT | FD_OOB | FD_READ)
static void close_events(void)
{
    SOCKET c, s; char buf[8];
    /* closesocket(): FD_CLOSE; a new WSAEventSelect does not report it again, WSAAsyncSelect does */
    tcp_pair(&c, &s);
    select_events(s, ALL_BUT_WRITE);
    closesocket(c);
    check_events(FD_CLOSE, 0, 1000);
    check_events(0, 0, 0);
    select_events(s, ALL_BUT_WRITE);
    if (is_message) check_events(FD_CLOSE, 0, 200);
    check_events(0, 0, 0);
    select_events(s, 0);
    select_events(s, ALL_BUT_WRITE);
    if (is_message) check_events(FD_CLOSE, 0, 200);
    check_events(0, 0, 0);
    CHECK(recv(s, buf, 5, 0) == 0);
    check_events(0, 0, 0);
    closesocket(s);

    /* data, then the FIN: FD_CLOSE at once, before the data is read (bug: only after it) */
    tcp_pair(&c, &s);
    select_events(s, ALL_BUT_WRITE);
    CHECK(send(c, "data", 5, 0) == 5);
    check_events(FD_READ, 0, 200);
    closesocket(c);
    check_events(FD_CLOSE, 0, 200);
    CHECK(recv(s, buf, 3, 0) == 3);
    check_events(FD_READ, 0, 200);
    CHECK(recv(s, buf, 5, 0) == 2);
    check_events(0, 0, 0);
    closesocket(s);

    /* data and FIN together, nothing reported yet: FD_READ then FD_CLOSE */
    tcp_pair(&c, &s);
    CHECK(send(c, "data", 5, 0) == 5);
    shutdown(c, SD_SEND);
    Sleep(50);
    select_events(s, ALL_BUT_WRITE);
    if (is_message) check_events(FD_READ, FD_CLOSE, 200);
    else check_events(FD_READ | FD_CLOSE, 0, 200);
    CHECK(recv(s, buf, 8, 0) == 5);
    CHECK(recv(s, buf, 8, 0) == 0);
    check_events(0, 0, 0);
    closesocket(c); closesocket(s);

    /* close, then select; a mask without FD_CLOSE keeps the FIN for a later selection */
    tcp_pair(&c, &s);
    closesocket(c);
    select_events(s, ALL_BUT_WRITE);
    check_events(FD_CLOSE, 0, 200);
    closesocket(s);
    tcp_pair(&c, &s);
    select_events(s, FD_ACCEPT | FD_CONNECT | FD_OOB | FD_READ);
    closesocket(c);
    check_events(0, 0, 200);
    select_events(s, ALL_BUT_WRITE);
    check_events(FD_CLOSE, 0, 200);
    closesocket(s);

    /* a reset: FD_CLOSE with WSAECONNABORTED (Windows; the WSAAsyncSelect page says WSAECONNRESET) */
    tcp_pair(&c, &s);
    select_events(s, ALL_BUT_WRITE);
    close_with_rst(c);
    check_events(MAKELONG(FD_CLOSE, WSAECONNABORTED), 0, 200);
    check_events(0, 0, 0);
    select_events(s, ALL_BUT_WRITE);
    if (is_message) check_events(MAKELONG(FD_CLOSE, WSAECONNABORTED), 0, 200);
    check_events(0, 0, 0);
    closesocket(s);
}

static void read_write_events(void)
{
    SOCKET c, s; char buf[8];
    /* reported events stay reported across re-selection (bug: WSAEventSelect reported them again) */
    tcp_pair(&c, &s);
    set_blocking(c, FALSE);
    select_events(s, ALL_BUT_WRITE);
    check_events(0, 0, 0);
    CHECK(send(c, "data", 5, 0) == 5);
    check_events(FD_READ, 0, 200);
    check_events(0, 0, 0);
    select_events(s, ALL_BUT_WRITE);
    if (is_message) check_events(FD_READ, 0, 200);
    check_events(0, 0, 0);
    select_events(s, 0);
    select_events(s, ALL_BUT_WRITE);
    if (is_message) check_events(FD_READ, 0, 200);
    check_events(0, 0, 0);
    CHECK(recv(s, buf, 2, 0) == 2);
    check_events(FD_READ, 0, 200);
    check_events(0, 0, 0);
    /* a failing recv(-1) re-enables FD_READ on WSAAsyncSelect only (Win11 26100, ws2_32:sock:7266) */
    CHECK(recv(s, buf, -1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    if (is_message) check_events(FD_READ, 0, 200);
    check_events(0, 0, 0);
    CHECK(recv(s, buf, 8, 0) == 3);
    check_events(0, 0, 0);
    /* data that came while nothing was selected */
    select_events(s, 0);
    CHECK(send(c, "data", 5, 0) == 5);
    select_events(s, ALL_BUT_WRITE);
    check_events(FD_READ, 0, 200);
    CHECK(recv(s, buf, 5, 0) == 5);
    closesocket(s); closesocket(c);

    /* FD_WRITE: once, also across re-selection */
    tcp_pair(&c, &s);
    select_events(s, ALL_BUT_WRITE | FD_WRITE);
    check_events(FD_WRITE, 0, 200);
    check_events(0, 0, 0);
    select_events(s, ALL_BUT_WRITE | FD_WRITE);
    if (is_message) check_events(FD_WRITE, 0, 200);
    check_events(0, 0, 0);
    closesocket(s); closesocket(c);

    /* a socket connected before any selection: WSAEventSelect reports FD_CONNECT (and FD_WRITE when
     * selected); WSAAsyncSelect starts over without FD_CONNECT */
    tcp_pair(&c, &s);
    select_events(c, FD_ACCEPT | FD_CONNECT | FD_OOB | FD_READ);
    if (!is_message) check_events(FD_CONNECT, 0, 200);
    check_events(0, 0, 0);
    select_events(c, FD_ACCEPT | FD_CONNECT | FD_OOB | FD_READ | FD_WRITE);
    check_events(FD_WRITE, 0, 200);
    check_events(0, 0, 0);
    closesocket(c); closesocket(s);
}

static void events(void)
{
    WNDCLASSA wc = { 0 }; wc.lpfnWndProc = DefWindowProcA; wc.lpszClassName = "tt_sockext"; wc.hInstance = GetModuleHandleA(NULL);
    RegisterClassA(&wc);
    win = CreateWindowA("tt_sockext", "", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    event = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int m = 0; m < 2; m++) {
        is_message = m;
        int before = fails;
        close_events();
        read_write_events();
        if (fails != before) printf("  (those were with %s)\n", m ? "WSAAsyncSelect" : "WSAEventSelect");
    }
    DestroyWindow(win); CloseHandle(event);
}

/* ------------------------------------------------------------------ select */

static void select_args(void)
{
    fd_set r, w, e; FD_ZERO(&r); FD_ZERO(&w); FD_ZERO(&e);
    struct timeval tv = { 0, 1000 };
    /* no sockets at all: WSAEINVAL, also with a timeout (bug: it slept and returned 0) */
    CHECK(select(0, &r, &w, &e, &tv) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(select(0, NULL, NULL, NULL, &tv) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(select(0, NULL, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    SOCKET c, s; tcp_pair(&c, &s);
    FD_SET(c, &w);
    CHECK(select(0, NULL, &w, NULL, &tv) == 1 && FD_ISSET(c, &w));
    closesocket(c); closesocket(s);
}

/* ------------------------------------------------------------------ extension functions */

static void *ext_fn(SOCKET s, GUID g)
{
    void *fn = NULL; DWORD n = 0;
    if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fn, sizeof fn, &n, NULL, NULL)) return NULL;
    return fn;
}
static HANDLE temp_file(const char *data, DWORD len)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof dir, dir); GetTempFileNameA(dir, "tx", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD n; WriteFile(f, data, len, &n, NULL);
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    return f;
}
static int recv_all(SOCKET s, char *buf, int want)
{
    int got = 0;
    DWORD to = 3000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    while (got < want) { int r = recv(s, buf + got, want - got, 0); if (r <= 0) break; got += r; }
    return got;
}

typedef struct { SOCKET s; char *buf; int want, got; } xmit_drain_ctx;
static DWORD WINAPI xmit_drain_thread(void *arg)
{
    xmit_drain_ctx *x = (xmit_drain_ctx *)arg;
    Sleep(30);
    x->got = recv_all(x->s, x->buf, x->want);
    return 0;
}
typedef struct { HANDLE f; } xmit_close_ctx;
static DWORD WINAPI xmit_close_thread(void *arg)
{
    xmit_close_ctx *x = (xmit_close_ctx *)arg;
    Sleep(10);
    CloseHandle(x->f);
    return 0;
}
/* TransmitFile was "not implemented" (WSAEOPNOTSUPP) */
static void transmit_file(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    LPFN_TRANSMITFILE pTransmitFile = (LPFN_TRANSMITFILE)ext_fn(c, (GUID)WSAID_TRANSMITFILE);
    CHECK(pTransmitFile != NULL);
    if (!pTransmitFile) return;
    static char data[300000];
    for (unsigned i = 0; i < sizeof data; i++) data[i] = (char)(i * 7 + i / 251);
    HANDLE f = temp_file(data, sizeof data);
    char head[] = "head:", tail[] = ":tail";
    TRANSMIT_FILE_BUFFERS tb = { head, 5, tail, 5 };
    static char got[sizeof data + 16];
    /* synchronous: head, the whole file from the file pointer, tail */
    CHECK(pTransmitFile(c, f, 0, 0, NULL, &tb, 0));
    CHECK(recv_all(s, got, sizeof data + 10) == (int)sizeof data + 10);
    CHECK(!memcmp(got, "head:", 5) && !memcmp(got + 5, data, sizeof data) && !memcmp(got + 5 + sizeof data, ":tail", 5));
    CHECK(SetFilePointer(f, 0, NULL, FILE_CURRENT) == 0);   /* the file pointer stays (Win11 26100, sockext:393) */
    /* a byte count, from the file pointer */
    SetFilePointer(f, 100, NULL, FILE_BEGIN);
    CHECK(pTransmitFile(c, f, 50, 0, NULL, NULL, 0));
    CHECK(recv_all(s, got, 50) == 50 && !memcmp(got, data + 100, 50));
    /* overlapped: from the OVERLAPPED's offset, always pending */
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); ov.Offset = 1000;
    CHECK(!pTransmitFile(c, f, 0, 0, &ov, NULL, 0) && WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(recv_all(s, got, sizeof data - 1000) == (int)sizeof data - 1000 && !memcmp(got, data + 1000, sizeof data - 1000));
    DWORD bytes = 0, fl = 0;
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);
    CHECK(WSAGetOverlappedResult(c, &ov, &bytes, FALSE, &fl) && bytes == sizeof data - 1000);
    /* pre-signaled manual-reset event is reset when TransmitFile pends (a connection that takes no more data
     * guarantees pending; small SO_SNDBUF/SO_RCVBUF values do not, they do not cut what a socket takes) */
    {
        SOCKET c2, s2; tcp_pair(&c2, &s2);
        static char pad[65536]; long fill = 0; int k; u_long nbf = 1;
        ioctlsocket(c2, FIONBIO, &nbf);
        while ((k = send(c2, pad, sizeof pad, 0)) > 0) fill += k;
        nbf = 0; ioctlsocket(c2, FIONBIO, &nbf);
        OVERLAPPED ov2 = { 0 }; ov2.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
        SetFilePointer(f, 0, NULL, FILE_BEGIN);   /* offset 0 of a synchronous file handle is its file pointer */
        CHECK(!pTransmitFile(c2, f, 0, 0, &ov2, NULL, 0) && WSAGetLastError() == ERROR_IO_PENDING);
        CHECK(WaitForSingleObject(ov2.hEvent, 0) == WAIT_TIMEOUT);
        while (fill > 0 && (k = recv(s2, pad, fill < (long)sizeof pad ? (int)fill : (int)sizeof pad, 0)) > 0) fill -= k;
        CHECK(fill == 0);
        CHECK(recv_all(s2, got, sizeof data) == (int)sizeof data && !memcmp(got, data, sizeof data));
        CHECK(WaitForSingleObject(ov2.hEvent, 3000) == WAIT_OBJECT_0);
        CHECK(WSAGetOverlappedResult(c2, &ov2, &bytes, FALSE, &fl) && bytes == sizeof data);
        CloseHandle(ov2.hEvent); closesocket(c2); closesocket(s2);
    }
    /* concurrent CloseHandle(file) while synchronous TransmitFile is in flight must keep fd pinned */
    {
        SOCKET c3, s3; tcp_pair(&c3, &s3);
        int sb = 4096;
        setsockopt(c3, SOL_SOCKET, SO_SNDBUF, (char *)&sb, sizeof sb);
        setsockopt(s3, SOL_SOCKET, SO_RCVBUF, (char *)&sb, sizeof sb);
        HANDLE f2 = temp_file(data, sizeof data);
        xmit_drain_ctx dc = { s3, got, (int)sizeof data, 0 };
        xmit_close_ctx cc = { f2 };
        HANDLE td = CreateThread(NULL, 0, xmit_drain_thread, &dc, 0, NULL);
        HANDLE tc = CreateThread(NULL, 0, xmit_close_thread, &cc, 0, NULL);
        CHECK(pTransmitFile(c3, f2, 0, 0, NULL, NULL, 0));
        if (tc) { WaitForSingleObject(tc, 5000); CloseHandle(tc); }
        if (td) { WaitForSingleObject(td, 5000); CloseHandle(td); }
        CHECK(dc.got == (int)sizeof data && !memcmp(got, data, sizeof data));
        closesocket(c3); closesocket(s3);
    }
    /* bad / read-only OVERLAPPED fails with WSAEFAULT without crashing or disturbing socket */
    {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(!pTransmitFile(c, f, 0, 0, (OVERLAPPED *)(ULONG_PTR)1, NULL, 0) && WSAGetLastError() == WSAEFAULT);
        if (ro) {
            CHECK(!pTransmitFile(c, f, 0, 0, (OVERLAPPED *)ro, NULL, 0) && WSAGetLastError() == WSAEFAULT);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
    /* buffers only; TF_DISCONNECT ends the sending side */
    CHECK(pTransmitFile(c, NULL, 0, 0, NULL, &tb, TF_DISCONNECT));
    CHECK(recv_all(s, got, 10) == 10 && !memcmp(got, "head::tail", 10));
    CHECK(recv(s, got, 4, 0) == 0);
    /* failing cases */
    CHECK(!pTransmitFile(INVALID_SOCKET, f, 0, 0, NULL, NULL, 0) && WSAGetLastError() == WSAENOTSOCK);
    SOCKET u = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!pTransmitFile(u, NULL, 0, 0, NULL, NULL, 0) && WSAGetLastError() == WSAENOTCONN);
    closesocket(u);
    u = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!pTransmitFile(u, NULL, 0, 0, NULL, NULL, 0) && WSAGetLastError() == WSAENOTCONN);
    closesocket(u);
    CloseHandle(ov.hEvent); CloseHandle(f);
    closesocket(c); closesocket(s);
}

/* TransmitPackets was missing from SIO_GET_EXTENSION_FUNCTION_POINTER */
static void transmit_packets(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    LPFN_TRANSMITPACKETS pTP = (LPFN_TRANSMITPACKETS)ext_fn(c, (GUID)WSAID_TRANSMITPACKETS);
    CHECK(pTP != NULL);
    if (!pTP) return;
    HANDLE f = temp_file("0123456789", 10);
    TRANSMIT_PACKETS_ELEMENT el[3]; memset(el, 0, sizeof el);
    el[0].dwElFlags = TP_ELEMENT_MEMORY; el[0].cLength = 3; el[0].pBuffer = "abc";
    el[1].dwElFlags = TP_ELEMENT_FILE; el[1].cLength = 4; el[1].nFileOffset.QuadPart = 2; el[1].hFile = f;
    el[2].dwElFlags = TP_ELEMENT_FILE | TP_ELEMENT_EOP; el[2].cLength = 0; el[2].nFileOffset.QuadPart = 8; el[2].hFile = f;
    char got[16];
    CHECK(pTP(c, el, 3, 0, NULL, 0));
    CHECK(recv_all(s, got, 9) == 9 && !memcmp(got, "abc234589", 9));
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!pTP(c, el, 1, 0, &ov, 0) && WSAGetLastError() == ERROR_IO_PENDING);
    DWORD bytes = 0, fl;
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(c, &ov, &bytes, FALSE, &fl) && bytes == 3);
    CHECK(recv_all(s, got, 3) == 3 && !memcmp(got, "abc", 3));
    /* an element that is neither memory nor file; TF_REUSE_SOCKET without TF_DISCONNECT */
    el[0].dwElFlags = 0;
    CHECK(!pTP(c, el, 1, 0, NULL, 0) && WSAGetLastError() == WSAEINVAL);
    el[0].dwElFlags = TP_ELEMENT_MEMORY;
    CHECK(!pTP(c, el, 1, 0, NULL, TF_REUSE_SOCKET) && WSAGetLastError() == WSAEINVAL);
    CHECK(!pTP(c, el, 1, 0, (WSAOVERLAPPED *)(ULONG_PTR)1, 0) && WSAGetLastError() == WSAEFAULT);
    CloseHandle(ov.hEvent); CloseHandle(f);
    closesocket(c); closesocket(s);
}

/* DisconnectEx: WSAENOTCONN unconnected (bug: succeeded), pending with an OVERLAPPED, WSAESHUTDOWN
 * afterwards, TF_REUSE_SOCKET makes the socket usable for AcceptEx again */
static void disconnect_ex(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    LPFN_DISCONNECTEX pDisconnectEx = (LPFN_DISCONNECTEX)ext_fn(c, (GUID)WSAID_DISCONNECTEX);
    LPFN_ACCEPTEX pAcceptEx = (LPFN_ACCEPTEX)ext_fn(c, (GUID)WSAID_ACCEPTEX);
    CHECK(pDisconnectEx && pAcceptEx);
    if (!pDisconnectEx || !pAcceptEx) return;
    SOCKET u = socket(AF_INET, SOCK_STREAM, 0);
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!pDisconnectEx(u, &ov, 0, 0) && WSAGetLastError() == WSAENOTCONN);
    CHECK(!pDisconnectEx(INVALID_SOCKET, &ov, 0, 0) && WSAGetLastError() == WSAENOTSOCK);
    CHECK(!pDisconnectEx(c, &ov, 0, 1) && WSAGetLastError() == WSAEINVAL);
    CHECK(!pDisconnectEx(c, (OVERLAPPED *)(ULONG_PTR)1, 0, 0) && WSAGetLastError() == WSAEFAULT);   /* bad ov before shutdown */
    closesocket(u);
    CHECK(!pDisconnectEx(c, &ov, 0, 0) && WSAGetLastError() == ERROR_IO_PENDING);
    DWORD n = 99;
    CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0 && GetOverlappedResult((HANDLE)c, &ov, &n, FALSE) && n == 0);
    CHECK(send(c, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN);
    char buf[8];
    CHECK(recv(s, buf, sizeof buf, 0) == 0);
    CHECK(send(s, "back", 4, 0) == 4 && recv(c, buf, sizeof buf, 0) == 4);   /* the other direction stays open */
    closesocket(c); closesocket(s);

    /* TF_REUSE_SOCKET: the server side of a connection accepts the next one */
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a);
    int al = sizeof a; getsockname(l, (struct sockaddr *)&a, &al); listen(l, 2);
    c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (struct sockaddr *)&a, sizeof a);
    s = accept(l, NULL, NULL);
    CHECK(pDisconnectEx(s, NULL, TF_REUSE_SOCKET, 0));
    CHECK(recv(c, buf, sizeof buf, 0) == 0);
    closesocket(c);
    char ab[2 * (sizeof(struct sockaddr_in) + 16)];
    DWORD got; ResetEvent(ov.hEvent);
    BOOL ok = pAcceptEx(l, s, ab, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &got, &ov);
    CHECK(!ok && WSAGetLastError() == ERROR_IO_PENDING);
    c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0);
    CHECK(send(c, "again", 5, 0) == 5 && recv(s, buf, sizeof buf, 0) == 5 && !memcmp(buf, "again", 5));
    CloseHandle(ov.hEvent);
    closesocket(c); closesocket(s); closesocket(l);
}

/* WSARecvMsg returned no control data at all; WSASendMsg ignored it */
static void recv_send_msg(void)
{
    SOCKET r = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(r, (struct sockaddr *)&a, sizeof a); int al = sizeof a; getsockname(r, (struct sockaddr *)&a, &al);
    LPFN_WSARECVMSG pRecvMsg = (LPFN_WSARECVMSG)ext_fn(r, (GUID)WSAID_WSARECVMSG);
    LPFN_WSASENDMSG pSendMsg = (LPFN_WSASENDMSG)ext_fn(r, (GUID)WSAID_WSASENDMSG);
    LPFN_WSAPOLL pPoll = (LPFN_WSAPOLL)ext_fn(r, (GUID)WSAID_WSAPOLL);
    CHECK(pRecvMsg && pSendMsg && pPoll);
    if (pPoll) { WSAPOLLFD pf = { t, POLLWRNORM, 0 }; CHECK(pPoll(&pf, 1, 0) == 1 && pf.revents == POLLWRNORM); }
    if (!pRecvMsg || !pSendMsg) return;
    DWORD on = 1;
    CHECK(setsockopt(r, IPPROTO_IP, IP_PKTINFO, (char *)&on, sizeof on) == 0);
    CHECK(setsockopt(r, IPPROTO_IP, IP_RECVECN, (char *)&on, sizeof on) == 0);
    /* the sender sets ECN through a control message */
    char sc[WSA_CMSG_SPACE(sizeof(INT))] = { 0 };
    WSACMSGHDR *h = (WSACMSGHDR *)sc; h->cmsg_len = WSA_CMSG_LEN(sizeof(INT)); h->cmsg_level = IPPROTO_IP; h->cmsg_type = IP_ECN;
    *(INT *)WSA_CMSG_DATA(h) = 1;   /* ECT(1) */
    WSABUF sb = { 5, "hello" };
    WSAMSG sm = { (struct sockaddr *)&a, sizeof a, &sb, 1, { sizeof sc, sc }, 0 };
    DWORD n = 0;
    CHECK(pSendMsg(t, &sm, 0, &n, NULL, NULL) == 0 && n == 5);
    char data[16], ctl[256]; struct sockaddr_in from; WSABUF rb = { sizeof data, data };
    WSAMSG m = { (struct sockaddr *)&from, sizeof from, &rb, 1, { sizeof ctl, ctl }, 0 };
    CHECK(pRecvMsg(r, &m, &n, NULL, NULL) == 0 && n == 5 && !memcmp(data, "hello", 5));
    CHECK(m.dwFlags == 0 && m.namelen == sizeof from && from.sin_family == AF_INET);
    int seen = 0;
    for (WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&m); c; c = WSA_CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
            IN_PKTINFO *pi = (IN_PKTINFO *)WSA_CMSG_DATA(c);
            CHECK(c->cmsg_len == WSA_CMSG_LEN(sizeof *pi) && pi->ipi_addr.s_addr == htonl(INADDR_LOOPBACK) && pi->ipi_ifindex != 0);
            seen |= 1;
        } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_ECN) {
            CHECK(*(INT *)WSA_CMSG_DATA(c) == 1);
            seen |= 2;
        } else seen |= 4;
    }
    CHECK(seen == 3);
    /* control data that does not fit: WSAEMSGSIZE with MSG_CTRUNC */
    CHECK(sendto(t, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == 1);
    m.Control.len = 1; m.dwFlags = 0; m.namelen = sizeof from;
    CHECK(pRecvMsg(r, &m, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE && m.dwFlags == MSG_CTRUNC);
    /* overlapped, with a NULL control buffer: MSG_CTRUNC completes with STATUS_BUFFER_OVERFLOW (WSAEMSGSIZE) */
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    m.Control.buf = NULL; m.Control.len = 0; m.dwFlags = 0; m.namelen = sizeof from;
    int rc = pRecvMsg(r, &m, NULL, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(sendto(t, "later", 5, 0, (struct sockaddr *)&a, sizeof a) == 5);
    DWORD fl = 0;
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 &&
          !WSAGetOverlappedResult(r, &ov, &n, FALSE, &fl) && WSAGetLastError() == WSAEMSGSIZE && n == 5);
    /* no room: Control.len is what the packet info and ECN need (Win11 26100) */
    const ULONG ctl_need = WSA_CMSG_SPACE(sizeof(IN_PKTINFO)) + WSA_CMSG_SPACE(sizeof(INT));
    CHECK(m.dwFlags == MSG_CTRUNC && m.Control.len == ctl_need);
    /* overlapped inline path (data already queued) with too-small control buffer: immediate WSAEMSGSIZE */
    CHECK(sendto(t, "inln", 4, 0, (struct sockaddr *)&a, sizeof a) == 4);
    Sleep(20);
    ResetEvent(ov.hEvent);
    m.Control.buf = NULL; m.Control.len = 0; m.dwFlags = 0; m.namelen = sizeof from; n = 0;
    CHECK(pRecvMsg(r, &m, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE && n == 4);
    CHECK(m.dwFlags == MSG_CTRUNC && m.Control.len == ctl_need);
    /* overlapped with adequate control buffer: succeeds cleanly */
    ResetEvent(ov.hEvent);
    m.Control.buf = ctl; m.Control.len = sizeof ctl; m.dwFlags = 0; m.namelen = sizeof from;
    rc = pRecvMsg(r, &m, NULL, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(sendto(t, "good!", 5, 0, (struct sockaddr *)&a, sizeof a) == 5);
    fl = 0; n = 0;
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 &&
          WSAGetOverlappedResult(r, &ov, &n, FALSE, &fl) && n == 5 && m.dwFlags == 0 && m.Control.len > 0);
    /* failing cases */
    CHECK(pRecvMsg(r, NULL, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    h->cmsg_level = IPPROTO_IP; h->cmsg_type = 1234;
    CHECK(pSendMsg(t, &sm, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CloseHandle(ov.hEvent);
    closesocket(r); closesocket(t);

    /* IPv6 packet info */
    SOCKET r6 = socket(AF_INET6, SOCK_DGRAM, 0), t6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 a6 = { 0 }; a6.sin6_family = AF_INET6; a6.sin6_addr = in6addr_loopback;
    if (bind(r6, (struct sockaddr *)&a6, sizeof a6) == 0) {
        al = sizeof a6; getsockname(r6, (struct sockaddr *)&a6, &al);
        CHECK(setsockopt(r6, IPPROTO_IPV6, IPV6_PKTINFO, (char *)&on, sizeof on) == 0);
        CHECK(setsockopt(r6, IPPROTO_IPV6, IPV6_HOPLIMIT, (char *)&on, sizeof on) == 0);
        CHECK(sendto(t6, "six", 3, 0, (struct sockaddr *)&a6, sizeof a6) == 3);
        struct sockaddr_in6 f6; m.name = (struct sockaddr *)&f6; m.namelen = sizeof f6; m.Control.buf = ctl; m.Control.len = sizeof ctl; m.dwFlags = 0;
        CHECK(pRecvMsg(r6, &m, &n, NULL, NULL) == 0 && n == 3);
        seen = 0;
        for (WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&m); c; c = WSA_CMSG_NXTHDR(&m, c)) {
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) { IN6_PKTINFO *pi = (IN6_PKTINFO *)WSA_CMSG_DATA(c); CHECK(IN6_IS_ADDR_LOOPBACK(&pi->ipi6_addr)); seen |= 1; }
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT) { CHECK(*(INT *)WSA_CMSG_DATA(c) > 0); seen |= 2; }
        }
        CHECK(seen == 3);
    }
    closesocket(r6); closesocket(t6);
}

/* setsockopt claimed success for every option it did not know; several Windows options were missing */
static void socket_options(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    int v = 1, len = sizeof v;
    CHECK(setsockopt(s, SOL_SOCKET, 0x7777, (char *)&v, sizeof v) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(s, 1234, 1, (char *)&v, sizeof v) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);   /* an unknown level (Windows 26100 oracle, Wine sock.c) */
    CHECK(getsockopt(s, IPPROTO_TCP, 0x55, (char *)&v, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, NULL, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    /* SO_EXCLUSIVEADDRUSE and SO_REUSEADDR exclude each other */
    CHECK(setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&v, &len) == 0 && v == 1);
    v = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&v, sizeof v) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    /* SO_DONTLINGER is the inverse of linger's l_onoff */
    struct linger lg = { 1, 7 };
    CHECK(setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg) == 0);
    len = sizeof v;
    CHECK(getsockopt(s, SOL_SOCKET, SO_DONTLINGER, (char *)&v, &len) == 0 && v == 0);
    v = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_DONTLINGER, (char *)&v, sizeof v) == 0);
    len = sizeof lg;
    CHECK(getsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&lg, &len) == 0 && lg.l_onoff == 0 && lg.l_linger == 7);
    /* TCP options */
    v = 5;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, (char *)&v, &len) == 0 && v == 5);
    v = 30;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, (char *)&v, sizeof v) == 0);
    len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, (char *)&v, &len) == 0 && v == 30);
    v = 9;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == 9);
    /* TCP_MAXRT is a DWORD of seconds: values past INT_MAX ms clamp (bug: v * 1000 wrapped
       negative for v > 2147483 and setsockopt failed with WSAEINVAL) */
    v = 2147484;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == 2147483);
    v = 0x7FFFFFFF;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    v = (int)0xFFFFFFFE;   /* DWORD 4294967294 s */
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == 2147483);
    v = -1;   /* never time out */
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == -1);
    v = 0;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    v = 1; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == -1);
    v = (int)0x80000000;   /* TCP_MAXRTMS: DWORD ms past INT_MAX clamps too */
    CHECK(setsockopt(s, IPPROTO_TCP, 14 /* TCP_MAXRTMS */, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, 14, (char *)&v, &len) == 0 && v == 0x7FFFFFFF);
    v = 1500;
    CHECK(setsockopt(s, IPPROTO_TCP, 14, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, 14, (char *)&v, &len) == 0 && v == 1500);
    v = 0xFFFF;
    CHECK(setsockopt(s, IPPROTO_TCP, 14, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, 14, (char *)&v, &len) == 0 && v == 0xFFFF);
    v = 1;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_TIMESTAMPS, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_TIMESTAMPS, (char *)&v, &len) == 0 && v == 1);
    /* IP_DONTFRAGMENT does not overwrite IP_MTU_DISCOVER (stays IP_PMTUDISC_NOT_SET=0 on Win11 26100, ws2_32:sock:13809) */
    v = 1;
    CHECK(setsockopt(u, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(u, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, &len) == 0 && v == 1);
    len = sizeof v;
    CHECK(getsockopt(u, IPPROTO_IP, IP_MTU_DISCOVER, (char *)&v, &len) == 0 && v == 0);
    /* IP_DONTFRAGMENT = 0 must map to host IP_PMTUDISC_DONT (DF=0), leaving IP_MTU_DISCOVER unset (0) */
    v = 0;
    CHECK(setsockopt(u, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, sizeof v) == 0);
    v = 99; len = sizeof v;
    CHECK(getsockopt(u, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, &len) == 0 && v == 0);
    len = sizeof v;
    CHECK(getsockopt(u, IPPROTO_IP, IP_MTU_DISCOVER, (char *)&v, &len) == 0 && v == 0);
    v = IP_PMTUDISC_DONT;   /* refused once IP_DONTFRAGMENT was set (Win11 26100, wave_1279:157) */
    CHECK(setsockopt(u, IPPROTO_IP, IP_MTU_DISCOVER, (char *)&v, sizeof v) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    len = sizeof v;
    CHECK(getsockopt(u, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, &len) == 0 && v == 0);
    v = 9;
    CHECK(setsockopt(u, IPPROTO_IP, IP_MTU_DISCOVER, (char *)&v, sizeof v) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    /* IPv6 IPV6_DONTFRAG round-trip */
    {
        SOCKET u6 = socket(AF_INET6, SOCK_DGRAM, 0);
        if (u6 != INVALID_SOCKET) {
            v = 1;
            CHECK(setsockopt(u6, IPPROTO_IPV6, 14 /* IPV6_DONTFRAG */, (char *)&v, sizeof v) == 0);
            v = 0; len = sizeof v;
            CHECK(getsockopt(u6, IPPROTO_IPV6, 14, (char *)&v, &len) == 0 && v == 1);
            v = 0;
            CHECK(setsockopt(u6, IPPROTO_IPV6, 14, (char *)&v, sizeof v) == 0);
            v = 99; len = sizeof v;
            CHECK(getsockopt(u6, IPPROTO_IPV6, 14, (char *)&v, &len) == 0 && v == 0);
            closesocket(u6);
        }
    }
    /* IP_RECVECN reads back */
    v = 1;
    CHECK(setsockopt(u, IPPROTO_IP, IP_RECVECN, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(u, IPPROTO_IP, IP_RECVECN, (char *)&v, &len) == 0 && v == 1);
    /* SO_BSP_STATE: the local and remote addresses */
    SOCKET c, p; tcp_pair(&c, &p);
    char bsp[sizeof(CSADDR_INFO) + 2 * sizeof(struct sockaddr_in)]; len = sizeof bsp;
    CHECK(getsockopt(c, SOL_SOCKET, SO_BSP_STATE, bsp, &len) == 0);
    CSADDR_INFO *ci = (CSADDR_INFO *)bsp;
    struct sockaddr_in pa; int pl = sizeof pa; getpeername(c, (struct sockaddr *)&pa, &pl);
    CHECK(ci->iSocketType == SOCK_STREAM && ci->iProtocol == IPPROTO_TCP && ci->RemoteAddr.iSockaddrLength == sizeof pa);
    CHECK(ci->RemoteAddr.lpSockaddr && ((struct sockaddr_in *)ci->RemoteAddr.lpSockaddr)->sin_port == pa.sin_port);
    len = 8;
    CHECK(getsockopt(c, SOL_SOCKET, SO_BSP_STATE, bsp, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    closesocket(c); closesocket(p); closesocket(s); closesocket(u);
}

/* ------------------------------------------------------------------ Winsock 1.1 blocking hooks */

static int hook_calls, hook_cancel_at; static BOOL hook_saw_blocking; static int hook_inner_err; static SOCKET hook_other;
static BOOL WINAPI test_hook(void)
{
    hook_calls++;
    if (WSAIsBlocking()) hook_saw_blocking = TRUE;
    if (hook_calls == 1) { char b; hook_inner_err = recv(hook_other, &b, 1, 0) == SOCKET_ERROR ? WSAGetLastError() : 0; }
    if (hook_cancel_at && hook_calls == hook_cancel_at) CHECK(WSACancelBlockingCall() == 0);
    return FALSE;
}
static DWORD WINAPI late_sender(void *p) { Sleep(100); send((SOCKET)p, "late", 4, 0); return 0; }
/* the hook was stored but never run; WSAIsBlocking was always FALSE, WSACancelBlockingCall always failed */
static void blocking_hooks(void)
{
    WSADATA d;
    CHECK(WSAStartup(MAKEWORD(1, 1), &d) == 0);
    SOCKET c, s; tcp_pair(&c, &s);
    hook_other = s;
    CHECK(WSASetBlockingHook((FARPROC)test_hook) != NULL);
    /* the hook cancels the call: WSAEINTR; Winsock calls inside it fail with WSAEINPROGRESS */
    hook_calls = 0; hook_cancel_at = 3; hook_saw_blocking = FALSE; hook_inner_err = 0;
    char buf[8];
    CHECK(recv(c, buf, sizeof buf, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINTR);
    CHECK(hook_calls == 3 && hook_saw_blocking && hook_inner_err == WSAEINPROGRESS);
    CHECK(!WSAIsBlocking());
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);   /* nothing blocks now */
    /* the call completes normally while the hook runs */
    hook_calls = 0; hook_cancel_at = 0;
    HANDLE t = CreateThread(NULL, 0, late_sender, (void *)s, 0, NULL);
    CHECK(recv(c, buf, sizeof buf, 0) == 4 && !memcmp(buf, "late", 4));
    CHECK(hook_calls > 1);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    /* unhooked: no more calls */
    CHECK(WSAUnhookBlockingHook() == 0);
    hook_calls = 0;
    t = CreateThread(NULL, 0, late_sender, (void *)s, 0, NULL);
    CHECK(recv(c, buf, sizeof buf, 0) == 4 && hook_calls == 0);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    closesocket(c); closesocket(s);
    WSACleanup();
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0);
    /* the process keeps the lowest version asked for while Winsock is started (main's 2.2 is): the 1.x functions stay
     * (Win11 26100, ReactOS WSAStartup apitest: 1.1 then 2.2 keeps them) */
    CHECK(WSACancelBlockingCall() == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
}

/* ------------------------------------------------------------------ WsControl, GetAddressByName */

typedef struct { ULONG entity, instance, cls, type, id; } TDI_ID;
/* WsControl answered every query with ERROR_NOT_SUPPORTED */
static void ws_control(void)
{
    HMODULE w = LoadLibraryA("wsock32.dll");
    DWORD (WINAPI *pWsControl)(DWORD, DWORD, void *, DWORD *, void *, DWORD *) = (void *)GetProcAddress(w, "WsControl");
    CHECK(pWsControl != NULL);
    if (!pWsControl) return;
    struct { TDI_ID id; ULONG_PTR ctx[16 / sizeof(ULONG_PTR)]; } req = { { 0, 0, 0x100, 0x100, 0 }, { 0 } };
    DWORD rl = sizeof req;
    ULONG ents[256]; DWORD el = sizeof ents;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, ents, &el) == 0 && el > 0 && el % 8 == 0);
    ULONG lo_if = 0; int tcp = 0;
    for (DWORD i = 0; i < el / 8; i++) {
        if (ents[2 * i] == 0x400) tcp = 1;
        if (ents[2 * i] == 0x200 && !lo_if) {
            /* the first interface: its type, then its MIB row */
            req.id.entity = 0x200; req.id.instance = ents[2 * i + 1]; req.id.id = 1; req.id.cls = 0x100;
            ULONG type = 0; DWORD tl = sizeof type;
            CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, &type, &tl) == 0 && type == 0x202 && tl == 4);
            req.id.cls = 0x200;
            BYTE row[400]; DWORD rowl = sizeof row;
            CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, row, &rowl) == 0 && rowl >= 92 && *(ULONG *)row == ents[2 * i + 1]);
            lo_if = ents[2 * i + 1];
        }
    }
    CHECK(tcp && lo_if);
    /* IP statistics, then the address table */
    req.id.entity = 0x301; req.id.instance = 0; req.id.id = 1; req.id.cls = 0x200;
    MIB_IPSTATS st; DWORD sl = sizeof st;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, &st, &sl) == 0 && sl == sizeof st && st.dwDefaultTTL > 0);
    sl = 8;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, &st, &sl) == ERROR_LOCK_VIOLATION);
    req.id.id = 0x102;
    MIB_IPADDRROW ar[32]; DWORD al = sizeof ar;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, ar, &al) == 0 && al >= sizeof ar[0] && al % sizeof ar[0] == 0);
    int lo = 0;
    for (DWORD i = 0; i < al / sizeof ar[0]; i++) if (ar[i].dwAddr == htonl(INADDR_LOOPBACK)) lo = 1;
    CHECK(lo);
    /* failing cases */
    DWORD small = 8;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &small, ar, &al) == ERROR_INVALID_ACCESS);
    req.id.type = 0x200;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, ar, &al) == ERROR_INVALID_PARAMETER);
    req.id.type = 0x100; req.id.cls = 0x300;
    CHECK(pWsControl(IPPROTO_TCP, 0, &req, &rl, ar, &al) == ERROR_BAD_ENVIRONMENT);
}

/* GetAddressByName returned IPv4 addresses only */
static void address_by_name(void)
{
    HMODULE m = LoadLibraryA("mswsock.dll");
    INT (WINAPI *pGetAddressByNameA)(DWORD, GUID *, char *, int *, DWORD, void *, void *, DWORD *, char *, DWORD *) = (void *)GetProcAddress(m, "GetAddressByNameA");
    CHECK(pGetAddressByNameA != NULL);
    if (!pGetAddressByNameA) return;
    GUID tcp443 = SVCID_TCP(443);
    char buf[1024]; DWORD len = sizeof buf;
    CHECK(pGetAddressByNameA(NS_DEFAULT, &tcp443, "::1", NULL, 0, NULL, buf, &len, NULL, NULL) == 1);
    CSADDR_INFO *ci = (CSADDR_INFO *)buf;
    CHECK(ci->RemoteAddr.iSockaddrLength == sizeof(struct sockaddr_in6) && ci->LocalAddr.iSockaddrLength == sizeof(struct sockaddr_in6));
    struct sockaddr_in6 *r = (struct sockaddr_in6 *)ci->RemoteAddr.lpSockaddr;
    CHECK(r->sin6_family == AF_INET6 && r->sin6_port == htons(443) && IN6_IS_ADDR_LOOPBACK(&r->sin6_addr));
    CHECK(ci->LocalAddr.lpSockaddr->sa_family == AF_INET6 && ci->iSocketType == SOCK_STREAM);
    /* RES_SERVICE: the any-addresses of both families to bind */
    len = sizeof buf;
    CHECK(pGetAddressByNameA(NS_DEFAULT, &tcp443, NULL, NULL, RES_SERVICE, NULL, buf, &len, NULL, NULL) == 2);
    CHECK(ci[0].LocalAddr.lpSockaddr->sa_family == AF_INET && ci[1].LocalAddr.lpSockaddr->sa_family == AF_INET6);
    CHECK(((struct sockaddr_in6 *)ci[1].LocalAddr.lpSockaddr)->sin6_port == htons(443));
    len = 4;
    CHECK(pGetAddressByNameA(NS_DEFAULT, &tcp443, "::1", NULL, 0, NULL, buf, &len, NULL, NULL) == SOCKET_ERROR && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(CSADDR_INFO) + 2 * sizeof(struct sockaddr_in6));
}

/* ------------------------------------------------------------------ name-space providers and the remaining exports */

/* WSALookupServiceBegin failed for every query (no providers) */
static void lookup_service(void)
{
    DWORD len = 0;
    CHECK(WSAEnumNameSpaceProvidersW(&len, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len > 2 * sizeof(WSANAMESPACE_INFOW));
    WSANAMESPACE_INFOW *ns = (WSANAMESPACE_INFOW *)malloc(len);
    CHECK(WSAEnumNameSpaceProvidersW(&len, ns) == 2);
    CHECK(ns[0].dwNameSpace == NS_DNS && ns[0].fActive && !wcscmp(ns[0].lpszIdentifier, L"Tcpip") && ns[1].dwNameSpace == NS_NLA);
    free(ns);
    /* a host name through NS_DNS: one result with the addresses and a hostent blob */
    GUID host = SVCID_INET_HOSTADDRBYNAME;
    WSAQUERYSETW q = { 0 }; q.dwSize = sizeof q; q.lpszServiceInstanceName = (LPWSTR)L"localhost"; q.lpServiceClassId = &host; q.dwNameSpace = NS_DNS;
    HANDLE h = NULL;
    CHECK(WSALookupServiceBeginW(&q, LUP_RETURN_NAME | LUP_RETURN_ADDR | LUP_RETURN_BLOB, &h) == 0 && h);
    char buf[4096]; WSAQUERYSETW *r = (WSAQUERYSETW *)buf;
    len = 8;
    CHECK(WSALookupServiceNextW(h, 0, &len, r) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len > sizeof q);
    len = sizeof buf;
    CHECK(WSALookupServiceNextW(h, 0, &len, r) == 0);
    CHECK(r->dwNameSpace == NS_DNS && r->lpszServiceInstanceName && r->dwNumberOfCsAddrs >= 1 && r->lpcsaBuffer && r->lpBlob && r->lpBlob->cbSize > sizeof(struct hostent));
    int lo = 0;
    for (DWORD i = 0; i < r->dwNumberOfCsAddrs; i++) {
        struct sockaddr *sa = r->lpcsaBuffer[i].RemoteAddr.lpSockaddr;
        if (sa->sa_family == AF_INET && ((struct sockaddr_in *)sa)->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) lo = 1;
    }
    CHECK(lo);
    struct hostent *he = (struct hostent *)r->lpBlob->pBlobData;   /* offsets, not pointers */
    CHECK(he->h_addrtype == AF_INET && he->h_length == 4);
    len = sizeof buf;
    CHECK(WSALookupServiceNextW(h, 0, &len, r) == SOCKET_ERROR && WSAGetLastError() == WSA_E_NO_MORE);
    CHECK(WSALookupServiceEnd(h) == 0);
    CHECK(WSALookupServiceEnd(h) == SOCKET_ERROR && WSAGetLastError() == WSA_INVALID_HANDLE);
    /* ANSI */
    WSAQUERYSETA qa = { 0 }; qa.dwSize = sizeof qa; qa.lpszServiceInstanceName = (LPSTR)"127.0.0.1"; qa.lpServiceClassId = &host;
    CHECK(WSALookupServiceBeginA(&qa, LUP_RETURN_NAME, &h) == 0);
    len = sizeof buf;
    CHECK(WSALookupServiceNextA(h, 0, &len, (WSAQUERYSETA *)buf) == 0 && ((WSAQUERYSETA *)buf)->lpszServiceInstanceName);
    WSALookupServiceEnd(h);
    /* NLA: the networks */
    GUID nla = NLA_SERVICE_CLASS_GUID;
    q.lpszServiceInstanceName = NULL; q.lpServiceClassId = &nla; q.dwNameSpace = NS_NLA;
    CHECK(WSALookupServiceBeginW(&q, LUP_RETURN_ALL, &h) == 0);
    int nets = 0;
    for (;;) {
        len = sizeof buf;
        if (WSALookupServiceNextW(h, 0, &len, r)) { CHECK(WSAGetLastError() == WSA_E_NO_MORE); break; }
        nets++;
        CHECK(r->lpBlob && ((PNLA_BLOB)r->lpBlob->pBlobData)->header.type == NLA_INTERFACE);
    }
    WSALookupServiceEnd(h);
    (void)nets;
    /* failing cases */
    GUID other = { 0x12345678 };
    q.lpServiceClassId = &other;
    CHECK(WSALookupServiceBeginW(&q, 0, &h) == SOCKET_ERROR && WSAGetLastError() == WSASERVICE_NOT_FOUND);
    q.dwSize = 0;
    CHECK(WSALookupServiceBeginW(&q, 0, &h) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(WSALookupServiceBeginW(NULL, 0, &h) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSALookupServiceEnd(NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_INVALID_HANDLE);
    /* no class: the network list, as Windows answers it */
    q.dwSize = sizeof q; q.lpServiceClassId = NULL; q.dwNameSpace = 0;
    CHECK(WSALookupServiceBeginW(&q, LUP_RETURN_ALL | LUP_DEEP, &h) == 0);
    WSALookupServiceEnd(h);
    q.lpServiceClassId = &host; q.dwNameSpace = NS_DNS; q.lpszServiceInstanceName = (LPWSTR)L"no-such-host.invalid";
    CHECK(WSALookupServiceBeginW(&q, 0, &h) == SOCKET_ERROR && WSAGetLastError() == WSAHOST_NOT_FOUND);
    CHECK(WSALookupServiceNextW((HANDLE)0x1234, 0, &len, r) == SOCKET_ERROR && WSAGetLastError() == WSA_INVALID_HANDLE);
}

static void catalogue_admin(void)
{
    /* the catalogue is fixed: installing providers is refused like for a non-administrator */
    GUID id = { 0x11111111 }; int err = 0;
    WSAPROTOCOL_INFOW pi; memset(&pi, 0, sizeof pi);
    CHECK(WSCInstallProvider(&id, L"x.dll", &pi, 1, &err) == SOCKET_ERROR && err == WSAEACCES);
    CHECK(WSCDeinstallProvider(&id, &err) == SOCKET_ERROR && err == WSAEACCES);
    DWORD cat = 99;
    CHECK(WSCGetApplicationCategory(L"C:\\app.exe", 10, NULL, 0, &cat, &err) == 0 && cat == 0);
    GUID msafd = { 0xE70F1AA0, 0xAB8B, 0x11CF, { 0x8C, 0xA3, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92 } };
    DWORD lsp = 99; size_t sz = sizeof lsp;
    CHECK(WSCGetProviderInfo(&msafd, ProviderInfoLspCategories, (PBYTE)&lsp, &sz, 0, &err) == 0 && lsp == 0);
    CHECK(WSCGetProviderInfo(&id, ProviderInfoLspCategories, (PBYTE)&lsp, &sz, 0, &err) == SOCKET_ERROR && err == WSANO_RECOVERY);
    /* service classes */
    GUID tcp80 = SVCID_TCP(80); WCHAR name[64]; DWORD nl = sizeof name;
    CHECK(WSAGetServiceClassNameByClassIdW(&tcp80, name, &nl) == 0 && !wcscmp(name, L"http"));
    nl = 2;
    CHECK(WSAGetServiceClassNameByClassIdW(&tcp80, name, &nl) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && nl == 10);
    /* Win11 26100 (S148-RP-33): unknown service-class GUID fails WSAEHOSTUNREACH (10065). */
    CHECK(WSAGetServiceClassNameByClassIdW(&id, name, &nl) == SOCKET_ERROR && WSAGetLastError() == WSAEHOSTUNREACH);
    /* WSAProviderConfigChange: a handle, then a change that stays pending */
    HANDLE ch = NULL; WSAOVERLAPPED ov = { 0 };
    CHECK(WSAProviderConfigChange(&ch, NULL, NULL) == 0 && ch);
    CHECK(WSAProviderConfigChange(&ch, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CloseHandle(ch);
    /* WPUCompleteOverlappedRequest completes an operation on a socket's port */
    SOCKET c, s; tcp_pair(&c, &s);
    HANDLE port = CreateIoCompletionPort((HANDLE)c, NULL, 77, 0);
    WSAOVERLAPPED wov = { 0 };
    CHECK(WPUCompleteOverlappedRequest(c, &wov, 0, 42, &err) == 0);
    DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *got = NULL;
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &got, 2000) && got == (OVERLAPPED *)&wov && bytes == 42 && key == 77);
    CHECK(WPUCompleteOverlappedRequest(INVALID_SOCKET, &wov, 0, 1, &err) == SOCKET_ERROR && err == WSAENOTSOCK);
    CloseHandle(port);
    /* WSAJoinLeaf: multicast membership on a UDP socket; TCP has no multipoint */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in g = { 0 }; g.sin_family = AF_INET; g.sin_addr.s_addr = inet_addr("239.255.12.34"); g.sin_port = htons(5000);
    struct sockaddr_in any = { 0 }; any.sin_family = AF_INET; any.sin_port = 0; bind(u, (struct sockaddr *)&any, sizeof any);
    SOCKET leaf = WSAJoinLeaf(u, (struct sockaddr *)&g, sizeof g, NULL, NULL, NULL, NULL, JL_RECEIVER_ONLY);
    CHECK(leaf == u || leaf == INVALID_SOCKET);   /* INVALID_SOCKET: no multicast route on the machine */
    CHECK(WSAJoinLeaf(c, (struct sockaddr *)&g, sizeof g, NULL, NULL, NULL, NULL, JL_BOTH) == INVALID_SOCKET && WSAGetLastError() == WSAEOPNOTSUPP);
    struct sockaddr_in uni = g; uni.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(WSAJoinLeaf(u, (struct sockaddr *)&uni, sizeof uni, NULL, NULL, NULL, NULL, JL_BOTH) == INVALID_SOCKET && WSAGetLastError() == WSAEADDRNOTAVAIL);
    closesocket(u); closesocket(c); closesocket(s);
}

/* ------------------------------------------------------------------ WSAIoctl codes, GetAddrInfoEx */

static int ioctl_apc_calls; static DWORD ioctl_apc_err, ioctl_apc_size;
static void CALLBACK ioctl_apc(DWORD err, DWORD size, LPWSAOVERLAPPED ov, DWORD flags) { (void)ov; (void)flags; ioctl_apc_calls++; ioctl_apc_err = err; ioctl_apc_size = size; }
/* argument sizes and counts as Windows checks them (Wine's ws2_32 tests, checked on Windows) */
static void ioctl_sizes(SOCKET u, SOCKET c)
{
    DWORD n; ULONG val;
    /* FIONREAD/SIOCATMARK: a short output fails before the driver, the count untouched (bug: set to 0) */
    n = 0xdeadbeef; CHECK(WSAIoctl(c, FIONREAD, NULL, 0, &val, sizeof val - 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(WSAIoctl(c, SIOCATMARK, NULL, 0, &val, sizeof val - 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(WSAIoctl(c, FIONREAD, NULL, 0, NULL, 4, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == 0xdeadbeef);
    CHECK(WSAIoctl(c, FIONREAD, NULL, 0, &val, sizeof val, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    n = 0xdeadbeef; val = 7; CHECK(WSAIoctl(c, FIONREAD, NULL, 0, &val, sizeof val, &n, NULL, NULL) == 0 && n == sizeof val && val == 0);
    /* FIONBIO: the input is a ULONG; a longer one is fine, a shorter one WSAEFAULT; no output, a count of 0 */
    val = 0;
    CHECK(WSAIoctl(u, FIONBIO, &val, 3, NULL, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSAIoctl(u, FIONBIO, NULL, 4, NULL, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    ULONGLONG big = 0; n = 0xdeadbeef;
    CHECK(WSAIoctl(u, FIONBIO, &big, sizeof big, NULL, 0, &n, NULL, NULL) == 0 && n == 0);
    /* SIO_KEEPALIVE_VALS: 12 bytes in */
    struct tcp_keepalive ka = { 1, 30000, 1000 };
    n = 0xdeadbeef; CHECK(WSAIoctl(c, SIO_KEEPALIVE_VALS, &ka, 0, NULL, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == 0);
    n = 0xdeadbeef; CHECK(WSAIoctl(c, SIO_KEEPALIVE_VALS, NULL, sizeof ka, NULL, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == 0);
    n = 0xdeadbeef; CHECK(WSAIoctl(c, SIO_KEEPALIVE_VALS, &ka, sizeof ka, NULL, 0, &n, NULL, NULL) == 0 && n == 0);
    CHECK(WSAIoctl(c, SIO_KEEPALIVE_VALS, &ka, sizeof ka, NULL, 0, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    /* SIO_GET_EXTENSION_FUNCTION_POINTER: an unknown GUID is WSAEINVAL with the count untouched; a short output WSAEFAULT */
    GUID bogus = { 0xdeadbeef, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } }, acc = WSAID_ACCEPTEX; void *fn = NULL;
    n = 0xdeadbeef; CHECK(WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &bogus, sizeof bogus, &fn, sizeof fn, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0xdeadbeef);
    CHECK(WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &acc, sizeof acc, &fn, sizeof fn - 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &acc, sizeof acc - 1, &fn, sizeof fn, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    n = 0; CHECK(WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &acc, sizeof acc, &fn, sizeof fn, &n, NULL, NULL) == 0 && n == sizeof fn && fn);
    /* SIO_IDEAL_SEND_BACKLOG_QUERY: a connected stream socket only (bug: 64 KiB for any socket) */
    SOCKET t = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(WSAIoctl(t, SIO_IDEAL_SEND_BACKLOG_QUERY, NULL, 0, &val, sizeof val, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN);
    closesocket(t);
    CHECK(WSAIoctl(u, SIO_IDEAL_SEND_BACKLOG_QUERY, NULL, 0, &val, sizeof val, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    val = 0; CHECK(WSAIoctl(c, SIO_IDEAL_SEND_BACKLOG_QUERY, NULL, 0, &val, sizeof val, &n, NULL, NULL) == 0 && val == 0x10000 && n == 4);
    /* SIO_ADDRESS_LIST_QUERY: the size needed with WSAEFAULT; a buffer shorter than the count WSAEINVAL and 0 */
    char buf[4096]; DWORD need = 0;
    CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, NULL, 0, &need, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && need >= sizeof(void *));
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof(void *) - 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == need);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, NULL, sizeof buf, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == need);
    if (need > sizeof(void *)) {   /* addresses: a buffer for the header alone is short, nothing written */
        memset(buf, 0xcc, sizeof buf); n = 0xdeadbeef;
        CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof(void *), &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == need && *(DWORD *)buf == 0xcccccccc);
    }
    n = 0; CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof buf, &n, NULL, NULL) == 0 && n == need);
    /* SIO_ROUTING_INTERFACE_QUERY: no or a short address WSAEINVAL, family 0 WSAEAFNOSUPPORT, the unspecified address
     * WSAEINVAL, no output WSAEFAULT, all with the count untouched; a short output WSAEFAULT with the size (bug:
     * WSAEFAULT for all of them, 0.0.0.0 routed to the loopback) */
    struct sockaddr_in in = { 0 }, out;
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in - 1, &out, sizeof out, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, NULL, sizeof in, &out, sizeof out, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in, &out, sizeof out, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEAFNOSUPPORT && n == 0xdeadbeef);
    in.sin_family = AF_INET;
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in, &out, sizeof out, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0xdeadbeef);
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in, NULL, sizeof out, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in, &out, sizeof out - 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == sizeof out);
    CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in, &out, sizeof out, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    n = 0; memset(&out, 0, sizeof out);
    CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in, sizeof in, &out, sizeof out, &n, NULL, NULL) == 0 && n == sizeof out && out.sin_family == AF_INET && out.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    struct sockaddr_in6 in6 = { 0 }, out6; in6.sin6_family = AF_INET6;   /* :: has no route either */
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in6, sizeof in6, &out6, sizeof out6, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(WSAIoctl(u, SIO_ROUTING_INTERFACE_QUERY, &in6, sizeof in, &out6, sizeof out6, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    /* an unknown code: WSAEOPNOTSUPP at once with a count of 0; with an OVERLAPPED pending, then STATUS_NOT_SUPPORTED
     * to the port, or WSAEOPNOTSUPP to the completion routine, the count untouched (bug: failed at once) */
    static const DWORD codes[] = { 0xdeadbeef, FIOASYNC, 0x667e, SIO_FLUSH };
    HANDLE port = CreateIoCompletionPort((HANDLE)u, NULL, 123, 0);
    CHECK(port != NULL);
    for (int i = 0; i < 4; i++) {
        WSAOVERLAPPED ov = { 0 }; ULONG_PTR key = 0; OVERLAPPED *po = NULL;
        n = 0xdeadbeef; CHECK(WSAIoctl(u, codes[i], NULL, 0, NULL, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP && n == 0);
        CHECK(WSAIoctl(u, codes[i], NULL, 0, NULL, 0, NULL, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
        n = 0xdeadbeef; CHECK(WSAIoctl(u, codes[i], NULL, 0, NULL, 0, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING && n == 0xdeadbeef);
        n = 0xdeadbeef;
        CHECK(!GetQueuedCompletionStatus(port, &n, &key, &po, 1000) && GetLastError() == ERROR_NOT_SUPPORTED && n == 0 && key == 123 && po == (OVERLAPPED *)&ov);
        CHECK(ov.Internal == (ULONG_PTR)0xC00000BB && ov.InternalHigh == 0);
        ioctl_apc_calls = 0; ioctl_apc_err = 0; ioctl_apc_size = 0xdeadbeef;
        n = 0xdeadbeef; CHECK(WSAIoctl(u, codes[i], NULL, 0, NULL, 0, &n, &ov, ioctl_apc) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING && n == 0xdeadbeef);
        CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION && ioctl_apc_calls == 1 && ioctl_apc_err == WSAEOPNOTSUPP && ioctl_apc_size == 0);
    }
    CHECK(GetQueuedCompletionStatus(port, &n, (ULONG_PTR *)&val, (OVERLAPPED **)&fn, 0) == FALSE && GetLastError() == WAIT_TIMEOUT);   /* nothing more */
    CloseHandle(port);
}

static volatile LONG isb_apc_calls, isb_apc_err;
static void CALLBACK isb_apc(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)bytes; (void)ov; (void)flags;
    isb_apc_err = (LONG)err;
    InterlockedIncrement(&isb_apc_calls);
}
static void ioctl_codes(void)
{
    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0);
    DWORD n = 0;
    /* SIO_GET_BROADCAST_ADDRESS */
    struct sockaddr_in b; memset(&b, 0xcc, sizeof b);
    CHECK(WSAIoctl(u, SIO_GET_BROADCAST_ADDRESS, NULL, 0, &b, sizeof b, &n, NULL, NULL) == 0 && n == sizeof b && b.sin_family == AF_INET && b.sin_addr.s_addr == INADDR_BROADCAST);
    CHECK(WSAIoctl(u, SIO_GET_BROADCAST_ADDRESS, NULL, 0, &b, 4, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    /* SIO_GET_INTERFACE_LIST: the loopback address with IFF_LOOPBACK */
    INTERFACE_INFO ii[32];
    CHECK(WSAIoctl(u, SIO_GET_INTERFACE_LIST, NULL, 0, ii, sizeof ii, &n, NULL, NULL) == 0 && n % sizeof ii[0] == 0 && n > 0);
    int lo = 0;
    for (DWORD i = 0; i < n / sizeof ii[0]; i++)
        if (ii[i].iiAddress.AddressIn.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) { lo = 1; CHECK((ii[i].iiFlags & IFF_LOOPBACK) && (ii[i].iiFlags & IFF_UP) && ii[i].iiNetmask.AddressIn.sin_addr.s_addr == htonl(0xFF000000)); }
    CHECK(lo);
    CHECK(WSAIoctl(u, SIO_GET_INTERFACE_LIST, NULL, 0, ii, 10, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    {   /* with an OVERLAPPED: pending, the count untouched, the list's size to the port / event / completion routine
         * (Wine's ws2_32 tests; topic 247, bug: completed at once with 0) */
        DWORD sync = 0;
        SOCKET q = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(WSAIoctl(q, SIO_GET_INTERFACE_LIST, NULL, 0, ii, sizeof ii, &sync, NULL, NULL) == 0 && sync >= sizeof ii[0]);
        HANDLE port = CreateIoCompletionPort((HANDLE)q, NULL, 247, 0);
        CHECK(port != NULL);
        WSAOVERLAPPED ov = { 0 }; ULONG_PTR key = 0; OVERLAPPED *po = NULL;
        memset(ii, 0xcc, sizeof ii);
        n = 0xdeadbeef; WSASetLastError(0xdeadbeef);
        CHECK(WSAIoctl(q, SIO_GET_INTERFACE_LIST, NULL, 0, ii, sizeof ii, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING && n == 0xdeadbeef);
        n = 0xdeadbeef;
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &po, 1000) && n == sync && key == 247 && po == (OVERLAPPED *)&ov);
        CHECK(ov.Internal == 0 && ov.InternalHigh == sync && ii[0].iiAddress.AddressIn.sin_family == AF_INET);
        /* a short non-NULL buffer with OVERLAPPED pends and completes with STATUS_BUFFER_TOO_SMALL (Win11 26100); NULL fails at once */
        n = 0xdeadbeef;
        CHECK(WSAIoctl(q, SIO_GET_INTERFACE_LIST, NULL, 0, ii, sizeof ii[0] - 1, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING && n == 0xdeadbeef);
        CHECK(!GetQueuedCompletionStatus(port, &n, &key, &po, 1000) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && po == (OVERLAPPED *)&ov && (DWORD)ov.Internal == 0xC0000023u);
        CHECK(WSAIoctl(q, SIO_GET_INTERFACE_LIST, NULL, 0, NULL, sizeof ii, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
        CHECK(!GetQueuedCompletionStatus(port, &n, &key, &po, 0) && GetLastError() == WAIT_TIMEOUT);
        /* the completion routine: an APC with the size, no packet */
        ioctl_apc_calls = 0; ioctl_apc_err = 0xdeadbeef; ioctl_apc_size = 0xdeadbeef;
        n = 0xdeadbeef;
        CHECK(WSAIoctl(q, SIO_GET_INTERFACE_LIST, NULL, 0, ii, sizeof ii, &n, &ov, ioctl_apc) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING && n == 0xdeadbeef);
        CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION && ioctl_apc_calls == 1 && ioctl_apc_err == 0 && ioctl_apc_size == sync);
        CHECK(!GetQueuedCompletionStatus(port, &n, &key, &po, 0) && GetLastError() == WAIT_TIMEOUT);
        closesocket(q); CloseHandle(port);
        /* an event, no port */
        q = socket(AF_INET, SOCK_DGRAM, 0);
        WSAOVERLAPPED oe = { 0 }; oe.hEvent = WSACreateEvent();
        DWORD flags = 0;
        CHECK(WSAIoctl(q, SIO_GET_INTERFACE_LIST, NULL, 0, ii, sizeof ii, &n, &oe, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(oe.hEvent, 1000) == WAIT_OBJECT_0);
        n = 0xdeadbeef; CHECK(WSAGetOverlappedResult(q, &oe, &n, FALSE, &flags) && n == sync);
        WSACloseEvent(oe.hEvent); closesocket(q);
        n = sync;
    }
    /* SIO_MULTICAST_SCOPE / SIO_MULTIPOINT_LOOPBACK set the multicast TTL and loopback */
    int v = 7;
    CHECK(WSAIoctl(u, SIO_MULTICAST_SCOPE, &v, sizeof v, NULL, 0, &n, NULL, NULL) == 0);
    int ttl = 0, tl = sizeof ttl;
    CHECK(getsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, (char *)&ttl, &tl) == 0 && ttl == 7);
    v = 0;
    CHECK(WSAIoctl(u, SIO_MULTIPOINT_LOOPBACK, &v, sizeof v, NULL, 0, &n, NULL, NULL) == 0);
    tl = sizeof ttl;
    CHECK(getsockopt(u, IPPROTO_IP, IP_MULTICAST_LOOP, (char *)&ttl, &tl) == 0 && ttl == 0);
    /* SIO_ADDRESS_LIST_SORT keeps a reachable list */
    struct { INT count; SOCKET_ADDRESS a[2]; } list; struct sockaddr_in d1 = { 0 }, d2 = { 0 };
    d1.sin_family = d2.sin_family = AF_INET; d1.sin_addr.s_addr = htonl(INADDR_LOOPBACK); d2.sin_addr.s_addr = htonl(0x7F000002);
    list.count = 2; list.a[0].lpSockaddr = (struct sockaddr *)&d1; list.a[0].iSockaddrLength = sizeof d1; list.a[1].lpSockaddr = (struct sockaddr *)&d2; list.a[1].iSockaddrLength = sizeof d2;
    CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_SORT, &list, sizeof list, &list, sizeof list, &n, NULL, NULL) == 0 && list.count == 2 && list.a[0].lpSockaddr == (struct sockaddr *)&d1);
    /* SIO_TCP_INFO */
    SOCKET c, s; tcp_pair(&c, &s);
    CHECK(send(c, "abcd", 4, 0) == 4);
    char buf[8]; CHECK(recv(s, buf, sizeof buf, 0) == 4);
    DWORD ver = 0; TCP_INFO_v0 ti; memset(&ti, 0xcc, sizeof ti);
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &ti, sizeof ti, &n, NULL, NULL) == 0 && n == sizeof ti);
    CHECK(ti.State == 4 /* TCPSTATE_ESTABLISHED */ && ti.Mss > 0 && ti.BytesOut >= 4 && ti.RcvBuf > 0);
    /* fields past glibc's struct tcp_info (2.39): Titania reads the kernel's layout (bug: did not build on Ubuntu 24.04) */
    CHECK(ti.RttUs > 0 && ti.MinRttUs > 0 && ti.MinRttUs != 0xcccccccc && ti.SndWnd > 0 && ti.SndWnd != 0xcccccccc && ti.RcvWnd > 0);
    /* version 1: v0 plus the send-limit tail (bug: v1 failed with WSAEINVAL) */
    ver = 1; TCP_INFO_v1 t1; memset(&t1, 0xcc, sizeof t1); n = 0;
    CHECK(sizeof t1 == 136);
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &t1, sizeof t1, &n, NULL, NULL) == 0 && n == sizeof t1);
    CHECK(t1.State == 4 && t1.Mss > 0 && t1.BytesOut >= 4 && t1.RttUs > 0 && t1.RcvBuf > 0);
    CHECK(t1.SndLimTransRwin == 0 && t1.SndLimBytesRwin == 0 && t1.SndLimTransCwnd == 0 && t1.SndLimBytesCwnd == 0
          && t1.SndLimTransSnd == 0 && t1.SndLimBytesSnd == 0);
    CHECK(t1.SndLimTimeRwin != 0xcccccccc && t1.SndLimTimeCwnd != 0xcccccccc && t1.SndLimTimeSnd != 0xcccccccc
          && t1.SndLimTimeCwnd < 60000 && t1.SndLimTimeRwin < 60000 && t1.SndLimTimeSnd < 60000);
    /* v1 into a v0-sized buffer: WSAEFAULT, nothing written */
    memset(&t1, 0xcc, sizeof t1);
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &t1, sizeof(TCP_INFO_v0), &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(t1.State == (TCPSTATE)0xcccccccc);
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &t1, sizeof t1 - 1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, NULL, sizeof t1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    /* v0 still writes only the 88 v0 bytes into a bigger buffer */
    ver = 0; memset(&t1, 0xcc, sizeof t1);
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &t1, sizeof t1, &n, NULL, NULL) == 0 && n == sizeof(TCP_INFO_v0));
    CHECK(t1.State == 4 && t1.SndLimTransRwin == 0xcccccccc);
    /* version input shorter than a DWORD */
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, 2, &t1, sizeof t1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    ver = 2;
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &t1, sizeof t1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    ver = 0xFFFFFFFF;
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &t1, sizeof t1, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    ver = 9;
    CHECK(WSAIoctl(c, SIO_TCP_INFO, &ver, sizeof ver, &ti, sizeof ti, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    ver = 0;
    CHECK(WSAIoctl(u, SIO_TCP_INFO, &ver, sizeof ver, &ti, sizeof ti, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    /* SIO_IDEAL_SEND_BACKLOG_CHANGE stays pending, resets a pre-signaled event, and is cancellable via
     * CancelIoEx, CancelIo (with completion routine), and closesocket (bug: un-queued, hung forever) */
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(WSAIoctl(c, SIO_IDEAL_SEND_BACKLOG_CHANGE, NULL, 0, NULL, 0, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT);
    CHECK(CancelIoEx((HANDLE)c, (OVERLAPPED *)&ov));
    DWORD fl = 0;
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && !WSAGetOverlappedResult(c, &ov, &n, FALSE, &fl) && WSAGetLastError() == WSA_OPERATION_ABORTED);
    /* completion routine receives WSA_OPERATION_ABORTED on CancelIo */
    WSAOVERLAPPED aov = { 0 };
    isb_apc_calls = 0; isb_apc_err = 0;
    CHECK(WSAIoctl(c, SIO_IDEAL_SEND_BACKLOG_CHANGE, NULL, 0, NULL, 0, &n, &aov, isb_apc) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(CancelIo((HANDLE)c));
    CHECK(SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && isb_apc_calls == 1 && isb_apc_err == WSA_OPERATION_ABORTED);
    /* re-arm and cancel on closesocket(c) below */
    ResetEvent(ov.hEvent);
    CHECK(WSAIoctl(c, SIO_IDEAL_SEND_BACKLOG_CHANGE, NULL, 0, NULL, 0, &n, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    /* SIO_ADDRESS_LIST_CHANGE: pending until an address changes (none does here); pre-signaled event is reset;
     * CancelIoEx and the last handle end it (bug: it stayed pending forever, even after closesocket) */
    WSAOVERLAPPED lov = { 0 }; lov.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &n, &lov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(lov.hEvent, 100) == WAIT_TIMEOUT);
    CHECK(CancelIoEx((HANDLE)u, (OVERLAPPED *)&lov));
    CHECK(WaitForSingleObject(lov.hEvent, 2000) == WAIT_OBJECT_0 && !WSAGetOverlappedResult(u, &lov, &n, FALSE, &fl) && WSAGetLastError() == WSA_OPERATION_ABORTED);
    WSAResetEvent(lov.hEvent);
    CHECK(WSAIoctl(u, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &n, &lov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    u_long nb = 1; ioctlsocket(c, FIONBIO, &nb);
    CHECK(WSAIoctl(c, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    ioctl_sizes(u, c);
    closesocket(c); closesocket(s); closesocket(u);
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && ov.Internal == (ULONG_PTR)0xC0000120 /* STATUS_CANCELLED */);
    CHECK(WaitForSingleObject(lov.hEvent, 2000) == WAIT_OBJECT_0 && lov.Internal == (ULONG_PTR)0xC0000120 /* STATUS_CANCELLED */);
    CloseHandle(ov.hEvent);
    WSACloseEvent(lov.hEvent);
}

INT WSAAPI GetAddrInfoExOverlappedResult(LPOVERLAPPED);
INT WSAAPI GetAddrInfoExCancel(LPHANDLE);
static HANDLE gai_cb_done; static DWORD gai_cb_err; static LPWSAOVERLAPPED gai_cb_ov;
static void CALLBACK on_gai_done(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov)
{
    (void)bytes;
    gai_cb_err = err;
    gai_cb_ov = ov;
    SetEvent(gai_cb_done);
}
static void addrinfo_ex(void)
{
    /* GetAddrInfoExA was missing */
    ADDRINFOEXA hints = { 0 }, *res = NULL;
    hints.ai_family = AF_INET; hints.ai_flags = AI_NUMERICHOST | AI_CANONNAME;
    CHECK(GetAddrInfoExA("127.0.0.1", "80", NS_ALL, NULL, &hints, &res, NULL, NULL, NULL, NULL) == 0 && res && res->ai_family == AF_INET);
    if (res) { CHECK(((struct sockaddr_in *)res->ai_addr)->sin_port == htons(80)); FreeAddrInfoEx(res); }
    OVERLAPPED ov = { 0 };
    CHECK(GetAddrInfoExA("127.0.0.1", NULL, NS_ALL, NULL, &hints, &res, NULL, &ov, NULL, NULL) == WSAEINVAL);   /* synchronous only */
    /* asynchronous with a timeout that is not reached */
    ADDRINFOEXW wh = { 0 }, *wr = NULL; wh.ai_family = AF_INET; wh.ai_flags = AI_NUMERICHOST;
    struct timeval to = { 5, 0 };
    OVERLAPPED wov = { 0 }; wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE cancel = NULL;
    CHECK(GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &wh, &wr, &to, &wov, NULL, &cancel) == WSA_IO_PENDING && cancel);
    CHECK(WaitForSingleObject(wov.hEvent, 5000) == WAIT_OBJECT_0 && GetAddrInfoExOverlappedResult(&wov) == 0 && wr);
    if (wr) FreeAddrInfoExW(wr);
    CHECK(GetAddrInfoExCancel(&cancel) == WSA_INVALID_HANDLE);   /* finished */
    /* many at once, each with a 5 s timeout: every lookup finishes long before it. Bug: the timeout
     * was a CLOCK_MONOTONIC deadline waited for as CLOCK_REALTIME, so it expired at once: a lookup
     * that was not done by the time its waiter looked failed with WSAETIMEDOUT (flaky under load) */
    {
        enum { NQ = 32 };
        OVERLAPPED qov[NQ]; ADDRINFOEXW *qr[NQ]; int started = 0, ok = 0, timedout = 0;
        for (int i = 0; i < NQ; i++) {
            memset(&qov[i], 0, sizeof qov[i]); qov[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); qr[i] = NULL;
            if (GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &wh, &qr[i], &to, &qov[i], NULL, NULL) == WSA_IO_PENDING) started++;
        }
        for (int i = 0; i < NQ; i++) {
            if (WaitForSingleObject(qov[i].hEvent, 10000) == WAIT_OBJECT_0) {
                int e = GetAddrInfoExOverlappedResult(&qov[i]);
                if (e == 0 && qr[i]) ok++;
                if (e == WSAETIMEDOUT) timedout++;
            }
            if (qr[i]) FreeAddrInfoExW(qr[i]);
            CloseHandle(qov[i].hEvent);
        }
        if (ok != NQ) printf("%d of %d overlapped lookups with a 5 s timeout succeeded, %d timed out\n", ok, NQ, timedout);
        CHECK(started == NQ && ok == NQ && timedout == 0);
    }
    /* a timeout that is reached: WSAETIMEDOUT about the timeout after the call, not at once and not
     * never (TITANIA_TEST_HOOKS=1 makes "slow.titania.invalid" take 3 s) */
    if (GetEnvironmentVariableA("TITANIA_TEST_HOOKS", NULL, 0)) {
        struct timeval st = { 0, 300000 };   /* 300 ms */
        ResetEvent(wov.hEvent); wr = NULL;
        LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
        CHECK(GetAddrInfoExW(L"slow.titania.invalid", NULL, NS_ALL, NULL, NULL, &wr, &st, &wov, NULL, NULL) == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(wov.hEvent, 2500) == WAIT_OBJECT_0);
        QueryPerformanceCounter(&b);
        LONGLONG ms = (b.QuadPart - a.QuadPart) * 1000 / f.QuadPart;
        int e = GetAddrInfoExOverlappedResult(&wov);
        if (e != WSAETIMEDOUT || ms < 250 || ms > 2000) printf("timeout of 300 ms: error %d after %lld ms\n", e, ms);
        CHECK(e == WSAETIMEDOUT && !wr && ms >= 250 && ms < 2000);
    }
    /* cancelled right away: WSA_E_CANCELLED and no result, or the result if the lookup won */
    ResetEvent(wov.hEvent); wr = NULL;
    CHECK(GetAddrInfoExW(L"localhost", NULL, NS_ALL, NULL, NULL, &wr, NULL, &wov, NULL, &cancel) == WSA_IO_PENDING);
    int cr = GetAddrInfoExCancel(&cancel);
    CHECK(WaitForSingleObject(wov.hEvent, 5000) == WAIT_OBJECT_0);
    int rr = GetAddrInfoExOverlappedResult(&wov);
    CHECK((cr == 0 && rr == WSA_E_CANCELLED && !wr) || (rr == 0 && wr));
    if (wr) FreeAddrInfoExW(wr);
    /* GetAddrInfoExW takes a completion routine or an event, not both (documented; Windows answers WSAEINVAL and
     * starts nothing. Titania ran the lookup and this test expected that) */
    gai_cb_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ctx_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED cbov = { 0 }; cbov.hEvent = ctx_ev;
    wr = (void *)1; gai_cb_err = 999; gai_cb_ov = NULL;
    CHECK(GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &wh, &wr, &to, &cbov, on_gai_done, NULL) == WSAEINVAL && WSAGetLastError() == WSAEINVAL);
    CHECK(WaitForSingleObject(gai_cb_done, 100) == WAIT_TIMEOUT && WaitForSingleObject(ctx_ev, 0) == WAIT_TIMEOUT && gai_cb_err == 999);
    memset(&cbov, 0, sizeof cbov); wr = NULL;
    CHECK(GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &wh, &wr, &to, &cbov, on_gai_done, NULL) == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(gai_cb_done, 5000) == WAIT_OBJECT_0 && gai_cb_err == 0 && gai_cb_ov == &cbov && wr);
    CHECK(cbov.Pointer == &wr && cbov.hEvent == NULL);   /* the OVERLAPPED names the result pointer */
    if (wr) FreeAddrInfoExW(wr);
    /* nothing to look up fails at once, also with an OVERLAPPED: no event, no completion */
    memset(&cbov, 0, sizeof cbov); cbov.hEvent = ctx_ev; wr = (void *)1;
    CHECK(GetAddrInfoExW(NULL, NULL, NS_ALL, NULL, NULL, &wr, NULL, &cbov, NULL, NULL) == WSAHOST_NOT_FOUND && wr == NULL);
    CHECK(WaitForSingleObject(ctx_ev, 100) == WAIT_TIMEOUT);
    CloseHandle(ctx_ev); CloseHandle(gai_cb_done);
    /* Audit Critical #3: failed async GetAddrInfoExW on native gai_lookup pthread must NOT touch TEB / SIGSEGV */
    {
        ADDRINFOEXW ah = { 0 }; ah.ai_family = AF_INET; ah.ai_flags = AI_NUMERICHOST;
        ResetEvent(wov.hEvent); wr = (ADDRINFOEXW *)(ULONG_PTR)0x1;
        CHECK(GetAddrInfoExW(L"not-an-ip-literal", NULL, NS_ALL, NULL, &ah, &wr, NULL, &wov, NULL, NULL) == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(wov.hEvent, 5000) == WAIT_OBJECT_0);
        int fe = GetAddrInfoExOverlappedResult(&wov);
        CHECK(fe != 0 && wr == NULL);
        /* Also with completion routine */
        gai_cb_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED fov = { 0 }; wr = (ADDRINFOEXW *)(ULONG_PTR)0x1; gai_cb_err = 0; gai_cb_ov = NULL;
        CHECK(GetAddrInfoExW(L"not-an-ip-literal", NULL, NS_ALL, NULL, &ah, &wr, NULL, &fov, on_gai_done, NULL) == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(gai_cb_done, 5000) == WAIT_OBJECT_0 && gai_cb_err != 0 && gai_cb_ov == &fov && wr == NULL);
        CloseHandle(gai_cb_done);
        /* Review Medium #3 & Nit #2: async GetAddrInfoExW with local-host name path + NULL out guard */
        ResetEvent(wov.hEvent); wr = NULL;
        CHECK(GetAddrInfoExW(NULL, L"80", NS_ALL, NULL, NULL, &wr, NULL, &wov, NULL, NULL) == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(wov.hEvent, 5000) == WAIT_OBJECT_0 && GetAddrInfoExOverlappedResult(&wov) == 0 && wr != NULL);
        if (wr) FreeAddrInfoExW(wr);
        CHECK(getaddrinfo("127.0.0.1", "80", NULL, NULL) == WSAEFAULT);
        CHECK(GetAddrInfoW(L"127.0.0.1", L"80", NULL, NULL) == WSAEFAULT);
    }
    /* GetAddrInfoExW with bad/read-only OVERLAPPED fails with WSAEFAULT without crashing */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &wh, &wr, NULL, (OVERLAPPED *)(ULONG_PTR)1, NULL, NULL) == WSAEFAULT);
    if (ro) {
        CHECK(GetAddrInfoExW(L"127.0.0.1", NULL, NS_ALL, NULL, &wh, &wr, NULL, (OVERLAPPED *)ro, NULL, NULL) == WSAEFAULT);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    /* WSAProviderConfigChange with bad OVERLAPPED fails with WSAEFAULT without crashing */
    {
        HANDLE pcc = NULL;
        CHECK(WSAProviderConfigChange(&pcc, NULL, NULL) == 0 && pcc != NULL);
        CHECK(WSAProviderConfigChange(&pcc, (WSAOVERLAPPED *)(ULONG_PTR)1, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
        /* Pre-signaled manual-reset event is reset when WSAProviderConfigChange pends */
        WSAOVERLAPPED pov = { 0 }; pov.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
        CHECK(WSAProviderConfigChange(&pcc, &pov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        CHECK(WaitForSingleObject(pov.hEvent, 0) == WAIT_TIMEOUT);
        CloseHandle(pov.hEvent);
        WSACloseEvent(pcc);
    }
    CloseHandle(wov.hEvent);
}

/* CancelSynchronousIo: a synchronous socket's (WSASocket without WSA_FLAG_OVERLAPPED, and what it accepts) blocking
 * accept and recv end with WSA_OPERATION_ABORTED and the socket stays usable; socket() makes overlapped sockets, whose
 * blocking calls wait in user mode, which it does not reach (ERROR_NOT_FOUND) */
typedef struct { SOCKET s; int accept; volatile LONG started; SOCKET r; int err; } csio_ctx;
static DWORD WINAPI csio_thread(void *a)
{
    csio_ctx *c = a; char buf[16];
    InterlockedExchange(&c->started, 1);
    WSASetLastError(0);
    c->r = c->accept ? accept(c->s, NULL, NULL) : (SOCKET)(LONG_PTR)recv(c->s, buf, sizeof buf, 0);
    c->err = WSAGetLastError();
    return 0;
}
static HANDLE csio_start(csio_ctx *c, SOCKET s, int acc)
{
    memset(c, 0, sizeof *c); c->s = s; c->accept = acc;
    HANDLE t = CreateThread(NULL, 0, csio_thread, c, 0, NULL);
    while (!c->started) Sleep(1);
    return t;
}
static BOOL csio_cancel(HANDLE t)
{
    DWORD t0 = GetTickCount();
    while (!CancelSynchronousIo(t)) {
        if (GetLastError() != ERROR_NOT_FOUND || GetTickCount() - t0 > 5000) return FALSE;
        Sleep(1);
    }
    return TRUE;
}
static void cancel_sync_io(void)
{
    csio_ctx c; HANDLE t;
    SOCKET l = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(l != INVALID_SOCKET);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 1));
    int al = sizeof a; getsockname(l, (struct sockaddr *)&a, &al);
    t = csio_start(&c, l, 1);
    CHECK(csio_cancel(t));
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t);
    CHECK(c.r == INVALID_SOCKET && c.err == WSA_OPERATION_ABORTED);
    SOCKET cl = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(connect(cl, (struct sockaddr *)&a, sizeof a) == 0);
    SOCKET sv = accept(l, NULL, NULL);   /* the listening socket still accepts */
    CHECK(sv != INVALID_SOCKET);
    t = csio_start(&c, sv, 0);
    CHECK(csio_cancel(t));
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t);
    CHECK(c.r == (SOCKET)(LONG_PTR)SOCKET_ERROR && c.err == WSA_OPERATION_ABORTED);
    char buf[8];
    CHECK(send(cl, "hi", 2, 0) == 2 && recv(sv, buf, sizeof buf, 0) == 2 && !memcmp(buf, "hi", 2));
    closesocket(sv); closesocket(cl); closesocket(l);
    /* overlapped sockets: not synchronous I/O */
    SOCKET x, y; tcp_pair(&x, &y);
    t = csio_start(&c, y, 0);
    Sleep(100);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);
    CHECK(send(x, "ok", 2, 0) == 2);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t);
    CHECK(c.r == 2);
    closesocket(x); closesocket(y);
}
/* bug (review 181 H1): a longjmp (an SEH unwind) out of an APC inside a synchronous socket's blocking recv left the
 * thread marked as in synchronous I/O: CancelSynchronousIo on the idle thread then answered TRUE, and every later
 * synchronous wait of that thread failed at once with WSA_OPERATION_ABORTED */
static jmp_buf csj_jb;
static void WINAPI csj_apc(ULONG_PTR p) { (void)p; longjmp(csj_jb, 1); }
typedef struct { SOCKET s; HANDLE idle, go; volatile LONG started; int r, err; } csj_ctx;
static DWORD WINAPI csj_thread(void *a)
{
    csj_ctx *c = a; char buf[8];
    if (!setjmp(csj_jb)) { InterlockedExchange(&c->started, 1); recv(c->s, buf, sizeof buf, 0); c->r = -100; return 1; }
    SetEvent(c->idle);
    WaitForSingleObject(c->go, INFINITE);   /* idle, not alertable */
    WSASetLastError(0);
    c->r = recv(c->s, buf, sizeof buf, 0);
    c->err = WSAGetLastError();
    return 0;
}
static void cancel_sync_unwound(void)
{
    SOCKET l = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(l != INVALID_SOCKET);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 1));
    int al = sizeof a; getsockname(l, (struct sockaddr *)&a, &al);
    SOCKET cl = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(connect(cl, (struct sockaddr *)&a, sizeof a) == 0);
    csj_ctx c = { 0 };
    c.s = accept(l, NULL, NULL);   /* synchronous, as the listening socket */
    CHECK(c.s != INVALID_SOCKET);
    c.idle = CreateEventA(NULL, TRUE, FALSE, NULL); c.go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, csj_thread, &c, 0, NULL);
    while (!c.started) Sleep(1);
    Sleep(100);   /* in the recv */
    CHECK(QueueUserAPC(csj_apc, t, 0));
    CHECK(WaitForSingleObject(c.idle, 5000) == WAIT_OBJECT_0);
    SetLastError(0xdeadbeef);
    CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);
    CHECK(send(cl, "ok", 2, 0) == 2);
    SetEvent(c.go);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t);
    if (c.r != 2) printf("cancel_sync_unwound: recv %d error %d\n", c.r, c.err);
    CHECK(c.r == 2);
    CloseHandle(c.idle); CloseHandle(c.go);
    closesocket(c.s); closesocket(cl); closesocket(l);
}
/* WSAPoll takes POLLRDNORM, POLLRDBAND and POLLWRNORM only; SO_OPENTYPE needs no socket and is the thread's */
static DWORD WINAPI open_type_thread(void *p) { int n = 4; return getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, (char *)p, &n); }
static void poll_flags_open_type(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    static const short bad[] = { POLLERR, POLLHUP, POLLNVAL, 0x8, POLLWRBAND, 0x40, 0x80, POLLPRI, 0x800, 0x4000, POLLIN | POLLPRI };
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        WSAPOLLFD f = { s, bad[i], 0 };
        WSASetLastError(0);
        CHECK(WSAPoll(&f, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    }
    WSAPOLLFD two[2] = { { s, POLLIN | POLLOUT, 0 }, { INVALID_SOCKET, POLLERR, 0 } };   /* an entry without a socket is not looked at */
    CHECK(WSAPoll(two, 2, 0) >= 1 && (two[0].revents & POLLOUT));
    closesocket(s);
    int v = -1, n = 4, other = -1;
    CHECK(!getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, (char *)&v, &n) && !v && n == 4);
    v = SO_SYNCHRONOUS_NONALERT;
    CHECK(!setsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, (char *)&v, 4));
    v = 0; CHECK(!getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, (char *)&v, &n) && v == SO_SYNCHRONOUS_NONALERT);
    HANDLE t = CreateThread(NULL, 0, open_type_thread, &other, 0, NULL);
    WaitForSingleObject(t, 5000); CloseHandle(t);
    CHECK(!other);
    n = 2; CHECK(getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, (char *)&v, &n) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(setsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, NULL, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    v = 0; setsockopt(INVALID_SOCKET, SOL_SOCKET, SO_OPENTYPE, (char *)&v, 4);
}
/* ------------------------------------------------------------------ freezes (wave 815 network audit) */

/* fills s's send queue (non-blocking) until the peer's window is shut; returns the bytes queued */
static long fill_send(SOCKET s)
{
    static char junk[65536];
    long total = 0;
    set_blocking(s, FALSE);
    for (;;) {
        int r = send(s, junk, sizeof junk, 0);
        if (r > 0) { total += r; continue; }
        if (WSAGetLastError() == WSAEWOULDBLOCK) { Sleep(20); if (send(s, junk, 1, 0) == 1) { total++; continue; } }
        break;
    }
    return total;
}
/* reads s until the FIN (WSAPoll-guarded), the bytes read; -1 on a timeout or error */
static long drain_to_eof(SOCKET s, DWORD ms)
{
    static char buf[65536];
    long total = 0;
    DWORD end = GetTickCount() + ms;
    for (;;) {
        WSAPOLLFD p = { s, POLLRDNORM, 0 };
        if (WSAPoll(&p, 1, 200) < 0) return -1;
        int r = recv(s, buf, sizeof buf, 0);
        if (r == 0) return total;
        if (r > 0) total += r;
        else if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
        if ((LONG)(GetTickCount() - end) > 0) return -1;
    }
}
/* H1: Linux close() waits out SO_LINGER {1,N} even for a non-blocking fd, and Titania closed under the
 * socket lock: a non-blocking closesocket of a lingering socket with unsent data blocked for N seconds.
 * It returns at once; the data and the FIN still reach the peer (a graceful close, not a reset). */
static void linger_nonblocking_close(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    long queued = fill_send(c);
    CHECK(queued > 0);
    struct linger lg = { 1, 3 };
    CHECK(setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg) == 0);
    DWORD t0 = GetTickCount();
    int r = closesocket(c);
    DWORD took = GetTickCount() - t0;
    CHECK(took < 1500);
    CHECK(r == 0 || WSAGetLastError() == WSAEWOULDBLOCK);
    if (!r) CHECK(drain_to_eof(s, 10000) == queued);
    else close_with_rst(c);
    closesocket(s);
}
/* H1: a blocking socket still lingers in its own closesocket (Windows: until the data is sent or the
 * timeout), on its thread only: another socket works meanwhile, and the peer gets all data and the FIN */
typedef struct { SOCKET s; int ret; } close_ctx;
static DWORD WINAPI close_thread(void *a) { close_ctx *c = (close_ctx *)a; c->ret = closesocket(c->s); return 0; }
static void linger_blocking_close(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    long queued = fill_send(c);
    CHECK(queued > 0);
    set_blocking(c, TRUE);
    struct linger lg = { 1, 1 };
    CHECK(setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg) == 0);
    SOCKET bc, bs; tcp_pair(&bc, &bs);
    close_ctx cc = { c, -2 };
    HANDLE t = CreateThread(NULL, 0, close_thread, &cc, 0, NULL);
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);   /* lingering: the peer reads nothing yet */
    DWORD t0 = GetTickCount();
    char x = 0;
    CHECK(send(bc, "x", 1, 0) == 1);
    WSAPOLLFD p = { bs, POLLRDNORM, 0 };
    CHECK(WSAPoll(&p, 1, 2000) == 1 && recv(bs, &x, 1, 0) == 1 && x == 'x');
    CHECK(GetTickCount() - t0 < 500);
    CHECK(drain_to_eof(s, 10000) == queued);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CHECK(cc.ret == 0);
    CloseHandle(t);
    closesocket(bc); closesocket(bs); closesocket(s);
}
/* H1: TransmitFile(TF_REUSE_SOCKET) finishes on the reactor thread; closing the old fd there with a
 * lingering connection still holding data stalled every overlapped socket of the process for the
 * linger time. Another socket's WSARecv completes at once meanwhile. */
static void linger_reuse_no_stall(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    LPFN_TRANSMITFILE pTransmitFile = (LPFN_TRANSMITFILE)ext_fn(c, (GUID)WSAID_TRANSMITFILE);
    CHECK(pTransmitFile != NULL);
    if (!pTransmitFile) { closesocket(c); closesocket(s); return; }
    fill_send(c);
    /* the peer takes some, so c turns writable (the reactor runs the TransmitFile) with data still queued */
    static char buf[16384];
    set_blocking(s, FALSE);
    for (int i = 0; i < 100000; i++) {
        WSAPOLLFD p = { c, POLLWRNORM, 0 };
        if (WSAPoll(&p, 1, 0) == 1) break;
        if (recv(s, buf, sizeof buf, 0) <= 0) Sleep(1);
    }
    struct linger lg = { 1, 3 };
    CHECK(setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg) == 0);
    SOCKET bc, bs; tcp_pair(&bc, &bs);
    char one = 0; WSABUF wb = { 1, &one }; DWORD got = 0, fl = 0;
    WSAOVERLAPPED rov = { 0 }; rov.hEvent = WSACreateEvent();
    CHECK(WSARecv(bs, &wb, 1, &got, &fl, &rov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    OVERLAPPED xov = { 0 }; xov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!pTransmitFile(c, NULL, 0, 0, &xov, NULL, TF_DISCONNECT | TF_REUSE_SOCKET) && WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(xov.hEvent, 2000) == WAIT_OBJECT_0);
    DWORD t0 = GetTickCount();
    CHECK(send(bc, "x", 1, 0) == 1);
    CHECK(WaitForSingleObject(rov.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(GetTickCount() - t0 < 1500);
    CHECK(WSAGetOverlappedResult(bs, &rov, &got, FALSE, &fl) && got == 1 && one == 'x');
    WSACloseEvent(rov.hEvent); CloseHandle(xov.hEvent);
    closesocket(bc); closesocket(bs); closesocket(c); closesocket(s);
}
/* M2: after the peer's FIN was read to the end, the EOF kept epoll readable: the reactor took it for
 * "nothing new", quieted the socket and dropped EPOLLOUT with it, so FD_WRITE never came again on a
 * half-closed connection (shutdown(SD_SEND) by the peer). */
static void half_closed_fd_write(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    WSAEVENT e = WSACreateEvent();
    CHECK(WSAEventSelect(s, e, FD_READ | FD_WRITE | FD_CLOSE) == 0);
    CHECK(shutdown(c, SD_SEND) == 0);
    WSANETWORKEVENTS ne; LONG seen = 0;
    for (int i = 0; i < 20 && !(seen & FD_CLOSE); i++)
        if (WaitForSingleObject(e, 250) == WAIT_OBJECT_0 && !WSAEnumNetworkEvents(s, e, &ne)) seen |= ne.lNetworkEvents;
    CHECK(seen & FD_CLOSE);
    char b[16];
    CHECK(recv(s, b, sizeof b, 0) == 0);   /* (re-enables FD_READ: the EOF alone must not quiet the socket) */
    long queued = fill_send(s);   /* (WSAEWOULDBLOCK re-enables FD_WRITE) */
    CHECK(queued > 0);
    static char buf[65536];
    set_blocking(c, FALSE);
    seen = 0;
    for (int i = 0; i < 300 && !(seen & FD_WRITE); i++) {
        while (recv(c, buf, sizeof buf, 0) > 0) {}
        if (WaitForSingleObject(e, 10) == WAIT_OBJECT_0 && !WSAEnumNetworkEvents(s, e, &ne)) seen |= ne.lNetworkEvents;
    }
    CHECK(seen & FD_WRITE);
    WSACloseEvent(e);
    closesocket(c); closesocket(s);
}
/* M3/concurrency: closesocket, CancelIoEx and WSAEventSelect racing on one socket with a pending
 * WSARecv: every round ends, the receive completes (nothing waits for good) */
typedef struct { SOCKET s; HANDLE go; } race_ctx;
static DWORD WINAPI race_cancel(void *a)
{
    race_ctx *r = (race_ctx *)a;
    WaitForSingleObject(r->go, INFINITE);
    CancelIoEx((HANDLE)r->s, NULL);
    WSAEventSelect(r->s, NULL, 0);
    return 0;
}
static void close_cancel_race(void)
{
    for (int i = 0; i < 100; i++) {
        SOCKET c, s; tcp_pair(&c, &s);
        WSAEVENT e = WSACreateEvent();
        CHECK(WSAEventSelect(s, e, FD_READ | FD_CLOSE) == 0);
        char b = 0; WSABUF wb = { 1, &b }; DWORD got = 0, fl = 0;
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
        CHECK(WSARecv(s, &wb, 1, &got, &fl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
        race_ctx r = { s, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE t = CreateThread(NULL, 0, race_cancel, &r, 0, NULL);
        SetEvent(r.go);
        if (i & 1) Sleep(0);
        closesocket(s);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0);
        CHECK(ov.Internal != 0x103 /* STATUS_PENDING */);
        CloseHandle(t); CloseHandle(r.go); WSACloseEvent(ov.hEvent); WSACloseEvent(e);
        closesocket(c);
        if (fails) break;
    }
}
/* M1: ProcessSocketNotifications slept in a raw poll(-1) on the sockets: PostQueuedCompletionStatus to
 * its port and closing a registered socket never woke it; notifications are now the port's packets. */
typedef DWORD (WINAPI *psn_fn)(HANDLE, UINT32, SOCK_NOTIFY_REGISTRATION *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);
static psn_fn pPSN;
typedef struct { HANDLE port; DWORD ret; UINT32 got; OVERLAPPED_ENTRY e[4]; } psn_wait;
static DWORD WINAPI psn_thread(void *a)
{
    psn_wait *w = (psn_wait *)a;
    w->ret = pPSN(w->port, 0, NULL, 5000, 4, w->e, &w->got);
    return 0;
}
static DWORD psn_reg(HANDLE port, SOCKET s, void *key, UINT16 filter, UINT8 op, UINT8 trig)
{
    SOCK_NOTIFY_REGISTRATION r = { s, key, filter, op, trig, 0xdeadbeef };
    pPSN(port, 1, &r, 0, 0, NULL, NULL);
    return r.registrationResult;
}
/* the next notification within ms: its events, 0 on WAIT_TIMEOUT */
static UINT32 psn_next(HANDLE port, void *key, DWORD ms)
{
    OVERLAPPED_ENTRY e[4]; UINT32 got = 0;
    DWORD r = pPSN(port, 0, NULL, ms, 1, e, &got);
    if (r == WAIT_TIMEOUT) { CHECK(got == 0); return 0; }
    CHECK(r == 0 && got == 1);
    if (r || got != 1) return 0;
    CHECK(e[0].lpCompletionKey == (ULONG_PTR)key && e[0].lpOverlapped == NULL);
    return (UINT32)e[0].dwNumberOfBytesTransferred;
}
static void socket_notifications(void)
{
    pPSN = (psn_fn)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "ProcessSocketNotifications");
    CHECK(pPSN != NULL);
    if (!pPSN) return;
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    /* a posted packet wakes a thread waiting in it */
    psn_wait w = { port, 0xdeadbeef, 99 };
    HANDLE t = CreateThread(NULL, 0, psn_thread, &w, 0, NULL);
    Sleep(100);
    DWORD t0 = GetTickCount();
    CHECK(PostQueuedCompletionStatus(port, 7, 0x1234, NULL));
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0);
    CHECK(GetTickCount() - t0 < 2000);
    CHECK(w.ret == 0 && w.got == 1 && w.e[0].lpCompletionKey == 0x1234 && w.e[0].dwNumberOfBytesTransferred == 7);
    CloseHandle(t);
    SOCKET c, s; tcp_pair(&c, &s);
#ifndef _WIN64
    /* Win11 26100 WoW64 (RUN24-ANSWERS.md GT.5, sweep373/382): every ENABLE gets WSAEINVAL (10022); REMOVE still queues 0x80 */
    CHECK(psn_reg(port, s, (void *)0x51, SOCK_NOTIFY_REGISTER_EVENT_IN, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_PERSISTENT | SOCK_NOTIFY_TRIGGER_EDGE) == WSAEINVAL);
    CHECK(psn_reg(port, s, (void *)0x61, 0, SOCK_NOTIFY_OP_REMOVE, 0) == 0);
    CHECK(psn_next(port, (void *)0x61, 2000) == SOCK_NOTIFY_EVENT_REMOVE);
    closesocket(s);
#else
    /* persistent edge-triggered input: one notification per arrival into an empty buffer (Win11 26100 RUN24 GT.2/GT.8) */
    CHECK(psn_reg(port, s, (void *)0x51, SOCK_NOTIFY_REGISTER_EVENT_IN, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_PERSISTENT | SOCK_NOTIFY_TRIGGER_EDGE) == 0);
    CHECK(psn_next(port, (void *)0x51, 100) == 0);
    CHECK(send(c, "a", 1, 0) == 1);
    CHECK(psn_next(port, (void *)0x51, 2000) & SOCK_NOTIFY_EVENT_IN);
    CHECK(psn_next(port, (void *)0x51, 200) == 0);   /* (edge: no spinning on the unread byte) */
    char rb[4];
    CHECK(recv(s, rb, 1, 0) == 1 && rb[0] == 'a');
    CHECK(send(c, "b", 1, 0) == 1);
    CHECK(psn_next(port, (void *)0x51, 2000) & SOCK_NOTIFY_EVENT_IN);
    /* disabled: nothing; enabled again with data waiting: reported */
    CHECK(psn_reg(port, s, (void *)0x51, 0, SOCK_NOTIFY_OP_DISABLE, 0) == 0);
    CHECK(send(c, "c", 1, 0) == 1);
    CHECK(psn_next(port, (void *)0x51, 200) == 0);
    CHECK(psn_reg(port, s, (void *)0x52, SOCK_NOTIFY_REGISTER_EVENT_IN, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_ONESHOT | SOCK_NOTIFY_TRIGGER_LEVEL) == 0);
    CHECK(psn_next(port, (void *)0x52, 2000) & SOCK_NOTIFY_EVENT_IN);
    CHECK(psn_next(port, (void *)0x52, 200) == 0);   /* one-shot: off after one */
    /* one-shot output, armed again by another enable */
    CHECK(psn_reg(port, c, (void *)0x61, SOCK_NOTIFY_REGISTER_EVENT_OUT, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_ONESHOT | SOCK_NOTIFY_TRIGGER_LEVEL) == 0);
    CHECK(psn_next(port, (void *)0x61, 2000) & SOCK_NOTIFY_EVENT_OUT);
    CHECK(psn_next(port, (void *)0x61, 200) == 0);
    CHECK(psn_reg(port, c, (void *)0x61, SOCK_NOTIFY_REGISTER_EVENT_OUT, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_ONESHOT | SOCK_NOTIFY_TRIGGER_LEVEL) == 0);
    CHECK(psn_next(port, (void *)0x61, 2000) & SOCK_NOTIFY_EVENT_OUT);
    /* removing ends with SOCK_NOTIFY_EVENT_REMOVE, the last one */
    CHECK(psn_reg(port, c, NULL, 0, SOCK_NOTIFY_OP_REMOVE, 0) == 0);
    CHECK(psn_next(port, (void *)0x61, 2000) == SOCK_NOTIFY_EVENT_REMOVE);
    CHECK(psn_next(port, (void *)0x61, 200) == 0);
    /* Win11 26100 (RUN24-ANSWERS.md GT.3/GT.8, sweep382): closesocket queues nothing and wakes nobody */
    CHECK(psn_reg(port, s, (void *)0x71, SOCK_NOTIFY_REGISTER_EVENT_HANGUP, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_PERSISTENT | SOCK_NOTIFY_TRIGGER_EDGE) == 0);
    CHECK(closesocket(s) == 0);
    CHECK(psn_next(port, (void *)0x71, 150) == 0);
    /* a one-shot on an unconnected socket (its host fd is always OUT|HUP, nothing Windows reports) stays
     * quiet without spinning the reactor (bug: re-arming it each pass burnt a core), and fires once connected */
    SOCKET f = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    FILETIME ft, k0, u0, k1, u1;
    CHECK(GetProcessTimes(GetCurrentProcess(), &ft, &ft, &k0, &u0));
    CHECK(psn_reg(port, f, (void *)0x81, SOCK_NOTIFY_REGISTER_EVENT_OUT | SOCK_NOTIFY_REGISTER_EVENT_HANGUP, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_ONESHOT | SOCK_NOTIFY_TRIGGER_LEVEL) == 0);
    CHECK(psn_next(port, (void *)0x81, 300) == 0);
    CHECK(GetProcessTimes(GetCurrentProcess(), &ft, &ft, &k1, &u1));
    ULONGLONG cpu = (((ULONGLONG)k1.dwHighDateTime << 32 | k1.dwLowDateTime) - ((ULONGLONG)k0.dwHighDateTime << 32 | k0.dwLowDateTime)) +
                    (((ULONGLONG)u1.dwHighDateTime << 32 | u1.dwLowDateTime) - ((ULONGLONG)u0.dwHighDateTime << 32 | u0.dwLowDateTime));
    CHECK(cpu < 1000000);   /* under 100 ms of the 300 (a spin takes all of it) */
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = sizeof a;
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !getsockname(l, (struct sockaddr *)&a, &alen) && !listen(l, 1));
    CHECK(connect(f, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(psn_next(port, (void *)0x81, 2000) & SOCK_NOTIFY_EVENT_OUT);
    CHECK(psn_next(port, (void *)0x81, 200) == 0);
    closesocket(l);
    CHECK(psn_reg(port, f, NULL, 0, SOCK_NOTIFY_OP_REMOVE, 0) == 0);
    CHECK(psn_next(port, (void *)0x81, 2000) == SOCK_NOTIFY_EVENT_REMOVE);
    closesocket(f);
    /* a failed connect reports SOCK_NOTIFY_EVENT_ERR, not OUT or HANGUP (bug: OUT|HANGUP once SO_ERROR was read) */
    SOCKET g = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    a.sin_port = 0; alen = sizeof a;
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !getsockname(l, (struct sockaddr *)&a, &alen));
    closesocket(l);   /* a port nobody listens on: refused */
    u_long nb = 1;
    CHECK(!ioctlsocket(g, FIONBIO, &nb));
    CHECK(psn_reg(port, g, (void *)0x91, SOCK_NOTIFY_REGISTER_EVENT_OUT | SOCK_NOTIFY_REGISTER_EVENT_HANGUP, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_ONESHOT | SOCK_NOTIFY_TRIGGER_LEVEL) == 0);
    CHECK(connect(g, (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    UINT32 gev = psn_next(port, (void *)0x91, 5000);
    CHECK(gev == SOCK_NOTIFY_EVENT_ERR);
    CHECK(psn_reg(port, g, NULL, 0, SOCK_NOTIFY_OP_REMOVE, 0) == 0);
    CHECK(psn_next(port, (void *)0x91, 2000) == SOCK_NOTIFY_EVENT_REMOVE);
    closesocket(g);
#endif
    /* misuse (runs on both x64 and WoW64 x86 per sweep373) */
    OVERLAPPED_ENTRY e[2]; UINT32 got = 99;
    CHECK(pPSN(NULL, 0, NULL, 0, 1, e, &got) == ERROR_INVALID_HANDLE);
    CHECK(pPSN(port, 0, NULL, 0, 1, NULL, &got) == ERROR_INVALID_PARAMETER);
    CHECK(pPSN(port, 0, NULL, 0, 2, e, &got) == WAIT_TIMEOUT && got == 0);
    {   /* Win11 26100 (RUN24 GT.4, sweep373 reg.no_socket): bad socket fails the whole call with WSAENOTSOCK, registrationResult untouched */
        SOCK_NOTIFY_REGISTRATION r = { INVALID_SOCKET, NULL, SOCK_NOTIFY_REGISTER_EVENT_IN, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_TRIGGER_PERSISTENT | SOCK_NOTIFY_TRIGGER_EDGE, 0xdeadbeef };
        CHECK(pPSN(port, 1, &r, 0, 0, NULL, NULL) == WSAENOTSOCK && r.registrationResult == 0xdeadbeef);
    }
    /* Win11 26100 (RUN24 GT.4, sweep373 reg.op_3): unknown operation sets registrationResult = WSAEINVAL (10022) */
    CHECK(psn_reg(port, c, NULL, SOCK_NOTIFY_REGISTER_EVENT_IN, 3, 0) == WSAEINVAL);
    closesocket(c);
    CloseHandle(port);
}
/* M4: the TCP give-up defaults are no TCP_MAXRT the program set: a new socket reports none */
static void tcp_maxrt_default(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    DWORD v = 0; int len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == 0xFFFFFFFF);
    v = 7; CHECK(setsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, sizeof v) == 0);
    v = 0; len = sizeof v;
    CHECK(getsockopt(s, IPPROTO_TCP, TCP_MAXRT, (char *)&v, &len) == 0 && v == 7);
    closesocket(s);
}
static void freezes(void)
{
    linger_nonblocking_close();
    linger_blocking_close();
    linger_reuse_no_stall();
    half_closed_fd_write();
    close_cancel_race();
    socket_notifications();
    tcp_maxrt_default();
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return child_main();
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    poll_flags_open_type();
    duplicate_in_process();
    duplicate_to_child();
    events();
    select_args();
    transmit_file();
    transmit_packets();
    disconnect_ex();
    recv_send_msg();
    socket_options();
    blocking_hooks();
    ws_control();
    address_by_name();
    lookup_service();
    catalogue_admin();
    ioctl_codes();
    addrinfo_ex();
    cancel_sync_io();
    cancel_sync_unwound();
    freezes();
    WSACleanup();
    if (!fails) printf("SOCKEXT OK\n");
    return fails;
}
