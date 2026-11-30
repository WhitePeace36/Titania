/* Winsock follow-ups: shared socket handles (WSADuplicateSocket in and across processes, last-handle
 * teardown), the network-event model of WSAEventSelect/WSAAsyncSelect (FD_CLOSE at the FIN, events
 * kept across re-selection), select() argument checks. The event sequences follow Wine's
 * dlls/ws2_32/tests/sock.c test_*_events, which run against Windows. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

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
    /* a failing recv re-enables nothing (bug: a negative length read 0 bytes) */
    CHECK(recv(s, buf, -1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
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

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return child_main();
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    duplicate_in_process();
    duplicate_to_child();
    events();
    select_args();
    WSACleanup();
    if (!fails) printf("SOCKEXT OK\n");
    return fails;
}
