/* Sockets, Wave 1440, second part (WSK-1 to WSK-7). Only over loopback. "recorded": Windows 11 26100, run 24, sweep366 and sweep367.
 * One argument per run line:
 *   rest     what a non-blocking send has accepted arrives after closesocket, whatever then ends the process; without closesocket and
 *            with SO_LINGER the connection ends in an error, never in a clean end in the middle (q1440.rest.*)
 *   many     70 sockets with a rest, a thread that waits on the socket meanwhile, SO_LINGER as the program set it, the port is free,
 *            closesocket with SO_LINGER and a rest while a second handle or a child has the socket too (q1440.linger.*)
 *   crowd    more rests than the channel to a late helper holds, then the end of the process (TITANIA_TEST_SEND_LATE)
 *   stall    the rest is given up after a time without progress, not after one in all (TITANIA_TEST_SEND_STALL)
 *   answers  gethostbyname of nothing (q1440.host.*), small datagrams (q1440.udp.*), a reset that wakes, select (q1440.select.*)
 *   connect  a connect to a dead address ends after the time of Windows or TCP_MAXRT's (TITANIA_TEST_CONNECT_LIMIT; q1440.dead.connect)
 *   late     TCP_MAXRT longer than that time, and a connection whose peer reads nothing for longer than it
 *   df PORT  sends the datagrams tests/udp_dontfragment.py looks at */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { int w_ = WSAGetLastError(); g_fail++; printf("FAIL line %d: %s (error %d): ", __LINE__, #c, w_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static struct sockaddr_in loop4(USHORT port)
{
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = port;
    return a;
}
static USHORT port_of(SOCKET s) { struct sockaddr_in a = { 0 }; int n = sizeof a; return getsockname(s, (struct sockaddr *)&a, &n) ? 0 : a.sin_port; }
static SOCKET udp4(void)
{
    struct sockaddr_in a = loop4(0); SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a), "bind");
    return s;
}
static SOCKET listener(void)   /* a small receive buffer: a few MB fill both ends */
{
    struct sockaddr_in a = loop4(0); SOCKET l = socket(AF_INET, SOCK_STREAM, 0); int size = 65536;
    CHECK(!setsockopt(l, SOL_SOCKET, SO_RCVBUF, (char *)&size, sizeof size) && !bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 128), "listener");
    return l;
}
static SOCKET connect_to(USHORT port)
{
    struct sockaddr_in a = loop4(port); SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    return connect(s, (struct sockaddr *)&a, sizeof a) ? INVALID_SOCKET : s;
}

/* ---- rest, many, stall */
enum { BIG = 8 << 20, PART = 5 << 20 };   /* (the kernel takes up to 4 MB) */
static char *pattern(void) { char *p = malloc(BIG); for (int i = 0; i < BIG; i++) p[i] = (char)(i * 7 + i / 251); return p; }
static BOOL big_send(SOCKET s, const char *p, int n) { u_long nb = 1; return !ioctlsocket(s, FIONBIO, &nb) && send(s, p, n, 0) == n; }
/* reads to the end of the connection; *err: 0 a clean end, else the error. -1: other bytes than sent */
static int read_all(SOCKET s, const char *want, int n, int *err)
{
    static char b[1 << 18]; int got = 0, k; DWORD limit = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&limit, sizeof limit);
    while ((k = recv(s, b, sizeof b, 0)) > 0) {
        if (got + k > n || memcmp(b, want + got, (size_t)k)) return -1;
        got += k;
    }
    *err = k ? WSAGetLastError() : 0;
    return got;
}
enum { WHOLE, RESET };
static const struct end { const char *name; int close, linger, kill, exit_self, shut, cleanup, result; } ends[] = {
    { .name = "closesocket ExitProcess", .close = 1, .linger = -1, .result = WHOLE },
    { .name = "closesocket TerminateProcess from outside", .close = 1, .linger = -1, .kill = 1, .result = WHOLE },
    { .name = "closesocket TerminateProcess of itself", .close = 1, .linger = -1, .exit_self = 1, .result = WHOLE },
    { .name = "shutdown closesocket ExitProcess", .close = 1, .linger = -1, .shut = 1, .result = WHOLE },
    { .name = "WSACleanup ExitProcess", .linger = -1, .cleanup = 1, .result = WHOLE },   /* (not recorded: as closesocket) */
    { .name = "ExitProcess alone", .linger = -1, .result = RESET },
    { .name = "TerminateProcess alone", .linger = -1, .kill = 1, .result = RESET },
    { .name = "linger 0 closesocket ExitProcess", .close = 1, .linger = 0, .result = RESET },
    { .name = "linger 5 closesocket ExitProcess", .close = 1, .linger = 5, .result = RESET },   /* closesocket: 10035 */
};
static int child(const struct end *e, USHORT port, HANDLE done)
{
    char *p = pattern(); SOCKET s = connect_to(port);
    struct linger l = { e->linger >= 0, (u_short)e->linger };
    if (s == INVALID_SOCKET || (e->linger >= 0 && setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l))) return 20;
    if (!big_send(s, p, BIG)) return 21;
    if (e->shut && shutdown(s, SD_SEND)) return 22;
    if (e->close) { int r = closesocket(s); if (e->linger == 5 ? r != SOCKET_ERROR || WSAGetLastError() != WSAEWOULDBLOCK : r) return 23; }
    if (e->cleanup && WSACleanup()) return 24;
    SetEvent(done);
    if (e->kill) Sleep(20000);   /* (the parent ends it) */
    if (e->exit_self) TerminateProcess(GetCurrentProcess(), 7);
    ExitProcess(7);
}
static void rest(void)
{
    char *want = pattern(), self[MAX_PATH], cmd[MAX_PATH + 100]; SOCKET l = listener(); SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE done = CreateEventA(&sa, FALSE, FALSE, NULL);
    GetModuleFileNameA(NULL, self, sizeof self);
    for (int i = 0; i < (int)(sizeof ends / sizeof *ends); i++) {
        const struct end *e = ends + i; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; DWORD code = 0; int err = -1;
        snprintf(cmd, sizeof cmd, "\"%s\" child %d %u %u", self, i, port_of(l), (unsigned)(UINT_PTR)done);
        CHECK(CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess");
        SOCKET s = accept(l, NULL, NULL);
        CHECK(WaitForSingleObject(done, 5000) == WAIT_OBJECT_0, "%s", e->name);
        if (e->kill) CHECK(TerminateProcess(pi.hProcess, 7), "TerminateProcess");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 7, "%s: exit code %lu", e->name, code);   /* (its end waits for no reader) */
        int got = read_all(s, want, BIG, &err);
        CHECK(e->result == WHOLE ? got == BIG && !err : got >= 0 && got < BIG && err == WSAECONNRESET, "%s: %d of %d bytes, end %d", e->name, got, BIG, err);
        closesocket(s); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    closesocket(l); CloseHandle(done); free(want);
}
/* 24 sockets with a rest, each closed, then the end of the process. The helper starts 300 ms late, its channel holds a few */
enum { CROWD = 24 };
static int crowd_child(USHORT port)
{
    char *p = pattern();
    for (int i = 0; i < CROWD; i++) { SOCKET s = connect_to(port); if (!big_send(s, p, PART) || closesocket(s)) return 21; }
    ExitProcess(7);
}
static void crowd(void)
{
    char *want = pattern(), self[MAX_PATH], cmd[MAX_PATH + 100]; SOCKET l = listener(), a[CROWD]; int whole = 0, err = -1;
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; DWORD code = 0;
    GetModuleFileNameA(NULL, self, sizeof self); snprintf(cmd, sizeof cmd, "\"%s\" crowd-child %u", self, port_of(l));
    CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    for (int i = 0; i < CROWD; i++) a[i] = INVALID_SOCKET;
    for (int i = 0; i < CROWD; i++) {
        fd_set f; FD_ZERO(&f); FD_SET(l, &f); struct timeval tv = { 10, 0 };   /* (a child that ended early connects no more) */
        int ready = select(0, &f, NULL, NULL, &tv); CHECK(ready == 1, "no connection %d", i);
        if (ready != 1) break;
        a[i] = accept(l, NULL, NULL);
    }
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 7, "exit code %lu", code);
    for (int i = 0; i < CROWD; i++) { if (read_all(a[i], want, PART, &err) == PART && !err) whole++; closesocket(a[i]); }
    CHECK(whole == CROWD, "%d of %d whole", whole, CROWD);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); closesocket(l); free(want);
}
/* exactly n bytes of a connection that stays open; -1: other bytes than sent */
static int read_part(SOCKET s, const char *want, int n)
{
    static char b[1 << 18]; int got = 0, k; DWORD limit = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&limit, sizeof limit);
    for (; got < n && (k = recv(s, b, n - got < (int)sizeof b ? n - got : (int)sizeof b, 0)) > 0; got += k) if (memcmp(b, want + got, (size_t)k)) return -1;
    return got;
}
static BOOL close_later(SOCKET s)   /* the rest leaves in the background: 10035 until it has, at most 5 s */
{
    for (int i = 0; i < 500; i++, Sleep(10)) { if (!closesocket(s)) return TRUE; if (WSAGetLastError() != WSAEWOULDBLOCK) break; }
    return FALSE;
}
static DWORD WINAPI receiver(void *p) { char b[4]; return (DWORD)recv((SOCKET)p, b, sizeof b, 0); }
static void many(void)
{
    char *want = pattern(); SOCKET l = listener(), a[70], c, s; int whole = 0, err = -1, n = sizeof(struct linger);
    /* the program's own SO_LINGER while a rest is kept, for a second handle and after it has gone */
    struct linger g = { 9, 9 }, five = { 1, 5 }, off = { 0, 0 };
    c = connect_to(port_of(l)); s = accept(l, NULL, NULL);
    CHECK(big_send(c, want, PART) && !getsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&g, &n) && !g.l_onoff && !g.l_linger, "linger %d %d", g.l_onoff, g.l_linger);
    CHECK(!setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&five, sizeof five) && !getsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&g, &n) && g.l_onoff == 1 && g.l_linger == 5, "linger %d %d", g.l_onoff, g.l_linger);
    CHECK(closesocket(c) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "closesocket");
    HANDLE d; CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)c, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    CHECK(!getsockopt((SOCKET)d, SOL_SOCKET, SO_LINGER, (char *)&g, &n) && g.l_onoff == 1 && g.l_linger == 5, "second handle: linger %d %d", g.l_onoff, g.l_linger);
    CloseHandle(d);
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)c, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS) && closesocket((SOCKET)d) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "closesocket of one of two handles");   /* (q1440.linger.DuplicateHandle) */
    CHECK(CloseHandle(d), "CloseHandle");
    CHECK(closesocket(c) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "closesocket of the last one");
    BOOL dont = TRUE; CHECK(!setsockopt(c, SOL_SOCKET, SO_DONTLINGER, (char *)&dont, sizeof dont) && !getsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&g, &n) && !g.l_onoff, "SO_DONTLINGER");
    CHECK(!setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&five, sizeof five) && !shutdown(c, SD_SEND) && read_all(s, want, PART, &err) == PART && !err, "end %d", err);
    CHECK(!getsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&g, &n) && g.l_onoff == 1 && g.l_linger == 5, "afterwards: linger %d %d", g.l_onoff, g.l_linger);
    CHECK(!setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&off, sizeof off) && !closesocket(c), "closesocket"); closesocket(s);
    /* the peer resets while a rest is kept */
    c = connect_to(port_of(l)); s = accept(l, NULL, NULL); struct linger zero = { 1, 0 }; char b; n = sizeof g; g = five; dont = FALSE; int dn = sizeof dont;
    CHECK(big_send(c, want, PART) && !setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&zero, sizeof zero) && !closesocket(s), "send");
    fd_set f; FD_ZERO(&f); FD_SET(c, &f); struct timeval tv = { 3, 0 };
    CHECK(select(0, &f, NULL, NULL, &tv) == 1 && recv(c, &b, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET, "the reset"); Sleep(50);
    CHECK(!getsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&g, &n) && !g.l_onoff && !g.l_linger, "after a reset: linger %d %d", g.l_onoff, g.l_linger);
    CHECK(!getsockopt(c, SOL_SOCKET, SO_DONTLINGER, (char *)&dont, &dn) && dont == 1, "after a reset: SO_DONTLINGER %d", dont); closesocket(c);
    /* SO_LINGER and a rest: closesocket gives 10035 and the handle stays, whoever else has the socket; it closes once the peer has read (q1440.linger.*) */
    c = connect_to(port_of(l)); s = accept(l, NULL, NULL);
    CHECK(big_send(c, want, PART) && !setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&five, sizeof five) && DuplicateHandle(GetCurrentProcess(), (HANDLE)c, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS), "send");
    CHECK(closesocket(c) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "closesocket beside a second handle");
    CHECK(read_part(s, want, PART) == PART, "beside a second handle"); CHECK(close_later(c), "closesocket again");
    CHECK(send((SOCKET)d, want, 2, 0) == 2 && !closesocket((SOCKET)d) && read_all(s, want, 2, &err) == 2 && !err, "the second handle: end %d", err); closesocket(s);
    /* the same with a child that has inherited the handle (CreateProcess gives the rest 2 s in which the peer reads nothing) */
    char self[MAX_PATH], cmd[MAX_PATH + 100]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE go = CreateEventA(&sa, TRUE, FALSE, NULL);
    GetModuleFileNameA(NULL, self, sizeof self); snprintf(cmd, sizeof cmd, "\"%s\" hold %u", self, (unsigned)(UINT_PTR)go);
    c = connect_to(port_of(l)); s = accept(l, NULL, NULL);
    CHECK(big_send(c, want, PART) && !setsockopt(c, SOL_SOCKET, SO_LINGER, (char *)&five, sizeof five) && SetHandleInformation((HANDLE)c, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "send");
    CHECK(CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcess");
    CHECK(closesocket(c) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "closesocket of a socket that a child has too");
    CHECK(read_part(s, want, PART) == PART, "a child has the socket too"); CHECK(close_later(c), "closesocket again"); SetEvent(go);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "the child"); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(go); closesocket(s);
    /* a thread waits in recv on the socket that is closed */
    c = connect_to(port_of(l)); s = accept(l, NULL, NULL);
    HANDLE t = CreateThread(NULL, 0, receiver, (void *)c, 0, NULL); Sleep(50);
    CHECK(send(c, want, 1, 0) == 1, "send"); u_long nb = 1; CHECK(!ioctlsocket(c, FIONBIO, &nb) && send(c, want + 1, PART - 1, 0) == PART - 1 && !closesocket(c), "send");
    CHECK(read_all(s, want, PART, &err) == PART && !err, "with a waiting thread: end %d", err);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the thread waits on"); CloseHandle(t); closesocket(s);
    /* the accepting side sends, and its port can be used again at once */
    c = connect_to(port_of(l)); s = accept(l, NULL, NULL);
    struct sockaddr_in at = loop4(port_of(l)); SOCKET l2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(big_send(s, want, PART) && !closesocket(s) && !closesocket(l) && !bind(l2, (struct sockaddr *)&at, sizeof at) && !listen(l2, 128), "the port");
    CHECK(read_all(c, want, PART, &err) == PART && !err, "end %d", err); closesocket(c); closesocket(l2);
    l = listener();
    for (int i = 0; i < 70; i++) {
        c = connect_to(port_of(l)); a[i] = accept(l, NULL, NULL);
        CHECK(big_send(c, want, PART) && !closesocket(c), "socket %d", i);
    }
    for (int i = 0; i < 70; i++) { if (read_all(a[i], want, PART, &err) == PART && !err) whole++; closesocket(a[i]); }
    CHECK(whole == 70, "%d of 70 whole", whole);
    closesocket(l); free(want);
}
static void stall(void)   /* TITANIA_TEST_SEND_STALL=400 */
{
    char *want = pattern(); SOCKET l = listener(); int err = -1, got = 0, k; static char b[1 << 17];
    for (int stopped = 0; stopped < 2; stopped++) {
        SOCKET c = connect_to(port_of(l)), s = accept(l, NULL, NULL);
        CHECK(big_send(c, want, BIG) && !closesocket(c), "send");
        if (stopped) {   /* a peer that reads no more: an error, no clean end */
            Sleep(1500);
            got = read_all(s, want, BIG, &err);
            CHECK(got >= 0 && got < BIG && err == WSAECONNRESET, "stopped: %d bytes, end %d", got, err);
        } else {         /* a slow one, much longer than the limit in all */
            while ((k = recv(s, b, sizeof b, 0)) > 0) { got += k; if (got < BIG / 2) Sleep(30); }
            CHECK(got == BIG && !k, "slow: %d of %d bytes, last %d", got, BIG, k);
        }
        closesocket(s);
    }
    closesocket(l); free(want);
}

/* ---- answers */
static void names(void)
{
    char own[256] = ""; struct hostent *h; unsigned char list[8][4]; int n = 0;
    CHECK(!gethostname(own, sizeof own), "gethostname");
    h = gethostbyname(own); CHECK(h, "own name");
    for (; h && n < 8 && h->h_addr_list[n]; n++) memcpy(list[n], h->h_addr_list[n], 4);
    for (int i = 0; i < 2; i++) {
        h = gethostbyname(i ? "" : NULL);
        CHECK(h && !strcmp(h->h_name, own), "%s: %s, own %s", i ? "\"\"" : "NULL", h ? h->h_name : "-", own);
        for (int k = 0; h && k <= n && k < 8; k++) CHECK(k == n ? !h->h_addr_list[k] : h->h_addr_list[k] && !memcmp(h->h_addr_list[k], list[k], 4), "address %d", k);
    }
    h = gethostbyname("localhost"); CHECK(h && *(ULONG *)h->h_addr_list[0] == htonl(INADDR_LOOPBACK) && !h->h_addr_list[1] && !strcmp(h->h_name, own), "localhost: %s", h ? h->h_name : "-");
    CHECK(!gethostbyname(" ") && WSAGetLastError() == WSAHOST_NOT_FOUND, "blank");
    h = gethostbyname("127.0.0.1"); CHECK(h && !strcmp(h->h_name, "127.0.0.1"), "127.0.0.1");
    /* the asynchronous one */
    HWND w = CreateWindowA("static", "", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL); MSG m; char buf[MAXGETHOSTSTRUCT];
    HANDLE q = WSAAsyncGetHostByName(w, WM_APP, "localhost", buf, sizeof buf);
    CHECK(q && GetMessageA(&m, w, WM_APP, WM_APP) > 0 && !WSAGETASYNCERROR(m.lParam) && !strcmp(((struct hostent *)buf)->h_name, own), "WSAAsyncGetHostByName localhost: %s", ((struct hostent *)buf)->h_name);
    q = WSAAsyncGetHostByName(w, WM_APP, "", buf, sizeof buf);
    CHECK(q && GetMessageA(&m, w, WM_APP, WM_APP) > 0 && (HANDLE)m.wParam == q && !WSAGETASYNCERROR(m.lParam), "WSAAsyncGetHostByName");
    h = (struct hostent *)buf; CHECK(q && !strcmp(h->h_name, own) && (!n || !memcmp(h->h_addr_list[0], list[0], 4)), "WSAAsyncGetHostByName: %s", q ? h->h_name : "-");
    DestroyWindow(w);
}
static void small_datagrams(void)   /* recorded: SO_RCVBUF counts the bytes of the datagrams */
{
    enum { SIZE = 2 << 20, LEN = 100 };
    SOCKET r = udp4(), s = udp4(); struct sockaddr_in a = loop4(port_of(r)); char b[LEN] = { 0 }; int size = SIZE, len = sizeof size, sent = 0, got = 0; u_long nb = 1;
    CHECK(!setsockopt(r, SOL_SOCKET, SO_RCVBUF, (char *)&size, sizeof size) && !getsockopt(r, SOL_SOCKET, SO_RCVBUF, (char *)&size, &len) && size == SIZE, "SO_RCVBUF %d", size);
    for (; sent < SIZE / LEN; sent++) if (sendto(s, b, LEN, 0, (struct sockaddr *)&a, sizeof a) != LEN) break;
    ioctlsocket(r, FIONBIO, &nb);
    while (recv(r, b, LEN, 0) == LEN) got++;
    /* what the host allows: net.core.rmem_max, twice, 1280 bytes for each */
    HANDLE h = CreateFileA("Z:\\proc\\sys\\net\\core\\rmem_max", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    char t[32] = ""; DWORD k = 0; ReadFile(h, t, sizeof t - 1, &k, NULL); CloseHandle(h);
    long long most = strtoll(t, NULL, 10) * 2 / 1280; int host = most < sent ? (int)most : sent;
    if (host < sent) printf("the host's net.core.rmem_max %s allows %d of %d datagrams\n", t, host, sent);
    CHECK(sent == SIZE / LEN && host > 0 && got >= host, "%d of %d datagrams, the host allows %d", got, sent, host);
    closesocket(r); closesocket(s);
}
struct wait { SOCKET s; int kind, ret, err; HANDLE in; };
static DWORD WINAPI waiting(void *p)
{
    struct wait *w = p; char b[8]; struct timeval tv = { 3, 0 };
    SetEvent(w->in);
    if (w->kind == 0) w->ret = recvfrom(w->s, b, sizeof b, 0, NULL, NULL);
    else { fd_set r; FD_ZERO(&r); FD_SET(w->s, &r); w->ret = select(0, &r, NULL, NULL, &tv); }
    w->err = WSAGetLastError();
    return 0;
}
/* a datagram to a dead port and at once one to a living one: what waits hears of the reset */
static void reset_wakes(void)
{
    SOCKET dead = udp4(), live = udp4(); struct sockaddr_in da = loop4(port_of(dead)), la = loop4(port_of(live));
    closesocket(dead);
    for (int kind = 0; kind < 3; kind++) {
        int late = 0;
        for (int i = 0; i < 6; i++) {
            SOCKET s = udp4(); struct wait w = { s, kind, 0, 0, CreateEventA(NULL, FALSE, FALSE, NULL) }; HANDLE t = NULL; WSAOVERLAPPED ov = { 0 }; char b[8]; WSABUF v = { sizeof b, b }; DWORD fl = 0, n = 0;
            if (kind < 2) { t = CreateThread(NULL, 0, waiting, &w, 0, NULL); WaitForSingleObject(w.in, 5000); Sleep(10); }
            else { ov.hEvent = w.in; CHECK(WSARecvFrom(s, &v, 1, NULL, &fl, NULL, NULL, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "not pending"); }
            sendto(s, "a", 1, 0, (struct sockaddr *)&da, sizeof da); sendto(s, "b", 1, 0, (struct sockaddr *)&la, sizeof la);
            if (WaitForSingleObject(t ? t : w.in, 100) != WAIT_OBJECT_0) late++;
            else if (t) CHECK(kind ? w.ret == 1 : w.ret == SOCKET_ERROR && w.err == WSAECONNRESET, "kind %d: %d, error %d", kind, w.ret, w.err);
            else CHECK(!WSAGetOverlappedResult(s, &ov, &n, FALSE, &fl) && WSAGetLastError() == WSAECONNRESET, "overlapped");
            closesocket(s);
            if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
            CloseHandle(w.in);
        }
        CHECK(!late, "kind %d: %d of 6 not told", kind, late);
    }
    closesocket(live);
}
static int timed_select(fd_set *r, fd_set *w, fd_set *e, int *ms)
{
    struct timeval tv = { 0, 200000 }; LARGE_INTEGER a, b, hz; QueryPerformanceFrequency(&hz); QueryPerformanceCounter(&a);
    int n = select(0, r, w, e, &tv);
    QueryPerformanceCounter(&b); *ms = (int)((b.QuadPart - a.QuadPart) * 1000 / hz.QuadPart);
    return n;
}
static void select_time(void)
{
    static const struct { const char *name; int set; } t[] = { { "refused connect, write", 1 }, { "refused connect, read", 0 }, { "both ends shut down, except", 2 }, { "reset by the peer, except", 2 } };
    for (int kind = 0; kind < 4; kind++) {
        SOCKET l = listener(), s, o = INVALID_SOCKET; u_long nb = 1; fd_set f, rd, *set[3] = { NULL, NULL, NULL }; USHORT port = port_of(l); int ms = 0, r;
        if (kind < 2) {
            struct sockaddr_in a = loop4(port); closesocket(l); l = INVALID_SOCKET;
            s = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(s, FIONBIO, &nb);
            CHECK(connect(s, (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "connect");
        } else {
            s = connect_to(port); o = accept(l, NULL, NULL);
            if (kind == 2) CHECK(!shutdown(s, SD_SEND) && !shutdown(o, SD_SEND), "shutdown");
            else { struct linger z = { 1, 0 }; setsockopt(o, SOL_SOCKET, SO_LINGER, (char *)&z, sizeof z); closesocket(o); o = INVALID_SOCKET; Sleep(20); }
        }
        set[t[kind].set] = &f; FD_ZERO(&f); FD_SET(s, &f);
        r = timed_select(set[0], set[1], set[2], &ms);
        CHECK(!r && !f.fd_count && ms >= 190, "%s: %d after %d ms", t[kind].name, r, ms);
        /* another socket that gets ready ends it at once */
        SOCKET u = udp4(); struct sockaddr_in ua = loop4(port_of(u)); FD_ZERO(&rd); FD_SET(u, &rd); FD_ZERO(&f); FD_SET(s, &f);
        sendto(u, "x", 1, 0, (struct sockaddr *)&ua, sizeof ua);
        if (t[kind].set) { set[0] = &rd; r = timed_select(set[0], set[1], set[2], &ms); CHECK(r == 1 && rd.fd_count == 1 && !f.fd_count, "%s: with another: %d", t[kind].name, r); }
        FD_ZERO(&f); FD_SET(s, &f);
        if (kind < 2) { r = timed_select(NULL, NULL, &f, &ms); CHECK(r == 1 && f.fd_count == 1, "refused, except: %d", r); }
        else {   /* recorded: readable and writable at once, not in the except set */
            fd_set w = f, e = f; rd = f; r = timed_select(&rd, &w, &e, &ms);
            CHECK(r == 2 && rd.fd_count == 1 && w.fd_count == 1 && !e.fd_count && ms < 100, "%s: all sets: %d", t[kind].name, r);
        }
        closesocket(u); closesocket(s); if (o != INVALID_SOCKET) closesocket(o); if (l != INVALID_SOCKET) closesocket(l);
    }
}

/* ---- df: the payload says what the bit has to be. The readings are sweep162's (run16, q1440.options.fragment.ipv4.udp.*) */
static void df(USHORT port)
{
    struct { const char *name; int opt, val, dontfragment, discover; } t[] = {
        { "0 fresh", 0, 0, 0, 0 }, { "1 DF1", 14, 1, 1, 0 }, { "0 DF0", 14, 0, 0, 0 }, { "1 MD1", 71, 1, 1, 1 }, { "0 MD2", 71, 2, 0, 2 } };
    for (int i = 0; i < 5; i++) {
        SOCKET s = udp4(); struct sockaddr_in a = loop4(port); int v = -1, n = sizeof v;
        if (t[i].opt) CHECK(!setsockopt(s, IPPROTO_IP, t[i].opt, (char *)&t[i].val, sizeof(int)), "%s", t[i].name);
        CHECK(!getsockopt(s, IPPROTO_IP, 14, (char *)&v, &n) && v == t[i].dontfragment, "%s: IP_DONTFRAGMENT %d", t[i].name, v); v = -1; n = sizeof v;
        CHECK(!getsockopt(s, IPPROTO_IP, 71, (char *)&v, &n) && v == t[i].discover, "%s: IP_MTU_DISCOVER %d", t[i].name, v);
        CHECK(sendto(s, t[i].name, (int)strlen(t[i].name), 0, (struct sockaddr *)&a, sizeof a) > 0, "sendto");
        closesocket(s);
    }
    /* an IPv6 socket that sends IPv4 */
    SOCKET s = socket(AF_INET6, SOCK_DGRAM, 0); struct sockaddr_in6 a = { 0 }; int off = 0, v = 0, n = sizeof v;
    CHECK(s != INVALID_SOCKET && !getsockopt(s, IPPROTO_IPV6, 14, (char *)&v, &n) && v == 0, "IPV6_DONTFRAG %d", v); v = -1; n = sizeof v;
    CHECK(!getsockopt(s, IPPROTO_IPV6, 71, (char *)&v, &n) && v == 0, "IPV6_MTU_DISCOVER %d", v);
    a.sin6_family = AF_INET6; a.sin6_port = port; a.sin6_addr.s6_addr[10] = a.sin6_addr.s6_addr[11] = 0xFF; a.sin6_addr.s6_addr[12] = 127; a.sin6_addr.s6_addr[15] = 1;
    CHECK(!setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&off, sizeof off) && sendto(s, "0 mapped", 8, 0, (struct sockaddr *)&a, sizeof a) == 8, "mapped");
    closesocket(s);
}

/* ---- connect: TITANIA_TEST_CONNECT_LIMIT=1500 instead of 21000 ms, 10.9.0.2 is a dead address */
static void connect_time(int from, int to)
{
    static const struct { int maxrt, wait, dead, from, to; } t[] = { { 0, 3000, 1, 1400, 2300 }, { 1, 3000, 1, 900, 1450 }, { 40, 2000, 0, 1950, 2900 } };
    SOCKET s[3]; int v, n = sizeof v; u_long nb = 1; struct sockaddr_in a = loop4(htons(9)); LARGE_INTEGER hz, b, e; QueryPerformanceFrequency(&hz);
    a.sin_addr.s_addr = inet_addr("10.9.0.2");
    for (int i = from; i < to; i++) {
        s[i] = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(s[i], FIONBIO, &nb);
        if (t[i].maxrt) CHECK(!setsockopt(s[i], IPPROTO_TCP, 5, (char *)&t[i].maxrt, sizeof(int)), "TCP_MAXRT");
        int fresh = -5; n = sizeof v; getsockopt(s[i], IPPROTO_TCP, 5, (char *)&fresh, &n);
        QueryPerformanceCounter(&b);
        CHECK(connect(s[i], (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "connect");
        v = -6; n = sizeof v; CHECK(!getsockopt(s[i], IPPROTO_TCP, 5, (char *)&v, &n) && v == fresh, "TCP_MAXRT reads %d, before %d", v, fresh);
        fd_set f; FD_ZERO(&f); FD_SET(s[i], &f); struct timeval tv = { t[i].wait / 1000, t[i].wait % 1000 * 1000 };
        int r = select(0, NULL, NULL, &f, &tv), err = 0; QueryPerformanceCounter(&e); n = sizeof err;
        int ms = (int)((e.QuadPart - b.QuadPart) * 1000 / hz.QuadPart);
        getsockopt(s[i], SOL_SOCKET, SO_ERROR, (char *)&err, &n);
        CHECK(r == t[i].dead && err == (t[i].dead ? WSAETIMEDOUT : 0) && ms >= t[i].from && ms <= t[i].to, "TCP_MAXRT %d: %d, error %d after %d ms", t[i].maxrt, r, err, ms);
        closesocket(s[i]);
    }
}
/* connected: a peer that does not read for longer than that keeps its connection */
static void late_peer(void)
{
    LPFN_CONNECTEX ex = NULL; GUID g = WSAID_CONNECTEX; DWORD k = 0, fl = 0; WSAOVERLAPPED ov = { 0 }; SOCKET l = listener(), c = udp4(), p; char *want = pattern(); int err = -1; struct sockaddr_in a;
    closesocket(c); c = socket(AF_INET, SOCK_STREAM, 0); a = loop4(0); bind(c, (struct sockaddr *)&a, sizeof a); a = loop4(port_of(l));
    CHECK(!WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &ex, sizeof ex, &k, NULL, NULL), "ConnectEx"); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK((ex(c, (struct sockaddr *)&a, sizeof a, NULL, 0, NULL, &ov) || WSAGetLastError() == WSA_IO_PENDING) && WSAGetOverlappedResult(c, &ov, &k, TRUE, &fl) && !setsockopt(c, SOL_SOCKET, 0x7010, NULL, 0), "ConnectEx");
    p = accept(l, NULL, NULL);
    CHECK(big_send(c, want, PART), "send"); connect_time(2, 3);   /* (2 s) */
    CHECK(!shutdown(c, SD_SEND) && read_all(p, want, PART, &err) == PART && !err, "a peer that reads late: end %d", err);
    closesocket(c); closesocket(p); closesocket(l); CloseHandle(ov.hEvent); free(want);
}

int main(int argc, char **argv)
{
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    const char *a = argc > 1 ? argv[1] : "";
    if (!strcmp(a, "child")) return child(ends + atoi(argv[2]), (USHORT)atoi(argv[3]), (HANDLE)(UINT_PTR)strtoul(argv[4], NULL, 10));
    if (!strcmp(a, "crowd-child")) return crowd_child((USHORT)atoi(argv[2]));
    if (!strcmp(a, "hold")) return WaitForSingleObject((HANDLE)(UINT_PTR)strtoul(argv[2], NULL, 10), 20000) != WAIT_OBJECT_0;
    if (!strcmp(a, "rest")) rest();
    else if (!strcmp(a, "crowd")) crowd();
    else if (!strcmp(a, "many")) many();
    else if (!strcmp(a, "stall")) stall();
    else if (!strcmp(a, "answers")) { names(); small_datagrams(); reset_wakes(); select_time(); }
    else if (!strcmp(a, "connect")) connect_time(0, 2);
    else if (!strcmp(a, "late")) late_peer();
    else if (!strcmp(a, "df")) df(htons((USHORT)atoi(argv[2])));
    else { printf("which?\n"); return 2; }
    if (!g_fail) printf("TEST_SOCKETS2_1440 OK\n");
    return g_fail != 0;
}
