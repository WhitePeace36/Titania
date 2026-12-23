/* Sockets, Wave 1440. Only over loopback; wake-ups are counted, no time is measured. One argument per run line:
 *   waits      recv, send and TransmitFile behind queued overlapped calls sleep until those are done, and everything that ends
 *              such a wait still ends it (T-K); the last close ends a stream receive with 10053 (sweep162 closesocket_during.*)
 *   order      overlapped calls of several sockets: the order of one socket, cancelling, a thread that ends
 *   answers    OWN-8, as recorded (sweep162 select, arrays, connect.refused, names, options.fragment) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { int w_ = WSAGetLastError(); g_fail++; printf("FAIL line %d: %s (error %d): ", __LINE__, #c, w_); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define PENDING(call) CHECK((call) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "not pending")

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
static void tcp_pair(SOCKET *c, SOCKET *s)   /* small buffers: a few hundred KB fill them */
{
    struct sockaddr_in a = loop4(0); int one = 1, size = 65536;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!setsockopt(l, SOL_SOCKET, SO_RCVBUF, (char *)&size, sizeof size) && !bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 4), "listener");
    a = loop4(port_of(l));
    *c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!setsockopt(*c, SOL_SOCKET, SO_SNDBUF, (char *)&size, sizeof size) && !connect(*c, (struct sockaddr *)&a, sizeof a), "connect");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "accept");
    setsockopt(*c, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    setsockopt(*s, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof one);
    closesocket(l);
}

/* ---- waits */
static long wakes(void)   /* how often the calling thread went to sleep */
{
    char b[8192]; DWORD n = 0;
    HANDLE h = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE || !ReadFile(h, b, sizeof b - 1, &n, NULL)) n = 0;
    CloseHandle(h); b[n] = 0;
    const char *v = strstr(b, "\nvoluntary_ctxt_switches:");
    CHECK(v, "no counter");
    return v ? strtol(v + 25, NULL, 10) : 0;
}
enum { RECV, SEND, XMIT, ROUTINES };
static const char *const kinds[] = { "recv", "send", "TransmitFile", "recv" };
struct call { SOCKET s; int kind, ret, err; char b[2]; long wakes; HANDLE in, thread, ran; };
static void CALLBACK routine(DWORD err, DWORD n, WSAOVERLAPPED *ov, DWORD fl) { (void)fl; if (!err && n == 1) SetEvent(ov->hEvent); }
static DWORD WINAPI call_thread(void *p)
{
    struct call *c = p; TRANSMIT_FILE_BUFFERS t = { (void *)"x", 1, NULL, 0 };
    static char rb[2]; static WSAOVERLAPPED ov[2]; WSABUF wb[2] = { { 1, rb }, { 1, rb + 1 } }; DWORD fl = 0;
    if (c->kind == ROUTINES) for (int i = 0; i < 2; i++) { memset(&ov[i], 0, sizeof ov[i]); ov[i].hEvent = c->ran; PENDING(WSARecv(c->s, &wb[i], 1, NULL, &fl, &ov[i], routine)); }
    long before = wakes();
    SetEvent(c->in);
    c->ret = c->kind == SEND ? send(c->s, "x", 1, 0) : c->kind == XMIT ? TransmitFile(c->s, NULL, 0, 0, NULL, &t, 0) : recv(c->s, c->b, 1, 0);
    c->err = WSAGetLastError();
    c->wakes = wakes() - before;
    return 0;
}
static void start(struct call *c, SOCKET s, int kind)
{
    memset(c, 0, sizeof *c);
    c->s = s; c->kind = kind; c->in = CreateEventW(NULL, TRUE, FALSE, NULL); c->ran = CreateEventW(NULL, FALSE, FALSE, NULL);
    c->thread = CreateThread(NULL, 0, call_thread, c, 0, NULL);
    CHECK(!WaitForSingleObject(c->in, 5000), "the thread does not start");
}
static void ends(struct call *c, int ret, int err, int line)
{
    if (WaitForSingleObject(c->thread, 5000)) { g_fail++; printf("FAIL line %d: %s does not end\n", line, kinds[c->kind]); fflush(stdout); ExitProcess(1); }
    if (c->ret != ret || (ret < 0 && c->err != err)) { g_fail++; printf("FAIL line %d: %s: %d, error %d, not %d, %d\n", line, kinds[c->kind], c->ret, c->err, ret, err); fflush(stdout); }
    CloseHandle(c->thread); CloseHandle(c->in); CloseHandle(c->ran);
}
#define ENDS(c, ret, err) ends(c, ret, err, __LINE__)
enum { FULL = 4 << 20 };
static void part_waits(void)
{
    static char big[FULL], got[65536]; char q[1]; struct call k; SOCKET c, s; DWORD fl, n, ms = 50;
    WSABUF wq = { 1, q }, wbig = { FULL, big };
    for (int kind = RECV; kind <= XMIT; kind++) {   /* asleep, not awake every 5 (TransmitFile: 1) ms; then in its turn */
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); fl = 0;
        tcp_pair(&c, &s);
        if (kind == RECV) PENDING(WSARecv(c, &wq, 1, NULL, &fl, &ov, NULL)); else PENDING(WSASend(c, &wbig, 1, NULL, 0, &ov, NULL));
        start(&k, c, kind);
        Sleep(200);
        if (kind == RECV) CHECK(send(s, "ab", 2, 0) == 2, "send");
        else for (long all = 0; all <= FULL; ) {
            int r = recv(s, got, sizeof got, 0);
            CHECK(r > 0, "recv"); if (r <= 0) break;
            all += r;
            if (all > FULL) CHECK(all == FULL + 1 && got[r - 1] == 'x' && (r == 1 || !got[r - 2]), "%s: not the last byte", kinds[kind]);
        }
        CHECK(WSAGetOverlappedResult(c, &ov, &n, TRUE, &fl) && n == (kind == RECV ? 1 : FULL), "the queued one: %lu", n);
        ENDS(&k, 1, 0);
        if (kind == RECV) CHECK(q[0] == 'a' && k.b[0] == 'b', "order: %c %c", q[0], k.b[0]);
        CHECK(k.wakes <= 15, "%s slept %ld times", kinds[kind], k.wakes);
        printf("%s: slept %ld times\n", kinds[kind], k.wakes);
        CloseHandle(ov.hEvent); closesocket(c); closesocket(s);
    }
    for (int how = 0; how < 7; how++) {   /* what ends the wait */
        WSAOVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); fl = 0;
        tcp_pair(&c, &s);
        if (how >= 4) PENDING(WSASend(c, &wbig, 1, NULL, 0, &ov, NULL)); else PENDING(WSARecv(c, &wq, 1, NULL, &fl, &ov, NULL));
        if (how == 0 || how == 4) setsockopt(c, SOL_SOCKET, how ? SO_SNDTIMEO : SO_RCVTIMEO, (char *)&ms, sizeof ms);
        start(&k, c, how >= 4 ? SEND : RECV);
        Sleep(30);
        switch (how) {
        case 0: case 4: ENDS(&k, -1, WSAETIMEDOUT); break;
        case 1: CHECK(!shutdown(c, SD_RECEIVE), "shutdown"); ENDS(&k, -1, WSAESHUTDOWN); break;
        case 5: CHECK(!shutdown(c, SD_SEND), "shutdown"); ENDS(&k, -1, WSAESHUTDOWN); break;
        case 2:
            CHECK(CancelIoEx((HANDLE)c, &ov) && !WSAGetOverlappedResult(c, &ov, &n, TRUE, &fl) && WSAGetLastError() == WSA_OPERATION_ABORTED, "CancelIoEx");
            CHECK(send(s, "z", 1, 0) == 1, "send"); ENDS(&k, 1, 0); CHECK(k.b[0] == 'z', "%c", k.b[0]);
            break;
        case 3: case 6: closesocket(c); c = INVALID_SOCKET; ENDS(&k, -1, how == 3 ? WSAECONNABORTED : WSAEINTR); break;
        }
        closesocket(s); if (c != INVALID_SOCKET) closesocket(c);
        CHECK(!WaitForSingleObject(ov.hEvent, 5000), "case %d: the queued one goes on", how);
        CloseHandle(ov.hEvent);
    }
    /* completion routines of the queued calls run in the wait, each as its call is done */
    tcp_pair(&c, &s);
    start(&k, c, ROUTINES);
    CHECK(send(s, "1", 1, 0) == 1 && !WaitForSingleObject(k.ran, 2000), "the first routine waits for the second call");
    CHECK(send(s, "2", 1, 0) == 1 && !WaitForSingleObject(k.ran, 2000), "the second routine");
    CHECK(send(s, "3", 1, 0) == 1, "send"); ENDS(&k, 1, 0); CHECK(k.b[0] == '3', "%c", k.b[0]);
    /* no overlapped call: the last close */
    start(&k, c, RECV); Sleep(30); closesocket(c); ENDS(&k, -1, WSAECONNABORTED);
    closesocket(s);
}

/* ---- order */
enum { SOCKS = 4, EACH = 64 };
struct one { WSAOVERLAPPED ov; int sock, no; unsigned char b[4]; };
static DWORD WINAPI leaves(void *p)
{
    struct one *o = p; WSABUF wb = { sizeof o->b, (char *)o->b }; DWORD fl = 0;
    PENDING(WSARecv((SOCKET)o->sock, &wb, 1, NULL, &fl, &o->ov, NULL));
    return 0;
}
static void part_order(void)
{
    static struct one r[SOCKS][EACH]; SOCKET s[SOCKS], t = udp4(); struct sockaddr_in a[SOCKS]; DWORD fl, n; ULONG_PTR key; OVERLAPPED *ov; int next[SOCKS] = { 0 };
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    for (int i = 0; i < SOCKS; i++) {
        s[i] = udp4(); a[i] = loop4(port_of(s[i]));
        CHECK(CreateIoCompletionPort((HANDLE)s[i], port, (ULONG_PTR)i, 0) == port, "port");
        for (int k = 0; k < EACH; k++) {
            WSABUF wb = { 4, (char *)r[i][k].b }; r[i][k].sock = i; r[i][k].no = k; fl = 0;
            PENDING(WSARecv(s[i], &wb, 1, NULL, &fl, &r[i][k].ov, NULL));
        }
    }
    for (int k = 0; k < EACH; k++) for (int i = 0; i < SOCKS; i++) { unsigned char b[4] = { (unsigned char)i, (unsigned char)k }; CHECK(sendto(t, (char *)b, 4, 0, (struct sockaddr *)&a[i], sizeof a[i]) == 4, "sendto"); }
    for (int k = 0; k < SOCKS * EACH; k++) {
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 5000), "completion %d", k); if (g_fail) return;
        struct one *o = (struct one *)ov;
        CHECK(n == 4 && key == (ULONG_PTR)o->sock && o->no == next[o->sock]++ && o->b[0] == o->sock && o->b[1] == o->no, "socket %d: call %d has datagram %d of %d", o->sock, o->no, o->b[1], o->b[0]);
    }
    /* a call is over when CancelIoEx or closesocket returns, whichever thread finishes it: nobody writes to it any more */
    for (int k = 0; k < 400; k++) {
        struct one *o = &r[k % SOCKS][0]; WSABUF wb = { 4, (char *)o->b }; SOCKET u = k % 8 < SOCKS ? s[k % SOCKS] : udp4(); struct sockaddr_in to = loop4(port_of(u));
        memset(&o->ov, 0, sizeof o->ov); fl = 0;
        PENDING(WSARecv(u, &wb, 1, NULL, &fl, &o->ov, NULL));
        CHECK(sendto(t, "wxyz", 4, 0, (struct sockaddr *)&to, sizeof to) == 4, "sendto");
        if (u == s[k % SOCKS]) CancelIoEx((HANDLE)u, &o->ov); else closesocket(u);
        CHECK(o->ov.Internal != 0x103, "round %d: still pending", k);
        if (u == s[k % SOCKS]) { CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 5000) || GetLastError() == ERROR_OPERATION_ABORTED, "round %d", k); if (o->ov.Internal) recv(u, (char *)o->b, 4, 0); }
        memset(o, 0xCC, sizeof *o);
        if (g_fail) return;
    }
    Sleep(20);
    for (int i = 0; i < SOCKS; i++) for (unsigned j = 0; j < sizeof r[0][0]; j++) CHECK(((unsigned char *)&r[i][0])[j] == 0xCC, "socket %d: written after its end", i);
    /* a thread that ends takes its calls with it, on every socket */
    for (int i = 0; i < 8; i++) {
        struct one o = { 0 }; o.sock = (int)udp4();
        HANDLE h = CreateThread(NULL, 0, leaves, &o, 0, NULL);
        CHECK(!WaitForSingleObject(h, 5000) && (DWORD)o.ov.Internal == 0xC0000120, "a call of an ended thread: %#lx", (DWORD)o.ov.Internal);
        CloseHandle(h); closesocket((SOCKET)o.sock);
    }
    for (int i = 0; i < SOCKS; i++) closesocket(s[i]);
    closesocket(t); CloseHandle(port);
}

/* ---- answers */
#define ERR(call, want) do { WSASetLastError(0); int r_ = (call), e_ = WSAGetLastError(); CHECK(r_ == SOCKET_ERROR && e_ == (want), "%d, error %d", r_, e_); } while (0)
static void part_answers(void)
{
    SOCKET c, s; tcp_pair(&c, &s);
    static const struct timeval over[] = { { 0, -1 }, { -1, -1 }, { -1, 0 }, { (-2147483647 - 1), 0 }, { -5, 500000 }, { -1, 1000000 }, { 0, (-2147483647 - 1) }, { (-2147483647 - 1), (-2147483647 - 1) } };
    for (unsigned i = 0; i < sizeof over / sizeof *over; i++) {
        fd_set r; struct timeval tv = over[i];
        FD_ZERO(&r); FD_SET(s, &r); WSASetLastError(5);
        CHECK(!select(0, &r, NULL, NULL, &tv) && !WSAGetLastError() && !r.fd_count, "row %u", i);
        FD_ZERO(&r); FD_SET(c, &r);
        CHECK(select(0, NULL, &r, NULL, &tv) == 1 && r.fd_count == 1, "row %u, ready", i);
    }
    /* seconds and microseconds are added: ready data ends the first at once, 1 s - 0.9 s is waited out */
    fd_set r; struct timeval tv = { 1, -900000 }; FD_ZERO(&r); FD_SET(s, &r);
    ULONGLONG t = GetTickCount64();
    CHECK(!select(0, &r, NULL, NULL, &tv) && GetTickCount64() - t >= 85, "{1,-900000}: %llu ms", GetTickCount64() - t);

    SOCKET fresh = socket(AF_INET, SOCK_STREAM, 0), u = udp4(); struct sockaddr_in a = loop4(port_of(u)); char b[4] = "abc"; WSABUF wb = { 3, b }; DWORD n;
    for (int o = 0; o < 2; o++) {
        WSAOVERLAPPED ov = { 0 }, *p = o ? &ov : NULL;
        static const DWORD counts[] = { 0, 0x20000001, 0x7FFFFFFF, 0xFFFFFFFF };
        for (int k = 0; k < 6; k++) {
            WSABUF *w = k < 4 ? &wb : NULL; DWORD cnt = k < 4 ? counts[k] : k - 4;
            ERR(WSASend(c, w, cnt, &n, 0, p, NULL), WSAEINVAL); ERR(WSASend(fresh, w, cnt, &n, 0, p, NULL), WSAENOTCONN); ERR(WSASend(u, w, cnt, &n, 0, p, NULL), WSAENOTCONN);
            ERR(WSASendTo(c, w, cnt, &n, 0, NULL, 0, p, NULL), WSAEINVAL); ERR(WSASendTo(u, w, cnt, &n, 0, (struct sockaddr *)&a, sizeof a, p, NULL), WSAEINVAL);
        }
    }
    closesocket(fresh); closesocket(c); closesocket(s);

    a = loop4(port_of(u)); int v = -1, l = sizeof v;   /* a UDP port: nobody listens there for TCP */
    c = socket(AF_INET, SOCK_STREAM, 0);
    ERR(connect(c, (struct sockaddr *)&a, sizeof a), WSAECONNREFUSED);
    CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &l) && !v, "blocking connect: SO_ERROR %d", v);
    closesocket(c); c = socket(AF_INET, SOCK_STREAM, 0); u_long one = 1; ioctlsocket(c, FIONBIO, &one);
    ERR(connect(c, (struct sockaddr *)&a, sizeof a), WSAEWOULDBLOCK);
    FD_ZERO(&r); FD_SET(c, &r); tv.tv_sec = 5; tv.tv_usec = 0;
    CHECK(select(0, NULL, NULL, &r, &tv) == 1, "refused");
    for (int k = 0; k < 2; k++) CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &l) && v == WSAECONNREFUSED, "non-blocking connect: SO_ERROR %d", v);
    closesocket(c);

    for (int df = 0; df < 2; df++) for (int md = 1; md <= 3; md++) {
        c = socket(AF_INET, SOCK_DGRAM, 0); v = df;
        CHECK(!setsockopt(c, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, sizeof v), "IP_DONTFRAGMENT");
        v = md; ERR(setsockopt(c, IPPROTO_IP, 71 /* IP_MTU_DISCOVER */, (char *)&v, sizeof v), WSAEINVAL);
        CHECK(!getsockopt(c, IPPROTO_IP, IP_DONTFRAGMENT, (char *)&v, &l) && v == df, "IP_DONTFRAGMENT %d", v);
        closesocket(c);
    }

    a = loop4(htons(80));
    for (int size = 0; size <= 11; size++) {
        char h[16], sv[16]; WCHAR hw[16], sw[16]; memset(h, '#', sizeof h); memset(sv, '#', sizeof sv);
        for (int i = 0; i < 16; i++) hw[i] = sw[i] = '#';
        int want = size && size < 10 ? ERROR_INSUFFICIENT_BUFFER : 0, got = getnameinfo((struct sockaddr *)&a, sizeof a, h, size, sv, 16, NI_NUMERICHOST | NI_NUMERICSERV), len = size < 10 ? size : 10;
        CHECK(got == want && !memcmp(h, "127.0.0.1", len) && h[len] == '#', "host %d: %d", size, got);
        want = size < 10 ? WSAEFAULT : 0; got = GetNameInfoW((struct sockaddr *)&a, sizeof a, hw, size, NULL, 0, NI_NUMERICHOST | NI_NUMERICSERV);
        CHECK(got == want && (want ? hw[0] == '#' : !wcscmp(hw, L"127.0.0.1")), "hostW %d: %d", size, got);
        want = size && size < 5 ? ERROR_INSUFFICIENT_BUFFER : 0; got = GetNameInfoW((struct sockaddr *)&a, sizeof a, NULL, 0, sw, size, 0); len = size < 5 ? size : 5;
        CHECK(got == want && !memcmp(sw, L"http", len * 2) && sw[len] == '#', "serviceW %d: %d", size, got);
    }
    closesocket(u);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = { { "waits", part_waits }, { "order", part_order }, { "answers", part_answers } };
    WSADATA wd;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wd), "WSAStartup");
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (argc > 1 && strcmp(argv[1], parts[i].name)) continue;
        int before = g_fail; ULONGLONG t0 = GetTickCount64();
        parts[i].fn();
        printf("%s: %s, %llu ms\n", parts[i].name, g_fail == before ? "ok" : "FAILED", GetTickCount64() - t0);
        fflush(stdout);
    }
    WSACleanup();
    printf(g_fail ? "TEST_SOCKETS_1440 FAILED %d\n" : "TEST_SOCKETS_1440 OK\n", g_fail);
    return g_fail != 0;
}
