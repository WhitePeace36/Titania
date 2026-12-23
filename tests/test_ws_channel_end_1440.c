/* Wave 1440 (CT-1): how a webservices.dll channel ends: a receive timeout faults the channel, an abort does not close
 * the socket under a thread that accepts, a thread ended by TerminateThread inside an I/O holds up no close, a closed UDP channel
 * leaves its listener alone, and an answer over UDP goes to a whole address.
 * Of two threads that send or receive on one channel at the same time one is refused; a frame given up half read is its end.
 * usage: test_ws_channel_end_1440.exe [timeout | abort | kill | udp | peer | opened | pairs | frame | connect | http] */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <webservices.h>
#include <stdio.h>
#include <string.h>

HRESULT WINAPI WsAbortChannel(WS_CHANNEL *channel, WS_ERROR *error);   /* (not in the MinGW header) */
#define E_TIMED_OUT_ ((HRESULT)0x803D0006)   /* WS_E_OPERATION_TIMED_OUT, WS_E_OPERATION_ABORTED, WS_S_END */
#define E_ABORTED_ ((HRESULT)0x803D0004)
#define S_END_ ((HRESULT)0x003D0001)
#define E_INVALID_OPERATION_ ((HRESULT)0x803D0003)   /* WS_E_INVALID_OPERATION, WS_E_ENDPOINT_DISCONNECTED */
#define E_FAULTED_ ((HRESULT)0x803D0001)   /* WS_E_OBJECT_FAULTED */
#define E_DISCONNECTED_ ((HRESULT)0x803D0014)
static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)

static USHORT g_port;
static WS_LISTENER *open_listener(WS_CHANNEL_TYPE type, WS_CHANNEL_BINDING binding, const WCHAR *url)
{
    WS_LISTENER *l = NULL;
    WCHAR text[64];
    HRESULT hr = WsCreateListener(type, binding, NULL, 0, NULL, &l, NULL);
    CHECK(hr == S_OK, "WsCreateListener %08lx", hr);
    for (g_port = 24400; g_port < 24450; g_port++) {
        swprintf(text, 64, url, g_port);
        WS_STRING u = { (ULONG)wcslen(text), text };
        if ((hr = WsOpenListener(l, &u, NULL, NULL)) == S_OK) return l;
        WsResetListener(l, NULL);
    }
    CHECK(0, "WsOpenListener %08lx", hr);
    return NULL;
}
static WS_LISTENER *tcp_listener(void) { return open_listener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, L"net.tcp://127.0.0.1:%u/"); }
static WS_CHANNEL *channel(WS_LISTENER *l, ULONG timeout)
{
    WS_CHANNEL *ch = NULL;
    WS_CHANNEL_PROPERTY p = { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &timeout, sizeof timeout };
    HRESULT hr = WsCreateChannelForListener(l, &p, 1, &ch, NULL);
    CHECK(hr == S_OK, "WsCreateChannelForListener %08lx", hr);
    return ch;
}
static SOCKET client(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(g_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(!connect(s, (void *)&sa, sizeof sa), "connect %d", WSAGetLastError());
    return s;
}
/* .NET Message Framing: version 1.0, mode duplex, via, encoding, end of the preamble */
static const char preamble[] = "\0\1\0" "\1\2" "\2\7net.tcp" "\3\10" "\14";

static WS_XML_STRING g_act = WS_XML_STRING_VALUE("urn:titania:N"), g_loc = WS_XML_STRING_VALUE("N"), g_ns = WS_XML_STRING_VALUE("urn:titania:end");
static WS_ELEMENT_DESCRIPTION g_body = { &g_loc, &g_ns, WS_INT32_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION g_desc = { &g_act, &g_body };
static HRESULT send_value(WS_CHANNEL *ch, int value)
{
    WS_MESSAGE *m = NULL;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsSendMessage(ch, m, &g_desc, WS_WRITE_REQUIRED_VALUE, &value, sizeof value, NULL, NULL);
    if (m) WsFreeMessage(m);
    return hr;
}
static HRESULT receive_value(WS_CHANNEL *ch, int *value)
{
    const WS_MESSAGE_DESCRIPTION *d = &g_desc;
    WS_MESSAGE *m = NULL;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsReceiveMessage(ch, m, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, value, sizeof *value, NULL, NULL, NULL);
    if (m) WsFreeMessage(m);
    return hr;
}

static HRESULT receive(WS_CHANNEL *ch)
{
    WS_MESSAGE *m = NULL;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsReadMessageStart(ch, m, NULL, NULL);
    if (m) WsFreeMessage(m);
    return hr;
}

typedef struct { int op; WS_LISTENER *l; WS_CHANNEL *ch; volatile HRESULT hr; HANDLE th; } job;
enum { ACCEPT, RECEIVE, RECEIVE_ALL, SEND, ABORT, CLOSE, FREE, CLOSE_LISTENER, FREE_LISTENER, CALL, FREE_PROXY };   /* (the last two: ch is a proxy) */
static DWORD WINAPI worker(void *p)
{
    job *j = p;
    switch (j->op) {
    case ACCEPT: j->hr = WsAcceptChannel(j->l, j->ch, NULL, NULL); break;
    case RECEIVE: j->hr = receive(j->ch); break;
    case RECEIVE_ALL: do j->hr = receive(j->ch); while (j->hr != E_TIMED_OUT_); break;
    case SEND: j->hr = send_value(j->ch, 1); break;
    case ABORT: j->hr = WsAbortChannel(j->ch, NULL); break;
    case CLOSE: j->hr = WsCloseChannel(j->ch, NULL, NULL); break;
    case FREE: WsFreeChannel(j->ch); j->hr = S_OK; break;
    case CLOSE_LISTENER: j->hr = WsCloseListener(j->l, NULL, NULL); break;
    case FREE_LISTENER: WsFreeListener(j->l); j->hr = S_OK; break;
    case CALL: {
        int v = 1;
        const void *arg = &v;
        WS_OPERATION_DESCRIPTION o = { 1, &g_desc, NULL, 0, 0, 1, NULL, NULL, WS_NON_RPC_LITERAL_OPERATION };
        j->hr = WsCall((WS_SERVICE_PROXY *)j->ch, &o, &arg, NULL, NULL, 0, NULL, NULL);
        break;
    }
    case FREE_PROXY: WsFreeServiceProxy((WS_SERVICE_PROXY *)j->ch); j->hr = S_OK; break;
    }
    return 0;
}
static void start(job *j, int op, WS_LISTENER *l, WS_CHANNEL *ch)
{
    *j = (job){ op, l, ch, 1, NULL };
    j->th = CreateThread(NULL, 0, worker, j, 0, NULL);
}
/* in a thread of its own: it may hang */
static BOOL finishes(int op, WS_LISTENER *l, WS_CHANNEL *ch, HRESULT *hr, const char *what)
{
    static job j[32];
    static int n;
    job *k = &j[n++ % 32];
    start(k, op, l, ch);
    BOOL ok = WaitForSingleObject(k->th, 2000) == WAIT_OBJECT_0;
    CHECK(ok, "%s hangs", what);
    if (hr) *hr = k->hr;
    return ok;
}
/* a channel with a client whose session is open */
static WS_CHANNEL *accepted(WS_LISTENER *l, ULONG timeout, SOCKET *s)
{
    char ack = 0;
    WS_CHANNEL *ch = channel(l, timeout);
    *s = client();
    send(*s, preamble, sizeof preamble - 1, 0);
    HRESULT hr = WsAcceptChannel(l, ch, NULL, NULL);
    CHECK(hr == S_OK && recv(*s, &ack, 1, 0) == 1 && ack == 0x0B, "accept %08lx, acknowledge %d", hr, ack);
    return ch;
}

static int state(WS_CHANNEL *ch)
{
    WS_CHANNEL_STATE st = -1;
    WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_STATE, &st, sizeof st, NULL);
    return st;
}

/* RECORDED (Windows 11 10.0.26100, tools/win_probe/sweep150_oracle.c, q1440.ws.ws.*). WsReceiveMessage.receive_timeout_500 and
 * timeout_1000.receive.nothing_comes: when nothing came in time the channel is faulted, whatever comes later. The end of a
 * session that is still open is WS_S_END */
static void timeout_test(void)
{
    SOCKET s;
    WS_LISTENER *l = tcp_listener();
    WS_CHANNEL *ch = accepted(l, 150, &s);
    ULONGLONG t = GetTickCount64();
    HRESULT hr = receive(ch);
    t = GetTickCount64() - t;
    CHECK(hr == E_TIMED_OUT_ && t >= 140 && t < 1500, "a silent peer: %08lx after %lu ms", hr, (ULONG)t);
    send(s, "\7", 1, 0);   /* the end record */
    hr = receive(ch);
    CHECK(hr == E_FAULTED_ && state(ch) == WS_CHANNEL_STATE_FAULTED, "a receive after the timeout: %08lx, state %d", hr, state(ch));
    closesocket(s);
    WsFreeChannel(ch);

    ch = accepted(l, 3000, &s);
    send(s, "\7", 1, 0);
    hr = receive(ch);
    CHECK(hr == S_END_, "the end of the session: %08lx", hr);
    closesocket(s);
    WsFreeChannel(ch);
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

/* The accepting thread is stopped inside the preamble while the channel is aborted. An abort that closes the socket leaves
 * its number to the next socket, and the thread goes on reading there: forced with new connections that have data waiting. */
static void abort_test(void)
{
    enum { N = 24 };
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0), mine[N], other[N];
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int len = sizeof sa;
    CHECK(!bind(srv, (void *)&sa, sizeof sa) && !listen(srv, N) && !getsockname(srv, (void *)&sa, &len), "listen");
    WS_LISTENER *l = tcp_listener();
    WS_CHANNEL *ch = channel(l, 5000);
    SOCKET s = client();
    send(s, preamble, 3, 0);
    job a;
    start(&a, ACCEPT, l, ch);
    Sleep(100);
    CHECK(WaitForSingleObject(a.th, 0) == WAIT_TIMEOUT, "the accept is over before the preamble: %08lx", a.hr);
    SuspendThread(a.th);
    WsAbortChannel(ch, NULL);
    for (int i = 0; i < N; i++) {
        other[i] = socket(AF_INET, SOCK_STREAM, 0);
        connect(other[i], (void *)&sa, sizeof sa);
        send(other[i], preamble + 3, sizeof preamble - 4, 0);
        mine[i] = accept(srv, NULL, NULL);
    }
    ResumeThread(a.th);
    CHECK(WaitForSingleObject(a.th, 2000) == WAIT_OBJECT_0 && FAILED(a.hr), "the aborted accept: %08lx", a.hr);
    for (int i = 0; i < N; i++) {
        char buf[64];
        int n = recv(mine[i], buf, sizeof buf, 0);
        CHECK(n == sizeof preamble - 4 && !memcmp(buf, preamble + 3, n), "the accept read from another connection (%d bytes left)", n);
        u_long back = 0;
        ioctlsocket(other[i], FIONREAD, &back);
        CHECK(!back, "the accept wrote to another connection");
        closesocket(mine[i]);
        closesocket(other[i]);
    }
    closesocket(s);
    closesocket(srv);
    finishes(FREE, NULL, ch, NULL, "WsFreeChannel after an abort");
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

/* a thread that TerminateThread ended inside the I/O never leaves it: nothing may wait for it */
static void end_inside(job *j)
{
    Sleep(100);
    CHECK(WaitForSingleObject(j->th, 0) == WAIT_TIMEOUT, "not inside the call: %08lx", j->hr);
    TerminateThread(j->th, 1);
    WaitForSingleObject(j->th, INFINITE);
}
static void kill_test(void)
{
    static job j[5];
    SOCKET s[3];
    HRESULT hr = S_OK;
    WS_LISTENER *l = tcp_listener();

    WS_CHANNEL *ch = accepted(l, 30000, &s[0]);
    start(&j[0], RECEIVE, NULL, ch);
    end_inside(&j[0]);
    if (finishes(RECEIVE, NULL, ch, &hr, "WsReadMessageStart after a reader was ended")) CHECK(FAILED(hr), "WsReadMessageStart after a reader was ended: %08lx", hr);
    if (finishes(CLOSE, NULL, ch, &hr, "WsCloseChannel after a reader was ended")) {
        char c;
        CHECK(hr == S_OK, "WsCloseChannel after a reader was ended: %08lx", hr);
        CHECK(recv(s[0], &c, 1, 0) <= 0, "the connection is still open");
        finishes(FREE, NULL, ch, NULL, "WsFreeChannel after a reader was ended");
    }

    ch = accepted(l, 30000, &s[1]);   /* freed without a close */
    start(&j[1], RECEIVE, NULL, ch);
    end_inside(&j[1]);
    finishes(FREE, NULL, ch, NULL, "WsFreeChannel after a reader was ended");

    ch = channel(l, 30000);   /* inside the preamble */
    s[2] = client();
    start(&j[2], ACCEPT, l, ch);
    end_inside(&j[2]);
    finishes(FREE, NULL, ch, NULL, "WsFreeChannel after an accepting thread was ended");

    start(&j[3], ACCEPT, l, channel(l, 30000));   /* waiting for a connection */
    end_inside(&j[3]);
    if (finishes(CLOSE_LISTENER, l, NULL, &hr, "WsCloseListener after an accepting thread was ended")) WsFreeListener(l);

    l = tcp_listener();   /* a listener freed under a thread that accepts */
    ch = channel(l, 30000);
    start(&j[4], ACCEPT, l, ch);
    Sleep(100);
    if (finishes(FREE_LISTENER, l, NULL, NULL, "WsFreeListener during WsAcceptChannel"))
        CHECK(WaitForSingleObject(j[4].th, 2000) == WAIT_OBJECT_0 && FAILED(j[4].hr), "WsAcceptChannel during WsFreeListener: %08lx", j[4].hr);
    for (int i = 0; i < 3; i++) closesocket(s[i]);
}

static SOCKET udp_at(const char *ip, USHORT *port)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(*port), .sin_addr.s_addr = inet_addr(ip) };
    int len = sizeof sa;
    CHECK(!bind(s, (void *)&sa, sizeof sa) && !getsockname(s, (void *)&sa, &len), "bind %s:%u", ip, *port);
    *port = ntohs(sa.sin_port);
    return s;
}
static void udp_to_listener(SOCKET s)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(g_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    sendto(s, "x", 1, 0, (void *)&to, sizeof to);
}
/* the channels of a UDP listener share its socket: the end of one is not the end of the others */
static void udp_test(void)
{
    USHORT port = 0;
    SOCKET s = udp_at("127.0.0.1", &port);
    WS_LISTENER *l = open_listener(WS_CHANNEL_TYPE_DUPLEX, WS_UDP_CHANNEL_BINDING, L"soap.udp://127.0.0.1:%u/");
    WS_CHANNEL *a = channel(l, 5000), *b = channel(l, 200);
    HRESULT hr = WsAcceptChannel(l, a, NULL, NULL), hr2 = WsAcceptChannel(l, b, NULL, NULL);
    CHECK(hr == S_OK && hr2 == S_OK, "WsAcceptChannel %08lx %08lx", hr, hr2);
    job r;
    start(&r, RECEIVE, NULL, a);
    Sleep(100);
    finishes(CLOSE, NULL, a, &hr, "WsCloseChannel during a receive");
    CHECK(WaitForSingleObject(r.th, 1000) == WAIT_OBJECT_0 && r.hr == E_ABORTED_, "the receive of the closed channel: %08lx", r.hr);
    hr = receive(b);
    CHECK(hr == E_TIMED_OUT_, "the other channel without a message: %08lx", hr);
    udp_to_listener(s);
    HRESULT got = receive(b);   /* (no envelope: an error, but not the end and no timeout) */
    CHECK(got != S_END_ && got != E_TIMED_OUT_ && got != E_ABORTED_, "the other channel with a message: %08lx", got);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(g_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    sendto(s, "", 0, 0, (void *)&to, sizeof to);
    got = receive(b);
    CHECK(FAILED(got) && got != E_TIMED_OUT_, "an empty datagram: %08lx", got);
    /* two channels wait and one gets the message: the other one's timeout still counts */
    WS_CHANNEL *c = channel(l, 200);
    job two[2];
    WsAcceptChannel(l, c, NULL, NULL);
    start(&two[0], RECEIVE_ALL, NULL, b);
    start(&two[1], RECEIVE_ALL, NULL, c);
    for (int i = 0; i < 20; i++) { Sleep(5); udp_to_listener(s); }
    for (int i = 0; i < 2; i++) CHECK(WaitForSingleObject(two[i].th, 2000) == WAIT_OBJECT_0, "a receive waits for ever after another channel took the message");
    if (g_fail) return;
    WsFreeChannel(c);
    WsFreeChannel(a);
    WsFreeChannel(b);
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
    closesocket(s);
}

/* Two peers with other addresses and other ports take turns while a second thread answers. A half-changed address is one
 * peer's address with the other one's port: sockets there must stay empty. The peers are ::ffff:127.0.0.x, where port and
 * address lie 20 bytes apart: in a channel whose copy crosses a cache line, another processor can see one without the
 * other. One channel for each place that a 16-byte aligned one can have in a cache line, so that one does.
 * The order of two copies in the kernel cannot be forced: the old runtime fails here in about every third run only. */
static volatile LONG g_stop, g_sent;
static DWORD WINAPI udp_reader(void *ch)
{
    while (!g_stop) receive(ch);
    return 0;
}
static DWORD WINAPI udp_sender(void *p)
{
    SOCKET *s = p;
    while (!g_stop) { udp_to_listener(s[0]); udp_to_listener(s[1]); }
    return 0;
}
static DWORD WINAPI udp_answers(void *ch)
{
    static WS_XML_STRING act = WS_XML_STRING_VALUE("urn:titania:Rep"), loc = WS_XML_STRING_VALUE("Rep"), ns = WS_XML_STRING_VALUE("urn:titania:udp");
    static WS_ELEMENT_DESCRIPTION body = { &loc, &ns, WS_INT32_TYPE, NULL };
    static WS_MESSAGE_DESCRIPTION d = { &act, &body };
    WS_MESSAGE *m = NULL;
    int value = 1;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    while (hr == S_OK && !g_stop) {
        hr = WsSendMessage(ch, m, &d, WS_WRITE_REQUIRED_VALUE, &value, sizeof value, NULL, NULL);
        WsResetMessage(m, NULL);
        InterlockedIncrement(&g_sent);
    }
    CHECK(hr == S_OK, "WsSendMessage %08lx", hr);
    WsFreeMessage(m);
    return 0;
}
static void peer_test(void)
{
    USHORT pa = 0, pb = 0;
    SOCKET s[2] = { udp_at("127.0.0.1", &pa), udp_at("127.0.0.2", &pb) }, trap[2] = { udp_at("127.0.0.1", &pb), udp_at("127.0.0.2", &pa) };
    WS_LISTENER *l = open_listener(WS_CHANNEL_TYPE_DUPLEX, WS_UDP_CHANNEL_BINDING, L"soap.udp://[::]:%u/");
    WS_CHANNEL *all[64], *ch[4] = { 0 };
    void *gap[64];
    int n_all = 0, found = 0;
    while (n_all < 64 && found < 4) {
        WS_CHANNEL *c = all[n_all] = channel(l, 500);
        WS_HEAP *h = NULL;   /* (other sizes between the channels) */
        if (n_all & 1) WsCreateHeap(4096, 0, NULL, 0, &h, NULL);
        gap[n_all++] = h;
        WS_CHANNEL **at = &ch[(ULONG_PTR)c / 16 % 4];
        if (!*at) { *at = c; found++; }
    }
    printf("peer: %d places among %d channels\n", found, n_all);
    for (int i = 0; i < 4; i++) {
        if (!ch[i]) continue;
        WsAcceptChannel(l, ch[i], NULL, NULL);
        udp_to_listener(s[0]);
        receive(ch[i]);
        g_stop = 0;
        HANDLE th[4] = { CreateThread(NULL, 0, udp_reader, ch[i], 0, NULL), CreateThread(NULL, 0, udp_sender, s, 0, NULL),
                         CreateThread(NULL, 0, udp_answers, ch[i], 0, NULL), CreateThread(NULL, 0, udp_sender, s, 0, NULL) };
        Sleep(400);
        g_stop = 1;
        WaitForMultipleObjects(4, th, TRUE, 5000);
    }
    u_long n[2] = { 0 }, right[2] = { 0 };
    for (int i = 0; i < 2; i++) { ioctlsocket(trap[i], FIONREAD, &n[i]); ioctlsocket(s[i], FIONREAD, &right[i]); }
    printf("peer: %ld answers\n", g_sent);
    CHECK(right[0] && right[1], "answers did not reach both peers");
    CHECK(!n[0] && !n[1], "an answer went to one peer's address and the other one's port");
    while (n_all--) {
        WsFreeChannel(all[n_all]);
        if (gap[n_all]) WsFreeHeap(gap[n_all]);
    }
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

/* a UDP channel opened with WsOpenChannel, closed, freed, aborted while another thread receives: that one ends */
static void opened_test(void)
{
    static const struct { int op; const char *what; } t[] = { { CLOSE, "WsCloseChannel" }, { ABORT, "WsAbortChannel" }, { FREE, "WsFreeChannel" } };
    static job r[3];
    static const WCHAR url[] = L"soap.udp://127.0.0.1:24399/";
    for (int i = 0; i < 3; i++) {
        WS_CHANNEL *ch = NULL;
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), (WCHAR *)url }, NULL, NULL, NULL };
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX, WS_UDP_CHANNEL_BINDING, NULL, 0, NULL, &ch, NULL), hr2 = WsOpenChannel(ch, &ep, NULL, NULL);
        CHECK(hr == S_OK && hr2 == S_OK, "WsOpenChannel %08lx %08lx", hr, hr2);
        start(&r[i], RECEIVE, NULL, ch);
        Sleep(50);
        CHECK(WaitForSingleObject(r[i].th, 0) == WAIT_TIMEOUT, "the receive did not wait: %08lx", r[i].hr);
        BOOL over = finishes(t[i].op, NULL, ch, NULL, t[i].what);
        CHECK(WaitForSingleObject(r[i].th, 1000) == WAIT_OBJECT_0 && r[i].hr == E_ABORTED_, "a receive during %s: %08lx", t[i].what, r[i].hr);
        if (over && t[i].op != FREE) finishes(FREE, NULL, ch, NULL, "WsFreeChannel after the receive");
    }
}

/* Two threads send whole messages on one net.tcp channel, two receive them. RECORDED: WsSendMessage.two_threads: who comes while
 * the other one is inside the call is refused with 803D0003, and what was sent arrives. (The threads ask again then.) */
enum { PAIR_N = 300 };
static volatile LONG g_seen[2 * PAIR_N], g_next;
static DWORD WINAPI pair_sender(void *ch)
{
    for (LONG v; (v = InterlockedIncrement(&g_next) - 1) < 2 * PAIR_N; ) {
        HRESULT hr;
        while ((hr = send_value(ch, v)) == E_INVALID_OPERATION_) SwitchToThread();
        CHECK(hr == S_OK, "message %ld of two senders: %08lx", v, hr);
        if (hr != S_OK) return 1;
    }
    return 0;
}
static DWORD WINAPI pair_receiver(void *ch)
{
    for (int i = 0, v = -1; i < PAIR_N; i++) {
        HRESULT hr;
        while ((hr = receive_value(ch, &v)) == E_INVALID_OPERATION_) SwitchToThread();
        CHECK(hr == S_OK && v >= 0 && v < 2 * PAIR_N, "message %d of a receiver: %08lx, value %d", i, hr, v);
        if (hr != S_OK) return 1;
        InterlockedIncrement(&g_seen[v]);
    }
    return 0;
}
static void pairs_test(void)
{
    WS_LISTENER *l = tcp_listener();
    WS_CHANNEL *in = channel(l, 3000), *out = NULL;
    WCHAR url[64];
    swprintf(url, 64, L"net.tcp://127.0.0.1:%u/", g_port);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
    job a;
    start(&a, ACCEPT, l, in);
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, NULL, &out, NULL), hr2 = WsOpenChannel(out, &ep, NULL, NULL);
    CHECK(hr == S_OK && hr2 == S_OK && WaitForSingleObject(a.th, 2000) == WAIT_OBJECT_0 && a.hr == S_OK, "open %08lx %08lx, accept %08lx", hr, hr2, a.hr);
    HANDLE th[4] = { CreateThread(NULL, 0, pair_receiver, in, 0, NULL), CreateThread(NULL, 0, pair_receiver, in, 0, NULL),
                     CreateThread(NULL, 0, pair_sender, out, 0, NULL), CreateThread(NULL, 0, pair_sender, out, 0, NULL) };
    CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0, "two senders and two receivers hang");
    int wrong = 0;
    for (int i = 0; i < 2 * PAIR_N; i++) wrong += g_seen[i] != 1;
    CHECK(!wrong, "%d of %d messages lost or doubled", wrong, 2 * PAIR_N);
    if (g_fail) return;

    /* a second bare Start while the first one's message is open, an End on the wrong channel (RECORDED: WsWriteMessageStart.
     * second_message, WsReadMessageStart.second_message.*, WsWriteMessageEnd and WsReadMessageEnd.on_another_channel) */
    WS_MESSAGE *m[4];
    int v = 7;
    for (int i = 0; i < 4; i++) {
        WsCreateMessageForChannel(i < 2 ? out : in, NULL, 0, &m[i], NULL);
        if (i < 2) WsInitializeMessage(m[i], WS_BLANK_MESSAGE, NULL, NULL);
        if (i < 2) WsSetHeader(m[i], WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &g_act, sizeof g_act, NULL);
    }
    hr = WsWriteMessageStart(out, m[0], NULL, NULL);
    hr2 = WsWriteMessageStart(out, m[1], NULL, NULL);
    CHECK(hr == S_OK && hr2 == E_INVALID_OPERATION_, "WsWriteMessageStart twice: %08lx %08lx", hr, hr2);
    hr = WsWriteBody(m[0], &g_body, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL);
    hr2 = WsWriteMessageEnd(in, m[0], NULL, NULL);
    CHECK(hr2 == E_INVALIDARG, "WsWriteMessageEnd on another channel: %08lx", hr2);
    hr2 = WsWriteMessageEnd(out, m[0], NULL, NULL);
    CHECK(hr == S_OK && hr2 == S_OK, "the first message goes on: %08lx %08lx", hr, hr2);
    hr = send_value(out, 8);
    CHECK(hr == S_OK, "WsSendMessage after the End: %08lx", hr);
    hr = WsReadMessageStart(in, m[2], NULL, NULL);
    hr2 = WsReadMessageStart(in, m[3], NULL, NULL);
    CHECK(hr == S_OK && hr2 == E_INVALID_OPERATION_, "WsReadMessageStart twice: %08lx %08lx", hr, hr2);
    v = 0;
    hr = WsReadBody(m[2], &g_body, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL);
    hr2 = WsReadMessageEnd(out, m[2], NULL, NULL);
    CHECK(hr2 == E_INVALIDARG, "WsReadMessageEnd on another channel: %08lx", hr2);
    hr2 = WsReadMessageEnd(in, m[2], NULL, NULL);
    CHECK(hr == S_OK && hr2 == S_OK && v == 7, "the first message is still there: %08lx %08lx, value %d", hr, hr2, v);
    hr = receive_value(in, &v);
    CHECK(hr == S_OK && v == 8, "the next message: %08lx, value %d", hr, v);
    for (int i = 0; i < 4; i++) WsFreeMessage(m[i]);
    WsFreeChannel(out);
    WsFreeChannel(in);
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

/* A receive that gives up inside a frame: the next bytes are the rest of it, not a record (07 is the end record). RECORDED:
 * timeout_1000.receive.stops_in_the_message: 803D0006 and a faulted channel; q1440.ws.ws2.WsReceiveMessage.two_wait: a second
 * receive meanwhile is refused at once */
static void frame_test(void)
{
    SOCKET s;
    WS_LISTENER *l = tcp_listener();
    WS_CHANNEL *ch = accepted(l, 600, &s);
    job a, b;
    send(s, "\6\12ab", 4, 0);
    start(&a, RECEIVE, NULL, ch);
    Sleep(300);
    start(&b, RECEIVE, NULL, ch);
    CHECK(WaitForSingleObject(b.th, 2000) == WAIT_OBJECT_0 && b.hr == E_INVALID_OPERATION_, "a second receive behind half a frame: %08lx", b.hr);
    CHECK(WaitForSingleObject(a.th, 0) == WAIT_TIMEOUT, "the first receive is over: %08lx", a.hr);
    CHECK(WaitForSingleObject(a.th, 2000) == WAIT_OBJECT_0 && a.hr == E_TIMED_OUT_, "half a frame: %08lx", a.hr);
    send(s, "\7", 1, 0);
    HRESULT after = receive(ch);
    CHECK(after == E_FAULTED_ && state(ch) == WS_CHANNEL_STATE_FAULTED, "a receive after half a frame: %08lx, state %d", after, state(ch));
    closesocket(s);
    WsFreeChannel(ch);

    ch = accepted(l, 600, &s);   /* a record that does not exist */
    send(s, "\125\7", 2, 0);
    HRESULT hr = receive(ch), hr2 = receive(ch);
    CHECK(FAILED(hr) && hr2 == E_DISCONNECTED_, "an unknown record: %08lx, after it %08lx", hr, hr2);
    closesocket(s);
    WsFreeChannel(ch);
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

/* A second request, or a receive, while the first request still connects is refused at once (RECORDED: q1440.ws.ws2.http.
 * https_connect_waits.second_WsSendMessage, sweep177_oracle.c). A second WsCall waits (not recorded: Windows has a connection for each).
 * Neither touches the connection, which is not its own, also when its thread is ended while it waits */
static void connecting(BOOL calls)
{
    static job j[4];
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int len = sizeof sa;
    CHECK(!bind(srv, (void *)&sa, sizeof sa) && !listen(srv, 4) && !getsockname(srv, (void *)&sa, &len), "listen");
    WS_CHANNEL *ch = NULL;
    WCHAR url[64];
    swprintf(url, 64, L"https://127.0.0.1:%u/", ntohs(sa.sin_port));   /* a server that answers no handshake */
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
    struct { WS_SECURITY_BINDING binding; void *credential; } ssl = { { 1 /* WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE: MinGW's enum counts from 0 */ } };
    WS_SECURITY_BINDING *bindings[] = { &ssl.binding };
    WS_SECURITY_DESCRIPTION https = { bindings, 1 };   /* (without it Windows takes no https address) */
    HRESULT hr, hr2;
    if (calls) hr = WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &https, NULL, 0, NULL, 0, (WS_SERVICE_PROXY **)&ch, NULL), hr2 = WsOpenServiceProxy((WS_SERVICE_PROXY *)ch, &ep, NULL, NULL);
    else hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &https, &ch, NULL), hr2 = WsOpenChannel(ch, &ep, NULL, NULL);
    CHECK(hr == S_OK && hr2 == S_OK, "WsOpenChannel %08lx %08lx", hr, hr2);
    start(&j[0], calls ? CALL : SEND, NULL, ch);
    SOCKET s = accept(srv, NULL, NULL);
    char buf[4096];
    CHECK(recv(s, buf, sizeof buf, 0) > 0, "no handshake");
    if (calls) {
        start(&j[1], CALL, NULL, ch);
        end_inside(&j[1]);
        start(&j[2], CALL, NULL, ch);   /* (whoever comes next clears up behind the ended thread) */
    } else for (int i = 1; i < 4; i++) {
        start(&j[i], i == 3 ? RECEIVE : SEND, NULL, ch);
        CHECK(WaitForSingleObject(j[i].th, 1000) == WAIT_OBJECT_0 && j[i].hr == E_INVALID_OPERATION_, "a second request during the handshake: %08lx", j[i].hr);
    }
    fd_set f;
    struct timeval tv = { 0, 300000 };
    FD_ZERO(&f);
    FD_SET(s, &f);
    CHECK(select(0, &f, NULL, NULL, &tv) == 0, "the connection of the first thread was closed");
    CHECK(WaitForSingleObject(j[0].th, 0) == WAIT_TIMEOUT, "the first thread gave up: %08lx", j[0].hr);
    finishes(calls ? FREE_PROXY : FREE, NULL, ch, NULL, "WsFreeChannel during a handshake");
    closesocket(s);
    closesocket(srv);
}
static void connect_test(void) { connecting(FALSE); connecting(TRUE); }

/* a request that stops half way: the server cannot find the next one, but it can answer */
static void http_test(void)
{
    static const char head[] = "POST / HTTP/1.1\r\nContent-Type: application/soap+xml\r\nContent-Length: 100\r\n\r\nabc";
    WS_LISTENER *l = open_listener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, L"http://127.0.0.1:%u/");
    WS_CHANNEL *ch = channel(l, 200);
    SOCKET s = client();
    HRESULT hr = WsAcceptChannel(l, ch, NULL, NULL);
    send(s, head, sizeof head - 1, 0);
    HRESULT hr1 = receive(ch);
    send(s, "defgh\r\n\r\n", 9, 0);
    HRESULT hr2 = receive(ch), hr3 = send_value(ch, 1);
    CHECK(hr == S_OK && FAILED(hr1) && hr2 == E_DISCONNECTED_, "accept %08lx, half a request %08lx, after it %08lx", hr, hr1, hr2);
    char buf[512];
    CHECK(hr3 == S_OK && recv(s, buf, sizeof buf, 0) > 0, "the answer to half a request: %08lx", hr3);
    closesocket(s);
    WsFreeChannel(ch);
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } t[] = { { "timeout", timeout_test }, { "abort", abort_test }, { "kill", kill_test }, { "udp", udp_test }, { "peer", peer_test },
        { "opened", opened_test }, { "pairs", pairs_test }, { "frame", frame_test }, { "connect", connect_test }, { "http", http_test } };
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    for (int i = 0; i < 10; i++) if (argc < 2 || !strcmp(argv[1], t[i].name)) t[i].run();
    if (!g_fail) printf("test_ws_channel_end_1440: all OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);   /* (a hanging thread must not hold up the end) */
    return 1;
}
