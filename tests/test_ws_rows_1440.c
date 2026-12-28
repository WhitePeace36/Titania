/* Wave 1440: one message at a time in each direction of a webservices channel, time limits of a whole message, and descriptions
 * that change while they are used. The rows are RECORDED (Windows 11 10.0.26100, tools/win_probe/sweep150_oracle.c, rows
 * q1440.ws.ws.*, x64 = x86; its times are shorter here); what is not recorded says so.
 * usage: test_ws_rows_1440.exe rows | limits | threads | calls | http | changes | descriptions | callbacks | shutdown [a case],
 * with GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0, so that freed host memory does not look as it was before */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <webservices.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

HRESULT WINAPI WsAbortChannel(WS_CHANNEL *, WS_ERROR *);   /* (not in the MinGW header) */
HRESULT WINAPI WsAbandonMessage(WS_CHANNEL *, WS_MESSAGE *, WS_ERROR *);
HRESULT WINAPI WsReadArray(WS_XML_READER *, const WS_XML_STRING *, const WS_XML_STRING *, WS_VALUE_TYPE, void *, ULONG, ULONG, ULONG, ULONG *, WS_ERROR *);
typedef struct { ULONG id; const void *value; ULONG valueSize; } canonicalization_property;   /* (0: the algorithm, 0: exclusive) */
HRESULT WINAPI WsStartReaderCanonicalization(WS_XML_READER *, WS_WRITE_CALLBACK, void *, const canonicalization_property *, ULONG, WS_ERROR *);
HRESULT WINAPI WsEndReaderCanonicalization(WS_XML_READER *, WS_ERROR *);
HRESULT WINAPI WsStartWriterCanonicalization(WS_XML_WRITER *, WS_WRITE_CALLBACK, void *, const canonicalization_property *, ULONG, WS_ERROR *);
HRESULT WINAPI WsEndWriterCanonicalization(WS_XML_WRITER *, WS_ERROR *);
typedef struct { WS_ENDPOINT_ADDRESS address; WS_CHANNEL_BINDING binding; WS_CHANNEL_TYPE type; const void *security, *contract, *authorize, *properties; ULONG count; void *more[8]; } service_endpoint;
HRESULT WINAPI WsCreateServiceHost(const service_endpoint **, USHORT, const void *, ULONG, void **, WS_ERROR *);
void WINAPI WsFreeServiceHost(void *);
#define INVALID_FORMAT ((HRESULT)0x803D0000)
#define FAULTED ((HRESULT)0x803D0001)
#define INVALID_OPERATION ((HRESULT)0x803D0003)
#define OPERATION_ABORTED ((HRESULT)0x803D0004)
#define TIMED_OUT ((HRESULT)0x803D0006)
#define WAITS ((HRESULT)0x7FFFFFFF)
#define SESSION_END ((HRESULT)0x003D0001)   /* WS_S_END */
#define LEFT ((HRESULT)0x7FFFFFFE)   /* by longjmp */

static int g_fail, g_only = -1;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)
#define IS(call, want) do { HRESULT hr_ = (call), want_ = (want); CHECK(hr_ == want_, "%s: %s gives %08lx, not %08lx", g_row, #call, hr_, want_); } while (0)
static const char *g_row = "";

static WS_XML_STRING g_act = WS_XML_STRING_VALUE("urn:q:a"), g_loc = WS_XML_STRING_VALUE("R"), g_ns = WS_XML_STRING_VALUE("urn:q");
static WS_ELEMENT_DESCRIPTION g_body = { &g_loc, &g_ns, WS_INT32_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION g_desc = { &g_act, &g_body };

/* ==== a call on a thread of its own ==== */
enum { WRITE_START, WRITE_END, READ_START, READ_END, SEND, RECEIVE, ABANDON, ACCEPT, OPEN, FREE_MESSAGE, RESET_MESSAGE };
static WS_LISTENER *g_l;
static WS_ENDPOINT_ADDRESS g_ep;
typedef struct { int what; WS_CHANNEL *c; WS_MESSAGE *m; volatile HRESULT hr; int value; HANDLE th; } call;
static DWORD WINAPI caller(void *p)
{
    call *o = p;
    const WS_MESSAGE_DESCRIPTION *d = &g_desc;
    HRESULT hr = E_FAIL;
    switch (o->what) {
    case WRITE_START: hr = WsWriteMessageStart(o->c, o->m, NULL, NULL); break;
    case WRITE_END: hr = WsWriteMessageEnd(o->c, o->m, NULL, NULL); break;
    case READ_START: hr = WsReadMessageStart(o->c, o->m, NULL, NULL); break;
    case READ_END: hr = WsReadMessageEnd(o->c, o->m, NULL, NULL); break;
    case SEND: hr = WsSendMessage(o->c, o->m, &g_desc, WS_WRITE_REQUIRED_VALUE, &o->value, sizeof o->value, NULL, NULL); break;
    case RECEIVE: hr = WsReceiveMessage(o->c, o->m, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &o->value, sizeof o->value, NULL, NULL, NULL); break;
    case ABANDON: hr = WsAbandonMessage(o->c, o->m, NULL); break;
    case ACCEPT: hr = WsAcceptChannel(g_l, o->c, NULL, NULL); break;
    case OPEN: hr = WsOpenChannel(o->c, &g_ep, NULL, NULL); break;
    case FREE_MESSAGE: WsFreeMessage(o->m); hr = S_OK; break;
    case RESET_MESSAGE: hr = WsResetMessage(o->m, NULL); break;
    }
    o->hr = hr;
    return 0;
}
static call *begin(int what, WS_CHANNEL *c, WS_MESSAGE *m)
{
    static call all[256];
    static int n;
    call *o = &all[n++ % 256];
    *o = (call){ what, c, m, WAITS, 7, NULL };
    o->th = CreateThread(NULL, 0, caller, o, 0, NULL);
    return o;
}
static HRESULT result(call *o, DWORD ms) { return WaitForSingleObject(o->th, ms) ? WAITS : o->hr; }
static HRESULT op(int what, WS_CHANNEL *c, WS_MESSAGE *m) { return result(begin(what, c, m), 3000); }
static call *g_waiting;
static HRESULT op_waits(int what, WS_CHANNEL *c, WS_MESSAGE *m) { return result(g_waiting = begin(what, c, m), 150); }
static HRESULT later(void) { return result(g_waiting, 3000); }

/* ==== two clients of one listener ==== */
static WS_CHANNEL *g_c[2], *g_srv[2];
static WCHAR g_url[80];
static WS_MESSAGE *msg(WS_CHANNEL *c)
{
    WS_MESSAGE *m = NULL;
    HRESULT hr = WsCreateMessageForChannel(c, NULL, 0, &m, NULL);
    CHECK(hr == S_OK, "WsCreateMessageForChannel %08lx", hr);
    return m;
}
static WS_MESSAGE *blank(WS_CHANNEL *c) { WS_MESSAGE *m = msg(c); WsInitializeMessage(m, WS_BLANK_MESSAGE, NULL, NULL); return m; }
static int state(WS_CHANNEL *c) { WS_CHANNEL_STATE s = 99; WsGetChannelProperty(c, WS_CHANNEL_PROPERTY_STATE, &s, sizeof s, NULL); return (int)s; }
static void open_listener(void)
{
    HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, NULL, &g_l, NULL);
    CHECK(hr == S_OK, "WsCreateListener %08lx", hr);
    hr = E_FAIL;
    for (int p = 24460; p < 24560 && FAILED(hr); p++) {
        swprintf(g_url, 80, L"net.tcp://127.0.0.1:%d/q", p);
        WS_STRING u = { (ULONG)wcslen(g_url), g_url };
        hr = WsOpenListener(g_l, &u, NULL, NULL);
        if (FAILED(hr)) WsResetListener(g_l, NULL);
    }
    CHECK(hr == S_OK, "WsOpenListener %08lx", hr);
    g_ep = (WS_ENDPOINT_ADDRESS){ { (ULONG)wcslen(g_url), g_url }, NULL, NULL, NULL };
}
static void open_row(const char *row, ULONG ms)
{
    g_row = row;
    open_listener();
    for (int i = 0; i < 2; i++) {
        WS_CHANNEL_PROPERTY pr = { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &ms, sizeof ms };
        IS(WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, &pr, ms ? 1 : 0, NULL, &g_c[i], NULL), S_OK);
        IS(WsCreateChannelForListener(g_l, NULL, 0, &g_srv[i], NULL), S_OK);
        call *a = begin(ACCEPT, g_srv[i], NULL);
        IS(WsOpenChannel(g_c[i], &g_ep, NULL, NULL), S_OK);
        IS(result(a, 3000), S_OK);
    }
}
static void close_row(void)
{
    if (g_fail) return;   /* (a thread may still be inside) */
    for (int i = 0; i < 2; i++) { WsAbortChannel(g_c[i], NULL); WsFreeChannel(g_c[i]); WsAbortChannel(g_srv[i], NULL); WsFreeChannel(g_srv[i]); }
    WsCloseListener(g_l, NULL, NULL);
    WsFreeListener(g_l);
}

static void rows(void)
{
    WS_MESSAGE *a, *b;
    open_row("WsWriteMessageStart.second_message", 0);
    a = blank(g_c[0]); b = blank(g_c[0]);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(WRITE_START, g_c[0], b), INVALID_OPERATION);
    IS(op(WRITE_END, g_c[0], a), S_OK);
    IS(op(WRITE_END, g_c[0], b), E_INVALIDARG);
    IS(state(g_c[0]), 3);
    WsFreeMessage(a); WsFreeMessage(b);
    close_row();

    open_row("WsWriteMessageStart.same_message_twice", 0);
    a = blank(g_c[0]);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(WRITE_START, g_c[0], a), INVALID_OPERATION);
    IS(op(WRITE_END, g_c[0], a), S_OK);
    IS(state(g_c[0]), 3);
    close_row();

    open_row("WsReadMessageStart.second_message.nothing_there", 0);
    a = msg(g_c[0]); b = msg(g_c[0]);
    IS(op_waits(READ_START, g_c[0], a), WAITS);
    IS(op(READ_START, g_c[0], b), INVALID_OPERATION);
    IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
    IS(later(), S_OK);
    IS(state(g_c[0]), 3);
    close_row();

    open_row("WsReadMessageStart.second_message.first_is_read", 0);
    a = msg(g_c[0]); b = msg(g_c[0]);
    IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
    IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
    IS(op(READ_START, g_c[0], a), S_OK);
    IS(op(READ_START, g_c[0], b), INVALID_OPERATION);
    IS(op(READ_END, g_c[0], a), INVALID_FORMAT);   /* (its body was not read) */
    IS(state(g_c[0]), 3);
    close_row();

    open_row("WsWriteMessageEnd.on_another_channel", 0);
    a = blank(g_c[0]);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(WRITE_END, g_c[1], a), E_INVALIDARG);
    IS(op(WRITE_END, g_c[0], a), S_OK);
    IS(state(g_c[0]), 3);
    close_row();

    open_row("WsReadMessageEnd.on_another_channel", 0);
    a = msg(g_c[0]);
    IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
    IS(op(READ_START, g_c[0], a), S_OK);
    IS(op(READ_END, g_c[1], a), E_INVALIDARG);
    IS(op(READ_END, g_c[0], a), INVALID_FORMAT);
    IS(state(g_c[0]), 3);
    close_row();

    open_row("WsSendMessage.during_a_bare_write", 0);
    a = blank(g_c[0]);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(SEND, g_c[0], msg(g_c[0])), INVALID_OPERATION);
    IS(op(ABANDON, g_c[0], a), S_OK);
    IS(state(g_c[0]), 3);
    close_row();

    open_row("WsReceiveMessage.receive_timeout_500", 200);
    IS(op_waits(RECEIVE, g_c[0], msg(g_c[0])), WAITS);
    IS(later(), TIMED_OUT);
    IS(state(g_c[0]), 4);
    IS(op(RECEIVE, g_c[0], msg(g_c[0])), FAULTED);
    IS(op(SEND, g_c[0], msg(g_c[0])), FAULTED);
    IS(state(g_c[0]), 4);
    close_row();

    open_row("WsWriteMessageStart.during_a_waiting_read", 0);
    a = blank(g_c[0]);
    IS(op_waits(READ_START, g_c[0], msg(g_c[0])), WAITS);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(WRITE_END, g_c[0], a), S_OK);
    IS(state(g_c[0]), 3);
    close_row();

    /* RECORDED: q1440.ws.ws2.*: the message that was refused is as it was, and the first one is not disturbed */
    for (int abandoned = 0; abandoned < 2; abandoned++) {
        open_row(abandoned ? "ws2.WsWriteMessageStart.refused_then_again_after_Abandon_of_the_first" : "ws2.WsWriteMessageStart.refused_then_again_after_End_of_the_first", 0);
        a = blank(g_c[0]); b = blank(g_c[0]);
        IS(op(WRITE_START, g_c[0], a), S_OK);
        IS(op(WRITE_START, g_c[0], b), INVALID_OPERATION);
        IS(op(abandoned ? ABANDON : WRITE_END, g_c[0], a), S_OK);
        IS(op(WRITE_START, g_c[0], b), S_OK);
        IS(op(WRITE_END, g_c[0], b), S_OK);
        g_row = abandoned ? "ws2.WsReadMessageStart.refused_then_again_after_Abandon_of_the_first" : "ws2.WsReadMessageStart.refused_then_again_after_End_of_the_first";
        a = msg(g_c[0]); b = msg(g_c[0]);
        for (int i = 0; i < 2; i++) IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
        IS(op(READ_START, g_c[0], a), S_OK);
        IS(op(READ_START, g_c[0], b), INVALID_OPERATION);
        IS(op(abandoned ? ABANDON : READ_END, g_c[0], a), abandoned ? S_OK : INVALID_FORMAT);
        IS(op(READ_START, g_c[0], b), abandoned ? S_OK : INVALID_OPERATION);
        IS(op(READ_END, g_c[0], b), abandoned ? INVALID_FORMAT : E_INVALIDARG);
        IS(state(g_c[0]), 3);
        close_row();
    }

    open_row("ws2.WsWriteMessageStart.message_refused_is_used_on_another_channel", 0);
    a = blank(g_c[0]); b = blank(g_c[0]);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(WRITE_START, g_c[0], b), INVALID_OPERATION);
    IS(op(WRITE_START, g_c[1], b), S_OK);
    IS(op(WRITE_END, g_c[1], b), S_OK);
    IS(state(g_c[0]), 3);
    g_row = "ws2.WsWriteMessageStart.refused_then_another_message_after_End";
    IS(op(WRITE_END, g_c[0], a), S_OK);
    a = blank(g_c[0]);
    IS(op(WRITE_START, g_c[0], a), S_OK);
    IS(op(WRITE_END, g_c[0], a), S_OK);
    IS(op(RECEIVE, g_srv[0], msg(g_srv[0])), INVALID_FORMAT);
    g_row = "ws2.WsSendMessage.two_with_the_same_message";
    a = msg(g_c[0]);
    IS(op(SEND, g_c[0], a), S_OK);
    IS(op(SEND, g_c[0], a), INVALID_OPERATION);
    IS(state(g_c[0]), 3);
    for (int i = 0; i < 3; i++) {
        static const char *const n[] = { "ws2.WsReceiveMessage.two_wait", "ws2.WsReceiveMessage.second_with_the_same_message", "ws2.WsReceiveMessage.during_a_bare_read" };
        g_row = n[i];
        a = msg(g_c[1]); b = i == 1 ? a : msg(g_c[1]);
        IS(op_waits(i == 2 ? READ_START : RECEIVE, g_c[1], a), WAITS);
        IS(op(RECEIVE, g_c[1], b), INVALID_OPERATION);
        IS(op(SEND, g_srv[1], msg(g_srv[1])), S_OK);
        IS(later(), S_OK);
        IS(state(g_c[1]), 3);
    }
    close_row();
}

/* ==== a bare peer; the time limit is for the opening, and for a whole message ==== */
static int g_mode;
static HANDLE g_reads;                          /* mode 4: an event: read on */
static char g_last;                             /* the last byte that came */
static DWORD WINAPI raw_peer(void *p)
{
    SOCKET s = accept((SOCKET)p, NULL, NULL);
    char b[500];
    BOOL nd = TRUE;
    recv(s, b, sizeof b, 0);
    if (g_mode) {
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof nd);
        send(s, "\x0B", 1, 0);
        if (g_mode == 2) { send(s, "\x06\x14", 2, 0); for (int i = 0; i < 10; i++) { Sleep(120); send(s, "\x56\x02", 2, 0); } }
        if (g_mode == 3) send(s, "\x06\x14\x56", 3, 0);
        if (g_mode == 4) WaitForSingleObject(g_reads, 3000);
    }
    for (int n; (n = recv(s, b, sizeof b, 0)) > 0;) g_last = b[n - 1];
    closesocket(s);
    return 0;
}
static SOCKET open_raw(ULONG ms, WS_CHANNEL **c, HANDLE *th)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    WS_CHANNEL_PROPERTY pr[2] = { { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &ms, sizeof ms }, { WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT, &ms, sizeof ms } };
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (void *)&a, sizeof a) && !listen(l, 2) && !getsockname(l, (void *)&a, &al), "listen");
    *th = CreateThread(NULL, 0, raw_peer, (void *)l, 0, NULL);
    swprintf(g_url, 80, L"net.tcp://127.0.0.1:%d/q", ntohs(a.sin_port));
    g_ep = (WS_ENDPOINT_ADDRESS){ { (ULONG)wcslen(g_url), g_url }, NULL, NULL, NULL };
    IS(WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, pr, 2, NULL, c, NULL), S_OK);
    return l;
}
static void limits(void)
{
    static const char *const name[] = { "open.peer_silent", "receive.nothing_comes", "receive.2_bytes_every_0.4_s", "receive.stops_in_the_message" };
    for (g_mode = 0; g_mode < 4; g_mode++) {
        WS_CHANNEL *c = NULL;
        HANDLE th;
        g_row = name[g_mode];
        SOCKET l = open_raw(300, &c, &th);
        ULONGLONG t = GetTickCount64();
        IS(op(OPEN, c, NULL), g_mode ? S_OK : TIMED_OUT);
        if (g_mode) IS(op(READ_START, c, msg(c)), TIMED_OUT);
        t = GetTickCount64() - t;
        CHECK(t >= 290 && t < 1100, "%s: after %lu ms", g_row, (ULONG)t);   /* (1200 ms: until the last piece) */
        IS(state(c), g_mode ? 4 : 0);
        WsAbortChannel(c, NULL);
        WsFreeChannel(c);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "%s: the connection is still open", g_row);
        closesocket(l);
    }
}

/* ==== threads that use the same objects at the same time ==== */
static volatile LONG g_sent, g_refused, g_other, g_got;
static DWORD WINAPI sender(void *p)
{
    WS_MESSAGE *m = msg(g_c[0]);
    int v = (int)(INT_PTR)p;
    for (int i = 0; i < 200; i++) {
        HRESULT hr = WsSendMessage(g_c[0], m, &g_desc, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL);
        InterlockedIncrement(hr == S_OK ? &g_sent : hr == INVALID_OPERATION ? &g_refused : &g_other);
        WsResetMessage(m, NULL);
    }
    WsFreeMessage(m);
    return 0;
}
static DWORD WINAPI getter(void *p)
{
    const WS_MESSAGE_DESCRIPTION *d = &g_desc;
    WS_MESSAGE *m = msg(g_srv[0]);
    int v;
    (void)p;
    while (WsReceiveMessage(g_srv[0], m, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL) == S_OK) {
        InterlockedIncrement(&g_got);
        WsResetMessage(m, NULL);
    }
    WsFreeMessage(m);
    return 0;
}
/* not recorded: two threads use one and the same message */
static volatile LONG g_stop;
static WS_MESSAGE *g_same;
static DWORD WINAPI same_message(void *ch)
{
    const WS_MESSAGE_DESCRIPTION *d = &g_desc;
    int v = 1;
    for (int i = 0; !g_stop; i++) {
        if (i % 3 == 0) WsResetMessage(g_same, NULL);
        else if (ch) WsSendMessage(ch, g_same, &g_desc, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL);
        else WsReceiveMessage(g_srv[0], g_same, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL);
    }
    return 0;
}
static void threads(void)
{
    open_row("WsSendMessage.two_threads", 0);
    HANDLE get = CreateThread(NULL, 0, getter, NULL, 0, NULL);
    HANDLE t[3] = { CreateThread(NULL, 0, sender, (void *)1, 0, NULL), CreateThread(NULL, 0, sender, (void *)2, 0, NULL) };
    CHECK(WaitForMultipleObjects(2, t, TRUE, 5000) == WAIT_OBJECT_0, "the senders hang");
    for (int i = 0; i < 100 && g_got < g_sent; i++) Sleep(10);
    CHECK(g_sent > 0 && !g_other && g_got == g_sent && g_sent + g_refused == 400, "two senders: %ld sent, %ld refused, %ld others, %ld arrived", g_sent, g_refused, g_other, g_got);
    IS(state(g_c[0]), 3);
    WsAbortChannel(g_srv[0], NULL);
    CHECK(WaitForSingleObject(get, 3000) == WAIT_OBJECT_0, "the receiver hangs");
    close_row();

    /* not recorded: the message goes away, or is used again, while a call waits with it: that call is not harmed */
    open_row("a message freed during a read", 0);
    WS_MESSAGE *a = msg(g_c[0]);
    IS(op_waits(RECEIVE, g_c[0], a), WAITS);
    IS(op(RESET_MESSAGE, NULL, a), INVALID_OPERATION);
    IS(op(READ_START, g_c[1], a), INVALID_OPERATION);
    IS(op(SEND, g_c[0], a), INVALID_OPERATION);
    IS(op(FREE_MESSAGE, NULL, a), S_OK);
    call *w = g_waiting;
    IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
    IS(result(w, 3000), S_OK);
    CHECK(w->value == 7, "%s: value %d", g_row, w->value);
    IS(op(SEND, g_srv[0], msg(g_srv[0])), S_OK);
    IS(op(RECEIVE, g_c[0], msg(g_c[0])), S_OK);
    close_row();

    open_row("one message in three threads", 0);
    g_same = msg(g_c[0]);
    t[0] = CreateThread(NULL, 0, same_message, g_c[0], 0, NULL);
    t[1] = CreateThread(NULL, 0, same_message, g_c[0], 0, NULL);
    t[2] = CreateThread(NULL, 0, same_message, NULL, 0, NULL);
    Sleep(300);
    g_stop = 1;
    WsAbortChannel(g_srv[0], NULL);
    WsAbortChannel(g_c[0], NULL);
    CHECK(WaitForMultipleObjects(3, t, TRUE, 3000) == WAIT_OBJECT_0, "three threads with one message hang");
    close_row();

    /* not recorded: two threads open one channel, a channel that waits for a client is aborted */
    open_row("WsOpenChannel in two threads", 0);
    WS_CHANNEL *c = NULL, *s = NULL;
    IS(WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, NULL, &c, NULL), S_OK);
    IS(op_waits(OPEN, c, NULL), WAITS);   /* (nobody accepts) */
    IS(op(OPEN, c, NULL), INVALID_OPERATION);
    IS(WsCreateChannelForListener(g_l, NULL, 0, &s, NULL), S_OK);
    IS(op(ACCEPT, s, NULL), S_OK);
    IS(later(), S_OK);
    IS(state(c), 3);
    WsFreeChannel(c); WsFreeChannel(s);
    IS(WsCreateChannelForListener(g_l, NULL, 0, &s, NULL), S_OK);
    IS(op_waits(ACCEPT, s, NULL), WAITS);
    WsAbortChannel(s, NULL);
    HRESULT hr = later();
    CHECK(FAILED(hr), "an aborted WsAcceptChannel: %08lx", hr);
    WsFreeChannel(s);
    close_row();
}

/* ==== WsCall (not recorded) ==== */
static WS_XML_STRING g_in = WS_XML_STRING_VALUE("in"), g_out = WS_XML_STRING_VALUE("out");
static WS_FIELD_DESCRIPTION g_in_field = { WS_ELEMENT_FIELD_MAPPING, &g_in, &g_ns, WS_INT32_TYPE }, g_out_field = { WS_ELEMENT_FIELD_MAPPING, &g_out, &g_ns, WS_INT32_TYPE };
static WS_FIELD_DESCRIPTION *g_in_fields[] = { &g_in_field }, *g_out_fields[] = { &g_out_field };
static WS_STRUCT_DESCRIPTION g_in_struct = { sizeof(int), sizeof(int), g_in_fields, 1 }, g_out_struct = { sizeof(int), sizeof(int), g_out_fields, 1 };
static WS_ELEMENT_DESCRIPTION g_req_body = { &g_loc, &g_ns, WS_STRUCT_TYPE, &g_in_struct }, g_rep_body = { &g_loc, &g_ns, WS_STRUCT_TYPE, &g_out_struct };
static WS_MESSAGE_DESCRIPTION g_req = { &g_act, &g_req_body }, g_rep = { &g_act, &g_rep_body };
static DWORD WINAPI service(void *p)   /* answers with the value + 100 */
{
    const WS_MESSAGE_DESCRIPTION *d = &g_req;
    WS_CHANNEL *c = NULL;
    (void)p;
    WsCreateChannelForListener(g_l, NULL, 0, &c, NULL);
    if (WsAcceptChannel(g_l, c, NULL, NULL) != S_OK) return 1;
    WS_MESSAGE *in = msg(c), *out = msg(c);
    for (int v; WsReceiveMessage(c, in, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL) == S_OK;) {
        v += 100;
        HRESULT hr = WsSendReplyMessage(c, out, &g_rep, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, in, NULL, NULL);
        CHECK(hr == S_OK, "WsSendReplyMessage %08lx", hr);
        WsResetMessage(in, NULL);
        WsResetMessage(out, NULL);
    }
    return 0;
}
static WS_SERVICE_PROXY *g_proxy;
static WS_PARAMETER_DESCRIPTION g_params[2] = { { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF }, { WS_PARAMETER_TYPE_NORMAL, 0xFFFF, 0 } };
static DWORD WINAPI call_many(void *p)
{
    WS_OPERATION_DESCRIPTION o = { 1, &g_req, &g_rep, 0, 0, 2, g_params, NULL, WS_NON_RPC_LITERAL_OPERATION };
    WS_HEAP *h = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &h, NULL);
    for (int i = 0; i < 25; i++) {
        int v = (int)(INT_PTR)p + i, r = 0, *to = &r;
        const void *args[2] = { &v, &to };
        HRESULT hr = WsCall(g_proxy, &o, args, h, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && r == v + 100, "WsCall in two threads: %08lx, %d for %d", hr, r, v);
        if (hr != S_OK) break;
        WsResetHeap(h, NULL);
    }
    WsFreeHeap(h);
    return 0;
}
/* what a message callback changes in the description of the call that is under way */
static WS_OPERATION_DESCRIPTION g_op;
static WS_PARAMETER_DESCRIPTION g_many[600];
static HRESULT CALLBACK more_parameters(WS_MESSAGE *m, WS_HEAP *h, void *state, WS_ERROR *e)
{
    (void)m; (void)h; (void)state; (void)e;
    g_op.parameterCount = 600;
    return S_OK;
}
static void calls(void)
{
    g_row = "WsCall";
    open_listener();
    HANDLE srv = CreateThread(NULL, 0, service, NULL, 0, NULL);
    IS(WsCreateServiceProxy(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, &g_proxy, NULL), S_OK);
    IS(WsOpenServiceProxy(g_proxy, &g_ep, NULL, NULL), S_OK);
    HANDLE t[2] = { CreateThread(NULL, 0, call_many, (void *)1000, 0, NULL), CreateThread(NULL, 0, call_many, (void *)2000, 0, NULL) };
    CHECK(WaitForMultipleObjects(2, t, TRUE, 5000) == WAIT_OBJECT_0, "WsCall in two threads hangs");

    /* the argument list ends at the end of a page */
    char *page = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(page, 4096, MEM_COMMIT, PAGE_READWRITE);
    const void **args = (const void **)(page + 4096) - 2;
    WS_HEAP *h = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &h, NULL);
    for (int i = 0; i < 600; i++) g_many[i] = g_params[i ? 1 : 0];
    for (int i = 0; i < 2; i++) {
        int v = 5, r = 0, *to = &r;
        WS_PROXY_MESSAGE_CALLBACK_CONTEXT cb = { more_parameters, NULL };
        WS_CALL_PROPERTY pr = { i ? WS_CALL_PROPERTY_RECEIVE_MESSAGE_CONTEXT : WS_CALL_PROPERTY_SEND_MESSAGE_CONTEXT, &cb, sizeof cb };
        g_op = (WS_OPERATION_DESCRIPTION){ 1, &g_req, &g_rep, 0, 0, 2, g_many, NULL, WS_NON_RPC_LITERAL_OPERATION };
        args[0] = &v;
        args[1] = &to;
        HRESULT hr = WsCall(g_proxy, &g_op, args, h, &pr, 1, NULL, NULL);
        CHECK(hr == S_OK && r == 105, "a callback that raises parameterCount (%d): %08lx, %d", i, hr, r);
    }
    WsFreeHeap(h);
    WsCloseServiceProxy(g_proxy, NULL, NULL);
    WsFreeServiceProxy(g_proxy);
    CHECK(WaitForSingleObject(srv, 3000) == WAIT_OBJECT_0, "the service hangs");
    if (g_fail) return;
    WsCloseListener(g_l, NULL, NULL);
    WsFreeListener(g_l);
}

/* ==== WsCall at a bare HTTP server that answers with the value + 100. RECORDED: q1440.ws.ws2.WsCall.*_at_once_on_one_proxy: two and
 * three calls at once all succeed, each with its own answer. The rest is not recorded ==== */
typedef HRESULT (CALLBACK *read_type)(WS_XML_READER *, WS_TYPE_MAPPING, const void *, WS_HEAP *, void *, ULONG, WS_ERROR *);
static volatile LONG g_hold, g_asked, g_answered, g_open;   /* the server answers nothing; how many requests, answers, connections it has */
static BOOL g_closes;                           /* it ends the connection behind each answer */
static WCHAR g_http[60];
static DWORD WINAPI http_connection(void *p)
{
    SOCKET s = (SOCKET)p;
    char b[4096];
    for (int n = 0, r; (r = recv(s, b + n, (int)sizeof b - 1 - n, 0)) > 0;) {
        b[n += r] = 0;
        char *body = strstr(b, "\r\n\r\n"), *in = body ? strstr(body, "<in") : NULL, *len = strstr(b, "Content-Length: ");
        if (!in || !len || b + n < body + 4 + atoi(len + 16)) continue;
        int v = atoi(strchr(in, '>') + 1);
        InterlockedIncrement(&g_asked);
        while (g_hold) Sleep(5);
        char x[300], a[500];
        sprintf(x, "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><R xmlns=\"urn:q\"><out>%d</out></R></s:Body></s:Envelope>", v + 100);
        sprintf(a, "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: %d\r\n%s\r\n%s", (int)strlen(x), g_closes ? "Connection: close\r\n" : "", x);
        send(s, a, (int)strlen(a), 0);
        InterlockedIncrement(&g_answered);
        n = 0;
        if (g_closes) break;
    }
    closesocket(s);
    InterlockedDecrement(&g_open);
    return 0;
}
static DWORD WINAPI http_server(void *l)
{
    for (;;) {
        SOCKET s = accept((SOCKET)l, NULL, NULL);
        InterlockedIncrement(&g_open);
        CloseHandle(CreateThread(NULL, 0, http_connection, (void *)s, 0, NULL));
    }
    return 0;
}
static WS_ENVELOPE_VERSION g_soap = WS_ENVELOPE_VERSION_SOAP_1_1;
static WS_ADDRESSING_VERSION g_none = WS_ADDRESSING_VERSION_TRANSPORT;
static ULONG g_answer_ms = 200;
static WS_CHANNEL_PROPERTY g_http_pr[3] = { { WS_CHANNEL_PROPERTY_ENVELOPE_VERSION, &g_soap, sizeof g_soap }, { WS_CHANNEL_PROPERTY_ADDRESSING_VERSION, &g_none, sizeof g_none },
    { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &g_answer_ms, sizeof g_answer_ms } };
static void http_proxy_n(const char *row, ULONG count)
{
    ULONG ms = 3000;
    WS_PROXY_PROPERTY pp = { WS_PROXY_PROPERTY_CALL_TIMEOUT, &ms, sizeof ms };
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(g_http), g_http }, NULL, NULL, NULL };
    g_row = row;
    g_asked = 0;
    IS(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, &pp, 1, g_http_pr, count, &g_proxy, NULL), S_OK);
    IS(WsOpenServiceProxy(g_proxy, &ep, NULL, NULL), S_OK);
}
static void http_proxy(const char *row) { http_proxy_n(row, 2); }
static void end_proxy(void)
{
    IS(WsCloseServiceProxy(g_proxy, NULL, NULL), S_OK);
    WsFreeServiceProxy(g_proxy);
}
/* one WsCall; its answer is read by the callback read, if there is one, send is called with the message before it goes out, and write
 * writes the value into it */
typedef HRESULT (CALLBACK *write_type)(WS_XML_WRITER *, WS_TYPE_MAPPING, const void *, const void *, ULONG, WS_ERROR *);
typedef struct { int v, r; HRESULT hr; read_type read; WS_PROXY_MESSAGE_CALLBACK send; write_type write; HANDLE th; DWORD id; ULONG out_size; } one_call;
static DWORD WINAPI call_once(void *p)
{
    one_call *c = p;
    struct { ULONG size, alignment; read_type read; void *write, *data, *is_default; } custom = { 4, 4, c->read };
    WS_FIELD_DESCRIPTION f = g_out_field, *fs[] = { &f };
    WS_STRUCT_DESCRIPTION s = { sizeof(int), sizeof(int), fs, 1 };
    WS_ELEMENT_DESCRIPTION e = { &g_loc, &g_ns, WS_STRUCT_TYPE, &s };
    WS_MESSAGE_DESCRIPTION rep = { &g_act, &e };
    struct { ULONG size, alignment; void *read; write_type write; void *data, *is_default; } custom_in = { 4, 4, NULL, c->write };
    WS_FIELD_DESCRIPTION f_in = g_in_field, *fs_in[] = { &f_in };
    WS_STRUCT_DESCRIPTION s_in = { sizeof(int), sizeof(int), fs_in, 1 };
    WS_ELEMENT_DESCRIPTION e_in = { &g_loc, &g_ns, WS_STRUCT_TYPE, &s_in };
    WS_MESSAGE_DESCRIPTION req = { &g_act, &e_in };
    WS_OPERATION_DESCRIPTION o = { 1, c->write ? &req : &g_req, &rep, 0, 0, 2, g_params, NULL, WS_NON_RPC_LITERAL_OPERATION };
    WS_PROXY_MESSAGE_CALLBACK_CONTEXT cb = { c->send, NULL };
    WS_CALL_PROPERTY pr = { WS_CALL_PROPERTY_SEND_MESSAGE_CONTEXT, &cb, sizeof cb };
    int *to = &c->r;
    const void *args[2] = { &c->v, &to };
    WS_HEAP *h = NULL;
    if (c->out_size == (ULONG)-1) s.fields = NULL;
    else if (c->out_size) s.size = c->out_size;
    if (c->read) { f.type = WS_CUSTOM_TYPE; f.typeDescription = &custom; }
    if (c->write) { f_in.type = WS_CUSTOM_TYPE; f_in.typeDescription = &custom_in; }
    WsCreateHeap(65536, 0, NULL, 0, &h, NULL);
    c->hr = WsCall(g_proxy, &o, args, h, &pr, c->send ? 1 : 0, NULL, NULL);
    WsFreeHeap(h);
    return 0;
}
static void start_call(one_call *c, int v, read_type read)
{
    *c = (one_call){ v, 0, WAITS, read };
    c->th = CreateThread(NULL, 0, call_once, c, 0, &c->id);
}
static BOOL is_over(HANDLE th, DWORD ms) { return WaitForSingleObject(th, ms) == WAIT_OBJECT_0; }
static void answered(one_call *c, DWORD ms) { CHECK(is_over(c->th, ms) && c->hr == S_OK && c->r == c->v + 100, "%s: a call: %08lx, %d for %d", g_row, c->hr, c->r, c->v); }
static HRESULT CALLBACK read_out(WS_XML_READER *r, WS_TYPE_MAPPING m, const void *d, WS_HEAP *h, void *value, ULONG size, WS_ERROR *e)
{
    (void)m; (void)d; (void)h;
    return WsReadValue(r, WS_INT32_VALUE_TYPE, value, size, e);
}
static one_call g_inner;
static HRESULT CALLBACK read_and_call(WS_XML_READER *r, WS_TYPE_MAPPING m, const void *d, WS_HEAP *h, void *value, ULONG size, WS_ERROR *e)
{
    g_inner = (one_call){ 30, 0, WAITS };
    call_once(&g_inner);
    return read_out(r, m, d, h, value, size, e);
}
static HRESULT CALLBACK call_and_write(WS_XML_WRITER *w, WS_TYPE_MAPPING m, const void *d, const void *value, ULONG size, WS_ERROR *e)
{
    (void)m; (void)d;
    g_inner = (one_call){ 30, 0, WAITS };
    call_once(&g_inner);
    return WsWriteValue(w, WS_INT32_VALUE_TYPE, value, size, e);
}
static HRESULT CALLBACK read_and_free(WS_XML_READER *r, WS_TYPE_MAPPING m, const void *d, WS_HEAP *h, void *value, ULONG size, WS_ERROR *e)
{
    WsFreeServiceProxy(g_proxy);
    return read_out(r, m, d, h, value, size, e);
}
static HRESULT CALLBACK free_before_sending(WS_MESSAGE *m, WS_HEAP *h, void *state, WS_ERROR *e)
{
    (void)m; (void)h; (void)state; (void)e;
    WsFreeServiceProxy(g_proxy);
    return S_OK;
}
static WS_CHANNEL *g_own;
static HRESULT CALLBACK read_and_free_channel(WS_XML_READER *r, WS_TYPE_MAPPING m, const void *d, WS_HEAP *h, void *value, ULONG size, WS_ERROR *e)
{
    WsFreeChannel(g_own);
    return read_out(r, m, d, h, value, size, e);
}
static DWORD WINAPI end_it(void *closes)
{
    if (closes) IS(WsCloseServiceProxy(g_proxy, NULL, NULL), S_OK); else WsFreeServiceProxy(g_proxy);
    return 0;
}
static DWORD WINAPI receive_and_free(void *hr)
{
    struct { ULONG size, alignment; read_type read; void *write, *data, *is_default; } custom = { 4, 4, read_and_free_channel };
    WS_FIELD_DESCRIPTION f = g_out_field, *fs[] = { &f };
    WS_STRUCT_DESCRIPTION s = { sizeof(int), sizeof(int), fs, 1 };
    WS_ELEMENT_DESCRIPTION e = { &g_loc, &g_ns, WS_STRUCT_TYPE, &s };
    WS_MESSAGE_DESCRIPTION rep = { &g_act, &e };
    const WS_MESSAGE_DESCRIPTION *d = &rep;
    int v = 5, r = 0;
    WS_MESSAGE *q = msg(g_own), *a = msg(g_own);
    f.type = WS_CUSTOM_TYPE;
    f.typeDescription = &custom;
    IS(WsSendMessage(g_own, q, &g_req, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL), S_OK);
    *(HRESULT *)hr = WsReceiveMessage(g_own, a, &d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &r, sizeof r, NULL, NULL, NULL);
    CHECK(r == 105, "%s: %d", g_row, r);
    WsFreeMessage(a);
    WsFreeMessage(q);
    return 0;
}
static void start_http(void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (void *)&a, sizeof a) && !listen(l, 9) && !getsockname(l, (void *)&a, &al), "listen");
    swprintf(g_http, 60, L"http://127.0.0.1:%d/q", ntohs(a.sin_port));
    CloseHandle(CreateThread(NULL, 0, http_server, (void *)l, 0, NULL));
}
static void http(void)
{
    start_http();
    one_call c[3];

    for (g_closes = FALSE; g_closes < 2; g_closes++) {
        http_proxy(g_closes ? "WsCall.3_at_once_on_one_proxy, the server closes" : "WsCall.3_at_once_on_one_proxy");
        g_hold = 1;
        for (int i = 0; i < 3; i++) start_call(&c[i], i, NULL);
        for (int i = 0; i < 400 && !g_asked; i++) Sleep(5);
        Sleep(50);
        g_hold = 0;
        for (int i = 0; i < 3; i++) answered(&c[i], 5000);
        CHECK(g_asked == 3, "%s: %ld requests for 3 calls", g_row, g_asked);
        end_proxy();
    }
    g_closes = FALSE;

    /* the callback that reads one answer, or writes one request, makes a call, while others wait for their turn. (Bug: they waited for
     * each other, or it was refused) */
    for (int i = 0; i < 2; i++) {
        http_proxy(i ? "WsCall from a write callback" : "WsCall from a read callback");
        g_hold = 1;
        start_call(&c[0], 10, i ? NULL : read_and_call);
        for (int n = 0; n < 400 && !g_asked; n++) Sleep(5);
        start_call(&c[1], 20, NULL);
        c[2] = (one_call){ 40, 0, WAITS, NULL, NULL, call_and_write };
        if (i) c[2].th = CreateThread(NULL, 0, call_once, &c[2], 0, NULL);
        Sleep(100);
        ULONGLONG t = GetTickCount64();
        g_hold = 0;
        for (int k = 0; k < 2 + i; k++) answered(&c[k], 9000);
        CHECK(g_inner.hr == S_OK && g_inner.r == 130, "%s: %08lx, %d", g_row, g_inner.hr, g_inner.r);
        CHECK(GetTickCount64() - t < 2000, "%s: %lu ms", g_row, (ULONG)(GetTickCount64() - t));
        end_proxy();
    }

    /* the end of the proxy waits for every call that is inside, also for one that waits for its turn; not for one that was ended */
    static const char *const ends[] = { "WsFreeServiceProxy during three calls", "WsCloseServiceProxy during three calls", "the same, one was ended", "the same, one was ended" };
    for (int i = 0; i < 4 && !g_fail; i++) {
        http_proxy(ends[i]);
        g_hold = 1;
        for (int k = 0; k < 3; k++) {
            start_call(&c[k], k, NULL);
            for (int n = 0; n < 400 && !g_asked; n++) Sleep(5);
            Sleep(50);
        }
        if (i < 2) SuspendThread(c[2].th); else { TerminateThread(c[2].th, 0); is_over(c[2].th, 2000); }
        HANDLE e = CreateThread(NULL, 0, end_it, (void *)(INT_PTR)(i & 1), 0, NULL);
        if (i < 2) {
            CHECK(!is_over(e, 200), "%s: it does not wait for the third", g_row);
            ResumeThread(c[2].th);
        }
        CHECK(is_over(e, 2000), "%s hangs", g_row);
        for (int k = 0; k < (i < 2 ? 3 : 2); k++) CHECK(is_over(c[k].th, 2000) && FAILED(c[k].hr), "%s: call %d gives %08lx", g_row, k, c[k].hr);
        if (i & 1) WsFreeServiceProxy(g_proxy);
        g_hold = 0;
    }
    if (g_fail) return;

    /* a callback frees the proxy, the channel, whose call it is in: that lasts until the call is over */
    http_proxy("WsFreeServiceProxy in a read callback");
    start_call(&c[0], 10, read_and_free);
    answered(&c[0], 3000);
    http_proxy("WsFreeServiceProxy in a message callback");
    c[0] = (one_call){ 10, 0, WAITS, NULL, free_before_sending };
    c[0].th = CreateThread(NULL, 0, call_once, &c[0], 0, NULL);
    CHECK(is_over(c[0].th, 3000) && FAILED(c[0].hr), "%s: %08lx", g_row, c[0].hr);
    g_row = "WsFreeChannel in a read callback";
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(g_http), g_http }, NULL, NULL, NULL };
    IS(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, g_http_pr, 2, NULL, &g_own, NULL), S_OK);
    IS(WsOpenChannel(g_own, &ep, NULL, NULL), S_OK);
    HRESULT hr = WAITS;
    CHECK(is_over(CreateThread(NULL, 0, receive_and_free, &hr, 0, NULL), 3000) && hr == S_OK, "%s: %08lx", g_row, hr);
    for (int i = 0; i < 400 && g_open; i++) Sleep(5);
    CHECK(!g_open, "%ld connections are still open", g_open);
}

/* ==== Closing and freeing wait for no code of the program, a callback that is left by longjmp or with its thread leaves nothing behind,
 * and a call never gets the answer of another one (not recorded) ==== */
enum { CLOSES, ENTERS, WAITS_THERE, JUMPS, EXITS };
static int g_does;                              /* what the callback does */
static HANDLE g_there, g_go;                    /* a semaphore: a callback has begun; an event: go on */
static CRITICAL_SECTION g_cs;
static jmp_buf g_jb;
static void in_callback(void)
{
    ReleaseSemaphore(g_there, 1, NULL);
    switch (g_does) {
    case CLOSES: WaitForSingleObject(g_go, 9000); IS(WsCloseServiceProxy(g_proxy, NULL, NULL), S_OK); break;
    case ENTERS: EnterCriticalSection(&g_cs); LeaveCriticalSection(&g_cs); break;
    case WAITS_THERE: WaitForSingleObject(g_go, 9000); break;
    case JUMPS: longjmp(g_jb, 1);
    case EXITS: ExitThread(0);
    }
}
static BOOL there(void) { return is_over(g_there, 3000); }
static HRESULT CALLBACK before_sending(WS_MESSAGE *m, WS_HEAP *h, void *state, WS_ERROR *e) { (void)m; (void)h; (void)state; (void)e; in_callback(); return S_OK; }
static HRESULT CALLBACK while_writing(WS_XML_WRITER *w, WS_TYPE_MAPPING m, const void *d, const void *value, ULONG size, WS_ERROR *e)
{
    (void)m; (void)d;
    in_callback();
    return WsWriteValue(w, WS_INT32_VALUE_TYPE, value, size, e);
}
static HRESULT send_own(BOOL callback, int v)
{
    struct { ULONG size, alignment; void *read; write_type write; void *data, *is_default; } custom = { 4, 4, NULL, while_writing };
    WS_FIELD_DESCRIPTION f = g_in_field, *fs[] = { &f };
    WS_STRUCT_DESCRIPTION s = { sizeof(int), sizeof(int), fs, 1 };
    WS_ELEMENT_DESCRIPTION e = { &g_loc, &g_ns, WS_STRUCT_TYPE, &s };
    WS_MESSAGE_DESCRIPTION req = { &g_act, &e };
    if (callback) { f.type = WS_CUSTOM_TYPE; f.typeDescription = &custom; }
    WS_MESSAGE *q = msg(g_own);
    HRESULT hr = WsSendMessage(g_own, q, &req, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL);
    WsFreeMessage(q);
    return hr;
}
static one_call g_call;
static volatile HRESULT g_again;
static DWORD WINAPI calls_back(void *own)   /* WsSendMessage or WsCall, with a callback */
{
    if (!setjmp(g_jb)) {
        if (own) g_call.hr = send_own(TRUE, 7); else call_once(&g_call);
        return 0;
    }
    g_call.hr = LEFT;
    if (own) g_again = send_own(FALSE, 9);
    else { one_call c = { 20, 0, WAITS }; call_once(&c); g_again = c.r == 120 ? c.hr : E_FAIL; }
    ReleaseSemaphore(g_there, 1, NULL);
    WaitForSingleObject(g_go, 9000);        /* (as long as its thread is there, nobody else clears up behind the call) */
    return 0;
}
static HANDLE start_back(BOOL own, int does)
{
    g_does = does;
    g_call = (one_call){ 7, 0, WAITS, NULL, before_sending };
    return CreateThread(NULL, 0, calls_back, (void *)(INT_PTR)own, 0, NULL);
}
static void open_own(const char *row, ULONG count)
{
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(g_http), g_http }, NULL, NULL, NULL };
    g_row = row;
    g_asked = g_answered = 0;
    IS(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, g_http_pr, count, NULL, &g_own, NULL), S_OK);
    IS(WsOpenChannel(g_own, &ep, NULL, NULL), S_OK);
}
enum { CLOSE_IT, FREE_IT, REOPEN_IT };
static DWORD WINAPI ends_it(void *what)     /* WsClose... or WsFree... of the proxy, + 4: of the channel */
{
    const int w = (int)(INT_PTR)what;
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(g_http), g_http }, NULL, NULL, NULL };
    if ((w & 3) == FREE_IT) { if (w & 4) WsFreeChannel(g_own); else WsFreeServiceProxy(g_proxy); return 0; }
    if (w & 4) IS(WsCloseChannel(g_own, NULL, NULL), S_OK); else IS(WsCloseServiceProxy(g_proxy, NULL, NULL), S_OK);
    if ((w & 3) != REOPEN_IT) return 0;
    if (w & 4) IS(WsResetChannel(g_own, NULL), S_OK); else IS(WsResetServiceProxy(g_proxy, NULL), S_OK);
    if (w & 4) IS(WsOpenChannel(g_own, &ep, NULL, NULL), S_OK); else IS(WsOpenServiceProxy(g_proxy, &ep, NULL, NULL), S_OK);
    return 0;
}
static BOOL ends_soon(int what) { BOOL ok = is_over(CreateThread(NULL, 0, ends_it, (void *)(INT_PTR)what, 0, NULL), 3000); CHECK(ok, "%s: it waits for a callback", g_row); return ok; }
static DWORD WINAPI ends_it_in_the_section(void *what)
{
    EnterCriticalSection(&g_cs);
    SetEvent(g_go);
    there();
    ends_it(what);
    LeaveCriticalSection(&g_cs);
    return 0;
}
static DWORD WINAPI shuts_down(void *hr) { *(HRESULT *)hr = WsShutdownSessionChannel(g_own, NULL, NULL); return 0; }
static HRESULT ask_own(int v, int *r)
{
    WS_MESSAGE *q = msg(g_own), *a = msg(g_own);
    HRESULT hr = WsRequestReply(g_own, q, &g_req, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, a, &g_rep, WS_READ_REQUIRED_VALUE, NULL, r, sizeof *r, NULL, NULL);
    WsFreeMessage(a);
    WsFreeMessage(q);
    return hr;
}
static void callbacks(void)
{
    enum { CASES = 14 };
    start_http();
    InitializeCriticalSection(&g_cs);
    g_there = CreateSemaphoreA(NULL, 0, 99, NULL);
    g_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < CASES; i++) {
        if (g_only >= 0 && g_only != i) continue;
        const BOOL own = i & 1;                 /* a channel; else a proxy */
        HANDLE t;
        ResetEvent(g_go);
        if (i == 0) {
            one_call c[2];
            http_proxy("two calls, both message callbacks close the proxy");
            g_does = CLOSES;
            for (int k = 0; k < 2; k++) { c[k] = (one_call){ k, 0, WAITS, NULL, before_sending }; c[k].th = CreateThread(NULL, 0, call_once, &c[k], 0, NULL); }
            CHECK(there() && there(), "%s: the callbacks do not begin", g_row);
            SetEvent(g_go);
            for (int k = 0; k < 2; k++) CHECK(is_over(c[k].th, 3000) && FAILED(c[k].hr), "%s: call %d gives %08lx", g_row, k, c[k].hr);
            if (g_fail) return;
            WsFreeServiceProxy(g_proxy);
        } else if (i == 1) {
            open_row("WsShutdownSessionChannel during a write callback", 0);
            g_own = g_c[0];
            t = start_back(TRUE, WAITS_THERE);
            CHECK(there(), "%s: the callback does not begin", g_row);
            HRESULT hr = WAITS;
            CHECK(is_over(CreateThread(NULL, 0, shuts_down, &hr, 0, NULL), 2000) && hr == S_OK, "%s: %08lx", g_row, hr);
            IS(op(READ_START, g_srv[0], msg(g_srv[0])), SESSION_END);
            SetEvent(g_go);
            CHECK(is_over(t, 3000) && FAILED(g_call.hr), "%s: the message of the callback: %08lx", g_row, g_call.hr);
            close_row();
        } else if (i < 6) {
            static const char *const rows[] = { "WsCloseServiceProxy, a message callback waits for its caller", "WsCloseChannel, a write callback waits for its caller",
                "WsFreeServiceProxy, a message callback waits for its caller", "WsFreeChannel, a write callback waits for its caller" };
            const int what = (i < 4 ? CLOSE_IT : FREE_IT) + own * 4;
            if (own) open_own(rows[i - 2], 2); else http_proxy(rows[i - 2]);
            HANDLE e = CreateThread(NULL, 0, ends_it_in_the_section, (void *)(INT_PTR)what, 0, NULL);
            is_over(g_go, 3000);
            t = start_back(own, ENTERS);
            CHECK(is_over(e, 3000), "%s: they wait for each other", g_row);
            if (g_fail) return;
            CHECK(is_over(t, 3000) && FAILED(g_call.hr), "%s: the call gives %08lx", g_row, g_call.hr);
            CHECK(!g_asked, "%s: a request went out", g_row);
            if (i < 4 && !ends_soon(FREE_IT + own * 4)) return;
        } else if (i < 8) {
            /* what the callback belongs to is not for the new connection, which may go to another server */
            if (own) open_own("a channel is opened again during a write callback", 2); else http_proxy("a proxy is opened again during a message callback");
            t = start_back(own, WAITS_THERE);
            CHECK(there(), "%s: the callback does not begin", g_row);
            if (!ends_soon(REOPEN_IT + own * 4)) return;
            SetEvent(g_go);
            CHECK(is_over(t, 3000) && g_call.hr == OPERATION_ABORTED && !g_asked, "%s: %08lx, %ld requests", g_row, g_call.hr, g_asked);
            int v = 7, r = 0;
            if (own) CHECK(ask_own(v, &r) == S_OK && r == 107, "%s: the next request: %d", g_row, r);
            if (!ends_soon(FREE_IT + own * 4)) return;
        } else if (i < 11) {
            static const char *const rows[] = { "longjmp out of a message callback", "longjmp out of a write callback", "ExitThread in a message callback" };
            if (own) open_own(rows[i - 8], 2); else http_proxy(rows[i - 8]);
            t = start_back(own, i == 10 ? EXITS : JUMPS);
            CHECK(there() && (i == 10 ? is_over(t, 3000) : there()), "%s: the callback does not end", g_row);
            if (i < 10) CHECK(g_call.hr == LEFT && g_again == S_OK, "%s: %08lx, then %08lx", g_row, g_call.hr, g_again);
            if (!ends_soon(CLOSE_IT + own * 4) || !ends_soon(FREE_IT + own * 4)) return;
            SetEvent(g_go);
            CHECK(is_over(t, 3000), "%s: the thread", g_row);
        } else if (i == 11) {
            for (int k = 0; k < 2; k++) {
                open_own(k ? "TerminateThread in a write callback" : "ExitThread in a write callback", 2);
                t = start_back(TRUE, k ? WAITS_THERE : EXITS);
                CHECK(there(), "%s: the callback does not begin", g_row);
                if (k) TerminateThread(t, 0);
                CHECK(is_over(t, 3000), "%s: the thread", g_row);
                int r = 0;
                HRESULT hr = ask_own(9, &r);
                CHECK(hr == S_OK && r == 109, "%s: the next request: %08lx, %d", g_row, hr, r);
                if (!ends_soon(FREE_IT + 4)) return;
            }
        } else {
            /* the answer of the first call comes after its time limit, or the call fails without reading it */
            for (int k = 0; k < 3; k++) {
                static const char *const rows[] = { "a late answer, WsCall", "a late answer, WsRequestReply", "a call that has no memory for its answer" };
                if (k == 2 ? i == 12 : i == 13) continue;
                if (k == 1) open_own(rows[k], 3); else http_proxy_n(rows[k], k ? 2 : 3);
                g_answered = 0;
                g_hold = k < 2;
                /* k == 2: artificial 64 MiB body cap removed in f8e0e3db2; trigger real pre-send failure
                 * (3.5 GiB OOM on 32-bit, invalid output struct fields on 64-bit) so no request goes out */
#ifdef _WIN64
                one_call c = { 1, 0, WAITS, .out_size = k == 2 ? (ULONG)-1 : 0 };
                HRESULT want_hr = k == 2 ? E_INVALIDARG : TIMED_OUT;
#else
                one_call c = { 1, 0, WAITS, .out_size = k == 2 ? 0xE0000000u : 0 };
                HRESULT want_hr = k == 2 ? E_OUTOFMEMORY : TIMED_OUT;
#endif
                if (k == 1) c.hr = ask_own(1, &c.r); else call_once(&c);
                CHECK(c.hr == want_hr, "%s: the first one gives %08lx", g_row, c.hr);
                g_hold = 0;
                for (int n = 0; n < 400 && k < 2 && !g_answered; n++) Sleep(5);
                for (int v = 2; v < 5; v++) {
                    c = (one_call){ v, 0, WAITS };
                    if (k == 1) c.hr = ask_own(v, &c.r); else call_once(&c);
                    CHECK(c.hr == S_OK && c.r == v + 100, "%s: then %08lx, %d for %d", g_row, c.hr, c.r, v);
                }
                CHECK(g_asked == (k == 2 ? 3 : 4), "%s: %ld requests", g_row, g_asked);
                if (!ends_soon(FREE_IT + (k == 1) * 4)) return;
            }
        }
        while (is_over(g_there, 0)) { }
    }
}

/* ==== another thread changes a pointer in what the program has passed: the one that was checked is the one that is used, and nothing
 * is read behind it (not recorded) ==== */
static void *volatile *g_target;
static void *g_good;
static DWORD WINAPI flipper(void *p)
{
    (void)p;
    while (!g_stop) { *g_target = (void *)16; *g_target = g_good; }
    return 0;
}
static void changes(void)
{
    enum { TO_START, ATTRIBUTE, XML_ATTRIBUTE, READ_ARRAY, CANONICAL_READER, CANONICAL_WRITER, FAULT, REASONS, WRITE_ENUM, READ_ENUM, GET_HEADER, REMOVE_HEADER, ADDRESS, HOST, ALL };
    static const char *const name[ALL] = { "WsReadToStartElement", "WsFindAttribute", "WsGetXmlAttribute", "WsReadArray", "WsStartReaderCanonicalization", "WsStartWriterCanonicalization",
        "WsWriteType, a fault", "WsWriteType, the reasons of a fault", "WsWriteType, an enum", "WsReadType, an enum", "WsGetCustomHeader", "WsRemoveCustomHeader", "WsAddressMessage", "WsCreateServiceHost" };
    static char xml[] = "<r b='1' xml:lang='x'><a>11</a></r>", bytes[] = "rabc";
    static WS_XML_STRING none = WS_XML_STRING_VALUE("");
    for (int k = 0; k < ALL; k++) {
        if (g_only >= 0 && k != g_only) continue;
        WS_XML_STRING s = { 1, (BYTE *)bytes }, fixed = s;
        WCHAR w[] = L"abcd";
        WS_FAULT_CODE code = { { fixed, none } };
        WS_FAULT_REASON reason = { { 4, w }, { 1, w } };
        WS_FAULT fault = { &code, &reason, 1 };
        WS_ENUM_VALUE ev = { 3, &fixed };
        WS_ENUM_DESCRIPTION ed = { &ev, 1, 0 };
        WS_FAULT_DESCRIPTION fd = { WS_ENVELOPE_VERSION_SOAP_1_2 };
        WS_ENDPOINT_ADDRESS ep = { { 4, w } };
        service_endpoint se = { { { 4, w } }, WS_HTTP_CHANNEL_BINDING, WS_CHANNEL_TYPE_REPLY }, *ses[] = { &se };
        int algorithm = 0, three = 3, array[2] = { 1, 2 };
        canonicalization_property cp = { 0, &algorithm, sizeof algorithm };
        WS_ELEMENT_DESCRIPTION hd = { &s, &none, WS_INT32_TYPE }, hd_fixed = { &fixed, &none, WS_INT32_TYPE };
        WS_XML_READER *r = NULL;
        WS_XML_WRITER *out = NULL;
        WS_MESSAGE *m = NULL;
        WS_HEAP *h = NULL, *stays = NULL;
        WS_XML_READER_TEXT_ENCODING te = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
        WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, xml, sizeof xml - 1 };
        WS_XML_WRITER_TEXT_ENCODING we = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
        WS_XML_WRITER_BUFFER_OUTPUT to = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
        LONG good = 0, refused = 0, others = 0;
        g_row = name[k];
        IS(WsCreateHeap(1 << 20, 0, NULL, 0, &h, NULL), S_OK);
        IS(WsCreateHeap(1 << 20, 0, NULL, 0, &stays, NULL), S_OK);
        IS(WsCreateXmlBuffer(stays, NULL, 0, &ep.headers, NULL), S_OK);
        IS(WsCreateReader(NULL, 0, &r, NULL), S_OK);
        IS(WsCreateWriter(NULL, 0, &out, NULL), S_OK);
        IS(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &m, NULL), S_OK);
        IS(WsInitializeMessage(m, WS_BLANK_MESSAGE, NULL, NULL), S_OK);
        if (k == GET_HEADER) IS(WsAddCustomHeader(m, &hd, WS_WRITE_REQUIRED_VALUE, &three, sizeof three, 0, NULL), S_OK);
        void *target = k == CANONICAL_READER || k == CANONICAL_WRITER ? (void *)&cp.value : k == FAULT ? (void *)&fault.code : k == REASONS ? (void *)&fault.reasons
            : k == WRITE_ENUM || k == READ_ENUM ? (void *)&ev.name : k == ADDRESS ? (void *)&ep.headers : k == HOST ? (void *)&ses[0] : (void *)&s.bytes;
        g_target = target;
        g_good = *g_target;
        g_stop = 0;
        HANDLE t = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
        for (ULONGLONG end = GetTickCount64() + 40; GetTickCount64() < end;) {
            HRESULT hr = E_FAIL;
            BOOL found;
            ULONG n;
            WCHAR *chars;
            void *host = NULL;
            WsResetHeap(h, NULL);
            if (k < CANONICAL_WRITER || k == READ_ENUM) { WsSetInput(r, &te.encoding, &in.input, NULL, 0, NULL); WsReadToStartElement(r, &fixed, &none, &found, NULL); }
            else if (k <= WRITE_ENUM) { WsSetOutput(out, &we.encoding, &to.output, NULL, 0, NULL); WsWriteStartElement(out, NULL, &fixed, &none, NULL); }
            switch (k) {
            case TO_START: hr = WsReadToStartElement(r, &s, &none, &found, NULL); break;
            case ATTRIBUTE: hr = WsFindAttribute(r, &s, &none, FALSE, &n, NULL); break;
            case XML_ATTRIBUTE: hr = WsGetXmlAttribute(r, &s, h, &chars, &n, NULL); break;
            case READ_ARRAY: hr = WsReadArray(r, &s, &none, WS_INT32_VALUE_TYPE, array, sizeof array, 0, 1, &n, NULL); break;
            case CANONICAL_READER: hr = WsStartReaderCanonicalization(r, (WS_WRITE_CALLBACK)(void *)read_out, NULL, &cp, 1, NULL); WsEndReaderCanonicalization(r, NULL); break;
            case CANONICAL_WRITER: hr = WsStartWriterCanonicalization(out, (WS_WRITE_CALLBACK)(void *)read_out, NULL, &cp, 1, NULL); WsEndWriterCanonicalization(out, NULL); break;
            case FAULT: case REASONS: hr = WsWriteType(out, WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_FAULT_TYPE, &fd, WS_WRITE_REQUIRED_VALUE, &fault, sizeof fault, NULL); break;
            case WRITE_ENUM: hr = WsWriteType(out, WS_ELEMENT_CONTENT_TYPE_MAPPING, WS_ENUM_TYPE, &ed, WS_WRITE_REQUIRED_VALUE, &three, sizeof three, NULL); break;
            case READ_ENUM: WsReadStartElement(r, NULL); hr = WsReadType(r, WS_ELEMENT_TYPE_MAPPING, WS_ENUM_TYPE, &ed, WS_READ_REQUIRED_VALUE, h, &n, sizeof n, NULL); break;
            case GET_HEADER: hr = WsGetCustomHeader(m, &hd, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE, h, &n, sizeof n, NULL, NULL); break;
            case REMOVE_HEADER: WsAddCustomHeader(m, &hd_fixed, WS_WRITE_REQUIRED_VALUE, &three, sizeof three, 0, NULL); hr = WsRemoveCustomHeader(m, &s, &none, NULL); break;
            case ADDRESS: hr = WsAddressMessage(m, &ep, NULL); break;
            case HOST: hr = WsCreateServiceHost((const service_endpoint **)ses, 1, NULL, 0, &host, NULL); if (host) WsFreeServiceHost(host); break;
            }
            if (hr == E_INVALIDARG) refused++; else if (SUCCEEDED(hr) || hr == INVALID_FORMAT) good++; else others++;
        }
        g_stop = 1;
        CHECK(is_over(t, 3000) && good && !others, "%s: %ld times good, %ld refused, %ld other results", g_row, good, refused, others);
        WsFreeMessage(m);
        WsFreeReader(r);
        WsFreeWriter(out);
        WsFreeHeap(h);
        WsFreeHeap(stays);
    }
}

/* ==== a read callback changes the description of the union it is read for (not recorded) ==== */
typedef struct { int which, value; } item;
typedef struct { ULONG count; item *items; } list;
static WS_UNION_DESCRIPTION *g_union;
static int g_change;
static HRESULT CALLBACK read_int(WS_XML_READER *r, WS_TYPE_MAPPING mapping, const void *data, WS_HEAP *h, void *value, ULONG size, WS_ERROR *e)
{
    int v = 0;
    (void)mapping; (void)data; (void)h; (void)size;
    HRESULT hr = WsReadValue(r, WS_INT32_VALUE_TYPE, &v, sizeof v, e);
    memcpy(value, &v, sizeof v);
    if (g_change == 1) g_union->size = 0x30000000;
    if (g_change == 2) g_union->enumOffset = 0x30000000;
    return hr;
}
static void descriptions(void)
{
    static const struct { ULONG size, alignment; read_type read; void *write, *data, *is_default; } custom = { 4, 4, read_int };
    static WS_XML_STRING a = WS_XML_STRING_VALUE("a"), none = WS_XML_STRING_VALUE("");
    static char xml[] = "<r><a>11</a><a>12</a><a>13</a></r>";
    static WS_XML_STRING root = WS_XML_STRING_VALUE("r");
    for (g_change = 0; g_change < 3; g_change++) {
        WS_UNION_FIELD_DESCRIPTION uf = { 5, { WS_ELEMENT_FIELD_MAPPING, &a, &none, WS_CUSTOM_TYPE, (void *)&custom, offsetof(item, value) } }, *ufs[] = { &uf };
        WS_UNION_DESCRIPTION u = { sizeof(item), sizeof(int), ufs, 1, offsetof(item, which), 0, NULL };
        WS_FIELD_DESCRIPTION f = { WS_REPEATING_ELEMENT_CHOICE_FIELD_MAPPING, NULL, NULL, WS_UNION_TYPE, &u, offsetof(list, items), 0, NULL, offsetof(list, count) }, *fs[] = { &f };
        WS_STRUCT_DESCRIPTION s = { sizeof(list), sizeof(void *), fs, 1 };
        WS_ELEMENT_DESCRIPTION el = { &root, &none, WS_STRUCT_TYPE, &s };
        WS_XML_READER *r = NULL;
        WS_HEAP *h = NULL;
        WS_XML_READER_TEXT_ENCODING text = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
        WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, xml, sizeof xml - 1 };
        list l = { 0 };
        BOOL found = FALSE;
        g_union = &u;
        g_row = "a read callback that changes the union";
        WsCreateHeap(65536, 0, NULL, 0, &h, NULL);
        IS(WsCreateReader(NULL, 0, &r, NULL), S_OK);
        IS(WsSetInput(r, &text.encoding, &in.input, NULL, 0, NULL), S_OK);
        IS(WsReadToStartElement(r, &root, &none, &found, NULL), S_OK);
        IS(WsReadElement(r, &el, WS_READ_REQUIRED_VALUE, h, &l, sizeof l, NULL), S_OK);
        CHECK(found && l.count == 3, "%s (%d): %lu items", g_row, g_change, l.count);
        for (ULONG i = 0; i < l.count && i < 3; i++)
            CHECK(l.items[i].which == 5 && l.items[i].value == 11 + (int)i, "%s (%d): item %lu is %d, %d", g_row, g_change, i, l.items[i].which, l.items[i].value);
        WsFreeReader(r);
        WsFreeHeap(h);
    }
}

/* ==== another thread sends right after WsShutdownSessionChannel has begun (not recorded): the end record still goes out, as the last
 * byte. TITANIA_TEST_WS_SHUTDOWN_MS (tests/run_tests.sh) makes the time between the two long ==== */
static DWORD WINAPI sends_much(void *hr)        /* until it is refused, or nothing more fits into the connection */
{
    static BYTE much[60000];
    WS_BYTES v = { sizeof much, much };
    WS_ELEMENT_DESCRIPTION e = { &g_loc, &g_ns, WS_BYTES_TYPE, NULL };
    WS_MESSAGE_DESCRIPTION d = { &g_act, &e };
    WS_MESSAGE *m = msg(g_own);
    Sleep(4);
    while ((*(HRESULT *)hr = WsSendMessage(g_own, m, &d, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL)) == S_OK) WsResetMessage(m, NULL);
    WsFreeMessage(m);
    return 0;
}
static void shutdown_(void)
{
    HANDLE th;
    HRESULT sent = WAITS;
    g_row = "WsShutdownSessionChannel, then WsSendMessage in another thread";
    g_mode = 4;
    g_reads = CreateEventA(NULL, TRUE, FALSE, NULL);
    SOCKET l = open_raw(3000, &g_own, &th);
    IS(op(OPEN, g_own, NULL), S_OK);
    HANDLE t = CreateThread(NULL, 0, sends_much, &sent, 0, NULL);
    IS(WsShutdownSessionChannel(g_own, NULL, NULL), S_OK);
    SetEvent(g_reads);
    CHECK(is_over(t, 3000) && sent == INVALID_OPERATION, "%s: %08lx", g_row, sent);
    WsAbortChannel(g_own, NULL);
    CHECK(is_over(th, 3000) && g_last == 7, "%s: the last byte is %02x", g_row, g_last & 255);
    if (g_fail) return;
    WsFreeChannel(g_own);
    closesocket(l);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } t[] = { { "rows", rows }, { "limits", limits }, { "threads", threads }, { "calls", calls }, { "http", http }, { "changes", changes }, { "descriptions", descriptions }, { "callbacks", callbacks }, { "shutdown", shutdown_ } };
    enum { SECTIONS = sizeof t / sizeof *t };
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    if (argc > 2) g_only = atoi(argv[2]);
    int i = 0;
    while (i < SECTIONS && (argc < 2 || strcmp(argv[1], t[i].name))) i++;
    CHECK(i < SECTIONS, "which section?");
    if (i < SECTIONS) t[i].run();
    if (!g_fail) printf("test_ws_rows_1440: all OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);   /* (a hanging thread must not hold up the end) */
    return 1;
}
