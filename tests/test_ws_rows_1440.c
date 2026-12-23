/* Wave 1440: one message at a time in each direction of a webservices channel, time limits of a whole message, and descriptions
 * that change while they are used. The rows are RECORDED (Windows 11 10.0.26100, tools/win_probe/sweep150_oracle.c, rows
 * q1440.ws.ws.*, x64 = x86; its times are shorter here); what is not recorded says so.
 * usage: test_ws_rows_1440.exe [rows | limits | threads | calls | descriptions] */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <webservices.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

HRESULT WINAPI WsAbortChannel(WS_CHANNEL *, WS_ERROR *);   /* (not in the MinGW header) */
HRESULT WINAPI WsAbandonMessage(WS_CHANNEL *, WS_MESSAGE *, WS_ERROR *);
#define INVALID_FORMAT ((HRESULT)0x803D0000)
#define FAULTED ((HRESULT)0x803D0001)
#define INVALID_OPERATION ((HRESULT)0x803D0003)
#define TIMED_OUT ((HRESULT)0x803D0006)
#define WAITS ((HRESULT)0x7FFFFFFF)

static int g_fail;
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
}

/* ==== a bare peer; the time limit is for the opening, and for a whole message ==== */
static int g_mode;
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
    }
    while (recv(s, b, sizeof b, 0) > 0) { }
    closesocket(s);
    return 0;
}
static void limits(void)
{
    static const char *const name[] = { "open.peer_silent", "receive.nothing_comes", "receive.2_bytes_every_0.4_s", "receive.stops_in_the_message" };
    for (g_mode = 0; g_mode < 4; g_mode++) {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        int al = sizeof a;
        ULONG ms = 300;
        WS_CHANNEL_PROPERTY pr[2] = { { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &ms, sizeof ms }, { WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT, &ms, sizeof ms } };
        WS_CHANNEL *c = NULL;
        SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
        g_row = name[g_mode];
        CHECK(!bind(l, (void *)&a, sizeof a) && !listen(l, 2) && !getsockname(l, (void *)&a, &al), "listen");
        HANDLE th = CreateThread(NULL, 0, raw_peer, (void *)l, 0, NULL);
        swprintf(g_url, 80, L"net.tcp://127.0.0.1:%d/q", ntohs(a.sin_port));
        g_ep = (WS_ENDPOINT_ADDRESS){ { (ULONG)wcslen(g_url), g_url }, NULL, NULL, NULL };
        IS(WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, pr, 2, NULL, &c, NULL), S_OK);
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

/* ==== a read callback changes the description of the union it is read for (not recorded) ==== */
typedef struct { int which, value; } item;
typedef struct { ULONG count; item *items; } list;
typedef HRESULT (CALLBACK *read_type)(WS_XML_READER *, WS_TYPE_MAPPING, const void *, WS_HEAP *, void *, ULONG, WS_ERROR *);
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

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } t[] = { { "rows", rows }, { "limits", limits }, { "threads", threads }, { "calls", calls }, { "descriptions", descriptions } };
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    for (int i = 0; i < 5; i++) if (argc < 2 || !strcmp(argv[1], t[i].name)) t[i].run();
    if (!g_fail) printf("test_ws_rows_1440: all OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);   /* (a hanging thread must not hold up the end) */
    return 1;
}
