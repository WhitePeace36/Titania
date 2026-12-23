/*
 * sweep231_oracle.c - suite "q1440wshost": question 268, webservices.dll and the WS_SECURITY_DESCRIPTION, the server's side and the templates.
 *   listen   a listener and a service host with one description each: create, open, does a client come in, what does a plain GET get
 *   tmpl     service proxy and endpoint from every binding template, zeroed: the sizes that are taken, then open and WsCall
 *   accept   WsAcceptChannel with a channel that WsCreateChannel made
 *   auth     an endpoint's authorizationCallback: what WsCall gives, how often and when it is asked, the answer's bytes
 * Client, server socket and descriptions: sweep230_oracle.c. Frame and output: see q1440.h.
 */
#define Q230_PART
#include "sweep230_oracle.c"
#include <stddef.h>

/* the structures of the service model, which the header of MinGW does not have; names of our own because the SDK has them */
typedef struct { ULONG n; WS_OPERATION_DESCRIPTION **ops; } QContractD;
typedef struct { const QContractD *d; void *def; const void *table; } QContract;
typedef struct { WS_CHANNEL_PROPERTY *p; ULONG n; } QChanProps;
typedef HRESULT (CALLBACK *ask_t)(const void *, BOOL *, WS_ERROR *);
typedef struct { WS_ENDPOINT_ADDRESS address; WS_CHANNEL_BINDING binding; WS_CHANNEL_TYPE type; const WS_SECURITY_DESCRIPTION *sd; const QContract *contract; ask_t ask; const void *props; ULONG nprops; QChanProps channel; } QEndpoint;
typedef HRESULT(WINAPI *mkhost_t)(const void **, USHORT, const void *, ULONG, void **, WS_ERROR *); typedef HRESULT(WINAPI *hostop_t)(void *, const void *, WS_ERROR *);
typedef HRESULT(WINAPI *mkproxy_t)(WS_CHANNEL_TYPE, const void *, ULONG, int, void *, ULONG, const void *, ULONG, WS_SERVICE_PROXY **, WS_ERROR *);
typedef HRESULT(WINAPI *mkend_t)(WS_CHANNEL_TYPE, const void *, ULONG, const WS_STRING *, const void *, ask_t, WS_HEAP *, int, void *, ULONG, const void *, ULONG, void **, WS_ERROR *);
#define WS(n) GET(LoadLibraryW(L"webservices.dll"), n)

static char a_log[300]; static volatile LONG a_asked, a_called; static int a_mode;
static void a_note(const char *t) { if (strlen(a_log) < sizeof a_log - 40) strcat(a_log, t); }
static HRESULT CALLBACK a_ask(const void *c, BOOL *ok, WS_ERROR *e) { (void)c; (void)e; InterlockedIncrement(&a_asked); a_note(ok && *ok ? "asked(TRUE_before) " : "asked "); if (a_mode == 0 || a_mode == 4) *ok = FALSE; if (a_mode == 1 || a_mode == 3) *ok = TRUE; return a_mode == 2 || a_mode == 3 ? E_FAIL : a_mode == 4 ? S_FALSE : S_OK; }
static HRESULT CALLBACK a_stub(const WS_OPERATION_CONTEXT *c, void *frame, const void *cb, const WS_ASYNC_CONTEXT *a, WS_ERROR *e) { (void)c; (void)frame; (void)cb; (void)a; (void)e; InterlockedIncrement(&a_called); a_note("method "); return S_OK; }
static WS_OPERATION_DESCRIPTION h_op = { 1, &q_min, &q_mout, 0, 0, 2, q_par, a_stub, WS_NON_RPC_LITERAL_OPERATION }; static WS_OPERATION_DESCRIPTION *h_ops[1] = { &h_op };
static QContractD h_cd = { 1, h_ops }; static const void *h_table[2] = { (const void *)h_ops, (const void *)h_ops }; static QContract h_contract = { &h_cd, NULL, h_table };
static void *h_host;
static int h_open(WS_CHANNEL_BINDING b, const WS_SECURITY_DESCRIPTION *sd, const WCHAR *url, ask_t ask, int soap)
{
    static QEndpoint ep; static const void *eps[1]; mkhost_t mk = (mkhost_t)WS("WsCreateServiceHost"); hostop_t op_ = (hostop_t)WS("WsOpenServiceHost"); memset(&ep, 0, sizeof ep); eps[0] = &ep; h_host = NULL;
    ep.address.url = wstr(url); ep.binding = b; ep.type = b == WS_HTTP_CHANNEL_BINDING ? WS_CHANNEL_TYPE_REPLY : WS_CHANNEL_TYPE_DUPLEX_SESSION; ep.sd = sd; ep.contract = &h_contract; ep.ask = ask; if (soap) { ep.channel.p = props11(); ep.channel.n = 2; }
    ST("WsCreateServiceHost", mk(eps, 1, NULL, 0, &h_host, NULL)); if (BAD) return 0; ST("WsOpenServiceHost", op_(h_host, NULL, NULL)); return !BAD;
}
static void h_close(void) { hostop_t cl = (hostop_t)WS("WsCloseServiceHost"); if (h_host) ST("WsCloseServiceHost", cl(h_host, NULL, NULL)); }
static SOCKET dial(int port) { struct sockaddr_in a; DWORD ms = 1500; SOCKET s = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((u_short)port); setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms); if (connect(s, (struct sockaddr *)&a, sizeof a)) { closesocket(s); return INVALID_SOCKET; } return s; }
/* reads what comes until nothing comes for 400 ms or the end */
static DWORD l_ms = 1500;
static void hear(SOCKET s, const char *what, LONG most) { BYTE b[4000]; int n = 0, r = 0; DWORD ms = l_ms; for (;;) { setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms); r = recv(s, (char *)b + n, (int)sizeof b - n, 0); if (r <= 0) break; n += r; ms = 300; if (n == (int)sizeof b) break; } SAY("%s(%s)=", what, r == 0 ? "then_the_end" : r < 0 && WSAGetLastError() == WSAETIMEDOUT ? "stays_open" : r < 0 ? "then_a_reset" : "more"); x_show(b, n, most); }

/* ---- (a) ---- */
static const struct { const char *scheme; int binding, d; } ls[] = { { "http", 0, D_NONE }, { "https", 0, D_NONE }, { "http", 0, D_SSL }, { "https", 0, D_SSL }, { "http", 0, D_HEAD }, { "https", 0, D_HEAD }, { "https", 0, D_SSL_HEAD }, { "http", 0, D_USER }, { "https", 0, D_USER_SSL }, { "http", 0, D_L3 }, { "http", 0, D_SSPI },
    { "net.tcp", 1, D_NONE }, { "net.tcp", 1, D_SSPI }, { "net.tcp", 1, D_SSPI3 }, { "net.tcp", 1, D_L3 }, { "net.tcp", 1, D_SSL }, { "net.tcp", 1, D_PIPE }, { "net.pipe", 4, D_NONE }, { "net.pipe", 4, D_PIPE }, { "net.pipe", 4, D_SSPI }, { "http", 1, D_NONE }, { "net.tcp", 0, D_NONE }, { "net.pipe", 1, D_NONE }, { "net.tcp", 4, D_NONE }, { "http", 4, D_NONE } };
static int l_i, l_host; static const char *bname(int b) { return b == 0 ? "HTTP" : b == 1 ? "TCP" : "NAMEDPIPE"; }
static DWORD WINAPI use_listener(void *p)
{
    WS_LISTENER *l = NULL; WCHAR u[80]; WS_STRING s; WS_CHANNEL_BINDING b = ls[l_i].binding == 0 ? WS_HTTP_CHANNEL_BINDING : ls[l_i].binding == 1 ? WS_TCP_CHANNEL_BINDING : WS_NAMEDPIPE_CHANNEL_BINDING; SOCKET c; int ok; (void)p; closesocket(any_port(&x_port));
    if (!strcmp(ls[l_i].scheme, "net.pipe")) _snwprintf(u, 80, L"net.pipe://localhost/q1440_%lu", GetCurrentProcessId()); else _snwprintf(u, 80, L"%hs://127.0.0.1:%d/q", ls[l_i].scheme, x_port);
    if (l_host) ok = h_open(b, desc(ls[l_i].d), u, NULL, b == WS_HTTP_CHANNEL_BINDING); else { ST("WsCreateListener", WsCreateListener(b == WS_HTTP_CHANNEL_BINDING ? WS_CHANNEL_TYPE_REPLY : WS_CHANNEL_TYPE_DUPLEX_SESSION, b, NULL, 0, desc(ls[l_i].d), &l, NULL)); if (BAD) return 0; s = wstr(u); ST("WsOpenListener", WsOpenListener(l, &s, NULL, NULL)); ok = !BAD; }
    if (!ok) return 0; if (strcmp(ls[l_i].scheme, "net.pipe")) { c = dial(x_port); SAY(c == INVALID_SOCKET ? "nobody_listens_at_the_port " : "a_client_connects "); if (c != INVALID_SOCKET && !strncmp(ls[l_i].scheme, "http", 4)) { char g[100]; sprintf(g, "GET /q HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", x_port); send(c, g, (int)strlen(g), 0); hear(c, "answer_to_a_plain_GET", 260); } if (c != INVALID_SOCKET) closesocket(c); }
    if (l_host) h_close(); else { ST("WsCloseListener", WsCloseListener(l, NULL, NULL)); WsFreeListener(l); } return 0;
}
static void grp_listen(int arg) { (void)arg; start(); l_ms = 500; for (l_host = 0; l_host < 2; l_host++) for (l_i = 0; l_i < (int)(sizeof ls / sizeof *ls); l_i++) if (CASE("%s.%s_address.%s_binding.%s", l_host ? "host" : "listener", ls[l_i].scheme, bname(ls[l_i].binding), dn[ls[l_i].d])) { x_reset(); in_thread(use_listener, 4000); x_row(); } }

/* ---- (b) ---- */
static int t_i, t_duplex, t_end; static BYTE t_zero[2][400];
static DWORD WINAPI use_template(void *p)
{
    mkproxy_t mp = (mkproxy_t)WS("WsCreateServiceProxyFromTemplate"); mkend_t me = (mkend_t)WS("WsCreateServiceEndpointFromTemplate"); HRESULT hr, h0 = 0, h1 = 0; int a, b, n = 0, fa = -1, fb = -1, big = 1, over = 0; WS_HEAP *h = NULL; WS_SERVICE_PROXY *px = NULL; void *ep = NULL; WCHAR u[80]; WS_STRING us; WS_ENDPOINT_ADDRESS ea; (void)p; memset(t_zero, 0, sizeof t_zero);
    if (!mp || !me) { SAY("no_export "); return 0; } WsCreateHeap(1 << 20, 0, NULL, 0, &h, NULL); closesocket(any_port(&a)); { BOOL tcp = t_i >= 6 && t_i != 10 && t_i != 11; if (t_end) x_port = a; _snwprintf(u, 80, L"%hs://127.0.0.1:%d/q", tcp ? "net.tcp" : t_i == 0 || t_i == 2 || t_i > 13 ? "http" : "https", x_port); } us = wstr(u);
#define MAKE(ta, tb) (t_end ? me(t_duplex ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REPLY, NULL, 0, &us, &h_contract, a_ask, h, t_i, t_zero[0], (ULONG)(ta), t_zero[1], (ULONG)(tb), &ep, NULL) : mp(t_duplex ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST, NULL, 0, t_i, t_zero[0], (ULONG)(ta), t_zero[1], (ULONG)(tb), &px, NULL))
    TRY for (a = 0; a <= 200; a += 4) for (b = 0; b <= 200; b += 4) { px = NULL; ep = NULL; hr = MAKE(a, b); if (!a && !b) h0 = hr; if (a == 200 && b == 200) h1 = hr; if (hr == S_OK) { n++; if (fa < 0) { fa = a; fb = b; } if (a != fa || b != fb) over = 1; if (px) WsFreeServiceProxy(px); } else if (px || ep) big = 0; if (t_end) WsResetHeap(h, NULL); } CATCH
    SAY("%ssizes_0_0=%08lX sizes_200_200=%08lX first_taken=%d_%d other_sizes_taken=%d(%d_of_2601)%s ", g_exc ? "raised_" : "", (DWORD)h0, (DWORD)h1, fa, fb, over, n, big ? "" : " output_set_on_failure"); if (fa < 0 || g_exc) return 0;
    if (t_end) { mkhost_t mk = (mkhost_t)WS("WsCreateServiceHost"); hostop_t op_ = (hostop_t)WS("WsOpenServiceHost"); const void *eps[1]; ST("again", MAKE(fa, fb)); if (BAD) return 0; eps[0] = ep; h_host = NULL; ST("WsCreateServiceHost", mk(eps, 1, NULL, 0, &h_host, NULL)); if (BAD) return 0; ST("WsOpenServiceHost", op_(h_host, NULL, NULL)); if (!BAD) h_close(); return 0; }
    ST("again", MAKE(fa, fb)); if (BAD) return 0; memset(&ea, 0, sizeof ea); ea.url = us; ST("WsOpenServiceProxy", WsOpenServiceProxy(px, &ea, NULL, NULL)); if (BAD) return 0; one_call(px); return 0;
}
static void grp_tmpl(int arg) { t_end = arg; x_start(); for (t_i = 0; t_i < 16; t_i++) for (t_duplex = 0; t_duplex < 2; t_duplex++) if (CASE("%s.template_%d.%s", t_end ? "endpoint" : "proxy", t_i == 15 ? 99 : t_i, t_duplex ? "DUPLEX_SESSION" : t_end ? "REPLY" : "REQUEST")) { int k = t_i; x_reset(); x_proxy = 1; if (k == 15) t_i = 99; in_thread(use_template, 3000); t_i = k; if (!t_end) { Sleep(50); SAY("the_server:connections=%ld %s", x_conns, x_how); x_show(x_wire, x_n < (LONG)sizeof x_wire ? x_n : (LONG)sizeof x_wire, 500); } x_row(); } }

/* ---- (d) ---- */
static int d_d, d_same; static const char *post_text(int port, int soap) { static char b[1200]; static const char b1[] = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><req xmlns=\"urn:q\"><val>5</val></req></s:Body></s:Envelope>", b2[] = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\"><s:Header><a:Action s:mustUnderstand=\"1\">urn:q:a</a:Action><a:MessageID>urn:uuid:11111111-2222-3333-4444-555555555555</a:MessageID><a:To s:mustUnderstand=\"1\">http://127.0.0.1:%d/q</a:To></s:Header><s:Body><R xmlns=\"urn:q\">7</R></s:Body></s:Envelope>"; char x[700]; if (soap) strcpy(x, b1); else snprintf(x, sizeof x, b2, port);
    snprintf(b, sizeof b, "POST /q HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: %s; charset=utf-8\r\n%sContent-Length: %d\r\n\r\n%s", port, soap ? "text/xml" : "application/soap+xml", soap ? "SOAPAction: \"urn:q:a\"\r\n" : "", (int)strlen(x), x); return b; }
static DWORD WINAPI use_accept(void *p)
{
    WS_LISTENER *l = NULL; WS_CHANNEL *c = NULL; WCHAR u[80]; WS_STRING s; SOCKET k; const char *t; ULONG lv = 0x1440; int got = 0, port; WS_MESSAGE *m; const WS_MESSAGE_DESCRIPTION *d[1]; (void)p; d[0] = &w_desc; closesocket(any_port(&x_port)); port = x_port; _snwprintf(u, 80, L"http://127.0.0.1:%d/q", port);
    ST("WsCreateListener", WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &l, NULL)); s = wstr(u); ST("WsOpenListener", WsOpenListener(l, &s, NULL, NULL)); if (BAD) return 0;
    if (d_same) ST("WsCreateChannelForListener", WsCreateChannelForListener(l, NULL, 0, &c, NULL)); else ST("WsCreateChannel", WsCreateChannel(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, desc(d_d), &c, NULL)); if (BAD) return 0;
    k = dial(port); t = post_text(port, 0); if (k != INVALID_SOCKET) send(k, t, (int)strlen(t), 0); ST("WsAcceptChannel", WsAcceptChannel(l, c, NULL, NULL)); if (BAD) { if (k != INVALID_SOCKET) hear(k, "the_client_hears", 200); return 0; }
    CALL(WsGetChannelProperty(c, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, &lv, sizeof lv, NULL)); if (BAD) SAY("its_level=%08lX ", (DWORD)g_ret); else SAY("its_level=%lu ", lv); m = msg(c); ST("WsReceiveMessage", WsReceiveMessage(c, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &got, sizeof got, NULL, NULL, NULL)); if (!BAD) SAY("value=%d ", got);
    ST("WsCloseChannel", WsCloseChannel(c, NULL, NULL)); if (k != INVALID_SOCKET) hear(k, "the_client_hears", 200); return 0;
}
static void grp_accept(int arg) { static const int dd[] = { D_NONE, D_EMPTY, D_SSL, D_HEAD, D_L1, D_L3, D_USER, D_SSPI }; int i; (void)arg; start(); for (i = -1; i < 8; i++) if (CASE("%s", i < 0 ? "WsCreateChannelForListener" : dn[dd[i]])) { x_reset(); d_same = i < 0; d_d = i < 0 ? 0 : dd[i]; in_thread(use_accept, 5000); x_row(); } }

/* ---- (f) ---- */
static int f_tcp, f_how;
static DWORD WINAPI use_auth(void *p)
{
    WCHAR u[80]; WS_SERVICE_PROXY *px = NULL; WS_ENDPOINT_ADDRESS ep; int port; (void)p; a_log[0] = 0; a_asked = a_called = 0; closesocket(any_port(&x_port)); port = x_port; _snwprintf(u, 80, L"%hs://127.0.0.1:%d/q", f_tcp ? "net.tcp" : "http", port);
    if (!h_open(f_tcp ? WS_TCP_CHANNEL_BINDING : WS_HTTP_CHANNEL_BINDING, NULL, u, a_mode == 5 ? NULL : a_ask, !f_tcp)) return 0;
    if (f_how == 0) {
        memset(&ep, 0, sizeof ep); ep.url = wstr(u); WsCreateServiceProxy(f_tcp ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST, f_tcp ? WS_TCP_CHANNEL_BINDING : WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, f_tcp ? NULL : props11(), f_tcp ? 0 : 2, &px, NULL); ST("WsOpenServiceProxy", WsOpenServiceProxy(px, &ep, NULL, NULL)); if (BAD) return 0; one_call(px); one_call(px); SAY("asked=%ld method=%ld order:%s", a_asked, a_called, a_log); ST("WsCloseServiceProxy", WsCloseServiceProxy(px, NULL, NULL));
    } else if (!f_tcp) {
        const char *t = post_text(port, 1), *b = strstr(t, "\r\n\r\n") + 4; SOCKET s = dial(port); if (s == INVALID_SOCKET) { SAY("no_connection "); return 0; } send(s, t, (int)(b - t), 0); Sleep(500); SAY("head_sent:asked=%ld ", a_asked); send(s, b, (int)strlen(b), 0); hear(s, "answer", 700); SAY("asked=%ld method=%ld ", a_asked, a_called); if (send(s, t, (int)strlen(t), 0) > 0) hear(s, "answer_to_a_second_request", 200); SAY("asked=%ld method=%ld order:%s", a_asked, a_called, a_log); closesocket(s);
    } else {        /* the bytes of a WsCall to our own socket, with the host's port in them */
        static BYTE w[3000]; char from[8], to[8]; LONG n, i; int own; HANDLE t; SOCKET s; char keep[2500]; strcpy(keep, x_o); x_start(); own = x_port; _snwprintf(w_url, 80, L"net.tcp://127.0.0.1:%d/q", own); x_at = 0; x_d = D_NONE; t = CreateThread(NULL, 0, use_proxy, NULL, 0, NULL); WaitForSingleObject(t, 1200); n = x_n; memcpy(w, x_wire, sizeof w); strcpy(x_o, keep); sprintf(from, "%d", own); sprintf(to, "%d", port); x_port = port;
        if (strlen(from) != strlen(to)) { SAY("ports_of_other_lengths "); return 0; } for (i = 0; i + 5 <= n; i++) if (!memcmp(w + i, from, strlen(from))) memcpy(w + i, to, strlen(to)); s = dial(port); if (s == INVALID_SOCKET || n < 60) { SAY("no_connection_or_no_bytes(%ld) ", n); return 0; }
        send(s, (char *)w, n - 10, 0); Sleep(500); SAY("all_but_10_bytes_sent:asked=%ld ", a_asked); send(s, (char *)w + n - 10, 10, 0); hear(s, "answer", 500); SAY("asked=%ld method=%ld order:%s", a_asked, a_called, a_log); closesocket(s);
    }
    h_close(); return 0;
}
static void grp_auth(int arg) { static const char *const an[] = { "S_OK_and_FALSE", "S_OK_and_TRUE", "E_FAIL", "E_FAIL_and_TRUE", "S_FALSE_and_FALSE", "no_callback", "S_OK_untouched" }; (void)arg; start(); for (f_tcp = 0; f_tcp < 2; f_tcp++) for (f_how = 0; f_how < 2; f_how++) for (a_mode = 0; a_mode < 7; a_mode++) if (CASE("%s.%s.%s", f_tcp ? "net.tcp" : "http", f_how ? "raw_client" : "WsCall_twice", an[a_mode])) { x_reset(); in_thread(use_auth, 6000); x_row(); } }
#ifndef Q231_PART
static const Group groups[] = { { "wslisten", grp_listen, 0, 0, 35000 }, { "tmpl", grp_tmpl, 0, 0, 25000 }, { "tmpl2", grp_tmpl, 1, 0, 15000 }, { "accept", grp_accept, 0, 0, 15000 }, { "auth", grp_auth, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; (void)grp_client; (void)grp_enums; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440wshost"); }
#endif
