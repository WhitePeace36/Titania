/*
 * sweep150_oracle.c - suite "q1440ldap": wldap32 and webservices (questions 92, 99, 107, 114). Frame and output: see q1440.h.
 * Both talk to servers in this process on 127.0.0.1; nothing leaves the machine.
 *   timeout  a search whose answer stops in the middle or comes in pieces, and the connection afterwards
 *   tls      StartTLS: with requests outstanding, refused, a broken handshake; the connection afterwards
 *   unbind   what a waiting call gets, how long ldap_unbind and ldap_abandon wait for a server that does not read
 *   udp      an empty datagram
 *   ws       two messages at once on one channel, End on another channel, timeouts
 */
#include "q1440.h"
#include <winldap.h>
#include <webservices.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wldap32.lib")
#pragma comment(lib, "webservices.lib")
#endif

/* ==== an LDAP server; what it does with a search depends on g_mode ==== */
enum { NORMAL, SIX_BYTES, SIX_THEN_REST, NOTHING, DRIP, TLS_REFUSE, TLS_GARBAGE, TLS_CLOSE, TLS_EXTRA, NOREAD, TLS_SILENT };
static volatile LONG g_mode, g_conns;
static char g_log[2000];
static CRITICAL_SECTION g_lk;
static int g_lport;
static void logop(const char *f, ...) { va_list a; EnterCriticalSection(&g_lk); va_start(a, f); if (strlen(g_log) < 1800) vsprintf(g_log + strlen(g_log), f, a); va_end(a); LeaveCriticalSection(&g_lk); }
static int full(SOCKET s, BYTE *b, int n) { int g = 0, r; while (g < n && (r = recv(s, (char *)b + g, n - g, 0)) > 0) g += r; return g == n; }
static void done(SOCKET s, const BYTE *id, int idn, BYTE op, BYTE code, int how)
{
    BYTE m[40];
    int n = 0, i;
    m[n++] = 0x30; m[n++] = (BYTE)(2 + idn + 9); m[n++] = 2; m[n++] = (BYTE)idn; memcpy(m + n, id, (size_t)idn); n += idn;
    m[n++] = op; m[n++] = 7; m[n++] = 10; m[n++] = 1; m[n++] = code; m[n++] = 4; m[n++] = 0; m[n++] = 4; m[n++] = 0;
    if (how == SIX_BYTES || how == SIX_THEN_REST) { send(s, (char *)m, 6, 0); if (how == SIX_THEN_REST) { Sleep(1800); send(s, (char *)m + 6, n - 6, 0); } }
    else if (how == DRIP) for (i = 0; i < n; i += 2) { send(s, (char *)m + i, n - i > 1 ? 2 : 1, 0); Sleep(500); }
    else send(s, (char *)m, n, 0);
}
static DWORD WINAPI ldconn(void *p)
{
    SOCKET s = (SOCKET)(ULONG_PTR)p;
    LONG c = InterlockedIncrement(&g_conns);
    BYTE h[2], x[4];
    BOOL nd = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof nd);
    for (;;) {
        DWORD len; int i, idn; BYTE *m, op;
        if (g_mode == NOREAD) { Sleep(100); continue; }
        if (!full(s, h, 2)) break;
        while (g_mode == NOREAD) Sleep(100);
        if (h[0] != 0x30) { logop(" c%ld:not_ldap_%02X", c, h[0]); break; }
        len = h[1];
        if (len & 0x80) { int k = (int)(len & 0x7F); if (k > 4 || !full(s, x, k)) break; for (len = 0, i = 0; i < k; i++) len = len << 8 | x[i]; }
        if (len > (64u << 20) || !(m = malloc(len + 1))) break;
        if (!full(s, m, (int)len)) { free(m); break; }
        idn = m[1]; op = m[2 + idn];
        switch (op) {
        case 0x60: logop(" c%ld:bind", c); done(s, m + 2, idn, 0x61, 0, 0); break;
        case 0x42: logop(" c%ld:unbind", c); break;
        case 0x63: logop(" c%ld:search", c); if (g_mode != NOTHING) done(s, m + 2, idn, 0x65, 0, (int)g_mode); break;
        case 0x6E: logop(" c%ld:compare", c); done(s, m + 2, idn, 0x6F, 6, 0); break;
        case 0x50: logop(" c%ld:abandon", c); break;
        case 0x77: logop(" c%ld:extended", c);
            if (g_mode == TLS_SILENT) break;
            done(s, m + 2, idn, 0x78, g_mode == TLS_REFUSE ? 2 : 0, 0);
            if (g_mode == TLS_REFUSE || g_mode == NORMAL) break;
            if (g_mode == TLS_EXTRA) send(s, "abc", 3, 0);
            { char b[4000]; int r = recv(s, b, sizeof b, 0); logop(" c%ld:hello_%s", c, r > 0 && b[0] == 0x16 ? "yes" : "no"); if (g_mode == TLS_GARBAGE || g_mode == TLS_EXTRA) send(s, "this is not a tls answer at all", 31, 0); if (g_mode == TLS_CLOSE) { free(m); goto out; } InterlockedExchange(&g_mode, NORMAL); }
            break;
        default: logop(" c%ld:op%02X", c, op);
        }
        free(m);
    }
out:
    logop(" c%ld:end", c);
    closesocket(s);
    return 0;
}
static DWORD WINAPI ldsrv(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, ldconn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static void start(void)
{
    static int up;
    WSADATA wd;
    struct sockaddr_in a;
    int al = sizeof a, rbuf = 8192;
    SOCKET l;
    if (up++) return;
    WSAStartup(MAKEWORD(2, 2), &wd);
    InitializeCriticalSection(&g_lk);
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(l, SOL_SOCKET, SO_RCVBUF, (char *)&rbuf, sizeof rbuf);
    bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 10); getsockname(l, (struct sockaddr *)&a, &al); g_lport = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, ldsrv, (void *)(ULONG_PTR)l, 0, NULL));
}
static LDAP *g_ld;
static ULONG open_ld(void)
{
    ULONG v = 3, r;
    start();
    g_mode = NORMAL; g_conns = 0; g_log[0] = 0;
    g_ld = ldap_initW(L"127.0.0.1", (ULONG)g_lport);
    ldap_set_optionW(g_ld, LDAP_OPT_PROTOCOL_VERSION, &v);
    ldap_set_optionW(g_ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF);
    r = ldap_simple_bind_sW(g_ld, (PWCHAR)L"cn=q", (PWCHAR)L"p");
    return r;
}
static ULONG cmp(void) { return ldap_compare_sW(g_ld, (PWCHAR)L"cn=x", (PWCHAR)L"cn", (PWCHAR)L"x"); }

/* the search on a thread of its own: some never come back */
static DWORD WINAPI search_thread(void *t)
{
    LDAPMessage *res = NULL;
    CALL(ldap_search_stW(g_ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, t, &res));
    return 0;
}
static int search_12s(struct l_timeval *t)
{
    HANDLE h;
    g_ret = -2; h = CreateThread(NULL, 0, search_thread, t, 0, NULL);
    if (WaitForSingleObject(h, 12000)) { g_ret = -2; return 1; }
    CloseHandle(h); return 0;
}
static void grp_timeout(int arg)
{
    static const struct { const char *n; int mode; } c[] = { { "answer_comes", NORMAL }, { "no_answer", NOTHING }, { "6_bytes_rest_after_1.8_s", SIX_THEN_REST }, { "2_bytes_every_0.5_s", DRIP }, { "6_bytes_then_nothing", SIX_BYTES } };
    int i, k;
    (void)arg;
    for (i = 0; i < 5; i++) for (k = 0; k < 2; k++) {
        struct l_timeval t = { 1, 0 };
        ULONG b, c1, c2;
        DWORD t0, t1, t2;
        if (!CASE("ldap_search_stW.1_s.%s%s", c[i].n, k ? ".compare_after_1_s" : ".compare_at_once")) continue;
        b = open_ld(); g_mode = c[i].mode;
        t0 = GetTickCount(); if (search_12s(&t)) { ROW("(-2: not back after 12 s) bind=%lu connections=%ld server_saw:%s", b, g_conns, g_log); NEXT_PROCESS(); } t1 = GetTickCount();
        g_err = SEED; if (k) Sleep(1000);
        g_mode = NORMAL; t2 = GetTickCount(); c1 = cmp(); t2 = GetTickCount() - t2; c2 = cmp();
        ROW("bind=%lu after_about_%lu.%lu_s then compare=%lu/%lu (6 is true) first_took_about_%lu_s connections=%ld server_saw:%s", b, (t1 - t0 + 250) / 500 / 2, (t1 - t0 + 250) / 500 % 2 * 5, c1, c2, (t2 + 300) / 1000, g_conns, g_log);
        NEXT_PROCESS();
    }
}
static void grp_tls(int arg)
{
    static const struct { const char *n; int mode, out; } c[] = { { "refused_by_the_server", TLS_REFUSE, 0 }, { "garbage_for_the_hello", TLS_GARBAGE, 0 }, { "closed_after_the_hello", TLS_CLOSE, 0 }, { "bytes_behind_the_answer", TLS_EXTRA, 0 }, { "a_search_outstanding", TLS_REFUSE, 1 }, { "a_search_outstanding.server_agrees", TLS_GARBAGE, 1 }, { "a_finished_search_not_fetched", TLS_REFUSE, 2 } };
    int i;
    (void)arg;
    for (i = 0; i < 7; i++) {
        ULONG b, sv = 0xDEAD, c1, c2, id = 0;
        LDAPMessage *res = NULL;
        ULONG at_once;
        if (!CASE("ldap_start_tls_sW.%s", c[i].n)) continue;
        b = open_ld();
        if (c[i].out) { g_mode = c[i].out == 1 ? NOTHING : NORMAL; id = ldap_searchW(g_ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0); Sleep(200); }
        g_mode = c[i].mode;
        CALL(ldap_start_tls_sW(g_ld, &sv, &res, NULL, NULL)); g_err = SEED;
        at_once = (ULONG)g_conns;
        g_mode = NORMAL; c1 = cmp(); c2 = cmp();
        ROW("bind=%lu id=%d server_code=%lX result=%d connections=%lu then compare=%lu/%lu connections=%ld server_saw:%s", b, id != 0, sv, res != NULL, at_once, c1, c2, g_conns, g_log);
        NEXT_PROCESS();
    }
}
static volatile LONG t_done; static ULONG t_ret; static int t_how; static HANDLE g_in;
static DWORD WINAPI waiter(void *p)
{
    LDAPMessage *res = NULL;
    (void)p;
    SetEvent(g_in);
    if (t_how == 0) t_ret = ldap_search_sW(g_ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &res);
    else if (t_how == 1) { ULONG id = ldap_searchW(g_ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0); t_ret = ldap_result(g_ld, id, LDAP_MSG_ALL, NULL, &res); if (t_ret == (ULONG)-1) t_ret = 1000 + LdapGetLastError(); }
    else if (t_how == 2) t_ret = cmp();
    else { WCHAR *v = malloc(20000002 * 2); wmemset(v, L'x', 20000000); v[20000000] = 0; t_ret = ldap_compare_sW(g_ld, (PWCHAR)L"cn=x", (PWCHAR)L"cn", v); }
    InterlockedExchange(&t_done, 1);
    return 0;
}
static ULONG g_oldid; static int u_abandon; static volatile LONG u_done; static ULONG u_ret;
static DWORD WINAPI unbinder(void *p) { (void)p; u_ret = u_abandon ? ldap_abandon(g_ld, g_oldid) : ldap_unbind(g_ld); InterlockedExchange(&u_done, 1); return 0; }
static void grp_unbind(int arg)
{
    static const struct { const char *n; int how, abandon, mode; } c[] = { { "ldap_unbind.while_ldap_search_s_waits", 0, 0, NOTHING }, { "ldap_unbind.while_ldap_result_waits", 1, 0, NOTHING }, { "ldap_unbind.server_does_not_read.small_request", 2, 0, NOREAD }, { "ldap_unbind.server_does_not_read.20_MB_being_sent", 3, 0, NOREAD }, { "ldap_abandon.server_does_not_read.20_MB_being_sent", 3, 1, NOREAD }, { "ldap_abandon.while_ldap_search_s_waits", 0, 1, NOTHING } };
    int i;
    (void)arg;
    for (i = 0; i < 6; i++) {
        ULONG b;
        HANDLE t, u;
        DWORD t0, w1, w2;
        if (!CASE("%s", c[i].n)) continue;
        g_in = CreateEventW(NULL, FALSE, FALSE, NULL);
        b = open_ld(); g_mode = NOTHING; g_oldid = ldap_searchW(g_ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0); Sleep(100);
        g_mode = c[i].mode; t_how = c[i].how; t_done = 0; u_abandon = c[i].abandon; Sleep(150);
        t = CreateThread(NULL, 0, waiter, NULL, 0, NULL); WaitForSingleObject(g_in, 2000); Sleep(500);
        t0 = GetTickCount();
        u = CreateThread(NULL, 0, unbinder, NULL, 0, NULL);
        w1 = WaitForSingleObject(u, 6000); t0 = GetTickCount() - t0;
        w2 = WaitForSingleObject(t, 1500);
        CALL(w1 ? -1 : (LONGLONG)u_ret); g_err = SEED;
        { char tr[60]; if (w2) strcpy(tr, "still_waiting"); else sprintf(tr, "%lu", t_ret);
        ROW("(-1: not back after 6 s) bind=%lu back_after_about_%lu_ms the_waiting_call=%s", b, t0 < 200 ? 0 : (t0 + 250) / 500 * 500, tr); }
        NEXT_PROCESS();
    }
}
static SOCKET g_udp; static int g_umode;
static DWORD WINAPI udp(void *p)
{
    BYTE b[2000];
    struct sockaddr_in a;
    int al, r;
    (void)p;
    for (;;) {
        al = sizeof a; r = recvfrom(g_udp, (char *)b, sizeof b, 0, (struct sockaddr *)&a, &al);
        if (r <= 0) continue;
        logop(" udp:%d_bytes", r > 0);
        if (g_umode == 0 || g_umode == 2) sendto(g_udp, "", 0, 0, (struct sockaddr *)&a, al);
        if (g_umode == 3) sendto(g_udp, "xyz", 3, 0, (struct sockaddr *)&a, al);
        if (g_umode == 1 || g_umode == 2) { BYTE m[14] = { 0x30, 12, 2, 1, 0, 0x65, 7, 10, 1, 0, 4, 0, 4, 0 }; Sleep(100); m[4] = b[0] == 0x30 && b[2] == 2 ? b[4] : 0; if (b[1] & 0x80) m[4] = b[4 + (b[1] & 0x7F)]; sendto(g_udp, (char *)m, 14, 0, (struct sockaddr *)&a, al); }
    }
}
static void grp_udp(int arg)
{
    static const char *const n[] = { "empty_datagram", "right_answer", "empty_datagram_then_right_answer", "three_wrong_bytes" };
    int i;
    (void)arg;
    for (i = 0; i < 4; i++) {
        struct sockaddr_in a;
        int al = sizeof a;
        struct l_timeval t = { 2, 0 };
        DWORD t0;
        if (!CASE("cldap.search.%s", n[i])) continue;
        start(); g_log[0] = 0;
        memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        g_udp = socket(AF_INET, SOCK_DGRAM, 0); bind(g_udp, (struct sockaddr *)&a, sizeof a); getsockname(g_udp, (struct sockaddr *)&a, &al);
        g_umode = i; CloseHandle(CreateThread(NULL, 0, udp, NULL, 0, NULL));
        g_ld = cldap_openW((PWCHAR)L"127.0.0.1", ntohs(a.sin_port));
        t0 = GetTickCount();
        if (g_ld) search_12s(&t); else CALL(-1);
        g_err = SEED;
        t0 = GetTickCount() - t0;
        ROW("(-1: cldap_openW failed, -2: not back after 12 s) after_about_%lu_s server_saw:%s", (t0 + 400) / 1000, g_log);
        NEXT_PROCESS();
    }
}

/* ==== webservices ==== */
static WS_XML_STRING w_act = WS_XML_STRING_VALUE("urn:q:a"), w_loc = WS_XML_STRING_VALUE("R"), w_ns = WS_XML_STRING_VALUE("urn:q");
static WS_ELEMENT_DESCRIPTION w_body = { &w_loc, &w_ns, WS_INT32_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION w_desc = { &w_act, &w_body };
static WS_LISTENER *w_l; static WS_CHANNEL *w_srv[2]; static WCHAR w_url[80]; static HANDLE w_acc;
static DWORD WINAPI accept2(void *p)
{
    int i;
    (void)p;
    for (i = 0; i < 2; i++) { WsCreateChannelForListener(w_l, NULL, 0, &w_srv[i], NULL); if (FAILED(WsAcceptChannel(w_l, w_srv[i], NULL, NULL))) break; SetEvent(w_acc); }
    return 0;
}
static HRESULT ws_open(int nclient, WS_CHANNEL **c, ULONG recv_ms)
{
    HRESULT hr;
    int i, p;
    WS_ENDPOINT_ADDRESS ep;
    start();
    if (FAILED(hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, NULL, &w_l, NULL))) return hr;
    for (p = 28100, hr = E_FAIL; p < 28150 && FAILED(hr); p++) { WS_STRING u; _snwprintf(w_url, 80, L"net.tcp://127.0.0.1:%d/q", p); u.chars = w_url; u.length = (ULONG)wcslen(w_url); hr = WsOpenListener(w_l, &u, NULL, NULL); if (FAILED(hr)) WsResetListener(w_l, NULL); }
    if (FAILED(hr)) return hr;
    w_acc = CreateEventW(NULL, FALSE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, accept2, NULL, 0, NULL));
    memset(&ep, 0, sizeof ep); ep.url.chars = w_url; ep.url.length = (ULONG)wcslen(w_url);
    for (i = 0; i < nclient; i++) {
        WS_CHANNEL_PROPERTY pr[1] = { { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &recv_ms, sizeof recv_ms } };
        if (FAILED(hr = WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, pr, recv_ms ? 1 : 0, NULL, &c[i], NULL))) return hr;
        if (FAILED(hr = WsOpenChannel(c[i], &ep, NULL, NULL))) return hr;
        WaitForSingleObject(w_acc, 3000);
    }
    return S_OK;
}
static WS_MESSAGE *msg(WS_CHANNEL *c)
{
    WS_MESSAGE *m = NULL;
    WsCreateMessageForChannel(c, NULL, 0, &m, NULL);
    return m;
}
static WS_MESSAGE *omsg(WS_CHANNEL *c) { WS_MESSAGE *m = msg(c); WsInitializeMessage(m, WS_BLANK_MESSAGE, NULL, NULL); return m; }
typedef struct { int what; WS_CHANNEL *c; WS_MESSAGE *m; HRESULT hr; DWORD exc; volatile LONG done; } Op;
static DWORD WINAPI op_run(void *p)
{
    Op *o = p;
    int v = 7;
    o->hr = 0x7FFFFFFF;
#ifdef _MSC_VER
    __try {
#endif
    switch (o->what) {
    case 0: o->hr = WsWriteMessageStart(o->c, o->m, NULL, NULL); break;
    case 1: o->hr = WsWriteMessageEnd(o->c, o->m, NULL, NULL); break;
    case 2: o->hr = WsReadMessageStart(o->c, o->m, NULL, NULL); break;
    case 3: o->hr = WsReadMessageEnd(o->c, o->m, NULL, NULL); break;
    case 4: o->hr = WsSendMessage(o->c, o->m, &w_desc, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL); break;
    case 5: { const WS_MESSAGE_DESCRIPTION *d[1] = { &w_desc }; int got = 0; o->hr = WsReceiveMessage(o->c, o->m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &got, sizeof got, NULL, NULL, NULL); break; }
    case 6: { PF(HRESULT, (WINAPI *ab))(WS_CHANNEL *, WS_MESSAGE *, WS_ERROR *) = GET(GetModuleHandleW(L"webservices.dll"), "WsAbandonMessage"); if (ab) o->hr = ab(o->c, o->m, NULL); break; }
    }
#ifdef _MSC_VER
    } __except (EXCEPTION_EXECUTE_HANDLER) { o->exc = GetExceptionCode(); }
#endif
    InterlockedExchange(&o->done, 1);
    return 0;
}
static char *op(int what, WS_CHANNEL *c, WS_MESSAGE *m, Op **keep)
{
    static char out[8][24]; static int k;
    char *s = out[k++ & 7];
    Op *o = calloc(1, sizeof *o);
    HANDLE t;
    o->what = what; o->c = c; o->m = m;
    t = CreateThread(NULL, 0, op_run, o, 0, NULL);
    if (WaitForSingleObject(t, 700)) strcpy(s, "waits"); else if (o->exc) sprintf(s, "raises_%08lX", o->exc); else sprintf(s, "%08lX", o->hr);
    if (keep) *keep = o;
    return s;
}
static char *later(Op *o) { static char s[24]; Sleep(200); if (!o->done) strcpy(s, "waits"); else sprintf(s, "%08lX", o->hr); return s; }
static int state(WS_CHANNEL *c) { WS_CHANNEL_STATE s = 99; WsGetChannelProperty(c, WS_CHANNEL_PROPERTY_STATE, &s, sizeof s, NULL); return (int)s; }
static volatile LONG s_ok, s_bad; static HRESULT s_hr; static WS_CHANNEL *s_c; static HANDLE s_go;
static DWORD WINAPI sender(void *p)
{
    int i, v = (int)(INT_PTR)p;
    WS_MESSAGE *m = msg(s_c);
    WaitForSingleObject(s_go, 3000);
    for (i = 0; i < 300; i++) { HRESULT hr = WsSendMessage(s_c, m, &w_desc, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL); if (hr == S_OK) InterlockedIncrement(&s_ok); else { InterlockedIncrement(&s_bad); s_hr = hr; if (state(s_c) != WS_CHANNEL_STATE_OPEN) break; } WsResetMessage(m, NULL); }
    return 0;
}
static DWORD WINAPI getter(void *p) { WS_MESSAGE *m = msg(w_srv[0]); const WS_MESSAGE_DESCRIPTION *d[1] = { &w_desc }; int v; LONG *n = p; while (WsReceiveMessage(w_srv[0], m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL) == S_OK) { InterlockedIncrement(n); WsResetMessage(m, NULL); } return 0; }
/* a bare net.tcp peer: takes the preamble, answers and sends one message in pieces */
static int r_port, r_mode;
static DWORD WINAPI rawpeer(void *p)
{
    SOCKET l = (SOCKET)(ULONG_PTR)p, s = accept(l, NULL, NULL);
    char b[500];
    int i;
    BOOL nd = TRUE;
    recv(s, b, sizeof b, 0);
    if (r_mode == 0) { Sleep(6000); return 0; }
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof nd);
    send(s, "\x0B", 1, 0);
    if (r_mode == 2) { send(s, "\x06\x14", 2, 0); for (i = 0; i < 10; i++) { Sleep(400); send(s, "\x56\x02", 2, 0); } }
    if (r_mode == 3) { send(s, "\x06\x14\x56", 3, 0); }
    Sleep(6000);
    return 0;
}
static void grp_ws(int arg)
{
    static const char *const n[] = { "WsWriteMessageStart.second_message", "WsWriteMessageStart.same_message_twice", "WsReadMessageStart.second_message.nothing_there", "WsReadMessageStart.second_message.first_is_read", "WsWriteMessageEnd.on_another_channel", "WsReadMessageEnd.on_another_channel", "WsSendMessage.during_a_bare_write", "WsReceiveMessage.receive_timeout_500", "WsWriteMessageStart.during_a_waiting_read", "WsSendMessage.two_threads" };
    static const char *const rn[] = { "open.peer_silent", "receive.nothing_comes", "receive.2_bytes_every_0.4_s", "receive.stops_in_the_message" };
    int i;
    (void)arg;
    for (i = 0; i < 10; i++) {
        WS_CHANNEL *c[2] = { NULL, NULL };
        WS_MESSAGE *a, *b;
        Op *k1 = NULL, *k2 = NULL;
        HRESULT hr;
        char s[700] = "";
        if (!CASE("ws.%s", n[i])) continue;
        CALL(hr = ws_open(2, c, i == 7 ? 500 : 0)); g_err = SEED;
        if (FAILED(hr)) { ROWST("could_not_open"); NEXT_PROCESS(); }
        a = omsg(c[0]); b = omsg(c[0]);
        switch (i) {
        case 0: sprintf(s, "first=%s", op(0, c[0], a, NULL)); sprintf(s + strlen(s), " second=%s", op(0, c[0], b, &k2)); sprintf(s + strlen(s), " End(first)=%s", op(1, c[0], a, NULL)); sprintf(s + strlen(s), " second_now=%s", later(k2)); sprintf(s + strlen(s), " End(second)=%s", op(1, c[0], b, NULL)); break;
        case 1: sprintf(s, "first=%s", op(0, c[0], a, NULL)); sprintf(s + strlen(s), " again=%s", op(0, c[0], a, NULL)); sprintf(s + strlen(s), " End=%s", op(1, c[0], a, NULL)); break;
        case 2: a = msg(c[0]); b = msg(c[0]); sprintf(s, "first=%s", op(2, c[0], a, &k1)); sprintf(s + strlen(s), " second=%s", op(2, c[0], b, &k2)); sprintf(s + strlen(s), " peer_sends=%s", op(4, w_srv[0], msg(w_srv[0]), NULL)); sprintf(s + strlen(s), " first_now=%s", later(k1)); sprintf(s + strlen(s), " second_now=%s", later(k2)); break;
        case 3: a = msg(c[0]); b = msg(c[0]); sprintf(s, "peer_sends=%s", op(4, w_srv[0], msg(w_srv[0]), NULL)); sprintf(s + strlen(s), ",%s", op(4, w_srv[0], msg(w_srv[0]), NULL)); sprintf(s + strlen(s), " first=%s", op(2, c[0], a, &k1)); sprintf(s + strlen(s), " second=%s", op(2, c[0], b, &k2)); sprintf(s + strlen(s), " End(first)=%s", op(3, c[0], a, NULL)); sprintf(s + strlen(s), " second_now=%s", later(k2)); break;
        case 4: sprintf(s, "Start(channel_1)=%s", op(0, c[0], a, NULL)); sprintf(s + strlen(s), " End(channel_2)=%s", op(1, c[1], a, NULL)); sprintf(s + strlen(s), " End(channel_1)=%s", op(1, c[0], a, NULL)); break;
        case 5: a = msg(c[0]); sprintf(s, "peer_sends=%s", op(4, w_srv[0], msg(w_srv[0]), NULL)); sprintf(s + strlen(s), " Start(channel_1)=%s", op(2, c[0], a, NULL)); sprintf(s + strlen(s), " End(channel_2)=%s", op(3, c[1], a, NULL)); sprintf(s + strlen(s), " End(channel_1)=%s", op(3, c[0], a, NULL)); break;
        case 6: b = msg(c[0]); sprintf(s, "Start=%s", op(0, c[0], a, NULL)); sprintf(s + strlen(s), " WsSendMessage=%s", op(4, c[0], b, &k2)); sprintf(s + strlen(s), " WsAbandonMessage=%s", op(6, c[0], a, NULL)); sprintf(s + strlen(s), " WsSendMessage_now=%s", later(k2)); break;
        case 7: { DWORD t0 = GetTickCount(); a = msg(c[0]); sprintf(s, "receive=%s", op(5, c[0], a, &k1)); sprintf(s + strlen(s), " result=%s after_about_%lu_s", later(k1), (GetTickCount() - t0) / 1000); sprintf(s + strlen(s), " state=%d a_second_receive=%s", state(c[0]), op(5, c[0], msg(c[0]), NULL)); sprintf(s + strlen(s), " send=%s", op(4, c[0], msg(c[0]), NULL)); break; }
        case 8: a = msg(c[0]); sprintf(s, "read_start=%s", op(2, c[0], a, &k1)); sprintf(s + strlen(s), " write_start=%s", op(0, c[0], b, NULL)); sprintf(s + strlen(s), " write_end=%s", op(1, c[0], b, NULL)); break;
        case 9: { HANDLE t[2]; static LONG got; s_c = c[0]; s_go = CreateEventW(NULL, TRUE, FALSE, NULL); CloseHandle(CreateThread(NULL, 0, getter, &got, 0, NULL)); t[0] = CreateThread(NULL, 0, sender, (void *)1, 0, NULL); t[1] = CreateThread(NULL, 0, sender, (void *)2, 0, NULL); SetEvent(s_go); hr = (HRESULT)WaitForMultipleObjects(2, t, TRUE, 5000); Sleep(300);
            sprintf(s, "threads_done=%d some_sent=%d some_refused=%d last_error=%08lX everything_sent_arrived=%d", hr == 0, s_ok > 0, s_bad > 0, s_hr, got == s_ok); break; }
        }
        CALL(0); g_err = SEED;
        ROWST("%s state_afterwards=%d", s, state(c[0]));
        NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) {
        SOCKET l;
        struct sockaddr_in a;
        int al = sizeof a;
        WS_CHANNEL *c = NULL;
        ULONG ms = 1000;
        WS_CHANNEL_PROPERTY pr[2] = { { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &ms, sizeof ms }, { WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT, &ms, sizeof ms } };
        WS_ENDPOINT_ADDRESS ep;
        HRESULT h1, h2 = 0x7FFFFFFF;
        DWORD t0, t1;
        if (!CASE("ws.timeout_1000.%s", rn[i])) continue;
        start(); r_mode = i;
        memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 2); getsockname(l, (struct sockaddr *)&a, &al); r_port = ntohs(a.sin_port);
        CloseHandle(CreateThread(NULL, 0, rawpeer, (void *)(ULONG_PTR)l, 0, NULL));
        _snwprintf(w_url, 80, L"net.tcp://127.0.0.1:%d/q", r_port); memset(&ep, 0, sizeof ep); ep.url.chars = w_url; ep.url.length = (ULONG)wcslen(w_url);
        WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, pr, 2, NULL, &c, NULL);
        t0 = GetTickCount(); h1 = WsOpenChannel(c, &ep, NULL, NULL); t1 = GetTickCount();
        if (h1 == S_OK) h2 = WsReadMessageStart(c, msg(c), NULL, NULL);
        CALL(h1); g_err = SEED;
        ROWST("(WsOpenChannel) after_about_%lu_s WsReadMessageStart=%08lX after_about_%lu_s state=%d", (t1 - t0 + 300) / 1000, h2, (GetTickCount() - t1 + 300) / 1000, state(c));
        NEXT_PROCESS();
    }
}
static const Group groups[] = {
    { "ldap_env", grp_env, 0, 0, 5000 },
    { "timeout", grp_timeout, 0, 0, 70000 },
    { "tls", grp_tls, 0, 0, 20000 },
    { "udp", grp_udp, 0, 0, 46000 },
    { "ws", grp_ws, 0, 0, 35000 },
    { "unbind", grp_unbind, 0, 0, 50000 },
};
int main(int argc, char **argv) { (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ldap"); }
