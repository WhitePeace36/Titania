/* Wave 1440: threads that share a wldap32 session. The session was locked while a call waited for the server's answer: every
 * other call on it, ldap_unbind included, waited for the slowest one, and a thread ended in that wait blocked the session for good.
 * Nor does one request's timeout, or a request that is still being sent, disturb the others.
 * usage: test_ldap_shared_1440.exe [TLSPORT [0 ... 2 (one part)] | -1 ... -6 (one of the later parts)]   (the TLS 1.3 port of tests/tls_duplex.py) */
#include <winsock2.h>
#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)

typedef struct { SOCKET s; unsigned char buf[4096]; int have, op; } peer;   /* op: the tag of the last request */

/* the id of the next request, 0 after ms without one */
static int next_request(peer *p, int ms)
{
    for (;;) {
        int len = p->have >= 2 ? 2 + p->buf[1] : 0;   /* (short messages, ids below 128) */
        if (len && p->have >= len) {
            int id = p->buf[4];
            p->op = p->buf[5];
            memmove(p->buf, p->buf + len, p->have -= len);
            return id;
        }
        fd_set f;
        struct timeval tv = { ms / 1000, ms % 1000 * 1000 };
        FD_ZERO(&f);
        FD_SET(p->s, &f);
        if (select(0, &f, NULL, NULL, &tv) <= 0) return 0;
        int n = recv(p->s, (char *)p->buf + p->have, sizeof p->buf - p->have, 0);
        if (n <= 0) return 0;
        p->have += n;
    }
}
static void answer(peer *p, int id, int result)
{
    unsigned char r[] = { 0x30, 12, 2, 1, (unsigned char)id, 0x6f, 7, 10, 1, (unsigned char)result, 4, 0, 4, 0 };
    send(p->s, (char *)r, sizeof r, 0);
}

typedef struct { LDAP *ld; int n; volatile ULONG rc; volatile LONG good; HANDLE th; } call;
static DWORD WINAPI comparer(void *p)
{
    call *c = p;
    for (int i = 0; i < c->n; i++) {
        c->rc = ldap_compare_sA(c->ld, "cn=a", "cn", "a");
        c->good += c->rc == LDAP_COMPARE_TRUE;
    }
    return 0;
}
static void start(call *c, LDAP *ld, int n)
{
    *c = (call){ ld, n, 0xFFFF, 0, NULL };
    c->th = CreateThread(NULL, 0, comparer, c, 0, NULL);
}
static BOOL ended(HANDLE th, DWORD ms, const char *what)
{
    BOOL ok = WaitForSingleObject(th, ms) == WAIT_OBJECT_0;
    CHECK(ok, "%s: not finished after %lu ms", what, ms);
    return ok;
}
static DWORD WINAPI unbinder(void *ld) { return ldap_unbind_s(ld); }
/* RECORDED (Windows 11 10.0.26100, tools/win_probe/sweep150_oracle.c): what a waiting call gets when another thread unbinds
 * (q1440.unbind.ldap_unbind.while_ldap_search_s_waits, .server_does_not_read.*: 88) */
#define ENDED_BY_UNBIND LDAP_USER_CANCELLED

static BOOLEAN __cdecl accept_cert(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld; (void)cert;
    return TRUE;
}

static SOCKET g_listen;
static USHORT g_port;
static LDAP *session(peer *p, call *c)
{
    LDAP *ld = ldap_initA("127.0.0.1", g_port);
    p->have = 0;
    start(c, ld, 1);
    p->s = accept(g_listen, NULL, NULL);
    return ld;
}

enum { BIG = 14 << 20, ENTRY = 1 << 20, ENTRIES = 24 };
static char g_big[BIG];
static DWORD WINAPI big_comparer(void *p)
{
    call *c = p;
    struct berval v = { BIG, g_big };
    c->rc = ldap_compare_ext_sA(c->ld, "cn=a", "cn", NULL, &v, NULL, NULL);
    return 0;
}
static const char *g_base = "cn=a";
static DWORD WINAPI searcher(void *p)   /* n: the timeout in ms; good: the entries */
{
    call *c = p;
    struct l_timeval tv = { c->n / 1000, c->n % 1000 * 1000 };
    LDAPMessage *res = NULL;
    c->rc = ldap_search_ext_sA(c->ld, (char *)g_base, LDAP_SCOPE_SUBTREE, "(cn=*)", NULL, 0, NULL, NULL, &tv, 0, &res);
    if (res) { c->good = ldap_count_entries(c->ld, res); ldap_msgfree(res); }
    return 0;
}
static DWORD WINAPI tls_starter(void *p)
{
    call *c = p;
    ULONG server = 0;
    c->rc = ldap_start_tls_sA(c->ld, &server, NULL, NULL, NULL);
    c->good = (LONG)server;
    return 0;
}
static void start_other(call *c, LDAP *ld, int n, LPTHREAD_START_ROUTINE f)
{
    *c = (call){ ld, n, 0xFFFF, 0, NULL };
    c->th = CreateThread(NULL, 0, f, c, 0, NULL);
}
static BOOL send_all(SOCKET s, const unsigned char *b, int n)
{
    for (int k; n; b += k, n -= k) if ((k = send(s, (const char *)b, n, 0)) <= 0) return FALSE;
    return TRUE;
}
static int put(unsigned char *b, int tag, int len)
{
    b[0] = (unsigned char)tag; b[1] = 0x84;
    for (int i = 0; i < 4; i++) b[2 + i] = (unsigned char)(len >> (24 - 8 * i));
    return 6;
}
/* reads the big request to its end, returns its id */
static int big_request(peer *p)
{
    static unsigned char b[65536];
    int have = 0, left = 1, id = 0;
    while (left > 0) {
        int n = recv(p->s, (char *)b + (id ? 0 : have), id ? min(left, (int)sizeof b) : (int)sizeof b - have, 0);
        if (n <= 0) return 0;
        have += n;
        if (id) { left -= n; continue; }
        if (have < 16) continue;
        int k = b[1] & 0x7f, len = 0;
        for (int i = 0; i < k; i++) len = len << 8 | b[2 + i];
        id = b[2 + k + 2];
        left = 2 + k + len - have;
    }
    return id;
}

/* the large request has begun, and soon fills the socket's buffers */
static void being_sent(peer *p)
{
    fd_set f;
    struct timeval tv = { 3, 0 };
    FD_ZERO(&f);
    FD_SET(p->s, &f);
    CHECK(select(0, &f, NULL, NULL, &tv) == 1, "the large request does not come");
    Sleep(200);
}

/* one request's timeout ends inside the reply to another one, which comes whole all the same */
static void timeout_test(void)
{
    peer p;
    call a, b;
    LDAP *ld = session(&p, &a);
    answer(&p, next_request(&p, 5000), 6);
    ended(a.th, 1500, "the first request");
    start_other(&a, ld, 300, searcher);
    int id1 = next_request(&p, 1500);
    start(&b, ld, 1);
    int id2 = next_request(&p, 200);
    CHECK(id1 && id2, "requests %d %d", id1, id2);
    unsigned char r[] = { 0x30, 12, 2, 1, (unsigned char)id2, 0x6f, 7, 10, 1, 6, 4, 0, 4, 0 };
    send(p.s, (char *)r, 6, 0);
    ended(a.th, 1500, "the search with a timeout");
    CHECK(a.rc == LDAP_TIMEOUT, "the search with a timeout: %lu", a.rc);
    /* (RECORDED: q1440.timeout.ldap_search_stW.1_s.no_answer.*, .6_bytes_rest_after_1.8_s.*: the server gets an abandon) */
    CHECK(next_request(&p, 1500) && p.op == 0x50, "after the search with a timeout came %02x, not the abandon", p.op);
    Sleep(100);
    send(p.s, (char *)r + 6, sizeof r - 6, 0);
    ended(b.th, 1500, "the request whose reply came in two pieces");
    CHECK(b.rc == LDAP_COMPARE_TRUE, "the request whose reply came in two pieces: %lu", b.rc);
    if (g_fail) return;
    start(&b, ld, 1);
    answer(&p, next_request(&p, 1500), 6);
    ended(b.th, 1500, "the next request");
    CHECK(b.rc == LDAP_COMPARE_TRUE, "the next request: %lu", b.rc);
    ldap_unbind_s(ld);
    closesocket(p.s);
}

/* a server that sends a large result before it reads on, while another thread sends a large request */
static void large_test(void)
{
    peer p;
    call a, b;
    DWORD ms = 4000;
    static unsigned char e[ENTRY + 128];
    memset(g_big, 'a', BIG);
    LDAP *ld = session(&p, &a);
    answer(&p, next_request(&p, 5000), 6);
    ended(a.th, 1500, "the first request");
    setsockopt(p.s, SOL_SOCKET, SO_SNDTIMEO, (char *)&ms, sizeof ms);
    setsockopt(p.s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    start_other(&a, ld, 10000, searcher);
    int id = next_request(&p, 1500);
    start_other(&b, ld, 1, big_comparer);
    being_sent(&p);   /* it fills the socket's buffers */
    int n = put(e, 0x30, ENTRY + 3 + 6 + 6 + 6 + 6 + 4 + 6 + 6);
    memcpy(e + n, (unsigned char[]){ 2, 1, (unsigned char)id }, 3); n += 3;
    n += put(e + n, 0x64, ENTRY + 6 + 6 + 6 + 4 + 6 + 6);
    memcpy(e + n, "\4\4cn=a", 6); n += 6;
    n += put(e + n, 0x30, ENTRY + 6 + 4 + 6 + 6);
    n += put(e + n, 0x30, ENTRY + 4 + 6 + 6);
    memcpy(e + n, "\4\2cn", 4); n += 4;
    n += put(e + n, 0x31, ENTRY + 6);
    n += put(e + n, 4, ENTRY);
    memset(e + n, 'b', ENTRY); n += ENTRY;
    BOOL ok = TRUE;
    for (int i = 0; i < ENTRIES && ok; i++) ok = send_all(p.s, e, n);
    CHECK(ok, "nobody reads the result while a request is sent");
    unsigned char done[] = { 0x30, 12, 2, 1, (unsigned char)id, 0x65, 7, 10, 1, 0, 4, 0, 4, 0 };
    send_all(p.s, done, sizeof done);
    answer(&p, big_request(&p), 6);
    ended(a.th, 5000, "the large result");
    ended(b.th, 5000, "the large request");
    CHECK(a.rc == LDAP_SUCCESS && a.good == ENTRIES, "the large result: %lu, %ld entries", a.rc, a.good);
    CHECK(b.rc == LDAP_COMPARE_TRUE, "the large request: %lu", b.rc);
    if (g_fail) return;

    /* a server that does not read: the sending thread is ended, the next request gets a new connection */
    start_other(&b, ld, 1, big_comparer);
    being_sent(&p);
    TerminateThread(b.th, 1);
    SOCKET old = p.s;
    start(&a, ld, 1);
    fd_set f;
    struct timeval tv = { 2, 0 };
    FD_ZERO(&f);
    FD_SET(g_listen, &f);
    CHECK(select(0, &f, NULL, NULL, &tv) == 1, "no new connection after the sending thread was ended");
    if (g_fail) return;
    p.s = accept(g_listen, NULL, NULL);
    answer(&p, next_request(&p, 1500), 6);
    ended(a.th, 1500, "a request after the sending thread was ended");
    CHECK(a.rc == LDAP_COMPARE_TRUE, "a request after the sending thread was ended: %lu", a.rc);
    closesocket(old);

    /* ldap_unbind ends a request that is being sent */
    start_other(&b, ld, 1, big_comparer);
    being_sent(&p);
    HANDLE th = CreateThread(NULL, 0, unbinder, ld, 0, NULL);
    ended(th, 1500, "ldap_unbind_s while a request is sent");
    ended(b.th, 1500, "a request being sent during ldap_unbind_s");
    CHECK(b.rc == ENDED_BY_UNBIND, "a request being sent during ldap_unbind_s: %lu", b.rc);
    closesocket(p.s);
}

/* the server says no: ldap_start_tls_s gives LDAP_OTHER and the server's code, and the connection goes on (RECORDED:
 * q1440.tls.ldap_start_tls_sW.refused_by_the_server) */
static void refused_starttls(peer *p, LDAP *ld)
{
    call a, t;
    start_other(&t, ld, 1, tls_starter);
    int id = next_request(p, 1500);
    CHECK(id && p->op == 0x77, "%02x instead of StartTLS", p->op);
    CHECK(next_request(p, 200) == 0, "%02x beside StartTLS", p->op);
    unsigned char r[] = { 0x30, 12, 2, 1, (unsigned char)id, 0x78, 7, 10, 1, 2, 4, 0, 4, 0 };
    send(p->s, (char *)r, sizeof r, 0);
    ended(t.th, 1500, "a refused ldap_start_tls_s");
    CHECK(t.rc == LDAP_OTHER && t.good == 2, "a refused ldap_start_tls_s: %lu, the server's code %ld", t.rc, t.good);
    start(&a, ld, 1);
    answer(p, next_request(p, 1500), 6);
    ended(a.th, 1500, "a request after a refused StartTLS");
    CHECK(a.rc == LDAP_COMPARE_TRUE, "a request after a refused StartTLS: %lu", a.rc);
}

/* StartTLS beside requests on their way is refused at once and nothing is sent (RECORDED: q1440.tls.ldap_start_tls_sW.
 * a_search_outstanding, .server_agrees); the others go on, and when they are over it is sent */
static void starttls_test(void)
{
    peer p;
    call a, c[3], t;
    int ids[8], n = 0, answered = 0;
    LDAP *ld = session(&p, &a);
    answer(&p, next_request(&p, 5000), 6);
    ended(a.th, 1500, "the first request");
    for (int i = 0; i < 3; i++) start(&c[i], ld, 25);
    while (answered < 75) {
        int id = n < 3 ? next_request(&p, n < 2 ? 1000 : 50) : 0;
        CHECK(!id || p.op != 0x77, "StartTLS was sent with %d requests on their way", n);
        if (id) ids[n++] = id;
        if (!n) break;
        if (n < 2 && id) continue;   /* (always one on its way, as long as others come) */
        answer(&p, ids[0], 6);
        memmove(ids, ids + 1, --n * sizeof *ids);
        if (++answered == 10) {
            start_other(&t, ld, 1, tls_starter);
            ended(t.th, 1000, "StartTLS beside other requests");
            CHECK(t.rc == LDAP_UNWILLING_TO_PERFORM && t.good == 0, "StartTLS beside %d requests: %lu, the server's code %ld", n, t.rc, t.good);
        }
        Sleep(2);
    }
    CHECK(answered == 75, "%d requests", answered);
    for (int i = 0; i < 3; i++) {
        ended(c[i].th, 1500, "a thread beside StartTLS");
        CHECK(c[i].good == 25, "a thread beside StartTLS: %ld of 25 answers", c[i].good);
    }
    if (g_fail) return;
    refused_starttls(&p, ld);
    if (g_fail) return;
    ldap_unbind_s(ld);
    closesocket(p.s);
}

/* ldap_abandon beside a request that is being sent comes back at once and does not hurt it, StartTLS is refused at once: nothing
 * plain goes out beside either (RECORDED: q1440.unbind.ldap_abandon.server_does_not_read.20_MB_being_sent, q1440.ldap.
 * beside_a_half_sent_request.StartTLS.*) */
static DWORD WINAPI abandoner(void *ld) { return ldap_abandon(ld, 99); }
static void abandon_test(void)
{
    peer p;
    call a, b, t;
    DWORD ms = 4000;
    LDAP *ld = session(&p, &a);
    answer(&p, next_request(&p, 5000), 6);
    ended(a.th, 1500, "the first request");
    setsockopt(p.s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    start_other(&b, ld, 1, big_comparer);
    being_sent(&p);
    HANDLE th = CreateThread(NULL, 0, abandoner, ld, 0, NULL);
    ended(th, 1000, "ldap_abandon beside a request that is being sent");
    start_other(&t, ld, 1, tls_starter);
    ended(t.th, 1000, "StartTLS beside a request that is being sent");
    CHECK(t.rc == LDAP_UNWILLING_TO_PERFORM, "StartTLS beside a request that is being sent: %lu", t.rc);
    int id = big_request(&p);
    CHECK(id, "the large request did not arrive whole");
    answer(&p, id, 6);
    ended(b.th, 1500, "the large request");
    CHECK(b.rc == LDAP_COMPARE_TRUE, "the large request: %lu", b.rc);
    CHECK(next_request(&p, 1500) && p.op == 0x50, "after the large request came %02x, not the abandon", p.op);
    if (g_fail) return;
    refused_starttls(&p, ld);
    if (g_fail) return;
    ldap_unbind_s(ld);
    closesocket(p.s);
}

/* a request, and no connection for it */
static BOOL new_connection(int ms)
{
    fd_set f;
    struct timeval tv = { ms / 1000, ms % 1000 * 1000 };
    FD_ZERO(&f);
    FD_SET(g_listen, &f);
    return select(0, &f, NULL, NULL, &tv) == 1;
}

/* StartTLS that fails after the server's yes: the session is over. No later call goes out, on no connection, least of all in clear
 * text on a new one (RECORDED: q1440.tls.ldap_start_tls_sW.garbage_for_the_hello, .closed_after_the_hello,
 * .bytes_behind_the_answer: 82, then 81 and one connection) */
static void broken_starttls_test(void)
{
    static const char behind[3][4] = { "", "abc", { 0x30, 5, 2 } };   /* no TLS behind the answer; plain bytes in one piece with it */
    for (int extra = 0; extra < 3; extra++) {
        peer p;
        call a, t;
        char buf[4096];
        DWORD ms = 1500;
        LDAP *ld = session(&p, &a);
        answer(&p, next_request(&p, 5000), 6);
        ended(a.th, 1500, "the first request");
        setsockopt(p.s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
        start_other(&t, ld, 1, tls_starter);
        int id = next_request(&p, 1500);
        unsigned char r[] = { 0x30, 12, 2, 1, (unsigned char)id, 0x78, 7, 10, 1, 0, 4, 0, 4, 0, 0, 0, 0 };
        memcpy(r + sizeof r - 3, behind[extra], 3);
        send(p.s, (char *)r, extra ? sizeof r : sizeof r - 3, 0);
        int n = recv(p.s, buf, sizeof buf, 0);
        if (extra) CHECK(n <= 0 && (n == 0 || WSAGetLastError() != WSAETIMEDOUT), "a handshake goes on behind plain bytes: %d", n);
        else {
            CHECK(n > 0 && buf[0] == 0x16, "no ClientHello: %d", n);
            send(p.s, "no TLS here, sorry", 18, 0);
            while ((n = recv(p.s, buf, sizeof buf, 0)) > 0) { }   /* (an alert) */
            CHECK(n == 0 || WSAGetLastError() != WSAETIMEDOUT, "the connection stays open after a failed handshake");
        }
        ended(t.th, 1500, "a broken StartTLS");
        CHECK(t.rc == LDAP_LOCAL_ERROR && t.good == 0, "a broken StartTLS (%d): %lu, the server's code %ld", extra, t.rc, t.good);
        if (g_fail) return;
        closesocket(p.s);
        for (int i = 0; i < 2; i++) {
            start(&a, ld, 1);
            CHECK(!new_connection(i ? 0 : 150), "a new connection after a broken StartTLS (%d)", extra);
            ended(a.th, 1500, "a request after a broken StartTLS");
            CHECK(a.rc == LDAP_SERVER_DOWN, "a request after a broken StartTLS (%d): %lu", extra, a.rc);
        }
        if (g_fail) return;
        ldap_unbind_s(ld);
    }
}

/* a server that sends without a pause (faster than the search reads) does not keep the session from ldap_unbind */
static DWORD WINAPI flooder(void *q)
{
    peer *p = q;
    enum { ONE = 1000, N = 256 };
    static unsigned char e[N * ONE];
    for (int i = 0; i < N; i++) {
        unsigned char *b = e + i * ONE;
        int n = put(b, 0x30, ONE - 6);
        memcpy(b + n, (unsigned char[]){ 2, 1, (unsigned char)p->op }, 3); n += 3;
        n += put(b + n, 0x64, ONE - n - 6);
        memcpy(b + n, "\4\0", 2); n += 2;
        n += put(b + n, 0x30, ONE - n - 6);
        n += put(b + n, 0x30, ONE - n - 6);
        memcpy(b + n, "\4\2cn", 4); n += 4;
        n += put(b + n, 0x31, ONE - n - 6);
        while (ONE - n > 12) { memcpy(b + n, "\4\4abcd", 6); n += 6; }
        n += put(b + n, 4, ONE - n - 6);
    }
    while (send_all(p->s, e, sizeof e)) { }
    return 0;
}
static void flood_test(void)
{
    static peer p;
    call a;
    LDAP *ld = session(&p, &a);
    answer(&p, next_request(&p, 5000), 6);
    ended(a.th, 1500, "the first request");
    start_other(&a, ld, 10000, searcher);
    p.op = next_request(&p, 1500);
    CreateThread(NULL, 0, flooder, &p, 0, NULL);
    Sleep(20);
    ULONGLONG t = GetTickCount64();
    CHECK(WaitForSingleObject(a.th, 0) == WAIT_TIMEOUT, "the search is over: %lu", a.rc);
    ldap_unbind_s(ld);
    t = GetTickCount64() - t;
    CHECK(t < 100, "ldap_unbind_s behind a server that sends without a pause: %lu ms", (ULONG)t);
    ended(a.th, 1500, "a search during ldap_unbind_s");
    CHECK(a.rc == ENDED_BY_UNBIND, "a search during ldap_unbind_s: %lu", a.rc);
    closesocket(p.s);
}

static LDAP *tls_session(int port)
{
    LDAP *ld = ldap_sslinitA("127.0.0.1", port, 1);
    CHECK(ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)accept_cert) == LDAP_SUCCESS, "certificate callback");
    CHECK(ldap_connect(ld, NULL) == LDAP_SUCCESS, "TLS connection: %lu", LdapGetLastError());
    return ld;
}

/* a server that sends KeyUpdates without a pause: a search ends at its timeout, ldap_unbind gets through, and a server that
 * does not take the answers either loses the connection */
static void keys_test(int port)
{
    call a, b;
    LDAP *ld = tls_session(port);
    g_base = "cn=keys";
    ULONGLONG t = GetTickCount64();
    start_other(&a, ld, 1000, searcher);
    ended(a.th, 15000, "a search behind KeyUpdates");
    t = GetTickCount64() - t;
    CHECK(a.rc == LDAP_TIMEOUT && t < 2500, "a search with a timeout behind KeyUpdates: %lu after %lu ms", a.rc, (ULONG)t);
    ldap_unbind_s(ld);

    ld = tls_session(port);
    start_other(&a, ld, 20000, searcher);
    Sleep(500);
    t = GetTickCount64();
    ldap_unbind_s(ld);
    t = GetTickCount64() - t;
    CHECK(t < 1000, "ldap_unbind_s behind KeyUpdates: %lu ms", (ULONG)t);
    ended(a.th, 1500, "a search during ldap_unbind_s");
    CHECK(a.rc == ENDED_BY_UNBIND, "a search during ldap_unbind_s: %lu", a.rc);

    ld = tls_session(port);
    g_base = "cn=never";
    memset(g_big, 'a', BIG);
    start_other(&a, ld, 20000, searcher);
    Sleep(200);
    start_other(&b, ld, 1, big_comparer);   /* (or the socket's own buffer takes the answers for a long time) */
    ended(a.th, 10000, "a search beside a server that takes no answers");
    ended(b.th, 1500, "a large request beside it");
    CHECK(a.rc == LDAP_SERVER_DOWN, "a search beside a server that takes no answers: %lu", a.rc);
    ldap_unbind_s(ld);
    g_base = "cn=a";
}

/* ldap_unbind does not wait for a server that has stopped reading, also when the last request just filled the socket */
static void full_socket_test(int port)
{
    enum { ONE = 300000 };
    static char base[ONE + 1];
    ULONG secs = 2, worst = 0;
    int fit[3] = { 0 };   /* large searches, small ones, ldap_abandon: how many the socket takes, one kind behind the other */
    memset(base, 'a', ONE);
    for (int step = 0; step < 6; step++) {   /* the last three fill it exactly so far (not every time: the kernel's buffers vary) */
        LDAP *ld = tls_session(port);
        ldap_set_optionW(ld, LDAP_OPT_SEND_TIMEOUT, &secs);
        call a = { ld, 5, 0, 0, NULL };
        g_base = "cn=stop";
        searcher(&a);
        for (int kind = 0; kind < 3 && kind <= step; kind++)
            for (int n = 0; n < (kind < step ? fit[kind] : 5000); n++) {
                ULONGLONG t = GetTickCount64();
                g_base = base + (kind ? ONE - 20000 : 0);
                if (kind == 2) ldap_abandon(ld, 1); else searcher(&a);
                if (GetTickCount64() - t < 1500) continue;
                fit[kind] = n;   /* (it waited for the send timeout) */
                break;
            }
        ULONGLONG t = GetTickCount64();
        ldap_unbind_s(ld);
        t = GetTickCount64() - t;
        if (t > worst) worst = (ULONG)t;
    }
    CHECK(fit[0] + fit[1] + fit[2], "the socket never was full");
    CHECK(worst < 1000, "ldap_unbind_s behind a full socket: %lu ms", worst);
    g_base = "cn=a";
}

/* calls of the certificate callback on the session itself: nothing plain may go into the handshake */
static ULONG g_inner;
static BOOLEAN __cdecl calling_cert(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)cert;
    ldap_abandon(ld, 99);
    g_inner = ldap_compare_sA(ld, "cn=a", "cn", "a");
    return TRUE;
}
static void callback_test(int port)
{
    call t, a, b;
    LDAP *ld = ldap_initA("127.0.0.1", port);
    CHECK(ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)calling_cert) == LDAP_SUCCESS, "certificate callback");
    start_other(&t, ld, 1, tls_starter);
    ended(t.th, 9000, "StartTLS with calls in the callback");
    CHECK(t.rc == LDAP_SUCCESS && g_inner == LDAP_LOCAL_ERROR, "StartTLS %lu, a request in its callback %lu", t.rc, g_inner);
    if (g_fail) return;
    start(&a, ld, 1);
    start(&b, ld, 1);
    ended(a.th, 3000, "a request after StartTLS");
    ended(b.th, 3000, "a request after StartTLS");
    CHECK(a.rc == LDAP_COMPARE_TRUE && b.rc == LDAP_COMPARE_TRUE, "requests after StartTLS: %lu %lu", a.rc, b.rc);
    if (!g_fail) ldap_unbind_s(ld);
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int len = sizeof sa;
    g_listen = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(g_listen, (void *)&sa, sizeof sa) && !listen(g_listen, 8) && !getsockname(g_listen, (void *)&sa, &len), "listen");
    g_port = ntohs(sa.sin_port);
    peer p;
    call a, b, more[8];

    /* the second request gets out and its answer comes in while the first one waits */
    LDAP *ld = session(&p, &a);
    int id1 = next_request(&p, 5000);
    start(&b, ld, 1);
    int id2 = next_request(&p, 1500);
    CHECK(id1 && id2 && id1 != id2, "requests %d %d: the second waits for the first one's answer", id1, id2);
    if (id2) {
        ULONG v = 0;
        ULONGLONG t = GetTickCount64();
        CHECK(ldap_get_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &v) == LDAP_SUCCESS && GetTickCount64() - t < 500, "ldap_get_option during a request");
        answer(&p, id2, 6);
        ended(b.th, 1500, "the second request");
        CHECK(b.rc == LDAP_COMPARE_TRUE, "the second request: %lu", b.rc);
        CHECK(WaitForSingleObject(a.th, 0) == WAIT_TIMEOUT, "the first request ended with the second one's answer: %lu", a.rc);
    }
    answer(&p, id1, 5);
    ended(a.th, 5500, "the first request");
    CHECK(a.rc == LDAP_COMPARE_FALSE, "the first request: %lu", a.rc);
    if (!id2) answer(&p, next_request(&p, 2000), 6);
    ended(b.th, 5500, "the second request");

    /* eight threads: the answers to a round come in the reverse order */
    for (int i = 0; i < 8; i++) start(&more[i], ld, 15);
    for (int round = 0, ids[8], n; round < 15; round++) {
        for (n = 0; n < 8 && (ids[n] = next_request(&p, 1500)); n++) { }
        CHECK(n == 8, "round %d: %d requests", round, n);
        while (n--) answer(&p, ids[n], 6);
        if (g_fail) break;
    }
    if (!g_fail) for (int i = 0; i < 8; i++) {
        ended(more[i].th, 2000, "a thread of eight");
        CHECK(more[i].good == 15, "a thread of eight: %ld of 15 answers", more[i].good);
    }
    if (g_fail) goto out;   /* (the threads may still wait) */
    ldap_unbind_s(ld);
    closesocket(p.s);

    /* the thread that reads for both is ended: the other one still gets its answer, and new requests go on */
    ld = session(&p, &a);
    id1 = next_request(&p, 5000);
    start(&b, ld, 1);
    id2 = next_request(&p, 1500);
    Sleep(50);
    TerminateThread(a.th, 1);
    answer(&p, id1, 6);
    answer(&p, id2, 6);
    ended(b.th, 1500, "a request after the reading thread was ended");
    CHECK(b.rc == LDAP_COMPARE_TRUE, "a request after the reading thread was ended: %lu", b.rc);
    start(&b, ld, 1);
    answer(&p, next_request(&p, 1500), 6);
    ended(b.th, 1500, "a new request after the reading thread was ended");
    CHECK(b.rc == LDAP_COMPARE_TRUE, "a new request after the reading thread was ended: %lu", b.rc);

    /* ldap_unbind ends the calls that wait */
    start(&b, ld, 1);
    CHECK(next_request(&p, 1500), "request before the unbind");
    Sleep(50);
    HANDLE th = CreateThread(NULL, 0, unbinder, ld, 0, NULL);
    ended(th, 1500, "ldap_unbind_s during a request");
    ended(b.th, 1500, "a request during ldap_unbind_s");
    CHECK(b.rc == ENDED_BY_UNBIND, "a request during ldap_unbind_s: %lu", b.rc);
    closesocket(p.s);

    static void (*const part[])(void) = { timeout_test, large_test, starttls_test, abandon_test, broken_starttls_test, flood_test };
    for (int i = 0; i < 6; i++) if (argc < 2 || atoi(argv[1]) == -i - 1) part[i]();

    static void (*const tls_part[])(int) = { keys_test, full_socket_test, callback_test };
    if (argc > 1 && atoi(argv[1]) > 0) for (int i = 0; i < 3; i++) if (argc < 3 || atoi(argv[2]) == i) tls_part[i](atoi(argv[1]));

    if (argc == 2 && atoi(argv[1]) > 0) {   /* over TLS 1.3: the first bytes after the handshake are session tickets, not an answer */
        ld = ldap_sslinitA("127.0.0.1", (ULONG)atoi(argv[1]), 1);
        CHECK(ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)accept_cert) == LDAP_SUCCESS, "certificate callback");
        CHECK(ldap_connect(ld, NULL) == LDAP_SUCCESS, "TLS connection: %lu", LdapGetLastError());
        start(&a, ld, 10);
        Sleep(100);
        start(&b, ld, 10);
        ended(a.th, 3000, "the first thread over TLS");
        ended(b.th, 3000, "the second thread over TLS");
        CHECK(a.good == 10 && b.good == 10, "over TLS: %ld and %ld of 10 answers, last %lu %lu", a.good, b.good, a.rc, b.rc);
        if (!g_fail) ldap_unbind_s(ld);

        /* the client answers KeyUpdates while its own large request fills the socket */
        memset(g_big, 'a', BIG);
        ld = ldap_sslinitA("127.0.0.1", (ULONG)atoi(argv[1]), 1);
        CHECK(ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)accept_cert) == LDAP_SUCCESS, "certificate callback");
        start_other(&a, ld, 10000, searcher);
        Sleep(200);
        start_other(&b, ld, 1, big_comparer);
        ended(a.th, 9000, "a large result behind KeyUpdates");
        ended(b.th, 9000, "a large request beside KeyUpdates");
        CHECK(a.rc == LDAP_SUCCESS && a.good == ENTRIES, "a large result behind KeyUpdates: %lu, %ld entries", a.rc, a.good);
        CHECK(b.rc == LDAP_COMPARE_TRUE, "a large request beside KeyUpdates: %lu", b.rc);
        if (!g_fail) ldap_unbind_s(ld);
    }
out:
    if (!g_fail) printf("test_ldap_shared_1440: all OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);
    return 1;
}
