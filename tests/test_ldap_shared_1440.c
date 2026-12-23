/* Wave 1440: threads that share a wldap32 session. The session was locked while a call waited for the server's answer: every
 * other call on it, ldap_unbind included, waited for the slowest one, and a thread ended in that wait blocked the session for good.
 * usage: test_ldap_shared_1440.exe [TLSPORT]   (the TLS 1.3 port of tests/tls_duplex.py) */
#include <winsock2.h>
#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)

typedef struct { SOCKET s; unsigned char buf[4096]; int have; } peer;

/* the id of the next request, 0 after ms without one */
static int next_request(peer *p, int ms)
{
    for (;;) {
        int len = p->have >= 2 ? 2 + p->buf[1] : 0;   /* (short messages, ids below 128) */
        if (len && p->have >= len) {
            int id = p->buf[4];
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
    CHECK(b.rc == LDAP_SERVER_DOWN, "a request during ldap_unbind_s: %lu", b.rc);
    closesocket(p.s);

    if (argc > 1) {   /* over TLS 1.3: the first bytes after the handshake are session tickets, not an answer */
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
    }
out:
    if (!g_fail) printf("test_ldap_shared_1440: all OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);
    return 1;
}
