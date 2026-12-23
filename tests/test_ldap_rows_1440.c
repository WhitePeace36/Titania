/* Wave 1440: what Windows 11 10.0.26100 does with an LDAP session whose server stops, refuses StartTLS or goes away. Every row is
 * RECORDED (tools/win_probe/sweep150_oracle.c, rows q1440.timeout.*, q1440.tls.*, q1440.udp.*, q1440.unbind.*, x64 = x86; its times
 * are shorter here) unless a check says otherwise. The server counts its connections and writes down what reaches it in clear text:
 * no automatic new connection may have less protection, or another identity, than the one before it, unless the program itself has
 * ended the TLS (ldap_stop_tls_s).
 * usage: test_ldap_rows_1440.exe [TLSPORT | limit [TLSPORT] | part N]   (the TLS 1.3 port of tests/tls_duplex.py: only what needs a TLS
 * server; limit: what ends with the time limit of ldap_start_tls_s, with TITANIA_TEST_HOOKS=1 TITANIA_TEST_LDAP_STARTTLS_MS=300) */
#include <winsock2.h>
#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)

/* ==== the server. What it does with a search or StartTLS depends on g_mode ==== */
enum { NORMAL, NOTHING, REST_LATER, DRIP, STOPS, REFUSE, GARBAGE, CLOSE, EXTRA, NOREAD, HANG_UP, ENTRIES, RELAY, HALF, CLOSED_INSTEAD, NOTICE, YES_ONLY, BAD_BIND, BIND_LATER, OLD_ANSWER, SILENT_BIND, UNREADABLE_BIND };
static volatile LONG g_mode, g_conns, g_live, g_cut;
static SOCKET g_last, g_lost;   /* the newest connection; the one that lose() has closed */
static int g_tls_port;
static ULONG g_old;   /* the id of an earlier request */
static USHORT g_port;
static char g_log[1024];
static CRITICAL_SECTION g_lk;
static void saw(const char *f, ...)
{
    va_list a;
    EnterCriticalSection(&g_lk);
    va_start(a, f);
    size_t n = strlen(g_log);
    if (n < sizeof g_log - 40) vsnprintf(g_log + n, sizeof g_log - n, f, a);
    va_end(a);
    LeaveCriticalSection(&g_lk);
}
/* every byte that reached the server (outside the relay) since new_session(), as it came */
#define PASSWORD "geheim1440"
static char g_raw[20000];
static int g_raw_n;
static int take(SOCKET s, void *b, int n)
{
    int r = recv(s, b, n, 0);
    EnterCriticalSection(&g_lk);
    for (int i = 0; i < r && g_raw_n < (int)sizeof g_raw; i++) g_raw[g_raw_n++] = ((char *)b)[i];
    LeaveCriticalSection(&g_lk);
    return r;
}
static int times_seen(const char *what)
{
    int n = 0, l = (int)strlen(what);
    EnterCriticalSection(&g_lk);
    for (int i = 0; i + l <= g_raw_n; i++) n += !memcmp(g_raw + i, what, l);
    LeaveCriticalSection(&g_lk);
    return n;
}
static BOOL password_seen(void) { return times_seen(PASSWORD) > 0; }
static BOOL full(SOCKET s, unsigned char *b, int n)
{
    for (int r; n; b += r, n -= r) if ((r = take(s, b, n)) <= 0) return FALSE;
    return TRUE;
}
static void answer(SOCKET s, const unsigned char *id, int op, int code, int how)
{
    unsigned char m[] = { 0x30, 12, 2, 1, id[2], (unsigned char)op, 7, 10, 1, (unsigned char)code, 4, 0, 4, 0, 'a', 'b', 'c' };   /* (ids below 128) */
    int n = how == EXTRA ? sizeof m : sizeof m - 3;
    if (how == DRIP) for (int i = 0; i < n; i += 2) { send(s, (char *)m + i, 2, 0); Sleep(100); }
    else send(s, (char *)m, how == REST_LATER || how == STOPS || how == HALF ? 6 : n, 0);
    if (how == REST_LATER) { Sleep(350); send(s, (char *)m + 6, n - 6, 0); }
}
/* passes everything on to the TLS server and writes down what the client sends: "tls", or each request in clear text and its password */
static BOOL holds(const char *b, int n, const char *what)
{
    for (int i = 0, l = (int)strlen(what); i + l <= n; i++) if (!memcmp(b + i, what, l)) return TRUE;
    return FALSE;
}
static void saw_plain(LONG c, const char *b, int n)   /* (short messages, whole ones) */
{
    for (int len; n > 5 && (len = 2 + (unsigned char)b[1]) <= n; b += len, n -= len) {
        const unsigned char op = (unsigned char)b[5];
        if (op == 0x60) saw(" c%ld:bind%s%s", c, holds(b, len, PASSWORD) ? "_PASSWORD" : "", holds(b, len, "first") ? "_first" : "");
        else saw(" c%ld:%s", c, op == 0x42 ? "unbind" : op == 0x63 ? "search" : op == 0x6E ? "compare" : op == 0x50 ? "abandon" : op == 0x77 ? "extended" : "?");
    }
}
static void relay(SOCKET s, LONG c)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((USHORT)g_tls_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    SOCKET t = socket(AF_INET, SOCK_STREAM, 0);
    char b[16384];
    int kind = -1;
    connect(t, (void *)&a, sizeof a);
    while (!g_cut && s != g_lost) {   /* (lose(): a select() that begins behind it does not end. Bug: neither did this loop) */
        fd_set f;
        struct timeval tv = { 0, 20000 };
        FD_ZERO(&f); FD_SET(s, &f); FD_SET(t, &f);
        if (select(0, &f, NULL, NULL, &tv) <= 0) continue;
        if (FD_ISSET(s, &f)) {
            int n = recv(s, b, sizeof b, 0);
            if (n <= 0) break;
            if (b[0] == 0x30) saw_plain(c, b, n);
            else if (kind != 0) saw(" c%ld:tls", c);
            kind = b[0] == 0x30;
            send(t, b, n, 0);
        }
        if (FD_ISSET(t, &f)) {
            int n = recv(t, b, sizeof b, 0);
            if (n <= 0) break;
            send(s, b, n, 0);
        }
    }
    closesocket(t);
}
static DWORD WINAPI serve(void *p)
{
    SOCKET s = (SOCKET)p;
    LONG c = g_conns;
    unsigned char h[2], x[4];
    if (g_mode == RELAY) relay(s, c);
    else for (;;) {
        while (g_mode == NOREAD) Sleep(20);
        if (!full(s, h, 2)) break;
        while (g_mode == NOREAD) Sleep(20);
        if (h[0] != 0x30) { saw(" c%ld:not_ldap_%02X", c, h[0]); break; }
        int len = h[1];
        if (len & 0x80) { int k = len & 0x7F; if (k > 4 || !full(s, x, k)) break; len = 0; for (int i = 0; i < k; i++) len = len << 8 | x[i]; }
        unsigned char *m = malloc(len + 1);
        if (!full(s, m, len)) { free(m); break; }
        int op = m[3], mode = g_mode;
        switch (op) {
        case 0x60: saw(" c%ld:bind", c); while (g_mode == BIND_LATER) Sleep(5);
            if (mode == UNREADABLE_BIND) send(s, "\x30\x02\x05\x00", 4, 0); else if (mode != HANG_UP && mode != SILENT_BIND) answer(s, m, 0x61, mode == BAD_BIND ? 49 : 0, 0); break;
        case 0x42: saw(" c%ld:unbind", c); break;
        case 0x63: saw(" c%ld:search", c);
            if (mode == ENTRIES) for (int i = 0; i < 2; i++) { unsigned char e[] = { 0x30, 11, 2, 1, m[2], 0x64, 6, 4, 2, 'o', '=', 0x30, 0 }; send(s, (char *)e, sizeof e, 0); }
            if (mode != NOTHING && mode != HANG_UP) answer(s, m, 0x65, 0, mode);
            break;
        case 0x6E: saw(" c%ld:compare", c);
            if (mode == OLD_ANSWER) { const unsigned char id[3] = { 2, 1, (unsigned char)g_old }; answer(s, id, 0x61, 0, 0); }   /* a yes to the bind g_old */
            else answer(s, m, 0x6F, 6, 0);
            break;
        case 0x50: saw(" c%ld:abandon", c); break;
        case 0x77: saw(" c%ld:extended", c);
            if (mode == NOTHING || mode == CLOSED_INSTEAD) break;
            if (mode == NOTICE) { static const unsigned char none[3] = { 2, 1, 0 }; answer(s, none, 0x78, 52, 0); break; }   /* a notice of disconnection: no id */
            answer(s, m, 0x78, mode == REFUSE ? 2 : 0, mode == EXTRA || mode == HALF ? mode : 0);
            if (mode == YES_ONLY) {   /* reads the hello and says nothing more */
                char b[4000];
                while (take(s, b, sizeof b) > 0) saw(" c%ld:%s", c, b[0] == 0x16 ? "hello" : "no_hello");
            }
            if (mode == GARBAGE || mode == CLOSE || mode == EXTRA) {
                char b[4000];
                int r = take(s, b, sizeof b);
                if (r > 0) saw(" c%ld:%s", c, b[0] == 0x16 ? "hello" : "no_hello");
                if (mode != CLOSE) send(s, "this is not a tls answer at all", 31, 0);
                g_mode = NORMAL;
            }
            break;
        default: saw(" c%ld:op%02X", c, op);
        }
        SecureZeroMemory(m, len);   /* (copies()) */
        free(m);
        if (mode == CLOSE || (mode == HANG_UP && (op == 0x63 || op == 0x60)) || mode == OLD_ANSWER || (mode == CLOSED_INSTEAD && op == 0x77)) { g_mode = NORMAL; break; }
    }
    if (s != g_lost) closesocket(s);
    InterlockedDecrement(&g_live);
    return 0;
}
static HANDLE g_probed;
static DWORD WINAPI acceptor(void *p)
{
    for (;;) {
        struct sockaddr_in a;
        int al = sizeof a;
        SOCKET s = accept((SOCKET)p, (void *)&a, &al);
        if (a.sin_addr.s_addr == inet_addr("127.0.0.9")) { closesocket(s); SetEvent(g_probed); continue; }   /* (connections()) */
        HANDLE th;
        InterlockedIncrement(&g_conns);
        InterlockedIncrement(&g_live);
        g_last = s;
        CloseHandle(th = CreateThread(NULL, 0, serve, (void *)s, 0, NULL));
        Sleep(1);   /* (serve() reads its number) */
    }
}
static void start_server(void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a, rbuf = 8192;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    InitializeCriticalSection(&g_lk);
    g_probed = CreateEventW(NULL, FALSE, FALSE, NULL);
    setsockopt(l, SOL_SOCKET, SO_RCVBUF, (char *)&rbuf, sizeof rbuf);
    CHECK(!bind(l, (void *)&a, sizeof a) && !listen(l, 10) && !getsockname(l, (void *)&a, &al), "listen");
    g_port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, acceptor, (void *)l, 0, NULL));
}
/* how many connections there were; every one that began before this call is counted (they are accepted in their order) */
static LONG connections(void)
{
    struct sockaddr_in from = { .sin_family = AF_INET, .sin_addr.s_addr = inet_addr("127.0.0.9") }, to = { .sin_family = AF_INET, .sin_port = htons(g_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (void *)&from, sizeof from) && !connect(s, (void *)&to, sizeof to) && WaitForSingleObject(g_probed, 3000) == 0, "the server does not accept");
    closesocket(s);
    return g_conns;
}
/* the server's log is this now, or soon */
static void check_log(const char *what, const char *want)
{
    for (int i = 0; i < 150 && strcmp(g_log, want); i++) Sleep(10);
    CHECK(!strcmp(g_log, want), "%s: the server saw:%s, not:%s", what, g_log, want);
}

/* ==== the client ==== */
static LDAP *g_ld;
static BOOLEAN __cdecl accept_cert(PLDAP ld, PCCERT_CONTEXT *cert) { (void)ld; (void)cert; return TRUE; }
static LDAP *new_session(int ssl)
{
    ULONG v = LDAP_VERSION3;
    g_mode = NORMAL; g_conns = 0; g_cut = 0; g_log[0] = 0; g_raw_n = 0;
    g_ld = ssl ? ldap_sslinitA("127.0.0.1", g_port, 1) : ldap_initA("127.0.0.1", g_port);
    ldap_set_optionW(g_ld, LDAP_OPT_PROTOCOL_VERSION, &v);
    ldap_set_optionW(g_ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)accept_cert);
    return g_ld;
}
/* and the server has seen its end */
static void end_session(void)
{
    ldap_unbind(g_ld);
    g_mode = NORMAL;
    connections();
    for (int i = 0; i < 300 && g_live; i++) Sleep(10);
    CHECK(!g_live, "a connection is still open after ldap_unbind");
}
static void bound_session(const char *what)
{
    new_session(0);
    ULONG rc = ldap_simple_bind_sA(g_ld, "cn=q", "p");
    CHECK(rc == LDAP_SUCCESS, "%s: ldap_simple_bind_s %lu", what, rc);
}
static ULONG bind_secret(void) { return ldap_simple_bind_sA(g_ld, "cn=q", PASSWORD); }
/* the server closes the connection it has */
static void lose(void)
{
    struct linger now = { 1, 0 };
    setsockopt(g_last, SOL_SOCKET, SO_LINGER, (char *)&now, sizeof now);
    shutdown(g_last, SD_BOTH);
    closesocket(g_lost = g_last);
    for (int i = 0; i < 300 && g_live; i++) Sleep(10);
    g_lost = 0;
    CHECK(!g_live, "the server still has a connection");
}
static ULONG compare(void) { return ldap_compare_sA(g_ld, "cn=x", "cn", "x"); }
static ULONG search(struct l_timeval *t)
{
    LDAPMessage *res = NULL;
    ULONG rc = ldap_search_stA(g_ld, "o=q", LDAP_SCOPE_BASE, "(objectClass=*)", NULL, 0, t, &res);
    ldap_msgfree(res);
    return rc;
}
static ULONG start_search(void) { return ldap_searchA(g_ld, "o=q", LDAP_SCOPE_BASE, "(objectClass=*)", NULL, 0); }

/* ---- a time limit ends at once, inside a reply or before it: LDAP_TIMEOUT, an abandon, and the same connection and bind go on ---- */
static void timeout_rows(int part)   /* 0 to 2: every third case */
{
    static const struct { const char *name; int mode; ULONG rc; const char *log; } row[] = {
        { "answer_comes", NORMAL, LDAP_SUCCESS, " c1:bind c1:search c1:compare c1:compare" },
        { "no_answer", NOTHING, LDAP_TIMEOUT, " c1:bind c1:search c1:abandon c1:compare c1:compare" },
        { "6_bytes_rest_after_1.8_s", REST_LATER, LDAP_TIMEOUT, " c1:bind c1:search c1:abandon c1:compare c1:compare" },
        { "2_bytes_every_0.5_s", DRIP, LDAP_TIMEOUT, " c1:bind c1:search c1:abandon c1:compare c1:compare" } };
    for (int n = part; n < 8; n += 3) {
        const int i = n / 2, wait = n % 2;
        struct l_timeval t = { row[i].rc ? 0 : 3, 200000 };
        bound_session(row[i].name);
        g_mode = row[i].mode;
        ULONGLONG t0 = GetTickCount64();
        ULONG rc = search(&t);
        t0 = GetTickCount64() - t0;
        if (wait) Sleep(200);
        g_mode = NORMAL;
        ULONG c1 = compare(), c2 = compare();
        CHECK(rc == row[i].rc && (rc ? t0 >= 190 && t0 < 1500 : 1), "%s: ldap_search_st %lu after %lu ms", row[i].name, rc, (ULONG)t0);
        CHECK(c1 == LDAP_COMPARE_TRUE && c2 == LDAP_COMPARE_TRUE, "%s: then ldap_compare_s %lu %lu", row[i].name, c1, c2);
        CHECK(connections() == 1, "%s: %ld connections", row[i].name, g_conns);
        check_log(row[i].name, row[i].log);
        end_session();
    }
    if (part < 2) return;
    /* the rest never comes (on Windows the row "6_bytes_then_nothing" did not come back): a call with a time limit still ends */
    struct l_timeval t = { 0, 200000 };
    bound_session("6_bytes_then_nothing");
    g_mode = STOPS;
    ULONG rc = search(&t), rc2 = search(&t);
    CHECK(rc == LDAP_TIMEOUT && rc2 == LDAP_TIMEOUT, "6_bytes_then_nothing: %lu, then %lu", rc, rc2);
    CHECK(connections() == 1, "6_bytes_then_nothing: %ld connections", g_conns);
    end_session();
}

/* ---- StartTLS ---- */
static void starttls_rows(void)
{
    static const struct { const char *name; int mode, out; ULONG rc, code, then; const char *log; } row[] = {
        { "refused_by_the_server", REFUSE, 0, LDAP_OTHER, 2, LDAP_COMPARE_TRUE, " c1:bind c1:extended c1:compare c1:compare" },
        { "garbage_for_the_hello", GARBAGE, 0, LDAP_LOCAL_ERROR, 0, LDAP_SERVER_DOWN, " c1:bind c1:extended c1:hello" },
        { "closed_after_the_hello", CLOSE, 0, LDAP_LOCAL_ERROR, 0, LDAP_SERVER_DOWN, " c1:bind c1:extended c1:hello" },
        /* (Windows still sends its hello here; Titania sends nothing behind bytes that somebody put in clear text before the TLS) */
        { "bytes_behind_the_answer", EXTRA, 0, LDAP_LOCAL_ERROR, 0, LDAP_SERVER_DOWN, " c1:bind c1:extended" },
        { "a_search_outstanding", REFUSE, 1, LDAP_UNWILLING_TO_PERFORM, 0, LDAP_COMPARE_TRUE, " c1:bind c1:search c1:compare c1:compare" },
        { "a_search_outstanding.server_agrees", GARBAGE, 1, LDAP_UNWILLING_TO_PERFORM, 0, LDAP_COMPARE_TRUE, " c1:bind c1:search c1:compare c1:compare" },
        { "a_finished_search_not_fetched", REFUSE, 2, LDAP_UNWILLING_TO_PERFORM, 0, LDAP_COMPARE_TRUE, " c1:bind c1:search c1:compare c1:compare" } };
    for (int i = 0; i < 7; i++) {
        ULONG code = 0xDEAD;
        LDAPMessage *res = NULL;
        bound_session(row[i].name);
        if (row[i].out) {
            g_mode = row[i].out == 1 ? NOTHING : NORMAL;
            CHECK(start_search() != ~0u, "%s: ldap_search", row[i].name);
            check_log(row[i].name, " c1:bind c1:search");
            Sleep(50);
        }
        g_mode = row[i].mode;
        ULONG rc = ldap_start_tls_sA(g_ld, &code, &res, NULL, NULL);
        CHECK(rc == row[i].rc && code == row[i].code && !res, "%s: ldap_start_tls_s %lu, the server's code %lu, result %p", row[i].name, rc, code, res);
        g_mode = NORMAL;
        ULONG c1 = compare(), c2 = compare();
        CHECK(c1 == row[i].then && c2 == row[i].then, "%s: then ldap_compare_s %lu %lu", row[i].name, c1, c2);
        CHECK(connections() == 1, "%s: %ld connections", row[i].name, g_conns);
        check_log(row[i].name, row[i].log);
        end_session();
    }
}

/* ---- StartTLS was asked for and there is no TLS: whatever happened to the request, the password never goes out in clear text, nor
 * does anything else; the connection is closed and there is no other. (Bug: a request without an answer, or with a late one, left a
 * session on which the next bind sent the password in clear text.) ---- */
static DWORD WINAPI tls_starter(void *rc)
{
    ULONG got = ldap_start_tls_sA(g_ld, NULL, NULL, NULL, NULL);
    if (rc) *(ULONG *)rc = got;
    return 0;
}
static void nothing_in_clear(const char *what, const char *log)
{
    ULONG b1 = bind_secret(), b2 = bind_secret(), c = compare(), t = ldap_start_tls_sA(g_ld, NULL, NULL, NULL, NULL), n = ldap_connect(g_ld, NULL);
    CHECK(!password_seen(), "%s: THE PASSWORD WENT OUT IN CLEAR TEXT", what);
    CHECK(b1 == LDAP_SERVER_DOWN && b2 == LDAP_SERVER_DOWN && c == LDAP_SERVER_DOWN && t == LDAP_SERVER_DOWN && n == LDAP_SERVER_DOWN,
          "%s: then bind %lu %lu, compare %lu, StartTLS %lu, connect %lu", what, b1, b2, c, t, n);
    CHECK(connections() == 1, "%s: %ld connections", what, g_conns);
    for (int i = 0; i < 100 && g_live; i++) Sleep(10);
    CHECK(!g_live, "%s: the connection is still open", what);
    check_log(what, log);
    end_session();
}
/* RECORDED: q1440.ldap.StartTLS_then_bind.* and .bind_from_another_thread_while_StartTLS_waits.* (sweep177_oracle.c): Windows gives the
 * same codes, sends nothing in clear text either and asks for StartTLS once more on a new connection when the first was closed. */
static void open_starttls_rows(void)
{
    static const struct { const char *name; int bound, mode; const char *log; } row[] = {
        { "server_closes_without_an_answer", 0, CLOSED_INSTEAD, " c1:extended" },
        { "bound_before.server_closes_without_an_answer", 1, CLOSED_INSTEAD, " c1:bind c1:extended" },
        { "bind_from_another_thread_while_StartTLS_waits", 0, NOTHING, " c1:extended" },
        { "the_thread_is_ended_while_StartTLS_waits", 0, NOTHING, " c1:extended" },
        { "the_thread_is_ended_inside_half_an_answer", 1, HALF, " c1:bind c1:extended" },
        { "the_thread_is_ended_in_the_handshake", 0, YES_ONLY, " c1:extended c1:hello" } };
    for (int i = 0; i < 6; i++) {
        ULONG rc = 0xDEAD, want = i ? LDAP_OTHER : LDAP_UNAVAILABLE;
        if (row[i].bound) bound_session(row[i].name); else new_session(0);
        g_mode = row[i].mode;
        HANDLE t = CreateThread(NULL, 0, tls_starter, &rc, 0, NULL);
        check_log(row[i].name, row[i].log);
        if (i < 2) CHECK(WaitForSingleObject(t, 2000) == WAIT_OBJECT_0 && rc == want, "%s: ldap_start_tls_s %lu", row[i].name, rc);
        else {
            if (i == 2) {
                ULONG b = bind_secret(), c = compare();   /* (at once: nothing here waits for StartTLS, which has no end of its own) */
                CHECK(b == LDAP_NO_MEMORY && c == LDAP_NO_MEMORY, "%s: bind %lu, compare %lu", row[i].name, b, c);
                CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "%s: ldap_start_tls_s is over, %lu", row[i].name, rc);
            }
            Sleep(20);
            TerminateThread(t, 1);
            WaitForSingleObject(t, 1000);
        }
        CloseHandle(t);
        g_mode = NORMAL;
        nothing_in_clear(row[i].name, row[i].log);
    }
}
/* the same after the time limit that ldap_start_tls_s has here (Windows waits on: recorded for 20 s) */
static void limit_rows(void)
{
    static const struct { const char *name; int bound, mode, yes; const char *log; } row[] = {
        { "no_answer", 0, NOTHING, 0, " c1:extended" }, { "bound_before.no_answer", 1, NOTHING, 0, " c1:bind c1:extended" },
        { "half_an_answer", 0, HALF, 0, " c1:extended" }, { "a_yes_after_the_limit", 0, NOTHING, 1, " c1:extended" },
        { "a_notice_of_disconnection", 0, NOTICE, 0, " c1:extended" } };
    for (int i = 0; i < 5; i++) {
        if (row[i].bound) bound_session(row[i].name); else new_session(0);
        g_mode = row[i].mode;
        ULONG rc = ldap_start_tls_sA(g_ld, NULL, NULL, NULL, NULL);
        CHECK(rc == LDAP_TIMEOUT, "%s: ldap_start_tls_s %lu", row[i].name, rc);
        g_mode = NORMAL;
        if (row[i].yes) {
            EnterCriticalSection(&g_lk);
            unsigned char id[3] = { 2, 1, (unsigned char)g_raw[4] };
            LeaveCriticalSection(&g_lk);
            answer(g_last, id, 0x78, 0, 0);
            Sleep(20);
        }
        nothing_in_clear(row[i].name, row[i].log);
    }
}

/* ---- ldap_unbind and ldap_abandon come back at once, whatever another thread's call waits for ---- */
enum { BIG = 14 << 20 };
static char g_big[BIG];
static struct { int how; HANDLE in; volatile ULONG rc; } g_wait;
static DWORD WINAPI waiter(void *p)
{
    LDAPMessage *res = NULL;
    (void)p;
    SetEvent(g_wait.in);
    if (g_wait.how == 0) g_wait.rc = ldap_search_sA(g_ld, "o=q", LDAP_SCOPE_BASE, "(objectClass=*)", NULL, 0, &res);
    if (g_wait.how == 1) {
        ULONG rc = ldap_result(g_ld, start_search(), LDAP_MSG_ALL, NULL, &res);
        g_wait.rc = rc == ~0u ? 1000 + LdapGetLastError() : rc;
    }
    if (g_wait.how == 2) g_wait.rc = compare();
    if (g_wait.how == 3) { struct berval v = { BIG, g_big }; g_wait.rc = ldap_compare_ext_sA(g_ld, "cn=x", "cn", NULL, &v, NULL, NULL); }
    return 0;
}
static DWORD WINAPI unbinder(void *abandon) { return abandon ? ldap_abandon(g_ld, g_old) : ldap_unbind(g_ld); }
static void unbind_rows(void)
{
    static const struct { const char *name; int how, abandon, mode; ULONG rc; } row[] = {   /* rc 0: still waiting */
        { "ldap_unbind.while_ldap_search_s_waits", 0, 0, NOTHING, LDAP_USER_CANCELLED },
        { "ldap_unbind.while_ldap_result_waits", 1, 0, NOTHING, 1000 + LDAP_USER_CANCELLED },
        { "ldap_unbind.server_does_not_read.small_request", 2, 0, NOREAD, LDAP_USER_CANCELLED },
        { "ldap_unbind.server_does_not_read.20_MB_being_sent", 3, 0, NOREAD, LDAP_USER_CANCELLED },
        { "ldap_abandon.server_does_not_read.20_MB_being_sent", 3, 1, NOREAD, 0 },
        { "ldap_abandon.while_ldap_search_s_waits", 0, 1, NOTHING, 0 } };
    for (int i = 0; i < 6; i++) {
        DWORD rc = 0xDEAD;
        g_wait.in = CreateEventW(NULL, FALSE, FALSE, NULL);
        bound_session(row[i].name);
        g_mode = NOTHING;
        g_old = start_search();
        check_log(row[i].name, " c1:bind c1:search");
        g_mode = row[i].mode;
        g_wait.how = row[i].how;
        g_wait.rc = 0;
        HANDLE t = CreateThread(NULL, 0, waiter, NULL, 0, NULL);
        WaitForSingleObject(g_wait.in, 2000);
        Sleep(150);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "%s: the call does not wait: %lu", row[i].name, g_wait.rc);
        HANDLE u = CreateThread(NULL, 0, unbinder, (void *)(ULONG_PTR)row[i].abandon, 0, NULL);
        CHECK(WaitForSingleObject(u, 500) == WAIT_OBJECT_0 && GetExitCodeThread(u, &rc) && rc == LDAP_SUCCESS, "%s: not back at once, %lu", row[i].name, rc);
        DWORD over = WaitForSingleObject(t, row[i].rc ? 1000 : 100);
        CHECK(over == (row[i].rc ? WAIT_OBJECT_0 : WAIT_TIMEOUT) && g_wait.rc == row[i].rc, "%s: the waiting call: %s, %lu", row[i].name, over ? "still waiting" : "over", g_wait.rc);
        if (g_fail) return;
        CHECK(connections() == 1, "%s: %ld connections", row[i].name, g_conns);
        if (row[i].abandon) { end_session(); WaitForSingleObject(t, 1000); }
        g_mode = NORMAL;   /* (NOREAD: the old connection's thread goes on) */
        for (int k = 0; k < 300 && g_live; k++) Sleep(10);
    }
}

static DWORD WINAPI comparer(void *p) { *(ULONG *)p = compare(); return 0; }
static DWORD WINAPI tls_starter(void *rc);
/* the same for calls that wait for StartTLS (300 s) or for the bind of a new connection (not recorded: no other row waits there) */
static void unbind_during_setup_rows(void)
{
    static const char *const name[] = { "ldap_start_tls_s", "a compare whose bind is repeated" };
    for (int i = 0; i < 2; i++) {
        ULONG rc[2] = { 0xDEAD, 0xDEAD };
        bound_session(name[i]);
        if (i) lose();
        g_mode = i ? BIND_LATER : NOTHING;
        HANDLE t[2] = { CreateThread(NULL, 0, i ? comparer : tls_starter, &rc[0], 0, NULL), NULL };
        check_log(name[i], i ? " c1:bind c2:bind" : " c1:bind c1:extended");
        if (i) t[1] = CreateThread(NULL, 0, comparer, &rc[1], 0, NULL);   /* (waits for the first one's turn to end) */
        CHECK(WaitForSingleObject(t[i], 50) == WAIT_TIMEOUT && WaitForSingleObject(t[0], 0) == WAIT_TIMEOUT, "%s does not wait: %lu %lu", name[i], rc[0], rc[1]);
        ULONGLONG t0 = GetTickCount64();
        ULONG u = ldap_unbind(g_ld);
        CHECK(u == LDAP_SUCCESS && GetTickCount64() - t0 < 500, "ldap_unbind during %s: %lu after %llu ms", name[i], u, GetTickCount64() - t0);
        CHECK(WaitForMultipleObjects(1 + i, t, TRUE, 1000) == WAIT_OBJECT_0 && rc[0] == LDAP_USER_CANCELLED && (!i || rc[1] == LDAP_USER_CANCELLED), "%s during ldap_unbind: %lu %lu", name[i], rc[0], rc[1]);
        g_mode = NORMAL;
        CHECK(connections() == 1 + i, "%s: %ld connections", name[i], g_conns);
        for (int k = 0; k < 300 && g_live; k++) Sleep(10);
        CHECK(!g_live, "%s: the connection is still open", name[i]);
    }
}

/* ---- CLDAP: the time limit is for each of five sendings; an empty datagram is the end, other bytes are ignored ---- */
static SOCKET g_udp;
static volatile LONG g_udp_seen, g_udp_mode;
static DWORD WINAPI udp_server(void *p)
{
    unsigned char b[2000];
    struct sockaddr_in a;
    (void)p;
    for (;;) {
        int al = sizeof a, r = recvfrom(g_udp, (char *)b, sizeof b, 0, (void *)&a, &al);
        if (r <= 0) continue;
        InterlockedIncrement(&g_udp_seen);
        if (g_udp_mode == 0 || g_udp_mode == 2) sendto(g_udp, "", 0, 0, (void *)&a, al);
        if (g_udp_mode == 3) sendto(g_udp, "xyz", 3, 0, (void *)&a, al);
        if (g_udp_mode == 1 || g_udp_mode == 2) {
            unsigned char m[] = { 0x30, 12, 2, 1, b[1] & 0x80 ? b[4 + (b[1] & 0x7F)] : b[4], 0x65, 7, 10, 1, 0, 4, 0, 4, 0 };
            Sleep(50);
            sendto(g_udp, (char *)m, sizeof m, 0, (void *)&a, al);
        }
    }
}
static USHORT start_udp_server(void)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    g_udp = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(!bind(g_udp, (void *)&a, sizeof a) && !getsockname(g_udp, (void *)&a, &al), "bind");
    CloseHandle(CreateThread(NULL, 0, udp_server, NULL, 0, NULL));
    return ntohs(a.sin_port);
}
static void udp_rows(void)
{
    static const struct { const char *name; ULONG rc; LONG sent, from, to; } row[] = {
        { "empty_datagram", LDAP_SERVER_DOWN, 1, 0, 500 }, { "right_answer", LDAP_SUCCESS, 1, 40, 500 },
        { "empty_datagram_then_right_answer", LDAP_SERVER_DOWN, 1, 0, 500 }, { "three_wrong_bytes", LDAP_TIMEOUT, 5, 990, 2000 } };
    const USHORT port = start_udp_server();
    for (int i = 0; i < 4; i++) {
        struct l_timeval t = { row[i].sent == 1 ? 3 : 0, 200000 };
        g_udp_seen = 0;
        g_udp_mode = i;
        g_ld = cldap_openA("127.0.0.1", port);
        CHECK(g_ld != NULL, "cldap_open");
        ULONGLONG t0 = GetTickCount64();
        ULONG rc = search(&t);
        LONG ms = (LONG)(GetTickCount64() - t0);
        CHECK(rc == row[i].rc && ms >= row[i].from && ms < row[i].to, "cldap.search.%s: %lu after %ld ms", row[i].name, rc, ms);
        CHECK(g_udp_seen == row[i].sent, "cldap.search.%s: sent %ld times", row[i].name, g_udp_seen);
        ldap_unbind(g_ld);
        Sleep(60);
    }
}

/* not recorded: a search whose connection is over is not sent again on the next one, which may be to another server */
static void udp_gone_row(void)
{
    struct l_timeval t = { 3, 0 };
    g_udp_mode = 4;   /* (no answer) */
    g_ld = cldap_openA("127.0.0.1", start_udp_server());
    g_ld->ld_cldaptimeout = 1;
    ULONG id = start_search(), rc;
    for (int i = 0; i < 200 && !g_udp_seen; i++) Sleep(10);
    g_udp_mode = 0;
    CHECK(id != ~0u && (rc = search(&t)) == LDAP_SERVER_DOWN && g_udp_seen == 2, "cldap: an empty datagram: %lu, %ld datagrams", rc, g_udp_seen);
    Sleep(1050);   /* (now the first search would be sent again) */
    g_udp_mode = 1;
    rc = search(&t);
    Sleep(100);
    CHECK(rc == LDAP_SUCCESS && g_udp_seen == 3, "cldap: a search on the next connection: %lu, %ld datagrams", rc, g_udp_seen);
    ldap_unbind(g_ld);
}

/* ---- a bound connection that the server closes: the next request gets a new one, and the bind goes out there first. Without
 * LDAP_OPT_AUTO_RECONNECT every call fails. RECORDED: q1440.ldap.lost.bound.compare.AUTO_RECONNECT_* (sweep177_oracle.c) ---- */
static void reconnect_rows(void)
{
    ULONG off = 0;
    for (int reconnects = 1; reconnects >= 0; reconnects--) {
        new_session(0);
        if (!reconnects) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        ULONG want = reconnects ? LDAP_COMPARE_TRUE : LDAP_SERVER_DOWN, b1 = bind_secret();
        lose();
        ULONG c1 = compare(), c2 = compare(), b2 = bind_secret(), c3 = compare();
        CHECK(b1 == LDAP_SUCCESS && c1 == want && c2 == want && b2 == (reconnects ? LDAP_SUCCESS : LDAP_SERVER_DOWN) && c3 == want,
              "lost with a bind (auto reconnect %d): bind %lu, compare %lu %lu, bind %lu, compare %lu", reconnects, b1, c1, c2, b2, c3);
        check_log("lost with a bind", reconnects ? " c1:bind c2:bind c2:compare c2:compare c2:bind c2:compare" : " c1:bind");
        CHECK(connections() == 1 + reconnects, "lost with a bind (auto reconnect %d): %ld connections", reconnects, g_conns);
        end_session();
    }
    /* RECORDED: q1440.ldap.lost.bound.bind.AUTO_RECONNECT_*: a bind as the first call behind the loss fails, then there is no bind */
    for (int reconnects = 1; reconnects >= 0; reconnects--) {
        new_session(0);
        if (!reconnects) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        ULONG b1 = bind_secret();
        lose();
        ULONG b2 = bind_secret(), c1 = compare();
        CHECK(b1 == LDAP_SUCCESS && b2 == (reconnects ? LDAP_UNAVAILABLE : LDAP_SERVER_DOWN) && c1 == (reconnects ? LDAP_COMPARE_TRUE : LDAP_SERVER_DOWN),
              "a bind behind the loss (auto reconnect %d): bind %lu, then %lu, compare %lu", reconnects, b1, b2, c1);
        check_log("a bind behind the loss", reconnects ? " c1:bind c2:compare" : " c1:bind");
        CHECK(!reconnects || (bind_secret() == LDAP_SUCCESS && compare() == LDAP_COMPARE_TRUE), "the bind after that one");
        end_session();
    }
    /* RECORDED: q1440.ldap_b.lost_then.*.bind.AUTO_RECONNECT_*: the same without a bind before the loss, or behind an anonymous one */
    for (int i = 0; i < 4; i++) {
        const int reconnects = i % 2, anonymous = i / 2;
        new_session(0);
        if (!reconnects) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        ULONG b1 = anonymous ? ldap_simple_bind_sA(g_ld, NULL, NULL) : ldap_connect(g_ld, NULL);
        CHECK(connections() == 1, "lost_then: %ld connections", g_conns);
        lose();
        ULONG b2 = bind_secret(), b3 = bind_secret(), c1 = compare();
        CHECK(b1 == LDAP_SUCCESS && b2 == (reconnects ? LDAP_UNAVAILABLE : LDAP_SERVER_DOWN) && b3 == (reconnects ? LDAP_SUCCESS : LDAP_SERVER_DOWN) && c1 == (reconnects ? LDAP_COMPARE_TRUE : LDAP_SERVER_DOWN),
              "a bind behind the loss (anonymous before %d, auto reconnect %d): %lu, then bind %lu %lu, compare %lu", anonymous, reconnects, b1, b2, b3, c1);
        const char *const log[] = { "", " c2:bind c2:compare", " c1:bind", " c1:bind c2:bind c2:compare" };
        check_log("a bind behind the loss", log[i]);
        end_session();
    }
    /* RECORDED: q1440.ldap_a.lost.bound.the_repeated_bind_is_refused.compare: it is asked once. Not recorded: the new bind behind it */
    new_session(0);
    CHECK(bind_secret() == LDAP_SUCCESS, "bind");
    lose();
    g_mode = BAD_BIND;
    ULONG r1 = compare();
    g_mode = NORMAL;
    ULONG r2 = compare();
    CHECK(r1 == LDAP_SERVER_DOWN && r2 == LDAP_SERVER_DOWN, "the bind is refused: compare %lu %lu", r1, r2);
    check_log("a bind that is not repeated", " c1:bind c2:bind");
    CHECK(bind_secret() == LDAP_SUCCESS && compare() == LDAP_COMPARE_TRUE, "a new bind");
    end_session();
    /* not recorded: the same when the server leaves it without an answer, or answers with something else. (Bug: every further call sent the
     * password again) */
    for (int silent = 0; silent < 2; silent++) {
        struct l_timeval t = { 0, 150000 };
        new_session(0);
        CHECK(bind_secret() == LDAP_SUCCESS, "bind");
        lose();
        g_mode = silent ? SILENT_BIND : UNREADABLE_BIND;
        ULONG rc[4];
        for (int i = 0; i < 4; i++) rc[i] = search(&t);
        g_mode = NORMAL;
        CHECK(rc[0] == (silent ? LDAP_TIMEOUT : LDAP_DECODING_ERROR) && rc[1] == LDAP_SERVER_DOWN && rc[2] == LDAP_SERVER_DOWN && rc[3] == LDAP_SERVER_DOWN,
              "no good answer to the repeated bind (silent %d): search %lu %lu %lu %lu", silent, rc[0], rc[1], rc[2], rc[3]);
        CHECK(connections() == 2 && times_seen(PASSWORD) == 2, "no good answer to the repeated bind (silent %d): %ld connections, the password %d times", silent, g_conns, times_seen(PASSWORD));
        check_log("no good answer to the repeated bind", " c1:bind c2:bind");
        CHECK(bind_secret() == LDAP_SUCCESS && compare() == LDAP_COMPARE_TRUE, "a new bind behind it (silent %d)", silent);
        end_session();
    }
    /* RECORDED: q1440.ldap.ldap_stop_tls_s.on_a_plain_connection */
    bound_session("ldap_stop_tls_s without TLS");
    BOOLEAN stopped = ldap_stop_tls_s(g_ld);
    ULONG c = compare();
    CHECK(!stopped && c == LDAP_COMPARE_TRUE, "ldap_stop_tls_s without TLS: %d, then %lu", stopped, c);
    end_session();
}

/* ---- a password goes to the host it was given for and to no other: a session that is connected keeps its name (RECORDED:
 * q1440.ldap_b.name.*, sweep226_oracle.c: 53 and the old name; bind_secret() before it, compare() or a search behind it). The new name
 * is the same server here. (Bug: a bind that was answered after LDAP_OPT_HOST_NAME was set was repeated at the new host.) ---- */
static void rename_host(LDAP *ld, ULONG want)
{
    char other[40], *host = other, *now = NULL;
    sprintf(other, "127.0.0.1:%d", g_port);
    ULONG rc = ldap_set_option(ld, LDAP_OPT_HOST_NAME, &host), got = ldap_get_option(ld, LDAP_OPT_HOST_NAME, &now);
    CHECK(rc == want && !got && now && !strcmp(now, want ? "127.0.0.1" : other), "LDAP_OPT_HOST_NAME: %lu, not %lu, and the name is %s", rc, want, now ? now : "gone");
}
static void name_rows(void)
{
    static const char *const name[] = { "another_address.lost", "another_address.not_lost", "another_address.ldap_connect" };
    ULONG off = 0, b1, b2, c1, c2;
    for (int i = 0; i < 3; i++) {
        new_session(0);
        b1 = bind_secret();
        rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
        if (i == 0) lose();
        if (i == 2) CHECK((c1 = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "%s: ldap_connect %lu", name[i], c1);
        c1 = compare(); c2 = compare(); b2 = bind_secret();
        CHECK(b1 == LDAP_SUCCESS && c1 == LDAP_COMPARE_TRUE && c2 == LDAP_COMPARE_TRUE && b2 == LDAP_SUCCESS, "%s: bind %lu, compare %lu %lu, bind %lu", name[i], b1, c1, c2, b2);
        check_log(name[i], i ? " c1:bind c1:compare c1:compare c1:bind" : " c1:bind c2:bind c2:compare c2:compare c2:bind");
        end_session();
    }
    for (int reconnects = 1; reconnects >= 0; reconnects--) {   /* another_address.bind_then_search and .AUTO_RECONNECT_off */
        new_session(0);
        if (!reconnects) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        b1 = ldap_simple_bind_sA(g_ld, "cn=q", "first");
        rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
        b2 = bind_secret(); c1 = search(NULL); c2 = search(NULL);
        CHECK(b1 == LDAP_SUCCESS && b2 == LDAP_SUCCESS && c1 == LDAP_SUCCESS && c2 == LDAP_SUCCESS, "bind_then_search: bind %lu %lu, search %lu %lu", b1, b2, c1, c2);
        check_log("bind_then_search", " c1:bind c1:bind c1:search c1:search");
        end_session();
    }
}

static ULONG fetch_bind(ULONG id)
{
    LDAPMessage *res = NULL;
    struct l_timeval t = { 2, 0 };
    ULONG rc = ldap_result(g_ld, id, LDAP_MSG_ALL, &t, &res);
    return rc == LDAP_RES_BIND ? ldap_result2error(g_ld, res, TRUE) : 1000 + rc;
}

/* another server, where nobody listens yet */
static SOCKET late_server(const char *ip, char *port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = inet_addr(ip) };
    int al = sizeof a;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (void *)&a, sizeof a) && !getsockname(l, (void *)&a, &al), "bind");
    sprintf(port, "%s:%d", ip, ntohs(a.sin_port));
    return l;
}
static BOOL nobody_came(SOCKET l)
{
    fd_set f;
    struct timeval none = { 0, 0 };
    FD_ZERO(&f);
    FD_SET(l, &f);
    return select(0, &f, NULL, NULL, &none) == 0;
}
static char g_got[100];
static void step(ULONG rc) { sprintf(g_got + strlen(g_got), " %lu", rc); }

/* ---- RECORDED: q1440.ldap_d.set_name.* (sweep253_oracle.c, x64 = x86; the row behind StartTLS is in tls_rows): a session that ever had
 * a connection keeps its name and the last error; a bind as the first call behind a loss gives 52 and does not go out; the loss
 * of a connection that has replaced another one ends the session: 52 once, then 81 ---- */
enum { NEVER_CONNECTED, CONNECTED_LOST, BOUND_LOST, LOST_AND_BIND_FAILS, LOST_COMPARED_LOST };
static void set_name_rows(void)
{
    static const struct { int before; BOOL binds, off; const char *got; int first, passwords; const char *log; } row[] = {   /* got: before, set, last error, then */
        { NEVER_CONNECTED, TRUE, FALSE, " 0 82 0 6", 0, 1, " c1:bind c1:compare" },
        { NEVER_CONNECTED, FALSE, FALSE, " 0 82 6 6", 0, 0, " c1:compare c1:compare" },
        { NEVER_CONNECTED, TRUE, TRUE, " 0 82 0 6", 0, 1, " c1:bind c1:compare" },
        { CONNECTED_LOST, TRUE, FALSE, " 0 53 0 52 6", 0, 0, " c2:compare" },
        { CONNECTED_LOST, FALSE, FALSE, " 0 53 0 6 6", 0, 0, " c2:compare c2:compare" },
        { CONNECTED_LOST, TRUE, TRUE, " 0 53 0 81 81", 0, 0, "" },
        { BOUND_LOST, TRUE, FALSE, " 0 53 0 52 6", 1, 0, " c1:bind c2:compare" },
        { BOUND_LOST, FALSE, FALSE, " 0 53 0 6 6", 2, 0, " c1:bind c2:bind c2:compare c2:compare" },
        { BOUND_LOST, TRUE, TRUE, " 0 53 0 81 81", 1, 0, " c1:bind" },
        { LOST_AND_BIND_FAILS, TRUE, FALSE, " 0 52 53 52 0 6", 1, 1, " c1:bind c2:bind c2:compare" },
        { LOST_AND_BIND_FAILS, FALSE, FALSE, " 0 52 53 52 6 6", 1, 0, " c1:bind c2:compare c2:compare" },
        { LOST_AND_BIND_FAILS, TRUE, TRUE, " 0 81 53 81 81 81", 1, 0, " c1:bind" },
        { LOST_COMPARED_LOST, TRUE, FALSE, " 0 6 53 6 52 81", 2, 0, " c1:bind c2:bind c2:compare" },
        { LOST_COMPARED_LOST, FALSE, FALSE, " 0 6 53 6 52 81", 2, 0, " c1:bind c2:bind c2:compare" },
        { LOST_COMPARED_LOST, TRUE, TRUE, " 0 81 53 81 81 81", 1, 0, " c1:bind" } };
    ULONG off = 0;
    for (int i = 0; i < (int)(sizeof row / sizeof *row); i++) {
        const int before = row[i].before;
        char name[60], where[60], *to = where, *now = NULL;
        sprintf(name, "set_name, row %d", i);
        SOCKET l = late_server("127.0.0.2", where);
        CHECK(!listen(l, 5), "listen");
        new_session(0);
        if (row[i].off) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        g_got[0] = 0;
        if (before == CONNECTED_LOST) { step(ldap_connect(g_ld, NULL)); connections(); }
        if (before >= BOUND_LOST) step(ldap_simple_bind_sA(g_ld, "cn=q", "first"));
        if (before) lose();
        if (before == LOST_AND_BIND_FAILS) step(bind_secret());
        if (before == LOST_COMPARED_LOST) { step(compare()); if (!row[i].off) lose(); }
        step(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &to));
        step(LdapGetLastError());
        ULONG rc = ldap_get_option(g_ld, LDAP_OPT_HOST_NAME, &now);
        CHECK(!rc && now && !strcmp(now, before ? "127.0.0.1" : where), "%s: the name is %s", name, now ? now : "gone");
        if (!before) CloseHandle(CreateThread(NULL, 0, acceptor, (void *)l, 0, NULL));
        step(row[i].binds ? bind_secret() : compare());
        step(compare());
        CHECK(!strcmp(g_got, row[i].got), "%s:%s, not%s", name, g_got, row[i].got);
        check_log(name, row[i].log);
        CHECK(times_seen("first") == row[i].first && times_seen(PASSWORD) == row[i].passwords, "%s: the server got the passwords %d and %d times", name, times_seen("first"), times_seen(PASSWORD));
        CHECK(!before || nobody_came(l), "%s: a connection to the new name", name);
        end_session();
        if (before) closesocket(l);
    }
}
/* RECORDED: q1440.ldap_d.list.*.bind (the rows with StartTLS are in nobody_rows): of a list of servers the one that listens gets the bind
 * again behind the first loss; behind the second one nobody gets anything, not the other one either, which listens by then. */
static void list_rows(void)
{
    for (int i = 0; i < 4; i++) {
        char list[120], other[60], *q = list;
        SOCKET l = late_server(i & 1 ? "127.0.0.1" : "127.0.0.2", other);
        if (i & 2) sprintf(list, "127.0.0.1:%d %s", g_port, other); else sprintf(list, "%s 127.0.0.1:%d", other, g_port);
        new_session(0);
        CHECK(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &q) == LDAP_SUCCESS, "LDAP_OPT_HOST_NAME");
        g_got[0] = 0;
        step(bind_secret()); step(compare());
        lose();
        step(compare());
        CHECK(!listen(l, 5), "listen");
        CloseHandle(CreateThread(NULL, 0, acceptor, (void *)l, 0, NULL));   /* (what it gets is in the same log) */
        lose();
        step(compare()); step(compare()); step(bind_secret()); step(compare());
        CHECK(!strcmp(g_got, " 0 6 6 52 81 81 81"), "%s:%s", list, g_got);
        check_log(list, " c1:bind c1:compare c2:bind c2:compare");
        CHECK(times_seen(PASSWORD) == 2 && connections() == 2, "%s: the password came %d times, on %ld connections", list, times_seen(PASSWORD), g_conns);
        end_session();
    }
}

/* ---- a password does not stay in our memory (TL-12): as long as the session may have to repeat the bind there is one copy, and
 * behind that none. The test's own copies are wiped before it counts (serve(), forget_raw()). ---- */
#define SECRET(t) t##"a password of more than some bytes, 1440"
static void forget_raw(void)
{
    EnterCriticalSection(&g_lk);
    SecureZeroMemory(g_raw, sizeof g_raw);
    g_raw_n = 0;
    LeaveCriticalSection(&g_lk);
}
static BOOL read_at(HANDLE f, ULONGLONG at, void *to, DWORD n, DWORD *got)
{
    LARGE_INTEGER to_at = { .QuadPart = (LONGLONG)at };
    return SetFilePointerEx(f, to_at, NULL, FILE_BEGIN) && ReadFile(f, to, n, got, NULL);
}
/* how many are in what this process can write, in one byte or two for each character */
static int copies(void)
{
    static char maps[1 << 20], mem[1 << 20];
    static const char a[] = SECRET();
    static const WCHAR w[] = SECRET(L);
    const ULONGLONG own = (ULONG_PTR)mem;
    int found = 0, size = 0, looked = 0;
    DWORD n;
    HANDLE f = CreateFileW(L"Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    forget_raw();
    while (size < (int)sizeof maps - 1 && ReadFile(f, maps + size, sizeof maps - 1 - size, &n, NULL) && n) size += n;
    maps[size] = 0;
    CloseHandle(f);
    f = CreateFileW(L"Z:\\proc\\self\\mem", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    for (char *line = maps, *end; (end = strchr(line, '\n')); line = end + 1) {
        char *p;
        ULONGLONG from = _strtoui64(line, &p, 16), to = _strtoui64(p + 1, &p, 16);
        if (p[1] != 'r' || p[2] != 'w') continue;
        looked++;
        for (; from < to; from += sizeof mem - sizeof w) {   /* (a piece begins with the end of the one before) */
            if (!read_at(f, from, mem, (DWORD)min(to - from, sizeof mem), &n)) break;
            for (char *q = mem; n >= sizeof a - 1 && (q = memchr(q, 'a', mem + n - (sizeof a - 1) + 1 - q)); q++) {
                const DWORD left = (DWORD)(mem + n - q), at = (DWORD)(q - mem);
                const ULONGLONG where = from + at;
                if (where >= own && where < own + sizeof mem) continue;
                if (!memcmp(q, a, sizeof a - 1)) found += at < sizeof mem - sizeof w;
                else if (left >= sizeof w - 2 && !memcmp(q, w, sizeof w - 2)) found += at < sizeof mem - sizeof w;
            }
        }
    }
    CloseHandle(f);
    SecureZeroMemory(mem, sizeof mem);
    CHECK(looked > 5, "%d pieces of memory", looked);
    return found;
}
static void memory_rows(void)
{
    static WCHAR dnw[] = L"cn=q";
    for (int wide = 0; wide < 2; wide++) {
        /* its answer is here, ldap_result has not fetched it yet */
        new_session(0);
        ULONG id = wide ? ldap_simple_bindW(g_ld, dnw, (WCHAR *)SECRET(L)) : ldap_simple_bindA(g_ld, "cn=q", SECRET()), rc = compare();
        int before = copies();
        ULONG b = fetch_bind(id);
        int after = copies();
        CHECK(b == LDAP_SUCCESS && rc == LDAP_COMPARE_TRUE && before == 1 && after == 1, "wide %d: bind %lu, compare %lu, the password %d times in memory before ldap_result, %d behind it", wide, b, rc, before, after);
        end_session();
        CHECK((after = copies()) == 0, "wide %d: the password %d times in memory behind ldap_unbind", wide, after);

        /* it was repeated: the session ends with that connection, and nobody sends it once more */
        new_session(0);
        b = fetch_bind(wide ? ldap_simple_bindW(g_ld, dnw, (WCHAR *)SECRET(L)) : ldap_simple_bindA(g_ld, "cn=q", SECRET()));
        lose();
        rc = compare();
        after = copies();
        CHECK(b == LDAP_SUCCESS && rc == LDAP_COMPARE_TRUE && after == 0, "wide %d: bind %lu, compare %lu, the password %d times in memory behind the repeated bind", wide, b, rc, after);
        end_session();

        /* the server refuses it, or closes without an answer: nobody will send it again */
        for (int lost = 0; lost < 2; lost++) {
            new_session(0);
            CHECK((rc = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "ldap_connect: %lu", rc);
            g_mode = lost ? HANG_UP : BAD_BIND;
            id = wide ? ldap_simple_bindW(g_ld, dnw, (WCHAR *)SECRET(L)) : ldap_simple_bindA(g_ld, "cn=q", SECRET());
            check_log("the password in memory", " c1:bind");
            for (int i = 0; i < 300 && lost && g_live; i++) Sleep(10);
            g_mode = NORMAL;
            rc = compare();
            before = copies();
            CHECK(rc == LDAP_COMPARE_TRUE && before == 0, "wide %d, lost %d: compare %lu, the password %d times in memory", wide, lost, rc, before);
            b = fetch_bind(id);
            CHECK(b == (lost ? 999 : LDAP_INVALID_CREDENTIALS), "wide %d, lost %d: the bind %lu", wide, lost, b);
            end_session();
        }
    }
}
static DWORD WINAPI binder(void *rc)
{
    SetEvent(g_wait.in);
    *(ULONG *)rc = bind_secret();
    return 0;
}
static void password_rows(void)
{
    static const char *const name[] = { "renamed during a bind", "renamed before a bind on the old connection" };
    ULONG b, c;
    for (int i = 0; i < 2; i++) {
        new_session(0);
        CHECK((b = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "ldap_connect: %lu", b);
        if (i == 0) {
            g_mode = BIND_LATER;
            ULONG id = ldap_simple_bindA(g_ld, "cn=q", PASSWORD);
            check_log(name[i], " c1:bind");
            rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
            g_mode = NORMAL;
            b = fetch_bind(id);
        } else {
            rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
            b = bind_secret();
        }
        lose();
        c = compare();
        CHECK(b == LDAP_SUCCESS && c == LDAP_COMPARE_TRUE, "%s: bind %lu, compare %lu", name[i], b, c);
        check_log(name[i], " c1:bind c2:bind c2:compare");
        b = bind_secret(); c = compare();
        CHECK(b == LDAP_SUCCESS && c == LDAP_COMPARE_TRUE, "%s, a new bind: %lu, compare %lu", name[i], b, c);
        check_log(name[i], " c1:bind c2:bind c2:compare c2:bind c2:compare");
        end_session();
    }

    /* a bind that waits behind a large request while the host is renamed and the connection is lost */
    HANDLE t[2];
    g_wait.in = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_wait.how = 3;
    g_wait.rc = 0;
    new_session(0);
    CHECK((c = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "ldap_connect: %lu", c);
    g_mode = NOREAD;
    t[0] = CreateThread(NULL, 0, waiter, NULL, 0, NULL);
    WaitForSingleObject(g_wait.in, 2000);
    Sleep(100);
    b = 0xDEAD;
    t[1] = CreateThread(NULL, 0, binder, &b, 0, NULL);
    WaitForSingleObject(g_wait.in, 2000);
    CHECK(WaitForSingleObject(t[1], 150) == WAIT_TIMEOUT, "the bind does not wait: %lu", b);
    rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
    struct linger now = { 1, 0 };
    setsockopt(g_last, SOL_SOCKET, SO_LINGER, (char *)&now, sizeof now);
    closesocket(g_lost = g_last);
    g_mode = NORMAL;
    CHECK(WaitForMultipleObjects(2, t, TRUE, 3000) == WAIT_OBJECT_0 && b == LDAP_SUCCESS && g_wait.rc == LDAP_SERVER_DOWN, "renamed while a bind waits: bind %lu, the large request %lu", b, g_wait.rc);
    check_log("renamed while a bind waits", " c2:bind");
    end_session();
    g_lost = 0;

    /* the server closes without an answer to the bind, and sends the answer on the next connection. (Bug: it counted, and the password
     * went out there) */
    new_session(0);
    CHECK((c = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "ldap_connect: %lu", c);
    g_mode = HANG_UP;
    g_old = ldap_simple_bindA(g_ld, "cn=q", PASSWORD);
    check_log("a yes on the next connection", " c1:bind");
    for (int i = 0; i < 300 && g_live; i++) Sleep(10);
    rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
    g_raw_n = 0;
    g_mode = OLD_ANSWER;
    c = compare();
    ULONG then = compare();   /* (no bind was lost: not recorded, question 327) */
    b = fetch_bind(g_old);
    CHECK(c == LDAP_SERVER_DOWN && then == LDAP_COMPARE_TRUE && b == 999, "a yes on the next connection: compare %lu %lu, the bind %lu", c, then, b);
    CHECK(!password_seen(), "a yes on the next connection: it got the password");
    check_log("a yes on the next connection", " c1:bind c2:compare c3:compare");
    end_session();

    /* the answer to the bind waits for ldap_result while the bind is repeated. (Bug: nothing was sent and every request failed) */
    new_session(0);
    ULONG id = ldap_simple_bindA(g_ld, "cn=q", PASSWORD), c1 = compare();
    lose();
    ULONG c2 = compare(), c3 = compare();
    b = fetch_bind(id);
    CHECK(c1 == LDAP_COMPARE_TRUE && c2 == LDAP_COMPARE_TRUE && c3 == LDAP_COMPARE_TRUE && b == LDAP_SUCCESS, "a bind not fetched: compare %lu, then %lu %lu, the bind %lu", c1, c2, c3, b);
    check_log("a bind not fetched", " c1:bind c1:compare c2:bind c2:compare c2:compare");
    end_session();
}

/* ---- not recorded: the rule for new connections ---- */
static void lost_rows(void)
{
    ULONG off = 0, on = 1, rc, c1, c2;

    /* a connection with a bind that cannot be repeated is lost: nothing goes out without the bind; the next bind makes a new connection */
    struct berval cred = { 1, "x" }, *back = NULL;
    new_session(0);
    CHECK((rc = ldap_sasl_bind_sA(g_ld, "cn=q", "EXTERNAL", &cred, NULL, NULL, &back)) == LDAP_SUCCESS, "ldap_sasl_bind_s: %lu", rc);
    g_mode = HANG_UP;
    rc = search(NULL); c1 = compare(); c2 = compare();
    CHECK(rc == LDAP_SERVER_DOWN && c1 == LDAP_SERVER_DOWN && c2 == LDAP_SERVER_DOWN, "lost with a bind: %lu, then %lu %lu", rc, c1, c2);
    CHECK(connections() == 1, "lost with a bind: %ld connections", g_conns);
    check_log("lost with a bind", " c1:bind c1:search");
    rc = ldap_simple_bind_sA(g_ld, "cn=q", "p"); c1 = compare();
    CHECK(rc == LDAP_SUCCESS && c1 == LDAP_COMPARE_TRUE, "a new bind: %lu, then %lu", rc, c1);
    check_log("a new bind", " c1:bind c1:search c2:bind c2:compare");
    end_session();

    /* without a bind there is nothing to lose: the next request makes a new connection, unless the program forbids it */
    for (int reconnects = 1; reconnects >= 0; reconnects--) {
        new_session(0);
        if (!reconnects) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        g_mode = HANG_UP;
        rc = search(NULL); c1 = compare();
        CHECK(rc == LDAP_SERVER_DOWN && c1 == (reconnects ? LDAP_COMPARE_TRUE : LDAP_SERVER_DOWN), "lost without a bind (auto reconnect %d): %lu, then %lu", reconnects, rc, c1);
        CHECK(connections() == 1 + reconnects, "lost without a bind (auto reconnect %d): %ld connections", reconnects, g_conns);
        end_session();
    }

    /* RECORDED: q1440.ldap.LDAP_OPT_SSL.on.*: refused on an open connection in clear text, which stays as it is; set before the
     * connection it counts for that one (this server speaks no TLS: it sees the hello) */
    for (int connects = 0; connects < 2; connects++) {
        ULONG v = 0xDEAD;
        new_session(0);
        if (connects) CHECK((rc = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "ldap_connect: %lu", rc);
        CHECK((rc = ldap_simple_bind_sA(g_ld, "cn=q", "p")) == LDAP_SUCCESS, "bind: %lu", rc);
        CHECK((rc = ldap_set_optionW(g_ld, LDAP_OPT_SSL, &on)) == LDAP_UNWILLING_TO_PERFORM, "LDAP_OPT_SSL on an open connection: %lu", rc);
        CHECK((rc = ldap_get_optionW(g_ld, LDAP_OPT_SSL, &v)) == LDAP_SUCCESS && v == 0, "LDAP_OPT_SSL after that: %lu, %lu", rc, v);
        c1 = compare(); rc = ldap_simple_bind_sA(g_ld, "cn=q", "p");
        CHECK(c1 == LDAP_COMPARE_TRUE && rc == LDAP_SUCCESS, "LDAP_OPT_SSL refused: compare %lu, bind %lu", c1, rc);
        check_log("LDAP_OPT_SSL refused", " c1:bind c1:compare c1:bind");
        end_session();
    }
    new_session(0);
    CHECK(ldap_set_optionW(g_ld, LDAP_OPT_SSL, &on) == LDAP_SUCCESS, "LDAP_OPT_SSL before the connection");
    c1 = bind_secret(); c2 = compare();
    CHECK(c1 == LDAP_SERVER_DOWN && c2 == LDAP_SERVER_DOWN && !password_seen(), "LDAP_OPT_SSL before the connection: bind %lu, compare %lu", c1, c2);
    check_log("LDAP_OPT_SSL before the connection", " c1:not_ldap_16 c2:not_ldap_16");
    end_session();

    /* ldap_start_tls_s finds no server: 81, and when there is one the session goes on in clear text (RECORDED: q1440.ldap_b.
     * nobody_listens.*, all of them in tls_rows). Then it refuses a StartTLS: the connection goes on */
    char gone[40], here[40], *host = gone;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET unused = socket(AF_INET, SOCK_STREAM, 0);   /* (bound, but it does not listen) */
    CHECK(!bind(unused, (void *)&a, sizeof a) && !getsockname(unused, (void *)&a, &al), "bind");
    sprintf(gone, "127.0.0.1:%d", ntohs(a.sin_port));
    sprintf(here, "127.0.0.1:%d", g_port);
    new_session(0);
    CHECK(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &host) == LDAP_SUCCESS, "LDAP_OPT_HOST_NAME");
    CHECK((rc = ldap_start_tls_sA(g_ld, NULL, NULL, NULL, NULL)) == LDAP_SERVER_DOWN, "StartTLS without a server: %lu", rc);
    host = here;
    CHECK(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &host) == LDAP_SUCCESS, "LDAP_OPT_HOST_NAME");
    rc = bind_secret(); c1 = compare(); c2 = ldap_connect(g_ld, NULL);
    ULONG b2 = bind_secret();
    CHECK(rc == LDAP_SUCCESS && c1 == LDAP_COMPARE_TRUE && c2 == LDAP_SUCCESS && b2 == LDAP_SUCCESS,
          "after StartTLS without a server: bind %lu, compare %lu, connect %lu, bind %lu", rc, c1, c2, b2);
    CHECK(connections() == 1, "after StartTLS without a server: %ld connections", g_conns);
    check_log("after StartTLS without a server", " c1:bind c1:compare c1:bind");
    g_mode = REFUSE;
    CHECK((rc = ldap_start_tls_sA(g_ld, NULL, NULL, NULL, NULL)) == LDAP_OTHER, "StartTLS again: %lu", rc);
    g_mode = NORMAL;
    CHECK((rc = bind_secret()) == LDAP_SUCCESS && (c1 = compare()) == LDAP_COMPARE_TRUE, "after a refused StartTLS: bind %lu, compare %lu", rc, c1);
    check_log("StartTLS without a server", " c1:bind c1:compare c1:bind c1:extended c1:bind c1:compare");
    closesocket(unused);
    end_session();

    /* an asynchronous search: its messages one by one, then all at once */
    static const struct { ULONG all; int n; ULONG type[3]; } get[] = { { LDAP_MSG_ONE, 3, { LDAP_RES_SEARCH_ENTRY, LDAP_RES_SEARCH_ENTRY, LDAP_RES_SEARCH_RESULT } }, { LDAP_MSG_ALL, 1, { LDAP_RES_SEARCH_RESULT } } };
    bound_session("ldap_result");
    g_mode = ENTRIES;
    for (int i = 0; i < 2; i++) {
        ULONG id = start_search();
        for (int k = 0; k < get[i].n; k++) {
            LDAPMessage *res = NULL;
            struct l_timeval t = { 1, 0 };
            rc = ldap_result(g_ld, id, get[i].all, &t, &res);
            CHECK(rc == get[i].type[k] && res, "ldap_result %d, message %d: %lx", i, k, rc);
            if (i) CHECK(ldap_count_entries(g_ld, res) == 2, "ldap_result: %lu entries", ldap_count_entries(g_ld, res));
            ldap_msgfree(res);
        }
        /* RECORDED: q1440.ldap.ldap_result.id_already_fetched, .unknown_id, .abandoned_id */
        static const char *const which[] = { "an id already fetched", "an unknown id", "an abandoned id" };
        for (int k = 0; k < 3; k++) {
            LDAPMessage *res = NULL;
            if (k == 2) { id = start_search(); CHECK(ldap_abandon(g_ld, id) == 0, "ldap_abandon"); }
            rc = ldap_result(g_ld, k == 1 ? id + 1000 : id, get[i].all, NULL, &res);
            CHECK(rc == ~0u && LdapGetLastError() == LDAP_PARAM_ERROR && !res, "ldap_result %d, %s: %lx, %lu", i, which[k], rc, LdapGetLastError());
        }
    }
    end_session();
}

/* StartTLS is given up before the server's answer. When its yes comes after all, the server speaks TLS and we do not: nothing may
 * go out in clear text any more. Takes the time limit of ldap_start_tls_s: runs beside the others, with its own server. */
static DWORD WINAPI late_yes(void *p)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    ULONG code = 0;
    unsigned char b[64], yes[] = { 0x30, 12, 2, 1, 0, 0x78, 7, 10, 1, 0, 4, 0, 4, 0 };
    (void)p;
    CHECK(!bind(l, (void *)&a, sizeof a) && !listen(l, 4) && !getsockname(l, (void *)&a, &al), "listen");
    LDAP *ld = ldap_initA("127.0.0.1", ntohs(a.sin_port));
    ULONG v = LDAP_VERSION3;
    ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &v);
    CHECK(ldap_connect(ld, NULL) == LDAP_SUCCESS, "ldap_connect");
    SOCKET s = accept(l, NULL, NULL);
    ULONG rc = ldap_start_tls_sA(ld, &code, NULL, NULL, NULL);
    CHECK(rc != LDAP_SUCCESS && recv(s, (char *)b, sizeof b, 0) > 6 && b[5] == 0x77, "StartTLS without an answer: %lu", rc);
    yes[4] = b[4];
    send(s, (char *)yes, sizeof yes, 0);
    Sleep(20);
    for (int i = 0; i < 2; i++) CHECK((rc = ldap_compare_sA(ld, "cn=x", "cn", "x")) == LDAP_SERVER_DOWN, "a request after the late yes: %lu", rc);
    fd_set f;
    struct timeval none = { 0, 0 };
    FD_ZERO(&f);
    FD_SET(l, &f);
    CHECK(select(0, &f, NULL, NULL, &none) == 0, "a new connection after the late yes");
    ldap_unbind(ld);
    return 0;
}

/* ==== with a TLS server behind the relay ==== */
static BOOL g_rename;
static BOOLEAN __cdecl renaming_cert(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)cert;
    if (g_rename) rename_host(ld, LDAP_UNWILLING_TO_PERFORM);
    return TRUE;
}
static ULONG g_inner[2];
static BOOLEAN __cdecl binding_cert(PLDAP ld, PCCERT_CONTEXT *cert)
{
    static BOOL inside;
    (void)cert;
    if (inside || g_inner[0] != 0xDEAD) return TRUE;
    inside = TRUE;
    rename_host(ld, LDAP_SUCCESS);
    g_inner[0] = bind_secret();
    g_inner[1] = ldap_stop_tls_s(ld);
    inside = FALSE;
    return TRUE;
}
static void two_compares(const char *what, ULONG want)   /* (over TLS that server answers two by two) */
{
    ULONG rc[2] = { 0, 0 };
    HANDLE t[2] = { CreateThread(NULL, 0, comparer, &rc[0], 0, NULL), CreateThread(NULL, 0, comparer, &rc[1], 0, NULL) };
    CHECK(WaitForMultipleObjects(2, t, TRUE, 3000) == WAIT_OBJECT_0 && rc[0] == want && rc[1] == want, "%s: %lu %lu", what, rc[0], rc[1]);
}
static void tls_rows(void)
{
    ULONG off = 0, code, rc;

    /* a TLS connection is lost, and the program has switched LDAP_OPT_SSL off meanwhile: the new one is TLS as well. While it is open
     * the option is refused (RECORDED: q1440.ldap.LDAP_OPT_SSL.off.open_LDAPS_connection) */
    for (int i = 0; i < 2; i++) {
        new_session(1);
        g_mode = RELAY;
        CHECK((rc = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS, "TLS connection: %lu", rc);
        ULONG v = 0xDEAD, id = 0;
        CHECK((rc = ldap_set_optionW(g_ld, LDAP_OPT_SSL, &off)) == LDAP_UNWILLING_TO_PERFORM && ldap_get_optionW(g_ld, LDAP_OPT_SSL, &v) == LDAP_SUCCESS && v == 1, "LDAP_OPT_SSL on an open connection: %lu, then %lu", rc, v);
        two_compares("over TLS", LDAP_COMPARE_TRUE);
        if (i) id = start_search();   /* (it waits for a second request and hears of the end) */
        g_cut = 1;
        Sleep(100);
        g_cut = 0;
        if (i) {
            LDAPMessage *res = NULL;
            struct l_timeval t = { 1, 0 };
            CHECK((rc = ldap_result(g_ld, id, LDAP_MSG_ALL, &t, &res)) == ~0u && !res, "a search on a lost TLS connection: %lx", rc);
            CHECK((rc = ldap_set_optionW(g_ld, LDAP_OPT_SSL, &off)) == LDAP_SUCCESS, "LDAP_OPT_SSL on a lost connection: %lu", rc);
        }
        two_compares("after a lost TLS connection", LDAP_COMPARE_TRUE);
        check_log("a lost TLS connection", " c1:tls c2:tls");
        end_session();
    }

    /* a bound TLS connection is lost: the new one is TLS as well and begins with the bind (only behind a bind does that server answer a
     * single request). The certificate callback of the new one cannot set another host: the session had a connection (RECORDED:
     * q1440.ldap_d.set_name.*). (Bug: it could, and an empty message was "sent" and waited for) */
    for (int renamed = 0; renamed < 2; renamed++) {
        new_session(1);
        g_mode = RELAY;
        CHECK(ldap_set_optionW(g_ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)renaming_cert) == LDAP_SUCCESS, "certificate callback");
        ULONG b = bind_secret(), c1 = compare();
        g_cut = 1;
        for (int i = 0; i < 300 && g_live; i++) Sleep(10);
        g_cut = 0;
        g_rename = renamed;
        ULONGLONG t0 = GetTickCount64();
        ULONG c2 = compare();
        t0 = GetTickCount64() - t0;
        g_rename = FALSE;
        CHECK(b == LDAP_SUCCESS && c1 == LDAP_COMPARE_TRUE && c2 == LDAP_COMPARE_TRUE && t0 < 2000, "a lost TLS connection with a bind (renamed %d): bind %lu, compare %lu, then %lu after %llu ms", renamed, b, c1, c2, t0);
        b = bind_secret(); c1 = compare();
        CHECK(b == LDAP_SUCCESS && c1 == LDAP_COMPARE_TRUE, "a new bind over TLS (renamed %d): %lu, compare %lu", renamed, b, c1);
        check_log("a lost TLS connection with a bind", " c1:tls c2:tls");
        end_session();
    }

    /* the certificate callback of a connection to one host binds at another one and ends that connection: the first host never gets
     * that bind, the next connection to the other one does. (Bug: it went to the first host) */
    new_session(1);
    g_mode = RELAY;
    g_inner[0] = 0xDEAD;
    CHECK(ldap_set_optionW(g_ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)binding_cert) == LDAP_SUCCESS, "certificate callback");
    CHECK((rc = ldap_connect(g_ld, NULL)) == LDAP_SUCCESS && g_inner[0] == LDAP_SUCCESS && !g_inner[1], "a bind in the certificate callback: %lu, bind %lu, ldap_stop_tls_s %lu", rc, g_inner[0], g_inner[1]);
    ULONG c1 = compare(), c2 = compare();
    CHECK(c1 == LDAP_SERVER_DOWN && c2 == LDAP_COMPARE_TRUE, "after a bind in the certificate callback: compare %lu %lu", c1, c2);
    check_log("a bind in the certificate callback", " c1:tls c2:tls c3:tls");
    end_session();

    /* a connection made safe by StartTLS is lost: a new one would begin in clear text, so there is none. A second StartTLS is refused
     * on it and also when it is lost (RECORDED: q1440.ldap.StartTLS_then_bind.StartTLS_twice.agreed_both, .lost.StartTLS.StartTLS) */
    new_session(0);
    g_mode = RELAY;
    CHECK((rc = ldap_start_tls_sA(g_ld, &code, NULL, NULL, NULL)) == LDAP_SUCCESS, "StartTLS: %lu", rc);
    CHECK((rc = ldap_start_tls_sA(g_ld, &code, NULL, NULL, NULL)) == LDAP_UNWILLING_TO_PERFORM, "a second StartTLS: %lu", rc);
    two_compares("after StartTLS", LDAP_COMPARE_TRUE);
    g_cut = 1;
    Sleep(100);
    g_cut = 0;
    for (int i = 0; i < 3; i++) CHECK((rc = compare()) == LDAP_SERVER_DOWN, "request %d after a lost StartTLS connection: %lu", i, rc);
    CHECK((rc = ldap_start_tls_sA(g_ld, &code, NULL, NULL, NULL)) == LDAP_UNWILLING_TO_PERFORM, "StartTLS after a lost StartTLS connection: %lu", rc);
    CHECK(connections() == 1, "a lost StartTLS connection: %ld connections", g_conns);
    check_log("a lost StartTLS connection", " c1:extended c1:tls");
    end_session();

    /* RECORDED: q1440.ldap_d.set_name.StartTLS_bound_then_lost.*: the name stays and nothing goes out any more */
    for (int i = 0; i < 3; i++) {
        new_session(0);
        g_mode = RELAY;
        if (i == 2) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        ULONG b = (rc = ldap_start_tls_sA(g_ld, &code, NULL, NULL, NULL)) ? rc : ldap_simple_bind_sA(g_ld, "cn=q", "first");
        CHECK(b == LDAP_SUCCESS, "StartTLS and a bind: %lu", b);
        g_cut = 1;
        for (int n = 0; n < 300 && g_live; n++) Sleep(10);
        g_cut = 0;
        rename_host(g_ld, LDAP_UNWILLING_TO_PERFORM);
        CHECK(LdapGetLastError() == LDAP_SUCCESS, "the last error behind LDAP_OPT_HOST_NAME: %lu", LdapGetLastError());
        rc = i == 1 ? compare() : bind_secret(); b = compare();
        CHECK(rc == LDAP_SERVER_DOWN && b == LDAP_SERVER_DOWN, "a lost StartTLS connection and a new name (%d): %lu, compare %lu", i, rc, b);
        CHECK(connections() == 1, "a lost StartTLS connection and a new name: %ld connections", g_conns);
        check_log("a lost StartTLS connection and a new name", " c1:extended c1:tls");
        end_session();
    }

    /* ldap_stop_tls_s after StartTLS without a bind; the server sends one more answer inside TLS that nobody waits for */
    new_session(0);
    g_mode = RELAY;
    CHECK((rc = ldap_start_tls_sA(g_ld, &code, NULL, NULL, NULL)) == LDAP_SUCCESS, "StartTLS: %lu", rc);
    two_compares("after StartTLS", LDAP_COMPARE_TRUE);
    /* (a search whose reply nobody has fetched is abandoned with it: q1440.ldap.ldap_stop_tls_s.after_StartTLS.a_search_waits) */
    ULONG id = start_search();
    CHECK(ldap_stop_tls_s(g_ld), "ldap_stop_tls_s");
    LDAPMessage *res = NULL;
    struct l_timeval tv = { 0, 300000 };
    CHECK(id != ~0u && (rc = ldap_result(g_ld, id, LDAP_MSG_ALL, &tv, &res)) == ~0u && !res, "the search before ldap_stop_tls_s: %lx", rc);
    CHECK((rc = bind_secret()) == LDAP_SUCCESS, "a bind after ldap_stop_tls_s: %lu", rc);
    for (int i = 0; i < 2; i++) CHECK((rc = compare()) == LDAP_COMPARE_TRUE, "request %d after ldap_stop_tls_s: %lu", i, rc);
    CHECK(connections() == 1 && g_live == 1, "ldap_stop_tls_s: %ld connections, %ld open", g_conns, g_live);
    check_log("ldap_stop_tls_s", " c1:extended c1:tls c1:bind_PASSWORD c1:compare c1:compare");
    end_session();
}

/* ==== RECORDED: q1440.ldap_a.stop.* and q1440.ldap_b.nobody_listens.* (sweep226_oracle.c, x64 and x86): after ldap_stop_tls_s, and after a
 * StartTLS that found no server, Windows 11 goes on in clear text; Titania does the same (decision of the project owner, 2026-12-23).
 * Not taken over: where Windows makes a new connection and sends no LDAP on it (StartTLS behind the loss, LDAPS behind the loss) there
 * is none here. ==== */
enum { COMPARE, BIND, STARTTLS, SSL_OPTION, UNBIND, SEARCH, SEARCH_BIND_SEARCH, CONNECT, THENS };
static const char *const g_then[THENS] = { "compare", "bind", "StartTLS", "LDAP_OPT_SSL", "unbind", "search", "search_bind_search", "ldap_connect" };
static ULONG start_tls(void) { return ldap_start_tls_sA(g_ld, NULL, NULL, NULL, NULL); }
static void then(int what)
{
    ULONG on = 0xDEAD;
    if (what == CONNECT) step(ldap_connect(g_ld, NULL));
    if (what == SEARCH || what == SEARCH_BIND_SEARCH) step(search(NULL));
    if (what == COMPARE || what == CONNECT) step(compare());
    if (what == STARTTLS) step(start_tls());
    if (what == BIND || what == STARTTLS || what == SEARCH_BIND_SEARCH || what == CONNECT) step(bind_secret());
    if (what == BIND || what == COMPARE) step(compare());
    if (what == SEARCH || what == SEARCH_BIND_SEARCH) step(search(NULL));
    if (what == SSL_OPTION) { step(ldap_get_optionW(g_ld, LDAP_OPT_SSL, &on)); step(on); }
    if (what == UNBIND) step(ldap_unbind(g_ld));
}
static void stop_rows(void)
{
    static const char *const bye[3] = { "server_does_not_answer", "server_answers_and_stays", "server_answers_and_closes" };
    static const struct { const char *got, *log; } row[2][7][3] = { {
        { { " 0 6 6", " c2:bind_first c2:compare c2:compare" }, { " 1 6 6", " c1:compare c1:compare" }, { " 1 6 6", " c2:bind_first c2:compare c2:compare" } },
        { { " 0 52 6", " c2:compare" }, { " 1 0 6", " c1:bind_PASSWORD c1:compare" }, { " 1 52 6", " c2:compare" } },
        { { " 0 80 81", "" }, { " 1 0 0", " c1:extended c1:tls" }, { " 1 80 81", "" } },
        { { " 0 0 0", "" }, { " 1 0 0", "" }, { " 1 0 0", "" } },
        { { " 0 0", "" }, { " 1 0", " c1:unbind" }, { " 1 0", "" } },
        { { " 0 0 0", " c2:bind_first c2:search c2:search" }, { " 1 0 0", " c1:search c1:search" }, { " 1 0 0", " c2:bind_first c2:search c2:search" } },
        { { " 0 0 0 0", " c2:bind_first c2:search c2:bind_PASSWORD c2:search" }, { " 1 0 0 0", " c1:search c1:bind_PASSWORD c1:search" }, { " 1 0 0 0", " c2:bind_first c2:search c2:bind_PASSWORD c2:search" } },
    }, {
        { { " 0 81 81", "" }, { " 1 6 6", " c1:compare c1:compare" }, { " 1 81 81", "" } },
        { { " 0 52 52", "" }, { " 1 0 6", " c1:bind_PASSWORD c1:compare" }, { " 1 52 52", "" } },
        { { " 0 80 81", "" }, { " 1 0 0", " c1:extended c1:tls" }, { " 1 80 81", "" } },
        { { " 0 0 0", "" }, { " 1 0 0", "" }, { " 1 0 0", "" } },
        { { " 0 0", "" }, { " 1 0", " c1:unbind" }, { " 1 0", "" } } } };
    for (int ldaps = 0; ldaps < 2; ldaps++) for (int t = 0; t < (ldaps ? 5 : 7); t++) for (int b = 0; b < 3; b++) {
        char name[120], dn[] = "cn=bye0", log[200];
        sprintf(name, "stop.%s.%s.%s", ldaps ? "LDAPS" : "StartTLS", g_then[t], bye[b]);
        dn[6] += (char)b;
        new_session(ldaps);
        g_mode = RELAY;
        ULONG rc = ldaps ? LDAP_SUCCESS : start_tls(), b1 = ldap_simple_bind_sA(g_ld, dn, "first");
        CHECK(rc == LDAP_SUCCESS && b1 == LDAP_SUCCESS, "%s: StartTLS %lu, bind %lu", name, rc, b1);
        g_got[0] = 0;
        step(ldap_stop_tls_s(g_ld));
        for (int i = 0; i < 300 && b != 1 && g_live; i++) Sleep(10);
        CHECK(g_live == (b == 1), "%s: %ld connections are open behind ldap_stop_tls_s", name, g_live);
        then(t);
        CHECK(!strcmp(g_got, row[ldaps][t][b].got), "%s:%s, not%s", name, g_got, row[ldaps][t][b].got);
        sprintf(log, "%s%s", ldaps ? " c1:tls" : " c1:extended c1:tls", row[ldaps][t][b].log);
        check_log(name, log);
        if (t == UNBIND) new_session(0);
        end_session();
    }
}
static void nobody_rows(void)
{
    static const struct { int then; const char *got, *log; } row[] = {
        { BIND, " 81 0 6", " c1:bind_PASSWORD c1:compare" }, { COMPARE, " 81 6 6", " c1:compare c1:compare" },
        { CONNECT, " 81 0 6 0", " c1:compare c1:bind_PASSWORD" }, { STARTTLS, " 81 0 0", " c1:extended c1:tls" } };
    char where[60], *p = where;
    ULONG off = 0;
    for (int i = 0; i < 8; i++) {
        char name[80];
        sprintf(name, "nobody_listens.StartTLS_then_%s, auto reconnect %d", g_then[row[i / 2].then], !(i % 2));
        SOCKET l = late_server("127.0.0.1", where);
        new_session(0);
        CHECK(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &p) == LDAP_SUCCESS, "LDAP_OPT_HOST_NAME");
        if (i % 2) CHECK(ldap_set_optionW(g_ld, LDAP_OPT_AUTO_RECONNECT, &off) == LDAP_SUCCESS, "LDAP_OPT_AUTO_RECONNECT");
        g_got[0] = 0;
        step(start_tls());
        g_mode = RELAY;
        CHECK(!listen(l, 5), "listen");
        CloseHandle(CreateThread(NULL, 0, acceptor, (void *)l, 0, NULL));
        then(row[i / 2].then);
        CHECK(!strcmp(g_got, row[i / 2].got), "%s:%s, not%s", name, g_got, row[i / 2].got);
        check_log(name, row[i / 2].log);
        end_session();
    }

    /* RECORDED: q1440.ldap_d.list.*.StartTLS_bind_stop: the server that has got the bind inside TLS gets it once more in clear text, and
     * behind the second loss nobody gets anything. Not recorded: the other one, by its address or its port, listens before the first
     * loss already and gets nothing either (question 304). (Bugs: it got the bind) */
    for (int i = 0; i < 4; i++) {
        char list[120], other[60], *q = list;
        SOCKET l = late_server(i & 1 ? "127.0.0.1" : "127.0.0.2", other);
        if (i & 2) sprintf(list, "127.0.0.1:%d %s", g_port, other); else sprintf(list, "%s 127.0.0.1:%d", other, g_port);
        new_session(0);
        CHECK(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &q) == LDAP_SUCCESS, "LDAP_OPT_HOST_NAME");
        g_mode = RELAY;
        g_got[0] = 0;
        step(start_tls()); step(ldap_simple_bind_sA(g_ld, "cn=bye0", "first")); step(ldap_stop_tls_s(g_ld));
        CHECK(!listen(l, 5), "listen");
        step(compare());
        check_log(list, " c1:extended c1:tls c2:bind_first c2:compare");
        lose();
        step(compare()); step(compare()); step(bind_secret()); step(compare());
        CHECK(!strcmp(g_got, " 0 0 0 6 52 81 81 81"), "%s:%s", list, g_got);
        CHECK(nobody_came(l), "%s: a connection to the other one", list);
        check_log(list, " c1:extended c1:tls c2:bind_first c2:compare");
        closesocket(l);
        end_session();
    }
    /* RECORDED: q1440.ldap_d.list.*.StartTLS_bind: without ldap_stop_tls_s nothing goes out behind the first loss */
    for (int i = 0; i < 2; i++) {
        char list[120], other[60], *q = list;
        SOCKET l = late_server(i ? "127.0.0.1" : "127.0.0.2", other);
        sprintf(list, "%s 127.0.0.1:%d", other, g_port);
        new_session(0);
        CHECK(ldap_set_option(g_ld, LDAP_OPT_HOST_NAME, &q) == LDAP_SUCCESS, "LDAP_OPT_HOST_NAME");
        g_mode = RELAY;
        g_got[0] = 0;
        step(start_tls()); step(bind_secret()); step(compare());
        g_cut = 1;
        for (int n = 0; n < 300 && g_live; n++) Sleep(10);
        g_cut = 0;
        step(compare());
        CHECK(!listen(l, 5), "listen");
        step(compare()); step(compare()); step(bind_secret()); step(compare());
        CHECK(!strcmp(g_got, " 0 0 6 81 81 81 81 81"), "%s, StartTLS:%s", list, g_got);
        CHECK(nobody_came(l), "%s, StartTLS: a connection to the other one", list);
        check_log(list, " c1:extended c1:tls");
        closesocket(l);
        end_session();
    }
}
/* INFERRED: the server neither answers nor closes. Windows waits (recorded for 20 s, q1440.ldap.ldap_stop_tls_s.*); behind our limit the session
 * is over and nothing goes out in clear text */
static void mute_stop_row(void)
{
    new_session(0);
    g_mode = RELAY;
    ULONG rc = start_tls(), b = ldap_simple_bind_sA(g_ld, "cn=bye3", PASSWORD), s = ldap_stop_tls_s(g_ld), b2 = bind_secret(), c = compare();
    CHECK(!rc && !b && !s && b2 == LDAP_SERVER_DOWN && c == LDAP_SERVER_DOWN, "a server that is silent: StartTLS %lu, bind %lu, ldap_stop_tls_s %lu, bind %lu, compare %lu", rc, b, s, b2, c);
    check_log("a server that is silent", " c1:extended c1:tls");
    end_session();
}

/* most of this test is waiting: its parts run side by side, each a process with a server of its own */
enum { PARTS = 8 };
static void run_parts(const char *exe)
{
    PROCESS_INFORMATION pi[PARTS];
    for (int i = 0; i < PARTS; i++) {
        STARTUPINFOA si = { .cb = sizeof si };
        char cmd[MAX_PATH + 20];
        snprintf(cmd, sizeof cmd, "\"%s\" part %d", exe, i);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi[i])) { CHECK(0, "part %d: CreateProcess %lu", i, GetLastError()); pi[i].hProcess = NULL; }
    }
    for (int i = 0; i < PARTS; i++) if (pi[i].hProcess) {
        DWORD rc = 0xDEAD, w = WaitForSingleObject(pi[i].hProcess, 30000);
        GetExitCodeProcess(pi[i].hProcess, &rc);
        CHECK(w == WAIT_OBJECT_0 && rc == 0, "part %d failed: %lx, exit code %lx", i, w, rc);
        if (w) TerminateProcess(pi[i].hProcess, 1);
    }
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    start_server();
    if (argc > 2 && !strcmp(argv[1], "limit")) {
        g_tls_port = atoi(argv[2]);
        mute_stop_row();
    } else if (argc > 2) {   /* (from run_parts) */
        int part = atoi(argv[2]);
        if (part < 3) timeout_rows(part);
        if (part == 3) { starttls_rows(); open_starttls_rows(); }
        if (part == 4) { unbind_rows(); unbind_during_setup_rows(); }
        if (part == 5) udp_rows();
        if (part == 6) { reconnect_rows(); name_rows(); list_rows(); set_name_rows(); password_rows(); lost_rows(); }
        if (part == 7) { udp_gone_row(); memory_rows(); }
    } else if (argc > 1 && !strcmp(argv[1], "limit")) {
        HANDLE late = CreateThread(NULL, 0, late_yes, NULL, 0, NULL);
        limit_rows();
        CHECK(WaitForSingleObject(late, 9000) == WAIT_OBJECT_0, "StartTLS without an answer does not come back");
    } else if (argc > 1) {
        g_tls_port = atoi(argv[1]);
        tls_rows();
        stop_rows();
        nobody_rows();
    } else run_parts(argv[0]);
    if (!g_fail && (argc < 3 || !strcmp(argv[1], "limit"))) printf("test_ldap_rows_1440: all OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail != 0);
    return 1;
}
