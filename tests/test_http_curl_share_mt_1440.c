/*
 * Concurrent WinHTTP and WinINet requests on one session against an in-process loopback server.
 * Bug: the engine shared libcurl's connection cache between transfer threads, which libcurl does not
 * support: 8 threads crashed it with a NULL dereference. Its cookies were shared the same way, which
 * crashed or hung with libcurl 8.11-8.15 (the cookie checks here need no such version: they pin what
 * the session's jar must still do). Also checked: keep-alive still works (one
 * connection for sequential requests, at most one per thread for concurrent ones), cookies stay shared
 * by the session, and closing the session closes its idle connections, also when requests outlive it.
 */
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define THREADS 8
#define PER_THREAD 150
#define BODY "curl-share-1440"

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); InterlockedIncrement(&fails); } } while (0)

/* ---- server: a thread per connection, keep-alive unless the path is /close; /stall never sends its whole body.
 * /echo answers with the request's cookies, /ck?<cookie> too and sets that cookie; /rel?<cookie> sets it and redirects
 * to /echo, /hop?<cookie> to the peer server's /echo on 127.0.0.1; /loop redirects to itself;
 * /held?<cookie> is /ck, but signals held_in and answers only after held_go ---- */
typedef struct { SOCKET lst; USHORT port, peer; volatile LONG stop, open, accepted, cookies; } server_t;
typedef struct { server_t *sv; SOCKET s; } conn_t;
static HANDLE held_in, held_go;

static DWORD WINAPI conn_proc(LPVOID p)
{
    conn_t c = *(conn_t *)p;
    char req[4096], resp[4096 + 256];
    int have = 0, r;
    free(p);
    while (have < (int)sizeof(req) - 1 && (r = recv(c.s, req + have, (int)sizeof(req) - 1 - have, 0)) > 0) {
        have += r;
        req[have] = 0;
        if (!strstr(req, "\r\n\r\n")) continue;
        if (!strncmp(req, "GET http://", 11)) {   /* as a proxy: every host is this server */
            char *path = strchr(req + 11, '/');
            memmove(req + 4, path, strlen(path) + 1);
        }
        char set[128] = "", to[64] = "";
        const char *ck = strstr(req, "\r\nCookie: ");
        BOOL hop = !strncmp(req, "GET /hop?", 9), rel = !strncmp(req, "GET /rel?", 9), held = !strncmp(req, "GET /held?", 10);
        if (held) {
            SetEvent(held_in);
            CHECK(WaitForSingleObject(held_go, 20000) == WAIT_OBJECT_0, "held request never released");
        }
        if (hop || rel || held || !strncmp(req, "GET /ck?", 8) || !strncmp(req, "GET /echo", 9)) {
            int k = ck ? (int)strcspn(ck += 10, "\r") : 0;
            if (strncmp(req, "GET /echo", 9))   /* '&' separates several cookies */
                for (const char *q = strchr(req, '?'); *q != ' '; q += 1 + strcspn(q + 1, "& "))
                    sprintf(set + strlen(set), "Set-Cookie: %.*s\r\n", (int)strcspn(q + 1, "& "), q + 1);
            for (char *q = set; (q = strchr(q, '+')); ) *q = ' ';   /* '+' is a space, for dates */
            if (hop) sprintf(to, "Location: http://127.0.0.1:%u/echo\r\n", ntohs(c.sv->peer));
            else if (rel) strcpy(to, "Location: /echo\r\n");
            have = 0;
            int n = sprintf(resp, "HTTP/1.1 %s\r\n%s%sContent-Length: %d\r\n\r\n%.*s", *to ? "302 Found" : "200 OK", set, to, k, k, ck ? ck : "");
            if (send(c.s, resp, n, 0) != n) break;
            continue;
        }
        if (!strncmp(req, "GET /loop ", 10)) {
            static const char again[] = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n";
            have = 0;
            if (send(c.s, again, sizeof again - 1, 0) != sizeof again - 1) break;
            continue;
        }
        BOOL cl = !strncmp(req, "GET /close ", 11);
        BOOL stall = !strncmp(req, "GET /stall ", 11);
        CHECK(cl || stall || !strncmp(req, "GET /keep ", 10), "garbled request '%.40s'", req);
        if (strstr(req, "t1440=1")) InterlockedIncrement(&c.sv->cookies);
        have = 0;
        int n = sprintf(resp, "HTTP/1.1 200 OK\r\nSet-Cookie: t1440=1; path=/\r\nContent-Length: %d\r\n%s\r\n" BODY,
                        stall ? 1000 : (int)sizeof(BODY) - 1, cl ? "Connection: close\r\n" : "");
        if (send(c.s, resp, n, 0) != n || cl) break;
    }
    closesocket(c.s);
    InterlockedDecrement(&c.sv->open);
    return 0;
}

static DWORD WINAPI accept_proc(LPVOID p)
{
    server_t *sv = (server_t *)p;
    for (;;) {
        SOCKET s = accept(sv->lst, NULL, NULL);
        if (s == INVALID_SOCKET || sv->stop) {
            CHECK(sv->stop, "accept wsa=%d", WSAGetLastError());
            if (s != INVALID_SOCKET) closesocket(s);
            return 0;
        }
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
        conn_t *c = (conn_t *)malloc(sizeof *c);
        c->sv = sv; c->s = s;
        InterlockedIncrement(&sv->open);
        InterlockedIncrement(&sv->accepted);
        HANDLE t = CreateThread(NULL, 0, conn_proc, c, 0, NULL);
        CHECK(t != NULL, "CreateThread connection");
        if (t) CloseHandle(t);
    }
}

static int poke(USHORT port)   /* 0 or the WSA error: the loopback probe, and accept()'s wake-up at the end */
{
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = port;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int e = s == INVALID_SOCKET || connect(s, (struct sockaddr *)&sa, sizeof sa) ? WSAGetLastError() : 0;
    if (s != INVALID_SOCKET) closesocket(s);
    return e;
}

static int server_listen(server_t *sv)
{
    struct sockaddr_in sa = { 0 };
    int n = sizeof sa;
    memset(sv, 0, sizeof *sv);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sv->lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sv->lst == INVALID_SOCKET || bind(sv->lst, (struct sockaddr *)&sa, sizeof sa) || listen(sv->lst, SOMAXCONN) ||
        getsockname(sv->lst, (struct sockaddr *)&sa, &n)) return WSAGetLastError();
    sv->port = sa.sin_port;
    int e = poke(sv->port);
    if (!e) closesocket(accept(sv->lst, NULL, NULL));   /* the probe's own connection is not a client's */
    return e;
}

/* ---- clients; wininet.h and winhttp.h do not mix in one file, so WinINet is loaded by name ---- */
static HINTERNET (WINAPI *i_open)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
static HINTERNET (WINAPI *i_open_url)(HINTERNET, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
static BOOL (WINAPI *i_read)(HINTERNET, LPVOID, DWORD, LPDWORD);
static BOOL (WINAPI *i_close)(HINTERNET);
static BOOL (WINAPI *i_set_cookie)(LPCSTR, LPCSTR, LPCSTR);
static BOOL (WINAPI *i_get_cookie)(LPCSTR, LPCSTR, LPSTR, LPDWORD);

typedef struct { HINTERNET ses, con; USHORT port; BOOL inet, mix; int count; } client_t;

static void get(const client_t *c, BOOL cl)
{
    char body[64], url[64];
    DWORD got = 0, n = 0;
    HINTERNET r;
    if (c->inet) {
        sprintf(url, "http://127.0.0.1:%u/%s", ntohs(c->port), cl ? "close" : "keep");
        r = i_open_url(c->ses, url, NULL, 0, 0x84000000 /* INTERNET_FLAG_RELOAD | NO_CACHE_WRITE */, 0);
        CHECK(r, "InternetOpenUrl gle=%lu", GetLastError());
        if (!r) return;
        while (got < sizeof body && i_read(r, body + got, sizeof body - got, &n) && n) got += n;
        i_close(r);
    } else {
        r = WinHttpOpenRequest(c->con, L"GET", cl ? L"/close" : L"/keep", NULL, NULL, NULL, 0);
        BOOL ok = r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
        CHECK(ok, "WinHTTP request gle=%lu", GetLastError());
        while (ok && got < sizeof body && WinHttpReadData(r, body + got, sizeof body - got, &n) && n) got += n;
        if (r) WinHttpCloseHandle(r);
    }
    CHECK(got == sizeof(BODY) - 1 && !memcmp(body, BODY, got), "body of %lu bytes", got);
}

static DWORD WINAPI client_proc(LPVOID p)
{
    const client_t *c = (const client_t *)p;
    for (int i = 0; i < c->count; i++) get(c, c->mix && i % 4 == 3);
    return 0;
}

static void storm(const client_t *c)
{
    HANDLE t[THREADS];
    for (int i = 0; i < THREADS; i++) { t[i] = CreateThread(NULL, 0, client_proc, (void *)c, 0, NULL); CHECK(t[i], "CreateThread client"); }
    CHECK(WaitForMultipleObjects(THREADS, t, TRUE, 30000) == WAIT_OBJECT_0, "client threads hang");
    for (int i = 0; i < THREADS; i++) CloseHandle(t[i]);
}

static LONG accepted(server_t *sv) { return InterlockedExchange(&sv->accepted, 0); }

/* ---- cookies: every request has its own cookie engine, the session's jar must behave as if they shared one ---- */
static void fetch(const client_t *c, const char *host, USHORT port, const char *path, char *out, DWORD cap)
{
    char url[256];
    WCHAR wh[32], wp[128];
    DWORD got = 0, n = 0;
    HINTERNET con = NULL, r;
    BOOL ok;
    if (c->inet) {
        sprintf(url, "http://%s:%u%s", host, ntohs(port), path);
        ok = (r = i_open_url(c->ses, url, NULL, 0, 0x84000000, 0)) != NULL;
        while (ok && got < cap - 1 && i_read(r, out + got, cap - 1 - got, &n) && n) got += n;
        if (r) i_close(r);
    } else {
        swprintf(wh, 32, L"%hs", host); swprintf(wp, 128, L"%hs", path);
        con = WinHttpConnect(c->ses, wh, ntohs(port), 0);
        r = con ? WinHttpOpenRequest(con, L"GET", wp, NULL, NULL, NULL, 0) : NULL;
        ok = r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
        while (ok && got < cap - 1 && WinHttpReadData(r, out + got, cap - 1 - got, &n) && n) got += n;
        if (r) WinHttpCloseHandle(r);
        if (con) WinHttpCloseHandle(con);
    }
    out[got] = 0;
    CHECK(ok, "GET %s%s gle=%lu", host, path, GetLastError());
}

static int count_ck(const char *cookies, const char *want)   /* cookies in "a=1; b=2" that begin with `want` */
{
    int n = 0;
    for (const char *p = cookies; (p = strstr(p, want)); p++) n += p == cookies || p[-1] == ' ';
    return n;
}
static BOOL has_ck(const char *cookies, const char *want)   /* exactly one cookie "name=value" */
{
    const char *p = strstr(cookies, want);
    return count_ck(cookies, want) == 1 && p && strchr(";", p[strlen(want)]);
}

typedef struct { const client_t *c; int id; } writer_t;
/* threads 2k and 2k+1 use the same cookie name on two hosts; each alone writes its cookie, so it must always get
 * its last value back, once: a lost update, another request's older copy or the other host's cookie fails */
static DWORD WINAPI writer_proc(LPVOID p)
{
    const writer_t *w = (const writer_t *)p;
    char path[64], want[64], name[16], out[4096];
    sprintf(name, "w%d=", w->id / 2);
    for (int i = 0; i < 40; i++) {
        sprintf(path, "/ck?w%d=%d.%d", w->id / 2, w->id, i);
        sprintf(want, "w%d=%d.%d", w->id / 2, w->id, i - 1);
        fetch(w->c, w->id & 1 ? "localhost" : "127.0.0.1", w->c->port, path, out, sizeof out);
        CHECK(i ? has_ck(out, want) && count_ck(out, name) == 1 : !count_ck(out, name), "thread %d request %d sent '%s', want '%s'", w->id, i, out, i ? want : "none");
    }
    return 0;
}

/* a request the server holds while the session's cookies change; its answer may change only the cookie it names */
typedef struct { const client_t *c; const char *host; USHORT port; const char *path; HANDLE t; } held_t;
static DWORD WINAPI held_proc(LPVOID p)
{
    const held_t *h = (const held_t *)p;
    char out[4096];
    fetch(h->c, h->host, h->port, h->path, out, sizeof out);
    return 0;
}
static void hold(held_t *h, const client_t *c, const char *host, USHORT port, const char *path)
{
    h->c = c; h->host = host; h->port = port; h->path = path;
    h->t = CreateThread(NULL, 0, held_proc, h, 0, NULL);
    CHECK(h->t && WaitForSingleObject(held_in, 20000) == WAIT_OBJECT_0, "%s never arrived", path);
}
static void release(held_t *h)
{
    SetEvent(held_go);
    CHECK(WaitForSingleObject(h->t, 20000) == WAIT_OBJECT_0, "held request hangs");
    CloseHandle(h->t);
}
/* Bug: a Set-Cookie also wrote back the other cookies of that name, as they were before the request went out */
static void stale_cookies(const client_t *c, server_t *sv)
{
    static const char *ip = "127.0.0.1";
    char out[4096];
    held_t h;
    /* a: replaced meanwhile on another path */
    fetch(c, ip, sv->port, "/ck?Sa=old2;path=/echo/a2", out, sizeof out);
    hold(&h, c, ip, sv->port, "/held?Sa=one;path=/echo/a1");
    fetch(c, ip, sv->port, "/ck?Sa=new2;path=/echo/a2", out, sizeof out);
    release(&h);
    fetch(c, ip, sv->port, "/echo/a2/x", out, sizeof out);
    CHECK(has_ck(out, "Sa=new2") && count_ck(out, "Sa=") == 1, "case a: another path's newer cookie: '%s'", out);
    fetch(c, ip, sv->port, "/echo/a1/x", out, sizeof out);
    CHECK(has_ck(out, "Sa=one") && count_ck(out, "Sa=") == 1, "case a: the answer's own cookie: '%s'", out);
    /* b: deleted meanwhile on another path */
    fetch(c, ip, sv->port, "/ck?Sb=old2;path=/echo/b2", out, sizeof out);
    hold(&h, c, ip, sv->port, "/held?Sb=one;path=/echo/b1");
    fetch(c, ip, sv->port, "/ck?Sb=;path=/echo/b2;max-age=0", out, sizeof out);
    release(&h);
    fetch(c, ip, sv->port, "/echo/b2/x", out, sizeof out);
    CHECK(!count_ck(out, "Sb="), "case b: a deleted cookie is back: '%s'", out);
    /* c: renewed meanwhile, and the request's own copy expires before the answer (real expiry, whole seconds) */
    fetch(c, ip, sv->port, "/ck?Sc=old2;path=/echo/c2;max-age=1", out, sizeof out);
    hold(&h, c, ip, sv->port, "/held?Sc=one;path=/echo/c1");
    fetch(c, ip, sv->port, "/ck?Sc=new2;path=/echo/c2;max-age=1000", out, sizeof out);
    Sleep(2200);
    release(&h);
    fetch(c, ip, sv->port, "/echo/c2/x", out, sizeof out);
    CHECK(has_ck(out, "Sc=new2"), "case c: a renewed cookie is gone: '%s'", out);
    if (c->inet) {   /* d: set by the program meanwhile */
        DWORD n = sizeof out;
        fetch(c, ip, sv->port, "/ck?Sd=old2;path=/echo/d2", out, sizeof out);
        hold(&h, c, ip, sv->port, "/held?Sd=one;path=/echo/d1");
        CHECK(i_set_cookie("http://127.0.0.1/echo/d2/x", NULL, "Sd=new2; path=/echo/d2"), "case d: InternetSetCookie gle=%lu", GetLastError());
        release(&h);
        CHECK(i_get_cookie("http://127.0.0.1/echo/d2/x", NULL, out, &n) && has_ck(out, "Sd=new2") && count_ck(out, "Sd=") == 1, "case d: the program's cookie: '%s'", out);
    }
    /* deleted by an answer whose request went out before the session had the cookie */
    static const char *const gone[] = { "max-age=0", "max-age=-1", "expires=Thu,+01+Jan+1970+00:00:01+GMT" };
    for (int i = 0; i < 3; i++) {
        char path[128];
        sprintf(path, "/held?La=;path=/;%s", gone[i]);
        hold(&h, c, ip, sv->port, path);
        fetch(c, ip, sv->port, "/ck?La=new;path=/", out, sizeof out);
        release(&h);
        fetch(c, ip, sv->port, "/echo", out, sizeof out);
        CHECK(!count_ck(out, "La="), "%s: a newer cookie outlives its deletion: '%s'", gone[i], out);
        fetch(c, ip, sv->port, "/ck?La=;path=/;max-age=0", out, sizeof out);
    }
    /* the same value again: the last answer wins over a deletion in between */
    fetch(c, ip, sv->port, "/ck?Se=1;path=/echo", out, sizeof out);
    hold(&h, c, ip, sv->port, "/held?Se=1;path=/echo");
    fetch(c, ip, sv->port, "/ck?Se=;path=/echo;max-age=0", out, sizeof out);
    release(&h);
    fetch(c, ip, sv->port, "/echo", out, sizeof out);
    CHECK(has_ck(out, "Se=1"), "same value set again: '%s'", out);
}

/* which hosts get a cookie, with real host names: this server is their proxy */
static void cookie_domains(BOOL inet, server_t *sv)
{
    char out[4096], pa[32];
    WCHAR pw[32];
    client_t c = { 0 };
    const USHORT http = htons(80);
    c.inet = inet;
    sprintf(pa, "127.0.0.1:%u", ntohs(sv->port)); swprintf(pw, 32, L"%hs", pa);
    c.ses = inet ? i_open("curl-share", 3 /* INTERNET_OPEN_TYPE_PROXY */, pa, NULL, 0) : WinHttpOpen(L"curl-share", WINHTTP_ACCESS_TYPE_NAMED_PROXY, pw, NULL, 0);
    CHECK(c.ses, "proxy session gle=%lu", GetLastError());
    if (!c.ses) return;
    fetch(&c, "www.t1440.test", http, "/ck?all=1;domain=T1440.Test&own=1;httponly&sec=1;secure", out, sizeof out);
    fetch(&c, "WWW.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "all=1") && has_ck(out, "own=1") && !count_ck(out, "sec="), "same host sent '%s'", out);
    fetch(&c, "a.www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "all=1") && !count_ck(out, "own="), "subdomain sent '%s'", out);
    fetch(&c, "t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "all=1") && !count_ck(out, "own="), "parent domain sent '%s'", out);
    fetch(&c, "xt1440.test", http, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "all=") && !count_ck(out, "own="), "other domain sent '%s'", out);
    fetch(&c, "a.t1440.test", http, "/ck?all=;domain=t1440.test;max-age=0&bad=1;domain=other.test", out, sizeof out);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "all=") && has_ck(out, "own=1"), "deleted by a sibling host, sent '%s'", out);
    /* a host-only and a domain cookie of one name: the held answer changes the first, another one the second */
    held_t h;
    fetch(&c, "www.t1440.test", http, "/ck?v=h1&v=d1;domain=t1440.test", out, sizeof out);
    hold(&h, &c, "www.t1440.test", http, "/held?v=h2");
    fetch(&c, "www.t1440.test", http, "/ck?v=d2;domain=t1440.test", out, sizeof out);
    release(&h);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "v=h2") && has_ck(out, "v=d2") && count_ck(out, "v=") == 2, "host-only and domain cookie: '%s'", out);
    /* deleting a host-only cookie the held request did not know leaves the domain cookie of that name */
    fetch(&c, "www.t1440.test", http, "/ck?u=dom;domain=t1440.test", out, sizeof out);
    hold(&h, &c, "www.t1440.test", http, "/held?u=;max-age=0");
    fetch(&c, "www.t1440.test", http, "/ck?u=host", out, sizeof out);
    release(&h);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "u=dom") && count_ck(out, "u=") == 1, "host-only cookie deleted, domain cookie kept: '%s'", out);
    fetch(&c, "other.test", http, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "bad="), "cookie set for another domain '%s'", out);
    if (inet) i_close(c.ses); else WinHttpCloseHandle(c.ses);
}

static void cookies(BOOL inet, server_t *sv, server_t *sv2)
{
    char out[4096], ck[32];
    client_t c = { 0 };
    c.inet = inet; c.port = sv->port;
    c.ses = inet ? i_open("curl-share", 1, NULL, NULL, 0) : WinHttpOpen(L"curl-share", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(c.ses, "cookie session gle=%lu", GetLastError());
    if (!c.ses) return;

    HANDLE t[THREADS];
    writer_t w[THREADS];
    accepted(sv);
    for (int i = 0; i < THREADS; i++) { w[i].c = &c; w[i].id = i; t[i] = CreateThread(NULL, 0, writer_proc, &w[i], 0, NULL); CHECK(t[i], "CreateThread writer"); }
    CHECK(WaitForMultipleObjects(THREADS, t, TRUE, 30000) == WAIT_OBJECT_0, "cookie writers hang");
    for (int i = 0; i < THREADS; i++) CloseHandle(t[i]);
    LONG a = accepted(sv);
    CHECK(a <= THREADS, "%ld connections for %d cookie writers", a, THREADS);
    fetch(&c, "127.0.0.1", sv->port, "/echo", out, sizeof out);
    for (int i = 0; i < THREADS; i += 2) { sprintf(ck, "w%d=%d.39", i / 2, i); CHECK(has_ck(out, ck), "after the writers '%s', want '%s'", out, ck); }

    /* across redirects: the 302's cookie goes to its own host only, the next host gets the cookies it set earlier */
    fetch(&c, "127.0.0.1", sv->port, "/ck?h=ip", out, sizeof out);
    fetch(&c, "localhost", sv->port, "/ck?h=name", out, sizeof out);
    CHECK(!count_ck(out, "h="), "localhost got 127.0.0.1's cookie '%s'", out);
    fetch(&c, "localhost", sv->port, "/rel?r=1", out, sizeof out);
    CHECK(has_ck(out, "r=1") && has_ck(out, "h=name"), "same-host redirect sent '%s'", out);
    fetch(&c, "localhost", sv->port, "/hop?r=2", out, sizeof out);
    CHECK(has_ck(out, "h=ip") && !count_ck(out, "h=name") && !count_ck(out, "r="), "cross-host redirect sent '%s'", out);
    fetch(&c, "localhost", sv2->port, "/echo", out, sizeof out);
    CHECK(has_ck(out, "r=2") && has_ck(out, "h=name"), "after the redirect '%s'", out);
    /* a 302 that deletes a cookie: gone on the next hop and in the next request */
    fetch(&c, "localhost", sv->port, "/rel?r=;max-age=0", out, sizeof out);
    CHECK(!count_ck(out, "r=") && has_ck(out, "h=name"), "deleting redirect sent '%s'", out);
    fetch(&c, "localhost", sv->port, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "r=") && has_ck(out, "h=name"), "after deleting '%s'", out);
    /* one response sets a cookie and deletes it again */
    fetch(&c, "localhost", sv->port, "/ck?q=1&q=;max-age=0", out, sizeof out);
    fetch(&c, "localhost", sv->port, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "q=") && has_ck(out, "h=name"), "set and deleted in one response '%s'", out);
    /* Path */
    fetch(&c, "127.0.0.1", sv->port, "/ck?p=1;path=/echo/sub", out, sizeof out);
    fetch(&c, "127.0.0.1", sv->port, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "p="), "cookie of another path sent '%s'", out);
    fetch(&c, "127.0.0.1", sv->port, "/echo/sub/x", out, sizeof out);
    CHECK(has_ck(out, "p=1") && has_ck(out, "h=ip"), "cookie of this path not sent '%s'", out);

    stale_cookies(&c, sv);

    if (!inet) {   /* a request with the program's own Cookie header keeps its connection too */
        HINTERNET con = WinHttpConnect(c.ses, L"127.0.0.1", ntohs(sv2->port), 0);
        accepted(sv2);
        for (int i = 0; i < 5; i++) {
            DWORD n = 0;
            HINTERNET r = WinHttpOpenRequest(con, L"GET", L"/echo", NULL, NULL, NULL, 0);
            BOOL ok = WinHttpSendRequest(r, L"Cookie: mine=1", (DWORD)-1, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && WinHttpReadData(r, out, sizeof out - 1, &n);
            out[ok ? n : 0] = 0;
            CHECK(ok && has_ck(out, "mine=1") && has_ck(out, "h=ip"), "own Cookie header sent '%s' gle=%lu", out, GetLastError());
            while (ok && n && WinHttpReadData(r, out, sizeof out, &n)) { }
            WinHttpCloseHandle(r);
        }
        a = accepted(sv2);
        CHECK(a == 1, "own Cookie header: %ld connections for 5 sequential requests", a);
        WinHttpCloseHandle(con);
    }

    if (inet) {   /* cookies the program sets, more than one libcurl handle takes as header lines (50) */
        for (int i = 0; i < 60; i++) { sprintf(ck, "m%02d=1", i); CHECK(i_set_cookie("http://127.0.0.1/", NULL, ck), "InternetSetCookie gle=%lu", GetLastError()); }
        fetch(&c, "127.0.0.1", sv->port, "/echo", out, sizeof out);
        for (int i = 0; i < 60; i++) { sprintf(ck, "m%02d=1", i); CHECK(has_ck(out, ck), "cookie %s missing in '%s'", ck, out); }
        CHECK(has_ck(out, "h=ip"), "server cookie lost '%s'", out);
        i_close(c.ses);
    } else WinHttpCloseHandle(c.ses);
}

static void run(BOOL inet, server_t *sv, server_t *sv2)
{
    const char *api = inet ? "WinINet" : "WinHTTP";
    client_t c = { 0 }, c2;
    c.inet = inet; c.port = sv->port; c.count = PER_THREAD;
    if (inet) c.ses = i_open("curl-share", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
    else {
        c.ses = WinHttpOpen(L"curl-share", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        c.con = c.ses ? WinHttpConnect(c.ses, L"127.0.0.1", ntohs(sv->port), 0) : NULL;
    }
    CHECK(c.ses && (inet || c.con), "%s session gle=%lu", api, GetLastError());
    if (!c.ses || (!inet && !c.con)) return;
    c2 = c; c2.port = sv2->port;
    if (!inet) c2.con = WinHttpConnect(c.ses, L"127.0.0.1", ntohs(sv2->port), 0);

    /* sequential requests to two servers in turn: one connection each, the cookie comes back */
    accepted(sv); accepted(sv2);
    InterlockedExchange(&sv->cookies, 0);
    for (int i = 0; i < 10; i++) { get(&c, FALSE); get(&c2, FALSE); }
    LONG a = accepted(sv), b = accepted(sv2);
    CHECK(a == 1 && b == 1, "%s keep-alive: %ld and %ld connections for 10 sequential requests each", api, a, b);
    CHECK(sv->cookies >= 9, "%s: cookie sent with %ld of 10 requests", api, sv->cookies);

    storm(&c);   /* the crash */
    a = accepted(sv);
    CHECK(a <= THREADS, "%s keep-alive: %ld new connections for %d threads", api, a, THREADS);

    c.mix = TRUE;   /* connections closed by the server while other threads reuse theirs */
    storm(&c);

    if (inet) { i_close(c.ses); return; }   /* WinINet's connections belong to the process */
    /* the session closes first, with transfers running and connections idle; then the requests */
    HINTERNET r[THREADS];
    for (int i = 0; i < THREADS; i++) {
        r[i] = WinHttpOpenRequest(c.con, L"GET", L"/stall", NULL, NULL, NULL, 0);
        CHECK(r[i] && WinHttpSendRequest(r[i], NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r[i], NULL), "stalled request gle=%lu", GetLastError());
    }
    WinHttpCloseHandle(c.con); WinHttpCloseHandle(c2.con); WinHttpCloseHandle(c.ses);
    for (int i = 0; i < THREADS; i++) if (r[i]) WinHttpCloseHandle(r[i]);
    for (int i = 0; i < 500 && (sv->open || sv2->open); i++) Sleep(10);
    CHECK(!sv->open && !sv2->open, "%ld + %ld connections open after the session closed", sv->open, sv2->open);
}

/* Bug: a request that went out and then failed (here: too many redirects) while WinHttpSendRequest was still busy
 * failed the send; the failure belongs to WinHttpReceiveResponse. The callback keeps it busy long enough. */
static void CALLBACK slow_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    if (status == WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER) Sleep(300);
}
static void send_then_fail(server_t *sv)
{
    HINTERNET ses = WinHttpOpen(L"curl-share", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"127.0.0.1", ntohs(sv->port), 0) : NULL;
    HINTERNET r = con ? WinHttpOpenRequest(con, L"GET", L"/loop", NULL, NULL, NULL, 0) : NULL;
    DWORD max = 1;
    CHECK(r && WinHttpSetOption(r, WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS, &max, sizeof max), "max redirects gle=%lu", GetLastError());
    CHECK(WinHttpSetStatusCallback(r, slow_cb, WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER, 0) != WINHTTP_INVALID_STATUS_CALLBACK, "callback gle=%lu", GetLastError());
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "send of a redirect loop gle=%lu", GetLastError());
    CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_REDIRECT_FAILED, "redirect loop: response gle=%lu", GetLastError());
    WinHttpCloseHandle(r); WinHttpCloseHandle(con); WinHttpCloseHandle(ses);
}

int main(void)
{
    WSADATA w;
    server_t sv[2];
    HANDLE t[2];
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(!WSAStartup(MAKEWORD(2, 2), &w), "WSAStartup");
    for (int i = 0; i < 2; i++) {
        int e = server_listen(&sv[i]);
        if (e == WSAENETUNREACH || e == WSAEADDRNOTAVAIL) {
            printf("SKIPPED (loopback unavailable, wsa=%d)\nTEST_HTTP_CURL_SHARE_MT_1440 OK\n", e);
            return 0;
        }
        CHECK(!e, "loopback listener wsa=%d", e);
        if (e) return 1;
        t[i] = CreateThread(NULL, 0, accept_proc, &sv[i], 0, NULL);
        CHECK(t[i], "CreateThread accept");
    }
    sv[0].peer = sv[1].port; sv[1].peer = sv[0].port;
    HMODULE m = LoadLibraryA("wininet.dll");
    i_open = (void *)GetProcAddress(m, "InternetOpenA");
    i_open_url = (void *)GetProcAddress(m, "InternetOpenUrlA");
    i_read = (void *)GetProcAddress(m, "InternetReadFile");
    i_close = (void *)GetProcAddress(m, "InternetCloseHandle");
    i_set_cookie = (void *)GetProcAddress(m, "InternetSetCookieA");
    i_get_cookie = (void *)GetProcAddress(m, "InternetGetCookieA");
    held_in = CreateEventW(NULL, FALSE, FALSE, NULL); held_go = CreateEventW(NULL, FALSE, FALSE, NULL);

    run(FALSE, &sv[0], &sv[1]);
    cookies(FALSE, &sv[0], &sv[1]); cookie_domains(FALSE, &sv[0]);
    send_then_fail(&sv[0]);
    CHECK(i_open && i_open_url && i_read && i_close && i_set_cookie && i_get_cookie, "wininet exports");
    if (i_open && i_open_url && i_read && i_close && i_set_cookie && i_get_cookie) { run(TRUE, &sv[0], &sv[1]); cookies(TRUE, &sv[0], &sv[1]); cookie_domains(TRUE, &sv[0]); }

    for (int i = 0; i < 2; i++) {
        sv[i].stop = 1;
        CHECK(!poke(sv[i].port), "accept wake-up");
        CHECK(WaitForSingleObject(t[i], 10000) == WAIT_OBJECT_0, "accept thread did not stop");
    }
    if (fails) { printf("TEST_HTTP_CURL_SHARE_MT_1440: %ld failures\n", fails); return 1; }
    printf("TEST_HTTP_CURL_SHARE_MT_1440 OK\n");
    return 0;
}
