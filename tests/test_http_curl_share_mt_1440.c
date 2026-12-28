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
 * /held?<cookie> is /ck, but signals held_in and answers only after held_go; /long sets a cookie of LONG_CK bytes;
 * /big?<n>&<name>=<attributes> sets one with n bytes of value; /many?<n>&<name> sets <name>0= to <name><n-1>= ---- */
#define LONG_CK 4500
typedef struct { SOCKET lst; USHORT port, peer; volatile LONG stop, open, accepted, cookies; } server_t;
typedef struct { server_t *sv; SOCKET s; } conn_t;
static HANDLE held_in, held_go;

static DWORD WINAPI conn_proc(LPVOID p)
{
    conn_t c = *(conn_t *)p;
    char req[16384], resp[sizeof req + 256];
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
        char set[512] = "", to[64] = "";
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
            for (char *q = set; *q; q++) if (*q == '+') *q = ' '; else if (*q == '!') *q = '+';   /* '+' is a space, for dates, and '!' a '+' */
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
        if (!strncmp(req, "GET /long ", 10)) {
            int n = sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: big=");
            memset(resp + n, 'x', LONG_CK);
            n += LONG_CK + sprintf(resp + n + LONG_CK, "\r\n\r\n");
            have = 0;
            if (send(c.s, resp, n, 0) != n) break;
            continue;
        }
        BOOL big = !strncmp(req, "GET /big?", 9);
        if (big || !strncmp(req, "GET /many?", 10)) {
            char *q = strchr(req, '&');
            int cnt = atoi(strchr(req, '?') + 1), nl = (int)strcspn(++q, "= "), n = sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n");
            if (big) {
                n += sprintf(resp + n, "Set-Cookie: %.*s=", nl, q);
                memset(resp + n, 'x', cnt);
                n += cnt;
                n += sprintf(resp + n, "%.*s\r\n", (int)strcspn(q + nl + 1, " "), q + nl + 1);
            } else for (int i = 0; i < cnt; i++) n += sprintf(resp + n, "Set-Cookie: %.*s%d=1\r\n", nl, q, i);
            n += sprintf(resp + n, "\r\n");
            have = 0;
            if (send(c.s, resp, n, 0) != n) break;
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

typedef struct { HINTERNET ses, con; USHORT port; BOOL inet, mix, own; int count; } client_t;   /* own: fetch sends its own Cookie header */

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
        ok = (r = i_open_url(c->ses, url, c->own ? "Cookie: mine=1" : NULL, c->own ? (DWORD)-1 : 0, 0x84000000, 0)) != NULL;
        while (ok && got < cap - 1 && i_read(r, out + got, cap - 1 - got, &n) && n) got += n;
        if (r) i_close(r);
    } else {
        swprintf(wh, 32, L"%hs", host); swprintf(wp, 128, L"%hs", path);
        con = WinHttpConnect(c->ses, wh, ntohs(port), 0);
        r = con ? WinHttpOpenRequest(con, L"GET", wp, NULL, NULL, NULL, 0) : NULL;
        ok = r && WinHttpSendRequest(r, c->own ? L"Cookie: mine=1" : NULL, c->own ? (DWORD)-1 : 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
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
#define PAST "expires=Thu,+01+Jan+1970+00:00:01+GMT"   /* deletes in both libraries */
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
    fetch(c, ip, sv->port, "/ck?Sb=;path=/echo/b2;" PAST, out, sizeof out);
    release(&h);
    fetch(c, ip, sv->port, "/echo/b2/x", out, sizeof out);
    CHECK(!count_ck(out, "Sb="), "case b: a deleted cookie is back: '%s'", out);
    /* c: renewed meanwhile, and the request's own copy expires before the answer (real expiry, whole seconds) */
    char soon[128], later[128];
    if (c->inet) {
        strcpy(soon, "/ck?Sc=old2;path=/echo/c2;max-age=1");
        strcpy(later, "/ck?Sc=new2;path=/echo/c2;max-age=1000");
    } else {   /* WinHTTP ignores max-age: the same as dates */
        SYSTEMTIME t;
        ULARGE_INTEGER u;
        GetSystemTimeAsFileTime((FILETIME *)&u);
        u.QuadPart += 10000000;
        FileTimeToSystemTime((FILETIME *)&u, &t);
        static const char mon[][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        sprintf(soon, "/ck?Sc=old2;path=/echo/c2;expires=%02u+%s+%u+%02u:%02u:%02u+GMT", t.wDay, mon[t.wMonth - 1], t.wYear, t.wHour, t.wMinute, t.wSecond);
        strcpy(later, "/ck?Sc=new2;path=/echo/c2;expires=Fri,+01+Jan+2100+00:00:01+GMT");
    }
    fetch(c, ip, sv->port, soon, out, sizeof out);
    hold(&h, c, ip, sv->port, "/held?Sc=one;path=/echo/c1");
    fetch(c, ip, sv->port, later, out, sizeof out);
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
    /* the order of the answers counts, not of the requests; WinHTTP ignores max-age, so there the "deletion" sets
     * (win-26100-q1440 run5/sweep118, q1440.cookies.parallel.{WinINet,WinHTTP}.*). A negative max-age was not asked. */
    static const char *const gone[] = { PAST, "max-age=0", "max-age=-1" };
    for (int i = 0; i < (c->inet ? 3 : 2); i++)
        for (int before = 0; before < 2; before++) {
            int stays = i && !c->inet;
            char del[128], held[136];
            sprintf(del, "/ck?La=;path=/;%s", gone[i]);
            sprintf(held, "/held?%s", del + 4);
            /* delete_late.set_early */
            if (before) fetch(c, ip, sv->port, "/ck?La=old;path=/", out, sizeof out);
            hold(&h, c, ip, sv->port, held);
            fetch(c, ip, sv->port, "/ck?La=new;path=/", out, sizeof out);
            fetch(c, ip, sv->port, "/echo", out, sizeof out);
            CHECK(has_ck(out, "La=new"), "%s, before=%d: set early: '%s'", gone[i], before, out);
            release(&h);
            fetch(c, ip, sv->port, "/echo", out, sizeof out);
            CHECK(count_ck(out, "La=") == stays, "%s, before=%d: deleted late: '%s'", gone[i], before, out);
            /* set_late.delete_early */
            fetch(c, ip, sv->port, before ? "/ck?La=old;path=/" : "/ck?La=;path=/;" PAST, out, sizeof out);
            hold(&h, c, ip, sv->port, "/held?La=new;path=/");
            fetch(c, ip, sv->port, del, out, sizeof out);
            fetch(c, ip, sv->port, "/echo", out, sizeof out);
            CHECK(count_ck(out, "La=") == stays, "%s, before=%d: deleted early: '%s'", gone[i], before, out);
            release(&h);
            fetch(c, ip, sv->port, "/echo", out, sizeof out);
            CHECK(has_ck(out, "La=new") && count_ck(out, "La=") == 1, "%s, before=%d: set late: '%s'", gone[i], before, out);
            fetch(c, ip, sv->port, "/ck?La=;path=/;" PAST, out, sizeof out);
        }
    /* the same value again: the last answer wins over a deletion in between */
    fetch(c, ip, sv->port, "/ck?Se=1;path=/echo", out, sizeof out);
    hold(&h, c, ip, sv->port, "/held?Se=1;path=/echo");
    fetch(c, ip, sv->port, "/ck?Se=;path=/echo;" PAST, out, sizeof out);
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
    CHECK(has_ck(out, "all=1") && has_ck(out, "own=1"), "subdomain sent '%s'", out);   /* q1440.cookies.domain.*.header.no_attribute */
    fetch(&c, "t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "all=1") && !count_ck(out, "own="), "parent domain sent '%s'", out);
    fetch(&c, "xt1440.test", http, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "all=") && !count_ck(out, "own="), "other domain sent '%s'", out);
    fetch(&c, "a.t1440.test", http, "/ck?all=;domain=t1440.test;" PAST "&bad=1;domain=other.test", out, sizeof out);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "all=") && has_ck(out, "own=1"), "deleted by a sibling host, sent '%s'", out);
    /* a cookie of the host and one of the parent domain, same name: the held answer changes the first, another one the second */
    held_t h;
    fetch(&c, "www.t1440.test", http, "/ck?v=h1&v=d1;domain=t1440.test", out, sizeof out);
    hold(&h, &c, "www.t1440.test", http, "/held?v=h2");
    fetch(&c, "www.t1440.test", http, "/ck?v=d2;domain=t1440.test", out, sizeof out);
    release(&h);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "v=h2") && has_ck(out, "v=d2") && count_ck(out, "v=") == 2, "host and parent domain cookie: '%s'", out);
    /* deleting the host's cookie, which the held request did not know, leaves the parent domain's of that name */
    fetch(&c, "www.t1440.test", http, "/ck?u=dom;domain=t1440.test", out, sizeof out);
    hold(&h, &c, "www.t1440.test", http, "/held?u=;" PAST);
    fetch(&c, "www.t1440.test", http, "/ck?u=host", out, sizeof out);
    release(&h);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "u=dom") && count_ck(out, "u=") == 1, "host cookie deleted, parent domain cookie kept: '%s'", out);
    /* Bug: the host got both the old and the new cookie, if one answer was to a request with the program's own Cookie
     * header and the other was not */
    c.own = TRUE;
    fetch(&c, "www.t1440.test", http, "/ck?m=one", out, sizeof out);
    CHECK(has_ck(out, "mine=1"), "own Cookie header: '%s'", out);
    fetch(&c, "www.t1440.test", http, "/rel?r=1", out, sizeof out);
    CHECK(has_ck(out, "mine=1") && has_ck(out, "m=one") && has_ck(out, "r=1"), "own Cookie header after a redirect: '%s'", out);
    c.own = FALSE;
    fetch(&c, "a.www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "m=one") && has_ck(out, "r=1"), "subdomain after an own-header request: '%s'", out);
    fetch(&c, "www.t1440.test", http, "/ck?m=two", out, sizeof out);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "m=two") && count_ck(out, "m=") == 1, "cookie replaced: '%s'", out);
    c.own = TRUE;
    fetch(&c, "www.t1440.test", http, "/ck?m=;" PAST "&n=1;domain=t1440.test", out, sizeof out);
    hold(&h, &c, "www.t1440.test", http, "/held?r=;" PAST);
    fetch(&c, "www.t1440.test", http, "/ck?r=2", out, sizeof out);
    release(&h);
    fetch(&c, "www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "mine=1") && !count_ck(out, "m=") && !count_ck(out, "r="), "deleted by own-header requests: '%s'", out);
    fetch(&c, "a.www.t1440.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "n=1"), "domain cookie from an own-header request: '%s'", out);
    /* longer than libcurl's limit for a cookie, but not than Windows' (limits()): kept, in place of the short one, also
     * for a request with its own Cookie header */
    static char big[16384];
    fetch(&c, "long.t1440.test", http, "/ck?big=short", big, sizeof big);
    fetch(&c, "long.t1440.test", http, "/long", big, sizeof big);
    c.own = FALSE;
    fetch(&c, "long.t1440.test", http, "/echo", big, sizeof big);
    const char *b = strstr(big, "big=");
    CHECK(count_ck(big, "big=") == 1 && b && strspn(b + 4, "x") == LONG_CK, "long cookie of %d bytes, %d of that name", b ? (int)strspn(b + 4, "x") : -1, count_ck(big, "big="));
    fetch(&c, "other.test", http, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "bad="), "cookie set for another domain '%s'", out);
    /* the Domain forms, set on www.x<i>.test: sent to www, a.www, the domain, b (run5/sweep118 q1440.cookies.domain.*.header.*,
     * and .InternetSetCookie.data_only.*) */
    static const struct { const char *attr; int sent[2][4]; BOOL ok; } form[] = {   /* sent: WinHTTP, WinINet; %d is <i> */
        { "", { { 1, 1, 0, 0 }, { 1, 1, 0, 0 } }, 1 },
        { ";domain=www.x%d.test", { { 1, 1, 0, 0 }, { 1, 1, 0, 0 } }, 1 },
        { ";domain=.www.x%d.test", { { 1, 1, 0, 0 }, { 1, 1, 0, 0 } }, 1 },
        { ";domain=x%d.test", { { 1, 1, 1, 1 }, { 1, 1, 1, 1 } }, 1 },
        { ";domain=.x%d.test", { { 1, 1, 1, 1 }, { 1, 1, 1, 1 } }, 1 },
        { ";domain=a.www.x%d.test", { { 0, 0, 0, 0 }, { 0, 0, 0, 0 } }, 0 },
        { ";domain=", { { 1, 1, 0, 0 }, { 0, 0, 0, 0 } }, 0 },
        { ";path=/", { { 1, 1, 0, 0 }, { 1, 1, 0, 0 } }, 1 },
    };
    static const char *const sub[] = { "www.", "a.www.", "", "b." };
    for (int api = 0; api <= inet; api++)
        for (int own = 0; own < 2 - api; own++)
            for (int i = 0; i < 8; i++) {
                int dom = i + 10 * own + 20 * api;
                char attr[64], path[96], host[64];
                sprintf(attr, form[i].attr, dom);
                sprintf(host, "www.x%d.test", dom);
                if (api) {
                    sprintf(path, "http://%s/", host);
                    char data[80];
                    sprintf(data, "f=1%s", attr);
                    SetLastError(0);
                    BOOL ok = i_set_cookie(path, NULL, data);
                    CHECK(ok == form[i].ok && (ok || GetLastError() == ERROR_INVALID_PARAMETER), "InternetSetCookie '%s': %d gle=%lu", data, ok, GetLastError());
                } else {
                    sprintf(path, "/ck?f=1%s", attr);
                    c.own = own;
                    fetch(&c, host, http, path, out, sizeof out);
                    c.own = FALSE;
                }
                for (int k = 0; k < 4; k++) {
                    sprintf(host, "%sx%d.test", sub[k], dom);
                    fetch(&c, host, http, "/echo", out, sizeof out);
                    CHECK(count_ck(out, "f=") == form[i].sent[inet][k], "'f=1%s' api=%d own=%d on %s: '%s'", attr, api, own, host, out);
                }
            }
    /* a host without a dot, also named in Domain (as libcurl did, not recorded); a Secure cookie is not sent over http */
    fetch(&c, "intranet", http, "/ck?i1=1&i2=1;domain=intranet&i3=1;secure", out, sizeof out);
    fetch(&c, "intranet", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "i1=1") && has_ck(out, "i2=1") && !count_ck(out, "i3="), "host without a dot: '%s'", out);
    if (inet) i_close(c.ses); else WinHttpCloseHandle(c.ses);
}

/* Bug: a server could set a cookie for a public suffix, that is for the sites of others. Recorded for the list
 * (win-26100-q1440 run8/sweep124 q1440.suffix.{WinHTTP,WinINet}.header.*, .InternetSetCookieA.*): WinHTTP has no private
 * suffixes. TITANIA_TEST_NO_PSL stands for a libcurl without a list: the short built-in rule. */
static void suffixes(BOOL inet, server_t *sv, BOOL psl)
{
    static const struct { const char *host, *domain, *other; int sent[2][2][2]; } row[] = {   /* [WinINet][psl]: to host, to other */
        { "user.github.io", ";domain=github.io", "other.github.io", { { { 1, 1 }, { 1, 1 } }, { { 1, 1 }, { 0, 0 } } } },
        { "www.example.co.uk", ";domain=co.uk", "www.other.co.uk", { { { 0, 0 }, { 0, 0 } }, { { 0, 0 }, { 0, 0 } } } },
        { "www.example.co.uk", ";domain=example.co.uk", "b.example.co.uk", { { { 1, 1 }, { 1, 1 } }, { { 1, 1 }, { 1, 1 } } } },
        { "github.io", ";domain=github.io", "user.github.io", { { { 1, 1 }, { 1, 1 } }, { { 1, 1 }, { 0, 0 } } } },
        { "github.io", "", "user.github.io", { { { 1, 1 }, { 1, 1 } }, { { 1, 1 }, { 1, 0 } } } },
        { "co.uk", ";domain=co.uk", "example.co.uk", { { { 1, 0 }, { 1, 0 } }, { { 0, 0 }, { 0, 0 } } } },
        { "co.uk", "", "example.co.uk", { { { 1, 0 }, { 1, 0 } }, { { 1, 0 }, { 1, 0 } } } },
        { "a.b.kawasaki.jp", ";domain=b.kawasaki.jp", "c.b.kawasaki.jp", { { { 1, 1 }, { 1, 1 } }, { { 1, 1 }, { 0, 0 } } } },
        { "www.city.kawasaki.jp", ";domain=city.kawasaki.jp", "a.city.kawasaki.jp", { { { 1, 1 }, { 1, 1 } }, { { 1, 1 }, { 1, 1 } } } },
        { "a.b.ck", ";domain=b.ck", "c.b.ck", { { { 1, 1 }, { 0, 0 } }, { { 1, 1 }, { 0, 0 } } } },
        { "10.0.0.1", ";domain=0.0.1", "9.0.0.1", { { { 0, 0 }, { 0, 0 } }, { { 0, 0 }, { 0, 0 } } } },   /* not recorded */
    };
    char out[4096], pa[32], path[96], ck[16];
    WCHAR pw[32];
    client_t c = { 0 };
    const USHORT http = htons(80);
    c.inet = inet;
    sprintf(pa, "127.0.0.1:%u", ntohs(sv->port)); swprintf(pw, 32, L"%hs", pa);
    c.ses = inet ? i_open("curl-share", 3, pa, NULL, 0) : WinHttpOpen(L"curl-share", WINHTTP_ACCESS_TYPE_NAMED_PROXY, pw, NULL, 0);
    CHECK(c.ses, "proxy session gle=%lu", GetLastError());
    if (!c.ses) return;
    for (int own = 0; own < 2; own++)
        for (int i = 0; i < (int)(sizeof row / sizeof *row); i++) {
            sprintf(ck, "s%d%c=", own, 'a' + i);
            for (int v = 1; v < 3; v++) {   /* set, then changed */
                sprintf(path, "/ck?%s%d%s", ck, v, row[i].domain);
                c.own = own;
                fetch(&c, row[i].host, http, path, out, sizeof out);
                c.own = FALSE;
                for (int k = 0; k < 2; k++) {
                    char want[20];
                    sprintf(want, "%s%d", ck, v);
                    fetch(&c, k ? row[i].other : row[i].host, http, "/echo", out, sizeof out);
                    CHECK(count_ck(out, ck) == row[i].sent[inet][psl][k] && has_ck(out, want) == row[i].sent[inet][psl][k],
                          "list=%d (1 needs a libcurl with libpsl) own=%d %s '%s' sent to %s: '%s'", psl, own, row[i].host, row[i].domain, k ? row[i].other : row[i].host, out);
                }
            }
        }
    if (inet) {   /* the program's own cookies go by the same rules */
        for (int i = 0; i < (int)(sizeof row / sizeof *row); i++) {
            char data[64];
            sprintf(path, "http://%s/", row[i].host); sprintf(data, "p%c=1%s", 'a' + i, row[i].domain);
            SetLastError(0);
            BOOL ok = i_set_cookie(path, NULL, data);
            DWORD e = GetLastError();
            CHECK(ok == row[i].sent[1][psl][0] && e == (ok ? 0 : ERROR_INVALID_PARAMETER), "InternetSetCookie %s '%s': %d gle=%lu", path, data, ok, e);
            sprintf(data, "p%c=", 'a' + i);
            for (int k = 0; k < 2; k++) {
                fetch(&c, k ? row[i].other : row[i].host, http, "/echo", out, sizeof out);
                CHECK(count_ck(out, data) == row[i].sent[1][psl][k], "InternetSetCookie %s, sent to %s: '%s'", path, k ? row[i].other : row[i].host, out);
            }
        }
        CHECK(!i_set_cookie("http://www.example.co.uk/", NULL, "i1=1;domain=co.uk") && GetLastError() == ERROR_INVALID_PARAMETER, "InternetSetCookie co.uk gle=%lu", GetLastError());
        CHECK(i_set_cookie("http://www.example.co.uk/", NULL, "i2=1;domain=example.co.uk"), "InternetSetCookie example.co.uk gle=%lu", GetLastError());
        /* one cookie, whether the program or the server set it */
        CHECK(i_set_cookie("http://github.io/", NULL, "tw=1"), "InternetSetCookie github.io gle=%lu", GetLastError());
        fetch(&c, "github.io", http, "/ck?tw=2", out, sizeof out);
        fetch(&c, "github.io", http, "/echo", out, sizeof out);
        CHECK(has_ck(out, "tw=2") && count_ck(out, "tw=") == 1, "set by the server after the program: '%s'", out);
        CHECK(i_set_cookie("http://github.io/", NULL, "tw=3"), "InternetSetCookie github.io gle=%lu", GetLastError());
        fetch(&c, "github.io", http, "/echo", out, sizeof out);
        CHECK(has_ck(out, "tw=3") && count_ck(out, "tw=") == 1, "set by the program after the server: '%s'", out);
        CHECK(i_set_cookie("http://github.io/echo/d/x", NULL, "tp=1"), "InternetSetCookie github.io/echo/d gle=%lu", GetLastError());
        fetch(&c, "github.io", http, "/ck?tp=2;path=/echo/d/", out, sizeof out);
        fetch(&c, "github.io", http, "/echo/d/y", out, sizeof out);
        CHECK(has_ck(out, "tp=2") && count_ck(out, "tp=") == 1, "the same in a directory: '%s'", out);
    }
    if (inet) i_close(c.ses); else WinHttpCloseHandle(c.ses);
}

/* which of <name>0= to <name><n-1>= are in `out`, as ranges: "0-0,11-59" */
static const char *which(const char *out, const char *name, int n)
{
    static char r[256];
    int from = -1;
    r[0] = 0;
    for (int i = 0; i <= n; i++) {
        char k[24];
        sprintf(k, "%s%d=1", name, i);
        if (i < n && has_ck(out, k)) { if (from < 0) from = i; continue; }
        if (from >= 0 && strlen(r) < 200) sprintf(r + strlen(r), "%s%d-%d", *r ? "," : "", from, i - 1);
        from = -1;
    }
    return r;
}

/* Bug: cookies over 3800 bytes went around the checks, and one that was refused deleted the good one. The limits, recorded:
 * win-26100-q1440 run8/sweep126 q1440.{length,lines,perhost,secure}.*, sweep124 q1440.{age,secure}.* */
static void limits(BOOL inet, server_t *sv)
{
    static char out[16384], data[12288];
    char pa[32], path[128], host[48];
    WCHAR pw[32];
    client_t c = { 0 };
    const USHORT http = htons(80);
    c.inet = inet;
    sprintf(pa, "127.0.0.1:%u", ntohs(sv->port)); swprintf(pw, 32, L"%hs", pa);
    c.ses = inet ? i_open("curl-share", 3, pa, NULL, 0) : WinHttpOpen(L"curl-share", WINHTTP_ACCESS_TYPE_NAMED_PROXY, pw, NULL, 0);
    CHECK(c.ses, "proxy session gle=%lu", GetLastError());
    if (!c.ses) return;
    /* size: name and value; a cookie that is too long leaves the old one alone */
    static const struct { int size, sent[2]; } len[] = {   /* sent: WinHTTP, WinINet; -1: the old one */
        { 3900, { 3900, 3900 } }, { 4096, { 4096, 4096 } }, { 4097, { 4097, 4097 } }, { 5117, { 5112, 5117 } }, { 5118, { 5112, -1 } }, { 5119, { 5112, -1 } }, { 5120, { -1, -1 } }, { 10000, { -1, -1 } } };
    for (int own = 0; own < 2; own++)
        for (int i = 0; i < (int)(sizeof len / sizeof *len); i++) {
            sprintf(host, "l%d%d.test", own, i);
            fetch(&c, host, http, "/ck?qq=old", out, sizeof out);
            sprintf(path, "/big?%d&qq=", len[i].size - 2);
            c.own = own;
            fetch(&c, host, http, path, out, sizeof out);
            c.own = FALSE;
            fetch(&c, host, http, "/echo", out, sizeof out);
            const char *q = strstr(out, "qq=x");
            CHECK(count_ck(out, "qq=") == 1 && (len[i].sent[inet] < 0 ? has_ck(out, "qq=old") : q && strspn(q + 3, "x") + 2 == (size_t)len[i].sent[inet]),
                  "own=%d a cookie of %d bytes: '%.20s' %d bytes", own, len[i].size, out, q ? (int)strspn(q + 3, "x") + 2 : -1);
        }
    if (inet) {
        static const struct { int size; BOOL ok; } prog[] = { { 4097, 1 }, { 5000, 1 }, { 5117, 0 }, { 5118, 0 }, { 10000, 0 } };
        for (int i = 0; i < 5; i++) {
            strcpy(data, "qq="); memset(data + 3, 'y', prog[i].size - 2); data[prog[i].size + 1] = 0;
            SetLastError(0);
            BOOL ok = i_set_cookie("http://lp.test/", NULL, data);
            CHECK(ok == prog[i].ok && GetLastError() == (ok ? 0 : ERROR_INSUFFICIENT_BUFFER), "InternetSetCookie of %d bytes: %d gle=%lu", prog[i].size, ok, GetLastError());
        }
        for (int n = 4097; n <= 10000; n += 5903) {
            strcpy(data, "qa=1; x="); memset(data + 8, 'y', n); data[8 + n] = 0;
            SetLastError(0);
            BOOL ok = i_set_cookie("http://lp.test/", NULL, data);
            CHECK(ok == (n == 4097) && GetLastError() == (ok ? 0 : ERROR_INSUFFICIENT_BUFFER), "InternetSetCookie, attribute of %d bytes: %d gle=%lu", n, ok, GetLastError());
        }
    }
    /* __Host- and __Secure- mean nothing, short or long; Secure is kept over plain http, for https */
    for (int own = 0; own < 2; own++) {
        sprintf(host, "www.p%d.test", own);
        sprintf(path, "/ck?__Host-a=1&__Host-b=1;path=/;domain=p%d.test&__Secure-c=1&__Host-d=1;secure;path=/&se=1;secure", own);
        c.own = own;
        fetch(&c, host, http, path, out, sizeof out);
        fetch(&c, host, http, "/big?3900&__Host-l=", out, sizeof out);
        fetch(&c, host, http, "/big?3900&sl=;secure", out, sizeof out);
        c.own = FALSE;
        fetch(&c, host, http, "/echo", out, sizeof out);
        CHECK(has_ck(out, "__Host-a=1") && has_ck(out, "__Host-b=1") && has_ck(out, "__Secure-c=1") && count_ck(out, "__Host-l=x") == 1 &&
              !count_ck(out, "__Host-d=") && !count_ck(out, "se=") && !count_ck(out, "sl="), "own=%d prefixes and Secure over http: '%.120s'", own, out);
        if (inet) {
            DWORD n = sizeof out;
            sprintf(path, "https://%s/", host);
            CHECK(i_get_cookie(path, NULL, out, &n) && has_ck(out, "__Host-d=1") && has_ck(out, "se=1") && count_ck(out, "sl=x") == 1, "own=%d Secure ones for https: '%.120s'", own, out);
        }
    }
    if (inet) {   /* q1440.secure.*.same_name.*: a Secure cookie, then another over plain http, by a server or the program */
        static const struct { const char *second, *https[2], *http; } sec[] = {
            { "s=plain", { "s=plain", NULL }, "s=plain" },
            { "s=plain;path=/echo", { "s=safe", NULL }, "s=plain" },   /* InternetGetCookie goes by the directory */
            { "s=plain;domain=s2%d.test", { "s=safe", "s=plain" }, "s=plain" },
            { "s=;" PAST, { NULL, NULL }, NULL },
            { "s=plain;secure", { "s=plain", NULL }, NULL },
        };
        for (int api = 0; api < 2; api++)
            for (int i = 0; i < 5; i++) {
                char sec_url[64];
                DWORD n = sizeof out;
                sprintf(host, "www.s%d%d.test", i, api);
                sprintf(sec_url, "https://%s/echo", host);
                CHECK(i_set_cookie(sec_url, NULL, "s=safe; path=/; secure"), "InternetSetCookie %s gle=%lu", sec_url, GetLastError());
                sprintf(path, "/ck?"); sprintf(path + 4, sec[i].second, api);
                if (api) {
                    for (char *q = path; (q = strchr(q, '+')); ) *q = ' ';
                    sprintf(sec_url, "http://%s/echo", host);
                    CHECK(i_set_cookie(sec_url, NULL, path + 4), "InternetSetCookie '%s' gle=%lu", path + 4, GetLastError());
                    sprintf(sec_url, "https://%s/echo", host);
                } else fetch(&c, host, http, path, out, sizeof out);
                *out = 0;
                i_get_cookie(sec_url, NULL, out, &n);
                int want = !!sec[i].https[0] + !!sec[i].https[1];
                CHECK(count_ck(out, "s=") == want && (!sec[i].https[0] || has_ck(out, sec[i].https[0])) && (!sec[i].https[1] || has_ck(out, sec[i].https[1])),
                      "api=%d '%s' after a Secure one, for https: '%s'", api, sec[i].second, out);
                fetch(&c, host, http, "/echo", out, sizeof out);
                CHECK(count_ck(out, "s=") == !!sec[i].http && (!sec[i].http || has_ck(out, sec[i].http)), "api=%d '%s' after a Secure one, for http: '%s'", api, sec[i].second, out);
            }
    }
    /* no limit per answer, but 180 (WinINet) or 50 cookies of a domain: the one set the longest ago goes */
    static const struct { int n; const char *kept[2]; } many[] = {
        { 50, { "0-49", "0-49" } }, { 51, { "1-50", "0-50" } }, { 60, { "10-59", "0-59" } }, { 180, { "130-179", "0-179" } }, { 181, { "131-180", "1-180" } }, { 400, { "350-399", "220-399" } } };
    for (int i = 0; i < (int)(sizeof many / sizeof *many); i++) {
        sprintf(host, "n%d.test", i);
        sprintf(path, "/many?%d&q", many[i].n);
        fetch(&c, host, http, path, out, sizeof out);
        fetch(&c, host, http, "/echo", out, sizeof out);
        CHECK(!strcmp(which(out, "q", many[i].n), many[i].kept[inet]), "%d cookies in one answer: kept %s, want %s", many[i].n, which(out, "q", many[i].n), many[i].kept[inet]);
        fetch(&c, host, http, "/rel?z=1", out, sizeof out);   /* all of them after a redirect too, and one more in place of the oldest */
        char want[32]; int a, b;
        sscanf(many[i].kept[inet], "%d-%d", &a, &b);
        sprintf(want, "%d-%d", a + (b - a + 1 == (inet ? 180 : 50)), b);
        CHECK(has_ck(out, "z=1") && !strcmp(which(out, "q", many[i].n), want), "one more after %d: kept %s, want %s", many[i].n, which(out, "q", many[i].n), want);
    }
    fetch(&c, "a.nd.test", http, "/many?20&d", out, sizeof out);   /* q0 set again counts as new */
    fetch(&c, "a.nd.test", http, "/ck?d0=1", out, sizeof out);
    sprintf(path, "/many?%d&e", inet ? 161 : 31);
    fetch(&c, "a.nd.test", http, path, out, sizeof out);
    fetch(&c, "a.nd.test", http, "/echo", out, sizeof out);
    CHECK(!strcmp(which(out, "d", 20), "0-0,2-19") && count_ck(out, "e") == (inet ? 161 : 31), "set again: kept %s", which(out, "d", 20));
    /* Max-Age: '-' gone, '+' kept; a server's cookie by WinHTTP, by WinINet, the program's */
    static const struct { const char *attr, *kept; } age[] = {
        { "max-age=0", "+--" }, { "max-age=-1", "+--" }, { "Max-Age=-100000", "+--" }, { "max-age=1000", "+++" }, { "max-age=", "+++" }, { "max-age", "+++" }, { "max-age=abc", "+++" },
        { "max-age=1x", "+++" }, { "max-age=\"0\"", "+++" }, { "max-age=\"-1\"", "+++" }, { "max-age= -1", "+--" }, { "max-age=+0", "++-" }, { "max-age=99999999999999999999", "++-" },
        { "max-age=-99999999999999999999", "++-" }, { "max-age=1000; expires=Thu, 01-Jan-1998 00:00:00 GMT", "-+-" }, { "expires=Thu, 01-Jan-1998 00:00:00 GMT; max-age=1000", "-+-" },
        { "max-age=-1; expires=Fri, 01-Jan-2038 00:00:00 GMT", "+--" }, { "expires=Fri, 01-Jan-2038 00:00:00 GMT; max-age=-1", "+--" }, { "max-age=0; expires=Fri, 01-Jan-2038 00:00:00 GMT", "+--" },
        { "expires=Thu, 01-Jan-1998 00:00:00 GMT", "---" }, { "max-age=-1; max-age=1000", "++-" }, { "max-age=1000; max-age=-1", "+--" } };
    for (int api = 0; api <= inet; api++)
        for (int i = 0; i < (int)(sizeof age / sizeof *age); i++) {
            sprintf(host, "g%d%c.test", api, 'a' + i);
            fetch(&c, host, http, "/ck?a=old", out, sizeof out);
            if (api) {
                sprintf(path, "http://%s/", host); sprintf(data, "a=new; %s", age[i].attr);
                CHECK(i_set_cookie(path, NULL, data), "InternetSetCookie '%s' gle=%lu", data, GetLastError());
            } else {
                strcpy(path, "/ck?a=new;"); strcat(path, age[i].attr);
                for (char *q = path; *q; q++) if (*q == '+') *q = '!'; else if (*q == ' ') *q = '+';
                fetch(&c, host, http, path, out, sizeof out);
            }
            fetch(&c, host, http, "/echo", out, sizeof out);
            char want = age[i].kept[api ? 2 : inet];
            CHECK(count_ck(out, "a=") == (want == '+') && has_ck(out, "a=new") == (want == '+'), "api=%d '%s': '%s', want %c", api, age[i].attr, out, want);
        }
    /* attributes, not recorded: an empty Expires is none, any foreign Domain refuses, a path without '/' is "/" */
    fetch(&c, "www.p5.test", http, "/ck?e3=old;domain=p5.test&e2=1;expires=&e3=1;domain=other.test;domain=p5.test&e4=1;domain=.&e5=1;path=nonsense", out, sizeof out);
    fetch(&c, "www.p5.test", http, "/echo", out, sizeof out);
    CHECK(has_ck(out, "e2=1") && has_ck(out, "e3=old") && count_ck(out, "e3=") == 1 && !count_ck(out, "e4=") && has_ck(out, "e5=1"), "odd attributes: '%s'", out);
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
    fetch(&c, "localhost", sv->port, "/rel?r=;" PAST, out, sizeof out);
    CHECK(!count_ck(out, "r=") && has_ck(out, "h=name"), "deleting redirect sent '%s'", out);
    fetch(&c, "localhost", sv->port, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "r=") && has_ck(out, "h=name"), "after deleting '%s'", out);
    /* one response sets a cookie and deletes it again */
    fetch(&c, "localhost", sv->port, "/ck?q=1&q=;" PAST, out, sizeof out);
    fetch(&c, "localhost", sv->port, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "q=") && has_ck(out, "h=name"), "set and deleted in one response '%s'", out);
    /* Path */
    fetch(&c, "127.0.0.1", sv->port, "/ck?p=1;path=/echo/sub", out, sizeof out);
    fetch(&c, "127.0.0.1", sv->port, "/echo", out, sizeof out);
    CHECK(!count_ck(out, "p="), "cookie of another path sent '%s'", out);
    fetch(&c, "127.0.0.1", sv->port, "/echo/sub/x", out, sizeof out);
    CHECK(has_ck(out, "p=1") && has_ck(out, "h=ip"), "cookie of this path not sent '%s'", out);

    /* The host as libcurl writes it; Secure and __Host- cookies from this machine are kept */
    fetch(&c, "127.1", sv->port, "/ck?sh=1;" "expires=Fri,+01+Jan+2100+00:00:01+GMT", out, sizeof out);
    fetch(&c, "127.0.0.1", sv->port, "/echo", out, sizeof out);
    CHECK(has_ck(out, "sh=1"), "set on 127.1, sent to 127.0.0.1: '%s'", out);
    fetch(&c, "127.1", sv->port, "/echo", out, sizeof out);
    CHECK(has_ck(out, "sh=1"), "set on 127.1, sent to 127.1: '%s'", out);
    fetch(&c, "127.0.0.1", sv->port, "/ck?sc=1;secure;path=/&__Host-k=1;secure;path=/", out, sizeof out);
    if (inet) {
        DWORD n = sizeof out;
        CHECK(i_get_cookie("https://127.0.0.1/", NULL, out, &n) && has_ck(out, "sc=1") && has_ck(out, "__Host-k=1"), "Secure cookies: '%s'", out);
    }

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

    /* our own Cookie line has the order of libcurl's, which sends them after a redirect to another origin */
    fetch(&c, "127.0.0.1", sv->port, "/ck?o1=1&oo2=1&o3=1&o4=1;path=/echo&oo5=1;path=/echo&o1=2&o6=1;path=/ec&o7=1;path=/echo/", out, sizeof out);
    char hop[sizeof out];
    fetch(&c, "127.0.0.1", sv2->port, "/echo", out, sizeof out);
    fetch(&c, "localhost", sv->port, "/hop?r=3;" PAST, hop, sizeof hop);
    CHECK(count_ck(out, "o") == 6 && !strcmp(out, hop), "our order '%s', libcurl's '%s'", out, hop);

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

int main(int argc, char **argv)   /* "all" (default), "winhttp", "wininet", or "nopsl" (under TITANIA_TEST_NO_PSL) */
{
    WSADATA w;
    server_t sv[2];
    HANDLE t[2];
    const char *mode = argc > 1 ? argv[1] : "all";
    BOOL nopsl = !strcmp(mode, "nopsl");
    BOOL do_http = nopsl || !strcmp(mode, "all") || !strcmp(mode, "winhttp");
    BOOL do_inet = nopsl || !strcmp(mode, "all") || !strcmp(mode, "wininet");
    CHECK(do_http || do_inet, "unknown mode: %s", mode);
    if (!do_http && !do_inet) return 1;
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
    held_in = CreateEventW(NULL, FALSE, FALSE, NULL); held_go = CreateEventW(NULL, FALSE, FALSE, NULL);

    if (do_http) {
        if (!nopsl) {
            run(FALSE, &sv[0], &sv[1]);
            cookies(FALSE, &sv[0], &sv[1]); cookie_domains(FALSE, &sv[0]);
            send_then_fail(&sv[0]);
            limits(FALSE, &sv[0]);
        }
        suffixes(FALSE, &sv[0], !nopsl);
    }
    if (do_inet) {
        HMODULE m = LoadLibraryA("wininet.dll");
        i_open = (void *)GetProcAddress(m, "InternetOpenA");
        i_open_url = (void *)GetProcAddress(m, "InternetOpenUrlA");
        i_read = (void *)GetProcAddress(m, "InternetReadFile");
        i_close = (void *)GetProcAddress(m, "InternetCloseHandle");
        i_set_cookie = (void *)GetProcAddress(m, "InternetSetCookieA");
        i_get_cookie = (void *)GetProcAddress(m, "InternetGetCookieA");
        CHECK(i_open && i_open_url && i_read && i_close && i_set_cookie && i_get_cookie, "wininet exports");
        if (i_open && i_open_url && i_read && i_close && i_set_cookie && i_get_cookie) {
            if (!nopsl) { run(TRUE, &sv[0], &sv[1]); cookies(TRUE, &sv[0], &sv[1]); cookie_domains(TRUE, &sv[0]); limits(TRUE, &sv[0]); }
            suffixes(TRUE, &sv[0], !nopsl);
        }
    }

    for (int i = 0; i < 2; i++) {
        sv[i].stop = 1;
        CHECK(!poke(sv[i].port), "accept wake-up");
        CHECK(WaitForSingleObject(t[i], 10000) == WAIT_OBJECT_0, "accept thread did not stop");
    }
    if (fails) { printf("TEST_HTTP_CURL_SHARE_MT_1440: %ld failures\n", fails); return 1; }
    printf("TEST_HTTP_CURL_SHARE_MT_1440 OK\n");
    return 0;
}
