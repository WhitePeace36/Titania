/*
 * usage: test_wininet_1440 [PART]...
 * Wave 1440, WinINet and WinHTTP as launchers and updaters use them, against servers inside this program on 127.0.0.1:
 *   credentials  SNU-1: name and password set with InternetSetOption after a 401 or 407 are sent, never to another server
 *   verbs        HC-3: a verb with a line break is refused, a referrer with one is not
 *                (q1440.winhttp.OpenRequest.verb_CRLF, .verb_blank, .verb_trailing_CRLF, .referrer_CRLF, .referrer_LF);
 *                W19-114, WNET-10: the verbs of q1440.verbs.*
 *   proxies      SNU-2: a proxy set after InternetOpen is used, on the session and for the process; WNET-4 to 8: its exceptions,
 *                flags that switch it off, a named connection, a handle that is no session, a list without the scheme
 *   numbers      CONST-4: INTERNET_PER_CONN_* 6 to 10 as in wininet.h
 *   ended        WS-29, LOCK-11: a thread ended inside a transfer, then the handle is closed
 *   features     W19-42: WINHTTP_OPTION_ENABLE_FEATURE (q1440.revoke.*.WinHTTP.option_79_*)
 *   cache        R5: deleting one cache entry costs the same with 40 and with 4000 entries
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

/* (winhttp.h and wininet.h do not go together) */
__declspec(dllimport) void *WINAPI WinHttpOpen(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
__declspec(dllimport) void *WINAPI WinHttpConnect(void *, const WCHAR *, WORD, DWORD);
__declspec(dllimport) void *WINAPI WinHttpOpenRequest(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpSendRequest(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
__declspec(dllimport) BOOL WINAPI WinHttpReceiveResponse(void *, void *);
__declspec(dllimport) BOOL WINAPI WinHttpSetOption(void *, DWORD, void *, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpCloseHandle(void *);
__declspec(dllimport) void *WINAPI WinHttpWebSocketCompleteUpgrade(void *, DWORD_PTR);
__declspec(dllimport) DWORD WINAPI WinHttpWebSocketSend(void *, DWORD, void *, DWORD);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define SECRET "Basic dXNlcjpodW50ZXIy"   /* user:hunter2 */

/* ---- servers ---- */
static HANDLE inside;   /* the call that this program is to be ended in has reached the server */
static void until_data(SOCKET c) { char b; if (recv(c, &b, 1, MSG_PEEK) == 1) SetEvent(inside); }
static WORD port, other, ftp;
static volatile LONG requests, proxied, at_other, secrets_at_other;
static char seen_auth[64], seen_proxy_auth[64], seen_body[64], seen_head[2048];
static SOCKET listener(WORD *p)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 16) && !getsockname(s, (struct sockaddr *)&a, &al), "listen");
    *p = ntohs(a.sin_port);
    return s;
}
static void header(const char *head, const char *name, char *out, size_t n)
{
    char key[64];
    sprintf(key, "\r\n%s: ", name);
    const char *a = strstr(head, key);
    *out = 0;
    if (a) { a += strlen(key); snprintf(out, n, "%.*s", (int)strcspn(a, "\r"), a); }
}
static void upgrade(SOCKET c, const char *head)
{
    char key[128], text[256], accept[64] = "";
    BYTE sha[20];
    DWORD n = sizeof sha, an = sizeof accept;
    HCRYPTPROV prov = 0; HCRYPTHASH h = 0;
    header(head, "Sec-WebSocket-Key", key, 80);
    strcat(key, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    CryptCreateHash(prov, CALG_SHA1, 0, 0, &h);
    CryptHashData(h, (BYTE *)key, (DWORD)strlen(key), 0);
    CryptGetHashParam(h, HP_HASHVAL, sha, &n, 0);
    CryptBinaryToStringA(sha, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, accept, &an);
    sprintf(text, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
    send(c, text, (int)strlen(text), 0);
}
static DWORD WINAPI one_client(void *p)
{
    SOCKET c = (SOCKET)p;
    char buf[4097] = "", out[512], *end = NULL;
    int n = 0, r;
    while (n < 4096 && !end && (r = recv(c, buf + n, 4096 - n, 0)) > 0) { n += r; buf[n] = 0; end = strstr(buf, "\r\n\r\n"); }
    if (!end) { closesocket(c); return 0; }
    char *len = strstr(buf, "\r\nContent-Length: ");
    int want = len ? atoi(len + 18) : 0;
    end += 4;
    while (buf + n - end < want && (r = recv(c, buf + n, 4096 - n, 0)) > 0) { n += r; buf[n] = 0; }
    snprintf(seen_body, sizeof seen_body, "%s", end);
    header(buf, "Authorization", seen_auth, sizeof seen_auth);
    header(buf, "Proxy-Authorization", seen_proxy_auth, sizeof seen_proxy_auth);
    snprintf(seen_head, sizeof seen_head, "%s", buf);
    InterlockedIncrement(&requests);
    char target[256] = "";
    sscanf(buf, "%*s %255s", target);
    if (!strncmp(target, "http://", 7)) InterlockedIncrement(&proxied);
    if (strstr(target, "/ws")) { upgrade(c, buf); until_data(c); Sleep(INFINITE); }
    else if (strstr(target, "/out")) sprintf(out, "HTTP/1.1 302 Found\r\nLocation: http://titania.invalid:%u/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", port);
    else if (strstr(target, "/go")) sprintf(out, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", other);
    else if (strstr(target, "/hang")) { static const char part[] = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfirst"; send(c, part, sizeof part - 1, 0); Sleep(INFINITE); }
    else if (strstr(target, "/ask-proxy")) strcpy(out, *seen_proxy_auth ? "" : "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    else if (strstr(target, "/ask") && !*seen_auth) strcpy(out, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    else if (strstr(target, "/ask-then-go")) sprintf(out, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/ask\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", other);
    else *out = 0;
    if (!*out) strcpy(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nin");
    send(c, out, (int)strlen(out), 0);
    shutdown(c, SD_SEND);
    while (recv(c, buf, sizeof buf, 0) > 0) ;
    closesocket(c);
    return 0;
}
static DWORD WINAPI http_server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, one_client, (void *)c, 0, NULL));
    return 0;
}
/* the server that a redirect leads to: asks for a name, too, and must not get one */
static DWORD WINAPI other_server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) {
        static const char no[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        char buf[4097] = "";
        int n = 0, r;
        while (n < 4096 && !strstr(buf, "\r\n\r\n") && (r = recv(c, buf + n, 4096 - n, 0)) > 0) { n += r; buf[n] = 0; }
        InterlockedIncrement(&at_other);
        if (strstr(buf, "uthorization")) InterlockedIncrement(&secrets_at_other);
        send(c, no, sizeof no - 1, 0);
        closesocket(c);
    }
    return 0;
}
/* takes a login, opens data connections and never says or reads anything on them; PWD is answered only once. An upload is read and
 * confirmed after drain is set: closing its file waits for that answer */
static HANDLE drain;
static DWORD WINAPI ftp_client(void *p)
{
    SOCKET c = (SOCKET)p;
    WORD dp;
    SOCKET data = listener(&dp);
    char line[256], out[128];
    int pwd = 0;
    send(c, "220 ready\r\n", 11, 0);
    for (;;) {
        int n = 0;
        while (n < 255 && recv(c, line + n, 1, 0) == 1 && line[n++] != '\n') ;
        if (!n) break;
        line[n] = 0;
        const char *a = "200 ok\r\n";
        if (!strncmp(line, "USER", 4)) a = "331 password\r\n";
        else if (!strncmp(line, "PASS", 4)) a = "230 in\r\n";
        else if (!strncmp(line, "PWD", 3)) { a = "257 \"/\"\r\n"; if (pwd++) { SetEvent(inside); continue; } }
        else if (!strncmp(line, "PASV", 4)) { sprintf(out, "227 passive (127,0,0,1,%u,%u)\r\n", dp >> 8, dp & 255); a = out; }
        else if (!strncmp(line, "RETR", 4) || !strncmp(line, "STOR", 4)) a = "150 here\r\n";
        send(c, a, (int)strlen(a), 0);
        if (!strncmp(line, "RETR quota", 10)) {
            SOCKET d = accept(data, NULL, NULL);
            send(d, "all of it", 9, 0);
            closesocket(d);
            send(c, "226 sent\r\n", 10, 0);
        }
        if (!strncmp(line, "STOR", 4)) {
            SOCKET d = accept(data, NULL, NULL);
            until_data(d);
            WaitForSingleObject(drain, INFINITE);
            while (recv(d, out, sizeof out, 0) > 0) ;
            closesocket(d);
            send(c, "226 stored\r\n", 12, 0);
        }
    }
    closesocket(data);
    closesocket(c);
    return 0;
}
static DWORD WINAPI ftp_server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, ftp_client, (void *)c, 0, NULL));
    return 0;
}

/* ---- SNU-1 ---- */
static DWORD send_it(HINTERNET r, const char *body)
{
    DWORD v = 0, n = sizeof v;
    if (!HttpSendRequestA(r, NULL, 0, (void *)body, body ? (DWORD)strlen(body) : 0)) return GetLastError();
    HttpQueryInfoA(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &v, &n, NULL);
    return v;
}
static BOOL set_text(HINTERNET h, DWORD opt, const char *s, BOOL wide)
{
    WCHAR w[64];
    if (!wide) return InternetSetOptionA(h, opt, (void *)s, (DWORD)strlen(s));
    MultiByteToWideChar(CP_ACP, 0, s, -1, w, 64);
    return InternetSetOptionW(h, opt, w, (DWORD)wcslen(w));
}
static void credentials(void)
{
    char via[64];
    sprintf(via, "http://127.0.0.1:%u", port);
    for (int i = 0; i < 8; i++) {
        const BOOL wide = i & 1, on_connection = i & 2, proxy = i & 4;
        HINTERNET s = InternetOpenA("t", proxy ? INTERNET_OPEN_TYPE_PROXY : INTERNET_OPEN_TYPE_DIRECT, proxy ? via : NULL, NULL, 0);
        HINTERNET c = InternetConnectA(s, proxy ? "titania.invalid" : "127.0.0.1", proxy ? 80 : port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET r = HttpOpenRequestA(c, "POST", proxy ? "/ask-proxy" : "/ask", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0), h = on_connection ? c : r;
        DWORD st = send_it(r, "text");
        CHECK(st == (proxy ? 407 : 401), "row %d: without a name %lu", i, st);
        CHECK(set_text(h, proxy ? INTERNET_OPTION_PROXY_USERNAME : INTERNET_OPTION_USERNAME, "user", wide) &&
              set_text(h, proxy ? INTERNET_OPTION_PROXY_PASSWORD : INTERNET_OPTION_PASSWORD, "hunter2", wide), "row %d: set %lu", i, GetLastError());
        st = send_it(r, "text");
        CHECK(st == 200 && !strcmp(proxy ? seen_proxy_auth : seen_auth, SECRET) && !*(proxy ? seen_auth : seen_proxy_auth) && !strcmp(seen_body, "text"),
              "row %d: with a name %lu, '%s', '%s', body '%s'", i, st, seen_auth, seen_proxy_auth, seen_body);
        if (!on_connection) {
            char name[32] = "";
            DWORD n = sizeof name;
            CHECK(InternetQueryOptionA(r, proxy ? INTERNET_OPTION_PROXY_USERNAME : INTERNET_OPTION_USERNAME, name, &n) && !strcmp(name, "user"), "row %d: the name reads '%s'", i, name);
        }
        InternetCloseHandle(s);
    }
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET c = InternetConnectA(s, "127.0.0.1", port, "user", "wrong", INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET r = HttpOpenRequestA(c, "GET", "/ask", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    set_text(r, INTERNET_OPTION_PASSWORD, "hunter2", FALSE);
    DWORD st = send_it(r, NULL);
    CHECK(st == 200 && !strcmp(seen_auth, SECRET), "the request's password with the connection's name: %lu '%s'", st, seen_auth);
    /* the server that asked sends us to another one, which asks as well */
    HINTERNET g = HttpOpenRequestA(c, "GET", "/ask-then-go", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    set_text(g, INTERNET_OPTION_USERNAME, "user", FALSE);
    set_text(g, INTERNET_OPTION_PASSWORD, "hunter2", FALSE);
    set_text(g, INTERNET_OPTION_PROXY_USERNAME, "user", FALSE);
    set_text(g, INTERNET_OPTION_PROXY_PASSWORD, "hunter2", FALSE);
    requests = at_other = 0;
    st = send_it(g, NULL);
    CHECK(st == 401 && requests == 2 && !strcmp(seen_auth, SECRET) && !*seen_proxy_auth && at_other >= 1 && !secrets_at_other,
          "redirect: %lu, %ld requests, '%s', '%s', other server %ld, with the password %ld", st, requests, seen_auth, seen_proxy_auth, at_other, secrets_at_other);
    InternetCloseHandle(s);
}

/* ---- HC-3 ---- */
static void verbs(void)
{
    /* verb_CRLF, verb_trailing_CRLF, a line feed alone (the same hole), verb_blank */
    static const WCHAR *const bad[] = { L"GET / HTTP/1.1\r\nX-I: 1\r\nX:", L"GET\r\n", L"GET\n", L"GET X" };
    void *s = WinHttpOpen(L"t", 1, NULL, NULL, 0), *c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET is = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), ic = InternetConnectA(is, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    for (int i = 0; i < 4; i++) {
        SetLastError(0);
        void *r = WinHttpOpenRequest(c, bad[i], L"/", NULL, NULL, NULL, 0);
        CHECK(!r && GetLastError() == 87, "WinHTTP, verb %d: %p, error %lu", i, r, GetLastError());
        char a[64];
        WideCharToMultiByte(CP_ACP, 0, bad[i], -1, a, sizeof a, NULL, NULL);
        SetLastError(0);
        r = HttpOpenRequestW(ic, bad[i], L"/", NULL, NULL, NULL, 0, 0);
        CHECK(!r && GetLastError() == 87, "WinINet W, verb %d: %p, error %lu", i, r, GetLastError());
        SetLastError(0);
        r = HttpOpenRequestA(ic, a, "/", NULL, NULL, NULL, 0, 0);
        CHECK(!r && GetLastError() == 87, "WinINet A, verb %d: %p, error %lu", i, r, GetLastError());
    }
    /* run20 sweep317 q1440.verbs.*: what goes out, NULL: 87 */
    static const struct { const char *verb, *inet, *http; } v[] = {
        { "GET", "GET", "GET" }, { "get", "get", "GET" }, { "", "GET", "GET" }, { NULL, "GET", "GET" }, { "GET ", "GET", "GET" }, { " GET", "GET", "GET" }, { "GET\t", "GET", "GET" },
        { "G ET", NULL, NULL }, { "\nGET", NULL, NULL }, { "GET\r", NULL, NULL }, { "GET\nX: y", NULL, NULL }, { "GET /z HTTP/1.1", NULL, NULL }, { "G\xC4T", NULL, NULL }, { "G:T", "G:T", NULL },
        { "AVERYLONGVERBAVERYLONGVERBAVERYLONGVERB", "AVERYLONGVERBAVERYLONGVERBAVERYLONGVERB", "AVERYLONGVERBAVERYLONGVERBAVERYLONGVERB" } };
    for (int i = 0; i < (int)(sizeof v / sizeof *v); i++) for (int f = 0; f < 3; f++) {
        static const char *const fn[] = { "HttpOpenRequestA", "HttpOpenRequestW", "WinHttpOpenRequest" };
        const char *want = f == 2 ? v[i].http : v[i].inet; WCHAR w[64]; char line[64];
        if (v[i].verb) MultiByteToWideChar(1252, 0, v[i].verb, -1, w, 64);
        SetLastError(0);
        void *r = f == 0 ? HttpOpenRequestA(ic, v[i].verb, "/x", NULL, NULL, NULL, 0, 0) : f == 1 ? HttpOpenRequestW(ic, v[i].verb ? w : NULL, L"/x", NULL, NULL, NULL, 0, 0) : WinHttpOpenRequest(c, v[i].verb ? w : NULL, L"/x", NULL, NULL, NULL, 0);
        DWORD e = GetLastError();
        *seen_head = 0; *line = 0;
        if (want) sprintf(line, "%s /x HTTP/1.1\r\n", want);
        if (r) CHECK(f == 2 ? WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) : HttpSendRequestA(r, NULL, 0, NULL, 0), "%s, verb %d is sent: %lu", fn[f], i, GetLastError());
        CHECK(want ? r && !strncmp(seen_head, line, strlen(line)) : !r && e == 87, "%s, verb %d: %p, error %lu, sent \"%.60s\"", fn[f], i, r, e, seen_head);
        if (r) f == 2 ? WinHttpCloseHandle(r) : InternetCloseHandle(r);
    }
    static const WCHAR *const edge[] = { L"GET ", L" GET" };   /* accepted */
    for (int i = 0; i < 2; i++) { void *r = WinHttpOpenRequest(c, edge[i], L"/", NULL, NULL, NULL, 0); CHECK(r != NULL, "a blank at an edge, %d: %lu", i, GetLastError()); WinHttpCloseHandle(r); }
    /* referrer_plain, referrer_CRLF, referrer_LF: accepted, the second line goes out */
    static const struct { const WCHAR *ref; const char *wire; } t[] = { { L"http://a/", "\r\nReferer: http://a/\r\n" }, { L"http://a/\r\nX-I: 1", "\r\nReferer: http://a/\r\nX-I: 1\r\n" }, { L"http://a/\nX-I: 1", "\r\nReferer: http://a/\nX-I: 1\r\n" } };
    for (int i = 0; i < 3; i++) {
        void *r = WinHttpOpenRequest(c, L"PURGE", L"/", NULL, t[i].ref, NULL, 0);
        CHECK(r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && !strncmp(seen_head, "PURGE / ", 8) && strstr(seen_head, t[i].wire), "referrer %d: %lu, %s", i, GetLastError(), seen_head);
        WinHttpCloseHandle(r);
    }
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    InternetCloseHandle(is);
}

/* ---- SNU-2 ---- */
static BOOL set_conn_of(const char *name, HINTERNET h, DWORD flags, const char *server, const char *bypass, BOOL wide)
{
    WCHAR ws[128] = L"", wb[128] = L"", wn[64] = L"";
    if (server) MultiByteToWideChar(CP_ACP, 0, server, -1, ws, 128);
    if (bypass) MultiByteToWideChar(CP_ACP, 0, bypass, -1, wb, 128);
    if (name) MultiByteToWideChar(CP_ACP, 0, name, -1, wn, 64);
    INTERNET_PER_CONN_OPTIONA o[3] = { { .dwOption = INTERNET_PER_CONN_FLAGS, .Value.dwValue = flags }, { .dwOption = INTERNET_PER_CONN_PROXY_SERVER }, { .dwOption = INTERNET_PER_CONN_PROXY_BYPASS } };
    o[1].Value.pszValue = wide ? (char *)ws : (char *)server;
    o[2].Value.pszValue = wide ? (char *)wb : (char *)bypass;
    INTERNET_PER_CONN_OPTION_LISTA l = { sizeof l, name && wide ? (char *)wn : (char *)name, bypass ? 3 : server ? 2 : 1, 0, o };
    return wide ? InternetSetOptionW(h, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, sizeof l) : InternetSetOptionA(h, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, sizeof l);
}
static BOOL set_conn(HINTERNET h, DWORD flags, const char *server, const char *bypass, BOOL wide) { return set_conn_of(NULL, h, flags, server, bypass, wide); }
static BOOL set_proxy(HINTERNET h, DWORD access, const char *server, const char *bypass, BOOL wide)
{
    WCHAR ws[128] = L"", wb[128] = L"";
    if (server) MultiByteToWideChar(CP_ACP, 0, server, -1, ws, 128);
    if (bypass) MultiByteToWideChar(CP_ACP, 0, bypass, -1, wb, 128);
    INTERNET_PROXY_INFO a = { access, wide && server ? (void *)ws : (void *)server, wide && bypass ? (void *)wb : (void *)bypass };
    return wide ? InternetSetOptionW(h, INTERNET_OPTION_PROXY, &a, sizeof a) : InternetSetOptionA(h, INTERNET_OPTION_PROXY, &a, sizeof a);
}
/* 1: through the proxy, 0: directly (nobody knows the .invalid names there), else the error */
static int way_to(HINTERNET s, const char *host)
{
    char url[64];
    sprintf(url, "http://%s:%u/plain", host, port);
    proxied = 0;
    HINTERNET r = InternetOpenUrlA(s, url, NULL, 0, INTERNET_FLAG_RELOAD, 0);
    if (!r && !proxied) return GetLastError() == ERROR_INTERNET_NAME_NOT_RESOLVED ? 0 : (int)GetLastError();
    InternetCloseHandle(r);
    return proxied;
}
/* (this computer would never be asked for through a proxy) */
static int way(HINTERNET s) { return way_to(s, "titania.invalid"); }
/* the proxy that is set for a connection: 1 if it is p */
static int reads(const char *name, const char *p)
{
    INTERNET_PER_CONN_OPTIONA o[2] = { { .dwOption = INTERNET_PER_CONN_FLAGS }, { .dwOption = INTERNET_PER_CONN_PROXY_SERVER } };
    INTERNET_PER_CONN_OPTION_LISTA l = { sizeof l, (char *)name, 2, 0, o };
    DWORD n = sizeof l;
    if (!InternetQueryOptionA(NULL, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, &n)) return -1;
    int same = o[0].Value.dwValue == PROXY_TYPE_PROXY && o[1].Value.pszValue && !strcmp(o[1].Value.pszValue, p);
    GlobalFree(o[1].Value.pszValue);
    return same;
}
static void exceptions(HINTERNET direct, HINTERNET named, const char *p)
{
    int w;
    /* WNET-4: this computer unless <-loopback>, and the hosts of the list */
    static const struct { const char *bypass, *host; int way; } t[] = {
        { "", "127.0.0.1", 0 }, { "", "localhost", 0 }, { "", "titania.invalid", 1 }, { "<-loopback>", "127.0.0.1", 1 }, { "<-loopback>;127.*", "127.0.0.1", 0 }, { "<-loopback>;<local>", "localhost", 0 },
        { "<local>", "titania.invalid", 1 }, { "*.invalid", "titania.invalid", 0 }, { "10.0.0.1 Titania.*", "titania.invalid", 0 }, { "*.valid", "titania.invalid", 1 },
        { "", "127.0.0.2", 1 }, { "<-loopback>", "loopback", 1 } };   /* (Microsoft names localhost, loopback, 127.0.0.1 and [::1]; "loopback" without a proxy would be looked up outside) */
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        CHECK(set_conn(direct, PROXY_TYPE_PROXY, p, t[i].bypass, i & 1) && (w = way_to(direct, t[i].host)) == t[i].way, "exception row %d, 75: %d", i, w);
        HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_PROXY, p, t[i].bypass, 0);
        CHECK((w = way_to(s, t[i].host)) == t[i].way, "exception row %d, InternetOpen: %d", i, w);
        InternetCloseHandle(s);
    }
    /* a redirect from the proxy to this computer */
    char url[64];
    sprintf(url, "http://titania.invalid:%u/go", port);
    CHECK(set_conn(direct, PROXY_TYPE_PROXY, p, "", FALSE), "set %lu", GetLastError());
    proxied = at_other = 0;
    HINTERNET r = InternetOpenUrlA(direct, url, NULL, 0, INTERNET_FLAG_RELOAD, 0);
    CHECK(r && proxied == 1 && at_other == 1, "redirect to this computer: %lu, %ld through the proxy, %ld directly", GetLastError(), proxied, at_other);
    InternetCloseHandle(r);
    /* WNET-12: "*" is for the redirect, too */
    sprintf(url, "http://127.0.0.1:%u/out", port);
    CHECK(set_conn(direct, PROXY_TYPE_PROXY, p, "*", FALSE), "set %lu", GetLastError());
    proxied = requests = 0;
    InternetCloseHandle(InternetOpenUrlA(direct, url, NULL, 0, INTERNET_FLAG_RELOAD, 0));
    CHECK(requests == 1 && !proxied, "redirect with the list *: %ld requests, %ld through the proxy", requests, proxied);
    /* WNET-5: flags without PROXY_TYPE_PROXY */
    static const DWORD off[] = { PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL };
    for (int i = 0; i < 2; i++) {
        CHECK(set_conn(direct, PROXY_TYPE_PROXY, p, "", FALSE) && set_conn(direct, off[i], NULL, NULL, FALSE) && (w = way(direct)) == 0, "a proxy, then flags %lu: %d", off[i], w);
        CHECK(set_conn(named, PROXY_TYPE_PROXY, "127.0.0.1:1", "", FALSE) && set_conn(named, off[i], NULL, NULL, FALSE) && (w = way(named)) == 1, "opened with a proxy, another, then flags %lu: %d", off[i], w);
    }
    /* WNET-6: a dial-up or VPN connection */
    CHECK(set_conn(NULL, PROXY_TYPE_DIRECT, NULL, NULL, FALSE), "set %lu", GetLastError());
    HINTERNET pre = InternetOpenA("t", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);   /* (nothing set on it) */
    for (int wide = 0; wide < 2; wide++) {
        const char *name = wide ? "Work" : "Home";
        CHECK(set_conn_of(name, NULL, PROXY_TYPE_PROXY, p, "", wide) && (w = way(pre)) == 0, "the proxy of a named connection, PRECONFIG: %d", w);
        CHECK(reads(name, p) == 1 && !reads(NULL, p), "a named connection reads %d, the one without a name %d", reads(name, p), reads(NULL, p));
    }
    InternetCloseHandle(pre);
    /* WNET-7: a request and a connection are no session */
    set_conn(direct, PROXY_TYPE_DIRECT, NULL, NULL, FALSE);
    HINTERNET c = InternetConnectA(direct, "127.0.0.1", port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0), q = HttpOpenRequestA(c, "GET", "/", NULL, NULL, NULL, 0, 0);
    for (int i = 0; i < 4; i++) {
        HINTERNET h = i & 1 ? q : c;
        CHECK((i & 2 ? set_proxy(h, INTERNET_OPEN_TYPE_PROXY, p, NULL, FALSE) : set_conn(h, PROXY_TYPE_PROXY, p, "", FALSE)) && (w = way(direct)) == 0, "%s on the %s: %d", i & 2 ? "38" : "75", i & 1 ? "request" : "connection", w);
    }
    InternetCloseHandle(c);
    /* WNET-8: a list with only another scheme: what InternetOpen got; is that such a list, never past it */
    CHECK(set_conn(named, PROXY_TYPE_PROXY, "https=127.0.0.1:1", "", FALSE) && (w = way(named)) == 1, "only https=, opened with a proxy: %d", w);
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_PROXY, "https=127.0.0.1:1", "<-loopback>", 0);
    requests = 0;
    w = way_to(s, "127.0.0.1");
    CHECK(!requests, "opened with https= only: %d, %ld requests past the proxy", w, requests);
    InternetCloseHandle(s);
}
static void proxies(void)
{
    char p[32], list[96];
    sprintf(p, "127.0.0.1:%u", port);
    sprintf(list, "https=127.0.0.1:1;http=%s", p);
    HINTERNET pre = InternetOpenA("t", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0), direct = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0),
              named = InternetOpenA("t", INTERNET_OPEN_TYPE_PROXY, p, NULL, 0), h[2] = { pre, direct };
    int w;
    CHECK((w = way(pre)) == 0, "PRECONFIG: %d", w);
    CHECK((w = way(named)) == 1, "PROXY: %d", w);
    /* for the process: what is not opened as DIRECT or with a proxy of its own */
    for (int wide = 0; wide < 2; wide++) {
        CHECK(set_conn(NULL, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, p, NULL, wide) && (w = way(pre)) == 1, "75 for the process, PRECONFIG: %d", w);
        CHECK((w = way(direct)) == 0, "75 for the process, DIRECT: %d", w);
        CHECK(set_conn(NULL, PROXY_TYPE_DIRECT, NULL, NULL, wide) && (w = way(pre)) == 0, "75 for the process, switched off: %d", w);
        CHECK(set_proxy(NULL, INTERNET_OPEN_TYPE_PROXY, p, NULL, wide) && (w = way(pre)) == 1, "38 for the process, PRECONFIG: %d", w);
        CHECK(set_proxy(NULL, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, wide) && (w = way(pre)) == 0, "38 for the process, switched off: %d", w);
    }
    for (int i = 0; i < 4; i++) {
        HINTERNET s = h[i & 1];
        const BOOL wide = i & 2;
        CHECK(set_conn(s, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, p, "", wide) && (w = way(s)) == 1, "75, row %d: %d", i, w);
        CHECK(set_conn(s, PROXY_TYPE_DIRECT, NULL, NULL, wide) && (w = way(s)) == 0, "75 DIRECT, row %d: %d", i, w);
        CHECK(set_conn(s, PROXY_TYPE_PROXY, list, "", wide) && (w = way(s)) == 1, "75 with a list, row %d: %d", i, w);
        CHECK(set_conn(s, PROXY_TYPE_PROXY, p, "10.0.0.1;titania.invalid", wide) && (w = way(s)) == 0, "75 with an exception, row %d: %d", i, w);
        CHECK(set_proxy(s, INTERNET_OPEN_TYPE_PROXY, p, NULL, wide) && (w = way(s)) == 1, "38, row %d: %d", i, w);
        CHECK(set_proxy(s, INTERNET_OPEN_TYPE_PROXY, p, "10.0.0.1;titania.invalid", wide) && (w = way(s)) == 0, "38 with an exception, row %d: %d", i, w);
        CHECK(set_proxy(s, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, wide) && (w = way(s)) == 0, "38 DIRECT, row %d: %d", i, w);
    }
    exceptions(direct, named, p);
    CHECK(set_conn(named, PROXY_TYPE_DIRECT, NULL, NULL, FALSE) && (w = way(named)) == 0, "a session opened with a proxy, then DIRECT: %d", w);
    InternetCloseHandle(pre); InternetCloseHandle(direct); InternetCloseHandle(named);
}

/* ---- CONST-4 ---- */
static void numbers(void)
{
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    INTERNET_PER_CONN_OPTIONA o[6] = { { .dwOption = 1, .Value.dwValue = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT }, { .dwOption = 6, .Value.pszValue = "http://second/" }, { .dwOption = 7, .Value.dwValue = 77 },
                                       { .dwOption = 8, .Value.ftValue = { 0x11, 0x22 } }, { .dwOption = 9, .Value.pszValue = "http://found/" }, { .dwOption = 10 } };
    INTERNET_PER_CONN_OPTION_LISTA l = { sizeof l, NULL, 5, 0, o };
    DWORD n = sizeof l;
    CHECK(InternetSetOptionA(s, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, sizeof l), "set 6 to 9: %lu at %lu", GetLastError(), l.dwOptionError);
    for (int i = 0; i < 6; i++) memset(&o[i].Value, 0, sizeof o[i].Value);
    l.dwOptionCount = 6;
    BOOL ok = InternetQueryOptionA(s, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, &n);
    CHECK(ok && o[0].Value.dwValue == 9 && o[1].Value.pszValue && !strcmp(o[1].Value.pszValue, "http://second/") && o[2].Value.dwValue == 77 && o[3].Value.ftValue.dwHighDateTime == 0x22 &&
          o[4].Value.pszValue && !strcmp(o[4].Value.pszValue, "http://found/") && o[5].Value.dwValue == 9, "query: %d, error %lu at %lu, flags %lu and %#lx, minutes %lu", ok, GetLastError(), l.dwOptionError, o[0].Value.dwValue, o[5].Value.dwValue, o[2].Value.dwValue);
    if (ok) { GlobalFree(o[1].Value.pszValue); GlobalFree(o[4].Value.pszValue); }
    InternetCloseHandle(s);
}

/* ---- WS-29, LOCK-11 ---- */
static char big[1 << 26];   /* more than the socket buffers take: once the first byte has arrived, the call still runs */
static DWORD WINAPI read_it(void *h) { char b[64]; DWORD n; SetEvent(inside); for (;;) if (!InternetReadFile(h, b, sizeof b, &n) || !n) return 1; }
static DWORD WINAPI write_it(void *h) { DWORD n; return InternetWriteFile(h, big, sizeof big, &n); }
static DWORD WINAPI ask_it(void *h) { char d[64]; DWORD n = sizeof d; return FtpGetCurrentDirectoryA(h, d, &n) ? 0 : GetLastError(); }
static DWORD WINAPI ws_send(void *h) { return WinHttpWebSocketSend(h, 0, big, sizeof big); }
static DWORD WINAPI close_it(void *h) { return !InternetCloseHandle(h); }
static DWORD WINAPI ws_close(void *h) { return !WinHttpCloseHandle(h); }
/* a thread inside f, ended there. No server can see that a read waits: then 100 ms, which can only miss the bug, never fail */
static void end_in(LPTHREAD_START_ROUTINE f, void *h, const char *what)
{
    ResetEvent(inside);
    HANDLE t = CreateThread(NULL, 0, f, h, 0, NULL);
    CHECK(!WaitForSingleObject(inside, 10000), "%s: nothing arrived", what);
    CHECK(WaitForSingleObject(t, f == read_it ? 100 : 0) == WAIT_TIMEOUT, "%s: the thread does not wait", what);
    CHECK(TerminateThread(t, 0) && !WaitForSingleObject(t, 10000), "%s: end the thread", what);
    CloseHandle(t);
}
static DWORD within(LPTHREAD_START_ROUTINE f, void *h, const char *what)
{
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, f, h, 0, NULL);
    CHECK(!WaitForSingleObject(t, 5000), "%s: still waiting after 5 s", what);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code;
}
static HINTERNET ftp_connect(HINTERNET s) { HINTERNET c = InternetConnectA(s, "127.0.0.1", ftp, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0); CHECK(c != NULL, "ftp connect %lu", GetLastError()); return c; }
static void ended(void)
{
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), conn, file;
    for (int up = 0; up < 2; up++) {
        const char *what = up ? "FTP upload" : "FTP download";
        conn = ftp_connect(s);
        file = FtpOpenFileA(conn, "f", up ? GENERIC_WRITE : GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(file != NULL, "%s: open %lu", what, GetLastError());
        end_in(up ? write_it : read_it, file, what);
        if (up) SetEvent(drain);
        CHECK(!within(close_it, up ? conn : file, what), "%s: close the %s", what, up ? "connection with its file" : "file");
    }
    conn = ftp_connect(s);
    end_in(ask_it, conn, "FTP command");
    DWORD e = within(ask_it, conn, "the next FTP command");
    CHECK(e == ERROR_FTP_DROPPED, "the next FTP command: %lu", e);
    CHECK(!within(close_it, conn, "FTP command, close"), "FTP command, close");

    char url[64];
    sprintf(url, "http://127.0.0.1:%u/hang", port);
    HINTERNET r = InternetOpenUrlA(s, url, NULL, 0, INTERNET_FLAG_RELOAD, 0);
    CHECK(r != NULL, "hang: %lu", GetLastError());
    end_in(read_it, r, "HTTP download");
    CHECK(!within(close_it, r, "HTTP download"), "HTTP download: close");

    void *ws = NULL, *hs = WinHttpOpen(L"t", 1, NULL, NULL, 0), *hc = WinHttpConnect(hs, L"127.0.0.1", port, 0), *hr = WinHttpOpenRequest(hc, L"GET", L"/ws", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(hr, 114 /* UPGRADE_TO_WEB_SOCKET */, NULL, 0) && WinHttpSendRequest(hr, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(hr, NULL) && (ws = WinHttpWebSocketCompleteUpgrade(hr, 0)), "upgrade: %lu", GetLastError());
    if (ws) {
        end_in(ws_send, ws, "WebSocket");
        e = within(ws_send, ws, "the next WebSocket send");
        CHECK(e == 12030, "the next WebSocket send: %lu", e);   /* a piece of a frame went out: nothing can follow it */
        CHECK(!within(ws_close, ws, "WebSocket, close"), "WebSocket, close");
    }
    WinHttpCloseHandle(hr); WinHttpCloseHandle(hc); WinHttpCloseHandle(hs);
}

/* ---- W19-42 ---- */
static void features(void)
{
    void *s = WinHttpOpen(L"t", 1, NULL, NULL, 0), *c = WinHttpConnect(s, L"127.0.0.1", port, 0), *r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
    const struct { void *h; DWORD value, error; const char *name; } t[] = { { s, 1, 87, "session" }, { c, 1, 12018, "connection" }, { r, 1, 0, "request" }, { r, 0, 0, "request" }, { r, 3, 87, "request" } };
    for (int i = 0; i < 5; i++) {
        DWORD v = t[i].value;
        SetLastError(0);
        BOOL ok = WinHttpSetOption(t[i].h, 79 /* ENABLE_FEATURE */, &v, sizeof v);
        CHECK(ok == !t[i].error && GetLastError() == t[i].error, "option 79 = %lu on the %s: %d, error %lu", v, t[i].name, ok, GetLastError());
    }
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
}

/* ---- R5 ---- */
static LONGLONG fastest_delete(int from, int n)
{
    LONGLONG best = 1LL << 60;
    char url[64];
    for (int i = from; i < from + n; i++) {
        LARGE_INTEGER a, b;
        sprintf(url, "http://cache.test/%d", i);
        QueryPerformanceCounter(&a);
        BOOL ok = DeleteUrlCacheEntryA(url);
        QueryPerformanceCounter(&b);
        CHECK(ok, "delete %d: %lu", i, GetLastError());
        best = min(best, b.QuadPart - a.QuadPart);
    }
    return best;
}
static void cache(void)
{
    static const char head[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
    FILETIME ft = { 0, 0 };
    char url[64];
    for (int i = 0; i < 4040; i++) {
        sprintf(url, "http://cache.test/%d", i);
        if (!CommitUrlCacheEntryA(url, NULL, ft, ft, NORMAL_CACHE_ENTRY, (BYTE *)head, sizeof head - 1, NULL, NULL)) { CHECK(0, "commit %d: %lu", i, GetLastError()); return; }
    }
    LONGLONG full = fastest_delete(0, 20);
    for (int i = 20; i < 4000; i++) { sprintf(url, "http://cache.test/%d", i); DeleteUrlCacheEntryA(url); }
    LONGLONG few = fastest_delete(4000, 20);
    printf("fastest delete: %lld ticks of 4040 entries, %lld of 40\n", full, few);
    CHECK(full < 4 * few, "a delete costs %lld ticks among 4040 entries, %lld among 40", full, few);
}

/* with list_faults.so: the disk refuses the last part of the file at its close (batch FILE-CLOSE) */
static void refused(void)
{
    char dir[MAX_PATH], to[MAX_PATH];
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), c = ftp_connect(s);
    GetTempPathA(MAX_PATH - 20, dir);
    for (int good = 0; good < 2; good++) {
        sprintf(to, "%s%s_%lu", dir, good ? "good" : "tt_quota", GetCurrentProcessId());
        SetLastError(0);
        BOOL r = FtpGetFileA(c, "quota", to, FALSE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0);
        DWORD e = GetLastError();
        const BOOL there = GetFileAttributesA(to) != INVALID_FILE_ATTRIBUTES;
        CHECK(r == good && there == good && (good || e == ERROR_WRITE_FAULT), "%s: %d, %lu, the file is %s", to, r, e, there ? "there" : "gone");
        DeleteFileA(to);
    }
    InternetCloseHandle(s);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } t[] = { { "credentials", credentials }, { "verbs", verbs }, { "proxies", proxies }, { "numbers", numbers }, { "ended", ended }, { "features", features }, { "cache", cache }, { "refused", refused } };
    WSADATA wd;
    int ran = 0;
    WSAStartup(0x202, &wd);
    drain = CreateEventA(NULL, TRUE, FALSE, NULL);
    inside = CreateEventA(NULL, TRUE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, http_server, (void *)listener(&port), 0, NULL));
    CloseHandle(CreateThread(NULL, 0, other_server, (void *)listener(&other), 0, NULL));
    CloseHandle(CreateThread(NULL, 0, ftp_server, (void *)listener(&ftp), 0, NULL));
    for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
        BOOL asked = argc < 2;
        for (int a = 1; a < argc; a++) asked |= !strcmp(argv[a], t[i].name);
        if (asked) {
            DWORD start = GetTickCount();
            ran++;
            t[i].f();
            printf("%s: %lu ms\n", t[i].name, GetTickCount() - start);
            fflush(stdout);
        }
    }
    CHECK(argc < 2 ? ran : ran == argc - 1, "%d parts ran, %d asked for", ran, argc - 1);
    if (fails) printf("%d failures\n", fails);
    else printf("TEST_WININET_1440 OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), fails != 0);
    return 0;
}
