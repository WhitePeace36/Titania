/* http1440.h - for sweep118 and sweep124: an HTTP server on 127.0.0.1 that answers as a proxy, and requests through WinHTTP and WinINet */
#include <ws2tcpip.h>
#include <wininet.h>

/* ==== a small HTTP server: /r<slot>c<cookie line>d<delay ms>; it answers as a proxy too, so no name is resolved ==== */
static SOCKET g_srv = INVALID_SOCKET;
static int g_port;
static char g_got[8][400];              /* the Cookie header of the last request with this slot */
static const char *g_setcookie[8];      /* Set-Cookie line number 1..7 */
static DWORD WINAPI srv_conn(void *p)
{
    SOCKET s = (SOCKET)(ULONG_PTR)p;
    char b[4000], o[700];
    int n = 0, r, slot = 0, c = 0, d = 0;
    char *q;
    while (n < (int)sizeof b - 1 && (r = recv(s, b + n, (int)sizeof b - 1 - n, 0)) > 0) { n += r; b[n] = 0; if (strstr(b, "\r\n\r\n")) break; }
    b[n] = 0;
    q = strstr(b, "/r");
    if (q) sscanf(q, "/r%dc%dd%d", &slot, &c, &d);
    if (d > 0 && d < 3000) Sleep((DWORD)d);
    g_got[slot & 7][0] = 0;
    q = strstr(b, "\r\nCookie: ");
    if (q) { char *e = strstr(q + 2, "\r\n"); if (e) *e = 0; snprintf(g_got[slot & 7], sizeof g_got[0], "%s", q + 10); }
    n = snprintf(o, sizeof o, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n%s%s%s\r\nok",
                 g_setcookie[c & 7] ? "Set-Cookie: " : "", g_setcookie[c & 7] ? g_setcookie[c & 7] : "", g_setcookie[c & 7] ? "\r\n" : "");
    send(s, o, n, 0);
    shutdown(s, SD_SEND);
    recv(s, b, sizeof b, 0);
    closesocket(s);
    return 0;
}
static DWORD WINAPI srv_main(void *p)
{
    SOCKET s;
    (void)p;
    while ((s = accept(g_srv, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, srv_conn, (void *)(ULONG_PTR)s, 0, NULL));
    return 0;
}
static void server(void)
{
    WSADATA wd;
    struct sockaddr_in a;
    int len = sizeof a;
    WSAStartup(MAKEWORD(2, 2), &wd);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_srv = socket(AF_INET, SOCK_STREAM, 0);
    bind(g_srv, (struct sockaddr *)&a, sizeof a);
    listen(g_srv, 20);
    getsockname(g_srv, (struct sockaddr *)&a, &len);
    g_port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, srv_main, NULL, 0, NULL));
}

/* winhttp.h and wininet.h cannot be used together */
static PF(void *, (WINAPI *h_open))(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
static PF(void *, (WINAPI *h_conn))(void *, const WCHAR *, WORD, DWORD);
static PF(void *, (WINAPI *h_req))(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
static PF(BOOL, (WINAPI *h_send))(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
static PF(BOOL, (WINAPI *h_recv))(void *, void *);
static PF(BOOL, (WINAPI *h_close))(void *);
static PF(BOOL, (WINAPI *h_query))(void *, DWORD, void *, DWORD *);
static PF(BOOL, (WINAPI *h_set))(void *, DWORD, void *, DWORD);
static PF(BOOL, (WINAPI *h_times))(void *, int, int, int, int);
static PF(BOOL, (WINAPI *h_read))(void *, void *, DWORD, DWORD *);
static int winhttp(void)
{
    HMODULE w = LoadLibraryW(L"winhttp.dll");
    if (!w) return 0;
    h_open = GET(w, "WinHttpOpen"); h_conn = GET(w, "WinHttpConnect"); h_req = GET(w, "WinHttpOpenRequest"); h_send = GET(w, "WinHttpSendRequest"); h_recv = GET(w, "WinHttpReceiveResponse");
    h_close = GET(w, "WinHttpCloseHandle"); h_query = GET(w, "WinHttpQueryOption"); h_set = GET(w, "WinHttpSetOption"); h_times = GET(w, "WinHttpSetTimeouts"); h_read = GET(w, "WinHttpReadData");
    return h_open && h_conn && h_req && h_send && h_recv && h_close && h_query && h_set && h_times && h_read;
}

static void *g_ses;
static HINTERNET g_ises;
typedef struct { int http, slot, cookie, delay; const char *host; volatile LONG ok; } Get;
static DWORD WINAPI get_url(void *p)
{
    Get *g = p;
    char b[200];
    DWORD n = 0;
    if (g->http) {
        WCHAR hw[80], pw[60];
        void *c, *r;
        _snwprintf(hw, 80, L"%hs", g->host); _snwprintf(pw, 60, L"/r%dc%dd%d", g->slot, g->cookie, g->delay);
        c = h_conn(g_ses, hw, 80, 0); r = c ? h_req(c, NULL, pw, NULL, NULL, NULL, 0) : NULL;
        if (r && h_send(r, NULL, 0, NULL, 0, 0, 0) && h_recv(r, NULL)) { h_read(r, b, sizeof b, &n); g->ok = 1; }
        if (r) h_close(r);
        if (c) h_close(c);
    } else {
        HINTERNET u;
        snprintf(b, sizeof b, "http://%s/r%dc%dd%d", g->host, g->slot, g->cookie, g->delay);
        u = InternetOpenUrlA(g_ises, b, NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI, 0);
        if (u) { InternetReadFile(u, b, sizeof b, &n); InternetCloseHandle(u); g->ok = 1; }
    }
    return 0;
}
static int get(int http, const char *host, int slot, int cookie, int delay)
{
    Get g;
    g.http = http; g.host = host; g.slot = slot; g.cookie = cookie; g.delay = delay; g.ok = 0;
    get_url(&g);
    return g.ok;
}
