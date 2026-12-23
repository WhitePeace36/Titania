/*
 * sweep118_oracle.c - suite "q1440net": open questions of wave 1440, part 8. Frame and output: see q1440.h.
 *
 *   netmix_env the machine
 *   timeouts   WinHTTP's response timeout on every handle, before and after a request
 *   cookies    to which hosts a cookie without a domain goes; a deletion that is answered late
 *   owner      the module of a TCP entry with an invented process id
 *   metafile   the type of a metafile handle after DeleteObject, DeleteDC and CloseMetaFile
 *   console    console calls without a buffer
 *   fsctl      control calls on an overlapped handle that end with a warning or an error
 *   nosync     waits registered on handles without SYNCHRONIZE, every step with a time limit
 *   sockread   the socket cases that sweep117 did not reach
 *   draw       IViewObject::Draw with y pointing up and with bad device contexts
 */
#define COBJMACROS
#include "q1440.h"
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <wininet.h>
#include <ole2.h>
#include <exdisp.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#endif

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

/* ==== response timeout ==== */
static void t_query(const char *when, void **h, int handles)
{
    static const char *const hn[] = { "session", "connect", "request" };
    static const DWORD sz[] = { 4, 8, 2, 0 };
    int i, k;
    for (i = 0; i < handles; i++) for (k = 0; k < 5; k++) {
        DWORD v[2] = { 0x5555, 0x5555 }, n = k < 4 ? sz[k] : 4;
        if (k && strcmp(when + 3, "fresh.before_send")) continue;       /* other buffer sizes at one moment only */
        if (!CASE("%s.%s.%s", when, hn[i], k == 0 ? "size_4" : k == 1 ? "size_8" : k == 2 ? "size_2" : k == 3 ? "size_0" : "null_buffer")) continue;
        CALL(h_query(h[i], 7 /* WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT */, k == 4 ? NULL : v, &n));
        ROW("value=%ld second=%lX size=%lu", (long)v[0], v[1], n);
    }
}
static void grp_timeouts(int arg)
{
    static const char *const vn[] = { "fresh", "SetTimeouts_session", "SetTimeouts_request", "SetTimeouts_all_0", "SetTimeouts_all_-1", "receive_set_on_session", "async" };
    static const char *const an[] = { "default_proxy", "no_proxy", "automatic_proxy" };
    static const DWORD at[] = { 0, 1, 4 };
    int v, a;
    (void)arg;
    if (!winhttp()) return;
    server();
    for (a = 0; a < 3; a++) for (v = 0; v < 7; v++) {
        void *h[3];
        char w[80];
        DWORD val = 0x1234, n;
        BOOL s, r;
        char b[16];
        if (a && v) continue;
        h[0] = h_open(L"q1440", at[a], NULL, NULL, v == 6 ? 0x10000000 : 0);
        if (v == 1) h_times(h[0], 0x123, 0x4567, 0x89AB, 0xCDEF);
        if (v == 3) h_times(h[0], 0, 0, 0, 0);
        if (v == 4) h_times(h[0], -1, -1, -1, -1);
        if (v == 5) h_set(h[0], 6 /* RECEIVE_TIMEOUT */, &val, 4);
        h[1] = h_conn(h[0], L"127.0.0.1", (WORD)g_port, 0);
        h[2] = h_req(h[1], NULL, L"/r1c0d0", NULL, NULL, NULL, 0);
        if (v == 2) h_times(h[2], 0x123, 0x4567, 0x89AB, 0xCDEF);
        snprintf(w, sizeof w, "%c%d.%s.before_send", 'a' + a, v, vn[v]);
        INFO(w, "access=%s request=%d", an[a], h[2] != NULL);
        t_query(w, h, 3);
        s = h_send(h[2], NULL, 0, NULL, 0, 0, 0);
        if (v == 6) Sleep(300);
        snprintf(w, sizeof w, "%c%d.%s.after_send", 'a' + a, v, vn[v]);
        t_query(w, h, 3);
        r = h_recv(h[2], NULL);
        if (v == 6) Sleep(300);
        snprintf(w, sizeof w, "%c%d.%s.after_receive", 'a' + a, v, vn[v]);
        t_query(w, h, 3);
        if (v != 6) h_read(h[2], b, sizeof b, &n);
        snprintf(w, sizeof w, "%c%d.%s.sent", 'a' + a, v, vn[v]);
        INFO(w, "send=%d receive=%d", s, r);
        h_close(h[2]);
        snprintf(w, sizeof w, "%c%d.%s.request_closed", 'a' + a, v, vn[v]);
        t_query(w, h, 2);
        h_close(h[1]); h_close(h[0]);
    }
}

/* ==== cookies ==== */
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
static void grp_cookies(int arg)
{
    static const char *const attr[] = { "", "; domain=www.x.test", "; domain=.www.x.test", "; domain=x.test", "; domain=.x.test", "; domain=a.www.x.test", "; domain=", "; path=/" };
    static const char *const way[] = { "InternetSetCookie.data_only", "InternetSetCookie.name", "WinINet.header", "WinHTTP.header" };
    static const char *const host[] = { "www.x.test", "a.www.x.test", "x.test", "b.x.test", "WWW.X.TEST" };
    static const char *const order[] = { "delete_late.set_early", "set_late.delete_early" }, *const how[] = { "expires", "max_age_0" }, *const old[] = { "no_cookie_before", "cookie_before" };
    WCHAR proxy[40];
    char pa[40];
    int w, a, h, http, o, k, b;
    (void)arg;
    server();
    winhttp();
    _snwprintf(proxy, 40, L"127.0.0.1:%d", g_port); snprintf(pa, sizeof pa, "127.0.0.1:%d", g_port);
    g_ises = InternetOpenA("q1440", INTERNET_OPEN_TYPE_PROXY, pa, NULL, 0);
    g_ses = h_open ? h_open(L"q1440", 3 /* WINHTTP_ACCESS_TYPE_NAMED_PROXY */, proxy, NULL, 0) : NULL;
    for (w = 0; w < 4; w++) for (a = 0; a < 8; a++) {
        char name[16], full[100], sent[60] = "", api[60] = "";
        int okays = 0;
        if (!CASE("domain.%s.%s", way[w], attr[a][0] ? attr[a] + 2 : "no_attribute")) continue;
        snprintf(name, sizeof name, "k%d%d", w, a);
        snprintf(full, sizeof full, w == 1 ? "%.0s1%s" : "%s=1%s", name, attr[a]);
        if (w < 2) CALL(InternetSetCookieA("http://www.x.test/", w ? name : NULL, full));
        else { g_setcookie[1] = full; CALL(get(w == 3, "www.x.test", 1, 1, 0)); g_err = SEED; }
        for (h = 0; h < 5; h++) {
            char u[60], got[400] = "";
            DWORD n = sizeof got;
            okays += get(w == 3, host[h], 2, 0, 0);
            sprintf(sent + strlen(sent), "%s%d", h ? "/" : "", strstr(g_got[2], name) != NULL);
            if (w == 3) continue;
            snprintf(u, sizeof u, "http://%s/", host[h]);
            InternetGetCookieA(u, NULL, got, &n);
            sprintf(api + strlen(api), "%s%d", h ? "/" : "", strstr(got, name) != NULL);
        }
        ROW("requests_ok=%d sent_to(www,a.www,x,b.x,WWW)=%s InternetGetCookie=%s", okays, sent, api[0] ? api : "-");
    }
    for (http = 0; http < 2; http++) for (o = 0; o < 2; o++) for (k = 0; k < 2; k++) for (b = 0; b < 2; b++) {
        char name[16], set[60], del[120];
        Get late;
        HANDLE t;
        int early, before;
        if (!CASE("parallel.%s.%s.%s.%s", http ? "WinHTTP" : "WinINet", order[o], how[k], old[b])) continue;
        snprintf(name, sizeof name, "p%d%d%d%d", http, o, k, b);
        snprintf(set, sizeof set, "%s=1", name);
        snprintf(del, sizeof del, k ? "%s=; max-age=0" : "%s=; expires=Thu, 01-Jan-1998 00:00:00 GMT", name);
        g_setcookie[1] = set; g_setcookie[2] = del;
        if (b) get(http, "www.x.test", 1, 1, 0);
        get(http, "www.x.test", 2, 0, 0);
        before = strstr(g_got[2], name) != NULL;
        late.http = http; late.host = "www.x.test"; late.slot = 3; late.cookie = o ? 1 : 2; late.delay = 600; late.ok = 0;
        t = CreateThread(NULL, 0, get_url, &late, 0, NULL);       /* goes out first, is answered last */
        Sleep(200);
        early = get(http, "www.x.test", 4, o ? 2 : 1, 0);
        get(http, "www.x.test", 5, 0, 0);
        WaitForSingleObject(t, 3000);
        get(http, "www.x.test", 6, 0, 0);
        g_ret = 1; g_err = SEED;
        ROW("answers_ok=%d%d cookie_before=%d between_the_answers=%d after_both=%d", (int)late.ok, early, before, strstr(g_got[5], name) != NULL, strstr(g_got[6], name) != NULL);
    }
}

/* ==== the owner of a TCP entry ==== */
static void grp_owner(int arg)
{
    static const DWORD pid[] = { 99999999, 0, 4, 1, 0xFFFFFFFF, 0 };
    static const char *const pn[] = { "99999999", "0", "4", "1", "FFFFFFFF", "own" }, *const bn[] = { "no_buffer", "small", "large" };
    int i, b, v6;
    (void)arg;
    for (v6 = 0; v6 < 2; v6++) for (i = 0; i < 6; i++) for (b = 0; b < 3; b++) {
        MIB_TCPROW_OWNER_MODULE r;
        MIB_TCP6ROW_OWNER_MODULE r6;
        BYTE buf[2000];
        DWORD n = b == 0 ? 0 : b == 1 ? 8 : sizeof buf;
        if (!CASE("GetOwnerModuleFromTcp%sEntry.pid_%s.%s", v6 ? "6" : "", pn[i], bn[b])) continue;
        memset(&r, 0, sizeof r); memset(&r6, 0, sizeof r6);
        r.dwOwningPid = r6.dwOwningPid = i == 5 ? GetCurrentProcessId() : pid[i];
        r.dwState = r6.dwState = MIB_TCP_STATE_ESTAB;
        if (v6) CALL(GetOwnerModuleFromTcp6Entry(&r6, TCPIP_OWNER_MODULE_INFO_BASIC, b ? buf : NULL, &n));
        else CALL(GetOwnerModuleFromTcpEntry(&r, TCPIP_OWNER_MODULE_INFO_BASIC, b ? buf : NULL, &n));
        ROW("size_given=%d", (int)(b == 0 ? 0 : b == 1 ? 8 : sizeof buf));
    }
}

/* ==== metafile handles ==== */
static void grp_metafile(int arg)
{
    static const char *const fn[] = { "none", "DeleteObject", "DeleteDC", "CloseMetaFile", "ReleaseDC", "CloseEnhMetaFile", "DeleteMetaFile" }, *const kn[] = { "metafile_dc", "closed_metafile", "enh_metafile_dc", "closed_enh_metafile" };
    int k, f;
    (void)arg;
    for (k = 0; k < 4; k++) for (f = 0; f < 7; f++) {
        HANDLE h;
        DWORD before, after, last;
        LONGLONG r;
        DWORD e, x, again;
        if (!CASE("%s.%s", kn[k], fn[f])) continue;
        h = k < 2 ? (HANDLE)CreateMetaFileW(NULL) : (HANDLE)CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        if (k == 1) h = CloseMetaFile((HDC)h);
        if (k == 3) h = CloseEnhMetaFile((HDC)h);
        before = GetObjectType(h);
        switch (f) {
        case 0: CALL(0); break;
        case 1: CALL(DeleteObject(h)); break;
        case 2: CALL(DeleteDC((HDC)h)); break;
        case 3: CALL(CloseMetaFile((HDC)h) != NULL); break;
        case 4: CALL(ReleaseDC(NULL, (HDC)h)); break;
        case 5: CALL(CloseEnhMetaFile((HDC)h) != NULL); break;
        case 6: CALL(DeleteMetaFile((HMETAFILE)h)); break;
        }
        r = g_ret; e = g_err; x = g_exc;
        CALL(GetObjectType(h)); after = (DWORD)g_ret; last = g_err;
        CALL(DeleteObject(h)); again = (DWORD)g_ret;
        g_ret = r; g_err = e; g_exc = x;
        ROW("type_before=%lu type_after=%lu type_error=%ld DeleteObject_after=%lu", before, after, last == SEED ? -1L : (long)last, again);
    }
}

/* ==== console calls without a buffer ==== */
static void grp_console(int arg)
{
    static const char *const fn[] = { "WriteConsoleInputW", "WriteConsoleInputA", "WriteConsoleOutputW", "WriteConsoleOutputA", "ReadConsoleOutputW", "PeekConsoleInputW", "ReadConsoleInputW", "WriteConsoleW", "WriteConsoleOutputCharacterW",
        "WriteConsoleOutputAttribute" }, *const bn[] = { "null", "null.count_0", "noaccess", "good" };
    HANDLE in, out, std = GetStdHandle(STD_OUTPUT_HANDLE);
    int f, b, made = 0;
    BYTE *na, *g = guarded(4096, 4096, &na);
    (void)arg;
    in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    if (in == INVALID_HANDLE_VALUE) {
        FreeConsole();
        made = AllocConsole();
        SetStdHandle(STD_OUTPUT_HANDLE, std);
        in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    }
    out = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    INFO("setup", "allocated=%d input=%d output=%d", made, in != INVALID_HANDLE_VALUE, out != INVALID_HANDLE_VALUE);
    for (f = 0; f < 10; f++) for (b = 0; b < 4; b++) {
        DWORD n = 0x5555, len = b == 1 ? 0 : 1;
        void *p = b < 2 ? NULL : b == 2 ? (void *)na : (void *)g;
        COORD sz, at = { 0, 0 };
        SMALL_RECT rc = { 0, 0, 0, 0 };
        if (!CASE("%s.%s", fn[f], bn[b])) continue;
        sz.X = (SHORT)len; sz.Y = (SHORT)len;
        memset(g, 0, 64); *(WORD *)g = f < 2 ? MENU_EVENT : 'x';
        switch (f) {
        case 0: CALL(WriteConsoleInputW(in, p, len, &n)); break;
        case 1: CALL(WriteConsoleInputA(in, p, len, &n)); break;
        case 2: CALL(WriteConsoleOutputW(out, p, sz, at, &rc)); break;
        case 3: CALL(WriteConsoleOutputA(out, p, sz, at, &rc)); break;
        case 4: CALL(ReadConsoleOutputW(out, p, sz, at, &rc)); break;
        case 5: CALL(PeekConsoleInputW(in, p, len, &n)); break;
        case 6: { INPUT_RECORD q; DWORD m; memset(&q, 0, sizeof q); q.EventType = MENU_EVENT; WriteConsoleInputW(in, &q, 1, &m); CALL(ReadConsoleInputW(in, p, len, &n)); break; }
        case 7: CALL(WriteConsoleW(out, p, len, &n, NULL)); break;
        case 8: CALL(WriteConsoleOutputCharacterW(out, p, len, at, &n)); break;
        case 9: CALL(WriteConsoleOutputAttribute(out, p, len, at, &n)); break;
        }
        ROW("count=%lX rect=%d,%d,%d,%d", n, rc.Left, rc.Top, rc.Right, rc.Bottom);
    }
}

/* ==== control calls on an overlapped handle ==== */
static void grp_fsctl(int arg)
{
    static const struct { const char *n; int file; DWORD code, out; int in; } c[] = {
        { "GET_REPARSE_POINT.enough", 0, FSCTL_GET_REPARSE_POINT, 4096, 0 }, { "GET_REPARSE_POINT.small_24", 0, FSCTL_GET_REPARSE_POINT, 24, 0 }, { "GET_REPARSE_POINT.small_4", 0, FSCTL_GET_REPARSE_POINT, 4, 0 },
        { "GET_REPARSE_POINT.no_buffer", 0, FSCTL_GET_REPARSE_POINT, 0, 0 }, { "GET_REPARSE_POINT.no_link", 1, FSCTL_GET_REPARSE_POINT, 4096, 0 },
        { "QUERY_ALLOCATED_RANGES.enough", 1, FSCTL_QUERY_ALLOCATED_RANGES, 4096, 1 }, { "QUERY_ALLOCATED_RANGES.room_for_1", 1, FSCTL_QUERY_ALLOCATED_RANGES, 16, 1 },
        { "QUERY_ALLOCATED_RANGES.room_for_0", 1, FSCTL_QUERY_ALLOCATED_RANGES, 8, 1 }, { "QUERY_ALLOCATED_RANGES.no_buffer", 1, FSCTL_QUERY_ALLOCATED_RANGES, 0, 1 }, { "QUERY_ALLOCATED_RANGES.no_input", 1, FSCTL_QUERY_ALLOCATED_RANGES, 4096, 0 },
        { "GET_RETRIEVAL_POINTERS.enough", 1, FSCTL_GET_RETRIEVAL_POINTERS, 4096, 2 }, { "GET_RETRIEVAL_POINTERS.room_for_1", 1, FSCTL_GET_RETRIEVAL_POINTERS, 32, 2 }, { "GET_RETRIEVAL_POINTERS.past_end", 1, FSCTL_GET_RETRIEVAL_POINTERS, 4096, 3 },
        { "ENUM_USN_DATA.enough", 2, FSCTL_ENUM_USN_DATA, 65536, 4 }, { "ENUM_USN_DATA.small", 2, FSCTL_ENUM_USN_DATA, 4, 4 }, { "ENUM_USN_DATA.room_for_no_record", 2, FSCTL_ENUM_USN_DATA, 16, 4 },
        { "ENUM_USN_DATA.past_end", 2, FSCTL_ENUM_USN_DATA, 65536, 5 }, { "ENUM_USN_DATA.no_input", 2, FSCTL_ENUM_USN_DATA, 65536, 0 }, { "ENUM_USN_DATA.on_a_file", 1, FSCTL_ENUM_USN_DATA, 65536, 4 },
        { "GET_DRIVE_LAYOUT_EX.enough", 3, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, 65536, 0 }, { "GET_DRIVE_LAYOUT_EX.small", 3, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, 60, 0 }, { "GET_DRIVE_LAYOUT_EX.no_buffer", 3, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, 0, 0 },
        { "GET_DRIVE_LAYOUT_EX.on_a_file", 1, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, 65536, 0 }, { "unknown_code.on_a_file", 1, 0x9FFFC, 64, 0 } };
    static const char *const mode[] = { "overlapped.event_reset", "overlapped.event_set", "overlapped.no_event", "overlapped_handle.no_overlapped", "plain_handle.no_overlapped", "plain_handle.with_overlapped" };
    static LONGLONG out[8192];
    WCHAR p[MAX_PATH], tgt[MAX_PATH], cmd[700];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE h;
    LARGE_INTEGER z;
    DWORD n;
    int i, m;
    (void)arg;
    CreateDirectoryW(path_in(tgt, L"target"), NULL);
    _snwprintf(cmd, 700, L"cmd.exe /c mklink /j \"%ls\\junction\" \"%ls\"", g_dir, tgt);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    h = CreateFileW(path_in(p, L"sparse.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
    for (i = 0; i < 3; i++) { z.QuadPart = i * 0x100000LL; SetFilePointerEx(h, z, NULL, FILE_BEGIN); WriteFile(h, out, 65536, &n, NULL); }
    FlushFileBuffers(h);
    CloseHandle(h);
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (m = 0; m < 6; m++) {
        static const WCHAR *const nm[] = { L"junction", L"sparse.bin", L"\\\\.\\C:", L"\\\\.\\PhysicalDrive0" };
        FILE_ALLOCATED_RANGE_BUFFER q;
        STARTING_VCN_INPUT_BUFFER vcn;
        struct { DWORDLONG ref; LONGLONG lo, hi; } mft;
        void *in = NULL;
        DWORD nin = 0, e2 = 0, n2 = 0x5555;
        OVERLAPPED ov;
        LONGLONG r;
        DWORD e, x;
        int ev = -1, g2 = -1;
        if (!CASE("%s.%s", c[i].n, mode[m])) continue;
        h = CreateFileW(c[i].file < 2 ? path_in(p, nm[c[i].file]) : nm[c[i].file], c[i].file == 0 ? 0 : GENERIC_READ, 7, NULL, OPEN_EXISTING,
                        (m < 4 ? FILE_FLAG_OVERLAPPED : 0) | FILE_FLAG_BACKUP_SEMANTICS | (c[i].file == 0 ? FILE_FLAG_OPEN_REPARSE_POINT : 0), NULL);
        if (h == INVALID_HANDLE_VALUE) { char s[40]; snprintf(s, sizeof s, "open_%lu", GetLastError()); SKIPROW(s); continue; }
        q.FileOffset.QuadPart = 0; q.Length.QuadPart = 0x400000;
        vcn.StartingVcn.QuadPart = c[i].in == 3 ? 0x100000 : 0;
        mft.ref = c[i].in == 5 ? 0x00FFFFFFFFFFULL : 0; mft.lo = 0; mft.hi = 0x7FFFFFFFFFFFFFFFLL;
        if (c[i].in == 1) { in = &q; nin = sizeof q; }
        if (c[i].in == 2 || c[i].in == 3) { in = &vcn; nin = sizeof vcn; }
        if (c[i].in >= 4) { in = &mft; nin = sizeof mft; }
        memset(&ov, 0, sizeof ov);
        ov.Internal = 0x7777; ov.InternalHigh = 0x7777;
        if (m < 2 || m == 5) ov.hEvent = CreateEventW(NULL, TRUE, m == 1, NULL);
        n = 0x5555;
        CALL(DeviceIoControl(h, c[i].code, in, nin, c[i].out ? out : NULL, c[i].out, &n, m == 3 || m == 4 ? NULL : &ov));
        r = g_ret; e = g_err; x = g_exc;
        if (m < 3 || m == 5) {
            if (ov.hEvent) ev = WaitForSingleObject(ov.hEvent, !r && e == ERROR_IO_PENDING ? 1000 : 0) == 0;
            if (ov.Internal != 0x7777) { SetLastError(SEED); g2 = GetOverlappedResult(h, &ov, &n2, !r && e == ERROR_IO_PENDING); e2 = GetLastError(); }
        }
        g_ret = r; g_err = e; g_exc = x;
        if (m == 3 || m == 4) ROW("bytes=%lX", n);
        else ROW("bytes=%lX internal=%08lX high=%lX event=%d GetOverlappedResult=%d/%ld bytes=%lX", n, (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh, ev, g2, e2 == SEED ? -1L : (long)e2, n2);
        if (ov.hEvent) CloseHandle(ov.hEvent);
        CloseHandle(h);
    }
}

/* ==== handles without SYNCHRONIZE ==== */
typedef struct { HANDLE x; int f; volatile LONG step, cb, fired; LONGLONG ret; DWORD err, exc, un; } WJob;
static VOID CALLBACK w_cb(void *p, BOOLEAN timeout) { WJob *j = p; j->fired = timeout ? 2 : 1; InterlockedIncrement(&j->cb); }
static VOID CALLBACK w_tp(PTP_CALLBACK_INSTANCE i, void *p, PTP_WAIT w, TP_WAIT_RESULT r) { WJob *j = p; (void)i; (void)w; j->fired = (LONG)r + 1; InterlockedIncrement(&j->cb); }
static DWORD WINAPI w_run(void *p)
{
    WJob *j = p;
    HANDLE wt = NULL;
    PTP_WAIT w = NULL;
    FILETIME ft;
    PF(BOOL, (WINAPI *ex))(PTP_WAIT, HANDLE, FILETIME *, void *) = GET(g_k32, "SetThreadpoolWaitEx");
    ft.dwLowDateTime = (DWORD)-3000000; ft.dwHighDateTime = 0xFFFFFFFF;       /* 300 ms */
    j->step = 1;
    if (j->f < 2) CALL(RegisterWaitForSingleObject(&wt, j->x, w_cb, j, 300, WT_EXECUTEONLYONCE | (j->f ? WT_EXECUTEINWAITTHREAD : 0)));
    else {
        w = CreateThreadpoolWait(w_tp, j, NULL);
        if (j->f == 2) CALL((SetThreadpoolWait(w, j->x, &ft), 1));
        else CALL(ex ? ex(w, j->x, &ft, NULL) : -7);
    }
    j->ret = g_ret; j->err = g_err; j->exc = g_exc;
    j->step = 2;
    Sleep(500);
    if (wt) { j->step = 3; SetLastError(SEED); j->un = UnregisterWaitEx(wt, NULL) ? 1 : GetLastError(); }
    if (w) { j->step = 3; SetThreadpoolWait(w, NULL, NULL); j->step = 4; WaitForThreadpoolWaitCallbacks(w, TRUE); CloseThreadpoolWait(w); }
    j->step = 9;
    return 0;
}
static void grp_nosync(int arg)
{
    static const char *const hn[] = { "event_all", "event_modify_only", "process_query_only", "file_without_synchronize", "closed", "null", "pseudo_process" };
    static const char *const fn[] = { "RegisterWaitForSingleObject", "RegisterWaitForSingleObject.in_wait_thread", "SetThreadpoolWait", "SetThreadpoolWaitEx" };
    int h, f;
    (void)arg;
    for (h = 0; h < 7; h++) for (f = 0; f < 4; f++) {
        HANDLE ev, x = NULL, t;
        WJob *j;
        int closing = 0;
        if (!CASE("%s.%s", hn[h], fn[f])) continue;
        ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        if (h == 0) x = ev;
        if (h == 1) DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &x, EVENT_MODIFY_STATE, FALSE, 0);
        if (h == 2) x = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if (h == 3) { WCHAR p[MAX_PATH]; HANDLE q = CreateFileW(path_in(p, L"ns.bin"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); DuplicateHandle(GetCurrentProcess(), q, GetCurrentProcess(), &x, FILE_WRITE_DATA, FALSE, 0); CloseHandle(q); }
        if (h == 4) { DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &x, 0, FALSE, DUPLICATE_SAME_ACCESS); closing = 1; }
        if (h == 6) x = GetCurrentProcess();
        j = calloc(1, sizeof *j);
        j->x = x; j->f = f; j->err = SEED;
        t = CreateThread(NULL, 0, w_run, j, CREATE_SUSPENDED, NULL);
        if (closing) CloseHandle(x);        /* after the thread exists, or the thread could get this handle number */
        ResumeThread(t);
        WaitForSingleObject(t, 1500);
        g_ret = j->step >= 2 ? j->ret : -99; g_err = j->err; g_exc = j->exc;
        ROW("step=%ld (9: all calls came back) callbacks=%ld reason=%ld unregister=%lu", j->step, j->cb, j->fired, j->un);
        if (j->step != 9 || g_exc) NEXT_PROCESS();       /* the pool of this process may be blocked */
    }
}

/* ==== sockets that cannot receive: what sweep117 did not reach ==== */
typedef struct { SOCKET s; int f; volatile LONG done; LONGLONG ret; DWORD err, n, wait, apc_err; int apc; OVERLAPPED ov; char b[64]; } SJob;
static VOID CALLBACK s_done(DWORD e, DWORD n, OVERLAPPED *o) { SJob *j = CONTAINING_RECORD(o, SJob, ov); (void)n; j->apc++; j->apc_err = e; }
static DWORD WINAPI s_worker(void *q)
{
    SJob *j = q;
    WSABUF wb;
    DWORD fl = 0;
    wb.len = sizeof j->b; wb.buf = j->b;
    SetLastError(SEED);
    switch (j->f) {
    case 0: j->ret = ReadFile((HANDLE)j->s, j->b, sizeof j->b, &j->n, NULL); break;
    case 1: j->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); j->ret = ReadFile((HANDLE)j->s, j->b, sizeof j->b, &j->n, &j->ov); break;
    case 2: j->ret = ReadFileEx((HANDLE)j->s, j->b, sizeof j->b, &j->ov, s_done); break;
    case 3: j->ret = recv(j->s, j->b, sizeof j->b, 0); break;
    case 4: j->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); j->ret = WSARecv(j->s, &wb, 1, &j->n, &fl, &j->ov, NULL); break;
    case 5: j->ret = WriteFile((HANDLE)j->s, j->b, 1, &j->n, NULL); break;
    }
    j->err = GetLastError();
    if (j->f == 2) j->wait = SleepEx(100, TRUE);
    else if (j->ov.hEvent) j->wait = WaitForSingleObject(j->ov.hEvent, 100);
    InterlockedExchange(&j->done, 1);
    return 0;
}
static void grp_sockread(int arg)
{
    static const char *const sn[] = { "tcp_peer_closed", "udp_unbound", "udp_bound_shutdown_receive", "udp_unbound_shutdown_receive" };
    static const char *const fn[] = { "ReadFile.no_overlapped", "ReadFile.overlapped", "ReadFileEx", "recv", "WSARecv.overlapped", "WriteFile.no_overlapped" };
    WSADATA wd;
    int s, f;
    (void)arg;
    WSAStartup(MAKEWORD(2, 2), &wd);
    for (s = 0; s < 4; s++) for (f = 0; f < 6; f++) {
        SOCKET x, l, y;
        struct sockaddr_in a;
        int len = sizeof a, sd = 0;
        SJob *j;
        HANDLE t;
        if (!CASE("plain_socket.%s.%s", sn[s], fn[f])) continue;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        x = WSASocketW(AF_INET, s ? SOCK_DGRAM : SOCK_STREAM, 0, NULL, 0, 0);
        if (s == 2) bind(x, (struct sockaddr *)&a, sizeof a);
        if (!s) {
            l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &len);
            connect(x, (struct sockaddr *)&a, sizeof a);
            y = accept(l, NULL, NULL);
            closesocket(y); closesocket(l); Sleep(20);
        }
        if (s >= 2) sd = shutdown(x, SD_RECEIVE) ? WSAGetLastError() : 0;
        j = calloc(1, sizeof *j);
        j->s = x; j->f = f; j->n = 0x5555;
        t = CreateThread(NULL, 0, s_worker, j, 0, NULL);
        WaitForSingleObject(t, 400);
        g_ret = j->done ? j->ret : -99; g_err = j->done ? j->err : SEED;
        ROW("ends=%ld count=%lX shutdown=%d wait=%lX internal=%08lX callbacks=%d/%lu", j->done, j->done ? j->n : 0, sd, j->done ? j->wait : 0, (unsigned long)j->ov.Internal, j->apc, j->apc_err);
        if (!j->done) NEXT_PROCESS();       /* closing the socket of a blocked synchronous read blocks too */
        closesocket(x);
    }
}

/* ==== Draw of the web browser control and of its document ==== */
static void pump(DWORD ms)
{
    MSG m;
    DWORD t = GetTickCount();
    do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(10); } while (GetTickCount() - t < ms);
}
static void draw(const char *what, IUnknown *u)
{
    static const struct { const char *n; int mode; RECTL r; } c[] = {
        { "text.down", MM_TEXT, { 0, 0, 100, 100 } }, { "text.up", MM_TEXT, { 0, 100, 100, 0 } }, { "text.right_to_left", MM_TEXT, { 100, 0, 0, 100 } }, { "text.empty", MM_TEXT, { 10, 10, 10, 10 } },
        { "lometric.up", MM_LOMETRIC, { 0, 0, 200, -200 } }, { "lometric.down", MM_LOMETRIC, { 0, -200, 200, 0 } }, { "lometric.positive", MM_LOMETRIC, { 0, 0, 200, 200 } }, { "himetric.up", MM_HIMETRIC, { 0, 0, 2000, -2000 } },
        { "anisotropic.up", MM_ANISOTROPIC, { 0, 100, 100, 0 } }, { "null_dc", MM_TEXT, { 0, 0, 100, 100 } }, { "bad_dc", MM_TEXT, { 0, 0, 100, 100 } }, { "deleted_dc", MM_TEXT, { 0, 0, 100, 100 } },
        { "bitmap_as_dc", MM_TEXT, { 0, 0, 100, 100 } } };
    IViewObject *vo = NULL;
    int i, k;
    IUnknown_QueryInterface(u, &IID_IViewObject, (void **)&vo);
    for (i = 0; i < 13; i++) for (k = 0; k < 2; k++) {
        HDC dc, d;
        HBITMAP bm;
        BITMAPINFO bi;
        DWORD *px = NULL;
        int x, y, x0 = 999, y0 = 999, x1 = -1, y1 = -1;
        RECTL rl = c[i].r;
        RECT rc;
        if (!CASE("%s.%s.%s", what, k ? "OleDraw" : "Draw", c[i].n)) continue;
        if (!vo) { SKIPROW("no_IViewObject"); continue; }
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -200; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        dc = CreateCompatibleDC(NULL);
        bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
        SelectObject(dc, bm);
        for (x = 0; x < 200 * 200; x++) px[x] = 0x123456;
        SetMapMode(dc, c[i].mode);
        if (c[i].mode == MM_ANISOTROPIC) { SetWindowExtEx(dc, 100, 100, NULL); SetViewportExtEx(dc, 100, -100, NULL); SetViewportOrgEx(dc, 0, 100, NULL); }
        d = i == 9 ? NULL : i == 10 ? (HDC)(ULONG_PTR)0xDEAD : i == 12 ? (HDC)bm : dc;
        if (i == 11) { d = CreateCompatibleDC(NULL); DeleteDC(d); }
        rc.left = rl.left; rc.top = rl.top; rc.right = rl.right; rc.bottom = rl.bottom;
        if (k) CALL(OleDraw(u, DVASPECT_CONTENT, d, &rc));
        else CALL(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, d, &rl, NULL, NULL, 0));
        GdiFlush();
        for (y = 0; y < 200; y++) for (x = 0; x < 200; x++) if ((px[y * 200 + x] & 0xFFFFFF) != 0x123456) { if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y; }
        if (x1 < 0) ROWST("nothing drawn");
        else ROWST("drawn=%d,%d-%d,%d first=%06lX last=%06lX", x0, y0, x1, y1, px[(y0 + (y1 - y0 > 4 ? 2 : 0)) * 200 + x0] & 0xFFFFFF, px[(y1 - (y1 - y0 > 4 ? 2 : 0)) * 200 + x0] & 0xFFFFFF);
        DeleteDC(dc);
        DeleteObject(bm);
    }
    if (vo) IViewObject_Release(vo);
}
static void grp_draw(int arg)
{
    static const char html[] = "<html><body style=\"margin:0;border:0;overflow:hidden;background:#0000ff\"><div style=\"height:20px;background:#ff0000\"></div></body></html>";
    HMODULE atl = LoadLibraryW(L"atl.dll");
    PF(BOOL, (WINAPI *init))(void) = atl ? GET(atl, "AtlAxWinInit") : NULL;
    PF(HRESULT, (WINAPI *ctl))(HWND, IUnknown **) = atl ? GET(atl, "AtlAxGetControl") : NULL;
    IUnknown *un = NULL;
    IWebBrowser2 *wb = NULL;
    IDispatch *dd = NULL;
    IPersistStreamInit *ps = NULL;
    HWND top, ax;
    READYSTATE rs = 0;
    HRESULT hr = E_FAIL;
    int i;
    (void)arg;
    INFO("start", "atl=%d", init && ctl);
    OleInitialize(NULL);
    if (init) init();
    top = CreateWindowExW(0, L"STATIC", L"q1440", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 500, 400, NULL, NULL, GetModuleHandleW(NULL), NULL);
    ax = CreateWindowExW(0, L"AtlAxWin", L"about:blank", WS_CHILD | WS_VISIBLE, 0, 0, 480, 360, top, NULL, GetModuleHandleW(NULL), NULL);
    for (i = 0; i < 60; i++) {
        if (i == 20 && !un) ax = CreateWindowExW(0, L"AtlAxWin", L"Shell.Explorer.2", WS_CHILD | WS_VISIBLE, 0, 0, 480, 360, top, NULL, GetModuleHandleW(NULL), NULL);     /* no control by address */
        pump(100);
        if (!un && ctl) ctl(ax, &un);
        if (un && !wb) IUnknown_QueryInterface(un, &IID_IWebBrowser2, (void **)&wb);
        if (wb && !IWebBrowser2_get_ReadyState(wb, &rs) && rs == READYSTATE_COMPLETE && i > 4) break;
    }
    if (wb) IWebBrowser2_get_Document(wb, &dd);
    if (wb && !dd) {
        BSTR u = SysAllocString(L"about:blank");
        VARIANT v;
        VariantInit(&v);
        IWebBrowser2_Navigate(wb, u, &v, &v, &v, &v);
        pump(2000);
        IWebBrowser2_get_Document(wb, &dd);
    }
    INFO("host", "browser=%d document=%d ready_state=%d", wb != NULL, dd != NULL, (int)rs);
    if (dd && !IDispatch_QueryInterface(dd, &IID_IPersistStreamInit, (void **)&ps)) {
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof html - 1);
        IStream *st = NULL;
        memcpy(GlobalLock(g), html, sizeof html - 1);
        GlobalUnlock(g);
        CreateStreamOnHGlobal(g, TRUE, &st);
        hr = IPersistStreamInit_Load(ps, st);
        pump(1500);
    }
    INFO("setup", "browser=%d document=%d ready_state=%d load=%08lX", wb != NULL, dd != NULL, (int)rs, hr);
    if (wb) draw("control", (IUnknown *)wb);
    if (dd) draw("document", (IUnknown *)dd);
}

static const Group groups[] = {
    { "netmix_env", grp_env, 0, 0, 5000 },
    { "timeouts", grp_timeouts, 0, 0, 12000 },
    { "cookies", grp_cookies, 0, 0, 25000 },
    { "owner", grp_owner, 0, 0, 5000 },
    { "metafile", grp_metafile, 0, 0, 5000 },
    { "console", grp_console, 0, 0, 5000 },
    { "fsctl", grp_fsctl, 0, 0, 15000 },
    { "sockread", grp_sockread, 0, 0, 15000 },
    { "draw", grp_draw, 0, 0, 25000 },
    { "nosync", grp_nosync, 0, 0, 40000 },
};

int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440net"); }
