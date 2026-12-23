/*
 * sweep149_oracle.c - suite "q1440net2": the rest of the cookie questions (134, 94) and receive timeouts (107).
 * Frame and output: see q1440.h. Every host name goes to the server in this process; nothing leaves the machine.
 *   expires   odd forms of Expires, in WinINet and WinHTTP
 *   domain    a cookie whose domain is the single label of its own host
 *   export    the time ExportCookieFileW writes
 *   import    last error and cookies of ImportCookieFileW with good and bad lines in one file
 *   securelo  Secure cookies over plain http, to localhost and to others
 *   redirect  the program's own headers on the way to another place
 *   limit     the exact length of the Cookie header of WinHTTP, what its 50 cookies count for, WinINet with several MB
 *   drip      an answer in small pieces: does the receive timeout start again with every piece
 */
#include "q1440.h"
#include "http1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#endif

/* ==== the server: it notes the requests and answers as the path says ==== */
typedef struct { int port, nlines, ncook; size_t len; char req[200], host[80], own[160], cookie[3000]; } Seen;
static Seen g_seen[8];
static volatile LONG g_nreq;
static SOCKET g_ls[2];
static int g_pt[2];
static char *g_reply;                   /* extra header lines of the next answers */
static CRITICAL_SECTION g_slock;
static int g_piece, g_gap, g_pieces, g_silence = 3000;    /* drip */
static void grab(const char *in, const char *name, char *out, size_t n)
{
    const char *q = strstr(in, name), *e;
    out[0] = 0;
    if (q && (e = strstr(q += strlen(name), "\r\n")) != NULL) snprintf(out, n, "%.*s", (int)((size_t)(e - q) < n - 1 ? (size_t)(e - q) : n - 1), q);
}
static DWORD WINAPI conn(void *p)
{
    SOCKET s = (SOCKET)(ULONG_PTR)p;
    size_t cap = 12u << 20, n = 0;
    char *in = malloc(cap), *q, *e, o[3000];
    struct sockaddr_in a;
    int al = sizeof a, r, k;
    Seen *w, t;
    if (!in) { closesocket(s); return 0; }
    in[0] = 0;
    while (n < cap - 1 && (r = recv(s, in + n, (int)(cap - 1 - n > 65536 ? 65536 : cap - 1 - n), 0)) > 0) { size_t f = n > 3 ? n - 3 : 0; n += (size_t)r; in[n] = 0; if (strstr(in + f, "\r\n\r\n")) break; }
    memset(&t, 0, sizeof t);
    getsockname(s, (struct sockaddr *)&a, &al);
    t.port = ntohs(a.sin_port) == g_pt[1];
    if ((e = strstr(in, " HTTP/")) != NULL) snprintf(t.req, sizeof t.req, "%.*s", (int)(e - in), in);
    grab(in, "\r\nHost: ", t.host, sizeof t.host);
    grab(in, "\r\nX-Own: ", t.own, sizeof t.own);
    grab(in, "\r\nAuthorization: ", t.own + strlen(t.own), 60);
    for (q = in; (q = strstr(q, "\r\nCookie: ")) != NULL; q = e) {
        const char *c;
        q += 10; e = strstr(q, "\r\n");
        if (!e) break;
        t.nlines++; t.len += (size_t)(e - q);
        for (c = q; c && c < e; c = strstr(c, "; ") ? strstr(c, "; ") + 2 : NULL) t.ncook++;
        snprintf(t.cookie + strlen(t.cookie), sizeof t.cookie - strlen(t.cookie), "%s%.*s", t.cookie[0] ? " | " : "", (int)(e - q > 2000 ? 2000 : e - q), q);
    }
    EnterCriticalSection(&g_slock);
    w = &g_seen[g_nreq & 7]; *w = t; g_nreq++;
    LeaveCriticalSection(&g_slock);
    if (strstr(t.req, "/dripnone")) Sleep((DWORD)g_silence);
    else if (strstr(t.req, "/drip")) {
        int head = strstr(t.req, "/driphead") != NULL, silent = strstr(t.req, "/dripsilent") != NULL;
        k = snprintf(o, sizeof o, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Pad: 0123456789012345678901234567890123456789\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", silent ? 100 : g_piece * g_pieces);
        BOOL nd = TRUE; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof nd);
        if (!head) send(s, o, k, 0);
        else for (r = 0; r < k; ) { int m = k / g_pieces + 1; if (m > k - r) m = k - r; if (send(s, o + r, m, 0) <= 0) break; r += m; Sleep((DWORD)g_gap); }
        for (r = 0; r < g_pieces; r++) { if (silent && r == 1) { Sleep((DWORD)g_silence); break; } if (!head) Sleep((DWORD)g_gap); if (send(s, "0123456789", g_piece, 0) <= 0) break; }
    } else if ((q = strstr(t.req, "/go?")) != NULL) {
        k = snprintf(o, sizeof o, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", q + 4);
        send(s, o, k, 0);
    } else {
        k = snprintf(o, sizeof o, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n%.2500s\r\nok", g_reply ? g_reply : "");
        send(s, o, k, 0);
    }
    shutdown(s, SD_SEND);
    recv(s, in, 1000, 0);
    closesocket(s);
    free(in);
    return 0;
}
static DWORD WINAPI lst(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, conn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static void *g_direct; static HINTERNET g_idirect;
static void net(void)
{
    WSADATA wd;
    WCHAR proxy[60];
    char pa[60];
    int i;
    WSAStartup(MAKEWORD(2, 2), &wd);
    InitializeCriticalSection(&g_slock);
    for (i = 0; i < 2; i++) {
        struct sockaddr_in a;
        int len = sizeof a;
        memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        g_ls[i] = socket(AF_INET, SOCK_STREAM, 0);
        bind(g_ls[i], (struct sockaddr *)&a, sizeof a); listen(g_ls[i], 50);
        getsockname(g_ls[i], (struct sockaddr *)&a, &len); g_pt[i] = ntohs(a.sin_port);
        CloseHandle(CreateThread(NULL, 0, lst, (void *)(ULONG_PTR)g_ls[i], 0, NULL));
    }
    g_port = g_pt[0];
    winhttp();
    _snwprintf(proxy, 60, L"127.0.0.1:%d", g_port); snprintf(pa, sizeof pa, "127.0.0.1:%d", g_port);
    g_ises = InternetOpenA("q1440", INTERNET_OPEN_TYPE_PROXY, pa, NULL, 0); g_idirect = InternetOpenA("q1440", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (h_open) { g_ses = h_open(L"q1440", 3, proxy, NULL, 0); g_direct = h_open(L"q1440", 1, NULL, NULL, 0); }
    (void)server; (void)get;
}
/* one GET; http: 1 WinHTTP, 0 WinINet; direct: past the proxy (localhost, 127.0.0.1). The error, 0 when it worked */
static DWORD fetch(int http, int direct, const char *host, int port, const char *path, const char *head, const char *reply)
{
    char b[600];
    DWORD n = 0, e = 0;
    g_reply = (char *)reply;
    if (http) {
        WCHAR hw[120], pw[300], xw[300];
        void *c, *r;
        _snwprintf(hw, 120, L"%hs", host); _snwprintf(pw, 300, L"%hs", path); _snwprintf(xw, 300, L"%hs", head ? head : "");
        c = h_conn(direct ? g_direct : g_ses, hw, (WORD)port, 0); r = c ? h_req(c, NULL, pw, NULL, NULL, NULL, 0) : NULL;
        if (!r || !h_send(r, head ? xw : NULL, head ? (DWORD)-1 : 0, NULL, 0, 0, 0) || !h_recv(r, NULL)) e = GetLastError();
        else while (h_read(r, b, sizeof b, &n) && n) ;
        if (r) h_close(r);
        if (c) h_close(c);
    } else {
        HINTERNET u;
        snprintf(b, sizeof b, "http://%s%s", host, path);
        if (port != 80) snprintf(b, sizeof b, "http://%s:%d%s", host, port, path);
        u = InternetOpenUrlA(direct ? g_idirect : g_ises, b, head, head ? (DWORD)-1 : 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI, 0);
        if (!u) e = GetLastError();
        else { while (InternetReadFile(u, b, sizeof b, &n) && n) ; InternetCloseHandle(u); }
    }
    g_reply = NULL;
    return e;
}
static Seen last(void) { Seen s; EnterCriticalSection(&g_slock); s = g_seen[(g_nreq - 1) & 7]; LeaveCriticalSection(&g_slock); return s; }
static const char *const wn[] = { "WinINet", "WinHTTP" };

typedef struct { DWORD ver; char *name, *value, *domain, *path; DWORD flags; FILETIME exp; BOOL set; } Ck2;       /* INTERNET_COOKIE2, with wide strings */
static int stored(const char *url, const WCHAR *name, FILETIME *ft)     /* -1 no function or not there, 0 session, 1 with a time */
{
    PF(DWORD, (WINAPI *g2))(const WCHAR *, const WCHAR *, DWORD, Ck2 **, DWORD *) = GET(LoadLibraryW(L"wininet.dll"), "InternetGetCookieEx2");
    Ck2 *c = NULL;
    DWORD n = 0;
    WCHAR u[200];
    int r = -1;
    _snwprintf(u, 200, L"%hs", url);
    if (!g2 || g2(u, name, 0x2000 /* HTTPONLY too */, &c, &n) || !n || !c) return -1;
    r = c[0].set != 0; *ft = c[0].exp;
    return r;
}

static void grp_expires(int arg)
{
    static const char *const e[] = { "Fri, 01 Jan 2038 00:00:00 GMT", "\"Fri, 01 Jan 2038 00:00:00 GMT\"", "Fri,01Jan203800:00:00GMT", "Fri, 01-Jan-2038 00:00:00 GMT", "Friday, 01-Jan-38 00:00:00 GMT", "Fri, 01 Jan 38 00:00:00 GMT", "Fri Jan  1 00:00:00 2038", "01 Jan 2038 00:00:00 GMT", "01 Jan 2038", "Fri, 01 Jan 2038 00:00:00", "Fri, 01 Jan 2038 00:00 GMT", "Fri, 1 Jan 2038 0:0:0 GMT", "Mon, 01 Jan 2038 00:00:00 GMT", "Fri, 01 Jan 2038 00:00:00 UTC", "Fri, 01 Jan 2038 00:00:00 +0200", "Fri, 01 January 2038 00:00:00 GMT", "fri, 01 jan 2038 00:00:00 gmt", "2038-01-01T00:00:00Z", "2038-01-01 00:00:00", "Fri, 32 Jan 2038 00:00:00 GMT", "Fri, 01 Jan 2038 25:00:00 GMT", "Fri, 01 Jan 2039 00:00:00 GMT", "Fri, 01 Jan 2500 00:00:00 GMT", "Fri, 01 Jan 9999 23:59:59 GMT", "Sat, 01 Jan 1600 00:00:00 GMT", "Mon, 01 Jan 1601 00:00:00 GMT", "Sun, 01 Jan 1899 00:00:00 GMT", "Thu, 01 Jan 1970 00:00:00 GMT", "Fri, 01 Jan 99 00:00:00 GMT", "Fri, 01 Jan 69 00:00:00 GMT", "Fri, 01 Jan 70 00:00:00 GMT", "", "0", "-1", "never", "2145916800", "Fri, 01 Jan 2038 00:00:00 GMT; expires=Thu, 01 Jan 1998 00:00:00 GMT", "Thu, 01 Jan 1998 00:00:00 GMT; expires=Fri, 01 Jan 2038 00:00:00 GMT", "Thu, 01 Jan 1998 00:00:00 GMT; max-age=1000", "Fri, 01 Jan 2038 00:00:00 GMT; max-age=0", " Fri, 01 Jan 2038 00:00:00 GMT " };
    int i, w;
    (void)arg;
    net();
    for (i = 0; i < (int)(sizeof e / sizeof *e); i++) for (w = 0; w < 2; w++) {
        char host[60], url[80], head[300];
        FILETIME ft = { 0, 0 };
        SYSTEMTIME st = { 0 };
        Seen a, b;
        int k;
        if (!CASE("%s.%02d_[%s]", wn[w], i, e[i])) continue;
        snprintf(host, sizeof host, "e%d.expires%d.test", i, w); snprintf(url, sizeof url, "http://%s/", host);
        CALL(fetch(w, 0, host, 80, "/", NULL, "Set-Cookie: old=1\r\n"));
        snprintf(head, sizeof head, "Set-Cookie: old=2; expires=%s\r\nSet-Cookie: new=1; expires=%s\r\n", e[i], e[i]);
        fetch(w, 0, host, 80, "/", NULL, head); a = last();
        fetch(w, 0, host, 80, "/", NULL, NULL); b = last();
        k = w ? -1 : stored(url, L"new", &ft);
        if (k == 1) FileTimeToSystemTime(&ft, &st);
        ROW("(first request's error) sent_before=[%s] sent_afterwards=[%s] stored=%s %04d-%02d-%02dT%02d:%02d:%02d", a.cookie, b.cookie, w ? "not_asked" : k < 0 ? "no" : k ? "until" : "session", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
}
static void grp_domain(int arg)
{
    static const struct { const char *n, *host, *dom; int direct; } c[] = { { "own_label", "q1440pc", "q1440pc", 0 }, { "own_label_with_dot", "q1440pc", ".q1440pc", 0 }, { "own_label_other_case", "q1440pc", "Q1440PC", 0 }, { "own_label.no_domain", "q1440pc", NULL, 0 }, { "own_two_labels", "a.q1440pc", "a.q1440pc", 0 }, { "last_label_of_two", "a.q1440pc", "q1440pc", 0 }, { "localhost", "localhost", "localhost", 1 }, { "localhost_with_dot", "localhost", ".localhost", 1 }, { "localhost.no_domain", "localhost", NULL, 1 }, { "address", "127.0.0.1", "127.0.0.1", 1 }, { "address_with_dot", "127.0.0.1", ".127.0.0.1", 1 }, { "end_of_the_address", "127.0.0.1", "0.0.1", 1 } };
    int i, w;
    (void)arg;
    net();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (w = 0; w < 2; w++) {
        char h[200], sub[80], url[100];
        Seen a, b;
        DWORD e;
        int port = c[i].direct ? g_pt[0] : 80;
        if (!CASE("%s.%s", wn[w], c[i].n)) continue;
        if (c[i].dom) snprintf(h, sizeof h, "Set-Cookie: d%d=1; domain=%s\r\n", i, c[i].dom); else snprintf(h, sizeof h, "Set-Cookie: d%d=1\r\n", i);
        CALL(fetch(w, c[i].direct, c[i].host, port, "/", NULL, h));
        e = fetch(w, c[i].direct, c[i].host, port, "/", NULL, NULL); a = last();
        memset(&b, 0, sizeof b);
        snprintf(sub, sizeof sub, "sub.%s", c[i].host); snprintf(url, sizeof url, "http://%s/", c[i].host);
        if (!c[i].direct) { fetch(w, 0, sub, 80, "/", NULL, NULL); b = last(); }
        ROW("second_request=%lu sent=[%s] sent_to_sub.=[%s]", e, a.cookie, b.cookie);
        if (!w) InternetSetCookieA(url, NULL, "x=1; expires=Thu, 01 Jan 1998 00:00:00 GMT");
        NEXT_PROCESS();
    }
}
typedef BOOL (WINAPI *exp_t)(const WCHAR *, BOOL);
static ULONGLONG u64(FILETIME f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static void grp_export(int arg)
{
    static const struct { const char *n, *d; LONGLONG unix_s; } c[] = { { "2030", "Tue, 01 Jan 2030 00:00:00 GMT", 1893456000 }, { "2038", "Fri, 01 Jan 2038 00:00:00 GMT", 2145916800 }, { "2100", "Fri, 01 Jan 2100 00:00:00 GMT", 4102444800LL }, { "in_100_days", NULL, 100 * 86400 }, { "in_300_days", NULL, 300 * 86400 }, { "in_500_days", NULL, 500 * 86400 }, { "in_1_hour", NULL, 3600 }, { "session", "", 0 } };
    exp_t ex = (exp_t)GET(LoadLibraryW(L"wininet.dll"), (const char *)111);
    int i;
    (void)arg;
    net();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static char b[400000];
        WCHAR f[MAX_PATH];
        char url[80], host[40], v[200], line_[400] = "-", *p, *l;
        FILETIME now, ft = { 0, 0 };
        LONGLONG nu, want = c[i].unix_s, got = -1;
        DWORD n = 0;
        HANDLE h;
        int k;
        if (!CASE("%s", c[i].n)) continue;
        GetSystemTimeAsFileTime(&now); nu = (LONGLONG)(u64(now) / 10000000) - 11644473600LL;
        snprintf(host, sizeof host, "x%d.q1440export.test", i); snprintf(url, sizeof url, "http://%s/", host);
        if (!c[i].d) {
            static const char *const dn[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" }, *const mn[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
            SYSTEMTIME st; ULONGLONG t = u64(now) + (ULONGLONG)c[i].unix_s * 10000000; FILETIME z;
            want = nu + c[i].unix_s; z.dwLowDateTime = (DWORD)t; z.dwHighDateTime = (DWORD)(t >> 32); FileTimeToSystemTime(&z, &st);
            snprintf(v, sizeof v, "v=1; expires=%s, %02d %s %d %02d:%02d:%02d GMT", dn[st.wDayOfWeek], st.wDay, mn[st.wMonth - 1], st.wYear, st.wHour, st.wMinute, st.wSecond);
        } else snprintf(v, sizeof v, *c[i].d ? "v=1; expires=%s" : "v=1%s", c[i].d);
        CALL(InternetSetCookieA(url, NULL, v));
        k = stored(url, L"v", &ft);
        path_in(f, L"exp.txt"); DeleteFileW(f);
        if (ex) ex(f, FALSE);
        h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); }
        b[n] = 0;
        if ((p = strstr(b, host)) != NULL) {
            int tab = 0;
            for (l = p; *l && *l != '\n'; l++) if (*l == '\t' && ++tab == 4) got = _strtoi64(l + 1, NULL, 10);
            snprintf(line_, sizeof line_, "%.*s", (int)(strcspn(p, "\r\n") < 200 ? strcspn(p, "\r\n") : 200), p);
            for (l = line_; *l; l++) if (*l == '\t') *l = '|';
        }
        if (i > 2 && i < 7) { char *q = strstr(line_, "|v|"); if (q) { while (q > line_ && q[-1] != '|') q--; strcpy(q, "(time)|v|1"); } }
        ROW("exported_minus_wanted_s=%lld days_from_now_to_the_wanted_time=%lld stored_minus_wanted_s=%lld line=%s", got < 0 ? -1LL : got - want, (want - nu) / 86400, k == 1 ? (LONGLONG)(u64(ft) / 10000000) - 11644473600LL - want : -1LL, line_);
    }
}
static void grp_import(int arg)
{
#define L_(d, n, v) d "\tFALSE\t/\tFALSE\t4102444800\t" n "\t" v "\r\n"
#define T_(d, n, v) d "\tTRUE\t/\tFALSE\t4102444800\t" n "\t" v "\r\n"
    static const struct { const char *n, *t, *h[3]; } c[] = {
        { "one_good", L_("i0.test", "a", "1"), { "i0.test" } }, { "good_bad_good", L_("i1.test", "a", "1") "rubbish\r\n" L_("j1.test", "a", "1"), { "i1.test", "j1.test" } }, { "bad_good", "rubbish\r\n" L_("i2.test", "a", "1"), { "i2.test" } }, { "good_bad", L_("i3.test", "a", "1") "rubbish\r\n", { "i3.test" } }, { "only_bad", "rubbish\r\n", { NULL } }, { "empty", "", { NULL } },
        { "comment_good", "# comment\r\n" L_("i4.test", "a", "1"), { "i4.test" } }, { "six_columns_good", "i5.test\tFALSE\t/\tFALSE\t4102444800\ta\r\n" L_("j5.test", "a", "1"), { "i5.test", "j5.test" } },
        { "public_suffix.co.uk", T_("co.uk", "a", "1") L_("j6.test", "a", "1"), { "x.co.uk", "co.uk", "j6.test" } }, { "public_suffix.com", T_(".com", "a", "1"), { "y.com" } }, { "public_suffix_host_only", L_("co.uk", "a", "1"), { "x.co.uk", "co.uk" } }, { "single_label", T_("q1440im", "a", "1"), { "q1440im", "a.q1440im" } },
        { "expired_good", "i7.test\tFALSE\t/\tFALSE\t1000\ta\t1\r\n" L_("j7.test", "a", "1"), { "i7.test", "j7.test" } }, { "time_zero", "i8.test\tFALSE\t/\tFALSE\t0\ta\t1\r\n", { "i8.test" } }, { "time_not_a_number", "i9.test\tFALSE\t/\tFALSE\tsoon\ta\t1\r\n", { "i9.test" } }, { "linefeed_only", "i10.test\tFALSE\t/\tFALSE\t4102444800\ta\t1\nj10.test\tFALSE\t/\tFALSE\t4102444800\ta\t1\n", { "i10.test", "j10.test" } },
        { "no_newline_at_the_end", "i11.test\tFALSE\t/\tFALSE\t4102444800\ta\t1", { "i11.test" } }, { "long_5117_good", NULL, { "i12.test", "j12.test" } }, { "long_4096_good", NULL, { "i15.test", "j15.test" } }, { "long_5000_good", NULL, { "i16.test", "j16.test" } }, { "long_5095_good", NULL, { "i17.test", "j17.test" } }, { "long_5116_good", NULL, { "i18.test", "j18.test" } }, { "long_5118_good", NULL, { "i13.test", "j13.test" } }, { "long_20000_good", NULL, { "i14.test", "j14.test" } } };

    PF(BOOL, (WINAPI *imn))(const WCHAR *) = GET(LoadLibraryW(L"wininet.dll"), (const char *)110);     /* ImportCookieFileW */
    int i, k;
    (void)arg;
    net();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static char b[40000], got[40000];
        char o[600] = "";
        WCHAR f[MAX_PATH];
        HANDLE h;
        DWORD n = 0;
        LONGLONG r; DWORD e, x;
        if (!CASE("%s", c[i].n)) continue;
        if (!imn) { SKIPROW("no_export"); continue; }
        if (c[i].t) strcpy(b, c[i].t);
        else {
            int z = atoi(c[i].n + 5);
            n = (DWORD)sprintf(b, "%s\tFALSE\t/\tFALSE\t4102444800\ta\t", c[i].h[0]);
            memset(b + n, 'v', (size_t)z - 1); sprintf(b + n + z - 1, "\r\n%s\tFALSE\t/\tFALSE\t4102444800\ta\t1\r\n", c[i].h[1]);
        }
        h = CreateFileW(path_in(f, L"imp.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, b, (DWORD)strlen(b), &n, NULL); CloseHandle(h);
        CALL(imn(f)); r = g_ret; e = g_err; x = g_exc;
        for (k = 0; k < 3; k++) if (c[i].h[k]) {
            char u[80];
            snprintf(u, sizeof u, "http://%s/", c[i].h[k]); n = sizeof got; got[0] = 0; SetLastError(SEED);
            if (InternetGetCookieA(u, NULL, got, &n)) sprintf(o + strlen(o), " %s=%.20s(%d)", c[i].h[k], got, (int)strlen(got)); else sprintf(o + strlen(o), " %s=none/%lu", c[i].h[k], GetLastError());
        }
        g_ret = r; g_err = e; g_exc = x;
        ROW("cookies:%s", o);
    }
}
static void grp_import_max(int arg)
{
    PF(BOOL, (WINAPI *imn))(const WCHAR *) = GET(LoadLibraryW(L"wininet.dll"), (const char *)110);
    static const char *const nm[] = { "a", "abcdefghij" };
    int k, i;
    (void)arg;
    net();
    for (k = 0; k < 2; k++) {
        static char b[8000], got[8000];
        int lo = 4000, hi = 5200, len0;
        char line[200];
        if (!CASE("longest_value.name_of_%d", (int)strlen(nm[k]))) continue;
        if (!imn) { SKIPROW("no_export"); continue; }
        for (i = 0; hi - lo > 1; i++) {
            int z = (lo + hi) / 2;
            char u[60];
            WCHAR f[MAX_PATH];
            HANDLE h;
            DWORD n;
            len0 = sprintf(b, "m%d%c%lu.test\tFALSE\t/\tFALSE\t4102444800\t%s\t", i + 10, 'a' + k, GetTickCount() % 1000 + 1000, nm[k]);
            snprintf(u, sizeof u, "http://%.*s/", (int)(strchr(b, '\t') - b), b);
            memset(b + len0, 'v', (size_t)z); strcpy(b + len0 + z, "\r\n");
            h = CreateFileW(path_in(f, L"imp.txt"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, b, (DWORD)strlen(b), &n, NULL); CloseHandle(h);
            imn(f); n = sizeof got;
            if (InternetGetCookieA(u, NULL, got, &n)) lo = z; else hi = z;
        }
        snprintf(line, sizeof line, "host_of_%d_letters: the whole line had %d characters", (int)(strchr(b, '\t') - b), len0 + lo);
        CALL(lo); g_err = SEED;
        ROW("(longest value that is stored) %s", line);
    }
}
static void grp_securelo(int arg)
{
    static const struct { const char *n, *host; int direct; } c[] = { { "localhost", "localhost", 1 }, { "a.localhost", "a.localhost", 0 }, { "127.0.0.1", "127.0.0.1", 1 }, { "other_host", "sec.test", 0 } };
    static const char *const how[] = { "Set-Cookie_over_http", "InternetSetCookieA_http", "InternetSetCookieA_https" };
    int i, w, k;
    (void)arg;
    net();
    for (i = 0; i < 4; i++) for (w = 0; w < 2; w++) for (k = 0; k < (w ? 1 : 3); k++) {
        char u[100], got[200] = "", gots[200] = "";
        DWORD n, e;
        LONGLONG r; DWORD er;
        Seen a;
        int port = c[i].direct ? g_pt[0] : 80;
        if (!CASE("%s.%s.%s", wn[w], c[i].n, how[k])) continue;
        if (k == 0) { CALL(fetch(w, c[i].direct, c[i].host, port, "/", NULL, "Set-Cookie: s=1; secure\r\nSet-Cookie: p=1\r\n")); }
        else { snprintf(u, sizeof u, "http%s://%s/", k == 2 ? "s" : "", c[i].host); CALL(InternetSetCookieA(u, NULL, "s=1; secure")); }
        r = g_ret; er = g_err;
        e = fetch(w, c[i].direct, c[i].host, port, "/", NULL, NULL); a = last();
        if (!w) { n = sizeof got; snprintf(u, sizeof u, "http://%s/", c[i].host); if (!InternetGetCookieA(u, NULL, got, &n)) sprintf(got, "none/%lu", GetLastError()); n = sizeof gots; snprintf(u, sizeof u, "https://%s/", c[i].host); if (!InternetGetCookieA(u, NULL, gots, &n)) sprintf(gots, "none/%lu", GetLastError()); }
        g_ret = r; g_err = er;
        ROW("next_http_request=%lu sent=[%s] InternetGetCookieA: http=[%s] https=[%s]", e, a.cookie, got, gots);
        if (!w) InternetSetCookieA(u, NULL, "s=1; secure; expires=Thu, 01 Jan 1998 00:00:00 GMT");
        NEXT_PROCESS();
    }
}
static void grp_redirect(int arg)
{
    static const struct { const char *n; int kind; } c[] = { { "same_host_other_path", 0 }, { "other_port", 1 }, { "other_host", 2 }, { "subdomain", 3 } };
    int i, w;
    (void)arg;
    net();
    for (i = 0; i < 4; i++) for (w = 0; w < 2; w++) {
        char path[200], h[60];
        Seen a, b;
        LONG n0;
        if (!CASE("%s.%s", wn[w], c[i].n)) continue;
        snprintf(h, sizeof h, "r%d%d.test", i, w);
        fetch(w, 0, h, 80, "/", NULL, "Set-Cookie: jar=1\r\n");
        if (i == 1) snprintf(path, sizeof path, "/go?http://%s:%d/landed", h, g_pt[1]);
        else snprintf(path, sizeof path, "/go?http://%s%s/landed", i == 2 ? "other" : i == 3 ? "sub." : "", h);
        n0 = g_nreq;
        CALL(fetch(w, 0, h, 80, path, "Cookie: own=1\r\nX-Own: secret\r\nAuthorization: Basic cTpx\r\n", NULL));
        a = g_seen[n0 & 7]; b = g_seen[(n0 + 1) & 7];
        if (g_nreq != n0 + 2) memset(&b, 0, sizeof b);
        ROW("(error) requests=%ld first: cookie=[%s] own_headers=[%s] second: cookie=[%s] own_headers=[%s]", g_nreq - n0, a.cookie, a.own, b.cookie, b.own);
    }
}

/* k cookies whose Cookie line has exactly total bytes, all set in one answer each; how many come back */
static int all_back(int w, const char *host, int k, int total, Seen *s)
{
    static char h[2500];
    char *big = malloc(6000);
    int i, left = total - 2 * (k - 1);
    for (i = 0; i < k; i++) {
        int n = i == k - 1 ? left : left / (k - i);
        left -= n;
        snprintf(big, 6000, "Set-Cookie: c%02d=", i); memset(big + 16, 'v', (size_t)n - 4); strcpy(big + 16 + n - 4, "\r\n");
        if (n > 2400) { free(big); return -1; }
        strcpy(h, big);
        fetch(w, 0, host, 80, "/", NULL, h);
    }
    free(big);
    fetch(w, 0, host, 80, "/", NULL, NULL);
    *s = last();
    return s->ncook;
}
static void grp_limit(int arg)
{
    static const int cnt[] = { 3, 5, 20, 45 };
    int i, j, lo, hi, m, r;
    Seen s;
    (void)arg;
    net();
    for (i = 0; i < 4; i++) {
        char log[600] = "", host[40];
        if (!CASE("WinHTTP.exact.%d_cookies", cnt[i])) continue;
        lo = 3000; hi = 7000; g_err = SEED; g_exc = 0;
        for (j = 0; hi - lo > 1 && j < 14; j++) {
            m = (lo + hi) / 2; snprintf(host, sizeof host, "m%d.lim%d.test", j, i);
            r = all_back(1, host, cnt[i], m, &s);
            snprintf(log + strlen(log), sizeof log - strlen(log), " %d->%d/%d", m, r, (int)s.len);
            if (r == cnt[i]) lo = m; else hi = m;
        }
        g_ret = lo;
        ROW("(longest Cookie line with every cookie) wanted_length->cookies/length:%s", log);
    }
    {
        static const char *const n[] = { "40_on_each_of_two_domains", "30_host_only_and_30_of_the_domain", "40_on_each_of_two_hosts_of_a_domain", "40_on_each_of_two_paths" };
        for (i = 0; i < 4; i++) {
            Seen a, b;
            if (!CASE("WinHTTP.what_the_50_count_for.%s", n[i])) continue;
            g_err = SEED; g_exc = 0;
            for (j = 0; j < 80; j++) {
                char h[200], host[60], path[40];
                int two = j >= 40;
                snprintf(host, sizeof host, i == 0 ? two ? "cnt0b.test" : "cnt0a.test" : i == 2 ? two ? "b.cnt2.test" : "a.cnt2.test" : i == 1 ? "a.cnt1.test" : "a.cnt3.test"); strcpy(path, i == 3 && two ? "/p2/x" : "/p1/x");
                if (i == 1 && j % 40 >= 30) continue;
                snprintf(h, sizeof h, "Set-Cookie: c%02d=1%s%s\r\n", j, i == 1 && two ? "; domain=cnt1.test" : "; path=", i == 1 && two ? "" : i == 3 ? two ? "/p2" : "/p1" : "/");
                fetch(1, 0, host, 80, path, NULL, h);
            }
            fetch(1, 0, i == 0 ? "cnt0a.test" : i == 2 ? "a.cnt2.test" : i == 1 ? "a.cnt1.test" : "a.cnt3.test", 80, "/p1/x", NULL, NULL); a = last();
            fetch(1, 0, i == 0 ? "cnt0b.test" : i == 2 ? "b.cnt2.test" : i == 1 ? "b.cnt1.test" : "a.cnt3.test", 80, "/p2/x", NULL, NULL); b = last();
            g_ret = a.ncook + b.ncook;
            ROW("first_place=%d second_place=%d", a.ncook, b.ncook);
        }
    }
    {
        static const int mb[] = { 180, 220, 400, 800 };
        for (i = 0; i < 4; i++) {
            char *v = malloc(6000), u[60];
            int ok = 0; DWORD e;
            if (!CASE("WinINet.%d_cookies_of_5000_bytes", mb[i])) { free(v); continue; }
            snprintf(u, sizeof u, "http://big%d.test/", i);
            for (j = 0; j < mb[i]; j++) { int n = sprintf(v, "c%04d=", j); memset(v + n, 'v', (size_t)(5000 - n)); v[5000] = 0; ok += InternetSetCookieA(u, NULL, v) != 0; }
            u[strlen(u) - 1] = 0;
            CALL(e = fetch(0, 0, u + 7, 80, "/", NULL, NULL)); s = last();
            ROW("(error of the request) set=%d sent=%d length=%lu lines=%d", ok, s.ncook, (unsigned long)s.len, s.nlines);
            for (j = 0; j < mb[i]; j++) { sprintf(v, "c%04d=; expires=Thu, 01 Jan 1998 00:00:00 GMT", j); u[strlen(u)] = 0; InternetSetCookieA(u, NULL, v); }
            free(v);
            NEXT_PROCESS();
        }
    }
}
#ifdef LONG_DRIP
#define DRIP_FROM 5
#define DRIP_TO 9
#else
#define DRIP_FROM 0
#define DRIP_TO 5
#endif
static void grp_drip(int arg)
{
    static const char *const n[] = { "body", "head", "silent_after_the_first_piece", "15_s_silent_after_the_first_piece", "15_s_without_an_answer" }, *const pa[] = { "/drip", "/driphead", "/dripsilent", "/dripsilent", "/dripnone" };
    int w, k;
    (void)arg;
    net();
    g_piece = 5; g_pieces = 8; g_gap = 400;             /* 3.2 s in all, the timeout is 1 s */
    for (w = 0; w < 2; w++) for (k = DRIP_FROM; k < DRIP_TO; k++) {
        static const DWORD tos[] = { 1000, 1000, 1000, 1000, 1000, 250, 3000, 6000, 10000 };
        DWORD t0, t1, t2, n1 = 0, tot = 0, to = tos[k], e1 = 0, e2 = 0;
        char b[200];
        if (!CASE("%s.receive_timeout_%lu.%s", wn[w], to, n[k > 4 ? 4 : k])) continue;
        g_silence = k > 2 ? 15000 : 3000;
        t0 = GetTickCount(); t1 = t0;
        if (w) {
            WCHAR p[40]; void *c, *r;
            _snwprintf(p, 40, L"%hs", pa[k > 4 ? 4 : k]);
            c = h_conn(g_direct, L"127.0.0.1", (WORD)g_pt[0], 0); r = h_req(c, NULL, p, NULL, NULL, NULL, 0);
            h_times(r, 0, 1000, 1000, (int)to); { DWORD rr = to; h_set(r, 7 /* WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT */, &rr, 4); }
            CALL(h_send(r, NULL, 0, NULL, 0, 0, 0) && h_recv(r, NULL)); e1 = g_err; t1 = GetTickCount();
            if (g_ret) { SetLastError(0); while (h_read(r, b, sizeof b, &n1) && n1) tot += n1; e2 = GetLastError(); }
        } else {
            HINTERNET c = InternetConnectA(g_idirect, "127.0.0.1", (INTERNET_PORT)g_pt[0], NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0), r = HttpOpenRequestA(c, NULL, pa[k > 4 ? 4 : k], NULL, NULL, NULL, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
            InternetSetOptionA(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, 4); InternetSetOptionA(r, INTERNET_OPTION_DATA_RECEIVE_TIMEOUT, &to, 4);
            CALL(HttpSendRequestA(r, NULL, 0, NULL, 0)); e1 = g_err; t1 = GetTickCount();
            if (g_ret) { SetLastError(0); while (InternetReadFile(r, b, sizeof b, &n1) && n1) tot += n1; e2 = GetLastError(); }
        }
        t2 = GetTickCount(); g_err = e1;
        ROW("answer_after_about_%lu00_ms body: bytes=%lu error=%lu after_about_%lu_s", (t1 - t0 + 50) / 100 > 9 ? (t1 - t0 + 250) / 500 * 5 : 0, tot, e2, (t2 - t1 + 500) / 1000);
        NEXT_PROCESS();
    }
}
static const Group groups[] = {
    { "net2_env", grp_env, 0, 0, 5000 },
#ifndef LONG_DRIP
    { "expires", grp_expires, 0, 0, 14000 },
    { "domain", grp_domain, 0, 0, 40000 },
    { "export", grp_export, 0, 0, 5000 },
    { "import", grp_import, 0, 0, 5000 },
    { "import_max", grp_import_max, 0, 0, 10000 },
    { "securelo", grp_securelo, 0, 0, 40000 },
    { "redirect", grp_redirect, 0, 0, 5000 },
#endif
    { "drip", grp_drip, 0, 0, 80000 },
#ifndef LONG_DRIP
    { "limit", grp_limit, 0, 0, 25000 },
#endif
};
int main(int argc, char **argv) { (void)ROWST; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440net2"); }
