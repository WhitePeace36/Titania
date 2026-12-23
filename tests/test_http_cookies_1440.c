/*
 * Cookies of WinHTTP and WinINet, against an in-process loopback server that is every host's proxy. The expectations are rows
 * recorded on Windows 10.0.26100 (win-26100-q1440, named q1440.*) unless a line says "not recorded". Bugs:
 *   - an Expires that is no date, but long, deleted a good cookie (dates)
 *   - the Cookie line was cut at 8 KB; without a limit for long cookies, 1 MB of them failed every request (totals)
 *   - localhost could name itself in Domain, and its cookies went to sub.localhost (labels)
 *   - ImportCookieFile took domains with a dot and any size, obeyed the second column and sent a suffix's cookie to all below
 *     it; ExportCookieFile wrote a dot and at most 400 days (files)
 *   - IsDomainLegalCookieDomain knew few public suffixes (legal)
 *   - a redirect to another origin lost long cookies and those after the first 150 (redirects)
 *   - a Secure cookie went to http://localhost (labels)
 *   - i386: dates after 2038 were written as 1969 by WinHttpTimeFromSystemTime and InternetTimeFromSystemTime (times)
 */
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); InterlockedIncrement(&fails); } } while (0)

/* ---- server: one request per connection.
 * /echo answers with the request's Cookie line, /raw with its whole head; /hop?<url without http://> redirects there;
 * /set?<cookie>&<cookie> sets cookies, '+' is a space; /many?<from>,<to>,<bytes>[,<attributes>] sets c<from>= to c<to-1>=,
 * name and value together <bytes> long ---- */
#define MAXREQ (2 << 20)
static SOCKET lst;
static USHORT port;
static volatile LONG stop;

static void put(SOCKET s, const char *p, int n) { for (int k; n > 0 && (k = send(s, p, n, 0)) > 0; n -= k) p += k; }
static DWORD WINAPI server(void *arg)
{
    char *req = malloc(MAXREQ), *resp = malloc(MAXREQ);
    (void)arg;
    for (;;) {
        SOCKET s = accept(lst, NULL, NULL);
        if (s == INVALID_SOCKET || stop) { if (s != INVALID_SOCKET) closesocket(s); break; }
        int have = 0, r, n = 0, bl = 0;
        const char *body = "";
        while (have < MAXREQ - 1 && (r = recv(s, req + have, MAXREQ - 1 - have, 0)) > 0) {
            have += r; req[have] = 0;
            if (have >= 4 && !strcmp(req + have - 4, "\r\n\r\n")) break;
        }
        req[have] = 0;
        char *path = strstr(req, "://"), *ck = strstr(req, "\r\nCookie: ");
        if (path) path = strchr(path + 3, '/');
        CHECK(path, "request '%.60s'", req);
        if (!path) { closesocket(s); continue; }
        int pl = (int)strcspn(path, " ");
        const char *status = "200 OK";
        if (!strncmp(path, "/hop?", 5)) { status = "302 Found"; n = sprintf(resp, "Location: http://%.*s\r\n", pl - 5, path + 5); }
        else if (!strncmp(path, "/raw", 4)) { body = req; bl = have; }
        else if (!strncmp(path, "/echo", 5)) { if (ck) { body = ck + 10; bl = (int)strcspn(body, "\r"); } }
        else if (!strncmp(path, "/set?", 5)) {
            for (char *q = path + 4; *q != ' ';) {
                int k = (int)strcspn(++q, "& ");
                n += sprintf(resp + n, "Set-Cookie: ");
                for (int i = 0; i < k; i++) resp[n++] = q[i] == '+' ? ' ' : q[i];
                n += sprintf(resp + n, "\r\n");
                q += k;
            }
        } else if (!strncmp(path, "/many?", 6)) {
            int from, to, size, at = 0;
            CHECK(sscanf(path, "/many?%d,%d,%d%n", &from, &to, &size, &at) == 3, "'%.60s'", path);
            for (int i = from; i < to; i++) {
                n += sprintf(resp + n, "Set-Cookie: c%03d=", i);
                memset(resp + n, 'x', size - 4); n += size - 4;
                if (path[at] == ',') n += sprintf(resp + n, ";%.*s", pl - at - 1, path + at + 1);
                n += sprintf(resp + n, "\r\n");
            }
        } else CHECK(0, "path '%.60s'", path);
        char head[128];
        put(s, head, sprintf(head, "HTTP/1.1 %s\r\nConnection: close\r\nContent-Length: %d\r\n", status, bl));
        put(s, resp, n); put(s, "\r\n", 2); put(s, body, bl);
        shutdown(s, SD_SEND);
        while (recv(s, head, sizeof head, 0) > 0) { }
        closesocket(s);
    }
    free(req); free(resp);
    return 0;
}

/* ---- clients; wininet.h and winhttp.h do not mix, so WinINet is loaded by name ---- */
static HINTERNET (WINAPI *i_open)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
static HINTERNET (WINAPI *i_connect)(HINTERNET, LPCSTR, INTERNET_PORT, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
static HINTERNET (WINAPI *i_request)(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
static BOOL (WINAPI *i_send)(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
static BOOL (WINAPI *i_read)(HINTERNET, LPVOID, DWORD, LPDWORD);
static BOOL (WINAPI *i_close)(HINTERNET);
static BOOL (WINAPI *i_query)(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
static BOOL (WINAPI *i_set)(LPCSTR, LPCSTR, LPCSTR);
static BOOL (WINAPI *i_get)(LPCSTR, LPCSTR, LPSTR, LPDWORD);
static BOOL (WINAPI *i_legal)(LPCWSTR, LPCWSTR);
static BOOL (WINAPI *i_import)(LPCWSTR);
static BOOL (WINAPI *i_export)(LPCWSTR, BOOL);

static BOOL inet;          /* the library under test */
static HINTERNET ses;
static BOOL creds;         /* fetch sends Basic credentials u:p at once */
static char *out;          /* fetch's body */

static int fetch(const char *host, const char *path, const char *headers)
{
    WCHAR wh[128], wp[512], hh[256];
    DWORD got = 0, n = 0;
    HINTERNET con, r;
    BOOL ok;
    if (inet) {
        con = i_connect(ses, host, 80, creds ? "u" : NULL, creds ? "p" : NULL, 3 /* INTERNET_SERVICE_HTTP */, 0, 0);
        r = con ? i_request(con, "GET", path, NULL, NULL, NULL, 0x84000000 /* RELOAD | NO_CACHE_WRITE */, 0) : NULL;
        ok = r && i_send(r, headers, headers ? (DWORD)-1 : 0, NULL, 0);
        while (ok && got < MAXREQ - 1 && i_read(r, out + got, MAXREQ - 1 - got, &n) && n) got += n;
        if (!ok) n = GetLastError();
        if (r) i_close(r);
        if (con) i_close(con);
    } else {
        swprintf(wh, 128, L"%hs", host); swprintf(wp, 512, L"%hs", path); swprintf(hh, 256, L"%hs", headers ? headers : "");
        con = WinHttpConnect(ses, wh, 80, 0);
        r = con ? WinHttpOpenRequest(con, L"GET", wp, NULL, NULL, NULL, 0) : NULL;
        if (r && creds) CHECK(WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"p", NULL), "credentials gle=%lu", GetLastError());
        ok = r && WinHttpSendRequest(r, headers ? hh : NULL, headers ? (DWORD)-1 : 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
        while (ok && got < MAXREQ - 1 && WinHttpReadData(r, out + got, MAXREQ - 1 - got, &n) && n) got += n;
        if (!ok) n = GetLastError();
        if (r) WinHttpCloseHandle(r);
        if (con) WinHttpCloseHandle(con);
    }
    out[got] = 0;
    CHECK(ok, "inet=%d GET %s%s gle=%lu", inet, host, path, n);
    return (int)got;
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
    return count_ck(cookies, want) == 1 && p && strchr(";\r", p[strlen(want)]);
}
static int count_str(const char *s, const char *want) { int n = 0; for (; (s = strstr(s, want)); s++) n++; return n; }
/* which of c000= to c<n-1>= are in `out`, as ranges */
static const char *which(int n)
{
    static char r[256];
    int from = -1;
    r[0] = 0;
    for (int i = 0; i <= n; i++) {
        char k[24];
        sprintf(k, "c%03d=", i);
        if (i < n && count_ck(out, k) == 1) { if (from < 0) from = i; continue; }
        if (from >= 0 && strlen(r) < 200) sprintf(r + strlen(r), "%s%d-%d", *r ? "," : "", from, i - 1);
        from = -1;
    }
    return r;
}

static void dates(void)
{
    static const struct { const char *date, *kept; } d[] = {   /* '-': the cookie is deleted; NULL date: long garbage */
        { "Thu, 01-Jan-1998 00:00:00 GMT", "-" }, { "Fri, 01-Jan-2038 00:00:00 GMT", "+" }, { "Fri, 01 Jan 2100 00:00:00 GMT", "+" },
        /* not recorded: other forms of dates, the last second before 1970 and 1970 itself */
        { "Wed, 31 Dec 1969 23:59:59 GMT", "-" }, { "Thu, 01 Jan 1970 00:00:00 GMT", "-" }, { "Thu, 01-Jan-1970 00:00:01 GMT", "-" },
        /* two digits, run16/sweep163 q1440.years_{blanks,hyphens}.{WinINet,WinHTTP}.year_NN (a server's): up to 79 it is 20NN, from 80
         * on 19NN; InternetSetCookie: 69 and 70 (q1440.delete.InternetSetCookieA.*), from 71 on inferred. 1970 with four digits:
         * q1440.delete.* */
        { "Fri, 01 Jan 70 00:00:00 GMT", "+" }, { "Thu, 01-Jan-70 00:00:01 GMT", "+" }, { "Fri, 01 Jan 79 00:00:00 GMT", "+" }, { "Thu, 01-Jan-79 00:00:01 GMT", "+" },
        { "Fri, 01 Jan 80 00:00:00 GMT", "-" }, { "Thu, 01-Jan-80 00:00:01 GMT", "-" },
        { "Thursday, 01-Jan-98 00:00:00 GMT", "-" }, { "Thu Jan  1 00:00:00 1998", "-" }, { "01 Jan 1998 00:00:00", "-" },
        { "Thu, 31-Dec-37 23:55:55 GMT", "+" }, { "Fri Jan  1 00:00:00 2100", "+" }, { "Sat, 31 Dec 9999 23:59:59 GMT", "+" },
        { "", "+" }, { "never", "+" /* as before; a server's is recorded since: WinHTTP so, WinINet deletes (run14/sweep149 q1440.expires.*.34) */ }, { "99999999999999999999", "+" }, { "Fri, 01 Foo 1998 00:00:00 GMT", "+" }, { "Thu, 01 Jan 1998 99:00:00 GMT", "+" } };
    char host[32], path[256], url[64];
    static char data[8192];
    for (int api = 0; api <= inet; api++)
        for (int i = 0; i < (int)(sizeof d / sizeof *d); i++) {
            sprintf(host, "e%d%c.test", api, 'a' + i);
            fetch(host, "/set?a=old", NULL);
            if (api) {
                sprintf(url, "http://%s/", host); sprintf(data, "a=new; expires=%s", d[i].date);
                CHECK(i_set(url, NULL, data), "InternetSetCookie '%s' gle=%lu", data, GetLastError());
            } else {
                sprintf(path, "/set?a=new;expires=%s", d[i].date);
                for (char *q = path; *q; q++) if (*q == ' ') *q = '+';
                fetch(host, path, NULL);
            }
            fetch(host, "/echo", NULL);
            CHECK(d[i].kept[0] == '+' ? has_ck(out, "a=new") : !*out, "inet=%d api=%d expires=%s: '%.60s'", inet, api, d[i].date, out);
        }
    /* Bug: libcurl refuses a line over 5000 bytes, and that counted as a date in the past. q1440.length.*.long_attribute.4097:
     * the cookie is stored. One of 4990 bytes, and several, are not recorded */
    static const struct { int len, times; } lng[] = { { 4097, 1 }, { 4990, 1 }, { 2000, 3 } };
    if (inet) for (int i = 0; i < 3; i++) {
        CHECK(i_set("http://eg.test/", NULL, "x7=old"), "InternetSetCookie gle=%lu", GetLastError());
        int n = sprintf(data, "x7=n%d", i);
        for (int k = 0; k < lng[i].times; k++) { n += sprintf(data + n, ";expires="); memset(data + n, 'g', lng[i].len); n += lng[i].len; }
        data[n] = 0;
        CHECK(i_set("http://eg.test/", NULL, data), "InternetSetCookie, long Expires, gle=%lu", GetLastError());
        fetch("eg.test", "/echo", NULL);
        sprintf(data, "x7=n%d", i);
        CHECK(has_ck(out, data), "Expires of %d times %d g: '%.60s'", lng[i].times, lng[i].len, out);
    }
    static const char *const tail[] = { "expires=", "expires=;expires=never;expires=" };   /* and by a server, from its attribute line */
    for (int i = 0; i < 2; i++) {
        char *p = path;
        fetch("eh.test", "/set?c000=old", NULL);
        p += sprintf(p, "/many?0,1,10,%s", tail[i]);
        memset(p, 'g', 100); p[100] = 0;
        fetch("eh.test", path, NULL);
        fetch("eh.test", "/echo", NULL);
        CHECK(!strcmp(out, "c000=xxxxxx"), "inet=%d server's Expires that is no date: '%.60s'", inet, out);
    }
}

/* not recorded: the calendar */
static BOOL (WINAPI *i_time)(const SYSTEMTIME *, DWORD, LPSTR, DWORD);
static void times(void)
{
    static const struct { SYSTEMTIME st; const char *text; } t[] = {
        { { 2100, 1, 0, 1, 1, 2, 3, 0 }, "Fri, 01 Jan 2100 01:02:03 GMT" }, { { 2038, 1, 0, 19, 3, 14, 8, 0 }, "Tue, 19 Jan 2038 03:14:08 GMT" },
        { { 1998, 12, 0, 31, 23, 59, 59, 0 }, "Thu, 31 Dec 1998 23:59:59 GMT" }, { { 1601, 1, 0, 1, 0, 0, 0, 0 }, "Mon, 01 Jan 1601 00:00:00 GMT" }, { { 2024, 2, 0, 29, 12, 0, 0, 0 }, "Thu, 29 Feb 2024 12:00:00 GMT" } };
    for (int i = 0; i < 5; i++) {
        WCHAR w[64];
        char a[64] = "", b[64] = "";
        CHECK(WinHttpTimeFromSystemTime(&t[i].st, w), "gle=%lu", GetLastError());
        sprintf(a, "%.60ls", w);
        CHECK(!strcmp(a, t[i].text), "WinHttpTimeFromSystemTime '%s', want '%s'", a, t[i].text);
        CHECK(i_time(&t[i].st, 0, b, sizeof b) && !strcmp(b, t[i].text), "InternetTimeFromSystemTimeA '%s', want '%s'", b, t[i].text);
    }
}

/* q1440.total.{WinINet,WinHTTP,InternetSetCookieA}.cookies_of_*: the length of the Cookie line */
static void totals(void)
{
    static const struct { int bytes, n, len[2]; const char *which[2]; } t[] = {
        { 100, 20, { 2038, 2038 }, { "0-19", "0-19" } }, { 100, 50, { 5098, 5098 }, { "0-49", "0-49" } }, { 100, 150, { 5098, 15298 }, { "100-149", "0-149" } },
        { 1000, 5, { 5008, 5008 }, { "0-4", "0-4" } }, { 1000, 6, { 0, 6010 }, { "", "0-5" } }, { 1000, 20, { 0, 20038 }, { "", "0-19" } }, { 1000, 150, { 0, 150298 }, { "", "0-149" } },
        { 4900, 1, { 4900, 4900 }, { "0-0", "0-0" } }, { 4900, 2, { 0, 9802 }, { "", "0-1" } }, { 4900, 150, { 0, 735298 }, { "", "0-149" } } };
    static char data[8192];
    char host[32], path[96], url[64];
    for (int api = 0; api <= inet; api++)
        for (int i = 0; i < (int)(sizeof t / sizeof *t); i++) {
            sprintf(host, "t%d%c.test", api, 'a' + i); sprintf(url, "http://%s/", host);
            for (int k = 0; k < t[i].n; k++) {   /* '=' is not counted: 4 of the name */
                if (api) {
                    int n = sprintf(data, "c%03d=", k);
                    memset(data + n, 'x', t[i].bytes - 4 - 1); data[n + t[i].bytes - 5] = 0;
                    CHECK(i_set(url, NULL, data), "InternetSetCookie gle=%lu", GetLastError());
                } else {
                    int to = min(t[i].n, k + 10);   /* WinHTTP refuses an answer with 64 KB of head */
                    sprintf(path, "/many?%d,%d,%d", k, to, t[i].bytes - 1);
                    fetch(host, path, NULL);
                    k = to - 1;
                }
            }
            int got = fetch(host, "/echo", NULL);
            CHECK(got == t[i].len[inet] && !strcmp(which(t[i].n), t[i].which[inet]), "inet=%d api=%d %d cookies of %d bytes: %d bytes, %s; want %d, %s",
                  inet, api, t[i].n, t[i].bytes, got, which(t[i].n), t[i].len[inet], t[i].which[inet]);
        }
    /* "Cookie bomb", not recorded: two domains full of the longest cookies are more than libcurl takes in a request */
    if (inet) {
        for (int k = 0; k < 180; k += 45) {
            sprintf(path, "/many?%d,%d,5117,domain=bomb.test", k, k + 45);
            fetch("www.bomb.test", path, NULL);
            sprintf(path, "/many?%d,%d,5117", k + 200, k + 245);
            fetch("www.bomb.test", path, NULL);
        }
        int got = fetch("www.bomb.test", "/echo", NULL);
        CHECK(got > 900000 && got <= 921600, "bomb: %d bytes", got);
    }
}

static const char *at(const char *host)
{
    static char url[96];
    DWORD n = 4096;
    sprintf(url, "http://%s/", host);
    out[0] = 0;
    return i_get(url, NULL, out, &n) ? out : "none";
}
static void labels(void)
{
    if (inet) {   /* q1440.cookie.{localhost,single_label,address}.* */
        static const struct { const char *host, *data; BOOL ok; const char *there, *sub; } c[] = {
            { "localhost", "g=1;domain=localhost", 0, "none", "none" }, { "localhost", "h=1;domain=.localhost", 0, "none", "none" },
            { "localhost", "i=1", 1, "i=1", "none" }, { "a.localhost", "k=1;domain=localhost", 0, "none", "none" },
            { "127.0.0.1", "l=1;domain=127.0.0.1", 1, "l=1", "l=1" }, { "oneword", "m=1;domain=oneword", 0, "none", "none" } };
        for (int i = 0; i < 6; i++) {
            char url[64], sub[64];
            sprintf(url, "http://%s/", c[i].host); sprintf(sub, "sub.%s", c[i].host);
            SetLastError(0xdead);
            BOOL ok = i_set(url, NULL, c[i].data);
            DWORD e = GetLastError();
            CHECK(ok == c[i].ok && e == (ok ? 0 : ERROR_INVALID_PARAMETER), "InternetSetCookie %s '%s': %d gle=%lu", url, c[i].data, ok, e);
            CHECK(!strcmp(at(c[i].host), c[i].there), "%s after '%s': '%s'", c[i].host, c[i].data, at(c[i].host));
            CHECK(!strcmp(at(sub), c[i].sub), "%s after '%s': '%s'", sub, c[i].data, at(sub));
        }
    }
    /* from here not recorded. A server's cookies: a host without a dot is not above others, a public suffix is one with a
     * dot behind it too, parts of an address are no domain. Recorded: Secure over plain http on this machine is not sent
     * either (run14/sweep149 q1440.securelo.*) */
    fetch("solo", "/set?s1=1&s2=1;domain=solo", NULL);
    fetch("solo", "/echo", NULL);
    CHECK(has_ck(out, "s1=1") && has_ck(out, "s2=1"), "inet=%d host without a dot: '%s'", inet, out);
    fetch("sub.solo", "/echo", NULL);
    CHECK(!*out, "inet=%d below a host without a dot: '%s'", inet, out);
    fetch("www.a.co.uk", "/set?u1=1;domain=co.uk&u2=1;domain=co.uk.&u3=1;domain=uk&u4=1;domain=a.co.uk", NULL);
    fetch("www.b.co.uk", "/echo", NULL);
    CHECK(!*out, "inet=%d cookie for co.uk: '%s'", inet, out);
    fetch("b.a.co.uk", "/echo", NULL);
    CHECK(!strcmp(out, "u4=1"), "inet=%d cookie for a.co.uk: '%s'", inet, out);
    if (inet) {
        CHECK(!i_set("http://www.a.co.uk./", NULL, "u5=1;domain=co.uk.") && GetLastError() == ERROR_INVALID_PARAMETER, "co.uk. gle=%lu", GetLastError());
        CHECK(!strcmp(at("www.b.co.uk."), "none"), "cookie for co.uk.: '%s'", out);
        CHECK(!i_set("http://1.2.3.4/", NULL, "u6=1;domain=2.3.4") && GetLastError() == ERROR_INVALID_PARAMETER, "2.3.4 gle=%lu", GetLastError());
        CHECK(!strcmp(at("9.2.3.4"), "none"), "cookie for 2.3.4: '%s'", out);
    }
    fetch("www.sec.test", "/set?p=1&q=1;secure", NULL);
    fetch("www.sec.test", "/echo", NULL);
    CHECK(!strcmp(out, "p=1"), "inet=%d Secure over http: '%s'", inet, out);   /* q1440.secure.*.header.Secure */
}

static void write_file(const WCHAR *path, const char *text)
{
    DWORD n = 0;
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL), "write gle=%lu", GetLastError());
    CloseHandle(f);
}
/* the line of `domain` in the exported file; "" for none, with '|' for tabs */
static const char *exported(const char *domain)
{
    static char line[256];
    WCHAR path[MAX_PATH];
    DWORD n = 0;
    line[0] = 0;
    GetTempPathW(MAX_PATH, path); wcscat(path, L"ck1440_out.txt");
    SetLastError(0xdead);
    CHECK(i_export(path, FALSE) && GetLastError() == 0, "ExportCookieFile gle=%lu", GetLastError());
    HANDLE f = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, out, MAXREQ - 1, &n, NULL), "exported file gle=%lu", GetLastError());
    CloseHandle(f);
    DeleteFileW(path);
    out[n] = 0;
    char *p = strstr(out, domain);
    if (!p) return line;
    while (p > out && p[-1] != '\n') p--;
    for (int i = 0; i < 255 && p[i] && p[i] != '\n'; i++) { line[i] = p[i] == '\t' ? '|' : p[i]; line[i + 1] = 0; }
    return line;
}
static void files(void)
{
    /* q1440.import.* */
    static const struct { const char *line, *host, *back; DWORD err; int sent, https; } c[] = {
        { ".im0.test\tTRUE\t/\tFALSE\t2145916800\ti0\t1", "im0.test", "", ERROR_INVALID_NAME, 0, 0 },
        { ".im1.test\tFALSE\t/\tFALSE\t2145916800\ti1\t1", "im1.test", "", ERROR_INVALID_NAME, 0, 0 },
        { "im2.test\tTRUE\t/\tFALSE\t2145916800\ti2\t1", "im2.test", "im2.test|TRUE|/|FALSE|2145916800|i2|1", 0, 1, 1 },
        { "im3.test\tFALSE\t/\tFALSE\t2145916800\ti3\t1", "im3.test", "im3.test|TRUE|/|FALSE|2145916800|i3|1", 0, 1, 1 },
        { "im4.test\tfalse\t/\tFALSE\t2145916800\ti4\t1", "im4.test", "im4.test|TRUE|/|FALSE|2145916800|i4|1", 0, 1, 1 },
        { "im5.test\tno\t/\tFALSE\t2145916800\ti5\t1", "im5.test", "im5.test|TRUE|/|FALSE|2145916800|i5|1", 0, 1, 1 },
        { "im6.test\t\t/\tFALSE\t2145916800\ti6\t1", "im6.test", "im6.test|TRUE|/|FALSE|2145916800|i6|1", 0, 1, 1 },
        { "im7.test\tFALSE\t/\tTRUE\t2145916800\ti7\t1", "im7.test", "im7.test|TRUE|/|TRUE|2145916800|i7|1", 0, 0, 1 },
        { "im8.test\tFALSE\t/\tFALSE\t1000000000\ti8\t1", "im8.test", "", 0, 0, 0 },
        { "im9.test\tFALSE\t/\tFALSE\t0\ti9\t1", "im9.test", "", 0, 0, 0 } };
    static char text[8192];
    WCHAR path[MAX_PATH];
    GetTempPathW(MAX_PATH, path); wcscat(path, L"ck1440_in.txt");
    for (int i = 0; i < 10; i++) {
        char want[8], host[64];
        sprintf(text, "# Netscape HTTP Cookie File\r\n%s\r\n", c[i].line);
        write_file(path, text);
        SetLastError(0xdead);
        BOOL ok = i_import(path);
        DWORD e = GetLastError();
        CHECK(ok && e == c[i].err, "import '%s': %d gle=%lu, want %lu", c[i].line, ok, e, c[i].err);
        sprintf(want, "i%d=1", i);
        static const char *const pre[] = { "", "www.", "a.www." };
        for (int k = 0; k < 3; k++) {
            sprintf(host, "%s%s", pre[k], c[i].host);
            fetch(host, "/echo", NULL);
            CHECK(!strcmp(out, c[i].sent ? want : ""), "import '%s': %s gets '%s'", c[i].line, host, out);
            CHECK(!strcmp(at(host), c[i].sent ? want : "none"), "import '%s': InternetGetCookie %s '%s'", c[i].line, host, out);
        }
        DWORD n = 4096;
        sprintf(host, "https://%s/", c[i].host);
        CHECK(i_get(host, NULL, out, &n) == c[i].https, "import '%s': for https", c[i].line);
        CHECK(!strcmp(exported(c[i].host), c[i].back), "import '%s': exported '%s'", c[i].line, exported(c[i].host));
    }
    /* q1440.cookie.wave_1035.*. Windows writes a time 4.2 days later than asked for, reason unknown: not copied, not checked */
    static const struct { const char *url, *data, *domain, *head; } x[] = {
        { "http://x1.example/", "pc=v1", "x1.example", "x1.example|TRUE|/|FALSE|" }, { "http://x2.example/", "pc=v1;domain=x2.example", "x2.example", "x2.example|TRUE|/|FALSE|" },
        { "http://a.x3.example/", "pc=v1", "x3.example", "a.x3.example|TRUE|/|FALSE|" }, { "http://a.x4.example/", "pc=v1;domain=.x4.example", "x4.example", "x4.example|TRUE|/|FALSE|" } };
    for (int i = 0; i < 4; i++) {
        sprintf(text, "%s; expires=Fri, 01 Jan 2100 00:00:00 GMT", x[i].data);
        CHECK(i_set(x[i].url, NULL, text), "InternetSetCookie gle=%lu", GetLastError());
        const char *l = exported(x[i].domain);
        size_t h = strlen(x[i].head);
        CHECK(!strncmp(l, x[i].head, h) && strtoll(l + h, NULL, 10) >= 4102444800LL && strstr(l, "|pc|v1"), "exported '%s', want '%s'", l, x[i].head);
    }
    /* not recorded: no way around the rules for domains, sizes and numbers; the good cookie stays */
    write_file(path, "github.io\tTRUE\t/\tFALSE\t2145916800\tj1\t1\nco.uk\tTRUE\t/\tFALSE\t2145916800\tj2\t1\nlocalhost\tTRUE\t/\tFALSE\t2145916800\tj3\t1\n"
                     "3.4.5\tTRUE\t/\tFALSE\t2145916800\tj4\t1\nim10.test\tTRUE\t/\tFALSE\t2145916800\tj5\tgood\n");
    CHECK(i_import(path) && GetLastError() == 0, "import gle=%lu", GetLastError());
    CHECK(strstr(at("github.io"), "j1=1") && !strstr(at("user.github.io"), "j1=") && strstr(at("co.uk"), "j2=1") && !strstr(at("a.co.uk"), "j2=") &&
          strstr(at("localhost"), "j3=1") && !strstr(at("sub.localhost"), "j3=") && !strstr(at("2.3.4.5"), "j4="), "imported for a public suffix, sent below it");
    int n = sprintf(text, "im10.test\tTRUE\t/\tFALSE\t2145916800\tj5\t");
    memset(text + n, 'y', 5117 - 1); strcpy(text + n + 5116, "\n");
    write_file(path, text);
    CHECK(i_import(path) && !strcmp(at("im10.test"), "j5=good"), "import of 5118 bytes: '%.40s'", out);
    strcpy(text + n + 5115, "\n");
    write_file(path, text);
    CHECK(i_import(path), "import gle=%lu", GetLastError());
    CHECK(fetch("im10.test", "/echo", NULL) == 5118, "import of 5117 bytes: '%.40s'", out);
    DeleteFileW(path);
}

/* by the list of the cookies themselves, see q1440.suffix.*; the function was not recorded with these names */
static void legal(void)
{
    static const struct { const WCHAR *domain, *full; BOOL ok; } l[] = {
        { L"github.io", L"user.github.io", 0 }, { L"github.io", L"github.io", 0 }, { L"GitHub.IO", L"user.github.io", 0 }, { L"user.github.io", L"a.user.github.io", 1 },
        { L"b.kawasaki.jp", L"a.b.kawasaki.jp", 0 }, { L"city.kawasaki.jp", L"www.city.kawasaki.jp", 1 }, { L"b.ck", L"a.b.ck", 0 }, { L"co.uk", L"a.co.uk", 0 },
        { L"s3.amazonaws.com", L"x.s3.amazonaws.com", 0 }, { L"\u516C\u53F8.cn", L"a.\u516C\u53F8.cn", 0 }, { L"example.com", L"www.example.com", 1 } };
    for (int i = 0; i < (int)(sizeof l / sizeof *l); i++) CHECK(i_legal(l[i].domain, l[i].full) == l[i].ok, "IsDomainLegalCookieDomain row %d", i);
}

static void redirects(void)
{
    /* everything the target's jar holds, as without a redirect */
    static const char *const hosts[2][3] = { { "ra0.test", "rb0.test", "rc0.test" }, { "ra1.test", "rb1.test", "rc1.test" } };
    const char *a = hosts[inet][0], *b = hosts[inet][1], *c = hosts[inet][2];
    char path[128], direct[256];
    fetch(a, inet ? "/many?0,179,4" : "/many?0,49,4", NULL);
    fetch(a, "/set?S=1;secure", NULL);
    int n = fetch(a, "/echo", NULL);
    CHECK(count_ck(out, "c") == (inet ? 179 : 49), "%d cookies", count_ck(out, "c"));
    char *want = _strdup(out);
    sprintf(path, "/hop?%s/echo", a);
    CHECK(fetch(b, path, NULL) == n && !strcmp(out, want), "inet=%d redirect to %d cookies: '%.80s' (%d)", inet, count_ck(want, "c"), out, count_ck(out, "c"));
    free(want);
    sprintf(path, "/many?0,1,4500");
    fetch(c, path, NULL);
    sprintf(path, "/hop?%s/echo", c);
    CHECK(fetch(b, path, NULL) == 4501 && count_ck(out, "c000=x") == 1, "inet=%d redirect to a long cookie: '%.40s'", inet, out);

    /* what is meant for the first origin does not reach another, neither there nor on a second hop; it is back at the origin */
    fetch(b, "/set?own=1&bsec=1;secure", NULL);
    creds = TRUE;
    static const char *const head[] = { "Cookie: mine=1", "Accept: text/x-1440\r\nCookie: mine=1\r\nX-Last: 1", "X-Accept: 1" };
    for (int i = 0; i < 3; i++) {
        for (int k = 0; k < 4; k++) {
            static const char *const form[] = { "/raw", "/hop?%s/raw", "/hop?%s/hop?%s/raw", "/hop?%s/hop?%s/raw" };
            int home = k == 0 || k == 3;
            sprintf(path, form[k], k == 3 ? c : k == 2 ? a : c, k == 3 ? b : c);
            fetch(b, path, head[i]);
            char *ck = strstr(out, "\r\nCookie: ");
            CHECK(count_str(out, "\r\nCookie:") == 1 && count_str(out, "\r\nAccept:") == 1 && strstr(out, i == 1 ? "\r\nAccept: text/x-1440\r\n" : "\r\nAccept: */*\r\n"),
                  "inet=%d head %d %s: '%.300s'", inet, i, path, out);
            if (!ck) continue;
            sprintf(direct, "%.80s", ck += 10);
            CHECK(count_ck(ck, "mine=1") == (home && i < 2) && count_ck(ck, "own=1") == home && count_ck(ck, "c000=x") == !home && !strstr(out, "bsec="),
                  "inet=%d head %d %s: cookies '%s'", inet, i, path, direct);
            CHECK(home || !strstr(out, "Authorization:"), "inet=%d head %d %s: credentials for %s sent to %s", inet, i, path, b, c);
            CHECK((i != 1 || strstr(out, "\r\nX-Last: 1\r\n")) && (i != 2 || strstr(out, "\r\nX-Accept: 1\r\n")), "inet=%d head %d %s: headers '%.300s'", inet, i, path, out);
        }
    }
    creds = FALSE;
    /* another port is another origin: not the program's own cookie, but the host's */
    sprintf(path, "/hop?%s:8080/raw", b);
    fetch(b, path, "Cookie: mine=1");
    CHECK(count_str(out, "own=1") == 1 && !strstr(out, "mine=1"), "inet=%d another port: '%.300s'", inet, out);
    sprintf(path, "/hop?%s:80/raw", b);
    fetch(b, path, "Cookie: mine=1");
    CHECK(count_str(out, "own=1") == 1 && strstr(out, "mine=1"), "inet=%d the same port: '%.300s'", inet, out);
}

int main(void)
{
    WSADATA w;
    struct sockaddr_in sa = { 0 };
    int n = sizeof sa;
    char pa[32], buf[8];
    WCHAR pw[32];
    DWORD z = sizeof buf;
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(!WSAStartup(MAKEWORD(2, 2), &w), "WSAStartup");
    out = calloc(1, MAXREQ);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(!bind(lst, (struct sockaddr *)&sa, sizeof sa) && !listen(lst, 32) && !getsockname(lst, (struct sockaddr *)&sa, &n), "listener wsa=%d", WSAGetLastError());
    port = ntohs(sa.sin_port);
    HANDLE t = CreateThread(NULL, 0, server, NULL, 0, NULL);
    sprintf(pa, "127.0.0.1:%u", port); swprintf(pw, 32, L"%hs", pa);

    HMODULE m = LoadLibraryA("wininet.dll");
#define I(p, name) CHECK((*(void **)&p = (void *)GetProcAddress(m, name)) != NULL, "wininet %s", (ULONG_PTR)(name) > 0xffff ? (name) : #name)
    I(i_open, "InternetOpenA"); I(i_connect, "InternetConnectA"); I(i_request, "HttpOpenRequestA"); I(i_send, "HttpSendRequestA");
    I(i_read, "InternetReadFile"); I(i_close, "InternetCloseHandle"); I(i_query, "HttpQueryInfoW"); I(i_set, "InternetSetCookieA"); I(i_get, "InternetGetCookieA");
    I(i_time, "InternetTimeFromSystemTimeA"); I(i_legal, MAKEINTRESOURCEA(117)); I(i_import, MAKEINTRESOURCEA(110)); I(i_export, MAKEINTRESOURCEA(111));
    if (fails) return 1;
    /* q1440.httpquery.HttpQueryInfoW.{wave_863.first_wininet_call,after_InternetCloseHandle}, before any other call */
    SetLastError(0xdead);
    CHECK(!i_query((HINTERNET)(ULONG_PTR)0x1440, 19, buf, &z, NULL) && GetLastError() == 12172 /* ERROR_INTERNET_NOT_INITIALIZED */, "first call gle=%lu", GetLastError());
    CHECK(!i_close((HINTERNET)(ULONG_PTR)0x1440) && GetLastError() == ERROR_INVALID_HANDLE, "InternetCloseHandle gle=%lu", GetLastError());
    CHECK(!i_query((HINTERNET)(ULONG_PTR)0x1440, 19, buf, &z, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "after a close gle=%lu", GetLastError());

    ses = WinHttpOpen(L"cookies", WINHTTP_ACCESS_TYPE_NAMED_PROXY, pw, NULL, 0);
    CHECK(ses, "WinHttpOpen gle=%lu", GetLastError());
    DWORD v = 1;
    z = sizeof v;
    CHECK(WinHttpQueryOption(ses, WINHTTP_OPTION_RESOLVE_TIMEOUT, &v, &z) && v == ~0u, "resolve timeout %lu", v);   /* q1440.winhttp.1fresh.query.session.resolve */
    times(); dates(); totals(); labels(); redirects();
    WinHttpCloseHandle(ses);
    inet = TRUE;
    ses = i_open("cookies", 3 /* INTERNET_OPEN_TYPE_PROXY */, pa, NULL, 0);
    CHECK(ses, "InternetOpen gle=%lu", GetLastError());
    dates(); totals(); labels(); files(); legal(); redirects();
    i_close(ses);

    stop = 1;
    SOCKET k = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    connect(k, (struct sockaddr *)&sa, sizeof sa);
    closesocket(k);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "server did not stop");
    if (fails) { printf("TEST_HTTP_COOKIES_1440: %ld failures\n", fails); return 1; }
    printf("TEST_HTTP_COOKIES_1440 OK\n");
    return 0;
}
