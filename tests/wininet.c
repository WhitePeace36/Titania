/* WinINet HTTP (sync and async), header queries, cookies, URL cracking against tests/http_server.py.
 * usage: wininet.exe PORT [TLSPORT] */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <winineti.h>
#include <htmlhelp.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fails++; } } while (0)

static int port;
static char base[64];

static DWORD read_all(HINTERNET r, char *buf, DWORD cap)
{
    DWORD total = 0, got;
    while (InternetReadFile(r, buf + total, cap - total > 4096 ? 4096 : cap - total, &got) && got) total += got;
    if (total < cap) buf[total] = 0;
    return total;
}
static DWORD status_of(HINTERNET r)
{
    DWORD code = 0, len = sizeof code;
    if (!HttpQueryInfoA(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &code, &len, NULL)) return 0;
    return code;
}

static void sync_tests(HINTERNET s)
{
    HINTERNET c = InternetConnectA(s, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    CHECK(c, "InternetConnect");
    DWORD type = 0, len = sizeof type;
    CHECK(InternetQueryOptionA(c, INTERNET_OPTION_HANDLE_TYPE, &type, &len) && type == INTERNET_HANDLE_TYPE_CONNECT_HTTP, "handle type %lu", type);

    /* GET with header queries */
    HINTERNET r = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(r, "HttpOpenRequest");
    /* the status code before the request is sent: "0" (Windows: Wine's wininet http.c test_status_code(hor, 0) before
     * HttpSendRequest; 6ef77e7e) */
    char st0[16] = "x"; DWORD st0n = sizeof st0;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_STATUS_CODE, st0, &st0n, NULL) && !strcmp(st0, "0") && st0n == 1, "query before send '%s' %lu", st0, st0n);
    CHECK(HttpSendRequestA(r, "X-Hello: 1\r\n", (DWORD)-1, NULL, 0), "HttpSendRequest");
    CHECK(status_of(r) == 200, "status %lu", status_of(r));
    char buf[512]; len = sizeof buf;
    strcpy(buf, "X-Test");
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_CUSTOM, buf, &len, NULL) && !strcmp(buf, "abc") && len == 3, "custom header '%s' len %lu", buf, len);
    DWORD cl = 0; len = sizeof cl;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_CONTENT_LENGTH | HTTP_QUERY_FLAG_NUMBER, &cl, &len, NULL) && cl == 11, "content length %lu", cl);
    SYSTEMTIME st; len = sizeof st;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_LAST_MODIFIED | HTTP_QUERY_FLAG_SYSTEMTIME, &st, &len, NULL) && st.wYear == 2015 && st.wMonth == 10 && st.wDay == 21 && st.wHour == 7, "last-modified %u-%u-%u", st.wYear, st.wMonth, st.wDay);
    len = 2;
    CHECK(!HttpQueryInfoA(r, HTTP_QUERY_STATUS_TEXT, buf, &len, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 3, "short buffer len %lu", len);
    len = sizeof buf;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_RAW_HEADERS_CRLF, buf, &len, NULL) && !strncmp(buf, "HTTP/1.1 200", 12), "raw headers '%.20s'", buf);
    WCHAR wbuf[64]; len = sizeof wbuf;
    CHECK(HttpQueryInfoW(r, HTTP_QUERY_CONTENT_TYPE, wbuf, &len, NULL) && !wcscmp(wbuf, L"text/plain") && len == 20, "W content type len %lu", len);
    DWORD idx = 0; len = sizeof buf;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_CONTENT_TYPE, buf, &len, &idx) && idx == 1, "index advanced to %lu", idx);
    len = sizeof buf;
    CHECK(!HttpQueryInfoA(r, HTTP_QUERY_CONTENT_TYPE, buf, &len, &idx) && GetLastError() == ERROR_HTTP_HEADER_NOT_FOUND, "second occurrence");
    len = sizeof buf;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_CUSTOM, strcpy(buf, "X-Hello"), &len, NULL) && !strcmp(buf, "1"), "request header");
    CHECK(read_all(r, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "body '%s'", buf);
    InternetCloseHandle(r);

    /* redirects: followed, or not */
    r = HttpOpenRequestA(c, "GET", "/redirect", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0) && status_of(r) == 200, "redirect followed: %lu", status_of(r));
    len = sizeof buf;
    CHECK(InternetQueryOptionA(r, INTERNET_OPTION_URL, buf, &len) && strstr(buf, "/hello"), "final url '%s'", buf);
    CHECK(read_all(r, buf, sizeof buf) == 11, "redirect body");
    InternetCloseHandle(r);
    r = HttpOpenRequestA(c, "GET", "/redirect", NULL, NULL, NULL, INTERNET_FLAG_NO_AUTO_REDIRECT, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0) && status_of(r) == 302, "redirect not followed: %lu", status_of(r));
    len = sizeof buf;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_LOCATION, buf, &len, NULL) && !strcmp(buf, "/hello"), "location '%s'", buf);
    InternetCloseHandle(r);

    /* 404 is a successful request */
    r = HttpOpenRequestA(c, "GET", "/missing", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0) && status_of(r) == 404, "404: %lu", status_of(r));
    InternetCloseHandle(r);

    /* POST with optional data, and in pieces with HttpSendRequestEx */
    r = HttpOpenRequestA(c, "POST", "/echo", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, "Content-Type: text/plain", (DWORD)-1, "posted body", 11), "POST");
    len = sizeof buf;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_CUSTOM, strcpy(buf, "X-Method"), &len, NULL) && !strcmp(buf, "POST"), "method echoed '%s'", buf);
    CHECK(read_all(r, buf, sizeof buf) == 11 && !strcmp(buf, "posted body"), "POST echo '%s'", buf);
    InternetCloseHandle(r);
    r = HttpOpenRequestA(c, "PUT", "/echo", NULL, NULL, NULL, 0, 0);
    INTERNET_BUFFERSA ib = { sizeof ib };
    ib.dwBufferTotal = 10;
    CHECK(HttpSendRequestExA(r, &ib, NULL, 0, 0), "HttpSendRequestEx");
    DWORD w;
    CHECK(InternetWriteFile(r, "01234", 5, &w) && w == 5 && InternetWriteFile(r, "56789", 5, &w), "InternetWriteFile");
    /* the whole body is sent and the server has answered, but the response is the handle's only after HttpEndRequest
     * (bug: HttpQueryInfo raced on the headers arriving) */
    Sleep(200);
    len = sizeof buf;
    SetLastError(0);
    CHECK(!HttpQueryInfoA(r, HTTP_QUERY_CUSTOM, strcpy(buf, "X-Method"), &len, NULL) && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_STATE,
          "HttpQueryInfo before HttpEndRequest");
    CHECK(HttpEndRequestA(r, NULL, 0, 0), "HttpEndRequest");
    len = sizeof buf;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_CUSTOM, strcpy(buf, "X-Method"), &len, NULL) && !strcmp(buf, "PUT"), "PUT method '%s'", buf);
    CHECK(read_all(r, buf, sizeof buf) == 10 && !strcmp(buf, "0123456789"), "PUT echo '%s'", buf);
    InternetCloseHandle(r);

    /* a larger body: every byte arrives, in order */
    r = HttpOpenRequestA(c, "GET", "/big?n=3000000", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0), "big");
    static unsigned char big[65536];
    DWORD total = 0, got, bad = 0, avail = 0;
    CHECK(InternetQueryDataAvailable(r, &avail, 0, 0) && avail > 0, "data available %lu", avail);
    while (InternetReadFile(r, big, sizeof big, &got) && got) {
        for (DWORD i = 0; i < got; i++) if (big[i] != (unsigned char)(((total + i) * 7 + 3) & 255)) bad++;
        total += got;
    }
    CHECK(total == 3000000 && !bad, "big body %lu bytes, %lu wrong", total, bad);
    InternetCloseHandle(r);

    /* chunked */
    r = HttpOpenRequestA(c, "GET", "/chunked", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0) && read_all(r, buf, sizeof buf) == 10 && !strcmp(buf, "part1part2"), "chunked '%s'", buf);
    InternetCloseHandle(r);

    /* cookies: from the server, and set by the program */
    r = HttpOpenRequestA(c, "GET", "/setcookie", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0), "setcookie");
    InternetCloseHandle(r);
    len = sizeof buf;
    CHECK(InternetGetCookieA(base, NULL, buf, &len) && strstr(buf, "tc=42"), "InternetGetCookie '%s'", buf);
    CHECK(InternetSetCookieA(base, "manual", "yes"), "InternetSetCookie");
    /* InternetGetCookie sizes as on Windows: the size asked for in bytes (NUL included; W: twice the
     * characters), the size returned with the cookie in characters, NUL included */
    {
        /* own host, one cookie: the sizes below are those of exactly this cookie */
        const WCHAR *wbase = L"http://wck.test/";
        const char *cbase = "http://wck.test/";
        CHECK(InternetSetCookieW(wbase, L"wck", L"val123"), "InternetSetCookieW");
        const DWORD chars = (DWORD)wcslen(L"wck=val123") + 1;
        DWORD wlen = 0;
        CHECK(InternetGetCookieW(wbase, L"wck", NULL, &wlen) && wlen == chars * sizeof(WCHAR),
              "InternetGetCookieW NULL size %lu (want %lu)", wlen, (unsigned long)(chars * sizeof(WCHAR)));
        WCHAR wbuf[32] = { 0 };
        DWORD small = chars - 1;
        SetLastError(0xdead);
        CHECK(!InternetGetCookieW(wbase, L"wck", wbuf, &small) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small == chars * sizeof(WCHAR),
              "InternetGetCookieW short buf err=%lu need=%lu", GetLastError(), small);
        DWORD exact = chars;
        CHECK(InternetGetCookieW(wbase, L"wck", wbuf, &exact) && !wcscmp(wbuf, L"wck=val123") && exact == chars,
              "InternetGetCookieW exact '%ls' len=%lu", wbuf, exact);
        char abuf[32];
        DWORD alen = 0;
        CHECK(InternetGetCookieA(cbase, "wck", NULL, &alen) && alen == chars, "InternetGetCookieA NULL size %lu", alen);
        alen = chars - 1;
        SetLastError(0xdead);
        CHECK(!InternetGetCookieA(cbase, "wck", abuf, &alen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && alen == chars,
              "InternetGetCookieA short buf err=%lu need=%lu", GetLastError(), alen);
        alen = sizeof abuf;
        CHECK(InternetGetCookieA(cbase, "wck", abuf, &alen) && !strcmp(abuf, "wck=val123") && alen == chars,
              "InternetGetCookieA '%s' len=%lu", abuf, alen);
        DWORD exlen = 0;
        CHECK(InternetGetCookieExW(wbase, L"wck", NULL, &exlen, 0, NULL) && exlen == chars * sizeof(WCHAR),
              "InternetGetCookieExW NULL size %lu", exlen);
    }
    r = HttpOpenRequestA(c, "GET", "/getcookie", NULL, NULL, NULL, 0, 0);
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0) && read_all(r, buf, sizeof buf), "getcookie");
    CHECK(strstr(buf, "tc=42") && strstr(buf, "manual=yes"), "cookies sent '%s'", buf);
    InternetCloseHandle(r);
    InternetCloseHandle(c);

    /* InternetOpenUrl */
    char url[128]; snprintf(url, sizeof url, "%shello", base);
    r = InternetOpenUrlA(s, url, NULL, 0, INTERNET_FLAG_RELOAD, 0);
    CHECK(r && status_of(r) == 200 && read_all(r, buf, sizeof buf) == 11, "InternetOpenUrl");
    if (r) InternetCloseHandle(r);

    /* connection refused */
    c = InternetConnectA(s, "127.0.0.1", 1, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    r = HttpOpenRequestA(c, "GET", "/", NULL, NULL, NULL, 0, 0);
    CHECK(!HttpSendRequestA(r, NULL, 0, NULL, 0) && GetLastError() == ERROR_INTERNET_CANNOT_CONNECT, "refused");
    InternetCloseHandle(r);
    InternetCloseHandle(c);
}

/* async: completions arrive as INTERNET_STATUS_REQUEST_COMPLETE */
static HANDLE done_ev, closed_ev;
static INTERNET_ASYNC_RESULT result;
static volatile LONG created, closing;
static void CALLBACK status_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)len;
    if (status == INTERNET_STATUS_HANDLE_CREATED) InterlockedIncrement(&created);
    if (status == INTERNET_STATUS_HANDLE_CLOSING) {
        if (InterlockedIncrement(&closing) >= 2 && closed_ev) SetEvent(closed_ev);
    }
    if (status == INTERNET_STATUS_REQUEST_COMPLETE && ctx == 2) { result = *(INTERNET_ASYNC_RESULT *)info; SetEvent(done_ev); }
}
static volatile LONG close_cb_created, close_cb_closing;
static void CALLBACK close_on_create_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx; (void)len;
    if (status == INTERNET_STATUS_HANDLE_CREATED) {
        InterlockedIncrement(&close_cb_created);
        HINTERNET created_h = info ? (HINTERNET)((INTERNET_ASYNC_RESULT *)info)->dwResult : h;
        InternetCloseHandle(created_h);
    }
    if (status == INTERNET_STATUS_HANDLE_CLOSING) InterlockedIncrement(&close_cb_closing);
}
static BOOL wait_op(BOOL ok)
{
    if (ok) return TRUE;
    if (GetLastError() != ERROR_IO_PENDING) return FALSE;
    if (WaitForSingleObject(done_ev, 10000)) { printf("FAIL: async completion timed out\n"); return FALSE; }
    if (!result.dwResult) SetLastError(result.dwError);
    return result.dwResult != 0;
}
static void async_tests(void)
{
    done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    closed_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HINTERNET s = InternetOpenA("TitaniaTest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
    CHECK(InternetSetStatusCallbackA(s, status_cb) == NULL, "set callback");
    HINTERNET c = InternetConnectA(s, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1);
    HINTERNET r = HttpOpenRequestA(c, "GET", "/big?n=500000", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 2);
    CHECK(created >= 2, "HANDLE_CREATED callbacks %ld", created);
    CHECK(wait_op(HttpSendRequestA(r, NULL, 0, NULL, 0)), "async send");
    CHECK(status_of(r) == 200, "async status %lu", status_of(r));
    static char data[65536];
    DWORD total = 0, bad = 0;
    for (;;) {
        INTERNET_BUFFERSA ib = { sizeof ib };
        ib.lpvBuffer = data; ib.dwBufferLength = sizeof data;
        if (!wait_op(InternetReadFileExA(r, &ib, IRF_ASYNC, 2))) { CHECK(0, "async read"); break; }
        if (!ib.dwBufferLength) break;
        for (DWORD i = 0; i < ib.dwBufferLength; i++) if ((unsigned char)data[i] != (unsigned char)(((total + i) * 7 + 3) & 255)) bad++;
        total += ib.dwBufferLength;
    }
    CHECK(total == 500000 && !bad, "async body %lu bytes, %lu wrong", total, bad);
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
    WaitForSingleObject(closed_ev, 5000);
    CHECK(closing >= 2, "HANDLE_CLOSING callbacks %ld", closing);
    /* Audit High #14: stale closed handle returns ERROR_INVALID_HANDLE cleanly, and InternetOpenUrl closes cleanly */
    SetLastError(0);
    CHECK(!InternetCloseHandle(r) && GetLastError() == ERROR_INVALID_HANDLE, "double close stale inet handle");
    {
        HINTERNET s2 = InternetOpenA("TitaniaTest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        char url[128]; snprintf(url, sizeof url, "%shello", base);
        HINTERNET u = InternetOpenUrlA(s2, url, NULL, 0, INTERNET_FLAG_RELOAD, 0);
        CHECK(u != NULL, "InternetOpenUrlA");
        char ubuf[128] = ""; DWORD ulen = sizeof ubuf;
        CHECK(InternetQueryOptionA(u, INTERNET_OPTION_URL, ubuf, &ulen) && strstr(ubuf, "/hello"), "query effective url");
        CHECK(InternetCloseHandle(u), "close InternetOpenUrl handle");
        SetLastError(0);
        CHECK(!InternetCloseHandle(u) && GetLastError() == ERROR_INVALID_HANDLE, "double close InternetOpenUrl handle");
        CHECK(InternetCloseHandle(s2), "close session");
    }
    /* Review Low #4: InternetOpenUrl on async session where HANDLE_CREATED closes the handle must abort cleanly */
    {
        HINTERNET sa = InternetOpenA("TitaniaTest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
        CHECK(sa && InternetSetStatusCallbackA(sa, close_on_create_cb) == NULL, "async close-on-create session");
        char url[128]; snprintf(url, sizeof url, "%shello", base);
        SetLastError(0);
        HINTERNET u = InternetOpenUrlA(sa, url, NULL, 0, INTERNET_FLAG_RELOAD, 1);
        DWORD err = GetLastError();
        CHECK(u == NULL && err == ERROR_INTERNET_OPERATION_CANCELLED, "open_url closed in HANDLE_CREATED err=%lu", err);
        CHECK(close_cb_created == 1 && close_cb_closing >= 1, "open_url close-on-create callbacks c=%ld cl=%ld", close_cb_created, close_cb_closing);
        CHECK(InternetCloseHandle(sa), "close async close-on-create session");
    }
}

static void crack_tests(void)
{
    const char *u = "https://user:pw@example.com:8443/path/x%20y?q=1#f";
    URL_COMPONENTSA uc = { sizeof uc };
    uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUserNameLength = uc.dwPasswordLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = 1;
    CHECK(InternetCrackUrlA(u, 0, 0, &uc), "crack");
    CHECK(uc.nScheme == INTERNET_SCHEME_HTTPS && uc.nPort == 8443, "scheme %d port %u", uc.nScheme, uc.nPort);
    CHECK(uc.dwHostNameLength == 11 && !strncmp(uc.lpszHostName, "example.com", 11), "host");
    CHECK(uc.dwUserNameLength == 4 && !strncmp(uc.lpszUserName, "user", 4) && uc.dwPasswordLength == 2, "user/pass");
    CHECK(uc.dwUrlPathLength == 11 && !strncmp(uc.lpszUrlPath, "/path/x%20y", 11), "path %lu", uc.dwUrlPathLength);
    CHECK(uc.dwExtraInfoLength == 6 && !strncmp(uc.lpszExtraInfo, "?q=1#f", 6), "extra");
    char host[64], path[64];
    URL_COMPONENTSA cc = { sizeof cc };
    cc.lpszHostName = host; cc.dwHostNameLength = sizeof host;
    cc.lpszUrlPath = path; cc.dwUrlPathLength = sizeof path;
    CHECK(InternetCrackUrlA("http://www.example.org/a%20b", 0, ICU_DECODE, &cc) && !strcmp(host, "www.example.org") && !strcmp(path, "/a b") && cc.nPort == 80, "copy mode '%s' '%s'", host, path);
    cc.lpszHostName = host; cc.dwHostNameLength = 4;
    CHECK(!InternetCrackUrlA("http://www.example.org/", 0, 0, &cc) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "short host buffer");
    WCHAR wurl[] = L"http://h.example:81/p";
    URL_COMPONENTSW wc = { sizeof wc };
    wc.dwHostNameLength = 1;
    CHECK(InternetCrackUrlW(wurl, 0, 0, &wc) && wc.nPort == 81 && wc.dwHostNameLength == 9, "W crack");
    /* a server scheme without a server: ERROR_INTERNET_UNRECOGNIZED_SCHEME, nothing written (oracle p14.net.wininet.crack.no_host) */
    URL_COMPONENTSW nh = { sizeof nh };
    nh.dwSchemeLength = nh.dwHostNameLength = nh.dwUrlPathLength = 1;
    SetLastError(0);
    CHECK(!InternetCrackUrlW(L"http://", 0, 0, &nh) && GetLastError() == ERROR_INTERNET_UNRECOGNIZED_SCHEME &&
          nh.nScheme == 0 && nh.nPort == 0 && nh.dwHostNameLength == 1 && nh.dwUrlPathLength == 1, "no host");
    CHECK(!InternetCrackUrlW(L"http:///path", 0, 0, &nh) && GetLastError() == ERROR_INTERNET_INVALID_URL, "empty host");
    CHECK(InternetCrackUrlW(L"ftp://h/", 0, 0, &nh) && nh.nScheme == INTERNET_SCHEME_FTP && nh.nPort == 21, "ftp default port");

    /* InternetCreateUrlW: *len in characters on input and on success (without the NUL), the size it asks for
     * in bytes (NUL included), as MSDN documents and Windows does */
    {
        URL_COMPONENTSW cu = { sizeof cu };
        WCHAR sch[] = L"https", hst[] = L"example.com", pth[] = L"/hello";
        cu.lpszScheme = sch; cu.dwSchemeLength = 5;
        cu.lpszHostName = hst; cu.dwHostNameLength = 11;
        cu.nPort = 8443;
        cu.lpszUrlPath = pth; cu.dwUrlPathLength = 6;
        const WCHAR *expect = L"https://example.com:8443/hello";
        DWORD want_chars = (DWORD)wcslen(expect) + 1;
        DWORD ulen = 0;
        SetLastError(0xdead);
        CHECK(!InternetCreateUrlW(&cu, 0, NULL, &ulen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && ulen == want_chars * sizeof(WCHAR),
              "InternetCreateUrlW NULL size %lu (want %lu)", ulen, (unsigned long)(want_chars * sizeof(WCHAR)));
        WCHAR out[64] = { 0 };
        DWORD short_len = want_chars - 1;
        SetLastError(0xdead);
        CHECK(!InternetCreateUrlW(&cu, 0, out, &short_len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && short_len == want_chars * sizeof(WCHAR),
              "InternetCreateUrlW short size %lu (want %lu)", short_len, (unsigned long)(want_chars * sizeof(WCHAR)));
        DWORD ok_len = want_chars;
        CHECK(InternetCreateUrlW(&cu, 0, out, &ok_len) && ok_len == want_chars - 1 && !wcscmp(out, expect),
              "InternetCreateUrlW exact '%ls' len=%lu", out, ok_len);
        URL_COMPONENTSA ca = { sizeof ca };
        ca.lpszScheme = (char *)"https"; ca.lpszHostName = (char *)"example.com"; ca.nPort = 8443; ca.lpszUrlPath = (char *)"/hello";
        char aout[64];
        DWORD alen = 0;
        SetLastError(0xdead);
        CHECK(!InternetCreateUrlA(&ca, 0, NULL, &alen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && alen == want_chars,
              "InternetCreateUrlA NULL size %lu (want %lu)", alen, want_chars);
        CHECK(InternetCreateUrlA(&ca, 0, aout, &alen) && alen == want_chars - 1 && !strcmp(aout, "https://example.com:8443/hello"),
              "InternetCreateUrlA '%s' len=%lu", aout, alen);
    }

    /* Topic 363 M4: put_string<WCHAR> exact UTF-16 byte sizing & RAW_HEADERS embedded-NUL UTF-8 decoding,
     * and InternetCanonicalizeUrlW UTF-16 WCHAR length accounting */
    {
        const WCHAR *ua = L"Titania-\x00E9-\x4E2D";   /* 11 WCHARs (14 UTF-8 bytes) */
        DWORD want_bytes = (DWORD)(wcslen(ua) + 1) * sizeof(WCHAR);
        HINTERNET sw = InternetOpenW(ua, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        CHECK(sw != NULL, "InternetOpenW non-ASCII UA");
        if (sw) {
            DWORD qlen = 0;
            SetLastError(0);
            CHECK(!InternetQueryOptionW(sw, INTERNET_OPTION_USER_AGENT, NULL, &qlen) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER && qlen == want_bytes,
                  "QueryOptionW UA NULL len=%lu want=%lu", qlen, want_bytes);
            WCHAR wbuf[32];
            DWORD slen = want_bytes - sizeof(WCHAR);
            SetLastError(0);
            CHECK(!InternetQueryOptionW(sw, INTERNET_OPTION_USER_AGENT, wbuf, &slen) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER && slen == want_bytes,
                  "QueryOptionW UA short len=%lu want=%lu", slen, want_bytes);
            DWORD elen = want_bytes;
            memset(wbuf, 0xCC, sizeof wbuf);
            CHECK(InternetQueryOptionW(sw, INTERNET_OPTION_USER_AGENT, wbuf, &elen) &&
                  elen == want_bytes - sizeof(WCHAR) && !wcscmp(wbuf, ua),
                  "QueryOptionW UA exact len=%lu", elen);

            HINTERNET cw = InternetConnectW(sw, L"127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
            HINTERNET rw = cw ? HttpOpenRequestW(cw, L"GET", L"/hello", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0) : NULL;
            CHECK(rw != NULL, "HttpOpenRequestW for UTF-8 header test");
            if (rw) {
                CHECK(HttpAddRequestHeadersW(rw, L"X-Utf8: caf\x00E9\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD), "AddRequestHeadersW UTF-8");
                WCHAR hq[64];
                DWORD hlen = 0;
                wcscpy(hq, L"X-Utf8");
                SetLastError(0);
                /* Custom header query reads header name from buf; verify exact 10-byte buffer for L"caf\x00E9\0" */
                hlen = 8;
                CHECK(!HttpQueryInfoW(rw, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_CUSTOM, hq, &hlen, NULL) &&
                      GetLastError() == ERROR_INSUFFICIENT_BUFFER && hlen == 10,
                      "HttpQueryInfoW UTF-8 short len=%lu", hlen);
                wcscpy(hq, L"X-Utf8");
                hlen = 10;
                CHECK(HttpQueryInfoW(rw, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_CUSTOM, hq, &hlen, NULL) &&
                      hlen == 8 && !wcscmp(hq, L"caf\x00E9"),
                      "HttpQueryInfoW UTF-8 exact len=%lu", hlen);

                /* RAW_HEADERS has embedded NULs: NULL query size must match exact UTF-16 byte size and decode UTF-8 segments */
                DWORD rlen = 0;
                SetLastError(0);
                CHECK(!HttpQueryInfoW(rw, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_RAW_HEADERS, NULL, &rlen, NULL) &&
                      GetLastError() == ERROR_INSUFFICIENT_BUFFER && rlen >= 4,
                      "HttpQueryInfoW RAW_HEADERS NULL len=%lu", rlen);
                WCHAR *rbuf = (WCHAR *)calloc(1, rlen + 4);
                DWORD rlen2 = rlen;
                CHECK(rbuf && HttpQueryInfoW(rw, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_RAW_HEADERS, rbuf, &rlen2, NULL) &&
                      rlen2 == rlen - sizeof(WCHAR),
                      "HttpQueryInfoW RAW_HEADERS exact len=%lu want=%lu", rlen2, rlen - (DWORD)sizeof(WCHAR));
                int found_utf8_hdr = 0;
                if (rbuf) {
                    for (const WCHAR *p = rbuf; *p; p += wcslen(p) + 1)
                        if (!wcscmp(p, L"X-Utf8: caf\x00E9")) found_utf8_hdr = 1;
                    free(rbuf);
                }
                CHECK(found_utf8_hdr, "RAW_HEADERS decoded embedded-NUL UTF-8 segment");
                InternetCloseHandle(rw);
            }
            if (cw) InternetCloseHandle(cw);
            InternetCloseHandle(sw);
        }

        /* InternetCanonicalizeUrlW: WCHAR count and ICU_NO_ENCODE UTF-16 fidelity */
        const WCHAR *raw_u = L"https://example.com/caf\x00E9 bar";
        const WCHAR *esc_u = L"https://example.com/caf%E9%20bar";   /* U+00E9 as one byte (Win11 26100: U+00FC is %FC) */
        WCHAR tiny[1] = { 0 };
        DWORD clen = 1;
        SetLastError(0);
        CHECK(!InternetCanonicalizeUrlW(raw_u, NULL, &clen, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CanonicalizeUrlW NULL out -> ERROR_INVALID_PARAMETER");
        clen = 1;
        SetLastError(0);
        CHECK(!InternetCanonicalizeUrlW(raw_u, tiny, &clen, 0) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && clen == (DWORD)wcslen(esc_u) + 1,
              "CanonicalizeUrlW escaped tiny len=%lu want=%lu", clen, (unsigned long)(wcslen(esc_u) + 1));
        WCHAR cout[128] = { 0 };
        CHECK(InternetCanonicalizeUrlW(raw_u, cout, &clen, 0) && clen == (DWORD)wcslen(esc_u) && !wcscmp(cout, esc_u),
              "CanonicalizeUrlW escaped exact len=%lu", clen);

        DWORD nlen = 1;
        SetLastError(0);
        CHECK(!InternetCanonicalizeUrlW(raw_u, tiny, &nlen, ICU_NO_ENCODE) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && nlen == (DWORD)wcslen(raw_u) + 1,
              "CanonicalizeUrlW NO_ENCODE tiny len=%lu want=%lu", nlen, (unsigned long)(wcslen(raw_u) + 1));
        memset(cout, 0, sizeof cout);
        CHECK(InternetCanonicalizeUrlW(raw_u, cout, &nlen, ICU_NO_ENCODE) && nlen == (DWORD)wcslen(raw_u) && !wcscmp(cout, raw_u),
              "CanonicalizeUrlW NO_ENCODE exact len=%lu", nlen);
        /* dot segments go (oracle p14.net.wininet.canonicalize), unless ICU_NO_META; the query is not a path */
        static const struct { const WCHAR *in; DWORD f; const WCHAR *want; } dots[] = {
            { L"http://h/a/../b c", 0, L"http://h/b%20c" }, { L"http://h/a/./b/", 0, L"http://h/a/b/" },
            { L"http://h/a/..", 0, L"http://h/" }, { L"http://h/../../x", 0, L"http://h/x" },
            { L"http://h/a/../b?x=/../y", 0, L"http://h/b?x=/../y" }, { L"http://h/a/../b", ICU_NO_META, L"http://h/a/../b" },
        };
        for (int i = 0; i < (int)(sizeof dots / sizeof dots[0]); i++) {
            DWORD dl = 128;
            memset(cout, 0, sizeof cout);
            CHECK(InternetCanonicalizeUrlW(dots[i].in, cout, &dl, dots[i].f) && !wcscmp(cout, dots[i].want) && dl == (DWORD)wcslen(dots[i].want),
                  "CanonicalizeUrlW dots %d '%ls'", i, cout);
        }
        /* no path before the query/fragment: a '/' in them is not a path to drop dot segments from */
        static const WCHAR *const nopath[] = { L"http://h?x=/../y", L"http://h#/a/../b" };
        for (int i = 0; i < 2; i++) {
            DWORD dl = 128;
            memset(cout, 0, sizeof cout);
            CHECK(InternetCanonicalizeUrlW(nopath[i], cout, &dl, 0) && wcsstr(cout, nopath[i] + 8),
                  "CanonicalizeUrlW no path %d '%ls'", i, cout);
        }
    }
}

/* InternetErrorDlg without a dialog (FLAGS_ERROR_UI_FLAGS_NO_UI), InternetSetFilePointer, InternetAttemptConnect */
static void misc_tests(HINTERNET s)
{
    HINTERNET c = InternetConnectA(s, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET ok = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    HINTERNET au = HttpOpenRequestA(c, "GET", "/auth", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(ok && au && HttpSendRequestA(ok, NULL, 0, NULL, 0) && HttpSendRequestA(au, NULL, 0, NULL, 0) && status_of(au) == 401, "requests");
    const DWORD no_ui = FLAGS_ERROR_UI_FLAGS_NO_UI;
    CHECK(InternetErrorDlg(NULL, ok, ERROR_SUCCESS, no_ui, NULL) == ERROR_CANCELLED, "success, no filter");   /* Win11 26100 (sweep162, wininet:468/470/471) */
    CHECK(InternetErrorDlg(NULL, ok, ERROR_SUCCESS, no_ui | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_SUCCESS, "200 filtered");
    CHECK(InternetErrorDlg(NULL, au, ERROR_SUCCESS, no_ui | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_SUCCESS, "401 filtered");
    CHECK(InternetErrorDlg(NULL, au, ERROR_INTERNET_INCORRECT_PASSWORD, no_ui, NULL) == ERROR_SUCCESS, "401 incorrect password");
    CHECK(InternetErrorDlg(NULL, NULL, ERROR_INTERNET_INCORRECT_PASSWORD, no_ui, NULL) == ERROR_INVALID_PARAMETER, "password without request");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_INTERNET_INVALID_CA, no_ui, NULL) == ERROR_CANCELLED, "cert error without UI");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_INTERNET_HTTP_TO_HTTPS_ON_REDIR, no_ui, NULL) == ERROR_SUCCESS, "redirect warning without UI");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_INTERNET_INVALID_CA, 0, NULL) == ERROR_INVALID_HANDLE, "a dialog needs a window");
    CHECK(InternetErrorDlg(NULL, c, ERROR_INTERNET_INVALID_CA, no_ui, NULL) == ERROR_SUCCESS, "connect handle");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_FILE_NOT_FOUND, no_ui, NULL) == ERROR_CANCELLED, "no dialog for that error");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_FILE_NOT_FOUND, no_ui | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_SUCCESS, "no dialog, filtered");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_INTERNET_MIXED_SECURITY, no_ui, NULL) == ERROR_CANCELLED, "mixed security without UI");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_INTERNET_MIXED_SECURITY, no_ui | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_CANCELLED, "mixed security filtered");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_INTERNET_CHG_POST_IS_NON_SECURE, no_ui, NULL) == ERROR_SUCCESS, "POST warning without UI");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_HTTP_COOKIE_NEEDS_CONFIRMATION, no_ui, NULL) == ERROR_HTTP_COOKIE_DECLINED, "cookie without UI");
    CHECK(InternetErrorDlg(NULL, NULL, ERROR_INTERNET_CLIENT_AUTH_CERT_NEEDED, no_ui, NULL) == ERROR_INVALID_PARAMETER, "client cert without request");
    /* Win11 26100 (own-tests/classified.tsv:23751): cached response supports seeking; NO_CACHE_WRITE rejects it */
    SetLastError(0xdead);
    CHECK(InternetSetFilePointer(ok, 0, NULL, FILE_BEGIN, 0) == 0 && GetLastError() == ERROR_SUCCESS, "seek cached");
    CHECK(InternetSetFilePointer(ok, 0, NULL, 7, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER, "seek method");
    CHECK(InternetSetFilePointer(c, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "seek connect handle");
    {
        HINTERNET nc = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        CHECK(nc && HttpSendRequestA(nc, NULL, 0, NULL, 0), "no-cache request");
        SetLastError(0xdead);
        CHECK(InternetSetFilePointer(nc, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "seek no-cache");
        InternetCloseHandle(nc);
    }
    InternetCloseHandle(au); InternetCloseHandle(ok); InternetCloseHandle(c);
    /* online when the host has a default route */
    DWORD flags = 0;
    BOOL on = InternetGetConnectedState(&flags, 0);
    CHECK(InternetAttemptConnect(0) == (on ? ERROR_SUCCESS : ERROR_INTERNET_CANNOT_CONNECT), "attempt connect (online %d)", on);
    /* URL cache info: invalid params vs missing entry */
    DWORD cb = 0; WCHAR redir[4]; DWORD rcb = 4;
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoExW(NULL, NULL, &cb, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "cache ex W null url");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoExW(L"https://example.com/", NULL, &cb, redir, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "cache ex W redir");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoExW(L"https://example.com/", NULL, &cb, NULL, &rcb, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "cache ex W cb_redir");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoExW(L"https://example.com/", NULL, &cb, NULL, NULL, (void *)1, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "cache ex W reserved");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoExW(L"https://example.com/", NULL, &cb, NULL, NULL, NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "cache ex W not found");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoExA("https://example.com/", NULL, &cb, NULL, NULL, NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "cache ex A not found");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoW(L"https://example.com/", NULL, &cb) && GetLastError() == ERROR_FILE_NOT_FOUND, "cache W not found");
    SetLastError(0xdead);
    CHECK(!GetUrlCacheEntryInfoA("https://example.com/", NULL, &cb) && GetLastError() == ERROR_FILE_NOT_FOUND, "cache A not found");
    SetLastError(0xdead);
    CHECK(!DeleteUrlCacheEntryW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "delete cache null");
    SetLastError(0xdead);
    CHECK(!DeleteUrlCacheEntryW(L"https://example.com/") && GetLastError() == ERROR_FILE_NOT_FOUND, "delete cache W not found");
    SetLastError(0xdead);
    CHECK(!DeleteUrlCacheEntryA("https://example.com/") && GetLastError() == ERROR_FILE_NOT_FOUND, "delete cache A not found");
}

/* ---- Topic 397: disk-backed WinINet URL Cache APIs ---- */
_Static_assert(sizeof(INTERNET_CACHE_ENTRY_INFOA) == (sizeof(void *) == 8 ? 112 : 80), "INTERNET_CACHE_ENTRY_INFOA ABI");
_Static_assert(sizeof(INTERNET_CACHE_ENTRY_INFOW) == (sizeof(void *) == 8 ? 112 : 80), "INTERNET_CACHE_ENTRY_INFOW ABI");

static void write_file_bytes_w(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW cache payload '%ls'", path);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        CHECK(WriteFile(f, data, len, &w, NULL) && w == len, "WriteFile cache payload");
        CloseHandle(f);
    }
}

static void url_cache_tests(void)
{
    const WCHAR *url1_w = L"https://cache-test.example/../../evil/doc.txt?q=1";
    const char  *url1_a = "https://cache-test.example/../../evil/doc.txt?q=1";
    const WCHAR *url2_w = L"https://cache-test.example/locked.bin";
    const char  *url3_a = "cookie:test@cache-test.example/";

    /* Ensure clean slate if prefix persisted across runs */
    DeleteUrlCacheEntryW(url1_w);
    DeleteUrlCacheEntryW(url2_w);
    DeleteUrlCacheEntryA(url3_a);

    /* 1. CreateUrlCacheEntryW + path traversal safety + write + CommitUrlCacheEntryW */
    WCHAR wfile1[MAX_PATH] = { 0 };
    CHECK(CreateUrlCacheEntryW(url1_w, 64, L"..\\txt", wfile1, 0), "CreateUrlCacheEntryW");
    CHECK(wcsstr(wfile1, L"INetCache") != NULL && wcsstr(wfile1, L"..") == NULL,
          "cache path safe '%ls'", wfile1);

    const char *payload1 = "cached payload 12345";
    write_file_bytes_w(wfile1, payload1, 20);

    FILETIME ft_exp = { 0x11223344u, 0x01DB0000u };
    FILETIME ft_mod = { 0x55667788u, 0x01DA0000u };
    const WCHAR *hdr1_w = L"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
    CHECK(CommitUrlCacheEntryW(url1_w, wfile1, ft_exp, ft_mod, NORMAL_CACHE_ENTRY,
                               (LPWSTR)hdr1_w, (DWORD)wcslen(hdr1_w), L"txt", NULL),
          "CommitUrlCacheEntryW");

    /* 2. GetUrlCacheEntryInfoW/ExW/A/ExA + exact buffer sizing */
    {
        DWORD cb = 0;
        SetLastError(0);
        CHECK(!GetUrlCacheEntryInfoW(url1_w, NULL, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
              cb > sizeof(INTERNET_CACHE_ENTRY_INFOW), "GetInfoW NULL size=%lu", cb);

        BYTE *buf = (BYTE *)calloc(1, cb + 32);
        DWORD short_cb = cb - 1;
        SetLastError(0);
        CHECK(!GetUrlCacheEntryInfoW(url1_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &short_cb) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && short_cb == cb,
              "GetInfoW short_cb=%lu want=%lu", short_cb, cb);

        DWORD ok_cb = cb;
        CHECK(GetUrlCacheEntryInfoW(url1_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &ok_cb) && ok_cb == cb,
              "GetInfoW exact ok_cb=%lu", ok_cb);
        LPINTERNET_CACHE_ENTRY_INFOW info = (LPINTERNET_CACHE_ENTRY_INFOW)buf;
        CHECK(info->dwStructSize == sizeof(INTERNET_CACHE_ENTRY_INFOW), "struct size %lu", info->dwStructSize);
        CHECK(info->lpszSourceUrlName && !wcscmp(info->lpszSourceUrlName, url1_w), "source url");
        CHECK(info->lpszLocalFileName && !wcscmp(info->lpszLocalFileName, wfile1), "local file");
        CHECK(info->dwSizeLow == 20 && info->dwSizeHigh == 0, "size %lu/%lu", info->dwSizeHigh, info->dwSizeLow);
        CHECK(info->CacheEntryType == NORMAL_CACHE_ENTRY, "type %#lx", info->CacheEntryType);
        CHECK(info->ExpireTime.dwLowDateTime == ft_exp.dwLowDateTime && info->ExpireTime.dwHighDateTime == ft_exp.dwHighDateTime, "expire");
        CHECK(info->LastModifiedTime.dwLowDateTime == ft_mod.dwLowDateTime && info->LastModifiedTime.dwHighDateTime == ft_mod.dwHighDateTime, "mod");
        CHECK(info->lpHeaderInfo && !wcscmp(info->lpHeaderInfo, hdr1_w), "headers W");
        CHECK(info->lpszFileExtension && !wcscmp(info->lpszFileExtension, L"txt"), "ext W");
        free(buf);

        DWORD cba = 0;
        SetLastError(0);
        CHECK(!GetUrlCacheEntryInfoExA(url1_a, NULL, &cba, NULL, NULL, NULL, 0) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && cba > sizeof(INTERNET_CACHE_ENTRY_INFOA),
              "GetInfoExA NULL size=%lu", cba);
        BYTE *bufa = (BYTE *)calloc(1, cba + 32);
        CHECK(GetUrlCacheEntryInfoExA(url1_a, (LPINTERNET_CACHE_ENTRY_INFOA)bufa, &cba, NULL, NULL, NULL, 0), "GetInfoExA");
        LPINTERNET_CACHE_ENTRY_INFOA ia = (LPINTERNET_CACHE_ENTRY_INFOA)bufa;
        CHECK(ia->lpszSourceUrlName && !strcmp(ia->lpszSourceUrlName, url1_a) && ia->dwSizeLow == 20, "GetInfoExA match");
        free(bufa);
    }

    /* 3. SetUrlCacheEntryInfoW/A */
    {
        INTERNET_CACHE_ENTRY_INFOW upd;
        memset(&upd, 0, sizeof upd);
        upd.dwStructSize = sizeof upd;
        upd.dwHitRate = 77;
        upd.dwExemptDelta = 3600;
        upd.LastModifiedTime.dwLowDateTime = 0xCAFEBABEu;
        upd.LastModifiedTime.dwHighDateTime = 0x01DB1111u;
        CHECK(SetUrlCacheEntryInfoW(url1_w, &upd, CACHE_ENTRY_HITRATE_FC | CACHE_ENTRY_EXEMPT_DELTA_FC | CACHE_ENTRY_MODTIME_FC),
              "SetUrlCacheEntryInfoW");

        BYTE buf[2048]; DWORD cb = sizeof buf;
        CHECK(GetUrlCacheEntryInfoW(url1_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb), "GetInfoW after Set");
        LPINTERNET_CACHE_ENTRY_INFOW info = (LPINTERNET_CACHE_ENTRY_INFOW)buf;
        CHECK(info->dwHitRate == 77 && info->dwExemptDelta == 3600 &&
              info->LastModifiedTime.dwLowDateTime == 0xCAFEBABEu,
              "SetUrlCacheEntryInfoW persisted hit=%lu exempt=%lu", info->dwHitRate, info->dwExemptDelta);
    }

    /* 4. RetrieveUrlCacheEntryFileW/A + lock counts + UnlockUrlCacheEntryFileW/A */
    {
        DWORD cb = 0;
        SetLastError(0);
        CHECK(!RetrieveUrlCacheEntryFileW(url1_w, NULL, &cb, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "RetrieveFileW NULL buffer");
        BYTE buf[2048];
        /* Short buffer must NOT have incremented lock count */
        cb = sizeof buf;
        CHECK(RetrieveUrlCacheEntryFileW(url1_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0), "RetrieveFileW #1");
        CHECK(((LPINTERNET_CACHE_ENTRY_INFOW)buf)->dwUseCount == 1, "RetrieveFileW #1 useCount=%lu",
              ((LPINTERNET_CACHE_ENTRY_INFOW)buf)->dwUseCount);
        cb = sizeof buf;
        CHECK(RetrieveUrlCacheEntryFileA(url1_a, (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb, 0), "RetrieveFileA #2");
        CHECK(((LPINTERNET_CACHE_ENTRY_INFOA)buf)->dwUseCount == 2, "RetrieveFileA #2 useCount=%lu",
              ((LPINTERNET_CACHE_ENTRY_INFOA)buf)->dwUseCount);
        CHECK(UnlockUrlCacheEntryFileW(url1_w, 0), "UnlockFileW #1");
        CHECK(UnlockUrlCacheEntryFileA(url1_a, 0), "UnlockFileA #2");
        SetLastError(0);
        CHECK(UnlockUrlCacheEntryFileW(url1_w, 0) && GetLastError() == 0, "UnlockFileW without a lock");   /* Win11 26100 (wininet:643) */
    }

    /* 5. RetrieveUrlCacheEntryStreamW/A + ReadUrlCacheEntryStream + UnlockUrlCacheEntryStream */
    {
        DWORD cb = 0;
        SetLastError(0);
        CHECK(RetrieveUrlCacheEntryStreamW(url1_w, NULL, &cb, TRUE, 0) == NULL &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "RetrieveStreamW NULL buffer");
        BYTE buf[2048]; cb = sizeof buf;
        HANDLE st = RetrieveUrlCacheEntryStreamW(url1_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, TRUE, 0);
        CHECK(st != NULL && ((LPINTERNET_CACHE_ENTRY_INFOW)buf)->dwUseCount == 1, "RetrieveStreamW");
        if (st) {
            char chunk[32] = { 0 };
            DWORD rd = 7;
            CHECK(ReadUrlCacheEntryStream(st, 0, chunk, &rd, 0) && rd == 7 && !memcmp(chunk, "cached ", 7),
                  "ReadStream offset 0 '%s' rd=%lu", chunk, rd);
            rd = 20;
            CHECK(ReadUrlCacheEntryStream(st, 7, chunk, &rd, 0) && rd == 13 && !memcmp(chunk, "payload 12345", 13),
                  "ReadStream offset 7 rd=%lu", rd);
            rd = 10;
            CHECK(ReadUrlCacheEntryStream(st, 100, chunk, &rd, 0) && rd == 0, "ReadStream EOF rd=%lu", rd);
            CHECK(UnlockUrlCacheEntryStream(st, 0), "UnlockStream");
            SetLastError(0);
            CHECK(!UnlockUrlCacheEntryStream(st, 0) && GetLastError() == ERROR_INVALID_HANDLE, "UnlockStream double");
        }
    }

    /* 6. Locked delete-on-unlock (file & stream) */
    {
        WCHAR wfile2[MAX_PATH] = { 0 };
        CHECK(CreateUrlCacheEntryW(url2_w, 32, L"bin", wfile2, 0), "CreateEntryW locked");
        write_file_bytes_w(wfile2, "LOCKED_DATA", 11);
        CHECK(CommitUrlCacheEntryW(url2_w, wfile2, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"bin", NULL),
              "CommitEntryW locked");

        BYTE buf[2048]; DWORD cb = sizeof buf;
        CHECK(RetrieveUrlCacheEntryFileW(url2_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0), "RetrieveFileW locked");
        SetLastError(0);
        CHECK(!DeleteUrlCacheEntryW(url2_w) && GetLastError() == ERROR_SHARING_VIOLATION, "DeleteEntryW while locked");

        /* Marked PENDING_DELETE_CACHE_ENTRY (0x400000); backing file stays on disk until Unlock */
        cb = sizeof buf;
        SetLastError(0);
        CHECK(GetUrlCacheEntryInfoW(url2_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb) &&
              (((LPINTERNET_CACHE_ENTRY_INFOW)buf)->CacheEntryType & 0x00400000u), "GetInfoW after locked delete");
        CHECK(GetFileAttributesW(wfile2) != INVALID_FILE_ATTRIBUTES, "locked file still exists before unlock");

        CHECK(UnlockUrlCacheEntryFileW(url2_w, 0), "UnlockFileW triggers physical delete");
        CHECK(GetFileAttributesW(wfile2) == INVALID_FILE_ATTRIBUTES, "locked file deleted on unlock");

        /* Same test via Stream handle */
        char afile2[MAX_PATH] = { 0 };
        CHECK(CreateUrlCacheEntryA("https://cache-test.example/locked_stream.bin", 32, "bin", afile2, 0), "CreateEntryA stream");
        WCHAR wa2[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, afile2, -1, wa2, MAX_PATH);
        write_file_bytes_w(wa2, "STREAM_KEEP", 11);
        CHECK(CommitUrlCacheEntryA("https://cache-test.example/locked_stream.bin", afile2, ft_exp, ft_mod,
                                   NORMAL_CACHE_ENTRY, NULL, 0, "bin", NULL), "CommitEntryA stream");
        cb = sizeof buf;
        HANDLE hs = RetrieveUrlCacheEntryStreamA("https://cache-test.example/locked_stream.bin",
                                                 (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb, TRUE, 0);
        CHECK(hs != NULL, "RetrieveStreamA locked");
        SetLastError(0);
        CHECK(!DeleteUrlCacheEntryA("https://cache-test.example/locked_stream.bin") &&
              GetLastError() == ERROR_SHARING_VIOLATION, "DeleteEntryA while stream open");
        CHECK(GetFileAttributesA(afile2) != INVALID_FILE_ATTRIBUTES, "stream file still exists before unlock");
        char sb[32] = { 0 }; DWORD rd = 11;
        CHECK(ReadUrlCacheEntryStream(hs, 0, sb, &rd, 0) && rd == 11 && !memcmp(sb, "STREAM_KEEP", 11),
              "ReadStream works after delete");
        CHECK(UnlockUrlCacheEntryStream(hs, 0), "UnlockStream triggers delete");
        CHECK(GetFileAttributesA(afile2) == INVALID_FILE_ATTRIBUTES, "stream file deleted on unlock");
    }

    /* 7. FindFirstUrlCacheEntryA/W, FindNextUrlCacheEntryA/W, FindCloseUrlCache + pattern filter */
    {
        char afile3[MAX_PATH] = { 0 };
        CHECK(CreateUrlCacheEntryA(url3_a, 16, "txt", afile3, 0), "CreateEntryA cookie");
        WCHAR wa3[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, afile3, -1, wa3, MAX_PATH);
        write_file_bytes_w(wa3, "c=1", 3);
        CHECK(CommitUrlCacheEntryA(url3_a, afile3, ft_exp, ft_mod, COOKIE_CACHE_ENTRY, NULL, 0, "txt", NULL),
              "CommitEntryA cookie");

        DWORD cb = 0;
        SetLastError(0);
        CHECK(FindFirstUrlCacheEntryW(NULL, NULL, &cb) == NULL && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb > 0,
              "FindFirstW size query cb=%lu", cb);

        BYTE buf[4096]; cb = sizeof buf;
        HANDLE hf = FindFirstUrlCacheEntryW(NULL, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb);
        CHECK(hf != NULL, "FindFirstW");
        int found1 = 0, found3 = 0, count = 0;
        if (hf) {
            for (;;) {
                LPINTERNET_CACHE_ENTRY_INFOW e = (LPINTERNET_CACHE_ENTRY_INFOW)buf;
                if (e->lpszSourceUrlName && !wcscmp(e->lpszSourceUrlName, url1_w)) found1++;
                if (e->lpszSourceUrlName && !wcscmp(e->lpszSourceUrlName, L"cookie:test@cache-test.example/")) found3++;
                count++;
                cb = sizeof buf;
                if (!FindNextUrlCacheEntryW(hf, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb)) {
                    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "FindNextW end err=%lu", GetLastError());
                    break;
                }
            }
            CHECK(FindCloseUrlCache(hf), "FindCloseUrlCache");
            SetLastError(0);
            CHECK(!FindCloseUrlCache(hf) && GetLastError() == ERROR_INVALID_HANDLE, "FindCloseUrlCache double");
        }
        CHECK(found1 == 1 && found3 == 1 && count >= 2, "FindAll found1=%d found3=%d count=%d", found1, found3, count);

        /* Pattern filter: "cookie:" must match only cookie entries */
        cb = sizeof buf;
        HANDLE hfc = FindFirstUrlCacheEntryA("cookie:", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
        CHECK(hfc != NULL, "FindFirstA cookie:");
        int c_found1 = 0, c_found3 = 0;
        if (hfc) {
            for (;;) {
                LPINTERNET_CACHE_ENTRY_INFOA e = (LPINTERNET_CACHE_ENTRY_INFOA)buf;
                if (e->lpszSourceUrlName && !strcmp(e->lpszSourceUrlName, url1_a)) c_found1++;
                if (e->lpszSourceUrlName && !strcmp(e->lpszSourceUrlName, url3_a)) c_found3++;
                cb = sizeof buf;
                if (!FindNextUrlCacheEntryA(hfc, (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb)) {
                    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "FindNextA cookie end err=%lu", GetLastError());
                    break;
                }
            }
            CHECK(FindCloseUrlCache(hfc), "FindClose cookie");
        }
        CHECK(c_found1 == 0 && c_found3 == 1, "cookie filter c1=%d c3=%d", c_found1, c_found3);
    }

    /* 8. Review 397 regressions: H4 (verbatim \\?\..\ traversal never deletes outside INetCache),
     * M4 (re-commit of same file while retired locked entry exists), L2 (RetrieveFile on no-file entry) */
    {
        /* H4: commit a file outside INetCache via \\?\...\INetCache\..\outside.txt and delete entry */
        WCHAR local_app[MAX_PATH] = { 0 };
        DWORD nenv = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH);
        if (nenv > 0 && nenv < MAX_PATH - 80) {
            WCHAR outside[MAX_PATH], verbatim[MAX_PATH + 32];
            swprintf(outside, MAX_PATH, L"%ls\\Microsoft\\Windows\\tt_outside_397.txt", local_app);
            swprintf(verbatim, MAX_PATH + 32, L"\\\\?\\%ls\\Microsoft\\Windows\\INetCache\\..\\tt_outside_397.txt", local_app);
            write_file_bytes_w(outside, "DO_NOT_DELETE", 13);
            const WCHAR *url_trav = L"https://cache-test.example/verbatim-traversal";
            DeleteUrlCacheEntryW(url_trav);
            CHECK(CommitUrlCacheEntryW(url_trav, verbatim, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL),
                  "H4 commit verbatim traversal");
            CHECK(DeleteUrlCacheEntryW(url_trav), "H4 delete cache entry");
            CHECK(GetFileAttributesW(outside) != INVALID_FILE_ATTRIBUTES,
                  "H4 file outside INetCache MUST NOT be deleted!");
            DeleteFileW(outside);
        }

        /* M4: delete locked entry -> re-commit same file -> unlock retired entry must NOT delete live file */
        const WCHAR *url_m4 = L"https://cache-test.example/recommit-retired";
        DeleteUrlCacheEntryW(url_m4);
        WCHAR wfile_m4[MAX_PATH] = { 0 };
        CHECK(CreateUrlCacheEntryW(url_m4, 16, L"dat", wfile_m4, 0), "M4 create");
        write_file_bytes_w(wfile_m4, "ALIVE", 5);
        CHECK(CommitUrlCacheEntryW(url_m4, wfile_m4, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"dat", NULL), "M4 commit #1");
        BYTE buf[2048]; DWORD cb = sizeof buf;
        CHECK(RetrieveUrlCacheEntryFileW(url_m4, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0), "M4 lock #1");
        SetLastError(0);
        CHECK(!DeleteUrlCacheEntryW(url_m4) && GetLastError() == ERROR_SHARING_VIOLATION, "M4 delete while locked");
        CHECK(CommitUrlCacheEntryW(url_m4, wfile_m4, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"dat", NULL), "M4 recommit same file");
        CHECK(UnlockUrlCacheEntryFileW(url_m4, 0), "M4 unlock retired entry");
        CHECK(GetFileAttributesW(wfile_m4) != INVALID_FILE_ATTRIBUTES, "M4 live file survived retired unlock");
        cb = sizeof buf;
        CHECK(RetrieveUrlCacheEntryFileW(url_m4, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0), "M4 retrieve recommitted");
        CHECK(UnlockUrlCacheEntryFileW(url_m4, 0), "M4 unlock recommitted");
        CHECK(DeleteUrlCacheEntryW(url_m4), "M4 final delete");
        CHECK(GetFileAttributesW(wfile_m4) == INVALID_FILE_ATTRIBUTES, "M4 final file deleted");

        /* L2: RetrieveUrlCacheEntryFile on metadata-only entry (no local file) fails with ERROR_INVALID_DATA */
        const WCHAR *url_nf = L"https://cache-test.example/no-backing-file";
        DeleteUrlCacheEntryW(url_nf);
        CHECK(CommitUrlCacheEntryW(url_nf, NULL, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL), "L2 commit no-file");
        cb = sizeof buf;
        SetLastError(0);
        CHECK(!RetrieveUrlCacheEntryFileW(url_nf, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0) &&
              GetLastError() == ERROR_INVALID_DATA, "L2 retrieve no-file err=%lu", GetLastError());
        CHECK(DeleteUrlCacheEntryW(url_nf), "L2 delete no-file");
    }

    /* Cleanup */
    CHECK(DeleteUrlCacheEntryW(url1_w), "Delete url1");
    CHECK(DeleteUrlCacheEntryA(url3_a), "Delete url3");
    SetLastError(0);
    CHECK(!DeleteUrlCacheEntryW(url1_w) && GetLastError() == ERROR_FILE_NOT_FOUND, "Delete url1 again");
}

/* ---- Topic 419: URL Cache Groups, Containers, Config, Ex Enum ---- */
_Static_assert(sizeof(INTERNET_CACHE_GROUP_INFOA) == 156, "INTERNET_CACHE_GROUP_INFOA ABI");
_Static_assert(sizeof(INTERNET_CACHE_GROUP_INFOW) == 276, "INTERNET_CACHE_GROUP_INFOW ABI");
_Static_assert(sizeof(INTERNET_CACHE_CONFIG_INFOA) == 300, "INTERNET_CACHE_CONFIG_INFOA ABI");
_Static_assert(sizeof(INTERNET_CACHE_CONFIG_INFOW) == 560, "INTERNET_CACHE_CONFIG_INFOW ABI");

static void url_cache_ext_tests(void)
{
    FILETIME ft_exp = { 0xFFFFFFFFu, 0x02000000u };
    FILETIME ft_past = { 0x00000001u, 0x01000000u };
    FILETIME ft_mod = { 0x11223344u, 0x01DA0000u };

    const WCHAR *u_grp1 = L"https://grp-test.example/a.dat";
    const WCHAR *u_grp2 = L"https://grp-test.example/b.dat";
    const WCHAR *u_exp  = L"https://grp-test.example/expired.dat";
    DeleteUrlCacheEntryW(u_grp1);
    DeleteUrlCacheEntryW(u_grp2);
    DeleteUrlCacheEntryW(u_exp);

    WCHAR f1[MAX_PATH] = { 0 }, f2[MAX_PATH] = { 0 }, f3[MAX_PATH] = { 0 };
    CHECK(CreateUrlCacheEntryW(u_grp1, 16, L"dat", f1, 0), "Create grp1");
    write_file_bytes_w(f1, "GRP1_DATA", 9);
    CHECK(CommitUrlCacheEntryW(u_grp1, f1, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"dat", NULL), "Commit grp1");

    CHECK(CreateUrlCacheEntryW(u_grp2, 16, L"dat", f2, 0), "Create grp2");
    write_file_bytes_w(f2, "GRP2_DATA", 9);
    CHECK(CommitUrlCacheEntryW(u_grp2, f2, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"dat", NULL), "Commit grp2");

    CHECK(CreateUrlCacheEntryW(u_exp, 16, L"dat", f3, 0), "Create exp");
    write_file_bytes_w(f3, "OLD", 3);
    CHECK(CommitUrlCacheEntryW(u_exp, f3, ft_past, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"dat", NULL), "Commit exp");

    /* Groups lifecycle */
    GROUPID g1 = CreateUrlCacheGroup(0, NULL);
    GROUPID g2 = CreateUrlCacheGroup(CACHEGROUP_FLAG_GIDONLY, NULL);
    CHECK(g1 != 0 && g2 != 0 && g1 != g2, "CreateUrlCacheGroup g1=%lld g2=%lld", (long long)g1, (long long)g2);
    {
        /* M6: CACHEGROUP_FLAG_GIDONLY == 0x4 */
        INTERNET_CACHE_GROUP_INFOW gi2;
        DWORD gcb2 = sizeof gi2;
        memset(&gi2, 0, sizeof gi2);
        CHECK(GetUrlCacheGroupAttributeW(g2, 0, CACHEGROUP_ATTRIBUTE_GET_ALL, &gi2, &gcb2, NULL) &&
              gi2.dwGroupFlags == CACHEGROUP_FLAG_GIDONLY && CACHEGROUP_FLAG_GIDONLY == 0x00000004u,
              "M6 CACHEGROUP_FLAG_GIDONLY flags=%#lx", gi2.dwGroupFlags);
    }

    INTERNET_CACHE_GROUP_INFOW giw;
    memset(&giw, 0, sizeof giw);
    giw.dwGroupSize = sizeof giw;
    giw.dwDiskQuota = 4096;
    wcscpy(giw.szGroupName, L"TestGroupW");
    giw.dwOwnerStorage[0] = 0x12345678u;
    CHECK(SetUrlCacheGroupAttributeW(g1, 0, CACHEGROUP_ATTRIBUTE_QUOTA | CACHEGROUP_ATTRIBUTE_GROUPNAME | CACHEGROUP_ATTRIBUTE_STORAGE, &giw, NULL),
          "SetUrlCacheGroupAttributeW");

    INTERNET_CACHE_GROUP_INFOW giw_out;
    DWORD gcb = sizeof giw_out;
    memset(&giw_out, 0, sizeof giw_out);
    CHECK(GetUrlCacheGroupAttributeW(g1, 0, CACHEGROUP_ATTRIBUTE_GET_ALL, &giw_out, &gcb, NULL) &&
          giw_out.dwDiskQuota == 4096 && !wcscmp(giw_out.szGroupName, L"TestGroupW") &&
          giw_out.dwOwnerStorage[0] == 0x12345678u,
          "GetUrlCacheGroupAttributeW quota=%lu name='%ls'", giw_out.dwDiskQuota, giw_out.szGroupName);

    INTERNET_CACHE_GROUP_INFOA gia;
    DWORD gca = sizeof gia;
    CHECK(GetUrlCacheGroupAttributeA(g1, 0, CACHEGROUP_ATTRIBUTE_GET_ALL, &gia, &gca, NULL) &&
          !strcmp(gia.szGroupName, "TestGroupW"), "GetUrlCacheGroupAttributeA '%s'", gia.szGroupName);

    /* Enumerate groups */
    GROUPID eg = 0;
    HANDLE hg = FindFirstUrlCacheGroup(0, 0, NULL, 0, &eg, NULL);
    CHECK(hg != NULL, "FindFirstUrlCacheGroup");
    int seen_g1 = 0, seen_g2 = 0;
    if (hg) {
        do {
            if (eg == g1) seen_g1++;
            if (eg == g2) seen_g2++;
        } while (FindNextUrlCacheGroup(hg, &eg, NULL));
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "FindNextUrlCacheGroup end err=%lu", GetLastError());
        CHECK(FindCloseUrlCache(hg), "FindCloseUrlCache group");
    }
    CHECK(seen_g1 == 1 && seen_g2 == 1, "group enum g1=%d g2=%d", seen_g1, seen_g2);

    /* Assign u_grp1 to g1 and enumerate via FindFirstUrlCacheEntryExW */
    CHECK(SetUrlCacheEntryGroupW(u_grp1, INTERNET_CACHE_GROUP_ADD, g1, NULL, 0, NULL), "SetUrlCacheEntryGroupW add");
    BYTE ebuf[4096];
    DWORD ecb = sizeof ebuf;
    HANDLE hex = FindFirstUrlCacheEntryExW(NULL, 0, NORMAL_CACHE_ENTRY, g1, (LPINTERNET_CACHE_ENTRY_INFOW)ebuf, &ecb, NULL, NULL, NULL);
    CHECK(hex != NULL, "FindFirstUrlCacheEntryExW g1");
    int ex_cnt = 0, ex_hit = 0;
    if (hex) {
        for (;;) {
            LPINTERNET_CACHE_ENTRY_INFOW ei = (LPINTERNET_CACHE_ENTRY_INFOW)ebuf;
            if (ei->lpszSourceUrlName && !wcscmp(ei->lpszSourceUrlName, u_grp1)) ex_hit++;
            ex_cnt++;
            ecb = sizeof ebuf;
            if (!FindNextUrlCacheEntryExW(hex, (LPINTERNET_CACHE_ENTRY_INFOW)ebuf, &ecb, NULL, NULL, NULL)) {
                CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "FindNextEx end");
                break;
            }
        }
        CHECK(FindCloseUrlCache(hex), "FindClose Ex");
    }
    CHECK(ex_cnt == 1 && ex_hit == 1, "Ex group filter cnt=%d hit=%d", ex_cnt, ex_hit);

    /* Delete group with FLUSHURL_ONDELETE removes u_grp1 */
    CHECK(DeleteUrlCacheGroup(g1, CACHEGROUP_FLAG_FLUSHURL_ONDELETE, NULL), "DeleteUrlCacheGroup flush");
    ecb = sizeof ebuf;
    CHECK(!GetUrlCacheEntryInfoW(u_grp1, (LPINTERNET_CACHE_ENTRY_INFOW)ebuf, &ecb) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "u_grp1 flushed with group");
    CHECK(DeleteUrlCacheGroup(g2, 0, NULL), "DeleteUrlCacheGroup g2");

    /* Containers & Config Info */
    HMODULE hwi = GetModuleHandleA("wininet.dll");
    typedef BOOL (WINAPI *pfnCreateContW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, LPVOID, LPDWORD);
    typedef BOOL (WINAPI *pfnDelContW)(LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *pfnFindFirstContW)(LPDWORD, LPVOID, LPDWORD, DWORD);
    typedef BOOL (WINAPI *pfnFreeSpaceW)(LPCWSTR, DWORD, DWORD);
    pfnCreateContW pCreateContW = (pfnCreateContW)GetProcAddress(hwi, "CreateUrlCacheContainerW");
    pfnDelContW pDelContW = (pfnDelContW)GetProcAddress(hwi, "DeleteUrlCacheContainerW");
    pfnFindFirstContW pFindContW = (pfnFindFirstContW)GetProcAddress(hwi, "FindFirstUrlCacheContainerW");
    pfnFreeSpaceW pFreeSpaceW = (pfnFreeSpaceW)GetProcAddress(hwi, "FreeUrlCacheSpaceW");
    CHECK(pCreateContW && pDelContW && pFindContW && pFreeSpaceW, "cache container exports");
    if (pCreateContW && pDelContW && pFindContW) {
        pDelContW(L"TtTestCont", 0);
        CHECK(pCreateContW(L"TtTestCont", L"tttest:", NULL, 1024, 0, 0, NULL, NULL), "CreateUrlCacheContainerW");
        DWORD mod = 0, ccb = sizeof ebuf;
        HANDLE hc = pFindContW(&mod, ebuf, &ccb, 0);
        CHECK(hc != NULL, "FindFirstUrlCacheContainerW");
        if (hc) CHECK(FindCloseUrlCache(hc), "FindClose container");
        CHECK(pDelContW(L"TtTestCont", 0), "DeleteUrlCacheContainerW");
    }

    /* H3: GetUrlCacheConfigInfoA/W NULL & small-buffer sizing (must not overflow) */
    {
        DWORD szW = 0;
        SetLastError(0);
        CHECK(!GetUrlCacheConfigInfoW(NULL, &szW, CACHE_CONFIG_CONTENT_PATHS_FC) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && szW == sizeof(INTERNET_CACHE_CONFIG_INFOW),
              "H3 GetUrlCacheConfigInfoW NULL sizing sz=%lu err=%lu", szW, GetLastError());
        BYTE guardW[sizeof(INTERNET_CACHE_CONFIG_INFOW)];
        memset(guardW, 0xCC, sizeof guardW);
        DWORD smallW = 16;
        SetLastError(0);
        CHECK(!GetUrlCacheConfigInfoW((LPINTERNET_CACHE_CONFIG_INFOW)guardW, &smallW, CACHE_CONFIG_CONTENT_PATHS_FC) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && smallW == sizeof(INTERNET_CACHE_CONFIG_INFOW) &&
              guardW[16] == 0xCC && guardW[sizeof(guardW) - 1] == 0xCC,
              "H3 GetUrlCacheConfigInfoW small buf no overflow sz=%lu", smallW);

        DWORD szA = 0;
        SetLastError(0);
        CHECK(!GetUrlCacheConfigInfoA(NULL, &szA, CACHE_CONFIG_CONTENT_PATHS_FC) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && szA == sizeof(INTERNET_CACHE_CONFIG_INFOA),
              "H3 GetUrlCacheConfigInfoA NULL sizing sz=%lu err=%lu", szA, GetLastError());
    }

    INTERNET_CACHE_CONFIG_INFOW cfg;
    DWORD cfg_sz = sizeof cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.dwStructSize = sizeof cfg;
    CHECK(GetUrlCacheConfigInfoW(&cfg, &cfg_sz, CACHE_CONFIG_CONTENT_PATHS_FC) && cfg.dwQuota > 0 && cfg.CachePath[0] != 0,
          "GetUrlCacheConfigInfoW quota=%lu", cfg.dwQuota);
    DWORD orig_quota = cfg.dwQuota;
    cfg.dwQuota = 131072;
    CHECK(SetUrlCacheConfigInfoW(&cfg, CACHE_CONFIG_QUOTA_FC), "SetUrlCacheConfigInfoW");
    memset(&cfg, 0, sizeof cfg);
    cfg.dwStructSize = sizeof cfg;
    CHECK(GetUrlCacheConfigInfoW(&cfg, &cfg_sz, CACHE_CONFIG_QUOTA_FC) && cfg.dwQuota == 131072, "quota updated=%lu", cfg.dwQuota);
    cfg.dwQuota = orig_quota;
    SetUrlCacheConfigInfoW(&cfg, CACHE_CONFIG_QUOTA_FC);

    /* Expiration & Header data & FreeUrlCacheSpace */
    FILETIME lm = { 0, 0 };
    CHECK(IsUrlCacheEntryExpiredW(u_exp, 0, &lm) == TRUE, "expired entry");
    CHECK(IsUrlCacheEntryExpiredW(u_grp2, 0, &lm) == FALSE && lm.dwLowDateTime == ft_mod.dwLowDateTime, "unexpired entry");
    DWORD hval = 0;
    CHECK(IncrementUrlCacheHeaderData(0, &hval) && hval >= 1, "IncrementUrlCacheHeaderData %lu", hval);
    if (pFreeSpaceW) CHECK(pFreeSpaceW(NULL, 100, 0), "FreeUrlCacheSpaceW");
    ecb = sizeof ebuf;
    CHECK(!GetUrlCacheEntryInfoW(u_grp2, (LPINTERNET_CACHE_ENTRY_INFOW)ebuf, &ecb), "u_grp2 evicted by FreeUrlCacheSpaceW");
}

/* ---- Topic 419: Auth, URL Combine, Per-Site Cookies, Dial, Privacy, Request Locks ---- */
static void auth_cookie_dial_tests(HINTERNET s)
{
    /* CreateMD5SSOHash: FALSE, buffer and last error untouched (Win11 26100, wininet:1019/1022) */
    BYTE hash[40] = { 0 };
    SetLastError(0);
    CHECK(!CreateMD5SSOHash((PWSTR)L"hello", NULL, (PWSTR)L"world", hash) && !hash[0] && GetLastError() == 0,
          "CreateMD5SSOHash '%s'", (const char *)hash);
    CHECK(!CreateMD5SSOHash(NULL, NULL, NULL, hash) && GetLastError() == 0, "CreateMD5SSOHash NULL");

    /* DetectAutoProxyUrl + InternetInitializeAutoProxyDll (1-arg wininet) */
    SetEnvironmentVariableA("TITANIA_WPAD_URL", "http://wpad.local/wpad.dat");
    char pac_url[128] = { 0 };
    CHECK(DetectAutoProxyUrl(pac_url, sizeof pac_url, 0) && !strcmp(pac_url, "http://wpad.local/wpad.dat"),
          "DetectAutoProxyUrl '%s'", pac_url);
    SetEnvironmentVariableA("TITANIA_WPAD_URL", NULL);
    CHECK(InternetInitializeAutoProxyDll(0), "wininet!InternetInitializeAutoProxyDll");

    /* InternetCombineUrlA/W */
    char combA[256] = { 0 }; DWORD clen = sizeof combA;
    CHECK(InternetCombineUrlA("https://example.com/dir/page.html", "../img/logo.png", combA, &clen, 0) &&
          !strcmp(combA, "https://example.com/img/logo.png"), "InternetCombineUrlA '%s'", combA);
    WCHAR combW[256] = { 0 }; clen = 256;
    CHECK(InternetCombineUrlW(L"https://example.com/a/b/", L"c.txt?x=1", combW, &clen, 0) &&
          !wcscmp(combW, L"https://example.com/a/b/c.txt?x=1"), "InternetCombineUrlW '%ls'", combW);
    DWORD tiny = 4;
    CHECK(!InternetCombineUrlA("https://example.com/", "test", combA, &tiny, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "InternetCombineUrlA short buf");

    /* Per-site cookie decisions */
    CHECK(InternetClearAllPerSiteCookieDecisions(), "ClearAllPerSiteCookieDecisions");
    CHECK(InternetSetPerSiteCookieDecisionA("Example.COM", COOKIE_STATE_ACCEPT), "SetPerSite A");
    CHECK(InternetSetPerSiteCookieDecisionW(L"blocked.test", COOKIE_STATE_REJECT), "SetPerSite W");
    ULONG dec = 0;
    CHECK(InternetGetPerSiteCookieDecisionW(L"example.com", &dec) && dec == COOKIE_STATE_ACCEPT, "GetPerSite case-insensitive %lu", dec);
    CHECK(InternetGetPerSiteCookieDecisionA("blocked.test", &dec) && dec == COOKIE_STATE_REJECT, "GetPerSite reject %lu", dec);
    char sname[128]; ULONG ssz = sizeof sname, sdec = 0;
    CHECK(InternetEnumPerSiteCookieDecisionA(sname, &ssz, &sdec, 0), "EnumPerSite 0 '%s'=%lu", sname, sdec);
    ssz = sizeof sname;
    CHECK(InternetEnumPerSiteCookieDecisionA(sname, &ssz, &sdec, 1), "EnumPerSite 1 '%s'=%lu", sname, sdec);
    ssz = sizeof sname;
    CHECK(!InternetEnumPerSiteCookieDecisionA(sname, &ssz, &sdec, 2) && GetLastError() == ERROR_NO_MORE_ITEMS, "EnumPerSite end");
    CHECK(InternetSetPerSiteCookieDecisionA("example.com", COOKIE_STATE_UNKNOWN), "Remove per-site");
    CHECK(!InternetGetPerSiteCookieDecisionA("example.com", &dec), "Removed per-site not found");
    CHECK(InternetClearAllPerSiteCookieDecisions(), "ClearAllPerSiteCookieDecisions cleanup");

    /* Zone crossing, Dial, GoOnline, ConnectedStateEx, Time non-suffixed, Privacy, Bypass, LockRequestFile */
    CHECK(InternetConfirmZoneCrossingA(NULL, (LPSTR)"http://a.test", (LPSTR)"https://a.test", FALSE) == ERROR_SUCCESS, "ConfirmZoneCrossingA");
    CHECK(InternetConfirmZoneCrossingW(NULL, (LPWSTR)L"http://a.test", (LPWSTR)L"https://a.test", FALSE) == ERROR_SUCCESS, "ConfirmZoneCrossingW");
    DWORD dflags = 0;
    BOOL on = InternetGetConnectedState(&dflags, 0);
    CHECK(InternetAutodial(0, NULL) == on, "InternetAutodial");
    CHECK(InternetAutodialHangup(0), "InternetAutodialHangup");
    DWORD_PTR dconn = 0;
    DWORD dres = InternetDialA(NULL, NULL, 0, &dconn, 0);
    if (on) {
        CHECK(dres == ERROR_SUCCESS && dconn != 0, "InternetDialA");
        CHECK(InternetHangUp(dconn, 0) == ERROR_SUCCESS, "InternetHangUp");
        CHECK(InternetHangUp(dconn, 0) == ERROR_INVALID_PARAMETER, "InternetHangUp double");
    }
    CHECK(InternetSetDialStateA("LAN", 1, 0), "InternetSetDialStateA");
    CHECK(InternetSetDialStateW(L"LAN", 1, 0), "InternetSetDialStateW");
    CHECK(InternetGoOnlineA((LPSTR)"https://example.com/", NULL, 0) == on, "InternetGoOnlineA");
    CHECK(IsHostInProxyBypassList(INTERNET_SCHEME_HTTP, "localhost", 9), "IsHostInProxyBypassList localhost");
    CHECK(!IsHostInProxyBypassList(INTERNET_SCHEME_HTTP, "public.example.invalid", 0), "IsHostInProxyBypassList external");

    /* M6: default unset zone returns PRIVACY_TEMPLATE_MEDIUM == 3 */
    {
        DWORD def_tmpl = 0;
        CHECK(PrivacyGetZonePreferenceW(99, 0, &def_tmpl, NULL, NULL) == ERROR_SUCCESS &&
              def_tmpl == PRIVACY_TEMPLATE_MEDIUM && PRIVACY_TEMPLATE_MEDIUM == 3u,
              "M6 PrivacyGetZonePreferenceW default=%lu", def_tmpl);
    }

    CHECK(PrivacySetZonePreferenceW(3, 0, 1, L"custom-pref") == ERROR_SUCCESS, "PrivacySetZonePreferenceW");
    DWORD ptmpl = 0, pbuf_len = 64; WCHAR pbuf[64] = { 0 };
    CHECK(PrivacyGetZonePreferenceW(3, 0, &ptmpl, pbuf, &pbuf_len) == ERROR_SUCCESS && ptmpl == 1 && !wcscmp(pbuf, L"custom-pref"),
          "PrivacyGetZonePreferenceW tmpl=%lu '%ls'", ptmpl, pbuf);

    /* Non-suffixed aliases */
    HMODULE hwi = GetModuleHandleA("wininet.dll");
    CHECK(GetProcAddress(hwi, "InternetGetConnectedStateEx") != NULL, "InternetGetConnectedStateEx export");
    CHECK(GetProcAddress(hwi, "InternetTimeFromSystemTime") != NULL, "InternetTimeFromSystemTime export");
    CHECK(GetProcAddress(hwi, "InternetTimeToSystemTime") != NULL, "InternetTimeToSystemTime export");

    /* InternetLockRequestFile / InternetUnlockRequestFile */
    HINTERNET c = InternetConnectA(s, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET r = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    HANDLE hlock = NULL;
    CHECK(InternetLockRequestFile(r, &hlock) && hlock != NULL, "InternetLockRequestFile");
    CHECK(InternetUnlockRequestFile(hlock), "InternetUnlockRequestFile");
    CHECK(!InternetUnlockRequestFile(hlock) && GetLastError() == ERROR_INVALID_HANDLE, "InternetUnlockRequestFile double");
    InternetCloseHandle(r);
    InternetCloseHandle(c);
}

/* ---- Topic 419: Loopback RFC 959 FTP Server & WinINet FTP API tests ---- */
struct FakeFtpState {
    SOCKET listen_sock;
    WORD port;
    volatile LONG ready;
    char cwd[128];
    char stored_name[128];
    char stored_data[256];
    int stored_len;
    int mkd_seen, rmd_seen, dele_seen, rn_seen;
};

static void ftp_send_str(SOCKET s, const char *msg)
{
    send(s, msg, (int)strlen(msg), 0);
}

static DWORD WINAPI fake_ftp_thread(LPVOID param)
{
    struct FakeFtpState *st = (struct FakeFtpState *)param;
    SOCKET cs = accept(st->listen_sock, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    strcpy(st->cwd, "/");
    ftp_send_str(cs, "220 Titania Test FTP Ready\r\n");

    SOCKET pasv_ls = INVALID_SOCKET;
    char rnfr[128] = { 0 };
    char line[512];
    int lpos = 0;

    for (;;) {
        char ch;
        int r = recv(cs, &ch, 1, 0);
        if (r <= 0) break;
        if (ch == '\r') continue;
        if (ch != '\n') {
            if (lpos + 1 < (int)sizeof line) line[lpos++] = ch;
            continue;
        }
        line[lpos] = 0;
        lpos = 0;

        if (!strncmp(line, "USER ", 5)) {
            ftp_send_str(cs, "331 Password required\r\n");
        } else if (!strncmp(line, "PASS ", 5)) {
            ftp_send_str(cs, "230 Logged in\r\n");
        } else if (!strcmp(line, "PWD")) {
            char rep[256];
            snprintf(rep, sizeof rep, "257 \"%s\" is current directory\r\n", st->cwd);
            ftp_send_str(cs, rep);
        } else if (!strncmp(line, "CWD ", 4)) {
            snprintf(st->cwd, sizeof st->cwd, "%s", line + 4);
            ftp_send_str(cs, "250 Directory changed\r\n");
        } else if (!strncmp(line, "MKD ", 4)) {
            st->mkd_seen = 1;
            ftp_send_str(cs, "257 Directory created\r\n");
        } else if (!strncmp(line, "RMD ", 4)) {
            st->rmd_seen = 1;
            ftp_send_str(cs, "250 Directory removed\r\n");
        } else if (!strncmp(line, "DELE ", 5)) {
            st->dele_seen = 1;
            ftp_send_str(cs, "250 File deleted\r\n");
        } else if (!strncmp(line, "RNFR ", 5)) {
            snprintf(rnfr, sizeof rnfr, "%s", line + 5);
            ftp_send_str(cs, "350 Ready for RNTO\r\n");
        } else if (!strncmp(line, "RNTO ", 5)) {
            if (rnfr[0]) { snprintf(st->stored_name, sizeof st->stored_name, "%s", line + 5); st->rn_seen = 1; }
            ftp_send_str(cs, "250 Renamed\r\n");
        } else if (!strncmp(line, "TYPE ", 5)) {
            ftp_send_str(cs, "200 Type set\r\n");
        } else if (!strcmp(line, "NOOP")) {
            ftp_send_str(cs, "200 NOOP ok\r\n");
        } else if (!strncmp(line, "SIZE ", 5)) {
            char rep[64];
            snprintf(rep, sizeof rep, "213 %d\r\n", st->stored_len);
            ftp_send_str(cs, rep);
        } else if (!strcmp(line, "PASV")) {
            if (pasv_ls != INVALID_SOCKET) closesocket(pasv_ls);
            pasv_ls = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in da;
            memset(&da, 0, sizeof da);
            da.sin_family = AF_INET;
            da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            da.sin_port = 0;
            bind(pasv_ls, (struct sockaddr *)&da, sizeof da);
            listen(pasv_ls, 1);
            int dlen = sizeof da;
            getsockname(pasv_ls, (struct sockaddr *)&da, &dlen);
            WORD dp = ntohs(da.sin_port);
            char rep[128];
            snprintf(rep, sizeof rep, "227 Entering Passive Mode (127,0,0,1,%u,%u)\r\n", (dp >> 8) & 0xFF, dp & 0xFF);
            ftp_send_str(cs, rep);
        } else if (!strncmp(line, "LIST", 4)) {
            ftp_send_str(cs, "150 Opening data connection\r\n");
            if (pasv_ls != INVALID_SOCKET) {
                SOCKET ds = accept(pasv_ls, NULL, NULL);
                if (ds != INVALID_SOCKET) {
                    const char *ls = "drwxr-xr-x 1 user group 0 Jan 01 12:00 subdir\r\n-rw-r--r-- 1 user group 123 Jan 01 12:00 hello.txt\r\n";
                    send(ds, ls, (int)strlen(ls), 0);
                    closesocket(ds);
                }
                closesocket(pasv_ls); pasv_ls = INVALID_SOCKET;
            }
            ftp_send_str(cs, "226 Transfer complete\r\n");
        } else if (!strncmp(line, "STOR ", 5)) {
            snprintf(st->stored_name, sizeof st->stored_name, "%s", line + 5);
            ftp_send_str(cs, "150 Ready to receive\r\n");
            st->stored_len = 0;
            if (pasv_ls != INVALID_SOCKET) {
                SOCKET ds = accept(pasv_ls, NULL, NULL);
                if (ds != INVALID_SOCKET) {
                    int n;
                    while ((n = recv(ds, st->stored_data + st->stored_len, (int)sizeof(st->stored_data) - 1 - st->stored_len, 0)) > 0)
                        st->stored_len += n;
                    st->stored_data[st->stored_len] = 0;
                    closesocket(ds);
                }
                closesocket(pasv_ls); pasv_ls = INVALID_SOCKET;
            }
            ftp_send_str(cs, "226 Stored\r\n");
        } else if (!strncmp(line, "RETR ", 5)) {
            if (!strcmp(line + 5, "missing_550.bin")) {
                if (pasv_ls != INVALID_SOCKET) { closesocket(pasv_ls); pasv_ls = INVALID_SOCKET; }
                ftp_send_str(cs, "550 File not found\r\n");
            } else if (!strcmp(line + 5, "abort_426.bin")) {
                ftp_send_str(cs, "150 Opening data connection\r\n");
                if (pasv_ls != INVALID_SOCKET) {
                    SOCKET ds = accept(pasv_ls, NULL, NULL);
                    if (ds != INVALID_SOCKET) {
                        send(ds, "PARTIAL", 7, 0);
                        closesocket(ds);
                    }
                    closesocket(pasv_ls); pasv_ls = INVALID_SOCKET;
                }
                ftp_send_str(cs, "426 Connection closed; transfer aborted\r\n");
            } else {
                ftp_send_str(cs, "150 Opening data connection\r\n");
                if (pasv_ls != INVALID_SOCKET) {
                    SOCKET ds = accept(pasv_ls, NULL, NULL);
                    if (ds != INVALID_SOCKET) {
                        if (st->stored_len > 0) send(ds, st->stored_data, st->stored_len, 0);
                        closesocket(ds);
                    }
                    closesocket(pasv_ls); pasv_ls = INVALID_SOCKET;
                }
                ftp_send_str(cs, "226 Transfer complete\r\n");
            }
        } else if (!strcmp(line, "QUIT")) {
            ftp_send_str(cs, "221 Bye\r\n");
            break;
        } else {
            ftp_send_str(cs, "500 Unknown\r\n");
        }
    }
    if (pasv_ls != INVALID_SOCKET) closesocket(pasv_ls);
    closesocket(cs);
    return 0;
}

static void ftp_tests(HINTERNET s)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    struct FakeFtpState fst;
    memset(&fst, 0, sizeof fst);
    fst.listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(fst.listen_sock, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(fst.listen_sock, 1) == 0, "FTP server bind/listen");
    int salen = sizeof sa;
    getsockname(fst.listen_sock, (struct sockaddr *)&sa, &salen);
    fst.port = ntohs(sa.sin_port);

    HANDLE th = CreateThread(NULL, 0, fake_ftp_thread, &fst, 0, NULL);
    HINTERNET fc = InternetConnectA(s, "127.0.0.1", fst.port, "alice", "secret", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
    CHECK(fc != NULL, "InternetConnectA FTP");
    if (fc) {
        DWORD ht = 0, htl = sizeof ht;
        CHECK(InternetQueryOptionA(fc, INTERNET_OPTION_HANDLE_TYPE, &ht, &htl) && ht == INTERNET_HANDLE_TYPE_CONNECT_FTP,
              "FTP handle type %lu", ht);

        char cwd[128] = { 0 }; DWORD cwdl = sizeof cwd;
        CHECK(FtpGetCurrentDirectoryA(fc, cwd, &cwdl) && !strcmp(cwd, "/"), "FtpGetCurrentDirectoryA '%s'", cwd);
        CHECK(FtpCreateDirectoryA(fc, "newdir") && fst.mkd_seen, "FtpCreateDirectoryA");
        CHECK(FtpSetCurrentDirectoryW(fc, L"/newdir"), "FtpSetCurrentDirectoryW");
        WCHAR wcwd[128] = { 0 }; cwdl = 128;
        CHECK(FtpGetCurrentDirectoryW(fc, wcwd, &cwdl) && !wcscmp(wcwd, L"/newdir"), "FtpGetCurrentDirectoryW '%ls'", wcwd);
        /* M3.3: FtpGetCurrentDirectoryW insufficient buffer reports required size in bytes */
        {
            DWORD tinyW = 2;
            SetLastError(0);
            CHECK(!FtpGetCurrentDirectoryW(fc, wcwd, &tinyW) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                  tinyW == (DWORD)((wcslen(L"/newdir") + 1) * sizeof(WCHAR)),
                  "M3 FtpGetCurrentDirectoryW small buf bytes=%lu err=%lu", tinyW, GetLastError());
        }
        CHECK(FtpRemoveDirectoryW(fc, L"olddir") && fst.rmd_seen, "FtpRemoveDirectoryW");

        /* H5: FTP CRLF injection rejection (must fail with ERROR_INVALID_PARAMETER, never mutate cwd) */
        SetLastError(0);
        CHECK(!FtpDeleteFileA(fc, "foo\r\nDELE bar") && GetLastError() == ERROR_INVALID_PARAMETER, "H5 FtpDeleteFile CRLF");
        SetLastError(0);
        CHECK(!FtpSetCurrentDirectoryA(fc, "/bad\r\nNOOP") && GetLastError() == ERROR_INVALID_PARAMETER, "H5 FtpSetCwd CRLF");
        SetLastError(0);
        CHECK(!FtpCommandA(fc, FALSE, FTP_TRANSFER_TYPE_ASCII, "NOOP\r\nQUIT", 0, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H5 FtpCommand CRLF");
        cwdl = sizeof cwd;
        CHECK(FtpGetCurrentDirectoryA(fc, cwd, &cwdl) && !strcmp(cwd, "/newdir"), "H5 cwd unchanged '%s'", cwd);

        /* FtpOpenFile write + read + FtpGetFileSize + M3.2 write-handle query + L3 concurrent-transfer guard */
        HINTERNET fw = FtpOpenFileA(fc, "upload.txt", GENERIC_WRITE, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fw != NULL, "FtpOpenFileA write");
        if (fw) {
            DWORD avail = 0;
            SetLastError(0);
            CHECK(!InternetQueryDataAvailable(fw, &avail, 0, 0) &&
                  GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_STATE,
                  "M3 QueryDataAvailable on write handle err=%lu", GetLastError());
            DWORD cl = sizeof cwd;
            SetLastError(0);
            CHECK(!FtpGetCurrentDirectoryA(fc, cwd, &cl) &&
                  GetLastError() == ERROR_FTP_TRANSFER_IN_PROGRESS,
                  "L3 concurrent FTP command blocked err=%lu", GetLastError());
            DWORD wr = 0;
            CHECK(InternetWriteFile(fw, "FTP_PAYLOAD_419", 15, &wr) && wr == 15, "FTP InternetWriteFile");
            CHECK(InternetCloseHandle(fw), "Close FTP write handle");
        }
        CHECK(fst.stored_len == 15 && !strcmp(fst.stored_data, "FTP_PAYLOAD_419"), "FTP server stored '%s'", fst.stored_data);

        HINTERNET fr = FtpOpenFileW(fc, L"upload.txt", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fr != NULL, "FtpOpenFileW read");
        if (fr) {
            DWORD fhi = 99;
            DWORD flo = FtpGetFileSize(fr, &fhi);
            CHECK(flo == 15 && fhi == 0, "FtpGetFileSize %lu/%lu", fhi, flo);
            char rbuf[64] = { 0 }; DWORD got = 0;
            CHECK(InternetReadFile(fr, rbuf, sizeof rbuf, &got) && got == 15 && !memcmp(rbuf, "FTP_PAYLOAD_419", 15),
                  "FTP InternetReadFile '%s' got=%lu", rbuf, got);
            CHECK(InternetCloseHandle(fr), "Close FTP read handle");
        }

        /* FtpFindFirstFileA + InternetFindNextFileA */
        WIN32_FIND_DATAA fd;
        HINTERNET ff = FtpFindFirstFileA(fc, "*", &fd, 0, 0);
        CHECK(ff != NULL, "FtpFindFirstFileA");
        if (ff) {
            CHECK((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !strcmp(fd.cFileName, "subdir"),
                  "FTP find 1 '%s' attr=%#lx", fd.cFileName, fd.dwFileAttributes);
            CHECK(InternetFindNextFileA(ff, &fd) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                  !strcmp(fd.cFileName, "hello.txt") && fd.nFileSizeLow == 123,
                  "FTP find 2 '%s' sz=%lu", fd.cFileName, fd.nFileSizeLow);
            CHECK(!InternetFindNextFileA(ff, &fd) && GetLastError() == ERROR_NO_MORE_ITEMS, "FTP find end");
            CHECK(InternetCloseHandle(ff), "Close FTP find");
        }

        /* FtpPutFile + FtpGetFile + FtpRenameFile + FtpDeleteFile + FtpCommand + LastResponseInfo */
        WCHAR tmpdir[MAX_PATH], loc_src[MAX_PATH], loc_dst[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(loc_src, MAX_PATH, L"%lstt_ftp_src_419.bin", tmpdir);
        swprintf(loc_dst, MAX_PATH, L"%lstt_ftp_dst_419.bin", tmpdir);
        DeleteFileW(loc_dst);
        write_file_bytes_w(loc_src, "PUT_AND_GET_OK", 14);
        CHECK(FtpPutFileW(fc, loc_src, L"remote.bin", FTP_TRANSFER_TYPE_BINARY, 0), "FtpPutFileW");
        CHECK(FtpGetFileW(fc, L"remote.bin", loc_dst, TRUE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0), "FtpGetFileW");
        CHECK(!FtpGetFileW(fc, L"remote.bin", loc_dst, TRUE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0), "FtpGetFileW failIfExists");
        HANDLE hf = CreateFileW(loc_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "Open downloaded FTP file");
        if (hf != INVALID_HANDLE_VALUE) {
            char d[32] = { 0 }; DWORD rd = 0;
            CHECK(ReadFile(hf, d, sizeof d, &rd, NULL) && rd == 14 && !memcmp(d, "PUT_AND_GET_OK", 14), "FTP get content '%s'", d);
            CloseHandle(hf);
        }
        /* Topic 566: FtpPutFileEx / FtpGetFileEx (ANSI remote name, wide local name) */
        {
            WCHAR loc_ex[MAX_PATH];
            swprintf(loc_ex, MAX_PATH, L"%lstt_ftp_ex_566.bin", tmpdir);
            DeleteFileW(loc_ex);
            CHECK(FtpPutFileEx(fc, loc_src, "remote_ex.bin", FTP_TRANSFER_TYPE_BINARY, 0), "FtpPutFileEx");
            CHECK(FtpGetFileEx(fc, "remote_ex.bin", loc_ex, TRUE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0), "FtpGetFileEx");
            SetLastError(0);
            CHECK(!FtpGetFileEx(fc, "remote_ex.bin", loc_ex, TRUE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0) && GetLastError() == ERROR_FILE_EXISTS,
                  "FtpGetFileEx failIfExists");
            HANDLE hx = CreateFileW(loc_ex, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            char d[32] = { 0 }; DWORD rd = 0;
            CHECK(hx != INVALID_HANDLE_VALUE && ReadFile(hx, d, sizeof d, &rd, NULL) && rd == 14 && !memcmp(d, "PUT_AND_GET_OK", 14), "FtpGetFileEx content '%s'", d);
            if (hx != INVALID_HANDLE_VALUE) CloseHandle(hx);
            DeleteFileW(loc_ex);
            SetLastError(0);
            CHECK(!FtpGetFileEx(fc, NULL, loc_ex, FALSE, 0, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "FtpGetFileEx NULL remote");
            SetLastError(0);
            CHECK(!FtpGetFileEx(fc, "remote_ex.bin", NULL, FALSE, 0, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "FtpGetFileEx NULL local");
            SetLastError(0);
            CHECK(!FtpPutFileEx(fc, NULL, "x.bin", 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "FtpPutFileEx NULL local");
            SetLastError(0);
            CHECK(!FtpPutFileEx(fc, loc_src, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "FtpPutFileEx NULL remote");
            SetLastError(0);
            CHECK(!FtpPutFileEx((HINTERNET)(ULONG_PTR)0x566566, loc_src, "x.bin", 0, 0) && GetLastError() == ERROR_INVALID_HANDLE, "FtpPutFileEx bad handle");
            CHECK(FtpDeleteFileA(fc, "remote_ex.bin"), "delete remote_ex.bin");
        }
        /* H4: FtpGetFile with fail_if_exists=FALSE preserves existing local file on remote 550 error */
        write_file_bytes_w(loc_dst, "KEEP_ME_INTACT", 14);
        CHECK(!FtpGetFileW(fc, L"missing_550.bin", loc_dst, FALSE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0),
              "H4 FtpGetFileW 550 fails");
        hf = CreateFileW(loc_dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "H4 existing local file preserved after 550");
        if (hf != INVALID_HANDLE_VALUE) {
            char d[32] = { 0 }; DWORD rd = 0;
            CHECK(ReadFile(hf, d, sizeof d, &rd, NULL) && rd == 14 && !memcmp(d, "KEEP_ME_INTACT", 14),
                  "H4 local content intact '%s'", d);
            CloseHandle(hf);
        }
        /* H4: FtpGetFile fails when server replies 426 abort on transfer close */
        DeleteFileW(loc_dst);
        CHECK(!FtpGetFileW(fc, L"abort_426.bin", loc_dst, FALSE, FILE_ATTRIBUTE_NORMAL, FTP_TRANSFER_TYPE_BINARY, 0),
              "H4 FtpGetFileW 426 abort fails");
        CHECK(GetFileAttributesW(loc_dst) == INVALID_FILE_ATTRIBUTES, "H4 truncated 426 file removed");

        DeleteFileW(loc_src);
        DeleteFileW(loc_dst);

        CHECK(FtpRenameFileA(fc, "remote.bin", "renamed.bin") && fst.rn_seen && !strcmp(fst.stored_name, "renamed.bin"), "FtpRenameFileA");
        CHECK(FtpDeleteFileA(fc, "renamed.bin") && fst.dele_seen, "FtpDeleteFileA");
        CHECK(FtpCommandA(fc, FALSE, FTP_TRANSFER_TYPE_ASCII, "NOOP", 0, NULL), "FtpCommandA NOOP");

        DWORD lerr = 99; char lresp[256] = { 0 }; DWORD lrlen = sizeof lresp;
        CHECK(InternetGetLastResponseInfoA(&lerr, lresp, &lrlen) && strstr(lresp, "200 NOOP"), "LastResponseInfo '%s'", lresp);

        CHECK(InternetCloseHandle(fc), "Close FTP connect");
    }
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    closesocket(fst.listen_sock);
}

/* ---- Topic 419: Gopher Locator Builder/Parser + Loopback RFC 1436 test ---- */
struct FakeGopherState {
    SOCKET listen_sock;
    WORD port;
};

static DWORD WINAPI fake_gopher_thread(LPVOID param)
{
    struct FakeGopherState *st = (struct FakeGopherState *)param;
    for (int i = 0; i < 2; i++) {
        SOCKET cs = accept(st->listen_sock, NULL, NULL);
        if (cs == INVALID_SOCKET) break;
        char req[256] = { 0 };
        int n = recv(cs, req, sizeof req - 1, 0);
        if (n > 0) {
            if (!strncmp(req, "/readme", 7)) {
                const char *body = "GOPHER_FILE_BODY";
                send(cs, body, (int)strlen(body), 0);
            } else {
                char menu[512];
                snprintf(menu, sizeof menu,
                         "0Readme File\t/readme\t127.0.0.1\t%u\r\n"
                         "1Sub Menu\t/sub\t127.0.0.1\t%u\r\n.\r\n",
                         (unsigned)st->port, (unsigned)st->port);
                send(cs, menu, (int)strlen(menu), 0);
            }
        }
        closesocket(cs);
    }
    return 0;
}

static void gopher_tests(HINTERNET s)
{
    /* Pure RFC 1436 GopherCreateLocatorA/W + GopherGetLocatorTypeA/W */
    char locA[256] = { 0 };
    DWORD lenA = 0;
    CHECK(!GopherCreateLocatorA("gopher.example", 70, "Welcome", "/welcome.txt", GOPHER_TYPE_TEXT_FILE, NULL, &lenA) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && lenA > 10, "GopherCreateLocatorA size=%lu", lenA);
    lenA = sizeof locA;
    CHECK(GopherCreateLocatorA("gopher.example", 70, "Welcome", "/welcome.txt", GOPHER_TYPE_TEXT_FILE, locA, &lenA) &&
          !strcmp(locA, "0Welcome\t/welcome.txt\tgopher.example\t70"), "GopherCreateLocatorA '%s'", locA);
    DWORD gtype = 0;
    CHECK(GopherGetLocatorTypeA(locA, &gtype) && gtype == GOPHER_TYPE_TEXT_FILE, "GopherGetLocatorTypeA %#lx", gtype);

    WCHAR locW[256] = { 0 };
    DWORD lenW = 256;
    CHECK(GopherCreateLocatorW(L"gopher.example", 7070, L"Docs", L"/docs", GOPHER_TYPE_DIRECTORY | GOPHER_TYPE_GOPHER_PLUS, locW, &lenW) &&
          !wcscmp(locW, L"1Docs\t/docs\tgopher.example\t7070\t+"), "GopherCreateLocatorW '%ls'", locW);
    CHECK(GopherGetLocatorTypeW(locW, &gtype) && (gtype & GOPHER_TYPE_DIRECTORY) && (gtype & GOPHER_TYPE_GOPHER_PLUS),
          "GopherGetLocatorTypeW %#lx", gtype);
    CHECK(!GopherGetLocatorTypeA("invalid_no_tabs", &gtype) && GetLastError() == ERROR_GOPHER_INVALID_LOCATOR,
          "GopherGetLocatorTypeA invalid");
    /* H5: Gopher CRLF/TAB injection rejection */
    lenA = sizeof locA;
    SetLastError(0);
    CHECK(!GopherCreateLocatorA("gopher.example", 70, "Bad\tDisp", "/ok", GOPHER_TYPE_TEXT_FILE, locA, &lenA) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H5 GopherCreateLocator TAB in disp");
    lenA = sizeof locA;
    SetLastError(0);
    CHECK(!GopherCreateLocatorA("gopher.example", 70, "Disp", "/bad\r\nINJECT", GOPHER_TYPE_TEXT_FILE, locA, &lenA) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H5 GopherCreateLocator CRLF in sel");
    lenA = sizeof locA;
    SetLastError(0);
    CHECK(!GopherCreateLocatorA("bad\r\nhost", 70, "Disp", "/ok", GOPHER_TYPE_TEXT_FILE, locA, &lenA) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H5 GopherCreateLocator CRLF in host");

    /* Live loopback Gopher server */
    struct FakeGopherState gst;
    gst.listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(gst.listen_sock, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(gst.listen_sock, 2) == 0, "Gopher bind/listen");
    int salen = sizeof sa;
    getsockname(gst.listen_sock, (struct sockaddr *)&sa, &salen);
    gst.port = ntohs(sa.sin_port);

    HANDLE th = CreateThread(NULL, 0, fake_gopher_thread, &gst, 0, NULL);
    HINTERNET gc = InternetConnectA(s, "127.0.0.1", gst.port, NULL, NULL, INTERNET_SERVICE_GOPHER, 0, 0);
    CHECK(gc != NULL, "InternetConnectA GOPHER");
    if (gc) {
        GOPHER_FIND_DATAA gd;
        HINTERNET gf = GopherFindFirstFileA(gc, NULL, NULL, &gd, 0, 0);
        CHECK(gf != NULL && !strcmp(gd.DisplayString, "Readme File") && (gd.GopherType & GOPHER_TYPE_TEXT_FILE),
              "GopherFindFirstFileA '%s' type=%#lx", gd.DisplayString, gd.GopherType);
        char file_loc[256] = { 0 };
        if (gf) {
            snprintf(file_loc, sizeof file_loc, "%s", gd.Locator);
            CHECK(InternetFindNextFileA(gf, &gd) && !strcmp(gd.DisplayString, "Sub Menu") && (gd.GopherType & GOPHER_TYPE_DIRECTORY),
                  "Gopher FindNext '%s'", gd.DisplayString);
            CHECK(!InternetFindNextFileA(gf, &gd) && GetLastError() == ERROR_NO_MORE_ITEMS, "Gopher FindNext end");
            InternetCloseHandle(gf);
        }
        HINTERNET gfile = GopherOpenFileA(gc, file_loc, NULL, 0, 0);
        CHECK(gfile != NULL, "GopherOpenFileA");
        if (gfile) {
            char gbuf[64] = { 0 }; DWORD got = 0;
            CHECK(InternetReadFile(gfile, gbuf, sizeof gbuf, &got) && got == 16 && !memcmp(gbuf, "GOPHER_FILE_BODY", 16),
                  "GopherReadFile '%s' got=%lu", gbuf, got);
            InternetCloseHandle(gfile);
        }
        DWORD retc = 0;
        CHECK(!GopherGetAttributeA(gc, file_loc, NULL, NULL, 0, &retc, NULL, 0) && GetLastError() == ERROR_GOPHER_NOT_GOPHER_PLUS,
              "GopherGetAttributeA non-plus");
        /* H5: GopherFindFirstFile / GopherOpenFile CRLF/TAB rejection before touching wire */
        SetLastError(0);
        CHECK(GopherFindFirstFileA(gc, NULL, "q\r\nINJECT", &gd, 0, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H5 GopherFindFirstFile CRLF search");
        SetLastError(0);
        CHECK(GopherOpenFileA(gc, file_loc, "view\r\nINJECT", 0, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H5 GopherOpenFile CRLF view");
        InternetCloseHandle(gc);
    }
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    closesocket(gst.listen_sock);
}

/* ---- Topic 419: jsproxy.dll (all 6 exports + PAC engine + GlobalAlloc contract) ---- */
static void jsproxy_tests(void)
{
    HMODULE hjp = LoadLibraryA("jsproxy.dll");
    CHECK(hjp != NULL, "LoadLibraryA(jsproxy.dll)");
    if (!hjp) return;

    pfnInternetInitializeAutoProxyDll pInit = (pfnInternetInitializeAutoProxyDll)GetProcAddress(hjp, "InternetInitializeAutoProxyDll");
    pfnInternetDeInitializeAutoProxyDll pDeinit = (pfnInternetDeInitializeAutoProxyDll)GetProcAddress(hjp, "InternetDeInitializeAutoProxyDll");
    pfnInternetGetProxyInfo pGetInfo = (pfnInternetGetProxyInfo)GetProcAddress(hjp, "InternetGetProxyInfo");
    pfnInternetInitializeAutoProxyDll pInitEx = (pfnInternetInitializeAutoProxyDll)GetProcAddress(hjp, "InternetInitializeAutoProxyDllEx");
    pfnInternetDeInitializeAutoProxyDll pDeinitEx = (pfnInternetDeInitializeAutoProxyDll)GetProcAddress(hjp, "InternetDeInitializeAutoProxyDllEx");
    pfnInternetGetProxyInfo pGetInfoEx = (pfnInternetGetProxyInfo)GetProcAddress(hjp, "InternetGetProxyInfoEx");
    CHECK(pInit && pDeinit && pGetInfo && pInitEx && pDeinitEx && pGetInfoEx, "all 6 jsproxy named exports");
    CHECK(GetProcAddress(hjp, MAKEINTRESOURCEA(101)) != NULL &&
          GetProcAddress(hjp, MAKEINTRESOURCEA(102)) != NULL &&
          GetProcAddress(hjp, MAKEINTRESOURCEA(103)) != NULL &&
          GetProcAddress(hjp, MAKEINTRESOURCEA(104)) != NULL &&
          GetProcAddress(hjp, MAKEINTRESOURCEA(105)) != NULL &&
          GetProcAddress(hjp, MAKEINTRESOURCEA(106)) != NULL, "jsproxy ordinals 101..106");

    /* Win11 26100: legacy non-Ex jsproxy exports return FALSE leaving GLE untouched */
    LPSTR proxy = NULL; DWORD plen = 0;
    SetLastError(0x55AA1234u);
    CHECK(!pDeinit(NULL, 0) && GetLastError() == 0x55AA1234u, "jsproxy non-Ex DeInit FALSE+GLE");
    SetLastError(0x55AA1234u);
    CHECK(!pGetInfo("http://example.com/", 19, (LPSTR)"example.com", 11, &proxy, &plen) &&
          GetLastError() == 0x55AA1234u, "jsproxy non-Ex GetProxyInfo err=%lu", GetLastError());
    pDeinitEx(NULL, 0);

    /* Rich PAC script exercising all built-in helpers */
    const char *pac =
        "function FindProxyForURL(url, host) {\n"
        "  if (isPlainHostName(host) || localHostOrDomainIs(host, \"intranet.corp.local\")) return \"DIRECT\";\n"
        "  if (dnsDomainIs(host, \".corp.local\")) return \"PROXY corp-proxy.local:8080\";\n"
        "  if (isInNet(host, \"10.0.0.0\", \"255.0.0.0\")) return \"DIRECT\";\n"
        "  if (shExpMatch(url, \"https://*.secure.test/*\")) return \"SOCKS socks.local:1080\";\n"
        "  if (myIpAddress().length > 0 && dnsResolve(\"127.0.0.1\") == \"127.0.0.1\" && dnsDomainLevels(host) >= 2) {\n"
        "    return \"PROXY default.proxy:3128; DIRECT\";\n"
        "  }\n"
        "  return \"DIRECT\";\n"
        "}\n";
    AUTO_PROXY_SCRIPT_BUFFER sb;
    sb.dwStructSize = sizeof sb;
    sb.lpszScriptBuffer = (LPSTR)pac;
    sb.dwScriptBufferSize = (DWORD)strlen(pac) + 1;
    SetLastError(0x55AA1234u);
    CHECK(!pInit(0, NULL, NULL, NULL, &sb) && GetLastError() == 0x55AA1234u, "jsproxy non-Ex Init FALSE+GLE");
    CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "InternetInitializeAutoProxyDllEx buffer");

    struct { const char *url; const char *host; const char *want; } cases[] = {
        { "http://intranet/home", "intranet", "DIRECT" },
        { "http://intranet.corp.local/a", "intranet.corp.local", "DIRECT" },
        { "http://mail.corp.local/inbox", "mail.corp.local", "PROXY corp-proxy.local:8080" },
        { "http://10.42.1.5/api", "10.42.1.5", "DIRECT" },
        { "https://app.secure.test/login", "app.secure.test", "SOCKS socks.local:1080" },
        { "https://a.b.example.com/page", "a.b.example.com", "PROXY default.proxy:3128; DIRECT" },
        { "http://example.com/", "example.com", "DIRECT" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        proxy = NULL; plen = 0;
        CHECK(pGetInfoEx(cases[i].url, (DWORD)strlen(cases[i].url), (LPSTR)cases[i].host, (DWORD)strlen(cases[i].host), &proxy, &plen) &&
              proxy != NULL && !strcmp(proxy, cases[i].want) && plen == (DWORD)strlen(cases[i].want) + 1,
              "PAC case %zu got '%s' len=%lu want '%s'", i, proxy ? proxy : "(null)", plen, cases[i].want);
        if (proxy) CHECK(GlobalFree(proxy) == NULL, "GlobalFree PAC output %zu", i);
    }

    CHECK(pDeinitEx(NULL, 0), "InternetDeInitializeAutoProxyDllEx");

    /* H1, H2, M5: PAC ReDoS, deep recursion, huge string growth, and % / parseInt / to_string edge cases */
    {
        /* H1: catastrophic backtracking regex must complete immediately */
        const char *redos_pac =
            "function FindProxyForURL(u, h) {\n"
            "  if (/a*a*a*a*a*a*a*a*a*a*b/.test(\"aaaaaaaaaaaaaaaaaaaaaaaaaaaac\")) return \"PROXY bad:1\";\n"
            "  if (/a+a+a+a+a+a+a+a+b/.test(\"aaaaaaaaaaaaaaaaaaaaaaaaaaaac\")) return \"PROXY bad:2\";\n"
            "  return \"DIRECT\";\n"
            "}\n";
        sb.dwStructSize = sizeof sb;
        sb.lpszScriptBuffer = (LPSTR)redos_pac;
        sb.dwScriptBufferSize = (DWORD)strlen(redos_pac) + 1;
        CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "H1 init ReDoS PAC");
        proxy = NULL; plen = 0;
        CHECK(pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && proxy && !strcmp(proxy, "DIRECT"),
              "H1 ReDoS PAC bounded '%s'", proxy ? proxy : "(null)");
        if (proxy) GlobalFree(proxy);

        /* H2a: depth 200 succeeds (no artificial MAX_EVAL_DEPTH=128 cap), while genuine stack-exhaustion depth aborts cleanly */
        char deep_pac[4096];
        int dp = snprintf(deep_pac, sizeof deep_pac, "function FindProxyForURL(u,h){ var x = ");
        for (int k = 0; k < 200; k++) deep_pac[dp++] = '(';
        deep_pac[dp++] = '1';
        for (int k = 0; k < 200; k++) deep_pac[dp++] = ')';
        snprintf(deep_pac + dp, sizeof deep_pac - (size_t)dp, "; return \"DIRECT\"; }");
        sb.lpszScriptBuffer = deep_pac;
        sb.dwScriptBufferSize = (DWORD)strlen(deep_pac) + 1;
        CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "H2a init depth-200 parens PAC");
        proxy = NULL; plen = 0;
        CHECK(pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && proxy && !strcmp(proxy, "DIRECT"),
              "H2a depth-200 parens succeeded '%s'", proxy ? proxy : "(null)");
        if (proxy) GlobalFree(proxy);

        {
            const int stack_depth = 40000;
            size_t cap = (size_t)stack_depth * 2u + 128u;
            char *huge_parens = (char *)malloc(cap);
            CHECK(huge_parens != NULL, "H2a alloc stack-exhaustion parens PAC");
            if (huge_parens) {
                size_t p = (size_t)sprintf(huge_parens, "function FindProxyForURL(u,h){ var x = ");
                memset(huge_parens + p, '(', (size_t)stack_depth); p += (size_t)stack_depth;
                huge_parens[p++] = '1';
                memset(huge_parens + p, ')', (size_t)stack_depth); p += (size_t)stack_depth;
                p += (size_t)sprintf(huge_parens + p, "; return \"DIRECT\"; }");
                sb.lpszScriptBuffer = huge_parens;
                sb.dwScriptBufferSize = (DWORD)(p + 1);
                CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "H2a init stack-exhaustion parens PAC");
                proxy = NULL; plen = 0;
                SetLastError(0);
                CHECK(!pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && GetLastError() == ERROR_CAN_NOT_COMPLETE,
                      "H2a stack-exhaustion parens aborted cleanly");
                if (proxy) GlobalFree(proxy);
                free(huge_parens);
            }
        }

        dp = snprintf(deep_pac, sizeof deep_pac, "function FindProxyForURL(u,h){ ");
        for (int k = 0; k < 200; k++) dp += snprintf(deep_pac + dp, sizeof deep_pac - (size_t)dp, "if(0)");
        snprintf(deep_pac + dp, sizeof deep_pac - (size_t)dp, " return \"BAD\"; return \"DIRECT\"; }");
        sb.lpszScriptBuffer = deep_pac;
        sb.dwScriptBufferSize = (DWORD)strlen(deep_pac) + 1;
        CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "H2b init depth-200 skip_stmt PAC");
        proxy = NULL; plen = 0;
        CHECK(pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && proxy && !strcmp(proxy, "DIRECT"),
              "H2b depth-200 skip_stmt succeeded '%s'", proxy ? proxy : "(null)");
        if (proxy) GlobalFree(proxy);

        {
            const int stack_depth = 40000;
            size_t cap = (size_t)stack_depth * 5u + 128u;
            char *huge_ifs = (char *)malloc(cap);
            CHECK(huge_ifs != NULL, "H2b alloc stack-exhaustion skip_stmt PAC");
            if (huge_ifs) {
                size_t p = (size_t)sprintf(huge_ifs, "function FindProxyForURL(u,h){ ");
                for (int k = 0; k < stack_depth; k++) { memcpy(huge_ifs + p, "if(0)", 5); p += 5; }
                p += (size_t)sprintf(huge_ifs + p, " return \"BAD\"; return \"DIRECT\"; }");
                sb.lpszScriptBuffer = huge_ifs;
                sb.dwScriptBufferSize = (DWORD)(p + 1);
                CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "H2b init stack-exhaustion skip_stmt PAC");
                proxy = NULL; plen = 0;
                SetLastError(0);
                CHECK(!pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && GetLastError() == ERROR_CAN_NOT_COMPLETE,
                      "H2b stack-exhaustion skip_stmt aborted cleanly");
                if (proxy) GlobalFree(proxy);
                free(huge_ifs);
            }
        }

        /* H2c: unbounded string doubling must abort cleanly without OOM */
        const char *grow_pac =
            "function FindProxyForURL(u, h) {\n"
            "  var s = \"aaaaaaaaaaaaaaaa\";\n"
            "  while (true) s += s;\n"
            "  return s;\n"
            "}\n";
        sb.lpszScriptBuffer = (LPSTR)grow_pac;
        sb.dwScriptBufferSize = (DWORD)strlen(grow_pac) + 1;
        CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "H2c init string growth PAC");
        proxy = NULL; plen = 0;
        CHECK(!pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && GetLastError() == ERROR_CAN_NOT_COMPLETE,
              "H2c string growth aborted cleanly");

        /* M5: % with fractional divisor, zero, huge float to_string, invalid parseInt radix */
        const char *math_pac =
            "function FindProxyForURL(u, h) {\n"
            "  var a = 5 % 0.5;\n"
            "  var b = 5 % 0;\n"
            "  var c = (-9223372036854775808) % (-1);\n"
            "  var d = (1e30) + \"\";\n"
            "  var e = parseInt(\"ff\", 16);\n"
            "  var f = parseInt(\"10\", 99);\n"
            "  var g = parseInt(\"10\", -5);\n"
            "  if (a == 0 && b == 0 && c == 0 && d.length > 0 && e == 255 && f == 0 && g == 0) return \"DIRECT\";\n"
            "  return \"PROXY fail:1\";\n"
            "}\n";
        sb.lpszScriptBuffer = (LPSTR)math_pac;
        sb.dwScriptBufferSize = (DWORD)strlen(math_pac) + 1;
        CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "M5 init math edge PAC");
        proxy = NULL; plen = 0;
        CHECK(pGetInfoEx("http://x/", 9, (LPSTR)"x", 1, &proxy, &plen) && proxy && !strcmp(proxy, "DIRECT"),
              "M5 math/parseInt edge cases '%s'", proxy ? proxy : "(null)");
        if (proxy) GlobalFree(proxy);

        CHECK(pDeinitEx(NULL, 0), "Deinit after security tests");
    }

    /* Ex fallback honoring http_proxy env when no script loaded */
    SetEnvironmentVariableA("http_proxy", "http://envproxy.local:8888");
    proxy = NULL; plen = 0;
    CHECK(pGetInfoEx("http://outside.test/", 20, (LPSTR)"outside.test", 12, &proxy, &plen) &&
          proxy && !strcmp(proxy, "PROXY envproxy.local:8888"), "jsproxy Ex env fallback '%s'", proxy ? proxy : "(null)");
    if (proxy) GlobalFree(proxy);
    SetEnvironmentVariableA("http_proxy", NULL);

    /* Load PAC from temp file */
    char tmpdir[MAX_PATH], pac_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(pac_path, sizeof pac_path, "%stt_pac_419.pac", tmpdir);
    HANDLE pf = CreateFileA(pac_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (pf != INVALID_HANDLE_VALUE) {
        const char *fpac = "function FindProxyForURL(u,h){ return \"PROXY file.proxy:9090\"; }";
        DWORD wr = 0; WriteFile(pf, fpac, (DWORD)strlen(fpac), &wr, NULL); CloseHandle(pf);
        CHECK(pInitEx(0, pac_path, NULL, NULL, NULL), "InternetInitializeAutoProxyDllEx file");
        proxy = NULL; plen = 0;
        CHECK(pGetInfoEx("http://x.test/", 14, (LPSTR)"x.test", 6, &proxy, &plen) &&
              proxy && !strcmp(proxy, "PROXY file.proxy:9090"), "PAC file '%s'", proxy ? proxy : "(null)");
        if (proxy) GlobalFree(proxy);
        CHECK(pDeinitEx(NULL, 0), "InternetDeInitializeAutoProxyDllEx");
        DeleteFileA(pac_path);
    }
    FreeLibrary(hjp);
}

/* ---- Topic 419: hhctrl.ocx (HtmlHelpA, HtmlHelpW, doWinMain + ordinals #13..#15) ---- */
typedef struct tagTT_HH_LAST_ERROR {
    int cbStruct;
    HRESULT hr;
    BSTR description;
} TT_HH_LAST_ERROR;

typedef struct tagTT_HH_WINTYPEW {
    int cbStruct;
    BOOL fUniCodeStrings;
    LPCWSTR pszType;
    DWORD fsValidMembers;
    DWORD fsWinProperties;
    LPCWSTR pszCaption;
    DWORD dwStyles;
    DWORD dwExStyles;
    RECT rcWindowPos;
    int nShowState;
    HWND hwndHelp;
    HWND hwndCaller;
    HH_INFOTYPE *paInfoTypes;
    HWND hwndToolBar;
    HWND hwndNavigation;
    HWND hwndHTML;
    int iNavWidth;
    RECT rcHTML;
    LPCWSTR pszToc;
    LPCWSTR pszIndex;
    LPCWSTR pszFile;
    LPCWSTR pszHome;
    DWORD fsToolBarFlags;
    BOOL fNotExpanded;
    int curNavType;
    int tabpos;
    int idNotify;
    BYTE tabOrder[HH_MAX_TABS + 1];
    int cHistory;
    LPCWSTR pszJump1;
    LPCWSTR pszJump2;
    LPCWSTR pszUrlJump1;
    LPCWSTR pszUrlJump2;
    RECT rcMinSize;
    int cbInfoTypes;
    LPCWSTR pszCustomTabs;
} TT_HH_WINTYPEW;

_Static_assert(sizeof(TT_HH_WINTYPEW) == sizeof(HH_WINTYPE), "TT_HH_WINTYPEW ABI");

static void hhctrl_tests(void)
{
    HMODULE hhh = LoadLibraryA("hhctrl.ocx");
    CHECK(hhh != NULL, "LoadLibraryA(hhctrl.ocx)");
    if (!hhh) return;

    typedef HWND (WINAPI *pfnHtmlHelpA)(HWND, LPCSTR, UINT, DWORD_PTR);
    typedef HWND (WINAPI *pfnHtmlHelpW)(HWND, LPCWSTR, UINT, DWORD_PTR);
    typedef int  (WINAPI *pfnDoWinMain)(HINSTANCE, LPSTR);
    pfnDoWinMain pMain = (pfnDoWinMain)GetProcAddress(hhh, "doWinMain");
    pfnHtmlHelpA pHelpA = (pfnHtmlHelpA)GetProcAddress(hhh, "HtmlHelpA");
    pfnHtmlHelpW pHelpW = (pfnHtmlHelpW)GetProcAddress(hhh, "HtmlHelpW");
    CHECK(pMain && pHelpA && pHelpW, "hhctrl named exports");
    CHECK(GetProcAddress(hhh, MAKEINTRESOURCEA(13)) != NULL &&
          GetProcAddress(hhh, MAKEINTRESOURCEA(14)) != NULL &&
          GetProcAddress(hhh, MAKEINTRESOURCEA(15)) != NULL, "hhctrl ordinals 13..15");

    DWORD_PTR cookie = 0;
    pHelpW(NULL, NULL, HH_INITIALIZE, (DWORD_PTR)&cookie);
    CHECK(cookie != 0, "HH_INITIALIZE cookie=%llu", (unsigned long long)cookie);

    /* HH_SET_WIN_TYPE + HH_GET_WIN_TYPE (MSDN HH_WINTYPE** contract) */
    TT_HH_WINTYPEW wt;
    memset(&wt, 0, sizeof wt);
    wt.cbStruct = sizeof wt;
    wt.fUniCodeStrings = TRUE;
    wt.pszType = L"MainHelp";
    wt.pszCaption = L"Titania Help Viewer";
    wt.fsValidMembers = HHWIN_PARAM_RECT | HHWIN_PARAM_NAV_WIDTH;
    wt.rcWindowPos.left = 10; wt.rcWindowPos.top = 20; wt.rcWindowPos.right = 510; wt.rcWindowPos.bottom = 420;
    wt.iNavWidth = 220;
    pHelpW(NULL, L"app.chm>MainHelp", HH_SET_WIN_TYPE, (DWORD_PTR)&wt);

    TT_HH_WINTYPEW *got_wt = NULL;
    HWND r_wt = pHelpW(NULL, L"app.chm>MainHelp", HH_GET_WIN_TYPE, (DWORD_PTR)&got_wt);
    CHECK(r_wt != (HWND)(INT_PTR)-1 && got_wt != NULL && got_wt->pszCaption &&
          !wcscmp(got_wt->pszCaption, L"Titania Help Viewer") && got_wt->iNavWidth == 220,
          "HH_GET_WIN_TYPE W caption='%ls'", got_wt && got_wt->pszCaption ? got_wt->pszCaption : L"(null)");

    HH_WINTYPE *got_wtA = NULL;
    HWND r_wtA = pHelpA(NULL, "app.chm>MainHelp", HH_GET_WIN_TYPE, (DWORD_PTR)&got_wtA);
    CHECK(r_wtA != (HWND)(INT_PTR)-1 && got_wtA != NULL && got_wtA->pszCaption &&
          !strcmp(got_wtA->pszCaption, "Titania Help Viewer"), "HH_GET_WIN_TYPE A");

    /* M4: repeated HH_GET_WIN_TYPE / HH_DISPLAY_TOPIC must not reallocate or clear previous pointers */
    LPCSTR cap_ptr_before = got_wtA ? got_wtA->pszCaption : NULL;
    HH_WINTYPE *got_wtA2 = NULL;
    CHECK(pHelpA(NULL, "app.chm>MainHelp", HH_GET_WIN_TYPE, (DWORD_PTR)&got_wtA2) != (HWND)(INT_PTR)-1 &&
          got_wtA2 == got_wtA && got_wtA2->pszCaption == cap_ptr_before &&
          !strcmp(cap_ptr_before, "Titania Help Viewer"), "M4 HH_GET_WIN_TYPE stable pointer");

    /* L7: HH_SET_WIN_TYPE rejects bad cbStruct */
    {
        TT_HH_WINTYPEW bad_wt;
        memset(&bad_wt, 0, sizeof bad_wt);
        bad_wt.cbStruct = 4;
        bad_wt.pszType = L"BadWin";
        pHelpW(NULL, L"app.chm>BadWin", HH_SET_WIN_TYPE, (DWORD_PTR)&bad_wt);
        TT_HH_WINTYPEW *bad_out = NULL;
        CHECK(pHelpW(NULL, L"app.chm>BadWin", HH_GET_WIN_TYPE, (DWORD_PTR)&bad_out) == (HWND)(INT_PTR)-1,
              "L7 HH_SET_WIN_TYPE bad cbStruct rejected");
    }

    TT_HH_WINTYPEW *missing_wt = NULL;
    CHECK(pHelpW(NULL, L"app.chm>NoSuchWin", HH_GET_WIN_TYPE, (DWORD_PTR)&missing_wt) == (HWND)(INT_PTR)-1 &&
          missing_wt == NULL, "HH_GET_WIN_TYPE missing");

    /* HH_GET_LAST_ERROR captures E_FAIL from missing window type */
    TT_HH_LAST_ERROR le;
    memset(&le, 0, sizeof le);
    le.cbStruct = sizeof le;
    CHECK(pHelpW(NULL, NULL, HH_GET_LAST_ERROR, (DWORD_PTR)&le) != NULL && FAILED(le.hr),
          "HH_GET_LAST_ERROR after fail hr=%#lx", (unsigned long)le.hr);
    if (le.description) SysFreeString(le.description);

    /* HH_DISPLAY_TOPIC, HH_HELP_CONTEXT, HH_GET_WIN_HANDLE, HH_CLOSE_ALL */
    HWND hw = pHelpW(NULL, L"app.chm::/intro.htm>MainHelp", HH_DISPLAY_TOPIC, 0);
    CHECK(hw != NULL && IsWindow(hw), "HH_DISPLAY_TOPIC hwnd=%p", hw);
    CHECK(got_wtA && got_wtA->pszCaption == cap_ptr_before && got_wtA->hwndHelp == hw,
          "M4 HH_DISPLAY_TOPIC updates hwnd in place without reallocating pszCaption");
    HWND hw2 = pHelpA(NULL, "app.chm>MainHelp", HH_HELP_CONTEXT, 1001);
    CHECK(hw2 == hw, "HH_HELP_CONTEXT reuses window");
    CHECK(pHelpW(NULL, L"app.chm>MainHelp", HH_GET_WIN_HANDLE, 0) == hw, "HH_GET_WIN_HANDLE");
    CHECK(pHelpA(NULL, NULL, HH_GET_WIN_HANDLE, (DWORD_PTR)"MainHelp") == hw, "H6 HH_GET_WIN_HANDLE A data");

    memset(&le, 0, sizeof le);
    le.cbStruct = sizeof le;
    CHECK(pHelpW(NULL, NULL, HH_GET_LAST_ERROR, (DWORD_PTR)&le) != NULL && le.hr == S_OK, "HH_GET_LAST_ERROR S_OK");
    if (le.description) SysFreeString(le.description);

    pHelpW(NULL, NULL, HH_CLOSE_ALL, 0);
    CHECK(!IsWindow(hw), "HH_CLOSE_ALL destroyed help window");
    pHelpW(NULL, NULL, HH_UNINITIALIZE, cookie);

    /* doWinMain */
    CHECK(pMain(NULL, (LPSTR)"-mapid 42 app.chm") == 0, "doWinMain -mapid");
    CHECK(pMain(NULL, (LPSTR)"\"app.chm\"") == 0, "doWinMain quoted");
    FreeLibrary(hhh);
}

static void test_topic_432_stubs(void)
{
    HMODULE hwi = GetModuleHandleA("wininet.dll");
    DWORD (WINAPI *pShowCerts)(HWND) = (DWORD (WINAPI *)(HWND))GetProcAddress(hwi, "ShowClientAuthCerts");
    DWORD (WINAPI *pDelIE3)(HWND, HINSTANCE, LPSTR, int) = (DWORD (WINAPI *)(HWND, HINSTANCE, LPSTR, int))GetProcAddress(hwi, "DeleteIE3Cache");
    DWORD (WINAPI *pRunOnce)(HWND, HINSTANCE, LPSTR, int) = (DWORD (WINAPI *)(HWND, HINSTANCE, LPSTR, int))GetProcAddress(hwi, "RunOnceUrlCache");
    DWORD (WINAPI *pRegNotif)(HWND, UINT, DWORD, DWORD, DWORD, DWORD) = (DWORD (WINAPI *)(HWND, UINT, DWORD, DWORD, DWORD, DWORD))GetProcAddress(hwi, "RegisterUrlCacheNotification");
    BOOL  (WINAPI *pDelWpad)(DWORD) = (BOOL (WINAPI *)(DWORD))GetProcAddress(hwi, "DeleteWpadCacheForNetworks");
    CHECK(pShowCerts && pDelIE3 && pRunOnce && pRegNotif && pDelWpad, "wininet 5 exports present");
    if (!pShowCerts || !pDelWpad) return;

    CHECK(pShowCerts(NULL) == 0, "ShowClientAuthCerts(NULL)");
    CHECK(pShowCerts((HWND)(ULONG_PTR)0xdeadbeef) == ERROR_INVALID_WINDOW_HANDLE, "ShowClientAuthCerts(bad hwnd)");

    CHECK(pRegNotif(NULL, 0, 0, 0, 1, 0) == ERROR_INVALID_PARAMETER, "RegisterUrlCacheNotification reserved!=0");
    CHECK(pRegNotif((HWND)(ULONG_PTR)0xdeadbeef, WM_APP + 1, 0, 1, 0, 0) == ERROR_INVALID_WINDOW_HANDLE, "RegisterUrlCacheNotification bad hwnd");

    HWND hw = CreateWindowA("STATIC", "inet432", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "cache notif hwnd");
    if (hw) {
        CHECK(pRegNotif(hw, 0, 0, 1, 0, 0) == ERROR_INVALID_PARAMETER, "RegisterUrlCacheNotification msg=0");
        CHECK(pRegNotif(hw, WM_APP + 7, 0, 0xFFFFFFFFu, 0, 0) == 0, "RegisterUrlCacheNotification register");
    }

    SetLastError(0);
    CHECK(!pDelWpad(0) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteWpadCacheForNetworks(0)");
    SetLastError(0);
    CHECK(!pDelWpad(0x80) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteWpadCacheForNetworks(0x80)");

    char f1[MAX_PATH] = { 0 }, f2[MAX_PATH] = { 0 };
    FILETIME ft0 = { 0, 0 };
    if (CreateUrlCacheEntryA("http://wpad/wpad.dat", 4, "dat", f1, 0))
        CommitUrlCacheEntryA("http://wpad/wpad.dat", f1, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, "dat", NULL);
    if (CreateUrlCacheEntryA("http://keep432.invalid/item", 4, "txt", f2, 0))
        CommitUrlCacheEntryA("http://keep432.invalid/item", f2, ft0, ft0, NORMAL_CACHE_ENTRY, NULL, 0, "txt", NULL);

    CHECK(pDelWpad(1), "DeleteWpadCacheForNetworks(1)");
    DWORD info_sz = 0;
    CHECK(!GetUrlCacheEntryInfoA("http://wpad/wpad.dat", NULL, &info_sz) && GetLastError() == ERROR_FILE_NOT_FOUND, "wpad entry deleted");
    info_sz = 0;
    CHECK(!GetUrlCacheEntryInfoA("http://keep432.invalid/item", NULL, &info_sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "non-wpad entry kept");

    if (hw) {
        MSG msg;
        BOOL got_notif = PeekMessageW(&msg, hw, WM_APP + 7, WM_APP + 7, PM_REMOVE);
        CHECK(got_notif, "RegisterUrlCacheNotification received post");
        CHECK(pRegNotif(hw, WM_APP + 7, 0, 0, 0, 0) == 0, "RegisterUrlCacheNotification unregister");
        DestroyWindow(hw);
    }

    CHECK(pDelIE3(NULL, NULL, NULL, 0) == 0, "DeleteIE3Cache");
    info_sz = 0;
    CHECK(!GetUrlCacheEntryInfoA("http://keep432.invalid/item", NULL, &info_sz) && GetLastError() == ERROR_FILE_NOT_FOUND, "DeleteIE3Cache purged normal entry");
    CHECK(pRunOnce(NULL, NULL, NULL, 0) == 0, "RunOnceUrlCache");

    HMODULE hmsw = LoadLibraryA("mswsock.dll");
    CHECK(hmsw != NULL, "LoadLibrary mswsock");
    if (hmsw) {
        DWORD (WINAPI *pMig)(DWORD *, DWORD, DWORD) = (DWORD (WINAPI *)(DWORD *, DWORD, DWORD))GetProcAddress(hmsw, "MigrateWinsockConfiguration");
        void  (WINAPI *pSvc)(DWORD, LPWSTR *) = (void (WINAPI *)(DWORD, LPWSTR *))GetProcAddress(hmsw, "ServiceMain");
        CHECK(pMig && pSvc, "mswsock exports present");
        if (pMig) {
            DWORD ctx = 0x12345678u;
            CHECK(pMig(&ctx, 0, 0) == 0 && ctx == 0, "MigrateWinsockConfiguration valid ptr");
            CHECK(pMig(NULL, 0, 0) == 0, "MigrateWinsockConfiguration NULL 0,0");
            CHECK(pMig(NULL, 1, 0) == ERROR_INVALID_PARAMETER, "MigrateWinsockConfiguration NULL r1!=0");
        }
        if (pSvc) {
            LPWSTR argv[1] = { (LPWSTR)L"WsdService" };
            pSvc(0, NULL);
            pSvc(1, argv);
        }
        FreeLibrary(hmsw);
    }
    HMODULE hdhcp = LoadLibraryA("dhcpcsvc.dll");
    CHECK(hdhcp != NULL, "LoadLibrary dhcpcsvc");
    if (hdhcp) {
        void (WINAPI *pSvc)(DWORD, LPWSTR *) = (void (WINAPI *)(DWORD, LPWSTR *))GetProcAddress(hdhcp, "ServiceMain");
        CHECK(pSvc != NULL, "dhcpcsvc ServiceMain present");
        if (pSvc) {
            LPWSTR argv[1] = { (LPWSTR)L"Dhcp" };
            pSvc(0, NULL);
            pSvc(1, argv);
        }
        FreeLibrary(hdhcp);
    }
}

/* Topic 454 H5: InternetCloseHandle must abort a hung FTP InternetReadFile immediately (not wait for SO_RCVTIMEO) */
struct HangFtpSrv {
    SOCKET ls;
    WORD port;
    HANDLE stop_ev;
};
static DWORD WINAPI hang_ftp_srv_thread(LPVOID param)
{
    struct HangFtpSrv *st = (struct HangFtpSrv *)param;
    SOCKET cs = accept(st->ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;
    SOCKET dls = INVALID_SOCKET, ds = INVALID_SOCKET;
    const char *greet = "220 HangFTP ready\r\n";
    send(cs, greet, (int)strlen(greet), 0);
    char line[512];
    int pos = 0;
    for (;;) {
        char ch;
        int r = recv(cs, &ch, 1, 0);
        if (r <= 0) break;
        if (pos < (int)sizeof line - 1) line[pos++] = ch;
        if (ch != '\n') continue;
        line[pos] = 0;
        pos = 0;
        if (!strncmp(line, "USER ", 5)) send(cs, "331 OK\r\n", 8, 0);
        else if (!strncmp(line, "PASS ", 5)) send(cs, "230 Logged in\r\n", 15, 0);
        else if (!strncmp(line, "PWD", 3)) send(cs, "257 \"/\" is cwd\r\n", 16, 0);
        else if (!strncmp(line, "TYPE ", 5)) send(cs, "200 Type set\r\n", 14, 0);
        else if (!strncmp(line, "SIZE ", 5)) send(cs, "213 1024\r\n", 10, 0);
        else if (!strncmp(line, "PASV", 4)) {
            dls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in da; memset(&da, 0, sizeof da);
            da.sin_family = AF_INET; da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bind(dls, (struct sockaddr *)&da, sizeof da);
            listen(dls, 1);
            int dl = sizeof da; getsockname(dls, (struct sockaddr *)&da, &dl);
            WORD dp = ntohs(da.sin_port);
            char resp[128];
            snprintf(resp, sizeof resp, "227 Entering Passive Mode (127,0,0,1,%u,%u)\r\n", dp >> 8, dp & 255);
            send(cs, resp, (int)strlen(resp), 0);
        } else if (!strncmp(line, "RETR ", 5)) {
            send(cs, "150 Opening data\r\n", 18, 0);
            if (dls != INVALID_SOCKET) ds = accept(dls, NULL, NULL);
            /* Deliberately hold data socket open without sending bytes until stop_ev */
            WaitForSingleObject(st->stop_ev, 10000);
            break;
        } else if (!strncmp(line, "LIST", 4)) {
            send(cs, "150 Opening list\r\n", 18, 0);
            if (dls != INVALID_SOCKET) {
                ds = accept(dls, NULL, NULL);
                /* Send one partial listing line, then stall until stop_ev so close aborts mid-LIST */
                const char *partial = "-rw-r--r-- 1 u g 10 Jan 01 12:00 partial.txt\r\n";
                send(ds, partial, (int)strlen(partial), 0);
            }
            WaitForSingleObject(st->stop_ev, 10000);
            break;
        } else if (!strncmp(line, "QUIT", 4)) {
            send(cs, "221 Bye\r\n", 9, 0);
            break;
        } else {
            send(cs, "200 OK\r\n", 8, 0);
        }
    }
    if (ds != INVALID_SOCKET) closesocket(ds);
    if (dls != INVALID_SOCKET) closesocket(dls);
    closesocket(cs);
    return 0;
}
struct HangReadArg { HINTERNET fr; DWORD got; BOOL ok; };
static DWORD WINAPI hang_read_thread(LPVOID p)
{
    struct HangReadArg *a = (struct HangReadArg *)p;
    char buf[64];
    a->ok = InternetReadFile(a->fr, buf, sizeof buf, &a->got);
    return 0;
}
struct HangFindArg { HINTERNET fc; HINTERNET res; DWORD err; };
static DWORD WINAPI hang_find_thread(LPVOID p)
{
    struct HangFindArg *a = (struct HangFindArg *)p;
    WIN32_FIND_DATAA fd; memset(&fd, 0, sizeof fd);
    a->res = FtpFindFirstFileA(a->fc, "*", &fd, 0, 0);
    a->err = GetLastError();
    return 0;
}
static void test_ftp_close_unblocks_read_454(HINTERNET s)
{
    struct HangFtpSrv st;
    memset(&st, 0, sizeof st);
    st.ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(st.ls != INVALID_SOCKET, "454-H5: hang ftp listen socket");
    if (st.ls == INVALID_SOCKET) return;
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(st.ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(st.ls, 4) == 0, "454-H5: hang ftp bind/listen");
    int sl = sizeof sa; getsockname(st.ls, (struct sockaddr *)&sa, &sl);
    st.port = ntohs(sa.sin_port);
    st.stop_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE sth = CreateThread(NULL, 0, hang_ftp_srv_thread, &st, 0, NULL);

    DWORD rcv_to = 15000;
    InternetSetOptionA(s, INTERNET_OPTION_RECEIVE_TIMEOUT, &rcv_to, sizeof rcv_to);
    HINTERNET fc = InternetConnectA(s, "127.0.0.1", st.port, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
    CHECK(fc != NULL, "454-H5: InternetConnectA hang ftp");
    if (fc) {
        HINTERNET fr = FtpOpenFileA(fc, "hang.bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
        CHECK(fr != NULL, "454-H5: FtpOpenFileA hang.bin");
        if (fr) {
            struct HangReadArg arg = { fr, 99, TRUE };
            HANDLE rth = CreateThread(NULL, 0, hang_read_thread, &arg, 0, NULL);
            Sleep(120);
            DWORD t0 = GetTickCount();
            CHECK(InternetCloseHandle(fr), "454-H5: InternetCloseHandle(fr) during hung read");
            DWORD wait_rc = WaitForSingleObject(rth, 3000);
            DWORD el = GetTickCount() - t0;
            CHECK(wait_rc == WAIT_OBJECT_0 && el < 2000 && !arg.ok,
                  "454-H5: hung FTP read unblocked promptly on close (rc=%lu, el=%lu ms, ok=%d)", (unsigned long)wait_rc, (unsigned long)el, arg.ok);
            CloseHandle(rth);
        }
        InternetCloseHandle(fc);
    }
    SetEvent(st.stop_ev);
    if (sth) { WaitForSingleObject(sth, 3000); CloseHandle(sth); }

    /* Round 1 M2: closing FTP connect mid-LIST (even after partial lines) must fail with ERROR_FTP_DROPPED */
    ResetEvent(st.stop_ev);
    sth = CreateThread(NULL, 0, hang_ftp_srv_thread, &st, 0, NULL);
    HINTERNET fc2 = InternetConnectA(s, "127.0.0.1", st.port, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
    CHECK(fc2 != NULL, "454-M2: InternetConnectA hang LIST");
    if (fc2) {
        struct HangFindArg farg = { fc2, (HINTERNET)(ULONG_PTR)1, 0 };
        HANDLE fth = CreateThread(NULL, 0, hang_find_thread, &farg, 0, NULL);
        Sleep(150);
        DWORD t0 = GetTickCount();
        CHECK(InternetCloseHandle(fc2), "454-M2: InternetCloseHandle(fc2) during hung LIST");
        DWORD wait_rc = WaitForSingleObject(fth, 3000);
        DWORD el = GetTickCount() - t0;
        CHECK(wait_rc == WAIT_OBJECT_0 && el < 2000 && farg.res == NULL && farg.err == ERROR_FTP_DROPPED,
              "454-M2: aborted FtpFindFirstFile returns NULL + ERROR_FTP_DROPPED (rc=%lu, el=%lu ms, res=%p, err=%lu)",
              (unsigned long)wait_rc, (unsigned long)el, farg.res, (unsigned long)farg.err);
        if (farg.res) InternetCloseHandle(farg.res);
        CloseHandle(fth);
    }
    SetEvent(st.stop_ev);
    if (sth) { WaitForSingleObject(sth, 3000); CloseHandle(sth); }
    CloseHandle(st.stop_ev);
    closesocket(st.ls);
}

/* ---- Topic 566: the legacy/internal wininet exports of docs/missing/p1-5-network.md ---- */
static void legacy_566_tests(HINTERNET s)
{
    HMODULE wi = GetModuleHandleA("wininet.dll");
    BOOL (WINAPI *pGetHdr)(DWORD, DWORD *) = (void *)GetProcAddress(wi, "GetUrlCacheHeaderData");
    BOOL (WINAPI *pSetHdr)(DWORD, DWORD) = (void *)GetProcAddress(wi, "SetUrlCacheHeaderData");
    BOOL (WINAPI *pIncHdr)(DWORD, DWORD *) = (void *)GetProcAddress(wi, "IncrementUrlCacheHeaderData");
    BOOL (WINAPI *pWriteExA)(HINTERNET, INTERNET_BUFFERSA *, DWORD, DWORD_PTR) = (void *)GetProcAddress(wi, "InternetWriteFileExA");
    BOOL (WINAPI *pWriteExW)(HINTERNET, INTERNET_BUFFERSW *, DWORD, DWORD_PTR) = (void *)GetProcAddress(wi, "InternetWriteFileExW");
    BOOL (WINAPI *pAlgA)(DWORD, char *, DWORD *, DWORD) = (void *)GetProcAddress(wi, "InternetAlgIdToStringA");
    BOOL (WINAPI *pAlgW)(DWORD, WCHAR *, DWORD *, DWORD) = (void *)GetProcAddress(wi, "InternetAlgIdToStringW");
    BOOL (WINAPI *pProtA)(DWORD, char *, DWORD *, DWORD) = (void *)GetProcAddress(wi, "InternetSecurityProtocolToStringA");
    BOOL (WINAPI *pProtW)(DWORD, WCHAR *, DWORD *, DWORD) = (void *)GetProcAddress(wi, "InternetSecurityProtocolToStringW");
    BOOL (WINAPI *pDav)(const char *, const char *, BOOL *, HWND, void *) = (void *)GetProcAddress(wi, "HttpCheckDavCompliance");
    DWORD (WINAPI *pShowSec)(HWND, void *) = (void *)GetProcAddress(wi, "ShowSecurityInfo");
    BOOL (WINAPI *pShowCert)(HWND, void *) = (void *)GetProcAddress(wi, "ShowCertificate");
    BOOL (WINAPI *pZones)(void) = (void *)GetProcAddress(wi, "UrlZonesDetach");
    BOOL (WINAPI *pNexus)(void) = (void *)GetProcAddress(wi, "ForceNexusLookup");
    BOOL (WINAPI *pNexusEx)(BOOL, WCHAR *, DWORD *, WCHAR *, DWORD *) = (void *)GetProcAddress(wi, "ForceNexusLookupExW");
    BOOL (WINAPI *pDialCb)(DWORD, const void *) = (void *)GetProcAddress(wi, "InternetAutodialCallback");
    BOOL (WINAPI *pFortezza)(DWORD, HWND, DWORD_PTR) = (void *)GetProcAddress(wi, "InternetFortezzaCommand");
    BOOL (WINAPI *pCertUrl)(const char *, char *, DWORD) = (void *)GetProcAddress(wi, "InternetGetCertByURL");
    BOOL (WINAPI *pCertUrlA)(const char *, char *, DWORD) = (void *)GetProcAddress(wi, "InternetGetCertByURLA");
    BOOL (WINAPI *pCachePath)(const char *) = (void *)GetProcAddress(wi, "UpdateUrlCacheContentPath");
    CHECK(pGetHdr && pSetHdr && pIncHdr && pWriteExA && pWriteExW && pAlgA && pAlgW && pProtA && pProtW && pDav && pShowSec && pShowCert
          && pZones && pNexus && pNexusEx && pDialCb && pFortezza && pCertUrl && pCertUrlA && pCachePath
          && GetProcAddress(wi, "FtpGetFileEx") && GetProcAddress(wi, "FtpPutFileEx"), "566 exports present");
    if (!pGetHdr || !pSetHdr || !pIncHdr || !pWriteExA || !pWriteExW || !pAlgA || !pAlgW || !pProtA || !pProtW || !pDav || !pShowSec || !pShowCert
        || !pZones || !pNexus || !pNexusEx || !pDialCb || !pFortezza || !pCertUrl || !pCertUrlA || !pCachePath) return;

    /* cache header slots: set, get, shared with Increment; 32 slots */
    DWORD v = 0;
    CHECK(pSetHdr(31, 0x566) && pGetHdr(31, &v) && v == 0x566, "header data set/get %lx", v);
    CHECK(pIncHdr(31, &v) && v == 0x567 && pGetHdr(31, &v) && v == 0x567, "header data shared with Increment %lx", v);
    CHECK(pSetHdr(31, 0) && pSetHdr(0, 0) , "header data reset");
    SetLastError(0);
    CHECK(!pSetHdr(32, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "SetUrlCacheHeaderData index 32");
    SetLastError(0);
    CHECK(!pGetHdr(32, &v) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUrlCacheHeaderData index 32");
    SetLastError(0);
    CHECK(!pGetHdr(0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUrlCacheHeaderData NULL");
    CHECK(!pGetHdr(0, (DWORD *)(ULONG_PTR)16) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUrlCacheHeaderData bad pointer");

    /* InternetWriteFileEx: a PUT body in two pieces, one per charset form */
    char buf[256];
    HINTERNET c = InternetConnectA(s, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET r = HttpOpenRequestA(c, "PUT", "/echo", NULL, NULL, NULL, 0, 0);
    INTERNET_BUFFERSA ib = { sizeof ib };
    ib.dwBufferTotal = 10;
    CHECK(HttpSendRequestExA(r, &ib, NULL, 0, 0), "566 HttpSendRequestEx");
    INTERNET_BUFFERSA wa = { sizeof wa };
    wa.lpvBuffer = (void *)"abcde"; wa.dwBufferLength = 5;
    INTERNET_BUFFERSW ww = { sizeof ww };
    ww.lpvBuffer = (void *)"fghij"; ww.dwBufferLength = 5;
    CHECK(pWriteExA(r, &wa, 0, 0), "InternetWriteFileExA");
    CHECK(pWriteExW(r, &ww, 0, 0), "InternetWriteFileExW");
    SetLastError(0);
    wa.dwStructSize--;
    CHECK(!pWriteExA(r, &wa, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetWriteFileExA wrong dwStructSize");
    wa.dwStructSize++;
    SetLastError(0);
    CHECK(!pWriteExA(r, NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetWriteFileExA NULL buffers");
    wa.lpvBuffer = (void *)(ULONG_PTR)16;
    SetLastError(0);
    CHECK(!pWriteExA(r, &wa, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetWriteFileExA bad data pointer");
    CHECK(HttpEndRequestA(r, NULL, 0, 0), "566 HttpEndRequest");
    CHECK(read_all(r, buf, sizeof buf) == 10 && !strcmp(buf, "abcdefghij"), "InternetWriteFileEx body '%s'", buf);
    InternetCloseHandle(r);
    wa.lpvBuffer = (void *)"abcde";
    SetLastError(0);
    CHECK(!pWriteExA((HINTERNET)(ULONG_PTR)0x566566, &wa, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE, "InternetWriteFileExA bad handle");
    InternetCloseHandle(c);

    /* names of algorithms and protocols: exact fit, one short, size query, unknown ids */
    DWORD n = sizeof buf;
    WCHAR wbuf[64];
    CHECK(pAlgA(CALG_RC4, buf, &n, 0) && !strcmp(buf, "RC4") && n == 3, "AlgId RC4 '%s' %lu", buf, n);
    n = 4; memset(buf, 'x', 8);
    CHECK(pAlgA(CALG_MD5, buf, &n, 0) && !strcmp(buf, "MD5") && n == 3 && buf[4] == 'x', "AlgId exact fit");
    n = 3; buf[0] = 'x'; SetLastError(0);
    CHECK(!pAlgA(CALG_MD5, buf, &n, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 4 && buf[0] == 'x', "AlgId one short %lu", n);
    n = 0; SetLastError(0);
    CHECK(!pAlgA(CALG_3DES, NULL, &n, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == sizeof "Triple DES", "AlgId size query %lu", n);
    n = 64;
    CHECK(pAlgW(CALG_RSA_KEYX, wbuf, &n, 0) && !lstrcmpW(wbuf, L"RSA") && n == 3, "AlgIdW RSA");
    n = sizeof buf; SetLastError(0);
    CHECK(!pAlgA(0x12345, buf, &n, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "AlgId unknown");
    SetLastError(0);
    CHECK(!pAlgA(CALG_RC4, buf, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "AlgId NULL length");
    n = sizeof buf; SetLastError(0);
    CHECK(!pAlgA(CALG_RC4, buf, &n, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "AlgId reserved");
    n = 64; SetLastError(0);
    CHECK(!pAlgW(CALG_RC4, (WCHAR *)(ULONG_PTR)16, &n, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "AlgIdW bad buffer");
    n = sizeof buf;
    CHECK(pProtA(0x800 /* SP_PROT_TLS1_2_CLIENT */, buf, &n, 0) && !strcmp(buf, "TLS 1.2") && n == 7, "Protocol TLS 1.2 '%s'", buf);
    n = sizeof buf;
    CHECK(pProtA(0x30 /* SSL3 client+server */, buf, &n, 0) && !strcmp(buf, "SSL 3.0"), "Protocol SSL 3.0 '%s'", buf);
    n = 64;
    CHECK(pProtW(0x80, wbuf, &n, 0) && !lstrcmpW(wbuf, L"TLS 1.0") && n == 7, "ProtocolW TLS 1.0");
    n = 7; SetLastError(0);
    CHECK(!pProtW(0x80, wbuf, &n, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 8, "ProtocolW one short %lu", n);
    n = sizeof buf; SetLastError(0);
    CHECK(!pProtA(0x880 /* two versions */, buf, &n, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "Protocol mix");
    n = sizeof buf; SetLastError(0);
    CHECK(!pProtA(0, buf, &n, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "Protocol 0");

    /* HttpCheckDavCompliance against the test server's OPTIONS */
    char url[128];
    BOOL found = -1;
    snprintf(url, sizeof url, "%sdav", base);
    CHECK(pDav(url, "1", &found, NULL, NULL) && found == TRUE, "DAV class 1 found %d", found);
    found = -1;
    CHECK(pDav(url, "2", &found, NULL, NULL) && found == TRUE, "DAV class 2 found %d", found);
    found = -1;
    CHECK(pDav(url, "3", &found, NULL, NULL) && found == FALSE, "DAV class 3 absent %d", found);
    found = -1;
    snprintf(url, sizeof url, "%sdavlong", base);
    CHECK(pDav(url, "3", &found, NULL, NULL) && found == TRUE, "DAV class at the end of a 1500-byte header %d", found);
    found = -1;
    CHECK(pDav(url, "2", &found, NULL, NULL) && found == FALSE, "DAV long header, class absent %d", found);
    found = -1; SetLastError(0);
    snprintf(url, sizeof url, "%sdav401", base);
    CHECK(!pDav(url, "1", &found, NULL, NULL) && found == FALSE && GetLastError() == ERROR_INTERNET_INCORRECT_PASSWORD, "DAV 401 %lu", GetLastError());
    found = -1; SetLastError(0);
    snprintf(url, sizeof url, "%sdav407", base);
    CHECK(!pDav(url, "1", &found, NULL, NULL) && found == FALSE && GetLastError() == ERROR_INTERNET_INCORRECT_PASSWORD, "DAV 407 %lu", GetLastError());
    found = -1;
    snprintf(url, sizeof url, "%secho", base);
    CHECK(pDav(url, "1", &found, NULL, NULL) && found == FALSE, "no DAV header %d", found);
    found = -1; SetLastError(0);
    CHECK(!pDav("http://127.0.0.1:1/dav", "1", &found, NULL, NULL) && found == FALSE && GetLastError() != 0, "DAV unreachable server");
    SetLastError(0);
    CHECK(!pDav("nonsense", "1", &found, NULL, NULL) && GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "DAV bad URL");
    SetLastError(0);
    CHECK(!pDav(NULL, "1", &found, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DAV NULL url");
    SetLastError(0);
    CHECK(!pDav(url, NULL, &found, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DAV NULL token");
    SetLastError(0);
    CHECK(!pDav(url, "1", NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DAV NULL result");

    /* certificate dialogs (no UI in the test): argument checks */
    struct { DWORD size; void *cert; void *chain; DWORD rest[16]; } si = { sizeof si, &si };
    CHECK(pShowSec(NULL, &si) == ERROR_SUCCESS, "ShowSecurityInfo");
    CHECK(pShowSec(NULL, NULL) == ERROR_INVALID_PARAMETER, "ShowSecurityInfo NULL");
    si.cert = NULL;
    CHECK(pShowSec(NULL, &si) == ERROR_INVALID_PARAMETER, "ShowSecurityInfo no certificate");
    si.cert = &si; si.size = 2;
    CHECK(pShowSec(NULL, &si) == ERROR_INVALID_PARAMETER, "ShowSecurityInfo short dwSize");
    CHECK(pShowCert(NULL, &si), "ShowCertificate");
    SetLastError(0);
    CHECK(!pShowCert(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "ShowCertificate NULL");
    CHECK(pZones(), "UrlZonesDetach");

    /* features Titania does not have: honest failure, arguments checked first */
    DWORD l1 = 8, l2 = 8;
    WCHAR w1[8], w2[8];
    SetLastError(0);
    CHECK(!pNexus() && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "ForceNexusLookup");
    SetLastError(0);
    CHECK(!pNexusEx(TRUE, w1, &l1, w2, &l2) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "ForceNexusLookupExW");
    SetLastError(0);
    CHECK(!pNexusEx(TRUE, w1, (DWORD *)(ULONG_PTR)16, w2, &l2) && GetLastError() == ERROR_INVALID_PARAMETER, "ForceNexusLookupExW bad length pointer");
    SetLastError(99);
    CHECK(pDialCb(0, NULL) && GetLastError() == 0, "InternetAutodialCallback");
    SetLastError(0);
    CHECK(!pFortezza(1, NULL, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "InternetFortezzaCommand logon");
    SetLastError(0);
    CHECK(!pFortezza(0, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetFortezzaCommand bad command");
    SetLastError(0);
    CHECK(!pCertUrl(base, buf, sizeof buf) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "InternetGetCertByURL");
    SetLastError(0);
    CHECK(!pCertUrlA(NULL, buf, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetGetCertByURLA NULL url");
    SetLastError(0);
    CHECK(!pCertUrlA(base, NULL, 16) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetGetCertByURLA NULL buffer");
    SetLastError(0);
    CHECK(!pCachePath("C:\\newcache") && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "UpdateUrlCacheContentPath");
    SetLastError(0);
    CHECK(!pCachePath(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "UpdateUrlCacheContentPath NULL");
}


/* Wave 828: Windows contracts behind the Wine wininet conformance fixes (no network needed). */
static void conf_828_tests(HINTERNET s)
{
    char buf[256];
    DWORD len, v;
    BOOL ok;

    /* InternetGetCookieEx filters by cookie name; InternetGetCookie ignores it (Win11 26100) */
    CHECK(InternetSetCookieA("http://c828.test/", NULL, "p=1") && InternetSetCookieA("http://c828.test/", NULL, "q=2"), "set p, q");
    len = sizeof buf;
    CHECK(InternetGetCookieExA("http://c828.test/", "p", buf, &len, 0, NULL) && !strcmp(buf, "p=1") && len == 4, "Ex name picks '%s'", buf);
    len = sizeof buf;
    SetLastError(0xdead);
    CHECK(!InternetGetCookieExA("http://c828.test/", "zz", buf, &len, 0, NULL) && GetLastError() == ERROR_NO_MORE_ITEMS && !len, "Ex no such name");
    len = sizeof buf;
    CHECK(InternetGetCookieA("http://c828.test/", "p", buf, &len) && strstr(buf, "p=1") && strstr(buf, "q=2"), "GetCookie ignores name '%s'", buf);
    SetLastError(0xdead);
    CHECK(!InternetSetCookieA("http://c828.test/", NULL, "h=1; httponly") && GetLastError() == ERROR_INVALID_OPERATION, "httponly without flag");
    CHECK(InternetSetCookieExA("http://c828.test/", NULL, "h=1; httponly", INTERNET_COOKIE_HTTPONLY, 0) == COOKIE_STATE_ACCEPT, "httponly with flag");
    len = sizeof buf;
    CHECK(InternetGetCookieA("http://c828.test/", NULL, buf, &len) && !strstr(buf, "h=1"), "httponly hidden '%s'", buf);
    len = sizeof buf;
    CHECK(InternetGetCookieExA("http://c828.test/", NULL, buf, &len, INTERNET_COOKIE_HTTPONLY, NULL) && strstr(buf, "h=1"), "httponly shown '%s'", buf);
    SetLastError(0xdead);
    CHECK(!InternetSetCookieA("http://c828.test/", NULL, "d=1; domain=other.test") && GetLastError() == ERROR_INVALID_PARAMETER, "foreign domain");
    SetLastError(0xdead);
    CHECK(!InternetSetCookieA("http://c828.test/", "n", NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL data");
    len = sizeof buf;
    SetLastError(0xdead);
    CHECK(!InternetGetCookieA("http://none828.test/", NULL, buf, &len) && GetLastError() == ERROR_NO_MORE_ITEMS && !len, "no cookies len %lu", len);

    /* HTTP dates: lenient parsing, asctime order, failure still TRUE */
    SYSTEMTIME st;
    CHECK(InternetTimeToSystemTimeA("Fri, 07 Jan 2005 12:06:35 GMT", &st, 0) && st.wYear == 2005 && st.wMonth == 1 && st.wDay == 7 && st.wHour == 12 && st.wDayOfWeek == 5, "rfc1123");
    CHECK(InternetTimeToSystemTimeA(" fri jan 7 12 06 35 2005", &st, 0) && st.wYear == 2005 && st.wDay == 7 && st.wSecond == 35, "asctime %u-%u", st.wYear, st.wDay);
    SetLastError(0xdead);
    CHECK(!InternetTimeToSystemTimeA("garbage", &st, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "garbage fails with ERROR_INVALID_PARAMETER");
    SetLastError(0xdead);
    CHECK(!InternetTimeFromSystemTimeA(&st, 1, buf, sizeof buf) && GetLastError() == ERROR_INVALID_PARAMETER, "rfc 1");
    SetLastError(0xdead);
    CHECK(!InternetTimeFromSystemTimeA(&st, INTERNET_RFC1123_FORMAT, buf, 29) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "size 29");

    /* global options: per-server connection limit, error mask, policy, timeouts inherited by children */
    len = sizeof v;
    CHECK(InternetQueryOptionA(NULL, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &v, &len) && v, "max conns %lu", v);
    DWORD old = v, zero = 0, five = 5;
    SetLastError(0xdead);
    CHECK(!InternetSetOptionA(NULL, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &zero, 4) && GetLastError() == ERROR_BAD_ARGUMENTS, "max conns 0");
    SetLastError(0xdead);
    CHECK(!InternetSetOptionA(NULL, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &five, 3) && GetLastError() == ERROR_INTERNET_BAD_OPTION_LENGTH, "max conns len 3");
    SetLastError(0xdead);
    CHECK(!InternetSetOptionA(s, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &five, 4) && GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "max conns on handle");
    len = sizeof v;
    CHECK(InternetSetOptionA(NULL, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &five, 4) && InternetQueryOptionA(NULL, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &v, &len) && v == 5, "max conns 5: %lu", v);
    InternetSetOptionA(NULL, INTERNET_OPTION_MAX_CONNS_PER_SERVER, &old, 4);
    SetLastError(0xdead);
    CHECK(!InternetSetOptionA(NULL, INTERNET_OPTION_ERROR_MASK, &zero, 4) && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "error mask NULL");
    v = 0x10;
    SetLastError(0xdead);
    CHECK(!InternetSetOptionA(s, INTERNET_OPTION_ERROR_MASK, &v, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "error mask bits");
    len = sizeof buf;
    SetLastError(0xdead);
    CHECK(!InternetQueryOptionA(s, INTERNET_OPTION_POLICY, buf, &len) && GetLastError() == ERROR_INVALID_PARAMETER, "policy");
    len = sizeof buf;
    SetLastError(0xdead);
    CHECK(!InternetQueryOptionA(NULL, INTERNET_OPTION_POLICY, buf, &len) && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "policy NULL");
    HINTERNET ss = InternetOpenA("t828", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    v = 1234;
    SetLastError(0xdead);
    CHECK(!InternetSetOptionA(ss, INTERNET_OPTION_RECEIVE_TIMEOUT, &v, 2) && GetLastError() == ERROR_INTERNET_BAD_OPTION_LENGTH, "timeout len 2");
    CHECK(InternetSetOptionA(ss, INTERNET_OPTION_RECEIVE_TIMEOUT, &v, 4), "set timeout");
    HINTERNET cc = InternetConnectA(ss, "c828.test", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    v = 0; len = sizeof v;
    CHECK(cc && InternetQueryOptionA(cc, INTERNET_OPTION_RECEIVE_TIMEOUT, &v, &len) && v == 1234, "inherited timeout %lu", v);
    InternetCloseHandle(cc);

    /* InternetCrackUrl: absent parts are NULL (pointer mode); file drive URLs become DOS paths (buffer mode) */
    URL_COMPONENTSA uc = { sizeof uc };
    uc.dwUserNameLength = uc.dwPasswordLength = uc.dwExtraInfoLength = uc.dwHostNameLength = 1;
    CHECK(InternetCrackUrlA("http://host828/p", 0, 0, &uc) && !uc.lpszUserName && !uc.lpszPassword && !uc.lpszExtraInfo && uc.dwHostNameLength == 7,
          "absent parts user %p extra %p", uc.lpszUserName, uc.lpszExtraInfo);
    char path[64];
    URL_COMPONENTSA fc = { sizeof fc };
    fc.lpszUrlPath = path; fc.dwUrlPathLength = sizeof path;
    fc.dwHostNameLength = 1;
    CHECK(InternetCrackUrlA("file:///C:/dir%20x/f.txt", 0, 0, &fc) && !strcmp(path, "C:\\dir x\\f.txt") && !fc.lpszHostName,
          "file drive path '%s'", path);

    /* InternetOpenUrl: unknown scheme vs malformed URL */
    SetLastError(0xdead);
    ok = InternetOpenUrlA(ss, "nosuchscheme", NULL, 0, 0, 0) != NULL;
    CHECK(!ok && GetLastError() == ERROR_INTERNET_UNRECOGNIZED_SCHEME, "no scheme");
    InternetCloseHandle(ss);
}

/* the secure-server cache: InternetGetSecurityInfoByURL / InternetShowSecurityInfoByURL know a host only after a
 * TLS handshake with it in this process (bug: any https:// URL answered "secure" with no chain; Show* returned FALSE
 * without an error). InternetQueryFortezzaStatus, ParseX509EncodedCertificateForListBoxEntry and LoadUrlCacheContent
 * (stubs that failed with ERROR_CALL_NOT_IMPLEMENTED). tls_port: tests/http_server.py --tls, 0 skips the TLS part. */
static const BYTE list_entry_der[] = {   /* self-signed, O=Titania, CN=Titania List Entry */
    0x30, 0x82, 0x01, 0x94, 0x30, 0x82, 0x01, 0x3a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x56,
    0x97, 0xcf, 0xf5, 0x46, 0x4f, 0x69, 0x92, 0x4f, 0x3e, 0xb3, 0xfa, 0x26, 0x01, 0x2c, 0xcd, 0xd6,
    0xd5, 0xe0, 0x64, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x2f, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x54, 0x69, 0x74, 0x61,
    0x6e, 0x69, 0x61, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x12, 0x54, 0x69,
    0x74, 0x61, 0x6e, 0x69, 0x61, 0x20, 0x4c, 0x69, 0x73, 0x74, 0x20, 0x45, 0x6e, 0x74, 0x72, 0x79,
    0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x31, 0x36, 0x32, 0x32, 0x33, 0x30, 0x34, 0x35,
    0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x31, 0x31, 0x32, 0x32, 0x32, 0x32, 0x33, 0x30, 0x34,
    0x35, 0x5a, 0x30, 0x2f, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x54,
    0x69, 0x74, 0x61, 0x6e, 0x69, 0x61, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x12, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69, 0x61, 0x20, 0x4c, 0x69, 0x73, 0x74, 0x20, 0x45, 0x6e,
    0x74, 0x72, 0x79, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xfb, 0x34,
    0x53, 0xda, 0x6e, 0xc4, 0x56, 0x58, 0x2f, 0xe6, 0x00, 0x28, 0x13, 0xc4, 0xd3, 0x80, 0x28, 0x59,
    0xaa, 0x34, 0xf6, 0xc7, 0x1c, 0xbd, 0x96, 0xe6, 0x28, 0x0f, 0xe2, 0x04, 0x13, 0x56, 0x5e, 0xdd,
    0x7f, 0x21, 0xcb, 0x21, 0xfe, 0xa3, 0x5e, 0x70, 0x95, 0x81, 0x04, 0x66, 0x0f, 0xa7, 0xb2, 0xef,
    0x10, 0x4c, 0x07, 0xa6, 0x73, 0x6b, 0xd0, 0xc8, 0x7c, 0x2c, 0xe1, 0xfc, 0x31, 0xa1, 0xa3, 0x32,
    0x30, 0x30, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xfd, 0xd9, 0x19,
    0x36, 0xac, 0x4a, 0x10, 0x71, 0x23, 0x11, 0x0f, 0x85, 0x8c, 0x5f, 0x7d, 0x9f, 0x55, 0xe7, 0x67,
    0x29, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01,
    0x01, 0xff, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48,
    0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xb3, 0x1b, 0x88, 0xf2, 0x85, 0x37, 0x13, 0xc7, 0x9b, 0x1d,
    0xcb, 0xd7, 0x04, 0xa3, 0x35, 0x57, 0x6c, 0x81, 0x56, 0x5c, 0x42, 0xb1, 0x3f, 0xe0, 0xb3, 0x9a,
    0x85, 0x81, 0xb1, 0x3b, 0x6a, 0xb5, 0x02, 0x20, 0x1b, 0xe1, 0xf7, 0xe6, 0x30, 0x26, 0x64, 0x1a,
    0xb2, 0x02, 0x77, 0xd6, 0xee, 0xe2, 0xc5, 0x36, 0x0a, 0x81, 0x8a, 0xce, 0xb1, 0x7a, 0x42, 0x34,
    0xad, 0x47, 0x86, 0x39, 0x32, 0xb9, 0x14, 0x0c
};
#define CERT_INVALID_CA 0x01000000   /* Windows' undocumented _SECURITY_FLAG_CERT_INVALID_CA, _CN */
#define CERT_INVALID_CN 0x02000000
static void sec_info_tests(int tls_port)
{
    HMODULE wi = GetModuleHandleA("wininet.dll");
    BOOL (WINAPI *pGetA)(LPSTR, PCCERT_CHAIN_CONTEXT *, DWORD *) = (void *)GetProcAddress(wi, "InternetGetSecurityInfoByURLA");
    BOOL (WINAPI *pGetW)(LPCWSTR, PCCERT_CHAIN_CONTEXT *, DWORD *) = (void *)GetProcAddress(wi, "InternetGetSecurityInfoByURLW");
    BOOL (WINAPI *pShowA)(LPSTR, HWND) = (void *)GetProcAddress(wi, "InternetShowSecurityInfoByURLA");
    BOOL (WINAPI *pShow)(LPSTR, HWND) = (void *)GetProcAddress(wi, "InternetShowSecurityInfoByURL");
    BOOL (WINAPI *pShowW)(LPWSTR, HWND) = (void *)GetProcAddress(wi, "InternetShowSecurityInfoByURLW");
    DWORD (WINAPI *pShowDer)(HWND, LPBYTE, DWORD) = (void *)GetProcAddress(wi, "ShowX509EncodedCertificate");
    BOOL (WINAPI *pFortezza)(DWORD *, DWORD_PTR) = (void *)GetProcAddress(wi, "InternetQueryFortezzaStatus");
    DWORD (WINAPI *pParse)(LPBYTE, DWORD, LPSTR, LPDWORD) = (void *)GetProcAddress(wi, "ParseX509EncodedCertificateForListBoxEntry");
    BOOL (WINAPI *pLoad)(void) = (void *)GetProcAddress(wi, "LoadUrlCacheContent");
    CHECK(pGetA && pGetW && pShowA && pShow && pShowW && pShowDer && pFortezza && pParse && pLoad, "security info exports");
    if (!pGetA || !pGetW || !pShowA || !pShow || !pShowW || !pShowDer || !pFortezza || !pParse || !pLoad) return;

    /* Fortezza: Win11 26100 legacy stub fails with ERROR_CALL_NOT_IMPLEMENTED without touching *status */
    DWORD st = 0xdead;
    SetLastError(0);
    CHECK(!pFortezza(&st, 0) && st == 0xdead && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "Fortezza status %#lx", st);
    SetLastError(0);
    CHECK(!pFortezza(NULL, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "Fortezza status NULL");

    CHECK(!pLoad(), "LoadUrlCacheContent -> FALSE");
    CHECK(!pLoad(), "LoadUrlCacheContent again -> FALSE");

    /* ParseX509EncodedCertificateForListBoxEntry: Win11 26100 returns ERROR_CALL_NOT_IMPLEMENTED (120) */
    BYTE *der = (BYTE *)list_entry_der;
    char name[64]; DWORD n = 0;
    BYTE junk[] = { 0x30, 0x03, 0x02, 0x01, 0x01 };
    SetLastError(0);
    CHECK(!CertCreateCertificateContext(X509_ASN_ENCODING, junk, sizeof junk), "junk is no certificate");
    DWORD junk_err = GetLastError();
    CHECK(pParse(der, sizeof list_entry_der, NULL, &n) == ERROR_CALL_NOT_IMPLEMENTED, "list entry -> 120");
    CHECK(pParse(junk, sizeof junk, name, &n) == ERROR_CALL_NOT_IMPLEMENTED, "list entry junk -> 120");
    CHECK(pParse(NULL, 0, NULL, &n) == ERROR_CALL_NOT_IMPLEMENTED, "list entry NULL -> 120");

    /* the certificate dialog over a DER certificate: an error code, 0 when shown */
    CHECK(pShowDer(NULL, der, sizeof list_entry_der) == ERROR_SUCCESS, "ShowX509EncodedCertificate");
    CHECK(pShowDer(NULL, junk, sizeof junk) == junk_err, "ShowX509EncodedCertificate junk");
    CHECK(pShowDer(NULL, NULL, 10) == ERROR_INVALID_PARAMETER, "ShowX509EncodedCertificate NULL");

    /* nothing cached for a host this process never talked TLS to; plain http never is */
    char url[96]; WCHAR wurl[96];
    snprintf(url, sizeof url, "https://127.0.0.1:%d/a", tls_port ? tls_port : 1);
    MultiByteToWideChar(CP_ACP, 0, url, -1, wurl, 96);
    PCCERT_CHAIN_CONTEXT chain = (void *)1; DWORD fl = 0xdead;
    SetLastError(0);
    CHECK(!pGetA(url, &chain, &fl) && GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "security info before any handshake");
    SetLastError(0);
    CHECK(!pGetA((char *)"http://127.0.0.1/", NULL, &fl) && GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "security info of http");
    SetLastError(0);
    CHECK(!pShowA(url, NULL) && GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "show security info before any handshake");
    SetLastError(0);
    CHECK(!pShowW(wurl, NULL) && GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "show security info W before any handshake");
    SetLastError(0);
    CHECK(!pGetA(url, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "security info without outputs");
    SetLastError(0);
    CHECK(!pGetA(NULL, NULL, &fl) && GetLastError() == ERROR_INVALID_PARAMETER, "security info NULL url");
    SetLastError(0);
    CHECK(!pShowA((char *)"", NULL) && GetLastError() == 0, "show security info empty url");
    SetLastError(0);
    CHECK(!pShowW((WCHAR *)L"", NULL) && GetLastError() == 0, "show security info W empty url");
    if (!tls_port) return;

    /* one HTTPS request each to 127.0.0.1 (in the certificate's names) and localhost (not): the test CA is in no store */
    HINTERNET s = InternetOpenA("TitaniaTest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    const char *hosts[] = { "127.0.0.1", "localhost" };
    for (int i = 0; i < 2; i++) {
        HINTERNET c = InternetConnectA(s, hosts[i], (INTERNET_PORT)tls_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET r = HttpOpenRequestA(c, "GET", "/hello", NULL, NULL, NULL,
                                       INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_IGNORE_CERT_CN_INVALID, 0);
        DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
        CHECK(r && InternetSetOptionA(r, INTERNET_OPTION_SECURITY_FLAGS, &sf, sizeof sf), "TLS request %s", hosts[i]);
        CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0), "TLS send %s", hosts[i]);
        InternetCloseHandle(r); InternetCloseHandle(c);
    }
    InternetCloseHandle(s);

    chain = NULL; fl = 0xdead;
    CHECK(pGetA(url, &chain, &fl) && chain, "security info after the handshake");
    CHECK(fl == CERT_INVALID_CA, "security flags %#lx", fl);   /* reported though the request ignored it */
    if (chain) {
        CHECK(chain->cChain == 1 && chain->rgpChain[0]->cElement == 2, "chain %lu", chain->cChain);
        if (chain->cChain && chain->rgpChain[0]->cElement) {
            PCCERT_CONTEXT leaf = chain->rgpChain[0]->rgpElement[0]->pCertContext;
            CHECK(CertGetNameStringA(leaf, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof name) && !strcmp(name, "titania-test"), "leaf '%s'", name);
            n = sizeof name;
            CHECK(pParse(leaf->pbCertEncoded, leaf->cbCertEncoded, name, &n) == ERROR_CALL_NOT_IMPLEMENTED, "leaf list entry -> 120");
        }
        CertFreeCertificateChain(chain);
    }
    /* by host and port: another path, an upper-case scheme, the W form, flags alone; not another port */
    fl = 0;
    CHECK(pGetW(wurl, NULL, &fl) && fl == CERT_INVALID_CA, "security info W %#lx", fl);
    snprintf(url, sizeof url, "HTTPS://127.0.0.1:%d/other?q", tls_port);
    CHECK(pGetA(url, NULL, &fl), "security info other path");
    SetLastError(0);
    CHECK(!pGetA((char *)"https://127.0.0.1/", NULL, &fl) && GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "security info other port");
    snprintf(url, sizeof url, "https://localhost:%d/", tls_port);
    fl = 0;
    CHECK(pGetA(url, NULL, &fl) && fl == (CERT_INVALID_CA | CERT_INVALID_CN), "localhost flags %#lx", fl);
    CHECK(pShowA(url, NULL) && pShow(url, NULL) && pShowW(wurl, NULL), "show security info");
    SetLastError(0);
    CHECK(!pGetA((char *)"https://titania-unknown.invalid/", NULL, &fl) && GetLastError() == ERROR_INTERNET_ITEM_NOT_FOUND, "other host");
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: wininet PORT\n"); return 2; }
    port = atoi(argv[1]);
    snprintf(base, sizeof base, "http://127.0.0.1:%d/", port);
    DWORD flags;
    InternetGetConnectedState(&flags, 0);
    HINTERNET s = InternetOpenA("TitaniaTest/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(s, "InternetOpen");
    sync_tests(s);
    misc_tests(s);
    url_cache_tests();
    url_cache_ext_tests();
    auth_cookie_dial_tests(s);
    ftp_tests(s);
    test_ftp_close_unblocks_read_454(s);
    gopher_tests(s);
    jsproxy_tests();
    hhctrl_tests();
    test_topic_432_stubs();
    legacy_566_tests(s);
    conf_828_tests(s);
    sec_info_tests(argc > 2 ? atoi(argv[2]) : 0);
    InternetCloseHandle(s);
    async_tests();
    crack_tests();
    if (!fails) printf("WININET OK\n");
    return fails != 0;
}
