/* WinINet HTTP (sync and async), header queries, cookies, URL cracking against tests/http_server.py.
 * usage: wininet.exe PORT */
#include <windows.h>
#include <wininet.h>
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
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_STATUS_CODE, (char[16]){0}, &(DWORD){16}, NULL) == FALSE && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_STATE, "query before send");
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
        WCHAR wbase[128];
        MultiByteToWideChar(CP_ACP, 0, base, -1, wbase, 128);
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
        CHECK(InternetGetCookieA(base, "wck", NULL, &alen) && alen == chars, "InternetGetCookieA NULL size %lu", alen);
        alen = chars - 1;
        SetLastError(0xdead);
        CHECK(!InternetGetCookieA(base, "wck", abuf, &alen) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && alen == chars,
              "InternetGetCookieA short buf err=%lu need=%lu", GetLastError(), alen);
        alen = sizeof abuf;
        CHECK(InternetGetCookieA(base, "wck", abuf, &alen) && !strcmp(abuf, "wck=val123") && alen == chars,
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
static HANDLE done_ev;
static INTERNET_ASYNC_RESULT result;
static volatile LONG created, closing;
static void CALLBACK status_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)len;
    if (status == INTERNET_STATUS_HANDLE_CREATED) InterlockedIncrement(&created);
    if (status == INTERNET_STATUS_HANDLE_CLOSING) InterlockedIncrement(&closing);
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
        const WCHAR *esc_u = L"https://example.com/caf%C3%A9%20bar";
        DWORD clen = 0;
        SetLastError(0);
        CHECK(!InternetCanonicalizeUrlW(raw_u, NULL, &clen, 0) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && clen == (DWORD)wcslen(esc_u) + 1,
              "CanonicalizeUrlW escaped NULL len=%lu want=%lu", clen, (unsigned long)(wcslen(esc_u) + 1));
        WCHAR cout[128] = { 0 };
        CHECK(InternetCanonicalizeUrlW(raw_u, cout, &clen, 0) && clen == (DWORD)wcslen(esc_u) && !wcscmp(cout, esc_u),
              "CanonicalizeUrlW escaped exact len=%lu", clen);

        DWORD nlen = 0;
        SetLastError(0);
        CHECK(!InternetCanonicalizeUrlW(raw_u, NULL, &nlen, ICU_NO_ENCODE) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && nlen == (DWORD)wcslen(raw_u) + 1,
              "CanonicalizeUrlW NO_ENCODE NULL len=%lu want=%lu", nlen, (unsigned long)(wcslen(raw_u) + 1));
        memset(cout, 0, sizeof cout);
        CHECK(InternetCanonicalizeUrlW(raw_u, cout, &nlen, ICU_NO_ENCODE) && nlen == (DWORD)wcslen(raw_u) && !wcscmp(cout, raw_u),
              "CanonicalizeUrlW NO_ENCODE exact len=%lu", nlen);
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
    CHECK(InternetErrorDlg(NULL, ok, ERROR_SUCCESS, no_ui, NULL) == ERROR_SUCCESS, "success, no filter");
    CHECK(InternetErrorDlg(NULL, ok, ERROR_SUCCESS, no_ui | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_SUCCESS, "200 filtered");
    CHECK(InternetErrorDlg(NULL, au, ERROR_SUCCESS, no_ui | FLAGS_ERROR_UI_FILTER_FOR_ERRORS, NULL) == ERROR_CANCELLED, "401 filtered");
    CHECK(InternetErrorDlg(NULL, au, ERROR_INTERNET_INCORRECT_PASSWORD, no_ui, NULL) == ERROR_CANCELLED, "401 incorrect password");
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
    /* responses are not cached: no seeking, as for INTERNET_FLAG_NO_CACHE_WRITE */
    SetLastError(0xdead);
    CHECK(InternetSetFilePointer(ok, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INVALID_OPERATION, "seek");
    CHECK(InternetSetFilePointer(ok, 0, NULL, 7, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER, "seek method");
    CHECK(InternetSetFilePointer(c, 0, NULL, FILE_BEGIN, 0) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "seek connect handle");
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
        CHECK(!UnlockUrlCacheEntryFileW(url1_w, 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "UnlockFileW underflow");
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
        CHECK(DeleteUrlCacheEntryW(url2_w), "DeleteEntryW while locked");

        /* Logically deleted from index, but backing file stays on disk until Unlock */
        cb = sizeof buf;
        SetLastError(0);
        CHECK(!GetUrlCacheEntryInfoW(url2_w, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb) &&
              GetLastError() == ERROR_FILE_NOT_FOUND, "GetInfoW after locked delete");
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
        CHECK(DeleteUrlCacheEntryA("https://cache-test.example/locked_stream.bin"), "DeleteEntryA while stream open");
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
        CHECK(DeleteUrlCacheEntryW(url_m4), "M4 delete while locked");
        CHECK(CommitUrlCacheEntryW(url_m4, wfile_m4, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, L"dat", NULL), "M4 recommit same file");
        CHECK(UnlockUrlCacheEntryFileW(url_m4, 0), "M4 unlock retired entry");
        CHECK(GetFileAttributesW(wfile_m4) != INVALID_FILE_ATTRIBUTES, "M4 live file survived retired unlock");
        cb = sizeof buf;
        CHECK(RetrieveUrlCacheEntryFileW(url_m4, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0), "M4 retrieve recommitted");
        CHECK(UnlockUrlCacheEntryFileW(url_m4, 0), "M4 unlock recommitted");
        CHECK(DeleteUrlCacheEntryW(url_m4), "M4 final delete");
        CHECK(GetFileAttributesW(wfile_m4) == INVALID_FILE_ATTRIBUTES, "M4 final file deleted");

        /* L2: RetrieveUrlCacheEntryFile on metadata-only entry (no local file) fails with ERROR_FILE_NOT_FOUND */
        const WCHAR *url_nf = L"https://cache-test.example/no-backing-file";
        DeleteUrlCacheEntryW(url_nf);
        CHECK(CommitUrlCacheEntryW(url_nf, NULL, ft_exp, ft_mod, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL), "L2 commit no-file");
        cb = sizeof buf;
        SetLastError(0);
        CHECK(!RetrieveUrlCacheEntryFileW(url_nf, (LPINTERNET_CACHE_ENTRY_INFOW)buf, &cb, 0) &&
              GetLastError() == ERROR_FILE_NOT_FOUND, "L2 retrieve no-file err=%lu", GetLastError());
        CHECK(DeleteUrlCacheEntryW(url_nf), "L2 delete no-file");
    }

    /* Cleanup */
    CHECK(DeleteUrlCacheEntryW(url1_w), "Delete url1");
    CHECK(DeleteUrlCacheEntryA(url3_a), "Delete url3");
    SetLastError(0);
    CHECK(!DeleteUrlCacheEntryW(url1_w) && GetLastError() == ERROR_FILE_NOT_FOUND, "Delete url1 again");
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
    InternetCloseHandle(s);
    async_tests();
    crack_tests();
    if (!fails) printf("WININET OK\n");
    return fails != 0;
}
