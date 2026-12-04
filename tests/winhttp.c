/* WinHTTP requests (sync and async callbacks), headers, options, cookies, URL helpers against
 * tests/http_server.py.  usage: winhttp.exe PORT */
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fails++; } } while (0)

static INTERNET_PORT port;

static DWORD status_of(HINTERNET r)
{
    DWORD code = 0, len = sizeof code;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &len, WINHTTP_NO_HEADER_INDEX);
    return code;
}
static DWORD read_body(HINTERNET r, char *buf, DWORD cap)
{
    DWORD total = 0, avail, got;
    while (WinHttpQueryDataAvailable(r, &avail) && avail) {
        if (avail > cap - 1 - total) avail = cap - 1 - total;
        if (!avail || !WinHttpReadData(r, buf + total, avail, &got) || !got) break;
        total += got;
    }
    buf[total] = 0;
    return total;
}
static HINTERNET get(HINTERNET c, const WCHAR *verb, const WCHAR *path)
{
    HINTERNET r = WinHttpOpenRequest(c, verb, path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    CHECK(r, "WinHttpOpenRequest");
    return r;
}

static void sync_tests(void)
{
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    CHECK(s, "WinHttpOpen");
    CHECK(WinHttpSetTimeouts(s, 5000, 5000, 5000, 5000), "timeouts");
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    CHECK(c, "WinHttpConnect");
    char buf[512];
    WCHAR wbuf[128];

    HINTERNET r = get(c, L"GET", L"/hello");
    CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_CANNOT_CALL_BEFORE_SEND, "receive before send");
    CHECK(WinHttpAddRequestHeaders(r, L"X-One: 1\r\nX-Two: 2", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD), "add headers");
    CHECK(WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0), "send");
    CHECK(WinHttpReceiveResponse(r, NULL), "receive");
    CHECK(status_of(r) == 200, "status %lu", status_of(r));
    DWORD len = 0;
    CHECK(!WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Test", WINHTTP_NO_OUTPUT_BUFFER, &len, WINHTTP_NO_HEADER_INDEX) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 8, "size query %lu", len);
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Test", wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"abc") && len == 6, "custom header len %lu", len);
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_TEXT, WINHTTP_HEADER_NAME_BY_INDEX, wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"OK"), "status text");
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_VERSION, WINHTTP_HEADER_NAME_BY_INDEX, wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"HTTP/1.1"), "version");
    SYSTEMTIME st; len = sizeof st;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_LAST_MODIFIED | WINHTTP_QUERY_FLAG_SYSTEMTIME, WINHTTP_HEADER_NAME_BY_INDEX, &st, &len, WINHTTP_NO_HEADER_INDEX) && st.wYear == 2015 && st.wDay == 21, "systemtime");
    len = sizeof wbuf;
    CHECK(!WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Missing", wbuf, &len, WINHTTP_NO_HEADER_INDEX) && GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND, "missing header");
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, L"X-Two", wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"2"), "request header");
    CHECK(read_body(r, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "body '%s'", buf);
    DWORD type = 0; len = sizeof type;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_HANDLE_TYPE, &type, &len) && type == WINHTTP_HANDLE_TYPE_REQUEST, "handle type");
    WinHttpCloseHandle(r);

    /* POST: optional data plus WinHttpWriteData */
    r = get(c, L"POST", L"/echo");
    CHECK(WinHttpSendRequest(r, L"Content-Type: text/plain", (DWORD)-1, "first-", 6, 12, 0), "POST send");
    DWORD w = 0;
    CHECK(WinHttpWriteData(r, "second", 6, &w) && w == 6, "write data");
    CHECK(WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "POST response");
    CHECK(read_body(r, buf, sizeof buf) == 12 && !strcmp(buf, "first-second"), "POST echo '%s'", buf);
    WinHttpCloseHandle(r);

    /* redirects: followed by default, or not with WINHTTP_DISABLE_REDIRECTS */
    r = get(c, L"GET", L"/redirect");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "redirect followed");
    len = sizeof wbuf;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_URL, wbuf, &len) && wcsstr(wbuf, L"/hello"), "final url");
    WinHttpCloseHandle(r);
    r = get(c, L"GET", L"/redirect");
    DWORD opt = WINHTTP_DISABLE_REDIRECTS;
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &opt, sizeof opt), "disable redirects");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 302, "redirect not followed %lu", status_of(r));
    WinHttpCloseHandle(r);

    /* a large body */
    r = get(c, L"GET", L"/big?n=2000000");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "big");
    static unsigned char big[65536];
    DWORD total = 0, got, bad = 0;
    while (WinHttpReadData(r, big, sizeof big, &got) && got) {
        for (DWORD i = 0; i < got; i++) if (big[i] != (unsigned char)(((total + i) * 7 + 3) & 255)) bad++;
        total += got;
    }
    CHECK(total == 2000000 && !bad, "big %lu bytes, %lu wrong", total, bad);
    WinHttpCloseHandle(r);

    /* decompression on request */
    r = get(c, L"GET", L"/gzip");
    opt = WINHTTP_DECOMPRESSION_FLAG_ALL;
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_DECOMPRESSION, &opt, sizeof opt), "decompression option");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "gzip");
    CHECK(read_body(r, buf, sizeof buf) == 16 && !strcmp(buf, "compressed hello"), "gunzipped '%s'", buf);
    WinHttpCloseHandle(r);

    /* cookies stay within the session */
    r = get(c, L"GET", L"/setcookie");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "setcookie");
    WinHttpCloseHandle(r);
    r = get(c, L"GET", L"/getcookie");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "getcookie");
    CHECK(read_body(r, buf, sizeof buf) && strstr(buf, "tc=42"), "cookie sent back '%s'", buf);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);

    /* connection refused */
    c = WinHttpConnect(s, L"127.0.0.1", 1, 0);
    r = get(c, L"GET", L"/");
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    CHECK(!ok && GetLastError() == ERROR_WINHTTP_CANNOT_CONNECT, "refused");
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* async: a state machine driven by callbacks, the way Chromium-less HTTP clients use WinHTTP */
static HANDLE done_ev, closed_ev;
static unsigned char abuf[16384];
static DWORD atotal, abad, astatus, aerror;
static volatile LONG closings;
static void CALLBACK cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    if (ctx != 7) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { aerror = GetLastError(); SetEvent(done_ev); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        astatus = status_of(h);
        WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(done_ev); break; }
        WinHttpReadData(h, abuf, n < sizeof abuf ? n : sizeof abuf, NULL);
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        for (DWORD i = 0; i < len; i++) if (abuf[i] != (unsigned char)(((atotal + i) * 7 + 3) & 255)) abad++;
        atotal += len;
        if (!len) SetEvent(done_ev); else WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        aerror = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(done_ev);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        InterlockedIncrement(&closings);
        SetEvent(closed_ev);
        break;
    }
}
static void async_tests(void)
{
    done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    closed_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET r = get(c, L"GET", L"/big?n=700000");
    CHECK(WinHttpSetStatusCallback(r, cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0) == NULL, "set callback");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 7), "async send");
    CHECK(WaitForSingleObject(done_ev, 15000) == WAIT_OBJECT_0, "async request timed out");
    CHECK(!aerror && astatus == 200 && atotal == 700000 && !abad, "async: error %lu status %lu, %lu bytes, %lu wrong", aerror, astatus, atotal, abad);
    WinHttpCloseHandle(r);
    CHECK(WaitForSingleObject(closed_ev, 5000) == WAIT_OBJECT_0 && closings == 1, "HANDLE_CLOSING %ld", closings);

    /* an async error arrives as REQUEST_ERROR */
    HINTERNET c2 = WinHttpConnect(s, L"127.0.0.1", 1, 0);
    r = get(c2, L"GET", L"/");
    aerror = 0;
    WinHttpSetStatusCallback(r, cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 7), "async send (refused)");
    CHECK(WaitForSingleObject(done_ev, 15000) == WAIT_OBJECT_0 && aerror == ERROR_WINHTTP_CANNOT_CONNECT, "async refused: %lu", aerror);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c2);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

static void url_tests(void)
{
    URL_COMPONENTS uc = { sizeof uc };
    uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = (DWORD)-1;
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &uc), "crack");
    CHECK(uc.nScheme == INTERNET_SCHEME_HTTPS && uc.nPort == 443 && uc.dwHostNameLength == 11 && uc.dwUrlPathLength == 4 && uc.dwExtraInfoLength == 4, "components");
    CHECK(!WinHttpCrackUrl(L"gopher://x/", 0, 0, &uc) && GetLastError() == ERROR_WINHTTP_UNRECOGNIZED_SCHEME, "unknown scheme");
    /* the extra info not asked for: the path carries it (bug: it was dropped, EdgeUpdate's requests lost their query) */
    URL_COMPONENTS up = { sizeof up };
    WCHAR pbuf[64];
    up.lpszUrlPath = pbuf; up.dwUrlPathLength = 64;
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &up) && !wcscmp(pbuf, L"/a/b?c=d") && up.dwUrlPathLength == 8, "path with query '%ls'", pbuf);
    URL_COMPONENTS upp = { sizeof upp };
    upp.dwUrlPathLength = (DWORD)-1;
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &upp) && upp.dwUrlPathLength == 8 && !wcsncmp(upp.lpszUrlPath, L"/a/b?c=d", 8), "path pointer with query");
    up.lpszUrlPath = pbuf; up.dwUrlPathLength = 64; up.dwExtraInfoLength = (DWORD)-1;   /* asked for: apart */
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &up) && !wcscmp(pbuf, L"/a/b") && up.dwExtraInfoLength == 4, "path apart from query");
    URL_COMPONENTS us = { sizeof us };
    us.lpszUrlPath = pbuf; us.dwUrlPathLength = 5;   /* too small for path and query */
    CHECK(!WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &us) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && us.dwUrlPathLength == 9, "short path buffer %lu", us.dwUrlPathLength);
    URL_COMPONENTS mk = { sizeof mk };
    mk.nScheme = INTERNET_SCHEME_HTTP; mk.lpszHostName = L"h.example"; mk.nPort = 8080; mk.lpszUrlPath = L"/x";
    WCHAR out[64]; DWORD n = 64;
    CHECK(WinHttpCreateUrl(&mk, 0, out, &n) && !wcscmp(out, L"http://h.example:8080/x"), "create url");
    SYSTEMTIME st = { 2024, 2, 4, 29, 13, 5, 9, 0 }, back;
    WCHAR t[WINHTTP_TIME_FORMAT_BUFSIZE / sizeof(WCHAR)];
    CHECK(WinHttpTimeFromSystemTime(&st, t) && !wcscmp(t, L"Thu, 29 Feb 2024 13:05:09 GMT"), "time format");
    CHECK(WinHttpTimeToSystemTime(t, &back) && back.wYear == 2024 && back.wMonth == 2 && back.wDay == 29 && back.wSecond == 9, "time parse");
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie;
    CHECK(WinHttpGetIEProxyConfigForCurrentUser(&ie), "ie proxy config");
}

/* a request on a DEFAULT_PROXY session to the test server: does it get through? */
static BOOL default_session_reaches_server(void)
{
    HINTERNET s = WinHttpOpen(L"titania-test", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    HINTERNET c = s ? WinHttpConnect(s, L"127.0.0.1", port, 0) : NULL;
    HINTERNET r = c ? get(c, L"GET", L"/hello") : NULL;
    BOOL ok = r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200;
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
    return ok;
}
/* the default proxy configuration (HKLM's WinHttpSettings), the proxy resolver's result, WPAD */
static void proxy_tests(void)
{
    WINHTTP_PROXY_INFO pi = { 0 };
    SetLastError(0xdead);
    CHECK(!WinHttpSetDefaultProxyConfiguration(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "set NULL");
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
    SetLastError(0xdead);
    CHECK(!WinHttpSetDefaultProxyConfiguration(&pi) && GetLastError() == ERROR_INVALID_PARAMETER, "set DEFAULT_PROXY");
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
    SetLastError(0xdead);
    CHECK(!WinHttpSetDefaultProxyConfiguration(&pi) && GetLastError() == ERROR_INVALID_PARAMETER, "set NAMED without proxy");
    pi.lpszProxy = (WCHAR *)L"127.0.0.1:1\x01";
    CHECK(!WinHttpSetDefaultProxyConfiguration(&pi) && GetLastError() == ERROR_INVALID_PARAMETER, "set control character");
    /* a named proxy nothing listens on: DEFAULT_PROXY sessions go through it and fail */
    pi.lpszProxy = (WCHAR *)L"127.0.0.1:1"; pi.lpszProxyBypass = (WCHAR *)L"bypass.example;*.local";
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED");
    WINHTTP_PROXY_INFO got = { 0 };
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && got.lpszProxy && !wcscmp(got.lpszProxy, L"127.0.0.1:1")
          && got.lpszProxyBypass && !wcscmp(got.lpszProxyBypass, L"bypass.example;*.local"), "get NAMED");
    GlobalFree(got.lpszProxy); GlobalFree(got.lpszProxyBypass);
    {   /* a stored value over 4 KiB (a long corporate bypass list) still reads back */
        static WCHAR big[6001];
        for (int i = 0; i < 6000; i++) big[i] = i % 10 == 9 ? L';' : L'a' + i % 9;
        pi.lpszProxyBypass = big;
        CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set long bypass");
        memset(&got, 0, sizeof got);
        CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.lpszProxyBypass && !wcscmp(got.lpszProxyBypass, big), "get long bypass");
        GlobalFree(got.lpszProxy); GlobalFree(got.lpszProxyBypass);
        pi.lpszProxyBypass = (WCHAR *)L"bypass.example;*.local";
        CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED again");
    }
    CHECK(!default_session_reaches_server(), "request through the dead default proxy");
    /* direct: the request gets through */
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_NO_PROXY; pi.lpszProxy = NULL; pi.lpszProxyBypass = NULL;
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NO_PROXY");
    memset(&got, 0xcc, sizeof got);
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY && !got.lpszProxy && !got.lpszProxyBypass, "get NO_PROXY");
    CHECK(default_session_reaches_server(), "request with no default proxy");
    HKEY k;   /* back to no stored configuration */
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections", 0, KEY_SET_VALUE, &k)) {
        CHECK(!RegDeleteValueW(k, L"WinHttpSettings"), "delete WinHttpSettings");
        RegCloseKey(k);
    } else CHECK(0, "Connections key");

    /* the resolver's result: none before a completed WinHttpGetProxyForUrlEx */
    HINTERNET s = WinHttpOpen(L"titania-test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC), res = NULL;
    CHECK(s && WinHttpCreateProxyResolver(s, &res) == ERROR_SUCCESS && res, "resolver");
    WINHTTP_PROXY_RESULT pr = { 0 };
    CHECK(WinHttpGetProxyResult(res, &pr) == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && !pr.cEntries && !pr.pEntries, "result before completion");
    CHECK(WinHttpGetProxyResult(res, NULL) == ERROR_INVALID_PARAMETER, "result NULL");
    CHECK(WinHttpGetProxyResult(s, &pr) == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "result on a session");
    CHECK(WinHttpGetProxyResult(NULL, &pr) == ERROR_INVALID_HANDLE, "result on NULL");
    WinHttpFreeProxyResult(&pr);
    CHECK(!pr.cEntries && !pr.pEntries, "free empty");
    pr.cEntries = 1; pr.pEntries = LocalAlloc(LPTR, sizeof *pr.pEntries);
    pr.pEntries[0].pwszProxy = LocalAlloc(LPTR, 16);
    WinHttpFreeProxyResult(&pr);
    CHECK(!pr.cEntries && !pr.pEntries, "free entries");
    WinHttpFreeProxyResult(NULL);
    WinHttpCloseHandle(res); WinHttpCloseHandle(s);
    /* WPAD: no DHCP option or wpad host on the test network */
    WCHAR *url = (WCHAR *)1;
    SetLastError(0xdead);
    CHECK(!WinHttpDetectAutoProxyConfigUrl(WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A, &url) && GetLastError() == ERROR_WINHTTP_AUTODETECTION_FAILED && !url, "WPAD");
    SetLastError(0xdead);
    CHECK(!WinHttpDetectAutoProxyConfigUrl(0, &url) && GetLastError() == ERROR_INVALID_PARAMETER, "WPAD no flags");
    CHECK(!WinHttpDetectAutoProxyConfigUrl(WINHTTP_AUTO_DETECT_TYPE_DNS_A, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WPAD NULL");
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: winhttp PORT\n"); return 2; }
    port = (INTERNET_PORT)atoi(argv[1]);
    sync_tests();
    async_tests();
    url_tests();
    proxy_tests();
    if (!fails) printf("WINHTTP OK\n");
    return fails != 0;
}
