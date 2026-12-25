/* WinHTTP requests (sync and async callbacks), headers, options, cookies, URL helpers against
 * tests/http_server.py; the TLS options against its --tls instance.  usage: winhttp.exe PORT [TLSPORT] */
#include <winsock2.h>
#include <windows.h>
#include <schannel.h>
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
    CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "receive before send (Win11 26100)");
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
    /* Review 378 H1: WINHTTP_DISABLE_COOKIES after a pooled cookie-enabled request must NOT send cookies */
    r = get(c, L"GET", L"/getcookie");
    opt = WINHTTP_DISABLE_COOKIES;
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &opt, sizeof opt), "disable cookies");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "getcookie disabled");
    read_body(r, buf, sizeof buf);
    CHECK(!strstr(buf, "tc=42"), "WINHTTP_DISABLE_COOKIES leaked pooled cookie '%s'", buf);
    WinHttpCloseHandle(r);
    /* Session cookie jar remains intact for subsequent cookie-enabled requests */
    r = get(c, L"GET", L"/getcookie");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "getcookie again");
    CHECK(read_body(r, buf, sizeof buf) && strstr(buf, "tc=42"), "cookie still present '%s'", buf);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);

    /* connection refused */
    /* Pooled transfer/easy-handle burst: 20 sequential GET/POST requests on one session */
    {
        HINTERNET cp = WinHttpConnect(s, L"127.0.0.1", port, 0);
        CHECK(cp != NULL, "pool burst connect");
        for (int i = 0; i < 20; i++) {
            HINTERNET rp = get(cp, (i & 1) ? L"POST" : L"GET", (i & 1) ? L"/echo" : L"/hello");
            if (i & 1) {
                char msg[32]; int n = sprintf(msg, "pool-%d", i);
                CHECK(WinHttpSendRequest(rp, L"Content-Type: text/plain", (DWORD)-1, msg, (DWORD)n, (DWORD)n, 0) &&
                      WinHttpReceiveResponse(rp, NULL) && status_of(rp) == 200, "pool POST %d", i);
                CHECK(read_body(rp, buf, sizeof buf) == (DWORD)n && !strcmp(buf, msg), "pool POST body %d '%s'", i, buf);
            } else {
                CHECK(WinHttpSendRequest(rp, NULL, 0, NULL, 0, 0, 0) &&
                      WinHttpReceiveResponse(rp, NULL) && status_of(rp) == 200, "pool GET %d", i);
                CHECK(read_body(rp, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "pool GET body %d '%s'", i, buf);
            }
            WinHttpCloseHandle(rp);
        }
        /* Review 378 C1: overlapping request while another holds an XferPool thread in on_upload must not deadlock */
        {
            HINTERNET r1 = get(cp, L"POST", L"/echo");
            HINTERNET r2 = get(cp, L"GET", L"/hello");
            CHECK(WinHttpSendRequest(r1, L"Content-Type: text/plain", (DWORD)-1, "first-", 6, 12, 0), "C1 streaming POST start");
            /* r1 is now waiting in on_upload for 6 more bytes; r2 must run concurrently on another worker */
            CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r2, NULL) && status_of(r2) == 200,
                  "C1 concurrent GET while POST blocked");
            CHECK(read_body(r2, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "C1 concurrent GET body '%s'", buf);
            WinHttpCloseHandle(r2);
            DWORD w2 = 0;
            CHECK(WinHttpWriteData(r1, "second", 6, &w2) && w2 == 6, "C1 streaming POST finish write");
            CHECK(WinHttpReceiveResponse(r1, NULL) && status_of(r1) == 200, "C1 streaming POST response");
            CHECK(read_body(r1, buf, sizeof buf) == 12 && !strcmp(buf, "first-second"), "C1 streaming POST body '%s'", buf);
            WinHttpCloseHandle(r1);
        }
        WinHttpCloseHandle(cp);
    }

    c = WinHttpConnect(s, L"127.0.0.1", 1, 0);
    r = get(c, L"GET", L"/");
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    CHECK(!ok && GetLastError() == ERROR_WINHTTP_CANNOT_CONNECT, "refused");
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);

    /* Windows: response calls fail with INCORRECT_HANDLE_STATE until WinHttpReceiveResponse, even once the
     * loopback server's headers have arrived (Titania raced on the wire state) */
    c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    r = get(c, L"GET", L"/hello");
    for (int pass = 0; pass < 2; pass++) {   /* the second send on the same handle clears the received state */
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "pre-receive send %d", pass);
        Sleep(200);
        DWORD code = 0, clen = sizeof code, n = 7;
        SetLastError(0);
        CHECK(!WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &clen, WINHTTP_NO_HEADER_INDEX) &&
              GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "pre-receive QueryHeaders %d", pass);
        SetLastError(0);
        CHECK(!WinHttpQueryDataAvailable(r, &n) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "pre-receive QueryDataAvailable %d", pass);
        SetLastError(0);
        CHECK(!WinHttpReadData(r, buf, sizeof buf, &n) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "pre-receive ReadData %d", pass);
        clen = sizeof wbuf;   /* request headers need no response */
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS_CRLF | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, WINHTTP_HEADER_NAME_BY_INDEX, wbuf, &clen, WINHTTP_NO_HEADER_INDEX) ||
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "pre-receive request headers %d", pass);
        CHECK(WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "receive after pre-receive calls %d", pass);
        CHECK(read_body(r, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "body after pre-receive calls %d '%s'", pass, buf);
    }
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* async: response calls before WinHttpReceiveResponse fail; inside HEADERS_AVAILABLE they work */
struct pre_ctx { HANDLE done; DWORD err[3], status, avail, fail; };
static void CALLBACK pre_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct pre_ctx *p = (struct pre_ctx *)ctx;
    DWORD code = 0, clen = sizeof code, n = 0;
    char b[64];
    if (!p) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        Sleep(200);   /* the response headers are on the wire by now */
        p->err[0] = WinHttpQueryHeaders(h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &clen, WINHTTP_NO_HEADER_INDEX) ? 0 : GetLastError();
        p->err[1] = WinHttpQueryDataAvailable(h, &n) ? 0 : GetLastError();
        p->err[2] = WinHttpReadData(h, b, sizeof b, &n) ? 0 : GetLastError();
        if (!WinHttpReceiveResponse(h, NULL)) { p->fail = GetLastError(); SetEvent(p->done); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        p->status = status_of(h);
        if (!WinHttpQueryDataAvailable(h, NULL)) { p->fail = GetLastError(); SetEvent(p->done); }
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
        p->avail = *(DWORD *)info;
        SetEvent(p->done);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        p->fail = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(p->done);
        break;
    }
}
static void pre_receive_async_test(void)
{
    struct pre_ctx p;
    memset(&p, 0, sizeof p);
    p.done = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET r = get(c, L"GET", L"/hello");
    WinHttpSetStatusCallback(r, pre_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, (DWORD_PTR)&p), "pre-receive async send");
    CHECK(WaitForSingleObject(p.done, 15000) == WAIT_OBJECT_0, "pre-receive async timed out");
    for (int i = 0; i < 3; i++)
        CHECK(p.err[i] == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "pre-receive async call %d: %lu", i, p.err[i]);
    CHECK(!p.fail && p.status == 200 && p.avail > 0, "async HEADERS_AVAILABLE: fail %lu status %lu avail %lu", p.fail, p.status, p.avail);
    WinHttpSetStatusCallback(r, NULL, 0, 0);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    CloseHandle(p.done);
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
struct BurstCtx { HANDLE done; HANDLE closed; DWORD status; DWORD bytes; DWORD err; char buf[256]; };
static void CALLBACK burst_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct BurstCtx *b = (struct BurstCtx *)ctx;
    if (!b) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { b->err = GetLastError(); SetEvent(b->done); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        b->status = status_of(h);
        WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(b->done); break; }
        DWORD cap = sizeof b->buf - b->bytes;
        WinHttpReadData(h, b->buf + b->bytes, n < cap ? n : cap, NULL);
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        b->bytes += len;
        if (!len) SetEvent(b->done); else WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        b->err = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(b->done);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        SetEvent(b->closed);
        break;
    }
}

struct bdo_stack_ctx {
    HANDLE done;
    DWORD total, bad, max_depth, inline_reads, deferred_breaks, err, chunk_cap;
    BOOL in_da, saw_read_inside_da;
};
/* per thread: after a deferred read the next callback runs on another thread while this one still unwinds */
static __thread DWORD bdo_depth;
static void CALLBACK bdo_stack_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct bdo_stack_ctx *sc = (struct bdo_stack_ctx *)ctx;
    if (!sc) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        WinHttpReceiveResponse(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(sc->done); break; }
        /* Allocate a 16 KiB stack buffer right inside DATA_AVAILABLE (exact BDO GetMyWalletList pattern) */
        unsigned char sbuf[16384];
        DWORD want = n;
        if (want > sc->chunk_cap) want = sc->chunk_cap;
        if (want > sizeof sbuf) want = sizeof sbuf;
        DWORD got = 0xdeadbeef;
        bdo_depth++;
        if (bdo_depth > sc->max_depth) sc->max_depth = bdo_depth;
        BOOL prev_da = sc->in_da;
        sc->in_da = TRUE;
        SetLastError(0x1234);
        BOOL ok = WinHttpReadData(h, sbuf, want, &got);
        DWORD gle = GetLastError();
        sc->in_da = prev_da;
        bdo_depth--;
        if (!ok) { sc->err = gle ? gle : 1; SetEvent(sc->done); break; }
        if (gle == ERROR_SUCCESS) sc->inline_reads++;
        else if (gle == ERROR_IO_PENDING) sc->deferred_breaks++;
        /* Verify data was written synchronously into sbuf before returning */
        if (got == 0xdeadbeef || got == 0) { sc->bad++; }
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: {
        if (sc->in_da) sc->saw_read_inside_da = TRUE;
        const unsigned char *p = (const unsigned char *)info;
        for (DWORD i = 0; i < len; i++) {
            if (p[i] != (unsigned char)(((sc->total + i) * 7 + 3) & 255)) sc->bad++;
        }
        sc->total += len;
        if (!len) { SetEvent(sc->done); break; }
        bdo_depth++;
        if (bdo_depth > sc->max_depth) sc->max_depth = bdo_depth;
        SetLastError(0x1234);
        BOOL qok = WinHttpQueryDataAvailable(h, NULL);
        DWORD qgle = GetLastError();
        bdo_depth--;
        if (!qok) { sc->err = qgle ? qgle : 1; SetEvent(sc->done); break; }
        if (qgle == ERROR_IO_PENDING) sc->deferred_breaks++;
        break;
    }
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        sc->err = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(sc->done);
        break;
    }
}

/* closing a request that waits for its response ends it at once: HANDLE_CLOSING within 250 ms (bug: the transfer
 * noticed the cancel only at libcurl's next 1 s poll timeout, so every close of a busy request stalled up to 1 s) */
static HANDLE cl_sent, cl_closed;
static void CALLBACK cl_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx; (void)info; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) { WinHttpReceiveResponse(h, NULL); SetEvent(cl_sent); }
    else if (status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) SetEvent(cl_closed);   /* (the follow-up request) */
    else if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) SetEvent(cl_closed);
}
static void close_latency_test(void)
{
    cl_sent = CreateEventA(NULL, TRUE, FALSE, NULL); cl_closed = CreateEventA(NULL, TRUE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET r = get(c, L"GET", L"/slow?5");
    WinHttpSetStatusCallback(r, cl_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 8), "close latency send");
    CHECK(WaitForSingleObject(cl_sent, 5000) == WAIT_OBJECT_0, "close latency: request sent");
    Sleep(300);   /* waiting for the response now */
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    CHECK(WinHttpCloseHandle(r), "close latency close");
    DWORD w = WaitForSingleObject(cl_closed, 5000);
    QueryPerformanceCounter(&t1);
    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)f.QuadPart;
    CHECK(w == WAIT_OBJECT_0 && ms < 250.0, "close of a waiting request: HANDLE_CLOSING after %.0f ms", ms);
    /* the session still works after the cancel: two more requests on it succeed
     * (bug: the cancel shut down a socket libcurl had already put back in the shared pool) */
    for (int i = 0; i < 2; i++) {
        ResetEvent(cl_closed);
        HINTERNET r2 = get(c, L"GET", L"/hello");
        WinHttpSetStatusCallback(r2, cl_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
        CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 9) && WaitForSingleObject(cl_closed, 5000) == WAIT_OBJECT_0 && status_of(r2) == 200,
              "request %d after a cancel on the session", i);
        WinHttpSetStatusCallback(r2, NULL, 0, 0);
        WinHttpCloseHandle(r2);
    }
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    CloseHandle(cl_sent); CloseHandle(cl_closed);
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

    /* Concurrent async burst: 8 parallel requests exercising XferPool + CbPool strand multiplexing */
    {
        static struct BurstCtx bc[8];
        HINTERNET sb = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        HINTERNET cb_conn = WinHttpConnect(sb, L"127.0.0.1", port, 0);
        HINTERNET reqs[8];
        HANDLE devs[8], cevs[8];
        for (int i = 0; i < 8; i++) {
            memset(&bc[i], 0, sizeof bc[i]);
            devs[i] = bc[i].done = CreateEventA(NULL, FALSE, FALSE, NULL);
            cevs[i] = bc[i].closed = CreateEventA(NULL, FALSE, FALSE, NULL);
            reqs[i] = get(cb_conn, L"GET", L"/hello");
            WinHttpSetStatusCallback(reqs[i], burst_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0);
            CHECK(WinHttpSendRequest(reqs[i], NULL, 0, NULL, 0, 0, (DWORD_PTR)&bc[i]), "burst send %d", i);
        }
        CHECK(WaitForMultipleObjects(8, devs, TRUE, 15000) == WAIT_OBJECT_0, "burst async requests timed out");
        for (int i = 0; i < 8; i++) {
            CHECK(!bc[i].err && bc[i].status == 200 && bc[i].bytes == 11 && !memcmp(bc[i].buf, "hello world", 11),
                  "burst %d: err %lu status %lu bytes %lu", i, bc[i].err, bc[i].status, bc[i].bytes);
            WinHttpCloseHandle(reqs[i]);
        }
        CHECK(WaitForMultipleObjects(8, cevs, TRUE, 10000) == WAIT_OBJECT_0, "burst HANDLE_CLOSING timed out");
        for (int i = 0; i < 8; i++) { CloseHandle(devs[i]); CloseHandle(cevs[i]); }
        WinHttpCloseHandle(cb_conn);
        WinHttpCloseHandle(sb);
    }

    /* Audit High #9: closing a session handle while an async request is in flight must not UAF tt_http_share */
    {
        HINTERNET s2 = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        HINTERNET c3 = WinHttpConnect(s2, L"127.0.0.1", port, 0);
        HINTERNET r3 = get(c3, L"GET", L"/big?n=500000");
        ResetEvent(done_ev); aerror = 0; atotal = 0; abad = 0; astatus = 0;
        WinHttpSetStatusCallback(r3, cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
        CHECK(WinHttpSendRequest(r3, NULL, 0, NULL, 0, 0, 7), "share-uaf async send");
        WinHttpCloseHandle(s2);   /* close session while transfer is running! */
        CHECK(WaitForSingleObject(done_ev, 15000) == WAIT_OBJECT_0 && !aerror && atotal == 500000,
              "transfer survived session close (err %lu, bytes %lu)", aerror, atotal);
        WinHttpCloseHandle(r3);
        WinHttpCloseHandle(c3);
        /* Stale closed handles must cleanly fail with ERROR_INVALID_HANDLE */
        SetLastError(0);
        CHECK(!WinHttpCloseHandle(r3) && GetLastError() == ERROR_INVALID_HANDLE, "double close stale handle");
    }

    /* BDO regression: async WinHttpReadData inside DATA_AVAILABLE with a local 16 KiB stack buffer must
     * complete synchronously inline (and cap recursion depth <= 5) so the caller's stack buffer is still live
     * when data is copied and when READ_COMPLETE runs. */
    {
        /* one context per request, for good: the callbacks around the last one still unwind after `done` */
        static struct bdo_stack_ctx sc, sc1;
        sc.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        sc.chunk_cap = 16384;
        HINTERNET ss = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        HINTERNET cc = WinHttpConnect(ss, L"127.0.0.1", port, 0);
        HINTERNET rr = get(cc, L"GET", L"/big?n=65536");
        WinHttpSetStatusCallback(rr, bdo_stack_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
        CHECK(WinHttpSendRequest(rr, NULL, 0, NULL, 0, 0, (DWORD_PTR)&sc), "bdo stack-buf async send");
        CHECK(WaitForSingleObject(sc.done, 15000) == WAIT_OBJECT_0 && !sc.err && sc.total == 65536 && !sc.bad &&
              sc.inline_reads > 0 && sc.saw_read_inside_da && sc.max_depth <= 6,
              "bdo stack-buf read: err=%lu total=%lu bad=%lu inline=%lu saw_da=%d max_depth=%lu",
              sc.err, sc.total, sc.bad, sc.inline_reads, (int)sc.saw_read_inside_da, sc.max_depth);
        WinHttpCloseHandle(rr);

        /* Also exercise recursion-limit breaking with 1-byte reads on a 64-byte body (mirrors winhttp:notification) */
        sc1.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        sc1.chunk_cap = 1;
        rr = get(cc, L"GET", L"/big?n=64");
        WinHttpSetStatusCallback(rr, bdo_stack_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
        CHECK(WinHttpSendRequest(rr, NULL, 0, NULL, 0, 0, (DWORD_PTR)&sc1), "bdo 1-byte recursion send");
        CHECK(WaitForSingleObject(sc1.done, 15000) == WAIT_OBJECT_0 && !sc1.err && sc1.total == 64 && !sc1.bad &&
              sc1.inline_reads > 0 && sc1.deferred_breaks > 0 && sc1.max_depth <= 6,
              "bdo 1-byte recursion: err=%lu total=%lu bad=%lu inline=%lu deferred=%lu max_depth=%lu",
              sc1.err, sc1.total, sc1.bad, sc1.inline_reads, sc1.deferred_breaks, sc1.max_depth);
        WinHttpCloseHandle(rr);
        WinHttpCloseHandle(cc);
        WinHttpCloseHandle(ss);
        CloseHandle(sc.done);
    }
}

/* ---- TLS: the server certificate (SERVER_CERT_CONTEXT, _CHAIN_CONTEXT, SECURITY_CERTIFICATE_STRUCT, _KEY_BITNESS,
 * SECURITY_INFO), after the response and inside SENDING_REQUEST, the way certificate pinning checks it ---- */
static INTERNET_PORT tls_port;
static BOOL name_has(const CERT_CONTEXT *c, BOOL issuer, const WCHAR *want)
{
    WCHAR n[256];
    CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, issuer ? CERT_NAME_ISSUER_FLAG : 0, NULL, n, 256);
    return !wcscmp(n, want);
}
/* every TLS option on a request whose handshake is done; *der/*derlen: the server certificate */
static void check_tls_options(HINTERNET r, const char *where, BYTE *der, DWORD *derlen)
{
    const CERT_CONTEXT *cert = NULL; DWORD len = sizeof cert;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && cert && len == sizeof cert, "%s: cert context", where);
    if (cert) {
        CHECK(name_has(cert, FALSE, L"titania-test") && name_has(cert, TRUE, L"Titania Test CA"), "%s: cert names", where);
        if (der && cert->cbCertEncoded <= 4096) { memcpy(der, cert->pbCertEncoded, cert->cbCertEncoded); *derlen = cert->cbCertEncoded; }
        CertFreeCertificateContext(cert);
    }
    const CERT_CHAIN_CONTEXT *chain = NULL; len = sizeof chain;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain, &len) && chain && len == sizeof chain, "%s: chain context", where);
    if (chain) {   /* the CA comes from what the server sent: it is in no store */
        CHECK(chain->cChain == 1 && chain->rgpChain[0]->cElement == 2, "%s: chain %lu x %lu", where, chain->cChain, chain->cChain ? chain->rgpChain[0]->cElement : 0);
        if (chain->cChain == 1 && chain->rgpChain[0]->cElement == 2)
            CHECK(name_has(chain->rgpChain[0]->rgpElement[1]->pCertContext, FALSE, L"Titania Test CA"), "%s: chain CA", where);
        CHECK(chain->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT, "%s: untrusted root %#lx", where, chain->TrustStatus.dwErrorStatus);
        CertFreeCertificateChain(chain);
    }
    DWORD bits = 0; len = sizeof bits;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, &bits, &len) && len == 4 && bits >= 128, "%s: key bits %lu", where, bits);
    WINHTTP_CERTIFICATE_INFO ci; memset(&ci, 0xcc, sizeof ci); len = sizeof ci;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &len) && len == sizeof ci, "%s: certificate struct", where);
    CHECK(ci.lpszSubjectInfo && !wcscmp(ci.lpszSubjectInfo, L"titania-test") && ci.lpszIssuerInfo && !wcscmp(ci.lpszIssuerInfo, L"Titania Test CA"),
          "%s: subject '%ls' issuer '%ls'", where, ci.lpszSubjectInfo, ci.lpszIssuerInfo);
    CHECK(!ci.lpszProtocolName && !ci.lpszSignatureAlgName && !ci.lpszEncryptionAlgName && ci.dwKeySize == bits, "%s: struct rest", where);
    CHECK(CompareFileTime(&ci.ftStart, &ci.ftExpiry) < 0, "%s: validity", where);
    LocalFree(ci.lpszSubjectInfo); LocalFree(ci.lpszIssuerInfo);
    WINHTTP_SECURITY_INFO si; memset(&si, 0xcc, sizeof si); len = sizeof si;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_INFO, &si, &len) && len == sizeof si, "%s: security info", where);
    CHECK((si.ConnectionInfo.dwProtocol == SP_PROT_TLS1_2_CLIENT || si.ConnectionInfo.dwProtocol == SP_PROT_TLS1_3_CLIENT) &&
          si.ConnectionInfo.dwCipherStrength == bits && si.CipherInfo.dwCipherSuite && si.CipherInfo.szCipherSuite[0], "%s: protocol %#lx strength %lu suite %#lx",
          where, si.ConnectionInfo.dwProtocol, si.ConnectionInfo.dwCipherStrength, si.CipherInfo.dwCipherSuite);
}
static HINTERNET tls_open(HINTERNET c, const WCHAR *verb, const WCHAR *path)
{
    HINTERNET r = WinHttpOpenRequest(c, verb, path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    DWORD f = SECURITY_FLAG_IGNORE_UNKNOWN_CA;   /* the test CA is in no store */
    CHECK(r && WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof f), "TLS request");
    return r;
}
/* how many requests for `path` the TLS server received (http_server.py /count) */
static int tls_hits(const WCHAR *path)
{
    WCHAR q[128]; char buf[32] = "";
    swprintf(q, 128, L"/count?p=%ls", path);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
    HINTERNET r = tls_open(c, L"GET", q);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && read_body(r, buf, sizeof buf), "hit count %ls", path);
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return atoi(buf);
}
/* sync with a status callback: SENDING_REQUEST before anything is sent (pinning), REQUEST_SENT after */
static DWORD sync_seen;
static BOOL sync_close;
static void CALLBACK tls_sync_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx; (void)info; (void)len;
    sync_seen |= status;
    if (status == WINHTTP_CALLBACK_STATUS_SENDING_REQUEST) {
        check_tls_options(h, "sync SENDING_REQUEST", NULL, NULL);
        if (sync_close) WinHttpCloseHandle(h);
    }
}
static void tls_sync_callback_tests(HINTERNET c)
{
    DWORD mask = WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_HANDLES;
    HINTERNET r = tls_open(c, L"GET", L"/sync-pinned");
    sync_seen = 0; sync_close = FALSE;
    WinHttpSetStatusCallback(r, tls_sync_cb, mask, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "sync callback GET");
    CHECK((sync_seen & WINHTTP_CALLBACK_STATUS_SENDING_REQUEST) && (sync_seen & WINHTTP_CALLBACK_STATUS_REQUEST_SENT), "sync callbacks %#lx", sync_seen);
    WinHttpCloseHandle(r);

    /* pinning failed: closed inside SENDING_REQUEST, nothing reaches the server */
    r = tls_open(c, L"GET", L"/sync-pinned");
    sync_seen = 0; sync_close = TRUE;
    WinHttpSetStatusCallback(r, tls_sync_cb, mask, 0);
    SetLastError(0xdead);
    CHECK(!WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_OPERATION_CANCELLED, "sync pinned: error %lu", GetLastError());
    CHECK((sync_seen & WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) && !(sync_seen & WINHTTP_CALLBACK_STATUS_REQUEST_SENT), "sync pinned: seen %#lx", sync_seen);
    CHECK(tls_hits(L"/sync-pinned") == 1, "sync pinned: the server got the closed request");
}
static void tls_sync_tests(void)
{
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
    HINTERNET r = tls_open(c, L"GET", L"/hello");
    char buf[64];
    BYTE der1[4096], der2[4096]; DWORD n1 = 0, n2 = 0;

    /* before the request: no certificate yet; misuse */
    const CERT_CONTEXT *cert = (void *)1; DWORD len = sizeof cert;
    SetLastError(0xdead);
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && !cert, "cert before send");
    len = 0;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(void *), "cert size %lu", len);
    len = sizeof(WINHTTP_CERTIFICATE_INFO) - 1;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, buf, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(WINHTTP_CERTIFICATE_INFO), "struct size %lu", len);
    len = 2;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, buf, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 4, "bitness size %lu", len);
    len = sizeof(WINHTTP_SECURITY_INFO) - 1;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_INFO, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(WINHTTP_SECURITY_INFO), "security info size %lu", len);
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL length");
    len = sizeof cert;
    CHECK(!WinHttpQueryOption(c, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "cert on a connection handle");
    cert = (void *)0xdeadbeef; len = sizeof cert;
    CHECK(!WinHttpQueryOption(s, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE &&
          cert == (void *)0xdeadbeef, "cert on a session handle: %p", (void *)cert);
    len = 0;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(void *), "chain size %lu", len);
    const CERT_CHAIN_CONTEXT *chain0 = (void *)0xdeadbeef; len = sizeof chain0 - 1;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain0, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          len == sizeof(void *) && chain0 == (void *)0xdeadbeef, "chain short buffer %lu", len);
    DWORD bits = 7; len = sizeof bits;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, &bits, &len) && !bits, "bitness before send %lu", bits);

    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "TLS GET");
    check_tls_options(r, "sync", der1, &n1);
    CHECK(read_body(r, buf, sizeof buf) == 11, "TLS body '%s'", buf);
    check_tls_options(r, "after the body", NULL, NULL);
    WinHttpCloseHandle(r);

    /* the next request reuses the kept-alive connection: the certificate is still known */
    r = tls_open(c, L"POST", L"/echo");
    CHECK(WinHttpSendRequest(r, NULL, 0, "abc", 3, 3, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "TLS POST (reused)");
    check_tls_options(r, "reused", der2, &n2);
    CHECK(n1 && n1 == n2 && !memcmp(der1, der2, n1), "same certificate %lu/%lu", n1, n2);
    WinHttpCloseHandle(r);
    tls_sync_callback_tests(c);
    WinHttpCloseHandle(c);

    /* plain http: no certificate, zero key bits */
    c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    r = get(c, L"GET", L"/hello");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "plain GET");
    len = sizeof cert;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "plain: no cert");
    const CERT_CHAIN_CONTEXT *chain = (void *)1; len = sizeof chain;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && !chain, "plain: no chain");
    WINHTTP_CERTIFICATE_INFO ci; len = sizeof ci;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "plain: no struct");
    bits = 7; len = sizeof bits;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, &bits, &len) && !bits, "plain: bitness %lu", bits);
    WINHTTP_SECURITY_INFO si; memset(&si, 0xcc, sizeof si); len = sizeof si;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_INFO, &si, &len) && !si.ConnectionInfo.dwProtocol && !si.CipherInfo.dwCipherSuite, "plain: security info");
    len = sizeof bits;
    SetLastError(0xdead);
    CHECK(!WinHttpQueryOption(r, 9999, &bits, &len) && GetLastError() == ERROR_INVALID_PARAMETER, "unknown option");
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* async: the options inside SENDING_REQUEST; a callback that closes the request there (failed pinning) */
static HANDLE tls_done;
static DWORD tls_seen, tls_err, tls_status;
static BOOL tls_close_in_sending;
static HINTERNET tls_req;   /* the request under test: a late HANDLE_CLOSING of the one before is not its */
static void CALLBACK tls_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx; (void)len;
    if (h != tls_req) return;
    tls_seen |= status;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDING_REQUEST:
        check_tls_options(h, "SENDING_REQUEST", NULL, NULL);
        if (tls_close_in_sending) WinHttpCloseHandle(h);
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpWriteData(h, "hello", 5, NULL)) { tls_err = GetLastError(); SetEvent(tls_done); }   /* the body only now */
        break;
    case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { tls_err = GetLastError(); SetEvent(tls_done); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        tls_status = status_of(h);
        SetEvent(tls_done);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        tls_err = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(tls_done);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        if (tls_close_in_sending) SetEvent(tls_done);
        break;
    }
}
static void tls_async_tests(void)
{
    tls_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
    DWORD mask = WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_HANDLES;
    for (int i = 0; i < 2; i++) {   /* a new connection, then the kept-alive one; the body comes after SENDREQUEST_COMPLETE */
        HINTERNET r = tls_req = tls_open(c, L"POST", L"/echo");
        tls_seen = tls_err = tls_status = 0; tls_close_in_sending = FALSE;
        WinHttpSetStatusCallback(r, tls_cb, mask, 0);
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 5, 1), "async TLS send %d", i);
        CHECK(WaitForSingleObject(tls_done, 15000) == WAIT_OBJECT_0, "async TLS %d timed out", i);
        CHECK(!tls_err && tls_status == 200 && (tls_seen & WINHTTP_CALLBACK_STATUS_SENDING_REQUEST), "async TLS %d: error %lu status %lu seen %#lx", i, tls_err, tls_status, tls_seen);
        WinHttpCloseHandle(r);
    }

    /* pinning failed: the request closed inside SENDING_REQUEST ends there, its handle closes */
    HINTERNET r = tls_req = tls_open(c, L"GET", L"/pinned");
    tls_seen = tls_err = tls_status = 0; tls_close_in_sending = TRUE;
    WinHttpSetStatusCallback(r, tls_cb, mask, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 1), "async pinned send");
    CHECK(WaitForSingleObject(tls_done, 15000) == WAIT_OBJECT_0, "pinned close timed out");
    CHECK((tls_seen & WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) && !(tls_seen & (WINHTTP_CALLBACK_STATUS_REQUEST_SENT | WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE)),
          "closed in SENDING_REQUEST: seen %#lx", tls_seen);
    CHECK(tls_hits(L"/pinned") == 0, "closed in SENDING_REQUEST: the request reached the server");
    WinHttpCloseHandle(c);

    /* a failed handshake (TLS to the plain server) fails before SENDING_REQUEST */
    c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    r = tls_req = tls_open(c, L"GET", L"/hello");
    tls_seen = tls_err = 0; tls_close_in_sending = FALSE;
    WinHttpSetStatusCallback(r, tls_cb, mask, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 1), "async handshake failure send");
    CHECK(WaitForSingleObject(tls_done, 15000) == WAIT_OBJECT_0, "handshake failure timed out");
    CHECK((tls_err == ERROR_WINHTTP_SECURE_FAILURE || tls_err == ERROR_WINHTTP_CONNECTION_ERROR) && !(tls_seen & WINHTTP_CALLBACK_STATUS_SENDING_REQUEST),
          "handshake failure: error %lu seen %#lx", tls_err, tls_seen);
    WinHttpCloseHandle(r);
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
    /* no host: ERROR_WINHTTP_INVALID_URL before anything is written; FTP has no default port in WinHTTP (oracle p14.net.winhttp.crack.*) */
    URL_COMPONENTS nh = { sizeof nh };
    nh.dwSchemeLength = nh.dwHostNameLength = nh.dwUrlPathLength = 1;
    SetLastError(0);
    CHECK(!WinHttpCrackUrl(L"http://", 0, 0, &nh) && GetLastError() == ERROR_WINHTTP_INVALID_URL && nh.nScheme == 0 && nh.dwHostNameLength == 1, "no host");
    CHECK(WinHttpCrackUrl(L"ftp://h/", 0, 0, &nh) && nh.nScheme == 3 && nh.nPort == 0, "ftp port %u", nh.nPort);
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
    /* lenient like Windows: asctime order, two-digit year; NULL is the only failure */
    CHECK(WinHttpTimeToSystemTime(L"Thu Feb 29 13:05:09 24", &back) && back.wYear == 2024 && back.wDay == 29 && back.wHour == 13, "asctime parse");
    SetLastError(0xdead);
    CHECK(!WinHttpTimeToSystemTime(NULL, &back) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL time");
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
    /* named proxy with NULL or empty bypass list (Topic 381: &b[20 + pl] OOB under -D_GLIBCXX_ASSERTIONS) */
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY; pi.lpszProxy = (WCHAR *)L"127.0.0.1:1"; pi.lpszProxyBypass = NULL;
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED NULL bypass");
    memset(&got, 0xcc, sizeof got);
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && got.lpszProxy && !wcscmp(got.lpszProxy, L"127.0.0.1:1") && !got.lpszProxyBypass, "get NAMED NULL bypass");
    GlobalFree(got.lpszProxy);
    pi.lpszProxyBypass = (WCHAR *)L"";
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED empty bypass");
    memset(&got, 0xcc, sizeof got);
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && got.lpszProxy && !wcscmp(got.lpszProxy, L"127.0.0.1:1") && !got.lpszProxyBypass, "get NAMED empty bypass");
    GlobalFree(got.lpszProxy);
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

/* Review 385 H1: minimal TLS 1.2 probe server sending ONLY [leaf] (omitting root CA on the wire
 * per RFC 8446 §4.4.2) followed by a 0-byte ServerKeyExchange. OpenSSL validates [leaf] during
 * tls_process_server_certificate before reading SKE: rejecting [leaf] sends a cert alert (42/46/48),
 * whereas accepting [leaf] advances to SKE and sends decode_error (50). */
struct leaf_only_srv {
    SOCKET ls;
    const BYTE *leaf_der;
    DWORD leaf_len;
    int alerts[4];
    int count;
};
static int send_all_sock(SOCKET s, const void *p, int n)
{
    for (int k = 0; k < n; ) { int r = send(s, (const char *)p + k, n - k, 0); if (r <= 0) return 0; k += r; }
    return 1;
}
static int recv_exact_sock(SOCKET s, BYTE *p, int n)
{
    for (int k = 0; k < n; ) { int r = recv(s, (char *)p + k, n - k, 0); if (r <= 0) return 0; k += r; }
    return 1;
}
static DWORD WINAPI leaf_only_thread(void *arg)
{
    struct leaf_only_srv *st = (struct leaf_only_srv *)arg;
    for (int i = 0; i < st->count; i++) {
        st->alerts[i] = -1;
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        DWORD tv = 5000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
        BYTE hdr[5];
        if (recv_exact_sock(c, hdr, 5)) {
            int clen = ((int)hdr[3] << 8) | hdr[4];
            if (clen > 0 && clen <= 16384) {
                BYTE *ch = (BYTE *)malloc((size_t)clen);
                if (ch && recv_exact_sock(c, ch, clen)) {
                    /* ServerHello (TLS 1.2 0x0303, ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 0xc02b + RFC 5746 renegotiation_info) */
                    BYTE sh[4 + 45];
                    memset(sh, 0, sizeof sh);
                    sh[0] = 2; sh[3] = 45;
                    sh[4] = 0x03; sh[5] = 0x03;
                    for (int k = 0; k < 32; k++) sh[6 + k] = (BYTE)(0x11 + k + i);
                    sh[38] = 0;                    /* session_id len */
                    sh[39] = 0xc0; sh[40] = 0x2b;  /* TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
                    sh[41] = 0;                    /* compression null */
                    sh[42] = 0x00; sh[43] = 0x05;  /* extensions length = 5 */
                    sh[44] = 0xff; sh[45] = 0x01;  /* renegotiation_info */
                    sh[46] = 0x00; sh[47] = 0x01;  /* ext data len = 1 */
                    sh[48] = 0x00;                 /* renegotiated_connection len = 0 */
                    /* Certificate handshake message containing ONLY [leaf] (no root CA on wire!) */
                    DWORD c1 = st->leaf_len;
                    DWORD clist = 3 + c1;
                    DWORD cbody = 3 + clist;
                    /* 4-byte truncated ServerKeyExchange to trigger decode_error (50) iff cert accepted */
                    BYTE ske[4] = { 0x0c, 0x00, 0x00, 0x00 };
                    DWORD total = (DWORD)sizeof sh + 4 + cbody + (DWORD)sizeof ske;
                    BYTE *rec = (BYTE *)malloc(5 + total);
                    if (rec) {
                        rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x03;
                        rec[3] = (BYTE)(total >> 8); rec[4] = (BYTE)(total & 0xFF);
                        BYTE *q = rec + 5;
                        memcpy(q, sh, sizeof sh); q += sizeof sh;
                        *q++ = 0x0b; *q++ = (BYTE)(cbody >> 16); *q++ = (BYTE)(cbody >> 8); *q++ = (BYTE)cbody;
                        *q++ = (BYTE)(clist >> 16); *q++ = (BYTE)(clist >> 8); *q++ = (BYTE)clist;
                        *q++ = (BYTE)(c1 >> 16); *q++ = (BYTE)(c1 >> 8); *q++ = (BYTE)c1;
                        memcpy(q, st->leaf_der, c1); q += c1;
                        memcpy(q, ske, sizeof ske);
                        if (send_all_sock(c, rec, (int)(5 + total))) {
                            BYTE rh[5];
                            if (recv_exact_sock(c, rh, 5)) {
                                int rlen = ((int)rh[3] << 8) | rh[4];
                                if (rh[0] == 0x15 && rlen >= 2 && rlen <= 64) {
                                    BYTE ab[64];
                                    if (recv_exact_sock(c, ab, rlen)) st->alerts[i] = ab[1];
                                } else {
                                    st->alerts[i] = 0x100 | rh[0];
                                }
                            }
                        }
                        free(rec);
                    }
                }
                free(ch);
            }
        }
        closesocket(c);
    }
    return 0;
}

/* ---- Topic 397: WinHttpResetAutoProxy & websocket.dll (RFC 6455 + PE EAT) ---- */
#ifndef WINHTTP_RESET_NOTIFY_NETWORK_ALIVE
#define WINHTTP_RESET_NOTIFY_NETWORK_ALIVE 0x00080000
#endif

static void reset_autoproxy_tests(void)
{
    typedef DWORD (WINAPI *reset_fn)(HINTERNET, DWORD);
    HMODULE hwh = GetModuleHandleA("winhttp.dll");
    reset_fn pReset = hwh ? (reset_fn)GetProcAddress(hwh, "WinHttpResetAutoProxy") : NULL;
    CHECK(pReset != NULL, "WinHttpResetAutoProxy export missing");
    if (!pReset) return;

    /* Invalid / wrong handle types */
    CHECK(pReset(NULL, WINHTTP_RESET_STATE) == ERROR_INVALID_HANDLE, "reset NULL handle");
    CHECK(pReset((HINTERNET)(ULONG_PTR)0xdeadbeef, WINHTTP_RESET_STATE) == ERROR_INVALID_HANDLE, "reset bogus handle");

    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    CHECK(s != NULL, "reset open session");
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    CHECK(c != NULL, "reset connect");
    HINTERNET r = get(c, L"GET", L"/hello");
    CHECK(r != NULL, "reset request");

    CHECK(pReset(c, WINHTTP_RESET_STATE) == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "reset connect handle type");
    CHECK(pReset(r, WINHTTP_RESET_STATE) == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "reset request handle type");

    /* 0 and unknown flags are accepted (Win11 26100, winhttp:1038-1041) */
    CHECK(pReset(s, 0) == ERROR_SUCCESS, "reset flags=0");
    CHECK(pReset(s, 0x80000000u) == ERROR_SUCCESS, "reset unknown high bit");
    CHECK(pReset(s, 0x00100000u) == ERROR_SUCCESS, "reset unknown high bit 2");
    CHECK(pReset(s, 0x00000100u) == ERROR_SUCCESS, "reset unknown low bit");

    /* Valid flag combinations */
    CHECK(pReset(s, WINHTTP_RESET_STATE) == ERROR_SUCCESS, "reset STATE");
    CHECK(pReset(s, WINHTTP_RESET_SWPAD_CURRENT_NETWORK) == ERROR_SUCCESS, "reset SWPAD_CURRENT");
    CHECK(pReset(s, WINHTTP_RESET_SWPAD_ALL) == ERROR_SUCCESS, "reset SWPAD_ALL");
    CHECK(pReset(s, WINHTTP_RESET_SCRIPT_CACHE) == ERROR_SUCCESS, "reset SCRIPT_CACHE");
    CHECK(pReset(s, WINHTTP_RESET_ALL) == ERROR_SUCCESS, "reset ALL");
    CHECK(pReset(s, WINHTTP_RESET_NOTIFY_NETWORK_CHANGED) == ERROR_SUCCESS, "reset NETWORK_CHANGED");
    CHECK(pReset(s, WINHTTP_RESET_OUT_OF_PROC) == ERROR_SUCCESS, "reset OUT_OF_PROC");
    CHECK(pReset(s, WINHTTP_RESET_DISCARD_RESOLVERS) == ERROR_SUCCESS, "reset DISCARD_RESOLVERS");
    CHECK(pReset(s, WINHTTP_RESET_NOTIFY_NETWORK_ALIVE) == ERROR_SUCCESS, "reset NETWORK_ALIVE");
    CHECK(pReset(s, WINHTTP_RESET_ALL | WINHTTP_RESET_OUT_OF_PROC |
                    WINHTTP_RESET_DISCARD_RESOLVERS | WINHTTP_RESET_NOTIFY_NETWORK_ALIVE) == ERROR_SUCCESS,
          "reset combined flags");

    /* L3: WinHttpSetOption(WINHTTP_OPTION_PROXY) rejects short buffer with ERROR_INSUFFICIENT_BUFFER (Win11 26100, winhttp:1061) */
    {
        DWORD tiny = 0;
        SetLastError(0);
        CHECK(!WinHttpSetOption(s, WINHTTP_OPTION_PROXY, &tiny, sizeof tiny) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "WinHttpSetOption PROXY short len");
    }

    /* Session remains usable after reset */
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200,
          "request after WinHttpResetAutoProxy");
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

typedef HANDLE TT_WS_HANDLE;
typedef struct {
    int Type;
    PVOID pvValue;
    ULONG ulValueSize;
} TT_WS_PROPERTY;
typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} TT_WS_HTTP_HEADER;
typedef union {
    struct {
        BYTE *pbBuffer;
        ULONG ulBufferLength;
    } Data;
    struct {
        BYTE *pbReason;
        ULONG ulReasonLength;
        USHORT usStatus;
    } CloseStatus;
} TT_WS_BUFFER;

_Static_assert(sizeof(TT_WS_PROPERTY) == (sizeof(void *) == 8 ? 24 : 12), "WEB_SOCKET_PROPERTY ABI");
_Static_assert(sizeof(TT_WS_HTTP_HEADER) == (sizeof(void *) == 8 ? 32 : 16), "WEB_SOCKET_HTTP_HEADER ABI");
_Static_assert(sizeof(TT_WS_BUFFER) == (sizeof(void *) == 8 ? 16 : 12), "WEB_SOCKET_BUFFER ABI");

enum {
    TT_WS_PROP_RECV_BUF = 0,
    TT_WS_PROP_SEND_BUF = 1,
    TT_WS_PROP_DISABLE_MASK = 2,
    TT_WS_PROP_KEEPALIVE = 5,
    TT_WS_PROP_VERSIONS = 6,
};
enum {
    TT_WS_QUEUE_SEND = 1,
    TT_WS_QUEUE_RECV = 2,
    TT_WS_QUEUE_ALL  = 3,
};
enum {
    TT_WS_ACT_NONE = 0,
    TT_WS_ACT_SEND_NET = 1,
    TT_WS_ACT_SEND_DONE = 2,
    TT_WS_ACT_RECV_NET = 3,
    TT_WS_ACT_RECV_DONE = 4,
};
#define TT_WS_BUF_UTF8_MSG    0x80000000u
#define TT_WS_BUF_UTF8_FRAG   0x80000001u
#define TT_WS_BUF_BIN_MSG     0x80000002u
#define TT_WS_BUF_BIN_FRAG    0x80000003u
#define TT_WS_BUF_CLOSE       0x80000004u
#define TT_WS_BUF_PING_PONG   0x80000005u
#define TT_WS_BUF_UNSOL_PONG  0x80000006u

typedef HRESULT (WINAPI *ws_create_fn)(const TT_WS_PROPERTY *, ULONG, TT_WS_HANDLE *);
typedef void    (WINAPI *ws_void_fn)(TT_WS_HANDLE);
typedef HRESULT (WINAPI *ws_get_global_fn)(int, PVOID, ULONG *);
typedef HRESULT (WINAPI *ws_begin_cli_fn)(TT_WS_HANDLE, const char **, ULONG, const char **, ULONG,
                                          const TT_WS_HTTP_HEADER *, ULONG, TT_WS_HTTP_HEADER **, ULONG *);
typedef HRESULT (WINAPI *ws_end_cli_fn)(TT_WS_HANDLE, const TT_WS_HTTP_HEADER *, ULONG, ULONG *, ULONG *, ULONG *);
typedef HRESULT (WINAPI *ws_begin_srv_fn)(TT_WS_HANDLE, const char *, const char **, ULONG,
                                          const TT_WS_HTTP_HEADER *, ULONG, TT_WS_HTTP_HEADER **, ULONG *);
typedef HRESULT (WINAPI *ws_end_srv_fn)(TT_WS_HANDLE);
typedef HRESULT (WINAPI *ws_send_fn)(TT_WS_HANDLE, DWORD, TT_WS_BUFFER *, PVOID);
typedef HRESULT (WINAPI *ws_recv_fn)(TT_WS_HANDLE, TT_WS_BUFFER *, PVOID);
typedef HRESULT (WINAPI *ws_get_act_fn)(TT_WS_HANDLE, int, TT_WS_BUFFER *, ULONG *, int *, DWORD *, PVOID *, PVOID *);
typedef void    (WINAPI *ws_comp_act_fn)(TT_WS_HANDLE, PVOID, ULONG);

struct ws_api {
    ws_create_fn CreateClient;
    ws_create_fn CreateServer;
    ws_void_fn DeleteHandle;
    ws_void_fn AbortHandle;
    ws_get_global_fn GetGlobalProperty;
    ws_begin_cli_fn BeginClientHandshake;
    ws_end_cli_fn EndClientHandshake;
    ws_begin_srv_fn BeginServerHandshake;
    ws_end_srv_fn EndServerHandshake;
    ws_send_fn Send;
    ws_recv_fn Receive;
    ws_get_act_fn GetAction;
    ws_comp_act_fn CompleteAction;
};

static int ws_pump_send(const struct ws_api *a, TT_WS_HANDLE h, BYTE *wire, size_t wire_cap,
                        size_t *wire_len, PVOID *done_ctx, int *saw_done)
{
    *wire_len = 0;
    if (done_ctx) *done_ctx = NULL;
    if (saw_done) *saw_done = 0;
    for (int iter = 0; iter < 512; iter++) {
        TT_WS_BUFFER b[2];
        ULONG bc = 2;
        int act = 0;
        DWORD bt = 0;
        PVOID app_ctx = NULL, act_ctx = NULL;
        HRESULT hr = a->GetAction(h, TT_WS_QUEUE_SEND, b, &bc, &act, &bt, &app_ctx, &act_ctx);
        if (FAILED(hr)) return -1;
        if (act == TT_WS_ACT_NONE) return 0;
        if (act == TT_WS_ACT_SEND_NET) {
            ULONG copied = 0;
            for (ULONG i = 0; i < bc; i++) {
                if (*wire_len + b[i].Data.ulBufferLength > wire_cap) return -2;
                memcpy(wire + *wire_len, b[i].Data.pbBuffer, b[i].Data.ulBufferLength);
                *wire_len += b[i].Data.ulBufferLength;
                copied += b[i].Data.ulBufferLength;
            }
            a->CompleteAction(h, act_ctx, copied);
        } else if (act == TT_WS_ACT_SEND_DONE) {
            if (done_ctx) *done_ctx = app_ctx;
            if (saw_done) (*saw_done)++;
            a->CompleteAction(h, act_ctx, 0);
        } else {
            return -3;
        }
    }
    return -4;
}

static int ws_pump_recv_one(const struct ws_api *a, TT_WS_HANDLE h, const BYTE *wire, size_t wire_len,
                            size_t *wire_pos, BYTE *out, size_t out_cap, size_t *out_len,
                            DWORD *out_type, USHORT *close_status, PVOID *out_ctx)
{
    *out_len = 0;
    if (out_type) *out_type = 0;
    if (close_status) *close_status = 0;
    if (out_ctx) *out_ctx = NULL;
    for (int iter = 0; iter < 512; iter++) {
        TT_WS_BUFFER b[2];
        ULONG bc = 2;
        int act = 0;
        DWORD bt = 0;
        PVOID app_ctx = NULL, act_ctx = NULL;
        HRESULT hr = a->GetAction(h, TT_WS_QUEUE_RECV, b, &bc, &act, &bt, &app_ctx, &act_ctx);
        if (FAILED(hr)) return (int)hr;
        if (act == TT_WS_ACT_NONE) return 1;
        if (act == TT_WS_ACT_RECV_NET) {
            size_t avail = wire_len - *wire_pos;
            size_t n = avail < b[0].Data.ulBufferLength ? avail : b[0].Data.ulBufferLength;
            if (n > 0) {
                memcpy(b[0].Data.pbBuffer, wire + *wire_pos, n);
                *wire_pos += n;
            }
            a->CompleteAction(h, act_ctx, (ULONG)n);
        } else if (act == TT_WS_ACT_RECV_DONE) {
            if (out_type) *out_type = bt;
            if (out_ctx) *out_ctx = app_ctx;
            if (bt == TT_WS_BUF_CLOSE) {
                if (close_status) *close_status = b[0].CloseStatus.usStatus;
                ULONG rl = b[0].CloseStatus.ulReasonLength;
                if (rl > out_cap) rl = (ULONG)out_cap;
                if (rl && b[0].CloseStatus.pbReason) memcpy(out, b[0].CloseStatus.pbReason, rl);
                *out_len = rl;
            } else {
                ULONG dl = b[0].Data.ulBufferLength;
                if (dl > out_cap) dl = (ULONG)out_cap;
                if (dl && b[0].Data.pbBuffer) memcpy(out, b[0].Data.pbBuffer, dl);
                *out_len = dl;
            }
            a->CompleteAction(h, act_ctx, 0);
            return 0;
        } else {
            return -5;
        }
    }
    return -6;
}

static void websocket_dll_tests(void)
{
    static const char *const expect_names[13] = {
        "WebSocketAbortHandle",
        "WebSocketBeginClientHandshake",
        "WebSocketBeginServerHandshake",
        "WebSocketCompleteAction",
        "WebSocketCreateClientHandle",
        "WebSocketCreateServerHandle",
        "WebSocketDeleteHandle",
        "WebSocketEndClientHandshake",
        "WebSocketEndServerHandshake",
        "WebSocketGetAction",
        "WebSocketGetGlobalProperty",
        "WebSocketReceive",
        "WebSocketSend",
    };

    HMODULE mod = LoadLibraryA("websocket.dll");
    CHECK(mod != NULL, "LoadLibraryA(websocket.dll)");
    if (!mod) return;

    /* 1. Verify synthetic PE IMAGE_EXPORT_DIRECTORY exposes all 13 exports */
    {
        const BYTE *base = (const BYTE *)mod;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "websocket.dll DOS MZ");
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        CHECK(nt->Signature == IMAGE_NT_SIGNATURE, "websocket.dll PE sig");
        DWORD eat_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        CHECK(eat_rva != 0, "websocket.dll EAT RVA non-zero");
        if (eat_rva) {
            const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + eat_rva);
            CHECK(ed->NumberOfNames == 13, "websocket.dll EAT NumberOfNames=%lu (want 13)", ed->NumberOfNames);
            const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
            int found = 0;
            for (int k = 0; k < 13; k++) {
                int hit = 0;
                for (DWORD i = 0; i < ed->NumberOfNames; i++) {
                    if (!strcmp((const char *)(base + names[i]), expect_names[k])) { hit = 1; break; }
                }
                CHECK(hit, "websocket.dll EAT missing %s", expect_names[k]);
                found += hit;
            }
            CHECK(found == 13, "websocket.dll EAT matched %d/13", found);
        }
    }

    struct ws_api a = {
        (ws_create_fn)GetProcAddress(mod, "WebSocketCreateClientHandle"),
        (ws_create_fn)GetProcAddress(mod, "WebSocketCreateServerHandle"),
        (ws_void_fn)GetProcAddress(mod, "WebSocketDeleteHandle"),
        (ws_void_fn)GetProcAddress(mod, "WebSocketAbortHandle"),
        (ws_get_global_fn)GetProcAddress(mod, "WebSocketGetGlobalProperty"),
        (ws_begin_cli_fn)GetProcAddress(mod, "WebSocketBeginClientHandshake"),
        (ws_end_cli_fn)GetProcAddress(mod, "WebSocketEndClientHandshake"),
        (ws_begin_srv_fn)GetProcAddress(mod, "WebSocketBeginServerHandshake"),
        (ws_end_srv_fn)GetProcAddress(mod, "WebSocketEndServerHandshake"),
        (ws_send_fn)GetProcAddress(mod, "WebSocketSend"),
        (ws_recv_fn)GetProcAddress(mod, "WebSocketReceive"),
        (ws_get_act_fn)GetProcAddress(mod, "WebSocketGetAction"),
        (ws_comp_act_fn)GetProcAddress(mod, "WebSocketCompleteAction"),
    };
    CHECK(a.CreateClient && a.CreateServer && a.DeleteHandle && a.AbortHandle &&
          a.GetGlobalProperty && a.BeginClientHandshake && a.EndClientHandshake &&
          a.BeginServerHandshake && a.EndServerHandshake && a.Send && a.Receive &&
          a.GetAction && a.CompleteAction, "all 13 GetProcAddress resolved");
    if (!a.CreateClient || !a.GetAction) { FreeLibrary(mod); return; }

    /* 2. Global property queries */
    {
        ULONG sz = 2, ver = 0;
        HRESULT hr = a.GetGlobalProperty(TT_WS_PROP_VERSIONS, NULL, &sz);
        CHECK(hr == E_INVALIDARG && sz == 2, "global prop NULL pvValue hr=%#lx sz=%lu", hr, sz);
        hr = a.GetGlobalProperty(TT_WS_PROP_VERSIONS, &ver, &sz);
        CHECK(hr == (HRESULT)0x8007007AL && sz == sizeof(ULONG), "global prop size query hr=%#lx sz=%lu", hr, sz);
        hr = a.GetGlobalProperty(TT_WS_PROP_VERSIONS, &ver, &sz);
        CHECK(hr == S_OK && ver == 13 && sz == sizeof(ULONG), "global prop version=%lu hr=%#lx", ver, hr);
        ULONG ka = 0; sz = sizeof ka;
        CHECK(a.GetGlobalProperty(TT_WS_PROP_KEEPALIVE, &ka, &sz) == S_OK && ka > 0, "global prop keepalive=%lu", ka);
        CHECK(a.GetGlobalProperty(99, &ka, &sz) == E_INVALIDARG, "global prop invalid type");
    }

    /* 3. RFC 6455 Client <-> Server handshake + subprotocol/extension negotiation + negative checks */
    ULONG bsz = 1024;
    TT_WS_PROPERTY props[2] = {
        { TT_WS_PROP_RECV_BUF, &bsz, sizeof bsz },
        { TT_WS_PROP_SEND_BUF, &bsz, sizeof bsz },
    };
    TT_WS_HANDLE cli = NULL, srv = NULL;
    CHECK(a.CreateClient(props, 2, &cli) == S_OK && cli != NULL, "CreateClient");
    CHECK(a.CreateServer(props, 2, &srv) == S_OK && srv != NULL, "CreateServer");

    const char *subprotos[2] = { "chat", "superchat" };
    const char *exts[1] = { "permessage-deflate" };
    TT_WS_HTTP_HEADER *cli_hdrs = NULL;
    ULONG cli_cnt = 0;
    CHECK(a.BeginClientHandshake(cli, subprotos, 2, exts, 1, NULL, 0, &cli_hdrs, &cli_cnt) == S_OK && cli_cnt >= 6,
          "BeginClientHandshake cnt=%lu", cli_cnt);

    /* Negative server handshake: wrong version (8) and bad key */
    {
        TT_WS_HANDLE bad_srv = NULL;
        CHECK(a.CreateServer(NULL, 0, &bad_srv) == S_OK, "CreateServer bad_srv");
        TT_WS_HTTP_HEADER bad_ver[5] = {
            { (char *)"Host", 4, (char *)"localhost", 9 },
            { (char *)"Upgrade", 7, (char *)"websocket", 9 },
            { (char *)"Connection", 10, (char *)"Upgrade", 7 },
            { (char *)"Sec-WebSocket-Version", 21, (char *)"8", 1 },
            { (char *)"Sec-WebSocket-Key", 17, (char *)"dGhlIHNhbXBsZSBub25jZQ==", 24 },
        };
        TT_WS_HTTP_HEADER *rh = NULL; ULONG rc = 0;
        CHECK(a.BeginServerHandshake(bad_srv, NULL, NULL, 0, bad_ver, 5, &rh, &rc) == (HRESULT)0x83760005L,
              "server reject version 8");
        bad_ver[3].pcValue = (char *)"13"; bad_ver[3].ulValueLength = 2;
        bad_ver[4].pcValue = (char *)"not-16-bytes"; bad_ver[4].ulValueLength = 12;
        CHECK(a.BeginServerHandshake(bad_srv, NULL, NULL, 0, bad_ver, 5, &rh, &rc) == (HRESULT)0x83760002L,
              "server reject bad key");
        a.DeleteHandle(bad_srv);
    }

    TT_WS_HTTP_HEADER srv_req_hdrs[16];
    ULONG srv_req_cnt = cli_cnt < 15 ? cli_cnt : 15;
    memcpy(srv_req_hdrs, cli_hdrs, srv_req_cnt * sizeof(TT_WS_HTTP_HEADER));
    srv_req_hdrs[srv_req_cnt].pcName = (char *)"Host";
    srv_req_hdrs[srv_req_cnt].ulNameLength = 4;
    srv_req_hdrs[srv_req_cnt].pcValue = (char *)"localhost";
    srv_req_hdrs[srv_req_cnt].ulValueLength = 9;
    srv_req_cnt++;

    TT_WS_HTTP_HEADER *srv_hdrs = NULL;
    ULONG srv_cnt = 0;
    const char *sel_exts[1] = { "permessage-deflate" };
    CHECK(a.BeginServerHandshake(srv, "superchat", sel_exts, 1, srv_req_hdrs, srv_req_cnt, &srv_hdrs, &srv_cnt) == S_OK && srv_cnt >= 5,
          "BeginServerHandshake cnt=%lu", srv_cnt);

    /* Negative client EndHandshake: tampered Sec-WebSocket-Accept must fail */
    {
        TT_WS_HTTP_HEADER tampered[3] = {
            { (char *)"Upgrade", 7, (char *)"websocket", 9 },
            { (char *)"Connection", 10, (char *)"Upgrade", 7 },
            { (char *)"Sec-WebSocket-Accept", 20, (char *)"AAAAAAAAAAAAAAAAAAAAAAAAAAA=", 28 },
        };
        CHECK(a.EndClientHandshake(cli, tampered, 3, NULL, NULL, NULL) == (HRESULT)0x83760002L,
              "client reject wrong Sec-WebSocket-Accept");
    }

    ULONG sel_ext_idx[2] = { 99, 99 }, sel_ext_cnt = 2, sel_proto_idx = 99;
    CHECK(a.EndClientHandshake(cli, srv_hdrs, srv_cnt, sel_ext_idx, &sel_ext_cnt, &sel_proto_idx) == S_OK &&
          sel_proto_idx == 1 && sel_ext_cnt == 1 && sel_ext_idx[0] == 0,
          "EndClientHandshake proto=%lu ext_cnt=%lu ext0=%lu", sel_proto_idx, sel_ext_cnt, sel_ext_idx[0]);
    CHECK(a.EndServerHandshake(srv) == S_OK, "EndServerHandshake");

    /* 4. Masked Client -> Server UTF-8 message roundtrip */
    static BYTE wire[80000], rbuf[80000];
    {
        const char *msg = "Hello, WebSocket! \xC3\xA9";
        TT_WS_BUFFER sb; memset(&sb, 0, sizeof sb);
        sb.Data.pbBuffer = (BYTE *)msg;
        sb.Data.ulBufferLength = (ULONG)strlen(msg);
        CHECK(a.Send(cli, TT_WS_BUF_UTF8_MSG, &sb, (PVOID)0x101) == S_OK, "cli send utf8");
        size_t wlen = 0; PVOID dctx = NULL; int sdone = 0;
        CHECK(ws_pump_send(&a, cli, wire, sizeof wire, &wlen, &dctx, &sdone) == 0 &&
              sdone == 1 && dctx == (PVOID)0x101 && wlen == 2 + 4 + strlen(msg),
              "cli pump send utf8 wlen=%zu sdone=%d", wlen, sdone);
        CHECK((wire[0] == 0x81) && ((wire[1] & 0x80) != 0) && memcmp(wire + 6, msg, strlen(msg)) != 0,
              "cli frame masked on wire b0=%#x b1=%#x", wire[0], wire[1]);

        CHECK(a.Receive(srv, NULL, (PVOID)0x202) == S_OK, "srv queue recv utf8");
        size_t wpos = 0, olen = 0; DWORD otype = 0; PVOID rctx = NULL;
        CHECK(ws_pump_recv_one(&a, srv, wire, wlen, &wpos, rbuf, sizeof rbuf, &olen, &otype, NULL, &rctx) == 0 &&
              otype == TT_WS_BUF_UTF8_MSG && olen == strlen(msg) && !memcmp(rbuf, msg, olen) && rctx == (PVOID)0x202,
              "srv recv utf8 type=%#lx len=%zu", otype, olen);
    }

    /* 5. Unmasked Server -> Client binary message (300 bytes -> 16-bit extended length) */
    {
        BYTE bin[300];
        for (int i = 0; i < 300; i++) bin[i] = (BYTE)((i * 13 + 5) & 0xFF);
        TT_WS_BUFFER sb; memset(&sb, 0, sizeof sb);
        sb.Data.pbBuffer = bin; sb.Data.ulBufferLength = sizeof bin;
        CHECK(a.Send(srv, TT_WS_BUF_BIN_MSG, &sb, (PVOID)0x303) == S_OK, "srv send bin 300");
        size_t wlen = 0; PVOID dctx = NULL; int sdone = 0;
        CHECK(ws_pump_send(&a, srv, wire, sizeof wire, &wlen, &dctx, &sdone) == 0 &&
              sdone == 1 && wlen == 4 + sizeof bin && wire[0] == 0x82 && wire[1] == 126,
              "srv pump bin 300 wlen=%zu", wlen);

        TT_WS_BUFFER rb_in; memset(&rb_in, 0, sizeof rb_in);
        BYTE caller_buf[512];
        rb_in.Data.pbBuffer = caller_buf; rb_in.Data.ulBufferLength = sizeof caller_buf;
        CHECK(a.Receive(cli, &rb_in, (PVOID)0x404) == S_OK, "cli recv bin 300");
        size_t wpos = 0, olen = 0; DWORD otype = 0; PVOID rctx = NULL;
        CHECK(ws_pump_recv_one(&a, cli, wire, wlen, &wpos, rbuf, sizeof rbuf, &olen, &otype, NULL, &rctx) == 0 &&
              otype == TT_WS_BUF_BIN_MSG && olen == sizeof bin && !memcmp(caller_buf, bin, sizeof bin) && rctx == (PVOID)0x404,
              "cli recv bin 300 ok");
    }

    /* 6. Fragmented UTF-8 message across 3 frames + large 70000-byte binary frame (64-bit length + chunked send/recv) */
    {
        const char *f1 = "frag-1-", *f2 = "frag-2-", *f3 = "end";
        TT_WS_BUFFER sb1 = { .Data = { (BYTE *)f1, 7 } };
        TT_WS_BUFFER sb2 = { .Data = { (BYTE *)f2, 7 } };
        TT_WS_BUFFER sb3 = { .Data = { (BYTE *)f3, 3 } };
        CHECK(a.Send(cli, TT_WS_BUF_UTF8_FRAG, &sb1, (PVOID)1) == S_OK &&
              a.Send(cli, TT_WS_BUF_UTF8_FRAG, &sb2, (PVOID)2) == S_OK &&
              a.Send(cli, TT_WS_BUF_UTF8_MSG,  &sb3, (PVOID)3) == S_OK, "cli send 3 fragments");
        size_t wlen = 0; int sdone = 0;
        CHECK(ws_pump_send(&a, cli, wire, sizeof wire, &wlen, NULL, &sdone) == 0 && sdone == 3, "pump 3 fragments");
        char assembled[64] = ""; size_t alen = 0, wpos = 0;
        DWORD types[3] = { 0, 0, 0 };
        for (int i = 0; i < 3; i++) {
            CHECK(a.Receive(srv, NULL, (PVOID)(ULONG_PTR)(10 + i)) == S_OK, "srv queue frag %d", i);
            size_t olen = 0;
            CHECK(ws_pump_recv_one(&a, srv, wire, wlen, &wpos, rbuf, sizeof rbuf, &olen, &types[i], NULL, NULL) == 0,
                  "srv recv frag %d", i);
            memcpy(assembled + alen, rbuf, olen); alen += olen;
        }
        assembled[alen] = 0;
        CHECK(types[0] == TT_WS_BUF_UTF8_FRAG && types[1] == TT_WS_BUF_UTF8_FRAG && types[2] == TT_WS_BUF_UTF8_MSG &&
              !strcmp(assembled, "frag-1-frag-2-end"), "fragments '%s'", assembled);

        static BYTE big[70000], big_out[70000];
        for (size_t i = 0; i < sizeof big; i++) big[i] = (BYTE)((i * 29 + 11) & 0xFF);
        TT_WS_BUFFER sbig = { .Data = { big, sizeof big } };
        CHECK(a.Send(cli, TT_WS_BUF_BIN_MSG, &sbig, (PVOID)0x70) == S_OK, "cli send 70000");
        wlen = 0; sdone = 0;
        CHECK(ws_pump_send(&a, cli, wire, sizeof wire, &wlen, NULL, &sdone) == 0 && sdone == 1 &&
              wlen == 2 + 8 + 4 + sizeof big && (wire[1] & 0x7F) == 127, "cli pump 70000 wlen=%zu", wlen);
        size_t got_total = 0; wpos = 0; DWORD last_type = 0;
        while (got_total < sizeof big) {
            CHECK(a.Receive(srv, NULL, NULL) == S_OK, "srv queue big");
            size_t olen = 0;
            CHECK(ws_pump_recv_one(&a, srv, wire, wlen, &wpos, rbuf, sizeof rbuf, &olen, &last_type, NULL, NULL) == 0,
                  "srv recv big chunk");
            memcpy(big_out + got_total, rbuf, olen);
            got_total += olen;
        }
        CHECK(got_total == sizeof big && last_type == TT_WS_BUF_BIN_MSG && !memcmp(big, big_out, sizeof big),
              "70000-byte binary roundtrip");
    }

    /* 7. PING -> automatic PONG reply + CLOSE handshake */
    {
        const char *pmsg = "ping42", *after = "after-ping";
        TT_WS_BUFFER sp = { .Data = { (BYTE *)pmsg, 6 } };
        TT_WS_BUFFER sa = { .Data = { (BYTE *)after, 10 } };
        CHECK(a.Send(cli, TT_WS_BUF_PING_PONG, &sp, (PVOID)0x50) == E_INVALIDARG, "cli send ping with buffer rejected");
        CHECK(a.Send(cli, TT_WS_BUF_UTF8_MSG, &sa, (PVOID)0x51) == S_OK, "cli send after-ping");
        /* Prepend masked wire PING("ping42") before client's text frame */
        const BYTE ping_wire[12] = { 0x89, 0x86, 0, 0, 0, 0, 'p', 'i', 'n', 'g', '4', '2' };
        memcpy(wire, ping_wire, sizeof ping_wire);
        size_t wlen = 0; int sdone = 0;
        CHECK(ws_pump_send(&a, cli, wire + sizeof ping_wire, sizeof wire - sizeof ping_wire, &wlen, NULL, &sdone) == 0 && sdone == 1, "pump msg");
        wlen += sizeof ping_wire;

        CHECK(a.Receive(srv, NULL, (PVOID)0x52) == S_OK, "srv recv after ping");
        size_t wpos = 0, olen = 0; DWORD otype = 0;
        CHECK(ws_pump_recv_one(&a, srv, wire, wlen, &wpos, rbuf, sizeof rbuf, &olen, &otype, NULL, NULL) == 0 &&
              otype == TT_WS_BUF_UTF8_MSG && olen == 10 && !memcmp(rbuf, after, 10),
              "srv transparently handled ping and delivered after-ping");

        /* Server send queue must now contain automatic unmasked PONG frame with "ping42" */
        BYTE pong_wire[128]; size_t pwlen = 0; int pdone = 0;
        CHECK(ws_pump_send(&a, srv, pong_wire, sizeof pong_wire, &pwlen, NULL, &pdone) == 0 &&
              pdone == 0 && pwlen == 8 && pong_wire[0] == 0x8A && pong_wire[1] == 6 &&
              !memcmp(pong_wire + 2, pmsg, 6), "auto pong frame pwlen=%zu b0=%#x", pwlen, pong_wire[0]);

        /* Client CLOSE(1000, "goodbye") -> Server receives CloseStatus */
        TT_WS_BUFFER sc; memset(&sc, 0, sizeof sc);
        sc.CloseStatus.pbReason = (BYTE *)"goodbye";
        sc.CloseStatus.ulReasonLength = 7;
        sc.CloseStatus.usStatus = 1000;
        CHECK(a.Send(cli, TT_WS_BUF_CLOSE, &sc, (PVOID)0x60) == S_OK, "cli send close");
        wlen = 0; sdone = 0;
        CHECK(ws_pump_send(&a, cli, wire, sizeof wire, &wlen, NULL, &sdone) == 0 && sdone == 1, "pump close");
        CHECK(a.Receive(srv, NULL, (PVOID)0x61) == S_OK, "srv queue recv close");
        wpos = 0; olen = 0; otype = 0; USHORT cstat = 0;
        CHECK(ws_pump_recv_one(&a, srv, wire, wlen, &wpos, rbuf, sizeof rbuf, &olen, &otype, &cstat, NULL) == 0 &&
              otype == TT_WS_BUF_CLOSE && cstat == 1000 && olen == 7 && !memcmp(rbuf, "goodbye", 7),
              "srv recv close status=%u len=%zu", cstat, olen);
    }

    /* 8. Abort & Delete safety */
    {
        a.AbortHandle(cli);
        TT_WS_BUFFER sb = { .Data = { (BYTE *)"x", 1 } };
        CHECK(a.Send(cli, TT_WS_BUF_UTF8_MSG, &sb, NULL) == (HRESULT)0x8000000EL, "send after abort");
        CHECK(a.Receive(cli, NULL, NULL) == (HRESULT)0x8000000EL, "recv after abort");
        TT_WS_BUFFER b[1]; ULONG bc = 1; int act = 99; PVOID actx = (PVOID)1;
        CHECK(a.GetAction(cli, TT_WS_QUEUE_ALL, b, &bc, &act, NULL, NULL, &actx) == S_OK && act == TT_WS_ACT_NONE,
              "GetAction after abort");
        a.DeleteHandle(cli);
        a.DeleteHandle(cli);   /* double delete safe */
        a.DeleteHandle(NULL);  /* NULL delete safe */
        a.DeleteHandle(srv);
    }

    /* 9. Review 397 regressions: C1 (mid-frame PING/PONG wire order & coalescing),
     * H1 (non-minimal lengths), H2 (oversized send guard), M2 (pre-queued recv after CLOSE),
     * M3 (fail-fast UTF-8 2nd byte), L4 (zero buf_count on recv error) */
    {
        /* C1: server sends 200-byte binary frame in 32-byte chunks; client sends 2 PINGs mid-frame */
        ULONG small_bsz = 32;
        TT_WS_PROPERTY sp[2] = {
            { TT_WS_PROP_RECV_BUF, &small_bsz, sizeof small_bsz },
            { TT_WS_PROP_SEND_BUF, &small_bsz, sizeof small_bsz },
        };
        TT_WS_HANDLE c2 = NULL, s2 = NULL;
        CHECK(a.CreateClient(sp, 2, &c2) == S_OK && a.CreateServer(sp, 2, &s2) == S_OK, "C1 create");
        TT_WS_HTTP_HEADER *ch = NULL, *sh = NULL; ULONG cc = 0, sc = 0;
        TT_WS_HTTP_HEADER ch_host[16];
        CHECK(a.BeginClientHandshake(c2, NULL, 0, NULL, 0, NULL, 0, &ch, &cc) == S_OK && cc < 16, "C1 client hs");
        memcpy(ch_host, ch, cc * sizeof(TT_WS_HTTP_HEADER));
        ch_host[cc] = (TT_WS_HTTP_HEADER){ (char *)"Host", 4, (char *)"localhost", 9 };
        CHECK(a.BeginServerHandshake(s2, NULL, NULL, 0, ch_host, cc + 1, &sh, &sc) == S_OK &&
              a.EndClientHandshake(c2, sh, sc, NULL, NULL, NULL) == S_OK &&
              a.EndServerHandshake(s2) == S_OK, "C1 handshake");

        BYTE payload200[200];
        for (int i = 0; i < 200; i++) payload200[i] = (BYTE)(i ^ 0x5A);
        TT_WS_BUFFER sbuf200 = { .Data = { payload200, sizeof payload200 } };
        CHECK(a.Send(s2, TT_WS_BUF_BIN_MSG, &sbuf200, (PVOID)0xC1) == S_OK, "C1 server send 200");

        /* Emit ONLY the first 32-byte chunk of the 200-byte frame */
        BYTE s_wire[512]; size_t s_wlen = 0;
        {
            TT_WS_BUFFER b[2]; ULONG bc = 2; int act = 0; DWORD bt = 0; PVOID app = NULL, actx = NULL;
            CHECK(a.GetAction(s2, TT_WS_QUEUE_SEND, b, &bc, &act, &bt, &app, &actx) == S_OK &&
                  act == TT_WS_ACT_SEND_NET && b[0].Data.ulBufferLength == 32, "C1 first chunk 32B");
            memcpy(s_wire, b[0].Data.pbBuffer, 32);
            s_wlen = 32;
            a.CompleteAction(s2, actx, 32);
        }

        /* Now client sends two masked wire PINGs ("p1", "p2") while server is mid-frame */
        TT_WS_BUFFER tail = { .Data = { (BYTE *)"ok", 2 } };
        CHECK(a.Send(c2, TT_WS_BUF_UTF8_MSG, &tail, NULL) == S_OK, "C1 cli ok");
        BYTE c_wire[256];
        const BYTE pings[16] = { 0x89, 0x82, 0, 0, 0, 0, 'p', '1', 0x89, 0x82, 0, 0, 0, 0, 'p', '2' };
        memcpy(c_wire, pings, sizeof pings);
        size_t c_wlen = 0; int cdone = 0;
        CHECK(ws_pump_send(&a, c2, c_wire + sizeof pings, sizeof c_wire - sizeof pings, &c_wlen, NULL, &cdone) == 0 && cdone == 1, "C1 pump ok");
        c_wlen += sizeof pings;
        CHECK(a.Receive(s2, NULL, NULL) == S_OK, "C1 srv recv pings");
        size_t cwpos = 0, olen = 0; DWORD otype = 0;
        CHECK(ws_pump_recv_one(&a, s2, c_wire, c_wlen, &cwpos, rbuf, sizeof rbuf, &olen, &otype, NULL, NULL) == 0 &&
              otype == TT_WS_BUF_UTF8_MSG && olen == 2 && !memcmp(rbuf, "ok", 2), "C1 srv consumed pings+ok");

        /* Finish pumping server sends: remaining 200-byte frame FIRST, then coalesced PONG "p2" AFTER */
        size_t rem_wlen = 0; int sdone = 0;
        CHECK(ws_pump_send(&a, s2, s_wire + s_wlen, sizeof s_wire - s_wlen, &rem_wlen, NULL, &sdone) == 0 &&
              sdone == 1, "C1 finish server send sdone=%d", sdone);
        s_wlen += rem_wlen;
        /* Exact wire layout: 4+200 bytes for binary frame, followed by 2+2 bytes for coalesced PONG "p2" */
        CHECK(s_wlen == 204 + 4 && s_wire[204] == 0x8A && s_wire[205] == 2 &&
              s_wire[206] == 'p' && s_wire[207] == '2',
              "C1 PONG appended after frame boundary s_wlen=%zu", s_wlen);

        /* Client decodes the full 200-byte frame cleanly without corruption */
        BYTE c_out[256]; size_t c_got = 0, swpos = 0; DWORD last_t = 0;
        while (c_got < sizeof payload200) {
            CHECK(a.Receive(c2, NULL, NULL) == S_OK, "C1 cli queue recv");
            size_t chunk = 0;
            CHECK(ws_pump_recv_one(&a, c2, s_wire, s_wlen, &swpos, rbuf, sizeof rbuf, &chunk, &last_t, NULL, NULL) == 0,
                  "C1 cli recv chunk");
            memcpy(c_out + c_got, rbuf, chunk);
            c_got += chunk;
        }
        CHECK(c_got == sizeof payload200 && last_t == TT_WS_BUF_BIN_MSG &&
              !memcmp(c_out, payload200, sizeof payload200), "C1 client received intact 200B frame");

        /* H2: oversized ulBufferLength must fail cleanly with E_OUTOFMEMORY */
        {
            BYTE dummy = 0;
            TT_WS_BUFFER huge = { .Data = { &dummy, 0xFFFFFFF8u } };
            CHECK(a.Send(c2, TT_WS_BUF_BIN_MSG, &huge, NULL) == (HRESULT)0x8007000EL, "H2 oversized send rejected");
        }

        /* M3: fail-fast UTF-8 validation on invalid 2nd byte (surrogate 0xED 0xA0 with FIN=0) */
        {
            BYTE bad_utf8[2] = { 0xED, 0xA0 };
            TT_WS_BUFFER bu = { .Data = { bad_utf8, 2 } };
            CHECK(a.Send(c2, TT_WS_BUF_UTF8_FRAG, &bu, NULL) == (HRESULT)0x83760002L, "M3 send surrogate 2nd byte");
        }

        /* M2: pre-queue two WebSocketReceive calls before CLOSE; second must NOT read post-close bytes */
        {
            TT_WS_BUFFER cls = { .CloseStatus = { NULL, 0, 1000 } };
            CHECK(a.Send(c2, TT_WS_BUF_CLOSE, &cls, NULL) == S_OK, "M2 cli close");
            size_t clw = 0; int cd = 0;
            CHECK(ws_pump_send(&a, c2, c_wire, sizeof c_wire, &clw, NULL, &cd) == 0 && cd == 1, "M2 pump close");
            CHECK(a.Receive(s2, NULL, (PVOID)1) == S_OK && a.Receive(s2, NULL, (PVOID)2) == S_OK, "M2 pre-queue 2 recvs");
            size_t p = 0, ol = 0; DWORD ot = 0; USHORT cs = 0;
            CHECK(ws_pump_recv_one(&a, s2, c_wire, clw, &p, rbuf, sizeof rbuf, &ol, &ot, &cs, NULL) == 0 &&
                  ot == TT_WS_BUF_CLOSE && cs == 1000, "M2 first recv got CLOSE");
            TT_WS_BUFFER b[1]; ULONG bc = 1; int act = 99; PVOID actx = NULL;
            CHECK(a.GetAction(s2, TT_WS_QUEUE_RECV, b, &bc, &act, NULL, NULL, &actx) == S_OK &&
                  act == TT_WS_ACT_NONE && bc == 0, "M2 second pre-queued recv stopped act=%d bc=%lu", act, bc);
            CHECK(a.Receive(s2, NULL, NULL) == (HRESULT)0x83760001L, "M2 post-close Receive rejected");
        }
        a.DeleteHandle(c2);
        a.DeleteHandle(s2);

        /* H1 & M3 & L4 on fresh client/server handles: non-minimal lengths & fail-fast RX UTF-8 */
        const BYTE cases[4][12] = {
            /* len7==126 with plen=5 (<126) */
            { 0x82, 0x7E, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o' },
            /* control PING with len7==126 and plen=2 */
            { 0x89, 0x7E, 0x00, 0x02, 'h', 'i' },
            /* len7==127 with plen=256 (<65536) */
            { 0x82, 0x7F, 0, 0, 0, 0, 0, 0, 0x01, 0x00 },
            /* text fragment (FIN=0) with overlong 2nd byte 0xE0 0x80 */
            { 0x01, 0x02, 0xE0, 0x80 },
        };
        const size_t case_lens[4] = { 9, 6, 10, 4 };
        for (int k = 0; k < 4; k++) {
            TT_WS_HANDLE tc = NULL, ts = NULL;
            CHECK(a.CreateClient(NULL, 0, &tc) == S_OK && a.CreateServer(NULL, 0, &ts) == S_OK, "H1/M3 create %d", k);
            TT_WS_HTTP_HEADER *h1 = NULL, *h2 = NULL; ULONG n1 = 0, n2 = 0;
            TT_WS_HTTP_HEADER h1_host[16];
            CHECK(a.BeginClientHandshake(tc, NULL, 0, NULL, 0, NULL, 0, &h1, &n1) == S_OK && n1 < 16, "H1/M3 cli hs %d", k);
            memcpy(h1_host, h1, n1 * sizeof(TT_WS_HTTP_HEADER));
            h1_host[n1] = (TT_WS_HTTP_HEADER){ (char *)"Host", 4, (char *)"localhost", 9 };
            CHECK(a.BeginServerHandshake(ts, NULL, NULL, 0, h1_host, n1 + 1, &h2, &n2) == S_OK &&
                  a.EndClientHandshake(tc, h2, n2, NULL, NULL, NULL) == S_OK, "H1/M3 hs %d", k);
            CHECK(a.Receive(tc, NULL, NULL) == S_OK, "H1/M3 queue recv %d", k);
            TT_WS_BUFFER b[1]; ULONG bc = 1; int act = 0; PVOID actx = NULL;
            CHECK(a.GetAction(tc, TT_WS_QUEUE_RECV, b, &bc, &act, NULL, NULL, &actx) == S_OK &&
                  act == TT_WS_ACT_RECV_NET, "H1/M3 get net %d", k);
            memcpy(b[0].Data.pbBuffer, cases[k], case_lens[k]);
            a.CompleteAction(tc, actx, (ULONG)case_lens[k]);
            bc = 1; act = 99; actx = NULL;
            HRESULT hr = a.GetAction(tc, TT_WS_QUEUE_RECV, b, &bc, &act, NULL, NULL, &actx);
            CHECK(hr == (HRESULT)0x83760002L && bc == 0, "H1/M3/L4 case %d rejected hr=%#lx bc=%lu", k, hr, bc);
            a.DeleteHandle(tc);
            a.DeleteHandle(ts);
        }
    }

    FreeLibrary(mod);
}

static HANDLE g_proxy_ev;
static DWORD_PTR g_proxy_ctx_got;
static void CALLBACK proxy_res_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)info; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE) {
        g_proxy_ctx_got = ctx;
        if (g_proxy_ev) SetEvent(g_proxy_ev);
    }
}

static void test_topic_432_winhttp_proxy_and_tls13(void)
{
    typedef DWORD (WINAPI *fn_get_ver)(HINTERNET, DWORD *);
    typedef DWORD (WINAPI *fn_read_ps)(HINTERNET, PCWSTR, BOOL, BOOL, DWORD *, BOOL *, WINHTTP_PROXY_SETTINGS *);
    typedef DWORD (WINAPI *fn_write_ps)(HINTERNET, BOOL, WINHTTP_PROXY_SETTINGS *);
    typedef void  (WINAPI *fn_free_ps)(WINHTTP_PROXY_SETTINGS *);
    typedef DWORD (WINAPI *fn_get_ex2)(HINTERNET, PCWSTR, WINHTTP_AUTOPROXY_OPTIONS *, DWORD, BYTE *, DWORD_PTR);
    typedef DWORD (WINAPI *fn_get_res_ex)(HINTERNET, WINHTTP_PROXY_RESULT_EX *);
    typedef void  (WINAPI *fn_free_res_ex)(WINHTTP_PROXY_RESULT_EX *);

    HMODULE hwh = GetModuleHandleA("winhttp.dll");
    fn_get_ver pGetVer = (fn_get_ver)GetProcAddress(hwh, "WinHttpGetProxySettingsVersion");
    fn_read_ps pReadPS = (fn_read_ps)GetProcAddress(hwh, "WinHttpReadProxySettings");
    fn_write_ps pWritePS = (fn_write_ps)GetProcAddress(hwh, "WinHttpWriteProxySettings");
    fn_free_ps pFreePS = (fn_free_ps)GetProcAddress(hwh, "WinHttpFreeProxySettings");
    fn_get_ex2 pGetEx2 = (fn_get_ex2)GetProcAddress(hwh, "WinHttpGetProxyForUrlEx2");
    fn_get_res_ex pGetResEx = (fn_get_res_ex)GetProcAddress(hwh, "WinHttpGetProxyResultEx");
    fn_free_res_ex pFreeResEx = (fn_free_res_ex)GetProcAddress(hwh, "WinHttpFreeProxyResultEx");
    CHECK(pGetVer && pReadPS && pWritePS && pFreePS && pGetEx2 && pGetResEx && pFreeResEx, "all 7 winhttp proxy exports present");
    if (!pGetVer || !pFreeResEx) return;

    HINTERNET s = WinHttpOpen(L"TitaniaProxy432/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    CHECK(s != NULL, "432 open async session");

    /* TLS 1.3 option parity (WINHTTP_OPTION_SECURE_PROTOCOLS is write-only on Win11 26100) */
    DWORD proto = 0, plen = sizeof proto;
    SetLastError(0);
    CHECK(!WinHttpQueryOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &proto, &plen) && GetLastError() == ERROR_INVALID_PARAMETER, "secure protocols query write-only");
    DWORD tls13 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    CHECK(WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls13, sizeof tls13), "set TLS 1.2|1.3");
    DWORD all_tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    CHECK(WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &all_tls, sizeof all_tls), "set TLS 1.0..1.3");
    DWORD bad_proto = 0x40000u;
    SetLastError(0);
    CHECK(!WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &bad_proto, sizeof bad_proto) && GetLastError() == ERROR_INVALID_PARAMETER, "reject invalid secure proto");

    /* ProxySettingsVersion / Read / Write / Free */
    DWORD v0 = 0, v1 = 0, v2 = 0;
    CHECK(pGetVer(NULL, &v0) == ERROR_INVALID_HANDLE, "ver NULL handle");
    CHECK(pGetVer(s, NULL) == ERROR_INVALID_PARAMETER, "ver NULL out");
    CHECK(pGetVer(s, &v0) == ERROR_SUCCESS && v0 >= 1, "ver initial");

    WINHTTP_PROXY_SETTINGS ps;
    memset(&ps, 0, sizeof ps);
    ps.dwStructSize = sizeof ps;
    ps.dwFlags = 1 /* PROXY_TYPE_DIRECT */ | 2 /* PROXY_TYPE_PROXY */;
    ps.dwCurrentSettingsVersion = v0;
    ps.pwszConnectionName = (PWSTR)L"TestConn432";
    ps.pwszProxy = (PWSTR)L"http=127.0.0.1:8888;https=127.0.0.1:8889";
    ps.pwszProxyBypass = (PWSTR)L"localhost;*.local";
    CHECK(pWritePS(s, FALSE, &ps) == ERROR_SUCCESS, "write named proxy settings");
    CHECK(pGetVer(s, &v1) == ERROR_SUCCESS && v1 > v0, "version incremented");

    ps.dwCurrentSettingsVersion = v0;
    CHECK(pWritePS(s, FALSE, &ps) != ERROR_SUCCESS, "stale version rejected");
    CHECK(pWritePS(s, TRUE, &ps) == ERROR_SUCCESS, "force write succeeds");
    CHECK(pGetVer(s, &v2) == ERROR_SUCCESS && v2 > v1, "version bumped again");

    WINHTTP_PROXY_SETTINGS rps;
    memset(&rps, 0, sizeof rps);
    DWORD rv = 0; BOOL def_ret = TRUE;
    CHECK(pReadPS(s, L"TestConn432", FALSE, FALSE, &rv, &def_ret, &rps) == ERROR_SUCCESS &&
          rv == v2 && !def_ret && rps.dwStructSize == sizeof rps &&
          rps.pwszProxy && wcscmp(rps.pwszProxy, L"http=127.0.0.1:8888;https=127.0.0.1:8889") == 0 &&
          rps.pwszProxyBypass && wcscmp(rps.pwszProxyBypass, L"localhost;*.local") == 0, "read named proxy settings");
    pFreePS(&rps);
    CHECK(!rps.pwszProxy && !rps.pwszConnectionName && !rps.dwStructSize, "free proxy settings zeroes struct");
    pFreePS(NULL);

    CHECK(pReadPS(s, L"TestConn432", TRUE, TRUE, &rv, &def_ret, &rps) == ERROR_SUCCESS &&
          def_ret && (rps.dwFlags & 8u /* PROXY_TYPE_AUTO_DETECT */), "read defaults + autodiscover");
    pFreePS(&rps);

    /* WinHttpGetProxyForUrlEx2 + WinHttpGetProxyResultEx + WinHttpFreeProxyResultEx */
    HINTERNET s2 = WinHttpOpen(L"TitaniaProxy432/2.0", WINHTTP_ACCESS_TYPE_NAMED_PROXY, L"http=127.0.0.1:8080", L"bypass.test", WINHTTP_FLAG_ASYNC);
    CHECK(s2 != NULL, "open named-proxy session");
    WinHttpSetStatusCallback(s2, proxy_res_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    HINTERNET res = NULL;
    CHECK(WinHttpCreateProxyResolver(s2, &res) == ERROR_SUCCESS && res, "create resolver");
    WINHTTP_PROXY_RESULT_EX prex;
    memset(&prex, 0, sizeof prex);
    CHECK(pGetResEx(res, &prex) == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "ResultEx before resolve");

    g_proxy_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_proxy_ctx_got = 0;
    WINHTTP_AUTOPROXY_OPTIONS opts;
    memset(&opts, 0, sizeof opts);
    opts.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
    opts.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    CHECK(pGetEx2(res, L"http://example.org/path", &opts, 0, NULL, (DWORD_PTR)0x4321) == ERROR_IO_PENDING, "GetProxyForUrlEx2 pending");
    CHECK(WaitForSingleObject(g_proxy_ev, 5000) == WAIT_OBJECT_0 && g_proxy_ctx_got == (DWORD_PTR)0x4321, "GetProxyForUrlEx2 callback fired");
    CHECK(pGetResEx(res, &prex) == ERROR_SUCCESS && prex.cEntries == 1 && prex.pEntries &&
          prex.pEntries[0].fProxy && prex.pEntries[0].ProxyPort == 8080 &&
          prex.pEntries[0].pwszProxy && wcscmp(prex.pEntries[0].pwszProxy, L"127.0.0.1") == 0, "GetProxyResultEx returned 127.0.0.1:8080");
    pFreeResEx(&prex);
    CHECK(!prex.cEntries && !prex.pEntries && !prex.hProxyDetectionHandle, "FreeProxyResultEx");
    pFreeResEx(NULL);

    ResetEvent(g_proxy_ev);
    g_proxy_ctx_got = 0;
    CHECK(pGetEx2(res, L"http://bypass.test/x", &opts, 0, NULL, (DWORD_PTR)0x4322) == ERROR_IO_PENDING, "GetProxyForUrlEx2 bypass pending");
    CHECK(WaitForSingleObject(g_proxy_ev, 5000) == WAIT_OBJECT_0 && g_proxy_ctx_got == (DWORD_PTR)0x4322, "bypass callback");
    WINHTTP_PROXY_RESULT pr = { 0 };
    CHECK(WinHttpGetProxyResult(res, &pr) == ERROR_SUCCESS && pr.cEntries == 1 && pr.pEntries &&
          !pr.pEntries[0].fProxy && pr.pEntries[0].fBypass, "GetProxyResult bypassed");
    WinHttpFreeProxyResult(&pr);

    /* M7 regression: WINHTTP_ACCESS_TYPE_NO_PROXY session stays direct even if default proxy settings exist */
    {
        WINHTTP_PROXY_SETTINGS dps;
        memset(&dps, 0, sizeof dps);
        dps.dwStructSize = sizeof dps;
        dps.dwFlags = 2 /* PROXY_TYPE_PROXY */;
        dps.pwszProxy = (PWSTR)L"127.0.0.1:9999";
        CHECK(pWritePS(s, TRUE, &dps) == ERROR_SUCCESS, "write default proxy for M7 check");

        WinHttpSetStatusCallback(s, proxy_res_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        HINTERNET res_np = NULL;
        CHECK(WinHttpCreateProxyResolver(s, &res_np) == ERROR_SUCCESS && res_np, "create NO_PROXY resolver");
        if (res_np) {
            ResetEvent(g_proxy_ev);
            g_proxy_ctx_got = 0;
            CHECK(pGetEx2(res_np, L"http://example.org/direct", &opts, 0, NULL, (DWORD_PTR)0x4323) == ERROR_IO_PENDING, "NO_PROXY GetProxyForUrlEx2 pending");
            CHECK(WaitForSingleObject(g_proxy_ev, 5000) == WAIT_OBJECT_0 && g_proxy_ctx_got == (DWORD_PTR)0x4323, "NO_PROXY callback");
            WINHTTP_PROXY_RESULT_EX np_res;
            memset(&np_res, 0, sizeof np_res);
            CHECK(pGetResEx(res_np, &np_res) == ERROR_SUCCESS && np_res.cEntries == 1 && np_res.pEntries &&
                  !np_res.pEntries[0].fProxy, "NO_PROXY session must resolve direct (fProxy=0)");
            pFreeResEx(&np_res);
            WinHttpCloseHandle(res_np);
        }

        /* Restore clean default direct settings */
        dps.dwFlags = 1 /* PROXY_TYPE_DIRECT */;
        dps.pwszProxy = NULL;
        CHECK(pWritePS(s, TRUE, &dps) == ERROR_SUCCESS, "restore default direct settings");
    }

    /* M2 regression: WinHttpFreeProxyResult / Ex safely handle invalid/overflowing pEntries */
    {
        WINHTTP_PROXY_RESULT bad_pr;
        bad_pr.cEntries = 0x40000001u;
        bad_pr.pEntries = (WINHTTP_PROXY_RESULT_ENTRY *)(ULONG_PTR)0x1000;
        WinHttpFreeProxyResult(&bad_pr);
        CHECK(bad_pr.cEntries == 0 && bad_pr.pEntries == NULL, "WinHttpFreeProxyResult probes pEntries safely");

        WINHTTP_PROXY_RESULT_EX bad_prex;
        memset(&bad_prex, 0, sizeof bad_prex);
        bad_prex.cEntries = 0x40000001u;
        bad_prex.pEntries = (WINHTTP_PROXY_RESULT_ENTRY *)(ULONG_PTR)0x1000;
        pFreeResEx(&bad_prex);
        CHECK(bad_prex.cEntries == 0 && bad_prex.pEntries == NULL, "WinHttpFreeProxyResultEx probes pEntries safely");
    }

    CloseHandle(g_proxy_ev); g_proxy_ev = NULL;
    WinHttpCloseHandle(res);
    WinHttpCloseHandle(s2);
    WinHttpCloseHandle(s);
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: winhttp PORT\n"); return 2; }
    port = (INTERNET_PORT)atoi(argv[1]);
    sync_tests();
    async_tests();
    pre_receive_async_test();
    close_latency_test();
    url_tests();
    proxy_tests();
    reset_autoproxy_tests();
    websocket_dll_tests();
    if (argc > 2) {
        tls_port = (INTERNET_PORT)atoi(argv[2]);
        tls_sync_tests();
        tls_async_tests();
        /* Audit High #7: narrow SECURITY_FLAG_IGNORE_CERT_DATE_INVALID must NOT disable unknown-CA
         * verification, and unverified TLS sessions must NOT pollute the session's shared CURLSH. */
        {
            HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
            /* 1. Only IGNORE_CERT_DATE_INVALID set on self-signed server: MUST still fail (unknown CA) */
            HINTERNET r1 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            DWORD f_date = SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            CHECK(r1 && WinHttpSetOption(r1, WINHTTP_OPTION_SECURITY_FLAGS, &f_date, sizeof f_date), "set date-only ignore");
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r1, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "date-only ignore must still reject untrusted CA (err %lu)", GetLastError());
            WinHttpCloseHandle(r1);
            /* 2. Full ignore succeeds on this session */
            HINTERNET r2 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            DWORD f_all = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            CHECK(r2 && WinHttpSetOption(r2, WINHTTP_OPTION_SECURITY_FLAGS, &f_all, sizeof f_all), "set all ignore");
            CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r2, NULL) && status_of(r2) == 200,
                  "all-ignore TLS request succeeds");
            WinHttpCloseHandle(r2);
            /* 3. Strict request on the SAME session MUST still fail (no CURLSH session reuse from r2!) */
            HINTERNET r3 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r3, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "strict request on same session must not reuse unverified TLS session (err %lu)", GetLastError());
            WinHttpCloseHandle(r3);
            /* 4. Narrow CN-only and WRONG_USAGE-only flags must still reject untrusted CA */
            DWORD f_cn = SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
            HINTERNET r4 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            CHECK(r4 && WinHttpSetOption(r4, WINHTTP_OPTION_SECURITY_FLAGS, &f_cn, sizeof f_cn), "set cn-only ignore");
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r4, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "cn-only ignore must still reject untrusted CA (err %lu)", GetLastError());
            WinHttpCloseHandle(r4);
            DWORD f_usage = SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            HINTERNET r5 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            CHECK(r5 && WinHttpSetOption(r5, WINHTTP_OPTION_SECURITY_FLAGS, &f_usage, sizeof f_usage), "set usage-only ignore");
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r5, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "usage-only ignore must still reject untrusted CA (err %lu)", GetLastError());
            WinHttpCloseHandle(r5);
            WinHttpCloseHandle(c);
            WinHttpCloseHandle(s);
        }
        /* Topic 385: Unified TLS trust-store in WinHTTP (custom Root CA + Disallowed root/leaf
         * override + live generation refresh bypassing stale CURLSH keep-alive connections). */
        {
            HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
            /* Fetch server's leaf + custom Root CA chain using all-ignore once. */
            HINTERNET r0 = tls_open(c, L"GET", L"/hello");
            CHECK(WinHttpSendRequest(r0, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r0, NULL) && status_of(r0) == 200, "trust fetch");
            const CERT_CHAIN_CONTEXT *ch = NULL; DWORD clen = sizeof ch;
            CHECK(WinHttpQueryOption(r0, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &ch, &clen) && ch && ch->cChain > 0 && ch->rgpChain[0]->cElement >= 2,
                  "trust chain has leaf + CA");
            PCCERT_CONTEXT leaf = NULL, ca = NULL;
            if (ch && ch->cChain > 0 && ch->rgpChain[0]->cElement >= 2) {
                leaf = CertDuplicateCertificateContext(ch->rgpChain[0]->rgpElement[0]->pCertContext);
                ca   = CertDuplicateCertificateContext(ch->rgpChain[0]->rgpElement[1]->pCertContext);
            }
            if (ch) CertFreeCertificateChain(ch);
            WinHttpCloseHandle(r0);

            if (leaf && ca) {
                HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"Root");
                HCERTSTORE hDis  = CertOpenSystemStoreW(0, L"Disallowed");
                CHECK(hRoot && hDis, "winhttp open Root/Disallowed");
                PCCERT_CONTEXT added_ca = NULL, added_dis = NULL;
                if (hRoot && hDis) {
                    /* 1. Review 385 M1: set a session cookie on plain HTTP before Root mutation,
                     * then verify cookie survives CURLSH rotation and keep-alive works afterward. */
                    {
                        HINTERNET cp = WinHttpConnect(s, L"127.0.0.1", port, 0);
                        HINTERNET rc = get(cp, L"GET", L"/setcookie");
                        CHECK(rc && WinHttpSendRequest(rc, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rc, NULL), "m1 setcookie before rotation");
                        WinHttpCloseHandle(rc);
                        WinHttpCloseHandle(cp);
                    }
                    /* 1b. Add custom CA to Root -> strict HTTPS request on SAME session succeeds! */
                    CHECK(CertAddCertificateContextToStore(hRoot, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_ca) && added_ca, "winhttp add CA to Root");
                    /* Non-trust store (MY) mutation must not break TLS trust or session cookies. */
                    {
                        HCERTSTORE hMy = CertOpenSystemStoreW(0, L"MY");
                        if (hMy) {
                            PCCERT_CONTEXT my_added = NULL;
                            if (CertAddCertificateContextToStore(hMy, leaf, CERT_STORE_ADD_REPLACE_EXISTING, &my_added) && my_added)
                                CertDeleteCertificateFromStore(my_added);
                            CertCloseStore(hMy, 0);
                        }
                    }
                    for (int k = 0; k < 2; k++) {
                        HINTERNET rk = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        CHECK(rk && WinHttpSendRequest(rk, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rk, NULL) && status_of(rk) == 200,
                              "winhttp strict TLS after Root add (%d)", k);
                        WinHttpCloseHandle(rk);
                    }
                    /* Verify session cookie survived CURLSH rotation across the Root store mutation. */
                    {
                        char cbuf[256];
                        HINTERNET cp = WinHttpConnect(s, L"127.0.0.1", port, 0);
                        HINTERNET rc = get(cp, L"GET", L"/getcookie");
                        CHECK(rc && WinHttpSendRequest(rc, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rc, NULL), "m1 getcookie after rotation");
                        CHECK(read_body(rc, cbuf, sizeof cbuf) && strstr(cbuf, "tc=42"), "m1 cookie lost across CURLSH rotation '%s'", cbuf);
                        WinHttpCloseHandle(rc);
                        WinHttpCloseHandle(cp);
                    }
                    /* 2. Add CA to Disallowed -> strict request on SAME session immediately fails! */
                    CHECK(CertAddCertificateContextToStore(hDis, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "winhttp add CA to Disallowed");
                    {
                        HINTERNET rd = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(rd, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp strict TLS must reject Disallowed CA (err %lu)", GetLastError());
                        WinHttpCloseHandle(rd);
                    }
                    /* 3. Narrow IGNORE_UNKNOWN_CA must NOT bypass explicit Disallowed distrust! */
                    {
                        HINTERNET ri = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        DWORD f_ca = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
                        CHECK(ri && WinHttpSetOption(ri, WINHTTP_OPTION_SECURITY_FLAGS, &f_ca, sizeof f_ca), "winhttp set IGNORE_UNKNOWN_CA");
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(ri, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp IGNORE_UNKNOWN_CA must not bypass Disallowed CA (err %lu)", GetLastError());
                        WinHttpCloseHandle(ri);
                    }
                    /* 4. Remove CA from Disallowed -> strict request immediately succeeds again. */
                    CHECK(CertDeleteCertificateFromStore(added_dis), "winhttp remove CA from Disallowed");
                    added_dis = NULL;
                    {
                        HINTERNET rok = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        CHECK(rok && WinHttpSendRequest(rok, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rok, NULL) && status_of(rok) == 200,
                              "winhttp strict TLS after Disallowed CA removed");
                        WinHttpCloseHandle(rok);
                    }
                    /* 5. Disallow the leaf cert specifically -> strict request immediately fails! */
                    CHECK(CertAddCertificateContextToStore(hDis, leaf, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "winhttp add leaf to Disallowed");
                    {
                        HINTERNET rl = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(rl, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp strict TLS must reject Disallowed leaf (err %lu)", GetLastError());
                        WinHttpCloseHandle(rl);
                    }
                    CHECK(CertDeleteCertificateFromStore(added_dis), "winhttp remove leaf from Disallowed");
                    added_dis = NULL;
                    /* 6. Remove CA from Root -> strict request immediately fails again! */
                    CHECK(CertDeleteCertificateFromStore(added_ca), "winhttp remove CA from Root");
                    added_ca = NULL;
                    {
                        HINTERNET rfail = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(rfail, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp strict TLS must reject after Root CA removed (err %lu)", GetLastError());
                        WinHttpCloseHandle(rfail);
                    }
                    /* 7. Review 385 H1: Leaf-only wire chain ([leaf] WITHOUT [ca] on wire).
                     * SECURITY_FLAG_IGNORE_UNKNOWN_CA accepts [leaf] when ca is merely unknown,
                     * but MUST STILL REJECT [leaf] when ca is in Windows Disallowed! */
                    {
                        WSADATA wsa;
                        if (!WSAStartup(MAKEWORD(2, 2), &wsa)) {
                            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                            struct sockaddr_in sa = { 0 };
                            int salen = sizeof sa;
                            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                            if (ls != INVALID_SOCKET && !bind(ls, (struct sockaddr *)&sa, sizeof sa) &&
                                !listen(ls, 4) && !getsockname(ls, (struct sockaddr *)&sa, &salen)) {
                                INTERNET_PORT lport = ntohs(sa.sin_port);
                                struct leaf_only_srv srv = { ls, leaf->pbCertEncoded, leaf->cbCertEncoded, { -1, -1, -1, -1 }, 4 };
                                HANDLE th = CreateThread(NULL, 0, leaf_only_thread, &srv, 0, NULL);
                                HINTERNET lc = WinHttpConnect(s, L"127.0.0.1", lport, 0);
                                DWORD f_ca = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
                                /* 7a. Unknown omitted CA + IGNORE_UNKNOWN_CA -> cert accepted, reaches SKE -> alert 50 (decode_error) */
                                HINTERNET lr0 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSetOption(lr0, WINHTTP_OPTION_SECURITY_FLAGS, &f_ca, sizeof f_ca);
                                WinHttpSendRequest(lr0, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr0);
                                /* 7b. Omitted CA in Disallowed + IGNORE_UNKNOWN_CA -> MUST reject cert BEFORE SKE (alert != 50)! */
                                CHECK(CertAddCertificateContextToStore(hDis, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "h1 add omitted CA to Disallowed");
                                HINTERNET lr1 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSetOption(lr1, WINHTTP_OPTION_SECURITY_FLAGS, &f_ca, sizeof f_ca);
                                WinHttpSendRequest(lr1, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr1);
                                CHECK(CertDeleteCertificateFromStore(added_dis), "h1 delete omitted CA from Disallowed");
                                added_dis = NULL;
                                /* 7c. Omitted CA in Root + strict (sec_flags == 0) -> cert accepted, reaches SKE -> alert 50 */
                                CHECK(CertAddCertificateContextToStore(hRoot, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_ca) && added_ca, "h1 add omitted CA to Root");
                                HINTERNET lr2 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSendRequest(lr2, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr2);
                                CHECK(CertDeleteCertificateFromStore(added_ca), "h1 delete omitted CA from Root");
                                added_ca = NULL;
                                /* 7d. Omitted CA unknown + strict (sec_flags == 0) -> cert rejected BEFORE SKE (alert != 50) */
                                HINTERNET lr3 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSendRequest(lr3, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr3);
                                WinHttpCloseHandle(lc);
                                if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
                                CHECK(srv.alerts[0] == 50, "h1 unknown omitted CA + IGNORE_UNKNOWN_CA should pass cert check (alert %d)", srv.alerts[0]);
                                CHECK(srv.alerts[1] == 42 || srv.alerts[1] == 46 || srv.alerts[1] == 48, "h1 Disallowed omitted CA + IGNORE_UNKNOWN_CA must reject cert (alert %d)", srv.alerts[1]);
                                CHECK(srv.alerts[2] == 50, "h1 trusted Root omitted CA + strict should pass cert check (alert %d)", srv.alerts[2]);
                                CHECK(srv.alerts[3] == 42 || srv.alerts[3] == 46 || srv.alerts[3] == 48, "h1 untrusted omitted CA + strict must reject cert (alert %d)", srv.alerts[3]);
                            }
                            if (ls != INVALID_SOCKET) closesocket(ls);
                            WSACleanup();
                        }
                    }
                }
                if (added_dis) CertDeleteCertificateFromStore(added_dis);
                if (added_ca) CertDeleteCertificateFromStore(added_ca);
                if (hDis) CertCloseStore(hDis, 0);
                if (hRoot) CertCloseStore(hRoot, 0);
            }
            if (leaf) CertFreeCertificateContext(leaf);
            if (ca) CertFreeCertificateContext(ca);
            WinHttpCloseHandle(c);
            WinHttpCloseHandle(s);
        }
    } else printf("winhttp: no TLS server, TLS option tests skipped\n");
    test_topic_432_winhttp_proxy_and_tls13();
    if (!fails) printf("WINHTTP OK\n");
    return fails != 0;
}
