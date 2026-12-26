/*
 * Wave 1440: New World P0 ("No login ticket received") + WinINet/HTTP upload siblings.
 *   1. WinHttpAddRequestHeaders("Content-Length: N") + WinHttpSendRequest(opt=NULL, optlen=0, total=0)
 *      + WinHttpWriteData + WinHttpReceiveResponse (sync/async, POST/PUT/PATCH/DELETE/PROPFIND,
 *      lpszHeaders inline, OWS spaces/tabs, total=0xFFFFFFFF).
 *   2. WinHttpSendRequest with optlen > 0, total = 0, Content-Length: N (N > optlen and N == optlen).
 *   3. Multiple/invalid Content-Length header edge cases.
 *   4. WinINet HttpSendRequestEx(dwBufferTotal = 0) + Content-Length: N + InternetWriteFile + HttpEndRequest
 *      (sync/async, POST/PUT, initial dwBufferLength > 0).
 *   5. WinINet H14F-8: Transfer-Encoding: chunked + HttpSendRequestEx(dwBufferTotal = 0) + InternetWriteFile + HttpEndRequest.
 *   6. Premature WinHttpReceiveResponse / HttpEndRequest before writing Content-Length bytes does not hang.
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* winhttp.h and wininet.h conflict on shared macro names; declare the WinHTTP imports directly. */
__declspec(dllimport) void *WINAPI WinHttpOpen(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
__declspec(dllimport) void *WINAPI WinHttpConnect(void *, const WCHAR *, WORD, DWORD);
__declspec(dllimport) void *WINAPI WinHttpOpenRequest(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpAddRequestHeaders(void *, const WCHAR *, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpSendRequest(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
__declspec(dllimport) BOOL WINAPI WinHttpWriteData(void *, const void *, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpReceiveResponse(void *, void *);
__declspec(dllimport) BOOL WINAPI WinHttpQueryHeaders(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpReadData(void *, void *, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpSetTimeouts(void *, int, int, int, int);
__declspec(dllimport) BOOL WINAPI WinHttpCloseHandle(void *);
typedef void (CALLBACK *wh_callback)(void *, DWORD_PTR, DWORD, void *, DWORD);
__declspec(dllimport) wh_callback WINAPI WinHttpSetStatusCallback(void *, wh_callback, DWORD, DWORD_PTR);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

static WORD srv_port;
static SOCKET srv_sock = INVALID_SOCKET;
static volatile LONG srv_stop;
static HANDLE srv_early_ev;

static int recv_exact(SOCKET s, char *buf, int want)
{
    int got = 0;
    while (got < want) {
        int r = recv(s, buf + got, want - got, 0);
        if (r <= 0) break;
        got += r;
    }
    return got;
}

static int recv_line(SOCKET s, char *buf, int cap)
{
    int n = 0;
    while (n + 1 < cap) {
        char c;
        int r = recv(s, &c, 1, 0);
        if (r <= 0) return -1;
        buf[n++] = c;
        if (n >= 2 && buf[n - 2] == '\r' && buf[n - 1] == '\n') {
            buf[n - 2] = 0;
            return n - 2;
        }
    }
    return -1;
}

static int ci_starts(const char *s, const char *pfx)
{
    while (*pfx) {
        char a = *s++, b = *pfx++;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int ci_contains(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i]) {
            char a = p[i], b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
            i++;
        }
        if (i == nl) return 1;
    }
    return 0;
}

static DWORD WINAPI srv_client(void *arg)
{
    SOCKET c = (SOCKET)(uintptr_t)arg;
    DWORD to = 2000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&to, sizeof to);

    char head[8192];
    int hn = 0;
    while (hn + 1 < (int)sizeof head) {
        int r = recv(c, head + hn, 1, 0);
        if (r <= 0) { closesocket(c); return 0; }
        hn += r;
        head[hn] = 0;
        if (hn >= 4 && !memcmp(head + hn - 4, "\r\n\r\n", 4)) break;
    }
    if (hn < 4 || memcmp(head + hn - 4, "\r\n\r\n", 4)) { closesocket(c); return 0; }

    /* Parse request line */
    char method[32] = "";
    char path[128] = "";
    sscanf(head, "%31s %127s", method, path);

    /* Parse headers */
    int cl_count = 0;
    long long cl_val = -1;
    int chunked = 0;
    char *line = strstr(head, "\r\n");
    while (line) {
        line += 2;
        char *eol = strstr(line, "\r\n");
        if (!eol || eol == line) break;
        *eol = 0;
        if (ci_starts(line, "content-length:")) {
            cl_count++;
            const char *v = line + 15;
            while (*v == ' ' || *v == '\t') v++;
            cl_val = _atoi64(v);
        } else if (ci_starts(line, "transfer-encoding:") && ci_contains(line + 18, "chunked")) {
            chunked = 1;
        }
        line = eol;
    }

    /* Early 413 response with body, without reading request body or closing socket immediately */
    if (!strcmp(path, "/early-413")) {
        const char *eb = "payload-too-large-early";
        char rh[256];
        int rhl = snprintf(rh, sizeof rh,
                           "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                           (unsigned)strlen(eb), eb);
        send(c, rh, rhl, 0);
        if (srv_early_ev) SetEvent(srv_early_ev);
        /* Hold socket open briefly so client stops uploading on its own via ReceiveResponse/HttpEndRequest */
        char sink[64];
        DWORD hold = 400;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&hold, sizeof hold);
        recv(c, sink, sizeof sink, 0);
        closesocket(c);
        return 0;
    }

    char body[4096];
    int blen = 0;
    int body_ok = 1;
    if (chunked) {
        for (;;) {
            char szline[64];
            if (recv_line(c, szline, sizeof szline) < 0) { body_ok = 0; break; }
            unsigned long csz = strtoul(szline, NULL, 16);
            if (csz == 0) {
                /* trailing CRLF */
                char tr[16];
                if (recv_line(c, tr, sizeof tr) < 0) body_ok = 0;
                break;
            }
            if (blen + (int)csz >= (int)sizeof body) { body_ok = 0; break; }
            if (recv_exact(c, body + blen, (int)csz) != (int)csz) { body_ok = 0; break; }
            blen += (int)csz;
            char crlf[2];
            if (recv_exact(c, crlf, 2) != 2 || crlf[0] != '\r' || crlf[1] != '\n') { body_ok = 0; break; }
        }
    } else if (cl_val > 0) {
        int want = cl_val < (long long)sizeof(body) - 1 ? (int)cl_val : (int)sizeof(body) - 1;
        blen = recv_exact(c, body, want);
        if (blen != want) body_ok = 0;
    }
    body[blen] = 0;

    if (!body_ok) {
        /* Peer timed out or disconnected without sending declared body */
        closesocket(c);
        return 0;
    }

    char resp_body[4608];
    int rblen = snprintf(resp_body, sizeof resp_body, "OK|%s|cl_count=%d|cl=%lld|chunked=%d|len=%d|%s",
                         method, cl_count, cl_val, chunked, blen, body);
    char resp_hdr[256];
    int rhlen = snprintf(resp_hdr, sizeof resp_hdr,
                         "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
                         rblen);
    send(c, resp_hdr, rhlen, 0);
    send(c, resp_body, rblen, 0);
    shutdown(c, SD_SEND);
    char sink[64];
    while (recv(c, sink, sizeof sink, 0) > 0) ;
    closesocket(c);
    return 0;
}

static DWORD WINAPI srv_accept(void *arg)
{
    (void)arg;
    while (!srv_stop) {
        SOCKET c = accept(srv_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        HANDLE th = CreateThread(NULL, 0, srv_client, (void *)(uintptr_t)c, 0, NULL);
        if (th) CloseHandle(th);
        else closesocket(c);
    }
    return 0;
}

static int start_server(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) return 0;
    srv_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_sock == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(srv_sock, (struct sockaddr *)&sa, sizeof sa) || listen(srv_sock, 32)) return 0;
    int sal = sizeof sa;
    if (getsockname(srv_sock, (struct sockaddr *)&sa, &sal)) return 0;
    srv_port = ntohs(sa.sin_port);
    srv_early_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!srv_early_ev) return 0;
    HANDLE th = CreateThread(NULL, 0, srv_accept, NULL, 0, NULL);
    if (!th) return 0;
    CloseHandle(th);
    return 1;
}

static void wh_read_all(void *req, char *out, DWORD cap, DWORD *out_len)
{
    DWORD tot = 0, got = 0;
    while (tot + 1 < cap && WinHttpReadData(req, out + tot, cap - 1 - tot, &got) && got)
        tot += got;
    out[tot] = 0;
    *out_len = tot;
}

/* ---- 1. WinHTTP sync tests ---- */
static void test_winhttp_sync_verb(const WCHAR *verb, const char *verb_a, const WCHAR *cl_hdr,
                                   BOOL inline_hdr, DWORD send_total, const char *body,
                                   DWORD optlen, DWORD split_at, int expect_cl_count)
{
    DWORD blen = (DWORD)strlen(body);
    void *s = WinHttpOpen(L"aws-sdk-cpp-test/1.0", 1, NULL, NULL, 0);
    void *c = WinHttpConnect(s, L"127.0.0.1", srv_port, 0);
    void *r = WinHttpOpenRequest(c, verb, L"/prod/game/login/queue/v2/jwt/omni", NULL, NULL, NULL, 0);
    CHECK(s && c && r, "%s: open handles", verb_a);
    WinHttpSetTimeouts(r, 2000, 2000, 2000, 3000);

    if (!inline_hdr && cl_hdr)
        CHECK(WinHttpAddRequestHeaders(r, cl_hdr, (DWORD)-1, 0x20000000u /* ADD */),
              "%s: AddRequestHeaders gle=%lu", verb_a, GetLastError());

    BOOL ok = WinHttpSendRequest(r, inline_hdr ? cl_hdr : NULL, inline_hdr ? (DWORD)-1 : 0,
                                 optlen ? (void *)body : NULL, optlen, send_total, 0);
    CHECK(ok, "%s: WinHttpSendRequest gle=%lu", verb_a, GetLastError());

    DWORD rem = blen - optlen;
    const char *p = body + optlen;
    if (ok && rem > 0) {
        DWORD w1 = 0, w2 = 0;
        if (split_at > 0 && split_at < rem) {
            CHECK(WinHttpWriteData(r, p, split_at, &w1) && w1 == split_at,
                  "%s: WriteData part1 w=%lu gle=%lu", verb_a, w1, GetLastError());
            CHECK(WinHttpWriteData(r, p + split_at, rem - split_at, &w2) && w2 == rem - split_at,
                  "%s: WriteData part2 w=%lu gle=%lu", verb_a, w2, GetLastError());
        } else {
            CHECK(WinHttpWriteData(r, p, rem, &w1) && w1 == rem,
                  "%s: WriteData w=%lu gle=%lu", verb_a, w1, GetLastError());
        }
    }

    ok = WinHttpReceiveResponse(r, NULL);
    CHECK(ok, "%s: WinHttpReceiveResponse gle=%lu", verb_a, GetLastError());

    DWORD st = 0, stsz = sizeof st;
    CHECK(WinHttpQueryHeaders(r, 19 | 0x20000000u, NULL, &st, &stsz, NULL) && st == 200,
          "%s: status=%lu gle=%lu", verb_a, st, GetLastError());

    char resp[512] = "";
    DWORD rlen = 0;
    if (ok) wh_read_all(r, resp, sizeof resp, &rlen);

    char expect[512];
    snprintf(expect, sizeof expect, "OK|%s|cl_count=%d|cl=%lu|chunked=0|len=%lu|%s",
             verb_a, expect_cl_count, (unsigned long)blen, (unsigned long)blen, body);
    CHECK(!strcmp(resp, expect), "%s: resp mismatch:\n  got:    '%s'\n  expect: '%s'", verb_a, resp, expect);

    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* ---- 2. WinHTTP async test ---- */
struct wh_async_ctx {
    HANDLE ev;
    volatile DWORD last_status;
    volatile DWORD err;
    volatile DWORD bytes;
};

static void CALLBACK wh_async_cb(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    struct wh_async_ctx *a = (struct wh_async_ctx *)ctx;
    (void)h; (void)len;
    if (!a) return;
    if (status == 0x200000 /* REQUEST_ERROR */) {
        a->err = (DWORD)((DWORD_PTR *)info)[1];
        a->last_status = status;
        SetEvent(a->ev);
    } else if (status == 0x400000 /* SENDREQUEST_COMPLETE */ ||
               status == 0x100000 /* WRITE_COMPLETE */ ||
               status == 0x20000  /* HEADERS_AVAILABLE */ ||
               status == 0x80000  /* READ_COMPLETE */) {
        a->err = 0;
        a->last_status = status;
        a->bytes = (status == 0x100000 && info) ? *(DWORD *)info : len;
        SetEvent(a->ev);
    }
}

static void test_winhttp_async_post(void)
{
    const char *body = "{\"ticket\":\"async-newworld-login-payload-0123456789\"}";
    DWORD blen = (DWORD)strlen(body);
    WCHAR cl[64];
    swprintf(cl, 64, L"Content-Length: %lu", (unsigned long)blen);

    struct wh_async_ctx ctx = { CreateEventW(NULL, FALSE, FALSE, NULL), 0, 0, 0 };
    void *s = WinHttpOpen(L"aws-sdk-cpp-async/1.0", 1, NULL, NULL, 0x10000000u /* ASYNC */);
    void *c = WinHttpConnect(s, L"127.0.0.1", srv_port, 0);
    void *r = WinHttpOpenRequest(c, L"POST", L"/async", NULL, NULL, NULL, 0);
    CHECK(s && c && r && ctx.ev, "async winhttp: open");
    WinHttpSetTimeouts(r, 2000, 2000, 2000, 3000);
    WinHttpSetStatusCallback(r, wh_async_cb, 0xFFFFFFFFu, 0);
    CHECK(WinHttpAddRequestHeaders(r, cl, (DWORD)-1, 0x20000000u), "async winhttp: add hdr");

    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, (DWORD_PTR)&ctx), "async winhttp: send gle=%lu", GetLastError());
    CHECK(WaitForSingleObject(ctx.ev, 4000) == WAIT_OBJECT_0 && !ctx.err && ctx.last_status == 0x400000,
          "async winhttp: SENDREQUEST_COMPLETE st=0x%lx err=%lu", ctx.last_status, ctx.err);

    CHECK(WinHttpWriteData(r, body, blen, NULL), "async winhttp: write gle=%lu", GetLastError());
    CHECK(WaitForSingleObject(ctx.ev, 4000) == WAIT_OBJECT_0 && !ctx.err && ctx.last_status == 0x100000 && ctx.bytes == blen,
          "async winhttp: WRITE_COMPLETE st=0x%lx err=%lu bytes=%lu", ctx.last_status, ctx.err, ctx.bytes);

    CHECK(WinHttpReceiveResponse(r, NULL), "async winhttp: recv gle=%lu", GetLastError());
    CHECK(WaitForSingleObject(ctx.ev, 4000) == WAIT_OBJECT_0 && !ctx.err && ctx.last_status == 0x20000,
          "async winhttp: HEADERS_AVAILABLE st=0x%lx err=%lu", ctx.last_status, ctx.err);

    char resp[512] = "";
    DWORD tot = 0;
    for (;;) {
        CHECK(WinHttpReadData(r, resp + tot, (DWORD)(sizeof(resp) - 1 - tot), NULL), "async winhttp: read");
        if (WaitForSingleObject(ctx.ev, 4000) != WAIT_OBJECT_0 || ctx.err) { fails++; break; }
        if (ctx.bytes == 0) break;
        tot += ctx.bytes;
    }
    resp[tot] = 0;

    char expect[512];
    snprintf(expect, sizeof expect, "OK|POST|cl_count=1|cl=%lu|chunked=0|len=%lu|%s",
             (unsigned long)blen, (unsigned long)blen, body);
    CHECK(!strcmp(resp, expect), "async winhttp: resp='%s' expect='%s'", resp, expect);

    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    CloseHandle(ctx.ev);
}

/* ---- 3. Invalid/multiple Content-Length edge cases ---- */
static void test_winhttp_cl_edges(void)
{
    /* Multiple Content-Length headers via ADD: last valid wins */
    const char *body = "last-valid-wins-payload";
    DWORD blen = (DWORD)strlen(body);
    WCHAR cl2[64];
    swprintf(cl2, 64, L"Content-Length: %lu", (unsigned long)blen);

    void *s = WinHttpOpen(L"t", 1, NULL, NULL, 0);
    void *c = WinHttpConnect(s, L"127.0.0.1", srv_port, 0);
    void *r = WinHttpOpenRequest(c, L"POST", L"/multi-cl", NULL, NULL, NULL, 0);
    WinHttpSetTimeouts(r, 2000, 2000, 2000, 3000);
    /* First bogus then valid, or REPLACE: ensure trailing valid header is used */
    CHECK(WinHttpAddRequestHeaders(r, L"Content-Length: 5", (DWORD)-1, 0x20000000u), "multi-cl: add 1");
    CHECK(WinHttpAddRequestHeaders(r, cl2, (DWORD)-1, 0xA0000000u /* ADD|REPLACE */), "multi-cl: replace");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "multi-cl: send");
    DWORD w = 0;
    CHECK(WinHttpWriteData(r, body, blen, &w) && w == blen, "multi-cl: write");
    CHECK(WinHttpReceiveResponse(r, NULL), "multi-cl: recv");
    char resp[512] = "";
    DWORD rlen = 0;
    wh_read_all(r, resp, sizeof resp, &rlen);
    char expect[512];
    snprintf(expect, sizeof expect, "OK|POST|cl_count=1|cl=%lu|chunked=0|len=%lu|%s",
             (unsigned long)blen, (unsigned long)blen, body);
    CHECK(!strcmp(resp, expect), "multi-cl: resp='%s' expect='%s'", resp, expect);
    WinHttpCloseHandle(r);

    /* Bogus/overflow Content-Length with total=0, optlen=0: falls back to upload_total=0, does not hang */
    const WCHAR *bad_hdrs[] = {
        L"Content-Length: abc",
        L"Content-Length: -5",
        L"Content-Length: 999999999999999999999999",
    };
    for (int i = 0; i < 3; i++) {
        r = WinHttpOpenRequest(c, L"POST", L"/bad-cl", NULL, NULL, NULL, 0);
        WinHttpSetTimeouts(r, 1000, 1000, 1000, 1500);
        WinHttpAddRequestHeaders(r, bad_hdrs[i], (DWORD)-1, 0x20000000u);
        ULONGLONG t0 = GetTickCount64();
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "bad-cl[%d]: send", i);
        WinHttpReceiveResponse(r, NULL);
        DWORD dt = (DWORD)(GetTickCount64() - t0);
        CHECK(dt < 3000, "bad-cl[%d]: took %lu ms", i, dt);
        WinHttpCloseHandle(r);
    }

    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* ---- 4. WinINet HttpSendRequestEx sibling (Content-Length + chunked H14F-8) ---- */
struct inet_async_ctx {
    HANDLE ev;
    volatile DWORD err;
};

static void CALLBACK inet_async_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct inet_async_ctx *a = (struct inet_async_ctx *)ctx;
    (void)h; (void)len;
    if (!a) return;
    if (status == INTERNET_STATUS_REQUEST_COMPLETE && info) {
        INTERNET_ASYNC_RESULT *ar = (INTERNET_ASYNC_RESULT *)info;
        a->err = ar->dwError;
        SetEvent(a->ev);
    }
}

static DWORD inet_wait(struct inet_async_ctx *a)
{
    return WaitForSingleObject(a->ev, 4000) == WAIT_OBJECT_0 ? a->err : 0xDEADu;
}

static void test_wininet_send_ex(const char *verb, BOOL async, BOOL chunked, DWORD first_len)
{
    const char *body = "wininet-send-ex-body-payload-abcdef0123456789";
    DWORD blen = (DWORD)strlen(body);
    char hdr[96];
    if (chunked) snprintf(hdr, sizeof hdr, "Transfer-Encoding: chunked\r\n");
    else snprintf(hdr, sizeof hdr, "Content-Length: %lu\r\n", (unsigned long)blen);

    struct inet_async_ctx ctx = { CreateEventW(NULL, FALSE, FALSE, NULL), 0 };
    HINTERNET s = InternetOpenA("aws-sdk-wininet/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL,
                                async ? INTERNET_FLAG_ASYNC : 0);
    if (async) InternetSetStatusCallbackA(s, inet_async_cb);
    HINTERNET c = InternetConnectA(s, "127.0.0.1", srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET r = HttpOpenRequestA(c, verb, "/wininet-ex", NULL, NULL, NULL,
                                   INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_RELOAD,
                                   async ? (DWORD_PTR)&ctx : 0);
    CHECK(s && c && r, "wininet %s async=%d chunked=%d: open", verb, async, chunked);

    DWORD to = 3000;
    InternetSetOptionA(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof to);
    InternetSetOptionA(r, INTERNET_OPTION_SEND_TIMEOUT, &to, sizeof to);

    INTERNET_BUFFERSA ib;
    memset(&ib, 0, sizeof ib);
    ib.dwStructSize = sizeof ib;
    ib.lpcszHeader = hdr;
    ib.dwHeadersLength = (DWORD)strlen(hdr);
    ib.lpvBuffer = first_len ? (void *)body : NULL;
    ib.dwBufferLength = first_len;
    ib.dwBufferTotal = 0; /* Explicit 0: rely on Content-Length or Transfer-Encoding: chunked */

    DWORD err = 0;
    if (!HttpSendRequestExA(r, &ib, NULL, 0, 0)) {
        err = GetLastError();
        if (async && err == ERROR_IO_PENDING) err = inet_wait(&ctx);
    }
    CHECK(!err, "wininet %s async=%d chunked=%d first=%lu: SendRequestEx err=%lu", verb, async, chunked, first_len, err);

    /* Write remaining body in two pieces */
    DWORD off = first_len;
    DWORD rem = blen - off;
    DWORD part1 = rem / 2;
    DWORD part2 = rem - part1;
    DWORD w = 0;
    if (!err && part1) {
        DWORD we = 0;
        if (!InternetWriteFile(r, body + off, part1, &w)) {
            we = GetLastError();
            if (async && we == ERROR_IO_PENDING) we = inet_wait(&ctx);
        }
        CHECK(!we && w == part1, "wininet %s async=%d chunked=%d: Write1 we=%lu w=%lu", verb, async, chunked, we, w);
    }
    if (!err && part2) {
        DWORD we = 0;
        if (!InternetWriteFile(r, body + off + part1, part2, &w)) {
            we = GetLastError();
            if (async && we == ERROR_IO_PENDING) we = inet_wait(&ctx);
        }
        CHECK(!we && w == part2, "wininet %s async=%d chunked=%d: Write2 we=%lu w=%lu", verb, async, chunked, we, w);
    }

    DWORD ee = 0;
    if (!HttpEndRequestA(r, NULL, 0, 0)) {
        ee = GetLastError();
        if (async && ee == ERROR_IO_PENDING) ee = inet_wait(&ctx);
    }
    CHECK(!ee, "wininet %s async=%d chunked=%d: EndRequest err=%lu", verb, async, chunked, ee);

    DWORD st = 0, stsz = sizeof st;
    CHECK(HttpQueryInfoA(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &st, &stsz, NULL) && st == 200,
          "wininet %s async=%d chunked=%d: status=%lu", verb, async, chunked, st);

    char resp[512] = "";
    DWORD tot = 0, got = 0;
    while (tot + 1 < sizeof resp) {
        got = 0;
        if (!InternetReadFile(r, resp + tot, (DWORD)(sizeof(resp) - 1 - tot), &got)) {
            DWORD re = GetLastError();
            if (async && re == ERROR_IO_PENDING) {
                if (inet_wait(&ctx)) break;
            } else {
                break;
            }
        }
        if (!got) break;
        tot += got;
    }
    resp[tot] = 0;

    char expect[512];
    snprintf(expect, sizeof expect, "OK|%s|cl_count=%d|cl=%lld|chunked=%d|len=%lu|%s",
             verb, chunked ? 0 : 1, chunked ? -1LL : (long long)blen, chunked ? 1 : 0, (unsigned long)blen, body);
    CHECK(!strcmp(resp, expect), "wininet %s async=%d chunked=%d first=%lu:\n  got:    '%s'\n  expect: '%s'",
          verb, async, chunked, first_len, resp, expect);

    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
    CloseHandle(ctx.ev);
}

/* ---- 5. Safety companion: premature ReceiveResponse / EndRequest does not deadlock ---- */
static void test_premature_end_no_hang(void)
{
    /* WinHTTP: Content-Length: 100, write 10 bytes (and 0 bytes), call WinHttpReceiveResponse with 30s timeout */
    for (int written_bytes = 0; written_bytes <= 10; written_bytes += 10) {
        void *s = WinHttpOpen(L"t", 1, NULL, NULL, 0);
        void *c = WinHttpConnect(s, L"127.0.0.1", srv_port, 0);
        void *r = WinHttpOpenRequest(c, L"POST", L"/short", NULL, NULL, NULL, 0);
        WinHttpSetTimeouts(r, 30000, 30000, 30000, 30000);
        CHECK(WinHttpAddRequestHeaders(r, L"Content-Length: 100", (DWORD)-1, 0x20000000u), "short wh(%d): hdr", written_bytes);
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "short wh(%d): send", written_bytes);
        if (written_bytes > 0) {
            DWORD w = 0;
            CHECK(WinHttpWriteData(r, "0123456789", (DWORD)written_bytes, &w) && w == (DWORD)written_bytes,
                  "short wh(%d): write", written_bytes);
        }
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = WinHttpReceiveResponse(r, NULL);
        DWORD dt = (DWORD)(GetTickCount64() - t0);
        CHECK(!ok && dt < 1000, "short wh(%d): expected prompt failure (<1s), got ok=%d dt=%lu ms gle=%lu",
              written_bytes, ok, dt, GetLastError());
        WinHttpCloseHandle(r);
        WinHttpCloseHandle(c);
        WinHttpCloseHandle(s);
    }

    /* WinINet: Content-Length: 100, write 10 bytes, call HttpEndRequestA with 30s timeout */
    HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET c = InternetConnectA(s, "127.0.0.1", srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET r = HttpOpenRequestA(c, "POST", "/short-inet", NULL, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE, 0);
    DWORD to = 30000;
    InternetSetOptionA(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof to);
    InternetSetOptionA(r, INTERNET_OPTION_SEND_TIMEOUT, &to, sizeof to);
    INTERNET_BUFFERSA ib;
    memset(&ib, 0, sizeof ib);
    ib.dwStructSize = sizeof ib;
    ib.lpcszHeader = "Content-Length: 100\r\n";
    ib.dwHeadersLength = (DWORD)strlen(ib.lpcszHeader);
    ib.dwBufferTotal = 0;
    CHECK(HttpSendRequestExA(r, &ib, NULL, 0, 0), "short inet: send_ex");
    DWORD w = 0;
    CHECK(InternetWriteFile(r, "0123456789", 10, &w) && w == 10, "short inet: write");
    ULONGLONG t0 = GetTickCount64();
    BOOL ok = HttpEndRequestA(r, NULL, 0, 0);
    DWORD dt = (DWORD)(GetTickCount64() - t0);
    CHECK(!ok && dt < 1000, "short inet: expected prompt failure (<1s), got ok=%d dt=%lu ms gle=%lu",
          ok, dt, GetLastError());
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);
}

/* ---- 6. Early 413 + short upload preserves status 413 and full response body (review finding #1) ---- */
static void test_early_413_short_upload(void)
{
    /* WinHTTP: Content-Length: 1000, send first piece so server replies 413, send second piece so libcurl
     * pumps POLLIN and receives the 413 headers+body, then stop early and call WinHttpReceiveResponse. */
    {
        ResetEvent(srv_early_ev);
        void *s = WinHttpOpen(L"t", 1, NULL, NULL, 0);
        void *c = WinHttpConnect(s, L"127.0.0.1", srv_port, 0);
        void *r = WinHttpOpenRequest(c, L"POST", L"/early-413", NULL, NULL, NULL, 0);
        WinHttpSetTimeouts(r, 2000, 2000, 2000, 3000);
        CHECK(WinHttpAddRequestHeaders(r, L"Content-Length: 1000", (DWORD)-1, 0x20000000u), "early413 wh: hdr");
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "early413 wh: send");
        DWORD w = 0;
        CHECK(WinHttpWriteData(r, "0123456789abcdef", 16, &w) && w == 16, "early413 wh: write1");
        CHECK(WaitForSingleObject(srv_early_ev, 2000) == WAIT_OBJECT_0, "early413 wh: server sent 413");
        CHECK(WinHttpWriteData(r, "fedcba9876543210", 16, &w) && w == 16, "early413 wh: write2");
        Sleep(30); /* let xfer thread run multi_perform and parse 413 before upload_eof */
        CHECK(WinHttpReceiveResponse(r, NULL), "early413 wh: ReceiveResponse gle=%lu", GetLastError());
        DWORD st = 0, stsz = sizeof st;
        CHECK(WinHttpQueryHeaders(r, 19 | 0x20000000u, NULL, &st, &stsz, NULL) && st == 413,
              "early413 wh: status=%lu gle=%lu", st, GetLastError());
        char resp[128] = "";
        DWORD rlen = 0;
        wh_read_all(r, resp, sizeof resp, &rlen);
        CHECK(!strcmp(resp, "payload-too-large-early"), "early413 wh: body='%s' gle=%lu", resp, GetLastError());
        WinHttpCloseHandle(r);
        WinHttpCloseHandle(c);
        WinHttpCloseHandle(s);
    }

    /* WinINet: Content-Length: 1000, send two small pieces around early 413, call HttpEndRequestA without rest */
    {
        ResetEvent(srv_early_ev);
        HINTERNET s = InternetOpenA("t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        HINTERNET c = InternetConnectA(s, "127.0.0.1", srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET r = HttpOpenRequestA(c, "POST", "/early-413", NULL, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE, 0);
        DWORD to = 3000;
        InternetSetOptionA(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof to);
        InternetSetOptionA(r, INTERNET_OPTION_SEND_TIMEOUT, &to, sizeof to);
        INTERNET_BUFFERSA ib;
        memset(&ib, 0, sizeof ib);
        ib.dwStructSize = sizeof ib;
        ib.lpcszHeader = "Content-Length: 1000\r\n";
        ib.dwHeadersLength = (DWORD)strlen(ib.lpcszHeader);
        ib.dwBufferTotal = 0;
        CHECK(HttpSendRequestExA(r, &ib, NULL, 0, 0), "early413 inet: send_ex gle=%lu", GetLastError());
        DWORD w = 0;
        CHECK(InternetWriteFile(r, "0123456789abcdef", 16, &w) && w == 16, "early413 inet: write1");
        CHECK(WaitForSingleObject(srv_early_ev, 2000) == WAIT_OBJECT_0, "early413 inet: server sent 413");
        CHECK(InternetWriteFile(r, "fedcba9876543210", 16, &w) && w == 16, "early413 inet: write2");
        Sleep(30);
        CHECK(HttpEndRequestA(r, NULL, 0, 0), "early413 inet: EndRequest gle=%lu", GetLastError());
        DWORD st = 0, stsz = sizeof st;
        CHECK(HttpQueryInfoA(r, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &st, &stsz, NULL) && st == 413,
              "early413 inet: status=%lu gle=%lu", st, GetLastError());
        char resp[128] = "";
        DWORD tot = 0, got = 0;
        while (tot + 1 < sizeof resp && InternetReadFile(r, resp + tot, (DWORD)(sizeof(resp) - 1 - tot), &got) && got)
            tot += got;
        resp[tot] = 0;
        CHECK(!strcmp(resp, "payload-too-large-early"), "early413 inet: body='%s' gle=%lu", resp, GetLastError());
        InternetCloseHandle(r);
        InternetCloseHandle(c);
        InternetCloseHandle(s);
    }
}

int main(void)
{
    if (!start_server()) {
        printf("FAIL: could not start local TCP server\n");
        return 1;
    }

    const char *aws_body = "{\"steamTicket\":\"AQAA...newworld-login-jwt-body\",\"region\":\"eu-central-1\"}";
    DWORD aws_len = (DWORD)strlen(aws_body);
    WCHAR cl_exact[64], cl_ows[64];
    swprintf(cl_exact, 64, L"Content-Length: %lu", (unsigned long)aws_len);
    swprintf(cl_ows, 64, L"Content-Length: \t %lu \t ", (unsigned long)aws_len);

    /* 1. Exact AWS SDK C++ pattern (POST, PUT, PATCH, DELETE, custom verb PROPFIND) */
    test_winhttp_sync_verb(L"POST", "POST", cl_exact, FALSE, 0, aws_body, 0, 20, 1);
    test_winhttp_sync_verb(L"POST", "POST", cl_ows, FALSE, 0, aws_body, 0, 0, 1);
    test_winhttp_sync_verb(L"POST", "POST", cl_exact, TRUE, 0, aws_body, 0, 15, 1);
    test_winhttp_sync_verb(L"POST", "POST", cl_exact, FALSE, 0xFFFFFFFFu, aws_body, 0, 10, 1);
    test_winhttp_sync_verb(L"PUT", "PUT", cl_exact, FALSE, 0, aws_body, 0, 17, 1);
    test_winhttp_sync_verb(L"PATCH", "PATCH", cl_exact, FALSE, 0, aws_body, 0, 0, 1);
    test_winhttp_sync_verb(L"DELETE", "DELETE", cl_exact, FALSE, 0, aws_body, 0, 0, 1);
    test_winhttp_sync_verb(L"PROPFIND", "PROPFIND", cl_exact, FALSE, 0, aws_body, 0, 0, 1);

    /* 2. optlen > 0 with total == 0 + Content-Length: N (both N > optlen and N == optlen) */
    test_winhttp_sync_verb(L"POST", "POST", cl_exact, FALSE, 0, aws_body, 16, 12, 1);
    test_winhttp_sync_verb(L"POST", "POST", cl_exact, FALSE, 0, aws_body, aws_len, 0, 1);

    /* 3. Async WinHTTP POST */
    test_winhttp_async_post();

    /* 4. Multiple/invalid Content-Length edges */
    test_winhttp_cl_edges();

    /* 5. WinINet HttpSendRequestEx sibling (Content-Length + chunked H14F-8, sync/async, initial buffer) */
    test_wininet_send_ex("POST", FALSE, FALSE, 0);
    test_wininet_send_ex("PUT", FALSE, FALSE, 0);
    test_wininet_send_ex("POST", TRUE, FALSE, 0);
    test_wininet_send_ex("POST", FALSE, FALSE, 12);
    test_wininet_send_ex("POST", FALSE, TRUE, 0);
    test_wininet_send_ex("PUT", FALSE, TRUE, 0);
    test_wininet_send_ex("POST", TRUE, TRUE, 0);
    test_wininet_send_ex("POST", FALSE, TRUE, 10);

    /* 6. Premature ReceiveResponse / HttpEndRequest safety */
    test_premature_end_no_hang();

    /* 7. Early 413 + short upload preserves status and body */
    test_early_413_short_upload();

    srv_stop = 1;
    closesocket(srv_sock);
    if (srv_early_ev) CloseHandle(srv_early_ev);
    WSACleanup();

    if (fails) {
        printf("TEST_NEWWORLD_HTTP_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_NEWWORLD_HTTP_1440 OK\n");
    return 0;
}
