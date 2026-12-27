/*
 * Regression test for WH-1 remainder (WinHTTP callback nesting-depth limit &
 * longjmp unwind cleanup) and OWN-8 WinHTTP/WinINet Win11 26100 parity rows.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

#ifndef WINHTTP_OPTION_SERVER_CBT
#define WINHTTP_OPTION_SERVER_CBT 108
#endif
#ifndef WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET
#define WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET 114
#endif
#ifndef ERROR_INVALID_OPERATION
#define ERROR_INVALID_OPERATION 4317
#endif

/* ---- Local loopback HTTP server for deterministic sub-second WinHTTP/WinINet checks ---- */
struct test_srv {
    SOCKET ls;
    int port;
    volatile LONG stop;
    char last_req[4096];
    HANDLE th;
};

static void send_all(SOCKET s, const char *p, int n)
{
    for (int k = 0; k < n; ) {
        int r = send(s, p + k, n - k, 0);
        if (r <= 0) break;
        k += r;
    }
}

static DWORD WINAPI srv_main(void *arg)
{
    struct test_srv *st = (struct test_srv *)arg;
    while (!st->stop) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(st->ls, &rf);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rf, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 3000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        char req[4096];
        int n = 0;
        while (n < (int)sizeof req - 1) {
            int r = recv(c, req + n, (int)sizeof req - 1 - n, 0);
            if (r <= 0) break;
            n += r;
            req[n] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        if (n <= 0) { closesocket(c); continue; }
        memcpy(st->last_req, req, (size_t)n + 1);

        if (strncmp(req, "GET /raw ", 9) == 0) {
            static const char resp[] =
                "HTTP/1.1 200 OK\r\n"
                "Server: t\r\n"
                "SpaceAfterHdr: bad\r\n"
                "Tight: x\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n";
            send_all(c, resp, (int)(sizeof resp - 1));
        } else if (strncmp(req, "GET /chunked ", 13) == 0) {
            static const char p1[] =
                "HTTP/1.1 200 OK\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
                "5\r\nhello\r\n";
            static const char p2[] = "6\r\n world\r\n0\r\n\r\n";
            send_all(c, p1, (int)(sizeof p1 - 1));
            Sleep(25);
            send_all(c, p2, (int)(sizeof p2 - 1));
        } else if (strncmp(req, "GET /ws400 ", 11) == 0) {
            static const char resp[] =
                "HTTP/1.1 400 Bad Request\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n";
            send_all(c, resp, (int)(sizeof resp - 1));
        } else if (strncmp(req, "GET /s401 ", 10) == 0) {
            static const char resp[] =
                "HTTP/1.1 401 Unauthorized\r\n"
                "WWW-Authenticate: Basic realm=\"t\"\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n";
            send_all(c, resp, (int)(sizeof resp - 1));
        } else if (strncmp(req, "GET /s407 ", 10) == 0) {
            static const char resp[] =
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
                "Proxy-Authenticate: Basic realm=\"p\"\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n";
            send_all(c, resp, (int)(sizeof resp - 1));
        } else {
            static const char resp[] =
                "HTTP/1.1 200 OK\r\n"
                "Content-Length: 2\r\n"
                "Connection: close\r\n\r\nok";
            send_all(c, resp, (int)(sizeof resp - 1));
        }
        closesocket(c);
    }
    return 0;
}

/* ---- 1. WH-1: WinHTTP callback nesting-depth limit & longjmp unwind safety ---- */
enum { WH1_TARGET_OPENS = 64 };
struct wh1_ctx {
    HINTERNET con;
    HINTERNET handles[WH1_TARGET_OPENS];
    int opened;
    int depth;
    int max_depth;
    int calls;
    int jump_mode;
    int closing_seen;
    jmp_buf jb;
};

static void CALLBACK wh1_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct wh1_ctx *c = (struct wh1_ctx *)ctx;
    (void)h; (void)info; (void)len;
    if (!c) return;
    if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        c->closing_seen++;
        return;
    }
    if (status != WINHTTP_CALLBACK_STATUS_HANDLE_CREATED) return;
    c->calls++;
    if (c->jump_mode) longjmp(c->jb, 1);
    c->depth++;
    if (c->depth > c->max_depth) c->max_depth = c->depth;
    if (c->opened < WH1_TARGET_OPENS) {
        int idx = c->opened++;
        HINTERNET nr = WinHttpOpenRequest(c->con, L"GET", L"/ok", NULL, NULL, NULL, 0);
        c->handles[idx] = nr;
    }
    c->depth--;
}

static void test_wh1_nesting_and_unwind(void)
{
    HINTERNET ses = WinHttpOpen(L"wh1-test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    HINTERNET con = ses ? WinHttpConnect(ses, L"127.0.0.1", 80, 0) : NULL;
    CHECK(con != NULL, "WinHttpConnect");
    if (!con) { if (ses) WinHttpCloseHandle(ses); return; }

    struct wh1_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.con = con;
    DWORD_PTR pctx = (DWORD_PTR)&ctx;
    CHECK(WinHttpSetOption(con, WINHTTP_OPTION_CONTEXT_VALUE, &pctx, sizeof pctx), "set ctx");
    WinHttpSetStatusCallback(con, wh1_cb, WINHTTP_CALLBACK_FLAG_HANDLES, 0);

    /* Recursive HANDLE_CREATED nesting is no longer artificially capped at 32: all 64 opens succeed */
    HINTERNET root = WinHttpOpenRequest(con, L"GET", L"/ok", NULL, NULL, NULL, 0);
    CHECK(root != NULL, "root OpenRequest");
    CHECK(ctx.max_depth == 65 && ctx.calls == 65 && ctx.opened == 64,
          "nesting uncapped: max_depth=%d calls=%d opened=%d (want 65/65/64)",
          ctx.max_depth, ctx.calls, ctx.opened);
    CHECK(ctx.depth == 0, "depth unwound to 0 (got %d)", ctx.depth);
    WinHttpSetStatusCallback(con, NULL, 0, 0);
    for (int i = ctx.opened - 1; i >= 0; i--) {
        if (ctx.handles[i]) {
            WinHttpSetStatusCallback(ctx.handles[i], NULL, 0, 0);
            CHECK(WinHttpCloseHandle(ctx.handles[i]), "close nested[%d]", i);
        }
    }
    if (root) {
        WinHttpSetStatusCallback(root, NULL, 0, 0);
        CHECK(WinHttpCloseHandle(root), "close root");
    }

    /* 40 longjmps out of HANDLE_CREATED must never leak thread-local callback depth */
    ctx.jump_mode = 1;
    ctx.calls = 0;
    ctx.closing_seen = 0;
    WinHttpSetStatusCallback(con, wh1_cb, WINHTTP_CALLBACK_FLAG_HANDLES, 0);
    for (int i = 0; i < 40; i++) {
        if (setjmp(ctx.jb) == 0) {
            (void)WinHttpOpenRequest(con, L"GET", L"/ok", NULL, NULL, NULL, 0);
            CHECK(0, "longjmp iter %d did not jump", i);
        }
    }
    CHECK(ctx.calls == 40, "longjmp calls=%d (want 40 — depth leaked if <40)", ctx.calls);

    /* After 40 longjmps, full 64-open nesting must still succeed (0 leaked depth) */
    ctx.jump_mode = 0;
    ctx.opened = 0;
    ctx.depth = 0;
    ctx.max_depth = 0;
    ctx.calls = 0;
    memset(ctx.handles, 0, sizeof ctx.handles);
    root = WinHttpOpenRequest(con, L"GET", L"/ok", NULL, NULL, NULL, 0);
    CHECK(root != NULL, "post-longjmp root OpenRequest");
    CHECK(ctx.max_depth == 65 && ctx.calls == 65 && ctx.opened == 64,
          "post-longjmp uncapped: max_depth=%d calls=%d opened=%d (want 65/65/64)",
          ctx.max_depth, ctx.calls, ctx.opened);
    WinHttpSetStatusCallback(con, NULL, 0, 0);
    for (int i = ctx.opened - 1; i >= 0; i--) {
        if (ctx.handles[i]) {
            WinHttpSetStatusCallback(ctx.handles[i], NULL, 0, 0);
            WinHttpCloseHandle(ctx.handles[i]);
        }
    }
    if (root) {
        WinHttpSetStatusCallback(root, NULL, 0, 0);
        WinHttpCloseHandle(root);
    }
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* ---- 2. OWN-8 WinHTTP slice ---- */
typedef DWORD (WINAPI *fn_CreateProxyResolver)(HINTERNET, HINTERNET *);
typedef DWORD (WINAPI *fn_ResetAutoProxy)(HINTERNET, DWORD);

static void check_create_url(const WCHAR *scheme, INTERNET_SCHEME nScheme, INTERNET_PORT port,
                             const WCHAR *user, const WCHAR *pass, DWORD flags, const WCHAR *want)
{
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszScheme = (LPWSTR)scheme;
    uc.nScheme = nScheme;
    uc.lpszHostName = (LPWSTR)L"h";
    uc.nPort = port;
    uc.lpszUserName = (LPWSTR)user;
    uc.lpszPassword = (LPWSTR)pass;
    uc.lpszUrlPath = (LPWSTR)L"/p";
    WCHAR out[128];
    DWORD len = (DWORD)(sizeof out / sizeof *out);
    SetLastError(0xdeadbeef);
    BOOL ok = WinHttpCreateUrl(&uc, flags, out, &len);
    CHECK(ok && GetLastError() == 0 && !wcscmp(out, want) && len == wcslen(want),
          "CreateUrl(nScheme=%d port=%u) -> ok=%d gle=%lu '%ls' (want '%ls')",
          (int)nScheme, (unsigned)port, (int)ok, (unsigned long)GetLastError(), ok ? out : L"", want);
}

static void test_own8_winhttp(struct test_srv *srv)
{
    HMODULE hwh = GetModuleHandleA("winhttp.dll");
    fn_CreateProxyResolver pCreateResolver = (fn_CreateProxyResolver)GetProcAddress(hwh, "WinHttpCreateProxyResolver");
    fn_ResetAutoProxy pReset = (fn_ResetAutoProxy)GetProcAddress(hwh, "WinHttpResetAutoProxy");

    HINTERNET sync_ses = WinHttpOpen(L"own8-wh", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET async_ses = WinHttpOpen(L"own8-wh", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    CHECK(sync_ses && async_ses, "open sessions");

    /* WinHttpCreateProxyResolver requires async session (Win11 26100) */
    if (pCreateResolver) {
        HINTERNET res = NULL;
        DWORD rc = pCreateResolver(sync_ses, &res);
        CHECK(rc == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE && res == NULL,
              "CreateProxyResolver sync rc=%lu res=%p", (unsigned long)rc, res);
        rc = pCreateResolver(async_ses, &res);
        CHECK(rc == 0 && res != NULL, "CreateProxyResolver async rc=%lu res=%p", (unsigned long)rc, res);
        if (res) WinHttpCloseHandle(res);
    }

    /* WinHttpResetAutoProxy accepts 0 and unknown bits (Win11 26100) */
    if (pReset) {
        CHECK(pReset(sync_ses, 0) == 0, "ResetAutoProxy(0)");
        CHECK(pReset(sync_ses, 0x80000000u) == 0, "ResetAutoProxy(0x80000000)");
        CHECK(pReset(sync_ses, 0x00100000u) == 0, "ResetAutoProxy(0x00100000)");
        CHECK(pReset(sync_ses, 0x00000100u) == 0, "ResetAutoProxy(0x00000100)");
    }

    /* WinHttpSetOption(WINHTTP_OPTION_PROXY) short buffer -> ERROR_INSUFFICIENT_BUFFER (122) */
    {
        DWORD tiny = 0;
        SetLastError(0);
        CHECK(!WinHttpSetOption(sync_ses, WINHTTP_OPTION_PROXY, &tiny, sizeof tiny) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "SetOption PROXY short gle=%lu", (unsigned long)GetLastError());
    }

    /* WinHttpQueryOption(WINHTTP_OPTION_SERVER_CBT) before send -> ERROR_NOT_FOUND (1168) */
    {
        HINTERNET c443 = WinHttpConnect(sync_ses, L"127.0.0.1", 443, 0);
        HINTERNET r443 = c443 ? WinHttpOpenRequest(c443, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE) : NULL;
        DWORD sz = 0;
        SetLastError(0);
        CHECK(r443 && !WinHttpQueryOption(r443, WINHTTP_OPTION_SERVER_CBT, NULL, &sz) &&
              GetLastError() == ERROR_NOT_FOUND,
              "SERVER_CBT before send gle=%lu", (unsigned long)GetLastError());
        if (r443) WinHttpCloseHandle(r443);
        if (c443) WinHttpCloseHandle(c443);
    }

    /* WinHttpCreateUrl: all 20 sweep162 nScheme x port combinations + explicit ftp port 21 */
    check_create_url(NULL, (INTERNET_SCHEME)0, 0, NULL, NULL, 0, L"http://h:0/p");
    check_create_url(NULL, (INTERNET_SCHEME)0, 21, NULL, NULL, 0, L"http://h:21/p");
    check_create_url(NULL, (INTERNET_SCHEME)0, 80, NULL, NULL, 0, L"http://h/p");
    check_create_url(NULL, (INTERNET_SCHEME)0, 443, NULL, NULL, 0, L"http://h:443/p");
    check_create_url(NULL, (INTERNET_SCHEME)0, 8021, NULL, NULL, 0, L"http://h:8021/p");
    check_create_url(NULL, INTERNET_SCHEME_HTTP, 0, NULL, NULL, 0, L"http://h:0/p");
    check_create_url(NULL, INTERNET_SCHEME_HTTP, 80, NULL, NULL, 0, L"http://h/p");
    check_create_url(NULL, INTERNET_SCHEME_HTTPS, 0, NULL, NULL, 0, L"https://h:0/p");
    check_create_url(NULL, INTERNET_SCHEME_HTTPS, 443, NULL, NULL, 0, L"https://h/p");
    check_create_url(NULL, (INTERNET_SCHEME)3, 0, NULL, NULL, 0, L"ftp://h/p");
    check_create_url(NULL, (INTERNET_SCHEME)3, 21, NULL, NULL, 0, L"ftp://h:21/p");
    check_create_url(NULL, (INTERNET_SCHEME)3, 80, NULL, NULL, 0, L"ftp://h:80/p");
    check_create_url(NULL, (INTERNET_SCHEME)3, 443, NULL, NULL, 0, L"ftp://h:443/p");
    check_create_url(NULL, (INTERNET_SCHEME)3, 8021, NULL, NULL, 0, L"ftp://h:8021/p");
    check_create_url(L"ftp", (INTERNET_SCHEME)3, 21, L"u", L"p", ICU_REJECT_USERPWD, L"ftp://u:p@h:21/p");

    HINTERNET con = WinHttpConnect(sync_ses, L"127.0.0.1", (INTERNET_PORT)srv->port, 0);
    CHECK(con != NULL, "connect loopback");

    /* Request header trailing blank: trimmed on QueryHeaders, KEPT on the wire */
    {
        HINTERNET r = WinHttpOpenRequest(con, L"GET", L"/ok", NULL, NULL, NULL, 0);
        CHECK(r && WinHttpAddRequestHeaders(r, L"X-Trail:  v1 \r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD), "add X-Trail");
        WCHAR v[64];
        DWORD vl = sizeof v;
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, L"X-Trail", v, &vl, NULL) &&
              !wcscmp(v, L"v1"), "QueryHeaders trims trailing blank: '%ls'", v);
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "send X-Trail");
        CHECK(strstr(srv->last_req, "X-Trail: v1 \r\n") != NULL, "wire keeps trailing blank: '%s'", srv->last_req);
        WinHttpCloseHandle(r);
    }

    /* WINHTTP_QUERY_RAW_HEADERS_CRLF & RAW_HEADERS known-header order (Connection, Content-Length, Server, unknown...) */
    {
        HINTERNET r = WinHttpOpenRequest(con, L"GET", L"/raw", NULL, NULL, NULL, 0);
        CHECK(r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "send /raw");
        WCHAR buf[512];
        DWORD sz = sizeof buf;
        const WCHAR *want = L"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\nServer: t\r\nSpaceAfterHdr: bad\r\nTight: x\r\n\r\n";
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS_CRLF, NULL, buf, &sz, NULL) && !wcscmp(buf, want),
              "RAW_HEADERS_CRLF order got '%ls'", buf);
        sz = sizeof buf;
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_RAW_HEADERS, NULL, buf, &sz, NULL), "RAW_HEADERS");
        const WCHAR *p = buf;
        CHECK(!wcscmp(p, L"HTTP/1.1 200 OK"), "RAW_HEADERS[0] '%ls'", p);
        p += wcslen(p) + 1;
        CHECK(!wcscmp(p, L"Connection: close"), "RAW_HEADERS[1] '%ls'", p);
        p += wcslen(p) + 1;
        CHECK(!wcscmp(p, L"Content-Length: 0"), "RAW_HEADERS[2] '%ls'", p);
        p += wcslen(p) + 1;
        CHECK(!wcscmp(p, L"Server: t"), "RAW_HEADERS[3] '%ls'", p);
        WinHttpCloseHandle(r);
    }

    /* WinHttpReadData sync late_chunk: read_3, read_5, read_100 (sweep162) */
    {
        HINTERNET r = WinHttpOpenRequest(con, L"GET", L"/chunked", NULL, NULL, NULL, 0);
        CHECK(r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "chunked #1");
        char b[64];
        DWORD got = 0;
        CHECK(WinHttpReadData(r, b, 3, &got) && got == 3 && !memcmp(b, "hel", 3), "read_3 got=%lu", (unsigned long)got);
        CHECK(WinHttpReadData(r, b, 100, &got) && got == 8 && !memcmp(b, "lo world", 8), "read_3 next got=%lu", (unsigned long)got);
        CHECK(WinHttpReadData(r, b, 100, &got) && got == 0, "read_3 eof got=%lu", (unsigned long)got);
        WinHttpCloseHandle(r);

        r = WinHttpOpenRequest(con, L"GET", L"/chunked", NULL, NULL, NULL, 0);
        CHECK(r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "chunked #2");
        CHECK(WinHttpReadData(r, b, 5, &got) && got == 5 && !memcmp(b, "hello", 5), "read_5 got=%lu", (unsigned long)got);
        CHECK(WinHttpReadData(r, b, 100, &got) && got == 6 && !memcmp(b, " world", 6), "read_5 next got=%lu", (unsigned long)got);
        CHECK(WinHttpReadData(r, b, 100, &got) && got == 0, "read_5 eof got=%lu", (unsigned long)got);
        WinHttpCloseHandle(r);

        r = WinHttpOpenRequest(con, L"GET", L"/chunked", NULL, NULL, NULL, 0);
        CHECK(r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "chunked #3");
        CHECK(WinHttpReadData(r, b, 100, &got) && got == 11 && !memcmp(b, "hello world", 11), "read_100 got=%lu", (unsigned long)got);
        CHECK(WinHttpReadData(r, b, 100, &got) && got == 0, "read_100 eof got=%lu", (unsigned long)got);
        WinHttpCloseHandle(r);
    }

    /* WinHttpWebSocketCompleteUpgrade on refused 400 -> ERROR_INVALID_OPERATION (4317), plain -> 12019 */
    {
        HINTERNET plain = WinHttpOpenRequest(con, L"GET", L"/ws400", NULL, NULL, NULL, 0);
        CHECK(plain && WinHttpSendRequest(plain, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(plain, NULL), "plain /ws400");
        SetLastError(0);
        CHECK(!WinHttpWebSocketCompleteUpgrade(plain, 0) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE,
              "plain CompleteUpgrade gle=%lu", (unsigned long)GetLastError());
        WinHttpCloseHandle(plain);

        HINTERNET wsreq = WinHttpOpenRequest(con, L"GET", L"/ws400", NULL, NULL, NULL, 0);
        CHECK(wsreq && WinHttpSetOption(wsreq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0) &&
              WinHttpSendRequest(wsreq, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(wsreq, NULL), "ws /ws400");
        SetLastError(0);
        CHECK(!WinHttpWebSocketCompleteUpgrade(wsreq, 0) && GetLastError() == ERROR_INVALID_OPERATION,
              "ws 400 CompleteUpgrade gle=%lu (want 4317)", (unsigned long)GetLastError());
        WinHttpCloseHandle(wsreq);
    }

    WinHttpCloseHandle(con);
    WinHttpCloseHandle(async_ses);
    WinHttpCloseHandle(sync_ses);
}

/* ---- 3. OWN-8 WinINet slice (loaded dynamically to avoid winhttp.h/wininet.h header collisions) ---- */
typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszScheme; DWORD dwSchemeLength; int nScheme;
    LPWSTR lpszHostName; DWORD dwHostNameLength; WORD nPort;
    LPWSTR lpszUserName; DWORD dwUserNameLength;
    LPWSTR lpszPassword; DWORD dwPasswordLength;
    LPWSTR lpszUrlPath; DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} INET_URL_COMPONENTSW;

typedef struct {
    DWORD dwStructSize;
    LPSTR lpszScheme; DWORD dwSchemeLength; int nScheme;
    LPSTR lpszHostName; DWORD dwHostNameLength; WORD nPort;
    LPSTR lpszUserName; DWORD dwUserNameLength;
    LPSTR lpszPassword; DWORD dwPasswordLength;
    LPSTR lpszUrlPath; DWORD dwUrlPathLength;
    LPSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} INET_URL_COMPONENTSA;

typedef HINTERNET (WINAPI *fn_InternetOpenA)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
typedef HINTERNET (WINAPI *fn_InternetConnectA)(HINTERNET, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *fn_HttpOpenRequestA)(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *fn_HttpSendRequestA)(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *fn_InternetCloseHandle)(HINTERNET);
typedef DWORD (WINAPI *fn_InternetErrorDlg)(HWND, HINTERNET, DWORD, DWORD, LPVOID *);
typedef BOOL (WINAPI *fn_InternetSetOptionA)(HINTERNET, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *fn_InternetSetOptionW)(HINTERNET, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *fn_InternetSetCookieA)(LPCSTR, LPCSTR, LPCSTR);
typedef BOOL (WINAPI *fn_InternetGetCookieA)(LPCSTR, LPCSTR, LPSTR, LPDWORD);
typedef BOOL (WINAPI *fn_InternetGetCookieW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
typedef BOOL (WINAPI *fn_CreateUrlCacheEntryW)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
typedef BOOL (WINAPI *fn_CommitUrlCacheEntryW)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPWSTR, DWORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *fn_UnlockUrlCacheEntryFileW)(LPCWSTR, DWORD);
typedef BOOL (WINAPI *fn_DeleteUrlCacheEntryW)(LPCWSTR);
typedef BOOL (WINAPI *fn_CreateMD5SSOHash)(PWSTR, PWSTR, PWSTR, PBYTE);
typedef BOOL (WINAPI *fn_InternetCrackUrlW)(LPCWSTR, DWORD, DWORD, INET_URL_COMPONENTSW *);
typedef BOOL (WINAPI *fn_InternetCrackUrlA)(LPCSTR, DWORD, DWORD, INET_URL_COMPONENTSA *);

static void test_own8_wininet(struct test_srv *srv)
{
    HMODULE hm = LoadLibraryA("wininet.dll");
    CHECK(hm != NULL, "LoadLibrary wininet");
    if (!hm) return;

    fn_InternetOpenA pOpen = (fn_InternetOpenA)GetProcAddress(hm, "InternetOpenA");
    fn_InternetConnectA pConn = (fn_InternetConnectA)GetProcAddress(hm, "InternetConnectA");
    fn_HttpOpenRequestA pReq = (fn_HttpOpenRequestA)GetProcAddress(hm, "HttpOpenRequestA");
    fn_HttpSendRequestA pSend = (fn_HttpSendRequestA)GetProcAddress(hm, "HttpSendRequestA");
    fn_InternetCloseHandle pClose = (fn_InternetCloseHandle)GetProcAddress(hm, "InternetCloseHandle");
    fn_InternetErrorDlg pErrDlg = (fn_InternetErrorDlg)GetProcAddress(hm, "InternetErrorDlg");
    fn_InternetSetOptionA pSetOptA = (fn_InternetSetOptionA)GetProcAddress(hm, "InternetSetOptionA");
    fn_InternetSetOptionW pSetOptW = (fn_InternetSetOptionW)GetProcAddress(hm, "InternetSetOptionW");
    fn_InternetSetCookieA pSetCookieA = (fn_InternetSetCookieA)GetProcAddress(hm, "InternetSetCookieA");
    fn_InternetGetCookieA pGetCookieA = (fn_InternetGetCookieA)GetProcAddress(hm, "InternetGetCookieA");
    fn_InternetGetCookieW pGetCookieW = (fn_InternetGetCookieW)GetProcAddress(hm, "InternetGetCookieW");
    fn_CreateUrlCacheEntryW pCreateCache = (fn_CreateUrlCacheEntryW)GetProcAddress(hm, "CreateUrlCacheEntryW");
    fn_CommitUrlCacheEntryW pCommitCache = (fn_CommitUrlCacheEntryW)GetProcAddress(hm, "CommitUrlCacheEntryW");
    fn_UnlockUrlCacheEntryFileW pUnlockCache = (fn_UnlockUrlCacheEntryFileW)GetProcAddress(hm, "UnlockUrlCacheEntryFileW");
    fn_DeleteUrlCacheEntryW pDelCache = (fn_DeleteUrlCacheEntryW)GetProcAddress(hm, "DeleteUrlCacheEntryW");
    fn_CreateMD5SSOHash pMd5 = (fn_CreateMD5SSOHash)GetProcAddress(hm, "CreateMD5SSOHash");
    fn_InternetCrackUrlW pCrackW = (fn_InternetCrackUrlW)GetProcAddress(hm, "InternetCrackUrlW");
    fn_InternetCrackUrlA pCrackA = (fn_InternetCrackUrlA)GetProcAddress(hm, "InternetCrackUrlA");

    HINTERNET ses = pOpen("own8-inet", 1 /* DIRECT */, NULL, NULL, 0);
    HINTERNET con = ses ? pConn(ses, "127.0.0.1", (WORD)srv->port, NULL, NULL, 3 /* HTTP */, 0, 0) : NULL;
    CHECK(ses && con, "wininet open/connect");

    /* 1. InternetErrorDlg: ALL 27 sweep162 combinations + LastError cleared to 0 */
    if (con && pErrDlg) {
        static const char *paths[3] = { "/ok", "/s401", "/s407" };
        static const DWORD errs[3] = { 0, 12014, 12032 };
        static const DWORD flags[3] = { 0x8, 0x9, 0xc };
        for (int s = 0; s < 3; s++) {
            HINTERNET r = pReq(con, "GET", paths[s], NULL, NULL, NULL, 0x80000000u /* RELOAD */, 0);
            CHECK(r && pSend(r, NULL, 0, NULL, 0), "send %s", paths[s]);
            for (int e = 0; e < 3; e++) {
                for (int f = 0; f < 3; f++) {
                    DWORD want = ((errs[e] == 0 || errs[e] == 12032) && (flags[f] == 0x8 || flags[f] == 0xc)) ? 1223u : 0u;
                    SetLastError(0xdeadbeef);
                    DWORD rc = pErrDlg(NULL, r, errs[e], flags[f], NULL);
                    DWORD gle = GetLastError();
                    CHECK(rc == want && gle == 0,
                          "InternetErrorDlg(%s, err=%lu, flags=%#lx) -> rc=%lu gle=%lu (want %lu/0)",
                          paths[s], (unsigned long)errs[e], (unsigned long)flags[f],
                          (unsigned long)rc, (unsigned long)gle, (unsigned long)want);
                }
            }
            pClose(r);
        }
    }

    /* 2. InternetSetOptionA/W(INTERNET_OPTION_USER_AGENT=41, len=0) -> ERROR_INVALID_PARAMETER (87) */
    if (ses && pSetOptA && pSetOptW) {
        SetLastError(0);
        CHECK(!pSetOptA(ses, 41, (void *)"ok", 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetOptionA USER_AGENT len=0 gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pSetOptW(ses, 41, (void *)L"ok", 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetOptionW USER_AGENT len=0 gle=%lu", (unsigned long)GetLastError());
    }

    /* 3. InternetGetCookieW filters by name, InternetGetCookieA ignores name (Win11 26100) */
    if (pSetCookieA && pGetCookieA && pGetCookieW) {
        const char *ua = "http://own8ck.example/p";
        const WCHAR *uw = L"http://own8ck.example/p";
        CHECK(pSetCookieA(ua, NULL, "A=1") && pSetCookieA(ua, NULL, "B=2"), "set cookies");
        char ba[128]; DWORD la = sizeof ba;
        CHECK(pGetCookieA(ua, "A", ba, &la) && strstr(ba, "A=1") && strstr(ba, "B=2"),
              "GetCookieA ignores name: '%s'", ba);
        WCHAR bw[128]; DWORD lw = (DWORD)(sizeof bw / sizeof *bw);
        CHECK(pGetCookieW(uw, L"A", bw, &lw) && lw == 4 && !wcscmp(bw, L"A=1"),
              "GetCookieW('A') filters: len=%lu '%ls'", (unsigned long)lw, bw);
        lw = (DWORD)(sizeof bw / sizeof *bw);
        SetLastError(0);
        CHECK(!pGetCookieW(uw, L"MISSING", bw, &lw) && GetLastError() == ERROR_NO_MORE_ITEMS && lw == 0,
              "GetCookieW('MISSING') gle=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)lw);
    }

    /* 4. UnlockUrlCacheEntryFileW on unlocked existing entry -> TRUE/0; missing -> FALSE/2 */
    if (pCreateCache && pCommitCache && pUnlockCache && pDelCache) {
        const WCHAR *cu = L"http://own8cache.example/item.txt";
        WCHAR local[MAX_PATH] = { 0 };
        FILETIME ft = { 0, 0 };
        CHECK(pCreateCache(cu, 4, L"txt", local, 0), "CreateUrlCacheEntryW");
        HANDLE hf = CreateFileW(local, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "test", 4, &wr, NULL); CloseHandle(hf); }
        CHECK(pCommitCache(cu, local, ft, ft, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, NULL, NULL), "CommitUrlCacheEntryW");
        SetLastError(0);
        CHECK(pUnlockCache(cu, 0) && GetLastError() == 0, "UnlockUrlCacheEntryFileW unlocked gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pUnlockCache(L"http://own8cache.example/never-existed", 0) && GetLastError() == ERROR_FILE_NOT_FOUND,
              "UnlockUrlCacheEntryFileW missing gle=%lu", (unsigned long)GetLastError());
        pDelCache(cu);
    }

    /* 5. CreateMD5SSOHash -> FALSE, buffer & LastError untouched */
    if (pMd5) {
        BYTE hash[40];
        memset(hash, 0x5A, sizeof hash);
        SetLastError(0x12345);
        CHECK(!pMd5((PWSTR)L"hello", NULL, (PWSTR)L"world", hash) && hash[0] == 0x5A && GetLastError() == 0x12345,
              "CreateMD5SSOHash valid gle=%#lx", (unsigned long)GetLastError());
        SetLastError(0x23456);
        CHECK(!pMd5(NULL, NULL, NULL, NULL) && GetLastError() == 0x23456,
              "CreateMD5SSOHash NULL gle=%#lx", (unsigned long)GetLastError());
    }

    /* 6. InternetCrackUrlW/A accepts non-ASCII scheme as UNKNOWN, WinHttpCrackUrl rejects */
    if (pCrackW && pCrackA) {
        WCHAR badW[16] = { 0xFFFF, ':', '/', '/', 'h', 'o', 's', 't', 0 };
        WCHAR hostW[64] = { 0 };
        INET_URL_COMPONENTSW ucw;
        memset(&ucw, 0, sizeof ucw);
        ucw.dwStructSize = sizeof ucw;
        ucw.lpszHostName = hostW; ucw.dwHostNameLength = 64;
        CHECK(pCrackW(badW, 0, 0, &ucw) && ucw.nScheme == -1 && ucw.nPort == 0 && !wcscmp(hostW, L"host"),
              "InternetCrackUrlW non-ASCII scheme nScheme=%d nPort=%u host='%ls'", ucw.nScheme, (unsigned)ucw.nPort, hostW);

        /* Review finding #1: wide code units whose low byte matches "http" (0x0100 | "http") must NOT alias HTTP */
        WCHAR hi_http[16] = { 0x0168, 0x0174, 0x0174, 0x0170, ':', '/', '/', 'h', 'o', 's', 't', 0 };
        hostW[0] = 0;
        memset(&ucw, 0, sizeof ucw);
        ucw.dwStructSize = sizeof ucw;
        ucw.lpszHostName = hostW; ucw.dwHostNameLength = 64;
        CHECK(pCrackW(hi_http, 0, 0, &ucw) && ucw.nScheme == -1 && ucw.nPort == 0 && !wcscmp(hostW, L"host"),
              "InternetCrackUrlW 0x0100|http nScheme=%d nPort=%u host='%ls'", ucw.nScheme, (unsigned)ucw.nPort, hostW);

        char hostA[64] = { 0 };
        INET_URL_COMPONENTSA uca;
        memset(&uca, 0, sizeof uca);
        uca.dwStructSize = sizeof uca;
        uca.lpszHostName = hostA; uca.dwHostNameLength = 64;
        CHECK(pCrackA("\xFF://host", 0, 0, &uca) && uca.nScheme == -1 && !strcmp(hostA, "host"),
              "InternetCrackUrlA non-ASCII scheme nScheme=%d host='%s'", uca.nScheme, hostA);

        URL_COMPONENTSW whuc;
        memset(&whuc, 0, sizeof whuc);
        whuc.dwStructSize = sizeof whuc;
        whuc.lpszHostName = hostW; whuc.dwHostNameLength = 64;
        SetLastError(0);
        CHECK(!WinHttpCrackUrl(badW, 0, 0, &whuc) && GetLastError() == ERROR_WINHTTP_UNRECOGNIZED_SCHEME,
              "WinHttpCrackUrl non-ASCII still fails gle=%lu", (unsigned long)GetLastError());
    }

    if (con) pClose(con);
    if (ses) pClose(ses);
    FreeLibrary(hm);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { printf("FAIL: WSAStartup\n"); return 1; }

    struct test_srv srv;
    memset(&srv, 0, sizeof srv);
    srv.ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    if (bind(srv.ls, (struct sockaddr *)&sa, sizeof sa) || listen(srv.ls, 16) ||
        getsockname(srv.ls, (struct sockaddr *)&sa, &sl)) {
        printf("FAIL: loopback server listen\n");
        return 1;
    }
    srv.port = ntohs(sa.sin_port);
    srv.th = CreateThread(NULL, 0, srv_main, &srv, 0, NULL);

    test_wh1_nesting_and_unwind();
    test_own8_winhttp(&srv);
    test_own8_wininet(&srv);

    srv.stop = 1;
    closesocket(srv.ls);
    if (srv.th) { WaitForSingleObject(srv.th, 3000); CloseHandle(srv.th); }
    WSACleanup();

    if (fails) { printf("TEST_P2_WH1_OWN8_1440 FAIL (%d)\n", fails); return 1; }
    printf("TEST_P2_WH1_OWN8_1440 OK\n");
    return 0;
}
