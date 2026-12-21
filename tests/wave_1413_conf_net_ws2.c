/* Wave 1413: Win11 10.0.26100 networking conformance burn-down regressions (ws2_32, winhttp, http, wininet). */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* WinINet prototypes (winhttp.h and wininet.h conflict in MinGW headers) */
#define INTERNET_OPEN_TYPE_DIRECT 1
#define INTERNET_SERVICE_HTTP 3
#define INTERNET_FLAG_RELOAD 0x80000000
#define HTTP_QUERY_RAW_HEADERS 21
#define INTERNET_STATUS_RESOLVING_NAME 10
#define INTERNET_STATUS_NAME_RESOLVED 11
#define ERROR_INTERNET_INCORRECT_HANDLE_STATE 12019
typedef void (CALLBACK *INET_STATUS_CB)(HINTERNET, DWORD_PTR, DWORD, LPVOID, DWORD);
HINTERNET WINAPI InternetOpenA(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
HINTERNET WINAPI InternetConnectA(HINTERNET, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
HINTERNET WINAPI HttpOpenRequestA(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
BOOL WINAPI HttpSendRequestA(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
BOOL WINAPI HttpQueryInfoA(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
BOOL WINAPI InternetCloseHandle(HINTERNET);
INET_STATUS_CB WINAPI InternetSetStatusCallbackA(HINTERNET, INET_STATUS_CB);

#ifndef SO_EXCLUSIVEADDRUSE
#define SO_EXCLUSIVEADDRUSE ((int)(~SO_REUSEADDR))
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING 0x00000103L
#endif
#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED 0xC0000120L
#endif
#ifndef WINHTTP_OPTION_CONFIGURE_PASSPORT_AUTH
#define WINHTTP_OPTION_CONFIGURE_PASSPORT_AUTH 83
#endif
#ifndef WINHTTP_ENABLE_PASSPORT_AUTH
#define WINHTTP_ENABLE_PASSPORT_AUTH 0x10000000
#endif
#ifndef WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET
#define WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET 114
#endif
#ifndef WINHTTP_FLAG_ESCAPE_DISABLE
#define WINHTTP_FLAG_ESCAPE_DISABLE 0x00000040
#endif
#ifndef WINHTTP_FLAG_ESCAPE_DISABLE_QUERY
#define WINHTTP_FLAG_ESCAPE_DISABLE_QUERY 0x00000080
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. ws2_32: IOCP overlapped I/O survives thread exit, non-IOCP cancels ---- */
struct recv_ctx {
    SOCKET s;
    WSAOVERLAPPED ov;
    WSABUF wb;
    char buf[64];
    int pending;
};

static DWORD WINAPI recv_issuer_thread(LPVOID arg)
{
    struct recv_ctx *c = (struct recv_ctx *)arg;
    DWORD got = 0, flags = 0;
    int rc = WSARecv(c->s, &c->wb, 1, &got, &flags, &c->ov, NULL);
    c->pending = (rc == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
    return 0;
}

static void make_tcp_pair(SOCKET *out_a, SOCKET *out_b)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int slen = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "pair bind");
    CHECK(listen(ls, 1) == 0, "pair listen");
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "pair getsockname");
    SOCKET a = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(a, (struct sockaddr *)&sa, sizeof(sa)) == 0, "pair connect");
    SOCKET b = accept(ls, NULL, NULL);
    CHECK(b != INVALID_SOCKET, "pair accept");
    closesocket(ls);
    *out_a = a;
    *out_b = b;
}

static void test_ws2_iocp_thread_exit(void)
{
    /* 1a. IOCP-bound socket: overlapped WSARecv survives issuing thread exit */
    SOCKET a, b;
    make_tcp_pair(&a, &b);
    HANDLE port = CreateIoCompletionPort((HANDLE)a, NULL, 0x12345678, 0);
    CHECK(port != NULL, "CreateIoCompletionPort err=%lu", GetLastError());

    struct recv_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.s = a;
    ctx.wb.buf = ctx.buf;
    ctx.wb.len = sizeof(ctx.buf);
    HANDLE th = CreateThread(NULL, 0, recv_issuer_thread, &ctx, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "iocp issuer thread");
    CloseHandle(th);
    CHECK(ctx.pending, "iocp WSARecv started pending");

    DWORD bytes = 0xdeadbeef;
    ULONG_PTR key = 0xdeadbeef;
    LPOVERLAPPED ov = (LPOVERLAPPED)0xdeadbeef;
    SetLastError(0);
    BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 100);
    CHECK(!ok && GetLastError() == WAIT_TIMEOUT && ov == NULL,
          "iocp op must NOT cancel on thread exit: ok=%d err=%lu ov=%p", ok, GetLastError(), (void *)ov);

    CHECK(send(b, "Hello World!", 12, 0) == 12, "iocp peer send");
    ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, 2000);
    CHECK(ok && bytes == 12 && key == 0x12345678 && ov == (LPOVERLAPPED)&ctx.ov,
          "iocp completion after thread exit: ok=%d bytes=%lu key=%Ix ov=%p", ok, bytes, (size_t)key, (void *)ov);
    CHECK(ctx.ov.Internal == 0 && ctx.ov.InternalHigh == 12 && memcmp(ctx.buf, "Hello World!", 12) == 0,
          "iocp payload mismatch");
    closesocket(a);
    closesocket(b);
    CloseHandle(port);

    /* 1b. Non-IOCP socket: overlapped WSARecv MUST still cancel on issuing thread exit */
    make_tcp_pair(&a, &b);
    memset(&ctx, 0, sizeof(ctx));
    ctx.s = a;
    ctx.wb.buf = ctx.buf;
    ctx.wb.len = sizeof(ctx.buf);
    ctx.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    th = CreateThread(NULL, 0, recv_issuer_thread, &ctx, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "non-iocp issuer thread");
    CloseHandle(th);
    CHECK(ctx.pending, "non-iocp WSARecv started pending");
    CHECK((DWORD)ctx.ov.Internal == (DWORD)STATUS_CANCELLED,
          "non-iocp op must cancel on thread exit: Internal=%#lx", (unsigned long)ctx.ov.Internal);
    CloseHandle(ctx.ov.hEvent);
    closesocket(a);
    closesocket(b);
}

/* ---- 2. ws2_32: TCP wildcard + specific loopback simultaneous bind/listen/accept ---- */
static void test_ws2_wildcard_specific_tcp(void)
{
    /* IPv4: 0.0.0.0:P then 127.0.0.1:P */
    SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in any4, lo4;
    int len = sizeof(any4);
    memset(&any4, 0, sizeof(any4));
    any4.sin_family = AF_INET;
    any4.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(bind(s1, (struct sockaddr *)&any4, sizeof(any4)) == 0, "v4 any bind");
    CHECK(getsockname(s1, (struct sockaddr *)&any4, &len) == 0, "v4 any getsockname");
    CHECK(listen(s1, 1) == 0, "v4 any listen");

    lo4 = any4;
    lo4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(s2, (struct sockaddr *)&lo4, sizeof(lo4)) == 0, "v4 lo bind err=%d", WSAGetLastError());
    CHECK(listen(s2, 1) == 0, "v4 lo listen err=%d", WSAGetLastError());

    SOCKET s3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(s3, (struct sockaddr *)&lo4, sizeof(lo4)) == 0, "v4 connect err=%d", WSAGetLastError());
    SOCKET s4 = accept(s2, NULL, NULL);
    CHECK(s4 != INVALID_SOCKET, "v4 accept(s2) err=%d", WSAGetLastError());
    closesocket(s4);
    closesocket(s3);
    closesocket(s2);
    closesocket(s1);

    /* IPv6: [::]:P then [::1]:P */
    s1 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s1 != INVALID_SOCKET) {
        struct sockaddr_in6 any6, lo6;
        int len6 = sizeof(any6);
        memset(&any6, 0, sizeof(any6));
        any6.sin6_family = AF_INET6;
        CHECK(bind(s1, (struct sockaddr *)&any6, sizeof(any6)) == 0, "v6 any bind");
        CHECK(getsockname(s1, (struct sockaddr *)&any6, &len6) == 0, "v6 any getsockname");
        CHECK(listen(s1, 1) == 0, "v6 any listen");

        lo6 = any6;
        lo6.sin6_addr.s6_addr[15] = 1;
        s2 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        CHECK(bind(s2, (struct sockaddr *)&lo6, sizeof(lo6)) == 0, "v6 lo bind err=%d", WSAGetLastError());
        CHECK(listen(s2, 1) == 0, "v6 lo listen err=%d", WSAGetLastError());

        s3 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(s3, (struct sockaddr *)&lo6, sizeof(lo6)) == 0, "v6 connect err=%d", WSAGetLastError());
        s4 = accept(s2, NULL, NULL);
        CHECK(s4 != INVALID_SOCKET, "v6 accept(s2) err=%d", WSAGetLastError());
        closesocket(s4);
        closesocket(s3);
        closesocket(s2);
        closesocket(s1);
    }

    /* SO_EXCLUSIVEADDRUSE on wildcard must still block specific loopback */
    s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    CHECK(setsockopt(s1, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one)) == 0, "excl setopt");
    memset(&any4, 0, sizeof(any4));
    any4.sin_family = AF_INET;
    any4.sin_addr.s_addr = htonl(INADDR_ANY);
    len = sizeof(any4);
    CHECK(bind(s1, (struct sockaddr *)&any4, sizeof(any4)) == 0, "excl bind");
    CHECK(getsockname(s1, (struct sockaddr *)&any4, &len) == 0, "excl getsockname");
    lo4 = any4;
    lo4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(s2, (struct sockaddr *)&lo4, sizeof(lo4)) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES,
          "excl must block specific bind err=%d", WSAGetLastError());
    closesocket(s2);
    closesocket(s1);

    /* Failed wildcard+specific bind() retry must roll back peer SO_REUSEADDR/SO_REUSEPORT
     * so cross-process exclusivity on the existing socket is not weakened. */
    {
        SOCKET s1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        memset(&lo4, 0, sizeof(lo4));
        lo4.sin_family = AF_INET;
        lo4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(lo4);
        CHECK(bind(s1, (struct sockaddr *)&lo4, sizeof(lo4)) == 0, "rb s1 bind");
        CHECK(getsockname(s1, (struct sockaddr *)&lo4, &len) == 0, "rb s1 getsockname");
        CHECK(listen(s1, 1) == 0, "rb s1 listen");
        WORD rport = ntohs(lo4.sin_port);

        char ev_rdy_name[64], ev_go_name[64];
        snprintf(ev_rdy_name, sizeof(ev_rdy_name), "Local\\w1413_rb_rdy_%lu", (unsigned long)GetCurrentProcessId());
        snprintf(ev_go_name, sizeof(ev_go_name), "Local\\w1413_rb_go_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ev_rdy = CreateEventA(NULL, TRUE, FALSE, ev_rdy_name);
        HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, ev_go_name);
        CHECK(ev_rdy && ev_go, "rb events");

        char exe[MAX_PATH], cmd[MAX_PATH + 160];
        GetModuleFileNameA(NULL, exe, sizeof(exe));
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-rb %u %s %s", exe, (unsigned)rport, ev_rdy_name, ev_go_name);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(spawned, "rb CreateProcess err=%lu", GetLastError());
        if (spawned) {
            CHECK(WaitForSingleObject(ev_rdy, 5000) == WAIT_OBJECT_0, "rb child ready");
            /* s2 tries to bind 0.0.0.0:rport -> overlaps s1 (in-process) AND child's 127.0.0.2:rport;
             * kernel retry fails EADDRINUSE and MUST roll back s1's SO_REUSEADDR/SO_REUSEPORT before any
             * deferred-bind fallback, preserving s1's cross-process exclusivity probed by child below. */
            SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            memset(&any4, 0, sizeof(any4));
            any4.sin_family = AF_INET;
            any4.sin_addr.s_addr = htonl(INADDR_ANY);
            any4.sin_port = htons(rport);
            (void)bind(s2, (struct sockaddr *)&any4, sizeof(any4));
            closesocket(s2);

            SetEvent(ev_go);
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "rb child exit");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "rb child exclusivity check failed (exit=%lu)", code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(ev_go);
        CloseHandle(ev_rdy);
        closesocket(s1);
    }
}

/* ---- 3. ws2_32: SIO_KEEPALIVE_VALS sets STATUS_PENDING on short input with OVERLAPPED ---- */
static void test_ws2_keepalive_ov_pending(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct tcp_keepalive ka = { 1, 5000, 1000 };
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Internal = 0xdeadbeef;
    ov.InternalHigh = 0xdeadbeef;
    DWORD size = 0xdeadbeef;
    int rc = WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka) - 1, NULL, 0, &size, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "keepalive short rc=%d err=%d", rc, WSAGetLastError());
    CHECK(size == 0xdeadbeef, "keepalive short size=%lu", size);
    CHECK((DWORD)ov.Internal == (DWORD)STATUS_PENDING, "keepalive short ov.Internal=%#lx", (unsigned long)ov.Internal);
    CHECK(ov.InternalHigh == 0xdeadbeef, "keepalive short ov.InternalHigh=%#Ix", (size_t)ov.InternalHigh);
    /* NULL/0 input must fail before NtDeviceIoControlFile, leaving ov.Internal untouched */
    ov.Internal = 0x777;
    rc = WSAIoctl(s, SIO_KEEPALIVE_VALS, NULL, 0, NULL, 0, &size, &ov, NULL);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && ov.Internal == 0x777,
          "keepalive null/0 rc=%d err=%d Internal=%#lx", rc, WSAGetLastError(), (unsigned long)ov.Internal);
    closesocket(s);
}

/* ---- 4. Localhost HTTP test server for WinHTTP + WinINet checks ---- */
struct srv_state {
    SOCKET ls;
    WORD port;
    HANDLE ready;
    volatile LONG stop;
    int escape_raw_ok;
    int escape_redir_hop1_ok;
    int escape_redir_done_ok;
    int cookie3_ok;
    int cookie3_scoped_ok;
    int cookie3x_noleak_ok;
    int redir_setck_ok;
    int xhost_noleak_ok;
    int ws_headers_ok;
};

static void sha1_b64_ws_accept(const char *key, char out[32])
{
    /* Minimal test: we only check key presence/length and return a 200 or 101; for 101 libcurl validates Accept,
     * so respond 200 on /ws_hdr_check (winhttp still exposes request headers before ReceiveResponse). */
    (void)key;
    out[0] = 0;
}

static DWORD WINAPI http_server_thread(LPVOID arg)
{
    struct srv_state *st = (struct srv_state *)arg;
    SetEvent(st->ready);
    while (!st->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(st->ls, &rfds);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char buf[4096];
        int total = 0;
        while (total < (int)sizeof(buf) - 1) {
            int n = recv(c, buf + total, (int)sizeof(buf) - 1 - total, 0);
            if (n <= 0) break;
            total += n;
            buf[total] = 0;
            if (strstr(buf, "\r\n\r\n")) break;
        }
        if (strstr(buf, "GET /no_headers")) {
            const char *raw = "Hello plain text without HTTP status line";
            send(c, raw, (int)strlen(raw), 0);
        } else if (strstr(buf, "GET /escape_redir")) {
            if (strstr(buf, "\x1f\x7f")) st->escape_redir_hop1_ok = 1;
            const char *resp = "HTTP/1.1 302 Found\r\nLocation: /done\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /done ")) {
            st->escape_redir_done_ok = 1;
            const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";
            send(c, ok, (int)strlen(ok), 0);
        } else if (strstr(buf, "GET /escape")) {
            if (strstr(buf, "\x1f\x7f<%20%three?\x1f\x7f%20")) st->escape_raw_ok++;
            const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            send(c, ok, (int)strlen(ok), 0);
        } else if (strstr(buf, "GET /set_scoped")) {
            const char *resp = "HTTP/1.1 200 OK\r\nSet-Cookie: scoped=yes; Path=/cookie3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /cookie3x")) {
            const char *ck = strstr(buf, "Cookie: ");
            if (ck && strncmp(ck, "Cookie: name=value2", 19) == 0 && !strstr(ck, "scoped=yes")) {
                st->cookie3x_noleak_ok = 1;
                const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                send(c, ok, (int)strlen(ok), 0);
            } else {
                const char *bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, bad, (int)strlen(bad), 0);
            }
        } else if (strstr(buf, "GET /cookie3")) {
            const char *ck = strstr(buf, "Cookie: ");
            if (ck && strncmp(ck, "Cookie: name=value2; ", 21) == 0 &&
                strstr(ck, "NAME=value") && strstr(ck, "name=value") &&
                !strstr(ck + 8, "\r\nCookie: ")) {
                st->cookie3_ok = 1;
                if (strstr(ck, "scoped=yes")) st->cookie3_scoped_ok = 1;
                const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                send(c, ok, (int)strlen(ok), 0);
            } else {
                const char *bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, bad, (int)strlen(bad), 0);
            }
        } else if (strstr(buf, "GET /redir_setck ")) {
            const char *resp = "HTTP/1.1 302 Found\r\nLocation: /redir_setck_dst\r\nSet-Cookie: hop2=yes; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /redir_setck_dst")) {
            const char *ck = strstr(buf, "Cookie: ");
            if (ck && strstr(ck, "app=1") && strstr(ck, "hop2=yes")) {
                st->redir_setck_ok = 1;
                const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                send(c, ok, (int)strlen(ok), 0);
            } else {
                const char *bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, bad, (int)strlen(bad), 0);
            }
        } else if (strstr(buf, "GET /redir_xhost")) {
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 302 Found\r\nLocation: http://localhost:%u/xhost_dst\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                     (unsigned)st->port);
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /xhost_dst")) {
            const char *ck = strstr(buf, "Cookie:");
            if (!ck || (!strstr(ck, "secret=leak") && !strstr(ck, "name=value") && !strstr(ck, "hop2=yes"))) {
                st->xhost_noleak_ok = 1;
                const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                send(c, ok, (int)strlen(ok), 0);
            } else {
                const char *bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, bad, (int)strlen(bad), 0);
            }
        } else if (strstr(buf, "GET /cookie")) {
            const char *resp = "HTTP/1.1 200 OK\r\nSet-Cookie: name = value\r\nSet-Cookie: NAME = value\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /passport")) {
            const char *resp = "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: /\r\nWWW-Authenticate: Passport1.4\r\nConnection: close\r\n\r\n";
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /websocket")) {
            if (strstr(buf, "Sec-WebSocket-Key: ") && strstr(buf, "Sec-WebSocket-Version: 13\r\n"))
                st->ws_headers_ok = 1;
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, resp, (int)strlen(resp), 0);
        } else if (strstr(buf, "GET /ping")) {
            const char *resp = "HTTP/1.1 200 OK\r\nX-Test: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
            send(c, resp, (int)strlen(resp), 0);
        } else {
            const char *bad = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, bad, (int)strlen(bad), 0);
        }
        shutdown(c, SD_BOTH);
        closesocket(c);
    }
    return 0;
}

static void test_winhttp_fixes(struct srv_state *st)
{
    /* 4a. WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT clamp to RECEIVE_TIMEOUT */
    HINTERNET ses = WinHttpOpen(L"w1413", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    DWORD val = 48879, sz = sizeof(val);
    CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_RECEIVE_TIMEOUT, &val, sizeof(val)), "set ses recv_tmo");
    val = 48878;
    CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &val, sizeof(val)), "set ses resp_tmo 48878");
    val = 0; sz = sizeof(val);
    CHECK(WinHttpQueryOption(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &val, &sz) && val == 48879,
          "ses resp_tmo clamped to 48879, got %lu", val);
    val = 48880;
    CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &val, sizeof(val)), "set ses resp_tmo 48880");
    val = 0; sz = sizeof(val);
    CHECK(WinHttpQueryOption(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &val, &sz) && val == 48880,
          "ses resp_tmo 48880, got %lu", val);

    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", st->port, 0);
    CHECK(con != NULL, "WinHttpConnect");
    HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/no_headers", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "OpenRequest /no_headers");
    val = 0xbeefdead;
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_RECEIVE_TIMEOUT, &val, sizeof(val)), "set req recv_tmo");
    val = 30000;
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &val, sizeof(val)), "set req resp_tmo");
    val = 0; sz = sizeof(val);
    CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &val, &sz) && val == 0xbeefdead,
          "req resp_tmo clamped to 0xbeefdead, got %#lx", val);

    /* 4b. HTTP/0.9 /no_headers -> ERROR_WINHTTP_INVALID_SERVER_RESPONSE (12152), not 12006 */
    if (WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0)) {
        BOOL rr = WinHttpReceiveResponse(req, NULL);
        DWORD err = GetLastError();
        CHECK(!rr && err == ERROR_WINHTTP_INVALID_SERVER_RESPONSE,
              "/no_headers rr=%d err=%lu (want 12152)", rr, err);
    } else {
        DWORD err = GetLastError();
        CHECK(err == ERROR_WINHTTP_INVALID_SERVER_RESPONSE, "/no_headers send err=%lu (want 12152)", err);
    }
    WinHttpCloseHandle(req);

    /* 4c. WINHTTP_FLAG_ESCAPE_DISABLE raw control chars 0x1f / 0x7f via CURLOPT_REQUEST_TARGET */
    static const WCHAR esc_obj[] = { '/','e','s','c','a','p','e','\r','\n',0x1f,0x7f,'<',' ','%','t','h','r','e','e','?',0x1f,0x7f,' ',0 };
    req = WinHttpOpenRequest(con, L"GET", esc_obj, NULL, NULL, NULL, WINHTTP_FLAG_ESCAPE_DISABLE);
    CHECK(req != NULL, "OpenRequest /escape");
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "SendRequest /escape err=%lu", GetLastError());
    CHECK(WinHttpReceiveResponse(req, NULL), "ReceiveResponse /escape err=%lu", GetLastError());
    DWORD status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 200,
          "/escape status=%lu", status);
    CHECK(st->escape_raw_ok == 1, "/escape server saw raw control bytes");
    WinHttpCloseHandle(req);

    /* 4c2. CURLOPT_REQUEST_TARGET must be cleared across 302 redirect from raw-control URL */
    static const WCHAR esc_redir[] = { '/','e','s','c','a','p','e','_','r','e','d','i','r',0x1f,0x7f,0 };
    req = WinHttpOpenRequest(con, L"GET", esc_redir, NULL, NULL, NULL, WINHTTP_FLAG_ESCAPE_DISABLE);
    CHECK(req != NULL, "OpenRequest /escape_redir");
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/escape_redir err=%lu", GetLastError());
    status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 200,
          "/escape_redir status=%lu", status);
    CHECK(st->escape_redir_hop1_ok == 1 && st->escape_redir_done_ok == 1,
          "/escape_redir hop1=%d done=%d", st->escape_redir_hop1_ok, st->escape_redir_done_ok);
    WinHttpCloseHandle(req);

    /* 4d. App Cookie: merged with RFC 6265 Path=/cookie3 jar cookie, 302 Set-Cookie, and cross-host non-leak */
    req = WinHttpOpenRequest(con, L"GET", L"/cookie", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/cookie");
    WinHttpCloseHandle(req);
    req = WinHttpOpenRequest(con, L"GET", L"/set_scoped", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/set_scoped");
    WinHttpCloseHandle(req);
    req = WinHttpOpenRequest(con, L"GET", L"/cookie3", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, L"Cookie: name=value2\r\n", (DWORD)-1, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/cookie3");
    status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 200,
          "/cookie3 status=%lu cookie3_ok=%d scoped=%d", status, st->cookie3_ok, st->cookie3_scoped_ok);
    CHECK(st->cookie3_scoped_ok == 1, "RFC 6265 exact Path=/cookie3 cookie merged");
    WinHttpCloseHandle(req);
    req = WinHttpOpenRequest(con, L"GET", L"/cookie3x", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, L"Cookie: name=value2\r\n", (DWORD)-1, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/cookie3x");
    status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 200,
          "/cookie3x status=%lu noleak=%d", status, st->cookie3x_noleak_ok);
    WinHttpCloseHandle(req);
    req = WinHttpOpenRequest(con, L"GET", L"/redir_setck", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, L"Cookie: app=1\r\n", (DWORD)-1, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/redir_setck");
    status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 200,
          "/redir_setck status=%lu ok=%d", status, st->redir_setck_ok);
    WinHttpCloseHandle(req);
    req = WinHttpOpenRequest(con, L"GET", L"/redir_xhost", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, L"Cookie: secret=leak\r\n", (DWORD)-1, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "/redir_xhost");
    status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 200,
          "/redir_xhost status=%lu noleak=%d", status, st->xhost_noleak_ok);
    WinHttpCloseHandle(req);

    /* 4e. Passport 302 -> 401 Found without following redirect */
    DWORD opt = WINHTTP_ENABLE_PASSPORT_AUTH;
    CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_CONFIGURE_PASSPORT_AUTH, &opt, sizeof(opt)), "set passport");
    req = WinHttpOpenRequest(con, L"GET", L"/passport", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "send /passport err=%lu", GetLastError());
    CHECK(WinHttpReceiveResponse(req, NULL), "recv /passport err=%lu", GetLastError());
    status = 0; sz = sizeof(status);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &sz, NULL) && status == 401,
          "/passport status=%lu (want 401)", status);
    WCHAR stxt[32] = { 0 }; sz = sizeof(stxt);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_TEXT, NULL, stxt, &sz, NULL) && wcscmp(stxt, L"Found") == 0,
          "/passport status text");
    WinHttpCloseHandle(req);

    /* 4f. WebSocket upgrade exposes Sec-WebSocket-Key & Sec-WebSocket-Version as request headers */
    req = WinHttpOpenRequest(con, L"GET", L"/websocket", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "set ws_upgrade");
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "send /websocket err=%lu", GetLastError());
    WCHAR hbuf[64] = { 0 }; DWORD idx = 0;
    sz = sizeof(hbuf);
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, L"Sec-WebSocket-Key", hbuf, &sz, &idx) && wcslen(hbuf) == 24,
          "Sec-WebSocket-Key query err=%lu len=%u", GetLastError(), (unsigned)wcslen(hbuf));
    idx = 0; sz = sizeof(hbuf); hbuf[0] = 0;
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, L"Sec-WebSocket-Version", hbuf, &sz, &idx) && wcscmp(hbuf, L"13") == 0,
          "Sec-WebSocket-Version query err=%lu", GetLastError());
    WinHttpReceiveResponse(req, NULL);
    CHECK(st->ws_headers_ok == 1, "/websocket server saw headers");
    WinHttpCloseHandle(req);

    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* ---- 5. WinINet: RAW_HEADERS before/after failed send, LastError reset, RESOLVING_NAME once per host ---- */
static LONG g_resolving_cnt = 0;
static LONG g_resolved_cnt = 0;
static void CALLBACK inet_cb(HINTERNET h, DWORD_PTR ctx, DWORD st, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (st == INTERNET_STATUS_RESOLVING_NAME) InterlockedIncrement(&g_resolving_cnt);
    if (st == INTERNET_STATUS_NAME_RESOLVED) InterlockedIncrement(&g_resolved_cnt);
}

static void test_wininet_fixes(struct srv_state *st)
{
    /* Pick a guaranteed closed loopback port by binding then closing */
    SOCKET tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int slen = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(tmp, (struct sockaddr *)&sa, sizeof(sa));
    getsockname(tmp, (struct sockaddr *)&sa, &slen);
    WORD closed_port = ntohs(sa.sin_port);
    closesocket(tmp);

    HINTERNET ses = InternetOpenA("w1413", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");
    InternetSetStatusCallbackA(ses, inet_cb);

    /* 5a. Unsent request: RAW_HEADERS returns TRUE, len=0, LastError reset to 0 */
    HINTERNET con_bad = InternetConnectA(ses, "127.0.0.1", closed_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1);
    HINTERNET req_bad = HttpOpenRequestA(con_bad, "GET", "/", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 1);
    char buf[512];
    DWORD len = sizeof(buf);
    SetLastError(0xdeadbeef);
    BOOL ok = HttpQueryInfoA(req_bad, HTTP_QUERY_RAW_HEADERS, buf, &len, NULL);
    CHECK(ok && len == 0 && buf[0] == '\0' && GetLastError() == 0,
          "unsent RAW_HEADERS ok=%d len=%lu err=%lu", ok, len, GetLastError());

    /* 5b. Failed HttpSendRequestA: RAW_HEADERS fails with INCORRECT_HANDLE_STATE and leaves len untouched */
    CHECK(!HttpSendRequestA(req_bad, NULL, 0, NULL, 0), "send to closed port should fail");
    len = sizeof(buf) - 2;
    ok = HttpQueryInfoA(req_bad, HTTP_QUERY_RAW_HEADERS, buf, &len, NULL);
    CHECK(!ok && GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_STATE && len == sizeof(buf) - 2,
          "failed-send RAW_HEADERS ok=%d err=%lu len=%lu", ok, GetLastError(), len);
    InternetCloseHandle(req_bad);
    InternetCloseHandle(con_bad);

    /* 5c. Successful requests: RESOLVING_NAME/NAME_RESOLVED fired once per host; RAW_HEADERS resets LastError */
    g_resolving_cnt = 0;
    g_resolved_cnt = 0;
    HINTERNET con = InternetConnectA(ses, "127.0.0.1", st->port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1);
    for (int i = 0; i < 2; i++) {
        HINTERNET req = HttpOpenRequestA(con, "GET", "/ping", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 1);
        CHECK(HttpSendRequestA(req, NULL, 0, NULL, 0), "wininet /ping[%d] err=%lu", i, GetLastError());
        len = sizeof(buf);
        SetLastError(0xdeadbeef);
        ok = HttpQueryInfoA(req, HTTP_QUERY_RAW_HEADERS, buf, &len, NULL);
        CHECK(ok && len > 0 && GetLastError() == 0, "wininet /ping[%d] RAW_HEADERS ok=%d len=%lu err=%lu", i, ok, len, GetLastError());
        InternetCloseHandle(req);
    }
    CHECK(g_resolving_cnt == 1 && g_resolved_cnt == 1,
          "RESOLVING_NAME=%ld NAME_RESOLVED=%ld (want 1, 1)", g_resolving_cnt, g_resolved_cnt);
    InternetCloseHandle(con);
    InternetCloseHandle(ses);
}

static int run_child_rb(int argc, char **argv)
{
    if (argc < 5) return 2;
    WORD port = (WORD)atoi(argv[2]);
    HANDLE ev_rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[3]);
    HANDLE ev_go = OpenEventA(SYNCHRONIZE, FALSE, argv[4]);
    if (!ev_rdy || !ev_go) return 3;

    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 4;
    /* Bind 127.0.0.2:port with default exclusivity so parent's 0.0.0.0:port retry fails EADDRINUSE */
    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7F000002u);
    a.sin_port = htons(port);
    if (bind(c1, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(c1, 1) != 0) {
        fprintf(stderr, "child-rb: c1 bind/listen 127.0.0.2:%u failed err=%d\n", port, WSAGetLastError());
        return 5;
    }
    SetEvent(ev_rdy);
    if (WaitForSingleObject(ev_go, 5000) != WAIT_OBJECT_0) return 6;

    /* Probe parent's 127.0.0.1:port with SO_REUSEADDR=1: must STILL fail WSAEACCES */
    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    setsockopt(c2, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = bind(c2, (struct sockaddr *)&a, sizeof(a));
    int err = WSAGetLastError();
    closesocket(c2);
    closesocket(c1);
    WSACleanup();
    CloseHandle(ev_go);
    CloseHandle(ev_rdy);
    if (rc != SOCKET_ERROR || err != WSAEACCES) {
        fprintf(stderr, "child-rb: 127.0.0.1:%u bind rc=%d err=%d (want SOCKET_ERROR/WSAEACCES)\n", port, rc, err);
        return 7;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-rb") == 0)
        return run_child_rb(argc, argv);

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_ws2_iocp_thread_exit();
    test_ws2_wildcard_specific_tcp();
    test_ws2_keepalive_ov_pending();

    struct srv_state st;
    memset(&st, 0, sizeof(st));
    st.ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int slen = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(bind(st.ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "srv bind");
    CHECK(listen(st.ls, 16) == 0, "srv listen");
    CHECK(getsockname(st.ls, (struct sockaddr *)&sa, &slen) == 0, "srv getsockname");
    st.port = ntohs(sa.sin_port);
    st.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE sth = CreateThread(NULL, 0, http_server_thread, &st, 0, NULL);
    WaitForSingleObject(st.ready, 5000);

    test_winhttp_fixes(&st);
    test_wininet_fixes(&st);

    InterlockedExchange(&st.stop, 1);
    WaitForSingleObject(sth, 5000);
    CloseHandle(sth);
    CloseHandle(st.ready);
    closesocket(st.ls);
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "WAVE_1413_CONF_NET_WS2 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1413_CONF_NET_WS2 OK\n");
    return 0;
}
