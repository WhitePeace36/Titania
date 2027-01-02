/*
 * Wave 1440 Hunt-14 P3B WinHTTP/WinINet regression tests:
 *   H14F-4:  WinHttpSetOption(hRequest, WINHTTP_OPTION_PROXY) per-request isolation
 *   H14F-5:  WinHttpQueryHeaders strips Content-Length & Content-Encoding when WINHTTP_OPTION_DECOMPRESSION is active
 *   H14F-6:  WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT (resp_ms) enforced on response headers only
 *   H14F-7:  Async InternetQueryDataAvailable io.enter() fencing + tt_poke fault safety
 *   H14F-9:  WinINet HttpWebSocket* RFC 6455 framing, masking, fragmentation, PING/PONG, CLOSE handshake
 *   H14F-13: tt_code_callable validation on WinHttpSetStatusCallback, WinHttpRegisterProxyChangeNotification,
 *            and InternetSetStatusCallbackA/W
 *   H14F-15: Probed guest strings in InternetConnectA/W and InternetOpenUrlA/W
 *   SIB-H14C-1: Early 401/407 with credentials during short streamed upload sets cut_short (not TT_HTTP_RESET)
 *   SIB-H14C-3: Do not forward caller Content-Length when chunked_upload is active
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Declare WinHTTP imports directly to avoid winhttp.h / wininet.h macro collisions. */
typedef struct {
    DWORD dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} WH_PROXY_INFO;

#define WH_ACCESS_TYPE_NO_PROXY    1u
#define WH_ACCESS_TYPE_NAMED_PROXY 3u
#define WH_OPTION_RECEIVE_TIMEOUT          6u
#define WH_OPTION_RECEIVE_RESPONSE_TIMEOUT 7u
#define WH_OPTION_PROXY                    38u
#define WH_OPTION_DECOMPRESSION            118u
#define WH_DECOMPRESSION_FLAG_ALL          3u
#define WH_QUERY_CONTENT_LENGTH            5u
#define WH_QUERY_STATUS_CODE               19u
#define WH_QUERY_RAW_HEADERS               21u
#define WH_QUERY_RAW_HEADERS_CRLF          22u
#define WH_QUERY_CONTENT_ENCODING          29u
#define WH_QUERY_CUSTOM                    65535u
#define WH_QUERY_FLAG_NUMBER               0x20000000u
#define WH_ERROR_TIMEOUT                   12002u
#define WH_ERROR_HEADER_NOT_FOUND          12150u
#define WH_INVALID_STATUS_CALLBACK         ((void *)(INT_PTR)-1)

#define INET_OPTION_UPGRADE_TO_WEB_SOCKET  126u
#define WS_BUF_BINARY_MESSAGE              0u
#define WS_BUF_BINARY_FRAGMENT             1u
#define WS_BUF_UTF8_MESSAGE                2u
#define WS_BUF_UTF8_FRAGMENT               3u
#define WS_BUF_CLOSE                       4u

typedef void (CALLBACK *WH_STATUS_CB)(void *, DWORD_PTR, DWORD, void *, DWORD);
typedef void (WINAPI *WH_PROXY_CHANGE_CB)(ULONGLONG, void *);

__declspec(dllimport) void *WINAPI WinHttpOpen(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
__declspec(dllimport) void *WINAPI WinHttpConnect(void *, const WCHAR *, WORD, DWORD);
__declspec(dllimport) void *WINAPI WinHttpOpenRequest(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpSendRequest(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
__declspec(dllimport) BOOL WINAPI WinHttpAddRequestHeaders(void *, const WCHAR *, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpWriteData(void *, const void *, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpSetCredentials(void *, DWORD, DWORD, const WCHAR *, const WCHAR *, void *);
__declspec(dllimport) BOOL WINAPI WinHttpReceiveResponse(void *, void *);
__declspec(dllimport) BOOL WINAPI WinHttpQueryHeaders(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpReadData(void *, void *, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WinHttpSetOption(void *, DWORD, void *, DWORD);
__declspec(dllimport) BOOL WINAPI WinHttpQueryOption(void *, DWORD, void *, DWORD *);
__declspec(dllimport) WH_STATUS_CB WINAPI WinHttpSetStatusCallback(void *, WH_STATUS_CB, DWORD, DWORD_PTR);
__declspec(dllimport) BOOL WINAPI WinHttpCloseHandle(void *);

typedef DWORD (WINAPI *PFN_WhRegProxyChange)(ULONGLONG, WH_PROXY_CHANGE_CB, void *, void **);
typedef DWORD (WINAPI *PFN_WhUnregProxyChange)(void *);
typedef DWORD (WINAPI *PFN_WhRefreshProxy)(void *, BOOL, void *, void *);

typedef void *(WINAPI *PFN_HttpWebSocketCompleteUpgrade)(HINTERNET, DWORD_PTR);
typedef DWORD (WINAPI *PFN_HttpWebSocketSend)(HINTERNET, DWORD, void *, DWORD);
typedef DWORD (WINAPI *PFN_HttpWebSocketReceive)(HINTERNET, void *, DWORD, DWORD *, DWORD *);
typedef DWORD (WINAPI *PFN_HttpWebSocketShutdown)(HINTERNET, USHORT, void *, DWORD);
typedef DWORD (WINAPI *PFN_HttpWebSocketClose)(HINTERNET, USHORT, void *, DWORD);
typedef DWORD (WINAPI *PFN_HttpWebSocketQueryCloseStatus)(HINTERNET, USHORT *, void *, DWORD, DWORD *);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

/* Valid gzip of 128 'A' bytes (24 bytes compressed). */
static const unsigned char k_gzip_128_A[24] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x73, 0x74,
    0x1c, 0x58, 0x00, 0x00, 0xde, 0x8a, 0x18, 0x04, 0x80, 0x00, 0x00, 0x00
};

static WORD g_srv_port, g_proxy_port;
static SOCKET g_srv_sock = INVALID_SOCKET, g_proxy_sock = INVALID_SOCKET;
static volatile LONG g_stop;
static HANDLE g_hold_ev, g_401_sent_ev;
static volatile LONG g_ws_srv_ok;
static volatile LONG g_ws_srv_errs;

static int recv_exact(SOCKET s, void *buf, int want)
{
    int got = 0;
    while (got < want) {
        int r = recv(s, (char *)buf + got, want - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return got;
}

static int send_all(SOCKET s, const void *buf, int len)
{
    int off = 0;
    while (off < len) {
        int r = send(s, (const char *)buf + off, len - off, 0);
        if (r <= 0) return -1;
        off += r;
    }
    return 0;
}

static int recv_headers(SOCKET s, char *buf, int cap)
{
    int n = 0;
    while (n + 1 < cap) {
        int r = recv(s, buf + n, 1, 0);
        if (r <= 0) return -1;
        n += r;
        buf[n] = 0;
        if (n >= 4 && memcmp(buf + n - 4, "\r\n\r\n", 4) == 0) return n;
    }
    return -1;
}

/* Read one masked RFC 6455 client frame, validating MASK==1 and unmasking into out. */
static int ws_srv_read_frame(SOCKET s, int *op_out, int *fin_out, unsigned char *out, int cap, int *len_out)
{
    unsigned char h[2];
    if (recv_exact(s, h, 2) < 0) return -1;
    *fin_out = (h[0] & 0x80) != 0;
    *op_out = h[0] & 0x0F;
    if ((h[0] & 0x70) != 0) return -2;      /* reserved bits must be 0 */
    if ((h[1] & 0x80) == 0) return -3;      /* client frames MUST be masked */
    int plen = h[1] & 0x7F;
    if (plen == 126) {
        unsigned char e[2];
        if (recv_exact(s, e, 2) < 0) return -1;
        plen = (e[0] << 8) | e[1];
    } else if (plen == 127) {
        return -4;
    }
    unsigned char mask[4];
    if (recv_exact(s, mask, 4) < 0) return -1;
    if (plen > cap) return -5;
    if (plen > 0 && recv_exact(s, out, plen) < 0) return -1;
    for (int i = 0; i < plen; i++) out[i] ^= mask[i & 3];
    *len_out = plen;
    return 0;
}

/* Send one unmasked RFC 6455 server frame. */
static int ws_srv_send_frame(SOCKET s, int op, int fin, const void *data, int len)
{
    unsigned char hdr[4];
    int hlen = 2;
    hdr[0] = (unsigned char)((fin ? 0x80 : 0) | (op & 0x0F));
    if (len < 126) {
        hdr[1] = (unsigned char)len;
    } else {
        hdr[1] = 126;
        hdr[2] = (unsigned char)(len >> 8);
        hdr[3] = (unsigned char)(len & 0xFF);
        hlen = 4;
    }
    if (send_all(s, hdr, hlen) < 0) return -1;
    if (len > 0 && send_all(s, data, len) < 0) return -1;
    return 0;
}

static void handle_ws_client(SOCKET c, const char *req)
{
    /* Verify Connection: Upgrade is preserved and not clobbered by Keep-Alive even with INTERNET_FLAG_KEEP_CONNECTION */
    int has_conn_upgrade = 0, has_keep_alive = 0;
    for (const char *p = req; *p; p++) {
        if (_strnicmp(p, "\r\nconnection:", 13) == 0) {
            const char *v = p + 13;
            while (*v == ' ' || *v == '\t') v++;
            if (_strnicmp(v, "upgrade", 7) == 0) has_conn_upgrade = 1;
            if (_strnicmp(v, "keep-alive", 10) == 0) has_keep_alive = 1;
        }
    }
    if (!has_conn_upgrade || has_keep_alive) { InterlockedIncrement(&g_ws_srv_errs); return; }
    const char *kp = strstr(req, "Sec-WebSocket-Key: ");
    if (!kp) kp = strstr(req, "sec-websocket-key: ");
    if (!kp) { InterlockedIncrement(&g_ws_srv_errs); return; }
    kp += 19;
    char key[64];
    int kl = 0;
    while (kp[kl] && kp[kl] != '\r' && kp[kl] != '\n' && kl < 60) { key[kl] = kp[kl]; kl++; }
    key[kl] = 0;

    char concat[128], accept_b64[64], resp[256];
    BYTE sha1[20];
    DWORD b64len = sizeof accept_b64;
    int m = snprintf(concat, sizeof concat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    BCRYPT_ALG_HANDLE alg = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, 0) != 0 ||
        BCryptHash(alg, NULL, 0, (UCHAR *)concat, (ULONG)m, sha1, 20) != 0) {
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    CryptBinaryToStringA(sha1, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, accept_b64, &b64len);
    int rlen = snprintf(resp, sizeof resp,
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n", accept_b64);
    if (send_all(c, resp, rlen) < 0) { InterlockedIncrement(&g_ws_srv_errs); return; }

    /* 1. Expect masked TEXT frame "hello-ws" */
    unsigned char buf[256];
    int op = 0, fin = 0, n = 0;
    if (ws_srv_read_frame(c, &op, &fin, buf, sizeof buf, &n) != 0 ||
        op != 1 || fin != 1 || n != 8 || memcmp(buf, "hello-ws", 8) != 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    /* 2. Send PING("p1"), then fragmented BINARY("BIN"+"ARY"), then TEXT("world-ws") */
    if (ws_srv_send_frame(c, 9, 1, "p1", 2) < 0 ||
        ws_srv_send_frame(c, 2, 0, "BIN", 3) < 0 ||
        ws_srv_send_frame(c, 0, 1, "ARY", 3) < 0 ||
        ws_srv_send_frame(c, 1, 1, "world-ws", 8) < 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    /* 3. Expect masked PONG("p1") auto-reply */
    if (ws_srv_read_frame(c, &op, &fin, buf, sizeof buf, &n) != 0 ||
        op != 10 || fin != 1 || n != 2 || memcmp(buf, "p1", 2) != 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    /* 4. Expect fragmented client TEXT: FIN=0 op=1 "AB", then FIN=1 op=0 "CD" */
    if (ws_srv_read_frame(c, &op, &fin, buf, sizeof buf, &n) != 0 ||
        op != 1 || fin != 0 || n != 2 || memcmp(buf, "AB", 2) != 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    if (ws_srv_read_frame(c, &op, &fin, buf, sizeof buf, &n) != 0 ||
        op != 0 || fin != 1 || n != 2 || memcmp(buf, "CD", 2) != 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    /* 5. Expect masked CLOSE(1000, "bye"), reply with CLOSE(1001, "srv-bye") */
    if (ws_srv_read_frame(c, &op, &fin, buf, sizeof buf, &n) != 0 ||
        op != 8 || fin != 1 || n != 5 ||
        ((buf[0] << 8) | buf[1]) != 1000 || memcmp(buf + 2, "bye", 3) != 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    unsigned char close_pl[9] = { (1001 >> 8) & 0xFF, 1001 & 0xFF, 's', 'r', 'v', '-', 'b', 'y', 'e' };
    if (ws_srv_send_frame(c, 8, 1, close_pl, sizeof close_pl) < 0) {
        InterlockedIncrement(&g_ws_srv_errs);
        return;
    }
    InterlockedIncrement(&g_ws_srv_ok);
}

static DWORD WINAPI srv_client(void *arg)
{
    SOCKET c = (SOCKET)(uintptr_t)arg;
    int on = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof on);
    char req[4096];
    if (recv_headers(c, req, sizeof req) < 0) { closesocket(c); return 0; }

    if (strstr(req, "GET /ws ")) {
        handle_ws_client(c, req);
        closesocket(c);
        return 0;
    }
    if (strstr(req, "GET /direct ")) {
        const char *r = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nDIRECT";
        send_all(c, r, (int)strlen(r));
    } else if (strstr(req, "GET /gzip ")) {
        char hdr[256];
        int hl = snprintf(hdr, sizeof hdr,
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %u\r\nX-Keep: yes\r\nConnection: close\r\n\r\n",
            (unsigned)sizeof k_gzip_128_A);
        send_all(c, hdr, hl);
        send_all(c, k_gzip_128_A, (int)sizeof k_gzip_128_A);
    } else if (strstr(req, "GET /identity ")) {
        const char *r = "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHELLO";
        send_all(c, r, (int)strlen(r));
    } else if (strstr(req, "GET /drip_hdr_long ")) {
        const char *st = "HTTP/1.1 200 OK\r\n";
        send_all(c, st, (int)strlen(st));
        for (int i = 0; i < 12; i++) {
            Sleep(100);
            char hline[64];
            int n = snprintf(hline, sizeof hline, "X-Drip-%d: val\r\n", i);
            if (send_all(c, hline, n) < 0) { closesocket(c); return 0; }
        }
        const char *end = "Content-Length: 2\r\nConnection: close\r\n\r\nOK";
        send_all(c, end, (int)strlen(end));
    } else if (strstr(req, "GET /drip_hdr_short ")) {
        const char *st = "HTTP/1.1 200 OK\r\n";
        send_all(c, st, (int)strlen(st));
        for (int i = 0; i < 6; i++) {
            Sleep(100);
            char hline[64];
            int n = snprintf(hline, sizeof hline, "X-Drip-%d: val\r\n", i);
            if (send_all(c, hline, n) < 0) { closesocket(c); return 0; }
        }
        const char *end = "Content-Length: 2\r\nConnection: close\r\n\r\nOK";
        send_all(c, end, (int)strlen(end));
    } else if (strstr(req, "GET /drip_body ")) {
        const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n";
        send_all(c, hdr, (int)strlen(hdr));
        for (int i = 0; i < 6; i++) {
            Sleep(100);
            if (send_all(c, "XY", 2) < 0) { closesocket(c); return 0; }
        }
    } else if (strstr(req, "GET /redir_302 ")) {
        Sleep(260);
        char r[256];
        int n = snprintf(r, sizeof r,
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/redir_dst\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            (unsigned)g_srv_port);
        send_all(c, r, n);
    } else if (strstr(req, "GET /redir_dst ")) {
        Sleep(260);
        const char *r = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        send_all(c, r, (int)strlen(r));
    } else if (strstr(req, "GET /hold_body ")) {
        const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
        send_all(c, hdr, (int)strlen(hdr));
        WaitForSingleObject(g_hold_ev, 4000);
        send_all(c, "DATA", 4);
    } else if (strstr(req, "POST /early401 ")) {
        const char *r = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"t\"\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
        send_all(c, r, (int)strlen(r));
        SetEvent(g_401_sent_ev);
        /* Wait until client finishes ReceiveResponse (closes/aborts) without draining body so TCP backpressure lets libcurl read 401 */
        WaitForSingleObject(g_hold_ev, 2000);
    } else if (strstr(req, "POST /chunked_no_cl ")) {
        /* Check case-insensitively whether wire headers contain Content-Length alongside Transfer-Encoding: chunked */
        int has_cl = 0, has_te = 0;
        for (const char *p = req; *p; p++) {
            if (_strnicmp(p, "\r\ncontent-length:", 17) == 0) has_cl = 1;
            if (_strnicmp(p, "\r\ntransfer-encoding:", 20) == 0) has_te = 1;
        }
        /* Drain chunked terminator "0\r\n\r\n" */
        char chunk[256];
        int cn = 0;
        while (cn + 1 < (int)sizeof chunk) {
            int r = recv(c, chunk + cn, 1, 0);
            if (r <= 0) break;
            cn += r;
            chunk[cn] = 0;
            if (strstr(chunk, "0\r\n\r\n")) break;
        }
        const char *body = (has_te && !has_cl) ? "NO_CL" : (has_cl ? "BAD_CL" : "NO_TE");
        char resp[160];
        int rl = snprintf(resp, sizeof resp,
            "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
            (unsigned)strlen(body), body);
        send_all(c, resp, rl);
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI proxy_client(void *arg)
{
    SOCKET c = (SOCKET)(uintptr_t)arg;
    char req[4096];
    if (recv_headers(c, req, sizeof req) >= 0) {
        const char *r = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nVIA_PROXY";
        send_all(c, r, (int)strlen(r));
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI accept_loop(void *arg)
{
    int is_proxy = (int)(intptr_t)arg;
    SOCKET ls = is_proxy ? g_proxy_sock : g_srv_sock;
    while (!g_stop) {
        SOCKET c = accept(ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        HANDLE th = CreateThread(NULL, 0, is_proxy ? proxy_client : srv_client, (void *)(uintptr_t)c, 0, NULL);
        if (th) CloseHandle(th);
        else closesocket(c);
    }
    return 0;
}

static SOCKET make_listener(WORD *port_out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 16) != 0) return INVALID_SOCKET;
    int al = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &al);
    *port_out = ntohs(a.sin_port);
    return s;
}

static int wh_read_body(void *r, char *out, int cap)
{
    int total = 0;
    for (;;) {
        DWORD got = 0;
        if (!WinHttpReadData(r, out + total, (DWORD)(cap - 1 - total), &got)) return -1;
        if (got == 0) break;
        total += (int)got;
        if (total >= cap - 1) break;
    }
    out[total] = 0;
    return total;
}

/* ---- H14F-4: WinHttpSetOption(hRequest, WINHTTP_OPTION_PROXY) isolation ---- */
static void test_h14f4_per_request_proxy(void)
{
    WCHAR px_w[64];
    swprintf(px_w, 64, L"127.0.0.1:%u", (unsigned)g_proxy_port);

    /* Case 1: Session is NO_PROXY; override r1 with NAMED_PROXY -> s and r2 stay NO_PROXY */
    void *s = WinHttpOpen(L"h14f4", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    void *c = s ? WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0) : NULL;
    void *r1 = c ? WinHttpOpenRequest(c, L"GET", L"/direct", NULL, NULL, NULL, 0) : NULL;
    void *r2 = c ? WinHttpOpenRequest(c, L"GET", L"/direct", NULL, NULL, NULL, 0) : NULL;
    CHECK(s && c && r1 && r2, "H14F-4 handles");
    if (r1 && r2) {
        WH_PROXY_INFO pi = { WH_ACCESS_TYPE_NAMED_PROXY, px_w, NULL };
        CHECK(WinHttpSetOption(r1, WH_OPTION_PROXY, &pi, sizeof pi), "H14F-4 set r1 proxy gle=%lu", GetLastError());

        BYTE qbuf[256];
        DWORD qlen = sizeof qbuf;
        CHECK(WinHttpQueryOption(s, WH_OPTION_PROXY, qbuf, &qlen), "H14F-4 query session proxy");
        WH_PROXY_INFO *sq = (WH_PROXY_INFO *)qbuf;
        CHECK(sq->dwAccessType == WH_ACCESS_TYPE_NO_PROXY, "H14F-4 session access mutated to %lu", (unsigned long)sq->dwAccessType);

        qlen = sizeof qbuf;
        CHECK(WinHttpQueryOption(r2, WH_OPTION_PROXY, qbuf, &qlen), "H14F-4 query r2 proxy");
        CHECK(((WH_PROXY_INFO *)qbuf)->dwAccessType == WH_ACCESS_TYPE_NO_PROXY, "H14F-4 r2 access mutated");

        qlen = sizeof qbuf;
        CHECK(WinHttpQueryOption(r1, WH_OPTION_PROXY, qbuf, &qlen), "H14F-4 query r1 proxy");
        WH_PROXY_INFO *r1q = (WH_PROXY_INFO *)qbuf;
        CHECK(r1q->dwAccessType == WH_ACCESS_TYPE_NAMED_PROXY && r1q->lpszProxy && wcscmp(r1q->lpszProxy, px_w) == 0,
              "H14F-4 r1 query mismatch access=%lu", (unsigned long)r1q->dwAccessType);

        char b1[64] = "", b2[64] = "";
        CHECK(WinHttpSendRequest(r1, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r1, NULL) &&
              wh_read_body(r1, b1, sizeof b1) == 9 && strcmp(b1, "VIA_PROXY") == 0,
              "H14F-4 r1 expected VIA_PROXY got '%s' gle=%lu", b1, GetLastError());
        CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r2, NULL) &&
              wh_read_body(r2, b2, sizeof b2) == 6 && strcmp(b2, "DIRECT") == 0,
              "H14F-4 r2 expected DIRECT got '%s' gle=%lu", b2, GetLastError());
    }
    if (r2) WinHttpCloseHandle(r2);
    if (r1) WinHttpCloseHandle(r1);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);

    /* Case 2: Session is NAMED_PROXY; override r3 with NO_PROXY -> r3 goes DIRECT, r4 stays VIA_PROXY */
    void *s2 = WinHttpOpen(L"h14f4b", WH_ACCESS_TYPE_NAMED_PROXY, px_w, NULL, 0);
    void *c2 = s2 ? WinHttpConnect(s2, L"127.0.0.1", g_srv_port, 0) : NULL;
    void *r3 = c2 ? WinHttpOpenRequest(c2, L"GET", L"/direct", NULL, NULL, NULL, 0) : NULL;
    void *r4 = c2 ? WinHttpOpenRequest(c2, L"GET", L"/direct", NULL, NULL, NULL, 0) : NULL;
    CHECK(s2 && c2 && r3 && r4, "H14F-4 case2 handles");
    if (r3 && r4) {
        WH_PROXY_INFO pi = { WH_ACCESS_TYPE_NO_PROXY, NULL, NULL };
        CHECK(WinHttpSetOption(r3, WH_OPTION_PROXY, &pi, sizeof pi), "H14F-4 set r3 NO_PROXY");
        char b3[64] = "", b4[64] = "";
        CHECK(WinHttpSendRequest(r3, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r3, NULL) &&
              wh_read_body(r3, b3, sizeof b3) == 6 && strcmp(b3, "DIRECT") == 0,
              "H14F-4 r3 expected DIRECT got '%s'", b3);
        CHECK(WinHttpSendRequest(r4, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r4, NULL) &&
              wh_read_body(r4, b4, sizeof b4) == 9 && strcmp(b4, "VIA_PROXY") == 0,
              "H14F-4 r4 expected VIA_PROXY got '%s'", b4);
    }
    if (r4) WinHttpCloseHandle(r4);
    if (r3) WinHttpCloseHandle(r3);
    if (c2) WinHttpCloseHandle(c2);
    if (s2) WinHttpCloseHandle(s2);
}

static int wcs_contains_ci(const WCHAR *hay, size_t hay_chars, const char *needle)
{
    size_t nl = strlen(needle);
    if (nl > hay_chars) return 0;
    for (size_t i = 0; i + nl <= hay_chars; i++) {
        size_t j = 0;
        for (; j < nl; j++) {
            WCHAR a = hay[i + j];
            if (a >= 'A' && a <= 'Z') a = (WCHAR)(a - 'A' + 'a');
            char b = needle[j];
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != (WCHAR)(unsigned char)b) break;
        }
        if (j == nl) return 1;
    }
    return 0;
}

/* ---- H14F-5: WinHttpQueryHeaders strips Content-Length & Content-Encoding on decompression ---- */
static void test_h14f5_decompression_headers(void)
{
    void *s = WinHttpOpen(L"h14f5", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    void *c = s ? WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0) : NULL;
    CHECK(s && c, "H14F-5 handles");
    if (!c) { if (s) WinHttpCloseHandle(s); return; }

    /* 1. Decompression enabled + gzip response -> Content-Length and Content-Encoding hidden */
    void *r = WinHttpOpenRequest(c, L"GET", L"/gzip", NULL, NULL, NULL, 0);
    DWORD dec = WH_DECOMPRESSION_FLAG_ALL;
    CHECK(r && WinHttpSetOption(r, WH_OPTION_DECOMPRESSION, &dec, sizeof dec), "H14F-5 set decompress");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "H14F-5 send/recv gzip");

    DWORD cl_num = 0, cl_len = sizeof cl_num;
    CHECK(!WinHttpQueryHeaders(r, WH_QUERY_CONTENT_LENGTH | WH_QUERY_FLAG_NUMBER, NULL, &cl_num, &cl_len, NULL) &&
          GetLastError() == WH_ERROR_HEADER_NOT_FOUND,
          "H14F-5 CONTENT_LENGTH|NUMBER should be hidden, got gle=%lu val=%lu", GetLastError(), (unsigned long)cl_num);

    WCHAR tmp[128];
    DWORD tlen = sizeof tmp;
    CHECK(!WinHttpQueryHeaders(r, WH_QUERY_CONTENT_LENGTH, NULL, tmp, &tlen, NULL) &&
          GetLastError() == WH_ERROR_HEADER_NOT_FOUND, "H14F-5 CONTENT_LENGTH str should be hidden");
    tlen = sizeof tmp;
    CHECK(!WinHttpQueryHeaders(r, WH_QUERY_CONTENT_ENCODING, NULL, tmp, &tlen, NULL) &&
          GetLastError() == WH_ERROR_HEADER_NOT_FOUND, "H14F-5 CONTENT_ENCODING should be hidden");
    tlen = sizeof tmp;
    CHECK(!WinHttpQueryHeaders(r, WH_QUERY_CUSTOM, L"Content-Length", tmp, &tlen, NULL) &&
          GetLastError() == WH_ERROR_HEADER_NOT_FOUND, "H14F-5 CUSTOM Content-Length should be hidden");
    tlen = sizeof tmp;
    CHECK(!WinHttpQueryHeaders(r, WH_QUERY_CUSTOM, L"Content-Encoding", tmp, &tlen, NULL) &&
          GetLastError() == WH_ERROR_HEADER_NOT_FOUND, "H14F-5 CUSTOM Content-Encoding should be hidden");

    WCHAR raw[1024];
    DWORD rlen = sizeof raw;
    CHECK(WinHttpQueryHeaders(r, WH_QUERY_RAW_HEADERS_CRLF, NULL, raw, &rlen, NULL), "H14F-5 RAW_HEADERS_CRLF");
    CHECK(!wcs_contains_ci(raw, rlen / sizeof(WCHAR), "content-length:"), "H14F-5 RAW_CRLF leaked content-length");
    CHECK(!wcs_contains_ci(raw, rlen / sizeof(WCHAR), "content-encoding:"), "H14F-5 RAW_CRLF leaked content-encoding");
    CHECK(wcs_contains_ci(raw, rlen / sizeof(WCHAR), "x-keep: yes"), "H14F-5 RAW_CRLF dropped X-Keep");

    rlen = sizeof raw;
    CHECK(WinHttpQueryHeaders(r, WH_QUERY_RAW_HEADERS, NULL, raw, &rlen, NULL), "H14F-5 RAW_HEADERS");
    CHECK(!wcs_contains_ci(raw, rlen / sizeof(WCHAR), "content-length:"), "H14F-5 RAW leaked content-length");
    CHECK(!wcs_contains_ci(raw, rlen / sizeof(WCHAR), "content-encoding:"), "H14F-5 RAW leaked content-encoding");

    char body[256];
    int blen = wh_read_body(r, body, sizeof body);
    CHECK(blen == 128 && body[0] == 'A' && body[127] == 'A', "H14F-5 decompressed body len=%d", blen);
    WinHttpCloseHandle(r);

    /* 2. Decompression OFF + gzip response -> wire Content-Length (24) and Content-Encoding visible */
    r = WinHttpOpenRequest(c, L"GET", L"/gzip", NULL, NULL, NULL, 0);
    CHECK(r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "H14F-5 raw gzip");
    cl_num = 0; cl_len = sizeof cl_num;
    CHECK(WinHttpQueryHeaders(r, WH_QUERY_CONTENT_LENGTH | WH_QUERY_FLAG_NUMBER, NULL, &cl_num, &cl_len, NULL) &&
          cl_num == sizeof k_gzip_128_A, "H14F-5 raw gzip Content-Length=%lu", (unsigned long)cl_num);
    tlen = sizeof tmp;
    CHECK(WinHttpQueryHeaders(r, WH_QUERY_CONTENT_ENCODING, NULL, tmp, &tlen, NULL) &&
          wcscmp(tmp, L"gzip") == 0, "H14F-5 raw gzip Content-Encoding");
    WinHttpCloseHandle(r);

    /* 3. Decompression ON + Content-Encoding: identity -> Content-Length (5) kept */
    r = WinHttpOpenRequest(c, L"GET", L"/identity", NULL, NULL, NULL, 0);
    CHECK(r && WinHttpSetOption(r, WH_OPTION_DECOMPRESSION, &dec, sizeof dec) &&
          WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "H14F-5 identity");
    cl_num = 0; cl_len = sizeof cl_num;
    CHECK(WinHttpQueryHeaders(r, WH_QUERY_CONTENT_LENGTH | WH_QUERY_FLAG_NUMBER, NULL, &cl_num, &cl_len, NULL) &&
          cl_num == 5, "H14F-5 identity Content-Length=%lu", (unsigned long)cl_num);
    WinHttpCloseHandle(r);

    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* ---- H14F-6: WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT ---- */
struct h14f6_case {
    const WCHAR *path;
    DWORD recv_ms;
    DWORD resp_ms;
    int expect_timeout;
    int expect_body_len;
};

static DWORD WINAPI h14f6_worker(void *arg)
{
    const struct h14f6_case *tc = (const struct h14f6_case *)arg;
    void *s = WinHttpOpen(L"h14f6", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    void *c = s ? WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0) : NULL;
    void *r = c ? WinHttpOpenRequest(c, L"GET", tc->path, NULL, NULL, NULL, 0) : NULL;
    if (!r) { CHECK(0, "H14F-6 open failed"); return 0; }
    DWORD rm = tc->recv_ms, rsp = tc->resp_ms;
    CHECK(WinHttpSetOption(r, WH_OPTION_RECEIVE_TIMEOUT, &rm, sizeof rm), "H14F-6 set recv_ms");
    CHECK(WinHttpSetOption(r, WH_OPTION_RECEIVE_RESPONSE_TIMEOUT, &rsp, sizeof rsp), "H14F-6 set resp_ms");

    ULONGLONG t0 = GetTickCount64();
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    DWORD gle = GetLastError();
    ULONGLONG dt = GetTickCount64() - t0;

    if (tc->expect_timeout) {
        CHECK(!ok && gle == WH_ERROR_TIMEOUT && dt < 2000,
              "H14F-6 %ls expected timeout: ok=%d gle=%lu dt=%llu ms", tc->path, ok, (unsigned long)gle, (unsigned long long)dt);
    } else {
        char body[64] = "";
        int bl = ok ? wh_read_body(r, body, sizeof body) : -1;
        CHECK(ok && bl == tc->expect_body_len,
              "H14F-6 %ls expected success len=%d: ok=%d bl=%d gle=%lu", tc->path, tc->expect_body_len, ok, bl, (unsigned long)gle);
    }
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return 0;
}

static void test_h14f6_response_timeout(void)
{
    /* Run all 4 cases concurrently so total wall time is ~0.7s. */
    struct h14f6_case cases[4] = {
        { L"/drip_hdr_long",  350u, 450u,        1, 0  },  /* headers drip 1200ms > resp_ms 450ms -> timeout */
        { L"/drip_body",      350u, 450u,        0, 12 },  /* headers immediate, body drips 600ms -> succeeds */
        { L"/drip_hdr_short", 350u, 0xFFFFFFFFu, 0, 2  },  /* resp_ms infinite -> 600ms header drip succeeds */
        { L"/redir_302",      350u, 450u,        0, 2  },  /* 260ms hop1 + 260ms hop2 > 450ms total, < 450ms per hop -> succeeds */
    };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, h14f6_worker, &cases[i], 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 4000) == WAIT_OBJECT_0, "H14F-6 workers timed out");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

/* ---- H14F-9: WinINet HttpWebSocket* RFC 6455 framing ---- */
static void test_h14f9_wininet_websocket(void)
{
    HMODULE hm = GetModuleHandleA("wininet.dll");
    if (!hm) hm = LoadLibraryA("wininet.dll");
    CHECK(hm != NULL, "H14F-9 load wininet.dll");
    if (!hm) return;

    PFN_HttpWebSocketCompleteUpgrade pUpgrade = (PFN_HttpWebSocketCompleteUpgrade)(void *)GetProcAddress(hm, "HttpWebSocketCompleteUpgrade");
    PFN_HttpWebSocketSend pSend = (PFN_HttpWebSocketSend)(void *)GetProcAddress(hm, "HttpWebSocketSend");
    PFN_HttpWebSocketReceive pRecv = (PFN_HttpWebSocketReceive)(void *)GetProcAddress(hm, "HttpWebSocketReceive");
    PFN_HttpWebSocketClose pClose = (PFN_HttpWebSocketClose)(void *)GetProcAddress(hm, "HttpWebSocketClose");
    PFN_HttpWebSocketQueryCloseStatus pQueryClose = (PFN_HttpWebSocketQueryCloseStatus)(void *)GetProcAddress(hm, "HttpWebSocketQueryCloseStatus");
    CHECK(pUpgrade && pSend && pRecv && pClose && pQueryClose, "H14F-9 missing HttpWebSocket exports");
    if (!pUpgrade || !pSend || !pRecv || !pClose || !pQueryClose) return;

    HINTERNET s = InternetOpenA("h14f9", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET c = s ? InternetConnectA(s, "127.0.0.1", g_srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET r = c ? HttpOpenRequestA(c, "GET", "/ws", NULL, NULL, NULL,
                                       INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_KEEP_CONNECTION, 0) : NULL;
    CHECK(s && c && r, "H14F-9 handles");
    if (!r) { if (c) InternetCloseHandle(c); if (s) InternetCloseHandle(s); return; }

    CHECK(InternetSetOptionA(r, INET_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "H14F-9 set upgrade opt gle=%lu", GetLastError());
    CHECK(HttpSendRequestA(r, NULL, 0, NULL, 0), "H14F-9 HttpSendRequestA gle=%lu", GetLastError());
    HINTERNET ws = pUpgrade(r, 0);
    CHECK(ws != NULL, "H14F-9 HttpWebSocketCompleteUpgrade failed gle=%lu", GetLastError());
    if (ws) {
        /* Invalid buffer type and huge unmapped frame length rejected cleanly (Push 135 lifted artificial 64 MiB cap) */
        CHECK(pSend(ws, 99u, "x", 1) == ERROR_INVALID_PARAMETER, "H14F-9 invalid type must fail");
        CHECK(pSend(ws, WS_BUF_BINARY_MESSAGE, (void *)"x", 0x80000000u) == ERROR_INVALID_PARAMETER,
              "H14F-9 huge unmapped len must return ERROR_INVALID_PARAMETER");

        /* 1. Send masked TEXT message "hello-ws" */
        CHECK(pSend(ws, WS_BUF_UTF8_MESSAGE, (void *)"hello-ws", 8) == 0, "H14F-9 send hello-ws");

        /* 2. Receive fragmented BINARY ("BIN" + "ARY"); server PING("p1") is auto-answered with PONG */
        char rx[64];
        DWORD got = 0, btype = 0xdeadbeef;
        CHECK(pRecv(ws, rx, sizeof rx, &got, &btype) == 0 && got == 3 && btype == WS_BUF_BINARY_FRAGMENT &&
              memcmp(rx, "BIN", 3) == 0, "H14F-9 recv frag1 got=%lu type=%lu", (unsigned long)got, (unsigned long)btype);
        got = 0; btype = 0xdeadbeef;
        CHECK(pRecv(ws, rx, sizeof rx, &got, &btype) == 0 && got == 3 && btype == WS_BUF_BINARY_MESSAGE &&
              memcmp(rx, "ARY", 3) == 0, "H14F-9 recv frag2 got=%lu type=%lu", (unsigned long)got, (unsigned long)btype);

        /* 3. Receive TEXT message "world-ws" */
        got = 0; btype = 0xdeadbeef;
        CHECK(pRecv(ws, rx, sizeof rx, &got, &btype) == 0 && got == 8 && btype == WS_BUF_UTF8_MESSAGE &&
              memcmp(rx, "world-ws", 8) == 0, "H14F-9 recv text got=%lu type=%lu", (unsigned long)got, (unsigned long)btype);

        /* 4. Send fragmented TEXT ("AB" + "CD") */
        CHECK(pSend(ws, WS_BUF_UTF8_FRAGMENT, (void *)"AB", 2) == 0, "H14F-9 send frag1");
        CHECK(pSend(ws, WS_BUF_UTF8_MESSAGE, (void *)"CD", 2) == 0, "H14F-9 send frag2");

        /* 5. Close handshake: send CLOSE(1000, "bye"), receive peer CLOSE(1001, "srv-bye") */
        CHECK(pClose(ws, 1000, (void *)"bye", 3) == 0, "H14F-9 HttpWebSocketClose");
        USHORT st = 0;
        char reason[64] = "";
        DWORD rgot = 0;
        CHECK(pQueryClose(ws, &st, reason, sizeof reason, &rgot) == 0 &&
              st == 1001 && rgot == 7 && memcmp(reason, "srv-bye", 7) == 0,
              "H14F-9 QueryCloseStatus st=%u rgot=%lu reason='%.7s'", st, (unsigned long)rgot, reason);

        CHECK(InternetCloseHandle(ws), "H14F-9 InternetCloseHandle(ws)");
    }
    InternetCloseHandle(r);
    InternetCloseHandle(c);
    InternetCloseHandle(s);

    /* Wait briefly for server thread to finish recording result */
    for (int i = 0; i < 50 && !g_ws_srv_ok && !g_ws_srv_errs; i++) Sleep(10);
    CHECK(g_ws_srv_ok == 1 && g_ws_srv_errs == 0, "H14F-9 server verification ok=%ld errs=%ld", g_ws_srv_ok, g_ws_srv_errs);
}

/* ---- H14F-13: tt_code_callable on WinHTTP / WinINet callbacks ---- */
static volatile LONG g_proxy_cb_hits;
static void WINAPI valid_proxy_change_cb(ULONGLONG flags, void *ctx)
{
    (void)flags; (void)ctx;
    InterlockedIncrement(&g_proxy_cb_hits);
}

static void test_h14f13_code_callable(void)
{
    void *nx = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *bad = (void *)(uintptr_t)0x1234;
    CHECK(nx != NULL, "H14F-13 VirtualAlloc NX");

    /* WinHttpSetStatusCallback */
    void *whs = WinHttpOpen(L"h14f13", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(whs != NULL, "H14F-13 WinHttpOpen");
    if (whs) {
        SetLastError(0);
        CHECK(WinHttpSetStatusCallback(whs, (WH_STATUS_CB)bad, 0xFFFFFFFFu, 0) == WH_INVALID_STATUS_CALLBACK &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H14F-13 WinHttpSetStatusCallback unmapped");
        SetLastError(0);
        CHECK(WinHttpSetStatusCallback(whs, (WH_STATUS_CB)nx, 0xFFFFFFFFu, 0) == WH_INVALID_STATUS_CALLBACK &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H14F-13 WinHttpSetStatusCallback NX page");
        CHECK(WinHttpSetStatusCallback(whs, NULL, 0, 0) != WH_INVALID_STATUS_CALLBACK, "H14F-13 WinHttpSetStatusCallback NULL clear");
        WinHttpCloseHandle(whs);
    }

    /* WinHttpRegisterProxyChangeNotification */
    HMODULE hwh = GetModuleHandleA("winhttp.dll");
    PFN_WhRegProxyChange pReg = hwh ? (PFN_WhRegProxyChange)(void *)GetProcAddress(hwh, "WinHttpRegisterProxyChangeNotification") : NULL;
    PFN_WhUnregProxyChange pUnreg = hwh ? (PFN_WhUnregProxyChange)(void *)GetProcAddress(hwh, "WinHttpUnregisterProxyChangeNotification") : NULL;
    PFN_WhRefreshProxy pRefresh = hwh ? (PFN_WhRefreshProxy)(void *)GetProcAddress(hwh, "WinHttpRefreshProxySettings") : NULL;
    CHECK(pReg && pUnreg && pRefresh, "H14F-13 proxy change exports");
    if (pReg && pUnreg && pRefresh) {
        void *reg = (void *)0xdead;
        CHECK(pReg(1, (WH_PROXY_CHANGE_CB)bad, NULL, &reg) == ERROR_INVALID_PARAMETER, "H14F-13 RegProxyChange unmapped");
        CHECK(pReg(1, (WH_PROXY_CHANGE_CB)nx, NULL, &reg) == ERROR_INVALID_PARAMETER, "H14F-13 RegProxyChange NX");
        /* Valid callback works, and if an executable page is flipped to NX before firing, notify_proxy_change skips it */
        CHECK(pReg(1, valid_proxy_change_cb, NULL, &reg) == 0 && reg != NULL, "H14F-13 RegProxyChange valid");
        g_proxy_cb_hits = 0;
        CHECK(pRefresh(NULL, TRUE, NULL, NULL) == 0 && g_proxy_cb_hits >= 1, "H14F-13 valid proxy change callback fired");
        pUnreg(reg);

        void *rx_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (rx_page) {
            void *reg2 = NULL;
            DWORD oldp = 0;
            CHECK(pReg(1, (WH_PROXY_CHANGE_CB)rx_page, NULL, &reg2) == 0 && reg2 != NULL, "H14F-13 RegProxyChange RWX");
            VirtualProtect(rx_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(pRefresh(NULL, TRUE, NULL, NULL) == 0, "H14F-13 flipped-to-NX proxy cb skipped safely");
            pUnreg(reg2);
            VirtualFree(rx_page, 0, MEM_RELEASE);
        }
    }

    /* InternetSetStatusCallbackA/W */
    HINTERNET is = InternetOpenA("h14f13", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(is != NULL, "H14F-13 InternetOpenA");
    if (is) {
        SetLastError(0);
        CHECK(InternetSetStatusCallbackA(is, (INTERNET_STATUS_CALLBACK)bad) == INTERNET_INVALID_STATUS_CALLBACK &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H14F-13 InternetSetStatusCallbackA unmapped");
        SetLastError(0);
        CHECK(InternetSetStatusCallbackA(is, (INTERNET_STATUS_CALLBACK)nx) == INTERNET_INVALID_STATUS_CALLBACK &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H14F-13 InternetSetStatusCallbackA NX");
        SetLastError(0);
        CHECK(InternetSetStatusCallbackW(is, (INTERNET_STATUS_CALLBACK)nx) == INTERNET_INVALID_STATUS_CALLBACK &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H14F-13 InternetSetStatusCallbackW NX");
        CHECK(InternetSetStatusCallbackA(is, NULL) != INTERNET_INVALID_STATUS_CALLBACK, "H14F-13 InternetSetStatusCallbackA NULL clear");
        InternetCloseHandle(is);
    }

    if (nx) VirtualFree(nx, 0, MEM_RELEASE);
}

/* ---- H14F-7: Async InternetQueryDataAvailable io.enter() fencing + tt_poke ---- */
struct qda_async_ctx {
    HANDLE ev;
    volatile DWORD_PTR res;
    volatile DWORD err;
};

static void CALLBACK qda_async_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct qda_async_ctx *a = (struct qda_async_ctx *)ctx;
    (void)h; (void)len;
    if (!a) return;
    if (status == INTERNET_STATUS_REQUEST_COMPLETE && info) {
        INTERNET_ASYNC_RESULT *ar = (INTERNET_ASYNC_RESULT *)info;
        a->res = ar->dwResult;
        a->err = ar->dwError;
        SetEvent(a->ev);
    }
}

static void test_h14f7_async_qda(void)
{
    struct qda_async_ctx ac = { CreateEventA(NULL, FALSE, FALSE, NULL), 0, 0 };
    HINTERNET s = InternetOpenA("h14f7", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
    CHECK(s != NULL, "H14F-7 InternetOpenA async");
    if (!s) { CloseHandle(ac.ev); return; }
    CHECK(InternetSetStatusCallbackA(s, qda_async_cb) != INTERNET_INVALID_STATUS_CALLBACK, "H14F-7 set cb");
    HINTERNET c = InternetConnectA(s, "127.0.0.1", g_srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)&ac);
    CHECK(c != NULL, "H14F-7 connect");

    /* 7a. Close handle + immediately free avail page while async QueryDataAvailable is in flight */
    ResetEvent(g_hold_ev);
    HINTERNET r1 = HttpOpenRequestA(c, "GET", "/hold_body", NULL, NULL, NULL,
                                    INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, (DWORD_PTR)&ac);
    CHECK(r1 != NULL, "H14F-7a open req");
    if (r1) {
        ResetEvent(ac.ev);
        BOOL ok = HttpSendRequestA(r1, NULL, 0, NULL, 0);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(ac.ev, 3000) == WAIT_OBJECT_0 && ac.err == 0, "H14F-7a send complete err=%lu", (unsigned long)ac.err);
        DWORD *avail_pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(avail_pg != NULL, "H14F-7a alloc");
        if (avail_pg) {
            *avail_pg = 0x12345678u;
            BOOL qok = InternetQueryDataAvailable(r1, avail_pg, 0, 0);
            CHECK(!qok && GetLastError() == ERROR_IO_PENDING, "H14F-7a QDA pending ok=%d gle=%lu", qok, GetLastError());
            InternetCloseHandle(r1);
            VirtualFree(avail_pg, 0, MEM_RELEASE);
            SetEvent(g_hold_ev);
            Sleep(30);
        } else {
            InternetCloseHandle(r1);
        }
    }

    /* 7b. Protect avail page READONLY while async QueryDataAvailable is blocked -> tt_poke fails cleanly, no SIGSEGV */
    ResetEvent(g_hold_ev);
    HINTERNET r2 = HttpOpenRequestA(c, "GET", "/hold_body", NULL, NULL, NULL,
                                    INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, (DWORD_PTR)&ac);
    CHECK(r2 != NULL, "H14F-7b open req");
    if (r2) {
        ResetEvent(ac.ev);
        BOOL ok = HttpSendRequestA(r2, NULL, 0, NULL, 0);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(ac.ev, 3000) == WAIT_OBJECT_0 && ac.err == 0, "H14F-7b send complete");
        DWORD *avail_pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(avail_pg != NULL, "H14F-7b alloc");
        if (avail_pg) {
            ResetEvent(ac.ev);
            BOOL qok = InternetQueryDataAvailable(r2, avail_pg, 0, 0);
            CHECK(!qok && GetLastError() == ERROR_IO_PENDING, "H14F-7b QDA pending ok=%d gle=%lu", qok, GetLastError());
            DWORD oldp = 0;
            VirtualProtect(avail_pg, 4096, PAGE_READONLY, &oldp);
            SetEvent(g_hold_ev);
            CHECK(WaitForSingleObject(ac.ev, 3000) == WAIT_OBJECT_0 && ac.res == 0 && ac.err == ERROR_INVALID_PARAMETER,
                  "H14F-7b RO avail completion res=%Iu err=%lu", (size_t)ac.res, (unsigned long)ac.err);
            VirtualFree(avail_pg, 0, MEM_RELEASE);
        }
        InternetCloseHandle(r2);
    }

    /* 7c. Normal async InternetQueryDataAvailable succeeds with avail == 4 */
    ResetEvent(g_hold_ev);
    HINTERNET r3 = HttpOpenRequestA(c, "GET", "/hold_body", NULL, NULL, NULL,
                                    INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, (DWORD_PTR)&ac);
    CHECK(r3 != NULL, "H14F-7c open req");
    if (r3) {
        ResetEvent(ac.ev);
        BOOL ok = HttpSendRequestA(r3, NULL, 0, NULL, 0);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            CHECK(WaitForSingleObject(ac.ev, 3000) == WAIT_OBJECT_0 && ac.err == 0, "H14F-7c send complete");
        DWORD avail_val = 0;
        ResetEvent(ac.ev);
        BOOL qok = InternetQueryDataAvailable(r3, &avail_val, 0, 0);
        CHECK(!qok && GetLastError() == ERROR_IO_PENDING, "H14F-7c QDA pending ok=%d gle=%lu", qok, GetLastError());
        SetEvent(g_hold_ev);
        CHECK(WaitForSingleObject(ac.ev, 3000) == WAIT_OBJECT_0 && ac.res == 1 && ac.err == 4 && avail_val == 4,
              "H14F-7c normal QDA res=%Iu err=%lu avail=%lu", (size_t)ac.res, (unsigned long)ac.err, (unsigned long)avail_val);
        InternetCloseHandle(r3);
    }

    if (c) InternetCloseHandle(c);
    InternetCloseHandle(s);
    CloseHandle(ac.ev);
}

/* ---- H14F-15: Probed guest strings in InternetConnectA/W and InternetOpenUrlA/W ---- */
static void test_h14f15_string_probes(void)
{
    HINTERNET s = InternetOpenA("h14f15", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(s != NULL, "H14F-15 InternetOpenA");
    if (!s) return;

    const char *bad_a = (const char *)(uintptr_t)0x1000;
    const WCHAR *bad_w = (const WCHAR *)(uintptr_t)0x1000;

    /* Guard-page straddling unterminated string */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "H14F-15 guard alloc");
    DWORD oldp = 0;
    if (pages) {
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        memset(pages + 4080, 'a', 16);
    }
    const char *unterm_a = pages ? (pages + 4080) : bad_a;
    const WCHAR *unterm_w = pages ? (const WCHAR *)(pages + 4080) : bad_w;

    /* InternetConnectW */
    SetLastError(0);
    CHECK(!InternetConnectW(s, bad_w, 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetConnectW bad host");
    SetLastError(0);
    CHECK(!InternetConnectW(s, L"127.0.0.1", 80, bad_w, NULL, INTERNET_SERVICE_HTTP, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetConnectW bad user");
    SetLastError(0);
    CHECK(!InternetConnectW(s, unterm_w, 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetConnectW unterm host");

    /* InternetConnectA */
    SetLastError(0);
    CHECK(!InternetConnectA(s, bad_a, 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetConnectA bad host");
    SetLastError(0);
    CHECK(!InternetConnectA(s, "127.0.0.1", 80, bad_a, NULL, INTERNET_SERVICE_HTTP, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetConnectA bad user");
    SetLastError(0);
    CHECK(!InternetConnectA(s, unterm_a, 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetConnectA unterm host");

    /* InternetOpenUrlW */
    SetLastError(0);
    CHECK(!InternetOpenUrlW(s, bad_w, NULL, 0, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlW bad url");
    SetLastError(0);
    CHECK(!InternetOpenUrlW(s, L"http://127.0.0.1/", bad_w, (DWORD)-1, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlW bad hdrs -1");
    SetLastError(0);
    CHECK(!InternetOpenUrlW(s, L"http://127.0.0.1/", bad_w, 16, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlW bad hdrs len");
    SetLastError(0);
    CHECK(!InternetOpenUrlW(s, unterm_w, NULL, 0, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlW unterm url");

    /* InternetOpenUrlA */
    SetLastError(0);
    CHECK(!InternetOpenUrlA(s, bad_a, NULL, 0, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlA bad url");
    SetLastError(0);
    CHECK(!InternetOpenUrlA(s, "http://127.0.0.1/", bad_a, (DWORD)-1, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlA bad hdrs -1");
    SetLastError(0);
    CHECK(!InternetOpenUrlA(s, "http://127.0.0.1/", bad_a, 16, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlA bad hdrs len");
    SetLastError(0);
    CHECK(!InternetOpenUrlA(s, unterm_a, NULL, 0, 0, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "H14F-15 InternetOpenUrlA unterm url");

    if (pages) VirtualFree(pages, 0, MEM_RELEASE);
    InternetCloseHandle(s);
}

/* ---- SIB-H14C-1 & SIB-H14C-3: Early 401 auth_wait short upload + chunked no-Content-Length ---- */
static void test_sib_h14c_1_3(void)
{
    void *s = WinHttpOpen(L"sib14c", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    void *c = s ? WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0) : NULL;
    CHECK(s && c, "SIB-H14C handles");
    if (!c) { if (s) WinHttpCloseHandle(s); return; }

    /* SIB-H14C-1: Early 401 with credentials on incomplete streamed upload preserves 401 instead of TT_HTTP_RESET */
    ResetEvent(g_401_sent_ev);
    ResetEvent(g_hold_ev);
    void *r1 = WinHttpOpenRequest(c, L"POST", L"/early401", NULL, NULL, NULL, 0);
    CHECK(r1 != NULL, "SIB-H14C-1 open");
    if (r1) {
        static char chunk256k[262144];
        memset(chunk256k, 'z', sizeof chunk256k);
        DWORD wr = 0;
        /* Set Basic credentials so on_header sets r->auth_wait = true on 401; stream chunks until server sends 401 & TCP fills so multi_perform reads 401 headers */
        CHECK(WinHttpSetCredentials(r1, 0 /* SERVER */, 1 /* BASIC */, L"user", L"pass", NULL), "SIB-H14C-1 set creds");
        CHECK(WinHttpSendRequest(r1, NULL, 0, NULL, 0, 8 * 1024 * 1024, 0), "SIB-H14C-1 send gle=%lu", GetLastError());
        for (int i = 0; i < 16; i++) {
            if (!WinHttpWriteData(r1, chunk256k, sizeof chunk256k, &wr)) break;
            if (WaitForSingleObject(g_401_sent_ev, 0) == WAIT_OBJECT_0 && i >= 8) break;
        }
        CHECK(WaitForSingleObject(g_401_sent_ev, 2000) == WAIT_OBJECT_0, "SIB-H14C-1 server sent 401");
        Sleep(40); /* let multi_perform read the 401 headers into on_header (r->auth_wait = true) */
        BOOL rok = WinHttpReceiveResponse(r1, NULL);
        DWORD gle = GetLastError();
        DWORD st = 0, stlen = sizeof st;
        if (rok) WinHttpQueryHeaders(r1, WH_QUERY_STATUS_CODE | WH_QUERY_FLAG_NUMBER, NULL, &st, &stlen, NULL);
        CHECK(rok && st == 401, "SIB-H14C-1 expected 401: rok=%d gle=%lu st=%lu", rok, (unsigned long)gle, (unsigned long)st);
        SetEvent(g_hold_ev);
        WinHttpCloseHandle(r1);
    }

    /* SIB-H14C-3: Transfer-Encoding: chunked + caller Content-Length must NOT forward Content-Length on wire */
    void *r2 = WinHttpOpenRequest(c, L"POST", L"/chunked_no_cl", NULL, NULL, NULL, 0);
    CHECK(r2 != NULL, "SIB-H14C-3 open");
    if (r2) {
        CHECK(WinHttpAddRequestHeaders(r2, L"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", (DWORD)-1, 0x20000000u), "SIB-H14C-3 add hdrs");
        DWORD wr = 0;
        char body[32] = "";
        CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0), "SIB-H14C-3 send gle=%lu", GetLastError());
        CHECK(WinHttpWriteData(r2, "hi", 2, &wr) && wr == 2, "SIB-H14C-3 write gle=%lu", GetLastError());
        CHECK(WinHttpReceiveResponse(r2, NULL), "SIB-H14C-3 recv gle=%lu", GetLastError());
        int bl = wh_read_body(r2, body, sizeof body);
        CHECK(bl == 5 && strcmp(body, "NO_CL") == 0, "SIB-H14C-3 expected NO_CL got '%s' (bl=%d)", body, bl);
        WinHttpCloseHandle(r2);
    }

    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    g_hold_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_401_sent_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_srv_sock = make_listener(&g_srv_port);
    g_proxy_sock = make_listener(&g_proxy_port);
    CHECK(g_srv_sock != INVALID_SOCKET && g_proxy_sock != INVALID_SOCKET, "listeners");
    if (g_srv_sock == INVALID_SOCKET || g_proxy_sock == INVALID_SOCKET) return 1;

    HANDLE t_srv = CreateThread(NULL, 0, accept_loop, (void *)0, 0, NULL);
    HANDLE t_px  = CreateThread(NULL, 0, accept_loop, (void *)1, 0, NULL);

    test_h14f4_per_request_proxy();
    test_h14f5_decompression_headers();
    test_h14f6_response_timeout();
    test_h14f9_wininet_websocket();
    test_sib_h14c_1_3();
    test_h14f13_code_callable();
    test_h14f7_async_qda();
    test_h14f15_string_probes();

    g_stop = 1;
    SetEvent(g_hold_ev);
    closesocket(g_srv_sock);
    closesocket(g_proxy_sock);
    WaitForSingleObject(t_srv, 2000);
    WaitForSingleObject(t_px, 2000);
    CloseHandle(t_srv);
    CloseHandle(t_px);
    CloseHandle(g_hold_ev);
    CloseHandle(g_401_sent_ev);
    WSACleanup();

    if (fails) {
        printf("TEST_H14F_HTTP_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H14F_HTTP_1440 OK\n");
    return 0;
}
