/* Wave 998: Deep Audit #16 Part 2 regression test (WinHTTP WebSocket / WinINet Cache / WinTrust Catalog P0 Hardening):
 *   1. WinHTTP WebSocket:
 *      - Bad guest buffers (`PAGE_NOACCESS` / `PAGE_READONLY`) & oversized Send lengths (> 64 MiB -> ERROR_NOT_ENOUGH_MEMORY)
 *        fail cleanly without leaking `ws_use` / `send_pending` / `recv_pending`, and `WinHttpCloseHandle` returns promptly.
 *      - Async `WinHttpWebSocketReceive` with a guest buffer unmapped (`VirtualFree`) while receive is in flight delivers
 *        `WINHTTP_CALLBACK_STATUS_REQUEST_ERROR` (`ERROR_INVALID_USER_BUFFER`) instead of native-thread SIGSEGV, and
 *        `WinHttpCloseHandle` completes cleanly.
 *   2. WinINet URL Cache:
 *      - `SetUrlCacheEntryInfoW` with bad `info`, bad `lpHeaderInfo`, and signed-bit `dwHeaderInfoSize` (`0x80000000u` /
 *        `0xFFFFFFFFu`) fails cleanly without deadlocking `g_cache_mu` or truncating signed `int`.
 *      - `RetrieveUrlCacheEntryFileW` & `RetrieveUrlCacheEntryStreamW` with bad `cb` / `info` fail cleanly without
 *        deadlocking `g_cache_mu` or leaking FD / `lock_count` (verified by worker-thread liveness + `DeleteUrlCacheEntryW`).
 *   3. WinTrust Catalog Store:
 *      - `CryptCATGetMemberInfo` / `GetAttrInfo` / `GetCatAttrInfo` / `PutAttrInfo` / `PutCatAttrInfo` reject bad
 *        pointers (`PAGE_NOACCESS`) and oversized `cbData` (`0x80000000u` -> `ERROR_NOT_ENOUGH_MEMORY`) cleanly without
 *        deadlocking `catstore_lock` (verified by worker-thread liveness).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef ERROR_INVALID_USER_BUFFER
#define ERROR_INVALID_USER_BUFFER 1784
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. WinHTTP WebSocket */

static void sha1(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = (unsigned char *)calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++)
            w[i] = (unsigned)b[off + 4 * i] << 24 | (unsigned)b[off + 4 * i + 1] << 16 |
                   (unsigned)b[off + 4 * i + 2] << 8 | b[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) {
            unsigned x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = x << 1 | x >> 31;
        }
        unsigned a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            unsigned f, k;
            if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999; }
            else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
            unsigned t = (a << 5 | a >> 27) + f + e + k + w[i];
            e = d; d = c; c = bb << 30 | bb >> 2; bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++)
            out[4 * i + j] = (unsigned char)(h[i] >> (24 - 8 * j));
    free(b);
}

static void base64(const unsigned char *p, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '='; out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
}

static SOCKET g_lsock = INVALID_SOCKET;
static USHORT g_lport = 0;
static HANDLE g_async_go = NULL;

static int recv_all(SOCKET s, void *p, int n)
{
    char *b = (char *)p;
    while (n > 0) {
        int k = recv(s, b, n, 0);
        if (k <= 0) return 0;
        b += k; n -= k;
    }
    return 1;
}

static void ws_send_srv_frame(SOCKET s, int op, int fin, const void *p, int n)
{
    unsigned char h[4]; int hl = 2;
    h[0] = (unsigned char)((fin ? 0x80 : 0) | op);
    if (n < 126) h[1] = (unsigned char)n;
    else { h[1] = 126; h[2] = (unsigned char)(n >> 8); h[3] = (unsigned char)n; hl = 4; }
    send(s, (const char *)h, hl, 0);
    if (n) send(s, (const char *)p, n, 0);
}

static int ws_read_cli_frame(SOCKET s, int *op, unsigned char *buf, int cap)
{
    unsigned char h[2], m[4];
    if (!recv_all(s, h, 2)) return 0;
    *op = h[0] & 15;
    int n = h[1] & 127;
    if (n == 126) { unsigned char e[2]; if (!recv_all(s, e, 2)) return 0; n = e[0] << 8 | e[1]; }
    if (h[1] & 0x80) { if (!recv_all(s, m, 4)) return 0; } else memset(m, 0, 4);
    if (n > cap) return 0;
    if (n && !recv_all(s, buf, n)) return 0;
    for (int i = 0; i < n; i++) buf[i] ^= m[i & 3];
    return n + 1;
}

static DWORD WINAPI ws_server_thread(LPVOID unused)
{
    (void)unused;
    for (;;) {
        SOCKET c = accept(g_lsock, NULL, NULL);
        if (c == INVALID_SOCKET) return 0;
        char req[4096]; int got = 0;
        while (got < (int)sizeof req - 1) {
            int k = recv(c, req + got, (int)sizeof req - 1 - got, 0);
            if (k <= 0) break;
            got += k; req[got] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        char *k = strstr(req, "Sec-WebSocket-Key: ");
        if (!k) k = strstr(req, "sec-websocket-key: ");
        char key[128] = "";
        if (k) {
            k += 19;
            int i = 0;
            while (k[i] && k[i] != '\r' && i < 100) { key[i] = k[i]; i++; }
            key[i] = 0;
        }
        strcat(key, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        unsigned char dg[20]; char acc[64];
        sha1((unsigned char *)key, strlen(key), dg);
        base64(dg, 20, acc);
        char resp[512];
        snprintf(resp, sizeof resp,
                 "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
        send(c, resp, (int)strlen(resp), 0);

        if (strstr(req, "GET /async-unmap")) {
            WaitForSingleObject(g_async_go, 5000);
            ws_send_srv_frame(c, 1, 1, "unmapped-target-payload", 23);
            Sleep(200);
            closesocket(c);
            continue;
        }

        unsigned char buf[1024]; int op, n;
        while ((n = ws_read_cli_frame(c, &op, buf, sizeof buf))) {
            n--;
            if (op == 8) {
                /* Echo close frame with reason "bye" */
                unsigned char cl[5] = { 0x03, 0xE8, 'b', 'y', 'e' };
                ws_send_srv_frame(c, 8, 1, cl, 5);
                break;
            }
            ws_send_srv_frame(c, op, 1, buf, n);
        }
        closesocket(c);
    }
}

static DWORD WINAPI close_handle_thread(LPVOID h)
{
    return WinHttpCloseHandle((HINTERNET)h) ? 0 : 1;
}

static void test_winhttp_websocket(void *noaccess, void *readonly)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    g_lsock = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(g_lsock != INVALID_SOCKET, "socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(g_lsock, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int sal = sizeof sa;
    CHECK(getsockname(g_lsock, (struct sockaddr *)&sa, &sal) == 0, "getsockname");
    g_lport = ntohs(sa.sin_port);
    CHECK(listen(g_lsock, 8) == 0, "listen");
    g_async_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE srv = CreateThread(NULL, 0, ws_server_thread, NULL, 0, NULL);

    /* 1a. Sync WebSocket bad buffers + oversized len + close non-hang */
    HINTERNET ses = WinHttpOpen(L"wave998", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", g_lport, 0);
    HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/sync", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "opt upgrade");
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "send req");
    CHECK(WinHttpReceiveResponse(req, NULL), "recv resp");
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(req, 0);
    WinHttpCloseHandle(req);
    CHECK(ws != NULL, "CompleteUpgrade sync");

    if (ws) {
        DWORD e;
        /* Bad input buffer -> ERROR_INVALID_PARAMETER */
        e = WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, noaccess, 16);
        CHECK(e == ERROR_INVALID_PARAMETER, "Send noaccess got=%lu", e);
        /* Huge unmapped lengths on 2-byte literal -> ERROR_INVALID_PARAMETER (Push 135 lifted artificial 64 MiB cap) */
        e = WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, (void *)"x", 128u << 20);
        CHECK(e == ERROR_INVALID_PARAMETER, "Send 128MiB unmapped got=%lu", e);
        e = WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, (void *)"x", 0x80000000u);
        CHECK(e == ERROR_INVALID_PARAMETER, "Send 2GiB unmapped got=%lu", e);

        /* Bad Receive buffers/outputs -> ERROR_INVALID_PARAMETER, no ws_use / recv_pending leak */
        char okbuf[64];
        DWORD got = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE btype = 0;
        e = WinHttpWebSocketReceive(ws, noaccess, 16, &got, &btype);
        CHECK(e == ERROR_INVALID_PARAMETER, "Recv noaccess buf got=%lu", e);
        e = WinHttpWebSocketReceive(ws, readonly, 16, &got, &btype);
        CHECK(e == ERROR_INVALID_PARAMETER, "Recv readonly buf got=%lu", e);
        e = WinHttpWebSocketReceive(ws, okbuf, sizeof okbuf, (DWORD *)readonly, &btype);
        CHECK(e == ERROR_INVALID_PARAMETER, "Recv readonly got got=%lu", e);
        e = WinHttpWebSocketReceive(ws, okbuf, sizeof okbuf, &got, (WINHTTP_WEB_SOCKET_BUFFER_TYPE *)readonly);
        CHECK(e == ERROR_INVALID_PARAMETER, "Recv readonly type got=%lu", e);

        /* Valid echo roundtrip proves recv_pending & ws_use are clean */
        e = WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, (void *)"hello", 5);
        CHECK(e == NO_ERROR, "Send valid got=%lu", e);
        e = WinHttpWebSocketReceive(ws, okbuf, sizeof okbuf, &got, &btype);
        CHECK(e == NO_ERROR && got == 5 && memcmp(okbuf, "hello", 5) == 0,
              "Recv valid e=%lu got=%lu", e, got);

        /* Bad Shutdown & Close reason -> ERROR_INVALID_PARAMETER */
        e = WinHttpWebSocketShutdown(ws, 1000, noaccess, 4);
        CHECK(e == ERROR_INVALID_PARAMETER, "Shutdown noaccess got=%lu", e);
        e = WinHttpWebSocketClose(ws, 1000, noaccess, 4);
        CHECK(e == ERROR_INVALID_PARAMETER, "Close noaccess got=%lu", e);

        /* Valid Close -> peer responds with close reason "bye" */
        e = WinHttpWebSocketClose(ws, 1000, (void *)"ok", 2);
        CHECK(e == NO_ERROR, "Close valid got=%lu", e);

        /* Bad QueryCloseStatus outputs -> ERROR_INVALID_PARAMETER */
        USHORT st = 0;
        e = WinHttpWebSocketQueryCloseStatus(ws, (USHORT *)readonly, okbuf, sizeof okbuf, &got);
        CHECK(e == ERROR_INVALID_PARAMETER, "QueryCloseStatus readonly status got=%lu", e);
        e = WinHttpWebSocketQueryCloseStatus(ws, &st, okbuf, sizeof okbuf, (DWORD *)readonly);
        CHECK(e == ERROR_INVALID_PARAMETER, "QueryCloseStatus readonly got got=%lu", e);
        e = WinHttpWebSocketQueryCloseStatus(ws, &st, readonly, 16, &got);
        CHECK(e == ERROR_INVALID_PARAMETER, "QueryCloseStatus readonly reason got=%lu", e);

        /* Valid QueryCloseStatus */
        memset(okbuf, 0, sizeof okbuf);
        e = WinHttpWebSocketQueryCloseStatus(ws, &st, okbuf, sizeof okbuf, &got);
        CHECK(e == NO_ERROR && st == 1000 && got == 3 && memcmp(okbuf, "bye", 3) == 0,
              "QueryCloseStatus valid e=%lu st=%u got=%lu", e, (unsigned)st, got);

        /* Verify WinHttpCloseHandle completes promptly (no permanent spin-deadlock on ws_busy) */
        HANDLE ct = CreateThread(NULL, 0, close_handle_thread, ws, 0, NULL);
        DWORD w = WaitForSingleObject(ct, 3000);
        CHECK(w == WAIT_OBJECT_0, "WinHttpCloseHandle(sync ws) did not hang (wait=%lu)", w);
        CloseHandle(ct);
    }
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
    closesocket(g_lsock);
    WaitForSingleObject(srv, 3000);
    CloseHandle(srv);
    CloseHandle(g_async_go);
}

static HANDLE g_ah_send = NULL, g_ah_hdr = NULL, g_ah_err = NULL;
static DWORD g_ah_err_code = 0;

static void CALLBACK async_handshake_and_ws_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) SetEvent(g_ah_send);
    else if (status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) SetEvent(g_ah_hdr);
    else if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR && info) {
        WINHTTP_WEB_SOCKET_ASYNC_RESULT *r = (WINHTTP_WEB_SOCKET_ASYNC_RESULT *)info;
        g_ah_err_code = r->AsyncResult.dwError;
        SetEvent(g_ah_err);
    }
}

static void test_winhttp_websocket_async_unmap(void)
{
    g_lsock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(g_lsock, (struct sockaddr *)&sa, sizeof sa) == 0, "async bind");
    int sal = sizeof sa;
    getsockname(g_lsock, (struct sockaddr *)&sa, &sal);
    g_lport = ntohs(sa.sin_port);
    listen(g_lsock, 4);

    g_async_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ah_send = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ah_hdr = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ah_err = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ah_err_code = 0;
    HANDLE srv = CreateThread(NULL, 0, ws_server_thread, NULL, 0, NULL);

    HINTERNET ses = WinHttpOpen(L"wave998-async", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", g_lport, 0);
    HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/async-unmap", NULL, NULL, NULL, 0);
    WinHttpSetStatusCallback(req, async_handshake_and_ws_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "async opt upgrade");
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "async send req");
    CHECK(WaitForSingleObject(g_ah_send, 3000) == WAIT_OBJECT_0, "async send complete");
    CHECK(WinHttpReceiveResponse(req, NULL), "async recv resp");
    CHECK(WaitForSingleObject(g_ah_hdr, 3000) == WAIT_OBJECT_0, "async hdr avail");
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(req, 0);
    WinHttpCloseHandle(req);
    CHECK(ws != NULL, "CompleteUpgrade async");

    if (ws) {
        WinHttpSetStatusCallback(ws, async_handshake_and_ws_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        void *volatile_buf = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(volatile_buf != NULL, "VirtualAlloc async_buf");
        DWORD e = WinHttpWebSocketReceive(ws, volatile_buf, 4096, NULL, NULL);
        CHECK(e == NO_ERROR, "Async Receive queued got=%lu", e);
        /* Unmap guest receive buffer BEFORE server sends frame! */
        CHECK(VirtualFree(volatile_buf, 0, MEM_RELEASE), "VirtualFree async_buf");
        SetEvent(g_async_go);
        DWORD w = WaitForSingleObject(g_ah_err, 5000);
        CHECK(w == WAIT_OBJECT_0 && g_ah_err_code == ERROR_INVALID_USER_BUFFER,
              "Async Receive unmapped buf error w=%lu err=%lu", w, g_ah_err_code);

        HANDLE ct = CreateThread(NULL, 0, close_handle_thread, ws, 0, NULL);
        DWORD cw = WaitForSingleObject(ct, 3000);
        CHECK(cw == WAIT_OBJECT_0, "WinHttpCloseHandle(async ws) did not hang (wait=%lu)", cw);
        CloseHandle(ct);
    }

    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
    closesocket(g_lsock);
    WaitForSingleObject(srv, 3000);
    CloseHandle(srv);
    CloseHandle(g_async_go);
    CloseHandle(g_ah_send);
    CloseHandle(g_ah_hdr);
    CloseHandle(g_ah_err);
}

/* ================================================================== 2. WinINet URL Cache */

typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszSourceUrlName;
    LPWSTR lpszLocalFileName;
    DWORD CacheEntryType;
    DWORD dwUseCount;
    DWORD dwHitRate;
    DWORD dwSizeLow;
    DWORD dwSizeHigh;
    FILETIME LastModifiedTime;
    FILETIME ExpireTime;
    FILETIME LastAccessTime;
    FILETIME LastSyncTime;
    LPWSTR lpHeaderInfo;
    DWORD dwHeaderInfoSize;
    LPWSTR lpszFileExtension;
    union { DWORD dwReserved; DWORD dwExemptDelta; };
} INET_CACHE_INFO_W;

#define CACHE_ENTRY_HITRATE_FC_    0x00000010u
#define CACHE_ENTRY_HEADERINFO_FC_ 0x00000400u

typedef BOOL (WINAPI *pfn_CreateUrlCacheEntryW)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
typedef BOOL (WINAPI *pfn_CommitUrlCacheEntryW)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPCWSTR, DWORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pfn_GetUrlCacheEntryInfoW)(LPCWSTR, void *, LPDWORD);
typedef BOOL (WINAPI *pfn_SetUrlCacheEntryInfoW)(LPCWSTR, const INET_CACHE_INFO_W *, DWORD);
typedef BOOL (WINAPI *pfn_RetrieveUrlCacheEntryFileW)(LPCWSTR, void *, LPDWORD, DWORD);
typedef BOOL (WINAPI *pfn_UnlockUrlCacheEntryFileW)(LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pfn_RetrieveUrlCacheEntryStreamW)(LPCWSTR, void *, LPDWORD, BOOL, DWORD);
typedef BOOL (WINAPI *pfn_ReadUrlCacheEntryStream)(HANDLE, DWORD, LPVOID, LPDWORD, DWORD);
typedef BOOL (WINAPI *pfn_UnlockUrlCacheEntryStream)(HANDLE, DWORD);
typedef BOOL (WINAPI *pfn_DeleteUrlCacheEntryW)(LPCWSTR);

static pfn_GetUrlCacheEntryInfoW fn_GetCacheInfoW;
static pfn_SetUrlCacheEntryInfoW fn_SetCacheInfoW;
static pfn_RetrieveUrlCacheEntryFileW fn_RetrFileW;
static pfn_UnlockUrlCacheEntryFileW fn_UnlockFileW;
static pfn_RetrieveUrlCacheEntryStreamW fn_RetrStreamW;
static pfn_ReadUrlCacheEntryStream fn_ReadStream;
static pfn_UnlockUrlCacheEntryStream fn_UnlockStream;
static pfn_DeleteUrlCacheEntryW fn_DelCacheW;

static DWORD WINAPI cache_liveness_thread(LPVOID arg)
{
    const WCHAR *url = (const WCHAR *)arg;
    BYTE buf[4096];
    DWORD cb = sizeof buf;
    if (!fn_GetCacheInfoW(url, buf, &cb)) return 1;

    INET_CACHE_INFO_W upd;
    memset(&upd, 0, sizeof upd);
    upd.dwHitRate = 42;
    WCHAR hdr[] = L"HTTP/1.1 200 OK\r\nX-Wave: 998\r\n\r\n";
    upd.lpHeaderInfo = hdr;
    upd.dwHeaderInfoSize = (DWORD)wcslen(hdr);
    if (!fn_SetCacheInfoW(url, &upd, CACHE_ENTRY_HITRATE_FC_ | CACHE_ENTRY_HEADERINFO_FC_)) return 2;

    cb = sizeof buf;
    if (!fn_RetrFileW(url, buf, &cb, 0)) return 3;
    if (!fn_UnlockFileW(url, 0)) return 4;

    cb = sizeof buf;
    HANDLE hs = fn_RetrStreamW(url, buf, &cb, FALSE, 0);
    if (!hs) return 5;
    char data[32] = { 0 };
    DWORD rlen = sizeof data;
    if (!fn_ReadStream(hs, 0, data, &rlen, 0) || rlen != 7 || memcmp(data, "wave998", 7) != 0) {
        fn_UnlockStream(hs, 0);
        return 6;
    }
    if (!fn_UnlockStream(hs, 0)) return 7;
    /* If any earlier bad RetrieveUrlCacheEntryFileW/StreamW leaked lock_count, Delete fails with ERROR_SHARING_VIOLATION */
    if (!fn_DelCacheW(url)) return 8;
    return 0;
}

static void test_wininet_cache(void *noaccess, void *readonly)
{
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "LoadLibrary(wininet)");
    if (!wi) return;
    pfn_CreateUrlCacheEntryW fn_CreateW = (pfn_CreateUrlCacheEntryW)GetProcAddress(wi, "CreateUrlCacheEntryW");
    pfn_CommitUrlCacheEntryW fn_CommitW = (pfn_CommitUrlCacheEntryW)GetProcAddress(wi, "CommitUrlCacheEntryW");
    fn_GetCacheInfoW = (pfn_GetUrlCacheEntryInfoW)GetProcAddress(wi, "GetUrlCacheEntryInfoW");
    fn_SetCacheInfoW = (pfn_SetUrlCacheEntryInfoW)GetProcAddress(wi, "SetUrlCacheEntryInfoW");
    fn_RetrFileW = (pfn_RetrieveUrlCacheEntryFileW)GetProcAddress(wi, "RetrieveUrlCacheEntryFileW");
    fn_UnlockFileW = (pfn_UnlockUrlCacheEntryFileW)GetProcAddress(wi, "UnlockUrlCacheEntryFileW");
    fn_RetrStreamW = (pfn_RetrieveUrlCacheEntryStreamW)GetProcAddress(wi, "RetrieveUrlCacheEntryStreamW");
    fn_ReadStream = (pfn_ReadUrlCacheEntryStream)GetProcAddress(wi, "ReadUrlCacheEntryStream");
    fn_UnlockStream = (pfn_UnlockUrlCacheEntryStream)GetProcAddress(wi, "UnlockUrlCacheEntryStream");
    fn_DelCacheW = (pfn_DeleteUrlCacheEntryW)GetProcAddress(wi, "DeleteUrlCacheEntryW");
    CHECK(fn_CreateW && fn_CommitW && fn_SetCacheInfoW && fn_RetrFileW && fn_RetrStreamW, "wininet exports");
    if (!fn_CreateW || !fn_CommitW || !fn_SetCacheInfoW || !fn_RetrFileW || !fn_RetrStreamW) return;

    WCHAR url[128];
    swprintf(url, 128, L"http://wave998.local/cache_%lu", (unsigned long)GetCurrentProcessId());
    WCHAR local_path[MAX_PATH] = { 0 };
    CHECK(fn_CreateW(url, 7, L"txt", local_path, 0), "CreateUrlCacheEntryW");
    HANDLE hf = CreateFileW(local_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW cache file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "wave998", 7, &wr, NULL);
        CloseHandle(hf);
    }
    FILETIME ft = { 0, 0 };
    CHECK(fn_CommitW(url, local_path, ft, ft, 1, L"HTTP/1.1 200 OK\r\n\r\n", 19, L"txt", NULL), "CommitUrlCacheEntryW");

    /* Bad info pointer -> fails cleanly, g_cache_mu NOT deadlocked */
    SetLastError(0);
    CHECK(!fn_SetCacheInfoW(url, (const INET_CACHE_INFO_W *)noaccess, CACHE_ENTRY_HITRATE_FC_) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "SetCacheInfoW noaccess info");

    /* Bad lpHeaderInfo -> fails cleanly */
    INET_CACHE_INFO_W bad;
    memset(&bad, 0, sizeof bad);
    bad.lpHeaderInfo = (LPWSTR)noaccess;
    bad.dwHeaderInfoSize = 8;
    SetLastError(0);
    CHECK(!fn_SetCacheInfoW(url, &bad, CACHE_ENTRY_HEADERINFO_FC_) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "SetCacheInfoW noaccess hdr");

    /* Signed-bit dwHeaderInfoSize (0x80000000u & 0xFFFFFFFFu) -> ERROR_NOT_ENOUGH_MEMORY (no negative int truncation) */
    WCHAR good_hdr[] = L"X-Test: 1\r\n";
    bad.lpHeaderInfo = good_hdr;
    bad.dwHeaderInfoSize = 0x80000000u;
    SetLastError(0);
    CHECK(!fn_SetCacheInfoW(url, &bad, CACHE_ENTRY_HEADERINFO_FC_) &&
          GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "SetCacheInfoW 0x80000000 hdr");
    bad.dwHeaderInfoSize = 0xFFFFFFFFu;
    SetLastError(0);
    CHECK(!fn_SetCacheInfoW(url, &bad, CACHE_ENTRY_HEADERINFO_FC_) &&
          GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "SetCacheInfoW 0xFFFFFFFF hdr");

    /* RetrieveUrlCacheEntryFileW bad cb & bad info */
    BYTE okbuf[4096];
    DWORD cb = sizeof okbuf;
    SetLastError(0);
    CHECK(!fn_RetrFileW(url, okbuf, (DWORD *)readonly, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "RetrieveFileW readonly cb");
    cb = sizeof okbuf;
    SetLastError(0);
    CHECK(!fn_RetrFileW(url, readonly, &cb, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "RetrieveFileW readonly info");

    /* RetrieveUrlCacheEntryStreamW bad cb & bad info (must NOT leak FD or lock_count) */
    cb = sizeof okbuf;
    SetLastError(0);
    CHECK(!fn_RetrStreamW(url, okbuf, (DWORD *)readonly, FALSE, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "RetrieveStreamW readonly cb");
    cb = sizeof okbuf;
    SetLastError(0);
    CHECK(!fn_RetrStreamW(url, readonly, &cb, FALSE, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "RetrieveStreamW readonly info");

    /* Worker-thread liveness proves g_cache_mu is unlocked and lock_count == 0 */
    HANDLE th = CreateThread(NULL, 0, cache_liveness_thread, (LPVOID)url, 0, NULL);
    DWORD w = WaitForSingleObject(th, 5000);
    DWORD code = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    CHECK(w == WAIT_OBJECT_0 && code == 0, "cache liveness thread w=%lu code=%lu", w, code);
    CloseHandle(th);
}

/* ================================================================== 3. WinTrust Catalog Store */

typedef struct {
    HANDLE hcat;
    CRYPTCATMEMBER *mem;
} CatThreadCtx;

static DWORD WINAPI cat_liveness_thread(LPVOID arg)
{
    CatThreadCtx *c = (CatThreadCtx *)arg;
    WCHAR mtag[] = L"MEM1";
    WCHAR atag[] = L"Attr1";
    WCHAR ctag[] = L"CatAttr1";
    BYTE val[4] = { 1, 2, 3, 4 };
    if (CryptCATGetMemberInfo(c->hcat, mtag) != c->mem) return 1;
    CRYPTCATATTRIBUTE *a = CryptCATPutAttrInfo(c->hcat, c->mem, atag, 0x10010001, sizeof val, val);
    if (!a) return 2;
    if (CryptCATGetAttrInfo(c->hcat, c->mem, atag) != a) return 3;
    CRYPTCATATTRIBUTE *ca = CryptCATPutCatAttrInfo(c->hcat, ctag, 0x10010001, sizeof val, val);
    if (!ca) return 4;
    if (CryptCATGetCatAttrInfo(c->hcat, ctag) != ca) return 5;
    return 0;
}

static void test_wintrust_cat(void *noaccess)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR cat_path[MAX_PATH] = { 0 };
    swprintf(cat_path, MAX_PATH, L"%swave998_%lu.cat", tmp_dir, (unsigned long)GetCurrentProcessId());

    HANDLE hcat = CryptCATOpen(cat_path, CRYPTCAT_OPEN_CREATENEW, 0, 0x200, 0);
    CHECK(hcat != INVALID_HANDLE_VALUE && hcat != NULL, "CryptCATOpen");
    if (hcat == INVALID_HANDLE_VALUE || !hcat) return;

    WCHAR mtag[] = L"MEM1";
    CRYPTCATMEMBER *mem = CryptCATPutMemberInfo(hcat, NULL, mtag, NULL, 0x200, 0, NULL);
    CHECK(mem != NULL, "CryptCATPutMemberInfo");

    /* Bad tag pointers on Get*Info (previously faulted while holding global catstore_lock!) */
    SetLastError(0);
    CHECK(CryptCATGetMemberInfo(hcat, (LPWSTR)noaccess) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetMemberInfo noaccess");
    SetLastError(0);
    CHECK(CryptCATGetAttrInfo(hcat, mem, (LPWSTR)noaccess) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetAttrInfo noaccess");
    SetLastError(0);
    CHECK(CryptCATGetCatAttrInfo(hcat, (LPWSTR)noaccess) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCatAttrInfo noaccess");

    /* Bad pointers & huge cbData on PutAttrInfo / PutCatAttrInfo */
    WCHAR atag[] = L"BadAttr";
    BYTE small_buf[8] = { 0 };
    SetLastError(0);
    CHECK(CryptCATPutAttrInfo(hcat, mem, (LPWSTR)noaccess, 0x10010001, 4, small_buf) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutAttrInfo noaccess tag");
    SetLastError(0);
    CHECK(CryptCATPutAttrInfo(hcat, mem, atag, 0x10010001, 64, (BYTE *)noaccess) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutAttrInfo noaccess data");
    SetLastError(0);
    CHECK(CryptCATPutAttrInfo(hcat, mem, atag, 0x10010001, 0x80000000u, small_buf) == NULL &&
          GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "PutAttrInfo 2GiB cbData");

    SetLastError(0);
    CHECK(CryptCATPutCatAttrInfo(hcat, (LPWSTR)noaccess, 0x10010001, 4, small_buf) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutCatAttrInfo noaccess tag");
    SetLastError(0);
    CHECK(CryptCATPutCatAttrInfo(hcat, atag, 0x10010001, 64, (BYTE *)noaccess) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutCatAttrInfo noaccess data");
    SetLastError(0);
    CHECK(CryptCATPutCatAttrInfo(hcat, atag, 0x10010001, 0x80000000u, small_buf) == NULL &&
          GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "PutCatAttrInfo 2GiB cbData");

    /* Worker-thread liveness proves global catstore_lock is completely unblocked */
    CatThreadCtx ctx = { hcat, mem };
    HANDLE th = CreateThread(NULL, 0, cat_liveness_thread, &ctx, 0, NULL);
    DWORD w = WaitForSingleObject(th, 5000);
    DWORD code = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    CHECK(w == WAIT_OBJECT_0 && code == 0, "catstore liveness thread w=%lu code=%lu", w, code);
    CloseHandle(th);

    CHECK(CryptCATClose(hcat), "CryptCATClose");
    DeleteFileW(cat_path);
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(noaccess != NULL && readonly != NULL, "VirtualAlloc guards");
    if (readonly) {
        memset(readonly, 0x20, 4096);
        VirtualProtect(readonly, 4096, PAGE_READONLY, &oldp);
    }

    test_winhttp_websocket(noaccess, readonly);
    test_winhttp_websocket_async_unmap();
    test_wininet_cache(noaccess, readonly);
    test_wintrust_cat(noaccess);

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (readonly) VirtualFree(readonly, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_998 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_998 OK\n");
    return 0;
}
