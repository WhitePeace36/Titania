/* WinHTTP WebSockets (WinHttpWebSocketCompleteUpgrade/Send/Receive/Shutdown/Close/QueryCloseStatus),
 * sync and async, against a WebSocket server in this test (Winsock, loopback only). The server checks
 * what the client sends (masking, opcodes, FIN, close payloads) and scripts what it sends back. */
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifndef WINHTTP_HANDLE_TYPE_WEBSOCKET
#define WINHTTP_HANDLE_TYPE_WEBSOCKET 5   /* Win11 26100 (classified.tsv:23723) */
#endif

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fails++; } } while (0)

/* ---- SHA-1 and base64 for Sec-WebSocket-Accept ---- */
static void sha1(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++) w[i] = (unsigned)b[off + 4 * i] << 24 | (unsigned)b[off + 4 * i + 1] << 16 | (unsigned)b[off + 4 * i + 2] << 8 | b[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) { unsigned x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = x << 1 | x >> 31; }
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
    for (int i = 0; i < 5; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (unsigned char)(h[i] >> (24 - 8 * j));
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

/* ---- the server ---- */
static SOCKET lsock;
static USHORT lport;
static int recv_all(SOCKET s, void *p, int n) { char *b = p; while (n) { int k = recv(s, b, n, 0); if (k <= 0) return 0; b += k; n -= k; } return 1; }
static void send_frame(SOCKET s, int op, int fin, const void *p, int n)
{
    unsigned char h[4]; int hl = 2;
    h[0] = (unsigned char)((fin ? 0x80 : 0) | op);
    if (n < 126) h[1] = (unsigned char)n; else { h[1] = 126; h[2] = (unsigned char)(n >> 8); h[3] = (unsigned char)n; hl = 4; }
    send(s, (const char *)h, hl, 0);
    if (n) send(s, p, n, 0);
}
/* a client frame: 0 on EOF; checks that the client masked it */
static int read_frame(SOCKET s, int *op, int *fin, unsigned char *buf, int cap)
{
    unsigned char h[2], m[4];
    if (!recv_all(s, h, 2)) return 0;
    *op = h[0] & 15; *fin = !!(h[0] & 0x80);
    int n = h[1] & 127;
    CHECK(h[1] & 0x80, "client frame not masked");
    if (n == 126) { unsigned char e[2]; recv_all(s, e, 2); n = e[0] << 8 | e[1]; }
    if (h[1] & 0x80) recv_all(s, m, 4); else memset(m, 0, 4);
    if (n > cap) return 0;
    if (n && !recv_all(s, buf, n)) return 0;
    for (int i = 0; i < n; i++) buf[i] ^= m[i & 3];
    return n + 1;   /* length + 1, so an empty frame is not EOF */
}
static int scenario, bad_kind;
static char seen[4096];   /* what the server saw, for the main thread to check */
static void note(const char *fmt, int a, const unsigned char *p, int n)
{
    char line[256];
    snprintf(line, sizeof line, fmt, a, n, n, p);
    strncat(seen, line, sizeof seen - strlen(seen) - 1);
}
static DWORD WINAPI server(void *unused)
{
    (void)unused;
    for (;;) {
        SOCKET c = accept(lsock, NULL, NULL);
        if (c == INVALID_SOCKET) return 0;
        char req[4096]; int got = 0;
        while (got < (int)sizeof req - 1) { int k = recv(c, req + got, sizeof req - 1 - got, 0); if (k <= 0) break; got += k; req[got] = 0; if (strstr(req, "\r\n\r\n")) break; }
        req[got] = 0;
        if (strstr(req, "GET /refuse")) {   /* no upgrade */
            const char *r = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno";
            send(c, r, (int)strlen(r), 0); closesocket(c); continue;
        }
        char *k = strstr(req, "Sec-WebSocket-Key: "), key[128] = "";
        if (!k) k = strstr(req, "sec-websocket-key: ");
        if (k) { k += 19; int i = 0; while (k[i] && k[i] != '\r' && i < 100) { key[i] = k[i]; i++; } key[i] = 0; }
        strcat(key, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        unsigned char dg[20]; char acc[64]; sha1((unsigned char *)key, strlen(key), dg); base64(dg, 20, acc);
        char resp[512];
        snprintf(resp, sizeof resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Test: ws\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc);
        send(c, resp, (int)strlen(resp), 0);
        seen[0] = 0;
        if (strstr(req, "X-Custom: 1")) strcat(seen, "hdr;");
        unsigned char buf[70000]; int op, fin, n;
        if (scenario == 0) {   /* echo every data frame back (opcode, FIN); a ping first; then server close */
            send_frame(c, 9, 1, "pi", 2);
            while ((n = read_frame(c, &op, &fin, buf, sizeof buf))) {
                n--;
                note("op%d len%d %.*s;", op, buf, n);
                if (op == 10) continue;
                if (op == 8) { send_frame(c, 8, 1, buf, n); break; }   /* the client closed: answer */
                send_frame(c, op, fin, buf, n);
            }
        } else if (scenario == 1) {   /* server-initiated close after a fragmented text message */
            send_frame(c, 1, 0, "hel", 3); send_frame(c, 0, 0, "", 0); send_frame(c, 0, 1, "lo", 2);
            unsigned char cl[] = { 0x03, 0xE9, 'b', 'y', 'e' };   /* 1001 "bye" */
            send_frame(c, 8, 1, cl, sizeof cl);
            while ((n = read_frame(c, &op, &fin, buf, sizeof buf))) { n--; note("op%d len%d %.*s;", op, buf, n); if (op == 8) break; }
        } else if (scenario == 3) {   /* a frame that breaks RFC 6455 (bad_kind), after one good message */
            send_frame(c, 1, 1, "ok", 2);
            static const unsigned char rsv[] = { 0xC1, 0x01, 'x' }, masked[] = { 0x81, 0x81, 1, 2, 3, 4, 'x' ^ 1 },
                huge[] = { 0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1, 'x' }, inside[] = { 0x01, 0x01, 'a', 0x82, 0x01, 'b' };
            const unsigned char *bf[] = { rsv, masked, huge, inside }; int bl[] = { sizeof rsv, sizeof masked, sizeof huge, sizeof inside };
            send(c, (const char *)bf[bad_kind], bl[bad_kind], 0);
            while ((n = read_frame(c, &op, &fin, buf, sizeof buf))) { n--; note("op%d len%d %.*s;", op, buf, n); }
        } else if (scenario == 4) {   /* reads nothing for a while (a large send blocks), then notes headers and lengths only */
            Sleep(500);
            for (;;) {
                unsigned char h[2], m[4]; unsigned long long len;
                if (!recv_all(c, h, 2)) break;
                len = h[1] & 127;
                if (len == 126) { unsigned char e[2]; recv_all(c, e, 2); len = e[0] << 8 | e[1]; }
                else if (len == 127) { unsigned char e[8]; recv_all(c, e, 8); len = 0; for (int i = 0; i < 8; i++) len = len << 8 | e[i]; }
                recv_all(c, m, 4);
                for (unsigned long long left = len; left; ) { int k = left > sizeof buf ? (int)sizeof buf : (int)left; if (!recv_all(c, buf, k)) break; left -= k; }
                { char l[64]; snprintf(l, sizeof l, "op%d len%llu;", h[0] & 15, len); strncat(seen, l, sizeof seen - strlen(seen) - 1); }
                if ((h[0] & 15) == 8) { send_frame(c, 8, 1, "", 0); break; }
            }
        } else if (scenario == 2) {   /* never answers: the client's blocked receive must end on close */
            while ((n = read_frame(c, &op, &fin, buf, sizeof buf))) { n--; note("op%d len%d %.*s;", op, buf, n); }
        }
        Sleep(50);
        closesocket(c);
    }
}

static HINTERNET sess, conn;
static HINTERNET upgrade(const WCHAR *path, DWORD *status)
{
    HINTERNET r = WinHttpOpenRequest(conn, L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    CHECK(r, "OpenRequest");
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "upgrade option");
    CHECK(WinHttpAddRequestHeaders(r, L"X-Custom: 1", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD), "header");
    CHECK(WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0), "send");
    CHECK(WinHttpReceiveResponse(r, NULL), "receive");
    DWORD code = 0, len = sizeof code;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &code, &len, NULL);
    *status = code;
    return r;
}

static void sync_tests(void)
{
    DWORD code;
    /* misuse before any upgrade */
    HINTERNET plain = WinHttpOpenRequest(conn, L"GET", L"/x", NULL, NULL, NULL, 0);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpWebSocketCompleteUpgrade(plain, 0) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "upgrade before send");
    /* asked for the upgrade, but never sent: ERROR_INVALID_OPERATION (Windows 26100) */
    HINTERNET unsent = WinHttpOpenRequest(conn, L"GET", L"/x", NULL, NULL, NULL, 0);
    CHECK(unsent && WinHttpSetOption(unsent, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "upgrade option");
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpWebSocketCompleteUpgrade(unsent, 0) && GetLastError() == ERROR_INVALID_OPERATION, "upgrade unsent");
    if (unsent) WinHttpCloseHandle(unsent);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSetOption(conn, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "option on a connection");
    CHECK(WinHttpWebSocketSend(plain, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "send on a request");
    CHECK(WinHttpWebSocketSend(NULL, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_HANDLE, "send on NULL");
    WinHttpCloseHandle(plain);
    /* the server refuses: no 101, no WebSocket */
    HINTERNET rr = upgrade(L"/refuse", &code);
    CHECK(code == 400, "refused status %lu", code);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpWebSocketCompleteUpgrade(rr, 0) && GetLastError() == ERROR_INVALID_OPERATION, "upgrade of a 400");   /* Win11 26100 (winhttpws:195) */
    WinHttpCloseHandle(rr);

    scenario = 0;
    HINTERNET r = upgrade(L"/echo", &code);
    CHECK(code == 101, "status %lu", code);
    WCHAR xt[16]; DWORD xl = sizeof xt;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Test", xt, &xl, NULL) && !wcscmp(xt, L"ws"), "upgrade response headers");
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(r, 0x1234);
    CHECK(ws != NULL, "CompleteUpgrade");
    CHECK(!WinHttpWebSocketCompleteUpgrade(r, 0) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "second upgrade");
    WinHttpCloseHandle(r);   /* the socket outlives its request */
    DWORD ht = 0, hl = sizeof ht;
    CHECK(WinHttpQueryOption(ws, WINHTTP_OPTION_HANDLE_TYPE, &ht, &hl) && ht == WINHTTP_HANDLE_TYPE_WEBSOCKET, "handle type %lu", ht);

    /* messages round trip; the server's ping got a pong */
    char buf[128]; DWORD got = 0; WINHTTP_WEB_SOCKET_BUFFER_TYPE type = 99;
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, "hello", 5), "send text");
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && got == 5 && type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE && !memcmp(buf, "hello", 5), "echo text got %lu type %d", got, type);
    /* a small buffer: the message comes in fragments, the last one typed MESSAGE */
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "\x01\x02\x03\x04\x05", 5), "send binary");
    CHECK(!WinHttpWebSocketReceive(ws, buf, 2, &got, &type) && got == 2 && type == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE, "part 1 %lu %d", got, type);
    CHECK(!WinHttpWebSocketReceive(ws, buf + 2, 2, &got, &type) && got == 2 && type == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE, "part 2");
    CHECK(!WinHttpWebSocketReceive(ws, buf + 4, 2, &got, &type) && got == 1 && type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE && buf[4] == 5, "part 3 %lu %d", got, type);
    /* sending fragments: FIN only on the MESSAGE piece, continuation opcodes; the type may not change */
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE, "ab", 2), "fragment 1");
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_PARAMETER, "type switch inside a message");
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, "cd", 2), "fragment 2");
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && got == 2 && type == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE, "echo frag 1");
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && got == 2 && type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE && !memcmp(buf, "cd", 2), "echo frag 2");
    /* a large message (16-bit length) */
    static char big[40000]; for (int i = 0; i < (int)sizeof big; i++) big[i] = (char)i;
    static char bigr[40000]; DWORD total = 0;
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, big, sizeof big), "send big");
    do { CHECK(!WinHttpWebSocketReceive(ws, bigr + total, sizeof bigr - total, &got, &type), "recv big"); total += got; } while (type == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE && got);
    CHECK(total == sizeof big && !memcmp(big, bigr, sizeof big), "big echo %lu", total);
    /* an empty message */
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, NULL, 0), "send empty");
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && got == 0 && type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "empty echo");
    /* misuse */
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_PARAMETER, "send CLOSE type");
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, NULL, 3) == ERROR_INVALID_PARAMETER, "NULL buffer");
    CHECK(WinHttpWebSocketReceive(ws, buf, 0, &got, &type) == ERROR_INVALID_PARAMETER, "zero receive buffer");
    USHORT st; DWORD rl;
    CHECK(WinHttpWebSocketQueryCloseStatus(ws, &st, buf, sizeof buf, &rl) == ERROR_INVALID_OPERATION, "close status before close");
    CHECK(WinHttpWebSocketClose(ws, 1000, buf, 124) == ERROR_INVALID_PARAMETER, "reason too long");
    /* client close: our close frame, then the peer's; its status is the close status */
    CHECK(!WinHttpWebSocketClose(ws, 1000, "done", 4), "close");
    CHECK(!WinHttpWebSocketQueryCloseStatus(ws, &st, buf, sizeof buf, &rl) && st == 1000 && rl == 4 && !memcmp(buf, "done", 4), "close status %u %lu", st, rl);
    CHECK(WinHttpWebSocketQueryCloseStatus(ws, &st, buf, 2, &rl) == ERROR_INSUFFICIENT_BUFFER && rl == 4, "short reason buffer");
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_OPERATION, "send after close");
    CHECK(WinHttpWebSocketClose(ws, 1000, NULL, 0) == ERROR_INVALID_OPERATION, "second close");
    WinHttpCloseHandle(ws);
    Sleep(100);
    CHECK(!strncmp(seen, "hdr;", 4) && strstr(seen, "op10 len2 pi;") && strstr(seen, "op1 len5 hello;"), "server saw: %s", seen);   /* the pong: when the ping is read */
    CHECK(strstr(seen, "op1 len2 ab;op0 len2 cd;") != NULL, "fragments as sent: %s", seen);
    CHECK(strstr(seen, ";op8 len6 \x03\xe8" "done;") != NULL, "close frame: %s", seen);
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_HANDLE, "closed handle");

    /* server-initiated close: fragments of one message, then CLOSE; the close status is the server's */
    scenario = 1;
    r = upgrade(L"/srvclose", &code);
    ws = WinHttpWebSocketCompleteUpgrade(r, 0);
    WinHttpCloseHandle(r);
    char msg[16] = ""; DWORD at = 0;
    do { CHECK(!WinHttpWebSocketReceive(ws, msg + at, sizeof msg - at, &got, &type), "recv piece"); at += got; } while (type == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE);
    CHECK(type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE && at == 5 && !memcmp(msg, "hello", 5), "reassembled %lu %d", at, type);
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE && got == 0, "close type %d", type);
    CHECK(!WinHttpWebSocketQueryCloseStatus(ws, &st, buf, sizeof buf, &rl) && st == 1001 && rl == 3 && !memcmp(buf, "bye", 3), "server close status %u", st);
    CHECK(WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) == ERROR_INVALID_OPERATION, "receive after close frame");
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_OPERATION, "send after close frame");
    CHECK(!WinHttpWebSocketClose(ws, 1000, NULL, 0), "answer close");   /* sends our close, does not wait again */
    WinHttpCloseHandle(ws);
    Sleep(100);
    CHECK(!strcmp(seen, "hdr;op8 len2 \x03\xe8;"), "server saw our close: %s", seen);

    /* shutdown: our close only; receiving goes on until the peer's close */
    scenario = 0;
    r = upgrade(L"/shutdown", &code);
    ws = WinHttpWebSocketCompleteUpgrade(r, 0);
    WinHttpCloseHandle(r);
    CHECK(!WinHttpWebSocketShutdown(ws, 1005, NULL, 0), "shutdown");   /* EMPTY status: no payload */
    CHECK(WinHttpWebSocketShutdown(ws, 1000, NULL, 0) == ERROR_INVALID_OPERATION, "second shutdown");
    CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "x", 1) == ERROR_INVALID_OPERATION, "send after shutdown");
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE, "peer close after shutdown %d", type);
    CHECK(!WinHttpWebSocketQueryCloseStatus(ws, &st, buf, sizeof buf, &rl) && st == 1005 && rl == 0, "empty close status %u", st);
    WinHttpCloseHandle(ws);

}

struct blocked { HINTERNET ws; DWORD ret; char buf[16]; };
static DWORD WINAPI blocked_receiver(void *p)
{
    struct blocked *b = p; DWORD got; WINHTTP_WEB_SOCKET_BUFFER_TYPE type;
    b->ret = WinHttpWebSocketReceive(b->ws, b->buf, sizeof b->buf, &got, &type);
    return 0;
}
static void close_ends_receive(void)
{
    DWORD code;
    scenario = 2;
    HINTERNET r = upgrade(L"/silent", &code);
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(r, 0);
    WinHttpCloseHandle(r);
    struct blocked b = { ws, 0xdead };
    HANDLE t = CreateThread(NULL, 0, blocked_receiver, &b, 0, NULL);
    Sleep(200);
    CHECK(b.ret == 0xdead, "receive returned early: %lu", b.ret);
    CHECK(WinHttpCloseHandle(ws), "close handle");
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "blocked receive did not end");
    CHECK(b.ret == ERROR_WINHTTP_OPERATION_CANCELLED || b.ret == ERROR_INVALID_HANDLE, "blocked receive ret %lu", b.ret);
    CloseHandle(t);
}

/* bug (round 2 review F8): frames that break RFC 6455 were taken as data: reserved bits set, a masked
 * server frame, a 64-bit length with the top bit set, a new data message inside a fragmented one. The
 * connection fails, for this and every later receive. */
static void protocol_errors(void)
{
    DWORD code, got; WINHTTP_WEB_SOCKET_BUFFER_TYPE type; char buf[64];
    scenario = 3;
    for (bad_kind = 0; bad_kind < 4; bad_kind++) {
        HINTERNET r = upgrade(L"/bad", &code);
        HINTERNET ws = WinHttpWebSocketCompleteUpgrade(r, 0);
        WinHttpCloseHandle(r);
        CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) && got == 2 && type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, "good message first (%d)", bad_kind);
        DWORD e = WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type);
        if (bad_kind == 3 && !e) e = WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type);   /* the open fragment "a" comes first */
        CHECK(e == ERROR_WINHTTP_INVALID_SERVER_RESPONSE, "bad frame %d: %lu", bad_kind, e);
        CHECK(WinHttpWebSocketReceive(ws, buf, sizeof buf, &got, &type) == ERROR_WINHTTP_INVALID_SERVER_RESPONSE, "and after it (%d)", bad_kind);
        WinHttpCloseHandle(ws);
    }
    scenario = 0;
}
/* bug (round 2 review F9): a sync WinHttpWebSocketClose refused while a receive ran on another thread
 * still switched the socket to closed (sends failed afterwards), and one that passed the check could
 * run its wait beside the receive */
static void close_while_receiving(void)
{
    DWORD code;
    scenario = 2;
    HINTERNET r = upgrade(L"/silent2", &code);
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(r, 0);
    WinHttpCloseHandle(r);
    struct blocked b = { ws, 0xdead };
    HANDLE t = CreateThread(NULL, 0, blocked_receiver, &b, 0, NULL);
    Sleep(200);
    CHECK(WinHttpWebSocketClose(ws, 1000, NULL, 0) == ERROR_INVALID_OPERATION, "close beside a receive");
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "s", 1), "send after the refused close");
    Sleep(100);
    CHECK(strstr(seen, "op2 len1 s;") != NULL, "server saw %s", seen);
    WinHttpCloseHandle(ws);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "receive ended");
    CloseHandle(t);
    scenario = 0;
}

/* ---- async ---- */
static HANDLE ev;
static volatile DWORD last_status, last_bytes, last_type, last_err, last_op, closing, close_reads, close_completes;
static void CALLBACK cb(HINTERNET h, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) { closing++; return; }
    if (status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE || status == WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE) {
        WINHTTP_WEB_SOCKET_STATUS *s = info; last_bytes = s->dwBytesTransferred; last_type = s->eBufferType;
        if (status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE && s->eBufferType == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) close_reads++;
    } else if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
        WINHTTP_WEB_SOCKET_ASYNC_RESULT *r = info; last_err = r->AsyncResult.dwError; last_op = r->Operation;
    } else if (status == WINHTTP_CALLBACK_STATUS_CLOSE_COMPLETE) close_completes++;
    else if (status != WINHTTP_CALLBACK_STATUS_CLOSE_COMPLETE && status != WINHTTP_CALLBACK_STATUS_SHUTDOWN_COMPLETE) return;
    last_status = status;
    SetEvent(ev);
}
static DWORD wait_cb(void) { DWORD r = WaitForSingleObject(ev, 5000); return r ? 0 : last_status; }
static void async_tests(void)
{
    DWORD code;
    scenario = 0;
    HINTERNET r = upgrade(L"/async", &code);
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(r, 7);
    WinHttpCloseHandle(r);
    /* the socket of a sync session is sync: an async session's own */
    HINTERNET as = WinHttpOpen(L"T", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    WinHttpCloseHandle(ws);
    HINTERNET ac = WinHttpConnect(as, L"127.0.0.1", lport, 0);
    ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    r = WinHttpOpenRequest(ac, L"GET", L"/async", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "option");
    /* the request part synchronously enough: wait for its callbacks with a simple callback */
    WinHttpSetStatusCallback(r, cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "async send");
    Sleep(300);
    CHECK(WinHttpReceiveResponse(r, NULL), "async receive response");
    Sleep(300);
    ws = WinHttpWebSocketCompleteUpgrade(r, 7);
    CHECK(ws != NULL, "async upgrade");
    WinHttpCloseHandle(r);
    if (!ws) return;
    WinHttpSetStatusCallback(ws, cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    ResetEvent(ev);
    char data[] = "async!";
    CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, data, 6), "async ws send");
    memcpy(data, "XXXXXX", 6);   /* the call copied it */
    CHECK(wait_cb() == WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE && last_bytes == 6 && last_type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE, "write complete %lx", last_status);
    char buf[32];
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, NULL, NULL), "async ws receive");
    DWORD dummy, t2;
    CHECK(WinHttpWebSocketReceive(ws, buf, sizeof buf, &dummy, (WINHTTP_WEB_SOCKET_BUFFER_TYPE *)&t2) == ERROR_INVALID_OPERATION, "second pending receive");
    CHECK(wait_cb() == WINHTTP_CALLBACK_STATUS_READ_COMPLETE && last_bytes == 6 && !memcmp(buf, "async!", 6), "read complete %lx %lu", last_status, last_bytes);
    /* bug: with a receive pending, the async close queued its close frame behind that receive, which
       waited for the server, which waited for the close: neither ever came */
    close_reads = close_completes = 0;
    CHECK(!WinHttpWebSocketReceive(ws, buf, sizeof buf, NULL, NULL), "pending receive");
    Sleep(100);
    CHECK(!WinHttpWebSocketClose(ws, 1000, "x", 1), "async close");
    for (int i = 0; i < 300 && !close_completes; i++) Sleep(10);
    CHECK(close_reads == 1 && close_completes == 1, "close with a receive pending: reads %lu completes %lu", close_reads, close_completes);
    USHORT st; DWORD rl;
    CHECK(!WinHttpWebSocketQueryCloseStatus(ws, &st, buf, sizeof buf, &rl) && st == 1000 && rl == 1, "async close status");
    closing = 0;
    WinHttpCloseHandle(ws);
    for (int i = 0; i < 100 && !closing; i++) Sleep(10);
    CHECK(closing == 1, "HANDLE_CLOSING %lu", closing);

    /* bug (round 2 review F9): a second send refused while one was pending still switched the
       fragmentation state, so the next message went out as a continuation (opcode 0) */
    scenario = 4;
    r = WinHttpOpenRequest(ac, L"GET", L"/slow", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "option");
    WinHttpSetStatusCallback(r, cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "async send 2");
    Sleep(300);
    CHECK(WinHttpReceiveResponse(r, NULL), "async receive response 2");
    Sleep(300);
    ws = WinHttpWebSocketCompleteUpgrade(r, 7);
    CHECK(ws != NULL, "async upgrade 2");
    WinHttpCloseHandle(r);
    if (ws) {
        WinHttpSetStatusCallback(ws, cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        ResetEvent(ev);
        DWORD bigl = 32 << 20; char *bigb = calloc(1, bigl);   /* more than the socket buffers: the send stays pending until the server reads */
        CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, bigb, bigl), "big async send");
        CHECK(WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE, "a", 1) == ERROR_INVALID_OPERATION, "second send while pending");
        CHECK(wait_cb() == WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE && last_bytes == bigl, "big write complete %lx %lu", last_status, last_bytes);
        CHECK(!WinHttpWebSocketSend(ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, "b", 1), "next send");
        CHECK(wait_cb() == WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE && last_bytes == 1, "next write complete");
        close_completes = 0;
        /* Audit High #14: async WinHttpWebSocketShutdown with reason==NULL && len==0 must not trigger std::string UB */
        CHECK(!WinHttpWebSocketShutdown(ws, 1000, NULL, 0), "async shutdown NULL reason");
        CHECK(wait_cb() == WINHTTP_CALLBACK_STATUS_SHUTDOWN_COMPLETE, "async shutdown complete %#lx", last_status);
        CHECK(!WinHttpWebSocketClose(ws, 1000, NULL, 0), "close 2");
        for (int i = 0; i < 300 && !close_completes; i++) Sleep(10);
        CHECK(strstr(seen, "op2 len33554432;op2 len1;op8 len2;") != NULL, "opcodes after a refused send: %s", seen);
        WinHttpCloseHandle(ws);
        free(bigb);
    }
    scenario = 0;
    WinHttpCloseHandle(ac); WinHttpCloseHandle(as);
    CloseHandle(ev);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* the lines so far also when a hang is killed */
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    lsock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(lsock, (struct sockaddr *)&a, sizeof a); int al = sizeof a; getsockname(lsock, (struct sockaddr *)&a, &al); listen(lsock, 4);
    lport = ntohs(a.sin_port);
    HANDLE st = CreateThread(NULL, 0, server, NULL, 0, NULL);
    sess = WinHttpOpen(L"TitaniaWS/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    conn = WinHttpConnect(sess, L"127.0.0.1", lport, 0);
    sync_tests();
    close_ends_receive();
    protocol_errors();
    close_while_receiving();
    async_tests();
    WinHttpCloseHandle(conn); WinHttpCloseHandle(sess);
    closesocket(lsock);
    WaitForSingleObject(st, 2000);
    if (!fails) printf("WINHTTPWS OK\n");
    return fails;
}
