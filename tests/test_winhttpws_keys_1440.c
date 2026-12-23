/*
 * WebSockets over TLS while the server changes its keys (tests/wss_keys.py). Bugs:
 *   - one read went on through every KeyUpdate the server sent, holding the connection's lock: a server that sends nothing else
 *     blocked every sender
 *   - a KeyUpdate that had to be answered while a sender's record was only half out ended the connection
 *   - no wss:// connection came up at all if the program ignores certificate errors
 * arguments: the server's ports for TLS 1.3 and 1.2
 */
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); InterlockedIncrement(&fails); } } while (0)

static HINTERNET open_ws(HINTERNET con, const WCHAR *path)
{
    DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
    HINTERNET r = WinHttpOpenRequest(con, L"GET", path, NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
    BOOL ok = r && WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof flags) && WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0) &&
              WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    CHECK(ok, "upgrade %ls gle=%lu", path, GetLastError());
    HINTERNET ws = ok ? WinHttpWebSocketCompleteUpgrade(r, 0) : NULL;
    CHECK(!ok || ws, "WinHttpWebSocketCompleteUpgrade gle=%lu", GetLastError());
    if (r) WinHttpCloseHandle(r);
    return ws;
}
static DWORD receive(HINTERNET ws, char *b, DWORD cap)
{
    DWORD n = 0;
    WINHTTP_WEB_SOCKET_BUFFER_TYPE t;
    DWORD e = WinHttpWebSocketReceive(ws, b, cap - 1, &n, &t);
    b[e ? 0 : n] = 0;
    return e;
}
static DWORD WINAPI receiver(void *ws) { char b[64]; return receive(ws, b, sizeof b); }

typedef struct { HINTERNET ws; void *p; DWORD n; WINHTTP_WEB_SOCKET_BUFFER_TYPE type; } send_t;
static DWORD WINAPI sender(void *p) { send_t *s = p; return WinHttpWebSocketSend(s->ws, s->type, s->p, s->n); }

static void flood(HINTERNET con)
{
    HINTERNET ws = open_ws(con, L"/flood/40");
    if (!ws) return;
    HANDLE r = CreateThread(NULL, 0, receiver, ws, 0, NULL);
    Sleep(500);   /* the reader is in the middle of it */
    send_t s = { ws, "x", 1, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE };
    DWORD t0 = GetTickCount(), code = ~0u;
    for (int i = 0; i < 20; i++) {
        HANDLE t = CreateThread(NULL, 0, sender, &s, 0, NULL);
        BOOL done = WaitForSingleObject(t, 20000) == WAIT_OBJECT_0;
        GetExitCodeThread(t, &code);
        CHECK(done && !code, "message %d beside a reader in a flood of KeyUpdates: %s, %lu after %lu ms", i, done ? "sent" : "blocked", code, GetTickCount() - t0);
        if (!done) { CHECK(WaitForSingleObject(t, 40000) == WAIT_OBJECT_0, "the sender never comes back"); break; }
        CloseHandle(t);
    }
    CHECK(WaitForSingleObject(r, 0) == WAIT_TIMEOUT, "the reader is back too early");
    WinHttpCloseHandle(ws);
    CHECK(WaitForSingleObject(r, 20000) == WAIT_OBJECT_0, "the reader does not see the close");
    CloseHandle(r);
}

static void late(HINTERNET con)
{
    enum { SIZE = 12 << 20, N = 20 };   /* more than the sockets hold */
    HINTERNET ws = open_ws(con, L"/late/20");
    if (!ws) return;
    char b[64], want[64], *big = malloc(SIZE);
    for (int i = 0; i < SIZE; i++) big[i] = (char)(i % 251);
    send_t s = { ws, big, SIZE, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE };
    HANDLE t = CreateThread(NULL, 0, sender, &s, 0, NULL);
    DWORD e = 0, code = 0;
    for (int i = 0; i < N && !e; i++) {
        e = receive(ws, b, sizeof b);
        sprintf(want, "%d", i);
        CHECK(!e && !strcmp(b, want), "message %d behind a KeyUpdate, a sender blocked: error %lu, '%s'", i, e, b);
        if (i == N - 2) CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "the big message went out unread");
    }
    if (!e) {
        e = receive(ws, b, sizeof b);
        sprintf(want, "%d ok", SIZE);
        CHECK(!e && !strcmp(b, want), "the big message: error %lu, '%s', want '%s'", e, b, want);
        CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && !code, "send of the big message: %lu", code);
    }
    WinHttpCloseHandle(ws);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0, "the sender does not see the close");
    CloseHandle(t);
    free(big);
}

static void gone(HINTERNET con)
{
    HINTERNET ws = open_ws(con, L"/gone/0");
    if (!ws) return;
    char b[64];
    DWORD e = receive(ws, b, sizeof b);
    CHECK(!e && !strcmp(b, "bye"), "the last message: error %lu, '%s'", e, b);
    HANDLE t = CreateThread(NULL, 0, receiver, ws, 0, NULL);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &e) && e == ERROR_WINHTTP_CONNECTION_ERROR, "receive after the end: %lu", e);
    CloseHandle(t);
    WinHttpCloseHandle(ws);
}

/* TLS 1.2: sender and reader share the handshake that the server asks for */
static void reneg(HINTERNET con)
{
    enum { SIZE = 1 << 20 };
    HINTERNET ws = open_ws(con, L"/reneg/20");
    if (!ws) return;
    char b[64], *big = malloc(SIZE);
    for (int i = 0; i < SIZE; i++) big[i] = (char)(i % 251);
    for (int i = 0; i < 20; i++) {
        send_t s = { ws, big, SIZE - i, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE };
        char want[64];
        DWORD code = 0;
        HANDLE t = CreateThread(NULL, 0, sender, &s, 0, NULL);
        DWORD e = receive(ws, b, sizeof b);
        sprintf(want, "%d ok", SIZE - i);
        CHECK(!e && !strcmp(b, want), "renegotiation %d: error %lu, '%s'", i, e, b);
        CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && !code, "send in renegotiation %d: %lu", i, code);
        CloseHandle(t);
        if (e) break;
    }
    WinHttpCloseHandle(ws);
    free(big);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    HINTERNET ses = WinHttpOpen(L"keys", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0), con = ses ? WinHttpConnect(ses, L"127.0.0.1", (INTERNET_PORT)atoi(argv[1]), 0) : NULL;
    CHECK(con, "session gle=%lu", GetLastError());
    gone(con);
    late(con);
    flood(con);
    WinHttpCloseHandle(con);
    con = WinHttpConnect(ses, L"127.0.0.1", (INTERNET_PORT)atoi(argv[2]), 0);
    reneg(con);
    WinHttpCloseHandle(con); WinHttpCloseHandle(ses);
    if (fails) { printf("TEST_WINHTTPWS_KEYS_1440: %ld failures\n", fails); return 1; }
    printf("TEST_WINHTTPWS_KEYS_1440 OK\n");
    return 0;
}
