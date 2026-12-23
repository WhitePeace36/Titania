/*
 * Time limits of HTTP requests, two groups:
 * dead (tests/name_server.sh, where the name server answers nobody and a lookup takes 3 s): WS-10, a request whose time was up, or whose
 *   handle was closed, came back only when libcurl's lookup thread ended. INFERRED that Windows is in time (documented for the timeouts).
 * limits: HC-2, the receive time limit starts again with every piece of the answer, also within a line of its head (recorded:
 *   run14/p2, p3 and p4_sweep149_win26100_{x64,x86}.tsv, q1440.drip.{WinHTTP,WinINet}.receive_timeout_1000.{body,head}: all 40 bytes, x64 as x86.
 *   The rows with 12002 for .head are Titania's own, p2_sweep149_titania-9bdeee4b9_*.tsv, not Windows'); and it does not run while the request still goes out.
 * gone (tests/name_server.sh): the network goes away under a kept connection: the limit counts once. And the program lives on when the
 *   lookup that a request left behind ends.
 * stuck: a server that stops taking the request, though its TCP still answers, ends with 12002 all the same.
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <msxml6.h>
#include <stdio.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); InterlockedIncrement(&fails); } } while (0)
/* one program: WinINet's header and WinHTTP's do not go together */
typedef void *WINAPI open_fn(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
typedef void *WINAPI connect_fn(void *, const WCHAR *, WORD, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR);
typedef void *WINAPI request_fn(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD, DWORD_PTR);
typedef BOOL WINAPI option_fn(void *, DWORD, void *, DWORD);
typedef BOOL WINAPI send_fn(void *, const WCHAR *, DWORD, void *, DWORD);
typedef BOOL WINAPI read_fn(void *, void *, DWORD, DWORD *);
typedef BOOL WINAPI close_fn(void *);
static open_fn *inet_open; static connect_fn *inet_connect; static request_fn *inet_request; static option_fn *inet_option; static send_fn *inet_send; static read_fn *inet_read; static close_fn *inet_close;

#define SOON 1500   /* limits of 300 ms, libcurl looks at them every second; the lookup takes 3000 */
static int port;

static HINTERNET request(HINTERNET *s, HINTERNET *c, const WCHAR *host, int p, const WCHAR *verb, const WCHAR *path, int limit, int receive)
{
    *s = WinHttpOpen(L"test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(WinHttpSetTimeouts(*s, limit, limit, limit, receive), "timeouts: %lu", GetLastError());
    *c = WinHttpConnect(*s, host, p, 0);
    return WinHttpOpenRequest(*c, verb, path, NULL, NULL, NULL, 0);
}
static DWORD WINAPI winhttp_limit(void *websocket)
{
    HINTERNET s, c, r = request(&s, &c, L"a.titania.test", 80, L"GET", L"/", 300, 300);
    if (websocket) CHECK(WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "upgrade: %lu", GetLastError());
    ULONGLONG t = GetTickCount64();
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0);
    DWORD e = GetLastError(), sent = (DWORD)(GetTickCount64() - t);
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    DWORD all = (DWORD)(GetTickCount64() - t);
    printf("WinHTTP%s: %lu after %lu ms, closed after %lu ms\n", websocket ? " WebSocket" : "", e, sent, all);
    CHECK(!ok && e == ERROR_WINHTTP_TIMEOUT && all < SOON, "limit of 300 ms%s: %d/%lu after %lu ms, closed after %lu ms", websocket ? ", WebSocket" : "", ok, e, sent, all);
    return 0;
}
static HANDLE answered;
static DWORD WINAPI close_stuck(void *h)
{
    WaitForSingleObject(answered, 4500);
    WinHttpCloseHandle(h);
    return 0;
}
static DWORD WINAPI close_later(void *h)
{
    Sleep(300);
    WinHttpCloseHandle(h);
    return 0;
}
static DWORD WINAPI winhttp_close(void *arg)
{
    HINTERNET s, c, r = request(&s, &c, L"b.titania.test", 80, L"GET", L"/", 20000, 20000);
    (void)arg;
    ULONGLONG t = GetTickCount64();
    HANDLE th = CreateThread(NULL, 0, close_later, r, 0, NULL);
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0);
    DWORD e = GetLastError(), sent = (DWORD)(GetTickCount64() - t);
    printf("WinHTTP, closed after 300 ms: %lu after %lu ms\n", e, sent);
    CHECK(!ok && e == ERROR_WINHTTP_OPERATION_CANCELLED && sent < SOON, "closed after 300 ms: %d/%lu after %lu ms", ok, e, sent);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return 0;
}
static DWORD WINAPI wininet_limit(void *arg)
{
    DWORD ms = 300, once = 1;
    void *s = inet_open(L"test", 1 /* DIRECT */, NULL, NULL, 0);
    (void)arg;
    CHECK(inet_option(s, 2 /* CONNECT_TIMEOUT */, &ms, 4) && inet_option(s, 3 /* CONNECT_RETRIES */, &once, 4), "options: %lu", GetLastError());
    void *c = inet_connect(s, L"c.titania.test", 80, NULL, NULL, 3 /* HTTP */, 0, 0), *r = inet_request(c, L"GET", L"/", NULL, NULL, NULL, 0x84000000 /* RELOAD, NO_CACHE_WRITE */, 0);
    ULONGLONG t = GetTickCount64();
    BOOL ok = inet_send(r, NULL, 0, NULL, 0);
    DWORD e = GetLastError();
    inet_close(r); inet_close(c); inet_close(s);
    DWORD all = (DWORD)(GetTickCount64() - t);
    printf("WinINet: %lu, closed after %lu ms\n", e, all);
    CHECK(!ok && e == 12002 && all < SOON, "WinINet, limit of 300 ms: %d/%lu, closed after %lu ms", ok, e, all);
    return 0;
}
static DWORD WINAPI msxml_limit(void *arg)
{
    static const GUID clsid = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };   /* ServerXMLHTTP60 */
    static const GUID iid = { 0x2e9196bf, 0x13ba, 0x4dd4, { 0x91, 0xca, 0x6c, 0x57, 0x1f, 0x28, 0x14, 0x95 } };   /* IServerXMLHTTPRequest */
    IServerXMLHTTPRequest *x = NULL;
    VARIANT none = { .vt = VT_ERROR, .scode = DISP_E_PARAMNOTFOUND }, async = { .vt = VT_BOOL };
    BSTR verb = SysAllocString(L"GET"), url = SysAllocString(L"http://d.titania.test/");
    (void)arg;
    CoInitialize(NULL);
    HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid, (void **)&x);
    CHECK(hr == S_OK, "ServerXMLHTTP: %#lx", hr);
    if (hr == S_OK) {
        CHECK(IServerXMLHTTPRequest_open(x, verb, url, async, none, none) == S_OK && IServerXMLHTTPRequest_setTimeouts(x, 300, 300, 300, 300) == S_OK, "open");
        ULONGLONG t = GetTickCount64();
        hr = IServerXMLHTTPRequest_send(x, none);
        IServerXMLHTTPRequest_Release(x);
        DWORD all = (DWORD)(GetTickCount64() - t);
        printf("ServerXMLHTTP: %#lx, released after %lu ms\n", hr, all);
        CHECK(hr == (HRESULT)0x80072EE2 && all < SOON, "ServerXMLHTTP, limit of 300 ms: %#lx, released after %lu ms", hr, all);
    }
    SysFreeString(verb); SysFreeString(url);
    CoUninitialize();
    return 0;
}
static DWORD WINAPI crl_limit(void *arg)
{
    void *crl = NULL;
    (void)arg;
    ULONGLONG t = GetTickCount64();
    BOOL ok = CryptRetrieveObjectByUrlA("http://e.titania.test/ca.crl", CONTEXT_OID_CRL, CRYPT_WIRE_ONLY_RETRIEVAL, 300, &crl, NULL, NULL, NULL, NULL);
    DWORD e = GetLastError(), all = (DWORD)(GetTickCount64() - t);
    printf("CryptRetrieveObjectByUrl: %lu after %lu ms\n", e, all);
    CHECK(!ok && all < SOON, "CryptRetrieveObjectByUrl, limit of 300 ms: %d/%lu after %lu ms", ok, e, all);
    return 0;
}

/* ---- server: /half a short answer; /head and /body answer in 8 pieces, 200 ms apart; /slow takes the request's body slowly ---- */
#define PIECES 8
#define UPLOAD (6 << 20)
static volatile LONG connections;
static DWORD WINAPI connection(void *p)
{
    static const char head[] = "HTTP/1.1 200 OK\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nConnection: close\r\nContent-Length: 40\r\n\r\n";
    const SOCKET s = (SOCKET)p;
    static __thread char b[65536];
    int n = 0, r, k = sizeof head - 1, on = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&on, sizeof on);
    while (n < 4095 && (r = recv(s, b + n, 1, 0)) > 0) { n += r; b[n] = 0; if (strstr(b, "\r\n\r\n")) break; }
    InterlockedIncrement(&connections);
    while (strstr(b, " /kept")) {
        send(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 40, 0);
        for (n = 0, b[0] = 0; n < 4095 && (r = recv(s, b + n, 1, 0)) > 0;) { n += r; b[n] = 0; if (strstr(b, "\r\n\r\n")) break; }
        if (r <= 0) { closesocket(s); return 0; }
    }
    if (strstr(b, " /stuck")) { WaitForSingleObject(answered, INFINITE); closesocket(s); return 0; }
    if (strstr(b, " /slow")) {
        for (LONGLONG got = 0; got < UPLOAD; got += r) {
            if ((r = recv(s, b, sizeof b, 0)) <= 0) break;
            if (got / (UPLOAD / PIECES) != (got + r) / (UPLOAD / PIECES)) Sleep(200);
        }
    }
    char *key = strstr(b, "Sec-WebSocket-Key: ");
    if (key) {   /* the upgrade, then silence until the client goes */
        char text[128], answer[256];
        BYTE hash[20];
        DWORD len = sizeof text;
        int m = snprintf(text, sizeof text, "%.24s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key + 19);
        BCRYPT_ALG_HANDLE sha = NULL;
        CHECK(!BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA1_ALGORITHM, NULL, 0) && !BCryptHash(sha, NULL, 0, (UCHAR *)text, m, hash, 20), "SHA1");
        BCryptCloseAlgorithmProvider(sha, 0);
        CryptBinaryToStringA(hash, 20, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, text, &len);
        send(s, answer, sprintf(answer, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", text), 0);
        recv(s, b, sizeof b, 0);
        closesocket(s);
        return 0;
    }
    if (strstr(b, " /head")) {
        for (int i = 0; i < k; i += k / PIECES + 1) { send(s, head + i, min(k / PIECES + 1, k - i), 0); Sleep(200); }
    } else send(s, head, k, 0);
    for (int i = 0; i < PIECES; i++) { if (strstr(b, " /body")) Sleep(200); send(s, "piece", 5, 0); }
    shutdown(s, SD_SEND);
    recv(s, b, sizeof b, 0);
    closesocket(s);
    return 0;
}
static DWORD WINAPI server(void *p)
{
    SOCKET s;
    while ((s = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, connection, (void *)s, 0, NULL));
    return 0;
}
/* the A record comes at once, the AAAA record never: the request must not wait for it, nor the close of its session */
/* websocket: 1 an upgrade, 2 one that the program never completes */
static DWORD WINAPI half_answer(void *websocket)
{
    HINTERNET s, c, r = request(&s, &c, L"half.titania.test", port, L"GET", L"/half", 20000, 20000), ws = NULL;
    if (websocket) CHECK(WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "upgrade: %lu", GetLastError());
    ULONGLONG t = GetTickCount64();
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && (websocket != (void *)1 || (ws = WinHttpWebSocketCompleteUpgrade(r, 0)));
    DWORD e = GetLastError(), sent = (DWORD)(GetTickCount64() - t);
    if (ws) WinHttpCloseHandle(ws);
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    DWORD all = (DWORD)(GetTickCount64() - t);
    printf("half an answer%s: %d/%lu after %lu ms, closed after %lu ms\n", websocket ? ", WebSocket" : "", ok, e, sent, all);
    CHECK(ok && all - sent < 1000, "half an answer: %d/%lu after %lu ms, closed after %lu ms", ok, e, sent, all);
    return 0;
}

/* the receive limit is 700 ms, the whole takes 1600 */
static DWORD WINAPI drip_winhttp(void *path)
{
    static char up[UPLOAD];
    const BOOL slow = !wcscmp(path, L"/slow");
    HINTERNET s, c, r = request(&s, &c, L"127.0.0.1", port, slow ? L"POST" : L"GET", path, 20000, 700);
    DWORD n = 0, all = 0, e = 0;
    char b[64];
    ULONGLONG t = GetTickCount64();
    BOOL ok = WinHttpSendRequest(r, NULL, 0, slow ? up : NULL, slow ? UPLOAD : 0, slow ? UPLOAD : 0, 0) && WinHttpReceiveResponse(r, NULL);
    while (ok && (ok = WinHttpReadData(r, b, sizeof b, &n)) && n) all += n;
    if (!ok) e = GetLastError();
    t = GetTickCount64() - t;
    printf("WinHTTP %ls: %lu bytes, %lu after %lu ms\n", (WCHAR *)path, all, e, (DWORD)t);
    CHECK(ok && all == 40, "WinHTTP %ls, limit of 700 ms, a piece every 200: %d/%lu, %lu bytes after %lu ms", (WCHAR *)path, ok, e, all, (DWORD)t);
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return 0;
}
static DWORD WINAPI drip_wininet(void *path)
{
    DWORD ms = 700, n = 0, all = 0, e = 0;
    char b[64];
    void *s = inet_open(L"test", 1 /* DIRECT */, NULL, NULL, 0);
    CHECK(inet_option(s, 6 /* RECEIVE_TIMEOUT */, &ms, 4), "option: %lu", GetLastError());
    void *c = inet_connect(s, L"127.0.0.1", port, NULL, NULL, 3 /* HTTP */, 0, 0), *r = inet_request(c, L"GET", path, NULL, NULL, NULL, 0x84000000, 0);
    BOOL ok = inet_send(r, NULL, 0, NULL, 0);
    while (ok && (ok = inet_read(r, b, sizeof b, &n)) && n) all += n;
    if (!ok) e = GetLastError();
    CHECK(ok && all == 40, "WinINet %ls, limit of 700 ms, a piece every 200: %d/%lu, %lu bytes", (WCHAR *)path, ok, e, all);
    inet_close(r); inet_close(c); inet_close(s);
    return 0;
}

static void stuck(void)
{
    static char up[UPLOAD];
    HINTERNET s, c, r = request(&s, &c, L"127.0.0.1", port, L"POST", L"/stuck", 700, 700);
    ULONGLONG t = GetTickCount64();
    HANDLE late = CreateThread(NULL, 0, close_stuck, r, 0, NULL);   /* a red test ends too */
    BOOL ok = WinHttpSendRequest(r, NULL, 0, up, UPLOAD, UPLOAD, 0) && WinHttpReceiveResponse(r, NULL);
    DWORD e = GetLastError();
    t = GetTickCount64() - t;
    printf("stuck server: %d/%lu after %lu ms\n", ok, e, (DWORD)t);
    CHECK(!ok && e == ERROR_WINHTTP_TIMEOUT && t >= 700, "a server that takes nothing more, limit of 700 ms: %d/%lu after %lu ms", ok, e, (DWORD)t);
    SetEvent(answered);
    WaitForSingleObject(late, INFINITE);
    CloseHandle(late);
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
}

/* one request on the connection; the time until its error, 0: answered */
static DWORD kept_request(HINTERNET c, DWORD *e)
{
    HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/kept", NULL, NULL, NULL, 0);
    char b[64];
    DWORD n = 0, all = 0;
    ULONGLONG t = GetTickCount64();
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    while (ok && (ok = WinHttpReadData(r, b, sizeof b, &n)) && n) all += n;
    *e = ok ? 0 : GetLastError();
    t = GetTickCount64() - t;
    WinHttpCloseHandle(r);
    return ok ? 0 : (DWORD)t;
}
static void gone(const char *dir)
{
    char down[300], done[300];
    HINTERNET s, c;
    DWORD e, t;
    const ULONGLONG start = GetTickCount64();
    winhttp_limit(NULL);   /* leaves its lookup behind, for 3 s */
    /* 1500, not 1000: libcurl looks once a second, and whether 1000 are over in the first look is chance */
    WinHttpCloseHandle(request(&s, &c, L"127.0.0.1", port, L"GET", L"/", 20000, 1500));
    CHECK(!kept_request(c, &e), "the first request: %lu", e);
    snprintf(down, sizeof down, "Z:%s/down", dir);
    snprintf(done, sizeof done, "Z:%s/gone", dir);
    CloseHandle(CreateFileA(down, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    for (int k = 0; k < 250 && GetFileAttributesA(done) == INVALID_FILE_ATTRIBUTES; k++) Sleep(20);
    CHECK(GetFileAttributesA(done) != INVALID_FILE_ATTRIBUTES, "the network is still there");
    t = kept_request(c, &e);
    printf("network gone: %lu after %lu ms, %ld connections\n", e, t, connections);
    CHECK(e == ERROR_WINHTTP_TIMEOUT && t >= 1500 && t < 2250 && connections == 1, "the network went away, limit of 1500 ms: %lu after %lu ms, %ld connections", e, t, connections);
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    while (GetTickCount64() - start < 3300) Sleep(20);
}

typedef struct { LPTHREAD_START_ROUTINE f; void *arg; } ROW;
static void rows(const ROW *r, int n)
{
    HANDLE th[4];
    for (int i = 0; i < n; i++) th[i] = CreateThread(NULL, 0, r[i].f, r[i].arg, 0, NULL);
    CHECK(WaitForMultipleObjects(n, th, TRUE, 20000) == WAIT_OBJECT_0, "a row hangs");
    for (int i = 0; i < n; i++) CloseHandle(th[i]);
}
int main(int argc, char **argv)
{
    WSADATA wd;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    HMODULE m = LoadLibraryW(L"wininet.dll");
    inet_open = (open_fn *)(void *)GetProcAddress(m, "InternetOpenW");
    inet_connect = (connect_fn *)(void *)GetProcAddress(m, "InternetConnectW");
    inet_request = (request_fn *)(void *)GetProcAddress(m, "HttpOpenRequestW");
    inet_option = (option_fn *)(void *)GetProcAddress(m, "InternetSetOptionW");
    inet_send = (send_fn *)(void *)GetProcAddress(m, "HttpSendRequestW");
    inet_read = (read_fn *)(void *)GetProcAddress(m, "InternetReadFile");
    inet_close = (close_fn *)(void *)GetProcAddress(m, "InternetCloseHandle");
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 8) && !getsockname(s, (struct sockaddr *)&a, &al), "listen: %d", WSAGetLastError());
    port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, server, (void *)s, 0, NULL));
    if (argc > 1 && !strcmp(argv[1], "dead")) {
        rows((const ROW[]){ { winhttp_limit, NULL }, { winhttp_close, NULL }, { wininet_limit, NULL }, { msxml_limit, NULL } }, 4);
        rows((const ROW[]){ { winhttp_limit, (void *)1 }, { crl_limit, NULL }, { half_answer, NULL }, { half_answer, (void *)1 } }, 4);
        rows((const ROW[]){ { half_answer, (void *)2 } }, 1);
    } else if (argc > 1 && !strcmp(argv[1], "gone")) {
        gone(getenv("NAME_SERVER_DIR"));
    } else if (argc > 1 && !strcmp(argv[1], "stuck")) {
        answered = CreateEventW(NULL, TRUE, FALSE, NULL);
        stuck();
    } else
        rows((const ROW[]){ { drip_winhttp, L"/head" }, { drip_winhttp, L"/body" }, { drip_wininet, L"/head" }, { drip_winhttp, L"/slow" } }, 4);
    if (!fails) printf("TEST_NAME_SERVER_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
