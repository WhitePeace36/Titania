/*
 * test_h8_w3b_pipe_ws2_net_1440.c: Hunt-8 Wave 3 Batch 3B regression tests
 *
 * Covers all 8 P2 bugs:
 *   - H8LP-5: Byte-pipe ds_vlock/ds_vunlock gated wake, ds_wr_unlock wake(1), 50ms dead-owner threshold
 *   - H8LP-6: Sharded g_pipe_issuer_shards[64] concurrent overlapped named-pipe I/O
 *   - H8LP-7: Cross-process xpw oversized read/peek drops guard(p->n) across malloc+pread+poke_copy
 *   - H8HP-11: Multi-reactor Winsock non-blocking rel_quiescent check-in without peer futex stalls
 *   - H8U-5: InternetCrackUrlA rejects invalid flags (~0x90000000u -> ERROR_INVALID_PARAMETER) & GLE parity
 *   - H8S-3: WinINet cache index uses bounded flock lock_for(..., 1000) instead of hanging forever
 *   - H8E-5: WebServices HTTP channel_http_read_message shares one total deadline across trickle reads
 *   - H8P-17: WebServices chunked HTTP bodyPos cursor + WsMatchPolicyAlternative TOCTOU snapshot
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT       ((HRESULT)0x803d0000L)
#endif
#ifndef WS_E_OPERATION_TIMED_OUT
#define WS_E_OPERATION_TIMED_OUT  ((HRESULT)0x803d0006L)
#endif
#ifndef ICU_DECODE
#define ICU_DECODE 0x10000000u
#endif
#ifndef ICU_ESCAPE
#define ICU_ESCAPE 0x80000000u
#endif

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef HRESULT (WINAPI *PFN_WsCreateMetadata)(const void *, ULONG, void **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsReadMetadata)(void *, WS_XML_READER *, const WS_STRING *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetMetadataEndpoints)(void *, void *, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeMetadata)(void *);
typedef HRESULT (WINAPI *PFN_WsMatchPolicyAlternative)(void *, ULONG, void *, BOOL, WS_HEAP *, WS_ERROR *);

/* -------------------------------------------------------------------------
 * 1. H8U-5: InternetCrackUrlA invalid flags & GLE parity with InternetCrackUrlW
 * ------------------------------------------------------------------------- */
static void test_wininet_crack_url_h8u5(void)
{
    URL_COMPONENTSA uca;
    char hostA[64], pathA[64];
    memset(&uca, 0, sizeof(uca));
    uca.dwStructSize = sizeof(uca);
    uca.lpszHostName = hostA; uca.dwHostNameLength = sizeof(hostA);
    uca.lpszUrlPath = pathA;  uca.dwUrlPathLength = sizeof(pathA);

    SetLastError(0);
    BOOL ok = InternetCrackUrlA("http://example.com/a%20b", 0, 0x00000001u, &uca);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER,
          "H8U-5: InternetCrackUrlA(flags=0x1) expected FALSE/87, got ok=%d gle=%lu",
          ok, (unsigned long)gle);

    SetLastError(0);
    ok = InternetCrackUrlA("http://example.com/a%20b", 0, 0x00004000u, &uca);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER,
          "H8U-5: InternetCrackUrlA(flags=0x4000) expected FALSE/87, got ok=%d gle=%lu",
          ok, (unsigned long)gle);

    memset(&uca, 0, sizeof(uca));
    uca.dwStructSize = sizeof(uca);
    uca.lpszHostName = hostA; uca.dwHostNameLength = sizeof(hostA);
    uca.lpszUrlPath = pathA;  uca.dwUrlPathLength = sizeof(pathA);
    SetLastError(12345);
    ok = InternetCrackUrlA("http://example.com/a%20b", 0, ICU_DECODE, &uca);
    gle = GetLastError();
    CHECK(ok && gle == 0 && strcmp(hostA, "example.com") == 0 && strcmp(pathA, "/a b") == 0,
          "H8U-5: InternetCrackUrlA(ICU_DECODE) ok=%d gle=%lu host='%s' path='%s'",
          ok, (unsigned long)gle, hostA, pathA);

    URL_COMPONENTSW ucw;
    WCHAR hostW[64], pathW[64];
    memset(&ucw, 0, sizeof(ucw));
    ucw.dwStructSize = sizeof(ucw);
    ucw.lpszHostName = hostW; ucw.dwHostNameLength = 64;
    ucw.lpszUrlPath = pathW;  ucw.dwUrlPathLength = 64;
    SetLastError(0);
    ok = InternetCrackUrlW(L"http://example.com/a%20b", 0, 0x00000001u, &ucw);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_PARAMETER,
          "H8U-5: InternetCrackUrlW(flags=0x1) expected FALSE/87, got ok=%d gle=%lu",
          ok, (unsigned long)gle);

    memset(&ucw, 0, sizeof(ucw));
    ucw.dwStructSize = sizeof(ucw);
    ucw.lpszUrlPath = pathW; ucw.dwUrlPathLength = 64;
    SetLastError(0);
    ok = InternetCrackUrlW(L"http://example.com/%FF", 0, ICU_DECODE, &ucw);
    gle = GetLastError();
    CHECK(ok && gle == ERROR_NO_UNICODE_TRANSLATION,
          "H8U-5: InternetCrackUrlW invalid UTF-8 soft_gle expected TRUE/1113, got ok=%d gle=%lu",
          ok, (unsigned long)gle);
}

/* -------------------------------------------------------------------------
 * 2. H8E-5: WebServices HTTP trickle peer obeys total RECEIVE_TIMEOUT
 * ------------------------------------------------------------------------- */
typedef struct {
    SOCKET lsock;
    HANDLE stop_ev;
} TrickleServerCtx;

static DWORD WINAPI trickle_server_thread(LPVOID arg)
{
    TrickleServerCtx *ctx = (TrickleServerCtx *)arg;
    SOCKET cs = accept(ctx->lsock, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;

    char req[2048];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
        int r = recv(cs, req + got, (int)sizeof(req) - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = '\0';
        if (strstr(req, "\r\n\r\n")) break;
    }

    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/soap+xml; charset=utf-8\r\n"
        "Content-Length: 400\r\n"
        "Connection: close\r\n\r\n";
    send(cs, hdr, (int)strlen(hdr), 0);

    /* Send 1 byte every 50 ms (below 250 ms per-read timeout, well above 250 ms total timeout). */
    for (int i = 0; i < 32; i++) {
        if (WaitForSingleObject(ctx->stop_ev, 50) == WAIT_OBJECT_0) break;
        char b = ' ';
        if (send(cs, &b, 1, 0) <= 0) break;
    }
    closesocket(cs);
    return 0;
}

static SOCKET make_loopback_listener(USHORT *port_out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s, 4) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int alen = sizeof(sa);
    if (getsockname(s, (struct sockaddr *)&sa, &alen) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *port_out = ntohs(sa.sin_port);
    return s;
}

static void test_ws_trickle_timeout_h8e5(void)
{
    USHORT port = 0;
    SOCKET ls = make_loopback_listener(&port);
    CHECK(ls != INVALID_SOCKET, "H8E-5: listen failed");
    if (ls == INVALID_SOCKET) return;

    TrickleServerCtx ctx = { ls, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, trickle_server_thread, &ctx, 0, NULL);

    ULONG to_ms = 250;
    WS_CHANNEL_PROPERTY props[2] = {
        { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &to_ms, sizeof(to_ms) },
        { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &to_ms, sizeof(to_ms) },
    };
    WS_CHANNEL *ch = NULL;
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, props, 2, NULL, &ch, NULL);
    CHECK(hr == S_OK && ch != NULL, "H8E-5: WsCreateChannel hr=0x%08lx", (unsigned long)hr);

    WCHAR url[64];
    swprintf(url, 64, L"http://127.0.0.1:%u/trickle", (unsigned)port);
    WS_ENDPOINT_ADDRESS addr;
    memset(&addr, 0, sizeof(addr));
    addr.url.chars = url;
    addr.url.length = (ULONG)wcslen(url);

    hr = WsOpenChannel(ch, &addr, NULL, NULL);
    CHECK(hr == S_OK, "H8E-5: WsOpenChannel hr=0x%08lx", (unsigned long)hr);

    WS_MESSAGE *req = NULL, *rep = NULL;
    WsCreateMessageForChannel(ch, NULL, 0, &req, NULL);
    WsCreateMessageForChannel(ch, NULL, 0, &rep, NULL);
    WsInitializeMessage(req, WS_BLANK_MESSAGE, NULL, NULL);
    WsWriteMessageStart(ch, req, NULL, NULL);
    WsWriteMessageEnd(ch, req, NULL, NULL);

    ULONGLONG t0 = GetTickCount64();
    hr = WsReadMessageStart(ch, rep, NULL, NULL);
    ULONGLONG dt = GetTickCount64() - t0;

    CHECK(hr == WS_E_OPERATION_TIMED_OUT,
          "H8E-5: trickle peer must time out with WS_E_OPERATION_TIMED_OUT (0x803d0006), got 0x%08lx in %llums",
          (unsigned long)hr, (unsigned long long)dt);
    CHECK(dt < 1000, "H8E-5: trickle timeout took too long (%llums >= 1000ms)", (unsigned long long)dt);

    SetEvent(ctx.stop_ev);
    WsFreeMessage(req);
    WsFreeMessage(rep);
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(ctx.stop_ev);
    closesocket(ls);
}

/* -------------------------------------------------------------------------
 * 3. H8P-17: Chunked HTTP bodyPos cursor + WsMatchPolicyAlternative TOCTOU
 * ------------------------------------------------------------------------- */
static DWORD WINAPI chunked_server_thread(LPVOID arg)
{
    SOCKET ls = *(SOCKET *)arg;
    SOCKET cs = accept(ls, NULL, NULL);
    if (cs == INVALID_SOCKET) return 0;

    char req[2048];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
        int r = recv(cs, req + got, (int)sizeof(req) - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = '\0';
        if (strstr(req, "\r\n\r\n")) break;
    }

    const char *env_open =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
        "<s:Body><Ping>";
    const char *env_close = "</Ping></s:Body></s:Envelope>";
    const int nchunks = 2048;

    size_t cap = 512 + strlen(env_open) + strlen(env_close) + (size_t)nchunks * 8;
    char *wire = (char *)malloc(cap);
    if (wire) {
        size_t pos = 0;
        pos += (size_t)sprintf(wire + pos,
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/soap+xml; charset=utf-8\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n");
        pos += (size_t)sprintf(wire + pos, "%x\r\n%s\r\n", (unsigned)strlen(env_open), env_open);
        for (int i = 0; i < nchunks; i++) {
            char c = (char)('A' + (i % 26));
            wire[pos++] = '1'; wire[pos++] = '\r'; wire[pos++] = '\n';
            wire[pos++] = c;   wire[pos++] = '\r'; wire[pos++] = '\n';
        }
        pos += (size_t)sprintf(wire + pos, "%x\r\n%s\r\n0\r\nX-Trailer: ok\r\n\r\n",
                               (unsigned)strlen(env_close), env_close);
        size_t sent = 0;
        while (sent < pos) {
            int w = send(cs, wire + sent, (int)(pos - sent), 0);
            if (w <= 0) break;
            sent += (size_t)w;
        }
        free(wire);
    }
    closesocket(cs);
    return 0;
}

typedef struct {
    volatile ULONG *count_ptr;
    volatile LONG stop;
} PolicyMutCtx;

static DWORD WINAPI policy_mutator_thread(LPVOID arg)
{
    PolicyMutCtx *m = (PolicyMutCtx *)arg;
    while (!InterlockedCompareExchange(&m->stop, 0, 0)) {
        *m->count_ptr = 0;
        *m->count_ptr = 0x20000u;
    }
    return 0;
}

static void test_ws_chunked_and_policy_h8p17(void)
{
    /* Part A: 2048 tiny pipelined chunks + trailer */
    USHORT port = 0;
    SOCKET ls = make_loopback_listener(&port);
    CHECK(ls != INVALID_SOCKET, "H8P-17: listen failed");
    if (ls != INVALID_SOCKET) {
        HANDLE th = CreateThread(NULL, 0, chunked_server_thread, &ls, 0, NULL);
        ULONG to_ms = 2000;
        WS_CHANNEL_PROPERTY prop = { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &to_ms, sizeof(to_ms) };
        WS_CHANNEL *ch = NULL;
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, &prop, 1, NULL, &ch, NULL);
        CHECK(hr == S_OK && ch, "H8P-17: WsCreateChannel hr=0x%08lx", (unsigned long)hr);

        WCHAR url[64];
        swprintf(url, 64, L"http://127.0.0.1:%u/chunked", (unsigned)port);
        WS_ENDPOINT_ADDRESS addr;
        memset(&addr, 0, sizeof(addr));
        addr.url.chars = url;
        addr.url.length = (ULONG)wcslen(url);
        hr = WsOpenChannel(ch, &addr, NULL, NULL);
        CHECK(hr == S_OK, "H8P-17: WsOpenChannel hr=0x%08lx", (unsigned long)hr);

        WS_MESSAGE *req = NULL, *rep = NULL;
        WsCreateMessageForChannel(ch, NULL, 0, &req, NULL);
        WsCreateMessageForChannel(ch, NULL, 0, &rep, NULL);
        WsInitializeMessage(req, WS_BLANK_MESSAGE, NULL, NULL);
        WsWriteMessageStart(ch, req, NULL, NULL);
        WsWriteMessageEnd(ch, req, NULL, NULL);

        ULONGLONG t0 = GetTickCount64();
        hr = WsReadMessageStart(ch, rep, NULL, NULL);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(hr == S_OK && dt < 1000, "H8P-17: chunked WsReadMessageStart hr=0x%08lx dt=%llums",
              (unsigned long)hr, (unsigned long long)dt);

        if (hr == S_OK) {
            WS_XML_READER *rdr = NULL;
            WsGetMessageProperty(rep, WS_MESSAGE_PROPERTY_BODY_READER, &rdr, sizeof(rdr), NULL);
            CHECK(rdr != NULL, "H8P-17: body reader");
            if (rdr) {
                WS_XML_STRING ping = { 4, (BYTE *)"Ping", NULL, 0 };
                WS_XML_STRING ns = { 0, (BYTE *)"", NULL, 0 };
                hr = WsReadToStartElement(rdr, &ping, &ns, NULL, NULL);
                CHECK(hr == S_OK, "H8P-17: find <Ping> hr=0x%08lx", (unsigned long)hr);
                WsReadStartElement(rdr, NULL);
                char body[4096];
                ULONG got = 0;
                hr = WsReadCharsUtf8(rdr, (BYTE *)body, 2048, &got, NULL);
                CHECK(hr == S_OK && got == 2048, "H8P-17: chunked body len=%lu hr=0x%08lx",
                      (unsigned long)got, (unsigned long)hr);
                int bad = 0;
                for (ULONG i = 0; i < got; i++) {
                    if (body[i] != (char)('A' + (i % 26))) { bad = 1; break; }
                }
                CHECK(!bad, "H8P-17: chunked body content mismatch");
            }
            WsReadMessageEnd(ch, rep, NULL, NULL);
        }

        WsFreeMessage(req);
        WsFreeMessage(rep);
        WsCloseChannel(ch, NULL, NULL);
        WsFreeChannel(ch);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        closesocket(ls);
    }

    /* Part B: WsMatchPolicyAlternative snapshot / TOCTOU safety */
    HMODULE hWs = LoadLibraryA("webservices.dll");
    CHECK(hWs != NULL, "H8P-17: load webservices.dll");
    if (!hWs) return;
    PFN_WsCreateMetadata pCreateMeta = (PFN_WsCreateMetadata)GetProcAddress(hWs, "WsCreateMetadata");
    PFN_WsReadMetadata pReadMeta = (PFN_WsReadMetadata)GetProcAddress(hWs, "WsReadMetadata");
    PFN_WsGetMetadataEndpoints pGetEps = (PFN_WsGetMetadataEndpoints)GetProcAddress(hWs, "WsGetMetadataEndpoints");
    PFN_WsFreeMetadata pFreeMeta = (PFN_WsFreeMetadata)GetProcAddress(hWs, "WsFreeMetadata");
    PFN_WsMatchPolicyAlternative pMatchPol = (PFN_WsMatchPolicyAlternative)GetProcAddress(hWs, "WsMatchPolicyAlternative");
    CHECK(pCreateMeta && pReadMeta && pGetEps && pFreeMeta && pMatchPol, "H8P-17: policy exports");
    if (!pCreateMeta || !pReadMeta || !pGetEps || !pFreeMeta || !pMatchPol) return;

    const char wsdl[] =
        "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\">"
        "<service name=\"Svc\"><port name=\"Port\" binding=\"Bind\">"
        "<soap:address location=\"http://127.0.0.1:8080/svc\"/>"
        "</port></service></definitions>";
    WS_XML_READER *r = NULL;
    WS_XML_READER_TEXT_ENCODING rEnc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT rIn = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)wsdl, (ULONG)(sizeof(wsdl) - 1) };
    WsCreateReader(NULL, 0, &r, NULL);
    WsSetInput(r, &rEnc.encoding, &rIn.input, NULL, 0, NULL);

    void *meta = NULL;
    CHECK(pCreateMeta(NULL, 0, &meta, NULL) == S_OK && meta, "H8P-17: WsCreateMetadata");
    CHECK(pReadMeta(meta, r, NULL, NULL) == S_OK, "H8P-17: WsReadMetadata");
    struct {
        struct { WS_ENDPOINT_ADDRESS addr; void *policy; WS_XML_STRING *p, *s, *sn, *b, *bn, *pt, *ptn; } *eps;
        ULONG count;
    } epList = { 0 };
    CHECK(pGetEps(meta, &epList, NULL) == S_OK && epList.count == 1 && epList.eps[0].policy,
          "H8P-17: WsGetMetadataEndpoints");
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);

    struct { ULONG type; void *props; ULONG propCount; } bindC = { 1, NULL, 0 };
    void *bindArr[1] = { &bindC };
    struct { void *props; ULONG propCount; void **binds; ULONG bindCount; } secC = { NULL, 0, bindArr, 1 };
    struct { WS_CHANNEL_BINDING binding; void *c1; ULONG n1; void *sec; void *c3; ULONG n3; } polC = {
        WS_HTTP_CHANNEL_BINDING, NULL, 0, &secC, NULL, 0
    };

    CHECK(pMatchPol(epList.eps[0].policy, 0, &polC, FALSE, heap, NULL) == S_FALSE,
          "H8P-17: security binding mismatch expected S_FALSE");
    secC.bindCount = 0;
    CHECK(pMatchPol(epList.eps[0].policy, 0, &polC, TRUE, heap, NULL) == S_OK,
          "H8P-17: policy match expected S_OK");

    /* Concurrent mutator stressing TOCTOU snapshot on secC.bindCount */
    PolicyMutCtx mctx = { &secC.bindCount, 0 };
    HANDLE mth = CreateThread(NULL, 0, policy_mutator_thread, &mctx, 0, NULL);
    for (int i = 0; i < 1000; i++) {
        HRESULT mhr = pMatchPol(epList.eps[0].policy, 0, &polC, FALSE, heap, NULL);
        CHECK(mhr == S_OK || mhr == S_FALSE || mhr == E_INVALIDARG,
              "H8P-17: unexpected hr=0x%08lx under TOCTOU stress", (unsigned long)mhr);
    }
    InterlockedExchange(&mctx.stop, 1);
    WaitForSingleObject(mth, 3000);
    CloseHandle(mth);

    WsFreeHeap(heap);
    pFreeMeta(meta);
    WsFreeReader(r);
}

/* -------------------------------------------------------------------------
 * 4. H8LP-5 & H8LP-6: Byte-pipe lock contention + void ranges + issuer sharding
 * ------------------------------------------------------------------------- */
typedef struct {
    HANDLE hp;
    int id;
    int blocks;
    int block_sz;
} ByteWriterCtx;

static DWORD WINAPI byte_writer_thread(LPVOID arg)
{
    ByteWriterCtx *w = (ByteWriterCtx *)arg;
    BYTE *buf = (BYTE *)malloc((size_t)w->block_sz);
    memset(buf, (BYTE)(0x41 + w->id), (size_t)w->block_sz);
    for (int i = 0; i < w->blocks; i++) {
        DWORD wr = 0;
        BOOL ok = WriteFile(w->hp, buf, (DWORD)w->block_sz, &wr, NULL);
        CHECK(ok && wr == (DWORD)w->block_sz, "H8LP-5: writer %d blk %d ok=%d wr=%lu gle=%lu",
              w->id, i, ok, (unsigned long)wr, (unsigned long)GetLastError());
    }
    free(buf);
    return 0;
}

typedef struct {
    int id;
    DWORD pid;
} IssuerPipeCtx;

static DWORD WINAPI issuer_pipe_thread(LPVOID arg)
{
    IssuerPipeCtx *c = (IssuerPipeCtx *)arg;
    char pname[96];
    sprintf(pname, "\\\\.\\pipe\\h8_issuer_%lu_%d", (unsigned long)c->pid, c->id);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H8LP-6: CreateNamedPipe %d", c->id);
    if (srv == INVALID_HANDLE_VALUE) return 0;

    OVERLAPPED ovc;
    memset(&ovc, 0, sizeof(ovc));
    ovc.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &ovc);
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "H8LP-6: CreateFile %d", c->id);
    DWORD dummy = 0;
    GetOverlappedResult(srv, &ovc, &dummy, TRUE);
    CloseHandle(ovc.hEvent);

    OVERLAPPED ovr, ovw;
    memset(&ovr, 0, sizeof(ovr)); memset(&ovw, 0, sizeof(ovw));
    ovr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

    for (int i = 0; i < 40; i++) {
        DWORD msg = (DWORD)((c->id << 16) | i), got_msg = 0, got = 0, wr = 0;
        ResetEvent(ovr.hEvent); ResetEvent(ovw.hEvent);
        BOOL rok = ReadFile(srv, &got_msg, sizeof(got_msg), &got, &ovr);
        if (!rok) CHECK(GetLastError() == ERROR_IO_PENDING, "H8LP-6: ReadFile pend gle=%lu", (unsigned long)GetLastError());
        BOOL wok = WriteFile(cli, &msg, sizeof(msg), &wr, &ovw);
        if (!wok && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(cli, &ovw, &wr, TRUE);
        if (!rok) GetOverlappedResult(srv, &ovr, &got, TRUE);
        CHECK(got == sizeof(msg) && got_msg == msg, "H8LP-6: round %d mismatch", i);
    }

    /* Pending overlapped read + CancelIo */
    DWORD tmp = 0, got = 0;
    ResetEvent(ovr.hEvent);
    BOOL rok = ReadFile(srv, &tmp, sizeof(tmp), &got, &ovr);
    CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "H8LP-6: cancel-target read must pend");
    CHECK(CancelIo(srv), "H8LP-6: CancelIo");
    BOOL cok = GetOverlappedResult(srv, &ovr, &got, TRUE);
    CHECK(!cok && GetLastError() == ERROR_OPERATION_ABORTED, "H8LP-6: cancelled gle=%lu", (unsigned long)GetLastError());

    CloseHandle(ovr.hEvent);
    CloseHandle(ovw.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);
    return 0;
}

static void test_pipe_byte_contention_and_issuer_h8lp5_6(void)
{
    DWORD pid = GetCurrentProcessId();
    char pname[96];
    sprintf(pname, "\\\\.\\pipe\\h8_byte_%lu", (unsigned long)pid);

    /* Part A: H8LP-5 cancelled blocking write on full byte pipe (exercises ds_vlock/ds_vunlock) */
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "H8LP-5: open byte pipe");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
        BYTE big[65536];
        memset(big, 0x5A, sizeof(big));
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wr = 0;
        BOOL wok = WriteFile(cli, big, sizeof(big), &wr, &ov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) {
            CancelIoEx(cli, &ov);
            GetOverlappedResult(cli, &ov, &wr, TRUE);
        }
        /* Write known sentinel after cancel and verify reader receives it cleanly */
        BYTE sent[16];
        memset(sent, 0x33, sizeof(sent));
        ResetEvent(ov.hEvent);
        wok = WriteFile(cli, sent, sizeof(sent), &wr, &ov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(cli, &ov, &wr, TRUE);
        BYTE rbuf[16];
        DWORD rd = 0;
        OVERLAPPED ovr;
        memset(&ovr, 0, sizeof(ovr));
        ovr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL rok = ReadFile(srv, rbuf, sizeof(rbuf), &rd, &ovr);
        if (!rok && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(srv, &ovr, &rd, TRUE);
        CHECK(rd == sizeof(sent) && memcmp(rbuf, sent, sizeof(sent)) == 0,
              "H8LP-5: post-cancel byte-pipe data integrity rd=%lu", (unsigned long)rd);
        CloseHandle(ovr.hEvent);
        CloseHandle(ov.hEvent);
    }
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);

    /* Part B: H8LP-5 4 concurrent writers contending on ds->wr_lock */
    sprintf(pname, "\\\\.\\pipe\\h8_cont_%lu", (unsigned long)pid);
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                           PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                           1, 4096, 4096, 1000, NULL);
    cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "H8LP-5: open contention pipe");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
        HANDLE wth[4];
        ByteWriterCtx wctx[4];
        for (int i = 0; i < 4; i++) {
            wctx[i].hp = cli;
            wctx[i].id = i;
            wctx[i].blocks = 24;
            wctx[i].block_sz = 1024;
            wth[i] = CreateThread(NULL, 0, byte_writer_thread, &wctx[i], 0, NULL);
        }
        const DWORD total_expect = 4 * 24 * 1024;
        DWORD total_got = 0;
        DWORD counts[4] = { 0, 0, 0, 0 };
        BYTE rbuf[2048];
        while (total_got < total_expect) {
            DWORD rd = 0;
            BOOL rok = ReadFile(srv, rbuf, sizeof(rbuf), &rd, NULL);
            CHECK(rok && rd > 0, "H8LP-5: ReadFile contention ok=%d rd=%lu", rok, (unsigned long)rd);
            if (!rok || rd == 0) break;
            for (DWORD j = 0; j < rd; j++) {
                int idx = (int)rbuf[j] - 0x41;
                if (idx >= 0 && idx < 4) counts[idx]++;
            }
            total_got += rd;
        }
        WaitForMultipleObjects(4, wth, TRUE, 3000);
        for (int i = 0; i < 4; i++) {
            CloseHandle(wth[i]);
            CHECK(counts[i] == 24 * 1024, "H8LP-5: writer %d byte count %lu != %u",
                  i, (unsigned long)counts[i], 24u * 1024u);
        }
        CloseHandle(cli);
        CloseHandle(srv);
    }

    /* Part C: H8LP-6 4 threads concurrently exercising sharded PipeIssuerTrack */
    HANDLE ith[4];
    IssuerPipeCtx ictx[4];
    for (int i = 0; i < 4; i++) {
        ictx[i].id = i;
        ictx[i].pid = pid;
        ith[i] = CreateThread(NULL, 0, issuer_pipe_thread, &ictx[i], 0, NULL);
    }
    WaitForMultipleObjects(4, ith, TRUE, 3000);
    for (int i = 0; i < 4; i++) CloseHandle(ith[i]);
}

/* -------------------------------------------------------------------------
 * 5. H8LP-7: Oversized xpw read/peek off guard(p->n) without stalling peer instance
 * ------------------------------------------------------------------------- */
typedef struct {
    char pname[96];
    volatile LONG done;
} PeerInstCtx;

static DWORD WINAPI peer_instance_thread(LPVOID arg)
{
    PeerInstCtx *c = (PeerInstCtx *)arg;
    for (int i = 0; i < 16; i++) {
        HANDLE h = CreateNamedPipeA(c->pname, PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                    PIPE_UNLIMITED_INSTANCES, 4096, 4096, 1000, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "H8LP-7: peer CreateNamedPipe %d gle=%lu",
              i, (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    InterlockedExchange(&c->done, 1);
    return 0;
}

static int run_xpw_child(const char *pname, const char *ev_name)
{
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "H8LP-7 child: CreateFile gle=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) return 1;

    const DWORD big_sz = 4u * 1024u * 1024u;
    BYTE *wbuf = (BYTE *)malloc(big_sz);
    CHECK(wbuf != NULL, "H8LP-7 child: alloc 4 MiB");
    if (wbuf) {
        for (DWORD i = 0; i < big_sz; i++) wbuf[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
        OVERLAPPED ovw;
        memset(&ovw, 0, sizeof(ovw));
        ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wr = 0;
        BOOL wok = WriteFile(cli, wbuf, big_sz, &wr, &ovw);
        CHECK(!wok && GetLastError() == ERROR_IO_PENDING,
              "H8LP-7 child: 4 MiB cross-proc write must pend (xpw), wok=%d gle=%lu",
              wok, (unsigned long)GetLastError());
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        BOOL gok = GetOverlappedResult(cli, &ovw, &wr, TRUE);
        CHECK(gok && wr == big_sz, "H8LP-7 child: writer completion gok=%d wr=%lu", gok, (unsigned long)wr);
        CloseHandle(ovw.hEvent);
        free(wbuf);
    }
    CloseHandle(cli);
    return g_fails ? 1 : 0;
}

static void test_pipe_xpw_read_no_stall_h8lp7(void)
{
    DWORD pid = GetCurrentProcessId();
    char pname[96], ev_name[96], exe[MAX_PATH], cmd[MAX_PATH + 256];
    sprintf(pname, "\\\\.\\pipe\\h8_xpw_%lu", (unsigned long)pid);
    sprintf(ev_name, "Local\\h8_xpw_ev_%lu", (unsigned long)pid);
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    sprintf(cmd, "\"%s\" xpwchild %s %s", exe, pname, ev_name);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  PIPE_UNLIMITED_INSTANCES, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && ev != NULL, "H8LP-7: create xpw pipe");
    if (srv == INVALID_HANDLE_VALUE || !ev) return;

    OVERLAPPED ovc;
    memset(&ovc, 0, sizeof(ovc));
    ovc.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &ovc);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL pok_spawn = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(pok_spawn, "H8LP-7: spawn cross-process writer gle=%lu", (unsigned long)GetLastError());
    if (!pok_spawn) { CloseHandle(ovc.hEvent); CloseHandle(srv); CloseHandle(ev); return; }

    DWORD dummy = 0;
    GetOverlappedResult(srv, &ovc, &dummy, TRUE);
    CloseHandle(ovc.hEvent);
    CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "H8LP-7: wait child xpw publish");

    const DWORD big_sz = 4u * 1024u * 1024u;
    BYTE *wbuf = (BYTE *)malloc(big_sz);
    BYTE *rbuf = (BYTE *)malloc(big_sz);
    CHECK(wbuf && rbuf, "H8LP-7: alloc 4 MiB");
    if (wbuf && rbuf) {
        for (DWORD i = 0; i < big_sz; i++) wbuf[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

        /* PeekNamedPipe exercises cross-process xpw_peek off guard(p->n) */
        BYTE pbuf[64];
        DWORD pgot = 0, pavail = 0, pleft = 0;
        BOOL pok = PeekNamedPipe(srv, pbuf, sizeof(pbuf), &pgot, &pavail, &pleft);
        CHECK(pok && pavail == big_sz && pgot == sizeof(pbuf) && memcmp(pbuf, wbuf, sizeof(pbuf)) == 0,
              "H8LP-7: PeekNamedPipe pok=%d pgot=%lu pavail=%lu", pok, (unsigned long)pgot, (unsigned long)pavail);

        /* Run concurrent instance create/close on same namespace during partial + full xpw_try_read */
        PeerInstCtx pctx;
        strcpy(pctx.pname, pname);
        pctx.done = 0;
        HANDLE pth = CreateThread(NULL, 0, peer_instance_thread, &pctx, 0, NULL);

        OVERLAPPED ovr;
        memset(&ovr, 0, sizeof(ovr));
        ovr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD rd1 = 0, rd2 = 0;
        const DWORD part1 = 65536u;
        BOOL rok1 = ReadFile(srv, rbuf, part1, &rd1, &ovr);
        if (!rok1 && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(srv, &ovr, &rd1, TRUE);
        CHECK(rd1 == part1, "H8LP-7: partial xpw read got %lu != %lu", (unsigned long)rd1, (unsigned long)part1);

        ResetEvent(ovr.hEvent);
        BOOL rok2 = ReadFile(srv, rbuf + part1, big_sz - part1, &rd2, &ovr);
        if (!rok2 && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(srv, &ovr, &rd2, TRUE);
        CHECK(rd2 == big_sz - part1, "H8LP-7: rest xpw read got %lu != %lu",
              (unsigned long)rd2, (unsigned long)(big_sz - part1));
        CHECK(memcmp(rbuf, wbuf, big_sz) == 0, "H8LP-7: 4 MiB payload content mismatch");

        WaitForSingleObject(pth, 3000);
        CHECK(pctx.done == 1, "H8LP-7: peer instance thread stalled");
        CloseHandle(pth);
        CloseHandle(ovr.hEvent);
    }
    WaitForSingleObject(pi.hProcess, 3000);
    DWORD cexit = 99;
    GetExitCodeProcess(pi.hProcess, &cexit);
    CHECK(cexit == 0, "H8LP-7: cross-process writer exit=%lu", (unsigned long)cexit);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    free(wbuf);
    free(rbuf);
    CloseHandle(srv);
    CloseHandle(ev);
}

/* -------------------------------------------------------------------------
 * 6. H8HP-11: Multi-reactor Winsock socket close + active echo latency
 * ------------------------------------------------------------------------- */
typedef struct {
    USHORT port;
    volatile LONG stop;
} CloseChurnCtx;

static DWORD WINAPI ws2_close_churn_thread(LPVOID arg)
{
    CloseChurnCtx *c = (CloseChurnCtx *)arg;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(c->port);

    for (int i = 0; i < 150 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        SOCKET s = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (s == INVALID_SOCKET) continue;
        if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            char b[16];
            WSABUF wb = { sizeof(b), b };
            DWORD flags = 0, got = 0;
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            WSARecv(s, &wb, 1, &got, &flags, &ov, NULL);
            closesocket(s);
            DWORD tr = 0, fl = 0;
            WSAGetOverlappedResult(s, &ov, &tr, FALSE, &fl);
            CloseHandle(ov.hEvent);
        } else {
            closesocket(s);
        }
    }
    return 0;
}

static DWORD WINAPI ws2_accept_drain_thread(LPVOID arg)
{
    SOCKET ls = *(SOCKET *)arg;
    for (;;) {
        SOCKET cs = accept(ls, NULL, NULL);
        if (cs == INVALID_SOCKET) break;
        closesocket(cs);
    }
    return 0;
}

static void test_ws2_multireactor_close_latency_h8hp11(void)
{
    USHORT echo_port = 0, churn_port = 0;
    SOCKET els = make_loopback_listener(&echo_port);
    SOCKET cls = make_loopback_listener(&churn_port);
    CHECK(els != INVALID_SOCKET && cls != INVALID_SOCKET, "H8HP-11: listeners");
    if (els == INVALID_SOCKET || cls == INVALID_SOCKET) return;

    struct sockaddr_in esa;
    memset(&esa, 0, sizeof(esa));
    esa.sin_family = AF_INET;
    esa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    esa.sin_port = htons(echo_port);

    /* Arm 8 socket pairs with overlapped WSARecv to activate all 4 reactor threads */
    SOCKET cli[8], srv[8];
    WSAOVERLAPPED ovs[8];
    char bufs[8][32];
    for (int i = 0; i < 8; i++) {
        cli[i] = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        connect(cli[i], (struct sockaddr *)&esa, sizeof(esa));
        srv[i] = accept(els, NULL, NULL);
        memset(&ovs[i], 0, sizeof(ovs[i]));
        ovs[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (i > 0) {
            WSABUF wb = { sizeof(bufs[i]), bufs[i] };
            DWORD fl = 0, got = 0;
            WSARecv(srv[i], &wb, 1, &got, &fl, &ovs[i], NULL);
        }
    }

    HANDLE ath = CreateThread(NULL, 0, ws2_accept_drain_thread, &cls, 0, NULL);
    CloseChurnCtx cctx = { churn_port, 0 };
    HANDLE cth = CreateThread(NULL, 0, ws2_close_churn_thread, &cctx, 0, NULL);

    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < 150; i++) {
        char tx[16], rx[16];
        memset(tx, (char)(i & 0x7F), sizeof(tx));
        ResetEvent(ovs[0].hEvent);
        WSABUF rb = { sizeof(rx), rx };
        DWORD fl = 0, got = 0;
        int rc = WSARecv(srv[0], &rb, 1, &got, &fl, &ovs[0], NULL);
        if (rc == SOCKET_ERROR) CHECK(WSAGetLastError() == WSA_IO_PENDING, "H8HP-11: WSARecv pend");
        CHECK(send(cli[0], tx, sizeof(tx), 0) == (int)sizeof(tx), "H8HP-11: send %d", i);
        if (rc == SOCKET_ERROR) {
            DWORD tr = 0, rfl = 0;
            CHECK(WaitForSingleObject(ovs[0].hEvent, 2000) == WAIT_OBJECT_0, "H8HP-11: echo %d timeout", i);
            WSAGetOverlappedResult(srv[0], &ovs[0], &tr, TRUE, &rfl);
            got = tr;
        }
        CHECK(got == sizeof(tx) && memcmp(rx, tx, sizeof(tx)) == 0, "H8HP-11: echo %d mismatch", i);
    }
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(dt < 1500, "H8HP-11: 150 multi-reactor echoes during close churn took %llums", (unsigned long long)dt);

    InterlockedExchange(&cctx.stop, 1);
    WaitForSingleObject(cth, 3000);
    CloseHandle(cth);
    closesocket(cls);
    WaitForSingleObject(ath, 3000);
    CloseHandle(ath);

    for (int i = 0; i < 8; i++) {
        closesocket(cli[i]);
        closesocket(srv[i]);
        CloseHandle(ovs[i].hEvent);
    }
    closesocket(els);
}

/* -------------------------------------------------------------------------
 * 7. H8S-3: WinINet cache index bounded flock timeout (cacheinit / cachelock)
 * ------------------------------------------------------------------------- */
static int run_cache_init(void)
{
    WCHAR path[MAX_PATH];
    const WCHAR *url = L"http://h8s3.example.test/init.txt";
    BOOL ok = CreateUrlCacheEntryW(url, 16, L"txt", path, 0);
    CHECK(ok, "H8S-3 cacheinit: CreateUrlCacheEntryW gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(f, "hello-h8s3-cache", 16, &wr, NULL);
            CloseHandle(f);
        }
        FILETIME ft = { 0, 0 };
        ok = CommitUrlCacheEntryW(url, path, ft, ft, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL);
        CHECK(ok, "H8S-3 cacheinit: CommitUrlCacheEntryW gle=%lu", (unsigned long)GetLastError());
    }
    if (g_fails) return 1;
    puts("TEST_H8_W3B_PIPE_WS2_NET_1440 CACHEINIT OK");
    return 0;
}

static int run_cache_lock(void)
{
    /* index.dat.lock is held LOCK_EX by an external process for >= 8s.
     * CommitUrlCacheEntryW hits initial sync_cache_index_locked (LOCK_SH, 1000ms)
     * and append_cache_index (LOCK_EX, 1000ms) — both must time out cleanly (~2000ms total)
     * instead of hanging forever. */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    CHECK(n > 0 && n < MAX_PATH - 32, "H8S-3: GetTempPathW");
    swprintf(path, MAX_PATH, L"%sh8s3_commit.txt", dir);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H8S-3: create temp cache payload");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, "12345678", 8, &wr, NULL);
        CloseHandle(f);
    }

    ULONGLONG t0 = GetTickCount64();
    FILETIME ft = { 0, 0 };
    CommitUrlCacheEntryW(L"http://h8s3.example.test/commit2.txt", path, ft, ft, NORMAL_CACHE_ENTRY, NULL, 0, L"txt", NULL);
    ULONGLONG dt = GetTickCount64() - t0;
    DeleteFileW(path);
    CHECK(dt >= 1700 && dt < 3200,
          "H8S-3: LOCK_SH(1000ms)+LOCK_EX(1000ms) bounded timeout expected ~2000ms, got %llums",
          (unsigned long long)dt);

    if (g_fails) return 1;
    puts("TEST_H8_W3B_PIPE_WS2_NET_1440 CACHELOCK OK");
    return 0;
}

/* -------------------------------------------------------------------------
 * 8. H8LP-7 review pin: xpw_try_read sidecar-inode ABA (write #1 cancelled,
 *    write #2 published at same path while reader is unlocked off guard(p->n))
 * ------------------------------------------------------------------------- */
typedef struct {
    HANDLE srv;
    BYTE *rbuf;
    DWORD len;
    DWORD got;
    BOOL ok;
    DWORD gle;
} XpwAbaReadCtx;

static DWORD WINAPI xpw_aba_reader_thread(LPVOID arg)
{
    XpwAbaReadCtx *c = (XpwAbaReadCtx *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    c->ok = ReadFile(c->srv, c->rbuf, c->len, &c->got, &ov);
    if (!c->ok && GetLastError() == ERROR_IO_PENDING)
        c->ok = GetOverlappedResult(c->srv, &ov, &c->got, TRUE);
    c->gle = c->ok ? 0 : GetLastError();
    CloseHandle(ov.hEvent);
    return 0;
}

static int run_xpw_aba_child(const char *pname, const char *ev_ready_name, const char *ev_go_name)
{
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "H8LP-7 ABA child: CreateFile gle=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) return 1;

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_go = OpenEventA(SYNCHRONIZE, FALSE, ev_go_name);
    CHECK(ev_ready && ev_go, "H8LP-7 ABA child: open sync events");

    const DWORD sz = 256u * 1024u;
    BYTE *w1 = (BYTE *)malloc(sz);
    BYTE *w2 = (BYTE *)malloc(sz);
    memset(w1, 0x11, sz);
    memset(w2, 0x22, sz);

    /* Write #1 publishes cross-process sidecar inode I1 */
    OVERLAPPED ov1;
    memset(&ov1, 0, sizeof(ov1));
    ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD wr1 = 0;
    BOOL wok1 = WriteFile(cli, w1, sz, &wr1, &ov1);
    CHECK(!wok1 && GetLastError() == ERROR_IO_PENDING, "H8LP-7 ABA child: write #1 must pend (xpw)");
    if (ev_ready) SetEvent(ev_ready);

    /* Wait until parent reader is paused off guard(p->n) after reading I1 */
    CHECK(WaitForSingleObject(ev_go, 3000) == WAIT_OBJECT_0, "H8LP-7 ABA child: wait ev_go");

    /* Cancel write #1 (unlinks I1, clears pw_flags) and immediately publish write #2 (new inode I2 at same sp) */
    CHECK(CancelIoEx(cli, &ov1), "H8LP-7 ABA child: CancelIoEx write #1 gle=%lu", (unsigned long)GetLastError());
    BOOL g1 = GetOverlappedResult(cli, &ov1, &wr1, TRUE);
    CHECK(!g1 && GetLastError() == ERROR_OPERATION_ABORTED, "H8LP-7 ABA child: write #1 cancelled gle=%lu", (unsigned long)GetLastError());

    OVERLAPPED ov2;
    memset(&ov2, 0, sizeof(ov2));
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD wr2 = 0;
    BOOL wok2 = WriteFile(cli, w2, sz, &wr2, &ov2);
    CHECK(!wok2 && GetLastError() == ERROR_IO_PENDING, "H8LP-7 ABA child: write #2 must pend (xpw)");

    DWORD wwait = WaitForSingleObject(ov2.hEvent, 2000);
    CHECK(wwait == WAIT_OBJECT_0, "H8LP-7 ABA child: write #2 completion timeout");
    if (wwait == WAIT_OBJECT_0) {
        BOOL g2 = GetOverlappedResult(cli, &ov2, &wr2, TRUE);
        CHECK(g2 && wr2 == sz, "H8LP-7 ABA child: write #2 g2=%d wr2=%lu", g2, (unsigned long)wr2);
    } else {
        CancelIoEx(cli, &ov2);
    }

    CloseHandle(ov1.hEvent);
    CloseHandle(ov2.hEvent);
    if (ev_ready) CloseHandle(ev_ready);
    if (ev_go) CloseHandle(ev_go);
    CloseHandle(cli);
    free(w1); free(w2);
    return g_fails ? 1 : 0;
}

static int run_xpw_aba(void)
{
    DWORD pid = GetCurrentProcessId();
    char pname[96], ev_ready_name[96], ev_go_name[96], exe[MAX_PATH], cmd[MAX_PATH + 320];
    sprintf(pname, "\\\\.\\pipe\\h8_xpw_aba_%lu", (unsigned long)pid);
    sprintf(ev_ready_name, "Local\\h8_aba_rdy_%lu", (unsigned long)pid);
    sprintf(ev_go_name, "Local\\h8_aba_go_%lu", (unsigned long)pid);
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    sprintf(cmd, "\"%s\" xpwabachild %s %s %s", exe, pname, ev_ready_name, ev_go_name);

    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_go = CreateEventA(NULL, TRUE, FALSE, ev_go_name);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && ev_ready && ev_go, "H8LP-7 ABA: create pipe & events");
    if (srv == INVALID_HANDLE_VALUE || !ev_ready || !ev_go) return 1;

    OVERLAPPED ovc;
    memset(&ovc, 0, sizeof(ovc));
    ovc.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &ovc);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "H8LP-7 ABA: spawn child gle=%lu", (unsigned long)GetLastError());
    if (!spawned) { CloseHandle(ovc.hEvent); CloseHandle(srv); CloseHandle(ev_ready); CloseHandle(ev_go); return 1; }

    DWORD dummy = 0;
    GetOverlappedResult(srv, &ovc, &dummy, TRUE);
    CloseHandle(ovc.hEvent);
    CHECK(WaitForSingleObject(ev_ready, 3000) == WAIT_OBJECT_0, "H8LP-7 ABA: wait child write #1");

    const DWORD sz = 256u * 1024u;
    BYTE *w2 = (BYTE *)malloc(sz);
    BYTE *rb = (BYTE *)calloc(1, sz);
    memset(w2, 0x22, sz);

    /* Reader opens I1, drops guard(p->n), reads I1, and pauses 150 ms via test hook */
    XpwAbaReadCtx rctx = { srv, rb, sz, 0, FALSE, 0 };
    HANDLE rth = CreateThread(NULL, 0, xpw_aba_reader_thread, &rctx, 0, NULL);
    Sleep(40);
    SetEvent(ev_go);

    /* Reader must detect inode mismatch, NOT destroy I2, and deliver write #2 (0x22) intact */
    DWORD wait_r = WaitForSingleObject(rth, 2000);
    CHECK(wait_r == WAIT_OBJECT_0, "H8LP-7 ABA: reader hung (write #2 sidecar destroyed!) wait=%lu", (unsigned long)wait_r);
    if (wait_r == WAIT_OBJECT_0) {
        CHECK(rctx.ok && rctx.got == sz, "H8LP-7 ABA: reader ok=%d got=%lu gle=%lu",
              rctx.ok, (unsigned long)rctx.got, (unsigned long)rctx.gle);
        CHECK(memcmp(rb, w2, sz) == 0, "H8LP-7 ABA: reader got wrong data (first byte=0x%02x, expected 0x22)", rb[0]);
    } else {
        CancelIoEx(srv, NULL);
        WaitForSingleObject(rth, 1000);
    }

    WaitForSingleObject(pi.hProcess, 3000);
    DWORD cexit = 99;
    GetExitCodeProcess(pi.hProcess, &cexit);
    CHECK(cexit == 0, "H8LP-7 ABA: child exit=%lu", (unsigned long)cexit);

    CloseHandle(rth);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev_ready);
    CloseHandle(ev_go);
    CloseHandle(srv);
    free(w2); free(rb);
    if (g_fails) return 1;
    puts("TEST_H8_W3B_PIPE_WS2_NET_1440 XPWABA OK");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "cacheinit") == 0) return run_cache_init();
    if (argc > 1 && strcmp(argv[1], "cachelock") == 0) return run_cache_lock();
    if (argc > 1 && strcmp(argv[1], "xpwaba") == 0) return run_xpw_aba();
    if (argc > 3 && strcmp(argv[1], "xpwchild") == 0) return run_xpw_child(argv[2], argv[3]);
    if (argc > 4 && strcmp(argv[1], "xpwabachild") == 0) return run_xpw_aba_child(argv[2], argv[3], argv[4]);

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");

    test_wininet_crack_url_h8u5();
    test_ws_trickle_timeout_h8e5();
    test_ws_chunked_and_policy_h8p17();
    test_pipe_byte_contention_and_issuer_h8lp5_6();
    test_pipe_xpw_read_no_stall_h8lp7();
    test_ws2_multireactor_close_latency_h8hp11();

    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "TOTAL FAILS: %ld\n", (long)g_fails);
        return 1;
    }
    puts("TEST_H8_W3B_PIPE_WS2_NET_1440 OK");
    return 0;
}
