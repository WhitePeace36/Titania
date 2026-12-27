/*
 * Focused regression tests for Bug Hunt 20 Slice 5 P0 + P1/P2 fixes (w1440-h20-s5-net-p0):
 *   1. H20-S5-01: httpapi.cpp io_thread_main() heap-backed buffers (file stream, recv, drain)
 *   2. H20-S5-04: ws2_32_ext.cpp WahWaitForNotification OVERLAPPED/IOCP/APC/close completion
 *   3. H20-S5-06: lzx.cpp Bits::to_bytes() odd-length LZX frames & truncated uncompressed headers
 *   4. H20-S5-02/03: websocket.cpp 64 MiB recv_buf_size split-header + uncapped queues/props/subprotos
 *   5. H20-S5-11: security_objects.cpp large SD spill export/import + named section SD
 *   6. H20-S5-12: samlib.cpp USER_ALL_INFORMATION pack(4) 316B/196B Win11 <subauth.h> ABI
 *   7. H20-S5-13: etw.cpp QueryAllTracesA/W accepts PropertyArrayCount > 64 (128)
 *   8. H20-S5-14/15: services.cpp deliver() fault-safe guest writes on unmapped/NOACCESS notify + DeleteService
 *   9. H20-S5-16: snmp_net_ext.cpp ber_parse_oid rejects truncated/overflowing/>128-arc OIDs, accepts valid max/128
 *  10. H20-S5-17: wininet.cpp UrlCacheRetrieveEntryStream/File retire-and-replace entry_id pin isolation
 *  11. H20-S5-07: cabinet.cpp uncapped >256 MiB Buffer Mode & Raw XPRESS Decompress size queries
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <subauth.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static int run_self_child(const char *arg, DWORD *exit_code)
{
    char exe[MAX_PATH];
    if (!GetModuleFileNameA(NULL, exe, MAX_PATH)) return 0;
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return 0;
    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 0xDEADBEEFu;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 99);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = ec;
    return wr == WAIT_OBJECT_0;
}

/* =====================================================================
 * 1. H20-S5-01: httpapi.cpp (file streaming refill + body recv + drain)
 * ===================================================================== */
typedef struct { USHORT MajorVersion; USHORT MinorVersion; } HTTPAPI_VER_;
typedef struct {
    ULONG DataChunkType;
    union {
        struct { PVOID pBuffer; ULONG BufferLength; } FromMemory;
        struct { ULARGE_INTEGER StartingOffset; ULARGE_INTEGER Length; HANDLE FileHandle; } FromFileHandle;
    };
} HTTP_DATA_CHUNK_;
typedef struct { USHORT RawValueLength; const char *pRawValue; } HTTP_KNOWN_HEADER_;
typedef struct {
    USHORT NameLength; USHORT RawValueLength; const char *pName; const char *pRawValue;
} HTTP_UNKNOWN_HEADER_;
typedef struct {
    USHORT UnknownHeaderCount;
    HTTP_UNKNOWN_HEADER_ *pUnknownHeaders;
    USHORT TrailerCount;
    void *pTrailers;
    HTTP_KNOWN_HEADER_ KnownHeaders[30];
} HTTP_RESPONSE_HEADERS_;
typedef struct {
    ULONG Flags;
    HTTPAPI_VER_ Version;
    USHORT StatusCode;
    USHORT ReasonLength;
    const char *pReason;
    HTTP_RESPONSE_HEADERS_ Headers;
    USHORT EntityChunkCount;
    HTTP_DATA_CHUNK_ *pEntityChunks;
    USHORT ResponseInfoCount;
    void *pResponseInfo;
} HTTP_RESPONSE_;

typedef struct {
    USHORT port;
    HANDLE ready_ev;
    BYTE *expected;
    size_t expected_len;
    int ok;
} HttpClientCtx;

static DWORD WINAPI http_client_thread(void *arg)
{
    HttpClientCtx *c = (HttpClientCtx *)arg;
    WaitForSingleObject(c->ready_ev, 5000);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(c->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) { closesocket(s); return 1; }

    /* Send POST with 24 KiB body (exercises io_thread_main recv & drain) */
    char hdr[256];
    const size_t body_sz = 24 * 1024;
    int hlen = snprintf(hdr, sizeof hdr,
                        "POST /stream HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                        (unsigned)c->port, (unsigned)body_sz);
    send(s, hdr, hlen, 0);
    BYTE *post_body = (BYTE *)malloc(body_sz);
    if (post_body) {
        memset(post_body, 'P', body_sz);
        size_t sent = 0;
        while (sent < body_sz) {
            int n = send(s, (const char *)post_body + sent, (int)(body_sz - sent), 0);
            if (n <= 0) break;
            sent += (size_t)n;
        }
        free(post_body);
    }

    size_t cap = c->expected_len + 4096;
    BYTE *resp = (BYTE *)malloc(cap);
    size_t got = 0;
    if (resp) {
        while (got < cap) {
            int n = recv(s, (char *)resp + got, (int)(cap - got), 0);
            if (n <= 0) break;
            got += (size_t)n;
        }
        const char *sep = NULL;
        for (size_t i = 0; i + 4 <= got; i++) {
            if (memcmp(resp + i, "\r\n\r\n", 4) == 0) { sep = (const char *)(resp + i + 4); break; }
        }
        if (sep) {
            size_t blen = got - (size_t)((const BYTE *)sep - resp);
            if (blen == c->expected_len && memcmp(sep, c->expected, c->expected_len) == 0)
                c->ok = 1;
        }
        free(resp);
    }
    closesocket(s);
    return 0;
}

static void test_httpapi_stream_drain(void)
{
    HMODULE h = LoadLibraryA("httpapi.dll");
    CHECK(h != NULL, "LoadLibrary(httpapi.dll)");
    if (!h) return;

    typedef ULONG (WINAPI *fn_Init)(HTTPAPI_VER_, ULONG, void *);
    typedef ULONG (WINAPI *fn_Term)(ULONG, void *);
    typedef ULONG (WINAPI *fn_CreateSession)(HTTPAPI_VER_, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *fn_CloseSession)(ULONGLONG);
    typedef ULONG (WINAPI *fn_CreateGroup)(ULONGLONG, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *fn_CloseGroup)(ULONGLONG);
    typedef ULONG (WINAPI *fn_CreateQueue)(HTTPAPI_VER_, const WCHAR *, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *fn_CloseQueue)(HANDLE);
    typedef ULONG (WINAPI *fn_SetGroupProp)(ULONGLONG, ULONG, void *, ULONG);
    typedef ULONG (WINAPI *fn_AddUrl)(ULONGLONG, const WCHAR *, ULONGLONG, ULONG);
    typedef ULONG (WINAPI *fn_RecvReq)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, LPOVERLAPPED);
    typedef ULONG (WINAPI *fn_SendResp)(HANDLE, ULONGLONG, ULONG, HTTP_RESPONSE_ *, void *, ULONG *, void *, ULONG, LPOVERLAPPED, void *);

    fn_Init pInit = (fn_Init)(void *)GetProcAddress(h, "HttpInitialize");
    fn_Term pTerm = (fn_Term)(void *)GetProcAddress(h, "HttpTerminate");
    fn_CreateSession pCS = (fn_CreateSession)(void *)GetProcAddress(h, "HttpCreateServerSession");
    fn_CloseSession pXS = (fn_CloseSession)(void *)GetProcAddress(h, "HttpCloseServerSession");
    fn_CreateGroup pCG = (fn_CreateGroup)(void *)GetProcAddress(h, "HttpCreateUrlGroup");
    fn_CloseGroup pXG = (fn_CloseGroup)(void *)GetProcAddress(h, "HttpCloseUrlGroup");
    fn_CreateQueue pCQ = (fn_CreateQueue)(void *)GetProcAddress(h, "HttpCreateRequestQueue");
    fn_CloseQueue pXQ = (fn_CloseQueue)(void *)GetProcAddress(h, "HttpCloseRequestQueue");
    fn_SetGroupProp pSGP = (fn_SetGroupProp)(void *)GetProcAddress(h, "HttpSetUrlGroupProperty");
    fn_AddUrl pAU = (fn_AddUrl)(void *)GetProcAddress(h, "HttpAddUrlToUrlGroup");
    fn_RecvReq pRR = (fn_RecvReq)(void *)GetProcAddress(h, "HttpReceiveHttpRequest");
    fn_SendResp pSR = (fn_SendResp)(void *)GetProcAddress(h, "HttpSendHttpResponse");
    CHECK(pInit && pTerm && pCS && pXS && pCG && pXG && pCQ && pXQ && pSGP && pAU && pRR && pSR, "httpapi v2 exports");
    if (!pInit || !pSR) { FreeLibrary(h); return; }

    HTTPAPI_VER_ v2 = { 2, 0 };
    CHECK(pInit(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpInitialize(v2)");

    ULONGLONG sess = 0, grp = 0;
    HANDLE q = NULL;
    CHECK(pCS(v2, &sess, 0) == NO_ERROR && sess, "HttpCreateServerSession");
    CHECK(pCG(sess, &grp, 0) == NO_ERROR && grp, "HttpCreateUrlGroup");
    CHECK(pCQ(v2, NULL, NULL, 0, &q) == NO_ERROR && q, "HttpCreateRequestQueue");

    struct { ULONG Flags; HANDLE RequestQueueHandle; } bind_info = { 1 /* Present */, q };
    CHECK(pSGP(grp, 7 /* HttpServerBindingProperty */, &bind_info, sizeof bind_info) == NO_ERROR, "HttpSetUrlGroupProperty(binding)");

    USHORT port = 0;
    WCHAR url[128];
    for (USHORT p = 41200; p < 41250; p++) {
        swprintf(url, 128, L"http://127.0.0.1:%u/stream/", (unsigned)p);
        if (pAU(grp, url, 1, 0) == NO_ERROR) { port = p; break; }
    }
    CHECK(port != 0, "HttpAddUrlToUrlGroup bound loopback port");

    /* Create 140 KiB temp file (> 2 x 64 KiB FILE_STREAM_CHUNK) */
    const size_t flen = 140 * 1024;
    BYTE *fdata = (BYTE *)malloc(flen);
    for (size_t i = 0; i < flen; i++) fdata[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    char tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathA(MAX_PATH, tdir);
    GetTempFileNameA(tdir, "h20", 0, tfile);
    HANDLE fh = CreateFileA(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFile temp stream file");
    DWORD bw = 0;
    WriteFile(fh, fdata, (DWORD)flen, &bw, NULL);
    CHECK(bw == flen, "WriteFile 140 KiB");

    if (port && fh != INVALID_HANDLE_VALUE) {
        HttpClientCtx ctx = { port, CreateEventA(NULL, TRUE, FALSE, NULL), fdata, flen, 0 };
        HANDLE cth = CreateThread(NULL, 0, http_client_thread, &ctx, 0, NULL);
        SetEvent(ctx.ready_ev);

        BYTE rbuf[8192];
        ULONG rbytes = 0;
        ULONG rc = pRR(q, 0, 0, rbuf, sizeof rbuf, &rbytes, NULL);
        CHECK(rc == NO_ERROR, "HttpReceiveHttpRequest rc=%lu", rc);
        if (rc == NO_ERROR) {
            ULONGLONG req_id = 0;
            /* RequestId is at offset 16 (Flags@0, ConnectionId@8, RequestId@16) in HTTP_REQUEST_V1/V2 */
            memcpy(&req_id, rbuf + 16, sizeof req_id);
            HTTP_DATA_CHUNK_ chunk;
            memset(&chunk, 0, sizeof chunk);
            chunk.DataChunkType = 1; /* HttpDataChunkFromFileHandle */
            chunk.FromFileHandle.StartingOffset.QuadPart = 0;
            chunk.FromFileHandle.Length.QuadPart = flen;
            chunk.FromFileHandle.FileHandle = fh;

            HTTP_RESPONSE_ resp;
            memset(&resp, 0, sizeof resp);
            resp.StatusCode = 200;
            resp.pReason = "OK";
            resp.ReasonLength = 2;
            resp.EntityChunkCount = 1;
            resp.pEntityChunks = &chunk;
            ULONG sent = 0;
            ULONG src = pSR(q, req_id, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
            CHECK(src == NO_ERROR, "HttpSendHttpResponse(FromFileHandle) rc=%lu", src);
        }
        WaitForSingleObject(cth, 5000);
        CloseHandle(cth);
        CloseHandle(ctx.ready_ev);
        CHECK(ctx.ok == 1, "H20-S5-01 httpapi 140 KiB streamed file matched byte-for-byte");
    }

    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    DeleteFileA(tfile);
    free(fdata);
    if (q) pXQ(q);
    if (grp) pXG(grp);
    if (sess) pXS(sess);
    pTerm(1, NULL);
    FreeLibrary(h);
}

/* =====================================================================
 * 2. H20-S5-04: ws2_32_ext.cpp WahWaitForNotification completion
 * ===================================================================== */
static volatile LONG g_wah_apc_hits = 0;
static volatile DWORD g_wah_apc_err = 999;
static volatile DWORD g_wah_apc_bytes = 999;
static void *volatile g_wah_apc_ov = NULL;

static void WINAPI test_wah_apc_cb(DWORD dwError, DWORD cbTransferred, LPWSAOVERLAPPED lpOverlapped, DWORD dwFlags)
{
    (void)dwFlags;
    g_wah_apc_err = dwError;
    g_wah_apc_bytes = cbTransferred;
    g_wah_apc_ov = lpOverlapped;
    InterlockedIncrement(&g_wah_apc_hits);
}

typedef struct {
    DWORD (WINAPI *pWait)(HANDLE, HANDLE, LPOVERLAPPED, void *);
    HANDLE helper;
    HANDLE nh;
    OVERLAPPED *ov;
    DWORD rc;
} WahThreadExitCtx;

static DWORD WINAPI wah_exit_thread(void *arg)
{
    WahThreadExitCtx *c = (WahThreadExitCtx *)arg;
    c->rc = c->pWait(c->helper, c->nh, c->ov, NULL);
    return 0;
}

static void test_wah_notify(void)
{
    HMODULE h = LoadLibraryA("ws2_32.dll");
    CHECK(h != NULL, "LoadLibrary(ws2_32.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_OpenH)(HANDLE *);
    typedef DWORD (WINAPI *fn_CloseH)(HANDLE);
    typedef DWORD (WINAPI *fn_CreateN)(HANDLE, HANDLE *);
    typedef DWORD (WINAPI *fn_WaitN)(HANDLE, HANDLE, LPOVERLAPPED, void *);
    typedef DWORD (WINAPI *fn_NotifyAll)(HANDLE);

    fn_OpenH pOpen = (fn_OpenH)(void *)GetProcAddress(h, "WahOpenNotificationHandleHelper");
    fn_CloseH pClose = (fn_CloseH)(void *)GetProcAddress(h, "WahCloseNotificationHandleHelper");
    fn_CreateN pCreate = (fn_CreateN)(void *)GetProcAddress(h, "WahCreateNotificationHandle");
    fn_WaitN pWait = (fn_WaitN)(void *)GetProcAddress(h, "WahWaitForNotification");
    fn_NotifyAll pNotify = (fn_NotifyAll)(void *)GetProcAddress(h, "WahNotifyAllProcesses");
    CHECK(pOpen && pClose && pCreate && pWait && pNotify, "Wah notification exports");
    if (!pOpen || !pClose || !pCreate || !pWait || !pNotify) { FreeLibrary(h); return; }

    HANDLE helper = NULL, nh = NULL;
    CHECK(pOpen(&helper) == 0 && helper, "WahOpenNotificationHandleHelper");
    CHECK(pCreate(helper, &nh) == 0 && nh, "WahCreateNotificationHandle");

    /* 2a. Event + GetOverlappedResult completion via WahNotifyAllProcesses */
    HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL); /* starts signaled: WahWait must reset it */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    DWORD r = pWait(helper, nh, &ov, NULL);
    CHECK(r == WSA_IO_PENDING, "WahWaitForNotification expected WSA_IO_PENDING, got %lu", r);
    CHECK(ov.Internal == 0x103u, "WahWaitForNotification ov.Internal expected STATUS_PENDING, got 0x%lx", (unsigned long)ov.Internal);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "WahWaitForNotification reset hEvent");

    DWORD bytes = 0x5555u;
    SetLastError(0);
    CHECK(!GetOverlappedResult(nh, &ov, &bytes, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE,
          "GetOverlappedResult(FALSE) while pending");

    CHECK(pNotify(helper) == 0, "WahNotifyAllProcesses");
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "H20-S5-04 WahNotifyAllProcesses signaled ov.hEvent");
    CHECK(ov.Internal == 0, "H20-S5-04 ov.Internal expected 0 after notify, got 0x%lx", (unsigned long)ov.Internal);
    bytes = 0x5555u;
    CHECK(GetOverlappedResult(nh, &ov, &bytes, TRUE) && bytes == 0,
          "H20-S5-04 GetOverlappedResult(TRUE) after notify (bytes=%lu, gle=%lu)", bytes, GetLastError());

    /* 2b. IOCP delivery on WahNotifyAllProcesses */
    HANDLE iocp = CreateIoCompletionPort(nh, NULL, (ULONG_PTR)0x4242u, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort(nh)");
    if (iocp) {
        OVERLAPPED iov;
        memset(&iov, 0, sizeof iov);
        CHECK(pWait(helper, nh, &iov, NULL) == WSA_IO_PENDING, "WahWaitForNotification(IOCP)");
        CHECK(pNotify(helper) == 0, "WahNotifyAllProcesses(IOCP)");
        DWORD got_b = 99;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &got_b, &key, &pov, 1000) &&
              key == (ULONG_PTR)0x4242u && pov == &iov && got_b == 0,
              "H20-S5-04 IOCP packet delivered (key=0x%lx pov=%p bytes=%lu)", (unsigned long)key, (void *)pov, got_b);
        CloseHandle(iocp);
    }

    /* 2c. 4-arg LPWSAOVERLAPPED_COMPLETION_ROUTINE APC delivery */
    OVERLAPPED aov;
    memset(&aov, 0, sizeof aov);
    g_wah_apc_hits = 0;
    g_wah_apc_err = 999;
    g_wah_apc_bytes = 999;
    g_wah_apc_ov = NULL;
    CHECK(pWait(helper, nh, &aov, (void *)test_wah_apc_cb) == WSA_IO_PENDING, "WahWaitForNotification(APC)");
    CHECK(pNotify(helper) == 0, "WahNotifyAllProcesses(APC)");
    DWORD sr = SleepEx(500, TRUE);
    CHECK(sr == WAIT_IO_COMPLETION && g_wah_apc_hits == 1 && g_wah_apc_err == 0 &&
          g_wah_apc_bytes == 0 && g_wah_apc_ov == &aov,
          "H20-S5-04 APC fired (sr=%lu hits=%ld err=%lu bytes=%lu ov=%p)",
          sr, (long)g_wah_apc_hits, g_wah_apc_err, g_wah_apc_bytes, g_wah_apc_ov);

    /* 2e. CancelIoEx(nh, &ov) cancels pending WahWaitForNotification immediately */
    OVERLAPPED xov;
    memset(&xov, 0, sizeof xov);
    ResetEvent(ev);
    xov.hEvent = ev;
    CHECK(pWait(helper, nh, &xov, NULL) == WSA_IO_PENDING, "WahWaitForNotification(CancelIoEx)");
    CHECK(CancelIoEx(nh, &xov), "H20-S5-04 CancelIoEx(nh, &xov) succeeded (gle=%lu)", GetLastError());
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && xov.Internal == (ULONG_PTR)0xC0000120u,
          "H20-S5-04 CancelIoEx completed with STATUS_CANCELLED (int=0x%lx)", (unsigned long)xov.Internal);
    SetLastError(0);
    CHECK(!CancelIoEx(nh, &xov) && GetLastError() == ERROR_NOT_FOUND,
          "H20-S5-04 second CancelIoEx returns ERROR_NOT_FOUND (gle=%lu)", GetLastError());

    /* 2f. CloseHandle(nh2) cancels & drains pending waiter immediately (no late OVERLAPPED overwrite) */
    HANDLE nh2 = NULL;
    CHECK(pCreate(helper, &nh2) == 0 && nh2, "WahCreateNotificationHandle(2)");
    if (nh2) {
        OVERLAPPED hov;
        memset(&hov, 0, sizeof hov);
        ResetEvent(ev);
        hov.hEvent = ev;
        CHECK(pWait(helper, nh2, &hov, NULL) == WSA_IO_PENDING, "WahWaitForNotification(CloseHandle)");
        CHECK(CloseHandle(nh2), "CloseHandle(nh2)");
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && hov.Internal == (ULONG_PTR)0xC0000120u,
              "H20-S5-04 CloseHandle(nh2) immediately set STATUS_CANCELLED (int=0x%lx)", (unsigned long)hov.Internal);
        /* Reuse/canary-fill hov and fire WahNotifyAllProcesses: must NOT touch hov */
        memset(&hov, 0xA5, sizeof hov);
        OVERLAPPED canary;
        memset(&canary, 0xA5, sizeof canary);
        CHECK(pNotify(helper) == 0, "WahNotifyAllProcesses after CloseHandle");
        CHECK(memcmp(&hov, &canary, sizeof hov) == 0,
              "H20-S5-04 no late OVERLAPPED overwrite after CloseHandle(nh2)");
    }

    /* 2g. Thread-exit cancels & drains pending waiter immediately (no stack/heap UAF) */
    {
        OVERLAPPED tov;
        memset(&tov, 0, sizeof tov);
        ResetEvent(ev);
        tov.hEvent = ev;
        WahThreadExitCtx tctx = { pWait, helper, nh, &tov, 0 };
        HANDLE th = CreateThread(NULL, 0, wah_exit_thread, &tctx, 0, NULL);
        CHECK(th != NULL, "CreateThread(wah_exit_thread)");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wah_exit_thread exited");
            CloseHandle(th);
            CHECK(tctx.rc == WSA_IO_PENDING, "wah_exit_thread WahWaitForNotification rc=%lu", tctx.rc);
            CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0 && tov.Internal == (ULONG_PTR)0xC0000120u,
                  "H20-S5-04 thread exit set STATUS_CANCELLED (int=0x%lx)", (unsigned long)tov.Internal);
            memset(&tov, 0x5A, sizeof tov);
            OVERLAPPED canary;
            memset(&canary, 0x5A, sizeof canary);
            CHECK(pNotify(helper) == 0, "WahNotifyAllProcesses after thread exit");
            CHECK(memcmp(&tov, &canary, sizeof tov) == 0,
                  "H20-S5-04 no late OVERLAPPED overwrite after thread exit");
        }
    }

    /* 2d. Closing helper cancels pending WahWaitForNotification */
    OVERLAPPED cov;
    memset(&cov, 0, sizeof cov);
    ResetEvent(ev);
    cov.hEvent = ev;
    CHECK(pWait(helper, nh, &cov, NULL) == WSA_IO_PENDING, "WahWaitForNotification(close-cancel)");
    CHECK(pClose(helper) == 0, "WahCloseNotificationHandleHelper");
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "H20-S5-04 helper close signaled pending ov.hEvent");
    CHECK(cov.Internal == (ULONG_PTR)0xC0000120u,
          "H20-S5-04 helper close set STATUS_CANCELLED, got 0x%lx", (unsigned long)cov.Internal);

    CloseHandle(ev);
    CloseHandle(nh);
    FreeLibrary(h);
}

/* =====================================================================
 * 3. H20-S5-06: lzx.cpp odd-length LZX CFDATA frame & truncated header
 * ===================================================================== */
typedef struct {
    const BYTE *data;
    size_t size;
    size_t pos;
    int is_out;
    BYTE out_buf[64];
    size_t out_len;
} CabMemFd;

static CabMemFd g_cab_in, g_cab_out;
static void *CDECL cab_alloc(ULONG cb) { return malloc(cb); }
static void CDECL cab_free(void *pv) { free(pv); }
static INT_PTR CDECL cab_open(char *pszFile, int oflag, int pmode)
{
    (void)pszFile; (void)oflag; (void)pmode;
    g_cab_in.pos = 0;
    return (INT_PTR)&g_cab_in;
}
static UINT CDECL cab_read(INT_PTR hf, void *pv, UINT cb)
{
    CabMemFd *f = (CabMemFd *)hf;
    size_t rem = f->size - f->pos;
    if (cb > rem) cb = (UINT)rem;
    memcpy(pv, f->data + f->pos, cb);
    f->pos += cb;
    return cb;
}
static UINT CDECL cab_write(INT_PTR hf, void *pv, UINT cb)
{
    CabMemFd *f = (CabMemFd *)hf;
    if (f->is_out && f->out_len + cb <= sizeof f->out_buf) {
        memcpy(f->out_buf + f->out_len, pv, cb);
        f->out_len += cb;
    }
    return cb;
}
static int CDECL cab_close(INT_PTR hf) { (void)hf; return 0; }
static LONG CDECL cab_seek(INT_PTR hf, LONG dist, int seektype)
{
    CabMemFd *f = (CabMemFd *)hf;
    size_t np = f->pos;
    if (seektype == 0) np = (size_t)dist;
    else if (seektype == 1) np = f->pos + (size_t)dist;
    else if (seektype == 2) np = f->size + (size_t)dist;
    if (np > f->size) np = f->size;
    f->pos = np;
    return (LONG)np;
}
typedef struct {
    LONG cb;
    char *psz1; char *psz2; char *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} FDINOTIF_;
static INT_PTR CDECL cab_notify(int fdint, FDINOTIF_ *pfdin)
{
    if (fdint == 2 /* fdintCOPY_FILE */) {
        memset(&g_cab_out, 0, sizeof g_cab_out);
        g_cab_out.is_out = 1;
        return (INT_PTR)&g_cab_out;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) return 1;
    (void)pfdin;
    return 0;
}

static size_t build_lzx_cab(BYTE *dst, const BYTE *cfdata, USHORT cbData, USHORT cbUncomp)
{
    /* CFHEADER (36) + CFFOLDER (8) + CFFILE (16 + "a\0" = 18) + CFDATA (8 + cbData) */
    const UINT coffFiles = 36 + 8;
    const UINT coffCabStart = coffFiles + 18;
    const UINT cbCabinet = coffCabStart + 8 + cbData;
    memset(dst, 0, cbCabinet);
    memcpy(dst, "MSCF", 4);
    memcpy(dst + 8, &cbCabinet, 4);
    memcpy(dst + 16, &coffFiles, 4);
    dst[24] = 3; dst[25] = 1; /* v1.3 */
    USHORT one = 1;
    memcpy(dst + 26, &one, 2); /* cFolders */
    memcpy(dst + 28, &one, 2); /* cFiles */

    /* CFFOLDER at 36 */
    memcpy(dst + 36, &coffCabStart, 4);
    memcpy(dst + 40, &one, 2); /* cCFData */
    USHORT typeLzx21 = 0x1503; /* LZX window=21 */
    memcpy(dst + 42, &typeLzx21, 2);

    /* CFFILE at 44 */
    UINT cbFile = cbUncomp;
    memcpy(dst + 44, &cbFile, 4);
    dst[60] = 'a'; dst[61] = '\0';

    /* CFDATA at 62 */
    memcpy(dst + coffCabStart + 4, &cbData, 2);
    memcpy(dst + coffCabStart + 6, &cbUncomp, 2);
    memcpy(dst + coffCabStart + 8, cfdata, cbData);
    return cbCabinet;
}

static void test_lzx_odd_frame(void)
{
    HMODULE h = LoadLibraryA("cabinet.dll");
    CHECK(h != NULL, "LoadLibrary(cabinet.dll)");
    if (!h) return;

    typedef void *(CDECL *fn_FDICreate)(void *, void *, void *, void *, void *, void *, void *, int, void *);
    typedef BOOL (CDECL *fn_FDICopy)(void *, char *, char *, int, void *, void *, void *);
    typedef BOOL (CDECL *fn_FDIDestroy)(void *);
    fn_FDICreate pCreate = (fn_FDICreate)(void *)GetProcAddress(h, "FDICreate");
    fn_FDICopy pCopy = (fn_FDICopy)(void *)GetProcAddress(h, "FDICopy");
    fn_FDIDestroy pDestroy = (fn_FDIDestroy)(void *)GetProcAddress(h, "FDIDestroy");
    CHECK(pCreate && pCopy && pDestroy, "FDI exports");
    if (!pCreate || !pCopy || !pDestroy) { FreeLibrary(h); return; }

    /* Valid odd-length (21-byte) LZX frame with uncompressed block "Hello" (5 bytes):
     * Bits (MSB-first in LE 16-bit words):
     *   word0: E8=0 (1b), block_type=3 (011, 3b), hi16_top12=0 (12b) => 0x3000 (LE: 0x00, 0x30)
     *   word1: hi16_bot4=0 (4b), lo8=5 (00000101, 8b), pad4=0 (4b) => 0x0050 (LE: 0x50, 0x00)
     *   R0=1, R1=1, R2=1 (12 bytes LE)
     *   raw payload: "Hello" (5 bytes) -> total 21 bytes (odd!) */
    static const BYTE lzx_ok[21] = {
        0x00, 0x30, 0x50, 0x00,
        1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0,
        'H', 'e', 'l', 'l', 'o'
    };
    BYTE cab[256];
    int erf[3] = { 0 };
    void *hfdi = pCreate((void *)cab_alloc, (void *)cab_free, (void *)cab_open, (void *)cab_read,
                         (void *)cab_write, (void *)cab_close, (void *)cab_seek, -1, erf);
    CHECK(hfdi != NULL, "FDICreate");
    if (hfdi) {
        g_cab_in.data = cab;
        g_cab_in.size = build_lzx_cab(cab, lzx_ok, sizeof lzx_ok, 5);
        g_cab_in.pos = 0;
        g_cab_in.is_out = 0;
        memset(&g_cab_out, 0, sizeof g_cab_out);
        BOOL ok = pCopy(hfdi, (char *)"in.cab", (char *)"", 0, (void *)cab_notify, NULL, NULL);
        CHECK(ok && g_cab_out.out_len == 5 && memcmp(g_cab_out.out_buf, "Hello", 5) == 0,
              "H20-S5-06 valid odd-length LZX uncompressed frame extracted ok=%d len=%zu", ok, g_cab_out.out_len);

        /* Truncated 1-byte and 3-byte odd-length frames with block_type == 3 must fail cleanly */
        static const BYTE trunc1[1] = { 0x00 };
        static const BYTE trunc3[3] = { 0x00, 0x30, 0x50 };
        g_cab_in.size = build_lzx_cab(cab, trunc1, sizeof trunc1, 5);
        g_cab_in.pos = 0;
        CHECK(!pCopy(hfdi, (char *)"in.cab", (char *)"", 0, (void *)cab_notify, NULL, NULL),
              "H20-S5-06 1-byte truncated LZX frame cleanly rejected");
        g_cab_in.size = build_lzx_cab(cab, trunc3, sizeof trunc3, 5);
        g_cab_in.pos = 0;
        CHECK(!pCopy(hfdi, (char *)"in.cab", (char *)"", 0, (void *)cab_notify, NULL, NULL),
              "H20-S5-06 3-byte truncated odd LZX frame cleanly rejected");
        pDestroy(hfdi);
    }
    FreeLibrary(h);
}

/* =====================================================================
 * 4. H20-S5-02/03: websocket.cpp 64 MiB split-header + uncapped queues
 * ===================================================================== */
typedef void *WS_HANDLE_;
typedef struct { ULONG Type; PVOID pvValue; ULONG ulValueSize; } WS_PROP_;
typedef struct { char *pcName; ULONG ulNameLength; char *pcValue; ULONG ulValueLength; } WS_HDR_;
typedef union {
    struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data;
    struct { BYTE *pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} WS_BUF_;

static int ws_pair_setup(HMODULE hws, ULONG recv_sz, WS_HANDLE_ *out_cli, WS_HANDLE_ *out_srv)
{
    typedef HRESULT (WINAPI *fn_CC)(const WS_PROP_ *, ULONG, WS_HANDLE_ *);
    typedef HRESULT (WINAPI *fn_CS)(const WS_PROP_ *, ULONG, WS_HANDLE_ *);
    typedef HRESULT (WINAPI *fn_BC)(WS_HANDLE_, const char **, ULONG, const char **, ULONG, const WS_HDR_ *, ULONG, WS_HDR_ **, ULONG *);
    typedef HRESULT (WINAPI *fn_EC)(WS_HANDLE_, const WS_HDR_ *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *fn_BS)(WS_HANDLE_, const char *, const char **, ULONG, const WS_HDR_ *, ULONG, WS_HDR_ **, ULONG *);
    typedef HRESULT (WINAPI *fn_ES)(WS_HANDLE_);

    fn_CC pCC = (fn_CC)(void *)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_CS pCS = (fn_CS)(void *)GetProcAddress(hws, "WebSocketCreateServerHandle");
    fn_BC pBC = (fn_BC)(void *)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_EC pEC = (fn_EC)(void *)GetProcAddress(hws, "WebSocketEndClientHandshake");
    fn_BS pBS = (fn_BS)(void *)GetProcAddress(hws, "WebSocketBeginServerHandshake");
    fn_ES pES = (fn_ES)(void *)GetProcAddress(hws, "WebSocketEndServerHandshake");
    if (!pCC || !pCS || !pBC || !pEC || !pBS || !pES) return 0;

    WS_PROP_ prop = { 0 /* RECEIVE_BUFFER_SIZE */, &recv_sz, sizeof recv_sz };
    if (FAILED(pCC(&prop, 1, out_cli))) return 0;
    if (FAILED(pCS(NULL, 0, out_srv))) return 0;

    WS_HDR_ *ch = NULL, *sh = NULL;
    ULONG cc = 0, sc = 0;
    if (FAILED(pBC(*out_cli, NULL, 0, NULL, 0, NULL, 0, &ch, &cc))) return 0;
    WS_HDR_ req[16];
    if (cc + 1 > 16) return 0;
    for (ULONG i = 0; i < cc; i++) req[i] = ch[i];
    req[cc].pcName = (char *)"Host"; req[cc].ulNameLength = 4;
    req[cc].pcValue = (char *)"localhost"; req[cc].ulValueLength = 9;
    if (FAILED(pBS(*out_srv, NULL, NULL, 0, req, cc + 1, &sh, &sc))) return 0;
    if (FAILED(pEC(*out_cli, sh, sc, NULL, NULL, NULL))) return 0;
    if (FAILED(pES(*out_srv))) return 0;
    return 1;
}

static void test_websocket_caps(void)
{
    HMODULE hws = LoadLibraryA("websocket.dll");
    CHECK(hws != NULL, "LoadLibrary(websocket.dll)");
    if (!hws) return;

    typedef HRESULT (WINAPI *fn_CC)(const WS_PROP_ *, ULONG, WS_HANDLE_ *);
    typedef HRESULT (WINAPI *fn_BC)(WS_HANDLE_, const char **, ULONG, const char **, ULONG, const WS_HDR_ *, ULONG, WS_HDR_ **, ULONG *);
    typedef void (WINAPI *fn_Del)(WS_HANDLE_);
    typedef HRESULT (WINAPI *fn_Recv)(WS_HANDLE_, WS_BUF_ *, PVOID);
    typedef HRESULT (WINAPI *fn_GetAct)(WS_HANDLE_, ULONG, WS_BUF_ *, ULONG *, ULONG *, ULONG *, PVOID *, PVOID *);
    typedef void (WINAPI *fn_CompAct)(WS_HANDLE_, PVOID, ULONG);

    fn_CC pCC = (fn_CC)(void *)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_BC pBC = (fn_BC)(void *)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_Del pDel = (fn_Del)(void *)GetProcAddress(hws, "WebSocketDeleteHandle");
    fn_Recv pRecv = (fn_Recv)(void *)GetProcAddress(hws, "WebSocketReceive");
    fn_GetAct pGet = (fn_GetAct)(void *)GetProcAddress(hws, "WebSocketGetAction");
    fn_CompAct pComp = (fn_CompAct)(void *)GetProcAddress(hws, "WebSocketCompleteAction");
    CHECK(pCC && pBC && pDel && pRecv && pGet && pComp, "websocket exports");
    if (!pCC || !pBC || !pDel || !pRecv || !pGet || !pComp) { FreeLibrary(hws); return; }

    /* H20-S5-02: recv_buf_size == 64 MiB with 2 leftover header bytes + full 64 MiB read must NOT abort */
    const ULONG sz64m = 64u * 1024u * 1024u;
    WS_HANDLE_ cli = NULL, srv = NULL;
    CHECK(ws_pair_setup(hws, sz64m, &cli, &srv), "ws_pair_setup(64 MiB)");
    if (cli && srv) {
        CHECK(SUCCEEDED(pRecv(cli, NULL, NULL)), "ws recv(1)");
        WS_BUF_ bufs[2];
        ULONG cnt = 2, act = 0, btype = 0;
        PVOID app = NULL, actx = NULL;
        HRESULT hr = pGet(cli, 2 /* RECEIVE_QUEUE */, bufs, &cnt, &act, &btype, &app, &actx);
        CHECK(SUCCEEDED(hr) && act == 3 /* RECEIVE_FROM_NETWORK */ && bufs[0].Data.ulBufferLength == sz64m,
              "ws get_act(1) hr=0x%08lx act=%lu len=%lu", (unsigned long)hr, act, cnt ? bufs[0].Data.ulBufferLength : 0);
        if (act == 3) {
            /* Frame 1: 4-byte binary "abcd"; Frame 2: partial 2-byte header (FIN=1, BIN, len=127) */
            static const BYTE chunk1[8] = { 0x82, 0x04, 'a', 'b', 'c', 'd', 0x82, 0x7F };
            memcpy(bufs[0].Data.pbBuffer, chunk1, sizeof chunk1);
            pComp(cli, actx, sizeof chunk1);

            cnt = 2; act = 0; actx = NULL;
            hr = pGet(cli, 2, bufs, &cnt, &act, &btype, &app, &actx);
            CHECK(SUCCEEDED(hr) && act == 4 /* INDICATE_RECEIVE_COMPLETE */ && bufs[0].Data.ulBufferLength == 4,
                  "ws deliver frame 1");
            if (actx) pComp(cli, actx, 0);

            /* Now rx_raw has 2 leftover bytes; next recv gets full 64 MiB (8-byte len + payload) */
            CHECK(SUCCEEDED(pRecv(cli, NULL, NULL)), "ws recv(2)");
            cnt = 2; act = 0; actx = NULL;
            hr = pGet(cli, 2, bufs, &cnt, &act, &btype, &app, &actx);
            CHECK(SUCCEEDED(hr) && act == 3 && bufs[0].Data.ulBufferLength == sz64m,
                  "ws get_act(2) hr=0x%08lx act=%lu", (unsigned long)hr, act);
            if (act == 3) {
                /* 8-byte big-endian payload length = sz64m - 8, followed by zeroed payload */
                uint64_t plen = (uint64_t)(sz64m - 8);
                for (int i = 0; i < 8; i++) bufs[0].Data.pbBuffer[i] = (BYTE)(plen >> ((7 - i) * 8));
                bufs[0].Data.pbBuffer[8] = 0xAB;
                bufs[0].Data.pbBuffer[sz64m - 1] = 0xCD;
                pComp(cli, actx, sz64m);

                /* Must NOT be aborted! Next GetAction delivers frame 2 */
                cnt = 2; act = 0; actx = NULL;
                hr = pGet(cli, 2, bufs, &cnt, &act, &btype, &app, &actx);
                CHECK(SUCCEEDED(hr) && act == 4 && cnt == 1 && bufs[0].Data.ulBufferLength == sz64m - 8 &&
                      bufs[0].Data.pbBuffer[0] == 0xAB && bufs[0].Data.pbBuffer[sz64m - 9] == 0xCD,
                      "H20-S5-02 64 MiB split-header frame delivered without false abort (hr=0x%08lx act=%lu len=%lu)",
                      (unsigned long)hr, act, cnt ? bufs[0].Data.ulBufferLength : 0);
                if (actx) pComp(cli, actx, 0);
            }
        }
        pDel(cli); pDel(srv);
    }

    /* H20-S5-03: > 64 MiB buffer property accepted */
    ULONG over64m = sz64m + 4096u;
    WS_PROP_ bigp = { 0, &over64m, sizeof over64m };
    WS_HANDLE_ bh = NULL;
    HRESULT bhr = pCC(&bigp, 1, &bh);
    CHECK(SUCCEEDED(bhr) && bh != NULL, "H20-S5-03 recv_buf_size > 64 MiB accepted (hr=0x%08lx)", (unsigned long)bhr);
    if (bh) pDel(bh);

    /* H20-S5-03: > 4096 queued receives + > 4096-byte subprotocol string */
    cli = NULL; srv = NULL;
    CHECK(ws_pair_setup(hws, 4096, &cli, &srv), "ws_pair_setup(4096)");
    if (cli && srv) {
        int qok = 1;
        for (int i = 0; i < 4100; i++) {
            if (FAILED(pRecv(cli, NULL, (PVOID)(uintptr_t)(i + 1)))) { qok = 0; break; }
        }
        CHECK(qok, "H20-S5-03 queued 4100 (>4096) WebSocketReceive requests");
        pDel(cli); pDel(srv);
    }

    WS_HANDLE_ ph = NULL;
    if (SUCCEEDED(pCC(NULL, 0, &ph)) && ph) {
        char *long_proto = (char *)malloc(5001);
        memset(long_proto, 'a', 5000);
        long_proto[5000] = '\0';
        const char *protos[1] = { long_proto };
        WS_HDR_ *hdrs = NULL;
        ULONG hcnt = 0;
        HRESULT phr = pBC(ph, protos, 1, NULL, 0, NULL, 0, &hdrs, &hcnt);
        CHECK(SUCCEEDED(phr) && hcnt > 0, "H20-S5-03 5000-byte (>4096) subprotocol accepted (hr=0x%08lx)", (unsigned long)phr);
        free(long_proto);
        pDel(ph);
    }

    FreeLibrary(hws);
}

/* =====================================================================
 * 5. H20-S5-11: security_objects.cpp large SD spill & named section SD
 * ===================================================================== */
static void run_sd_inherit_child(void)
{
    char hbuf[32] = { 0 };
    if (!GetEnvironmentVariableA("H20_SD_HANDLE", hbuf, sizeof hbuf)) { exit(10); }
    HANDLE h = (HANDLE)(uintptr_t)strtoull(hbuf, NULL, 16);
    BYTE sd_buf[4096];
    DWORD need = 0;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd_buf, sizeof sd_buf, &need)) {
        fprintf(stderr, "sd_child GetKernelObjectSecurity gle=%lu need=%lu\n", GetLastError(), need);
        exit(11);
    }
    BOOL dacl_present = FALSE, dacl_def = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)sd_buf, &dacl_present, &dacl, &dacl_def) ||
        !dacl_present || !dacl || dacl->AceCount < 50) {
        fprintf(stderr, "sd_child bad DACL present=%d aces=%u\n", dacl_present, dacl ? dacl->AceCount : 0);
        exit(12);
    }
    exit(0);
}

static void test_security_objects(void)
{
    /* Build a >1.5 KiB SD (60 ACEs) so tt_object_sd_export spills to @sd:<file> on CreateProcess */
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid), "AllocateAndInitializeSid");
    if (!sid) return;

    BYTE acl_mem[2400];
    PACL acl = (PACL)acl_mem;
    CHECK(InitializeAcl(acl, sizeof acl_mem, ACL_REVISION), "InitializeAcl");
    for (int i = 0; i < 60; i++) {
        CHECK(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid), "AddAccessAllowedAce(%d)", i);
    }
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);

    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, TRUE };
    HANDLE ev = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW with large (>1.5 KiB) SD");
    if (ev) {
        char hstr[32];
        snprintf(hstr, sizeof hstr, "%llx", (unsigned long long)(uintptr_t)ev);
        SetEnvironmentVariableA("H20_SD_HANDLE", hstr);
        DWORD ec = 999;
        CHECK(run_self_child("sd_inherit_child", &ec) && ec == 0,
              "H20-S5-11 large SD spill export/import across CreateProcess (ec=%lu)", ec);
        SetEnvironmentVariableA("H20_SD_HANDLE", NULL);
        CloseHandle(ev);
    }

    /* Named section SD round-trip (open_named_kernel_obj) */
    WCHAR mname[64];
    swprintf(mname, 64, L"Local\\H20S5SecMap_%lu", GetCurrentProcessId());
    HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, mname);
    CHECK(fm != NULL, "CreateFileMappingW named with custom SD");
    if (fm) {
        HMODULE hadv = LoadLibraryA("advapi32.dll");
        typedef DWORD (WINAPI *fn_GetNamedSec)(const WCHAR *, DWORD, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
        fn_GetNamedSec pGNS = (fn_GetNamedSec)(void *)GetProcAddress(hadv, "GetNamedSecurityInfoW");
        if (pGNS) {
            PACL got_dacl = NULL;
            PSECURITY_DESCRIPTOR got_sd = NULL;
            DWORD sr = pGNS(mname, 6 /* SE_KERNEL_OBJECT */, DACL_SECURITY_INFORMATION, NULL, NULL, &got_dacl, NULL, &got_sd);
            CHECK(sr == ERROR_SUCCESS && got_dacl && got_dacl->AceCount == 60,
                  "H20-S5-11 GetNamedSecurityInfoW on named section sr=%lu aces=%u", sr, got_dacl ? got_dacl->AceCount : 0);
            if (got_sd) LocalFree(got_sd);
        }
        FreeLibrary(hadv);
        CloseHandle(fm);
    }
    FreeSid(sid);
}

/* =====================================================================
 * 6. H20-S5-12: samlib.cpp USER_ALL_INFORMATION <subauth.h> ABI verify
 * ===================================================================== */
static void test_samlib_user_all_abi(void)
{
    _Static_assert(sizeof(USER_ALL_INFORMATION) == (sizeof(void *) == 8 ? 316 : 196),
                   "USER_ALL_INFORMATION matches Windows <subauth.h> pshpack4");
    HMODULE h = LoadLibraryA("samlib.dll");
    CHECK(h != NULL, "LoadLibrary(samlib.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_Conn)(UNICODE_STRING *, HANDLE *, DWORD, void *);
    typedef LONG (WINAPI *fn_Enum)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_Lkp)(HANDLE, UNICODE_STRING *, void **);
    typedef LONG (WINAPI *fn_OpenD)(HANDLE, DWORD, void *, HANDLE *);
    typedef LONG (WINAPI *fn_CreateU)(HANDLE, UNICODE_STRING *, DWORD, HANDLE *, ULONG *);
    typedef LONG (WINAPI *fn_QueryU)(HANDLE, ULONG, void **);
    typedef LONG (WINAPI *fn_DelU)(HANDLE);
    typedef LONG (WINAPI *fn_Close)(HANDLE);
    typedef LONG (WINAPI *fn_Free)(void *);

    fn_Conn pConn = (fn_Conn)(void *)GetProcAddress(h, "SamConnect");
    fn_Enum pEnum = (fn_Enum)(void *)GetProcAddress(h, "SamEnumerateDomainsInSamServer");
    fn_Lkp pLkp = (fn_Lkp)(void *)GetProcAddress(h, "SamLookupDomainInSamServer");
    fn_OpenD pOpenD = (fn_OpenD)(void *)GetProcAddress(h, "SamOpenDomain");
    fn_CreateU pCreateU = (fn_CreateU)(void *)GetProcAddress(h, "SamCreateUserInDomain");
    fn_QueryU pQueryU = (fn_QueryU)(void *)GetProcAddress(h, "SamQueryInformationUser");
    fn_DelU pDelU = (fn_DelU)(void *)GetProcAddress(h, "SamDeleteUser");
    fn_Close pClose = (fn_Close)(void *)GetProcAddress(h, "SamCloseHandle");
    fn_Free pFree = (fn_Free)(void *)GetProcAddress(h, "SamFreeMemory");

    HANDLE hs = NULL, hd = NULL, hu = NULL;
    if (pConn && pConn(NULL, &hs, 0x000F003F, NULL) == 0 && hs) {
        ULONG ctx = 0, cnt = 0; void *db = NULL, *dsid = NULL;
        if (pEnum(hs, &ctx, &db, 0xFFFFFFFF, &cnt) == 0 && cnt > 0 && db) {
            struct { ULONG Rid; UNICODE_STRING Name; } *doms = db;
            if (pLkp(hs, &doms[0].Name, &dsid) == 0 && dsid) {
                pOpenD(hs, 0x000F07FF, dsid, &hd);
                pFree(dsid);
            }
            pFree(db);
        }
        if (hd) {
            WCHAR nm[] = L"H20S5SamUser";
            UNICODE_STRING us = { (USHORT)(wcslen(nm) * 2), (USHORT)((wcslen(nm) + 1) * 2), nm };
            ULONG rid = 0;
            if (pCreateU(hd, &us, 0x000F07FF, &hu, &rid) == 0 && hu) {
                void *ui = NULL;
                CHECK(pQueryU(hu, 21, &ui) == 0 && ui, "SamQueryInformationUser(21)");
                if (ui) {
                    USER_ALL_INFORMATION *ua = (USER_ALL_INFORMATION *)ui;
                    CHECK(ua->UserId == rid && ua->PrimaryGroupId == 513 &&
                          ua->UserName.Length == us.Length &&
                          memcmp(ua->UserName.Buffer, nm, us.Length) == 0 &&
                          (const BYTE *)ua->UserName.Buffer >= (const BYTE *)ua + (sizeof(void *) == 8 ? 320 : 200),
                          "H20-S5-12 USER_ALL_INFORMATION fields & 8B-aligned string buffer");
                    pFree(ui);
                }
                pDelU(hu);
            }
            pClose(hd);
        }
        pClose(hs);
    }
    FreeLibrary(h);
}

/* =====================================================================
 * 7. H20-S5-13: etw.cpp QueryAllTracesA/W with PropertyArrayCount > 64
 * ===================================================================== */
static void test_etw_query_all_traces(void)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary(advapi32.dll)");
    if (!h) return;

    typedef ULONG (WINAPI *fn_QAll)(void **, ULONG, ULONG *);
    fn_QAll pQW = (fn_QAll)(void *)GetProcAddress(h, "QueryAllTracesW");
    fn_QAll pQA = (fn_QAll)(void *)GetProcAddress(h, "QueryAllTracesA");
    CHECK(pQW && pQA, "QueryAllTracesW/A exports");
    if (!pQW || !pQA) { FreeLibrary(h); return; }

    const ULONG N = 128;
    const ULONG PROP_SZ = 1024;
    BYTE *pool = (BYTE *)calloc(N, PROP_SZ);
    void *arr[128];
    for (ULONG i = 0; i < N; i++) {
        BYTE *p = pool + i * PROP_SZ;
        *(ULONG *)p = PROP_SZ;              /* Wnode.BufferSize */
        *(ULONG *)(p + 112) = 120;          /* LoggerNameOffset (offsetof in EVENT_TRACE_PROPERTIES) */
        arr[i] = p;
    }

    ULONG sc = 0;
    ULONG rw = pQW(arr, N, &sc);
    CHECK(rw == ERROR_SUCCESS && sc >= 1,
          "H20-S5-13 QueryAllTracesW(count=128) expected ERROR_SUCCESS & sc>=1, got rc=%lu sc=%lu", rw, sc);

    sc = 0;
    ULONG ra = pQA(arr, N, &sc);
    CHECK(ra == ERROR_SUCCESS && sc >= 1,
          "H20-S5-13 QueryAllTracesA(count=128) expected ERROR_SUCCESS & sc>=1, got rc=%lu sc=%lu", ra, sc);

    /* NULL slot past index 64 must still fail ERROR_INVALID_PARAMETER */
    arr[100] = NULL;
    sc = 0x5555u;
    CHECK(pQW(arr, N, &sc) == ERROR_INVALID_PARAMETER && sc == 0x5555u,
          "H20-S5-13 QueryAllTracesW(count=128, arr[100]=NULL) -> ERROR_INVALID_PARAMETER");

    free(pool);
    FreeLibrary(h);
}

/* =====================================================================
 * 8. H20-S5-14/15: services.cpp deliver() fault-safe guest writes + DeleteService
 * ===================================================================== */
static volatile LONG g_svc_cb_hits = 0;
static void CALLBACK svc_notify_cb(void *param)
{
    (void)param;
    InterlockedIncrement(&g_svc_cb_hits);
}

static void run_svc_fault_child(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) exit(20);

    typedef DWORD (WINAPI *fn_Notify)(SC_HANDLE, DWORD, void *);
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    fn_Notify pNotify = (fn_Notify)(void *)GetProcAddress(hadv, "NotifyServiceStatusChangeW");
    if (!pNotify) exit(21);

    /* Allocate SERVICE_NOTIFYW on its own page, register watch, then PAGE_NOACCESS before triggering */
    SERVICE_NOTIFYW *sn = (SERVICE_NOTIFYW *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!sn) exit(22);
    memset(sn, 0, sizeof *sn);
    sn->dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    sn->pfnNotifyCallback = svc_notify_cb;

    DWORD rc = pNotify(scm, SERVICE_NOTIFY_CREATED, sn);
    if (rc != ERROR_SUCCESS) { fprintf(stderr, "svc_fault_child notify rc=%lu\n", rc); exit(23); }

    DWORD oldp = 0;
    if (!VirtualProtect(sn, 4096, PAGE_NOACCESS, &oldp)) exit(24);

    /* Create & delete a service -> triggers svc_watch_thread deliver() against PAGE_NOACCESS sn! */
    WCHAR sname[64];
    swprintf(sname, 64, L"H20S5FaultSvc_%lu", GetCurrentProcessId());
    SC_HANDLE svc = CreateServiceW(scm, sname, sname, SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                   L"C:\\windows\\system32\\cmd.exe", NULL, NULL, NULL, NULL, NULL);
    if (svc) {
        Sleep(150); /* allow svc_watch_thread to run deliver() */
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    VirtualFree(sn, 0, MEM_RELEASE);
    CloseServiceHandle(scm);
    FreeLibrary(hadv);
    exit(0);
}

static void test_services_notify_fault_safe(void)
{
    DWORD ec = 999;
    CHECK(run_self_child("svc_fault_child", &ec) && ec == 0,
          "H20-S5-14 deliver() on PAGE_NOACCESS SERVICE_NOTIFYW did not crash (ec=%lu)", ec);

    /* Normal NotifyServiceStatusChangeW + DeleteService still works */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    typedef DWORD (WINAPI *fn_Notify)(SC_HANDLE, DWORD, void *);
    fn_Notify pNotify = (fn_Notify)(void *)GetProcAddress(hadv, "NotifyServiceStatusChangeW");
    if (pNotify) {
        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof sn);
        sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = svc_notify_cb;
        g_svc_cb_hits = 0;
        CHECK(pNotify(scm, SERVICE_NOTIFY_CREATED, &sn) == ERROR_SUCCESS, "NotifyServiceStatusChangeW(valid)");

        WCHAR sname[64];
        swprintf(sname, 64, L"H20S5OkSvc_%lu", GetCurrentProcessId());
        SC_HANDLE svc = CreateServiceW(scm, sname, sname, SERVICE_ALL_ACCESS,
                                       SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                       L"C:\\windows\\system32\\cmd.exe", NULL, NULL, NULL, NULL, NULL);
        CHECK(svc != NULL, "CreateServiceW");
        if (svc) {
            for (int i = 0; i < 20 && !g_svc_cb_hits; i++) SleepEx(50, TRUE);
            CHECK(g_svc_cb_hits == 1 && sn.dwNotificationStatus == 0 && (sn.dwNotificationTriggered & SERVICE_NOTIFY_CREATED),
                  "H20-S5-14 valid NotifyServiceStatusChangeW delivered (hits=%ld trig=0x%lx)",
                  (long)g_svc_cb_hits, sn.dwNotificationTriggered);
            if (sn.pszServiceNames) LocalFree(sn.pszServiceNames);
            CHECK(DeleteService(svc), "H20-S5-15 DeleteService succeeded");
            CloseServiceHandle(svc);
        }
    }
    CloseServiceHandle(scm);
    FreeLibrary(hadv);
}

/* =====================================================================
 * 9. H20-S5-16: snmp_net_ext.cpp ber_parse_oid validation
 * ===================================================================== */
typedef struct { uint32_t len; BYTE *ptr; } smiOCTETS_;
typedef struct { uint32_t len; uint32_t *ptr; } smiOID_;
typedef struct {
    uint32_t syntax;
    union {
        int32_t sNumber;
        uint32_t uNumber;
        struct { uint32_t hipart; uint32_t lopart; } hNumber;
        smiOCTETS_ string;
        smiOID_ oid;
        BYTE empty;
    } value;
} smiVALUE_;

static size_t ber_len_enc(BYTE *dst, size_t n)
{
    if (n < 128) { dst[0] = (BYTE)n; return 1; }
    if (n < 256) { dst[0] = 0x81; dst[1] = (BYTE)n; return 2; }
    dst[0] = 0x82; dst[1] = (BYTE)(n >> 8); dst[2] = (BYTE)(n & 0xFF); return 3;
}

static size_t build_snmp_msg(BYTE *out, const BYTE *oid_val, size_t oid_len,
                             BYTE val_tag, const BYTE *val_bytes, size_t val_len)
{
    BYTE vb[512], vbl[520], pdu[540], top[560];
    size_t p = 0;
    /* OID TLV */
    vb[p++] = 0x06;
    p += ber_len_enc(vb + p, oid_len);
    memcpy(vb + p, oid_val, oid_len); p += oid_len;
    /* Value TLV */
    vb[p++] = val_tag;
    p += ber_len_enc(vb + p, val_len);
    if (val_len) { memcpy(vb + p, val_bytes, val_len); p += val_len; }

    /* VarBind SEQ -> VarBindList SEQ */
    BYTE vb_tlv[520];
    size_t q = 0;
    vb_tlv[q++] = 0x30; q += ber_len_enc(vb_tlv + q, p);
    memcpy(vb_tlv + q, vb, p); q += p;

    size_t r = 0;
    vbl[r++] = 0x30; r += ber_len_enc(vbl + r, q);
    memcpy(vbl + r, vb_tlv, q); r += q;

    /* PDU body: reqId=1, err=0, errIdx=0, vbl */
    static const BYTE pdu_hdr[9] = { 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00 };
    size_t pb_len = sizeof pdu_hdr + r;
    size_t s = 0;
    pdu[s++] = 0xA0; /* GetRequest */
    s += ber_len_enc(pdu + s, pb_len);
    memcpy(pdu + s, pdu_hdr, sizeof pdu_hdr); s += sizeof pdu_hdr;
    memcpy(pdu + s, vbl, r); s += r;

    /* Top body: ver=1, community="pub", pdu */
    static const BYTE ver_comm[8] = { 0x02, 0x01, 0x01, 0x04, 0x03, 'p', 'u', 'b' };
    size_t tb_len = sizeof ver_comm + s;
    memcpy(top, ver_comm, sizeof ver_comm);
    memcpy(top + sizeof ver_comm, pdu, s);

    size_t t = 0;
    out[t++] = 0x30;
    t += ber_len_enc(out + t, tb_len);
    memcpy(out + t, top, tb_len); t += tb_len;
    return t;
}

static void test_snmp_ber_oid(void)
{
    HMODULE h = LoadLibraryA("wsnmp32.dll");
    CHECK(h != NULL, "LoadLibrary(wsnmp32.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_Start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *fn_Clean)(void);
    typedef HANDLE (WINAPI *fn_CreateSess)(HWND, UINT, void *, void *);
    typedef DWORD (WINAPI *fn_Close)(HANDLE);
    typedef DWORD (WINAPI *fn_Decode)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *, const smiOCTETS_ *);
    typedef DWORD (WINAPI *fn_GetPdu)(HANDLE, int *, int *, int *, int *, HANDLE *);
    typedef DWORD (WINAPI *fn_GetVb)(HANDLE, DWORD, smiOID_ *, smiVALUE_ *);
    typedef DWORD (WINAPI *fn_FreeEnt)(HANDLE);
    typedef DWORD (WINAPI *fn_FreeCtx)(HANDLE);
    typedef DWORD (WINAPI *fn_FreePdu)(HANDLE);
    typedef DWORD (WINAPI *fn_FreeVbl)(HANDLE);
    typedef DWORD (WINAPI *fn_FreeDesc)(DWORD, void *);

    fn_Start pStart = (fn_Start)(void *)GetProcAddress(h, "SnmpStartup");
    fn_Clean pClean = (fn_Clean)(void *)GetProcAddress(h, "SnmpCleanup");
    fn_CreateSess pOpen = (fn_CreateSess)(void *)GetProcAddress(h, "SnmpCreateSession");
    fn_Close pClose = (fn_Close)(void *)GetProcAddress(h, "SnmpClose");
    fn_Decode pDec = (fn_Decode)(void *)GetProcAddress(h, "SnmpDecodeMsg");
    fn_GetPdu pGetPdu = (fn_GetPdu)(void *)GetProcAddress(h, "SnmpGetPduData");
    fn_GetVb pGetVb = (fn_GetVb)(void *)GetProcAddress(h, "SnmpGetVb");
    fn_FreeEnt pFreeEnt = (fn_FreeEnt)(void *)GetProcAddress(h, "SnmpFreeEntity");
    fn_FreeCtx pFreeCtx = (fn_FreeCtx)(void *)GetProcAddress(h, "SnmpFreeContext");
    fn_FreePdu pFreePdu = (fn_FreePdu)(void *)GetProcAddress(h, "SnmpFreePdu");
    fn_FreeVbl pFreeVbl = (fn_FreeVbl)(void *)GetProcAddress(h, "SnmpFreeVbl");
    fn_FreeDesc pFreeDesc = (fn_FreeDesc)(void *)GetProcAddress(h, "SnmpFreeDescriptor");
    CHECK(pStart && pClean && pOpen && pClose && pDec && pGetPdu && pGetVb, "wsnmp32 exports");
    if (!pStart || !pDec || !pOpen) { FreeLibrary(h); return; }

    DWORD a, b, c, d, e;
    pStart(&a, &b, &c, &d, &e);
    HANDLE sess = pOpen(NULL, 0, NULL, NULL);
    CHECK(sess != NULL, "SnmpCreateSession");

    BYTE msg[600];
    HANDLE src = NULL, dst = NULL, ctx = NULL, pdu = NULL;

    /* 9a. Truncated first OID arc ({0x81}) must be rejected */
    static const BYTE oid_trunc[1] = { 0x81 };
    smiOCTETS_ oct = { (uint32_t)build_snmp_msg(msg, oid_trunc, sizeof oid_trunc, 0x05, NULL, 0), msg };
    CHECK(pDec(sess, &src, &dst, &ctx, &pdu, &oct) == 0,
          "H20-S5-16 truncated first OID arc rejected");

    /* 9b. Overflowing first OID arc (0xFFFFFFFF + 81 = 0x100000050 -> 0x90 0x80 0x80 0x80 0x50) rejected */
    static const BYTE oid_ovf[5] = { 0x90, 0x80, 0x80, 0x80, 0x50 };
    oct.len = (uint32_t)build_snmp_msg(msg, oid_ovf, sizeof oid_ovf, 0x05, NULL, 0);
    CHECK(pDec(sess, &src, &dst, &ctx, &pdu, &oct) == 0,
          "H20-S5-16 overflowing >32-bit first OID arc rejected");

    /* 9c. Overlong >128-arc OID (130 arcs: first byte 0x2B = 1.3 + 128 more 1-byte arcs) rejected */
    BYTE oid_130[129];
    oid_130[0] = 0x2B;
    memset(oid_130 + 1, 0x01, 128);
    oct.len = (uint32_t)build_snmp_msg(msg, oid_130, sizeof oid_130, 0x05, NULL, 0);
    CHECK(pDec(sess, &src, &dst, &ctx, &pdu, &oct) == 0,
          "H20-S5-16 130-arc (>128) OID rejected");

    /* 9d. Malformed OID in varbind VALUE (vt == 0x06) rejected */
    static const BYTE oid_good[2] = { 0x2B, 0x06 };
    oct.len = (uint32_t)build_snmp_msg(msg, oid_good, sizeof oid_good, 0x06, oid_trunc, sizeof oid_trunc);
    CHECK(pDec(sess, &src, &dst, &ctx, &pdu, &oct) == 0,
          "H20-S5-16 malformed OID in varbind value rejected");

    /* 9e. Exact max boundary first OID arc (2.4294967295 -> 0x10000004F -> 0x90 0x80 0x80 0x80 0x4F) accepted */
    static const BYTE oid_max_ok[5] = { 0x90, 0x80, 0x80, 0x80, 0x4F };
    oct.len = (uint32_t)build_snmp_msg(msg, oid_max_ok, sizeof oid_max_ok, 0x05, NULL, 0);
    src = dst = ctx = pdu = NULL;
    CHECK(pDec(sess, &src, &dst, &ctx, &pdu, &oct) > 0 && pdu != NULL,
          "H20-S5-16 exact max first OID arc (2.4294967295) accepted");
    if (pdu) {
        HANDLE vbl = NULL;
        pGetPdu(pdu, NULL, NULL, NULL, NULL, &vbl);
        if (vbl) {
            smiOID_ nm = { 0, NULL };
            smiVALUE_ val;
            memset(&val, 0, sizeof val);
            CHECK(pGetVb(vbl, 1, &nm, &val) != 0 && nm.len == 2 && nm.ptr[0] == 2 && nm.ptr[1] == 0xFFFFFFFFu,
                  "H20-S5-16 decoded max first arc {2, 0xFFFFFFFF} (len=%u)", nm.len);
            if (nm.ptr) pFreeDesc(0x06, &nm);
            pFreeVbl(vbl);
        }
        pFreePdu(pdu);
    }
    if (src) pFreeEnt(src);
    if (dst) pFreeEnt(dst);
    if (ctx) pFreeCtx(ctx);

    /* 9f. Exact 128-arc OID accepted */
    BYTE oid_128[127];
    oid_128[0] = 0x2B;
    memset(oid_128 + 1, 0x02, 126);
    oct.len = (uint32_t)build_snmp_msg(msg, oid_128, sizeof oid_128, 0x05, NULL, 0);
    src = dst = ctx = pdu = NULL;
    CHECK(pDec(sess, &src, &dst, &ctx, &pdu, &oct) > 0 && pdu != NULL,
          "H20-S5-16 exact 128-arc OID accepted");
    if (pdu) {
        HANDLE vbl = NULL;
        pGetPdu(pdu, NULL, NULL, NULL, NULL, &vbl);
        if (vbl) {
            smiOID_ nm = { 0, NULL };
            smiVALUE_ val;
            memset(&val, 0, sizeof val);
            CHECK(pGetVb(vbl, 1, &nm, &val) != 0 && nm.len == 128 && nm.ptr[0] == 1 && nm.ptr[1] == 3 && nm.ptr[127] == 2,
                  "H20-S5-16 decoded 128-arc OID (len=%u)", nm.len);
            if (nm.ptr) pFreeDesc(0x06, &nm);
            pFreeVbl(vbl);
        }
        pFreePdu(pdu);
    }
    if (src) pFreeEnt(src);
    if (dst) pFreeEnt(dst);
    if (ctx) pFreeCtx(ctx);

    if (sess) pClose(sess);
    pClean();
    FreeLibrary(h);
}

/* =====================================================================
 * 10. H20-S5-17: wininet.cpp UrlCacheRetrieveEntryStream/File retire-and-replace
 * ===================================================================== */
typedef struct {
    DWORD struct_size;
    WCHAR *source_url;
    WCHAR *local_file;
    DWORD entry_type;
    DWORD hit_rate;
    DWORD exempt_delta;
    DWORD reserved;
    FILETIME last_mod, expire, last_access, last_sync;
    BYTE *hdr_info;
    DWORD hdr_size;
    BYTE *extra_data;
    DWORD extra_size;
    DWORD file_size_lo, file_size_hi;
} UrlCacheEntryInfo_;

static void test_wininet_cache_retire(void)
{
    HMODULE h = LoadLibraryA("wininet.dll");
    CHECK(h != NULL, "LoadLibrary(wininet.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *fn_Create)(const WCHAR *, DWORD, const WCHAR *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fn_Commit)(const WCHAR *, const WCHAR *, FILETIME, FILETIME, DWORD, const WCHAR *, DWORD, const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *fn_Del)(const WCHAR *);
    typedef DWORD (WINAPI *fn_RetStream)(void *, const WCHAR *, DWORD, UrlCacheEntryInfo_ *, HANDLE *);
    typedef DWORD (WINAPI *fn_RetFile)(void *, const WCHAR *, UrlCacheEntryInfo_ *, HANDLE *);
    typedef DWORD (WINAPI *fn_ReadStream)(HANDLE, ULONGLONG, void *, DWORD, DWORD *);
    typedef void (WINAPI *fn_CloseH)(HANDLE);
    typedef DWORD (WINAPI *fn_FreeInfo)(UrlCacheEntryInfo_ *);

    fn_Create pCreate = (fn_Create)(void *)GetProcAddress(h, "CreateUrlCacheEntryW");
    fn_Commit pCommit = (fn_Commit)(void *)GetProcAddress(h, "CommitUrlCacheEntryW");
    fn_Del pDel = (fn_Del)(void *)GetProcAddress(h, "DeleteUrlCacheEntryW");
    fn_RetStream pRetS = (fn_RetStream)(void *)GetProcAddress(h, "UrlCacheRetrieveEntryStream");
    fn_RetFile pRetF = (fn_RetFile)(void *)GetProcAddress(h, "UrlCacheRetrieveEntryFile");
    fn_ReadStream pReadS = (fn_ReadStream)(void *)GetProcAddress(h, "UrlCacheReadEntryStream");
    fn_CloseH pCloseH = (fn_CloseH)(void *)GetProcAddress(h, "UrlCacheCloseEntryHandle");
    fn_FreeInfo pFreeInfo = (fn_FreeInfo)(void *)GetProcAddress(h, "UrlCacheFreeEntryInfo");
    CHECK(pCreate && pCommit && pDel && pRetS && pRetF && pReadS && pCloseH && pFreeInfo, "wininet urlcache exports");
    if (!pCreate || !pRetS || !pCloseH) { FreeLibrary(h); return; }

    WCHAR url[128], f1[MAX_PATH], f2[MAX_PATH];
    swprintf(url, 128, L"http://h20s5.local/retire_%lu.txt", GetCurrentProcessId());
    FILETIME ft0 = { 0, 0 };

    /* Entry #1 */
    CHECK(pCreate(url, 8, L"txt", f1, 0), "CreateUrlCacheEntryW(1)");
    HANDLE fh = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD bw = 0;
    if (fh != INVALID_HANDLE_VALUE) { WriteFile(fh, "ENTRY001", 8, &bw, NULL); CloseHandle(fh); }
    CHECK(pCommit(url, f1, ft0, ft0, 1, NULL, 0, L"txt", NULL), "CommitUrlCacheEntryW(1)");

    /* Pin entry #1 via UrlCacheRetrieveEntryStream */
    UrlCacheEntryInfo_ info1;
    memset(&info1, 0, sizeof info1);
    HANDLE h1 = NULL;
    CHECK(pRetS(NULL, url, 0, &info1, &h1) == 0 && h1 != NULL, "UrlCacheRetrieveEntryStream(1)");

    /* Commit replacement entry #2 for the SAME URL -> retires pinned entry #1 into g_cache_retired */
    CHECK(pCreate(url, 8, L"txt", f2, 0), "CreateUrlCacheEntryW(2)");
    fh = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh != INVALID_HANDLE_VALUE) { WriteFile(fh, "ENTRY002", 8, &bw, NULL); CloseHandle(fh); }
    CHECK(pCommit(url, f2, ft0, ft0, 1, NULL, 0, L"txt", NULL), "CommitUrlCacheEntryW(2)");

    /* Pin entry #2 via UrlCacheRetrieveEntryFile */
    UrlCacheEntryInfo_ info2;
    memset(&info2, 0, sizeof info2);
    HANDLE h2 = NULL;
    CHECK(pRetF(NULL, url, &info2, &h2) == 0 && h2 != NULL, "UrlCacheRetrieveEntryFile(2)");

    /* Closing h1 (retired entry #1) MUST unpin retired #1 and NOT unlock replacement entry #2! */
    char rbuf[16] = { 0 };
    DWORD rgot = 0;
    CHECK(pReadS(h1, 0, rbuf, 8, &rgot) == 0 && rgot == 8 && memcmp(rbuf, "ENTRY001", 8) == 0,
          "UrlCacheReadEntryStream(1) reads retired entry #1");
    pCloseH(h1);
    pFreeInfo(&info1);

    /* Entry #2 is STILL pinned by h2, so DeleteUrlCacheEntryW(url) must NOT delete it (returns FALSE / SHARING_VIOLATION)
     * and f2 must still exist on disk until h2 closes! */
    SetLastError(0);
    BOOL del_while_pinned = pDel(url);
    CHECK(!del_while_pinned && GetFileAttributesW(f2) != INVALID_FILE_ATTRIBUTES,
          "H20-S5-17 closing retired h1 did NOT unpin replacement entry #2 (del=%d gle=%lu)",
          del_while_pinned, GetLastError());

    pCloseH(h2);
    pFreeInfo(&info2);
    /* Once h2 closes, PENDING_DELETE_CACHE_ENTRY auto-deletes entry #2 and unlinks f2 */
    SetLastError(0);
    CHECK(GetFileAttributesW(f2) == INVALID_FILE_ATTRIBUTES && !pDel(url) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "H20-S5-17 entry #2 auto-deleted and unlinked once h2 closed (attrs=0x%lx gle=%lu)",
          GetFileAttributesW(f2), GetLastError());

    FreeLibrary(h);
}

/* =====================================================================
 * 11. H20-S5-07: cabinet.cpp >256 MiB Buffer Mode & Raw XPRESS Decompress
 * ===================================================================== */
static void wr_le16_b(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr_le32_b(BYTE *p, uint32_t v) {
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}
static void wr_le64_b(BYTE *p, uint64_t v) { wr_le32_b(p, (uint32_t)v); wr_le32_b(p + 4, (uint32_t)(v >> 32)); }

static void test_cabinet_large_io(void)
{
    HMODULE h = LoadLibraryA("cabinet.dll");
    CHECK(h != NULL, "LoadLibrary(cabinet.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *fn_CreateD)(DWORD, void *, void **);
    typedef BOOL (WINAPI *fn_Decomp)(void *, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *fn_CloseD)(void *);

    fn_CreateD pCreateD = (fn_CreateD)(void *)GetProcAddress(h, "CreateDecompressor");
    fn_Decomp pDecomp = (fn_Decomp)(void *)GetProcAddress(h, "Decompress");
    fn_CloseD pCloseD = (fn_CloseD)(void *)GetProcAddress(h, "CloseDecompressor");
    CHECK(pCreateD && pDecomp && pCloseD, "Compression API exports");
    if (!pCreateD || !pDecomp || !pCloseD) { FreeLibrary(h); return; }

    /* 11a. Buffer Mode XPRESS header claiming 260 MiB (> 256 MiB COMP_MAX_IO_SIZE) size query */
    const uint64_t target_sz = 260ull * 1024ull * 1024ull;
    const uint32_t bsz = 65536u;
    const uint32_t nblocks = (uint32_t)(target_sz / bsz); /* 4160 */
    const size_t bm_len = 24u + (size_t)nblocks * 9u; /* 9 bytes per block satisfies rem_in / 9 >= nblocks */
    BYTE *bm = (BYTE *)calloc(1, bm_len);
    bm[0] = 0x0A; bm[1] = 0x51; bm[2] = 0xE5; bm[3] = 0xC0;
    wr_le16_b(bm + 4, 24);
    bm[6] = 3; /* XPRESS */
    bm[7] = 0;
    wr_le64_b(bm + 8, target_sz);
    wr_le32_b(bm + 16, bsz);
    wr_le32_b(bm + 20, nblocks);

    void *dh = NULL;
    CHECK(pCreateD(3 /* COMPRESS_ALGORITHM_XPRESS */, NULL, &dh) && dh, "CreateDecompressor(XPRESS)");
    if (dh) {
        SIZE_T out_sz = 0;
        SetLastError(0);
        BOOL ok = pDecomp(dh, bm, bm_len, NULL, 0, &out_sz);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INSUFFICIENT_BUFFER && out_sz == (SIZE_T)target_sz,
              "H20-S5-07 Buffer Mode >256 MiB size query expected INSUFFICIENT_BUFFER/%llu, got ok=%d gle=%lu sz=%zu",
              (unsigned long long)target_sz, ok, gle, (size_t)out_sz);
        pCloseD(dh);
    }
    free(bm);

    /* 11b. Raw XPRESS stream decoding to 260 MiB (count-only size query with NULL dst):
     * 1 literal (bit 0) + 4160 matches of dist=1, len=65535 (each encoded as match_word=0x0007, nib=15, 255, le16(65532))
     * Wait: 4160 * 65535 + 1 = 272,625,601 (~260 MiB) > 256 MiB!
     * Group into 32-bit flag words: first word = bit0=0 (literal) + 31 matches (0x7FFFFFFF), then 133 words of 32 matches (0xFFFFFFFF),
     * plus 1 final word with remaining matches + 1-bits EOF padding! */
    const uint32_t total_matches = 4160u; /* 1 + 4160 * 65535 = 272,625,601 > 256 MiB */
    const uint64_t raw_target = 1ull + (uint64_t)total_matches * 65535ull;
    BYTE *raw = (BYTE *)malloc(64 * 1024);
    size_t rp = 0;
    uint32_t emitted_matches = 0;
    int first_word = 1;
    int has_nib = 0;
    size_t nib_pos = 0;
    while (emitted_matches < total_matches) {
        uint32_t rem = total_matches - emitted_matches;
        uint32_t slots = first_word ? 31u : 32u;
        uint32_t take = rem < slots ? rem : slots;
        uint32_t fw = first_word ? 0x7FFFFFFFu : 0xFFFFFFFFu;
        wr_le32_b(raw + rp, fw); rp += 4;
        if (first_word) { raw[rp++] = 'A'; first_word = 0; }
        for (uint32_t i = 0; i < take; i++) {
            /* dist=1 -> (dist-1)<<3 = 0; low_len=7 -> match_word = 0x0007; len_m3 = 65532 (>= 22, <= 65535) */
            wr_le16_b(raw + rp, 0x0007u); rp += 2;
            if (!has_nib) { nib_pos = rp; raw[rp++] = 0x0Fu; has_nib = 1; }
            else { raw[nib_pos] |= 0xF0u; has_nib = 0; }
            raw[rp++] = 255;
            wr_le16_b(raw + rp, 65532u); rp += 2;
        }
        emitted_matches += take;
    }
    /* Last flag word already has 31 trailing 1-bits after the final match (1 + 4160 = 130*32 + 1), which is EOF at pos == in_size */

    void *rdh = NULL;
    CHECK(pCreateD(3u | (1u << 29) /* XPRESS | COMPRESS_RAW */, NULL, &rdh) && rdh, "CreateDecompressor(XPRESS|RAW)");
    if (rdh) {
        BYTE tiny[1] = {0};
        SIZE_T out_sz = 0;
        SetLastError(0);
        BOOL ok = pDecomp(rdh, raw, rp, tiny, 1, &out_sz);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INSUFFICIENT_BUFFER && out_sz == (SIZE_T)raw_target,
              "H20-S5-07 Raw XPRESS >256 MiB count-only query expected INSUFFICIENT_BUFFER/%llu, got ok=%d gle=%lu sz=%zu",
              (unsigned long long)raw_target, ok, gle, (size_t)out_sz);
        SetLastError(0);
        SIZE_T null_sz = 0x55AA;
        CHECK(!pDecomp(rdh, raw, rp, NULL, 0, &null_sz) && GetLastError() == ERROR_INVALID_PARAMETER && null_sz == 0x55AA,
              "S125-OPEN-20 Raw XPRESS NULL output expected INVALID_PARAMETER, got gle=%lu sz=%zu", GetLastError(), (size_t)null_sz);
        pCloseD(rdh);
    }
    free(raw);
    FreeLibrary(h);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "sd_inherit_child") == 0) {
        run_sd_inherit_child();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "svc_fault_child") == 0) {
        run_svc_fault_child();
        return 0;
    }

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    test_httpapi_stream_drain();
    test_wah_notify();
    test_lzx_odd_frame();
    test_websocket_caps();
    test_security_objects();
    test_samlib_user_all_abi();
    test_etw_query_all_traces();
    test_services_notify_fault_safe();
    test_snmp_ber_oid();
    test_wininet_cache_retire();
    test_cabinet_large_io();

    WSACleanup();
    if (g_failures) {
        fprintf(stderr, "TEST_H20_S5_NET_P0_1440 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H20_S5_NET_P0_1440 OK\n");
    return 0;
}
