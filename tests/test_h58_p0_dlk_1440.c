/*
 * Regression test for Hunt 58 P0/P1/P2 Deadlocks & Chained-SEH Destroy Fixes
 * (H58-DLK-01..04, H58-DLK-06..10):
 *   1. H58-DLK-01 (rpc_rt.cpp): TerminateThread inside RPC server call unblocks
 *      RpcServerUnregisterIf(wait=TRUE) and RpcMgmtWaitServerListen cleanly + no BindShard stack UAF.
 *   2. H58-DLK-02/03/07 (http.cpp, winhttp.cpp): WinHttpInlineStrand at_end=true TerminateThread
 *      recovery + WinHttpCloseHandle HANDLE_CLOSING + sync WebSocket recv TerminateThread unwedge.
 *   3. H58-DLK-04 (d2d1_*): Multi-threaded Factory + WIC RT/Brush/GradientStops chained-SEH Release()
 *      off FLock (guest IWICBitmap Release() unwind still releases Device & Factory without deadlock).
 *   4. H58-DLK-06 (dwrite_layout.cpp): TextFormat & TextLayout chained-SEH destroy(void*) releases
 *      all remaining guest COM spans/callbacks after an earlier guest Release() unwinds via SEH.
 *   5. H58-DLK-08 (httpapi.cpp, cryptxml.cpp): HttpCreateHttpHandle/HttpCreateRequestQueue bad-ptr
 *      rollbacks (pinned Ref) + CryptXmlCreateReference bad-ptr rollback.
 *   6. H58-DLK-09 (file_path.cpp, ole32_storage.cpp): CopyFileExW TerminateThread inside
 *      CopyProgressRoutine releases source/dst file handles & sharing locks + StgCreateDocfile release.
 *   7. H58-DLK-10 (crypt32_ext.cpp, crypto_ncrypt.inc): I_CryptInstallAsn1Module/Uninstall lifecycle
 *      + NCryptNotifyChangeKey bad-ptr rollback & register/unregister lifecycle.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <rpc.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H58_SEH 0xE0580001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h58_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H58_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

/* ============================================================================
 * 1. H58-DLK-01: RPC server TerminateThread inside active call
 * ============================================================================ */
static const GUID IID_H58_RPC = { 0x58001440, 0x1440, 0x4580, { 0x91, 0x58, 0x00, 0x14, 0x40, 0xde, 0xad, 0x01 } };
static const RPC_SYNTAX_IDENTIFIER g_ndr_syntax = {
    { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 }
};

static HANDLE g_rpc_in_call = NULL;
static volatile DWORD g_rpc_worker_tid = 0;
static volatile LONG g_rpc_block_mode = 0;

static void __RPC_USER h58_rpc_dispatch(PRPC_MESSAGE msg)
{
    if (InterlockedCompareExchange(&g_rpc_block_mode, 0, 0)) {
        g_rpc_worker_tid = GetCurrentThreadId();
        SetEvent(g_rpc_in_call);
        Sleep(INFINITE);
    }
    msg->BufferLength = 4;
    if (I_RpcGetBuffer(msg) == RPC_S_OK && msg->Buffer)
        *(DWORD *)msg->Buffer = 0x58011440u;
}

static RPC_DISPATCH_FUNCTION g_h58_disp_fns[1] = { h58_rpc_dispatch };
static RPC_DISPATCH_TABLE g_h58_disp_tbl = { 1, g_h58_disp_fns, 0 };

typedef struct RpcClientCtx {
    RPC_BINDING_HANDLE bh;
    RPC_CLIENT_INTERFACE *cli_if;
    RPC_STATUS st;
} RpcClientCtx;

static DWORD WINAPI h58_rpc_client_thr(void *arg)
{
    RpcClientCtx *c = (RpcClientCtx *)arg;
    RPC_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.Handle = c->bh;
    msg.DataRepresentation = 0x00000010u;
    msg.BufferLength = 4;
    msg.ProcNum = 0;
    msg.RpcInterfaceInformation = c->cli_if;
    c->st = I_RpcGetBuffer(&msg);
    if (c->st == RPC_S_OK && msg.Buffer) {
        *(DWORD *)msg.Buffer = 0x12345678u;
        c->st = I_RpcSendReceive(&msg);
        I_RpcFreeBuffer(&msg);
    }
    return 0;
}

typedef struct RpcUnregCtx {
    RPC_SERVER_INTERFACE *srv_if;
    RPC_STATUS unreg_st;
    RPC_STATUS wait_st;
} RpcUnregCtx;

static DWORD WINAPI h58_rpc_unreg_thr(void *arg)
{
    RpcUnregCtx *u = (RpcUnregCtx *)arg;
    u->unreg_st = RpcServerUnregisterIf(u->srv_if, NULL, TRUE);
    RpcMgmtStopServerListening(NULL);
    u->wait_st = RpcMgmtWaitServerListen();
    return 0;
}

static void test_h58_dlk01_rpc_terminate(void)
{
    RPC_SERVER_INTERFACE srv_if;
    memset(&srv_if, 0, sizeof(srv_if));
    srv_if.Length = sizeof(srv_if);
    srv_if.InterfaceId.SyntaxGUID = IID_H58_RPC;
    srv_if.InterfaceId.SyntaxVersion.MajorVersion = 1;
    srv_if.TransferSyntax = g_ndr_syntax;
    srv_if.DispatchTable = &g_h58_disp_tbl;

    RPC_CLIENT_INTERFACE cli_if;
    memset(&cli_if, 0, sizeof(cli_if));
    cli_if.Length = sizeof(cli_if);
    cli_if.InterfaceId = srv_if.InterfaceId;
    cli_if.TransferSyntax = g_ndr_syntax;

    char ep[64];
    wsprintfA(ep, "h58_dlk01_%lu", GetCurrentProcessId());
    RPC_STATUS st = RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 4, (RPC_CSTR)ep, NULL);
    CHECK(st == RPC_S_OK, "RpcServerUseProtseqEpA st=%ld", (long)st);
    st = RpcServerRegisterIf(&srv_if, NULL, NULL);
    CHECK(st == RPC_S_OK, "RpcServerRegisterIf st=%ld", (long)st);
    st = RpcServerListen(1, 4, TRUE);
    CHECK(st == RPC_S_OK || st == RPC_S_ALREADY_LISTENING, "RpcServerListen st=%ld", (long)st);

    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE bh = NULL;
    st = RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb);
    CHECK(st == RPC_S_OK && sb, "RpcStringBindingComposeA st=%ld", (long)st);
    if (sb) {
        st = RpcBindingFromStringBindingA(sb, &bh);
        RpcStringFreeA(&sb);
    }
    CHECK(st == RPC_S_OK && bh, "RpcBindingFromStringBindingA st=%ld", (long)st);

    g_rpc_in_call = CreateEventA(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_rpc_block_mode, 1);

    RpcClientCtx cctx = { bh, &cli_if, RPC_S_OK };
    HANDLE hCli = CreateThread(NULL, 0, h58_rpc_client_thr, &cctx, 0, NULL);
    CHECK(hCli != NULL, "CreateThread rpc client");

    DWORD w = WaitForSingleObject(g_rpc_in_call, 5000);
    CHECK(w == WAIT_OBJECT_0 && g_rpc_worker_tid != 0, "RPC server entered dispatch w=%lu tid=%lu", (unsigned long)w, (unsigned long)g_rpc_worker_tid);
    if (w == WAIT_OBJECT_0 && g_rpc_worker_tid) {
        HANDLE hSrv = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, g_rpc_worker_tid);
        CHECK(hSrv != NULL, "OpenThread RPC server worker gle=%lu", (unsigned long)GetLastError());
        if (hSrv) {
            CHECK(TerminateThread(hSrv, 0x1440), "TerminateThread RPC worker");
            CHECK(WaitForSingleObject(hSrv, 5000) == WAIT_OBJECT_0, "RPC worker exited");
            CloseHandle(hSrv);
        }
    }

    RpcUnregCtx uctx = { &srv_if, (RPC_STATUS)-1, (RPC_STATUS)-1 };
    HANDLE hUnreg = CreateThread(NULL, 0, h58_rpc_unreg_thr, &uctx, 0, NULL);
    CHECK(hUnreg != NULL, "CreateThread rpc unreg");
    if (hUnreg) {
        DWORD uw = WaitForSingleObject(hUnreg, 5000);
        CHECK(uw == WAIT_OBJECT_0, "H58-DLK-01: RpcServerUnregisterIf(wait=TRUE) + RpcMgmtWaitServerListen did not deadlock (uw=%lu)", (unsigned long)uw);
        if (uw == WAIT_OBJECT_0) {
            CHECK(uctx.unreg_st == RPC_S_OK, "RpcServerUnregisterIf st=%ld", (long)uctx.unreg_st);
            CHECK(uctx.wait_st == RPC_S_OK, "RpcMgmtWaitServerListen st=%ld", (long)uctx.wait_st);
        }
        CloseHandle(hUnreg);
    }
    if (hCli) {
        CHECK(WaitForSingleObject(hCli, 5000) == WAIT_OBJECT_0, "RPC client call exited after worker kill");
        CloseHandle(hCli);
    }
    if (bh) RpcBindingFree(&bh);
    if (g_rpc_in_call) CloseHandle(g_rpc_in_call);
}

/* ============================================================================
 * 2. H58-DLK-02 / H58-DLK-03 / H58-DLK-07: WinHTTP inline strand + WS recv unwind
 * ============================================================================ */
typedef struct HttpSrvCtx {
    SOCKET lsock;
    unsigned short port;
    HANDLE send_ws_frame;
    volatile LONG stop;
} HttpSrvCtx;

static void compute_ws_accept(const char *key, char *out, DWORD out_sz)
{
    char combined[128];
    snprintf(combined, sizeof(combined), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    BYTE digest[20];
    DWORD dlen = sizeof(digest);
    out[0] = 0;
    if (CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash)) {
            if (CryptHashData(hash, (const BYTE *)combined, (DWORD)strlen(combined), 0) &&
                CryptGetHashParam(hash, HP_HASHVAL, digest, &dlen, 0)) {
                DWORD clen = out_sz;
                if (CryptBinaryToStringA(digest, dlen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out, &clen)) {
                    out[clen] = 0;
                }
            }
            CryptDestroyHash(hash);
        }
        CryptReleaseContext(prov, 0);
    }
}

static DWORD WINAPI h58_http_srv_thr(void *arg)
{
    HttpSrvCtx *s = (HttpSrvCtx *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->lsock, &rfds);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[2048];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = 0;
            if (strstr(req, "GET /ws ")) {
                const char *kh = strstr(req, "Sec-WebSocket-Key:");
                if (!kh) kh = strstr(req, "sec-websocket-key:");
                char key[64] = {0};
                if (kh) {
                    kh += 18;
                    while (*kh == ' ') kh++;
                    size_t i = 0;
                    while (kh[i] && kh[i] != '\r' && kh[i] != '\n' && i + 1 < sizeof(key)) { key[i] = kh[i]; i++; }
                    key[i] = 0;
                }
                char acc[64];
                compute_ws_accept(key, acc, sizeof(acc));
                char resp[512];
                int rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
                send(c, resp, rlen, 0);
                /* Hold open until main thread signals us to send frame after terminating first recv thread */
                if (WaitForSingleObject(s->send_ws_frame, 5000) == WAIT_OBJECT_0) {
                    unsigned char frame[4] = { 0x81, 0x02, 'o', 'k' };
                    send(c, (const char *)frame, 4, 0);
                    Sleep(150);
                }
            } else {
                const char *body = "hello-h58-inline-strand-payload";
                char resp[512];
                int rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: %u\r\n"
                    "Connection: close\r\n\r\n%s",
                    (unsigned)strlen(body), body);
                send(c, resp, rlen, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

typedef struct WhAsyncState {
    HANDLE ev_headers;
    HANDLE ev_in_inline;
    HANDLE ev_closing;
    HANDLE ev_done;
    volatile LONG block_in_da;
    volatile LONG saw_da;
} WhAsyncState;

static void CALLBACK h58_wh_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD info_len)
{
    (void)h; (void)info; (void)info_len;
    WhAsyncState *st = (WhAsyncState *)ctx;
    if (!st) return;
    if (status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) {
        WinHttpReceiveResponse(h, NULL);
    } else if (status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) {
        SetEvent(st->ev_headers);
    } else if (status == WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE) {
        InterlockedIncrement(&st->saw_da);
        if (InterlockedCompareExchange(&st->block_in_da, 0, 0)) {
            SetEvent(st->ev_in_inline);
            Sleep(INFINITE);
        } else {
            SetEvent(st->ev_done);
        }
    } else if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        SetEvent(st->ev_closing);
    }
}

static DWORD WINAPI h58_qda_inline_thr(void *arg)
{
    HINTERNET hReq = (HINTERNET)arg;
    WinHttpQueryDataAvailable(hReq, NULL);
    return 0;
}

static DWORD WINAPI h58_ws_recv_thr(void *arg)
{
    HINTERNET hWs = (HINTERNET)arg;
    char buf[32];
    DWORD got = 0;
    WINHTTP_WEB_SOCKET_BUFFER_TYPE bt = 0;
    WinHttpWebSocketReceive(hWs, buf, sizeof(buf), &got, &bt);
    return 0;
}

static void test_h58_dlk02_03_07_winhttp(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");
    int slen = sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    CHECK(listen(ls, 8) == 0, "listen");

    HttpSrvCtx srv;
    memset(&srv, 0, sizeof(srv));
    srv.lsock = ls;
    srv.port = ntohs(sa.sin_port);
    srv.send_ws_frame = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hSrv = CreateThread(NULL, 0, h58_http_srv_thr, &srv, 0, NULL);
    CHECK(hSrv != NULL, "http server thread");

    /* Part A: H58-DLK-03 WinHttpInlineStrand TerminateThread + WinHttpCloseHandle */
    HINTERNET hSes = WinHttpOpen(L"h58/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
    CHECK(hSes != NULL, "WinHttpOpen async");
    HINTERNET hConn = hSes ? WinHttpConnect(hSes, L"127.0.0.1", srv.port, 0) : NULL;
    CHECK(hConn != NULL, "WinHttpConnect");

    if (hConn) {
        WhAsyncState st;
        memset(&st, 0, sizeof(st));
        st.ev_headers = CreateEventA(NULL, TRUE, FALSE, NULL);
        st.ev_in_inline = CreateEventA(NULL, TRUE, FALSE, NULL);
        st.ev_closing = CreateEventA(NULL, TRUE, FALSE, NULL);
        st.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        st.block_in_da = 1;

        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", L"/inline", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        CHECK(hReq != NULL, "WinHttpOpenRequest");
        if (hReq) {
            WinHttpSetStatusCallback(hReq, h58_wh_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
            CHECK(WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, (DWORD_PTR)&st), "WinHttpSendRequest");
            CHECK(WaitForSingleObject(st.ev_headers, 5000) == WAIT_OBJECT_0, "HEADERS_AVAILABLE received");
            /* Give transfer thread a moment to buffer the tiny 31-byte body so QDA runs inline */
            Sleep(60);

            HANDLE hInl = CreateThread(NULL, 0, h58_qda_inline_thr, hReq, 0, NULL);
            CHECK(hInl != NULL, "inline QDA thread");
            DWORD iw = WaitForSingleObject(st.ev_in_inline, 5000);
            CHECK(iw == WAIT_OBJECT_0, "entered DATA_AVAILABLE callback (iw=%lu)", (unsigned long)iw);
            if (iw == WAIT_OBJECT_0) {
                CHECK(TerminateThread(hInl, 0x1441), "TerminateThread inside inline strand callback");
                CHECK(WaitForSingleObject(hInl, 5000) == WAIT_OBJECT_0, "inline strand thread terminated");
            }
            if (hInl) CloseHandle(hInl);

            /* WinHttpCloseHandle MUST NOT hang and HANDLE_CLOSING MUST fire after TerminateThread */
            CHECK(WinHttpCloseHandle(hReq), "H58-DLK-03: WinHttpCloseHandle after inline TerminateThread");
            DWORD cw = WaitForSingleObject(st.ev_closing, 5000);
            CHECK(cw == WAIT_OBJECT_0, "H58-DLK-03: HANDLE_CLOSING fired after inline TerminateThread (cw=%lu)", (unsigned long)cw);
        }

        /* Follow-up async request on same session verifies CbPool is healthy (H58-DLK-02) */
        ResetEvent(st.ev_headers);
        ResetEvent(st.ev_closing);
        ResetEvent(st.ev_done);
        InterlockedExchange(&st.block_in_da, 0);
        HINTERNET hReq2 = WinHttpOpenRequest(hConn, L"GET", L"/ok2", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        if (hReq2) {
            WinHttpSetStatusCallback(hReq2, h58_wh_cb, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
            CHECK(WinHttpSendRequest(hReq2, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, (DWORD_PTR)&st), "follow-up SendRequest");
            CHECK(WaitForSingleObject(st.ev_headers, 5000) == WAIT_OBJECT_0, "follow-up HEADERS_AVAILABLE");
            CHECK(WinHttpQueryDataAvailable(hReq2, NULL), "follow-up QDA");
            CHECK(WaitForSingleObject(st.ev_done, 5000) == WAIT_OBJECT_0, "follow-up DATA_AVAILABLE");
            CHECK(WinHttpCloseHandle(hReq2), "follow-up CloseHandle");
            CHECK(WaitForSingleObject(st.ev_closing, 5000) == WAIT_OBJECT_0, "follow-up HANDLE_CLOSING");
        }
        CloseHandle(st.ev_headers);
        CloseHandle(st.ev_in_inline);
        CloseHandle(st.ev_closing);
        CloseHandle(st.ev_done);
        WinHttpCloseHandle(hConn);
    }
    if (hSes) WinHttpCloseHandle(hSes);

    /* Part B: H58-DLK-07 sync WinHttpWebSocketReceive TerminateThread unwedge */
    HINTERNET hSyncSes = WinHttpOpen(L"h58ws/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET hSyncConn = hSyncSes ? WinHttpConnect(hSyncSes, L"127.0.0.1", srv.port, 0) : NULL;
    HINTERNET hUpReq = hSyncConn ? WinHttpOpenRequest(hSyncConn, L"GET", L"/ws", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
    if (hUpReq) {
        CHECK(WinHttpSetOption(hUpReq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "UPGRADE_TO_WEB_SOCKET");
        CHECK(WinHttpSendRequest(hUpReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0), "WS SendRequest");
        CHECK(WinHttpReceiveResponse(hUpReq, NULL), "WS ReceiveResponse");
        HINTERNET hWs = WinHttpWebSocketCompleteUpgrade(hUpReq, 0);
        WinHttpCloseHandle(hUpReq);
        CHECK(hWs != NULL, "WinHttpWebSocketCompleteUpgrade gle=%lu", (unsigned long)GetLastError());
        if (hWs) {
            HANDLE hRx = CreateThread(NULL, 0, h58_ws_recv_thr, hWs, 0, NULL);
            CHECK(hRx != NULL, "ws recv thread");
            Sleep(80); /* thread is now blocked inside tt_ws_recv_frame with recv_pending==true */
            CHECK(TerminateThread(hRx, 0x1442), "TerminateThread inside WinHttpWebSocketReceive");
            CHECK(WaitForSingleObject(hRx, 5000) == WAIT_OBJECT_0, "ws recv thread terminated");
            CloseHandle(hRx);

            /* Now let server send "ok" and verify recv_pending was unwedged (not ERROR_INVALID_OPERATION 4317) */
            SetEvent(srv.send_ws_frame);
            char buf[32] = {0};
            DWORD got = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE bt = 0;
            DWORD re = WinHttpWebSocketReceive(hWs, buf, sizeof(buf), &got, &bt);
            CHECK(re == NO_ERROR && got == 2 && memcmp(buf, "ok", 2) == 0,
                  "H58-DLK-07: WinHttpWebSocketReceive after TerminateThread re=%lu got=%lu", (unsigned long)re, (unsigned long)got);
            WinHttpCloseHandle(hWs);
        }
    }
    if (hSyncConn) WinHttpCloseHandle(hSyncConn);
    if (hSyncSes) WinHttpCloseHandle(hSyncSes);

    InterlockedExchange(&srv.stop, 1);
    SetEvent(srv.send_ws_frame);
    closesocket(ls);
    if (hSrv) { WaitForSingleObject(hSrv, 3000); CloseHandle(hSrv); }
    CloseHandle(srv.send_ws_frame);
    WSACleanup();
}

/* ============================================================================
 * 3. H58-DLK-04: D2D1 chained-SEH destroy(void*) & off-FLock release
 * ============================================================================ */
typedef struct FakeWicBmp {
    IWICBitmap iface;
    volatile LONG refs;
    int throw_on_last;
    volatile LONG released;
} FakeWicBmp;

static HRESULT STDMETHODCALLTYPE fw_qi(IWICBitmap *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IWICBitmapSource) || IsEqualGUID(iid, &IID_IWICBitmap)) {
        *out = self;
        IWICBitmap_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fw_addref(IWICBitmap *self)
{
    FakeWicBmp *b = (FakeWicBmp *)self;
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG STDMETHODCALLTYPE fw_release(IWICBitmap *self)
{
    FakeWicBmp *b = (FakeWicBmp *)self;
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 1 && b->throw_on_last) {
        InterlockedIncrement(&b->released);
        b->throw_on_last = 0;
        RaiseException(EXC_H58_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE fw_getsize(IWICBitmap *s, UINT *w, UINT *h) { (void)s; *w = 8; *h = 8; return S_OK; }
static HRESULT STDMETHODCALLTYPE fw_getpf(IWICBitmap *s, WICPixelFormatGUID *pf) { (void)s; *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT STDMETHODCALLTYPE fw_getres(IWICBitmap *s, double *x, double *y) { (void)s; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE fw_copypal(IWICBitmap *s, IWICPalette *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fw_copypx(IWICBitmap *s, const WICRect *r, UINT st, UINT cb, BYTE *buf) { (void)s; (void)r; (void)st; if (buf && cb) memset(buf, 0, cb); return S_OK; }
static HRESULT STDMETHODCALLTYPE fw_lock(IWICBitmap *s, const WICRect *r, DWORD fl, IWICBitmapLock **out) { (void)s; (void)r; (void)fl; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fw_setpal(IWICBitmap *s, IWICPalette *p) { (void)s; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE fw_setres(IWICBitmap *s, double x, double y) { (void)s; (void)x; (void)y; return S_OK; }

static IWICBitmapVtbl g_fw_vtbl = {
    fw_qi, fw_addref, fw_release,
    fw_getsize, fw_getpf, fw_getres, fw_copypal, fw_copypx,
    fw_lock, fw_setpal, fw_setres
};

typedef HRESULT (WINAPI *PFN_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);

static void test_h58_dlk04_d2d1_chained_seh(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;
    PFN_D2D1CreateFactory pCreate = (PFN_D2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory export");
    if (!pCreate) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory MT hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    FakeWicBmp bmp;
    memset(&bmp, 0, sizeof(bmp));
    bmp.iface.lpVtbl = &g_fw_vtbl;
    bmp.refs = 1;
    bmp.throw_on_last = 0;

    D2D1_RENDER_TARGET_PROPERTIES rtp;
    memset(&rtp, 0, sizeof(rtp));
    rtp.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
    rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;

    ID2D1RenderTarget *rt = NULL;
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, &bmp.iface, &rtp, &rt);
    if (SUCCEEDED(hr) && rt) {
        bmp.throw_on_last = 1;
        /* Create brush & gradient stops and release them cleanly */
        D2D1_GRADIENT_STOP stops[2] = {
            { 0.0f, { 1.0f, 0.0f, 0.0f, 1.0f } },
            { 1.0f, { 0.0f, 0.0f, 1.0f, 1.0f } }
        };
        ID2D1GradientStopCollection *gsc = NULL;
        HRESULT ghr = rt->lpVtbl->CreateGradientStopCollection(rt, stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
        CHECK(SUCCEEDED(ghr) && gsc != NULL, "CreateGradientStopCollection hr=0x%lx", (unsigned long)ghr);
        if (gsc) {
            D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 0.0f, 0.0f }, { 8.0f, 8.0f } };
            ID2D1LinearGradientBrush *lgb = NULL;
            HRESULT bhr = ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gsc, &lgb);
            CHECK(SUCCEEDED(bhr) && lgb != NULL, "CreateLinearGradientBrush hr=0x%lx", (unsigned long)bhr);
            if (lgb) ID2D1LinearGradientBrush_Release(lgb);
            ID2D1GradientStopCollection_Release(gsc);
        }

        /* Release RT while guest IWICBitmap::Release() unwinds via SEH:
         * RT chained-SEH destroy(void*) MUST still release Device and Factory! */
        int caught = 0;
        RUN_CATCH(caught, ID2D1RenderTarget_Release(rt));
        CHECK(caught == 1 && bmp.released == 1, "H58-DLK-04: RT Release caught guest WIC SEH (caught=%d rel=%ld)", caught, (long)bmp.released);
        CHECK(bmp.refs == 1, "H58-DLK-04: guest WIC bitmap refcount returned to 1 (got %ld)", (long)bmp.refs);
    }

    /* Factory::Release() must return 0 (no leaked ref from RT/Device after SEH unwind) */
    ULONG frem = ID2D1Factory_Release(fac);
    CHECK(frem == 0, "H58-DLK-04: D2D1 Factory final Release() == 0 after RT SEH unwind (got %lu)", (unsigned long)frem);
}

/* ============================================================================
 * 4. H58-DLK-06: DWrite TextFormat & TextLayout chained-SEH destroy(void*)
 * ============================================================================ */
typedef struct FakeInlineObj {
    IDWriteInlineObject iface;
    volatile LONG refs;
    int throw_on_release;
    volatile LONG released_to_one;
} FakeInlineObj;

static HRESULT STDMETHODCALLTYPE fio_qi(IDWriteInlineObject *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDWriteInlineObject)) {
        *out = s;
        IDWriteInlineObject_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fio_addref(IDWriteInlineObject *s)
{
    return (ULONG)InterlockedIncrement(&((FakeInlineObj *)s)->refs);
}
static ULONG STDMETHODCALLTYPE fio_release(IDWriteInlineObject *s)
{
    FakeInlineObj *o = (FakeInlineObj *)s;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 1) {
        InterlockedIncrement(&o->released_to_one);
        if (o->throw_on_release) {
            o->throw_on_release = 0;
            RaiseException(EXC_H58_SEH, 0, 0, NULL);
        }
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE fio_draw(IDWriteInlineObject *s, void *c, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sw, BOOL rtl, IUnknown *ef)
{ (void)s; (void)c; (void)r; (void)x; (void)y; (void)sw; (void)rtl; (void)ef; return S_OK; }
static HRESULT STDMETHODCALLTYPE fio_metrics(IDWriteInlineObject *s, DWRITE_INLINE_OBJECT_METRICS *m)
{ (void)s; m->width = 10; m->height = 10; m->baseline = 8; m->supportsSideways = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE fio_overhang(IDWriteInlineObject *s, DWRITE_OVERHANG_METRICS *m)
{ (void)s; memset(m, 0, sizeof(*m)); return S_OK; }
static HRESULT STDMETHODCALLTYPE fio_break(IDWriteInlineObject *s, DWRITE_BREAK_CONDITION *b, DWRITE_BREAK_CONDITION *a)
{ (void)s; *b = DWRITE_BREAK_CONDITION_NEUTRAL; *a = DWRITE_BREAK_CONDITION_NEUTRAL; return S_OK; }

static IDWriteInlineObjectVtbl g_fio_vtbl = {
    fio_qi, fio_addref, fio_release,
    fio_draw, fio_metrics, fio_overhang, fio_break
};

typedef HRESULT (WINAPI *PFN_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static void test_h58_dlk06_dwrite_chained_seh(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryA(dwrite.dll)");
    if (!hdw) return;
    PFN_DWriteCreateFactory pCreate = (PFN_DWriteCreateFactory)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    /* Part A: TextFormat with throwing trimming sign */
    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us", &fmt);
    CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat hr=0x%lx", (unsigned long)hr);
    if (fmt) {
        FakeInlineObj sign_obj = { { &g_fio_vtbl }, 1, 1, 0 };
        DWRITE_TRIMMING trim = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
        CHECK(SUCCEEDED(IDWriteTextFormat_SetTrimming(fmt, &trim, &sign_obj.iface)), "TextFormat SetTrimming");
        int caught = 0;
        RUN_CATCH(caught, IDWriteTextFormat_Release(fmt));
        CHECK(caught == 1 && sign_obj.released_to_one == 1 && sign_obj.refs == 1,
              "H58-DLK-06: TextFormat chained-SEH Release (caught=%d rel=%ld refs=%ld)",
              caught, (long)sign_obj.released_to_one, (long)sign_obj.refs);
    }

    /* Part B: TextLayout with 3 guest COM objects across spans; first throws SEH on Release(),
     * chained-SEH destroy(void*) MUST still release objects 2 & 3! */
    IDWriteTextFormat *fmt2 = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us", &fmt2);
    IDWriteTextLayout *lay = NULL;
    if (SUCCEEDED(hr) && fmt2) {
        hr = IDWriteFactory_CreateTextLayout(fac, L"ABCDEF", 6, fmt2, 200.0f, 100.0f, &lay);
        IDWriteTextFormat_Release(fmt2);
    }
    CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout hr=0x%lx", (unsigned long)hr);
    if (lay) {
        FakeInlineObj obj1 = { { &g_fio_vtbl }, 1, 1, 0 };
        FakeInlineObj obj2 = { { &g_fio_vtbl }, 1, 0, 0 };
        FakeInlineObj eff3 = { { &g_fio_vtbl }, 1, 0, 0 };
        DWRITE_TEXT_RANGE r0 = { 0, 1 }, r1 = { 1, 1 }, r2 = { 2, 2 };
        CHECK(SUCCEEDED(IDWriteTextLayout_SetInlineObject(lay, &obj1.iface, r0)), "SetInlineObject span 0");
        CHECK(SUCCEEDED(IDWriteTextLayout_SetInlineObject(lay, &obj2.iface, r1)), "SetInlineObject span 1");
        CHECK(SUCCEEDED(IDWriteTextLayout_SetDrawingEffect(lay, (IUnknown *)&eff3.iface, r2)), "SetDrawingEffect span 2");

        int caught = 0;
        RUN_CATCH(caught, IDWriteTextLayout_Release(lay));
        CHECK(caught == 1, "H58-DLK-06: TextLayout Release caught SEH from span 0");
        CHECK(obj1.refs == 1 && obj1.released_to_one == 1, "H58-DLK-06: span 0 obj released (refs=%ld)", (long)obj1.refs);
        CHECK(obj2.refs == 1 && obj2.released_to_one == 1, "H58-DLK-06: span 1 obj still released after SEH (refs=%ld)", (long)obj2.refs);
        CHECK(eff3.refs == 1 && eff3.released_to_one == 1, "H58-DLK-06: span 2 drawing effect still released after SEH (refs=%ld)", (long)eff3.refs);
    }
    IDWriteFactory_Release(fac);
}

/* ============================================================================
 * 5. H58-DLK-08: HTTPAPI pinned-Ref rollback & CryptXmlCreateReference rollback
 * ============================================================================ */
typedef struct HTTPAPI_VER_T { USHORT maj; USHORT min; } HTTPAPI_VER_T;
typedef struct CXML_ENC_T { DWORD cbSize; DWORD dwEncoding; } CXML_ENC_T;

static void test_h58_dlk08_httpapi_cryptxml(void)
{
    void *ro = alloc_ro_page();
    CHECK(ro != NULL, "alloc_ro_page");

    HMODULE hHttp = LoadLibraryA("httpapi.dll");
    CHECK(hHttp != NULL, "LoadLibraryA(httpapi.dll)");
    if (hHttp) {
        typedef ULONG (WINAPI *fn_Init)(HTTPAPI_VER_T, ULONG, void *);
        typedef ULONG (WINAPI *fn_Term)(ULONG, void *);
        typedef ULONG (WINAPI *fn_CreateH)(HANDLE *, ULONG);
        typedef ULONG (WINAPI *fn_CreateQ)(HTTPAPI_VER_T, const WCHAR *, void *, ULONG, HANDLE *);
        typedef ULONG (WINAPI *fn_CloseQ)(HANDLE);
        fn_Init pInit = (fn_Init)(void *)GetProcAddress(hHttp, "HttpInitialize");
        fn_Term pTerm = (fn_Term)(void *)GetProcAddress(hHttp, "HttpTerminate");
        fn_CreateH pCreateH = (fn_CreateH)(void *)GetProcAddress(hHttp, "HttpCreateHttpHandle");
        fn_CreateQ pCreateQ = (fn_CreateQ)(void *)GetProcAddress(hHttp, "HttpCreateRequestQueue");
        fn_CloseQ pCloseQ = (fn_CloseQ)(void *)GetProcAddress(hHttp, "HttpCloseRequestQueue");
        HTTPAPI_VER_T v2 = { 2, 0 };
        if (pInit && pTerm && pCreateH && pCreateQ && pCloseQ) {
            CHECK(pInit(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpInitialize");
            CHECK(pCreateH((HANDLE *)ro, 0) == ERROR_NOACCESS, "H58-DLK-08: HttpCreateHttpHandle RO rollback");
            HANDLE h1 = NULL;
            CHECK(pCreateH(&h1, 0) == NO_ERROR && h1 != NULL, "HttpCreateHttpHandle valid");
            if (h1) CloseHandle(h1);

            WCHAR qname[64];
            swprintf(qname, 64, L"h58_dlk08_q_%lu", (unsigned long)GetCurrentProcessId());
            CHECK(pCreateQ(v2, qname, NULL, 0, (HANDLE *)ro) == ERROR_NOACCESS, "H58-DLK-08: HttpCreateRequestQueue create RO rollback");
            HANDLE q1 = NULL;
            CHECK(pCreateQ(v2, qname, NULL, 0, &q1) == NO_ERROR && q1 != NULL, "HttpCreateRequestQueue create valid");
            if (q1) {
                CHECK(pCreateQ(v2, qname, NULL, 1 /* HTTP_CREATE_RQ_OPEN_EXISTING */, (HANDLE *)ro) == ERROR_NOACCESS,
                      "H58-DLK-08: HttpCreateRequestQueue open-existing RO rollback");
                HANDLE q2 = NULL;
                CHECK(pCreateQ(v2, qname, NULL, 1, &q2) == NO_ERROR && q2 != NULL, "HttpCreateRequestQueue open-existing valid");
                if (q2) pCloseQ(q2);
                pCloseQ(q1);
            }
            pTerm(1, NULL);
        }
    }

    HMODULE hCxml = LoadLibraryA("cryptxml.dll");
    CHECK(hCxml != NULL, "LoadLibraryA(cryptxml.dll)");
    if (hCxml) {
        typedef struct CXML_ALG_T { ULONG cbSize; const WCHAR *wszAlgorithm; ULONG cbData; BYTE *pbData; } CXML_ALG_T;
        typedef HRESULT (WINAPI *fn_OpenEnc)(const void *, DWORD, const WCHAR *, const void *, ULONG, const void *, HANDLE *);
        typedef HRESULT (WINAPI *fn_CreateRef)(HANDLE, DWORD, const WCHAR *, const WCHAR *, const WCHAR *,
                                               const CXML_ALG_T *, ULONG, const void *, HANDLE *);
        typedef HRESULT (WINAPI *fn_Close)(HANDLE);
        fn_OpenEnc pOpen = (fn_OpenEnc)(void *)GetProcAddress(hCxml, "CryptXmlOpenToEncode");
        fn_CreateRef pRef = (fn_CreateRef)(void *)GetProcAddress(hCxml, "CryptXmlCreateReference");
        fn_Close pClose = (fn_Close)(void *)GetProcAddress(hCxml, "CryptXmlClose");
        if (pOpen && pRef && pClose) {
            HANDLE hSig = NULL;
            HRESULT hr = pOpen(NULL, 0, L"sig1", NULL, 0, NULL, &hSig);
            CHECK(SUCCEEDED(hr) && hSig != NULL, "CryptXmlOpenToEncode hr=0x%lx", (unsigned long)hr);
            if (hSig) {
                CXML_ALG_T sha256;
                memset(&sha256, 0, sizeof(sha256));
                sha256.cbSize = sizeof(sha256);
                sha256.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
                HANDLE r1 = NULL, r2 = NULL;
                CHECK(SUCCEEDED(pRef(hSig, 0, L"ref1", L"#obj1", NULL, &sha256, 0, NULL, &r1)) && r1 != NULL, "CryptXmlCreateReference #1");
                CHECK(pRef(hSig, 0, L"refbad", L"#bad", NULL, &sha256, 0, NULL, (HANDLE *)ro) == E_INVALIDARG,
                      "H58-DLK-08: CryptXmlCreateReference RO rollback");
                CHECK(SUCCEEDED(pRef(hSig, 0, L"ref2", L"#obj2", NULL, &sha256, 0, NULL, &r2)) && r2 != NULL, "CryptXmlCreateReference #2");
                pClose(hSig);
            }
        }
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

/* ============================================================================
 * 6. H58-DLK-09: CopyFileExW TerminateThread unwind & StgCreateDocfile release
 * ============================================================================ */
typedef struct CopyCtx {
    WCHAR src[MAX_PATH];
    WCHAR dst[MAX_PATH];
    HANDLE ev_entered;
} CopyCtx;

static DWORD CALLBACK h58_copy_progress(LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER stotal,
                                        LARGE_INTEGER sdone, DWORD snum, DWORD reason, HANDLE hsrc, HANDLE hdst, LPVOID data)
{
    (void)total; (void)done; (void)stotal; (void)sdone; (void)snum; (void)reason; (void)hsrc; (void)hdst;
    CopyCtx *c = (CopyCtx *)data;
    SetEvent(c->ev_entered);
    Sleep(INFINITE);
    return PROGRESS_CONTINUE;
}

static DWORD WINAPI h58_copy_thr(void *arg)
{
    CopyCtx *c = (CopyCtx *)arg;
    CopyFileExW(c->src, c->dst, h58_copy_progress, c, NULL, 0);
    return 0;
}

static void test_h58_dlk09_copyfile_storage(void)
{
    WCHAR tmp_dir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CopyCtx c;
    memset(&c, 0, sizeof(c));
    swprintf(c.src, MAX_PATH, L"%sh58_copy_src_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(c.dst, MAX_PATH, L"%sh58_copy_dst_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    c.ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE hf = CreateFileW(c.src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create copy src");
    if (hf != INVALID_HANDLE_VALUE) {
        char blk[4096];
        memset(blk, 'A', sizeof(blk));
        DWORD wr = 0;
        for (int i = 0; i < 64; i++) WriteFile(hf, blk, sizeof(blk), &wr, NULL);
        CloseHandle(hf);
    }

    HANDLE hThr = CreateThread(NULL, 0, h58_copy_thr, &c, 0, NULL);
    CHECK(hThr != NULL, "CopyFileExW thread");
    DWORD w = WaitForSingleObject(c.ev_entered, 5000);
    CHECK(w == WAIT_OBJECT_0, "entered CopyProgressRoutine");
    if (w == WAIT_OBJECT_0) {
        CHECK(TerminateThread(hThr, 0x1443), "TerminateThread inside CopyFileExW");
        CHECK(WaitForSingleObject(hThr, 5000) == WAIT_OBJECT_0, "CopyFileExW thread exited");
    }
    if (hThr) CloseHandle(hThr);
    CloseHandle(c.ev_entered);

    /* H58-DLK-09: source handle h1 MUST be closed (exclusive open succeeds, no leaked sharing lock!) */
    HANDLE hexcl = CreateFileW(c.src, GENERIC_READ | GENERIC_WRITE, 0 /* exclusive */, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hexcl != INVALID_HANDLE_VALUE, "H58-DLK-09: src exclusive open succeeded after CopyFileExW TerminateThread (gle=%lu)", (unsigned long)GetLastError());
    if (hexcl != INVALID_HANDLE_VALUE) CloseHandle(hexcl);
    DeleteFileW(c.dst);
    CHECK(DeleteFileW(c.src), "delete copy src");

    /* OLE32 Storage::destroy Doc at_end=true unref + STGM_DELETEONRELEASE */
    WCHAR stg_path[MAX_PATH];
    swprintf(stg_path, MAX_PATH, L"%sh58_stg_%lu.stg", tmp_dir, (unsigned long)GetCurrentProcessId());
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (stg) {
        IStream *stm = NULL;
        hr = IStorage_CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
        if (stm) {
            ULONG wr = 0;
            IStream_Write(stm, "h58", 3, &wr);
            IStream_Release(stm);
        }
        IStorage_Release(stg);
        CHECK(GetFileAttributesW(stg_path) == INVALID_FILE_ATTRIBUTES, "H58-DLK-09: STGM_DELETEONRELEASE deleted file");
    }
}

/* ============================================================================
 * 7. H58-DLK-10: I_CryptUninstallAsn1Module & NCryptNotifyChangeKey
 * ============================================================================ */
static void test_h58_dlk10_asn1_ncrypt(void)
{
    void *ro = alloc_ro_page();

    HMODULE hC32 = LoadLibraryA("crypt32.dll");
    HMODULE hAsn = LoadLibraryA("msasn1.dll");
    if (hC32 && hAsn) {
        typedef void *(WINAPI *pCreateMod)(UINT32, UINT32, UINT32, UINT32, const void *, const void *, const void *, const void *, UINT32);
        typedef void (WINAPI *pCloseMod)(void *);
        typedef DWORD (WINAPI *pInstAsn)(void *, DWORD, void *);
        typedef BOOL (WINAPI *pUninstAsn)(DWORD);
        typedef void *(WINAPI *pGetAsn)(DWORD);
        pCreateMod fnCreate = (pCreateMod)(void *)GetProcAddress(hAsn, "ASN1_CreateModule");
        pCloseMod fnClose = (pCloseMod)(void *)GetProcAddress(hAsn, "ASN1_CloseModule");
        pInstAsn fnInst = (pInstAsn)(void *)GetProcAddress(hC32, "I_CryptInstallAsn1Module");
        pUninstAsn fnUninst = (pUninstAsn)(void *)GetProcAddress(hC32, "I_CryptUninstallAsn1Module");
        pGetAsn fnGetEnc = (pGetAsn)(void *)GetProcAddress(hC32, "I_CryptGetAsn1Encoder");
        if (fnCreate && fnClose && fnInst && fnUninst && fnGetEnc) {
            void *enc_fns[1] = { NULL }, *dec_fns[1] = { NULL }, *free_fns[1] = { NULL };
            UINT32 szs[1] = { 4 };
            void *mod = fnCreate(0x22334455u, 0x0100u, 0, 1, enc_fns, dec_fns, free_fns, szs, 0x41534E31u);
            CHECK(mod != NULL, "ASN1_CreateModule");
            if (mod) {
                DWORD h = fnInst(mod, 0, NULL);
                CHECK(h != 0, "I_CryptInstallAsn1Module");
                if (h) {
                    CHECK(fnGetEnc(h) != NULL, "I_CryptGetAsn1Encoder");
                    CHECK(fnUninst(h), "H58-DLK-10: I_CryptUninstallAsn1Module");
                    CHECK(!fnUninst(h), "I_CryptUninstallAsn1Module second call fails cleanly");
                }
                fnClose(mod);
            }
        }
    }

    HMODULE hNc = LoadLibraryA("ncrypt.dll");
    CHECK(hNc != NULL, "LoadLibraryA(ncrypt.dll)");
    if (hNc) {
        typedef LONG (WINAPI *fn_OpenProv)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *fn_FreeObj)(ULONG_PTR);
        typedef LONG (WINAPI *fn_Notify)(ULONG_PTR, HANDLE *, DWORD);
        fn_OpenProv pOpen = (fn_OpenProv)(void *)GetProcAddress(hNc, "NCryptOpenStorageProvider");
        fn_FreeObj pFree = (fn_FreeObj)(void *)GetProcAddress(hNc, "NCryptFreeObject");
        fn_Notify pNotify = (fn_Notify)(void *)GetProcAddress(hNc, "NCryptNotifyChangeKey");
        if (pOpen && pFree && pNotify) {
            ULONG_PTR prov = 0;
            CHECK(pOpen(&prov, NULL, 0) == 0 && prov != 0, "NCryptOpenStorageProvider");
            if (prov) {
                /* Bad RO out-pointer rollback must cleanly stop/join watcher thread & close fds */
                CHECK(pNotify(prov, (HANDLE *)ro, 1) != 0, "H58-DLK-10: NCryptNotifyChangeKey RO rejected");
                HANDLE ev = NULL;
                LONG r = pNotify(prov, &ev, 1 /* NCRYPT_REGISTER_NOTIFY_FLAG */);
                CHECK(r == 0 && ev != NULL, "NCryptNotifyChangeKey register r=0x%lx", (unsigned long)r);
                if (r == 0 && ev) {
                    CHECK(pNotify(prov, &ev, 1) == 0, "NCryptNotifyChangeKey re-arm");
                    CHECK(pNotify(prov, &ev, 2 /* NCRYPT_UNREGISTER_NOTIFY_FLAG */) == 0 && ev == NULL,
                          "H58-DLK-10: NCryptNotifyChangeKey unregister");
                }
                pFree(prov);
            }
        }
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h58_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h58_dlk01_rpc_terminate();
    test_h58_dlk02_03_07_winhttp();
    test_h58_dlk04_d2d1_chained_seh();
    test_h58_dlk06_dwrite_chained_seh();
    test_h58_dlk08_httpapi_cryptxml();
    test_h58_dlk09_copyfile_storage();
    test_h58_dlk10_asn1_ncrypt();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H58_P0_DLK_1440 FAILED: %d/%d failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H58_P0_DLK_1440 OK (%d checks)\n", g_checks);
    return 0;
}
