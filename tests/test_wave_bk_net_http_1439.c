/*
 * Wave BK (1439): Win11 10.0.26100 net/HTTP conformance regression tests:
 *  1. dhcpcsvc: DhcpRequestParams & Dhcpv6RequestParams reject NULL buffer + nParams==0
 *     with ERROR_INVALID_PARAMETER, while preserving non-NULL buffer + nParams==0 and
 *     NULL buffer + nParams>0 size queries.
 *  2. winhttp:
 *     - WinHttpQueryHeaders rejects level > WINHTTP_QUERY_MAX (78) with ERROR_INVALID_PARAMETER
 *     - WinHttpQueryHeaders rejects WINHTTP_QUERY_FLAG_NUMBER64 on STATUS_CODE with
 *       ERROR_WINHTTP_INVALID_QUERY_REQUEST without touching *len/buf, while allowing CONTENT_LENGTH
 *     - WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT (99) duplicates & signals the event on session close
 *     - Redirect callback sequence emits WINHTTP_CALLBACK_STATUS_REDIRECT + second request/response
 *  3. wininet:
 *     - InternetGetConnectedState(ExA/W) omits INTERNET_CONNECTION_CONFIGURED on online LAN
 *     - InternetOpenA/W accepts INTERNET_FLAG_NO_CACHE_WRITE
 *     - HttpAddRequestHeadersA/W rejects empty header values without REPLACE, allows delete with REPLACE
 *     - HttpQueryInfoA/W(unsent, HTTP_QUERY_RAW_HEADERS_CRLF) returns "\r\n\r\n"
 *     - InternetReadFile(req, NULL, n, &got) fails ERROR_INVALID_PARAMETER and zeroes *got for n>0 and n==0
 *     - Callback info buffer mutation safety across NAME_RESOLVED/CONNECTING/CONNECTED,
 *       process-wide DNS cache + SETTINGS_CHANGED reset, and INTERNET_STATUS_REDIRECT sequence
 *     - Compressed Content-Length suppression with INTERNET_OPTION_HTTP_DECODING
 *     - Async InternetReadFile / InternetReadFileExW partial-buffer wait & IRF_NO_WAIT parity
 *  4. urlmon:
 *     - IMoniker::BindToStorage HTTP full Win11 callback order (FINDINGRESOURCE once per host,
 *       OnResponse, MIMETYPEAVAILABLE, BEGINDOWNLOADDATA, ENDDOWNLOADDATA, OnDataAvailable
 *       with non-NULL pUnkForRelease for both TYMED_ISTREAM and TYMED_FILE)
 *     - Direct BindToStorage aborts on OnStartBinding E_NOTIMPL while URLDownloadToFileW ignores it
 *     - IMoniker::BindToObject HTTP (text/html & text/plain) binds without MK_E_UNAVAILABLE/REGDB_E_CLASSNOTREG
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <wininet.h>
#include <urlmon.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- In-process loopback HTTP test server ---- */
static SOCKET g_srv_sock = INVALID_SOCKET;
static WORD g_srv_port = 0;
static volatile LONG g_srv_stop = 0;
static HANDLE g_trickle_go = NULL;

/* Valid gzip of "hello-gzip-body" (15 bytes) */
static const unsigned char kGzipHello[] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03,
    0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x4d, 0xaf, 0xca, 0x2c,
    0xd0, 0x4d, 0xca, 0x4f, 0xa9, 0x04, 0x00, 0x88, 0x3b, 0x91,
    0x27, 0x0f, 0x00, 0x00, 0x00
};

static DWORD WINAPI srv_client_thread(void *arg)
{
    SOCKET c = (SOCKET)(uintptr_t)arg;
    char req[4096];
    int n = recv(c, req, sizeof(req) - 1, 0);
    if (n <= 0) { closesocket(c); return 0; }
    req[n] = 0;

    if (strstr(req, "GET /redir ")) {
        char resp[512];
        int len = snprintf(resp, sizeof(resp),
            "HTTP/1.1 302 Found\r\n"
            "Location: http://127.0.0.1:%u/final\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n", (unsigned)g_srv_port);
        send(c, resp, len, 0);
    } else if (strstr(req, "GET /final ")) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: 18\r\n"
            "Connection: close\r\n\r\n"
            "<html>final</html>";
        send(c, resp, (int)strlen(resp), 0);
    } else if (strstr(req, "GET /plain ")) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: 11\r\n"
            "Connection: close\r\n\r\n"
            "plain-hello";
        send(c, resp, (int)strlen(resp), 0);
    } else if (strstr(req, "GET /gzip ")) {
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Encoding: gzip\r\n"
            "Content-Length: %u\r\n"
            "Connection: close\r\n\r\n", (unsigned)sizeof(kGzipHello));
        send(c, hdr, hlen, 0);
        send(c, (const char *)kGzipHello, (int)sizeof(kGzipHello), 0);
    } else if (strstr(req, "GET /trickle ")) {
        const char *p1 =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Connection: close\r\n\r\n"
            "xx";
        send(c, p1, (int)strlen(p1), 0);
        WaitForSingleObject(g_trickle_go, 5000);
        send(c, "yy", 2, 0);
    } else if (strstr(req, "GET /nowait ")) {
        const char *p1 =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Connection: close\r\n\r\n"
            "ab";
        send(c, p1, (int)strlen(p1), 0);
        WaitForSingleObject(g_trickle_go, 5000);
        send(c, "12345", 5, 0);
    } else if (strstr(req, "GET /truncated ")) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: 1000\r\n"
            "Connection: close\r\n\r\n"
            "hello";
        send(c, resp, (int)strlen(resp), 0);
    } else {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: 12\r\n"
            "Connection: close\r\n\r\n"
            "<html>ok</html>";
        send(c, resp, (int)strlen(resp), 0);
    }
    shutdown(c, SD_SEND);
    closesocket(c);
    return 0;
}

static DWORD WINAPI srv_accept_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_srv_stop, 0, 0)) {
        SOCKET c = accept(g_srv_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        HANDLE t = CreateThread(NULL, 0, srv_client_thread, (void *)(uintptr_t)c, 0, NULL);
        if (t) CloseHandle(t);
        else closesocket(c);
    }
    return 0;
}

static HANDLE start_server(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return NULL;
    g_trickle_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_srv_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_srv_sock == INVALID_SOCKET) return NULL;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(g_srv_sock, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(g_srv_sock, 16) != 0) {
        closesocket(g_srv_sock);
        g_srv_sock = INVALID_SOCKET;
        return NULL;
    }
    int slen = sizeof(sa);
    getsockname(g_srv_sock, (struct sockaddr *)&sa, &slen);
    g_srv_port = ntohs(sa.sin_port);
    return CreateThread(NULL, 0, srv_accept_thread, NULL, 0, NULL);
}

static void stop_server(HANDLE hThread)
{
    InterlockedExchange(&g_srv_stop, 1);
    if (g_trickle_go) SetEvent(g_trickle_go);
    if (g_srv_sock != INVALID_SOCKET) { closesocket(g_srv_sock); g_srv_sock = INVALID_SOCKET; }
    if (hThread) { WaitForSingleObject(hThread, 3000); CloseHandle(hThread); }
    if (g_trickle_go) { CloseHandle(g_trickle_go); g_trickle_go = NULL; }
    WSACleanup();
}

/* ---- 1. dhcpcsvc tests ---- */
typedef struct { ULONG Flags; ULONG OptionId; BOOL IsVendor; LPBYTE Data; DWORD nBytesData; } T_DHCPCAPI_PARAMS;
typedef struct { ULONG nParams; T_DHCPCAPI_PARAMS *Params; } T_DHCPCAPI_PARAMS_ARRAY;
typedef struct { ULONG Flags; ULONG OptionId; BOOL IsVendor; LPBYTE Data; DWORD nBytesData; } T_DHCPV6_PARAMS;
typedef struct { ULONG nParams; T_DHCPV6_PARAMS *Params; } T_DHCPV6_PARAMS_ARRAY;

static void test_dhcpcsvc(void)
{
    HMODULE hDhcp = LoadLibraryA("dhcpcsvc.dll");
    HMODULE hDhcp6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(hDhcp != NULL, "LoadLibrary dhcpcsvc");
    if (!hDhcp) return;

    typedef DWORD (WINAPI *pDhcpRequestParams)(DWORD, LPVOID, LPWSTR, LPVOID,
        T_DHCPCAPI_PARAMS_ARRAY, T_DHCPCAPI_PARAMS_ARRAY, PBYTE, LPDWORD, LPWSTR);
    pDhcpRequestParams fnReq = (pDhcpRequestParams)GetProcAddress(hDhcp, "DhcpRequestParams");
    CHECK(fnReq != NULL, "GetProcAddress DhcpRequestParams");
    if (!fnReq) { FreeLibrary(hDhcp); if (hDhcp6) FreeLibrary(hDhcp6); return; }

    ULONG buflen = 16384;
    IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(buflen);
    CHECK(aa != NULL && GetAdaptersAddresses(AF_UNSPEC, 0, NULL, aa, &buflen) == ERROR_SUCCESS,
          "GetAdaptersAddresses");
    if (aa) {
        WCHAR name[256] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, aa->AdapterName, -1, name, 256);

        T_DHCPCAPI_PARAMS_ARRAY send_arr = { 0, NULL };
        T_DHCPCAPI_PARAMS_ARRAY recv_empty = { 0, NULL };
        DWORD sz = 0;

        /* Win11 (dhcpcsvc:dhcpcsvc:74): NULL buffer + nParams==0 -> ERROR_INVALID_PARAMETER */
        DWORD rc = fnReq(2 /* DHCPCAPI_REQUEST_SYNCHRONOUS */, NULL, name, NULL,
                         send_arr, recv_empty, NULL, &sz, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "DhcpRequestParams(NULL,0,empty) rc=%lu want 87", (unsigned long)rc);

        /* Win11 26100 (p8r7_win26100): non-NULL buffer + empty send/recd also returns ERROR_INVALID_PARAMETER */
        BYTE outb[64];
        sz = sizeof(outb);
        rc = fnReq(2, NULL, name, NULL, send_arr, recv_empty, outb, &sz, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "DhcpRequestParams(non-NULL,empty) rc=%lu want 87", (unsigned long)rc);

        /* NULL buffer + nParams>0 size query still returns ERROR_MORE_DATA */
        T_DHCPCAPI_PARAMS p = { 0 };
        p.OptionId = 1 /* OPTION_SUBNET_MASK */;
        T_DHCPCAPI_PARAMS_ARRAY recv_one = { 1, &p };
        sz = 0;
        rc = fnReq(2, NULL, name, NULL, send_arr, recv_one, NULL, &sz, NULL);
        CHECK(rc == ERROR_MORE_DATA && sz >= 4, "DhcpRequestParams(NULL,nParams=1) rc=%lu sz=%lu", (unsigned long)rc, (unsigned long)sz);

        /* Sibling: Dhcpv6RequestParams(NULL, nParams==0) -> ERROR_INVALID_PARAMETER */
        if (hDhcp6) {
            typedef DWORD (WINAPI *pDhcpv6RequestParams)(BOOL, LPVOID, LPWSTR, LPVOID,
                T_DHCPV6_PARAMS_ARRAY, PBYTE, LPDWORD);
            pDhcpv6RequestParams fnReq6 = (pDhcpv6RequestParams)GetProcAddress(hDhcp6, "Dhcpv6RequestParams");
            if (fnReq6) {
                T_DHCPV6_PARAMS_ARRAY r6 = { 0, NULL };
                sz = 0;
                rc = fnReq6(FALSE, NULL, name, NULL, r6, NULL, &sz);
                CHECK(rc == ERROR_INVALID_PARAMETER, "Dhcpv6RequestParams(NULL,empty) rc=%lu want 87", (unsigned long)rc);
            }
        }
        free(aa);
    }
    FreeLibrary(hDhcp);
    if (hDhcp6) FreeLibrary(hDhcp6);
}

/* ---- 2. winhttp tests ---- */
typedef BOOL (WINAPI *pWhCloseFn)(HINTERNET);

typedef struct {
    int saw_redirect;
    int recv_resp_count;
    int resp_recv_count;
    int send_req_count;
    int req_sent_count;
    int saw_closing;
    int cb_after_closing;
    int close_on_redirect;
    pWhCloseFn fn_close;
    WCHAR redir_url[256];
    DWORD redir_len;
} wh_cb_state;

static void CALLBACK wh_status_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    wh_cb_state *st = (wh_cb_state *)ctx;
    if (!st) return;
    if (st->saw_closing) st->cb_after_closing++;
    if (status == 0x00000800 /* WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING */) {
        st->saw_closing++;
    } else if (status == 0x00004000 /* WINHTTP_CALLBACK_STATUS_REDIRECT */) {
        st->saw_redirect++;
        st->redir_len = len;
        if (info && len > 0) {
            DWORD cp = len < 255 ? len : 255;
            memcpy(st->redir_url, info, cp * sizeof(WCHAR));
            st->redir_url[255] = 0;
        }
        if (st->close_on_redirect && st->fn_close) st->fn_close(h);
    } else if (status == 0x00000040) st->recv_resp_count++;
    else if (status == 0x00000080) st->resp_recv_count++;
    else if (status == 0x00000010) st->send_req_count++;
    else if (status == 0x00000020) st->req_sent_count++;
}

static void test_winhttp(void)
{
    HMODULE hWh = LoadLibraryA("winhttp.dll");
    CHECK(hWh != NULL, "LoadLibrary winhttp");
    if (!hWh) return;

    typedef HINTERNET (WINAPI *pOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef HINTERNET (WINAPI *pConn)(HINTERNET, LPCWSTR, WORD, DWORD);
    typedef HINTERNET (WINAPI *pOpenReq)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    typedef BOOL (WINAPI *pSend)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *pRecv)(HINTERNET, LPVOID);
    typedef BOOL (WINAPI *pQryHdr)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
    typedef BOOL (WINAPI *pSetOpt)(HINTERNET, DWORD, LPVOID, DWORD);
    typedef void *(WINAPI *pSetCb)(HINTERNET, void *, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *pClose)(HINTERNET);

    pOpen fnOpen = (pOpen)GetProcAddress(hWh, "WinHttpOpen");
    pConn fnConn = (pConn)GetProcAddress(hWh, "WinHttpConnect");
    pOpenReq fnOpenReq = (pOpenReq)GetProcAddress(hWh, "WinHttpOpenRequest");
    pSend fnSend = (pSend)GetProcAddress(hWh, "WinHttpSendRequest");
    pRecv fnRecv = (pRecv)GetProcAddress(hWh, "WinHttpReceiveResponse");
    pQryHdr fnQryHdr = (pQryHdr)GetProcAddress(hWh, "WinHttpQueryHeaders");
    pSetOpt fnSetOpt = (pSetOpt)GetProcAddress(hWh, "WinHttpSetOption");
    pSetCb fnSetCb = (pSetCb)GetProcAddress(hWh, "WinHttpSetStatusCallback");
    pClose fnClose = (pClose)GetProcAddress(hWh, "WinHttpCloseHandle");
    CHECK(fnOpen && fnConn && fnOpenReq && fnSend && fnRecv && fnQryHdr && fnSetOpt && fnSetCb && fnClose,
          "winhttp exports");

    HINTERNET ses = fnOpen(L"WaveBK", 1 /* NO_PROXY */, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");

    /* WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT (99) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    DWORD bad_sz = 1;
    SetLastError(0xdead);
    CHECK(!fnSetOpt(ses, 99, &ev, bad_sz) && GetLastError() == ERROR_INVALID_PARAMETER,
          "unload event wrong size gle=%lu", (unsigned long)GetLastError());
    CHECK(fnSetOpt(ses, 99, &ev, sizeof(ev)), "set WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT gle=%lu", (unsigned long)GetLastError());

    HINTERNET con = fnConn(ses, L"127.0.0.1", g_srv_port, 0);
    CHECK(con != NULL, "WinHttpConnect");
    SetLastError(0xdead);
    CHECK(!fnSetOpt(con, 99, &ev, sizeof(ev)) && GetLastError() == 12018 /* INCORRECT_HANDLE_TYPE */,
          "unload event on connect handle gle=%lu", (unsigned long)GetLastError());

    HINTERNET req = fnOpenReq(con, L"GET", L"/final", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "WinHttpOpenRequest");
    CHECK(fnSend(req, NULL, 0, NULL, 0, 0, 0), "WinHttpSendRequest gle=%lu", (unsigned long)GetLastError());
    CHECK(fnRecv(req, NULL), "WinHttpReceiveResponse gle=%lu", (unsigned long)GetLastError());

    /* QueryHeaders: WINHTTP_QUERY_MAX + 1 (79) -> ERROR_INVALID_PARAMETER */
    DWORD len = 0;
    SetLastError(0xdead);
    CHECK(!fnQryHdr(req, 79 /* WINHTTP_QUERY_MAX + 1 */, NULL, NULL, &len, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "QueryHeaders(MAX+1) gle=%lu want 87", (unsigned long)GetLastError());

    /* QueryHeaders: STATUS_CODE | NUMBER64 -> ERROR_WINHTTP_INVALID_QUERY_REQUEST, buf/len untouched */
    uint64_t val64 = 0xdeadbeeffeedcafeULL;
    len = sizeof(val64) * 2;
    SetLastError(0xdead);
    BOOL ok = fnQryHdr(req, 19 | 0x08000000u /* STATUS_CODE | NUMBER64 */, NULL, &val64, &len, NULL);
    CHECK(!ok && GetLastError() == 12154 /* ERROR_WINHTTP_INVALID_QUERY_REQUEST */ &&
          len == sizeof(val64) * 2 && val64 == 0xdeadbeeffeedcafeULL,
          "QueryHeaders(STATUS_CODE|NUMBER64) ok=%d gle=%lu len=%lu", ok, (unsigned long)GetLastError(), (unsigned long)len);

    /* QueryHeaders: CONTENT_LENGTH | NUMBER64 still succeeds */
    val64 = 0;
    len = sizeof(val64);
    ok = fnQryHdr(req, 5 | 0x08000000u /* CONTENT_LENGTH | NUMBER64 */, NULL, &val64, &len, NULL);
    CHECK(ok && len == 8 && val64 == 18, "QueryHeaders(CONTENT_LENGTH|NUMBER64) ok=%d val=%llu",
          ok, (unsigned long long)val64);
    fnClose(req);

    /* Redirect notification sequence */
    wh_cb_state st;
    memset(&st, 0, sizeof(st));
    req = fnOpenReq(con, L"GET", L"/redir", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "WinHttpOpenRequest /redir");
    fnSetCb(req, (void *)wh_status_cb, 0xFFFFFFFFu, 0);
    DWORD_PTR ctx = (DWORD_PTR)&st;
    fnSetOpt(req, 45 /* CONTEXT_VALUE */, &ctx, sizeof(ctx));
    CHECK(fnSend(req, NULL, 0, NULL, 0, 0, ctx), "Send /redir");
    CHECK(fnRecv(req, NULL), "Recv /redir");
    CHECK(st.saw_redirect == 1 && st.redir_len == (DWORD)(wcslen(st.redir_url) + 1) &&
          wcsstr(st.redir_url, L"/final") != NULL,
          "winhttp redirect cb count=%d len=%lu url=%ls", st.saw_redirect, (unsigned long)st.redir_len, st.redir_url);
    CHECK(st.recv_resp_count == 2 && st.resp_recv_count == 2 && st.send_req_count == 2 && st.req_sent_count == 2,
          "winhttp redirect cb counts recv=%d resp=%d send=%d sent=%d",
          st.recv_resp_count, st.resp_recv_count, st.send_req_count, st.req_sent_count);
    fnClose(req);

    /* Non-redirect with dot-segment URL canonicalization must NOT emit fake REDIRECT */
    memset(&st, 0, sizeof(st));
    req = fnOpenReq(con, L"GET", L"/foo/../final", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "WinHttpOpenRequest /foo/../final");
    fnSetCb(req, (void *)wh_status_cb, 0xFFFFFFFFu, 0);
    fnSetOpt(req, 45, &ctx, sizeof(ctx));
    CHECK(fnSend(req, NULL, 0, NULL, 0, 0, ctx), "Send /foo/../final");
    CHECK(fnRecv(req, NULL), "Recv /foo/../final");
    CHECK(st.saw_redirect == 0, "winhttp dot-segment canonicalization emitted fake redirect=%d", st.saw_redirect);
    fnClose(req);

    /* Close handle inside REDIRECT callback: must stop immediately with OPERATION_CANCELLED, 0 callbacks after HANDLE_CLOSING */
    memset(&st, 0, sizeof(st));
    st.close_on_redirect = 1;
    st.fn_close = fnClose;
    req = fnOpenReq(con, L"GET", L"/redir", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "WinHttpOpenRequest /redir close-in-cb");
    fnSetCb(req, (void *)wh_status_cb, 0xFFFFFFFFu, 0);
    fnSetOpt(req, 45, &ctx, sizeof(ctx));
    CHECK(fnSend(req, NULL, 0, NULL, 0, 0, ctx), "Send /redir close-in-cb");
    SetLastError(0xdead);
    ok = fnRecv(req, NULL);
    CHECK(!ok && GetLastError() == 12017 /* ERROR_WINHTTP_OPERATION_CANCELLED */,
          "winhttp close-in-redirect ok=%d gle=%lu want 12017", ok, (unsigned long)GetLastError());
    CHECK(st.saw_redirect == 1 && st.saw_closing == 1 && st.cb_after_closing == 0,
          "winhttp close-in-redirect redir=%d closing=%d after=%d",
          st.saw_redirect, st.saw_closing, st.cb_after_closing);
    fnClose(con);

    /* Unload event must NOT fire before session close, MUST fire on session close */
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "unload event fired prematurely");
    fnClose(ses);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "unload event not signaled on session close");
    CloseHandle(ev);
    FreeLibrary(hWh);
}

/* ---- 3. wininet tests ---- */
typedef struct {
    int resolving_cnt;
    int resolved_cnt;
    int connecting_cnt;
    int connected_cnt;
    int redirect_cnt;
    int bad_len;
    int recv_resp_cnt;
    int resp_recv_cnt;
    int req_complete_cnt;
    int saw_closing;
    int cb_after_closing;
    int close_on_redirect;
    DWORD last_err;
    HANDLE complete_ev;
    HANDLE closing_ev;
} wi_cb_state;

static void CALLBACK wi_status_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    wi_cb_state *st = (wi_cb_state *)ctx;
    if (!st) return;
    if (st->saw_closing) st->cb_after_closing++;
    switch (status) {
    case INTERNET_STATUS_HANDLE_CLOSING:
        st->saw_closing++;
        if (st->closing_ev) SetEvent(st->closing_ev);
        break;
    case INTERNET_STATUS_RESOLVING_NAME:
        st->resolving_cnt++;
        if (info && len > 0) *(char *)info = '\0'; /* mutate like wine test */
        break;
    case INTERNET_STATUS_NAME_RESOLVED:
        st->resolved_cnt++;
        if (info && len > 0) *(char *)info = '\0'; /* mutate like wine test */
        break;
    case INTERNET_STATUS_CONNECTING_TO_SERVER:
        st->connecting_cnt++;
        if (!info || len != strlen((const char *)info) + 1) st->bad_len++;
        if (info && len > 0) *(char *)info = '\0';
        break;
    case INTERNET_STATUS_CONNECTED_TO_SERVER:
        st->connected_cnt++;
        if (!info || len != strlen((const char *)info) + 1) st->bad_len++;
        if (info && len > 0) *(char *)info = '\0';
        break;
    case INTERNET_STATUS_REDIRECT:
        st->redirect_cnt++;
        if (st->close_on_redirect) InternetCloseHandle(h);
        break;
    case INTERNET_STATUS_RECEIVING_RESPONSE:
        st->recv_resp_cnt++;
        break;
    case INTERNET_STATUS_RESPONSE_RECEIVED:
        st->resp_recv_cnt++;
        break;
    case INTERNET_STATUS_REQUEST_COMPLETE: {
        INTERNET_ASYNC_RESULT *ar = (INTERNET_ASYNC_RESULT *)info;
        st->req_complete_cnt++;
        if (ar) st->last_err = ar->dwError;
        if (st->complete_ev) SetEvent(st->complete_ev);
        break;
    }
    }
}

static void test_wininet(void)
{
    /* ConnectedState online vs offline flag parity */
    DWORD cflags = 0;
    BOOL on = InternetGetConnectedState(&cflags, 0);
    CHECK((cflags & INTERNET_RAS_INSTALLED) != 0, "ConnectedState RAS flag missing: 0x%lx", (unsigned long)cflags);
    if (on) {
        CHECK((cflags & INTERNET_CONNECTION_LAN) && !(cflags & INTERNET_CONNECTION_CONFIGURED),
              "ConnectedState online LAN flags=0x%lx (must not set CONFIGURED)", (unsigned long)cflags);
    } else {
        CHECK((cflags & INTERNET_CONNECTION_OFFLINE) && (cflags & INTERNET_CONNECTION_CONFIGURED),
              "ConnectedState offline flags=0x%lx", (unsigned long)cflags);
    }

    /* InternetOpenA/W accepts INTERNET_FLAG_NO_CACHE_WRITE */
    HINTERNET ses_nc = InternetOpenA("WaveBK", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE);
    CHECK(ses_nc != NULL, "InternetOpenA(NO_CACHE_WRITE) gle=%lu", (unsigned long)GetLastError());
    if (ses_nc) InternetCloseHandle(ses_nc);
    HINTERNET ses_ncw = InternetOpenW(L"WaveBK", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE);
    CHECK(ses_ncw != NULL, "InternetOpenW(NO_CACHE_WRITE) gle=%lu", (unsigned long)GetLastError());
    if (ses_ncw) InternetCloseHandle(ses_ncw);

    /* Clear process-wide DNS cache before testing RESOLVING_NAME/NAME_RESOLVED */
    CHECK(InternetSetOptionA(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0), "SETTINGS_CHANGED");

    HINTERNET ses = InternetOpenA("WaveBK", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");
    InternetSetStatusCallbackA(ses, wi_status_cb);

    wi_cb_state st;
    memset(&st, 0, sizeof(st));
    HINTERNET con = InternetConnectA(ses, "127.0.0.1", g_srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)&st);
    HINTERNET req = HttpOpenRequestA(con, "GET", "/redir", NULL, NULL, NULL, 0, (DWORD_PTR)&st);
    CHECK(con && req, "connect/openreq");

    /* Unsent HTTP_QUERY_RAW_HEADERS_CRLF -> "\r\n\r\n" */
    char hbuf[64];
    DWORD hlen = sizeof(hbuf);
    memset(hbuf, 'x', sizeof(hbuf));
    CHECK(HttpQueryInfoA(req, HTTP_QUERY_RAW_HEADERS_CRLF, hbuf, &hlen, NULL) &&
          (hlen == 2 || hlen == 4) && memcmp(hbuf, "\r\n\r\n", hlen) == 0,
          "unsent RAW_HEADERS_CRLF len=%lu", (unsigned long)hlen);

    /* HttpAddRequestHeaders empty value rejected on ADD, accepted as delete on REPLACE */
    SetLastError(0xdead);
    CHECK(!HttpAddRequestHeadersA(req, "EmptyTest1:", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "EmptyTest1: ADD gle=%lu", (unsigned long)GetLastError());
    SetLastError(0xdead);
    CHECK(!HttpAddRequestHeadersA(req, "EmptyTest2:\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "EmptyTest2: ADD gle=%lu", (unsigned long)GetLastError());
    CHECK(HttpAddRequestHeadersA(req, "X-Del: val\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD), "add X-Del");
    CHECK(HttpAddRequestHeadersA(req, "X-Del:\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_REPLACE), "replace-delete X-Del");

    /* Send /redir -> verify callback buffer mutation safety + redirect callback */
    CHECK(HttpSendRequestA(req, NULL, 0, NULL, 0), "HttpSendRequest /redir gle=%lu", (unsigned long)GetLastError());
    CHECK(st.resolving_cnt == 1 && st.resolved_cnt == 1, "first resolve=%d/%d", st.resolving_cnt, st.resolved_cnt);
    CHECK(st.connecting_cnt >= 1 && st.connected_cnt >= 1 && st.bad_len == 0,
          "cb mutation safety conn=%d/%d bad_len=%d", st.connecting_cnt, st.connected_cnt, st.bad_len);
    CHECK(st.redirect_cnt == 1, "redirect_cnt=%d want 1", st.redirect_cnt);

    /* InternetReadFile NULL buffer zeroes *got for both n>0 and n==0 */
    DWORD got = 0xdeadbeef;
    SetLastError(0xdead);
    CHECK(!InternetReadFile(req, NULL, 100, &got) && GetLastError() == ERROR_INVALID_PARAMETER && got == 0,
          "ReadFile(NULL,100) got=%lu gle=%lu", (unsigned long)got, (unsigned long)GetLastError());
    got = 0xdeadbeef;
    SetLastError(0xdead);
    CHECK(!InternetReadFile(req, NULL, 0, &got) && GetLastError() == ERROR_INVALID_PARAMETER && got == 0,
          "ReadFile(NULL,0) got=%lu gle=%lu", (unsigned long)got, (unsigned long)GetLastError());

    InternetCloseHandle(req);

    /* Non-redirect dot-segment URL canonicalization must NOT emit INTERNET_STATUS_REDIRECT */
    wi_cb_state st_dot;
    memset(&st_dot, 0, sizeof(st_dot));
    req = HttpOpenRequestA(con, "GET", "/foo/../final", NULL, NULL, NULL, 0, (DWORD_PTR)&st_dot);
    CHECK(req && HttpSendRequestA(req, NULL, 0, NULL, 0), "wininet /foo/../final");
    CHECK(st_dot.redirect_cnt == 0, "wininet dot-segment emitted fake redirect=%d", st_dot.redirect_cnt);
    InternetCloseHandle(req);

    /* Close handle inside INTERNET_STATUS_REDIRECT callback -> ERROR_INTERNET_OPERATION_CANCELLED, 0 callbacks after HANDLE_CLOSING */
    wi_cb_state st_cls;
    memset(&st_cls, 0, sizeof(st_cls));
    st_cls.close_on_redirect = 1;
    req = HttpOpenRequestA(con, "GET", "/redir", NULL, NULL, NULL, 0, (DWORD_PTR)&st_cls);
    CHECK(req != NULL, "wininet /redir close-in-cb");
    SetLastError(0xdead);
    BOOL cok = HttpSendRequestA(req, NULL, 0, NULL, 0);
    CHECK(!cok && GetLastError() == 12017 /* ERROR_INTERNET_OPERATION_CANCELLED */,
          "wininet close-in-redirect ok=%d gle=%lu want 12017", cok, (unsigned long)GetLastError());
    CHECK(st_cls.redirect_cnt == 1 && st_cls.saw_closing == 1 && st_cls.cb_after_closing == 0,
          "wininet close-in-redirect redir=%d closing=%d after=%d",
          st_cls.redirect_cnt, st_cls.saw_closing, st_cls.cb_after_closing);

    /* Sync InternetReadFileExW(IRF_NO_WAIT) on /truncated must surface transfer error, NOT fake EOF */
    req = HttpOpenRequestA(con, "GET", "/truncated", NULL, NULL, NULL, 0, 0);
    CHECK(req && HttpSendRequestA(req, NULL, 0, NULL, 0), "send /truncated");
    {
        char tbuf[64];
        INTERNET_BUFFERSW tib;
        memset(&tib, 0, sizeof(tib));
        tib.dwStructSize = sizeof(tib);
        tib.lpvBuffer = tbuf;
        size_t total = 0;
        BOOL saw_err = FALSE;
        DWORD err_code = 0;
        for (int iter = 0; iter < 16; iter++) {
            tib.dwBufferLength = sizeof(tbuf);
            if (!InternetReadFileExW(req, &tib, IRF_NO_WAIT, 0)) {
                saw_err = TRUE;
                err_code = GetLastError();
                break;
            }
            if (tib.dwBufferLength == 0) break;
            total += tib.dwBufferLength;
        }
        CHECK(total == 5 && saw_err && err_code != 0,
              "read_ex /truncated total=%u saw_err=%d gle=%lu", (unsigned)total, saw_err, (unsigned long)err_code);
    }
    InternetCloseHandle(req);

    /* Sync InternetReadFileExW(IRF_NO_WAIT) on /trickle must return partial bytes without blocking for full buffer */
    ResetEvent(g_trickle_go);
    req = HttpOpenRequestA(con, "GET", "/trickle", NULL, NULL, NULL, 0, 0);
    CHECK(req && HttpSendRequestA(req, NULL, 0, NULL, 0), "sync send /trickle");
    {
        char tbuf[64];
        memset(tbuf, 0, sizeof(tbuf));
        INTERNET_BUFFERSW tib;
        memset(&tib, 0, sizeof(tib));
        tib.dwStructSize = sizeof(tib);
        tib.lpvBuffer = tbuf;
        tib.dwBufferLength = sizeof(tbuf);
        DWORD t0 = GetTickCount();
        BOOL tok = InternetReadFileExW(req, &tib, IRF_NO_WAIT, 0);
        DWORD elapsed = GetTickCount() - t0;
        SetEvent(g_trickle_go);
        CHECK(tok && tib.dwBufferLength == 2 && memcmp(tbuf, "xx", 2) == 0 && elapsed < 2000,
              "sync IRF_NO_WAIT trickle ok=%d len=%lu elapsed=%lu", tok, (unsigned long)tib.dwBufferLength, (unsigned long)elapsed);
    }
    InternetCloseHandle(req);

    InternetCloseHandle(con);
    InternetCloseHandle(ses);

    /* Second session to same host: process-wide DNS cache suppresses RESOLVING_NAME/NAME_RESOLVED */
    HINTERNET ses2 = InternetOpenA("WaveBK2", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    InternetSetStatusCallbackA(ses2, wi_status_cb);
    wi_cb_state st2;
    memset(&st2, 0, sizeof(st2));
    HINTERNET con2 = InternetConnectA(ses2, "127.0.0.1", g_srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)&st2);
    HINTERNET req2 = HttpOpenRequestA(con2, "GET", "/gzip", NULL, NULL, NULL, 0, (DWORD_PTR)&st2);
    BOOL dec = TRUE;
    CHECK(InternetSetOptionA(req2, INTERNET_OPTION_HTTP_DECODING, &dec, sizeof(dec)), "set HTTP_DECODING");
    CHECK(HttpSendRequestA(req2, "Accept-Encoding: gzip\r\n", (DWORD)-1, NULL, 0), "send /gzip");
    CHECK(st2.resolving_cnt == 0 && st2.resolved_cnt == 0,
          "second session resolve=%d/%d want 0/0", st2.resolving_cnt, st2.resolved_cnt);

    /* Compressed Content-Length suppressed when HTTP_DECODING enabled */
    char clbuf[32];
    DWORD cllen = sizeof(clbuf);
    SetLastError(0xdead);
    CHECK(!HttpQueryInfoA(req2, HTTP_QUERY_CONTENT_LENGTH, clbuf, &cllen, NULL) &&
          GetLastError() == ERROR_HTTP_HEADER_NOT_FOUND,
          "gzip Content-Length gle=%lu want 12150", (unsigned long)GetLastError());
    InternetCloseHandle(req2);
    InternetCloseHandle(con2);
    InternetCloseHandle(ses2);

    /* Async partial-buffer wait (InternetReadFileExW + InternetReadFile) & IRF_NO_WAIT */
    HINTERNET ases = InternetOpenA("WaveBKAsync", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
    InternetSetStatusCallbackA(ases, wi_status_cb);

    /* (a) InternetReadFileExW asking 4 bytes when only 2 ("xx") arrived -> ERROR_IO_PENDING -> "xxyy" */
    wi_cb_state ast;
    memset(&ast, 0, sizeof(ast));
    ast.complete_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET acon = InternetConnectA(ases, "127.0.0.1", g_srv_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, (DWORD_PTR)&ast);
    HINTERNET areq = HttpOpenRequestA(acon, "GET", "/trickle", NULL, NULL, NULL, 0, (DWORD_PTR)&ast);
    ResetEvent(g_trickle_go);
    CHECK(!HttpSendRequestA(areq, NULL, 0, NULL, 0) && GetLastError() == ERROR_IO_PENDING, "async send /trickle");
    CHECK(WaitForSingleObject(ast.complete_ev, 5000) == WAIT_OBJECT_0 && ast.last_err == 0, "async send /trickle done");
    Sleep(50); /* let "xx" arrive */
    char rbuf[32];
    memset(rbuf, 0, sizeof(rbuf));
    INTERNET_BUFFERSW ib;
    memset(&ib, 0, sizeof(ib));
    ib.dwStructSize = sizeof(ib);
    ib.lpvBuffer = rbuf;
    ib.dwBufferLength = 4;
    ast.recv_resp_cnt = 0; ast.resp_recv_cnt = 0;
    BOOL rok = InternetReadFileExW(areq, &ib, IRF_ASYNC, 0);
    CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "ReadFileExW partial want PENDING got ok=%d gle=%lu", rok, (unsigned long)GetLastError());
    CHECK(ast.recv_resp_cnt >= 1, "ReadFileExW async RECEIVING_RESPONSE");
    SetEvent(g_trickle_go);
    CHECK(WaitForSingleObject(ast.complete_ev, 5000) == WAIT_OBJECT_0 && ast.last_err == 0, "ReadFileExW complete");
    CHECK(ast.resp_recv_cnt >= 1 && ib.dwBufferLength == 4 && memcmp(rbuf, "xxyy", 4) == 0,
          "ReadFileExW got len=%lu data=%.4s", (unsigned long)ib.dwBufferLength, rbuf);
    InternetCloseHandle(areq);

    /* (b) InternetReadFileExW with IRF_NO_WAIT: sync for "ab", then PENDING when empty until "12345" arrives */
    areq = HttpOpenRequestA(acon, "GET", "/nowait", NULL, NULL, NULL, 0, (DWORD_PTR)&ast);
    ResetEvent(g_trickle_go);
    CHECK(!HttpSendRequestA(areq, NULL, 0, NULL, 0) && GetLastError() == ERROR_IO_PENDING, "async send /nowait");
    CHECK(WaitForSingleObject(ast.complete_ev, 5000) == WAIT_OBJECT_0 && ast.last_err == 0, "async send /nowait done");
    Sleep(50); /* let "ab" arrive */
    memset(rbuf, 0, sizeof(rbuf));
    ib.dwBufferLength = sizeof(rbuf);
    rok = InternetReadFileExW(areq, &ib, IRF_NO_WAIT, 0);
    CHECK(rok && ib.dwBufferLength == 2 && memcmp(rbuf, "ab", 2) == 0,
          "IRF_NO_WAIT sync ab ok=%d len=%lu", rok, (unsigned long)ib.dwBufferLength);
    memset(rbuf, 0, sizeof(rbuf));
    ib.dwBufferLength = sizeof(rbuf);
    ast.recv_resp_cnt = 0; ast.resp_recv_cnt = 0;
    rok = InternetReadFileExW(areq, &ib, IRF_NO_WAIT, 0);
    CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "IRF_NO_WAIT empty want PENDING got ok=%d gle=%lu", rok, (unsigned long)GetLastError());
    SetEvent(g_trickle_go);
    CHECK(WaitForSingleObject(ast.complete_ev, 5000) == WAIT_OBJECT_0 && ast.last_err == 0, "IRF_NO_WAIT wait done");
    CHECK(rbuf[0] == 0 && ib.dwBufferLength == sizeof(rbuf), "IRF_NO_WAIT must leave buffer untouched");
    rok = InternetReadFileExW(areq, &ib, IRF_NO_WAIT, 0);
    CHECK(rok && ib.dwBufferLength == 5 && memcmp(rbuf, "12345", 5) == 0,
          "IRF_NO_WAIT read 12345 ok=%d len=%lu", rok, (unsigned long)ib.dwBufferLength);

    InternetCloseHandle(areq);

    /* (c) Async InternetReadFile + InternetReadFileExW close-and-VirtualFree UAF fence:
     *     InternetCloseHandle must drain in-flight tt_http_read before returning so immediately
     *     unmapping the caller buffer/out-param never faults or fires callbacks after HANDLE_CLOSING. */
    for (int mode = 0; mode < 2; mode++) {
        wi_cb_state ust;
        memset(&ust, 0, sizeof(ust));
        ust.complete_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        ust.closing_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        areq = HttpOpenRequestA(acon, "GET", "/trickle", NULL, NULL, NULL, 0, (DWORD_PTR)&ust);
        ResetEvent(g_trickle_go);
        CHECK(!HttpSendRequestA(areq, NULL, 0, NULL, 0) && GetLastError() == ERROR_IO_PENDING, "uaf send mode=%d", mode);
        CHECK(WaitForSingleObject(ust.complete_ev, 5000) == WAIT_OBJECT_0 && ust.last_err == 0, "uaf send done mode=%d", mode);
        Sleep(40);
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc uaf page");
        if (page) {
            BOOL ok2;
            if (mode == 0) {
                DWORD *pgot = (DWORD *)((char *)page + 128);
                *pgot = 0x12345678u;
                ok2 = InternetReadFile(areq, page, 4, pgot);
            } else {
                INTERNET_BUFFERSW *pib = (INTERNET_BUFFERSW *)((char *)page + 128);
                memset(pib, 0, sizeof(*pib));
                pib->dwStructSize = sizeof(*pib);
                pib->lpvBuffer = page;
                pib->dwBufferLength = 4;
                ok2 = InternetReadFileExW(areq, pib, IRF_ASYNC, 0);
            }
            CHECK(!ok2 && GetLastError() == ERROR_IO_PENDING, "uaf async read mode=%d ok=%d gle=%lu", mode, ok2, (unsigned long)GetLastError());
            Sleep(30); /* let worker enter blocking tt_http_read */
            CHECK(InternetCloseHandle(areq), "uaf InternetCloseHandle mode=%d", mode);
            /* Immediately release caller memory while server still holds connection open */
            CHECK(VirtualFree(page, 0, MEM_RELEASE), "uaf VirtualFree mode=%d", mode);
            SetEvent(g_trickle_go);
            CHECK(WaitForSingleObject(ust.closing_ev, 5000) == WAIT_OBJECT_0, "uaf HANDLE_CLOSING mode=%d", mode);
            Sleep(40);
            CHECK(ust.saw_closing == 1 && ust.cb_after_closing == 0,
                  "uaf mode=%d closing=%d cb_after_closing=%d", mode, ust.saw_closing, ust.cb_after_closing);
        } else {
            SetEvent(g_trickle_go);
            InternetCloseHandle(areq);
        }
        CloseHandle(ust.complete_ev);
        CloseHandle(ust.closing_ev);
    }

    InternetCloseHandle(acon);
    InternetCloseHandle(ases);
    CloseHandle(ast.complete_ev);
}

/* ---- 4. urlmon tests ---- */
typedef struct {
    IBindStatusCallbackVtbl *bsc_vtbl;
    IHttpNegotiate2Vtbl *hn_vtbl;
    LONG refs;
    int start_cnt;
    HRESULT start_hr;
    int find_cnt;
    int conn_cnt;
    int send_cnt;
    int mime_cnt;
    int begin_dl_cnt;
    int dl_data_cnt;
    int end_dl_cnt;
    int begin_sync_cnt;
    int end_sync_cnt;
    int begin_tx_cnt;
    int root_sec_cnt;
    int on_resp_cnt;
    DWORD resp_code;
    int on_data_cnt;
    DWORD got_tymed;
    int had_punk_rel;
    int retain_punk;
    WCHAR saved_file[MAX_PATH];
    IUnknown *saved_punk;
    int on_obj_cnt;
    int on_stop_cnt;
    HRESULT stop_hr;
    DWORD bindf;
    int abort_on_response;
    int abort_on_mime;
    IBinding *binding;
    WCHAR mime_got[64];
} TestBsc;

static TestBsc *bsc_from_hn(IHttpNegotiate2 *iface)
{
    return (TestBsc *)((char *)iface - offsetof(TestBsc, hn_vtbl));
}

static HRESULT WINAPI tbsc_QI(IBindStatusCallback *iface, REFIID riid, void **out)
{
    TestBsc *t = (TestBsc *)iface;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *out = &t->bsc_vtbl;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IHttpNegotiate) || IsEqualIID(riid, &IID_IHttpNegotiate2)) {
        *out = &t->hn_vtbl;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tbsc_AddRef(IBindStatusCallback *iface) { return InterlockedIncrement(&((TestBsc *)iface)->refs); }
static ULONG WINAPI tbsc_Release(IBindStatusCallback *iface) { return InterlockedDecrement(&((TestBsc *)iface)->refs); }
static HRESULT WINAPI tbsc_OnStartBinding(IBindStatusCallback *iface, DWORD r, IBinding *b)
{
    (void)r;
    TestBsc *t = (TestBsc *)iface;
    t->start_cnt++;
    if (b) {
        IBinding_AddRef(b);
        if (t->binding) IBinding_Release(t->binding);
        t->binding = b;
    }
    return t->start_hr;
}
static HRESULT WINAPI tbsc_GetPriority(IBindStatusCallback *iface, LONG *p) { (void)iface; *p = 0; return S_OK; }
static HRESULT WINAPI tbsc_OnLowResource(IBindStatusCallback *iface, DWORD r) { (void)iface; (void)r; return S_OK; }
static HRESULT WINAPI tbsc_OnProgress(IBindStatusCallback *iface, ULONG p, ULONG pm, ULONG code, LPCWSTR txt)
{
    (void)p; (void)pm;
    TestBsc *t = (TestBsc *)iface;
    switch (code) {
    case BINDSTATUS_FINDINGRESOURCE: t->find_cnt++; break;
    case BINDSTATUS_CONNECTING: t->conn_cnt++; break;
    case BINDSTATUS_SENDINGREQUEST: t->send_cnt++; break;
    case BINDSTATUS_MIMETYPEAVAILABLE:
        t->mime_cnt++;
        if (txt) { wcsncpy(t->mime_got, txt, 63); t->mime_got[63] = 0; }
        if (t->abort_on_mime && t->binding) IBinding_Abort(t->binding);
        break;
    case BINDSTATUS_BEGINDOWNLOADDATA: t->begin_dl_cnt++; break;
    case BINDSTATUS_DOWNLOADINGDATA: t->dl_data_cnt++; break;
    case BINDSTATUS_ENDDOWNLOADDATA: t->end_dl_cnt++; break;
    case BINDSTATUS_BEGINSYNCOPERATION: t->begin_sync_cnt++; break;
    case BINDSTATUS_ENDSYNCOPERATION: t->end_sync_cnt++; break;
    }
    return S_OK;
}
static HRESULT WINAPI tbsc_OnStopBinding(IBindStatusCallback *iface, HRESULT hr, LPCWSTR err)
{
    (void)err;
    TestBsc *t = (TestBsc *)iface;
    t->on_stop_cnt++;
    t->stop_hr = hr;
    if (t->binding) { IBinding_Release(t->binding); t->binding = NULL; }
    return S_OK;
}
static HRESULT WINAPI tbsc_GetBindInfo(IBindStatusCallback *iface, DWORD *bindf, BINDINFO *bi)
{
    (void)bi;
    TestBsc *t = (TestBsc *)iface;
    *bindf = t->bindf;
    return S_OK;
}
static HRESULT WINAPI tbsc_OnDataAvailable(IBindStatusCallback *iface, DWORD bscf, DWORD sz, FORMATETC *fe, STGMEDIUM *stg)
{
    (void)bscf; (void)sz; (void)fe;
    TestBsc *t = (TestBsc *)iface;
    t->on_data_cnt++;
    if (stg) {
        t->got_tymed = stg->tymed;
        if (stg->pUnkForRelease) {
            t->had_punk_rel = 1;
            if (t->retain_punk && stg->tymed == TYMED_FILE && stg->lpszFileName && !t->saved_punk) {
                wcsncpy(t->saved_file, stg->lpszFileName, MAX_PATH - 1);
                t->saved_file[MAX_PATH - 1] = 0;
                IUnknown_AddRef(stg->pUnkForRelease);
                t->saved_punk = stg->pUnkForRelease;
            }
        }
    }
    return S_OK;
}
static HRESULT WINAPI tbsc_OnObjectAvailable(IBindStatusCallback *iface, REFIID riid, IUnknown *unk)
{
    (void)riid; (void)unk;
    ((TestBsc *)iface)->on_obj_cnt++;
    return S_OK;
}

static HRESULT WINAPI thn_QI(IHttpNegotiate2 *iface, REFIID riid, void **out) { return tbsc_QI((IBindStatusCallback *)bsc_from_hn(iface), riid, out); }
static ULONG WINAPI thn_AddRef(IHttpNegotiate2 *iface) { return tbsc_AddRef((IBindStatusCallback *)bsc_from_hn(iface)); }
static ULONG WINAPI thn_Release(IHttpNegotiate2 *iface) { return tbsc_Release((IBindStatusCallback *)bsc_from_hn(iface)); }
static HRESULT WINAPI thn_BeginTx(IHttpNegotiate2 *iface, LPCWSTR url, LPCWSTR hdrs, DWORD r, LPWSTR *add)
{
    (void)url; (void)hdrs; (void)r;
    if (add) *add = NULL;
    bsc_from_hn(iface)->begin_tx_cnt++;
    return S_OK;
}
static HRESULT WINAPI thn_OnResponse(IHttpNegotiate2 *iface, DWORD code, LPCWSTR rh, LPCWSTR qh, LPWSTR *add)
{
    (void)rh; (void)qh;
    if (add) *add = NULL;
    TestBsc *t = bsc_from_hn(iface);
    t->on_resp_cnt++;
    t->resp_code = code;
    if (t->abort_on_response && t->binding) IBinding_Abort(t->binding);
    return S_OK;
}
static HRESULT WINAPI thn_GetRootSecId(IHttpNegotiate2 *iface, BYTE *buf, DWORD *cb, DWORD_PTR r)
{
    (void)buf; (void)cb; (void)r;
    bsc_from_hn(iface)->root_sec_cnt++;
    return E_NOTIMPL;
}

static IBindStatusCallbackVtbl g_tbsc_vtbl = {
    tbsc_QI, tbsc_AddRef, tbsc_Release,
    tbsc_OnStartBinding, tbsc_GetPriority, tbsc_OnLowResource,
    tbsc_OnProgress, tbsc_OnStopBinding, tbsc_GetBindInfo,
    tbsc_OnDataAvailable, tbsc_OnObjectAvailable
};
static IHttpNegotiate2Vtbl g_thn_vtbl = {
    thn_QI, thn_AddRef, thn_Release,
    thn_BeginTx, thn_OnResponse, thn_GetRootSecId
};

static void init_tbsc(TestBsc *t, HRESULT start_hr)
{
    memset(t, 0, sizeof(*t));
    t->bsc_vtbl = &g_tbsc_vtbl;
    t->hn_vtbl = &g_thn_vtbl;
    t->refs = 1;
    t->start_hr = start_hr;
}

static void test_urlmon(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    WCHAR url_html[128], url_plain[128];
    swprintf(url_html, 128, L"http://127.0.0.1:%u/final", (unsigned)g_srv_port);
    swprintf(url_plain, 128, L"http://127.0.0.1:%u/plain", (unsigned)g_srv_port);

    /* (a) BindToStorage HTTP (TYMED_ISTREAM): full Win11 callbacks + pUnkForRelease */
    TestBsc bsc1;
    init_tbsc(&bsc1, S_OK);
    IMoniker *mk = NULL;
    IBindCtx *bc = NULL;
    IUnknown *unk = NULL;
    CHECK(CreateURLMoniker(NULL, url_html, &mk) == S_OK, "CreateURLMoniker html");
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc1, NULL, &bc) == S_OK, "CreateAsyncBindCtx");
    hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL, "BindToStorage HTTP hr=0x%08lx unk=%p", (unsigned long)hr, (void *)unk);
    if (unk) IUnknown_Release(unk);
    CHECK(bsc1.find_cnt == 1 && bsc1.conn_cnt == 1 && bsc1.send_cnt == 1,
          "first HTTP progress find=%d conn=%d send=%d", bsc1.find_cnt, bsc1.conn_cnt, bsc1.send_cnt);
    CHECK(bsc1.on_resp_cnt == 1 && bsc1.resp_code == 200, "OnResponse cnt=%d code=%lu", bsc1.on_resp_cnt, (unsigned long)bsc1.resp_code);
    CHECK(bsc1.mime_cnt == 1 && wcscmp(bsc1.mime_got, L"text/html") == 0, "mime=%ls", bsc1.mime_got);
    CHECK(bsc1.begin_dl_cnt == 1 && bsc1.end_dl_cnt == 1, "dl begin=%d end=%d", bsc1.begin_dl_cnt, bsc1.end_dl_cnt);
    CHECK(bsc1.on_data_cnt == 1 && bsc1.got_tymed == TYMED_ISTREAM && bsc1.had_punk_rel == 1,
          "OnDataAvailable cnt=%d tymed=%lu punk=%d", bsc1.on_data_cnt, (unsigned long)bsc1.got_tymed, bsc1.had_punk_rel);
    IBindCtx_Release(bc);

    /* (b) Second HTTP bind to same host (TYMED_FILE): FINDINGRESOURCE NOT repeated, tymed==TYMED_FILE,
     *     and AddRef'ing stg.pUnkForRelease keeps the temp file alive on disk until released. */
    TestBsc bsc2;
    init_tbsc(&bsc2, S_OK);
    bsc2.retain_punk = 1;
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc2, NULL, &bc) == S_OK, "CreateAsyncBindCtx 2");
    unk = NULL;
    hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk == NULL, "BindToStorage TYMED_FILE hr=0x%08lx", (unsigned long)hr);
    CHECK(bsc2.find_cnt == 0, "second host bind should not repeat FINDINGRESOURCE got=%d", bsc2.find_cnt);
    CHECK(bsc2.on_data_cnt == 1 && bsc2.got_tymed == TYMED_FILE && bsc2.had_punk_rel == 1,
          "TYMED_FILE OnDataAvailable cnt=%d tymed=%lu punk=%d", bsc2.on_data_cnt, (unsigned long)bsc2.got_tymed, bsc2.had_punk_rel);
    IBindCtx_Release(bc);
    CHECK(bsc2.saved_punk != NULL && bsc2.saved_file[0] != 0, "TYMED_FILE saved pUnkForRelease/path");
    if (bsc2.saved_punk) {
        CHECK(GetFileAttributesW(bsc2.saved_file) != INVALID_FILE_ATTRIBUTES,
              "TYMED_FILE temp file disappeared while pUnkForRelease still held");
        HANDLE hf = CreateFileW(bsc2.saved_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open retained TYMED_FILE gle=%lu", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            char fbuf[32] = { 0 };
            DWORD rd = 0;
            CHECK(ReadFile(hf, fbuf, sizeof(fbuf), &rd, NULL) && rd == 18 && memcmp(fbuf, "<html>final</html>", 18) == 0,
                  "retained TYMED_FILE content rd=%lu data=%.18s", (unsigned long)rd, fbuf);
            CloseHandle(hf);
        }
        IUnknown_Release(bsc2.saved_punk);
        bsc2.saved_punk = NULL;
        CHECK(GetFileAttributesW(bsc2.saved_file) == INVALID_FILE_ATTRIBUTES,
              "TYMED_FILE temp file leaked after pUnkForRelease released");
    }

    /* (c) Direct BindToStorage aborts on OnStartBinding E_NOTIMPL */
    TestBsc bsc3;
    init_tbsc(&bsc3, E_NOTIMPL);
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc3, NULL, &bc) == S_OK, "CreateAsyncBindCtx 3");
    unk = NULL;
    hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStream, (void **)&unk);
    CHECK(hr == E_NOTIMPL && unk == NULL && bsc3.on_resp_cnt == 0 && bsc3.stop_hr == E_NOTIMPL,
          "BindToStorage E_NOTIMPL abort hr=0x%08lx resp=%d stop=0x%08lx",
          (unsigned long)hr, bsc3.on_resp_cnt, (unsigned long)bsc3.stop_hr);
    IBindCtx_Release(bc);

    /* (d) URLDownloadToFileW ignores OnStartBinding E_NOTIMPL and downloads file */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(tmpfile, MAX_PATH, L"%swave_bk_dl_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    TestBsc bsc4;
    init_tbsc(&bsc4, E_NOTIMPL);
    hr = URLDownloadToFileW(NULL, url_html, tmpfile, 0, (IBindStatusCallback *)&bsc4);
    CHECK(hr == S_OK && bsc4.on_resp_cnt == 1 && bsc4.mime_cnt == 1 && bsc4.begin_dl_cnt == 1 && bsc4.end_dl_cnt == 1,
          "URLDownloadToFileW(E_NOTIMPL) hr=0x%08lx resp=%d mime=%d dl=%d/%d",
          (unsigned long)hr, bsc4.on_resp_cnt, bsc4.mime_cnt, bsc4.begin_dl_cnt, bsc4.end_dl_cnt);
    DeleteFileW(tmpfile);
    IMoniker_Release(mk);

    /* (e) BindToObject HTTP text/plain: binds via HTMLDocument without MK_E_UNAVAILABLE/REGDB_E_CLASSNOTREG,
     *     no DOWNLOADINGDATA callback, full OnResponse + MIMETYPEAVAILABLE + BEGINDOWNLOADDATA + ENDDOWNLOADDATA */
    TestBsc bsc5;
    init_tbsc(&bsc5, S_OK);
    CHECK(CreateURLMoniker(NULL, url_plain, &mk) == S_OK, "CreateURLMoniker plain");
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc5, NULL, &bc) == S_OK, "CreateAsyncBindCtx 5");
    unk = NULL;
    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk != NULL, "BindToObject text/plain hr=0x%08lx unk=%p", (unsigned long)hr, (void *)unk);
    if (unk) IUnknown_Release(unk);
    CHECK(bsc5.on_resp_cnt == 1 && bsc5.mime_cnt == 1 && wcscmp(bsc5.mime_got, L"text/plain") == 0,
          "BindToObject resp=%d mime=%ls", bsc5.on_resp_cnt, bsc5.mime_got);
    CHECK(bsc5.begin_dl_cnt == 1 && bsc5.dl_data_cnt == 0 && bsc5.end_dl_cnt == 1 &&
          bsc5.begin_sync_cnt == 1 && bsc5.end_sync_cnt == 1 && bsc5.on_obj_cnt == 1,
          "BindToObject callbacks bdl=%d dl=%d edl=%d bsync=%d esync=%d obj=%d",
          bsc5.begin_dl_cnt, bsc5.dl_data_cnt, bsc5.end_dl_cnt, bsc5.begin_sync_cnt, bsc5.end_sync_cnt, bsc5.on_obj_cnt);
    IBindCtx_Release(bc);
    IMoniker_Release(mk);

    /* (f) BindToObject HTTP DNS failure (0x80072EE7): MUST still invoke OnStopBinding */
    TestBsc bsc6;
    init_tbsc(&bsc6, S_OK);
    CHECK(CreateURLMoniker(NULL, L"http://nonexistent.invalid/", &mk) == S_OK, "CreateURLMoniker dns");
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc6, NULL, &bc) == S_OK, "CreateAsyncBindCtx 6");
    unk = NULL;
    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == (HRESULT)0x80072EE7 && unk == NULL && bsc6.on_stop_cnt == 1 && bsc6.stop_hr == (HRESULT)0x80072EE7,
          "BindToObject DNS fail hr=0x%08lx stop=%d stop_hr=0x%08lx",
          (unsigned long)hr, bsc6.on_stop_cnt, (unsigned long)bsc6.stop_hr);
    IBindCtx_Release(bc);
    IMoniker_Release(mk);

    /* (g) BindToObject HTTP truncated body: MUST fail INET_E_DOWNLOAD_FAILURE + OnStopBinding */
    WCHAR url_trunc[128];
    swprintf(url_trunc, 128, L"http://127.0.0.1:%u/truncated", (unsigned)g_srv_port);
    TestBsc bsc7;
    init_tbsc(&bsc7, S_OK);
    CHECK(CreateURLMoniker(NULL, url_trunc, &mk) == S_OK, "CreateURLMoniker trunc");
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc7, NULL, &bc) == S_OK, "CreateAsyncBindCtx 7");
    unk = NULL;
    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == (HRESULT)0x800C0008 /* INET_E_DOWNLOAD_FAILURE */ && unk == NULL &&
          bsc7.on_stop_cnt == 1 && bsc7.stop_hr == (HRESULT)0x800C0008,
          "BindToObject truncated hr=0x%08lx stop=%d stop_hr=0x%08lx",
          (unsigned long)hr, bsc7.on_stop_cnt, (unsigned long)bsc7.stop_hr);
    IBindCtx_Release(bc);
    IMoniker_Release(mk);

    /* (h) BindToObject HTTP abort in OnResponse (BINDF_ASYNCHRONOUS -> MK_S_ASYNCHRONOUS)
     *     and abort in MIMETYPEAVAILABLE (sync -> E_ABORT) */
    CHECK(CreateURLMoniker(NULL, url_html, &mk) == S_OK, "CreateURLMoniker abort");
    TestBsc bsc8;
    init_tbsc(&bsc8, S_OK);
    bsc8.bindf = BINDF_ASYNCHRONOUS;
    bsc8.abort_on_response = 1;
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc8, NULL, &bc) == S_OK, "CreateAsyncBindCtx 8");
    unk = NULL;
    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == (HRESULT)0x000401E8 /* MK_S_ASYNCHRONOUS */ && unk == NULL &&
          bsc8.mime_cnt == 0 && bsc8.on_stop_cnt == 1 && bsc8.stop_hr == E_ABORT,
          "BindToObject async abort OnResponse hr=0x%08lx mime=%d stop=%d stop_hr=0x%08lx",
          (unsigned long)hr, bsc8.mime_cnt, bsc8.on_stop_cnt, (unsigned long)bsc8.stop_hr);
    IBindCtx_Release(bc);

    TestBsc bsc9;
    init_tbsc(&bsc9, S_OK);
    bsc9.abort_on_mime = 1;
    CHECK(CreateAsyncBindCtx(0, (IBindStatusCallback *)&bsc9, NULL, &bc) == S_OK, "CreateAsyncBindCtx 9");
    unk = NULL;
    hr = IMoniker_BindToObject(mk, bc, NULL, &IID_IUnknown, (void **)&unk);
    CHECK(hr == E_ABORT && unk == NULL &&
          bsc9.begin_dl_cnt == 0 && bsc9.on_stop_cnt == 1 && bsc9.stop_hr == E_ABORT,
          "BindToObject sync abort MIME hr=0x%08lx bdl=%d stop=%d stop_hr=0x%08lx",
          (unsigned long)hr, bsc9.begin_dl_cnt, bsc9.on_stop_cnt, (unsigned long)bsc9.stop_hr);
    IBindCtx_Release(bc);
    IMoniker_Release(mk);

    CoUninitialize();
}

int main(void)
{
    HANDLE hSrv = start_server();
    CHECK(hSrv != NULL && g_srv_port != 0, "start loopback server");
    if (!hSrv) return 1;

    test_dhcpcsvc();
    test_winhttp();
    test_wininet();
    test_urlmon();

    stop_server(hSrv);
    if (g_failures) {
        fprintf(stderr, "TEST_WAVE_BK_NET_HTTP_1439 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_WAVE_BK_NET_HTTP_1439 OK\n");
    return 0;
}
