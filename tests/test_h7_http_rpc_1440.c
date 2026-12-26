/*
 * Hunt-7 B7 regression tests (H7P-2, H7P-3, H7S-2, TMR-2, TMR-4, H7P-12, UNF-2, UNF-9):
 *   http_hdr      H7P-2: folded/colon-less HTTP response headers capped by line count & rebuilt byte size
 *   msxml_oom     H7P-3: IXMLHTTPRequest read_body uses fallible TryBuf + cap (sync, async, i386 VA pressure)
 *   cache_xproc   H7S-2: cross-process WinINet index.dat live reload, delete, compaction & lock-failure refusal
 *   timers        TMR-2 + TMR-4: WinINet FTP/data timeouts, RPC server send timeout, iphlpapi netlink under EINTR storm
 *   ws_rpc_proxy  H7P-12 (websocket rx_raw cap/OOM), UNF-2 (I_RpcExceptionFilter 0xC0000409), UNF-9 (no_proxy parity)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <ole2.h>
#include <oleauto.h>
#include <iphlpapi.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int run_self(const char *args, const char *extra_env_k1, const char *extra_env_v1,
                    const char *extra_env_k2, const char *extra_env_v2, DWORD *out_exit)
{
    char exe[MAX_PATH];
    if (!GetModuleFileNameA(NULL, exe, sizeof exe)) return 0;
    char cmd[2048];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);

    char old1[512] = "", old2[512] = "";
    DWORD has1 = 0, has2 = 0;
    if (extra_env_k1) {
        has1 = GetEnvironmentVariableA(extra_env_k1, old1, sizeof old1);
        SetEnvironmentVariableA(extra_env_k1, extra_env_v1);
    }
    if (extra_env_k2) {
        has2 = GetEnvironmentVariableA(extra_env_k2, old2, sizeof old2);
        SetEnvironmentVariableA(extra_env_k2, extra_env_v2);
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);

    if (extra_env_k1) SetEnvironmentVariableA(extra_env_k1, has1 ? old1 : NULL);
    if (extra_env_k2) SetEnvironmentVariableA(extra_env_k2, has2 ? old2 : NULL);

    if (!ok) return 0;
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 999;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 998);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (out_exit) *out_exit = ec;
    return w == WAIT_OBJECT_0;
}

static SOCKET listen_loopback(unsigned short *out_port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 16) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int sl = sizeof sa;
    if (getsockname(s, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *out_port = ntohs(sa.sin_port);
    return s;
}

static int send_all_sock(SOCKET s, const char *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        int k = send(s, p + off, (int)(n - off > 65536 ? 65536 : n - off), 0);
        if (k <= 0) return 0;
        off += (size_t)k;
    }
    return 1;
}

/* =========================================================================
 * 1. H7P-2: HTTP folded / colon-less / expanded response header limits
 * ========================================================================= */
typedef void *(WINAPI *fn_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef void *(WINAPI *fn_WinHttpConnect)(void *, LPCWSTR, WORD, DWORD);
typedef void *(WINAPI *fn_WinHttpOpenRequest)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL  (WINAPI *fn_WinHttpSendRequest)(void *, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL  (WINAPI *fn_WinHttpReceiveResponse)(void *, LPVOID);
typedef BOOL  (WINAPI *fn_WinHttpQueryHeaders)(void *, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
typedef BOOL  (WINAPI *fn_WinHttpSetOption)(void *, DWORD, LPVOID, DWORD);
typedef BOOL  (WINAPI *fn_WinHttpCloseHandle)(void *);

struct hdr_srv_ctx {
    SOCKET ls;
    volatile LONG stop;
};

static DWORD WINAPI hdr_srv_thread(void *arg)
{
    struct hdr_srv_ctx *c = (struct hdr_srv_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(c->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        char req[2048];
        int r = recv(cl, req, sizeof req - 1, 0);
        if (r > 0) {
            req[r] = 0;
            if (strstr(req, "GET /ok ")) {
                const char *resp = "HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\tc\r\nContent-Length: 2\r\n\r\nok";
                send_all_sock(cl, resp, strlen(resp));
            } else if (strstr(req, "GET /fold ")) {
                /* 72 KiB of folded continuation lines (> 64 KiB default max_resp_hdr, < 100 KiB libcurl single-header cap) */
                const char *head = "HTTP/1.1 200 OK\r\nX-Test: a\r\n";
                send_all_sock(cl, head, strlen(head));
                char line[1024];
                line[0] = ' ';
                memset(line + 1, 'b', 1020);
                line[1021] = '\r'; line[1022] = '\n';
                for (int j = 0; j < 72; j++) {
                    if (!send_all_sock(cl, line, 1023)) break;
                }
                const char *tail = "Content-Length: 2\r\n\r\nok";
                send_all_sock(cl, tail, strlen(tail));
            } else if (strstr(req, "GET /many ")) {
                const char *head = "HTTP/1.1 200 OK\r\n";
                send_all_sock(cl, head, strlen(head));
                char chunk[500];
                for (int i = 0; i < 100; i++) memcpy(chunk + i * 5, "X:1\r\n", 5);
                for (int j = 0; j < 42; j++) {
                    if (!send_all_sock(cl, chunk, sizeof chunk)) break;
                }
                const char *tail = "Content-Length: 2\r\n\r\nok";
                send_all_sock(cl, tail, strlen(tail));
            } else if (strstr(req, "GET /nocolon ")) {
                const char *head = "HTTP/1.1 200 OK\r\nX-Test: a\r\n";
                send_all_sock(cl, head, strlen(head));
                char chunk[600];
                for (int i = 0; i < 100; i++) memcpy(chunk + i * 6, "junk\r\n", 6);
                for (int j = 0; j < 42; j++) {
                    if (!send_all_sock(cl, chunk, sizeof chunk)) break;
                }
                const char *tail = "Content-Length: 2\r\n\r\nok";
                send_all_sock(cl, tail, strlen(tail));
            } else if (strstr(req, "GET /expand ")) {
                /* 17 bytes status + 240 * 4 bytes "A:b\n" = 977 <= 1024 raw,
                 * but rebuilt "A: b\r\n" = 17 + 240 * 6 = 1457 > 1024 cap! */
                const char *head = "HTTP/1.1 200 OK\r\n";
                send_all_sock(cl, head, strlen(head));
                char chunk[400];
                for (int i = 0; i < 100; i++) memcpy(chunk + i * 4, "A:b\n", 4);
                send_all_sock(cl, chunk, 400);
                send_all_sock(cl, chunk, 400);
                send_all_sock(cl, chunk, 160);
                const char *tail = "Content-Length: 2\r\n\r\nok";
                send_all_sock(cl, tail, strlen(tail));
            }
        }
        closesocket(cl);
    }
    return 0;
}

static void test_http_hdr(void)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibrary(winhttp.dll)");
    if (!wh) return;
    fn_WinHttpOpen pOpen = (fn_WinHttpOpen)(void *)GetProcAddress(wh, "WinHttpOpen");
    fn_WinHttpConnect pConn = (fn_WinHttpConnect)(void *)GetProcAddress(wh, "WinHttpConnect");
    fn_WinHttpOpenRequest pReq = (fn_WinHttpOpenRequest)(void *)GetProcAddress(wh, "WinHttpOpenRequest");
    fn_WinHttpSendRequest pSend = (fn_WinHttpSendRequest)(void *)GetProcAddress(wh, "WinHttpSendRequest");
    fn_WinHttpReceiveResponse pRecv = (fn_WinHttpReceiveResponse)(void *)GetProcAddress(wh, "WinHttpReceiveResponse");
    fn_WinHttpQueryHeaders pQH = (fn_WinHttpQueryHeaders)(void *)GetProcAddress(wh, "WinHttpQueryHeaders");
    fn_WinHttpSetOption pSetOpt = (fn_WinHttpSetOption)(void *)GetProcAddress(wh, "WinHttpSetOption");
    fn_WinHttpCloseHandle pClose = (fn_WinHttpCloseHandle)(void *)GetProcAddress(wh, "WinHttpCloseHandle");
    CHECK(pOpen && pConn && pReq && pSend && pRecv && pQH && pSetOpt && pClose, "winhttp exports");
    if (!pOpen || !pConn || !pReq || !pSend || !pRecv || !pQH || !pSetOpt || !pClose) return;

    unsigned short port = 0;
    SOCKET ls = listen_loopback(&port);
    CHECK(ls != INVALID_SOCKET, "listen_loopback");
    if (ls == INVALID_SOCKET) return;
    struct hdr_srv_ctx ctx = { ls, 0 };
    HANDLE th = CreateThread(NULL, 0, hdr_srv_thread, &ctx, 0, NULL);

    void *ses = pOpen(L"h7/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    void *con = pConn(ses, L"127.0.0.1", port, 0);
    CHECK(ses && con, "WinHttpOpen/Connect");

    /* 1a. Normal folded header succeeds */
    void *rq = pReq(con, L"GET", L"/ok", NULL, NULL, NULL, 0);
    CHECK(pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL), "H7P-2 normal folded header recv failed: %lu", GetLastError());
    WCHAR val[64] = {0};
    DWORD vlen = sizeof val;
    CHECK(pQH(rq, 0xFFFF /* WINHTTP_QUERY_CUSTOM */, L"X-Fold", val, &vlen, NULL), "H7P-2 query X-Fold: %lu", GetLastError());
    CHECK(wcscmp(val, L"a b c") == 0, "H7P-2 X-Fold value mismatch: '%ls'", val);
    pClose(rq);

    /* 1b. Huge folded continuation headers exceeding default 64 KiB max_resp_hdr must be rejected (12152) */
    rq = pReq(con, L"GET", L"/fold", NULL, NULL, NULL, 0);
    SetLastError(0);
    BOOL ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == 12152, "H7P-2 72 KiB folded headers should fail 12152 (got ok=%d gle=%lu)", ok, gle);
    pClose(rq);

    /* 1c. 4200 colon-less lines must be rejected (12152) */
    rq = pReq(con, L"GET", L"/nocolon", NULL, NULL, NULL, 0);
    SetLastError(0);
    ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == 12152, "H7P-2 4200 colon-less lines should fail 12152 (got ok=%d gle=%lu)", ok, gle);
    pClose(rq);

    /* 1d. 4200 normal headers (< 64 KiB max_resp_hdr) succeed without artificial 4096-line cap */
    rq = pReq(con, L"GET", L"/many", NULL, NULL, NULL, 0);
    SetLastError(0);
    ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
    gle = GetLastError();
    CHECK(ok, "H7P-2 4200 headers (<64 KiB max_resp_hdr) should succeed (got ok=%d gle=%lu)", ok, gle);
    pClose(rq);

    /* 1e. Normalized line expansion past max_resp_hdr must be rejected (12152) */
    rq = pReq(con, L"GET", L"/expand", NULL, NULL, NULL, 0);
    DWORD small_cap = 1024;
    CHECK(pSetOpt(rq, 91 /* WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE */, &small_cap, sizeof small_cap), "set max_resp_hdr");
    SetLastError(0);
    ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == 12152, "H7P-2 normalized header expansion should fail 12152 (got ok=%d gle=%lu)", ok, gle);
    pClose(rq);

    pClose(con);
    pClose(ses);
    InterlockedExchange(&ctx.stop, 1);
    closesocket(ls);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
}

/* =========================================================================
 * 2. H7P-3: MSXML IXMLHTTPRequest TryBuf + OOM cap
 * ========================================================================= */
typedef struct IXMLHTTPRequest_ IXMLHTTPRequest_;
typedef struct IXMLHTTPRequestVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IXMLHTTPRequest_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLHTTPRequest_ *);
    ULONG   (WINAPI *Release)(IXMLHTTPRequest_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLHTTPRequest_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLHTTPRequest_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLHTTPRequest_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLHTTPRequest_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *open)(IXMLHTTPRequest_ *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(IXMLHTTPRequest_ *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(IXMLHTTPRequest_ *, BSTR, BSTR *);
    HRESULT (WINAPI *getAllResponseHeaders)(IXMLHTTPRequest_ *, BSTR *);
    HRESULT (WINAPI *send)(IXMLHTTPRequest_ *, VARIANT);
    HRESULT (WINAPI *abort)(IXMLHTTPRequest_ *);
    HRESULT (WINAPI *get_status)(IXMLHTTPRequest_ *, LONG *);
    HRESULT (WINAPI *get_statusText)(IXMLHTTPRequest_ *, BSTR *);
    HRESULT (WINAPI *get_responseXML)(IXMLHTTPRequest_ *, IDispatch **);
    HRESULT (WINAPI *get_responseText)(IXMLHTTPRequest_ *, BSTR *);
    HRESULT (WINAPI *get_responseBody)(IXMLHTTPRequest_ *, VARIANT *);
    HRESULT (WINAPI *get_responseStream)(IXMLHTTPRequest_ *, VARIANT *);
    HRESULT (WINAPI *get_readyState)(IXMLHTTPRequest_ *, LONG *);
    HRESULT (WINAPI *put_onreadystatechange)(IXMLHTTPRequest_ *, IDispatch *);
} IXMLHTTPRequestVtbl_;
struct IXMLHTTPRequest_ { IXMLHTTPRequestVtbl_ *lpVtbl; };

static const GUID kCLSID_XMLHTTP60 = { 0x88D96A0A, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID kIID_IXMLHTTPRequest = { 0xED8C108D, 0x4349, 0x11D2, { 0x91, 0xA4, 0x00, 0xC0, 0x4F, 0x79, 0x69, 0xE8 } };

struct body_srv_ctx {
    SOCKET ls;
    volatile LONG stop;
};

static DWORD WINAPI body_srv_thread(void *arg)
{
    struct body_srv_ctx *c = (struct body_srv_ctx *)arg;
    static char blk[65536];
    memset(blk, 'X', sizeof blk);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(c->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        char req[1024];
        int r = recv(cl, req, sizeof req - 1, 0);
        if (r > 0) {
            req[r] = 0;
            if (strstr(req, "GET /small ")) {
                const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain;charset=UTF-8\r\nContent-Length: 11\r\n\r\nhello-msxml";
                send_all_sock(cl, resp, strlen(resp));
            } else if (strstr(req, "GET /big2m ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n";
                if (send_all_sock(cl, hdr, strlen(hdr))) {
                    for (int i = 0; i < 32; i++) {
                        if (!send_all_sock(cl, blk, sizeof blk)) break;
                    }
                }
            } else if (strstr(req, "GET /big48m ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 50331648\r\n\r\n";
                if (send_all_sock(cl, hdr, strlen(hdr))) {
                    for (int i = 0; i < 768; i++) {
                        if (!send_all_sock(cl, blk, sizeof blk)) break;
                    }
                }
            }
        }
        closesocket(cl);
    }
    return 0;
}

static void run_msxml_cap_child(unsigned short port)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: 0x%08lx", (unsigned long)hr);

    IXMLHTTPRequest_ *xhr = NULL;
    hr = CoCreateInstance(&kCLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLHTTPRequest, (void **)&xhr);
    CHECK(SUCCEEDED(hr) && xhr, "CoCreateInstance XMLHTTP60: 0x%08lx", (unsigned long)hr);
    if (!xhr) { CoUninitialize(); return; }

    VARIANT vfalse, vtrue, vempty;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vtrue);  vtrue.vt = VT_BOOL;  vtrue.boolVal = VARIANT_TRUE;
    VariantInit(&vempty); vempty.vt = VT_EMPTY;

    WCHAR url[128];
    BSTR m_get = SysAllocString(L"GET");

    /* Small response still works */
    swprintf(url, 128, L"http://127.0.0.1:%u/small", (unsigned)port);
    BSTR u_small = SysAllocString(url);
    hr = xhr->lpVtbl->open(xhr, m_get, u_small, vfalse, vempty, vempty);
    CHECK(SUCCEEDED(hr), "small open: 0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->send(xhr, vempty);
    CHECK(SUCCEEDED(hr), "small send: 0x%08lx", (unsigned long)hr);
    BSTR txt = NULL;
    hr = xhr->lpVtbl->get_responseText(xhr, &txt);
    CHECK(SUCCEEDED(hr) && txt && wcscmp(txt, L"hello-msxml") == 0, "small responseText: hr=0x%08lx txt=%ls", (unsigned long)hr, txt ? txt : L"(null)");
    if (txt) SysFreeString(txt);
    VARIANT vbody;
    VariantInit(&vbody);
    hr = xhr->lpVtbl->get_responseBody(xhr, &vbody);
    CHECK(SUCCEEDED(hr) && vbody.vt == (VT_ARRAY | VT_UI1), "small responseBody: hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)vbody.vt);
    VariantClear(&vbody);
    SysFreeString(u_small);

    /* Sync 2 MiB body exceeds 512 KiB cap -> E_OUTOFMEMORY */
    swprintf(url, 128, L"http://127.0.0.1:%u/big2m", (unsigned)port);
    BSTR u_big = SysAllocString(url);
    hr = xhr->lpVtbl->open(xhr, m_get, u_big, vfalse, vempty, vempty);
    CHECK(SUCCEEDED(hr), "big2m sync open: 0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->send(xhr, vempty);
    CHECK(hr == E_OUTOFMEMORY, "H7P-3 sync big2m expected E_OUTOFMEMORY (0x8007000e), got 0x%08lx", (unsigned long)hr);

    /* Async 2 MiB body exceeds 512 KiB cap -> completes with status 14 (ERROR_OUTOFMEMORY) */
    hr = xhr->lpVtbl->open(xhr, m_get, u_big, vtrue, vempty, vempty);
    CHECK(SUCCEEDED(hr), "big2m async open: 0x%08lx", (unsigned long)hr);
    hr = xhr->lpVtbl->send(xhr, vempty);
    CHECK(SUCCEEDED(hr), "big2m async send: 0x%08lx", (unsigned long)hr);
    DWORD t0 = GetTickCount();
    LONG st = 0;
    while (GetTickCount() - t0 < 4000) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        xhr->lpVtbl->get_readyState(xhr, &st);
        if (st == 4) break;
        Sleep(10);
    }
    LONG status = -1;
    xhr->lpVtbl->get_status(xhr, &status);
    CHECK(st == 4 && status == ERROR_OUTOFMEMORY, "H7P-3 async big2m expected readyState=4 status=14, got rs=%ld status=%ld", st, status);

    SysFreeString(u_big);
    SysFreeString(m_get);
    xhr->lpVtbl->Release(xhr);
    CoUninitialize();
}

static void test_msxml_oom(void)
{
    unsigned short port = 0;
    SOCKET ls = listen_loopback(&port);
    CHECK(ls != INVALID_SOCKET, "msxml listen_loopback");
    if (ls == INVALID_SOCKET) return;
    struct body_srv_ctx ctx = { ls, 0 };
    HANDLE th = CreateThread(NULL, 0, body_srv_thread, &ctx, 0, NULL);

    /* Sub-test A: capped TryBuf via TITANIA_TEST_XHR_MAX_BODY (both arches) */
    char args[64];
    snprintf(args, sizeof args, "msxml_cap_child %u", (unsigned)port);
    DWORD ec = 999;
    CHECK(run_self(args, "TITANIA_TEST_HOOKS", "1", "TITANIA_TEST_XHR_MAX_BODY", "524288", &ec) && ec == 0,
          "H7P-3 msxml_cap_child failed (ec=%lu)", ec);

    /* Sub-test B: on i386, real VA exhaustion without env hook must return E_OUTOFMEMORY instead of SIGABRT */
    if (sizeof(void *) == 4) {
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        IXMLHTTPRequest_ *xhr = NULL;
        hr = CoCreateInstance(&kCLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLHTTPRequest, (void **)&xhr);
        CHECK(SUCCEEDED(hr) && xhr, "i386 CoCreateInstance XMLHTTP60");
        if (xhr) {
            static void *held[4096];
            int k = 0;
            for (SIZE_T sz = 1024u * 1024u * 1024u; sz >= 16u * 1024u * 1024u; sz /= 2) {
                while (k < 4096 && (held[k] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) k++;
            }
            VARIANT vfalse, vempty;
            VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
            VariantInit(&vempty); vempty.vt = VT_EMPTY;
            WCHAR url[128];
            swprintf(url, 128, L"http://127.0.0.1:%u/big48m", (unsigned)port);
            BSTR m_get = SysAllocString(L"GET"), u_48 = SysAllocString(url);
            hr = xhr->lpVtbl->open(xhr, m_get, u_48, vfalse, vempty, vempty);
            hr = xhr->lpVtbl->send(xhr, vempty);
            while (k > 0) VirtualFree(held[--k], 0, MEM_RELEASE);
            CHECK(hr == E_OUTOFMEMORY, "H7P-3 i386 VA exhaustion expected E_OUTOFMEMORY, got 0x%08lx", (unsigned long)hr);
            SysFreeString(u_48);
            SysFreeString(m_get);
            xhr->lpVtbl->Release(xhr);
        }
        CoUninitialize();
    }

    InterlockedExchange(&ctx.stop, 1);
    closesocket(ls);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
}

/* =========================================================================
 * 3. H7S-2: Cross-process WinINet cache reload + lock-failure refusal
 * ========================================================================= */
static int cache_commit_url(const char *url, const char *payload)
{
    char fn[MAX_PATH] = "";
    if (!CreateUrlCacheEntryA(url, (DWORD)strlen(payload), "txt", fn, 0)) return 0;
    HANDLE hf = CreateFileA(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL wok = WriteFile(hf, payload, (DWORD)strlen(payload), &wr, NULL);
    CloseHandle(hf);
    if (!wok) return 0;
    FILETIME ft = { 0, 0 };
    return CommitUrlCacheEntryA(url, fn, ft, ft, NORMAL_CACHE_ENTRY, NULL, 0, "txt", NULL) ? 1 : 0;
}

static int cache_has_url_enum(const char *target)
{
    BYTE buf[8192];
    DWORD cb = sizeof buf;
    HANDLE h = FindFirstUrlCacheEntryA(NULL, (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
    if (!h) return 0;
    int found = 0;
    for (;;) {
        LPINTERNET_CACHE_ENTRY_INFOA info = (LPINTERNET_CACHE_ENTRY_INFOA)buf;
        if (info->lpszSourceUrlName && strcmp(info->lpszSourceUrlName, target) == 0) found = 1;
        cb = sizeof buf;
        if (!FindNextUrlCacheEntryA(h, (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb)) break;
    }
    FindCloseUrlCache(h);
    return found;
}

static void run_cache_child(int argc, char **argv)
{
    if (argc < 4) { g_fail++; return; }
    const char *op = argv[2];
    if (strcmp(op, "commit") == 0 && argc >= 5) {
        CHECK(cache_commit_url(argv[3], argv[4]), "cache_child commit %s failed (%lu)", argv[3], GetLastError());
    } else if (strcmp(op, "delete") == 0) {
        CHECK(DeleteUrlCacheEntryA(argv[3]), "cache_child delete %s failed (%lu)", argv[3], GetLastError());
    } else if (strcmp(op, "compact") == 0) {
        /* Overwrite an entry with large headers enough times to exceed 64 KiB compaction threshold */
        char hdrs[2048];
        memset(hdrs, 'H', sizeof hdrs - 1);
        hdrs[sizeof hdrs - 1] = 0;
        FILETIME ft = { 0, 0 };
        for (int i = 0; i < 40; i++) {
            char u[64];
            snprintf(u, sizeof u, "http://h7s2.test/churn_%d", i & 3);
            CHECK(CommitUrlCacheEntryA(u, NULL, ft, ft, NORMAL_CACHE_ENTRY, (BYTE *)hdrs, (DWORD)strlen(hdrs), NULL, NULL),
                  "compact churn %d failed (%lu)", i, GetLastError());
        }
        CHECK(cache_commit_url(argv[3], "after-compact"), "compact final commit failed (%lu)", GetLastError());
    } else if (strcmp(op, "commit_locked") == 0) {
        /* Commit when index.dat.lock is an unopenable directory; Commit itself updates memory,
         * but index.dat MUST NOT be written unlocked! */
        (void)cache_commit_url(argv[3], "unlocked-bad");
    } else if (strcmp(op, "expect_miss") == 0) {
        BYTE buf[4096];
        DWORD cb = sizeof buf;
        SetLastError(0);
        BOOL ok = GetUrlCacheEntryInfoA(argv[3], (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
        CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND,
              "H7S-2 sync_cache_index_locked read index.dat with non-regular/dir lockfile (ok=%d gle=%lu)", ok, GetLastError());
    } else if (strcmp(op, "corrupt_parent") == 0) {
        BYTE buf[4096];
        DWORD cb = sizeof buf;
        /* Initial load observes corrupt 20-byte index.dat -> must not mark g_cache_idx_valid=true */
        SetLastError(0);
        BOOL ok = GetUrlCacheEntryInfoA("http://h7s2.test/corrupt_probe", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
        CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND, "corrupt_parent initial miss");
        /* Peer commits -> append_cache_index ftruncates same inode to 0 and writes valid TTIC + TTID */
        char sub[256];
        snprintf(sub, sizeof sub, "cache_child commit %s payload-rec", argv[3]);
        DWORD ec = 999;
        CHECK(run_self(sub, NULL, NULL, NULL, NULL, &ec) && ec == 0, "corrupt_parent peer commit (ec=%lu)", ec);
        /* Parent must do a full reload (not mid-record pread at offset 20) and see the peer's entry */
        cb = sizeof buf;
        ok = GetUrlCacheEntryInfoA(argv[3], (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
        CHECK(ok, "H7S-2 parent missed entry after peer rewrote corrupt 20B index.dat in place (gle=%lu)", GetLastError());
    } else {
        g_fail++;
    }
}

static void run_cache_parent(void)
{
    BYTE buf[8192];
    DWORD cb = sizeof buf;

    /* 1. Initialize parent cache BEFORE any child runs (sets g_cache_loaded = true) */
    SetLastError(0);
    BOOL ok = GetUrlCacheEntryInfoA("http://h7s2.test/init", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
    CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND, "init miss expected FILE_NOT_FOUND, got ok=%d gle=%lu", ok, GetLastError());

    /* 2. Child 1 commits item1; parent MUST see it without restarting */
    DWORD ec = 999;
    CHECK(run_self("cache_child commit http://h7s2.test/item1 payload-one", NULL, NULL, NULL, NULL, &ec) && ec == 0,
          "child1 commit failed (ec=%lu)", ec);

    cb = sizeof buf;
    ok = GetUrlCacheEntryInfoA("http://h7s2.test/item1", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
    CHECK(ok, "H7S-2 parent GetUrlCacheEntryInfoA missed child commit (gle=%lu)", GetLastError());

    /* 3. Parent locks item1 via RetrieveUrlCacheEntryFileA, then Child 2 commits item2 */
    cb = sizeof buf;
    ok = RetrieveUrlCacheEntryFileA("http://h7s2.test/item1", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb, 0);
    CHECK(ok, "H7S-2 parent RetrieveUrlCacheEntryFileA failed (gle=%lu)", GetLastError());
    if (ok) {
        LPINTERNET_CACHE_ENTRY_INFOA info = (LPINTERNET_CACHE_ENTRY_INFOA)buf;
        HANDLE hf = CreateFileA(info->lpszLocalFileName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        char data[64] = "";
        DWORD rd = 0;
        if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, data, sizeof data - 1, &rd, NULL); CloseHandle(hf); }
        CHECK(strcmp(data, "payload-one") == 0, "H7S-2 item1 payload mismatch: '%s'", data);
    }

    CHECK(run_self("cache_child commit http://h7s2.test/item2 payload-two", NULL, NULL, NULL, NULL, &ec) && ec == 0,
          "child2 commit failed (ec=%lu)", ec);
    CHECK(cache_has_url_enum("http://h7s2.test/item1") && cache_has_url_enum("http://h7s2.test/item2"),
          "H7S-2 parent enum should see both item1 and item2");

    CHECK(UnlockUrlCacheEntryFileA("http://h7s2.test/item1", 0), "H7S-2 parent UnlockUrlCacheEntryFileA failed (%lu)", GetLastError());

    /* 4. Child 3 deletes item1; parent MUST see item1 gone and item2 still present */
    CHECK(run_self("cache_child delete http://h7s2.test/item1", NULL, NULL, NULL, NULL, &ec) && ec == 0,
          "child3 delete failed (ec=%lu)", ec);
    cb = sizeof buf;
    ok = GetUrlCacheEntryInfoA("http://h7s2.test/item1", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
    CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND, "H7S-2 parent still saw deleted item1 (ok=%d gle=%lu)", ok, GetLastError());
    cb = sizeof buf;
    ok = GetUrlCacheEntryInfoA("http://h7s2.test/item2", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
    CHECK(ok, "H7S-2 parent lost item2 after item1 delete (gle=%lu)", GetLastError());

    /* 5. Child 4 triggers index.dat compaction (inode replacement) + adds post_compact */
    CHECK(run_self("cache_child compact http://h7s2.test/post_compact", NULL, NULL, NULL, NULL, &ec) && ec == 0,
          "child4 compact failed (ec=%lu)", ec);
    cb = sizeof buf;
    ok = GetUrlCacheEntryInfoA("http://h7s2.test/post_compact", (LPINTERNET_CACHE_ENTRY_INFOA)buf, &cb);
    CHECK(ok, "H7S-2 parent missed post_compact after inode replacement (gle=%lu)", GetLastError());
}

static void test_cache_xproc(void)
{
    char tmp[MAX_PATH], dir1[MAX_PATH], dir2[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0, "GetTempPathA");
    DWORD pid = GetCurrentProcessId();
    snprintf(dir1, sizeof dir1, "%sh7s2_a_%lu", tmp, (unsigned long)pid);
    snprintf(dir2, sizeof dir2, "%sh7s2_b_%lu", tmp, (unsigned long)pid);
    CreateDirectoryA(dir1, NULL);
    CreateDirectoryA(dir2, NULL);

    DWORD ec = 999;
    CHECK(run_self("cache_parent", "LOCALAPPDATA", dir1, NULL, NULL, &ec) && ec == 0,
          "H7S-2 cache_parent failed (ec=%lu)", ec);

    /* Lock-failure guard: make <LOCALAPPDATA>\Microsoft\Windows\INetCache\index.dat.lock a directory */
    char p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], lockdir[MAX_PATH], idxfile[MAX_PATH];
    snprintf(p1, sizeof p1, "%s\\Microsoft", dir2); CreateDirectoryA(p1, NULL);
    snprintf(p2, sizeof p2, "%s\\Windows", p1);     CreateDirectoryA(p2, NULL);
    snprintf(p3, sizeof p3, "%s\\INetCache", p2);   CreateDirectoryA(p3, NULL);
    snprintf(lockdir, sizeof lockdir, "%s\\index.dat.lock", p3);
    CHECK(CreateDirectoryA(lockdir, NULL), "CreateDirectory index.dat.lock (%lu)", GetLastError());
    snprintf(idxfile, sizeof idxfile, "%s\\index.dat", p3);

    CHECK(run_self("cache_child commit_locked http://h7s2.test/unlocked", "LOCALAPPDATA", dir2, NULL, NULL, &ec) && ec == 0,
          "cache_child commit_locked run failed (ec=%lu)", ec);
    DWORD attr = GetFileAttributesA(idxfile);
    CHECK(attr == INVALID_FILE_ATTRIBUTES, "H7S-2 append_cache_index wrote index.dat unlocked when index.dat.lock failed!");

    /* Clean up our lockdir */
    RemoveDirectoryA(lockdir);

    /* Review #412 P1 #1: sync_cache_index_locked must refuse non-regular (directory) index.dat.lock */
    char dir3[MAX_PATH], dir4[MAX_PATH];
    snprintf(dir3, sizeof dir3, "%sh7s2_c_%lu", tmp, (unsigned long)pid);
    snprintf(dir4, sizeof dir4, "%sh7s2_d_%lu", tmp, (unsigned long)pid);
    CreateDirectoryA(dir3, NULL);
    CreateDirectoryA(dir4, NULL);
    CHECK(run_self("cache_child commit http://h7s2.test/dirlock_item payload-dl", "LOCALAPPDATA", dir3, NULL, NULL, &ec) && ec == 0,
          "dir3 seed commit failed (ec=%lu)", ec);
    snprintf(p3, sizeof p3, "%s\\Microsoft\\Windows\\INetCache", dir3);
    snprintf(lockdir, sizeof lockdir, "%s\\index.dat.lock", p3);
    DeleteFileA(lockdir);
    CHECK(CreateDirectoryA(lockdir, NULL), "CreateDirectory dir3 index.dat.lock (%lu)", GetLastError());
    CHECK(run_self("cache_child expect_miss http://h7s2.test/dirlock_item", "LOCALAPPDATA", dir3, NULL, NULL, &ec) && ec == 0,
          "H7S-2 dir3 expect_miss failed (ec=%lu)", ec);
    RemoveDirectoryA(lockdir);

    /* Review #412 P1 #2: corrupt 20-byte index.dat rewritten in place (ftruncate(0) same inode) by peer */
    snprintf(p1, sizeof p1, "%s\\Microsoft", dir4); CreateDirectoryA(p1, NULL);
    snprintf(p2, sizeof p2, "%s\\Windows", p1);     CreateDirectoryA(p2, NULL);
    snprintf(p3, sizeof p3, "%s\\INetCache", p2);   CreateDirectoryA(p3, NULL);
    snprintf(idxfile, sizeof idxfile, "%s\\index.dat", p3);
    HANDLE hf = CreateFileA(idxfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create corrupt index.dat (%lu)", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        const char bad[20] = "GARBAGE_CORRUPT_HDR!";
        DWORD wr = 0;
        WriteFile(hf, bad, 20, &wr, NULL);
        CloseHandle(hf);
    }
    CHECK(run_self("cache_child corrupt_parent http://h7s2.test/after_corrupt", "LOCALAPPDATA", dir4, NULL, NULL, &ec) && ec == 0,
          "H7S-2 corrupt_parent failed (ec=%lu)", ec);
}

/* =========================================================================
 * 4. TMR-2 + TMR-4: WinINet FTP timeout, RPC send timeout, iphlpapi netlink under signals
 * ========================================================================= */
struct stall_srv_ctx {
    SOCKET ls;
    volatile LONG stop;
    HANDLE ev_accepted;
};

static DWORD WINAPI stall_srv_thread(void *arg)
{
    struct stall_srv_ctx *c = (struct stall_srv_ctx *)arg;
    SOCKET cl = accept(c->ls, NULL, NULL);
    if (cl != INVALID_SOCKET) {
        SetEvent(c->ev_accepted);
        while (!InterlockedCompareExchange(&c->stop, 0, 0)) Sleep(20);
        closesocket(cl);
    }
    return 0;
}

struct ftp_worker_ctx {
    unsigned short port;
    HANDLE ev_started;
    HINTERNET res;
    DWORD elapsed_ms;
    DWORD gle;
};

static DWORD WINAPI ftp_worker_thread(void *arg)
{
    struct ftp_worker_ctx *w = (struct ftp_worker_ctx *)arg;
    HINTERNET hi = InternetOpenA("h7-tmr2", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    DWORD to = 250;
    InternetSetOptionA(hi, INTERNET_OPTION_CONNECT_TIMEOUT, &to, sizeof to);
    InternetSetOptionA(hi, INTERNET_OPTION_RECEIVE_TIMEOUT, &to, sizeof to);
    InternetSetOptionA(hi, INTERNET_OPTION_SEND_TIMEOUT, &to, sizeof to);
    SetEvent(w->ev_started);
    DWORD t0 = GetTickCount();
    w->res = InternetConnectA(hi, "127.0.0.1", w->port, "anonymous", "x", INTERNET_SERVICE_FTP, 0, 0);
    w->elapsed_ms = GetTickCount() - t0;
    w->gle = GetLastError();
    if (w->res) InternetCloseHandle(w->res);
    InternetCloseHandle(hi);
    return 0;
}

/* RPC server send timeout (TMR-2) */
static HANDLE g_rpc_ev_in_proc = NULL;
static HANDLE g_rpc_ev_client_paused = NULL;
static volatile DWORD g_rpc_srv_tid = 0;

typedef RPC_STATUS (WINAPI *fn_I_RpcGetBuffer)(PRPC_MESSAGE);
typedef RPC_STATUS (WINAPI *fn_I_RpcSendReceive)(PRPC_MESSAGE);
typedef RPC_STATUS (WINAPI *fn_I_RpcFreeBuffer)(PRPC_MESSAGE);

static fn_I_RpcGetBuffer p_I_RpcGetBuffer = NULL;
static fn_I_RpcSendReceive p_I_RpcSendReceive = NULL;
static fn_I_RpcFreeBuffer p_I_RpcFreeBuffer = NULL;

static void WINAPI rpc_big_reply_proc(PRPC_MESSAGE msg)
{
    g_rpc_srv_tid = GetCurrentThreadId();
    SetEvent(g_rpc_ev_in_proc);
    WaitForSingleObject(g_rpc_ev_client_paused, 2000);
    /* Allocate 4 MiB reply buffer (> Linux AF_UNIX SO_SNDBUF) so server write_all blocks */
    msg->BufferLength = 4u * 1024u * 1024u;
    RPC_STATUS gr = p_I_RpcGetBuffer(msg);
    CHECK(gr == RPC_S_OK && msg->Buffer != NULL, "rpc_big_reply_proc I_RpcGetBuffer failed: %ld", (long)gr);
    if (gr == RPC_S_OK && msg->Buffer) {
        memset(msg->Buffer, 0x5A, msg->BufferLength);
    }
}

static RPC_DISPATCH_FUNCTION g_rpc_disp_fns[1] = { rpc_big_reply_proc };
static RPC_DISPATCH_TABLE g_rpc_disp_tbl = { 1, g_rpc_disp_fns, 0 };
static const GUID kRpcTestIfGuid = { 0x77112233, 0x4455, 0x6677, { 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11 } };

static RPC_SERVER_INTERFACE g_rpc_srv_if;
static RPC_CLIENT_INTERFACE g_rpc_cli_if;

struct rpc_cli_ctx {
    RPC_BINDING_HANDLE bh;
    RPC_STATUS st;
};

static DWORD WINAPI rpc_cli_thread(void *arg)
{
    struct rpc_cli_ctx *c = (struct rpc_cli_ctx *)arg;
    RPC_MESSAGE msg;
    memset(&msg, 0, sizeof msg);
    msg.Handle = c->bh;
    msg.BufferLength = 16;
    msg.ProcNum = 0;
    msg.RpcInterfaceInformation = &g_rpc_cli_if;
    c->st = p_I_RpcGetBuffer(&msg);
    if (c->st == RPC_S_OK) {
        memset(msg.Buffer, 0x11, 16);
        c->st = p_I_RpcSendReceive(&msg);
        if (msg.Buffer) p_I_RpcFreeBuffer(&msg);
    }
    return 0;
}

static void run_rpc_sndtimeo_child(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    p_I_RpcGetBuffer = (fn_I_RpcGetBuffer)(void *)GetProcAddress(hrpc, "I_RpcGetBuffer");
    p_I_RpcSendReceive = (fn_I_RpcSendReceive)(void *)GetProcAddress(hrpc, "I_RpcSendReceive");
    p_I_RpcFreeBuffer = (fn_I_RpcFreeBuffer)(void *)GetProcAddress(hrpc, "I_RpcFreeBuffer");
    CHECK(p_I_RpcGetBuffer && p_I_RpcSendReceive && p_I_RpcFreeBuffer, "I_Rpc* exports");
    if (!p_I_RpcGetBuffer || !p_I_RpcSendReceive || !p_I_RpcFreeBuffer) return;

    memset(&g_rpc_srv_if, 0, sizeof g_rpc_srv_if);
    g_rpc_srv_if.Length = sizeof g_rpc_srv_if;
    g_rpc_srv_if.InterfaceId.SyntaxGUID = kRpcTestIfGuid;
    g_rpc_srv_if.InterfaceId.SyntaxVersion.MajorVersion = 1;
    g_rpc_srv_if.DispatchTable = &g_rpc_disp_tbl;

    memset(&g_rpc_cli_if, 0, sizeof g_rpc_cli_if);
    g_rpc_cli_if.Length = sizeof g_rpc_cli_if;
    g_rpc_cli_if.InterfaceId.SyntaxGUID = kRpcTestIfGuid;
    g_rpc_cli_if.InterfaceId.SyntaxVersion.MajorVersion = 1;

    char ep[64];
    snprintf(ep, sizeof ep, "h7_tmr2_rpc_%lu", (unsigned long)GetCurrentProcessId());
    RPC_STATUS st = RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL);
    CHECK(st == RPC_S_OK, "RpcServerUseProtseqEpA: %ld", (long)st);
    st = RpcServerRegisterIf((RPC_IF_HANDLE)&g_rpc_srv_if, NULL, NULL);
    CHECK(st == RPC_S_OK, "RpcServerRegisterIf: %ld", (long)st);
    st = RpcServerListen(1, 10, TRUE);
    CHECK(st == RPC_S_OK, "RpcServerListen: %ld", (long)st);

    RPC_CSTR sbind = NULL;
    st = RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sbind);
    CHECK(st == RPC_S_OK && sbind, "RpcStringBindingComposeA: %ld", (long)st);
    RPC_BINDING_HANDLE bh = NULL;
    st = RpcBindingFromStringBindingA(sbind, &bh);
    RpcStringFreeA(&sbind);
    CHECK(st == RPC_S_OK && bh, "RpcBindingFromStringBindingA: %ld", (long)st);

    g_rpc_ev_in_proc = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_ev_client_paused = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rpc_srv_tid = 0;

    struct rpc_cli_ctx cctx = { bh, RPC_S_OK };
    HANDLE cth = CreateThread(NULL, 0, rpc_cli_thread, &cctx, 0, NULL);
    CHECK(WaitForSingleObject(g_rpc_ev_in_proc, 3000) == WAIT_OBJECT_0, "server proc did not enter");

    /* Pause the client thread so it stops reading its 4 MiB reply */
    SuspendThread(cth);
    HANDLE srv_th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, g_rpc_srv_tid);
    SetEvent(g_rpc_ev_client_paused);

    /* Stop listening; server must abandon stalled reply after ~250ms despite 25ms signal storm */
    DWORD t0 = GetTickCount();
    RpcMgmtStopServerListening(NULL);
    /* Hammer server connection thread with signals while write_all is blocked */
    for (int i = 0; i < 20; i++) {
        if (srv_th) { SuspendThread(srv_th); ResumeThread(srv_th); }
        Sleep(25);
    }
    st = RpcMgmtWaitServerListen();
    DWORD dt = GetTickCount() - t0;
    CHECK(st == RPC_S_OK && dt < 2000, "TMR-2 RPC server write_all hung under signals: st=%ld dt=%lu ms", (long)st, dt);

    if (srv_th) CloseHandle(srv_th);
    ResumeThread(cth);
    WaitForSingleObject(cth, 3000);
    CloseHandle(cth);
    RpcBindingFree(&bh);
    CloseHandle(g_rpc_ev_in_proc);
    CloseHandle(g_rpc_ev_client_paused);
}

/* TMR-4 + TMR-2(nl_dump): iphlpapi GetBestRoute / GetIpForwardTable under signal storm */
struct nl_worker_ctx {
    HANDLE ev_go;
    volatile LONG done;
    int route_fails;
    int dump_fails;
};

static DWORD WINAPI nl_worker_thread(void *arg)
{
    struct nl_worker_ctx *w = (struct nl_worker_ctx *)arg;
    SetEvent(w->ev_go);
    for (int i = 0; i < 150; i++) {
        MIB_IPFORWARDROW row;
        memset(&row, 0, sizeof row);
        DWORD r = GetBestRoute(htonl(INADDR_LOOPBACK), 0, &row);
        if (r != NO_ERROR) w->route_fails++;
        if ((i & 7) == 0) {
            DWORD sz = 0;
            GetIpForwardTable(NULL, &sz, FALSE);
            if (sz > 0) {
                PMIB_IPFORWARDTABLE tbl = (PMIB_IPFORWARDTABLE)malloc(sz + 4096);
                DWORD sz2 = sz + 4096;
                if (tbl) {
                    if (GetIpForwardTable(tbl, &sz2, FALSE) != NO_ERROR) w->dump_fails++;
                    free(tbl);
                }
            }
        }
    }
    InterlockedExchange(&w->done, 1);
    return 0;
}

static void test_timers(void)
{
    /* 4a. WinINet FTP SO_RCVTIMEO under 25ms SuspendThread/ResumeThread signals */
    unsigned short port = 0;
    SOCKET ls = listen_loopback(&port);
    CHECK(ls != INVALID_SOCKET, "ftp stall listen");
    if (ls != INVALID_SOCKET) {
        struct stall_srv_ctx sctx = { ls, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE sth = CreateThread(NULL, 0, stall_srv_thread, &sctx, 0, NULL);

        struct ftp_worker_ctx wctx = { port, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0, 0 };
        HANDLE wth = CreateThread(NULL, 0, ftp_worker_thread, &wctx, 0, NULL);
        WaitForSingleObject(wctx.ev_started, 2000);
        WaitForSingleObject(sctx.ev_accepted, 2000);

        DWORD t0 = GetTickCount();
        DWORD wres = WAIT_TIMEOUT;
        while (GetTickCount() - t0 < 1600) {
            SuspendThread(wth);
            ResumeThread(wth);
            wres = WaitForSingleObject(wth, 25);
            if (wres == WAIT_OBJECT_0) break;
        }
        if (wres != WAIT_OBJECT_0) {
            /* Unblock stalled server so thread exits cleanly after recording failure */
            InterlockedExchange(&sctx.stop, 1);
            WaitForSingleObject(wth, 2000);
        } else {
            InterlockedExchange(&sctx.stop, 1);
        }
        CHECK(wres == WAIT_OBJECT_0 && wctx.res == NULL && wctx.elapsed_ms < 1500,
              "TMR-2 WinINet FTP recv hung under signals: wait=%lu res=%p dt=%lu ms gle=%lu",
              wres, wctx.res, wctx.elapsed_ms, wctx.gle);
        closesocket(ls);
        WaitForSingleObject(sth, 2000);
        CloseHandle(sth);
        CloseHandle(wth);
        CloseHandle(sctx.ev_accepted);
        CloseHandle(wctx.ev_started);
    }

    /* 4b. RPC server write_all timeout under periodic signals */
    DWORD ec = 999;
    CHECK(run_self("rpc_sndtimeo", "TITANIA_TEST_HOOKS", "1", "TITANIA_TEST_RPC_SNDTIMEO_MS", "250", &ec) && ec == 0,
          "TMR-2 rpc_sndtimeo child failed (ec=%lu)", ec);

    /* 4c. iphlpapi GetBestRoute + GetIpForwardTable under signal storm (TMR-4 + TMR-2 nl_dump) */
    struct nl_worker_ctx nctx = { CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0, 0 };
    HANDLE nth = CreateThread(NULL, 0, nl_worker_thread, &nctx, 0, NULL);
    WaitForSingleObject(nctx.ev_go, 2000);
    DWORD t0 = GetTickCount();
    while (!InterlockedCompareExchange(&nctx.done, 0, 0) && GetTickCount() - t0 < 3500) {
        SuspendThread(nth);
        ResumeThread(nth);
        Sleep(1);
    }
    WaitForSingleObject(nth, 3000);
    CloseHandle(nth);
    CloseHandle(nctx.ev_go);
    CHECK(nctx.done == 1 && nctx.route_fails == 0 && nctx.dump_fails == 0,
          "TMR-4/nl_dump netlink under signals: done=%ld route_fails=%d dump_fails=%d",
          nctx.done, nctx.route_fails, nctx.dump_fails);
}

/* =========================================================================
 * 5. H7P-12 (websocket rx_raw cap/OOM) + UNF-2 (I_RpcExceptionFilter) + UNF-9 (no_proxy)
 * ========================================================================= */
typedef void *WEB_SOCKET_HANDLE_;
typedef struct { char *pcName; ULONG ulNameLength; char *pcValue; ULONG ulValueLength; } WS_HDR;
typedef struct { ULONG Type; PVOID pvValue; ULONG ulValueSize; } WS_PROP;
typedef union { struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data; } WS_BUF;

typedef HRESULT (WINAPI *fn_WsCreateClient)(const WS_PROP *, ULONG, WEB_SOCKET_HANDLE_ *);
typedef HRESULT (WINAPI *fn_WsCreateServer)(const WS_PROP *, ULONG, WEB_SOCKET_HANDLE_ *);
typedef void    (WINAPI *fn_WsDelete)(WEB_SOCKET_HANDLE_);
typedef HRESULT (WINAPI *fn_WsBeginCli)(WEB_SOCKET_HANDLE_, PCSTR *, ULONG, PCSTR *, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
typedef HRESULT (WINAPI *fn_WsEndCli)(WEB_SOCKET_HANDLE_, const WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
typedef HRESULT (WINAPI *fn_WsBeginSrv)(WEB_SOCKET_HANDLE_, PCSTR, PCSTR *, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
typedef HRESULT (WINAPI *fn_WsEndSrv)(WEB_SOCKET_HANDLE_);
typedef HRESULT (WINAPI *fn_WsRecv)(WEB_SOCKET_HANDLE_, WS_BUF *, PVOID);
typedef HRESULT (WINAPI *fn_WsGetAct)(WEB_SOCKET_HANDLE_, ULONG, WS_BUF *, ULONG *, ULONG *, ULONG *, PVOID *, PVOID *);
typedef void    (WINAPI *fn_WsCompAct)(WEB_SOCKET_HANDLE_, PVOID, ULONG);

static int ws_handshake_pair(HMODULE hws, ULONG recv_buf_sz, WEB_SOCKET_HANDLE_ *out_cli, WEB_SOCKET_HANDLE_ *out_srv)
{
    fn_WsCreateClient pCC = (fn_WsCreateClient)(void *)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_WsCreateServer pCS = (fn_WsCreateServer)(void *)GetProcAddress(hws, "WebSocketCreateServerHandle");
    fn_WsBeginCli pBC = (fn_WsBeginCli)(void *)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_WsEndCli pEC = (fn_WsEndCli)(void *)GetProcAddress(hws, "WebSocketEndClientHandshake");
    fn_WsBeginSrv pBS = (fn_WsBeginSrv)(void *)GetProcAddress(hws, "WebSocketBeginServerHandshake");
    fn_WsEndSrv pES = (fn_WsEndSrv)(void *)GetProcAddress(hws, "WebSocketEndServerHandshake");
    if (!pCC || !pCS || !pBC || !pEC || !pBS || !pES) return 0;

    WS_PROP prop = { 0 /* WEB_SOCKET_RECEIVE_BUFFER_SIZE_PROPERTY_TYPE */, &recv_buf_sz, sizeof recv_buf_sz };
    HRESULT hr;
    if (FAILED(hr = pCC(&prop, 1, out_cli))) { fprintf(stderr, "ws pCC=0x%08lx\n", (unsigned long)hr); return 0; }
    if (FAILED(hr = pCS(NULL, 0, out_srv))) { fprintf(stderr, "ws pCS=0x%08lx\n", (unsigned long)hr); return 0; }

    WS_HDR *chdrs = NULL, *shdrs = NULL;
    ULONG ccnt = 0, scnt = 0;
    if (FAILED(hr = pBC(*out_cli, NULL, 0, NULL, 0, NULL, 0, &chdrs, &ccnt))) { fprintf(stderr, "ws pBC=0x%08lx\n", (unsigned long)hr); return 0; }
    WS_HDR req_hdrs[16];
    if (ccnt + 1 > 16) return 0;
    for (ULONG i = 0; i < ccnt; i++) req_hdrs[i] = chdrs[i];
    req_hdrs[ccnt].pcName = (char *)"Host"; req_hdrs[ccnt].ulNameLength = 4;
    req_hdrs[ccnt].pcValue = (char *)"localhost"; req_hdrs[ccnt].ulValueLength = 9;
    if (FAILED(hr = pBS(*out_srv, NULL, NULL, 0, req_hdrs, ccnt + 1, &shdrs, &scnt))) { fprintf(stderr, "ws pBS=0x%08lx\n", (unsigned long)hr); return 0; }
    if (FAILED(hr = pEC(*out_cli, shdrs, scnt, NULL, NULL, NULL))) { fprintf(stderr, "ws pEC=0x%08lx\n", (unsigned long)hr); return 0; }
    if (FAILED(hr = pES(*out_srv))) { fprintf(stderr, "ws pES=0x%08lx\n", (unsigned long)hr); return 0; }
    return 1;
}

static void run_ws_cap_child(void)
{
    HMODULE hws = LoadLibraryA("websocket.dll");
    CHECK(hws != NULL, "LoadLibrary(websocket.dll)");
    if (!hws) return;
    fn_WsDelete pDel = (fn_WsDelete)(void *)GetProcAddress(hws, "WebSocketDeleteHandle");
    fn_WsRecv pRecv = (fn_WsRecv)(void *)GetProcAddress(hws, "WebSocketReceive");
    fn_WsGetAct pGet = (fn_WsGetAct)(void *)GetProcAddress(hws, "WebSocketGetAction");
    fn_WsCompAct pComp = (fn_WsCompAct)(void *)GetProcAddress(hws, "WebSocketCompleteAction");
    CHECK(pDel && pRecv && pGet && pComp, "websocket exports");
    if (!pDel || !pRecv || !pGet || !pComp) return;

    /* Cap is 32768 via env; recv_buf_size is 65536 -> single oversized completion must abort handle */
    WEB_SOCKET_HANDLE_ cli = NULL, srv = NULL;
    CHECK(ws_handshake_pair(hws, 65536, &cli, &srv), "ws_handshake_pair(65536)");
    if (cli && srv) {
        CHECK(SUCCEEDED(pRecv(cli, NULL, NULL)), "ws WebSocketReceive");
        WS_BUF bufs[2];
        ULONG cnt = 2, act = 0, btype = 0;
        PVOID app = NULL, actx = NULL;
        HRESULT hr = pGet(cli, 2 /* RECEIVE_QUEUE */, bufs, &cnt, &act, &btype, &app, &actx);
        CHECK(SUCCEEDED(hr) && act == 3 /* RECEIVE_FROM_NETWORK */ && cnt == 1 && bufs[0].Data.ulBufferLength == 65536,
              "ws get_act(1): hr=0x%08lx act=%lu len=%lu", (unsigned long)hr, act, cnt ? bufs[0].Data.ulBufferLength : 0);
        if (act == 3) {
            memset(bufs[0].Data.pbBuffer, 0, 65536);
            bufs[0].Data.pbBuffer[0] = 0x82; /* binary FIN */
            bufs[0].Data.pbBuffer[1] = 127;  /* 64-bit length */
            pComp(cli, actx, 65536);
            /* Handle MUST now be aborted (WebSocketReceive returns WS_E_ILLEGAL_METHOD_CALL 0x8000000E) */
            hr = pRecv(cli, NULL, NULL);
            CHECK(hr == (HRESULT)0x8000000E, "H7P-12 oversized rx_raw completion expected aborted 0x8000000e, got 0x%08lx", (unsigned long)hr);
        }
        pDel(cli); pDel(srv);
    }

    /* Normal small binary frame still works cleanly within cap */
    cli = NULL; srv = NULL;
    CHECK(ws_handshake_pair(hws, 4096, &cli, &srv), "ws_handshake_pair(4096)");
    if (cli && srv) {
        CHECK(SUCCEEDED(pRecv(cli, NULL, NULL)), "ws normal recv");
        WS_BUF bufs[2];
        ULONG cnt = 2, act = 0, btype = 0;
        PVOID app = NULL, actx = NULL;
        HRESULT hr = pGet(cli, 2, bufs, &cnt, &act, &btype, &app, &actx);
        CHECK(SUCCEEDED(hr) && act == 3, "ws normal get net");
        if (act == 3) {
            BYTE frame[6] = { 0x82, 0x04, 't', 'e', 's', 't' };
            memcpy(bufs[0].Data.pbBuffer, frame, sizeof frame);
            pComp(cli, actx, sizeof frame);
            cnt = 2; act = 0; actx = NULL;
            hr = pGet(cli, 2, bufs, &cnt, &act, &btype, &app, &actx);
            CHECK(SUCCEEDED(hr) && act == 4 /* INDICATE_RECEIVE_COMPLETE */ && cnt == 1 &&
                  bufs[0].Data.ulBufferLength == 4 && memcmp(bufs[0].Data.pbBuffer, "test", 4) == 0,
                  "ws normal recv complete: hr=0x%08lx act=%lu len=%lu", (unsigned long)hr, act, cnt ? bufs[0].Data.ulBufferLength : 0);
            if (actx) pComp(cli, actx, 0);
        }
        pDel(cli); pDel(srv);
    }
}

static void test_ws_rpc_proxy(void)
{
    /* 5a. UNF-2: I_RpcExceptionFilter vs RpcExceptionFilter parity (including 0xC0000409) */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (hrpc) {
        typedef int (WINAPI *fn_flt)(DWORD);
        fn_flt pI = (fn_flt)(void *)GetProcAddress(hrpc, "I_RpcExceptionFilter");
        fn_flt pR = (fn_flt)(void *)GetProcAddress(hrpc, "RpcExceptionFilter");
        CHECK(pI && pR, "I_RpcExceptionFilter / RpcExceptionFilter exports");
        if (pI && pR) {
            static const DWORD cont_codes[] = {
                0xC0000005u, 0xC0000006u, 0x80000002u, 0xC000001Du, 0xC0000096u,
                0xC00000FDu, 0x80000003u, 0xC0000194u, 0xC0000420u, 0xC0000409u,
                0x80000001u, 0xC00000AAu, 0xC0000235u
            };
            for (size_t i = 0; i < sizeof cont_codes / sizeof cont_codes[0]; i++) {
                int ri = pI(cont_codes[i]), rr = pR(cont_codes[i]);
                CHECK(ri == 0 && rr == 0, "UNF-2 code 0x%08lx: I_Rpc=%d Rpc=%d (expected 0)", (unsigned long)cont_codes[i], ri, rr);
            }
            static const DWORD catch_codes[] = { 1722u, 1753u, 0xE0000001u, 0u };
            for (size_t i = 0; i < sizeof catch_codes / sizeof catch_codes[0]; i++) {
                int ri = pI(catch_codes[i]), rr = pR(catch_codes[i]);
                CHECK(ri == 1 && rr == 1, "UNF-2 catch code 0x%08lx: I_Rpc=%d Rpc=%d (expected 1)", (unsigned long)catch_codes[i], ri, rr);
            }
        }
    }

    /* 5b. UNF-9: unified no_proxy matching in wininet!IsHostInProxyBypassList & jsproxy!InternetGetProxyInfoEx */
    HMODULE hwi = LoadLibraryA("wininet.dll");
    HMODULE hjp = LoadLibraryA("jsproxy.dll");
    CHECK(hwi && hjp, "LoadLibrary(wininet/jsproxy)");
    if (hwi && hjp) {
        typedef BOOL (WINAPI *fn_bypass)(int, const char *, DWORD);
        typedef BOOL (WINAPI *fn_getproxy)(LPCSTR, DWORD, LPSTR, DWORD, LPSTR *, DWORD *);
        fn_bypass pBypass = (fn_bypass)(void *)GetProcAddress(hwi, "IsHostInProxyBypassList");
        fn_getproxy pGetProxyEx = (fn_getproxy)(void *)GetProcAddress(hjp, "InternetGetProxyInfoEx");
        CHECK(pBypass && pGetProxyEx, "IsHostInProxyBypassList / InternetGetProxyInfoEx exports");
        if (pBypass && pGetProxyEx) {
            SetEnvironmentVariableA("HTTP_PROXY", NULL);
            SetEnvironmentVariableA("http_proxy", "http://127.0.0.1:9999");
            SetEnvironmentVariableA("NO_PROXY", NULL);
            SetEnvironmentVariableA("no_proxy", "*.corp.test,<local>,10.*,bare.test,.dot.test alpha.test *.beta.test");

            struct { const char *host; BOOL want_bypass; } cases[] = {
                { "sub.corp.test", TRUE },
                { "intranet", TRUE },
                { "10.1.2.3", TRUE },
                { "bare.test", TRUE },
                { "sub.bare.test", TRUE },
                { "notbare.test", FALSE },
                { "sub.dot.test", TRUE },
                { "sub.alpha.test", TRUE },
                { "x.beta.test", TRUE },
                { "public.example.invalid", FALSE },
            };
            for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
                BOOL wb = pBypass(3 /* HTTP */, cases[i].host, 0);
                CHECK(wb == cases[i].want_bypass, "UNF-9 wininet bypass('%s')=%d want %d", cases[i].host, wb, cases[i].want_bypass);

                char url[128], hostbuf[128];
                snprintf(url, sizeof url, "http://%s/", cases[i].host);
                snprintf(hostbuf, sizeof hostbuf, "%s", cases[i].host);
                char *outp = NULL;
                DWORD outlen = 0;
                BOOL jp = pGetProxyEx(url, (DWORD)strlen(url), hostbuf, (DWORD)strlen(hostbuf), &outp, &outlen);
                BOOL is_direct = jp && outp && strcmp(outp, "DIRECT") == 0;
                CHECK(jp && is_direct == cases[i].want_bypass,
                      "UNF-9 jsproxy('%s') ok=%d res='%s' want_bypass=%d",
                      cases[i].host, jp, outp ? outp : "(null)", cases[i].want_bypass);
                if (outp) GlobalFree(outp);
            }

            SetEnvironmentVariableA("no_proxy", NULL);
            SetEnvironmentVariableA("http_proxy", NULL);
        }
    }

    /* 5c. H7P-12: websocket rx_raw bounded TryBuf (child with 32 KiB cap) */
    DWORD ec = 999;
    CHECK(run_self("ws_cap_child", "TITANIA_TEST_HOOKS", "1", "TITANIA_TEST_WS_RX_MAX", "32768", &ec) && ec == 0,
          "H7P-12 ws_cap_child failed (ec=%lu)", ec);

    /* 5d. H7P-12 on i386: real VA pressure with 64 MiB recv_buf_size must not SIGABRT */
    if (sizeof(void *) == 4) {
        HMODULE hws = LoadLibraryA("websocket.dll");
        fn_WsDelete pDel = (fn_WsDelete)(void *)GetProcAddress(hws, "WebSocketDeleteHandle");
        fn_WsRecv pRecv = (fn_WsRecv)(void *)GetProcAddress(hws, "WebSocketReceive");
        fn_WsGetAct pGet = (fn_WsGetAct)(void *)GetProcAddress(hws, "WebSocketGetAction");
        WEB_SOCKET_HANDLE_ cli = NULL, srv = NULL;
        CHECK(ws_handshake_pair(hws, 64u * 1024u * 1024u, &cli, &srv), "i386 ws_handshake_pair(64M)");
        if (cli && srv) {
            static void *held[4096];
            int k = 0;
            for (SIZE_T sz = 1024u * 1024u * 1024u; sz >= 32u * 1024u * 1024u; sz /= 2) {
                while (k < 4096 && (held[k] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) k++;
            }
            pRecv(cli, NULL, NULL);
            WS_BUF bufs[2];
            ULONG cnt = 2, act = 0, btype = 0;
            PVOID app = NULL, actx = NULL;
            HRESULT hr = pGet(cli, 2, bufs, &cnt, &act, &btype, &app, &actx);
            while (k > 0) VirtualFree(held[--k], 0, MEM_RELEASE);
            CHECK(hr == E_OUTOFMEMORY, "H7P-12 i386 64M rx_net_buf under VA pressure expected E_OUTOFMEMORY, got 0x%08lx", (unsigned long)hr);
            pDel(cli); pDel(srv);
        }
    }
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (argc >= 2 && strcmp(argv[1], "msxml_cap_child") == 0 && argc >= 3) {
        run_msxml_cap_child((unsigned short)atoi(argv[2]));
        WSACleanup();
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "cache_child") == 0) {
        run_cache_child(argc, argv);
        WSACleanup();
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "cache_parent") == 0) {
        run_cache_parent();
        WSACleanup();
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "rpc_sndtimeo") == 0) {
        run_rpc_sndtimeo_child();
        WSACleanup();
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "ws_cap_child") == 0) {
        run_ws_cap_child();
        WSACleanup();
        return g_fail ? 1 : 0;
    }

    const char *part = (argc >= 2) ? argv[1] : "all";
    if (strcmp(part, "all") == 0 || strcmp(part, "http_hdr") == 0)     test_http_hdr();
    if (strcmp(part, "all") == 0 || strcmp(part, "msxml_oom") == 0)    test_msxml_oom();
    if (strcmp(part, "all") == 0 || strcmp(part, "cache_xproc") == 0)  test_cache_xproc();
    if (strcmp(part, "all") == 0 || strcmp(part, "timers") == 0)       test_timers();
    if (strcmp(part, "all") == 0 || strcmp(part, "ws_rpc_proxy") == 0) test_ws_rpc_proxy();

    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "H7_HTTP_RPC %s FAILED (%d)\n", part, g_fail);
        return 1;
    }
    printf("H7_HTTP_RPC %s OK\n", part);
    return 0;
}
