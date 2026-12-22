/*
 * Wave BP 1439 regression tests:
 *   1. IWinHttpRequest::Invoke (DISPID_HTTPREQUEST_OPTION) & IWinHttpRequest Win11 parity
 *      (src/p123_com_classes.cpp; winhttp:winhttp:5452-5595 & 4816-5375).
 *   2. Per-chunk WinHttpQueryDataAvailable / WinHttpReadData buffering & WinINet chunked read
 *      (src/http.cpp; winhttp:winhttp:5948-5968).
 *   3. CLSID_HttpProtocol / CLSID_HttpSProtocol direct async Start/StartEx/Continue/Read/Abort/
 *      Terminate, IHttpNegotiate, POST HGLOBAL/IStream, redirects, BINDF_NEEDFILE, and
 *      IWinInetHttpInfo (src/p2_web_mshtml_classes.cpp; urlmon:protocol).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wininet.h>
#include <urlmon.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* WinHTTP prototypes (winhttp.h conflicts with wininet.h in MinGW) */
#define WINHTTP_ACCESS_TYPE_NO_PROXY 1
HINTERNET WINAPI WinHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
HINTERNET WINAPI WinHttpConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
HINTERNET WINAPI WinHttpOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
BOOL WINAPI WinHttpSendRequest(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
BOOL WINAPI WinHttpReceiveResponse(HINTERNET, LPVOID);
BOOL WINAPI WinHttpQueryDataAvailable(HINTERNET, LPDWORD);
BOOL WINAPI WinHttpReadData(HINTERNET, LPVOID, DWORD, LPDWORD);
BOOL WINAPI WinHttpCloseHandle(HINTERNET);

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- WinHttpRequest COM definitions ---- */
static const GUID MY_CLSID_WinHttpRequest = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8,0xAB,0x66,0x77,0x9B,0x67,0x04,0x95 } };
static const GUID MY_IID_IWinHttpRequest  = { 0x016FE2EC, 0xB2C8, 0x45F8, { 0xB2,0x3B,0x39,0xE5,0x3A,0x75,0x39,0x6B } };

typedef struct IWinHttpRequest_C IWinHttpRequest_C;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWinHttpRequest_C *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWinHttpRequest_C *);
    ULONG   (WINAPI *Release)(IWinHttpRequest_C *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWinHttpRequest_C *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWinHttpRequest_C *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWinHttpRequest_C *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWinHttpRequest_C *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *SetProxy)(IWinHttpRequest_C *, LONG, VARIANT, VARIANT);
    HRESULT (WINAPI *SetCredentials)(IWinHttpRequest_C *, BSTR, BSTR, LONG);
    HRESULT (WINAPI *Open)(IWinHttpRequest_C *, BSTR, BSTR, VARIANT);
    HRESULT (WINAPI *SetRequestHeader)(IWinHttpRequest_C *, BSTR, BSTR);
    HRESULT (WINAPI *GetResponseHeader)(IWinHttpRequest_C *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAllResponseHeaders)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *Send)(IWinHttpRequest_C *, VARIANT);
    HRESULT (WINAPI *get_Status)(IWinHttpRequest_C *, LONG *);
    HRESULT (WINAPI *get_StatusText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseText)(IWinHttpRequest_C *, BSTR *);
    HRESULT (WINAPI *get_ResponseBody)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_ResponseStream)(IWinHttpRequest_C *, VARIANT *);
    HRESULT (WINAPI *get_Option)(IWinHttpRequest_C *, LONG, VARIANT *);
    HRESULT (WINAPI *put_Option)(IWinHttpRequest_C *, LONG, VARIANT);
    HRESULT (WINAPI *WaitForResponse)(IWinHttpRequest_C *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *Abort)(IWinHttpRequest_C *);
    HRESULT (WINAPI *SetTimeouts)(IWinHttpRequest_C *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetClientCertificate)(IWinHttpRequest_C *, BSTR);
    HRESULT (WINAPI *SetAutoLogonPolicy)(IWinHttpRequest_C *, LONG);
} IWinHttpRequest_Vtbl;
struct IWinHttpRequest_C { const IWinHttpRequest_Vtbl *lpVtbl; };

/* ---- Local loopback HTTP server ---- */
typedef struct {
    SOCKET ls;
    int port;
    volatile LONG stop;
    HANDLE ready_ev;
} MockServer;

static void send_all(SOCKET s, const char *buf, int len)
{
    int sent = 0;
    while (sent < len) {
        int r = send(s, buf + sent, len - sent, 0);
        if (r <= 0) break;
        sent += r;
    }
}

static DWORD WINAPI mock_server_thread(void *arg)
{
    MockServer *srv = (MockServer *)arg;
    SetEvent(srv->ready_ev);
    static char data_body[7400];
    for (int i = 0; i < (int)sizeof(data_body); i++)
        data_body[i] = (i % 40 == 39) ? '\n' : ('0' + (i % 10));

    while (!InterlockedCompareExchange(&srv->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(srv->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;

        char req[4096];
        int total = 0;
        char *hdr_end = NULL;
        while (total < (int)sizeof(req) - 1) {
            int n = recv(c, req + total, (int)sizeof(req) - 1 - total, 0);
            if (n <= 0) break;
            total += n;
            req[total] = 0;
            hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) break;
        }
        if (!hdr_end) { closesocket(c); continue; }
        int clen = 0;
        const char *cl = strstr(req, "Content-Length:");
        if (!cl) cl = strstr(req, "content-length:");
        if (cl && cl < hdr_end) clen = atoi(cl + 15);
        int body_have = total - (int)((hdr_end + 4) - req);
        while (body_have < clen && total < (int)sizeof(req) - 1) {
            int n = recv(c, req + total, (int)sizeof(req) - 1 - total, 0);
            if (n <= 0) break;
            total += n;
            body_have += n;
            req[total] = 0;
        }
        const char *body = hdr_end + 4;

        char path[256] = "/";
        sscanf(req, "%*s %255s", path);

        if (strcmp(path, "/chunked") == 0) {
            char chunk1[70];
            memset(chunk1, 'A', 69);
            chunk1[69] = '\n';
            const char *chunk2 = "BBBB\n";
            char resp[512];
            int rlen = sprintf(resp,
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
                "46\r\n%.70s\r\n"
                "5\r\n%s\r\n"
                "0\r\n\r\n",
                chunk1, chunk2);
            send_all(c, resp, rlen);
        } else if (strcmp(path, "/data") == 0) {
            char hdr[256];
            int hlen = sprintf(hdr,
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html\r\n"
                "Connection: Keep-Alive\r\n"
                "Content-Length: %d\r\n\r\n", (int)sizeof(data_body));
            send_all(c, hdr, hlen);
            send_all(c, data_body, (int)sizeof(data_body));
        } else if (strcmp(path, "/post") == 0) {
            const char *out = (body_have == 9 && memcmp(body, "mode=Test", 9) == 0)
                ? "mode => Test\n" : "BADPOST\n";
            char resp[256];
            int rlen = sprintf(resp,
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "Connection: Keep-Alive\r\n"
                "Content-Length: %d\r\n\r\n%s", (int)strlen(out), out);
            send_all(c, resp, rlen);
        } else if (strcmp(path, "/empty") == 0) {
            const char *resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/javascript\r\n"
                "Accept-Ranges: bytes\r\n"
                "Connection: Keep-Alive\r\n"
                "Content-Length: 0\r\n\r\n";
            send_all(c, resp, (int)strlen(resp));
        } else if (strcmp(path, "/redir") == 0) {
            char resp[256];
            int rlen = sprintf(resp,
                "HTTP/1.1 302 Found\r\n"
                "Location: http://127.0.0.1:%d/hello\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n\r\n", srv->port);
            send_all(c, resp, rlen);
        } else if (strcmp(path, "/stall") == 0) {
            const char *hdr =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Length: 100\r\n"
                "Connection: close\r\n\r\n"
                "0123456789";
            send_all(c, hdr, (int)strlen(hdr));
            for (int w = 0; w < 60 && !InterlockedCompareExchange(&srv->stop, 0, 0); w++) {
                fd_set efds; FD_ZERO(&efds); FD_SET(c, &efds);
                struct timeval stv = { 0, 50000 };
                if (select(0, &efds, NULL, NULL, &stv) > 0) {
                    char tmp[16];
                    if (recv(c, tmp, sizeof(tmp), 0) <= 0) break;
                }
            }
        } else if (strcmp(path, "/hello") == 0) {
            const char *out = "<!DOCTYPE html PUBLIC>Hello-BP!";
            char resp[256];
            int rlen = sprintf(resp,
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html\r\n"
                "Accept-Ranges: bytes\r\n"
                "Connection: Keep-Alive\r\n"
                "Content-Length: %d\r\n\r\n%s", (int)strlen(out), out);
            send_all(c, resp, rlen);
        } else {
            const char *out = "404";
            char resp[256];
            int rlen = sprintf(resp,
                "HTTP/1.1 404 Not Found\r\n"
                "Content-Type: text/plain\r\n"
                "Content-Length: 3\r\n\r\n%s", out);
            send_all(c, resp, rlen);
        }
        closesocket(c);
    }
    return 0;
}

/* ---- Part 1: IWinHttpRequest::Invoke & method parity ---- */
static void get_opt_invoke(IWinHttpRequest_C *req, LONG opt, VARIANT *ret)
{
    VARIANT arg;
    VariantInit(&arg);
    arg.vt = VT_I4;
    arg.lVal = opt;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    VariantInit(ret);
    HRESULT hr = req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, ret, NULL, NULL);
    CHECK(hr == S_OK, "get_opt_invoke(%ld) hr=0x%08lx", (long)opt, (unsigned long)hr);
}

static void test_winhttprequest_invoke_and_methods(int port)
{
    IWinHttpRequest_C *req = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_WinHttpRequest, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IWinHttpRequest, (void **)&req);
    CHECK(hr == S_OK && req != NULL, "CoCreateInstance(WinHttpRequest) hr=0x%08lx", (unsigned long)hr);
    if (!req) return;

    LPOLESTR opt_name = (LPOLESTR)L"Option";
    DISPID id = -1;
    CHECK(req->lpVtbl->GetIDsOfNames(req, &IID_NULL, &opt_name, 1, 0x0409, &id) == S_OK && id == 6,
          "GetIDsOfNames(Option) id=%ld", (long)id);

    VARIANT ret, arg[3];
    get_opt_invoke(req, 2 /* URLCodePage */, &ret);
    CHECK(ret.vt == VT_I4 && ret.lVal == CP_UTF8, "initial URLCodePage vt=%u val=%ld", ret.vt, (long)ret.lVal);

    /* DISPATCH_METHOD with 2 args must NOT mutate URLCodePage */
    VariantInit(&arg[0]); arg[0].vt = VT_I4; arg[0].lVal = 1252;
    VariantInit(&arg[1]); arg[1].vt = VT_R8; arg[1].dblVal = 2.0;
    DISPPARAMS dp = { arg, NULL, 2, 0 };
    hr = req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "Invoke(METHOD, 2 args) hr=0x%08lx", (unsigned long)hr);
    get_opt_invoke(req, 2, &ret);
    CHECK(ret.vt == VT_I4 && ret.lVal == CP_UTF8, "METHOD must not mutate: got %ld", (long)ret.lVal);

    /* DISPATCH_METHOD | DISPATCH_PROPERTYPUT must also NOT mutate URLCodePage */
    hr = req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "Invoke(METHOD|PROPERTYPUT) hr=0x%08lx", (unsigned long)hr);
    get_opt_invoke(req, 2, &ret);
    CHECK(ret.vt == VT_I4 && ret.lVal == CP_UTF8, "METHOD|PROPERTYPUT must not mutate: got %ld", (long)ret.lVal);

    /* DISPATCH_PROPERTYPUT mutates URLCodePage to 1252 */
    hr = req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "Invoke(PROPERTYPUT, 1252) hr=0x%08lx", (unsigned long)hr);
    get_opt_invoke(req, 2, &ret);
    CHECK(ret.vt == VT_I4 && ret.lVal == 1252, "expected 1252, got %ld", (long)ret.lVal);

    /* BSTR "UTF-8" sets URLCodePage back to CP_UTF8 only on PROPERTYPUT */
    BSTR utf8 = SysAllocString(L"UTF-8");
    arg[0].vt = VT_BSTR; arg[0].bstrVal = utf8;
    hr = req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "Invoke(METHOD, UTF-8) hr=0x%08lx", (unsigned long)hr);
    get_opt_invoke(req, 2, &ret);
    CHECK(ret.vt == VT_I4 && ret.lVal == 1252, "METHOD UTF-8 must not mutate: got %ld", (long)ret.lVal);

    VariantInit(&ret);
    hr = req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, &ret, NULL, NULL);
    CHECK(hr == S_OK, "Invoke(PROPERTYPUT, UTF-8) hr=0x%08lx", (unsigned long)hr);
    get_opt_invoke(req, 2, &ret);
    CHECK(ret.vt == VT_I4 && ret.lVal == CP_UTF8, "expected CP_UTF8, got %ld", (long)ret.lVal);

    /* RIID validation & unknown member */
    CHECK(req->lpVtbl->Invoke(req, 255, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == DISP_E_MEMBERNOTFOUND,
          "dispid 255 -> DISP_E_MEMBERNOTFOUND");
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_IUnknown, 0, DISPATCH_PROPERTYPUT, &dp, &ret, NULL, NULL) == DISP_E_UNKNOWNINTERFACE,
          "non-NULL riid PUT -> DISP_E_UNKNOWNINTERFACE");

    /* PROPERTYPUT cArgs=1 (BSTR -> TYPEMISMATCH) and cArgs=3 (extra VT_EMPTY -> S_OK) */
    dp.cArgs = 1;
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, &ret, NULL, NULL) == DISP_E_TYPEMISMATCH,
          "PUT cArgs=1 BSTR -> DISP_E_TYPEMISMATCH");
    VariantInit(&arg[2]);
    dp.cArgs = 3;
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, &ret, NULL, NULL) == S_OK,
          "PUT cArgs=3 -> S_OK");

    /* PROPERTYGET / METHOD / flags==0 / cArgs=2 / cArgs=0 / non-NULL riid */
    VariantInit(&arg[0]); arg[0].vt = VT_I4; arg[0].lVal = 2;
    VariantInit(&arg[1]);
    dp.cArgs = 1;
    ret.vt = 0xdead; ret.lVal = 0xbeef;
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_METHOD, &dp, &ret, NULL, NULL) == S_OK &&
          ret.vt == VT_I4 && ret.lVal == CP_UTF8, "METHOD 1-arg GET -> CP_UTF8");
    ret.vt = 0xdead; ret.lVal = 0xbeef;
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, 0, &dp, &ret, NULL, NULL) == S_OK &&
          ret.vt == VT_EMPTY, "flags==0 -> S_OK + VT_EMPTY");
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_IUnknown, 0, DISPATCH_PROPERTYGET, &dp, NULL, NULL, NULL) == DISP_E_UNKNOWNINTERFACE,
          "non-NULL riid GET -> DISP_E_UNKNOWNINTERFACE");
    dp.cArgs = 2;
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, NULL, NULL, NULL) == S_OK,
          "GET cArgs=2 -> S_OK");
    dp.cArgs = 0;
    CHECK(req->lpVtbl->Invoke(req, 6, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, NULL, NULL, NULL) == DISP_E_PARAMNOTFOUND,
          "GET cArgs=0 -> DISP_E_PARAMNOTFOUND");
    SysFreeString(utf8);

    /* Direct IWinHttpRequest Win11 error & option parity */
    VARIANT v_err; VariantInit(&v_err); v_err.vt = VT_ERROR; v_err.scode = (SCODE)0xdeadbeef;
    CHECK(req->lpVtbl->Send(req, v_err) == (HRESULT)0x80072F44L, "Send before Open -> CANNOT_CALL_BEFORE_OPEN");
    CHECK(req->lpVtbl->SetCredentials(req, NULL, NULL, 99) == (HRESULT)0x80072F44L, "SetCredentials before Open");
    BSTR hdr = SysAllocString(L"X-Test"), val = SysAllocString(L"1");
    CHECK(req->lpVtbl->SetRequestHeader(req, hdr, val) == (HRESULT)0x80072F44L, "SetRequestHeader before Open");
    CHECK(req->lpVtbl->GetResponseHeader(req, NULL, NULL) == (HRESULT)0x80072F45L, "GetResponseHeader before Send");
    CHECK(req->lpVtbl->get_ResponseText(req, NULL) == E_INVALIDARG, "get_ResponseText(NULL) -> E_INVALIDARG");
    CHECK(req->lpVtbl->get_StatusText(req, NULL) == E_INVALIDARG, "get_StatusText(NULL) -> E_INVALIDARG");
    CHECK(req->lpVtbl->GetAllResponseHeaders(req, NULL) == E_INVALIDARG, "GetAllResponseHeaders(NULL) -> E_INVALIDARG");
    CHECK(req->lpVtbl->SetProxy(req, 1, v_err, v_err) == S_OK, "SetProxy with VT_ERROR optional args");

    VARIANT sf; VariantInit(&sf); sf.vt = VT_I4; sf.lVal = 0x321;
    CHECK(req->lpVtbl->put_Option(req, 4 /* SslErrorIgnoreFlags */, sf) == E_INVALIDARG, "invalid SslErrorIgnoreFlags");
    sf.lVal = 0x100;
    CHECK(req->lpVtbl->put_Option(req, 4, sf) == S_OK, "valid SslErrorIgnoreFlags");

    BSTR bm = SysAllocString(L"GET");
    WCHAR ubuf[128];
    swprintf(ubuf, 128, L"http://127.0.0.1:%d/hello", port);
    BSTR bu = SysAllocString(ubuf);
    CHECK(req->lpVtbl->Open(req, bm, bu, v_err) == S_OK, "Open with VT_ERROR async");
    CHECK(req->lpVtbl->SetCredentials(req, NULL, val, 0) == E_INVALIDARG, "SetCredentials(NULL user) -> E_INVALIDARG");
    CHECK(req->lpVtbl->Send(req, v_err) == S_OK, "Send #1 with VT_ERROR body");
    CHECK(req->lpVtbl->Send(req, v_err) == S_OK, "Send #2 repeat after ST_DONE");
    CHECK(req->lpVtbl->SetRequestHeader(req, hdr, val) == (HRESULT)0x80072F46L, "SetRequestHeader after Send -> CANNOT_CALL_AFTER_SEND");
    LONG st = 0;
    CHECK(req->lpVtbl->get_Status(req, &st) == S_OK && st == 200, "Status == 200 (got %ld)", (long)st);
    BSTR rtxt = NULL;
    CHECK(req->lpVtbl->get_ResponseText(req, &rtxt) == S_OK && rtxt && wcsstr(rtxt, L"Hello-BP!") != NULL, "ResponseText");
    if (rtxt) SysFreeString(rtxt);

    /* Finding #10: VT_BYREF|VT_VARIANT optional args in SetProxy & Open */
    {
        VARIANT inner_err, byref_err, inner_emp, byref_emp, bad_ref;
        VariantInit(&inner_err); inner_err.vt = VT_ERROR; inner_err.scode = (SCODE)0xdeadbeef;
        VariantInit(&byref_err); byref_err.vt = VT_BYREF | VT_VARIANT; byref_err.pvarVal = &inner_err;
        VariantInit(&inner_emp);
        VariantInit(&byref_emp); byref_emp.vt = VT_BYREF | VT_VARIANT; byref_emp.pvarVal = &inner_emp;
        VariantInit(&bad_ref);   bad_ref.vt = VT_BYREF | VT_VARIANT; bad_ref.pvarVal = (VARIANT *)(uintptr_t)0x1;
        CHECK(req->lpVtbl->SetProxy(req, 1, byref_err, byref_emp) == S_OK, "SetProxy with VT_BYREF|VT_VARIANT optional args");
        CHECK(req->lpVtbl->SetProxy(req, 1, bad_ref, byref_emp) == E_INVALIDARG, "SetProxy with bad VT_BYREF pointer");
        WCHAR u2[128];
        swprintf(u2, 128, L"http://127.0.0.1:%d/hello", port);
        BSTR bm2 = SysAllocString(L"GET"), bu2 = SysAllocString(u2);
        CHECK(req->lpVtbl->Open(req, bm2, bu2, byref_err) == S_OK, "Open with VT_BYREF|VT_VARIANT VT_ERROR async");
        CHECK(req->lpVtbl->Open(req, bm2, bu2, byref_emp) == S_OK, "Open with VT_BYREF|VT_VARIANT VT_EMPTY async");
        CHECK(req->lpVtbl->Open(req, bm2, bu2, bad_ref) == E_INVALIDARG, "Open with bad VT_BYREF pointer");
        SysFreeString(bm2); SysFreeString(bu2);
    }

    SysFreeString(bm); SysFreeString(bu); SysFreeString(hdr); SysFreeString(val);
    req->lpVtbl->Release(req);
}

typedef struct {
    HINTERNET hreq;
} CancelCtx;
static DWORD WINAPI cancel_inet_thread(void *arg)
{
    CancelCtx *c = (CancelCtx *)arg;
    Sleep(40);
    InternetCloseHandle(c->hreq);
    return 0;
}

/* ---- Part 2: Per-chunk WinHttpQueryDataAvailable + WinINet chunked compat ---- */
static void test_chunked_buffering(int port)
{
    HINTERNET ses = WinHttpOpen(L"wave-bp", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    if (!ses) return;
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", (INTERNET_PORT)port, 0);
    CHECK(con != NULL, "WinHttpConnect");
    if (con) {
        /* Case A: exact per-chunk QueryDataAvailable (70 then 5 then 0) */
        HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/chunked", NULL, NULL, NULL, 0);
        CHECK(req != NULL, "WinHttpOpenRequest #1");
        if (req) {
            CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "WinHttpSendRequest");
            CHECK(WinHttpReceiveResponse(req, NULL), "WinHttpReceiveResponse");
            DWORD avail = 0xdeadbeef, got = 0;
            CHECK(WinHttpQueryDataAvailable(req, &avail) && avail == 70, "chunk 1 avail=%lu (expected 70)", (unsigned long)avail);
            char buf[128] = { 0 };
            CHECK(WinHttpReadData(req, buf, avail, &got) && got == 70 && buf[69] == '\n',
                  "chunk 1 read got=%lu last=0x%02x", (unsigned long)got, (unsigned char)buf[69]);
            avail = 0xdeadbeef;
            CHECK(WinHttpQueryDataAvailable(req, &avail) && avail == 5, "chunk 2 avail=%lu (expected 5)", (unsigned long)avail);
            memset(buf, 0, sizeof(buf));
            CHECK(WinHttpReadData(req, buf, avail, &got) && got == 5 && memcmp(buf, "BBBB\n", 5) == 0,
                  "chunk 2 read got=%lu '%s'", (unsigned long)got, buf);
            avail = 0xdeadbeef;
            CHECK(WinHttpQueryDataAvailable(req, &avail) && avail == 0, "EOF avail=%lu (expected 0)", (unsigned long)avail);
            WinHttpCloseHandle(req);
        }

        /* Case B: oversized WinHttpReadData(100) stops at chunk boundary (70 then 5 then 0) */
        req = WinHttpOpenRequest(con, L"GET", L"/chunked", NULL, NULL, NULL, 0);
        if (req) {
            CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL), "chunked #2");
            char buf[128];
            DWORD got = 0;
            CHECK(WinHttpReadData(req, buf, 100, &got) && got == 70, "oversized read #1 got=%lu (expected 70)", (unsigned long)got);
            CHECK(WinHttpReadData(req, buf, 100, &got) && got == 5, "oversized read #2 got=%lu (expected 5)", (unsigned long)got);
            CHECK(WinHttpReadData(req, buf, 100, &got) && got == 0, "oversized read #3 got=%lu (expected 0)", (unsigned long)got);
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);

    /* Case C: WinINet sync InternetReadFile still fills across chunks (75 bytes in one read) */
    HINTERNET hi = InternetOpenA("wave-bp", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hi != NULL, "InternetOpenA");
    if (hi) {
        HINTERNET hc = InternetConnectA(hi, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        if (hc) {
            HINTERNET hr = HttpOpenRequestA(hc, "GET", "/chunked", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
            if (hr) {
                CHECK(HttpSendRequestA(hr, NULL, 0, NULL, 0), "HttpSendRequestA /chunked");
                char buf[128] = { 0 };
                DWORD got = 0;
                CHECK(InternetReadFile(hr, buf, 100, &got) && got == 75 && buf[69] == '\n' && memcmp(buf + 70, "BBBB\n", 5) == 0,
                      "WinINet chunked read got=%lu (expected 75)", (unsigned long)got);
                InternetCloseHandle(hr);
            }
            /* Case D (Finding #7): cancel mid-read after partial buffered bytes must fail with OPERATION_CANCELLED */
            hr = HttpOpenRequestA(hc, "GET", "/stall", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
            if (hr) {
                CHECK(HttpSendRequestA(hr, NULL, 0, NULL, 0), "HttpSendRequestA /stall");
                DWORD avail = 0;
                CHECK(InternetQueryDataAvailable(hr, &avail, 0, 0) && avail == 10, "/stall avail=%lu", (unsigned long)avail);
                CancelCtx cctx = { hr };
                HANDLE cth = CreateThread(NULL, 0, cancel_inet_thread, &cctx, 0, NULL);
                char buf[64];
                DWORD got = 0xdeadbeef;
                SetLastError(0);
                BOOL ok = InternetReadFile(hr, buf, 50, &got);
                DWORD le = GetLastError();
                WaitForSingleObject(cth, 5000);
                CloseHandle(cth);
                CHECK(!ok && le == ERROR_INTERNET_OPERATION_CANCELLED,
                      "cancel mid-read ok=%d le=%lu (expected 0, 12017)", (int)ok, (unsigned long)le);
            }
            InternetCloseHandle(hc);
        }
        InternetCloseHandle(hi);
    }
}

/* ---- Part 3: CLSID_HttpProtocol / CLSID_HttpSProtocol direct Start/Read/Abort/Terminate ---- */
typedef struct {
    IInternetProtocolSink sink_iface;
    IServiceProvider sp_iface;
    IHttpNegotiate neg_iface;
    IInternetBindInfo bi_iface;
    IStream stm_iface;
    IInternetProtocol *proto;
    DWORD main_tid;
    DWORD bindf;
    DWORD bind_opts;
    DWORD post_tymed; /* 0, TYMED_HGLOBAL, TYMED_ISTREAM */
    BOOL stm_read_done;
    HANDLE ev_done;
    int cnt_directbind, cnt_sending, cnt_rawmime, cnt_mime, cnt_cachefile, cnt_acceptranges;
    int cnt_redirecting, cnt_begin_tx, cnt_on_response, cnt_post_cookie, cnt_stm_seek, cnt_stm_read;
    int cnt_switch, cnt_report_data, cnt_report_result;
    DWORD last_bscf;
    HRESULT last_hr;
    WCHAR last_result_str[256];
    WCHAR cache_file_path[260];
    BOOL checked_http_info;
    BOOL defer_switch;
    BOOL release_on_sending;
    PROTOCOLDATA pending_pd;
    HANDLE ev_switch_ready;
} ProtoHarness;

static ProtoHarness *from_sink(IInternetProtocolSink *p) { return (ProtoHarness *)((char *)p - offsetof(ProtoHarness, sink_iface)); }
static ProtoHarness *from_sp(IServiceProvider *p) { return (ProtoHarness *)((char *)p - offsetof(ProtoHarness, sp_iface)); }
static ProtoHarness *from_neg(IHttpNegotiate *p) { return (ProtoHarness *)((char *)p - offsetof(ProtoHarness, neg_iface)); }
static ProtoHarness *from_bi(IInternetBindInfo *p) { return (ProtoHarness *)((char *)p - offsetof(ProtoHarness, bi_iface)); }
static ProtoHarness *from_stm(IStream *p) { return (ProtoHarness *)((char *)p - offsetof(ProtoHarness, stm_iface)); }

static HRESULT WINAPI H_Sink_QI(IInternetProtocolSink *iface, REFIID riid, void **ppv)
{
    ProtoHarness *h = from_sink(iface);
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolSink)) { *ppv = iface; return S_OK; }
    if (IsEqualIID(riid, &IID_IServiceProvider)) { *ppv = &h->sp_iface; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI H_AddRef(void *p) { (void)p; return 2; }
static ULONG WINAPI H_Release(void *p) { (void)p; return 1; }

static HRESULT WINAPI H_Sink_Switch(IInternetProtocolSink *iface, PROTOCOLDATA *pd)
{
    ProtoHarness *h = from_sink(iface);
    h->cnt_switch++;
    if (h->defer_switch) {
        h->pending_pd = *pd;
        SetEvent(h->ev_switch_ready);
        return S_OK;
    }
    if (h->proto) IInternetProtocol_Continue(h->proto, pd);
    SetEvent(h->ev_done);
    return S_OK;
}
static HRESULT WINAPI H_Sink_ReportProgress(IInternetProtocolSink *iface, ULONG code, LPCWSTR text)
{
    ProtoHarness *h = from_sink(iface);
    switch (code) {
    case BINDSTATUS_DIRECTBIND: h->cnt_directbind++; break;
    case BINDSTATUS_SENDINGREQUEST:
        h->cnt_sending++;
        if (h->release_on_sending && h->proto) {
            IInternetProtocol *p = h->proto;
            h->proto = NULL;
            IInternetProtocol_Release(p);
            SetEvent(h->ev_done);
        }
        break;
    case BINDSTATUS_RAWMIMETYPE: h->cnt_rawmime++; break;
    case BINDSTATUS_MIMETYPEAVAILABLE: h->cnt_mime++; break;
    case BINDSTATUS_CACHEFILENAMEAVAILABLE:
        if (text && *text) {
            h->cnt_cachefile++;
            wcsncpy(h->cache_file_path, text, 259);
        }
        break;
    case BINDSTATUS_ACCEPTRANGES: h->cnt_acceptranges++; break;
    case BINDSTATUS_REDIRECTING: h->cnt_redirecting++; break;
    default: break;
    }
    return S_OK;
}
static HRESULT WINAPI H_Sink_ReportData(IInternetProtocolSink *iface, DWORD bscf, ULONG prog, ULONG maxp)
{
    ProtoHarness *h = from_sink(iface);
    (void)prog; (void)maxp;
    h->cnt_report_data++;
    h->last_bscf = bscf;
    if ((bscf & BSCF_FIRSTDATANOTIFICATION) && !h->checked_http_info && h->proto) {
        h->checked_http_info = TRUE;
        IWinInetHttpInfo *hi = NULL;
        HRESULT hr = IInternetProtocol_QueryInterface(h->proto, &IID_IWinInetHttpInfo, (void **)&hi);
        CHECK(hr == S_OK && hi != NULL, "QI IWinInetHttpInfo hr=0x%08lx", (unsigned long)hr);
        if (hi) {
            char qbuf[128];
            DWORD qsz = sizeof(qbuf);
            strcpy(qbuf, "connection");
            hr = IWinInetHttpInfo_QueryInfo(hi, HTTP_QUERY_CUSTOM, qbuf, &qsz, NULL, NULL);
            CHECK(hr == S_OK && strcmp(qbuf, "Keep-Alive") == 0 && qsz == 10,
                  "QueryInfo(connection) hr=0x%08lx buf='%s' sz=%lu", (unsigned long)hr, qbuf, (unsigned long)qsz);
            qsz = sizeof(qbuf);
            memcpy(qbuf, L"connection", sizeof(L"connection"));
            CHECK(IWinInetHttpInfo_QueryInfo(hi, HTTP_QUERY_CUSTOM, qbuf, &qsz, NULL, NULL) == S_FALSE,
                  "QueryInfo(wide connection) must return S_FALSE");
            IWinInetHttpInfo_Release(hi);
        }
    }
    if (!(h->bindf & BINDF_FROMURLMON) && !(bscf & BSCF_LASTDATANOTIFICATION))
        SetEvent(h->ev_done);
    return S_OK;
}
static HRESULT WINAPI H_Sink_ReportResult(IInternetProtocolSink *iface, HRESULT hr, DWORD err, LPCWSTR res)
{
    ProtoHarness *h = from_sink(iface);
    (void)err;
    h->cnt_report_result++;
    h->last_hr = hr;
    h->last_result_str[0] = 0;
    if (res) wcsncpy(h->last_result_str, res, 255);
    return S_OK;
}
static IInternetProtocolSinkVtbl kSinkVtbl = {
    H_Sink_QI, (ULONG (WINAPI *)(IInternetProtocolSink *))H_AddRef, (ULONG (WINAPI *)(IInternetProtocolSink *))H_Release,
    H_Sink_Switch, H_Sink_ReportProgress, H_Sink_ReportData, H_Sink_ReportResult
};

static HRESULT WINAPI H_SP_QI(IServiceProvider *iface, REFIID riid, void **ppv) { return H_Sink_QI(&from_sp(iface)->sink_iface, riid, ppv); }
static HRESULT WINAPI H_SP_QueryService(IServiceProvider *iface, REFGUID svc, REFIID riid, void **ppv)
{
    ProtoHarness *h = from_sp(iface);
    if (IsEqualIID(svc, &IID_IHttpNegotiate) && IsEqualIID(riid, &IID_IHttpNegotiate)) {
        *ppv = &h->neg_iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static IServiceProviderVtbl kSpVtbl = {
    H_SP_QI, (ULONG (WINAPI *)(IServiceProvider *))H_AddRef, (ULONG (WINAPI *)(IServiceProvider *))H_Release, H_SP_QueryService
};

static HRESULT WINAPI H_Neg_QI(IHttpNegotiate *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IHttpNegotiate)) { *ppv = iface; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI H_Neg_BeginTx(IHttpNegotiate *iface, LPCWSTR url, LPCWSTR hdrs, DWORD res, LPWSTR *addl)
{
    ProtoHarness *h = from_neg(iface);
    (void)url; (void)hdrs; (void)res;
    h->cnt_begin_tx++;
    if (addl && h->post_tymed) {
        static const WCHAR kCt[] = L"Content-Type: application/x-www-form-urlencoded\r\n";
        *addl = (LPWSTR)CoTaskMemAlloc(sizeof(kCt));
        if (*addl) memcpy(*addl, kCt, sizeof(kCt));
    }
    return S_OK;
}
static HRESULT WINAPI H_Neg_OnResponse(IHttpNegotiate *iface, DWORD code, LPCWSTR resp_hdrs, LPCWSTR req_hdrs, LPWSTR *addl)
{
    ProtoHarness *h = from_neg(iface);
    (void)req_hdrs; (void)addl;
    CHECK(code == 200 && resp_hdrs != NULL, "OnResponse code=%lu", (unsigned long)code);
    h->cnt_on_response++;
    return S_OK;
}
static IHttpNegotiateVtbl kNegVtbl = {
    H_Neg_QI, (ULONG (WINAPI *)(IHttpNegotiate *))H_AddRef, (ULONG (WINAPI *)(IHttpNegotiate *))H_Release,
    H_Neg_BeginTx, H_Neg_OnResponse
};

static HRESULT WINAPI H_BI_QI(IInternetBindInfo *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetBindInfo)) { *ppv = iface; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI H_BI_GetBindInfo(IInternetBindInfo *iface, DWORD *grf, BINDINFO *bi)
{
    ProtoHarness *h = from_bi(iface);
    *grf = h->bindf;
    DWORD cb = bi->cbSize;
    memset(bi, 0, cb);
    bi->cbSize = cb;
    bi->dwOptions = h->bind_opts;
    if (h->post_tymed) {
        bi->dwBindVerb = BINDVERB_POST;
        bi->cbstgmedData = 9;
        bi->stgmedData.tymed = h->post_tymed;
        if (h->post_tymed == TYMED_HGLOBAL) {
            HGLOBAL hg = GlobalAlloc(GPTR, 10);
            memcpy(hg, "mode=Test", 10);
            bi->stgmedData.hGlobal = hg;
        } else {
            bi->stgmedData.pstm = &h->stm_iface;
        }
    }
    return S_OK;
}
static HRESULT WINAPI H_BI_GetBindString(IInternetBindInfo *iface, ULONG type, LPOLESTR *strs, ULONG cel, ULONG *fetched)
{
    ProtoHarness *h = from_bi(iface);
    if (type == BINDSTRING_POST_COOKIE) {
        CHECK(cel == 1 && *fetched == 0, "POST_COOKIE cel=%lu fetched=%lu", (unsigned long)cel, (unsigned long)*fetched);
        h->cnt_post_cookie++;
        return S_OK;
    }
    if (type == BINDSTRING_ACCEPT_MIMES) {
        CHECK(cel == 256 && *fetched == 256, "ACCEPT_MIMES cel=%lu fetched=%lu", (unsigned long)cel, (unsigned long)*fetched);
        *fetched = 1;
        *strs = (LPOLESTR)CoTaskMemAlloc(sizeof(L"*/*"));
        memcpy(*strs, L"*/*", sizeof(L"*/*"));
        return S_OK;
    }
    if (type == BINDSTRING_USER_AGENT) {
        *fetched = 1;
        *strs = (LPOLESTR)CoTaskMemAlloc(sizeof(L"WaveBP"));
        memcpy(*strs, L"WaveBP", sizeof(L"WaveBP"));
        return S_OK;
    }
    return E_NOTIMPL;
}
static IInternetBindInfoVtbl kBiVtbl = {
    H_BI_QI, (ULONG (WINAPI *)(IInternetBindInfo *))H_AddRef, (ULONG (WINAPI *)(IInternetBindInfo *))H_Release,
    H_BI_GetBindInfo, H_BI_GetBindString
};

static HRESULT WINAPI H_Stm_QI(IStream *iface, REFIID riid, void **ppv) { (void)iface; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI H_Stm_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    ProtoHarness *h = from_stm(iface);
    h->cnt_stm_read++;
    if (!h->defer_switch)
        CHECK(GetCurrentThreadId() != h->main_tid, "IStream::Read must run on worker thread");
    CHECK(cb == 0x20000, "IStream::Read cb=0x%lx (expected 0x20000)", (unsigned long)cb);
    if (h->stm_read_done) { *pcbRead = 0; return S_FALSE; }
    memcpy(pv, "mode=Test", 9);
    *pcbRead = 9;
    h->stm_read_done = TRUE;
    return S_OK;
}
static HRESULT WINAPI H_Stm_Write(IStream *i, const void *p, ULONG c, ULONG *w) { (void)i; (void)p; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Seek(IStream *iface, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *np)
{
    ProtoHarness *h = from_stm(iface);
    (void)move; (void)org; (void)np;
    h->cnt_stm_seek++;
    return S_OK;
}
static HRESULT WINAPI H_Stm_SetSize(IStream *i, ULARGE_INTEGER s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_CopyTo(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Commit(IStream *i, DWORD f) { (void)i; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Stat(IStream *i, STATSTG *s, DWORD f) { (void)i; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI H_Stm_Clone(IStream *i, IStream **p) { (void)i; (void)p; return E_NOTIMPL; }
static IStreamVtbl kStmVtbl = {
    H_Stm_QI, (ULONG (WINAPI *)(IStream *))H_AddRef, (ULONG (WINAPI *)(IStream *))H_Release,
    H_Stm_Read, H_Stm_Write, H_Stm_Seek, H_Stm_SetSize, H_Stm_CopyTo, H_Stm_Commit,
    H_Stm_Revert, H_Stm_Lock, H_Stm_Unlock, H_Stm_Stat, H_Stm_Clone
};

static void init_harness(ProtoHarness *h, DWORD bindf, DWORD bind_opts, DWORD post_tymed)
{
    memset(h, 0, sizeof(*h));
    h->sink_iface.lpVtbl = &kSinkVtbl;
    h->sp_iface.lpVtbl = &kSpVtbl;
    h->neg_iface.lpVtbl = &kNegVtbl;
    h->bi_iface.lpVtbl = &kBiVtbl;
    h->stm_iface.lpVtbl = &kStmVtbl;
    h->main_tid = GetCurrentThreadId();
    h->bindf = bindf;
    h->bind_opts = bind_opts;
    h->post_tymed = post_tymed;
    h->ev_done = CreateEventA(NULL, FALSE, FALSE, NULL);
}

static size_t drain_protocol(ProtoHarness *h, char *out, size_t cap, BOOL do_abort)
{
    char tmp[3600];
    ULONG cb = 0;
    size_t total = 0;
    HRESULT hr = IInternetProtocol_Read(h->proto, tmp, 1, &cb);
    CHECK((hr == E_PENDING && cb == 0) || (hr == S_OK && cb == 1), "initial Read hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)cb);
    if (hr == S_OK && cb == 1) {
        if (out && total < cap) out[total] = tmp[0];
        total += 1;
    }
    CHECK(WaitForSingleObject(h->ev_done, 10000) == WAIT_OBJECT_0, "wait #1 ev_done");

    for (int it = 0; it < 64; it++) {
        cb = 0;
        hr = IInternetProtocol_Read(h->proto, tmp, sizeof(tmp), &cb);
        if (hr == E_PENDING) {
            CHECK(WaitForSingleObject(h->ev_done, 10000) == WAIT_OBJECT_0, "wait loop ev_done");
            if (do_abort) {
                CHECK(IInternetProtocol_Abort(h->proto, E_ABORT, 0) == S_OK, "Abort #1 -> S_OK");
                CHECK(IInternetProtocol_Abort(h->proto, E_ABORT, 0) == (HRESULT)0x800C0200L, "Abort #2 -> INET_E_RESULT_DISPATCHED");
                return total;
            }
            continue;
        }
        if (cb > 0 && out) {
            size_t copy = (total + cb <= cap) ? cb : (total < cap ? cap - total : 0);
            if (copy) memcpy(out + total, tmp, copy);
        }
        total += cb;
        if (hr == S_FALSE || cb == 0) {
            CHECK(hr == S_FALSE, "final Read hr=0x%08lx (expected S_FALSE)", (unsigned long)hr);
            break;
        }
    }
    return total;
}

static void test_http_protocol(int port)
{
    WCHAR url[128];

    /* Early abort on HttpProtocol and HttpSProtocol */
    for (int k = 0; k < 2; k++) {
        IInternetProtocol *p = NULL;
        CHECK(CoCreateInstance(k == 0 ? &CLSID_HttpProtocol : &CLSID_HttpSProtocol, NULL, CLSCTX_INPROC_SERVER,
                               &IID_IInternetProtocol, (void **)&p) == S_OK && p != NULL, "CoCreateInstance early abort %d", k);
        if (p) {
            CHECK(IInternetProtocol_Abort(p, E_ABORT, 0) == S_OK, "early Abort #1");
            CHECK(IInternetProtocol_Abort(p, E_FAIL, 0) == S_OK, "early Abort #2");
            CHECK(IInternetProtocol_Release(p) == 0, "early Release == 0");
        }
    }

    /* Case 1: !BINDF_FROMURLMON (/data, 7400 bytes, DIRECTBIND + RAWMIMETYPE + IWinInetHttpInfo) */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA, 0, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create #1");
        swprintf(url, 128, L"http://127.0.0.1:%d/data", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start #1");
        size_t got = drain_protocol(&h, NULL, 0, FALSE);
        CHECK(got == 7400, "case 1 got=%lu (expected 7400)", (unsigned long)got);
        CHECK(h.cnt_directbind == 1 && h.cnt_rawmime == 1 && h.cnt_begin_tx == 1 && h.cnt_on_response == 1 && h.cnt_report_result == 1,
              "case 1 counts db=%d rm=%d bt=%d or=%d rr=%d", h.cnt_directbind, h.cnt_rawmime, h.cnt_begin_tx, h.cnt_on_response, h.cnt_report_result);
        CHECK(h.last_hr == S_OK, "case 1 last_hr=0x%08lx", (unsigned long)h.last_hr);
        CHECK(IInternetProtocol_Abort(h.proto, E_ABORT, 0) == (HRESULT)0x800C0200L, "Abort post-EOF -> INET_E_RESULT_DISPATCHED");
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK, "Terminate #1");
        CHECK(IInternetProtocol_Abort(h.proto, E_ABORT, 0) == S_OK, "Abort post-Terminate -> S_OK");
        CHECK(IInternetProtocol_Release(h.proto) == 0, "Release #1 == 0");
        CloseHandle(h.ev_done);
    }

    /* Case 2: BINDF_FROMURLMON | BINDF_NEEDFILE + StartEx via IUri + Finding #3/#4/#5 */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON | BINDF_NEEDFILE, 0, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create #2");
        /* Finding #3: unprobed Continue(NULL / bad ptr) -> E_POINTER */
        CHECK(IInternetProtocol_Continue(h.proto, NULL) == E_POINTER, "Continue(NULL) -> E_POINTER");
        CHECK(IInternetProtocol_Continue(h.proto, (PROTOCOLDATA *)(uintptr_t)0x1) == E_POINTER, "Continue(0x1) -> E_POINTER");

        IInternetProtocolEx *pex = NULL;
        IUri *uri = NULL;
        swprintf(url, 128, L"http://127.0.0.1:%d/data", port);
        CHECK(IInternetProtocol_QueryInterface(h.proto, &IID_IInternetProtocolEx, (void **)&pex) == S_OK, "QI ProtocolEx");
        CHECK(CreateUri(url, 0, 0, &uri) == S_OK && uri != NULL, "CreateUri");
        CHECK(IInternetProtocolEx_StartEx(pex, uri, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "StartEx #2");
        /* Wait for headers/first chunk, then test Finding #5: Read(pv, 0, &cb) while avail > 0 must NOT end download */
        CHECK(WaitForSingleObject(h.ev_done, 10000) == WAIT_OBJECT_0, "wait #2 headers");
        char zbuf[16];
        ULONG zcb = 0xdeadbeef;
        CHECK(IInternetProtocol_Read(h.proto, zbuf, 0, &zcb) == S_OK && zcb == 0 && h.cnt_report_result == 0,
              "Read(cb=0) while avail>0: cb=%lu rr=%d", (unsigned long)zcb, h.cnt_report_result);
        /* Drain all 7400 bytes */
        size_t got = 0;
        for (int it = 0; it < 64; it++) {
            char tmp[3600];
            ULONG cb = 0;
            HRESULT rhr = IInternetProtocol_Read(h.proto, tmp, sizeof(tmp), &cb);
            if (rhr == E_PENDING) {
                CHECK(WaitForSingleObject(h.ev_done, 10000) == WAIT_OBJECT_0, "wait #2 chunk");
                continue;
            }
            got += cb;
            if (rhr == S_FALSE || cb == 0) { CHECK(rhr == S_FALSE, "case 2 final Read"); break; }
        }
        CHECK(got == 7400 && h.cnt_mime == 1 && h.cnt_cachefile == 1 && h.cnt_switch >= 2 && h.cnt_report_result == 1,
              "case 2 got=%lu mime=%d cf=%d sw=%d rr=%d", (unsigned long)got, h.cnt_mime, h.cnt_cachefile, h.cnt_switch, h.cnt_report_result);
        /* Finding #4: BINDF_NEEDFILE cache file must contain ALL 7400 bytes, not truncated at 2048 */
        HANDLE hcf = CreateFileW(h.cache_file_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hcf != INVALID_HANDLE_VALUE, "open BINDF_NEEDFILE cache '%ls'", h.cache_file_path);
        if (hcf != INVALID_HANDLE_VALUE) {
            DWORD fsz = GetFileSize(hcf, NULL);
            CHECK(fsz == 7400, "BINDF_NEEDFILE cache size=%lu (expected 7400)", (unsigned long)fsz);
            CloseHandle(hcf);
        }
        IUri_Release(uri);
        IInternetProtocolEx_Release(pex);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK, "Terminate #2");
        /* Finding #5: Read after Terminate returns S_FALSE and 0 bytes */
        zcb = 99;
        CHECK(IInternetProtocol_Read(h.proto, zbuf, sizeof(zbuf), &zcb) == S_FALSE && zcb == 0,
              "Read post-Terminate cb=%lu", (unsigned long)zcb);
        CHECK(IInternetProtocol_Release(h.proto) == 0, "Release #2 == 0");
        CloseHandle(h.ev_done);
    }

    /* Case 3: POST with TYMED_HGLOBAL and TYMED_ISTREAM */
    for (int t = 0; t < 2; t++) {
        ProtoHarness h;
        DWORD tym = (t == 0) ? TYMED_HGLOBAL : TYMED_ISTREAM;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON, 0, tym);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create POST %d", t);
        swprintf(url, 128, L"http://127.0.0.1:%d/post", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start POST %d", t);
        CHECK(h.cnt_post_cookie == 1, "POST %d POST_COOKIE count=%d", t, h.cnt_post_cookie);
        if (tym == TYMED_ISTREAM) CHECK(h.cnt_stm_seek == 1, "POST IStream Seek count=%d", h.cnt_stm_seek);
        char body[64] = { 0 };
        size_t got = drain_protocol(&h, body, sizeof(body) - 1, FALSE);
        CHECK(got == 13 && strcmp(body, "mode => Test\n") == 0, "POST %d body='%s' (%lu)", t, body, (unsigned long)got);
        if (tym == TYMED_ISTREAM) CHECK(h.cnt_stm_read >= 1, "POST IStream Read count=%d", h.cnt_stm_read);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK, "Terminate POST %d", t);
        CHECK(IInternetProtocol_Release(h.proto) == 0, "Release POST %d == 0", t);
        CloseHandle(h.ev_done);
    }

    /* Case 4: Redirect auto-follow vs BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON, 0, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create redir #1");
        swprintf(url, 128, L"http://127.0.0.1:%d/redir", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start redir #1");
        char body[64] = { 0 };
        size_t got = drain_protocol(&h, body, sizeof(body) - 1, FALSE);
        CHECK(got > 0 && strstr(body, "Hello-BP!") != NULL && h.cnt_redirecting == 1 && h.last_hr == S_OK,
              "auto-redirect got=%lu redir=%d hr=0x%08lx", (unsigned long)got, h.cnt_redirecting, (unsigned long)h.last_hr);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK && IInternetProtocol_Release(h.proto) == 0, "cleanup redir #1");
        CloseHandle(h.ev_done);
    }
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON,
                     BINDINFO_OPTIONS_DISABLEAUTOREDIRECTS, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create redir #2");
        swprintf(url, 128, L"http://127.0.0.1:%d/redir", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start redir #2");
        size_t got = drain_protocol(&h, NULL, 0, FALSE);
        CHECK(got == 0 && h.last_hr == (HRESULT)0x800C0014L /* INET_E_REDIRECT_FAILED */ &&
              wcsstr(h.last_result_str, L"/hello") != NULL,
              "disable-redir got=%lu hr=0x%08lx str='%ls'", (unsigned long)got, (unsigned long)h.last_hr, h.last_result_str);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK && IInternetProtocol_Release(h.proto) == 0, "cleanup redir #2");
        CloseHandle(h.ev_done);
    }

    /* Case 5: Empty file (/empty) */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON, 0, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create empty");
        swprintf(url, 128, L"http://127.0.0.1:%d/empty", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start empty");
        size_t got = drain_protocol(&h, NULL, 0, FALSE);
        CHECK(got == 0 && h.cnt_acceptranges == 1 && h.last_bscf == (BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION) &&
              h.cnt_report_result == 1 && h.last_hr == S_OK,
              "empty got=%lu ar=%d bscf=0x%lx rr=%d", (unsigned long)got, h.cnt_acceptranges, (unsigned long)h.last_bscf, h.cnt_report_result);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK && IInternetProtocol_Release(h.proto) == 0, "cleanup empty");
        CloseHandle(h.ev_done);
    }

    /* Case 6: Mid-download Abort + Finding #5 (Read after Abort must return S_FALSE, no stale bytes) */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON, 0, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create abort");
        swprintf(url, 128, L"http://127.0.0.1:%d/data", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start abort");
        drain_protocol(&h, NULL, 0, TRUE);
        CHECK(h.cnt_report_result == 1 && h.last_hr == E_ABORT, "abort rr=%d hr=0x%08lx", h.cnt_report_result, (unsigned long)h.last_hr);
        char sbuf[16];
        ULONG scb = 99;
        CHECK(IInternetProtocol_Read(h.proto, sbuf, sizeof(sbuf), &scb) == S_FALSE && scb == 0,
              "Read post-Abort cb=%lu", (unsigned long)scb);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK && IInternetProtocol_Release(h.proto) == 0, "cleanup abort");
        CloseHandle(h.ev_done);
    }

    /* Case 7 (Finding #6): Async Switch(HSTATE_SEND_STREAM) — Switch returns S_OK without calling Continue; main thread calls Continue later */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON, 0, TYMED_ISTREAM);
        h.defer_switch = TRUE;
        h.ev_switch_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create async post");
        swprintf(url, 128, L"http://127.0.0.1:%d/post", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start async post");
        /* 1st Switch: HSTATE_SEND_STREAM — delay 30ms before calling Continue to prove worker waits for post_body_ */
        CHECK(WaitForSingleObject(h.ev_switch_ready, 10000) == WAIT_OBJECT_0, "wait async Switch #1");
        Sleep(30);
        PROTOCOLDATA pd1 = h.pending_pd;
        CHECK(IInternetProtocol_Continue(h.proto, &pd1) == S_OK, "Continue async Switch #1");
        /* 2nd Switch: HSTATE_HEADERS */
        CHECK(WaitForSingleObject(h.ev_switch_ready, 10000) == WAIT_OBJECT_0, "wait async Switch #2");
        PROTOCOLDATA pd2 = h.pending_pd;
        CHECK(IInternetProtocol_Continue(h.proto, &pd2) == S_OK, "Continue async Switch #2");
        char body[64] = { 0 };
        ULONG cb = 0;
        CHECK(IInternetProtocol_Read(h.proto, body, sizeof(body) - 1, &cb) == S_OK && cb == 13 && strcmp(body, "mode => Test\n") == 0,
              "async Switch POST body='%s' cb=%lu", body, (unsigned long)cb);
        CHECK(IInternetProtocol_Read(h.proto, body, sizeof(body) - 1, &cb) == S_FALSE && cb == 0, "async Switch POST EOF");
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK && IInternetProtocol_Release(h.proto) == 0, "cleanup async post");
        CloseHandle(h.ev_switch_ready);
        CloseHandle(h.ev_done);
    }

    /* Case 8 (Finding #9): URL #fragment must be stripped before sending HTTP request path */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA | BINDF_FROMURLMON, 0, 0);
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create frag");
        swprintf(url, 128, L"http://127.0.0.1:%d/hello#section-ignored", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start frag");
        char body[64] = { 0 };
        size_t got = drain_protocol(&h, body, sizeof(body) - 1, FALSE);
        CHECK(got > 0 && strstr(body, "Hello-BP!") != NULL, "fragment stripped body='%s'", body);
        CHECK(IInternetProtocol_Terminate(h.proto, 0) == S_OK && IInternetProtocol_Release(h.proto) == 0, "cleanup frag");
        CloseHandle(h.ev_done);
    }

    /* Case 9 (Finding #1): Releasing last caller ref inside worker callback must NOT UAF */
    {
        ProtoHarness h;
        init_harness(&h, BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE | BINDF_PULLDATA, 0, 0);
        h.release_on_sending = TRUE;
        CHECK(CoCreateInstance(&CLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&h.proto) == S_OK, "create self-rel");
        swprintf(url, 128, L"http://127.0.0.1:%d/hello", port);
        CHECK(IInternetProtocol_Start(h.proto, url, &h.sink_iface, &h.bi_iface, 0, 0) == S_OK, "Start self-rel");
        CHECK(WaitForSingleObject(h.ev_done, 10000) == WAIT_OBJECT_0, "wait self-rel callback");
        Sleep(100); /* allow worker to finish and release its own ref cleanly */
        CHECK(h.cnt_sending == 1, "self-rel sending=%d", h.cnt_sending);
        CloseHandle(h.ev_done);
    }
}

int main(void)
{
    CoInitialize(NULL);
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    int alen = sizeof(addr);
    CHECK(getsockname(ls, (struct sockaddr *)&addr, &alen) == 0, "getsockname");
    CHECK(listen(ls, 16) == 0, "listen");

    MockServer srv = { ls, ntohs(addr.sin_port), 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, mock_server_thread, &srv, 0, NULL);
    WaitForSingleObject(srv.ready_ev, 5000);

    test_winhttprequest_invoke_and_methods(srv.port);
    test_chunked_buffering(srv.port);
    test_http_protocol(srv.port);

    InterlockedExchange(&srv.stop, 1);
    closesocket(ls);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(srv.ready_ev);
    WSACleanup();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_BP_HTTP_COM_1439 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_BP_HTTP_COM_1439 OK\n");
    return 0;
}
