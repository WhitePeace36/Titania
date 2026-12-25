/*
 * Regression test for Phase 2 Wave 2E (i386 Networking/Security/XML + msxml_http UAFs):
 *  1. WinHTTP WINHTTP_OPTION_CONNECTION_INFO (93) real <winhttp.h> pack(4) i386 (260B) / pack(8) x64 (264B) ABI.
 *  2. WinHTTP WinHttpGetProxySettingsResultEx / WinHttpFreeProxySettingsEx i386 44B / x64 72B exact non-overrun (guard-page adjacent).
 *  3. msxml_http.cpp (#339) worker unlock-after-free UAF: async send + immediate last-ref Release + message pump (normal + aborted).
 *  4. msxml_http.cpp (#355/#356) re-entrant Release UAF across guest onreadystatechange callbacks in sync send(), async deliver(),
 *     polled get_readyState(), and IServerXMLHTTPRequest2::waitForResponse(), with sink refcount leak check.
 *  5. msxml3 DOMDocument.3.0 loadXML + transformNode (libxml2 + libxslt) dual-arch sanity.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <initguid.h>
#include <ole2.h>
#include <ocidl.h>
#include <msxml6.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN64
_Static_assert(sizeof(WINHTTP_CONNECTION_INFO) == 264, "x64 WINHTTP_CONNECTION_INFO size");
_Static_assert(offsetof(WINHTTP_CONNECTION_INFO, LocalAddress) == 8, "x64 WINHTTP_CONNECTION_INFO LocalAddress");
_Static_assert(offsetof(WINHTTP_CONNECTION_INFO, RemoteAddress) == 136, "x64 WINHTTP_CONNECTION_INFO RemoteAddress");
#else
_Static_assert(sizeof(WINHTTP_CONNECTION_INFO) == 260, "i386 WINHTTP_CONNECTION_INFO size");
_Static_assert(offsetof(WINHTTP_CONNECTION_INFO, LocalAddress) == 4, "i386 WINHTTP_CONNECTION_INFO LocalAddress");
_Static_assert(offsetof(WINHTTP_CONNECTION_INFO, RemoteAddress) == 132, "i386 WINHTTP_CONNECTION_INFO RemoteAddress");
#endif

#if !defined(_WIN64)
#pragma pack(push, 4)
#endif
typedef struct {
    ULONGLONG ullGenerationId;
    ULONGLONG ullFlags;
    PWSTR pwszAutoconfigUrl;
    PWSTR pwszProxy;
    PWSTR pwszSecureProxy;
    DWORD cProxyBypassEntries;
    PWSTR *ppwszProxyBypassEntries;
    DWORD dwInterfaceIndex;
    PWSTR pwszConnectionName;
} TestProxySettingsEx;
#if !defined(_WIN64)
#pragma pack(pop)
#endif

#ifdef _WIN64
_Static_assert(sizeof(TestProxySettingsEx) == 72, "x64 WINHTTP_PROXY_SETTINGS_EX size");
#else
_Static_assert(sizeof(TestProxySettingsEx) == 44, "i386 WINHTTP_PROXY_SETTINGS_EX size");
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal in-process loopback HTTP/1.1 server ---- */
typedef struct {
    SOCKET ls;
    WORD port;
    volatile LONG stop;
    HANDLE thread;
} HttpSrv;

static DWORD WINAPI srv_main(void *arg)
{
    HttpSrv *s = (HttpSrv *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        int n = select(0, &rfds, NULL, NULL, &tv);
        if (n <= 0) continue;
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        char req[2048];
        int got = 0;
        while (got < (int)sizeof(req) - 1) {
            int r = recv(c, req + got, (int)sizeof(req) - 1 - got, 0);
            if (r <= 0) break;
            got += r;
            req[got] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        if (got > 0) {
            if (strstr(req, "GET /slow ")) Sleep(40);
            const char *resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                "X-Wave: 2E\r\n"
                "Content-Length: 5\r\n"
                "Connection: close\r\n"
                "\r\n"
                "hello";
            int total = (int)strlen(resp), sent = 0;
            while (sent < total) {
                int w = send(c, resp + sent, total - sent, 0);
                if (w <= 0) break;
                sent += w;
            }
        }
        closesocket(c);
    }
    return 0;
}

static int srv_start(HttpSrv *s)
{
    memset(s, 0, sizeof *s);
    s->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s->ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s->ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s->ls, 64) != 0) {
        closesocket(s->ls);
        return 0;
    }
    int sl = sizeof sa;
    if (getsockname(s->ls, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(s->ls);
        return 0;
    }
    s->port = ntohs(sa.sin_port);
    s->thread = CreateThread(NULL, 0, srv_main, s, 0, NULL);
    return s->thread != NULL;
}

static void srv_stop(HttpSrv *s)
{
    InterlockedExchange(&s->stop, 1);
    if (s->ls != INVALID_SOCKET) closesocket(s->ls);
    if (s->thread) {
        WaitForSingleObject(s->thread, 5000);
        CloseHandle(s->thread);
    }
}

/* ---- 1. WinHTTP WINHTTP_OPTION_CONNECTION_INFO i386 pack(4) / x64 pack(8) ABI ---- */
static void test_winhttp_conn_info(WORD port)
{
    HINTERNET ses = WinHttpOpen(L"p2-2e", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen failed (%lu)", (unsigned long)GetLastError());
    if (!ses) return;

    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", port, 0);
    CHECK(con != NULL, "WinHttpConnect failed (%lu)", (unsigned long)GetLastError());
    HINTERNET req = con ? WinHttpOpenRequest(con, L"GET", L"/ok", NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL, "WinHttpOpenRequest failed (%lu)", (unsigned long)GetLastError());

    if (req) {
        WINHTTP_CONNECTION_INFO info;
        DWORD sz = sizeof info;
        SetLastError(0);
        CHECK(!WinHttpQueryOption(req, WINHTTP_OPTION_CONNECTION_INFO, &info, &sz) &&
              GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE,
              "CONNECTION_INFO before send gle=%lu", (unsigned long)GetLastError());

        CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0),
              "WinHttpSendRequest failed (%lu)", (unsigned long)GetLastError());

        sz = 0;
        SetLastError(0);
        CHECK(!WinHttpQueryOption(req, WINHTTP_OPTION_CONNECTION_INFO, &info, &sz) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == sizeof(info),
              "CONNECTION_INFO size query gle=%lu sz=%lu want=%lu",
              (unsigned long)GetLastError(), (unsigned long)sz, (unsigned long)sizeof(info));

        memset(&info, 0, sizeof info);
        sz = sizeof info;
        CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_CONNECTION_INFO, &info, &sz) &&
              sz == sizeof(info) && info.cbSize == sizeof(info),
              "CONNECTION_INFO after send gle=%lu sz=%lu cbSize=%lu want=%lu",
              (unsigned long)GetLastError(), (unsigned long)sz, (unsigned long)info.cbSize, (unsigned long)sizeof(info));

        const struct sockaddr_in *rem = (const struct sockaddr_in *)&info.RemoteAddress;
        const struct sockaddr_in *loc = (const struct sockaddr_in *)&info.LocalAddress;
        CHECK(rem->sin_family == AF_INET && ntohs(rem->sin_port) == port && rem->sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "RemoteAddress fam=%u port=%u", (unsigned)rem->sin_family, (unsigned)ntohs(rem->sin_port));
        CHECK(loc->sin_family == AF_INET && ntohs(loc->sin_port) != 0 && loc->sin_addr.s_addr == htonl(INADDR_LOOPBACK),
              "LocalAddress fam=%u port=%u", (unsigned)loc->sin_family, (unsigned)ntohs(loc->sin_port));

        CHECK(WinHttpReceiveResponse(req, NULL), "WinHttpReceiveResponse failed (%lu)", (unsigned long)GetLastError());
        memset(&info, 0, sizeof info);
        sz = sizeof info;
        CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_CONNECTION_INFO, &info, &sz) &&
              info.cbSize == sizeof(info) && rem->sin_family == AF_INET && ntohs(rem->sin_port) == port,
              "CONNECTION_INFO after recv gle=%lu cbSize=%lu", (unsigned long)GetLastError(), (unsigned long)info.cbSize);

        WinHttpCloseHandle(req);
    }
    if (con) WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* ---- 2. WinHTTP WinHttpGetProxySettingsResultEx i386 44B / x64 72B guard-page non-overrun ---- */
static void test_winhttp_proxy_settings_ex_abi(void)
{
    typedef DWORD (WINAPI *pCreateRes)(HINTERNET, HINTERNET *);
    typedef DWORD (WINAPI *pGetEx)(HINTERNET, DWORD, const void *, DWORD_PTR);
    typedef DWORD (WINAPI *pGetResEx)(HINTERNET, TestProxySettingsEx *);
    typedef DWORD (WINAPI *pFreeEx)(DWORD, TestProxySettingsEx *);

    HMODULE hwh = LoadLibraryA("winhttp.dll");
    CHECK(hwh != NULL, "LoadLibrary(winhttp.dll)");
    if (!hwh) return;
    pCreateRes fn_cr = (pCreateRes)GetProcAddress(hwh, "WinHttpCreateProxyResolver");
    pGetEx fn_get = (pGetEx)GetProcAddress(hwh, "WinHttpGetProxySettingsEx");
    pGetResEx fn_res = (pGetResEx)GetProcAddress(hwh, "WinHttpGetProxySettingsResultEx");
    pFreeEx fn_free = (pFreeEx)GetProcAddress(hwh, "WinHttpFreeProxySettingsEx");
    CHECK(fn_cr && fn_get && fn_res && fn_free, "WinHttp*ProxySettingsEx exports missing");
    if (!fn_cr || !fn_get || !fn_res || !fn_free) { FreeLibrary(hwh); return; }

    HINTERNET ses = WinHttpOpen(L"p2-2e", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET res = NULL;
    /* synchronous session has no proxy resolver (Win11 26100, test_p2_i386_net_sec_1440:231) */
    CHECK(ses && fn_cr(ses, &res) == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE && !res, "WinHttpCreateProxyResolver sync");
    if (ses) WinHttpCloseHandle(ses);
    ses = WinHttpOpen(L"p2-2e", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    CHECK(ses && fn_cr(ses, &res) == 0 && res != NULL, "WinHttpCreateProxyResolver");
    if (res) {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        SIZE_T pg = si.dwPageSize;
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc guard test");
        if (mem) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(mem + pg, pg, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
            /* Place TestProxySettingsEx right against the PAGE_NOACCESS boundary:
             * any 4-byte overrun on i386 (48 vs 44) immediately fails probe or faults! */
            TestProxySettingsEx *out = (TestProxySettingsEx *)(mem + pg - sizeof(TestProxySettingsEx));
            CHECK(fn_get(res, 0, NULL, 0) == 0, "WinHttpGetProxySettingsEx");
            DWORD r1 = fn_res(res, out);
            CHECK(r1 == 0 && out->ullGenerationId >= 1, "WinHttpGetProxySettingsResultEx r=%lu gen=%llu",
                  (unsigned long)r1, (unsigned long long)out->ullGenerationId);
            DWORD r2 = fn_free(0, out);
            CHECK(r2 == 0 && out->ullGenerationId == 0, "WinHttpFreeProxySettingsEx r=%lu", (unsigned long)r2);
            /* Unaligned (+1 byte) guest out buffer round-trip (must use bounce buffer, zero UB) */
            BYTE ubuf[sizeof(TestProxySettingsEx) + 8];
            memset(ubuf, 0xA5, sizeof ubuf);
            TestProxySettingsEx *uout = (TestProxySettingsEx *)(ubuf + 1);
            DWORD ur1 = fn_res(res, uout);
            TestProxySettingsEx snap;
            memcpy(&snap, uout, sizeof snap);
            CHECK(ur1 == 0 && snap.ullGenerationId >= 1 && ubuf[0] == 0xA5 && ubuf[1 + sizeof(TestProxySettingsEx)] == 0xA5,
                  "WinHttpGetProxySettingsResultEx unaligned(+1) ur1=%lu gen=%llu", (unsigned long)ur1, (unsigned long long)snap.ullGenerationId);
            DWORD ur2 = fn_free(0, uout);
            memcpy(&snap, uout, sizeof snap);
            CHECK(ur2 == 0 && snap.ullGenerationId == 0 && ubuf[0] == 0xA5 && ubuf[1 + sizeof(TestProxySettingsEx)] == 0xA5,
                  "WinHttpFreeProxySettingsEx unaligned(+1) ur2=%lu", (unsigned long)ur2);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
        WinHttpCloseHandle(res);
    }
    if (ses) WinHttpCloseHandle(ses);
    FreeLibrary(hwh);
}

/* ---- 3 & 4. msxml_http.cpp UAFs (#339 worker unlock-after-free + #355/#356 re-entrant Release) ---- */
static const GUID clsid_xmlhttp60 = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID clsid_sxmlhttp60 = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID clsid_dom30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };

typedef struct {
    IDispatch iface;
    LONG refs;
    IXMLHTTPRequest *req;       /* external ref owned by test; released inside Invoke at release_at */
    LONG release_at;            /* readyState at which to Release(req) (-1: never) */
    int released;
    int calls;
    int got_complete;
    LONG last_state;
    LONG destroyed_flag;
} ReentSink;

static HRESULT WINAPI rs_qi(IDispatch *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) {
        ReentSink *s = (ReentSink *)d;
        InterlockedIncrement(&s->refs);
        *out = d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IDispatch *d) { return (ULONG)InterlockedIncrement(&((ReentSink *)d)->refs); }
static ULONG WINAPI rs_release(IDispatch *d)
{
    ReentSink *s = (ReentSink *)d;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) InterlockedExchange(&s->destroyed_flag, 1);
    return (ULONG)r;
}
static HRESULT WINAPI rs_tic(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI rs_ti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rs_ids(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI rs_invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a;
    ReentSink *s = (ReentSink *)d;
    s->calls++;
    LONG st = -1;
    if (s->req) {
        IXMLHTTPRequest_get_readyState(s->req, &st);
        s->last_state = st;
        if (st == 4) s->got_complete = 1;
        if (!s->released && s->release_at >= 0 && st >= s->release_at) {
            IXMLHTTPRequest *drop = s->req;
            s->req = NULL;
            s->released = 1;
            IXMLHTTPRequest_Release(drop);
        }
    } else {
        /* External ref already released: object stayed alive only via SelfPin / posted msg ref */
        if (s->last_state < 4) s->last_state++;
        if (s->last_state >= 4) s->got_complete = 1;
    }
    return S_OK;
}
static IDispatchVtbl g_rs_vtbl = { rs_qi, rs_addref, rs_release, rs_tic, rs_ti, rs_ids, rs_invoke };

static void sink_init(ReentSink *s, IXMLHTTPRequest *req, LONG release_at)
{
    memset(s, 0, sizeof *s);
    s->iface.lpVtbl = &g_rs_vtbl;
    s->refs = 1;
    s->req = req;
    s->release_at = release_at;
}

static void pump_ms(DWORD ms)
{
    DWORD t0 = GetTickCount();
    MSG msg;
    while (GetTickCount() - t0 < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(2);
    }
}

static void pump_until_flag(volatile LONG *flag, DWORD ms)
{
    DWORD t0 = GetTickCount();
    MSG msg;
    while (!InterlockedCompareExchange(flag, 0, 0) && GetTickCount() - t0 < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(2);
    }
}

static void test_msxml_http_uafs(WORD port)
{
    WCHAR url_ok[128], url_slow[128];
    swprintf(url_ok, 128, L"http://127.0.0.1:%u/ok", (unsigned)port);
    swprintf(url_slow, 128, L"http://127.0.0.1:%u/slow", (unsigned)port);

    BSTR mget = SysAllocString(L"GET");
    BSTR uok = SysAllocString(url_ok);
    BSTR uslow = SysAllocString(url_slow);
    VARIANT vtrue, vfalse, vempty;
    VariantInit(&vtrue); vtrue.vt = VT_BOOL; vtrue.boolVal = VARIANT_TRUE;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vempty);

    /* 3a. Normal async request verifying snapshot_headers + body + status */
    {
        IXMLHTTPRequest *req = NULL;
        HRESULT hr = CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req);
        CHECK(hr == S_OK && req != NULL, "CoCreateInstance XMLHTTP60 hr=0x%lx", (unsigned long)hr);
        if (req) {
            ReentSink sk;
            sink_init(&sk, req, -1);
            CHECK(IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface) == S_OK, "put_onreadystatechange");
            CHECK(IXMLHTTPRequest_open(req, mget, uok, vtrue, vempty, vempty) == S_OK, "async open");
            CHECK(IXMLHTTPRequest_send(req, vempty) == S_OK, "async send");
            DWORD t0 = GetTickCount();
            while (!sk.got_complete && GetTickCount() - t0 < 5000) pump_ms(5);
            CHECK(sk.got_complete, "async request reached COMPLETE");
            LONG st = 0;
            CHECK(IXMLHTTPRequest_get_status(req, &st) == S_OK && st == 200, "async status=%ld", (long)st);
            BSTR hdr = NULL, hdr_nm = SysAllocString(L"X-Wave"), txt = NULL;
            CHECK(IXMLHTTPRequest_getResponseHeader(req, hdr_nm, &hdr) == S_OK && hdr && !wcscmp(hdr, L"2E"),
                  "async X-Wave header");
            CHECK(IXMLHTTPRequest_get_responseText(req, &txt) == S_OK && txt && !wcscmp(txt, L"hello"),
                  "async responseText");
            if (hdr) SysFreeString(hdr);
            if (txt) SysFreeString(txt);
            SysFreeString(hdr_nm);
            IXMLHTTPRequest_Release(req);
            pump_ms(20);
            /* Drop our own initial ref on sink; HttpRequest must have released its ref too */
            CHECK(rs_release(&sk.iface) == 0 && sk.destroyed_flag == 1, "sink refs leaked (%ld)", (long)sk.refs);
        }
    }

    /* 3b. #339 stress: async send + IMMEDIATE last-ref Release (worker owns sole ref, posts WM_XHR_STATE(1) off x->mu) */
    for (int i = 0; i < 32; i++) {
        IXMLHTTPRequest *req = NULL;
        HRESULT hr = CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req);
        if (hr != S_OK || !req) { CHECK(0, "stress iter %d CoCreateInstance", i); break; }
        ReentSink sk;
        sink_init(&sk, NULL, -1);
        CHECK(IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface) == S_OK, "stress put_onreadystatechange");
        CHECK(IXMLHTTPRequest_open(req, mget, uok, vtrue, vempty, vempty) == S_OK, "stress open");
        CHECK(IXMLHTTPRequest_send(req, vempty) == S_OK, "stress send");
        if (i % 4 == 3) CHECK(IXMLHTTPRequest_abort(req) == S_OK, "stress abort");
        /* Drop caller's last external reference IMMEDIATELY while worker is in flight! */
        IXMLHTTPRequest_Release(req);
        /* Drop our stack ref to sk; sk.destroyed_flag becomes 1 ONLY when HttpRequest is destroyed cleanly! */
        rs_release(&sk.iface);
        pump_until_flag(&sk.destroyed_flag, 3000);
        CHECK(sk.destroyed_flag == 1, "stress iter %d HttpRequest/sink destroyed cleanly (refs=%ld)", i, (long)sk.refs);
    }

    /* 4a. #355/#356: Sync send() — onreadystatechange releases last external ref at readyState 2 (LOADED) */
    {
        IXMLHTTPRequest *req = NULL;
        CHECK(CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req) == S_OK && req,
              "4a CoCreateInstance");
        if (req) {
            ReentSink sk;
            sink_init(&sk, req, 2);
            CHECK(IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface) == S_OK, "4a put_onreadystatechange");
            CHECK(IXMLHTTPRequest_open(req, mget, uok, vfalse, vempty, vempty) == S_OK, "4a open");
            /* send() MUST survive last-ref Release at readyState 2 via SelfPin and return S_OK */
            CHECK(IXMLHTTPRequest_send(req, vempty) == S_OK, "4a sync send with re-entrant Release");
            CHECK(sk.released == 1 && sk.calls >= 3, "4a callback released=%d calls=%d", sk.released, sk.calls);
            CHECK(rs_release(&sk.iface) == 0 && sk.destroyed_flag == 1, "4a sink cleaned up (refs=%ld)", (long)sk.refs);
        }
    }

    /* 4b. #355/#356: Async deliver() via message loop — onreadystatechange releases last external ref at readyState 2 */
    {
        IXMLHTTPRequest *req = NULL;
        CHECK(CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req) == S_OK && req,
              "4b CoCreateInstance");
        if (req) {
            ReentSink sk;
            sink_init(&sk, req, 2);
            CHECK(IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface) == S_OK, "4b put_onreadystatechange");
            CHECK(IXMLHTTPRequest_open(req, mget, uok, vtrue, vempty, vempty) == S_OK, "4b open");
            CHECK(IXMLHTTPRequest_send(req, vempty) == S_OK, "4b async send");
            rs_release(&sk.iface); /* hand sink lifetime to HttpRequest */
            pump_until_flag(&sk.destroyed_flag, 4000);
            CHECK(sk.released == 1 && sk.destroyed_flag == 1, "4b async deliver re-entrant Release (rel=%d dest=%ld)",
                  sk.released, (long)sk.destroyed_flag);
        }
    }

    /* 4c. #355/#356: Polled get_readyState() — deliver_if_polled() releases last external ref before ScopedLock(mu) */
    {
        IXMLHTTPRequest *req = NULL;
        CHECK(CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req) == S_OK && req,
              "4c CoCreateInstance");
        if (req) {
            ReentSink sk;
            sink_init(&sk, req, 2);
            CHECK(IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface) == S_OK, "4c put_onreadystatechange");
            CHECK(IXMLHTTPRequest_open(req, mget, uok, vtrue, vempty, vempty) == S_OK, "4c open");
            CHECK(IXMLHTTPRequest_send(req, vempty) == S_OK, "4c send");
            /* Do NOT pump messages — poll get_readyState() until worker queues LOADED/INTERACTIVE/COMPLETE */
            LONG st = 0;
            DWORD t0 = GetTickCount();
            while (!sk.released && GetTickCount() - t0 < 4000) {
                HRESULT r = IXMLHTTPRequest_get_readyState(req, &st);
                CHECK(r == S_OK, "4c get_readyState hr=0x%lx", (unsigned long)r);
                if (sk.released) break;
                Sleep(5);
            }
            CHECK(sk.released == 1 && st >= 2, "4c polled get_readyState re-entrant Release (rel=%d st=%ld)", sk.released, (long)st);
            rs_release(&sk.iface);
            pump_until_flag(&sk.destroyed_flag, 4000);
            CHECK(sk.destroyed_flag == 1, "4c sink cleaned up (refs=%ld)", (long)sk.refs);
        }
    }

    /* 4d. #355/#356: IServerXMLHTTPRequest2::waitForResponse() — deliver_if_polled() releases last external ref before ScopedLock(mu) */
    {
        IServerXMLHTTPRequest2 *sreq = NULL;
        CHECK(CoCreateInstance(&clsid_sxmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPRequest2, (void **)&sreq) == S_OK && sreq,
              "4d CoCreateInstance ServerXMLHTTP60");
        if (sreq) {
            ReentSink sk;
            sink_init(&sk, (IXMLHTTPRequest *)sreq, 2);
            CHECK(IServerXMLHTTPRequest2_put_onreadystatechange(sreq, &sk.iface) == S_OK, "4d put_onreadystatechange");
            CHECK(IServerXMLHTTPRequest2_open(sreq, mget, uslow, vtrue, vempty, vempty) == S_OK, "4d open");
            CHECK(IServerXMLHTTPRequest2_send(sreq, vempty) == S_OK, "4d send");
            VARIANT vto; VariantInit(&vto); vto.vt = VT_I4; vto.lVal = 5;
            VARIANT_BOOL ok = VARIANT_FALSE;
            /* waitForResponse waits on done_cv, then calls deliver_if_polled() which releases sreq, then re-locks mu! */
            HRESULT wr = IServerXMLHTTPRequest2_waitForResponse(sreq, vto, &ok);
            CHECK(wr == S_OK && ok == VARIANT_TRUE && sk.released == 1,
                  "4d waitForResponse re-entrant Release wr=0x%lx ok=%d rel=%d", (unsigned long)wr, (int)ok, sk.released);
            rs_release(&sk.iface);
            pump_until_flag(&sk.destroyed_flag, 4000);
            CHECK(sk.destroyed_flag == 1, "4d sink cleaned up (refs=%ld)", (long)sk.refs);
        }
    }

    /* 4e. Review #371 #2: IObjectWithSite::SetSite and put_onreadystatechange re-entrant Release UAF */
    {
        extern void test_msxml_setsite_and_put_sink_reent(void);
        test_msxml_setsite_and_put_sink_reent();
    }

    SysFreeString(mget);
    SysFreeString(uok);
    SysFreeString(uslow);
}

/* ---- 4e. IObjectWithSite::SetSite and put_onreadystatechange re-entrant Release SelfPin ---- */
static const GUID iid_iobjectwithsite_local = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };

typedef struct {
    IUnknown iface;
    LONG refs;
    IXMLHTTPRequest *req_to_drop;
    IObjectWithSite *ows_to_drop;
    int dropped;
    LONG destroyed;
} ReentSiteObj;

static HRESULT WINAPI rsite_qi(IUnknown *u, REFIID iid, void **out)
{
    ReentSiteObj *s = (ReentSiteObj *)u;
    *out = NULL;
    if (!s->dropped && s->req_to_drop) {
        /* Drop the caller's last external ref on HttpRequest mid-SetSite before owner->mu lock! */
        IXMLHTTPRequest *r = s->req_to_drop; s->req_to_drop = NULL;
        IObjectWithSite *o = s->ows_to_drop; s->ows_to_drop = NULL;
        s->dropped = 1;
        if (o) o->lpVtbl->Release(o);
        IXMLHTTPRequest_Release(r);
    }
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = u; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI rsite_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((ReentSiteObj *)u)->refs); }
static ULONG WINAPI rsite_release(IUnknown *u)
{
    ReentSiteObj *s = (ReentSiteObj *)u;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) InterlockedExchange(&s->destroyed, 1);
    return (ULONG)r;
}
static IUnknownVtbl g_rsite_vtbl = { rsite_qi, rsite_addref, rsite_release };

typedef struct {
    IDispatch iface;
    LONG refs;
    IXMLHTTPRequest *req_to_drop;
    int dropped;
    LONG destroyed;
} ReentAddRefSink;

static HRESULT WINAPI rad_qi(IDispatch *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) {
        InterlockedIncrement(&((ReentAddRefSink *)d)->refs);
        *out = d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rad_addref(IDispatch *d)
{
    ReentAddRefSink *s = (ReentAddRefSink *)d;
    ULONG nr = (ULONG)InterlockedIncrement(&s->refs);
    if (!s->dropped && s->req_to_drop) {
        /* Drop the caller's last external ref on HttpRequest inside put_onreadystatechange -> d->AddRef()! */
        IXMLHTTPRequest *r = s->req_to_drop;
        s->req_to_drop = NULL;
        s->dropped = 1;
        IXMLHTTPRequest_Release(r);
    }
    return nr;
}
static ULONG WINAPI rad_release(IDispatch *d)
{
    ReentAddRefSink *s = (ReentAddRefSink *)d;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) InterlockedExchange(&s->destroyed, 1);
    return (ULONG)r;
}
static HRESULT WINAPI rad_tic(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI rad_ti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rad_ids(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI rad_invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a)
{ (void)d; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a; return S_OK; }
static IDispatchVtbl g_rad_vtbl = { rad_qi, rad_addref, rad_release, rad_tic, rad_ti, rad_ids, rad_invoke };

void test_msxml_setsite_and_put_sink_reent(void)
{
    /* SetSite re-entrant Release: site QI drops last external ref on HttpRequest */
    {
        IXMLHTTPRequest *req = NULL;
        IObjectWithSite *ows = NULL;
        CHECK(CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req) == S_OK && req,
              "4e SetSite CoCreateInstance");
        if (req) {
            CHECK(IXMLHTTPRequest_QueryInterface(req, &iid_iobjectwithsite_local, (void **)&ows) == S_OK && ows,
                  "4e QI IObjectWithSite");
            if (ows) {
                ReentSiteObj site;
                memset(&site, 0, sizeof site);
                site.iface.lpVtbl = &g_rsite_vtbl;
                site.refs = 1;
                site.req_to_drop = req;
                site.ows_to_drop = ows;
                /* SetSite must survive last-ref drop inside site->QI via SelfPin(owner) and destroy HttpRequest on exit */
                HRESULT hr = ows->lpVtbl->SetSite(ows, &site.iface);
                CHECK(hr == S_OK && site.dropped == 1, "4e SetSite re-entrant Release hr=0x%lx dropped=%d", (unsigned long)hr, site.dropped);
                CHECK(rsite_release(&site.iface) == 0 && site.destroyed == 1, "4e site cleaned up (refs=%ld)", (long)site.refs);
            } else {
                IXMLHTTPRequest_Release(req);
            }
        }
    }
    /* put_onreadystatechange re-entrant Release: sink AddRef drops last external ref on HttpRequest */
    {
        IXMLHTTPRequest *req = NULL;
        CHECK(CoCreateInstance(&clsid_xmlhttp60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req) == S_OK && req,
              "4e put_onreadystatechange CoCreateInstance");
        if (req) {
            ReentAddRefSink sk;
            memset(&sk, 0, sizeof sk);
            sk.iface.lpVtbl = &g_rad_vtbl;
            sk.refs = 1;
            sk.req_to_drop = req;
            HRESULT hr = IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface);
            CHECK(hr == S_OK && sk.dropped == 1, "4e put_onreadystatechange re-entrant Release hr=0x%lx dropped=%d", (unsigned long)hr, sk.dropped);
            CHECK(rad_release(&sk.iface) == 0 && sk.destroyed == 1, "4e addref-sink cleaned up (refs=%ld)", (long)sk.refs);
        }
    }
}

/* ---- 5. msxml3 DOMDocument.3.0 loadXML + transformNode (deps/lib/{arch}/{libxml2,libxslt}) ---- */
static void test_msxml3_dom_xslt(void)
{
    IXMLDOMDocument2 *doc = NULL, *xsl = NULL;
    HRESULT hr1 = CoCreateInstance(&clsid_dom30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc);
    HRESULT hr2 = CoCreateInstance(&clsid_dom30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsl);
    CHECK(hr1 == S_OK && doc && hr2 == S_OK && xsl, "DOMDocument.3.0 create hr1=0x%lx hr2=0x%lx", (unsigned long)hr1, (unsigned long)hr2);
    if (doc && xsl) {
        VARIANT_BOOL ok1 = VARIANT_FALSE, ok2 = VARIANT_FALSE;
        BSTR bxml = SysAllocString(L"<root><v>ok</v></root>");
        BSTR bxsl = SysAllocString(
            L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
            L"<xsl:output method='text'/>"
            L"<xsl:template match='/'>[<xsl:value-of select='root/v'/>]</xsl:template>"
            L"</xsl:stylesheet>");
        CHECK(IXMLDOMDocument2_loadXML(doc, bxml, &ok1) == S_OK && ok1 == VARIANT_TRUE, "msxml3 loadXML");
        CHECK(IXMLDOMDocument2_loadXML(xsl, bxsl, &ok2) == S_OK && ok2 == VARIANT_TRUE, "msxml3 loadXML xsl");
        BSTR out = NULL;
        CHECK(IXMLDOMDocument2_transformNode(doc, (IXMLDOMNode *)xsl, &out) == S_OK && out && !wcscmp(out, L"[ok]"),
              "msxml3 transformNode got='%ls'", out ? out : L"(null)");
        if (out) SysFreeString(out);
        SysFreeString(bxml);
        SysFreeString(bxsl);
    }
    if (doc) IXMLDOMDocument2_Release(doc);
    if (xsl) IXMLDOMDocument2_Release(xsl);
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");

    HttpSrv srv;
    CHECK(srv_start(&srv), "start loopback HTTP server");
    if (srv.port) {
        test_winhttp_conn_info(srv.port);
        test_winhttp_proxy_settings_ex_abi();
        test_msxml_http_uafs(srv.port);
        srv_stop(&srv);
    }
    test_msxml3_dom_xslt();

    CoUninitialize();
    WSACleanup();
    if (g_fails) {
        printf("TEST_P2_I386_NET_SEC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P2_I386_NET_SEC_1440 OK\n");
    return 0;
}
