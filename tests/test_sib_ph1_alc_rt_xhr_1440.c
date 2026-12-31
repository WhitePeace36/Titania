/*
 * PerfHunt 1 Siblings Regression Test (w1440-sib-ph1-alc-rt-xhr):
 *   1. SIB-PH1-ALC-08 (src/mshtml_xhr.cpp, src/msxml_http.cpp, src/util/host_worker_pool.h):
 *      Async IXMLHTTPRequest and MSHTML IHTMLXMLHttpRequest bursts (sequential, concurrent,
 *      and mid-flight abort) served via the shared bounded-idle 128 KiB host reader pool.
 *   2. SIB-PH1-ALC-09 (src/rpcrt4_ext.cpp, src/rpc_rt.cpp):
 *      Async RPC bursts (Event, APC, IOCP, Callback + nested async RPC inside Callback),
 *      zero per-call Win32 thread spawn after warmup, and RpcAsyncCancelCall / RpcAsyncAbortCall.
 *   3. SIB-PH1-ALC-16 (src/dsound_fx.cpp, src/dmusic.cpp):
 *      DirectSound DMO ProcessInput/ProcessOutput burst (stack PinTok + UnwindUndo, partial
 *      output drain, error paths) and DirectMusic SMF note-on/note-off playback, repeat wrap,
 *      mid-note Stop, and natural finite completion (256-byte SoundingBits + reserved batch).
 *   4. SIB-PH1-LCK-08 (src/shobj.cpp):
 *      Concurrent named shared kernel object startup across 8 simultaneous threads.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcasync.h>
#include <rpcndr.h>
#include <tlhelp32.h>
#include <msxml6.h>
#include <mshtml.h>
#include <mmreg.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmerror.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int snapshot_tids(DWORD *out, int cap)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD pid = GetCurrentProcessId();
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    int n = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && n < cap)
                out[n++] = te.th32ThreadID;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return n;
}

static void pump_messages(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* ================================================================ Part 4: shobj concurrent startup */

typedef struct {
    HANDLE barrier;
    int idx;
    DWORD pid;
} ShobjCtx;

static DWORD WINAPI shobj_worker(void *arg)
{
    ShobjCtx *c = (ShobjCtx *)arg;
    WaitForSingleObject(c->barrier, 5000);
    WCHAR mname[96], ename[96], sname[96];
    swprintf(mname, 96, L"Local\\sib_ph1_shobj_m_%lu_%d", (unsigned long)c->pid, c->idx);
    swprintf(ename, 96, L"Local\\sib_ph1_shobj_e_%lu_%d", (unsigned long)c->pid, c->idx);
    swprintf(sname, 96, L"Local\\sib_ph1_shobj_s_%lu_%d", (unsigned long)c->pid, c->idx);

    HANDLE hm = CreateMutexW(NULL, FALSE, mname);
    HANDLE he = CreateEventW(NULL, TRUE, FALSE, ename);
    HANDLE hs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, sname);
    CHECK(hm != NULL, "shobj CreateMutexW[%d] gle=%lu", c->idx, (unsigned long)GetLastError());
    CHECK(he != NULL, "shobj CreateEventW[%d] gle=%lu", c->idx, (unsigned long)GetLastError());
    CHECK(hs != NULL, "shobj CreateFileMappingW[%d] gle=%lu", c->idx, (unsigned long)GetLastError());

    if (he) {
        HANDLE he2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, ename);
        CHECK(he2 != NULL, "shobj OpenEventW[%d] gle=%lu", c->idx, (unsigned long)GetLastError());
        if (he2) {
            SetEvent(he);
            CHECK(WaitForSingleObject(he2, 2000) == WAIT_OBJECT_0, "shobj event signal[%d]", c->idx);
            CloseHandle(he2);
        }
        CloseHandle(he);
    }
    if (hm) {
        CHECK(WaitForSingleObject(hm, 2000) == WAIT_OBJECT_0, "shobj mutex acquire[%d]", c->idx);
        ReleaseMutex(hm);
        CloseHandle(hm);
    }
    if (hs) {
        void *v = MapViewOfFile(hs, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        CHECK(v != NULL, "shobj MapViewOfFile[%d]", c->idx);
        if (v) {
            ((volatile DWORD *)v)[0] = 0x51B00000u | (DWORD)c->idx;
            UnmapViewOfFile(v);
        }
        CloseHandle(hs);
    }
    return 0;
}

static void test_shobj_concurrent_startup(void)
{
    /* Run FIRST in process so alive_token() races across 8 concurrent threads! */
    HANDLE barrier = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ths[8] = { 0 };
    ShobjCtx ctxs[8];
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 8; i++) {
        ctxs[i].barrier = barrier;
        ctxs[i].idx = i;
        ctxs[i].pid = pid;
        ths[i] = CreateThread(NULL, 0, shobj_worker, &ctxs[i], 0, NULL);
        CHECK(ths[i] != NULL, "shobj spawn[%d]", i);
    }
    Sleep(15);
    SetEvent(barrier);
    DWORD wr = WaitForMultipleObjects(8, ths, TRUE, 10000);
    CHECK(wr >= WAIT_OBJECT_0 && wr < WAIT_OBJECT_0 + 8, "shobj join wr=%lu", (unsigned long)wr);
    for (int i = 0; i < 8; i++) if (ths[i]) CloseHandle(ths[i]);
    CloseHandle(barrier);
}

/* ================================================================ Part 1: Async XHR / MSXML bursts */

typedef struct {
    SOCKET ls;
    volatile LONG stop;
    HANDLE slow_release;
} HttpSrv;

static DWORD WINAPI http_conn_worker(void *arg)
{
    /* tiny per-connection responder so concurrent /slow + fast requests work simultaneously */
    struct { SOCKET c; HANDLE slow_release; } *p = arg;
    SOCKET c = p->c;
    HANDLE slow_release = p->slow_release;
    free(p);

    char req[2048];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
        int r = recv(c, req + got, (int)sizeof(req) - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = '\0';
        if (strstr(req, "\r\n\r\n")) break;
    }
    char path[128] = "/unknown";
    if (got > 4 && strncmp(req, "GET ", 4) == 0) {
        const char *sp = strchr(req + 4, ' ');
        size_t len = sp ? (size_t)(sp - (req + 4)) : 0;
        if (len > 0 && len < sizeof(path)) {
            memcpy(path, req + 4, len);
            path[len] = '\0';
        }
    }
    if (strncmp(path, "/slow", 5) == 0)
        WaitForSingleObject(slow_release, 3000);

    char resp[512];
    int blen = (int)strlen(path);
    int rlen = snprintf(resp, sizeof(resp),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/plain\r\n"
                        "Content-Length: %d\r\n"
                        "Connection: close\r\n\r\n%s",
                        blen, path);
    int sent = 0;
    while (sent < rlen) {
        int w = send(c, resp + sent, rlen - sent, 0);
        if (w <= 0) break;
        sent += w;
    }
    shutdown(c, SD_BOTH);
    closesocket(c);
    return 0;
}

static DWORD WINAPI http_srv_thread(void *arg)
{
    HttpSrv *s = (HttpSrv *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        struct { SOCKET c; HANDLE slow_release; } *p = malloc(sizeof(*p));
        if (!p) { closesocket(c); continue; }
        p->c = c;
        p->slow_release = s->slow_release;
        HANDLE th = CreateThread(NULL, 64 << 10, http_conn_worker, p, 0, NULL);
        if (th) CloseHandle(th);
        else { free(p); closesocket(c); }
    }
    return 0;
}

static IHTMLXMLHttpRequest *create_mshtml_xhr(IHTMLDocument2 **out_doc)
{
    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) != S_OK || !doc)
        return NULL;
    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
            VARIANT v; VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win);
    }
    if (xfac) {
        IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
        IHTMLXMLHttpRequestFactory_Release(xfac);
    }
    *out_doc = doc;
    return xhr;
}

static void test_xhr_msxml_bursts(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "http srv socket");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 64) == 0, "http bind/listen");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    HttpSrv srv = { ls, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE srv_th = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);
    CHECK(srv_th != NULL, "http srv thread");

    VARIANT vt, ve;
    VariantInit(&vt); vt.vt = VT_BOOL; vt.boolVal = VARIANT_TRUE;
    VariantInit(&ve);
    BSTR m_get = SysAllocString(L"GET");

    /* 1a: Burst of 16 sequential async IXMLHTTPRequest calls (exercises pool reuse) */
    {
        IXMLHTTPRequest *x = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&x);
        CHECK(hr == S_OK && x != NULL, "CoCreate XMLHTTP60 hr=0x%lx", (unsigned long)hr);
        if (x) {
            for (int i = 0; i < 16; i++) {
                WCHAR url[128], expect[64];
                swprintf(url, 128, L"http://127.0.0.1:%u/msxml_%d", (unsigned)port, i);
                swprintf(expect, 64, L"/msxml_%d", i);
                BSTR u = SysAllocString(url);
                hr = IXMLHTTPRequest_open(x, m_get, u, vt, ve, ve);
                CHECK(hr == S_OK, "msxml seq open[%d] hr=0x%lx", i, (unsigned long)hr);
                hr = IXMLHTTPRequest_send(x, ve);
                CHECK(hr == S_OK, "msxml seq send[%d] hr=0x%lx", i, (unsigned long)hr);
                SysFreeString(u);

                LONG st = 0;
                for (int t = 0; t < 400; t++) {
                    pump_messages();
                    if (IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 4) break;
                    Sleep(5);
                }
                CHECK(st == 4, "msxml seq[%d] readyState=%ld", i, (long)st);
                LONG code = 0;
                BSTR body = NULL;
                CHECK(IXMLHTTPRequest_get_status(x, &code) == S_OK && code == 200, "msxml seq[%d] status=%ld", i, (long)code);
                CHECK(IXMLHTTPRequest_get_responseText(x, &body) == S_OK && body && wcscmp(body, expect) == 0,
                      "msxml seq[%d] body mismatch", i);
                if (body) SysFreeString(body);
            }

            /* Abort a slow in-flight async IXMLHTTPRequest */
            WCHAR slow_url[128];
            swprintf(slow_url, 128, L"http://127.0.0.1:%u/slow_abort", (unsigned)port);
            BSTR su = SysAllocString(slow_url);
            CHECK(IXMLHTTPRequest_open(x, m_get, su, vt, ve, ve) == S_OK, "msxml slow open");
            CHECK(IXMLHTTPRequest_send(x, ve) == S_OK, "msxml slow send");
            SysFreeString(su);
            Sleep(20);
            CHECK(IXMLHTTPRequest_abort(x) == S_OK, "msxml slow abort");
            LONG st = -1;
            CHECK(IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 0, "msxml post-abort state=%ld", (long)st);
            IXMLHTTPRequest_Release(x);
        }
    }

    /* 1b: 8 concurrent in-flight async IXMLHTTPRequest calls */
    {
        IXMLHTTPRequest *reqs[8] = { 0 };
        for (int i = 0; i < 8; i++) {
            CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&reqs[i]) == S_OK && reqs[i],
                  "msxml conc create[%d]", i);
            if (reqs[i]) {
                WCHAR url[128];
                swprintf(url, 128, L"http://127.0.0.1:%u/conc_%d", (unsigned)port, i);
                BSTR u = SysAllocString(url);
                CHECK(IXMLHTTPRequest_open(reqs[i], m_get, u, vt, ve, ve) == S_OK, "msxml conc open[%d]", i);
                CHECK(IXMLHTTPRequest_send(reqs[i], ve) == S_OK, "msxml conc send[%d]", i);
                SysFreeString(u);
            }
        }
        int done = 0;
        for (int t = 0; t < 500 && done < 8; t++) {
            pump_messages();
            done = 0;
            for (int i = 0; i < 8; i++) {
                LONG st = 0;
                if (reqs[i] && IXMLHTTPRequest_get_readyState(reqs[i], &st) == S_OK && st == 4) done++;
            }
            if (done < 8) Sleep(5);
        }
        CHECK(done == 8, "msxml conc done=%d/8", done);
        for (int i = 0; i < 8; i++) {
            if (!reqs[i]) continue;
            WCHAR expect[64];
            swprintf(expect, 64, L"/conc_%d", i);
            LONG code = 0;
            BSTR body = NULL;
            CHECK(IXMLHTTPRequest_get_status(reqs[i], &code) == S_OK && code == 200, "msxml conc[%d] status=%ld", i, (long)code);
            CHECK(IXMLHTTPRequest_get_responseText(reqs[i], &body) == S_OK && body && wcscmp(body, expect) == 0, "msxml conc[%d] body", i);
            if (body) SysFreeString(body);
            IXMLHTTPRequest_Release(reqs[i]);
        }
    }

    /* 1c: Burst of 12 async MSHTML IHTMLXMLHttpRequest calls (exercises mshtml_xhr.cpp pooled worker) */
    {
        IHTMLDocument2 *doc = NULL;
        IHTMLXMLHttpRequest *xhr = create_mshtml_xhr(&doc);
        CHECK(xhr != NULL, "create_mshtml_xhr");
        if (xhr) {
            for (int i = 0; i < 12; i++) {
                WCHAR url[128], expect[64];
                swprintf(url, 128, L"http://127.0.0.1:%u/mshtml_%d", (unsigned)port, i);
                swprintf(expect, 64, L"/mshtml_%d", i);
                BSTR u = SysAllocString(url);
                CHECK(IHTMLXMLHttpRequest_open(xhr, m_get, u, vt, ve, ve) == S_OK, "mshtml open[%d]", i);
                CHECK(IHTMLXMLHttpRequest_send(xhr, ve) == S_OK, "mshtml send[%d]", i);
                SysFreeString(u);

                LONG st = 0;
                for (int t = 0; t < 400; t++) {
                    pump_messages();
                    if (IHTMLXMLHttpRequest_get_readyState(xhr, &st) == S_OK && st == 4) break;
                    Sleep(5);
                }
                CHECK(st == 4, "mshtml[%d] readyState=%ld", i, (long)st);
                LONG code = 0;
                BSTR body = NULL;
                CHECK(IHTMLXMLHttpRequest_get_status(xhr, &code) == S_OK && code == 200, "mshtml[%d] status=%ld", i, (long)code);
                CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, &body) == S_OK && body && wcscmp(body, expect) == 0,
                      "mshtml[%d] body mismatch", i);
                if (body) SysFreeString(body);
            }
            IHTMLXMLHttpRequest_Release(xhr);
        }
        if (doc) IHTMLDocument2_Release(doc);
    }

    SysFreeString(m_get);
    SetEvent(srv.slow_release);
    InterlockedExchange(&srv.stop, 1);
    closesocket(ls);
    if (srv_th) { WaitForSingleObject(srv_th, 3000); CloseHandle(srv_th); }
    CloseHandle(srv.slow_release);
    WSACleanup();
}

/* ================================================================ Part 2: Async RPC reactor + cancel */

#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)
#ifdef _WIN64
#define P_SZ 8
#else
#define P_SZ 4
#endif

static const GUID kIfSibRpc = { 0x144051B9, 0x1111, 0x4222, { 0x91, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0x09 } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

void *__RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
void __RPC_USER MIDL_user_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static HANDLE g_rpc_block_entered = NULL;
static HANDLE g_rpc_block_release = NULL;

static LONG __stdcall srv_rpc_op(handle_t h, LONG a, LONG b, LONG *sum)
{
    (void)h;
    if (a < 0) {
        SetEvent(g_rpc_block_entered);
        WaitForSingleObject(g_rpc_block_release, 5000);
    }
    *sum = a + b;
    return a + b + 1000;
}

static const unsigned char kTypeFmt[] = { 0x00, 0x00 };
static const unsigned char kSrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned char kCliProcFmt[] = {
    0x00, 0x00, U16(0), U16(5 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x04,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(4 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(5 * P_SZ), 0x08, 0x00,
};
static const unsigned short kOffsets[] = { 0 };
static const SERVER_ROUTINE kRoutines[] = { (SERVER_ROUTINE)srv_rpc_op };
static RPC_DISPATCH_FUNCTION kDispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kDisp = { 1, kDispFns, 0 };
static RPC_SERVER_INTERFACE kSrvIf;
static RPC_CLIENT_INTERFACE kCliIf;
static MIDL_STUB_DESC kSrvDesc, kCliDesc;
static MIDL_SERVER_INFO kSrvInfo;

static void init_rpc_if(void)
{
    kSrvIf.Length = sizeof(kSrvIf);
    kSrvIf.InterfaceId.SyntaxGUID = kIfSibRpc;
    kSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kSrvIf.TransferSyntax = kNdr20;
    kSrvIf.DispatchTable = &kDisp;
    kSrvIf.InterpreterInfo = &kSrvInfo;
    kCliIf.Length = sizeof(kCliIf);
    kCliIf.InterfaceId = kSrvIf.InterfaceId;
    kCliIf.TransferSyntax = kNdr20;
    kSrvDesc.RpcInterfaceInformation = &kSrvIf;
    kSrvDesc.pfnAllocate = MIDL_user_allocate;
    kSrvDesc.pfnFree = MIDL_user_free;
    kSrvDesc.pFormatTypes = kTypeFmt;
    kSrvDesc.Version = 0x50002;
    kSrvDesc.MIDLVersion = 0x8000253;
    kCliDesc = kSrvDesc;
    kCliDesc.RpcInterfaceInformation = &kCliIf;
    kSrvInfo.pStubDesc = &kSrvDesc;
    kSrvInfo.DispatchTable = kRoutines;
    kSrvInfo.ProcString = kSrvProcFmt;
    kSrvInfo.FmtStringOffset = kOffsets;
}

static void call_async_op(PRPC_ASYNC_STATE as, handle_t h, LONG a, LONG b, LONG *sum)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kCliDesc, kCliProcFmt, as, h, a, b, sum);
#else
    void *frame[5] = { as, h, (void *)(intptr_t)a, (void *)(intptr_t)b, sum };
    NdrAsyncClientCall(&kCliDesc, kCliProcFmt, frame);
#endif
}

static volatile LONG g_apc_hits = 0;
static void WINAPI rpc_apc_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    InterlockedIncrement(&g_apc_hits);
}

typedef struct {
    handle_t h;
    HANDLE done_ev;
    LONG inner_ret;
    LONG inner_sum;
} NestedCbCtx;

static void WINAPI rpc_nested_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)ctx; (void)ev;
    NestedCbCtx *nc = (NestedCbCtx *)as->UserInfo;
    /* Issue a nested async RPC call from inside the completion callback to prove no reactor/pool deadlock */
    RPC_ASYNC_STATE inner;
    if (RpcAsyncInitializeHandle(&inner, sizeof(inner)) == RPC_S_OK) {
        inner.NotificationType = RpcNotificationTypeEvent;
        inner.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        call_async_op(&inner, nc->h, 55, 45, &nc->inner_sum);
        if (WaitForSingleObject(inner.u.hEvent, 4000) == WAIT_OBJECT_0)
            RpcAsyncCompleteCall(&inner, &nc->inner_ret);
        CloseHandle(inner.u.hEvent);
    }
    SetEvent(nc->done_ev);
}

static int tid_in(DWORD tid, const DWORD *list, int n)
{
    for (int i = 0; i < n; i++) if (list[i] == tid) return 1;
    return 0;
}

typedef struct {
    HANDLE wait_ev;
    HANDLE done_ev;
    DWORD wait_rc;
} WaitPeerCbCtx;

static void WINAPI rpc_wait_peer_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)ctx; (void)ev;
    WaitPeerCbCtx *wc = (WaitPeerCbCtx *)as->UserInfo;
    wc->wait_rc = WaitForSingleObject(wc->wait_ev, 4000);
    SetEvent(wc->done_ev);
}

static HANDLE g_exit_cb_hit = NULL;
static void WINAPI rpc_exit_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    if (g_exit_cb_hit) SetEvent(g_exit_cb_hit);
    ExitThread(0);
}

static void test_rpc_async_reactor(void)
{
    init_rpc_if();
    g_rpc_block_entered = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_rpc_block_release = CreateEventA(NULL, TRUE, FALSE, NULL);

    char ep[64];
    snprintf(ep, sizeof(ep), "sib_ph1_rpc_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 32, (RPC_CSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIf(&kSrvIf, NULL, NULL) == RPC_S_OK, "RpcServerRegisterIf");
    CHECK(RpcServerListen(1, 32, TRUE) == RPC_S_OK, "RpcServerListen");

    RPC_CSTR sb = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "Compose");
    handle_t h = NULL;
    CHECK(RpcBindingFromStringBindingA(sb, &h) == RPC_S_OK && h != NULL, "BindingFromString");
    RpcStringFreeA(&sb);
    if (!h) return;

    /* Snapshot TIDs before first async RPC call to track pooled Win32 completion workers */
    DWORD pre_warm[128];
    int npre = snapshot_tids(pre_warm, 128);

    /* Warmup 1 call to start reactor + pooled Win32 completion worker + server conn thread */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc warmup init");
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        LONG sum = 0, ret = 0;
        call_async_op(&as, h, 3, 4, &sum);
        CHECK(WaitForSingleObject(as.u.hEvent, 4000) == WAIT_OBJECT_0, "rpc warmup wait");
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 7 && ret == 1007, "rpc warmup complete");
        CloseHandle(as.u.hEvent);
    }

    /* 2a: Burst of 24 sequential Event calls — verify 0 new Win32 threads spawned */
    {
        DWORD tids_before[128], tids_after[128];
        int nb = snapshot_tids(tids_before, 128);
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        for (int i = 0; i < 24; i++) {
            RPC_ASYNC_STATE as;
            CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc ev[%d] init", i);
            as.NotificationType = RpcNotificationTypeEvent;
            as.u.hEvent = ev;
            LONG sum = 0, ret = 0;
            call_async_op(&as, h, i, i + 1, &sum);
            CHECK(WaitForSingleObject(ev, 4000) == WAIT_OBJECT_0, "rpc ev[%d] wait", i);
            CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 2 * i + 1 && ret == 2 * i + 1001,
                  "rpc ev[%d] sum=%ld ret=%ld", i, (long)sum, (long)ret);
        }
        CloseHandle(ev);
        int na = snapshot_tids(tids_after, 128);
        CHECK(na <= nb, "rpc 24-call burst spawned Win32 threads: before=%d after=%d", nb, na);
    }

    /* 2b: 8 concurrent Event calls multiplexed on the single epoll reactor */
    {
        RPC_ASYNC_STATE as[8];
        HANDLE evs[8];
        LONG sums[8] = { 0 };
        for (int i = 0; i < 8; i++) {
            CHECK(RpcAsyncInitializeHandle(&as[i], sizeof(as[i])) == RPC_S_OK, "rpc conc[%d] init", i);
            evs[i] = CreateEventA(NULL, FALSE, FALSE, NULL);
            as[i].NotificationType = RpcNotificationTypeEvent;
            as[i].u.hEvent = evs[i];
            call_async_op(&as[i], h, 100 + i, 200 + i, &sums[i]);
        }
        DWORD wr = WaitForMultipleObjects(8, evs, TRUE, 5000);
        CHECK(wr >= WAIT_OBJECT_0 && wr < WAIT_OBJECT_0 + 8, "rpc conc wait wr=%lu", (unsigned long)wr);
        for (int i = 0; i < 8; i++) {
            LONG ret = 0;
            CHECK(RpcAsyncCompleteCall(&as[i], &ret) == RPC_S_OK && sums[i] == 300 + 2 * i && ret == 1300 + 2 * i,
                  "rpc conc[%d] sum=%ld ret=%ld", i, (long)sums[i], (long)ret);
            CloseHandle(evs[i]);
        }
    }

    /* 2c: APC notification */
    {
        InterlockedExchange(&g_apc_hits, 0);
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc apc init");
        as.NotificationType = RpcNotificationTypeApc;
        as.u.APC.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)rpc_apc_cb;
        as.u.APC.hThread = GetCurrentThread();
        LONG sum = 0, ret = 0;
        call_async_op(&as, h, 20, 22, &sum);
        for (int t = 0; t < 200 && InterlockedCompareExchange(&g_apc_hits, 0, 0) == 0; t++)
            SleepEx(15, TRUE);
        CHECK(InterlockedCompareExchange(&g_apc_hits, 0, 0) == 1, "rpc apc delivered=%ld", (long)g_apc_hits);
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 42 && ret == 1042, "rpc apc complete");
    }

    /* 2d: IOCP notification */
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(iocp != NULL, "rpc iocp create");
        if (iocp) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            RPC_ASYNC_STATE as;
            CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc iocp init");
            as.NotificationType = RpcNotificationTypeIoc;
            as.u.IOC.hIOPort = iocp;
            as.u.IOC.dwNumberOfBytesTransferred = 77;
            as.u.IOC.dwCompletionKey = 0x1440;
            as.u.IOC.lpOverlapped = &ov;
            LONG sum = 0, ret = 0;
            call_async_op(&as, h, 11, 22, &sum);
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED got_ov = NULL;
            BOOL ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &got_ov, 4000);
            CHECK(ok && bytes == 77 && key == 0x1440 && got_ov == &ov, "rpc iocp gqcs ok=%d bytes=%lu", (int)ok, (unsigned long)bytes);
            CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 33 && ret == 1033, "rpc iocp complete");
            CloseHandle(iocp);
        }
    }

    /* 2e: Callback notification issuing a nested async RPC call (verifies spare Win32 worker) */
    {
        NestedCbCtx nc = { h, CreateEventA(NULL, FALSE, FALSE, NULL), 0, 0 };
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc cb init");
        as.UserInfo = &nc;
        as.NotificationType = RpcNotificationTypeCallback;
        as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)rpc_nested_cb;
        LONG sum = 0, ret = 0;
        call_async_op(&as, h, 7, 8, &sum);
        CHECK(WaitForSingleObject(nc.done_ev, 5000) == WAIT_OBJECT_0, "rpc nested cb wait");
        CHECK(nc.inner_sum == 100 && nc.inner_ret == 1100, "rpc nested inner sum=%ld ret=%ld", (long)nc.inner_sum, (long)nc.inner_ret);
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 15 && ret == 1015, "rpc cb complete");
        CloseHandle(nc.done_ev);
    }

    /* 2f: RpcAsyncCancelCall(as, TRUE) on a blocked server call */
    {
        ResetEvent(g_rpc_block_entered);
        ResetEvent(g_rpc_block_release);
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc cancel init");
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        LONG sum = -99, ret = 0;
        call_async_op(&as, h, -1, 5, &sum);
        CHECK(WaitForSingleObject(g_rpc_block_entered, 3000) == WAIT_OBJECT_0, "rpc cancel server entered");
        CHECK(RpcAsyncGetCallStatus(&as) == RPC_S_ASYNC_CALL_PENDING, "rpc cancel pending status");
        CHECK(RpcAsyncCancelCall(&as, TRUE) == RPC_S_OK, "rpc cancel call");
        CHECK(WaitForSingleObject(as.u.hEvent, 3000) == WAIT_OBJECT_0, "rpc cancel event fired");
        RPC_STATUS cst = RpcAsyncCompleteCall(&as, &ret);
        CHECK(cst == RPC_S_CALL_CANCELLED, "rpc cancel complete st=%ld", (long)cst);
        CloseHandle(as.u.hEvent);
        SetEvent(g_rpc_block_release);
        Sleep(20);
    }

    /* 2g: Post-cancel follow-up call still succeeds cleanly */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc post-cancel init");
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        LONG sum = 0, ret = 0;
        call_async_op(&as, h, 90, 10, &sum);
        CHECK(WaitForSingleObject(as.u.hEvent, 4000) == WAIT_OBJECT_0, "rpc post-cancel wait");
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 100 && ret == 1100, "rpc post-cancel complete");
        CloseHandle(as.u.hEvent);
    }

    /* 2h (Pin review #3): Repeated TerminateThread on idle Win32 completion worker must not leak
     * AsyncNotifyPool::idle — a subsequent nested callback call must still spawn a helper and complete. */
    {
        DWORD srv_tids[128];
        int nsrv = 0;
        /* Capture server conn thread(s) by issuing a warmup and noting threads present before idle kill */
        for (int round = 0; round < 5; round++) {
            RPC_ASYNC_STATE w_as;
            CHECK(RpcAsyncInitializeHandle(&w_as, sizeof(w_as)) == RPC_S_OK, "rpc idle-kill warmup init[%d]", round);
            w_as.NotificationType = RpcNotificationTypeEvent;
            w_as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
            LONG sum = 0, ret = 0;
            call_async_op(&w_as, h, round, 1, &sum);
            CHECK(WaitForSingleObject(w_as.u.hEvent, 4000) == WAIT_OBJECT_0, "rpc idle-kill warmup wait[%d]", round);
            CHECK(RpcAsyncCompleteCall(&w_as, &ret) == RPC_S_OK, "rpc idle-kill warmup complete[%d]", round);
            CloseHandle(w_as.u.hEvent);
            Sleep(15);

            /* Locate newly spawned idle Win32 completion worker (newest TID not in pre_warm/srv_tids) */
            DWORD cur[128];
            int nc = snapshot_tids(cur, 128);
            DWORD kill_tid = 0;
            for (int i = nc - 1; i >= 0; i--) {
                if (cur[i] != GetCurrentThreadId() && !tid_in(cur[i], pre_warm, npre) && !tid_in(cur[i], srv_tids, nsrv)) {
                    /* First round: record any earlier thread(s) if >1 appeared; pick highest TID (completion worker spawned after server) */
                    kill_tid = cur[i];
                    break;
                }
            }
            if (round == 0 && kill_tid != 0) {
                for (int i = 0; i < nc && nsrv < 128; i++) {
                    if (cur[i] != kill_tid && !tid_in(cur[i], pre_warm, npre))
                        srv_tids[nsrv++] = cur[i];
                }
            }
            if (kill_tid != 0) {
                HANDLE wth = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, kill_tid);
                if (wth) {
                    TerminateThread(wth, 1);
                    WaitForSingleObject(wth, 3000);
                    CloseHandle(wth);
                }
            }
        }
        /* After 5 idle-worker kills (exceeding MAX_IDLE=4), nested callback must NOT deadlock */
        NestedCbCtx nc = { h, CreateEventA(NULL, FALSE, FALSE, NULL), 0, 0 };
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof(as)) == RPC_S_OK, "rpc post-idle-kill cb init");
        as.UserInfo = &nc;
        as.NotificationType = RpcNotificationTypeCallback;
        as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)rpc_nested_cb;
        LONG sum = 0, ret = 0;
        call_async_op(&as, h, 12, 34, &sum);
        CHECK(WaitForSingleObject(nc.done_ev, 5000) == WAIT_OBJECT_0, "rpc post-idle-kill nested cb wait");
        CHECK(nc.inner_sum == 100 && nc.inner_ret == 1100, "rpc post-idle-kill nested sum=%ld ret=%ld", (long)nc.inner_sum, (long)nc.inner_ret);
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && sum == 46 && ret == 1046, "rpc post-idle-kill cb complete");
        CloseHandle(nc.done_ev);
    }

    /* 2i (Pin review #4b): Simultaneous Callback waiting on peer Event queued on same pool */
    {
        for (int iter = 0; iter < 6; iter++) {
            HANDLE peer_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            HANDLE cb_done = CreateEventA(NULL, FALSE, FALSE, NULL);
            WaitPeerCbCtx wc = { peer_ev, cb_done, WAIT_TIMEOUT };
            RPC_ASYNC_STATE as1, as2;
            CHECK(RpcAsyncInitializeHandle(&as1, sizeof(as1)) == RPC_S_OK, "rpc 4b init1[%d]", iter);
            CHECK(RpcAsyncInitializeHandle(&as2, sizeof(as2)) == RPC_S_OK, "rpc 4b init2[%d]", iter);
            as1.UserInfo = &wc;
            as1.NotificationType = RpcNotificationTypeCallback;
            as1.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)rpc_wait_peer_cb;
            as2.NotificationType = RpcNotificationTypeEvent;
            as2.u.hEvent = peer_ev;
            LONG sum1 = 0, sum2 = 0, ret1 = 0, ret2 = 0;
            call_async_op(&as1, h, 10 + iter, 20, &sum1);
            call_async_op(&as2, h, 30 + iter, 40, &sum2);
            CHECK(WaitForSingleObject(cb_done, 5000) == WAIT_OBJECT_0 && wc.wait_rc == WAIT_OBJECT_0,
                  "rpc 4b wait[%d] rc=%lu", iter, (unsigned long)wc.wait_rc);
            CHECK(RpcAsyncCompleteCall(&as1, &ret1) == RPC_S_OK && sum1 == 30 + iter, "rpc 4b complete1[%d]", iter);
            CHECK(RpcAsyncCompleteCall(&as2, &ret2) == RPC_S_OK && sum2 == 70 + iter, "rpc 4b complete2[%d]", iter);
            CloseHandle(peer_ev);
            CloseHandle(cb_done);
        }
    }

    /* 2j (Pin review #4a): Callback calling ExitThread while peer Event completions are queued */
    {
        g_exit_cb_hit = CreateEventA(NULL, FALSE, FALSE, NULL);
        for (int iter = 0; iter < 6; iter++) {
            ResetEvent(g_exit_cb_hit);
            HANDLE ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
            RPC_ASYNC_STATE as1, as2;
            CHECK(RpcAsyncInitializeHandle(&as1, sizeof(as1)) == RPC_S_OK, "rpc 4a init1[%d]", iter);
            CHECK(RpcAsyncInitializeHandle(&as2, sizeof(as2)) == RPC_S_OK, "rpc 4a init2[%d]", iter);
            as1.NotificationType = RpcNotificationTypeCallback;
            as1.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)rpc_exit_cb;
            as2.NotificationType = RpcNotificationTypeEvent;
            as2.u.hEvent = ev2;
            LONG sum1 = 0, sum2 = 0, ret1 = 0, ret2 = 0;
            call_async_op(&as1, h, 1 + iter, 2, &sum1);
            call_async_op(&as2, h, 3 + iter, 4, &sum2);
            CHECK(WaitForSingleObject(g_exit_cb_hit, 4000) == WAIT_OBJECT_0, "rpc 4a exit_cb[%d]", iter);
            CHECK(WaitForSingleObject(ev2, 4000) == WAIT_OBJECT_0, "rpc 4a peer ev[%d] (not stranded)", iter);
            CHECK(RpcAsyncCompleteCall(&as1, &ret1) == RPC_S_OK && sum1 == 3 + iter, "rpc 4a complete1[%d]", iter);
            CHECK(RpcAsyncCompleteCall(&as2, &ret2) == RPC_S_OK && sum2 == 7 + iter, "rpc 4a complete2[%d]", iter);
            CloseHandle(ev2);
        }
        CloseHandle(g_exit_cb_hit);
        g_exit_cb_hit = NULL;
    }

    RpcBindingFree(&h);
    RpcMgmtStopServerListening(NULL);
    CloseHandle(g_rpc_block_entered);
    CloseHandle(g_rpc_block_release);
}

/* ================================================================ Part 3a: DirectSound DMO ProcessOutput */

static const GUID T_GUID_DSFX_GARGLE = { 0xDAFD8210, 0x5711, 0x4B91, { 0x9F, 0xE3, 0xF7, 0x5B, 0x7A, 0xE2, 0x79, 0xBF } };
static const GUID T_IID_IMediaObject = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID T_IID_IMediaBuffer = { 0x59EFF8B9, 0x938C, 0x4A26, { 0x82, 0xF2, 0x95, 0xCB, 0x84, 0xCD, 0xC8, 0x37 } };
static const GUID T_MEDIATYPE_Audio  = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID T_MEDIASUBTYPE_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID T_FORMAT_WaveFmtEx = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_T;

typedef struct TMediaBuffer TMediaBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TMediaBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TMediaBuffer *);
    ULONG   (WINAPI *Release)(TMediaBuffer *);
    HRESULT (WINAPI *SetLength)(TMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(TMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(TMediaBuffer *, BYTE **, DWORD *);
} TMediaBufferVtbl;

struct TMediaBuffer {
    const TMediaBufferVtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    DWORD cap;
    DWORD len;
};

static HRESULT WINAPI mb_qi(TMediaBuffer *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &T_IID_IMediaBuffer)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(TMediaBuffer *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mb_release(TMediaBuffer *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mb_setlen(TMediaBuffer *s, DWORD l) { if (l > s->cap) return E_INVALIDARG; s->len = l; return S_OK; }
static HRESULT WINAPI mb_getmax(TMediaBuffer *s, DWORD *m) { *m = s->cap; return S_OK; }
static HRESULT WINAPI mb_getbuf(TMediaBuffer *s, BYTE **p, DWORD *l) { if (p) *p = s->data; if (l) *l = s->len; return S_OK; }
static const TMediaBufferVtbl kMbVtbl = { mb_qi, mb_addref, mb_release, mb_setlen, mb_getmax, mb_getbuf };

typedef struct {
    TMediaBuffer *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp;
    LONGLONG rtTimelength;
} DMO_ODB_T;

typedef struct TMediaObject TMediaObject;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TMediaObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TMediaObject *);
    ULONG   (WINAPI *Release)(TMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(TMediaObject *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(TMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(TMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(TMediaObject *, DWORD, DWORD, DMO_MT_T *);
    HRESULT (WINAPI *GetOutputType)(TMediaObject *, DWORD, DWORD, DMO_MT_T *);
    HRESULT (WINAPI *SetInputType)(TMediaObject *, DWORD, const DMO_MT_T *, DWORD);
    HRESULT (WINAPI *SetOutputType)(TMediaObject *, DWORD, const DMO_MT_T *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(TMediaObject *, DWORD, DMO_MT_T *);
    HRESULT (WINAPI *GetOutputCurrentType)(TMediaObject *, DWORD, DMO_MT_T *);
    HRESULT (WINAPI *GetInputSizeInfo)(TMediaObject *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(TMediaObject *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(TMediaObject *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(TMediaObject *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(TMediaObject *);
    HRESULT (WINAPI *Discontinuity)(TMediaObject *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(TMediaObject *);
    HRESULT (WINAPI *FreeStreamingResources)(TMediaObject *);
    HRESULT (WINAPI *GetInputStatus)(TMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(TMediaObject *, DWORD, TMediaBuffer *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(TMediaObject *, DWORD, DWORD, DMO_ODB_T *, DWORD *);
    HRESULT (WINAPI *Lock)(TMediaObject *, LONG);
} TMediaObjectVtbl;

struct TMediaObject { const TMediaObjectVtbl *lpVtbl; };

static void *g_dmo_lj_buf[5];
static volatile LONG g_dmo_lj_armed = 0;
static HRESULT WINAPI mb_getbuf_longjmp(TMediaBuffer *s, BYTE **p, DWORD *l)
{
    if (InterlockedExchange(&g_dmo_lj_armed, 0) == 1)
        __builtin_longjmp(g_dmo_lj_buf, 1);
    if (p) *p = s->data;
    if (l) *l = s->len;
    return S_OK;
}
static const TMediaBufferVtbl kMbLongjmpVtbl = { mb_qi, mb_addref, mb_release, mb_setlen, mb_getmax, mb_getbuf_longjmp };

static __attribute__((noinline)) void dmo_call_process_output_deep(TMediaObject *dmo, TMediaBuffer *out_mb)
{
    volatile BYTE pad[512];
    pad[0] = 0x11;
    (void)pad[0];
    DMO_ODB_T odb = { out_mb, 0, 0, 0 };
    DWORD status = 0;
    dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &odb, &status);
}

static __attribute__((noinline)) void dmo_clobber_stack(void)
{
    volatile BYTE clobber[4096];
    memset((void *)clobber, 0xA5, sizeof(clobber));
    (void)clobber[0];
}

static void test_dsound_dmo_process_output(void)
{
    TMediaObject *dmo = NULL;
    HRESULT hr = CoCreateInstance(&T_GUID_DSFX_GARGLE, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL, "CoCreate DSFX Gargle DMO hr=0x%lx", (unsigned long)hr);
    if (!dmo) return;

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 48000 * 4;

    DMO_MT_T mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = T_MEDIATYPE_Audio;
    mt.subtype = T_MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = T_FORMAT_WaveFmtEx;
    mt.cbFormat = sizeof(wfx);
    mt.pbFormat = (BYTE *)&wfx;

    CHECK(dmo->lpVtbl->SetInputType(dmo, 0, &mt, 0) == S_OK, "DMO SetInputType");
    CHECK(dmo->lpVtbl->SetOutputType(dmo, 0, &mt, 0) == S_OK, "DMO SetOutputType");

    int16_t in_pcm[512], out_pcm[512];
    for (int i = 0; i < 512; i++) in_pcm[i] = (int16_t)((i & 1) ? 12000 : -12000);

    TMediaBuffer in_mb  = { &kMbVtbl, 1, (BYTE *)in_pcm, sizeof(in_pcm), sizeof(in_pcm) };
    TMediaBuffer out_mb = { &kMbVtbl, 1, (BYTE *)out_pcm, sizeof(out_pcm), 0 };

    /* 256-iteration steady-state ProcessInput/ProcessOutput burst (stack PinTok) */
    int nonzero_out = 0;
    for (int iter = 0; iter < 256; iter++) {
        in_mb.len = sizeof(in_pcm);
        out_mb.len = 0;
        memset(out_pcm, 0, sizeof(out_pcm));
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &in_mb, 0, 0, 0) == S_OK, "DMO ProcessInput[%d]", iter);
        DMO_ODB_T odb = { &out_mb, 0, 0, 0 };
        DWORD status = 0;
        hr = dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &odb, &status);
        CHECK(hr == S_OK && out_mb.len == sizeof(in_pcm) && odb.dwStatus == 0,
              "DMO ProcessOutput[%d] hr=0x%lx len=%lu st=0x%lx", iter, (unsigned long)hr, (unsigned long)out_mb.len, (unsigned long)odb.dwStatus);
        for (int i = 0; i < 512; i++) if (out_pcm[i] != 0) { nonzero_out = 1; break; }
    }
    CHECK(nonzero_out == 1, "DMO produced non-zero processed PCM");

    /* Partial output drain (DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE = 0x1000000) + NULL pBuffer error path */
    in_mb.len = sizeof(in_pcm);
    CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &in_mb, 0, 0, 0) == S_OK, "DMO partial ProcessInput");
    {
        DMO_ODB_T bad = { NULL, 0, 0, 0 };
        DWORD status = 0;
        CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &bad, &status) == E_POINTER, "DMO NULL out_buf E_POINTER");
    }
    {
        TMediaBuffer small_out = { &kMbVtbl, 1, (BYTE *)out_pcm, 256, 0 };
        DMO_ODB_T odb = { &small_out, 0, 0, 0 };
        DWORD status = 0;
        hr = dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &odb, &status);
        CHECK(hr == S_OK && small_out.len == 256 && (odb.dwStatus & 0x01000000u) != 0,
              "DMO partial ProcessOutput hr=0x%lx len=%lu st=0x%lx", (unsigned long)hr, (unsigned long)small_out.len, (unsigned long)odb.dwStatus);
        CHECK(dmo->lpVtbl->Flush(dmo) == S_OK, "DMO Flush");
    }
    CHECK(in_mb.refs == 1, "DMO in_mb refcount clean (%ld)", (long)in_mb.refs);

    /* Pin review #1: unreported guest longjmp out of IMediaBuffer::GetBufferAndLength + stack clobber
     * must unwind heap-backed PinTok cleanly on next Titania call (zero UAF/segfault, refcount restored). */
    {
        TMediaBuffer lj_out = { &kMbLongjmpVtbl, 1, (BYTE *)out_pcm, sizeof(out_pcm), 0 };
        in_mb.len = sizeof(in_pcm);
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &in_mb, 0, 0, 0) == S_OK, "DMO lj ProcessInput");
        InterlockedExchange(&g_dmo_lj_armed, 1);
        volatile int jumped = 0;
        if (__builtin_setjmp(g_dmo_lj_buf) == 0) {
            dmo_call_process_output_deep(dmo, &lj_out);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "DMO __builtin_longjmp fired");
        dmo_clobber_stack();
        /* Flush triggers tt_undo_left / UnwindLock -> unpins stale PinTok safely from heap DmoState */
        CHECK(dmo->lpVtbl->Flush(dmo) == S_OK, "DMO post-longjmp Flush");
        CHECK(in_mb.refs == 1, "DMO post-longjmp in_mb refs=%ld (want 1)", (long)in_mb.refs);

        /* Follow-up normal ProcessInput/ProcessOutput still succeeds cleanly */
        in_mb.len = sizeof(in_pcm);
        out_mb.len = 0;
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &in_mb, 0, 0, 0) == S_OK, "DMO post-longjmp ProcessInput");
        DMO_ODB_T odb = { &out_mb, 0, 0, 0 };
        DWORD status = 0;
        CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &odb, &status) == S_OK && out_mb.len == sizeof(in_pcm),
              "DMO post-longjmp ProcessOutput len=%lu", (unsigned long)out_mb.len);
        CHECK(in_mb.refs == 1, "DMO post-longjmp final refs=%ld", (long)in_mb.refs);
    }

    dmo->lpVtbl->Release(dmo);
}

/* ================================================================ Part 3b: DirectMusic SoundingBits */

static void test_dmusic_sounding_playback(void)
{
    IDirectMusicPerformance8 *perf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDirectMusicPerformance8, (void **)&perf);
#ifdef _WIN64
    /* dmime.dll is 32-bit-only on Windows 11 26100 */
    CHECK(hr == REGDB_E_CLASSNOTREG && perf == NULL, "x64 dmime absent parity hr=0x%lx", (unsigned long)hr);
#else
    CHECK(hr == S_OK && perf != NULL, "CoCreate DirectMusicPerformance8 hr=0x%lx", (unsigned long)hr);
    IDirectMusicLoader8 *loader = NULL;
    hr = CoCreateInstance(&CLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectMusicLoader8, (void **)&loader);
    CHECK(hr == S_OK && loader != NULL, "CoCreate DirectMusicLoader8 hr=0x%lx", (unsigned long)hr);
    if (!perf || !loader) {
        if (loader) IDirectMusicLoader8_Release(loader);
        if (perf) IDirectMusicPerformance8_Release(perf);
        return;
    }

    CHECK(IDirectMusicPerformance8_InitAudio(perf, NULL, NULL, NULL,
                                             DMUS_APATH_SHARED_STEREOPLUSREVERB, 16, DMUS_AUDIOF_ALL, NULL) == S_OK,
          "dmusic InitAudio");

    /* Minimal SMF format-0 MIDI with multi-channel note-on/note-off + sustained notes left on at EOT */
    static const BYTE smf[] = {
        'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0,96,
        'M','T','r','k', 0,0,0,28,
        0x00, 0x90, 60, 100,   /* ch 0 note 60 on */
        0x00, 0x95, 64, 100,   /* ch 5 note 64 on */
        0x00, 0x9F, 127, 100,  /* ch 15 note 127 on (stays sounding) */
        0x00, 0x90, 0, 100,    /* ch 0 note 0 on (stays sounding) */
        0x0C, 0x80, 60, 0,     /* ch 0 note 60 off */
        0x0C, 0x95, 64, 0,     /* ch 5 note 64 off (vel 0) */
        0x18, 0xFF, 0x2F, 0x00 /* EOT */
    };
    DMUS_OBJECTDESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.dwSize = sizeof(desc);
    desc.dwValidData = DMUS_OBJ_CLASS | DMUS_OBJ_MEMORY | DMUS_OBJ_NAME;
    desc.guidClass = CLSID_DirectMusicSegment;
    wcscpy(desc.wszName, L"SibMidSeg");
    desc.llMemLength = sizeof(smf);
    desc.pbMemData = (BYTE *)smf;

    IDirectMusicSegment8 *seg = NULL;
    hr = IDirectMusicLoader8_GetObject(loader, &desc, &IID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "dmusic Load SMF segment hr=0x%lx", (unsigned long)hr);
    if (seg) {
        IDirectMusicSegment8_SetLength(seg, 120); /* short segment (~78 ms at 120 BPM) */
        IDirectMusicSegment8_SetRepeats(seg, 2);  /* exercises repeat-wrap drain_note_offs */

        IDirectMusicSegmentState *st = NULL;
        hr = IDirectMusicPerformance8_PlaySegment(perf, (IDirectMusicSegment *)seg, 0, 0, &st);
        CHECK(hr == S_OK && st != NULL, "dmusic PlaySegment repeat hr=0x%lx", (unsigned long)hr);
        Sleep(130); /* crosses at least 1 repeat wrap while notes are sounding */
        CHECK(IDirectMusicPerformance8_Stop(perf, (IDirectMusicSegment *)seg, st, 0, 0) == S_OK, "dmusic Stop mid-play");
        if (st) { IDirectMusicSegmentState_Release(st); st = NULL; }

        /* Finite natural auto-end (exercises finite_auto_end drain_note_offs) */
        IDirectMusicSegment8_SetRepeats(seg, 0);
        IDirectMusicSegment8_SetLength(seg, 80);
        hr = IDirectMusicPerformance8_PlaySegment(perf, (IDirectMusicSegment *)seg, 0, 0, &st);
        CHECK(hr == S_OK && st != NULL, "dmusic PlaySegment finite hr=0x%lx", (unsigned long)hr);
        for (int t = 0; t < 60; t++) {
            if (IDirectMusicPerformance8_IsPlaying(perf, (IDirectMusicSegment *)seg, st) == S_FALSE) break;
            Sleep(10);
        }
        CHECK(IDirectMusicPerformance8_IsPlaying(perf, (IDirectMusicSegment *)seg, st) == S_FALSE, "dmusic finite auto-end completed");
        if (st) IDirectMusicSegmentState_Release(st);
        IDirectMusicSegment8_Release(seg);
    }

    CHECK(IDirectMusicPerformance8_CloseDown(perf) == S_OK, "dmusic CloseDown");
    IDirectMusicLoader8_Release(loader);
    IDirectMusicPerformance8_Release(perf);
#endif
}

int main(void)
{
    test_shobj_concurrent_startup();

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_xhr_msxml_bursts();
    test_rpc_async_reactor();
    test_dsound_dmo_process_output();
    test_dmusic_sounding_playback();

    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_SIB_PH1_ALC_RT_XHR_1440 FAILED (pass=%ld fail=%ld)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_SIB_PH1_ALC_RT_XHR_1440 OK (pass=%ld)\n", (long)g_pass);
    return 0;
}
