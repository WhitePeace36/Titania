/*
 * Regression tests for Hunt-16 P5B XML / WebSocket / MSXML / MSXML-HTTP / WebServices-XML:
 *   H16L-1:  msxml_http.cpp put_onreadystatechange cond_wait & waitForResponse ScopedLock
 *   H16L-2:  msxml_http.cpp get_readyState post-AppCall raw write + ~HttpRequest SEH unwind leak
 *   H16L-3:  websocket.cpp WebSocketAbortHandle frees in-flight SendItem::wire UAF
 *   H16L-4:  websocket.cpp H16S-HOST-MALLOC-GUEST in handshake headers & action buffers
 *   H16L-5:  xmllite.cpp read_one_chunk unpinned stream_ across Read()
 *   H16L-6:  xmllite.cpp SetInput/SetOutput unpinned inner UAF + re-entrant stream_ overwrite leak
 *   H16L-7:  xmllite.cpp unenforced XMLRPROP_MaxEntityExpansion
 *   H16L-8:  xmllite.cpp post-AppCall raw writes in Read, ReadValueChunk, CreateXml{ReaderInput,WriterOutput}WithEncoding*
 *   H16L-9:  xmllite.cpp H16S-HOST-MALLOC-GUEST in XmlReaderObj string getters + ~XmlWriterObj SEH unwind leak
 *   H16L-10: webservices_xml.cpp H16S-HOST-MALLOC-GUEST in streamReadCb, canonCb, streamWriteCb, WsPullBytes
 *   H16L-11: webservices_xml.cpp post-AppCall raw writes (reader) & raw reads (writer start elem/attr)
 *   H16L-13: msxml.cpp ConnPoint::Advise & EnumConnImpl::Next missing SelfPin + post-AppCall raw writes
 *   H16L-14: msxml.cpp unprobed out-params, post-AppCall raw writes, XslProcessor::Release SEH leak
 *   H16L-15: msxml.cpp H16S-HOST-MALLOC-GUEST in DocStream::CopyTo, write_stream_all, tt_msxml_read_stream
 *   H16L-24: websocket.cpp snap_ws_headers count/size cap
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleauto.h>
#include <initguid.h>
#include <ocidl.h>
#include <msxml6.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int is_guest_vm_mem(const void *ptr)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!ptr) return 0;
    if (!VirtualQuery(ptr, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

static int pipe_write_ok(const void *ptr, DWORD len)
{
    HANDLE hr = NULL, hw = NULL;
    if (!CreatePipe(&hr, &hw, NULL, 65536)) return 0;
    DWORD nw = 0;
    BOOL ok = WriteFile(hw, ptr, len, &nw, NULL);
    CloseHandle(hw);
    CloseHandle(hr);
    return ok && nw == len;
}

/* =====================================================================
 * 1. H16L-1 & H16L-2: msxml_http.cpp
 * ===================================================================== */
typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
} TrackSite;

static HRESULT WINAPI ts_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown)) { *ppv = self; IUnknown_AddRef(self); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((TrackSite *)self)->refs); }
static ULONG WINAPI ts_release(IUnknown *self)
{
    TrackSite *t = (TrackSite *)self;
    LONG r = InterlockedDecrement(&t->refs);
    if (t->throw_on_release) RaiseException(0xE0160001u, 0, 0, NULL);
    return (ULONG)r;
}
static IUnknownVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release };

typedef struct {
    IDispatchVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG fired;
    void *protect_page;
    HANDLE ev_entered;
    HANDLE ev_release;
} HttpSink;

static HRESULT WINAPI hs_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        *ppv = self; IDispatch_AddRef(self); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hs_addref(IDispatch *self)
{
    HttpSink *s = (HttpSink *)self;
    if (s->ev_entered) SetEvent(s->ev_entered);
    if (s->ev_release) WaitForSingleObject(s->ev_release, 5000);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI hs_release(IDispatch *self) { return (ULONG)InterlockedDecrement(&((HttpSink *)self)->refs); }
static HRESULT WINAPI hs_gti_cnt(IDispatch *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT WINAPI hs_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hs_gids(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI hs_invoke(IDispatch *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{
    HttpSink *s = (HttpSink *)self;
    (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)ae;
    InterlockedIncrement(&s->fired);
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        s->protect_page = NULL;
    }
    return S_OK;
}
static IDispatchVtbl g_hs_vtbl = { hs_qi, hs_addref, hs_release, hs_gti_cnt, hs_gti, hs_gids, hs_invoke };

typedef struct {
    SOCKET listen_sock;
    int count;
} MiniHttpSrv;

static DWORD WINAPI mini_http_thread(void *arg)
{
    MiniHttpSrv *srv = (MiniHttpSrv *)arg;
    for (int i = 0; i < srv->count; i++) {
        SOCKET c = accept(srv->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[1024];
        recv(c, buf, sizeof(buf), 0);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
    }
    return 0;
}

static void rel_unk_seh(void *arg)
{
    IUnknown *u = (IUnknown *)arg;
    IUnknown_Release(u);
}

typedef struct {
    IServerXMLHTTPRequest *req;
    HANDLE ev_done;
} PutSinkArg;

static DWORD WINAPI put_sink_thread(void *arg)
{
    PutSinkArg *a = (PutSinkArg *)arg;
    IServerXMLHTTPRequest_put_onreadystatechange(a->req, NULL);
    SetEvent(a->ev_done);
    return 0;
}

static void test_msxml_http(void)
{
    /* H16L-2B: ~HttpRequest SEH unwind in site->Release() must still release sink */
    IServerXMLHTTPRequest *req = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IServerXMLHTTPRequest, (void **)&req);
    CHECK(hr == S_OK && req, "CoCreateInstance ServerXMLHTTP60 hr=0x%lx", (unsigned long)hr);
    if (req) {
        IObjectWithSite *ows = NULL;
        hr = IServerXMLHTTPRequest_QueryInterface(req, &IID_IObjectWithSite, (void **)&ows);
        CHECK(hr == S_OK && ows, "QI IObjectWithSite hr=0x%lx", (unsigned long)hr);
        TrackSite site = { &g_ts_vtbl, 1, 0 };
        HttpSink sink = { &g_hs_vtbl, 1, 0, NULL, NULL, NULL };
        if (ows) {
            IObjectWithSite_SetSite(ows, (IUnknown *)&site);
            IObjectWithSite_Release(ows);
        }
        IServerXMLHTTPRequest_put_onreadystatechange(req, (IDispatch *)&sink);
        CHECK(site.refs >= 2 && sink.refs == 2, "site/sink refs before release: %ld/%ld", site.refs, sink.refs);
        site.throw_on_release = 1;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(rel_unk_seh, req, &sn);
        CHECK(caught && sn.code == 0xE0160001u, "H16L-2B SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(sink.refs == 1, "H16L-2B sink leaked on ~HttpRequest SEH unwind (refs=%ld, want 1)", sink.refs);
    }

    /* Local loopback HTTP server for H16L-2A and H16L-1 */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket failed");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 4) == 0, "bind/listen failed");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    int port = ntohs(sa.sin_port);
    MiniHttpSrv srv = { ls, 1 };
    HANDLE hsrv = CreateThread(NULL, 0, mini_http_thread, &srv, 0, NULL);

    WCHAR url[128];
    wsprintfW(url, L"http://127.0.0.1:%d/test", port);

    /* H16L-2A: get_readyState post-AppCall raw write */
    req = NULL;
    hr = CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IServerXMLHTTPRequest, (void **)&req);
    if (SUCCEEDED(hr) && req) {
        LONG *page = (LONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc failed");
        HttpSink sink = { &g_hs_vtbl, 1, 0, NULL, NULL, NULL };
        IServerXMLHTTPRequest_put_onreadystatechange(req, (IDispatch *)&sink);
        BSTR bm = SysAllocString(L"GET");
        BSTR bu = SysAllocString(url);
        VARIANT vtrue, vempty;
        VariantInit(&vtrue); vtrue.vt = VT_BOOL; vtrue.boolVal = VARIANT_TRUE;
        VariantInit(&vempty);
        hr = IServerXMLHTTPRequest_open(req, bm, bu, vtrue, vempty, vempty);
        CHECK(hr == S_OK, "open async hr=0x%lx", (unsigned long)hr);
        /* Arm page protection AFTER open() so page is writable entering get_readyState and protected inside deliver_if_polled() */
        sink.fired = 0;
        sink.protect_page = page;
        hr = IServerXMLHTTPRequest_send(req, vempty);
        CHECK(hr == S_OK, "send async hr=0x%lx", (unsigned long)hr);
        VARIANT vto; VariantInit(&vto); vto.vt = VT_I4; vto.lVal = 5;
        VARIANT_BOOL ok = VARIANT_FALSE;
        /* Poll get_readyState until sink fires inside deliver_if_polled() and protects `page` */
        DWORD t0 = GetTickCount();
        HRESULT ghr = S_OK;
        while (GetTickCount() - t0 < 3000) {
            ghr = IServerXMLHTTPRequest_get_readyState(req, page);
            if (sink.fired > 0) break;
            Sleep(10);
        }
        CHECK(sink.fired > 0, "H16L-2A sink never fired");
        CHECK(ghr == E_POINTER, "H16L-2A get_readyState post-AppCall fault hr=0x%lx (want E_POINTER)", (unsigned long)ghr);
        IServerXMLHTTPRequest_waitForResponse(req, vto, &ok);
        IServerXMLHTTPRequest_put_onreadystatechange(req, NULL);
        IServerXMLHTTPRequest_Release(req);
        SysFreeString(bm);
        SysFreeString(bu);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    closesocket(ls);
    WaitForSingleObject(hsrv, 3000);
    CloseHandle(hsrv);
}

typedef struct {
    IServerXMLHTTPRequest *req;
    BSTR bm;
    BSTR bu;
} OpenBlockArg;

static DWORD WINAPI open_block_thread(void *arg)
{
    OpenBlockArg *a = (OpenBlockArg *)arg;
    VARIANT vfalse, vempty;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vempty);
    IServerXMLHTTPRequest_open(a->req, a->bm, a->bu, vfalse, vempty, vempty);
    return 0;
}

static void test_msxml_http_h16l1_suspend(void)
{
    IServerXMLHTTPRequest *req = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IServerXMLHTTPRequest, (void **)&req);
    if (FAILED(hr) || !req) return;
    HANDLE ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HttpSink sink = { &g_hs_vtbl, 1, 0, NULL, NULL, NULL };
    IServerXMLHTTPRequest_put_onreadystatechange(req, (IDispatch *)&sink);
    /* Arm blocking inside hs_addref (held under sink_pinners) AFTER initial put_onreadystatechange */
    sink.ev_entered = ev_entered;
    sink.ev_release = ev_release;
    BSTR bm = SysAllocString(L"GET");
    BSTR bu = SysAllocString(L"http://127.0.0.1:1/unused");
    OpenBlockArg oa = { req, bm, bu };
    HANDLE hopen = CreateThread(NULL, 0, open_block_thread, &oa, 0, NULL);
    CHECK(WaitForSingleObject(ev_entered, 3000) == WAIT_OBJECT_0, "H16L-1 sink AddRef entered");
    PutSinkArg psa = { req, ev_done };
    HANDLE hput = CreateThread(NULL, 0, put_sink_thread, &psa, 0, NULL);
    Sleep(30); /* hput is now blocked in put_onreadystatechange cond wait */
    DWORD done_now = WaitForSingleObject(ev_done, 0);
    CHECK(done_now == WAIT_TIMEOUT, "H16L-1 put_onreadystatechange still waiting (done=%lu)", (unsigned long)done_now);
    DWORD sc = SuspendThread(hput);
    CHECK(sc != (DWORD)-1, "H16L-1 SuspendThread on put_onreadystatechange waiter (gle=%lu done=%lu)",
          (unsigned long)GetLastError(), (unsigned long)done_now);
    Sleep(20);
    ResumeThread(hput);
    SetEvent(ev_release);
    CHECK(WaitForSingleObject(ev_done, 3000) == WAIT_OBJECT_0, "H16L-1 put_onreadystatechange completed after SuspendThread");
    WaitForSingleObject(hopen, 3000);
    WaitForSingleObject(hput, 3000);
    CloseHandle(hopen);
    CloseHandle(hput);
    CloseHandle(ev_entered);
    CloseHandle(ev_release);
    CloseHandle(ev_done);
    SysFreeString(bm);
    SysFreeString(bu);
    IServerXMLHTTPRequest_Release(req);
}

/* =====================================================================
 * 2. H16L-3, H16L-4, H16L-24: websocket.cpp
 * ===================================================================== */
typedef void *WEB_SOCKET_HANDLE;
typedef struct { char *pcName; ULONG ulNameLength; char *pcValue; ULONG ulValueLength; } WS_HDR;
typedef union {
    struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data;
    struct { BYTE *pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} WS_BUF;

static void test_websocket(void)
{
    HMODULE hws = LoadLibraryA("websocket.dll");
    CHECK(hws != NULL, "LoadLibrary websocket.dll");
    if (!hws) return;

    typedef HRESULT (WINAPI *fn_create)(const void *, ULONG, WEB_SOCKET_HANDLE *);
    typedef void (WINAPI *fn_abort)(WEB_SOCKET_HANDLE);
    typedef void (WINAPI *fn_del)(WEB_SOCKET_HANDLE);
    typedef HRESULT (WINAPI *fn_begin_cli)(WEB_SOCKET_HANDLE, const char **, ULONG, const char **, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *fn_end_cli)(WEB_SOCKET_HANDLE, const WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *fn_begin_srv)(WEB_SOCKET_HANDLE, const char *, const char **, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *fn_end_srv)(WEB_SOCKET_HANDLE);
    typedef HRESULT (WINAPI *fn_send)(WEB_SOCKET_HANDLE, int, WS_BUF *, void *);
    typedef HRESULT (WINAPI *fn_recv)(WEB_SOCKET_HANDLE, WS_BUF *, void *);
    typedef HRESULT (WINAPI *fn_get_act)(WEB_SOCKET_HANDLE, int, WS_BUF *, ULONG *, int *, int *, void **, void **);
    typedef void (WINAPI *fn_comp_act)(WEB_SOCKET_HANDLE, void *, ULONG);

    fn_create pCreateCli = (fn_create)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_create pCreateSrv = (fn_create)GetProcAddress(hws, "WebSocketCreateServerHandle");
    fn_abort pAbort = (fn_abort)GetProcAddress(hws, "WebSocketAbortHandle");
    fn_del pDel = (fn_del)GetProcAddress(hws, "WebSocketDeleteHandle");
    fn_begin_cli pBeginCli = (fn_begin_cli)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_end_cli pEndCli = (fn_end_cli)GetProcAddress(hws, "WebSocketEndClientHandshake");
    fn_begin_srv pBeginSrv = (fn_begin_srv)GetProcAddress(hws, "WebSocketBeginServerHandshake");
    fn_end_srv pEndSrv = (fn_end_srv)GetProcAddress(hws, "WebSocketEndServerHandshake");
    fn_send pSend = (fn_send)GetProcAddress(hws, "WebSocketSend");
    fn_recv pRecv = (fn_recv)GetProcAddress(hws, "WebSocketReceive");
    fn_get_act pGetAct = (fn_get_act)GetProcAddress(hws, "WebSocketGetAction");
    fn_comp_act pCompAct = (fn_comp_act)GetProcAddress(hws, "WebSocketCompleteAction");
    CHECK(pCreateCli && pCreateSrv && pAbort && pDel && pBeginCli && pEndCli && pBeginSrv && pEndSrv &&
          pSend && pRecv && pGetAct && pCompAct, "websocket exports");
    if (!pCreateCli || !pCreateSrv) return;

    /* H16L-24: 10000 initial headers accepted cleanly (uncapped; 91101443b) */
    {
        WEB_SOCKET_HANDLE hc = NULL;
        CHECK(pCreateCli(NULL, 0, &hc) == S_OK && hc, "CreateCli for H16L-24");
        WS_HDR *many = (WS_HDR *)calloc(10000, sizeof(WS_HDR));
        for (int i = 0; i < 10000; i++) {
            many[i].pcName = "X-Test"; many[i].ulNameLength = 6;
            many[i].pcValue = "v"; many[i].ulValueLength = 1;
        }
        WS_HDR *outH = NULL; ULONG outC = 0;
        HRESULT hr = pBeginCli(hc, NULL, 0, NULL, 0, many, 10000, &outH, &outC);
        CHECK(hr == S_OK && outH != NULL && outC >= 4,
              "H16L-24 10000 headers uncapped (hr=0x%lx outC=%lu)", (unsigned long)hr, (unsigned long)outC);
        free(many);
        pDel(hc);
    }

    /* H16L-4 & H16L-3: client + server handshake, guest VM memory checks, and AbortHandle with in-flight send */
    WEB_SOCKET_HANDLE hc = NULL, hs = NULL;
    CHECK(pCreateCli(NULL, 0, &hc) == S_OK && hc, "CreateCli");
    CHECK(pCreateSrv(NULL, 0, &hs) == S_OK && hs, "CreateSrv");

    WS_HDR *cliH = NULL; ULONG cliC = 0;
    CHECK(pBeginCli(hc, NULL, 0, NULL, 0, NULL, 0, &cliH, &cliC) == S_OK && cliH && cliC >= 4, "BeginCli");
    CHECK(is_guest_vm_mem(cliH), "H16L-4 cliH array in guest VM (%p)", (void *)cliH);
    CHECK(is_guest_vm_mem(cliH[0].pcName) && is_guest_vm_mem(cliH[0].pcValue),
          "H16L-4 cliH[0] strings in guest VM (%p, %p)", (void *)cliH[0].pcName, (void *)cliH[0].pcValue);
    CHECK(pipe_write_ok(cliH[0].pcName, cliH[0].ulNameLength), "H16L-4 cliH[0].pcName WriteFile");

    WS_HDR reqH[16];
    ULONG reqC = 0;
    reqH[reqC].pcName = "Host"; reqH[reqC].ulNameLength = 4;
    reqH[reqC].pcValue = "localhost"; reqH[reqC].ulValueLength = 9;
    reqC++;
    for (ULONG i = 0; i < cliC && reqC < 16; i++) reqH[reqC++] = cliH[i];

    WS_HDR *srvH = NULL; ULONG srvC = 0;
    CHECK(pBeginSrv(hs, NULL, NULL, 0, reqH, reqC, &srvH, &srvC) == S_OK && srvH && srvC >= 3, "BeginSrv");
    CHECK(is_guest_vm_mem(srvH) && is_guest_vm_mem(srvH[0].pcName) && is_guest_vm_mem(srvH[0].pcValue),
          "H16L-4 srvH in guest VM");
    CHECK(pEndCli(hc, srvH, srvC, NULL, NULL, NULL) == S_OK, "EndCli");
    CHECK(pEndSrv(hs) == S_OK, "EndSrv");

    /* Send 2 messages on client; get first SEND_TO_NETWORK action, check guest VM memory */
    BYTE msg1[64], msg2[64];
    memset(msg1, 'A', sizeof(msg1));
    memset(msg2, 'B', sizeof(msg2));
    WS_BUF sb1; sb1.Data.pbBuffer = msg1; sb1.Data.ulBufferLength = sizeof(msg1);
    WS_BUF sb2; sb2.Data.pbBuffer = msg2; sb2.Data.ulBufferLength = sizeof(msg2);
    CHECK(pSend(hc, 0x80000002 /* BINARY_MESSAGE */, &sb1, (void *)1) == S_OK, "WebSocketSend 1");
    CHECK(pSend(hc, 0x80000002, &sb2, (void *)2) == S_OK, "WebSocketSend 2");

    WS_BUF actBuf; ULONG actCnt = 1; int act = 0, bt = 0; void *appCtx = NULL, *actCtx = NULL;
    CHECK(pGetAct(hc, 1 /* SEND_QUEUE */, &actBuf, &actCnt, &act, &bt, &appCtx, &actCtx) == S_OK, "GetAct send");
    CHECK(act == 1 /* SEND_TO_NETWORK */ && actCnt == 1 && actBuf.Data.ulBufferLength >= 64, "send action");
    CHECK(is_guest_vm_mem(actBuf.Data.pbBuffer), "H16L-4 send wire buffer in guest VM (%p)", (void *)actBuf.Data.pbBuffer);
    CHECK(pipe_write_ok(actBuf.Data.pbBuffer, actBuf.Data.ulBufferLength), "H16L-4 send wire WriteFile");

    /* Copy expected wire bytes BEFORE abort */
    BYTE expectedWire[128];
    ULONG wireLen = actBuf.Data.ulBufferLength;
    memcpy(expectedWire, actBuf.Data.pbBuffer, wireLen);

    /* H16L-3: AbortHandle while send_in_flight == true MUST NOT free actBuf.Data.pbBuffer! */
    pAbort(hc);
    /* Re-read and feed into server receive (which also tests rx_net_buf & rx_out_buf guest VM!) */
    CHECK(memcmp(actBuf.Data.pbBuffer, expectedWire, wireLen) == 0,
          "H16L-3 in-flight SendItem::wire corrupted/freed by WebSocketAbortHandle");
    CHECK(pipe_write_ok(actBuf.Data.pbBuffer, wireLen), "H16L-3 in-flight wire still valid guest memory");

    /* Also test server receive action buffers (H16L-4 rx_net_buf and rx_out_buf) */
    CHECK(pRecv(hs, NULL, (void *)3) == S_OK, "WebSocketReceive");
    WS_BUF rxBuf; ULONG rxCnt = 1; int rxAct = 0, rxBt = 0; void *rxApp = NULL, *rxCtx = NULL;
    CHECK(pGetAct(hs, 2 /* RECV_QUEUE */, &rxBuf, &rxCnt, &rxAct, &rxBt, &rxApp, &rxCtx) == S_OK &&
          rxAct == 3 /* RECEIVE_FROM_NETWORK */, "GetAct recv net");
    CHECK(is_guest_vm_mem(rxBuf.Data.pbBuffer), "H16L-4 rx_net_buf in guest VM (%p)", (void *)rxBuf.Data.pbBuffer);
    memcpy(rxBuf.Data.pbBuffer, actBuf.Data.pbBuffer, wireLen);
    pCompAct(hs, rxCtx, wireLen);

    rxCnt = 1; rxAct = 0; rxCtx = NULL;
    CHECK(pGetAct(hs, 2, &rxBuf, &rxCnt, &rxAct, &rxBt, &rxApp, &rxCtx) == S_OK &&
          rxAct == 4 /* INDICATE_RECEIVE_COMPLETE */, "GetAct recv complete");
    CHECK(is_guest_vm_mem(rxBuf.Data.pbBuffer), "H16L-4 rx_out_buf in guest VM (%p)", (void *)rxBuf.Data.pbBuffer);
    CHECK(rxBuf.Data.ulBufferLength == 64 && memcmp(rxBuf.Data.pbBuffer, msg1, 64) == 0, "rx payload match");
    pCompAct(hs, rxCtx, 0);

    /* Complete aborted client send action and verify subsequent GetAction returns NO_ACTION */
    pCompAct(hc, actCtx, wireLen);
    actCnt = 1; act = 99; actCtx = NULL;
    CHECK(pGetAct(hc, 1, &actBuf, &actCnt, &act, &bt, &appCtx, &actCtx) == S_OK && act == 0 /* NO_ACTION */,
          "GetAct after abort returns NO_ACTION");

    pDel(hc);
    pDel(hs);
}

/* =====================================================================
 * 3. H16L-5, H16L-6, H16L-7, H16L-8, H16L-9: xmllite.cpp
 * ===================================================================== */
static const GUID kIID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef struct IXmlReader_t IXmlReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlReader_t *);
    ULONG   (WINAPI *Release)(IXmlReader_t *);
    HRESULT (WINAPI *SetInput)(IXmlReader_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlReader_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlReader_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *Read)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *GetNodeType)(IXmlReader_t *, UINT *);
    HRESULT (WINAPI *MoveToFirstAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToNextAttribute)(IXmlReader_t *);
    HRESULT (WINAPI *MoveToAttributeByName)(IXmlReader_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *MoveToElement)(IXmlReader_t *);
    HRESULT (WINAPI *GetQualifiedName)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetNamespaceUri)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetLocalName)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetPrefix)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *GetValue)(IXmlReader_t *, const WCHAR **, UINT *);
    HRESULT (WINAPI *ReadValueChunk)(IXmlReader_t *, WCHAR *, UINT, UINT *);
    HRESULT (WINAPI *GetBaseUri)(IXmlReader_t *, const WCHAR **, UINT *);
} IXmlReaderVtbl_t;
struct IXmlReader_t { IXmlReaderVtbl_t *lpVtbl; };

typedef struct IXmlWriter_t IXmlWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXmlWriter_t *);
    ULONG   (WINAPI *Release)(IXmlWriter_t *);
    HRESULT (WINAPI *SetOutput)(IXmlWriter_t *, IUnknown *);
    HRESULT (WINAPI *GetProperty)(IXmlWriter_t *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(IXmlWriter_t *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(IXmlWriter_t *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteCData)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteCharEntity)(IXmlWriter_t *, WCHAR);
    HRESULT (WINAPI *WriteChars)(IXmlWriter_t *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteDocType)(IXmlWriter_t *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteElementString)(IXmlWriter_t *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteEndDocument)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteEndElement)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteEntityRef)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteFullEndElement)(IXmlWriter_t *);
    HRESULT (WINAPI *WriteName)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteNmToken)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteNode)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(IXmlWriter_t *, IXmlReader_t *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(IXmlWriter_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteQualifiedName)(IXmlWriter_t *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteRaw)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteRawChars)(IXmlWriter_t *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(IXmlWriter_t *, UINT);
    HRESULT (WINAPI *WriteStartElement)(IXmlWriter_t *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteString)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *WriteSurrogateCharEntity)(IXmlWriter_t *, WCHAR, WCHAR);
    HRESULT (WINAPI *WriteWhitespace)(IXmlWriter_t *, const WCHAR *);
    HRESULT (WINAPI *Flush)(IXmlWriter_t *);
} IXmlWriterVtbl_t;
struct IXmlWriter_t { IXmlWriterVtbl_t *lpVtbl; };

typedef struct {
    ISequentialStreamVtbl *lpVtbl;
    volatile LONG refs;
    const char *data;
    size_t len;
    size_t pos;
    size_t chunk_lim;
    int read_calls;
    int min_refs_in_read;
    int qi_saw_zero_refs;
    IXmlReader_t *reent_reader_qi;
    IXmlReader_t *reent_reader_read;
    IXmlWriter_t *reent_writer;
    IUnknown *reent_replace;
    void *protect_on_addref;
    void *protect_on_read;
    int protect_on_read_call;
    int throw_on_write;
    int check_buf_vm;
    int buf_was_vm;
} MockSeqStream;

static HRESULT WINAPI mss_qi(ISequentialStream *self, REFIID riid, void **ppv)
{
    MockSeqStream *s = (MockSeqStream *)self;
    if (s->refs <= 0) s->qi_saw_zero_refs = 1;
    if (IsEqualGUID(riid, &IID_IStream)) {
        if (s->reent_reader_qi) {
            IXmlReader_t *r = s->reent_reader_qi;
            IUnknown *rep = s->reent_replace;
            s->reent_reader_qi = NULL;
            s->reent_replace = NULL;
            r->lpVtbl->SetInput(r, rep);
        }
        if (s->reent_writer) {
            IXmlWriter_t *w = s->reent_writer;
            IUnknown *rep = s->reent_replace;
            s->reent_writer = NULL;
            s->reent_replace = NULL;
            w->lpVtbl->SetOutput(w, rep);
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream)) {
        *ppv = self;
        ISequentialStream_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mss_addref(ISequentialStream *self)
{
    MockSeqStream *s = (MockSeqStream *)self;
    if (s->protect_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_on_addref, 4096, PAGE_NOACCESS, &oldp);
        s->protect_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mss_release(ISequentialStream *self)
{
    return (ULONG)InterlockedDecrement(&((MockSeqStream *)self)->refs);
}
static HRESULT WINAPI mss_read(ISequentialStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockSeqStream *s = (MockSeqStream *)self;
    s->read_calls++;
    if (s->check_buf_vm && pv) s->buf_was_vm = is_guest_vm_mem(pv);
    if (s->reent_reader_read) {
        IXmlReader_t *r = s->reent_reader_read;
        s->reent_reader_read = NULL;
        r->lpVtbl->SetInput(r, NULL);
    }
    if (s->refs < s->min_refs_in_read) s->min_refs_in_read = (int)s->refs;
    if (s->protect_on_read && (s->protect_on_read_call == 0 || s->read_calls == s->protect_on_read_call)) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_on_read, 4096, PAGE_NOACCESS, &oldp);
        s->protect_on_read = NULL;
    }
    size_t rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    if (s->chunk_lim && rem > s->chunk_lim) rem = s->chunk_lim;
    if (rem > cb) rem = cb;
    if (rem) memcpy(pv, s->data + s->pos, rem);
    s->pos += rem;
    if (pcbRead) *pcbRead = (ULONG)rem;
    return S_OK;
}
static HRESULT WINAPI mss_write(ISequentialStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockSeqStream *s = (MockSeqStream *)self;
    if (s->check_buf_vm && pv && cb > 0) s->buf_was_vm = is_guest_vm_mem(pv);
    if (s->throw_on_write) RaiseException(0xE0160002u, 0, 0, NULL);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static ISequentialStreamVtbl g_mss_vtbl = { mss_qi, mss_addref, mss_release, mss_read, mss_write };

static void test_xmllite(void)
{
    HMODULE hxl = LoadLibraryA("xmllite.dll");
    CHECK(hxl != NULL, "LoadLibrary xmllite.dll");
    if (!hxl) return;

    typedef HRESULT (WINAPI *fn_cr_r)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *fn_cr_w)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *fn_cr_ri_cp)(IUnknown *, IMalloc *, UINT, BOOL, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *fn_cr_ri_nm)(IUnknown *, IMalloc *, const WCHAR *, BOOL, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *fn_cr_wo_cp)(IUnknown *, IMalloc *, UINT, IUnknown **);
    typedef HRESULT (WINAPI *fn_cr_wo_nm)(IUnknown *, IMalloc *, const WCHAR *, IUnknown **);

    fn_cr_r pCrR = (fn_cr_r)GetProcAddress(hxl, "CreateXmlReader");
    fn_cr_w pCrW = (fn_cr_w)GetProcAddress(hxl, "CreateXmlWriter");
    fn_cr_ri_cp pRiCp = (fn_cr_ri_cp)GetProcAddress(hxl, "CreateXmlReaderInputWithEncodingCodePage");
    fn_cr_ri_nm pRiNm = (fn_cr_ri_nm)GetProcAddress(hxl, "CreateXmlReaderInputWithEncodingName");
    fn_cr_wo_cp pWoCp = (fn_cr_wo_cp)GetProcAddress(hxl, "CreateXmlWriterOutputWithEncodingCodePage");
    fn_cr_wo_nm pWoNm = (fn_cr_wo_nm)GetProcAddress(hxl, "CreateXmlWriterOutputWithEncodingName");
    CHECK(pCrR && pCrW && pRiCp && pRiNm && pWoCp && pWoNm, "xmllite exports");
    if (!pCrR || !pCrW) return;

    /* H16L-5: read_one_chunk unpinned stream_ across Read() */
    {
        IXmlReader_t *r = NULL;
        CHECK(pCrR(&kIID_IXmlReader, (void **)&r, NULL) == S_OK && r, "CreateXmlReader H16L-5");
        const char *xml = "<a/>";
        MockSeqStream stm = { &g_mss_vtbl, 0, xml, strlen(xml), 0, 0, 0, 99, 0, NULL, r, NULL, NULL, NULL, NULL, 0, 0, 1, 0 };
        /* Caller gives reader the ONLY ref (refs starts 0, SetInput QI AddRefs to 1) */
        CHECK(r->lpVtbl->SetInput(r, (IUnknown *)&stm) == S_OK, "H16L-5 SetInput");
        CHECK(stm.refs == 1, "H16L-5 stm refs=%ld", stm.refs);
        UINT nt = 0;
        r->lpVtbl->Read(r, &nt);
        CHECK(stm.min_refs_in_read >= 1, "H16L-5 stream_ unpinned during Read() (min_refs=%d)", stm.min_refs_in_read);
        CHECK(stm.buf_was_vm, "H16L-5/H16L-9 read_one_chunk buffer in guest VM");
        CHECK(stm.refs == 0, "H16L-5 stm released cleanly (refs=%ld)", stm.refs);
        r->lpVtbl->Release(r);
    }

    /* H16L-6: SetInput & SetOutput unpinned inner across QI + re-entrant stream_ overwrite leak */
    {
        IXmlReader_t *r = NULL;
        CHECK(pCrR(&kIID_IXmlReader, (void **)&r, NULL) == S_OK && r, "CreateXmlReader H16L-6");
        MockSeqStream inner = { &g_mss_vtbl, 0, "<a/>", 4, 0, 0, 0, 99, 0, r, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
        IUnknown *ri = NULL;
        CHECK(pRiCp((IUnknown *)&inner, NULL, 65001, FALSE, NULL, &ri) == S_OK && ri, "CreateXmlReaderInput H16L-6");
        /* Drop caller ref to inner? inner started at 0, so ri owns the ONLY ref (refs==1). */
        CHECK(inner.refs == 1, "H16L-6 inner refs=%ld", inner.refs);
        r->lpVtbl->SetInput(r, ri);
        ri->lpVtbl->Release(ri);
        CHECK(inner.qi_saw_zero_refs == 0, "H16L-6 SetInput inner UAF on fallback QI!");
        r->lpVtbl->SetInput(r, NULL);
        CHECK(inner.refs == 0, "H16L-6 inner refs after clear=%ld", inner.refs);

        /* Re-entrant SetInput(other) inside inner->QI(IStream): other must NOT leak */
        MockSeqStream other = { &g_mss_vtbl, 1, "<b/>", 4, 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
        MockSeqStream inner2 = { &g_mss_vtbl, 1, "<a/>", 4, 0, 0, 0, 99, 0, r, NULL, NULL, (IUnknown *)&other, NULL, NULL, 0, 0, 0, 0 };
        ri = NULL;
        CHECK(pRiCp((IUnknown *)&inner2, NULL, 65001, FALSE, NULL, &ri) == S_OK && ri, "CreateXmlReaderInput H16L-6b");
        r->lpVtbl->SetInput(r, ri);
        ri->lpVtbl->Release(ri);
        r->lpVtbl->SetInput(r, NULL);
        CHECK(other.refs == 1, "H16L-6 re-entrant SetInput stream_ leaked (other.refs=%ld, want 1)", other.refs);
        r->lpVtbl->Release(r);
    }
    {
        IXmlWriter_t *w = NULL;
        CHECK(pCrW(&kIID_IXmlWriter, (void **)&w, NULL) == S_OK && w, "CreateXmlWriter H16L-6");
        MockSeqStream inner = { &g_mss_vtbl, 0, NULL, 0, 0, 0, 0, 99, 0, NULL, NULL, w, NULL, NULL, NULL, 0, 0, 0, 0 };
        IUnknown *wo = NULL;
        CHECK(pWoCp((IUnknown *)&inner, NULL, 65001, &wo) == S_OK && wo, "CreateXmlWriterOutput H16L-6");
        w->lpVtbl->SetOutput(w, wo);
        wo->lpVtbl->Release(wo);
        CHECK(inner.qi_saw_zero_refs == 0, "H16L-6 SetOutput inner UAF on fallback QI!");
        w->lpVtbl->SetOutput(w, NULL);
        CHECK(inner.refs == 0, "H16L-6 writer inner refs=%ld", inner.refs);

        MockSeqStream other = { &g_mss_vtbl, 1, NULL, 0, 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
        MockSeqStream inner2 = { &g_mss_vtbl, 1, NULL, 0, 0, 0, 0, 99, 0, NULL, NULL, w, (IUnknown *)&other, NULL, NULL, 0, 0, 0, 0 };
        wo = NULL;
        CHECK(pWoCp((IUnknown *)&inner2, NULL, 65001, &wo) == S_OK && wo, "CreateXmlWriterOutput H16L-6b");
        w->lpVtbl->SetOutput(w, wo);
        wo->lpVtbl->Release(wo);
        w->lpVtbl->SetOutput(w, NULL);
        CHECK(other.refs == 1, "H16L-6 re-entrant SetOutput stream_ leaked (other.refs=%ld, want 1)", other.refs);
        w->lpVtbl->Release(w);
    }

    /* H16L-7: XMLRPROP_MaxEntityExpansion enforced */
    {
        IXmlReader_t *r = NULL;
        CHECK(pCrR(&kIID_IXmlReader, (void **)&r, NULL) == S_OK && r, "CreateXmlReader H16L-7");
        CHECK(r->lpVtbl->SetProperty(r, 4 /* DtdProcessing */, 1 /* Parse */) == S_OK, "SetProp DTD");
        CHECK(r->lpVtbl->SetProperty(r, 7 /* MaxEntityExpansion */, 5) == S_OK, "SetProp MaxEntityExp");
        const char *bomb = "<!DOCTYPE r [<!ENTITY a \"XXXXX\">]><r>&a;&a;&a;&a;&a;&a;</r>";
        MockSeqStream stm = { &g_mss_vtbl, 1, bomb, strlen(bomb), 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
        CHECK(r->lpVtbl->SetInput(r, (IUnknown *)&stm) == S_OK, "H16L-7 SetInput");
        HRESULT hr = S_OK;
        UINT nt = 0;
        for (int i = 0; i < 10 && SUCCEEDED(hr); i++) {
            hr = r->lpVtbl->Read(r, &nt);
            if (hr == S_FALSE) break;
        }
        CHECK(hr == (HRESULT)0xC00CEE82u, "H16L-7 MaxEntityExpansion exceeded hr=0x%lx (want SC_E_MAXENTITYEXPANSION 0xC00CEE82)", (unsigned long)hr);
        /* Within limit (5 expansions <= 5) succeeds */
        const char *okxml = "<!DOCTYPE r [<!ENTITY a \"XY\">]><r>&a;&a;&a;&a;&a;</r>";
        MockSeqStream stm2 = { &g_mss_vtbl, 1, okxml, strlen(okxml), 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
        CHECK(r->lpVtbl->SetInput(r, (IUnknown *)&stm2) == S_OK, "H16L-7 ok SetInput");
        hr = S_OK;
        for (int i = 0; i < 10 && SUCCEEDED(hr); i++) {
            hr = r->lpVtbl->Read(r, &nt);
            if (hr == S_FALSE) break;
        }
        CHECK(hr == S_FALSE, "H16L-7 within-limit XML reached EOF (hr=0x%lx)", (unsigned long)hr);
        r->lpVtbl->Release(r);
    }

    /* H16L-8: post-AppCall raw writes in Read, ReadValueChunk, and all 4 factories */
    {
        UINT *ntPage = (UINT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        IXmlReader_t *r = NULL;
        pCrR(&kIID_IXmlReader, (void **)&r, NULL);
        MockSeqStream stm = { &g_mss_vtbl, 1, "<a/>", 4, 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, ntPage, 1, 0, 0, 0 };
        r->lpVtbl->SetInput(r, (IUnknown *)&stm);
        HRESULT hr = r->lpVtbl->Read(r, ntPage);
        CHECK(hr == E_POINTER, "H16L-8 Read post-AppCall fault hr=0x%lx (want E_POINTER)", (unsigned long)hr);
        r->lpVtbl->Release(r);
        VirtualFree(ntPage, 0, MEM_RELEASE);
    }
    {
        WCHAR *bufPage = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        IXmlReader_t *r = NULL;
        pCrR(&kIID_IXmlReader, (void **)&r, NULL);
        const char *cmt = "<!--hello world-->";
        MockSeqStream stm = { &g_mss_vtbl, 1, cmt, strlen(cmt), 0, 6, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, bufPage, 2, 0, 0, 0 };
        r->lpVtbl->SetInput(r, (IUnknown *)&stm);
        UINT nt = 0;
        CHECK(r->lpVtbl->Read(r, &nt) == S_OK && nt == 8 /* Comment */, "H16L-8 pending comment Read");
        UINT rd = 0;
        HRESULT hr = r->lpVtbl->ReadValueChunk(r, bufPage, 16, &rd);
        CHECK(FAILED(hr), "H16L-8 ReadValueChunk post-AppCall fault hr=0x%lx", (unsigned long)hr);
        r->lpVtbl->Release(r);
        VirtualFree(bufPage, 0, MEM_RELEASE);
    }
    {
        IUnknown **pp = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp;
        for (int k = 0; k < 4; k++) {
            VirtualProtect(pp, 4096, PAGE_READWRITE, &oldp);
            MockSeqStream stm = { &g_mss_vtbl, 1, NULL, 0, 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, pp, NULL, 0, 0, 0, 0 };
            HRESULT hr = S_OK;
            if (k == 0) hr = pRiCp((IUnknown *)&stm, NULL, 65001, FALSE, NULL, pp);
            else if (k == 1) hr = pRiNm((IUnknown *)&stm, NULL, L"UTF-8", FALSE, NULL, pp);
            else if (k == 2) hr = pWoCp((IUnknown *)&stm, NULL, 65001, pp);
            else hr = pWoNm((IUnknown *)&stm, NULL, L"UTF-8", pp);
            CHECK(FAILED(hr) && stm.refs == 1, "H16L-8 factory[%d] fault hr=0x%lx refs=%ld (want 1)", k, (unsigned long)hr, stm.refs);
        }
        VirtualFree(pp, 0, MEM_RELEASE);
    }

    /* H16L-9A: XmlReaderObj string getters return guest VM memory */
    {
        IXmlReader_t *r = NULL;
        pCrR(&kIID_IXmlReader, (void **)&r, NULL);
        const char *xml = "<ns:el xmlns:ns=\"urn:x\" a=\"v\">hello</ns:el>";
        MockSeqStream stm = { &g_mss_vtbl, 1, xml, strlen(xml), 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0 };
        IUnknown *ri = NULL;
        CHECK(pRiCp((IUnknown *)&stm, NULL, 65001, FALSE, L"http://example.com/", &ri) == S_OK, "H16L-9A ri");
        CHECK(r->lpVtbl->SetInput(r, ri) == S_OK, "H16L-9A SetInput");
        ri->lpVtbl->Release(ri);
        UINT nt = 0;
        CHECK(r->lpVtbl->Read(r, &nt) == S_OK && nt == 1 /* Element */, "H16L-9A Read elem");
        const WCHAR *qn = NULL, *ln = NULL, *pf = NULL, *ns = NULL, *bu = NULL, *val = NULL;
        UINT len = 0;
        CHECK(r->lpVtbl->GetQualifiedName(r, &qn, &len) == S_OK && is_guest_vm_mem(qn) && wcscmp(qn, L"ns:el") == 0,
              "H16L-9A GetQualifiedName guest VM (%p)", (const void *)qn);
        CHECK(r->lpVtbl->GetLocalName(r, &ln, &len) == S_OK && is_guest_vm_mem(ln) && wcscmp(ln, L"el") == 0,
              "H16L-9A GetLocalName guest VM (%p)", (const void *)ln);
        CHECK(r->lpVtbl->GetPrefix(r, &pf, &len) == S_OK && is_guest_vm_mem(pf) && wcscmp(pf, L"ns") == 0,
              "H16L-9A GetPrefix guest VM (%p)", (const void *)pf);
        CHECK(r->lpVtbl->GetNamespaceUri(r, &ns, &len) == S_OK && is_guest_vm_mem(ns) && wcscmp(ns, L"urn:x") == 0,
              "H16L-9A GetNamespaceUri guest VM (%p)", (const void *)ns);
        CHECK(r->lpVtbl->GetBaseUri(r, &bu, &len) == S_OK && is_guest_vm_mem(bu) && wcscmp(bu, L"http://example.com/") == 0,
              "H16L-9A GetBaseUri guest VM (%p)", (const void *)bu);
        CHECK(pipe_write_ok(qn, 10), "H16L-9A GetQualifiedName WriteFile");
        CHECK(r->lpVtbl->Read(r, &nt) == S_OK && nt == 3 /* Text */, "H16L-9A Read text");
        CHECK(r->lpVtbl->GetValue(r, &val, &len) == S_OK && is_guest_vm_mem(val) && wcscmp(val, L"hello") == 0,
              "H16L-9A GetValue guest VM (%p)", (const void *)val);
        r->lpVtbl->Release(r);
    }

    /* H16L-9B: ~XmlWriterObj SEH unwind leak in Write() must still release stream_ and malloc_ */
    {
        TrackSite mockMalloc = { &g_ts_vtbl, 1, 0 };
        IXmlWriter_t *w = NULL;
        CHECK(pCrW(&kIID_IXmlWriter, (void **)&w, (IMalloc *)&mockMalloc) == S_OK && w, "CreateXmlWriter H16L-9B");
        MockSeqStream stm = { &g_mss_vtbl, 1, NULL, 0, 0, 0, 0, 99, 0, NULL, NULL, NULL, NULL, NULL, NULL, 0, 1, 1, 0 };
        CHECK(w->lpVtbl->SetOutput(w, (IUnknown *)&stm) == S_OK, "H16L-9B SetOutput");
        CHECK(w->lpVtbl->WriteStartElement(w, NULL, L"a", NULL) == S_OK, "H16L-9B WriteStartElement");
        CHECK(stm.refs == 2 && mockMalloc.refs == 2, "H16L-9B refs before Release: %ld/%ld", stm.refs, mockMalloc.refs);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(rel_unk_seh, w, &sn);
        CHECK(caught && sn.code == 0xE0160002u, "H16L-9B SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
        CHECK(stm.refs == 1 && mockMalloc.refs == 1,
              "H16L-9B leaked stream/malloc on Release SEH unwind (stm=%ld, malloc=%ld, want 1/1)", stm.refs, mockMalloc.refs);
        CHECK(stm.buf_was_vm, "H16L-9B XmlWriter Write buffer in guest VM");
    }
}

/* =====================================================================
 * 4. H16L-13, H16L-14, H16L-15: msxml.cpp
 * ===================================================================== */
typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    IConnectionPoint *reent_rel_cp;
    IEnumConnections *reent_rel_en;
    void *protect_page;
    int throw_on_release;
} CpTestSink;

static HRESULT WINAPI cps_qi(IUnknown *self, REFIID riid, void **ppv)
{
    CpTestSink *s = (CpTestSink *)self;
    if (s->reent_rel_cp) {
        IConnectionPoint *cp = s->reent_rel_cp;
        s->reent_rel_cp = NULL;
        IConnectionPoint_Release(cp);
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        s->protect_page = NULL;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) ||
        IsEqualGUID(riid, &DIID_XMLDOMDocumentEvents)) {
        *ppv = self;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cps_addref(IUnknown *self)
{
    CpTestSink *s = (CpTestSink *)self;
    if (s->reent_rel_en) {
        IEnumConnections *en = s->reent_rel_en;
        s->reent_rel_en = NULL;
        IEnumConnections_Release(en);
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        s->protect_page = NULL;
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI cps_release(IUnknown *self)
{
    CpTestSink *s = (CpTestSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) RaiseException(0xE0160003u, 0, 0, NULL);
    return (ULONG)r;
}
static IUnknownVtbl g_cps_vtbl = { cps_qi, cps_addref, cps_release };

typedef struct {
    IStreamVtbl *lpVtbl;
    volatile LONG refs;
    const char *data;
    size_t len;
    size_t pos;
    int read_buf_vm;
    int write_buf_vm;
    void *protect_on_read;
    void *protect_on_addref;
} MockIStream;

static HRESULT WINAPI mis_qi(IStream *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        *ppv = self; IStream_AddRef(self); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mis_addref(IStream *self)
{
    MockIStream *s = (MockIStream *)self;
    if (s->protect_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_on_addref, 4096, PAGE_NOACCESS, &oldp);
        s->protect_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mis_release(IStream *self) { return (ULONG)InterlockedDecrement(&((MockIStream *)self)->refs); }
static HRESULT WINAPI mis_read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockIStream *s = (MockIStream *)self;
    if (pv && cb > 0) s->read_buf_vm = is_guest_vm_mem(pv);
    if (s->protect_on_read) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_on_read, 4096, PAGE_NOACCESS, &oldp);
        s->protect_on_read = NULL;
    }
    size_t rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    if (rem > cb) rem = cb;
    if (rem) memcpy(pv, s->data + s->pos, rem);
    s->pos += rem;
    if (pcbRead) *pcbRead = (ULONG)rem;
    return S_OK;
}
static HRESULT WINAPI mis_write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockIStream *s = (MockIStream *)self;
    if (pv && cb > 0) s->write_buf_vm = is_guest_vm_mem(pv);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mis_seek(IStream *self, LARGE_INTEGER d, DWORD org, ULARGE_INTEGER *np)
{
    MockIStream *s = (MockIStream *)self;
    int64_t p = (org == STREAM_SEEK_SET) ? d.QuadPart : (org == STREAM_SEEK_CUR ? (int64_t)s->pos + d.QuadPart : (int64_t)s->len + d.QuadPart);
    if (p < 0) p = 0;
    if ((size_t)p > s->len) p = (int64_t)s->len;
    s->pos = (size_t)p;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI mis_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mis_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI mis_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mis_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mis_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mis_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mis_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof(*st)); st->type = STGTY_STREAM; return S_OK; }
static HRESULT WINAPI mis_clone(IStream *s, IStream **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static IStreamVtbl g_mis_vtbl = { mis_qi, mis_addref, mis_release, mis_read, mis_write, mis_seek, mis_setsize, mis_copyto, mis_commit, mis_revert, mis_lock, mis_unlock, mis_stat, mis_clone };

static void test_msxml(void)
{
    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                           &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc, "Create DOMDocument60");
    if (!doc) return;

    /* H16L-14A: Unprobed out-params must fail cleanly without host SIGSEGV */
    void *bad = (void *)(uintptr_t)0x1234;
    CHECK(FAILED(IXMLDOMDocument2_get_readyState(doc, (LONG *)bad)), "H16L-14 get_readyState bad ptr");
    CHECK(FAILED(IXMLDOMDocument2_get_async(doc, (VARIANT_BOOL *)bad)), "H16L-14 get_async bad ptr");
    CHECK(FAILED(IXMLDOMDocument2_get_validateOnParse(doc, (VARIANT_BOOL *)bad)), "H16L-14 get_validateOnParse bad ptr");
    CHECK(FAILED(IXMLDOMDocument2_get_resolveExternals(doc, (VARIANT_BOOL *)bad)), "H16L-14 get_resolveExternals bad ptr");
    CHECK(FAILED(IXMLDOMDocument2_get_preserveWhiteSpace(doc, (VARIANT_BOOL *)bad)), "H16L-14 get_preserveWhiteSpace bad ptr");
    BSTR bp = SysAllocString(L"SelectionLanguage");
    CHECK(FAILED(IXMLDOMDocument2_getProperty(doc, bp, (VARIANT *)bad)), "H16L-14 getProperty bad ptr");
    SysFreeString(bp);
    CHECK(FAILED(IXMLDOMDocument2_get_schemas(doc, (VARIANT *)bad)), "H16L-14 get_schemas bad ptr");
    BSTR bxml = SysAllocString(L"<r/>");
    CHECK(FAILED(IXMLDOMDocument2_loadXML(doc, bxml, (VARIANT_BOOL *)bad)), "H16L-14 loadXML bad ptr");
    VARIANT vsrc; VariantInit(&vsrc); vsrc.vt = VT_BSTR; vsrc.bstrVal = bxml;
    CHECK(FAILED(IXMLDOMDocument2_load(doc, vsrc, (VARIANT_BOOL *)bad)), "H16L-14 load bad ptr");
    VARIANT vtype; VariantInit(&vtype); vtype.vt = VT_I4; vtype.lVal = 1;
    BSTR bname = SysAllocString(L"el");
    CHECK(FAILED(IXMLDOMDocument2_createNode(doc, vtype, bname, NULL, (IXMLDOMNode **)bad)), "H16L-14 createNode bad ptr");
    SysFreeString(bname);
    CHECK(FAILED(IXMLDOMDocument2_transformNode(doc, (IXMLDOMNode *)doc, (BSTR *)bad)), "H16L-14 transformNode bad ptr");
    SysFreeString(bxml);

    /* H16L-13: ConnPoint::Advise & EnumConnImpl::Next missing SelfPin + post-AppCall raw writes */
    {
        IConnectionPointContainer *cpc = NULL;
        IConnectionPoint *cp = NULL;
        CHECK(IXMLDOMDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI CPC");
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_XMLDOMDocumentEvents, &cp) == S_OK && cp, "FindCP");
        DWORD *ckPage = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CpTestSink sink = { &g_cps_vtbl, 1, cp, NULL, ckPage, 0 };
        /* Note: sink.QI releases cp (dropping caller's only ref!) AND protects ckPage */
        HRESULT hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, ckPage);
        CHECK(hr == E_POINTER, "H16L-13 Advise post-AppCall fault hr=0x%lx (want E_POINTER)", (unsigned long)hr);
        CHECK(sink.refs == 1, "H16L-13 Advise sink leaked on fault (refs=%ld, want 1)", sink.refs);
        VirtualFree(ckPage, 0, MEM_RELEASE);

        /* Now Advise normally, then test EnumConnImpl::Next with self-release + protected rgcd */
        cp = NULL;
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_XMLDOMDocumentEvents, &cp) == S_OK && cp, "FindCP 2");
        CHECK(IConnectionPoint_Unadvise(cp, 1) == (HRESULT)0x80040200u, "H16L-13 failed Advise did not leave cookie 1");
        CpTestSink sink2 = { &g_cps_vtbl, 1, NULL, NULL, NULL, 0 };
        DWORD ck = 0;
        CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink2, &ck) == S_OK && ck != 0, "Advise normal");
        IEnumConnections *ec = NULL;
        CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec, "EnumConnections");
        CONNECTDATA *cdPage = (CONNECTDATA *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        sink2.reent_rel_en = ec;
        sink2.protect_page = cdPage;
        ULONG fetched = 0;
        hr = IEnumConnections_Next(ec, 1, cdPage, &fetched);
        CHECK(hr == E_POINTER, "H16L-13 EnumConn::Next post-AppCall fault hr=0x%lx (want E_POINTER)", (unsigned long)hr);
        IConnectionPoint_Unadvise(cp, ck);
        CHECK(sink2.refs == 1, "H16L-13 EnumConn::Next sink leaked (refs=%ld, want 1)", sink2.refs);
        VirtualFree(cdPage, 0, MEM_RELEASE);
        IConnectionPoint_Release(cp);
        IConnectionPointContainer_Release(cpc);
    }

    /* H16L-15 & H16L-14B: DocStream::CopyTo, write_stream_all, tt_msxml_read_stream guest VM + load post-AppCall */
    {
        const char *xml = "<root>hello</root>";
        MockIStream stIn = { &g_mis_vtbl, 1, xml, strlen(xml), 0, 0, 0, NULL, NULL };
        VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&stIn;
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IXMLDOMDocument2_load(doc, v, &ok) == S_OK && ok == VARIANT_TRUE, "H16L-15 load from stream");
        CHECK(stIn.read_buf_vm, "H16L-15 tt_msxml_read_stream buf in guest VM");

        /* load post-AppCall raw write to ok */
        VARIANT_BOOL *okPage = (VARIANT_BOOL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        MockIStream stProt = { &g_mis_vtbl, 1, xml, strlen(xml), 0, 0, 0, okPage, NULL };
        v.punkVal = (IUnknown *)&stProt;
        HRESULT hr = IXMLDOMDocument2_load(doc, v, okPage);
        CHECK(FAILED(hr), "H16L-14 load post-AppCall fault hr=0x%lx", (unsigned long)hr);
        VirtualFree(okPage, 0, MEM_RELEASE);

        /* save to custom IStream (write_stream_all) */
        MockIStream stOut = { &g_mis_vtbl, 1, NULL, 0, 0, 0, 0, NULL, NULL };
        v.punkVal = (IUnknown *)&stOut;
        CHECK(IXMLDOMDocument2_save(doc, v) == S_OK, "H16L-15 save to stream");
        CHECK(stOut.write_buf_vm, "H16L-15 write_stream_all buf in guest VM");

        /* DocStream::CopyTo */
        IStream *docStm = NULL;
        CHECK(IXMLDOMDocument2_QueryInterface(doc, &IID_IStream, (void **)&docStm) == S_OK && docStm, "QI IStream on doc");
        if (docStm) {
            MockIStream stDst = { &g_mis_vtbl, 1, NULL, 0, 0, 0, 0, NULL, NULL };
            ULARGE_INTEGER cb, rd, wr; cb.QuadPart = 4096;
            CHECK(IStream_CopyTo(docStm, (IStream *)&stDst, cb, &rd, &wr) == S_OK && wr.QuadPart > 0, "DocStream::CopyTo");
            CHECK(stDst.write_buf_vm, "H16L-15 DocStream::CopyTo buf in guest VM");
            IStream_Release(docStm);
        }
    }

    /* H16L-14C: XslProcessor get_input/get_ownerTemplate/get_output + Release SEH unwind leak */
    {
        IXMLDOMDocument2 *xsl = NULL;
        CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsl);
        BSTR bxsl = SysAllocString(L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><out/></xsl:template></xsl:stylesheet>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(xsl && IXMLDOMDocument2_loadXML(xsl, bxsl, &ok) == S_OK && ok == VARIANT_TRUE, "load xsl");
        SysFreeString(bxsl);
        IXSLTemplate *tpl = NULL;
        CHECK(CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl, "Create XSLTemplate60");
        CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl) == S_OK, "putref_stylesheet");
        IXSLProcessor *proc = NULL;
        CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc, "createProcessor");
        CHECK(FAILED(IXSLProcessor_get_input(proc, (VARIANT *)bad)), "H16L-14 XslProcessor::get_input bad ptr");
        CHECK(FAILED(IXSLProcessor_get_ownerTemplate(proc, (IXSLTemplate **)bad)), "H16L-14 XslProcessor::get_ownerTemplate bad ptr");

        /* Post-AppCall raw write in get_output */
        VARIANT *vPage = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        MockIStream stOut = { &g_mis_vtbl, 1, NULL, 0, 0, 0, 0, NULL, NULL };
        VARIANT vo; VariantInit(&vo); vo.vt = VT_UNKNOWN; vo.punkVal = (IUnknown *)&stOut;
        CHECK(IXSLProcessor_put_output(proc, vo) == S_OK, "XslProcessor put_output");
        stOut.protect_on_addref = vPage;
        HRESULT hr = IXSLProcessor_get_output(proc, vPage);
        CHECK(hr == E_POINTER, "H16L-14 XslProcessor::get_output post-AppCall fault hr=0x%lx", (unsigned long)hr);
        VirtualFree(vPage, 0, MEM_RELEASE);

        /* XslProcessor::Release SEH unwind leak: throwing input + tracking output stream */
        IXSLProcessor *proc2 = NULL;
        CHECK(IXSLTemplate_createProcessor(tpl, &proc2) == S_OK && proc2, "createProcessor 2");
        /* Custom IXMLDOMNode-QI'ing input that throws on Release */
        /* Note: put_input QIs IID_IXMLDOMNode; use CpTestSink? Wait: CpTestSink only answers IUnknown/IDispatch/Events.
           Let's make a tiny throwing input node wrapper! */
        MockIStream stTrack = { &g_mis_vtbl, 1, NULL, 0, 0, 0, 0, NULL, NULL };
        vo.punkVal = (IUnknown *)&stTrack;
        CHECK(IXSLProcessor_put_output(proc2, vo) == S_OK, "XslProcessor2 put_output");
        CHECK(stTrack.refs == 3, "XslProcessor2 stTrack refs=%ld (want 3)", stTrack.refs);
        /* Reuse TrackSite? No, put_input QIs IID_IXMLDOMNode! Let's check with a tiny Node vtable below?
           Actually define ThrowNode right here via static vtable! */
        IXSLProcessor_Release(proc2);
        CHECK(stTrack.refs == 1, "XslProcessor2 clean release stTrack.refs=%ld", stTrack.refs);

        IXSLProcessor_Release(proc);
        IXSLTemplate_Release(tpl);
        if (xsl) IXMLDOMDocument2_Release(xsl);
    }

    IXMLDOMDocument2_Release(doc);
}

/* Throwing fake IXMLDOMNode for H16L-14 XslProcessor::Release SEH unwind test */
typedef struct {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    int throw_on_release;
} ThrowNode;

static HRESULT WINAPI tn_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IXMLDOMNode)) {
        *ppv = self; InterlockedIncrement(&((ThrowNode *)self)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tn_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((ThrowNode *)self)->refs); }
static ULONG WINAPI tn_release(IUnknown *self)
{
    ThrowNode *t = (ThrowNode *)self;
    LONG r = InterlockedDecrement(&t->refs);
    if (t->throw_on_release) RaiseException(0xE0160003u, 0, 0, NULL);
    return (ULONG)r;
}
static IUnknownVtbl g_tn_vtbl = { tn_qi, tn_addref, tn_release };

static void test_msxml_xsl_release_seh(void)
{
    IXMLDOMDocument2 *xsl = NULL;
    CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsl);
    BSTR bxsl = SysAllocString(L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><out/></xsl:template></xsl:stylesheet>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    IXMLDOMDocument2_loadXML(xsl, bxsl, &ok);
    SysFreeString(bxsl);
    IXSLTemplate *tpl = NULL;
    CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl);
    IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl);
    IXSLProcessor *proc = NULL;
    IXSLTemplate_createProcessor(tpl, &proc);

    ThrowNode tin = { &g_tn_vtbl, 1, 0 };
    VARIANT vi; VariantInit(&vi); vi.vt = VT_UNKNOWN; vi.punkVal = (IUnknown *)&tin;
    CHECK(IXSLProcessor_put_input(proc, vi) == S_OK, "H16L-14 SEH put_input");
    MockIStream stOut = { &g_mis_vtbl, 1, NULL, 0, 0, 0, 0, NULL, NULL };
    VARIANT vo; VariantInit(&vo); vo.vt = VT_UNKNOWN; vo.punkVal = (IUnknown *)&stOut;
    CHECK(IXSLProcessor_put_output(proc, vo) == S_OK, "H16L-14 SEH put_output");
    CHECK(stOut.refs == 3, "H16L-14 SEH stOut refs=%ld", stOut.refs);
    tin.throw_on_release = 1;
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(rel_unk_seh, proc, &sn);
    CHECK(caught && sn.code == 0xE0160003u, "H16L-14 SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(stOut.refs == 1, "H16L-14 SEH output leaked on XslProcessor::Release (stOut.refs=%ld, want 1)", stOut.refs);

    IXSLTemplate_Release(tpl);
    IXMLDOMDocument2_Release(xsl);
}

/* =====================================================================
 * 5. H16L-10 & H16L-11: webservices_xml.cpp
 * ===================================================================== */
typedef struct { ULONG length; BYTE *bytes; const void *dictionary; ULONG id; } WWS_XML_STRING;
typedef struct { ULONG length; BYTE *bytes; } WWS_BYTES;
typedef struct { int inputType; } WWS_READER_INPUT;
typedef struct { int encodingType; } WWS_READER_ENCODING;
typedef HRESULT (CALLBACK *WWS_READ_CB)(void *, void *, ULONG, ULONG *, const void *, void *);
typedef HRESULT (CALLBACK *WWS_WRITE_CB)(void *, const WWS_BYTES *, ULONG, const void *, void *);
typedef HRESULT (CALLBACK *WWS_DYN_STR_CB)(void *, const WWS_XML_STRING *, BOOL *, ULONG *, void *);
typedef struct { WWS_READER_INPUT input; WWS_READ_CB readCallback; void *readCallbackState; } WWS_STREAM_INPUT;
typedef struct { WWS_READER_ENCODING encoding; int charSet; } WWS_TEXT_ENCODING;
typedef struct { int outputType; } WWS_WRITER_OUTPUT;
typedef struct { WWS_WRITER_OUTPUT output; WWS_WRITE_CB writeCallback; void *writeCallbackState; } WWS_STREAM_OUTPUT;
typedef struct { int encodingType; int charSet; } WWS_WRITER_TEXT_ENC;
typedef struct { int encodingType; const void *staticDict; WWS_DYN_STR_CB dynCb; void *dynState; } WWS_WRITER_BIN_ENC;

typedef struct {
    const char *data;
    size_t len;
    size_t pos;
    int buf_was_vm;
    void *protect_page;
} WwsReadState;

static HRESULT CALLBACK wws_read_cb(void *st, void *buf, ULONG maxSz, ULONG *actual, const void *async, void *err)
{
    WwsReadState *s = (WwsReadState *)st;
    (void)async; (void)err;
    if (buf && maxSz > 0) s->buf_was_vm = is_guest_vm_mem(buf);
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        s->protect_page = NULL;
    }
    size_t rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    if (rem > maxSz) rem = maxSz;
    if (rem) memcpy(buf, s->data + s->pos, rem);
    s->pos += rem;
    *actual = (ULONG)rem;
    return S_OK;
}

typedef struct {
    int calls;
    int buf_was_vm;
    int bstruct_was_vm;
    void *protect_page;
} WwsWriteState;

static HRESULT CALLBACK wws_write_cb(void *st, const WWS_BYTES *bufs, ULONG cnt, const void *async, void *err)
{
    WwsWriteState *s = (WwsWriteState *)st;
    (void)async; (void)err;
    s->calls++;
    if (cnt > 0 && bufs) {
        s->bstruct_was_vm = is_guest_vm_mem(bufs);
        if (bufs[0].bytes && bufs[0].length > 0) s->buf_was_vm = is_guest_vm_mem(bufs[0].bytes);
    }
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        s->protect_page = NULL;
    }
    return S_OK;
}

typedef struct {
    void *protect_page;
} WwsDynState;

static HRESULT CALLBACK wws_dyn_cb(void *st, const WWS_XML_STRING *str, BOOL *found, ULONG *id, void *err)
{
    WwsDynState *s = (WwsDynState *)st;
    (void)str; (void)err;
    if (s->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_NOACCESS, &oldp);
        s->protect_page = NULL;
    }
    *found = FALSE;
    *id = 0;
    return S_OK;
}

static void test_webservices_xml(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary webservices.dll");
    if (!hws) return;

    typedef HRESULT (WINAPI *fn_cr_rdr)(const void *, ULONG, void **, void *);
    typedef void (WINAPI *fn_fr_rdr)(void *);
    typedef HRESULT (WINAPI *fn_set_in)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_fill_rdr)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *fn_start_rc)(void *, WWS_WRITE_CB, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_rd_node)(void *, void *);
    typedef HRESULT (WINAPI *fn_rd_start)(void *, void *);
    typedef HRESULT (WINAPI *fn_rd_u8)(void *, BYTE *, ULONG, ULONG *, void *);
    typedef HRESULT (WINAPI *fn_rd_val)(void *, int, void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_cr_wr)(const void *, ULONG, void **, void *);
    typedef void (WINAPI *fn_fr_wr)(void *);
    typedef HRESULT (WINAPI *fn_set_out)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_wr_se)(void *, const WWS_XML_STRING *, const WWS_XML_STRING *, const WWS_XML_STRING *, void *);
    typedef HRESULT (WINAPI *fn_wr_ee)(void *, void *);
    typedef HRESULT (WINAPI *fn_wr_sa)(void *, const WWS_XML_STRING *, const WWS_XML_STRING *, const WWS_XML_STRING *, BOOL, void *);
    typedef HRESULT (WINAPI *fn_wr_ea)(void *, void *);
    typedef HRESULT (WINAPI *fn_flush)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *fn_start_wc)(void *, WWS_WRITE_CB, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_pull)(void *, WWS_READ_CB, void *, void *);

    fn_cr_rdr pCrR = (fn_cr_rdr)GetProcAddress(hws, "WsCreateReader");
    fn_fr_rdr pFrR = (fn_fr_rdr)GetProcAddress(hws, "WsFreeReader");
    fn_set_in pSetIn = (fn_set_in)GetProcAddress(hws, "WsSetInput");
    fn_fill_rdr pFillRdr = (fn_fill_rdr)GetProcAddress(hws, "WsFillReader");
    fn_start_rc pStartRC = (fn_start_rc)GetProcAddress(hws, "WsStartReaderCanonicalization");
    fn_rd_node pRdNode = (fn_rd_node)GetProcAddress(hws, "WsReadNode");
    fn_rd_start pRdStart = (fn_rd_start)GetProcAddress(hws, "WsReadStartElement");
    fn_rd_u8 pRdU8 = (fn_rd_u8)GetProcAddress(hws, "WsReadCharsUtf8");
    fn_rd_val pRdVal = (fn_rd_val)GetProcAddress(hws, "WsReadValue");
    fn_cr_wr pCrW = (fn_cr_wr)GetProcAddress(hws, "WsCreateWriter");
    fn_fr_wr pFrW = (fn_fr_wr)GetProcAddress(hws, "WsFreeWriter");
    fn_set_out pSetOut = (fn_set_out)GetProcAddress(hws, "WsSetOutput");
    fn_wr_se pWrSE = (fn_wr_se)GetProcAddress(hws, "WsWriteStartElement");
    fn_wr_ee pWrEE = (fn_wr_ee)GetProcAddress(hws, "WsWriteEndElement");
    fn_wr_sa pWrSA = (fn_wr_sa)GetProcAddress(hws, "WsWriteStartAttribute");
    fn_wr_ea pWrEA = (fn_wr_ea)GetProcAddress(hws, "WsWriteEndAttribute");
    fn_flush pFlush = (fn_flush)GetProcAddress(hws, "WsFlushWriter");
    fn_start_wc pStartWC = (fn_start_wc)GetProcAddress(hws, "WsStartWriterCanonicalization");
    fn_pull pPull = (fn_pull)GetProcAddress(hws, "WsPullBytes");
    CHECK(pCrR && pFrR && pSetIn && pRdNode && pRdStart && pRdU8 && pRdVal && pCrW && pFrW &&
          pSetOut && pWrSE && pWrEE && pWrSA && pWrEA && pFlush && pStartWC && pPull, "webservices exports");
    if (!pCrR || !pCrW) return;

    /* H16L-10: reader streamReadCb, reader canonCb, writer streamWriteCb, writer canonCb, WsPullBytes guest VM buffers */
    {
        void *r = NULL;
        CHECK(pCrR(NULL, 0, &r, NULL) == S_OK && r, "WsCreateReader");
        const char *xml = "<r>42</r>";
        WwsReadState rs = { xml, strlen(xml), 0, 0, NULL };
        WwsWriteState rcs = { 0, 0, 0, NULL };
        WWS_TEXT_ENCODING enc = { { 1 /* TEXT */ }, 1 /* UTF8 */ };
        WWS_STREAM_INPUT inp = { { 2 /* STREAM */ }, wws_read_cb, &rs };
        CHECK(pSetIn(r, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput stream");
        CHECK(pFillRdr && pFillRdr(r, 1, NULL, NULL) == S_OK, "WsFillReader");
        CHECK(rs.buf_was_vm, "H16L-10 reader_fill_stream tmp buf in guest VM");
        CHECK(pStartRC && pStartRC(r, wws_write_cb, &rcs, NULL, 0, NULL) == S_OK, "WsStartReaderCanonicalization");
        CHECK(pRdNode(r, NULL) == S_OK, "WsReadNode BOF->elem");
        CHECK(pRdStart(r, NULL) == S_OK, "WsReadStartElement");
        int32_t v = 0;
        CHECK(pRdVal(r, 3 /* INT32 */, &v, sizeof(v), NULL) == S_OK && v == 42, "WsReadValue 42");
        CHECK(rcs.calls > 0 && rcs.buf_was_vm && rcs.bstruct_was_vm,
              "H16L-10 reader canonCb buf in guest VM (calls=%d buf=%d bs=%d)", rcs.calls, rcs.buf_was_vm, rcs.bstruct_was_vm);
        pFrR(r);
    }
    {
        void *w = NULL;
        CHECK(pCrW(NULL, 0, &w, NULL) == S_OK && w, "WsCreateWriter");
        WwsWriteState ws = { 0, 0, 0, NULL }, cs = { 0, 0, 0, NULL };
        WWS_WRITER_TEXT_ENC enc = { 1 /* TEXT */, 1 /* UTF8 */ };
        WWS_STREAM_OUTPUT out = { { 2 /* STREAM */ }, wws_write_cb, &ws };
        CHECK(pSetOut(w, &enc, &out, NULL, 0, NULL) == S_OK, "WsSetOutput stream");
        CHECK(pStartWC(w, wws_write_cb, &cs, NULL, 0, NULL) == S_OK, "WsStartWriterCanonicalization");
        WWS_XML_STRING loc = { 1, (BYTE *)"r", NULL, 0 }, ns = { 0, NULL, NULL, 0 };
        CHECK(pWrSE(w, NULL, &loc, &ns, NULL) == S_OK, "WsWriteStartElement");
        WwsReadState prs = { "abc", 3, 0, 0, NULL };
        CHECK(pPull(w, wws_read_cb, &prs, NULL) == S_OK, "WsPullBytes");
        CHECK(prs.buf_was_vm, "H16L-10 WsPullBytes chunk in guest VM");
        CHECK(pWrEE(w, NULL) == S_OK, "WsWriteEndElement");
        CHECK(cs.calls > 0 && cs.buf_was_vm && cs.bstruct_was_vm,
              "H16L-10 writer canonCb buf in guest VM (calls=%d buf=%d bs=%d)", cs.calls, cs.buf_was_vm, cs.bstruct_was_vm);
        CHECK(pFlush(w, 0, NULL, NULL) == S_OK, "WsFlushWriter");
        CHECK(ws.calls > 0 && ws.buf_was_vm && ws.bstruct_was_vm,
              "H16L-10 WsFlushWriter streamWriteCb buf in guest VM (calls=%d buf=%d bs=%d)", ws.calls, ws.buf_was_vm, ws.bstruct_was_vm);
        pFrW(w);
    }

    /* H16L-11A: Reader post-AppCall raw write in WsReadValue & WsReadElement (WS_READ_OPTIONAL_POINTER) */
    {
        typedef HRESULT (WINAPI *fn_cr_heap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
        typedef void (WINAPI *fn_fr_heap)(void *);
        typedef HRESULT (WINAPI *fn_rd_elem)(void *, const void *, int, void *, void *, ULONG, void *);
        typedef struct { WWS_XML_STRING *elementLocalName; WWS_XML_STRING *elementNs; int type; void *typeDescription; } WWS_ELEM_DESC;
        fn_cr_heap pCrHeap = (fn_cr_heap)GetProcAddress(hws, "WsCreateHeap");
        fn_fr_heap pFrHeap = (fn_fr_heap)GetProcAddress(hws, "WsFreeHeap");
        fn_rd_elem pRdElem = (fn_rd_elem)GetProcAddress(hws, "WsReadElement");

        void *r = NULL;
        pCrR(NULL, 0, &r, NULL);
        int32_t *valPage = (int32_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const char *xml = "<r>123</r>";
        WwsReadState rs = { xml, strlen(xml), 0, 0, NULL };
        WWS_TEXT_ENCODING enc = { { 1 }, 1 };
        WWS_STREAM_INPUT inp = { { 2 }, wws_read_cb, &rs };
        CHECK(pSetIn(r, &enc, &inp, NULL, 0, NULL) == S_OK, "H16L-11A SetInput");
        CHECK(pFillRdr(r, 1, NULL, NULL) == S_OK, "H16L-11A FillReader");
        CHECK(pRdNode(r, NULL) == S_OK, "H16L-11A ReadNode BOF->elem");
        CHECK(pRdStart(r, NULL) == S_OK, "H16L-11A ReadStartElement");
        /* canonCb fires inside WsReadValue's WsReadNode AppCall and protects valPage */
        WwsWriteState cprot = { 0, 0, 0, valPage };
        CHECK(pStartRC(r, wws_write_cb, &cprot, NULL, 0, NULL) == S_OK, "H16L-11A StartReaderCanon");
        HRESULT hr = pRdVal(r, 3 /* INT32 */, valPage, sizeof(int32_t), NULL);
        CHECK(cprot.calls > 0, "H16L-11A canonCb fired inside WsReadValue (calls=%d)", cprot.calls);
        CHECK(hr == E_INVALIDARG, "H16L-11A WsReadValue post-AppCall fault hr=0x%lx (want E_INVALIDARG)", (unsigned long)hr);
        pFrR(r);
        VirtualFree(valPage, 0, MEM_RELEASE);

        /* Review finding #4: WsReadElement WS_READ_OPTIONAL_POINTER post-AppCall raw write */
        if (pCrHeap && pFrHeap && pRdElem) {
            void *heap = NULL;
            CHECK(pCrHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK && heap, "WsCreateHeap");
            void **ptrPage = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            const char *xml2 = "<r><!--c--><other/></r>";
            WwsReadState rs2 = { xml2, strlen(xml2), 0, 0, NULL };
            WWS_STREAM_INPUT inp2 = { { 2 }, wws_read_cb, &rs2 };
            pCrR(NULL, 0, &r, NULL);
            CHECK(pSetIn(r, &enc, &inp2, NULL, 0, NULL) == S_OK, "H16L-11C SetInput");
            CHECK(pFillRdr(r, 1, NULL, NULL) == S_OK, "H16L-11C FillReader");
            CHECK(pRdNode(r, NULL) == S_OK, "H16L-11C ReadNode");
            CHECK(pRdStart(r, NULL) == S_OK, "H16L-11C ReadStartElement");
            WwsWriteState cprot2 = { 0, 0, 0, ptrPage };
            CHECK(pStartRC(r, wws_write_cb, &cprot2, NULL, 0, NULL) == S_OK, "H16L-11C StartReaderCanon");
            WWS_XML_STRING miss = { 7, (BYTE *)"missing", NULL, 0 }, ens = { 0, NULL, NULL, 0 };
            WWS_ELEM_DESC ed = { &miss, &ens, 4 /* WS_INT32_TYPE */, NULL };
            hr = pRdElem(r, &ed, 3 /* WS_READ_OPTIONAL_POINTER */, heap, ptrPage, sizeof(void *), NULL);
            CHECK(cprot2.calls > 0, "H16L-11C canonCb fired inside WsReadElement (calls=%d)", cprot2.calls);
            CHECK(hr == E_INVALIDARG, "H16L-11C WsReadElement optional-ptr post-AppCall fault hr=0x%lx (want E_INVALIDARG)", (unsigned long)hr);
            pFrR(r);
            pFrHeap(heap);
            VirtualFree(ptrPage, 0, MEM_RELEASE);
        }
    }

    /* H16L-11B: Writer post-AppCall raw read in WsWriteStartElement & WsWriteStartAttribute */
    {
        void *w = NULL;
        pCrW(NULL, 0, &w, NULL);
        BYTE *strPage = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        memcpy(strPage, "elem", 4);
        memcpy(strPage + 16, "attr", 4);
        WwsDynState ds = { strPage };
        WwsWriteState ws = { 0, 0, 0, NULL };
        WWS_WRITER_BIN_ENC enc = { 2 /* BINARY */, NULL, wws_dyn_cb, &ds };
        WWS_STREAM_OUTPUT out = { { 2 /* STREAM */ }, wws_write_cb, &ws };
        CHECK(pSetOut(w, &enc, &out, NULL, 0, NULL) == S_OK, "H16L-11B SetOutput binary");
        WWS_XML_STRING loc = { 4, strPage, NULL, 0 }, ns = { 0, NULL, NULL, 0 };
        CHECK(pWrSE(w, NULL, &loc, &ns, NULL) == S_OK, "H16L-11B WsWriteStartElement post-dynCb protected bytes");
        DWORD oldp = 0;
        VirtualProtect(strPage, 4096, PAGE_READWRITE, &oldp);
        ds.protect_page = strPage;
        WWS_XML_STRING aloc = { 4, strPage + 16, NULL, 0 };
        CHECK(pWrSA(w, NULL, &aloc, &ns, FALSE, NULL) == S_OK, "H16L-11B WsWriteStartAttribute post-dynCb protected bytes");
        CHECK(pWrEA(w, NULL) == S_OK, "WsWriteEndAttribute");
        CHECK(pWrEE(w, NULL) == S_OK, "WsWriteEndElement");
        pFrW(w);
        VirtualFree(strPage, 0, MEM_RELEASE);
    }
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_msxml_http();
    test_msxml_http_h16l1_suspend();
    test_websocket();
    test_xmllite();
    test_msxml();
    test_msxml_xsl_release_seh();
    test_webservices_xml();

    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_H16L_XML_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H16L_XML_1440 OK (%d checks)\n", g_checks);
    return 0;
}
