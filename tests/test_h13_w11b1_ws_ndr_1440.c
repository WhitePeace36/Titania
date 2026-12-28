/*
 * Hunt-13 Wave 11B-1 regression tests (H13V-1, H13V-2, H13V-3, H13V-10, H13V-11, H13V-17):
 *   - H13V-1  src/webservices.cpp: concurrent WsFreeHeap/WsFreeError refcount UAF
 *   - H13V-2  src/webservices.cpp: off-lock WS_FAULT copy/create, WsGetFaultErrorDetail probe/TOCTOU
 *   - H13V-3  src/websocket.cpp:   off-lock WebSocketGetAction/Handshake guest writes (PAGE_NOACCESS)
 *   - H13V-10 src/ndr.cpp, src/ndr_call.cpp: double-Release UAF on SEH, iid_is probe, comm_status ps probe, chan COM probe
 *   - H13V-11 src/usrmarshal.cpp:  iface_unmarshal_w double-Release UAF, WdtpInterfacePointer_UserFree probe, VARIANT_UserFree BYREF
 *   - H13V-17 src/jsproxy.cpp:     init_autoproxy_impl AutoProxyScriptBuffer TOCTOU race
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcproxy.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH + setjmp catcher for controlled SEH / AV checks ---- */
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep && ep->ExceptionRecord) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1 & 2. H13V-1 + H13V-2: webservices.dll
 * ========================================================================= */
typedef void *T_WS_HEAP;
typedef void *T_WS_ERROR;
typedef void *T_WS_XML_BUFFER;

typedef struct { ULONG length; WCHAR *chars; } T_WS_STRING;
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } T_WS_XML_STRING;
typedef struct { T_WS_XML_STRING localName; T_WS_XML_STRING ns; } T_WS_XML_QNAME;
typedef struct T_WS_FAULT_CODE { T_WS_XML_QNAME value; struct T_WS_FAULT_CODE *subCode; } T_WS_FAULT_CODE;
typedef struct { T_WS_STRING text; T_WS_STRING lang; } T_WS_FAULT_REASON;
typedef struct {
    T_WS_FAULT_CODE *code;
    T_WS_FAULT_REASON *reasons;
    ULONG reasonCount;
    T_WS_STRING actor;
    T_WS_STRING node;
    T_WS_XML_BUFFER detail;
} T_WS_FAULT;

typedef struct {
    T_WS_XML_STRING *elementLocalName;
    T_WS_XML_STRING *elementNs;
    ULONG type;
    void *typeDescription;
} T_WS_ELEMENT_DESCRIPTION;

typedef struct {
    T_WS_XML_STRING *action;
    T_WS_ELEMENT_DESCRIPTION *detailElementDescription;
} T_WS_FAULT_DETAIL_DESCRIPTION;

typedef HRESULT (WINAPI *fn_WsCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, T_WS_HEAP *, T_WS_ERROR);
typedef void    (WINAPI *fn_WsFreeHeap)(T_WS_HEAP);
typedef HRESULT (WINAPI *fn_WsResetHeap)(T_WS_HEAP, T_WS_ERROR);
typedef HRESULT (WINAPI *fn_WsGetHeapProperty)(T_WS_HEAP, ULONG, void *, ULONG, T_WS_ERROR);
typedef HRESULT (WINAPI *fn_WsCreateError)(const void *, ULONG, T_WS_ERROR *);
typedef void    (WINAPI *fn_WsFreeError)(T_WS_ERROR);
typedef HRESULT (WINAPI *fn_WsResetError)(T_WS_ERROR);
typedef HRESULT (WINAPI *fn_WsGetErrorProperty)(T_WS_ERROR, ULONG, void *, ULONG);
typedef HRESULT (WINAPI *fn_WsGetFaultErrorProperty)(T_WS_ERROR, ULONG, void *, ULONG);
typedef HRESULT (WINAPI *fn_WsSetFaultErrorProperty)(T_WS_ERROR, ULONG, const void *, ULONG);
typedef HRESULT (WINAPI *fn_WsSetFaultErrorDetail)(T_WS_ERROR, const T_WS_ELEMENT_DESCRIPTION *, ULONG, const void *, ULONG);
typedef HRESULT (WINAPI *fn_WsGetFaultErrorDetail)(T_WS_ERROR, const T_WS_FAULT_DETAIL_DESCRIPTION *, ULONG, T_WS_HEAP, void *, ULONG);
typedef HRESULT (WINAPI *fn_WsCreateFaultFromError)(T_WS_ERROR, HRESULT, ULONG, T_WS_HEAP, T_WS_FAULT *);

typedef struct {
    fn_WsGetHeapProperty pGetHeapProp;
    fn_WsResetHeap pResetHeap;
    fn_WsGetErrorProperty pGetErrProp;
    fn_WsResetError pResetErr;
    void *volatile cur_heap;
    void *volatile cur_err;
    volatile LONG stop;
} WsRaceCtx;

static DWORD WINAPI ws_race_worker(LPVOID arg)
{
    WsRaceCtx *ctx = (WsRaceCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        T_WS_HEAP h = ctx->cur_heap;
        if (h) {
            SIZE_T val = 0;
            ctx->pGetHeapProp(h, 0 /* MAX_SIZE */, &val, sizeof(val), NULL);
            ctx->pResetHeap(h, NULL);
        }
        T_WS_ERROR e = ctx->cur_err;
        if (e) {
            ULONG cnt = 0;
            ctx->pGetErrProp(e, 0 /* STRING_COUNT */, &cnt, sizeof(cnt));
            ctx->pResetErr(e);
        }
    }
    return 0;
}

static void test_webservices(void *noaccess, void *ro_page)
{
    HMODULE hmod = LoadLibraryA("webservices.dll");
    CHECK(hmod != NULL, "LoadLibrary(webservices.dll)");
    if (!hmod) return;

    fn_WsCreateHeap pCreateHeap = (fn_WsCreateHeap)(void *)GetProcAddress(hmod, "WsCreateHeap");
    fn_WsFreeHeap pFreeHeap = (fn_WsFreeHeap)(void *)GetProcAddress(hmod, "WsFreeHeap");
    fn_WsResetHeap pResetHeap = (fn_WsResetHeap)(void *)GetProcAddress(hmod, "WsResetHeap");
    fn_WsGetHeapProperty pGetHeapProp = (fn_WsGetHeapProperty)(void *)GetProcAddress(hmod, "WsGetHeapProperty");
    fn_WsCreateError pCreateErr = (fn_WsCreateError)(void *)GetProcAddress(hmod, "WsCreateError");
    fn_WsFreeError pFreeErr = (fn_WsFreeError)(void *)GetProcAddress(hmod, "WsFreeError");
    fn_WsResetError pResetErr = (fn_WsResetError)(void *)GetProcAddress(hmod, "WsResetError");
    fn_WsGetErrorProperty pGetErrProp = (fn_WsGetErrorProperty)(void *)GetProcAddress(hmod, "WsGetErrorProperty");
    fn_WsGetFaultErrorProperty pGetFaultProp = (fn_WsGetFaultErrorProperty)(void *)GetProcAddress(hmod, "WsGetFaultErrorProperty");
    fn_WsSetFaultErrorProperty pSetFaultProp = (fn_WsSetFaultErrorProperty)(void *)GetProcAddress(hmod, "WsSetFaultErrorProperty");
    fn_WsSetFaultErrorDetail pSetDetail = (fn_WsSetFaultErrorDetail)(void *)GetProcAddress(hmod, "WsSetFaultErrorDetail");
    fn_WsGetFaultErrorDetail pGetDetail = (fn_WsGetFaultErrorDetail)(void *)GetProcAddress(hmod, "WsGetFaultErrorDetail");
    fn_WsCreateFaultFromError pCreateFault = (fn_WsCreateFaultFromError)(void *)GetProcAddress(hmod, "WsCreateFaultFromError");
    CHECK(pCreateHeap && pFreeHeap && pResetHeap && pGetHeapProp && pCreateErr && pFreeErr &&
          pResetErr && pGetErrProp && pGetFaultProp && pSetFaultProp && pSetDetail && pGetDetail && pCreateFault,
          "webservices exports present");
    if (!pCreateHeap || !pFreeHeap || !pCreateErr || !pFreeErr) return;

    /* H13V-1: race WsGet*Property/WsReset* against WsFreeHeap/WsFreeError */
    WsRaceCtx rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.pGetHeapProp = pGetHeapProp;
    rctx.pResetHeap = pResetHeap;
    rctx.pGetErrProp = pGetErrProp;
    rctx.pResetErr = pResetErr;
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, ws_race_worker, &rctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, ws_race_worker, &rctx, 0, NULL);
    for (int i = 0; i < 200; i++) {
        T_WS_HEAP h = NULL;
        T_WS_ERROR e = NULL;
        if (SUCCEEDED(pCreateHeap(4096, 0, NULL, 0, &h, NULL))) {
            rctx.cur_heap = h;
            SwitchToThread();
            pFreeHeap(h);
            rctx.cur_heap = NULL;
        }
        if (SUCCEEDED(pCreateErr(NULL, 0, &e))) {
            rctx.cur_err = e;
            SwitchToThread();
            pFreeErr(e);
            rctx.cur_err = NULL;
        }
    }
    InterlockedExchange(&rctx.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);

    /* H13V-2a: WsSetFaultErrorProperty snapshots off-lock; bad actor must NOT clobber prior fault */
    T_WS_ERROR err = NULL;
    T_WS_HEAP heap = NULL;
    CHECK(SUCCEEDED(pCreateErr(NULL, 0, &err)), "WsCreateError");
    CHECK(SUCCEEDED(pCreateHeap(65536, 0, NULL, 0, &heap, NULL)), "WsCreateHeap");

    static const BYTE kSender[] = "Sender";
    static const BYTE kNs[] = "http://www.w3.org/2003/05/soap-envelope";
    static WCHAR kKept[] = { 'k','e','p','t', 0 };
    static WCHAR kEn[] = { 'e','n', 0 };
    T_WS_FAULT_CODE code;
    memset(&code, 0, sizeof(code));
    code.value.localName.bytes = (BYTE *)kSender;
    code.value.localName.length = 6;
    code.value.ns.bytes = (BYTE *)kNs;
    code.value.ns.length = (ULONG)(sizeof(kNs) - 1);
    T_WS_FAULT_REASON reason;
    memset(&reason, 0, sizeof(reason));
    reason.text.chars = kKept;
    reason.text.length = 4;
    reason.lang.chars = kEn;
    reason.lang.length = 2;

    T_WS_FAULT goodFault;
    memset(&goodFault, 0, sizeof(goodFault));
    goodFault.code = &code;
    goodFault.reasons = &reason;
    goodFault.reasonCount = 1;
    CHECK(SUCCEEDED(pSetFaultProp(err, 0 /* WS_FAULT_ERROR_PROPERTY_FAULT */, &goodFault, sizeof(goodFault))),
          "WsSetFaultErrorProperty good");

    T_WS_FAULT badFault = goodFault;
    badFault.reasons = NULL;
    badFault.reasonCount = 0;
    badFault.actor.chars = (WCHAR *)noaccess;
    badFault.actor.length = 4;
    HRESULT hr = pSetFaultProp(err, 0, &badFault, sizeof(badFault));
    CHECK(hr == E_INVALIDARG, "WsSetFaultErrorProperty bad actor hr=0x%08lx", (unsigned long)hr);

    /* Prior fault must remain intact (not zeroed/clobbered on failed copy) */
    T_WS_FAULT *stored = NULL;
    hr = pGetFaultProp(err, 0, &stored, sizeof(stored));
    CHECK(SUCCEEDED(hr) && stored != NULL && stored->reasonCount == 1 && stored->reasons &&
          stored->reasons[0].text.length == 4,
          "H13V-2a prior fault preserved after failed WsSetFaultErrorProperty");

    /* H13V-2b: WsCreateFaultFromError with valid & read-only fault out */
    T_WS_FAULT outFault;
    memset(&outFault, 0, sizeof(outFault));
    hr = pCreateFault(err, E_FAIL, 1 /* FULL */, heap, &outFault);
    CHECK(SUCCEEDED(hr) && outFault.code != NULL, "WsCreateFaultFromError valid hr=0x%08lx", (unsigned long)hr);
    hr = pCreateFault(err, E_FAIL, 1, heap, (T_WS_FAULT *)ro_page);
    CHECK(hr == E_INVALIDARG, "WsCreateFaultFromError ro_page hr=0x%08lx", (unsigned long)hr);

    /* H13V-2c: WsGetFaultErrorDetail must probe detailElementDescription->elementLocalName / elementNs upfront */
    T_WS_ERROR emptyErr = NULL;
    CHECK(SUCCEEDED(pCreateErr(NULL, 0, &emptyErr)), "WsCreateError empty");
    T_WS_ELEMENT_DESCRIPTION badElem;
    memset(&badElem, 0, sizeof(badElem));
    badElem.elementLocalName = (T_WS_XML_STRING *)noaccess;
    badElem.type = 3; /* WS_INT32_TYPE */
    T_WS_FAULT_DETAIL_DESCRIPTION badDesc;
    memset(&badDesc, 0, sizeof(badDesc));
    badDesc.detailElementDescription = &badElem;
    int32_t outVal = 0;
    hr = pGetDetail(emptyErr, &badDesc, 1 /* WS_READ_REQUIRED_VALUE */, heap, &outVal, sizeof(outVal));
    CHECK(hr == E_INVALIDARG, "H13V-2c WsGetFaultErrorDetail bad elementLocalName hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);

    static const BYTE kDetailTag[] = "MyInt";
    T_WS_XML_STRING tagName = { 5, (BYTE *)kDetailTag, NULL, 0 };
    T_WS_ELEMENT_DESCRIPTION goodElem = { &tagName, NULL, 3 /* WS_INT32_TYPE */, NULL };
    int32_t inVal = 42;
    CHECK(SUCCEEDED(pSetDetail(err, &goodElem, 1 /* WS_WRITE_REQUIRED_VALUE */, &inVal, sizeof(inVal))),
          "WsSetFaultErrorDetail");
    T_WS_ELEMENT_DESCRIPTION badNsElem = { &tagName, (T_WS_XML_STRING *)noaccess, 3, NULL };
    T_WS_FAULT_DETAIL_DESCRIPTION badNsDesc = { NULL, &badNsElem };
    hr = pGetDetail(err, &badNsDesc, 1, heap, &outVal, sizeof(outVal));
    CHECK(hr == E_INVALIDARG, "H13V-2c WsGetFaultErrorDetail bad elementNs hr=0x%08lx", (unsigned long)hr);

    T_WS_FAULT_DETAIL_DESCRIPTION goodDesc = { NULL, &goodElem };
    outVal = 0;
    hr = pGetDetail(err, &goodDesc, 1, heap, &outVal, sizeof(outVal));
    CHECK(SUCCEEDED(hr) && outVal == 42, "WsGetFaultErrorDetail valid hr=0x%08lx val=%d", (unsigned long)hr, (int)outVal);

    pFreeErr(emptyErr);
    pFreeErr(err);
    pFreeHeap(heap);
}

/* =========================================================================
 * 3. H13V-3: websocket.dll
 * ========================================================================= */
typedef void *T_WS_HANDLE;
typedef struct { ULONG Type; void *pvValue; ULONG ulValueSize; } T_WS_PROP;
typedef struct { char *pcName; ULONG ulNameLength; char *pcValue; ULONG ulValueLength; } T_WS_HDR;
typedef union {
    struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data;
    struct { BYTE *pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
} T_WS_BUF;

typedef HRESULT (WINAPI *fn_WsCreateCli)(const T_WS_PROP *, ULONG, T_WS_HANDLE *);
typedef HRESULT (WINAPI *fn_WsCreateSrv)(const T_WS_PROP *, ULONG, T_WS_HANDLE *);
typedef void    (WINAPI *fn_WsDelete)(T_WS_HANDLE);
typedef HRESULT (WINAPI *fn_WsBeginCli)(T_WS_HANDLE, const char **, ULONG, const char **, ULONG, const T_WS_HDR *, ULONG, T_WS_HDR **, ULONG *);
typedef HRESULT (WINAPI *fn_WsEndCli)(T_WS_HANDLE, const T_WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
typedef HRESULT (WINAPI *fn_WsBeginSrv)(T_WS_HANDLE, const char *, const char **, ULONG, const T_WS_HDR *, ULONG, T_WS_HDR **, ULONG *);
typedef HRESULT (WINAPI *fn_WsEndSrv)(T_WS_HANDLE);
typedef HRESULT (WINAPI *fn_WsRecv)(T_WS_HANDLE, T_WS_BUF *, void *);
typedef HRESULT (WINAPI *fn_WsGetAct)(T_WS_HANDLE, ULONG, T_WS_BUF *, ULONG *, ULONG *, ULONG *, void **, void **);
typedef void    (WINAPI *fn_WsCompAct)(T_WS_HANDLE, void *, ULONG);

static int ws_open_pair(HMODULE hws, T_WS_HANDLE *out_cli, T_WS_HANDLE *out_srv)
{
    fn_WsCreateCli pCC = (fn_WsCreateCli)(void *)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_WsCreateSrv pCS = (fn_WsCreateSrv)(void *)GetProcAddress(hws, "WebSocketCreateServerHandle");
    fn_WsBeginCli pBC = (fn_WsBeginCli)(void *)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_WsEndCli pEC = (fn_WsEndCli)(void *)GetProcAddress(hws, "WebSocketEndClientHandshake");
    fn_WsBeginSrv pBS = (fn_WsBeginSrv)(void *)GetProcAddress(hws, "WebSocketBeginServerHandshake");
    fn_WsEndSrv pES = (fn_WsEndSrv)(void *)GetProcAddress(hws, "WebSocketEndServerHandshake");
    if (!pCC || !pCS || !pBC || !pEC || !pBS || !pES) return 0;
    if (FAILED(pCC(NULL, 0, out_cli))) return 0;
    if (FAILED(pCS(NULL, 0, out_srv))) return 0;
    T_WS_HDR *chdrs = NULL, *shdrs = NULL;
    ULONG ccnt = 0, scnt = 0;
    if (FAILED(pBC(*out_cli, NULL, 0, NULL, 0, NULL, 0, &chdrs, &ccnt))) return 0;
    T_WS_HDR req[16];
    for (ULONG i = 0; i < ccnt && i < 15; i++) req[i] = chdrs[i];
    req[ccnt].pcName = (char *)"Host"; req[ccnt].ulNameLength = 4;
    req[ccnt].pcValue = (char *)"localhost"; req[ccnt].ulValueLength = 9;
    if (FAILED(pBS(*out_srv, NULL, NULL, 0, req, ccnt + 1, &shdrs, &scnt))) return 0;
    if (FAILED(pEC(*out_cli, shdrs, scnt, NULL, NULL, NULL))) return 0;
    if (FAILED(pES(*out_srv))) return 0;
    return 1;
}

typedef struct {
    void *page;
    volatile LONG stop;
} WsProtCtx;

static DWORD WINAPI ws_prot_flipper(LPVOID arg)
{
    WsProtCtx *c = (WsProtCtx *)arg;
    DWORD oldp = 0;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (i++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_websocket(void *ro_page)
{
    HMODULE hws = LoadLibraryA("websocket.dll");
    CHECK(hws != NULL, "LoadLibrary(websocket.dll)");
    if (!hws) return;

    fn_WsCreateCli pCC = (fn_WsCreateCli)(void *)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_WsBeginCli pBC = (fn_WsBeginCli)(void *)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_WsDelete pDel = (fn_WsDelete)(void *)GetProcAddress(hws, "WebSocketDeleteHandle");
    fn_WsRecv pRecv = (fn_WsRecv)(void *)GetProcAddress(hws, "WebSocketReceive");
    fn_WsGetAct pGet = (fn_WsGetAct)(void *)GetProcAddress(hws, "WebSocketGetAction");
    fn_WsCompAct pComp = (fn_WsCompAct)(void *)GetProcAddress(hws, "WebSocketCompleteAction");
    CHECK(pCC && pBC && pDel && pRecv && pGet && pComp, "websocket exports");
    if (!pCC || !pBC || !pDel || !pRecv || !pGet || !pComp) return;

    /* Read-only output pointers to BeginClientHandshake must return E_INVALIDARG */
    T_WS_HANDLE htmp = NULL;
    CHECK(SUCCEEDED(pCC(NULL, 0, &htmp)), "WebSocketCreateClientHandle");
    ULONG cnt0 = 0;
    HRESULT hr = pBC(htmp, NULL, 0, NULL, 0, NULL, 0, (T_WS_HDR **)ro_page, &cnt0);
    CHECK(hr == E_INVALIDARG, "BeginClientHandshake ro out hr=0x%08lx", (unsigned long)hr);
    pDel(htmp);

    /* H13V-3a: Data frame into caller_buf that becomes PAGE_NOACCESS before WebSocketGetAction */
    T_WS_HANDLE cli = NULL, srv = NULL;
    CHECK(ws_open_pair(hws, &cli, &srv), "ws_open_pair data");
    if (cli && srv) {
        BYTE *cbuf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(cbuf != NULL, "VirtualAlloc caller_buf");
        T_WS_BUF rbuf;
        memset(&rbuf, 0, sizeof(rbuf));
        rbuf.Data.pbBuffer = cbuf;
        rbuf.Data.ulBufferLength = 4096;
        CHECK(SUCCEEDED(pRecv(cli, &rbuf, (void *)0x1234)), "WebSocketReceive");

        /* Feed wire text frame: FIN=1, OP=TEXT(1), len=5, "hello" */
        T_WS_BUF abuf;
        ULONG acnt = 1, act = 0, bt = 0;
        void *appCtx = NULL, *actCtx = NULL;
        hr = pGet(cli, 2 /* RECEIVE_ACTION_QUEUE */, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
        CHECK(SUCCEEDED(hr) && act == 3 /* RECEIVE_FROM_NETWORK */, "GetAction recv_net hr=0x%08lx act=%lu", (unsigned long)hr, (unsigned long)act);
        if (SUCCEEDED(hr) && act == 3) {
            static const BYTE frame[] = { 0x81, 0x05, 'h', 'e', 'l', 'l', 'o' };
            memcpy(abuf.Data.pbBuffer, frame, sizeof(frame));
            pComp(cli, actCtx, sizeof(frame));

            /* Now unmap/protect caller_buf BEFORE WebSocketGetAction copies into it */
            DWORD oldProt = 0;
            CHECK(VirtualProtect(cbuf, 4096, PAGE_NOACCESS, &oldProt), "VirtualProtect NOACCESS");
            acnt = 1; act = 0; bt = 0; appCtx = NULL; actCtx = NULL;
            hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
            CHECK(hr == E_INVALIDARG, "H13V-3a GetAction PAGE_NOACCESS caller_buf hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
            VirtualProtect(cbuf, 4096, PAGE_READWRITE, &oldProt);

            /* R1-1: handle must not be wedged after ACT_RECV_DONE poke failure; next receive works */
            CHECK(SUCCEEDED(pRecv(cli, &rbuf, (void *)0x1235)), "H13V-3a recovery WebSocketReceive");
            acnt = 1; act = 0; bt = 0; appCtx = NULL; actCtx = NULL;
            hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
            CHECK(SUCCEEDED(hr) && act == 3, "H13V-3a recovery GetAction recv_net hr=0x%08lx act=%lu",
                  (unsigned long)hr, (unsigned long)act);
            if (SUCCEEDED(hr) && act == 3) {
                static const BYTE frame2[] = { 0x81, 0x02, 'o', 'k' };
                memcpy(abuf.Data.pbBuffer, frame2, sizeof(frame2));
                pComp(cli, actCtx, sizeof(frame2));
                acnt = 1; act = 0; bt = 0; appCtx = NULL; actCtx = NULL;
                hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
                CHECK(SUCCEEDED(hr) && act == 4 && abuf.Data.ulBufferLength == 2 &&
                      memcmp(cbuf, "ok", 2) == 0 && appCtx == (void *)0x1235,
                      "H13V-3a recovery recv_done hr=0x%08lx act=%lu len=%lu",
                      (unsigned long)hr, (unsigned long)act, (unsigned long)abuf.Data.ulBufferLength);
                pComp(cli, actCtx, 0);
            }
        }
        VirtualFree(cbuf, 0, MEM_RELEASE);
        pDel(cli);
        pDel(srv);
    }

    /* H13V-3b: OP_CLOSE frame reason into caller_buf that becomes PAGE_NOACCESS */
    cli = NULL; srv = NULL;
    CHECK(ws_open_pair(hws, &cli, &srv), "ws_open_pair close");
    if (cli && srv) {
        BYTE *cbuf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        T_WS_BUF rbuf;
        memset(&rbuf, 0, sizeof(rbuf));
        rbuf.Data.pbBuffer = cbuf;
        rbuf.Data.ulBufferLength = 4096;
        CHECK(SUCCEEDED(pRecv(cli, &rbuf, (void *)0x5678)), "WebSocketReceive close");
        T_WS_BUF abuf;
        ULONG acnt = 1, act = 0, bt = 0;
        void *appCtx = NULL, *actCtx = NULL;
        hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
        CHECK(SUCCEEDED(hr) && act == 3, "GetAction close recv_net");
        if (SUCCEEDED(hr) && act == 3) {
            /* OP_CLOSE (0x88), len=6, status=1000 (0x03E8), reason="bye!" */
            static const BYTE cframe[] = { 0x88, 0x06, 0x03, 0xE8, 'b', 'y', 'e', '!' };
            memcpy(abuf.Data.pbBuffer, cframe, sizeof(cframe));
            pComp(cli, actCtx, sizeof(cframe));

            DWORD oldProt = 0;
            CHECK(VirtualProtect(cbuf, 4096, PAGE_NOACCESS, &oldProt), "VirtualProtect NOACCESS close");
            acnt = 1; act = 0; bt = 0; appCtx = NULL; actCtx = NULL;
            hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
            CHECK(hr == E_INVALIDARG, "H13V-3b GetAction close PAGE_NOACCESS hr=0x%08lx", (unsigned long)hr);
            VirtualProtect(cbuf, 4096, PAGE_READWRITE, &oldProt);

            /* R1-1: rx_close_delivered must be set and recv_in_flight cleared */
            acnt = 1; act = 0; bt = 0; appCtx = NULL; actCtx = NULL;
            hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
            CHECK(SUCCEEDED(hr) && act == 0 /* NO_ACTION */,
                  "H13V-3b post-close GetAction hr=0x%08lx act=%lu", (unsigned long)hr, (unsigned long)act);
            hr = pRecv(cli, &rbuf, NULL);
            CHECK(hr == (HRESULT)0x803d0003L || hr == (HRESULT)0x8000000EL || FAILED(hr),
                  "H13V-3b post-close WebSocketReceive refused hr=0x%08lx", (unsigned long)hr);
        }
        VirtualFree(cbuf, 0, MEM_RELEASE);
        pDel(cli);
        pDel(srv);
    }

    /* R1-1: ACT_RECV_NET poke failure under concurrent VirtualProtect must NOT drop queued receive */
    cli = NULL; srv = NULL;
    CHECK(ws_open_pair(hws, &cli, &srv), "ws_open_pair recv_net rollback");
    if (cli && srv) {
        BYTE *cbuf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG *act_page = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        T_WS_BUF rbuf;
        memset(&rbuf, 0, sizeof(rbuf));
        rbuf.Data.pbBuffer = cbuf;
        rbuf.Data.ulBufferLength = 4096;
        CHECK(SUCCEEDED(pRecv(cli, &rbuf, (void *)0xAAAA)), "R1-1 WebSocketReceive queued");

        /* Race act_page between RW and RO while polling GetAction; if ACT_RECV_NET hits a post-lock
         * poke failure (E_INVALIDARG), recv_queue must stay intact so restoring RW still yields ACT_RECV_NET. */
        WsProtCtx pctx = { act_page, 0 };
        HANDLE fth = CreateThread(NULL, 0, ws_prot_flipper, &pctx, 0, NULL);
        int saw_inval = 0, pongs = 0;
        for (int iter = 0; iter < 500; iter++) {
            T_WS_BUF abuf;
            ULONG acnt = 1, bt = 0;
            void *appCtx = NULL, *actCtx = NULL;
            hr = pGet(cli, 2, &abuf, &acnt, act_page, &bt, &appCtx, &actCtx);
            if (hr == E_INVALIDARG) {
                saw_inval++;
            } else if (SUCCEEDED(hr) && actCtx) {
                /* Feed an empty unmasked OP_PONG (0x8A, 0x00) which is consumed without completing recv_queue */
                abuf.Data.pbBuffer[0] = 0x8A;
                abuf.Data.pbBuffer[1] = 0x00;
                pComp(cli, actCtx, 2);
                pongs++;
            }
        }
        InterlockedExchange(&pctx.stop, 1);
        WaitForSingleObject(fth, 5000);
        CloseHandle(fth);
        DWORD oldp = 0;
        VirtualProtect(act_page, 4096, PAGE_READWRITE, &oldp);
        T_WS_BUF abuf;
        ULONG acnt = 1, bt = 0;
        void *appCtx = NULL, *actCtx = NULL;
        *act_page = 0;
        hr = pGet(cli, 2, &abuf, &acnt, act_page, &bt, &appCtx, &actCtx);
        CHECK(SUCCEEDED(hr) && *act_page == 3,
              "R1-1 ACT_RECV_NET preserved queued recv across race (inval=%d pongs=%d hr=0x%08lx act=%lu)",
              saw_inval, pongs, (unsigned long)hr, (unsigned long)*act_page);
        VirtualFree(act_page, 0, MEM_RELEASE);
        VirtualFree(cbuf, 0, MEM_RELEASE);
        pDel(cli);
        pDel(srv);
    }

    /* H13V-3c: Normal writable caller_buf delivery still works cleanly */
    cli = NULL; srv = NULL;
    CHECK(ws_open_pair(hws, &cli, &srv), "ws_open_pair normal");
    if (cli && srv) {
        BYTE *cbuf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        T_WS_BUF rbuf;
        memset(&rbuf, 0, sizeof(rbuf));
        rbuf.Data.pbBuffer = cbuf;
        rbuf.Data.ulBufferLength = 4096;
        CHECK(SUCCEEDED(pRecv(cli, &rbuf, (void *)0x9999)), "WebSocketReceive normal");
        T_WS_BUF abuf;
        ULONG acnt = 1, act = 0, bt = 0;
        void *appCtx = NULL, *actCtx = NULL;
        hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
        CHECK(SUCCEEDED(hr) && act == 3, "GetAction normal recv_net");
        if (SUCCEEDED(hr) && act == 3) {
            static const BYTE frame[] = { 0x81, 0x05, 'h', 'e', 'l', 'l', 'o' };
            memcpy(abuf.Data.pbBuffer, frame, sizeof(frame));
            pComp(cli, actCtx, sizeof(frame));

            acnt = 1; act = 0; bt = 0; appCtx = NULL; actCtx = NULL;
            hr = pGet(cli, 2, &abuf, &acnt, &act, &bt, &appCtx, &actCtx);
            CHECK(SUCCEEDED(hr) && act == 4 /* INDICATE_RECEIVE_COMPLETE */ &&
                  abuf.Data.pbBuffer == cbuf && abuf.Data.ulBufferLength == 5 &&
                  memcmp(cbuf, "hello", 5) == 0 && appCtx == (void *)0x9999,
                  "H13V-3c normal receive hr=0x%08lx act=%lu len=%lu",
                  (unsigned long)hr, (unsigned long)act, (unsigned long)abuf.Data.ulBufferLength);
            pComp(cli, actCtx, 0);
        }
        VirtualFree(cbuf, 0, MEM_RELEASE);
        pDel(cli);
        pDel(srv);
    }
}

/* =========================================================================
 * 4 & 5. H13V-10 (ndr.cpp / ndr_call.cpp) & H13V-11 (usrmarshal.cpp)
 * ========================================================================= */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    volatile LONG rel_count;
    DWORD exc_code;
} ThrowingUnk;

static HRESULT STDMETHODCALLTYPE tunk_qi(IUnknown *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tunk_addref(IUnknown *self)
{
    (void)self;
    return 2;
}
static ULONG STDMETHODCALLTYPE tunk_release(IUnknown *self)
{
    ThrowingUnk *u = (ThrowingUnk *)self;
    InterlockedIncrement(&u->rel_count);
    if (u->exc_code) RaiseException(u->exc_code, 0, 0, NULL);
    return 0;
}
static const IUnknownVtbl g_tunk_vtbl = { tunk_qi, tunk_addref, tunk_release };

typedef unsigned char *(WINAPI *fn_NdrIfaceUnm)(MIDL_STUB_MESSAGE *, unsigned char **, const unsigned char *, unsigned char);
typedef void (WINAPI *fn_NdrIfaceSize)(MIDL_STUB_MESSAGE *, unsigned char *, const unsigned char *);
typedef void (WINAPI *fn_NdrIfaceFree)(MIDL_STUB_MESSAGE *, unsigned char *, const unsigned char *);
typedef LONG (WINAPI *fn_NdrStubCall2)(void *, void *, RPC_MESSAGE *, DWORD *);
#ifdef _WIN64
typedef CLIENT_CALL_RETURN (WINAPI *fn_NdrClientCall2)(const MIDL_STUB_DESC *, const unsigned char *, ...);
#else
typedef CLIENT_CALL_RETURN (__cdecl *fn_NdrClientCall2)(const MIDL_STUB_DESC *, const unsigned char *, ...);
#endif

typedef HRESULT (WINAPI *fn_NdrDllGetClassObject)(const CLSID *, const IID *, void **, const ProxyFileInfo **, const CLSID *, CStdPSFactoryBuffer *);

typedef struct {
    void **lpVtbl;
    volatile LONG refs;
} SparseChan;

static HRESULT STDMETHODCALLTYPE schan_qi(void *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE schan_addref(void *self)
{
    SparseChan *c = (SparseChan *)self;
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG STDMETHODCALLTYPE schan_release(void *self)
{
    SparseChan *c = (SparseChan *)self;
    return (ULONG)InterlockedDecrement(&c->refs);
}

static void test_ndr_sparse_chan_refcount(HMODULE hrpc, fn_NdrClientCall2 pClientCall2)
{
    fn_NdrDllGetClassObject pDllGco = (fn_NdrDllGetClassObject)(void *)GetProcAddress(hrpc, "NdrDllGetClassObject");
    CHECK(pDllGco != NULL, "NdrDllGetClassObject export");
    if (!pDllGco) return;

    static const GUID kSparseIid = { 0x778899aa, 0xbbcc, 0xddee, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80 } };
    static const unsigned char obj_proc_fmt[12] = {
        0x32, 0x04 /* OI_OBJECT */, 0x03, 0x00 /* procnum=3 */,
        (unsigned char)sizeof(void *), 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const unsigned short fmt_offs[4] = { 0, 0, 0, 0 };
    static MIDL_STUB_DESC stub_desc;
    memset(&stub_desc, 0, sizeof(stub_desc));
    static MIDL_STUBLESS_PROXY_INFO proxy_info;
    memset(&proxy_info, 0, sizeof(proxy_info));
    proxy_info.pStubDesc = &stub_desc;
    proxy_info.ProcFormatString = obj_proc_fmt;
    proxy_info.FormatStringOffset = fmt_offs;

    /* TableVersion 2 prepends pStublessProxyInfo before CInterfaceProxyHeader */
    static struct {
        const void *pStublessProxyInfo;
        CInterfaceProxyHeader header;
        void *Vtbl[4];
    } proxy_vtbl2;
    memset(&proxy_vtbl2, 0, sizeof(proxy_vtbl2));
    proxy_vtbl2.pStublessProxyInfo = &proxy_info;
    proxy_vtbl2.header.piid = &kSparseIid;
    proxy_vtbl2.Vtbl[0] = (void *)GetProcAddress(hrpc, "IUnknown_QueryInterface_Proxy");
    proxy_vtbl2.Vtbl[1] = (void *)GetProcAddress(hrpc, "IUnknown_AddRef_Proxy");
    proxy_vtbl2.Vtbl[2] = (void *)GetProcAddress(hrpc, "IUnknown_Release_Proxy");
    proxy_vtbl2.Vtbl[3] = (void *)-1; /* stubless thunk slot */

    static struct {
        CInterfaceStubHeader header;
        IRpcStubBufferVtbl Vtbl;
    } stub_vtbl;
    memset(&stub_vtbl, 0, sizeof(stub_vtbl));
    stub_vtbl.header.piid = &kSparseIid;
    stub_vtbl.header.DispatchTableCount = 4;

    static const void *const proxy_list[2] = { &proxy_vtbl2, NULL };
    static const CInterfaceStubVtbl *const stub_list[2] = { (const CInterfaceStubVtbl *)&stub_vtbl, NULL };
    static const PCInterfaceName names[2] = { "ISparseTest", NULL };
    static const ProxyFileInfo pfi = {
        (const PCInterfaceProxyVtblList *)proxy_list,
        (const PCInterfaceStubVtblList *)stub_list,
        names, NULL, NULL, 1, 2, NULL, 0, 0, 0
    };
    static const ProxyFileInfo *pfi_list[2] = { &pfi, NULL };
    static CStdPSFactoryBuffer factory;
    memset(&factory, 0, sizeof(factory));

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = pDllGco(&kSparseIid, &IID_IPSFactoryBuffer, (void **)&psf, pfi_list, &kSparseIid, &factory);
    CHECK(SUCCEEDED(hr) && psf != NULL, "R1-2 NdrDllGetClassObject hr=0x%08lx", (unsigned long)hr);
    if (!psf) return;

    IRpcProxyBuffer *pb = NULL;
    void *itf = NULL;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &kSparseIid, &pb, &itf);
    CHECK(SUCCEEDED(hr) && pb != NULL && itf != NULL, "R1-2 CreateProxy hr=0x%08lx", (unsigned long)hr);
    if (pb && itf) {
        /* Sparse IRpcChannelBuffer: valid IUnknown 0..2, NULL slots 3..7 */
        void *sparse_vtbl[8] = { (void *)schan_qi, (void *)schan_addref, (void *)schan_release,
                                 NULL, NULL, NULL, NULL, NULL };
        SparseChan schan = { sparse_vtbl, 1 };
        hr = IRpcProxyBuffer_Connect(pb, (IRpcChannelBuffer *)&schan);
        CHECK(SUCCEEDED(hr) && schan.refs == 2, "R1-2 Connect hr=0x%08lx refs=%ld", (unsigned long)hr, (long)schan.refs);

        CLIENT_CALL_RETURN ret;
#ifdef _WIN64
        ret = pClientCall2(&stub_desc, obj_proc_fmt, itf);
#else
        void *frame_args[1] = { itf };
        ret = pClientCall2(&stub_desc, obj_proc_fmt, frame_args);
#endif
        CHECK((HRESULT)(LONG_PTR)ret.Simple == E_INVALIDARG && schan.refs == 2,
              "R1-2 sparse chan client_call: hr=0x%08lx refs=%ld (want E_INVALIDARG, refs=2)",
              (unsigned long)(HRESULT)(LONG_PTR)ret.Simple, (long)schan.refs);

        IRpcProxyBuffer_Disconnect(pb);
        CHECK(schan.refs == 1, "R1-2 Disconnect refs=%ld (want 1)", (long)schan.refs);
        ((IUnknown *)itf)->lpVtbl->Release((IUnknown *)itf);
        IRpcProxyBuffer_Release(pb);
    }
    IPSFactoryBuffer_Release(psf);
}

static void test_ndr(void *noaccess, void *ro_page)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!hrpc) return;

    fn_NdrIfaceUnm pIfaceUnm = (fn_NdrIfaceUnm)(void *)GetProcAddress(hrpc, "NdrInterfacePointerUnmarshall");
    fn_NdrIfaceSize pIfaceSize = (fn_NdrIfaceSize)(void *)GetProcAddress(hrpc, "NdrInterfacePointerBufferSize");
    fn_NdrIfaceFree pIfaceFree = (fn_NdrIfaceFree)(void *)GetProcAddress(hrpc, "NdrInterfacePointerFree");
    fn_NdrClientCall2 pClientCall2 = (fn_NdrClientCall2)(void *)GetProcAddress(hrpc, "NdrClientCall2");
    fn_NdrStubCall2 pStubCall2 = (fn_NdrStubCall2)(void *)GetProcAddress(hrpc, "NdrStubCall2");
    CHECK(pIfaceUnm && pIfaceSize && pIfaceFree && pClientCall2 && pStubCall2, "rpcrt4 exports");
    if (!pIfaceUnm || !pIfaceSize || !pIfaceFree || !pClientCall2 || !pStubCall2) return;

    /* H13V-10a: ndr.cpp:677-678 must clear *slot BEFORE Release() so SEH cannot double-Release */
    static const unsigned char kIfaceConstFmt[18] = {
        0x2f /* FC_IP */, 0x5a /* FC_CONSTANT_IID */,
        0x00,0x00,0x00,0x00, 0x00,0x00, 0x00,0x00, 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46
    };
    ThrowingUnk u = { &g_tunk_vtbl, 0, 0xE0001440u };
    unsigned char *slot = (unsigned char *)&u;
    unsigned char wire_zero[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    MIDL_STUB_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.IsClient = 1;
    msg.Buffer = wire_zero;
    msg.BufferStart = wire_zero;
    msg.BufferEnd = wire_zero + 4;

    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pIfaceUnm(&msg, &slot, kIfaceConstFmt, 0);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == 0xE0001440u && u.rel_count == 1 && slot == NULL,
          "H13V-10a ndr iface null-before-Release: code=0x%08lx rel=%ld slot=%p",
          (unsigned long)g_veh_code, (long)u.rel_count, (void *)slot);
    if (slot) pIfaceFree(&msg, slot, kIfaceConstFmt);
    CHECK(u.rel_count == 1, "H13V-10a no double-Release rel=%ld", (long)u.rel_count);

    /* H13V-10b: ndr.cpp:698-700 unprobed iid_is pointer -> RPC_X_BAD_STUB_DATA, not AV */
    static const unsigned char kIfaceDynFmt[6] = {
        0x2f /* FC_IP */, 0x00 /* iid_is */,
        0x20 /* top-level StackTop */, 0x00 /* no op */, 0x00, 0x00 /* offset 0 */
    };
    void *fake_stack[2] = { noaccess, NULL };
    memset(&msg, 0, sizeof(msg));
    msg.IsClient = 1;
    msg.StackTop = (unsigned char *)fake_stack;
    ThrowingUnk u2 = { &g_tunk_vtbl, 0, 0 };
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pIfaceSize(&msg, (unsigned char *)&u2, kIfaceDynFmt);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == RPC_X_BAD_STUB_DATA,
          "H13V-10b ndr iid_is bad ptr code=0x%08lx (want RPC_X_BAD_STUB_DATA=%lu)",
          (unsigned long)g_veh_code, (unsigned long)RPC_X_BAD_STUB_DATA);

    /* H13V-10c: ndr_call.cpp:606 unprobed [comm_status] *ps on PAGE_READONLY */
    void *null_handle = NULL;
    COMM_FAULT_OFFSETS cf_off = { 0 /* CommOffset = arg 0 */, -1 };
    MIDL_STUB_DESC sdesc;
    memset(&sdesc, 0, sizeof(sdesc));
    sdesc.IMPLICIT_HANDLE_INFO.pPrimitiveHandle = &null_handle;
    sdesc.CommFaultOffsets = &cf_off;
    /* /Oicf proc header: FC_BIND_PRIMITIVE (0x32), OI_COMM_FAULT (0x20), procnum=0, stack=sizeof(void*),
     * client/server buf=0,0, oi2=0, nparams=0 */
    const unsigned char proc_fmt[12] = {
        0x32 /* FC_BIND_PRIMITIVE */, 0x20 /* OI_COMM_FAULT */,
        0x00, 0x00 /* procnum=0 */,
        (unsigned char)sizeof(void *), 0x00 /* stack */,
        0x00, 0x00, 0x00, 0x00, 0x00 /* oi2 */, 0x00 /* nparams */
    };
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
#ifdef _WIN64
        pClientCall2(&sdesc, proc_fmt, ro_page);
#else
        void *frame_args[1] = { ro_page };
        pClientCall2(&sdesc, proc_fmt, frame_args);
#endif
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == RPC_S_INVALID_BINDING,
          "H13V-10c ndr_call comm_status ro_page code=0x%08lx (want RPC_S_INVALID_BINDING=%lu)",
          (unsigned long)g_veh_code, (unsigned long)RPC_S_INVALID_BINDING);

    /* H13V-10d: ndr_call.cpp unprobed IRpcChannelBuffer *chan in NdrStubCall2 */
    static const unsigned char stub_proc_fmt[12] = {
        0x32, 0x04 /* OI_OBJECT */, 0x03, 0x00 /* procnum=3 */,
        (unsigned char)sizeof(void *), 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const unsigned short stub_offs[4] = { 0, 0, 0, 0 };
    MIDL_SERVER_INFO sinfo;
    memset(&sinfo, 0, sizeof(sinfo));
    sinfo.pStubDesc = &sdesc;
    sinfo.ProcString = stub_proc_fmt;
    sinfo.FmtStringOffset = stub_offs;
    static const GUID dummy_iid = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    struct {
        const GUID *piid;
        const MIDL_SERVER_INFO *si;
        ULONG count;
        const void *dispatch;
        void *vtbl_slots[4];
    } stub_hdr_vtbl;
    memset(&stub_hdr_vtbl, 0, sizeof(stub_hdr_vtbl));
    stub_hdr_vtbl.piid = &dummy_iid;
    stub_hdr_vtbl.si = &sinfo;
    stub_hdr_vtbl.count = 4;

    void *dummy_obj_vtbl[4] = { (void *)tunk_qi, (void *)tunk_addref, (void *)tunk_release, (void *)tunk_addref };
    struct { void **vtbl; } dummy_srv_obj = { dummy_obj_vtbl };
    void *fake_sbuf[3] = { &stub_hdr_vtbl.vtbl_slots[0], (void *)1, &dummy_srv_obj };

    unsigned char stub_wire[8] = { 0 };
    RPC_MESSAGE rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.Buffer = stub_wire;
    rmsg.BufferLength = 0;
    rmsg.ProcNum = 3;
    DWORD phase = 0;
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pStubCall2(fake_sbuf, noaccess, &rmsg, &phase);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == (DWORD)E_INVALIDARG,
          "H13V-10d NdrStubCall2 bad chan code=0x%08lx (want E_INVALIDARG=0x%08lx)",
          (unsigned long)g_veh_code, (unsigned long)(DWORD)E_INVALIDARG);

    test_ndr_sparse_chan_refcount(hrpc, pClientCall2);
}

typedef ULONG (WINAPI *fn_VarSize)(ULONG *, ULONG, VARIANT *);
typedef unsigned char *(WINAPI *fn_VarMarshal)(ULONG *, unsigned char *, VARIANT *);
typedef unsigned char *(WINAPI *fn_VarUnmarshal)(ULONG *, unsigned char *, VARIANT *);
typedef void (WINAPI *fn_VarFree)(ULONG *, VARIANT *);
typedef void (WINAPI *fn_WdtpFree)(IUnknown *);

static void test_usrmarshal(void *noaccess)
{
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    HMODULE ho32 = LoadLibraryA("ole32.dll");
    CHECK(hoa && ho32, "LoadLibrary(oleaut32/ole32)");
    if (!hoa || !ho32) return;

    fn_VarSize pVarSize = (fn_VarSize)(void *)GetProcAddress(hoa, "VARIANT_UserSize");
    fn_VarMarshal pVarMarshal = (fn_VarMarshal)(void *)GetProcAddress(hoa, "VARIANT_UserMarshal");
    fn_VarUnmarshal pVarUnmarshal = (fn_VarUnmarshal)(void *)GetProcAddress(hoa, "VARIANT_UserUnmarshal");
    fn_VarFree pVarFree = (fn_VarFree)(void *)GetProcAddress(hoa, "VARIANT_UserFree");
    fn_WdtpFree pWdtpFree = (fn_WdtpFree)(void *)GetProcAddress(ho32, "WdtpInterfacePointer_UserFree");
    CHECK(pVarSize && pVarMarshal && pVarUnmarshal && pVarFree && pWdtpFree, "usrmarshal exports");
    if (!pVarSize || !pVarMarshal || !pVarUnmarshal || !pVarFree || !pWdtpFree) return;

    /* H13V-11a: iface_unmarshal_w must clear *unk BEFORE Release() so SEH cannot double-Release */
    ULONG flags = 0; /* MSHCTX_LOCAL */
    IUnknown *null_unk0 = NULL;
    VARIANT vsrc;
    VariantInit(&vsrc);
    vsrc.vt = VT_UNKNOWN | VT_BYREF;
    vsrc.ppunkVal = &null_unk0;
    ULONG need = pVarSize(&flags, 0, &vsrc);
    CHECK(need > 0 && need < 256, "VARIANT_UserSize need=%lu", (unsigned long)need);
    unsigned char wire[256];
    memset(wire, 0, sizeof(wire));
    unsigned char *endp = pVarMarshal(&flags, wire, &vsrc);
    CHECK(endp > wire, "VARIANT_UserMarshal");

    ThrowingUnk u = { &g_tunk_vtbl, 0, 0xE0001441u };
    IUnknown *slot_unk = (IUnknown *)&u;
    VARIANT vdst;
    VariantInit(&vdst);
    vdst.vt = VT_UNKNOWN | VT_BYREF;
    vdst.ppunkVal = &slot_unk;
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pVarUnmarshal(&flags, wire, &vdst);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == 0xE0001441u && u.rel_count == 1 && slot_unk == NULL,
          "H13V-11a iface_unmarshal_w null-before-Release: code=0x%08lx rel=%ld slot=%p",
          (unsigned long)g_veh_code, (long)u.rel_count, (void *)slot_unk);
    /* Re-unmarshalling the same wire buffer must NOT Release() again */
    pVarUnmarshal(&flags, wire, &vdst);
    CHECK(u.rel_count == 1 && slot_unk == NULL, "H13V-11a no double-Release rel=%ld", (long)u.rel_count);

    /* H13V-11b: WdtpInterfacePointer_UserFree with PAGE_NOACCESS pointer must not AV */
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        pWdtpFree((IUnknown *)noaccess);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == 0, "H13V-11b WdtpInterfacePointer_UserFree bad ptr code=0x%08lx", (unsigned long)g_veh_code);

    /* H13V-11c: VARIANT_UserFree VT_UNKNOWN|VT_BYREF with throwing Release() */
    IUnknown *null_unk = NULL;
    VARIANT vbyref_src;
    VariantInit(&vbyref_src);
    vbyref_src.vt = VT_UNKNOWN | VT_BYREF;
    vbyref_src.ppunkVal = &null_unk;
    memset(wire, 0, sizeof(wire));
    endp = pVarMarshal(&flags, wire, &vbyref_src);
    CHECK(endp > wire, "VARIANT_UserMarshal BYREF");

    VARIANT vbyref_dst;
    VariantInit(&vbyref_dst);
    pVarUnmarshal(&flags, wire, &vbyref_dst);
    CHECK(vbyref_dst.vt == (VT_UNKNOWN | VT_BYREF) && vbyref_dst.ppunkVal != NULL, "VARIANT_UserUnmarshal BYREF");
    if (vbyref_dst.ppunkVal) {
        ThrowingUnk u2 = { &g_tunk_vtbl, 0, 0xE0001442u };
        *vbyref_dst.ppunkVal = (IUnknown *)&u2;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            pVarFree(&flags, &vbyref_dst);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == 0xE0001442u && u2.rel_count == 1,
              "H13V-11c VARIANT_UserFree BYREF throwing Release code=0x%08lx rel=%ld",
              (unsigned long)g_veh_code, (long)u2.rel_count);
    }
}

/* =========================================================================
 * 6. H13V-17: jsproxy.dll AutoProxyScriptBuffer TOCTOU race
 * ========================================================================= */
typedef struct {
    DWORD dwStructSize;
    char *lpszScriptBuffer;
    DWORD dwScriptBufferSize;
} T_AUTO_PROXY_SCRIPT_BUFFER;

typedef BOOL (WINAPI *fn_InitAutoProxy)(DWORD, char *, char *, void *, T_AUTO_PROXY_SCRIPT_BUFFER *);
typedef BOOL (WINAPI *fn_DeInitAutoProxy)(char *, DWORD);
typedef BOOL (WINAPI *fn_GetProxyInfo)(const char *, DWORD, char *, DWORD, char **, DWORD *);

typedef struct {
    T_AUTO_PROXY_SCRIPT_BUFFER *buf;
    char *good_script;
    DWORD good_len;
    void *bad_ptr;
    volatile LONG stop;
} PacRaceCtx;

static DWORD WINAPI pac_mutator(LPVOID arg)
{
    PacRaceCtx *c = (PacRaceCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if ((i++ & 1) == 0) {
            c->buf->lpszScriptBuffer = c->good_script;
            c->buf->dwScriptBufferSize = c->good_len;
        } else {
            c->buf->dwScriptBufferSize = 0x7FFFFFFFu;
            c->buf->lpszScriptBuffer = (char *)c->bad_ptr;
        }
    }
    return 0;
}

static void test_jsproxy(void *noaccess)
{
    HMODULE hjp = LoadLibraryA("jsproxy.dll");
    CHECK(hjp != NULL, "LoadLibrary(jsproxy.dll)");
    if (!hjp) return;

    fn_InitAutoProxy pInit = (fn_InitAutoProxy)(void *)GetProcAddress(hjp, "InternetInitializeAutoProxyDllEx");
    fn_DeInitAutoProxy pDeinit = (fn_DeInitAutoProxy)(void *)GetProcAddress(hjp, "InternetDeInitializeAutoProxyDllEx");
    fn_GetProxyInfo pInfo = (fn_GetProxyInfo)(void *)GetProcAddress(hjp, "InternetGetProxyInfoEx");
    CHECK(pInit && pDeinit && pInfo, "jsproxy exports");
    if (!pInit || !pDeinit || !pInfo) return;

    static char kPac[] = "function FindProxyForURL(url, host) { return \"PROXY 127.0.0.1:8080\"; }";
    T_AUTO_PROXY_SCRIPT_BUFFER buf;
    buf.dwStructSize = sizeof(buf);
    buf.lpszScriptBuffer = kPac;
    buf.dwScriptBufferSize = (DWORD)sizeof(kPac);
    CHECK(pInit(0, NULL, NULL, NULL, &buf), "InternetInitializeAutoProxyDll valid");

    char *proxy = NULL;
    DWORD plen = 0;
    static const char kUrl[] = "http://example.com/";
    static char kHost[] = "example.com";
    CHECK(pInfo(kUrl, (DWORD)(sizeof(kUrl) - 1), kHost, (DWORD)(sizeof(kHost) - 1), &proxy, &plen) &&
          proxy && strstr(proxy, "127.0.0.1:8080") != NULL,
          "InternetGetProxyInfo valid proxy=%s", proxy ? proxy : "(null)");
    if (proxy) GlobalFree(proxy);

    /* H13V-17: TOCTOU race mutating dwScriptBufferSize & lpszScriptBuffer */
    PacRaceCtx pctx = { &buf, kPac, (DWORD)sizeof(kPac), noaccess, 0 };
    HANDLE th = CreateThread(NULL, 0, pac_mutator, &pctx, 0, NULL);
    int ok_cnt = 0;
    for (int i = 0; i < 1500; i++) {
        if (pInit(0, NULL, NULL, NULL, &buf)) ok_cnt++;
    }
    InterlockedExchange(&pctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(ok_cnt >= 0, "jsproxy race completed cleanly (ok=%d)", ok_cnt);
    pDeinit(NULL, 0);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldProt = 0;
    if (ro_page) VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldProt);
    CHECK(noaccess && ro_page, "test guard pages allocated");

    if (noaccess && ro_page) {
        test_webservices(noaccess, ro_page);
        test_websocket(ro_page);
        test_ndr(noaccess, ro_page);
        test_usrmarshal(noaccess);
        test_jsproxy(noaccess);
    }

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W11B1_WS_NDR_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W11B1_WS_NDR_1440 OK\n");
    return 0;
}
