/*
 * Bug Hunt 72 Domain-1 regression test (H72-DLK-01..06 + P3 notes):
 *   1. H72-DLK-01 (rpcrt4_ext.cpp):
 *      - Isolated async RPC retire drain: unrelated CloseHandle / ReadFile / thread-exit
 *        (tt_retire_obj_drain) NEVER invokes guest NDR generic unbind or writes guest [out]
 *        buffers; unlocked RpcAsync* / NdrAsyncClientCall entry points drain cleanly.
 *   2. H72-DLK-02 (webservices_channel.cpp):
 *      - Isolated ChannelCall retire drain: unrelated CloseHandle / ReadFile / thread-exit
 *        NEVER invokes custom channel freeChannelCallback; unlocked Ws* entry points drain
 *        g_retired_ws_calls and PRESERVE freeChannelCallback(customInstance) (no longer
 *        permanently dropped via skip_guest_cb=true).
 *      - Detached socket / NamedPipe / listener teardown runs strictly outside ScopedLock.
 *   3. H72-DLK-05 (mshtml_xhr.cpp):
 *      - HtmlXhrObj::send() drains retired send guards at unlocked entry before allocating
 *        body_data / tt_http_req (and unrelated I/O never touches guest IDispatch).
 *   4. P3 notes (fiber.cpp, winmm_mci.cpp WavSource::~WavSource, upnp.cpp AsyncFindJob):
 *      - Fiber terminate + retire-drain fast-path/guard smoke test.
 *      - MCI WavSource open/play/terminate/close smoke test with LastError preservation.
 *      - UPnPDeviceFinder async find create/start/cancel/release smoke test.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <mmsystem.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Unrelated I/O helper (triggers tt_retire_obj_drain via CloseHandle/ReadFile/WriteFile/exit) ---- */
static DWORD WINAPI unrelated_io_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 16; i++) {
        HANDLE r = NULL, w = NULL;
        if (CreatePipe(&r, &w, NULL, 0)) {
            char msg[4] = { 'p', 'i', 'n', 'g' };
            char buf[4] = { 0 };
            DWORD nw = 0, nr = 0;
            WriteFile(w, msg, sizeof msg, &nw, NULL);
            ReadFile(r, buf, sizeof buf, &nr, NULL);
            CloseHandle(w);
            CloseHandle(r);
        }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) CloseHandle(ev);
    }
    return 0;
}

static void run_unrelated_io(void)
{
    HANDLE th = CreateThread(NULL, 0, unrelated_io_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(unrelated_io) failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "unrelated_io_thread timed out");
        CloseHandle(th);
    }
    HANDLE r = NULL, w = NULL;
    if (CreatePipe(&r, &w, NULL, 0)) {
        char b = 'x', o = 0;
        DWORD n = 0;
        WriteFile(w, &b, 1, &n, NULL);
        ReadFile(r, &o, 1, &n, NULL);
        CloseHandle(w);
        CloseHandle(r);
    }
}

/* ============================================================================
 * Case 1 (H72-DLK-01): RpcAsync retire-drain isolation + unlocked RpcAsync* drain
 * ============================================================================ */
void *__RPC_USER MIDL_user_allocate(size_t n) { return malloc(n ? n : 1); }
void __RPC_USER MIDL_user_free(void *p) { free(p); }

static RPC_BINDING_HANDLE g_rpc_real_binding = NULL;
static HANDLE g_rpc_srv_entered = NULL;
static HANDLE g_rpc_srv_release = NULL;
static HANDLE g_rpc_cb_entered = NULL;
static volatile LONG g_rpc_binds = 0;
static volatile LONG g_rpc_unbinds = 0;
static volatile LONG g_rpc_disallow_unbind = 0;
static volatile LONG g_rpc_wrong_unbind_ctx = 0;
static volatile LONG g_rpc_out_val = 0x5A5A5A5AL;

static handle_t WINAPI h72_gen_bind(void *obj)
{
    (void)obj;
    InterlockedIncrement(&g_rpc_binds);
    return g_rpc_real_binding;
}

static void WINAPI h72_gen_unbind(void *obj, unsigned char *h)
{
    (void)obj; (void)h;
    InterlockedIncrement(&g_rpc_unbinds);
    if (InterlockedCompareExchange(&g_rpc_disallow_unbind, 0, 0))
        InterlockedIncrement(&g_rpc_wrong_unbind_ctx);
}

static const GENERIC_BINDING_ROUTINE_PAIR kH72GenPairs[] = {
    { (GENERIC_BINDING_ROUTINE)h72_gen_bind, (GENERIC_UNBIND_ROUTINE)h72_gen_unbind }
};

static const GUID kIfH72Async = { 0x72011440, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
static const RPC_SYNTAX_IDENTIFIER kH72Ndr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
};

#define U16_(v) (unsigned char)((v) & 0xFF), (unsigned char)(((v) >> 8) & 0xFF)
#define PSZ_ ((unsigned short)sizeof(void *))

static const unsigned char kH72TypeFmt[] = {
    0x00, 0x00,
    0x11, 0x0C, 0x08, 0x5C, /* [2]: FC_RP | FC_ALLOCED_ON_STACK | FC_SIMPLE_POINTER -> FC_LONG */
};

static LONG WINAPI srv_h72_block(handle_t h, LONG in_v, LONG *out_v)
{
    (void)h;
    if (g_rpc_srv_entered) SetEvent(g_rpc_srv_entered);
    if (g_rpc_srv_release) WaitForSingleObject(g_rpc_srv_release, 5000);
    if (out_v) *out_v = in_v + 100;
    return in_v + 1;
}

/* Server sync proc: (handle_t h, LONG in_v, [out] LONG *out_v) -> LONG */
static const unsigned char kH72SrvProcFmt[] = {
    0x00, 0x00, U16_(0), U16_(4 * PSZ_),
    0x32, 0x00, U16_(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x03,
    U16_(0x0048), U16_(1 * PSZ_), 0x08, 0x00, /* [in] LONG */
    U16_(0x0150), U16_(2 * PSZ_), 0x08, 0x00, /* [out] SimpleRef LONG* */
    U16_(0x0070), U16_(3 * PSZ_), 0x08, 0x00, /* [out,retval] LONG */
};

/* Client async proc with FC_BIND_GENERIC (pair 0): (PRPC_ASYNC_STATE as, void *gen_h, LONG in_v, [out] LONG *out_v) -> LONG */
static const unsigned char kH72CliProcFmt[] = {
    0x00, 0x00, U16_(0), U16_(5 * PSZ_),
    0x31, (unsigned char)sizeof(void *), U16_(1 * PSZ_), 0x00, 0x00, /* FC_BIND_GENERIC pair 0 */
    0x00, 0x00, 0x00, 0x00, 0x84, 0x03, /* Oi2_ASYNC | HasReturn, 3 params */
    U16_(0x0048), U16_(2 * PSZ_), 0x08, 0x00, /* [in] LONG */
    U16_(0x0150), U16_(3 * PSZ_), 0x08, 0x00, /* [out] SimpleRef LONG* */
    U16_(0x0070), U16_(4 * PSZ_), 0x08, 0x00, /* [out,retval] LONG */
};

static const unsigned short kH72Offsets[] = { 0 };
static const SERVER_ROUTINE kH72Routines[] = { (SERVER_ROUTINE)srv_h72_block };
static RPC_DISPATCH_FUNCTION kH72DispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kH72Disp = { 1, kH72DispFns, 0 };
static RPC_SERVER_INTERFACE kH72SrvIf;
static RPC_CLIENT_INTERFACE kH72CliIf;
static MIDL_STUB_DESC kH72SrvDesc, kH72CliDesc;
static MIDL_SERVER_INFO kH72SrvInfo;

static void call_h72_async(PRPC_ASYNC_STATE as, void *gen_h, LONG in_v, LONG *out_v)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kH72CliDesc, kH72CliProcFmt, as, gen_h, in_v, out_v);
#else
    void *frame[4] = { as, gen_h, (void *)(intptr_t)in_v, out_v };
    NdrAsyncClientCall(&kH72CliDesc, kH72CliProcFmt, frame);
#endif
}

static void WINAPI h72_rpc_exit_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)ctx; (void)ev;
    LONG rep = 0;
    /* Complete inline on notify worker so g_async_calls drops its ref, then exit worker to
     * push AsyncCall onto g_async_retired via async_worker_unwind. */
    RpcAsyncCompleteCall(as, &rep);
    if (g_rpc_cb_entered) SetEvent(g_rpc_cb_entered);
    ExitThread(0);
}

static void test_case1_rpc_async_retire_isolation(void)
{
    memset(&kH72SrvIf, 0, sizeof kH72SrvIf);
    kH72SrvIf.Length = sizeof kH72SrvIf;
    kH72SrvIf.InterfaceId.SyntaxGUID = kIfH72Async;
    kH72SrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kH72SrvIf.TransferSyntax = kH72Ndr20;
    kH72SrvIf.DispatchTable = &kH72Disp;
    kH72SrvIf.InterpreterInfo = &kH72SrvInfo;

    memset(&kH72CliIf, 0, sizeof kH72CliIf);
    kH72CliIf.Length = sizeof kH72CliIf;
    kH72CliIf.InterfaceId = kH72SrvIf.InterfaceId;
    kH72CliIf.TransferSyntax = kH72Ndr20;

    memset(&kH72SrvDesc, 0, sizeof kH72SrvDesc);
    kH72SrvDesc.RpcInterfaceInformation = &kH72SrvIf;
    kH72SrvDesc.pfnAllocate = MIDL_user_allocate;
    kH72SrvDesc.pfnFree = MIDL_user_free;
    kH72SrvDesc.pFormatTypes = kH72TypeFmt;
    kH72SrvDesc.Version = 0x50002;
    kH72SrvDesc.MIDLVersion = 0x8000253;

    kH72CliDesc = kH72SrvDesc;
    kH72CliDesc.RpcInterfaceInformation = &kH72CliIf;
    kH72CliDesc.aGenericBindingRoutinePairs = kH72GenPairs;

    memset(&kH72SrvInfo, 0, sizeof kH72SrvInfo);
    kH72SrvInfo.pStubDesc = &kH72SrvDesc;
    kH72SrvInfo.DispatchTable = kH72Routines;
    kH72SrvInfo.ProcString = kH72SrvProcFmt;
    kH72SrvInfo.FmtStringOffset = kH72Offsets;

    g_rpc_srv_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rpc_srv_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rpc_cb_entered = CreateEventW(NULL, TRUE, FALSE, NULL);

    char ep[64];
    snprintf(ep, sizeof ep, "h72_dlk_rpc_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "case1: RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIf(&kH72SrvIf, NULL, NULL) == RPC_S_OK, "case1: RpcServerRegisterIf");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "case1: RpcServerListen");

    RPC_CSTR sb = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "case1: Compose");
    CHECK(RpcBindingFromStringBindingA(sb, &g_rpc_real_binding) == RPC_S_OK && g_rpc_real_binding != NULL, "case1: FromStringBinding");
    if (sb) RpcStringFreeA(&sb);
    if (!g_rpc_real_binding) return;

    /* Part 1A: Cancel an in-flight generic-binding async call; verify unrelated CloseHandle/ReadFile
     * never triggers generic unbind or overwrites [out], and RpcAsyncCompleteCall finishes cleanly. */
    RPC_ASYNC_STATE as1;
    memset(&as1, 0, sizeof as1);
    CHECK(RpcAsyncInitializeHandle(&as1, sizeof as1) == RPC_S_OK, "case1a: RpcAsyncInitializeHandle");
    as1.NotificationType = RpcNotificationTypeEvent;
    as1.u.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_rpc_out_val = 0x5A5A5A5AL;
    LONG binds0 = g_rpc_binds, unbinds0 = g_rpc_unbinds;

    call_h72_async(&as1, (void *)(uintptr_t)0x7201u, 41, (LONG *)&g_rpc_out_val);
    CHECK(WaitForSingleObject(g_rpc_srv_entered, 5000) == WAIT_OBJECT_0, "case1a: server did not enter");
    CHECK(g_rpc_binds == binds0 + 1, "case1a: generic bind did not run");

    CHECK(RpcAsyncCancelCall(&as1, TRUE) == RPC_S_OK, "case1a: RpcAsyncCancelCall");
    CHECK(WaitForSingleObject(as1.u.hEvent, 5000) == WAIT_OBJECT_0, "case1a: cancel event not signaled");

    /* Before RpcAsyncCompleteCall: unrelated I/O must not call unbind or clobber out_val */
    InterlockedExchange(&g_rpc_disallow_unbind, 1);
    run_unrelated_io();
    CHECK(g_rpc_wrong_unbind_ctx == 0 && g_rpc_unbinds == unbinds0,
          "case1a: generic unbind ran during unrelated I/O (wrong=%ld unbinds=%ld)",
          (long)g_rpc_wrong_unbind_ctx, (long)g_rpc_unbinds);
    CHECK(g_rpc_out_val == 0x5A5A5A5AL, "case1a: [out] clobbered before CompleteCall (0x%lx)", (unsigned long)g_rpc_out_val);
    InterlockedExchange(&g_rpc_disallow_unbind, 0);

    LONG rep1 = 0;
    RPC_STATUS st1 = RpcAsyncCompleteCall(&as1, &rep1);
    CHECK(st1 == RPC_S_CALL_CANCELLED, "case1a: RpcAsyncCompleteCall expected CANCELLED got %ld", (long)st1);
    CHECK(g_rpc_unbinds == unbinds0 + 1, "case1a: generic unbind did not run on CompleteCall (%ld)", (long)g_rpc_unbinds);
    CHECK(g_rpc_out_val == 0, "case1a: [out] not cleared on cancelled CompleteCall (0x%lx)", (unsigned long)g_rpc_out_val);
    CloseHandle(as1.u.hEvent);

    /* Part 1B: Push retired AsyncCall via notify-worker ExitThread; verify unrelated I/O stays
     * isolated and unlocked RpcAsyncInitializeHandle / RpcAsyncGetCallStatus drains g_async_retired. */
    SetEvent(g_rpc_srv_release);
    ResetEvent(g_rpc_cb_entered);
    RPC_ASYNC_STATE as2;
    memset(&as2, 0, sizeof as2);
    CHECK(RpcAsyncInitializeHandle(&as2, sizeof as2) == RPC_S_OK, "case1b: RpcAsyncInitializeHandle");
    as2.NotificationType = RpcNotificationTypeCallback;
    as2.u.NotificationRoutine = h72_rpc_exit_cb;
    LONG out2 = 0;
    call_h72_async(&as2, (void *)(uintptr_t)0x7202u, 7, &out2);
    CHECK(WaitForSingleObject(g_rpc_cb_entered, 5000) == WAIT_OBJECT_0, "case1b: callback worker did not run");
    Sleep(40); /* let exited notify worker finish unwind & push onto g_async_retired */
    CHECK(out2 == 107, "case1b: expected out2=107 got %ld", (long)out2);

    InterlockedExchange(&g_rpc_disallow_unbind, 1);
    run_unrelated_io();
    CHECK(g_rpc_wrong_unbind_ctx == 0, "case1b: unexpected unbind during unrelated I/O");
    InterlockedExchange(&g_rpc_disallow_unbind, 0);

    /* Unlocked RpcAsync* entry points drain g_async_retired cleanly */
    RPC_ASYNC_STATE dummy_as;
    memset(&dummy_as, 0, sizeof dummy_as);
    CHECK(RpcAsyncInitializeHandle(&dummy_as, sizeof dummy_as) == RPC_S_OK, "case1b: drain via RpcAsyncInitializeHandle");
    CHECK(RpcAsyncGetCallStatus(&dummy_as) == RPC_S_INVALID_BINDING, "case1b: drain via RpcAsyncGetCallStatus");

    RpcBindingFree(&g_rpc_real_binding);
    CloseHandle(g_rpc_srv_entered);
    CloseHandle(g_rpc_srv_release);
    CloseHandle(g_rpc_cb_entered);
}

/* ============================================================================
 * Case 2 (H72-DLK-02): WebServices custom freeChannelCallback preservation +
 *   isolated ChannelCall retire drain + unlocked CloseHandle / NamedPipe teardown
 * ============================================================================ */
static HANDLE g_ws_in_cb = NULL;
static HANDLE g_ws_cb_block = NULL;
static volatile LONG g_ws_free_cb_count = 0;
static void *volatile g_ws_free_cb_inst = NULL;
static volatile LONG g_ws_disallow_free_cb = 0;
static volatile LONG g_ws_wrong_free_ctx = 0;

static HRESULT WINAPI ws_cc_create(WS_CHANNEL_TYPE t, const void *p, ULONG s, void **inst, WS_ERROR *e)
{
    (void)t; (void)p; (void)s; (void)e;
    *inst = (void *)(uintptr_t)0xCAFE7202u;
    return S_OK;
}
static void WINAPI ws_cc_free(void *inst)
{
    g_ws_free_cb_inst = inst;
    InterlockedIncrement(&g_ws_free_cb_count);
    if (InterlockedCompareExchange(&g_ws_disallow_free_cb, 0, 0))
        InterlockedIncrement(&g_ws_wrong_free_ctx);
}
static HRESULT WINAPI ws_cc_open(void *inst, const WS_ENDPOINT_ADDRESS *ep, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{
    (void)inst; (void)ep; (void)ac; (void)e;
    return S_OK;
}
static HRESULT WINAPI ws_cc_close(void *inst, const WS_ASYNC_CONTEXT *ac, WS_ERROR *e)
{
    (void)inst; (void)ac; (void)e;
    return S_OK;
}
static HRESULT WINAPI ws_cc_abort(void *inst, WS_ERROR *e)
{
    (void)inst; (void)e;
    return S_OK;
}
static HRESULT WINAPI ws_cc_reset(void *inst, WS_ERROR *e)
{
    (void)inst; (void)e;
    return S_OK;
}

static HRESULT WINAPI ws_body_write_cb(WS_XML_WRITER *writer, WS_TYPE_MAPPING map, const void *desc,
                                       const void *val, ULONG valSize, WS_ERROR *err)
{
    (void)writer; (void)map; (void)desc; (void)val; (void)valSize; (void)err;
    if (g_ws_in_cb) SetEvent(g_ws_in_cb);
    if (g_ws_cb_block) WaitForSingleObject(g_ws_cb_block, 15000);
    return S_OK;
}

typedef HRESULT (CALLBACK *T_WS_WRITE_TYPE_CB)(WS_XML_WRITER *, WS_TYPE_MAPPING, const void *,
                                               const void *, ULONG, WS_ERROR *);
typedef struct {
    ULONG size;
    ULONG alignment;
    void *readCallback;
    T_WS_WRITE_TYPE_CB writeCallback;
    void *descriptionData;
    void *isDefaultValueCallback;
} T_WS_CUSTOM_TYPE_DESCRIPTION;
typedef HRESULT (WINAPI *pfn_WsAbortChannel)(WS_CHANNEL *, WS_ERROR *);
typedef HRESULT (WINAPI *pfn_WsAbortListener)(WS_LISTENER *, WS_ERROR *);

struct WsSendWorkerArg {
    WS_CHANNEL *ch;
    WS_MESSAGE *msg;
};

static DWORD WINAPI ws_send_worker(void *arg)
{
    struct WsSendWorkerArg *a = (struct WsSendWorkerArg *)arg;
    static BYTE kLoc[] = "Ping";
    static BYTE kNs[] = "urn:h72";
    WS_XML_STRING loc = { 4, kLoc, NULL, 0 };
    WS_XML_STRING ns = { 7, kNs, NULL, 0 };
    T_WS_CUSTOM_TYPE_DESCRIPTION ctd;
    memset(&ctd, 0, sizeof ctd);
    ctd.size = sizeof(DWORD);
    ctd.alignment = 4;
    ctd.writeCallback = ws_body_write_cb;
    WS_ELEMENT_DESCRIPTION ed;
    memset(&ed, 0, sizeof ed);
    ed.elementLocalName = &loc;
    ed.elementNs = &ns;
    ed.type = WS_CUSTOM_TYPE;
    ed.typeDescription = &ctd;
    WS_MESSAGE_DESCRIPTION md;
    memset(&md, 0, sizeof md);
    md.bodyElementDescription = &ed;
    DWORD val = 1234;
    WsSendMessage(a->ch, a->msg, &md, WS_WRITE_REQUIRED_VALUE, &val, sizeof val, NULL, NULL);
    return 0;
}

static void test_case2_webservices_channel_retire_and_close(void)
{
    /* Part 2A: Custom channel freeChannelCallback preservation + retire-drain isolation */
    g_ws_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ws_cb_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ws_free_cb_count = 0;
    g_ws_free_cb_inst = NULL;
    g_ws_disallow_free_cb = 0;
    g_ws_wrong_free_ctx = 0;

    WS_CUSTOM_CHANNEL_CALLBACKS cbs;
    memset(&cbs, 0, sizeof cbs);
    cbs.createChannelCallback = ws_cc_create;
    cbs.freeChannelCallback = ws_cc_free;
    cbs.openChannelCallback = ws_cc_open;
    cbs.closeChannelCallback = ws_cc_close;
    cbs.abortChannelCallback = ws_cc_abort;
    cbs.resetChannelCallback = ws_cc_reset;
    /* Leave writeMessageStartCallback/writeMessageEndCallback NULL so WsSendMessage uses
     * ChannelIoScope (ch->calls++) and invokes our custom body writeCallback inside it. */
    WS_CHANNEL_PROPERTY prop = { WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS, &cbs, sizeof cbs };
    WS_CHANNEL *ch = NULL;
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_CUSTOM_CHANNEL_BINDING, &prop, 1, NULL, &ch, NULL);
    CHECK(SUCCEEDED(hr) && ch != NULL, "case2a: WsCreateChannel custom failed hr=0x%lx", (unsigned long)hr);

    WS_MESSAGE *msg = NULL;
    hr = WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msg, NULL);
    CHECK(SUCCEEDED(hr) && msg != NULL, "case2a: WsCreateMessage failed hr=0x%lx", (unsigned long)hr);

    if (ch && msg) {
        WS_ENDPOINT_ADDRESS ep;
        memset(&ep, 0, sizeof ep);
        CHECK(WsOpenChannel(ch, &ep, NULL, NULL) == S_OK, "case2a: WsOpenChannel custom failed");

        struct WsSendWorkerArg warg = { ch, msg };
        HANDLE wth = CreateThread(NULL, 0, ws_send_worker, &warg, 0, NULL);
        CHECK(wth != NULL, "case2a: CreateThread failed");
        if (wth) {
            CHECK(WaitForSingleObject(g_ws_in_cb, 5000) == WAIT_OBJECT_0, "case2a: worker did not reach writeCallback");
            /* Free channel while worker holds ChannelIoScope (calls == 1, io.idle() == true) */
            WsFreeChannel(ch);
            CHECK(g_ws_free_cb_count == 0, "case2a: freeChannelCallback ran prematurely while call active");
            /* Terminate worker -> ChannelIoScope::left retires ChannelCall to g_retired_ws_calls */
            CHECK(TerminateThread(wth, 0) != 0, "case2a: TerminateThread failed");
            WaitForSingleObject(wth, 5000);
            CloseHandle(wth);
        }

        /* Isolation check: unrelated CloseHandle/ReadFile/thread-exit must NOT drain g_retired_ws_calls */
        InterlockedExchange(&g_ws_disallow_free_cb, 1);
        run_unrelated_io();
        CHECK(g_ws_wrong_free_ctx == 0 && g_ws_free_cb_count == 0,
              "case2a: freeChannelCallback ran during unrelated I/O (wrong=%ld count=%ld)",
              (long)g_ws_wrong_free_ctx, (long)g_ws_free_cb_count);
        InterlockedExchange(&g_ws_disallow_free_cb, 0);

        /* Unlocked Ws* entry point MUST drain g_retired_ws_calls AND invoke freeChannelCallback! */
        WS_MESSAGE *drain_msg = NULL;
        CHECK(WsCreateMessage(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &drain_msg, NULL) == S_OK,
              "case2a: drain WsCreateMessage failed");
        if (drain_msg) WsFreeMessage(drain_msg);

        CHECK(g_ws_free_cb_count == 1 && g_ws_free_cb_inst == (void *)(uintptr_t)0xCAFE7202u,
              "case2a: freeChannelCallback not preserved on retired drain (count=%ld inst=%p)",
              (long)g_ws_free_cb_count, g_ws_free_cb_inst);

        WsFreeMessage(msg);
    }
    CloseHandle(g_ws_in_cb);
    CloseHandle(g_ws_cb_block);

    HMODULE wsmod = GetModuleHandleA("webservices.dll");
    pfn_WsAbortListener pAbortLst = wsmod ? (pfn_WsAbortListener)GetProcAddress(wsmod, "WsAbortListener") : NULL;
    pfn_WsAbortChannel pAbortCh = wsmod ? (pfn_WsAbortChannel)GetProcAddress(wsmod, "WsAbortChannel") : NULL;

    /* Part 2B: NamedPipe listener open/abort/reset/open/close/free (exercises moved CloseHandle outside lock) */
    WS_LISTENER *lst = NULL;
    hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &lst, NULL);
    CHECK(SUCCEEDED(hr) && lst != NULL, "case2b: WsCreateListener NamedPipe failed hr=0x%lx", (unsigned long)hr);
    if (lst) {
        WCHAR url_buf[128];
        int ulen = swprintf(url_buf, sizeof(url_buf) / sizeof(url_buf[0]),
                            L"net.pipe://localhost/h72_dlk_pipe_%lu", (unsigned long)GetCurrentProcessId());
        WS_STRING url = { (ULONG)ulen, url_buf };
        hr = WsOpenListener(lst, &url, NULL, NULL);
        CHECK(SUCCEEDED(hr), "case2b: WsOpenListener NamedPipe failed hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            CHECK(pAbortLst && SUCCEEDED(pAbortLst(lst, NULL)), "case2b: WsAbortListener failed");
            CHECK(SUCCEEDED(WsResetListener(lst, NULL)), "case2b: WsResetListener failed");
            CHECK(SUCCEEDED(WsOpenListener(lst, &url, NULL, NULL)), "case2b: WsOpenListener #2 failed");
            CHECK(SUCCEEDED(WsCloseListener(lst, NULL, NULL)), "case2b: WsCloseListener failed");
        }
        WsFreeListener(lst);
    }

    /* Part 2C: HTTP channel open/abort/reset/close/free (exercises ChannelCloseBag detach + off-lock close) */
    WS_CHANNEL *hch = NULL;
    hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &hch, NULL);
    CHECK(SUCCEEDED(hr) && hch != NULL, "case2c: WsCreateChannel HTTP failed");
    if (hch) {
        WCHAR hurl[] = L"http://127.0.0.1:9/h72";
        WS_ENDPOINT_ADDRESS hep;
        memset(&hep, 0, sizeof hep);
        hep.url.length = (ULONG)(sizeof(hurl) / sizeof(hurl[0]) - 1);
        hep.url.chars = hurl;
        CHECK(SUCCEEDED(WsOpenChannel(hch, &hep, NULL, NULL)), "case2c: WsOpenChannel HTTP failed");
        CHECK(pAbortCh && SUCCEEDED(pAbortCh(hch, NULL)), "case2c: WsAbortChannel HTTP failed");
        CHECK(SUCCEEDED(WsCloseChannel(hch, NULL, NULL)), "case2c: WsCloseChannel HTTP failed");
        CHECK(SUCCEEDED(WsResetChannel(hch, NULL)), "case2c: WsResetChannel HTTP failed");
        WsFreeChannel(hch);
    }
}

/* ============================================================================
 * Case 3 (H72-DLK-05): mshtml_xhr HtmlXhrObj::send() pre-alloc drain
 * ============================================================================ */
typedef struct H72Dispatch {
    IDispatch iface;
    volatile LONG refs;
    volatile LONG disallow_rel;
    volatile LONG wrong_ctx;
    volatile LONG rel_count;
} H72Dispatch;

static HRESULT WINAPI h72d_qi(IDispatch *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        IDispatch_AddRef(s);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h72d_addref(IDispatch *s) { return (ULONG)InterlockedIncrement(&((H72Dispatch *)s)->refs); }
static ULONG WINAPI h72d_release(IDispatch *s)
{
    H72Dispatch *d = (H72Dispatch *)s;
    InterlockedIncrement(&d->rel_count);
    if (InterlockedCompareExchange(&d->disallow_rel, 0, 0))
        InterlockedIncrement(&d->wrong_ctx);
    return (ULONG)InterlockedDecrement(&d->refs);
}
static HRESULT WINAPI h72d_gtic(IDispatch *s, UINT *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI h72d_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **p) { (void)s;(void)i;(void)l;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI h72d_gids(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI h72d_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)s;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)ae;
    return S_OK;
}
static IDispatchVtbl g_h72d_vtbl = { h72d_qi, h72d_addref, h72d_release, h72d_gtic, h72d_gti, h72d_gids, h72d_inv };

struct HangSrvCtx {
    SOCKET ls;
    HANDLE accepted_ev;
    HANDLE release_ev;
};

static DWORD WINAPI hang_srv_thread(void *arg)
{
    struct HangSrvCtx *c = (struct HangSrvCtx *)arg;
    SOCKET cs = accept(c->ls, NULL, NULL);
    if (cs != INVALID_SOCKET) {
        char buf[256];
        recv(cs, buf, sizeof buf, 0);
        SetEvent(c->accepted_ev);
        WaitForSingleObject(c->release_ev, 10000);
        closesocket(cs);
    }
    return 0;
}

struct XhrWorkerCtx {
    IHTMLXMLHttpRequest *xhr;
    unsigned short port;
};

static DWORD WINAPI xhr_send_worker(void *arg)
{
    struct XhrWorkerCtx *c = (struct XhrWorkerCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    WCHAR url[64];
    swprintf(url, sizeof(url) / sizeof(url[0]), L"http://127.0.0.1:%u/hang72", (unsigned)c->port);
    BSTR m = SysAllocString(L"GET");
    BSTR u = SysAllocString(url);
    VARIANT vAsync, vEmpty;
    VariantInit(&vAsync); vAsync.vt = VT_BOOL; vAsync.boolVal = VARIANT_FALSE;
    VariantInit(&vEmpty); vEmpty.vt = VT_EMPTY;
    if (SUCCEEDED(IHTMLXMLHttpRequest_open(c->xhr, m, u, vAsync, vEmpty, vEmpty)))
        IHTMLXMLHttpRequest_send(c->xhr, vEmpty);
    SysFreeString(m);
    SysFreeString(u);
    CoUninitialize();
    return 0;
}

static void test_case3_mshtml_xhr_send_drain(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "case3: WSAStartup failed"); return; }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "case3: socket failed");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0, "case3: bind/listen");
    int slen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    struct HangSrvCtx sctx = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE sth = CreateThread(NULL, 0, hang_srv_thread, &sctx, 0, NULL);

    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr1 = NULL, *xhr2 = NULL;
    if (CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) == S_OK && doc) {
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
    }
    CHECK(xfac != NULL, "case3: failed to obtain IHTMLXMLHttpRequestFactory");
    if (xfac) {
        CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr1) == S_OK && xhr1, "case3: create xhr1");
        CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr2) == S_OK && xhr2, "case3: create xhr2");
    }
    if (xhr1 && xhr2) {
        H72Dispatch td;
        memset(&td, 0, sizeof td);
        td.iface.lpVtbl = &g_h72d_vtbl;
        td.refs = 1;
        VARIANT vh; VariantInit(&vh); vh.vt = VT_DISPATCH; vh.pdispVal = &td.iface;
        IHTMLXMLHttpRequest_put_onreadystatechange(xhr1, vh);

        struct XhrWorkerCtx wctx = { xhr1, port };
        HANDLE wth = CreateThread(NULL, 0, xhr_send_worker, &wctx, 0, NULL);
        CHECK(wth != NULL, "case3: CreateThread(xhr) failed");
        if (wth) {
            CHECK(WaitForSingleObject(sctx.accepted_ev, 5000) == WAIT_OBJECT_0, "case3: HTTP did not reach server");
            Sleep(20);
            CHECK(TerminateThread(wth, 0) != 0, "case3: TerminateThread failed");
            WaitForSingleObject(wth, 5000);
            CloseHandle(wth);
        }

        /* Do NOT call Release(xhr1) before run_unrelated_io() (Release drains retired send guards).
         * Probe via AddRef only, which returns current refs + 1 without draining. */
        InterlockedExchange(&td.disallow_rel, 1);
        run_unrelated_io();
        CHECK(td.wrong_ctx == 0, "case3: IDispatch::Release ran during unrelated I/O (%ld)", (long)td.wrong_ctx);
        InterlockedExchange(&td.disallow_rel, 0);

        ULONG refs_after_io = IHTMLXMLHttpRequest_AddRef(xhr1); /* main + SelfPin + sg + probe = 4 */

        /* Release hanging server, then call xhr2->send() WITHOUT calling open() first —
         * verifies HtmlXhrObj::send() drains g_mshtml_retired_send_guards at unlocked entry
         * BEFORE ready_state check or body_data/tt_http_req allocation, dropping sg's ref on xhr1! */
        SetEvent(sctx.release_ev);
        VARIANT vEmpty; VariantInit(&vEmpty);
        HRESULT shr = IHTMLXMLHttpRequest_send(xhr2, vEmpty);
        CHECK(shr == E_FAIL, "case3: unopened xhr2->send expected E_FAIL got 0x%lx", (unsigned long)shr);

        /* AddRef again: if xhr2->send() drained sg (-1), AddRef (+1) yields refs_after_io (not +1). */
        ULONG refs_after_send = IHTMLXMLHttpRequest_AddRef(xhr1);
        CHECK(refs_after_send == refs_after_io,
              "case3: xhr2->send() did not drain retired send guard at entry (after_io=%lu after_send=%lu)",
              (unsigned long)refs_after_io, (unsigned long)refs_after_send);

        IHTMLXMLHttpRequest_Release(xhr1);
        IHTMLXMLHttpRequest_Release(xhr1);
        IHTMLXMLHttpRequest_Release(xhr1);
        xhr1 = NULL;
        IHTMLXMLHttpRequest_Release(xhr2);
        xhr2 = NULL;
    } else {
        SetEvent(sctx.release_ev);
        if (xhr1) IHTMLXMLHttpRequest_Release(xhr1);
        if (xhr2) IHTMLXMLHttpRequest_Release(xhr2);
    }

    if (xfac) IHTMLXMLHttpRequestFactory_Release(xfac);
    if (doc) IHTMLDocument2_Release(doc);
    closesocket(ls);
    if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
    CloseHandle(sctx.accepted_ev);
    CloseHandle(sctx.release_ev);
    WSACleanup();
}

/* ============================================================================
 * Case 4 (P3 notes): fiber, mci WavSource::~WavSource, upnp AsyncFindJob
 * ============================================================================ */
static HANDLE g_fib_entered = NULL;
static HANDLE g_fib_block = NULL;

static void WINAPI h72_child_fiber(void *param)
{
    void *main_fib = param;
    if (g_fib_entered) SetEvent(g_fib_entered);
    if (g_fib_block) WaitForSingleObject(g_fib_block, 10000);
    SwitchToFiber(main_fib);
}

static DWORD WINAPI h72_fiber_worker(void *arg)
{
    (void)arg;
    void *mf = ConvertThreadToFiber(NULL);
    if (!mf) return 1;
    void *cf = CreateFiber(0, h72_child_fiber, mf);
    if (cf) {
        SwitchToFiber(cf);
        DeleteFiber(cf);
    }
    ConvertFiberToThread();
    return 0;
}

static BYTE *make_pcm_wav(DWORD *out_len)
{
    DWORD samples = 4000;
    DWORD total = 44 + samples;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    memcpy(b, "RIFF", 4);
    *(DWORD *)(b + 4) = total - 8;
    memcpy(b + 8, "WAVEfmt ", 8);
    *(DWORD *)(b + 16) = 16;
    *(WORD *)(b + 20) = 1;
    *(WORD *)(b + 22) = 1;
    *(DWORD *)(b + 24) = 8000;
    *(DWORD *)(b + 28) = 8000;
    *(WORD *)(b + 32) = 1;
    *(WORD *)(b + 34) = 8;
    memcpy(b + 36, "data", 4);
    *(DWORD *)(b + 40) = samples;
    memset(b + 44, 0x80, samples);
    *out_len = total;
    return b;
}

static DWORD WINAPI h72_mci_worker(void *arg)
{
    (void)arg;
    mciSendStringW(L"play h72w from 0 wait", NULL, 0, NULL);
    return 0;
}

/* Minimal IUPnPDeviceFinder & IUPnPDeviceFinderCallback COM definitions */
static const GUID kCLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02 } };
static const GUID kIID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10 } };
static const GUID kIID_IUPnPDeviceFinderCallback = { 0x415a984a, 0x88b3, 0x49f3, { 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c } };

typedef struct IUPnPDeviceFinder_c IUPnPDeviceFinder_c;
typedef struct IUPnPDeviceFinder_cVtbl {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_c *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_c *, BSTR, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(IUPnPDeviceFinder_c *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(IUPnPDeviceFinder_c *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(IUPnPDeviceFinder_c *, LONG);
    HRESULT (WINAPI *FindByUDN)(IUPnPDeviceFinder_c *, BSTR, void **);
} IUPnPDeviceFinder_cVtbl;
struct IUPnPDeviceFinder_c { const IUPnPDeviceFinder_cVtbl *lpVtbl; };

typedef struct UpnpCbObj UpnpCbObj;
typedef struct UpnpCbVtbl {
    HRESULT (WINAPI *QueryInterface)(UpnpCbObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(UpnpCbObj *);
    ULONG   (WINAPI *Release)(UpnpCbObj *);
    HRESULT (WINAPI *DeviceAdded)(UpnpCbObj *, LONG, IUnknown *);
    HRESULT (WINAPI *DeviceRemoved)(UpnpCbObj *, LONG, BSTR);
    HRESULT (WINAPI *SearchComplete)(UpnpCbObj *, LONG);
} UpnpCbVtbl;
struct UpnpCbObj {
    const UpnpCbVtbl *lpVtbl;
    volatile LONG refs;
    HANDLE done_ev;
};

static HRESULT WINAPI upnp_cb_qi(UpnpCbObj *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IUPnPDeviceFinderCallback)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_cb_addref(UpnpCbObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI upnp_cb_release(UpnpCbObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI upnp_cb_added(UpnpCbObj *s, LONG id, IUnknown *dev) { (void)s; (void)id; (void)dev; return S_OK; }
static HRESULT WINAPI upnp_cb_removed(UpnpCbObj *s, LONG id, BSTR udn) { (void)s; (void)id; (void)udn; return S_OK; }
static HRESULT WINAPI upnp_cb_complete(UpnpCbObj *s, LONG id) { (void)id; if (s->done_ev) SetEvent(s->done_ev); return S_OK; }
static const UpnpCbVtbl g_upnp_cb_vtbl = {
    upnp_cb_qi, upnp_cb_addref, upnp_cb_release, upnp_cb_added, upnp_cb_removed, upnp_cb_complete
};

static void test_case4_p3_fiber_mci_upnp(void)
{
    /* 4A: fiber retire + fast-path/guard drain */
    g_fib_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_fib_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE fth = CreateThread(NULL, 0, h72_fiber_worker, NULL, 0, NULL);
    CHECK(fth != NULL, "case4a: CreateThread(fiber) failed");
    if (fth) {
        CHECK(WaitForSingleObject(g_fib_entered, 5000) == WAIT_OBJECT_0, "case4a: fiber did not start");
        CHECK(TerminateThread(fth, 0) != 0, "case4a: TerminateThread(fiber) failed");
        WaitForSingleObject(fth, 5000);
        CloseHandle(fth);
    }
    run_unrelated_io();
    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL, "case4a: ConvertThreadToFiber failed");
    if (main_f) CHECK(ConvertFiberToThread() != 0, "case4a: ConvertFiberToThread failed");
    CloseHandle(g_fib_entered);
    CloseHandle(g_fib_block);

    /* 4B: MCI WavSource::~WavSource (tt_handle_close preserves LastError) */
    DWORD wav_len = 0;
    BYTE *wav = make_pcm_wav(&wav_len);
    CHECK(wav != NULL, "case4b: make_pcm_wav failed");
    if (wav) {
        WCHAR tmp_dir[MAX_PATH], wav_path[MAX_PATH], cmd[MAX_PATH + 64];
        if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h72", 0, wav_path)) {
            HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(hf, wav, wav_len, &nw, NULL);
                CloseHandle(hf);
                swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"open \"%ls\" type waveaudio alias h72w", wav_path);
                MCIERROR me = mciSendStringW(cmd, NULL, 0, NULL);
                CHECK(me == 0, "case4b: mci open failed err=%lu", (unsigned long)me);
                if (me == 0) {
                    HANDLE mth = CreateThread(NULL, 0, h72_mci_worker, NULL, 0, NULL);
                    if (mth) {
                        Sleep(40);
                        TerminateThread(mth, 0);
                        WaitForSingleObject(mth, 5000);
                        CloseHandle(mth);
                    }
                    mciSendStringW(L"close h72w", NULL, 0, NULL);
                    SetLastError(0x13572468u);
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    if (ev) CloseHandle(ev);
                    mciSendStringW(L"close all", NULL, 0, NULL);
                }
            }
            DeleteFileW(wav_path);
        }
        free(wav);
    }

    /* 4C: UPnPDeviceFinder async find create/start/cancel/release */
    IUPnPDeviceFinder_c *finder = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &kIID_IUPnPDeviceFinder, (void **)&finder);
    CHECK(SUCCEEDED(hr) && finder != NULL, "case4c: CoCreateInstance(UPnPDeviceFinder) failed hr=0x%lx", (unsigned long)hr);
    if (finder) {
        UpnpCbObj cb = { &g_upnp_cb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
        BSTR uri = SysAllocString(L"upnp:rootdevice");
        LONG fid1 = 0, fid2 = 0;
        CHECK(finder->lpVtbl->CreateAsyncFind(finder, uri, 0, (IUnknown *)&cb, &fid1) == S_OK && fid1 != 0,
              "case4c: CreateAsyncFind #1 failed");
        CHECK(finder->lpVtbl->StartAsyncFind(finder, fid1) == S_OK, "case4c: StartAsyncFind #1 failed");
        CHECK(finder->lpVtbl->CancelAsyncFind(finder, fid1) == S_OK, "case4c: CancelAsyncFind #1 failed");

        CHECK(finder->lpVtbl->CreateAsyncFind(finder, uri, 0, (IUnknown *)&cb, &fid2) == S_OK && fid2 != 0,
              "case4c: CreateAsyncFind #2 failed");
        CHECK(finder->lpVtbl->StartAsyncFind(finder, fid2) == S_OK, "case4c: StartAsyncFind #2 failed");
        /* Let SearchComplete run or release finder directly to drain */
        WaitForSingleObject(cb.done_ev, 1000);
        finder->lpVtbl->Release(finder);
        CHECK(cb.refs == 1, "case4c: UPnP callback leaked ref (refs=%ld)", (long)cb.refs);
        SysFreeString(uri);
        CloseHandle(cb.done_ev);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed hr=0x%lx", (unsigned long)hr);

    test_case1_rpc_async_retire_isolation();
    test_case2_webservices_channel_retire_and_close();
    test_case3_mshtml_xhr_send_drain();
    test_case4_p3_fiber_mci_upnp();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H72_P1_DLK_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H72_P1_DLK_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
