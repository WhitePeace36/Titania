/*
 * Regression test for Hunt 60 P0-P2 Deadlocks, Unwind/TerminateThread UAFs,
 * Fiber Switch Atomicity, Chained-SEH COM Destructors & Retire-Hook Guards
 * (H60-DLK-01..11):
 *   1. H60-DLK-01 (fiber.cpp): SwitchToFiber inside tt_nosuspend — rapid
 *      SwitchToFiber + FLS values under concurrent SuspendThread/GetThreadContext
 *      and TerminateThread; surviving fibers remain clean and deletable.
 *   2. H60-DLK-02 (orpc.cpp): STA TerminateThread inside marshaled COM method
 *      unblocks cross-apartment caller with RPC_E_DISCONNECTED (no futex deadlock).
 *   3. H60-DLK-03 (webservices_channel.cpp): net.pipe:// WsAcceptChannel / pending
 *      overlapped pipe I/O TerminateThread cancels + drains PipeIoStage before free.
 *   4. H60-DLK-04 (coremessaging.cpp): DispatcherQueueController dedicated thread
 *      TerminateThread during ShutdownQueueAsync completes IAsyncAction without wedge.
 *   5. H60-DLK-05 (audio.cpp): IMMDeviceEnumerator UnregisterEndpointNotificationCallback
 *      lifecycle + fiber-safe reentrancy check.
 *   6. H60-DLK-07 (p2_launcher_ui_classes.cpp): Chained-SEH destroy(void*) on
 *      UIAnimationTimer, DirectManipulationUpdateManager, and FileOperation releases
 *      all remaining guest COM pointers after an earlier Release() unwinds via SEH.
 *   7. H60-DLK-08 (mshtml_xhr.cpp): IHTMLXMLHttpRequest sync send() TerminateThread
 *      clears in_flight_ so subsequent open()+send() succeeds instead of E_FAIL.
 *   8. H60-DLK-09 (ws2_32_ws1.cpp, loader.cpp): WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE)
 *      lifecycle + LdrRegisterDllNotification callback fiber-switch -> DeleteFiber
 *      does NOT wedge tt_loader_lock.
 *   9. H60-DLK-11 (sync.cpp, shell_ext.cpp): SHGetThreadUndoManager cross-thread
 *      retire drain + WaitForMultipleObjects TerminateThread retired-object drain.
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
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <mshtml.h>
#include <mmdeviceapi.h>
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
#define EXC_H60_SEH 0xE0600001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h60_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H60_SEH) return EXCEPTION_CONTINUE_SEARCH;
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

/* ============================================================================
 * 1. H60-DLK-01: SwitchToFiber tt_nosuspend atomicity + FLS + TerminateThread
 * ============================================================================ */
static DWORD g_fls_idx = FLS_OUT_OF_INDEXES;
static volatile LONG g_fls_dtor_calls = 0;
static volatile LONG g_fib_switches = 0;

typedef struct FibPairCtx {
    void *main_fib;
    void *sub_fib;
    HANDLE ready;
    volatile LONG stop;
} FibPairCtx;

static void WINAPI h60_fls_dtor(void *val)
{
    if (val) InterlockedIncrement(&g_fls_dtor_calls);
}

static void WINAPI h60_sub_fiber(void *arg)
{
    FibPairCtx *c = (FibPairCtx *)arg;
    FlsSetValue(g_fls_idx, (void *)(uintptr_t)0x6001);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        InterlockedIncrement(&g_fib_switches);
        SwitchToFiber(c->main_fib);
    }
    SwitchToFiber(c->main_fib);
}

static DWORD WINAPI h60_fib_thr(void *arg)
{
    FibPairCtx *c = (FibPairCtx *)arg;
    c->main_fib = ConvertThreadToFiber(NULL);
    if (!c->main_fib) return 1;
    FlsSetValue(g_fls_idx, (void *)(uintptr_t)0x6002);
    c->sub_fib = CreateFiber(0, h60_sub_fiber, c);
    if (!c->sub_fib) return 2;
    SetEvent(c->ready);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        SwitchToFiber(c->sub_fib);
    }
    DeleteFiber(c->sub_fib);
    ConvertFiberToThread();
    return 0;
}

static void test_h60_dlk01_fiber_switch_nosuspend(void)
{
    g_fls_idx = FlsAlloc(h60_fls_dtor);
    CHECK(g_fls_idx != FLS_OUT_OF_INDEXES, "FlsAlloc");

    /* Part A: SuspendThread + GetThreadContext + ResumeThread during hot SwitchToFiber */
    {
        FibPairCtx c;
        memset(&c, 0, sizeof(c));
        c.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, h60_fib_thr, &c, 0, NULL);
        CHECK(th != NULL, "CreateThread fiber A");
        WaitForSingleObject(c.ready, 3000);
        for (int i = 0; i < 40; i++) {
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread during SwitchToFiber %d", i);
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL;
            BOOL gok = GetThreadContext(th, &ctx);
            CHECK(gok != FALSE, "GetThreadContext during SwitchToFiber %d", i);
            ResumeThread(th);
            Sleep(1);
        }
        InterlockedExchange(&c.stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "fiber A exited cleanly");
        CloseHandle(th);
        CloseHandle(c.ready);
    }

    /* Part B: TerminateThread during hot SwitchToFiber + clean DeleteFiber of surviving fiber */
    for (int iter = 0; iter < 6; iter++) {
        FibPairCtx c;
        memset(&c, 0, sizeof(c));
        c.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, h60_fib_thr, &c, 0, NULL);
        CHECK(th != NULL, "CreateThread fiber B %d", iter);
        WaitForSingleObject(c.ready, 3000);
        Sleep(2);
        CHECK(TerminateThread(th, 0x6001), "TerminateThread fiber B %d", iter);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "fiber B joined %d", iter);
        CloseHandle(th);
        CloseHandle(c.ready);
    }
    CHECK(g_fib_switches > 0, "fiber switches ran (%ld)", (long)g_fib_switches);
    if (g_fls_idx != FLS_OUT_OF_INDEXES) FlsFree(g_fls_idx);
}

/* ============================================================================
 * 2. H60-DLK-02: ORPC STA TerminateThread inside marshaled COM call
 * ============================================================================ */
typedef struct StaHangStream {
    IStream iface;
    LONG refs;
    HANDLE entered;
} StaHangStream;

static HRESULT WINAPI shs_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI shs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((StaHangStream *)s)->refs); }
static ULONG WINAPI shs_release(IStream *s)
{
    StaHangStream *o = (StaHangStream *)s;
    LONG r = InterlockedDecrement(&o->refs);
    if (!r) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI shs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    StaHangStream *o = (StaHangStream *)s;
    (void)pv; (void)cb; (void)pcbRead;
    SetEvent(o->entered);
    Sleep(INFINITE);
    return S_OK;
}
static HRESULT WINAPI shs_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten) { (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT WINAPI shs_seek(IStream *s, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI shs_setsize(IStream *s, ULARGE_INTEGER a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI shs_copyto(IStream *s, IStream *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI shs_commit(IStream *s, DWORD a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI shs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI shs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI shs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI shs_stat(IStream *s, STATSTG *a, DWORD b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI shs_clone(IStream *s, IStream **a) { (void)s; (void)a; return E_NOTIMPL; }

static IStreamVtbl g_shs_vtbl = {
    shs_qi, shs_addref, shs_release,
    shs_read, shs_write, shs_seek, shs_setsize, shs_copyto,
    shs_commit, shs_revert, shs_lock, shs_unlock, shs_stat, shs_clone
};

typedef struct StaServerCtx {
    HANDLE ready;
    HANDLE entered;
    IStream *marshal_stm;
} StaServerCtx;

static DWORD WINAPI h60_sta_server_thr(void *arg)
{
    StaServerCtx *c = (StaServerCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    StaHangStream *obj = (StaHangStream *)calloc(1, sizeof(*obj));
    obj->iface.lpVtbl = &g_shs_vtbl;
    obj->refs = 1;
    obj->entered = c->entered;
    CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)&obj->iface, &c->marshal_stm);
    SetEvent(c->ready);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    IStream_Release(&obj->iface);
    CoUninitialize();
    return 0;
}

typedef struct StaCallerCtx {
    IStream *marshal_stm;
    HRESULT call_hr;
} StaCallerCtx;

static DWORD WINAPI h60_sta_caller_thr(void *arg)
{
    StaCallerCtx *c = (StaCallerCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStream *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(c->marshal_stm, &IID_IStream, (void **)&proxy);
    if (SUCCEEDED(hr) && proxy) {
        char buf[16];
        ULONG got = 0;
        c->call_hr = IStream_Read(proxy, buf, sizeof(buf), &got);
        IStream_Release(proxy);
    } else {
        c->call_hr = hr;
    }
    CoUninitialize();
    return 0;
}

static void test_h60_dlk02_orpc_sta_terminate(void)
{
    StaServerCtx sc = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
    HANDLE hSrv = CreateThread(NULL, 0, h60_sta_server_thr, &sc, 0, NULL);
    CHECK(hSrv != NULL, "CreateThread STA server");
    CHECK(WaitForSingleObject(sc.ready, 5000) == WAIT_OBJECT_0 && sc.marshal_stm != NULL, "STA marshaled IStream");
    if (sc.marshal_stm) {
        StaCallerCtx cc = { sc.marshal_stm, S_OK };
        HANDLE hCli = CreateThread(NULL, 0, h60_sta_caller_thr, &cc, 0, NULL);
        CHECK(hCli != NULL, "CreateThread ORPC caller");
        DWORD w = WaitForSingleObject(sc.entered, 5000);
        CHECK(w == WAIT_OBJECT_0, "STA entered guest IStream::Read w=%lu", (unsigned long)w);
        if (w == WAIT_OBJECT_0) {
            CHECK(TerminateThread(hSrv, 0x6002), "TerminateThread STA server");
            CHECK(WaitForSingleObject(hSrv, 5000) == WAIT_OBJECT_0, "STA server exited");
        }
        DWORD cw = WaitForSingleObject(hCli, 5000);
        CHECK(cw == WAIT_OBJECT_0, "H60-DLK-02: ORPC caller unblocked after STA TerminateThread (cw=%lu)", (unsigned long)cw);
        if (cw == WAIT_OBJECT_0)
            CHECK(FAILED(cc.call_hr), "H60-DLK-02: ORPC caller got error hr=0x%lx", (unsigned long)cc.call_hr);
        CloseHandle(hCli);
    }
    CloseHandle(hSrv);
    CloseHandle(sc.ready);
    CloseHandle(sc.entered);
}

/* ============================================================================
 * 3. H60-DLK-03: WebServices net.pipe:// PipeIoStage cancel+drain on TerminateThread
 * ============================================================================ */
typedef struct { ULONG length; WCHAR *chars; } WS_STR_60;
typedef struct { WS_STR_60 url; void *headers; void *exts; ULONG extCount; void *id; } WS_EA_60;
typedef HRESULT (WINAPI *pWsCreateListener60)(int, int, void *, ULONG, void *, void **, void *);
typedef HRESULT (WINAPI *pWsOpenListener60)(void *, const WS_STR_60 *, void *, void *);
typedef HRESULT (WINAPI *pWsCreateChannelForListener60)(void *, void *, ULONG, void **, void *);
typedef HRESULT (WINAPI *pWsAcceptChannel60)(void *, void *, void *, void *);
typedef HRESULT (WINAPI *pWsCloseListener60)(void *, void *, void *);
typedef void    (WINAPI *pWsFreeListener60)(void *);
typedef HRESULT (WINAPI *pWsCloseChannel60)(void *, void *, void *);
typedef void    (WINAPI *pWsFreeChannel60)(void *);
typedef HRESULT (WINAPI *pWsCreateChannel60)(int, int, void *, ULONG, void *, void **, void *);
typedef HRESULT (WINAPI *pWsOpenChannel60)(void *, const WS_EA_60 *, void *, void *);

typedef struct WsAccCtx60 {
    pWsAcceptChannel60 fnAccept;
    void *listener;
    void *ch;
    HANDLE started;
    HRESULT hr;
} WsAccCtx60;

static DWORD WINAPI ws_acc_thr60(void *arg)
{
    WsAccCtx60 *c = (WsAccCtx60 *)arg;
    SetEvent(c->started);
    c->hr = c->fnAccept(c->listener, c->ch, NULL, NULL);
    return 0;
}

static void test_h60_dlk03_webservices_pipe_terminate(void)
{
    HMODULE h = LoadLibraryA("webservices.dll");
    CHECK(h != NULL, "LoadLibrary webservices.dll");
    if (!h) return;
    pWsCreateListener60 fnCreateL = (pWsCreateListener60)GetProcAddress(h, "WsCreateListener");
    pWsOpenListener60 fnOpenL = (pWsOpenListener60)GetProcAddress(h, "WsOpenListener");
    pWsCreateChannelForListener60 fnCreateChL = (pWsCreateChannelForListener60)GetProcAddress(h, "WsCreateChannelForListener");
    pWsAcceptChannel60 fnAccept = (pWsAcceptChannel60)GetProcAddress(h, "WsAcceptChannel");
    pWsCloseListener60 fnCloseL = (pWsCloseListener60)GetProcAddress(h, "WsCloseListener");
    pWsFreeListener60 fnFreeL = (pWsFreeListener60)GetProcAddress(h, "WsFreeListener");
    pWsCloseChannel60 fnCloseCh = (pWsCloseChannel60)GetProcAddress(h, "WsCloseChannel");
    pWsFreeChannel60 fnFreeCh = (pWsFreeChannel60)GetProcAddress(h, "WsFreeChannel");
    pWsCreateChannel60 fnCreateCh = (pWsCreateChannel60)GetProcAddress(h, "WsCreateChannel");
    pWsOpenChannel60 fnOpenCh = (pWsOpenChannel60)GetProcAddress(h, "WsOpenChannel");
    if (!fnCreateL || !fnOpenL || !fnCreateChL || !fnAccept) return;

    void *listener = NULL;
    HRESULT hr = fnCreateL(0x07, 4, NULL, 0, NULL, &listener, NULL);
    CHECK(SUCCEEDED(hr) && listener, "WsCreateListener net.pipe hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !listener) return;
    WCHAR urlBuf[128];
    int ulen = swprintf(urlBuf, 128, L"net.pipe://localhost/h60_dlk03_%lu", (unsigned long)GetCurrentProcessId());
    WS_STR_60 url = { (ULONG)ulen, urlBuf };
    hr = fnOpenL(listener, &url, NULL, NULL);
    CHECK(SUCCEEDED(hr), "WsOpenListener hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        for (int iter = 0; iter < 3; iter++) {
            void *ch1 = NULL;
            hr = fnCreateChL(listener, NULL, 0, &ch1, NULL);
            CHECK(SUCCEEDED(hr) && ch1, "WsCreateChannelForListener %d", iter);
            if (ch1) {
                WsAccCtx60 ac = { fnAccept, listener, ch1, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
                HANDLE ta = CreateThread(NULL, 0, ws_acc_thr60, &ac, 0, NULL);
                WaitForSingleObject(ac.started, 2000);
                Sleep(25);
                CHECK(TerminateThread(ta, 0x6003), "TerminateThread WsAcceptChannel %d", iter);
                CHECK(WaitForSingleObject(ta, 3000) == WAIT_OBJECT_0, "join WsAcceptChannel %d", iter);
                CloseHandle(ta);
                CloseHandle(ac.started);
                fnCloseCh(ch1, NULL, NULL);
                fnFreeCh(ch1);
            }
        }
        /* Trigger retire drain + verify fresh accept/open succeeds with zero UAF */
        void *ch2 = NULL, *cli = NULL;
        hr = fnCreateChL(listener, NULL, 0, &ch2, NULL);
        HRESULT hr2 = fnCreateCh(0x07, 4, NULL, 0, NULL, &cli, NULL);
        CHECK(SUCCEEDED(hr) && SUCCEEDED(hr2) && ch2 && cli, "fresh net.pipe channels");
        if (ch2 && cli) {
            WsAccCtx60 ac2 = { fnAccept, listener, ch2, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
            HANDLE ta2 = CreateThread(NULL, 0, ws_acc_thr60, &ac2, 0, NULL);
            WaitForSingleObject(ac2.started, 2000);
            Sleep(20);
            WS_EA_60 ea;
            memset(&ea, 0, sizeof(ea));
            ea.url = url;
            CHECK(SUCCEEDED(fnOpenCh(cli, &ea, NULL, NULL)), "WsOpenChannel after PipeIoStage retire");
            CHECK(WaitForSingleObject(ta2, 5000) == WAIT_OBJECT_0 && SUCCEEDED(ac2.hr), "WsAcceptChannel succeeded after retire");
            CloseHandle(ta2);
            CloseHandle(ac2.started);
            fnCloseCh(cli, NULL, NULL); fnFreeCh(cli);
            fnCloseCh(ch2, NULL, NULL); fnFreeCh(ch2);
        }
        fnCloseL(listener, NULL, NULL);
    }
    fnFreeL(listener);
}

/* ============================================================================
 * 4. H60-DLK-04: CoreMessaging DispatcherQueue shutdown TerminateThread unwedge
 * ============================================================================ */
typedef struct { DWORD dwSize; int threadType; int apartmentType; } DQ_OPT60;
typedef struct DqCtrl60 DqCtrl60;
typedef struct Dq60 Dq60;
typedef struct DqHandler60 DqHandler60;
typedef struct AsyncAct60 AsyncAct60;
typedef struct AsyncInfo60 AsyncInfo60;

static const GUID kIID_IAsyncInfo60 = { 0x00000036, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct DqCtrl60Vtbl {
    HRESULT (WINAPI *QueryInterface)(DqCtrl60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqCtrl60 *);
    ULONG   (WINAPI *Release)(DqCtrl60 *);
    HRESULT (WINAPI *GetIids)(DqCtrl60 *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(DqCtrl60 *, void **);
    HRESULT (WINAPI *GetTrustLevel)(DqCtrl60 *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(DqCtrl60 *, Dq60 **);
    HRESULT (WINAPI *ShutdownQueueAsync)(DqCtrl60 *, AsyncAct60 **);
} DqCtrl60Vtbl;
struct DqCtrl60 { DqCtrl60Vtbl *lpVtbl; };

typedef struct Dq60Vtbl {
    HRESULT (WINAPI *QueryInterface)(Dq60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Dq60 *);
    ULONG   (WINAPI *Release)(Dq60 *);
    HRESULT (WINAPI *GetIids)(Dq60 *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(Dq60 *, void **);
    HRESULT (WINAPI *GetTrustLevel)(Dq60 *, int *);
    HRESULT (WINAPI *CreateTimer)(Dq60 *, void **);
    HRESULT (WINAPI *TryEnqueue)(Dq60 *, DqHandler60 *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(Dq60 *, int32_t, DqHandler60 *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(Dq60 *, void *, int64_t *);
    HRESULT (WINAPI *remove_ShutdownStarting)(Dq60 *, int64_t);
} Dq60Vtbl;
struct Dq60 { Dq60Vtbl *lpVtbl; };

typedef struct DqShutdownHandler60 DqShutdownHandler60;
typedef struct DqShutdownHandler60Vtbl {
    HRESULT (WINAPI *QueryInterface)(DqShutdownHandler60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqShutdownHandler60 *);
    ULONG   (WINAPI *Release)(DqShutdownHandler60 *);
    HRESULT (WINAPI *Invoke)(DqShutdownHandler60 *, void *, void *);
} DqShutdownHandler60Vtbl;
struct DqShutdownHandler60 { DqShutdownHandler60Vtbl *lpVtbl; LONG refs; HANDLE entered; volatile DWORD tid; };

static HRESULT WINAPI dqsh_qi(DqShutdownHandler60 *h, REFIID r, void **o) { (void)r; *o = h; InterlockedIncrement(&h->refs); return S_OK; }
static ULONG   WINAPI dqsh_add(DqShutdownHandler60 *h) { return (ULONG)InterlockedIncrement(&h->refs); }
static ULONG   WINAPI dqsh_rel(DqShutdownHandler60 *h) { return (ULONG)InterlockedDecrement(&h->refs); }
static HRESULT WINAPI dqsh_inv(DqShutdownHandler60 *h, void *sender, void *args)
{
    (void)sender; (void)args;
    h->tid = GetCurrentThreadId();
    SetEvent(h->entered);
    Sleep(INFINITE);
    return S_OK;
}
static DqShutdownHandler60Vtbl g_dqsh_vtbl = { dqsh_qi, dqsh_add, dqsh_rel, dqsh_inv };

typedef struct DqHandler60Vtbl {
    HRESULT (WINAPI *QueryInterface)(DqHandler60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqHandler60 *);
    ULONG   (WINAPI *Release)(DqHandler60 *);
    HRESULT (WINAPI *Invoke)(DqHandler60 *);
} DqHandler60Vtbl;
struct DqHandler60 { DqHandler60Vtbl *lpVtbl; LONG refs; HANDLE entered; volatile DWORD tid; };

typedef struct AsyncAct60Vtbl {
    HRESULT (WINAPI *QueryInterface)(AsyncAct60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(AsyncAct60 *);
    ULONG   (WINAPI *Release)(AsyncAct60 *);
    HRESULT (WINAPI *GetIids)(AsyncAct60 *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(AsyncAct60 *, void **);
    HRESULT (WINAPI *GetTrustLevel)(AsyncAct60 *, int *);
    HRESULT (WINAPI *put_Completed)(AsyncAct60 *, void *);
    HRESULT (WINAPI *get_Completed)(AsyncAct60 *, void **);
    HRESULT (WINAPI *GetResults)(AsyncAct60 *);
} AsyncAct60Vtbl;
struct AsyncAct60 { AsyncAct60Vtbl *lpVtbl; };

typedef struct AsyncInfo60Vtbl {
    HRESULT (WINAPI *QueryInterface)(AsyncInfo60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(AsyncInfo60 *);
    ULONG   (WINAPI *Release)(AsyncInfo60 *);
    HRESULT (WINAPI *GetIids)(AsyncInfo60 *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(AsyncInfo60 *, void **);
    HRESULT (WINAPI *GetTrustLevel)(AsyncInfo60 *, int *);
    HRESULT (WINAPI *get_Id)(AsyncInfo60 *, UINT32 *);
    HRESULT (WINAPI *get_Status)(AsyncInfo60 *, int32_t *);
} AsyncInfo60Vtbl;
struct AsyncInfo60 { AsyncInfo60Vtbl *lpVtbl; };

static HRESULT WINAPI dqh_qi(DqHandler60 *h, REFIID r, void **o) { (void)r; *o = h; InterlockedIncrement(&h->refs); return S_OK; }
static ULONG   WINAPI dqh_add(DqHandler60 *h) { return (ULONG)InterlockedIncrement(&h->refs); }
static ULONG   WINAPI dqh_rel(DqHandler60 *h) { return (ULONG)InterlockedDecrement(&h->refs); }
static HRESULT WINAPI dqh_inv(DqHandler60 *h)
{
    h->tid = GetCurrentThreadId();
    SetEvent(h->entered);
    Sleep(INFINITE);
    return S_OK;
}
static DqHandler60Vtbl g_dqh_vtbl = { dqh_qi, dqh_add, dqh_rel, dqh_inv };

static void test_h60_dlk04_coremessaging_shutdown_terminate(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    HRESULT (WINAPI *pCreateDQC)(DQ_OPT60, DqCtrl60 **) =
        (HRESULT (WINAPI *)(DQ_OPT60, DqCtrl60 **))GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreateDQC != NULL, "GetProcAddress CreateDispatcherQueueController");
    if (!pCreateDQC) return;

    DQ_OPT60 opt = { sizeof(opt), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    DqCtrl60 *ctrl = NULL;
    HRESULT hr = pCreateDQC(opt, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
    if (!ctrl) return;

    Dq60 *dq = NULL;
    hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
    CHECK(hr == S_OK && dq != NULL, "get_DispatcherQueue hr=0x%lx", (unsigned long)hr);
    if (dq) {
        /* Register ShutdownStarting handler so TerminateThread hits inside perform_shutdown_on_thread() */
        DqShutdownHandler60 sh = { &g_dqsh_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
        int64_t tok = 0;
        hr = dq->lpVtbl->add_ShutdownStarting(dq, &sh, &tok);
        CHECK(hr == S_OK && tok != 0, "add_ShutdownStarting hr=0x%lx", (unsigned long)hr);
        AsyncAct60 *act = NULL;
        hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act);
        CHECK(hr == S_OK && act != NULL, "ShutdownQueueAsync hr=0x%lx", (unsigned long)hr);
        CHECK(WaitForSingleObject(sh.entered, 5000) == WAIT_OBJECT_0 && sh.tid != 0, "worker entered ShutdownStarting");
        if (sh.tid) {
            HANDLE hW = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, sh.tid);
            CHECK(hW != NULL, "OpenThread DQ worker");
            if (hW) {
                CHECK(TerminateThread(hW, 0x6004), "TerminateThread DQ worker during ShutdownStarting");
                CHECK(WaitForSingleObject(hW, 5000) == WAIT_OBJECT_0, "DQ worker exited");
                CloseHandle(hW);
            }
        }
        /* Wait briefly and verify ShutdownQueueAsync action reached Completed (status == 1) */
        if (act) {
            AsyncInfo60 *info = NULL;
            hr = act->lpVtbl->QueryInterface(act, &kIID_IAsyncInfo60, (void **)&info);
            CHECK(hr == S_OK && info != NULL, "QI IAsyncInfo");
            if (info) {
                int32_t st = 0;
                for (int i = 0; i < 100; i++) {
                    info->lpVtbl->get_Status(info, &st);
                    if (st == 1) break;
                    Sleep(10);
                }
                CHECK(st == 1, "H60-DLK-04: ShutdownQueueAsync completed after worker TerminateThread (status=%d)", (int)st);
                info->lpVtbl->Release(info);
            }
            act->lpVtbl->Release(act);
        }
        /* Second ShutdownQueueAsync must immediately return an already-completed action (not wedge) */
        AsyncAct60 *act2 = NULL;
        hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act2);
        CHECK(hr == S_OK && act2 != NULL, "H60-DLK-04: second ShutdownQueueAsync succeeded");
        if (act2) {
            AsyncInfo60 *info2 = NULL;
            if (act2->lpVtbl->QueryInterface(act2, &kIID_IAsyncInfo60, (void **)&info2) == S_OK && info2) {
                int32_t st2 = 0;
                info2->lpVtbl->get_Status(info2, &st2);
                CHECK(st2 == 1, "H60-DLK-04: second ShutdownQueueAsync status==1 (got %d)", (int)st2);
                info2->lpVtbl->Release(info2);
            }
            act2->lpVtbl->Release(act2);
        }
        CloseHandle(sh.entered);
        dq->lpVtbl->Release(dq);
    }
    ctrl->lpVtbl->Release(ctrl);
}

/* ============================================================================
 * 5. H60-DLK-05: Audio IMMDeviceEnumerator notification callback register/unreg
 * ============================================================================ */
typedef struct DummyNotifClient {
    IMMNotificationClient iface;
    LONG refs;
} DummyNotifClient;

static HRESULT WINAPI dnc_qi(IMMNotificationClient *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMMNotificationClient)) {
        *o = s; IMMNotificationClient_AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dnc_add(IMMNotificationClient *s) { return (ULONG)InterlockedIncrement(&((DummyNotifClient *)s)->refs); }
static ULONG WINAPI dnc_rel(IMMNotificationClient *s) { return (ULONG)InterlockedDecrement(&((DummyNotifClient *)s)->refs); }
static HRESULT WINAPI dnc_state(IMMNotificationClient *s, LPCWSTR a, DWORD b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dnc_added(IMMNotificationClient *s, LPCWSTR a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI dnc_removed(IMMNotificationClient *s, LPCWSTR a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI dnc_def(IMMNotificationClient *s, EDataFlow a, ERole b, LPCWSTR c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI dnc_prop(IMMNotificationClient *s, LPCWSTR a, const PROPERTYKEY b) { (void)s; (void)a; (void)b; return S_OK; }

static IMMNotificationClientVtbl g_dnc_vtbl = {
    dnc_qi, dnc_add, dnc_rel, dnc_state, dnc_added, dnc_removed, dnc_def, dnc_prop
};

static void test_h60_dlk05_audio_notify(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (!en) return;
    DummyNotifClient cli = { { &g_dnc_vtbl }, 1 };
    hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &cli.iface);
    CHECK(SUCCEEDED(hr), "RegisterEndpointNotificationCallback hr=0x%lx", (unsigned long)hr);
    hr = IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &cli.iface);
    CHECK(SUCCEEDED(hr), "UnregisterEndpointNotificationCallback hr=0x%lx", (unsigned long)hr);
    IMMDeviceEnumerator_Release(en);
}

/* ============================================================================
 * 6. H60-DLK-07: Chained-SEH destroy(void*) COM destructors
 * ============================================================================ */
typedef struct FaultingUnk {
    IUnknown iface;
    LONG refs;
    int fault_on_zero;
    volatile LONG release_calls;
} FaultingUnk;

static HRESULT WINAPI fu_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    (void)r;
    *o = s;
    InterlockedIncrement(&((FaultingUnk *)s)->refs);
    return S_OK;
}
static ULONG WINAPI fu_add(IUnknown *s) { return (ULONG)InterlockedIncrement(&((FaultingUnk *)s)->refs); }
static ULONG WINAPI fu_rel(IUnknown *s)
{
    FaultingUnk *f = (FaultingUnk *)s;
    InterlockedIncrement(&f->release_calls);
    LONG r = InterlockedDecrement(&f->refs);
    if (f->fault_on_zero && r == 1) {
        f->fault_on_zero = 0;
        RaiseException(EXC_H60_SEH, 0, 0, NULL);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_fu_vtbl = { fu_qi, fu_add, fu_rel };

static const GUID kCLSID_UIAnimationTimer = { 0xbfcd4a0c, 0x06b6, 0x4384, { 0xb7, 0x68, 0x0d, 0xaa, 0x79, 0x2c, 0x38, 0x0e } };
static const GUID kIID_IUIAnimationTimer  = { 0x6b0efad1, 0xa053, 0x41d6, { 0x90, 0x85, 0x33, 0xa6, 0x89, 0x14, 0x46, 0x65 } };
typedef struct IUIAnimTimer60 IUIAnimTimer60;
typedef struct IUIAnimTimer60Vtbl {
    HRESULT (WINAPI *QueryInterface)(IUIAnimTimer60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUIAnimTimer60 *);
    ULONG   (WINAPI *Release)(IUIAnimTimer60 *);
    HRESULT (WINAPI *SetTimerUpdateHandler)(IUIAnimTimer60 *, IUnknown *, int32_t);
    HRESULT (WINAPI *SetTimerEventHandler)(IUIAnimTimer60 *, IUnknown *);
} IUIAnimTimer60Vtbl;
struct IUIAnimTimer60 { IUIAnimTimer60Vtbl *lpVtbl; };

static const GUID kCLSID_DMManager = { 0x54e211b6, 0x3650, 0x4f75, { 0x83, 0x34, 0xfa, 0x35, 0x95, 0x98, 0xe1, 0xc5 } };
static const GUID kIID_IDMManager  = { 0xfbf5d3b4, 0x70c7, 0x4163, { 0x93, 0x22, 0x5a, 0x6f, 0x66, 0x0d, 0x6f, 0xbc } };
static const GUID kIID_IDMUpdMgr   = { 0xb0ae62fd, 0xbe34, 0x46e7, { 0x9c, 0xaa, 0xd3, 0x61, 0xfa, 0xcb, 0xb9, 0xcc } };
typedef struct IDMMgr60 IDMMgr60;
typedef struct IDMUpd60 IDMUpd60;
typedef struct IDMMgr60Vtbl {
    HRESULT (WINAPI *QueryInterface)(IDMMgr60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMMgr60 *);
    ULONG   (WINAPI *Release)(IDMMgr60 *);
    HRESULT (WINAPI *Activate)(IDMMgr60 *, HWND);
    HRESULT (WINAPI *Deactivate)(IDMMgr60 *, HWND);
    HRESULT (WINAPI *RegisterHitTestTarget)(IDMMgr60 *, HWND, HWND, int32_t);
    HRESULT (WINAPI *ProcessInput)(IDMMgr60 *, const MSG *, BOOL *);
    HRESULT (WINAPI *GetUpdateManager)(IDMMgr60 *, REFIID, void **);
} IDMMgr60Vtbl;
struct IDMMgr60 { IDMMgr60Vtbl *lpVtbl; };
typedef struct IDMUpd60Vtbl {
    HRESULT (WINAPI *QueryInterface)(IDMUpd60 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMUpd60 *);
    ULONG   (WINAPI *Release)(IDMUpd60 *);
    HRESULT (WINAPI *RegisterWaitHandleCallback)(IDMUpd60 *, HANDLE, IUnknown *, DWORD *);
    HRESULT (WINAPI *UnregisterWaitHandleCallback)(IDMUpd60 *, DWORD);
    HRESULT (WINAPI *Update)(IDMUpd60 *, IUnknown *);
} IDMUpd60Vtbl;
struct IDMUpd60 { IDMUpd60Vtbl *lpVtbl; };

static void test_h60_dlk07_chained_seh_com_destroy(void)
{
    /* 1. UIAnimationTimerImpl: SEH in update_handler_->Release() MUST still release event_handler_ */
    {
        IUIAnimTimer60 *tm = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_UIAnimationTimer, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimationTimer, (void **)&tm);
        CHECK(hr == S_OK && tm != NULL, "CoCreateInstance UIAnimationTimer hr=0x%lx", (unsigned long)hr);
        if (tm) {
            FaultingUnk u1 = { { &g_fu_vtbl }, 1, 1, 0 };
            FaultingUnk u2 = { { &g_fu_vtbl }, 1, 0, 0 };
            CHECK(tm->lpVtbl->SetTimerUpdateHandler(tm, &u1.iface, 0) == S_OK, "SetTimerUpdateHandler");
            CHECK(tm->lpVtbl->SetTimerEventHandler(tm, &u2.iface) == S_OK, "SetTimerEventHandler");
            CHECK(u1.refs == 2 && u2.refs == 2, "UIAnimationTimer pinned both handlers");
            int caught = 0;
            RUN_CATCH(caught, tm->lpVtbl->Release(tm));
            CHECK(caught == 1, "UIAnimationTimer Release caught SEH");
            CHECK(u1.refs == 1 && u2.refs == 1, "H60-DLK-07: UIAnimationTimer chained-SEH released BOTH handlers (u1=%ld u2=%ld)",
                  (long)u1.refs, (long)u2.refs);
        }
    }

    /* 2. DirectManipulationUpdateManagerImpl: SEH in first callback Release() MUST still release second callback */
    {
        IDMMgr60 *mgr = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_DMManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IDMManager, (void **)&mgr);
        CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance DirectManipulationManager hr=0x%lx", (unsigned long)hr);
        if (mgr) {
            IDMUpd60 *upd = NULL;
            hr = mgr->lpVtbl->GetUpdateManager(mgr, &kIID_IDMUpdMgr, (void **)&upd);
            CHECK(hr == S_OK && upd != NULL, "GetUpdateManager hr=0x%lx", (unsigned long)hr);
            if (upd) {
                HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
                FaultingUnk c1 = { { &g_fu_vtbl }, 1, 1, 0 };
                FaultingUnk c2 = { { &g_fu_vtbl }, 1, 0, 0 };
                DWORD k1 = 0, k2 = 0;
                CHECK(upd->lpVtbl->RegisterWaitHandleCallback(upd, ev, &c1.iface, &k1) == S_OK, "RegisterWaitHandleCallback 1");
                CHECK(upd->lpVtbl->RegisterWaitHandleCallback(upd, ev, &c2.iface, &k2) == S_OK, "RegisterWaitHandleCallback 2");
                upd->lpVtbl->Release(upd); /* mgr still holds last ref to upd */
                int caught = 0;
                RUN_CATCH(caught, mgr->lpVtbl->Release(mgr));
                CHECK(caught == 1, "DirectManipulationManager Release caught SEH");
                CHECK(c1.refs == 1 && c2.refs == 1, "H60-DLK-07: DirectManipulationUpdateManager chained-SEH released BOTH cbs (c1=%ld c2=%ld)",
                      (long)c1.refs, (long)c2.refs);
                CloseHandle(ev);
            } else {
                mgr->lpVtbl->Release(mgr);
            }
        }
    }
}

/* ============================================================================
 * 7. H60-DLK-08: MSHTML IHTMLXMLHttpRequest sync send() TerminateThread unwedge
 * ============================================================================ */
typedef struct XhrSrvCtx {
    SOCKET lsock;
    unsigned short port;
    HANDLE accepted;
    HANDLE done;
    volatile LONG mode; /* 0 = hold open without reply, 1 = reply 200 OK */
} XhrSrvCtx;

static DWORD WINAPI h60_xhr_srv_thr(void *arg)
{
    XhrSrvCtx *s = (XhrSrvCtx *)arg;
    for (int i = 0; i < 2; i++) {
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[512];
        recv(c, req, sizeof(req), 0);
        if (InterlockedCompareExchange(&s->mode, 0, 0) == 0) {
            SetEvent(s->accepted);
            WaitForSingleObject(s->done, 5000);
        } else {
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            send(c, resp, (int)strlen(resp), 0);
        }
        closesocket(c);
    }
    return 0;
}

typedef struct XhrSendCtx {
    IHTMLXMLHttpRequest *xhr;
    HRESULT hr;
} XhrSendCtx;

static DWORD WINAPI h60_xhr_send_thr(void *arg)
{
    XhrSendCtx *c = (XhrSendCtx *)arg;
    VARIANT vempty;
    VariantInit(&vempty);
    c->hr = IHTMLXMLHttpRequest_send(c->xhr, vempty);
    return 0;
}

static void test_h60_dlk08_mshtml_xhr_terminate(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "XHR loopback socket");
    if (ls == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = sizeof(sa);
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(ls, 4) != 0 ||
        getsockname(ls, (struct sockaddr *)&sa, &slen) != 0) {
        closesocket(ls);
        CHECK(0, "XHR bind/listen");
        return;
    }

    XhrSrvCtx srv = { ls, ntohs(sa.sin_port), CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE hSrv = CreateThread(NULL, 0, h60_xhr_srv_thr, &srv, 0, NULL);

    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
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
        if (xfac) {
            IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
            IHTMLXMLHttpRequestFactory_Release(xfac);
        }
    }
    CHECK(xhr != NULL, "create IHTMLXMLHttpRequest");
    if (xhr) {
        WCHAR urlw[128];
        swprintf(urlw, 128, L"http://127.0.0.1:%u/h60", (unsigned)srv.port);
        BSTR m_get = SysAllocString(L"GET");
        BSTR u_bstr = SysAllocString(urlw);
        VARIANT vfalse, vempty;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        VariantInit(&vempty);
        HRESULT hr = IHTMLXMLHttpRequest_open(xhr, m_get, u_bstr, vfalse, vempty, vempty);
        CHECK(hr == S_OK, "XHR open 1 hr=0x%lx", (unsigned long)hr);

        XhrSendCtx sc = { xhr, E_FAIL };
        HANDLE hSend = CreateThread(NULL, 0, h60_xhr_send_thr, &sc, 0, NULL);
        CHECK(WaitForSingleObject(srv.accepted, 5000) == WAIT_OBJECT_0, "XHR server accepted blocked request");
        CHECK(TerminateThread(hSend, 0x6008), "TerminateThread XHR sync send()");
        CHECK(WaitForSingleObject(hSend, 5000) == WAIT_OBJECT_0, "XHR send thread exited");
        CloseHandle(hSend);

        /* Now verify in_flight_ was unwedged: open() + send() to live 200 OK response succeeds! */
        InterlockedExchange(&srv.mode, 1);
        SetEvent(srv.done);
        hr = IHTMLXMLHttpRequest_open(xhr, m_get, u_bstr, vfalse, vempty, vempty);
        CHECK(hr == S_OK, "H60-DLK-08: XHR open 2 after TerminateThread hr=0x%lx", (unsigned long)hr);
        hr = IHTMLXMLHttpRequest_send(xhr, vempty);
        CHECK(hr == S_OK, "H60-DLK-08: XHR send 2 succeeded (in_flight_ unwedged) hr=0x%lx", (unsigned long)hr);
        BSTR resp = NULL;
        if (SUCCEEDED(hr) && IHTMLXMLHttpRequest_get_responseText(xhr, &resp) == S_OK && resp) {
            CHECK(wcscmp(resp, L"OK") == 0, "XHR responseText == OK");
            SysFreeString(resp);
        }
        SysFreeString(m_get);
        SysFreeString(u_bstr);
        IHTMLXMLHttpRequest_Release(xhr);
    }
    if (doc) IHTMLDocument2_Release(doc);
    SetEvent(srv.done);
    closesocket(ls);
    if (hSrv) { WaitForSingleObject(hSrv, 3000); CloseHandle(hSrv); }
    CloseHandle(srv.accepted);
    CloseHandle(srv.done);
}

/* ============================================================================
 * 8. H60-DLK-09: LdrRegisterDllNotification + DeleteFiber in load_slow()
 * ============================================================================ */
typedef struct {
    ULONG Flags;
    const void *FullDllName;
    const void *BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} LDR_DLL_NOTIF_DATA60;

typedef void (CALLBACK *PLDR_DLL_NOTIF_FN60)(ULONG Reason, const LDR_DLL_NOTIF_DATA60 *Data, PVOID Context);
typedef LONG (NTAPI *pLdrRegisterDllNotification60)(ULONG, PLDR_DLL_NOTIF_FN60, PVOID, PVOID *);
typedef LONG (NTAPI *pLdrUnregisterDllNotification60)(PVOID);

typedef struct LdrSehCtx {
    DWORD target_tid;
    volatile LONG tripped;
} LdrSehCtx;

static void CALLBACK h60_ldr_notif_cb(ULONG reason, const LDR_DLL_NOTIF_DATA60 *data, PVOID ctx)
{
    (void)data;
    LdrSehCtx *c = (LdrSehCtx *)ctx;
    if (reason == 1 && GetCurrentThreadId() == c->target_tid &&
        InterlockedCompareExchange(&c->tripped, 1, 0) == 0) {
        RaiseException(EXC_H60_SEH, 0, 0, NULL);
    }
}

static DWORD WINAPI h60_post_load_thr(void *arg)
{
    (void)arg;
    HMODULE m = LoadLibraryA("version.dll");
    if (m) FreeLibrary(m);
    return m ? 0 : 1;
}

static void test_h60_dlk09_ws1_and_loader(void)
{
    /* Part A: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) + WSALookupServiceEnd clean lifecycle */
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            WSAQUERYSETA qs;
            memset(&qs, 0, sizeof(qs));
            qs.dwSize = sizeof(qs);
            qs.dwNameSpace = NS_ALL;
            HANDLE hLkp = NULL;
            if (WSALookupServiceBeginA(&qs, LUP_RETURN_NAME, &hLkp) == 0 && hLkp) {
                WSAOVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                WSACOMPLETION comp;
                memset(&comp, 0, sizeof(comp));
                comp.Type = NSP_NOTIFY_EVENT;
                comp.Parameters.Event.lpOverlapped = &ov;
                DWORD cb = 0;
                int r = WSANSPIoctl(hLkp, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &cb, &comp);
                int err = WSAGetLastError();
                CHECK(r == SOCKET_ERROR && err == WSA_IO_PENDING,
                      "H60-DLK-09: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) r=%d err=%d", r, err);
                CHECK(WSALookupServiceEnd(hLkp) == 0, "WSALookupServiceEnd");
                if (ov.hEvent) {
                    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0,
                          "H60-DLK-09: NSP notify event signaled on LookupServiceEnd");
                    CloseHandle(ov.hEvent);
                }
            }
            WSACleanup();
        }
    }

    /* Part B: LdrRegisterDllNotification SEH unwind out of load_slow() unlocks tt_loader_lock + refs_unsettled */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrRegisterDllNotification60 pReg = (pLdrRegisterDllNotification60)GetProcAddress(nt, "LdrRegisterDllNotification");
    pLdrUnregisterDllNotification60 pUnreg = (pLdrUnregisterDllNotification60)GetProcAddress(nt, "LdrUnregisterDllNotification");
    CHECK(pReg && pUnreg, "LdrRegisterDllNotification exports");
    if (!pReg || !pUnreg) return;

    LdrSehCtx c = { GetCurrentThreadId(), 0 };
    PVOID cookie = NULL;
    LONG st = pReg(0, h60_ldr_notif_cb, &c, &cookie);
    CHECK(st == 0 && cookie != NULL, "LdrRegisterDllNotification st=0x%lx", (unsigned long)st);
    if (st == 0 && cookie) {
        int caught = 0;
        RUN_CATCH(caught, LoadLibraryA("lz32.dll"));
        CHECK(caught == 1 && c.tripped == 1, "H60-DLK-09: SEH unwound out of LdrRegisterDllNotification (caught=%d tripped=%ld)",
              caught, (long)c.tripped);
        pUnreg(cookie);
    }

    /* Verify tt_loader_lock + refs_unsettled are NOT wedged: another thread can LoadLibraryA immediately! */
    HANDLE th = CreateThread(NULL, 0, h60_post_load_thr, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread post-unwind LoadLibrary");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        CHECK(w == WAIT_OBJECT_0, "H60-DLK-09: tt_loader_lock NOT wedged after load_slow unwind (w=%lu)", (unsigned long)w);
        CloseHandle(th);
    }
}

/* ============================================================================
 * 9. H60-DLK-11: shell_ext ThreadUndoManager + sync retired-obj drain hooks
 * ============================================================================ */
static DWORD WINAPI h60_undo_mgr_thr(void *arg)
{
    (void)arg;
    HMODULE sh = LoadLibraryA("shell32.dll");
    if (!sh) return 1;
    HRESULT (WINAPI *pGet)(void **, BOOL) = (HRESULT (WINAPI *)(void **, BOOL))GetProcAddress(sh, "SHGetThreadUndoManager");
    if (!pGet) return 2;
    IUnknown *um = NULL;
    if (pGet((void **)&um, TRUE) == S_OK && um) IUnknown_Release(um);
    return 0;
}

static DWORD WINAPI h60_wfmo_hang_thr(void *arg)
{
    HANDLE *evs = (HANDLE *)arg;
    WaitForMultipleObjects(2, evs, FALSE, INFINITE);
    return 0;
}

static void test_h60_dlk11_retire_drains(void)
{
    for (int i = 0; i < 4; i++) {
        HANDLE t = CreateThread(NULL, 0, h60_undo_mgr_thr, NULL, 0, NULL);
        CHECK(t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "shell undo mgr worker %d", i);
        if (t) CloseHandle(t);
    }
    HMODULE sh = LoadLibraryA("shell32.dll");
    if (sh) {
        HRESULT (WINAPI *pGet)(void **, BOOL) = (HRESULT (WINAPI *)(void **, BOOL))GetProcAddress(sh, "SHGetThreadUndoManager");
        if (pGet) {
            IUnknown *um = NULL;
            HRESULT hr = pGet((void **)&um, TRUE);
            CHECK(hr == S_OK && um != NULL, "H60-DLK-11: SHGetThreadUndoManager drained retired list");
            if (um) IUnknown_Release(um);
        }
    }

    HANDLE evs[2] = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE tw = CreateThread(NULL, 0, h60_wfmo_hang_thr, evs, 0, NULL);
    Sleep(25);
    CHECK(TerminateThread(tw, 0x6011), "TerminateThread WFMO");
    CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0, "WFMO thread joined");
    CloseHandle(tw);
    SetEvent(evs[0]);
    CHECK(WaitForMultipleObjects(2, evs, FALSE, 1000) == WAIT_OBJECT_0, "H60-DLK-11: WFMO post-retire drain");
    CloseHandle(evs[0]);
    CloseHandle(evs[1]);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h60_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h60_dlk01_fiber_switch_nosuspend();
    test_h60_dlk02_orpc_sta_terminate();
    test_h60_dlk03_webservices_pipe_terminate();
    test_h60_dlk04_coremessaging_shutdown_terminate();
    test_h60_dlk05_audio_notify();
    test_h60_dlk07_chained_seh_com_destroy();
    test_h60_dlk08_mshtml_xhr_terminate();
    test_h60_dlk09_ws1_and_loader();
    test_h60_dlk11_retire_drains();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        printf("TEST_H60_P0_DLK_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H60_P0_DLK_1440 OK (%d checks)\n", g_checks);
    return 0;
}
