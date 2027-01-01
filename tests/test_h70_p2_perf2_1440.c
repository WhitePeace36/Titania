/*
 * Regression test for Bug Hunt 70 Domain-3 Perf batch 2:
 *   - H70-PRF-05: TerminateThread-safe lock-free reuse pools + dynamic fallback for
 *     stale_handle (threadpool.cpp), ExpPinTok (orpc.cpp), afd_nt_req_retire (ws2_32_afd.cpp),
 *     and file_nt_req_retire (file.cpp).
 *   - H70-PRF-06: Cached tt_builtin_lookup in proton_ntdll.cpp (NtQueryInformationToken),
 *     orpc.cpp (apt_wndproc + 0-spill WM_ORPC), and winmm_midi.cpp (fire_cb / MIDI callbacks).
 *   - H70-PRF-07: 0-spill ORPC ident_release/pitf_release & ChannelBase::GetDestCtx/FreeBuffer/GetBuffer.
 *   - H70-PRF-09: 0-spill NtQueryDefaultLocale/DefaultUILanguage/InstallUILanguage & GetConsoleMode.
 *   - P3 bonuses: core-OS __cxa_guard_acquire elimination (ntdll, threadpool, iphlpapi) and
 *     rtworkq.cpp SerialStepCallback/TimedItem pooling.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <rpcproxy.h>
#include <mmsystem.h>
#include <iphlpapi.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

static void check_fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__VA_ARGS__); } while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS (WINAPI *fn_NtQueryInformationToken)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_NtQueryDefaultLocale)(BOOLEAN, LCID *);
typedef NTSTATUS (WINAPI *fn_NtSetDefaultLocale)(BOOLEAN, LCID);
typedef NTSTATUS (WINAPI *fn_NtQueryDefaultUILanguage)(LANGID *);
typedef NTSTATUS (WINAPI *fn_NtSetDefaultUILanguage)(LANGID);
typedef NTSTATUS (WINAPI *fn_NtQueryInstallUILanguage)(LANGID *);
typedef NTSTATUS (WINAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *fn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *fn_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);

/* =========================================================================
 * 1. H70-PRF-05 #1 + P3 threadpool: stale_handle pool (> cap 64 + TerminateThread)
 *    + WT_EXECUTEINTIMERTHREAD (timer_thread_pool)
 * ========================================================================= */
static volatile LONG g_tp_wait_hits = 0;
static HANDLE g_tp_wait_done_ev = NULL;

static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    if (InterlockedIncrement(&g_tp_wait_hits) == (LONG)(intptr_t)ctx)
        SetEvent(g_tp_wait_done_ev);
}

typedef struct {
    HANDLE ev;
    HANDLE started;
    volatile LONG stop;
} TpTermCtx;

static DWORD WINAPI tp_term_worker(void *arg)
{
    TpTermCtx *c = (TpTermCtx *)arg;
    PTP_WAIT w = CreateThreadpoolWait(tp_wait_cb, (void *)(intptr_t)999999, NULL);
    if (!w) return 1;
    SetEvent(c->started);
    while (!c->stop) {
        SetThreadpoolWait(w, c->ev, NULL);
        SetThreadpoolWait(w, NULL, NULL);
    }
    CloseThreadpoolWait(w);
    return 0;
}

static volatile LONG g_tq_hits = 0;
static HANDLE g_tq_ev = NULL;
static VOID CALLBACK tq_timer_cb(PVOID ctx, BOOLEAN fired)
{
    (void)ctx; (void)fired;
    if (InterlockedIncrement(&g_tq_hits) == 1) SetEvent(g_tq_ev);
}

static void test_threadpool_stale_pool(void)
{
    /* Exceed pool cap (64) concurrently and sequentially */
    enum { N_CONC = 80, N_REARM = 96 };
    PTP_WAIT waits[N_CONC];
    HANDLE evs[N_CONC];
    g_tp_wait_hits = 0;
    g_tp_wait_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_tp_wait_done_ev != NULL, "tp done event");

    for (int i = 0; i < N_CONC; i++) {
        evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        waits[i] = CreateThreadpoolWait(tp_wait_cb, (void *)(intptr_t)N_CONC, NULL);
        CHECK(evs[i] && waits[i], "tp create wait %d", i);
        if (waits[i] && evs[i]) SetThreadpoolWait(waits[i], evs[i], NULL);
    }
    for (int i = 0; i < N_CONC; i++) {
        if (evs[i]) SetEvent(evs[i]);
    }
    CHECK(WaitForSingleObject(g_tp_wait_done_ev, 5000) == WAIT_OBJECT_0,
          "tp 80 concurrent waits fired (hits=%ld)", (long)g_tp_wait_hits);
    for (int i = 0; i < N_CONC; i++) {
        if (waits[i]) {
            WaitForThreadpoolWaitCallbacks(waits[i], FALSE);
            CloseThreadpoolWait(waits[i]);
        }
        if (evs[i]) CloseHandle(evs[i]);
    }

    /* Repeated re-arm / disarm cycles (exercises pool reuse) */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WAIT rw = CreateThreadpoolWait(tp_wait_cb, (void *)(intptr_t)(N_CONC + N_REARM), NULL);
    CHECK(ev && rw, "tp rearm wait");
    for (int i = 0; i < N_REARM; i++) {
        ResetEvent(ev);
        SetThreadpoolWait(rw, ev, NULL);
        SetThreadpoolWait(rw, NULL, NULL);
    }
    CloseThreadpoolWait(rw);

    /* TerminateThread mid-flight while churning SetThreadpoolWait */
    TpTermCtx tc;
    tc.ev = ev;
    tc.started = CreateEventW(NULL, TRUE, FALSE, NULL);
    tc.stop = 0;
    HANDLE th = CreateThread(NULL, 0, tp_term_worker, &tc, 0, NULL);
    if (th) {
        WaitForSingleObject(tc.started, 2000);
        Sleep(15);
        TerminateThread(th, 0);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    CloseHandle(tc.started);

    /* Post-termination wait still drains retired stales and works cleanly */
    g_tp_wait_hits = 0;
    ResetEvent(g_tp_wait_done_ev);
    SetEvent(ev);
    PTP_WAIT post = CreateThreadpoolWait(tp_wait_cb, (void *)(intptr_t)1, NULL);
    SetThreadpoolWait(post, ev, NULL);
    CHECK(WaitForSingleObject(g_tp_wait_done_ev, 5000) == WAIT_OBJECT_0, "tp post-term wait fired");
    WaitForThreadpoolWaitCallbacks(post, FALSE);
    CloseThreadpoolWait(post);
    CloseHandle(ev);
    CloseHandle(g_tp_wait_done_ev);

    /* WT_EXECUTEINTIMERTHREAD (timer_thread_pool guardless init) */
    g_tq_hits = 0;
    g_tq_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE tq = CreateTimerQueue();
    HANDLE tqt = NULL;
    CHECK(tq != NULL, "CreateTimerQueue");
    if (tq) {
        CHECK(CreateTimerQueueTimer(&tqt, tq, tq_timer_cb, NULL, 1, 0, WT_EXECUTEINTIMERTHREAD),
              "CreateTimerQueueTimer WT_EXECUTEINTIMERTHREAD");
        CHECK(WaitForSingleObject(g_tq_ev, 5000) == WAIT_OBJECT_0, "timer queue timer fired");
        DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
    }
    CloseHandle(g_tq_ev);
}

/* =========================================================================
 * 2. H70-PRF-05 #2 + H70-PRF-06 #2 + H70-PRF-07: ORPC ExpPinTok pool,
 *    apt_wndproc cached DefWindowProcW + WM_ORPC, ident/pitf_release,
 *    ChannelBase::GetDestCtx / GetBuffer / FreeBuffer
 * ========================================================================= */
static const GUID IID_TestH70Orpc = {
    0x7a701440, 0x2222, 0x4333, { 0x91, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }
};
static const GUID CLSID_TestH70PS = {
    0x7a701440, 0x3333, 0x4444, { 0x91, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 }
};

static IRpcChannelBuffer *g_h70_chan = NULL;
static volatile LONG g_h70_invokes = 0;

typedef struct { IUnknownVtbl *lpVtbl; LONG refs; } SrvObj;
static HRESULT WINAPI srv_qi(IUnknown *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_TestH70Orpc)) {
        IUnknown_AddRef(s); *p = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI srv_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SrvObj *)s)->refs); }
static ULONG WINAPI srv_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SrvObj *)s)->refs); }
static IUnknownVtbl g_srv_vtbl = { srv_qi, srv_ar, srv_rel };

typedef struct { IRpcProxyBufferVtbl *lpVtbl; LONG refs; IRpcChannelBuffer *chan; } PBuf;
typedef struct { IUnknownVtbl *lpVtbl; IUnknown *outer; } PItf;

static HRESULT WINAPI pi_qi(IUnknown *s, REFIID r, void **p) { return IUnknown_QueryInterface(((PItf *)s)->outer, r, p); }
static ULONG WINAPI pi_ar(IUnknown *s) { return IUnknown_AddRef(((PItf *)s)->outer); }
static ULONG WINAPI pi_rel(IUnknown *s) { return IUnknown_Release(((PItf *)s)->outer); }
static IUnknownVtbl g_pi_vtbl = { pi_qi, pi_ar, pi_rel };

static HRESULT WINAPI pb_qi(IRpcProxyBuffer *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcProxyBuffer)) {
        IRpcProxyBuffer_AddRef(s); *p = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pb_ar(IRpcProxyBuffer *s) { return (ULONG)InterlockedIncrement(&((PBuf *)s)->refs); }
static ULONG WINAPI pb_rel(IRpcProxyBuffer *s)
{
    PBuf *b = (PBuf *)s;
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 0) {
        if (b->chan) IRpcChannelBuffer_Release(b->chan);
        HeapFree(GetProcessHeap(), 0, b);
    }
    return (ULONG)r;
}
static HRESULT WINAPI pb_connect(IRpcProxyBuffer *s, IRpcChannelBuffer *ch)
{
    PBuf *b = (PBuf *)s;
    if (b->chan) IRpcChannelBuffer_Release(b->chan);
    b->chan = ch;
    if (ch) IRpcChannelBuffer_AddRef(ch);
    g_h70_chan = ch;
    return S_OK;
}
static void WINAPI pb_disconnect(IRpcProxyBuffer *s)
{
    PBuf *b = (PBuf *)s;
    if (b->chan) { IRpcChannelBuffer_Release(b->chan); b->chan = NULL; }
    g_h70_chan = NULL;
}
static IRpcProxyBufferVtbl g_pb_vtbl = { pb_qi, pb_ar, pb_rel, pb_connect, pb_disconnect };

typedef struct { IRpcStubBufferVtbl *lpVtbl; LONG refs; IUnknown *srv; } SBuf;
static HRESULT WINAPI sb_qi(IRpcStubBuffer *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcStubBuffer)) {
        IRpcStubBuffer_AddRef(s); *p = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sb_ar(IRpcStubBuffer *s) { return (ULONG)InterlockedIncrement(&((SBuf *)s)->refs); }
static ULONG WINAPI sb_rel(IRpcStubBuffer *s)
{
    SBuf *b = (SBuf *)s;
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 0) {
        if (b->srv) IUnknown_Release(b->srv);
        HeapFree(GetProcessHeap(), 0, b);
    }
    return (ULONG)r;
}
static HRESULT WINAPI sb_connect(IRpcStubBuffer *s, IUnknown *u)
{
    SBuf *b = (SBuf *)s;
    if (b->srv) IUnknown_Release(b->srv);
    b->srv = u;
    if (u) IUnknown_AddRef(u);
    return S_OK;
}
static void WINAPI sb_disconnect(IRpcStubBuffer *s)
{
    SBuf *b = (SBuf *)s;
    if (b->srv) { IUnknown_Release(b->srv); b->srv = NULL; }
}
static HRESULT WINAPI sb_invoke(IRpcStubBuffer *s, RPCOLEMESSAGE *msg, IRpcChannelBuffer *ch)
{
    (void)s;
    LONG n = InterlockedIncrement(&g_h70_invokes);
    msg->cbBuffer = 4;
    HRESULT hr = IRpcChannelBuffer_GetBuffer(ch, msg, &IID_TestH70Orpc);
    if (FAILED(hr)) return hr;
    memcpy(msg->Buffer, &n, 4);
    return S_OK;
}
static IRpcStubBuffer *WINAPI sb_is_iid(IRpcStubBuffer *s, REFIID r) { return IsEqualIID(r, &IID_TestH70Orpc) ? s : NULL; }
static ULONG WINAPI sb_count(IRpcStubBuffer *s) { return ((SBuf *)s)->srv ? 1 : 0; }
static HRESULT WINAPI sb_dqi(IRpcStubBuffer *s, void **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }
static void WINAPI sb_drel(IRpcStubBuffer *s, void *p) { (void)s; (void)p; }
static IRpcStubBufferVtbl g_sb_vtbl = { sb_qi, sb_ar, sb_rel, sb_connect, sb_disconnect, sb_invoke, sb_is_iid, sb_count, sb_dqi, sb_drel };

typedef struct { IPSFactoryBufferVtbl *lpVtbl; LONG refs; } PSFac;
static HRESULT WINAPI pf_qi(IPSFactoryBuffer *s, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPSFactoryBuffer)) {
        IPSFactoryBuffer_AddRef(s); *p = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pf_ar(IPSFactoryBuffer *s) { return (ULONG)InterlockedIncrement(&((PSFac *)s)->refs); }
static ULONG WINAPI pf_rel(IPSFactoryBuffer *s) { return (ULONG)InterlockedDecrement(&((PSFac *)s)->refs); }
static HRESULT WINAPI pf_cp(IPSFactoryBuffer *s, IUnknown *outer, REFIID r, IRpcProxyBuffer **pp, void **ppv)
{
    (void)s; (void)r;
    PBuf *b = (PBuf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*b));
    PItf *it = (PItf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*it));
    if (!b || !it) { if (b) HeapFree(GetProcessHeap(), 0, b); if (it) HeapFree(GetProcessHeap(), 0, it); return E_OUTOFMEMORY; }
    b->lpVtbl = &g_pb_vtbl; b->refs = 1;
    it->lpVtbl = &g_pi_vtbl; it->outer = outer;
    if (outer) IUnknown_AddRef(outer);
    *pp = (IRpcProxyBuffer *)b; *ppv = it;
    return S_OK;
}
static HRESULT WINAPI pf_cs(IPSFactoryBuffer *s, REFIID r, IUnknown *srv, IRpcStubBuffer **ps)
{
    (void)s; (void)r;
    SBuf *b = (SBuf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*b));
    if (!b) return E_OUTOFMEMORY;
    b->lpVtbl = &g_sb_vtbl; b->refs = 1; b->srv = srv;
    if (srv) IUnknown_AddRef(srv);
    *ps = (IRpcStubBuffer *)b;
    return S_OK;
}
static IPSFactoryBufferVtbl g_pf_vtbl = { pf_qi, pf_ar, pf_rel, pf_cp, pf_cs };

typedef struct {
    HANDLE ready;
    HANDLE stop;
    IStream *stm;
    SrvObj srv;
    HRESULT hr;
} StaSrvCtx;

static DWORD WINAPI sta_server_thread(void *arg)
{
    StaSrvCtx *c = (StaSrvCtx *)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) {
        c->srv.lpVtbl = &g_srv_vtbl;
        c->srv.refs = 1;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &c->stm);
        if (SUCCEEDED(hr)) {
            hr = CoMarshalInterface(c->stm, &IID_IUnknown, (IUnknown *)&c->srv, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            if (SUCCEEDED(hr)) {
                LARGE_INTEGER z = {{ 0, 0 }};
                IStream_Seek(c->stm, z, STREAM_SEEK_SET, NULL);
            }
        }
    }
    c->hr = hr;
    SetEvent(c->ready);
    /* Pump messages on the STA thread (exercises apt_wndproc WM_ORPC + DefWindowProcW!) */
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &c->stop, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0) break;
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_orpc_perf(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx MTA hr=0x%lx", (unsigned long)hr);

    PSFac psf = { &g_pf_vtbl, 1 };
    DWORD cookie = 0;
    CHECK(SUCCEEDED(CoRegisterClassObject(&CLSID_TestH70PS, (IUnknown *)&psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie)),
          "CoRegisterClassObject");
    CHECK(SUCCEEDED(CoRegisterPSClsid(&IID_TestH70Orpc, &CLSID_TestH70PS)), "CoRegisterPSClsid");

    StaSrvCtx sc;
    memset(&sc, 0, sizeof(sc));
    sc.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    sc.stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sta_server_thread, &sc, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(sc.ready, 5000) == WAIT_OBJECT_0 && SUCCEEDED(sc.hr),
          "STA server ready hr=0x%lx", (unsigned long)sc.hr);

    IUnknown *unk = NULL;
    hr = CoUnmarshalInterface(sc.stm, &IID_IUnknown, (void **)&unk);
    if (sc.stm) IStream_Release(sc.stm);
    CHECK(SUCCEEDED(hr) && unk != NULL, "CoUnmarshalInterface hr=0x%lx", (unsigned long)hr);

    IUnknown *itf = NULL;
    if (unk) {
        hr = IUnknown_QueryInterface(unk, &IID_TestH70Orpc, (void **)&itf);
        CHECK(SUCCEEDED(hr) && itf != NULL && g_h70_chan != NULL, "QI proxy + chan");
    }

    if (g_h70_chan) {
        /* ChannelBase::GetDestCtx: valid + NULL + RO pre-check */
        DWORD ctx = 0xDEADBEEFu;
        void *pv = (void *)(uintptr_t)0x12345678u;
        CHECK(IRpcChannelBuffer_GetDestCtx(g_h70_chan, &ctx, &pv) == S_OK && ctx == 0 && pv == NULL,
              "GetDestCtx normal");
        CHECK(IRpcChannelBuffer_GetDestCtx(g_h70_chan, NULL, NULL) == S_OK, "GetDestCtx NULL/NULL");

        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO page");
        if (ro) {
            void *sent = (void *)(uintptr_t)0xCAFEBABEu;
            CHECK(IRpcChannelBuffer_GetDestCtx(g_h70_chan, (DWORD *)ro, &sent) == E_POINTER &&
                  sent == (void *)(uintptr_t)0xCAFEBABEu,
                  "GetDestCtx RO ctx leaves pv untouched");
            CHECK(IRpcChannelBuffer_GetBuffer(g_h70_chan, (RPCOLEMESSAGE *)ro, &IID_TestH70Orpc) == E_INVALIDARG,
                  "GetBuffer RO msg -> E_INVALIDARG");
            CHECK(IRpcChannelBuffer_FreeBuffer(g_h70_chan, (RPCOLEMESSAGE *)ro) == E_INVALIDARG,
                  "FreeBuffer RO msg -> E_INVALIDARG");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        CHECK(IRpcChannelBuffer_GetBuffer(g_h70_chan, NULL, &IID_TestH70Orpc) == E_INVALIDARG, "GetBuffer NULL");
        CHECK(IRpcChannelBuffer_FreeBuffer(g_h70_chan, NULL) == E_INVALIDARG, "FreeBuffer NULL");

        /* 80 cross-apartment SendReceive calls (> ExpPinTok pool cap 64 + apt_wndproc WM_ORPC) */
        g_h70_invokes = 0;
        for (int i = 1; i <= 80; i++) {
            RPCOLEMESSAGE msg;
            memset(&msg, 0, sizeof(msg));
            msg.cbBuffer = 4;
            msg.iMethod = 3;
            hr = IRpcChannelBuffer_GetBuffer(g_h70_chan, &msg, &IID_TestH70Orpc);
            CHECK(hr == S_OK && msg.Buffer != NULL, "GetBuffer iter %d", i);
            if (hr != S_OK) break;
            memcpy(msg.Buffer, &i, 4);
            ULONG st = 0xDEADu;
            hr = IRpcChannelBuffer_SendReceive(g_h70_chan, &msg, &st);
            LONG got = 0;
            if (hr == S_OK && msg.Buffer && msg.cbBuffer == 4) memcpy(&got, msg.Buffer, 4);
            CHECK(hr == S_OK && st == 0 && got == i, "SendReceive iter %d hr=0x%lx got=%ld", i, (unsigned long)hr, (long)got);
            hr = IRpcChannelBuffer_FreeBuffer(g_h70_chan, &msg);
            CHECK(hr == S_OK && msg.Buffer == NULL, "FreeBuffer iter %d", i);
        }
        CHECK(g_h70_invokes == 80, "all 80 STA ORPC invokes completed (%ld)", (long)g_h70_invokes);
    }

    /* Exercise 0-spill ident_release / pitf_release fast-path + slow-path teardown */
    if (unk && itf) {
        for (int i = 0; i < 100; i++) {
            IUnknown_AddRef(unk);
            IUnknown_AddRef(itf);
            IUnknown_Release(itf);
            IUnknown_Release(unk);
        }
    }
    if (itf) IUnknown_Release(itf);
    if (unk) IUnknown_Release(unk);

    SetEvent(sc.stop);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CloseHandle(sc.ready);
    CloseHandle(sc.stop);
    CoRevokeClassObject(cookie);
    CoUninitialize();
}

/* =========================================================================
 * 3. H70-PRF-05 #3: ws2_32_afd.cpp blocking sync-socket afd_nt_req_retire pool
 * ========================================================================= */
typedef struct { SOCKET srv; int count; } SockPeerCtx;
static DWORD WINAPI sock_peer_thread(void *arg)
{
    SockPeerCtx *c = (SockPeerCtx *)arg;
    SOCKET cl = accept(c->srv, NULL, NULL);
    if (cl == INVALID_SOCKET) return 1;
    for (int i = 0; i < c->count; i++) {
        uint32_t v = 0;
        int r = recv(cl, (char *)&v, 4, MSG_WAITALL);
        if (r != 4) break;
        v ^= 0x5A5A5A5Au;
        if (send(cl, (const char *)&v, 4, 0) != 4) break;
    }
    closesocket(cl);
    return 0;
}

static void test_afd_retire_pool(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET srv = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(srv != INVALID_SOCKET, "sync WSASocketW srv");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");
    int slen = sizeof(sa);
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    CHECK(listen(srv, 1) == 0, "listen");

    SockPeerCtx pc = { srv, 80 };
    HANDLE th = CreateThread(NULL, 0, sock_peer_thread, &pc, 0, NULL);
    SOCKET cli = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect sync sock");
    for (int i = 0; i < 80; i++) {
        uint32_t req = (uint32_t)(0x1000u + i), resp = 0;
        CHECK(send(cli, (const char *)&req, 4, 0) == 4, "sync send %d", i);
        CHECK(recv(cli, (char *)&resp, 4, MSG_WAITALL) == 4 && resp == (req ^ 0x5A5A5A5Au),
              "sync recv %d got=0x%x", i, resp);
    }
    closesocket(cli);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    closesocket(srv);
    WSACleanup();
}

/* =========================================================================
 * 4. H70-PRF-05 #4: file.cpp buffered overlapped NtReadFile/NtWriteFile sync-fallback
 * ========================================================================= */
static void test_file_retire_pool(HMODULE ntdll)
{
    fn_NtWriteFile pNtWriteFile = (fn_NtWriteFile)(void *)GetProcAddress(ntdll, "NtWriteFile");
    fn_NtReadFile pNtReadFile = (fn_NtReadFile)(void *)GetProcAddress(ntdll, "NtReadFile");
    CHECK(pNtWriteFile && pNtReadFile, "NtReadFile/NtWriteFile resolved");
    if (!pNtWriteFile || !pNtReadFile) return;

    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h70", 0, path) != 0, "GetTempFileNameW");
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW overlapped");
    if (hf != INVALID_HANDLE_VALUE) {
        for (int i = 0; i < 80; i++) {
            uint32_t wv = 0x70000000u + (uint32_t)i, rv = 0;
            LARGE_INTEGER off;
            off.QuadPart = (LONGLONG)i * 4;
            IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
            NTSTATUS st = pNtWriteFile(hf, NULL, NULL, NULL, &iosb, &wv, 4, &off, NULL);
            CHECK(st == 0 && iosb.Information == 4, "NtWriteFile iter %d st=0x%lx", i, (unsigned long)st);
            iosb.Status = -1; iosb.Information = 0;
            st = pNtReadFile(hf, NULL, NULL, NULL, &iosb, &rv, 4, &off, NULL);
            CHECK(st == 0 && iosb.Information == 4 && rv == wv,
                  "NtReadFile iter %d st=0x%lx rv=0x%x", i, (unsigned long)st, rv);
        }
        CloseHandle(hf);
    }
    DeleteFileW(path);
}

/* =========================================================================
 * 5. H70-PRF-06 #1 & #3 + H70-PRF-09 + P3 ntdll/iphlpapi:
 *    NtQueryInformationToken, winmm_midi CALLBACK_EVENT, NLS/Console 0-spill,
 *    NtQuerySystemInformation, iphlpapi tables
 * ========================================================================= */
static void test_token_nls_console_net_midi(HMODULE ntdll)
{
    /* H70-PRF-06 #1: NtQueryInformationToken inline + cached GetTokenInformation fallback */
    fn_NtQueryInformationToken pQIT = (fn_NtQueryInformationToken)(void *)GetProcAddress(ntdll, "NtQueryInformationToken");
    CHECK(pQIT != NULL, "NtQueryInformationToken resolved");
    if (pQIT) {
        HANDLE tok = (HANDLE)(intptr_t)-4; /* NtCurrentProcessToken */
        BYTE buf[256];
        ULONG ret = 0;
        for (int i = 0; i < 4; i++) {
            CHECK(pQIT(tok, 15 /* TokenSandBoxInert */, buf, 4, &ret) == 0 && ret == 4, "QIT cls 15");
            CHECK(pQIT(tok, 47 /* TokenIsSandboxed */, buf, 4, &ret) == 0 && ret == 4, "QIT cls 47");
            CHECK(pQIT(tok, 33 /* TokenUserClaimAttributes */, buf, sizeof(buf), &ret) == 0 && ret >= 8, "QIT cls 33");
            CHECK(pQIT(tok, 21 /* TokenHasRestrictions */, buf, 1, &ret) == 0 && ret == 1, "QIT cls 21");
            CHECK(pQIT(tok, 8 /* TokenType */, buf, 4, &ret) == 0 && ret == 4, "QIT cls 8 fallback");
            CHECK(pQIT(tok, 20 /* TokenElevation */, buf, 4, &ret) == 0 && ret == 4, "QIT cls 20 fallback");
        }
    }

    /* H70-PRF-09: NtQueryDefaultLocale / DefaultUILanguage / InstallUILanguage + bad pointers */
    fn_NtQueryDefaultLocale pQDL = (fn_NtQueryDefaultLocale)(void *)GetProcAddress(ntdll, "NtQueryDefaultLocale");
    fn_NtSetDefaultLocale pSDL = (fn_NtSetDefaultLocale)(void *)GetProcAddress(ntdll, "NtSetDefaultLocale");
    fn_NtQueryDefaultUILanguage pQDU = (fn_NtQueryDefaultUILanguage)(void *)GetProcAddress(ntdll, "NtQueryDefaultUILanguage");
    fn_NtSetDefaultUILanguage pSDU = (fn_NtSetDefaultUILanguage)(void *)GetProcAddress(ntdll, "NtSetDefaultUILanguage");
    fn_NtQueryInstallUILanguage pQIU = (fn_NtQueryInstallUILanguage)(void *)GetProcAddress(ntdll, "NtQueryInstallUILanguage");
    CHECK(pQDL && pSDL && pQDU && pSDU && pQIU, "NLS syscalls resolved");
    if (pQDL && pSDL && pQDU && pSDU && pQIU) {
        LCID ul = 0, sl = 0;
        LANGID ui = 0, iui = 0;
        CHECK(pQDL(TRUE, &ul) == 0 && ul != 0, "NtQueryDefaultLocale(TRUE) ul=0x%lx", (unsigned long)ul);
        CHECK(pQDL(FALSE, &sl) == 0 && sl != 0, "NtQueryDefaultLocale(FALSE) sl=0x%lx", (unsigned long)sl);
        CHECK(pQDU(&ui) == 0 && ui != 0, "NtQueryDefaultUILanguage ui=0x%x", ui);
        CHECK(pQIU(&iui) == 0 && iui != 0, "NtQueryInstallUILanguage iui=0x%x", iui);

        /* Bad pointers -> STATUS_ACCESS_VIOLATION (0xC0000005) */
        CHECK(pQDL(TRUE, NULL) == (NTSTATUS)0xC0000005, "NtQueryDefaultLocale(NULL)");
        CHECK(pQDU(NULL) == (NTSTATUS)0xC0000005, "NtQueryDefaultUILanguage(NULL)");
        CHECK(pQIU(NULL) == (NTSTATUS)0xC0000005, "NtQueryInstallUILanguage(NULL)");

        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            CHECK(pQDL(TRUE, (LCID *)ro) == (NTSTATUS)0xC0000005, "NtQueryDefaultLocale(RO)");
            CHECK(pQDU((LANGID *)ro) == (NTSTATUS)0xC0000005, "NtQueryDefaultUILanguage(RO)");
            CHECK(pQIU((LANGID *)ro) == (NTSTATUS)0xC0000005, "NtQueryInstallUILanguage(RO)");
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* Round-trip set & restore */
        LCID ul2 = 0;
        CHECK(pSDL(TRUE, 0x0407) == 0 && pQDL(TRUE, &ul2) == 0 && ul2 == 0x0407, "NtSetDefaultLocale round-trip");
        CHECK(pSDL(TRUE, ul) == 0, "NtSetDefaultLocale restore");
        LANGID ui2 = 0;
        CHECK(pSDU(0x0407) == 0 && pQDU(&ui2) == 0 && ui2 == 0x0407, "NtSetDefaultUILanguage round-trip");
        CHECK(pSDU(ui) == 0, "NtSetDefaultUILanguage restore");
    }

    /* H70-PRF-09: GetConsoleMode invalid/pipe handle returns FALSE + ERROR_INVALID_HANDLE */
    DWORD cm = 0x12345678u;
    SetLastError(0);
    CHECK(!GetConsoleMode((HANDLE)(intptr_t)0x1234, &cm) && GetLastError() == ERROR_INVALID_HANDLE && cm == 0x12345678u,
          "GetConsoleMode bad handle");
    HANDLE pr = NULL, pw = NULL;
    if (CreatePipe(&pr, &pw, NULL, 0)) {
        SetLastError(0);
        CHECK(!GetConsoleMode(pr, &cm) && GetLastError() == ERROR_INVALID_HANDLE, "GetConsoleMode pipe handle");
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* P3 ntdll.cpp: NtQuerySystemInformation(SystemProcessInformation=5) (guardless clk_tck/pg_sz/hz) */
    fn_NtQuerySystemInformation pQSI = (fn_NtQuerySystemInformation)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (pQSI) {
        ULONG need = 0;
        pQSI(5, NULL, 0, &need);
        if (need > 0) {
            void *buf = HeapAlloc(GetProcessHeap(), 0, need + 65536);
            if (buf) {
                ULONG got = 0;
                CHECK(pQSI(5, buf, need + 65536, &got) == 0 && got > 0, "NtQuerySystemInformation(ProcessInfo)");
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
    }

    /* P3 iphlpapi.cpp: table exports (guardless g_empty_ifc_list) */
    ULONG sz = 0;
    DWORD r = GetAdaptersInfo(NULL, &sz);
    CHECK(r == ERROR_BUFFER_OVERFLOW || r == ERROR_NO_DATA || r == NO_ERROR, "GetAdaptersInfo size query r=%lu", (unsigned long)r);
    sz = 0;
    r = GetInterfaceInfo(NULL, &sz);
    CHECK(r == ERROR_INSUFFICIENT_BUFFER || r == NO_ERROR, "GetInterfaceInfo size query r=%lu", (unsigned long)r);
    sz = 0;
    r = GetIpAddrTable(NULL, &sz, FALSE);
    CHECK(r == ERROR_INSUFFICIENT_BUFFER || r == NO_ERROR, "GetIpAddrTable size query r=%lu", (unsigned long)r);

    /* H70-PRF-06 #3: winmm_midi cached SetEvent callback */
    if (midiOutGetNumDevs() > 0) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HMIDIOUT mo = NULL;
        MMRESULT mr = midiOutOpen(&mo, 0, (DWORD_PTR)ev, 0, CALLBACK_EVENT);
        if (mr == MMSYSERR_NOERROR && mo) {
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "midiOutOpen CALLBACK_EVENT signaled");
            ResetEvent(ev);
            midiOutShortMsg(mo, 0x00403C90);
            midiOutShortMsg(mo, 0x00003C80);
            midiOutClose(mo);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "midiOutClose CALLBACK_EVENT signaled");
        }
        CloseHandle(ev);
    }
}

/* =========================================================================
 * 6. P3 rtworkq.cpp: SerialStepCallback & TimedItem pools (> cap 64)
 * ========================================================================= */
typedef struct RtwqAsyncResult_ RtwqAsyncResult_;
typedef struct RtwqAsyncCallback_ RtwqAsyncCallback_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(RtwqAsyncCallback_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(RtwqAsyncCallback_ *);
    ULONG (WINAPI *Release)(RtwqAsyncCallback_ *);
    HRESULT (WINAPI *GetParameters)(RtwqAsyncCallback_ *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(RtwqAsyncCallback_ *, RtwqAsyncResult_ *);
} RtwqAsyncCallbackVtbl_;
struct RtwqAsyncCallback_ { RtwqAsyncCallbackVtbl_ *lpVtbl; LONG refs; volatile LONG *hits; LONG target; HANDLE done; };

static HRESULT WINAPI rcb_qi(RtwqAsyncCallback_ *s, REFIID r, void **p)
{
    (void)r;
    if (!p) return E_POINTER;
    s->lpVtbl->AddRef(s);
    *p = s;
    return S_OK;
}
static ULONG WINAPI rcb_ar(RtwqAsyncCallback_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rcb_rel(RtwqAsyncCallback_ *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rcb_gp(RtwqAsyncCallback_ *s, DWORD *fl, DWORD *q) { (void)s; if (fl) *fl = 0; if (q) *q = 1; return S_OK; }
static HRESULT WINAPI rcb_inv(RtwqAsyncCallback_ *s, RtwqAsyncResult_ *r)
{
    (void)r;
    if (InterlockedIncrement(s->hits) == s->target) SetEvent(s->done);
    return S_OK;
}
static RtwqAsyncCallbackVtbl_ g_rcb_vtbl = { rcb_qi, rcb_ar, rcb_rel, rcb_gp, rcb_inv };

static void test_rtworkq_pools(void)
{
    HMODULE rtwq = LoadLibraryW(L"rtworkq.dll");
    CHECK(rtwq != NULL, "LoadLibraryW(rtworkq.dll)");
    if (!rtwq) return;
    typedef HRESULT (WINAPI *fn_Startup)(void);
    typedef HRESULT (WINAPI *fn_Shutdown)(void);
    typedef HRESULT (WINAPI *fn_AllocSerial)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_UnlockQ)(DWORD);
    typedef HRESULT (WINAPI *fn_CreateAR)(IUnknown *, RtwqAsyncCallback_ *, IUnknown *, RtwqAsyncResult_ **);
    typedef HRESULT (WINAPI *fn_PutWI)(DWORD, LONG, RtwqAsyncResult_ *);
    typedef HRESULT (WINAPI *fn_SchedWI)(RtwqAsyncResult_ *, LONGLONG, ULONGLONG *);
    typedef HRESULT (WINAPI *fn_PutWaitWI)(HANDLE, LONG, RtwqAsyncResult_ *, ULONGLONG *);

    fn_Startup pStartup = (fn_Startup)(void *)GetProcAddress(rtwq, "RtwqStartup");
    fn_Shutdown pShutdown = (fn_Shutdown)(void *)GetProcAddress(rtwq, "RtwqShutdown");
    fn_AllocSerial pAllocSerial = (fn_AllocSerial)(void *)GetProcAddress(rtwq, "RtwqAllocateSerialWorkQueue");
    fn_UnlockQ pUnlockQ = (fn_UnlockQ)(void *)GetProcAddress(rtwq, "RtwqUnlockWorkQueue");
    fn_CreateAR pCreateAR = (fn_CreateAR)(void *)GetProcAddress(rtwq, "RtwqCreateAsyncResult");
    fn_PutWI pPutWI = (fn_PutWI)(void *)GetProcAddress(rtwq, "RtwqPutWorkItem");
    fn_SchedWI pSchedWI = (fn_SchedWI)(void *)GetProcAddress(rtwq, "RtwqScheduleWorkItem");
    fn_PutWaitWI pPutWaitWI = (fn_PutWaitWI)(void *)GetProcAddress(rtwq, "RtwqPutWaitingWorkItem");

    CHECK(pStartup && pShutdown && pAllocSerial && pUnlockQ && pCreateAR && pPutWI && pSchedWI && pPutWaitWI,
          "rtworkq exports resolved");
    if (!pStartup || !pShutdown || !pAllocSerial || !pUnlockQ || !pCreateAR || !pPutWI || !pSchedWI || !pPutWaitWI) {
        FreeLibrary(rtwq);
        return;
    }
    CHECK(pStartup() == S_OK, "RtwqStartup");

    /* SerialStepCallback pool: 80 serial items (> cap 64) */
    DWORD sq = 0;
    CHECK(pAllocSerial(1 /* MULTITHREADED */, &sq) == S_OK && sq != 0, "RtwqAllocateSerialWorkQueue");
    volatile LONG hits = 0;
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    RtwqAsyncCallback_ cb = { &g_rcb_vtbl, 1, &hits, 80, done };
    for (int i = 0; i < 80; i++) {
        RtwqAsyncResult_ *ar = NULL;
        CHECK(pCreateAR(NULL, &cb, NULL, &ar) == S_OK && ar != NULL, "RtwqCreateAsyncResult serial %d", i);
        if (ar) {
            CHECK(pPutWI(sq, 0, ar) == S_OK, "RtwqPutWorkItem serial %d", i);
            ((IUnknown *)ar)->lpVtbl->Release((IUnknown *)ar);
        }
    }
    CHECK(WaitForSingleObject(done, 10000) == WAIT_OBJECT_0 && hits == 80,
          "rtworkq 80 serial items done (hits=%ld)", (long)hits);
    pUnlockQ(sq);

    /* TimedItem pool: 40 scheduled timers + 40 waiting items (> cap 64) */
    hits = 0;
    ResetEvent(done);
    cb.target = 80;
    HANDLE wev = CreateEventW(NULL, TRUE, TRUE, NULL);
    for (int i = 0; i < 40; i++) {
        RtwqAsyncResult_ *ar = NULL;
        ULONGLONG k = 0;
        if (pCreateAR(NULL, &cb, NULL, &ar) == S_OK && ar) {
            CHECK(pSchedWI(ar, -1, &k) == S_OK, "RtwqScheduleWorkItem %d", i);
            ((IUnknown *)ar)->lpVtbl->Release((IUnknown *)ar);
        }
        ar = NULL;
        if (pCreateAR(NULL, &cb, NULL, &ar) == S_OK && ar) {
            CHECK(pPutWaitWI(wev, 0, ar, &k) == S_OK, "RtwqPutWaitingWorkItem %d", i);
            ((IUnknown *)ar)->lpVtbl->Release((IUnknown *)ar);
        }
    }
    CHECK(WaitForSingleObject(done, 10000) == WAIT_OBJECT_0 && hits == 80,
          "rtworkq 80 timed/waiting items done (hits=%ld)", (long)hits);
    CloseHandle(wev);
    CloseHandle(done);
    CHECK(pShutdown() == S_OK, "RtwqShutdown");
    FreeLibrary(rtwq);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "ntdll handle");

    test_threadpool_stale_pool();
    test_orpc_perf();
    test_afd_retire_pool();
    if (ntdll) test_file_retire_pool(ntdll);
    if (ntdll) test_token_nls_console_net_midi(ntdll);
    test_rtworkq_pools();

    if (g_fails) {
        fprintf(stderr, "TEST_H70_P2_PERF2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H70_P2_PERF2_1440 OK\n");
    return 0;
}
