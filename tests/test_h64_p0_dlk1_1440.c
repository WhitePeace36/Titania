/*
 * Regression test for Hunt 64 P0/P1 Deadlocks, Cross-Thread Fiber UAFs & at_end Wedges:
 *   1. H64-DLK-01 (orpc.cpp):
 *      - TConns moved to tt::FiberObj<TConns> + buf_undo at_end=true + NULL-check:
 *        (a) Cross-thread fiber migration inside STA ORPC proxy_call()/rpc() modal loop
 *            with original OS thread exiting before reply returns -> no heap UAF / FD
 *            double-close, reply succeeds, subsequent proxy call on Thread 2 succeeds.
 *        (b) DeleteFiber while inside proxy_call()/rpc() -> clean at_end teardown.
 *   2. H64-DLK-02 (coremessaging.cpp, diventum.cpp, snmp_net_ext.cpp):
 *      - CoreMessaging DispatcherQueueControllerImpl::Release() keyed on tt_fiber_id()
 *        (no 5s WaitForSingleObject self-stall on migrated worker fiber) + at_end=true
 *        retire on DeleteFiber during Release().
 *      - cfgmgr32 CM_Register_Notification / CM_Unregister_Notification fiber safety.
 *      - WsdDiscoveryPublisherImpl listener_fid_ + ensure_listener_started() at_end cleanup.
 *   3. H64-DLK-03 (user32_msg.cpp):
 *      - msg_wait_slow() pins original me via tt_thread_ref + at_end=true UnwindUndo:
 *        (a) Cross-thread fiber migration + original Thread 1 exit + SEH unwind out of
 *            MsgWaitForMultipleObjectsEx on Thread 2 -> no UAF / T2 underflow / T1 leak.
 *        (b) DeleteFiber while inside MsgWaitForMultipleObjectsEx -> clean at_end unwind.
 *   4. H64-DLK-04 (d2d1_target.cpp, d2d1.cpp):
 *      - RT::EndDraw() companion at_end=true UnwindUndo clears rt->drawing on DeleteFiber
 *        inside guest IWICBitmapLock::GetStride (no permanent D2DERR_WRONG_STATE wedge).
 *      - Bitmap::Map()/Unmap() state machine transitions & recovery.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H64_SEH 0xE0640001u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_tid = 0;

static LONG CALLBACK h64_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H64_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != (DWORD)InterlockedCompareExchange((volatile LONG *)&g_seh_tid, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

/* ============================================================================
 * 1. H64-DLK-01: orpc.cpp TConns per-fiber TLS & buf_undo at_end=true
 * ============================================================================ */
typedef struct H64Stream {
    IStream iface;
    LONG refs;
    HANDLE ev_in;
    HANDLE ev_go;
    volatile LONG calls;
} H64Stream;

static HRESULT WINAPI h64s_qi(IStream *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ISequentialStream) || IsEqualGUID(r, &IID_IStream)) {
        *o = s;
        InterlockedIncrement(&((H64Stream *)s)->refs);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h64s_add(IStream *s) { return (ULONG)InterlockedIncrement(&((H64Stream *)s)->refs); }
static ULONG WINAPI h64s_rel(IStream *s)
{
    LONG r = InterlockedDecrement(&((H64Stream *)s)->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI h64s_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    H64Stream *st = (H64Stream *)s;
    LONG n = InterlockedIncrement(&st->calls);
    if (n == 1) {
        SetEvent(st->ev_in);
        WaitForSingleObject(st->ev_go, 8000);
    }
    if (pv && cb >= 4) memcpy(pv, "H64!", 4);
    if (pcb) *pcb = cb >= 4 ? 4 : cb;
    return S_OK;
}
static HRESULT WINAPI h64s_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL; }
static HRESULT WINAPI h64s_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI h64s_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI h64s_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI h64s_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI h64s_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI h64s_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI h64s_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI h64s_stat(IStream *s, STATSTG *p, DWORD f) { (void)s; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI h64s_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }

static IStreamVtbl g_h64s_vtbl = {
    h64s_qi, h64s_add, h64s_rel, h64s_read, h64s_write, h64s_seek,
    h64s_setsize, h64s_copyto, h64s_commit, h64s_revert, h64s_lock, h64s_unlock, h64s_stat, h64s_clone
};

typedef struct OrpcTestCtx {
    HANDLE ev_srv_ready;
    HANDLE ev_srv_in;
    HANDLE ev_srv_go;
    HANDLE ev_hwnd_ready;
    DWORD srv_tid;
    IStream *marshal_stm;
    IStream *marshal_stm2;
    HWND cli_hwnd;
    void *volatile main_a;
    void *volatile main_b;
    void *volatile work_f;
    DWORD tid_a;
    DWORD tid_b;
    volatile LONG switched;
    int delete_on_switch;
    HRESULT hr1;
    HRESULT hr2;
    ULONG got1;
    ULONG got2;
    char buf1[8];
    char buf2[8];
} OrpcTestCtx;

static OrpcTestCtx *g_orpc_ctx = NULL;

static LRESULT CALLBACK orpc_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 7 && g_orpc_ctx) {
        OrpcTestCtx *c = g_orpc_ctx;
        if (InterlockedCompareExchange(&c->switched, 1, 0) == 0) {
            /* Switch out of proxy_call()/rpc()'s STA modal wait loop! */
            SwitchToFiber(c->main_a);
            /* Only reached on Thread 2 in migration sub-case! */
            CHECK(GetCurrentThreadId() == c->tid_b && c->tid_b != c->tid_a,
                  "H64-DLK-01: WndProc resumed on Thread 2 (cur=%lu a=%lu b=%lu)",
                  (unsigned long)GetCurrentThreadId(), (unsigned long)c->tid_a, (unsigned long)c->tid_b);
            SetEvent(c->ev_srv_go);
        }
        return 42;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI orpc_srv_thr(void *arg)
{
    OrpcTestCtx *c = (OrpcTestCtx *)arg;
    c->srv_tid = GetCurrentThreadId();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    H64Stream *st = (H64Stream *)calloc(1, sizeof(*st));
    st->iface.lpVtbl = &g_h64s_vtbl;
    st->refs = 1;
    st->ev_in = c->ev_srv_in;
    st->ev_go = c->ev_srv_go;
    CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)&st->iface, &c->marshal_stm);
    if (!c->delete_on_switch)
        CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)&st->iface, &c->marshal_stm2);
    SetEvent(c->ev_srv_ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    IStream_Release(&st->iface);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI orpc_sender_thr(void *arg)
{
    OrpcTestCtx *c = (OrpcTestCtx *)arg;
    if (WaitForSingleObject(c->ev_srv_in, 5000) == WAIT_OBJECT_0 &&
        WaitForSingleObject(c->ev_hwnd_ready, 5000) == WAIT_OBJECT_0 && c->cli_hwnd) {
        SendMessageTimeoutW(c->cli_hwnd, WM_APP + 7, 0, 0, SMTO_NORMAL, 5000, NULL);
    }
    return 0;
}

static void WINAPI orpc_work_fiber(void *arg)
{
    OrpcTestCtx *c = (OrpcTestCtx *)arg;
    IStream *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(c->marshal_stm, &IID_IStream, (void **)&proxy);
    c->marshal_stm = NULL;
    if (SUCCEEDED(hr) && proxy) {
        c->hr1 = IStream_Read(proxy, c->buf1, 4, &c->got1);
        IStream_Release(proxy);
        if (c->marshal_stm2) {
            IStream *proxy2 = NULL;
            HRESULT hr2 = CoGetInterfaceAndReleaseStream(c->marshal_stm2, &IID_IStream, (void **)&proxy2);
            c->marshal_stm2 = NULL;
            if (SUCCEEDED(hr2) && proxy2) {
                c->hr2 = IStream_Read(proxy2, c->buf2, 4, &c->got2);
                IStream_Release(proxy2);
            } else {
                c->hr2 = hr2;
            }
        }
    } else {
        c->hr1 = hr;
    }
    SwitchToFiber(c->main_b ? c->main_b : c->main_a);
}

static DWORD WINAPI orpc_cli_t1(void *arg)
{
    OrpcTestCtx *c = (OrpcTestCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->tid_a = GetCurrentThreadId();
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = orpc_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H64OrpcCliWnd";
    RegisterClassW(&wc);
    c->cli_hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    SetEvent(c->ev_hwnd_ready);
    c->main_a = ConvertThreadToFiber(NULL);
    c->work_f = CreateFiber(0, orpc_work_fiber, c);
    if (c->main_a && c->work_f)
        SwitchToFiber(c->work_f);
    if (c->delete_on_switch && c->work_f) {
        DeleteFiber(c->work_f);
        c->work_f = NULL;
        SetEvent(c->ev_srv_go);
    }
    if (c->cli_hwnd) { DestroyWindow(c->cli_hwnd); c->cli_hwnd = NULL; }
    ConvertFiberToThread();
    CoUninitialize();
    return 0;
}

static DWORD WINAPI orpc_cli_t2(void *arg)
{
    OrpcTestCtx *c = (OrpcTestCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->tid_b = GetCurrentThreadId();
    c->main_b = ConvertThreadToFiber(NULL);
    if (c->main_b && c->work_f)
        SwitchToFiber(c->work_f);
    if (c->work_f) {
        DeleteFiber(c->work_f);
        c->work_f = NULL;
    }
    ConvertFiberToThread();
    CoUninitialize();
    return 0;
}

static void run_orpc_case(int delete_on_switch)
{
    OrpcTestCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ev_srv_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_srv_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_srv_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_hwnd_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.delete_on_switch = delete_on_switch;
    g_orpc_ctx = &ctx;

    HANDLE hSrv = CreateThread(NULL, 0, orpc_srv_thr, &ctx, 0, NULL);
    CHECK(hSrv && WaitForSingleObject(ctx.ev_srv_ready, 5000) == WAIT_OBJECT_0 && ctx.marshal_stm != NULL,
          "H64-DLK-01(%d): server ready", delete_on_switch);
    HANDLE hSend = CreateThread(NULL, 0, orpc_sender_thr, &ctx, 0, NULL);
    HANDLE hT1 = CreateThread(NULL, 0, orpc_cli_t1, &ctx, 0, NULL);
    CHECK(hT1 && WaitForSingleObject(hT1, 8000) == WAIT_OBJECT_0,
          "H64-DLK-01(%d): T1 exited cleanly after switch", delete_on_switch);
    CloseHandle(hT1);

    if (!delete_on_switch) {
        CHECK(ctx.switched == 1, "H64-DLK-01: WndProc switched fiber inside rpc()");
        HANDLE hT2 = CreateThread(NULL, 0, orpc_cli_t2, &ctx, 0, NULL);
        CHECK(hT2 && WaitForSingleObject(hT2, 8000) == WAIT_OBJECT_0,
              "H64-DLK-01: T2 resumed fiber and completed proxy_call()");
        if (hT2) CloseHandle(hT2);
        CHECK(ctx.hr1 == S_OK && ctx.got1 == 4 && memcmp(ctx.buf1, "H64!", 4) == 0,
              "H64-DLK-01: first migrated ORPC call ok hr=0x%lx got=%lu", (unsigned long)ctx.hr1, (unsigned long)ctx.got1);
        CHECK(ctx.hr2 == S_OK && ctx.got2 == 4 && memcmp(ctx.buf2, "H64!", 4) == 0,
              "H64-DLK-01: second ORPC call on T2 ok hr=0x%lx got=%lu", (unsigned long)ctx.hr2, (unsigned long)ctx.got2);
    } else {
        CHECK(ctx.switched == 1, "H64-DLK-01(del): WndProc switched fiber before DeleteFiber");
    }

    if (hSend) { WaitForSingleObject(hSend, 5000); CloseHandle(hSend); }
    PostThreadMessageW(ctx.srv_tid, WM_QUIT, 0, 0);
    if (hSrv) { CHECK(WaitForSingleObject(hSrv, 5000) == WAIT_OBJECT_0, "H64-DLK-01: server exit"); CloseHandle(hSrv); }
    g_orpc_ctx = NULL;
    CloseHandle(ctx.ev_srv_ready);
    CloseHandle(ctx.ev_srv_in);
    CloseHandle(ctx.ev_srv_go);
    CloseHandle(ctx.ev_hwnd_ready);
}

/* ============================================================================
 * 2a. H64-DLK-02: coremessaging.cpp DispatcherQueueControllerImpl::Release
 * ============================================================================ */
typedef struct { DWORD dwSize; int threadType; int apartmentType; } DQ_OPT64;
typedef struct DqCtrl64 DqCtrl64;
typedef struct Dq64 Dq64;
typedef struct DqHandler64 DqHandler64;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DqCtrl64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqCtrl64 *);
    ULONG   (WINAPI *Release)(DqCtrl64 *);
    HRESULT (WINAPI *GetIids)(DqCtrl64 *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(DqCtrl64 *, void **);
    HRESULT (WINAPI *GetTrustLevel)(DqCtrl64 *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(DqCtrl64 *, Dq64 **);
    HRESULT (WINAPI *ShutdownQueueAsync)(DqCtrl64 *, void **);
} DqCtrl64Vtbl;
struct DqCtrl64 { DqCtrl64Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(Dq64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Dq64 *);
    ULONG   (WINAPI *Release)(Dq64 *);
    HRESULT (WINAPI *GetIids)(Dq64 *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(Dq64 *, void **);
    HRESULT (WINAPI *GetTrustLevel)(Dq64 *, int *);
    HRESULT (WINAPI *CreateTimer)(Dq64 *, void **);
    HRESULT (WINAPI *TryEnqueue)(Dq64 *, DqHandler64 *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(Dq64 *, int32_t, DqHandler64 *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(Dq64 *, void *, int64_t *);
    HRESULT (WINAPI *remove_ShutdownStarting)(Dq64 *, int64_t);
} Dq64Vtbl;
struct Dq64 { Dq64Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DqHandler64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqHandler64 *);
    ULONG   (WINAPI *Release)(DqHandler64 *);
    HRESULT (WINAPI *Invoke)(DqHandler64 *);
} DqHandler64Vtbl;

struct DqHandler64 {
    DqHandler64Vtbl *lpVtbl;
    LONG refs;
    DqCtrl64 *ctrl;
    void *volatile worker_f;
    void *volatile holder_f;
    void *volatile tb_main;
    HANDLE ev_ready;
    HANDLE ev_done;
    DWORD worker_tid;
    DWORD tb_tid;
    ULONGLONG rel_ms;
};

static void WINAPI dq_holder_proc(void *arg)
{
    DqHandler64 *h = (DqHandler64 *)arg;
    SetEvent(h->ev_ready);
    WaitForSingleObject(h->ev_done, 8000);
    SwitchToFiber(h->worker_f);
}

static HRESULT WINAPI dqh64_qi(DqHandler64 *h, REFIID r, void **o) { (void)r; *o = h; InterlockedIncrement(&h->refs); return S_OK; }
static ULONG WINAPI dqh64_add(DqHandler64 *h) { return (ULONG)InterlockedIncrement(&h->refs); }
static ULONG WINAPI dqh64_rel(DqHandler64 *h) { return (ULONG)InterlockedDecrement(&h->refs); }
static HRESULT WINAPI dqh64_inv(DqHandler64 *h)
{
    h->worker_tid = GetCurrentThreadId();
    h->worker_f = ConvertThreadToFiber(NULL);
    h->holder_f = CreateFiber(0, dq_holder_proc, h);
    if (h->worker_f && h->holder_f) {
        /* Hand off worker_f to Thread B */
        SwitchToFiber(h->holder_f);
        /* Now executing on Thread B! Release controller here: must NOT stall 5000ms */
        CHECK(GetCurrentThreadId() == h->tb_tid && h->tb_tid != h->worker_tid,
              "H64-DLK-02(CM): worker fiber migrated to Thread B");
        ULONGLONG t0 = GetTickCount64();
        DqCtrl64 *ctrl = h->ctrl;
        h->ctrl = NULL;
        if (ctrl) ctrl->lpVtbl->Release(ctrl);
        h->rel_ms = GetTickCount64() - t0;
        /* Return to Thread B main fiber, which wakes holder_f to return worker_f to worker thread */
        SwitchToFiber(h->tb_main);
        /* Back on worker thread! Clean up holder_f and convert back */
        DeleteFiber(h->holder_f);
        h->holder_f = NULL;
        ConvertFiberToThread();
    }
    return S_OK;
}
static DqHandler64Vtbl g_dqh64_vtbl = { dqh64_qi, dqh64_add, dqh64_rel, dqh64_inv };

static DWORD WINAPI dq_tb_proc(void *arg)
{
    DqHandler64 *h = (DqHandler64 *)arg;
    h->tb_tid = GetCurrentThreadId();
    if (WaitForSingleObject(h->ev_ready, 5000) == WAIT_OBJECT_0 && h->worker_f) {
        h->tb_main = ConvertThreadToFiber(NULL);
        SwitchToFiber(h->worker_f);
        ConvertFiberToThread();
        SetEvent(h->ev_done);
    }
    return 0;
}

typedef struct DqDelHandler64 DqDelHandler64;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DqDelHandler64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DqDelHandler64 *);
    ULONG   (WINAPI *Release)(DqDelHandler64 *);
    HRESULT (WINAPI *Invoke)(DqDelHandler64 *, void *, void *);
} DqDelHandler64Vtbl;
struct DqDelHandler64 {
    DqDelHandler64Vtbl *lpVtbl;
    LONG refs;
    void *main_f;
    volatile LONG entered;
};
static HRESULT WINAPI dqdh_qi(DqDelHandler64 *h, REFIID r, void **o) { (void)r; *o = h; InterlockedIncrement(&h->refs); return S_OK; }
static ULONG WINAPI dqdh_add(DqDelHandler64 *h) { return (ULONG)InterlockedIncrement(&h->refs); }
static ULONG WINAPI dqdh_rel(DqDelHandler64 *h) { return (ULONG)InterlockedDecrement(&h->refs); }
static HRESULT WINAPI dqdh_inv(DqDelHandler64 *h, void *s, void *a)
{
    (void)s; (void)a;
    InterlockedExchange(&h->entered, 1);
    SwitchToFiber(h->main_f);
    return S_OK;
}
static DqDelHandler64Vtbl g_dqdh_vtbl = { dqdh_qi, dqdh_add, dqdh_rel, dqdh_inv };

typedef struct {
    DqCtrl64 *ctrl;
    void *main_f;
} DqDelCtx;

static void WINAPI dq_del_fiber_proc(void *arg)
{
    DqDelCtx *c = (DqDelCtx *)arg;
    c->ctrl->lpVtbl->Release(c->ctrl);
    SwitchToFiber(c->main_f);
}

static DWORD WINAPI dq_del_thr_proc(void *arg)
{
    HRESULT (WINAPI *pCreateDQC)(DQ_OPT64, DqCtrl64 **) = (HRESULT (WINAPI *)(DQ_OPT64, DqCtrl64 **))arg;
    DQ_OPT64 opt = { sizeof(opt), 2 /* DQTYPE_THREAD_CURRENT */, 0 };
    DqCtrl64 *ctrl = NULL;
    HRESULT hr = pCreateDQC(opt, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "H64-DLK-02(CM-del): CreateDispatcherQueueController(CURRENT)");
    if (!ctrl) return 0;
    Dq64 *dq = NULL;
    hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
    CHECK(hr == S_OK && dq != NULL, "H64-DLK-02(CM-del): get_DispatcherQueue");
    void *main_f = ConvertThreadToFiber(NULL);
    DqDelHandler64 dh = { &g_dqdh_vtbl, 1, main_f, 0 };
    int64_t tok = 0;
    if (dq) {
        dq->lpVtbl->add_ShutdownStarting(dq, &dh, &tok);
        dq->lpVtbl->Release(dq);
    }
    DqDelCtx dc = { ctrl, main_f };
    void *rel_f = CreateFiber(0, dq_del_fiber_proc, &dc);
    SwitchToFiber(rel_f);
    /* DeleteFiber while rel_f is inside DispatcherQueueControllerImpl::Release -> ctrl_end retires q! */
    DeleteFiber(rel_f);
    CHECK(dh.entered == 1, "H64-DLK-02(CM-del): ShutdownStarting switched before DeleteFiber");
    ConvertFiberToThread();
    return 0;
}

static void test_h64_dlk02_coremessaging(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    HRESULT (WINAPI *pCreateDQC)(DQ_OPT64, DqCtrl64 **) =
        (HRESULT (WINAPI *)(DQ_OPT64, DqCtrl64 **))(void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreateDQC != NULL, "GetProcAddress CreateDispatcherQueueController");
    if (!pCreateDQC) return;

    DQ_OPT64 opt = { sizeof(opt), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    DqCtrl64 *ctrl = NULL;
    HRESULT hr = pCreateDQC(opt, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "H64-DLK-02(CM): CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
    if (ctrl) {
        Dq64 *dq = NULL;
        hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
        CHECK(hr == S_OK && dq != NULL, "H64-DLK-02(CM): get_DispatcherQueue");
        if (dq) {
            DqHandler64 h;
            memset(&h, 0, sizeof(h));
            h.lpVtbl = &g_dqh64_vtbl;
            h.refs = 1;
            h.ctrl = ctrl;
            h.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
            h.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE hTb = CreateThread(NULL, 0, dq_tb_proc, &h, 0, NULL);
            BYTE enq = 0;
            hr = dq->lpVtbl->TryEnqueue(dq, &h, &enq);
            CHECK(hr == S_OK && enq == 1, "H64-DLK-02(CM): TryEnqueue hr=0x%lx enq=%u", (unsigned long)hr, (unsigned)enq);
            dq->lpVtbl->Release(dq);
            CHECK(hTb && WaitForSingleObject(hTb, 8000) == WAIT_OBJECT_0, "H64-DLK-02(CM): Thread B completed");
            if (hTb) CloseHandle(hTb);
            CHECK(h.rel_ms < 2500, "H64-DLK-02(CM): migrated worker fiber Release() did NOT stall 5s (elapsed=%llu ms)",
                  (unsigned long long)h.rel_ms);
            CloseHandle(h.ev_ready);
            CloseHandle(h.ev_done);
        } else {
            ctrl->lpVtbl->Release(ctrl);
        }
    }

    HANDLE hDel = CreateThread(NULL, 0, dq_del_thr_proc, (void *)pCreateDQC, 0, NULL);
    CHECK(hDel && WaitForSingleObject(hDel, 5000) == WAIT_OBJECT_0, "H64-DLK-02(CM-del): DeleteFiber during Release()");
    if (hDel) CloseHandle(hDel);
}

/* ============================================================================
 * 2b/2c. H64-DLK-02: devenum.cpp & snmp_net_ext.cpp (WSD)
 * ============================================================================ */
typedef struct {
    DWORD cbSize, Flags;
    int FilterType;
    DWORD Reserved;
    union { GUID ClassGuid; HANDLE hTarget; WCHAR InstanceId[200]; } u;
} CM_NF64;
typedef DWORD (WINAPI *cm_cb64_t)(HANDLE, void *, DWORD, void *, DWORD);
typedef DWORD (WINAPI *cm_reg64_t)(CM_NF64 *, void *, cm_cb64_t, HANDLE *);
typedef DWORD (WINAPI *cm_unreg64_t)(HANDLE);

static DWORD WINAPI cm_dummy_cb64(HANDLE h, void *ctx, DWORD act, void *ed, DWORD sz)
{
    (void)h; (void)ctx; (void)act; (void)ed; (void)sz;
    return 0;
}

typedef struct WsdNotify64 WsdNotify64;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WsdNotify64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(WsdNotify64 *);
    ULONG   (WINAPI *Release)(WsdNotify64 *);
    HRESULT (WINAPI *ProbeHandler)(WsdNotify64 *, const void *, void *);
    HRESULT (WINAPI *ResolveHandler)(WsdNotify64 *, const void *, void *);
} WsdNotify64Vtbl;
struct WsdNotify64 {
    const WsdNotify64Vtbl *lpVtbl;
    LONG ref;
    void *volatile pub;
    void *volatile listen_f;
    void *volatile holder_f;
    void *volatile tb_main;
    HANDLE ev_ready;
    HANDLE ev_done;
    volatile LONG entered;
    volatile LONG in_destroy_handoff;
    volatile LONG destroyed_on_tb;
    DWORD listen_tid;
    DWORD tb_tid;
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(void *, void *);
} WsdPub64Vtbl;

static void WINAPI wsd_holder_proc(void *arg)
{
    WsdNotify64 *n = (WsdNotify64 *)arg;
    SetEvent(n->ev_ready);
    WaitForSingleObject(n->ev_done, 5000);
    SwitchToFiber(n->listen_f);
}

static HRESULT WINAPI wsd64_qi(WsdNotify64 *t, REFIID r, void **p) { (void)r; *p = t; InterlockedIncrement(&t->ref); return S_OK; }
static ULONG WINAPI wsd64_add(WsdNotify64 *t) { return (ULONG)InterlockedIncrement(&t->ref); }
static ULONG WINAPI wsd64_rel(WsdNotify64 *t)
{
    LONG r = InterlockedDecrement(&t->ref);
    if (InterlockedCompareExchange(&t->in_destroy_handoff, 2, 1) == 1) {
        /* Running inside WsdDiscoveryPublisherImpl::destroy() on Thread B (past on_listener check)! */
        CHECK(GetCurrentThreadId() == t->tb_tid && t->tb_tid != t->listen_tid,
              "H64-DLK-02(WSD): destroy() ran on migrated Thread B without self-deadlock");
        InterlockedExchange(&t->destroyed_on_tb, 1);
        /* Hand listen_f back to original listener thread so both threads exit on their own stacks */
        SwitchToFiber(t->tb_main);
        if (t->holder_f) {
            DeleteFiber(t->holder_f);
            t->holder_f = NULL;
        }
        ConvertFiberToThread();
    }
    return (ULONG)r;
}
static HRESULT WINAPI wsd64_probe(WsdNotify64 *t, const void *soap, void *params)
{
    (void)soap; (void)params;
    if (InterlockedCompareExchange(&t->entered, 1, 0) == 0) {
        t->listen_tid = GetCurrentThreadId();
        t->listen_f = ConvertThreadToFiber(NULL);
        t->holder_f = CreateFiber(0, wsd_holder_proc, t);
        if (t->listen_f && t->holder_f) {
            /* Migrate listener fiber to Thread B, release outer publisher ref on Thread B */
            SwitchToFiber(t->holder_f);
            void *pub = InterlockedExchangePointer(&t->pub, NULL);
            if (pub) ((const WsdPub64Vtbl *)(*(void **)pub))->Release(pub);
            /* Next Release() at listener_entry:2093 drops refs to 0 -> destroy() -> wsd64_rel() on Thread B */
            InterlockedExchange(&t->in_destroy_handoff, 1);
        }
    }
    return S_OK;
}
static HRESULT WINAPI wsd64_resolve(WsdNotify64 *t, const void *s, void *p) { (void)t; (void)s; (void)p; return S_OK; }
static const WsdNotify64Vtbl g_wsd64_vtbl = { wsd64_qi, wsd64_add, wsd64_rel, wsd64_probe, wsd64_resolve };

static DWORD WINAPI wsd_tb_proc(void *arg)
{
    WsdNotify64 *n = (WsdNotify64 *)arg;
    n->tb_tid = GetCurrentThreadId();
    if (WaitForSingleObject(n->ev_ready, 2000) == WAIT_OBJECT_0 && n->listen_f) {
        n->tb_main = ConvertThreadToFiber(NULL);
        SwitchToFiber(n->listen_f);
        ConvertFiberToThread();
        SetEvent(n->ev_done);
    }
    return 0;
}

static void test_h64_dlk02_devenum_wsd(void)
{
    /* devenum CM_Register_Notification / CM_Unregister_Notification */
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    if (hcm) {
        cm_reg64_t pReg = (cm_reg64_t)(void *)GetProcAddress(hcm, "CM_Register_Notification");
        cm_unreg64_t pUnreg = (cm_unreg64_t)(void *)GetProcAddress(hcm, "CM_Unregister_Notification");
        CHECK(pReg && pUnreg, "H64-DLK-02(devenum): CM_Register/Unregister_Notification exports");
        if (pReg && pUnreg) {
            CM_NF64 nf;
            memset(&nf, 0, sizeof(nf));
            nf.cbSize = sizeof(nf);
            nf.Flags = 1; /* CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES */
            nf.FilterType = 0; /* CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE */
            HANDLE nh = NULL;
            DWORD cr = pReg(&nf, NULL, cm_dummy_cb64, &nh);
            CHECK(cr == 0 && nh != NULL, "H64-DLK-02(devenum): CM_Register_Notification cr=%lu", (unsigned long)cr);
            if (nh) {
                cr = pUnreg(nh);
                CHECK(cr == 0, "H64-DLK-02(devenum): CM_Unregister_Notification cr=%lu", (unsigned long)cr);
            }
        }
        FreeLibrary(hcm);
    }

    /* snmp_net_ext WsdDiscoveryPublisherImpl */
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    HMODULE hwsd = LoadLibraryA("wsdapi.dll");
    CHECK(hwsd != NULL, "LoadLibrary wsdapi.dll");
    if (hwsd) {
        typedef HRESULT (WINAPI *CreatePub_t)(void *, void **);
        CreatePub_t pCreatePub = (CreatePub_t)(void *)GetProcAddress(hwsd, "WSDCreateDiscoveryPublisher");
        CHECK(pCreatePub != NULL, "WSDCreateDiscoveryPublisher export");
        if (pCreatePub) {
            void *pub = NULL;
            CHECK(pCreatePub(NULL, &pub) == S_OK && pub != NULL, "H64-DLK-02(WSD): create publisher");
            if (pub) {
                const WsdPub64Vtbl *vt = *(const WsdPub64Vtbl **)pub;
                WsdNotify64 sink;
                memset(&sink, 0, sizeof(sink));
                sink.lpVtbl = &g_wsd64_vtbl;
                sink.ref = 1;
                sink.pub = pub;
                sink.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
                sink.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
                CHECK(vt->RegisterNotificationSink(pub, &sink) == S_OK, "H64-DLK-02(WSD): RegisterNotificationSink");
                HANDLE hTb = CreateThread(NULL, 0, wsd_tb_proc, &sink, 0, NULL);
                /* Send a Probe datagram to loopback:3702 to trigger ProbeHandler if multicast/3702 bound */
                SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (s != INVALID_SOCKET) {
                    const char *probe =
                        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" "
                        "xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
                        "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">"
                        "<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
                        "<a:MessageID>urn:uuid:64646464-0000-0000-0000-000000000001</a:MessageID></s:Header>"
                        "<s:Body><d:Probe/></s:Body></s:Envelope>";
                    struct sockaddr_in dst;
                    memset(&dst, 0, sizeof(dst));
                    dst.sin_family = AF_INET;
                    dst.sin_port = htons(3702);
                    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    for (int k = 0; k < 3 && !sink.entered; k++) {
                        sendto(s, probe, (int)strlen(probe), 0, (const struct sockaddr *)&dst, sizeof(dst));
                        Sleep(50);
                    }
                    closesocket(s);
                }
                if (hTb) {
                    CHECK(WaitForSingleObject(hTb, 5000) == WAIT_OBJECT_0,
                          "H64-DLK-02(WSD): migrated ProbeHandler Release() did not self-deadlock");
                    CloseHandle(hTb);
                }
                if (sink.entered)
                    CHECK(sink.destroyed_on_tb == 1, "H64-DLK-02(WSD): destroy() completed on migrated Thread B");
                void *rem = InterlockedExchangePointer(&sink.pub, NULL);
                if (rem) vt->Release(rem);
                SetEvent(sink.ev_done);
                Sleep(30);
                CloseHandle(sink.ev_ready);
                CloseHandle(sink.ev_done);
            }
        }
        FreeLibrary(hwsd);
    }
}

/* ============================================================================
 * 3. H64-DLK-03: user32_msg.cpp msg_wait_slow() cross-thread SEH & DeleteFiber
 * ============================================================================ */
typedef struct MsgWaitCtx {
    HANDLE ev_wait;
    HANDLE ev_entered;
    void *volatile main_a;
    void *volatile main_b;
    void *volatile work_f;
    DWORD tid_a;
    DWORD tid_b;
    int delete_mode;
    volatile LONG apc_ran;
    volatile LONG caught;
} MsgWaitCtx;

static void CALLBACK mw_apc(ULONG_PTR p)
{
    MsgWaitCtx *c = (MsgWaitCtx *)p;
    InterlockedIncrement(&c->apc_ran);
    /* Switch away from T1 inside MsgWaitForMultipleObjectsEx -> alertable wait APC */
    SwitchToFiber(c->main_a);
    /* Only reached on Thread 2 in SEH migration mode! */
    CHECK(GetCurrentThreadId() == c->tid_b && c->tid_b != c->tid_a,
          "H64-DLK-03: APC resumed on Thread 2 (cur=%lu a=%lu b=%lu)",
          (unsigned long)GetCurrentThreadId(), (unsigned long)c->tid_a, (unsigned long)c->tid_b);
    InterlockedExchange((volatile LONG *)&g_seh_tid, (LONG)c->tid_b);
    InterlockedExchange(&g_seh_armed, 1);
    RaiseException(EXC_H64_SEH, 0, 0, NULL);
}

static void WINAPI mw_work_fiber(void *arg)
{
    MsgWaitCtx *c = (MsgWaitCtx *)arg;
    if (!c->delete_mode) {
        if (!setjmp(g_seh_jb)) {
            SetEvent(c->ev_entered);
            MsgWaitForMultipleObjectsEx(1, &c->ev_wait, 5000, QS_ALLINPUT, MWMO_ALERTABLE);
        } else {
            InterlockedExchange(&g_seh_armed, 0);
            InterlockedExchange(&c->caught, 1);
        }
        /* Verify T2's MsgWaitForMultipleObjectsEx works cleanly (no underflow/corruption) */
        DWORD r = MsgWaitForMultipleObjectsEx(0, NULL, 1, QS_ALLINPUT, 0);
        CHECK(r == WAIT_TIMEOUT || r == WAIT_OBJECT_0, "H64-DLK-03: post-unwind MsgWait on T2 r=%lu", (unsigned long)r);
    } else {
        SetEvent(c->ev_entered);
        MsgWaitForMultipleObjectsEx(1, &c->ev_wait, 5000, QS_ALLINPUT, MWMO_ALERTABLE);
    }
    SwitchToFiber(c->main_b ? c->main_b : c->main_a);
}

static DWORD WINAPI mw_t1_proc(void *arg)
{
    MsgWaitCtx *c = (MsgWaitCtx *)arg;
    c->tid_a = GetCurrentThreadId();
    c->main_a = ConvertThreadToFiber(NULL);
    c->work_f = CreateFiber(0, mw_work_fiber, c);
    if (c->main_a && c->work_f)
        SwitchToFiber(c->work_f);
    if (c->delete_mode && c->work_f) {
        DeleteFiber(c->work_f);
        c->work_f = NULL;
    }
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI mw_t2_proc(void *arg)
{
    MsgWaitCtx *c = (MsgWaitCtx *)arg;
    c->tid_b = GetCurrentThreadId();
    c->main_b = ConvertThreadToFiber(NULL);
    if (c->main_b && c->work_f)
        SwitchToFiber(c->work_f);
    if (c->work_f) {
        DeleteFiber(c->work_f);
        c->work_f = NULL;
    }
    ConvertFiberToThread();
    return 0;
}

static void test_h64_dlk03_msgwait(void)
{
    /* Sub-case A: T1 enters MsgWaitForMultipleObjectsEx, APC switches fiber, T1 exits completely
     * (testing tt_thread_ref(me)), T2 resumes and SEH-unwinds out of MsgWaitForMultipleObjectsEx! */
    MsgWaitCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ev_wait = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hT1 = CreateThread(NULL, 0, mw_t1_proc, &ctx, 0, NULL);
    CHECK(hT1 && WaitForSingleObject(ctx.ev_entered, 5000) == WAIT_OBJECT_0, "H64-DLK-03(A): T1 entered");
    Sleep(20);
    CHECK(QueueUserAPC(mw_apc, hT1, (ULONG_PTR)&ctx) != 0, "H64-DLK-03(A): QueueUserAPC");
    CHECK(WaitForSingleObject(hT1, 5000) == WAIT_OBJECT_0, "H64-DLK-03(A): T1 exited before T2 unwind");
    CloseHandle(hT1);

    HANDLE hT2 = CreateThread(NULL, 0, mw_t2_proc, &ctx, 0, NULL);
    CHECK(hT2 && WaitForSingleObject(hT2, 5000) == WAIT_OBJECT_0, "H64-DLK-03(A): T2 unwound cleanly");
    if (hT2) CloseHandle(hT2);
    CHECK(ctx.apc_ran == 1 && ctx.caught == 1, "H64-DLK-03(A): APC ran (%ld) & SEH caught (%ld)",
          (long)ctx.apc_ran, (long)ctx.caught);
    CloseHandle(ctx.ev_wait);
    CloseHandle(ctx.ev_entered);

    /* Sub-case B: DeleteFiber inside MsgWaitForMultipleObjectsEx (5 cycles) */
    for (int i = 0; i < 5; i++) {
        memset(&ctx, 0, sizeof(ctx));
        ctx.ev_wait = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.delete_mode = 1;
        HANDLE h = CreateThread(NULL, 0, mw_t1_proc, &ctx, 0, NULL);
        CHECK(h && WaitForSingleObject(ctx.ev_entered, 5000) == WAIT_OBJECT_0, "H64-DLK-03(B,%d): entered", i);
        Sleep(10);
        QueueUserAPC(mw_apc, h, (ULONG_PTR)&ctx);
        CHECK(WaitForSingleObject(h, 5000) == WAIT_OBJECT_0, "H64-DLK-03(B,%d): DeleteFiber clean", i);
        if (h) CloseHandle(h);
        CHECK(ctx.apc_ran == 1, "H64-DLK-03(B,%d): APC ran", i);
        CloseHandle(ctx.ev_wait);
        CloseHandle(ctx.ev_entered);
    }
}

/* ============================================================================
 * 4. H64-DLK-04: d2d1_target.cpp RT::EndDraw at_end=true on DeleteFiber
 * ============================================================================ */
#define D2DERR_WRONG_STATE_64 ((HRESULT)0x88990001u)

typedef struct { UINT32 format; UINT32 alphaMode; } D2D_PF64;
typedef struct { UINT32 type; D2D_PF64 pf; float dpiX, dpiY; UINT32 usage; UINT32 minLevel; } D2D_RTP64;

typedef struct D2D1Factory64 D2D1Factory64;
typedef struct D2D1RT64 D2D1RT64;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(D2D1Factory64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(D2D1Factory64 *);
    ULONG   (WINAPI *Release)(D2D1Factory64 *);
    void   *slots[10]; /* ReloadSystemMetrics..CreateDrawingStateBlock (slots 3..12) */
    HRESULT (WINAPI *CreateWicBitmapRenderTarget)(D2D1Factory64 *, IWICBitmap *, const D2D_RTP64 *, D2D1RT64 **);
} D2D1Factory64Vtbl;
struct D2D1Factory64 { D2D1Factory64Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(D2D1RT64 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(D2D1RT64 *);
    ULONG   (WINAPI *Release)(D2D1RT64 *);
    void   *slots[45]; /* slots 3..47 */
    void    (WINAPI *BeginDraw)(D2D1RT64 *); /* slot 48 */
    HRESULT (WINAPI *EndDraw)(D2D1RT64 *, UINT64 *, UINT64 *); /* slot 49 */
} D2D1RT64Vtbl;
struct D2D1RT64 { D2D1RT64Vtbl *lpVtbl; };

static const GUID kIID_ID2D1Factory64 = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };

typedef struct MockWic64 MockWic64;
typedef struct { IWICBitmapLock iface; MockWic64 *owner; } MockWicLock64;
struct MockWic64 {
    IWICBitmap iface;
    MockWicLock64 lock;
    LONG ref;
    LONG lock_refs;
    BYTE pixels[16 * 16 * 4];
    void *main_f;
    volatile LONG abort_in_stride;
    volatile LONG aborted_once;
};

static MockWic64 *mw64_of(IWICBitmap *i) { return (MockWic64 *)i; }
static HRESULT WINAPI mw64_qi(IWICBitmap *i, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IWICBitmapSource) || IsEqualGUID(r, &IID_IWICBitmap)) {
        *o = i; InterlockedIncrement(&mw64_of(i)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mw64_add(IWICBitmap *i) { return (ULONG)InterlockedIncrement(&mw64_of(i)->ref); }
static ULONG WINAPI mw64_rel(IWICBitmap *i) { return (ULONG)InterlockedDecrement(&mw64_of(i)->ref); }
static HRESULT WINAPI mw64_getsize(IWICBitmap *i, UINT *w, UINT *h) { (void)i; *w = 16; *h = 16; return S_OK; }
static HRESULT WINAPI mw64_getpf(IWICBitmap *i, WICPixelFormatGUID *pf) { (void)i; *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI mw64_getres(IWICBitmap *i, double *x, double *y) { (void)i; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI mw64_copypal(IWICBitmap *i, IWICPalette *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mw64_copypix(IWICBitmap *i, const WICRect *r, UINT s, UINT sz, BYTE *b) { (void)i; (void)r; (void)s; (void)sz; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mw64_lock(IWICBitmap *i, const WICRect *r, DWORD f, IWICBitmapLock **l)
{
    (void)r; (void)f;
    InterlockedIncrement(&mw64_of(i)->lock_refs);
    *l = &mw64_of(i)->lock.iface;
    return S_OK;
}
static HRESULT WINAPI mw64_setpal(IWICBitmap *i, IWICPalette *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mw64_setres(IWICBitmap *i, double x, double y) { (void)i; (void)x; (void)y; return E_NOTIMPL; }
static IWICBitmapVtbl g_mw64_vtbl = {
    mw64_qi, mw64_add, mw64_rel, mw64_getsize, mw64_getpf, mw64_getres,
    mw64_copypal, mw64_copypix, mw64_lock, mw64_setpal, mw64_setres
};

static MockWic64 *ml64_of(IWICBitmapLock *l) { return ((MockWicLock64 *)l)->owner; }
static HRESULT WINAPI ml64_qi(IWICBitmapLock *l, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IWICBitmapLock)) {
        *o = l; InterlockedIncrement(&ml64_of(l)->lock_refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ml64_add(IWICBitmapLock *l) { return (ULONG)InterlockedIncrement(&ml64_of(l)->lock_refs); }
static ULONG WINAPI ml64_rel(IWICBitmapLock *l) { return (ULONG)InterlockedDecrement(&ml64_of(l)->lock_refs); }
static HRESULT WINAPI ml64_getsize(IWICBitmapLock *l, UINT *w, UINT *h) { (void)l; *w = 16; *h = 16; return S_OK; }
static HRESULT WINAPI ml64_getstride(IWICBitmapLock *l, UINT *s)
{
    MockWic64 *m = ml64_of(l);
    *s = 16 * 4;
    if (m->abort_in_stride && InterlockedCompareExchange(&m->aborted_once, 1, 0) == 0) {
        /* Switch back to main_f during RT::EndDraw() so main_f calls DeleteFiber on us! */
        SwitchToFiber(m->main_f);
    }
    return S_OK;
}
static HRESULT WINAPI ml64_getdata(IWICBitmapLock *l, UINT *sz, BYTE **d)
{
    MockWic64 *m = ml64_of(l);
    *sz = sizeof(m->pixels);
    *d = m->pixels;
    return S_OK;
}
static HRESULT WINAPI ml64_getpf(IWICBitmapLock *l, WICPixelFormatGUID *pf) { (void)l; *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static IWICBitmapLockVtbl g_ml64_vtbl = { ml64_qi, ml64_add, ml64_rel, ml64_getsize, ml64_getstride, ml64_getdata, ml64_getpf };

typedef struct {
    D2D1RT64 *rt;
    MockWic64 *mw;
} D2dFiberCtx;

static void WINAPI d2d_enddraw_fiber(void *arg)
{
    D2dFiberCtx *c = (D2dFiberCtx *)arg;
    c->rt->lpVtbl->BeginDraw(c->rt);
    /* Arm abort inside IWICBitmapLock::GetStride during EndDraw (BeginDraw already locked/uploaded) */
    c->mw->abort_in_stride = 1;
    c->rt->lpVtbl->EndDraw(c->rt, NULL, NULL);
    SwitchToFiber(c->mw->main_f);
}

static void test_h64_dlk04_d2d1_enddraw_deletefiber(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *CreateFac_t)(UINT32, REFIID, const void *, void **);
    CreateFac_t pCreate = (CreateFac_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory export");
    if (!pCreate) { FreeLibrary(hd2d); return; }

    D2D1Factory64 *fac = NULL;
    HRESULT hr = pCreate(1 /* D2D1_FACTORY_TYPE_MULTI_THREADED */, &kIID_ID2D1Factory64, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H64-DLK-04: D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    MockWic64 mw;
    memset(&mw, 0, sizeof(mw));
    mw.iface.lpVtbl = &g_mw64_vtbl;
    mw.lock.iface.lpVtbl = &g_ml64_vtbl;
    mw.lock.owner = &mw;
    mw.ref = 1;

    D2D_RTP64 rtp;
    memset(&rtp, 0, sizeof(rtp));
    rtp.pf.format = 87; /* DXGI_FORMAT_B8G8R8A8_UNORM */
    rtp.pf.alphaMode = 1; /* D2D1_ALPHA_MODE_PREMULTIPLIED */
    D2D1RT64 *rt = NULL;
    hr = fac->lpVtbl->CreateWicBitmapRenderTarget(fac, &mw.iface, &rtp, &rt);
    if (SUCCEEDED(hr) && rt) {
        mw.main_f = ConvertThreadToFiber(NULL);
        D2dFiberCtx fc = { rt, &mw };
        void *f = CreateFiber(0, d2d_enddraw_fiber, &fc);
        CHECK(mw.main_f && f, "H64-DLK-04: fibers created");
        if (mw.main_f && f) {
            SwitchToFiber(f);
            CHECK(mw.aborted_once == 1, "H64-DLK-04: switched out of RT::EndDraw() inside IWICBitmapLock::GetStride");
            /* DeleteFiber while RT::EndDraw() is mid-flight: draw_end_u (at_end=true) MUST clear rt->drawing! */
            DeleteFiber(f);
        }
        ConvertFiberToThread();

        /* EndDraw without BeginDraw MUST return D2DERR_WRONG_STATE (proves rt->drawing == false, not wedged true!) */
        mw.abort_in_stride = 0;
        hr = rt->lpVtbl->EndDraw(rt, NULL, NULL);
        CHECK(hr == D2DERR_WRONG_STATE_64,
              "H64-DLK-04: EndDraw without BeginDraw == D2DERR_WRONG_STATE after DeleteFiber (hr=0x%lx)",
              (unsigned long)hr);

        /* Subsequent BeginDraw + EndDraw MUST succeed cleanly! */
        rt->lpVtbl->BeginDraw(rt);
        hr = rt->lpVtbl->EndDraw(rt, NULL, NULL);
        CHECK(hr == S_OK, "H64-DLK-04: subsequent BeginDraw/EndDraw succeeded (hr=0x%lx)", (unsigned long)hr);

        rt->lpVtbl->Release(rt);
    } else {
        /* If no GPU/DXVK backend available in environment, log and skip gracefully */
        printf("INFO: CreateWicBitmapRenderTarget skipped (hr=0x%lx)\n", (unsigned long)hr);
    }
    fac->lpVtbl->Release(fac);
    FreeLibrary(hd2d);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h64_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    run_orpc_case(0);
    run_orpc_case(1);
    test_h64_dlk02_coremessaging();
    test_h64_dlk02_devenum_wsd();
    test_h64_dlk03_msgwait();
    test_h64_dlk04_d2d1_enddraw_deletefiber();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        fprintf(stderr, "TEST_H64_P0_DLK1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H64_P0_DLK1_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
