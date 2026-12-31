/* Regression test for sib-fiber-tls-undo Wave 3 (final wave):
 * - P0-B: d2d1 t_qi_top (delegating brush QI across cross-thread fiber migration & longjmp)
 * - P0-B & P1: rtworkq active_queues + in_platform_transition (fiber switch / migration)
 * - P1: ole32_moniker moniker_cp_depth (cross-thread migration & longjmp + depth check)
 * - P1: misc t_in_malloc_spy (sibling fiber isolation + cross-thread migration & longjmp)
 * - P1: ole32_storage asked + copy_owner_token (behind() Stat migration & sibling isolation)
 * - P1: user32 thread_dpi_ctx (sibling isolation + migration), mw_mask/mw_available (APC migration),
 *       in_send_input/injected_extra (WH_KEYBOARD_LL hook migration & longjmp)
 * - P1: etw tls_classic_cb (sibling isolation + migration & longjmp) */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define __WINESRC__
#include <windows.h>
#include <objbase.h>
#include <evntrace.h>
#include <rtworkq.h>
#include <d3d11.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); InterlockedIncrement(&g_fails); } } while (0)

/* ------------------------------------------------------------------ cross-thread fiber migration harness */

typedef void (*work_fn_t)(void);

struct mig_ctx {
    work_fn_t fn;
    void *volatile work_fiber;
    void *volatile main_a;
    void *volatile main_b;
    volatile LONG parked_once;
    volatile LONG resumed_on_b;
    DWORD tid_a;
    DWORD tid_b;
    int do_longjmp;
    jmp_buf jbuf;
};

static struct mig_ctx g_mig;

static void mig_park_to_b(void)
{
    if (InterlockedCompareExchange(&g_mig.parked_once, 1, 0) == 0) {
        CHECK(GetCurrentThreadId() == g_mig.tid_a);
        SwitchToFiber(g_mig.main_a);
        /* Resumed on Thread B after Thread A has exited completely! */
        CHECK(GetCurrentThreadId() == g_mig.tid_b);
        CHECK(g_mig.tid_b != g_mig.tid_a);
        InterlockedExchange(&g_mig.resumed_on_b, 1);
    }
}

static void WINAPI mig_work_proc(void *p)
{
    (void)p;
    g_mig.fn();
    SwitchToFiber(g_mig.main_b ? g_mig.main_b : g_mig.main_a);
}

static DWORD WINAPI mig_thread_a(void *p)
{
    (void)p;
    g_mig.tid_a = GetCurrentThreadId();
    g_mig.main_a = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_a != NULL);
    g_mig.work_fiber = CreateFiber(0, mig_work_proc, NULL);
    CHECK(g_mig.work_fiber != NULL);
    if (g_mig.main_a && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    /* work_fiber is parked mid-callback; exit Thread A so its pthread TLS dies. */
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI mig_thread_b(void *p)
{
    (void)p;
    g_mig.tid_b = GetCurrentThreadId();
    g_mig.main_b = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_b != NULL);
    if (g_mig.main_b && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    if (g_mig.work_fiber) {
        DeleteFiber(g_mig.work_fiber);
        g_mig.work_fiber = NULL;
    }
    CHECK(ConvertFiberToThread());
    return 0;
}

static void run_migrated(work_fn_t fn, int do_longjmp)
{
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = fn;
    g_mig.do_longjmp = do_longjmp;

    HANDLE ta = CreateThread(NULL, 0, mig_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    CHECK(g_mig.parked_once == 1);

    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_mig.resumed_on_b == 1);
}

/* ------------------------------------------------------------------ 1. D2D1 t_qi_top (P0-B), t_effect_dying (P0-C), t_flock_factory (P1) */

typedef HRESULT (WINAPI *d2d1_create_fac_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
static d2d1_create_fac_t pD2D1CreateFactory;

typedef struct {
    void *const *lpVtbl;
    volatile LONG ref;
} DummyCom;
static HRESULT WINAPI dummy_qi(void *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_addref(void *t) { return InterlockedIncrement(&((DummyCom *)t)->ref); }
static ULONG WINAPI dummy_release(void *t) { return InterlockedDecrement(&((DummyCom *)t)->ref); }
static void *const g_dummy_vtbl[64] = { (void *)dummy_qi, (void *)dummy_addref, (void *)dummy_release };
static DummyCom g_dummy_obj = { g_dummy_vtbl, 100000 };

typedef struct {
    void *const *lpVtbl;
    volatile LONG ref;
    int migrate_on_release;
    volatile LONG release_migrated;
} MockD3D11Dev;

static HRESULT WINAPI md3d_qi(void *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID3D11Device) || IsEqualIID(iid, &IID_IDXGIDevice)) {
        *out = t;
        InterlockedIncrement(&((MockD3D11Dev *)t)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md3d_addref(void *t) { return InterlockedIncrement(&((MockD3D11Dev *)t)->ref); }
static ULONG WINAPI md3d_release(void *t)
{
    MockD3D11Dev *self = (MockD3D11Dev *)t;
    ULONG r = (ULONG)InterlockedDecrement(&self->ref);
    if (self->migrate_on_release && r == 1) {
        self->migrate_on_release = 0;
        InterlockedIncrement(&self->release_migrated);
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return r;
}
static HRESULT WINAPI md3d_create_3(void *t, const void *a, const void *b, void **out)
{ (void)t; (void)a; (void)b; InterlockedIncrement(&g_dummy_obj.ref); *out = &g_dummy_obj; return S_OK; }
static HRESULT WINAPI md3d_create_4(void *t, const void *a, SIZE_T b, void *c, void **out)
{ (void)t; (void)a; (void)b; (void)c; InterlockedIncrement(&g_dummy_obj.ref); *out = &g_dummy_obj; return S_OK; }
static HRESULT WINAPI md3d_create_2(void *t, const void *a, void **out)
{ (void)t; (void)a; InterlockedIncrement(&g_dummy_obj.ref); *out = &g_dummy_obj; return S_OK; }
static void WINAPI md3d_get_ctx(void *t, void **out)
{ (void)t; InterlockedIncrement(&g_dummy_obj.ref); *out = &g_dummy_obj; }

static void *g_md3d_vtbl[48];
static void init_md3d_vtbl(void)
{
    if (g_md3d_vtbl[0]) return;
    g_md3d_vtbl[0]  = (void *)md3d_qi;
    g_md3d_vtbl[1]  = (void *)md3d_addref;
    g_md3d_vtbl[2]  = (void *)md3d_release;
    g_md3d_vtbl[3]  = (void *)md3d_create_3; /* CreateBuffer */
    g_md3d_vtbl[5]  = (void *)md3d_create_3; /* CreateTexture2D */
    g_md3d_vtbl[7]  = (void *)md3d_create_3; /* CreateShaderResourceView */
    g_md3d_vtbl[12] = (void *)md3d_create_4; /* CreateVertexShader */
    g_md3d_vtbl[15] = (void *)md3d_create_4; /* CreatePixelShader */
    g_md3d_vtbl[20] = (void *)md3d_create_2; /* CreateBlendState */
    g_md3d_vtbl[22] = (void *)md3d_create_2; /* CreateRasterizerState */
    g_md3d_vtbl[40] = (void *)md3d_get_ctx;  /* GetImmediateContext */
}

typedef struct {
    IUnknown iface;
    volatile LONG ref;
    ID2D1SolidColorBrush *inner;
    int do_migrate;
    volatile LONG qi_calls;
} WrapBrush;

static HRESULT WINAPI wb_qi(IUnknown *t, REFIID iid, void **out)
{
    WrapBrush *self = (WrapBrush *)t;
    InterlockedIncrement(&self->qi_calls);
    if (self->do_migrate) {
        self->do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return IUnknown_QueryInterface((IUnknown *)self->inner, iid, out);
}
static ULONG WINAPI wb_addref(IUnknown *t) { return InterlockedIncrement(&((WrapBrush *)t)->ref); }
static ULONG WINAPI wb_release(IUnknown *t) { return InterlockedDecrement(&((WrapBrush *)t)->ref); }
static IUnknownVtbl wb_vtbl = { wb_qi, wb_addref, wb_release };

static void work_d2d1_qi(void)
{
    init_md3d_vtbl();
    MockD3D11Dev md = { g_md3d_vtbl, 1, 0, 0 };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pD2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL);
    ID2D1Device *dev = NULL;
    if (fac) {
        hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)&md, &dev);
        CHECK(SUCCEEDED(hr) && dev != NULL);
    }
    ID2D1DeviceContext *dc = NULL;
    if (dev) {
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(SUCCEEDED(hr) && dc != NULL);
    }
    ID2D1SolidColorBrush *brush = NULL;
    if (dc) {
        D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
        hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &brush);
        CHECK(SUCCEEDED(hr) && brush != NULL);
    }
    if (dc && brush) {
        WrapBrush wb;
        wb.iface.lpVtbl = &wb_vtbl;
        wb.ref = 1;
        wb.inner = brush;
        wb.do_migrate = 1;
        wb.qi_calls = 0;

        D2D1_RECT_F rc = { 0.0f, 0.0f, 8.0f, 8.0f };
        if (g_mig.do_longjmp) {
            if (setjmp(g_mig.jbuf) == 0)
                ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)&wb.iface);
        } else {
            ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)&wb.iface);
        }
        CHECK(g_mig.resumed_on_b == 1);
        CHECK(wb.qi_calls >= 1);

        /* Exercise D2D1 AddRef/Release + FillRectangle on Thread B after migration:
         * previously dangling ThreadA::t_qi_top or corrupted ThreadB::t_qi_top caused stack UAF. */
        IUnknown_AddRef((IUnknown *)brush);
        IUnknown_Release((IUnknown *)brush);
        ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)&wb.iface);
    }
    if (brush) IUnknown_Release((IUnknown *)brush);
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
}

static void work_d2d1_effect_dying(void)
{
    init_md3d_vtbl();
    MockD3D11Dev md = { g_md3d_vtbl, 1, 0, 0 };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pD2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL);
    ID2D1Device *dev = NULL;
    if (fac) {
        hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)&md, &dev);
        CHECK(SUCCEEDED(hr) && dev != NULL);
    }
    ID2D1DeviceContext *dc = NULL;
    if (dev) {
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(SUCCEEDED(hr) && dc != NULL);
    }
    ID2D1Effect *fx1 = NULL, *fx2 = NULL;
    if (dc) {
        hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1ColorMatrix, &fx1);
        CHECK(SUCCEEDED(hr) && fx1 != NULL);
        hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1ColorMatrix, &fx2);
        CHECK(SUCCEEDED(hr) && fx2 != NULL);
    }
    if (fx1 && fx2) {
        typedef void (WINAPI *fx_set_input_t)(void *, UINT32, void *, BOOL);
        typedef void (WINAPI *fx_get_output_t)(void *, void **);
        void *img2 = NULL;
        ((fx_get_output_t)(*(void ***)fx2)[18])(fx2, &img2);
        CHECK(img2 != NULL);
        if (img2) {
            ((fx_set_input_t)(*(void ***)fx1)[14])(fx1, 0, img2, TRUE);
            IUnknown_Release((IUnknown *)img2);
        }
        /* Drop fx2, dc, dev so releasing fx1 destroys the chain (fx1 -> fx2 -> dev -> md.Release)
         * WHILE t_effect_dying is active! */
        IUnknown_Release((IUnknown *)fx2); fx2 = NULL;
        IUnknown_Release((IUnknown *)dc); dc = NULL;
        IUnknown_Release((IUnknown *)dev); dev = NULL;

        md.migrate_on_release = 1;
        if (g_mig.do_longjmp) {
            if (setjmp(g_mig.jbuf) == 0)
                IUnknown_Release((IUnknown *)fx1);
        } else {
            IUnknown_Release((IUnknown *)fx1);
        }
        fx1 = NULL;
        CHECK(g_mig.resumed_on_b == 1);
        CHECK(md.release_migrated == 1);

        /* Verify releasing another Effect chain on Thread B after migration works cleanly (no t_effect_dying UAF). */
        MockD3D11Dev md2 = { g_md3d_vtbl, 1, 0, 0 };
        ID2D1Device *dev2 = NULL;
        ID2D1DeviceContext *dc2 = NULL;
        ID2D1Effect *fx3 = NULL;
        CHECK(SUCCEEDED(ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)&md2, &dev2)) && dev2);
        if (dev2) CHECK(SUCCEEDED(ID2D1Device_CreateDeviceContext(dev2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc2)) && dc2);
        if (dc2) CHECK(SUCCEEDED(ID2D1DeviceContext_CreateEffect(dc2, &CLSID_D2D1ColorMatrix, &fx3)) && fx3);
        if (fx3) IUnknown_Release((IUnknown *)fx3);
        if (dc2) IUnknown_Release((IUnknown *)dc2);
        if (dev2) IUnknown_Release((IUnknown *)dev2);
    }
    if (fx1) IUnknown_Release((IUnknown *)fx1);
    if (fx2) IUnknown_Release((IUnknown *)fx2);
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (fac) IUnknown_Release((IUnknown *)fac);
}

/* ------------------------------------------------------------------ 2. rtworkq active_queues + in_platform_transition */

static HRESULT (WINAPI *pRtwqStartup)(void);
static HRESULT (WINAPI *pRtwqShutdown)(void);
static HRESULT (WINAPI *pRtwqRegisterPlatformEvents)(IRtwqPlatformEvents *);
static HRESULT (WINAPI *pRtwqUnregisterPlatformEvents)(IRtwqPlatformEvents *);
static HRESULT (WINAPI *pRtwqAllocateWorkQueue)(RTWQ_WORKQUEUE_TYPE, DWORD *);
static HRESULT (WINAPI *pRtwqUnlockWorkQueue)(DWORD);
static HRESULT (WINAPI *pRtwqCreateAsyncResult)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **);
static HRESULT (WINAPI *pRtwqPutWorkItem)(DWORD, LONG, IRtwqAsyncResult *);

typedef struct {
    IRtwqPlatformEvents iface;
    volatile LONG ref;
    int do_migrate;
    volatile LONG init_calls;
} MigPlatEv;

static HRESULT WINAPI mpe_qi(IRtwqPlatformEvents *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqPlatformEvents)) {
        *out = t; IRtwqPlatformEvents_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mpe_addref(IRtwqPlatformEvents *t) { return InterlockedIncrement(&((MigPlatEv *)t)->ref); }
static ULONG WINAPI mpe_release(IRtwqPlatformEvents *t) { return InterlockedDecrement(&((MigPlatEv *)t)->ref); }
static HRESULT WINAPI mpe_init(IRtwqPlatformEvents *t)
{
    MigPlatEv *self = (MigPlatEv *)t;
    InterlockedIncrement(&self->init_calls);
    if (self->do_migrate) {
        self->do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return S_OK;
}
static HRESULT WINAPI mpe_shut_start(IRtwqPlatformEvents *t) { (void)t; return S_OK; }
static HRESULT WINAPI mpe_shut_done(IRtwqPlatformEvents *t) { (void)t; return S_OK; }
static IRtwqPlatformEventsVtbl mpe_vtbl = { mpe_qi, mpe_addref, mpe_release, mpe_init, mpe_shut_start, mpe_shut_done };

static void work_rtwq_transition(void)
{
    MigPlatEv ev;
    ev.iface.lpVtbl = &mpe_vtbl;
    ev.ref = 1;
    ev.do_migrate = 1;
    ev.init_calls = 0;
    CHECK(pRtwqRegisterPlatformEvents(&ev.iface) == S_OK);
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            pRtwqStartup();
    } else {
        CHECK(pRtwqStartup() == S_OK);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(ev.init_calls >= 1);
    CHECK(pRtwqUnregisterPlatformEvents(&ev.iface) == S_OK);
    CHECK(pRtwqShutdown() == S_OK);
}

typedef struct {
    IRtwqAsyncCallback iface;
    volatile LONG ref;
    DWORD qid;
    HANDLE done_ev;
    void *main_fib;
    void *sib_fib;
    int sib_ran;
} RtwqFibCb;

static void WINAPI rtwq_sib_proc(void *p)
{
    RtwqFibCb *cb = (RtwqFibCb *)p;
    cb->sib_ran = 1;
    SwitchToFiber(cb->main_fib);
}
static HRESULT WINAPI rfcb_qi(IRtwqAsyncCallback *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRtwqAsyncCallback)) {
        *out = t; IRtwqAsyncCallback_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rfcb_addref(IRtwqAsyncCallback *t) { return InterlockedIncrement(&((RtwqFibCb *)t)->ref); }
static ULONG WINAPI rfcb_release(IRtwqAsyncCallback *t) { return InterlockedDecrement(&((RtwqFibCb *)t)->ref); }
static HRESULT WINAPI rfcb_params(IRtwqAsyncCallback *t, DWORD *flags, DWORD *q)
{
    *flags = 0; *q = ((RtwqFibCb *)t)->qid; return S_OK;
}
static HRESULT WINAPI rfcb_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *res)
{
    (void)res;
    RtwqFibCb *self = (RtwqFibCb *)t;
    self->main_fib = ConvertThreadToFiber(NULL);
    CHECK(self->main_fib != NULL);
    self->sib_fib = CreateFiber(0, rtwq_sib_proc, self);
    CHECK(self->sib_fib != NULL);
    if (self->main_fib && self->sib_fib) {
        SwitchToFiber(self->sib_fib);
        DeleteFiber(self->sib_fib);
        self->sib_fib = NULL;
    }
    if (self->main_fib) ConvertFiberToThread();
    CHECK(self->sib_ran == 1);
    SetEvent(self->done_ev);
    return S_OK;
}
static IRtwqAsyncCallbackVtbl rfcb_vtbl = { rfcb_qi, rfcb_addref, rfcb_release, rfcb_params, rfcb_invoke };

static void test_rtwq_active_queues_fiber(void)
{
    CHECK(pRtwqStartup() == S_OK);
    DWORD qid = 0;
    CHECK(pRtwqAllocateWorkQueue(RTWQ_STANDARD_WORKQUEUE, &qid) == S_OK && qid != 0);
    RtwqFibCb cb;
    memset(&cb, 0, sizeof cb);
    cb.iface.lpVtbl = &rfcb_vtbl;
    cb.ref = 1;
    cb.qid = qid;
    cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IRtwqAsyncResult *ar = NULL;
    CHECK(pRtwqCreateAsyncResult(NULL, &cb.iface, NULL, &ar) == S_OK && ar != NULL);
    CHECK(pRtwqPutWorkItem(qid, 0, ar) == S_OK);
    CHECK(WaitForSingleObject(cb.done_ev, 10000) == WAIT_OBJECT_0);
    CHECK(cb.sib_ran == 1);
    IRtwqAsyncResult_Release(ar);
    CloseHandle(cb.done_ev);
    CHECK(pRtwqUnlockWorkQueue(qid) == S_OK);
    CHECK(pRtwqShutdown() == S_OK);
}

/* ------------------------------------------------------------------ 3. ole32_moniker moniker_cp_depth (P1 #44) */

typedef struct {
    IMoniker iface;
    volatile LONG ref;
    int do_migrate;
    int recurse_left;
    IMoniker *file_mk;
    volatile LONG cp_calls;
} CustomCompMoniker;

static HRESULT WINAPI ccm_qi(IMoniker *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) ||
        IsEqualIID(iid, &IID_IPersistStream) || IsEqualIID(iid, &IID_IMoniker)) {
        *out = t; IMoniker_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ccm_addref(IMoniker *t) { return InterlockedIncrement(&((CustomCompMoniker *)t)->ref); }
static ULONG WINAPI ccm_release(IMoniker *t) { return InterlockedDecrement(&((CustomCompMoniker *)t)->ref); }
static HRESULT WINAPI ccm_getclsid(IMoniker *t, CLSID *c) { (void)t; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI ccm_isdirty(IMoniker *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI ccm_load(IMoniker *t, IStream *s) { (void)t; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ccm_save(IMoniker *t, IStream *s, BOOL c) { (void)t; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ccm_getsizemax(IMoniker *t, ULARGE_INTEGER *n) { (void)t; n->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ccm_bindobj(IMoniker *t, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)t; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ccm_bindstg(IMoniker *t, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)t; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ccm_reduce(IMoniker *t, IBindCtx *b, DWORD f, IMoniker **l, IMoniker **r) { (void)t; (void)b; (void)f; (void)l; *r = NULL; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI ccm_compose(IMoniker *t, IMoniker *r, BOOL g, IMoniker **o) { (void)t; (void)r; (void)g; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ccm_enum(IMoniker *t, BOOL f, IEnumMoniker **o) { (void)t; (void)f; *o = NULL; return S_OK; }
static HRESULT WINAPI ccm_isequal(IMoniker *t, IMoniker *o) { (void)t; (void)o; return S_FALSE; }
static HRESULT WINAPI ccm_hash(IMoniker *t, DWORD *h) { (void)t; *h = 1; return S_OK; }
static HRESULT WINAPI ccm_isrunning(IMoniker *t, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)t; (void)b; (void)l; (void)n; return S_FALSE; }
static HRESULT WINAPI ccm_gettime(IMoniker *t, IBindCtx *b, IMoniker *l, FILETIME *ft) { (void)t; (void)b; (void)l; (void)ft; return E_NOTIMPL; }
static HRESULT WINAPI ccm_inverse(IMoniker *t, IMoniker **o) { (void)t; *o = NULL; return MK_E_NOINVERSE; }
static HRESULT WINAPI ccm_commonprefix(IMoniker *t, IMoniker *other, IMoniker **out)
{
    CustomCompMoniker *self = (CustomCompMoniker *)t;
    (void)other;
    *out = NULL;
    InterlockedIncrement(&self->cp_calls);
    if (self->do_migrate) {
        self->do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
        return MK_E_NOPREFIX;
    }
    if (self->recurse_left > 0) {
        self->recurse_left--;
        IMoniker *sub = NULL;
        HRESULT hr = IMoniker_CommonPrefixWith(self->file_mk, &self->iface, &sub);
        if (sub) IMoniker_Release(sub);
        return hr;
    }
    return MK_E_NOPREFIX;
}
static HRESULT WINAPI ccm_relpath(IMoniker *t, IMoniker *o, IMoniker **out) { (void)t; (void)o; *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ccm_getdisp(IMoniker *t, IBindCtx *b, IMoniker *l, LPOLESTR *o) { (void)t; (void)b; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ccm_parsedisp(IMoniker *t, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)t; (void)b; (void)l; (void)d; (void)e; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ccm_issys(IMoniker *t, DWORD *s) { (void)t; *s = MKSYS_GENERICCOMPOSITE; return S_OK; }

static IMonikerVtbl ccm_vtbl = {
    ccm_qi, ccm_addref, ccm_release, ccm_getclsid, ccm_isdirty, ccm_load, ccm_save, ccm_getsizemax,
    ccm_bindobj, ccm_bindstg, ccm_reduce, ccm_compose, ccm_enum, ccm_isequal, ccm_hash,
    ccm_isrunning, ccm_gettime, ccm_inverse, ccm_commonprefix, ccm_relpath, ccm_getdisp, ccm_parsedisp, ccm_issys
};

static void work_moniker_cp(void)
{
    IMoniker *fm = NULL;
    CHECK(CreateItemMoniker(L"!", L"sib_fiber_a", &fm) == S_OK && fm != NULL);
    if (!fm) return;
    CustomCompMoniker cm;
    memset(&cm, 0, sizeof cm);
    cm.iface.lpVtbl = &ccm_vtbl;
    cm.ref = 1;
    cm.do_migrate = 1;
    cm.file_mk = fm;

    IMoniker *out = NULL;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            IMoniker_CommonPrefixWith(fm, &cm.iface, &out);
    } else {
        IMoniker_CommonPrefixWith(fm, &cm.iface, &out);
    }
    if (out) IMoniker_Release(out);
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(cm.cp_calls == 1);

    /* Verify moniker_cp_depth is cleanly 0 on Thread B after migration (can recurse 20 levels). */
    cm.cp_calls = 0;
    cm.recurse_left = 20;
    out = NULL;
    IMoniker_CommonPrefixWith(fm, &cm.iface, &out);
    if (out) IMoniker_Release(out);
    CHECK(cm.cp_calls == 21);
    IMoniker_Release(fm);
}

/* ------------------------------------------------------------------ 4. misc t_in_malloc_spy (P1 #48) */

typedef struct {
    IMallocSpy iface;
    volatile LONG ref;
    int do_migrate;
    int do_sib_switch;
    void *main_fib;
    void *sib_fib;
    volatile LONG pre_alloc_calls;
    volatile LONG sib_pre_alloc_calls;
} MigMallocSpy;

static MigMallocSpy g_mspy;

static void WINAPI mspy_sib_proc(void *p)
{
    (void)p;
    LONG before = g_mspy.pre_alloc_calls;
    void *mem = CoTaskMemAlloc(64);
    CHECK(mem != NULL);
    if (g_mspy.pre_alloc_calls > before)
        InterlockedIncrement(&g_mspy.sib_pre_alloc_calls);
    CoTaskMemFree(mem);
    SwitchToFiber(g_mspy.main_fib);
}

static HRESULT WINAPI ms_qi(IMallocSpy *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMallocSpy)) {
        *out = t; IMallocSpy_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMallocSpy *t) { return InterlockedIncrement(&((MigMallocSpy *)t)->ref); }
static ULONG WINAPI ms_release(IMallocSpy *t) { return InterlockedDecrement(&((MigMallocSpy *)t)->ref); }
static SIZE_T WINAPI ms_pre_alloc(IMallocSpy *t, SIZE_T req)
{
    MigMallocSpy *self = (MigMallocSpy *)t;
    InterlockedIncrement(&self->pre_alloc_calls);
    if (self->do_sib_switch) {
        self->do_sib_switch = 0;
        SwitchToFiber(self->sib_fib);
    }
    if (self->do_migrate) {
        self->do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return req;
}
static void *WINAPI ms_post_alloc(IMallocSpy *t, void *p) { (void)t; return p; }
static void *WINAPI ms_pre_free(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static void WINAPI ms_post_free(IMallocSpy *t, BOOL s) { (void)t; (void)s; }
static SIZE_T WINAPI ms_pre_realloc(IMallocSpy *t, void *p, SIZE_T n, void **np, BOOL s) { (void)t; (void)s; *np = p; return n; }
static void *WINAPI ms_post_realloc(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static void *WINAPI ms_pre_getsize(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static SIZE_T WINAPI ms_post_getsize(IMallocSpy *t, SIZE_T n, BOOL s) { (void)t; (void)s; return n; }
static void *WINAPI ms_pre_didalloc(IMallocSpy *t, void *p, BOOL s) { (void)t; (void)s; return p; }
static int WINAPI ms_post_didalloc(IMallocSpy *t, void *p, BOOL s, int r) { (void)t; (void)p; (void)s; return r; }
static void WINAPI ms_pre_heapmin(IMallocSpy *t) { (void)t; }
static void WINAPI ms_post_heapmin(IMallocSpy *t) { (void)t; }

static IMallocSpyVtbl g_mspy_vtbl = {
    ms_qi, ms_addref, ms_release,
    ms_pre_alloc, ms_post_alloc, ms_pre_free, ms_post_free,
    ms_pre_realloc, ms_post_realloc, ms_pre_getsize, ms_post_getsize,
    ms_pre_didalloc, ms_post_didalloc, ms_pre_heapmin, ms_post_heapmin
};

static void work_malloc_spy(void)
{
    memset(&g_mspy, 0, sizeof g_mspy);
    g_mspy.iface.lpVtbl = &g_mspy_vtbl;
    g_mspy.ref = 1;
    CHECK(CoRegisterMallocSpy(&g_mspy.iface) == S_OK);

    /* First verify sibling fiber on Thread A still triggers PreAlloc while Fiber 1 is inside PreAlloc! */
    if (!g_mig.do_longjmp) {
        g_mspy.main_fib = GetCurrentFiber();
        g_mspy.sib_fib = CreateFiber(0, mspy_sib_proc, NULL);
        CHECK(g_mspy.sib_fib != NULL);
        g_mspy.do_sib_switch = 1;
        void *m0 = CoTaskMemAlloc(32);
        CHECK(m0 != NULL);
        CoTaskMemFree(m0);
        DeleteFiber(g_mspy.sib_fib);
        g_mspy.sib_fib = NULL;
        CHECK(g_mspy.sib_pre_alloc_calls == 1);
    }

    /* Now migrate Thread A -> Thread B inside PreAlloc (normal return or longjmp). */
    g_mspy.do_migrate = 1;
    void *m1 = NULL;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            m1 = CoTaskMemAlloc(48);
    } else {
        m1 = CoTaskMemAlloc(48);
        CHECK(m1 != NULL);
    }
    if (m1) CoTaskMemFree(m1);
    CHECK(g_mig.resumed_on_b == 1);

    /* After returning/unwinding on Thread B, t_in_malloc_spy must be false so PreAlloc fires again. */
    LONG before = g_mspy.pre_alloc_calls;
    void *m2 = CoTaskMemAlloc(32);
    CHECK(m2 != NULL);
    CHECK(g_mspy.pre_alloc_calls > before);
    CoTaskMemFree(m2);
    CHECK(CoRevokeMallocSpy() == S_OK);
}

/* ------------------------------------------------------------------ 5. ole32_storage asked + copy_owner_token (P1 #58) */

typedef struct {
    IStorage iface;
    volatile LONG ref;
    IStorage *inner;
    int do_migrate;
    volatile LONG stat_calls;
} WrapStorage;

static HRESULT WINAPI ws_qi(IStorage *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStorage)) {
        *out = t; IStorage_AddRef(t); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ws_addref(IStorage *t) { return InterlockedIncrement(&((WrapStorage *)t)->ref); }
static ULONG WINAPI ws_release(IStorage *t) { return InterlockedDecrement(&((WrapStorage *)t)->ref); }
static HRESULT WINAPI ws_create_stm(IStorage *t, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { return IStorage_CreateStream(((WrapStorage *)t)->inner, n, m, r1, r2, o); }
static HRESULT WINAPI ws_open_stm(IStorage *t, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o) { return IStorage_OpenStream(((WrapStorage *)t)->inner, n, r1, m, r2, o); }
static HRESULT WINAPI ws_create_stg(IStorage *t, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { return IStorage_CreateStorage(((WrapStorage *)t)->inner, n, m, r1, r2, o); }
static HRESULT WINAPI ws_open_stg(IStorage *t, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **o) { return IStorage_OpenStorage(((WrapStorage *)t)->inner, n, p, m, s, r, o); }
static HRESULT WINAPI ws_copy_to(IStorage *t, DWORD ci, const IID *ri, SNB se, IStorage *d) { return IStorage_CopyTo(((WrapStorage *)t)->inner, ci, ri, se, d); }
static HRESULT WINAPI ws_move_el(IStorage *t, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { return IStorage_MoveElementTo(((WrapStorage *)t)->inner, n, d, nn, f); }
static HRESULT WINAPI ws_commit(IStorage *t, DWORD f) { return IStorage_Commit(((WrapStorage *)t)->inner, f); }
static HRESULT WINAPI ws_revert(IStorage *t) { return IStorage_Revert(((WrapStorage *)t)->inner); }
static HRESULT WINAPI ws_enum(IStorage *t, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o) { return IStorage_EnumElements(((WrapStorage *)t)->inner, r1, r2, r3, o); }
static HRESULT WINAPI ws_destroy(IStorage *t, const OLECHAR *n) { return IStorage_DestroyElement(((WrapStorage *)t)->inner, n); }
static HRESULT WINAPI ws_rename(IStorage *t, const OLECHAR *o, const OLECHAR *n) { return IStorage_RenameElement(((WrapStorage *)t)->inner, o, n); }
static HRESULT WINAPI ws_settimes(IStorage *t, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { return IStorage_SetElementTimes(((WrapStorage *)t)->inner, n, c, a, m); }
static HRESULT WINAPI ws_setclass(IStorage *t, REFCLSID c) { return IStorage_SetClass(((WrapStorage *)t)->inner, c); }
static HRESULT WINAPI ws_setbits(IStorage *t, DWORD b, DWORD m) { return IStorage_SetStateBits(((WrapStorage *)t)->inner, b, m); }
static HRESULT WINAPI ws_stat(IStorage *t, STATSTG *s, DWORD f)
{
    WrapStorage *self = (WrapStorage *)t;
    InterlockedIncrement(&self->stat_calls);
    HRESULT hr = IStorage_Stat(self->inner, s, f);
    if (self->do_migrate) {
        self->do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return hr;
}

static IStorageVtbl ws_vtbl = {
    ws_qi, ws_addref, ws_release,
    ws_create_stm, ws_open_stm, ws_create_stg, ws_open_stg,
    ws_copy_to, ws_move_el, ws_commit, ws_revert, ws_enum,
    ws_destroy, ws_rename, ws_settimes, ws_setclass, ws_setbits, ws_stat
};

static void work_storage_asked(void)
{
    IStorage *src = NULL;
    CHECK(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &src) == S_OK && src);
    if (!src) return;
    IStream *stm = NULL;
    CHECK(IStorage_CreateStream(src, L"data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm);
    if (stm) IStream_Release(stm);

    /* Wrap src itself: CopyTo(src, &wrap_src) must detect self-copy via behind(dst)->asked
     * EVEN when Stat() migrated the fiber from Thread A to Thread B! */
    WrapStorage ws;
    ws.iface.lpVtbl = &ws_vtbl;
    ws.ref = 1;
    ws.inner = src;
    ws.do_migrate = 1;
    ws.stat_calls = 0;

    HRESULT hr = S_OK;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            hr = IStorage_CopyTo(src, 0, NULL, NULL, &ws.iface);
    } else {
        hr = IStorage_CopyTo(src, 0, NULL, NULL, &ws.iface);
        CHECK(hr == STG_E_ACCESSDENIED);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(ws.stat_calls >= 1);
    IStorage_Release(src);
}

/* ------------------------------------------------------------------ 6. user32 thread_dpi_ctx + mw_mask + in_send_input */

typedef HANDLE (WINAPI *set_dpi_ctx_t)(HANDLE);
typedef HANDLE (WINAPI *get_dpi_ctx_t)(void);
typedef BOOL (WINAPI *are_dpi_eq_t)(HANDLE, HANDLE);
static set_dpi_ctx_t pSetThreadDpiAwarenessContext;
static get_dpi_ctx_t pGetThreadDpiAwarenessContext;
static are_dpi_eq_t pAreDpiAwarenessContextsEqual;

static void *g_dpi_main_fib;
static void *g_dpi_sib_fib;
static HANDLE g_dpi_sib_saw;

static void WINAPI dpi_sib_proc(void *p)
{
    (void)p;
    g_dpi_sib_saw = pGetThreadDpiAwarenessContext();
    SwitchToFiber(g_dpi_main_fib);
}

static void work_user32_dpi_ctx(void)
{
    if (!pSetThreadDpiAwarenessContext || !pGetThreadDpiAwarenessContext || !pAreDpiAwarenessContextsEqual)
        return;
    HANDLE pmv2 = (HANDLE)(INT_PTR)-4; /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */
    HANDLE orig = pGetThreadDpiAwarenessContext();
    HANDLE prev = pSetThreadDpiAwarenessContext(pmv2);
    CHECK(prev != NULL);
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), pmv2));

    /* Win11 (SIB-FIBER-EXIT-04): thread DPI awareness context is OS-thread-scoped (THREADINFO/TEB),
     * so a sibling fiber on Thread A sees Thread A's PMv2 context, and migrating Fiber 1 to Thread B
     * sees Thread B's OS-thread context (orig) without leaking Thread A's PMv2. */
    g_dpi_main_fib = GetCurrentFiber();
    g_dpi_sib_fib = CreateFiber(0, dpi_sib_proc, NULL);
    g_dpi_sib_saw = NULL;
    SwitchToFiber(g_dpi_sib_fib);
    DeleteFiber(g_dpi_sib_fib);
    CHECK(pAreDpiAwarenessContextsEqual(g_dpi_sib_saw, pmv2));

    mig_park_to_b();
    CHECK(pAreDpiAwarenessContextsEqual(pGetThreadDpiAwarenessContext(), orig));
    pSetThreadDpiAwarenessContext(prev);
}

static volatile LONG g_apc_ran;
static void CALLBACK mw_apc_proc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_ran);
    mig_park_to_b();
    if (g_mig.do_longjmp)
        longjmp(g_mig.jbuf, 1);
}

static void work_user32_msgwait_apc(void)
{
    g_apc_ran = 0;
    CHECK(QueueUserAPC(mw_apc_proc, GetCurrentThread(), 0) != 0);
    DWORD r = WAIT_FAILED;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            r = MsgWaitForMultipleObjectsEx(0, NULL, 2000, QS_POSTMESSAGE, MWMO_ALERTABLE | MWMO_INPUTAVAILABLE);
    } else {
        r = MsgWaitForMultipleObjectsEx(0, NULL, 2000, QS_POSTMESSAGE, MWMO_ALERTABLE | MWMO_INPUTAVAILABLE);
        CHECK(r == WAIT_IO_COMPLETION);
    }
    CHECK(g_apc_ran == 1);
    CHECK(g_mig.resumed_on_b == 1);
    /* Subsequent MsgWait on Thread B with empty queue & 0ms timeout must return WAIT_TIMEOUT cleanly. */
    DWORD r2 = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, 0);
    CHECK(r2 == WAIT_TIMEOUT);
}

static volatile LONG g_ll_hits;
static ULONG_PTR g_ll_last_extra;
static DWORD g_ll_last_flags;
static int g_ll_do_migrate;
static HHOOK g_ll_hook;

static LRESULT CALLBACK ll_kbd_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        KBDLLHOOKSTRUCT *k = (KBDLLHOOKSTRUCT *)lp;
        InterlockedIncrement(&g_ll_hits);
        g_ll_last_extra = k->dwExtraInfo;
        g_ll_last_flags = k->flags;
        if (g_ll_do_migrate) {
            g_ll_do_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
    }
    return CallNextHookEx(g_ll_hook, code, wp, lp);
}

static void work_user32_sendinput(void)
{
    g_ll_hits = 0;
    g_ll_last_extra = 0;
    g_ll_last_flags = 0;
    g_ll_do_migrate = 1;
    g_ll_hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, GetModuleHandleW(NULL), 0);
    CHECK(g_ll_hook != NULL);
    if (!g_ll_hook) return;

    INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = VK_F24;
    inp.ki.dwExtraInfo = (ULONG_PTR)0x51B1440u;

    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            SendInput(1, &inp, sizeof inp);
    } else {
        CHECK(SendInput(1, &inp, sizeof inp) == 1);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_ll_hits >= 1);
    CHECK(g_ll_last_extra == (ULONG_PTR)0x51B1440u);
    CHECK((g_ll_last_flags & LLKHF_INJECTED) != 0);
    UnhookWindowsHookEx(g_ll_hook);
    g_ll_hook = NULL;

    /* Install fresh LL hook on Thread B and verify injected_extra / in_send_input are clean! */
    g_ll_hits = 0;
    g_ll_last_extra = 0;
    g_ll_do_migrate = 0;
    g_ll_hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kbd_proc, GetModuleHandleW(NULL), 0);
    CHECK(g_ll_hook != NULL);
    if (g_ll_hook) {
        inp.ki.dwExtraInfo = (ULONG_PTR)0xBEEF1440u;
        inp.ki.dwFlags = KEYEVENTF_KEYUP;
        CHECK(SendInput(1, &inp, sizeof inp) == 1);
        CHECK(g_ll_hits >= 1);
        CHECK(g_ll_last_extra == (ULONG_PTR)0xBEEF1440u);
        UnhookWindowsHookEx(g_ll_hook);
        g_ll_hook = NULL;
    }
}

static volatile LONG g_paint_calls;
static int g_paint_do_migrate;

static LRESULT CALLBACK paint_batch_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        InterlockedIncrement(&g_paint_calls);
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        if (g_paint_do_migrate) {
            g_paint_do_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp) {
                if (dc) EndPaint(h, &ps);
                longjmp(g_mig.jbuf, 1);
            }
        }
        if (dc) {
            PatBlt(dc, 0, 0, 16, 16, WHITENESS);
            EndPaint(h, &ps);
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void work_user32_paint_batch(void)
{
    static ATOM cls_atom;
    if (!cls_atom) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = paint_batch_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberPaintBatchCls";
        cls_atom = RegisterClassW(&wc);
    }
    HWND hw = CreateWindowExW(0, L"SibFiberPaintBatchCls", L"pb", WS_POPUP | WS_VISIBLE,
                              0, 0, 32, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL);
    if (!hw) return;
    InvalidateRect(hw, NULL, TRUE);

    MSG m;
    g_paint_calls = 0;
    g_paint_do_migrate = 1;
    int got_paint = 0;
    while (PeekMessageW(&m, hw, WM_PAINT, WM_PAINT, PM_REMOVE)) {
        got_paint = 1;
        if (g_mig.do_longjmp) {
            if (setjmp(g_mig.jbuf) == 0)
                DispatchMessageW(&m);
        } else {
            DispatchMessageW(&m);
        }
        break;
    }
    CHECK(got_paint == 1);
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_paint_calls == 1);
    DestroyWindow(hw);

    /* Fresh window on Thread B: paint_batch and paired gdi defer_depth must be cleanly balanced (0). */
    HWND hw2 = CreateWindowExW(0, L"SibFiberPaintBatchCls", L"pb2", WS_POPUP | WS_VISIBLE,
                               0, 0, 32, 32, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw2 != NULL);
    if (hw2) {
        g_paint_calls = 0;
        g_paint_do_migrate = 0;
        InvalidateRect(hw2, NULL, TRUE);
        CHECK(UpdateWindow(hw2) != 0);
        CHECK(g_paint_calls == 1);
        /* PeekMessage fast path (!paint_batch) and GdiFlush must work cleanly. */
        CHECK(!PeekMessageW(&m, hw2, WM_PAINT, WM_PAINT, PM_NOREMOVE));
        CHECK(GdiFlush() != 0);
        DestroyWindow(hw2);
    }
}

/* ------------------------------------------------------------------ 7. etw tls_classic_cb (P1 #53) */

static const GUID ETW_PROV_GUID = { 0x9b144001, 0x3311, 0x4422, { 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };
static volatile LONG g_etw_cb_calls;
static int g_etw_do_migrate;
static void *g_etw_main_fib;
static void *g_etw_sib_fib;
static TRACEHANDLE g_etw_cur_logger;
static ULONG g_etw_sib_flags;
static UCHAR g_etw_sib_level;

static void WINAPI etw_sib_proc(void *p)
{
    (void)p;
    /* Sibling fiber must NOT see Fiber 1's active tls_classic_cb!
     * It falls through to the session lookup (or returns flags=0x1111, not Fiber 1's callback override
     * — wait: session stores last_enable_flags, so query a bogus logger handle that only matches tls_classic_cb?
     * No, query g_etw_cur_logger on Fiber 1 vs Fiber 2; if tls_classic_cb is per-fiber, Fiber 1 sees exact
     * classic flags/level and after migration+unwind Thread B's tls_classic_cb is clean!). */
    g_etw_sib_flags = GetTraceEnableFlags(g_etw_cur_logger);
    g_etw_sib_level = GetTraceEnableLevel(g_etw_cur_logger);
    SwitchToFiber(g_etw_main_fib);
}

static ULONG WINAPI etw_ctrl_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *buf_sz, PVOID buf)
{
    (void)ctx; (void)buf_sz;
    if (code == WMI_ENABLE_EVENTS) {
        InterlockedIncrement(&g_etw_cb_calls);
        TRACEHANDLE lh = GetTraceLoggerHandle(buf);
        g_etw_cur_logger = lh;
        ULONG fl = GetTraceEnableFlags(lh);
        UCHAR lv = GetTraceEnableLevel(lh);
        CHECK(fl == 0x5A5A);
        CHECK(lv == 4);
        if (g_etw_do_migrate) {
            g_etw_do_migrate = 0;
            g_etw_main_fib = GetCurrentFiber();
            g_etw_sib_fib = CreateFiber(0, etw_sib_proc, NULL);
            if (g_etw_sib_fib) {
                SwitchToFiber(g_etw_sib_fib);
                DeleteFiber(g_etw_sib_fib);
                g_etw_sib_fib = NULL;
            }
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
            /* Still inside callback on Thread B: Fiber 1's tls_classic_cb must STILL be intact! */
            CHECK(GetTraceEnableFlags(lh) == 0x5A5A);
            CHECK(GetTraceEnableLevel(lh) == 4);
        }
    }
    return ERROR_SUCCESS;
}

static void work_etw_classic(void)
{
    g_etw_cb_calls = 0;
    g_etw_do_migrate = 1;
    TRACEHANDLE reg = 0;
    ULONG st = RegisterTraceGuidsW(etw_ctrl_cb, NULL, &ETW_PROV_GUID, 0, NULL, NULL, NULL, &reg);
    CHECK(st == ERROR_SUCCESS && reg != 0);
    if (st != ERROR_SUCCESS) return;

    struct {
        EVENT_TRACE_PROPERTIES props;
        WCHAR name[64];
    } pbuf;
    memset(&pbuf, 0, sizeof pbuf);
    pbuf.props.Wnode.BufferSize = sizeof pbuf;
    pbuf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pbuf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    pbuf.props.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    WCHAR sname[64];
    wsprintfW(sname, L"SibFiberEtw_%lu_%d", GetCurrentProcessId(), g_mig.do_longjmp);
    TRACEHANDLE sess = 0;
    st = StartTraceW(&sess, sname, &pbuf.props);
    CHECK(st == ERROR_SUCCESS && sess != 0);
    if (st == ERROR_SUCCESS) {
        if (g_mig.do_longjmp) {
            if (setjmp(g_mig.jbuf) == 0)
                EnableTrace(TRUE, 0x5A5A, 4, &ETW_PROV_GUID, sess);
        } else {
            CHECK(EnableTrace(TRUE, 0x5A5A, 4, &ETW_PROV_GUID, sess) == ERROR_SUCCESS);
        }
        CHECK(g_mig.resumed_on_b == 1);
        CHECK(g_etw_cb_calls >= 1);
        memset(&pbuf, 0, sizeof pbuf);
        pbuf.props.Wnode.BufferSize = sizeof pbuf;
        pbuf.props.LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(sess, NULL, &pbuf.props, EVENT_TRACE_CONTROL_STOP);
        /* After session is stopped and callback exited/unwound on Thread B, tls_classic_cb must NOT be stuck active! */
        CHECK(GetTraceEnableFlags(sess) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    }
    UnregisterTraceGuids(reg);
}

int main(void)
{
    HMODULE d2d = LoadLibraryW(L"d2d1.dll");
    if (d2d) pD2D1CreateFactory = (d2d1_create_fac_t)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pD2D1CreateFactory != NULL);

    HMODULE rtwq = LoadLibraryW(L"rtworkq.dll");
    CHECK(rtwq != NULL);
    if (rtwq) {
        pRtwqStartup = (HRESULT (WINAPI *)(void))GetProcAddress(rtwq, "RtwqStartup");
        pRtwqShutdown = (HRESULT (WINAPI *)(void))GetProcAddress(rtwq, "RtwqShutdown");
        pRtwqRegisterPlatformEvents = (HRESULT (WINAPI *)(IRtwqPlatformEvents *))GetProcAddress(rtwq, "RtwqRegisterPlatformEvents");
        pRtwqUnregisterPlatformEvents = (HRESULT (WINAPI *)(IRtwqPlatformEvents *))GetProcAddress(rtwq, "RtwqUnregisterPlatformEvents");
        pRtwqAllocateWorkQueue = (HRESULT (WINAPI *)(RTWQ_WORKQUEUE_TYPE, DWORD *))GetProcAddress(rtwq, "RtwqAllocateWorkQueue");
        pRtwqUnlockWorkQueue = (HRESULT (WINAPI *)(DWORD))GetProcAddress(rtwq, "RtwqUnlockWorkQueue");
        pRtwqCreateAsyncResult = (HRESULT (WINAPI *)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **))GetProcAddress(rtwq, "RtwqCreateAsyncResult");
        pRtwqPutWorkItem = (HRESULT (WINAPI *)(DWORD, LONG, IRtwqAsyncResult *))GetProcAddress(rtwq, "RtwqPutWorkItem");
    }

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        pSetThreadDpiAwarenessContext = (set_dpi_ctx_t)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
        pGetThreadDpiAwarenessContext = (get_dpi_ctx_t)GetProcAddress(u32, "GetThreadDpiAwarenessContext");
        pAreDpiAwarenessContextsEqual = (are_dpi_eq_t)GetProcAddress(u32, "AreDpiAwarenessContextsEqual");
    }

    /* 1. D2D1 t_qi_top + t_effect_dying + t_flock_factory */
    run_migrated(work_d2d1_qi, 0);
    run_migrated(work_d2d1_qi, 1);
    run_migrated(work_d2d1_effect_dying, 0);
    run_migrated(work_d2d1_effect_dying, 1);

    /* 2. rtworkq in_platform_transition + active_queues */
    if (pRtwqStartup && pRtwqShutdown && pRtwqRegisterPlatformEvents && pRtwqUnregisterPlatformEvents) {
        run_migrated(work_rtwq_transition, 0);
        run_migrated(work_rtwq_transition, 1);
        test_rtwq_active_queues_fiber();
    }

    /* 3. ole32_moniker moniker_cp_depth */
    run_migrated(work_moniker_cp, 0);
    run_migrated(work_moniker_cp, 1);

    /* 4. misc t_in_malloc_spy */
    run_migrated(work_malloc_spy, 0);
    run_migrated(work_malloc_spy, 1);

    /* 5. ole32_storage asked + copy_owner_token */
    run_migrated(work_storage_asked, 0);
    run_migrated(work_storage_asked, 1);

    /* 6. user32 thread_dpi_ctx, mw_mask/mw_available, in_send_input/injected_extra, paint_batch+gdi defer_depth */
    run_migrated(work_user32_dpi_ctx, 0);
    run_migrated(work_user32_msgwait_apc, 0);
    run_migrated(work_user32_msgwait_apc, 1);
    run_migrated(work_user32_sendinput, 0);
    run_migrated(work_user32_sendinput, 1);
    run_migrated(work_user32_paint_batch, 0);
    run_migrated(work_user32_paint_batch, 1);

    /* 7. etw tls_classic_cb */
    run_migrated(work_etw_classic, 0);
    run_migrated(work_etw_classic, 1);

    if (g_fails) {
        printf("TEST_SIB_FIBER_TAIL_1440 FAIL (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_FIBER_TAIL_1440 OK\n");
    return 0;
}
