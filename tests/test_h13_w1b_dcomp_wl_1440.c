/*
 * Regression tests for Hunt-13 Wave 1B (DComp & Wayland WSI):
 *   H13G-2  (P1): per-D12 present_lock serializes d12_present/d12_resize against shared CL/alloc/win
 *   H13G-3  (P1): SwapChain::ResizeBuffers and d12_resize create/release resources off dcomp::lock
 *   H13G-4  (P1): SwapChain::present (Present1) falls back to full CopyResource on pScrollRect or ndirty > 1024
 *   H13G-8  (P2): Wayland fscale_preferred defers resize_for_scale_locked + flush() to dpi_cb_after() off wl.lock
 *   H13G-11 (P2): Wayland NULL guards in tt_wl_dmabuf_window_formats, tt_wl_present_buffer, solid_buffer
 *   H13G-13 (P3): dcomp QueryInterface probes out/REFIID across SwapChain, core_qi, Obj::answer, Surface
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c) do { \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); \
        fflush(stdout); \
    } \
} while (0)
#define CHECK_HR(e, want) do { \
    HRESULT hr_ = (e); \
    if (hr_ != (want)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s = 0x%08lx (want 0x%08lx)\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); \
        fflush(stdout); \
    } \
} while (0)

/* ---- GUIDs ---- */
static const GUID G_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_ID3D11Device = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID G_ID3D11Texture2D = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID G_IDXGIFactory2 = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID G_IDXGISwapChain1 = { 0x790a45f7, 0x0d42, 0x4876, { 0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa } };
static const GUID G_IDXGISwapChain3 = { 0x94d99bdb, 0xf1f8, 0x4ab0, { 0xb2, 0x36, 0x7d, 0xa0, 0x17, 0x0e, 0xda, 0xb1 } };
static const GUID G_ID3D12CommandQueue = { 0x0ec870a6, 0x5d7e, 0x4c22, { 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed } };
static const GUID G_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID G_ID3D12Resource = { 0x696442be, 0xa72e, 0x4059, { 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad } };
static const GUID G_ID3D12CommandAllocator = { 0x6102dee4, 0xaf59, 0x4b09, { 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24 } };
static const GUID G_ID3D12GraphicsCommandList = { 0x5b160d0f, 0xac1b, 0x4185, { 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55 } };
static const GUID G_ID3D12Fence = { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76 } };
static const GUID G_ID3D12DescriptorHeap = { 0x8efb471d, 0x616c, 0x4f49, { 0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51 } };
static const GUID G_IDCompDesktop = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };
static const GUID G_IDCompVisual = { 0x4d93059d, 0x097b, 0x4651, { 0x9a, 0x60, 0xf0, 0xf2, 0x51, 0x16, 0xe2, 0xf3 } };
static const GUID G_IDCompSurface = { 0xbb8a4953, 0x2c99, 0x4f5a, { 0x96, 0xf5, 0x48, 0x19, 0x02, 0x7f, 0xa3, 0xac } };
static const GUID G_IDCompVirtualSurface = { 0xae471c51, 0x5f53, 0x4a24, { 0x8d, 0x3e, 0xd0, 0xc3, 0x9c, 0x30, 0xb3, 0xf0 } };
static const GUID G_UnknownBogus = { 0x12345678, 0x9abc, 0xdef0, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* ---- Minimal DXGI / DComp structs & COM slot callers ---- */
typedef struct { UINT w, h, format; BOOL stereo; UINT count_s, quality_s, usage, buffers, scaling, effect, alpha, flags; } SwapDesc1_;
typedef struct { UINT ndirty; RECT *dirty; RECT *scroll; POINT *offset; } PresentParams_;
typedef struct { UINT w, h, mips, array, format, count_s, quality_s, usage, bind, cpu, misc; } TexDesc_;
typedef struct { UINT left, top, front, right, bottom, back; } Box_;
typedef struct { SIZE_T ptr; } CpuDescHandle_;

#define VT(o) (*(void ***)(o))
typedef HRESULT (WINAPI *pfn_QI)(void *, const GUID *, void **);
typedef ULONG (WINAPI *pfn_AddRef)(void *);
typedef ULONG (WINAPI *pfn_Release)(void *);
typedef HRESULT (WINAPI *pfn_SC_Present)(void *, UINT, UINT);
typedef HRESULT (WINAPI *pfn_SC_GetBuffer)(void *, UINT, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_SC_ResizeBuffers)(void *, UINT, UINT, UINT, UINT, UINT);
typedef HRESULT (WINAPI *pfn_SC_GetDesc1)(void *, SwapDesc1_ *);
typedef HRESULT (WINAPI *pfn_SC_Present1)(void *, UINT, UINT, const PresentParams_ *);
typedef HRESULT (WINAPI *pfn_Fac_CreateComp)(void *, void *, const SwapDesc1_ *, void *, void **);
typedef HRESULT (WINAPI *pfn_DCompCreateDev)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(const GUID *, void **);

/* IDCompositionDesktopDevice vtable slots (matches dcomp.cpp IDCompDeviceDesktop):
 * 0 QI, 1 AddRef, 2 Release, 3 Commit, 4 WaitForCommitCompletion, 5 GetFrameStatistics,
 * 6 CreateVisual, 7 CreateSurfaceFactory, 8 CreateSurface, 9 CreateVirtualSurface,
 * ... 22 CreateTargetForHwnd (verify via dcomp.cpp: let's check IDCompDevice1 too!) */
static const GUID G_IDCompDevice1 = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
/* IDCompositionDevice (v1) slots:
 * 0 QI, 1 AddRef, 2 Release, 3 Commit, 4 WaitForCommitCompletion, 5 GetFrameStatistics,
 * 6 CreateTargetForHwnd, 7 CreateVisual, 8 CreateSurface, 9 CreateVirtualSurface */
/* IDCompositionTarget slots: 0 QI, 1 AddRef, 2 Release, 3 SetRoot */
/* IDCompositionVisual slots: 0 QI, 1 AddRef, 2 Release, ..., 15 SetContent */

static HRESULT call_qi(void *o, const GUID *g, void **out) { return ((pfn_QI)VT(o)[0])(o, g, out); }
static ULONG call_rel(void *o) { return o ? ((pfn_Release)VT(o)[2])(o) : 0; }
static HRESULT call_sc_present(void *sc, UINT s, UINT f) { return ((pfn_SC_Present)VT(sc)[8])(sc, s, f); }
static HRESULT call_sc_getbuf(void *sc, UINT i, const GUID *g, void **out) { return ((pfn_SC_GetBuffer)VT(sc)[9])(sc, i, g, out); }
static HRESULT call_sc_resize(void *sc, UINT n, UINT w, UINT h, UINT fmt, UINT f) { return ((pfn_SC_ResizeBuffers)VT(sc)[13])(sc, n, w, h, fmt, f); }
static HRESULT call_sc_getdesc1(void *sc, SwapDesc1_ *d) { return ((pfn_SC_GetDesc1)VT(sc)[18])(sc, d); }
static HRESULT call_sc_present1(void *sc, UINT s, UINT f, const PresentParams_ *p) { return ((pfn_SC_Present1)VT(sc)[22])(sc, s, f, p); }

/* ============================================================================
 * Helper thread probe: checks whether dcomp::lock is FREE by calling sc->GetDesc1
 * from a second thread with a bounded 500 ms wait (deadlocks on golden H13G-3).
 * ============================================================================ */
typedef struct {
    void *sc;
    volatile LONG ok;
    volatile LONG refs;
    HANDLE done;
} LockProbeArg;

static DWORD WINAPI lock_probe_thread(LPVOID p)
{
    LockProbeArg *a = (LockProbeArg *)p;
    SwapDesc1_ d;
    memset(&d, 0, sizeof d);
    if (call_sc_getdesc1(a->sc, &d) == S_OK && d.w > 0)
        InterlockedExchange(&a->ok, 1);
    SetEvent(a->done);
    if (InterlockedDecrement(&a->refs) == 0) {
        CloseHandle(a->done);
        free(a);
    }
    return 0;
}

static int probe_dcomp_lock_free(void *sc)
{
    LockProbeArg *arg = (LockProbeArg *)calloc(1, sizeof *arg);
    if (!arg) return 0;
    arg->sc = sc;
    arg->refs = 2;
    arg->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, lock_probe_thread, arg, 0, NULL);
    if (!th) { CloseHandle(arg->done); free(arg); return 0; }
    DWORD wr = WaitForSingleObject(arg->done, 500);
    int res = (wr == WAIT_OBJECT_0 && arg->ok == 1);
    if (wr == WAIT_OBJECT_0) WaitForSingleObject(th, 1000);
    CloseHandle(th);
    if (InterlockedDecrement(&arg->refs) == 0) {
        CloseHandle(arg->done);
        free(arg);
    }
    return res;
}

/* ============================================================================
 * Mock D3D11 Device / Context / Texture2D for H13G-3, H13G-4, H13G-13
 * ============================================================================ */
#define TEX_W 64
#define TEX_H 64

typedef struct MockD11Tex {
    void *const *vt;
    volatile LONG refs;
    UINT w, h, fmt;
    uint32_t px[TEX_W * TEX_H];
    void *probe_sc;
    volatile LONG *rel_probe_seen;
    volatile LONG *rel_probe_ok;
} MockD11Tex;

typedef struct MockD11Ctx {
    void *const *vt;
    volatile LONG refs;
    volatile LONG full_copies;
    volatile LONG sub_copies;
} MockD11Ctx;

typedef struct MockD11Dev {
    void *const *vt;
    volatile LONG refs;
    MockD11Ctx *ctx;
    void *probe_sc;
    volatile LONG probe_create;
    volatile LONG create_probe_seen;
    volatile LONG create_probe_ok;
    volatile LONG rel_probe_seen;
    volatile LONG rel_probe_ok;
    int attach_rel_probe;
} MockD11Dev;

static HRESULT WINAPI md11_tex_qi(void *self, const GUID *g, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D11Texture2D)) {
        InterlockedIncrement(&((MockD11Tex *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md11_tex_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD11Tex *)self)->refs); }
static ULONG WINAPI md11_tex_release(void *self)
{
    MockD11Tex *t = (MockD11Tex *)self;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->probe_sc && t->rel_probe_seen && t->rel_probe_ok) {
            if (InterlockedIncrement(t->rel_probe_seen) == 1) {
                if (probe_dcomp_lock_free(t->probe_sc))
                    InterlockedExchange(t->rel_probe_ok, 1);
            }
        }
        free(t);
    }
    return (ULONG)r;
}
static void WINAPI md11_tex_getdesc(void *self, TexDesc_ *d)
{
    MockD11Tex *t = (MockD11Tex *)self;
    memset(d, 0, sizeof *d);
    d->w = t->w; d->h = t->h; d->format = t->fmt;
}
static void *const md11_tex_vt[16] = {
    (void *)md11_tex_qi, (void *)md11_tex_addref, (void *)md11_tex_release,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)md11_tex_getdesc
};

static HRESULT WINAPI md11_ctx_qi(void *self, const GUID *g, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(g, &G_IUnknown)) { InterlockedIncrement(&((MockD11Ctx *)self)->refs); *out = self; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md11_ctx_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD11Ctx *)self)->refs); }
static ULONG WINAPI md11_ctx_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD11Ctx *)self)->refs); }
static void WINAPI md11_ctx_copysub(void *self, void *dst_v, UINT ds, UINT dx, UINT dy, UINT dz, void *src_v, UINT ss, const Box_ *b)
{
    (void)ds; (void)dz; (void)ss;
    MockD11Ctx *c = (MockD11Ctx *)self;
    MockD11Tex *d = (MockD11Tex *)dst_v;
    MockD11Tex *s = (MockD11Tex *)src_v;
    InterlockedIncrement(&c->sub_copies);
    if (!d || !s || !b) return;
    UINT bw = b->right > b->left ? b->right - b->left : 0;
    UINT bh = b->bottom > b->top ? b->bottom - b->top : 0;
    for (UINT y = 0; y < bh && dy + y < TEX_H && b->top + y < TEX_H; y++)
        for (UINT x = 0; x < bw && dx + x < TEX_W && b->left + x < TEX_W; x++)
            d->px[(dy + y) * TEX_W + (dx + x)] = s->px[(b->top + y) * TEX_W + (b->left + x)];
}
static void WINAPI md11_ctx_copyres(void *self, void *dst_v, void *src_v)
{
    MockD11Ctx *c = (MockD11Ctx *)self;
    MockD11Tex *d = (MockD11Tex *)dst_v;
    MockD11Tex *s = (MockD11Tex *)src_v;
    InterlockedIncrement(&c->full_copies);
    if (d && s) memcpy(d->px, s->px, sizeof(d->px));
}
static void WINAPI md11_ctx_clearrtv(void *self, void *rtv, const float *col) { (void)self; (void)rtv; (void)col; }
static void *const md11_ctx_vt[56] = {
    [0] = (void *)md11_ctx_qi,
    [1] = (void *)md11_ctx_addref,
    [2] = (void *)md11_ctx_release,
    [46] = (void *)md11_ctx_copysub,
    [47] = (void *)md11_ctx_copyres,
    [50] = (void *)md11_ctx_clearrtv,
};

typedef struct MockUnk { void *const *vt; volatile LONG refs; } MockUnk;
static HRESULT WINAPI munk_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown)) { InterlockedIncrement(&((MockUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI munk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUnk *)s)->refs); }
static ULONG WINAPI munk_release(void *s)
{
    LONG r = InterlockedDecrement(&((MockUnk *)s)->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static void *const munk_vt[4] = { (void *)munk_qi, (void *)munk_addref, (void *)munk_release };

static HRESULT WINAPI md11_dev_qi(void *self, const GUID *g, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D11Device)) {
        InterlockedIncrement(&((MockD11Dev *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI md11_dev_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD11Dev *)self)->refs); }
static ULONG WINAPI md11_dev_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD11Dev *)self)->refs); }
static HRESULT WINAPI md11_dev_createtex(void *self, const TexDesc_ *desc, const void *init, void **out)
{
    (void)init;
    MockD11Dev *dev = (MockD11Dev *)self;
    if (dev->probe_create && dev->probe_sc && InterlockedIncrement(&dev->create_probe_seen) == 1) {
        if (probe_dcomp_lock_free(dev->probe_sc))
            InterlockedExchange(&dev->create_probe_ok, 1);
    }
    MockD11Tex *t = (MockD11Tex *)calloc(1, sizeof *t);
    if (!t) return E_OUTOFMEMORY;
    t->vt = md11_tex_vt;
    t->refs = 1;
    t->w = desc ? desc->w : TEX_W;
    t->h = desc ? desc->h : TEX_H;
    t->fmt = desc ? desc->format : 87;
    if (dev->attach_rel_probe) {
        t->probe_sc = NULL; /* wired once sc is created */
        t->rel_probe_seen = &dev->rel_probe_seen;
        t->rel_probe_ok = &dev->rel_probe_ok;
    }
    *out = t;
    return S_OK;
}
static HRESULT WINAPI md11_dev_creatertv(void *self, void *res, const void *desc, void **out)
{
    (void)self; (void)res; (void)desc;
    MockUnk *u = (MockUnk *)calloc(1, sizeof *u);
    if (!u) return E_OUTOFMEMORY;
    u->vt = munk_vt; u->refs = 1;
    *out = u;
    return S_OK;
}
static void WINAPI md11_dev_getctx(void *self, void **out)
{
    MockD11Dev *dev = (MockD11Dev *)self;
    InterlockedIncrement(&dev->ctx->refs);
    *out = dev->ctx;
}
static void *const md11_dev_vt[48] = {
    [0] = (void *)md11_dev_qi,
    [1] = (void *)md11_dev_addref,
    [2] = (void *)md11_dev_release,
    [5] = (void *)md11_dev_createtex,
    [9] = (void *)md11_dev_creatertv,
    [40] = (void *)md11_dev_getctx,
};

/* ============================================================================
 * Mock D3D12 Queue / Device / Resource / CL / Alloc / Fence / Heap / Factory / WinSC
 * for H13G-2 (concurrent d12_present/d12_resize) and H13G-3 (off-lock d12_resize)
 * ============================================================================ */
typedef struct MockD12Res {
    void *const *vt;
    volatile LONG refs;
    void *probe_sc;
    volatile LONG *rel_probe_seen;
    volatile LONG *rel_probe_ok;
} MockD12Res;

typedef struct MockD12Fence {
    void *const *vt;
    volatile LONG refs;
    volatile uint64_t val;
} MockD12Fence;

typedef struct MockD12Alloc {
    void *const *vt;
    volatile LONG refs;
    volatile LONG in_use;
} MockD12Alloc;

typedef struct MockD12CL {
    void *const *vt;
    volatile LONG refs;
    volatile LONG in_record;
    volatile LONG overlap_cl;
    volatile LONG reset_count;
    DWORD delay_ms;
    HANDLE entered_ev;
    HANDLE release_ev;
} MockD12CL;

typedef struct MockD12Heap {
    void *const *vt;
    volatile LONG refs;
} MockD12Heap;

typedef struct MockD12Dev {
    void *const *vt;
    volatile LONG refs;
    MockD12Fence *fence;
    MockD12CL *cl;
    MockD12Heap *heap;
    void *probe_sc;
    volatile LONG probe_create;
    volatile LONG create_probe_seen;
    volatile LONG create_probe_ok;
    volatile LONG rel_probe_seen;
    volatile LONG rel_probe_ok;
    MockD12Res *last_created[16];
    int n_created;
} MockD12Dev;

typedef struct MockD12Queue {
    void *const *vt;
    volatile LONG refs;
    MockD12Dev *dev;
} MockD12Queue;

typedef struct MockWinSC {
    void *const *vt;
    volatile LONG refs;
    volatile LONG in_call;
    volatile LONG overlap_win;
    volatile LONG presents;
    volatile LONG resizes;
    DWORD delay_ms;
    MockD12Res *buf;
} MockWinSC;

typedef struct MockFac {
    void *const *vt;
    volatile LONG refs;
    MockWinSC *win_sc;
    volatile LONG win_creates;
} MockFac;

static HRESULT WINAPI md12_res_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12Resource)) { InterlockedIncrement(&((MockD12Res *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_res_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12Res *)s)->refs); }
static ULONG WINAPI md12_res_release(void *s)
{
    MockD12Res *r = (MockD12Res *)s;
    LONG v = InterlockedDecrement(&r->refs);
    if (v == 0) {
        if (r->probe_sc && r->rel_probe_seen && r->rel_probe_ok) {
            if (InterlockedIncrement(r->rel_probe_seen) == 1) {
                if (probe_dcomp_lock_free(r->probe_sc))
                    InterlockedExchange(r->rel_probe_ok, 1);
            }
        }
        free(r);
    }
    return (ULONG)v;
}
static void *const md12_res_vt[4] = { (void *)md12_res_qi, (void *)md12_res_addref, (void *)md12_res_release };

static HRESULT WINAPI md12_fn_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12Fence)) { InterlockedIncrement(&((MockD12Fence *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_fn_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12Fence *)s)->refs); }
static ULONG WINAPI md12_fn_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD12Fence *)s)->refs); }
static uint64_t WINAPI md12_fn_getval(void *s) { return ((MockD12Fence *)s)->val; }
static HRESULT WINAPI md12_fn_setev(void *s, uint64_t v, HANDLE ev) { (void)s; (void)v; if (ev) SetEvent(ev); return S_OK; }
static void *const md12_fn_vt[12] = {
    [0] = (void *)md12_fn_qi, [1] = (void *)md12_fn_addref, [2] = (void *)md12_fn_release,
    [8] = (void *)md12_fn_getval, [9] = (void *)md12_fn_setev,
};

static HRESULT WINAPI md12_ca_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12CommandAllocator)) { InterlockedIncrement(&((MockD12Alloc *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_ca_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12Alloc *)s)->refs); }
static ULONG WINAPI md12_ca_release(void *s)
{
    LONG v = InterlockedDecrement(&((MockD12Alloc *)s)->refs);
    if (v == 0) free(s);
    return (ULONG)v;
}
static HRESULT WINAPI md12_ca_reset(void *s) { (void)s; return S_OK; }
static void *const md12_ca_vt[10] = {
    [0] = (void *)md12_ca_qi, [1] = (void *)md12_ca_addref, [2] = (void *)md12_ca_release,
    [8] = (void *)md12_ca_reset,
};

static HRESULT WINAPI md12_cl_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12GraphicsCommandList)) { InterlockedIncrement(&((MockD12CL *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_cl_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12CL *)s)->refs); }
static ULONG WINAPI md12_cl_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD12CL *)s)->refs); }
static HRESULT WINAPI md12_cl_close(void *s)
{
    MockD12CL *cl = (MockD12CL *)s;
    if (cl->in_record > 0) InterlockedDecrement(&cl->in_record);
    return S_OK;
}
static HRESULT WINAPI md12_cl_reset(void *s, void *alloc, void *pso)
{
    (void)alloc; (void)pso;
    MockD12CL *cl = (MockD12CL *)s;
    InterlockedIncrement(&cl->reset_count);
    if (InterlockedIncrement(&cl->in_record) > 1)
        InterlockedExchange(&cl->overlap_cl, 1);
    if (cl->entered_ev) SetEvent(cl->entered_ev);
    if (cl->release_ev) WaitForSingleObject(cl->release_ev, 5000);
    if (cl->delay_ms) Sleep(cl->delay_ms);
    return S_OK;
}
static void WINAPI md12_cl_copytex(void *s, const void *dl, UINT x, UINT y, UINT z, const void *sl, const Box_ *b)
{ (void)s; (void)dl; (void)x; (void)y; (void)z; (void)sl; (void)b; }
static void WINAPI md12_cl_barrier(void *s, UINT n, const void *b) { (void)s; (void)n; (void)b; }
static void WINAPI md12_cl_clearrtv(void *s, CpuDescHandle_ h, const float *c, UINT n, const RECT *r)
{ (void)s; (void)h; (void)c; (void)n; (void)r; }
static void *const md12_cl_vt[52] = {
    [0] = (void *)md12_cl_qi, [1] = (void *)md12_cl_addref, [2] = (void *)md12_cl_release,
    [9] = (void *)md12_cl_close, [10] = (void *)md12_cl_reset,
    [16] = (void *)md12_cl_copytex, [26] = (void *)md12_cl_barrier, [48] = (void *)md12_cl_clearrtv,
};

static HRESULT WINAPI md12_dh_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12DescriptorHeap)) { InterlockedIncrement(&((MockD12Heap *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_dh_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12Heap *)s)->refs); }
static ULONG WINAPI md12_dh_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD12Heap *)s)->refs); }
static CpuDescHandle_ *WINAPI md12_dh_start(void *s, CpuDescHandle_ *out) { (void)s; out->ptr = 0x1000; return out; }
static void *const md12_dh_vt[12] = {
    [0] = (void *)md12_dh_qi, [1] = (void *)md12_dh_addref, [2] = (void *)md12_dh_release,
    [9] = (void *)md12_dh_start,
};

static HRESULT WINAPI md12_dev_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12Device)) { InterlockedIncrement(&((MockD12Dev *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_dev_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12Dev *)s)->refs); }
static ULONG WINAPI md12_dev_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD12Dev *)s)->refs); }
static HRESULT WINAPI md12_dev_createca(void *s, UINT type, const GUID *g, void **o)
{
    (void)s; (void)type; (void)g;
    MockD12Alloc *a = (MockD12Alloc *)calloc(1, sizeof *a);
    if (!a) return E_OUTOFMEMORY;
    a->vt = md12_ca_vt; a->refs = 1;
    *o = a; return S_OK;
}
static HRESULT WINAPI md12_dev_createcl(void *s, UINT mask, UINT type, void *ca, void *pso, const GUID *g, void **o)
{
    (void)mask; (void)type; (void)ca; (void)pso; (void)g;
    MockD12Dev *d = (MockD12Dev *)s;
    InterlockedIncrement(&d->cl->refs);
    *o = d->cl; return S_OK;
}
static HRESULT WINAPI md12_dev_createdh(void *s, const void *hd, const GUID *g, void **o)
{
    (void)hd; (void)g;
    MockD12Dev *d = (MockD12Dev *)s;
    InterlockedIncrement(&d->heap->refs);
    *o = d->heap; return S_OK;
}
static void WINAPI md12_dev_creatertv(void *s, void *res, const void *desc, CpuDescHandle_ h)
{ (void)s; (void)res; (void)desc; (void)h; }
static HRESULT WINAPI md12_dev_createres(void *s, const void *hp, UINT hf, const void *rd, UINT st, const void *cv, const GUID *g, void **o)
{
    (void)hp; (void)hf; (void)rd; (void)st; (void)cv; (void)g;
    MockD12Dev *d = (MockD12Dev *)s;
    if (d->probe_create && d->probe_sc && InterlockedIncrement(&d->create_probe_seen) == 1) {
        if (probe_dcomp_lock_free(d->probe_sc))
            InterlockedExchange(&d->create_probe_ok, 1);
    }
    MockD12Res *r = (MockD12Res *)calloc(1, sizeof *r);
    if (!r) return E_OUTOFMEMORY;
    r->vt = md12_res_vt; r->refs = 1;
    if (d->n_created < 16) d->last_created[d->n_created++] = r;
    *o = r; return S_OK;
}
static HRESULT WINAPI md12_dev_createfn(void *s, uint64_t iv, UINT fl, const GUID *g, void **o)
{
    (void)iv; (void)fl; (void)g;
    MockD12Dev *d = (MockD12Dev *)s;
    InterlockedIncrement(&d->fence->refs);
    *o = d->fence; return S_OK;
}
static void *const md12_dev_vt[40] = {
    [0] = (void *)md12_dev_qi, [1] = (void *)md12_dev_addref, [2] = (void *)md12_dev_release,
    [9] = (void *)md12_dev_createca, [12] = (void *)md12_dev_createcl, [14] = (void *)md12_dev_createdh,
    [20] = (void *)md12_dev_creatertv, [27] = (void *)md12_dev_createres, [36] = (void *)md12_dev_createfn,
};

static HRESULT WINAPI md12_q_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_ID3D12CommandQueue)) { InterlockedIncrement(&((MockD12Queue *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_q_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockD12Queue *)s)->refs); }
static ULONG WINAPI md12_q_release(void *s) { return (ULONG)InterlockedDecrement(&((MockD12Queue *)s)->refs); }
static HRESULT WINAPI md12_q_getdev(void *s, const GUID *g, void **o)
{
    (void)g;
    MockD12Queue *q = (MockD12Queue *)s;
    InterlockedIncrement(&q->dev->refs);
    *o = q->dev; return S_OK;
}
static void WINAPI md12_q_exec(void *s, UINT n, void *const *lists) { (void)s; (void)n; (void)lists; }
static HRESULT WINAPI md12_q_signal(void *s, void *fn, uint64_t val)
{
    (void)s;
    MockD12Fence *f = (MockD12Fence *)fn;
    if (f) f->val = val;
    return S_OK;
}
static void *const md12_q_vt[16] = {
    [0] = (void *)md12_q_qi, [1] = (void *)md12_q_addref, [2] = (void *)md12_q_release,
    [7] = (void *)md12_q_getdev, [10] = (void *)md12_q_exec, [14] = (void *)md12_q_signal,
};

static HRESULT WINAPI mwsc_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_IDXGISwapChain3) || guid_eq(g, &G_IDXGISwapChain1)) {
        InterlockedIncrement(&((MockWinSC *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwsc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockWinSC *)s)->refs); }
static ULONG WINAPI mwsc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockWinSC *)s)->refs); }
static HRESULT WINAPI mwsc_present(void *s, UINT sync, UINT flags)
{
    (void)sync; (void)flags;
    MockWinSC *w = (MockWinSC *)s;
    if (InterlockedIncrement(&w->in_call) > 1) InterlockedExchange(&w->overlap_win, 1);
    if (w->delay_ms) Sleep(w->delay_ms);
    InterlockedIncrement(&w->presents);
    InterlockedDecrement(&w->in_call);
    return S_OK;
}
static HRESULT WINAPI mwsc_getbuf(void *s, UINT idx, const GUID *g, void **o)
{
    (void)idx; (void)g;
    MockWinSC *w = (MockWinSC *)s;
    InterlockedIncrement(&w->buf->refs);
    *o = w->buf; return S_OK;
}
static HRESULT WINAPI mwsc_resize(void *s, UINT n, UINT w_, UINT h_, UINT fmt, UINT fl)
{
    (void)n; (void)w_; (void)h_; (void)fmt; (void)fl;
    MockWinSC *w = (MockWinSC *)s;
    if (InterlockedIncrement(&w->in_call) > 1) InterlockedExchange(&w->overlap_win, 1);
    if (w->delay_ms) Sleep(w->delay_ms);
    InterlockedIncrement(&w->resizes);
    InterlockedDecrement(&w->in_call);
    return S_OK;
}
static UINT WINAPI mwsc_idx(void *s) { (void)s; return 0; }
static void *const mwsc_vt[42] = {
    [0] = (void *)mwsc_qi, [1] = (void *)mwsc_addref, [2] = (void *)mwsc_release,
    [8] = (void *)mwsc_present, [9] = (void *)mwsc_getbuf, [13] = (void *)mwsc_resize,
    [36] = (void *)mwsc_idx,
};

static HRESULT WINAPI mfac_qi(void *s, const GUID *g, void **o)
{
    if (!o) return E_POINTER;
    if (guid_eq(g, &G_IUnknown) || guid_eq(g, &G_IDXGIFactory2)) { InterlockedIncrement(&((MockFac *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfac_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockFac *)s)->refs); }
static ULONG WINAPI mfac_release(void *s) { return (ULONG)InterlockedDecrement(&((MockFac *)s)->refs); }
static HRESULT WINAPI mfac_create_hwnd(void *s, void *dev, HWND h, const SwapDesc1_ *sd, const void *fsd, void *outp, void **o)
{
    (void)dev; (void)h; (void)sd; (void)fsd; (void)outp;
    MockFac *f = (MockFac *)s;
    InterlockedIncrement(&f->win_creates);
    InterlockedIncrement(&f->win_sc->refs);
    *o = f->win_sc;
    return S_OK;
}
static void *mfac_vt_storage[28];

static pfn_Fac_CreateComp get_comp_create_fn(void **real_fac_out)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    HMODULE dxgi_mod = LoadLibraryW(L"dxgi.dll");
    CHECK(dc_mod != NULL && dxgi_mod != NULL);
    if (!dc_mod || !dxgi_mod) return NULL;
    pfn_CreateDXGIFactory1 create_fac = (pfn_CreateDXGIFactory1)(void *)GetProcAddress(dxgi_mod, "CreateDXGIFactory1");
    CHECK(create_fac != NULL);
    if (!create_fac) return NULL;
    void *fac = NULL;
    CHECK_HR(create_fac(&G_IDXGIFactory2, &fac), S_OK);
    if (!fac) return NULL;
    /* Ensure DComp factory hook is installed even if dcomp.dll was already loaded */
    pfn_DCompCreateDev dc_create = (pfn_DCompCreateDev)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice");
    if (dc_create) {
        void *dc = NULL;
        if (dc_create(NULL, &G_IDCompDesktop, &dc) == S_OK && dc) call_rel(dc);
    }
    *real_fac_out = fac;
    return (pfn_Fac_CreateComp)VT(fac)[24];
}

/* ============================================================================
 * Test 1: H13G-4 — Present1 pScrollRect & ndirty > 1024 full-copy fallback
 * ============================================================================ */
static void test_h13g4_present1(void *real_fac, pfn_Fac_CreateComp create_comp)
{
    MockD11Ctx ctx = { md11_ctx_vt, 1, 0, 0 };
    MockD11Dev dev = { md11_dev_vt, 1, &ctx, NULL, 0, 0, 0, 0, 0, 0 };
    SwapDesc1_ sd = { TEX_W, TEX_H, 87, FALSE, 1, 0, 0x20, 2, 0, 3 /* FLIP_SEQUENTIAL */, 1, 0 };
    void *sc = NULL;
    CHECK_HR(create_comp(real_fac, &dev, &sd, NULL, &sc), S_OK);
    if (!sc) return;

    MockD11Tex *back = NULL;
    CHECK_HR(call_sc_getbuf(sc, 0, &G_ID3D11Texture2D, (void **)&back), S_OK);
    CHECK(back != NULL);
    if (!back) { call_rel(sc); return; }

    /* Frame 1: initial Present -> full copy (presents 0 -> 1) */
    for (int i = 0; i < TEX_W * TEX_H; i++) back->px[i] = 0xFFFF0000u;
    CHECK_HR(call_sc_present(sc, 0, 0), S_OK);
    CHECK(ctx.full_copies == 1 && ctx.sub_copies == 0);

    /* Frame 2: Present1 with pScrollRect set + 1 small dirty rect -> MUST do full copy */
    for (int i = 0; i < TEX_W * TEX_H; i++) back->px[i] = 0xFF0000FFu;
    RECT strip = { 0, 0, 64, 8 };
    RECT scroll = { 0, 8, 64, 64 };
    POINT offset = { 0, 4 };
    PresentParams_ pp = { 1, &strip, &scroll, &offset };
    LONG full_before = ctx.full_copies;
    LONG sub_before = ctx.sub_copies;
    CHECK_HR(call_sc_present1(sc, 0, 0, &pp), S_OK);
    CHECK(ctx.full_copies == full_before + 1);
    CHECK(ctx.sub_copies == sub_before);

    /* Frame 3: Present1 with ndirty == 1025 (> 1024) and NULL pScrollRect -> MUST do full copy */
    RECT *many = (RECT *)calloc(1025, sizeof(RECT));
    CHECK(many != NULL);
    if (many) {
        for (int i = 0; i < 1024; i++) { many[i].left = 0; many[i].top = 0; many[i].right = 1; many[i].bottom = 1; }
        many[1024].left = 32; many[1024].top = 32; many[1024].right = 64; many[1024].bottom = 64;
        PresentParams_ pp2 = { 1025, many, NULL, NULL };
        full_before = ctx.full_copies;
        sub_before = ctx.sub_copies;
        CHECK_HR(call_sc_present1(sc, 0, 0, &pp2), S_OK);
        CHECK(ctx.full_copies == full_before + 1);
        CHECK(ctx.sub_copies == sub_before);
        free(many);
    }

    /* Frame 4: Present1 with ndirty == 2 (<= 1024) and NULL pScrollRect -> MUST still use CopySubresourceRegion */
    RECT two[2] = { { 0, 0, 8, 8 }, { 16, 16, 24, 24 } };
    PresentParams_ pp3 = { 2, two, NULL, NULL };
    full_before = ctx.full_copies;
    sub_before = ctx.sub_copies;
    CHECK_HR(call_sc_present1(sc, 0, 0, &pp3), S_OK);
    CHECK(ctx.full_copies == full_before);
    CHECK(ctx.sub_copies == sub_before + 2);

    call_rel(back);
    call_rel(sc);
}

/* ============================================================================
 * Test 2: H13G-3 — Off-lock create/release in ResizeBuffers (D3D11) & d12_resize
 * ============================================================================ */
static void test_h13g3_offlock_resize(void *real_fac, pfn_Fac_CreateComp create_comp)
{
    /* --- Part A: D3D11 SwapChain::ResizeBuffers --- */
    MockD11Ctx ctx = { md11_ctx_vt, 1, 0, 0 };
    MockD11Dev dev = { md11_dev_vt, 1, &ctx, NULL, 0, 0, 0, 0, 0, 1 };
    SwapDesc1_ sd = { TEX_W, TEX_H, 87, FALSE, 1, 0, 0x20, 2, 0, 3, 1, 0 };
    void *sc = NULL;
    CHECK_HR(create_comp(real_fac, &dev, &sd, NULL, &sc), S_OK);
    if (sc) {
        /* Grab buffer 0 to wire rel probe AND verify ResizeBuffers refuses while buffer is held */
        MockD11Tex *b0 = NULL;
        CHECK_HR(call_sc_getbuf(sc, 0, &G_ID3D11Texture2D, (void **)&b0), S_OK);
        CHECK(b0 != NULL);
        if (b0) {
            CHECK_HR(call_sc_resize(sc, 0, 128, 96, 0, 0), (HRESULT)0x887A0001u);
            b0->probe_sc = sc;
            call_rel(b0);
        }
        dev.probe_sc = sc;
        dev.probe_create = 1;
        CHECK_HR(call_sc_resize(sc, 0, 128, 96, 0, 0), S_OK);
        CHECK(dev.create_probe_seen >= 1);
        CHECK(dev.create_probe_ok == 1);
        CHECK(dev.rel_probe_seen >= 1);
        CHECK(dev.rel_probe_ok == 1);
        SwapDesc1_ got = { 0 };
        CHECK_HR(call_sc_getdesc1(sc, &got), S_OK);
        CHECK(got.w == 128 && got.h == 96);
        dev.probe_create = 0;
        dev.attach_rel_probe = 0;
        call_rel(sc);
    }

    /* --- Part B: D3D12 d12_resize --- */
    MockD12Fence fn = { md12_fn_vt, 1, 0 };
    MockD12CL cl = { md12_cl_vt, 1, 0, 0, 0, 0, NULL, NULL };
    MockD12Heap dh = { md12_dh_vt, 1 };
    MockD12Dev d12dev = { md12_dev_vt, 1, &fn, &cl, &dh, NULL, 0, 0, 0, 0, 0, { 0 }, 0 };
    MockD12Queue q = { md12_q_vt, 1, &d12dev };
    SwapDesc1_ sd12 = { 64, 64, 87, FALSE, 1, 0, 0x20, 2, 0, 4 /* FLIP_DISCARD */, 1, 0 };
    void *sc12 = NULL;
    CHECK_HR(create_comp(real_fac, &q, &sd12, NULL, &sc12), S_OK);
    if (sc12) {
        /* Refuse while a buffer is held */
        void *r0 = NULL;
        CHECK_HR(call_sc_getbuf(sc12, 0, &G_ID3D12Resource, &r0), S_OK);
        CHECK(r0 != NULL);
        if (r0) {
            CHECK_HR(call_sc_resize(sc12, 0, 160, 120, 0, 0), (HRESULT)0x887A0001u);
            call_rel(r0);
        }
        /* Arm release probe on initial buffers + create probe on d12dev */
        for (int i = 0; i < d12dev.n_created; i++) {
            d12dev.last_created[i]->probe_sc = sc12;
            d12dev.last_created[i]->rel_probe_seen = &d12dev.rel_probe_seen;
            d12dev.last_created[i]->rel_probe_ok = &d12dev.rel_probe_ok;
        }
        d12dev.probe_sc = sc12;
        d12dev.probe_create = 1;
        CHECK_HR(call_sc_resize(sc12, 0, 160, 120, 0, 0), S_OK);
        CHECK(d12dev.rel_probe_seen >= 1);
        CHECK(d12dev.rel_probe_ok == 1);
        CHECK(d12dev.create_probe_seen >= 1);
        CHECK(d12dev.create_probe_ok == 1);
        SwapDesc1_ got = { 0 };
        CHECK_HR(call_sc_getdesc1(sc12, &got), S_OK);
        CHECK(got.w == 160 && got.h == 120);
        d12dev.probe_create = 0;
        call_rel(sc12);
    }
}

/* ============================================================================
 * Test 3: H13G-2 — Concurrent d12_present / d12_resize serialization
 * ============================================================================ */
typedef struct {
    void *sc;
    HANDLE go;
    int mode; /* 0 = present, 1 = resize */
    int iters;
    volatile LONG errs;
} D12RaceArg;

static DWORD WINAPI d12_race_worker(LPVOID p)
{
    D12RaceArg *a = (D12RaceArg *)p;
    WaitForSingleObject(a->go, 5000);
    for (int i = 0; i < a->iters; i++) {
        HRESULT hr = (a->mode == 0)
            ? call_sc_present(a->sc, 0, 0)
            : call_sc_resize(a->sc, 0, (UINT)(64 + (i & 1) * 16), 64, 0, 0);
        if (FAILED(hr)) InterlockedIncrement(&a->errs);
    }
    return 0;
}

static LRESULT CALLBACK plain_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void test_h13g2_d12_present_lock(pfn_Fac_CreateComp create_comp)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    pfn_DCompCreateDev dc_create = dc_mod ? (pfn_DCompCreateDev)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice") : NULL;
    CHECK(dc_create != NULL);
    if (!dc_create) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h13g2_wnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"h13g2_wnd", L"", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL);
    if (!hwnd) return;

    MockD12Res *wbuf = (MockD12Res *)calloc(1, sizeof *wbuf);
    wbuf->vt = md12_res_vt; wbuf->refs = 1;
    MockWinSC wsc = { mwsc_vt, 1, 0, 0, 0, 0, 15, wbuf };
    memset(mfac_vt_storage, 0, sizeof mfac_vt_storage);
    mfac_vt_storage[0] = (void *)mfac_qi;
    mfac_vt_storage[1] = (void *)mfac_addref;
    mfac_vt_storage[2] = (void *)mfac_release;
    mfac_vt_storage[15] = (void *)mfac_create_hwnd;
    mfac_vt_storage[24] = (void *)create_comp;
    MockFac mfac = { mfac_vt_storage, 1, &wsc, 0 };

    MockD12Fence fn = { md12_fn_vt, 1, 0 };
    MockD12CL cl = { md12_cl_vt, 1, 0, 0, 0, 20, NULL, NULL };
    MockD12Heap dh = { md12_dh_vt, 1 };
    MockD12Dev d12dev = { md12_dev_vt, 1, &fn, &cl, &dh, NULL, 0, 0, 0, 0, 0, { 0 }, 0 };
    MockD12Queue q = { md12_q_vt, 1, &d12dev };

    SwapDesc1_ sd = { 64, 64, 87, FALSE, 1, 0, 0x20, 2, 0, 4, 1, 0 };
    void *sc = NULL;
    CHECK_HR(create_comp(&mfac, &q, &sd, NULL, &sc), S_OK);
    void *dc = NULL, *tgt = NULL, *vis = NULL;
    CHECK_HR(dc_create(NULL, &G_IDCompDevice1, &dc), S_OK);
    if (sc && dc) {
        /* IDCompositionDevice v1: slot 3 Commit, slot 6 CreateTargetForHwnd, slot 7 CreateVisual */
        CHECK_HR(((HRESULT (WINAPI *)(void *, HWND, BOOL, void **))VT(dc)[6])(dc, hwnd, TRUE, &tgt), S_OK);
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dc)[7])(dc, &vis), S_OK);
        if (tgt && vis) {
            CHECK_HR(((HRESULT (WINAPI *)(void *, void *))VT(vis)[15])(vis, sc), S_OK);
            CHECK_HR(((HRESULT (WINAPI *)(void *, void *))VT(tgt)[3])(tgt, vis), S_OK);
            CHECK_HR(((HRESULT (WINAPI *)(void *))VT(dc)[3])(dc), S_OK);

            /* Warm up once so d->win is created */
            CHECK_HR(call_sc_present(sc, 0, 0), S_OK);
            CHECK(mfac.win_creates == 1 && cl.reset_count == 1 && wsc.presents == 1);

            /* Round 1: two threads call Present concurrently (must NOT overlap on CL or win_sc) */
            HANDLE go1 = CreateEventW(NULL, TRUE, FALSE, NULL);
            D12RaceArg a1 = { sc, go1, 0, 4, 0 };
            D12RaceArg a2 = { sc, go1, 0, 4, 0 };
            HANDLE t1 = CreateThread(NULL, 0, d12_race_worker, &a1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, d12_race_worker, &a2, 0, NULL);
            SetEvent(go1);
            WaitForSingleObject(t1, 10000);
            WaitForSingleObject(t2, 10000);
            CloseHandle(t1); CloseHandle(t2); CloseHandle(go1);
            CHECK(a1.errs == 0 && a2.errs == 0);
            CHECK(cl.overlap_cl == 0);
            CHECK(wsc.overlap_win == 0);
            CHECK(wsc.presents == 9);

            /* Round 2: concurrent Present + ResizeBuffers */
            HANDLE go2 = CreateEventW(NULL, TRUE, FALSE, NULL);
            D12RaceArg b1 = { sc, go2, 0, 4, 0 };
            D12RaceArg b2 = { sc, go2, 1, 3, 0 };
            HANDLE t3 = CreateThread(NULL, 0, d12_race_worker, &b1, 0, NULL);
            HANDLE t4 = CreateThread(NULL, 0, d12_race_worker, &b2, 0, NULL);
            SetEvent(go2);
            WaitForSingleObject(t3, 10000);
            WaitForSingleObject(t4, 10000);
            CloseHandle(t3); CloseHandle(t4); CloseHandle(go2);
            CHECK(b1.errs == 0 && b2.errs == 0);
            CHECK(cl.overlap_cl == 0);
            CHECK(wsc.overlap_win == 0);

            /* Round 3 (R1 review finding): DXGI_PRESENT_DO_NOT_WAIT (flags=8) must return
             * DXGI_ERROR_WAS_STILL_DRAWING (0x887A000A) immediately while another thread holds d12_present. */
            HANDLE entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE release = CreateEventW(NULL, TRUE, FALSE, NULL);
            cl.delay_ms = 0;
            wsc.delay_ms = 0;
            cl.entered_ev = entered;
            cl.release_ev = release;
            HANDLE go3 = CreateEventW(NULL, TRUE, FALSE, NULL);
            D12RaceArg c1 = { sc, go3, 0, 1, 0 };
            HANDLE t5 = CreateThread(NULL, 0, d12_race_worker, &c1, 0, NULL);
            SetEvent(go3);
            CHECK(WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0);
            DWORD t0_dnw = GetTickCount();
            CHECK_HR(call_sc_present(sc, 0, 8 /* DXGI_PRESENT_DO_NOT_WAIT */), (HRESULT)0x887A000Au);
            CHECK(GetTickCount() - t0_dnw < 500);
            SetEvent(release);
            WaitForSingleObject(t5, 5000);
            CHECK(c1.errs == 0);
            CHECK(cl.overlap_cl == 0);
            cl.entered_ev = NULL;
            cl.release_ev = NULL;
            CloseHandle(t5); CloseHandle(go3); CloseHandle(entered); CloseHandle(release);
        }
    }
    call_rel(vis);
    call_rel(tgt);
    call_rel(dc);
    call_rel(sc);
    DestroyWindow(hwnd);
    call_rel(wbuf);
}

/* ============================================================================
 * Test 4: H13G-13 — QueryInterface out/REFIID probes across all 4 dcomp sites
 * ============================================================================ */
static void test_h13g13_qi_probes(void *real_fac, pfn_Fac_CreateComp create_comp)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    pfn_DCompCreateDev dc_create = dc_mod ? (pfn_DCompCreateDev)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice") : NULL;
    CHECK(dc_create != NULL);
    if (!dc_create) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL);
    if (!ro_page || !na_page) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp));

    MockD11Ctx ctx = { md11_ctx_vt, 1, 0, 0 };
    MockD11Dev dev = { md11_dev_vt, 1, &ctx, NULL, 0, 0, 0, 0, 0, 0 };

    void *dc = NULL, *vis = NULL, *surf = NULL, *vsurf = NULL, *sc = NULL;
    CHECK_HR(dc_create(&dev, &G_IDCompDevice1, &dc), S_OK);
    if (dc) {
        CHECK_HR(((HRESULT (WINAPI *)(void *, void **))VT(dc)[7])(dc, &vis), S_OK);
        CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, void **))VT(dc)[8])(dc, 16, 16, 87, 1, &surf), S_OK);
        CHECK_HR(((HRESULT (WINAPI *)(void *, UINT, UINT, UINT, UINT, void **))VT(dc)[9])(dc, 0, 0, 87, 1, &vsurf), S_OK);
    }
    SwapDesc1_ sd = { TEX_W, TEX_H, 87, FALSE, 1, 0, 0x20, 2, 0, 3, 1, 0 };
    CHECK_HR(create_comp(real_fac, &dev, &sd, NULL, &sc), S_OK);

    void *objs[5] = { dc, vis, surf, vsurf, sc };
    const GUID *good_iids[5] = { &G_IDCompDesktop, &G_IDCompVisual, &G_IDCompSurface, &G_IDCompVirtualSurface, &G_IDXGISwapChain3 };
    for (int i = 0; i < 5; i++) {
        CHECK(objs[i] != NULL);
        if (!objs[i]) continue;
        /* 1. Valid QI succeeds */
        void *got = NULL;
        CHECK_HR(call_qi(objs[i], good_iids[i], &got), S_OK);
        CHECK(got != NULL);
        call_rel(got);
        /* 2. Unknown IID returns E_NOINTERFACE and zeroes *out */
        got = (void *)(uintptr_t)0x1234;
        CHECK_HR(call_qi(objs[i], &G_UnknownBogus, &got), E_NOINTERFACE);
        CHECK(got == NULL);
        /* 3. Unwritable out (PAGE_READONLY) -> E_POINTER without crashing */
        CHECK_HR(call_qi(objs[i], good_iids[i], (void **)ro_page), E_POINTER);
        CHECK_HR(call_qi(objs[i], &G_UnknownBogus, (void **)ro_page), E_POINTER);
        /* 4. Unreadable REFIID (PAGE_NOACCESS) -> E_POINTER and zeroes *out */
        got = (void *)(uintptr_t)0x5678;
        CHECK_HR(call_qi(objs[i], (const GUID *)na_page, &got), E_POINTER);
        CHECK(got == NULL);
        /* 5. NULL out -> E_POINTER */
        CHECK_HR(call_qi(objs[i], good_iids[i], NULL), E_POINTER);
    }
    /* Non-virtual Surface must refuse IDCompositionVirtualSurface */
    if (surf) {
        void *got = (void *)(uintptr_t)0x9999;
        CHECK_HR(call_qi(surf, &G_IDCompVirtualSurface, &got), E_NOINTERFACE);
        CHECK(got == NULL);
    }

    call_rel(sc);
    call_rel(vsurf);
    call_rel(surf);
    call_rel(vis);
    call_rel(dc);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * Test 5 & 6: H13G-8 & H13G-11 on Wayland (Weston, TITANIA_TEST_HOOKS=1)
 * ============================================================================ */
typedef int (WINAPI *pfn_WlTestPace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef BOOL (WINAPI *pfn_WlTestHold)(HWND, BOOL);
typedef BOOL (WINAPI *pfn_SetDpiCtx)(HANDLE);

static volatile LONG g_dpi_msgs = 0;
static volatile LONG g_last_dpi = 0;

static LRESULT CALLBACK wl_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == 0x02E0 /* WM_DPICHANGED */) {
        InterlockedIncrement(&g_dpi_msgs);
        InterlockedExchange(&g_last_dpi, (LONG)LOWORD(w));
        return 0;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        if (dc) {
            HBRUSH br = CreateSolidBrush(RGB(0x20, 0x80, 0xC0));
            FillRect(dc, &ps.rcPaint, br);
            DeleteObject(br);
        }
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void pump_msgs(int ms)
{
    DWORD t0 = GetTickCount();
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(5);
    } while ((int)(GetTickCount() - t0) < ms);
}

static void test_wayland_h13g8_h13g11(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_WlTestPace wl_pace = u32 ? (pfn_WlTestPace)(void *)GetProcAddress(u32, "TitaniaWlTestPace") : NULL;
    pfn_WlTestHold wl_hold = u32 ? (pfn_WlTestHold)(void *)GetProcAddress(u32, "TitaniaWlTestHold") : NULL;
    pfn_SetDpiCtx set_dpi = u32 ? (pfn_SetDpiCtx)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext") : NULL;
    CHECK(wl_pace != NULL && wl_hold != NULL && set_dpi != NULL);
    if (!wl_pace || !wl_hold || !set_dpi) return;

    /* Per-Monitor V2 DPI awareness so fscale_preferred triggers resize_for_scale_locked */
    CHECK(set_dpi((HANDLE)(intptr_t)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */));

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wl_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h13_wl_wnd";
    RegisterClassW(&wc);
    RECT rc = { 0, 0, 240, 180 };
    AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
    HWND h = CreateWindowExW(0, L"h13_wl_wnd", L"H13G-8/11", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, rc.right - rc.left, rc.bottom - rc.top, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (!h) return;

    /* Wait until configured & shown on Wayland */
    int configured = 0;
    for (int i = 0; i < 200; i++) {
        LONGLONG st[12] = { 0 };
        pump_msgs(10);
        if (wl_pace(h, 0, st, 12, NULL, NULL) >= 11 && (st[10] & 3) == 3) {
            configured = 1;
            break;
        }
    }
    CHECK(configured);
    InvalidateRect(h, NULL, TRUE);
    UpdateWindow(h);
    pump_msgs(50);

    /* H13G-8: simulate cb_dispatch holding wl.lock (depth 1) calling fscale_preferred(180 = 150%),
     * then releasing wl.lock and calling dpi_cb_after().
     * Must NOT resize while cb_dispatch holds wl.lock (mid_w == orig_w),
     * MUST resize in dpi_cb_after() off cb_dispatch's lock (after_w == lround(app_w / 1.5)). */
    LONGLONG io[6] = { 180, 0, 0, 0, 0, 0 };
    int nr = wl_pace(h, 4, io, 6, NULL, NULL);
    CHECK(nr == 6);
    if (nr == 6) {
        LONGLONG orig_w = io[0], mid_w = io[1], after_w = io[2], after_h = io[3], app_w = io[4], app_h = io[5];
        LONGLONG want_w = (app_w * 2 + 1) / 3; /* lround(app_w / 1.5) */
        LONGLONG want_h = (app_h * 2 + 1) / 3;
        CHECK(orig_w > 0);
        CHECK(mid_w == orig_w);      /* deferred out of fscale_preferred under cb_dispatch lock */
        CHECK(after_w == want_w);    /* resized in dpi_cb_after() off cb_dispatch lock */
        CHECK(after_h == want_h);
    }
    /* Restore scale 120 (100%) and verify the reverse transition */
    LONGLONG io2[6] = { 120, 0, 0, 0, 0, 0 };
    int nr2 = wl_pace(h, 4, io2, 6, NULL, NULL);
    CHECK(nr2 == 6);
    if (nr2 == 6) {
        CHECK(io2[1] == io2[0]);     /* mid_w == orig_w (still deferred) */
        CHECK(io2[2] == io2[4]);     /* after_w == app_w */
        CHECK(io2[3] == io2[5]);     /* after_h == app_h */
    }
    pump_msgs(30);

    /* H13G-11: NULL checks in tt_wl_present_buffer(NULL, ...), solid_buffer (NULL shm/pool),
     * and tt_wl_dmabuf_window_formats (NULL vk_surface after ensure_vk_surface). */
    LONGLONG nres[4] = { 0 };
    int nn = wl_pace(h, 5, nres, 4, NULL, NULL);
    CHECK(nn == 3);
    if (nn == 3) {
        CHECK(nres[0] == 1); /* tt_wl_present_buffer(NULL, ...) returned false cleanly */
        CHECK(nres[1] == 1); /* solid_buffer with NULL shm/pool returned NULL cleanly */
        CHECK(nres[2] == 1); /* tt_wl_dmabuf_window_formats with NULL vk_surface handled cleanly */
    }

    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "wl") == 0) {
        test_wayland_h13g8_h13g11();
        printf("TEST_H13_W1B_DCOMP_WL_1440 WL %s\n", g_fails ? "FAIL" : "OK");
        return g_fails ? 1 : 0;
    }

    void *real_fac = NULL;
    pfn_Fac_CreateComp create_comp = get_comp_create_fn(&real_fac);
    if (!create_comp) {
        printf("TEST_H13_W1B_DCOMP_WL_1440 FAIL (no factory hook)\n");
        return 1;
    }

    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "h13g4") == 0) test_h13g4_present1(real_fac, create_comp);
    if (!only || strcmp(only, "h13g3") == 0) test_h13g3_offlock_resize(real_fac, create_comp);
    if (!only || strcmp(only, "h13g2") == 0) test_h13g2_d12_present_lock(create_comp);
    if (!only || strcmp(only, "h13g13") == 0) test_h13g13_qi_probes(real_fac, create_comp);

    call_rel(real_fac);
    printf("TEST_H13_W1B_DCOMP_WL_1440 %s\n", g_fails ? "FAIL" : "OK");
    return g_fails ? 1 : 0;
}
