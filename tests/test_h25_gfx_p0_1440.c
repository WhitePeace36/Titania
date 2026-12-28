/*
 * Hunt-25 GFX/Vulkan/DComp/OpenGL/D3DKMT P0/P1 regression tests:
 *   1. Vulkan P0 #1: vk_nosuspend around all 7 hand-exported Win32 external mem/sem/fence ICD calls.
 *   2. Vulkan P1 #5: remote swapchain vkAcquireNextImage(2)KHR restores free_ on tt_poke_copy fail.
 *   3. OpenGL P1 #3: swap_buffers post-wait unmapped check applies to toplevel (non-child) GL windows.
 *   4. D3DKMT P1 #4: kmt_wait_sync_ctx_impl clean SuspendThread/GetThreadContext/ResumeThread & wakeup.
 *   5. DComp P1 #7: SwapChain::present >16 dirty rects heap buffer guarded by UnwindUndo on SEH unwind.
 *   6. DComp P1 #6: d12_present clears tt_vk_keep_child when old swapchain Release() unwinds via SEH.
 *   7. DComp RD #5: compose_with else-branch heap-boxes drop across non-SEH longjmp (no stack UAF).
 *   8. DComp RD #6: animator_main resets animator_runs and drops target holds on TerminateThread.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define TEST_EXC_CODE 0xE0002540u

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CATCH_EXC(call) __extension__({ int caught_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; g_armed = 0; caught_; })

static void __attribute__((noinline)) clobber_stack(void)
{
    volatile unsigned char buf[4096];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = 0xCCu;
}

/* ---------------- GUIDs ---------------- */
static const GUID IID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IDCompDevice_ = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_ID3D11Device_ = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Multithread_ = { 0x9b7e4e00, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };
static const GUID IID_ID3D11Texture2D_ = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID IID_IDXGIDevice_ = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_IDXGIFactory2_ = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID IID_IDXGISwapChain2_ = { 0xa8be2ac4, 0x199f, 0x4946, { 0xb3, 0x31, 0x79, 0x59, 0x9f, 0xb9, 0x8d, 0xe7 } };
static const GUID IID_IDXGISwapChain3_ = { 0x94d99bdb, 0xf1f8, 0x4ab0, { 0xb2, 0x36, 0x7d, 0xa0, 0x17, 0x0e, 0xda, 0xb1 } };
static const GUID IID_ID3D12CommandQueue_ = { 0x0ec870a6, 0x5d7e, 0x4c22, { 0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed } };
static const GUID IID_ID3D12Device_ = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID IID_ID3D12Resource_ = { 0x696442be, 0xa72e, 0x4059, { 0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad } };
static const GUID IID_ID3D12Fence_ = { 0x0a753dcf, 0xc4d8, 0x4b91, { 0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76 } };
static const GUID IID_ID3D12CommandAllocator_ = { 0x6102dee4, 0xaf59, 0x4b09, { 0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24 } };
static const GUID IID_ID3D12GraphicsCommandList_ = { 0x5b160d0f, 0xac1b, 0x4185, { 0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55 } };
static const GUID IID_ID3D12DescriptorHeap_ = { 0x8efb471d, 0x616c, 0x4f49, { 0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* ---------------- DComp + DXGI minimal C COM interfaces ---------------- */
typedef struct DCDev DCDev;
typedef struct DCTgt DCTgt;
typedef struct DCVis DCVis;
typedef struct DCAnim DCAnim;
typedef struct CompSC CompSC;

typedef struct {
    HRESULT (WINAPI *QI)(DCDev *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCDev *);
    ULONG (WINAPI *Release)(DCDev *);
    HRESULT (WINAPI *Commit)(DCDev *);
    HRESULT (WINAPI *WaitForCommitCompletion)(DCDev *);
    HRESULT (WINAPI *GetFrameStatistics)(DCDev *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(DCDev *, HWND, BOOL, DCTgt **);
    HRESULT (WINAPI *CreateVisual)(DCDev *, DCVis **);
    void *pad[17];
    HRESULT (WINAPI *CreateAnimation)(DCDev *, DCAnim **);
} DCDevVt;
struct DCDev { const DCDevVt *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(DCTgt *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCTgt *);
    ULONG (WINAPI *Release)(DCTgt *);
    HRESULT (WINAPI *SetRoot)(DCTgt *, DCVis *);
} DCTgtVt;
struct DCTgt { const DCTgtVt *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(DCVis *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCVis *);
    ULONG (WINAPI *Release)(DCVis *);
    HRESULT (WINAPI *SetOffsetXA)(DCVis *, DCAnim *);
    HRESULT (WINAPI *SetOffsetX)(DCVis *, float);
    HRESULT (WINAPI *SetOffsetYA)(DCVis *, DCAnim *);
    HRESULT (WINAPI *SetOffsetY)(DCVis *, float);
    void *pad[8];
    HRESULT (WINAPI *SetContent)(DCVis *, void *);
    HRESULT (WINAPI *AddVisual)(DCVis *, DCVis *, BOOL, DCVis *);
} DCVisVt;
struct DCVis { const DCVisVt *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(DCAnim *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCAnim *);
    ULONG (WINAPI *Release)(DCAnim *);
    HRESULT (WINAPI *Reset)(DCAnim *);
    HRESULT (WINAPI *SetAbsoluteBeginTime)(DCAnim *, LARGE_INTEGER);
    HRESULT (WINAPI *AddCubic)(DCAnim *, double, float, float, float, float);
    HRESULT (WINAPI *AddSinusoidal)(DCAnim *, double, float, float, float, float);
    HRESULT (WINAPI *AddRepeat)(DCAnim *, double, double);
    HRESULT (WINAPI *End)(DCAnim *, double, float);
} DCAnimVt;
struct DCAnim { const DCAnimVt *vt; };

typedef struct {
    UINT ndirty;
    const RECT *dirty;
    const RECT *scroll;
    const POINT *scroll_off;
} PresentParams;

typedef struct {
    UINT w, h, format;
    BOOL stereo;
    UINT count_s, quality_s, usage, buffers, scaling, effect, alpha, flags;
} SwapDesc1;

typedef struct {
    HRESULT (WINAPI *QI)(CompSC *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(CompSC *);
    ULONG (WINAPI *Release)(CompSC *);
    void *pad0[5];
    HRESULT (WINAPI *Present)(CompSC *, UINT, UINT);
    void *pad1[4];
    HRESULT (WINAPI *ResizeBuffers)(CompSC *, UINT, UINT, UINT, UINT, UINT);
    void *pad2[8];
    HRESULT (WINAPI *Present1)(CompSC *, UINT, UINT, const PresentParams *);
} CompSCVt;
struct CompSC { const CompSCVt *vt; };

typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
typedef int64_t (WINAPI *pfn_DcompTest)(int);
typedef int (WINAPI *pfn_XpTest)(HWND, int);
typedef HRESULT (WINAPI *pfn_CreateCompSC)(void *, void *, const SwapDesc1 *, void *, void **);

/* ---------------- Mock Guest D3D11 / D3D12 / DXGI COM objects ---------------- */
enum {
    THROW_NONE = 0,
    THROW_COPY_SUBRES = 1,
    THROW_D12_WIN_REL = 2,
};

static volatile LONG g_throw_in;
static volatile LONG g_longjmp_tex_rel;
static volatile LONG g_mt_prot;
static volatile LONG g_live_objs;
static volatile LONG g_copy_subres_hits;
static volatile LONG g_d12_win_rel_throws;

static HANDLE g_anim_entered_ev;
static HANDLE g_anim_park_ev;
static volatile LONG g_anim_park_on;
static volatile DWORD g_anim_tid;

typedef struct { void **vt; LONG refs; int kind; } MockObj;
typedef struct { UINT w, h, mips, array, fmt, cs, qs, usage, bind, cpu, misc; } MockTexDesc;

static MockObj *mock_new(void **vt, int kind)
{
    MockObj *o = (MockObj *)calloc(1, sizeof *o);
    o->vt = vt;
    o->refs = 1;
    o->kind = kind;
    InterlockedIncrement(&g_live_objs);
    return o;
}

static ULONG WINAPI mock_addref(MockObj *o)
{
    return (ULONG)InterlockedIncrement(&o->refs);
}

static ULONG WINAPI mock_release(MockObj *o)
{
    if (o->kind == 9 /* win sc */ && InterlockedCompareExchange(&g_throw_in, 0, 0) == THROW_D12_WIN_REL) {
        InterlockedExchange(&g_throw_in, THROW_NONE);
        InterlockedIncrement(&g_d12_win_rel_throws);
        LONG r = InterlockedDecrement(&o->refs);
        if (r == 0) { InterlockedDecrement(&g_live_objs); free(o); }
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    if (o->kind == 7 /* tex */ && InterlockedCompareExchange(&g_longjmp_tex_rel, 0, 0) == 1) {
        InterlockedExchange(&g_longjmp_tex_rel, 0);
        LONG r = InterlockedDecrement(&o->refs);
        if (r == 0) { InterlockedDecrement(&g_live_objs); free(o); }
        longjmp(g_jb, 1);
    }
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        InterlockedDecrement(&g_live_objs);
        free(o);
    }
    return (ULONG)r;
}

static void *g_dev_vt[64];
static void *g_dxgi_dev_vt[16];
static void *g_adap_vt[16];
static void *g_fac_vt[32];
static void *g_ctx_vt[140];
static void *g_mt_vt[16];
static void *g_tex_vt[16];
static void *g_rtv_vt[16];
static void *g_sc_vt[48];
static void *g_d12q_vt[20];
static void *g_d12dev_vt[44];
static void *g_d12res_vt[16];
static void *g_d12fn_vt[16];
static void *g_d12ca_vt[16];
static void *g_d12cl_vt[60];
static void *g_d12dh_vt[16];

static HRESULT WINAPI mock_generic_qi(MockObj *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && guid_eq(iid, &IID_ID3D11Device_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && guid_eq(iid, &IID_IDXGIDevice_)) { *out = mock_new(g_dxgi_dev_vt, 2); return S_OK; }
    if (o->kind == 5 && guid_eq(iid, &IID_ID3D11Multithread_)) { *out = mock_new(g_mt_vt, 6); return S_OK; }
    if (o->kind == 7 && guid_eq(iid, &IID_ID3D11Texture2D_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 9 && (guid_eq(iid, &IID_IDXGISwapChain2_) || guid_eq(iid, &IID_IDXGISwapChain3_))) {
        mock_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 10 && guid_eq(iid, &IID_ID3D12CommandQueue_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 11 && guid_eq(iid, &IID_ID3D12Device_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 12 && guid_eq(iid, &IID_ID3D12Resource_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 13 && guid_eq(iid, &IID_ID3D12Fence_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 14 && guid_eq(iid, &IID_ID3D12CommandAllocator_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 15 && guid_eq(iid, &IID_ID3D12GraphicsCommandList_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 16 && guid_eq(iid, &IID_ID3D12DescriptorHeap_)) { mock_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}

static HRESULT WINAPI mock_dev_create_tex(MockObj *dev, const MockTexDesc *d, const void *init, void **out)
{
    (void)dev; (void)d; (void)init;
    *out = mock_new(g_tex_vt, 7);
    return S_OK;
}
static HRESULT WINAPI mock_dev_create_rtv(MockObj *dev, void *res, const void *d, void **out)
{
    (void)dev; (void)res; (void)d;
    *out = mock_new(g_rtv_vt, 8);
    return S_OK;
}
static UINT WINAPI mock_dev_get_flags(MockObj *dev) { (void)dev; return 0; }
static void WINAPI mock_dev_get_ctx(MockObj *dev, void **out) { (void)dev; *out = mock_new(g_ctx_vt, 5); }
static HRESULT WINAPI mock_dxgidev_get_adapter(MockObj *o, void **out) { (void)o; *out = mock_new(g_adap_vt, 3); return S_OK; }
static HRESULT WINAPI mock_adap_get_parent(MockObj *o, const GUID *iid, void **out)
{
    (void)o;
    if (guid_eq(iid, &IID_IDXGIFactory2_)) { *out = mock_new(g_fac_vt, 4); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_fac_create_sc_hwnd(MockObj *o, void *dev, HWND h, const void *desc, const void *fs, void *ro, void **out)
{
    (void)o; (void)dev; (void)h; (void)desc; (void)fs; (void)ro;
    *out = mock_new(g_sc_vt, 9);
    return S_OK;
}
static HRESULT WINAPI mock_sc_present(MockObj *o, UINT sync, UINT flags) { (void)o; (void)sync; (void)flags; return S_OK; }
static HRESULT WINAPI mock_sc_get_buffer(MockObj *o, UINT i, const GUID *iid, void **out)
{
    (void)o; (void)i;
    if (guid_eq(iid, &IID_ID3D12Resource_)) *out = mock_new(g_d12res_vt, 12);
    else *out = mock_new(g_tex_vt, 7);
    return S_OK;
}
static HRESULT WINAPI mock_sc_resize(MockObj *o, UINT c, UINT w, UINT h, UINT f, UINT fl) { (void)o; (void)c; (void)w; (void)h; (void)f; (void)fl; return S_OK; }
static HRESULT WINAPI mock_sc_set_lat(MockObj *o, UINT m) { (void)o; (void)m; return S_OK; }
static HANDLE WINAPI mock_sc_get_waitable(MockObj *o) { (void)o; return CreateSemaphoreW(NULL, 1, 16, NULL); }
static UINT WINAPI mock_sc_back_idx(MockObj *o) { (void)o; return 0; }
static void WINAPI mock_tex_get_desc(MockObj *o, MockTexDesc *d)
{
    (void)o;
    memset(d, 0, sizeof *d);
    d->w = 64; d->h = 64; d->mips = 1; d->array = 1; d->fmt = 87; d->cs = 1;
}
static void WINAPI mock_ctx_copy_subres(MockObj *o, void *dst, UINT ds, UINT dx, UINT dy, UINT dz, void *src, UINT ss, const void *box)
{
    (void)o; (void)dst; (void)ds; (void)dx; (void)dy; (void)dz; (void)src; (void)ss; (void)box;
    InterlockedIncrement(&g_copy_subres_hits);
    if (InterlockedCompareExchange(&g_throw_in, 0, 0) == THROW_COPY_SUBRES)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
}
static void WINAPI mock_ctx_copy_res(MockObj *o, void *dst, void *src) { (void)o; (void)dst; (void)src; }
static void WINAPI mock_ctx_clear_rtv(MockObj *o, void *rtv, const float *col)
{
    (void)o; (void)rtv; (void)col;
    if (InterlockedCompareExchange(&g_anim_park_on, 0, 0) && GetCurrentThreadId() != g_main_tid) {
        g_anim_tid = GetCurrentThreadId();
        SetEvent(g_anim_entered_ev);
        WaitForSingleObject(g_anim_park_ev, 5000);
    }
}
static void WINAPI mock_mt_enter(MockObj *o) { (void)o; }
static void WINAPI mock_mt_leave(MockObj *o) { (void)o; }
static BOOL WINAPI mock_mt_set_prot(MockObj *o, BOOL b) { (void)o; return (BOOL)InterlockedExchange(&g_mt_prot, b ? 1 : 0); }
static BOOL WINAPI mock_mt_get_prot(MockObj *o) { (void)o; return (BOOL)InterlockedCompareExchange(&g_mt_prot, 0, 0); }

/* D3D12 mocks */
static HRESULT WINAPI mock_d12q_get_dev(MockObj *o, const GUID *iid, void **out) { (void)o; (void)iid; *out = mock_new(g_d12dev_vt, 11); return S_OK; }
static void WINAPI mock_d12q_exec(MockObj *o, UINT n, void *const *l) { (void)o; (void)n; (void)l; }
static HRESULT WINAPI mock_d12q_signal(MockObj *o, void *fn, uint64_t v) { (void)o; (void)fn; (void)v; return S_OK; }
static HRESULT WINAPI mock_d12dev_ca(MockObj *o, UINT t, const GUID *iid, void **out) { (void)o; (void)t; (void)iid; *out = mock_new(g_d12ca_vt, 14); return S_OK; }
static HRESULT WINAPI mock_d12dev_cl(MockObj *o, UINT m, UINT t, void *a, void *p, const GUID *iid, void **out) { (void)o; (void)m; (void)t; (void)a; (void)p; (void)iid; *out = mock_new(g_d12cl_vt, 15); return S_OK; }
static HRESULT WINAPI mock_d12dev_dh(MockObj *o, const void *d, const GUID *iid, void **out) { (void)o; (void)d; (void)iid; *out = mock_new(g_d12dh_vt, 16); return S_OK; }
static void WINAPI mock_d12dev_rtv(MockObj *o, void *r, const void *d, SIZE_T h) { (void)o; (void)r; (void)d; (void)h; }
static HRESULT WINAPI mock_d12dev_res(MockObj *o, const void *hp, UINT hf, const void *rd, UINT st, const void *cv, const GUID *iid, void **out)
{
    (void)o; (void)hp; (void)hf; (void)rd; (void)st; (void)cv; (void)iid;
    *out = mock_new(g_d12res_vt, 12);
    return S_OK;
}
static HRESULT WINAPI mock_d12dev_fence(MockObj *o, uint64_t v, UINT f, const GUID *iid, void **out) { (void)o; (void)v; (void)f; (void)iid; *out = mock_new(g_d12fn_vt, 13); return S_OK; }
static uint64_t WINAPI mock_d12fn_completed(MockObj *o) { (void)o; return ~0ull; }
static HRESULT WINAPI mock_d12fn_set_ev(MockObj *o, uint64_t v, HANDLE e) { (void)o; (void)v; if (e) SetEvent(e); return S_OK; }
static HRESULT WINAPI mock_d12ca_reset(MockObj *o) { (void)o; return S_OK; }
static HRESULT WINAPI mock_d12cl_close(MockObj *o) { (void)o; return S_OK; }
static HRESULT WINAPI mock_d12cl_reset(MockObj *o, void *a, void *p) { (void)o; (void)a; (void)p; return S_OK; }
static void WINAPI mock_d12cl_copy_tex(MockObj *o, const void *d, UINT x, UINT y, UINT z, const void *s, const void *b) { (void)o; (void)d; (void)x; (void)y; (void)z; (void)s; (void)b; }
static void WINAPI mock_d12cl_barrier(MockObj *o, UINT n, const void *b) { (void)o; (void)n; (void)b; }
static void WINAPI mock_d12cl_clear_rtv(MockObj *o, SIZE_T h, const float *c, UINT n, const RECT *r) { (void)o; (void)h; (void)c; (void)n; (void)r; }
static HRESULT WINAPI mock_noop_hr(MockObj *o) { (void)o; return S_OK; }

static void init_vt(void **vt, size_t n)
{
    for (size_t i = 0; i < n; i++) vt[i] = (void *)mock_noop_hr;
    vt[0] = (void *)mock_generic_qi;
    vt[1] = (void *)mock_addref;
    vt[2] = (void *)mock_release;
}

static void init_mock_vtables(void)
{
    init_vt(g_dev_vt, 64);
    g_dev_vt[5] = (void *)mock_dev_create_tex;
    g_dev_vt[9] = (void *)mock_dev_create_rtv;
    g_dev_vt[38] = (void *)mock_dev_get_flags;
    g_dev_vt[40] = (void *)mock_dev_get_ctx;

    init_vt(g_dxgi_dev_vt, 16); g_dxgi_dev_vt[7] = (void *)mock_dxgidev_get_adapter;
    init_vt(g_adap_vt, 16);     g_adap_vt[6] = (void *)mock_adap_get_parent;
    init_vt(g_fac_vt, 32);      g_fac_vt[15] = (void *)mock_fac_create_sc_hwnd;

    init_vt(g_ctx_vt, 140);
    g_ctx_vt[46] = (void *)mock_ctx_copy_subres;
    g_ctx_vt[47] = (void *)mock_ctx_copy_res;
    g_ctx_vt[50] = (void *)mock_ctx_clear_rtv;

    init_vt(g_mt_vt, 16);
    g_mt_vt[3] = (void *)mock_mt_enter;
    g_mt_vt[4] = (void *)mock_mt_leave;
    g_mt_vt[5] = (void *)mock_mt_set_prot;
    g_mt_vt[6] = (void *)mock_mt_get_prot;

    init_vt(g_tex_vt, 16); g_tex_vt[10] = (void *)mock_tex_get_desc;
    init_vt(g_rtv_vt, 16);

    init_vt(g_sc_vt, 48);
    g_sc_vt[8] = (void *)mock_sc_present;
    g_sc_vt[9] = (void *)mock_sc_get_buffer;
    g_sc_vt[13] = (void *)mock_sc_resize;
    g_sc_vt[31] = (void *)mock_sc_set_lat;
    g_sc_vt[33] = (void *)mock_sc_get_waitable;
    g_sc_vt[36] = (void *)mock_sc_back_idx;

    init_vt(g_d12q_vt, 20);
    g_d12q_vt[7] = (void *)mock_d12q_get_dev;
    g_d12q_vt[10] = (void *)mock_d12q_exec;
    g_d12q_vt[14] = (void *)mock_d12q_signal;

    init_vt(g_d12dev_vt, 44);
    g_d12dev_vt[9] = (void *)mock_d12dev_ca;
    g_d12dev_vt[12] = (void *)mock_d12dev_cl;
    g_d12dev_vt[14] = (void *)mock_d12dev_dh;
    g_d12dev_vt[20] = (void *)mock_d12dev_rtv;
    g_d12dev_vt[27] = (void *)mock_d12dev_res;
    g_d12dev_vt[36] = (void *)mock_d12dev_fence;

    init_vt(g_d12res_vt, 16);
    init_vt(g_d12fn_vt, 16);
    g_d12fn_vt[8] = (void *)mock_d12fn_completed;
    g_d12fn_vt[9] = (void *)mock_d12fn_set_ev;
    init_vt(g_d12ca_vt, 16); g_d12ca_vt[8] = (void *)mock_d12ca_reset;
    init_vt(g_d12cl_vt, 60);
    g_d12cl_vt[9] = (void *)mock_d12cl_close;
    g_d12cl_vt[10] = (void *)mock_d12cl_reset;
    g_d12cl_vt[16] = (void *)mock_d12cl_copy_tex;
    g_d12cl_vt[26] = (void *)mock_d12cl_barrier;
    g_d12cl_vt[48] = (void *)mock_d12cl_clear_rtv;
    init_vt(g_d12dh_vt, 16);
}

/* ---------------- 1. Vulkan P0 #1 + P1 #5 + OpenGL P1 #3 ---------------- */
static void test_vulkan_and_opengl_h25(HWND hwnd)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_XpTest pXp = u32 ? (pfn_XpTest)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(pXp != NULL, "TitaniaXpTest missing");
    if (!pXp) return;

    int bits = pXp(hwnd, 17);
    CHECK(bits >= 0, "TitaniaXpTest(17) returned %d", bits);
    if (bits >= 0) {
        CHECK((bits & 0x01) != 0, "H25 P0 #1 failed: vk_nosuspend missing on Win32 external mem/sem/fence (bits=%#x)", bits);
        CHECK((bits & 0x02) != 0, "H25 P1 #5a failed: remote vkAcquireNextImageKHR leaked free_ on poke fail (bits=%#x)", bits);
        CHECK((bits & 0x04) != 0, "H25 P1 #5b failed: remote vkAcquireNextImage2KHR leaked free_ on poke fail (bits=%#x)", bits);
    }

    HDC dc = GetDC(hwnd);
    CHECK(dc != NULL, "GetDC failed");
    if (dc) {
        int gl_ok = pXp((HWND)dc, 19);
        CHECK(gl_ok == 1, "H25 P1 #3 failed: OpenGL swap_buffers post-wait toplevel unmapped check returned %d", gl_ok);
        ReleaseDC(hwnd, dc);
    }
}

/* ---------------- 2. D3DKMT P1 #4 ---------------- */
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO_T;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_T *pAdapters; } KMT_ENUMADAPTERS2_T;
typedef struct { union { UINT hAdapter; void *pAdapter; }; UINT Flags; UINT hDevice; void *pCommandBuffer; UINT CommandBufferSize; void *pAllocationList; UINT AllocationListSize; void *pPatchLocationList; UINT PatchLocationListSize; } KMT_CREATEDEVICE_T;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_T;
typedef struct { UINT hDevice; UINT NodeOrdinal; UINT EngineAffinity; UINT Flags; void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT ClientHint; UINT hContext; void *pCommandBuffer; UINT CommandBufferSize; void *pAllocationList; UINT AllocationListSize; void *pPatchLocationList; UINT PatchLocationListSize; UINT64 CommandBufferOffset; } KMT_CREATECONTEXT_T;
typedef struct { UINT hContext; } KMT_DESTROYCONTEXT_T;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_T;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { UINT64 InitialFenceValue; void *FenceValueCPUVirtualAddress; UINT64 FenceValueGPUVirtualAddress; UINT EngineAffinity; } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_T;
typedef struct { UINT hDevice; KMT_SYNCINFO2_T Info; UINT hSyncObject; } KMT_CREATESYNC2_T;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_T;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags; UINT BroadcastContextCount; UINT BroadcastContext[64]; union { UINT64 FenceValue; HANDLE CpuEventHandle; UINT64 Reserved[8]; }; } KMT_SIG2_T;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; union { struct { UINT64 FenceValue; } Fence; UINT64 Reserved[8]; }; } KMT_WAIT2_T;
typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *kmt_fn)(void *);

typedef struct {
    kmt_fn pWait2;
    UINT hContext;
    UINT hSync;
    HANDLE ready_ev;
    volatile NTSTATUS status;
} KmtWaitArg;

static DWORD WINAPI kmt_wait_worker(LPVOID p)
{
    KmtWaitArg *a = (KmtWaitArg *)p;
    KMT_WAIT2_T w2;
    memset(&w2, 0, sizeof w2);
    w2.hContext = a->hContext;
    w2.ObjectCount = 1;
    w2.ObjectHandleArray[0] = a->hSync;
    w2.Fence.FenceValue = 1;
    SetEvent(a->ready_ev);
    a->status = a->pWait2(&w2);
    return 0;
}

static void test_d3dkmt_h25(void)
{
    HMODULE gdi = LoadLibraryW(L"gdi32.dll");
    kmt_fn pEnum2 = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2") : NULL;
    kmt_fn pCloseAd = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter") : NULL;
    kmt_fn pCreateDev = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice") : NULL;
    kmt_fn pDestroyDev = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice") : NULL;
    kmt_fn pCreateCtx = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateContext") : NULL;
    kmt_fn pDestroyCtx = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyContext") : NULL;
    kmt_fn pCreateSync2 = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2") : NULL;
    kmt_fn pDestroySync = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject") : NULL;
    kmt_fn pSig2 = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject2") : NULL;
    kmt_fn pWait2 = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject2") : NULL;
    CHECK(pEnum2 && pCreateDev && pCreateCtx && pCreateSync2 && pSig2 && pWait2, "D3DKMT exports missing");
    if (!pEnum2 || !pCreateDev || !pCreateCtx || !pCreateSync2 || !pSig2 || !pWait2) return;

    KMT_ADAPTERINFO_T ads[16];
    KMT_ENUMADAPTERS2_T ea = { 16, ads };
    CHECK(pEnum2(&ea) == 0 && ea.NumAdapters >= 1, "EnumAdapters2 failed");
    if (ea.NumAdapters < 1) return;

    KMT_CREATEDEVICE_T cd; memset(&cd, 0, sizeof cd); cd.hAdapter = ads[0].hAdapter;
    CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "CreateDevice failed");
    KMT_CREATECONTEXT_T cc; memset(&cc, 0, sizeof cc); cc.hDevice = cd.hDevice;
    CHECK(pCreateCtx(&cc) == 0 && cc.hContext != 0, "CreateContext failed");
    KMT_CREATESYNC2_T cs; memset(&cs, 0, sizeof cs);
    cs.hDevice = cd.hDevice; cs.Info.Type = 5 /* MONITORED_FENCE */;
    CHECK(pCreateSync2(&cs) == 0 && cs.hSyncObject != 0, "CreateSync2 failed");

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    KmtWaitArg wa = { pWait2, cc.hContext, cs.hSyncObject, ev, (NTSTATUS)0xDEAD };
    HANDLE th = CreateThread(NULL, 0, kmt_wait_worker, &wa, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(ev, 1000);
        Sleep(25); /* let worker enter pthread_cond_wait in kmt_wait_sync_ctx_impl */
        for (int i = 0; i < 4; i++) {
            DWORD sc = SuspendThread(th);
            CHECK(sc == 0, "H25 P1 #4: SuspendThread round %d returned %lu", i, (unsigned long)sc);
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(th, &ctx) != 0, "H25 P1 #4: GetThreadContext round %d failed", i);
            DWORD rc = ResumeThread(th);
            CHECK(rc == 1, "H25 P1 #4: ResumeThread round %d returned %lu", i, (unsigned long)rc);
            Sleep(5);
        }
        KMT_SIG2_T s2; memset(&s2, 0, sizeof s2);
        s2.hContext = cc.hContext; s2.ObjectCount = 1; s2.ObjectHandleArray[0] = cs.hSyncObject; s2.FenceValue = 1;
        CHECK(pSig2(&s2) == 0, "SignalSync2 failed");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H25 P1 #4: WaitSync2 worker did not wake after signal");
        CHECK(wa.status == 0, "H25 P1 #4: WaitSync2 worker status=%#lx", (unsigned long)wa.status);
        CloseHandle(th);
    }
    CloseHandle(ev);

    KMT_DESTROYSYNC_T ds = { cs.hSyncObject }; pDestroySync(&ds);
    KMT_DESTROYCONTEXT_T dc = { cc.hContext }; pDestroyCtx(&dc);
    KMT_DESTROYDEVICE_T dd = { cd.hDevice }; pDestroyDev(&dd);
    KMT_CLOSEADAPTER_T ca = { ads[0].hAdapter }; pCloseAd(&ca);
}

/* ---------------- 3. DComp P1 #6, #7 + RD #5, #6 ---------------- */
static void test_dcomp_h25(HWND hwnd)
{
    HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_DCompCreate pCreate = dcomp ? (pfn_DCompCreate)GetProcAddress(dcomp, "DCompositionCreateDevice") : NULL;
    pfn_DcompTest pTest = dcomp ? (pfn_DcompTest)GetProcAddress(dcomp, "TitaniaDcompTest") : NULL;
    pfn_XpTest pXp = u32 ? (pfn_XpTest)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(pCreate && pTest && pXp, "dcomp/user32 exports missing");
    if (!pCreate || !pTest || !pXp) return;

    pfn_CreateCompSC pCreateSC = (pfn_CreateCompSC)(uintptr_t)pTest(11);
    CHECK(pCreateSC != NULL, "TitaniaDcompTest(11) returned NULL");
    if (!pCreateSC) return;

    MockObj *dev1 = mock_new(g_dev_vt, 1);
    MockObj *dev2 = mock_new(g_dev_vt, 1);
    MockObj *fac = mock_new(g_fac_vt, 4);
    MockObj *d12q = mock_new(g_d12q_vt, 10);

    DCDev *dc1 = NULL, *dc2 = NULL;
    CHECK(pCreate(dev1, &IID_IDCompDevice_, (void **)&dc1) == S_OK && dc1, "DCompCreateDevice(dev1) failed");
    CHECK(pCreate(dev2, &IID_IDCompDevice_, (void **)&dc2) == S_OK && dc2, "DCompCreateDevice(dev2) failed");
    if (!dc1 || !dc2) return;

    /* 3A (P1 #7): SwapChain::present >16 dirty rects heap path + SEH unwind in CopySubresourceRegion */
    SwapDesc1 sd = { 64, 64, 87 /* BGRA */, FALSE, 1, 0, 0x20, 2, 0, 4 /* FLIP_DISCARD */, 1 /* PREMULTIPLIED */, 0 };
    CompSC *sc11 = NULL;
    CHECK(pCreateSC(fac, dev1, &sd, NULL, (void **)&sc11) == S_OK && sc11, "CreateSwapChainForComposition(D3D11) failed");
    if (sc11) {
        RECT dirty[24];
        for (int i = 0; i < 24; i++) { dirty[i].left = i; dirty[i].top = 0; dirty[i].right = i + 2; dirty[i].bottom = 4; }
        PresentParams pp = { 24, dirty, NULL, NULL };
        CHECK(sc11->vt->Present1(sc11, 0, 0, &pp) == S_OK, "first Present1 failed");
        InterlockedExchange(&g_copy_subres_hits, 0);
        InterlockedExchange(&g_throw_in, THROW_COPY_SUBRES);
        for (int r = 0; r < 8; r++) {
            int caught = CATCH_EXC(sc11->vt->Present1(sc11, 0, 0, &pp));
            CHECK(caught == 1, "H25 P1 #7: Present1 dirty_heap SEH round %d not caught", r);
        }
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(g_copy_subres_hits >= 8, "H25 P1 #7: CopySubresourceRegion not hit on >16 dirty rects (%ld)", (long)g_copy_subres_hits);
        CHECK(sc11->vt->Present1(sc11, 0, 0, &pp) == S_OK, "H25 P1 #7: recovery Present1 failed");
    }

    /* 3B (P1 #6): d12_present clears tt_vk_keep_child when old swapchain Release() unwinds via SEH */
    CompSC *sc12 = NULL;
    CHECK(pCreateSC(fac, d12q, &sd, NULL, (void **)&sc12) == S_OK && sc12, "CreateSwapChainForComposition(D3D12) failed");
    DCTgt *tgt1 = NULL; DCVis *vis1 = NULL;
    CHECK(dc1->vt->CreateTargetForHwnd(dc1, hwnd, TRUE, &tgt1) == S_OK && tgt1, "CreateTargetForHwnd failed");
    CHECK(dc1->vt->CreateVisual(dc1, &vis1) == S_OK && vis1, "CreateVisual failed");
    if (sc12 && tgt1 && vis1) {
        CHECK(vis1->vt->SetContent(vis1, sc12) == S_OK, "SetContent(sc12) failed");
        CHECK(tgt1->vt->SetRoot(tgt1, vis1) == S_OK, "SetRoot failed");
        CHECK(dc1->vt->Commit(dc1) == S_OK, "Commit(sc12) failed");
        CHECK(sc12->vt->Present(sc12, 0, 0) == S_OK, "first D3D12 Present failed");
        CHECK(pXp(NULL, 18) == 0, "keep_for should be 0 after first D3D12 Present");

        /* Change format so d12_present recreates d->win (sets tt_vk_keep_child(h) then releases old win) */
        CHECK(sc12->vt->ResizeBuffers(sc12, 0, 64, 64, 28 /* R8G8B8A8_UNORM */, 0) == S_OK, "D3D12 ResizeBuffers failed");
        InterlockedExchange(&g_d12_win_rel_throws, 0);
        InterlockedExchange(&g_throw_in, THROW_D12_WIN_REL);
        int caught = CATCH_EXC(sc12->vt->Present(sc12, 0, 0));
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && g_d12_win_rel_throws == 1, "H25 P1 #6: D3D12 old win Release SEH not caught (caught=%d throws=%ld)", caught, (long)g_d12_win_rel_throws);
        CHECK(pXp(NULL, 18) == 0, "H25 P1 #6: tt_vk_keep_child left armed after d12_present SEH unwind!");
        CHECK(sc12->vt->Present(sc12, 0, 0) == S_OK, "H25 P1 #6: recovery D3D12 Present failed");
        CHECK(pXp(NULL, 18) == 0, "keep_for should be 0 after recovery D3D12 Present");
        vis1->vt->SetContent(vis1, NULL);
        dc1->vt->Commit(dc1);
    }

    /* 3C (RD #5): compose_with else-branch heap-boxes drop across non-SEH longjmp */
    CHECK(pTest(12) == 1, "H25 RD #5: compose_with heap drop across non-SEH longjmp failed");
    DCTgt *tgt2 = NULL; DCVis *root2 = NULL, *c2a = NULL, *c2b = NULL;
    CHECK(dc2->vt->CreateTargetForHwnd(dc2, hwnd, FALSE, &tgt2) == S_OK && tgt2, "CreateTargetForHwnd(dc2) failed");
    CHECK(dc2->vt->CreateVisual(dc2, &root2) == S_OK && root2, "CreateVisual(root2) failed");
    CHECK(dc2->vt->CreateVisual(dc2, &c2a) == S_OK && c2a, "CreateVisual(c2a) failed");
    CHECK(dc2->vt->CreateVisual(dc2, &c2b) == S_OK && c2b, "CreateVisual(c2b) failed");
    if (sc11 && tgt2 && root2 && c2a && c2b) {
        c2a->vt->SetContent(c2a, sc11);
        c2b->vt->SetContent(c2b, sc11);
        root2->vt->AddVisual(root2, c2a, TRUE, NULL);
        root2->vt->AddVisual(root2, c2b, TRUE, NULL);
        tgt2->vt->SetRoot(tgt2, root2);
        CHECK(dc2->vt->Commit(dc2) == S_OK, "H25 RD #5: cross-device Commit failed");
        tgt2->vt->SetRoot(tgt2, NULL);
        CHECK(dc2->vt->Commit(dc2) == S_OK, "H25 RD #5: teardown Commit failed");
    }
    if (c2b) c2b->vt->Release(c2b);
    if (c2a) c2a->vt->Release(c2a);
    if (root2) root2->vt->Release(root2);
    if (tgt2) tgt2->vt->Release(tgt2);

    /* 3D (RD #6): animator_main UnwindUndo resets animator_runs & drops target holds on TerminateThread */
    g_anim_entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_anim_park_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (sc11 && tgt1 && vis1 && g_anim_entered_ev && g_anim_park_ev) {
        InterlockedExchange(&g_mt_prot, 0);
        vis1->vt->SetContent(vis1, sc11);
        DCAnim *anim1 = NULL;
        CHECK(dc1->vt->CreateAnimation(dc1, &anim1) == S_OK && anim1, "CreateAnimation 1 failed");
        if (anim1) {
            anim1->vt->AddCubic(anim1, 0.0, 0.0f, 10.0f, 0.0f, 0.0f);
            anim1->vt->End(anim1, 2.0, 1.0f);
            vis1->vt->SetOffsetXA(vis1, anim1);
            g_anim_tid = 0;
            ResetEvent(g_anim_entered_ev);
            ResetEvent(g_anim_park_ev);
            InterlockedExchange(&g_anim_park_on, 1);
            CHECK(dc1->vt->Commit(dc1) == S_OK, "Commit animation 1 failed");
            DWORD wr = WaitForSingleObject(g_anim_entered_ev, 1500);
            CHECK(wr == WAIT_OBJECT_0 && g_anim_tid != 0 && g_anim_tid != g_main_tid,
                  "H25 RD #6: animator thread did not enter ClearRTV (wr=%lu tid=%lu)", (unsigned long)wr, (unsigned long)g_anim_tid);
            if (wr == WAIT_OBJECT_0 && g_anim_tid) {
                HANDLE hAnim = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, g_anim_tid);
                CHECK(hAnim != NULL, "OpenThread(animator) failed");
                if (hAnim) {
                    CHECK(TerminateThread(hAnim, 1) != 0, "TerminateThread(animator) failed");
                    CHECK(WaitForSingleObject(hAnim, 2000) == WAIT_OBJECT_0, "terminated animator thread did not exit");
                    CloseHandle(hAnim);
                }
                InterlockedExchange(&g_anim_park_on, 0);
                CHECK(pTest(5) == 0, "H25 RD #6: animator_runs stuck at %lld after TerminateThread!", (long long)pTest(5));

                /* Verify a fresh animator thread spawns on the next animated Commit */
                int64_t turns_before = pTest(7);
                DCAnim *anim2 = NULL;
                CHECK(dc1->vt->CreateAnimation(dc1, &anim2) == S_OK && anim2, "CreateAnimation 2 failed");
                if (anim2) {
                    anim2->vt->AddCubic(anim2, 0.0, 0.0f, 5.0f, 0.0f, 0.0f);
                    anim2->vt->End(anim2, 0.04, 1.0f);
                    vis1->vt->SetOffsetYA(vis1, anim2);
                    CHECK(dc1->vt->Commit(dc1) == S_OK, "H25 RD #6: Commit animation 2 failed");
                    int64_t turns_after = turns_before;
                    for (int i = 0; i < 60; i++) {
                        turns_after = pTest(7);
                        if (turns_after > turns_before) break;
                        Sleep(10);
                    }
                    CHECK(turns_after > turns_before, "H25 RD #6: fresh animator thread did not start after TerminateThread (before=%lld after=%lld)",
                          (long long)turns_before, (long long)turns_after);
                    anim2->vt->Release(anim2);
                }
            }
            InterlockedExchange(&g_anim_park_on, 0);
            SetEvent(g_anim_park_ev);
            anim1->vt->Release(anim1);
        }
    }

    if (tgt1) tgt1->vt->SetRoot(tgt1, NULL);
    dc1->vt->Commit(dc1);
    if (vis1) vis1->vt->Release(vis1);
    if (tgt1) tgt1->vt->Release(tgt1);
    if (sc12) sc12->vt->Release(sc12);
    if (sc11) sc11->vt->Release(sc11);
    dc2->vt->Release(dc2);
    dc1->vt->Release(dc1);
    mock_release(d12q);
    mock_release(fac);
    mock_release(dev2);
    mock_release(dev1);
    for (int i = 0; i < 100 && pTest(5) != 0; i++) Sleep(10);
    CHECK(pTest(5) == 0, "animator still running after teardown");
    if (g_anim_entered_ev) CloseHandle(g_anim_entered_ev);
    if (g_anim_park_ev) CloseHandle(g_anim_park_ev);
    /* Note: TerminateThread on animator intentionally skips guest COM Release in at_end=true, so
     * do not assert g_live_objs == 0 after TerminateThread; RD #5's longjmp path was exercised cleanly. */
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    init_mock_vtables();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H25GfxP0Win";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"H25GfxP0", WS_OVERLAPPEDWINDOW,
                                10, 10, 128, 128, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        ShowWindow(hwnd, SW_SHOW);
        test_vulkan_and_opengl_h25(hwnd);
        test_d3dkmt_h25();
        test_dcomp_h25(hwnd);
        DestroyWindow(hwnd);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        printf("TEST_H25_GFX_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H25_GFX_P0_1440 OK\n");
    return 0;
}
