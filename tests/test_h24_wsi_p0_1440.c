/*
 * Hunt-24 WSI/GFX P0 (#1, #2) + P1 (#3) regression tests:
 *   1. DComp guest D3D11/DXGI COM vtables routed via tt::AppCall, never under dcomp::lock,
 *      and guarded with tt::UnwindUndo (Ctx MT Leave, t->presenting, t->in_present, local refs).
 *   2. Vulkan WSI WSI_PENDING swapchain slot races with vkDestroySurfaceKHR, vkDestroyDevice,
 *      and DestroyWindow (no live-slot overwrite, proper cleanup, destroyed flag preserved).
 *   3. Vulkan vk_nosuspend around host ICD calls in surface_table_full, vkDestroySurfaceKHR,
 *      vkDestroyDevice, make_images, and rswap_free.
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

#define TEST_EXC_CODE 0xE0001440u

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

/* ---------------- DComp minimal C COM interfaces ---------------- */
static const GUID IID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IDCompDevice_ = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_ID3D11Device_ = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Multithread_ = { 0x9b7e4e00, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };
static const GUID IID_ID3D11Texture2D_ = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID IID_IDXGIDevice_ = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_IDXGIFactory2_ = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID IID_IDXGISwapChain2_ = { 0xa8be2ac4, 0x199f, 0x4946, { 0xb3, 0x31, 0x79, 0x59, 0x9f, 0xb9, 0x8d, 0xe7 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

typedef struct DCDev DCDev;
typedef struct DCTgt DCTgt;
typedef struct DCVis DCVis;
typedef struct DCSurf DCSurf;
typedef struct DCAnim DCAnim;

typedef struct {
    HRESULT (WINAPI *QI)(DCDev *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCDev *);
    ULONG (WINAPI *Release)(DCDev *);
    HRESULT (WINAPI *Commit)(DCDev *);
    HRESULT (WINAPI *WaitForCommitCompletion)(DCDev *);
    HRESULT (WINAPI *GetFrameStatistics)(DCDev *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(DCDev *, HWND, BOOL, DCTgt **);
    HRESULT (WINAPI *CreateVisual)(DCDev *, DCVis **);
    HRESULT (WINAPI *CreateSurface)(DCDev *, UINT, UINT, UINT, UINT, DCSurf **);
    HRESULT (WINAPI *CreateVirtualSurface)(DCDev *, UINT, UINT, UINT, UINT, void **);
    void *pad[15];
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
} DCVisVt;
struct DCVis { const DCVisVt *vt; };

typedef struct {
    HRESULT (WINAPI *QI)(DCSurf *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCSurf *);
    ULONG (WINAPI *Release)(DCSurf *);
    HRESULT (WINAPI *BeginDraw)(DCSurf *, const RECT *, const GUID *, void **, POINT *);
    HRESULT (WINAPI *EndDraw)(DCSurf *);
} DCSurfVt;
struct DCSurf { const DCSurfVt *vt; };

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

typedef HRESULT (WINAPI *pfn_DCompCreate)(void *, const GUID *, void **);
typedef int64_t (WINAPI *pfn_DcompTest)(int);
typedef int (WINAPI *pfn_XpTest)(HWND, int);

/* ---------------- Mock Guest D3D11 / DXGI COM objects ---------------- */
enum { THROW_NONE = 0, THROW_CLEAR_RTV = 1, THROW_PRESENT = 2, THROW_CREATE_TEX = 3 };

static DCVis *g_reenter_vis;
static volatile LONG g_reenter_on;
static volatile LONG g_reenter_hits;
static volatile LONG g_throw_in;
static volatile LONG g_mt_prot;
static volatile LONG g_mt_enters;
static volatile LONG g_mt_leaves;
static volatile LONG g_mt_depth;
static volatile LONG g_present_cnt;
static volatile LONG g_get_flags_cnt;
static volatile LONG g_set_prot_cnt;
static volatile LONG g_live_objs;

static void maybe_reenter(void)
{
    if (!InterlockedCompareExchange(&g_reenter_on, 0, 0)) return;
    /* Exercises tt::AppCall (host->guest->host stack transition) AND proves dcomp::lock is NOT held! */
    (void)GetCurrentThreadId();
    (void)GetTickCount();
    if (g_reenter_vis && GetCurrentThreadId() == g_main_tid) {
        g_reenter_vis->vt->SetOffsetX(g_reenter_vis, 0.0f);
    }
    InterlockedIncrement(&g_reenter_hits);
}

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
    maybe_reenter();
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI mock_release(MockObj *o)
{
    maybe_reenter();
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

static HRESULT WINAPI mock_generic_qi(MockObj *o, const GUID *iid, void **out)
{
    maybe_reenter();
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 /* dev */ && guid_eq(iid, &IID_ID3D11Device_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 /* dev */ && guid_eq(iid, &IID_IDXGIDevice_)) { *out = mock_new(g_dxgi_dev_vt, 2); return S_OK; }
    if (o->kind == 5 /* ctx */ && guid_eq(iid, &IID_ID3D11Multithread_)) { *out = mock_new(g_mt_vt, 6); return S_OK; }
    if (o->kind == 7 /* tex */ && guid_eq(iid, &IID_ID3D11Texture2D_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 9 /* sc */ && guid_eq(iid, &IID_IDXGISwapChain2_)) { mock_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}

static HRESULT WINAPI mock_dev_create_tex(MockObj *dev, const MockTexDesc *d, const void *init, void **out)
{
    (void)dev; (void)d; (void)init;
    maybe_reenter();
    if (InterlockedCompareExchange(&g_throw_in, 0, 0) == THROW_CREATE_TEX)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    *out = mock_new(g_tex_vt, 7);
    return S_OK;
}
static HRESULT WINAPI mock_dev_create_rtv(MockObj *dev, void *res, const void *d, void **out)
{
    (void)dev; (void)res; (void)d;
    maybe_reenter();
    *out = mock_new(g_rtv_vt, 8);
    return S_OK;
}
static UINT WINAPI mock_dev_get_flags(MockObj *dev)
{
    (void)dev;
    maybe_reenter();
    InterlockedIncrement(&g_get_flags_cnt);
    return 0; /* multithreaded-capable */
}
static void WINAPI mock_dev_get_ctx(MockObj *dev, void **out)
{
    (void)dev;
    maybe_reenter();
    *out = mock_new(g_ctx_vt, 5);
}

static HRESULT WINAPI mock_dxgidev_get_adapter(MockObj *o, void **out)
{
    (void)o;
    maybe_reenter();
    *out = mock_new(g_adap_vt, 3);
    return S_OK;
}
static HRESULT WINAPI mock_adap_get_parent(MockObj *o, const GUID *iid, void **out)
{
    (void)o;
    maybe_reenter();
    if (guid_eq(iid, &IID_IDXGIFactory2_)) { *out = mock_new(g_fac_vt, 4); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mock_fac_create_sc_hwnd(MockObj *o, void *dev, HWND h, const void *desc, const void *fs, void *ro, void **out)
{
    (void)o; (void)dev; (void)h; (void)desc; (void)fs; (void)ro;
    maybe_reenter();
    *out = mock_new(g_sc_vt, 9);
    return S_OK;
}

static void WINAPI mock_ctx_copy_subres(MockObj *ctx, void *dst, UINT ds, UINT dx, UINT dy, UINT dz, void *src, UINT ss, const void *box)
{
    (void)ctx; (void)dst; (void)ds; (void)dx; (void)dy; (void)dz; (void)src; (void)ss; (void)box;
    maybe_reenter();
}
static void WINAPI mock_ctx_copy_res(MockObj *ctx, void *dst, void *src)
{
    (void)ctx; (void)dst; (void)src;
    maybe_reenter();
}
static void WINAPI mock_ctx_clear_rtv(MockObj *ctx, void *rtv, const float *col)
{
    (void)ctx; (void)rtv; (void)col;
    maybe_reenter();
    if (InterlockedCompareExchange(&g_throw_in, 0, 0) == THROW_CLEAR_RTV)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
}

static void WINAPI mock_mt_enter(MockObj *mt)
{
    (void)mt;
    maybe_reenter();
    InterlockedIncrement(&g_mt_enters);
    InterlockedIncrement(&g_mt_depth);
}
static void WINAPI mock_mt_leave(MockObj *mt)
{
    (void)mt;
    maybe_reenter();
    InterlockedIncrement(&g_mt_leaves);
    InterlockedDecrement(&g_mt_depth);
}
static BOOL WINAPI mock_mt_set_prot(MockObj *mt, BOOL on)
{
    (void)mt;
    maybe_reenter();
    InterlockedIncrement(&g_set_prot_cnt);
    return (BOOL)InterlockedExchange(&g_mt_prot, on ? 1 : 0);
}
static BOOL WINAPI mock_mt_get_prot(MockObj *mt)
{
    (void)mt;
    maybe_reenter();
    return (BOOL)InterlockedCompareExchange(&g_mt_prot, 0, 0);
}

static void WINAPI mock_tex_get_desc(MockObj *tex, MockTexDesc *d)
{
    (void)tex;
    maybe_reenter();
    memset(d, 0, sizeof *d);
    d->w = 64; d->h = 64; d->mips = 1; d->array = 1; d->fmt = 87; d->cs = 1; d->bind = 0x28;
}

static HRESULT WINAPI mock_sc_present(MockObj *sc, UINT sync, UINT flags)
{
    (void)sc; (void)sync; (void)flags;
    maybe_reenter();
    if (InterlockedCompareExchange(&g_throw_in, 0, 0) == THROW_PRESENT)
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    InterlockedIncrement(&g_present_cnt);
    return S_OK;
}
static HRESULT WINAPI mock_sc_get_buffer(MockObj *sc, UINT idx, const GUID *iid, void **out)
{
    (void)sc; (void)idx; (void)iid;
    maybe_reenter();
    *out = mock_new(g_tex_vt, 7);
    return S_OK;
}
static HRESULT WINAPI mock_sc_resize(MockObj *sc, UINT cnt, UINT w, UINT h, UINT fmt, UINT fl)
{
    (void)sc; (void)cnt; (void)w; (void)h; (void)fmt; (void)fl;
    maybe_reenter();
    return S_OK;
}
static HRESULT WINAPI mock_sc2_set_lat(MockObj *sc, UINT n)
{
    (void)sc; (void)n;
    maybe_reenter();
    return S_OK;
}
static HANDLE WINAPI mock_sc2_get_wait(MockObj *sc)
{
    (void)sc;
    maybe_reenter();
    return CreateSemaphoreW(NULL, 1, 4, NULL);
}

static void init_mock_vtables(void)
{
    void **all[] = { g_dev_vt, g_dxgi_dev_vt, g_adap_vt, g_fac_vt, g_ctx_vt, g_mt_vt, g_tex_vt, g_rtv_vt, g_sc_vt };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        all[i][0] = (void *)mock_generic_qi;
        all[i][1] = (void *)mock_addref;
        all[i][2] = (void *)mock_release;
    }
    g_dev_vt[5] = (void *)mock_dev_create_tex;
    g_dev_vt[9] = (void *)mock_dev_create_rtv;
    g_dev_vt[38] = (void *)mock_dev_get_flags;
    g_dev_vt[40] = (void *)mock_dev_get_ctx;

    g_dxgi_dev_vt[7] = (void *)mock_dxgidev_get_adapter;
    g_adap_vt[6] = (void *)mock_adap_get_parent;
    g_fac_vt[15] = (void *)mock_fac_create_sc_hwnd;

    g_ctx_vt[46] = (void *)mock_ctx_copy_subres;
    g_ctx_vt[47] = (void *)mock_ctx_copy_res;
    g_ctx_vt[50] = (void *)mock_ctx_clear_rtv;

    g_mt_vt[3] = (void *)mock_mt_enter;
    g_mt_vt[4] = (void *)mock_mt_leave;
    g_mt_vt[5] = (void *)mock_mt_set_prot;
    g_mt_vt[6] = (void *)mock_mt_get_prot;

    g_tex_vt[10] = (void *)mock_tex_get_desc;

    g_sc_vt[8] = (void *)mock_sc_present;
    g_sc_vt[9] = (void *)mock_sc_get_buffer;
    g_sc_vt[13] = (void *)mock_sc_resize;
    g_sc_vt[31] = (void *)mock_sc2_set_lat;
    g_sc_vt[33] = (void *)mock_sc2_get_wait;
}

static void test_dcomp_p0(HWND hwnd)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    CHECK(dc_mod != NULL, "LoadLibraryW(dcomp.dll) failed");
    if (!dc_mod) return;
    pfn_DCompCreate pCreate = (pfn_DCompCreate)GetProcAddress(dc_mod, "DCompositionCreateDevice");
    pfn_DcompTest pTest = (pfn_DcompTest)GetProcAddress(dc_mod, "TitaniaDcompTest");
    CHECK(pCreate != NULL, "DCompositionCreateDevice missing");
    if (!pCreate) return;

    MockObj *dev = mock_new(g_dev_vt, 1);
    DCDev *dc = NULL;
    HRESULT hr = pCreate(dev, &IID_IDCompDevice_, (void **)&dc);
    CHECK(hr == S_OK && dc != NULL, "DCompositionCreateDevice failed hr=%#lx", (unsigned long)hr);
    if (!dc) { mock_release(dev); return; }

    DCTgt *tgt = NULL;
    DCVis *vis = NULL;
    DCSurf *surf = NULL;
    CHECK(dc->vt->CreateTargetForHwnd(dc, hwnd, TRUE, &tgt) == S_OK && tgt != NULL, "CreateTargetForHwnd failed");
    CHECK(dc->vt->CreateVisual(dc, &vis) == S_OK && vis != NULL, "CreateVisual failed");
    CHECK(dc->vt->CreateSurface(dc, 64, 64, 87, 1, &surf) == S_OK && surf != NULL, "CreateSurface failed");
    if (!tgt || !vis || !surf) return;

    /* Normal draw + compose with DComp re-entry enabled from every guest COM vtable method */
    void *tex = NULL;
    POINT off = { 0, 0 };
    CHECK(surf->vt->BeginDraw(surf, NULL, &IID_ID3D11Texture2D_, &tex, &off) == S_OK && tex != NULL, "BeginDraw failed");
    if (tex) mock_release((MockObj *)tex);
    CHECK(surf->vt->EndDraw(surf) == S_OK, "EndDraw failed");
    CHECK(vis->vt->SetContent(vis, surf) == S_OK, "SetContent failed");
    CHECK(tgt->vt->SetRoot(tgt, vis) == S_OK, "SetRoot failed");

    g_reenter_vis = vis;
    InterlockedExchange(&g_mt_prot, 1);
    InterlockedExchange(&g_reenter_on, 1);

    /* 1A: Commit exercises Ctx, collect, target_chain, ClearRenderTargetView, CopySubresourceRegion, Present */
    CHECK(dc->vt->Commit(dc) == S_OK, "Commit #1 failed");
    CHECK(g_present_cnt == 1, "expected 1 present, got %ld", (long)g_present_cnt);
    CHECK(g_reenter_hits > 5, "expected guest COM re-entry hits, got %ld", (long)g_reenter_hits);
    CHECK(g_mt_depth == 0 && g_mt_enters > 0 && g_mt_enters == g_mt_leaves,
          "MT unbalanced after Commit #1: depth=%ld enters=%ld leaves=%ld",
          (long)g_mt_depth, (long)g_mt_enters, (long)g_mt_leaves);

    /* 1B: SEH unwind inside ClearRenderTargetView -> Ctx MT_Leave + t->presenting unwound cleanly */
    vis->vt->SetOffsetX(vis, 1.0f);
    InterlockedExchange(&g_throw_in, THROW_CLEAR_RTV);
    int caught1 = CATCH_EXC(dc->vt->Commit(dc));
    InterlockedExchange(&g_throw_in, THROW_NONE);
    CHECK(caught1 == 1, "SEH exception in ClearRenderTargetView not caught");
    CHECK(g_mt_depth == 0 && g_mt_enters == g_mt_leaves,
          "Ctx UnwindUndo leaked MT lock: depth=%ld enters=%ld leaves=%ld",
          (long)g_mt_depth, (long)g_mt_enters, (long)g_mt_leaves);

    /* Next Commit must NOT block 500ms on wedged t->presenting */
    DWORD t0 = GetTickCount();
    vis->vt->SetOffsetX(vis, 2.0f);
    CHECK(dc->vt->Commit(dc) == S_OK, "Commit after ClearRTV SEH failed");
    DWORD dt1 = GetTickCount() - t0;
    CHECK(dt1 < 300, "Commit after ClearRTV SEH stalled %lu ms (t->presenting wedged?)", (unsigned long)dt1);
    CHECK(g_present_cnt == 2, "expected 2 presents after recovery, got %ld", (long)g_present_cnt);

    /* 1C: SEH unwind inside IDXGISwapChain::Present -> t->presenting + t->in_present unwound cleanly */
    vis->vt->SetOffsetX(vis, 3.0f);
    InterlockedExchange(&g_throw_in, THROW_PRESENT);
    int caught2 = CATCH_EXC(dc->vt->Commit(dc));
    InterlockedExchange(&g_throw_in, THROW_NONE);
    CHECK(caught2 == 1, "SEH exception in Present not caught");

    t0 = GetTickCount();
    vis->vt->SetOffsetX(vis, 4.0f);
    CHECK(dc->vt->Commit(dc) == S_OK, "Commit after Present SEH failed");
    DWORD dt2 = GetTickCount() - t0;
    CHECK(dt2 < 300, "Commit after Present SEH stalled %lu ms (t->presenting wedged?)", (unsigned long)dt2);
    CHECK(g_present_cnt == 3, "expected 3 presents after Present SEH recovery, got %ld", (long)g_present_cnt);
    if (pTest) {
        int64_t stats = pTest(1);
        CHECK(stats >= 0 && (stats >> 32) == 0, "overlaps non-zero after Present SEH: %lld", (long long)(stats >> 32));
    }

    /* 1D: Animation triggers animate() -> DEV_GetCreationFlags + SetMultithreadProtected off dcomp::lock */
    DCAnim *anim = NULL;
    CHECK(dc->vt->CreateAnimation(dc, &anim) == S_OK && anim != NULL, "CreateAnimation failed");
    if (anim) {
        InterlockedExchange(&g_mt_prot, 0);
        CHECK(anim->vt->AddCubic(anim, 0.0, 0.0f, 10.0f, 0.0f, 0.0f) == S_OK, "AddCubic failed");
        CHECK(anim->vt->End(anim, 0.03, 1.0f) == S_OK, "Animation::End failed");
        CHECK(vis->vt->SetOffsetXA(vis, anim) == S_OK, "SetOffsetXA failed");
        CHECK(dc->vt->Commit(dc) == S_OK, "Commit with animation failed");
        CHECK(g_get_flags_cnt >= 1, "DEV_GetCreationFlags not invoked by animate()");
        CHECK(g_set_prot_cnt >= 1 && g_mt_prot == 1, "SetMultithreadProtected(TRUE) not invoked by animate()");
        anim->vt->Release(anim);
    }

    /* Tear down target/visual/surface/device and wait for animator exit, verify zero leaked mock COM objects */
    InterlockedExchange(&g_reenter_on, 0);
    g_reenter_vis = NULL;
    tgt->vt->SetRoot(tgt, NULL);
    dc->vt->Commit(dc);
    tgt->vt->Release(tgt);
    vis->vt->Release(vis);
    surf->vt->Release(surf);
    dc->vt->Release(dc);
    mock_release(dev);
    if (pTest) {
        for (int i = 0; i < 100 && pTest(5) != 0; i++) Sleep(10);
    }
    CHECK(g_live_objs == 0, "leaked %ld mock COM objects after DComp teardown", (long)g_live_objs);
}

static void test_vulkan_wsi_p0_p1(HWND hwnd)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_XpTest pXp = u32 ? (pfn_XpTest)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(pXp != NULL, "TitaniaXpTest export missing from user32.dll");
    if (!pXp) return;
    int bits = pXp(hwnd, 16);
    CHECK(bits >= 0, "TitaniaXpTest(16) returned %d (ensure TITANIA_TEST_HOOKS=1)", bits);
    if (bits >= 0) {
        CHECK((bits & 0x01) != 0, "H24 #2a failed: WSI_PENDING vs wsi_surface_destroyed slot race (bits=%#x)", bits);
        CHECK((bits & 0x02) != 0, "H24 #2b failed: WSI_PENDING vs wsi_device_destroyed slot race (bits=%#x)", bits);
        CHECK((bits & 0x04) != 0, "H24 #2c failed: WSI_PENDING vs wsi_window_destroying missed destroy (bits=%#x)", bits);
        CHECK((bits & 0x08) != 0, "H24 #3a failed: vk_nosuspend missing in surface_table_full/vkDestroySurfaceKHR/vkDestroyDevice (bits=%#x)", bits);
        CHECK((bits & 0x10) != 0, "H24 #3b failed: vk_nosuspend missing in make_images/rswap_free (bits=%#x)", bits);
    }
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
    wc.lpszClassName = L"H24WsiP0Win";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"H24WsiP0", WS_OVERLAPPEDWINDOW,
                                10, 10, 128, 128, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        test_dcomp_p0(hwnd);
        test_vulkan_wsi_p0_p1(hwnd);
        DestroyWindow(hwnd);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        printf("TEST_H24_WSI_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_WSI_P0_1440 OK\n");
    return 0;
}
