/*
 * Bug Hunt 26 GFX P0 + P2 regression tests:
 *   1. D2D1 guest D3D11/DXGI COM vtable calls wrapped in tt::AppCall, executed off FLock
 *      (proven via cross-thread FLock acquisition inside guest COM hooks), and guarded with
 *      tt::UnwindUndo / tt::CallRefs across SEH unwinds (zero lock/ref/staging leaks).
 *   2. GDI+ GdipGetImagePalette & GdipSetImagePalette reject ImageTypeMetafile with
 *      GenericError (matching Win11), while still working on bitmaps.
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

#define TEST_EXC_CODE 0xE0002640u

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

/* ---------------- GUIDs ---------------- */
static const GUID IID_IUnknown_              = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory1_         = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Device2_          = { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } };
static const GUID IID_ID2D1GdiInteropRT_     = { 0xe0db51c3, 0x6f77, 0x4bae, { 0xb3, 0xd5, 0xe4, 0x75, 0x09, 0xb3, 0x58, 0x38 } };
static const GUID IID_ID3D11Device_          = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_         = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_  = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_ID3D11Texture2D_       = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID IID_IDXGISurface_          = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec } };
static const GUID IID_IDXGIDevice_           = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID CLSID_D2D1Posterize_       = { 0x2188945e, 0x33a3, 0x4366, { 0xb7, 0xbc, 0x08, 0x6b, 0xd0, 0x2d, 0x08, 0x84 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* ---------------- Minimal D2D1 C vtable call helpers ---------------- */
typedef struct { UINT32 format; UINT32 alphaMode; } D2D_PF;
typedef struct { UINT32 width, height; } D2D_SIZE_U;
typedef struct { float left, top, right, bottom; } D2D_RECT_F;
typedef struct { UINT32 left, top, right, bottom; } D2D_RECT_U;
typedef struct { UINT32 x, y; } D2D_POINT_2U;
typedef struct { float x, y; } D2D_POINT_2F;
typedef struct { float r, g, b, a; } D2D_COLOR_F;
typedef struct { UINT32 pitch; BYTE *bits; } D2D_MAPPED;
typedef struct {
    D2D_PF pixelFormat;
    float dpiX, dpiY;
    UINT32 bitmapOptions;
    void *colorContext;
} D2D_BMP_PROPS1;

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

/* ---------------- Cross-thread FLock probe ---------------- */
static void *g_flock_probe_dev;   /* ID2D1Device* */
static HANDLE g_probe_go, g_probe_done, g_probe_stop;
static volatile LONG g_probe_ok;
static volatile LONG g_probe_runs;

static DWORD WINAPI flock_probe_thread(void *arg)
{
    (void)arg;
    HANDLE hs[2] = { g_probe_go, g_probe_stop };
    for (;;) {
        DWORD w = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
        if (w != WAIT_OBJECT_0) break;
        void *d = g_flock_probe_dev;
        if (d) {
            /* ID2D1Device::GetMaximumTextureMemory (slot 7) acquires FLock! */
            UINT64 m = ((UINT64 (WINAPI *)(void *))vt_slot(d, 7))(d);
            (void)m;
            InterlockedIncrement(&g_probe_ok);
        }
        SetEvent(g_probe_done);
    }
    return 0;
}

static void assert_flock_free(const char *where)
{
    if (!g_flock_probe_dev || GetCurrentThreadId() != g_main_tid) return;
    /* Re-enter host exports on the same thread first (proves tt::AppCall stack safety on x64). */
    (void)GetCurrentThreadId();
    (void)GetTickCount();
    /* Acquire FLock from a DIFFERENT thread: deadlocks/times out if main thread holds FLock! */
    LONG before = InterlockedCompareExchange(&g_probe_ok, 0, 0);
    ResetEvent(g_probe_done);
    SetEvent(g_probe_go);
    DWORD w = WaitForSingleObject(g_probe_done, 2000);
    InterlockedIncrement(&g_probe_runs);
    CHECK(w == WAIT_OBJECT_0 && InterlockedCompareExchange(&g_probe_ok, 0, 0) == before + 1,
          "FLock held across guest COM call in %s (wait=%lu)", where, (unsigned long)w);
}

/* ---------------- Mock Guest D3D11 / DXGI COM objects ---------------- */
enum {
    THROW_NONE = 0,
    THROW_CREATE_TEX = 1,
    THROW_MAP = 2,
    THROW_UPDATE = 3,
    THROW_COPY_RES = 4,
    THROW_REMOVED = 5,
    THROW_SWAP_STATE = 6,
    THROW_QI_DXGI = 7,
};

static volatile LONG g_live_objs;
static volatile LONG g_throw_in;
static volatile LONG g_check_flock;
static volatile LONG g_map_balance;
static volatile LONG g_state_depth;
static volatile LONG g_hook_hits;

typedef struct { UINT w, h, mips, array, fmt, cs, qs, usage, bind, cpu, misc; } MockTexDesc;
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MockMapped;

typedef struct MockObj {
    void **vt;
    LONG refs;
    int kind;
    struct MockObj *dev;
    MockTexDesc td;
    BYTE *pixels;
} MockObj;

static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_tex_vt[16];
static void *g_res_vt[16];

static MockObj *mock_new(void **vt, int kind, MockObj *dev)
{
    MockObj *o = (MockObj *)calloc(1, sizeof *o);
    o->vt = vt;
    o->refs = 1;
    o->kind = kind;
    o->dev = dev;
    InterlockedIncrement(&g_live_objs);
    return o;
}

static void hook_enter(const char *where, int throw_tag)
{
    InterlockedIncrement(&g_hook_hits);
    if (InterlockedCompareExchange(&g_check_flock, 0, 0))
        assert_flock_free(where);
    if (throw_tag && InterlockedCompareExchange(&g_throw_in, 0, 0) == throw_tag) {
        InterlockedExchange(&g_throw_in, THROW_NONE);
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
}

static ULONG WINAPI mock_addref(MockObj *o)
{
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI mock_release(MockObj *o)
{
    if (InterlockedCompareExchange(&g_check_flock, 0, 0))
        assert_flock_free("Release");
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        free(o->pixels);
        free(o);
        InterlockedDecrement(&g_live_objs);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mock_qi(MockObj *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IDXGIDevice_)) hook_enter("QI(IDXGIDevice)", THROW_QI_DXGI);
    else hook_enter("QI", THROW_NONE);
    if (guid_eq(iid, &IID_IUnknown_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) {
        mock_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_)) {
        mock_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 3 && (guid_eq(iid, &IID_ID3D11Texture2D_) || guid_eq(iid, &IID_IDXGISurface_))) {
        mock_addref(o); *out = o; return S_OK;
    }
    return E_NOINTERFACE;
}

/* ID3D11Device slots */
static HRESULT WINAPI mock_create_buf(MockObj *d, const void *desc, const void *init, void **out)
{
    (void)desc; (void)init;
    hook_enter("CreateBuffer", THROW_NONE);
    MockObj *b = mock_new(g_res_vt, 4, d);
    b->pixels = (BYTE *)calloc(1, 256 * 1024);
    *out = b;
    return S_OK;
}
static HRESULT WINAPI mock_create_tex2d(MockObj *d, const MockTexDesc *td, const void *init, void **out)
{
    (void)init;
    hook_enter("CreateTexture2D", THROW_CREATE_TEX);
    MockObj *t = mock_new(g_tex_vt, 3, d);
    t->td = *td;
    size_t sz = (size_t)(td->w ? td->w : 1) * (size_t)(td->h ? td->h : 1) * 16u;
    if (sz > 4 * 1024 * 1024) sz = 4 * 1024 * 1024;
    t->pixels = (BYTE *)calloc(1, sz);
    *out = t;
    return S_OK;
}
static HRESULT WINAPI mock_create_view(MockObj *d, void *res, const void *desc, void **out)
{
    (void)res; (void)desc;
    hook_enter("CreateView", THROW_NONE);
    *out = mock_new(g_res_vt, 5, d);
    return S_OK;
}
static HRESULT WINAPI mock_create_shader(MockObj *d, const void *code, SIZE_T n, void *cl, void **out)
{
    (void)code; (void)n; (void)cl;
    hook_enter("CreateShader", THROW_NONE);
    *out = mock_new(g_res_vt, 6, d);
    return S_OK;
}
static HRESULT WINAPI mock_create_state_obj(MockObj *d, const void *desc, void **out)
{
    (void)desc;
    hook_enter("CreateStateObj", THROW_NONE);
    *out = mock_new(g_res_vt, 7, d);
    return S_OK;
}
static UINT WINAPI mock_feature_level(MockObj *d) { (void)d; hook_enter("GetFeatureLevel", THROW_NONE); return 0xb000; }
static HRESULT WINAPI mock_removed_reason(MockObj *d) { (void)d; hook_enter("GetDeviceRemovedReason", THROW_REMOVED); return S_OK; }
static void WINAPI mock_imm_ctx(MockObj *d, void **out)
{
    hook_enter("GetImmediateContext", THROW_NONE);
    *out = mock_new(g_ctx_vt, 2, d);
}
static HRESULT WINAPI mock_create_ctx_state(MockObj *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *chosen, void **out)
{
    (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    hook_enter("CreateDeviceContextState", THROW_NONE);
    if (chosen) *chosen = 0xb000;
    *out = mock_new(g_res_vt, 8, d);
    return S_OK;
}

/* ID3D11Texture2D slots */
static void WINAPI mock_get_device(MockObj *o, void **out)
{
    hook_enter("GetDevice", THROW_NONE);
    mock_addref(o->dev);
    *out = o->dev;
}
static void WINAPI mock_tex_desc(MockObj *o, MockTexDesc *out)
{
    hook_enter("TexGetDesc", THROW_NONE);
    *out = o->td;
}

/* ID3D11DeviceContext / Context1 slots */
static void WINAPI mock_ctx_noop3(void *c, UINT a, UINT b, void *p) { (void)c; (void)a; (void)b; (void)p; }
static void WINAPI mock_ctx_noop2(void *c, void *a, UINT b) { (void)c; (void)a; (void)b; }
static void WINAPI mock_ctx_noop1(void *c, void *a) { (void)c; (void)a; }
static void WINAPI mock_ctx_noop1u(void *c, UINT a) { (void)c; (void)a; }
static void WINAPI mock_ctx_shader(void *c, void *s, void *ci, UINT n) { (void)c; (void)s; (void)ci; (void)n; }
static void WINAPI mock_ctx_draw(void *c, UINT n, UINT s) { (void)c; (void)n; (void)s; hook_enter("Draw", THROW_NONE); }
static void WINAPI mock_ctx_draw_inst(void *c, UINT n, UINT inst, UINT sv, UINT si) { (void)c; (void)n; (void)inst; (void)sv; (void)si; hook_enter("DrawInstanced", THROW_NONE); }
static HRESULT WINAPI mock_ctx_map(void *c, MockObj *res, UINT sub, UINT type, UINT flags, MockMapped *m)
{
    (void)c; (void)sub; (void)type; (void)flags;
    hook_enter("Map", THROW_MAP);
    m->pData = res->pixels;
    m->RowPitch = (res->td.w ? res->td.w : 1) * 4u;
    m->DepthPitch = m->RowPitch * (res->td.h ? res->td.h : 1);
    InterlockedIncrement(&g_map_balance);
    return S_OK;
}
static void WINAPI mock_ctx_unmap(void *c, MockObj *res, UINT sub)
{
    (void)c; (void)res; (void)sub;
    hook_enter("Unmap", THROW_NONE);
    InterlockedDecrement(&g_map_balance);
}
static void WINAPI mock_ctx_om_rt(void *c, UINT n, void *rtvs, void *dsv) { (void)c; (void)n; (void)rtvs; (void)dsv; }
static void WINAPI mock_ctx_om_blend(void *c, void *b, const float *bf, UINT mask) { (void)c; (void)b; (void)bf; (void)mask; }
static void WINAPI mock_ctx_copy_region(void *c, void *d, UINT ds, UINT x, UINT y, UINT z, void *s, UINT ss, const void *box)
{
    (void)c; (void)d; (void)ds; (void)x; (void)y; (void)z; (void)s; (void)ss; (void)box;
    hook_enter("CopySubresourceRegion", THROW_NONE);
}
static void WINAPI mock_ctx_copy_res(void *c, void *d, void *s)
{
    (void)c; (void)d; (void)s;
    hook_enter("CopyResource", THROW_COPY_RES);
}
static void WINAPI mock_ctx_update(void *c, void *d, UINT sub, const void *box, const void *data, UINT rp, UINT dp)
{
    (void)c; (void)d; (void)sub; (void)box; (void)data; (void)rp; (void)dp;
    hook_enter("UpdateSubresource", THROW_UPDATE);
}
static void WINAPI mock_ctx_clear_rtv(void *c, void *rtv, const float *col)
{
    (void)c; (void)rtv; (void)col;
    hook_enter("ClearRenderTargetView", THROW_NONE);
}
static void WINAPI mock_ctx_flush(void *c) { (void)c; hook_enter("Flush", THROW_NONE); }
static void WINAPI mock_ctx_swap_state(MockObj *c, void *state, void **prev)
{
    (void)state;
    hook_enter("SwapDeviceContextState", THROW_SWAP_STATE);
    if (prev) {
        *prev = mock_new(g_res_vt, 9, c->dev);
        InterlockedIncrement(&g_state_depth);
    } else {
        InterlockedDecrement(&g_state_depth);
    }
}

static void init_vtables(void)
{
    g_res_vt[0] = (void *)mock_qi;
    g_res_vt[1] = (void *)mock_addref;
    g_res_vt[2] = (void *)mock_release;

    g_tex_vt[0] = (void *)mock_qi;
    g_tex_vt[1] = (void *)mock_addref;
    g_tex_vt[2] = (void *)mock_release;
    g_tex_vt[3] = (void *)mock_get_device;
    g_tex_vt[10] = (void *)mock_tex_desc;

    g_dev_vt[0] = (void *)mock_qi;
    g_dev_vt[1] = (void *)mock_addref;
    g_dev_vt[2] = (void *)mock_release;
    g_dev_vt[3] = (void *)mock_create_buf;
    g_dev_vt[5] = (void *)mock_create_tex2d;
    g_dev_vt[7] = (void *)mock_create_view;
    g_dev_vt[9] = (void *)mock_create_view;
    g_dev_vt[12] = (void *)mock_create_shader;
    g_dev_vt[15] = (void *)mock_create_shader;
    g_dev_vt[20] = (void *)mock_create_state_obj;
    g_dev_vt[22] = (void *)mock_create_state_obj;
    g_dev_vt[23] = (void *)mock_create_state_obj;
    g_dev_vt[37] = (void *)mock_feature_level;
    g_dev_vt[39] = (void *)mock_removed_reason;
    g_dev_vt[40] = (void *)mock_imm_ctx;
    g_dev_vt[47] = (void *)mock_create_ctx_state;

    g_ctx_vt[0] = (void *)mock_qi;
    g_ctx_vt[1] = (void *)mock_addref;
    g_ctx_vt[2] = (void *)mock_release;
    g_ctx_vt[7] = (void *)mock_ctx_noop3;
    g_ctx_vt[8] = (void *)mock_ctx_noop3;
    g_ctx_vt[9] = (void *)mock_ctx_shader;
    g_ctx_vt[10] = (void *)mock_ctx_noop3;
    g_ctx_vt[11] = (void *)mock_ctx_shader;
    g_ctx_vt[13] = (void *)mock_ctx_draw;
    g_ctx_vt[14] = (void *)mock_ctx_map;
    g_ctx_vt[15] = (void *)mock_ctx_unmap;
    g_ctx_vt[16] = (void *)mock_ctx_noop3;
    g_ctx_vt[17] = (void *)mock_ctx_noop1;
    g_ctx_vt[21] = (void *)mock_ctx_draw_inst;
    g_ctx_vt[23] = (void *)mock_ctx_shader;
    g_ctx_vt[24] = (void *)mock_ctx_noop1u;
    g_ctx_vt[25] = (void *)mock_ctx_noop3;
    g_ctx_vt[33] = (void *)mock_ctx_om_rt;
    g_ctx_vt[35] = (void *)mock_ctx_om_blend;
    g_ctx_vt[36] = (void *)mock_ctx_noop2;
    g_ctx_vt[43] = (void *)mock_ctx_noop1;
    g_ctx_vt[44] = (void *)mock_ctx_noop2;
    g_ctx_vt[45] = (void *)mock_ctx_noop2;
    g_ctx_vt[46] = (void *)mock_ctx_copy_region;
    g_ctx_vt[47] = (void *)mock_ctx_copy_res;
    g_ctx_vt[48] = (void *)mock_ctx_update;
    g_ctx_vt[50] = (void *)mock_ctx_clear_rtv;
    g_ctx_vt[60] = (void *)mock_ctx_shader;
    g_ctx_vt[64] = (void *)mock_ctx_shader;
    g_ctx_vt[111] = (void *)mock_ctx_flush;
    g_ctx_vt[131] = (void *)mock_ctx_swap_state;
}

static void test_d2d1_appcall_flock_seh(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll) failed");
    if (!d2d) return;

    typedef HRESULT (WINAPI *pfn_CreateFactory)(UINT32, const GUID *, const void *, void **);
    pfn_CreateFactory pCreateFactory = (pfn_CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory missing");
    if (!pCreateFactory) return;

    /* Create MULTI_THREADED factory so FLock actually locks f->lock! */
    void *fac = NULL;
    HRESULT hr = pCreateFactory(1 /* D2D1_FACTORY_TYPE_MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(MT) failed hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockObj *mock_dev = mock_new(g_dev_vt, 1, NULL);
    mock_dev->dev = mock_dev;

    /* ID2D1Factory1::CreateDevice (slot 17) */
    void *dev = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mock_dev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice failed hr=%#lx", (unsigned long)hr);
    if (!dev) { com_rel(mock_dev); com_rel(fac); return; }

    void *dev2 = NULL;
    hr = com_qi(dev, &IID_ID2D1Device2_, &dev2);
    CHECK(SUCCEEDED(hr) && dev2 != NULL, "QI(ID2D1Device2) failed hr=%#lx", (unsigned long)hr);

    /* Start cross-thread FLock probe thread */
    g_flock_probe_dev = dev;
    g_probe_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_probe_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_probe_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, flock_probe_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    InterlockedExchange(&g_check_flock, 1);

    /* ID2D1Device::CreateDeviceContext (slot 4) */
    void *dc = NULL;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev, 4))(dev, 0, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext failed hr=%#lx", (unsigned long)hr);

    /* ID2D1Device2::GetDxgiDevice (slot 14) */
    void *dxgi_out = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(dev2, 14))(dev2, &dxgi_out);
    CHECK(SUCCEEDED(hr) && dxgi_out == mock_dev, "GetDxgiDevice failed hr=%#lx", (unsigned long)hr);
    com_rel(dxgi_out);

    /* Create target bitmap (GDI_COMPATIBLE | TARGET) and CPU_READ staging bitmap */
    D2D_BMP_PROPS1 tgt_p = { { 87 /* BGRA8 */, 1 /* PREMUL */ }, 96.f, 96.f, 1u | 8u /* TARGET | GDI_COMPAT */, NULL };
    D2D_SIZE_U sz = { 16, 16 };
    void *tgt_bmp = NULL;
    /* ID2D1DeviceContext::CreateBitmap1 (slot 57) */
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
        dc, sz, NULL, 0, &tgt_p, &tgt_bmp);
    CHECK(SUCCEEDED(hr) && tgt_bmp != NULL, "CreateBitmap1(target) failed hr=%#lx", (unsigned long)hr);

    D2D_BMP_PROPS1 cpu_p = { { 87, 1 }, 96.f, 96.f, 2u | 4u /* CANNOT_DRAW | CPU_READ */, NULL };
    void *cpu_bmp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
        dc, sz, NULL, 0, &cpu_p, &cpu_bmp);
    CHECK(SUCCEEDED(hr) && cpu_bmp != NULL, "CreateBitmap1(cpu_read) failed hr=%#lx", (unsigned long)hr);

    /* ID2D1DeviceContext::SetTarget (slot 74) */
    ((void (WINAPI *)(void *, void *))vt_slot(dc, 74))(dc, tgt_bmp);

    /* Create solid brush (slot 8) */
    D2D_COLOR_F col = { 1.f, 0.f, 0.f, 1.f };
    void *brush = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const D2D_COLOR_F *, const void *, void **))vt_slot(dc, 8))(dc, &col, NULL, &brush);
    CHECK(SUCCEEDED(hr) && brush != NULL, "CreateSolidColorBrush failed hr=%#lx", (unsigned long)hr);

    /* Normal draw + Flush + FlushDeviceContexts + GdiInterop GetDC/ReleaseDC + EndDraw (all with FLock probe active!) */
    /* BeginDraw (slot 48) */
    ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc);
    /* Clear (slot 47) */
    ((void (WINAPI *)(void *, const D2D_COLOR_F *))vt_slot(dc, 47))(dc, &col);
    /* FillRectangle (slot 17) */
    D2D_RECT_F rc = { 0.f, 0.f, 8.f, 8.f };
    ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush);
    /* Flush (slot 42) */
    hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 42))(dc, NULL, NULL);
    CHECK(SUCCEEDED(hr), "Flush failed hr=%#lx", (unsigned long)hr);
    /* Draw again + FlushDeviceContexts (ID2D1Device2 slot 13) */
    ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush);
    ((void (WINAPI *)(void *, void *))vt_slot(dev2, 13))(dev2, tgt_bmp);

    /* GDI interop: GetDC(COPY) + ReleaseDC (exercises removed_reason, readback, submit, update off FLock!) */
    void *gdi = NULL;
    hr = com_qi(dc, &IID_ID2D1GdiInteropRT_, &gdi);
    CHECK(SUCCEEDED(hr) && gdi != NULL, "QI(ID2D1GdiInteropRenderTarget) failed hr=%#lx", (unsigned long)hr);
    if (gdi) {
        HDC hdc = NULL;
        hr = ((HRESULT (WINAPI *)(void *, UINT32, HDC *))vt_slot(gdi, 3))(gdi, 0 /* COPY */, &hdc);
        CHECK(SUCCEEDED(hr) && hdc != NULL, "GdiInterop::GetDC(COPY) failed hr=%#lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, const RECT *))vt_slot(gdi, 4))(gdi, NULL);
        CHECK(SUCCEEDED(hr), "GdiInterop::ReleaseDC failed hr=%#lx", (unsigned long)hr);
    }

    /* Posterize effect: exercises cpu_read (staging + submit + copy_resource + map + unmap) & cpu_write (submit + update) */
    void *fx = NULL;
    /* ID2D1DeviceContext::CreateEffect (slot 63) */
    hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1Posterize_, &fx);
    CHECK(SUCCEEDED(hr) && fx != NULL, "CreateEffect(Posterize) failed hr=%#lx", (unsigned long)hr);
    if (fx) {
        D2D_BMP_PROPS1 src_p = { { 87, 1 }, 96.f, 96.f, 0, NULL };
        BYTE px_in[16 * 16 * 4];
        memset(px_in, 0x80, sizeof px_in);
        void *src_bmp = NULL;
        hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
            dc, sz, px_in, 16 * 4, &src_p, &src_bmp);
        CHECK(SUCCEEDED(hr) && src_bmp != NULL, "CreateBitmap1(src) failed");
        if (src_bmp) {
            /* ID2D1Effect::SetInput (slot 14) */
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(fx, 14))(fx, 0, src_bmp, TRUE);
            void *fx_out = NULL;
            /* ID2D1Effect::GetOutput (slot 18) */
            ((void (WINAPI *)(void *, void **))vt_slot(fx, 18))(fx, &fx_out);
            /* ID2D1DeviceContext::DrawImage (slot 83) */
            ((void (WINAPI *)(void *, void *, const D2D_POINT_2F *, const D2D_RECT_F *, UINT32, UINT32))vt_slot(dc, 83))(
                dc, fx_out, NULL, NULL, 1, 0);
            com_rel(fx_out);
            com_rel(src_bmp);
        }
    }

    /* EndDraw (slot 49) */
    hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL);
    CHECK(SUCCEEDED(hr), "EndDraw failed hr=%#lx", (unsigned long)hr);

    /* Bitmap::CopyFromMemory (slot 10), CopyFromBitmap (slot 8), Map (slot 14), Unmap (slot 15), GetSurface (slot 13) */
    BYTE mem_px[16 * 16 * 4];
    memset(mem_px, 0x42, sizeof mem_px);
    hr = ((HRESULT (WINAPI *)(void *, const D2D_RECT_U *, const void *, UINT32))vt_slot(tgt_bmp, 10))(tgt_bmp, NULL, mem_px, 16 * 4);
    CHECK(SUCCEEDED(hr), "Bitmap::CopyFromMemory failed hr=%#lx", (unsigned long)hr);
    hr = ((HRESULT (WINAPI *)(void *, const D2D_POINT_2U *, void *, const D2D_RECT_U *))vt_slot(cpu_bmp, 8))(cpu_bmp, NULL, tgt_bmp, NULL);
    CHECK(SUCCEEDED(hr), "Bitmap::CopyFromBitmap failed hr=%#lx", (unsigned long)hr);
    D2D_MAPPED bm_map = {};
    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(cpu_bmp, 14))(cpu_bmp, 1 /* READ */, &bm_map);
    CHECK(SUCCEEDED(hr) && bm_map.bits != NULL, "Bitmap::Map failed hr=%#lx", (unsigned long)hr);
    hr = ((HRESULT (WINAPI *)(void *))vt_slot(cpu_bmp, 15))(cpu_bmp);
    CHECK(SUCCEEDED(hr), "Bitmap::Unmap failed hr=%#lx", (unsigned long)hr);
    void *surf = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(tgt_bmp, 13))(tgt_bmp, &surf);
    CHECK(SUCCEEDED(hr) && surf != NULL, "Bitmap::GetSurface failed hr=%#lx", (unsigned long)hr);
    com_rel(surf);

    CHECK(g_map_balance == 0, "map balance after normal pass = %ld", (long)g_map_balance);
    CHECK(g_state_depth == 0, "state depth after normal pass = %ld", (long)g_state_depth);
    CHECK(g_probe_runs >= 10, "expected >= 10 cross-thread FLock probes, got %ld", (long)g_probe_runs);

    /* ---------------- SEH unwind tests ---------------- */
    /* 1. SEH inside Bitmap::Map -> mapped flag must reset and FLock must be free */
    InterlockedExchange(&g_throw_in, THROW_MAP);
    CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(cpu_bmp, 14))(cpu_bmp, 1, &bm_map)),
          "expected SEH from Bitmap::Map");
    assert_flock_free("after Bitmap::Map SEH");
    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(cpu_bmp, 14))(cpu_bmp, 1, &bm_map);
    CHECK(SUCCEEDED(hr), "Bitmap::Map after SEH unwind failed hr=%#lx (mapped stuck?)", (unsigned long)hr);
    if (SUCCEEDED(hr)) ((HRESULT (WINAPI *)(void *))vt_slot(cpu_bmp, 15))(cpu_bmp);

    /* 2. SEH inside Device::submit (SwapDeviceContextState & Map) -> FLock free, prev_state restored, map balanced */
    ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc); /* BeginDraw */
    ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush);
    InterlockedExchange(&g_throw_in, THROW_SWAP_STATE);
    CHECK(CATCH_EXC(((void (WINAPI *)(void *, void *))vt_slot(dev2, 13))(dev2, tgt_bmp)),
          "expected SEH from FlushDeviceContexts(SwapState)");
    assert_flock_free("after submit(SwapState) SEH");
    CHECK(g_state_depth == 0, "state depth after SwapState SEH = %ld", (long)g_state_depth);

    ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush);
    InterlockedExchange(&g_throw_in, THROW_MAP);
    CHECK(CATCH_EXC(((void (WINAPI *)(void *, void *))vt_slot(dev2, 13))(dev2, tgt_bmp)),
          "expected SEH from FlushDeviceContexts(Map)");
    assert_flock_free("after submit(Map) SEH");
    CHECK(g_state_depth == 0, "state depth after submit(Map) SEH = %ld", (long)g_state_depth);
    CHECK(g_map_balance == 0, "map balance after submit(Map) SEH = %ld", (long)g_map_balance);

    /* 3. SEH inside GdiInterop::GetDC(COPY) (CopyResource) and ReleaseDC (UpdateSubresource) */
    if (gdi) {
        HDC hdc = NULL;
        InterlockedExchange(&g_throw_in, THROW_COPY_RES);
        CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32, HDC *))vt_slot(gdi, 3))(gdi, 0, &hdc)),
              "expected SEH from GetDC(CopyResource)");
        assert_flock_free("after GetDC SEH");

        hr = ((HRESULT (WINAPI *)(void *, UINT32, HDC *))vt_slot(gdi, 3))(gdi, 1 /* CLEAR */, &hdc);
        CHECK(SUCCEEDED(hr) && hdc != NULL, "GetDC(CLEAR) after SEH failed hr=%#lx", (unsigned long)hr);
        InterlockedExchange(&g_throw_in, THROW_UPDATE);
        CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *, const RECT *))vt_slot(gdi, 4))(gdi, NULL)),
              "expected SEH from ReleaseDC(Update)");
        assert_flock_free("after ReleaseDC SEH");
    }

    /* 4. SEH inside CreateBitmap1 (CreateTexture2D) */
    void *bad_bmp = NULL;
    InterlockedExchange(&g_throw_in, THROW_CREATE_TEX);
    CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
              dc, sz, NULL, 0, &tgt_p, &bad_bmp)),
          "expected SEH from CreateBitmap1");
    assert_flock_free("after CreateBitmap1 SEH");

    /* 5. SEH inside Posterize cpu_read (Map) -> stg & BoxVecs cleaned up */
    if (fx) {
        void *fx_out = NULL;
        ((void (WINAPI *)(void *, void **))vt_slot(fx, 18))(fx, &fx_out);
        InterlockedExchange(&g_throw_in, THROW_MAP);
        CHECK(CATCH_EXC(((void (WINAPI *)(void *, void *, const D2D_POINT_2F *, const D2D_RECT_F *, UINT32, UINT32))vt_slot(dc, 83))(
                  dc, fx_out, NULL, NULL, 1, 0)),
              "expected SEH from Posterize cpu_read(Map)");
        assert_flock_free("after Posterize cpu_read SEH");
        com_rel(fx_out);
    }

    /* 6. SEH inside GetDxgiDevice */
    InterlockedExchange(&g_throw_in, THROW_QI_DXGI);
    CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *, void **))vt_slot(dev2, 14))(dev2, &dxgi_out)),
          "expected SEH from GetDxgiDevice");
    assert_flock_free("after GetDxgiDevice SEH");

    /* 7. SEH inside EndDraw (GetDeviceRemovedReason) */
    InterlockedExchange(&g_throw_in, THROW_REMOVED);
    CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL)),
          "expected SEH from EndDraw(RemovedReason)");
    assert_flock_free("after EndDraw SEH");

    /* Stop FLock probe thread before destroying D2D1 objects */
    InterlockedExchange(&g_check_flock, 0);
    SetEvent(g_probe_stop);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(g_probe_go);
    CloseHandle(g_probe_done);
    CloseHandle(g_probe_stop);
    g_flock_probe_dev = NULL;

    /* Release everything and verify ZERO leaked D3D11/DXGI COM refs */
    com_rel(fx);
    com_rel(gdi);
    com_rel(brush);
    com_rel(cpu_bmp);
    com_rel(tgt_bmp);
    com_rel(dc);
    com_rel(dev2);
    com_rel(dev);
    com_rel(fac);
    com_rel(mock_dev);

    CHECK(g_map_balance == 0, "final map balance = %ld", (long)g_map_balance);
    CHECK(g_state_depth == 0, "final state depth = %ld", (long)g_state_depth);
    CHECK(g_live_objs == 0, "leaked mock D3D11/DXGI COM objects: %ld", (long)g_live_objs);
}

/* ---------------- P2: GDI+ metafile palette rejection ---------------- */
static void test_gdiplus_metafile_palette(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll) failed");
    if (!gp) return;

    typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
    typedef INT (WINAPI *pfn_Startup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
    typedef INT (WINAPI *pfn_CreateMf)(HENHMETAFILE, BOOL, void **);
    typedef INT (WINAPI *pfn_CreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef INT (WINAPI *pfn_DisposeImg)(void *);
    typedef INT (WINAPI *pfn_GetPalSz)(void *, INT *);
    typedef INT (WINAPI *pfn_GetPal)(void *, UINT *, INT);
    typedef INT (WINAPI *pfn_SetPal)(void *, const UINT *);

    pfn_Startup pStartup = (pfn_Startup)GetProcAddress(gp, "GdiplusStartup");
    pfn_Shutdown pShutdown = (pfn_Shutdown)GetProcAddress(gp, "GdiplusShutdown");
    pfn_CreateMf pCreateMf = (pfn_CreateMf)GetProcAddress(gp, "GdipCreateMetafileFromEmf");
    pfn_CreateBmp pCreateBmp = (pfn_CreateBmp)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pfn_DisposeImg pDispose = (pfn_DisposeImg)GetProcAddress(gp, "GdipDisposeImage");
    pfn_GetPalSz pGetPalSz = (pfn_GetPalSz)GetProcAddress(gp, "GdipGetImagePaletteSize");
    pfn_GetPal pGetPal = (pfn_GetPal)GetProcAddress(gp, "GdipGetImagePalette");
    pfn_SetPal pSetPal = (pfn_SetPal)GetProcAddress(gp, "GdipSetImagePalette");
    CHECK(pStartup && pShutdown && pCreateMf && pCreateBmp && pDispose && pGetPalSz && pGetPal && pSetPal,
          "missing gdiplus exports");
    if (!pStartup || !pShutdown || !pCreateMf || !pCreateBmp || !pDispose || !pGetPalSz || !pGetPal || !pSetPal) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    INT st = pStartup(&tok, &in, NULL);
    CHECK(st == 0, "GdiplusStartup failed st=%d", st);
    if (st != 0) return;

    RECT rc = { 0, 0, 1000, 1000 };
    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, &rc, NULL);
    CHECK(emfdc != NULL, "CreateEnhMetaFileW failed");
    if (emfdc) {
        Rectangle(emfdc, 0, 0, 10, 10);
        HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
        CHECK(hemf != NULL, "CloseEnhMetaFile failed");
        void *mf = NULL;
        st = pCreateMf(hemf, TRUE, &mf);
        CHECK(st == 0 && mf != NULL, "GdipCreateMetafileFromEmf failed st=%d", st);
        if (mf) {
            INT sz = 999;
            st = pGetPalSz(mf, &sz);
            CHECK(st == 1 /* GenericError */ && sz == 0, "GdipGetImagePaletteSize(metafile) st=%d sz=%d", st, sz);

            UINT buf[16] = { 0, 2, 0xFF000000u, 0xFFFFFFFFu };
            st = pGetPal(mf, buf, sizeof(buf));
            CHECK(st == 1 /* GenericError */, "GdipGetImagePalette(metafile) st=%d (expected GenericError=1)", st);
            st = pGetPal(mf, buf, 0);
            CHECK(st == 1 /* GenericError */, "GdipGetImagePalette(metafile, size=0) st=%d (expected GenericError=1)", st);
            st = pGetPal(mf, NULL, sizeof(buf));
            CHECK(st == 2 /* InvalidParameter */, "GdipGetImagePalette(metafile, NULL) st=%d (expected InvalidParameter=2)", st);

            st = pSetPal(mf, buf);
            CHECK(st == 1 /* GenericError */, "GdipSetImagePalette(metafile) st=%d (expected GenericError=1)", st);
            st = pSetPal(mf, NULL);
            CHECK(st == 2 /* InvalidParameter */, "GdipSetImagePalette(metafile, NULL) st=%d (expected InvalidParameter=2)", st);

            pDispose(mf);
        }
    }

    /* Normal bitmap palette still works */
    void *bmp = NULL;
    st = pCreateBmp(4, 4, 0, 0x0026200A /* PixelFormat32bppARGB */, NULL, &bmp);
    CHECK(st == 0 && bmp != NULL, "GdipCreateBitmapFromScan0 failed st=%d", st);
    if (bmp) {
        UINT pal_in[4] = { 0, 2, 0xFF112233u, 0xFF445566u };
        UINT pal_out[4] = {};
        INT sz = 0;
        st = pSetPal(bmp, pal_in);
        CHECK(st == 0, "GdipSetImagePalette(bitmap) failed st=%d", st);
        st = pGetPalSz(bmp, &sz);
        CHECK(st == 0 && sz == 16, "GdipGetImagePaletteSize(bitmap) st=%d sz=%d", st, sz);
        st = pGetPal(bmp, pal_out, sz);
        CHECK(st == 0 && pal_out[1] == 2 && pal_out[2] == 0xFF112233u && pal_out[3] == 0xFF445566u,
              "GdipGetImagePalette(bitmap) st=%d cnt=%u e0=%#x e1=%#x", st, pal_out[1], pal_out[2], pal_out[3]);
        pDispose(bmp);
    }

    pShutdown(tok);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    init_vtables();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    test_d2d1_appcall_flock_seh();
    test_gdiplus_metafile_palette();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("TEST_H26_D2D1_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H26_D2D1_P0_1440 OK (hooks=%ld, flock_probes=%ld)\n", (long)g_hook_hits, (long)g_probe_runs);
    return 0;
}
