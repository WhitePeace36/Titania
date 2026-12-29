/*
 * Bug Hunt 29 + Bug Hunt 30 D2D1 regression tests:
 *   1. H30-GUM-07: Factory::QueryInterface bad out / PAGE_READONLY out / bad piid (no SIGSEGV, no ref/Multithread leak).
 *   2. H30-GUM-01: Factory::RegisterEffectFromStream pins `this` across guest IStream::Read AppCall & snapshots clsid.
 *   3. H29-WGUI-03a: d2d::Pin<T> embedded UnwindUndo conserves brush/bitmap/geometry COM refcounts across SEH unwind.
 *   4. H29-WGUI-01: RT::draw_slot concurrent mask cache eviction + rehash under FUnlock (no MaskSlot / SRV UAF).
 *   5. H29-WGUI-05 + H29-WGUI-03b: DrawInk, DrawGradientMesh, and RT::on_texture SEH unwind refcount/FLock/tiles balance.
 *   6. H30-GUM-05: PropsT::GetValue("WicBitmapSource") and FX_EXT_BITMAP_SOURCE SEH unwind conservation.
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

#define TEST_EXC_CODE 0xE0002940u
#define LIVE_MAGIC    0x51A7BEEFu
#define DEAD_MAGIC    0xDEADDEADu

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
static const GUID IID_IUnknown_                 = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory_             = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID IID_ID2D1Factory1_            = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Multithread_         = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };
static const GUID IID_ID2D1Device2_             = { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } };
static const GUID IID_ID3D11Device_             = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_            = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_     = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_ID3D11Texture2D_          = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID IID_IDXGISurface_             = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec } };
static const GUID IID_IDXGIDevice_              = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_IWICBitmapSource_         = { 0x00000120, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID GUID_WICPixelFormat32bppPBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID CLSID_D2D1BitmapSource_       = { 0x5fb6c24d, 0xc6dd, 0x4231, { 0x94, 0x04, 0x50, 0xf4, 0xd5, 0xc3, 0x25, 0x2d } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* ---------------- Minimal D2D1 C types & vtable helpers ---------------- */
typedef struct { UINT32 format, alphaMode; } D2D_PF;
typedef struct { UINT32 width, height; } D2D_SIZE_U;
typedef struct { float left, top, right, bottom; } D2D_RECT_F;
typedef struct { float x, y; } D2D_POINT_2F;
typedef struct { float r, g, b, a; } D2D_COLOR_F;
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT;
typedef struct { D2D_PF pixelFormat; float dpiX, dpiY; UINT32 bitmapOptions; void *colorContext; } D2D_BMP_PROPS1;
typedef struct { float position; D2D_COLOR_F color; } D2D_STOP;
typedef struct { D2D_POINT_2F startPoint, endPoint; } D2D_LIN_GRAD;
typedef struct { D2D_RECT_F sourceRectangle; UINT32 extendModeX, extendModeY, interpolationMode; } D2D_IMG_BRUSH;
typedef struct { float x, y, radius; } D2D_INK_PT;
typedef struct { D2D_INK_PT p1, p2, p3; } D2D_INK_SEG;
typedef struct {
    D2D_POINT_2F p[16];
    D2D_COLOR_F c00, c03, c30, c33;
    UINT32 edge[4];
} D2D_GM_PATCH;

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG get_refcount(void *p) { com_addref(p); return com_rel(p); }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

/* Cross-thread FLock check via ID2D1Device::GetMaximumTextureMemory (slot 7) */
static void *g_probe_dev;
static DWORD WINAPI flock_check_proc(void *arg)
{
    (void)arg;
    if (g_probe_dev) (void)((UINT64 (WINAPI *)(void *))vt_slot(g_probe_dev, 7))(g_probe_dev);
    return 1;
}
static int check_flock_unlocked(void *dev)
{
    g_probe_dev = dev;
    HANDLE th = CreateThread(NULL, 0, flock_check_proc, NULL, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 2000);
    CloseHandle(th);
    return w == WAIT_OBJECT_0;
}

/* ---------------- Mock D3D11 / DXGI COM objects ---------------- */
enum {
    THROW_NONE = 0,
    THROW_CREATE_TEX = 1,
    THROW_CREATE_SAMPLER = 2,
    THROW_CREATE_PS = 3,
    THROW_MAP = 4,
};

static volatile LONG g_live_objs;
static volatile LONG g_throw_in;
static volatile LONG g_throw_countdown;
static volatile LONG g_uaf_detected;

/* Concurrent mask-eviction rendezvous */
static HANDLE g_evict_go, g_evict_done;
static volatile LONG g_evict_armed;

typedef struct { UINT w, h, mips, array, fmt, cs, qs, usage, bind, cpu, misc; } MockTexDesc;
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MockMapped;

typedef struct MockObj {
    void **vt;
    LONG refs;
    uint32_t magic;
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
    o->magic = LIVE_MAGIC;
    o->kind = kind;
    o->dev = dev;
    InterlockedIncrement(&g_live_objs);
    return o;
}

static void maybe_throw(int tag)
{
    if (GetCurrentThreadId() != g_main_tid) return;
    if (tag && InterlockedCompareExchange(&g_throw_in, 0, 0) == tag) {
        if (InterlockedDecrement(&g_throw_countdown) <= 0) {
            InterlockedExchange(&g_throw_in, THROW_NONE);
            RaiseException(TEST_EXC_CODE, 0, 0, NULL);
        }
    }
}

static ULONG WINAPI mock_addref(MockObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mock_release(MockObj *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        o->magic = DEAD_MAGIC;
        free(o->pixels);
        o->pixels = NULL;
        free(o);
        InterlockedDecrement(&g_live_objs);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mock_qi(MockObj *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) {
        mock_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_)) { mock_addref(o); *out = o; return S_OK; }
    if (o->kind == 3 && (guid_eq(iid, &IID_ID3D11Texture2D_) || guid_eq(iid, &IID_IDXGISurface_))) { mock_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}

static HRESULT WINAPI mock_create_buf(MockObj *d, const void *desc, const void *init, void **out)
{
    (void)desc; (void)init;
    MockObj *b = mock_new(g_res_vt, 4, d);
    b->pixels = (BYTE *)calloc(1, 256 * 1024);
    *out = b;
    return S_OK;
}
static HRESULT WINAPI mock_create_tex2d(MockObj *d, const MockTexDesc *td, const void *init, void **out)
{
    (void)init;
    /* Trigger concurrent mask-cache eviction while thread 1 is inside RT::draw_slot -> GradientStops::srv_for (256x1 ramp) */
    if (GetCurrentThreadId() == g_main_tid && td->w == 256 && td->h == 1 &&
        InterlockedCompareExchange(&g_evict_armed, 0, 1) == 1) {
        SetEvent(g_evict_go);
        WaitForSingleObject(g_evict_done, 5000);
    }
    maybe_throw(THROW_CREATE_TEX);
    MockObj *t = mock_new(g_tex_vt, 3, d);
    t->td = *td;
    t->pixels = (BYTE *)calloc(1, 4096);
    *out = t;
    return S_OK;
}
static HRESULT WINAPI mock_create_view(MockObj *d, void *res, const void *desc, void **out)
{
    (void)res; (void)desc;
    *out = mock_new(g_res_vt, 5, d);
    return S_OK;
}
static HRESULT WINAPI mock_create_vs(MockObj *d, const void *code, SIZE_T n, void *cl, void **out)
{
    (void)code; (void)n; (void)cl;
    *out = mock_new(g_res_vt, 6, d);
    return S_OK;
}
static HRESULT WINAPI mock_create_ps(MockObj *d, const void *code, SIZE_T n, void *cl, void **out)
{
    (void)code; (void)n; (void)cl;
    maybe_throw(THROW_CREATE_PS);
    *out = mock_new(g_res_vt, 6, d);
    return S_OK;
}
static HRESULT WINAPI mock_create_state_obj(MockObj *d, const void *desc, void **out)
{
    (void)desc;
    *out = mock_new(g_res_vt, 7, d);
    return S_OK;
}
static HRESULT WINAPI mock_create_sampler(MockObj *d, const void *desc, void **out)
{
    (void)desc;
    maybe_throw(THROW_CREATE_SAMPLER);
    *out = mock_new(g_res_vt, 7, d);
    return S_OK;
}
static UINT WINAPI mock_feature_level(MockObj *d) { (void)d; return 0xb000; }
static HRESULT WINAPI mock_removed_reason(MockObj *d) { (void)d; return S_OK; }
static void WINAPI mock_imm_ctx(MockObj *d, void **out) { *out = mock_new(g_ctx_vt, 2, d); }
static HRESULT WINAPI mock_create_ctx_state(MockObj *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *chosen, void **out)
{
    (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    if (chosen) *chosen = 0xb000;
    *out = mock_new(g_res_vt, 8, d);
    return S_OK;
}
static void WINAPI mock_get_device(MockObj *o, void **out) { mock_addref(o->dev); *out = o->dev; }
static void WINAPI mock_tex_desc(MockObj *o, MockTexDesc *out) { *out = o->td; }

static void WINAPI mock_ctx_noop3(void *c, UINT a, UINT b, void *p) { (void)c; (void)a; (void)b; (void)p; }
static void WINAPI mock_ctx_ps_srv(void *c, UINT start, UINT n, void **views)
{
    (void)c; (void)start;
    if (views) {
        for (UINT i = 0; i < n; i++) {
            MockObj *v = (MockObj *)views[i];
            if (v && (v->magic != LIVE_MAGIC || v->refs <= 0))
                InterlockedIncrement(&g_uaf_detected);
        }
    }
}
static void WINAPI mock_ctx_noop2(void *c, void *a, UINT b) { (void)c; (void)a; (void)b; }
static void WINAPI mock_ctx_noop1(void *c, void *a) { (void)c; (void)a; }
static void WINAPI mock_ctx_noop1u(void *c, UINT a) { (void)c; (void)a; }
static void WINAPI mock_ctx_shader(void *c, void *s, void *ci, UINT n) { (void)c; (void)s; (void)ci; (void)n; }
static void WINAPI mock_ctx_draw(void *c, UINT n, UINT s) { (void)c; (void)n; (void)s; }
static void WINAPI mock_ctx_draw_inst(void *c, UINT n, UINT inst, UINT sv, UINT si) { (void)c; (void)n; (void)inst; (void)sv; (void)si; }
static HRESULT WINAPI mock_ctx_map(void *c, MockObj *res, UINT sub, UINT type, UINT flags, MockMapped *m)
{
    (void)c; (void)sub; (void)type; (void)flags;
    maybe_throw(THROW_MAP);
    m->pData = res->pixels;
    m->RowPitch = 64;
    m->DepthPitch = 4096;
    return S_OK;
}
static void WINAPI mock_ctx_unmap(void *c, MockObj *res, UINT sub) { (void)c; (void)res; (void)sub; }
static void WINAPI mock_ctx_om_rt(void *c, UINT n, void *rtvs, void *dsv) { (void)c; (void)n; (void)rtvs; (void)dsv; }
static void WINAPI mock_ctx_om_blend(void *c, void *b, const float *bf, UINT mask) { (void)c; (void)b; (void)bf; (void)mask; }
static void WINAPI mock_ctx_copy_region(void *c, void *d, UINT ds, UINT x, UINT y, UINT z, void *s, UINT ss, const void *box)
{ (void)c; (void)d; (void)ds; (void)x; (void)y; (void)z; (void)s; (void)ss; (void)box; }
static void WINAPI mock_ctx_copy_res(void *c, void *d, void *s) { (void)c; (void)d; (void)s; }
static void WINAPI mock_ctx_update(void *c, void *d, UINT sub, const void *box, const void *data, UINT rp, UINT dp)
{ (void)c; (void)d; (void)sub; (void)box; (void)data; (void)rp; (void)dp; }
static void WINAPI mock_ctx_clear_rtv(void *c, void *rtv, const float *col) { (void)c; (void)rtv; (void)col; }
static void WINAPI mock_ctx_flush(void *c) { (void)c; }
static void WINAPI mock_ctx_swap_state(MockObj *c, void *state, void **prev)
{
    (void)state;
    if (prev) *prev = mock_new(g_res_vt, 9, c->dev);
}

static void init_vtables(void)
{
    g_res_vt[0] = (void *)mock_qi; g_res_vt[1] = (void *)mock_addref; g_res_vt[2] = (void *)mock_release;
    g_tex_vt[0] = (void *)mock_qi; g_tex_vt[1] = (void *)mock_addref; g_tex_vt[2] = (void *)mock_release;
    g_tex_vt[3] = (void *)mock_get_device; g_tex_vt[10] = (void *)mock_tex_desc;
    g_dev_vt[0] = (void *)mock_qi; g_dev_vt[1] = (void *)mock_addref; g_dev_vt[2] = (void *)mock_release;
    g_dev_vt[3] = (void *)mock_create_buf; g_dev_vt[5] = (void *)mock_create_tex2d;
    g_dev_vt[7] = (void *)mock_create_view; g_dev_vt[9] = (void *)mock_create_view;
    g_dev_vt[12] = (void *)mock_create_vs; g_dev_vt[15] = (void *)mock_create_ps;
    g_dev_vt[20] = (void *)mock_create_state_obj; g_dev_vt[22] = (void *)mock_create_state_obj;
    g_dev_vt[23] = (void *)mock_create_sampler;
    g_dev_vt[37] = (void *)mock_feature_level; g_dev_vt[39] = (void *)mock_removed_reason;
    g_dev_vt[40] = (void *)mock_imm_ctx; g_dev_vt[47] = (void *)mock_create_ctx_state;
    g_ctx_vt[0] = (void *)mock_qi; g_ctx_vt[1] = (void *)mock_addref; g_ctx_vt[2] = (void *)mock_release;
    g_ctx_vt[7] = (void *)mock_ctx_noop3; g_ctx_vt[8] = (void *)mock_ctx_ps_srv;
    g_ctx_vt[9] = (void *)mock_ctx_shader; g_ctx_vt[10] = (void *)mock_ctx_noop3;
    g_ctx_vt[11] = (void *)mock_ctx_shader; g_ctx_vt[13] = (void *)mock_ctx_draw;
    g_ctx_vt[14] = (void *)mock_ctx_map; g_ctx_vt[15] = (void *)mock_ctx_unmap;
    g_ctx_vt[16] = (void *)mock_ctx_noop3; g_ctx_vt[17] = (void *)mock_ctx_noop1;
    g_ctx_vt[21] = (void *)mock_ctx_draw_inst; g_ctx_vt[23] = (void *)mock_ctx_shader;
    g_ctx_vt[24] = (void *)mock_ctx_noop1u; g_ctx_vt[25] = (void *)mock_ctx_noop3;
    g_ctx_vt[33] = (void *)mock_ctx_om_rt; g_ctx_vt[35] = (void *)mock_ctx_om_blend;
    g_ctx_vt[36] = (void *)mock_ctx_noop2; g_ctx_vt[43] = (void *)mock_ctx_noop1;
    g_ctx_vt[44] = (void *)mock_ctx_noop2; g_ctx_vt[45] = (void *)mock_ctx_noop2;
    g_ctx_vt[46] = (void *)mock_ctx_copy_region; g_ctx_vt[47] = (void *)mock_ctx_copy_res;
    g_ctx_vt[48] = (void *)mock_ctx_update; g_ctx_vt[50] = (void *)mock_ctx_clear_rtv;
    g_ctx_vt[60] = (void *)mock_ctx_shader; g_ctx_vt[64] = (void *)mock_ctx_shader;
    g_ctx_vt[111] = (void *)mock_ctx_flush; g_ctx_vt[131] = (void *)mock_ctx_swap_state;
}

typedef HRESULT (WINAPI *pfn_CreateFactory)(UINT32, const GUID *, const void *, void **);

/* ---------------- 1. H30-GUM-07: Factory::QueryInterface bad out/piid ---------------- */
static void test_factory_qi_probe(pfn_CreateFactory pCreateFactory)
{
    void *fac = NULL;
    HRESULT hr = pCreateFactory(1, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "QI test: D2D1CreateFactory failed hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    ULONG rc0 = get_refcount(fac);

    /* NULL out */
    hr = com_qi(fac, &IID_ID2D1Factory_, NULL);
    CHECK(hr == E_POINTER && get_refcount(fac) == rc0, "QI(NULL out): hr=%#lx rc=%lu", (unsigned long)hr, (unsigned long)get_refcount(fac));

    /* PAGE_READONLY out for both ID2D1Factory and ID2D1Multithread */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc(RO) failed");
    if (ro) {
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        hr = com_qi(fac, &IID_ID2D1Factory_, (void **)ro);
        CHECK(hr == E_POINTER && get_refcount(fac) == rc0,
              "QI(Factory, RO out): hr=%#lx rc=%lu vs %lu", (unsigned long)hr, (unsigned long)get_refcount(fac), (unsigned long)rc0);
        hr = com_qi(fac, &IID_ID2D1Multithread_, (void **)ro);
        CHECK(hr == E_POINTER && get_refcount(fac) == rc0,
              "QI(Multithread, RO out): hr=%#lx rc=%lu vs %lu", (unsigned long)hr, (unsigned long)get_refcount(fac), (unsigned long)rc0);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* PAGE_NOACCESS piid */
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na != NULL, "VirtualAlloc(NA) failed");
    if (na) {
        void *out = (void *)(uintptr_t)0x1234;
        hr = com_qi(fac, (const GUID *)na, &out);
        CHECK(hr == E_POINTER && out == NULL && get_refcount(fac) == rc0,
              "QI(NA piid): hr=%#lx out=%p rc=%lu", (unsigned long)hr, out, (unsigned long)get_refcount(fac));
        VirtualFree(na, 0, MEM_RELEASE);
    }

    com_rel(fac);
}

/* ---------------- 2. H30-GUM-01: Factory::RegisterEffectFromStream this-pin & clsid snapshot ---------------- */
typedef struct {
    void **vt;
    LONG refs;
    void *fac_to_release;
    GUID *clsid_to_mutate;
    int step;
    int throw_on_read;
} ReentrantStream;

static HRESULT WINAPI rstream_qi(ReentrantStream *s, const GUID *iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rstream_addref(ReentrantStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rstream_release(ReentrantStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rstream_read(ReentrantStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    static const char xml[] =
        "<?xml version='1.0'?>"
        "<Effect>"
        "<Property name='DisplayName' type='string' value='PinTest'/>"
        "<Property name='Author' type='string' value='T'/>"
        "<Property name='Category' type='string' value='T'/>"
        "<Property name='Description' type='string' value='T'/>"
        "<Inputs/>"
        "</Effect>";
    if (s->throw_on_read) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (s->step == 0) {
        s->step = 1;
        if (s->fac_to_release) {
            void *f = s->fac_to_release;
            s->fac_to_release = NULL;
            com_rel(f);
        }
        if (s->clsid_to_mutate) {
            memset(s->clsid_to_mutate, 0xCC, sizeof(GUID));
        }
        ULONG n = (ULONG)(sizeof(xml) - 1);
        if (n > cb) n = cb;
        memcpy(pv, xml, n);
        if (pcbRead) *pcbRead = n;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static void *g_rstream_vt[4] = { (void *)rstream_qi, (void *)rstream_addref, (void *)rstream_release, (void *)rstream_read };
static HRESULT WINAPI dummy_effect_factory(void **out) { *out = NULL; return E_NOTIMPL; }

static void test_register_effect_from_stream_pin(pfn_CreateFactory pCreateFactory)
{
    void *fac = NULL;
    HRESULT hr = pCreateFactory(1, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "RegisterEffectFromStream: create factory failed");
    if (!fac) return;

    /* 2a. Reentrant Release() of caller's last ref + clsid mutation inside IStream::Read */
    GUID clsid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    ReentrantStream st = { g_rstream_vt, 1, fac, &clsid, 0, 0 };
    hr = ((HRESULT (WINAPI *)(void *, const GUID *, void *, const void *, UINT32, void *))vt_slot(fac, 22))(
        fac, &clsid, &st, NULL, 0, (void *)dummy_effect_factory);
    CHECK(hr == S_OK && st.fac_to_release == NULL, "RegisterEffectFromStream reentrant release: hr=%#lx", (unsigned long)hr);
    /* fac was already released by callback + self_pin! Do not touch fac again. */

    /* 2b. SEH unwind during IStream::Read must not leak Factory self_pin ref */
    fac = NULL;
    hr = pCreateFactory(1, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "RegisterEffectFromStream SEH: create factory failed");
    if (!fac) return;
    ULONG rc0 = get_refcount(fac);
    GUID clsid2 = { 0x22334455, 0x6677, 0x8899, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02 } };
    ReentrantStream st2 = { g_rstream_vt, 1, NULL, NULL, 0, 1 };
    int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, const GUID *, void *, const void *, UINT32, void *))vt_slot(fac, 22))(
        fac, &clsid2, &st2, NULL, 0, (void *)dummy_effect_factory));
    CHECK(caught == 1 && get_refcount(fac) == rc0,
          "RegisterEffectFromStream SEH unwind: caught=%d rc=%lu vs %lu", caught, (unsigned long)get_refcount(fac), (unsigned long)rc0);
    com_rel(fac);
}

/* ---------------- Mock IWICBitmapSource for H30-GUM-05 ---------------- */
typedef struct {
    void **vt;
    LONG refs;
    int throw_on_addref;
} MockWicSrc;

static HRESULT WINAPI mwic_qi(MockWicSrc *w, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IWICBitmapSource_)) {
        InterlockedIncrement(&w->refs);
        *out = w;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mwic_addref(MockWicSrc *w)
{
    if (w->throw_on_addref) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&w->refs);
}
static ULONG WINAPI mwic_release(MockWicSrc *w) { return (ULONG)InterlockedDecrement(&w->refs); }
static HRESULT WINAPI mwic_size(MockWicSrc *w, UINT *cx, UINT *cy) { (void)w; *cx = 8; *cy = 8; return S_OK; }
static HRESULT WINAPI mwic_fmt(MockWicSrc *w, GUID *g) { (void)w; *g = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI mwic_res(MockWicSrc *w, double *x, double *y) { (void)w; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI mwic_pal(MockWicSrc *w, void *p) { (void)w; (void)p; return (HRESULT)0x88982F45; }
static HRESULT WINAPI mwic_copy(MockWicSrc *w, const void *r, UINT s, UINT sz, BYTE *buf)
{ (void)w; (void)r; (void)s; if (buf && sz) memset(buf, 0x80, sz); return S_OK; }
static void *g_mwic_vt[8] = {
    (void *)mwic_qi, (void *)mwic_addref, (void *)mwic_release,
    (void *)mwic_size, (void *)mwic_fmt, (void *)mwic_res, (void *)mwic_pal, (void *)mwic_copy
};

/* ---------------- 4. Concurrent mask eviction worker thread ---------------- */
typedef struct {
    void *fac;
    void *dc2;
    void *solid;
} EvictCtx;

static DWORD WINAPI mask_evict_worker(void *arg)
{
    EvictCtx *c = (EvictCtx *)arg;
    WaitForSingleObject(g_evict_go, 5000);
    /* BeginDraw on dc2 */
    ((void (WINAPI *)(void *))vt_slot(c->dc2, 48))(c->dc2);
    /* Insert 14 large (~3.24 MiB each = ~45 MiB > 32 MiB MASK_CACHE_BYTES) cached geometries
     * to force masks_trim() and unordered_map rehashing while thread 1 is inside RT::draw_slot! */
    for (int i = 0; i < 14; i++) {
        void *rg = NULL;
        D2D_RECT_F r = { 0.f, 0.f, (float)(1800 + i), 1800.f };
        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const D2D_RECT_F *, void **))vt_slot(c->fac, 5))(c->fac, &r, &rg)) && rg) {
            /* 1st FillGeometry marks seen=true; 2nd rasterizes and inserts into dev->masks */
            ((void (WINAPI *)(void *, void *, void *, void *))vt_slot(c->dc2, 23))(c->dc2, rg, c->solid, NULL);
            ((void (WINAPI *)(void *, void *, void *, void *))vt_slot(c->dc2, 23))(c->dc2, rg, c->solid, NULL);
            com_rel(rg);
        }
    }
    ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(c->dc2, 49))(c->dc2, NULL, NULL);
    SetEvent(g_evict_done);
    return 0;
}

/* ---------------- 3, 4, 5, 6: Main D2D1 Pin / draw_slot / Ink / GM / on_texture / WIC tests ---------------- */
static void test_d2d1_pins_and_unwinds(pfn_CreateFactory pCreateFactory)
{
    void *fac = NULL;
    HRESULT hr = pCreateFactory(1 /* MT */, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(MT) failed hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockObj *mock_dev = mock_new(g_dev_vt, 1, NULL);
    mock_dev->dev = mock_dev;

    void *dev = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mock_dev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice failed hr=%#lx", (unsigned long)hr);
    if (!dev) { com_rel(mock_dev); com_rel(fac); return; }

    void *dev2 = NULL;
    hr = com_qi(dev, &IID_ID2D1Device2_, &dev2);
    CHECK(SUCCEEDED(hr) && dev2 != NULL, "QI(ID2D1Device2) failed");

    void *dc = NULL, *dc2 = NULL;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev2, 12))(dev2, 0, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext2(dc) failed");
    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev2, 12))(dev2, 0, &dc2);
    CHECK(SUCCEEDED(hr) && dc2 != NULL, "CreateDeviceContext2(dc2) failed");

    D2D_BMP_PROPS1 tgt_p = { { 87, 1 }, 96.f, 96.f, 1u /* TARGET */, NULL };
    D2D_SIZE_U sz = { 32, 32 };
    void *tgt1 = NULL, *tgt2 = NULL, *src_bmp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(dc, sz, NULL, 0, &tgt_p, &tgt1);
    CHECK(SUCCEEDED(hr) && tgt1 != NULL, "CreateBitmap1(tgt1) failed");
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc2, 57))(dc2, sz, NULL, 0, &tgt_p, &tgt2);
    CHECK(SUCCEEDED(hr) && tgt2 != NULL, "CreateBitmap1(tgt2) failed");
    D2D_BMP_PROPS1 src_p = { { 87, 1 }, 96.f, 96.f, 0, NULL };
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(dc, sz, NULL, 0, &src_p, &src_bmp);
    CHECK(SUCCEEDED(hr) && src_bmp != NULL, "CreateBitmap1(src_bmp) failed");

    ((void (WINAPI *)(void *, void *))vt_slot(dc, 74))(dc, tgt1);
    ((void (WINAPI *)(void *, void *))vt_slot(dc2, 74))(dc2, tgt2);

    D2D_COLOR_F red = { 1.f, 0.f, 0.f, 1.f };
    void *solid = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const D2D_COLOR_F *, const void *, void **))vt_slot(dc, 8))(dc, &red, NULL, &solid);
    CHECK(SUCCEEDED(hr) && solid != NULL, "CreateSolidColorBrush failed");

    /* Helper to create a fresh linear gradient brush (its stops ramp texture is created lazily on first draw!) */
    D2D_STOP stops_arr[2] = { { 0.f, { 1, 0, 0, 1 } }, { 1.f, { 0, 0, 1, 1 } } };
    D2D_LIN_GRAD lgp = { { 0.f, 0.f }, { 32.f, 0.f } };

    /* BeginDraw on dc */
    ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc);

    /* ---- 3. H29-WGUI-03a: d2d::Pin<T> SEH unwind refcount conservation ---- */
    {
        void *gs = NULL, *lbrush = NULL, *geom = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const D2D_STOP *, UINT32, UINT32, UINT32, void **))vt_slot(dc, 9))(dc, stops_arr, 2, 0, 0, &gs);
        CHECK(SUCCEEDED(hr) && gs != NULL, "CreateGradientStopCollection failed");
        hr = ((HRESULT (WINAPI *)(void *, const D2D_LIN_GRAD *, const void *, void *, void **))vt_slot(dc, 10))(dc, &lgp, NULL, gs, &lbrush);
        CHECK(SUCCEEDED(hr) && lbrush != NULL, "CreateLinearGradientBrush failed");
        D2D_RECT_F gr = { 2.f, 2.f, 20.f, 20.f };
        hr = ((HRESULT (WINAPI *)(void *, const D2D_RECT_F *, void **))vt_slot(fac, 5))(fac, &gr, &geom);
        CHECK(SUCCEEDED(hr) && geom != NULL, "CreateRectangleGeometry failed");

        /* 3a: FillRectangle with gradient brush throwing inside GradientStops::srv_for -> CreateTexture2D */
        ULONG b_rc0 = get_refcount(lbrush);
        ULONG dc_rc0 = get_refcount(dc);
        InterlockedExchange(&g_throw_countdown, 1);
        InterlockedExchange(&g_throw_in, THROW_CREATE_TEX);
        int caught = CATCH_EXC(((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &gr, lbrush));
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && get_refcount(lbrush) == b_rc0 && get_refcount(dc) == dc_rc0 && check_flock_unlocked(dev),
              "Pin<BrushCore> FillRectangle SEH: caught=%d brush=%lu/%lu dc=%lu/%lu",
              caught, (unsigned long)get_refcount(lbrush), (unsigned long)b_rc0, (unsigned long)get_refcount(dc), (unsigned long)dc_rc0);

        /* 3b: FillGeometry with bitmap brush + opacity gradient brush throwing in setup_opacity -> CreateTexture2D */
        void *bbrush = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, const void *, const void *, void **))vt_slot(dc, 7))(dc, src_bmp, NULL, NULL, &bbrush);
        CHECK(SUCCEEDED(hr) && bbrush != NULL, "CreateBitmapBrush failed");
        ULONG bb_rc0 = get_refcount(bbrush), op_rc0 = get_refcount(lbrush), g_rc0 = get_refcount(geom);
        InterlockedExchange(&g_throw_countdown, 1);
        InterlockedExchange(&g_throw_in, THROW_CREATE_TEX);
        caught = CATCH_EXC(((void (WINAPI *)(void *, void *, void *, void *))vt_slot(dc, 23))(dc, geom, bbrush, lbrush));
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && get_refcount(bbrush) == bb_rc0 && get_refcount(lbrush) == op_rc0 &&
              get_refcount(geom) == g_rc0 && check_flock_unlocked(dev),
              "Pin<BrushCore> FillGeometry SEH: caught=%d bb=%lu/%lu op=%lu/%lu geom=%lu/%lu",
              caught, (unsigned long)get_refcount(bbrush), (unsigned long)bb_rc0,
              (unsigned long)get_refcount(lbrush), (unsigned long)op_rc0,
              (unsigned long)get_refcount(geom), (unsigned long)g_rc0);

        /* 3c: DrawBitmap throwing inside dev->sampler(linear=false) -> CreateSamplerState */
        ULONG bmp_rc0 = get_refcount(src_bmp);
        InterlockedExchange(&g_throw_countdown, 1);
        InterlockedExchange(&g_throw_in, THROW_CREATE_SAMPLER);
        caught = CATCH_EXC(((void (WINAPI *)(void *, void *, const D2D_RECT_F *, float, UINT32, const D2D_RECT_F *))vt_slot(dc, 26))(
            dc, src_bmp, &gr, 1.f, 0 /* NEAREST */, NULL));
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && get_refcount(src_bmp) == bmp_rc0 && check_flock_unlocked(dev),
              "Pin<Bitmap> DrawBitmap SEH: caught=%d bmp=%lu/%lu",
              caught, (unsigned long)get_refcount(src_bmp), (unsigned long)bmp_rc0);

        com_rel(bbrush);
        com_rel(geom);
        com_rel(lbrush);
        com_rel(gs);
    }

    /* ---- 4. H29-WGUI-01: RT::draw_slot concurrent mask cache eviction + rehash ---- */
    {
        void *g0 = NULL, *gs2 = NULL, *lbrush2 = NULL;
        D2D_RECT_F gr0 = { 1.f, 1.f, 16.f, 16.f };
        hr = ((HRESULT (WINAPI *)(void *, const D2D_RECT_F *, void **))vt_slot(fac, 5))(fac, &gr0, &g0);
        CHECK(SUCCEEDED(hr) && g0 != NULL, "draw_slot test: CreateRectangleGeometry failed");
        hr = ((HRESULT (WINAPI *)(void *, const D2D_STOP *, UINT32, UINT32, UINT32, void **))vt_slot(dc, 9))(dc, stops_arr, 2, 0, 0, &gs2);
        hr = ((HRESULT (WINAPI *)(void *, const D2D_LIN_GRAD *, const void *, void *, void **))vt_slot(dc, 10))(dc, &lgp, NULL, gs2, &lbrush2);
        CHECK(SUCCEEDED(hr) && lbrush2 != NULL, "draw_slot test: CreateLinearGradientBrush failed");

        /* Draw g0 twice with solid brush so it is cached in dev->masks (1st=seen, 2nd=rasterized+cached) */
        ((void (WINAPI *)(void *, void *, void *, void *))vt_slot(dc, 23))(dc, g0, solid, NULL);
        ((void (WINAPI *)(void *, void *, void *, void *))vt_slot(dc, 23))(dc, g0, solid, NULL);
        /* Flush so has_cmds == false and active_submits == 0 (otherwise mask_erase defers!) */
        hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 42))(dc, NULL, NULL);
        CHECK(SUCCEEDED(hr), "draw_slot test: Flush before race failed");

        g_evict_go = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_evict_done = CreateEventA(NULL, FALSE, FALSE, NULL);
        EvictCtx ectx = { fac, dc2, solid };
        HANDLE eth = CreateThread(NULL, 0, mask_evict_worker, &ectx, 0, NULL);
        CHECK(eth != NULL, "draw_slot test: CreateThread failed");

        /* 3rd FillGeometry hits cached slot g0 -> draw_slot -> setup_brush -> GradientStops::srv_for (256x1 tex)
         * which drops FLock and parks while eth inserts 45 MiB of masks! */
        InterlockedExchange(&g_uaf_detected, 0);
        InterlockedExchange(&g_evict_armed, 1);
        ((void (WINAPI *)(void *, void *, void *, void *))vt_slot(dc, 23))(dc, g0, lbrush2, NULL);
        hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 42))(dc, NULL, NULL);
        WaitForSingleObject(eth, 5000);
        CloseHandle(eth);
        CloseHandle(g_evict_go);
        CloseHandle(g_evict_done);
        CHECK(SUCCEEDED(hr) && InterlockedCompareExchange(&g_evict_armed, 0, 0) == 0 &&
              InterlockedCompareExchange(&g_uaf_detected, 0, 0) == 0 && check_flock_unlocked(dev),
              "RT::draw_slot concurrent mask eviction: hr=%#lx armed=%ld uaf=%ld",
              (unsigned long)hr, (long)g_evict_armed, (long)g_uaf_detected);

        com_rel(lbrush2);
        com_rel(gs2);
        com_rel(g0);
    }

    /* ---- 5a. H29-WGUI-05: DCFront::DrawInk SEH unwind ---- */
    {
        D2D_INK_PT start = { 2.f, 2.f, 2.f };
        void *ink = NULL, *gs3 = NULL, *lbrush3 = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const D2D_INK_PT *, void **))vt_slot(dc, 95))(dc, &start, &ink);
        CHECK(SUCCEEDED(hr) && ink != NULL, "CreateInk failed hr=%#lx", (unsigned long)hr);
        D2D_INK_SEG seg = { { 4.f, 2.f, 2.f }, { 8.f, 8.f, 2.f }, { 12.f, 12.f, 2.f } };
        hr = ((HRESULT (WINAPI *)(void *, const D2D_INK_SEG *, UINT32))vt_slot(ink, 6))(ink, &seg, 1);
        CHECK(SUCCEEDED(hr), "ID2D1Ink::AddSegments failed");
        hr = ((HRESULT (WINAPI *)(void *, const D2D_STOP *, UINT32, UINT32, UINT32, void **))vt_slot(dc, 9))(dc, stops_arr, 2, 0, 0, &gs3);
        hr = ((HRESULT (WINAPI *)(void *, const D2D_LIN_GRAD *, const void *, void *, void **))vt_slot(dc, 10))(dc, &lgp, NULL, gs3, &lbrush3);

        ULONG ink_rc0 = get_refcount(ink), lb_rc0 = get_refcount(lbrush3);
        InterlockedExchange(&g_throw_countdown, 1);
        InterlockedExchange(&g_throw_in, THROW_CREATE_TEX);
        int caught = CATCH_EXC(((void (WINAPI *)(void *, void *, void *, void *))vt_slot(dc, 102))(dc, ink, lbrush3, NULL));
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && get_refcount(ink) == ink_rc0 && get_refcount(lbrush3) == lb_rc0 && check_flock_unlocked(dev),
              "DrawInk SEH unwind: caught=%d ink=%lu/%lu brush=%lu/%lu",
              caught, (unsigned long)get_refcount(ink), (unsigned long)ink_rc0, (unsigned long)get_refcount(lbrush3), (unsigned long)lb_rc0);

        com_rel(lbrush3);
        com_rel(gs3);
        com_rel(ink);
    }

    /* ---- 5b. H29-WGUI-05: DCFront::DrawGradientMesh SEH unwind ---- */
    {
        /* Use a fresh Device + DC so dev->sampler(false, 0, 0) is uncached and invokes mock_create_sampler inside DrawGradientMesh! */
        void *gm_dev = NULL, *gm_dev2 = NULL, *gm_dc = NULL, *gm_tgt = NULL, *gm = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mock_dev, &gm_dev);
        hr = com_qi(gm_dev, &IID_ID2D1Device2_, &gm_dev2);
        hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(gm_dev2, 12))(gm_dev2, 0, &gm_dc);
        hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(gm_dc, 57))(gm_dc, sz, NULL, 0, &tgt_p, &gm_tgt);
        ((void (WINAPI *)(void *, void *))vt_slot(gm_dc, 74))(gm_dc, gm_tgt);

        D2D_GM_PATCH patch;
        memset(&patch, 0, sizeof patch);
        for (int r0 = 0; r0 < 4; r0++)
            for (int c0 = 0; c0 < 4; c0++) {
                patch.p[r0 * 4 + c0].x = (float)(c0 * 8);
                patch.p[r0 * 4 + c0].y = (float)(r0 * 8);
            }
        patch.c00 = red; patch.c03 = red; patch.c30 = red; patch.c33 = red;
        hr = ((HRESULT (WINAPI *)(void *, const D2D_GM_PATCH *, UINT32, void **))vt_slot(gm_dc, 97))(gm_dc, &patch, 1, &gm);
        CHECK(SUCCEEDED(hr) && gm != NULL, "CreateGradientMesh failed hr=%#lx", (unsigned long)hr);

        ((void (WINAPI *)(void *))vt_slot(gm_dc, 48))(gm_dc);
        ULONG gm_rc0 = get_refcount(gm), dc_rc0 = get_refcount(gm_dc);
        InterlockedExchange(&g_throw_countdown, 1);
        InterlockedExchange(&g_throw_in, THROW_CREATE_SAMPLER);
        int caught = CATCH_EXC(((void (WINAPI *)(void *, void *))vt_slot(gm_dc, 103))(gm_dc, gm));
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && get_refcount(gm) == gm_rc0 && get_refcount(gm_dc) == dc_rc0 && check_flock_unlocked(gm_dev),
              "DrawGradientMesh SEH unwind: caught=%d gm=%lu/%lu dc=%lu/%lu",
              caught, (unsigned long)get_refcount(gm), (unsigned long)gm_rc0, (unsigned long)get_refcount(gm_dc), (unsigned long)dc_rc0);

        ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(gm_dc, 49))(gm_dc, NULL, NULL);
        com_rel(gm);
        com_rel(gm_tgt);
        com_rel(gm_dc);
        com_rel(gm_dev2);
        com_rel(gm_dev);
    }

    /* ---- 5c. H29-WGUI-03b: RT::on_texture tile_undo acquires FLock on SEH unwind ---- */
    {
        /* Create a CommandList drawing a gradient brush, wrap it in an ImageBrush, and throw inside on_texture -> draw(*scratch)! */
        void *cl = NULL, *gs4 = NULL, *lbrush4 = NULL, *ibrush = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(dc2, 67))(dc2, &cl);
        CHECK(SUCCEEDED(hr) && cl != NULL, "CreateCommandList failed");
        hr = ((HRESULT (WINAPI *)(void *, const D2D_STOP *, UINT32, UINT32, UINT32, void **))vt_slot(dc, 9))(dc, stops_arr, 2, 0, 0, &gs4);
        hr = ((HRESULT (WINAPI *)(void *, const D2D_LIN_GRAD *, const void *, void *, void **))vt_slot(dc, 10))(dc, &lgp, NULL, gs4, &lbrush4);
        /* Record a FillRectangle with lbrush4 into CommandList using dc2 */
        ((void (WINAPI *)(void *, void *))vt_slot(dc2, 74))(dc2, cl);
        ((void (WINAPI *)(void *))vt_slot(dc2, 48))(dc2);
        D2D_RECT_F rc = { 0.f, 0.f, 16.f, 16.f };
        ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc2, 17))(dc2, &rc, lbrush4);
        HRESULT end_hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc2, 49))(dc2, NULL, NULL);
        HRESULT close_hr = ((HRESULT (WINAPI *)(void *))vt_slot(cl, 5))(cl); /* Close */
        ((void (WINAPI *)(void *, void *))vt_slot(dc2, 74))(dc2, tgt2);

        D2D_IMG_BRUSH ibp = { { 0.f, 0.f, 16.f, 16.f }, 0, 0, 1 };
        hr = ((HRESULT (WINAPI *)(void *, void *, const D2D_IMG_BRUSH *, const void *, void **))vt_slot(dc, 65))(dc, cl, &ibp, NULL, &ibrush);
        CHECK(SUCCEEDED(hr) && ibrush != NULL, "CreateImageBrush failed hr=%#lx", (unsigned long)hr);

        /* First CreateTexture2D allocates tile target; 2nd CreateTexture2D is GradientStops::srv_for inside on_texture! */
        ULONG ib_rc0 = get_refcount(ibrush);
        InterlockedExchange(&g_throw_countdown, 2);
        InterlockedExchange(&g_throw_in, THROW_CREATE_TEX);
        int caught = CATCH_EXC(((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, ibrush));
        LONG cd_left = InterlockedCompareExchange(&g_throw_countdown, 0, 0);
        InterlockedExchange(&g_throw_in, THROW_NONE);
        CHECK(caught == 1 && get_refcount(ibrush) == ib_rc0 && check_flock_unlocked(dev),
              "RT::on_texture SEH unwind: caught=%d cd=%ld end=%#lx close=%#lx ibrush=%lu/%lu",
              caught, (long)cd_left, (unsigned long)end_hr, (unsigned long)close_hr,
              (unsigned long)get_refcount(ibrush), (unsigned long)ib_rc0);

        /* Verify drawing with ibrush succeeds normally afterward (scratch->drawing reset cleanly!) */
        ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, ibrush);

        com_rel(ibrush);
        com_rel(lbrush4);
        com_rel(gs4);
        com_rel(cl);
    }

    /* ---- 6. H30-GUM-05: PropsT::GetValue("WicBitmapSource") & FX_EXT_BITMAP_SOURCE SEH unwind ---- */
    {
        void *fx = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1BitmapSource_, &fx);
        CHECK(SUCCEEDED(hr) && fx != NULL, "CreateEffect(BitmapSource) failed hr=%#lx", (unsigned long)hr);
        if (fx) {
            MockWicSrc wsrc = { g_mwic_vt, 1, 0 };
            void *wptr = &wsrc;
            /* Property 0 is WicBitmapSource (T_IUNKNOWN = 10) */
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx, 9))(
                fx, 0, 10 /* T_IUNKNOWN */, (const BYTE *)&wptr, (UINT32)sizeof(wptr));
            CHECK(SUCCEEDED(hr) && wsrc.refs >= 2, "SetValue(WicBitmapSource) failed hr=%#lx refs=%ld", (unsigned long)hr, (long)wsrc.refs);

            /* 6a: GetValue("WicBitmapSource") throws in wsrc->AddRef() -> hbox UnwindUndo must not leak WicSrcHold! */
            wsrc.throw_on_addref = 1;
            void *out_ptr = NULL;
            int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32, UINT32, BYTE *, UINT32))vt_slot(fx, 11))(
                fx, 0, 10, (BYTE *)&out_ptr, (UINT32)sizeof(out_ptr)));
            wsrc.throw_on_addref = 0;
            CHECK(caught == 1 && check_flock_unlocked(dev), "GetValue(WicBitmapSource) SEH unwind: caught=%d", caught);

            /* 6b: DrawImage on BitmapSource effect throwing in FX_EXT_BITMAP_SOURCE -> ps_fx/sampler */
            void *fx_out = NULL;
            ((void (WINAPI *)(void *, void **))vt_slot(fx, 18))(fx, &fx_out);
            CHECK(fx_out != NULL, "BitmapSource GetOutput NULL");
            InterlockedExchange(&g_throw_countdown, 1);
            InterlockedExchange(&g_throw_in, THROW_CREATE_PS);
            caught = CATCH_EXC(((void (WINAPI *)(void *, void *, const D2D_POINT_2F *, const D2D_RECT_F *, UINT32, UINT32))vt_slot(dc, 83))(
                dc, fx_out, NULL, NULL, 1, 0));
            InterlockedExchange(&g_throw_in, THROW_NONE);
            CHECK(caught == 1 && check_flock_unlocked(dev), "FX_EXT_BITMAP_SOURCE SEH unwind: caught=%d", caught);

            com_rel(fx_out);
            com_rel(fx);
            /* If WicSrcHold leaked on GetValue SEH unwind, wsrc.refs would still be > 1! */
            CHECK(wsrc.refs == 1, "WicSrcHold leaked across GetValue SEH unwind: refs=%ld", (long)wsrc.refs);
        }
    }

    ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL);

    com_rel(solid);
    com_rel(src_bmp);
    com_rel(tgt2);
    com_rel(tgt1);
    com_rel(dc2);
    com_rel(dc);
    com_rel(dev2);
    com_rel(dev);
    com_rel(mock_dev);
    com_rel(fac);

    CHECK(InterlockedCompareExchange(&g_live_objs, 0, 0) == 0,
          "Mock D3D11/DXGI objects leaked after full teardown: live=%ld", (long)g_live_objs);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    init_vtables();

    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll) failed");
    if (d2d) {
        pfn_CreateFactory pCreateFactory = (pfn_CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
        CHECK(pCreateFactory != NULL, "D2D1CreateFactory missing");
        if (pCreateFactory) {
            test_factory_qi_probe(pCreateFactory);
            test_register_effect_from_stream_pin(pCreateFactory);
            test_d2d1_pins_and_unwinds(pCreateFactory);
        }
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("TEST_H29_D2D1_P0_PIN_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H29_D2D1_P0_PIN_1440 OK\n");
    return 0;
}
