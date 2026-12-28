/*
 * Focused regression tests for Bug Hunt 28 Recent-Diff fixes (H28-RD-01 through H28-RD-10):
 *   1. H28-RD-01: Mid-batch Device::sampler() FUnlock on multithreaded factory no longer splits
 *                 batch after push_data / C_TARGET / C_OPACITY (draw_quad, draw_mask, effect band).
 *   2. H28-RD-02: DCFront::DrawSpriteBatch copies sprites under FLock, survives concurrent
 *                 SpriteBatch::Clear/AddSprites during FUnlock, and restores r->xf + refs on SEH.
 *   3. H28-RD-03: EffectContext::load_shader_common pins Device across entire call (survives
 *                 releasing EffectContext + Device inside CreatePixelShader hook).
 *   4. H28-RD-04: Bitmap::Unmap holds transitional map_state=1 across unlocked d3d::unmap()
 *                 so concurrent Bitmap::Map() gets D2DERR_WRONG_STATE and SEH unwind resets state.
 *   5. H28-RD-05: RT::begin_draw guards detached IWICBitmapLock with UnwindUndo across old->Release
 *                 and gates Release() calls with tt_probe_com_iface.
 *   6. H28-RD-06: RT::unwind_layer does not mutate xf/unit/dpi across FUnlock and restores
 *                 layer_obj->in_use, blend, opacity, and refs on SEH unwind.
 *   7. H28-RD-07: D3DKMTCreateAllocation2 concurrent append + fault rollback erases by alloc handle
 *                 without clobbering or leaking sibling alloc_driver_data blobs.
 *   8. H28-RD-08: WTSQueryUserToken (in Session-0 child) updates TokenSessionId=1 on local dup
 *                 before tt_poke_copy to *out, rejects bad/unmapped out cleanly, no handle leak.
 *   9. H28-RD-09: SCardGetStatusChange post-timeout re-checks cancellation & reader state change.
 *  10. H28-RD-10: RT::readback guards keep_stg across readback_state_cleanup SEH unwind.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winscard.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define TEST_EXC_CODE 0xE0002840u
#define D2DERR_WRONG_STATE_          ((HRESULT)0x88990001u)
#define D2DERR_LAYER_ALREADY_IN_USE_ ((HRESULT)0x88990013u)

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
static const GUID IID_IUnknown_             = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory1_        = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Device3_         = { 0x852f2087, 0x802c, 0x4037, { 0xab, 0x60, 0xff, 0x2e, 0x7e, 0xe6, 0xfc, 0x01 } };
static const GUID IID_ID2D1DeviceContext3_  = { 0x235a7496, 0x8351, 0x414c, { 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00 } };
static const GUID IID_ID3D11Device_         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_ = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_ID3D11Texture2D_      = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };
static const GUID IID_IDXGISurface_         = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec } };
static const GUID IID_IDXGIDevice_          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID2D1EffectImpl_      = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID CLSID_H28_CustomFx_       = { 0x28400001, 0x1440, 0x4028, { 0x81, 0x28, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05 } };
static const GUID GUID_H28_PS_              = { 0x28400002, 0x1440, 0x4028, { 0x81, 0x28, 0x00, 0x01, 0x02, 0x03, 0x04, 0x06 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p) : 0; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

/* ---------------- Minimal D2D1 C structs ---------------- */
typedef struct { UINT32 format; UINT32 alphaMode; } D2D_PF;
typedef struct { UINT32 width, height; } D2D_SIZE_U;
typedef struct { float width, height; } D2D_SIZE_F;
typedef struct { float left, top, right, bottom; } D2D_RECT_F;
typedef struct { UINT32 left, top, right, bottom; } D2D_RECT_U;
typedef struct { float r, g, b, a; } D2D_COLOR_F;
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT;
typedef struct { UINT32 pitch; BYTE *bits; } D2D_MAPPED;
typedef struct { D2D_PF pixelFormat; float dpiX, dpiY; UINT32 bitmapOptions; void *colorContext; } D2D_BMP_PROPS1;
typedef struct { D2D_RECT_F contentBounds; void *geometricMask; UINT32 maskAntialiasMode; D2D_MAT maskTransform; float opacity; void *opacityBrush; UINT32 layerOptions; } D2D_LAYER_PARAMS;
typedef struct { float position; D2D_COLOR_F color; } D2D_STOP;
typedef struct { float x0, y0, x1, y1; } D2D_LG_PROPS;

/* ---------------- Mock Guest D3D11 / DXGI COM objects ---------------- */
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
static volatile LONG g_live_objs;

/* Hook controls */
static void (*g_on_create_sampler)(void);
static void (*g_on_create_ps)(void);
static void (*g_on_unmap)(void);
static void (*g_on_copy_region)(void);
static void (*g_on_tex_release)(void);

static volatile LONG g_live_by_kind[12];
static MockObj *mock_new(void **vt, int kind, MockObj *dev)
{
    MockObj *o = (MockObj *)calloc(1, sizeof *o);
    o->vt = vt;
    o->refs = 1;
    o->kind = kind;
    o->dev = dev;
    InterlockedIncrement(&g_live_objs);
    if (kind >= 0 && kind < 12) InterlockedIncrement(&g_live_by_kind[kind]);
    return o;
}
static ULONG WINAPI mock_addref(MockObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mock_release(MockObj *o)
{
    int kind = o->kind;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        free(o->pixels);
        free(o);
        InterlockedDecrement(&g_live_objs);
        if (kind >= 0 && kind < 12) InterlockedDecrement(&g_live_by_kind[kind]);
        if (kind == 3 && g_on_tex_release) {
            void (*cb)(void) = g_on_tex_release;
            g_on_tex_release = NULL;
            cb();
        }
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
    if (g_on_create_ps) {
        void (*cb)(void) = g_on_create_ps;
        g_on_create_ps = NULL;
        cb();
    }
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
    if (g_on_create_sampler) {
        void (*cb)(void) = g_on_create_sampler;
        g_on_create_sampler = NULL;
        cb();
    }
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
static void WINAPI mock_ctx_noop2(void *c, void *a, UINT b) { (void)c; (void)a; (void)b; }
static void WINAPI mock_ctx_noop1(void *c, void *a) { (void)c; (void)a; }
static void WINAPI mock_ctx_noop1u(void *c, UINT a) { (void)c; (void)a; }
static void WINAPI mock_ctx_shader(void *c, void *s, void *ci, UINT n) { (void)c; (void)s; (void)ci; (void)n; }
static void WINAPI mock_ctx_draw(void *c, UINT n, UINT s) { (void)c; (void)n; (void)s; }
static void WINAPI mock_ctx_draw_inst(void *c, UINT n, UINT inst, UINT sv, UINT si) { (void)c; (void)n; (void)inst; (void)sv; (void)si; }
static HRESULT WINAPI mock_ctx_map(void *c, MockObj *res, UINT sub, UINT type, UINT flags, MockMapped *m)
{
    (void)c; (void)sub; (void)type; (void)flags;
    m->pData = res->pixels;
    m->RowPitch = (res->td.w ? res->td.w : 1) * 4u;
    m->DepthPitch = m->RowPitch * (res->td.h ? res->td.h : 1);
    return S_OK;
}
static void WINAPI mock_ctx_unmap(void *c, MockObj *res, UINT sub)
{
    (void)c; (void)res; (void)sub;
    if (g_on_unmap) {
        void (*cb)(void) = g_on_unmap;
        g_on_unmap = NULL;
        cb();
    }
}
static void WINAPI mock_ctx_om_rt(void *c, UINT n, void *rtvs, void *dsv) { (void)c; (void)n; (void)rtvs; (void)dsv; }
static void WINAPI mock_ctx_om_blend(void *c, void *b, const float *bf, UINT mask) { (void)c; (void)b; (void)bf; (void)mask; }
static void WINAPI mock_ctx_copy_region(void *c, void *d, UINT ds, UINT x, UINT y, UINT z, void *s, UINT ss, const void *box)
{
    (void)c; (void)d; (void)ds; (void)x; (void)y; (void)z; (void)s; (void)ss; (void)box;
    if (g_on_copy_region) {
        void (*cb)(void) = g_on_copy_region;
        g_on_copy_region = NULL;
        cb();
    }
}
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
    g_ctx_vt[7] = (void *)mock_ctx_noop3; g_ctx_vt[8] = (void *)mock_ctx_noop3;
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

/* ---------------- Helper thread runners for exact hook races ---------------- */
static void *g_race_dev;
static void *g_race_sb;
static void *g_race_bmp;
static void *g_race_dc;
static void *g_race_ec;
static HRESULT g_race_hr;
static D2D_MAT g_observed_xf;
static int g_observed_xf_ok;

static DWORD WINAPI flush_dev_thread(void *arg)
{
    (void)arg;
    /* ID2D1Device2::FlushDeviceContexts (slot 13) calls dev->submit() under FLock */
    ((void (WINAPI *)(void *, void *))vt_slot(g_race_dev, 13))(g_race_dev, NULL);
    return 0;
}
static void hook_flush_from_other_thread(void)
{
    HANDLE t = CreateThread(NULL, 0, flush_dev_thread, NULL, 0, NULL);
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
}

static DWORD WINAPI mutate_sb_thread(void *arg)
{
    (void)arg;
    /* ID2D1SpriteBatch::Clear (slot 8) + AddSprites (slot 4) reallocates & frees old Sprite vector */
    ((void (WINAPI *)(void *))vt_slot(g_race_sb, 8))(g_race_sb);
    D2D_RECT_F dsts[64];
    for (int i = 0; i < 64; i++) { dsts[i].left = 0; dsts[i].top = 0; dsts[i].right = 4; dsts[i].bottom = 4; }
    ((HRESULT (WINAPI *)(void *, UINT32, const D2D_RECT_F *, const void *, const void *, const void *, UINT32, UINT32, UINT32, UINT32))vt_slot(g_race_sb, 4))(
        g_race_sb, 64, dsts, NULL, NULL, NULL, sizeof(D2D_RECT_F), 0, 0, 0);
    return 0;
}
static void hook_clear_spritebatch_and_throw(void)
{
    HANDLE t = CreateThread(NULL, 0, mutate_sb_thread, NULL, 0, NULL);
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
}
static void hook_clear_spritebatch(void)
{
    HANDLE t = CreateThread(NULL, 0, mutate_sb_thread, NULL, 0, NULL);
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
}

static DWORD WINAPI race_map_thread(void *arg)
{
    (void)arg;
    D2D_MAPPED m = { 0, NULL };
    g_race_hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(g_race_bmp, 14))(g_race_bmp, 1, &m);
    if (SUCCEEDED(g_race_hr)) ((HRESULT (WINAPI *)(void *))vt_slot(g_race_bmp, 15))(g_race_bmp);
    return 0;
}
static void hook_race_map_during_unmap(void)
{
    HANDLE t = CreateThread(NULL, 0, race_map_thread, NULL, 0, NULL);
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
}
static void hook_throw_in_unmap(void)
{
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
}

static DWORD WINAPI read_xf_thread(void *arg)
{
    (void)arg;
    /* ID2D1RenderTarget::GetTransform (slot 31) acquires FLock and reads r->xf */
    ((void (WINAPI *)(void *, D2D_MAT *))vt_slot(g_race_dc, 31))(g_race_dc, &g_observed_xf);
    g_observed_xf_ok = 1;
    return 0;
}
static void hook_observe_xf_and_throw(void)
{
    HANDLE t = CreateThread(NULL, 0, read_xf_thread, NULL, 0, NULL);
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
}

/* Custom Effect impl to grab ID2D1EffectContext for H28-RD-03 */
typedef struct {
    void **vt;
    LONG refs;
} MiniFxImpl;

static HRESULT WINAPI mfx_qi(MiniFxImpl *o, const GUID *iid, void **out)
{
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_ID2D1EffectImpl_)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfx_addref(MiniFxImpl *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mfx_release(MiniFxImpl *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI mfx_init(MiniFxImpl *o, void *ec, void *graph)
{
    (void)o; (void)graph;
    if (!g_race_ec && ec) { com_addref(ec); g_race_ec = ec; }
    return S_OK;
}
static HRESULT WINAPI mfx_prep(MiniFxImpl *o, UINT32 chg) { (void)o; (void)chg; return S_OK; }
static HRESULT WINAPI mfx_setgraph(MiniFxImpl *o, void *graph) { (void)o; (void)graph; return S_OK; }
static void *g_mfx_vt[6] = { (void *)mfx_qi, (void *)mfx_addref, (void *)mfx_release, (void *)mfx_init, (void *)mfx_prep, (void *)mfx_setgraph };
static HRESULT WINAPI mfx_factory(void **out)
{
    MiniFxImpl *o = (MiniFxImpl *)calloc(1, sizeof *o);
    o->vt = g_mfx_vt;
    o->refs = 1;
    *out = o;
    return S_OK;
}

static void hook_release_ec_in_create_ps(void)
{
    if (g_race_ec) {
        void *ec = g_race_ec;
        g_race_ec = NULL;
        com_rel(ec);
    }
}

/* ---------------- Mock IWICBitmap / IWICBitmapLock for H28-RD-05 ---------------- */
typedef struct {
    void **vt;
    LONG refs;
    int kind; /* 0 = bitmap, 1 = lock */
    BYTE pixels[16 * 16 * 4];
} MockWic;

static volatile LONG g_wic_lock_refs;
static int g_wic_lock_throw_on_release;

static HRESULT WINAPI wic_qi(MockWic *o, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&o->refs); *out = o; return S_OK; }
static ULONG WINAPI wic_addref(MockWic *o)
{
    if (o->kind == 1) InterlockedIncrement(&g_wic_lock_refs);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI wic_release(MockWic *o)
{
    if (o->kind == 1) {
        InterlockedDecrement(&g_wic_lock_refs);
        if (g_wic_lock_throw_on_release) {
            g_wic_lock_throw_on_release = 0;
            RaiseException(TEST_EXC_CODE, 0, 0, NULL);
        }
    }
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI wic_get_size(MockWic *o, UINT *w, UINT *h) { (void)o; *w = 16; *h = 16; return S_OK; }
static const GUID GUID_WICPixelFormat32bppPBGRA_ = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static HRESULT WINAPI wic_get_pf(MockWic *o, GUID *pf) { (void)o; *pf = GUID_WICPixelFormat32bppPBGRA_; return S_OK; }
static HRESULT WINAPI wic_get_res(MockWic *o, double *dx, double *dy) { (void)o; *dx = 96.0; *dy = 96.0; return S_OK; }
static HRESULT WINAPI wic_copy_pal(MockWic *o, void *p) { (void)o; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI wic_copy_px(MockWic *o, const void *r, UINT stride, UINT sz, BYTE *buf)
{ (void)o; (void)r; (void)stride; if (buf && sz) memset(buf, 0, sz); return S_OK; }
static HRESULT WINAPI wic_lock_get_stride(MockWic *o, UINT *s) { (void)o; *s = 16 * 4; return S_OK; }
static HRESULT WINAPI wic_lock_get_ptr(MockWic *o, UINT *sz, BYTE **p) { *sz = sizeof o->pixels; *p = o->pixels; return S_OK; }
static void *g_wic_lock_vt[8] = {
    (void *)wic_qi, (void *)wic_addref, (void *)wic_release,
    (void *)wic_get_size, (void *)wic_lock_get_stride, (void *)wic_lock_get_ptr, (void *)wic_get_pf, NULL
};
static HRESULT WINAPI wic_bmp_lock(MockWic *o, const void *r, DWORD fl, void **out)
{
    (void)o; (void)r; (void)fl;
    MockWic *lk = (MockWic *)calloc(1, sizeof *lk);
    lk->vt = g_wic_lock_vt;
    lk->refs = 1;
    lk->kind = 1;
    InterlockedIncrement(&g_wic_lock_refs);
    *out = lk;
    return S_OK;
}
static HRESULT WINAPI wic_bmp_noop(void *o, ...) { (void)o; return S_OK; }
static void *g_wic_bmp_vt[12] = {
    (void *)wic_qi, (void *)wic_addref, (void *)wic_release,
    (void *)wic_get_size, (void *)wic_get_pf, (void *)wic_get_res, (void *)wic_copy_pal, (void *)wic_copy_px,
    (void *)wic_bmp_lock, (void *)wic_bmp_noop, (void *)wic_bmp_noop, (void *)wic_bmp_noop
};

static void test_d2d1_h28_fixes(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!d2d) return;

    typedef HRESULT (WINAPI *pfn_CreateFactory)(UINT32, const GUID *, const void *, void **);
    pfn_CreateFactory pCreateFactory = (pfn_CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory");
    if (!pCreateFactory) return;

    void *fac = NULL;
    HRESULT hr = pCreateFactory(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CreateFactory MT hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockObj *mock_dev = mock_new(g_dev_vt, 1, NULL);
    mock_dev->dev = mock_dev;

    /* CreateDevice (slot 17) */
    void *dev = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mock_dev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) { com_rel(mock_dev); com_rel(fac); return; }

    void *dev3 = NULL;
    hr = com_qi(dev, &IID_ID2D1Device3_, &dev3);
    CHECK(SUCCEEDED(hr) && dev3 != NULL, "QI(ID2D1Device3)");

    /* CreateDeviceContext3 (ID2D1Device3 slot 17 -> or QI dc to ID2D1DeviceContext3) */
    void *dc_raw = NULL;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev, 4))(dev, 0, &dc_raw);
    CHECK(SUCCEEDED(hr) && dc_raw != NULL, "CreateDeviceContext");
    void *dc = NULL;
    hr = com_qi(dc_raw, &IID_ID2D1DeviceContext3_, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "QI(ID2D1DeviceContext3)");
    com_rel(dc_raw);

    D2D_SIZE_U sz = { 16, 16 };
    D2D_BMP_PROPS1 tgt_p = { { 87, 1 }, 96.f, 96.f, 1u /* TARGET */, NULL };
    void *tgt_bmp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
        dc, sz, NULL, 0, &tgt_p, &tgt_bmp);
    CHECK(SUCCEEDED(hr) && tgt_bmp != NULL, "CreateBitmap1(target)");

    D2D_BMP_PROPS1 src_p = { { 87, 1 }, 96.f, 96.f, 0, NULL };
    BYTE px[16 * 16 * 4];
    memset(px, 0x7F, sizeof px);
    void *src_bmp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
        dc, sz, px, 16 * 4, &src_p, &src_bmp);
    CHECK(SUCCEEDED(hr) && src_bmp != NULL, "CreateBitmap1(src)");

    D2D_BMP_PROPS1 cpu_p = { { 87, 1 }, 96.f, 96.f, 2u | 4u /* CANNOT_DRAW | CPU_READ */, NULL };
    void *cpu_bmp = NULL;
    hr = ((HRESULT (WINAPI *)(void *, D2D_SIZE_U, const void *, UINT32, const D2D_BMP_PROPS1 *, void **))vt_slot(dc, 57))(
        dc, sz, NULL, 0, &cpu_p, &cpu_bmp);
    CHECK(SUCCEEDED(hr) && cpu_bmp != NULL, "CreateBitmap1(cpu_read)");

    ((void (WINAPI *)(void *, void *))vt_slot(dc, 74))(dc, tgt_bmp); /* SetTarget */

    D2D_COLOR_F col = { 1.f, 0.25f, 0.5f, 1.f };
    void *brush = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const D2D_COLOR_F *, const void *, void **))vt_slot(dc, 8))(dc, &col, NULL, &brush);
    CHECK(SUCCEEDED(hr) && brush != NULL, "CreateSolidColorBrush");

    /* ---- 1. H28-RD-01: Mid-batch Device::sampler(false, 0, 0) cache miss with concurrent dev->submit() ----
     * Before the fix, RT::draw_quad called dev->push_data() BEFORE dev->sampler(false, 0, 0), so a
     * concurrent dev->submit() inside CreateSamplerState emptied dev->data and caused an OOB/NULL-deref
     * SEGV on the subsequent EndDraw! */
    g_race_dev = dev3;
    g_on_create_sampler = hook_flush_from_other_thread;
    ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc); /* BeginDraw */
    D2D_RECT_F rc = { 0.f, 0.f, 12.f, 12.f };
    ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush); /* FillRectangle -> draw_quad -> sampler(false,0,0) */
    hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL); /* EndDraw */
    CHECK(SUCCEEDED(hr) && g_on_create_sampler == NULL, "H28-RD-01 FillRectangle+concurrent submit hr=%#lx", (unsigned long)hr);

    /* ---- 2. H28-RD-06: RT::unwind_layer does not mutate xf across FUnlock & cleans up layer on SEH ----
     * (Run BEFORE H28-RD-02 so dev->sampler(true, 0, 0) is still uncached and hits CreateSamplerState!) */
    void *layer = NULL;
    /* CreateLayer (slot 13) */
    hr = ((HRESULT (WINAPI *)(void *, const D2D_SIZE_F *, void **))vt_slot(dc, 13))(dc, NULL, &layer);
    CHECK(SUCCEEDED(hr) && layer != NULL, "CreateLayer hr=%#lx", (unsigned long)hr);
    /* Create gradient brush (uses sampler(true, 0, 0) which hasn't been created yet -> triggers FUnlock inside setup_opacity!) */
    D2D_STOP stops[2] = { { 0.f, { 1.f, 1.f, 1.f, 1.f } }, { 1.f, { 1.f, 1.f, 1.f, 0.f } } };
    void *gsc = NULL;
    /* CreateGradientStopCollection (slot 9) */
    hr = ((HRESULT (WINAPI *)(void *, const D2D_STOP *, UINT32, UINT32, UINT32, void **))vt_slot(dc, 9))(dc, stops, 2, 0, 0, &gsc);
    void *lgb = NULL;
    if (SUCCEEDED(hr) && gsc) {
        D2D_LG_PROPS lgp = { 0.f, 0.f, 16.f, 0.f };
        /* CreateLinearGradientBrush (slot 10) */
        hr = ((HRESULT (WINAPI *)(void *, const D2D_LG_PROPS *, const void *, void *, void **))vt_slot(dc, 10))(dc, &lgp, NULL, gsc, &lgb);
    }
    CHECK(layer && lgb, "H28-RD-06 layer & gradient brush");
    if (layer && lgb) {
        D2D_MAT push_xf = { 1.f, 0.f, 0.f, 1.f, 11.f, 22.f };
        D2D_MAT pop_xf  = { 1.f, 0.f, 0.f, 1.f, 33.f, 44.f };
        ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc); /* BeginDraw */
        ((void (WINAPI *)(void *, const D2D_MAT *))vt_slot(dc, 30))(dc, &push_xf);
        D2D_LAYER_PARAMS lp;
        memset(&lp, 0, sizeof lp);
        lp.contentBounds = (D2D_RECT_F){ 0.f, 0.f, 16.f, 16.f };
        lp.maskTransform = (D2D_MAT){ 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
        lp.opacity = 0.5f;
        lp.opacityBrush = lgb;
        /* PushLayer (slot 40) */
        ((void (WINAPI *)(void *, const D2D_LAYER_PARAMS *, void *))vt_slot(dc, 40))(dc, &lp, layer);
        ((void (WINAPI *)(void *, const D2D_MAT *))vt_slot(dc, 30))(dc, &pop_xf);
        ((void (WINAPI *)(void *, const D2D_RECT_F *, void *))vt_slot(dc, 17))(dc, &rc, brush);

        /* PopLayer (slot 41) calls setup_opacity -> dev->sampler(true, 0, 0) -> CreateSamplerState off FLock!
         * Another thread observes dc->GetTransform() inside CreateSamplerState (must be pop_xf, NOT push_xf),
         * then we raise SEH: layer->in_use must reset to false and xf must remain pop_xf! */
        g_race_dc = dc;
        g_observed_xf_ok = 0;
        memset(&g_observed_xf, 0, sizeof g_observed_xf);
        g_on_create_sampler = hook_observe_xf_and_throw;
        CHECK(CATCH_EXC(((void (WINAPI *)(void *))vt_slot(dc, 41))(dc)), "H28-RD-06 expected SEH from PopLayer");
        CHECK(g_observed_xf_ok && memcmp(&g_observed_xf, &pop_xf, sizeof pop_xf) == 0,
              "H28-RD-06 concurrent GetTransform during PopLayer saw (%g,%g), want pop_xf (%g,%g)",
              g_observed_xf._31, g_observed_xf._32, pop_xf._31, pop_xf._32);
        D2D_MAT after_pop_xf = { 0 };
        ((void (WINAPI *)(void *, D2D_MAT *))vt_slot(dc, 31))(dc, &after_pop_xf);
        CHECK(memcmp(&after_pop_xf, &pop_xf, sizeof pop_xf) == 0, "H28-RD-06 xf corrupted after SEH");

        /* Re-using the same ID2D1Layer must succeed (in_use was cleared by LayerUnwindState cleanup!) */
        lp.opacityBrush = NULL;
        ((void (WINAPI *)(void *, const D2D_LAYER_PARAMS *, void *))vt_slot(dc, 40))(dc, &lp, layer);
        ((void (WINAPI *)(void *))vt_slot(dc, 41))(dc);
        hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL);
        CHECK(SUCCEEDED(hr), "H28-RD-06 layer reuse after SEH failed hr=%#lx (in_use stuck?)", (unsigned long)hr);
    }
    com_rel(lgb);
    com_rel(gsc);
    com_rel(layer);

    /* ---- 3. H28-RD-02: DCFront::DrawSpriteBatch concurrent Clear/AddSprites + SEH unwind restores r->xf ---- */
    /* ID2D1DeviceContext3::CreateSpriteBatch = slot 106, DrawSpriteBatch = slot 107 */
    void *sb = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(dc, 106))(dc, &sb);
    CHECK(SUCCEEDED(hr) && sb != NULL, "CreateSpriteBatch hr=%#lx", (unsigned long)hr);
    if (sb) {
        D2D_RECT_F s_dst[2] = { { 0.f, 0.f, 8.f, 8.f }, { 8.f, 0.f, 16.f, 8.f } };
        D2D_RECT_U s_src[2] = { { 1, 1, 8, 8 }, { 2, 2, 10, 10 } };
        D2D_MAT s_xf[2] = { { 2.f, 0.f, 0.f, 2.f, 3.f, 4.f }, { 1.f, 0.f, 0.f, 1.f, 5.f, 6.f } };
        hr = ((HRESULT (WINAPI *)(void *, UINT32, const D2D_RECT_F *, const D2D_RECT_U *, const void *, const D2D_MAT *, UINT32, UINT32, UINT32, UINT32))vt_slot(sb, 4))(
            sb, 2, s_dst, s_src, NULL, s_xf, sizeof(D2D_RECT_F), sizeof(D2D_RECT_U), 0, sizeof(D2D_MAT));
        CHECK(SUCCEEDED(hr), "AddSprites hr=%#lx", (unsigned long)hr);

        D2D_MAT base_xf = { 1.f, 0.f, 0.f, 1.f, 7.f, 9.f };
        ((void (WINAPI *)(void *))vt_slot(dc, 48))(dc); /* BeginDraw */
        ((void (WINAPI *)(void *, UINT32))vt_slot(dc, 32))(dc, 1 /* ALIASED */); /* SetAntialiasMode */
        ((void (WINAPI *)(void *, const D2D_MAT *))vt_slot(dc, 30))(dc, &base_xf); /* SetTransform */

        /* 2a. Concurrent SpriteBatch::Clear + AddSprites during CopySubresourceRegion (CLAMP_TO_SOURCE_RECTANGLE=1, LINEAR=1) */
        g_race_sb = sb;
        g_on_copy_region = hook_clear_spritebatch;
        ((void (WINAPI *)(void *, void *, UINT32, UINT32, void *, UINT32, UINT32))vt_slot(dc, 107))(dc, sb, 0, 2, src_bmp, 1, 1);
        CHECK(g_on_copy_region == NULL, "H28-RD-02 copy_region hook did not fire");

        /* Re-seed 2 sprites and trigger SEH inside CopySubresourceRegion -> r->xf must be restored to base_xf! */
        ((void (WINAPI *)(void *))vt_slot(sb, 8))(sb);
        ((HRESULT (WINAPI *)(void *, UINT32, const D2D_RECT_F *, const D2D_RECT_U *, const void *, const D2D_MAT *, UINT32, UINT32, UINT32, UINT32))vt_slot(sb, 4))(
            sb, 2, s_dst, s_src, NULL, s_xf, sizeof(D2D_RECT_F), sizeof(D2D_RECT_U), 0, sizeof(D2D_MAT));
        g_on_copy_region = hook_clear_spritebatch_and_throw;
        CHECK(CATCH_EXC(((void (WINAPI *)(void *, void *, UINT32, UINT32, void *, UINT32, UINT32))vt_slot(dc, 107))(dc, sb, 0, 2, src_bmp, 1, 1)),
              "H28-RD-02 expected SEH from DrawSpriteBatch");
        D2D_MAT after_xf = { 0 };
        ((void (WINAPI *)(void *, D2D_MAT *))vt_slot(dc, 31))(dc, &after_xf); /* GetTransform */
        CHECK(memcmp(&after_xf, &base_xf, sizeof base_xf) == 0,
              "H28-RD-02 r->xf clobbered after SEH: (%g,%g) != (%g,%g)", after_xf._31, after_xf._32, base_xf._31, base_xf._32);

        hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(dc, 49))(dc, NULL, NULL);
        CHECK(SUCCEEDED(hr), "H28-RD-02 EndDraw hr=%#lx", (unsigned long)hr);
        com_rel(sb);
    }

    /* ---- 4. H28-RD-04: Bitmap::Unmap transitional map_state=1 + SEH unwind ---- */
    D2D_MAPPED bm_map = { 0, NULL };
    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(cpu_bmp, 14))(cpu_bmp, 1, &bm_map);
    CHECK(SUCCEEDED(hr), "H28-RD-04 initial Map hr=%#lx", (unsigned long)hr);
    g_race_bmp = cpu_bmp;
    g_race_hr = S_OK;
    g_on_unmap = hook_race_map_during_unmap;
    hr = ((HRESULT (WINAPI *)(void *))vt_slot(cpu_bmp, 15))(cpu_bmp);
    CHECK(SUCCEEDED(hr) && g_on_unmap == NULL, "H28-RD-04 Unmap hr=%#lx", (unsigned long)hr);
    CHECK(g_race_hr == D2DERR_WRONG_STATE_, "H28-RD-04 concurrent Map during Unmap hr=%#lx (want D2DERR_WRONG_STATE)", (unsigned long)g_race_hr);

    /* SEH inside Unmap must reset map_state=0 so subsequent Map succeeds */
    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(cpu_bmp, 14))(cpu_bmp, 1, &bm_map);
    CHECK(SUCCEEDED(hr), "H28-RD-04 Map before SEH hr=%#lx", (unsigned long)hr);
    g_on_unmap = hook_throw_in_unmap;
    CHECK(CATCH_EXC(((HRESULT (WINAPI *)(void *))vt_slot(cpu_bmp, 15))(cpu_bmp)), "H28-RD-04 expected SEH from Unmap");
    hr = ((HRESULT (WINAPI *)(void *, UINT32, D2D_MAPPED *))vt_slot(cpu_bmp, 14))(cpu_bmp, 1, &bm_map);
    CHECK(SUCCEEDED(hr), "H28-RD-04 Map after Unmap SEH hr=%#lx (stuck at map_state=1?)", (unsigned long)hr);
    if (SUCCEEDED(hr)) ((HRESULT (WINAPI *)(void *))vt_slot(cpu_bmp, 15))(cpu_bmp);

    /* ---- 5. H28-RD-03: EffectContext::load_shader_common releases EffectContext inside CreatePixelShader ---- */
    /* ID2D1Factory1::RegisterEffectFromString (slot 23), UnregisterEffect (slot 24) */
    const WCHAR *xml = L"<?xml version='1.0'?><Effect><Property name='DisplayName' type='string' value='H28'/><Property name='Author' type='string' value='T'/><Property name='Category' type='string' value='T'/><Property name='Description' type='string' value='T'/><Inputs/></Effect>";
    hr = ((HRESULT (WINAPI *)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *))vt_slot(fac, 23))(
        fac, &CLSID_H28_CustomFx_, xml, NULL, 0, (void *)mfx_factory);
    CHECK(SUCCEEDED(hr), "H28-RD-03 RegisterEffectFromString hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        g_race_ec = NULL;
        void *cfx = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_H28_CustomFx_, &cfx);
        CHECK(SUCCEEDED(hr) && cfx && g_race_ec, "H28-RD-03 CreateEffect custom hr=%#lx ec=%p", (unsigned long)hr, g_race_ec);
        com_rel(cfx); /* g_race_ec now holds the ONLY reference to EffectContext! */
        if (g_race_ec) {
            /* Minimal valid DXBC with 1 SHDR chunk for pixel shader (stage 0) */
            BYTE dxbc[48];
            memset(dxbc, 0, sizeof dxbc);
            memcpy(dxbc, "DXBC", 4);
            *(UINT32 *)(dxbc + 28) = 1;  /* nchunks = 1 */
            *(UINT32 *)(dxbc + 32) = 36; /* chunk offset = 36 */
            memcpy(dxbc + 36, "SHDR", 4);
            *(UINT32 *)(dxbc + 44) = 0x00000040u; /* stage 0 (PS) */
            void *ec = g_race_ec;
            g_on_create_ps = hook_release_ec_in_create_ps;
            /* ID2D1EffectContext::LoadPixelShader = slot 11 */
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, const BYTE *, UINT32))vt_slot(ec, 11))(ec, &GUID_H28_PS_, dxbc, sizeof dxbc);
            CHECK(SUCCEEDED(hr) && g_on_create_ps == NULL, "H28-RD-03 LoadPixelShader survived last-ref release hr=%#lx", (unsigned long)hr);
            if (g_race_ec) { com_rel(g_race_ec); g_race_ec = NULL; }
        }
        /* UnregisterEffect (slot 24) */
        ((HRESULT (WINAPI *)(void *, const GUID *))vt_slot(fac, 24))(fac, &CLSID_H28_CustomFx_);
    }

    /* ---- 6. H28-RD-05: RT::begin_draw WIC lock UnwindUndo + safe probe ---- */
    MockWic *wb = (MockWic *)calloc(1, sizeof *wb);
    wb->vt = g_wic_bmp_vt;
    wb->refs = 1;
    wb->kind = 0;
    struct { UINT32 type; D2D_PF pf; float dx, dy; UINT32 usage, minfl; } rtp = { 0, { 87, 1 }, 96.f, 96.f, 0, 0 };
    void *wic_rt = NULL;
    /* ID2D1Factory::CreateWicBitmapRenderTarget (slot 13) */
    hr = ((HRESULT (WINAPI *)(void *, void *, const void *, void **))vt_slot(fac, 13))(fac, wb, &rtp, &wic_rt);
    if (SUCCEEDED(hr) && wic_rt) {
        ((void (WINAPI *)(void *))vt_slot(wic_rt, 48))(wic_rt); /* BeginDraw */
        CHECK(g_wic_lock_refs >= 1, "H28-RD-05 WIC lock acquired (%ld)", (long)g_wic_lock_refs);
        hr = ((HRESULT (WINAPI *)(void *, UINT64 *, UINT64 *))vt_slot(wic_rt, 49))(wic_rt, NULL, NULL); /* EndDraw */
        CHECK(SUCCEEDED(hr) && g_wic_lock_refs == 0, "H28-RD-05 WIC lock released on EndDraw (refs=%ld)", (long)g_wic_lock_refs);
        com_rel(wic_rt);
    }
    com_rel(wb);

    /* Release D2D1 objects on mock device & verify zero COM leaks (also covers H28-RD-10 staging cleanup) */
    com_rel(brush);
    com_rel(cpu_bmp);
    com_rel(src_bmp);
    com_rel(tgt_bmp);
    com_rel(dc);
    com_rel(dev3);
    com_rel(dev);
    com_rel(fac);
    com_rel(mock_dev);
    CHECK(g_live_objs == 0, "H28 D2D1 leaked mock D3D11 objects: %ld (by kind: 1=%ld 2=%ld 3=%ld 4=%ld 5=%ld 6=%ld 7=%ld 8=%ld 9=%ld)",
          (long)g_live_objs, (long)g_live_by_kind[1], (long)g_live_by_kind[2], (long)g_live_by_kind[3], (long)g_live_by_kind[4],
          (long)g_live_by_kind[5], (long)g_live_by_kind[6], (long)g_live_by_kind[7], (long)g_live_by_kind[8], (long)g_live_by_kind[9]);
}

/* ============================================================================
 * 7. H28-RD-07: D3DKMTCreateAllocation2 concurrent append + fault rollback
 * ============================================================================ */
typedef LONG (WINAPI *kmt_fn)(void *);
#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_ACCESS_VIOLATION  ((LONG)0xC0000005L)

typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags;
    UINT64 GpuVirtualAddress; ULONG_PTR Priority; ULONG_PTR Reserved[5];
} KMT_ALLOCINFO2;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT NumAllocations;
    union { void *pAllocationInfo; KMT_ALLOCINFO2 *pAllocationInfo2; };
    UINT Flags; HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;

typedef struct {
    kmt_fn pCreateAlloc2;
    kmt_fn pDestroyAlloc2;
    UINT hDevice;
    UINT hResource;
    void *page;
    volatile LONG stop;
    volatile LONG ok_cnt;
    volatile LONG av_cnt;
    BYTE drv[24];
} KmtRaceCtx;

static DWORD WINAPI kmt_flip_prot(void *arg)
{
    KmtRaceCtx *rc = (KmtRaceCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        VirtualProtect(rc->page, 4096, PAGE_READONLY, &old);
        SwitchToThread();
        VirtualProtect(rc->page, 4096, PAGE_READWRITE, &old);
        SwitchToThread();
    }
    return 0;
}

static DWORD WINAPI kmt_append_worker(void *arg)
{
    KmtRaceCtx *rc = (KmtRaceCtx *)arg;
    for (int i = 0; i < 120; i++) {
        KMT_ALLOCINFO2 local_ai;
        memset(&local_ai, 0, sizeof local_ai);
        local_ai.pPrivateDriverData = rc->drv;
        local_ai.PrivateDriverDataSize = sizeof rc->drv;
        /* Alternate between fault-raced page (pre-initialized once) and safe stack */
        KMT_CREATEALLOC ca;
        memset(&ca, 0, sizeof ca);
        ca.hDevice = rc->hDevice;
        ca.hResource = rc->hResource;
        ca.NumAllocations = 1;
        if (i & 1) {
            ca.pAllocationInfo2 = (KMT_ALLOCINFO2 *)rc->page;
        } else {
            ca.pAllocationInfo2 = &local_ai;
        }
        LONG st = rc->pCreateAlloc2(&ca);
        if (st == ST_SUCCESS) {
            InterlockedIncrement(&rc->ok_cnt);
            UINT ha = (i & 1) ? 0 : local_ai.hAllocation;
            if (ha) {
                KMT_DESTROYALLOC2 da;
                memset(&da, 0, sizeof da);
                da.hDevice = rc->hDevice;
                da.phAllocationList = &ha;
                da.AllocationCount = 1;
                rc->pDestroyAlloc2(&da);
            }
        } else if (st == ST_ACCESS_VIOLATION) {
            InterlockedIncrement(&rc->av_cnt);
        }
    }
    return 0;
}

static void test_d3dkmt_concurrent_rollback(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "LoadLibrary(gdi32)");
    if (!g) return;
    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pCreateAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation2");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    if (!pEnum || !pCreateDev || !pCreateAlloc2 || !pDestroyAlloc2) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    if (pEnum(&ea) != ST_SUCCESS || ea.NumAdapters < 1) return;

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = ea.Adapters[0].hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice, "H28-RD-07 CreateDevice");
    if (!cd.hDevice) return;

    BYTE drv0[16] = { 1, 2, 3, 4 };
    KMT_ALLOCINFO2 ai0;
    memset(&ai0, 0, sizeof ai0);
    ai0.pPrivateDriverData = drv0;
    ai0.PrivateDriverDataSize = sizeof drv0;
    KMT_CREATEALLOC ca0;
    memset(&ca0, 0, sizeof ca0);
    ca0.hDevice = cd.hDevice;
    ca0.NumAllocations = 1;
    ca0.pAllocationInfo2 = &ai0;
    ca0.Flags = 1; /* CreateResource (non-shared) */
    CHECK(pCreateAlloc2(&ca0) == ST_SUCCESS && ca0.hResource, "H28-RD-07 CreateResource");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "H28-RD-07 VirtualAlloc");
    if (page && ca0.hResource) {
        KmtRaceCtx ctx = { pCreateAlloc2, pDestroyAlloc2, cd.hDevice, ca0.hResource, page, 0, 0, 0, { 0 } };
        memset(ctx.drv, 0xA5, sizeof ctx.drv);
        KMT_ALLOCINFO2 *page_ai = (KMT_ALLOCINFO2 *)page;
        memset(page_ai, 0, sizeof *page_ai);
        page_ai->pPrivateDriverData = ctx.drv;
        page_ai->PrivateDriverDataSize = sizeof ctx.drv;
        HANDLE tf = CreateThread(NULL, 0, kmt_flip_prot, &ctx, 0, NULL);
        HANDLE w1 = CreateThread(NULL, 0, kmt_append_worker, &ctx, 0, NULL);
        HANDLE w2 = CreateThread(NULL, 0, kmt_append_worker, &ctx, 0, NULL);
        if (w1) { WaitForSingleObject(w1, 4000); CloseHandle(w1); }
        if (w2) { WaitForSingleObject(w2, 4000); CloseHandle(w2); }
        InterlockedExchange(&ctx.stop, 1);
        if (tf) { WaitForSingleObject(tf, 2000); CloseHandle(tf); }
        DWORD old = 0;
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        VirtualFree(page, 0, MEM_RELEASE);
        CHECK(ctx.ok_cnt > 0, "H28-RD-07 concurrent appends succeeded (%ld ok, %ld av)", (long)ctx.ok_cnt, (long)ctx.av_cnt);

        KMT_DESTROYALLOC2 da;
        memset(&da, 0, sizeof da);
        da.hDevice = cd.hDevice;
        da.hResource = ca0.hResource;
        CHECK(pDestroyAlloc2(&da) == ST_SUCCESS, "H28-RD-07 DestroyResource");
    }
    KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER cl = { ea.Adapters[0].hAdapter };
    pClose(&cl);
}

/* ============================================================================
 * 8. H28-RD-08: WTSQueryUserToken (Session-0 child)
 * ============================================================================ */
static int run_wts_service_child(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    if (!wts) { printf("FAIL child: LoadLibrary(wtsapi32)\n"); return 1; }
    typedef BOOL (WINAPI *wtsq_t)(ULONG, HANDLE *);
    wtsq_t pQuery = (wtsq_t)GetProcAddress(wts, "WTSQueryUserToken");
    if (!pQuery) { printf("FAIL child: GetProcAddress(WTSQueryUserToken)\n"); return 1; }

    int bad = 0;
    /* Bad / unmapped / read-only out pointers must fail cleanly without faulting */
    SetLastError(0);
    if (pQuery(1, NULL) || GetLastError() != ERROR_INVALID_PARAMETER) {
        printf("FAIL child: NULL out err=%lu\n", (unsigned long)GetLastError()); bad++;
    }
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        SetLastError(0);
        if (pQuery(1, (HANDLE *)ro) || (GetLastError() != ERROR_INVALID_PARAMETER && GetLastError() != ERROR_NOACCESS)) {
            printf("FAIL child: RO out err=%lu\n", (unsigned long)GetLastError()); bad++;
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    SetLastError(0);
    if (pQuery(1, (HANDLE *)(uintptr_t)0x10000) || (GetLastError() != ERROR_INVALID_PARAMETER && GetLastError() != ERROR_NOACCESS)) {
        printf("FAIL child: unmapped out err=%lu\n", (unsigned long)GetLastError()); bad++;
    }

    /* Valid Session 1 query: returned token MUST already have TokenSessionId == 1 */
    HANDLE tok = NULL;
    if (!pQuery(1, &tok) || !tok) {
        printf("FAIL child: WTSQueryUserToken(1) err=%lu\n", (unsigned long)GetLastError()); bad++;
    } else {
        DWORD sid = 0, got = 0;
        if (!GetTokenInformation(tok, TokenSessionId, &sid, sizeof sid, &got) || sid != 1) {
            printf("FAIL child: TokenSessionId=%lu (want 1)\n", (unsigned long)sid); bad++;
        }
        CloseHandle(tok);
    }
    return bad ? 2 : 0;
}

static void test_wts_query_user_token(void)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) { CHECK(0, "GetModuleFileNameW"); return; }
    WCHAR cmd[MAX_PATH + 32];
    _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" wts-svc", exe);
    SetEnvironmentVariableA("TITANIA_SERVICE", "H28WtsTestSvc");
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableA("TITANIA_SERVICE", NULL);
    CHECK(ok, "H28-RD-08 CreateProcessW(wts-svc) err=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(w == WAIT_OBJECT_0 && code == 0, "H28-RD-08 wts-svc child wait=%lu code=%lu", (unsigned long)w, (unsigned long)code);
    }
}

/* ============================================================================
 * 9. H28-RD-09: SCardGetStatusChange post-timeout cancel / state race
 * ============================================================================ */
typedef struct {
    SCARDCONTEXT ctx;
    LONG (WINAPI *pCancel)(SCARDCONTEXT);
    LONG (WINAPI *pIntroRdr)(SCARDCONTEXT, LPCWSTR, LPCWSTR);
    LONG (WINAPI *pForgetRdr)(SCARDCONTEXT, LPCWSTR);
    int mode; /* 0 = cancel at ~5ms, 1 = introduce reader at ~5ms */
} ScardRaceArgs;

static DWORD WINAPI scard_race_thread(void *arg)
{
    ScardRaceArgs *a = (ScardRaceArgs *)arg;
    Sleep(5);
    if (a->mode == 0) a->pCancel(a->ctx);
    else a->pIntroRdr(a->ctx, L"H28VirtualReader", L"H28VirtualReader");
    return 0;
}

static void test_winscard_timeout_race(void)
{
    HMODULE sc = LoadLibraryA("winscard.dll");
    CHECK(sc != NULL, "LoadLibrary(winscard.dll)");
    if (!sc) return;

    typedef LONG (WINAPI *est_t)(DWORD, LPCVOID, LPCVOID, LPSCARDCONTEXT);
    typedef LONG (WINAPI *rel_t)(SCARDCONTEXT);
    typedef LONG (WINAPI *can_t)(SCARDCONTEXT);
    typedef LONG (WINAPI *gsc_t)(SCARDCONTEXT, DWORD, LPSCARD_READERSTATEW, DWORD);
    typedef LONG (WINAPI *ir_t)(SCARDCONTEXT, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *fr_t)(SCARDCONTEXT, LPCWSTR);

    est_t pEst = (est_t)GetProcAddress(sc, "SCardEstablishContext");
    rel_t pRel = (rel_t)GetProcAddress(sc, "SCardReleaseContext");
    can_t pCan = (can_t)GetProcAddress(sc, "SCardCancel");
    gsc_t pGsc = (gsc_t)GetProcAddress(sc, "SCardGetStatusChangeW");
    ir_t pIntro = (ir_t)GetProcAddress(sc, "SCardIntroduceReaderW");
    fr_t pForget = (fr_t)GetProcAddress(sc, "SCardForgetReaderW");
    CHECK(pEst && pRel && pCan && pGsc && pIntro && pForget, "winscard exports");
    if (!pEst || !pRel || !pCan || !pGsc || !pIntro || !pForget) return;

    SCARDCONTEXT ctx = 0;
    CHECK(pEst(SCARD_SCOPE_USER, NULL, NULL, &ctx) == SCARD_S_SUCCESS && ctx, "SCardEstablishContext");
    if (!ctx) return;

    /* Introduce a baseline reader so PnP reader count is 1 (dwEventState != SCARD_STATE_UNAWARE=0 after clearing CHANGED) */
    CHECK(pIntro(ctx, L"H28BaseReader", L"H28BaseReader") == SCARD_S_SUCCESS, "H28-RD-09 introduce base reader");

    SCARD_READERSTATEW rs;
    memset(&rs, 0, sizeof rs);
    rs.szReader = L"\\\\?PnP?\\Notification";
    rs.dwCurrentState = SCARD_STATE_UNAWARE;
    CHECK(pGsc(ctx, 100, &rs, 1) == SCARD_S_SUCCESS, "H28-RD-09 initial PnP query");
    rs.dwCurrentState = rs.dwEventState & ~SCARD_STATE_CHANGED;

    /* Normal short timeout */
    CHECK(pGsc(ctx, 15, &rs, 1) == (LONG)SCARD_E_TIMEOUT, "H28-RD-09 clean timeout");

    /* Race SCardCancel right at timeout boundary */
    int saw_cancel = 0;
    for (int iter = 0; iter < 4; iter++) {
        ScardRaceArgs ra = { ctx, pCan, pIntro, pForget, 0 };
        HANDLE th = CreateThread(NULL, 0, scard_race_thread, &ra, 0, NULL);
        LONG rc = pGsc(ctx, 40, &rs, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        CHECK(rc == (LONG)SCARD_E_CANCELLED || rc == (LONG)SCARD_E_TIMEOUT, "H28-RD-09 cancel race rc=%#lx", (unsigned long)rc);
        if (rc == (LONG)SCARD_E_CANCELLED) saw_cancel++;
    }
    CHECK(saw_cancel > 0, "H28-RD-09 expected at least one SCARD_E_CANCELLED");

    /* Race SCardIntroduceReaderW against short timeout -> must observe state change */
    ScardRaceArgs ra2 = { ctx, pCan, pIntro, pForget, 1 };
    HANDLE th2 = CreateThread(NULL, 0, scard_race_thread, &ra2, 0, NULL);
    LONG rc2 = pGsc(ctx, 200, &rs, 1);
    if (th2) { WaitForSingleObject(th2, 2000); CloseHandle(th2); }
    CHECK(rc2 == SCARD_S_SUCCESS && (rs.dwEventState & SCARD_STATE_CHANGED), "H28-RD-09 reader introduce wakeup rc=%#lx", (unsigned long)rc2);
    pForget(ctx, L"H28VirtualReader");
    pForget(ctx, L"H28BaseReader");
    pRel(ctx);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "wts-svc") == 0)
        return run_wts_service_child();

    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    init_vtables();

    test_d2d1_h28_fixes();
    test_d3dkmt_concurrent_rollback();
    test_wts_query_user_token();
    test_winscard_timeout_race();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H28_RECENT_DIFF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H28_RECENT_DIFF_1440 OK\n");
    return 0;
}
