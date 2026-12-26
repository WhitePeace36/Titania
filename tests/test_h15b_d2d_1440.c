/*
 * Hunt-15 P1B Direct2D regression tests (H15B-2, H15B-3, H15B-7, H15B-8, H15B-9):
 *   - H15B-2 (d2d1_effect.cpp): custom_input_rectl acquires FLock around effect_bounds & list_bounds
 *   - H15B-3 (d2d1_geom.cpp):   create_geometry_group keeps geometry_impl pin (no release-before-AddRef UAF)
 *   - H15B-7 (d2d1_target.cpp): HwndRTObj::Resize unwinds active layers & preserves core.pf (no size/format revert)
 *   - H15B-8 (d2d1_effect.cpp): CustomEffect::SetValue / SetInput / SetInputCount update pending_change, dirty_all, P_INPUTS
 *   - H15B-9 (d2d1_svg.cpp):    paint_geometry passes NULL (not dash.data()) when dash.empty() -> solid SVG stroke rendered
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
typedef struct ID2D1Image ID2D1Image;

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define DC_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
#define DC2(i) (DC_BASE + 3 + (i))
enum {
    CREATE_SPRITE_BATCH = DC2(11),
    DRAW_SPRITE_BATCH   = DC2(12),
    DC5_CREATE_SVG      = DC_BASE + 23,
    DC5_DRAW_SVG        = DC_BASE + 24
};
enum {
    T_UNKNOWN = 0, T_FLOAT = 5, T_VECTOR4 = 8, T_ARRAY = 12,
    P_INPUTS_IDX = 0x80000005u
};

/* C vtable layout for ID2D1Effect / ID2D1Properties (mingw headers lack C macros for these) */
typedef struct Fx Fx;
struct Fx {
    struct {
        HRESULT (WINAPI *QueryInterface)(Fx *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(Fx *);
        ULONG   (WINAPI *Release)(Fx *);
        UINT32  (WINAPI *GetPropertyCount)(Fx *);
        HRESULT (WINAPI *GetPropertyName)(Fx *, UINT32, WCHAR *, UINT32);
        UINT32  (WINAPI *GetPropertyNameLength)(Fx *, UINT32);
        UINT32  (WINAPI *GetType)(Fx *, UINT32);
        UINT32  (WINAPI *GetPropertyIndex)(Fx *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(Fx *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(Fx *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(Fx *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(Fx *, UINT32, UINT32, BYTE *, UINT32);
        UINT32  (WINAPI *GetValueSize)(Fx *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(Fx *, UINT32, Fx **);
        void    (WINAPI *SetInput)(Fx *, UINT32, ID2D1Image *, BOOL);
        HRESULT (WINAPI *SetInputCount)(Fx *, UINT32);
        void    (WINAPI *GetInput)(Fx *, UINT32, ID2D1Image **);
        UINT32  (WINAPI *GetInputCount)(Fx *);
        void    (WINAPI *GetOutput)(Fx *, ID2D1Image **);
    } *v;
};

/* Struct-return MSVC ABI helpers (safe on both x64 and i386 mingw) */
typedef D2D1_SIZE_U *(WINAPI *size_u_fn)(void *, D2D1_SIZE_U *);
typedef D2D1_PIXEL_FORMAT *(WINAPI *pf_fn)(void *, D2D1_PIXEL_FORMAT *);
static D2D1_SIZE_U rt_pixel_size(ID2D1RenderTarget *rt) { D2D1_SIZE_U s; ((size_u_fn)rt->lpVtbl->GetPixelSize)(rt, &s); return s; }
static D2D1_PIXEL_FORMAT rt_format(ID2D1RenderTarget *rt) { D2D1_PIXEL_FORMAT f; ((pf_fn)rt->lpVtbl->GetPixelFormat)(rt, &f); return f; }

typedef HRESULT (WINAPI *create_batch_t)(void *, void **);
typedef void    (WINAPI *draw_batch_t)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
typedef HRESULT (WINAPI *add_sprites_t)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *,
                                        const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
typedef void    (WINAPI *void_t)(void *);
typedef HRESULT (WINAPI *hr_void_t)(void *);
typedef HRESULT (WINAPI *create_svg_t)(void *, IStream *, D2D1_SIZE_F, void **);
typedef void    (WINAPI *draw_svg_t)(void *, void *);
typedef HRESULT (WINAPI *set_passthrough_t)(void *, UINT32);
typedef HRESULT (WINAPI *reg_effect_t)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *);
typedef HRESULT (WINAPI *unreg_effect_t)(void *, const GUID *);

DEFINE_GUID(IID_ID2D1Factory1_L,      0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(IID_ID2D1EffectImpl_L,    0xa248fd3f, 0x3e6c, 0x4e63, 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9);
DEFINE_GUID(CLSID_D2D1Crop_L,         0xe23f7110, 0x0e9a, 0x4324, 0xaf, 0x47, 0x6a, 0x2c, 0x0c, 0x46, 0xf3, 0x5b);
DEFINE_GUID(CLSID_H15B_CustomFx,      0x8815b008, 0x1440, 0x4d2d, 0x9b, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x88);

/* ---- Custom ID2D1EffectImpl for H15B-2 and H15B-8 ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    float scale;
    UINT32 last_change;
    UINT32 prepare_calls;
    UINT32 setgraph_calls;
} TestEffectImpl;

static TestEffectImpl *g_last_impl = NULL;

static HRESULT WINAPI te_qi(TestEffectImpl *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ID2D1EffectImpl_L)) {
        *out = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI te_addref(TestEffectImpl *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI te_release(TestEffectImpl *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (!r) {
        if (g_last_impl == self) g_last_impl = NULL;
        free(self);
    }
    return r;
}
static HRESULT WINAPI te_init(TestEffectImpl *self, void *ectx, void *graph)
{
    (void)self; (void)ectx;
    return ((set_passthrough_t)SLOT(graph, 11))(graph, 0);
}
static HRESULT WINAPI te_prepare(TestEffectImpl *self, UINT32 change_type)
{
    self->last_change = change_type;
    self->prepare_calls++;
    return S_OK;
}
static HRESULT WINAPI te_setgraph(TestEffectImpl *self, void *graph)
{
    self->setgraph_calls++;
    return ((set_passthrough_t)SLOT(graph, 11))(graph, 0);
}
static void *g_te_vtbl[6] = {
    (void *)te_qi, (void *)te_addref, (void *)te_release,
    (void *)te_init, (void *)te_prepare, (void *)te_setgraph
};
static HRESULT WINAPI te_factory(IUnknown **out)
{
    TestEffectImpl *e = (TestEffectImpl *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->vtbl = g_te_vtbl;
    e->refs = 1;
    e->scale = 1.0f;
    g_last_impl = e;
    *out = (IUnknown *)e;
    return S_OK;
}
static HRESULT WINAPI te_set_scale(IUnknown *unk, const BYTE *data, UINT32 size)
{
    TestEffectImpl *e = (TestEffectImpl *)unk;
    if (!data || size != sizeof(float)) return E_INVALIDARG;
    float v = 0.0f;
    memcpy(&v, data, sizeof(v));
    if (v < 0.0f) return E_INVALIDARG;
    e->scale = v;
    return S_OK;
}
static HRESULT WINAPI te_get_scale(const IUnknown *unk, BYTE *data, UINT32 size, UINT32 *actual)
{
    const TestEffectImpl *e = (const TestEffectImpl *)unk;
    if (actual) *actual = sizeof(float);
    if (!data) return S_OK;
    if (size < sizeof(float)) return E_INVALIDARG;
    memcpy(data, &e->scale, sizeof(e->scale));
    return S_OK;
}

typedef struct {
    const WCHAR *name;
    HRESULT (WINAPI *set_fn)(IUnknown *, const BYTE *, UINT32);
    HRESULT (WINAPI *get_fn)(const IUnknown *, BYTE *, UINT32, UINT32 *);
} PropBind;

static HRESULT reg_fx(ID2D1Factory1 *fac, const GUID *clsid, const WCHAR *xml,
                      const PropBind *binds, UINT32 n, void *fn)
{
    return ((reg_effect_t)SLOT(fac, 23))(fac, clsid, xml, binds, n, fn);
}
static HRESULT unreg_fx(ID2D1Factory1 *fac, const GUID *clsid)
{
    return ((unreg_effect_t)SLOT(fac, 24))(fac, clsid);
}

/* =========================================================================
 * 1. H15B-7: HwndRTObj::Resize with active pushed layer (+ MT FUnlock race)
 * ========================================================================= */
typedef struct {
    ID2D1HwndRenderTarget *hrt;
    volatile LONG stop;
} MtH15B7Ctx;

static DWORD WINAPI h15b7_resizer(LPVOID arg)
{
    MtH15B7Ctx *c = (MtH15B7Ctx *)arg;
    for (int i = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && i < 80; i++) {
        D2D1_SIZE_U sz = { (UINT32)(24 + (i & 3) * 8), (UINT32)(24 + ((i >> 1) & 3) * 8) };
        (void)ID2D1HwndRenderTarget_Resize(c->hrt, &sz);
    }
    return 0;
}

static void test_h15b7(ID2D1Factory1 *fac)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15B7Wnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H15B7Wnd", L"H15B7", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H15B-7 CreateWindowExW");
    if (!hwnd) return;

    D2D1_RENDER_TARGET_PROPERTIES rp = {};
    rp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    rp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    D2D1_HWND_RENDER_TARGET_PROPERTIES hp = {};
    hp.hwnd = hwnd;
    hp.pixelSize.width = 64;
    hp.pixelSize.height = 64;
    hp.presentOptions = D2D1_PRESENT_OPTIONS_IMMEDIATELY;

    ID2D1HwndRenderTarget *hrt = NULL;
    HRESULT hr = ID2D1Factory_CreateHwndRenderTarget((ID2D1Factory *)fac, &rp, &hp, &hrt);
    CHECK(hr == S_OK && hrt != NULL, "H15B-7 CreateHwndRenderTarget: hr=%#lx", (unsigned long)hr);
    if (hrt) {
        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)hrt;
        ID2D1Layer *layer = NULL;
        hr = ID2D1RenderTarget_CreateLayer(rt, NULL, &layer);
        CHECK(hr == S_OK && layer != NULL, "H15B-7 CreateLayer: hr=%#lx", (unsigned long)hr);
        if (layer) {
            D2D1_LAYER_PARAMETERS lp = {};
            lp.contentBounds = (D2D1_RECT_F){ 0.0f, 0.0f, 32.0f, 32.0f };
            lp.maskTransform = (D2D1_MATRIX_3X2_F){ { { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f } } };
            lp.opacity = 1.0f;

            /* 7a. BeginDraw -> PushLayer -> Resize(32x32) -> EndDraw must keep 32x32 and IGNORE alphaMode */
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_PushLayer(rt, &lp, layer);
            D2D1_SIZE_U sz32 = { 32, 32 };
            hr = ID2D1HwndRenderTarget_Resize(hrt, &sz32);
            CHECK(hr == S_OK, "H15B-7a Resize(32x32) with active layer: hr=%#lx", (unsigned long)hr);

            D2D1_PIXEL_FORMAT pf = rt_format(rt);
            CHECK(pf.format == DXGI_FORMAT_B8G8R8A8_UNORM && pf.alphaMode == D2D1_ALPHA_MODE_IGNORE,
                  "H15B-7a format after Resize: fmt=%u alpha=%u (want IGNORE=%u)",
                  (unsigned)pf.format, (unsigned)pf.alphaMode, (unsigned)D2D1_ALPHA_MODE_IGNORE);

            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK, "H15B-7a EndDraw after mid-frame Resize: hr=%#lx", (unsigned long)hr);
            D2D1_SIZE_U ps = rt_pixel_size(rt);
            CHECK(ps.width == 32 && ps.height == 32,
                  "H15B-7a size after EndDraw: %ux%u (want 32x32)", ps.width, ps.height);

            /* 7b. Layer must not stay wedged in_use; PopLayer after mid-frame Resize must not revert size */
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_PushLayer(rt, &lp, layer);
            D2D1_SIZE_U sz48 = { 48, 24 };
            hr = ID2D1HwndRenderTarget_Resize(hrt, &sz48);
            CHECK(hr == S_OK, "H15B-7b Resize(48x24) with active layer: hr=%#lx", (unsigned long)hr);
            ID2D1RenderTarget_PopLayer(rt);
            ps = rt_pixel_size(rt);
            CHECK(ps.width == 48 && ps.height == 24,
                  "H15B-7b size after PopLayer: %ux%u (want 48x24)", ps.width, ps.height);
            (void)ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            ps = rt_pixel_size(rt);
            CHECK(ps.width == 48 && ps.height == 24,
                  "H15B-7b size after EndDraw: %ux%u (want 48x24)", ps.width, ps.height);

            /* 7c. Next normal frame with the same layer must succeed */
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_PushLayer(rt, &lp, layer);
            ID2D1RenderTarget_PopLayer(rt);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK, "H15B-7c normal frame reusing layer: hr=%#lx", (unsigned long)hr);

            /* 7d. Review fix: MT concurrent Resize + PushLayer across FUnlock must never leave stale layers */
            MtH15B7Ctx mctx = { hrt, 0 };
            HANDLE th = CreateThread(NULL, 0, h15b7_resizer, &mctx, 0, NULL);
            CHECK(th != NULL, "H15B-7d CreateThread");
            if (th) {
                for (int i = 0; i < 60; i++) {
                    ID2D1RenderTarget_BeginDraw(rt);
                    ID2D1RenderTarget_PushLayer(rt, &lp, layer);
                    ID2D1RenderTarget_PopLayer(rt);
                    (void)ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                }
                InterlockedExchange(&mctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                D2D1_SIZE_U sz_fin = { 40, 28 };
                hr = ID2D1HwndRenderTarget_Resize(hrt, &sz_fin);
                CHECK(hr == S_OK, "H15B-7d final Resize(40x28): hr=%#lx", (unsigned long)hr);
                ID2D1RenderTarget_BeginDraw(rt);
                ID2D1RenderTarget_PushLayer(rt, &lp, layer);
                ID2D1RenderTarget_PopLayer(rt);
                hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                ps = rt_pixel_size(rt);
                CHECK(hr == S_OK && ps.width == 40 && ps.height == 28,
                      "H15B-7d post-race frame: hr=%#lx size=%ux%u (want 40x28)",
                      (unsigned long)hr, ps.width, ps.height);
            }
            REL(layer);
        }
        REL(hrt);
    }
    DestroyWindow(hwnd);
}

/* =========================================================================
 * 2. H15B-8: CustomEffect::SetValue / SetInput / SetInputCount tracking
 * ========================================================================= */
static void test_h15b8(ID2D1Factory1 *fac, ID2D1DeviceContext *dc, ID2D1Bitmap1 *target,
                       ID2D1Bitmap1 *bmp1, ID2D1Bitmap1 *bmp2)
{
    static const WCHAR xml[] =
        L"<?xml version='1.0'?><Effect>"
        L"<Property name='DisplayName' type='string' value='H15B8'/>"
        L"<Property name='Author' type='string' value='T'/>"
        L"<Property name='Category' type='string' value='T'/>"
        L"<Property name='Description' type='string' value='T'/>"
        L"<Inputs minimum='1' maximum='3'><Input name='Source'/></Inputs>"
        L"<Property name='Scale' type='float' value='1.0'/>"
        L"</Effect>";
    PropBind bind = { L"Scale", te_set_scale, te_get_scale };
    HRESULT hr = reg_fx(fac, &CLSID_H15B_CustomFx, xml, &bind, 1, (void *)te_factory);
    CHECK(hr == S_OK, "H15B-8 RegisterEffectFromString: hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    Fx *fx = NULL;
    hr = dc->lpVtbl->CreateEffect(dc, &CLSID_H15B_CustomFx, (ID2D1Effect **)&fx);
    CHECK(hr == S_OK && fx != NULL && g_last_impl != NULL, "H15B-8 CreateEffect: hr=%#lx", (unsigned long)hr);
    if (!fx || !g_last_impl) {
        unreg_fx(fac, &CLSID_H15B_CustomFx);
        return;
    }
    TestEffectImpl *impl = g_last_impl;

    dc->lpVtbl->SetTarget(dc, (ID2D1Image *)target);
    fx->v->SetInput(fx, 0, (ID2D1Image *)bmp1, TRUE);

    /* Initial draw consumes initial pending_change and clears dirty_all */
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    dc->lpVtbl->DrawImage(dc, (ID2D1Image *)fx, NULL, NULL,
                          D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    CHECK(hr == S_OK && impl->prepare_calls >= 1 && (impl->last_change & 1u) != 0,
          "H15B-8 initial draw: hr=%#lx calls=%u last=%u", (unsigned long)hr, impl->prepare_calls, impl->last_change);

    UINT32 inv_cnt = 99;
    hr = dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)fx, &inv_cnt);
    CHECK(hr == S_OK && inv_cnt == 0, "H15B-8 clean invalid rect count=%u (want 0)", inv_cnt);

    /* 8a. Failing SetValue must NOT set pending_change or dirty_all */
    float bad_v = -2.0f;
    hr = fx->v->SetValue(fx, 0, T_FLOAT, (const BYTE *)&bad_v, sizeof(bad_v));
    CHECK(hr == E_INVALIDARG, "H15B-8a failing SetValue hr=%#lx", (unsigned long)hr);
    inv_cnt = 99;
    (void)dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)fx, &inv_cnt);
    CHECK(inv_cnt == 0, "H15B-8a failing SetValue left dirty=%u (want 0)", inv_cnt);

    /* 8b. Succeeding SetValue must set pending_change|=PROPERTIES(1) and dirty_all */
    float good_v = 2.5f;
    hr = fx->v->SetValue(fx, 0, T_FLOAT, (const BYTE *)&good_v, sizeof(good_v));
    CHECK(hr == S_OK, "H15B-8b SetValue(2.5) hr=%#lx", (unsigned long)hr);
    inv_cnt = 0;
    (void)dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)fx, &inv_cnt);
    CHECK(inv_cnt == 1, "H15B-8b invalid rects after SetValue: %u (want 1)", inv_cnt);
    good_v = 3.0f;
    hr = fx->v->SetValue(fx, 0, T_FLOAT, (const BYTE *)&good_v, sizeof(good_v));
    CHECK(hr == S_OK, "H15B-8b SetValue(3.0) hr=%#lx", (unsigned long)hr);
    impl->last_change = 0xDEADu;
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    dc->lpVtbl->DrawImage(dc, (ID2D1Image *)fx, NULL, NULL,
                          D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    CHECK(impl->last_change == 1u, "H15B-8b PrepareForRender after SetValue: %u (want 1=PROPERTIES)", impl->last_change);

    /* 8c. SetInput(..., FALSE): dirty_all stays false, pending_change |= CONTEXT (2) */
    fx->v->SetInput(fx, 0, (ID2D1Image *)bmp2, FALSE);
    inv_cnt = 99;
    (void)dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)fx, &inv_cnt);
    CHECK(inv_cnt == 0, "H15B-8c SetInput(invalidate=FALSE) dirty=%u (want 0)", inv_cnt);
    impl->last_change = 0xDEADu;
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    dc->lpVtbl->DrawImage(dc, (ID2D1Image *)fx, NULL, NULL,
                          D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    CHECK(impl->last_change == 2u, "H15B-8c PrepareForRender after SetInput(FALSE): %u (want 2=CONTEXT)", impl->last_change);

    /* 8d. SetInput(..., TRUE): dirty_all becomes true, pending_change |= CONTEXT (2) */
    fx->v->SetInput(fx, 0, (ID2D1Image *)bmp1, TRUE);
    inv_cnt = 0;
    (void)dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)fx, &inv_cnt);
    CHECK(inv_cnt == 1, "H15B-8d SetInput(invalidate=TRUE) dirty=%u (want 1)", inv_cnt);
    fx->v->SetInput(fx, 0, (ID2D1Image *)bmp1, TRUE);
    impl->last_change = 0xDEADu;
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    dc->lpVtbl->DrawImage(dc, (ID2D1Image *)fx, NULL, NULL,
                          D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    CHECK(impl->last_change == 2u, "H15B-8d PrepareForRender after SetInput(TRUE): %u (want 2=CONTEXT)", impl->last_change);

    /* 8e. SetInputCount(2): updates P_INPUTS value & subproperties, dirty_all=true, pending_change|=GRAPH(4) */
    hr = fx->v->SetInputCount(fx, 2);
    CHECK(hr == S_OK, "H15B-8e SetInputCount(2) hr=%#lx", (unsigned long)hr);
    UINT32 p_inputs = 0;
    hr = fx->v->GetValue(fx, P_INPUTS_IDX, T_ARRAY, (BYTE *)&p_inputs, sizeof(p_inputs));
    CHECK(hr == S_OK && p_inputs == 2u, "H15B-8e P_INPUTS value=%u (want 2)", p_inputs);
    Fx *sub = NULL;
    hr = fx->v->GetSubProperties(fx, P_INPUTS_IDX, &sub);
    CHECK(hr == S_OK && sub != NULL && sub->v->GetPropertyCount(sub) == 2u,
          "H15B-8e P_INPUTS subprops count=%u (want 2)", sub ? sub->v->GetPropertyCount(sub) : 0u);
    REL(sub);
    inv_cnt = 0;
    (void)dc->lpVtbl->GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)fx, &inv_cnt);
    CHECK(inv_cnt == 1, "H15B-8e invalid rects after SetInputCount: %u (want 1)", inv_cnt);
    hr = fx->v->SetInputCount(fx, 3);
    CHECK(hr == S_OK, "H15B-8e SetInputCount(3) hr=%#lx", (unsigned long)hr);
    impl->last_change = 0xDEADu;
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    dc->lpVtbl->DrawImage(dc, (ID2D1Image *)fx, NULL, NULL,
                          D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    CHECK(impl->last_change == 4u, "H15B-8e PrepareForRender after SetInputCount: %u (want 4=GRAPH)", impl->last_change);

    /* 8f. Combined SetValue + SetInput + SetInputCount -> 1|2|4 = 7 */
    good_v = 4.0f;
    (void)fx->v->SetValue(fx, 0, T_FLOAT, (const BYTE *)&good_v, sizeof(good_v));
    fx->v->SetInput(fx, 0, (ID2D1Image *)bmp2, TRUE);
    (void)fx->v->SetInputCount(fx, 1);
    impl->last_change = 0xDEADu;
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    dc->lpVtbl->DrawImage(dc, (ID2D1Image *)fx, NULL, NULL,
                          D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    CHECK(impl->last_change == 7u, "H15B-8f combined changeType=%u (want 7)", impl->last_change);

    REL(fx);
    unreg_fx(fac, &CLSID_H15B_CustomFx);
}

/* =========================================================================
 * 3. H15B-9: SVG zero-sum stroke-dasharray="0 0" renders solid stroke
 * ========================================================================= */
static IStream *make_stream(const char *s)
{
    IStream *st = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &st)) || !st) return NULL;
    LARGE_INTEGER z = { 0 };
    IStream_Write(st, s, (ULONG)strlen(s), NULL);
    IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
    return st;
}

static DWORD read_pixel(ID2D1Bitmap1 *target, ID2D1Bitmap1 *cpu_bmp, int x, int y)
{
    D2D1_POINT_2U dst = { 0, 0 };
    D2D1_RECT_U src = { 0, 0, 32, 32 };
    if (FAILED(ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)cpu_bmp, &dst, (ID2D1Bitmap *)target, &src))) return 0;
    D2D1_MAPPED_RECT m = {};
    if (FAILED(ID2D1Bitmap1_Map(cpu_bmp, D2D1_MAP_OPTIONS_READ, &m))) return 0;
    DWORD px = 0;
    memcpy(&px, m.bits + (size_t)y * m.pitch + (size_t)x * 4, 4);
    ID2D1Bitmap1_Unmap(cpu_bmp);
    return px;
}

static void test_h15b9(ID2D1DeviceContext *dc, ID2D1Bitmap1 *target, ID2D1Bitmap1 *cpu_bmp)
{
    static const char svg_zero_pair[] =
        "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
        "<line x1='2' y1='16' x2='30' y2='16' stroke='#00ff00' stroke-width='6' stroke-dasharray='0 0'/>"
        "</svg>";
    static const char svg_zero_single[] =
        "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
        "<line x1='2' y1='16' x2='30' y2='16' stroke='#00ff00' stroke-width='6' stroke-dasharray='0'/>"
        "</svg>";
    static const char svg_real_dash[] =
        "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
        "<line x1='0' y1='16' x2='32' y2='16' stroke='#00ff00' stroke-width='6' stroke-dasharray='8 8'/>"
        "</svg>";

    const char *cases[2] = { svg_zero_pair, svg_zero_single };
    const char *names[2] = { "0 0", "0" };
    dc->lpVtbl->SetTarget(dc, (ID2D1Image *)target);

    for (int i = 0; i < 2; i++) {
        IStream *st = make_stream(cases[i]);
        void *doc = NULL;
        D2D1_SIZE_F vp = { 32.0f, 32.0f };
        HRESULT hr = ((create_svg_t)SLOT(dc, DC5_CREATE_SVG))(dc, st, vp, &doc);
        REL(st);
        CHECK(hr == S_OK && doc != NULL, "H15B-9 CreateSvgDocument('%s'): hr=%#lx", names[i], (unsigned long)hr);
        if (doc) {
            D2D1_COLOR_F black = { 0, 0, 0, 1 };
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            ID2D1RenderTarget_Clear(AS_RT(dc), &black);
            ((draw_svg_t)SLOT(dc, DC5_DRAW_SVG))(dc, doc);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK, "H15B-9 DrawSvgDocument('%s') EndDraw: hr=%#lx", names[i], (unsigned long)hr);
            DWORD px = read_pixel(target, cpu_bmp, 16, 16);
            unsigned g = (px >> 8) & 0xffu;
            CHECK(g >= 200u, "H15B-9 dash='%s' center pixel=0x%08lx G=%u (want >=200 solid green)",
                  names[i], (unsigned long)px, g);
            REL(doc);
        }
    }

    /* Sanity: real non-zero dasharray still renders dashed (x=4 lit, x=12 gap) */
    IStream *st = make_stream(svg_real_dash);
    void *doc = NULL;
    D2D1_SIZE_F vp = { 32.0f, 32.0f };
    HRESULT hr = ((create_svg_t)SLOT(dc, DC5_CREATE_SVG))(dc, st, vp, &doc);
    REL(st);
    CHECK(hr == S_OK && doc != NULL, "H15B-9 CreateSvgDocument('8 8'): hr=%#lx", (unsigned long)hr);
    if (doc) {
        D2D1_COLOR_F black = { 0, 0, 0, 1 };
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1RenderTarget_Clear(AS_RT(dc), &black);
        ((draw_svg_t)SLOT(dc, DC5_DRAW_SVG))(dc, doc);
        (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        DWORD on_px = read_pixel(target, cpu_bmp, 4, 16);
        DWORD off_px = read_pixel(target, cpu_bmp, 12, 16);
        CHECK(((on_px >> 8) & 0xffu) >= 200u && ((off_px >> 8) & 0xffu) < 32u,
              "H15B-9 real dash '8 8': on=0x%08lx off=0x%08lx", (unsigned long)on_px, (unsigned long)off_px);
        REL(doc);
    }
}

/* =========================================================================
 * 4. H15B-2: MT custom_input_rectl FLock around effect_bounds & list_bounds
 * ========================================================================= */
typedef struct {
    void *sb;
    Fx *crop;
    volatile LONG stop;
} MtH15B2Ctx;

static DWORD WINAPI h15b2_mutator(LPVOID arg)
{
    MtH15B2Ctx *c = (MtH15B2Ctx *)arg;
    D2D1_RECT_F rects[16];
    for (int i = 0; i < 16; i++) rects[i] = (D2D1_RECT_F){ (float)i, 0.0f, (float)(i + 8), 8.0f };
    for (int iter = 0; !InterlockedCompareExchange(&c->stop, 0, 0) && iter < 4000; iter++) {
        ((void_t)SLOT(c->sb, 8))(c->sb); /* Clear */
        (void)((add_sprites_t)SLOT(c->sb, 4))(c->sb, (UINT32)(1 + (iter & 15)), rects,
                                              NULL, NULL, NULL, sizeof(D2D1_RECT_F), 0, 0, 0);
        D2D1_VECTOR_4F cr = { 0.0f, 0.0f, (float)(8 + (iter & 15)), 16.0f };
        (void)c->crop->v->SetValue(c->crop, 0, T_VECTOR4, (const BYTE *)&cr, sizeof(cr));
    }
    return 0;
}

static void test_h15b2(ID2D1Factory1 *fac, ID2D1DeviceContext *dc, ID2D1Bitmap1 *bmp1)
{
    static const WCHAR xml[] =
        L"<?xml version='1.0'?><Effect>"
        L"<Property name='DisplayName' type='string' value='H15B2'/>"
        L"<Property name='Author' type='string' value='T'/>"
        L"<Property name='Category' type='string' value='T'/>"
        L"<Property name='Description' type='string' value='T'/>"
        L"<Inputs><Input name='Source'/></Inputs></Effect>";
    HRESULT hr = reg_fx(fac, &CLSID_H15B_CustomFx, xml, NULL, 0, (void *)te_factory);
    CHECK(hr == S_OK, "H15B-2 RegisterEffectFromString: hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    Fx *ce_fx = NULL, *ce_cl = NULL, *crop = NULL;
    ID2D1CommandList *cl = NULL;
    void *sb = NULL;
    hr = dc->lpVtbl->CreateEffect(dc, &CLSID_H15B_CustomFx, (ID2D1Effect **)&ce_fx);
    CHECK(hr == S_OK && ce_fx, "H15B-2 CreateEffect(ce_fx): hr=%#lx", (unsigned long)hr);
    hr = dc->lpVtbl->CreateEffect(dc, &CLSID_H15B_CustomFx, (ID2D1Effect **)&ce_cl);
    CHECK(hr == S_OK && ce_cl, "H15B-2 CreateEffect(ce_cl): hr=%#lx", (unsigned long)hr);
    hr = dc->lpVtbl->CreateEffect(dc, &CLSID_D2D1Crop_L, (ID2D1Effect **)&crop);
    CHECK(hr == S_OK && crop, "H15B-2 CreateEffect(Crop): hr=%#lx", (unsigned long)hr);
    hr = ((create_batch_t)SLOT(dc, CREATE_SPRITE_BATCH))(dc, &sb);
    CHECK(hr == S_OK && sb, "H15B-2 CreateSpriteBatch: hr=%#lx", (unsigned long)hr);
    hr = dc->lpVtbl->CreateCommandList(dc, &cl);
    CHECK(hr == S_OK && cl, "H15B-2 CreateCommandList: hr=%#lx", (unsigned long)hr);

    if (ce_fx && ce_cl && crop && sb && cl) {
        D2D1_RECT_F r0 = { 0, 0, 8, 8 };
        (void)((add_sprites_t)SLOT(sb, 4))(sb, 1, &r0, NULL, NULL, NULL, sizeof(r0), 0, 0, 0);
        dc->lpVtbl->SetTarget(dc, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1RenderTarget_SetAntialiasMode(AS_RT(dc), D2D1_ANTIALIAS_MODE_ALIASED);
        ((draw_batch_t)SLOT(dc, DRAW_SPRITE_BATCH))(dc, sb, 0, 1, (ID2D1Bitmap *)bmp1, 0, 0);
        ID2D1RenderTarget_SetAntialiasMode(AS_RT(dc), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        (void)ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        dc->lpVtbl->SetTarget(dc, NULL);
        hr = ((hr_void_t)SLOT(cl, 5))(cl); /* ID2D1CommandList::Close */
        CHECK(hr == S_OK, "H15B-2 CommandList::Close: hr=%#lx", (unsigned long)hr);

        crop->v->SetInput(crop, 0, (ID2D1Image *)bmp1, TRUE);
        ce_fx->v->SetInput(ce_fx, 0, (ID2D1Image *)crop, TRUE);
        ce_cl->v->SetInput(ce_cl, 0, (ID2D1Image *)cl, TRUE);

        MtH15B2Ctx ctx = { sb, crop, 0 };
        HANDLE th = CreateThread(NULL, 0, h15b2_mutator, &ctx, 0, NULL);
        CHECK(th != NULL, "H15B-2 CreateThread");
        if (th) {
            int ok_cnt = 0;
            for (int i = 0; i < 600; i++) {
                D2D1_RECT_F b1 = {}, b2 = {};
                HRESULT h1 = dc->lpVtbl->GetImageLocalBounds(dc, (ID2D1Image *)ce_fx, &b1);
                HRESULT h2 = dc->lpVtbl->GetImageLocalBounds(dc, (ID2D1Image *)ce_cl, &b2);
                if (SUCCEEDED(h1) && (SUCCEEDED(h2) || h2 == E_INVALIDARG)) ok_cnt++;
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(ok_cnt == 600, "H15B-2 MT bounds queries: %d/600", ok_cnt);
        }
    }
    REL(cl);
    REL(sb);
    REL(crop);
    REL(ce_cl);
    REL(ce_fx);
    unreg_fx(fac, &CLSID_H15B_CustomFx);
}

/* =========================================================================
 * 5. H15B-3: MT create_geometry_group pin-transfer race (no UAF)
 * ========================================================================= */
typedef struct {
    ID2D1Geometry *volatile target;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile LONG stop;
} MtH15B3Ctx;

static DWORD WINAPI h15b3_releaser(LPVOID arg)
{
    MtH15B3Ctx *c = (MtH15B3Ctx *)arg;
    for (;;) {
        WaitForSingleObject(c->go_ev, INFINITE);
        if (InterlockedCompareExchange(&c->stop, 0, 0)) break;
        ID2D1Geometry *g = c->target;
        if (g) ID2D1Geometry_Release(g);
        SetEvent(c->done_ev);
    }
    return 0;
}

static void test_h15b3(ID2D1Factory1 *fac)
{
    MtH15B3Ctx ctx = { NULL, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, h15b3_releaser, &ctx, 0, NULL);
    CHECK(th != NULL && ctx.go_ev && ctx.done_ev, "H15B-3 thread/event setup");
    if (!th) return;

    D2D1_RECT_F r = { 0.0f, 0.0f, 10.0f, 10.0f };
    int valid_outcomes = 0;
    for (int i = 0; i < 300; i++) {
        ID2D1RectangleGeometry *rg = NULL;
        HRESULT hr = ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &r, &rg);
        if (FAILED(hr) || !rg) break;
        ID2D1Geometry *arr[1] = { (ID2D1Geometry *)rg };
        ctx.target = (ID2D1Geometry *)rg;
        SetEvent(ctx.go_ev);
        ID2D1GeometryGroup *grp = NULL;
        hr = ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, arr, 1, &grp);
        WaitForSingleObject(ctx.done_ev, 5000);
        if (hr == S_OK && grp) {
            D2D1_RECT_F gb = {};
            if (SUCCEEDED(ID2D1Geometry_GetBounds((ID2D1Geometry *)grp, NULL, &gb)) &&
                fabsf(gb.right - 10.0f) < 0.01f && fabsf(gb.bottom - 10.0f) < 0.01f)
                valid_outcomes++;
            REL(grp);
        } else if (hr == E_INVALIDARG && !grp) {
            valid_outcomes++;
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    SetEvent(ctx.go_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.go_ev);
    CloseHandle(ctx.done_ev);
    CHECK(valid_outcomes == 300, "H15B-3 MT CreateGeometryGroup race outcomes=%d/300", valid_outcomes);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_L, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory(MT): hr=%#lx", (unsigned long)hr);
    if (!fac) return 1;

    test_h15b7(fac);

    HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
        const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn_d3d11 = d3d11_mod ? (pD3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi_dev = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = fn_d3d11 ? fn_d3d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                             &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx) : E_FAIL;
    CHECK(hr == S_OK && d3d_dev != NULL, "D3D11CreateDevice: hr=%#lx", (unsigned long)hr);
    if (d3d_dev && SUCCEEDED(IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev)) && dxgi_dev) {
        ID2D1Device *d2d_dev = NULL;
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Factory1_CreateDevice(fac, dxgi_dev, &d2d_dev);
        CHECK(hr == S_OK && d2d_dev != NULL, "CreateDevice: hr=%#lx", (unsigned long)hr);
        if (d2d_dev && SUCCEEDED(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
            D2D1_BITMAP_PROPERTIES1 tp = {};
            tp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
            tp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
            tp.dpiX = 96.0f; tp.dpiY = 96.0f;
            tp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
            D2D1_BITMAP_PROPERTIES1 cp = tp;
            cp.bitmapOptions = D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
            D2D1_BITMAP_PROPERTIES1 sp = tp;
            sp.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;

            ID2D1Bitmap1 *target = NULL, *cpu_bmp = NULL, *bmp1 = NULL, *bmp2 = NULL;
            D2D1_SIZE_U sz32 = { 32, 32 }, sz16 = { 16, 16 };
            (void)dc->lpVtbl->CreateBitmap(dc, sz32, NULL, 0, &tp, &target);
            (void)dc->lpVtbl->CreateBitmap(dc, sz32, NULL, 0, &cp, &cpu_bmp);
            (void)dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &sp, &bmp1);
            (void)dc->lpVtbl->CreateBitmap(dc, sz32, NULL, 0, &sp, &bmp2);
            CHECK(target && cpu_bmp && bmp1 && bmp2, "CreateBitmap setup");
            if (target && cpu_bmp && bmp1 && bmp2) {
                test_h15b8(fac, dc, target, bmp1, bmp2);
                test_h15b9(dc, target, cpu_bmp);
                test_h15b2(fac, dc, bmp1);
            }
            REL(bmp2);
            REL(bmp1);
            REL(cpu_bmp);
            REL(target);
            REL(dc);
        }
        REL(d2d_dev);
        REL(dxgi_dev);
    }
    REL(d3d_ctx);
    REL(d3d_dev);
    test_h15b3(fac);
    REL(fac);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H15B_D2D_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H15B_D2D_1440 OK (%d checks)\n", g_pass);
    return 0;
}
