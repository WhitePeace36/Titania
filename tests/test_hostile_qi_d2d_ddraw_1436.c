/*
 * Wave 1436 regression test: Direct2D & DirectDraw hostile COM downcast hardening.
 * Verifies:
 *  1) D2D1 (Brush, Bitmap, StateBlock, Geometry, StrokeStyle, Layer, GradientStops,
 *     Effect, CommandList, ColorContext, RenderTarget) reject forged guest COM structs,
 *     hostile non-AddRef QI proxies over real live objects (with zero QI calls and
 *     unchanged refcounts), and unmapped pointers without crashing.
 *  2) DDraw (Surface, Palette, Clipper, Texture1/2) reject forged-vptr guest structs
 *     (copying the real object's vptr and magic), hostile non-AddRef proxies, and
 *     unmapped pointers without crashing or altering live refcounts.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef struct ID2D1Image ID2D1Image;
static const GUID IID_IDirect3DTexture2_local =
    { 0x93281502, 0x8cf8, 0x11d0, { 0x89, 0xab, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29 } };
typedef HRESULT (WINAPI *pTex2Load)(void *self, void *src);
typedef void (WINAPI *pEffectGetOutput)(void *self, ID2D1Image **out);
typedef HRESULT (WINAPI *pCmdListClose)(void *self);

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)

static ULONG get_refcount(void *obj)
{
    IUnknown *u = (IUnknown *)obj;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* Hostile COM object:
 * - When target == NULL: answers ANY QueryInterface with &fake_payload (type confusion trap).
 * - When target != NULL: answers ANY QueryInterface with target WITHOUT AddRef (UAF trap). */
typedef struct HostileCom {
    void **vtbl;
    void *target;
    LONG qi_calls;
    LONG addref_calls;
    LONG release_calls;
    unsigned char fake_payload[256];
} HostileCom;

static HRESULT WINAPI hostile_qi(void *self, const GUID *iid, void **out)
{
    HostileCom *h = (HostileCom *)self;
    (void)iid;
    InterlockedIncrement(&h->qi_calls);
    if (!out) return E_POINTER;
    *out = h->target ? h->target : (void *)h->fake_payload;
    return S_OK;
}
static ULONG WINAPI hostile_ar(void *self)
{
    return (ULONG)InterlockedIncrement(&((HostileCom *)self)->addref_calls);
}
static ULONG WINAPI hostile_rl(void *self)
{
    return (ULONG)InterlockedIncrement(&((HostileCom *)self)->release_calls);
}
static HRESULT WINAPI hostile_stub(void *self) { (void)self; return E_FAIL; }

static void *g_hostile_vtbl[64];
static void init_hostile_vtbl(void)
{
    g_hostile_vtbl[0] = (void *)hostile_qi;
    g_hostile_vtbl[1] = (void *)hostile_ar;
    g_hostile_vtbl[2] = (void *)hostile_rl;
    for (int i = 3; i < 64; i++) g_hostile_vtbl[i] = (void *)hostile_stub;
}

static void init_hostile(HostileCom *h, void *target)
{
    memset(h, 0, sizeof(*h));
    h->vtbl = g_hostile_vtbl;
    h->target = target;
    memset(h->fake_payload, 0x41, sizeof(h->fake_payload));
}

static void *alloc_unmapped(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p ? p : (void *)(uintptr_t)0x10000;
}

/* ---------------- 1. Direct2D hostile-QI tests ---------------- */
static void test_d2d1_hostile_qi(void *unmapped)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "load d2d1.dll");
    if (!d2d) return;

    typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2D1CreateFactory fn_fac = (pD2D1CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fn_fac != NULL, "D2D1CreateFactory export");
    if (!fn_fac) return;

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = fn_fac(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    HostileCom forged, proxy;
    D2D1_MATRIX_3X2_F id = { 1, 0, 0, 1, 0, 0 };

    /* 1a. Geometry (CreateTransformedGeometry, CreateGeometryGroup, CombineWithGeometry, CompareWithGeometry) */
    ID2D1RectangleGeometry *rect_g = NULL;
    D2D1_RECT_F rc = { 0, 0, 32, 32 };
    hr = ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)fac, &rc, &rect_g);
    CHECK(hr == S_OK && rect_g != NULL, "CreateRectangleGeometry hr=%#lx", (unsigned long)hr);
    if (rect_g) {
        ULONG r0 = get_refcount(rect_g);
        init_hostile(&forged, NULL);
        init_hostile(&proxy, rect_g);

        ID2D1TransformedGeometry *tg = NULL;
        hr = ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)&forged, &id, &tg);
        CHECK(FAILED(hr) && !tg && forged.qi_calls == 0, "TransformedGeometry forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);

        hr = ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)&proxy, &id, &tg);
        CHECK(FAILED(hr) && !tg && proxy.qi_calls == 0 && get_refcount(rect_g) == r0,
              "TransformedGeometry proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(rect_g), r0);

        hr = ID2D1Factory_CreateTransformedGeometry((ID2D1Factory *)fac, (ID2D1Geometry *)unmapped, &id, &tg);
        CHECK(FAILED(hr) && !tg, "TransformedGeometry unmapped hr=%#lx", (unsigned long)hr);

        ID2D1Geometry *arr[1] = { (ID2D1Geometry *)&proxy };
        ID2D1GeometryGroup *gg = NULL;
        hr = ID2D1Factory_CreateGeometryGroup((ID2D1Factory *)fac, D2D1_FILL_MODE_ALTERNATE, arr, 1, &gg);
        CHECK(FAILED(hr) && !gg && proxy.qi_calls == 0 && get_refcount(rect_g) == r0,
              "GeometryGroup proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(rect_g), r0);

        D2D1_GEOMETRY_RELATION rel = D2D1_GEOMETRY_RELATION_UNKNOWN;
        hr = ID2D1Geometry_CompareWithGeometry((ID2D1Geometry *)rect_g, (ID2D1Geometry *)&proxy, NULL, 0.25f, &rel);
        CHECK(FAILED(hr) && proxy.qi_calls == 0 && get_refcount(rect_g) == r0,
              "CompareWithGeometry proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(rect_g), r0);

        /* 1b. StrokeStyle (GetWidenedBounds, StrokeContainsPoint) */
        ID2D1StrokeStyle *ss = NULL;
        D2D1_STROKE_STYLE_PROPERTIES ssp = { 0 };
        ssp.miterLimit = 10.0f;
        hr = ID2D1Factory_CreateStrokeStyle((ID2D1Factory *)fac, &ssp, NULL, 0, &ss);
        CHECK(hr == S_OK && ss != NULL, "CreateStrokeStyle hr=%#lx", (unsigned long)hr);
        if (ss) {
            ULONG sr0 = get_refcount(ss);
            init_hostile(&forged, NULL);
            init_hostile(&proxy, ss);
            D2D1_RECT_F wb = { 0 };
            hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rect_g, 2.0f, (ID2D1StrokeStyle *)&forged, NULL, 0.25f, &wb);
            CHECK(FAILED(hr) && forged.qi_calls == 0, "GetWidenedBounds forged stroke hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
            hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rect_g, 2.0f, (ID2D1StrokeStyle *)&proxy, NULL, 0.25f, &wb);
            CHECK(FAILED(hr) && proxy.qi_calls == 0 && get_refcount(ss) == sr0,
                  "GetWidenedBounds proxy stroke hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(ss), sr0);
            hr = ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rect_g, 2.0f, (ID2D1StrokeStyle *)unmapped, NULL, 0.25f, &wb);
            CHECK(FAILED(hr), "GetWidenedBounds unmapped stroke hr=%#lx", (unsigned long)hr);
            REL(ss);
        }

        /* 1c. DeviceContext-level objects (Brush, Bitmap, StateBlock, Layer, GradientStops, Effect, CommandList, ColorContext, RT) */
        HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
        typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                     const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                     ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
        pD3D11CreateDevice fn_d3d11 = d3d11_mod ? (pD3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
        ID3D11Device *d3d_dev = NULL;
        ID3D11DeviceContext *d3d_ctx = NULL;
        D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
        hr = fn_d3d11 ? fn_d3d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                 &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx) : E_FAIL;
        if (SUCCEEDED(hr) && d3d_dev) {
            IDXGIDevice *dxgi_dev = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev);
            if (SUCCEEDED(hr) && dxgi_dev) {
                ID2D1Device *d2d_dev = NULL;
                hr = ID2D1Factory1_CreateDevice(fac, dxgi_dev, &d2d_dev);
                CHECK(hr == S_OK && d2d_dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
                if (d2d_dev) {
                    ID2D1DeviceContext *dc = NULL;
                    hr = ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
                    if (dc) {
                        ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
                        /* Create real target bitmap + source bitmap */
                        D2D1_BITMAP_PROPERTIES1 bp = { 0 };
                        bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                        bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                        bp.dpiX = 96.0f; bp.dpiY = 96.0f;
                        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
                        D2D1_SIZE_U bsz = { 16, 16 };
                        ID2D1Bitmap1 *tgt_bmp = NULL, *src_bmp = NULL;
                        hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &tgt_bmp);
                        CHECK(hr == S_OK && tgt_bmp != NULL, "CreateBitmap target hr=%#lx", (unsigned long)hr);
                        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;
                        hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &src_bmp);
                        CHECK(hr == S_OK && src_bmp != NULL, "CreateBitmap src hr=%#lx", (unsigned long)hr);
                        if (tgt_bmp) ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt_bmp);

                        /* Brush */
                        D2D1_COLOR_F red = { 1, 0, 0, 1 };
                        ID2D1SolidColorBrush *brush = NULL;
                        hr = rt->lpVtbl->CreateSolidColorBrush(rt, &red, NULL, &brush);
                        CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
                        if (brush) {
                            ULONG br0 = get_refcount(brush);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, brush);
                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)&forged);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG, "Brush forged EndDraw hr=%#lx", (unsigned long)hr);

                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)&proxy);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && get_refcount(brush) == br0,
                                  "Brush proxy EndDraw hr=%#lx refs=%lu/%lu", (unsigned long)hr, get_refcount(brush), br0);

                            ID2D1RenderTarget_BeginDraw(rt);
                            ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)unmapped);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG, "Brush unmapped EndDraw hr=%#lx", (unsigned long)hr);
                            REL(brush);
                        }

                        /* Bitmap + ColorContext + RenderTarget */
                        if (src_bmp) {
                            ULONG bmr0 = get_refcount(src_bmp);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, src_bmp);

                            ID2D1BitmapBrush *bb = NULL;
                            hr = rt->lpVtbl->CreateBitmapBrush(rt, (ID2D1Bitmap *)&forged, NULL, NULL, &bb);
                            CHECK(hr == E_INVALIDARG && !bb && forged.qi_calls == 0, "Bitmap forged brush hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = rt->lpVtbl->CreateBitmapBrush(rt, (ID2D1Bitmap *)&proxy, NULL, NULL, &bb);
                            CHECK(hr == E_INVALIDARG && !bb && proxy.qi_calls == 0 && get_refcount(src_bmp) == bmr0,
                                  "Bitmap proxy brush hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(src_bmp), bmr0);

                            hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)src_bmp, NULL, (ID2D1Bitmap *)&proxy, NULL);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(src_bmp) == bmr0,
                                  "CopyFromBitmap proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(src_bmp), bmr0);

                            /* RenderTarget hostile proxy in CopyFromRenderTarget */
                            ULONG dcr0 = get_refcount(dc);
                            init_hostile(&proxy, dc);
                            hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)src_bmp, NULL, (ID2D1RenderTarget *)&proxy, NULL);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(dc) == dcr0,
                                  "CopyFromRenderTarget proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(dc), dcr0);
                        }

                        /* ColorContext */
                        ID2D1ColorContext *cc = NULL;
                        hr = ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &cc);
                        CHECK(hr == S_OK && cc != NULL, "CreateColorContext hr=%#lx", (unsigned long)hr);
                        if (cc) {
                            ULONG ccr0 = get_refcount(cc);
                            init_hostile(&proxy, cc);
                            D2D1_BITMAP_PROPERTIES1 bp_cc = bp;
                            bp_cc.colorContext = (ID2D1ColorContext *)&proxy;
                            ID2D1Bitmap1 *bad_bm = NULL;
                            hr = dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp_cc, &bad_bm);
                            CHECK(hr == E_INVALIDARG && !bad_bm && proxy.qi_calls == 0 && get_refcount(cc) == ccr0,
                                  "ColorContext proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(cc), ccr0);
                            REL(cc);
                        }

                        /* StateBlock */
                        ID2D1DrawingStateBlock *sb = NULL;
                        hr = ID2D1Factory_CreateDrawingStateBlock((ID2D1Factory *)fac, NULL, NULL, &sb);
                        CHECK(hr == S_OK && sb != NULL, "CreateDrawingStateBlock hr=%#lx", (unsigned long)hr);
                        if (sb) {
                            ULONG sbr0 = get_refcount(sb);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, sb);
                            ID2D1RenderTarget_SaveDrawingState(rt, (ID2D1DrawingStateBlock *)&forged);
                            ID2D1RenderTarget_RestoreDrawingState(rt, (ID2D1DrawingStateBlock *)&forged);
                            CHECK(forged.qi_calls == 0, "StateBlock forged qi=%ld", forged.qi_calls);
                            ID2D1RenderTarget_SaveDrawingState(rt, (ID2D1DrawingStateBlock *)&proxy);
                            ID2D1RenderTarget_RestoreDrawingState(rt, (ID2D1DrawingStateBlock *)&proxy);
                            CHECK(proxy.qi_calls == 0 && get_refcount(sb) == sbr0,
                                  "StateBlock proxy qi=%ld refs=%lu/%lu", proxy.qi_calls, get_refcount(sb), sbr0);
                            ID2D1RenderTarget_SaveDrawingState(rt, (ID2D1DrawingStateBlock *)unmapped);
                            ID2D1RenderTarget_RestoreDrawingState(rt, (ID2D1DrawingStateBlock *)unmapped);
                            REL(sb);
                        }

                        /* Layer */
                        ID2D1Layer *layer = NULL;
                        hr = rt->lpVtbl->CreateLayer(rt, NULL, &layer);
                        CHECK(hr == S_OK && layer != NULL, "CreateLayer hr=%#lx", (unsigned long)hr);
                        if (layer) {
                            ULONG lr0 = get_refcount(layer);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, layer);
                            D2D1_LAYER_PARAMETERS lp = { 0 };
                            lp.contentBounds = rc;
                            lp.maskTransform = id;
                            lp.opacity = 1.0f;

                            ID2D1RenderTarget_BeginDraw(rt);
                            rt->lpVtbl->PushLayer(rt, &lp, (ID2D1Layer *)&forged);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && forged.qi_calls == 0, "Layer forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);

                            ID2D1RenderTarget_BeginDraw(rt);
                            rt->lpVtbl->PushLayer(rt, &lp, (ID2D1Layer *)&proxy);
                            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(layer) == lr0,
                                  "Layer proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(layer), lr0);
                            REL(layer);
                        }

                        /* GradientStops */
                        D2D1_GRADIENT_STOP stops[2] = { { 0.0f, { 1, 0, 0, 1 } }, { 1.0f, { 0, 0, 1, 1 } } };
                        ID2D1GradientStopCollection *gsc = NULL;
                        hr = rt->lpVtbl->CreateGradientStopCollection(rt, stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
                        CHECK(hr == S_OK && gsc != NULL, "CreateGradientStopCollection hr=%#lx", (unsigned long)hr);
                        if (gsc) {
                            ULONG gr0 = get_refcount(gsc);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, gsc);
                            D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lgp = { { 0, 0 }, { 10, 10 } };
                            ID2D1LinearGradientBrush *lgb = NULL;
                            hr = rt->lpVtbl->CreateLinearGradientBrush(rt, &lgp, NULL, (ID2D1GradientStopCollection *)&forged, &lgb);
                            CHECK(hr == E_INVALIDARG && !lgb && forged.qi_calls == 0, "GradientStops forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = rt->lpVtbl->CreateLinearGradientBrush(rt, &lgp, NULL, (ID2D1GradientStopCollection *)&proxy, &lgb);
                            CHECK(hr == E_INVALIDARG && !lgb && proxy.qi_calls == 0 && get_refcount(gsc) == gr0,
                                  "GradientStops proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(gsc), gr0);
                            REL(gsc);
                        }

                        /* Effect */
                        ID2D1Effect *fx = NULL;
                        hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1Flood, &fx);
                        CHECK(hr == S_OK && fx != NULL, "CreateEffect Flood hr=%#lx", (unsigned long)hr);
                        if (fx) {
                            ULONG fxr0 = get_refcount(fx);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, fx);
                            UINT32 cnt = 0;
                            hr = ID2D1DeviceContext_GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)&forged, &cnt);
                            CHECK(hr == E_INVALIDARG && forged.qi_calls == 0, "Effect forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = ID2D1DeviceContext_GetEffectInvalidRectangleCount(dc, (ID2D1Effect *)&proxy, &cnt);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(fx) == fxr0,
                                  "Effect proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(fx), fxr0);

                            /* Also check Effect output image proxy */
                            ID2D1Image *fx_out = NULL;
                            ((pEffectGetOutput)(*(void ***)fx)[18])(fx, &fx_out);
                            if (fx_out) {
                                ULONG fxo0 = get_refcount(fx_out);
                                init_hostile(&proxy, fx_out);
                                D2D1_RECT_F lb = { 0 };
                                hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)&proxy, &lb);
                                CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(fx_out) == fxo0,
                                      "Effect output proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(fx_out), fxo0);
                                REL(fx_out);
                            }
                            REL(fx);
                        }

                        /* CommandList */
                        ID2D1CommandList *cl = NULL;
                        hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
                        CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);
                        if (cl) {
                            ((pCmdListClose)(*(void ***)cl)[5])(cl);
                            ULONG clr0 = get_refcount(cl);
                            init_hostile(&forged, NULL);
                            init_hostile(&proxy, cl);
                            D2D1_RECT_F lb = { 0 };
                            hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)&forged, &lb);
                            CHECK(hr == E_INVALIDARG && forged.qi_calls == 0, "CommandList forged hr=%#lx qi=%ld", (unsigned long)hr, forged.qi_calls);
                            hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)&proxy, &lb);
                            CHECK(hr == E_INVALIDARG && proxy.qi_calls == 0 && get_refcount(cl) == clr0,
                                  "CommandList proxy hr=%#lx qi=%ld refs=%lu/%lu", (unsigned long)hr, proxy.qi_calls, get_refcount(cl), clr0);
                            REL(cl);
                        }

                        ID2D1DeviceContext_SetTarget(dc, NULL);
                        REL(src_bmp);
                        REL(tgt_bmp);
                        REL(dc);
                    }
                    REL(d2d_dev);
                }
                REL(dxgi_dev);
            }
            REL(d3d_ctx);
            REL(d3d_dev);
        }
        REL(rect_g);
    }
    REL(fac);
}

/* ---------------- 2. DirectDraw hostile-vptr & hostile-proxy tests ---------------- */
typedef struct ForgedDD {
    void *vptr;
    void *field1;
    DWORD field2;
    DWORD magic;
    unsigned char pad[128];
} ForgedDD;

static void test_ddraw_hostile_casts(void *unmapped)
{
    HMODULE dd_mod = LoadLibraryA("ddraw.dll");
    CHECK(dd_mod != NULL, "load ddraw.dll");
    if (!dd_mod) return;

    typedef HRESULT (WINAPI *pDirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
    pDirectDrawCreateEx fn_ddex = (pDirectDrawCreateEx)(void *)GetProcAddress(dd_mod, "DirectDrawCreateEx");
    CHECK(fn_ddex != NULL, "DirectDrawCreateEx export");
    if (!fn_ddex) return;

    HWND w = CreateWindowExA(0, "STATIC", "dd1436", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = fn_ddex(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (!dd7) { if (w) DestroyWindow(w); return; }

    hr = IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel hr=%#lx", (unsigned long)hr);

    /* Create 8-bit paletted surface + 32-bit surface + palette + clipper */
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 16; sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
    sd.ddpfPixelFormat.dwRGBBitCount = 8;

    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd7, &sd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "CreateSurface 8bpp hr=%#lx", (unsigned long)hr);

    PALETTEENTRY pe[256];
    memset(pe, 0, sizeof(pe));
    IDirectDrawPalette *pal = NULL;
    hr = IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL);
    CHECK(hr == DD_OK && pal != NULL, "CreatePalette hr=%#lx", (unsigned long)hr);

    IDirectDrawClipper *clip = NULL;
    hr = IDirectDraw7_CreateClipper(dd7, 0, &clip, NULL);
    CHECK(hr == DD_OK && clip != NULL, "CreateClipper hr=%#lx", (unsigned long)hr);

    if (surf) {
        ULONG sr0 = get_refcount(surf);

        /* 2a. Forged Surface struct copying the exact real vptr with bogus internal pointer */
        ForgedDD fsurf;
        memset(&fsurf, 0, sizeof(fsurf));
        fsurf.vptr = *(void **)surf;
        fsurf.field1 = (void *)(uintptr_t)0x41414141;

        HostileCom proxy;
        init_hostile(&proxy, surf);

        hr = IDirectDrawSurface7_Blt(surf, NULL, (IDirectDrawSurface7 *)&fsurf, NULL, DDBLT_WAIT, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS && get_refcount(surf) == sr0, "DDraw Blt forged vptr hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_Blt(surf, NULL, (IDirectDrawSurface7 *)&proxy, NULL, DDBLT_WAIT, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS && proxy.qi_calls == 0 && get_refcount(surf) == sr0,
              "DDraw Blt proxy hr=%#lx qi=%ld", (unsigned long)hr, proxy.qi_calls);
        hr = IDirectDrawSurface7_Blt(surf, NULL, (IDirectDrawSurface7 *)unmapped, NULL, DDBLT_WAIT, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Blt unmapped hr=%#lx", (unsigned long)hr);

        hr = IDirectDrawSurface7_BltFast(surf, 0, 0, (IDirectDrawSurface7 *)&fsurf, NULL, DDBLTFAST_WAIT);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw BltFast forged vptr hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_BltFast(surf, 0, 0, (IDirectDrawSurface7 *)unmapped, NULL, DDBLTFAST_WAIT);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw BltFast unmapped hr=%#lx", (unsigned long)hr);

        hr = IDirectDrawSurface7_AddAttachedSurface(surf, (IDirectDrawSurface7 *)&fsurf);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw AddAttachedSurface forged vptr hr=%#lx", (unsigned long)hr);
        hr = IDirectDrawSurface7_DeleteAttachedSurface(surf, 0, (IDirectDrawSurface7 *)&fsurf);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDraw DeleteAttachedSurface forged vptr hr=%#lx", (unsigned long)hr);

        IDirectDrawSurface7 *dup = NULL;
        hr = IDirectDraw7_DuplicateSurface(dd7, (IDirectDrawSurface7 *)&fsurf, &dup);
        CHECK(hr == DDERR_INVALIDPARAMS && !dup, "DDraw DuplicateSurface forged vptr hr=%#lx", (unsigned long)hr);

        /* 2b. Forged Palette struct copying the exact real vptr */
        if (pal) {
            ULONG pr0 = get_refcount(pal);
            ForgedDD fpal;
            memset(&fpal, 0, sizeof(fpal));
            fpal.vptr = *(void **)pal;
            init_hostile(&proxy, pal);

            hr = IDirectDrawSurface7_SetPalette(surf, (IDirectDrawPalette *)&fpal);
            CHECK(hr == DDERR_INVALIDPARAMS && get_refcount(pal) == pr0, "DDraw SetPalette forged vptr hr=%#lx", (unsigned long)hr);
            hr = IDirectDrawSurface7_SetPalette(surf, (IDirectDrawPalette *)&proxy);
            CHECK(hr == DDERR_INVALIDPARAMS && proxy.qi_calls == 0 && get_refcount(pal) == pr0,
                  "DDraw SetPalette proxy hr=%#lx qi=%ld", (unsigned long)hr, proxy.qi_calls);
            hr = IDirectDrawSurface7_SetPalette(surf, (IDirectDrawPalette *)unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw SetPalette unmapped hr=%#lx", (unsigned long)hr);
        }

        /* 2c. Forged Clipper struct copying the exact real vptr AND magic 0x434C4950 */
        if (clip) {
            ULONG cr0 = get_refcount(clip);
            ForgedDD fclip;
            memset(&fclip, 0, sizeof(fclip));
            fclip.vptr = *(void **)clip;
            /* Fill magic bytes across possible struct offsets (both 32-bit and 64-bit layouts) */
            fclip.field1 = (void *)(uintptr_t)0x434C4950;
            fclip.field2 = 0x434C4950u;
            fclip.magic = 0x434C4950u;
            init_hostile(&proxy, clip);

            hr = IDirectDrawSurface7_SetClipper(surf, (IDirectDrawClipper *)&fclip);
            CHECK(hr == DDERR_INVALIDPARAMS && get_refcount(clip) == cr0, "DDraw SetClipper forged vptr hr=%#lx", (unsigned long)hr);
            hr = IDirectDrawSurface7_SetClipper(surf, (IDirectDrawClipper *)&proxy);
            CHECK(hr == DDERR_INVALIDPARAMS && proxy.qi_calls == 0 && get_refcount(clip) == cr0,
                  "DDraw SetClipper proxy hr=%#lx qi=%ld", (unsigned long)hr, proxy.qi_calls);
            hr = IDirectDrawSurface7_SetClipper(surf, (IDirectDrawClipper *)unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw SetClipper unmapped hr=%#lx", (unsigned long)hr);

            /* Direct method call on forged clipper struct must also fail cleanly via live-set check */
            HWND ch = (HWND)(uintptr_t)0xdead;
            hr = IDirectDrawClipper_GetHWnd((IDirectDrawClipper *)&fclip, &ch);
            CHECK(hr == DDERR_INVALIDPARAMS, "DDraw Clipper::GetHWnd on forged struct hr=%#lx", (unsigned long)hr);
        }
    }

    /* 2d. IDirect3DTexture::Load (via d3dim!Direct3DCreateTexture) hostile vptr + unmapped ptr
     *     (previously tex_surface didn't even check tt_mem_readable!) + DDInternalLock/Unlock. */
    HMODULE d3dim = LoadLibraryA("d3dim.dll");
    typedef HRESULT (WINAPI *pDirect3DCreateTexture)(void *, void *, void **, void *);
    pDirect3DCreateTexture fn_mktex = d3dim ? (pDirect3DCreateTexture)(void *)GetProcAddress(d3dim, "Direct3DCreateTexture") : NULL;
    CHECK(fn_mktex != NULL, "d3dim!Direct3DCreateTexture export");
    if (fn_mktex && surf) {
        ForgedDD fsurf2;
        memset(&fsurf2, 0, sizeof(fsurf2));
        fsurf2.vptr = *(void **)surf;
        void *bad_tex = (void *)(uintptr_t)0xdead;
        hr = fn_mktex(NULL, &fsurf2, &bad_tex, NULL);
        CHECK(hr == DDERR_INVALIDPARAMS && !bad_tex, "Direct3DCreateTexture forged surf hr=%#lx", (unsigned long)hr);

        void *tex1 = NULL;
        hr = fn_mktex(NULL, surf, &tex1, NULL);
        CHECK(hr == DD_OK && tex1 != NULL, "Direct3DCreateTexture real surf hr=%#lx", (unsigned long)hr);
        if (tex1) {
            ForgedDD ftex;
            memset(&ftex, 0, sizeof(ftex));
            ftex.vptr = *(void **)tex1;
            ftex.field1 = (void *)(uintptr_t)0x42424242;
            pTex2Load fn_load = (pTex2Load)(*(void ***)tex1)[6]; /* ITex1::Load */
            hr = fn_load(tex1, &ftex);
            CHECK(hr == DDERR_INVALIDPARAMS, "Tex1::Load forged vptr hr=%#lx", (unsigned long)hr);
            hr = fn_load(tex1, unmapped);
            CHECK(hr == DDERR_INVALIDPARAMS, "Tex1::Load unmapped ptr hr=%#lx", (unsigned long)hr);
            REL(tex1);
        }
    }
    typedef HRESULT (WINAPI *pDDInternalLock)(void *, void **);
    typedef HRESULT (WINAPI *pDDInternalUnlock)(void *);
    pDDInternalLock fn_lock = (pDDInternalLock)(void *)GetProcAddress(dd_mod, "DDInternalLock");
    pDDInternalUnlock fn_unlock = (pDDInternalUnlock)(void *)GetProcAddress(dd_mod, "DDInternalUnlock");
    if (fn_lock && fn_unlock && surf) {
        ForgedDD fsurf3;
        memset(&fsurf3, 0, sizeof(fsurf3));
        fsurf3.vptr = *(void **)surf;
        void *bits = (void *)(uintptr_t)0xdead;
        hr = fn_lock(&fsurf3, &bits);
        CHECK(hr == DDERR_INVALIDPARAMS && !bits, "DDInternalLock forged vptr hr=%#lx", (unsigned long)hr);
        hr = fn_unlock(&fsurf3);
        CHECK(hr == DDERR_INVALIDPARAMS, "DDInternalUnlock forged vptr hr=%#lx", (unsigned long)hr);
    }

    REL(clip);
    REL(pal);
    REL(surf);
    REL(dd7);
    if (w) DestroyWindow(w);
}

int main(void)
{
    init_hostile_vtbl();
    void *unmapped = alloc_unmapped();
    test_d2d1_hostile_qi(unmapped);
    test_ddraw_hostile_casts(unmapped);

    printf("hostile_qi_d2d_ddraw_1436: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("HOSTILE_QI_D2D_DDRAW_1436 OK\n");
    return g_fail ? 1 : 0;
}
